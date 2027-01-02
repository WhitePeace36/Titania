/*
 * More NtQuerySystemInformation classes, NtQuerySystemInformationEx, NtPowerInformation and the
 * CPU set API (tests/ntdll.c, tests/kernelext.c). Values come from the host:
 *
 *   1/63    SystemProcessorInformation / SystemEmulationProcessorInformation: CPUID family,
 *           model, stepping, feature bits
 *   2       SystemPerformanceInformation: idle time, memory and commit (/proc/meminfo), page
 *           faults (/proc/vmstat), context switches (/proc/stat)
 *   11/77   SystemModuleInformation / SystemModuleInformationEx: RTL_PROCESS_MODULES(_EX)
 *   28      SystemTimeAdjustmentInformation
 *   55/60   SystemNumaProcessorMap / SystemNumaAvailableMemory: the nodes GetNumaHighestNodeNumber counts
 *   62      SystemEmulationBasicInformation (= SystemBasicInformation)
 *   73      SystemLogicalProcessorInformation (= GetLogicalProcessorInformation)
 *   76      SystemFirmwareTableInformation (the providers of GetSystemFirmwareTable)
 *   88      SystemProcessIdInformation: the image of a prefix process (proclist.cpp)
 *   90      SystemBootEnvironmentInformation: boot id, BIOS or UEFI
 *   140     SystemBootLogoInformation: SYSTEM_BOOT_LOGO_INFORMATION header
 *   145     SystemSecureBootInformation (the EFI SecureBoot variable)
 *   159     SystemHypervisorDetailInformation: 112-byte HV_DETAILS (bare-metal: STATUS_NOT_IMPLEMENTED)
 *   Ex 107  SystemLogicalProcessorAndGroupInformation (= GetLogicalProcessorInformationEx)
 *   Ex 175  SystemCpuSetInformation; Ex 181 SystemSupportedProcessorArchitectures
 *   CPU sets: GetSystemCpuSetInformation, Get/SetProcessDefaultCpuSets,
 *           Get/SetThreadSelectedCpuSets (ids 0x100 + logical index; a selection restricts
 *           where the threads run, through their Linux affinity)
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/keep_last_error.h"
#include "util/handle_rights.h"
#include "util/rwlock.h"
#include "builtin_image.h"
#include "proclist.h"
#include "fingerprint.h"
#include "nt_hook_call.h"
#include "util/endian.h"
#include "util/guest_copy.h"
#include "util/fd_io.h"
#include "util/guid.h"
#include "util/keep_errno.h"
#include "util/pe_view.h"
#include "util/proc_numbers.h"
#include "util/readlink_str.h"
#include "util/secureboot.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
extern int tt_process_is_32bit(HANDLE h);
#include <cpuid.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <sys/sysinfo.h>
#include <unistd.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>


void tt_commit_kb(unsigned long long *charge, unsigned long long *limit);
void tt_cpu_times_with_ctxt(tt_cpu_time *out, int n, unsigned long long *ctxt_out);

namespace {

constexpr DWORD ERROR_PRIVILEGE_NOT_HELD_ = 1314;
constexpr NTSTATUS ST_SUCCESS = 0, ST_INVALID_INFO_CLASS = (NTSTATUS)0xC0000003, ST_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004,
    ST_INVALID_HANDLE = (NTSTATUS)0xC0000008, ST_INVALID_CID = (NTSTATUS)0xC000000B, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D,
    ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023, ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024, ST_NOT_IMPLEMENTED = (NTSTATUS)0xC0000002,
    ST_ACCESS_DENIED = (NTSTATUS)0xC0000022;

#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_ = nullptr; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, "" dll, #name)
using tt::KeepLastError;

/* the meminfo tt_mem_snapshot reads: /proc/meminfo; the test hook (TITANIA_TEST_HOOKS=1): TITANIA_TEST_MEMINFO names a
 * file read instead. Resolved once (two getenv per call cost more than the parse). */
const char *meminfo_path()
{
    static const char *path;   /* nullptr: not resolved yet */
    const char *p = __atomic_load_n(&path, __ATOMIC_ACQUIRE);
    if (p) return p;
    const char *h = getenv("TITANIA_TEST_HOOKS"), *m = getenv("TITANIA_TEST_MEMINFO");
    char *own = h && *h == '1' && m && *m ? strdup(m) : nullptr;
    const char *want = own ? own : "/proc/meminfo", *expected = nullptr;
    if (__atomic_compare_exchange_n(&path, &expected, want, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return want;
    free(own);
    return expected;
}
bool read_line(const char *path, std::string &out)
{
    FILE *f = fopen(path, "re");
    if (!f) return false;
    bool ok = tt_getline_str(f, out);
    fclose(f);
    if (ok) while (!out.empty() && (out.back() == '\n' || out.back() == ' ')) out.pop_back();
    return ok;
}

static ULONG cpu_feature_bits(unsigned *out_family, unsigned *out_model, unsigned *out_stepping)
{
    unsigned a, b, c, d, family = 0, model = 0, stepping = 0;
    ULONG feat = 0;
    if (__get_cpuid(1, &a, &b, &c, &d)) {
        family = (a >> 8) & 0xF; model = (a >> 4) & 0xF; stepping = a & 0xF;
        if (family == 0xF) family += (a >> 20) & 0xFF;
        if (family >= 6) model |= ((a >> 16) & 0xF) << 4;
        if (d & (1u << 1)) feat |= 0x4;          /* KF_V86_VIS (VME) */
        if (d & (1u << 4)) feat |= 0x2;          /* KF_RDTSC */
        if (d & (1u << 15)) feat |= 0x8;         /* KF_CMOV */
        if (d & (1u << 13)) feat |= 0x10;        /* KF_GLOBAL_PAGE */
        if (d & (1u << 3)) feat |= 0x20;         /* KF_LARGE_PAGE */
        if (d & (1u << 12)) feat |= 0x40;        /* KF_MTRR */
        if (d & (1u << 8)) feat |= 0x80;         /* KF_CMPXCHG8B */
        if (d & (1u << 23)) feat |= 0x100;       /* KF_MMX */
        if (d & (1u << 16)) feat |= 0x400;       /* KF_PAT */
        if (d & (1u << 24)) feat |= 0x800;       /* KF_FXSR */
        if (d & (1u << 25)) feat |= 0x2000;      /* KF_XMMI */
        if (d & (1u << 26)) feat |= 0x10000;     /* KF_XMMI64 */
        if (c & (1u << 0)) feat |= 0x80000;      /* KF_SSE3 */
        if (c & (1u << 13)) feat |= 0x400000;    /* KF_CMPXCHG16B */
        if (c & (1u << 26)) feat |= 0x800000;    /* KF_XSTATE */
    }
    if (__get_cpuid(0x80000001, &a, &b, &c, &d) && (d & (1u << 20))) feat |= 0x20000000;   /* KF_NX_BIT */
    if (out_family) *out_family = family;
    if (out_model) *out_model = model;
    if (out_stepping) *out_stepping = stepping;
    return feat;
}

/* SYSTEM_PROCESSOR_INFORMATION { USHORT Architecture, Level, Revision, MaximumProcessors; ULONG FeatureBits; } */
NTSTATUS processor_info(void *buf, ULONG len, ULONG *ret, USHORT arch)
{
    if (ret) { ULONG sz = 12; if (!tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION; }
    if (len < 12 || !buf) return ST_INFO_LENGTH_MISMATCH;
    unsigned family = 0, model = 0, stepping = 0;
    ULONG feat = cpu_feature_bits(&family, &model, &stepping);
    uint8_t o[12] = {};
    tt_wr16_le(o, arch);
    tt_wr16_le(o + 2, (uint16_t)family);
    tt_wr16_le(o + 4, (uint16_t)(model << 8 | stepping));
    tt_wr16_le(o + 6, (uint16_t)tt_ncpus());
    tt_wr32_le(o + 8, feat);
    if (!tt_poke_copy(buf, o, sizeof o)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static void read_vmstat_faults(unsigned long long *pgfault_out, unsigned long long *pgmajfault_out)
{
    tt::KeepErrno keep_err;
    alignas(8) static uint64_t vmstat_fd;
    int fd = tt_proc_kept_fd(&vmstat_fd, "/proc/vmstat");
    if (fd < 0) return;
    char buf[8192];
    size_t have = 0;
    off_t off = 0;
    unsigned got = 0;
    for (bool eof = false; got != 3u && !eof; ) {
        ssize_t r;
        do { r = pread(fd, buf + have, sizeof buf - 1 - have, off); } while (r < 0 && errno == EINTR);
        if (r > 0) { have += (size_t)r; off += r; }
        else {
            if (!have) return;
            buf[have++] = '\n';
            eof = true;
        }
        char *s = buf, *e;
        while (got != 3u && (e = (char *)memchr(s, '\n', (size_t)(buf + have - s)))) {
            size_t len = (size_t)(e - s);
            if (!(got & 1u) && len > 8 && !memcmp(s, "pgfault ", 8)) {
                const char *d = s + 8;
                while (d < e && (*d == ' ' || *d == '\t')) d++;
                unsigned long long x = 0;
                for (; d < e && *d >= '0' && *d <= '9'; d++) x = x * 10 + (unsigned)(*d - '0');
                *pgfault_out = x;
                got |= 1u;
            } else if (!(got & 2u) && len > 11 && !memcmp(s, "pgmajfault ", 11)) {
                const char *d = s + 11;
                while (d < e && (*d == ' ' || *d == '\t')) d++;
                unsigned long long x = 0;
                for (; d < e && *d >= '0' && *d <= '9'; d++) x = x * 10 + (unsigned)(*d - '0');
                *pgmajfault_out = x;
                got |= 2u;
            }
            s = e + 1;
        }
        have = (size_t)(buf + have - s);
        if (have >= sizeof buf - 1) {
            have = 0;
            while (!eof) {
                ssize_t sr;
                do { sr = pread(fd, buf, sizeof buf - 1, off); } while (sr < 0 && errno == EINTR);
                if (sr <= 0) { eof = true; break; }
                off += sr;
                if (char *nl = (char *)memchr(buf, '\n', (size_t)sr)) {
                    have = (size_t)(buf + sr - (nl + 1));
                    memmove(buf, nl + 1, have);
                    break;
                }
            }
            continue;
        }
        memmove(buf, s, have);
    }
}

/* SYSTEM_PERFORMANCE_INFORMATION: 312 bytes (Win7) .. 376 bytes (0x178, Win10/11); report 0x178 on short buffer, what
 * was written (up to 0x178) on success (Win11 26100: not 312 for a 328-byte buffer) */
NTSTATUS performance_info(void *buf, ULONG len, ULONG *ret)
{
    if (len < 312) {
        if (ret) { ULONG need = 0x178; if (!tt_poke_copy(ret, &need, sizeof need)) return STATUS_ACCESS_VIOLATION; }
        return ST_INFO_LENGTH_MISMATCH;
    }
    ULONG size = len >= 0x178 ? 0x178 : len;
    if (ret && !tt_poke_copy(ret, &size, sizeof size)) return STATUS_ACCESS_VIOLATION;
    uint8_t b[0x178] = {};
    unsigned long long ctxt = 0;
    {   /* IdleTime: the sum GetSystemTimes and SystemProcessorPerformanceInformation report; single /proc/stat read with ctxt */
        int n = tt_ncpus();
        tt_cpu_time c_stk[64];
        std::vector<tt_cpu_time> c_heap;
        tt_cpu_time *cp = c_stk;
        if (n > 64) { c_heap.resize((size_t)n); cp = c_heap.data(); }
        tt_cpu_times_with_ctxt(cp, n, &ctxt);
        uint64_t idle = 0;
        for (int i = 0; i < n; i++) idle += cp[i].idle;
        tt_wr64_le(b, idle);
    }
    tt_mem mem; tt_mem_snapshot(&mem);   /* one sample, the values GlobalMemoryStatusEx reports */
    ULONG commit = (ULONG)(mem.charge_kb / 4);
    tt_wr32_le(b + 32 + 3 * 4, (ULONG)(mem.avail / 4096));                         /* AvailablePages */
    tt_wr32_le(b + 32 + 4 * 4, commit);                                            /* TotalCommittedPages */
    tt_wr32_le(b + 32 + 5 * 4, (ULONG)(mem.limit_kb / 4));                         /* TotalCommitLimit */
    static ULONG peak;
    ULONG p = __atomic_load_n(&peak, __ATOMIC_RELAXED);
    while (commit > p && !__atomic_compare_exchange_n(&peak, &p, commit, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    tt_wr32_le(b + 32 + 6 * 4, commit > p ? commit : p);                           /* PeakCommitment */
    unsigned long long pgfault = 0, pgmajfault = 0;
    read_vmstat_faults(&pgfault, &pgmajfault);
    tt_wr32_le(b + 32 + 7 * 4, (ULONG)pgfault);                                    /* PageFaults */
    ULONG maj = (ULONG)pgmajfault;
    tt_wr32_le(b + 32 + 12 * 4, maj);                                              /* PagesRead */
    tt_wr32_le(b + 32 + 13 * 4, maj);                                              /* PageReadIos */
    tt_wr32_le(b + 32 + 20 * 4, (ULONG)(mem.paged_kb / 4));                        /* PagedPoolUsage (pages) */
    tt_wr32_le(b + 32 + 21 * 4, (ULONG)(mem.nonpaged_kb / 4));                     /* NonPagedPoolUsage (pages) */
    tt_wr32_le(b + 32 + 66 * 4, (ULONG)ctxt);                                      /* ContextSwitches (offset 296) */
    if (!tt_poke_copy(buf, b, size)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* "D:\x\y.exe" -> "\Device\HarddiskVolumeN\x\y.exe", the drive's own device (tt_fp::nt_volume, as NtQueryObject and
 * QueryDosDevice name it; bug: HarddiskVolume1 for every drive) */
std::u16string nt_image_name(const std::u16string &w)
{
    return w.size() > 2 ? tt_fp::nt_path(w) : w;
}

/* SYSTEM_MODULE_INFORMATION (cls=11) / SYSTEM_MODULE_INFORMATION_EX (cls=77):
 * authentic Windows kernel & core driver module list (exact x64/i386 ABI layouts). */
struct RTL_PROCESS_MODULE_INFO_ {
    void *Section;
    void *MappedBase;
    void *ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    char FullPathName[256];
};
struct RTL_PROCESS_MODULES_ {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFO_ Modules[1];
};
struct RTL_PROCESS_MODULE_INFO_EX_ {
    USHORT NextOffset;
    RTL_PROCESS_MODULE_INFO_ BaseInfo;
    ULONG ImageChecksum;
    ULONG TimeDateStamp;
    void *DefaultBase;
};
static_assert(sizeof(RTL_PROCESS_MODULE_INFO_) == (TT_64 ? 296 : 284), "RTL_PROCESS_MODULE_INFORMATION ABI size");
static_assert(offsetof(RTL_PROCESS_MODULE_INFO_, ImageBase) == (TT_64 ? 16 : 8), "RTL_PROCESS_MODULE_INFORMATION::ImageBase");
static_assert(offsetof(RTL_PROCESS_MODULE_INFO_, OffsetToFileName) == (TT_64 ? 38 : 26), "RTL_PROCESS_MODULE_INFORMATION::OffsetToFileName");
static_assert(offsetof(RTL_PROCESS_MODULE_INFO_, FullPathName) == (TT_64 ? 40 : 28), "RTL_PROCESS_MODULE_INFORMATION::FullPathName");
static_assert(offsetof(RTL_PROCESS_MODULES_, Modules) == (TT_64 ? 8 : 4), "RTL_PROCESS_MODULES::Modules offset");
static_assert(sizeof(RTL_PROCESS_MODULE_INFO_EX_) == (TT_64 ? 320 : 300), "RTL_PROCESS_MODULE_INFORMATION_EX ABI size");
static_assert(offsetof(RTL_PROCESS_MODULE_INFO_EX_, BaseInfo) == (TT_64 ? 8 : 4), "RTL_PROCESS_MODULE_INFORMATION_EX::BaseInfo");

/* every driver services.cpp reports Running (SCM, Win32_SystemDriver) is here too: on Windows a running driver is a
 * loaded module, and one missing from this list is the hidden-driver shape anti-cheats flag (AION 2).
 * Spelled as Windows 11 26100 does, with its Flags and LoadCount (recorded: tests/wave_1281_stub_pe_text.c, test_ww_answers_1440.c) */
static const struct { const char *path; ULONG flags; USHORT load_count; } k_sys_modules[] = {
    { "\\SystemRoot\\system32\\ntoskrnl.exe", 0x08804000u, 100 },
    { "\\SystemRoot\\system32\\hal.dll", 0x08004000u, 35 },
    { "\\SystemRoot\\system32\\kd.dll", 0x08804080u, 2 },
    { "\\SystemRoot\\System32\\drivers\\CLFS.SYS", 0x08004080u, 4 },
    { "\\SystemRoot\\system32\\CI.dll", 0x0C0040A0u, 2 },
    { "\\SystemRoot\\System32\\drivers\\cng.sys", 0x08004080u, 21 },
    { "\\SystemRoot\\System32\\drivers\\ksecdd.sys", 0x080040A0u, 29 },
    { "\\SystemRoot\\system32\\drivers\\Wdf01000.sys", 0x08004080u, 1 },
    { "\\SystemRoot\\System32\\drivers\\ACPI.sys", 0x08004080u, 1 },
    { "\\SystemRoot\\System32\\drivers\\pci.sys", 0x08004080u, 1 },
    { "\\SystemRoot\\System32\\drivers\\volmgr.sys", 0x08004080u, 1 },
    { "\\SystemRoot\\System32\\drivers\\mountmgr.sys", 0x08004080u, 1 },
    { "\\SystemRoot\\System32\\drivers\\partmgr.sys", 0x08004080u, 1 },
    { "\\SystemRoot\\System32\\drivers\\CLASSPNP.SYS", 0x0C004080u, 2 },
    { "\\SystemRoot\\System32\\drivers\\disk.sys", 0x08004080u, 1 },
    { "\\SystemRoot\\System32\\Drivers\\Ntfs.sys", 0x08004080u, 1 },
    { "\\SystemRoot\\System32\\Drivers\\Null.SYS", 0x49106080u, 1 },
    { "\\SystemRoot\\System32\\drivers\\condrv.sys", 0x49106080u, 1 },
    { "\\SystemRoot\\System32\\Drivers\\Npfs.SYS", 0x49106080u, 1 },
    { "\\SystemRoot\\System32\\Drivers\\Msfs.SYS", 0x49106080u, 1 },
    { "\\SystemRoot\\System32\\Drivers\\mup.sys", 0x08004080u, 3 },
    { "\\SystemRoot\\System32\\drivers\\FLTMGR.SYS", 0x08004080u, 16 },
    { "\\SystemRoot\\system32\\DRIVERS\\NDIS.SYS", 0x08004080u, 27 },
    { "\\SystemRoot\\System32\\drivers\\tcpip.sys", 0x080040A0u, 1 },
    { "\\SystemRoot\\system32\\drivers\\nsiproxy.sys", 0x49106080u, 1 },
    { "\\SystemRoot\\system32\\drivers\\afd.sys", 0x49106080u, 1 },
    { "\\SystemRoot\\System32\\drivers\\dxgkrnl.sys", 0x080040A0u, 6 },
    { "\\SystemRoot\\System32\\win32k.sys", 0x0C004080u, 5 },
    { "\\SystemRoot\\System32\\win32kbase.sys", 0x49106080u, 3 },
    { "\\SystemRoot\\System32\\win32kfull.sys", 0x49106080u, 1 },
};
/* from one load address to the next */
constexpr uintptr_t KMOD_STEP = (TT_KERNEL_STUB_IMAGE_SIZE + 0xFFFFu) & ~0xFFFFu;

void fill_kmod_entry(RTL_PROCESS_MODULE_INFO_ &e, ULONG idx, uintptr_t base)
{
    memset(&e, 0, sizeof e);
    const char *path = k_sys_modules[idx].path;
    e.ImageBase = (void *)base;
    e.ImageSize = TT_KERNEL_STUB_IMAGE_SIZE;
    e.Flags = k_sys_modules[idx].flags;
    e.LoadOrderIndex = (USHORT)idx;
    e.InitOrderIndex = 0;
    e.LoadCount = k_sys_modules[idx].load_count;
    size_t plen = strlen(path);
    if (plen >= sizeof e.FullPathName) plen = sizeof e.FullPathName - 1;
    memcpy(e.FullPathName, path, plen);
    e.FullPathName[plen] = '\0';
    const char *sl = strrchr(e.FullPathName, '\\');
    e.OffsetToFileName = sl ? (USHORT)((sl - e.FullPathName) + 1) : 0;
}

NTSTATUS system_module_info(void *buf, ULONG len, ULONG *ret)
{
    const ULONG hdr = (ULONG)offsetof(RTL_PROCESS_MODULES_, Modules);
    const ULONG count = (ULONG)(sizeof k_sys_modules / sizeof k_sys_modules[0]);
    const ULONG needed = hdr + count * (ULONG)sizeof(RTL_PROCESS_MODULE_INFO_);
    if (ret && !tt_poke_copy(ret, &needed, sizeof needed)) return STATUS_ACCESS_VIOLATION;
    if (buf && len >= hdr) {
        if (!tt_poke_zero(buf, hdr) || !tt_poke_copy(buf, &count, sizeof count)) return STATUS_ACCESS_VIOLATION;
        ULONG fit = (len - hdr) / (ULONG)sizeof(RTL_PROCESS_MODULE_INFO_);
        if (fit > count) fit = count;
        const bool show_bases = tt_privilege_enabled(20 /* SeDebugPrivilege */);
        uintptr_t base = TT_64 ? (uintptr_t)0xFFFFF80040000000ULL : (uintptr_t)0x80400000u;
        for (ULONG i = 0; i < fit; i++) {
            RTL_PROCESS_MODULE_INFO_ e;
            fill_kmod_entry(e, i, show_bases ? base : 0);
            if (!tt_poke_copy((uint8_t *)buf + hdr + i * (ULONG)sizeof e, &e, sizeof e)) return STATUS_ACCESS_VIOLATION;
            base += KMOD_STEP;
        }
    }
    if (!buf || len < needed) return ST_INFO_LENGTH_MISMATCH;
    return ST_SUCCESS;
}

/* CheckSum in the header of the module's file, 0: no file */
ULONG kmod_checksum(const char *sysroot_path)
{
    if (!tt_prefix || strncasecmp(sysroot_path, "\\SystemRoot\\", 12) != 0) return 0;
    char rel[300];
    int n = snprintf(rel, sizeof rel, "drive_c/windows/%s", sysroot_path + 12);
    if (n <= 0 || n >= (int)sizeof rel) return 0;
    for (int i = 0; i < n; i++) if (rel[i] == '\\') rel[i] = '/';
    tt::Malloc<char> upath((char *)malloc(4096));
    if (!upath || !*tt_prefix_path(upath.get(), 4096, nullptr, rel)) return 0;
    int fd = tt_open_regular_ro(upath.get());
    if (fd < 0) return 0;
    uint8_t hdr[0x400];
    ssize_t r;
    do { r = pread(fd, hdr, sizeof hdr, 0); } while (r < 0 && errno == EINTR);
    close(fd);
    tt_pe_view pv;
    return r > 0 && tt_pe_parse(hdr, (size_t)r, &pv, false) ? pv.checksum : 0;
}

NTSTATUS system_module_info_ex(void *buf, ULONG len, ULONG *ret)
{
    const ULONG count = (ULONG)(sizeof k_sys_modules / sizeof k_sys_modules[0]);
    const ULONG needed = count * (ULONG)sizeof(RTL_PROCESS_MODULE_INFO_EX_) + (ULONG)sizeof(USHORT);
    if (ret && !tt_poke_copy(ret, &needed, sizeof needed)) return STATUS_ACCESS_VIOLATION;
    if (!buf || len < needed) {
#if TT_64
        if (buf && len >= sizeof(USHORT)) { USHORT term = 0; if (!tt_poke_copy(buf, &term, sizeof term)) return STATUS_ACCESS_VIOLATION; }
#endif
        return ST_INFO_LENGTH_MISMATCH;
    }
    const bool show_bases = tt_privilege_enabled(20 /* SeDebugPrivilege */);
    uintptr_t base = TT_64 ? (uintptr_t)0xFFFFF80040000000ULL : (uintptr_t)0x80400000u;
    for (ULONG i = 0; i < count; i++) {
        RTL_PROCESS_MODULE_INFO_EX_ ex = {};
        ex.NextOffset = (USHORT)sizeof(RTL_PROCESS_MODULE_INFO_EX_);
        fill_kmod_entry(ex.BaseInfo, i, show_bases ? base : 0);
        ex.ImageChecksum = kmod_checksum(k_sys_modules[i].path);   /* TimeDateStamp and DefaultBase: 0 on Windows (recorded), with SeDebugPrivilege too */
        if (!tt_poke_copy((uint8_t *)buf + i * (ULONG)sizeof ex, &ex, sizeof ex)) return STATUS_ACCESS_VIOLATION;
        base += KMOD_STEP;
    }
    USHORT term = 0;
    if (!tt_poke_copy((uint8_t *)buf + count * (ULONG)sizeof(RTL_PROCESS_MODULE_INFO_EX_), &term, sizeof term)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* SYSTEM_PROCESS_ID_INFORMATION { HANDLE ProcessId; UNICODE_STRING ImageName; } with the caller's buffer */
NTSTATUS process_id_info(void *buf, ULONG len, ULONG *ret, bool probe_guest)
{
    struct PII { HANDLE ProcessId; UNICODE_STRING ImageName; };
    ULONG sz = sizeof(PII);
#if !TT_64
    /* WoW64 whNtQuerySystemInformation(88) ignores SystemInformationLength and always thunks a 12-byte
     * 32-bit SYSTEM_PROCESS_ID_INFORMATION to 64-bit before calling the kernel (Win11 26100). */
    if (!buf) return (NTSTATUS)0xC0000005u;
    NTSTATUS pst0 = 0;
    if (probe_guest && !tt_probe_read_range(buf, sizeof(PII), &pst0)) return pst0;
#else
    (void)probe_guest;
    if (len != sizeof(PII) || !buf) {
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        return ST_INFO_LENGTH_MISMATCH;
    }
#endif
    PII pi{};
    if (!tt_peek_copy(&pi, buf, sizeof pi)) return STATUS_ACCESS_VIOLATION;
    if (pi.ImageName.Length != 0) return ST_INVALID_PARAMETER;
    DWORD pid = tt_linux_id((DWORD)(ULONG_PTR)pi.ProcessId);
    if (tt_system_process(pid)) {   /* System has no image file: success, empty name, MaximumLength/Buffer preserved */
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    std::u16string img;
    if (WCHAR *w = tt_process_image_path(pid)) {
        img = (const char16_t *)w;
        free(w);
    } else if (pid != (DWORD)getpid()) {
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        return ST_INVALID_CID;
    }
    img = nt_image_name(img);
    USHORT need = (USHORT)(img.size() * 2 + 2);
    if (pi.ImageName.MaximumLength < need) {
#if TT_64   /* (the WoW64 thunk copies the structure back only on success: MaximumLength stays the caller's) */
        pi.ImageName.MaximumLength = need;
        if (!tt_poke_copy(buf, &pi, sizeof pi)) return STATUS_ACCESS_VIOLATION;
#endif
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        return ST_INFO_LENGTH_MISMATCH;
    }
    NTSTATUS pst = 0;
#if TT_64
    /* Win11 26100 x64 updates Length, MaximumLength (= Length + 2), and *ret before copying to Buffer,
     * so even a faulting Buffer leaves them set. */
    pi.ImageName.Length = (USHORT)(need - 2);
    pi.ImageName.MaximumLength = need;
    if (!tt_poke_copy(buf, &pi, sizeof pi)) return STATUS_ACCESS_VIOLATION;
    if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
    if (!tt_probe_write_range(pi.ImageName.Buffer, need, &pst)) return pst;
    if (!tt_poke_copy(pi.ImageName.Buffer, img.c_str(), need)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
#else
    if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
    if (!tt_probe_write_range(pi.ImageName.Buffer, need, &pst)) return pst;
    if (!tt_poke_copy(pi.ImageName.Buffer, img.c_str(), need)) return STATUS_ACCESS_VIOLATION;
    pi.ImageName.Length = (USHORT)(need - 2);
    pi.ImageName.MaximumLength = need;
    if (probe_guest && !tt_probe_write_range(buf, sizeof pi, &pst)) return pst;
    if (!tt_poke_copy(buf, &pi, sizeof pi)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
#endif
}

/* SYSTEM_BOOT_ENVIRONMENT_INFORMATION { GUID BootIdentifier; FIRMWARE_TYPE FirmwareType; ULONGLONG BootFlags; } */
NTSTATUS boot_environment(void *buf, ULONG len, ULONG *ret)
{
    /* SYSTEM_BOOT_ENVIRONMENT_INFORMATION (32 bytes): x64 takes it up to FirmwareType (20 bytes) and writes what fits;
     * WoW64 wants all of it (Win11 26100) */
    const ULONG min = TT_64 ? 20 : 32, n = len < 32 ? len : 32;
    if (ret) { ULONG rlen = len < min ? 32u : n; if (!tt_poke_copy(ret, &rlen, sizeof rlen)) return STATUS_ACCESS_VIOLATION; }
    if (len < min) return ST_INFO_LENGTH_MISMATCH;
    uint8_t b[32] = {};
    std::string id;
    if (read_line("/proc/sys/kernel/random/boot_id", id)) {   /* 8-4-4-4-12 hex, like a GUID */
        uint8_t g[16];
        if (tt_guid_parse_a(id.c_str(), strcspn(id.c_str(), "\r\n"), &g, TT_GUID_BARE_ONLY))
            memcpy(b, g, 16);
    }
    tt_wr32_le(b + 16, tt_efi_is_uefi() ? 2u /* FirmwareTypeUefi */ : 1u /* FirmwareTypeBios */);
    if (!tt_poke_copy(buf, b, n)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
/* SYSTEM_SECUREBOOT_INFORMATION { BOOLEAN SecureBootEnabled, SecureBootCapable; } */
NTSTATUS secure_boot(void *buf, ULONG len, ULONG *ret)
{
    if (ret) { ULONG rlen = 2u; if (!tt_poke_copy(ret, &rlen, sizeof rlen)) return STATUS_ACCESS_VIOLATION; }
    if (len < 2 || !buf) return ST_INFO_LENGTH_MISMATCH;
    if (!tt_efi_is_uefi()) return ST_INVALID_INFO_CLASS;   /* BIOS machines do not know the class */
    uint8_t b[2] = { (uint8_t)tt_efi_secureboot_enabled(), 1 };
    if (!tt_poke_copy(buf, b, sizeof b)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* SYSTEM_FIRMWARE_TABLE_INFORMATION { ULONG ProviderSignature, Action, TableID, TableBufferLength; UCHAR TableBuffer[]; } */
NTSTATUS firmware_table(void *buf, ULONG len, ULONG *ret)
{
    if (len < 16 || !buf) { if (ret) { ULONG rlen = 16u; if (!tt_poke_copy(ret, &rlen, sizeof rlen)) return STATUS_ACCESS_VIOLATION; } return ST_INFO_LENGTH_MISMATCH; }
    uint8_t hdr[16] = {};
    if (!tt_peek_copy(hdr, buf, sizeof hdr)) return STATUS_ACCESS_VIOLATION;
    uint8_t *hb = (uint8_t *)buf;
    ULONG provider = tt_rd32_le(hdr), action = tt_rd32_le(hdr + 4), id = tt_rd32_le(hdr + 8), room = len - 16;
    if (provider != 0x41435049u /* ACPI */ && provider != 0x4649524Du /* FIRM */ && provider != 0x52534D42u /* RSMB */) {
        if (ret) { ULONG z = 0; if (!tt_poke_copy(ret, &z, sizeof z)) return STATUS_ACCESS_VIOLATION; }
        return ST_NOT_IMPLEMENTED;
    }
    KeepLastError keep;
    UINT n;
    if (action == 0) { API(enumt, "kernel32", EnumSystemFirmwareTables, UINT (WINAPI *EnumSystemFirmwareTables_t)(DWORD, void *, DWORD)); tt_set_last_error(0); n = enumt(provider, hb + 16, room); }
    else if (action == 1) { API(gett, "kernel32", GetSystemFirmwareTable, UINT (WINAPI *GetSystemFirmwareTable_t)(DWORD, DWORD, void *, DWORD)); tt_set_last_error(0); n = gett(provider, id, hb + 16, room); }
    else return ST_INVALID_PARAMETER;
    if (!n) {
        DWORD err = tt_get_last_error();
        if (!err) {
            ULONG z = 0;
            if (!tt_poke_copy(hb + 12, &z, sizeof z)) return STATUS_ACCESS_VIOLATION;
            if (ret) { ULONG rlen = 16u; if (!tt_poke_copy(ret, &rlen, sizeof rlen)) return STATUS_ACCESS_VIOLATION; }
            return ST_SUCCESS;
        }
        if (ret) { ULONG z = 0; if (!tt_poke_copy(ret, &z, sizeof z)) return STATUS_ACCESS_VIOLATION; }
        if (err == 1168 /* ERROR_NOT_FOUND */) return (NTSTATUS)0xC0000225; /* STATUS_NOT_FOUND */
        if (err == 5 /* ERROR_ACCESS_DENIED */) return (NTSTATUS)0xC0000022; /* STATUS_ACCESS_DENIED */
        return ST_NOT_IMPLEMENTED;
    }
    ULONG nv = n;
    if (!tt_poke_copy(hb + 12, &nv, sizeof nv)) return STATUS_ACCESS_VIOLATION;
    if (ret) { ULONG rlen = 16u + n; if (!tt_poke_copy(ret, &rlen, sizeof rlen)) return STATUS_ACCESS_VIOLATION; }
    return n > room ? ST_BUFFER_TOO_SMALL : ST_SUCCESS;
}

/* a process handle the caller may query (NtQuerySystemInformationEx's process-scoped classes): the current-process
 * pseudo handle, or a handle granted PROCESS_QUERY_INFORMATION or PROCESS_QUERY_LIMITED_INFORMATION (0x1400), as
 * Windows' ObReferenceObjectByHandle(PROCESS_QUERY_LIMITED_INFORMATION); token pseudo handles are a type mismatch */
NTSTATUS process_handle_nt(HANDLE h)
{
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x1400)) return ST_ACCESS_DENIED;
    return ST_SUCCESS;
}
/* a process handle checked against required access rights; *is_self: true for self pseudo-handle or real handle to current process */
NTSTATUS process_handle_rights(HANDLE h, DWORD want, bool *is_self)
{
    if (is_self) *is_self = false;
    if (h == (HANDLE)(LONG_PTR)-1) { if (is_self) *is_self = true; return ST_SUCCESS; }
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, r, &rights)) return st;
    if (!tt_rights_any(rights, want)) return ST_ACCESS_DENIED;
    if (is_self) *is_self = tt_process_is_self(r.get());
    return ST_SUCCESS;
}

/* the logical-processor view of the CPU sets: one record per logical processor */
struct cpu_rec { BYTE core, llc, node, eff; };
std::vector<cpu_rec> cpu_records(void)
{
    API(glpiex, "kernel32", GetLogicalProcessorInformationEx, BOOL (WINAPI *GetLogicalProcessorInformationEx_t)(int, void *, DWORD *));
    KeepLastError keep;
    DWORD len = 0;
    glpiex(0xFFFF, NULL, &len);
    std::vector<uint8_t> buf(len);
    int n = tt_ncpus();
    std::vector<cpu_rec> r((size_t)n, cpu_rec{ 0, 0, 0, 0 });
    for (int i = 0; i < n; i++) r[i].core = r[i].llc = (BYTE)i;
    if (!len || !glpiex(0xFFFF, buf.data(), &len)) return r;
    std::vector<int> best_level((size_t)n, 0);   /* of each processor (bug: the best of all: low power E cores without an L3 shared none, though they have one L2) */
    for (DWORD o = 0; o + 8 <= len;) {
        DWORD rel = *(DWORD *)&buf[o], size = *(DWORD *)&buf[o + 4];
        if (!size) break;
        if (rel == 0 || rel == 1) {
            uint64_t m = *(ULONG_PTR *)&buf[o + 32];
            if (m) {
                BYTE low = (BYTE)__builtin_ctzll(m);
                for (int i = 0; i < n && i < 64; i++) if (m >> i & 1) {   /* masks have 64 bits */
                    if (rel == 0) { r[i].core = low; r[i].eff = buf[o + 9]; }
                    else r[i].node = (BYTE)*(DWORD *)&buf[o + 8];
                }
            }
        } else if (rel == 2) {
            int level = buf[o + 8]; DWORD type = *(DWORD *)&buf[o + 16];
            uint64_t m = *(ULONG_PTR *)&buf[o + 40];
            if (type != 1 /* not an instruction cache */ && m) {
                BYTE low = (BYTE)__builtin_ctzll(m);
                for (int i = 0; i < n && i < 64; i++) if ((m >> i & 1) && level >= best_level[i]) { best_level[i] = level; r[i].llc = low; }
            }
        }
        o += size;
    }
    return r;
}
NTSTATUS cpu_set_info(HANDLE process, void *buf, ULONG len, ULONG *ret)
{
    if (process) if (NTSTATUS st = process_handle_nt(process)) return st;
    std::vector<cpu_rec> r = cpu_records();
    ULONG need = (ULONG)r.size() * 32;
    if (ret && !tt_poke_copy(ret, &need, sizeof need)) return STATUS_ACCESS_VIOLATION;
    if (len < need || !buf) return ST_BUFFER_TOO_SMALL;
    uint8_t *dst = (uint8_t *)buf;
    for (size_t i = 0; i < r.size(); i++, dst += 32) {
        uint8_t rec[32] = {};
        tt_wr32_le(rec, 32u); tt_wr32_le(rec + 4, 0u);           /* Size, CpuSetInformation */
        tt_wr32_le(rec + 8, 0x100u + (DWORD)i);                  /* Id */
        rec[14] = (BYTE)i; rec[15] = r[i].core; rec[16] = r[i].llc; rec[17] = r[i].node; rec[18] = r[i].eff;
        /* SchedulingClass (rec + 20) stays 0: how Windows ranks favoured cores there is not recorded */
        if (!tt_poke_copy(dst, rec, sizeof rec)) return STATUS_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
/* SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES_INFORMATION entries: Machine | KernelMode 16 | UserMode 17
 * | Native 18 | Process 19 | WoW64Container 20, ended by a zero entry */
NTSTATUS supported_architectures(HANDLE process, void *buf, ULONG len, ULONG *ret)
{
    /* no handle: the system's list, no entry marked as a process's (bug: STATUS_INVALID_HANDLE, and callers that
     * do not check walked their uninitialised buffer) */
    if (process) if (NTSTATUS st = process_handle_nt(process)) return st;
    bool self64 = TT_64;   /* other processes of the prefix: 64-bit unless we know better */
    if (process && process != (HANDLE)(LONG_PTR)-1) {
        int r = ::tt_process_is_32bit(process);
        if (r >= 0) self64 = !r;
    }
    ULONG in64 = process && self64 ? 1u << 19 : 0, in32 = process && !self64 ? 1u << 19 : 0;
    ULONG e[3] = { 0x8664u | 1u << 16 | 1u << 17 | 1u << 18 | in64, 0x14Cu | 1u << 17 | 1u << 20 | in32, 0 };
    ULONG need = sizeof e;
    if (ret && !tt_poke_copy(ret, &need, sizeof need)) return STATUS_ACCESS_VIOLATION;
    if (len < sizeof e || !buf) return ST_BUFFER_TOO_SMALL;
    if (!tt_poke_copy(buf, e, sizeof e)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

} // namespace

/* physical memory and commit, one definition for every API that reports them (SystemBasicInformation,
 * SystemPerformanceInformation, KUSER_SHARED_DATA, GlobalMemoryStatusEx, GetPerformanceInfo, PDH, WMI, NUMA, memory
 * resource notifications): MemTotal, MemAvailable as what is free (Windows' available = free + standby), the charge
 * Committed_AS against a limit of RAM + swap. Bug: GlobalMemoryStatusEx, SystemBasicInformation and WMI read sysinfo
 * (WMI's free memory: MemFree without the cache) next to GetPerformanceInfo's meminfo. Games poll GlobalMemoryStatusEx
 * every frame: the file stays open and is read into a stack buffer (the kernel builds all of it on every read from the
 * start), no stdio. */
void tt_mem_snapshot(tt_mem *m)
{
    static constexpr std::string_view names[] = { "MemTotal:", "MemAvailable:", "Buffers:", "Cached:", "SwapTotal:", "SwapFree:",
        "SReclaimable:", "SUnreclaim:", "Committed_AS:" };
    enum { TOTAL, AVAIL, BUFFERS, CACHED, SWAP, SWAPFREE, SRECL, SUNRECL, COMMIT, N };
    alignas(8) static uint64_t file;
    long long v[N];
    tt_proc_numbers(tt_proc_kept_fd(&file, meminfo_path()), names, N, v);
    auto kb = [&](int i) { return v[i] > 0 ? (unsigned long long)v[i] : 0ull; };
    struct sysinfo si;
    if (v[TOTAL] <= 0 || v[AVAIL] < 0) sysinfo(&si);
    m->total = v[TOTAL] > 0 ? kb(TOTAL) * 1024 : (unsigned long long)si.totalram * si.mem_unit;
    m->avail = v[AVAIL] >= 0 ? kb(AVAIL) * 1024 : (unsigned long long)(si.freeram + si.bufferram) * si.mem_unit;
    if (m->avail > m->total) m->avail = m->total;
    /* Linux' Committed_AS counts overcommitted private writable mappings Windows would not charge: on a swapless
     * machine with a browser open it reaches RAM and ullAvailPageFile became 0 next to gigabytes of ullAvailPhys.
     * What is left of the limit never stands below what is free (MemAvailable + free swap), so the charge never
     * exceeds the limit either (Windows' limit grows with the page file). */
    unsigned long long l = m->total / 1024 + kb(SWAP), c = kb(COMMIT), free_kb = m->avail / 1024 + kb(SWAPFREE);
    if (free_kb > l) free_kb = l;
    if (c > l - free_kb) c = l - free_kb;
    m->charge_kb = c; m->limit_kb = l;
    m->cache_kb = kb(CACHED) + kb(BUFFERS);
    m->paged_kb = kb(SRECL); m->nonpaged_kb = kb(SUNRECL);
}
/* NumberOfPhysicalPages: constant per boot (as on Windows), read once */
unsigned long long tt_phys_total(void)
{
    static unsigned long long total;   /* 0: not read yet */
    unsigned long long t = __atomic_load_n(&total, __ATOMIC_RELAXED);
    if (!t) { tt_mem m; tt_mem_snapshot(&m); t = m.total; __atomic_store_n(&total, t, __ATOMIC_RELAXED); }
    return t;
}

/* the commit charge and limit in kB for SystemPerformanceInformation, K32GetPerformanceInfo and PDH: tt_mem_snapshot's */
void tt_commit_kb(unsigned long long *charge, unsigned long long *limit)
{
    tt_mem m; tt_mem_snapshot(&m);
    if (charge) *charge = m.charge_kb;
    if (limit) *limit = m.limit_kb;
}

extern WINAPI ULONG tt_numa_highest(void);   /* kernel32_sysinfo.cpp */
extern ULONGLONG tt_numa_mask(ULONG node), tt_numa_avail(ULONG node);
/* SYSTEM_NUMA_INFORMATION { ULONG HighestNodeNumber, Reserved; GROUP_AFFINITY or ULONGLONG per node }: the processors (55)
 * and the free memory (60) of the nodes GetNumaHighestNodeNumber and GetLogicalProcessorInformationEx know. As many nodes as fit are written
 * (only the highest node number below their size), the length returned says how far. */
static NTSTATUS numa_info(bool memory, void *buf, ULONG len, ULONG *ret)
{
    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_range(ret, sizeof *ret, &pst)) return pst;
    ULONG zero = 0;
    if (len < sizeof(ULONG)) {
        if ((TT_64 || memory) && ret) { ULONG min_sz = (ULONG)sizeof(ULONG); if (!tt_poke_copy(ret, &min_sz, sizeof min_sz)) return STATUS_ACCESS_VIOLATION; }
        return ST_INFO_LENGTH_MISMATCH;
    }
    if (ret && !tt_poke_copy(ret, &zero, sizeof zero)) return STATUS_ACCESS_VIOLATION;
    struct ga_t { ULONG_PTR mask; WORD group, reserved[3]; };
    static_assert(sizeof(ga_t) == (TT_64 ? 16 : 12), "GROUP_AFFINITY ABI size");
    const ULONG entry = memory ? 8u : (ULONG)sizeof(ga_t), highest = tt_numa_highest();
    const ULONG fit = len < 8 ? 0 : std::min((len - 8) / (memory ? 8u : 16u /* sizeof(GROUP_AFFINITY64), on x86 too */), highest + 1);
    ULONG n = fit ? 8u + fit * entry : (ULONG)sizeof(ULONG);
    if (!tt_probe_write_range(buf, n, &pst)) return pst;
    if (!tt_poke_copy(buf, &highest, sizeof highest)) return STATUS_ACCESS_VIOLATION;
    for (ULONG i = 0; i < fit; i++) {
        const ga_t ga = { memory ? 0 : (ULONG_PTR)tt_numa_mask(i), 0, {} };
        const ULONGLONG avail = memory ? tt_numa_avail(i) : 0;
        if (!tt_poke_copy((char *)buf + 8 + i * entry, memory ? (const void *)&avail : (const void *)&ga, entry)) return STATUS_ACCESS_VIOLATION;
    }
    if (ret && !tt_poke_copy(ret, &n, sizeof n)) return STATUS_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* SystemProcessorIdleCycleTimeInformation (83): one ULONGLONG per logical processor in group 0 */
static NTSTATUS proc_idle_cycle_time(void *buf, ULONG len, ULONG *ret)
{
    int n = tt_ncpus();
    if (n < 1) n = 1;
    ULONG need = (ULONG)n * (ULONG)sizeof(uint64_t);
    if (ret && !tt_poke_copy(ret, &need, sizeof need)) return STATUS_ACCESS_VIOLATION;
    if (len < need || !buf) return (NTSTATUS)0xC0000023u;   /* STATUS_BUFFER_TOO_SMALL */
    std::vector<tt_cpu_time> c((size_t)n);
    tt_cpu_times(c.data(), n);
    for (int i = 0; i < n; i++) {
        uint64_t cyc = c[(size_t)i].idle * 1000ull;
        if (!tt_poke_copy((uint8_t *)buf + (size_t)i * sizeof(uint64_t), &cyc, sizeof cyc)) return STATUS_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

/* the classes ntdll.cpp's NtQuerySystemInformation does not handle itself */
NTSTATUS tt_sysinfo_more(int cls, void *buf, ULONG len, ULONG *ret, bool probe_guest = true)
{
    if (probe_guest) {
        NTSTATUS pst = 0;
        if (ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return pst;
        if (len && !tt_probe_write_range(buf, len, &pst)) return pst;
    } else if (len && !buf) {
        return (NTSTATUS)0xC0000005u;
    }
    switch (cls) {
    case 1: return processor_info(buf, len, ret, TT_64 ? 9 : 0);
    case 63: return processor_info(buf, len, ret, 0);
    case 2: return performance_info(buf, len, ret);
    case 11: return system_module_info(buf, len, ret);
    case 21: {   /* SystemFileCacheInformation: SYSTEM_CACHE_INFORMATION (64B x64, 36B i386) */
        struct SYS_CACHE_INFO_ {
            SIZE_T CurrentSize, PeakSize;
            ULONG PageFaultCount;
            SIZE_T MinimumWorkingSet, MaximumWorkingSet;
            SIZE_T CurrentSizeIncludingTransitionInPages, PeakSizeIncludingTransitionInPages;
            ULONG TransitionRePurposeCount, Flags;
        };
        static_assert(sizeof(SYS_CACHE_INFO_) == (TT_64 ? 64 : 36), "SYSTEM_CACHE_INFORMATION");
        ULONG sz = sizeof(SYS_CACHE_INFO_);
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        tt_mem m; tt_mem_snapshot(&m);
        SYS_CACHE_INFO_ o = {};
        o.CurrentSize = (SIZE_T)(m.cache_kb * 1024ull);
        o.PeakSize = o.CurrentSize;
        o.CurrentSizeIncludingTransitionInPages = (SIZE_T)(m.cache_kb / 4ull);
        o.PeakSizeIncludingTransitionInPages = o.CurrentSizeIncludingTransitionInPages;
        return tt_poke_copy(buf, &o, sizeof o) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 23: {   /* SystemInterruptInformation: 24 bytes per logical processor */
        ULONG sz = 24u * (ULONG)tt_ncpus();
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        return tt_poke_zero(buf, sz) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 28: {   /* SYSTEM_TIME_ADJUSTMENT_QUERY { ULONG TimeAdjustment, TimeIncrement; BOOLEAN Enable; } */
        ULONG sz = 12;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len != 12) return ST_INFO_LENGTH_MISMATCH;
        extern void tt_get_system_time_adjustment_state(DWORD *adj, BOOL *disabled);
        DWORD adj = 156250u;
        BOOL dis = TRUE;
        tt_get_system_time_adjustment_state(&adj, &dis);
        ULONG o[3] = { adj, 156250u, dis ? 1u : 0u };
        return tt_poke_copy(buf, o, sizeof o) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 37: {   /* SystemRegistryQuotaInformation: SYSTEM_REGISTRY_QUOTA_INFORMATION (16B x64, 12B i386) */
        struct SYS_REG_QUOTA_ { ULONG RegistryQuotaAllowed, RegistryQuotaUsed; void *Reserved1; };
        static_assert(sizeof(SYS_REG_QUOTA_) == (TT_64 ? 16 : 12), "SYSTEM_REGISTRY_QUOTA_INFORMATION");
        ULONG sz = sizeof(SYS_REG_QUOTA_);
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        SYS_REG_QUOTA_ o = { 0x40000000u, 0x00100000u, nullptr };
        return tt_poke_copy(buf, &o, sizeof o) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 55: return numa_info(false, buf, len, ret);
    case 58: {   /* SystemRecommendedSharedDataAlignment: cache line size (64 on x86/x64) */
        ULONG sz = 4, val = 64;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        return tt_poke_copy(buf, &val, sizeof val) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 60: return numa_info(true, buf, len, ret);
    case 62: {
        if (!probe_guest) {
            extern NTSTATUS tt_nt_query_system_info_internal(int cls, void *buf, ULONG len, ULONG *ret);
            return tt_nt_query_system_info_internal(0, buf, len, ret);
        }
        API(q, "ntdll", NtQuerySystemInformation, NTSTATUS (WINAPI *NtQuerySystemInformation_t)(int, void *, ULONG, ULONG *));
        return q(0, buf, len, ret);
    }
    case 73: {
        API(glpi, "kernel32", GetLogicalProcessorInformation, BOOL (WINAPI *GetLogicalProcessorInformation_t)(void *, DWORD *));
        KeepLastError keep;
        DWORD n = len;
        BOOL ok = glpi(len ? buf : NULL, &n);
        if (ret && !tt_poke_copy(ret, &n, sizeof n)) return STATUS_ACCESS_VIOLATION;
        if (!ok && buf && len >= 32u && !tt_poke_zero(buf, len < n ? len : n)) return STATUS_ACCESS_VIOLATION;
        return ok ? ST_SUCCESS : ST_INFO_LENGTH_MISMATCH;
    }
    case 76: return firmware_table(buf, len, ret);
    case 77: return system_module_info_ex(buf, len, ret);
    case 83: return proc_idle_cycle_time(buf, len, ret);
    case 88: return process_id_info(buf, len, ret, probe_guest);
    case 90: return boot_environment(buf, len, ret);
    case 105: {   /* SystemProcessorBrandString: 48-byte CPUID brand string + NUL (49 bytes), 4-byte aligned buffer */
        if (buf && ((uintptr_t)buf & 3u)) return (NTSTATUS)0x80000002u /* STATUS_DATATYPE_MISALIGNMENT */;
        ULONG sz = 49;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        char brand[49] = {};
        unsigned int max_ext = 0, b_reg = 0, c_reg = 0, d_reg = 0;
        if (__get_cpuid(0x80000000u, &max_ext, &b_reg, &c_reg, &d_reg) && max_ext >= 0x80000004u) {
            unsigned int regs[12] = {};
            for (unsigned int i = 0; i < 3; i++)
                __get_cpuid(0x80000002u + i, &regs[i * 4 + 0], &regs[i * 4 + 1], &regs[i * 4 + 2], &regs[i * 4 + 3]);
            memcpy(brand, regs, 48);
        }
        brand[48] = '\0';
        return tt_poke_copy(buf, brand, 49) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 140: {   /* SystemBootLogoInformation: SYSTEM_BOOT_LOGO_INFORMATION header + bitmap payload */
        if (!TT_64) return ST_INVALID_INFO_CLASS;
        ULONG sz = 136;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < sz || !buf) return ST_BUFFER_TOO_SMALL;
        return tt_poke_zero(buf, sz) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 145: return secure_boot(buf, len, ret);
    case 149: {   /* SystemKernelDebuggerInformationEx: BOOLEAN DebuggerAllowed, DebuggerEnabled, DebuggerPresent */
        ULONG sz = 3;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < 3 || !buf) return ST_INFO_LENGTH_MISMATCH;
        BYTE z[3] = { 0, 0, 0 };
        return tt_poke_copy(buf, z, sizeof z) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 154: {   /* SystemProcessorFeaturesInformation: 32-byte SYSTEM_PROCESSOR_FEATURES_INFORMATION */
        ULONG sz = 32;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len != sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        uint64_t out[4] = { (uint64_t)cpu_feature_bits(nullptr, nullptr, nullptr), 0, 0, 0 };
        return tt_poke_copy(buf, out, sizeof out) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 159: {   /* SystemHypervisorDetailInformation: 7 x HV_DETAILS (112 bytes); bare-metal Windows without Hyper-V returns STATUS_NOT_IMPLEMENTED */
        if (!TT_64) return ST_INVALID_INFO_CLASS;
        if (len != 112) {
            if (ret) { ULONG zero = 0; if (!tt_poke_copy(ret, &zero, sizeof zero)) return STATUS_ACCESS_VIOLATION; }
            return (NTSTATUS)0xC00000F0u;   /* STATUS_INVALID_PARAMETER_2 */
        }
        if (ret) { ULONG zero = 0; if (!tt_poke_copy(ret, &zero, sizeof zero)) return STATUS_ACCESS_VIOLATION; }
        return ST_NOT_IMPLEMENTED;
    }
    case 163: {   /* SystemKernelDebuggerFlags: UCHAR */
        ULONG sz = 1;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < 1 || !buf) return ST_INFO_LENGTH_MISMATCH;
        BYTE z = 0;
        return tt_poke_copy(buf, &z, sizeof z) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 164: {   /* SystemCodeIntegrityPolicyInformation: 32-byte SYSTEM_CODEINTEGRITYPOLICY_INFORMATION */
        ULONG sz = 32;
        if (len != sz) { if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION; return ST_INFO_LENGTH_MISMATCH; }
        if (!buf) return (NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        if (!tt_poke_zero(buf, sz)) return STATUS_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 165: {   /* SystemIsolatedUserModeInformation: 16-byte SYSTEM_ISOLATED_USER_MODE_INFORMATION (VBS/HVCI disabled) */
        if (!TT_64) return ST_INVALID_INFO_CLASS;
        ULONG sz = 16;
        if (len != sz) { if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION; return ST_INFO_LENGTH_MISMATCH; }
        if (!buf) return (NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        if ((uintptr_t)buf & 7u) return (NTSTATUS)0x80000002u /* STATUS_DATATYPE_MISALIGNMENT */;
        if (!tt_poke_zero(buf, sz)) return STATUS_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 202: {   /* SystemDmaGuardPolicyInformation: 1-byte BOOLEAN DmaGuardPolicyEnabled */
        if (!TT_64) return ST_INVALID_INFO_CLASS;
        ULONG sz = 1;
        if (len != sz) { if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION; return ST_INFO_LENGTH_MISMATCH; }
        if (!buf) return (NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        if (!tt_poke_zero(buf, sz)) return STATUS_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 206: {   /* SystemLeapSecondInformation: 8-byte SYSTEM_LEAP_SECOND_INFORMATION { BOOLEAN Enabled; ULONG Flags; } */
        ULONG sz = 8;
        if (len != sz) { if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION; return ST_INFO_LENGTH_MISMATCH; }
        if (!buf) return (NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        BYTE out[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };   /* Win10 1809+ / Win11 26100: leap second support enabled by default */
        if (!tt_poke_copy(buf, out, sizeof out)) return STATUS_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 250: {   /* SystemProcessorFeaturesBitMapInformation: 16-byte bitmap for features 64..191 */
        if (!TT_64) return ST_INVALID_INFO_CLASS;
        ULONG sz = 16;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len != sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        uint64_t bits[2] = { 0, 0 };
        API(pfp, "ntdll", RtlIsProcessorFeaturePresent, BOOLEAN (WINAPI *RtlIsProcessorFeaturePresent_t)(UINT));
        if (pfp) {
            for (UINT i = 0; i < 128; i++)
                if (pfp(i + 64u)) bits[i / 64] |= 1ull << (i % 64);
        }
        return tt_poke_copy(buf, bits, sizeof bits) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    /* (classes 53 and 148, the other process lists, come here: they would have to list tt_visible_processes, as class 5) */
    default:
        if (tt_debug) TT_TRACE("NtQuerySystemInformation: unsupported class %d (len %u)\n", cls, (unsigned)len);
        return ST_INVALID_INFO_CLASS;
    }
}

static WINAPI __attribute__((noinline)) NTSTATUS proc_idle_cycle_time_ms(void *buf, ULONG len, ULONG *ret)
{
    return proc_idle_cycle_time(buf, len, ret);
}
static WINAPI __attribute__((noinline)) NTSTATUS cpu_set_info_ms(HANDLE proc, void *buf, ULONG len, ULONG *ret)
{
    return cpu_set_info(proc, buf, len, ret);
}
static WINAPI __attribute__((noinline)) NTSTATUS supported_architectures_ms(HANDLE proc, void *buf, ULONG len, ULONG *ret)
{
    return supported_architectures(proc, buf, len, ret);
}

static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_NtQuerySystemInformationEx(int cls, void *query, ULONG qlen, void *buf, ULONG len, ULONG *ret)
{
    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return pst;
    if (len && !tt_probe_write_range(buf, len, &pst)) return pst;
#if TT_64
    if (!query || qlen == 0) return ST_INVALID_PARAMETER;
#endif
    if (query && qlen && !tt_probe_read_range(query, qlen, &pst)) return pst;
#if !TT_64
    /* Win11 26100 WoW64 (wow64.dll!whNtQuerySystemInformationEx) only thunks a fixed set of classes;
     * every other class fails STATUS_INVALID_INFO_CLASS before checking InputBuffer. */
    switch (cls) {
    case 164:
        if (ret) { ULONG zero = 0; if (!tt_poke_copy(ret, &zero, sizeof zero)) return STATUS_ACCESS_VIOLATION; }
        return ST_INVALID_INFO_CLASS;
    case 8: case 61: case 141: case 210:
        if (!query || qlen == 0) {
            if (ret) { ULONG zero = 0; if (!tt_poke_copy(ret, &zero, sizeof zero)) return STATUS_ACCESS_VIOLATION; }
            return ST_INVALID_PARAMETER;
        }
        break;
    case 42:
        if (!query || qlen == 0) {
            if (len == 0) {
                if (ret) { ULONG zero = 0; if (!tt_poke_copy(ret, &zero, sizeof zero)) return STATUS_ACCESS_VIOLATION; }
                return ST_INVALID_PARAMETER;
            }
            return (NTSTATUS)0xC0000017u;   /* STATUS_NO_MEMORY */
        }
        break;
    case 211:
        if (!query || qlen == 0) {
            if (ret) { ULONG r = 4; if (!tt_poke_copy(ret, &r, sizeof r)) return STATUS_ACCESS_VIOLATION; }
            return ST_INVALID_PARAMETER;
        }
        break;
    case 23: case 73: case 83: case 100: case 107: case 108:
    case 175: case 181: case 230: case 231: case 254:
        break;
    default:
        return ST_INVALID_INFO_CLASS;
    }
#endif
    /* Win11 26100 ntoskrnl!NtQuerySystemInformationEx rejects NULL/0 InputBuffer for all classes. */
    if (!query || qlen == 0) return ST_INVALID_PARAMETER;
    switch (cls) {
    case 83: {   /* SystemProcessorIdleCycleTimeInformation: query = USHORT group (only group 0) */
        if (qlen != sizeof(USHORT)) return ST_INVALID_PARAMETER;
        USHORT grp = 0;
        if (!tt_peek_copy(&grp, query, sizeof grp)) return STATUS_ACCESS_VIOLATION;
        if (grp != 0) return ST_INVALID_PARAMETER;
        return proc_idle_cycle_time_ms(buf, len, ret);
    }
    case 107: {   /* SystemLogicalProcessorAndGroupInformation: query = LOGICAL_PROCESSOR_RELATIONSHIP */
        if (qlen < sizeof(DWORD)) return ST_INVALID_PARAMETER;
        int rel = 0;
        if (!tt_peek_copy(&rel, query, sizeof rel)) return STATUS_ACCESS_VIOLATION;
        auto glpiex = TT_BUILTIN_FN("kernel32", GetLogicalProcessorInformationEx, BOOL, int, void *, DWORD *);
        KeepLastError keep;
        DWORD n = len;
        if (glpiex(rel, len ? buf : NULL, &n)) {
            if (ret && !tt_poke_copy(ret, &n, sizeof n)) return STATUS_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
        if (tt_get_last_error() == ERROR_INVALID_PARAMETER) return ST_INVALID_PARAMETER;
        if (tt_get_last_error() == 31 /* ERROR_GEN_FAILURE: an unknown relationship */) n = 0;
        if (ret && !tt_poke_copy(ret, &n, sizeof n)) return STATUS_ACCESS_VIOLATION;
        return n ? ST_INFO_LENGTH_MISMATCH : (NTSTATUS)0xC0000001 /* STATUS_UNSUCCESSFUL */;
    }
    case 149: {   /* SystemKernelDebuggerInformationEx: 3 zero BOOLEANs */
        ULONG sz = 3;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        BYTE z[3] = { 0, 0, 0 };
        return tt_poke_copy(buf, z, sizeof z) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 163: {   /* SystemKernelDebuggerFlags: 1 zero UCHAR */
        ULONG sz = 1;
        if (ret && !tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION;
        if (len < sz || !buf) return ST_INFO_LENGTH_MISMATCH;
        BYTE z = 0;
        return tt_poke_copy(buf, &z, sizeof z) ? ST_SUCCESS : STATUS_ACCESS_VIOLATION;
    }
    case 175: {   /* SystemCpuSetInformation: query = optional process handle (qlen == sizeof(HANDLE)) */
        if (qlen != sizeof(HANDLE)) return ST_INVALID_PARAMETER;
        HANDLE proc = NULL;
        if (!tt_peek_copy(&proc, query, sizeof proc)) return STATUS_ACCESS_VIOLATION;
        return cpu_set_info_ms(proc, buf, len, ret);
    }
    case 181:     /* SystemSupportedProcessorArchitectures: query = a process handle */
    case 230: {   /* ...Architectures2: the same list (they differ on ARM64 only, where 181 hides AMD64) */
        if (qlen != sizeof(HANDLE)) return ST_INVALID_PARAMETER;
        HANDLE proc = NULL;
        if (!tt_peek_copy(&proc, query, sizeof proc)) return STATUS_ACCESS_VIOLATION;
        return supported_architectures_ms(proc, buf, len, ret);
    }
    default:
        if (tt_debug) TT_TRACE("NtQuerySystemInformationEx: unsupported class %d (qlen %u len %u)\n", cls, (unsigned)qlen, (unsigned)len);
        return ST_INVALID_INFO_CLASS;
    }
}
/* the native view of the system; a 32-bit process here runs on a 64-bit CPU */
static WINAPI NTSTATUS tt_RtlGetNativeSystemInformation(int cls, void *buf, ULONG len, ULONG *ret)
{
#if TT_64
    /* the native ntdll's is NtQuerySystemInformation: a program's hook on that runs (WoW64's goes to NtWow64*) */
    static void *s_hk;
    if (void *hk = tt_ntdll_hooked(&s_hk, "NtQuerySystemInformation")) return tt_hooked_nt(hk, cls, buf, len, ret);
#endif
    NTSTATUS pst = 0;
    if (ret && !tt_probe_write_range(ret, sizeof(ULONG), &pst)) return pst;
    if (len && !tt_probe_write_range(buf, len, &pst)) return pst;
    if (cls == 1) return processor_info(buf, len, ret, 9);
#if !TT_64
    /* Win11 26100 WoW64 RtlGetNativeSystemInformation supports only the basic/processor/emulation/native-basic classes. */
    if (cls == 114 /* SystemNativeBasicInformation */) {
        if (len != 64u || !buf) {
            if (ret) { ULONG sz = 64u; if (!tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION; }
            return ST_INFO_LENGTH_MISMATCH;
        }
        /* Fill 64-bit SYSTEM_BASIC_INFORMATION (64 bytes). */
        struct SBI64 {
            ULONG Reserved, TimerResolution, PageSize, NumberOfPhysicalPages, LowestPhysicalPageNumber,
                  HighestPhysicalPageNumber, AllocationGranularity, pad0;
            uint64_t MinimumUserModeAddress, MaximumUserModeAddress, ActiveProcessorsAffinityMask;
            char NumberOfProcessors;
            char pad1[7];
        } o = {};
        static_assert(sizeof(SBI64) == 64, "SBI64");
        ULONG pages = (ULONG)(tt_phys_total() / 4096);
        o.TimerResolution = 156250; o.PageSize = 4096; o.NumberOfPhysicalPages = pages;
        o.LowestPhysicalPageNumber = 1; o.HighestPhysicalPageNumber = pages; o.AllocationGranularity = 0x10000;
        o.MinimumUserModeAddress = 0x10000;
        o.MaximumUserModeAddress = 0x00007FFFFFFEFFFFull;
        int n = tt_ncpus();
        o.ActiveProcessorsAffinityMask = n >= 64 ? ~0ull : ((1ull << n) - 1);
        o.NumberOfProcessors = (char)n;
        if (!tt_poke_copy(buf, &o, sizeof o)) return STATUS_ACCESS_VIOLATION;
        if (ret) { ULONG sz = 64u; if (!tt_poke_copy(ret, &sz, sizeof sz)) return STATUS_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    if (cls != 0 && cls != 62 && cls != 63) return ST_INVALID_INFO_CLASS;
#endif
    API(q, "ntdll", NtQuerySystemInformation, NTSTATUS (WINAPI *NtQuerySystemInformation_t)(int, void *, ULONG, ULONG *));
    NTSTATUS qst = q(cls, buf, len, ret);
#if !TT_64
    /* Win11 WoW64 RtlGetNativeSystemInformation(SystemBasicInformation) reports 4 GiB limit (0xFFFEFFFF). */
    if (!qst && cls == 0 && buf && len == 44) {
        ULONG max_addr = 0xFFFEFFFFu;
        if (!tt_poke_copy((char *)buf + 32, &max_addr, sizeof max_addr)) return STATUS_ACCESS_VIOLATION;
    }
#endif
    return qst;
}

/* ================================================================== CPU sets */

namespace {
pthread_mutex_t cpuset_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<ULONG> process_sets;                            /* SetProcessDefaultCpuSets */
std::unordered_map<uint64_t, std::vector<ULONG>> thread_sets;  /* SetThreadSelectedCpuSets, by t->serial */
size_t thread_sets_prune_at = 64;

tt_thread *thread_of_handle(HANDLE h, tt::Ref &ref, DWORD *rights)
{
    *rights = 0;
    if (h == (HANDLE)(LONG_PTR)-2) return tt_current();
    ref = tt_ref_rights(h, TT_OBJ_THREAD, rights);
    return ref ? ref->u.thread.t : NULL;
}
bool copy_ids(const ULONG *ids, ULONG count, std::vector<ULONG> &local, uint64_t *mask)
{
    if (count && !ids) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    *mask = 0;
    local.clear();
    if (!count) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(ULONG), &bytes) || !tt_mem_readable(ids, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    int cpus = tt_ncpus();
    if (cpus > 64) cpus = 64;   /* one 64-bit mask (bug: undefined shifts past 64 CPUs) */
    uint64_t m = 0;
    ULONG chunk[512];   /* 2048 B stack buffer */
    for (ULONG off = 0; off < count; ) {
        ULONG n = count - off;
        if (n > 512u) n = 512u;
        if (!tt_peek_copy(chunk, ids + off, (size_t)n * sizeof(ULONG))) {
            tt_set_last_error(ERROR_NOACCESS);
            return false;
        }
        for (ULONG i = 0; i < n; i++) {
            ULONG id = chunk[i];
            if (id < 0x100u || id >= 0x100u + (ULONG)cpus) {
                tt_set_last_error(813 /* ERROR_CPU_SET_INVALID */);
                return false;
            }
            uint64_t bit = 1ull << (id - 0x100u);
            if (!(m & bit)) {
                m |= bit;
                local.push_back(id);
            }
        }
        off += n;
    }
    *mask = m;
    return true;
}
BOOL give_ids(const std::vector<ULONG> &v, ULONG *out, ULONG count, ULONG *required)
{
    ULONG req = (ULONG)v.size();
    if (!tt_mem_writable(required, sizeof(ULONG)) || !tt_poke_copy(required, &req, sizeof req)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (count < v.size()) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!v.empty()) {
        if (!tt_mem_writable(out, v.size() * sizeof(ULONG)) || !tt_poke_copy(out, v.data(), v.size() * sizeof(ULONG))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    } else if (count && !tt_mem_writable(out, sizeof(ULONG))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
} // namespace

static WINAPI BOOL tt_GetSystemCpuSetInformation(void *info, ULONG len, ULONG *retlen, HANDLE process, ULONG flags)
{
    /* the length stays 0 unless the call gets as far as the size (Win11: a bad buffer or handle) */
    if (retlen) {
        ULONG z = 0;
        if (!tt_mem_writable(retlen, sizeof *retlen) || !tt_poke_copy(retlen, &z, sizeof z)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (flags) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (len && !tt_mem_writable(info, len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }   /* probed first */
    ULONG need = 0;
    NTSTATUS st = cpu_set_info(process ? process : (HANDLE)(LONG_PTR)-1, info, len, &need);
    if (st == ST_INVALID_HANDLE || st == ST_OBJECT_TYPE_MISMATCH) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (st == ST_ACCESS_DENIED) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (st == STATUS_ACCESS_VIOLATION) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (retlen && !tt_poke_copy(retlen, &need, sizeof need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (st) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetProcessDefaultCpuSets(HANDLE process, const ULONG *ids, ULONG count)
{
    bool is_self = false;
    NTSTATUS st = process_handle_rights(process, 0x2200u /* PROCESS_SET_(LIMITED_)INFORMATION */, &is_self);
    if (st == ST_ACCESS_DENIED) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (st) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!is_self) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }   /* other processes keep their own scheduling */
    std::vector<ULONG> local;
    uint64_t mask;
    if (!copy_ids(ids, count, local, &mask)) return FALSE;
    tt::SysvScopedLock l(cpuset_lock);
    process_sets = std::move(local);
    __atomic_store_n(&tt_proc_cpu_sets, mask, __ATOMIC_RELAXED);
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next)
            if (!t->finished && !t->cpu_sets) tt_thread_apply_affinity(t);
    }
    return TRUE;
}
static WINAPI BOOL tt_GetProcessDefaultCpuSets(HANDLE process, ULONG *ids, ULONG count, ULONG *required)
{
    if (!required || (count && !ids) || count > 0x3FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool is_self = false;
    NTSTATUS st = process_handle_rights(process, 0x1400u /* PROCESS_QUERY_(LIMITED_)INFORMATION */, &is_self);
    if (st == ST_ACCESS_DENIED) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (st) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    std::vector<ULONG> snap;
    if (is_self) {
        tt::SysvScopedLock l(cpuset_lock);
        if (!tt::try_vec_grow(snap, process_sets.size())) {
            l.unlock();
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        snap.assign(process_sets.begin(), process_sets.end());
    }
    return give_ids(snap, ids, count, required);
}
static WINAPI BOOL tt_SetThreadSelectedCpuSets(HANDLE thread, const ULONG *ids, ULONG count)
{
    tt::Ref ref; DWORD rights = 0;
    tt_thread *t = thread_of_handle(thread, ref, &rights);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x0420u /* THREAD_SET_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    std::vector<ULONG> local;
    uint64_t mask;
    if (!copy_ids(ids, count, local, &mask)) return FALSE;
    tt::SysvScopedLock l(cpuset_lock);
    if (t->finished) return TRUE;
    if (count) {
        if (thread_sets.size() >= thread_sets_prune_at) {
            std::unordered_set<uint64_t> live;
            bool live_ok = true;
            {
                tt::SysvScopedRdLock rlk(tt_threads_lock);
                for (tt_thread *lt = tt_threads; lt; lt = lt->next) {
                    if (!lt->finished) {
                        if (!tt::try_hash_insert_probe(live)) { live_ok = false; break; }
                        live.insert(lt->serial);
                    }
                }
            }
            if (live_ok) {
                for (auto it = thread_sets.begin(); it != thread_sets.end(); )
                    if (live.find(it->first) == live.end()) it = thread_sets.erase(it);
                    else ++it;
                size_t sz = thread_sets.size();
                thread_sets_prune_at = (sz > SIZE_MAX / 2) ? SIZE_MAX : std::max<size_t>(64, sz * 2);
            }
        }
        auto it = thread_sets.find(t->serial);
        if (it != thread_sets.end()) {
            it->second = std::move(local);
        } else {
            if (!tt::try_hash_insert_probe(thread_sets)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            thread_sets.emplace(t->serial, std::move(local));
        }
    } else thread_sets.erase(t->serial);   /* back to the process default */
    __atomic_store_n(&t->cpu_sets, mask, __ATOMIC_RELAXED);
    tt_thread_apply_affinity(t);
    return TRUE;
}
static WINAPI BOOL tt_GetThreadSelectedCpuSets(HANDLE thread, ULONG *ids, ULONG count, ULONG *required)
{
    if (!required || (count && !ids) || count > 0x3FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::Ref ref; DWORD rights = 0;
    tt_thread *t = thread_of_handle(thread, ref, &rights);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x0840u /* THREAD_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    std::vector<ULONG> snap;
    {
        tt::SysvScopedLock l(cpuset_lock);
        auto it = thread_sets.find(t->serial);
        if (it != thread_sets.end()) {
            if (!tt::try_vec_grow(snap, it->second.size())) {
                l.unlock();
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            snap.assign(it->second.begin(), it->second.end());
        }
    }
    return give_ids(snap, ids, count, required);
}

/* ================================================================== firmware */

static WINAPI BOOL tt_IsSystemResumeAutomatic(void) { return FALSE; }
/* EFI variables: BIOS machines have none (ERROR_INVALID_FUNCTION); reading needs
 * SE_SYSTEM_ENVIRONMENT_NAME enabled in the token (an elevated process holds it, disabled until
 * AdjustTokenPrivileges); then efivarfs answers */
static DWORD fw_get(const WCHAR *name, const WCHAR *guid, void *buf, DWORD size, DWORD *attrs)
{
    if (!tt_efi_is_uefi()) { tt_set_last_error(ERROR_INVALID_FUNCTION); return 0; }
    if (!tt_privilege_enabled(22)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD_); return 0; }
    if (!name || !guid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    size_t nlen = 0, glen = 0;
    if (!tt_safe_wcsnlen(name, 32768, &nlen) || !tt_safe_wcsnlen(guid, 128, &glen)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (nlen >= 32768 || glen == 0 || glen >= 128) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::vector<WCHAR> nbuf;
    if (!tt::try_vec_grow(nbuf, nlen + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    nbuf.resize(nlen + 1u);
    if (nlen && !tt_peek_copy(nbuf.data(), name, nlen * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    nbuf[nlen] = 0;
    WCHAR gbuf[128] = {};
    if (!tt_peek_copy(gbuf, guid, glen * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    gbuf[glen] = 0;
    uint8_t g16[16];
    if (!tt_guid_parse_w(gbuf, glen, &g16, TT_GUID_BRACES_OPT)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (attrs && !tt_mem_writable(attrs, sizeof *attrs)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (buf && size && !tt_mem_writable(buf, size)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    tt::U8 n(nbuf.data());
    if (!n.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::vector<uint8_t> data;
    uint32_t attr_v = 0;
    int rd_err = 0;
    if (!tt_efi_read_var(n.c_str(), g16, data, &attr_v, 1024 * 1024, &rd_err)) {
        tt_set_last_error(rd_err == EACCES ? ERROR_ACCESS_DENIED : ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    DWORD len = (DWORD)data.size();
    if (!buf || size < len) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if ((len && !tt_poke_copy(buf, data.data(), len)) ||
        (attrs && !tt_poke_copy(attrs, &attr_v, sizeof attr_v))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    tt_set_last_error(0);
    return len;
}
static WINAPI DWORD tt_GetFirmwareEnvironmentVariableExW(const WCHAR *name, const WCHAR *guid, void *buf, DWORD size, DWORD *attrs) { return fw_get(name, guid, buf, size, attrs); }
static WINAPI DWORD tt_GetFirmwareEnvironmentVariableW(const WCHAR *name, const WCHAR *guid, void *buf, DWORD size) { return fw_get(name, guid, buf, size, NULL); }
static WINAPI DWORD tt_GetFirmwareEnvironmentVariableExA(const char *name, const char *guid, void *buf, DWORD size, DWORD *attrs)
{
    if (!tt_efi_is_uefi()) { tt_set_last_error(ERROR_INVALID_FUNCTION); return 0; }
    if (!tt_privilege_enabled(22)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD_); return 0; }
    if (!name || !guid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    size_t nlen = 0, glen = 0;
    if (!tt_safe_strnlen(name, 1, 32768, &nlen) || !tt_safe_strnlen(guid, 1, 128, &glen)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    if (nlen >= 32768 || glen == 0 || glen >= 128) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::string ns, gs;
    if (!tt::try_str_reset_resize(ns, nlen) || !tt::try_str_reset_resize(gs, glen)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if ((nlen && !tt_peek_copy(&ns[0], name, nlen)) || !tt_peek_copy(&gs[0], guid, glen)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    tt::A16 nw(ns.c_str()), gw(gs.c_str());
    if (!nw.c_str() || !gw.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    return fw_get(nw, gw, buf, size, attrs);
}
static WINAPI DWORD tt_GetFirmwareEnvironmentVariableA(const char *name, const char *guid, void *buf, DWORD size) { return tt_GetFirmwareEnvironmentVariableExA(name, guid, buf, size, NULL); }
/* writing EFI variables is the host's business: validate UEFI, privilege, and arguments in Windows order, then refuse */
static BOOL fw_set(const WCHAR *name, const WCHAR *guid, const void *val, DWORD size)
{
    if (!tt_efi_is_uefi()) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    if (!tt_privilege_enabled(22)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD_); return FALSE; }
    if (!name || !guid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t nlen = 0, glen = 0;
    if (!tt_safe_wcsnlen(name, 32768, &nlen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_safe_wcsnlen(guid, 128, &glen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (nlen == 0 || nlen >= 32768 || glen == 0 || glen >= 128) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (size > 0 && (!val || !tt_mem_readable(val, size))) {
        tt_set_last_error(val ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR gbuf[128] = {};
    if (!tt_peek_copy(gbuf, guid, glen * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    gbuf[glen] = 0;
    uint8_t g16[16];
    if (!tt_guid_parse_w(gbuf, glen, &g16, TT_GUID_BRACES_OPT)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOL tt_SetFirmwareEnvironmentVariableW(const WCHAR *n, const WCHAR *g, void *v, DWORD s) { return fw_set(n, g, v, s); }
static WINAPI BOOL tt_SetFirmwareEnvironmentVariableA(const char *n, const char *g, void *v, DWORD s)
{
    if (!tt_efi_is_uefi()) { tt_set_last_error(ERROR_INVALID_FUNCTION); return FALSE; }
    if (!tt_privilege_enabled(22)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD_); return FALSE; }
    if (!n || !g) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t nlen = 0, glen = 0;
    if (!tt_safe_strnlen(n, 1, 32768, &nlen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_safe_strnlen(g, 1, 128, &glen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (nlen == 0 || nlen >= 32768 || glen == 0 || glen >= 128) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string ns, gs;
    if (!tt::try_str_reset_resize(ns, nlen) || !tt::try_str_reset_resize(gs, glen)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_peek_copy(&ns[0], n, nlen) || !tt_peek_copy(&gs[0], g, glen)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::A16 nw(ns.c_str()), gw(gs.c_str());
    if (!nw.c_str() || !gw.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return fw_set(nw, gw, v, s);
}
static WINAPI BOOL tt_SetFirmwareEnvironmentVariableExW(const WCHAR *n, const WCHAR *g, void *v, DWORD s, DWORD a) { (void)a; return fw_set(n, g, v, s); }
static WINAPI BOOL tt_SetFirmwareEnvironmentVariableExA(const char *n, const char *g, void *v, DWORD s, DWORD a) { (void)a; return tt_SetFirmwareEnvironmentVariableA(n, g, v, s); }

TT_EXPORTS("kernel32", firmware, TT_X(IsSystemResumeAutomatic), TT_X(GetFirmwareEnvironmentVariableW),
    TT_X(GetFirmwareEnvironmentVariableA), TT_X(GetFirmwareEnvironmentVariableExW), TT_X(GetFirmwareEnvironmentVariableExA),
    TT_X(SetFirmwareEnvironmentVariableW), TT_X(SetFirmwareEnvironmentVariableA), TT_X(SetFirmwareEnvironmentVariableExW),
    TT_X(SetFirmwareEnvironmentVariableExA))
TT_NT_BRIDGE(RtlGetNativeSystemInformation)

TT_EXPORTS("ntdll", ntdll_sysinfo, TT_X(NtQuerySystemInformationEx), { "ZwQuerySystemInformationEx", (void *)tt_NtQuerySystemInformationEx },
    TT_XNT(RtlGetNativeSystemInformation))
TT_EXPORTS("kernel32", cpusets, TT_X(GetSystemCpuSetInformation), TT_X(SetProcessDefaultCpuSets), TT_X(GetProcessDefaultCpuSets),
    TT_X(SetThreadSelectedCpuSets), TT_X(GetThreadSelectedCpuSets))
