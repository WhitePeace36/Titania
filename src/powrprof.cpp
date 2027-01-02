/*
 * powrprof.dll: Power Management Profile & Settings API.
 *
 * Implements:
 *  - Legacy power schemes & policies (CanUserWritePwrScheme, GetActivePwrScheme,
 *    SetActivePwrScheme, EnumPwrSchemes, Read/Write/DeletePwrScheme,
 *    Read/WriteGlobalPwrPolicy, GetCurrentPowerPolicies, Read/WriteProcessorPwrScheme,
 *    GetPwrCapabilities, GetPwrDiskSpindownRange, IsAdminOverrideActive,
 *    IsPwrSuspendAllowed, IsPwrHibernateAllowed, IsPwrShutdownAllowed, SetSuspendState).
 *  - Modern GUID-based power schemes & settings (PowerGetActiveScheme, PowerSetActiveScheme,
 *    PowerEnumerate, PowerReadFriendlyName, PowerReadAC/DCValue, PowerReadAC/DCValueIndex,
 *    PowerWriteAC/DCValueIndex, PowerDeterminePlatformRole/Ex).
 *  - Power notifications (PowerRegisterSuspendResumeNotification,
 *    PowerUnregisterSuspendResumeNotification, PowerSettingRegisterNotification,
 *    PowerSettingUnregisterNotification, PowerRegisterForEffectivePowerModeNotifications,
 *    PowerUnregisterFromEffectivePowerModeNotifications).
 *  - CallNtPowerInformation (and ntdll!NtPowerInformation / ZwPowerInformation).
 */
#include "titania.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "power_events.h"
#include "util/ascii.h"
#include "util/clock_sync.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/k32_alloc.h"
#include "util/readlink_str.h"
#include "util/rwlock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include "com.h"
#include <dirent.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <map>
#include <set>
#include <unordered_set>
#include <string>
#include <vector>
#include <new>

namespace {

/* ABI structures matching Windows powrprof.h / winnt.h on both x86 and x64 */
struct POWER_ACTION_POLICY_ {
    DWORD Action;
    ULONG Flags;
    ULONG EventCode;
};

struct SYSTEM_POWER_LEVEL_ {
    BOOLEAN Enable;
    BYTE    Spare[3];
    ULONG   BatteryLevel;
    POWER_ACTION_POLICY_ PowerPolicy;
    DWORD   MinSystemState;
};

struct GLOBAL_USER_POWER_POLICY_ {
    ULONG Revision;
    POWER_ACTION_POLICY_ PowerButtonAc;
    POWER_ACTION_POLICY_ PowerButtonDc;
    POWER_ACTION_POLICY_ SleepButtonAc;
    POWER_ACTION_POLICY_ SleepButtonDc;
    POWER_ACTION_POLICY_ LidCloseAc;
    POWER_ACTION_POLICY_ LidCloseDc;
    SYSTEM_POWER_LEVEL_ DischargePolicy[4];
    ULONG GlobalFlags;
};

struct GLOBAL_MACHINE_POWER_POLICY_ {
    ULONG Revision;
    DWORD LidOpenWakeAc;
    DWORD LidOpenWakeDc;
    ULONG BroadcastCapacityResolution;
};

struct GLOBAL_POWER_POLICY_ {
    GLOBAL_USER_POWER_POLICY_ user;
    GLOBAL_MACHINE_POWER_POLICY_ mach;
};
static_assert(sizeof(GLOBAL_POWER_POLICY_) == 192);

struct USER_POWER_POLICY_ {
    ULONG Revision;
    POWER_ACTION_POLICY_ IdleAc;
    POWER_ACTION_POLICY_ IdleDc;
    ULONG IdleTimeoutAc;
    ULONG IdleTimeoutDc;
    BYTE  IdleSensitivityAc;
    BYTE  IdleSensitivityDc;
    BYTE  ThrottlePolicyAc;
    BYTE  ThrottlePolicyDc;
    DWORD MaxSleepAc;
    DWORD MaxSleepDc;
    ULONG Reserved[2];
    ULONG VideoTimeoutAc;
    ULONG VideoTimeoutDc;
    ULONG SpindownTimeoutAc;
    ULONG SpindownTimeoutDc;
    BOOLEAN OptimizeForPowerAc;
    BOOLEAN OptimizeForPowerDc;
    BYTE  FanThrottleToleranceAc;
    BYTE  FanThrottleToleranceDc;
    BYTE  ForcedThrottleAc;
    BYTE  ForcedThrottleDc;
};

struct MACHINE_POWER_POLICY_ {
    ULONG Revision;
    DWORD MinSleepAc;
    DWORD MinSleepDc;
    DWORD ReducedLatencySleepAc;
    DWORD ReducedLatencySleepDc;
    ULONG DozeTimeoutAc;
    ULONG DozeTimeoutDc;
    ULONG DozeS4TimeoutAc;
    ULONG DozeS4TimeoutDc;
    BYTE  MinThrottleAc;
    BYTE  MinThrottleDc;
    BYTE  pad1[2];
    POWER_ACTION_POLICY_ OverThrottledAc;
    POWER_ACTION_POLICY_ OverThrottledDc;
};

struct POWER_POLICY_ {
    USER_POWER_POLICY_ user;
    MACHINE_POWER_POLICY_ mach;
};
static_assert(sizeof(POWER_POLICY_) == 144);

struct PROCESSOR_POWER_POLICY_INFO_ {
    DWORD TimeCheck;
    DWORD DemoteLimit;
    DWORD PromoteLimit;
    BYTE  DemotePercent;
    BYTE  PromotePercent;
    BYTE  Spare[2];
    DWORD Flags;
};

struct PROCESSOR_POWER_POLICY_ {
    DWORD Revision;
    BYTE  DynamicThrottle;
    BYTE  Spare[3];
    DWORD Flags;
    DWORD PolicyCount;
    PROCESSOR_POWER_POLICY_INFO_ Policy[3];
};

struct MACHINE_PROCESSOR_POWER_POLICY_ {
    ULONG Revision;
    PROCESSOR_POWER_POLICY_ ProcessorPolicyAc;
    PROCESSOR_POWER_POLICY_ ProcessorPolicyDc;
};
static_assert(sizeof(MACHINE_PROCESSOR_POWER_POLICY_) == 156);

struct BATTERY_REPORTING_SCALE_ {
    DWORD Granularity;
    DWORD Capacity;
};

struct SYSTEM_POWER_CAPABILITIES_ {
    BOOLEAN PowerButtonPresent;
    BOOLEAN SleepButtonPresent;
    BOOLEAN LidPresent;
    BOOLEAN SystemS1;
    BOOLEAN SystemS2;
    BOOLEAN SystemS3;
    BOOLEAN SystemS4;
    BOOLEAN SystemS5;
    BOOLEAN HiberFilePresent;
    BOOLEAN FullWake;
    BOOLEAN VideoDimPresent;
    BOOLEAN ApmPresent;
    BOOLEAN UpsPresent;
    BOOLEAN ThermalControl;
    BOOLEAN ProcessorThrottle;
    BYTE    ProcessorMinThrottle;
    BYTE    ProcessorMaxThrottle;
    BOOLEAN FastSystemS4;
    BOOLEAN Hiberboot;
    BOOLEAN WakeAlarmPresent;
    BOOLEAN AoAc;
    BOOLEAN DiskSpinDown;
    BYTE    HiberFileType;
    BOOLEAN AoAcConnectivitySupported;
    BYTE    spare3[6];
    BOOLEAN SystemBatteriesPresent;
    BOOLEAN BatteriesAreShortTerm;
    BATTERY_REPORTING_SCALE_ BatteryScale[3];
    DWORD   AcOnLineWake;
    DWORD   SoftLidWake;
    DWORD   RtcWake;
    DWORD   MinDeviceWakeState;
    DWORD   DefaultLowLatencyWake;
};
static_assert(sizeof(SYSTEM_POWER_CAPABILITIES_) == 76);

struct ADMINISTRATOR_POWER_POLICY_ {
    DWORD MinSleep;
    DWORD MaxSleep;
    DWORD MinVideoTimeout;
    DWORD MaxVideoTimeout;
    DWORD MinSpindownTimeout;
    DWORD MaxSpindownTimeout;
};
static_assert(sizeof(ADMINISTRATOR_POWER_POLICY_) == 24);

struct PROC_POWER_INFO_ {
    ULONG Number, MaxMhz, CurrentMhz, MhzLimit, MaxIdleState, CurrentIdleState;
};


typedef BOOLEAN (WINAPI *PWRSCHEMESENUMPROC_)(UINT, DWORD, LPWSTR, DWORD, LPWSTR, POWER_POLICY_ *, LPARAM);
typedef void (WINAPI *EFFECTIVE_POWER_MODE_CALLBACK_)(int Mode, void *Context);

constexpr GUID pwr_guid(uint32_t d1, uint16_t d2, uint16_t d3,
                        uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3,
                        uint8_t b4, uint8_t b5, uint8_t b6, uint8_t b7)
{
    return GUID{ d1, d2, d3, { b0, b1, b2, b3, b4, b5, b6, b7 } };
}
bool guid_eq(const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) == 0; }

const GUID GUID_BALANCED    = pwr_guid(0x381b4222, 0xf694, 0x41f0, 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e);
const GUID GUID_HIGH_PERF   = pwr_guid(0x8c5e7fda, 0xe8bf, 0x4a96, 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c);
const GUID GUID_POWER_SAVER = pwr_guid(0xa1841308, 0x3541, 0x4fab, 0xbc, 0x81, 0xf7, 0x15, 0x56, 0xf2, 0x0b, 0x4a);

const GUID SUB_VIDEO   = pwr_guid(0x7516b95f, 0xf776, 0x4464, 0x8c, 0x53, 0x06, 0x16, 0x7f, 0x40, 0xcc, 0x99);
const GUID SUB_SLEEP   = pwr_guid(0x238c9fa8, 0x0aad, 0x41ed, 0x83, 0xf4, 0x97, 0xbe, 0x24, 0x2c, 0x8f, 0x20);
const GUID SUB_BUTTONS = pwr_guid(0x4f971e89, 0xeebd, 0x4455, 0xa8, 0xde, 0x9e, 0x59, 0x04, 0x0e, 0x73, 0x47);
const GUID SUB_PROC    = pwr_guid(0x54533251, 0x82be, 0x4824, 0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00);
const GUID SUB_DISK    = pwr_guid(0x0012ee47, 0x9041, 0x4b5d, 0x9b, 0x77, 0x53, 0x5f, 0xba, 0x8b, 0x14, 0x42);
const GUID SUB_BATTERY = pwr_guid(0xe73a048d, 0xbf27, 0x4f12, 0x97, 0x31, 0x8b, 0x20, 0x76, 0xe8, 0x89, 0x1f);
const GUID NO_SUBGROUP = pwr_guid(0xfea3413e, 0x7e05, 0x4911, 0x9a, 0x71, 0x70, 0x03, 0x31, 0xf1, 0xc2, 0x94);

struct PwrSettingEntry {
    GUID subgroup;
    GUID setting;
    const char *name;
    DWORD ac[3]; /* 0: Balanced, 1: High Perf, 2: Power Saver */
    DWORD dc[3];
};

PwrSettingEntry g_pwr_settings[] = {
    { SUB_VIDEO,   pwr_guid(0x3c0bc021, 0xc8a8, 0x4e07, 0xa9, 0x73, 0x6b, 0x14, 0xcb, 0xcb, 0x2b, 0x7e), "Turn off display after",        { 600, 900, 300 },   { 300, 600, 180 } },
    { SUB_VIDEO,   pwr_guid(0x17aaa29b, 0x8b43, 0x4b94, 0xaa, 0xfe, 0x35, 0xf6, 0x4d, 0xaa, 0xf1, 0xee), "Dim display after",             { 300, 0, 120 },     { 120, 300, 60 } },
    { SUB_VIDEO,   pwr_guid(0xaded5e82, 0xb909, 0x4619, 0x99, 0x49, 0xf5, 0xd7, 0x1d, 0xac, 0x0b, 0xcb), "Display brightness",            { 100, 100, 80 },    { 70, 100, 50 } },
    { SUB_VIDEO,   pwr_guid(0xfbd9aa66, 0x9553, 0x4097, 0xba, 0x44, 0xed, 0x6e, 0x9d, 0x65, 0xea, 0xb8), "Enable adaptive brightness",    { 0, 0, 0 },         { 0, 0, 0 } },
    { SUB_SLEEP,   pwr_guid(0x29f6c1db, 0x86da, 0x48c5, 0x9f, 0xdb, 0xf2, 0xb6, 0x7b, 0x1f, 0x44, 0xda), "Sleep after",                   { 1800, 0, 900 },    { 900, 1800, 600 } },
    { SUB_SLEEP,   pwr_guid(0x9d7815a6, 0x7ee4, 0x497e, 0x88, 0x88, 0x51, 0x5a, 0x05, 0xf0, 0x23, 0x64), "Hibernate after",               { 0, 0, 0 },         { 10800, 0, 3600 } },
    { SUB_SLEEP,   pwr_guid(0x7bc4a2f9, 0xd8fc, 0x4469, 0xb0, 0x7b, 0x33, 0xeb, 0x78, 0x5a, 0xac, 0xa0), "System unattended sleep timeout",{ 120, 120, 120 },  { 120, 120, 120 } },
    { SUB_SLEEP,   pwr_guid(0xabfc2519, 0x3608, 0x4c2a, 0x94, 0xea, 0x17, 0x1b, 0x0e, 0xd5, 0x46, 0xab), "Allow standby states",          { 1, 1, 1 },         { 1, 1, 1 } },
    { SUB_SLEEP,   pwr_guid(0xbd3b718a, 0x0680, 0x4d9d, 0x8a, 0xb2, 0xe1, 0xd2, 0xb4, 0xac, 0x80, 0x6d), "Allow wake timers",             { 1, 1, 1 },         { 0, 0, 0 } },
    { SUB_BUTTONS, pwr_guid(0x5ca83367, 0x6e45, 0x459f, 0xa2, 0x7b, 0x47, 0x6b, 0x1d, 0x01, 0xc9, 0x36), "Lid close action",              { 1, 1, 1 },         { 1, 1, 1 } },
    { SUB_BUTTONS, pwr_guid(0x7648efa3, 0xdd9c, 0x4e3e, 0xb5, 0x66, 0x50, 0xf9, 0x29, 0x38, 0x62, 0x80), "Power button action",           { 1, 1, 1 },         { 1, 1, 1 } },
    { SUB_BUTTONS, pwr_guid(0x96996bc0, 0xad50, 0x47ec, 0x92, 0x3b, 0x6f, 0x41, 0x87, 0x4d, 0xd9, 0xeb), "Sleep button action",           { 1, 1, 1 },         { 1, 1, 1 } },
    { SUB_PROC,    pwr_guid(0x893dee8e, 0x2bef, 0x41e0, 0x89, 0xc6, 0xb5, 0x5d, 0x09, 0x29, 0x96, 0x4c), "Minimum processor state",       { 5, 100, 5 },       { 5, 100, 5 } },
    { SUB_PROC,    pwr_guid(0xbc5038f7, 0x23e0, 0x4960, 0x96, 0xda, 0x33, 0xab, 0xaf, 0x59, 0x35, 0xec), "Maximum processor state",       { 100, 100, 100 },   { 100, 100, 70 } },
    { SUB_PROC,    pwr_guid(0xbe337238, 0x0d82, 0x4146, 0xa9, 0x60, 0x4f, 0x37, 0x49, 0xd4, 0x70, 0xc7), "Processor performance boost mode",{ 2, 2, 0 },       { 2, 2, 0 } },
    { SUB_PROC,    pwr_guid(0x94d3a615, 0xa899, 0x4ac5, 0xae, 0x2b, 0xe4, 0xd8, 0xf6, 0x34, 0x36, 0x7f), "System cooling policy",         { 1, 1, 0 },         { 0, 1, 0 } },
    { SUB_DISK,    pwr_guid(0x6738e2c4, 0xe8a5, 0x4a42, 0xb1, 0x6a, 0xe0, 0x40, 0xe7, 0x69, 0x75, 0x6e), "Turn off hard disk after",      { 1200, 0, 600 },    { 600, 1200, 300 } },
    { SUB_BATTERY, pwr_guid(0x9a66d8d7, 0x4ff7, 0x4ef9, 0xb5, 0xa2, 0x5a, 0x32, 0x6c, 0xa2, 0xa4, 0x69), "Critical battery level",        { 5, 5, 5 },         { 5, 5, 5 } },
    { SUB_BATTERY, pwr_guid(0x8183ba9a, 0xe910, 0x48da, 0x87, 0x69, 0x14, 0xae, 0x6d, 0xc1, 0x17, 0x0a), "Low battery level",             { 10, 10, 10 },      { 10, 10, 10 } },
};

struct LegacyScheme {
    UINT id;
    std::u16string name;
    std::u16string desc;
    POWER_POLICY_ policy;
    MACHINE_PROCESSOR_POWER_POLICY_ proc;
};

struct PwrNotifyEntry {
    DWORD magic;
    int kind; /* 1=suspend, 2=setting, 3=effective_mode */
    uint32_t listener;   /* power_events.h */
    uint64_t gen;
};
constexpr DWORD PWR_NOTIFY_MAGIC = 0x5057524Eu;

pthread_mutex_t g_pwr_lock = PTHREAD_MUTEX_INITIALIZER;
bool g_pwr_inited = false;
GUID g_active_scheme_guid = GUID_BALANCED;
UINT g_active_legacy_id = 0;
bool g_admin_policy_set = false;
GLOBAL_POWER_POLICY_ g_global_policy = {};
std::map<UINT, LegacyScheme> g_legacy_schemes;
std::unordered_set<PwrNotifyEntry *> g_live_pwr_notify;
uint64_t g_pwr_notify_gen = 0;

bool init_power_state_locked()
{
    if (g_pwr_inited) return true;
    auto make_scheme = [](LegacyScheme &s, UINT id, const char16_t *name, const char16_t *desc, ULONG vid_ac, ULONG vid_dc, ULONG idle_ac) -> bool {
        s = {};
        s.id = id;
        size_t nlen = std::char_traits<char16_t>::length(name);
        size_t dlen = std::char_traits<char16_t>::length(desc);
        if (!tt::try_str_reserve(s.name, nlen) || !tt::try_str_reserve(s.desc, dlen)) return false;
        s.name.assign(name, nlen);
        s.desc.assign(desc, dlen);
        s.policy.user.Revision = 1;
        s.policy.mach.Revision = 1;
        s.policy.user.VideoTimeoutAc = vid_ac;
        s.policy.user.VideoTimeoutDc = vid_dc;
        s.policy.user.IdleTimeoutAc = idle_ac;
        s.policy.user.SpindownTimeoutAc = 1200;
        s.policy.user.SpindownTimeoutDc = 600;
        s.policy.user.MaxSleepAc = 4; /* PowerSystemSleeping3 */
        s.policy.user.MaxSleepDc = 4;
        s.policy.mach.MinSleepAc = 2; /* PowerSystemSleeping1 */
        s.policy.mach.MinSleepDc = 2;
        s.proc.Revision = 1;
        s.proc.ProcessorPolicyAc.Revision = 1;
        s.proc.ProcessorPolicyDc.Revision = 1;
        return true;
    };
    LegacyScheme s0, s1, s2;
    if (!make_scheme(s0, 0, u"Balanced", u"Automatically balances performance with energy consumption.", 600, 300, 1800) ||
        !make_scheme(s1, 1, u"High performance", u"Favors performance, but may use more energy.", 900, 600, 0) ||
        !make_scheme(s2, 2, u"Power saver", u"Saves energy by reducing performance where possible.", 300, 180, 900) ||
        !tt::try_alloc_probe(3u * (sizeof(decltype(g_legacy_schemes)::value_type) + 64u)))
        return false;
    memset(&g_global_policy, 0, sizeof(g_global_policy));
    g_global_policy.user.Revision = 1;
    g_global_policy.mach.Revision = 1;
    g_global_policy.mach.BroadcastCapacityResolution = 100;
    g_legacy_schemes.insert_or_assign(0u, std::move(s0));
    g_legacy_schemes.insert_or_assign(1u, std::move(s1));
    g_legacy_schemes.insert_or_assign(2u, std::move(s2));
    g_pwr_inited = true;
    return true;
}

long read_fd_long(int fd)
{
    if (fd < 0) return -1;
    char buf[64];
    ssize_t r = tt_pread_some(fd, buf, sizeof(buf) - 1, 0);
    if (r <= 0) return -1;
    buf[r] = '\0';
    char *end = nullptr;
    long v = strtol(buf, &end, 10);
    return (end && end != buf) ? v : -1;
}

long read_sysfs_long(const char *p)
{
    int fd = tt_open_eintr(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    long v = read_fd_long(fd);
    close(fd);
    return v;
}

uint64_t pwr_mono_ms()
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

bool read_at_prefix(int dirfd_in, const char *name, const char *prefix, size_t plen)
{
    int fd;
    do { fd = openat(dirfd_in, name, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    char buf[32];
    ssize_t r = tt_read_some_fd(fd, buf, sizeof(buf));
    close(fd);
    return r >= (ssize_t)plen && memcmp(buf, prefix, plen) == 0;
}

bool on_battery_machine()
{
    static uint64_t g_batt_cache = 0; /* bit63: valid, bit62: has_battery, bits0..61: mono_ms */
    constexpr uint64_t kValidBit = 1ULL << 63;
    constexpr uint64_t kValBit   = 1ULL << 62;
    constexpr uint64_t kTsMask   = (1ULL << 62) - 1ULL;
    constexpr uint64_t kTtlMs    = 5000ULL;
    uint64_t now = pwr_mono_ms() & kTsMask;
    uint64_t cur = __atomic_load_n(&g_batt_cache, __ATOMIC_ACQUIRE);
    if ((cur & kValidBit) && ((now - (cur & kTsMask)) & kTsMask) < kTtlMs)
        return (cur & kValBit) != 0;
    bool bat = false;
    if (DIR *d = opendir("/sys/class/power_supply")) {
        int dfd = dirfd(d);
        while (dirent *e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            int sub;
            do { sub = openat(dfd, e->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (sub < 0 && errno == EINTR);
            if (sub < 0) continue;
            bool dev = read_at_prefix(sub, "scope", "Device", 6); /* "Device": a peripheral's battery, not the machine's */
            if (!dev && read_at_prefix(sub, "type", "Battery", 7)) bat = true;
            close(sub);
            if (bat) break;
        }
        closedir(d);
    }
    __atomic_store_n(&g_batt_cache, kValidBit | (bat ? kValBit : 0ULL) | now, __ATOMIC_RELEASE);
    return bat;
}

struct CpuFreqSlot {
    int host_cpu = -1;
    bool inited = false;
    long max_khz = -1;
    int cur_fd = -1;
    int lim_fd = -1;
};
pthread_rwlock_t g_cpufreq_lock = PTHREAD_RWLOCK_INITIALIZER;
std::vector<CpuFreqSlot> g_cpufreq_slots;
std::vector<PROC_POWER_INFO_> g_cpufreq_snap;
uint64_t g_cpufreq_snap_ms = 0;

struct GuidLess {
    bool operator()(const GUID &a, const GUID &b) const { return memcmp(&a, &b, sizeof(GUID)) < 0; }
};
struct GuidPairLess {
    bool operator()(const std::pair<GUID, GUID> &a, const std::pair<GUID, GUID> &b) const {
        int c = memcmp(&a.first, &b.first, sizeof(GUID));
        if (c != 0) return c < 0;
        return memcmp(&a.second, &b.second, sizeof(GUID)) < 0;
    }
};
struct PwrBuf {
    BYTE *p = nullptr;
    size_t n = 0;
    PwrBuf() = default;
    ~PwrBuf() { free(p); }
    PwrBuf(PwrBuf &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    PwrBuf &operator=(PwrBuf &&o) noexcept {
        if (this != &o) { free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    PwrBuf(const PwrBuf &) = delete;
    PwrBuf &operator=(const PwrBuf &) = delete;
    bool empty() const { return n == 0; }
    size_t size() const { return n; }
    const BYTE *data() const { return p; }
    bool clone(PwrBuf &dst) const {
        if (n && !tt::can_alloc_hw(n)) return false;
        BYTE *q = n ? (BYTE *)malloc(n) : nullptr;
        if (n && !q) return false;
        if (n) memcpy(q, p, n);
        free(dst.p); dst.p = q; dst.n = n;
        return true;
    }
    DWORD stage_guest(const BYTE *src, DWORD sz) {
        if (!sz) { free(p); p = nullptr; n = 0; return ERROR_SUCCESS; }
        if (!src || !tt_mem_readable(src, sz)) return ERROR_INVALID_PARAMETER;
        if (!tt::can_alloc_hw(sz)) return ERROR_NOT_ENOUGH_MEMORY;
        BYTE *q = (BYTE *)malloc(sz);
        if (!q) return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_probe_peek_copy(q, src, sz)) { free(q); return ERROR_INVALID_PARAMETER; }
        free(p); p = q; n = sz;
        return ERROR_SUCCESS;
    }
};
struct PwrSettingMeta {
    PwrBuf units;
    DWORD attributes = 0;
    DWORD val_min = 0, val_max = 0xFFFFFFFFu, val_inc = 1u;
    bool range_set = false;
    struct PossibleVal {
        DWORD type = 4u /* REG_DWORD */;
        PwrBuf data;
        PwrBuf friendly;
        PwrBuf desc;
    };
    std::map<ULONG, PossibleVal> possible;
};
struct PwrSchemeKey {
    GUID scheme;
    GUID sub;
    GUID setting;
    bool operator<(const PwrSchemeKey &o) const {
        int c = memcmp(&scheme, &o.scheme, sizeof(GUID));
        if (c != 0) return c < 0;
        c = memcmp(&sub, &o.sub, sizeof(GUID));
        if (c != 0) return c < 0;
        return memcmp(&setting, &o.setting, sizeof(GUID)) < 0;
    }
};
struct PwrTextMeta {
    PwrBuf friendly;
    PwrBuf desc;
    PwrBuf icon;
};
struct PwrExtState {
    bool device_power_open = false;
    bool acpi_wake_enabled = false;
    GUID active_overlay = {};
    GUID ac_power_mode = GUID_BALANCED;
    GUID dc_power_mode = GUID_BALANCED;
    std::map<GUID, GUID, GuidLess> custom_schemes; /* custom GUID -> the built-in scheme it comes from */
    std::map<std::pair<GUID, GUID>, PwrSettingMeta, GuidPairLess> meta; /* (sub, setting) */
    std::map<PwrSchemeKey, PwrTextMeta> text_meta; /* (scheme, sub, setting) */
    std::map<PwrSchemeKey, DWORD> custom_ac, custom_dc;
    uintptr_t next_handle = 0x50570002u;
    std::map<HANDLE, uint32_t> handles; /* kind: 1=envmon, 2=limitspolicy, 3=limitsmit, 4=notifyex */
};
static PwrExtState *g_pwr_ext = nullptr;
static WINAPI __attribute__((noinline, cold)) PwrExtState *pwr_ext_init_slow()
{
    alignas(PwrExtState) static unsigned char buf[sizeof(PwrExtState)];
    static PwrExtState *s = new (buf) PwrExtState();
    __atomic_store_n(&g_pwr_ext, s, __ATOMIC_RELEASE);
    return s;
}
static PwrExtState &pwr_ext()
{
    PwrExtState *p = __atomic_load_n(&g_pwr_ext, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *pwr_ext_init_slow();
}
template <typename M, typename K>
static typename M::mapped_type *pwr_map_ensure(M &m, const K &k) noexcept
{
    auto it = m.find(k);
    if (it != m.end()) return &it->second;
    if (!tt::try_alloc_probe(sizeof(typename M::value_type) + 64u)) return nullptr;
    return &m.emplace(k, typename M::mapped_type{}).first->second;
}
static PwrSettingMeta::PossibleVal *pwr_possible_ensure(const GUID &subg, const GUID &setg, ULONG idx) noexcept
{
    auto &meta = pwr_ext().meta;
    const std::pair<GUID, GUID> mk{ subg, setg };
    auto mit = meta.find(mk);
    if (mit != meta.end()) return pwr_map_ensure(mit->second.possible, idx);
    const size_t need = (sizeof(decltype(PwrExtState::meta)::value_type) + 64u) +
                        (sizeof(decltype(PwrSettingMeta::possible)::value_type) + 64u);
    if (!tt::try_alloc_probe(need)) return nullptr;
    auto &m = meta.emplace(mk, PwrSettingMeta{}).first->second;
    return &m.possible.emplace(idx, PwrSettingMeta::PossibleVal{}).first->second;
}
static inline bool pwr_peek_guid(const GUID *g, GUID *out)
{
    return g && tt_peek_copy(out, g, sizeof(GUID));
}
static inline bool pwr_peek_opt_guid(const GUID *g, bool *has, GUID *out)
{
    if (!g) { *has = false; *out = {}; return true; }
    *has = true;
    return tt_peek_copy(out, g, sizeof(GUID));
}
static DWORD pwr_copy_out(const PwrBuf &src, BYTE *buf, DWORD *size)
{
    DWORD cur = 0;
    if (!size || !tt_mem_writable(size, sizeof(DWORD)) || !tt_peek_copy(&cur, size, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    DWORD need = (DWORD)src.size();
    if (!buf) return tt_poke(size, need) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    if (cur < need) return tt_poke(size, need) ? ERROR_MORE_DATA : ERROR_INVALID_PARAMETER;
    if (need && !tt_poke_copy(buf, src.data(), need)) return ERROR_INVALID_PARAMETER;
    return tt_poke(size, need) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

int scheme_index_locked(const GUID *scheme)
{
    GUID cur = scheme ? *scheme : g_active_scheme_guid;
    if (auto it = pwr_ext().custom_schemes.find(cur); it != pwr_ext().custom_schemes.end()) cur = it->second;
    return guid_eq(cur, GUID_BALANCED) ? 0 : guid_eq(cur, GUID_HIGH_PERF) ? 1 : guid_eq(cur, GUID_POWER_SAVER) ? 2 : -1;
}

DWORD lookup_setting_locked(HANDLE root, const GUID *scheme, const GUID *sub, const GUID &setting, bool ac, DWORD *out)
{
    int si = scheme_index_locked(scheme);
    if (si < 0) return ERROR_FILE_NOT_FOUND;
    if (root) return ERROR_INVALID_PARAMETER;
    const GUID &sg = scheme ? *scheme : g_active_scheme_guid;
    GUID sub_norm = sub ? *sub : GUID{};
    if (pwr_ext().custom_schemes.count(sg)) {
        const auto &cmap = ac ? pwr_ext().custom_ac : pwr_ext().custom_dc;
        auto cit = cmap.find({ sg, sub_norm, setting });
        if (cit != cmap.end()) { *out = cit->second; return ERROR_SUCCESS; }
    }
    for (const auto &e : g_pwr_settings) {
        if (!guid_eq(e.setting, setting)) continue;
        if (sub && !guid_eq(*sub, NO_SUBGROUP) && !guid_eq(e.subgroup, *sub)) continue;
        *out = ac ? e.ac[si] : e.dc[si];
        return ERROR_SUCCESS;
    }
    return ERROR_FILE_NOT_FOUND;
}

DWORD read_value_impl(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size, bool ac)
{
    DWORD cur_sz = 0;
    if (!size || !tt_mem_writable(size, sizeof(*size)) || !tt_peek_copy(&cur_sz, size, sizeof(cur_sz)))
        return ERROR_INVALID_PARAMETER;
    if (type && !tt_mem_writable(type, sizeof(*type))) return ERROR_INVALID_PARAMETER;
    bool has_scheme = false, has_sub = false;
    GUID sg{}, subg{}, setg{};
    if (!pwr_peek_guid(setting, &setg) ||
        !pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    DWORD val = 0;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        DWORD err = lookup_setting_locked(root, has_scheme ? &sg : nullptr, has_sub ? &subg : nullptr, setg, ac, &val);
        if (err) return err;
    }
    if (type && !tt_poke(type, (DWORD)4 /* REG_DWORD */)) return ERROR_INVALID_PARAMETER;
    if (!buf) return tt_poke(size, (DWORD)sizeof(DWORD)) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    if (cur_sz < sizeof(DWORD)) return tt_poke(size, (DWORD)sizeof(DWORD)) ? ERROR_MORE_DATA : ERROR_INVALID_PARAMETER;
    if (!tt_poke_copy(buf, &val, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return tt_poke(size, (DWORD)sizeof(DWORD)) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

DWORD write_index_impl(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD val, bool ac)
{
    GUID sg{}, subg{}, setg{};
    bool has_sub = false;
    if (root || !pwr_peek_guid(scheme, &sg) || !pwr_peek_guid(setting, &setg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    int si = scheme_index_locked(&sg);
    if (si < 0) return ERROR_FILE_NOT_FOUND;
    if (pwr_ext().custom_schemes.count(sg)) {
        auto &cmap = ac ? pwr_ext().custom_ac : pwr_ext().custom_dc;
        DWORD *slot = pwr_map_ensure(cmap, PwrSchemeKey{ sg, subg, setg });
        if (!slot) return ERROR_NOT_ENOUGH_MEMORY;
        *slot = val;
        return ERROR_SUCCESS;
    }
    for (auto &e : g_pwr_settings) {
        if (!guid_eq(e.setting, setg)) continue;
        if (has_sub && !guid_eq(subg, NO_SUBGROUP) && !guid_eq(e.subgroup, subg)) continue;
        if (ac) e.ac[si] = val; else e.dc[si] = val;
        return ERROR_SUCCESS;
    }
    return ERROR_FILE_NOT_FOUND;
}

enum {
    PlatformRoleUnspecified_       = 0,
    PlatformRoleDesktop_           = 1,
    PlatformRoleMobile_            = 2,
    PlatformRoleWorkstation_       = 3,
    PlatformRoleEnterpriseServer_  = 4,
    PlatformRoleSOHOServer_        = 5,
    PlatformRoleAppliancePC_       = 6,
    PlatformRolePerformanceServer_ = 7,
    PlatformRoleSlate_             = 8,
};
pthread_once_t g_role_once = PTHREAD_ONCE_INIT;
int g_platform_role_v2 = PlatformRoleDesktop_;

void detect_platform_role(void)
{
    long ct = read_sysfs_long("/sys/class/dmi/id/chassis_type");
    switch (ct) {
    case 3: case 4: case 5: case 6: case 7: case 13: case 15: case 16: case 24: case 35: case 36:
        g_platform_role_v2 = PlatformRoleDesktop_; return;
    case 8: case 9: case 10: case 11: case 12: case 14: case 31: case 32:
        g_platform_role_v2 = PlatformRoleMobile_; return;
    case 30:
        g_platform_role_v2 = PlatformRoleSlate_; return;
    case 17: case 23: case 25: case 28: case 29:
        g_platform_role_v2 = PlatformRoleEnterpriseServer_; return;
    case 33: case 34:
        g_platform_role_v2 = PlatformRoleAppliancePC_; return;
    default:
        g_platform_role_v2 = on_battery_machine() ? PlatformRoleMobile_ : PlatformRoleDesktop_; return;
    }
}

void fill_capabilities(SYSTEM_POWER_CAPABILITIES_ *cap)
{
    memset(cap, 0, sizeof(*cap));
    cap->PowerButtonPresent = TRUE;
    cap->SleepButtonPresent = TRUE;
    cap->SystemS1 = TRUE;
    cap->SystemS3 = TRUE;
    cap->SystemS4 = FALSE;
    cap->SystemS5 = TRUE;
    cap->VideoDimPresent = TRUE;
    cap->ProcessorThrottle = TRUE;
    cap->ProcessorMinThrottle = 5;
    cap->ProcessorMaxThrottle = 100;
    cap->DiskSpinDown = TRUE;
    cap->SystemBatteriesPresent = on_battery_machine() ? TRUE : FALSE;
    cap->LidPresent = cap->SystemBatteriesPresent;
    cap->AcOnLineWake = 4; /* PowerSystemSleeping3 */
    cap->SoftLidWake = 4;
    cap->RtcWake = 4;
    cap->MinDeviceWakeState = 2; /* PowerSystemSleeping1 */
    cap->DefaultLowLatencyWake = 2;
}

} /* anonymous namespace */

/* ------------------------------------------------------------------ NT Power Information */

static WINAPI LONG tt_NtPowerInformation(int level, void *in, ULONG inl, void *out, ULONG outl)
{
    NTSTATUS pst = 0;
    if (inl > 0 && !tt_probe_read_range(in, inl, &pst)) return (LONG)pst;
    /* these levels only answer: an input buffer is STATUS_INVALID_PARAMETER (Windows 10.0.26100: SystemPowerCapabilities) */
    if (in && (level == 4 || level == 5 || level == 11)) return (LONG)0xC000000Du;
    if ((level == 4 || level == 5) && (!out || outl == 0)) return (LONG)0xC000000Du;
    if (level == 11 && !out && outl > 0) return (LONG)0xC000000Du;
    if (outl > 0 && !tt_probe_write_range(out, outl, &pst)) return (LONG)pst;
    switch (level) {
    case 11: { /* ProcessorInformation */
        int n = tt_ncpus();
        if (n < 1) n = 1;
        size_t need = (size_t)n * sizeof(PROC_POWER_INFO_);
        if (!out || outl < need) return (LONG)0xC0000023u; /* STATUS_BUFFER_TOO_SMALL */
        constexpr uint64_t kCpuFreqTtlMs = 200ULL;
        uint64_t now = pwr_mono_ms();
        PROC_POWER_INFO_ stack_snap[64];
        std::vector<PROC_POWER_INFO_> heap_snap;
        PROC_POWER_INFO_ *dst = stack_snap;
        if (n > 64) {
            if (!tt::try_vec_grow(heap_snap, (size_t)n)) return (LONG)0xC0000017u; /* STATUS_NO_MEMORY */
            heap_snap.resize((size_t)n);
            dst = heap_snap.data();
        }
        bool snap_hit = false;
        {
            tt::SysvScopedRdLock lk(g_cpufreq_lock);
            if (g_cpufreq_snap.size() == (size_t)n && (now - g_cpufreq_snap_ms) < kCpuFreqTtlMs) {
                memcpy(dst, g_cpufreq_snap.data(), need);
                snap_hit = true;
            }
        }
        if (snap_hit)
            return tt_poke_copy(out, dst, need) ? 0 : (LONG)0xC0000005u;
        for (int i = 0; i < n; i++) {
            int host_cpu = tt_topo_cpu_id(i);
            if (host_cpu < 0) host_cpu = i;
            long mx = -1;
            int cur_fd = -1, lim_fd = -1;
            bool hit = false;
            {
                tt::SysvScopedRdLock lk(g_cpufreq_lock);
                if ((size_t)i < g_cpufreq_slots.size() && g_cpufreq_slots[i].inited && g_cpufreq_slots[i].host_cpu == host_cpu) {
                    mx = g_cpufreq_slots[i].max_khz;
                    cur_fd = g_cpufreq_slots[i].cur_fd;
                    lim_fd = g_cpufreq_slots[i].lim_fd;
                    hit = true;
                }
            }
            bool close_temp = false;
            if (!hit) {
                char path[128];
                snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/cpuinfo_max_freq", host_cpu);
                mx = read_sysfs_long(path);
                snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_cur_freq", host_cpu);
                cur_fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
                snprintf(path, sizeof path, "/sys/devices/system/cpu/cpu%d/cpufreq/scaling_max_freq", host_cpu);
                lim_fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
                int drop_cur = -1, drop_lim = -1;
                {
                    tt::SysvScopedWrLock lk(g_cpufreq_lock);
                    bool can_store = (size_t)i < g_cpufreq_slots.size();
                    if (!can_store && tt::try_vec_grow(g_cpufreq_slots, (size_t)n)) {
                        g_cpufreq_slots.resize((size_t)n);
                        can_store = true;
                    }
                    if (can_store) {
                        CpuFreqSlot &sl = g_cpufreq_slots[i];
                        if (sl.inited && sl.host_cpu == host_cpu) {
                            drop_cur = cur_fd; drop_lim = lim_fd;
                            mx = sl.max_khz; cur_fd = sl.cur_fd; lim_fd = sl.lim_fd;
                        } else {
                            sl.host_cpu = host_cpu;
                            sl.inited = true;
                            sl.max_khz = mx;
                            sl.cur_fd = cur_fd;
                            sl.lim_fd = lim_fd;
                        }
                    } else {
                        close_temp = true;
                    }
                }
                if (drop_cur >= 0) close(drop_cur);
                if (drop_lim >= 0) close(drop_lim);
            }
            long cur = read_fd_long(cur_fd);
            long lim = read_fd_long(lim_fd);
            if (close_temp) {
                if (cur_fd >= 0) close(cur_fd);
                if (lim_fd >= 0) close(lim_fd);
            }
            PROC_POWER_INFO_ info = {};
            info.Number = (ULONG)i;
            info.MaxMhz = mx > 0 ? (ULONG)(mx / 1000) : 2000;
            info.CurrentMhz = cur > 0 ? (ULONG)(cur / 1000) : info.MaxMhz;
            info.MhzLimit = lim > 0 ? (ULONG)(lim / 1000) : info.MaxMhz;
            info.MaxIdleState = 1;
            dst[i] = info;
        }
        {
            tt::SysvScopedWrLock lk(g_cpufreq_lock);
            if (tt::try_vec_grow(g_cpufreq_snap, (size_t)n)) {
                g_cpufreq_snap.assign(dst, dst + n);
                g_cpufreq_snap_ms = now;
            }
        }
        return tt_poke_copy(out, dst, need) ? 0 : (LONG)0xC0000005u;
    }
    case 12: { /* SystemPowerInformation: legacy idle/thermal fields, no idle detection or thermal throttling here */
        struct { ULONG MaxIdlenessAllowed, Idleness, TimeRemaining; UCHAR CoolingMode; } spi = {};
        if (outl < sizeof spi) return (LONG)0xC0000023u;
        return tt_poke_copy(out, &spi, sizeof spi) ? 0 : (LONG)0xC0000005u;
    }
    case 14: case 15: { /* LastWakeTime, LastSleepTime */
        if (!out || outl < 8) return (LONG)0xC0000023u;
        tt_clock_sample s = tt_clock_sample_now();
        static pthread_mutex_t sleep_lock = PTHREAD_MUTEX_INITIALIZER;
        static uint64_t seen_bias_100ns = 0, last_sleep_it = 0, last_wake_it = 0;
        ULONGLONG val = 0;
        {
            tt::SysvScopedLock lk(sleep_lock);
            if (s.bias_100ns > 0) {
                if (s.bias_100ns > seen_bias_100ns) {
                    uint64_t delta = s.bias_100ns - seen_bias_100ns;
                    last_wake_it = s.intr;
                    last_sleep_it = s.intr > delta ? s.intr - delta : 0;
                    seen_bias_100ns = s.bias_100ns;
                }
                val = (level == 14) ? last_wake_it : last_sleep_it;
            }
        }
        return tt_poke_copy(out, &val, sizeof val) ? 0 : (LONG)0xC0000005u;
    }
    case 16: { /* SystemExecutionState */
        if (!out || outl < 4) return (LONG)0xC0000023u;
        ULONG state = 0x80000000u;
        return tt_poke_copy(out, &state, sizeof state) ? 0 : (LONG)0xC0000005u;
    }
    case 4: { /* SystemPowerCapabilities */
        if (outl < sizeof(SYSTEM_POWER_CAPABILITIES_)) return (LONG)0xC0000023u;
        SYSTEM_POWER_CAPABILITIES_ cap;
        fill_capabilities(&cap);
        return tt_poke_copy(out, &cap, sizeof cap) ? 0 : (LONG)0xC0000005u;
    }
    case 5: { /* SystemBatteryState */
        if (outl < 32) return (LONG)0xC0000023u; /* STATUS_BUFFER_TOO_SMALL */
        struct { BYTE AcOnLine, BatteryPresent, Charging, Discharging, Spare1[3], Tag; DWORD MaxCapacity, RemainingCapacity, Rate, EstimatedTime, DefaultAlert1, DefaultAlert2; } s = {};
        static_assert(sizeof s == 32);
        tt_battery_state b;
        tt_power_status_refresh(&b);
        s.AcOnLine = b.ac;
        s.BatteryPresent = b.present;
        if (b.present) {   /* mWh, mW (negative: discharging) and seconds (BATTERY_UNKNOWN_TIME unless it discharges), as documented */
            s.Charging = b.charging;
            s.Discharging = b.discharging;
            s.MaxCapacity = (DWORD)(b.full_uwh / 1000);
            s.RemainingCapacity = (DWORD)(b.now_uwh / 1000);
            s.Rate = b.discharging ? 0u - (DWORD)(b.rate_uw / 1000) : (DWORD)(b.rate_uw / 1000);
            s.EstimatedTime = b.discharging && b.rate_uw ? (DWORD)(b.now_uwh * 3600 / b.rate_uw) : 0xFFFFFFFF;
        }
        return tt_poke_copy(out, &s, sizeof s) ? 0 : (LONG)0xC0000005u;
    }
    }
    return (LONG)0xC000000Du; /* STATUS_INVALID_PARAMETER */
}

static WINAPI LONG tt_CallNtPowerInformation(int level, void *in, ULONG inl, void *out, ULONG outl)
{
    /* Win11 CallNtPowerInformation: no output buffer for these levels is INVALID_PARAMETER (oracle) */
    if ((level == 11 || level == 12) && (!out || outl == 0)) return (LONG)0xC000000Du;
    LONG st = tt_NtPowerInformation(level, in, inl, out, outl);
    if (level == 4 || level == 5 || level == 14 || level == 15 || level == 16)
        tt_set_last_error(0);
    return st;
}

/* ------------------------------------------------------------------ Legacy Power Scheme APIs */

static WINAPI BOOLEAN tt_CanUserWritePwrScheme(void) { return TRUE; }

static WINAPI BOOLEAN tt_GetPwrCapabilities(SYSTEM_POWER_CAPABILITIES_ *cap)
{
    if (!cap) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_writable(cap, sizeof(*cap))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    fill_capabilities(cap);
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_GetPwrDiskSpindownRange(UINT *max_val, UINT *min_val)
{
    if (!max_val || !min_val || !tt_mem_writable(max_val, sizeof(*max_val)) || !tt_mem_writable(min_val, sizeof(*min_val))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *max_val = 3600;
    *min_val = 3;
    return TRUE;
}

static WINAPI BOOLEAN tt_IsPwrSuspendAllowed(void)
{
    SYSTEM_POWER_CAPABILITIES_ cap;
    fill_capabilities(&cap);
    tt_set_last_error(0);
    return (cap.SystemS1 || cap.SystemS2 || cap.SystemS3) ? TRUE : FALSE;
}
static WINAPI BOOLEAN tt_IsPwrHibernateAllowed(void) { tt_set_last_error(0); return FALSE; }
static WINAPI BOOLEAN tt_IsPwrShutdownAllowed(void)  { tt_set_last_error(0); return TRUE; }

static WINAPI BOOLEAN tt_IsAdminOverrideActive(ADMINISTRATOR_POWER_POLICY_ *papp)
{
    if (!papp || !tt_mem_readable(papp, sizeof(*papp)))
        return FALSE;
    ADMINISTRATOR_POWER_POLICY_ copy = {};
    memcpy(&copy, papp, sizeof copy);
    /* Active only when non-default policy overrides are present and policy enforcement is enabled */
    bool non_zero = (copy.MinSleep != 0 || copy.MaxSleep != 0 ||
                     copy.MinVideoTimeout != 0 || copy.MaxVideoTimeout != 0 ||
                     copy.MinSpindownTimeout != 0 || copy.MaxSpindownTimeout != 0);
    tt::ScopedLock lk(g_pwr_lock);
    if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return (non_zero && g_admin_policy_set) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_SetSuspendState(BOOLEAN hibernate, BOOLEAN force_critical, BOOLEAN disable_wake)
{
    (void)force_critical; (void)disable_wake;
    if (!tt_privilege_enabled(19 /* SE_SHUTDOWN_PRIVILEGE */)) {
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
        return FALSE;
    }
    if (hibernate && !tt_IsPwrHibernateAllowed()) {
        tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */);
        return FALSE;
    }
    /* Never suspend the host OS; report policy/access refusal cleanly */
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}

static WINAPI BOOLEAN tt_GetActivePwrScheme(UINT *puiID)
{
    if (!puiID || !tt_mem_writable(puiID, sizeof(*puiID))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UINT id = 0;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        id = g_active_legacy_id;
    }
    if (!tt_poke(puiID, id)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOLEAN tt_ReadGlobalPwrPolicy(GLOBAL_POWER_POLICY_ *pGlobal)
{
    if (!pGlobal || !tt_mem_writable(pGlobal, sizeof(*pGlobal))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    GLOBAL_POWER_POLICY_ snap{};
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        snap = g_global_policy;
    }
    if (!tt_poke_copy(pGlobal, &snap, sizeof snap)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_WriteGlobalPwrPolicy(GLOBAL_POWER_POLICY_ *pGlobal)
{
    GLOBAL_POWER_POLICY_ copy{};
    if (!pGlobal || !tt_peek_copy(&copy, pGlobal, sizeof copy)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_pwr_lock);
    if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    g_global_policy = copy;
    return TRUE;
}

static WINAPI BOOLEAN tt_ReadPwrScheme(UINT uiID, POWER_POLICY_ *pPowerPolicy)
{
    if (!pPowerPolicy || !tt_mem_writable(pPowerPolicy, sizeof(*pPowerPolicy))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    POWER_POLICY_ snap{};
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        auto it = g_legacy_schemes.find(uiID);
        if (it == g_legacy_schemes.end()) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        snap = it->second.policy;
    }
    if (!tt_poke_copy(pPowerPolicy, &snap, sizeof snap)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOLEAN tt_WritePwrScheme(UINT *puiID, LPWSTR lpszName, LPWSTR lpszDescription, POWER_POLICY_ *pPowerPolicy)
{
    if (!puiID || !pPowerPolicy || !tt_mem_writable(puiID, sizeof(*puiID)) || !tt_mem_readable(pPowerPolicy, sizeof(*pPowerPolicy))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string name_str, desc_str;
    bool noom = false, doom = false;
    if (!tt_peek_guest_wstr(lpszName, name_str, true, &noom) ||
        !tt_peek_guest_wstr(lpszDescription, desc_str, true, &doom)) {
        tt_set_last_error((noom || doom) ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t nc = 0, nb = 0, dc = 0, db = 0;
    if (!tt::checked_add(name_str.size(), (size_t)1u, &nc) || !tt::checked_mul(nc, sizeof(WCHAR), &nb) || nb > UINT32_MAX ||
        !tt::checked_add(desc_str.size(), (size_t)1u, &dc) || !tt::checked_mul(dc, sizeof(WCHAR), &db) || db > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    UINT in_id = 0;
    memcpy(&in_id, puiID, sizeof in_id);
    POWER_POLICY_ policy{};
    memcpy(&policy, pPowerPolicy, sizeof policy);

    UINT out_id = in_id;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (out_id == (UINT)-1 /* NEWSCHEME */) {
            out_id = 0;
            while (g_legacy_schemes.count(out_id)) out_id++;
        }
        LegacyScheme *s = pwr_map_ensure(g_legacy_schemes, out_id);
        if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        s->id = out_id;
        if (lpszName) s->name = std::move(name_str);
        if (lpszDescription) s->desc = std::move(desc_str);
        s->policy = policy;
    }
    if (in_id == (UINT)-1 /* NEWSCHEME */) *puiID = out_id;
    return TRUE;
}

static WINAPI BOOLEAN tt_DeletePwrScheme(UINT uiIndex)
{
    tt::SysvScopedLock lk(g_pwr_lock);
    if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (uiIndex == g_active_legacy_id) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (!g_legacy_schemes.erase(uiIndex)) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOLEAN tt_SetActivePwrScheme(UINT uiID, GLOBAL_POWER_POLICY_ *lpGlobal, POWER_POLICY_ *lpPower)
{
    bool glob_ok = !lpGlobal || tt_mem_readable(lpGlobal, sizeof(*lpGlobal));
    GLOBAL_POWER_POLICY_ gcopy{};
    if (lpGlobal && glob_ok) gcopy = *lpGlobal;
    bool pwr_ok = !lpPower || tt_mem_readable(lpPower, sizeof(*lpPower));
    POWER_POLICY_ pcopy{};
    if (lpPower && pwr_ok) pcopy = *lpPower;

    tt::SysvScopedLock lk(g_pwr_lock);
    if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto it = g_legacy_schemes.find(uiID);
    if (it == g_legacy_schemes.end()) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    if (!glob_ok || !pwr_ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (lpGlobal) g_global_policy = gcopy;
    if (lpPower) it->second.policy = pcopy;
    g_active_legacy_id = uiID;
    if (uiID == 0) g_active_scheme_guid = GUID_BALANCED;
    else if (uiID == 1) g_active_scheme_guid = GUID_HIGH_PERF;
    else if (uiID == 2) g_active_scheme_guid = GUID_POWER_SAVER;
    return TRUE;
}

static WINAPI BOOLEAN tt_GetCurrentPowerPolicies(GLOBAL_POWER_POLICY_ *pGlobal, POWER_POLICY_ *pPower)
{
    if (!pGlobal || !pPower || !tt_mem_writable(pGlobal, sizeof(*pGlobal)) || !tt_mem_writable(pPower, sizeof(*pPower))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    GLOBAL_POWER_POLICY_ gsnap{};
    POWER_POLICY_ psnap{};
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        gsnap = g_global_policy;
        auto it = g_legacy_schemes.find(g_active_legacy_id);
        if (it != g_legacy_schemes.end()) psnap = it->second.policy;
    }
    if (!tt_poke_copy(pGlobal, &gsnap, sizeof gsnap) || !tt_poke_copy(pPower, &psnap, sizeof psnap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOLEAN tt_ReadProcessorPwrScheme(UINT uiID, MACHINE_PROCESSOR_POWER_POLICY_ *pPolicy)
{
    if (!pPolicy || !tt_mem_writable(pPolicy, sizeof(*pPolicy))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    MACHINE_PROCESSOR_POWER_POLICY_ snap{};
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        auto it = g_legacy_schemes.find(uiID);
        if (it == g_legacy_schemes.end()) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
        snap = it->second.proc;
    }
    if (!tt_poke_copy(pPolicy, &snap, sizeof snap)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOLEAN tt_WriteProcessorPwrScheme(UINT uiID, MACHINE_PROCESSOR_POWER_POLICY_ *pPolicy)
{
    MACHINE_PROCESSOR_POWER_POLICY_ copy{};
    if (!pPolicy || !tt_peek_copy(&copy, pPolicy, sizeof copy)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_pwr_lock);
    if (!init_power_state_locked()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto it = g_legacy_schemes.find(uiID);
    if (it == g_legacy_schemes.end()) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    it->second.proc = copy;
    return TRUE;
}

static WINAPI BOOLEAN tt_EnumPwrSchemes(PWRSCHEMESENUMPROC_ lpfn, LPARAM lParam)
{
    if (!lpfn || !tt_code_callable((const void *)lpfn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct EnumSchemesBox {
        std::vector<LegacyScheme> snapshot;
        void *gbuf = nullptr;
        ~EnumSchemesBox() { if (gbuf) tt_heap_free(gbuf); }
    };
    auto *box = new (std::nothrow) EnumSchemesBox();
    if (!box) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    struct BoxGuard { EnumSchemesBox *p; ~BoxGuard() { delete p; } } guard{ box };
    tt::UnwindUndo undo(box, [](void *p) { delete (EnumSchemesBox *)p; });
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        if (!init_power_state_locked() || !tt::try_vec_grow(box->snapshot, g_legacy_schemes.size())) {
            oom = true;
        } else {
            for (const auto &kv : g_legacy_schemes) {
                LegacyScheme cp = {};
                cp.id = kv.second.id;
                cp.policy = kv.second.policy;
                cp.proc = kv.second.proc;
                if (!tt::try_str_reserve(cp.name, kv.second.name.size()) ||
                    !tt::try_str_reserve(cp.desc, kv.second.desc.size())) {
                    oom = true;
                    break;
                }
                cp.name.assign(kv.second.name);
                cp.desc.assign(kv.second.desc);
                box->snapshot.push_back(std::move(cp));
            }
        }
    }
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (auto &s : box->snapshot) {
        size_t nchars = 0, nbytes = 0, dchars = 0, dbytes = 0, nalign = 0, desc_off = 0, total = 0;
        const size_t name_off = (sizeof(POWER_POLICY_) + 15u) & ~(size_t)15u;
        if (!tt::checked_add(s.name.size(), (size_t)1u, &nchars) ||
            !tt::checked_mul(nchars, sizeof(WCHAR), &nbytes) || nbytes > UINT32_MAX ||
            !tt::checked_add(s.desc.size(), (size_t)1u, &dchars) ||
            !tt::checked_mul(dchars, sizeof(WCHAR), &dbytes) || dbytes > UINT32_MAX ||
            !tt::checked_add(nbytes, (size_t)15u, &nalign) ||
            !tt::checked_add(name_off, nalign & ~(size_t)15u, &desc_off) ||
            !tt::checked_add(desc_off, dbytes, &total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        BYTE *gb = (BYTE *)tt_heap_alloc(total, true);
        if (!gb) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        box->gbuf = gb;
        auto *gpol = (POWER_POLICY_ *)gb;
        auto *gname = (WCHAR *)(gb + name_off);
        auto *gdesc = (WCHAR *)(gb + desc_off);
        *gpol = s.policy;
        if (!s.name.empty()) memcpy(gname, s.name.data(), s.name.size() * sizeof(WCHAR));
        gname[s.name.size()] = 0;
        if (!s.desc.empty()) memcpy(gdesc, s.desc.data(), s.desc.size() * sizeof(WCHAR));
        gdesc[s.desc.size()] = 0;
        BOOLEAN cont;
        if (!tt_code_callable((const void *)lpfn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        {
            tt::AppCall app;
            cont = lpfn(s.id, (DWORD)nbytes, gname, (DWORD)dbytes, gdesc, gpol, lParam);
        }
        box->gbuf = nullptr;
        tt_heap_free(gb);
        if (!cont) break;
    }
    return TRUE;
}

/* ------------------------------------------------------------------ Modern GUID Power Scheme APIs */

static WINAPI int tt_PowerDeterminePlatformRoleEx(ULONG version)
{
    /* Win11 answers every revision other than V2 (0, 3, 99, ~0 too) like V1, never Unspecified */
    pthread_once(&g_role_once, detect_platform_role);
    int role = g_platform_role_v2;
    if (version != 2 && role == PlatformRoleSlate_) return PlatformRoleMobile_;
    return role;
}

static WINAPI int tt_PowerDeterminePlatformRole(void)
{
    return tt_PowerDeterminePlatformRoleEx(1);
}

static WINAPI DWORD tt_PowerGetActiveScheme(HANDLE root, GUID **out)
{
    (void)root;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return ERROR_INVALID_PARAMETER;
    GUID cur;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        cur = g_active_scheme_guid;
    }
    GUID *p = (GUID *)tt_local_alloc(sizeof(GUID), false);
    if (!p) return ERROR_NOT_ENOUGH_MEMORY;
    *p = cur;
    if (!tt_probe_poke_copy(out, &p, sizeof(p))) {
        tt_LocalFree(p);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_PowerSetActiveScheme(HANDLE root, const GUID *scheme)
{
    GUID sg{};
    if (root || !pwr_peek_guid(scheme, &sg)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    int idx = scheme_index_locked(&sg);
    if (idx < 0) return ERROR_FILE_NOT_FOUND;
    g_active_scheme_guid = sg;
    g_active_legacy_id = (UINT)idx;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_PowerReadACValue(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size)
{ return read_value_impl(root, scheme, sub, setting, type, buf, size, true); }

static WINAPI DWORD tt_PowerReadDCValue(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size)
{ return read_value_impl(root, scheme, sub, setting, type, buf, size, false); }

static WINAPI DWORD tt_PowerReadACValueIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *v)
{
    bool has_scheme = false, has_sub = false;
    GUID sg{}, subg{}, setg{};
    if (!v || !tt_mem_writable(v, sizeof(*v)) ||
        !pwr_peek_guid(setting, &setg) ||
        !pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    DWORD val = 0;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        DWORD err = lookup_setting_locked(root, has_scheme ? &sg : nullptr, has_sub ? &subg : nullptr, setg, true, &val);
        if (err) return err;
    }
    return tt_poke(v, val) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_PowerReadDCValueIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *v)
{
    bool has_scheme = false, has_sub = false;
    GUID sg{}, subg{}, setg{};
    if (!v || !tt_mem_writable(v, sizeof(*v)) ||
        !pwr_peek_guid(setting, &setg) ||
        !pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    DWORD val = 0;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        DWORD err = lookup_setting_locked(root, has_scheme ? &sg : nullptr, has_sub ? &subg : nullptr, setg, false, &val);
        if (err) return err;
    }
    return tt_poke(v, val) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_PowerWriteACValueIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD val)
{ return write_index_impl(root, scheme, sub, setting, val, true); }

static WINAPI DWORD tt_PowerWriteDCValueIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD val)
{ return write_index_impl(root, scheme, sub, setting, val, false); }

static WINAPI DWORD tt_PowerEnumerate(HANDLE root, const GUID *scheme, const GUID *sub, DWORD spec, ULONG index, BYTE *buf, DWORD *size)
{
    if (root || !size || !tt_mem_writable(size, sizeof(*size))) return ERROR_INVALID_PARAMETER;
    if (scheme && !tt_mem_readable(scheme, sizeof(*scheme))) return ERROR_INVALID_PARAMETER;
    if (sub && !tt_mem_readable(sub, sizeof(*sub))) return ERROR_INVALID_PARAMETER;
    std::vector<GUID> items;
    if (spec == 16 /* ACCESS_SCHEME */) {
        items = { GUID_BALANCED, GUID_HIGH_PERF, GUID_POWER_SAVER };
        tt::SysvScopedLock lk(g_pwr_lock);
        auto &cs = pwr_ext().custom_schemes;
        if (!tt::try_vec_grow(items, items.size() + cs.size())) return ERROR_NOT_ENOUGH_MEMORY;
        for (const auto &kv : cs) items.push_back(kv.first);
    } else if (spec == 17 /* ACCESS_SUBGROUP */) {
        items = { SUB_VIDEO, SUB_SLEEP, SUB_BUTTONS, SUB_PROC, SUB_DISK, SUB_BATTERY };
    } else if (spec == 18 /* ACCESS_INDIVIDUAL_SETTING */) {
        for (const auto &e : g_pwr_settings) {
            if (!sub || guid_eq(*sub, NO_SUBGROUP) || guid_eq(e.subgroup, *sub))
                items.push_back(e.setting);
        }
    } else {
        return ERROR_INVALID_PARAMETER;
    }
    if (index >= items.size()) return ERROR_NO_MORE_ITEMS;
    if (!buf || *size < sizeof(GUID)) {
        DWORD prev = *size;
        *size = sizeof(GUID);
        return (!buf && prev >= sizeof(GUID)) ? ERROR_SUCCESS : ERROR_MORE_DATA;
    }
    if (!tt_mem_writable(buf, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    memcpy(buf, &items[index], sizeof(GUID));
    *size = sizeof(GUID);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_PowerReadFriendlyName(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, BYTE *buf, DWORD *size)
{
    if (!size || !tt_mem_writable(size, sizeof(*size))) return ERROR_INVALID_PARAMETER;
    bool has_scheme = false, has_sub = false, has_set = false;
    GUID sg{}, subg{}, setg{};
    if (!pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg) ||
        !pwr_peek_opt_guid(setting, &has_set, &setg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf snap;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto &tm = pwr_ext().text_meta;
        auto it = tm.find({ sg, subg, setg });
        if (it == tm.end() && has_scheme && (has_sub || has_set))
            it = tm.find({ {}, subg, setg });
        if (it != tm.end() && !it->second.friendly.empty()) {
            if (root) return ERROR_INVALID_PARAMETER;
            if (!it->second.friendly.clone(snap)) return ERROR_NOT_ENOUGH_MEMORY;
            found = true;
        }
    }
    if (found) return pwr_copy_out(snap, buf, size);
    const char *name = nullptr;
    if (has_set) {
        for (const auto &e : g_pwr_settings) {
            if (guid_eq(e.setting, setg)) { name = e.name; break; }
        }
    } else if (has_sub) {
        if (guid_eq(subg, SUB_VIDEO))        name = "Display";
        else if (guid_eq(subg, SUB_SLEEP))   name = "Sleep";
        else if (guid_eq(subg, SUB_BUTTONS)) name = "Power buttons and lid";
        else if (guid_eq(subg, SUB_PROC))    name = "Processor power management";
        else if (guid_eq(subg, SUB_DISK))    name = "Hard disk";
        else if (guid_eq(subg, SUB_BATTERY)) name = "Battery";
    } else if (has_scheme) {
        if (guid_eq(sg, GUID_BALANCED))         name = "Balanced";
        else if (guid_eq(sg, GUID_HIGH_PERF))   name = "High performance";
        else if (guid_eq(sg, GUID_POWER_SAVER)) name = "Power saver";
    }
    if (!name) return ERROR_FILE_NOT_FOUND;
    if (root) return ERROR_INVALID_PARAMETER;
    WCHAR *w = tt_a2w(name, -1, 65001);
    if (!w) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD need = (DWORD)(tt_wcslen(w) + 1) * sizeof(WCHAR);
    if (!buf) { free(w); *size = need; return ERROR_SUCCESS; }
    if (*size < need) { free(w); *size = need; return ERROR_MORE_DATA; }
    if (!tt_mem_writable(buf, need)) { free(w); return ERROR_INVALID_PARAMETER; }
    memcpy(buf, w, need);
    free(w);
    *size = need;
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ Power Notification APIs */

/* 0 = ok, 1 = OOM, 2 = poke fault (always cleans up listener and deletes e on failure). Caller reads e->listener BEFORE calling. */
static int pwr_register_and_publish(PwrNotifyEntry *e, void *reg_handle_slot, int *out_mode = nullptr)
{
    uint64_t my_gen = 0;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        if (!tt::try_hash_insert_probe(g_live_pwr_notify)) {
            uint32_t lid = e->listener;
            lk.unlock();
            if (lid) tt_power_unlisten(lid);
            delete e;
            return 1;
        }
        my_gen = ++g_pwr_notify_gen;
        e->gen = my_gen;
        g_live_pwr_notify.insert(e);
        if (out_mode) {
            if (guid_eq(g_active_scheme_guid, GUID_HIGH_PERF)) *out_mode = 3; /* HighPerformance */
            else if (guid_eq(g_active_scheme_guid, GUID_POWER_SAVER)) *out_mode = 0; /* BatterySaver */
        }
    }
    /* Single pointer-width store so concurrent readers and write watchpoints never see a torn handle. */
    if (!tt_poke((void **)reg_handle_slot, (void *)e)) {
        bool owned = false;
        uint32_t lid = 0;
        {
            tt::SysvScopedLock lk(g_pwr_lock);
            auto it = g_live_pwr_notify.find(e);
            if (it != g_live_pwr_notify.end() && (*it)->gen == my_gen) {
                lid = e->listener;
                g_live_pwr_notify.erase(it);
                tt::kill_magic(e->magic);
                owned = true;
            }
        }
        if (owned) {
            if (lid) tt_power_unlisten(lid);
            delete e;
        }
        return 2;
    }
    return 0;
}

static WINAPI DWORD tt_PowerRegisterSuspendResumeNotification(DWORD flags, HANDLE recipient, HANDLE *reg_handle)
{
    if ((flags != 0 && flags != 2) || !recipient || !reg_handle || !tt_mem_writable(reg_handle, sizeof(*reg_handle)))
        return ERROR_INVALID_PARAMETER;
    tt_power_subscribe sub = {};
    if (flags == 2 /* DEVICE_NOTIFY_CALLBACK */) {
        if (!tt_probe_peek_copy(&sub, recipient, sizeof sub)) return ERROR_INVALID_PARAMETER;
        if (!sub.cb || !tt_code_callable((const void *)sub.cb)) return ERROR_INVALID_PARAMETER;
    }
    auto *e = new (std::nothrow) PwrNotifyEntry{ PWR_NOTIFY_MAGIC, 1, tt_power_new_id(), 0 };
    if (!e) return ERROR_NOT_ENOUGH_MEMORY;
    const uint32_t id = e->listener;
    int rc = pwr_register_and_publish(e, reg_handle);
    if (rc == 1) return ERROR_NOT_ENOUGH_MEMORY;
    if (rc == 2) return ERROR_INVALID_PARAMETER;
    tt_power_listen(id, nullptr, flags == 0 ? (HWND)recipient : nullptr, nullptr, flags == 2 ? &sub : nullptr);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_PowerUnregisterSuspendResumeNotification(HANDLE h)
{
    if (!h) return ERROR_INVALID_PARAMETER;
    auto *e = (PwrNotifyEntry *)h;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = g_live_pwr_notify.find(e);
        if (it == g_live_pwr_notify.end()) return ERROR_INVALID_PARAMETER;
        if (e->magic != PWR_NOTIFY_MAGIC || e->kind != 1) return ERROR_INVALID_HANDLE;
        g_live_pwr_notify.erase(it);
    }
    tt_power_unlisten(e->listener);
    tt::kill_magic(e->magic);
    delete e;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_PowerSettingRegisterNotification(const GUID *setting, DWORD flags, HANDLE recipient, HANDLE *reg_handle)
{
    GUID g{};
    if (!setting || !tt_peek_copy(&g, setting, sizeof g) || !recipient || !reg_handle ||
        !tt_mem_writable(reg_handle, sizeof(*reg_handle)) || flags > 2)
        return ERROR_INVALID_PARAMETER;
    if (flags == 1 /* DEVICE_NOTIFY_SERVICE_HANDLE */)
        return 1083u /* ERROR_SERVICE_NOT_IN_EXE */;
    tt_power_subscribe sub = {};
    if (flags == 2 /* DEVICE_NOTIFY_CALLBACK */) {
        if (!tt_peek_copy(&sub, recipient, sizeof sub)) return ERROR_INVALID_PARAMETER;
        if (!sub.cb || !tt_code_callable((const void *)sub.cb)) return ERROR_INVALID_PARAMETER;
    }
    auto *e = new (std::nothrow) PwrNotifyEntry{ PWR_NOTIFY_MAGIC, 2, tt_power_new_id(), 0 };
    if (!e) return ERROR_NOT_ENOUGH_MEMORY;
    const uint32_t id = e->listener;
    int rc = pwr_register_and_publish(e, reg_handle);
    if (rc == 1) return ERROR_NOT_ENOUGH_MEMORY;
    if (rc == 2) return ERROR_INVALID_PARAMETER;
    if (flags == 2) tt_power_listen(id, &g, nullptr, nullptr, &sub);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_PowerSettingUnregisterNotification(HANDLE h)
{
    if (!h) return ERROR_INVALID_PARAMETER;
    auto *e = (PwrNotifyEntry *)h;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = g_live_pwr_notify.find(e);
        if (it == g_live_pwr_notify.end()) return ERROR_INVALID_PARAMETER;
        if (e->magic != PWR_NOTIFY_MAGIC || e->kind != 2) return ERROR_INVALID_HANDLE;
        g_live_pwr_notify.erase(it);
    }
    tt_power_unlisten(e->listener);
    tt::kill_magic(e->magic);
    delete e;
    return ERROR_SUCCESS;
}

static WINAPI HRESULT tt_PowerRegisterForEffectivePowerModeNotifications(ULONG version, EFFECTIVE_POWER_MODE_CALLBACK_ cb, void *ctx, void **reg_handle)
{
    if (version < 1 || version > 2 || !cb || !reg_handle || !tt_mem_writable(reg_handle, sizeof(*reg_handle)))
        return E_INVALIDARG;
    auto *e = new (std::nothrow) PwrNotifyEntry{ PWR_NOTIFY_MAGIC, 3, 0, 0 };
    if (!e) {
        (void)tt_poke(reg_handle, (void *)nullptr);
        return E_OUTOFMEMORY;
    }
    /* Windows synchronously invokes the callback once on registration with the current mode */
    int mode = 2; /* EffectivePowerModeBalanced */
    int rc = pwr_register_and_publish(e, reg_handle, &mode);
    if (rc == 1) {
        (void)tt_poke(reg_handle, (void *)nullptr);
        return E_OUTOFMEMORY;
    }
    if (rc == 2) return E_POINTER;
    if (tt_code_callable((const void *)cb)) {
        tt::AppCall app;
        cb(mode, ctx);
    }
    return S_OK;
}

static WINAPI HRESULT tt_PowerUnregisterFromEffectivePowerModeNotifications(void *h)
{
    if (!h) return E_INVALIDARG;
    auto *e = (PwrNotifyEntry *)h;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = g_live_pwr_notify.find(e);
        if (it == g_live_pwr_notify.end() || e->magic != PWR_NOTIFY_MAGIC || e->kind != 3)
            return E_INVALIDARG;
        g_live_pwr_notify.erase(it);
    }
    tt::kill_magic(e->magic);
    delete e;
    return S_OK;
}

/* ------------------------------------------------------------------ Extended Win10/11/26100 Power Management APIs (101 exports) */
namespace {
/* Power extension state (PwrExtState / pwr_ext / pwr_norm / pwr_copy_out defined above) */
static DWORD pwr_copy_wstr(const char *ascii, BYTE *buf, DWORD *size)
{
    if (!size || !tt_mem_writable(size, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    WCHAR *w = tt_a2w(ascii, -1, 65001);
    if (!w) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD need = (DWORD)(tt_wcslen(w) + 1u) * (DWORD)sizeof(WCHAR);
    if (!buf) { free(w); *size = need; return ERROR_SUCCESS; }
    if (*size < need) { free(w); *size = need; return ERROR_MORE_DATA; }
    if (!tt_mem_writable(buf, need)) { free(w); return ERROR_INVALID_PARAMETER; }
    memcpy(buf, w, need);
    free(w);
    *size = need;
    return ERROR_SUCCESS;
}
static HANDLE pwr_alloc_handle_locked(uint32_t kind)
{
    auto &ex = pwr_ext();
    if (!tt::try_alloc_probe(sizeof(decltype(ex.handles)::value_type) + 64u)) return nullptr;
    HANDLE h = (HANDLE)ex.next_handle;
    ex.next_handle += 4u;
    ex.handles.emplace(h, kind);
    return h;
}
static DWORD pwr_close_handle(HANDLE h, uint32_t kind)
{
    if (!h) return ERROR_INVALID_HANDLE;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto &ex = pwr_ext();
    auto it = ex.handles.find(h);
    if (it == ex.handles.end() || it->second != kind) return ERROR_INVALID_HANDLE;
    ex.handles.erase(it);
    return ERROR_SUCCESS;
}
} // namespace

static WINAPI BOOLEAN tt_DevicePowerOpen(ULONG flags)
{
    (void)flags;
    tt::ScopedLock lk(g_pwr_lock);
    pwr_ext().device_power_open = true;
    return TRUE;
}
static WINAPI BOOLEAN tt_DevicePowerClose(void)
{
    tt::ScopedLock lk(g_pwr_lock);
    pwr_ext().device_power_open = false;
    return TRUE;
}
static WINAPI BOOLEAN tt_DevicePowerEnumDevices(ULONG query_index, ULONG interp_flags, ULONG query_flags,
                                                BYTE *ret_buf, ULONG *buf_size)
{
    (void)query_flags;
    if (!buf_size || !tt_mem_writable(buf_size, sizeof(ULONG))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    bool open = false, wake_enabled = false;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        open = pwr_ext().device_power_open;
        wake_enabled = pwr_ext().acpi_wake_enabled;
    }
    if (!open) {
        *buf_size = 0;
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    if (((interp_flags & 0x08000000u /* DEVICEPOWER_FILTER_WAKEENABLED */) && !wake_enabled) || query_index >= 1) {
        *buf_size = 0;
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    static const char16_t kDevName[] = u"System ACPI Power Device";
    static const char16_t kDevHwid[] = u"ACPI\\PNP0C0C\\0";
    const char16_t *src = (interp_flags & 0x80000000u /* DEVICEPOWER_HARDWAREID */) ? kDevHwid : kDevName;
    ULONG need = (ULONG)((std::char_traits<char16_t>::length(src) + 1) * sizeof(char16_t));
    if (!ret_buf || *buf_size < need) {
        *buf_size = need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(ret_buf, need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memcpy(ret_buf, src, need);
    *buf_size = need;
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI DWORD tt_DevicePowerSetDeviceState(const WCHAR *desc, ULONG flags, const void *data)
{
    (void)data;
    constexpr DWORD kErrorNotFound = 1168u; /* ERROR_NOT_FOUND (Win11 26100 S149-OPEN-20) */
    if (!desc) return kErrorNotFound;
    std::u16string s;
    bool oom = false;
    if (!tt_peek_guest_wstr(desc, s, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (s.empty() || (!tt_u16_ascii_ieq(s, "System ACPI Power Device") && !tt_u16_ascii_ieq(s, "ACPI\\PNP0C0C\\0")))
        return kErrorNotFound;
    constexpr ULONG SET_WAKE   = 0x00000001u; /* DEVICEPOWER_SET_WAKEENABLED */
    constexpr ULONG CLEAR_WAKE = 0x00000002u; /* DEVICEPOWER_CLEAR_WAKEENABLED */
    constexpr ULONG HWID_FLAG  = 0x80000000u; /* DEVICEPOWER_HARDWAREID */
    ULONG op = flags & ~HWID_FLAG;
    if (op != SET_WAKE && op != CLEAR_WAKE) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    pwr_ext().acpi_wake_enabled = (op == SET_WAKE);
    return ERROR_SUCCESS;
}

static WINAPI BOOLEAN tt_ValidatePowerPolicies(GLOBAL_POWER_POLICY_ *global_pol, POWER_POLICY_ *pol)
{
    if (global_pol && !tt_mem_writable(global_pol, sizeof(*global_pol))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (pol && !tt_mem_writable(pol, sizeof(*pol))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    return TRUE;
}
static WINAPI BOOLEAN tt_LoadCurrentPwrScheme(HWND hwnd, HINSTANCE hinst, const char *cmdline, int show)
{
    (void)hwnd; (void)hinst; (void)cmdline; (void)show;
    return TRUE;
}
static WINAPI BOOLEAN tt_MergeLegacyPwrScheme(HWND hwnd, HINSTANCE hinst, const char *cmdline, int show)
{
    (void)hwnd; (void)hinst; (void)cmdline; (void)show;
    return TRUE;
}
static WINAPI BOOLEAN tt_GUIDFormatToGlobalPowerPolicy(const GUID *scheme, GLOBAL_POWER_POLICY_ *out)
{ (void)scheme; return tt_ReadGlobalPwrPolicy(out); }
static WINAPI BOOLEAN tt_GUIDFormatToPowerPolicy(const GUID *scheme, POWER_POLICY_ *out)
{ (void)scheme; UINT id = 0; tt_GetActivePwrScheme(&id); return tt_ReadPwrScheme(id, out); }
static WINAPI BOOLEAN tt_PowerPolicyToGUIDFormat(const GLOBAL_POWER_POLICY_ *g, const POWER_POLICY_ *p)
{
    if (g && !tt_mem_readable(g, sizeof(*g))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (p && !tt_mem_readable(p, sizeof(*p))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI void tt_PowerDebugDifPowerPolicies(const void *a, const void *b, const void *c, const void *d) { (void)a; (void)b; (void)c; (void)d; }
static WINAPI void tt_PowerDebugDifSystemPowerPolicies(const void *a, const void *b, const void *c, const void *d) { (void)a; (void)b; (void)c; (void)d; }
static WINAPI void tt_PowerDebugDumpPowerPolicy(const char *tag, const void *p, DWORD flags) { (void)tag; (void)p; (void)flags; }
static WINAPI void tt_PowerDebugDumpPowerScheme(const char *tag, const void *p, DWORD flags) { (void)tag; (void)p; (void)flags; }
static WINAPI void tt_PowerDebugDumpSystemPowerCapabilities(const char *tag, const void *p, DWORD flags) { (void)tag; (void)p; (void)flags; }
static WINAPI void tt_PowerDebugDumpSystemPowerPolicy(const char *tag, const void *p, DWORD flags) { (void)tag; (void)p; (void)flags; }

static WINAPI DWORD tt_PowerDeleteScheme(HANDLE root, const GUID *scheme)
{
    GUID sg{};
    if (root || !pwr_peek_guid(scheme, &sg)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    if (guid_eq(sg, g_active_scheme_guid)) return ERROR_INVALID_PARAMETER;
    if (!pwr_ext().custom_schemes.erase(sg)) return ERROR_FILE_NOT_FOUND;
    auto of = [&](const auto &kv) { return guid_eq(kv.first.scheme, sg); };
    std::erase_if(pwr_ext().custom_ac, of); std::erase_if(pwr_ext().custom_dc, of); std::erase_if(pwr_ext().text_meta, of);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerDuplicateScheme(HANDLE root, const GUID *src, GUID **dst_out)
{
    if (root || !src || !tt_mem_readable(src, sizeof(GUID)) || !dst_out || !tt_mem_writable(dst_out, sizeof(GUID *)))
        return ERROR_INVALID_PARAMETER;
    const GUID from = *src;
    GUID dst{}, *made = nullptr;
    if (*dst_out && tt_mem_readable(*dst_out, sizeof(GUID))) {
        dst = **dst_out;
    } else {
        auto pCg = (HRESULT (WINAPI *)(GUID *))TT_CACHED_FN("ole32", "CoCreateGuid");
        if (pCg) pCg(&dst);
        else { static std::atomic<DWORD> seq{1}; dst = from; DWORD d1 = seq.fetch_add(1u, std::memory_order_relaxed); DWORD cur = 0; memcpy(&cur, &dst, 4); cur ^= d1; memcpy(&dst, &cur, 4); }
        if (!(made = (GUID *)tt_local_alloc(sizeof(GUID), false))) return ERROR_NOT_ENOUGH_MEMORY;
        *made = dst;
    }
    DWORD err = ERROR_SUCCESS;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        /* a scheme of its own: it names the built-in one it comes from, not its source. Bug: chains, in which a cycle (A from
         * B, B from A again) or a ninth copy was "Balanced", and a copy was lost with its source */
        int si = scheme_index_locked(&from);
        if (si < 0) err = ERROR_FILE_NOT_FOUND;
        else if (scheme_index_locked(&dst) >= 0) err = ERROR_ALREADY_EXISTS;   /* (PowerDuplicateScheme's page) */
        else {
            auto &x = pwr_ext();
            using ValEntry = std::pair<PwrSchemeKey, decltype(x.custom_ac)::mapped_type>;
            std::vector<ValEntry> cloned_ac, cloned_dc;
            auto collect_vals = [&](const auto &m, std::vector<ValEntry> &out) -> bool {
                for (const auto &kv : m) {
                    if (!guid_eq(kv.first.scheme, from)) continue;
                    if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
                    out.emplace_back(PwrSchemeKey{ dst, kv.first.sub, kv.first.setting }, kv.second);
                }
                return true;
            };
            std::vector<std::pair<PwrSchemeKey, PwrTextMeta>> cloned_tm;
            if (!collect_vals(x.custom_ac, cloned_ac) || !collect_vals(x.custom_dc, cloned_dc)) {
                err = ERROR_NOT_ENOUGH_MEMORY;
            }
            if (!err) {
                for (const auto &kv : x.text_meta) {
                    if (!guid_eq(kv.first.scheme, from)) continue;
                    PwrTextMeta cm;
                    if (!kv.second.friendly.clone(cm.friendly) || !kv.second.desc.clone(cm.desc) || !kv.second.icon.clone(cm.icon) ||
                        !tt::try_vec_grow(cloned_tm, cloned_tm.size() + 1u)) {
                        err = ERROR_NOT_ENOUGH_MEMORY;
                        break;
                    }
                    cloned_tm.emplace_back(PwrSchemeKey{ dst, kv.first.sub, kv.first.setting }, std::move(cm));
                }
            }
            if (!err) {
                size_t b_cs = sizeof(decltype(x.custom_schemes)::value_type) + 64u;
                size_t b_ac = 0, b_dc = 0, b_tm = 0, tot = b_cs;
                if (__builtin_mul_overflow(cloned_ac.size(), sizeof(decltype(x.custom_ac)::value_type) + 64u, &b_ac) ||
                    __builtin_mul_overflow(cloned_dc.size(), sizeof(decltype(x.custom_dc)::value_type) + 64u, &b_dc) ||
                    __builtin_mul_overflow(cloned_tm.size(), sizeof(decltype(x.text_meta)::value_type) + 64u, &b_tm) ||
                    __builtin_add_overflow(tot, b_ac, &tot) ||
                    __builtin_add_overflow(tot, b_dc, &tot) ||
                    __builtin_add_overflow(tot, b_tm, &tot) ||
                    !tt::try_alloc_probe(tot)) {
                    err = ERROR_NOT_ENOUGH_MEMORY;
                } else {
                    x.custom_schemes.emplace(dst, si == 0 ? GUID_BALANCED : si == 1 ? GUID_HIGH_PERF : GUID_POWER_SAVER);
                    for (auto &kv : cloned_ac) x.custom_ac.insert_or_assign(kv.first, kv.second);
                    for (auto &kv : cloned_dc) x.custom_dc.insert_or_assign(kv.first, kv.second);
                    for (auto &kv : cloned_tm) x.text_meta.insert_or_assign(kv.first, std::move(kv.second));
                }
            }
        }
    }
    if (err != ERROR_FILE_NOT_FOUND) tt_set_last_error(err ? ERROR_INVALID_PARAMETER : 0);   /* (Windows 26100, sweep156 runs.PowerDuplicateScheme) */
    if (err) { tt_LocalFree(made); return err; }
    if (made) *dst_out = made;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerImportPowerScheme(HANDLE root, const WCHAR *path, GUID **dst_out)
{
    if (root || !path || !dst_out || !tt_mem_writable(dst_out, sizeof(GUID *))) return ERROR_INVALID_PARAMETER;
    std::u16string ps;
    bool oom = false;
    if (!tt_peek_guest_wstr(path, ps, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (ps.empty()) return ERROR_INVALID_PARAMETER;
    return tt_PowerDuplicateScheme(nullptr, &GUID_BALANCED, dst_out);
}
static WINAPI DWORD tt_PowerRestoreDefaultPowerSchemes(void)
{
    tt::SysvScopedLock lk(g_pwr_lock);
    g_active_scheme_guid = GUID_BALANCED;
    g_active_legacy_id = 0;
    pwr_ext().custom_schemes.clear();
    pwr_ext().custom_ac.clear();
    pwr_ext().custom_dc.clear();
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReplaceDefaultPowerSchemes(void) { return tt_PowerRestoreDefaultPowerSchemes(); }
static WINAPI DWORD tt_PowerCanRestoreIndividualDefaultPowerScheme(const GUID *scheme)
{
    if (!scheme || !tt_mem_readable(scheme, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    return (guid_eq(*scheme, GUID_BALANCED) || guid_eq(*scheme, GUID_HIGH_PERF) || guid_eq(*scheme, GUID_POWER_SAVER))
        ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
}
static WINAPI DWORD tt_PowerRestoreIndividualDefaultPowerScheme(const GUID *scheme)
{
    DWORD rc = tt_PowerCanRestoreIndividualDefaultPowerScheme(scheme);
    if (rc != ERROR_SUCCESS) return rc;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReapplyActiveScheme(void) { return ERROR_SUCCESS; }
static WINAPI DWORD tt_PowerApplySettingChanges(const GUID *sub, const GUID *setting)
{
    if (sub && !tt_mem_readable(sub, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    if (setting && !tt_mem_readable(setting, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerApplyPowerRequestOverride(void) { return ERROR_SUCCESS; }
static WINAPI DWORD tt_PowerCleanupOverrides(void) { return ERROR_SUCCESS; }

static WINAPI DWORD tt_PowerGetActualOverlayScheme(GUID *out)
{
    if (!out || !tt_mem_writable(out, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    GUID snap{};
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        snap = pwr_ext().active_overlay;
    }
    return tt_poke_copy(out, &snap, sizeof snap) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PowerGetEffectiveOverlayScheme(GUID *out) { return tt_PowerGetActualOverlayScheme(out); }
static WINAPI DWORD tt_PowerSetActiveOverlayScheme(const GUID *overlay)
{
    GUID g{};
    if (!pwr_peek_guid(overlay, &g)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    pwr_ext().active_overlay = g;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerGetOverlaySchemes(HANDLE root, GUID *buf, DWORD *count)
{
    (void)root; (void)buf;
    if (!count || !tt_mem_writable(count, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    *count = 0;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerGetProfiles(void *buf, DWORD *size)
{
    if (!size || !tt_mem_writable(size, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    *size = 0;
    (void)buf;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerRefreshProfileSettings(const GUID *scheme)
{
    if (scheme && !tt_mem_readable(scheme, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadProfileAlias(HANDLE root, const GUID *profile, const GUID *sub, GUID *alias_out)
{
    (void)root; (void)sub;
    if (!profile || !alias_out || !tt_mem_readable(profile, sizeof(GUID)) || !tt_mem_writable(alias_out, sizeof(GUID)))
        return ERROR_INVALID_PARAMETER;
    *alias_out = *profile;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerGetUserConfiguredACPowerMode(GUID *out)
{
    if (!out || !tt_mem_writable(out, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    GUID snap{};
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        snap = pwr_ext().ac_power_mode;
    }
    return tt_poke_copy(out, &snap, sizeof snap) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PowerGetUserConfiguredDCPowerMode(GUID *out)
{
    if (!out || !tt_mem_writable(out, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    GUID snap{};
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        snap = pwr_ext().dc_power_mode;
    }
    return tt_poke_copy(out, &snap, sizeof snap) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PowerSetUserConfiguredACPowerMode(const GUID *mode)
{
    GUID g{};
    if (!pwr_peek_guid(mode, &g)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    pwr_ext().ac_power_mode = g;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerSetUserConfiguredDCPowerMode(const GUID *mode)
{
    GUID g{};
    if (!pwr_peek_guid(mode, &g)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    pwr_ext().dc_power_mode = g;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerGetAdaptiveStandbyDiagnostics(DWORD flags, void *buf, DWORD *size)
{
    /* Win11 26100 (S150-OPEN-16 / S149-OPEN-20): confirmed @12 (3 args); NULL arg3 -> ERROR_INVALID_PARAMETER (87);
     * non-NULL writable arg3 -> writes *arg3 and returns ERROR_NOT_SUPPORTED (50). */
    (void)flags; (void)buf;
    if (!size || !tt_mem_writable(size, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    constexpr DWORD kDiagSize = 32u;
    if (!tt_poke(size, kDiagSize)) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI LONG tt_PowerInformationWithPrivileges(int level, void *in, ULONG inl, void *out, ULONG outl)
{
    return tt_CallNtPowerInformation(level, in, inl, out, outl);
}

static WINAPI DWORD tt_PowerOpenSystemPowerKey(HANDLE *phKey, DWORD access, BOOL create)
{
    (void)access; (void)create;
    if (!phKey || !tt_mem_writable(phKey, sizeof(HANDLE))) return ERROR_INVALID_PARAMETER;
    *phKey = nullptr;
    return ERROR_ACCESS_DENIED;
}
static WINAPI DWORD tt_PowerOpenUserPowerKey(HANDLE *phKey, DWORD access, BOOL create)
{
    (void)access; (void)create;
    if (!phKey || !tt_mem_writable(phKey, sizeof(HANDLE))) return ERROR_INVALID_PARAMETER;
    *phKey = nullptr;
    return ERROR_ACCESS_DENIED;
}
static WINAPI DWORD tt_PowerSettingAccessCheck(DWORD access_flags, const GUID *power_guid)
{
    if (access_flags > 27u) return ERROR_INVALID_PARAMETER;
    if (power_guid) {
        if (!tt_mem_readable(power_guid, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
        return ERROR_SUCCESS;
    }
    /* Global accessors allow NULL PowerGuid; per-setting/scheme/subgroup accessors require a GUID (Win11). */
    switch (access_flags) {
    case 19u /* ACCESS_ACTIVE_SCHEME */:
    case 20u /* ACCESS_CREATE_SCHEME */:
    case 25u /* ACCESS_PROFILE */:
    case 27u /* ACCESS_ACTIVE_OVERLAY_SCHEME */:
        return ERROR_SUCCESS;
    default:
        return ERROR_INVALID_PARAMETER;
    }
}
static WINAPI DWORD tt_PowerSettingAccessCheckEx(DWORD access_flags, const GUID *power_guid, DWORD regsam)
{
    (void)regsam;
    return tt_PowerSettingAccessCheck(access_flags, power_guid);
}

static WINAPI DWORD tt_PowerCreateSetting(HANDLE root, const GUID *sub, const GUID *setting)
{
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(sub, &subg) || !pwr_peek_guid(setting, &setg))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    if (!pwr_map_ensure(pwr_ext().meta, std::pair<GUID, GUID>{ subg, setg })) return ERROR_NOT_ENOUGH_MEMORY;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerCreatePossibleSetting(HANDLE root, const GUID *sub, const GUID *setting, ULONG idx)
{
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(sub, &subg) || !pwr_peek_guid(setting, &setg))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    if (!pwr_possible_ensure(subg, setg, idx)) return ERROR_NOT_ENOUGH_MEMORY;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerRemovePowerSetting(const GUID *sub, const GUID *setting)
{
    GUID subg{}, setg{};
    if (!pwr_peek_guid(sub, &subg) || !pwr_peek_guid(setting, &setg))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    return pwr_ext().meta.erase({ subg, setg }) > 0 ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND;
}
static WINAPI DWORD tt_PowerEnumerateSettings(void *a, void *b)
{ (void)a; (void)b; return ERROR_NO_MORE_ITEMS; }
static WINAPI BOOLEAN tt_PowerIsSettingRangeDefined(const GUID *sub, const GUID *setting)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (!pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg)) return FALSE;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto it = pwr_ext().meta.find({ subg, setg });
    if (it != pwr_ext().meta.end()) return it->second.range_set ? TRUE : FALSE;
    return TRUE;
}

static WINAPI DWORD tt_PowerReadACDefaultIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *out)
{ return tt_PowerReadACValueIndex(root, scheme, sub, setting, out); }
static WINAPI DWORD tt_PowerReadDCDefaultIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *out)
{ return tt_PowerReadDCValueIndex(root, scheme, sub, setting, out); }
static WINAPI DWORD tt_PowerReadACValueIndexEx(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *out, void *a6, void *a7)
{ (void)a6; (void)a7; return tt_PowerReadACValueIndex(root, scheme, sub, setting, out); }
static WINAPI DWORD tt_PowerReadDCValueIndexEx(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *out, void *a6, void *a7)
{ (void)a6; (void)a7; return tt_PowerReadDCValueIndex(root, scheme, sub, setting, out); }
static WINAPI DWORD tt_PowerWriteACDefaultIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD val)
{ return tt_PowerWriteACValueIndex(root, scheme, sub, setting, val); }
static WINAPI DWORD tt_PowerWriteDCDefaultIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD val)
{ return tt_PowerWriteDCValueIndex(root, scheme, sub, setting, val); }
static WINAPI DWORD tt_PowerWriteACProfileIndex(const GUID *scheme, const GUID *sub, const GUID *setting, DWORD val)
{ return tt_PowerWriteACValueIndex(nullptr, scheme, sub, setting, val); }
static WINAPI DWORD tt_PowerWriteDCProfileIndex(const GUID *scheme, const GUID *sub, const GUID *setting, DWORD val)
{ return tt_PowerWriteDCValueIndex(nullptr, scheme, sub, setting, val); }
static WINAPI DWORD tt_PowerRestoreACDefaultIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting)
{
    if (root || !setting || !tt_mem_readable(setting, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    if (scheme && !tt_mem_readable(scheme, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    if (sub && !tt_mem_readable(sub, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerRestoreDCDefaultIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting)
{ return tt_PowerRestoreACDefaultIndex(root, scheme, sub, setting); }
static WINAPI DWORD tt_PowerRestoreACProfileIndex(const GUID *scheme, const GUID *sub, const GUID *setting)
{ return tt_PowerRestoreACDefaultIndex(nullptr, scheme, sub, setting); }
static WINAPI DWORD tt_PowerRestoreDCProfileIndex(const GUID *scheme, const GUID *sub, const GUID *setting)
{ return tt_PowerRestoreACDefaultIndex(nullptr, scheme, sub, setting); }

static WINAPI DWORD tt_PowerWriteFriendlyName(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting,
                                              const BYTE *buf, DWORD size)
{
    bool has_scheme = false, has_sub = false, has_set = false;
    GUID sg{}, subg{}, setg{};
    if (root || !pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg) ||
        !pwr_peek_opt_guid(setting, &has_set, &setg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf staged;
    DWORD err = staged.stage_guest(buf, size);
    if (err) return err;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *tm = pwr_map_ensure(pwr_ext().text_meta, PwrSchemeKey{ sg, subg, setg });
    if (!tm) return ERROR_NOT_ENOUGH_MEMORY;
    tm->friendly = std::move(staged);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadDescription(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting,
                                            BYTE *buf, DWORD *size)
{
    bool has_scheme = false, has_sub = false, has_set = false;
    GUID sg{}, subg{}, setg{};
    if (root || !size || !tt_mem_writable(size, sizeof(DWORD)) ||
        !pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg) ||
        !pwr_peek_opt_guid(setting, &has_set, &setg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf snap;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto &tm = pwr_ext().text_meta;
        auto it = tm.find({ sg, subg, setg });
        if (it == tm.end() && has_scheme && (has_sub || has_set))
            it = tm.find({ {}, subg, setg });
        if (it != tm.end() && !it->second.desc.empty()) {
            if (!it->second.desc.clone(snap)) return ERROR_NOT_ENOUGH_MEMORY;
            found = true;
        }
    }
    if (found) return pwr_copy_out(snap, buf, size);
    return tt_PowerReadFriendlyName(root, scheme, sub, setting, buf, size);
}
static WINAPI DWORD tt_PowerWriteDescription(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting,
                                             const BYTE *buf, DWORD size)
{
    bool has_scheme = false, has_sub = false, has_set = false;
    GUID sg{}, subg{}, setg{};
    if (root || !pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg) ||
        !pwr_peek_opt_guid(setting, &has_set, &setg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf staged;
    DWORD err = staged.stage_guest(buf, size);
    if (err) return err;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *tm = pwr_map_ensure(pwr_ext().text_meta, PwrSchemeKey{ sg, subg, setg });
    if (!tm) return ERROR_NOT_ENOUGH_MEMORY;
    tm->desc = std::move(staged);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadIconResourceSpecifier(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting,
                                                      BYTE *buf, DWORD *size)
{
    bool has_scheme = false, has_sub = false, has_set = false;
    GUID sg{}, subg{}, setg{};
    if (root || !size || !tt_mem_writable(size, sizeof(DWORD)) ||
        !pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg) ||
        !pwr_peek_opt_guid(setting, &has_set, &setg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf snap;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto &tm = pwr_ext().text_meta;
        auto it = tm.find({ sg, subg, setg });
        if (it == tm.end() && has_scheme && (has_sub || has_set))
            it = tm.find({ {}, subg, setg });
        if (it == tm.end() || it->second.icon.empty()) return ERROR_FILE_NOT_FOUND;
        if (!it->second.icon.clone(snap)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    return pwr_copy_out(snap, buf, size);
}
static WINAPI DWORD tt_PowerWriteIconResourceSpecifier(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting,
                                                       const BYTE *buf, DWORD size)
{
    bool has_scheme = false, has_sub = false, has_set = false;
    GUID sg{}, subg{}, setg{};
    if (root || !pwr_peek_opt_guid(scheme, &has_scheme, &sg) ||
        !pwr_peek_opt_guid(sub, &has_sub, &subg) ||
        !pwr_peek_opt_guid(setting, &has_set, &setg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf staged;
    DWORD err = staged.stage_guest(buf, size);
    if (err) return err;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *tm = pwr_map_ensure(pwr_ext().text_meta, PwrSchemeKey{ sg, subg, setg });
    if (!tm) return ERROR_NOT_ENOUGH_MEMORY;
    tm->icon = std::move(staged);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadPossibleDescription(HANDLE root, const GUID *sub, const GUID *setting, ULONG idx,
                                                    BYTE *buf, DWORD *size)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf snap;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = pwr_ext().meta.find({ subg, setg });
        if (it == pwr_ext().meta.end()) return ERROR_FILE_NOT_FOUND;
        auto pit = it->second.possible.find(idx);
        if (pit == it->second.possible.end() || pit->second.desc.empty()) return ERROR_FILE_NOT_FOUND;
        if (!pit->second.desc.clone(snap)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    return pwr_copy_out(snap, buf, size);
}
static WINAPI DWORD tt_PowerWritePossibleDescription(HANDLE root, const GUID *sub, const GUID *setting, ULONG idx,
                                                     const BYTE *buf, DWORD size)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf staged;
    DWORD err = staged.stage_guest(buf, size);
    if (err) return err;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *pv = pwr_possible_ensure(subg, setg, idx);
    if (!pv) return ERROR_NOT_ENOUGH_MEMORY;
    pv->desc = std::move(staged);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadPossibleFriendlyName(HANDLE root, const GUID *sub, const GUID *setting, ULONG idx,
                                                     BYTE *buf, DWORD *size)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf snap;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = pwr_ext().meta.find({ subg, setg });
        if (it == pwr_ext().meta.end()) return ERROR_FILE_NOT_FOUND;
        auto pit = it->second.possible.find(idx);
        if (pit == it->second.possible.end() || pit->second.friendly.empty()) return ERROR_FILE_NOT_FOUND;
        if (!pit->second.friendly.clone(snap)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    return pwr_copy_out(snap, buf, size);
}
static WINAPI DWORD tt_PowerWritePossibleFriendlyName(HANDLE root, const GUID *sub, const GUID *setting, ULONG idx,
                                                      const BYTE *buf, DWORD size)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf staged;
    DWORD err = staged.stage_guest(buf, size);
    if (err) return err;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *pv = pwr_possible_ensure(subg, setg, idx);
    if (!pv) return ERROR_NOT_ENOUGH_MEMORY;
    pv->friendly = std::move(staged);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadPossibleValue(HANDLE root, const GUID *sub, const GUID *setting, ULONG *type, ULONG idx,
                                              BYTE *buf, DWORD *size)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !size || !tt_mem_writable(size, sizeof(DWORD)) ||
        !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    if (type && !tt_mem_writable(type, sizeof(ULONG))) return ERROR_INVALID_PARAMETER;
    ULONG tval = 0;
    PwrBuf snap;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = pwr_ext().meta.find({ subg, setg });
        if (it == pwr_ext().meta.end()) return ERROR_FILE_NOT_FOUND;
        auto pit = it->second.possible.find(idx);
        if (pit == it->second.possible.end()) return ERROR_FILE_NOT_FOUND;
        tval = pit->second.type;
        if (!pit->second.data.clone(snap)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (type && !tt_poke(type, tval)) return ERROR_INVALID_PARAMETER;
    return pwr_copy_out(snap, buf, size);
}
static WINAPI DWORD tt_PowerWritePossibleValue(HANDLE root, const GUID *sub, const GUID *setting, ULONG type, ULONG idx,
                                               const BYTE *buf, DWORD size)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf staged;
    DWORD err = staged.stage_guest(buf, size);
    if (err) return err;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *pv = pwr_possible_ensure(subg, setg, idx);
    if (!pv) return ERROR_NOT_ENOUGH_MEMORY;
    pv->type = type;
    pv->data = std::move(staged);
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadSecurityDescriptor(DWORD access_flags, const GUID *power_guid, WCHAR **sddl_out)
{
    (void)access_flags;
    if (!sddl_out || !tt_mem_writable(sddl_out, sizeof(WCHAR *))) return ERROR_INVALID_PARAMETER;
    *sddl_out = nullptr;
    if (power_guid && !tt_mem_readable(power_guid, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    static const char kDef[] = "D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GR;;;AU)";
    WCHAR *w = tt_a2w(kDef, -1, 65001);
    if (!w) return ERROR_NOT_ENOUGH_MEMORY;
    size_t nb = (tt_wcslen(w) + 1u) * sizeof(WCHAR);
    WCHAR *out = (WCHAR *)tt_local_alloc(nb, false);
    if (!out) { free(w); return ERROR_NOT_ENOUGH_MEMORY; }
    memcpy(out, w, nb);
    free(w);
    if (!tt_poke_copy(sddl_out, &out, sizeof(out))) {
        tt_LocalFree(out);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerWriteSecurityDescriptor(DWORD access_flags, const GUID *power_guid, const WCHAR *sddl)
{
    (void)access_flags;
    if (power_guid && !tt_mem_readable(power_guid, sizeof(GUID))) return ERROR_INVALID_PARAMETER;
    if (!sddl) return ERROR_INVALID_PARAMETER;
    std::u16string ss;
    bool oom = false;
    if (!tt_peek_guest_wstr(sddl, ss, false, &oom)) return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (ss.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadSettingAttributes(const GUID *sub, const GUID *setting)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (!pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg)) return 0;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto it = pwr_ext().meta.find({ subg, setg });
    return it != pwr_ext().meta.end() ? it->second.attributes : 0;
}
static WINAPI DWORD tt_PowerWriteSettingAttributes(const GUID *sub, const GUID *setting, DWORD attrs)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (!pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *m = pwr_map_ensure(pwr_ext().meta, std::pair<GUID, GUID>{ subg, setg });
    if (!m) return ERROR_NOT_ENOUGH_MEMORY;
    m->attributes = attrs;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadValueMin(HANDLE root, const GUID *sub, const GUID *setting, DWORD *out)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !out || !tt_mem_writable(out, sizeof(DWORD)) ||
        !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    DWORD v = 0;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = pwr_ext().meta.find({ subg, setg });
        v = it != pwr_ext().meta.end() ? it->second.val_min : 0u;
    }
    return tt_poke(out, v) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PowerWriteValueMin(HANDLE root, const GUID *sub, const GUID *setting, DWORD v)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *m = pwr_map_ensure(pwr_ext().meta, std::pair<GUID, GUID>{ subg, setg });
    if (!m) return ERROR_NOT_ENOUGH_MEMORY;
    m->val_min = v; m->range_set = true;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadValueMax(HANDLE root, const GUID *sub, const GUID *setting, DWORD *out)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !out || !tt_mem_writable(out, sizeof(DWORD)) ||
        !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    DWORD v = 0xFFFFFFFFu;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = pwr_ext().meta.find({ subg, setg });
        v = it != pwr_ext().meta.end() ? it->second.val_max : 0xFFFFFFFFu;
    }
    return tt_poke(out, v) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PowerWriteValueMax(HANDLE root, const GUID *sub, const GUID *setting, DWORD v)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *m = pwr_map_ensure(pwr_ext().meta, std::pair<GUID, GUID>{ subg, setg });
    if (!m) return ERROR_NOT_ENOUGH_MEMORY;
    m->val_max = v; m->range_set = true;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadValueIncrement(HANDLE root, const GUID *sub, const GUID *setting, DWORD *out)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !out || !tt_mem_writable(out, sizeof(DWORD)) ||
        !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    DWORD v = 1u;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = pwr_ext().meta.find({ subg, setg });
        v = it != pwr_ext().meta.end() ? it->second.val_inc : 1u;
    }
    return tt_poke(out, v) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI DWORD tt_PowerWriteValueIncrement(HANDLE root, const GUID *sub, const GUID *setting, DWORD v)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *m = pwr_map_ensure(pwr_ext().meta, std::pair<GUID, GUID>{ subg, setg });
    if (!m) return ERROR_NOT_ENOUGH_MEMORY;
    m->val_inc = v; m->range_set = true;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReadValueUnitsSpecifier(HANDLE root, const GUID *sub, const GUID *setting, BYTE *buf, DWORD *size)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf snap;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        auto it = pwr_ext().meta.find({ subg, setg });
        if (it != pwr_ext().meta.end() && !it->second.units.empty()) {
            if (!it->second.units.clone(snap)) return ERROR_NOT_ENOUGH_MEMORY;
            found = true;
        }
    }
    if (found) return pwr_copy_out(snap, buf, size);
    return pwr_copy_wstr("", buf, size);
}
static WINAPI DWORD tt_PowerWriteValueUnitsSpecifier(HANDLE root, const GUID *sub, const GUID *setting, const BYTE *buf, DWORD size)
{
    bool has_sub = false;
    GUID subg{}, setg{};
    if (root || !pwr_peek_guid(setting, &setg) || !pwr_peek_opt_guid(sub, &has_sub, &subg))
        return ERROR_INVALID_PARAMETER;
    PwrBuf staged;
    DWORD err = staged.stage_guest(buf, size);
    if (err) return err;
    tt::SysvScopedLock lk(g_pwr_lock);
    auto *m = pwr_map_ensure(pwr_ext().meta, std::pair<GUID, GUID>{ subg, setg });
    if (!m) return ERROR_NOT_ENOUGH_MEMORY;
    m->units = std::move(staged);
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_PowerSettingRegisterNotificationEx(const GUID *setting, DWORD flags, HANDLE recipient,
                                                         DWORD ex_flags, HANDLE *reg_handle)
{
    (void)ex_flags;
    return tt_PowerSettingRegisterNotification(setting, flags, recipient, reg_handle);
}
static WINAPI DWORD tt_PowerRegisterEnvironmentalMonitor(const void *params, HANDLE *out)
{
    if (!params || !out || !tt_mem_readable(params, sizeof(DWORD)) || !tt_mem_writable(out, sizeof(HANDLE)))
        return ERROR_INVALID_PARAMETER;
    HANDLE h = nullptr;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        h = pwr_alloc_handle_locked(1u);
    }
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(out, h)) { pwr_close_handle(h, 1u); return ERROR_INVALID_PARAMETER; }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerCloseEnvironmentalMonitor(HANDLE h) { return pwr_close_handle(h, 1u); }
static WINAPI DWORD tt_PowerUpdateEnvironmentalMonitorState(HANDLE h, const void *state, DWORD size)
{
    (void)size;
    if (!state || !tt_mem_readable(state, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lk(g_pwr_lock);
    auto it = pwr_ext().handles.find(h);
    return (it != pwr_ext().handles.end() && it->second == 1u) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_PowerUpdateEnvironmentalMonitorThresholds(HANDLE h, const void *thresholds, DWORD size)
{
    (void)size;
    if (!thresholds || !tt_mem_readable(thresholds, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lk(g_pwr_lock);
    auto it = pwr_ext().handles.find(h);
    return (it != pwr_ext().handles.end() && it->second == 1u) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_PowerRegisterLimitsPolicy(const void *params, HANDLE *out)
{
    if (!params || !out || !tt_mem_readable(params, sizeof(DWORD)) || !tt_mem_writable(out, sizeof(HANDLE)))
        return ERROR_INVALID_PARAMETER;
    HANDLE h = nullptr;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        h = pwr_alloc_handle_locked(2u);
    }
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(out, h)) { pwr_close_handle(h, 2u); return ERROR_INVALID_PARAMETER; }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerCloseLimitsPolicy(HANDLE h) { return pwr_close_handle(h, 2u); }
static WINAPI DWORD tt_PowerRegisterLimitsMitigation(const void *params, HANDLE *out)
{
    if (!params || !out || !tt_mem_readable(params, sizeof(DWORD)) || !tt_mem_writable(out, sizeof(HANDLE)))
        return ERROR_INVALID_PARAMETER;
    HANDLE h = nullptr;
    {
        tt::SysvScopedLock lk(g_pwr_lock);
        h = pwr_alloc_handle_locked(3u);
    }
    if (!h) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke(out, h)) { pwr_close_handle(h, 3u); return ERROR_INVALID_PARAMETER; }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerCloseLimitsMitigation(HANDLE h) { return pwr_close_handle(h, 3u); }
static WINAPI DWORD tt_PowerUpdateLimitsMitigation(HANDLE h, const void *params)
{
    if (!params || !tt_mem_readable(params, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lk(g_pwr_lock);
    auto it = pwr_ext().handles.find(h);
    return (it != pwr_ext().handles.end() && it->second == 3u) ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_PowerReportLimitsEvent(const void *ev)
{
    if (!ev || !tt_mem_readable(ev, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerReportThermalEvent(const void *ev)
{
    if (!ev || !tt_mem_readable(ev, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerSetAlsBrightnessOffset(DWORD offset) { (void)offset; return ERROR_SUCCESS; }
static WINAPI DWORD tt_PowerSetBrightnessAndTransitionTimes(const void *params)
{
    (void)params;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerGetUserAwayMinPredictionConfidence(DWORD *out)
{
    if (!out || !tt_mem_writable(out, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    *out = 0;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerSetUserAwayPrediction(const void *p1, DWORD p2, DWORD p3, DWORD p4)
{
    (void)p2; (void)p3; (void)p4;
    if (!p1 || !tt_mem_readable(p1, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_PowerClearUserAwayPrediction(DWORD flags) { (void)flags; return ERROR_SUCCESS; }

TT_EXPORTS("powrprof", powrprof,
    TT_X(CallNtPowerInformation),
    TT_X(CanUserWritePwrScheme), TT_X(DeletePwrScheme), TT_X(EnumPwrSchemes),
    TT_X(GetActivePwrScheme), TT_X(GetCurrentPowerPolicies), TT_X(GetPwrCapabilities),
    TT_X(GetPwrDiskSpindownRange), TT_X(IsAdminOverrideActive),
    TT_X(IsPwrHibernateAllowed), TT_X(IsPwrShutdownAllowed), TT_X(IsPwrSuspendAllowed),
    TT_X(ReadGlobalPwrPolicy), TT_X(ReadProcessorPwrScheme), TT_X(ReadPwrScheme),
    TT_X(SetActivePwrScheme), TT_X(SetSuspendState),
    TT_X(WriteGlobalPwrPolicy), TT_X(WriteProcessorPwrScheme), TT_X(WritePwrScheme),
    TT_X(PowerDeterminePlatformRole), TT_X(PowerDeterminePlatformRoleEx),
    TT_X(PowerEnumerate), TT_X(PowerGetActiveScheme), TT_X(PowerSetActiveScheme),
    TT_X(PowerReadFriendlyName),
    TT_X(PowerReadACValue), TT_X(PowerReadDCValue),
    TT_X(PowerReadACValueIndex), TT_X(PowerReadDCValueIndex),
    TT_X(PowerWriteACValueIndex), TT_X(PowerWriteDCValueIndex),
    TT_X(PowerRegisterSuspendResumeNotification), TT_X(PowerUnregisterSuspendResumeNotification),
    TT_X(PowerSettingRegisterNotification), TT_X(PowerSettingUnregisterNotification),
    TT_X(PowerRegisterForEffectivePowerModeNotifications),
    TT_X(PowerUnregisterFromEffectivePowerModeNotifications),
    /* Win10/11/26100 100% completion (101 exports) */
    TT_X(DevicePowerClose), TT_X(DevicePowerEnumDevices), TT_X(DevicePowerOpen), TT_X(DevicePowerSetDeviceState),
    TT_X(GUIDFormatToGlobalPowerPolicy), TT_X(GUIDFormatToPowerPolicy),
    TT_X(LoadCurrentPwrScheme), TT_X(MergeLegacyPwrScheme), TT_X(PowerPolicyToGUIDFormat), TT_X(ValidatePowerPolicies),
    TT_X(PowerDebugDifPowerPolicies), TT_X(PowerDebugDifSystemPowerPolicies),
    TT_X(PowerDebugDumpPowerPolicy), TT_X(PowerDebugDumpPowerScheme),
    TT_X(PowerDebugDumpSystemPowerCapabilities), TT_X(PowerDebugDumpSystemPowerPolicy),
    TT_X(PowerApplyPowerRequestOverride), TT_X(PowerApplySettingChanges),
    TT_X(PowerCanRestoreIndividualDefaultPowerScheme), TT_X(PowerCleanupOverrides),
    TT_X(PowerClearUserAwayPrediction), TT_X(PowerCloseEnvironmentalMonitor),
    TT_X(PowerCloseLimitsMitigation), TT_X(PowerCloseLimitsPolicy),
    TT_X(PowerCreatePossibleSetting), TT_X(PowerCreateSetting),
    TT_X(PowerDeleteScheme), TT_X(PowerDuplicateScheme), TT_X(PowerEnumerateSettings),
    TT_X(PowerGetActualOverlayScheme), TT_X(PowerGetAdaptiveStandbyDiagnostics),
    TT_X(PowerGetEffectiveOverlayScheme), TT_X(PowerGetOverlaySchemes),
    TT_X(PowerGetProfiles), TT_X(PowerGetUserAwayMinPredictionConfidence),
    TT_X(PowerGetUserConfiguredACPowerMode), TT_X(PowerGetUserConfiguredDCPowerMode),
    TT_X(PowerImportPowerScheme), TT_X(PowerInformationWithPrivileges),
    TT_X(PowerIsSettingRangeDefined), TT_X(PowerOpenSystemPowerKey), TT_X(PowerOpenUserPowerKey),
    TT_X(PowerReadACDefaultIndex), TT_X(PowerReadACValueIndexEx),
    TT_X(PowerReadDCDefaultIndex), TT_X(PowerReadDCValueIndexEx),
    TT_X(PowerReadDescription), TT_X(PowerReadIconResourceSpecifier),
    TT_X(PowerReadPossibleDescription), TT_X(PowerReadPossibleFriendlyName), TT_X(PowerReadPossibleValue),
    TT_X(PowerReadProfileAlias), TT_X(PowerReadSecurityDescriptor), TT_X(PowerReadSettingAttributes),
    TT_X(PowerReadValueIncrement), TT_X(PowerReadValueMax), TT_X(PowerReadValueMin), TT_X(PowerReadValueUnitsSpecifier),
    TT_X(PowerReapplyActiveScheme), TT_X(PowerRefreshProfileSettings),
    TT_X(PowerRegisterEnvironmentalMonitor), TT_X(PowerRegisterLimitsMitigation), TT_X(PowerRegisterLimitsPolicy),
    TT_X(PowerRemovePowerSetting), TT_X(PowerReplaceDefaultPowerSchemes),
    TT_X(PowerReportLimitsEvent), TT_X(PowerReportThermalEvent),
    TT_X(PowerRestoreACDefaultIndex), TT_X(PowerRestoreACProfileIndex),
    TT_X(PowerRestoreDCDefaultIndex), TT_X(PowerRestoreDCProfileIndex),
    TT_X(PowerRestoreDefaultPowerSchemes), TT_X(PowerRestoreIndividualDefaultPowerScheme),
    TT_X(PowerSetActiveOverlayScheme), TT_X(PowerSetAlsBrightnessOffset),
    TT_X(PowerSetBrightnessAndTransitionTimes), TT_X(PowerSetUserAwayPrediction),
    TT_X(PowerSetUserConfiguredACPowerMode), TT_X(PowerSetUserConfiguredDCPowerMode),
    TT_X(PowerSettingAccessCheck), TT_X(PowerSettingAccessCheckEx),
    TT_X(PowerSettingRegisterNotificationEx),
    TT_X(PowerUpdateEnvironmentalMonitorState), TT_X(PowerUpdateEnvironmentalMonitorThresholds),
    TT_X(PowerUpdateLimitsMitigation),
    TT_X(PowerWriteACDefaultIndex), TT_X(PowerWriteACProfileIndex),
    TT_X(PowerWriteDCDefaultIndex), TT_X(PowerWriteDCProfileIndex),
    TT_X(PowerWriteDescription), TT_X(PowerWriteFriendlyName),
    TT_X(PowerWriteIconResourceSpecifier), TT_X(PowerWritePossibleDescription),
    TT_X(PowerWritePossibleFriendlyName), TT_X(PowerWritePossibleValue),
    TT_X(PowerWriteSecurityDescriptor), TT_X(PowerWriteSettingAttributes),
    TT_X(PowerWriteValueIncrement), TT_X(PowerWriteValueMax), TT_X(PowerWriteValueMin), TT_X(PowerWriteValueUnitsSpecifier))

TT_EXPORTS("ntdll", ntdll_power,
    { "NtPowerInformation", (void *)tt_NtPowerInformation },
    { "ZwPowerInformation", (void *)tt_NtPowerInformation })
