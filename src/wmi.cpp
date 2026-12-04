/*
 * WMI (wbemprox): CLSID_WbemLocator -> IWbemLocator::ConnectServer -> IWbemServices with
 * ExecQuery (WQL), CreateInstanceEnum and GetObject -> IEnumWbemClassObject -> IWbemClassObject.
 *
 * Programs use WMI mostly to read hardware facts (games and anti-cheat build "hardware IDs" from
 * Win32_BaseBoard, Win32_Processor, Win32_DiskDrive, ...). The classes below are filled from
 * Linux: DMI (/sys/class/dmi/id), CPUID, /sys/block, /sys/class/net, /sys/class/drm, sysinfo.
 * DMI serials and the product UUID are readable only by root on most systems; they fall back to
 * stable values derived from /etc/machine-id, so an ID stays the same across runs of a machine.
 *
 * WQL: SELECT * | prop[, prop...] FROM class [WHERE prop = 'x' | prop = n | prop <> ... [AND ...]].
 * Unknown classes give WBEM_E_INVALID_CLASS; other namespaces than root\cimv2 (and root\wmi,
 * root\SecurityCenter2, which are empty here) give WBEM_E_INVALID_NAMESPACE.
 * Value types follow WMI: strings and uint64 as VT_BSTR, (u)int16/32 as VT_I4, booleans VT_BOOL.
 */
#include "com.h"
#include "user.h"
#include "fingerprint.h"
#include <unistd.h>
#include <algorithm>
#include <cpuid.h>
#include <dirent.h>
#include <net/if.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <time.h>
#include <wctype.h>
#include <string>
#include <vector>

typedef WCHAR *BSTR_;
struct VARIANT_ { USHORT vt, r1, r2, r3; union { LONG lVal; SHORT boolVal; BSTR_ bstrVal; LONGLONG llVal; void *byref; struct { void *rv, *ri; } brecord; }; };
static_assert(sizeof(VARIANT_) == (TT_64 ? 24 : 16));

#define WBEM_S_FALSE 1
#define WBEM_E_FAILED ((HRESULT)0x80041001)
#define WBEM_E_NOT_FOUND ((HRESULT)0x80041002)
#define WBEM_E_INVALID_PARAMETER ((HRESULT)0x80041008)
#define WBEM_E_INVALID_NAMESPACE ((HRESULT)0x8004100E)
#define WBEM_E_INVALID_CLASS ((HRESULT)0x80041010)
#define WBEM_E_INVALID_QUERY ((HRESULT)0x80041017)
#define WBEM_E_INVALID_QUERY_TYPE ((HRESULT)0x80041018)
#define CIM_SINT32 3
#define CIM_STRING 8
#define CIM_BOOLEAN 11
#define CIM_UINT16 18
#define CIM_UINT32 19
#define CIM_UINT64 21

TT_GUID(CLSID_WbemLocator_, 0x4590f811, 0x1d3a, 0x11d0, 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
TT_GUID(CLSID_WbemAdministrativeLocator_, 0xcb8555cc, 0x9128, 0x11d1, 0xad, 0x9b, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff);
TT_GUID(IID_IWbemLocator_, 0xdc12a687, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
TT_GUID(IID_IWbemServices_, 0x9556dc99, 0x828c, 0x11cf, 0xa3, 0x7e, 0x00, 0xaa, 0x00, 0x32, 0x40, 0xc7);
TT_GUID(IID_IEnumWbemClassObject_, 0x027947e1, 0xd731, 0x11ce, 0xa3, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01);
TT_GUID(IID_IWbemClassObject_, 0xdc12a681, 0x737f, 0x11cf, 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24);
TT_GUID(IID_IClientSecurity_, 0x0000013d, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* ------------------------------------------------------------------ oleaut32 helpers */

template <class F> static F oa(const char *n) { return (F)tt_builtin_lookup("oleaut32", n); }
static BSTR_ bstr(const std::u16string &s)
{
    typedef BSTR_ (WINAPI *alloc_t)(const WCHAR *, UINT);
    static alloc_t f; if (!f) f = oa<alloc_t>("SysAllocStringLen");
    return f((const WCHAR *)s.data(), (UINT)s.size());
}
static std::u16string u16(const std::string &s) { tt::U16 w(s.c_str()); return std::u16string((const char16_t *)w.c_str()); }
static std::string u8(const WCHAR *s) { if (!s) return ""; tt::U8 u(s); return std::string(u.c_str()); }
static bool ieq(const std::string &a, const std::string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}

/* ------------------------------------------------------------------ data model */

namespace {
struct prop { std::string name; int cim; std::string s; long long n = 0; bool null = false; };
struct object { std::string cls; std::vector<prop> props; };
}
struct tt_procinfo { DWORD pid, ppid; std::string image, cmd; };
namespace {
}
static void add_s(object &o, const char *n, const std::string &v) { o.props.push_back({ n, CIM_STRING, v, 0, false }); }
static void add_u64(object &o, const char *n, unsigned long long v) { o.props.push_back({ n, CIM_UINT64, std::to_string(v), 0, false }); }
static void add_i(object &o, const char *n, long long v, int cim = CIM_UINT32) { o.props.push_back({ n, cim, "", v, false }); }
static void add_b(object &o, const char *n, bool v) { o.props.push_back({ n, CIM_BOOLEAN, "", v ? 1 : 0, false }); }
static void add_null(object &o, const char *n, int cim = CIM_STRING) { o.props.push_back({ n, cim, "", 0, true }); }
static const prop *find_prop(const object &o, const std::string &n) { for (auto &p : o.props) if (ieq(p.name, n)) return &p; return nullptr; }

static std::string read_line(const char *path)
{
    char buf[512] = "";
    FILE *f = fopen(path, "r");
    if (!f) return "";
    if (!fgets(buf, sizeof buf, f)) buf[0] = 0;
    fclose(f);
    std::string s(buf);
    while (!s.empty() && (s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
    size_t i = 0; while (i < s.size() && s[i] == ' ') i++;
    return s.substr(i);
}
/* identity values: src/fingerprint.cpp (docs/arch/identity.md) */
using tt_fp::dmi; using tt_fp::machine_hash; using tt_fp::serial_or;
static std::string hexs(uint64_t v, int digits) { return tt_fp::hex(v, digits); }
static std::string machine_uuid() { return tt_fp::system_uuid(); }
static std::string hostname_upper() { return tt_fp::computer_name(); }
static std::string cpu_vendor()
{
    unsigned a, b, c, d;
    if (!__get_cpuid(0, &a, &b, &c, &d)) return "";
    char v[13]; memcpy(v, &b, 4); memcpy(v + 4, &d, 4); memcpy(v + 8, &c, 4); v[12] = 0;
    return v;
}
static std::string cpu_brand()
{
    unsigned r[12] = {};
    if (__get_cpuid_max(0x80000000, nullptr) < 0x80000004) return cpu_vendor();
    for (unsigned i = 0; i < 3; i++) __get_cpuid(0x80000002 + i, &r[i * 4], &r[i * 4 + 1], &r[i * 4 + 2], &r[i * 4 + 3]);
    std::string s((const char *)r, 48);
    s = s.c_str();
    size_t i = 0; while (i < s.size() && s[i] == ' ') i++;
    s = s.substr(i);
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}
static unsigned cores(void)
{
    /* distinct (package, core) pairs */
    std::vector<std::string> seen;
    for (int i = 0; i < 4096; i++) {
        char p[128];
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/core_id", i);
        std::string c = read_line(p);
        if (c.empty()) { if (i > get_nprocs_conf()) break; continue; }
        snprintf(p, sizeof p, "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", i);
        std::string k = read_line(p) + ":" + c;
        bool dup = false; for (auto &x : seen) if (x == k) dup = true;
        if (!dup) seen.push_back(k);
    }
    return seen.empty() ? (unsigned)tt_ncpus() : (unsigned)seen.size();
}
static std::string wmi_date(const std::string &mmddyyyy)   /* BIOS date "MM/DD/YYYY" -> CIM datetime */
{
    int m = 1, d = 1, y = 2020;
    if (sscanf(mmddyyyy.c_str(), "%d/%d/%d", &m, &d, &y) != 3) return "20200101000000.000000+000";
    char b[32]; snprintf(b, sizeof b, "%04d%02d%02d000000.000000+000", y, m, d);
    return b;
}

/* Windows NT\CurrentVersion values of the prefix */
static std::string reg_nt_sz(const char16_t *v)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *get_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    WCHAR b[128]; DWORD n = sizeof b;
    if (((get_t)tt_builtin_lookup("advapi32", "RegGetValueW"))((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows NT\\CurrentVersion",
                                                              (const WCHAR *)v, 0x2 | 0x10000 /* RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY */, nullptr, b, &n)) return "";
    return u8(b);
}
static long long reg_nt_dword(const char16_t *v)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *get_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    DWORD d = 0, n = sizeof d;
    if (((get_t)tt_builtin_lookup("advapi32", "RegGetValueW"))((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows NT\\CurrentVersion",
                                                              (const WCHAR *)v, 0x10 | 0x10000 /* RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY */, nullptr, &d, &n)) return -1;
    return d;
}
static long long boot_time()   /* /proc/stat btime */
{
    FILE *f = fopen("/proc/stat", "r");
    long long t = -1; char line[256];
    while (f && fgets(line, sizeof line, f)) if (!strncmp(line, "btime ", 6)) { t = atoll(line + 6); break; }
    if (f) fclose(f);
    return t;
}
static std::string cim_time(long long unix_utc)   /* CIM datetime in UTC ("+000") */
{
    if (unix_utc < 0) return "20200101000000.000000+000";
    time_t t = (time_t)unix_utc; struct tm tm; gmtime_r(&t, &tm);
    char b[40]; snprintf(b, sizeof b, "%04d%02d%02d%02d%02d%02d.000000+000", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return b;
}

static void collect(const std::string &cls, std::vector<object> &out)
{
    /* the memory GlobalMemoryStatusEx and GetPerformanceInfo report (ntdll_sysinfo.cpp): FreePhysicalMemory is the
     * available memory (bug: MemFree, without the cache Windows counts as standby), the virtual pair the commit limit
     * and what is left of it (bug: RAM + swap, free + free swap) */
    tt_mem mem; tt_mem_snapshot(&mem);
    unsigned long long total = mem.total, free_ = mem.avail, charge_kb = mem.charge_kb, limit_kb = mem.limit_kb;
    if (ieq(cls, "Win32_Processor")) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        __get_cpuid(1, &a, &b, &c, &d);
        object o; o.cls = "Win32_Processor";
        add_s(o, "DeviceID", "CPU0");
        add_s(o, "ProcessorId", hexs(d, 8) + hexs(a, 8));
        add_s(o, "Name", cpu_brand());
        add_s(o, "Manufacturer", cpu_vendor());
        add_s(o, "Caption", tt_fp::cpu_identifier());   /* = the registry's CentralProcessor Identifier */
        add_s(o, "Description", cpu_brand());
        add_s(o, "SocketDesignation", "CPU0");
        add_i(o, "NumberOfCores", cores());
        add_i(o, "NumberOfEnabledCore", cores());
        add_i(o, "NumberOfLogicalProcessors", (unsigned)tt_ncpus());
        add_i(o, "ThreadCount", (unsigned)tt_ncpus());
        add_i(o, "MaxClockSpeed", tt_fp::cpu_mhz());   /* the nominal clock, = the registry's ~MHz (src/fingerprint.cpp) */
        add_i(o, "CurrentClockSpeed", tt_fp::cpu_mhz());
        add_i(o, "Architecture", 9, CIM_UINT16);
        add_i(o, "AddressWidth", 64, CIM_UINT16);   /* the OS's, also for a WOW64 caller (bug: 32 there, next to OSArchitecture "64-bit") */
        add_i(o, "DataWidth", 64, CIM_UINT16);
        add_i(o, "Family", 198, CIM_UINT16);
        add_i(o, "ProcessorType", 3, CIM_UINT16);
        add_i(o, "L2CacheSize", 0); add_i(o, "L3CacheSize", 0);
        add_s(o, "Status", "OK");
        add_s(o, "UniqueId", "");
        add_b(o, "VirtualizationFirmwareEnabled", true);
        out.push_back(o);
    } else if (ieq(cls, "Win32_BaseBoard")) {
        object o; o.cls = "Win32_BaseBoard";
        add_s(o, "Manufacturer", dmi("board_vendor"));
        add_s(o, "Product", dmi("board_name"));
        add_s(o, "Version", dmi("board_version"));
        add_s(o, "SerialNumber", serial_or("board_serial", "board"));
        add_s(o, "Tag", "Base Board");
        add_s(o, "Name", "Base Board");
        add_s(o, "Caption", "Base Board");
        add_b(o, "HostingBoard", true);
        add_s(o, "Status", "OK");
        out.push_back(o);
    } else if (ieq(cls, "Win32_BIOS")) {
        object o; o.cls = "Win32_BIOS";
        add_s(o, "Manufacturer", dmi("bios_vendor"));
        add_s(o, "SMBIOSBIOSVersion", dmi("bios_version"));
        add_s(o, "Version", dmi("bios_vendor").substr(0, 8) + " - " + dmi("bios_release"));
        add_s(o, "Name", dmi("bios_version"));
        add_s(o, "Caption", dmi("bios_version"));
        add_s(o, "Description", dmi("bios_version"));
        add_s(o, "SerialNumber", serial_or("product_serial", "bios"));
        add_s(o, "ReleaseDate", wmi_date(dmi("bios_date")));
        add_i(o, "SMBIOSMajorVersion", 3, CIM_UINT16); add_i(o, "SMBIOSMinorVersion", 0, CIM_UINT16);   /* as the RSMB table below */
        add_b(o, "PrimaryBIOS", true);
        add_s(o, "Status", "OK");
        out.push_back(o);
    } else if (ieq(cls, "Win32_ComputerSystemProduct")) {
        object o; o.cls = "Win32_ComputerSystemProduct";
        add_s(o, "UUID", machine_uuid());
        add_s(o, "Name", dmi("product_name"));
        add_s(o, "Vendor", dmi("sys_vendor"));
        add_s(o, "Version", dmi("product_version"));
        add_s(o, "IdentifyingNumber", serial_or("product_serial", "product"));
        add_s(o, "Caption", "Computer System Product");
        add_s(o, "SKUNumber", dmi("product_sku"));
        out.push_back(o);
    } else if (ieq(cls, "Win32_ComputerSystem")) {
        object o; o.cls = "Win32_ComputerSystem";
        add_s(o, "Name", hostname_upper());
        add_s(o, "Caption", hostname_upper());
        add_s(o, "DNSHostName", tt_fp::dns_host_name());
        add_s(o, "Manufacturer", dmi("sys_vendor"));
        add_s(o, "Model", dmi("product_name"));
        add_s(o, "Domain", "WORKGROUP");
        add_s(o, "Workgroup", "WORKGROUP");
        add_s(o, "SystemType", "x64-based PC");   /* the machine's, also for a WOW64 caller (bug: "X86-based PC" there) */
        char *user = tt_env_get("USERNAME");
        add_s(o, "UserName", hostname_upper() + "\\" + (user ? user : "user"));
        free(user);
        add_u64(o, "TotalPhysicalMemory", total);
        add_i(o, "NumberOfProcessors", 1);
        add_i(o, "NumberOfLogicalProcessors", (unsigned)tt_ncpus());
        add_b(o, "PartOfDomain", false);
        add_i(o, "DomainRole", 0, CIM_UINT16);
        add_i(o, "PCSystemType", 1, CIM_UINT16);
        unsigned ha = 0, hb = 0, hc = 0, hd = 0; __get_cpuid(1, &ha, &hb, &hc, &hd);
        add_b(o, "HypervisorPresent", hc >> 31);   /* CPUID's hypervisor bit, as Windows reports it (was always false) */
        out.push_back(o);
    } else if (ieq(cls, "Win32_OperatingSystem")) {
        object o; o.cls = "Win32_OperatingSystem";
        add_s(o, "Caption", "Microsoft Windows 10 Pro");
        add_s(o, "Name", "Microsoft Windows 10 Pro|C:\\WINDOWS|\\Device\\Harddisk0\\Partition1");
        add_s(o, "Version", "10.0." TT_WIN_BUILD_STR);
        add_s(o, "BuildNumber", TT_WIN_BUILD_STR);
        add_s(o, "OSArchitecture", "64-bit");
        add_s(o, "Manufacturer", "Microsoft Corporation");
        add_s(o, "CSName", hostname_upper());
        add_s(o, "SystemDirectory", "C:\\WINDOWS\\system32");
        add_s(o, "WindowsDirectory", "C:\\WINDOWS");
        add_s(o, "SystemDrive", "C:");
        /* the prefix's ProductId and install time (registry, seeded once: src/fingerprint.cpp) and the host's boot */
        std::string pid = reg_nt_sz(u"ProductId");
        add_s(o, "SerialNumber", pid.empty() ? tt_fp::product_id() : pid);
        add_s(o, "InstallDate", cim_time(reg_nt_dword(u"InstallDate")));
        add_s(o, "LastBootUpTime", cim_time(boot_time()));
        add_s(o, "Locale", "0409");
        add_s(o, "CountryCode", "1");
        add_s(o, "CodeSet", "1252");
        add_i(o, "OSLanguage", 1033);
        add_i(o, "OSType", 18, CIM_UINT16);
        add_i(o, "ProductType", 1);
        add_i(o, "ServicePackMajorVersion", 0, CIM_UINT16);
        add_u64(o, "TotalVisibleMemorySize", total / 1024);
        add_u64(o, "FreePhysicalMemory", free_ / 1024);
        add_u64(o, "TotalVirtualMemorySize", limit_kb);
        add_u64(o, "FreeVirtualMemory", limit_kb - charge_kb);
        add_b(o, "Primary", true);
        add_s(o, "Status", "OK");
        out.push_back(o);
    } else if (ieq(cls, "Win32_DiskDrive") || ieq(cls, "Win32_PhysicalMedia")) {
        for (const tt_fp::disk &dk : tt_fp::physical_disks()) {   /* PHYSICALDRIVE order: src/fingerprint.cpp */
            int idx = dk.number;
            const std::string &n = dk.name, &model = dk.model, &serial = dk.serial;
            unsigned long long size = dk.size;
            bool nvme = dk.nvme;
            std::string dev = "\\\\.\\PHYSICALDRIVE" + std::to_string(idx);
            object o; o.cls = ieq(cls, "Win32_PhysicalMedia") ? "Win32_PhysicalMedia" : "Win32_DiskDrive";
            if (o.cls == "Win32_PhysicalMedia") {
                add_s(o, "Tag", dev);
                add_s(o, "SerialNumber", serial);
                add_s(o, "Name", "Physical Memory");
            } else {
                add_s(o, "DeviceID", dev);
                add_s(o, "Model", model);
                add_s(o, "Caption", model);
                add_s(o, "Name", dev);
                add_s(o, "SerialNumber", serial);
                add_s(o, "FirmwareRevision", dk.firmware);
                add_s(o, "InterfaceType", dk.bus == 7 ? "USB" : nvme ? "SCSI" : "IDE");
                add_s(o, "MediaType", dk.removable ? "Removable Media" : "Fixed hard disk media");
                add_s(o, "PNPDeviceID", std::string(nvme ? "SCSI\\DISK&VEN_NVME&PROD_" : "SCSI\\DISK&VEN_&PROD_") + model + "\\" + tt_fp::disk_instance(n));
                add_s(o, "Manufacturer", "(Standard disk drives)");
                add_u64(o, "Size", size);
                add_i(o, "Index", idx);
                add_i(o, "Partitions", 1);
                add_i(o, "BytesPerSector", dk.sector);
                add_s(o, "Status", "OK");
            }
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_LogicalDisk")) {
        typedef BOOL (WINAPI *gvi_t)(LPCWSTR, LPWSTR, DWORD, DWORD *, DWORD *, DWORD *, LPWSTR, DWORD);
        gvi_t gvi = (gvi_t)tt_builtin_lookup("kernel32", "GetVolumeInformationW");
        DWORD serial = 0;
        if (gvi) gvi((LPCWSTR)u"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
        struct statvfs st = {};
        char *root = tt_win_to_unix("C:\\");
        if (root) { statvfs(root, &st); free(root); }
        object o; o.cls = "Win32_LogicalDisk";
        add_s(o, "DeviceID", "C:");
        add_s(o, "Caption", "C:");
        add_s(o, "Name", "C:");
        add_s(o, "VolumeSerialNumber", hexs(serial, 8));
        add_s(o, "VolumeName", "");
        add_s(o, "FileSystem", "NTFS");
        add_s(o, "Description", "Local Fixed Disk");
        add_i(o, "DriveType", 3);
        add_i(o, "MediaType", 12);
        add_u64(o, "Size", (unsigned long long)st.f_blocks * st.f_frsize);
        add_u64(o, "FreeSpace", (unsigned long long)st.f_bavail * st.f_frsize);
        out.push_back(o);
    } else if (ieq(cls, "Win32_NetworkAdapter") || ieq(cls, "Win32_NetworkAdapterConfiguration")) {
        /* Physical adapters first, by their bus path, then virtual ones by name; Index/InterfaceIndex are the
         * interface index GetAdaptersAddresses reports (bug: a count over the sorted names, so a new docker0 or
         * USB NIC renumbered the adapters before it, and InterfaceIndex disagreed with IfIndex) */
        struct nic { std::string name, key; bool physical; };
        std::vector<nic> nics;
        if (DIR *d = opendir(tt_fp::host_path("/sys/class/net").c_str())) {
            while (dirent *e = readdir(d)) {
                std::string n = e->d_name;
                if (n[0] == '.' || n == "lo") continue;
                char *rp = realpath(tt_fp::host_path(("/sys/class/net/" + n + "/device").c_str()).c_str(), nullptr);
                nics.push_back({ n, rp ? rp : n, rp != nullptr });
                free(rp);
            }
            closedir(d);
        }
        std::sort(nics.begin(), nics.end(), [](const nic &a, const nic &b) { return a.physical != b.physical ? a.physical : a.key != b.key ? a.key < b.key : a.name < b.name; });
        int pos = 0;
        for (auto &ni : nics) {
            const std::string &n = ni.name;
            std::string base = "/sys/class/net/" + n;
            std::string mac = tt_fp::read_line(base + "/address");
            if (mac.empty() || mac == "00:00:00:00:00:00") continue;
            pos++;
            unsigned ifi = if_nametoindex(n.c_str());
            int idx = ifi ? (int)ifi : pos;   /* (a fake host's adapters: their place) */
            bool physical = ni.physical;
            unsigned char perm[8]; unsigned plen = 0;
            if (physical && tt_fp::permanent_mac(n, perm, &plen)) {   /* the burned-in address: a randomised one changes per network */
                mac.clear();
                for (unsigned k = 0; k < plen; k++) { char x[4]; snprintf(x, sizeof x, k ? ":%02X" : "%02X", perm[k]); mac += x; }
            }
            bool up = tt_fp::read_line(base + "/operstate") == "up";
            for (auto &c : mac) c = (char)toupper((unsigned char)c);
            std::string desc = !n.compare(0, 2, "wl") ? "Wireless Network Adapter" : "Ethernet Adapter";
            object o; o.cls = ieq(cls, "Win32_NetworkAdapter") ? "Win32_NetworkAdapter" : "Win32_NetworkAdapterConfiguration";
            add_s(o, "MACAddress", mac);
            add_s(o, "Description", desc);
            char cap[16]; snprintf(cap, sizeof cap, "[%08d] ", idx);
            add_s(o, "Caption", cap + desc);
            add_i(o, "Index", idx);
            add_i(o, "InterfaceIndex", idx);
            unsigned char g[16]; tt_fp::adapter_guid(n, g);   /* GetAdaptersAddresses' AdapterName (was a GUID of its own) */
            add_s(o, "SettingID", tt_fp::guid_string(g));
            if (o.cls == "Win32_NetworkAdapter") {
                add_s(o, "Name", desc);
                add_s(o, "ProductName", desc);
                add_s(o, "NetConnectionID", n);
                add_s(o, "DeviceID", std::to_string(idx));
                add_s(o, "GUID", tt_fp::guid_string(g));
                add_s(o, "PNPDeviceID", physical ? "PCI\\VEN_8086&DEV_0000\\" + hexs(machine_hash(n.c_str()), 8) : "ROOT\\NET\\0000");
                add_s(o, "AdapterType", "Ethernet 802.3");
                add_i(o, "AdapterTypeId", 0, CIM_UINT16);
                add_b(o, "PhysicalAdapter", physical);
                add_b(o, "NetEnabled", up);
                add_i(o, "NetConnectionStatus", up ? 2 : 7, CIM_UINT16);
                add_u64(o, "Speed", 1000000000ull);
            } else {
                add_b(o, "IPEnabled", up);
                add_b(o, "DHCPEnabled", true);
                add_s(o, "ServiceName", physical ? "e1dexpress" : "netvsc");
            }
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_VideoController")) {
        for (int i = 0; i < 8; i++) {
            char p[128]; snprintf(p, sizeof p, "/sys/class/drm/card%d/device/vendor", i);
            std::string ven = read_line(p);
            if (ven.empty()) continue;
            snprintf(p, sizeof p, "/sys/class/drm/card%d/device/device", i);
            std::string dev = read_line(p);
            snprintf(p, sizeof p, "/sys/class/drm/card%d/device/mem_info_vram_total", i);
            unsigned long long vram = (unsigned long long)atoll(read_line(p).c_str());
            unsigned v = (unsigned)strtoul(ven.c_str(), nullptr, 16), dv = (unsigned)strtoul(dev.c_str(), nullptr, 16);
            std::string name = v == 0x1002 ? "AMD Radeon Graphics" : v == 0x10de ? "NVIDIA GeForce Graphics" : v == 0x8086 ? "Intel(R) Graphics" : "Video Adapter";
            object o; o.cls = "Win32_VideoController";
            add_s(o, "Name", name);
            add_s(o, "Caption", name);
            add_s(o, "Description", name);
            add_s(o, "VideoProcessor", name);
            add_s(o, "AdapterCompatibility", v == 0x1002 ? "Advanced Micro Devices, Inc." : v == 0x10de ? "NVIDIA" : v == 0x8086 ? "Intel Corporation" : "");
            add_s(o, "DeviceID", "VideoController" + std::to_string(out.size() + 1));
            char pnp[96]; snprintf(pnp, sizeof pnp, "PCI\\VEN_%04X&DEV_%04X&SUBSYS_00000000&REV_00\\%s", v, dv, tt_fp::gpu_instance(i).c_str());
            add_s(o, "PNPDeviceID", pnp);
            add_s(o, "DriverVersion", "31.0.101.0");
            add_s(o, "DriverDate", "20240101000000.000000-000");
            add_i(o, "AdapterRAM", vram >= 0xFFFFFFFFull ? 0xFFF00000ll : (long long)vram);
            tt_monitor *m = tt_wl_monitor(0);
            add_i(o, "CurrentHorizontalResolution", m ? m->logical_w : 1920);
            add_i(o, "CurrentVerticalResolution", m ? m->logical_h : 1080);
            add_i(o, "CurrentRefreshRate", m ? m->refresh_mhz / 1000 : 60);
            add_i(o, "CurrentBitsPerPixel", 32);
            add_i(o, "VideoArchitecture", 5, CIM_UINT16);
            add_i(o, "AdapterDACType", 0, CIM_UINT16);
            add_s(o, "VideoModeDescription", std::to_string(m ? m->logical_w : 1920) + " x " + std::to_string(m ? m->logical_h : 1080) + " x 4294967296 colors");
            add_s(o, "Status", "OK");
            add_i(o, "Availability", 3, CIM_UINT16);
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_PhysicalMemory")) {
        object o; o.cls = "Win32_PhysicalMemory";
        add_u64(o, "Capacity", total);
        add_s(o, "Manufacturer", "");
        add_s(o, "PartNumber", "");
        add_s(o, "SerialNumber", hexs(machine_hash("ram"), 8));
        add_s(o, "BankLabel", "BANK 0");
        add_s(o, "DeviceLocator", "DIMM 0");
        add_i(o, "Speed", 3200);
        add_i(o, "ConfiguredClockSpeed", 3200);
        add_i(o, "MemoryType", 0, CIM_UINT16);
        add_i(o, "SMBIOSMemoryType", 26);
        add_i(o, "FormFactor", 8, CIM_UINT16);
        out.push_back(o);
    } else if (ieq(cls, "Win32_SoundDevice")) {
        object o; o.cls = "Win32_SoundDevice";
        add_s(o, "Name", "High Definition Audio Device");
        add_s(o, "ProductName", "High Definition Audio Device");
        add_s(o, "Manufacturer", "Microsoft");
        add_s(o, "DeviceID", "HDAUDIO\\FUNC_01&VEN_0000&DEV_0000\\0");
        add_s(o, "Status", "OK");
        out.push_back(o);
    } else if (ieq(cls, "Win32_Process")) {   /* the prefix's Titania processes (proclist.cpp) */
        extern std::vector<tt_procinfo> tt_proclist(void);
        std::vector<tt_procinfo> ps = tt_proclist();
        bool self = false;
        for (const tt_procinfo &p : ps) if (p.pid == (DWORD)getpid()) self = true;
        if (!self && tt_main_module && tt_main_module->win_path) {
            char *img = tt_w2u(tt_main_module->win_path, -1);
            ps.push_back({ (DWORD)getpid(), (DWORD)getppid(), img ? img : "", "" });
            free(img);
        }
        for (const tt_procinfo &p : ps) {
            object o; o.cls = "Win32_Process";
            std::string name = p.image.substr(p.image.find_last_of("\\/") == std::string::npos ? 0 : p.image.find_last_of("\\/") + 1);
            add_i(o, "ProcessId", p.pid); add_i(o, "ParentProcessId", p.ppid); add_i(o, "Handle", p.pid);
            add_s(o, "Name", name); add_s(o, "Caption", name); add_s(o, "ExecutablePath", p.image); add_s(o, "CommandLine", p.cmd);
            add_i(o, "SessionId", 1); add_i(o, "ThreadCount", 1);
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_Service") || ieq(cls, "Win32_PnPEntity") || ieq(cls, "Win32_StartupCommand") ||
               ieq(cls, "AntiVirusProduct") || ieq(cls, "FirewallProduct") || ieq(cls, "AntiSpywareProduct") || ieq(cls, "Win32_QuickFixEngineering") ||
               ieq(cls, "Win32_Battery") || ieq(cls, "MSAcpi_ThermalZoneTemperature") || ieq(cls, "Win32_PnPSignedDriver")) {
        /* known classes without instances here */
    } else out.push_back({ "", {} });   /* marker: unknown class */
}

/* ------------------------------------------------------------------ WQL */

namespace {
struct cond { std::string prop, op, value; bool is_str; };
struct query { std::string cls; std::vector<std::string> props; std::vector<cond> where; bool ok = false; };
}
static query parse_wql(const std::string &q)
{
    query r;
    size_t i = 0;
    auto ws = [&]() { while (i < q.size() && isspace((unsigned char)q[i])) i++; };
    auto word = [&]() { ws(); size_t s = i; while (i < q.size() && (isalnum((unsigned char)q[i]) || q[i] == '_' || q[i] == '*')) i++; return q.substr(s, i - s); };
    if (!ieq(word(), "SELECT")) return r;
    for (;;) {
        std::string w = word();
        if (w.empty()) return r;
        if (w != "*") r.props.push_back(w);
        ws();
        if (i < q.size() && q[i] == ',') { i++; continue; }
        break;
    }
    if (!ieq(word(), "FROM")) return r;
    r.cls = word();
    if (r.cls.empty()) return r;
    ws();
    if (i < q.size()) {
        if (!ieq(word(), "WHERE")) return r;
        for (;;) {
            cond c; c.prop = word(); ws();
            if (c.prop.empty()) return r;
            if (!q.compare(i, 2, "<>") || !q.compare(i, 2, "!=")) { c.op = "<>"; i += 2; }
            else if (i < q.size() && q[i] == '=') { c.op = "="; i++; }
            else { std::string w = word(); if (!ieq(w, "LIKE")) return r; c.op = "LIKE"; }
            ws();
            if (i < q.size() && (q[i] == '\'' || q[i] == '"')) {
                char qc = q[i++]; size_t s = i;
                while (i < q.size() && q[i] != qc) i++;
                c.value = q.substr(s, i - s); c.is_str = true; if (i < q.size()) i++;
            } else { c.value = word(); c.is_str = false; }
            r.where.push_back(c);
            ws();
            if (i >= q.size()) break;
            if (!ieq(word(), "AND")) return r;
        }
    }
    r.ok = true;
    return r;
}
static bool like(const std::string &v, const std::string &pat)   /* % and _ wildcards, case-insensitive */
{
    size_t vi = 0, pi = 0, star = std::string::npos, mark = 0;
    while (vi < v.size()) {
        if (pi < pat.size() && (pat[pi] == '_' || tolower((unsigned char)pat[pi]) == tolower((unsigned char)v[vi]))) { vi++; pi++; }
        else if (pi < pat.size() && pat[pi] == '%') { star = pi++; mark = vi; }
        else if (star != std::string::npos) { pi = star + 1; vi = ++mark; }
        else return false;
    }
    while (pi < pat.size() && pat[pi] == '%') pi++;
    return pi == pat.size();
}
static bool matches(const object &o, const std::vector<cond> &where)
{
    for (const cond &c : where) {
        const prop *p = find_prop(o, c.prop);
        std::string v = !p || p->null ? "" : (p->cim == CIM_STRING || p->cim == CIM_UINT64) ? p->s : std::to_string(p->n);
        if (p && p->cim == CIM_BOOLEAN) v = p->n ? "true" : "false";
        bool eq = c.op == "LIKE" ? like(v, c.value) : ieq(v, c.value) || (ieq(c.value, "true") && v == "1");
        if (!p && ieq(c.value, "null")) eq = true;
        if (c.op == "<>" ? eq : !eq) return false;
    }
    return true;
}

/* ------------------------------------------------------------------ COM objects */

namespace {
struct IWbemClassObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetQualifierSet(void **q) = 0;
    virtual HRESULT WINAPI Get(LPCWSTR name, LONG flags, VARIANT_ *val, LONG *type, LONG *flavor) = 0;
    virtual HRESULT WINAPI Put(LPCWSTR name, LONG flags, VARIANT_ *val, LONG type) = 0;
    virtual HRESULT WINAPI Delete(LPCWSTR name) = 0;
    virtual HRESULT WINAPI GetNames(LPCWSTR qual, LONG flags, VARIANT_ *qv, void **names) = 0;
    virtual HRESULT WINAPI BeginEnumeration(LONG flags) = 0;
    virtual HRESULT WINAPI Next(LONG flags, BSTR_ *name, VARIANT_ *val, LONG *type, LONG *flavor) = 0;
    virtual HRESULT WINAPI EndEnumeration() = 0;
    virtual HRESULT WINAPI GetPropertyQualifierSet(LPCWSTR p, void **q) = 0;
    virtual HRESULT WINAPI Clone(IWbemClassObject_ **copy) = 0;
    virtual HRESULT WINAPI GetObjectText(LONG flags, BSTR_ *text) = 0;
    virtual HRESULT WINAPI SpawnDerivedClass(LONG flags, IWbemClassObject_ **o) = 0;
    virtual HRESULT WINAPI SpawnInstance(LONG flags, IWbemClassObject_ **o) = 0;
    virtual HRESULT WINAPI CompareTo(LONG flags, IWbemClassObject_ *o) = 0;
    virtual HRESULT WINAPI GetPropertyOrigin(LPCWSTR name, BSTR_ *cls) = 0;
    virtual HRESULT WINAPI InheritsFrom(LPCWSTR ancestor) = 0;
    virtual HRESULT WINAPI GetMethod(LPCWSTR n, LONG f, IWbemClassObject_ **in, IWbemClassObject_ **out) = 0;
    virtual HRESULT WINAPI PutMethod(LPCWSTR n, LONG f, IWbemClassObject_ *in, IWbemClassObject_ *out) = 0;
    virtual HRESULT WINAPI DeleteMethod(LPCWSTR n) = 0;
    virtual HRESULT WINAPI BeginMethodEnumeration(LONG f) = 0;
    virtual HRESULT WINAPI NextMethod(LONG f, BSTR_ *n, IWbemClassObject_ **in, IWbemClassObject_ **out) = 0;
    virtual HRESULT WINAPI EndMethodEnumeration() = 0;
    virtual HRESULT WINAPI GetMethodQualifierSet(LPCWSTR m, void **q) = 0;
    virtual HRESULT WINAPI GetMethodOrigin(LPCWSTR m, BSTR_ *cls) = 0;
};
struct IEnumWbemClassObject_ : tt::IUnknown {
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Next(LONG timeout, ULONG count, IWbemClassObject_ **objs, ULONG *returned) = 0;
    virtual HRESULT WINAPI NextAsync(ULONG count, void *sink) = 0;
    virtual HRESULT WINAPI Clone(IEnumWbemClassObject_ **e) = 0;
    virtual HRESULT WINAPI Skip(LONG timeout, ULONG count) = 0;
};
struct IWbemServices_ : tt::IUnknown {
    virtual HRESULT WINAPI OpenNamespace(BSTR_ ns, LONG f, void *ctx, IWbemServices_ **out, void **res) = 0;
    virtual HRESULT WINAPI CancelAsyncCall(void *sink) = 0;
    virtual HRESULT WINAPI QueryObjectSink(LONG f, void **sink) = 0;
    virtual HRESULT WINAPI GetObject(BSTR_ path, LONG f, void *ctx, IWbemClassObject_ **obj, void **res) = 0;
    virtual HRESULT WINAPI GetObjectAsync(BSTR_ path, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI PutClass(IWbemClassObject_ *o, LONG f, void *ctx, void **res) = 0;
    virtual HRESULT WINAPI PutClassAsync(IWbemClassObject_ *o, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI DeleteClass(BSTR_ c, LONG f, void *ctx, void **res) = 0;
    virtual HRESULT WINAPI DeleteClassAsync(BSTR_ c, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI CreateClassEnum(BSTR_ s, LONG f, void *ctx, IEnumWbemClassObject_ **e) = 0;
    virtual HRESULT WINAPI CreateClassEnumAsync(BSTR_ s, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI PutInstance(IWbemClassObject_ *o, LONG f, void *ctx, void **res) = 0;
    virtual HRESULT WINAPI PutInstanceAsync(IWbemClassObject_ *o, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI DeleteInstance(BSTR_ p, LONG f, void *ctx, void **res) = 0;
    virtual HRESULT WINAPI DeleteInstanceAsync(BSTR_ p, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI CreateInstanceEnum(BSTR_ c, LONG f, void *ctx, IEnumWbemClassObject_ **e) = 0;
    virtual HRESULT WINAPI CreateInstanceEnumAsync(BSTR_ c, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI ExecQuery(BSTR_ lang, BSTR_ q, LONG f, void *ctx, IEnumWbemClassObject_ **e) = 0;
    virtual HRESULT WINAPI ExecQueryAsync(BSTR_ lang, BSTR_ q, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI ExecNotificationQuery(BSTR_ lang, BSTR_ q, LONG f, void *ctx, IEnumWbemClassObject_ **e) = 0;
    virtual HRESULT WINAPI ExecNotificationQueryAsync(BSTR_ lang, BSTR_ q, LONG f, void *ctx, void *sink) = 0;
    virtual HRESULT WINAPI ExecMethod(BSTR_ p, BSTR_ m, LONG f, void *ctx, IWbemClassObject_ *in, IWbemClassObject_ **out, void **res) = 0;
    virtual HRESULT WINAPI ExecMethodAsync(BSTR_ p, BSTR_ m, LONG f, void *ctx, IWbemClassObject_ *in, void *sink) = 0;
};
struct IWbemLocator_ : tt::IUnknown {
    virtual HRESULT WINAPI ConnectServer(BSTR_ res, BSTR_ user, BSTR_ pw, BSTR_ locale, LONG flags, BSTR_ auth, void *ctx, IWbemServices_ **out) = 0;
};

static void fill_variant(const prop &p, VARIANT_ *v)
{
    memset(v, 0, sizeof *v);
    if (p.null) { v->vt = VT_NULL; return; }
    switch (p.cim) {
    case CIM_STRING: case CIM_UINT64: v->vt = VT_BSTR; v->bstrVal = bstr(u16(p.s)); break;
    case CIM_BOOLEAN: v->vt = VT_BOOL; v->boolVal = p.n ? -1 : 0; break;
    default: v->vt = VT_I4; v->lVal = (LONG)p.n; break;
    }
}

class ClassObject final : public tt::Com<ClassObject, IWbemClassObject_> {
    object o_;
    size_t iter_ = 0;
public:
    explicit ClassObject(object o) : o_(std::move(o)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemClassObject_ }); }
    HRESULT WINAPI GetQualifierSet(void **q) override { if (q) *q = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI Get(LPCWSTR name, LONG flags, VARIANT_ *val, LONG *type, LONG *flavor) override
    {
        (void)flags;
        if (!name) return WBEM_E_INVALID_PARAMETER;
        std::string n = u8(name);
        prop tmp;
        const prop *p = find_prop(o_, n);
        if (!p) {
            /* system properties */
            if (ieq(n, "__CLASS")) { tmp = { "__CLASS", CIM_STRING, o_.cls, 0, false }; p = &tmp; }
            else if (ieq(n, "__NAMESPACE")) { tmp = { "__NAMESPACE", CIM_STRING, "ROOT\\CIMV2", 0, false }; p = &tmp; }
            else if (ieq(n, "__SERVER")) { tmp = { "__SERVER", CIM_STRING, hostname_upper(), 0, false }; p = &tmp; }
            else if (ieq(n, "__GENUS")) { tmp = { "__GENUS", CIM_SINT32, "", 2, false }; p = &tmp; }
            else { TT_TRACE("wmi: %s.%s not available\n", o_.cls.c_str(), n.c_str()); return WBEM_E_NOT_FOUND; }
        }
        if (val) fill_variant(*p, val);
        if (type) *type = p->cim;
        if (flavor) *flavor = 0x20;   /* WBEM_FLAVOR_ORIGIN_PROPAGATED-ish: from the class */
        return S_OK;
    }
    HRESULT WINAPI Put(LPCWSTR, LONG, VARIANT_ *, LONG) override { return E_NOTIMPL; }
    HRESULT WINAPI Delete(LPCWSTR) override { return E_NOTIMPL; }
    HRESULT WINAPI GetNames(LPCWSTR qual, LONG flags, VARIANT_ *qv, void **names) override
    {
        (void)qual; (void)flags; (void)qv;
        if (!names) return WBEM_E_INVALID_PARAMETER;
        typedef void *(WINAPI *sacv_t)(USHORT, LONG, ULONG);
        typedef HRESULT (WINAPI *sape_t)(void *, LONG *, void *);
        typedef void (WINAPI *sf_t)(BSTR_);
        sacv_t create = oa<sacv_t>("SafeArrayCreateVector");
        sape_t put = oa<sape_t>("SafeArrayPutElement");
        sf_t sfree = oa<sf_t>("SysFreeString");
        void *sa = create(VT_BSTR, 0, (ULONG)o_.props.size());
        if (!sa) return E_OUTOFMEMORY;
        for (LONG i = 0; i < (LONG)o_.props.size(); i++) { BSTR_ b = bstr(u16(o_.props[i].name)); put(sa, &i, b); sfree(b); }
        *names = sa;
        return S_OK;
    }
    HRESULT WINAPI BeginEnumeration(LONG) override { iter_ = 0; return S_OK; }
    HRESULT WINAPI Next(LONG flags, BSTR_ *name, VARIANT_ *val, LONG *type, LONG *flavor) override
    {
        (void)flags;
        if (iter_ >= o_.props.size()) return WBEM_S_FALSE;
        const prop &p = o_.props[iter_++];
        if (name) *name = bstr(u16(p.name));
        if (val) fill_variant(p, val);
        if (type) *type = p.cim;
        if (flavor) *flavor = 0x20;
        return S_OK;
    }
    HRESULT WINAPI EndEnumeration() override { iter_ = 0; return S_OK; }
    HRESULT WINAPI GetPropertyQualifierSet(LPCWSTR, void **q) override { if (q) *q = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI Clone(IWbemClassObject_ **copy) override { if (!copy) return WBEM_E_INVALID_PARAMETER; *copy = new ClassObject(o_); return S_OK; }
    HRESULT WINAPI GetObjectText(LONG, BSTR_ *text) override
    {
        if (!text) return WBEM_E_INVALID_PARAMETER;
        std::string s = "\ninstance of " + o_.cls + "\n{\n";
        for (auto &p : o_.props) s += "\t" + p.name + " = " + (p.cim == CIM_STRING || p.cim == CIM_UINT64 ? "\"" + p.s + "\"" : std::to_string(p.n)) + ";\n";
        s += "};\n";
        *text = bstr(u16(s));
        return S_OK;
    }
    HRESULT WINAPI SpawnDerivedClass(LONG, IWbemClassObject_ **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI SpawnInstance(LONG, IWbemClassObject_ **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI CompareTo(LONG, IWbemClassObject_ *) override { return WBEM_S_FALSE; }
    HRESULT WINAPI GetPropertyOrigin(LPCWSTR, BSTR_ *cls) override { if (cls) *cls = bstr(u16(o_.cls)); return S_OK; }
    HRESULT WINAPI InheritsFrom(LPCWSTR) override { return WBEM_S_FALSE; }
    HRESULT WINAPI GetMethod(LPCWSTR, LONG, IWbemClassObject_ **in, IWbemClassObject_ **out) override { if (in) *in = nullptr; if (out) *out = nullptr; return WBEM_E_NOT_FOUND; }
    HRESULT WINAPI PutMethod(LPCWSTR, LONG, IWbemClassObject_ *, IWbemClassObject_ *) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteMethod(LPCWSTR) override { return E_NOTIMPL; }
    HRESULT WINAPI BeginMethodEnumeration(LONG) override { return S_OK; }
    HRESULT WINAPI NextMethod(LONG, BSTR_ *n, IWbemClassObject_ **in, IWbemClassObject_ **out) override { if (n) *n = nullptr; if (in) *in = nullptr; if (out) *out = nullptr; return WBEM_S_FALSE; }
    HRESULT WINAPI EndMethodEnumeration() override { return S_OK; }
    HRESULT WINAPI GetMethodQualifierSet(LPCWSTR, void **q) override { if (q) *q = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetMethodOrigin(LPCWSTR, BSTR_ *c) override { if (c) *c = nullptr; return WBEM_E_NOT_FOUND; }
};

class Enumerator final : public tt::Com<Enumerator, IEnumWbemClassObject_> {
    std::vector<object> objs_;
    size_t pos_ = 0;
public:
    explicit Enumerator(std::vector<object> o) : objs_(std::move(o)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumWbemClassObject_ }); }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Next(LONG timeout, ULONG count, IWbemClassObject_ **objs, ULONG *returned) override
    {
        (void)timeout;
        if (!objs || !returned) return WBEM_E_INVALID_PARAMETER;
        ULONG n = 0;
        while (n < count && pos_ < objs_.size()) objs[n++] = new ClassObject(objs_[pos_++]);
        *returned = n;
        return n == count ? S_OK : WBEM_S_FALSE;
    }
    HRESULT WINAPI NextAsync(ULONG, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI Clone(IEnumWbemClassObject_ **e) override
    {
        if (!e) return WBEM_E_INVALID_PARAMETER;
        Enumerator *c = new Enumerator(objs_); c->pos_ = pos_; *e = c;
        return S_OK;
    }
    HRESULT WINAPI Skip(LONG, ULONG count) override
    {
        size_t left = objs_.size() - pos_;
        pos_ += count < left ? count : left;
        return count <= left ? S_OK : WBEM_S_FALSE;
    }
};

class Services final : public tt::Com<Services, IWbemServices_> {
    bool cimv2_;
    HRESULT run(const query &q, IEnumWbemClassObject_ **e)
    {
        std::vector<object> all, out;
        if (cimv2_) collect(q.cls, all);
        else if (!ieq(q.cls, "AntiVirusProduct") && !ieq(q.cls, "FirewallProduct") && !ieq(q.cls, "AntiSpywareProduct") &&
                 !ieq(q.cls, "MSAcpi_ThermalZoneTemperature")) return WBEM_E_INVALID_CLASS;
        if (all.size() == 1 && all[0].cls.empty()) { TT_TRACE("wmi: unknown class %s\n", q.cls.c_str()); return WBEM_E_INVALID_CLASS; }
        for (auto &o : all) {
            if (!matches(o, q.where)) continue;
            if (!q.props.empty()) {   /* only the selected properties (and keys) */
                object s; s.cls = o.cls;
                for (auto &n : q.props) { const prop *p = find_prop(o, n); if (p) s.props.push_back(*p); else add_null(s, n.c_str()); }
                out.push_back(s);
            } else out.push_back(o);
        }
        *e = new Enumerator(std::move(out));
        return S_OK;
    }
public:
    explicit Services(bool cimv2) : cimv2_(cimv2) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (iid == IID_IClientSecurity_) { if (out) *out = nullptr; return E_NOINTERFACE; }   /* in-process: CoSetProxyBlanket succeeds anyway */
        return qi(iid, out, { &IID_IWbemServices_ });
    }
    HRESULT WINAPI OpenNamespace(BSTR_ ns, LONG, void *, IWbemServices_ **out, void **res) override
    {
        if (res) *res = nullptr;
        if (!out) return WBEM_E_INVALID_PARAMETER;
        std::string n = u8(ns);
        *out = new Services(ieq(n, "cimv2") || ieq(n, "root\\cimv2"));
        return S_OK;
    }
    HRESULT WINAPI CancelAsyncCall(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI QueryObjectSink(LONG, void **s) override { if (s) *s = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetObject(BSTR_ path, LONG, void *, IWbemClassObject_ **obj, void **res) override
    {
        if (res) *res = nullptr;
        if (!obj) return WBEM_E_INVALID_PARAMETER;
        *obj = nullptr;
        std::string p = u8(path);   /* "Win32_X" or "Win32_X.Key='v'" or "Win32_X=@" */
        size_t dot = p.find_first_of(".=");
        query q; q.cls = p.substr(0, dot);
        if (dot != std::string::npos && p[dot] == '.') {
            std::string kv = p.substr(dot + 1);
            size_t eq = kv.find('=');
            if (eq != std::string::npos) {
                std::string v = kv.substr(eq + 1);
                if (v.size() >= 2 && (v[0] == '"' || v[0] == '\'')) v = v.substr(1, v.size() - 2);
                std::string unesc; for (size_t i = 0; i < v.size(); i++) { if (v[i] == '\\' && i + 1 < v.size()) i++; unesc += v[i]; }
                q.where.push_back({ kv.substr(0, eq), "=", unesc, true });
            }
        }
        IEnumWbemClassObject_ *e = nullptr;
        HRESULT hr = run(q, &e);
        if (hr != S_OK) return hr;
        ULONG got = 0;
        e->Next(0, 1, obj, &got);
        e->Release();
        return got ? S_OK : WBEM_E_NOT_FOUND;
    }
    HRESULT WINAPI GetObjectAsync(BSTR_, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI PutClass(IWbemClassObject_ *, LONG, void *, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI PutClassAsync(IWbemClassObject_ *, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteClass(BSTR_, LONG, void *, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteClassAsync(BSTR_, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI CreateClassEnum(BSTR_, LONG, void *, IEnumWbemClassObject_ **e) override { if (e) *e = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI CreateClassEnumAsync(BSTR_, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI PutInstance(IWbemClassObject_ *, LONG, void *, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI PutInstanceAsync(IWbemClassObject_ *, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteInstance(BSTR_, LONG, void *, void **) override { return E_NOTIMPL; }
    HRESULT WINAPI DeleteInstanceAsync(BSTR_, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI CreateInstanceEnum(BSTR_ cls, LONG, void *, IEnumWbemClassObject_ **e) override
    {
        if (!e || !cls) return WBEM_E_INVALID_PARAMETER;
        *e = nullptr;
        query q; q.cls = u8(cls);
        TT_TRACE("wmi: instances of %s\n", q.cls.c_str());
        return run(q, e);
    }
    HRESULT WINAPI CreateInstanceEnumAsync(BSTR_, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI ExecQuery(BSTR_ lang, BSTR_ text, LONG, void *, IEnumWbemClassObject_ **e) override
    {
        if (!e || !text) return WBEM_E_INVALID_PARAMETER;
        *e = nullptr;
        if (lang && !ieq(u8(lang), "WQL")) return WBEM_E_INVALID_QUERY_TYPE;
        std::string t = u8(text);
        TT_TRACE("wmi: %s\n", t.c_str());
        query q = parse_wql(t);
        if (!q.ok) { TT_TRACE("wmi: cannot parse query\n"); return WBEM_E_INVALID_QUERY; }
        return run(q, e);
    }
    HRESULT WINAPI ExecQueryAsync(BSTR_, BSTR_, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI ExecNotificationQuery(BSTR_, BSTR_, LONG, void *, IEnumWbemClassObject_ **e) override { if (e) *e = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI ExecNotificationQueryAsync(BSTR_, BSTR_, LONG, void *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI ExecMethod(BSTR_, BSTR_, LONG, void *, IWbemClassObject_ *, IWbemClassObject_ **out, void **res) override { if (out) *out = nullptr; if (res) *res = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI ExecMethodAsync(BSTR_, BSTR_, LONG, void *, IWbemClassObject_ *, void *) override { return E_NOTIMPL; }
};

class Locator final : public tt::Com<Locator, IWbemLocator_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemLocator_ }); }
    HRESULT WINAPI ConnectServer(BSTR_ res, BSTR_ user, BSTR_ pw, BSTR_ locale, LONG flags, BSTR_ auth, void *ctx, IWbemServices_ **out) override
    {
        (void)user; (void)pw; (void)locale; (void)flags; (void)auth; (void)ctx;
        if (!out || !res) return WBEM_E_INVALID_PARAMETER;
        *out = nullptr;
        std::string ns = u8(res);
        /* "ROOT\CIMV2", "\\.\root\cimv2", "\\HOST\root\cimv2" */
        if (!ns.compare(0, 2, "\\\\")) { size_t s = ns.find('\\', 2); ns = s == std::string::npos ? "" : ns.substr(s + 1); }
        TT_TRACE("wmi: connect %s\n", ns.c_str());
        bool cimv2 = ieq(ns, "root\\cimv2") || ieq(ns, "root/cimv2");
        if (!cimv2 && !ieq(ns, "root\\wmi") && !ieq(ns, "root\\SecurityCenter2") && !ieq(ns, "root\\SecurityCenter") && !ieq(ns, "root")) return WBEM_E_INVALID_NAMESPACE;
        *out = new Services(cimv2);
        return S_OK;
    }
};

HRESULT create_locator(const GUID &iid, void **out)
{
    Locator *l = new Locator();
    HRESULT hr = l->QueryInterface(iid, out);
    l->Release();
    return hr;
}
}
TT_COM_CLASS(WbemLocator, CLSID_WbemLocator_, create_locator)
TT_COM_CLASS(WbemAdministrativeLocator, CLSID_WbemAdministrativeLocator_, create_locator)

/* ------------------------------------------------------------------ SMBIOS (GetSystemFirmwareTable 'RSMB') */

/* The raw table is readable only by root (/sys/firmware/dmi/tables/DMI), so the structures are built
 * from /sys/class/dmi/id like the WMI classes above (same serials and UUID): BIOS (0), system (1),
 * baseboard (2), chassis (3), processor (4), end (127), SMBIOS 3.0, behind the RawSMBIOSData header.
 * Bug: GetSystemFirmwareTable was a stub returning 0, so programs that build a hardware id from
 * SMBIOS (4Classic's TClient sends the system UUID at login) got an empty value. */
namespace {
struct smbios_builder {
    std::vector<unsigned char> d;
    WORD handle = 0;
    /* a structure: its formatted part (type, length, handle are filled in) and its strings */
    WORD add(std::vector<unsigned char> f, const std::vector<std::string> &strs)
    {
        WORD h = handle++;
        f[1] = (unsigned char)f.size(); f[2] = (unsigned char)h; f[3] = (unsigned char)(h >> 8);
        d.insert(d.end(), f.begin(), f.end());
        bool any = false;
        for (const std::string &s : strs) if (!s.empty()) { d.insert(d.end(), s.begin(), s.end()); d.push_back(0); any = true; }
        if (!any) d.push_back(0);
        d.push_back(0);
        return h;
    }
};
/* string number of `s` in `strs` (1-based; 0 when empty), appending it */
unsigned char str_ref(std::vector<std::string> &strs, const std::string &s)
{
    if (s.empty()) return 0;
    strs.push_back(s);
    unsigned char n = 0;
    for (const std::string &x : strs) if (!x.empty()) n++;
    return n;
}
void put16(std::vector<unsigned char> &f, size_t o, unsigned v) { f[o] = (unsigned char)v; f[o + 1] = (unsigned char)(v >> 8); }
std::vector<unsigned char> smbios_table()
{
    smbios_builder b;
    {   /* type 0: BIOS */
        std::vector<unsigned char> f(0x18, 0); std::vector<std::string> s;
        f[0] = 0;
        f[4] = str_ref(s, dmi("bios_vendor"));
        f[5] = str_ref(s, dmi("bios_version"));
        put16(f, 6, 0xE800);
        f[8] = str_ref(s, dmi("bios_date"));
        f[9] = 0xFF;   /* 16 MiB or more */
        f[0x0A] = 0x80; f[0x0B] = 0x98; f[0x0C] = 0x0B;   /* characteristics: PCI, BIOS upgradeable, shadowing, boot from CD, EDD */
        f[0x12] = 0x03; f[0x13] = 0x0D;                     /* ext: ACPI, USB legacy; BIOS boot spec, UEFI */
        std::string rel = dmi("bios_release");
        unsigned maj = 0xFF, min = 0xFF;
        if (sscanf(rel.c_str(), "%u.%u", &maj, &min) != 2) maj = min = 0xFF;
        f[0x14] = (unsigned char)maj; f[0x15] = (unsigned char)min;
        f[0x16] = 0xFF; f[0x17] = 0xFF;                     /* no embedded controller firmware */
        b.add(f, s);
    }
    {   /* type 1: system; the UUID's first three fields little-endian (SMBIOS 2.6+) */
        std::vector<unsigned char> f(0x1B, 0); std::vector<std::string> s;
        f[0] = 1;
        f[4] = str_ref(s, dmi("sys_vendor"));
        f[5] = str_ref(s, dmi("product_name"));
        f[6] = str_ref(s, dmi("product_version"));
        f[7] = str_ref(s, serial_or("product_serial", "product"));
        std::string u = machine_uuid();
        unsigned char raw[16] = {};
        for (int i = 0, k = 0; i < (int)u.size() && k < 16; i++) {
            if (u[i] == '-') continue;
            unsigned v; sscanf(u.c_str() + i, "%2x", &v); raw[k++] = (unsigned char)v; i++;
        }
        unsigned char le[16] = { raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6] };
        memcpy(le + 8, raw + 8, 8);
        memcpy(&f[8], le, 16);
        f[0x18] = 6;   /* wake-up: power switch */
        f[0x19] = str_ref(s, dmi("product_sku"));
        f[0x1A] = str_ref(s, dmi("product_family"));
        b.add(f, s);
    }
    WORD chassis;
    {   /* type 3: chassis (added before the board, which refers to it) */
        std::vector<unsigned char> f(0x15, 0); std::vector<std::string> s;
        f[0] = 3;
        f[4] = str_ref(s, dmi("chassis_vendor"));
        int t = atoi(dmi("chassis_type").c_str());
        f[5] = (unsigned char)(t > 0 && t < 0x80 ? t : 2);
        f[6] = str_ref(s, dmi("chassis_version"));
        f[7] = str_ref(s, serial_or("chassis_serial", "chassis"));
        f[8] = str_ref(s, dmi("chassis_asset_tag"));
        f[9] = f[0x0A] = f[0x0B] = 3;   /* boot-up, power supply, thermal state: safe */
        f[0x0C] = 3;                     /* security: none */
        f[0x14] = 3;                     /* contained element record length */
        chassis = b.add(f, s);
    }
    {   /* type 2: baseboard */
        std::vector<unsigned char> f(0x0F, 0); std::vector<std::string> s;
        f[0] = 2;
        f[4] = str_ref(s, dmi("board_vendor"));
        f[5] = str_ref(s, dmi("board_name"));
        f[6] = str_ref(s, dmi("board_version"));
        f[7] = str_ref(s, serial_or("board_serial", "board"));
        f[8] = str_ref(s, dmi("board_asset_tag"));
        f[9] = 0x09;   /* hosting board, replaceable */
        put16(f, 0x0B, chassis);
        f[0x0D] = 0x0A;   /* motherboard */
        b.add(f, s);
    }
    {   /* type 4: processor */
        std::vector<unsigned char> f(0x30, 0); std::vector<std::string> s;
        unsigned a = 0, bx = 0, c = 0, dx = 0;
        __get_cpuid(1, &a, &bx, &c, &dx);
        f[0] = 4;
        f[4] = str_ref(s, "CPU0");
        f[5] = 3;   /* central processor */
        f[6] = 0xFE; put16(f, 0x28, cpu_vendor() == "AuthenticAMD" ? 0x6B : 0xC6);   /* family via family2: Zen / Core */
        f[7] = str_ref(s, cpu_vendor() == "AuthenticAMD" ? "Advanced Micro Devices, Inc." : cpu_vendor() == "GenuineIntel" ? "Intel(R) Corporation" : cpu_vendor());
        memcpy(&f[8], &a, 4); memcpy(&f[0x0C], &dx, 4);   /* processor id: CPUID 1 EAX, EDX */
        f[0x10] = str_ref(s, cpu_brand());
        unsigned speed = tt_fp::cpu_mhz();
        put16(f, 0x14, speed); put16(f, 0x16, speed); put16(f, 0x12, 100);
        f[0x18] = 0x41;   /* socket populated, enabled */
        f[0x19] = 2;      /* upgrade: unknown */
        put16(f, 0x1A, 0xFFFF); put16(f, 0x1C, 0xFFFF); put16(f, 0x1E, 0xFFFF);
        unsigned nc = cores(), nt = (unsigned)tt_ncpus();
        f[0x23] = (unsigned char)(nc > 255 ? 255 : nc); f[0x24] = f[0x23]; f[0x25] = (unsigned char)(nt > 255 ? 255 : nt);
        unsigned ch = 0x4 | (nc > 1 ? 0x8 : 0) | (nt > nc ? 0x10 : 0);
        put16(f, 0x26, ch);
        put16(f, 0x2A, nc); put16(f, 0x2C, nc); put16(f, 0x2E, nt);
        b.add(f, s);
    }
    {   /* type 127: end of table */
        std::vector<unsigned char> f(4, 0); f[0] = 127;
        b.add(f, {});
    }
    std::vector<unsigned char> out(8, 0);
    out[1] = 3; out[2] = 0;   /* SMBIOS 3.0 */
    uint32_t len = (uint32_t)b.d.size(); memcpy(&out[4], &len, 4);
    out.insert(out.end(), b.d.begin(), b.d.end());
    return out;
}
}
#define FW_RSMB 0x52534D42u   /* 'RSMB' */
static WINAPI UINT tt_GetSystemFirmwareTable(DWORD provider, DWORD id, void *buf, DWORD size)
{
    (void)id;   /* RSMB has one table */
    if (provider != FW_RSMB) { tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */); return 0; }
    std::vector<unsigned char> t = smbios_table();
    if (!buf || size < t.size()) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return (UINT)t.size(); }
    memcpy(buf, t.data(), t.size());
    return (UINT)t.size();
}
static WINAPI UINT tt_EnumSystemFirmwareTables(DWORD provider, void *buf, DWORD size)
{
    if (provider != FW_RSMB) { tt_set_last_error(1); return 0; }
    if (buf && size >= 4) memset(buf, 0, 4);   /* one table, id 0 */
    else tt_set_last_error(122);
    return 4;
}
TT_EXPORTS("kernel32", smbios, TT_X(GetSystemFirmwareTable), TT_X(EnumSystemFirmwareTables))
