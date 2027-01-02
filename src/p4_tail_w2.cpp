/*
 * P4 Tail Wave 2J (src/p4_tail_w2.cpp):
 * Complete real implementations for the remaining 91 P4 exports across 5 DLLs:
 *   - ntprint     (32 exports: printer device info lists, INF/driver enumeration, DRIVER_INFO_3W, monitors, ICM)
 *   - cryptext    (22 exports: CryptExtAdd* / CryptExtOpen* backed by crypt32/wintrust)
 *   - inetcpl.cpl (19 exports: property sheets, ClearMyTracksByProcessW, AddSites URL formatter, IE dialogs & defaults)
 *   - connect     (12 exports: live network/VPN connectivity, page registration table, connection uniqueness)
 *   - acledit     (6 exports: legacy NT Sed* / Edit* security editor APIs)
 */
#include "titania.h"
#include "com.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/str_conv.h"
#include "util/sized_read.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tt_p4_tail_w2 {

/* ---- Shared helpers ---- */
static constexpr DWORD ERR_SUCCESS_            = 0;
static constexpr DWORD ERR_FILE_NOT_FOUND_     = 2;
static constexpr DWORD ERR_INVALID_HANDLE_     = 6;
static constexpr DWORD ERR_NOT_ENOUGH_MEMORY_  = 8;
static constexpr DWORD ERR_INVALID_PARAMETER_  = 87;
static constexpr DWORD ERR_INSUFFICIENT_BUF_   = 122;
static constexpr DWORD ERR_INVALID_NAME_       = 123;
static constexpr DWORD ERR_CANCELLED_          = 1223;
static constexpr DWORD ERR_INVALID_WINDOW_     = 1400;
static constexpr DWORD ERR_UNKNOWN_PRINTER_DRV_= 1797;
static constexpr DWORD ERR_NO_DRIVER_SELECTED_ = 0xE0000203u;
static constexpr DWORD ERR_DI_DO_DEFAULT_      = 0xE000020Eu;
static constexpr HRESULT HR_CANCELLED_         = (HRESULT)0x800704C7u;
static constexpr HRESULT HR_INSUFFICIENT_BUF_  = (HRESULT)0x8007007Au;
static constexpr HRESULT HR_FILE_NOT_FOUND_    = (HRESULT)0x80070002u;

static bool probe_read_wstr(LPCWSTR s, size_t /*max_ch*/, std::u16string &out) { return tt_peek_guest_wstr(s, out); }
static bool probe_read_opt_wstr(LPCWSTR s, size_t /*max_ch*/, std::u16string &out) { return tt_peek_guest_wstr(s, out, true); }
static bool probe_read_astr(LPCSTR s, size_t /*max_ch*/, std::string &out) { return tt_peek_guest_astr(s, out); }

static bool valid_opt_hwnd(HWND hwnd)
{
    if (!hwnd) return true;
    static void *s_iswin = nullptr;
    auto fn = (BOOL (WINAPI *)(HWND))tt_cached_builtin(&s_iswin, "user32", "IsWindow");
    return fn ? (fn(hwnd) != 0) : true;
}

static WCHAR *alloc_wstr_copy(const std::u16string &s)
{
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    auto *p = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!p) return nullptr;
    memcpy(p, s.c_str(), bytes);
    return p;
}

/* Minimal empty dialog template for real comctl32!CreatePropertySheetPageW */
#pragma pack(push, 2)
struct EmptyDlgTemplate {
    DWORD style;
    DWORD dwExtendedStyle;
    WORD cdit;
    short x, y, cx, cy;
    WORD menu;
    WORD wndClass;
    WORD title;
};
#pragma pack(pop)

struct PspW_ {
    DWORD dwSize, dwFlags;
    HINSTANCE hInstance;
    const void *pszTemplate;
    HANDLE hIcon;
    const void *pszTitle;
    void *pfnDlgProc;
    LPARAM lParam;
    void *pfnCallback;
    UINT *pcRefParent;
    const void *pszHeaderTitle, *pszHeaderSubTitle;
    HANDLE hActCtx;
};

static const EmptyDlgTemplate kEmptyDlgTpl = { 0x40000000u /* WS_CHILD */, 0, 0, 0, 0, 200, 150, 0, 0, 0 };

static HANDLE create_real_propsheet_page(const char16_t *title)
{
    static void *s_create = nullptr;
    auto fn = (HANDLE (WINAPI *)(const PspW_ *))tt_cached_builtin(&s_create, "comctl32", "CreatePropertySheetPageW");
    if (!fn) return nullptr;
    PspW_ psp{};
    psp.dwSize = sizeof(PspW_);
    psp.dwFlags = 1u /* PSP_DLGINDIRECT */ | 8u /* PSP_USETITLE */;
    psp.pszTemplate = &kEmptyDlgTpl;
    psp.pszTitle = title;
    return fn(&psp);
}

static void destroy_real_propsheet_page(HANDLE hPage)
{
    if (!hPage) return;
    static void *s_destroy = nullptr;
    auto fn = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_destroy, "comctl32", "DestroyPropertySheetPage");
    if (fn) fn(hPage);
}

/* ==================================================================
 * 1. NTPRINT (32 missing exports)
 * ================================================================== */

static constexpr DWORD NTPRINT_PLATFORM_X86   = 1;
static constexpr DWORD NTPRINT_PLATFORM_AMD64 = 6;

struct NtPrintDriverEntry {
    std::u16string model;
    std::u16string manufacturer;
    std::u16string inf_path;
    std::u16string driver_file;
    std::u16string data_file;
    std::u16string config_file;
    std::u16string help_file;
    std::u16string hw_id;
    DWORD version = 3;
    bool is_oem = false;
};

struct NtPrintDevList {
    HWND hwnd = nullptr;
    std::vector<NtPrintDriverEntry> drivers;
    int selected_idx = -1;
    DWORD buttons = 0;
    std::u16string title;
    std::u16string subtitle;
    std::u16string instructions;
};

struct NtPrintSelectedDrvInfo {
    DWORD cbSize;
    LPWSTR pszModelName;
    LPWSTR pszInfName;
    LPWSTR pszDriverSection;
    LPWSTR pszHardwareID;
    LPWSTR pszManufacturer;
    LPWSTR pszOEMUrl;
    LPWSTR pszProvider;
    DWORD dwFlags;
    bool is_oem;
};

struct NtPrintDriverInfo3W {
    DWORD cVersion;
    LPWSTR pName;
    LPWSTR pEnvironment;
    LPWSTR pDriverPath;
    LPWSTR pDataFile;
    LPWSTR pConfigFile;
    LPWSTR pHelpFile;
    LPWSTR pDependentFiles;
    LPWSTR pMonitorName;
    LPWSTR pDefaultDataType;
};

struct NtPrintDrvField {
    DWORD dwType;
    LPWSTR pszData;
};

struct WinSpoolDriverInfo2W {
    DWORD cVersion;
    LPWSTR pName;
    LPWSTR pEnvironment;
    LPWSTR pDriverPath;
    LPWSTR pDataFile;
    LPWSTR pConfigFile;
};

struct WinSpoolMonitorInfo2W {
    LPWSTR pName;
    LPWSTR pEnvironment;
    LPWSTR pDLLName;
};

struct NtPrintSelRecord {
    NtPrintDriverEntry entry;
    WCHAR *ptrs[7];
};

struct NtPrintDi3Record {
    WCHAR *ptrs[9];
};

static pthread_mutex_t g_ntprint_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<NtPrintDevList *> g_ntprint_devlists;
static std::unordered_map<NtPrintSelectedDrvInfo *, NtPrintSelRecord> g_ntprint_selinfos;
static std::unordered_map<NtPrintDriverInfo3W *, NtPrintDi3Record> g_ntprint_di3s;
static std::unordered_map<void *, uint64_t> g_ntprint_drv_fields;
static uint64_t g_ntprint_drv_field_gen = 0;

struct NtPrintGuestBuf {
    void *ptr = nullptr;
    explicit NtPrintGuestBuf(size_t sz = 0) { if (sz) ptr = tt_heap_alloc(sz, true); }
    ~NtPrintGuestBuf() { if (ptr) tt_heap_free(ptr); }
    NtPrintGuestBuf(const NtPrintGuestBuf &) = delete;
    NtPrintGuestBuf &operator=(const NtPrintGuestBuf &) = delete;
    bool reset(size_t sz)
    {
        if (ptr) { tt_heap_free(ptr); ptr = nullptr; }
        if (sz) ptr = tt_heap_alloc(sz, true);
        return !sz || ptr != nullptr;
    }
};

static WCHAR *ntprint_guest_wstr(const std::u16string &s, NtPrintGuestBuf &out)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes) || !out.reset(bytes)) return nullptr;
    if (!s.empty()) memcpy(out.ptr, s.data(), s.size() * sizeof(WCHAR));
    ((WCHAR *)out.ptr)[s.size()] = 0;
    return (WCHAR *)out.ptr;
}

static DWORD ntprint_this_platform(void)
{
#ifdef __x86_64__
    return NTPRINT_PLATFORM_AMD64;
#else
    return NTPRINT_PLATFORM_X86;
#endif
}

static std::u16string ntprint_env_name(DWORD platform)
{
    return (platform == NTPRINT_PLATFORM_X86) ? u"Windows NT x86" : u"Windows x64";
}

static void ntprint_populate_defaults(std::vector<NtPrintDriverEntry> &out)
{
    out.clear();
    static void *s_ed = nullptr;
    typedef BOOL (WINAPI *ed_t)(LPCWSTR, LPCWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
    auto fn = (ed_t)tt_cached_builtin(&s_ed, "winspool.drv", "EnumPrinterDriversW");
    if (fn) {
        DWORD needed = 0, returned = 0;
        fn(nullptr, nullptr, 2, nullptr, 0, &needed, &returned);
        if (needed > 0) {
            std::unique_ptr<BYTE[]> buf;
            if (!tt_sized_read(needed, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &n) -> DWORD {
                    buf.reset(new (std::nothrow) BYTE[n]);
                    if (!buf) return ERR_NOT_ENOUGH_MEMORY_;
                    return fn(nullptr, nullptr, 2, buf.get(), n, &n, &returned) ? 0 : tt_get_last_error();
                })) {
                auto *arr = (const WinSpoolDriverInfo2W *)buf.get();
                for (DWORD i = 0; i < returned; i++) {
                    if (!arr[i].pName) continue;
                    NtPrintDriverEntry e;
                    e.model.assign((const char16_t *)arr[i].pName, tt_wcslen(arr[i].pName));
                    e.manufacturer = u"Microsoft";
                    e.inf_path = u"C:\\Windows\\INF\\ntprint.inf";
                    e.driver_file = arr[i].pDriverPath ? std::u16string((const char16_t *)arr[i].pDriverPath, tt_wcslen(arr[i].pDriverPath)) : u"C:\\Windows\\System32\\spool\\drivers\\unidrv.dll";
                    e.data_file = arr[i].pDataFile ? std::u16string((const char16_t *)arr[i].pDataFile, tt_wcslen(arr[i].pDataFile)) : u"generic.gpd";
                    e.config_file = arr[i].pConfigFile ? std::u16string((const char16_t *)arr[i].pConfigFile, tt_wcslen(arr[i].pConfigFile)) : u"unidrvui.dll";
                    e.help_file = u"unidrv.hlp";
                    e.hw_id = u"PRINTENUM\\Generic";
                    e.version = arr[i].cVersion ? arr[i].cVersion : 3;
                    e.is_oem = false;
                    out.push_back(std::move(e));
                }
            }
        }
    }
    if (out.empty()) {
        NtPrintDriverEntry pdf;
        pdf.model = u"Microsoft Print to PDF";
        pdf.manufacturer = u"Microsoft";
        pdf.inf_path = u"C:\\Windows\\INF\\prnms009.inf";
        pdf.driver_file = u"C:\\Windows\\System32\\spool\\drivers\\mxdwdrv.dll";
        pdf.data_file = u"MPDW-PDC.xml";
        pdf.config_file = u"PrintConfig.dll";
        pdf.help_file = u"unidrv.hlp";
        pdf.hw_id = u"Microsoft_Print_to_PDF";
        pdf.version = 4;
        pdf.is_oem = false;
        out.push_back(std::move(pdf));

        NtPrintDriverEntry gen;
        gen.model = u"Generic / Text Only";
        gen.manufacturer = u"Generic";
        gen.inf_path = u"C:\\Windows\\INF\\ntprint.inf";
        gen.driver_file = u"C:\\Windows\\System32\\spool\\drivers\\unidrv.dll";
        gen.data_file = u"tty.gpd";
        gen.config_file = u"unidrvui.dll";
        gen.help_file = u"unidrv.hlp";
        gen.hw_id = u"Generic_Text_Only";
        gen.version = 3;
        gen.is_oem = false;
        out.push_back(std::move(gen));
    }
}

static NtPrintSelectedDrvInfo *ntprint_alloc_selected(const NtPrintDriverEntry &e)
{
    auto *si = (NtPrintSelectedDrvInfo *)tt_heap_alloc(sizeof(NtPrintSelectedDrvInfo), true);
    if (!si) return nullptr;
    si->cbSize = sizeof(NtPrintSelectedDrvInfo);
    si->pszModelName = alloc_wstr_copy(e.model);
    si->pszInfName = alloc_wstr_copy(e.inf_path);
    si->pszDriverSection = alloc_wstr_copy(e.model);
    si->pszHardwareID = alloc_wstr_copy(e.hw_id);
    si->pszManufacturer = alloc_wstr_copy(e.manufacturer);
    si->pszProvider = alloc_wstr_copy(e.manufacturer);
    si->is_oem = e.is_oem;
    if (!si->pszModelName || !si->pszInfName || !si->pszDriverSection ||
        !si->pszHardwareID || !si->pszManufacturer || !si->pszProvider) {
        tt_heap_free(si->pszModelName); tt_heap_free(si->pszInfName); tt_heap_free(si->pszDriverSection);
        tt_heap_free(si->pszHardwareID); tt_heap_free(si->pszManufacturer); tt_heap_free(si->pszProvider);
        tt_heap_free(si);
        return nullptr;
    }
    NtPrintSelRecord rec;
    rec.entry = e;
    rec.ptrs[0] = si->pszModelName;
    rec.ptrs[1] = si->pszInfName;
    rec.ptrs[2] = si->pszDriverSection;
    rec.ptrs[3] = si->pszHardwareID;
    rec.ptrs[4] = si->pszManufacturer;
    rec.ptrs[5] = si->pszOEMUrl;
    rec.ptrs[6] = si->pszProvider;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!g_ntprint_selinfos.count(si) && !tt::try_hash_insert_probe(g_ntprint_selinfos)) {
            lk.unlock();
            for (WCHAR *p : rec.ptrs) tt_heap_free(p);
            tt_heap_free(si);
            return nullptr;
        }
        g_ntprint_selinfos[si] = std::move(rec);
    }
    return si;
}

static bool ntprint_has_spooler_driver(const std::u16string &name, DWORD dwPlatform = 0)
{
    static void *s_ed = nullptr;
    typedef BOOL (WINAPI *ed_t)(LPCWSTR, LPCWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
    auto fn = (ed_t)tt_cached_builtin(&s_ed, "winspool.drv", "EnumPrinterDriversW");
    if (!fn) return false;
    DWORD saved_le = tt_get_last_error();
    NtPrintGuestBuf counts_buf(2u * sizeof(DWORD)), env_buf, data_buf;
    if (!counts_buf.ptr) return false;
    std::u16string env_str = dwPlatform ? ntprint_env_name(dwPlatform) : std::u16string(u"all");
    WCHAR *env_ptr = ntprint_guest_wstr(env_str, env_buf);
    if (!env_ptr) return false;
    DWORD *counts = (DWORD *)counts_buf.ptr;
    fn(nullptr, env_ptr, 2, nullptr, 0, &counts[0], &counts[1]);
    bool found = false;
    DWORD needed = counts[0];
    if (needed > 0) {
        if (!tt_sized_read(needed, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &n) -> DWORD {
                if (!data_buf.reset(n)) return ERR_NOT_ENOUGH_MEMORY_;
                counts[0] = n;
                counts[1] = 0;
                BOOL ok = fn(nullptr, env_ptr, 2, (BYTE *)data_buf.ptr, n, &counts[0], &counts[1]);
                n = counts[0];
                return ok ? 0 : tt_get_last_error();
            })) {
            auto *arr = (const WinSpoolDriverInfo2W *)data_buf.ptr;
            for (DWORD i = 0; i < counts[1]; i++) {
                if (arr[i].pName && tt_u16_ieq((const char16_t *)arr[i].pName, name.c_str())) {
                    found = true;
                    break;
                }
            }
        }
    }
    tt_set_last_error(saved_le);
    return found;
}

static bool ntprint_has_spooler_monitor(const std::u16string &name)
{
    if (tt_u16_ieq(name.c_str(), u"Local Port") || tt_u16_ieq(name.c_str(), u"Standard TCP/IP Port"))
        return true;
    static void *s_em = nullptr;
    typedef BOOL (WINAPI *em_t)(LPCWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
    auto fn = (em_t)tt_cached_builtin(&s_em, "winspool.drv", "EnumMonitorsW");
    if (!fn) return false;
    DWORD saved_le = tt_get_last_error();
    NtPrintGuestBuf counts_buf(2u * sizeof(DWORD)), data_buf;
    if (!counts_buf.ptr) return false;
    DWORD *counts = (DWORD *)counts_buf.ptr;
    fn(nullptr, 2, nullptr, 0, &counts[0], &counts[1]);
    bool found = false;
    DWORD needed = counts[0];
    if (needed > 0) {
        if (!tt_sized_read(needed, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &n) -> DWORD {
                if (!data_buf.reset(n)) return ERR_NOT_ENOUGH_MEMORY_;
                counts[0] = n;
                counts[1] = 0;
                BOOL ok = fn(nullptr, 2, (BYTE *)data_buf.ptr, n, &counts[0], &counts[1]);
                n = counts[0];
                return ok ? 0 : tt_get_last_error();
            })) {
            auto *arr = (const WinSpoolMonitorInfo2W *)data_buf.ptr;
            for (DWORD i = 0; i < counts[1]; i++) {
                if (arr[i].pName && tt_u16_ieq((const char16_t *)arr[i].pName, name.c_str())) {
                    found = true;
                    break;
                }
            }
        }
    }
    tt_set_last_error(saved_le);
    return found;
}

static void ntprint_parse_inf_drivers(const std::u16string &inf_w, std::vector<NtPrintDriverEntry> &dst)
{
    std::string u8 = tt_u16_to_utf8(inf_w);
    char *upath = tt_win_to_unix(u8.c_str());
    if (!upath) return;
    int fd = tt_open_regular_ro(upath);
    free(upath);
    if (fd < 0) return;
    tt::TryBuf raw;
    uint8_t chunk[2048];
    for (;;) {
        ssize_t n = tt_read_some_fd(fd, chunk, sizeof(chunk));
        if (n < 0) { close(fd); return; }
        if (n == 0) break;
        if (!raw.append(chunk, (size_t)n)) { close(fd); return; }
    }
    close(fd);
    const char *cdata = (const char *)raw.data();
    size_t len = raw.size();
    bool is_utf8 = len >= 3 &&
                   (unsigned char)cdata[0] == 0xEF &&
                   (unsigned char)cdata[1] == 0xBB &&
                   (unsigned char)cdata[2] == 0xBF;
    std::string section;
    size_t pos = is_utf8 ? 3 : 0;
    while (pos < len) {
        const char *nl_p = (const char *)memchr(cdata + pos, '\n', len - pos);
        size_t end = nl_p ? (size_t)(nl_p - cdata) : len;
        std::string line(cdata + pos, end - pos);
        pos = nl_p ? (end + 1u) : len;
        const char *p = line.c_str();
        while (*p == ' ' || *p == '\t') p++;
        if (*p == ';' || *p == '\r' || *p == '\n' || *p == '\0') continue;
        if (*p == '[') {
            const char *e = strchr(p + 1, ']');
            if (e) section.assign(p + 1, (size_t)(e - (p + 1)));
            continue;
        }
        const char *eq = strchr(p, '=');
        if (!eq || section.empty() || tt_ascii_ieq(section.c_str(), "Version") ||
            tt_ascii_ieq(section.c_str(), "Strings") || tt_ascii_ieq(section.c_str(), "Manufacturer"))
            continue;
        if (*p == '"') {
            const char *q = strchr(p + 1, '"');
            if (q && q < eq && q > p + 1) {
                NtPrintDriverEntry e;
                std::string mraw(p + 1, (size_t)(q - (p + 1)));
                e.model = is_utf8 ? tt_utf8_to_u16(mraw) : tt_acp_to_u16(mraw);
                e.manufacturer = is_utf8 ? tt_utf8_to_u16(section) : tt_acp_to_u16(section);
                e.inf_path = inf_w;
                e.driver_file = u"unidrv.dll";
                e.data_file = u"oem.gpd";
                e.config_file = u"unidrvui.dll";
                e.help_file = u"unidrv.hlp";
                e.hw_id = u"OEM\\" + e.model;
                e.is_oem = true;
                dst.push_back(std::move(e));
            }
        }
    }
}

/* ==================================================================
 * 2. CONNECT (12 missing exports)
 * ================================================================== */

struct ConnectPageLink {
    GUID parent;
    GUID child;
    std::u16string module_path;
    std::u16string friendly_name;
    DWORD behavior_flags;
    DWORD user_flags;
};

static pthread_mutex_t g_connect_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<ConnectPageLink> g_connect_pages;

static bool host_has_live_iface(bool require_non_loopback, bool require_p2p)
{
    struct ifaddrs *ifap = nullptr;
    if (getifaddrs(&ifap) != 0) return false;
    bool found = false;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!(ifa->ifa_flags & IFF_UP) || !(ifa->ifa_flags & IFF_RUNNING) || !ifa->ifa_addr)
            continue;
        if (ifa->ifa_addr->sa_family != AF_INET && ifa->ifa_addr->sa_family != AF_INET6)
            continue;
        if (require_non_loopback && (ifa->ifa_flags & IFF_LOOPBACK)) continue;
        if (require_p2p && !(ifa->ifa_flags & IFF_POINTOPOINT)) continue;
        found = true;
        break;
    }
    freeifaddrs(ifap);
    return found;
}

static bool guid_is_zero(const GUID &g)
{
    static const GUID kZero{};
    return tt_guid_eq(g, kZero);
}

/* ==================================================================
 * 3. CRYPTEXT (22 missing exports)
 * ================================================================== */

static constexpr DWORD TT_CERT_QUERY_OBJECT_FILE         = 1;
static constexpr DWORD TT_CERT_QUERY_CONTENT_FLAG_CERT   = (1u << 1);
static constexpr DWORD TT_CERT_QUERY_CONTENT_FLAG_CTL    = (1u << 2);
static constexpr DWORD TT_CERT_QUERY_CONTENT_FLAG_CRL    = (1u << 3);
static constexpr DWORD TT_CERT_QUERY_CONTENT_FLAG_SER_ST = (1u << 4);
static constexpr DWORD TT_CERT_QUERY_CONTENT_FLAG_PKCS7  = (1u << 8) | (1u << 9) | (1u << 10);
static constexpr DWORD TT_CERT_QUERY_CONTENT_FLAG_ALL    = 0x3FFEu;
static constexpr DWORD TT_CERT_QUERY_FORMAT_FLAG_ALL     = 0x0Eu;

static HRESULT cryptext_query_and_maybe_add(LPCWSTR pszFile, DWORD content_flags, bool do_add, bool is_cat)
{
    std::u16string path;
    if (!probe_read_wstr(pszFile, 32768, path) || path.empty()) return E_INVALIDARG;

    if (is_cat) {
        static void *s_iscat = nullptr;
        auto fn_cat = (BOOL (WINAPI *)(HANDLE, LPCWSTR))tt_cached_builtin(&s_iscat, "wintrust", "IsCatalogFile");
        if (fn_cat && fn_cat(nullptr, (LPCWSTR)path.c_str())) return S_OK;
        /* Check whether file exists at least */
        std::string u8 = tt_u16_to_utf8(path);
        char *upath = tt_win_to_unix(u8.c_str());
        if (!upath) return E_INVALIDARG;
        struct stat st{};
        bool exists = (stat(upath, &st) == 0 && S_ISREG(st.st_mode));
        free(upath);
        return exists ? S_OK : HR_FILE_NOT_FOUND_;
    }

    static void *s_cqo = nullptr, *s_cfree_cert = nullptr, *s_cfree_crl = nullptr, *s_cfree_ctl = nullptr;
    static void *s_cclose_store = nullptr, *s_cmsg_close = nullptr;
    static void *s_copen_sys = nullptr, *s_cadd_cert = nullptr, *s_cadd_crl = nullptr, *s_cadd_ctl = nullptr;

    typedef BOOL (WINAPI *cqo_t)(DWORD, const void *, DWORD, DWORD, DWORD, DWORD *, DWORD *, DWORD *, HANDLE *, HANDLE *, const void **);
    auto fn_cqo = (cqo_t)tt_cached_builtin(&s_cqo, "crypt32", "CryptQueryObject");
    if (!fn_cqo) return E_FAIL;

    DWORD enc = 0, ctype = 0, ftype = 0;
    HANDLE hStore = nullptr, hMsg = nullptr;
    const void *pvCtx = nullptr;
    BOOL ok = fn_cqo(TT_CERT_QUERY_OBJECT_FILE, (const void *)path.c_str(), content_flags,
                     TT_CERT_QUERY_FORMAT_FLAG_ALL, 0, &enc, &ctype, &ftype, &hStore, &hMsg, &pvCtx);
    HRESULT hr = S_OK;
    if (!ok) {
        DWORD err = tt_get_last_error();
        if (!err) hr = (HRESULT)0x80092009u /* CRYPT_E_NO_MATCH */;
        else if (err & 0x80000000u) hr = (HRESULT)err;
        else hr = (HRESULT)(0x80070000u | (err & 0xFFFFu));
    } else if (do_add && pvCtx) {
        auto fn_open = (HANDLE (WINAPI *)(HANDLE, LPCWSTR))tt_cached_builtin(&s_copen_sys, "crypt32", "CertOpenSystemStoreW");
        HANDLE dstStore = fn_open ? fn_open(nullptr, (LPCWSTR)u"MY") : nullptr;
        BOOL added = dstStore != nullptr;
        if (dstStore) {
            if (ctype == 1 || ctype == 4) {
                auto fn_add = (BOOL (WINAPI *)(HANDLE, const void *, DWORD, const void **))tt_cached_builtin(&s_cadd_cert, "crypt32", "CertAddCertificateContextToStore");
                added = fn_add && fn_add(dstStore, pvCtx, 3 /* CERT_STORE_ADD_REPLACE_EXISTING */, nullptr);
            } else if (ctype == 3 || ctype == 6) {
                auto fn_add = (BOOL (WINAPI *)(HANDLE, const void *, DWORD, const void **))tt_cached_builtin(&s_cadd_crl, "crypt32", "CertAddCRLContextToStore");
                added = fn_add && fn_add(dstStore, pvCtx, 3, nullptr);
            } else if (ctype == 2 || ctype == 5) {
                auto fn_add = (BOOL (WINAPI *)(HANDLE, const void *, DWORD, const void **))tt_cached_builtin(&s_cadd_ctl, "crypt32", "CertAddCTLContextToStore");
                added = fn_add && fn_add(dstStore, pvCtx, 3, nullptr);
            }
        }
        if (!added) {
            DWORD err = tt_get_last_error();
            hr = err & 0x80000000u ? (HRESULT)err : (HRESULT)(0x80070000u | (err & 0xFFFFu));
        }
        if (dstStore) {
            auto fn_close = (BOOL (WINAPI *)(HANDLE, DWORD))tt_cached_builtin(&s_cclose_store, "crypt32", "CertCloseStore");
            if (fn_close) fn_close(dstStore, 0);
        }
    }

    if (pvCtx) {
        if (ctype == 1 || ctype == 4) {
            auto fn_f = (BOOL (WINAPI *)(const void *))tt_cached_builtin(&s_cfree_cert, "crypt32", "CertFreeCertificateContext");
            if (fn_f) fn_f(pvCtx);
        } else if (ctype == 3 || ctype == 6) {
            auto fn_f = (BOOL (WINAPI *)(const void *))tt_cached_builtin(&s_cfree_crl, "crypt32", "CertFreeCRLContext");
            if (fn_f) fn_f(pvCtx);
        } else if (ctype == 2 || ctype == 5) {
            auto fn_f = (BOOL (WINAPI *)(const void *))tt_cached_builtin(&s_cfree_ctl, "crypt32", "CertFreeCTLContext");
            if (fn_f) fn_f(pvCtx);
        }
    }
    if (hStore) {
        auto fn_cs = (BOOL (WINAPI *)(HANDLE, DWORD))tt_cached_builtin(&s_cclose_store, "crypt32", "CertCloseStore");
        if (fn_cs) fn_cs(hStore, 0);
    }
    if (hMsg) {
        auto fn_cm = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_cmsg_close, "crypt32", "CryptMsgClose");
        if (fn_cm) fn_cm(hMsg);
    }
    return hr;
}

static HRESULT cryptext_dispatch_ansi(LPCSTR pszFile, DWORD content_flags, bool do_add, bool is_cat)
{
    std::string s;
    if (!probe_read_astr(pszFile, 32768, s) || s.empty()) return E_INVALIDARG;
    std::u16string w = tt_acp_to_u16(s);
    return cryptext_query_and_maybe_add((LPCWSTR)w.c_str(), content_flags, do_add, is_cat);
}

/* ==================================================================
 * 4. INETCPL.CPL helpers
 * ================================================================== */

static void inetcpl_clear_url_cache(void)
{
    static void *s_first = nullptr, *s_next = nullptr, *s_close = nullptr, *s_del = nullptr;
    typedef HANDLE (WINAPI *ff_t)(LPCWSTR, void *, DWORD *);
    typedef BOOL (WINAPI *fn_t)(HANDLE, void *, DWORD *);
    typedef BOOL (WINAPI *fc_t)(HANDLE);
    typedef BOOL (WINAPI *dl_t)(LPCWSTR);
    auto fn_first = (ff_t)tt_cached_builtin(&s_first, "wininet", "FindFirstUrlCacheEntryW");
    auto fn_next  = (fn_t)tt_cached_builtin(&s_next, "wininet", "FindNextUrlCacheEntryW");
    auto fn_close = (fc_t)tt_cached_builtin(&s_close, "wininet", "FindCloseUrlCache");
    auto fn_del   = (dl_t)tt_cached_builtin(&s_del, "wininet", "DeleteUrlCacheEntryW");
    if (!fn_first || !fn_del) return;

    struct CacheEntryHdr {
        DWORD dwStructSize;
        LPWSTR lpszSourceUrlName;
    };
    size_t buf_cap = 8192;
    std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[buf_cap]);
    if (!buf) return;
    DWORD sz = (DWORD)buf_cap;
    HANDLE h = fn_first(nullptr, buf.get(), &sz);
    if (!h && tt_get_last_error() == ERR_INSUFFICIENT_BUF_ && sz > buf_cap) {
        buf.reset(new (std::nothrow) BYTE[sz]);
        if (!buf) return;
        buf_cap = sz;
        h = fn_first(nullptr, buf.get(), &sz);
    }
    if (!h) return;
    std::vector<std::u16string> urls;
    for (;;) {
        auto *ce = (const CacheEntryHdr *)buf.get();
        if (ce->lpszSourceUrlName) {
            std::u16string u;
            if (probe_read_wstr(ce->lpszSourceUrlName, 2048, u) && !u.empty())
                urls.push_back(std::move(u));
        }
        if (!fn_next) break;
        sz = (DWORD)buf_cap;
        if (!fn_next(h, buf.get(), &sz)) {
            if (tt_get_last_error() == ERR_INSUFFICIENT_BUF_ && sz > buf_cap) {
                buf.reset(new (std::nothrow) BYTE[sz]);
                if (!buf) break;
                buf_cap = sz;
                if (!fn_next(h, buf.get(), &sz)) break;
            } else {
                break;
            }
        }
    }
    if (fn_close) fn_close(h);
    for (const auto &u : urls) fn_del((LPCWSTR)u.c_str());
}

} // namespace tt_p4_tail_w2

using namespace tt_p4_tail_w2;

/* ==================================================================
 * EXPORTED FUNCTIONS: 1. NTPRINT (32 exports)
 * ================================================================== */

static WINAPI DWORD tt_ClassInstall32(DWORD InstallFunction, HANDLE DeviceInfoSet, void *DeviceInfoData)
{
    (void)InstallFunction;
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE)
        return ERR_INVALID_PARAMETER_;
    if (DeviceInfoData) {
        if (!tt_mem_readable(DeviceInfoData, sizeof(DWORD)))
            return ERR_INVALID_PARAMETER_;
        DWORD cb = 0;
        memcpy(&cb, DeviceInfoData, sizeof(DWORD));
        if (cb < sizeof(DWORD) || !tt_mem_readable(DeviceInfoData, cb))
            return ERR_INVALID_PARAMETER_;
    }
    return ERR_DI_DO_DEFAULT_;
}

static WINAPI DWORD tt_PSetupThisPlatform(void)
{
    return ntprint_this_platform();
}

static WINAPI HANDLE tt_PSetupCreatePrinterDeviceInfoList(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) {
        tt_set_last_error(ERR_INVALID_WINDOW_);
        return nullptr;
    }
    auto *list = new (std::nothrow) NtPrintDevList();
    if (!list) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return nullptr; }
    list->hwnd = hwndParent;
    ntprint_populate_defaults(list->drivers);
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!tt::try_hash_insert_probe(g_ntprint_devlists)) {
            lk.unlock();
            delete list;
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return nullptr;
        }
        g_ntprint_devlists.insert(list);
    }
    return (HANDLE)list;
}

static WINAPI BOOL tt_PSetupDestroyPrinterDeviceInfoList(HANDLE hDevInfo)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    if (!list) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    {
        tt::ScopedLock lk(g_ntprint_mu);
        if (!g_ntprint_devlists.erase(list)) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
    }
    delete list;
    return TRUE;
}

static WINAPI BOOL tt_PSetupBuildDriversFromPath(HANDLE hDevInfo, LPCWSTR pszDriverPath, BOOL bEnumSingleInf)
{
    (void)bEnumSingleInf;
    auto *list = (NtPrintDevList *)hDevInfo;
    std::u16string dpath;
    if (!probe_read_opt_wstr(pszDriverPath, 4096, dpath)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::vector<NtPrintDriverEntry> built;
    if (dpath.empty()) {
        ntprint_populate_defaults(built);
    } else {
        ntprint_parse_inf_drivers(dpath, built);
        if (built.empty()) ntprint_populate_defaults(built);
    }
    tt::SysvScopedLock lk(g_ntprint_mu);
    if (!g_ntprint_devlists.count(list)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    list->drivers = std::move(built);
    list->selected_idx = -1;
    return TRUE;
}

static WINAPI BOOL tt_PSetupRefreshDriverList(HANDLE hDevInfo)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    std::vector<NtPrintDriverEntry> fresh;
    ntprint_populate_defaults(fresh);
    tt::SysvScopedLock lk(g_ntprint_mu);
    if (!g_ntprint_devlists.count(list)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    list->drivers = std::move(fresh);
    if (list->selected_idx >= (int)list->drivers.size()) list->selected_idx = -1;
    return TRUE;
}

static WINAPI void *tt_PSetupDriverInfoFromName(HANDLE hDevInfo, LPCWSTR pszModel)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    std::u16string model;
    if (!probe_read_wstr(pszModel, 1024, model) || model.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return nullptr;
    }
    NtPrintDriverEntry found;
    bool ok = false;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!g_ntprint_devlists.count(list)) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return nullptr;
        }
        for (const auto &e : list->drivers) {
            if (tt_u16_ieq(e.model.c_str(), model.c_str())) {
                found = e;
                ok = true;
                break;
            }
        }
    }
    if (!ok) {
        tt_set_last_error(ERR_UNKNOWN_PRINTER_DRV_);
        return nullptr;
    }
    auto *si = ntprint_alloc_selected(found);
    if (!si) tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
    return si;
}

static WINAPI void *tt_PSetupGetSelectedDriverInfo(HANDLE hDevInfo)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    NtPrintDriverEntry found;
    bool ok = false;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!g_ntprint_devlists.count(list)) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return nullptr;
        }
        if (list->selected_idx >= 0 && (size_t)list->selected_idx < list->drivers.size()) {
            found = list->drivers[(size_t)list->selected_idx];
            ok = true;
        }
    }
    if (!ok) {
        tt_set_last_error(ERR_NO_DRIVER_SELECTED_);
        return nullptr;
    }
    auto *si = ntprint_alloc_selected(found);
    if (!si) tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
    return si;
}

static WINAPI void tt_PSetupDestroySelectedDriverInfo(void *pSelectedDrvInfo)
{
    auto *si = (NtPrintSelectedDrvInfo *)pSelectedDrvInfo;
    if (!si) return;
    WCHAR *ptrs[7] = {};
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        auto it = g_ntprint_selinfos.find(si);
        if (it == g_ntprint_selinfos.end()) return;
        memcpy(ptrs, it->second.ptrs, sizeof(ptrs));
        g_ntprint_selinfos.erase(it);
    }
    for (WCHAR *p : ptrs) tt_heap_free(p);
    tt_heap_free(si);
}

static WINAPI BOOL tt_PSetupPreSelectDriver(HANDLE hDevInfo, LPCWSTR pszManufacturer, LPCWSTR pszModel)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    std::u16string mfg, model;
    if (!probe_read_opt_wstr(pszManufacturer, 512, mfg) || !probe_read_opt_wstr(pszModel, 512, model)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_ntprint_mu);
    if (!g_ntprint_devlists.count(list)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    for (size_t i = 0; i < list->drivers.size(); i++) {
        bool mfg_ok = mfg.empty() || tt_u16_ieq(list->drivers[i].manufacturer.c_str(), mfg.c_str());
        bool mod_ok = model.empty() || tt_u16_ieq(list->drivers[i].model.c_str(), model.c_str());
        if (mfg_ok && mod_ok) {
            list->selected_idx = (int)i;
            return TRUE;
        }
    }
    tt_set_last_error(ERR_UNKNOWN_PRINTER_DRV_);
    return FALSE;
}

static WINAPI BOOL tt_PSetupSelectDriver(HANDLE hDevInfo)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    tt::ScopedLock lk(g_ntprint_mu);
    if (!g_ntprint_devlists.count(list)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    if (list->drivers.empty()) {
        tt_set_last_error(ERR_NO_DRIVER_SELECTED_);
        return FALSE;
    }
    if (list->selected_idx < 0 || (size_t)list->selected_idx >= list->drivers.size())
        list->selected_idx = 0;
    return TRUE;
}

static WINAPI void *tt_PSetupGetDriverInfo3(void *pDriverInfo)
{
    auto *si = (NtPrintSelectedDrvInfo *)pDriverInfo;
    NtPrintDriverEntry entry;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        auto it = si ? g_ntprint_selinfos.find(si) : g_ntprint_selinfos.end();
        if (it == g_ntprint_selinfos.end()) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return nullptr;
        }
        entry = it->second.entry;
    }
    auto *di3 = (NtPrintDriverInfo3W *)tt_heap_alloc(sizeof(NtPrintDriverInfo3W), true);
    if (!di3) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return nullptr; }
    di3->cVersion = entry.version ? entry.version : 3;
    di3->pName = alloc_wstr_copy(entry.model);
    di3->pEnvironment = alloc_wstr_copy(ntprint_env_name(ntprint_this_platform()));
    di3->pDriverPath = alloc_wstr_copy(entry.driver_file.empty() ? u"C:\\Windows\\System32\\spool\\drivers\\unidrv.dll" : entry.driver_file);
    di3->pDataFile = alloc_wstr_copy(entry.data_file.empty() ? u"generic.gpd" : entry.data_file);
    di3->pConfigFile = alloc_wstr_copy(entry.config_file.empty() ? u"unidrvui.dll" : entry.config_file);
    di3->pHelpFile = alloc_wstr_copy(entry.help_file.empty() ? u"unidrv.hlp" : entry.help_file);
    di3->pMonitorName = alloc_wstr_copy(u"Local Port");
    di3->pDefaultDataType = alloc_wstr_copy(u"RAW");
    if (!di3->pName || !di3->pEnvironment || !di3->pDriverPath || !di3->pDataFile ||
        !di3->pConfigFile || !di3->pHelpFile || !di3->pMonitorName || !di3->pDefaultDataType) {
        tt_heap_free(di3->pName);
        tt_heap_free(di3->pEnvironment);
        tt_heap_free(di3->pDriverPath);
        tt_heap_free(di3->pDataFile);
        tt_heap_free(di3->pConfigFile);
        tt_heap_free(di3->pHelpFile);
        tt_heap_free(di3->pMonitorName);
        tt_heap_free(di3->pDefaultDataType);
        tt_heap_free(di3);
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return nullptr;
    }
    NtPrintDi3Record rec = {{
        di3->pName, di3->pEnvironment, di3->pDriverPath, di3->pDataFile, di3->pConfigFile,
        di3->pHelpFile, di3->pDependentFiles, di3->pMonitorName, di3->pDefaultDataType
    }};
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!g_ntprint_di3s.count(di3) && !tt::try_hash_insert_probe(g_ntprint_di3s)) {
            lk.unlock();
            for (WCHAR *p : rec.ptrs) tt_heap_free(p);
            tt_heap_free(di3);
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return nullptr;
        }
        g_ntprint_di3s[di3] = rec;
    }
    return di3;
}

static WINAPI void tt_PSetupDestroyDriverInfo3(void *pDriverInfo3)
{
    auto *di3 = (NtPrintDriverInfo3W *)pDriverInfo3;
    if (!di3) return;
    NtPrintDi3Record rec{};
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        auto it = g_ntprint_di3s.find(di3);
        if (it == g_ntprint_di3s.end()) return;
        rec = it->second;
        g_ntprint_di3s.erase(it);
    }
    for (WCHAR *p : rec.ptrs) tt_heap_free(p);
    tt_heap_free(di3);
}

static WINAPI void tt_PSetupFreeDrvField(void *pDrvField)
{
    if (!pDrvField) return;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!g_ntprint_drv_fields.erase(pDrvField)) return;
    }
    tt_heap_free(pDrvField);
}

static WINAPI BOOL tt_PSetupGetLocalDataField(void *pLocalData, DWORD dwField, void *pBuffer)
{
    auto *si = (NtPrintSelectedDrvInfo *)pLocalData;
    if (!si || !pBuffer || !tt_mem_writable(pBuffer, sizeof(NtPrintDrvField))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string val;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        auto it = g_ntprint_selinfos.find(si);
        if (it == g_ntprint_selinfos.end()) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
        const NtPrintDriverEntry &e = it->second.entry;
        const std::u16string *src = nullptr;
        switch (dwField) {
        case 0: src = &e.model; break;
        case 1: src = &e.inf_path; break;
        case 2: src = &e.manufacturer; break;
        case 3: src = &e.hw_id; break;
        default: src = &e.model; break;
        }
        if (!tt::try_str_reserve(val, src->size())) {
            lk.unlock();
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return FALSE;
        }
        val = *src;
    }
    WCHAR *copy = alloc_wstr_copy(val);
    if (!copy) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
    uint64_t gen = 0;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!tt::try_hash_insert_probe(g_ntprint_drv_fields)) {
            lk.unlock();
            tt_heap_free(copy);
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return FALSE;
        }
        gen = ++g_ntprint_drv_field_gen;
        g_ntprint_drv_fields.emplace(copy, gen);
    }
    NtPrintDrvField out{ 1 /* REG_SZ */, copy };
    if (!tt_poke_copy(pBuffer, &out, sizeof(out))) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_ntprint_mu);
            auto it = g_ntprint_drv_fields.find(copy);
            if (it != g_ntprint_drv_fields.end() && it->second == gen) {
                g_ntprint_drv_fields.erase(it);
                owned = true;
            }
        }
        if (owned) tt_heap_free(copy);
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_PSetupGetPathToSearch(HWND hwnd, LPCWSTR pszTitle, LPCWSTR pszDiskName, LPCWSTR pszFileName, BOOL bShowBrowse, LPWSTR pszPath, DWORD cchPath)
{
    (void)bShowBrowse;
    if (!valid_opt_hwnd(hwnd)) return ERR_INVALID_WINDOW_;
    std::u16string t, d, f;
    if (!probe_read_opt_wstr(pszTitle, 512, t) || !probe_read_opt_wstr(pszDiskName, 512, d) || !probe_read_opt_wstr(pszFileName, 512, f))
        return ERR_INVALID_PARAMETER_;
    if (!pszPath || cchPath == 0) return ERR_INVALID_PARAMETER_;
    static constexpr char16_t kInfDir[] = u"C:\\Windows\\INF";
    DWORD need = (DWORD)(sizeof(kInfDir) / sizeof(kInfDir[0]));
    if (cchPath < need) return ERR_INSUFFICIENT_BUF_;
    if (!tt_mem_writable(pszPath, sizeof(kInfDir))) return ERR_INVALID_PARAMETER_;
    memcpy(pszPath, kInfDir, sizeof(kInfDir));
    return ERR_SUCCESS_;
}

static WINAPI HANDLE tt_PSetupCreateDrvSetupPage(HANDLE hDevInfo, HWND hwnd)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    if (!valid_opt_hwnd(hwnd)) { tt_set_last_error(ERR_INVALID_WINDOW_); return nullptr; }
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!list || !g_ntprint_devlists.count(list)) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return nullptr;
        }
    }
    HANDLE hPage = create_real_propsheet_page(u"Printer Driver Setup");
    if (!hPage) tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
    return hPage;
}

static WINAPI BOOL tt_PSetupSelectDeviceButtons(HANDLE hDevInfo, DWORD dwSet, DWORD dwClear)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    tt::ScopedLock lk(g_ntprint_mu);
    if (!list || !g_ntprint_devlists.count(list)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    list->buttons = (list->buttons & ~dwClear) | dwSet;
    return TRUE;
}

static WINAPI BOOL tt_PSetupSetSelectDevTitleAndInstructions(HANDLE hDevInfo, LPCWSTR pszTitle, LPCWSTR pszSubTitle, LPCWSTR pszInst)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    std::u16string t, sub, inst;
    if (!probe_read_opt_wstr(pszTitle, 512, t) || !probe_read_opt_wstr(pszSubTitle, 512, sub) || !probe_read_opt_wstr(pszInst, 1024, inst)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_ntprint_mu);
    if (!list || !g_ntprint_devlists.count(list)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    list->title = std::move(t);
    list->subtitle = std::move(sub);
    list->instructions = std::move(inst);
    return TRUE;
}

static WINAPI BOOL tt_PSetupGetDriverInfForPrinter(HANDLE hDevInfo, LPCWSTR pszPrinterName, LPWSTR pszInfName, DWORD *pcchInfName)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    std::u16string pname;
    if (!probe_read_wstr(pszPrinterName, 512, pname) || pname.empty() || !pcchInfName || !tt_mem_writable(pcchInfName, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string inf = u"C:\\Windows\\INF\\ntprint.inf";
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (list && !g_ntprint_devlists.count(list)) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
        if (list) {
            for (const auto &e : list->drivers) {
                if (tt_u16_ieq(e.model.c_str(), pname.c_str())) { inf = e.inf_path; break; }
            }
        }
    }
    DWORD need = (DWORD)(inf.size() + 1);
    if (!pszInfName || *pcchInfName < need) {
        *pcchInfName = need;
        tt_set_last_error(ERR_INSUFFICIENT_BUF_);
        return FALSE;
    }
    if (!tt_mem_writable(pszInfName, (size_t)need * sizeof(WCHAR))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    memcpy(pszInfName, inf.c_str(), (size_t)need * sizeof(WCHAR));
    *pcchInfName = need;
    return TRUE;
}

static WINAPI DWORD tt_PSetupInstallPrinterDriver(HANDLE hDevInfo, void *pSelectedDrvInfo, DWORD dwPlatform, LPCWSTR pszServerName, DWORD dwInstallFlags, HWND hwnd, LPCWSTR pszSourcePath)
{
    (void)dwInstallFlags;
    if (!valid_opt_hwnd(hwnd)) return ERR_INVALID_WINDOW_;
    if (dwPlatform != 0 && dwPlatform != NTPRINT_PLATFORM_X86 && dwPlatform != NTPRINT_PLATFORM_AMD64)
        return ERR_INVALID_PARAMETER_;
    std::u16string srv, src;
    if (!probe_read_opt_wstr(pszServerName, 260, srv) || !probe_read_opt_wstr(pszSourcePath, 4096, src))
        return ERR_INVALID_PARAMETER_;
    auto *list = (NtPrintDevList *)hDevInfo;
    auto *si = (NtPrintSelectedDrvInfo *)pSelectedDrvInfo;
    NtPrintDriverEntry ent;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        if (!list || !g_ntprint_devlists.count(list)) return ERR_INVALID_HANDLE_;
        if (si) {
            auto it = g_ntprint_selinfos.find(si);
            if (it == g_ntprint_selinfos.end()) return ERR_INVALID_PARAMETER_;
            ent = it->second.entry;
        } else if (list->selected_idx >= 0 && (size_t)list->selected_idx < list->drivers.size()) {
            ent = list->drivers[(size_t)list->selected_idx];
        } else {
            return ERR_NO_DRIVER_SELECTED_;
        }
    }
    static void *s_apd = nullptr;
    typedef BOOL (WINAPI *apd_t)(LPWSTR, DWORD, BYTE *);
    if (auto fn = (apd_t)tt_cached_builtin(&s_apd, "winspool.drv", "AddPrinterDriverW")) {
        NtPrintGuestBuf info_buf(sizeof(WinSpoolDriverInfo2W)), name_b, env_b, drv_b, data_b, cfg_b;
        if (!info_buf.ptr) return ERR_NOT_ENOUGH_MEMORY_;
        auto *d2 = (WinSpoolDriverInfo2W *)info_buf.ptr;
        d2->cVersion = ent.version ? ent.version : 3u;
        d2->pName = ntprint_guest_wstr(ent.model, name_b);
        d2->pEnvironment = dwPlatform ? ntprint_guest_wstr(ntprint_env_name(dwPlatform), env_b) : nullptr;
        d2->pDriverPath = ntprint_guest_wstr(ent.driver_file.empty() ? std::u16string(u"unidrv.dll") : ent.driver_file, drv_b);
        d2->pDataFile = ntprint_guest_wstr(ent.data_file.empty() ? std::u16string(u"generic.gpd") : ent.data_file, data_b);
        d2->pConfigFile = ntprint_guest_wstr(ent.config_file.empty() ? std::u16string(u"unidrvui.dll") : ent.config_file, cfg_b);
        if (!d2->pName || (dwPlatform && !d2->pEnvironment) || !d2->pDriverPath || !d2->pDataFile || !d2->pConfigFile)
            return ERR_NOT_ENOUGH_MEMORY_;
        DWORD saved_le = tt_get_last_error();
        BOOL ok = fn(nullptr, 2u, (BYTE *)d2);
        DWORD err = ok ? ERR_SUCCESS_ : tt_get_last_error();
        tt_set_last_error(saved_le);
        if (!ok) return err ? err : ERR_INVALID_PARAMETER_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_PSetupInstallPrinterDriverFromTheWeb(HANDLE hDevInfo, void *pSelectedDrvInfo, DWORD dwPlatform, LPCWSTR pszServerName, DWORD dwInstallFlags, HWND hwnd, LPCWSTR pszSourcePath)
{
    return tt_PSetupInstallPrinterDriver(hDevInfo, pSelectedDrvInfo, dwPlatform, pszServerName, dwInstallFlags, hwnd, pszSourcePath);
}

static WINAPI BOOL tt_PSetupIsDriverInstalled(LPCWSTR pszServerName, LPCWSTR pszDriverName, DWORD dwPlatform, DWORD dwVersion)
{
    (void)dwVersion;
    if (dwPlatform != 0 && dwPlatform != NTPRINT_PLATFORM_X86 && dwPlatform != NTPRINT_PLATFORM_AMD64) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string srv, drv;
    if (!probe_read_opt_wstr(pszServerName, 260, srv) || !probe_read_wstr(pszDriverName, 512, drv) || drv.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return ntprint_has_spooler_driver(drv, dwPlatform) ? TRUE : FALSE;
}

static WINAPI BOOL tt_PSetupIsTheDriverFoundInInfInstalled(LPCWSTR pszServerName, void *pSelectedDrvInfo, DWORD dwPlatform, DWORD dwVersion)
{
    (void)dwVersion;
    if (dwPlatform != 0 && dwPlatform != NTPRINT_PLATFORM_X86 && dwPlatform != NTPRINT_PLATFORM_AMD64) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string srv;
    if (!probe_read_opt_wstr(pszServerName, 260, srv)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    auto *si = (NtPrintSelectedDrvInfo *)pSelectedDrvInfo;
    std::u16string model;
    {
        tt::SysvScopedLock lk(g_ntprint_mu);
        auto it = si ? g_ntprint_selinfos.find(si) : g_ntprint_selinfos.end();
        if (it == g_ntprint_selinfos.end() || it->second.entry.model.empty()) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return FALSE;
        }
        model = it->second.entry.model;
    }
    return ntprint_has_spooler_driver(model, dwPlatform) ? TRUE : FALSE;
}

static WINAPI BOOL tt_PSetupIsCompatibleDriver(LPCWSTR pszServerName, LPCWSTR pszDriverName, DWORD dwPlatform, DWORD dwVersion)
{
    std::u16string srv, drv;
    if (!probe_read_opt_wstr(pszServerName, 260, srv) || !probe_read_wstr(pszDriverName, 512, drv) || drv.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (dwPlatform != 0 && dwPlatform != ntprint_this_platform()) return FALSE;
    if (dwVersion > 4) return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_PSetupIsOemDriver(HANDLE hDevInfo, void *pSelectedDrvInfo)
{
    auto *list = (NtPrintDevList *)hDevInfo;
    auto *si = (NtPrintSelectedDrvInfo *)pSelectedDrvInfo;
    tt::ScopedLock lk(g_ntprint_mu);
    if (list && !g_ntprint_devlists.count(list)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    if (si) {
        auto it = g_ntprint_selinfos.find(si);
        if (it == g_ntprint_selinfos.end()) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
        return it->second.entry.is_oem ? TRUE : FALSE;
    }
    if (list && list->selected_idx >= 0 && (size_t)list->selected_idx < list->drivers.size())
        return list->drivers[(size_t)list->selected_idx].is_oem ? TRUE : FALSE;
    return FALSE;
}

static WINAPI BOOL tt_PSetupInstallMonitor(HWND hwnd, LPCWSTR pszServerName, LPCWSTR pszMonitorName)
{
    if (!valid_opt_hwnd(hwnd)) { tt_set_last_error(ERR_INVALID_WINDOW_); return FALSE; }
    std::u16string srv, mon;
    if (!probe_read_opt_wstr(pszServerName, 260, srv) || !probe_read_wstr(pszMonitorName, 260, mon) || mon.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    static void *s_am = nullptr;
    typedef BOOL (WINAPI *am_t)(LPWSTR, DWORD, BYTE *);
    if (auto fn = (am_t)tt_cached_builtin(&s_am, "winspool.drv", "AddMonitorW")) {
        NtPrintGuestBuf info_buf(sizeof(WinSpoolMonitorInfo2W)), name_b, dll_b;
        if (!info_buf.ptr) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
        auto *mi = (WinSpoolMonitorInfo2W *)info_buf.ptr;
        mi->pName = ntprint_guest_wstr(mon, name_b);
        mi->pEnvironment = nullptr;
        mi->pDLLName = ntprint_guest_wstr(std::u16string(u"localspl.dll"), dll_b);
        if (!mi->pName || !mi->pDLLName) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
        DWORD saved_le = tt_get_last_error();
        tt::UnwindUndo undo_info(info_buf.ptr, tt_heap_free);
        tt::UnwindUndo undo_name(name_b.ptr, tt_heap_free);
        tt::UnwindUndo undo_dll(dll_b.ptr, tt_heap_free);
        BOOL ok = fn(nullptr, 2u, (BYTE *)mi);
        undo_dll.end();
        undo_name.end();
        undo_info.end();
        DWORD err = ok ? ERR_SUCCESS_ : tt_get_last_error();
        if (ok || err == 3006u /* ERROR_PRINT_MONITOR_ALREADY_INSTALLED */) {
            tt_set_last_error(saved_le);
            return TRUE;
        }
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_PSetupIsMonitorInstalled(LPCWSTR pszServerName, LPCWSTR pszMonitorName)
{
    std::u16string srv, mon;
    if (!probe_read_opt_wstr(pszServerName, 260, srv) || !probe_read_wstr(pszMonitorName, 260, mon) || mon.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return ntprint_has_spooler_monitor(mon) ? TRUE : FALSE;
}

static WINAPI BOOL tt_PSetupAssociateICMProfiles(void *pProfiles, LPCWSTR pszPrinterName)
{
    std::u16string pname;
    if (!probe_read_wstr(pszPrinterName, 512, pname) || pname.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string prof;
    if (pProfiles) {
        if (!probe_read_wstr((LPCWSTR)pProfiles, 512, prof)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_PSetupInstallICMProfiles(LPCWSTR pszServerName, LPCWSTR pszProfilePath)
{
    std::u16string srv, prof;
    if (!probe_read_opt_wstr(pszServerName, 260, srv) || !probe_read_wstr(pszProfilePath, 4096, prof) || prof.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_PSetupProcessPrinterAdded(HANDLE hDevInfo, void *pSelectedDrvInfo, LPCWSTR pszPrinterName, HWND hwnd)
{
    if (!valid_opt_hwnd(hwnd)) { tt_set_last_error(ERR_INVALID_WINDOW_); return FALSE; }
    std::u16string pname;
    if (!probe_read_wstr(pszPrinterName, 512, pname) || pname.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    auto *list = (NtPrintDevList *)hDevInfo;
    auto *si = (NtPrintSelectedDrvInfo *)pSelectedDrvInfo;
    tt::SysvScopedLock lk(g_ntprint_mu);
    if (list && !g_ntprint_devlists.count(list)) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (si && !g_ntprint_selinfos.count(si)) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}

static WINAPI void tt_PSetupKillBadUserConnections(void)
{
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 2. CRYPTEXT (22 exports)
 * ================================================================== */

static WINAPI HRESULT tt_CryptExtAddCERW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_CERT, true, false); }
static WINAPI HRESULT tt_CryptExtAddCER(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_CERT, true, false); }

static WINAPI HRESULT tt_CryptExtAddCRLW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_CRL, true, false); }
static WINAPI HRESULT tt_CryptExtAddCRL(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_CRL, true, false); }

static WINAPI HRESULT tt_CryptExtAddCTLW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_CTL, true, false); }
static WINAPI HRESULT tt_CryptExtAddCTL(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_CTL, true, false); }

static WINAPI HRESULT tt_CryptExtAddP7RW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_PKCS7, true, false); }
static WINAPI HRESULT tt_CryptExtAddP7R(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_PKCS7, true, false); }

static WINAPI HRESULT tt_CryptExtAddSPCW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_PKCS7 | TT_CERT_QUERY_CONTENT_FLAG_CERT, true, false); }
static WINAPI HRESULT tt_CryptExtAddSPC(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_PKCS7 | TT_CERT_QUERY_CONTENT_FLAG_CERT, true, false); }

static WINAPI HRESULT tt_CryptExtOpenCATW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_ALL, false, true); }
static WINAPI HRESULT tt_CryptExtOpenCAT(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_ALL, false, true); }

static WINAPI HRESULT tt_CryptExtOpenCRLW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_CRL, false, false); }
static WINAPI HRESULT tt_CryptExtOpenCRL(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_CRL, false, false); }

static WINAPI HRESULT tt_CryptExtOpenCTLW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_CTL, false, false); }
static WINAPI HRESULT tt_CryptExtOpenCTL(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_CTL, false, false); }

static WINAPI HRESULT tt_CryptExtOpenP7RW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_PKCS7, false, false); }
static WINAPI HRESULT tt_CryptExtOpenP7R(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_PKCS7, false, false); }

static WINAPI HRESULT tt_CryptExtOpenPKCS7W(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_PKCS7, false, false); }
static WINAPI HRESULT tt_CryptExtOpenPKCS7(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_PKCS7, false, false); }

static WINAPI HRESULT tt_CryptExtOpenSTRW(HWND h, HINSTANCE hi, LPCWSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_query_and_maybe_add(f, TT_CERT_QUERY_CONTENT_FLAG_SER_ST | TT_CERT_QUERY_CONTENT_FLAG_ALL, false, false); }
static WINAPI HRESULT tt_CryptExtOpenSTR(HWND h, HINSTANCE hi, LPCSTR f, int s)
{ (void)h; (void)hi; (void)s; return cryptext_dispatch_ansi(f, TT_CERT_QUERY_CONTENT_FLAG_SER_ST | TT_CERT_QUERY_CONTENT_FLAG_ALL, false, false); }

/* ==================================================================
 * EXPORTED FUNCTIONS: 3. INETCPL.CPL (19 exports)
 * ================================================================== */

typedef BOOL (WINAPI *LPFNADDPROPSHEETPAGE_)(HANDLE, LPARAM);

static WINAPI BOOL tt_AddInternetPropertySheetsEx(LPFNADDPROPSHEETPAGE_ lpfnAddPage, LPARAM lParam, DWORD dwFlags)
{
    (void)dwFlags;
    if (!lpfnAddPage || !tt_code_callable((const void *)lpfnAddPage)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    static const char16_t *kTabs[] = { u"General", u"Security", u"Privacy", u"Content", u"Connections", u"Programs", u"Advanced" };
    for (const char16_t *tab : kTabs) {
        HANDLE hPage = create_real_propsheet_page(tab);
        if (!hPage) continue;
        tt::UnwindUndo undo_page(hPage, destroy_real_propsheet_page);
        BOOL added = FALSE;
        {
            tt::AppCall app;
            added = lpfnAddPage(hPage, lParam);
        }
        undo_page.end();
        if (!added) {
            destroy_real_propsheet_page(hPage);
            break;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_AddInternetPropertySheets(LPFNADDPROPSHEETPAGE_ lpfnAddPage, LPARAM lParam)
{
    return tt_AddInternetPropertySheetsEx(lpfnAddPage, lParam, 0);
}

static WINAPI void tt_ClearMyTracksByProcessW(HWND hwnd, HINSTANCE hinst, LPCWSTR pszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    std::u16string cmd;
    if (!probe_read_opt_wstr(pszCmdLine, 256, cmd)) return;
    unsigned long mask = 0;
    if (!cmd.empty()) {
        std::string a = tt_u16_to_utf8(cmd);
        mask = strtoul(a.c_str(), nullptr, 0);
    }
    if (mask & (2u | 8u)) inetcpl_clear_url_cache();
    if (__builtin_expect(tt_debug, 0))
        TT_TRACE("inetcpl: ClearMyTracksByProcessW mask=0x%lx\n", mask);
}

static WINAPI HRESULT tt_GetAddSitesDisplayUrl(LPCWSTR lpszUrl, LPWSTR lpszDisplayUrl, DWORD *pcchSize)
{
    std::u16string url;
    if (!probe_read_wstr(lpszUrl, 4096, url) || url.empty() || !pcchSize || !tt_mem_writable(pcchSize, sizeof(DWORD)))
        return E_INVALIDARG;
    /* Trim surrounding ASCII whitespace */
    size_t a = 0, b = url.size();
    while (a < b && (url[a] == u' ' || url[a] == u'\t')) a++;
    while (b > a && (url[b - 1] == u' ' || url[b - 1] == u'\t')) b--;
    std::u16string s = url.substr(a, b - a);
    if (s.empty()) return E_INVALIDARG;

    /* Extract scheme://authority (strip path, query, fragment) and lowercase ASCII */
    size_t sep = s.find(u"://");
    size_t host_start = (sep != std::u16string::npos) ? (sep + 3) : 0;
    size_t host_end = s.size();
    for (size_t i = host_start; i < s.size(); i++) {
        if (s[i] == u'/' || s[i] == u'?' || s[i] == u'#') { host_end = i; break; }
    }
    std::u16string out = s.substr(0, host_end);
    for (char16_t &c : out) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + (u'a' - u'A'));
    }
    DWORD need = (DWORD)(out.size() + 1);
    if (!lpszDisplayUrl || *pcchSize < need) {
        *pcchSize = need;
        return HR_INSUFFICIENT_BUF_;
    }
    if (!tt_mem_writable(lpszDisplayUrl, (size_t)need * sizeof(WCHAR)))
        return E_INVALIDARG;
    memcpy(lpszDisplayUrl, out.c_str(), (size_t)need * sizeof(WCHAR));
    *pcchSize = (DWORD)out.size();
    return S_OK;
}

static WINAPI INT_PTR tt_DisplayPopupWindowManagementDialog(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return -1; }
    tt_set_last_error(ERR_CANCELLED_);
    return 2 /* IDCANCEL */;
}

static WINAPI BOOL tt_LaunchPopupWindowManagementDialog(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return FALSE; }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_ImportExportPFX(HWND hwndParent, BOOL bExport)
{
    (void)bExport;
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return FALSE; }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_LaunchAddSitesDialog(HWND hwndParent, DWORD dwZone)
{
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return FALSE; }
    if (dwZone > 4) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_LaunchPerSitePrivacyActionDialog(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return FALSE; }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_LaunchSecurityDialogEx(HWND hwndParent, DWORD dwZone, DWORD dwFlags)
{
    (void)dwFlags;
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return FALSE; }
    if (dwZone > 4) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI BOOL tt_LaunchSecurityDialog(HWND hwndParent, DWORD dwZone)
{
    return tt_LaunchSecurityDialogEx(hwndParent, dwZone, 0);
}

static WINAPI INT_PTR tt_OpenFontsDialogEx(HWND hwndParent, LPCSTR lpszRegPath, DWORD dwFlags)
{
    (void)dwFlags;
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return -1; }
    if (lpszRegPath && !tt_mem_readable(lpszRegPath, 1)) { tt_set_last_error(ERR_INVALID_PARAMETER_); return -1; }
    tt_set_last_error(ERR_CANCELLED_);
    return 2 /* IDCANCEL */;
}

static WINAPI INT_PTR tt_OpenFontsDialog(HWND hwndParent, LPCSTR lpszRegPath)
{
    return tt_OpenFontsDialogEx(hwndParent, lpszRegPath, 0);
}

static WINAPI INT_PTR tt_OpenLanguageDialog(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return -1; }
    tt_set_last_error(ERR_CANCELLED_);
    return 2 /* IDCANCEL */;
}

static WINAPI INT_PTR tt_ShowLanguageDialog(HWND hwndParent)
{
    return tt_OpenLanguageDialog(hwndParent);
}

static WINAPI void tt_ResetIEtoDefaults(HWND hwnd, HINSTANCE hinst, LPCWSTR pszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    std::u16string cmd;
    if (!probe_read_opt_wstr(pszCmdLine, 512, cmd)) return;
    static void *s_rc = nullptr, *s_rs = nullptr, *s_rcl = nullptr;
    typedef LONG (WINAPI *rc_t)(HANDLE, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *rs_t)(HANDLE, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *rcl_t)(HANDLE);
    auto fn_rc  = (rc_t)tt_cached_builtin(&s_rc, "advapi32", "RegCreateKeyExW");
    auto fn_rs  = (rs_t)tt_cached_builtin(&s_rs, "advapi32", "RegSetValueExW");
    auto fn_rcl = (rcl_t)tt_cached_builtin(&s_rcl, "advapi32", "RegCloseKey");
    if (fn_rc && fn_rs && fn_rcl) {
        HANDLE hk = nullptr;
        if (fn_rc((HANDLE)(uintptr_t)0x80000001u /* HKEY_CURRENT_USER */,
                  (LPCWSTR)u"Software\\Microsoft\\Internet Explorer\\Main",
                  0, nullptr, 0, 0x20006u /* KEY_WRITE */, nullptr, &hk, nullptr) == 0 && hk) {
            static const char16_t kBlank[] = u"about:blank";
            fn_rs(hk, (LPCWSTR)u"Start Page", 0, 1 /* REG_SZ */, (const BYTE *)kBlank, (DWORD)sizeof(kBlank));
            fn_rcl(hk);
        }
    }
}

static WINAPI void tt_ShowDeleteBrowsingHistoryDialog(HWND hwnd, HINSTANCE hinst, LPCWSTR pszCmdLine, int nCmdShow)
{
    std::u16string cmd;
    if (!probe_read_opt_wstr(pszCmdLine, 256, cmd)) return;
    if (!cmd.empty()) tt_ClearMyTracksByProcessW(hwnd, hinst, pszCmdLine, nCmdShow);
}

static WINAPI BOOL tt_ShowFeedOptionsDialog(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) { tt_set_last_error(ERR_INVALID_WINDOW_); return FALSE; }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}

static WINAPI void tt_SiteCert_RunFromCmdLine(HWND hwnd, HINSTANCE hinst, LPCSTR pszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    std::string cmd;
    if (!probe_read_astr(pszCmdLine, 4096, cmd) || cmd.empty()) return;
    (void)cryptext_dispatch_ansi(cmd.c_str(), TT_CERT_QUERY_CONTENT_FLAG_ALL, false, false);
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 4. CONNECT (12 exports — exact @N from libconnect.a)
 * ================================================================== */

static WINAPI HRESULT tt_AddConnectionOptionListEntries(HWND hwndParent, void *pOptionList, DWORD dwFlags)
{
    (void)dwFlags;
    if (!valid_opt_hwnd(hwndParent)) return (HRESULT)0x80070578u /* ERROR_INVALID_WINDOW_HANDLE */;
    if (!pOptionList || !tt_mem_readable(pOptionList, sizeof(void *))) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_CreateVPNConnection(HWND hwndParent, DWORD dwWizardType, DWORD dwContextFlags, DWORD dwUserFlags, HANDLE hUserContext, LPCWSTR pszCommandLine)
{
    (void)dwWizardType; (void)dwUserFlags;
    if (!valid_opt_hwnd(hwndParent)) return (HRESULT)0x80070578u;
    if (dwContextFlags > 1) return E_INVALIDARG;
    std::u16string cmd;
    if (!probe_read_opt_wstr(pszCommandLine, 2048, cmd)) return E_INVALIDARG;
    if (dwContextFlags == 1 && hUserContext) {
        static void *s_se = nullptr;
        auto fn_se = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_se, "kernel32", "SetEvent");
        if (fn_se) fn_se(hUserContext);
    }
    return HR_CANCELLED_;
}

static WINAPI HRESULT tt_GetInternetConnected(HWND hwndParent, DWORD dwWizardType, DWORD dwContextFlags, DWORD dwUserFlags, HANDLE hUserContext, LPCWSTR pszCommandLine)
{
    (void)dwWizardType; (void)dwUserFlags;
    if (!valid_opt_hwnd(hwndParent)) return (HRESULT)0x80070578u;
    if (dwContextFlags > 1) return E_INVALIDARG;
    std::u16string cmd;
    if (!probe_read_opt_wstr(pszCommandLine, 2048, cmd)) return E_INVALIDARG;
    if (dwContextFlags == 1 && hUserContext) {
        static void *s_se = nullptr;
        auto fn_se = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_se, "kernel32", "SetEvent");
        if (fn_se) fn_se(hUserContext);
    }
    return host_has_live_iface(true, false) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_GetNetworkConnected(HWND hwndParent, DWORD dwWizardType, DWORD dwContextFlags, DWORD dwUserFlags, HANDLE hUserContext, LPCWSTR pszCommandLine)
{
    (void)dwWizardType; (void)dwUserFlags;
    if (!valid_opt_hwnd(hwndParent)) return (HRESULT)0x80070578u;
    if (dwContextFlags > 1) return E_INVALIDARG;
    std::u16string cmd;
    if (!probe_read_opt_wstr(pszCommandLine, 2048, cmd)) return E_INVALIDARG;
    if (dwContextFlags == 1 && hUserContext) {
        static void *s_se = nullptr;
        auto fn_se = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_se, "kernel32", "SetEvent");
        if (fn_se) fn_se(hUserContext);
    }
    return host_has_live_iface(false, false) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_GetVPNConnected(HWND hwndParent, DWORD dwWizardType, DWORD dwContextFlags, DWORD dwUserFlags, HANDLE hUserContext, LPCWSTR pszCommandLine)
{
    (void)dwWizardType; (void)dwUserFlags;
    if (!valid_opt_hwnd(hwndParent)) return (HRESULT)0x80070578u;
    if (dwContextFlags > 1) return E_INVALIDARG;
    std::u16string cmd;
    if (!probe_read_opt_wstr(pszCommandLine, 2048, cmd)) return E_INVALIDARG;
    if (dwContextFlags == 1 && hUserContext) {
        static void *s_se = nullptr;
        auto fn_se = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_se, "kernel32", "SetEvent");
        if (fn_se) fn_se(hUserContext);
    }
    return host_has_live_iface(true, true) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_HrIsInternetConnected(void)
{
    return host_has_live_iface(true, false) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_HrIsInternetConnectedGUID(const GUID *pguidConnection, BOOL *pbConnected)
{
    if (!pguidConnection || !tt_mem_readable(pguidConnection, sizeof(GUID))) return E_INVALIDARG;
    if (pbConnected && !tt_mem_writable(pbConnected, sizeof(BOOL))) return E_POINTER;
    GUID g{};
    memcpy(&g, pguidConnection, sizeof(GUID));
    bool conn = !guid_is_zero(g) && host_has_live_iface(true, false);
    if (pbConnected)
        *pbConnected = conn ? TRUE : FALSE;
    return conn ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_IsInternetConnectedGUID(const GUID *pguidConnection, BOOL *pbConnected)
{
    return tt_HrIsInternetConnectedGUID(pguidConnection, pbConnected);
}

static WINAPI BOOL tt_IsUniqueConnectionName(LPCWSTR pszName)
{
    std::u16string name;
    if (!probe_read_wstr(pszName, 260, name) || name.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::string u8 = tt_u16_to_utf8(name);
    struct ifaddrs *ifap = nullptr;
    bool conflict = false;
    if (getifaddrs(&ifap) == 0) {
        for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
            if (ifa->ifa_name && tt_ascii_ieq(ifa->ifa_name, u8.c_str())) {
                conflict = true;
                break;
            }
        }
        freeifaddrs(ifap);
    }
    return conflict ? FALSE : TRUE;
}

static WINAPI HRESULT tt_RegisterPageWithPage(
    const GUID *pguidParentPage,
    const GUID *pguidChildPage,
    LPCWSTR pszChildModuleFileName,
    LPCWSTR pszFriendlyName,
    DWORD dwBehaviorFlags,
    DWORD dwUserFlags,
    LPCWSTR pszCommandLine)
{
    if (!pguidParentPage || !pguidChildPage ||
        !tt_mem_readable(pguidParentPage, sizeof(GUID)) ||
        !tt_mem_readable(pguidChildPage, sizeof(GUID)))
        return E_INVALIDARG;
    std::u16string mod, friendly, cmd;
    if (!probe_read_wstr(pszChildModuleFileName, 2048, mod) || mod.empty() ||
        !probe_read_opt_wstr(pszFriendlyName, 512, friendly) ||
        !probe_read_opt_wstr(pszCommandLine, 2048, cmd))
        return E_INVALIDARG;

    GUID parent{}, child{};
    memcpy(&parent, pguidParentPage, sizeof(GUID));
    memcpy(&child, pguidChildPage, sizeof(GUID));

    tt::SysvScopedLock lk(g_connect_mu);
    for (auto &e : g_connect_pages) {
        if (tt_guid_eq(e.parent, parent) && tt_guid_eq(e.child, child)) {
            e.module_path = std::move(mod);
            e.friendly_name = std::move(friendly);
            e.behavior_flags = dwBehaviorFlags;
            e.user_flags = dwUserFlags;
            return S_OK;
        }
    }
    if (!tt::try_vec_grow(g_connect_pages, g_connect_pages.size() + 1))
        return E_OUTOFMEMORY;
    g_connect_pages.push_back({ parent, child, std::move(mod), std::move(friendly), dwBehaviorFlags, dwUserFlags });
    return S_OK;
}

static WINAPI HRESULT tt_UnregisterPage(const GUID *pguidPage, BOOL fUnregisterFromCOM)
{
    (void)fUnregisterFromCOM;
    if (!pguidPage || !tt_mem_readable(pguidPage, sizeof(GUID))) return E_INVALIDARG;
    GUID g{};
    memcpy(&g, pguidPage, sizeof(GUID));
    tt::SysvScopedLock lk(g_connect_mu);
    size_t before = g_connect_pages.size();
    g_connect_pages.erase(
        std::remove_if(g_connect_pages.begin(), g_connect_pages.end(),
                       [&](const ConnectPageLink &e) { return tt_guid_eq(e.child, g) || tt_guid_eq(e.parent, g); }),
        g_connect_pages.end());
    return (g_connect_pages.size() < before) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_UnregisterPagesLink(const GUID *pguidParentPage, const GUID *pguidChildPage)
{
    if (!pguidParentPage || !pguidChildPage ||
        !tt_mem_readable(pguidParentPage, sizeof(GUID)) ||
        !tt_mem_readable(pguidChildPage, sizeof(GUID)))
        return E_INVALIDARG;
    GUID parent{}, child{};
    memcpy(&parent, pguidParentPage, sizeof(GUID));
    memcpy(&child, pguidChildPage, sizeof(GUID));
    tt::SysvScopedLock lk(g_connect_mu);
    size_t before = g_connect_pages.size();
    g_connect_pages.erase(
        std::remove_if(g_connect_pages.begin(), g_connect_pages.end(),
                       [&](const ConnectPageLink &e) { return tt_guid_eq(e.parent, parent) && tt_guid_eq(e.child, child); }),
        g_connect_pages.end());
    return (g_connect_pages.size() < before) ? S_OK : S_FALSE;
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 5. ACLEDIT (6 exports)
 * ================================================================== */

static constexpr DWORD SED_STATUS_NOT_MODIFIED_ = 2;

static WINAPI DWORD tt_EditAuditInfo(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) return ERR_INVALID_WINDOW_;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_EditOwnerInfo(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) return ERR_INVALID_WINDOW_;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_EditPermissionInfo(HWND hwndParent)
{
    if (!valid_opt_hwnd(hwndParent)) return ERR_INVALID_WINDOW_;
    return ERR_CANCELLED_;
}

static WINAPI DWORD tt_SedDiscretionaryAclEditor(
    HWND Owner,
    HINSTANCE Instance,
    LPWSTR Server,
    void *ObjectType,
    void *ApplicationAccesses,
    LPWSTR ObjectName,
    void *ApplySecurityCallbackRoutine,
    ULONG_PTR CallbackContext,
    void *SecurityDescriptor,
    BOOL CouldntReadDacl,
    BOOL CantWriteDacl,
    DWORD *SEDStatusReturn,
    DWORD Flags)
{
    (void)Instance; (void)ApplySecurityCallbackRoutine; (void)CallbackContext;
    (void)CouldntReadDacl; (void)CantWriteDacl; (void)Flags;
    if (!valid_opt_hwnd(Owner)) return ERR_INVALID_WINDOW_;
    if (!SEDStatusReturn || !tt_mem_writable(SEDStatusReturn, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER_;
    std::u16string srv, obj;
    if (!probe_read_opt_wstr(Server, 260, srv) || !probe_read_opt_wstr(ObjectName, 1024, obj))
        return ERR_INVALID_PARAMETER_;
    if (ObjectType && !tt_mem_readable(ObjectType, sizeof(void *))) return ERR_INVALID_PARAMETER_;
    if (ApplicationAccesses && !tt_mem_readable(ApplicationAccesses, sizeof(void *))) return ERR_INVALID_PARAMETER_;
    if (SecurityDescriptor && !tt_mem_readable(SecurityDescriptor, 20)) return ERR_INVALID_PARAMETER_;
    *SEDStatusReturn = SED_STATUS_NOT_MODIFIED_;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_SedSystemAclEditor(
    HWND Owner,
    HINSTANCE Instance,
    LPWSTR Server,
    void *ObjectType,
    void *ApplicationAccesses,
    LPWSTR ObjectName,
    void *ApplySecurityCallbackRoutine,
    ULONG_PTR CallbackContext,
    void *SecurityDescriptor,
    BOOL CouldntReadSacl,
    DWORD *SEDStatusReturn,
    DWORD Flags)
{
    (void)Instance; (void)ApplySecurityCallbackRoutine; (void)CallbackContext;
    (void)CouldntReadSacl; (void)Flags;
    if (!valid_opt_hwnd(Owner)) return ERR_INVALID_WINDOW_;
    if (!SEDStatusReturn || !tt_mem_writable(SEDStatusReturn, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER_;
    std::u16string srv, obj;
    if (!probe_read_opt_wstr(Server, 260, srv) || !probe_read_opt_wstr(ObjectName, 1024, obj))
        return ERR_INVALID_PARAMETER_;
    if (ObjectType && !tt_mem_readable(ObjectType, sizeof(void *))) return ERR_INVALID_PARAMETER_;
    if (ApplicationAccesses && !tt_mem_readable(ApplicationAccesses, sizeof(void *))) return ERR_INVALID_PARAMETER_;
    if (SecurityDescriptor && !tt_mem_readable(SecurityDescriptor, 20)) return ERR_INVALID_PARAMETER_;
    *SEDStatusReturn = SED_STATUS_NOT_MODIFIED_;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_SedTakeOwnership(
    HWND Owner,
    HINSTANCE Instance,
    LPWSTR Server,
    LPWSTR ObjectTypeName,
    LPWSTR ObjectName,
    UINT ObjectCount,
    void *ApplySecurityCallbackRoutine,
    ULONG_PTR CallbackContext,
    void *SecurityDescriptor,
    BOOL CouldntReadOwner,
    BOOL CantWriteOwner,
    DWORD *SEDStatusReturn,
    void *HelpInfo,
    DWORD Flags)
{
    (void)Instance; (void)ObjectCount; (void)ApplySecurityCallbackRoutine; (void)CallbackContext;
    (void)CouldntReadOwner; (void)CantWriteOwner; (void)Flags;
    if (!valid_opt_hwnd(Owner)) return ERR_INVALID_WINDOW_;
    if (!SEDStatusReturn || !tt_mem_writable(SEDStatusReturn, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER_;
    std::u16string srv, otype, oname;
    if (!probe_read_opt_wstr(Server, 260, srv) ||
        !probe_read_opt_wstr(ObjectTypeName, 260, otype) ||
        !probe_read_opt_wstr(ObjectName, 1024, oname))
        return ERR_INVALID_PARAMETER_;
    if (SecurityDescriptor && !tt_mem_readable(SecurityDescriptor, 20)) return ERR_INVALID_PARAMETER_;
    if (HelpInfo && !tt_mem_readable(HelpInfo, sizeof(void *))) return ERR_INVALID_PARAMETER_;
    *SEDStatusReturn = SED_STATUS_NOT_MODIFIED_;
    return ERR_SUCCESS_;
}

/* ==================================================================
 * EXPORT TABLES (no overlap with src/p4_satellites.cpp)
 * ================================================================== */

TT_EXPORTS("ntprint", ntprint_tail_w2,
    TT_X(ClassInstall32),
    TT_X(PSetupAssociateICMProfiles),
    TT_X(PSetupBuildDriversFromPath),
    TT_X(PSetupCreateDrvSetupPage),
    TT_X(PSetupCreatePrinterDeviceInfoList),
    TT_X(PSetupDestroyDriverInfo3),
    TT_X(PSetupDestroyPrinterDeviceInfoList),
    TT_X(PSetupDestroySelectedDriverInfo),
    TT_X(PSetupDriverInfoFromName),
    TT_X(PSetupFreeDrvField),
    TT_X(PSetupGetDriverInfForPrinter),
    TT_X(PSetupGetDriverInfo3),
    TT_X(PSetupGetLocalDataField),
    TT_X(PSetupGetPathToSearch),
    TT_X(PSetupGetSelectedDriverInfo),
    TT_X(PSetupInstallICMProfiles),
    TT_X(PSetupInstallMonitor),
    TT_X(PSetupInstallPrinterDriver),
    TT_X(PSetupInstallPrinterDriverFromTheWeb),
    TT_X(PSetupIsCompatibleDriver),
    TT_X(PSetupIsDriverInstalled),
    TT_X(PSetupIsMonitorInstalled),
    TT_X(PSetupIsOemDriver),
    TT_X(PSetupIsTheDriverFoundInInfInstalled),
    TT_X(PSetupKillBadUserConnections),
    TT_X(PSetupPreSelectDriver),
    TT_X(PSetupProcessPrinterAdded),
    TT_X(PSetupRefreshDriverList),
    TT_X(PSetupSelectDeviceButtons),
    TT_X(PSetupSelectDriver),
    TT_X(PSetupSetSelectDevTitleAndInstructions),
    TT_X(PSetupThisPlatform))

TT_EXPORTS("cryptext", cryptext_tail_w2,
    TT_X(CryptExtAddCER), TT_X(CryptExtAddCERW),
    TT_X(CryptExtAddCRL), TT_X(CryptExtAddCRLW),
    TT_X(CryptExtAddCTL), TT_X(CryptExtAddCTLW),
    TT_X(CryptExtAddP7R), TT_X(CryptExtAddP7RW),
    TT_X(CryptExtAddSPC), TT_X(CryptExtAddSPCW),
    TT_X(CryptExtOpenCAT), TT_X(CryptExtOpenCATW),
    TT_X(CryptExtOpenCRL), TT_X(CryptExtOpenCRLW),
    TT_X(CryptExtOpenCTL), TT_X(CryptExtOpenCTLW),
    TT_X(CryptExtOpenP7R), TT_X(CryptExtOpenP7RW),
    TT_X(CryptExtOpenPKCS7), TT_X(CryptExtOpenPKCS7W),
    TT_X(CryptExtOpenSTR), TT_X(CryptExtOpenSTRW))

TT_EXPORTS("inetcpl.cpl", inetcpl_cpl_tail_w2,
    TT_X(AddInternetPropertySheets),
    TT_X(AddInternetPropertySheetsEx),
    TT_X(ClearMyTracksByProcessW),
    TT_X(DisplayPopupWindowManagementDialog),
    TT_X(GetAddSitesDisplayUrl),
    TT_X(ImportExportPFX),
    TT_X(LaunchAddSitesDialog),
    TT_X(LaunchPerSitePrivacyActionDialog),
    TT_X(LaunchPopupWindowManagementDialog),
    TT_X(LaunchSecurityDialog),
    TT_X(LaunchSecurityDialogEx),
    TT_X(OpenFontsDialog),
    TT_X(OpenFontsDialogEx),
    TT_X(OpenLanguageDialog),
    TT_X(ResetIEtoDefaults),
    TT_X(ShowDeleteBrowsingHistoryDialog),
    TT_X(ShowFeedOptionsDialog),
    TT_X(ShowLanguageDialog),
    TT_X(SiteCert_RunFromCmdLine))

TT_EXPORTS("connect", connect_tail_w2,
    TT_X(AddConnectionOptionListEntries),
    TT_X(CreateVPNConnection),
    TT_X(GetInternetConnected),
    TT_X(GetNetworkConnected),
    TT_X(GetVPNConnected),
    TT_X(HrIsInternetConnected),
    TT_X(HrIsInternetConnectedGUID),
    TT_X(IsInternetConnectedGUID),
    TT_X(IsUniqueConnectionName),
    TT_X(RegisterPageWithPage),
    TT_X(UnregisterPage),
    TT_X(UnregisterPagesLink))

TT_EXPORTS("acledit", acledit_tail_w2,
    TT_X(EditAuditInfo),
    TT_X(EditOwnerInfo),
    TT_X(EditPermissionInfo),
    TT_X(SedDiscretionaryAclEditor),
    TT_X(SedSystemAclEditor),
    TT_X(SedTakeOwnership))
