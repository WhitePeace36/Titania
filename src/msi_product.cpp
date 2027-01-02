/*
 * Windows Installer product registration and the product-level API: where Windows keeps installed
 * products (Classes\Installer\Products, UserData\<SID>\Products\...\InstallProperties, the
 * Uninstall key, UpgradeCodes, component clients), MsiQueryProductState/MsiGetProductInfo/
 * MsiEnum*, MsiInstallProduct/MsiConfigureProduct, the UI and logging switches, and msiexec.exe
 * (a builtin program: src/builtin_programs.cpp).
 *
 * Products are registered in the Windows layout so that redistributable detection (registry checks,
 * MsiQueryProductState, Burn's related-bundle and package detection) and Programs and Features
 * readers see them. Per-machine installs use HKLM and S-1-5-18, per-user ones HKCU and the user's SID.
 */
#include "msi.h"
#include "cab.h"
#include "fingerprint.h"
#include "lnk.h"
#include "util/close_error.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_save.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guid.h"
#include "util/k32_alloc.h"
#include "util/random.h"
#include "util/sized_read.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/reg_list.h"
#include "util/copy_over.h"
#include "util/host_clock.h"
#include "util/io_threads.h"
#include "util/time64.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <algorithm>
#include <set>
#include <new>
#include <unordered_set>

extern uint64_t tt_reg_generation(void);   /* registry.cpp */

namespace msi {

static ustr S(const char *s) { return ustr(s, s + strlen(s)); }

/* ------------------------------------------------------------------ registry helpers */

HKEY_ reg_root(int root) { return (HKEY_)(intptr_t)(int)(0x80000000u + (unsigned)root); }
typedef LONG (WINAPI *create_t)(HKEY_, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY_ *, DWORD *);
typedef LONG (WINAPI *open_t)(HKEY_, const WCHAR *, DWORD, DWORD, HKEY_ *);
typedef LONG (WINAPI *close_t)(HKEY_);
static LONG close_key(HKEY_ h) { return api<close_t>("advapi32", "RegCloseKey")(h); }

tt::FiberVal<int> machine_writes;

bool reg_set(HKEY_ root, const ustr &key, const ustr &name, DWORD type, const void *data, DWORD size, DWORD view)
{
    SysWrite sys_;
    HKEY_ h = nullptr;
    if (size == (DWORD)-1) rb_reg_key(root, key, view);   /* rollback (msi_rollback.cpp) */
    else if (!rb_reg_value(root, key, name, view)) return false;
    if (api<create_t>("advapi32", "RegCreateKeyExW")(root, wc(key), 0, nullptr, 0, 0xF003F | view, nullptr, &h, nullptr)) return false;
    LONG e = 0;
    if (size != (DWORD)-1)
        e = api<LONG (WINAPI *)(HKEY_, const WCHAR *, DWORD, DWORD, const void *, DWORD)>("advapi32", "RegSetValueExW")(h, name.empty() ? nullptr : wc(name), 0, type, data, size);
    close_key(h);
    return !e;
}
bool reg_set_str(HKEY_ root, const ustr &key, const ustr &name, const ustr &v, DWORD view) { return reg_set(root, key, name, 1, v.c_str(), (DWORD)(v.size() + 1) * 2, view); }
bool reg_set_dword(HKEY_ root, const ustr &key, const ustr &name, DWORD v, DWORD view) { return reg_set(root, key, name, 4, &v, 4, view); }
bool reg_get_str(HKEY_ root, const ustr &key, const ustr &name, ustr &v, DWORD view, LONG *err)
{
    SysWrite sys_;
    v.clear();
    HKEY_ h = nullptr;
    LONG e = api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0x20019 | view, &h);
    DWORD type = 0;
    std::vector<uint8_t> d;
    if (!e) { e = tt_reg_nt_query_value(h, name.c_str(), &type, &d, nullptr); close_key(h); }
    if (err) *err = tt_reg_gone(e) ? 0 : e;
    if (e) return false;
    if (type == 4 && d.size() >= 4) { DWORD x; memcpy(&x, d.data(), 4); v = itos(x); return true; }
    v.resize(d.size() / 2);
    memcpy(v.data(), d.data(), v.size() * 2);
    while (!v.empty() && !v.back()) v.pop_back();
    return true;
}
bool installer_policy(const ustr &name, ustr &v)
{
    const ustr key = u"Software\\Policies\\Microsoft\\Windows\\Installer";
    return reg_get_str(reg_root(1), key, name, v) || reg_get_str(reg_root(2), key, name, v);
}
/* a policy that is on (1) in the machine or the user policy: the user's 0 does not hide the machine's 1 (review 189 L2) */
bool installer_policy_on(const ustr &name)
{
    const ustr key = u"Software\\Policies\\Microsoft\\Windows\\Installer";
    ustr v;
    return (reg_get_str(reg_root(1), key, name, v) && v == u"1") || (reg_get_str(reg_root(2), key, name, v) && v == u"1");
}
bool reg_key_exists(HKEY_ root, const ustr &key, DWORD view)
{
    SysWrite sys_;
    HKEY_ h = nullptr;
    if (api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0x20019 | view, &h)) return false;
    close_key(h);
    return true;
}
/* the key in that view, by name in one call: what refuses to go is not emptied */
void reg_delete_tree(HKEY_ root, const ustr &key, DWORD view)
{
    SysWrite sys_;
    HKEY_ h = nullptr;
    if (!tt_reg_names_a_key(key) || key.back() == u'\\') return;   /* ("CLSID\\" and an empty name) */
    /* a class: the user's when there is one, else the machine's, never both, and the rollback keeps that one only */
    if (root == reg_root(0)) {
        const ustr cls = u"Software\\Classes\\" + key;
        LONG e = api<open_t>("advapi32", "RegOpenKeyExW")(reg_root(1), wc(cls), 0, 0x20019 | view, &h);
        if (!e) close_key(h);
        return reg_delete_tree(reg_root(tt_reg_gone(e) ? 2 : 1), cls, view);
    }
    if (rb_reg_tree(root, key, view)) tt_reg_delete_tree(root, key, view);
}
void reg_delete_value(HKEY_ root, const ustr &key, const ustr &name, DWORD view)
{
    SysWrite sys_;
    HKEY_ h = nullptr;
    if (!rb_reg_value(root, key, name, view)) return;
    if (api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0xF003F | view, &h)) return;
    api<LONG (WINAPI *)(HKEY_, const WCHAR *)>("advapi32", "RegDeleteValueW")(h, name.empty() ? nullptr : wc(name));
    close_key(h);
}
void reg_delete_key(HKEY_ root, const ustr &key, DWORD view)
{
    SysWrite sys_;
    api<LONG (WINAPI *)(HKEY_, const WCHAR *, DWORD, DWORD)>("advapi32", "RegDeleteKeyExW")(root, wc(key), view, 0);
}
std::vector<ustr> reg_subkeys(HKEY_ root, const ustr &key, DWORD view, LONG *err)
{
    SysWrite sys_;
    std::vector<ustr> out;
    HKEY_ h = nullptr;
    LONG e = api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0x20019 | view, &h);
    if (!e) { e = tt_reg_list_keys(h, out); close_key(h); }
    if (err) *err = tt_reg_gone(e) ? 0 : e;
    return out;
}
std::vector<ustr> reg_values(HKEY_ root, const ustr &key, DWORD view, LONG *err)
{
    SysWrite sys_;
    std::vector<ustr> out;
    std::vector<tt_reg_item> items;
    HKEY_ h = nullptr;
    LONG e = api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0x20019 | view, &h);
    if (!e) { e = tt_reg_list_values(h, items); close_key(h); }
    if (err) *err = tt_reg_gone(e) ? 0 : e;
    for (auto &i : items) out.push_back(std::move(i.name));
    return out;
}
bool reg_key_empty(HKEY_ root, const ustr &key, DWORD view)
{
    SysWrite sys_;
    HKEY_ h = nullptr;
    if (api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0x20019 | view, &h)) return false;
    DWORD keys = 1, values = 1;
    typedef LONG (WINAPI *info_t)(HKEY_, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *);
    LONG e = api<info_t>("advapi32", "RegQueryInfoKeyW")(h, nullptr, nullptr, nullptr, &keys, nullptr, nullptr, &values, nullptr, nullptr, nullptr, nullptr);
    close_key(h);
    return !e && !keys && !values && !tt_reg_unread();
}

/* ------------------------------------------------------------------ GUIDs */

bool valid_guid(const ustr &g)
{
    if (g.size() != 38 || g[0] != u'{' || g[37] != u'}') return false;
    for (int i = 1; i < 37; i++) {
        if (i == 9 || i == 14 || i == 19 || i == 24) { if (g[i] != u'-') return false; continue; }
        char16_t c = g[i];
        if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F'))) return false;
    }
    return true;
}
ustr squash_guid(const ustr &gin)
{
    if (!valid_guid(gin)) return ustr();
    ustr o;
    auto rev = [&](int a, int n) { for (int i = n - 1; i >= 0; i--) o += gin[a + i]; };
    rev(1, 8); rev(10, 4); rev(15, 4);
    for (int a : { 20, 22, 25, 27, 29, 31, 33, 35 }) { o += gin[a + 1]; o += gin[a]; }
    return o;
}
ustr unsquash_guid(const ustr &s)
{
    if (s.size() != 32) return ustr();
    ustr o = u"{";
    auto rev = [&](int a, int n) { for (int i = n - 1; i >= 0; i--) o += s[a + i]; };
    rev(0, 8); o += u'-'; rev(8, 4); o += u'-'; rev(12, 4); o += u'-';
    for (int a = 16; a < 32; a += 2) { if (a == 20) o += u'-'; o += s[a + 1]; o += s[a]; }
    o += u'}';
    return valid_guid(o) ? o : ustr();
}
ustr encode_base85_guid(const ustr &gin)
{
    if (!valid_guid(gin)) return ustr();
    static const char alph[86] = "!$%&'()*+,-.0123456789=?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{}~";
    auto hex = [](char16_t c) -> uint32_t {
        if (c >= u'0' && c <= u'9') return (uint32_t)(c - u'0');
        if (c >= u'a' && c <= u'f') return (uint32_t)(c - u'a' + 10);
        return (uint32_t)(c - u'A' + 10);
    };
    auto rhex = [&](int pos, int n) -> uint32_t {
        uint32_t v = 0;
        for (int i = 0; i < n; i++) v = (v << 4) | hex(gin[pos + i]);
        return v;
    };
    uint8_t b[16];
    uint32_t d1 = rhex(1, 8), d2 = rhex(10, 4), d3 = rhex(15, 4);
    b[0] = (uint8_t)d1; b[1] = (uint8_t)(d1 >> 8); b[2] = (uint8_t)(d1 >> 16); b[3] = (uint8_t)(d1 >> 24);
    b[4] = (uint8_t)d2; b[5] = (uint8_t)(d2 >> 8); b[6] = (uint8_t)d3; b[7] = (uint8_t)(d3 >> 8);
    static const int p[8] = { 20, 22, 25, 27, 29, 31, 33, 35 };
    for (int i = 0; i < 8; i++) b[8 + i] = (uint8_t)((hex(gin[p[i]]) << 4) | hex(gin[p[i] + 1]));
    ustr o;
    o.reserve(20);
    for (int i = 0; i < 16; i += 4) {
        uint32_t v = (uint32_t)b[i] | ((uint32_t)b[i + 1] << 8) | ((uint32_t)b[i + 2] << 16) | ((uint32_t)b[i + 3] << 24);
        for (int j = 0; j < 5; j++) { o.push_back((char16_t)alph[v % 85]); v /= 85; }
    }
    return o;
}

static const uint8_t MSI_DEC85[128] = {
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0x00,0xff,0xff,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0xff,
    0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0xff,0xff,0xff,0x16,0xff,0x17,
    0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
    0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30,0x31,0x32,0x33,0xff,0x34,0x35,0x36,
    0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x40,0x41,0x42,0x43,0x44,0x45,0x46,
    0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50,0x51,0x52,0xff,0x53,0x54,0xff,
};

static bool decode_base85_guid_u16(const char16_t *s, ustr &out_guid)
{
    uint32_t words[4] = {};
    for (int g = 0; g < 4; g++) {
        uint64_t val = 0, base = 1;
        for (int j = 0; j < 5; j++) {
            char16_t ch = s[g * 5 + j];
            if (ch >= 128) return false;
            uint8_t d = MSI_DEC85[(uint8_t)ch];
            if (d == 0xff) return false;
            val += (uint64_t)d * base;
            base *= 85;
        }
        if (val > 0xFFFFFFFFull) return false;
        words[g] = (uint32_t)val;
    }
    uint8_t raw[16];
    for (int g = 0; g < 4; g++) {
        raw[g * 4 + 0] = (uint8_t)(words[g] & 0xFF);
        raw[g * 4 + 1] = (uint8_t)((words[g] >> 8) & 0xFF);
        raw[g * 4 + 2] = (uint8_t)((words[g] >> 16) & 0xFF);
        raw[g * 4 + 3] = (uint8_t)((words[g] >> 24) & 0xFF);
    }
    out_guid = tt_guid_format_w(raw, true, true);
    return true;
}

/* canonical user SID from fingerprint.cpp (shared across security/WTS/ntdll/MSI) */
ustr user_sid()
{
    static const ustr cached = []() {
        std::string s = tt_fp::user_sid_string();
        return ustr(s.begin(), s.end());
    }();
    return cached;
}

/* ------------------------------------------------------------------ registration layout */

static const ustr INSTALLER = u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\";
static const ustr INSTALLER_UPGRADE = u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UpgradeCodes\\";
static ustr userdata(bool machine) { return INSTALLER + (machine ? ustr(u"S-1-5-18") : user_sid()) + u"\\"; }
static ustr userdata_for(const ustr &sid, bool machine) { return INSTALLER + (machine ? ustr(u"S-1-5-18") : (sid.empty() ? user_sid() : sid)) + u"\\"; }
static ustr managed_products_key(const ustr &sid = ustr()) { return u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\Managed\\" + (sid.empty() ? user_sid() : sid) + u"\\Installer\\Products\\"; }
static ustr managed_features_key(const ustr &sid = ustr()) { return u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\Managed\\" + (sid.empty() ? user_sid() : sid) + u"\\Installer\\Features\\"; }
static ustr products_key(bool machine) { return machine ? ustr(u"Software\\Classes\\Installer\\Products\\") : ustr(u"Software\\Microsoft\\Installer\\Products\\"); }
static ustr features_key(bool machine) { return machine ? ustr(u"Software\\Classes\\Installer\\Features\\") : ustr(u"Software\\Microsoft\\Installer\\Features\\"); }
static ustr upgrade_key(bool machine) { return machine ? ustr(u"Software\\Classes\\Installer\\UpgradeCodes\\") : ustr(u"Software\\Microsoft\\Installer\\UpgradeCodes\\"); }
static HKEY_ root_of(bool machine) { return reg_root(machine ? 2 : 1); }
static inline HKEY_ userdata_root() { return reg_root(2); }   /* UserData & Uninstall always live in HKLM */
static ustr props_key(bool machine, const ustr &sq) { return userdata(machine) + u"Products\\" + sq + u"\\InstallProperties"; }
static const ustr UNINSTALL = u"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\";

static bool has_installed_props(const ustr &pkey)
{
    ustr v;
    return reg_get_str(userdata_root(), pkey, u"LocalPackage", v) ||
           reg_get_str(userdata_root(), pkey, u"ManagedLocalPackage", v) ||
           reg_get_str(userdata_root(), pkey, u"WindowsInstaller", v);
}
bool product_registered(const ustr &code, bool *machine)
{
    ustr sq = squash_guid(code);
    if (sq.empty()) return false;
    for (bool m : { true, false })
        if (reg_key_exists(userdata_root(), props_key(m, sq))) { if (machine) *machine = m; return true; }
    return false;
}
bool product_installed(const ustr &code, bool *machine)
{
    ustr sq = squash_guid(code);
    if (sq.empty()) return false;
    for (bool m : { true, false }) {
        if (!reg_key_exists(userdata_root(), props_key(m, sq))) continue;
        bool pub = reg_key_exists(root_of(m), products_key(m) + sq) ||
                   (!m && reg_key_exists(reg_root(2), managed_products_key() + sq));
        if (pub) { if (machine) *machine = m; return true; }
    }
    return false;
}
/* a copy of a package under a new name in C:\\windows\\Installer ("" when it cannot be copied). Bug: the name
 * came from the time, the pid and the Package's address, and CopyFile overwrote a name already taken: two
 * products installed by one process within a second (Burn installs the VC++ runtime's Minimum and Additional
 * packages with msi.dll in its own process) shared one cached package, the second product's, and removing
 * either deleted the other's maintenance package (its uninstall then failed with 1619). */
ustr cache_package(const ustr &src)
{
    api<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW")((const WCHAR *)u"C:\\windows\\Installer", nullptr);
    uint32_t seed = (uint32_t)(time(nullptr) ^ (getpid() << 16) ^ std::hash<std::u16string>()(src));
    for (int tries = 0; tries < 64; tries++) {
        char n[32];
        seed = seed * 1103515245u + 12345u + (uint32_t)tries;
        snprintf(n, sizeof n, "%08x.msi", seed);
        ustr local = u"C:\\windows\\Installer\\" + S(n);
        if (tt_copy_file_over(wc(src), wc(local), TRUE)) {
            std::string u = unix_path(local);
            rb_push([u]() { unlink(u.c_str()); });   /* a failed installation takes it away again */
            return local;
        }
        if (tt_get_last_error() != ERROR_FILE_EXISTS && tt_get_last_error() != ERROR_ALREADY_EXISTS) break;
    }
    return ustr();
}
ustr product_local_package(const ustr &code)
{
    bool m;
    if (!product_registered(code, &m)) return ustr();
    ustr v, pk = props_key(m, squash_guid(code));
    if (!reg_get_str(userdata_root(), pk, u"LocalPackage", v))
        reg_get_str(userdata_root(), pk, u"ManagedLocalPackage", v);
    return v;
}
/* whether a package file is the product's. strict (a source): its PackageCode is the registered one, as Windows
 * checks; its ProductCode only when no PackageCode is registered. Not strict (the cached copy): either (an instance
 * transform gives the product another ProductCode than the cached package's) */
bool package_of_product(const ustr &path, const ustr &code, const ustr &packed_pkgcode, bool strict)
{
    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) return false;
    std::vector<Ptr<Record>> rows;
    if (db->open(path, 0, ustr())) return false;
    bool pkg_ok = !packed_pkgcode.empty() && db->suminfo && ieq(squash_guid(db->suminfo->str(9)), packed_pkgcode);
    if (pkg_ok) return true;
    if (strict && !packed_pkgcode.empty()) return false;
    return !db->run(u"SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'", nullptr, &rows) && !rows.empty() && ieq(rows[0]->str(1), code);
}
/* the PackageCode registered for a product (packed), "" when none */
static ustr registered_package_code(const ustr &code)
{
    bool m;
    ustr v;
    if (product_registered(code, &m)) reg_get_str(root_of(m), products_key(m) + squash_guid(code), u"PackageCode", v);
    return v;
}
/* ------------------------------------------------------------------ installation sources */

static long wcstol_u(const ustr &s) { long v = 0; for (char16_t c : s) { if (c < u'0' || c > u'9') break; v = v * 10 + (c - u'0'); } return v; }
static void delete_file_w(const ustr &p) { api<BOOL (WINAPI *)(const WCHAR *)>("kernel32", "DeleteFileW")(wc(p)); }
static ustr expand_env(const ustr &s)
{
    if (s.find(u'%') == ustr::npos) return s;
    std::vector<WCHAR> b(2048);
    DWORD n = api<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("kernel32", "ExpandEnvironmentStringsW")(wc(s), b.data(), 2048);
    return n && n <= 2048 ? wz(b.data()) : s;
}
/* SourceList\Media: the product's disks ("1" = "VolumeLabel;DiskPrompt") and MediaPackage (the package's folder on
 * them): every CD-ROM or removable drive whose volume label is one of the disks' */
static void media_sources(HKEY_ root, const ustr &key, std::vector<std::pair<char16_t, ustr>> &out)
{
    if (!reg_key_exists(root, key)) return;
    ustr rel;
    reg_get_str(root, key, u"MediaPackage", rel);
    size_t off = rel.find_first_not_of(u'\\');
    if (off == ustr::npos) rel.clear();
    else if (off > 0) rel.erase(0, off);
    std::vector<ustr> labels;
    for (auto &v : reg_values(root, key)) {
        ustr d;
        if (v.empty() || v[0] < u'0' || v[0] > u'9' || !reg_get_str(root, key, v, d)) continue;
        labels.push_back(upper(d.substr(0, d.find(u';'))));
    }
    DWORD drives = api<DWORD (WINAPI *)(void)>("kernel32", "GetLogicalDrives")();
    for (int i = 0; i < 26; i++) {
        if (!(drives & (1u << i))) continue;
        ustr r = ustr(1, (char16_t)(u'A' + i)) + u":\\";
        UINT type = api<UINT (WINAPI *)(const WCHAR *)>("kernel32", "GetDriveTypeW")(wc(r));
        if (type != 2 /* DRIVE_REMOVABLE */ && type != 5 /* DRIVE_CDROM */) continue;
        WCHAR label[64] = { 0 };
        if (!api<BOOL (WINAPI *)(const WCHAR *, WCHAR *, DWORD, DWORD *, DWORD *, DWORD *, WCHAR *, DWORD)>("kernel32", "GetVolumeInformationW")(wc(r), label, 64, nullptr, nullptr, nullptr, nullptr, 0)) continue;
        ustr l = upper(wz(label));
        bool match = labels.empty();
        for (auto &x : labels) if (x.empty() || x == l) match = true;
        if (match) out.push_back({ u'm', r + rel });
    }
}
/* a URL source: the package downloaded to a temporary file ("" when the source is unreachable: the caller goes on,
 * and with no other source the result is 1612 as on Windows). file: URLs are local paths. */
static ustr fetch_url(const ustr &base, const ustr &name, bool &downloaded)
{
    ustr url = base + ((base.back() == u'/' || base.back() == u'\\') ? u"" : u"/") + name;
    std::u16string dec;
    bool is_file = false;
    if (tt_file_url_to_win_path(url, &dec, nullptr, &is_file) && is_file)
        return dec;
    typedef void *(WINAPI *open_t)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
    typedef void *(WINAPI *url_t)(void *, const WCHAR *, const WCHAR *, DWORD, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *read_t)(void *, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *close_t)(void *);
    typedef BOOL (WINAPI *query_t)(void *, DWORD, void *, DWORD *, DWORD *);
    auto inet_open = api<open_t>("wininet", "InternetOpenW");
    auto open_url = api<url_t>("wininet", "InternetOpenUrlW");
    auto rd = api<read_t>("wininet", "InternetReadFile");
    auto cl = api<close_t>("wininet", "InternetCloseHandle");
    auto q = api<query_t>("wininet", "HttpQueryInfoW");
    if (!inet_open || !open_url || !rd || !cl) return ustr();
    void *s = inet_open((const WCHAR *)u"Windows Installer", 0 /* INTERNET_OPEN_TYPE_PRECONFIG */, nullptr, nullptr, 0);
    if (!s) return ustr();
    void *h = open_url(s, wc(url), nullptr, 0, 0x80000000u | 0x04000000u /* RELOAD | NO_CACHE_WRITE */, 0);
    ustr out;
    DWORD status = 200, sz = sizeof status;
    if (h && q && url.size() > 4 && ieq(url.substr(0, 4), u"http")) q(h, 19 | 0x20000000 /* HTTP_QUERY_STATUS_CODE | NUMBER */, &status, &sz, nullptr);
    if (h && status == 200) {
        auto gtp = api<DWORD (WINAPI *)(DWORD, WCHAR *)>("kernel32", "GetTempPathW");
        std::vector<WCHAR> tmp(1024, 0);
        DWORD tn = gtp ? gtp((DWORD)tmp.size(), tmp.data()) : 0;
        if (tn >= tmp.size()) {
            tmp.assign((size_t)tn + 1, 0);
            tn = gtp((DWORD)tmp.size(), tmp.data());
        }
        ustr tdir = (tn > 0 && tn < tmp.size()) ? ustr((const char16_t *)tmp.data(), tn) : ustr();
        if (!tdir.empty() && tdir.back() != u'\\' && tdir.back() != u'/') tdir.push_back(u'\\');
        static std::atomic<uint32_t> dl_seq{0};
        ustr file_w;
        int fd = -1;
        for (int attempt = 0; !tdir.empty() && attempt < 32 && fd < 0; attempt++) {
            char nm[48];
            snprintf(nm, sizeof nm, "msi%x%04x.tmp", (unsigned)getpid(), (unsigned)dl_seq.fetch_add(1, std::memory_order_relaxed) & 0xFFFFu);
            file_w = tdir + u16(nm);
            std::string u = unix_path(file_w);
            if (u.empty()) break;
            do { fd = open(u.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
            if (fd < 0 && errno != EEXIST) break;
        }
        if (fd >= 0) {
            bool ok = true;
            std::vector<char> buf(65536);
            DWORD n = 0;
            while (ok && rd(h, buf.data(), buf.size(), &n) && n) {
                size_t off = 0;
                while (off < n) {
                    ssize_t w = write(fd, buf.data() + off, n - off);
                    if (w < 0) { if (errno == EINTR) continue; ok = false; break; }
                    if (w == 0) { ok = false; break; }
                    off += (size_t)w;
                }
            }
            if (ok && tt_fd_close_error(fd) != 0) ok = false;
            close(fd);
            if (ok) { out = file_w; downloaded = true; } else delete_file_w(file_w);
        }
    }
    if (h) cl(h);
    cl(s);
    return out;
}

/* the package that maintains or removes an installed product. As Windows: the cached package when it is there
 * and is this product's; otherwise (deleted, or overwritten by another package) the product's registered
 * sources (SourceList: LastUsedSource, Net\N, PackageName), copied into the cache again. err: 1605 for a product
 * that is not installed, 1612 (ERROR_INSTALL_SOURCE_ABSENT) when no source has the package. */
ustr product_maintenance_package(const ustr &code, UINT &err)
{
    bool m;
    err = ERROR_SUCCESS;
    if (!valid_guid(code) || !product_registered(code, &m) || !has_installed_props(props_key(m, squash_guid(code)))) {
        err = E_UNKNOWN_PRODUCT;
        return ustr();
    }
    ustr sq = squash_guid(code), local, pkgcode;
    if (!reg_get_str(userdata_root(), props_key(m, sq), u"LocalPackage", local))
        reg_get_str(userdata_root(), props_key(m, sq), u"ManagedLocalPackage", local);
    reg_get_str(root_of(m), products_key(m) + sq, u"PackageCode", pkgcode);
    if (!local.empty() && package_of_product(local, code, pkgcode, false)) return local;
    ustr sl = products_key(m) + sq + u"\\SourceList", name, last, order;
    reg_get_str(root_of(m), sl, u"PackageName", name);
    /* the last used source first, then the SearchOrder's kinds (default "nmu": network folders, media, URLs);
     * Net and LastUsedSource are REG_EXPAND_SZ (review 122 F7: URL and Media were ignored, Net not expanded) */
    std::vector<std::pair<char16_t, ustr>> srcs;
    if (reg_get_str(root_of(m), sl, u"LastUsedSource", last)) {
        size_t a = last.find(u';'), b = a == ustr::npos ? a : last.find(u';', a + 1);   /* "n;1;C:\\dir\\" */
        if (b != ustr::npos && a == 1) srcs.push_back({ (char16_t)(last[0] | 0x20), expand_env(last.substr(b + 1)) });
    }
    /* the SearchOrder system policy (bug, review 182 F7: it was read from the product's SourceList, where Windows has
     * no such value) */
    if (!installer_policy(u"SearchOrder", order) || order.empty()) order = u"nmu";
    for (char16_t t : order) {
        t |= 0x20;
        if (t == u'n' || t == u'u') {
            ustr k = sl + (t == u'n' ? u"\\Net" : u"\\URL");
            std::vector<ustr> idx = reg_values(root_of(m), k);
            std::sort(idx.begin(), idx.end(), [](const ustr &x, const ustr &y) { return wcstol_u(x) < wcstol_u(y); });
            for (auto &v : idx) { ustr d; if (reg_get_str(root_of(m), k, v, d) && !d.empty()) srcs.push_back({ t, expand_env(d) }); }
        } else if (t == u'm') media_sources(root_of(m), sl + u"\\Media", srcs);
    }
    if (!name.empty())
        for (auto &src : srcs) {
            const ustr &d = src.second;
            if (d.empty()) continue;
            ustr cand, temp;
            if (src.first == u'u') {
                bool downloaded = false;
                cand = fetch_url(d, name, downloaded);
                if (cand.empty()) continue;
                if (downloaded) temp = cand;
            }
            else cand = d + (d.back() == u'\\' ? u"" : u"\\") + name;
            if (!package_of_product(cand, code, pkgcode, true)) { if (!temp.empty()) delete_file_w(temp); continue; }
            /* re-cache it; a cached file that belongs to another product stays theirs */
            ustr fresh = cache_package(cand);
            if (!temp.empty()) delete_file_w(temp);
            /* a downloaded package that cannot be cached is not used from its temporary file, which nothing would
             * delete (bug, review 182 F8: it stayed forever): the next source. A URL source's external
             * cabinets are not fetched: such a product is maintained from its other sources. */
            if (fresh.empty() && !temp.empty()) continue;
            if (fresh.empty()) return cand;
            { MachineWrites mw(true); reg_set_str(userdata_root(), props_key(m, sq), u"LocalPackage", fresh); }
            return fresh;
        }
    err = E_INSTALL_SOURCE_ABSENT;
    return ustr();
}
std::vector<ustr> related_products(const ustr &up)
{
    std::vector<ustr> out;
    ustr sq = squash_guid(up);
    if (sq.empty()) return out;
    auto add_from = [&](HKEY_ r, const ustr &k) {
        for (auto &v : reg_values(r, k)) {
            ustr pc = unsquash_guid(v);
            if (!pc.empty() && std::none_of(out.begin(), out.end(), [&](const ustr &e) { return ieq(e, pc); })) out.push_back(pc);
        }
    };
    for (bool m : { true, false }) add_from(root_of(m), upgrade_key(m) + sq);
    add_from(userdata_root(), INSTALLER_UPGRADE + sq);
    return out;
}
static bool is_source_comp_path(const ustr &v)
{
    return v.size() > 2 && v[0] >= u'0' && v[0] <= u'9' && v[1] >= u'0' && v[1] <= u'9' && v[2] != u':';
}
int component_registered_state(const ustr &comp, const ustr &product, ustr *keypath)
{
    ustr sc = squash_guid(comp);
    if (sc.empty()) return IS_UNKNOWN;
    auto state_of = [](const ustr &v) { return is_source_comp_path(v) ? IS_SOURCE : IS_LOCAL; };
    for (bool m : { true, false }) {
        ustr key = userdata(m) + u"Components\\" + sc;
        if (product.empty()) {
            auto vals = reg_values(userdata_root(), key);
            if (!vals.empty()) {
                ustr v;
                reg_get_str(userdata_root(), key, vals[0], v);
                if (keypath) *keypath = v;
                return state_of(v);
            }
        } else {
            ustr v;
            if (reg_get_str(userdata_root(), key, squash_guid(product), v)) { if (keypath) *keypath = v; return state_of(v); }
        }
    }
    return IS_UNKNOWN;
}
int component_client_count(const ustr &comp, const ustr &except)
{
    ustr sc = squash_guid(comp), se = squash_guid(except);
    int n = 0;
    for (bool m : { true, false }) {
        LONG unreadable;
        for (auto &v : reg_values(userdata_root(), userdata(m) + u"Components\\" + sc, REG_VIEW64, &unreadable)) if (!ieq(v, se)) n++;
        if (unreadable) n++;   /* others may use it: the shared files stay */
    }
    return n;
}
void register_component(Package *p, const Comp &c, const ustr &keypath, bool add)
{
    ustr sc = squash_guid(c.id), sp = squash_guid(p->prop(u"ProductCode"));
    if (sc.empty() || sp.empty()) return;
    bool m = p->per_machine();
    ustr key = userdata(m) + u"Components\\" + sc;
    MachineWrites mw(true);
    if (add) reg_set_str(userdata_root(), key, sp, keypath);
    else {
        reg_delete_value(userdata_root(), key, sp);
        if (reg_key_empty(userdata_root(), key)) reg_delete_tree(userdata_root(), key);
    }
}
static int query_feature_in_ctx(const ustr &sq, const ustr &sid, int ctx, const ustr &feature, bool *found_out = nullptr)
{
    if (found_out) *found_out = false;
    bool machine = (ctx == 4);
    HKEY_ proot = (ctx == 2) ? reg_root(1) : reg_root(2);
    ustr fkey = (ctx == 1) ? managed_features_key(sid) + sq : features_key(machine) + sq;
    ustr fv;
    if (!reg_get_str(proot, fkey, feature, fv)) return IS_UNKNOWN;
    if (found_out) *found_out = true;
    if (!fv.empty() && (fv[0] == u'\x06' || fv[0] == u'\x02')) return IS_ABSENT;
    ustr ud = userdata_for(sid, machine);
    ustr udf;
    if (!reg_get_str(userdata_root(), ud + u"Products\\" + sq + u"\\Features", feature, udf))
        return IS_ADVERTISED;
    size_t sep = udf.find(u'\x02');
    ustr comps_s = (sep == ustr::npos) ? udf : udf.substr(0, sep);
    if (comps_s.empty()) {
        ustr dummy;
        bool has_pkg = reg_get_str(userdata_root(), ud + u"Products\\" + sq + u"\\InstallProperties", u"LocalPackage", dummy) ||
                       (!machine && reg_get_str(userdata_root(), ud + u"Products\\" + sq + u"\\InstallProperties", u"ManagedLocalPackage", dummy));
        return has_pkg ? IS_LOCAL : IS_ADVERTISED;
    }
    if (comps_s.size() < 20) return IS_BADCONFIG;
    bool any_source = false;
    for (size_t pos = 0; pos + 20 <= comps_s.size(); pos += 20) {
        ustr cguid;
        if (!decode_base85_guid_u16(comps_s.data() + pos, cguid)) return IS_ADVERTISED;
        ustr csq = squash_guid(cguid);
        ustr cval;
        if (csq.empty() || !reg_get_str(userdata_root(), ud + u"Components\\" + csq, sq, cval) || cval.empty())
            return IS_ADVERTISED;
        if (is_source_comp_path(cval)) any_source = true;
    }
    return any_source ? IS_SOURCE : IS_LOCAL;
}
int feature_registered_state(const ustr &product, const ustr &feature)
{
    bool m;
    if (!product_registered(product, &m)) return IS_UNKNOWN;
    ustr sq = squash_guid(product);
    int st = query_feature_in_ctx(sq, ustr(), m ? 4 : 2, feature);
    if (!m && st == IS_UNKNOWN) st = query_feature_in_ctx(sq, ustr(), 1, feature);
    return st == IS_UNKNOWN ? IS_ABSENT : st;
}

static DWORD version_dword(const ustr &v)
{
    unsigned a = 0, b = 0, c = 0;
    std::string s = u8(v);
    sscanf(s.c_str(), "%u.%u.%u", &a, &b, &c);
    return (a & 0xFF) << 24 | (b & 0xFF) << 16 | (c & 0xFFFF);
}

void register_user(Package *p)
{
    ustr pc = p->prop(u"ProductCode");
    if (!valid_guid(pc)) return;
    ustr sq = squash_guid(pc);
    bool m = p->per_machine();
    HKEY_ hklm = reg_root(2), hkcu = reg_root(1);
    MachineWrites mw(true);
    ustr key = props_key(m, sq);
    ustr owner = p->prop(u"USERNAME"), company = p->prop(u"COMPANYNAME"), pid = p->prop(u"ProductID");
    bool have_owner = !owner.empty(), have_company = !company.empty();
    if (!have_owner || !have_company) {
        ustr uo, uc;
        if (!have_owner && reg_get_str(hkcu, u"Software\\Microsoft\\MS Setup (ACME)\\User Info", u"DefName", uo)) { owner = uo; have_owner = true; }
        if (!have_company && reg_get_str(hkcu, u"Software\\Microsoft\\MS Setup (ACME)\\User Info", u"DefCompany", uc)) { company = uc; have_company = true; }
    }
    if (!have_owner || !have_company) {
        ustr uo, uc;
        if (!have_owner && reg_get_str(hklm, u"Software\\Microsoft\\Windows NT\\CurrentVersion", u"RegisteredOwner", uo, REG_VIEW64)) { owner = uo; have_owner = true; }
        if (!have_company && reg_get_str(hklm, u"Software\\Microsoft\\Windows NT\\CurrentVersion", u"RegisteredOrganization", uc, REG_VIEW64)) { company = uc; have_company = true; }
    }
    if (!have_owner || !have_company) {
        ustr uo, uc;
        if (!have_owner && reg_get_str(hklm, u"Software\\Microsoft\\Windows\\CurrentVersion", u"RegisteredOwner", uo, REG_VIEW64)) { owner = uo; have_owner = true; }
        if (!have_company && reg_get_str(hklm, u"Software\\Microsoft\\Windows\\CurrentVersion", u"RegisteredOrganization", uc, REG_VIEW64)) { company = uc; have_company = true; }
    }
    if (have_owner) reg_set_str(hklm, key, u"RegOwner", owner, REG_VIEW64);
    if (have_company) reg_set_str(hklm, key, u"RegCompany", company, REG_VIEW64);
    if (!pid.empty()) reg_set_str(hklm, key, u"ProductID", pid, REG_VIEW64);
}

void register_product(Package *p)
{
    ustr pc = p->prop(u"ProductCode"), sq = squash_guid(pc);
    if (sq.empty()) { p->log("RegisterProduct: invalid ProductCode %s", u8(pc).c_str()); return; }
    bool m = p->per_machine();
    HKEY_ hklm = userdata_root();
    MachineWrites mw(true);
    ustr name = p->prop(u"ProductName"), ver = p->prop(u"ProductVersion");
    int lang = 0;
    stoi_strict(p->prop(u"ProductLanguage"), lang);
    /* the cached package, for maintenance and removal */
    ustr local = product_local_package(pc);
    if (!p->package_path.empty() && (local.empty() || !ieq(local, p->package_path))) {
        /* (its old copy goes away first: a program or this run may hold it open) */
        if (!local.empty() && package_of_product(local, pc, registered_package_code(pc), false) && (rb_file(local) || !unlink(unix_path(local).c_str())))
            tt_copy_file_over(wc(p->package_path), wc(local), FALSE);
        else local = cache_package(p->package_path);
    }
    ustr srcdir = p->prop(u"SourceDir");
    if (srcdir.empty() && !p->package_path.empty()) {
        size_t s = p->package_path.find_last_of(u'\\');
        if (s != ustr::npos) srcdir = p->package_path.substr(0, s + 1);
    }
    DWORD est_kb = 0;
    {
        uint64_t msi_pages = 0, file_pages = 0;
        const ustr &pkgf = !local.empty() ? local : p->package_path;
        if (!pkgf.empty()) {
            std::string up = unix_path(pkgf);
            struct stat st;
            if (!up.empty() && stat(up.c_str(), &st) == 0 && st.st_size > 0)
                msi_pages = ((uint64_t)st.st_size + 4095) / 4096;
        }
        for (const auto &fl : p->files) {
            auto cit = p->comps.find(fl.comp);
            if (cit != p->comps.end() && cit->second.action == IS_LOCAL && fl.size > 0)
                file_pages += ((uint64_t)fl.size + 4095) / 4096;
        }
        est_kb = (DWORD)((msi_pages + (file_pages ? file_pages : (msi_pages ? 1 : 0))) * 4);
    }
    /* InstallProperties and the Uninstall key (both live in HKLM even for per-user installs) */
    struct tm tm{}; tt_localtime64(tt_host_clock(CLOCK_REALTIME).sec, &tm);
    char date[16]; snprintf(date, sizeof date, "%04d%02d%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
    for (const ustr &key : { props_key(m, sq), UNINSTALL + pc }) {
        DWORD view = key.compare(0, UNINSTALL.size(), UNINSTALL) == 0 && !package_64bit(p) ? REG_VIEW32 : REG_VIEW64;
        if (key == props_key(m, sq)) reg_set_str(hklm, key, u"LocalPackage", local, view);
        reg_set_str(hklm, key, u"DisplayName", name, view);
        reg_set_str(hklm, key, u"DisplayVersion", ver, view);
        reg_set_str(hklm, key, u"Publisher", p->prop(u"Manufacturer"), view);
        reg_set_str(hklm, key, u"InstallDate", S(date), view);
        reg_set_str(hklm, key, u"InstallLocation", p->prop(u"ARPINSTALLLOCATION"), view);
        reg_set_str(hklm, key, u"InstallSource", srcdir, view);
        bool no_mod = !p->prop(u"ARPNOMODIFY").empty();
        reg_set_str(hklm, key, u"ModifyPath", (no_mod ? u"MsiExec.exe /X" : u"MsiExec.exe /I") + pc, view);
        reg_set_str(hklm, key, u"UninstallString", u"MsiExec.exe /X" + pc, view);
        reg_set_dword(hklm, key, u"Version", version_dword(ver), view);
        reg_set_dword(hklm, key, u"VersionMajor", version_dword(ver) >> 24, view);
        reg_set_dword(hklm, key, u"VersionMinor", (version_dword(ver) >> 16) & 0xFF, view);
        reg_set_dword(hklm, key, u"Language", (DWORD)lang, view);
        reg_set_dword(hklm, key, u"WindowsInstaller", 1, view);
        reg_set_dword(hklm, key, u"EstimatedSize", est_kb, view);
        static const char *const arp_always[][2] = {
            { "ARPAUTHORIZEDCDFPREFIX", "AuthorizedCDFPrefix" }, { "ARPCOMMENTS", "Comments" },
            { "ARPCONTACT", "Contact" }, { "ARPHELPLINK", "HelpLink" }, { "ARPHELPTELEPHONE", "HelpTelephone" },
            { "ARPREADME", "Readme" }, { "ARPSIZE", "Size" }, { "ARPURLINFOABOUT", "URLInfoAbout" },
            { "ARPURLUPDATEINFO", "URLUpdateInfo" } };
        for (auto &a : arp_always) reg_set_str(hklm, key, S(a[1]), p->prop(S(a[0])), view);
        static const char *const arp_opt[][2] = { { "USERNAME", "RegOwner" }, { "COMPANYNAME", "RegCompany" }, { "ProductID", "ProductID" } };
        for (auto &a : arp_opt) { ustr v = p->prop(S(a[0])); if (!v.empty()) reg_set_str(hklm, key, S(a[1]), v, view); }
        if (no_mod) reg_set_dword(hklm, key, u"NoModify", 1, view);
        if (!p->prop(u"ARPNOREPAIR").empty()) reg_set_dword(hklm, key, u"NoRepair", 1, view);
        if (!p->prop(u"ARPNOREMOVE").empty()) reg_set_dword(hklm, key, u"NoRemove", 1, view);
        if (!p->prop(u"ARPSYSTEMCOMPONENT").empty()) reg_set_dword(hklm, key, u"SystemComponent", 1, view);
        if (!p->prop(u"ARPPRODUCTICON").empty()) reg_set_str(hklm, key, u"DisplayIcon", u"C:\\windows\\Installer\\" + pc + u"\\" + p->prop(u"ARPPRODUCTICON"), view);
    }
    reg_set(hklm, userdata(m) + u"Products\\" + sq + u"\\Usage", ustr(), 0, nullptr, (DWORD)-1);
    ustr uc = squash_guid(p->prop(u"UpgradeCode"));
    if (!uc.empty()) reg_set_str(hklm, INSTALLER_UPGRADE + uc, sq, ustr());
    p->log("RegisterProduct: %s (%s) registered %s", u8(pc).c_str(), u8(name).c_str(), m ? "per machine" : "per user");
}

void publish_features(Package *p)
{
    ustr pc = p->prop(u"ProductCode"), sq = squash_guid(pc);
    if (sq.empty()) return;
    bool m = p->per_machine();
    HKEY_ root = root_of(m), hklm = userdata_root();
    MachineWrites mw(true);
    ustr fk = features_key(m) + sq, ufk = userdata(m) + u"Products\\" + sq + u"\\Features";
    for (auto &kv : p->features) {
        const Feature &f = kv.second;
        if (f.level <= 0) {
            reg_delete_value(root, fk, kv.first);
            reg_delete_value(hklm, ufk, kv.first);
            continue;
        }
        int st = (f.action == IS_LOCAL || f.action == IS_SOURCE || f.action == IS_ADVERTISED) ? f.action
            : (f.action == IS_UNKNOWN && (f.installed == IS_LOCAL || f.installed == IS_SOURCE || f.installed == IS_ADVERTISED)) ? f.installed : IS_ABSENT;
        if (st == IS_LOCAL || st == IS_SOURCE || st == IS_ADVERTISED) {
            reg_set_str(root, fk, kv.first, f.parent);
            ustr enc;
            for (const auto &ckv : p->comps) {
                const Comp &c = ckv.second;
                if (c.id.empty()) continue;
                bool in_f = false;
                for (const auto &fn : c.features) if (fn == kv.first) { in_f = true; break; }
                if (!in_f) continue;
                if (st != IS_ADVERTISED && c.action != IS_LOCAL && c.action != IS_SOURCE &&
                    !(c.action == IS_UNKNOWN && (c.installed == IS_LOCAL || c.installed == IS_SOURCE)))
                    continue;
                ustr b85 = encode_base85_guid(c.id);
                if (!b85.empty()) enc += b85;
            }
            reg_set_str(hklm, ufk, kv.first, enc);
        } else {
            reg_set_str(root, fk, kv.first, ustr(u"\x06") + f.parent);
            reg_delete_value(hklm, ufk, kv.first);
        }
    }
}

void publish_product(Package *p)
{
    ustr pc = p->prop(u"ProductCode"), sq = squash_guid(pc);
    if (sq.empty()) return;
    bool m = p->per_machine();
    HKEY_ root = root_of(m), hklm = userdata_root();
    MachineWrites mw(true);
    ustr name = p->prop(u"ProductName"), ver = p->prop(u"ProductVersion"), pkgcode = p->prop(u"PackageCode");
    int lang = 0;
    stoi_strict(p->prop(u"ProductLanguage"), lang);
    ustr local = product_local_package(pc);
    ustr pk = products_key(m) + sq;
    reg_set_str(root, pk, u"ProductName", name);
    reg_set_str(root, pk, u"PackageCode", squash_guid(pkgcode));
    reg_set_dword(root, pk, u"Language", (DWORD)lang);
    reg_set_dword(root, pk, u"Version", version_dword(ver));
    reg_set_dword(root, pk, u"Assignment", m ? 1 : 0);
    reg_set_dword(root, pk, u"AdvertiseFlags", 0x184);
    reg_set_dword(root, pk, u"InstanceType", 0);
    reg_set_dword(root, pk, u"AuthorizedLUAApp", 0);
    { const char16_t cl[] = u":\0"; reg_set(root, pk, u"Clients", 7, cl, sizeof cl); }
    if (!p->prop(u"ARPPRODUCTICON").empty()) reg_set_str(root, pk, u"ProductIcon", u"C:\\windows\\Installer\\" + pc + u"\\" + p->prop(u"ARPPRODUCTICON"));
    /* extract Icon table rows to %APPDATA%\Microsoft\Installer\<ProductCode>\ (per-user) or %WINDIR%\Installer\<ProductCode>\ (machine) */
    if (p->db && p->db->has_table(u"Icon")) {
        std::vector<Ptr<Record>> irows;
        if (!p->db->run(u"SELECT `Name` FROM `Icon`", nullptr, &irows) && !irows.empty()) {
            auto add_bs = [](ustr s) { if (!s.empty() && s.back() != u'\\' && s.back() != u'/') s += u'\\'; return s; };
            ustr root_dir = m ? p->prop(u"WindowsFolder") : p->prop(u"AppDataFolder");
            if (m && root_dir.empty()) root_dir = u"C:\\windows\\";
            ustr base = root_dir.empty() ? ustr() : (add_bs(root_dir) + (m ? u"Installer\\" : u"Microsoft\\Installer\\") + pc + u"\\");
            if (base.size() >= 3 && (base[0] == u'C' || base[0] == u'c') && base[1] == u':' && base[2] == u'\\') {
                for (size_t pos = 3; pos < base.size(); pos++) {
                    if (base[pos] == u'\\') {
                        ustr sub = base.substr(0, pos);
                        api<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW")(wc(sub), nullptr);
                    }
                }
                for (auto &ir : irows) {
                    ustr iname = ir->str(1);
                    if (iname.empty() || iname == u"." || iname == u".." || iname.find_first_of(u"\\/:*?\"<>|") != ustr::npos) continue;
                    std::shared_ptr<Blob> blob;
                    {
                        tt::SysvScopedLock dl(p->db->lock);
                        blob = p->db->stream(u"Icon." + iname);
                    }
                    if (!blob) continue;
                    std::string up = unix_path(base + iname);
                    if (up.empty()) continue;
                    tt_write_file_atomic(up.c_str(), blob->data.data(), blob->data.size(), 0644, true);
                }
            }
        }
    }
    ustr srcdir = p->prop(u"SourceDir"), pkgname;
    if (srcdir.empty() && !p->package_path.empty()) {
        size_t s = p->package_path.find_last_of(u'\\');
        if (s != ustr::npos) srcdir = p->package_path.substr(0, s + 1);
    }
    if (local.empty() || !ieq(p->package_path, local)) {
        size_t s = p->package_path.find_last_of(u'\\');
        pkgname = s == ustr::npos ? p->package_path : p->package_path.substr(s + 1);
        reg_set_str(root, pk + u"\\SourceList", u"PackageName", pkgname);
        ustr lus = u"n;1;" + srcdir;
        reg_set(root, pk + u"\\SourceList", u"LastUsedSource", 2, lus.c_str(), (DWORD)(lus.size() + 1) * 2);
        reg_set(root, pk + u"\\SourceList\\Net", u"1", 2, srcdir.c_str(), (DWORD)(srcdir.size() + 1) * 2);
        reg_set(root, pk + u"\\SourceList\\Media", ustr(), 0, nullptr, (DWORD)-1);
        if (p->db && p->db->has_table(u"Media")) {
            std::vector<Ptr<Record>> mrows;
            if (!p->db->run(u"SELECT `DiskId`, `VolumeLabel`, `DiskPrompt` FROM `Media`", nullptr, &mrows)) {
                for (auto &mr : mrows) {
                    int did = mr->integer(1);
                    if (did == NULLINT) continue;
                    reg_set_str(root, pk + u"\\SourceList\\Media", itos(did), mr->str(2) + u";" + mr->str(3));
                }
            }
        }
    }
    ustr uc = squash_guid(p->prop(u"UpgradeCode"));
    if (!uc.empty()) reg_set_str(root, upgrade_key(m) + uc, sq, ustr());
    if (!p->transforms.empty()) {
        ustr cache = u"C:\\windows\\Installer\\" + pc + u"\\", list;
        for (auto &t : split_semicolons(p->transforms)) {
            ustr x = t;
            if (t[0] != u':' && !(t.size() > cache.size() && ieq(t.substr(0, cache.size()), cache))) {
                x = cache + t.substr(t.find_last_of(u'\\') + 1);
                api<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW")((const WCHAR *)u"C:\\windows\\Installer", nullptr);
                if (api<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW")(wc(cache.substr(0, cache.size() - 1)), nullptr))
                    rb_dir_created(cache.substr(0, cache.size() - 1));
                rb_file(x, true);
                if (!tt_copy_file_over(wc(t), wc(x), FALSE)) x = t;
            }
            if (!list.empty()) list += u';';
            list += x;
        }
        reg_set_str(root, pk, u"Transforms", list);
    }
    else reg_delete_value(root, pk, u"Transforms");
    ustr ud_patches = userdata(m) + u"Products\\" + sq + u"\\Patches";
    if (!reg_key_exists(hklm, ud_patches))
        reg_set_str(hklm, ud_patches, u"AllPatches", ustr());
    if (!p->patches_removed.empty()) unregister_patches(pc, m, p->patches_removed);
    register_patches(p, m);
}

/* ------------------------------------------------------------------ patch registration
 * Products\<product>\Patches: "Patches" (REG_MULTI_SZ, squashed codes in order), <patch> = its transforms
 * UserData\<sid>\Products\<product>\Patches: "AllPatches", <patch>\ State, Uninstallable, Installed, DisplayName, ...
 * UserData\<sid>\Patches\<patch>: LocalPackage (the cached .msp)
 * Classes\Installer\Patches\<patch> (per user: Software\Microsoft\Installer\Patches): SourceList */
static ustr patches_key(bool machine) { return machine ? ustr(u"Software\\Classes\\Installer\\Patches\\") : ustr(u"Software\\Microsoft\\Installer\\Patches\\"); }
static std::vector<ustr> multi_sz(const ustr &v)
{
    std::vector<ustr> out;
    size_t a = 0;
    while (a < v.size()) { size_t b = v.find(u'\0', a); if (b == ustr::npos) b = v.size(); if (b > a) out.push_back(v.substr(a, b - a)); a = b + 1; }
    return out;
}
static void set_multi_sz(HKEY_ root, const ustr &key, const ustr &name, const std::vector<ustr> &list)
{
    ustr d;
    for (auto &x : list) { d += x; d += u'\0'; }
    d += u'\0';
    reg_set(root, key, name, 7, d.data(), (DWORD)d.size() * 2);
}
/* the squashed codes of the product's patches (entries that are no patch code are skipped: callers copy
 * 39-character codes from them) */
static std::vector<ustr> registered_patch_list(bool m, const ustr &sq)
{
    ustr v;
    reg_get_str(root_of(m), products_key(m) + sq + u"\\Patches", u"Patches", v);
    std::vector<ustr> out;
    for (auto &x : multi_sz(v)) if (x.size() == 32 && unsquash_guid(x).size() == 38 && valid_guid(unsquash_guid(x))) out.push_back(x);
    return out;
}
/* C:\windows\Installer\<name>.msp, nothing else (no folders, no ..) */
static bool cached_patch_path(const ustr &p)
{
    static const char16_t pre[] = u"C:\\windows\\Installer\\";
    size_t n = sizeof pre / 2 - 1;
    if (p.size() <= n + 4 || !ieq(p.substr(0, n), ustr(pre)) || !ieq(p.substr(p.size() - 4), u".msp")) return false;
    for (size_t i = n; i < p.size(); i++) if (p[i] == u'\\' || p[i] == u'/' || p[i] == u':') return false;
    return p.find(u"..") == ustr::npos;
}
ustr product_transforms(const ustr &code)
{
    bool m;
    ustr v;
    if (product_registered(code, &m)) reg_get_str(root_of(m), products_key(m) + squash_guid(code), u"Transforms", v);
    return v;
}
std::vector<std::pair<ustr, ustr>> product_patches(const ustr &code)
{
    std::vector<std::pair<ustr, ustr>> out;
    bool m;
    if (!product_registered(code, &m)) return out;
    for (auto &sp : registered_patch_list(m, squash_guid(code))) {
        ustr local;
        reg_get_str(userdata_root(), userdata(m) + u"Patches\\" + sp, u"LocalPackage", local);
        if (!local.empty()) out.push_back({ unsquash_guid(sp), local });
    }
    return out;
}
void register_patches(Package *p, bool m)
{
    ustr sq = squash_guid(p->prop(u"ProductCode"));
    HKEY_ root = root_of(m), hklm = userdata_root();
    MachineWrites mw(true);
    ustr pk = products_key(m) + sq + u"\\Patches", ud = userdata(m) + u"Products\\" + sq + u"\\Patches";
    std::vector<ustr> list = registered_patch_list(m, sq);
    int64_t now_sec = tt_host_clock(CLOCK_REALTIME).sec;
    struct tm tm{}; tt_localtime64(now_sec, &tm);
    char date[16]; snprintf(date, sizeof date, "%04d%02d%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
    for (auto &pi : p->patches) {
        ustr sp = squash_guid(pi.code);
        if (sp.empty()) continue;
        /* a registered patch: its state (superseded or obsoleted by another patch, or applied again) */
        if (pi.registered) { reg_set_dword(hklm, ud + u"\\" + sp, u"State", pi.state); continue; }
        /* the cached patch package (one per patch, shared by the products it is applied to) */
        ustr local;
        reg_get_str(hklm, userdata(m) + u"Patches\\" + sp, u"LocalPackage", local);
        if (local.empty()) {
            api<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW")((const WCHAR *)u"C:\\windows\\Installer", nullptr);
            /* a new name: never over another cached package (Bug: CopyFile overwrote a name already taken) */
            uint32_t seed = (uint32_t)((uint64_t)now_sec ^ ((uint64_t)getpid() << 16) ^ (uintptr_t)&pi ^ std::hash<std::u16string>()(sp));
            bool ok = false;
            for (int tries = 0; tries < 64 && !ok; tries++) {
                char n[32];
                seed = seed * 1103515245u + 12345u + (uint32_t)tries;
                snprintf(n, sizeof n, "%08x.msp", seed);
                local = u"C:\\windows\\Installer\\" + S(n);
                ok = tt_copy_file_over(wc(pi.source), wc(local), TRUE);
                if (ok) { std::string u = unix_path(local); rb_push([u]() { unlink(u.c_str()); }); }
                if (!ok && tt_get_last_error() != ERROR_FILE_EXISTS && tt_get_last_error() != ERROR_ALREADY_EXISTS) break;
            }
            if (!ok) {
                p->log("Patch %s: cannot cache %s", u8(pi.code).c_str(), u8(pi.source).c_str());
                continue;
            }
            reg_set_str(hklm, userdata(m) + u"Patches\\" + sp, u"LocalPackage", local);
        }
        pi.local = local;
        reg_set_str(root, pk, sp, pi.transforms);
        reg_set_dword(hklm, ud + u"\\" + sp, u"State", pi.state);
        reg_set_dword(hklm, ud + u"\\" + sp, u"Uninstallable", pi.uninstallable);
        reg_set_dword(hklm, ud + u"\\" + sp, u"LUAEnabled", 0);
        reg_set_dword(hklm, ud + u"\\" + sp, u"PatchType", 0);
        reg_set_str(hklm, ud + u"\\" + sp, u"Installed", S(date));
        reg_set_str(hklm, ud + u"\\" + sp, u"DisplayName", pi.display_name);
        reg_set_str(hklm, ud + u"\\" + sp, u"MoreInfoURL", pi.more_info);
        size_t s = pi.source.find_last_of(u'\\');
        reg_set_str(root, patches_key(m) + sp + u"\\SourceList", u"PackageName", s == ustr::npos ? pi.source : pi.source.substr(s + 1));
        reg_set_str(root, patches_key(m) + sp + u"\\SourceList", u"LastUsedSource", u"n;1;" + (s == ustr::npos ? ustr() : pi.source.substr(0, s + 1)));
        if (std::none_of(list.begin(), list.end(), [&](const ustr &e) { return ieq(e, sp); })) list.push_back(sp);
        pi.registered = true;
        p->log("RegisterPatch: %s cached as %s", u8(pi.code).c_str(), u8(local).c_str());
    }
    if (list.empty()) return;
    set_multi_sz(root, pk, u"Patches", list);
    set_multi_sz(hklm, ud, u"AllPatches", list);
}
/* the patches of a product go (all, or those listed); the cached package goes with the last product using it */
void unregister_patches(const ustr &product, bool m, const std::vector<ustr> &only)
{
    ustr sq = squash_guid(product);
    HKEY_ root = root_of(m), hklm = userdata_root();
    MachineWrites mw(true);
    ustr pk = products_key(m) + sq + u"\\Patches", ud = userdata(m) + u"Products\\" + sq + u"\\Patches";
    std::vector<ustr> list = registered_patch_list(m, sq), keep;
    for (auto &sp : list) {
        bool go = only.empty();
        for (auto &o : only) if (ieq(squash_guid(o), sp)) go = true;
        if (!go) { keep.push_back(sp); continue; }
        reg_delete_value(root, pk, sp);
        reg_delete_tree(hklm, ud + u"\\" + sp);
        LONG unreadable;
        std::vector<ustr> others = reg_subkeys(hklm, userdata(m) + u"Products", REG_VIEW64, &unreadable);
        bool used = unreadable != 0;
        for (auto &k : others)
            if (!ieq(k, sq) && reg_key_exists(hklm, userdata(m) + u"Products\\" + k + u"\\Patches\\" + sp)) used = true;
        if (used) continue;
        ustr local;
        reg_get_str(hklm, userdata(m) + u"Patches\\" + sp, u"LocalPackage", local);
        /* only a package of the Installer's cache (the value is registry data) */
        if (cached_patch_path(local) && !rb_file(local)) unlink(unix_path(local).c_str());   /* (DeleteFile fails: this run has it open) */
        reg_delete_tree(hklm, userdata(m) + u"Patches\\" + sp);
        reg_delete_tree(root, patches_key(m) + sp);
    }
    if (keep.empty()) { reg_delete_tree(root, pk); reg_delete_tree(hklm, ud); }
    else { set_multi_sz(root, pk, u"Patches", keep); set_multi_sz(hklm, ud, u"AllPatches", keep); }
}

void unregister_product(Package *p)
{
    ustr pc = p->prop(u"ProductCode"), sq = squash_guid(pc);
    if (sq.empty()) return;
    bool m = p->per_machine();
    if (!product_registered(pc, &m)) {
        if (reg_key_exists(reg_root(2), products_key(true) + sq)) m = true;
        else if (reg_key_exists(reg_root(1), products_key(false) + sq)) m = false;
        else return;
    }
    HKEY_ root = root_of(m), hklm = userdata_root();
    MachineWrites mw(true);
    ustr local = product_local_package(pc);
    unregister_patches(pc, m);
    reg_delete_tree(root, products_key(m) + sq);
    reg_delete_tree(root, features_key(m) + sq);
    reg_delete_tree(hklm, userdata(m) + u"Products\\" + sq);
    /* in both views: a prefix migrated to the WOW64 views keeps a copy of a 32-bit package's key in the
     * 64-bit view, and a ProductCode's key belongs to this product alone */
    reg_delete_tree(hklm, UNINSTALL + pc, REG_VIEW64);
    reg_delete_tree(hklm, UNINSTALL + pc, REG_VIEW32);
    ustr uc = squash_guid(p->prop(u"UpgradeCode"));
    if (!uc.empty()) {
        reg_delete_value(root, upgrade_key(m) + uc, sq);
        if (reg_key_empty(root, upgrade_key(m) + uc)) reg_delete_tree(root, upgrade_key(m) + uc);
        reg_delete_value(hklm, INSTALLER_UPGRADE + uc, sq);
        if (reg_key_empty(hklm, INSTALLER_UPGRADE + uc)) reg_delete_tree(hklm, INSTALLER_UPGRADE + uc);
    }
    /* only the product's own cached package (review 122 F2: a shared one from before unique names is another's) */
    if (!local.empty() && package_of_product(local, pc, squash_guid(p->prop(u"PackageCode")), false) && !rb_file(local))
        unlink(unix_path(local).c_str());   /* (DeleteFile fails: this run has it open) */
    /* remove published icon / cached transform directories rollback-safely for this ProductCode */
    {
        auto add_bs = [](ustr s) { if (!s.empty() && s.back() != u'\\' && s.back() != u'/') s += u'\\'; return s; };
        auto remove_cache_dir = [](const ustr &dir) {
            if (dir.empty()) return;
            std::string ud = unix_path(dir);
            if (ud.empty()) return;
            if (DIR *dh = opendir(ud.c_str())) {
                while (struct dirent *de = readdir(dh)) {
                    if (de->d_name[0] == '.' && (!de->d_name[1] || (de->d_name[1] == '.' && !de->d_name[2]))) continue;
                    if (!rb_file(dir + u"\\" + u16(de->d_name)) && !rb_refused())
                        unlink((ud + "/" + de->d_name).c_str());
                }
                closedir(dh);
            }
            if (!rmdir(ud.c_str())) rb_dir_removed(dir);
        };
        ustr root_dir = m ? p->prop(u"WindowsFolder") : p->prop(u"AppDataFolder");
        if (m && root_dir.empty()) root_dir = u"C:\\windows\\";
        ustr base = root_dir.empty() ? ustr() : (add_bs(root_dir) + (m ? u"Installer\\" : u"Microsoft\\Installer\\") + pc);
        ustr win_inst = u"C:\\windows\\Installer\\" + pc;
        remove_cache_dir(base);
        if (!ieq(base, win_inst)) remove_cache_dir(win_inst);
    }
    p->log("UnregisterProduct: %s removed", u8(pc).c_str());
}

/* every registered product: (code, machine) */
static std::vector<std::pair<ustr, bool>> all_products()
{
    std::vector<std::pair<ustr, bool>> out;
    std::unordered_set<ustr> seen;
    auto add = [&](const ustr &sq, bool m) {
        ustr pc = unsquash_guid(sq);
        if (!pc.empty() && seen.insert(upper(pc)).second) out.push_back({ std::move(pc), m });
    };
    for (auto &k : reg_subkeys(reg_root(2), u"Software\\Classes\\Installer\\Products")) add(k, true);
    for (auto &k : reg_subkeys(reg_root(2), managed_products_key())) add(k, false);
    for (auto &k : reg_subkeys(reg_root(1), u"Software\\Microsoft\\Installer\\Products")) add(k, false);
    for (bool m : { true, false })
        for (auto &k : reg_subkeys(userdata_root(), userdata(m) + u"Products"))
            if (reg_key_exists(userdata_root(), props_key(m, k))) add(k, m);
    return out;
}
static const std::vector<std::pair<ustr, bool>> &all_products_cached()
{
    thread_local uint64_t cache_gen = 0;
    thread_local std::vector<std::pair<ustr, bool>> cache;
    uint64_t g1 = tt_reg_generation();
    if (cache_gen && cache_gen == g1) return cache;
    auto fresh = all_products();
    uint64_t g2 = tt_reg_generation();
    cache = std::move(fresh);
    cache_gen = (g1 == g2) ? g1 : 0;
    return cache;
}

static bool product_in_ctx(const ustr &sq, const ustr &sid, int ctx, bool *has_props_out = nullptr)
{
    bool mach = (ctx == 4);
    ustr pkey = userdata_for(sid, mach) + u"Products\\" + sq + u"\\InstallProperties";
    bool key_exists = reg_key_exists(userdata_root(), pkey);
    bool hp = key_exists && has_installed_props(pkey);
    if (has_props_out) *has_props_out = key_exists;
    if (ctx == 1) {
        ustr mlp;
        bool has_mlp = key_exists && reg_get_str(userdata_root(), pkey, u"ManagedLocalPackage", mlp);
        return has_mlp || reg_key_exists(reg_root(2), managed_products_key(sid) + sq);
    }
    if (ctx == 2) {
        bool foreign_sid = !sid.empty() && !ieq(sid, user_sid());
        bool hk = !foreign_sid && reg_key_exists(reg_root(1), products_key(false) + sq);
        return hk || hp;
    }
    return reg_key_exists(reg_root(2), products_key(true) + sq) || hp;
}

/* MsiGetProductInfo attributes */
static UINT product_info(const ustr &code, const ustr &attr, ustr &v, int force_ctx = 0, const ustr &sid = ustr(), ustr *raw_bad_out = nullptr)
{
    if (!valid_guid(code)) return ERROR_INVALID_PARAMETER;
    if (attr.empty()) return force_ctx ? ERROR_INVALID_PARAMETER : (UINT)E_UNKNOWN_PROPERTY;
    ustr sq = squash_guid(code);
    bool found = false, has_props = false;
    int matched_ctx = 0;
    HKEY_ prod_root = nullptr;
    ustr prod_key, pkey;
    struct CtxTry { int ctx; bool mach; HKEY_ proot; ustr pbase; };
    CtxTry tries[3] = {
        { 2, false, reg_root(1), products_key(false) + sq },
        { 1, false, reg_root(2), managed_products_key(sid) + sq },
        { 4, true,  reg_root(2), products_key(true) + sq },
    };
    for (auto &t : tries) {
        if (force_ctx && t.ctx != force_ctx) continue;
        bool hp = false;
        if (product_in_ctx(sq, sid, t.ctx, &hp)) {
            found = true; has_props = hp; matched_ctx = t.ctx;
            prod_root = t.proot; prod_key = t.pbase;
            pkey = userdata_for(sid, t.mach) + u"Products\\" + sq + u"\\InstallProperties";
            break;
        }
    }
    if (!found) return E_UNKNOWN_PRODUCT;
    static const char *const from_props[][2] = {
        { "VersionString", "DisplayVersion" }, { "InstalledProductName", "DisplayName" }, { "InstallLocation", "InstallLocation" },
        { "InstallSource", "InstallSource" }, { "LocalPackage", "LocalPackage" }, { "Publisher", "Publisher" }, { "InstallDate", "InstallDate" },
        { "HelpLink", "HelpLink" }, { "HelpTelephone", "HelpTelephone" }, { "URLInfoAbout", "URLInfoAbout" }, { "URLUpdateInfo", "URLUpdateInfo" },
        { "VersionMinor", "VersionMinor" }, { "VersionMajor", "VersionMajor" }, { "ProductID", "ProductID" }, { "RegCompany", "RegCompany" },
        { "RegOwner", "RegOwner" }, { "DisplayName", "DisplayName" } };
    static const char *const from_products[][2] = {
        { "ProductName", "ProductName" }, { "PackageCode", "PackageCode" }, { "Version", "Version" }, { "Language", "Language" },
        { "Transforms", "Transforms" }, { "AssignmentType", "Assignment" }, { "ProductIcon", "ProductIcon" }, { "InstanceType", "InstanceType" },
        { "AuthorizedLUAApp", "AuthorizedLUAApp" } };
    for (auto &a : from_props)
        if (attr == S(a[0])) {
            if (!has_props) return E_UNKNOWN_PROPERTY;
            if (matched_ctx == 1 && attr == u"LocalPackage") {
                if (!reg_get_str(userdata_root(), pkey, u"ManagedLocalPackage", v))
                    reg_get_str(userdata_root(), pkey, u"LocalPackage", v);
            } else {
                reg_get_str(userdata_root(), pkey, S(a[1]), v);
            }
            return ERROR_SUCCESS;
        }
    for (auto &a : from_products)
        if (attr == S(a[0])) {
            if (!reg_key_exists(prod_root, prod_key)) return E_UNKNOWN_PRODUCT;
            if (attr == u"PackageCode") {
                HKEY_ hk = nullptr;
                if (!api<open_t>("advapi32", "RegOpenKeyExW")(prod_root, wc(prod_key), 0, 0x20019 | REG_VIEW64, &hk)) {
                    typedef LONG (WINAPI *q_t)(HKEY_, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
                    DWORD tp = 0, sz = 0;
                    if (!api<q_t>("advapi32", "RegQueryValueExW")(hk, wc(u"PackageCode"), nullptr, &tp, nullptr, &sz)) {
                        if (tp == 4 /* REG_DWORD */ && sz == 4) {
                            DWORD dv = 0;
                            api<q_t>("advapi32", "RegQueryValueExW")(hk, wc(u"PackageCode"), nullptr, &tp, (BYTE *)&dv, &sz);
                            v = itos((long long)dv);
                            close_key(hk);
                            return ERROR_SUCCESS;
                        }
                        if (tp == 1 || tp == 2) {
                            std::vector<uint8_t> d;
                            if (!tt_sized_read(sz, ERROR_MORE_DATA, [&](DWORD &n) { d.assign((size_t)n + 4, 0); return api<q_t>("advapi32", "RegQueryValueExW")(hk, wc(u"PackageCode"), nullptr, &tp, d.data(), &n); })) {
                                ustr raw = wz((const WCHAR *)d.data());
                                close_key(hk);
                                if (raw.empty()) { v.clear(); return ERROR_SUCCESS; }
                                ustr u = unsquash_guid(raw);
                                if (u.empty()) {
                                    if (raw_bad_out) *raw_bad_out = raw;
                                    return E_BAD_CONFIGURATION;
                                }
                                v = u;
                                return ERROR_SUCCESS;
                            }
                        }
                    }
                    close_key(hk);
                }
                v.clear();
                return ERROR_SUCCESS;
            }
            reg_get_str(prod_root, prod_key, S(a[1]), v);
            return ERROR_SUCCESS;
        }
    if (attr == u"PackageName") {
        if (!reg_key_exists(prod_root, prod_key + u"\\SourceList")) return E_UNKNOWN_PRODUCT;
        reg_get_str(prod_root, prod_key + u"\\SourceList", u"PackageName", v);
        return ERROR_SUCCESS;
    }
    if (attr == u"LastUsedSource") {
        if (!reg_key_exists(prod_root, prod_key)) return E_UNKNOWN_PRODUCT;
        reg_get_str(prod_root, prod_key + u"\\SourceList", u"LastUsedSource", v);
        size_t s = v.find(u';', v.find(u';') + 1);
        if (s != ustr::npos) v = v.substr(s + 1);
        return ERROR_SUCCESS;
    }
    if (attr == u"State") { v = has_props ? u"5" : u"1"; return ERROR_SUCCESS; }
    return E_UNKNOWN_PROPERTY;
}

static int query_product_state(const ustr &code)
{
    if (!valid_guid(code)) return code.size() == 38 ? IS_UNKNOWN : IS_INVALIDARG;
    tt_set_last_error(ERROR_SUCCESS);
    ustr sq = squash_guid(code);
    bool has_mach_prod = reg_key_exists(reg_root(2), products_key(true) + sq);
    bool has_user_prod = reg_key_exists(reg_root(1), products_key(false) + sq) ||
                         reg_key_exists(reg_root(2), managed_products_key() + sq);
    bool has_mach_props = reg_key_exists(userdata_root(), props_key(true, sq));
    bool has_user_props = reg_key_exists(userdata_root(), props_key(false, sq));
    ustr wi;
    bool has_mach_wi = has_mach_props && reg_get_str(userdata_root(), props_key(true, sq), u"WindowsInstaller", wi);
    bool has_user_wi = has_user_props && reg_get_str(userdata_root(), props_key(false, sq), u"WindowsInstaller", wi);
    if ((has_mach_wi && has_mach_prod) || (has_user_wi && has_user_prod)) return IS_DEFAULT;
    if (has_mach_wi || has_user_wi) return IS_ABSENT;
    if (has_mach_prod || has_user_prod) return IS_ADVERTISED;
    return IS_UNKNOWN;
}

} // namespace msi

using namespace msi;


/* ------------------------------------------------------------------ UI and logging */

static WINAPI int tt_MsiSetInternalUI(int level, void **hwnd)
{
    tt::ScopedLock l(ui_lock);
    int old = ui.level;
    int base = level & 0xF;
    if (base > 5 || (level & ~0x3FF)) return 0;   /* INSTALLUILEVEL_NOCHANGE */
    if (base != 0) ui.level = level;
    else if (level & ~0xF) ui.level = (ui.level & 0xF) | (level & ~0xF);
    return old;
}
static WINAPI void *tt_MsiSetExternalUIW(void *handler, DWORD filter, void *ctx)
{
    if (handler && !tt_code_callable(handler)) return nullptr;
    tt::ScopedLock l(ui_lock);
    void *old = ui.handler_ansi ? nullptr : ui.handler;
    ui.handler = handler; ui.filter = filter; ui.context = ctx; ui.handler_ansi = false;
    return old;
}
static WINAPI void *tt_MsiSetExternalUIA(void *handler, DWORD filter, void *ctx)
{
    if (handler && !tt_code_callable(handler)) return nullptr;
    tt::ScopedLock l(ui_lock);
    void *old = ui.handler_ansi ? ui.handler : nullptr;
    ui.handler = handler; ui.filter = filter; ui.context = ctx; ui.handler_ansi = true;
    return old;
}
static WINAPI UINT tt_MsiSetExternalUIRecord(void *handler, DWORD filter, void *ctx, void **prev)
{
    if (handler && !tt_code_callable(handler)) return ERROR_INVALID_PARAMETER;
    if (prev && !tt_mem_writable(prev, sizeof(*prev))) return ERROR_INVALID_PARAMETER;
    void *old = nullptr;
    {
        tt::ScopedLock l(ui_lock);
        old = ui.rec_handler;
        ui.rec_handler = handler; ui.rec_filter = filter; ui.rec_context = ctx;
    }
    if (prev) *prev = old;
    return ERROR_SUCCESS;
}
static UINT enable_log(DWORD mode, const ustr &path, DWORD attrs, bool have_path, bool check_create = false)
{
    if (!have_path || path.empty() || !mode) {
        tt::SysvScopedLock l(ui_lock);
        ui.log_gen++;   /* open package logs reopen (this call may truncate their file) */
        ui.log_path.clear(); ui.log_mode = 0;
        return ERROR_SUCCESS;
    }
    std::string u = unix_path(path);
    if (u.empty()) {
        tt::SysvScopedLock l(ui_lock);
        ui.log_gen++;
        if (check_create) return ERROR_INVALID_PARAMETER;
        ui.log_path.clear(); ui.log_mode = mode;
        return ERROR_SUCCESS;
    }
    /* Open off-lock with O_NONBLOCK|O_NOFOLLOW + S_ISREG so a FIFO cannot deadlock ui_lock */
    int flags = O_WRONLY | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC | ((attrs & 1) ? O_APPEND : O_TRUNC);
    int fd = -1;
    if (!tt_save_share_check(u.c_str())) do { fd = open(u.c_str(), flags, 0644); } while (fd < 0 && errno == EINTR);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); fd = -1; }
        else {
            close(fd);
            fd = 0;
        }
    }
    if (fd < 0 && check_create) {
        tt::SysvScopedLock l(ui_lock);
        ui.log_gen++;
        return E_INSTALL_LOG_FAILURE;
    }
    tt::SysvScopedLock l(ui_lock);
    ui.log_gen++;
    ui.log_path = u; ui.log_mode = mode; ui.log_append = attrs & 1;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnableLogW(DWORD mode, const WCHAR *path, DWORD attrs) { return enable_log(mode, wz(path), attrs, path != nullptr); }
static WINAPI UINT tt_MsiEnableLogA(DWORD mode, const char *path, DWORD attrs) { return enable_log(mode, ansi_to_u16(path), attrs, path != nullptr); }

/* ------------------------------------------------------------------ installing */

static UINT install_product(const ustr &path, const ustr &cmdline)
{
    if (path.empty()) return 3 /* ERROR_PATH_NOT_FOUND */;
    /* Windows MSI rejects relative package paths containing parent traversal ("..\\...") */
    bool is_abs = (path.size() >= 2 && path[1] == u':') || (!path.empty() && (path[0] == u'\\' || path[0] == u'/'));
    if (!is_abs) {
        size_t pos = 0;
        while (pos < path.size()) {
            size_t sep = path.find_first_of(u"\\/", pos);
            ustr seg = (sep == ustr::npos) ? path.substr(pos) : path.substr(pos, sep - pos);
            if (seg == u"..") return 2 /* ERROR_FILE_NOT_FOUND */;
            if (sep == ustr::npos) break;
            pos = sep + 1;
        }
    }
    return install_package(path, cmdline);
}
static WINAPI UINT tt_MsiInstallProductW(const WCHAR *path, const WCHAR *cl) { if (!path) return ERROR_INVALID_PARAMETER; return install_product(wz(path), wz(cl)); }
static WINAPI UINT tt_MsiInstallProductA(const char *path, const char *cl) { if (!path) return ERROR_INVALID_PARAMETER; return install_product(ansi_to_u16(path), ansi_to_u16(cl)); }

static UINT configure_product(const ustr &code, int level, int state, const ustr &cl)
{
    if (!valid_guid(code)) return code.size() == 38 ? (UINT)E_UNKNOWN_PRODUCT : ERROR_INVALID_PARAMETER;
    UINT err;
    ustr pkg = product_maintenance_package(code, err);
    if (pkg.empty()) return log_failure(err, code);
    ustr c = cl;
    switch (state) {
    case IS_ABSENT: c = u"REMOVE=ALL " + c; break;
    case IS_LOCAL: case IS_SOURCE: c = u"ADDLOCAL=ALL " + c; break;
    case IS_DEFAULT: break;
    case IS_ADVERTISED: case IS_UNKNOWN: break;
    default: return ERROR_INVALID_PARAMETER;
    }
    return install_package(pkg, c);
}
static WINAPI UINT tt_MsiConfigureProductExW(const WCHAR *code, int level, int state, const WCHAR *cl) { if (!code) return ERROR_INVALID_PARAMETER; return configure_product(wz(code), level, state, wz(cl)); }
static WINAPI UINT tt_MsiConfigureProductExA(const char *code, int level, int state, const char *cl) { if (!code) return ERROR_INVALID_PARAMETER; return configure_product(ansi_to_u16(code), level, state, ansi_to_u16(cl)); }
static WINAPI UINT tt_MsiConfigureProductW(const WCHAR *code, int level, int state) { return tt_MsiConfigureProductExW(code, level, state, nullptr); }
static WINAPI UINT tt_MsiConfigureProductA(const char *code, int level, int state) { return tt_MsiConfigureProductExA(code, level, state, nullptr); }
static ustr reinstall_mode(DWORD mode)
{
    static const struct { DWORD bit; char16_t c; } m[] = { { 2, u'p' }, { 4, u'o' }, { 8, u'e' }, { 0x10, u'd' }, { 0x20, u'c' }, { 0x40, u'a' },
        { 0x80, u'm' }, { 0x100, u'u' }, { 0x200, u's' }, { 0x400, u'v' } };
    ustr r;
    for (auto &x : m) if (mode & x.bit) r += x.c;
    return r;
}
static WINAPI UINT tt_MsiReinstallProductW(const WCHAR *code, DWORD mode)
{
    if (!code || !valid_guid(wz(code))) return ERROR_INVALID_PARAMETER;
    UINT err;
    ustr pkg = product_maintenance_package(wz(code), err);
    if (pkg.empty()) return log_failure(err, wz(code));
    return install_package(pkg, u"REINSTALL=ALL REINSTALLMODE=" + reinstall_mode(mode));
}
static WINAPI UINT tt_MsiReinstallProductA(const char *code, DWORD mode) { ustr w = ansi_to_u16(code); return tt_MsiReinstallProductW(code ? wc(w) : nullptr, mode); }
static ustr quoted(const ustr &v);
static UINT reinstall_feature_impl(const ustr &product, const ustr &feature, DWORD mode)
{
    if (!valid_guid(product) || feature.empty()) return ERROR_INVALID_PARAMETER;
    if (!product_registered(product)) return E_UNKNOWN_PRODUCT;
    UINT err = 0;
    ustr pkg = product_maintenance_package(product, err);
    if (pkg.empty()) return log_failure(err, product);
    return install_package(pkg, u"REINSTALL=" + quoted(feature) + u" REINSTALLMODE=" + reinstall_mode(mode));
}
static WINAPI UINT tt_MsiReinstallFeatureW(const WCHAR *product, const WCHAR *feature, DWORD mode)
{
    ustr pw, fw;
    if (!probe_wstr(product, pw) || !probe_wstr(feature, fw)) return ERROR_INVALID_PARAMETER;
    return reinstall_feature_impl(pw, fw, mode);
}
static WINAPI UINT tt_MsiReinstallFeatureA(const char *product, const char *feature, DWORD mode)
{
    std::string pa, fa;
    if (!probe_astr(product, pa) || !probe_astr(feature, fa)) return ERROR_INVALID_PARAMETER;
    return reinstall_feature_impl(ansi_to_u16(pa.c_str()), ansi_to_u16(fa.c_str()), mode);
}
static WINAPI UINT tt_MsiOpenProductW(const WCHAR *code, DWORD *ph)
{
    ustr cw;
    if (!probe_wstr(code, cw) || !ph || !tt_mem_writable(ph, sizeof(DWORD)) || !valid_guid(cw)) return ERROR_INVALID_PARAMETER;
    UINT err;
    ustr pkg = product_maintenance_package(cw, err);
    if (pkg.empty()) return err == E_INSTALL_SOURCE_ABSENT ? (UINT)E_UNKNOWN_PRODUCT : err;
    return api<UINT (WINAPI *)(const WCHAR *, DWORD *)>("msi", "MsiOpenPackageW")(wc(pkg), ph);
}
static WINAPI UINT tt_MsiOpenProductA(const char *code, DWORD *ph)
{
    std::string ca;
    if (!probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    ustr w = ansi_to_u16(ca.c_str());
    return tt_MsiOpenProductW(wc(w), ph);
}

/* ------------------------------------------------------------------ product queries */

static WINAPI int tt_MsiQueryProductStateW(const WCHAR *code)
{
    ustr cw;
    return probe_wstr(code, cw) ? query_product_state(cw) : IS_INVALIDARG;
}
static WINAPI int tt_MsiQueryProductStateA(const char *code)
{
    std::string ca;
    return probe_astr(code, ca) ? query_product_state(ansi_to_u16(ca.c_str())) : IS_INVALIDARG;
}
static WINAPI UINT tt_MsiGetProductInfoW(const WCHAR *code, const WCHAR *attr, WCHAR *buf, DWORD *len)
{
    ustr cw, aw;
    if (!probe_wstr(code, cw) || !probe_wstr(attr, aw)) return ERROR_INVALID_PARAMETER;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr v, raw_bad;
    UINT r = product_info(cw, aw, v, 0, ustr(), &raw_bad);
    if (r == E_BAD_CONFIGURATION && !raw_bad.empty() && buf && len && *len > raw_bad.size() && tt_mem_writable(buf, (raw_bad.size() + 1) * 2))
        memcpy(buf, raw_bad.c_str(), (raw_bad.size() + 1) * 2);
    if (r) return r;
    if (buf && len && *len <= v.size()) { *len = (DWORD)v.size(); return ERROR_MORE_DATA; }
    return copy_out_w(v, buf, len);
}
static WINAPI UINT tt_MsiGetProductInfoA(const char *code, const char *attr, char *buf, DWORD *len)
{
    std::string ca, aa;
    if (!probe_astr(code, ca) || !probe_astr(attr, aa)) return ERROR_INVALID_PARAMETER;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr v, raw_bad;
    UINT r = product_info(ansi_to_u16(ca.c_str()), ansi_to_u16(aa.c_str()), v, 0, ustr(), &raw_bad);
    if (r == E_BAD_CONFIGURATION && !raw_bad.empty() && buf && len) {
        std::string rb = u16_to_ansi(raw_bad);
        if (*len > rb.size() && tt_mem_writable(buf, rb.size() + 1)) memcpy(buf, rb.c_str(), rb.size() + 1);
    }
    if (r) return r;
    std::string a = u16_to_ansi(v);
    if (buf && len && *len <= a.size()) { *len = (DWORD)a.size(); return ERROR_MORE_DATA; }
    return copy_out_a(v, buf, len);
}
static WINAPI UINT tt_MsiGetProductInfoExW(const WCHAR *code, const WCHAR *sid, int ctx, const WCHAR *attr, WCHAR *buf, DWORD *len)
{
    if (!code || !attr || (sid && ctx == 4 /* MSIINSTALLCONTEXT_MACHINE */)) return ERROR_INVALID_PARAMETER;
    if (ctx != 1 && ctx != 2 && ctx != 4) return ERROR_INVALID_PARAMETER;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    if (!valid_guid(wz(code))) return ERROR_INVALID_PARAMETER;
    ustr v;
    UINT r = product_info(wz(code), wz(attr), v, ctx, sid ? wz(sid) : ustr());
    return r ? r : copy_out_w(v, buf, len);
}
static WINAPI UINT tt_MsiGetProductInfoExA(const char *code, const char *sid, int ctx, const char *attr, char *buf, DWORD *len)
{
    std::string ca, sa, aa;
    if (!probe_astr(code, ca) || !probe_astr(attr, aa) || (sid && !probe_astr(sid, sa))) return ERROR_INVALID_PARAMETER;
    if (sid && ctx == 4 /* MSIINSTALLCONTEXT_MACHINE */) return ERROR_INVALID_PARAMETER;
    if (ctx != 1 && ctx != 2 && ctx != 4) return ERROR_INVALID_PARAMETER;
    if (buf && !len) return ERROR_INVALID_PARAMETER;
    ustr cw = ansi_to_u16(ca.c_str());
    if (!valid_guid(cw)) return ERROR_INVALID_PARAMETER;
    ustr v;
    UINT r = product_info(cw, ansi_to_u16(aa.c_str()), v, ctx, sid ? ansi_to_u16(sa.c_str()) : ustr());
    return r ? r : copy_out_a_rpc(v, buf, len, true);
}
static UINT enum_products(DWORD idx, ustr &out)
{
    thread_local int64_t last_idx = -1;
    if (idx > 0 && (last_idx < 0 || (int64_t)idx > last_idx + 1)) return ERROR_INVALID_PARAMETER;
    const auto &all = all_products_cached();
    if (idx >= all.size()) {
        last_idx = -1;
        return ERROR_NO_MORE_ITEMS;
    }
    last_idx = (int64_t)idx;
    out = all[idx].first;
    return ERROR_SUCCESS;
}
static UINT poke_sid_w(const ustr &s, WCHAR *buf, DWORD cap, DWORD *len)
{
    DWORD n = (DWORD)s.size();
    UINT r = ERROR_SUCCESS;
    if (buf) {
        if (cap > n) {
            size_t bytes = 0;
            if (__builtin_mul_overflow((size_t)n + 1u, sizeof(WCHAR), &bytes) ||
                !tt_poke_copy(buf, s.c_str(), bytes))
                return ERROR_INVALID_PARAMETER;
        } else {
            if (cap) {
                size_t bytes = 0;
                if (__builtin_mul_overflow((size_t)cap, sizeof(WCHAR), &bytes))
                    return ERROR_INVALID_PARAMETER;
                const WCHAR z = 0;
                if ((cap > 1u && !tt_poke_copy(buf, s.c_str(), (size_t)(cap - 1u) * sizeof(WCHAR))) ||
                    !tt_poke_copy(buf + (cap - 1u), &z, sizeof(WCHAR)))
                    return ERROR_INVALID_PARAMETER;
            }
            r = ERROR_MORE_DATA;
        }
    }
    return tt_poke_copy(len, &n, sizeof(n)) ? r : (UINT)ERROR_INVALID_PARAMETER;
}
static UINT poke_sid_a(const ustr &s, char *buf, DWORD cap, DWORD *len)
{
    std::string a = u16_to_ansi(s);
    DWORD n = (DWORD)a.size();
    UINT r = ERROR_SUCCESS;
    if (buf) {
        if (cap > n) {
            if (!tt_poke_copy(buf, a.c_str(), (size_t)n + 1u)) return ERROR_INVALID_PARAMETER;
        } else {
            if (cap) {
                const char z = '\0';
                if ((cap > 1u && !tt_poke_copy(buf, a.c_str(), (size_t)(cap - 1u))) ||
                    !tt_poke_copy(buf + (cap - 1u), &z, 1u))
                    return ERROR_INVALID_PARAMETER;
            }
            r = ERROR_MORE_DATA;
        }
    }
    return tt_poke_copy(len, &n, sizeof(n)) ? r : (UINT)ERROR_INVALID_PARAMETER;
}
static WINAPI UINT tt_MsiEnumProductsW(DWORD idx, WCHAR *buf)
{
    if (!buf || !tt_mem_writable(buf, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    ustr pc;
    UINT r = enum_products(idx, pc);
    if (!r && !tt_poke_copy(buf, pc.c_str(), 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    return r;
}
static WINAPI UINT tt_MsiEnumProductsA(DWORD idx, char *buf)
{
    if (!buf || !tt_mem_writable(buf, 39)) return ERROR_INVALID_PARAMETER;
    ustr pc;
    UINT r = enum_products(idx, pc);
    if (!r) {
        std::string a = u8(pc);
        if (!tt_poke_copy(buf, a.c_str(), 39)) return ERROR_INVALID_PARAMETER;
    }
    return r;
}
static WINAPI UINT tt_MsiEnumProductsExW(const WCHAR *code, const WCHAR *sid, DWORD ctx, DWORD idx, WCHAR *out, int *octx, WCHAR *osid, DWORD *sidlen)
{
    ustr cw, sw;
    if (code && !probe_wstr(code, cw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    if (!ctx || (ctx & ~7u) || (osid && !sidlen)) return ERROR_INVALID_PARAMETER;
    if (code && !valid_guid(cw)) return ERROR_INVALID_PARAMETER;
    if (out && !tt_mem_writable(out, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (octx && !tt_mem_writable(octx, sizeof(int))) return ERROR_INVALID_PARAMETER;
    DWORD cap_sid = 0;
    if (sidlen) {
        if (!tt_mem_writable(sidlen, sizeof(DWORD)) || !tt_peek_copy(&cap_sid, sidlen, sizeof(cap_sid)))
            return ERROR_INVALID_PARAMETER;
    }
    if (osid && sidlen && cap_sid > 0 && !tt_mem_writable(osid, std::min<size_t>(cap_sid, 256) * sizeof(WCHAR)))
        return ERROR_INVALID_PARAMETER;
    bool all_users = ieq(sw, u"S-1-1-0");
    ustr target_sid = (sw.empty() || all_users) ? user_sid() : sw;
    struct ProdEx { ustr code, sid; int ctx; };
    thread_local uint64_t cache_gen = 0;
    thread_local DWORD cache_ctx = 0;
    thread_local ustr cache_code, cache_sid;
    thread_local std::vector<ProdEx> list;
    uint64_t g1 = tt_reg_generation();
    if (!cache_gen || cache_gen != g1 || cache_ctx != ctx || cache_code != cw || cache_sid != sw) {
        std::vector<ProdEx> fresh;
        auto add_from = [&](HKEY_ root, const ustr &base, int c, const ustr &psid) {
            for (auto &sq : reg_subkeys(root, base)) {
                ustr pc = unsquash_guid(sq);
                if (pc.empty()) continue;
                if (!cw.empty() && !ieq(pc, cw)) continue;
                fresh.push_back({ std::move(pc), psid, c });
            }
        };
        if (ctx & 4 /* MACHINE */) add_from(reg_root(2), products_key(true), 4, ustr());
        if (ctx & 1 /* USERMANAGED */) add_from(reg_root(2), managed_products_key(target_sid), 1, target_sid);
        if (ctx & 2 /* USERUNMANAGED */) {
            if (ieq(target_sid, user_sid()))
                add_from(reg_root(1), products_key(false), 2, target_sid);
        }
        uint64_t g2 = tt_reg_generation();
        list = std::move(fresh);
        cache_ctx = ctx; cache_code = cw; cache_sid = sw;
        cache_gen = (g1 == g2) ? g1 : 0;
    }
    if (idx >= list.size()) return ERROR_NO_MORE_ITEMS;
    ProdEx item = list[idx];
    if (out && !tt_poke_copy(out, item.code.c_str(), 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (octx && !tt_poke_copy(octx, &item.ctx, sizeof(int))) return ERROR_INVALID_PARAMETER;
    if (sidlen) return poke_sid_w(item.sid, osid, cap_sid, sidlen);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumProductsExA(const char *code, const char *sid, DWORD ctx, DWORD idx, char *out, int *octx, char *osid, DWORD *sidlen)
{
    std::string ca, sa;
    if (code && !probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    if (osid && !sidlen) return ERROR_INVALID_PARAMETER;
    if (out && !tt_mem_writable(out, 39)) return ERROR_INVALID_PARAMETER;
    if (octx && !tt_mem_writable(octx, sizeof(int))) return ERROR_INVALID_PARAMETER;
    DWORD cap_sid = 0;
    if (sidlen) {
        if (!tt_mem_writable(sidlen, sizeof(DWORD)) || !tt_peek_copy(&cap_sid, sidlen, sizeof(cap_sid)))
            return ERROR_INVALID_PARAMETER;
    }
    if (osid && sidlen && cap_sid > 0 && !tt_mem_writable(osid, std::min<size_t>(cap_sid, 256)))
        return ERROR_INVALID_PARAMETER;
    ustr c = code ? ansi_to_u16(ca.c_str()) : ustr(), s_in = sid ? ansi_to_u16(sa.c_str()) : ustr();
    WCHAR o[39] = {}; WCHAR s[256] = {}; DWORD sl = 256;
    UINT r = tt_MsiEnumProductsExW(code ? wc(c) : nullptr, sid ? wc(s_in) : nullptr, ctx, idx, o, octx, sidlen ? s : nullptr, sidlen ? &sl : nullptr);
    if (r) return r;
    if (out) {
        std::string a = u8(wz(o));
        if (!tt_poke_copy(out, a.c_str(), 39)) return ERROR_INVALID_PARAMETER;
    }
    if (sidlen) return poke_sid_a(wz(s), osid, cap_sid, sidlen);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumRelatedProductsW(const WCHAR *up, DWORD reserved, DWORD idx, WCHAR *buf)
{
    ustr uw;
    if (!probe_wstr(up, uw) || reserved || !buf || !valid_guid(uw)) return ERROR_INVALID_PARAMETER;
    auto l = related_products(uw);
    std::vector<ustr> inst;
    for (auto &p : l) if (product_registered(p)) inst.push_back(p);
    if (idx >= inst.size()) return ERROR_NO_MORE_ITEMS;
    if (!tt_mem_writable(buf, 39 * 2)) return ERROR_INVALID_PARAMETER;
    memcpy(buf, inst[idx].c_str(), 39 * 2);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumRelatedProductsA(const char *up, DWORD reserved, DWORD idx, char *buf)
{
    std::string ua;
    if (!probe_astr(up, ua) || reserved || !buf) return ERROR_INVALID_PARAMETER;
    ustr u = ansi_to_u16(ua.c_str());
    WCHAR o[39];
    UINT r = tt_MsiEnumRelatedProductsW(wc(u), reserved, idx, o);
    if (!r) {
        if (!tt_mem_writable(buf, 39)) return ERROR_INVALID_PARAMETER;
        std::string a = u8(wz(o)); memcpy(buf, a.c_str(), 39);
    }
    return r;
}

static int component_path(const ustr &product, const ustr &comp, ustr &path)
{
    if (!valid_guid(comp) || (!product.empty() && !valid_guid(product))) return IS_INVALIDARG;
    int cstate = component_registered_state(comp, product, &path);
    if (cstate == IS_SOURCE) return IS_SOURCE;
    if (cstate != IS_LOCAL) return IS_UNKNOWN;
    if (path.size() > 3 && path[2] == u':' && path[0] >= u'0' && path[0] <= u'9') return IS_LOCAL;   /* registry key path */
    std::string u = unix_path(path);
    struct stat st;
    if (u.empty() || stat(u.c_str(), &st)) return IS_ABSENT;
    return IS_LOCAL;
}
static WINAPI int tt_MsiGetComponentPathW(const WCHAR *product, const WCHAR *comp, WCHAR *buf, DWORD *len)
{
    ustr pw, cw;
    if (!probe_wstr(product, pw) || !probe_wstr(comp, cw) || (buf && !len)) return IS_INVALIDARG;
    ustr p;
    int s = component_path(pw, cw, p);
    if (s == IS_LOCAL || s == IS_ABSENT || s == IS_SOURCE) {
        UINT cr = copy_out_w(p, buf, len);
        if (cr == ERROR_MORE_DATA) return -3;   /* INSTALLSTATE_MOREDATA */
        if (cr != ERROR_SUCCESS) return IS_INVALIDARG;
    }
    return s;
}
static WINAPI int tt_MsiGetComponentPathA(const char *product, const char *comp, char *buf, DWORD *len)
{
    std::string pa, ca;
    if (!probe_astr(product, pa) || !probe_astr(comp, ca) || (buf && !len)) return IS_INVALIDARG;
    ustr p;
    int s = component_path(ansi_to_u16(pa.c_str()), ansi_to_u16(ca.c_str()), p);
    if (s == IS_LOCAL || s == IS_ABSENT || s == IS_SOURCE) {
        UINT cr = copy_out_a(p, buf, len);
        if (cr == ERROR_MORE_DATA) return -3;
        if (cr != ERROR_SUCCESS) return IS_INVALIDARG;
    }
    return s;
}
static int component_path_ctx(const ustr &product, const ustr &comp, const ustr &sid, int ctx, ustr &path)
{
    path.clear();
    if (!valid_guid(comp) || (!product.empty() && !valid_guid(product))) return IS_INVALIDARG;
    if (!ctx || (ctx & ~7)) return IS_INVALIDARG;
    ustr eff_sid = ieq(sid, u"s-1-1-0") ? ustr() : sid;
    ustr sc = squash_guid(comp), sp = product.empty() ? ustr() : squash_guid(product);
    bool found = false;
    auto user_ctx_ok = [&](const ustr &prod_sq) -> bool {
        if ((ctx & 3) == 3) return true;
        bool is_mgr = reg_key_exists(reg_root(2), managed_products_key(eff_sid) + prod_sq);
        return (ctx & 1) ? is_mgr : !is_mgr;
    };
    for (bool m : { true, false }) {
        if (m ? !(ctx & 4) : !(ctx & 3)) continue;
        ustr key = userdata_for(m ? ustr() : eff_sid, m) + u"Components\\" + sc;
        if (!product.empty()) {
            if (!m && !user_ctx_ok(sp)) continue;
            if (reg_get_str(userdata_root(), key, sp, path)) { found = true; break; }
        } else {
            for (auto &v : reg_values(userdata_root(), key)) {
                if (!m && !user_ctx_ok(v)) continue;
                if (reg_get_str(userdata_root(), key, v, path)) { found = true; break; }
            }
            if (found) break;
        }
    }
    if (!found) return IS_UNKNOWN;
    if (is_source_comp_path(path)) return IS_SOURCE;
    if (path.size() > 3 && path[2] == u':' && path[0] >= u'0' && path[0] <= u'9') return IS_LOCAL;
    std::string u = unix_path(path);
    struct stat st;
    if (u.empty() || stat(u.c_str(), &st)) return IS_ABSENT;
    return IS_LOCAL;
}
static WINAPI int tt_MsiGetComponentPathExW(const WCHAR *product, const WCHAR *comp, const WCHAR *sid, int ctx, WCHAR *buf, DWORD *len)
{
    if (buf && !len) return IS_INVALIDARG;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return IS_INVALIDARG;
    ustr pw, cw, sw;
    if (!product || !probe_wstr(product, pw) || !valid_guid(pw) || !probe_wstr(comp, cw) || !valid_guid(cw)) {
        if (len && buf) *len = 0;
        return IS_INVALIDARG;
    }
    if (sid && !probe_wstr(sid, sw)) { if (len && buf) *len = 0; return IS_INVALIDARG; }
    if (!ctx || (ctx & ~7) || (ctx == 4 && !sw.empty())) { if (len && buf) *len = 0; return IS_INVALIDARG; }
    ustr p;
    int s = component_path_ctx(pw, cw, sw, ctx, p);
    if (s == IS_LOCAL || s == IS_ABSENT || s == IS_SOURCE) {
        if (!buf && len) {
            *len = (DWORD)p.size();
            return -3 /* INSTALLSTATE_MOREDATA */;
        }
        UINT cr = copy_out_w(p, buf, len);
        if (cr == ERROR_MORE_DATA) return -3;
        if (cr != ERROR_SUCCESS) return IS_INVALIDARG;
    } else if (len) {
        *len = 0;
    }
    return s;
}
static WINAPI int tt_MsiGetComponentPathExA(const char *product, const char *comp, const char *sid, int ctx, char *buf, DWORD *len)
{
    if (buf && !len) return IS_INVALIDARG;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return IS_INVALIDARG;
    std::string pa, ca, sa;
    if (!product || !probe_astr(product, pa) || !probe_astr(comp, ca)) {
        if (len && buf) *len = 0;
        return IS_INVALIDARG;
    }
    if (sid && !probe_astr(sid, sa)) { if (len && buf) *len = 0; return IS_INVALIDARG; }
    ustr pw = ansi_to_u16(pa.c_str());
    ustr cw = ansi_to_u16(ca.c_str());
    ustr sw = sid ? ansi_to_u16(sa.c_str()) : ustr();
    if (!valid_guid(pw) || !valid_guid(cw) || !ctx || (ctx & ~7) || (ctx == 4 && !sw.empty())) {
        if (len && buf) *len = 0;
        return IS_INVALIDARG;
    }
    ustr p;
    int s = component_path_ctx(pw, cw, sw, ctx, p);
    if (s == IS_LOCAL || s == IS_ABSENT || s == IS_SOURCE) {
        if (!buf && len) {
            *len = (DWORD)(p.size() * 2);
            return -3 /* INSTALLSTATE_MOREDATA */;
        }
        if (buf && len) {
            std::string a = u16_to_ansi(p);
            if (*len <= a.size()) {
                *len = (DWORD)(p.size() * 2);
                return -3 /* INSTALLSTATE_MOREDATA */;
            }
        }
        UINT cr = copy_out_a(p, buf, len);
        if (cr == ERROR_MORE_DATA) return -3;
        if (cr != ERROR_SUCCESS) return IS_INVALIDARG;
    } else if (len) {
        *len = buf ? 0 : (*len * 2);
    }
    return s;
}
static WINAPI int tt_MsiLocateComponentW(const WCHAR *comp, WCHAR *buf, DWORD *len)
{
    ustr cw;
    if (!probe_wstr(comp, cw) || (buf && !len)) return IS_INVALIDARG;
    ustr p;
    int s = component_path(ustr(), cw, p);
    if (s == IS_LOCAL || s == IS_ABSENT || s == IS_SOURCE) {
        UINT cr = copy_out_w(p, buf, len);
        if (cr == ERROR_MORE_DATA) return -3;
        if (cr != ERROR_SUCCESS) return IS_INVALIDARG;
    }
    return s;
}
static WINAPI int tt_MsiLocateComponentA(const char *comp, char *buf, DWORD *len)
{
    std::string ca;
    if (!probe_astr(comp, ca) || (buf && !len)) return IS_INVALIDARG;
    ustr p;
    int s = component_path(ustr(), ansi_to_u16(ca.c_str()), p);
    if (s == IS_LOCAL || s == IS_ABSENT || s == IS_SOURCE) {
        UINT cr = copy_out_a(p, buf, len);
        if (cr == ERROR_MORE_DATA) return -3;
        if (cr != ERROR_SUCCESS) return IS_INVALIDARG;
    }
    return s;
}
static int feature_state(const ustr &product, const ustr &feature)
{
    if (!valid_guid(product)) return IS_INVALIDARG;
    tt_set_last_error(ERROR_SUCCESS);
    if (feature.empty()) return IS_UNKNOWN;
    ustr sq = squash_guid(product);
    for (int ctx : { 2, 1, 4 }) {
        bool found = false;
        int st = query_feature_in_ctx(sq, ustr(), ctx, feature, &found);
        if (found) return st;
    }
    return IS_UNKNOWN;
}
static WINAPI int tt_MsiQueryFeatureStateW(const WCHAR *product, const WCHAR *feature)
{
    ustr pw, fw;
    if (!probe_wstr(product, pw) || !probe_wstr(feature, fw)) return IS_INVALIDARG;
    return feature_state(pw, fw);
}
static WINAPI int tt_MsiQueryFeatureStateA(const char *product, const char *feature)
{
    std::string pa, fa;
    if (!probe_astr(product, pa) || !probe_astr(feature, fa)) return IS_INVALIDARG;
    return feature_state(ansi_to_u16(pa.c_str()), ansi_to_u16(fa.c_str()));
}
static WORD current_dos_date()
{
    int64_t sec = tt_host_clock(CLOCK_REALTIME).sec;
    int64_t days = sec >= 0 ? sec / 86400 : (sec - 86399) / 86400;
    int64_t y64 = 0; int mo = 0, md = 0;
    tt_civil_from_days(days, &y64, &mo, &md);
    int y = y64 < 1980 ? 1980 : y64 > 2107 ? 2107 : (int)y64;
    return (WORD)(((y - 1980) << 9) | (mo << 5) | md);
}
static DWORD parse_u32_ustr(const ustr &s)
{
    if (s.empty()) return 0;
    std::string a = u8(s);
    char *end = nullptr;
    unsigned long v = strtoul(a.c_str(), &end, 10);
    return (end && *end == '\0') ? (DWORD)v : 0;
}
static void record_feature_usage(const ustr &product, const ustr &feature)
{
    bool m;
    if (!product_registered(product, &m)) return;
    ustr key = userdata(m) + u"Products\\" + squash_guid(product) + u"\\Usage";
    ustr cur_s;
    DWORD val = 0;
    if (reg_get_str(userdata_root(), key, feature, cur_s)) val = parse_u32_ustr(cur_s);
    DWORD cnt = (val >> 16) & 0xFFFFu;
    if (cnt < 0xFFFFu) cnt++;
    DWORD updated = (cnt << 16) | current_dos_date();
    MachineWrites mw(true);
    reg_set_dword(userdata_root(), key, feature, updated);
}
static WINAPI int tt_MsiUseFeatureW(const WCHAR *product, const WCHAR *feature)
{
    int s = tt_MsiQueryFeatureStateW(product, feature);
    if (s == IS_LOCAL || s == IS_SOURCE) record_feature_usage(wz(product), wz(feature));
    return s;
}
static WINAPI int tt_MsiUseFeatureA(const char *product, const char *feature)
{
    int s = tt_MsiQueryFeatureStateA(product, feature);
    if (s == IS_LOCAL || s == IS_SOURCE) record_feature_usage(ansi_to_u16(product), ansi_to_u16(feature));
    return s;
}
static WINAPI int tt_MsiUseFeatureExW(const WCHAR *product, const WCHAR *feature, DWORD mode, DWORD reserved)
{
    if (reserved) return IS_INVALIDARG;
    int s = tt_MsiQueryFeatureStateW(product, feature);
    if ((s == IS_LOCAL || s == IS_SOURCE) && !(mode & 1 /* INSTALLMODE_NODETECTION */))
        record_feature_usage(wz(product), wz(feature));
    return s;
}
static WINAPI int tt_MsiUseFeatureExA(const char *product, const char *feature, DWORD mode, DWORD reserved)
{
    if (reserved) return IS_INVALIDARG;
    std::string pa, fa;
    if (!probe_astr(product, pa) || !probe_astr(feature, fa)) return IS_INVALIDARG;
    ustr pw = ansi_to_u16(pa.c_str()), fw = ansi_to_u16(fa.c_str());
    return tt_MsiUseFeatureExW(wc(pw), wc(fw), mode, reserved);
}
static UINT query_feature_state_ex_impl(const ustr &product, const ustr &sid, int ctx, const ustr &feature, int *state)
{
    if (!valid_guid(product) || feature.empty()) return ERROR_INVALID_PARAMETER;
    if (ctx != 1 && ctx != 2 && ctx != 4) return ERROR_INVALID_PARAMETER;
    if (ctx == 4 && !sid.empty()) return ERROR_INVALID_PARAMETER;
    if (state && !tt_mem_writable(state, sizeof(int))) return ERROR_INVALID_PARAMETER;
    if (ctx == 1 || ctx == 2) tt_set_last_error(ERROR_SUCCESS);
    ustr sq = squash_guid(product);
    if (!product_in_ctx(sq, sid, ctx)) return E_UNKNOWN_PRODUCT;
    bool found = false;
    int st = query_feature_in_ctx(sq, sid, ctx, feature, &found);
    if (!found) {
        if (state) *state = IS_UNKNOWN;
        return E_UNKNOWN_FEATURE;
    }
    if (st == IS_BADCONFIG) st = IS_ADVERTISED;   /* a component list that is too short: only the functions without Ex say so (Windows 11) */
    if (state) *state = st;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiQueryFeatureStateExW(const WCHAR *product, const WCHAR *sid, int ctx, const WCHAR *feature, int *state)
{
    ustr pw, sw, fw;
    if (!probe_wstr(product, pw) || !probe_wstr(feature, fw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    return query_feature_state_ex_impl(pw, sw, ctx, fw, state);
}
static WINAPI UINT tt_MsiQueryFeatureStateExA(const char *product, const char *sid, int ctx, const char *feature, int *state)
{
    std::string pa, sa, fa;
    if (!probe_astr(product, pa) || !probe_astr(feature, fa)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    return query_feature_state_ex_impl(ansi_to_u16(pa.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, ansi_to_u16(fa.c_str()), state);
}
static UINT query_component_state_impl(const ustr &product, const ustr &sid, int ctx, const ustr &comp, int *state)
{
    if (!valid_guid(product) || !valid_guid(comp) || !state || !tt_mem_writable(state, sizeof(int)))
        return ERROR_INVALID_PARAMETER;
    if (ctx != 1 && ctx != 2 && ctx != 4) return ERROR_INVALID_PARAMETER;
    if (ctx == 4 && !sid.empty()) return ERROR_INVALID_PARAMETER;
    bool machine = (ctx == 4);
    ustr sq = squash_guid(product), sc = squash_guid(comp);
    ustr ud = userdata_for(sid, machine);
    if (!product_in_ctx(sq, sid, ctx)) return E_UNKNOWN_PRODUCT;
    *state = IS_UNKNOWN;
    if (ctx == 1) {
        ustr mlp;
        if (!reg_get_str(userdata_root(), ud + u"Products\\" + sq + u"\\InstallProperties", u"ManagedLocalPackage", mlp))
            return E_UNKNOWN_COMPONENT;
    }
    ustr val;
    if (!reg_get_str(userdata_root(), ud + u"Components\\" + sc, sq, val))
        return E_UNKNOWN_COMPONENT;
    if (val.empty()) {
        *state = -7; /* INSTALLSTATE_NOTUSED */
    } else if (is_source_comp_path(val)) {
        *state = IS_SOURCE;
    } else {
        *state = IS_LOCAL;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiQueryComponentStateW(const WCHAR *product, const WCHAR *sid, int ctx, const WCHAR *comp, int *state)
{
    ustr pw, sw, cw;
    if (!probe_wstr(product, pw) || !probe_wstr(comp, cw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    return query_component_state_impl(pw, sw, ctx, cw, state);
}
static WINAPI UINT tt_MsiQueryComponentStateA(const char *product, const char *sid, int ctx, const char *comp, int *state)
{
    std::string pa, sa, ca;
    if (!probe_astr(product, pa) || !probe_astr(comp, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    return query_component_state_impl(ansi_to_u16(pa.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, ansi_to_u16(ca.c_str()), state);
}
static WINAPI UINT tt_MsiGetFeatureUsageW(const WCHAR *product, const WCHAR *feature, DWORD *use_count, WORD *date_used)
{
    ustr pw, fw;
    if (!probe_wstr(product, pw) || !probe_wstr(feature, fw) || !valid_guid(pw) || fw.empty())
        return ERROR_INVALID_PARAMETER;
    if (use_count && !tt_mem_writable(use_count, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (date_used && !tt_mem_writable(date_used, sizeof(WORD))) return ERROR_INVALID_PARAMETER;
    bool m;
    if (!product_registered(pw, &m)) return E_UNKNOWN_PRODUCT;
    ustr fv;
    if (!reg_get_str(root_of(m), features_key(m) + squash_guid(pw), fw, fv))
        return E_UNKNOWN_FEATURE;
    ustr key = userdata(m) + u"Products\\" + squash_guid(pw) + u"\\Usage";
    ustr cur_s;
    DWORD val = 0;
    if (reg_get_str(userdata_root(), key, fw, cur_s)) val = parse_u32_ustr(cur_s);
    if (use_count) *use_count = (val >> 16) & 0xFFFFu;
    if (date_used) *date_used = (WORD)(val & 0xFFFFu);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetFeatureUsageA(const char *product, const char *feature, DWORD *use_count, WORD *date_used)
{
    std::string pa, fa;
    if (!probe_astr(product, pa) || !probe_astr(feature, fa)) return ERROR_INVALID_PARAMETER;
    ustr pw = ansi_to_u16(pa.c_str()), fw = ansi_to_u16(fa.c_str());
    return tt_MsiGetFeatureUsageW(wc(pw), wc(fw), use_count, date_used);
}
static WINAPI UINT tt_MsiEnumFeaturesW(const WCHAR *product, DWORD idx, WCHAR *feature, WCHAR *parent)
{
    ustr pw;
    if (!probe_wstr(product, pw) || !feature || !valid_guid(pw)) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(feature, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (parent && !tt_mem_writable(parent, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    ustr sq = squash_guid(pw);
    HKEY_ froot = nullptr;
    ustr fkey;
    if (reg_key_exists(reg_root(1), features_key(false) + sq)) { froot = reg_root(1); fkey = features_key(false) + sq; }
    else if (reg_key_exists(reg_root(2), managed_features_key() + sq)) { froot = reg_root(2); fkey = managed_features_key() + sq; }
    else if (reg_key_exists(reg_root(2), features_key(true) + sq)) { froot = reg_root(2); fkey = features_key(true) + sq; }
    else {
        bool m = false;
        if (!product_registered(pw, &m) &&
            !reg_key_exists(reg_root(1), products_key(false) + sq) &&
            !reg_key_exists(reg_root(2), managed_products_key() + sq) &&
            !reg_key_exists(reg_root(2), products_key(true) + sq))
            return E_UNKNOWN_PRODUCT;
        return ERROR_NO_MORE_ITEMS;
    }
    auto vals = reg_values(froot, fkey);
    if (idx >= vals.size()) return ERROR_NO_MORE_ITEMS;
    ustr f = vals[idx].substr(0, 38);
    memcpy(feature, f.c_str(), (f.size() + 1) * 2);
    if (parent) {
        ustr pv;
        reg_get_str(froot, fkey, vals[idx], pv);
        if (!pv.empty() && pv[0] == u'\x02') pv.erase(pv.begin());
        pv = pv.substr(0, 38);
        memcpy(parent, pv.c_str(), (pv.size() + 1) * 2);
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumFeaturesA(const char *product, DWORD idx, char *feature, char *parent)
{
    std::string pa;
    if (!probe_astr(product, pa) || !feature || !tt_mem_writable(feature, 39)) return ERROR_INVALID_PARAMETER;
    if (parent && !tt_mem_writable(parent, 39)) return ERROR_INVALID_PARAMETER;
    ustr pw = ansi_to_u16(pa.c_str());
    WCHAR fw[39] = {}, parw[39] = {};
    UINT r = tt_MsiEnumFeaturesW(wc(pw), idx, fw, parent ? parw : nullptr);
    if (r) return r;
    std::string fa = u16_to_ansi(wz(fw));
    if (fa.size() > 38) fa.resize(38);
    memcpy(feature, fa.c_str(), fa.size() + 1);
    if (parent) {
        std::string psa = u16_to_ansi(wz(parw));
        if (psa.size() > 38) psa.resize(38);
        memcpy(parent, psa.c_str(), psa.size() + 1);
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumComponentsW(DWORD idx, WCHAR *buf)
{
    if (!buf || !tt_mem_writable(buf, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    thread_local int64_t last_idx = -1;
    if (idx > 0 && (last_idx < 0 || (int64_t)idx > last_idx + 1)) return ERROR_INVALID_PARAMETER;
    thread_local uint64_t cache_gen = 0;
    thread_local std::vector<ustr> all;
    uint64_t g1 = tt_reg_generation();
    if (!cache_gen || cache_gen != g1) {
        std::vector<ustr> fresh;
        std::unordered_set<ustr> seen;
        for (bool m : { true, false })
            for (auto &k : reg_subkeys(userdata_root(), userdata(m) + u"Components")) {
                ustr c = unsquash_guid(k);
                if (!c.empty() && seen.insert(upper(c)).second) fresh.push_back(std::move(c));
            }
        uint64_t g2 = tt_reg_generation();
        all = std::move(fresh);
        cache_gen = (g1 == g2) ? g1 : 0;
    }
    if (idx >= all.size()) { last_idx = -1; return ERROR_NO_MORE_ITEMS; }
    last_idx = (int64_t)idx;
    ustr item = all[idx];
    memcpy(buf, item.c_str(), 39 * 2);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumComponentsA(DWORD idx, char *buf)
{
    if (!buf || !tt_mem_writable(buf, 39)) return ERROR_INVALID_PARAMETER;
    WCHAR o[39] = {};
    UINT r = tt_MsiEnumComponentsW(idx, o);
    if (!r) { std::string a = u8(wz(o)); memcpy(buf, a.c_str(), 39); }
    return r;
}
static WINAPI UINT tt_MsiEnumComponentsExW(const WCHAR *sid, DWORD ctx, DWORD idx, WCHAR *comp_out, int *octx, WCHAR *osid, DWORD *sidlen)
{
    ustr sw;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    if (!ctx || (ctx & ~7u) || (osid && !sidlen)) return ERROR_INVALID_PARAMETER;
    if (ctx == 4 && !sw.empty()) return ERROR_INVALID_PARAMETER;
    if (comp_out && !tt_mem_writable(comp_out, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (octx && !tt_mem_writable(octx, sizeof(int))) return ERROR_INVALID_PARAMETER;
    if (sidlen && !tt_mem_writable(sidlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    thread_local int64_t last_idx = -1;
    if (idx > 0 && (last_idx < 0 || (int64_t)idx > last_idx + 1)) return ERROR_INVALID_PARAMETER;
    bool sid_filter = !sw.empty() && !ieq(sw, u"s-1-1-0");
    thread_local uint64_t cache_gen = 0;
    thread_local DWORD cache_ctx = 0;
    thread_local bool cache_sid_filter = false;
    thread_local ustr cache_sid;
    thread_local std::vector<std::pair<ustr, bool>> list;
    uint64_t g1 = tt_reg_generation();
    if (!cache_gen || cache_gen != g1 || cache_ctx != ctx || cache_sid_filter != sid_filter || (sid_filter && !ieq(cache_sid, sw))) {
        std::vector<std::pair<ustr, bool>> fresh;
        for (bool m : { true, false }) {
            if (m ? !(ctx & 4) : !(ctx & 2)) continue;
            if (!m && sid_filter && !ieq(sw, user_sid())) continue;
            for (auto &k : reg_subkeys(userdata_root(), userdata(m) + u"Components")) {
                ustr c = unsquash_guid(k);
                if (!c.empty()) fresh.push_back({ std::move(c), m });
            }
        }
        uint64_t g2 = tt_reg_generation();
        list = std::move(fresh);
        cache_ctx = ctx; cache_sid_filter = sid_filter; cache_sid = sw;
        cache_gen = (g1 == g2) ? g1 : 0;
    }
    if (idx >= list.size()) { last_idx = -1; return ERROR_NO_MORE_ITEMS; }
    last_idx = (int64_t)idx;
    auto item = list[idx];
    if (comp_out) memcpy(comp_out, item.first.c_str(), 39 * sizeof(WCHAR));
    if (octx) *octx = item.second ? 4 : 2;
    if (sidlen) return copy_out_w(item.second ? ustr() : user_sid(), osid, sidlen);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumComponentsExA(const char *sid, DWORD ctx, DWORD idx, char *comp_out, int *octx, char *osid, DWORD *sidlen)
{
    if (osid && !sidlen) return ERROR_INVALID_PARAMETER;
    if (comp_out && !tt_mem_writable(comp_out, 39)) return ERROR_INVALID_PARAMETER;
    if (sidlen && !tt_mem_writable(sidlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::string sa;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    ustr sw = sid ? ansi_to_u16(sa.c_str()) : ustr();
    WCHAR o[39] = {}, s[256] = {};
    DWORD sl = 256;
    UINT r = tt_MsiEnumComponentsExW(sid ? wc(sw) : nullptr, ctx, idx, o, octx, sidlen ? s : nullptr, sidlen ? &sl : nullptr);
    if (r) return r;
    if (comp_out) { std::string a = u8(wz(o)); memcpy(comp_out, a.c_str(), 39); }
    if (sidlen) return copy_out_a(wz(s), osid, sidlen);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumClientsW(const WCHAR *comp, DWORD idx, WCHAR *buf)
{
    ustr cw;
    if (!probe_wstr(comp, cw) || !buf || !valid_guid(cw) || !tt_mem_writable(buf, 39 * sizeof(WCHAR)))
        return ERROR_INVALID_PARAMETER;
    ustr sc = squash_guid(cw);
    thread_local int64_t last_idx = -1;
    thread_local ustr last_sc;
    if (idx > 0 && (last_idx < 0 || last_sc != sc || (int64_t)idx > last_idx + 1)) return ERROR_INVALID_PARAMETER;
    std::vector<ustr> all;
    for (bool m : { true, false }) {
        ustr key = userdata(m) + u"Components\\" + sc;
        for (auto &v : reg_values(userdata_root(), key)) { ustr p = unsquash_guid(v); if (!p.empty()) all.push_back(p); }
    }
    if (all.empty()) { last_idx = -1; return idx == 0 ? E_UNKNOWN_COMPONENT : ERROR_INVALID_PARAMETER; }
    if (idx > all.size()) { last_idx = -1; return ERROR_INVALID_PARAMETER; }
    if (idx == all.size()) { last_idx = -1; return ERROR_NO_MORE_ITEMS; }
    last_idx = (int64_t)idx;
    last_sc = sc;
    memcpy(buf, all[idx].c_str(), 39 * 2);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumClientsA(const char *comp, DWORD idx, char *buf)
{
    std::string ca;
    if (!probe_astr(comp, ca) || !buf || !tt_mem_writable(buf, 39)) return ERROR_INVALID_PARAMETER;
    ustr cw = ansi_to_u16(ca.c_str());
    WCHAR o[39] = {};
    UINT r = tt_MsiEnumClientsW(wc(cw), idx, o);
    if (!r) { std::string a = u8(wz(o)); memcpy(buf, a.c_str(), 39); }
    return r;
}
static WINAPI UINT tt_MsiEnumClientsExW(const WCHAR *comp, const WCHAR *sid, DWORD ctx, DWORD idx, WCHAR *prod_out, int *octx, WCHAR *osid, DWORD *sidlen)
{
    ustr cw, sw;
    if (!probe_wstr(comp, cw) || !valid_guid(cw) || !ctx || (ctx & ~7u) || (osid && !sidlen))
        return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    if (ctx == 4 && !sw.empty()) return ERROR_INVALID_PARAMETER;
    if (prod_out && !tt_mem_writable(prod_out, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (octx && !tt_mem_writable(octx, sizeof(int))) return ERROR_INVALID_PARAMETER;
    if (sidlen && !tt_mem_writable(sidlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    bool sid_filter = !sw.empty() && !ieq(sw, u"s-1-1-0");
    ustr sc = squash_guid(cw);
    std::vector<std::pair<ustr, bool>> list;
    bool any = false;
    for (bool m : { true, false }) {
        if (m ? !(ctx & 4) : !(ctx & 2)) continue;
        if (!m && sid_filter && !ieq(sw, user_sid())) continue;
        ustr key = userdata(m) + u"Components\\" + sc;
        if (reg_key_exists(userdata_root(), key)) any = true;
        for (auto &v : reg_values(userdata_root(), key)) {
            ustr p = unsquash_guid(v);
            if (!p.empty()) list.push_back({ p, m });
        }
    }
    if (!any) return E_UNKNOWN_COMPONENT;
    if (idx >= list.size()) return ERROR_NO_MORE_ITEMS;
    if (prod_out) memcpy(prod_out, list[idx].first.c_str(), 39 * sizeof(WCHAR));
    if (octx) *octx = list[idx].second ? 4 : 2;
    if (sidlen) return copy_out_w(list[idx].second ? ustr() : user_sid(), osid, sidlen);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumClientsExA(const char *comp, const char *sid, DWORD ctx, DWORD idx, char *prod_out, int *octx, char *osid, DWORD *sidlen)
{
    if (osid && !sidlen) return ERROR_INVALID_PARAMETER;
    if (prod_out && !tt_mem_writable(prod_out, 39)) return ERROR_INVALID_PARAMETER;
    if (sidlen && !tt_mem_writable(sidlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    std::string ca, sa;
    if (!probe_astr(comp, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    ustr cw = ansi_to_u16(ca.c_str()), sw = sid ? ansi_to_u16(sa.c_str()) : ustr();
    WCHAR o[39] = {}, s[256] = {};
    DWORD sl = 256;
    UINT r = tt_MsiEnumClientsExW(wc(cw), sid ? wc(sw) : nullptr, ctx, idx, o, octx, sidlen ? s : nullptr, sidlen ? &sl : nullptr);
    if (r) return r;
    if (prod_out) { std::string a = u8(wz(o)); memcpy(prod_out, a.c_str(), 39); }
    if (sidlen) return copy_out_a(wz(s), osid, sidlen);
    return ERROR_SUCCESS;
}
static UINT enum_comp_qualifiers_impl(const ustr &comp, DWORD idx, ustr &qual_out, ustr &app_out)
{
    if (!valid_guid(comp)) return ERROR_INVALID_PARAMETER;
    ustr sc = squash_guid(comp);
    std::vector<std::pair<ustr, ustr>> entries;
    bool any = false;
    for (bool m : { true, false }) {
        ustr key = (m ? ustr(u"Software\\Classes\\Installer\\Components\\") : ustr(u"Software\\Microsoft\\Installer\\Components\\")) + sc;
        if (reg_key_exists(root_of(m), key)) any = true;
        for (auto &v : reg_values(root_of(m), key)) {
            ustr raw;
            reg_get_str(root_of(m), key, v, raw);
            /* MSI qualifier values hold "<base85_desc>[appdata]" (REG_MULTI_SZ: NUL separates multiple entries) */
            ustr first_entry = raw;
            size_t nul = raw.find(u'\0');
            if (nul != ustr::npos) first_entry = raw.substr(0, nul);
            ustr app;
            if (first_entry.size() >= 21) {
                size_t delim = first_entry.find_first_of(u"><", 20);
                if (delim != ustr::npos) {
                    size_t after = (first_entry[delim] == u'>') ? (delim + 21) : (delim + 1);
                    if (after <= first_entry.size()) app = first_entry.substr(after);
                }
            }
            if (app.empty() && nul != ustr::npos && nul + 1 < raw.size()) {
                size_t nul2 = raw.find(u'\0', nul + 1);
                app = raw.substr(nul + 1, nul2 == ustr::npos ? ustr::npos : (nul2 - nul - 1));
            }
            entries.push_back({ v, app });
        }
    }
    if (!any) return E_UNKNOWN_COMPONENT;
    if (idx >= entries.size()) return ERROR_NO_MORE_ITEMS;
    qual_out = entries[idx].first;
    app_out = entries[idx].second;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumComponentQualifiersW(const WCHAR *comp, DWORD idx, WCHAR *qbuf, DWORD *qlen, WCHAR *abuf, DWORD *alen)
{
    ustr cw;
    if (!probe_wstr(comp, cw) || !qlen || !tt_mem_writable(qlen, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (abuf && !alen) return ERROR_INVALID_PARAMETER;
    if (alen && !tt_mem_writable(alen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr q, a;
    UINT r = enum_comp_qualifiers_impl(cw, idx, q, a);
    if (r) return r;
    UINT r1 = copy_out_w(q, qbuf, qlen);
    UINT r2 = alen ? copy_out_w(a, abuf, alen) : ERROR_SUCCESS;
    return r1 ? r1 : r2;
}
static WINAPI UINT tt_MsiEnumComponentQualifiersA(const char *comp, DWORD idx, char *qbuf, DWORD *qlen, char *abuf, DWORD *alen)
{
    std::string ca;
    if (!probe_astr(comp, ca) || !qlen || !tt_mem_writable(qlen, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (abuf && !alen) return ERROR_INVALID_PARAMETER;
    if (alen && !tt_mem_writable(alen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr q, a;
    UINT r = enum_comp_qualifiers_impl(ansi_to_u16(ca.c_str()), idx, q, a);
    if (r) return r;
    UINT r1 = copy_out_a(q, qbuf, qlen);
    UINT r2 = alen ? copy_out_a(a, abuf, alen) : ERROR_SUCCESS;
    return r1 ? r1 : r2;
}
static WINAPI UINT tt_MsiGetProductCodeW(const WCHAR *comp, WCHAR *buf)
{
    ustr cw;
    if (!probe_wstr(comp, cw) || !buf || !valid_guid(cw)) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(buf, 39 * 2)) return ERROR_INVALID_PARAMETER;
    ustr sc = squash_guid(cw);
    std::vector<ustr> clients;
    for (bool m : { false, true }) {
        ustr key = userdata(m) + u"Components\\" + sc;
        for (auto &v : reg_values(userdata_root(), key)) {
            ustr p = unsquash_guid(v);
            if (!p.empty()) clients.push_back(p);
        }
    }
    if (clients.empty()) return E_UNKNOWN_COMPONENT;
    auto is_prod_key = [](const ustr &pc) {
        ustr sq = squash_guid(pc);
        return reg_key_exists(reg_root(2), managed_products_key() + sq) ||
               reg_key_exists(reg_root(1), products_key(false) + sq) ||
               reg_key_exists(reg_root(2), products_key(true) + sq);
    };
    const ustr *best = &clients[0];
    for (const auto &pc : clients) {
        if (is_prod_key(pc)) { best = &pc; break; }
    }
    memcpy(buf, best->c_str(), 39 * 2);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetProductCodeA(const char *comp, char *buf)
{
    std::string ca;
    if (!probe_astr(comp, ca) || !buf) return ERROR_INVALID_PARAMETER;
    ustr c = ansi_to_u16(ca.c_str());
    WCHAR o[39];
    UINT r = tt_MsiGetProductCodeW(wc(c), o);
    if (!r) {
        if (!tt_mem_writable(buf, 39)) return ERROR_INVALID_PARAMETER;
        std::string a = u8(wz(o)); memcpy(buf, a.c_str(), 39);
    }
    return r;
}
static WINAPI BOOL tt_MsiIsProductElevatedW(const WCHAR *code, BOOL *elevated)
{
    ustr cw;
    if (!probe_wstr(code, cw) || !elevated || !valid_guid(cw) || !tt_mem_writable(elevated, sizeof(BOOL)))
        return ERROR_INVALID_PARAMETER;
    bool m;
    if (!product_registered(cw, &m)) return E_UNKNOWN_PRODUCT;
    *elevated = m;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiIsProductElevatedA(const char *code, BOOL *elevated)
{
    std::string ca;
    if (!probe_astr(code, ca) || !elevated || !tt_mem_writable(elevated, sizeof(BOOL)))
        return ERROR_INVALID_PARAMETER;
    ustr w = ansi_to_u16(ca.c_str());
    return (UINT)tt_MsiIsProductElevatedW(wc(w), elevated);
}
static int get_user_info_impl(const ustr &code, bool wide, void *user, DWORD *ulen, void *org, DWORD *olen, void *serial, DWORD *slen)
{
    if (!valid_guid(code)) return -2;   /* USERINFOSTATE_INVALIDARG */
    ustr sq = squash_guid(code);
    bool m = false;
    bool reg = product_registered(code, &m);
    if (!reg) {
        if (reg_key_exists(reg_root(2), managed_products_key() + sq) ||
            reg_key_exists(reg_root(1), products_key(false) + sq)) {
            m = false;
        } else if (reg_key_exists(reg_root(2), products_key(true) + sq)) {
            m = true;
        } else {
            return -1;   /* USERINFOSTATE_UNKNOWN */
        }
    }
    ustr pk = props_key(m, sq);
    if (!reg_key_exists(userdata_root(), pk)) return 0;   /* USERINFOSTATE_ABSENT */
    ustr u, o, s;
    bool has_u = reg_get_str(userdata_root(), pk, u"RegOwner", u);
    bool has_o = reg_get_str(userdata_root(), pk, u"RegCompany", o);
    bool has_s = reg_get_str(userdata_root(), pk, u"ProductID", s);
    (void)has_o;
    auto put = [&](const ustr &val, void *buf, DWORD *len) -> UINT {
        if (buf && len) {
            size_t need = wide ? val.size() : u16_to_ansi(val).size();
            if (*len <= need) { *len = (DWORD)need; return ERROR_MORE_DATA; }
        }
        return wide ? copy_out_w(val, (WCHAR *)buf, len) : copy_out_a(val, (char *)buf, len);
    };
    if (user && ulen && !has_u) {
        if (*ulen > 0) (*ulen)--;
        return 0;   /* USERINFOSTATE_ABSENT */
    }
    if (ulen) {
        UINT ru = put(u, user, ulen);
        if (ru == ERROR_MORE_DATA) return -3;   /* USERINFOSTATE_MOREDATA */
        if (ru == ERROR_INVALID_PARAMETER) return -2;
    }
    if (olen) {
        UINT ro = put(o, org, olen);
        if (ro == ERROR_MORE_DATA) return -3;
        if (ro == ERROR_INVALID_PARAMETER) return -2;
    }
    if (serial && slen && !has_s) {
        if (*slen > 0) (*slen)--;
        return 0;   /* USERINFOSTATE_ABSENT */
    }
    if (slen) {
        UINT rs = put(s, serial, slen);
        if (rs == ERROR_MORE_DATA) return -3;
        if (rs == ERROR_INVALID_PARAMETER) return -2;
    }
    return has_s ? 1 : 0;   /* USERINFOSTATE_PRESENT : USERINFOSTATE_ABSENT */
}
static WINAPI int tt_MsiGetUserInfoW(const WCHAR *code, WCHAR *user, DWORD *ulen, WCHAR *org, DWORD *olen, WCHAR *serial, DWORD *slen)
{
    ustr cw;
    if (!probe_wstr(code, cw)) return -2;
    if ((user && !ulen) || (org && !olen) || (serial && !slen)) return -2;
    if ((ulen && !tt_mem_writable(ulen, sizeof(DWORD))) || (olen && !tt_mem_writable(olen, sizeof(DWORD))) ||
        (slen && !tt_mem_writable(slen, sizeof(DWORD)))) return -2;
    return get_user_info_impl(cw, true, user, ulen, org, olen, serial, slen);
}
static WINAPI int tt_MsiGetUserInfoA(const char *code, char *user, DWORD *ulen, char *org, DWORD *olen, char *serial, DWORD *slen)
{
    std::string ca;
    if (!probe_astr(code, ca)) return -2;   /* USERINFOSTATE_INVALIDARG */
    if ((user && !ulen) || (org && !olen) || (serial && !slen)) return -2;
    if ((ulen && !tt_mem_writable(ulen, sizeof(DWORD))) || (olen && !tt_mem_writable(olen, sizeof(DWORD))) ||
        (slen && !tt_mem_writable(slen, sizeof(DWORD)))) return -2;
    return get_user_info_impl(ansi_to_u16(ca.c_str()), false, user, ulen, org, olen, serial, slen);
}
static WINAPI UINT tt_MsiCollectUserInfoW(const WCHAR *code)
{
    ustr cw;
    if (!probe_wstr(code, cw) || !valid_guid(cw)) return ERROR_INVALID_PARAMETER;
    if (!product_registered(cw)) return E_UNKNOWN_PRODUCT;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiCollectUserInfoA(const char *code)
{
    std::string ca;
    if (!probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    ustr cw = ansi_to_u16(ca.c_str());
    return tt_MsiCollectUserInfoW(wc(cw));
}

/* ------------------------------------------------------------------ files and packages */

static UINT file_version(const ustr &path, ustr *ver, ustr *lang)
{
    DWORD attrs = api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW")(wc(path));
    if (attrs == 0xFFFFFFFF && path.find_first_of(u"\\/:") == ustr::npos) return ERROR_FILE_NOT_FOUND;
    DWORD h = 0;
    /* builtin system DLLs (no file in the prefix) have synthesised version resources */
    DWORD n = api<DWORD (WINAPI *)(const WCHAR *, DWORD *)>("version", "GetFileVersionInfoSizeW")(wc(path), &h);
    if (!n && attrs == 0xFFFFFFFF) return ERROR_FILE_NOT_FOUND;
    if (!n) return 1006;   /* ERROR_FILE_INVALID: no version resource */
    std::vector<uint8_t> b(n);
    if (!api<BOOL (WINAPI *)(const WCHAR *, DWORD, DWORD, void *)>("version", "GetFileVersionInfoW")(wc(path), 0, n, b.data())) return 1006;
    struct VS_FIXED { DWORD sig, struc, ms, ls, pms, pls, mask, flags, os, type, sub, dms, dls; } *f = nullptr;
    UINT len = 0;
    typedef BOOL (WINAPI *vq_t)(void *, const WCHAR *, void **, UINT *);
    if (ver) {
        if (!api<vq_t>("version", "VerQueryValueW")(b.data(), (const WCHAR *)u"\\", (void **)&f, &len) || !f || len < 16) return 1006;   /* 16: up to ls; a shorter root value is no VS_FIXEDFILEINFO */
        char s[64];
        snprintf(s, sizeof s, "%u.%u.%u.%u", (unsigned)(f->ms >> 16), (unsigned)(f->ms & 0xFFFF), (unsigned)(f->ls >> 16), (unsigned)(f->ls & 0xFFFF));
        *ver = S(s);
    }
    if (lang) {
        WORD *tr = nullptr;
        lang->clear();
        if (api<vq_t>("version", "VerQueryValueW")(b.data(), (const WCHAR *)u"\\VarFileInfo\\Translation", (void **)&tr, &len) && tr && len >= 4) *lang = itos(tr[0]);
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetFileVersionW(const WCHAR *path, WCHAR *vbuf, DWORD *vlen, WCHAR *lbuf, DWORD *llen)
{
    if (!path || (vbuf && !vlen) || (lbuf && !llen)) return ERROR_INVALID_PARAMETER;
    ustr v, l;
    UINT r = file_version(wz(path), vlen ? &v : nullptr, llen ? &l : nullptr);
    if (r) return r;
    UINT a = vlen ? copy_out_w(v, vbuf, vlen) : 0, b = llen ? copy_out_w(l, lbuf, llen) : 0;
    return a ? a : b;
}
static WINAPI UINT tt_MsiGetFileVersionA(const char *path, char *vbuf, DWORD *vlen, char *lbuf, DWORD *llen)
{
    if (!path || (vbuf && !vlen) || (lbuf && !llen)) return ERROR_INVALID_PARAMETER;
    ustr v, l;
    UINT r = file_version(ansi_to_u16(path), vlen ? &v : nullptr, llen ? &l : nullptr);
    if (r) return r;
    UINT a = vlen ? copy_out_a(v, vbuf, vlen) : 0, b = llen ? copy_out_a(l, lbuf, llen) : 0;
    return a ? a : b;
}
struct MSIFILEHASHINFO_ { DWORD size; DWORD data[4]; };
static WINAPI UINT tt_MsiGetFileHashW(const WCHAR *path, DWORD opts, MSIFILEHASHINFO_ *h)
{
    ustr pw;
    if (opts || !h || !tt_mem_writable(h, sizeof *h) || h->size != sizeof *h || !probe_wstr(path, pw))
        return ERROR_INVALID_PARAMETER;
    if (pw.empty()) return ERROR_PATH_NOT_FOUND;
    std::string u = unix_path(pw);
    int fd = -1;
    int open_err = ENOENT;
    if (!u.empty()) {
        do { fd = open(u.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        if (fd < 0) open_err = errno;
        else {
            struct stat st;
            if (fstat(fd, &st) != 0) { open_err = errno; close(fd); fd = -1; }
            else if (!S_ISREG(st.st_mode)) { open_err = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; close(fd); fd = -1; }
            else { int fl = fcntl(fd, F_GETFL); if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK); }
        }
    }
    if (fd < 0) {
        if (open_err == ENOENT) return ERROR_FILE_NOT_FOUND;
        if (open_err == ENOTDIR) return ERROR_PATH_NOT_FOUND;
        if (open_err == EACCES || open_err == EISDIR) return ERROR_ACCESS_DENIED;
        return tt_errno_to_win(open_err);
    }
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c) { close(fd); return 14 /* ERROR_OUTOFMEMORY */; }
    if (EVP_DigestInit_ex(c, EVP_md5(), nullptr) != 1) {
        EVP_MD_CTX_free(c); close(fd); return 14 /* ERROR_OUTOFMEMORY */;
    }
    std::vector<uint8_t> b(65536);
    ssize_t n;
    uint64_t total = 0;
    int read_err = 0;
    for (;;) {
        n = read(fd, b.data(), b.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            read_err = errno;
            break;
        }
        if (n == 0) break;
        total += (uint64_t)n;
        if (EVP_DigestUpdate(c, b.data(), (size_t)n) != 1) {
            EVP_MD_CTX_free(c); close(fd); return 14 /* ERROR_OUTOFMEMORY */;
        }
    }
    close(fd);
    if (read_err) {
        EVP_MD_CTX_free(c);
        return tt_errno_to_win(read_err);
    }
    unsigned char md[16]; unsigned ml = 0;
    if (EVP_DigestFinal_ex(c, md, &ml) != 1) {
        EVP_MD_CTX_free(c);
        return 14 /* ERROR_OUTOFMEMORY */;
    }
    EVP_MD_CTX_free(c);
    if (total == 0) memset(h->data, 0, 16);
    else memcpy(h->data, md, 16);
    return ERROR_SUCCESS;
}
bool msi::file_md5_words(const ustr &path, DWORD out[4])
{
    MSIFILEHASHINFO_ h = {};
    h.size = sizeof(h);
    if (tt_MsiGetFileHashW(wc(path), 0, &h) != ERROR_SUCCESS) return false;
    memcpy(out, h.data, sizeof(h.data));
    return true;
}
static WINAPI UINT tt_MsiGetFileHashA(const char *path, DWORD opts, MSIFILEHASHINFO_ *h)
{
    std::string pa;
    if (opts || !probe_astr(path, pa)) return ERROR_INVALID_PARAMETER;
    ustr w = ansi_to_u16(pa.c_str());
    return tt_MsiGetFileHashW(wc(w), opts, h);
}
static WINAPI UINT tt_MsiVerifyPackageW(const WCHAR *path)
{
    if (!path) return ERROR_INVALID_PARAMETER;
    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) return 14 /* ERROR_OUTOFMEMORY */;
    UINT r = db->open(wz(path), 0, ustr());
    if (r == E_OPEN_FAILED) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return E_INSTALL_PACKAGE_OPEN_FAILED; }
    return r ? E_INSTALL_PACKAGE_INVALID : ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiVerifyPackageA(const char *path) { ustr w = ansi_to_u16(path); return tt_MsiVerifyPackageW(path ? wc(w) : nullptr); }

/* ------------------------------------------------------------------ source lists and patches (what bootstrappers call) */

constexpr DWORD SL_CODE_MASK       = 0xC0000000u;
constexpr DWORD SL_CODE_PRODUCT    = 0x00000000u;
constexpr DWORD SL_CODE_PATCH      = 0x40000000u;
constexpr DWORD SL_TYPE_NETWORK    = 0x00000001u;
constexpr DWORD SL_TYPE_URL        = 0x00000002u;
constexpr DWORD SL_TYPE_MEDIA      = 0x00000004u;

static UINT sl_copy_out_w(const ustr &s, WCHAR *buf, DWORD *len)
{
    if (!len) { if (buf) return ERROR_INVALID_PARAMETER; return ERROR_SUCCESS; }
    if (!tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD n = (DWORD)s.size();
    if (buf) {
        if (*len <= n) { *len = n; return ERROR_MORE_DATA; }
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)n + 1, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
            return ERROR_INVALID_PARAMETER;
        memcpy(buf, s.c_str(), bytes);
    }
    *len = n;
    return ERROR_SUCCESS;
}
static UINT sl_copy_out_a_str(const std::string &a, char *buf, DWORD *len)
{
    if (!len) { if (buf) return ERROR_INVALID_PARAMETER; return ERROR_SUCCESS; }
    if (!tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD n = (DWORD)a.size();
    if (buf) {
        if (*len <= n) { *len = n; return ERROR_MORE_DATA; }
        if (!tt_mem_writable(buf, (size_t)n + 1)) return ERROR_INVALID_PARAMETER;
        memcpy(buf, a.c_str(), (size_t)n + 1);
    }
    *len = n;
    return ERROR_SUCCESS;
}
static UINT sl_copy_out_a(const ustr &s, char *buf, DWORD *len)
{
    return sl_copy_out_a_str(u16_to_ansi(s), buf, len);
}

static bool sl_reg_get_msi_str(HKEY_ root, const ustr &key, const ustr &name, ustr &v)
{
    v.clear();
    HKEY_ h = nullptr;
    if (api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(key), 0, 0x20019 | REG_VIEW64, &h)) return false;
    typedef LONG (WINAPI *q_t)(HKEY_, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    DWORD type = 0, size = 0;
    LONG e = api<q_t>("advapi32", "RegQueryValueExW")(h, name.empty() ? nullptr : wc(name), nullptr, &type, nullptr, &size);
    if (e) { close_key(h); return false; }
    std::vector<uint8_t> d;
    e = tt_sized_read(size, ERROR_MORE_DATA, [&](DWORD &n) {
        size_t need = 0;
        if (!tt::checked_add((size_t)n, (size_t)2, &need) || !tt::try_vec_grow(d, need)) return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        d.assign(need, 0);
        return api<q_t>("advapi32", "RegQueryValueExW")(h, name.empty() ? nullptr : wc(name), nullptr, &type, d.data(), &n);
    });
    close_key(h);
    if (e) return false;
    if (type == 4 && size >= 4) { DWORD x; memcpy(&x, d.data(), 4); v = u"#" + itos(x); return true; }
    if (!tt::try_str_reserve(v, size / 2)) return false;
    v.assign((const char16_t *)d.data(), size / 2);
    while (!v.empty() && !v.back()) v.pop_back();
    return true;
}

static UINT sl_resolve_key(const ustr &code, const ustr &sid, int ctx, DWORD opts, HKEY_ &root, ustr &sl_key)
{
    if (!valid_guid(code)) return ERROR_INVALID_PARAMETER;
    if (ctx != 1 && ctx != 2 && ctx != 4) return ERROR_INVALID_PARAMETER;
    if (ctx == 4 && !sid.empty()) return ERROR_INVALID_PARAMETER;
    DWORD code_bits = opts & SL_CODE_MASK;
    if (code_bits != SL_CODE_PRODUCT && code_bits != SL_CODE_PATCH) return ERROR_INVALID_PARAMETER;
    bool is_patch = (code_bits == SL_CODE_PATCH);
    bool machine = (ctx == 4);
    ustr sq = squash_guid(code);
    root = root_of(machine);
    if (is_patch) {
        ustr pbase = (ctx == 1) ? (u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\Managed\\" + (sid.empty() ? user_sid() : sid) + u"\\Installer\\Patches\\" + sq)
                                : ((machine ? ustr(u"Software\\Classes\\Installer\\Patches\\")
                                            : ustr(u"Software\\Microsoft\\Installer\\Patches\\")) + sq);
        if (ctx == 1) root = reg_root(2);
        if (!reg_key_exists(root, pbase) && !reg_key_exists(userdata_root(), userdata_for(sid, machine) + u"Patches\\" + sq))
            return E_UNKNOWN_PATCH;
        sl_key = pbase + u"\\SourceList";
        if (!reg_key_exists(root, sl_key)) return E_BAD_CONFIGURATION;
        return ERROR_SUCCESS;
    }
    ustr pbase = (ctx == 1) ? managed_products_key(sid) + sq : products_key(machine) + sq;
    if (ctx == 1) root = reg_root(2);
    bool foreign_sid = (ctx == 2) && !sid.empty() && !ieq(sid, user_sid());
    if (foreign_sid || !reg_key_exists(root, pbase))
        return E_UNKNOWN_PRODUCT;
    sl_key = pbase + u"\\SourceList";
    if (!reg_key_exists(root, sl_key)) return E_BAD_CONFIGURATION;
    return ERROR_SUCCESS;
}

static UINT sl_resolve_legacy_key(const ustr &code, const ustr &user, HKEY_ &root, ustr &sl_key)
{
    if (!valid_guid(code)) return ERROR_INVALID_PARAMETER;
    ustr sq = squash_guid(code);
    /* Non-empty user targets per-user contexts (managed, then unmanaged); NULL/empty targets machine, managed, unmanaged */
    int order[3]; int n = 0;
    if (!user.empty()) { order[n++] = 1; order[n++] = 2; }
    else { order[n++] = 4; order[n++] = 1; order[n++] = 2; }
    for (int i = 0; i < n; i++) {
        int ctx = order[i];
        if (!product_in_ctx(sq, ustr(), ctx)) continue;
        bool mach = (ctx == 4);
        root = (ctx == 1) ? reg_root(2) : root_of(mach);
        ustr pbase = (ctx == 1) ? managed_products_key(ustr()) + sq : products_key(mach) + sq;
        sl_key = pbase + u"\\SourceList";
        if (!reg_key_exists(root, sl_key)) return E_BAD_CONFIGURATION;
        return ERROR_SUCCESS;
    }
    return E_UNKNOWN_PRODUCT;
}

static ustr sl_normalize_source(const ustr &src, DWORD stype)
{
    ustr out = src;
    if (out.empty()) return out;
    if (stype == SL_TYPE_NETWORK) {
        if (out.back() != u'\\') out.push_back(u'\\');
    } else if (stype == SL_TYPE_URL) {
        if (out.back() != u'/') out.push_back(u'/');
    }
    return out;
}

static std::vector<std::pair<DWORD, ustr>> sl_read_numbered(HKEY_ root, const ustr &subkey, bool msi_dword = false)
{
    std::vector<std::pair<DWORD, ustr>> out;
    for (const ustr &vname : reg_values(root, subkey)) {
        int n = 0;
        if (!stoi_strict(vname, n) || (!msi_dword && n <= 0)) continue;
        ustr val;
        bool ok = msi_dword ? sl_reg_get_msi_str(root, subkey, vname, val)
                            : reg_get_str(root, subkey, vname, val);
        if (ok) out.push_back({ (DWORD)n, val });
    }
    std::sort(out.begin(), out.end(), [](const auto &a, const auto &b) { return (int)a.first < (int)b.first; });
    return out;
}

/* items: what sl_read_numbered gave, changed. If that could not be read, the old entries stay */
static UINT sl_write_numbered(HKEY_ root, const ustr &subkey, const std::vector<ustr> &items)
{
    LONG unreadable;
    std::vector<ustr> old = reg_values(root, subkey, REG_VIEW64, &unreadable);
    if (unreadable) return ERROR_ACCESS_DENIED;
    for (const ustr &vname : old) {
        int n = 0;
        if (stoi_strict(vname, n) && n > 0) reg_delete_value(root, subkey, vname);
    }
    for (size_t i = 0; i < items.size(); i++)
        reg_set_str(root, subkey, itos((long long)(i + 1)), items[i]);
    return ERROR_SUCCESS;
}

static UINT sl_add_source_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts, const ustr &src, DWORD idx)
{
    if (src.empty()) return ERROR_INVALID_PARAMETER;
    DWORD stype = opts & 0x0Fu;
    if (stype != SL_TYPE_NETWORK && stype != SL_TYPE_URL) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) return r;
    ustr sub = sl_key + (stype == SL_TYPE_NETWORK ? u"\\Net" : u"\\URL");
    ustr norm = sl_normalize_source(src, stype);
    auto cur = sl_read_numbered(root, sub);
    std::vector<ustr> list;
    list.reserve(cur.size() + 1);
    for (auto &kv : cur) {
        if (!ieq(kv.second, norm)) list.push_back(kv.second);
    }
    if (idx == 0 || idx > list.size()) list.push_back(norm);
    else list.insert(list.begin() + (ptrdiff_t)(idx - 1), norm);
    return sl_write_numbered(root, sub, list);
}

static WINAPI UINT tt_MsiSourceListAddSourceExW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts, const WCHAR *src, DWORD idx)
{
    ustr cw, sw, srcw;
    if (!probe_wstr(code, cw) || !probe_wstr(src, srcw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    return sl_add_source_impl(cw, sw, ctx, opts, srcw, idx);
}
static WINAPI UINT tt_MsiSourceListAddSourceExA(const char *code, const char *sid, int ctx, DWORD opts, const char *src, DWORD idx)
{
    std::string ca, sa, srca;
    if (!probe_astr(code, ca) || !probe_astr(src, srca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    return sl_add_source_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts, ansi_to_u16(srca.c_str()), idx);
}

static UINT sl_add_source_legacy(const ustr &code, const ustr &user, DWORD reserved, const ustr &src)
{
    if (reserved != 0 || src.empty()) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_legacy_key(code, user, root, sl_key);
    if (r) return r;
    DWORD stype = (src.find(u"://") != ustr::npos) ? SL_TYPE_URL : SL_TYPE_NETWORK;
    ustr sub = sl_key + (stype == SL_TYPE_NETWORK ? u"\\Net" : u"\\URL");
    ustr norm = sl_normalize_source(src, stype);
    auto cur = sl_read_numbered(root, sub);
    std::vector<ustr> list;
    list.reserve(cur.size() + 1);
    for (auto &kv : cur) if (!ieq(kv.second, norm)) list.push_back(kv.second);
    list.push_back(norm);
    return sl_write_numbered(root, sub, list);
}
static WINAPI UINT tt_MsiSourceListAddSourceW(const WCHAR *code, const WCHAR *user, DWORD r, const WCHAR *src)
{
    ustr cw, uw, sw;
    if (!probe_wstr(code, cw) || !probe_wstr(src, sw)) return ERROR_INVALID_PARAMETER;
    if (user && !probe_wstr(user, uw)) return ERROR_INVALID_PARAMETER;
    return sl_add_source_legacy(cw, uw, r, sw);
}
static WINAPI UINT tt_MsiSourceListAddSourceA(const char *code, const char *user, DWORD r, const char *src)
{
    std::string ca, ua, sa;
    if (!probe_astr(code, ca) || !probe_astr(src, sa)) return ERROR_INVALID_PARAMETER;
    if (user && !probe_astr(user, ua)) return ERROR_INVALID_PARAMETER;
    return sl_add_source_legacy(ansi_to_u16(ca.c_str()), user ? ansi_to_u16(ua.c_str()) : ustr(), r, ansi_to_u16(sa.c_str()));
}

static UINT sl_add_media_disk_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts, DWORD id, const ustr *label, const ustr *prompt)
{
    if ((label && label->empty()) || (prompt && prompt->empty())) return ERROR_INVALID_PARAMETER;
    if ((opts & ~SL_CODE_MASK) != 0) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) return r;
    ustr val = (label ? *label : ustr()) + u";" + (prompt ? *prompt : ustr());
    reg_set_str(root, sl_key + u"\\Media", itos((long long)(int)id), val);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListAddMediaDiskW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts, DWORD id, const WCHAR *label, const WCHAR *prompt)
{
    ustr cw, sw, lw, pw;
    if (!probe_wstr(code, cw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    if (label && !probe_wstr(label, lw)) return ERROR_INVALID_PARAMETER;
    if (prompt && !probe_wstr(prompt, pw)) return ERROR_INVALID_PARAMETER;
    return sl_add_media_disk_impl(cw, sw, ctx, opts, id, label ? &lw : nullptr, prompt ? &pw : nullptr);
}
static WINAPI UINT tt_MsiSourceListAddMediaDiskA(const char *code, const char *sid, int ctx, DWORD opts, DWORD id, const char *label, const char *prompt)
{
    std::string ca, sa, la, pa;
    if (!probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    if (label && !probe_astr(label, la)) return ERROR_INVALID_PARAMETER;
    if (prompt && !probe_astr(prompt, pa)) return ERROR_INVALID_PARAMETER;
    ustr lw = label ? ansi_to_u16(la.c_str()) : ustr();
    ustr pw = prompt ? ansi_to_u16(pa.c_str()) : ustr();
    return sl_add_media_disk_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts, id,
                                  label ? &lw : nullptr, prompt ? &pw : nullptr);
}

static UINT sl_set_info_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts, const ustr &prop, const ustr *val)
{
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) return r;
    if (prop.empty() || !val) return E_UNKNOWN_PROPERTY;
    DWORD stype = opts & 0x0Fu;
    if (ieq(prop, u"PackageName")) {
        if (stype) return ERROR_INVALID_PARAMETER;
        reg_set_str(root, sl_key, u"PackageName", *val);
        return ERROR_SUCCESS;
    }
    if (ieq(prop, u"LastUsedSource")) {
        if (stype != SL_TYPE_NETWORK && stype != SL_TYPE_URL) return ERROR_INVALID_PARAMETER;
        ustr sub = sl_key + (stype == SL_TYPE_NETWORK ? u"\\Net" : u"\\URL");
        ustr norm = sl_normalize_source(*val, stype);
        auto cur = sl_read_numbered(root, sub);
        DWORD slot = 0;
        for (auto &kv : cur) if (ieq(kv.second, norm)) { slot = kv.first; break; }
        if (!slot) {
            slot = cur.empty() ? 1 : cur.back().first + 1;
            reg_set_str(root, sub, itos((long long)slot), norm);
        }
        char16_t prefix = (stype == SL_TYPE_URL) ? u'u' : u'n';
        ustr stored = ustr(1, prefix) + u";" + itos((long long)slot) + u";" + *val;
        reg_set_str(root, sl_key, u"LastUsedSource", stored);
        return ERROR_SUCCESS;
    }
    if (ieq(prop, u"MediaPackagePath")) {
        if (stype) return ERROR_INVALID_PARAMETER;
        reg_set_str(root, sl_key + u"\\Media", u"MediaPackage", *val);
        return ERROR_SUCCESS;
    }
    if (ieq(prop, u"DiskPrompt")) {
        if (stype) return ERROR_INVALID_PARAMETER;
        reg_set_str(root, sl_key + u"\\Media", u"DiskPrompt", *val);
        return ERROR_SUCCESS;
    }
    if (ieq(prop, u"Transforms")) {
        if (stype) return ERROR_INVALID_PARAMETER;
        reg_set_str(root, sl_key, u"Transforms", *val);
        return ERROR_SUCCESS;
    }
    return E_UNKNOWN_PROPERTY;
}
static WINAPI UINT tt_MsiSourceListSetInfoW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts, const WCHAR *prop, const WCHAR *val)
{
    ustr cw, sw, pw, vw;
    if (!probe_wstr(code, cw) || !probe_wstr(prop, pw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    if (val && !probe_wstr(val, vw)) return ERROR_INVALID_PARAMETER;
    return sl_set_info_impl(cw, sw, ctx, opts, pw, val ? &vw : nullptr);
}
static WINAPI UINT tt_MsiSourceListSetInfoA(const char *code, const char *sid, int ctx, DWORD opts, const char *prop, const char *val)
{
    std::string ca, sa, pa, va;
    if (!probe_astr(code, ca) || !probe_astr(prop, pa)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    if (val && !probe_astr(val, va)) return ERROR_INVALID_PARAMETER;
    ustr vw = val ? ansi_to_u16(va.c_str()) : ustr();
    return sl_set_info_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts,
                            ansi_to_u16(pa.c_str()), val ? &vw : nullptr);
}

static UINT sl_get_info_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts, const ustr &prop, ustr &out)
{
    out.clear();
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) return r;
    if (prop.empty()) return E_UNKNOWN_PROPERTY;
    if (ieq(prop, u"PackageName")) {
        reg_get_str(root, sl_key, u"PackageName", out);
        return ERROR_SUCCESS;
    }
    if (ieq(prop, u"MediaPackagePath")) {
        reg_get_str(root, sl_key + u"\\Media", u"MediaPackage", out);
        return ERROR_SUCCESS;
    }
    if (ieq(prop, u"DiskPrompt")) {
        reg_get_str(root, sl_key + u"\\Media", u"DiskPrompt", out);
        return ERROR_SUCCESS;
    }
    if (ieq(prop, u"Transforms")) {
        reg_get_str(root, sl_key, u"Transforms", out);
        return ERROR_SUCCESS;
    }
    if (ieq(prop, u"LastUsedSource") || ieq(prop, u"LastUsedType")) {
        ustr raw;
        if (!reg_get_str(root, sl_key, u"LastUsedSource", raw) || raw.empty())
            return ERROR_SUCCESS;
        if (ieq(prop, u"LastUsedType")) {
            char16_t c = raw[0];
            if (c == u'n' || c == u'u' || c == u'm' || c == u'N' || c == u'U' || c == u'M')
                out.assign(1, (c >= u'A' && c <= u'Z') ? (char16_t)(c + 32) : c);
        } else {
            size_t semi = raw.rfind(u';');
            out = (semi == ustr::npos) ? raw : raw.substr(semi + 1);
        }
        return ERROR_SUCCESS;
    }
    return E_UNKNOWN_PROPERTY;
}
static WINAPI UINT tt_MsiSourceListGetInfoW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts, const WCHAR *prop, WCHAR *val, DWORD *len)
{
    ustr cw, sw, pw;
    if (!probe_wstr(code, cw) || !probe_wstr(prop, pw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    if (val && !len) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr out;
    UINT r = sl_get_info_impl(cw, sw, ctx, opts, pw, out);
    if (r) return r;
    return len ? sl_copy_out_w(out, val, len) : ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListGetInfoA(const char *code, const char *sid, int ctx, DWORD opts, const char *prop, char *val, DWORD *len)
{
    std::string ca, sa, pa;
    if (!probe_astr(code, ca) || !probe_astr(prop, pa)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    if (val && !len) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr out;
    UINT r = sl_get_info_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts, ansi_to_u16(pa.c_str()), out);
    if (r) return r;
    return len ? sl_copy_out_a(out, val, len) : ERROR_SUCCESS;
}

static UINT sl_clear_all_ex_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts)
{
    DWORD stypes = opts & 0x0Fu;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) return r;
    if (!stypes || (stypes & SL_TYPE_NETWORK)) reg_delete_tree(root, sl_key + u"\\Net");
    if (!stypes || (stypes & SL_TYPE_URL))     reg_delete_tree(root, sl_key + u"\\URL");
    if (!stypes || (stypes & SL_TYPE_MEDIA))   reg_delete_tree(root, sl_key + u"\\Media");
    if (!stypes) reg_delete_value(root, sl_key, u"LastUsedSource");
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListClearAllExW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts)
{
    ustr cw, sw;
    if (!probe_wstr(code, cw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    return sl_clear_all_ex_impl(cw, sw, ctx, opts);
}
static WINAPI UINT tt_MsiSourceListClearAllExA(const char *code, const char *sid, int ctx, DWORD opts)
{
    std::string ca, sa;
    if (!probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    return sl_clear_all_ex_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts);
}

static UINT sl_clear_all_legacy(const ustr &code, const ustr &user, DWORD reserved)
{
    if (reserved != 0) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_legacy_key(code, user, root, sl_key);
    if (r) return r;
    reg_delete_tree(root, sl_key + u"\\Net");
    reg_delete_tree(root, sl_key + u"\\URL");
    reg_delete_tree(root, sl_key + u"\\Media");
    reg_delete_value(root, sl_key, u"LastUsedSource");
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListClearAllW(const WCHAR *code, const WCHAR *user, DWORD r)
{
    ustr cw, uw;
    if (!probe_wstr(code, cw)) return ERROR_INVALID_PARAMETER;
    if (user && !probe_wstr(user, uw)) return ERROR_INVALID_PARAMETER;
    return sl_clear_all_legacy(cw, uw, r);
}
static WINAPI UINT tt_MsiSourceListClearAllA(const char *code, const char *user, DWORD r)
{
    std::string ca, ua;
    if (!probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (user && !probe_astr(user, ua)) return ERROR_INVALID_PARAMETER;
    return sl_clear_all_legacy(ansi_to_u16(ca.c_str()), user ? ansi_to_u16(ua.c_str()) : ustr(), r);
}

static UINT sl_clear_source_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts, const ustr &src)
{
    if (src.empty()) return ERROR_INVALID_PARAMETER;
    DWORD stype = opts & 0x0Fu;
    if (stype != SL_TYPE_NETWORK && stype != SL_TYPE_URL) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) return r;
    ustr sub = sl_key + (stype == SL_TYPE_NETWORK ? u"\\Net" : u"\\URL");
    ustr norm = sl_normalize_source(src, stype);
    auto cur = sl_read_numbered(root, sub);
    std::vector<ustr> kept;
    for (auto &kv : cur) {
        if (!ieq(kv.second, norm) && !ieq(kv.second, src)) kept.push_back(kv.second);
    }
    return sl_write_numbered(root, sub, kept);
}
static WINAPI UINT tt_MsiSourceListClearSourceW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts, const WCHAR *src)
{
    ustr cw, sw, srcw;
    if (!probe_wstr(code, cw) || !probe_wstr(src, srcw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    return sl_clear_source_impl(cw, sw, ctx, opts, srcw);
}
static WINAPI UINT tt_MsiSourceListClearSourceA(const char *code, const char *sid, int ctx, DWORD opts, const char *src)
{
    std::string ca, sa, srca;
    if (!probe_astr(code, ca) || !probe_astr(src, srca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    return sl_clear_source_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts, ansi_to_u16(srca.c_str()));
}

static __thread DWORD tl_sl_enum_src_next = 0;
static __thread DWORD tl_sl_enum_disk_next = 0;

static UINT sl_enum_sources_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts, DWORD idx, ustr &out)
{
    out.clear();
    DWORD stype = opts & 0x0Fu;
    if (stype != SL_TYPE_NETWORK && stype != SL_TYPE_URL) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    if (idx != 0 && idx != tl_sl_enum_src_next) { return ERROR_INVALID_PARAMETER; }
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) { tl_sl_enum_src_next = 0; return r; }
    ustr sub = sl_key + (stype == SL_TYPE_NETWORK ? u"\\Net" : u"\\URL");
    if (!reg_get_str(root, sub, itos((long long)((uint64_t)idx + 1)), out)) {
        tl_sl_enum_src_next = 0;
        return ERROR_NO_MORE_ITEMS;
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListEnumSourcesW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts, DWORD idx, WCHAR *buf, DWORD *len)
{
    ustr cw, sw;
    if (!probe_wstr(code, cw)) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    if (sid && !probe_wstr(sid, sw)) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    if (buf && !len) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    if (len && !tt_mem_writable(len, sizeof(DWORD))) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    ustr out;
    UINT r = sl_enum_sources_impl(cw, sw, ctx, opts, idx, out);
    if (r) return r;
    UINT cr = len ? sl_copy_out_w(out, buf, len) : ERROR_SUCCESS;
    if (cr == ERROR_SUCCESS && (buf || !len)) tl_sl_enum_src_next = idx + 1;
    return cr;
}
static WINAPI UINT tt_MsiSourceListEnumSourcesA(const char *code, const char *sid, int ctx, DWORD opts, DWORD idx, char *buf, DWORD *len)
{
    std::string ca, sa;
    if (!probe_astr(code, ca)) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    if (sid && !probe_astr(sid, sa)) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    if (buf && !len) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    if (len && !tt_mem_writable(len, sizeof(DWORD))) { tl_sl_enum_src_next = 0; return ERROR_INVALID_PARAMETER; }
    ustr out;
    UINT r = sl_enum_sources_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts, idx, out);
    if (r) return r;
    UINT cr = len ? sl_copy_out_a(out, buf, len) : ERROR_SUCCESS;
    if (cr == ERROR_SUCCESS && (buf || !len)) tl_sl_enum_src_next = idx + 1;
    return cr;
}

static UINT sl_enum_media_disks_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts, DWORD idx,
                                     DWORD &disk_id, ustr &vol_out, ustr &prompt_out)
{
    disk_id = 0; vol_out.clear(); prompt_out.clear();
    if ((opts & ~SL_CODE_MASK) != 0) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (idx != 0 && idx != tl_sl_enum_disk_next) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) { tl_sl_enum_disk_next = 0; return r; }
    auto disks = sl_read_numbered(root, sl_key + u"\\Media", true);
    if (idx >= disks.size()) { tl_sl_enum_disk_next = 0; return ERROR_NO_MORE_ITEMS; }
    disk_id = disks[idx].first;
    const ustr &raw = disks[idx].second;
    size_t semi = raw.find(u';');
    if (semi == ustr::npos) {
        vol_out = raw;
        prompt_out = raw;
    } else {
        vol_out = raw.substr(0, semi);
        prompt_out = raw.substr(semi + 1);
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListEnumMediaDisksW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts, DWORD idx,
                                                    DWORD *pdisk_id, WCHAR *vol, DWORD *vol_len, WCHAR *prompt, DWORD *prompt_len)
{
    ustr cw, sw;
    if (!probe_wstr(code, cw)) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (sid && !probe_wstr(sid, sw)) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (vol && !vol_len) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (prompt && !prompt_len) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (pdisk_id && !tt_mem_writable(pdisk_id, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (vol_len && !tt_mem_writable(vol_len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (prompt_len && !tt_mem_writable(prompt_len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD did = 0; ustr vo, po;
    UINT r = sl_enum_media_disks_impl(cw, sw, ctx, opts, idx, did, vo, po);
    if (r) return r;
    if (pdisk_id) *pdisk_id = did;
    bool need_more = (vol && vol_len && *vol_len <= vo.size()) || (prompt && prompt_len && *prompt_len <= po.size());
    if (need_more) {
        if (vol_len) *vol_len = (DWORD)vo.size();
        if (prompt_len) *prompt_len = (DWORD)po.size();
        return ERROR_MORE_DATA;
    }
    UINT r1 = vol_len ? sl_copy_out_w(vo, vol, vol_len) : ERROR_SUCCESS;
    UINT r2 = prompt_len ? sl_copy_out_w(po, prompt, prompt_len) : ERROR_SUCCESS;
    UINT cr = r1 ? r1 : r2;
    bool len_query = (!vol && vol_len) || (!prompt && prompt_len);
    if (cr == ERROR_SUCCESS && !len_query) tl_sl_enum_disk_next = idx + 1;
    return cr;
}
static WINAPI UINT tt_MsiSourceListEnumMediaDisksA(const char *code, const char *sid, int ctx, DWORD opts, DWORD idx,
                                                    DWORD *pdisk_id, char *vol, DWORD *vol_len, char *prompt, DWORD *prompt_len)
{
    std::string ca, sa;
    if (!probe_astr(code, ca)) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (sid && !probe_astr(sid, sa)) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (vol && !vol_len) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (prompt && !prompt_len) { tl_sl_enum_disk_next = 0; return ERROR_INVALID_PARAMETER; }
    if (pdisk_id && !tt_mem_writable(pdisk_id, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (vol_len && !tt_mem_writable(vol_len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (prompt_len && !tt_mem_writable(prompt_len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    DWORD did = 0; ustr vo, po;
    UINT r = sl_enum_media_disks_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts, idx, did, vo, po);
    if (r) return r;
    if (pdisk_id) *pdisk_id = did;
    std::string va = u16_to_ansi(vo), pa = u16_to_ansi(po);
    bool need_more = (vol && vol_len && *vol_len <= va.size()) || (prompt && prompt_len && *prompt_len <= pa.size());
    if (need_more) {
        if (vol_len) *vol_len = (DWORD)va.size();
        if (prompt_len) *prompt_len = (DWORD)pa.size();
        return ERROR_MORE_DATA;
    }
    UINT r1 = vol_len ? sl_copy_out_a_str(va, vol, vol_len) : ERROR_SUCCESS;
    UINT r2 = prompt_len ? sl_copy_out_a_str(pa, prompt, prompt_len) : ERROR_SUCCESS;
    UINT cr = r1 ? r1 : r2;
    bool len_query = (!vol && vol_len) || (!prompt && prompt_len);
    if (cr == ERROR_SUCCESS && !len_query) tl_sl_enum_disk_next = idx + 1;
    return cr;
}

static UINT sl_force_resolution_impl(const ustr &code, const ustr &user, DWORD reserved)
{
    if (reserved != 0) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_legacy_key(code, user, root, sl_key);
    if (r) return r;
    reg_delete_value(root, sl_key, u"LastUsedSource");
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListForceResolutionW(const WCHAR *code, const WCHAR *user, DWORD r)
{
    ustr cw, uw;
    if (!probe_wstr(code, cw)) return ERROR_INVALID_PARAMETER;
    if (user && !probe_wstr(user, uw)) return ERROR_INVALID_PARAMETER;
    return sl_force_resolution_impl(cw, uw, r);
}
static WINAPI UINT tt_MsiSourceListForceResolutionA(const char *code, const char *user, DWORD r)
{
    std::string ca, ua;
    if (!probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (user && !probe_astr(user, ua)) return ERROR_INVALID_PARAMETER;
    return sl_force_resolution_impl(ansi_to_u16(ca.c_str()), user ? ansi_to_u16(ua.c_str()) : ustr(), r);
}

/* MsiSourceListForceResolutionEx: LastUsedSource of the product or patch in the context goes, so that the next
 * installation resolves the source again; MsiSourceListClearMediaDisk: one disk of SourceList\Media goes (a disk
 * not registered is no error). dwOptions holds only MSICODE_PRODUCT / MSICODE_PATCH. */
static UINT sl_force_resolution_ex_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts)
{
    if ((opts & ~SL_CODE_MASK) != 0) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) return r;
    reg_delete_value(root, sl_key, u"LastUsedSource");
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListForceResolutionExW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts)
{
    ustr cw, sw;
    if (!probe_wstr(code, cw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    return sl_force_resolution_ex_impl(cw, sw, ctx, opts);
}
static WINAPI UINT tt_MsiSourceListForceResolutionExA(const char *code, const char *sid, int ctx, DWORD opts)
{
    std::string ca, sa;
    if (!probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    return sl_force_resolution_ex_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts);
}
static UINT sl_clear_media_disk_impl(const ustr &code, const ustr &sid, int ctx, DWORD opts, DWORD id)
{
    if ((opts & ~SL_CODE_MASK) != 0) return ERROR_INVALID_PARAMETER;
    HKEY_ root = nullptr;
    ustr sl_key;
    UINT r = sl_resolve_key(code, sid, ctx, opts, root, sl_key);
    if (r) return r;
    reg_delete_value(root, sl_key + u"\\Media", itos((long long)(int)id));
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiSourceListClearMediaDiskW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD opts, DWORD id)
{
    ustr cw, sw;
    if (!probe_wstr(code, cw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    return sl_clear_media_disk_impl(cw, sw, ctx, opts, id);
}
static WINAPI UINT tt_MsiSourceListClearMediaDiskA(const char *code, const char *sid, int ctx, DWORD opts, DWORD id)
{
    std::string ca, sa;
    if (!probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    return sl_clear_media_disk_impl(ansi_to_u16(ca.c_str()), sid ? ansi_to_u16(sa.c_str()) : ustr(), ctx, opts, id);
}

/* MsiGetProductCodeFromPackageCode: the installed product whose registered PackageCode is this one */
static UINT product_of_package_code(const ustr &pkg, ustr &out)
{
    if (!valid_guid(pkg)) return ERROR_INVALID_PARAMETER;
    std::vector<std::pair<ustr, bool>> prods = all_products_cached();   /* a copy: product_info reads the registry */
    for (auto &pm : prods) {
        ustr v;
        if (product_info(pm.first, u"PackageCode", v) == ERROR_SUCCESS && ieq(v, pkg)) { out = pm.first; return ERROR_SUCCESS; }
    }
    return E_UNKNOWN_PRODUCT;
}
static WINAPI UINT tt_MsiGetProductCodeFromPackageCodeW(const WCHAR *pkg_code, WCHAR *prod_buf)
{
    ustr pk, pc;
    if (!probe_wstr(pkg_code, pk) || !prod_buf || !tt_mem_writable(prod_buf, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    UINT r = product_of_package_code(pk, pc);
    if (r) { prod_buf[0] = 0; return r; }
    size_t n = pc.size() < 38 ? pc.size() : 38;   /* a GUID and the terminator fit the 39 characters */
    memcpy(prod_buf, pc.c_str(), n * sizeof(WCHAR));
    prod_buf[n] = 0;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetProductCodeFromPackageCodeA(const char *pkg_code, char *prod_buf)
{
    std::string pa;
    ustr pc;
    if (!probe_astr(pkg_code, pa) || !prod_buf || !tt_mem_writable(prod_buf, 39)) return ERROR_INVALID_PARAMETER;
    UINT r = product_of_package_code(ansi_to_u16(pa.c_str()), pc);
    if (r) { prod_buf[0] = 0; return r; }
    size_t n = pc.size() < 38 ? pc.size() : 38;
    for (size_t i = 0; i < n; i++) prod_buf[i] = (char)pc[i];   /* a GUID is ASCII */
    prod_buf[n] = 0;
    return ERROR_SUCCESS;
}

/* MsiInstallMissingFile: the feature of the product that holds the file (a File table name, short or long) is
 * reinstalled with REINSTALLMODE_FILEMISSING, which puts back the product's files that are gone */
static UINT install_missing_file(const ustr &code, const ustr &file)
{
    if (!valid_guid(code) || file.empty()) return ERROR_INVALID_PARAMETER;
    if (!product_registered(code)) return E_UNKNOWN_PRODUCT;
    UINT err = 0;
    ustr pkg = product_maintenance_package(code, err);
    if (pkg.empty()) return err ? err : E_INSTALL_SOURCE_ABSENT;
    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) return 14 /* ERROR_OUTOFMEMORY */;
    if (db->open(pkg, 0, ustr())) return E_INSTALL_PACKAGE_OPEN_FAILED;
    size_t s = file.find_last_of(u"\\/");
    ustr name = s == ustr::npos ? file : file.substr(s + 1);
    if (name.empty()) return ERROR_INVALID_PARAMETER;   /* a directory ("dir\\") names no file */
    std::vector<Ptr<Record>> files, fcs;
    if (db->run(u"SELECT `FileName`, `Component_` FROM `File`", nullptr, &files)) return ERROR_FILE_NOT_FOUND;
    ustr comp;
    for (auto &r : files) {
        ustr fn = r->str(1);
        size_t bar = fn.find(u'|');
        if (ieq(fn.substr(0, bar), name) || (bar != ustr::npos && ieq(fn.substr(bar + 1), name))) { comp = r->str(2); break; }
    }
    if (comp.empty()) return ERROR_FILE_NOT_FOUND;
    if (db->run(u"SELECT `Feature_`, `Component_` FROM `FeatureComponents`", nullptr, &fcs)) return E_BAD_CONFIGURATION;
    for (auto &r : fcs)
        if (r->str(2) == comp) {
            ustr feature = r->str(1);
            db = Ptr<Database>();   /* the reinstallation opens the package itself */
            return tt_MsiReinstallFeatureW(wc(code), wc(feature), 0x2 /* REINSTALLMODE_FILEMISSING */);
        }
    return E_BAD_CONFIGURATION;
}
static WINAPI UINT tt_MsiInstallMissingFileW(const WCHAR *prod_code, const WCHAR *file)
{
    ustr p, f;
    if (!probe_wstr(prod_code, p) || !probe_wstr(file, f)) return ERROR_INVALID_PARAMETER;
    return install_missing_file(p, f);
}
static WINAPI UINT tt_MsiInstallMissingFileA(const char *prod_code, const char *file)
{
    std::string p, f;
    if (!probe_astr(prod_code, p) || !probe_astr(file, f)) return ERROR_INVALID_PARAMETER;
    return install_missing_file(ansi_to_u16(p.c_str()), ansi_to_u16(f.c_str()));
}

/* MsiNotifySidChange: a user's SID changed (a domain migration): the installer's per-user data (UserData\<SID>,
 * Managed\<SID>) moves to the new SID */
static bool sid_string_ok(const ustr &s)
{
    void *psid = nullptr;
    if (s.empty() || !api<BOOL (WINAPI *)(const WCHAR *, void **)>("advapi32", "ConvertStringSidToSidW")(wc(s), &psid)) return false;
    tt_LocalFree(psid);
    return true;
}
static UINT notify_sid_change(const ustr &old_sid, const ustr &new_sid)
{
    if (!sid_string_ok(old_sid) || !sid_string_ok(new_sid)) return ERROR_INVALID_PARAMETER;
    if (ieq(old_sid, new_sid)) return ERROR_SUCCESS;
    static const char16_t *const parents[] = { u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData",
                                               u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\Managed" };
    /* check every parent before renaming any: a taken new SID must not leave the data half moved */
    for (const char16_t *parent : parents)
        if (reg_key_exists(reg_root(2), ustr(parent) + u"\\" + old_sid) && reg_key_exists(reg_root(2), ustr(parent) + u"\\" + new_sid))
            return E_FUNCTION_FAILED;
    for (const char16_t *parent : parents) {
        if (!reg_key_exists(reg_root(2), ustr(parent) + u"\\" + old_sid)) continue;
        HKEY_ h = nullptr;
        if (api<open_t>("advapi32", "RegOpenKeyExW")(reg_root(2), (const WCHAR *)parent, 0, 0xF003F | REG_VIEW64, &h))
            return E_FUNCTION_FAILED;
        LONG e = api<LONG (WINAPI *)(HKEY_, const WCHAR *, const WCHAR *)>("advapi32", "RegRenameKey")(h, wc(old_sid), wc(new_sid));
        close_key(h);
        if (e) return E_FUNCTION_FAILED;   /* also: the new SID has data of its own already */
    }
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiNotifySidChangeW(const WCHAR *old_sid, const WCHAR *new_sid)
{
    ustr o, n;
    if (!probe_wstr(old_sid, o) || !probe_wstr(new_sid, n)) return ERROR_INVALID_PARAMETER;
    return notify_sid_change(o, n);
}
static WINAPI UINT tt_MsiNotifySidChangeA(const char *old_sid, const char *new_sid)
{
    std::string o, n;
    if (!probe_astr(old_sid, o) || !probe_astr(new_sid, n)) return ERROR_INVALID_PARAMETER;
    return notify_sid_change(ansi_to_u16(o.c_str()), ansi_to_u16(n.c_str()));
}
struct PATCHSEQ_ { const WCHAR *data; int type; DWORD order; UINT status; };
struct PATCHSEQA_ { const char *data; int type; DWORD order; UINT status; };

static ustr win_full_path(const ustr &p)
{
    auto gfp = api<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("kernel32", "GetFullPathNameW");
    WCHAR b[1024];
    DWORD n = gfp(wc(p), 1024, b, nullptr);
    if (n && n < 1024) return wz(b);
    if (n >= 1024) {
        std::vector<WCHAR> dyn;
        if (tt::try_vec_grow(dyn, (size_t)n + 1)) {
            dyn.resize((size_t)n + 1);
            DWORD n2 = gfp(wc(p), n + 1, dyn.data(), nullptr);
            if (n2 && n2 <= n) return wz(dyn.data());
        }
    }
    return p;
}
static bool win_file_exists(const ustr &p)
{
    std::string u = unix_path(p);
    struct stat st;
    return !u.empty() && !stat(u.c_str(), &st) && S_ISREG(st.st_mode);
}
static ustr quoted(const ustr &v) { ustr q = u"\""; for (char16_t c : v) { if (c == u'"') q += u"\"\""; else q += c; } return q + u"\""; }

static ustr db_prop_locked(Database *db, const char *name)
{
    if (!db->has_table(u"Property")) return ustr();
    Ptr<Record> prm(new (std::nothrow) Record(1));
    if (!prm) return ustr();
    prm->f[1] = Field::of(S(name));
    std::vector<Ptr<Record>> rows;
    if (db->run_locked(u"SELECT `Value` FROM `Property` WHERE `Property` = ?", prm.get(), &rows) || rows.empty()) return ustr();
    return rows[0]->str(1);
}

static void patch_ver_parts(const ustr &s, unsigned out[4])
{
    for (int i = 0; i < 4; i++) out[i] = 0;
    int part = 0;
    for (size_t i = 0; i < s.size() && part < 4; i++) {
        if (s[i] >= u'0' && s[i] <= u'9') out[part] = out[part] * 10u + (unsigned)(s[i] - u'0');
        else if (s[i] == u'.') part++;
        else break;
    }
}

static bool patch_lang_matches(const ustr &langs, const ustr &target_lang)
{
    if (langs.empty() || langs == u"0") return true;
    size_t a = 0;
    while (a <= langs.size()) {
        size_t b = langs.find(u',', a);
        if (b == ustr::npos) b = langs.size();
        size_t s = a, e = b;
        while (s < e && (langs[s] == u' ' || langs[s] == u'\t')) s++;
        while (e > s && (langs[e - 1] == u' ' || langs[e - 1] == u'\t')) e--;
        if (langs.substr(s, e - s) == target_lang) return true;
        a = b + 1;
    }
    return false;
}

static ustr xml_trim(const ustr &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == u' ' || s[a] == u'\t' || s[a] == u'\r' || s[a] == u'\n')) a++;
    while (b > a && (s[b - 1] == u' ' || s[b - 1] == u'\t' || s[b - 1] == u'\r' || s[b - 1] == u'\n')) b--;
    return s.substr(a, b - a);
}

static bool xml_append_raw(ustr &dst, const ustr &src, size_t off, size_t count)
{
    if (!count) return true;
    size_t want_chars = 0, want_bytes = 0;
    if (!tt::checked_add(dst.size(), count, &want_chars) || want_chars > dst.max_size()) return false;
    if (want_chars > dst.capacity()) {
        size_t grow = std::max(want_chars, dst.capacity() * 2u);
        if (!tt::checked_mul(grow + 1u, sizeof(char16_t), &want_bytes) || !tt::try_alloc_probe(want_bytes)) return false;
        dst.reserve(grow);
    }
    dst.append(src, off, count);
    return true;
}

static bool xml_unescape_append(ustr &out, const ustr &in, size_t off, size_t count)
{
    if (!count) return true;
    size_t want_chars = 0, want_bytes = 0;
    if (!tt::checked_add(out.size(), count, &want_chars) || want_chars > out.max_size()) return false;
    if (want_chars > out.capacity()) {
        size_t grow = std::max(want_chars, out.capacity() * 2u);
        if (!tt::checked_mul(grow + 1u, sizeof(char16_t), &want_bytes) || !tt::try_alloc_probe(want_bytes)) return false;
        out.reserve(grow);
    }
    size_t end = off + count;
    for (size_t i = off; i < end; i++) {
        if (in[i] != u'&') { out.push_back(in[i]); continue; }
        size_t semi = in.find(u';', i + 1);
        if (semi == ustr::npos || semi >= end || semi - i > 12) { out.push_back(in[i]); continue; }
        ustr ent = in.substr(i + 1, semi - i - 1);
        if (ent == u"lt") out.push_back(u'<');
        else if (ent == u"gt") out.push_back(u'>');
        else if (ent == u"amp") out.push_back(u'&');
        else if (ent == u"quot") out.push_back(u'"');
        else if (ent == u"apos") out.push_back(u'\'');
        else if (ent.size() >= 2 && ent[0] == u'#') {
            uint32_t cp = 0;
            bool ok = true;
            if (ent[1] == u'x' || ent[1] == u'X') {
                if (ent.size() < 3) ok = false;
                for (size_t k = 2; ok && k < ent.size(); k++) {
                    char16_t c = ent[k];
                    int d = (c >= u'0' && c <= u'9') ? c - u'0'
                          : (c >= u'a' && c <= u'f') ? c - u'a' + 10
                          : (c >= u'A' && c <= u'F') ? c - u'A' + 10 : -1;
                    if (d < 0 || cp > 0x10FFFFu) ok = false;
                    else cp = (cp << 4) | (uint32_t)d;
                }
            } else {
                for (size_t k = 1; ok && k < ent.size(); k++) {
                    if (ent[k] < u'0' || ent[k] > u'9' || cp > 0x10FFFFu) ok = false;
                    else cp = cp * 10u + (uint32_t)(ent[k] - u'0');
                }
            }
            if (ok && cp && cp <= 0x10FFFFu) {
                if (cp < 0x10000u) out.push_back((char16_t)cp);
                else { cp -= 0x10000u; out.push_back((char16_t)(0xD800u | (cp >> 10))); out.push_back((char16_t)(0xDC00u | (cp & 0x3FFu))); }
            } else {
                out.push_back(in[i]);
                continue;
            }
        } else {
            out.push_back(in[i]);
            continue;
        }
        i = semi;
    }
    return true;
}

static UINT read_xml_patch_file(const ustr &path, ustr &out)
{
    out.clear();
    std::string u = unix_path(path);
    if (u.empty()) return E_PATCH_PACKAGE_OPEN_FAILED;
    int fd;
    do { fd = open(u.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return E_PATCH_PACKAGE_OPEN_FAILED;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return E_PATCH_PACKAGE_OPEN_FAILED; }
    tt::TryBuf buf;
    uint8_t chunk[2048];
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof chunk);
        if (r < 0) { if (errno == EINTR) continue; close(fd); return E_PATCH_PACKAGE_OPEN_FAILED; }
        if (r == 0) break;
        if (!buf.append(chunk, (size_t)r)) { close(fd); return 14 /* ERROR_OUTOFMEMORY */; }
    }
    close(fd);
    if (buf.size() == 0) return E_PATCH_PACKAGE_INVALID;
    const uint8_t *d = (const uint8_t *)buf.data();
    size_t n = buf.size();
    if (n >= 2 && d[0] == 0xFF && d[1] == 0xFE) {
        size_t chars = (n - 2) / 2;
        if (!tt::try_str_reset_resize(out, chars)) return 14 /* ERROR_OUTOFMEMORY */;
        if (chars) memcpy(&out[0], d + 2, chars * 2);
        return ERROR_SUCCESS;
    }
    if (n >= 2 && d[0] == 0xFE && d[1] == 0xFF) {
        size_t chars = (n - 2) / 2;
        if (!tt::try_str_reset_resize(out, chars)) return 14 /* ERROR_OUTOFMEMORY */;
        for (size_t i = 0; i < chars; i++) out[i] = (char16_t)(((uint16_t)d[2 + i * 2] << 8) | d[2 + i * 2 + 1]);
        return ERROR_SUCCESS;
    }
    if (n >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) { d += 3; n -= 3; }
    if (!tt_utf8_to_u16((const char *)d, n, out)) return 14 /* ERROR_OUTOFMEMORY */;
    return ERROR_SUCCESS;
}

static UINT eval_xml_patch(Database *target, const ustr &xml, std::vector<PatchSeq> &seq_out)
{
    seq_out.clear();
    size_t p = 0, len = xml.size();
    if (p < len && xml[p] == 0xFEFF) p++;
    auto is_ws = [](char16_t c) { return c == u' ' || c == u'\t' || c == u'\r' || c == u'\n'; };
    auto is_name = [](char16_t c) {
        return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9') ||
               c == u'_' || c == u'-' || c == u':' || c == u'.';
    };
    auto local_name = [](const ustr &qname) -> ustr {
        size_t col = qname.rfind(u':');
        return col == ustr::npos ? qname : qname.substr(col + 1);
    };
    auto skip_ws = [&] { while (p < len && is_ws(xml[p])) p++; };
    auto parse_bool = [](const ustr &v, bool def) -> bool {
        if (v.empty()) return def;
        if (ieq(v, u"true") || v == u"1") return true;
        if (ieq(v, u"false") || v == u"0") return false;
        return def;
    };

    struct XmlTarget {
        bool has_pc = false, val_pc = true; ustr pc;
        bool has_ver = false, val_ver = false; ustr ver, cmp_type, cmp_filter;
        bool has_lang = false, val_lang = false; ustr lang;
        bool has_up = false, val_up = false; ustr up;
    };
    struct XmlSeq { ustr family, prod, seq; int attrs = 0; };
    std::vector<ustr> top_targets;
    std::vector<XmlTarget> targets;
    std::vector<XmlSeq> seqs;
    std::vector<ustr> stack;
    bool saw_root = false;
    bool in_target = false, in_seq = false, capture_text = false;
    XmlTarget cur_target;
    XmlSeq cur_seq;
    ustr cur_text;
    std::vector<std::pair<ustr, ustr>> cur_attrs;

    auto finish_leaf = [&](const ustr &tag, const std::vector<std::pair<ustr, ustr>> &attrs, const ustr &decoded_text) {
        auto attr = [&](const char16_t *k) -> ustr {
            for (const auto &kv : attrs) if (ieq(kv.first, k)) return kv.second;
            return ustr();
        };
        ustr val = xml_trim(decoded_text);
        if (stack.size() == 1 && ieq(tag, u"TargetProductCode")) {
            if (!val.empty()) top_targets.push_back(val);
        } else if (in_target && stack.size() == 2) {
            if (ieq(tag, u"TargetProductCode")) { cur_target.has_pc = true; cur_target.val_pc = parse_bool(attr(u"Validate"), true); cur_target.pc = val; }
            else if (ieq(tag, u"TargetVersion")) { cur_target.has_ver = true; cur_target.val_ver = parse_bool(attr(u"Validate"), false); cur_target.cmp_type = attr(u"ComparisonType"); cur_target.cmp_filter = attr(u"ComparisonFilter"); cur_target.ver = val; }
            else if (ieq(tag, u"TargetLanguage")) { cur_target.has_lang = true; cur_target.val_lang = parse_bool(attr(u"Validate"), false); cur_target.lang = val; }
            else if (ieq(tag, u"UpgradeCode")) { cur_target.has_up = true; cur_target.val_up = parse_bool(attr(u"Validate"), false); cur_target.up = val; }
        } else if (in_seq && stack.size() == 2) {
            if (ieq(tag, u"PatchFamily")) cur_seq.family = val;
            else if (ieq(tag, u"ProductCode")) cur_seq.prod = val;
            else if (ieq(tag, u"Sequence")) cur_seq.seq = val;
            else if (ieq(tag, u"Attributes")) { int av = 0; if (stoi_strict(val, av)) cur_seq.attrs = av; }
        }
    };

    while (p < len) {
        size_t lt = xml.find(u'<', p);
        if (lt == ustr::npos) {
            for (size_t k = p; k < len; k++) if (!is_ws(xml[k])) return E_PATCH_PACKAGE_INVALID;
            break;
        }
        if (lt > p) {
            if (stack.empty()) {
                for (size_t k = p; k < lt; k++) if (!is_ws(xml[k])) return E_PATCH_PACKAGE_INVALID;
            } else if (capture_text) {
                if (!xml_unescape_append(cur_text, xml, p, lt - p)) return 14 /* ERROR_OUTOFMEMORY */;
            }
        }
        p = lt + 1;
        if (p >= len) return E_PATCH_PACKAGE_INVALID;
        if (xml[p] == u'?') {
            size_t end = xml.find(u"?>", p + 1);
            if (end == ustr::npos) return E_PATCH_PACKAGE_INVALID;
            p = end + 2;
            continue;
        }
        if (xml[p] == u'!') {
            if (p + 2 < len && xml[p + 1] == u'-' && xml[p + 2] == u'-') {
                size_t end = xml.find(u"-->", p + 3);
                if (end == ustr::npos) return E_PATCH_PACKAGE_INVALID;
                p = end + 3;
                continue;
            }
            if (p + 7 < len && xml.compare(p + 1, 7, u"[CDATA[") == 0) {
                size_t end = xml.find(u"]]>", p + 8);
                if (end == ustr::npos) return E_PATCH_PACKAGE_INVALID;
                if (capture_text && !xml_append_raw(cur_text, xml, p + 8, end - (p + 8))) return 14 /* ERROR_OUTOFMEMORY */;
                p = end + 3;
                continue;
            }
            size_t end = xml.find(u'>', p + 1);
            if (end == ustr::npos) return E_PATCH_PACKAGE_INVALID;
            p = end + 1;
            continue;
        }
        if (xml[p] == u'/') {
            p++;
            size_t ns = p;
            while (p < len && is_name(xml[p])) p++;
            if (p == ns) return E_PATCH_PACKAGE_INVALID;
            ustr tag = local_name(xml.substr(ns, p - ns));
            skip_ws();
            if (p >= len || xml[p] != u'>') return E_PATCH_PACKAGE_INVALID;
            p++;
            if (stack.empty() || stack.back() != tag) return E_PATCH_PACKAGE_INVALID;
            stack.pop_back();
            finish_leaf(tag, cur_attrs, cur_text);
            cur_text.clear();
            cur_attrs.clear();
            capture_text = false;
            if (stack.size() == 1 && in_target && ieq(tag, u"TargetProduct")) {
                if (cur_target.has_pc || cur_target.has_up || cur_target.has_ver || cur_target.has_lang)
                    targets.push_back(std::move(cur_target));
                cur_target = {};
                in_target = false;
            } else if (stack.size() == 1 && in_seq && ieq(tag, u"SequenceData")) {
                if (!cur_seq.family.empty()) seqs.push_back(std::move(cur_seq));
                cur_seq = {};
                in_seq = false;
            }
            continue;
        }
        size_t ns = p;
        while (p < len && is_name(xml[p])) p++;
        if (p == ns) return E_PATCH_PACKAGE_INVALID;
        ustr tag = local_name(xml.substr(ns, p - ns));
        std::vector<std::pair<ustr, ustr>> attrs;
        bool self_close = false;
        for (;;) {
            skip_ws();
            if (p >= len) return E_PATCH_PACKAGE_INVALID;
            if (xml[p] == u'>') { p++; break; }
            if (xml[p] == u'/') {
                if (p + 1 >= len || xml[p + 1] != u'>') return E_PATCH_PACKAGE_INVALID;
                self_close = true;
                p += 2;
                break;
            }
            size_t as = p;
            while (p < len && is_name(xml[p])) p++;
            if (p == as) return E_PATCH_PACKAGE_INVALID;
            ustr aname = local_name(xml.substr(as, p - as));
            skip_ws();
            if (p >= len || xml[p] != u'=') return E_PATCH_PACKAGE_INVALID;
            p++;
            skip_ws();
            if (p >= len || (xml[p] != u'"' && xml[p] != u'\'')) return E_PATCH_PACKAGE_INVALID;
            char16_t q = xml[p++];
            size_t vs = p;
            while (p < len && xml[p] != q) p++;
            if (p >= len) return E_PATCH_PACKAGE_INVALID;
            ustr aval;
            if (!xml_unescape_append(aval, xml, vs, p - vs)) return 14 /* ERROR_OUTOFMEMORY */;
            attrs.push_back({ std::move(aname), std::move(aval) });
            p++;
        }
        if (!saw_root) {
            if (!ieq(tag, u"MsiPatch")) return E_PATCH_PACKAGE_INVALID;
            for (const auto &kv : attrs) {
                if (ieq(kv.first, u"PatchGUID") && !kv.second.empty() && !valid_guid(kv.second))
                    return E_PATCH_PACKAGE_INVALID;
            }
            saw_root = true;
        } else if (stack.empty()) {
            return E_PATCH_PACKAGE_INVALID;
        }
        cur_text.clear();
        if (self_close) {
            capture_text = false;
            if (!(stack.size() == 1 && ieq(tag, u"TargetProduct"))) finish_leaf(tag, attrs, ustr());
        } else {
            if (stack.size() == 1 && ieq(tag, u"TargetProduct")) { cur_target = {}; in_target = true; }
            else if (stack.size() == 1 && ieq(tag, u"SequenceData")) { cur_seq = {}; in_seq = true; }
            capture_text = (stack.size() == 1 && ieq(tag, u"TargetProductCode")) ||
                           (stack.size() == 2 && (in_target || in_seq));
            cur_attrs = std::move(attrs);
            stack.push_back(std::move(tag));
        }
    }
    if (!saw_root || !stack.empty()) return E_PATCH_PACKAGE_INVALID;

    ustr target_pc = db_prop_locked(target, "ProductCode");
    ustr target_ver = db_prop_locked(target, "ProductVersion");
    ustr target_lang = db_prop_locked(target, "ProductLanguage");
    ustr target_up = db_prop_locked(target, "UpgradeCode");

    if (!top_targets.empty()) {
        bool listed = false;
        for (const auto &t : top_targets) if (ieq(t, target_pc)) { listed = true; break; }
        if (!listed) return E_PATCH_TARGET_NOT_FOUND;
    }
    if (!targets.empty()) {
        bool matched = false;
        for (const auto &t : targets) {
            if (t.has_pc && t.val_pc && !ieq(target_pc, t.pc)) continue;
            if (t.has_up && t.val_up && !ieq(target_up, t.up)) continue;
            if (t.has_lang && t.val_lang && !patch_lang_matches(t.lang, target_lang)) continue;
            if (t.has_ver && t.val_ver) {
                int fields = 3;
                if (ieq(t.cmp_filter, u"Major")) fields = 1;
                else if (ieq(t.cmp_filter, u"MajorMinor")) fields = 2;
                else if (ieq(t.cmp_filter, u"MajorMinorUpdate")) fields = 3;
                else if (ieq(t.cmp_filter, u"None") || ieq(t.cmp_filter, u"All")) fields = 4;
                unsigned a[4], b[4];
                patch_ver_parts(target_ver, a);
                patch_ver_parts(t.ver, b);
                int cmp = 0;
                for (int k = 0; k < fields && !cmp; k++) cmp = a[k] < b[k] ? -1 : a[k] > b[k] ? 1 : 0;
                bool ok = ieq(t.cmp_type, u"LessThan") ? (cmp < 0)
                        : ieq(t.cmp_type, u"LessThanOrEqual") ? (cmp <= 0)
                        : ieq(t.cmp_type, u"GreaterThanOrEqual") ? (cmp >= 0)
                        : ieq(t.cmp_type, u"GreaterThan") ? (cmp > 0)
                        : (cmp == 0);
                if (!ok) continue;
            }
            matched = true;
            break;
        }
        if (!matched) return E_PATCH_TARGET_NOT_FOUND;
    } else if (top_targets.empty()) {
        return E_PATCH_TARGET_NOT_FOUND;
    }

    std::vector<bool> specific;
    std::vector<PatchSeq> all;
    for (const auto &s : seqs) {
        if (!target_pc.empty() && !s.prod.empty() && !ieq(s.prod, target_pc)) continue;
        all.push_back({ s.family, s.seq, s.attrs });
        specific.push_back(!s.prod.empty());
    }
    for (size_t i = 0; i < all.size(); i++) {
        bool drop = false;
        if (!specific[i] && !target_pc.empty())
            for (size_t k = 0; k < all.size(); k++) if (specific[k] && all[k].family == all[i].family) drop = true;
        if (!drop) seq_out.push_back(std::move(all[i]));
    }
    return ERROR_SUCCESS;
}

/* MsiDetermineApplicablePatches / MsiDeterminePatchSequence: the patches (files or XML) that apply to the target, in
 * the order to apply them: by MsiPatchSequence / <SequenceData> where two patches are of one family, else as given */
static void determine_sequence(Database *target, DWORD n, const ustr *data, const int *types, DWORD *order, UINT *status)
{
    struct Item { DWORD i; std::vector<PatchSeq> seq; };
    std::vector<Item> ok;
    for (DWORD i = 0; i < n; i++) {
        order[i] = (DWORD)-1;
        if (types[i] == 0) {
            PatchFile pf;
            UINT r = patch_open(win_full_path(data[i]), pf);
            if (r) { status[i] = r; continue; }
            if (!patch_applicable(target, pf)) { status[i] = E_PATCH_TARGET_NOT_FOUND; continue; }
            status[i] = ERROR_SUCCESS;
            ok.push_back({ i, patch_sequence(pf) });
        } else if (types[i] == 1 || types[i] == 2) {
            ustr xml_file;
            const ustr *xml_ptr = &data[i];
            if (types[i] == 1) {
                UINT rr = read_xml_patch_file(win_full_path(data[i]), xml_file);
                if (rr) { status[i] = rr; continue; }
                xml_ptr = &xml_file;
            }
            std::vector<PatchSeq> seq;
            UINT er = eval_xml_patch(target, *xml_ptr, seq);
            status[i] = er;
            if (!er) ok.push_back({ i, std::move(seq) });
        } else {
            status[i] = E_PATCH_PACKAGE_UNSUPPORTED;
        }
    }
    /* insertion: a patch goes before the first one of its family with a higher sequence */
    std::vector<Item> out;
    for (auto &it : ok) {
        size_t at = out.size();
        for (size_t k = 0; k < out.size() && at == out.size(); k++)
            for (auto &a : it.seq) for (auto &b : out[k].seq) if (a.family == b.family && version_less(a.seq, b.seq)) at = k;
        out.insert(out.begin() + at, it);
    }
    for (size_t k = 0; k < out.size(); k++) order[out[k].i] = (DWORD)k;
}
static UINT determine_applicable(const ustr &pkg, DWORD n, const ustr *data, const int *types, DWORD *order, UINT *status)
{
    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) return 14 /* ERROR_OUTOFMEMORY */;
    if (db->open(win_full_path(pkg), 0, ustr()) || !memcmp(db->clsid, CLSID_MSI_PATCH, 16) || !memcmp(db->clsid, CLSID_MSI_TRANSFORM, 16))
        return E_INSTALL_PACKAGE_OPEN_FAILED;
    tt::SysvScopedLock l(db->lock);
    determine_sequence(db.get(), n, data, types, order, status);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiDetermineApplicablePatchesW(const WCHAR *pkg, DWORD n, PATCHSEQ_ *info)
{
    ustr pw;
    size_t bytes = 0;
    if (!pkg || !n || !info || !probe_wstr(pkg, pw) || pw.empty()) return ERROR_INVALID_PARAMETER;
    if (!tt::checked_mul((size_t)n, sizeof(*info), &bytes) || !tt_mem_writable(info, bytes)) return ERROR_INVALID_PARAMETER;
    std::unique_ptr<ustr[]> d(new (std::nothrow) ustr[n]);
    std::unique_ptr<int[]> t(new (std::nothrow) int[n]);
    std::unique_ptr<DWORD[]> o(new (std::nothrow) DWORD[n]);
    std::unique_ptr<UINT[]> st(new (std::nothrow) UINT[n]);
    if (!d || !t || !o || !st) return 14 /* ERROR_OUTOFMEMORY */;
    for (DWORD i = 0; i < n; i++) {
        PATCHSEQ_ item = {};
        if (!tt_peek_copy(&item, info + i, sizeof item) || !probe_wstr(item.data, d[i])) return ERROR_INVALID_PARAMETER;
        t[i] = item.type;
    }
    UINT r = determine_applicable(pw, n, d.get(), t.get(), o.get(), st.get());
    if (!r) {
        for (DWORD i = 0; i < n; i++) {
            if (!tt_poke(&info[i].order, o[i]) || !tt_poke(&info[i].status, st[i])) return ERROR_INVALID_PARAMETER;
        }
    }
    return r;
}
static WINAPI UINT tt_MsiDetermineApplicablePatchesA(const char *pkg, DWORD n, PATCHSEQA_ *info)
{
    std::string pa;
    size_t bytes = 0;
    if (!pkg || !n || !info || !probe_astr(pkg, pa) || pa.empty()) return ERROR_INVALID_PARAMETER;
    if (!tt::checked_mul((size_t)n, sizeof(*info), &bytes) || !tt_mem_writable(info, bytes)) return ERROR_INVALID_PARAMETER;
    std::unique_ptr<ustr[]> d(new (std::nothrow) ustr[n]);
    std::unique_ptr<int[]> t(new (std::nothrow) int[n]);
    std::unique_ptr<DWORD[]> o(new (std::nothrow) DWORD[n]);
    std::unique_ptr<UINT[]> st(new (std::nothrow) UINT[n]);
    if (!d || !t || !o || !st) return 14 /* ERROR_OUTOFMEMORY */;
    for (DWORD i = 0; i < n; i++) {
        PATCHSEQA_ item = {};
        std::string da;
        if (!tt_peek_copy(&item, info + i, sizeof item) || !probe_astr(item.data, da)) return ERROR_INVALID_PARAMETER;
        d[i] = ansi_to_u16(da.c_str());
        t[i] = item.type;
    }
    UINT r = determine_applicable(ansi_to_u16(pa.c_str()), n, d.get(), t.get(), o.get(), st.get());
    if (!r) {
        for (DWORD i = 0; i < n; i++) {
            if (!tt_poke(&info[i].order, o[i]) || !tt_poke(&info[i].status, st[i])) return ERROR_INVALID_PARAMETER;
        }
    }
    return r;
}
static bool valid_context(int ctx) { return ctx == 1 || ctx == 2 || ctx == 4; }
static UINT determine_sequence_product(const ustr &code, const ustr *sid, int ctx, DWORD n, const ustr *d, const int *t, DWORD *o, UINT *st)
{
    if (!valid_guid(code) || !valid_context(ctx) || (ctx == 4 && sid)) return ERROR_INVALID_PARAMETER;
    bool m;
    if (!product_registered(code, &m) || m != (ctx == 4)) return E_UNKNOWN_PRODUCT;
    UINT err;
    ustr pkg = product_maintenance_package(code, err);
    if (pkg.empty()) return err;
    return determine_applicable(pkg, n, d, t, o, st);
}
static WINAPI UINT tt_MsiDeterminePatchSequenceW(const WCHAR *code, const WCHAR *sid, int ctx, DWORD n, PATCHSEQ_ *info)
{
    ustr cw, sw;
    size_t bytes = 0;
    if (!code || !n || !info || !probe_wstr(code, cw)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    if (!tt::checked_mul((size_t)n, sizeof(*info), &bytes) || !tt_mem_writable(info, bytes)) return ERROR_INVALID_PARAMETER;
    std::unique_ptr<ustr[]> d(new (std::nothrow) ustr[n]);
    std::unique_ptr<int[]> t(new (std::nothrow) int[n]);
    std::unique_ptr<DWORD[]> o(new (std::nothrow) DWORD[n]);
    std::unique_ptr<UINT[]> st(new (std::nothrow) UINT[n]);
    if (!d || !t || !o || !st) return 14 /* ERROR_OUTOFMEMORY */;
    for (DWORD i = 0; i < n; i++) {
        PATCHSEQ_ item = {};
        if (!tt_peek_copy(&item, info + i, sizeof item) || !item.data || !probe_wstr(item.data, d[i])) return ERROR_INVALID_PARAMETER;
        t[i] = item.type;
    }
    UINT r = determine_sequence_product(cw, sid ? &sw : nullptr, ctx, n, d.get(), t.get(), o.get(), st.get());
    if (!r) {
        for (DWORD i = 0; i < n; i++) {
            if (!tt_poke(&info[i].order, o[i]) || !tt_poke(&info[i].status, st[i])) return ERROR_INVALID_PARAMETER;
        }
    }
    return r;
}
static WINAPI UINT tt_MsiDeterminePatchSequenceA(const char *code, const char *sid, int ctx, DWORD n, PATCHSEQA_ *info)
{
    std::string ca, sa;
    size_t bytes = 0;
    if (!code || !n || !info || !probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    if (!tt::checked_mul((size_t)n, sizeof(*info), &bytes) || !tt_mem_writable(info, bytes)) return ERROR_INVALID_PARAMETER;
    std::unique_ptr<ustr[]> d(new (std::nothrow) ustr[n]);
    std::unique_ptr<int[]> t(new (std::nothrow) int[n]);
    std::unique_ptr<DWORD[]> o(new (std::nothrow) DWORD[n]);
    std::unique_ptr<UINT[]> st(new (std::nothrow) UINT[n]);
    if (!d || !t || !o || !st) return 14 /* ERROR_OUTOFMEMORY */;
    for (DWORD i = 0; i < n; i++) {
        PATCHSEQA_ item = {};
        std::string da;
        if (!tt_peek_copy(&item, info + i, sizeof item) || !item.data || !probe_astr(item.data, da)) return ERROR_INVALID_PARAMETER;
        d[i] = ansi_to_u16(da.c_str());
        t[i] = item.type;
    }
    ustr s = ansi_to_u16(sa.c_str());
    UINT r = determine_sequence_product(ansi_to_u16(ca.c_str()), sid ? &s : nullptr, ctx, n, d.get(), t.get(), o.get(), st.get());
    if (!r) {
        for (DWORD i = 0; i < n; i++) {
            if (!tt_poke(&info[i].order, o[i]) || !tt_poke(&info[i].status, st[i])) return ERROR_INVALID_PARAMETER;
        }
    }
    return r;
}

/* MsiGetPatchInfoEx: INSTALLPROPERTY_* of a patch applied to a product in a context */
static UINT patch_info_ex(const ustr &patch, const ustr &code, const ustr *sid, int ctx, const ustr &prop, ustr &v)
{
    if (!valid_guid(code) || !valid_guid(patch)) return ERROR_INVALID_PARAMETER;
    if (!valid_context(ctx) || (ctx == 4 && sid) || (sid && ieq(*sid, u"S-1-5-18"))) return ERROR_INVALID_PARAMETER;
    bool m = ctx == 4;
    ustr sq = squash_guid(code), sp = squash_guid(patch);
    ustr ud = userdata_for(sid ? *sid : ustr(), m);
    if (!reg_key_exists(userdata_root(), ud + u"Products\\" + sq + u"\\InstallProperties") &&
        !(ctx == 1 && reg_key_exists(reg_root(2), managed_products_key(sid ? *sid : ustr()) + sq)))
        return E_UNKNOWN_PRODUCT;
    ustr key = ud + u"Products\\" + sq + u"\\Patches\\" + sp;
    ustr pkey = ud + u"Patches\\" + sp;
    if (!reg_key_exists(userdata_root(), key) || !reg_key_exists(userdata_root(), pkey)) return E_UNKNOWN_PATCH;
    if (prop == u"Transforms") {
        if (!reg_get_str(ctx == 1 ? reg_root(2) : root_of(m), (ctx == 1 ? managed_products_key(sid ? *sid : ustr()) : products_key(m)) + sq + u"\\Patches", sp, v))
            return E_UNKNOWN_PATCH;
    }
    else if (prop == u"LocalPackage") {
        reg_get_str(userdata_root(), pkey, ctx == 1 ? u"ManagedLocalPackage" : u"LocalPackage", v);
    } else if (prop == u"InstallDate") reg_get_str(userdata_root(), key, u"Installed", v);
    else if (prop == u"Uninstallable" || prop == u"State" || prop == u"DisplayName" || prop == u"MoreInfoURL") reg_get_str(userdata_root(), key, prop, v);
    else return E_UNKNOWN_PROPERTY;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetPatchInfoExW(const WCHAR *patch, const WCHAR *code, const WCHAR *sid, int ctx, const WCHAR *prop, WCHAR *buf, DWORD *len)
{
    ustr pw, cw, sw, prw;
    if (!probe_wstr(patch, pw) || !probe_wstr(code, cw) || !probe_wstr(prop, prw) || (buf && !len)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, sw)) return ERROR_INVALID_PARAMETER;
    ustr v;
    UINT r = patch_info_ex(pw, cw, sid ? &sw : nullptr, ctx, prw, v);
    return r ? r : copy_out_w(v, buf, len);
}
static WINAPI UINT tt_MsiGetPatchInfoExA(const char *patch, const char *code, const char *sid, int ctx, const char *prop, char *buf, DWORD *len)
{
    std::string pa, ca, sa, pra;
    if (!probe_astr(patch, pa) || !probe_astr(code, ca) || !probe_astr(prop, pra) || (buf && !len)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    ustr v, s = sid ? ansi_to_u16(sa.c_str()) : ustr();
    UINT r = patch_info_ex(ansi_to_u16(pa.c_str()), ansi_to_u16(ca.c_str()), sid ? &s : nullptr, ctx, ansi_to_u16(pra.c_str()), v);
    return r ? r : copy_out_a_rpc(v, buf, len, true);
}
/* MsiGetPatchInfo: the LocalPackage of a patch applied to any product */
static UINT patch_info(const ustr &patch, const ustr &attr, ustr &v)
{
    if (!valid_guid(patch)) return ERROR_INVALID_PARAMETER;
    if (attr != u"LocalPackage") return E_UNKNOWN_PROPERTY;
    for (auto &pr : all_products())
        if (!patch_info_ex(patch, pr.first, nullptr, pr.second ? 4 : 2, attr, v)) return ERROR_SUCCESS;
    return E_UNKNOWN_PRODUCT;
}
static WINAPI UINT tt_MsiGetPatchInfoW(const WCHAR *patch, const WCHAR *attr, WCHAR *buf, DWORD *len)
{
    ustr pw, aw;
    if (!probe_wstr(patch, pw) || !probe_wstr(attr, aw) || (buf && !len)) return ERROR_INVALID_PARAMETER;
    ustr v;
    UINT r = patch_info(pw, aw, v);
    return r ? r : copy_out_w(v, buf, len);
}
static WINAPI UINT tt_MsiGetPatchInfoA(const char *patch, const char *attr, char *buf, DWORD *len)
{
    std::string pa, aa;
    if (!probe_astr(patch, pa) || !probe_astr(attr, aa) || (buf && !len)) return ERROR_INVALID_PARAMETER;
    ustr v;
    UINT r = patch_info(ansi_to_u16(pa.c_str()), ansi_to_u16(aa.c_str()), v);
    return r ? r : copy_out_a(v, buf, len);
}

/* MsiEnumPatchesEx: (patch, product, context) of the products asked for */
struct PatchRef { ustr patch, product, sid; int ctx; };
static UINT read_patches_multi_sz(HKEY_ root, const ustr &pkey, std::vector<ustr> &out)
{
    HKEY_ h = nullptr;
    if (api<open_t>("advapi32", "RegOpenKeyExW")(root, wc(pkey), 0, 0x20019 | REG_VIEW64, &h)) return ERROR_SUCCESS;
    typedef LONG (WINAPI *q_t)(HKEY_, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    DWORD type = 0, size = 0;
    LONG e = api<q_t>("advapi32", "RegQueryValueExW")(h, wc(u"Patches"), nullptr, &type, nullptr, &size);
    if (e) { close_key(h); return ERROR_SUCCESS; }
    if (type != 7 /* REG_MULTI_SZ */) { close_key(h); return E_BAD_CONFIGURATION; }
    std::vector<uint8_t> d;
    e = tt_sized_read(size, ERROR_MORE_DATA, [&](DWORD &n) {
        size_t need = 0;
        if (!tt::checked_add((size_t)n, (size_t)4, &need) || !tt::try_vec_grow(d, need)) return (LONG)ERROR_NOT_ENOUGH_MEMORY;
        d.assign(need, 0);
        return api<q_t>("advapi32", "RegQueryValueExW")(h, wc(u"Patches"), nullptr, &type, d.data(), &n);
    });
    if (e == (LONG)ERROR_NOT_ENOUGH_MEMORY) { close_key(h); return 14 /* ERROR_OUTOFMEMORY */; }
    if (e) { close_key(h); return ERROR_SUCCESS; }
    if (type != 7 /* REG_MULTI_SZ */) { close_key(h); return E_BAD_CONFIGURATION; }
    ustr raw;
    if (!tt::try_str_reserve(raw, size / 2)) { close_key(h); return 14 /* ERROR_OUTOFMEMORY */; }
    raw.assign((const char16_t *)d.data(), size / 2);
    bool any_bad = false;
    for (auto &x : multi_sz(raw)) {
        if (x.size() != 32 || unsquash_guid(x).empty()) { any_bad = true; continue; }
        DWORD vt = 0, vs = 0;
        if (!api<q_t>("advapi32", "RegQueryValueExW")(h, wc(x), nullptr, &vt, nullptr, &vs))
            out.push_back(x);
    }
    close_key(h);
    if (any_bad && out.empty()) return E_BAD_CONFIGURATION;
    return ERROR_SUCCESS;
}
static UINT enum_patches_ex(const ustr *code, const ustr *sid, DWORD ctx, DWORD filter, DWORD idx, PatchRef &out)
{
    if (code && !valid_guid(*code)) return ERROR_INVALID_PARAMETER;
    if (!ctx || ctx > 7 || ((ctx & 4) && sid) || (sid && ieq(*sid, u"S-1-5-18"))) return ERROR_INVALID_PARAMETER;
    if (!filter || filter > 15) return ERROR_INVALID_PARAMETER;
    ustr target_sid = (!sid || ieq(*sid, u"S-1-1-0")) ? user_sid() : *sid;
    struct PatchEnumKey {
        ustr code, sid;
        DWORD ctx = 0, filter = 0;
        bool operator!=(const PatchEnumKey &o) const {
            return ctx != o.ctx || filter != o.filter || !ieq(code, o.code) || !ieq(sid, o.sid);
        }
    };
    PatchEnumKey key{ code ? *code : ustr(), target_sid, ctx, filter };
    thread_local int64_t last_idx = -1;
    thread_local PatchEnumKey last_key;
    if (idx > 0 && (last_idx < 0 || key != last_key || (int64_t)idx > last_idx + 1)) return ERROR_INVALID_PARAMETER;
    std::vector<PatchRef> all;
    auto collect_prod = [&](HKEY_ prod_root, const ustr &prod_base, HKEY_ ud_root, const ustr &ud_base, int c, const ustr &psid) -> UINT {
        std::vector<ustr> prods;
        if (code) {
            ustr sq = squash_guid(*code);
            if (!sq.empty() && reg_key_exists(prod_root, prod_base + sq)) prods.push_back(sq);
        } else {
            for (auto &sq : reg_subkeys(prod_root, prod_base))
                if (sq.size() == 32 && !unsquash_guid(sq).empty()) prods.push_back(sq);
        }
        for (auto &sq : prods) {
            std::vector<ustr> plist;
            UINT r = read_patches_multi_sz(prod_root, prod_base + sq + u"\\Patches", plist);
            if (r) return r;
            ustr pcode = unsquash_guid(sq);
            for (auto &sp : plist) {
                ustr pkey = ud_base + u"Products\\" + sq + u"\\Patches\\" + sp;
                int state = 1;
                if (reg_key_exists(ud_root, pkey)) {
                    ustr st;
                    state = 0;
                    if (!reg_get_str(ud_root, pkey, u"State", st) || !stoi_strict(st, state)) {
                        if (filter == 1) continue;
                        return E_BAD_CONFIGURATION;
                    }
                } else if (c == 2 && !reg_key_exists(ud_root, ud_base + u"Patches\\" + sp)) {
                    continue;
                }
                if (!(state & (int)filter)) continue;
                all.push_back({ unsquash_guid(sp), pcode, psid, c });
            }
        }
        return ERROR_SUCCESS;
    };
    if (ctx & 1 /* MSIINSTALLCONTEXT_USERMANAGED */) {
        ustr base = u"Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\Managed\\" + target_sid + u"\\Installer\\Products\\";
        ustr ud = INSTALLER + target_sid + u"\\";
        UINT r = collect_prod(reg_root(2), base, reg_root(2), ud, 1, target_sid);
        if (r) return r;
    }
    if (ctx & 2 /* MSIINSTALLCONTEXT_USERUNMANAGED */) {
        UINT r = collect_prod(root_of(false), products_key(false), userdata_root(), userdata_for(target_sid, false), 2, target_sid);
        if (r) return r;
    }
    if (ctx & 4 /* MSIINSTALLCONTEXT_MACHINE */) {
        UINT r = collect_prod(root_of(true), products_key(true), root_of(true), userdata(true), 4, ustr());
        if (r) return r;
    }
    if (idx > all.size()) { last_idx = -1; return ERROR_INVALID_PARAMETER; }
    if (idx == all.size()) { last_idx = -1; return ERROR_NO_MORE_ITEMS; }
    last_idx = (int64_t)idx;
    last_key = std::move(key);
    out = all[idx];
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumPatchesExW(const WCHAR *code, const WCHAR *sid, DWORD ctx, DWORD filter, DWORD idx, WCHAR *patch, WCHAR *target, int *octx, WCHAR *osid, DWORD *sidlen)
{
    ustr c, s;
    if (code && !probe_wstr(code, c)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_wstr(sid, s)) return ERROR_INVALID_PARAMETER;
    if (osid && !sidlen) return ERROR_INVALID_PARAMETER;
    if (patch && !tt_mem_writable(patch, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (target && !tt_mem_writable(target, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (octx && !tt_mem_writable(octx, sizeof(int))) return ERROR_INVALID_PARAMETER;
    if (sidlen && !tt_mem_writable(sidlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (osid && sidlen && *sidlen > 0 && !tt_mem_writable(osid, std::min<size_t>(*sidlen, 256) * sizeof(WCHAR)))
        return ERROR_INVALID_PARAMETER;
    PatchRef pr;
    UINT r = enum_patches_ex(code ? &c : nullptr, sid ? &s : nullptr, ctx, filter, idx, pr);
    if (r) return r;
    if (patch) memcpy(patch, pr.patch.c_str(), 39 * 2);
    if (target) memcpy(target, pr.product.c_str(), 39 * 2);
    if (octx) *octx = pr.ctx;
    if (sidlen) return copy_out_w(pr.sid, osid, sidlen);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumPatchesExA(const char *code, const char *sid, DWORD ctx, DWORD filter, DWORD idx, char *patch, char *target, int *octx, char *osid, DWORD *sidlen)
{
    std::string ca, sa;
    if (code && !probe_astr(code, ca)) return ERROR_INVALID_PARAMETER;
    if (sid && !probe_astr(sid, sa)) return ERROR_INVALID_PARAMETER;
    if (osid && !sidlen) return ERROR_INVALID_PARAMETER;
    if (patch && !tt_mem_writable(patch, 39)) return ERROR_INVALID_PARAMETER;
    if (target && !tt_mem_writable(target, 39)) return ERROR_INVALID_PARAMETER;
    if (octx && !tt_mem_writable(octx, sizeof(int))) return ERROR_INVALID_PARAMETER;
    DWORD cap = 0;
    if (sidlen) {
        if (!tt_mem_writable(sidlen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
        cap = *sidlen;
    }
    if (osid && sidlen && cap > 0 && !tt_mem_writable(osid, std::min<size_t>(cap, 256)))
        return ERROR_INVALID_PARAMETER;
    ustr c = code ? ansi_to_u16(ca.c_str()) : ustr(), s = sid ? ansi_to_u16(sa.c_str()) : ustr();
    PatchRef pr;
    UINT r = enum_patches_ex(code ? &c : nullptr, sid ? &s : nullptr, ctx, filter, idx, pr);
    if (r) return r;
    if (patch) memcpy(patch, u8(pr.patch).c_str(), 39);
    if (target) memcpy(target, u8(pr.product).c_str(), 39);
    if (octx) *octx = pr.ctx;
    if (sidlen) {
        std::string s8 = u8(pr.sid);
        if (!osid) { *sidlen = (DWORD)(s8.size() * 2); return ERROR_SUCCESS; }
        if (cap <= s8.size()) {
            if (cap > 0) {
                if (!tt_mem_writable(osid, cap)) return ERROR_INVALID_PARAMETER;
                memcpy(osid, s8.data(), cap - 1);
                osid[cap - 1] = 0;
            }
            *sidlen = (DWORD)(s8.size() * 2);
            return ERROR_MORE_DATA;
        }
        if (!tt_mem_writable(osid, s8.size() + 1)) return ERROR_INVALID_PARAMETER;
        memcpy(osid, s8.c_str(), s8.size() + 1);
        *sidlen = (DWORD)s8.size();
    }
    return ERROR_SUCCESS;
}
/* MsiEnumPatches: the applied patches of a product and their transforms */
static UINT enum_patches(const ustr &code, DWORD idx, ustr &patch, ustr &transforms)
{
    if (!valid_guid(code)) return ERROR_INVALID_PARAMETER;
    ustr sq = squash_guid(code);
    bool m = false;
    bool known = product_registered(code, &m);
    HKEY_ proot = root_of(m);
    ustr pbase = products_key(m) + sq;
    if (!known) {
        if (reg_key_exists(reg_root(1), products_key(false) + sq)) { known = true; m = false; proot = reg_root(1); pbase = products_key(false) + sq; }
        else if (reg_key_exists(reg_root(2), managed_products_key() + sq)) { known = true; m = false; proot = reg_root(2); pbase = managed_products_key() + sq; }
        else if (reg_key_exists(reg_root(2), products_key(true) + sq)) { known = true; m = true; proot = reg_root(2); pbase = products_key(true) + sq; }
        else return E_UNKNOWN_PRODUCT;
    } else if (!m && !reg_key_exists(proot, pbase) && reg_key_exists(reg_root(2), managed_products_key() + sq)) {
        proot = reg_root(2);
        pbase = managed_products_key() + sq;
    }
    std::vector<ustr> raw_list, list;
    if (UINT r = read_patches_multi_sz(proot, pbase + u"\\Patches", raw_list)) return r;
    bool is_user_unmanaged = (!m && proot == reg_root(1));
    ustr ud = userdata(m);
    for (const auto &sp : raw_list) {
        ustr pkey = ud + u"Products\\" + sq + u"\\Patches\\" + sp;
        if (reg_key_exists(userdata_root(), pkey)) {
            ustr st;
            int sv = 0;
            if (!reg_get_str(userdata_root(), pkey, u"State", st) || !stoi_strict(st, sv) || sv != 1)
                continue;
        } else if (is_user_unmanaged && !reg_key_exists(userdata_root(), ud + u"Patches\\" + sp)) {
            continue;
        }
        list.push_back(sp);
    }
    if (idx >= list.size()) return ERROR_NO_MORE_ITEMS;
    patch = unsquash_guid(list[idx]);
    if (patch.empty()) return E_BAD_CONFIGURATION;
    reg_get_str(proot, pbase + u"\\Patches", list[idx], transforms);
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiEnumPatchesW(const WCHAR *code, DWORD idx, WCHAR *patch, WCHAR *transforms, DWORD *len)
{
    ustr cw;
    if (!probe_wstr(code, cw) || !patch || !transforms || !len || !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr p, t;
    UINT r = enum_patches(cw, idx, p, t);
    if (r) return r;
    if (!tt_mem_writable(patch, 39 * 2)) return ERROR_INVALID_PARAMETER;
    memcpy(patch, p.c_str(), 39 * 2);
    return copy_out_w(t, transforms, len);
}
static WINAPI UINT tt_MsiEnumPatchesA(const char *code, DWORD idx, char *patch, char *transforms, DWORD *len)
{
    std::string ca;
    if (!probe_astr(code, ca) || !patch || !transforms || !len || !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr p, t;
    UINT r = enum_patches(ansi_to_u16(ca.c_str()), idx, p, t);
    if (r) return r;
    if (!tt_mem_writable(patch, 39)) return ERROR_INVALID_PARAMETER;
    memcpy(patch, u8(p).c_str(), 39);
    return copy_out_a(t, transforms, len);
}

/* apply patch files to the installed products they target (product: only that one) */
static UINT apply_patches(const std::vector<ustr> &paths, const ustr *product, const ustr &cl)
{
    std::vector<PatchFile> pfs(paths.size());
    for (size_t i = 0; i < paths.size(); i++) if (UINT r = patch_open(paths[i], pfs[i])) return r;
    std::vector<ustr> products;
    if (product) products.push_back(*product);
    else
        for (auto &pf : pfs) for (auto &t : pf.targets)
            if (valid_guid(t) && product_registered(t) && std::find_if(products.begin(), products.end(), [&](const ustr &x) { return ieq(x, t); }) == products.end()) products.push_back(t);
    if (products.empty()) return E_PATCH_TARGET_NOT_FOUND;
    UINT last = E_PATCH_TARGET_NOT_FOUND;
    bool any = false;
    for (auto &pc : products) {
        UINT err;
        ustr pkg = product_maintenance_package(pc, err);
        if (pkg.empty()) { last = err; continue; }
        ustr list;
        for (auto &pf : pfs)
            for (auto &t : pf.targets) if (ieq(t, pc)) { if (!list.empty()) list += u';'; list += pf.path; break; }
        if (list.empty()) continue;
        UINT r = install_package(pkg, cl + u" PATCH=" + quoted(list));
        if (r == ERROR_SUCCESS || r == E_SUCCESS_REBOOT_REQUIRED) { any = true; last = r; } else if (!any) last = r;
    }
    return last;
}
static bool xform_suminfo_valid(Database *db, const SummaryInfo &si)
{
    int flags = (int)(((uint32_t)si.integer(16, 0) >> 16) & 0xFFFFu);
    flags &= ~4;
    ustr rev = si.str(9), from_code, from_ver, upgrade;
    size_t a = rev.find(u'}');
    if (!rev.empty() && rev[0] == u'{' && a != ustr::npos) {
        from_code = rev.substr(0, a + 1);
        size_t b = rev.find(u';', a);
        from_ver = rev.substr(a + 1, b == ustr::npos ? ustr::npos : b - a - 1);
        size_t c = rev.rfind(u';');
        if (c != ustr::npos && c > b && b != ustr::npos) upgrade = rev.substr(c + 1);
    }
    if ((flags & 2) && !ieq(db_prop_locked(db, "ProductCode"), from_code)) return false;
    if (flags & 1) {
        ustr t = si.str(7), lang = db_prop_locked(db, "ProductLanguage");
        size_t s = t.find(u';');
        if (!patch_lang_matches(s == ustr::npos ? ustr() : t.substr(s + 1), lang)) return false;
    }
    if ((flags & 0x800) && !ieq(db_prop_locked(db, "UpgradeCode"), upgrade)) return false;
    int fields = flags & 8 ? 1 : flags & 0x10 ? 2 : flags & 0x20 ? 3 : 0;
    int rel = flags & 0x7C0;
    if (fields || rel) {
        if (!fields) fields = 3;
        unsigned va[4], vb[4];
        patch_ver_parts(db_prop_locked(db, "ProductVersion"), va);
        patch_ver_parts(from_ver, vb);
        int cmp = 0;
        for (int i = 0; i < fields && !cmp; i++) cmp = va[i] < vb[i] ? -1 : va[i] > vb[i] ? 1 : 0;
        bool ok = rel == 0x40 ? cmp < 0 : rel == 0x80 ? cmp <= 0 : rel == 0x200 ? cmp >= 0 : rel == 0x400 ? cmp > 0 : cmp == 0;
        if (!ok) return false;
    }
    return true;
}

static ustr admin_pick_name(const ustr &spec, bool source_side)
{
    ustr part = spec;
    size_t col = part.find(u':');
    if (col != ustr::npos) part = source_side ? part.substr(col + 1) : part.substr(0, col);
    size_t bar = part.find(u'|');
    if (bar != ustr::npos) part = part.substr(bar + 1);
    return part;
}

static bool admin_safe_part(const ustr &p)
{
    if (p.empty() || p == u"." || p == u"..") return false;
    for (char16_t c : p) if (c == u'\\' || c == u'/' || c == u':' || c == 0) return false;
    return true;
}

static void admin_mkdirs(const ustr &win_dir)
{
    if (win_dir.empty()) return;
    std::string u = unix_path(win_dir);
    if (u.empty()) return;
    for (size_t i = 1; i <= u.size(); i++) {
        if (i == u.size() || u[i] == '/') {
            std::string sub = u.substr(0, i);
            if (!sub.empty()) mkdir(sub.c_str(), 0755);
        }
    }
}

/* INSTALLTYPE_NETWORK_IMAGE: patch an administrative .msi and extract updated files in place */
static UINT apply_network_image_patch(const ustr &patch_path, const ustr &pkg_path, const ustr &cl)
{
    std::vector<std::pair<ustr, ustr>> cl_props;
    if (!cl.empty() && !parse_properties(cl, cl_props)) return E_INVALID_COMMAND_LINE;
    ustr target_dir;
    bool explicit_target = false;
    for (const auto &kv : cl_props) {
        if (ieq(kv.first, u"TARGETDIR") && !kv.second.empty()) { target_dir = kv.second; explicit_target = true; }
    }
    if (target_dir.empty()) {
        size_t sl = pkg_path.find_last_of(u'\\');
        if (sl != ustr::npos) target_dir = pkg_path.substr(0, sl + 1);
    }
    if (!target_dir.empty() && target_dir.back() != u'\\') target_dir.push_back(u'\\');

    PatchFile pf;
    if (UINT r = patch_open(patch_path, pf)) return r;

    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) return 14 /* ERROR_OUTOFMEMORY */;
    struct FileGuard { Ptr<Database> &db; ~FileGuard() { db->close_files(); } } fg{ db };
    UINT r = db->open(pkg_path, 1 /* MSIDBOPEN_TRANSACT */, ustr());
    if (r) return r == E_OPEN_FAILED ? E_INSTALL_PACKAGE_OPEN_FAILED : E_INSTALL_PACKAGE_INVALID;
    if (!memcmp(db->clsid, CLSID_MSI_PATCH, 16) || !memcmp(db->clsid, CLSID_MSI_TRANSFORM, 16))
        return E_INSTALL_PACKAGE_INVALID;

    std::set<int> old_media;
    size_t old_patch_rows = 0;
    {
        tt::SysvScopedLock l(db->lock);
        if (!patch_applicable(db.get(), pf)) return E_PATCH_TARGET_NOT_FOUND;
        if (Table *m = db->table(u"Media")) {
            int cd = m->col(u"DiskId");
            if (cd >= 0) {
                for (const auto &row : m->rows) {
                    int did = row->v[cd].integer();
                    if (!old_media.count(did)) {
                        if (!tt::try_alloc_probe(sizeof(int) + 64u)) return 14 /* ERROR_OUTOFMEMORY */;
                        old_media.insert(did);
                    }
                }
            }
        }
        if (Table *pt = db->table(u"Patch")) old_patch_rows = pt->rows.size();
    }

    bool any_xform = false;
    for (const auto &t : split_semicolons(pf.transforms)) {
        if (t.empty() || t[0] != u':') continue;
        ustr sname = t.substr(1);
        int si = -1;
        for (uint32_t ci : pf.db->stg.children(0))
            if (pf.db->stg.dir[ci].type == 1 && pf.db->stg.dir[ci].name == sname) { si = (int)ci; break; }
        if (si < 0) return E_PATCH_PACKAGE_INVALID;
        std::vector<std::pair<ustr, std::vector<uint8_t>>> streams;
        SummaryInfo sum;
        bool has_sum = false;
        for (uint32_t ci : pf.db->stg.children((uint32_t)si)) {
            if (pf.db->stg.dir[ci].type != 2) continue;
            std::vector<uint8_t> d;
            if (!pf.db->stg.read_stream(ci, d)) return E_PATCH_PACKAGE_INVALID;
            if (pf.db->stg.dir[ci].name == u"\005SummaryInformation") has_sum = sum.load(d);
            streams.push_back({ pf.db->stg.dir[ci].name, std::move(d) });
        }
        if (!has_sum) continue;
        {
            tt::SysvScopedLock l(db->lock);
            if (!xform_suminfo_valid(db.get(), sum)) continue;
        }
        uint64_t rnd = 0;
        tt_getrandom_full(&rnd, sizeof rnd);
        char tag[48];
        snprintf(tag, sizeof tag, ".tt-netmst-%016llx.mst", (unsigned long long)rnd);
        ustr tmp_mst = pkg_path + S(tag);
        std::string tmp_mst_u = unix_path(tmp_mst);
        struct UnlinkGuard { std::string p; ~UnlinkGuard() { if (!p.empty()) unlink(p.c_str()); } } ug{ tmp_mst_u };
        std::vector<std::pair<ustr, const std::vector<uint8_t> *>> ptrs;
        ptrs.reserve(streams.size());
        for (const auto &kv : streams) ptrs.push_back({ kv.first, &kv.second });
        if (!storage_write(tmp_mst, ptrs, CLSID_MSI_TRANSFORM)) return E_PATCH_PACKAGE_INVALID;
        UINT tr = transform_apply_file(db.get(), tmp_mst, sum.integer(16, 0) & 0xFFFF);
        if (tr) return E_PATCH_PACKAGE_INVALID;
        any_xform = true;
    }
    if (!any_xform) return E_PATCH_TARGET_NOT_FOUND;

    struct StagedFile { std::string tmp, dst; };
    std::vector<StagedFile> staged;
    struct StageGuard {
        std::vector<StagedFile> &v;
        ~StageGuard() { for (auto &s : v) if (!s.tmp.empty()) unlink(s.tmp.c_str()); }
    } stage_guard{ staged };
    struct ExtractJob {
        std::unique_ptr<tt_cab> cab;
        std::vector<bool> want;
        std::vector<ustr> dests;
    };
    std::vector<ExtractJob> extract_jobs;

    {
    tt::SysvScopedLock l(db->lock);
    if (Table *pt = db->table(u"Patch")) {
        if (pt->rows.size() > old_patch_rows) return E_PATCH_PACKAGE_UNSUPPORTED;
    }

    int sum_wc = db->suminfo ? db->suminfo->integer(15, 0) : 0;
    bool is_uncompressed_admin = !(sum_wc & 2);

    /* Renumber patch Media rows and CAB-backed File rows, and stage loose extracts or embed patch CABs */
    if (Table *m = db->table(u"Media")) {
        int cd = m->col(u"DiskId"), cl_col = m->col(u"LastSequence"), cc = m->col(u"Cabinet"), cs = m->col(u"Source");
        std::vector<std::shared_ptr<Row>> added;
        int base = 9999, next_disk = 100;
        if (cd >= 0 && cl_col >= 0) {
            if (!tt::try_vec_grow(added, m->rows.size())) return 14 /* ERROR_OUTOFMEMORY */;
            for (auto &row : m->rows) {
                if (old_media.count(row->v[cd].integer())) {
                    base = std::max(base, row->v[cl_col].integer());
                    next_disk = std::max(next_disk, row->v[cd].integer() + 1);
                } else added.push_back(row);
            }
        }
        std::stable_sort(added.begin(), added.end(), [cl_col](const std::shared_ptr<Row> &a, const std::shared_ptr<Row> &b) {
            return a->v[cl_col].integer() < b->v[cl_col].integer();
        });

        /* Open each added Media row's patch CAB upfront to know exact file keys per CAB */
        struct AddedCab {
            ustr cab_name;
            std::unique_ptr<tt_cab> cab;
            bool has_cab = false;
            std::unordered_set<ustr> keys;
        };
        std::vector<AddedCab> cabs;
        if (!tt::try_vec_grow(cabs, added.size())) return 14 /* ERROR_OUTOFMEMORY */;
        cabs.resize(added.size());
        std::unordered_set<ustr> all_cab_keys;
        for (size_t k = 0; k < added.size(); k++) {
            if (cc < 0) continue;
            ustr cab_ref = added[k]->v[cc].str();
            if (cab_ref.size() < 2 || cab_ref[0] != u'#') continue;
            ustr cab_name = cab_ref.substr(1);
            if (!pf.db->stored_streams.count(cab_name)) return E_PATCH_PACKAGE_INVALID;
            std::function<bool(uint64_t, void *, size_t)> rd;
            uint64_t cab_sz = 0;
            if (!pf.db->stream_reader(cab_name, rd, cab_sz)) return E_PATCH_PACKAGE_INVALID;
            cabs[k].cab.reset(new (std::nothrow) tt_cab());
            if (!cabs[k].cab) return 14 /* ERROR_OUTOFMEMORY */;
            cabs[k].cab_name = cab_name;
            cabs[k].cab->read = rd;
            if (!cabs[k].cab->open()) return E_PATCH_PACKAGE_INVALID;
            cabs[k].has_cab = true;
            for (const auto &cf : cabs[k].cab->files) {
                ustr uk = upper(u16(cf.name.c_str()));
                if (cabs[k].keys.find(uk) == cabs[k].keys.end()) {
                    ustr uk1;
                    if (!tt::try_str_reserve(uk1, uk.size())) return 14 /* ERROR_OUTOFMEMORY */;
                    uk1 = uk;
                    if (!tt::try_hash_insert_probe(cabs[k].keys)) return 14 /* ERROR_OUTOFMEMORY */;
                    cabs[k].keys.insert(std::move(uk1));
                }
                if (all_cab_keys.find(uk) == all_cab_keys.end()) {
                    if (!tt::try_hash_insert_probe(all_cab_keys)) return 14 /* ERROR_OUTOFMEMORY */;
                    all_cab_keys.insert(std::move(uk));
                }
            }
        }
        /* Compute sequence base above all untouched File rows and map upper(File) -> (seq, exact key) */
        std::unordered_map<ustr, std::pair<int, ustr>> file_by_upper;
        if (Table *f = db->table(u"File")) {
            int fk = f->col(u"File"), fs = f->col(u"Sequence");
            if (fk >= 0 && fs >= 0) {
                for (const auto &row : f->rows) {
                    ustr k = row->v[fk].str();
                    int seq = row->v[fs].integer();
                    ustr uk = upper(k);
                    bool in_cabs = all_cab_keys.count(uk) != 0;
                    auto fit = file_by_upper.find(uk);
                    if (fit != file_by_upper.end()) {
                        fit->second = { seq, std::move(k) };
                    } else {
                        if (!tt::try_hash_insert_probe(file_by_upper)) return 14 /* ERROR_OUTOFMEMORY */;
                        file_by_upper.emplace(std::move(uk), std::make_pair(seq, std::move(k)));
                    }
                    if (!in_cabs && seq != NULLINT) base = std::max(base, seq);
                }
            }
        }

        /* Pre-resolve admin file target paths for uncompressed admin extraction */
        std::unordered_map<ustr, ustr> file_targets;
        if ((is_uncompressed_admin || explicit_target) && !target_dir.empty()) {
            struct DirEnt { ustr parent, def; };
            std::map<ustr, DirEnt> dtab;
            if (Table *dt = db->table(u"Directory")) {
                int c0 = dt->col(u"Directory"), c1 = dt->col(u"Directory_Parent"), c2 = dt->col(u"DefaultDir");
                if (c0 >= 0 && c1 >= 0 && c2 >= 0) {
                    for (const auto &row : dt->rows) {
                        ustr dk = row->v[c0].str(), dp = row->v[c1].str(), dd = row->v[c2].str();
                        auto it = dtab.find(dk);
                        if (it != dtab.end()) {
                            it->second = { std::move(dp), std::move(dd) };
                        } else {
                            if (!tt::try_alloc_probe(sizeof(decltype(dtab)::value_type) + 64u))
                                return 14 /* ERROR_OUTOFMEMORY */;
                            dtab.emplace(std::move(dk), DirEnt{ std::move(dp), std::move(dd) });
                        }
                    }
                }
            }
            std::map<ustr, ustr> dcache;
            bool resolve_oom = false;
            auto resolve_dir = [&](const ustr &start_id) -> ustr {
                std::vector<ustr> chain;
                std::set<ustr> visiting;
                ustr cur = start_id;
                ustr base = target_dir;
                while (!cur.empty() && cur != u"TARGETDIR") {
                    auto ci = dcache.find(cur);
                    if (ci != dcache.end()) { base = ci->second; break; }
                    auto it = dtab.find(cur);
                    if (it == dtab.end() || visiting.count(cur)) break;
                    ustr cur_copy, vis_copy;
                    if (!tt::try_str_reserve(cur_copy, cur.size()) ||
                        !tt::try_str_reserve(vis_copy, cur.size()) ||
                        !tt::try_vec_grow(chain, chain.size() + 1)) { resolve_oom = true; break; }
                    cur_copy.assign(cur.data(), cur.size());
                    vis_copy.assign(cur.data(), cur.size());
                    if (!tt::try_alloc_probe(sizeof(ustr) + 64u)) { resolve_oom = true; break; }
                    visiting.insert(std::move(vis_copy));
                    chain.push_back(std::move(cur_copy));
                    cur = it->second.parent;
                }
                for (size_t i = chain.size(); i-- > 0;) {
                    const ustr &id = chain[i];
                    auto dit = dtab.find(id);
                    if (dit == dtab.end()) continue;
                    ustr part = admin_pick_name(dit->second.def, true);
                    if (part != u"." && part != u"SourceDir" && admin_safe_part(part)) {
                        if (!tt::try_str_reserve(base, base.size() + part.size() + 1u)) { resolve_oom = true; break; }
                        base += part;
                        base.push_back(u'\\');
                    }
                    auto dc = dcache.find(id);
                    if (dc != dcache.end()) {
                        if (!tt::try_str_reserve(dc->second, base.size())) { resolve_oom = true; break; }
                        dc->second = base;
                    } else {
                        ustr idk, bv;
                        if (!tt::try_str_reserve(idk, id.size()) || !tt::try_str_reserve(bv, base.size())) { resolve_oom = true; break; }
                        idk = id; bv = base;
                        if (!tt::try_alloc_probe(sizeof(decltype(dcache)::value_type) + 64u)) { resolve_oom = true; break; }
                        dcache.emplace(std::move(idk), std::move(bv));
                    }
                }
                return base;
            };
            std::map<ustr, ustr> comp_dir;
            if (Table *ct = db->table(u"Component")) {
                int c0 = ct->col(u"Component"), c1 = ct->col(u"Directory_");
                if (c0 >= 0 && c1 >= 0) {
                    for (const auto &row : ct->rows) {
                        ustr ck = row->v[c0].str(), cd_v = row->v[c1].str();
                        auto it = comp_dir.find(ck);
                        if (it != comp_dir.end()) {
                            it->second = std::move(cd_v);
                        } else {
                            if (!tt::try_alloc_probe(sizeof(decltype(comp_dir)::value_type) + 64u))
                                return 14 /* ERROR_OUTOFMEMORY */;
                            comp_dir.emplace(std::move(ck), std::move(cd_v));
                        }
                    }
                }
            }
            if (Table *ft = db->table(u"File")) {
                int fk = ft->col(u"File"), fc = ft->col(u"Component_"), fn = ft->col(u"FileName");
                if (fk >= 0 && fc >= 0 && fn >= 0) {
                    for (const auto &row : ft->rows) {
                        ustr fname = admin_pick_name(row->v[fn].str(), false);
                        if (!admin_safe_part(fname)) continue;
                        auto cit = comp_dir.find(row->v[fc].str());
                        ustr dir = cit != comp_dir.end() ? resolve_dir(cit->second) : target_dir;
                        if (resolve_oom) return 14 /* ERROR_OUTOFMEMORY */;
                        ustr fkey = upper(row->v[fk].str());
                        ustr fval;
                        if (!tt::try_str_reserve(fval, dir.size() + fname.size())) return 14 /* ERROR_OUTOFMEMORY */;
                        fval = dir; fval += fname;
                        auto ftit = file_targets.find(fkey);
                        if (ftit != file_targets.end()) {
                            ftit->second = std::move(fval);
                        } else {
                            if (!tt::try_hash_insert_probe(file_targets)) return 14 /* ERROR_OUTOFMEMORY */;
                            file_targets.emplace(std::move(fkey), std::move(fval));
                        }
                    }
                }
            }
        }

        int next_seq = base + 1;
        std::map<int, int> renum_disk;
        for (size_t k = 0; k < added.size(); k++) {
            Row &row = *added[k];
            if (cabs[k].has_cab) {
                std::vector<std::pair<int, ustr>> cab_files;
                if (!tt::try_vec_grow(cab_files, cabs[k].keys.size())) return 14 /* ERROR_OUTOFMEMORY */;
                for (const auto &uk : cabs[k].keys) {
                    auto fit = file_by_upper.find(uk);
                    if (fit != file_by_upper.end()) {
                        ustr fn;
                        if (!tt::try_str_reserve(fn, fit->second.second.size())) return 14 /* ERROR_OUTOFMEMORY */;
                        fn = fit->second.second;
                        cab_files.push_back({ fit->second.first, std::move(fn) });
                    }
                }
                std::sort(cab_files.begin(), cab_files.end());
                for (const auto &cf : cab_files) {
                    Ptr<Record> prm(new (std::nothrow) Record(2));
                    if (!prm) return 14 /* ERROR_OUTOFMEMORY */;
                    prm->f[1] = Field::of(next_seq);
                    prm->f[2] = Field::of(cf.second);
                    db->run_locked(u"UPDATE `File` SET `Sequence` = ? WHERE `File` = ?", prm.get(), nullptr);
                    next_seq++;
                }
                row.v[cl_col] = Field::of(next_seq - 1);
            }
            if (cd >= 0) {
                int old_disk = row.v[cd].integer();
                int new_disk = next_disk++;
                row.v[cd] = Field::of(new_disk);
                auto rit = renum_disk.find(old_disk);
                if (rit != renum_disk.end()) rit->second = new_disk;
                else {
                    if (!tt::try_alloc_probe(sizeof(decltype(renum_disk)::value_type) + 64u))
                        return 14 /* ERROR_OUTOFMEMORY */;
                    renum_disk.emplace(old_disk, new_disk);
                }
            }
            if (!cabs[k].has_cab) continue;
            const ustr &cab_name = cabs[k].cab_name;
            tt_cab &cab = *cabs[k].cab;

            if (is_uncompressed_admin || explicit_target) {
                ExtractJob job;
                if (!tt::try_vec_grow(job.dests, cab.files.size()) ||
                    !tt::try_vec_grow(extract_jobs, extract_jobs.size() + 1) ||
                    (cab.files.size() && !tt::try_alloc_probe((cab.files.size() / 8u) + 64u)))
                    return 14 /* ERROR_OUTOFMEMORY */;
                job.want.assign(cab.files.size(), false);
                job.dests.resize(cab.files.size());
                for (size_t ci = 0; ci < cab.files.size(); ci++) {
                    auto it = file_targets.find(upper(u16(cab.files[ci].name.c_str())));
                    if (it != file_targets.end()) {
                        if (!tt::try_str_reserve(job.dests[ci], it->second.size())) return 14 /* ERROR_OUTOFMEMORY */;
                        job.want[ci] = true;
                        job.dests[ci] = it->second;
                    }
                }
                job.cab = std::move(cabs[k].cab);
                extract_jobs.push_back(std::move(job));
            }
            if (is_uncompressed_admin) {
                row.v[cc] = Field();   /* uncompressed admin image: files extracted into folder */
            } else {
                auto blob = pf.db->stream(cab_name);
                if (!blob) return E_PATCH_PACKAGE_INVALID;
                ustr dest_name = cab_name;
                for (unsigned n = 0; db->stream_exists(dest_name); n++)
                    dest_name = u"TTpatch" + itos((long long)n) + u"." + cab_name;
                db->set_stream(dest_name, blob);
                row.v[cc] = Field::of(u"#" + dest_name);
            }
            (void)cs;
        }
        if (!renum_disk.empty()) {
            m->invalidate_index();
            if (Table *pp = db->table(u"PatchPackage")) {
                int pm = pp->col(u"Media_");
                if (pm >= 0) for (auto &pr : pp->rows) {
                    auto it = renum_disk.find(pr->v[pm].integer());
                    if (it != renum_disk.end()) pr->v[pm] = Field::of(it->second);
                }
            }
        }
    }

    ustr new_pkg = db_prop_locked(db.get(), "PATCHNEWPACKAGECODE");
    if (!new_pkg.empty() && valid_guid(new_pkg) && db->suminfo) {
        std::string np8 = u8(new_pkg);
        auto pit = db->suminfo->props.find(9);
        if (pit != db->suminfo->props.end()) {
            pit->second = { 30 /* VT_LPSTR */, 0, 0, std::move(np8) };
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(db->suminfo->props)::value_type) + 64u))
                return 14 /* ERROR_OUTOFMEMORY */;
            db->suminfo->props.emplace(9, SummaryInfo::Prop{ 30 /* VT_LPSTR */, 0, 0, std::move(np8) });
        }
    }
    }

    /* Extract and fsync CAB payloads completely off db->lock. */
    for (auto &job : extract_jobs) {
        struct OutF { int fd = -1; std::string tmp, dst; ~OutF() { if (fd >= 0) close(fd); if (!tmp.empty()) unlink(tmp.c_str()); } };
        std::map<size_t, OutF> active;
        bool ok = job.cab->extract([&](size_t idx, const uint8_t *d, size_t n, bool is_last) -> bool {
            if (job.dests[idx].empty()) return true;
            auto it = active.find(idx);
            if (it == active.end()) {
                size_t sl = job.dests[idx].find_last_of(u'\\');
                if (sl != ustr::npos) admin_mkdirs(job.dests[idx].substr(0, sl));
                std::string u = unix_path(job.dests[idx]);
                if (u.empty()) return false;
                uint64_t rtag = 0;
                if (!tt_getrandom_full(&rtag, sizeof rtag)) return false;
                char sfx[32];
                snprintf(sfx, sizeof sfx, ".tt-np-%016llx", (unsigned long long)rtag);
                std::string tmp = u + sfx;
                int wfd;
                do { wfd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644); } while (wfd < 0 && errno == EINTR);
                if (wfd < 0) return false;
                auto ins = active.try_emplace(idx);
                ins.first->second.fd = wfd;
                ins.first->second.tmp = std::move(tmp);
                ins.first->second.dst = std::move(u);
                it = ins.first;
            }
            OutF &ao = it->second;
            size_t done = 0;
            while (done < n) {
                ssize_t w = write(ao.fd, d + done, n - done);
                if (w < 0) { if (errno == EINTR) continue; return false; }
                if (w == 0) return false;
                done += (size_t)w;
            }
            if (!is_last) return true;
            int cfd = ao.fd; ao.fd = -1;
            int se = tt_fd_sync(cfd, false);
            int ce = tt_fd_close_error(cfd);
            int cl = close(cfd);
            if (se || ce || cl != 0) return false;
            staged.push_back({ std::move(ao.tmp), std::move(ao.dst) });
            ao.tmp.clear();
            active.erase(it);
            return true;
        }, job.want);
        if (!ok) return E_INSTALL_FAILURE;
    }

    UINT cr;
    {
        tt::SysvScopedLock l(db->lock);
        cr = db->commit();
    }
    if (cr) return cr;
    std::unordered_set<std::string> synced_dirs;
    for (auto &s : staged) {
        if (rename(s.tmp.c_str(), s.dst.c_str()) != 0) return E_INSTALL_FAILURE;
        s.tmp.clear();
        const char *sl = strrchr(s.dst.c_str(), '/');
        synced_dirs.insert(sl ? std::string(s.dst.c_str(), (size_t)(sl - s.dst.c_str() + 1)) : std::string("."));
    }
    for (const auto &dir : synced_dirs) {
        int dfd;
        do { dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (dfd < 0 && errno == EINTR);
        if (dfd >= 0) {
            int de = tt_fd_sync(dfd, false);
            close(dfd);
            if (de && de != EROFS) return E_INSTALL_FAILURE;
        }
    }
    return ERROR_SUCCESS;
}

static UINT apply_patch_api(const ustr *patch, const ustr *pkg, int type, const ustr &cl)
{
    if (!patch || patch->empty()) return ERROR_INVALID_PARAMETER;
    if (type == 1) {   /* INSTALLTYPE_NETWORK_IMAGE: patching an administrative image */
        if (!pkg || pkg->empty()) return ERROR_INVALID_PARAMETER;
        return apply_network_image_patch(win_full_path(*patch), win_full_path(*pkg), cl);
    }
    if (type != 0 && type != 2) return ERROR_INVALID_PARAMETER;
    if (type == 2 && (!pkg || !valid_guid(*pkg))) return ERROR_INVALID_PARAMETER;
    if (type == 2 && !product_registered(*pkg)) return E_UNKNOWN_PRODUCT;
    UINT r = apply_patches({ win_full_path(*patch) }, type == 2 ? pkg : nullptr, cl);
    /* Win11 26100 (S147-RP-02): MsiApplyPatchW/A reports ERROR_PATCH_PACKAGE_INVALID (1636) for missing .msp */
    return r == E_PATCH_PACKAGE_OPEN_FAILED ? E_PATCH_PACKAGE_INVALID : r;
}
static WINAPI UINT tt_MsiApplyPatchW(const WCHAR *patch, const WCHAR *pkg, int type, const WCHAR *cl)
{
    ustr p, k, c;
    if (patch && !probe_wstr(patch, p)) return ERROR_INVALID_PARAMETER;
    if (pkg && !probe_wstr(pkg, k)) return ERROR_INVALID_PARAMETER;
    if (cl && !probe_wstr(cl, c)) return ERROR_INVALID_PARAMETER;
    return apply_patch_api(patch ? &p : nullptr, pkg ? &k : nullptr, type, c);
}
static WINAPI UINT tt_MsiApplyPatchA(const char *patch, const char *pkg, int type, const char *cl)
{
    std::string pa, ka, ca;
    if (patch && !probe_astr(patch, pa)) return ERROR_INVALID_PARAMETER;
    if (pkg && !probe_astr(pkg, ka)) return ERROR_INVALID_PARAMETER;
    if (cl && !probe_astr(cl, ca)) return ERROR_INVALID_PARAMETER;
    ustr p = ansi_to_u16(pa.c_str()), k = ansi_to_u16(ka.c_str());
    return apply_patch_api(patch ? &p : nullptr, pkg ? &k : nullptr, type, ansi_to_u16(ca.c_str()));
}
/* MsiApplyMultiplePatches: "a.msp;b.msp" (as Windows: an empty name is ERROR_PATH_NOT_FOUND, a blank one
 * ERROR_PATCH_PACKAGE_OPEN_FAILED, a missing file ERROR_FILE_NOT_FOUND) */
static UINT apply_multiple(const ustr *list, const ustr *product, const ustr &props)
{
    if (!list || list->empty()) return ERROR_INVALID_PARAMETER;
    if (product && !valid_guid(*product)) return ERROR_INVALID_PARAMETER;
    std::vector<ustr> paths;
    size_t a = 0;
    while (a <= list->size()) {
        size_t b = list->find(u';', a);
        if (b == ustr::npos) b = list->size();
        ustr x = list->substr(a, b - a);
        if (x.empty()) { if (b < list->size() || paths.empty()) return ERROR_PATH_NOT_FOUND; break; }
        size_t off = x.find_first_not_of(u' ');
        if (off == ustr::npos) x.clear();
        else if (off > 0) x.erase(0, off);
        while (!x.empty() && x.back() == u' ') x.pop_back();
        if (x.empty()) return E_PATCH_PACKAGE_OPEN_FAILED;
        ustr full = win_full_path(x);
        if (!win_file_exists(full)) return ERROR_FILE_NOT_FOUND;
        paths.push_back(full);
        a = b + 1;
    }
    if (product && !product_registered(*product)) return E_UNKNOWN_PRODUCT;
    return apply_patches(paths, product, props);
}
static WINAPI UINT tt_MsiApplyMultiplePatchesW(const WCHAR *list, const WCHAR *product, const WCHAR *props)
{
    ustr l = wz(list), p = wz(product);
    return apply_multiple(list ? &l : nullptr, product ? &p : nullptr, wz(props));
}
static WINAPI UINT tt_MsiApplyMultiplePatchesA(const char *list, const char *product, const char *props)
{
    ustr l = ansi_to_u16(list), p = ansi_to_u16(product);
    return apply_multiple(list ? &l : nullptr, product ? &p : nullptr, ansi_to_u16(props));
}
/* MsiRemovePatches: patch codes or patch files, from one product (INSTALLTYPE_SINGLE_INSTANCE) */
static UINT remove_patches(const ustr *list, const ustr *product, int type, const ustr &props)
{
    if (!list || list->empty() || !product || !valid_guid(*product) || type != 2) return ERROR_INVALID_PARAMETER;
    bool m;
    if (!product_registered(*product, &m)) return E_UNKNOWN_PRODUCT;
    ustr sq = squash_guid(*product), codes;
    std::vector<ustr> reg = registered_patch_list(m, sq);
    for (ustr x : split_semicolons(*list)) {
        if (!valid_guid(x)) {
            PatchFile pf;
            if (UINT r = patch_open(win_full_path(x), pf)) return r;
            x = pf.code;
        }
        ustr sp = squash_guid(x);
        if (std::find(reg.begin(), reg.end(), sp) == reg.end()) return E_UNKNOWN_PATCH;
        ustr un;
        reg_get_str(userdata_root(), userdata(m) + u"Products\\" + sq + u"\\Patches\\" + sp, u"Uninstallable", un);
        if (un != u"1") return E_PATCH_REMOVAL_DISALLOWED;
        if (!codes.empty()) codes += u';';
        codes += x;
    }
    if (codes.empty()) return ERROR_INVALID_PARAMETER;
    UINT err;
    ustr pkg = product_maintenance_package(*product, err);
    if (pkg.empty()) return log_failure(err, *product);
    return install_package(pkg, props + u" MSIPATCHREMOVE=" + quoted(codes) + u" REINSTALL=ALL");
}
static WINAPI UINT tt_MsiRemovePatchesW(const WCHAR *list, const WCHAR *product, int type, const WCHAR *props)
{
    ustr l = wz(list), p = wz(product);
    return remove_patches(list ? &l : nullptr, product ? &p : nullptr, type, wz(props));
}
static WINAPI UINT tt_MsiRemovePatchesA(const char *list, const char *product, int type, const char *props)
{
    ustr l = ansi_to_u16(list), p = ansi_to_u16(product);
    return remove_patches(list ? &l : nullptr, product ? &p : nullptr, type, ansi_to_u16(props));
}
/* ------------------------------------------------------------------ Darwin descriptor / .lnk shortcut target */

static bool decompose_darwin_descriptor(const ustr &desc, ustr &prod, ustr &feat, ustr &comp)
{
    prod.clear(); feat.clear(); comp.clear();
    if (desc.size() < 21) return false;
    if (!decode_base85_guid_u16(desc.data(), prod)) return false;
    size_t delim = desc.find_first_of(u"><", 20);
    if (delim == ustr::npos) return false;
    feat = desc.substr(20, delim - 20);
    if (feat.size() > 38) return false;
    if (desc[delim] == u'>') {
        if (desc.size() - (delim + 1) < 20) return false;
        if (!decode_base85_guid_u16(desc.data() + delim + 1, comp)) return false;
    }
    return true;
}

static UINT get_shortcut_target_impl(const ustr &lnk_path, ustr &prod, ustr &feat, ustr &comp)
{
    if (lnk_path.empty()) return ERROR_INVALID_PARAMETER;
    std::string u = unix_path(lnk_path);
    if (u.empty()) return E_FUNCTION_FAILED;
    std::vector<uint8_t> data;
    if (!tt_read_regular_file(u.c_str(), data, SIZE_MAX, /*nofollow=*/true))
        return E_FUNCTION_FAILED;
    tt_lnk lnk;
    if (!tt_lnk_parse(data.data(), data.size(), lnk) || lnk.darwin.empty())
        return E_FUNCTION_FAILED;
    ustr darwin((const char16_t *)lnk.darwin.data(), lnk.darwin.size());
    return decompose_darwin_descriptor(darwin, prod, feat, comp) ? ERROR_SUCCESS : E_FUNCTION_FAILED;
}

static WINAPI UINT tt_MsiGetShortcutTargetW(const WCHAR *lnk, WCHAR *product, WCHAR *feature, WCHAR *comp)
{
    ustr lw;
    if (!probe_wstr(lnk, lw)) return ERROR_INVALID_PARAMETER;
    if (product && !tt_mem_writable(product, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (feature && !tt_mem_writable(feature, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (comp && !tt_mem_writable(comp, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    ustr p, f, c;
    UINT r = get_shortcut_target_impl(lw, p, f, c);
    if (r) return r;
    if (product) memcpy(product, p.c_str(), (p.size() + 1) * sizeof(WCHAR));
    if (feature) memcpy(feature, f.c_str(), (f.size() + 1) * sizeof(WCHAR));
    if (comp) memcpy(comp, c.c_str(), (c.size() + 1) * sizeof(WCHAR));
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetShortcutTargetA(const char *lnk, char *product, char *feature, char *comp)
{
    std::string la;
    if (!probe_astr(lnk, la)) return ERROR_INVALID_PARAMETER;
    if (product && !tt_mem_writable(product, 39)) return ERROR_INVALID_PARAMETER;
    if (feature && !tt_mem_writable(feature, 39)) return ERROR_INVALID_PARAMETER;
    if (comp && !tt_mem_writable(comp, 39)) return ERROR_INVALID_PARAMETER;
    ustr p, f, c;
    UINT r = get_shortcut_target_impl(ansi_to_u16(la.c_str()), p, f, c);
    if (r) return r;
    if (product) { std::string a = u8(p); memcpy(product, a.c_str(), a.size() + 1); }
    if (feature) { std::string a = u16_to_ansi(f); if (a.size() > 38) a.resize(38); memcpy(feature, a.c_str(), a.size() + 1); }
    if (comp) { std::string a = u8(c); memcpy(comp, a.c_str(), a.size() + 1); }
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ patch file list, feature/component provisioning, advertising */

/* Extract file names from a patch's transform substorage File stream (standard .msp layout). */
static void collect_patch_substorage_files(const PatchFile &pf, std::vector<ustr> &files)
{
    if (!pf.db) return;
    const Storage &stg = pf.db->stg;
    for (ustr name : split_semicolons(pf.transforms)) {
        if (!name.empty() && name[0] == u':') name.erase(0, 1);
        if (!name.empty() && name[0] == u'#') continue; /* patch-metadata transform */
        if (name.empty()) continue;
        int sidx = -1;
        for (uint32_t i : stg.children(0)) {
            if (stg.dir[i].type == 1 && stg.dir[i].name == name) { sidx = (int)i; break; }
        }
        if (sidx < 0) continue;
        std::map<ustr, uint32_t> tabs;
        for (uint32_t i : stg.children((uint32_t)sidx)) {
            if (stg.dir[i].type == 2 && !stg.dir[i].name.empty() && stg.dir[i].name[0] == 0x4840)
                tabs[stream_decode(stg.dir[i].name.substr(1))] = i;
        }
        auto ip = tabs.find(u"_StringPool"), id = tabs.find(u"_StringData"), ifile = tabs.find(u"File");
        if (ip == tabs.end() || id == tabs.end() || ifile == tabs.end()) continue;
        std::vector<uint8_t> sp, sd, fd;
        std::vector<ustr> pool;
        bool lr = false; UINT cp = 0;
        if (!stg.read_stream(ip->second, sp) || !stg.read_stream(id->second, sd) ||
            !stg.read_stream(ifile->second, fd) || !string_pool_decode(sp, sd, pool, lr, cp))
            continue;
        /* Scan File transform records: column 0 = File (string key), column 2 = FileName (string) */
        size_t ref = lr ? 3 : 2, n = 0;
        /* Standard File table column widths: File(ref), Component_(ref), FileName(ref), FileSize(4),
         * Version(ref), Language(ref), Attributes(2), Sequence(2 or 4) */
        const size_t widths[8] = { ref, ref, ref, 4, ref, ref, 2, 4 };
        while (n + 2 <= fd.size()) {
            uint16_t mask = (uint16_t)(fd[n] | ((uint16_t)fd[n + 1] << 8));
            size_t ncols = (mask & 1) ? (mask >> 8) : 8;
            if (ncols > 8) break;
            size_t off = n + 2;
            ustr key_s, fn_s;
            bool ok = true;
            for (size_t c = 0; c < ncols; c++) {
                bool present = (mask & 1) || (c == 0) || ((mask >> c) & 1);
                if (!present) continue;
                size_t w = widths[c];
                if (off + w > fd.size()) { ok = false; break; }
                if (c == 0 || c == 2) {
                    uint32_t sid_v = fd[off] | ((uint32_t)fd[off + 1] << 8) | (ref == 3 ? ((uint32_t)fd[off + 2] << 16) : 0);
                    if (sid_v < pool.size()) {
                        if (c == 0) key_s = pool[sid_v];
                        else fn_s = pool[sid_v];
                    }
                }
                off += w;
            }
            if (!ok) break;
            n = off;
            ustr picked = !fn_s.empty() ? fn_s : key_s;
            size_t bar = picked.find(u'|');
            if (bar != ustr::npos) picked = picked.substr(bar + 1);
            if (!picked.empty() && std::find(files.begin(), files.end(), picked) == files.end())
                files.push_back(picked);
        }
    }
}

static UINT get_patch_file_list_impl(const ustr &product, const ustr &patches_str, DWORD *pc_files, DWORD **pph_recs)
{
    if (!valid_guid(product) || patches_str.empty() || !pc_files || !pph_recs) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(pc_files, sizeof(DWORD)) || !tt_mem_writable(pph_recs, sizeof(DWORD *)))
        return ERROR_INVALID_PARAMETER;
    *pc_files = 0;
    *pph_recs = nullptr;
    if (!product_registered(product)) return E_UNKNOWN_PRODUCT;

    std::vector<ustr> files;
    for (const ustr &p : split_semicolons(patches_str)) {
        PatchFile pf;
        UINT r = patch_open(win_full_path(p), pf);
        if (r) return r;
        if (pf.db && pf.db->has_table(u"File")) {
            std::vector<Ptr<Record>> rows;
            if (!pf.db->run(u"SELECT `FileName` FROM `File`", nullptr, &rows)) {
                for (auto &row : rows) {
                    ustr fn = row->str(1);
                    size_t bar = fn.find(u'|');
                    if (bar != ustr::npos) fn = fn.substr(bar + 1);
                    if (!fn.empty() && std::find(files.begin(), files.end(), fn) == files.end())
                        files.push_back(fn);
                }
            }
        }
        collect_patch_substorage_files(pf, files);
    }
    if (files.empty()) return ERROR_SUCCESS;
    size_t bytes = 0;
    if (__builtin_mul_overflow(files.size(), sizeof(DWORD), &bytes)) return 14 /* ERROR_OUTOFMEMORY */;
    DWORD *arr = (DWORD *)tt_LocalAlloc(0 /* LMEM_FIXED */, bytes);
    if (!arr) return 14 /* ERROR_OUTOFMEMORY */;
    for (size_t i = 0; i < files.size(); i++) {
        Ptr<Record> rec(new (std::nothrow) Record(1));
        if (!rec) {
            for (size_t j = 0; j < i; j++) handle_close(arr[j]);
            tt_LocalFree(arr);
            return 14 /* ERROR_OUTOFMEMORY */;
        }
        rec->f[1] = Field::of(files[i]);
        arr[i] = handle_new(rec.get());
    }
    *pc_files = (DWORD)files.size();
    *pph_recs = arr;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiGetPatchFileListW(const WCHAR *product, const WCHAR *patches, DWORD *pc_files, DWORD **pph_recs)
{
    ustr pw, pl;
    if (!probe_wstr(product, pw) || !probe_wstr(patches, pl)) return ERROR_INVALID_PARAMETER;
    return get_patch_file_list_impl(pw, pl, pc_files, pph_recs);
}
static WINAPI UINT tt_MsiGetPatchFileListA(const char *product, const char *patches, DWORD *pc_files, DWORD **pph_recs)
{
    std::string pa, pla;
    if (!probe_astr(product, pa) || !probe_astr(patches, pla)) return ERROR_INVALID_PARAMETER;
    return get_patch_file_list_impl(ansi_to_u16(pa.c_str()), ansi_to_u16(pla.c_str()), pc_files, pph_recs);
}

static UINT configure_feature_impl(const ustr &product, const ustr &feature, int state)
{
    if (!valid_guid(product) || feature.empty()) return ERROR_INVALID_PARAMETER;
    if (state != IS_LOCAL && state != IS_ABSENT && state != IS_SOURCE && state != IS_DEFAULT && state != IS_ADVERTISED)
        return ERROR_INVALID_PARAMETER;
    if (!product_registered(product)) return E_UNKNOWN_PRODUCT;
    UINT err = 0;
    ustr pkg = product_maintenance_package(product, err);
    if (pkg.empty()) return log_failure(err, product);
    ustr prop = (state == IS_ABSENT) ? (u"REMOVE=" + quoted(feature)) :
                (state == IS_ADVERTISED) ? (u"ADVERTISE=" + quoted(feature)) : (u"ADDLOCAL=" + quoted(feature));
    return install_package(pkg, prop);
}
static WINAPI UINT tt_MsiConfigureFeatureW(const WCHAR *product, const WCHAR *feature, int state)
{
    ustr pw, fw;
    if (!probe_wstr(product, pw) || !probe_wstr(feature, fw)) return ERROR_INVALID_PARAMETER;
    return configure_feature_impl(pw, fw, state);
}
static WINAPI UINT tt_MsiConfigureFeatureA(const char *product, const char *feature, int state)
{
    std::string pa, fa;
    if (!probe_astr(product, pa) || !probe_astr(feature, fa)) return ERROR_INVALID_PARAMETER;
    return configure_feature_impl(ansi_to_u16(pa.c_str()), ansi_to_u16(fa.c_str()), state);
}

static WINAPI UINT tt_MsiInstallMissingComponentW(const WCHAR *product, const WCHAR *comp, int state)
{
    ustr pw, cw;
    if (!probe_wstr(product, pw) || !probe_wstr(comp, cw) || !valid_guid(pw) || !valid_guid(cw))
        return ERROR_INVALID_PARAMETER;
    if (state != IS_LOCAL && state != IS_SOURCE && state != IS_DEFAULT) return ERROR_INVALID_PARAMETER;
    if (!product_registered(pw)) return E_UNKNOWN_PRODUCT;
    ustr path;
    int cs = component_path(pw, cw, path);
    if (cs == IS_UNKNOWN) return E_UNKNOWN_COMPONENT;
    if (cs == IS_LOCAL) return ERROR_SUCCESS;
    UINT err = 0;
    ustr pkg = product_maintenance_package(pw, err);
    if (pkg.empty()) return log_failure(err, pw);
    return install_package(pkg, u"REINSTALL=ALL REINSTALLMODE=p");
}
static WINAPI UINT tt_MsiInstallMissingComponentA(const char *product, const char *comp, int state)
{
    std::string pa, ca;
    if (!probe_astr(product, pa) || !probe_astr(comp, ca)) return ERROR_INVALID_PARAMETER;
    ustr pw = ansi_to_u16(pa.c_str()), cw = ansi_to_u16(ca.c_str());
    return tt_MsiInstallMissingComponentW(wc(pw), wc(cw), state);
}

static UINT provide_assembly_impl(const ustr &asm_name, const ustr &app_ctx, DWORD mode, DWORD info, ustr &out_path)
{
    (void)app_ctx; (void)mode;
    out_path.clear();
    if (asm_name.empty() || info > 1) return ERROR_INVALID_PARAMETER;
    /* Search registered MSI assemblies (WinSxS / GAC) under Installer\Assemblies */
    for (bool m : { true, false }) {
        ustr base = m ? ustr(u"Software\\Classes\\Installer\\Assemblies\\Global")
                      : ustr(u"Software\\Microsoft\\Installer\\Assemblies\\Global");
        ustr val;
        if (reg_get_str(root_of(m), base, asm_name, val) && !val.empty()) {
            ustr p, f, c;
            if (decompose_darwin_descriptor(val, p, f, c) && !c.empty()) {
                if (component_path(p, c, out_path) == IS_LOCAL && !out_path.empty())
                    return ERROR_SUCCESS;
            }
        }
    }
    return E_INDEX_ABSENT;
}
static WINAPI UINT tt_MsiProvideAssemblyW(const WCHAR *asm_name, const WCHAR *app_ctx, DWORD mode, DWORD info, WCHAR *buf, DWORD *len)
{
    ustr aw, ctxw;
    if (!probe_wstr(asm_name, aw) || aw.empty() || (buf && !len)) return ERROR_INVALID_PARAMETER;
    if (app_ctx && !probe_wstr(app_ctx, ctxw)) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr out;
    UINT r = provide_assembly_impl(aw, ctxw, mode, info, out);
    if (r) return r;
    return copy_out_w(out, buf, len);
}
static WINAPI UINT tt_MsiProvideAssemblyA(const char *asm_name, const char *app_ctx, DWORD mode, DWORD info, char *buf, DWORD *len)
{
    std::string aa, ctxa;
    if (!probe_astr(asm_name, aa) || aa.empty() || (buf && !len)) return ERROR_INVALID_PARAMETER;
    if (app_ctx && !probe_astr(app_ctx, ctxa)) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr out;
    UINT r = provide_assembly_impl(ansi_to_u16(aa.c_str()), app_ctx ? ansi_to_u16(ctxa.c_str()) : ustr(), mode, info, out);
    if (r) return r;
    return copy_out_a(out, buf, len);
}

static bool decompose_darwin_descriptor_ex(const ustr &desc, ustr &prod, ustr &feat, ustr &comp, DWORD &used_out)
{
    prod.clear(); feat.clear(); comp.clear(); used_out = 0;
    if (desc.size() < 21) return false;
    if (!decode_base85_guid_u16(desc.data(), prod)) return false;
    size_t delim = desc.find_first_of(u"><", 20);
    if (delim == ustr::npos) return false;
    feat = desc.substr(20, delim - 20);
    if (feat.size() > 38) return false;
    size_t used = delim + 1;
    if (desc[delim] == u'>') {
        if (desc.size() - (delim + 1) < 20) return false;
        if (!decode_base85_guid_u16(desc.data() + delim + 1, comp)) return false;
        used += 20;
    }
    used_out = (DWORD)used;
    return true;
}

static WINAPI UINT tt_MsiDecomposeDescriptorW(const WCHAR *desc, WCHAR *prod, WCHAR *feat, WCHAR *comp, DWORD *used)
{
    ustr dw;
    if (!probe_wstr(desc, dw)) return ERROR_INVALID_PARAMETER;
    if (prod && !tt_mem_writable(prod, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (feat && !tt_mem_writable(feat, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (comp && !tt_mem_writable(comp, 39 * sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
    if (used && !tt_mem_writable(used, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr p, f, c;
    DWORD ulen = 0;
    if (!decompose_darwin_descriptor_ex(dw, p, f, c, ulen)) return ERROR_INVALID_PARAMETER;
    if (feat && f.empty()) {
        WCHAR first_f[39] = {};
        if (tt_MsiEnumFeaturesW(wc(p), 0, first_f, nullptr) != ERROR_SUCCESS)
            return ERROR_INVALID_PARAMETER;
        f = wz(first_f);
    }
    if (prod) memcpy(prod, p.c_str(), (p.size() + 1) * sizeof(WCHAR));
    if (feat) memcpy(feat, f.c_str(), (f.size() + 1) * sizeof(WCHAR));
    if (comp) memcpy(comp, c.c_str(), (c.size() + 1) * sizeof(WCHAR));
    if (used) *used = ulen;
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiDecomposeDescriptorA(const char *desc, char *prod, char *feat, char *comp, DWORD *used)
{
    std::string da;
    if (!probe_astr(desc, da)) return ERROR_INVALID_PARAMETER;
    if (prod && !tt_mem_writable(prod, 39)) return ERROR_INVALID_PARAMETER;
    if (feat && !tt_mem_writable(feat, 39)) return ERROR_INVALID_PARAMETER;
    if (comp && !tt_mem_writable(comp, 39)) return ERROR_INVALID_PARAMETER;
    if (used && !tt_mem_writable(used, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    WCHAR pw[39] = {}, fw[39] = {}, cw[39] = {};
    ustr dw = ansi_to_u16(da.c_str());
    UINT r = tt_MsiDecomposeDescriptorW(wc(dw), prod ? pw : nullptr, feat ? fw : nullptr, comp ? cw : nullptr, used);
    if (r) return r;
    if (prod) { std::string s = u16_to_ansi(wz(pw)); if (s.size() >= 39) s.resize(38); memcpy(prod, s.c_str(), s.size() + 1); }
    if (feat) { std::string s = u16_to_ansi(wz(fw)); if (s.size() >= 39) s.resize(38); memcpy(feat, s.c_str(), s.size() + 1); }
    if (comp) { std::string s = u16_to_ansi(wz(cw)); if (s.size() >= 39) s.resize(38); memcpy(comp, s.c_str(), s.size() + 1); }
    return ERROR_SUCCESS;
}

static UINT provide_component_impl(const ustr &product, const ustr &feature, const ustr &comp, DWORD mode, ustr &out_path)
{
    out_path.clear();
    if (!valid_guid(product) || feature.empty() || !valid_guid(comp))
        return ERROR_INVALID_PARAMETER;
    if (!product_registered(product)) {
        ustr sq = squash_guid(product);
        if (!reg_key_exists(reg_root(2), products_key(true) + sq) && !reg_key_exists(reg_root(1), products_key(false) + sq))
            return E_UNKNOWN_PRODUCT;
    }
    int fs = feature_state(product, feature);
    if (fs == IS_UNKNOWN) return E_UNKNOWN_FEATURE;
    int cs = component_path(product, comp, out_path);
    if (cs == IS_LOCAL || cs == IS_SOURCE || cs == IS_ADVERTISED ||
        (cs == IS_ABSENT && ((int)mode == -2 /* INSTALLMODE_NODETECTION */ || (int)mode == -4 /* INSTALLMODE_NODETECTION_ANY */))) {
        if ((int)mode != -2 /* INSTALLMODE_NODETECTION */ && (int)mode != -4 /* INSTALLMODE_NODETECTION_ANY */)
            record_feature_usage(product, feature);
        return ERROR_SUCCESS;
    }
    if (cs == IS_ABSENT) {
        if ((int)mode == -1 /* INSTALLMODE_EXISTING */) return 2 /* ERROR_FILE_NOT_FOUND */;
        UINT r = tt_MsiInstallMissingComponentW(wc(product), wc(comp), IS_LOCAL);
        if (r) return r;
        cs = component_path(product, comp, out_path);
        if (cs == IS_LOCAL || cs == IS_SOURCE) {
            record_feature_usage(product, feature);
            return ERROR_SUCCESS;
        }
        return E_INSTALL_FAILURE;
    }
    return ((int)mode == -1 /* INSTALLMODE_EXISTING */) ? 2 /* ERROR_FILE_NOT_FOUND */ : (UINT)E_UNKNOWN_COMPONENT;
}

static WINAPI UINT tt_MsiProvideComponentW(const WCHAR *product, const WCHAR *feature, const WCHAR *comp, DWORD mode, WCHAR *buf, DWORD *buflen)
{
    ustr pw, fw, cw;
    if (!probe_wstr(product, pw) || !probe_wstr(feature, fw) || !probe_wstr(comp, cw))
        return ERROR_INVALID_PARAMETER;
    if (buf && !buflen) return ERROR_INVALID_PARAMETER;
    if (buflen && !tt_mem_writable(buflen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr path;
    UINT r = provide_component_impl(pw, fw, cw, mode, path);
    if (r) return r;
    return buflen ? copy_out_w(path, buf, buflen) : ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiProvideComponentA(const char *product, const char *feature, const char *comp, DWORD mode, char *buf, DWORD *buflen)
{
    std::string pa, fa, ca;
    if (!probe_astr(product, pa) || !probe_astr(feature, fa) || !probe_astr(comp, ca))
        return ERROR_INVALID_PARAMETER;
    if (buf && !buflen) return ERROR_INVALID_PARAMETER;
    if (buflen && !tt_mem_writable(buflen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr path;
    UINT r = provide_component_impl(ansi_to_u16(pa.c_str()), ansi_to_u16(fa.c_str()), ansi_to_u16(ca.c_str()), mode, path);
    if (r) return r;
    return buflen ? copy_out_a(path, buf, buflen) : ERROR_SUCCESS;
}

static UINT provide_qualified_component_impl(const ustr &comp, const ustr &qual, DWORD mode, const ustr &product, ustr &out_path)
{
    out_path.clear();
    if (!valid_guid(comp) || qual.empty()) return ERROR_INVALID_PARAMETER;
    if (!product.empty() && !valid_guid(product)) return ERROR_INVALID_PARAMETER;
    ustr sc = squash_guid(comp);
    bool key_found = false;
    std::vector<ustr> descriptors;
    for (bool m : { true, false }) {
        ustr key = (m ? ustr(u"Software\\Classes\\Installer\\Components\\")
                      : ustr(u"Software\\Microsoft\\Installer\\Components\\")) + sc;
        if (reg_key_exists(root_of(m), key)) key_found = true;
        ustr raw;
        if (reg_get_str(root_of(m), key, qual, raw) && !raw.empty()) {
            size_t pos = 0;
            while (pos < raw.size()) {
                size_t nul = raw.find(u'\0', pos);
                ustr item = (nul == ustr::npos) ? raw.substr(pos) : raw.substr(pos, nul - pos);
                if (!item.empty()) descriptors.push_back(item);
                if (nul == ustr::npos) break;
                pos = nul + 1;
            }
        }
    }
    if (!key_found) return E_UNKNOWN_COMPONENT;
    if (descriptors.empty()) return E_INDEX_ABSENT;
    bool matched_prod = false;
    UINT last_err = E_INDEX_ABSENT;
    for (const ustr &d : descriptors) {
        ustr p, f, c;
        DWORD ulen = 0;
        if (!decompose_darwin_descriptor_ex(d, p, f, c, ulen)) continue;
        if (!product.empty() && !ieq(p, product)) continue;
        matched_prod = true;
        if (f.empty()) {
            WCHAR first_f[39] = {};
            if (tt_MsiEnumFeaturesW(wc(p), 0, first_f, nullptr) == ERROR_SUCCESS) f = wz(first_f);
        }
        ustr target_comp = c;
        if (target_comp.empty() && !f.empty()) {
            ustr psq = squash_guid(p);
            for (bool m : { true, false }) {
                ustr udf;
                if (reg_get_str(userdata_root(), userdata(m) + u"Products\\" + psq + u"\\Features", f, udf) && udf.size() >= 20) {
                    ustr decoded;
                    if (decode_base85_guid_u16(udf.data(), decoded)) { target_comp = decoded; break; }
                }
            }
        }
        if (target_comp.empty()) target_comp = comp;
        if (!f.empty()) {
            UINT r = provide_component_impl(p, f, target_comp, mode, out_path);
            if (r == ERROR_SUCCESS) return ERROR_SUCCESS;
            last_err = r;
        } else if (component_path(p, target_comp, out_path) == IS_LOCAL) {
            return ERROR_SUCCESS;
        } else {
            last_err = 2 /* ERROR_FILE_NOT_FOUND */;
        }
    }
    return matched_prod ? last_err : (UINT)E_INDEX_ABSENT;
}

static WINAPI UINT tt_MsiProvideQualifiedComponentExW(const WCHAR *comp, const WCHAR *qual, DWORD mode, const WCHAR *product,
                                                      DWORD unused1, DWORD unused2, WCHAR *buf, DWORD *buflen)
{
    if (unused1 || unused2) return ERROR_INVALID_PARAMETER;
    ustr cw, qw, pw;
    if (!probe_wstr(comp, cw) || !probe_wstr(qual, qw)) return ERROR_INVALID_PARAMETER;
    if (product && !probe_wstr(product, pw)) return ERROR_INVALID_PARAMETER;
    if (buf && !buflen) return ERROR_INVALID_PARAMETER;
    if (buflen && !tt_mem_writable(buflen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr path;
    UINT r = provide_qualified_component_impl(cw, qw, mode, pw, path);
    if (r) return r;
    return buflen ? copy_out_w(path, buf, buflen) : ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiProvideQualifiedComponentExA(const char *comp, const char *qual, DWORD mode, const char *product,
                                                      DWORD unused1, DWORD unused2, char *buf, DWORD *buflen)
{
    if (unused1 || unused2) return ERROR_INVALID_PARAMETER;
    std::string ca, qa, pa;
    if (!probe_astr(comp, ca) || !probe_astr(qual, qa)) return ERROR_INVALID_PARAMETER;
    if (product && !probe_astr(product, pa)) return ERROR_INVALID_PARAMETER;
    if (buf && !buflen) return ERROR_INVALID_PARAMETER;
    if (buflen && !tt_mem_writable(buflen, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr path;
    UINT r = provide_qualified_component_impl(ansi_to_u16(ca.c_str()), ansi_to_u16(qa.c_str()), mode,
                                              product ? ansi_to_u16(pa.c_str()) : ustr(), path);
    if (r) return r;
    return buflen ? copy_out_a(path, buf, buflen) : ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiProvideQualifiedComponentW(const WCHAR *comp, const WCHAR *qual, DWORD mode, WCHAR *buf, DWORD *buflen)
{
    return tt_MsiProvideQualifiedComponentExW(comp, qual, mode, nullptr, 0, 0, buf, buflen);
}
static WINAPI UINT tt_MsiProvideQualifiedComponentA(const char *comp, const char *qual, DWORD mode, char *buf, DWORD *buflen)
{
    return tt_MsiProvideQualifiedComponentExA(comp, qual, mode, nullptr, 0, 0, buf, buflen);
}

static WINAPI UINT tt_MsiProvideComponentFromDescriptorW(const WCHAR *desc, WCHAR *path_buf, DWORD *pcch_path, DWORD *pcch_args)
{
    ustr dw;
    if (!probe_wstr(desc, dw)) return ERROR_INVALID_PARAMETER;
    if (path_buf && !pcch_path) return ERROR_INVALID_PARAMETER;
    if (pcch_path && !tt_mem_writable(pcch_path, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (pcch_args && !tt_mem_writable(pcch_args, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr p, f, c;
    DWORD used = 0;
    if (!decompose_darwin_descriptor_ex(dw, p, f, c, used) || c.empty()) return ERROR_INVALID_PARAMETER;
    if (f.empty()) {
        WCHAR first_f[39] = {};
        if (tt_MsiEnumFeaturesW(wc(p), 0, first_f, nullptr) == ERROR_SUCCESS) f = wz(first_f);
    }
    ustr path;
    UINT r = f.empty() ? ((component_path(p, c, path) == IS_LOCAL) ? ERROR_SUCCESS : E_UNKNOWN_COMPONENT)
                       : provide_component_impl(p, f, c, 0, path);
    if (r) return r;
    if (pcch_args) *pcch_args = used;
    return pcch_path ? copy_out_w(path, path_buf, pcch_path) : ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiProvideComponentFromDescriptorA(const char *desc, char *path_buf, DWORD *pcch_path, DWORD *pcch_args)
{
    std::string da;
    if (!probe_astr(desc, da)) return ERROR_INVALID_PARAMETER;
    if (path_buf && !pcch_path) return ERROR_INVALID_PARAMETER;
    if (pcch_path && !tt_mem_writable(pcch_path, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    if (pcch_args && !tt_mem_writable(pcch_args, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    ustr dw = ansi_to_u16(da.c_str());
    ustr p, f, c;
    DWORD used = 0;
    if (!decompose_darwin_descriptor_ex(dw, p, f, c, used) || c.empty()) return ERROR_INVALID_PARAMETER;
    if (f.empty()) {
        WCHAR first_f[39] = {};
        if (tt_MsiEnumFeaturesW(wc(p), 0, first_f, nullptr) == ERROR_SUCCESS) f = wz(first_f);
    }
    ustr path;
    UINT r = f.empty() ? ((component_path(p, c, path) == IS_LOCAL) ? ERROR_SUCCESS : E_UNKNOWN_COMPONENT)
                       : provide_component_impl(p, f, c, 0, path);
    if (r) return r;
    if (pcch_args) *pcch_args = used;
    return pcch_path ? copy_out_a(path, path_buf, pcch_path) : ERROR_SUCCESS;
}

static WINAPI UINT tt_MsiCreateAndVerifyInstallerDirectory(DWORD reserved)
{
    if (reserved != 0) return ERROR_INVALID_PARAMETER;
    DWORD saved_gle = tt_get_last_error();
    auto get_win_dir = api<DWORD (WINAPI *)(WCHAR *, UINT)>("kernel32", "GetWindowsDirectoryW");
    ustr dir;
    UINT cap = 260;
    for (;;) {
        size_t need = 0;
        if (!tt::checked_add((size_t)cap, (size_t)10, &need) || !tt::try_str_reserve(dir, need)) {
            tt_set_last_error(saved_gle);
            return 14 /* ERROR_OUTOFMEMORY */;
        }
        dir.resize(cap);
        DWORD n = get_win_dir((WCHAR *)&dir[0], cap);
        if (!n) { tt_set_last_error(saved_gle); return E_FUNCTION_FAILED; }
        if (n < cap) { dir.resize(n); break; }
        if (n >= 0xFFFFFFFEu) { tt_set_last_error(saved_gle); return E_FUNCTION_FAILED; }
        cap = n + 1;
    }
    if (!dir.empty() && dir.back() != u'\\') dir.push_back(u'\\');
    dir += u"Installer";
    if (!api<BOOL (WINAPI *)(const WCHAR *, void *)>("kernel32", "CreateDirectoryW")(wc(dir), nullptr)) {
        DWORD e = tt_get_last_error();
        if (e != 183 /* ERROR_ALREADY_EXISTS */) { tt_set_last_error(saved_gle); return E_FUNCTION_FAILED; }
    }
    DWORD attrs = api<DWORD (WINAPI *)(const WCHAR *)>("kernel32", "GetFileAttributesW")(wc(dir));
    tt_set_last_error(saved_gle);
    if (attrs == 0xFFFFFFFFu || !(attrs & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */))
        return E_FUNCTION_FAILED;
    return ERROR_SUCCESS;
}

/* Windows Installer 1.0 cached stripped packages; this makes sure an installed product's full package is cached: the
 * cached one, else one from the product's sources (product_maintenance_package), else the alternative package when
 * it is the product's. 1605 for a product that is not installed, 1612 when no package is found.
 * shortcut: szUser is not looked up (products of the current user and per-machine ones only), and the options
 * (migQuiet, migMsiTrust10PackagePolicyOverride) change nothing (no UI, no 1.0 package to trust); upgrade when a
 * caller migrates for other users. */
static WINAPI UINT tt_Migrate10CachedPackagesW(const WCHAR *product, const WCHAR *user, const WCHAR *alt_package, DWORD options)
{
    (void)options;
    ustr p, u, alt;
    if (!probe_wstr(product, p) || !valid_guid(p) || (user && !probe_wstr(user, u)) ||
        (alt_package && !probe_wstr(alt_package, alt)))
        return ERROR_INVALID_PARAMETER;
    UINT err;
    if (!product_maintenance_package(p, err).empty() || err != E_INSTALL_SOURCE_ABSENT || alt.empty()) return err;
    bool m;
    if (!product_registered(p, &m) || !package_of_product(alt, p, registered_package_code(p), true))
        return E_INSTALL_SOURCE_ABSENT;
    ustr fresh = cache_package(alt);
    if (fresh.empty()) return E_FUNCTION_FAILED;
    MachineWrites mw(true);
    if (reg_set_str(userdata_root(), props_key(m, squash_guid(p)), u"LocalPackage", fresh)) return ERROR_SUCCESS;
    delete_file_w(fresh);
    return E_FUNCTION_FAILED;
}

static WINAPI UINT tt_Migrate10CachedPackagesA(const char *product, const char *user, const char *alt_package, DWORD options)
{
    std::string p, u, alt;
    if (!probe_astr(product, p) || (user && !probe_astr(user, u)) || (alt_package && !probe_astr(alt_package, alt)))
        return ERROR_INVALID_PARAMETER;
    ustr pw = ansi_to_u16(p.c_str()), uw = ansi_to_u16(u.c_str()), aw = ansi_to_u16(alt.c_str());
    return tt_Migrate10CachedPackagesW(wc(pw), user ? wc(uw) : nullptr, alt_package ? wc(aw) : nullptr, options);
}

static bool lookup_msi_string(DWORD handle, UINT id, ustr &out)
{
    out.clear();
    if (handle != 0 && handle != (DWORD)-1) {
        Ptr<Database> db;
        if (Obj *o = handle_get(handle, O_DB)) {
            db = Ptr<Database>(static_cast<Database *>(o));
        } else if (Package *p = package_of(handle)) {
            db = ref(package_db(p));
            package_release(p);
        }
        if (db && db->has_table(u"Error")) {
            Ptr<Record> prm(new (std::nothrow) Record(1));
            if (prm) {
                prm->f[1] = Field::of((int)id);
                std::vector<Ptr<Record>> rows;
                if (!db->run(u"SELECT `Message` FROM `Error` WHERE `Error` = ?", prm.get(), &rows) && !rows.empty()) {
                    out = rows[0]->str(1);
                    return !out.empty();
                }
            }
        }
    }
    struct BuiltinStr { UINT id; const char16_t *text; };
    static const BuiltinStr kStrings[] = {
        { 1,    u"Windows Installer" },
        { 2,    u"Preparing to install..." },
        { 4,    u"Installation completed successfully." },
        { 5,    u"Installation failed." },
        { 1000, u"Error [1]." },
        { 1101, u"Error reading from file: [2]." },
        { 1303, u"The installer has insufficient privileges to access this directory: [2]." },
        { 1304, u"Error writing to file: [2]." },
        { 1305, u"Error reading from file [2]." },
        { 1308, u"Source file not found: [2]." },
        { 1601, u"The Windows Installer Service could not be accessed." },
        { 1602, u"User cancelled installation." },
        { 1603, u"Fatal error during installation." },
        { 1605, u"This action is only valid for products that are currently installed." },
        { 1618, u"Another installation is already in progress." },
        { 1619, u"This installation package could not be opened." },
        { 1620, u"This installation package could not be opened." },
        { 1638, u"Another version of this product is already installed." },
        { 1639, u"Invalid command line argument." },
        { 1707, u"Installation completed successfully." },
        { 1708, u"Installation failed." },
        { 1714, u"The older version of [2] cannot be removed." },
        { 1721, u"There is a problem with this Windows Installer package." },
        { 1904, u"Module [2] failed to register." },
    };
    for (const auto &s : kStrings) {
        if (s.id == id) { out = s.text; return true; }
    }
    return false;
}

static WINAPI WORD tt_MsiLoadStringW(DWORD handle, UINT id, WCHAR *buf, int nmax, WORD lang)
{
    if (!buf || nmax <= 0) return 0;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)nmax, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (!lang) {
        auto get_lang = api<WORD (WINAPI *)(void)>("kernel32", "GetUserDefaultLangID");
        lang = get_lang ? get_lang() : 0x0409;
    }
    ustr text;
    if (!lookup_msi_string(handle, id, text) || (int)text.size() >= nmax) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    memcpy(buf, text.c_str(), (text.size() + 1) * sizeof(WCHAR));
    return lang;
}
static WINAPI WORD tt_MsiLoadStringA(DWORD handle, UINT id, char *buf, int nmax, WORD lang)
{
    if (!buf || nmax <= 0) return 0;
    if (!tt_mem_writable(buf, (size_t)nmax)) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    if (!lang) {
        auto get_lang = api<WORD (WINAPI *)(void)>("kernel32", "GetUserDefaultLangID");
        lang = get_lang ? get_lang() : 0x0409;
    }
    ustr text;
    if (!lookup_msi_string(handle, id, text)) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    std::string a = u16_to_ansi(text);
    if ((int)a.size() >= nmax) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    memcpy(buf, a.c_str(), a.size() + 1);
    return lang;
}

static UINT msi_default_mb_result(UINT uType)
{
    switch (uType & 0x0Fu) {
    case 4 /* MB_YESNO */:
    case 3 /* MB_YESNOCANCEL */: return 6 /* IDYES */;
    case 2 /* MB_ABORTRETRYIGNORE */: return 5 /* IDIGNORE */;
    case 5 /* MB_RETRYCANCEL */: return 2 /* IDCANCEL */;
    default: return 1 /* IDOK */;
    }
}
static WINAPI UINT tt_MsiMessageBoxExW(void *hwnd, const WCHAR *text, const WCHAR *caption, UINT uType, DWORD unknown, WORD lang, DWORD flags)
{
    (void)unknown; (void)flags;
    ustr tw, cw;
    if (text && !probe_wstr(text, tw)) return 0;
    if (caption && !probe_wstr(caption, cw)) return 0;
    int level = 5;
    { tt::SysvScopedLock l(ui_lock); level = ui.level; }
    if ((level & 0x0F) == 2 /* INSTALLUILEVEL_NONE */) return msi_default_mb_result(uType);
    typedef int (WINAPI *mbw_t)(void *, const WCHAR *, const WCHAR *, UINT, WORD);
    if (auto pMb = api<mbw_t>("user32", "MessageBoxExW"))
        return (UINT)pMb(hwnd, text ? wc(tw) : nullptr, caption ? wc(cw) : nullptr, uType, lang);
    return msi_default_mb_result(uType);
}
static WINAPI UINT tt_MsiMessageBoxExA(void *hwnd, const char *text, const char *caption, UINT uType, DWORD unknown, WORD lang, DWORD flags)
{
    std::string ta, ca;
    if (text && !probe_astr(text, ta)) return 0;
    if (caption && !probe_astr(caption, ca)) return 0;
    ustr tw = text ? ansi_to_u16(ta.c_str()) : ustr();
    ustr cw = caption ? ansi_to_u16(ca.c_str()) : ustr();
    return tt_MsiMessageBoxExW(hwnd, text ? wc(tw) : nullptr, caption ? wc(cw) : nullptr, uType, unknown, lang, flags);
}
static WINAPI UINT tt_MsiMessageBoxW(void *hwnd, const WCHAR *text, const WCHAR *caption, UINT uType, WORD lang, DWORD flags)
{
    return tt_MsiMessageBoxExW(hwnd, text, caption, uType, 0, lang, flags);
}
static WINAPI UINT tt_MsiMessageBoxA(void *hwnd, const char *text, const char *caption, UINT uType, WORD lang, DWORD flags)
{
    return tt_MsiMessageBoxExA(hwnd, text, caption, uType, 0, lang, flags);
}

static const char ADV_SCRIPT_MAGIC[8] = { 'T', 'A', 'D', 'V', '0', '0', '0', '1' };

static std::string sanitize_single_line(const ustr &s)
{
    std::string u = u8(s);
    std::string out;
    out.reserve(u.size());
    for (char c : u) {
        if (c == '\r' || c == '\n' || c == '\0') out.push_back(' ');
        else out.push_back(c);
    }
    return out;
}

static UINT advertise_product_impl(const ustr &pkg_path, uintptr_t script_arg, const ustr *script_path,
                                   const ustr &transforms, WORD lang, DWORD platform, DWORD options)
{
    (void)platform; (void)options;
    if (pkg_path.empty()) { tt_set_last_error(0); return ERROR_PATH_NOT_FOUND; }
    Ptr<Database> db(new (std::nothrow) Database());
    if (!db) return 14 /* ERROR_OUTOFMEMORY */;
    UINT r = db->open(pkg_path, 0, ustr());
    if (r == E_OPEN_FAILED) { tt_set_last_error(0); return ERROR_PATH_NOT_FOUND; }
    if (r) return E_INSTALL_PACKAGE_INVALID;

    auto read_prop = [&](const ustr &name) -> ustr {
        if (!db->has_table(u"Property")) return ustr();
        Ptr<Record> prm(new (std::nothrow) Record(1));
        if (!prm) return ustr();
        prm->f[1] = Field::of(name);
        std::vector<Ptr<Record>> rows;
        if (db->run(u"SELECT `Value` FROM `Property` WHERE `Property` = ?", prm.get(), &rows) || rows.empty())
            return ustr();
        return rows[0]->str(1);
    };
    ustr code = read_prop(u"ProductCode");
    if (!valid_guid(code)) return E_INSTALL_PACKAGE_INVALID;
    ustr pname = read_prop(u"ProductName");
    ustr pkg_code = db->suminfo ? db->suminfo->str(9) : ustr();

    if (script_path) {
        if (script_path->empty()) return ERROR_INVALID_PARAMETER;
        std::string upath = unix_path(*script_path);
        if (upath.empty()) return ERROR_PATH_NOT_FOUND;
        std::string body(ADV_SCRIPT_MAGIC, 8);
        body += "\nProductCode=" + sanitize_single_line(code) +
                "\nProductName=" + sanitize_single_line(pname) +
                "\nPackageCode=" + sanitize_single_line(pkg_code) +
                "\nPackagePath=" + sanitize_single_line(pkg_path) +
                "\nTransforms=" + sanitize_single_line(transforms) +
                "\nLanguage=" + std::to_string((unsigned)lang) + "\n";
        return tt_save_replace(upath.c_str(), body.data(), body.size()) ? E_FUNCTION_FAILED : ERROR_SUCCESS;
    }

    if (script_arg > 1) return ERROR_INVALID_PARAMETER;
    bool machine = (script_arg == 0); /* ADVERTISEFLAGS_MACHINEASSIGN = 0, USERASSIGN = 1 */
    ustr sq = squash_guid(code);
    ustr pkey = products_key(machine) + sq;
    reg_set_str(root_of(machine), pkey, u"ProductName", pname);
    if (valid_guid(pkg_code)) reg_set_str(root_of(machine), pkey, u"PackageCode", squash_guid(pkg_code));
    reg_set_dword(root_of(machine), pkey, u"Assignment", machine ? 1 : 0);
    reg_set_dword(root_of(machine), pkey, u"AdvertiseFlags", 0x184);
    reg_set_str(root_of(machine), pkey + u"\\SourceList", u"PackageName", pkg_path);
    return ERROR_SUCCESS;
}

static WINAPI UINT tt_MsiAdvertiseProductExW(const WCHAR *pkg, const WCHAR *script, const WCHAR *xforms, WORD lang, DWORD plat, DWORD opts)
{
    ustr pw, sp, xw;
    if (!probe_wstr(pkg, pw)) return ERROR_INVALID_PARAMETER;
    uintptr_t sa = (uintptr_t)script;
    if (sa >= 4 && !probe_wstr(script, sp)) return ERROR_INVALID_PARAMETER;
    if (xforms && !probe_wstr(xforms, xw)) return ERROR_INVALID_PARAMETER;
    return advertise_product_impl(pw, sa, sa >= 4 ? &sp : nullptr, xw, lang, plat, opts);
}
static WINAPI UINT tt_MsiAdvertiseProductExA(const char *pkg, const char *script, const char *xforms, WORD lang, DWORD plat, DWORD opts)
{
    std::string pa, sa_s, xa;
    if (!probe_astr(pkg, pa)) return ERROR_INVALID_PARAMETER;
    uintptr_t sa = (uintptr_t)script;
    ustr sp;
    if (sa >= 4) {
        if (!probe_astr(script, sa_s)) return ERROR_INVALID_PARAMETER;
        sp = ansi_to_u16(sa_s.c_str());
    }
    if (xforms && !probe_astr(xforms, xa)) return ERROR_INVALID_PARAMETER;
    return advertise_product_impl(ansi_to_u16(pa.c_str()), sa, sa >= 4 ? &sp : nullptr,
                                  xforms ? ansi_to_u16(xa.c_str()) : ustr(), lang, plat, opts);
}
static WINAPI UINT tt_MsiAdvertiseProductW(const WCHAR *pkg, const WCHAR *script, const WCHAR *xforms, WORD lang)
{
    return tt_MsiAdvertiseProductExW(pkg, script, xforms, lang, 0, 0);
}
static WINAPI UINT tt_MsiAdvertiseProductA(const char *pkg, const char *script, const char *xforms, WORD lang)
{
    return tt_MsiAdvertiseProductExA(pkg, script, xforms, lang, 0, 0);
}

static UINT advertise_script_impl(const ustr &script_path, DWORD flags, HKEY_ *phreg, BOOL remove_items)
{
    (void)flags; (void)phreg;
    if (script_path.empty()) return ERROR_INVALID_PARAMETER;
    std::string u = unix_path(script_path);
    if (u.empty()) return ERROR_FILE_NOT_FOUND;
    std::string raw;
    if (!tt_read_regular_file(u.c_str(), raw, SIZE_MAX, /*nofollow=*/true))
        return (errno == ENOENT || errno == ENOTDIR || errno == EACCES || errno == ELOOP || errno == ENAMETOOLONG) ? ERROR_FILE_NOT_FOUND : E_INSTALL_PACKAGE_INVALID;
    if (raw.size() < 8 || memcmp(raw.data(), ADV_SCRIPT_MAGIC, 8) != 0)
        return E_INSTALL_PACKAGE_INVALID;

    std::map<std::string, std::string> kv;
    size_t pos = 8;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        if (nl == std::string::npos) nl = raw.size();
        std::string line = raw.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t eq = line.find('=');
        if (eq != std::string::npos) kv[line.substr(0, eq)] = line.substr(eq + 1);
        pos = nl + 1;
    }
    ustr code = u16(kv["ProductCode"].c_str());
    if (!valid_guid(code)) return E_INSTALL_PACKAGE_INVALID;
    ustr sq = squash_guid(code);
    bool machine = (flags & 4 /* SCRIPTFLAGS_MACHINEASSIGN */) != 0;
    if (remove_items) {
        reg_delete_tree(root_of(machine), products_key(machine) + sq);
        return ERROR_SUCCESS;
    }
    ustr pkey = products_key(machine) + sq;
    reg_set_str(root_of(machine), pkey, u"ProductName", u16(kv["ProductName"].c_str()));
    ustr pkc = u16(kv["PackageCode"].c_str());
    if (valid_guid(pkc)) reg_set_str(root_of(machine), pkey, u"PackageCode", squash_guid(pkc));
    reg_set_dword(root_of(machine), pkey, u"Assignment", machine ? 1 : 0);
    reg_set_dword(root_of(machine), pkey, u"AdvertiseFlags", 0x184);
    reg_set_str(root_of(machine), pkey + u"\\SourceList", u"PackageName", u16(kv["PackagePath"].c_str()));
    return ERROR_SUCCESS;
}
static WINAPI UINT tt_MsiAdvertiseScriptW(const WCHAR *script, DWORD flags, HKEY_ *phreg, BOOL remove_items)
{
    ustr sw;
    if (!probe_wstr(script, sw)) return ERROR_INVALID_PARAMETER;
    return advertise_script_impl(sw, flags, phreg, remove_items);
}
static WINAPI UINT tt_MsiAdvertiseScriptA(const char *script, DWORD flags, HKEY_ *phreg, BOOL remove_items)
{
    std::string sa;
    if (!probe_astr(script, sa)) return ERROR_INVALID_PARAMETER;
    return advertise_script_impl(ansi_to_u16(sa.c_str()), flags, phreg, remove_items);
}

struct DLLVERSIONINFO_ { DWORD size, major, minor, build, platform; };
static WINAPI LONG tt_DllGetVersion_msi(DLLVERSIONINFO_ *v)
{
    if (!v || v->size < sizeof *v) return (LONG)0x80070057;
    v->major = 5; v->minor = 0; v->build = TT_WIN_BUILD; v->platform = 2;
    return 0;
}

TT_EXPORTS("msi", msi_product,
    TT_X(MsiSetInternalUI), TT_X(MsiSetExternalUIW), TT_X(MsiSetExternalUIA), TT_X(MsiSetExternalUIRecord), TT_X(MsiEnableLogW), TT_X(MsiEnableLogA),
    TT_X(MsiInstallProductW), TT_X(MsiInstallProductA), TT_X(MsiConfigureProductW), TT_X(MsiConfigureProductA), TT_X(MsiConfigureProductExW), TT_X(MsiConfigureProductExA),
    TT_X(MsiConfigureFeatureW), TT_X(MsiConfigureFeatureA),
    TT_X(MsiReinstallProductW), TT_X(MsiReinstallProductA), TT_X(MsiReinstallFeatureW), TT_X(MsiReinstallFeatureA),
    TT_X(MsiOpenProductW), TT_X(MsiOpenProductA),
    TT_X(MsiQueryProductStateW), TT_X(MsiQueryProductStateA), TT_X(MsiGetProductInfoW), TT_X(MsiGetProductInfoA), TT_X(MsiGetProductInfoExW), TT_X(MsiGetProductInfoExA),
    TT_X(MsiEnumProductsW), TT_X(MsiEnumProductsA), TT_X(MsiEnumProductsExW), TT_X(MsiEnumProductsExA), TT_X(MsiEnumRelatedProductsW), TT_X(MsiEnumRelatedProductsA),
    TT_X(MsiGetComponentPathW), TT_X(MsiGetComponentPathA), TT_X(MsiGetComponentPathExW), TT_X(MsiGetComponentPathExA), TT_X(MsiLocateComponentW), TT_X(MsiLocateComponentA),
    TT_X(MsiQueryComponentStateW), TT_X(MsiQueryComponentStateA),
    TT_X(MsiQueryFeatureStateW), TT_X(MsiQueryFeatureStateA), TT_X(MsiQueryFeatureStateExW), TT_X(MsiQueryFeatureStateExA),
    TT_X(MsiUseFeatureW), TT_X(MsiUseFeatureA), TT_X(MsiUseFeatureExW), TT_X(MsiUseFeatureExA),
    TT_X(MsiGetFeatureUsageW), TT_X(MsiGetFeatureUsageA),
    TT_X(MsiEnumFeaturesW), TT_X(MsiEnumFeaturesA),
    TT_X(MsiEnumComponentsW), TT_X(MsiEnumComponentsA), TT_X(MsiEnumComponentsExW), TT_X(MsiEnumComponentsExA),
    TT_X(MsiEnumClientsW), TT_X(MsiEnumClientsA), TT_X(MsiEnumClientsExW), TT_X(MsiEnumClientsExA),
    TT_X(MsiEnumComponentQualifiersW), TT_X(MsiEnumComponentQualifiersA),
    TT_X(MsiGetProductCodeW), TT_X(MsiGetProductCodeA),
    TT_X(MsiIsProductElevatedW), TT_X(MsiIsProductElevatedA),
    TT_X(MsiGetUserInfoW), TT_X(MsiGetUserInfoA), TT_X(MsiCollectUserInfoW), TT_X(MsiCollectUserInfoA),
    TT_X(MsiGetFileVersionW), TT_X(MsiGetFileVersionA), TT_X(MsiGetFileHashW), TT_X(MsiGetFileHashA),
    TT_X(MsiVerifyPackageW), TT_X(MsiVerifyPackageA),
    TT_X(MsiSourceListAddSourceExW), TT_X(MsiSourceListAddSourceExA),
    TT_X(MsiSourceListAddSourceW), TT_X(MsiSourceListAddSourceA),
    TT_X(MsiSourceListAddMediaDiskW), TT_X(MsiSourceListAddMediaDiskA),
    TT_X(MsiSourceListSetInfoW), TT_X(MsiSourceListSetInfoA),
    TT_X(MsiSourceListGetInfoW), TT_X(MsiSourceListGetInfoA),
    TT_X(MsiSourceListClearAllW), TT_X(MsiSourceListClearAllA),
    TT_X(MsiSourceListClearAllExW), TT_X(MsiSourceListClearAllExA),
    TT_X(MsiSourceListClearSourceW), TT_X(MsiSourceListClearSourceA),
    TT_X(MsiSourceListEnumSourcesW), TT_X(MsiSourceListEnumSourcesA),
    TT_X(MsiSourceListEnumMediaDisksW), TT_X(MsiSourceListEnumMediaDisksA),
    TT_X(MsiSourceListForceResolutionW), TT_X(MsiSourceListForceResolutionA),
    TT_X(MsiSourceListForceResolutionExW), TT_X(MsiSourceListForceResolutionExA),
    TT_X(MsiSourceListClearMediaDiskW), TT_X(MsiSourceListClearMediaDiskA),
    TT_X(MsiGetProductCodeFromPackageCodeW), TT_X(MsiGetProductCodeFromPackageCodeA),
    TT_X(MsiInstallMissingFileW), TT_X(MsiInstallMissingFileA),
    TT_X(MsiNotifySidChangeW), TT_X(MsiNotifySidChangeA),
    TT_X(MsiDetermineApplicablePatchesW), TT_X(MsiDetermineApplicablePatchesA), TT_X(MsiDeterminePatchSequenceW), TT_X(MsiDeterminePatchSequenceA),
    TT_X(MsiGetPatchInfoExW), TT_X(MsiGetPatchInfoExA), TT_X(MsiGetPatchInfoW), TT_X(MsiGetPatchInfoA),
    TT_X(MsiGetPatchFileListW), TT_X(MsiGetPatchFileListA),
    TT_X(MsiEnumPatchesExW), TT_X(MsiEnumPatchesExA), TT_X(MsiEnumPatchesW), TT_X(MsiEnumPatchesA),
    TT_X(MsiApplyPatchW), TT_X(MsiApplyPatchA), TT_X(MsiApplyMultiplePatchesW), TT_X(MsiApplyMultiplePatchesA),
    TT_X(MsiRemovePatchesW), TT_X(MsiRemovePatchesA),
    TT_X(MsiGetShortcutTargetW), TT_X(MsiGetShortcutTargetA),
    TT_X(MsiDecomposeDescriptorW), TT_X(MsiDecomposeDescriptorA),
    TT_X(MsiProvideComponentW), TT_X(MsiProvideComponentA),
    TT_X(MsiProvideQualifiedComponentW), TT_X(MsiProvideQualifiedComponentA),
    TT_X(MsiProvideQualifiedComponentExW), TT_X(MsiProvideQualifiedComponentExA),
    TT_X(MsiProvideComponentFromDescriptorW), TT_X(MsiProvideComponentFromDescriptorA),
    TT_X(MsiProvideAssemblyW), TT_X(MsiProvideAssemblyA),
    TT_X(MsiInstallMissingComponentW), TT_X(MsiInstallMissingComponentA),
    TT_X(MsiCreateAndVerifyInstallerDirectory), TT_X(Migrate10CachedPackagesW), TT_X(Migrate10CachedPackagesA),
    TT_X(MsiLoadStringW), TT_X(MsiLoadStringA),
    TT_X(MsiMessageBoxW), TT_X(MsiMessageBoxA), TT_X(MsiMessageBoxExW), TT_X(MsiMessageBoxExA),
    TT_X(MsiAdvertiseProductW), TT_X(MsiAdvertiseProductA),
    TT_X(MsiAdvertiseProductExW), TT_X(MsiAdvertiseProductExA),
    TT_X(MsiAdvertiseScriptW), TT_X(MsiAdvertiseScriptA),
    { "DllGetVersion", (void *)tt_DllGetVersion_msi })

/* ------------------------------------------------------------------ msiexec.exe */

static void msiexec_usage()
{
    fprintf(stderr, "Windows Installer (Titania)\n"
        "msiexec /i <package> [/qn|/qb|/passive] [/norestart] [/l*v <log>] [PROPERTY=value ...]   install\n"
        "msiexec /x <package|ProductCode> [...]                                                  remove\n"
        "msiexec /f[pecdamusv] <package|ProductCode>                                             repair\n"
        "msiexec /p <patch.msp> | /update <a.msp;b.msp> [PROPERTY=value ...]                     apply patches\n"
        "msiexec /uninstall <PatchCode|patch.msp> /package <ProductCode|package>                 remove a patch\n");
}

/* split a command line the way msiexec does (quotes group, "" inside quotes is a quote) */
static std::vector<ustr> split_args(const ustr &cl)
{
    std::vector<ustr> out;
    size_t i = 0;
    while (i < cl.size()) {
        while (i < cl.size() && (cl[i] == u' ' || cl[i] == u'\t')) i++;
        if (i >= cl.size()) break;
        ustr a;
        bool q = false;
        while (i < cl.size() && (q || (cl[i] != u' ' && cl[i] != u'\t'))) {
            if (cl[i] == u'"') { if (q && i + 1 < cl.size() && cl[i + 1] == u'"') { a += u'"'; i += 2; continue; } q = !q; i++; continue; }
            a += cl[i++];
        }
        out.push_back(a);
    }
    return out;
}
static ustr package_arg(const ustr &a)
{
    /* a host path (titania --open, the desktop) */
    if (!a.empty() && a[0] == u'/') {
        std::string u = u8(a);
        if (!access(u.c_str(), F_OK)) { char *w = tt_unix_to_win(u.c_str()); ustr r = u16(w); free(w); return r; }
    }
    return a;
}


/* Minimal SCM handler for `msiexec.exe /V` (the official Windows Installer service ImagePath). */
namespace {
void *g_msiserver_sh = nullptr;
pthread_mutex_t g_msiserver_mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_msiserver_cv = PTHREAD_COND_INITIALIZER;
bool g_msiserver_stop = false;

void msiserver_set_status(void *sh, DWORD state, DWORD controls)
{
    if (!sh) return;
    DWORD st[7] = { 0x10 /* SERVICE_WIN32_OWN_PROCESS */, state, controls, 0, 0, 0, 0 };
    api<BOOL (WINAPI *)(void *, const DWORD *)>("advapi32", "SetServiceStatus")(sh, st);
}

WINAPI DWORD msiserver_ctrl(DWORD code, DWORD, void *, void *)
{
    if (code == 1 /* SERVICE_CONTROL_STOP */ || code == 5 /* SERVICE_CONTROL_SHUTDOWN */) {
        void *sh;
        {
            tt::SysvScopedLock lk(g_msiserver_mu);
            g_msiserver_stop = true;
            sh = g_msiserver_sh;
            pthread_cond_broadcast(&g_msiserver_cv);
        }
        msiserver_set_status(sh, 3 /* SERVICE_STOP_PENDING */, 0);
        return 0;
    }
    return code == 4 /* SERVICE_CONTROL_INTERROGATE */ ? 0 : 120 /* ERROR_CALL_NOT_IMPLEMENTED */;
}

WINAPI void msiserver_service_main(DWORD, WCHAR **)
{
    { tt::SysvScopedLock lk(g_msiserver_mu); g_msiserver_stop = false; g_msiserver_sh = nullptr; }
    void *sh = api<void *(WINAPI *)(const WCHAR *, void *, void *)>("advapi32", "RegisterServiceCtrlHandlerExW")(
        (const WCHAR *)u"msiserver", (void *)msiserver_ctrl, nullptr);
    if (!sh) return;
    bool stopped;
    {
        tt::SysvScopedLock lk(g_msiserver_mu);
        g_msiserver_sh = sh;
        stopped = g_msiserver_stop;
    }
    if (!stopped) msiserver_set_status(sh, 4 /* SERVICE_RUNNING */, 5 /* SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN */);
    {
        tt::SysvScopedLock lk(g_msiserver_mu);
        while (!g_msiserver_stop && !tt_process_is_terminating()) tt_cond_wait_look(&g_msiserver_cv, &g_msiserver_mu);
    }
    msiserver_set_status(sh, 1 /* SERVICE_STOPPED */, 0);
}
}

int tt_msiexec_main(void)
{
    /* Windows' Installer service runs per-machine installs and deferred custom actions as SYSTEM: custom
     * actions that install services or check for administrator rights need the elevated token, whoever
     * started msiexec (review 103 F5) */
    extern void tt_token_elevate_process(void);
    tt_token_elevate_process();
    ustr cl = wz(tt_cmdline_w);
    std::vector<ustr> args = split_args(cl);
    if (!args.empty()) args.erase(args.begin());   /* the program */
    /* a custom action server for an installer of the other architecture (src/msi_remote.cpp) */
    if (args.size() == 3 && args[0] == u"-Embedding" && args[2] == u"E" && args[1].size() == 32 &&
        std::all_of(args[1].begin(), args[1].end(), [](char16_t c) { return (c >= u'0' && c <= u'9') || (c >= u'A' && c <= u'F'); })) {
        std::string hx = u8(args[1]);
        unsigned long long rd = strtoull(hx.substr(0, 16).c_str(), nullptr, 16), wr = strtoull(hx.substr(16).c_str(), nullptr, 16);
        return ca_server_main((void *)(uintptr_t)rd, (void *)(uintptr_t)wr);
    }
    enum { NONE, INSTALL, REMOVE, REPAIR, PATCH, UPDATE, UNPATCH } mode = NONE;
    ustr package, props, repair = u"omus", patches;
    int ui_level = 5;   /* full UI: basic progress here */
    bool norestart = false;
    ustr opt_package, opt_uninstall;   /* /package and /uninstall: both given remove a patch, in either order */
    for (size_t i = 0; i < args.size(); i++) {
        ustr a = args[i];
        if (a.size() > 1 && (a[0] == u'/' || a[0] == u'-') && a.find(u'=') == ustr::npos) {
            ustr o = upper(a.substr(1));
            auto next = [&]() { return i + 1 < args.size() ? args[++i] : ustr(); };
            if (o == u"I" || o == u"PACKAGE") { mode = INSTALL; package = next(); if (o == u"PACKAGE") opt_package = package; }
            else if (o == u"UNINSTALL") { mode = REMOVE; package = next(); opt_uninstall = package; }
            else if (o == u"X") { mode = REMOVE; package = next(); }
            else if (o == u"P") { mode = PATCH; patches = next(); package = patches; }
            else if (o == u"UPDATE") { mode = UPDATE; patches = next(); package = patches; }
            else if (o[0] == u'F') { mode = REPAIR; if (o.size() > 1) { repair.clear(); for (size_t k = 1; k < o.size(); k++) repair += (char16_t)(o[k] | 0x20); } package = next(); }
            else if (o == u"QN" || o == u"Q" || o == u"QUIET" || o == u"QN+" || o == u"QN-") ui_level = 2;
            else if (o.compare(0, 2, u"QB") == 0 || o == u"PASSIVE") ui_level = 3;
            else if (o == u"QR") ui_level = 4;
            else if (o == u"QF") ui_level = 5;
            else if (o == u"NORESTART") norestart = true;
            else if (o == u"FORCERESTART" || o == u"PROMPTRESTART") {}
            else if (o[0] == u'L' || o == u"LOG") {
                ustr log = next();
                if (!log.empty()) {   /* /l+: append; a log that cannot be written ends msiexec, as on Windows */
                    ustr w = package_arg(log);
                    if (enable_log(0xFFFF, w, o.find(u'+') != ustr::npos ? 1 : 0, true, true)) {   /* unmappable or uncreatable (review 122 F6) */
                        fprintf(stderr, "msiexec: cannot open the log %s\n", u8(w).c_str());
                        return (int)E_INSTALL_LOG_FAILURE;
                    }
                }
            }
            else if (o == u"T") { ustr t = next(); props += u" TRANSFORMS=\"" + t + u"\""; }
            else if (o == u"?" || o == u"H" || o == u"HELP") { msiexec_usage(); return 0; }
            else if (o == u"A" || o == u"J" || o == u"JU" || o == u"JM" || o == u"Y" || o == u"Z") {
                fprintf(stderr, "msiexec: option %s is not supported\n", u8(a).c_str());
                return (int)E_INVALID_COMMAND_LINE;
            }
            else if (o == u"REGSERVER" || o == u"UNREGISTER" || o == u"UNREGSERVER") return 0;
            else if (o == u"V") {
                struct { const WCHAR *name; void *proc; } tbl[2] = { { (const WCHAR *)u"msiserver", (void *)msiserver_service_main }, { nullptr, nullptr } };
                BOOL ok = api<BOOL (WINAPI *)(void *)>("advapi32", "StartServiceCtrlDispatcherW")(tbl);
                return ok ? 0 : (int)tt_get_last_error();
            }
            else { msiexec_usage(); return (int)E_INVALID_COMMAND_LINE; }
            continue;
        }
        /* PROPERTY=value (quotes around values are kept) */
        size_t eq = a.find(u'=');
        if (eq == ustr::npos) { msiexec_usage(); return (int)E_INVALID_COMMAND_LINE; }
        ustr v = a.substr(eq + 1), q;
        for (char16_t c : v) { if (c == u'"') q += u"\"\""; else q += c; }
        props += u" " + a.substr(0, eq) + u"=\"" + q + u"\"";
    }
    /* /package PRODUCT /uninstall PATCH (the documented order) or /uninstall PATCH /package PRODUCT.
     * Bug: only the second order was recognised; the first removed "the product" named by the patch code. */
    if (!opt_package.empty() && !opt_uninstall.empty() && (mode == INSTALL || mode == REMOVE)) { mode = UNPATCH; package = opt_package; patches = opt_uninstall; }
    if (mode == NONE || package.empty()) { msiexec_usage(); return (int)E_INVALID_COMMAND_LINE; }
    tt_MsiSetInternalUI(ui_level, nullptr);
    if (norestart) props += u" REBOOT=ReallySuppress";
    package = package_arg(package);
    UINT r;
    if (mode == PATCH || mode == UPDATE) {
        if (ui_level > 2) fprintf(stderr, "msiexec: applying %s\n", u8(patches).c_str());
        if (mode == PATCH) { ustr pp = package_arg(patches); r = apply_patch_api(&pp, nullptr, 0, props); }
        else r = apply_multiple(&patches, nullptr, props);
    } else if (mode == UNPATCH) {
        ustr pc = package;
        if (!valid_guid(pc)) {
            Ptr<Database> db(new (std::nothrow) Database());
            if (!db) return 14 /* ERROR_OUTOFMEMORY */;
            std::vector<Ptr<Record>> rows;
            pc.clear();
            if (!db->open(package_arg(package), 0, ustr()) && !db->run(u"SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'", nullptr, &rows) && !rows.empty()) pc = rows[0]->str(1);
        }
        if (ui_level > 2) fprintf(stderr, "msiexec: removing %s from %s\n", u8(patches).c_str(), u8(pc).c_str());
        r = remove_patches(&patches, &pc, 2, props);
    } else if (mode == INSTALL) {
        if (ui_level > 2) fprintf(stderr, "msiexec: installing %s\n", u8(package).c_str());
        r = install_package(package, props);
    } else {
        ustr pkg = package;
        if (valid_guid(package)) {
            UINT err;
            pkg = product_maintenance_package(package, err);
            if (pkg.empty()) {
                fprintf(stderr, "msiexec: %s: %s\n", u8(package).c_str(), err == E_UNKNOWN_PRODUCT ?
                    "this action is only valid for products that are currently installed" : "the installation source for this product is not available");
                return (int)log_failure(err, package);
            }
        } else {
            /* a package: it must be installed */
            Ptr<Database> db(new (std::nothrow) Database());
            if (!db) return 14 /* ERROR_OUTOFMEMORY */;
            if (db->open(package, 0, ustr())) { fprintf(stderr, "msiexec: cannot open %s\n", u8(package).c_str()); return (int)log_failure(E_INSTALL_PACKAGE_OPEN_FAILED, package); }
            std::vector<Ptr<Record>> rows;
            ustr pc;
            if (!db->run(u"SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'", nullptr, &rows) && !rows.empty()) pc = rows[0]->str(1);
            if (!product_registered(pc)) { fprintf(stderr, "msiexec: %s: this action is only valid for products that are currently installed\n", u8(package).c_str()); return (int)log_failure(E_UNKNOWN_PRODUCT, package); }
        }
        if (ui_level > 2) fprintf(stderr, "msiexec: %s %s\n", mode == REMOVE ? "removing" : "repairing", u8(package).c_str());
        r = install_package(pkg, (mode == REMOVE ? ustr(u"REMOVE=ALL") : u"REINSTALL=ALL REINSTALLMODE=" + repair) + props);
    }
    if (ui_level > 2) fprintf(stderr, "msiexec: finished with %u\n", r);
    return (int)r;
}
