/*
 * loadperf.dll: Windows Performance Counter text string and Perflib registry management.
 *
 * Implements all 14 documented/Wine exports:
 *   LoadPerfCounterTextStringsA/W    UnloadPerfCounterTextStringsA/W
 *   InstallPerfDllA/W                BackupPerfRegistryToFileW
 *   RestorePerfRegistryFromFileW     SetServiceAsTrustedA/W
 *   UpdatePerfNameFilesA/W           LoadMofFromInstalledServiceA/W
 *
 * Parses real lodctr .ini counter definitions ([info] drivername/symbolfile, [languages], [text])
 * and C header symbol files (#define SYMBOL OFFSET), maintains Perflib Last Counter / Last Help
 * and per-language Counter / Help REG_MULTI_SZ tables under
 *   HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Perflib\<lang>
 * and per-service First/Last Counter/Help under
 *   HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Performance.
 * Backup/restore snapshots use tt_write_file_atomic and checked binary parsing.
 */
#include "titania.h"
#include "util/fd_io.h"
#include "util/guest_probe.h"
#include "util/file_save.h"
#include "util/keep_errno.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "fingerprint.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace {

typedef std::u16string ustr;
typedef void *HKEY_;

constexpr DWORD LP_ERR_SUCCESS = 0;
constexpr DWORD LP_ERR_FILE_NOT_FOUND = 2;
constexpr DWORD LP_ERR_PATH_NOT_FOUND = 3;
constexpr DWORD LP_ERR_ACCESS_DENIED = 5;
constexpr DWORD LP_ERR_OUTOFMEMORY = 14;
constexpr DWORD LP_ERR_BAD_FORMAT = 11;
constexpr DWORD LP_ERR_INVALID_DATA = 13;
constexpr DWORD LP_ERR_WRITE_FAULT = 29;
constexpr DWORD LP_ERR_BAD_NETPATH = 53;
constexpr DWORD LP_ERR_INVALID_PARAMETER = 87;
constexpr DWORD LP_ERR_ALREADY_EXISTS = 183;
constexpr DWORD LP_ERR_INVALID_USER_BUFFER = 1784;

constexpr ULONG_PTR LP_FLAG_DELETE_MOF_ON_EXIT = 1;
constexpr ULONG_PTR LP_FLAG_LOAD_REGISTRY_ONLY = 2;
constexpr ULONG_PTR LP_FLAG_CREATE_MOF_ONLY = 4;
constexpr ULONG_PTR LP_FLAG_DISPLAY_USER_MSGS = 8;

constexpr DWORD REG_SZ_T = 1;
constexpr DWORD REG_DWORD_T = 4;
constexpr DWORD REG_MULTI_SZ_T = 7;
constexpr DWORD KEY_READ_64 = 0x20019 | 0x100;
constexpr DWORD KEY_ALL_64 = 0xF003F | 0x100;

static pthread_mutex_t perflib_lock = PTHREAD_MUTEX_INITIALIZER;

#define TT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

HKEY_ hklm() { return (HKEY_)(intptr_t)(int)0x80000002u; }

const WCHAR *wc(const ustr &s) { return (const WCHAR *)s.c_str(); }

bool probe_wstr(const WCHAR *s, ustr &out, size_t max_chars = 32768)
{
    return tt_read_guest_wstr(s, out, max_chars);
}

bool probe_astr(const char *s, std::string &out, size_t max_chars = 32768)
{
    return tt_read_guest_astr(s, out, max_chars);
}

ustr ansi_to_u16(const std::string &a)
{
    return tt_acp_to_u16(a);
}

ustr utf8_to_u16(const std::string &u)
{
    if (u.empty()) return ustr();
    ustr out;
    if (tt_utf8_to_u16_strict(u.data(), u.size(), out)) return out;
    tt_acp_to_u16(u, out);
    return out;
}

std::string u16_to_utf8(const ustr &w)
{
    return tt_u16_to_utf8(w);
}

std::string to_lower_ascii(std::string s)
{
    for (char &c : s) if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return s;
}

ustr to_upper_u16(ustr s)
{
    for (char16_t &c : s) if (c >= u'a' && c <= u'z') c = (char16_t)(c - 32);
    return s;
}

std::string trim(const std::string &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
    return s.substr(a, b - a);
}

bool check_local_computer(const ustr &comp)
{
    if (comp.empty()) return true;
    std::string s = u16_to_utf8(comp);
    if (s.size() >= 2 && s[0] == '\\' && s[1] == '\\') s = s.substr(2);
    if (s.empty()) return false;
    if (s == "." || to_lower_ascii(s) == "localhost") return true;
    return to_lower_ascii(s) == to_lower_ascii(tt_fp::computer_name());
}

std::string win_to_unix_str(const ustr &wpath)
{
    std::string u = u16_to_utf8(wpath);
    if (u.empty()) return std::string();
    char *p = tt_win_to_unix(u.c_str());
    if (!p) return std::string();
    std::string r(p);
    free(p);
    return r;
}

/* Read file safely: O_NOFOLLOW, O_CLOEXEC, EINTR retry, fallible growth (no artificial cap). */
bool read_file_safe(const std::string &unix_path, std::vector<uint8_t> &out, DWORD &err)
{
    tt::KeepErrno keep_errno;
    out.clear();
    if (unix_path.empty()) { err = LP_ERR_PATH_NOT_FOUND; return false; }
    struct stat st;
    int fd = tt_open_regular_ro(unix_path.c_str(), &st, true);
    if (fd < 0) {
        if (errno == EACCES || errno == EPERM || errno == ELOOP) err = LP_ERR_ACCESS_DENIED;
        else if (errno == ENOTDIR) err = LP_ERR_PATH_NOT_FOUND;
        else err = LP_ERR_FILE_NOT_FOUND;
        return false;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > SIZE_MAX) {
        ::close(fd);
        err = LP_ERR_OUTOFMEMORY;
        return false;
    }
    tt::TryBuf tb;
    uint8_t chunk[2048];
    for (;;) {
        ssize_t r = tt_read_some_fd(fd, chunk, sizeof(chunk));
        if (r < 0) { ::close(fd); err = LP_ERR_INVALID_DATA; return false; }
        if (r == 0) break;
        if (!tb.append(chunk, (size_t)r)) { ::close(fd); err = LP_ERR_OUTOFMEMORY; return false; }
    }
    ::close(fd);
    if (tb.size() > 0) {
        if (!tt::try_alloc_probe(tb.size())) { err = LP_ERR_OUTOFMEMORY; return false; }
        out.reserve(tb.size());
        out.assign((const uint8_t *)tb.data(), (const uint8_t *)tb.data() + tb.size());
    }
    err = LP_ERR_SUCCESS;
    return true;
}

/* Decode UTF-16LE/BE (with BOM) or UTF-8/ANSI file bytes into lines (UTF-8), stripping embedded NULs. */
std::vector<std::string> decode_text_lines(const std::vector<uint8_t> &raw)
{
    std::string text;
    if (raw.size() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        ustr w;
        for (size_t i = 2; i + 1 < raw.size(); i += 2) {
            char16_t ch = (char16_t)(raw[i] | ((uint16_t)raw[i + 1] << 8));
            if (ch != 0) w.push_back(ch);
        }
        text = u16_to_utf8(w);
    } else if (raw.size() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF) {
        ustr w;
        for (size_t i = 2; i + 1 < raw.size(); i += 2) {
            char16_t ch = (char16_t)(((uint16_t)raw[i] << 8) | raw[i + 1]);
            if (ch != 0) w.push_back(ch);
        }
        text = u16_to_utf8(w);
    } else if (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        text.reserve(raw.size() - 3);
        for (size_t i = 3; i < raw.size(); i++) if (raw[i] != 0) text.push_back((char)raw[i]);
    } else if (!raw.empty()) {
        text.reserve(raw.size());
        for (size_t i = 0; i < raw.size(); i++) if (raw[i] != 0) text.push_back((char)raw[i]);
    }
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) {
            if (pos < text.size()) lines.push_back(text.substr(pos));
            break;
        }
        std::string line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        pos = nl + 1;
    }
    return lines;
}

/* Strict unsigned 32-bit decimal parser (no whitespace, signs, or overflow). */
bool parse_u32_decimal(const std::string &s, DWORD &out)
{
    if (s.empty()) return false;
    uint32_t v = 0;
    for (unsigned char c : s) {
        if (c < '0' || c > '9') return false;
        uint32_t d = (uint32_t)(c - '0');
        if (v > (UINT32_MAX - d) / 10u) return false;
        v = v * 10u + d;
    }
    out = v;
    return true;
}

/* Strict unsigned 32-bit decimal or 0x-prefixed hex parser for C #define offsets. */
bool parse_u32_c_int(const std::string &s, DWORD &out)
{
    if (s.empty()) return false;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        uint32_t v = 0;
        for (size_t i = 2; i < s.size(); i++) {
            unsigned char c = (unsigned char)s[i];
            uint32_t d = 0;
            if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
            else if (c >= 'a' && c <= 'f') d = (uint32_t)(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') d = (uint32_t)(10 + c - 'A');
            else return false;
            if (v > (UINT32_MAX - d) / 16u) return false;
            v = v * 16u + d;
        }
        out = v;
        return true;
    }
    return parse_u32_decimal(s, out);
}

/* Validate single registry subkey component (service / driver name): no separators, NULs, or '.'/'..'. */
bool is_valid_reg_subkey_name(const ustr &s)
{
    if (s.empty() || s.size() > 255 || s == u"." || s == u"..") return false;
    for (char16_t c : s) {
        if (c == 0 || c == u'\\' || c == u'/') return false;
    }
    return true;
}

/* Validate Perflib language ID (e.g. "009", "0409"): 1..8 ASCII hex digits only. */
bool is_valid_lang_id(const ustr &s)
{
    if (s.empty() || s.size() > 8) return false;
    for (char16_t c : s) {
        if (!((c >= u'0' && c <= u'9') || (c >= u'a' && c <= u'f') || (c >= u'A' && c <= u'F')))
            return false;
    }
    return true;
}

/* Validate relative symbolfile path: no '..', no drive/colon, no leading separator, no NUL. */
bool is_safe_rel_path(const std::string &rel)
{
    if (rel.empty() || rel[0] == '/' || rel[0] == '\\') return false;
    size_t pos = 0;
    while (pos <= rel.size()) {
        size_t sep = rel.find_first_of("/\\", pos);
        if (sep == std::string::npos) sep = rel.size();
        std::string seg = rel.substr(pos, sep - pos);
        if (seg.empty() || seg == "." || seg == "..") return false;
        for (unsigned char c : seg) if (c == 0 || c == ':') return false;
        if (sep == rel.size()) break;
        pos = sep + 1;
    }
    return true;
}

/* Registry helpers via advapi32 */
typedef LONG (WINAPI *reg_open_t)(HKEY_, const WCHAR *, DWORD, DWORD, HKEY_ *);
typedef LONG (WINAPI *reg_create_t)(HKEY_, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY_ *, DWORD *);
typedef LONG (WINAPI *reg_close_t)(HKEY_);
typedef LONG (WINAPI *reg_query_t)(HKEY_, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_set_t)(HKEY_, const WCHAR *, DWORD, DWORD, const void *, DWORD);
typedef LONG (WINAPI *reg_delval_t)(HKEY_, const WCHAR *);
typedef LONG (WINAPI *reg_enumkey_t)(HKEY_, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);

bool reg_key_exists(const ustr &path)
{
    HKEY_ h = nullptr;
    if (TT_API("advapi32", "RegOpenKeyExW", reg_open_t)(hklm(), wc(path), 0, KEY_READ_64, &h)) return false;
    TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
    return true;
}

bool reg_get_dword(const ustr &path, const ustr &name, DWORD &val)
{
    HKEY_ h = nullptr;
    if (TT_API("advapi32", "RegOpenKeyExW", reg_open_t)(hklm(), wc(path), 0, KEY_READ_64, &h)) return false;
    DWORD type = 0, sz = sizeof(DWORD);
    LONG e = TT_API("advapi32", "RegQueryValueExW", reg_query_t)(h, wc(name), nullptr, &type, (BYTE *)&val, &sz);
    TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
    return e == 0 && type == REG_DWORD_T && sz == sizeof(DWORD);
}

bool reg_set_dword(const ustr &path, const ustr &name, DWORD val)
{
    HKEY_ h = nullptr;
    if (TT_API("advapi32", "RegCreateKeyExW", reg_create_t)(hklm(), wc(path), 0, nullptr, 0, KEY_ALL_64, nullptr, &h, nullptr))
        return false;
    LONG e = TT_API("advapi32", "RegSetValueExW", reg_set_t)(h, wc(name), 0, REG_DWORD_T, &val, sizeof(DWORD));
    TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
    return e == 0;
}

bool reg_set_sz(const ustr &path, const ustr &name, const ustr &val)
{
    HKEY_ h = nullptr;
    if (TT_API("advapi32", "RegCreateKeyExW", reg_create_t)(hklm(), wc(path), 0, nullptr, 0, KEY_ALL_64, nullptr, &h, nullptr))
        return false;
    LONG e = TT_API("advapi32", "RegSetValueExW", reg_set_t)(h, wc(name), 0, REG_SZ_T, val.c_str(), (DWORD)((val.size() + 1) * sizeof(WCHAR)));
    TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
    return e == 0;
}

void reg_delete_value(const ustr &path, const ustr &name)
{
    HKEY_ h = nullptr;
    if (TT_API("advapi32", "RegOpenKeyExW", reg_open_t)(hklm(), wc(path), 0, KEY_ALL_64, &h)) return;
    TT_API("advapi32", "RegDeleteValueW", reg_delval_t)(h, wc(name));
    TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
}

std::vector<ustr> reg_enum_subkeys(const ustr &path)
{
    std::vector<ustr> out;
    HKEY_ h = nullptr;
    if (TT_API("advapi32", "RegOpenKeyExW", reg_open_t)(hklm(), wc(path), 0, KEY_READ_64, &h)) return out;
    auto fn = TT_API("advapi32", "RegEnumKeyExW", reg_enumkey_t);
    for (DWORD i = 0;; i++) {
        WCHAR buf[256];
        DWORD n = 256;
        if (fn(h, i, buf, &n, nullptr, nullptr, nullptr, nullptr) != 0) break;
        out.push_back(ustr((const char16_t *)buf, n));
    }
    TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
    return out;
}

/* Read a REG_MULTI_SZ value as pairs of (numeric_index, string). */
std::vector<std::pair<DWORD, ustr>> reg_get_perf_pairs(const ustr &path, const ustr &val_name)
{
    std::vector<std::pair<DWORD, ustr>> out;
    HKEY_ h = nullptr;
    if (TT_API("advapi32", "RegOpenKeyExW", reg_open_t)(hklm(), wc(path), 0, KEY_READ_64, &h)) return out;
    DWORD type = 0, sz = 0;
    auto q = TT_API("advapi32", "RegQueryValueExW", reg_query_t);
    LONG e = q(h, wc(val_name), nullptr, &type, nullptr, &sz);
    if (e != 0 || sz < 2 || (type != REG_MULTI_SZ_T && type != REG_SZ_T)) {
        TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
        return out;
    }
    std::vector<uint8_t> buf(sz + 4, 0);
    e = q(h, wc(val_name), nullptr, &type, buf.data(), &sz);
    TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
    if (e != 0) return out;
    const char16_t *p = (const char16_t *)buf.data();
    size_t nchars = sz / 2;
    std::vector<ustr> strs;
    size_t i = 0;
    while (i < nchars) {
        size_t start = i;
        while (i < nchars && p[i] != 0) i++;
        if (i == start) break;
        strs.push_back(ustr(p + start, i - start));
        i++;
    }
    for (size_t k = 0; k + 1 < strs.size(); k += 2) {
        DWORD idx = 0;
        if (parse_u32_decimal(u16_to_utf8(strs[k]), idx))
            out.push_back({ idx, strs[k + 1] });
    }
    return out;
}

bool reg_set_perf_pairs(const ustr &path, const ustr &val_name, const std::vector<std::pair<DWORD, ustr>> &pairs)
{
    std::vector<char16_t> multi;
    for (const auto &kv : pairs) {
        char num[32];
        snprintf(num, sizeof num, "%u", (unsigned)kv.first);
        for (const char *p = num; *p; p++) multi.push_back((char16_t)(unsigned char)*p);
        multi.push_back(0);
        for (char16_t ch : kv.second) if (ch != 0) multi.push_back(ch);
        multi.push_back(0);
    }
    if (multi.empty()) multi.push_back(0);
    multi.push_back(0);
    if (multi.size() > (size_t)(UINT32_MAX / sizeof(char16_t))) return false;
    HKEY_ h = nullptr;
    if (TT_API("advapi32", "RegCreateKeyExW", reg_create_t)(hklm(), wc(path), 0, nullptr, 0, KEY_ALL_64, nullptr, &h, nullptr))
        return false;
    LONG e = TT_API("advapi32", "RegSetValueExW", reg_set_t)(h, wc(val_name), 0, REG_MULTI_SZ_T, multi.data(), (DWORD)(multi.size() * sizeof(char16_t)));
    TT_API("advapi32", "RegCloseKey", reg_close_t)(h);
    return e == 0;
}

const ustr PERFLIB_ROOT = u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Perflib";
const ustr SERVICES_ROOT = u"SYSTEM\\CurrentControlSet\\Services\\";

/* Ensure Perflib root has baseline Last Counter / Last Help */
void ensure_perflib_counters(DWORD &last_ctr, DWORD &last_hlp)
{
    if (!reg_get_dword(PERFLIB_ROOT, u"Last Counter", last_ctr)) {
        last_ctr = 1848;
        reg_set_dword(PERFLIB_ROOT, u"Last Counter", last_ctr);
    }
    if (!reg_get_dword(PERFLIB_ROOT, u"Last Help", last_hlp)) {
        last_hlp = last_ctr + 1;
        reg_set_dword(PERFLIB_ROOT, u"Last Help", last_hlp);
    }
}

/* Tokenize Windows command line respecting double quotes */
std::vector<ustr> split_cmdline(const ustr &cmd)
{
    std::vector<ustr> out;
    size_t i = 0, n = cmd.size();
    while (i < n) {
        while (i < n && (cmd[i] == u' ' || cmd[i] == u'\t')) i++;
        if (i >= n) break;
        ustr tok;
        bool in_q = false;
        while (i < n) {
            char16_t c = cmd[i++];
            if (c == u'"') { in_q = !in_q; continue; }
            if (!in_q && (c == u' ' || c == u'\t')) break;
            tok.push_back(c);
        }
        if (!tok.empty()) out.push_back(std::move(tok));
    }
    return out;
}

/* Parse C header symbolfile: #define NAME OFFSET */
void parse_symbol_file(const std::string &unix_sym_path, std::map<std::string, DWORD> &symbols)
{
    std::vector<uint8_t> raw;
    DWORD err = 0;
    if (!read_file_safe(unix_sym_path, raw, err)) return;
    for (const std::string &raw_line : decode_text_lines(raw)) {
        std::string line = trim(raw_line);
        if (line.size() < 8 || strncmp(line.c_str(), "#define", 7) != 0) continue;
        if (line[7] != ' ' && line[7] != '\t') continue;
        std::string rest = trim(line.substr(7));
        size_t sp = rest.find_first_of(" \t");
        if (sp == std::string::npos) continue;
        std::string name = rest.substr(0, sp);
        std::string val_s = trim(rest.substr(sp + 1));
        /* strip trailing C comment */
        size_t cmt = val_s.find("//");
        if (cmt != std::string::npos) val_s = trim(val_s.substr(0, cmt));
        cmt = val_s.find("/*");
        if (cmt != std::string::npos) val_s = trim(val_s.substr(0, cmt));
        if (val_s.empty()) continue;
        DWORD v = 0;
        if (parse_u32_c_int(val_s, v)) {
            std::string up = name;
            for (char &ch : up) if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
            symbols[up] = v;
        }
    }
}

/* Core INI counter loader: parses .ini + optional symbolfile and installs into Perflib registry */
DWORD load_perf_ini_locked(const ustr &ini_win_path, bool dry_parse_only)
{
    std::string ini_unix = win_to_unix_str(ini_win_path);
    std::vector<uint8_t> raw;
    DWORD err = 0;
    if (!read_file_safe(ini_unix, raw, err)) return err;

    std::string driver_name, symbol_file;
    std::vector<std::string> languages;
    /* lang_id -> vector of (symbol_upper, is_help, text_utf8) */
    struct TextEntry { std::string sym; bool is_help; std::string text; };
    std::map<std::string, std::vector<TextEntry>> lang_entries;
    std::vector<std::string> sym_order;
    std::map<std::string, bool> sym_seen;

    std::string section;
    for (const std::string &raw_line : decode_text_lines(raw)) {
        std::string line = trim(raw_line);
        if (line.empty() || line[0] == ';' || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            section = to_lower_ascii(trim(line.substr(1, line.size() - 2)));
            continue;
        }
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(line.substr(0, eq));
        std::string val = trim(line.substr(eq + 1));
        if (section == "info") {
            std::string lk = to_lower_ascii(key);
            if (lk == "drivername") driver_name = val;
            else if (lk == "symbolfile") symbol_file = val;
        } else if (section == "languages") {
            if (!key.empty()) {
                if (!tt::try_vec_grow(languages, languages.size() + 1)) return LP_ERR_OUTOFMEMORY;
                languages.push_back(std::move(key));
            }
        } else if (section == "text") {
            /* Format: <SYMBOL>_<LANGID>_NAME or <SYMBOL>_<LANGID>_HELP */
            std::string up = key;
            for (char &ch : up) if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
            bool is_help = false;
            size_t suffix_len = 0;
            if (up.size() > 5 && up.compare(up.size() - 5, 5, "_NAME") == 0) {
                is_help = false; suffix_len = 5;
            } else if (up.size() > 5 && up.compare(up.size() - 5, 5, "_HELP") == 0) {
                is_help = true; suffix_len = 5;
            } else continue;
            std::string prefix = up.substr(0, up.size() - suffix_len);
            size_t us = prefix.rfind('_');
            if (us == std::string::npos || us == 0 || us + 1 >= prefix.size()) continue;
            std::string sym = prefix.substr(0, us);
            std::string lang = prefix.substr(us + 1);
            if (sym_seen.find(sym) == sym_seen.end()) {
                std::string sym_order_copy, sym_map_key;
                if (!tt::try_str_reserve(sym_order_copy, sym.size()) ||
                    !tt::try_str_reserve(sym_map_key, sym.size()) ||
                    !tt::try_vec_grow(sym_order, sym_order.size() + 1) ||
                    !tt::try_alloc_probe(sizeof(decltype(sym_seen)::value_type) + 64u))
                    return LP_ERR_OUTOFMEMORY;
                sym_order_copy.assign(sym);
                sym_map_key.assign(sym);
                sym_seen.emplace(std::move(sym_map_key), true);
                sym_order.push_back(std::move(sym_order_copy));
            }
            auto lit = lang_entries.find(lang);
            if (lit != lang_entries.end()) {
                if (!tt::try_vec_grow(lit->second, lit->second.size() + 1)) return LP_ERR_OUTOFMEMORY;
                lit->second.push_back({ std::move(sym), is_help, std::move(val) });
            } else {
                std::vector<TextEntry> nv;
                if (!tt::try_vec_grow(nv, 1)) return LP_ERR_OUTOFMEMORY;
                nv.push_back({ std::move(sym), is_help, std::move(val) });
                if (!tt::try_alloc_probe(sizeof(decltype(lang_entries)::value_type) + 64u))
                    return LP_ERR_OUTOFMEMORY;
                lang_entries.emplace(std::move(lang), std::move(nv));
            }
        }
    }

    ustr driver_u16 = utf8_to_u16(driver_name);
    if (!is_valid_reg_subkey_name(driver_u16)) return LP_ERR_BAD_FORMAT;
    if (languages.empty()) {
        if (!tt::try_vec_grow(languages, 1)) return LP_ERR_OUTOFMEMORY;
        languages.push_back("009");
    }
    for (const std::string &lang : languages) {
        if (!is_valid_lang_id(utf8_to_u16(lang))) return LP_ERR_BAD_FORMAT;
    }

    std::map<std::string, DWORD> sym_offsets;
    if (!symbol_file.empty()) {
        std::string sym_unix;
        if ((symbol_file.size() >= 2 && symbol_file[1] == ':') || symbol_file[0] == '\\' || symbol_file[0] == '/') {
            /* Reject '..' segments in absolute symbolfile paths too */
            std::string norm = symbol_file;
            for (char &ch : norm) if (ch == '\\') ch = '/';
            if (norm.find("/../") != std::string::npos ||
                (norm.size() >= 3 && norm.compare(norm.size() - 3, 3, "/..") == 0))
                return LP_ERR_BAD_FORMAT;
            sym_unix = win_to_unix_str(utf8_to_u16(symbol_file));
        } else {
            if (!is_safe_rel_path(symbol_file)) return LP_ERR_BAD_FORMAT;
            std::string rel = symbol_file;
            for (char &ch : rel) if (ch == '\\') ch = '/';
            size_t slash = ini_unix.rfind('/');
            sym_unix = (slash == std::string::npos ? std::string() : ini_unix.substr(0, slash + 1)) + rel;
        }
        parse_symbol_file(sym_unix, sym_offsets);
    }
    if (dry_parse_only) return LP_ERR_SUCCESS;

    /* Assign sequential even offsets for any symbol not defined in symbolfile */
    uint64_t next_auto = 0;
    for (const auto &kv : sym_offsets) {
        if ((uint64_t)kv.second >= next_auto) next_auto = (uint64_t)kv.second + 2u;
    }
    for (const std::string &sym : sym_order) {
        if (!sym_offsets.count(sym)) {
            if (next_auto > (uint64_t)UINT32_MAX) return LP_ERR_INVALID_DATA;
            std::string sk;
            if (!tt::try_str_reserve(sk, sym.size()) ||
                !tt::try_alloc_probe(sizeof(decltype(sym_offsets)::value_type) + 64u))
                return LP_ERR_OUTOFMEMORY;
            sk.assign(sym);
            sym_offsets.emplace(std::move(sk), (DWORD)next_auto);
            next_auto += 2u;
        }
    }

    ustr svc_perf = SERVICES_ROOT + driver_u16 + u"\\Performance";
    DWORD existing_first = 0;
    if (reg_get_dword(svc_perf, u"First Counter", existing_first))
        return LP_ERR_ALREADY_EXISTS;

    DWORD last_ctr = 0, last_hlp = 0;
    ensure_perflib_counters(last_ctr, last_hlp);

    DWORD max_off = 0;
    for (const std::string &sym : sym_order) {
        DWORD off = sym_offsets[sym];
        if (off > max_off) max_off = off;
    }

    DWORD first_ctr = 0, first_hlp = 0, new_last_ctr = 0, new_last_hlp = 0;
    if (__builtin_add_overflow(last_ctr, (DWORD)2, &first_ctr) ||
        __builtin_add_overflow(first_ctr, (DWORD)1, &first_hlp) ||
        __builtin_add_overflow(first_ctr, max_off, &new_last_ctr) ||
        __builtin_add_overflow(first_hlp, max_off, &new_last_hlp))
        return LP_ERR_INVALID_DATA;

    if (!reg_set_dword(svc_perf, u"First Counter", first_ctr) ||
        !reg_set_dword(svc_perf, u"Last Counter", new_last_ctr) ||
        !reg_set_dword(svc_perf, u"First Help", first_hlp) ||
        !reg_set_dword(svc_perf, u"Last Help", new_last_hlp))
        return LP_ERR_ACCESS_DENIED;

    for (const std::string &lang : languages) {
        std::string lang_up = lang;
        for (char &ch : lang_up) if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
        ustr lang_key = PERFLIB_ROOT + u"\\" + utf8_to_u16(lang_up);
        auto ctrs = reg_get_perf_pairs(lang_key, u"Counter");
        auto hlps = reg_get_perf_pairs(lang_key, u"Help");
        auto it = lang_entries.find(lang_up);
        if (it != lang_entries.end()) {
            for (const TextEntry &te : it->second) {
                DWORD off = sym_offsets[te.sym];
                DWORD idx = te.is_help ? (first_hlp + off) : (first_ctr + off);
                auto &vec = te.is_help ? hlps : ctrs;
                ustr txt = utf8_to_u16(te.text);
                bool replaced = false;
                for (auto &p : vec) {
                    if (p.first == idx) { p.second = std::move(txt); replaced = true; break; }
                }
                if (!replaced) {
                    if (!tt::try_vec_grow(vec, vec.size() + 1)) return LP_ERR_OUTOFMEMORY;
                    vec.push_back({ idx, std::move(txt) });
                }
            }
        }
        reg_set_perf_pairs(lang_key, u"Counter", ctrs);
        reg_set_perf_pairs(lang_key, u"Help", hlps);
    }

    reg_set_dword(PERFLIB_ROOT, u"Last Counter", new_last_ctr);
    reg_set_dword(PERFLIB_ROOT, u"Last Help", new_last_hlp);
    return LP_ERR_SUCCESS;
}

DWORD unload_perf_service_locked(const ustr &service_name)
{
    if (!is_valid_reg_subkey_name(service_name)) return LP_ERR_INVALID_PARAMETER;
    ustr svc_perf = SERVICES_ROOT + service_name + u"\\Performance";
    DWORD first_ctr = 0, last_ctr = 0, first_hlp = 0, last_hlp = 0;
    if (!reg_get_dword(svc_perf, u"First Counter", first_ctr) ||
        !reg_get_dword(svc_perf, u"Last Counter", last_ctr))
        return LP_ERR_FILE_NOT_FOUND;
    if (!reg_get_dword(svc_perf, u"First Help", first_hlp)) first_hlp = first_ctr + 1;
    if (!reg_get_dword(svc_perf, u"Last Help", last_hlp)) last_hlp = last_ctr + 1;

    for (const ustr &lang : reg_enum_subkeys(PERFLIB_ROOT)) {
        ustr lang_key = PERFLIB_ROOT + u"\\" + lang;
        auto ctrs = reg_get_perf_pairs(lang_key, u"Counter");
        if (!ctrs.empty()) {
            ctrs.erase(std::remove_if(ctrs.begin(), ctrs.end(), [&](const std::pair<DWORD, ustr> &p) {
                return p.first >= first_ctr && p.first <= last_ctr;
            }), ctrs.end());
            reg_set_perf_pairs(lang_key, u"Counter", ctrs);
        }
        auto hlps = reg_get_perf_pairs(lang_key, u"Help");
        if (!hlps.empty()) {
            hlps.erase(std::remove_if(hlps.begin(), hlps.end(), [&](const std::pair<DWORD, ustr> &p) {
                return p.first >= first_hlp && p.first <= last_hlp;
            }), hlps.end());
            reg_set_perf_pairs(lang_key, u"Help", hlps);
        }
    }

    reg_delete_value(svc_perf, u"First Counter");
    reg_delete_value(svc_perf, u"Last Counter");
    reg_delete_value(svc_perf, u"First Help");
    reg_delete_value(svc_perf, u"Last Help");
    return LP_ERR_SUCCESS;
}

/* Binary serialization for BackupPerfRegistryToFileW / RestorePerfRegistryFromFileW */
static const char BACKUP_MAGIC[8] = { 'T', 'P', 'B', 'K', '0', '0', '0', '1' };

bool put_u32(std::vector<uint8_t> &b, uint32_t v)
{
    size_t need = 0;
    if (__builtin_add_overflow(b.size(), (size_t)4u, &need) || !tt::try_vec_grow(b, need))
        return false;
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
    b.push_back((uint8_t)((v >> 16) & 0xFF));
    b.push_back((uint8_t)((v >> 24) & 0xFF));
    return true;
}

bool put_u16str(std::vector<uint8_t> &b, const ustr &s)
{
    if (s.size() > (size_t)UINT32_MAX / 2u) return false;
    size_t bytes = 0, add = 0, need = 0;
    if (__builtin_mul_overflow(s.size(), (size_t)2u, &bytes) ||
        __builtin_add_overflow(bytes, (size_t)4u, &add) ||
        __builtin_add_overflow(b.size(), add, &need) ||
        !tt::try_vec_grow(b, need))
        return false;
    put_u32(b, (uint32_t)s.size());
    for (char16_t c : s) {
        b.push_back((uint8_t)(c & 0xFF));
        b.push_back((uint8_t)((c >> 8) & 0xFF));
    }
    return true;
}

bool get_u32(const std::vector<uint8_t> &b, size_t &off, uint32_t &v)
{
    if (off > b.size() || b.size() - off < 4) return false;
    v = (uint32_t)b[off] | ((uint32_t)b[off + 1] << 8) | ((uint32_t)b[off + 2] << 16) | ((uint32_t)b[off + 3] << 24);
    off += 4;
    return true;
}

bool get_u16str(const std::vector<uint8_t> &b, size_t &off, ustr &s)
{
    uint32_t n = 0;
    if (!get_u32(b, off, n)) return false;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)n, (size_t)2, &bytes)) return false;
    if (off > b.size() || b.size() - off < bytes) return false;
    if (!tt::try_str_reset_resize(s, n)) return false;
    for (uint32_t i = 0; i < n; i++) {
        char16_t ch = (char16_t)(b[off + i * 2] | ((uint16_t)b[off + i * 2 + 1] << 8));
        if (ch == 0) return false; /* reject embedded NULs */
        s[i] = ch;
    }
    off += bytes;
    return true;
}

DWORD backup_perf_locked(const ustr &file_name, const ustr &comment)
{
    std::string upath = win_to_unix_str(file_name);
    if (upath.empty()) return LP_ERR_PATH_NOT_FOUND;

    DWORD last_ctr = 0, last_hlp = 0;
    ensure_perflib_counters(last_ctr, last_hlp);

    std::vector<ustr> all_langs = reg_enum_subkeys(PERFLIB_ROOT);
    std::vector<ustr> langs;
    for (ustr &l : all_langs) {
        if (!is_valid_lang_id(l)) continue;
        if (!tt::try_vec_grow(langs, langs.size() + 1)) return LP_ERR_OUTOFMEMORY;
        langs.push_back(std::move(l));
    }
    if (langs.size() > UINT32_MAX) return LP_ERR_INVALID_DATA;

    std::vector<uint8_t> out;
    if (!tt::try_vec_grow(out, 8)) return LP_ERR_OUTOFMEMORY;
    out.insert(out.end(), BACKUP_MAGIC, BACKUP_MAGIC + 8);
    if (!put_u16str(out, comment)) return LP_ERR_OUTOFMEMORY;
    if (!put_u32(out, last_ctr) || !put_u32(out, last_hlp) || !put_u32(out, (uint32_t)langs.size()))
        return LP_ERR_OUTOFMEMORY;
    for (const ustr &lang : langs) {
        ustr lang_key = PERFLIB_ROOT + u"\\" + lang;
        auto ctrs = reg_get_perf_pairs(lang_key, u"Counter");
        auto hlps = reg_get_perf_pairs(lang_key, u"Help");
        if (ctrs.size() > UINT32_MAX || hlps.size() > UINT32_MAX) return LP_ERR_INVALID_DATA;
        if (!put_u16str(out, lang) || !put_u32(out, (uint32_t)ctrs.size())) return LP_ERR_OUTOFMEMORY;
        for (const auto &p : ctrs) { if (!put_u32(out, p.first) || !put_u16str(out, p.second)) return LP_ERR_OUTOFMEMORY; }
        if (!put_u32(out, (uint32_t)hlps.size())) return LP_ERR_OUTOFMEMORY;
        for (const auto &p : hlps) { if (!put_u32(out, p.first) || !put_u16str(out, p.second)) return LP_ERR_OUTOFMEMORY; }
    }

    if (tt_save_replace(upath.c_str(), out.data(), out.size()))
        return LP_ERR_WRITE_FAULT;
    return LP_ERR_SUCCESS;
}

DWORD restore_perf_locked(const ustr &file_name, const ustr &lang_filter)
{
    if (!lang_filter.empty() && !is_valid_lang_id(lang_filter)) return LP_ERR_INVALID_PARAMETER;
    std::string upath = win_to_unix_str(file_name);
    std::vector<uint8_t> raw;
    DWORD err = 0;
    if (!read_file_safe(upath, raw, err)) return err;
    if (raw.size() < 8 || memcmp(raw.data(), BACKUP_MAGIC, 8) != 0) return LP_ERR_BAD_FORMAT;

    size_t off = 8;
    ustr comment;
    uint32_t last_ctr = 0, last_hlp = 0, nlangs = 0;
    if (!get_u16str(raw, off, comment) || !get_u32(raw, off, last_ctr) ||
        !get_u32(raw, off, last_hlp) || !get_u32(raw, off, nlangs) ||
        (size_t)nlangs > (raw.size() - off) / 14u)
        return LP_ERR_BAD_FORMAT;

    struct LangDump { ustr lang; std::vector<std::pair<DWORD, ustr>> ctrs, hlps; };
    std::vector<LangDump> dumps;
    size_t dumps_bytes = 0;
    if (nlangs) {
        if (!tt::checked_mul((size_t)nlangs, sizeof(LangDump), &dumps_bytes) || !tt::try_alloc_probe(dumps_bytes))
            return LP_ERR_OUTOFMEMORY;
        dumps.reserve(nlangs);
    }
    for (uint32_t i = 0; i < nlangs; i++) {
        LangDump ld;
        uint32_t nc = 0, nh = 0;
        if (!get_u16str(raw, off, ld.lang) || !is_valid_lang_id(ld.lang) ||
            !get_u32(raw, off, nc) || (size_t)nc > (raw.size() - off) / 8u)
            return LP_ERR_BAD_FORMAT;
        size_t pair_bytes = 0;
        if (nc) {
            if (!tt::checked_mul((size_t)nc, sizeof(std::pair<DWORD, ustr>), &pair_bytes) || !tt::try_alloc_probe(pair_bytes))
                return LP_ERR_OUTOFMEMORY;
            ld.ctrs.reserve(nc);
        }
        for (uint32_t k = 0; k < nc; k++) {
            uint32_t idx = 0; ustr txt;
            if (!get_u32(raw, off, idx) || !get_u16str(raw, off, txt)) return LP_ERR_BAD_FORMAT;
            ld.ctrs.push_back({ idx, std::move(txt) });
        }
        if (!get_u32(raw, off, nh) || (size_t)nh > (raw.size() - off) / 8u) return LP_ERR_BAD_FORMAT;
        if (nh) {
            if (!tt::checked_mul((size_t)nh, sizeof(std::pair<DWORD, ustr>), &pair_bytes) || !tt::try_alloc_probe(pair_bytes))
                return LP_ERR_OUTOFMEMORY;
            ld.hlps.reserve(nh);
        }
        for (uint32_t k = 0; k < nh; k++) {
            uint32_t idx = 0; ustr txt;
            if (!get_u32(raw, off, idx) || !get_u16str(raw, off, txt)) return LP_ERR_BAD_FORMAT;
            ld.hlps.push_back({ idx, std::move(txt) });
        }
        dumps.push_back(std::move(ld));
    }
    if (off != raw.size()) return LP_ERR_BAD_FORMAT;

    ustr filter_up = to_upper_u16(lang_filter);
    reg_set_dword(PERFLIB_ROOT, u"Last Counter", last_ctr);
    reg_set_dword(PERFLIB_ROOT, u"Last Help", last_hlp);
    for (const LangDump &ld : dumps) {
        if (!filter_up.empty() && to_upper_u16(ld.lang) != filter_up) continue;
        ustr lang_key = PERFLIB_ROOT + u"\\" + to_upper_u16(ld.lang);
        reg_set_perf_pairs(lang_key, u"Counter", ld.ctrs);
        reg_set_perf_pairs(lang_key, u"Help", ld.hlps);
    }
    return LP_ERR_SUCCESS;
}

std::vector<std::pair<DWORD, ustr>> parse_name_dat(const std::vector<uint8_t> &raw)
{
    std::vector<std::pair<DWORD, ustr>> out;
    /* Support both NUL-separated UTF-16LE/ASCII multi-SZ files and newline-separated index/text files */
    if (raw.size() >= 4 && raw[1] == 0 && raw[3] == 0) {
        const char16_t *p = (const char16_t *)raw.data();
        size_t n = raw.size() / 2, i = 0;
        std::vector<ustr> strs;
        while (i < n) {
            size_t st = i;
            while (i < n && p[i] != 0) i++;
            if (i == st) break;
            strs.push_back(ustr(p + st, i - st));
            i++;
        }
        for (size_t k = 0; k + 1 < strs.size(); k += 2) {
            DWORD idx = 0;
            if (parse_u32_decimal(u16_to_utf8(strs[k]), idx)) out.push_back({ idx, strs[k + 1] });
        }
        if (!out.empty()) return out;
    }
    auto lines = decode_text_lines(raw);
    for (size_t k = 0; k + 1 < lines.size(); k += 2) {
        DWORD idx = 0;
        if (parse_u32_decimal(trim(lines[k]), idx))
            out.push_back({ idx, utf8_to_u16(lines[k + 1]) });
    }
    return out;
}

/* ------------------------------------------------------------------ Win32 exports */

WINAPI DWORD tt_LoadPerfCounterTextStringsW(const WCHAR *cmd, BOOL quiet)
{
    (void)quiet;
    ustr c;
    if (!probe_wstr(cmd, c) || c.empty()) return LP_ERR_INVALID_PARAMETER;
    auto toks = split_cmdline(c);
    if (toks.empty()) return LP_ERR_INVALID_PARAMETER;

    tt::SysvScopedLock lock(perflib_lock);
    /* Check lodctr switches (/S:<backup>, /R:<restore>, /T:<service>) */
    std::vector<ustr> positional;
    for (size_t i = 0; i < toks.size(); i++) {
        ustr &t = toks[i];
        if (t.size() >= 2 && (t[0] == u'/' || t[0] == u'-')) {
            char16_t sw = t[1];
            if (sw >= u'a' && sw <= u'z') sw = (char16_t)(sw - 32);
            if (sw == u'S' || sw == u'R' || sw == u'T') {
                ustr arg;
                if (t.size() >= 3 && t[2] == u':') arg = t.substr(3);
                else if (i + 1 < toks.size()) arg = toks[++i];
                if (sw == u'S') return arg.empty() ? LP_ERR_INVALID_PARAMETER : backup_perf_locked(arg, ustr());
                if (sw == u'R') return arg.empty() ? LP_ERR_INVALID_PARAMETER : restore_perf_locked(arg, ustr());
                if (!is_valid_reg_subkey_name(arg)) return LP_ERR_INVALID_PARAMETER;
                if (!reg_key_exists(SERVICES_ROOT + arg)) return LP_ERR_FILE_NOT_FOUND;
                ustr sp = SERVICES_ROOT + arg + u"\\Performance";
                reg_set_dword(sp, u"Disable Performance Counters", 0);
                reg_set_dword(sp, u"ServiceTrusted", 1);
                return LP_ERR_SUCCESS;
            }
            continue;
        }
        if (!tt::try_vec_grow(positional, positional.size() + 1)) return LP_ERR_OUTOFMEMORY;
        positional.push_back(std::move(t));
    }
    if (positional.empty()) return LP_ERR_INVALID_PARAMETER;

    /* Standard lodctr convention: first token is argv[0] dummy, second is the INI path.
     * Fall back to positional[0] if only one token was supplied or positional[1] doesn't exist. */
    ustr ini_path;
    if (positional.size() >= 2) {
        tt::KeepErrno keep_errno;
        std::string u2 = win_to_unix_str(positional[1]);
        struct stat st;
        if (!u2.empty() && lstat(u2.c_str(), &st) == 0 && S_ISREG(st.st_mode))
            ini_path = positional[1];
        else {
            std::string u1 = win_to_unix_str(positional[0]);
            if (!u1.empty() && lstat(u1.c_str(), &st) == 0 && S_ISREG(st.st_mode))
                ini_path = positional[0];
            else
                ini_path = positional[1];
        }
    } else {
        ini_path = positional[0];
    }
    DWORD err = load_perf_ini_locked(ini_path, false);
    if (err == LP_ERR_FILE_NOT_FOUND || err == LP_ERR_PATH_NOT_FOUND)
        return LP_ERR_INVALID_PARAMETER;
    return err;
}

WINAPI DWORD tt_LoadPerfCounterTextStringsA(const char *cmd, BOOL quiet)
{
    std::string a;
    if (!probe_astr(cmd, a) || a.empty()) return LP_ERR_INVALID_PARAMETER;
    ustr w = ansi_to_u16(a);
    return tt_LoadPerfCounterTextStringsW(wc(w), quiet);
}

WINAPI DWORD tt_UnloadPerfCounterTextStringsW(const WCHAR *cmd, BOOL quiet)
{
    (void)quiet;
    ustr c;
    if (!probe_wstr(cmd, c) || c.empty()) return LP_ERR_INVALID_PARAMETER;
    auto toks = split_cmdline(c);
    std::vector<ustr> positional;
    for (const ustr &t : toks) {
        if (!t.empty() && (t[0] == u'/' || t[0] == u'-')) continue;
        positional.push_back(t);
    }
    if (positional.empty()) return LP_ERR_INVALID_PARAMETER;
    /* Standard unlodctr convention: "<dummy> <ServiceName>" (or "<ServiceName>" if single token) */
    const ustr &svc = positional.size() >= 2 ? positional[1] : positional[0];
    tt::SysvScopedLock lock(perflib_lock);
    return unload_perf_service_locked(svc);
}

WINAPI DWORD tt_UnloadPerfCounterTextStringsA(const char *cmd, BOOL quiet)
{
    std::string a;
    if (!probe_astr(cmd, a) || a.empty()) return LP_ERR_INVALID_PARAMETER;
    ustr w = ansi_to_u16(a);
    return tt_UnloadPerfCounterTextStringsW(wc(w), quiet);
}

WINAPI DWORD tt_InstallPerfDllW(const WCHAR *computer, const WCHAR *ini_file, ULONG_PTR flags)
{
    ustr comp, ini;
    if (computer) {
        if (!probe_wstr(computer, comp)) return LP_ERR_INVALID_PARAMETER;
        if (!check_local_computer(comp)) return LP_ERR_BAD_NETPATH;
    }
    if (!probe_wstr(ini_file, ini) || ini.empty()) return LP_ERR_INVALID_PARAMETER;
    if (flags & ~(LP_FLAG_DELETE_MOF_ON_EXIT | LP_FLAG_LOAD_REGISTRY_ONLY | LP_FLAG_CREATE_MOF_ONLY | LP_FLAG_DISPLAY_USER_MSGS))
        return LP_ERR_INVALID_PARAMETER;
    tt::SysvScopedLock lock(perflib_lock);
    bool dry = (flags & LP_FLAG_CREATE_MOF_ONLY) && !(flags & LP_FLAG_LOAD_REGISTRY_ONLY);
    return load_perf_ini_locked(ini, dry);
}

WINAPI DWORD tt_InstallPerfDllA(const char *computer, const char *ini_file, ULONG_PTR flags)
{
    std::string ca, ia;
    ustr cw, iw;
    if (computer) {
        if (!probe_astr(computer, ca)) return LP_ERR_INVALID_PARAMETER;
        cw = ansi_to_u16(ca);
    }
    if (!probe_astr(ini_file, ia) || ia.empty()) return LP_ERR_INVALID_PARAMETER;
    iw = ansi_to_u16(ia);
    return tt_InstallPerfDllW(computer ? wc(cw) : nullptr, wc(iw), flags);
}

WINAPI DWORD tt_BackupPerfRegistryToFileW(const WCHAR *file_name, const WCHAR *comment)
{
    ustr fn, cmt;
    if (!probe_wstr(file_name, fn) || fn.empty()) return LP_ERR_INVALID_PARAMETER;
    if (comment && !probe_wstr(comment, cmt)) return LP_ERR_INVALID_PARAMETER;
    tt::SysvScopedLock lock(perflib_lock);
    return backup_perf_locked(fn, cmt);
}

WINAPI DWORD tt_RestorePerfRegistryFromFileW(const WCHAR *file_name, const WCHAR *lang_id)
{
    ustr fn, lang;
    if (!probe_wstr(file_name, fn) || fn.empty()) return LP_ERR_INVALID_PARAMETER;
    if (lang_id && !probe_wstr(lang_id, lang)) return LP_ERR_INVALID_PARAMETER;
    tt::SysvScopedLock lock(perflib_lock);
    return restore_perf_locked(fn, lang);
}

WINAPI DWORD tt_SetServiceAsTrustedW(const WCHAR *reserved, const WCHAR *service_name)
{
    ustr res, svc;
    if (reserved) {
        if (!probe_wstr(reserved, res)) return LP_ERR_INVALID_PARAMETER;
        if (!check_local_computer(res)) return LP_ERR_BAD_NETPATH;
    }
    if (!probe_wstr(service_name, svc) || !is_valid_reg_subkey_name(svc)) return LP_ERR_INVALID_PARAMETER;
    tt::SysvScopedLock lock(perflib_lock);
    if (!reg_key_exists(SERVICES_ROOT + svc)) return LP_ERR_FILE_NOT_FOUND;
    ustr svc_perf = SERVICES_ROOT + svc + u"\\Performance";
    if (!reg_set_dword(svc_perf, u"Disable Performance Counters", 0) ||
        !reg_set_dword(svc_perf, u"ServiceTrusted", 1))
        return LP_ERR_ACCESS_DENIED;
    return LP_ERR_SUCCESS;
}

WINAPI DWORD tt_SetServiceAsTrustedA(const char *reserved, const char *service_name)
{
    std::string ra, sa;
    ustr rw, sw;
    if (reserved) {
        if (!probe_astr(reserved, ra)) return LP_ERR_INVALID_PARAMETER;
        rw = ansi_to_u16(ra);
    }
    if (!probe_astr(service_name, sa) || sa.empty()) return LP_ERR_INVALID_PARAMETER;
    sw = ansi_to_u16(sa);
    return tt_SetServiceAsTrustedW(reserved ? wc(rw) : nullptr, wc(sw));
}

WINAPI DWORD tt_UpdatePerfNameFilesW(const WCHAR *ctr_path, const WCHAR *hlp_path, WCHAR *lang_id, ULONG_PTR flags)
{
    (void)flags;
    ustr cp, hp, lang;
    if (!probe_wstr(ctr_path, cp) || cp.empty()) return LP_ERR_INVALID_PARAMETER;
    if (hlp_path && (!probe_wstr(hlp_path, hp) || hp.empty())) return LP_ERR_INVALID_PARAMETER;
    if (lang_id) {
        if (!probe_wstr(lang_id, lang)) return LP_ERR_INVALID_PARAMETER;
    }
    if (lang.empty()) lang = u"009";
    if (!is_valid_lang_id(lang)) return LP_ERR_INVALID_PARAMETER;

    std::vector<uint8_t> craw, hraw;
    DWORD err = 0;
    if (!read_file_safe(win_to_unix_str(cp), craw, err)) return err;
    if (hlp_path && !read_file_safe(win_to_unix_str(hp), hraw, err)) return err;

    auto ctrs = parse_name_dat(craw);
    std::vector<std::pair<DWORD, ustr>> hlps;
    if (hlp_path) hlps = parse_name_dat(hraw);

    tt::SysvScopedLock lock(perflib_lock);
    ustr lang_key = PERFLIB_ROOT + u"\\" + to_upper_u16(lang);
    DWORD max_ctr = 0, max_hlp = 0;
    ensure_perflib_counters(max_ctr, max_hlp);
    for (const auto &p : ctrs) if (p.first > max_ctr) max_ctr = p.first;
    for (const auto &p : hlps) if (p.first > max_hlp) max_hlp = p.first;

    if (!reg_set_perf_pairs(lang_key, u"Counter", ctrs)) return LP_ERR_ACCESS_DENIED;
    if (hlp_path && !reg_set_perf_pairs(lang_key, u"Help", hlps)) return LP_ERR_ACCESS_DENIED;
    reg_set_dword(PERFLIB_ROOT, u"Last Counter", max_ctr);
    if (hlp_path) reg_set_dword(PERFLIB_ROOT, u"Last Help", max_hlp);
    return LP_ERR_SUCCESS;
}

WINAPI DWORD tt_UpdatePerfNameFilesA(const char *ctr_path, const char *hlp_path, char *lang_id, ULONG_PTR flags)
{
    std::string ca, ha, la;
    if (!probe_astr(ctr_path, ca) || ca.empty()) return LP_ERR_INVALID_PARAMETER;
    ustr hw, lw;
    if (hlp_path) {
        if (!probe_astr(hlp_path, ha) || ha.empty()) return LP_ERR_INVALID_PARAMETER;
        hw = ansi_to_u16(ha);
    }
    if (lang_id) {
        if (!probe_astr(lang_id, la)) return LP_ERR_INVALID_PARAMETER;
        lw = ansi_to_u16(la);
    }
    ustr cw = ansi_to_u16(ca);
    return tt_UpdatePerfNameFilesW(wc(cw), hlp_path ? wc(hw) : nullptr, lang_id ? (WCHAR *)lw.c_str() : nullptr, flags);
}

WINAPI DWORD tt_LoadMofFromInstalledServiceW(const WCHAR *service_name, const WCHAR *mof_file, ULONG_PTR flags)
{
    (void)flags;
    ustr svc, mof;
    if (!probe_wstr(service_name, svc) || !is_valid_reg_subkey_name(svc)) return LP_ERR_INVALID_PARAMETER;
    if (!probe_wstr(mof_file, mof) || mof.empty()) return LP_ERR_INVALID_PARAMETER;

    std::string mof_unix = win_to_unix_str(mof);
    std::vector<uint8_t> raw;
    DWORD err = 0;
    if (!read_file_safe(mof_unix, raw, err)) return err;

    tt::SysvScopedLock lock(perflib_lock);
    if (!reg_key_exists(SERVICES_ROOT + svc)) return LP_ERR_FILE_NOT_FOUND;
    ustr svc_perf = SERVICES_ROOT + svc + u"\\Performance";
    if (!reg_set_sz(svc_perf, u"MofFile", mof)) return LP_ERR_ACCESS_DENIED;
    return LP_ERR_SUCCESS;
}

WINAPI DWORD tt_LoadMofFromInstalledServiceA(const char *service_name, const char *mof_file, ULONG_PTR flags)
{
    std::string sa, ma;
    if (!probe_astr(service_name, sa) || sa.empty()) return LP_ERR_INVALID_PARAMETER;
    if (!probe_astr(mof_file, ma) || ma.empty()) return LP_ERR_INVALID_PARAMETER;
    ustr sw = ansi_to_u16(sa), mw = ansi_to_u16(ma);
    return tt_LoadMofFromInstalledServiceW(wc(sw), wc(mw), flags);
}

} // namespace

TT_EXPORTS("loadperf", loadperf,
    TT_X(LoadPerfCounterTextStringsA), TT_X(LoadPerfCounterTextStringsW),
    TT_X(UnloadPerfCounterTextStringsA), TT_X(UnloadPerfCounterTextStringsW),
    TT_X(InstallPerfDllA), TT_X(InstallPerfDllW),
    TT_X(BackupPerfRegistryToFileW), TT_X(RestorePerfRegistryFromFileW),
    TT_X(SetServiceAsTrustedA), TT_X(SetServiceAsTrustedW),
    TT_X(UpdatePerfNameFilesA), TT_X(UpdatePerfNameFilesW),
    TT_X(LoadMofFromInstalledServiceA), TT_X(LoadMofFromInstalledServiceW))
