/*
 * ntdll/kernel32 Wine APIs implemented for real on Titania:
 *   Public Wine APIs (exported to all callers and listed in ntdll/kernel32 PE EATs):
 *     ntdll:    wine_get_version, wine_get_build_id, wine_get_host_version,
 *               wine_nt_to_unix_file_name, wine_unix_to_nt_file_name
 *     kernel32: wine_get_unix_file_name, wine_get_dos_file_name
 *   Internal Proton/Wine plumbing (intentionally exported globally in ntdll.dll EAT, matching Proton;
 *   only opengl32 wglWine* helpers are caller-gated):
 *     __wine_get_unix_env / __wine_set_unix_env   the Linux process environment (not the Windows one)
 *     __wine_dbg_ftrace                            markers into the kernel's ftrace buffer (Proton's
 *                                                  frame tracing; WINE_FTRACE_FILE overrides the file)
 * and Windows functions Proton's components import that Titania lacked:
 *   RtlUTF8ToUnicodeN / RtlUnicodeToUTF8N        with Windows' replacement and status rules
 *   NtQueryInformationToken, NtOpenProcess
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "nt_internal.h"
#include "proclist.h"
#include "util/handle_rights.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_name.h"
#include "util/sysv_lock.h"
#include "util/traced.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <string.h>
#include <unistd.h>
#include <memory>
#include <new>
#include <string>
#include <strings.h>

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_SOME_NOT_MAPPED = 0x00000107, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_INVALID_PARAMETER_4 = (NTSTATUS)0xC00000F2, ST_VARIABLE_NOT_FOUND = (NTSTATUS)0xC0000100,
    ST_OBJECT_NAME_INVALID = (NTSTATUS)0xC0000033, ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS)0xC0000034, ST_OBJECT_PATH_NOT_FOUND = (NTSTATUS)0xC000003A,
    ST_NO_SUCH_FILE = (NTSTATUS)0xC000000F, ST_INVALID_HANDLE = (NTSTATUS)0xC0000008, ST_INVALID_CID = (NTSTATUS)0xC000000B,
    ST_ACCESS_DENIED = (NTSTATUS)0xC0000022, ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024, ST_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004,
    ST_INVALID_INFO_CLASS = (NTSTATUS)0xC0000003, ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_NO_TOKEN = (NTSTATUS)0xC000007C;

struct OBJECT_ATTRIBUTES_ { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SD, *SQOS; };
struct CLIENT_ID_ { HANDLE UniqueProcess, UniqueThread; };

#define PNT_API(F, dll, name) ({ static void *pnt_slot_ = nullptr; (F)tt_cached_builtin(&pnt_slot_, "" dll, "" name); })
using tt::KeepLastError;

/* ---- UTF-8 with Windows' exact rules (matching kernel32 utf8_decode / Win11 RtlUTF8ToUnicodeN) ---- */
size_t utf8_decode(const unsigned char *s, size_t n, size_t *i, bool *bad)
{
    unsigned char ch = s[(*i)++];
    if (ch < 0x80) return ch;
    int len; unsigned res;
    if (ch >= 0xC2 && ch <= 0xDF) { len = 1; res = ch & 0x1F; }
    else if (ch >= 0xE0 && ch <= 0xEF) { len = 2; res = ch & 0x0F; }
    else if (ch >= 0xF0 && ch <= 0xF4) { len = 3; res = ch & 0x07; }
    else { *bad = true; return 0xFFFD; }
    size_t j = *i;
    unsigned c = 0;
    auto next = [&]() { return j < n && (c = s[j] ^ 0x80u) < 0x40; };
    switch (len) {
    case 3:
        if (!next()) break;
        res = (res << 6) | c; j++;
        if (res < 0x10) break;                         /* overlong (consumes lead + 1st cont) */
        [[fallthrough]];
    case 2:
        if (!next()) break;
        res = (res << 6) | c;
        if (res >= (0x110000u >> 6)) break;            /* > U+10FFFF: byte starts anew */
        j++;
        if (res < 0x20) break;                         /* overlong */
        if (res >= (0xD800u >> 6) && res <= (0xDFFFu >> 6)) break;   /* encoded surrogate */
        [[fallthrough]];
    case 1:
        if (!next()) break;
        res = (res << 6) | c; j++;
        if (res < 0x80) break;                         /* overlong */
        *i = j;
        return res;
    }
    *i = j;
    *bad = true;
    return 0xFFFD;
}

NTSTATUS utf8_to_utf16(WCHAR *dst, ULONG dst_bytes, ULONG *res, const char *src, ULONG srclen)
{
    if (!src) return ST_INVALID_PARAMETER_4;
    if (!res) return ST_INVALID_PARAMETER;
    const unsigned char *s = (const unsigned char *)src;
    size_t i = 0, out = 0, cap = dst ? dst_bytes / 2 : (size_t)-1;
    bool bad = false, small = false;
    while (i < srclen) {
        size_t before = i;
        bool b = false;
        size_t cp = utf8_decode(s, srclen, &i, &b);
        size_t units = cp >= 0x10000 ? 2 : 1;
        if (out + units > cap) {
            /* Win11 writes the high surrogate if 1 WCHAR fits before returning STATUS_BUFFER_TOO_SMALL */
            if (dst && units == 2 && out < cap)
                dst[out++] = (WCHAR)(0xD800 + ((cp - 0x10000) >> 10));
            small = true;
            i = before;
            break;
        }
        if (b) bad = true;
        if (dst) {
            if (units == 2) { dst[out] = (WCHAR)(0xD800 + ((cp - 0x10000) >> 10)); dst[out + 1] = (WCHAR)(0xDC00 + ((cp - 0x10000) & 0x3FF)); }
            else dst[out] = (WCHAR)cp;
        }
        out += units;
    }
    *res = (ULONG)(out * 2);
    return small ? ST_BUFFER_TOO_SMALL : bad ? ST_SOME_NOT_MAPPED : ST_SUCCESS;
}
NTSTATUS utf16_to_utf8(char *dst, ULONG dstlen, ULONG *res, const WCHAR *src, ULONG src_bytes)
{
    if (!src) return ST_INVALID_PARAMETER_4;
    if (!res) return ST_INVALID_PARAMETER;
    if (dst && (src_bytes & 1)) return (NTSTATUS)0xC00000F3; /* STATUS_INVALID_PARAMETER_5 */
    size_t n = src_bytes / 2, out = 0, cap = dst ? dstlen : (size_t)-1;
    bool bad = false, small = false;
    for (size_t i = 0; i < n; i++) {
        unsigned cp = src[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < n && src[i + 1] >= 0xDC00 && src[i + 1] <= 0xDFFF) { cp = 0x10000 + ((cp - 0xD800) << 10) + (src[i + 1] - 0xDC00); i++; }
        else if (cp >= 0xD800 && cp <= 0xDFFF) { cp = 0xFFFD; bad = true; }
        unsigned char b[4]; size_t k;
        if (cp < 0x80) { b[0] = (unsigned char)cp; k = 1; }
        else if (cp < 0x800) { b[0] = (unsigned char)(0xC0 | cp >> 6); b[1] = (unsigned char)(0x80 | (cp & 0x3F)); k = 2; }
        else if (cp < 0x10000) { b[0] = (unsigned char)(0xE0 | cp >> 12); b[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F)); b[2] = (unsigned char)(0x80 | (cp & 0x3F)); k = 3; }
        else { b[0] = (unsigned char)(0xF0 | cp >> 18); b[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F)); b[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F)); b[3] = (unsigned char)(0x80 | (cp & 0x3F)); k = 4; }
        if (out + k > cap) { small = true; if (cp >= 0x10000 && cp != 0xFFFD) i--; break; }
        if (dst) memcpy(dst + out, b, k);
        out += k;
    }
    *res = (ULONG)out;
    return small ? ST_BUFFER_TOO_SMALL : bad ? ST_SOME_NOT_MAPPED : ST_SUCCESS;
}

bool try_narrow(const WCHAR *w, size_t n, std::string &out)
{
    size_t cap = 0, src_bytes = 0;
    if (!tt::checked_mul(n, (size_t)2u, &src_bytes) || src_bytes > UINT32_MAX ||
        !tt::checked_mul(n, (size_t)3u, &cap) || !tt::checked_add(cap, (size_t)1u, &cap) ||
        cap > UINT32_MAX || !tt::try_str_reset_resize(out, cap))
        return false;
    ULONG r = 0;
    utf16_to_utf8(out.data(), (ULONG)out.size(), &r, w, (ULONG)src_bytes);
    out.resize(r);
    return true;
}

std::string narrow(const WCHAR *w, size_t n)
{
    std::string s;
    if (!try_narrow(w, n, s)) return {};
    return s;
}

/* An NT path ("\??\C:\x", "\DosDevices\C:\x", "\\?\C:\x" or a DOS path) -> Linux path, checking it the way
 * Wine's nt_to_unix_file_name does: a missing parent is STATUS_OBJECT_PATH_NOT_FOUND; a missing last
 * component is STATUS_OBJECT_NAME_NOT_FOUND for FILE_OPEN/FILE_OVERWRITE and STATUS_NO_SUCH_FILE ("can
 * be created", the path is returned) otherwise. */
NTSTATUS nt_to_unix(const std::string &nt_in, UINT disposition, std::string &out)
{
    std::string p = nt_in;
    bool had_nt = false;
    for (int depth = 0; depth < 32; depth++) {
        bool stripped = false;
        for (const char *pre : { "\\??\\", "\\\\?\\", "\\DosDevices\\", "\\GLOBAL??\\" })
            if (!strncasecmp(p.c_str(), pre, strlen(pre))) { p = p.substr(strlen(pre)); stripped = true; break; }
        if (!stripped) break;
        had_nt = true;
        if (!strncasecmp(p.c_str(), "GLOBALROOT\\", 11) || !strncasecmp(p.c_str(), "GLOBALROOT/", 11)) {
            p = std::string("\\") + p.substr(11);
            had_nt = false;
            continue;
        }
        break;
    }
    bool is_unix = had_nt && !strncasecmp(p.c_str(), "unix", 4) && (p.size() == 4 || p[4] == '\\' || p[4] == '/');
    if (!is_unix && (p.size() < 2 || p[1] != ':' || !isalpha((unsigned char)p[0])))
        return ST_OBJECT_NAME_INVALID;   /* drive or \??\unix paths only */
    if (p.find('*') != std::string::npos || p.find('?') != std::string::npos) return ST_OBJECT_NAME_INVALID;
    /* Preserve verbatim \\?\ semantics for NT/\\?\ paths so trailing dots/spaces (e.g. R.E.M.) are not stripped */
    if (had_nt) p = std::string("\\\\?\\") + p;
    char *u = tt_win_to_unix(p.c_str());
    if (!u) return ST_OBJECT_PATH_NOT_FOUND;
    out = u;
    free(u);
    while (out.size() > 1 && out.back() == '/') out.pop_back();
    struct stat st;
    if (!stat(out.c_str(), &st)) return ST_SUCCESS;
    size_t sl = out.find_last_of('/');
    std::string parent = sl == std::string::npos || sl == 0 ? "/" : out.substr(0, sl);
    if (stat(parent.c_str(), &st) || !S_ISDIR(st.st_mode)) return ST_OBJECT_PATH_NOT_FOUND;
    return disposition == 1 /* FILE_OPEN */ || disposition == 4 /* FILE_OVERWRITE */ ? ST_OBJECT_NAME_NOT_FOUND : ST_NO_SUCH_FILE;
}

} // namespace

/* Host Linux path -> Windows path that re-opens the exact same file (KL-28/KL-29):
 * uses Sysnative on i386 when C:\windows\system32 would redirect to SysWOW64, and \\?\ when
 * plain DOS normalization would strip trailing dots/spaces (e.g. "R.E.M."). */
static std::string host_to_win_u8(const std::string &host, bool nt_form)
{
    std::string p;
    if (!tt::try_str_reserve(p, host.size())) return {};
    p = host;
    if (p.empty() || p[0] != '/') {
        char *cwd = getcwd(nullptr, 0);
        if (!cwd) return {};
        size_t clen = strlen(cwd), need = 0;
        std::string joined;
        if (!tt::checked_add(clen, (size_t)1u, &need) ||
            !tt::checked_add(need, p.size(), &need) ||
            !tt::try_str_reserve(joined, need)) {
            free(cwd);
            return {};
        }
        joined.assign(cwd, clen);
        joined.push_back('/');
        joined.append(p);
        free(cwd);
        p = std::move(joined);
    }
    char *w = tt_unix_to_win(p.c_str());
    if (!w) return {};
    size_t wlen = strlen(w);
    std::string plain;
    if (!tt::try_str_reserve(plain, wlen)) { free(w); return {}; }
    plain.assign(w, wlen);
    free(w);
    auto leads_back = [&](const std::string &cand) -> bool {
        char *back = tt_win_to_unix(cand.c_str());
        bool same = back && tt_host_same_file(back, p);
        free(back);
        return same;
    };
    auto make_prefixed = [](const char *pfx, size_t pfx_len, const std::string &s, std::string &out) -> bool {
        size_t need = 0;
        if (!tt::checked_add(pfx_len, s.size(), &need) || !tt::try_str_reserve(out, need)) return false;
        out.assign(pfx, pfx_len);
        out.append(s);
        return true;
    };
    /* On i386, C:\windows\system32 redirects to SysWOW64 unless addressed via Sysnative (exempt dirs stay). */
    if (!TT_64 && plain.size() >= 19 &&
        !strncasecmp(plain.c_str() + 1, ":\\windows\\system32", 18) &&
        (plain.size() == 19 || plain[19] == '\\')) {
        std::string sysnat, v_sysnat;
        size_t sn_need = 0;
        if (!tt::checked_add((size_t)20u, plain.size() - 19u, &sn_need) ||
            !tt::try_str_reserve(sysnat, sn_need))
            return {};
        sysnat.assign(plain, 0, 11);
        sysnat.append("Sysnative", 9);
        sysnat.append(plain, 19, std::string::npos);
        if (!leads_back(plain) && (leads_back(sysnat) || (make_prefixed("\\\\?\\", 4, sysnat, v_sysnat) && leads_back(v_sysnat))))
            plain = std::move(sysnat);
    }
    if (nt_form) {
        std::string nt;
        if (!make_prefixed("\\??\\", 4, plain, nt)) return {};
        return nt;
    }
    if (leads_back(plain)) return plain;
    std::string verb;
    if (!make_prefixed("\\\\?\\", 4, plain, verb)) return {};
    if (leads_back(verb)) return verb;
    /* Fallback when parent directory does not yet exist: use \\?\ if any segment ends in '.' or ' ' */
    for (size_t i = 0; i < plain.size(); i++) {
        if ((plain[i] == '.' || plain[i] == ' ') && (i + 1 == plain.size() || plain[i + 1] == '\\'))
            return verb;
    }
    return plain;
}
std::string tt_host_to_dos_path(const std::string &host) { return host_to_win_u8(host, false); }
std::string tt_host_to_nt_path(const std::string &host) { return host_to_win_u8(host, true); }

/* SysV helpers for unixlib.cpp (the Wine unix-library host functions) */
NTSTATUS tt_utf8_to_utf16_n(WCHAR *d, ULONG db, ULONG *r, const char *s, ULONG sl) { return utf8_to_utf16(d, db, r, s, sl); }
NTSTATUS tt_utf16_to_utf8_n(char *d, ULONG dl, ULONG *r, const WCHAR *s, ULONG sb) { return utf16_to_utf8(d, dl, r, s, sb); }
NTSTATUS tt_nt_to_unix_path(const WCHAR *nt, UINT disposition, std::string &out) { size_t n = 0; while (nt && nt[n]) n++; return nt ? nt_to_unix(narrow(nt, n), disposition, out) : ST_INVALID_PARAMETER; }

/* ================================================================== Proton's ntdll exports */

pthread_mutex_t tt_unix_env_lock = PTHREAD_MUTEX_INITIALIZER;   /* Titania's writers of the Linux environment after start */
static WINAPI NTSTATUS tt___wine_get_unix_env(const char *name, char *val, unsigned int len)
{
    if (!name || !val) return ST_INVALID_PARAMETER;
    std::string key, out;
    bool oom = false;
    if (!tt_peek_guest_astr(name, key, false, &oom))
        return oom ? ST_NO_MEMORY : (NTSTATUS)0xC0000005;
    bool found = false;
    {
        tt::SysvScopedLock l(tt_unix_env_lock);
        const char *s = getenv(key.c_str());
        if (s) {
            found = true;
            size_t slen = strlen(s);
            if (!tt::try_str_reserve(out, slen)) {
                oom = true;
            } else {
                out.assign(s, slen);
            }
        }
    }
    if (oom) return ST_NO_MEMORY;
    if (!found) return ST_VARIABLE_NOT_FOUND;
    size_t n = out.size() + 1;
    if (n > len) return ST_BUFFER_TOO_SMALL;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(val, n, &pst)) return pst;
    if (!tt_probe_poke_copy(val, out.c_str(), n)) return (NTSTATUS)0xC0000005;
    return ST_SUCCESS;
}
/* Copy-on-write environ updates under tt_unix_env_lock: never mutate or free a previously published
 * environ[] array in place so concurrent unlocked getenv() readers (Mesa, DXVK, libc, hbroker) never
 * observe torn shifts, skipped entries, or UAF on any glibc version (H9H-2). */
static bool env_set_locked(const char *name, const char *val)
{
    size_t n = 0, nl = strlen(name), vl = strlen(val);
    char **cur = environ;
    while (cur && cur[n]) n++;
    char *kv = (char *)malloc(nl + vl + 2);
    if (!kv) return false;
    memcpy(kv, name, nl); kv[nl] = '='; memcpy(kv + nl + 1, val, vl + 1);
    size_t kept = 0;
    for (size_t i = 0; i < n; i++)
        if (strncmp(cur[i], name, nl) || cur[i][nl] != '=') kept++;
    char **nv = (char **)malloc((kept + 2) * sizeof *nv);
    if (!nv) { free(kv); return false; }
    size_t w = 0;
    bool placed = false;
    for (size_t i = 0; i < n; i++) {
        if (!strncmp(cur[i], name, nl) && cur[i][nl] == '=') {
            if (!placed) { nv[w++] = kv; placed = true; }
        } else {
            nv[w++] = cur[i];
        }
    }
    if (!placed) nv[w++] = kv;
    nv[w] = nullptr;
    __atomic_store_n(&environ, nv, __ATOMIC_RELEASE);
    return true;
}
static void env_unset_locked(const char *name)
{
    size_t nl = strlen(name);
    char **cur = environ;
    if (!cur) return;
    size_t n = 0, found = 0;
    while (cur[n]) {
        if (!strncmp(cur[n], name, nl) && cur[n][nl] == '=') found++;
        n++;
    }
    if (!found) return;
    char **nv = (char **)malloc((n - found + 1) * sizeof *nv);
    if (!nv) return;
    size_t w = 0;
    for (size_t i = 0; i < n; i++)
        if (strncmp(cur[i], name, nl) || cur[i][nl] != '=') nv[w++] = cur[i];
    nv[w] = nullptr;
    __atomic_store_n(&environ, nv, __ATOMIC_RELEASE);
}
/* Thread-safe host environment unsetter shared across post-start callers (H9H-2). */
void tt_unix_env_unset(const char *name)
{
    if (!name || !*name || strchr(name, '=')) return;
    tt::SysvScopedLock l(tt_unix_env_lock);
    env_unset_locked(name);
}
/* Thread-safe host environment setter shared with anticheat.cpp. */
void tt_unix_env_set(const char *name, const char *val)
{
    if (!name || !*name || !val) return;
    tt::SysvScopedLock l(tt_unix_env_lock);
    const char *cur = getenv(name);
    if (cur && !strcmp(cur, val)) return;
    env_set_locked(name, val);
}
/* Set name=val (and optional marker=marker_val) only when name is unset, serialized on tt_unix_env_lock. */
bool tt_unix_env_set_default(const char *name, const char *val, const char *marker, const char *marker_val)
{
    if (!name || !*name || !val) return false;
    tt::SysvScopedLock l(tt_unix_env_lock);
    if (getenv(name)) return false;
    if (!env_set_locked(name, val)) return false;
    if (marker && *marker && marker_val) env_set_locked(marker, marker_val);
    return true;
}
static WINAPI NTSTATUS tt___wine_set_unix_env(const char *name, const char *val)
{
    if (!name) return ST_INVALID_PARAMETER;
    std::string key;
    bool oom = false;
    if (!tt_peek_guest_astr(name, key, false, &oom))
        return oom ? ST_NO_MEMORY : (NTSTATUS)0xC0000005;
    if (key.empty() || key.find('=') != std::string::npos) return ST_INVALID_PARAMETER;
    /* Titania's own knobs (TITANIA_TEST_HOOKS, TITANIA_TEST_*, TITANIA_STRICT, ...) are read from the host
     * environment with getenv and inherited by child processes: a program must not switch them on or off.
     * Proton's components only set their own variables (DXVK_*, VKD3D_*, ...). */
    if (!strncasecmp(key.c_str(), "TITANIA_", 8)) return ST_ACCESS_DENIED;
    std::string sval;
    if (val) {
        if (!tt_peek_guest_astr(val, sval, false, &oom))
            return oom ? ST_NO_MEMORY : (NTSTATUS)0xC0000005;
    }
    tt::SysvScopedLock l(tt_unix_env_lock);
    if (!val) env_unset_locked(key.c_str());
    else if (!env_set_locked(key.c_str(), sval.c_str())) return ST_NO_MEMORY;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_wine_nt_to_unix_file_name(const OBJECT_ATTRIBUTES_ *attr, char *name, ULONG *size, UINT disposition)
{
    KeepLastError keep;
    if (!attr || !size) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(size, sizeof(ULONG), &pst)) return pst;
    ULONG cap = 0;
    if (!tt_probe_peek_copy(&cap, size, sizeof cap)) return (NTSTATUS)0xC0000005;
    OBJECT_ATTRIBUTES_ oa = {};
    if (!tt_probe_read_val(attr, &oa, &pst)) return pst;
    if (!oa.ObjectName) return ST_INVALID_PARAMETER;
    UNICODE_STRING us = {};
    if (!tt_probe_read_val(oa.ObjectName, &us, &pst)) return pst;
    if (!us.Buffer) return ST_INVALID_PARAMETER;
    USHORT ulen = us.Length;
    if (ulen && !tt_probe_read_range(us.Buffer, ulen, &pst)) return pst;
    std::u16string wbuf;
    if (!tt::try_str_reset_resize(wbuf, ulen / 2)) return ST_NO_MEMORY;
    if (ulen >= 2 && !tt_peek_copy(wbuf.data(), us.Buffer, (size_t)(ulen & ~1u))) return (NTSTATUS)0xC0000005;
    std::string nt;
    if (!try_narrow((const WCHAR *)wbuf.data(), wbuf.size(), nt)) return ST_NO_MEMORY;
    if (oa.RootDirectory) {                                      /* relative to a directory handle */
        auto join_prefix = [&](std::string &prefix, bool need_sep) -> bool {
            size_t total = 0;
            if (!tt::checked_add(prefix.size(), (size_t)(need_sep ? 1u : 0u), &total) ||
                !tt::checked_add(total, nt.size(), &total) ||
                !tt::try_str_reserve(prefix, total))
                return false;
            if (need_sep) prefix.push_back('\\');
            prefix.append(nt);
            nt.swap(prefix);
            return true;
        };
        std::u16string dpath;
        if (tt_nt_dir_path(oa.RootDirectory, dpath)) {
            if (nt.empty()) return ST_OBJECT_TYPE_MISMATCH;
            if (nt[0] == '\\') return (NTSTATUS)0xC000003B; /* STATUS_OBJECT_PATH_SYNTAX_BAD */
            std::string dp;
            if (!try_narrow((const WCHAR *)dpath.data(), dpath.size(), dp)) return ST_NO_MEMORY;
            if (!join_prefix(dp, dp != "\\")) return ST_NO_MEMORY;
        } else {
            auto get_final = PNT_API(DWORD (WINAPI *)(HANDLE, WCHAR *, DWORD, DWORD), "kernel32", "GetFinalPathNameByHandleW");
            WCHAR dir_s[512];
            DWORD n = get_final(oa.RootDirectory, dir_s, 512, 0);
            if (!n) return ST_INVALID_HANDLE;
            std::string dir_u8;
            if (n < 512) {
                if (!try_narrow(dir_s, n, dir_u8)) return ST_NO_MEMORY;
            } else {
                std::unique_ptr<WCHAR[]> dyn;
                DWORD cap = n;
                for (;;) {
                    size_t alloc_cch = 0;
                    if (!tt::checked_add((size_t)cap, (size_t)1u, &alloc_cch)) return ST_NO_MEMORY;
                    dyn.reset(new (std::nothrow) WCHAR[alloc_cch]);
                    if (!dyn) return ST_NO_MEMORY;
                    n = get_final(oa.RootDirectory, dyn.get(), cap, 0);
                    if (!n) return ST_INVALID_HANDLE;
                    if (n < cap) break;
                    if (n > cap) cap = n;
                    else if (!tt::checked_add(cap, (DWORD)1u, &cap)) return ST_NO_MEMORY;
                }
                if (!try_narrow(dyn.get(), n, dir_u8)) return ST_NO_MEMORY;
            }
            if (!join_prefix(dir_u8, true)) return ST_NO_MEMORY;
        }
    }
    std::string out;
    NTSTATUS st = nt_to_unix(nt, disposition, out);
    if (st && st != ST_NO_SUCH_FILE) return st;
    if (out.size() >= UINT32_MAX) return ST_NO_MEMORY;
    ULONG need = (ULONG)out.size() + 1;
    if (name && cap >= need) {
        if (!tt_probe_write_range(name, need, &pst)) return pst;
        if (!tt_probe_poke_copy(name, out.c_str(), need)) return (NTSTATUS)0xC0000005;
    } else st = ST_BUFFER_TOO_SMALL;
    if (!tt_probe_poke_copy(size, &need, sizeof need)) return (NTSTATUS)0xC0000005;
    return st;
}
NTSTATUS tt_wine_nt_to_unix_file_name_unix(const void *attr, char *name, ULONG *size, UINT disposition)
{
    return tt_wine_nt_to_unix_file_name((const OBJECT_ATTRIBUTES_ *)attr, name, size, disposition);
}
NTSTATUS tt_wine_get_unix_env_unix(const char *name, char *val, unsigned int len)
{
    return tt___wine_get_unix_env(name, val, len);
}
NTSTATUS tt_wine_set_unix_env_unix(const char *name, const char *val)
{
    return tt___wine_set_unix_env(name, val);
}
static WINAPI NTSTATUS tt_wine_unix_to_nt_file_name(const char *name, WCHAR *buffer, DWORD *size)
{
    if (!name || !size) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(size, sizeof(DWORD), &pst)) return pst;
    std::string p;
    for (size_t i = 0; i < 32768; i++) {
        uint8_t ch = 0;
        if (!tt_peek_u8((const uint8_t *)name + i, &ch)) return (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
        if (!ch) break;
        p.push_back((char)ch);
    }
    if (p.empty()) return ST_INVALID_PARAMETER;
    std::string nt = tt_host_to_nt_path(p);
    if (nt.empty()) return ST_OBJECT_PATH_NOT_FOUND;
    ULONG bytes = 0;
    utf8_to_utf16(nullptr, 0, &bytes, nt.c_str(), (ULONG)nt.size());
    size_t len_wchars = bytes / 2;
    size_t need = len_wchars + 1; /* in WCHARs including NUL terminator */
    DWORD cap = 0;
    memcpy(&cap, size, sizeof(cap));
    if (buffer && cap > 0) {
        size_t check_wchars = cap < need ? (size_t)cap : need;
        if (!tt_probe_write_range(buffer, check_wchars * sizeof(WCHAR), &pst)) return pst;
    }
    if (!buffer || cap < need) {
        DWORD out_need = (DWORD)need;
        memcpy(size, &out_need, sizeof(out_need));
        return ST_BUFFER_TOO_SMALL;
    }
    ULONG written = 0;
    utf8_to_utf16(buffer, (ULONG)(len_wchars * 2), &written, nt.c_str(), (ULONG)nt.size());
    buffer[written / 2] = 0;
    DWORD out_need = (DWORD)(written / 2 + 1);
    memcpy(size, &out_need, sizeof(out_need));
    return ST_SUCCESS;
}
/* Proton's frame tracing: "str (begin_ctx=N)" / "(end_ctx=N)" into the ftrace marker; returns the context */
static WINAPI unsigned int tt___wine_dbg_ftrace(char *str, unsigned int size, unsigned int ctx)
{
    static unsigned int counter;
    static int fd = -1;
    if (!str) return ~0u;
    NTSTATUS pst = 0;
    if (size && !tt_probe_read_range(str, size, &pst)) return ~0u;
    char tag[64];
    int tl = 0;
    if (ctx == ~0u) tl = 0;
    else if (ctx) tl = snprintf(tag, sizeof tag, " (end_ctx=%u)", ctx);
    else { ctx = __atomic_add_fetch(&counter, 1, __ATOMIC_SEQ_CST); tl = snprintf(tag, sizeof tag, " (begin_ctx=%u)", ctx); }
    if (tl > 0 && size < (unsigned)tl) return ~0u;
    size_t len = strnlen(str, size);
    if (tl > 0) {
        if (len + (size_t)tl > size) len = size - (size_t)tl;
        if (!tt_probe_write_range(str + len, (size_t)tl, &pst)) return ~0u;
        memcpy(str + len, tag, (size_t)tl);
        len += (size_t)tl;
    }
    int f = __atomic_load_n(&fd, __ATOMIC_ACQUIRE);
    if (f == -1) {
        const char *fn = getenv("WINE_FTRACE_FILE");
        int nf;
        do { nf = open(fn ? fn : "/sys/kernel/tracing/trace_marker", O_WRONLY | O_CLOEXEC); } while (nf < 0 && errno == EINTR);
        int expected = -1;
        if (nf < 0) nf = -2;
        if (!__atomic_compare_exchange_n(&fd, &expected, nf, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) && nf >= 0) close(nf);
        f = __atomic_load_n(&fd, __ATOMIC_ACQUIRE);
    }
    if (f >= 0) { ssize_t w; do { w = write(f, str, len); } while (w < 0 && errno == EINTR); (void)w; }
    return ctx;
}
unsigned int tt_wine_dbg_ftrace_unix(char *str, unsigned int size, unsigned int ctx)
{
    return tt___wine_dbg_ftrace(str, size, ctx);
}

/* ================================================================== kernel32's Wine path helpers */

/* Both are cdecl, as in Wine (kernel32.spec "cdecl"): on x86 the caller pops the argument. As stdcall they popped it
 * too, so every caller's esp moved by 4: EOS Easy Anti-Cheat's 32-bit bootstrapper then entered the anti-cheat
 * module 4 bytes off its usual alignment, and glibc's fork (built for x86-64-v3, an aligned vmovdqa to the stack)
 * crashed in the child it starts the game with (BattleBit Remastered, "fatal signal 11 in host code"). */
/* a DOS path (relative allowed) -> Linux path in HeapAlloc memory; NULL if its directory is missing */
static CDECL char *tt_wine_get_unix_file_name(const WCHAR *dos)
{
    if (!dos) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string wdos;
    for (size_t i = 0; i < 32768; i++) {
        uint16_t ch = 0;
        if (!tt_peek_u16(dos + i, &ch)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return nullptr; }
        if (!ch) break;
        wdos.push_back((char16_t)ch);
    }
    std::string dos_u8;
    if (wdos.size() >= 4 && wdos[0] == u'\\' && wdos[1] == u'\\' && wdos[2] == u'?' && wdos[3] == u'\\') {
        if (!try_narrow((const WCHAR *)wdos.c_str(), wdos.size(), dos_u8)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
    } else {
        auto get_full = PNT_API(DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **), "kernel32", "GetFullPathNameW");
        WCHAR full_s[512];
        DWORD n = get_full((const WCHAR *)wdos.c_str(), 512, full_s, nullptr);
        if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
        if (n < 512) {
            if (!try_narrow(full_s, n, dos_u8)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        } else {
            std::unique_ptr<WCHAR[]> dyn;
            DWORD cap = n;
            for (;;) {
                size_t alloc_cch = 0;
                if (!tt::checked_add((size_t)cap, (size_t)1u, &alloc_cch)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                dyn.reset(new (std::nothrow) WCHAR[alloc_cch]);
                if (!dyn) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
                n = get_full((const WCHAR *)wdos.c_str(), cap, dyn.get(), nullptr);
                if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
                if (n < cap) break;
                if (n > cap) cap = n;
                else if (!tt::checked_add(cap, (DWORD)1u, &cap)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
            }
            if (!try_narrow(dyn.get(), n, dos_u8)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        }
    }
    std::string out;
    NTSTATUS st = nt_to_unix(dos_u8, 3 /* FILE_OPEN_IF */, out);
    if (st && st != ST_NO_SUCH_FILE) { tt_set_last_error(st == ST_OBJECT_PATH_NOT_FOUND ? ERROR_PATH_NOT_FOUND : 123 /* ERROR_INVALID_NAME */); return nullptr; }
    char *r = (char *)tt_heap_alloc(out.size() + 1, false);
    if (r) memcpy(r, out.c_str(), out.size() + 1);
    return r;
}
/* a Linux path (relative to the working directory allowed) -> DOS path in HeapAlloc memory */
static CDECL WCHAR *tt_wine_get_dos_file_name(const char *unix_name)
{
    if (!unix_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string p;
    bool oom = false;
    if (!tt_peek_guest_astr(unix_name, p, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return nullptr;
    }
    if (p.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string dos = tt_host_to_dos_path(p);
    if (dos.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return nullptr; }
    if (dos.size() > (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    int n = tt_utf8_to_utf16(dos.c_str(), -1, nullptr, 0);
    WCHAR *r = n > 0 ? (WCHAR *)tt_heap_alloc((size_t)n * 2, false) : nullptr;
    if (r) tt_utf8_to_utf16(dos.c_str(), -1, r, n);
    return r;
}

/* ================================================================== Windows functions Proton's components import */

static WINAPI NTSTATUS tt_RtlUTF8ToUnicodeN(WCHAR *d, ULONG db, ULONG *r, const char *s, ULONG sl)
{
    if (!s) return ST_INVALID_PARAMETER_4;
    if (!r) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(r, sizeof(ULONG), &pst)) return pst;
    if (sl && !tt_probe_read_range(s, sl, &pst)) return pst;
    if (d && db >= 2) {
        ULONG need = 0;
        utf8_to_utf16(nullptr, 0, &need, s, sl);
        ULONG cap_bytes = db & ~1u;
        ULONG wlen = need < cap_bytes ? need : cap_bytes;
        if (wlen && !tt_probe_write_range(d, wlen, &pst)) return pst;
    }
    ULONG out = 0;
    NTSTATUS st = utf8_to_utf16(d, db, &out, s, sl);
    memcpy(r, &out, sizeof out);
    return st;
}
static WINAPI NTSTATUS tt_RtlUnicodeToUTF8N(char *d, ULONG dl, ULONG *r, const WCHAR *s, ULONG sb)
{
    if (!s) return ST_INVALID_PARAMETER_4;
    if (!r) return ST_INVALID_PARAMETER;
    if (d && (sb & 1)) return (NTSTATUS)0xC00000F3;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(r, sizeof(ULONG), &pst)) return pst;
    if (sb && !tt_probe_read_range(s, sb, &pst)) return pst;
    if (d && dl) {
        ULONG need = 0;
        utf16_to_utf8(nullptr, 0, &need, s, sb);
        ULONG wlen = need < dl ? need : dl;
        if (wlen && !tt_probe_write_range(d, wlen, &pst)) return pst;
    }
    ULONG out = 0;
    NTSTATUS st = utf16_to_utf8(d, dl, &out, s, sb);
    memcpy(r, &out, sizeof out);
    return st;
}
static bool is_invalid_token_info_class(int cls)
{
    if (cls < 1 || cls >= 49) return true;
    switch (cls) {
    case 14: /* TokenSessionReference (set-only) */
    case 35: /* TokenRestrictedUserClaimAttributes */
    case 36: /* TokenRestrictedDeviceClaimAttributes */
    case 38: /* TokenRestrictedDeviceGroups */
    case 45: /* TokenChildProcessFlags (set-only) */
    case 46: /* TokenIsLessPrivilegedAppContainer */
        return true;
    case 40: /* TokenIsRestricted: rejected by WoW64 thunk on x86 */
        return !TT_64;
    default:
        return false;
    }
}
static WINAPI NTSTATUS tt_NtQueryInformationToken(HANDLE token, int cls, void *info, ULONG len, ULONG *ret)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ret, sizeof(ULONG), &pst)) return pst;
    if (!TT_64 && is_invalid_token_info_class(cls)) {
        if (cls == 49) {
            ULONG w = 0xFFFFFFF8u;
            if (!tt_poke_copy(ret, &w, sizeof w)) return (NTSTATUS)0xC0000005u;
        }
        return ST_INVALID_INFO_CLASS;
    }
    if (len && !tt_probe_write_range(info, len, &pst)) return pst;
    if (is_invalid_token_info_class(cls)) return ST_INVALID_INFO_CLASS;
    if (cls == 16 /* TokenAuditPolicy */) return (NTSTATUS)0xC0000061;   /* STATUS_PRIVILEGE_NOT_HELD: requires SeSecurityPrivilege */
    if (cls == 20 /* TokenElevation */) {
        /* Win11 10.0.26100 unconditionally writes *ReturnLength = 4 before handle validation
         * (even for bad handle + len == 4 -> STATUS_INVALID_HANDLE with retlen == 4). */
        ULONG need = 4;
        if (!tt_poke_copy(ret, &need, sizeof need)) return (NTSTATUS)0xC0000005u;
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
    }
    LONG_PTR v = (LONG_PTR)token;
    if (v == -1 || v == -2) return ST_OBJECT_TYPE_MISMATCH;
    if (v != -4 && v != -5 && v != -6) {
        DWORD rights; tt::Ref any = tt_ref_rights(token, 0, &rights);
        if (!any) {
            if (!TT_64) {
                /* WoW64 whNtQueryInformationToken writes its adjusted length on error for thunked classes. */
                switch (cls) {
                case 1: case 25: { ULONG w = 0xFFFFFFF8u; if (!tt_poke_copy(ret, &w, sizeof w)) return (NTSTATUS)0xC0000005u; break; }
                case 4: case 5: case 6: case 19: case 31: case 41: { ULONG w = 0xFFFFFFFCu; if (!tt_poke_copy(ret, &w, sizeof w)) return (NTSTATUS)0xC0000005u; break; }
                case 10: case 13: { ULONG w = 0; if (!tt_poke_copy(ret, &w, sizeof w)) return (NTSTATUS)0xC0000005u; break; }
                default: break;
                }
            }
            return ST_INVALID_HANDLE;
        }
        if (any->type != TT_OBJ_CUSTOM || any->u.custom.kind != 'K')
            return ST_OBJECT_TYPE_MISMATCH;
        DWORD need = (cls == 7 /* TokenSource */) ? 0x10u /* TOKEN_QUERY_SOURCE */ : 0x8u /* TOKEN_QUERY */;
        if (rights && !(rights & need)) return ST_ACCESS_DENIED;
    } else if (v == -5 && (!tt_thread_has_teb() || !tt_current()->imp_token)) {
        return ST_NO_TOKEN;
    }
    if (cls == 19 /* TokenLinkedToken */ && len != sizeof(HANDLE)) {
        ULONG need = (ULONG)sizeof(HANDLE);
        if (!tt_poke_copy(ret, &need, sizeof need)) return (NTSTATUS)0xC0000005u;
        return ST_INFO_LENGTH_MISMATCH;
    }
    auto emit_zero = [&](ULONG need) -> NTSTATUS {
        if (!tt_poke_copy(ret, &need, sizeof need)) return (NTSTATUS)0xC0000005u;
        if (len < need) return ST_BUFFER_TOO_SMALL;
        if (!tt_poke_zero(info, need)) return (NTSTATUS)0xC0000005u;
        return ST_SUCCESS;
    };
    auto get_gti = []() {
        return PNT_API(BOOL (WINAPI *)(HANDLE, int, void *, DWORD, DWORD *), "advapi32", "GetTokenInformation");
    };
    switch (cls) {
    case 15: /* TokenSandBoxInert */
    case 42: /* TokenPrivateNameSpace */
    case 47: /* TokenIsSandboxed */
    case 48: /* TokenIsAppSilo */
        return emit_zero(4);
    case 37: /* TokenDeviceGroups (empty TOKEN_GROUPS) */
    case 41: /* TokenProcessTrustLevel (NULL PSID) */
        return emit_zero((ULONG)sizeof(void *));
    case 44: /* TokenBnoIsolation (TOKEN_BNO_ISOLATION_INFORMATION) */
        return emit_zero((ULONG)(2 * sizeof(void *)));
    case 33: /* TokenUserClaimAttributes */
    case 34: /* TokenDeviceClaimAttributes */
    case 39: /* TokenSecurityAttributes */
    case 43: { /* TokenSingletonAttributes */
        struct { WORD ver, res; DWORD cnt; void *attr; } hdr = { 1, 0, 0, nullptr };
        ULONG need = (ULONG)sizeof hdr;
        if (!tt_poke_copy(ret, &need, sizeof need)) return (NTSTATUS)0xC0000005u;
        if (len < need) return ST_BUFFER_TOO_SMALL;
        if (!tt_poke_copy(info, &hdr, need)) return (NTSTATUS)0xC0000005u;
        return ST_SUCCESS;
    }
    case 21: { /* TokenHasRestrictions: 1-byte BOOLEAN in NtQueryInformationToken */
        DWORD saved = tt_get_last_error(), val = 0, r = 0;
        BOOL ok = get_gti()(token, 21, &val, sizeof val, &r);
        tt_set_last_error(saved);
        if (!ok) return ST_INVALID_PARAMETER;
        ULONG need = 1;
        if (!tt_poke_copy(ret, &need, sizeof need)) return (NTSTATUS)0xC0000005u;
        if (len < 1) return ST_BUFFER_TOO_SMALL;
        BYTE b = val ? 1 : 0;
        if (!tt_poke_copy(info, &b, 1)) return (NTSTATUS)0xC0000005u;
        return ST_SUCCESS;
    }
    case 40: { /* TokenIsRestricted (x64; WoW64 rejected above) */
        DWORD saved = tt_get_last_error(), r = 0;
        get_gti()(token, 11 /* TokenRestrictedSids */, nullptr, 0, &r);
        tt_set_last_error(saved);
        ULONG need = 4;
        if (!tt_poke_copy(ret, &need, sizeof need)) return (NTSTATUS)0xC0000005u;
        if (len < 4) return ST_BUFFER_TOO_SMALL;
        DWORD is_r = r > sizeof(void *) ? 1u : 0u;
        if (!tt_poke_copy(info, &is_r, sizeof is_r)) return (NTSTATUS)0xC0000005u;
        return ST_SUCCESS;
    }
    /* TokenGroupsAndPrivileges (13) and TokenAccessInformation (22) forward directly to GetTokenInformation
     * below so User SID, SidHash, RestrictedSidHash, and ImpersonationLevel stay 100% consistent. */
    default:
        break;
    }
    DWORD saved = tt_get_last_error();
    DWORD r = 0;
    BOOL ok = get_gti()(token, cls, info, len, &r);
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved);
    if (ok) {
        ULONG out_r = r;
        if (!tt_poke_copy(ret, &out_r, sizeof out_r)) return (NTSTATUS)0xC0000005u;
        return ST_SUCCESS;
    }
    if (e == ERROR_INSUFFICIENT_BUFFER) {
        ULONG out_r = r;
        if (!tt_poke_copy(ret, &out_r, sizeof out_r)) return (NTSTATUS)0xC0000005u;
        return ST_BUFFER_TOO_SMALL;
    }
    switch (e) {
    case ERROR_BAD_LENGTH: return ST_INFO_LENGTH_MISMATCH;
    case ERROR_ACCESS_DENIED: return ST_ACCESS_DENIED;
    case 1008 /* ERROR_NO_TOKEN */: return ST_NO_TOKEN;
    case ERROR_INVALID_HANDLE: {
        LONG_PTR v = (LONG_PTR)token;
        if (v == -1 || v == -2) return ST_OBJECT_TYPE_MISMATCH;
        if (v > 0) {
            tt::Ref any = tt::handle(token, 0);
            if (any && (any->type != TT_OBJ_CUSTOM || any->u.custom.kind != 'K'))
                return ST_OBJECT_TYPE_MISMATCH;
        }
        return ST_INVALID_HANDLE;
    }
    default: return cls == 9 /* TokenImpersonationLevel on primary token */ ? ST_INVALID_INFO_CLASS : ST_INVALID_PARAMETER;
    }
}
static __attribute__((noinline, cold)) void trace_open_process(NTSTATUS st, const void *ra, HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *, const CLIENT_ID_ *cid)
{
    static unsigned n[64];
    CLIENT_ID_ c = {};
    HANDLE h = NULL;
    if (!tt_debug || !cid || !tt_peek_copy(&c, cid, sizeof c) || (st >= 0 && !tt_peek_copy(&h, out, sizeof h))) return;
    const DWORD pid = (DWORD)(ULONG_PTR)c.UniqueProcess, tid = (DWORD)(ULONG_PTR)c.UniqueThread;
    if (st >= 0 && tt_linux_id(pid) == getpid()) return;
    const void *caller = tt_sud_unwrap_caller(ra);
    bool tt_trace_budget(unsigned *n, const char *what);
    if (tt_code_is_titania(caller) || !tt_trace_budget(&n[(unsigned)st % 64], "NtOpenProcess")) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char from[96];
    tt_code_name(caller, from, sizeof from);
    TT_TRACE("NtOpenProcess(pid=%u, tid=%u, access=%#x, h=%p) -> %#x from %s\n",
             (unsigned)pid, (unsigned)tid, (unsigned)access, h, (unsigned)st, from);
}
static NTSTATUS nt_open_process_impl(HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *attr, const CLIENT_ID_ *cid, bool probe_out, bool probe_in)
{
    NTSTATUS pst = 0;
    if (probe_out) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
#if !TT_64
        /* WoW64 converts the attributes first (a wrong Length keeps *out), then zeroes *out */
        ULONG len = 0;
        if (probe_in && attr && tt_probe_read_val(&attr->Length, &len, &pst) && len != sizeof *attr) return ST_INVALID_PARAMETER;
        HANDLE zero = NULL;
        if (!tt_poke_copy(out, &zero, sizeof zero)) return STATUS_ACCESS_VIOLATION;
#endif
    } else if (!out) {
        return STATUS_ACCESS_VIOLATION;
    }
    ULONG oa_attrs = 0;
    bool named = false, len_ok = true;
    if (attr) {
        if (probe_in) {
            tt_oa oa_copy;
            if (!tt_probe_oa(attr, oa_copy, &pst, false)) return pst;   /* PsOpenProcess: no Length rule */
            oa_attrs = oa_copy.Attributes;
            named = oa_copy.has_name;
            len_ok = tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes);
        } else {
            oa_attrs = attr->Attributes;
            named = attr->ObjectName != nullptr;
            len_ok = tt_oa_header_ok(attr->Length, attr->Attributes);
        }
    } else if (probe_in) {
        return STATUS_ACCESS_VIOLATION;   /* Windows reads the attributes unconditionally (Wine accepts NULL: its bug) */
    }
    CLIENT_ID_ cid_copy = {};
    if (cid) {
        if (probe_in) {
            if (!tt_probe_read_val(cid, &cid_copy, &pst)) return pst;
        } else {
            memcpy(&cid_copy, cid, sizeof cid_copy);
        }
    }
    if (cid && named) return (NTSTATUS)0xC0000030;   /* STATUS_INVALID_PARAMETER_MIX */
    if (named) return len_ok ? (NTSTATUS)0xC0000034 /* STATUS_OBJECT_NAME_NOT_FOUND */ : (NTSTATUS)0xC000000D;
    if (!cid) return attr ? (NTSTATUS)0xC0000030 : STATUS_ACCESS_VIOLATION;
    /* Open by PID, by {0, TID} (owner process of thread), or by {PID, TID} (both must agree); >32-bit ids name nobody */
    ULONG_PTR pid_in = (ULONG_PTR)cid_copy.UniqueProcess, tid = (ULONG_PTR)cid_copy.UniqueThread;
    DWORD pid = (DWORD)pid_in;
    if (pid != pid_in) return ST_INVALID_CID;
    if (tid) {
        if (tid != (DWORD)tid) return ST_INVALID_CID;
        extern tt_object *tt_thread_object_by_id(DWORD tid);
        pid_t owner = 0;
        bool found = false;
        if (tt_object *own = tt_thread_object_by_id(tt_linux_id((DWORD)tid))) {
            tt_object_release(own);
            owner = getpid();
            found = true;
        } else {
            found = tt_thread_scope(tt_linux_id((DWORD)tid), &owner);
        }
        if (!found) return ST_INVALID_CID;
        if (pid == 0) pid = tt_win_id(owner);
        else if (owner != tt_linux_id((DWORD)pid)) return ST_INVALID_CID;
    }
    DWORD saved = tt_get_last_error();
    auto op = PNT_API(HANDLE (WINAPI *)(DWORD, BOOL, DWORD), "kernel32", "OpenProcess");
    HANDLE h = op(access, (oa_attrs & 0x2 /* OBJ_INHERIT */) != 0, pid);
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved);
    NTSTATUS st = h ? ST_SUCCESS
        : (e == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED
        : (e == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061 : ST_INVALID_CID));
    if (h) {
        tt::Ref ph = tt::handle(h, TT_OBJ_PROCESS);
        if (!tt_poke_copy(out, &h, sizeof h)) {
            if (ph) tt_handle_close_if(h, ph.get());
            return STATUS_ACCESS_VIOLATION;
        }
    }
    return st;
}
static NTSTATUS open_process_probed(HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *attr, const CLIENT_ID_ *cid)
{
    return nt_open_process_impl(out, access, attr, cid, true, true);
}
static WINAPI NTSTATUS tt_NtOpenProcess(HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *attr, const CLIENT_ID_ *cid)
{
    return TT_TRACED(open_process_probed, trace_open_process, out, access, attr, cid);
}
NTSTATUS tt_nt_open_process_internal(HANDLE *out, DWORD access, const void *oa, const void *cid, bool probe_out)
{
    return nt_open_process_impl(out, access, (const OBJECT_ATTRIBUTES_ *)oa, (const CLIENT_ID_ *)cid, probe_out, false);
}

/* Public Wine version exports in ntdll.dll (all callers, listed in ntdll EAT). */
static const char *proton_guest_cstr(char **slot, const char *lit)
{
    char *cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    size_t len = strlen(lit) + 1u;
    char *p = static_cast<char *>(tt_heap_alloc(len, false));
    if (!p) return nullptr;
    memcpy(p, lit, len);
    char *expected = nullptr;
    if (!__atomic_compare_exchange_n(slot, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}
static CDECL const char *tt_wine_get_version(void)
{
    extern bool tt_anticheat_eos_process(void);
    if (tt_anticheat_eos_process()) {
        static char *s_ver_eos = nullptr;
        return proton_guest_cstr(&s_ver_eos, "11.0");
    }
    static char *s_ver = nullptr;
    return proton_guest_cstr(&s_ver, "10.0");
}
static CDECL const char *tt_wine_get_build_id(void)
{
    extern bool tt_anticheat_eos_process(void);
    if (tt_anticheat_eos_process()) {
        static char *s_build_eos = nullptr;
        return proton_guest_cstr(&s_build_eos, "wine-11.0");
    }
    static char *s_build = nullptr;
    return proton_guest_cstr(&s_build, "wine-10.0");
}
static char host_release[sizeof(((struct utsname *)0)->release)] = "6.0.0";
static pthread_once_t host_version_once = PTHREAD_ONCE_INIT;
static void init_host_version(void)
{
    struct utsname uts;
    if (!uname(&uts) && uts.release[0])
        snprintf(host_release, sizeof host_release, "%s", uts.release);
}
static CDECL void tt_wine_get_host_version(const char **sysname, const char **release)
{
    pthread_once(&host_version_once, init_host_version);
    NTSTATUS pst = 0;
    if (sysname && tt_probe_write_range(sysname, sizeof(*sysname), &pst)) {
        static char *s_sysname = nullptr;
        const char *s = proton_guest_cstr(&s_sysname, "Linux");
        (void)tt_poke_copy(sysname, &s, sizeof(s));
    }
    if (release && tt_probe_write_range(release, sizeof(*release), &pst)) {
        static char *s_release = nullptr;
        const char *r = proton_guest_cstr(&s_release, host_release);
        (void)tt_poke_copy(release, &r, sizeof(r));
    }
}
TT_EXPORTS("ntdll", proton_ntdll,
    TT_X(wine_get_version), TT_X(wine_get_build_id), TT_X(wine_get_host_version),
    TT_X(wine_nt_to_unix_file_name), TT_X(wine_unix_to_nt_file_name),
    TT_X(__wine_get_unix_env), TT_X(__wine_set_unix_env), TT_X(__wine_dbg_ftrace),
    TT_X(RtlUTF8ToUnicodeN), TT_X(RtlUnicodeToUTF8N), TT_X(NtQueryInformationToken), TT_X(NtOpenProcess),
    { "ZwQueryInformationToken", (void *)tt_NtQueryInformationToken }, { "ZwOpenProcess", (void *)tt_NtOpenProcess })
TT_EXPORTS("kernel32", proton_k32, TT_X(wine_get_unix_file_name), TT_X(wine_get_dos_file_name))
