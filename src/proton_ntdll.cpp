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
#include "nt_internal.h"
#include "proclist.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <string.h>
#include <unistd.h>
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

template <class F> F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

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

std::string narrow(const WCHAR *w, size_t n)
{
    std::string s(n * 3 + 1, '\0');
    ULONG r = 0;
    utf16_to_utf8(s.data(), (ULONG)s.size(), &r, w, (ULONG)(n * 2));
    s.resize(r);
    return s;
}

/* An NT path ("\??\C:\x", "\DosDevices\C:\x", "\\?\C:\x" or a DOS path) -> Linux path, checking it the way
 * Wine's nt_to_unix_file_name does: a missing parent is STATUS_OBJECT_PATH_NOT_FOUND; a missing last
 * component is STATUS_OBJECT_NAME_NOT_FOUND for FILE_OPEN/FILE_OVERWRITE and STATUS_NO_SUCH_FILE ("can
 * be created", the path is returned) otherwise. */
NTSTATUS nt_to_unix(const std::string &nt_in, UINT disposition, std::string &out)
{
    std::string p = nt_in;
    bool had_nt = false, is_unix = false;
    for (int depth = 0; depth < 8; depth++) {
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
    if (had_nt && !strncasecmp(p.c_str(), "unix", 4) && (p.size() == 4 || p[4] == '\\' || p[4] == '/'))
        is_unix = true;
    else if (p.size() < 2 || p[1] != ':' || !isalpha((unsigned char)p[0]))
        return ST_OBJECT_NAME_INVALID;   /* drive or \??\unix paths only */
    if (p.find('*') != std::string::npos || p.find('?') != std::string::npos) return ST_OBJECT_NAME_INVALID;
    if (is_unix) p = std::string("\\\\?\\") + p;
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

/* SysV helpers for unixlib.cpp (the Wine unix-library host functions) */
NTSTATUS tt_utf8_to_utf16_n(WCHAR *d, ULONG db, ULONG *r, const char *s, ULONG sl) { return utf8_to_utf16(d, db, r, s, sl); }
NTSTATUS tt_utf16_to_utf8_n(char *d, ULONG dl, ULONG *r, const WCHAR *s, ULONG sb) { return utf16_to_utf8(d, dl, r, s, sb); }
NTSTATUS tt_nt_to_unix_path(const WCHAR *nt, UINT disposition, std::string &out) { size_t n = 0; while (nt && nt[n]) n++; return nt ? nt_to_unix(narrow(nt, n), disposition, out) : ST_INVALID_PARAMETER; }

/* ================================================================== Proton's ntdll exports */

pthread_mutex_t tt_unix_env_lock = PTHREAD_MUTEX_INITIALIZER;   /* Titania's writers of the Linux environment after start */
static WINAPI NTSTATUS tt___wine_get_unix_env(const char *name, char *val, unsigned int len)
{
    if (!name || !val) return ST_INVALID_PARAMETER;
    size_t nlen = 0;
    if (!tt_safe_cstrnlen(name, 32768, &nlen)) return (NTSTATUS)0xC0000005;
    std::string key(name, nlen), out;
    {
        tt::ScopedLock l(tt_unix_env_lock);
        const char *s = getenv(key.c_str());
        if (!s) return ST_VARIABLE_NOT_FOUND;
        out = s;
    }
    size_t n = out.size() + 1;
    if (n > len) return ST_BUFFER_TOO_SMALL;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(val, n, &pst)) return pst;
    memcpy(val, out.c_str(), n);
    return ST_SUCCESS;
}
/* A new name, without setenv: adding one reallocates environ, and glibc before 2.40 frees the old array while other
 * threads (Mesa, DXVK, libc) may be in getenv on it. The new array replaces it and the old one stays allocated, as
 * glibc 2.40 does. Replacing a value (setenv) and unsetenv change the array in place. */
static bool env_add(const char *name, const char *val)
{
    size_t n = 0, nl = strlen(name), vl = strlen(val);
    while (environ && environ[n]) n++;
    char **nv = (char **)malloc((n + 2) * sizeof *nv), *kv = (char *)malloc(nl + vl + 2);
    if (!nv || !kv) { free(nv); free(kv); return false; }
    memcpy(kv, name, nl); kv[nl] = '='; memcpy(kv + nl + 1, val, vl + 1);
    if (n) memcpy(nv, environ, n * sizeof *nv);
    nv[n] = kv; nv[n + 1] = nullptr;
    __atomic_store_n(&environ, nv, __ATOMIC_RELEASE);
    return true;
}
static WINAPI NTSTATUS tt___wine_set_unix_env(const char *name, const char *val)
{
    if (!name) return ST_INVALID_PARAMETER;
    size_t nlen = 0;
    if (!tt_safe_cstrnlen(name, 32768, &nlen)) return (NTSTATUS)0xC0000005;
    std::string key(name, nlen);
    if (key.empty() || key.find('=') != std::string::npos) return ST_INVALID_PARAMETER;
    /* Titania's own knobs (TITANIA_TEST_HOOKS, TITANIA_TEST_*, TITANIA_STRICT, ...) are read from the host
     * environment with getenv and inherited by child processes: a program must not switch them on or off.
     * Proton's components only set their own variables (DXVK_*, VKD3D_*, ...). */
    if (!strncasecmp(key.c_str(), "TITANIA_", 8)) return ST_ACCESS_DENIED;
    std::string sval;
    if (val) {
        size_t vlen = 0;
        if (!tt_safe_cstrnlen(val, 131072, &vlen)) return (NTSTATUS)0xC0000005;
        sval.assign(val, vlen);
    }
    tt::ScopedLock l(tt_unix_env_lock);
    if (!val) unsetenv(key.c_str());
    else if (getenv(key.c_str()) ? setenv(key.c_str(), sval.c_str(), 1) : !env_add(key.c_str(), sval.c_str())) return ST_NO_MEMORY;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_wine_nt_to_unix_file_name(const OBJECT_ATTRIBUTES_ *attr, char *name, ULONG *size, UINT disposition)
{
    if (!attr || !attr->ObjectName || !attr->ObjectName->Buffer || !size) return ST_INVALID_PARAMETER;
    std::string nt = narrow(attr->ObjectName->Buffer, attr->ObjectName->Length / 2);
    if (attr->RootDirectory) {                                   /* relative to a directory handle */
        std::u16string dpath;
        if (tt_nt_dir_path(attr->RootDirectory, dpath)) {
            if (nt.empty()) return ST_OBJECT_TYPE_MISMATCH;
            if (nt[0] == '\\') return (NTSTATUS)0xC000003B; /* STATUS_OBJECT_PATH_SYNTAX_BAD */
            std::string dp = narrow((const WCHAR *)dpath.data(), dpath.size());
            nt = (dp == "\\" ? dp : dp + "\\") + nt;
        } else {
            WCHAR dir[1024];
            DWORD n = api<DWORD (WINAPI *)(HANDLE, WCHAR *, DWORD, DWORD)>("kernel32", "GetFinalPathNameByHandleW")(attr->RootDirectory, dir, 1024, 0);
            if (!n || n >= 1024) return ST_INVALID_HANDLE;
            nt = narrow(dir, n) + "\\" + nt;
        }
    }
    std::string out;
    NTSTATUS st = nt_to_unix(nt, disposition, out);
    if (st && st != ST_NO_SUCH_FILE) return st;
    if (name && *size > out.size()) memcpy(name, out.c_str(), out.size() + 1);
    else st = ST_BUFFER_TOO_SMALL;
    *size = (ULONG)out.size() + 1;
    return st;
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
    if (p[0] != '/') {
        char cwd[4096];
        if (!getcwd(cwd, sizeof cwd)) return ST_OBJECT_PATH_NOT_FOUND;
        p = std::string(cwd) + "/" + p;
    }
    char *w = tt_unix_to_win(p.c_str());
    if (!w) return ST_OBJECT_PATH_NOT_FOUND;
    std::string nt = std::string("\\??\\") + w;
    free(w);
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
        int nf = open(fn ? fn : "/sys/kernel/tracing/trace_marker", O_WRONLY | O_CLOEXEC);
        int expected = -1;
        if (nf < 0) nf = -2;
        if (!__atomic_compare_exchange_n(&fd, &expected, nf, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST) && nf >= 0) close(nf);
        f = __atomic_load_n(&fd, __ATOMIC_ACQUIRE);
    }
    if (f >= 0) { ssize_t w = write(f, str, len); (void)w; }
    return ctx;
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
    WCHAR full[1024];
    DWORD n = api<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("kernel32", "GetFullPathNameW")(dos, 1024, full, nullptr);
    if (!n || n >= 1024) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string out;
    NTSTATUS st = nt_to_unix(narrow(full, n), 3 /* FILE_OPEN_IF */, out);
    if (st && st != ST_NO_SUCH_FILE) { tt_set_last_error(st == ST_OBJECT_PATH_NOT_FOUND ? ERROR_PATH_NOT_FOUND : 123 /* ERROR_INVALID_NAME */); return nullptr; }
    char *r = (char *)tt_heap_alloc(out.size() + 1, false);
    if (r) memcpy(r, out.c_str(), out.size() + 1);
    return r;
}
/* a Linux path (relative to the working directory allowed) -> DOS path in HeapAlloc memory */
static CDECL WCHAR *tt_wine_get_dos_file_name(const char *unix_name)
{
    if (!unix_name || !*unix_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::string p = unix_name;
    if (p[0] != '/') { char cwd[4096]; if (!getcwd(cwd, sizeof cwd)) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return nullptr; } p = std::string(cwd) + "/" + p; }
    char *w = tt_unix_to_win(p.c_str());
    if (!w) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return nullptr; }
    int n = tt_utf8_to_utf16(w, -1, nullptr, 0);
    WCHAR *r = n > 0 ? (WCHAR *)tt_heap_alloc((size_t)n * 2, false) : nullptr;
    if (r) tt_utf8_to_utf16(w, -1, r, n);
    free(w);
    return r;
}

/* ================================================================== Windows functions Proton's components import */

static WINAPI NTSTATUS tt_RtlUTF8ToUnicodeN(WCHAR *d, ULONG db, ULONG *r, const char *s, ULONG sl) { return utf8_to_utf16(d, db, r, s, sl); }
static WINAPI NTSTATUS tt_RtlUnicodeToUTF8N(char *d, ULONG dl, ULONG *r, const WCHAR *s, ULONG sb) { return utf16_to_utf8(d, dl, r, s, sb); }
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
        if (cls == 49) { ULONG w = 0xFFFFFFF8u; memcpy(ret, &w, sizeof w); }
        return ST_INVALID_INFO_CLASS;
    }
    if (len && !tt_probe_write_range(info, len, &pst)) return pst;
    if (is_invalid_token_info_class(cls)) return ST_INVALID_INFO_CLASS;
    if (cls == 16 /* TokenAuditPolicy */) return (NTSTATUS)0xC0000061;   /* STATUS_PRIVILEGE_NOT_HELD: requires SeSecurityPrivilege */
    if (cls == 20 /* TokenElevation */) {
        /* Win11 10.0.26100 unconditionally writes *ReturnLength = 4 before handle validation
         * (even for bad handle + len == 4 -> STATUS_INVALID_HANDLE with retlen == 4). */
        ULONG need = 4;
        memcpy(ret, &need, sizeof need);
        if (len != 4) return ST_INFO_LENGTH_MISMATCH;
    }
    LONG_PTR v = (LONG_PTR)token;
    if (v == -1 || v == -2) return ST_OBJECT_TYPE_MISMATCH;
    if (v != -4 && v != -5 && v != -6) {
        tt::Ref any = tt::handle(token, 0);
        if (!any) {
            if (!TT_64) {
                /* WoW64 whNtQueryInformationToken writes its adjusted length on error for thunked classes. */
                switch (cls) {
                case 1: case 25: { ULONG w = 0xFFFFFFF8u; memcpy(ret, &w, sizeof w); break; }
                case 4: case 5: case 6: case 19: case 31: case 41: { ULONG w = 0xFFFFFFFCu; memcpy(ret, &w, sizeof w); break; }
                case 10: case 13: { ULONG w = 0; memcpy(ret, &w, sizeof w); break; }
                default: break;
                }
            }
            return ST_INVALID_HANDLE;
        }
        if (any->type != TT_OBJ_CUSTOM || any->u.custom.kind != 'K')
            return ST_OBJECT_TYPE_MISMATCH;
        DWORD rights = tt_handle_access(token);
        DWORD need = (cls == 7 /* TokenSource */) ? 0x10u /* TOKEN_QUERY_SOURCE */ : 0x8u /* TOKEN_QUERY */;
        if (rights && !(rights & need)) return ST_ACCESS_DENIED;
    } else if (v == -5 && (!tt_thread_has_teb() || !tt_current()->imp_token)) {
        return ST_NO_TOKEN;
    }
    if (cls == 19 /* TokenLinkedToken */ && len != sizeof(HANDLE)) {
        ULONG need = (ULONG)sizeof(HANDLE);
        memcpy(ret, &need, sizeof need);
        return ST_INFO_LENGTH_MISMATCH;
    }
    auto gti = api<BOOL (WINAPI *)(HANDLE, int, void *, DWORD, DWORD *)>("advapi32", "GetTokenInformation");
    auto emit_zero = [&](ULONG need) -> NTSTATUS {
        memcpy(ret, &need, sizeof need);
        if (len < need) return ST_BUFFER_TOO_SMALL;
        memset(info, 0, need);
        return ST_SUCCESS;
    };
    switch (cls) {
    case 15: /* TokenSandBoxInert */
    case 42: /* TokenPrivateNameSpace */
    case 47: /* TokenIsSandboxed */
    case 48: /* TokenIsAppSilo */
        return emit_zero(4);
    case 30: /* TokenCapabilities (empty TOKEN_GROUPS) */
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
        memcpy(ret, &need, sizeof need);
        if (len < need) return ST_BUFFER_TOO_SMALL;
        memcpy(info, &hdr, need);
        return ST_SUCCESS;
    }
    case 21: { /* TokenHasRestrictions: 1-byte BOOLEAN in NtQueryInformationToken */
        DWORD saved = tt_get_last_error(), val = 0, r = 0;
        BOOL ok = gti(token, 21, &val, sizeof val, &r);
        tt_set_last_error(saved);
        if (!ok) return ST_INVALID_PARAMETER;
        ULONG need = 1;
        memcpy(ret, &need, sizeof need);
        if (len < 1) return ST_BUFFER_TOO_SMALL;
        BYTE b = val ? 1 : 0;
        memcpy(info, &b, 1);
        return ST_SUCCESS;
    }
    case 40: { /* TokenIsRestricted (x64; WoW64 rejected above) */
        DWORD saved = tt_get_last_error(), r = 0;
        gti(token, 11 /* TokenRestrictedSids */, nullptr, 0, &r);
        tt_set_last_error(saved);
        ULONG need = 4;
        memcpy(ret, &need, sizeof need);
        if (len < 4) return ST_BUFFER_TOO_SMALL;
        DWORD is_r = r > sizeof(void *) ? 1u : 0u;
        memcpy(info, &is_r, sizeof is_r);
        return ST_SUCCESS;
    }
    case 13: { /* TokenGroupsAndPrivileges */
        struct TokGroupsAndPrivs {
            DWORD SidCount, SidLength; void *Sids;
            DWORD RestrictedSidCount, RestrictedSidLength; void *RestrictedSids;
            DWORD PrivilegeCount, PrivilegeLength; void *Privileges;
            DWORD AuthIdLow; LONG AuthIdHigh;
        };
        auto aln = [](ULONG n) -> ULONG { ULONG a = (ULONG)sizeof(void *); return (n + a - 1) & ~(a - 1); };
        DWORD saved = tt_get_last_error(), gl = 0, rl = 0, pl = 0;
        gti(token, 2, nullptr, 0, &gl);
        gti(token, 11, nullptr, 0, &rl);
        gti(token, 3, nullptr, 0, &pl);
        ULONG off_g = aln((ULONG)sizeof(TokGroupsAndPrivs));
        ULONG off_r = off_g + aln(gl);
        ULONG off_p = off_r + aln(rl);
        ULONG need = off_p + aln(pl);
        memcpy(ret, &need, sizeof need);
        if (len < need) { tt_set_last_error(saved); return ST_BUFFER_TOO_SMALL; }
        BYTE *base = (BYTE *)info;
        memset(base, 0, need);
        DWORD out_g = 0, out_r = 0, out_p = 0;
        BOOL ok_g = gl && gti(token, 2, base + off_g, gl, &out_g);
        BOOL ok_r = rl && gti(token, 11, base + off_r, rl, &out_r);
        BOOL ok_p = pl && gti(token, 3, base + off_p, pl, &out_p);
        tt_set_last_error(saved);
        TokGroupsAndPrivs hdr = {};
        if (ok_g && out_g >= sizeof(DWORD) && out_g <= gl) {
            memcpy(&hdr.SidCount, base + off_g, sizeof(DWORD));
            if (hdr.SidCount && out_g > sizeof(void *)) {
                hdr.SidLength = out_g - (DWORD)sizeof(void *);
                hdr.Sids = base + off_g + sizeof(void *);
            }
        }
        if (ok_r && out_r >= sizeof(DWORD) && out_r <= rl) {
            memcpy(&hdr.RestrictedSidCount, base + off_r, sizeof(DWORD));
            if (hdr.RestrictedSidCount && out_r > sizeof(void *)) {
                hdr.RestrictedSidLength = out_r - (DWORD)sizeof(void *);
                hdr.RestrictedSids = base + off_r + sizeof(void *);
            }
        }
        if (ok_p && out_p >= sizeof(DWORD) && out_p <= pl) {
            memcpy(&hdr.PrivilegeCount, base + off_p, sizeof(DWORD));
            if (hdr.PrivilegeCount && out_p > 4) {
                hdr.PrivilegeLength = out_p - 4;
                hdr.Privileges = base + off_p + 4;
            }
        }
        hdr.AuthIdLow = 0x13e7;
        memcpy(base, &hdr, sizeof hdr);
        return ST_SUCCESS;
    }
    case 22: { /* TokenAccessInformation */
        struct SidAttrHash { DWORD SidCount; void *SidAttr; ULONG_PTR Hash[32]; };
        struct TokAccessInfo {
            SidAttrHash *SidHash, *RestrictedSidHash;
            void *Privileges;
            DWORD AuthIdLow; LONG AuthIdHigh;
            DWORD TokenType, ImpersonationLevel, MandatoryPolicy, Flags, AppContainerNumber;
            void *PackageSid;
            SidAttrHash *CapabilitiesHash;
            void *TrustLevelSid, *SecurityAttributes;
        };
        auto aln = [](ULONG n) -> ULONG { ULONG a = (ULONG)sizeof(void *); return (n + a - 1) & ~(a - 1); };
        DWORD saved = tt_get_last_error(), pl = 0, ttype = 1, r = 0;
        gti(token, 3, nullptr, 0, &pl);
        gti(token, 8, &ttype, sizeof ttype, &r);
        ULONG off_sh = aln((ULONG)sizeof(TokAccessInfo));
        ULONG off_rh = off_sh + aln((ULONG)sizeof(SidAttrHash));
        ULONG off_ch = off_rh + aln((ULONG)sizeof(SidAttrHash));
        ULONG off_p  = off_ch + aln((ULONG)sizeof(SidAttrHash));
        ULONG need = off_p + aln(pl);
        memcpy(ret, &need, sizeof need);
        if (len < need) { tt_set_last_error(saved); return ST_BUFFER_TOO_SMALL; }
        BYTE *base = (BYTE *)info;
        memset(base, 0, need);
        DWORD out_p = 0;
        BOOL ok_p = pl && gti(token, 3, base + off_p, pl, &out_p);
        tt_set_last_error(saved);
        TokAccessInfo hdr = {};
        hdr.SidHash = (SidAttrHash *)(base + off_sh);
        hdr.RestrictedSidHash = (SidAttrHash *)(base + off_rh);
        hdr.CapabilitiesHash = (SidAttrHash *)(base + off_ch);
        hdr.Privileges = (ok_p && out_p <= pl) ? (base + off_p) : nullptr;
        hdr.AuthIdLow = 0x13e7;
        hdr.TokenType = ttype;
        hdr.MandatoryPolicy = 1;
        memcpy(base, &hdr, sizeof hdr);
        return ST_SUCCESS;
    }
    default:
        break;
    }
    DWORD saved = tt_get_last_error();
    DWORD r = 0;
    BOOL ok = gti(token, cls, info, len, &r);
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved);
    if (ok) {
        ULONG out_r = r;
        memcpy(ret, &out_r, sizeof out_r);
        return ST_SUCCESS;
    }
    if (e == ERROR_INSUFFICIENT_BUFFER) {
        ULONG out_r = r;
        memcpy(ret, &out_r, sizeof out_r);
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
static __attribute__((noinline, cold)) void trace_open_process(DWORD pid, DWORD access, HANDLE h, NTSTATUS st, const void *ra)
{
    static unsigned n = 0;
    const void *caller = tt_sud_unwrap_caller(ra);
    bool tt_trace_budget(unsigned *n, const char *what);
    if (tt_code_is_titania(caller) || !tt_trace_budget(&n, "NtOpenProcess")) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(caller, c, sizeof c);
    TT_TRACE("NtOpenProcess(pid=%u, access=%#x, h=%p) -> %#x from %s\n",
             (unsigned)pid, (unsigned)access, h, (unsigned)st, c);
}
static NTSTATUS nt_open_process_impl(HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *attr, const CLIENT_ID_ *cid, bool probe_out, bool probe_in)
{
    NTSTATUS pst = 0;
    if (probe_out) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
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
        if (tt_object *own = tt_thread_object_by_id((DWORD)tid)) {
            tt_object_release(own);
            owner = getpid();
            found = true;
        } else {
            found = tt_thread_scope((DWORD)tid, &owner);
        }
        if (!found) return ST_INVALID_CID;
        if (pid == 0) pid = (DWORD)owner;
        else if ((DWORD)owner != pid) return ST_INVALID_CID;
    }
    DWORD saved = tt_get_last_error();
    auto op = api<HANDLE (WINAPI *)(DWORD, BOOL, DWORD)>("kernel32", "OpenProcess");
    HANDLE h = op(access, (oa_attrs & 0x2 /* OBJ_INHERIT */) != 0, pid);
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved);
    NTSTATUS st = h ? ST_SUCCESS : (e == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED : ST_INVALID_CID);
    if (h) memcpy(out, &h, sizeof h);
    if (__builtin_expect(tt_debug && (pid != (DWORD)getpid() || st < 0), 0))
        trace_open_process(pid, access, h, st, __builtin_return_address(0));
    return st;
}
static WINAPI NTSTATUS tt_NtOpenProcess(HANDLE *out, DWORD access, const OBJECT_ATTRIBUTES_ *attr, const CLIENT_ID_ *cid)
{
    return nt_open_process_impl(out, access, attr, cid, true, true);
}
NTSTATUS tt_nt_open_process_internal(HANDLE *out, DWORD access, const void *oa, const void *cid, bool probe_out)
{
    return nt_open_process_impl(out, access, (const OBJECT_ATTRIBUTES_ *)oa, (const CLIENT_ID_ *)cid, probe_out, false);
}

/* Public Wine version exports in ntdll.dll (all callers, listed in ntdll EAT). */
static CDECL const char *tt_wine_get_version(void) { return "10.0"; }
static CDECL const char *tt_wine_get_build_id(void) { return "wine-10.0"; }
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
        const char *s = "Linux";
        memcpy(sysname, &s, sizeof(s));
    }
    if (release && tt_probe_write_range(release, sizeof(*release), &pst)) {
        const char *r = host_release;
        memcpy(release, &r, sizeof(r));
    }
}
TT_EXPORTS("ntdll", proton_ntdll,
    TT_X(wine_get_version), TT_X(wine_get_build_id), TT_X(wine_get_host_version),
    TT_X(wine_nt_to_unix_file_name), TT_X(wine_unix_to_nt_file_name),
    TT_X(__wine_get_unix_env), TT_X(__wine_set_unix_env), TT_X(__wine_dbg_ftrace),
    TT_X(RtlUTF8ToUnicodeN), TT_X(RtlUnicodeToUTF8N), TT_X(NtQueryInformationToken), TT_X(NtOpenProcess),
    { "ZwQueryInformationToken", (void *)tt_NtQueryInformationToken }, { "ZwOpenProcess", (void *)tt_NtOpenProcess })
TT_EXPORTS("kernel32", proton_k32, TT_X(wine_get_unix_file_name), TT_X(wine_get_dos_file_name))
