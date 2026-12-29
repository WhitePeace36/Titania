// Rtl path functions: DOS path types, DOS device names, full path names and the DOS -> NT name conversion.
// kernel32's GetFullPathNameA/W are built on RtlGetFullPathName_U, as on Windows (trailing dots and spaces,
// device names, "\\?\" and "\\.\" prefixes, "C:foo" through the "=C:" variable).
// The expectations are Windows' (recorded in Wine's dlls/ntdll/tests/path.c); where Windows versions differ the
// current behaviour is taken: "\\.\CON" and CONIN$/CONOUT$ as Windows 8 and later, device names as Windows 11
// (dos_device).
#include "titania.h"
#include "util/guest_raise.h"
#include "util/unwind_undo.h"
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>

DWORD tt_cwd_w(DWORD n, WCHAR *buf);   /* file_path.cpp: GetCurrentDirectoryW */
void tt_cwd_publish_reopen(void);      /* process_env.cpp: force-reopen PEB CurrentDirectoryHandle */
DWORD tt_rtl_full_path(const WCHAR *name, ULONG size, WCHAR *buf, WCHAR **file_part, ULONG *type_out);
extern "C" WINAPI bool tt_thread_has_teb_ms(void);
#define TT_NOSP __attribute__((no_stack_protector))
namespace {
typedef LONG NTSTATUS_;
constexpr NTSTATUS_ ST_SUCCESS = 0, ST_OBJECT_NAME_INVALID = (NTSTATUS_)0xC0000033, ST_NO_MEMORY = (NTSTATUS_)0xC0000017,
                    ST_ACCESS_DENIED = (NTSTATUS_)0xC0000022, ST_BUFFER_TOO_SMALL = (NTSTATUS_)0xC0000023,
                    ST_INVALID_PARAMETER = (NTSTATUS_)0xC000000D, ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS_)0xC0000034,
                    ST_OBJECT_PATH_NOT_FOUND = (NTSTATUS_)0xC000003A, ST_NOT_A_DIRECTORY = (NTSTATUS_)0xC0000103;
enum : ULONG { PT_UNKNOWN, PT_UNC, PT_DRIVE_ABS, PT_DRIVE_REL, PT_ROOTED, PT_RELATIVE, PT_LOCAL_DEVICE, PT_ROOT_LOCAL_DEVICE };

const WCHAR W_EMPTY[] = { 0 }, W_DEV[] = { '\\', '\\', '.', '\\', 0 }, W_NT[] = { '\\', '?', '?', '\\', 0 },
            W_NTUNC[] = { '\\', '?', '?', '\\', 'U', 'N', 'C', '\\', 0 };
inline bool sep(WCHAR c) { return c == '\\' || c == '/'; }
inline WCHAR up(WCHAR c) { return c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c; }
size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
bool ieq(const WCHAR *a, const char *b, size_t n) { for (size_t i = 0; i < n; i++) if (up(a[i]) != (WCHAR)b[i]) return false; return true; }

inline ULONG path_type(const WCHAR *p)
{
    if (sep(p[0])) {
        if (!sep(p[1])) return PT_ROOTED;                        /* \foo */
        if (p[2] != '.' && p[2] != '?') return PT_UNC;           /* \\foo */
        if (sep(p[3])) return PT_LOCAL_DEVICE;                   /* \\.\foo, \\?\foo */
        return p[3] ? PT_UNC : PT_ROOT_LOCAL_DEVICE;             /* \\.foo; \\. */
    }
    if (!p[0] || p[1] != ':') return PT_RELATIVE;
    return sep(p[2]) ? PT_DRIVE_ABS : PT_DRIVE_REL;
}

/* (offset << 16) | length, both in bytes; 0: no device name.
 * Windows 11 rules (Wine's ntdll path.c records them as "fails on win11"): a name is a device only when it is bare
 * -- nothing after it but dots, spaces and at most two colons ("nul.txt", "con.log", "nul:aaa", "nul::::::" are
 * files) -- and after a drive or a directory only NUL is one ("Z:\src\aux.c", "C:\con\con", "c:prn", "\??\CON"
 * are files; "C:\dir\nul" is the null device). A bare name alone (CON, AUX, COM1, LPT9:, CONIN$) is a device as on
 * every Windows; COM and LPT take the superscript digits too. CreateFile (file.cpp) follows the same rules.
 * (Review 100 F9, coordinator decision 25: the Windows 8-10 rules made files such as "aux.c" or "con.log",
 * which exist on a Linux host, unreachable through GetFullPathName and rename.) */
ULONG dos_device(const WCHAR *name)
{
    const WCHAR *start = name;
    switch (path_type(name)) {
    case PT_UNKNOWN: case PT_UNC: case PT_LOCAL_DEVICE: case PT_ROOT_LOCAL_DEVICE: return 0;   /* "\\.\CON" too (Windows 8 on) */
    case PT_DRIVE_ABS: case PT_DRIVE_REL: start = name + 2; break;
    default: break;
    }
    for (const WCHAR *p = start; *p; p++) if (sep(*p)) start = p + 1;   /* the last component */
    const WCHAR *end = start;
    while (*end && *end != '.' && *end != ':' && *end != ' ') end++;
    size_t n = (size_t)(end - start);
    int colons = 0;
    for (const WCHAR *p = end; *p; p++) {                               /* bare: dots, spaces, two colons at most */
        if (*p == ':') colons++;
        else if (*p != '.' && *p != ' ') return 0;
    }
    if (colons > 2) return 0;
    bool dev = false;
    auto digit = [](WCHAR c) { return (c >= '1' && c <= '9') || c == 0xB9 || c == 0xB2 || c == 0xB3; };   /* 1-9, ¹ ² ³ */
    if (start != name) dev = n == 3 && ieq(start, "NUL", 3);
    else if (n == 3) dev = ieq(start, "AUX", 3) || ieq(start, "CON", 3) || ieq(start, "NUL", 3) || ieq(start, "PRN", 3);
    else if (n == 4) dev = (ieq(start, "COM", 3) || ieq(start, "LPT", 3)) && digit(start[3]);
    else if (n == 6) dev = ieq(start, "CONIN$", 6);
    else if (n == 7) dev = ieq(start, "CONOUT$", 7);
    if (!dev) return 0;
    size_t off = (size_t)(start - name) * 2;
    if (off > 0xFFFF) return 0;
    return (ULONG)(off << 16 | n * 2);
}

/* the length of "\\server\share\" at p (separators after either part included) */
size_t unc_prefix(const WCHAR *p)
{
    size_t i = 2;
    while (p[i] && !sep(p[i])) i++;
    while (sep(p[i])) i++;
    while (p[i] && !sep(p[i])) i++;
    while (sep(p[i])) i++;
    return i;
}

/* the root of a normalised UNC path for collapse: up to two slash-terminated components ("\\server\" or
 * "\\server\share\"); a trailing component without a separator stays after mark so collapse handles trailing
 * dots/spaces and bare "."/".." ("//.." -> "\\", "//server/.." -> "\\server\", "//spam//eggs. . ." -> "\\spam\eggs",
 * "//../" -> "\\..\", "//../../" -> "\\..\..\", Win11 26100). *share: two slash-terminated components exist. */
size_t unc_root(const WCHAR *p, bool *share)
{
    size_t mark = 2, i = 2;
    *share = false;
    for (int part = 0; part < 2; part++) {
        size_t s = i;
        while (p[i] && p[i] != '\\') i++;
        if (!p[i]) break;
        i++;
        mark = i;
        if (part == 1 && i > s + 1) *share = true;
    }
    return mark;
}

/* "." and ".." components, doubled separators, the last dot of a directory name and the trailing dots and spaces
 * of the whole path, in place; nothing before mark (the root) is touched, ".." never goes above it. is_unc:
 * collapse doubled separators right after "\\" first, then compute the UNC root and strip a trailing "\\" when a
 * final ".." reaches "\\server\share\" ("\\f\b\.." -> "\\f\b", Win11 26100). */
void collapse(WCHAR *path, size_t mark, bool is_unc = false, size_t keep_sep = 0)
{
    for (WCHAR *p = path; *p; p++) if (*p == '/') *p = '\\';
    size_t s0 = is_unc ? 2 : (mark > 1 ? mark : 1);
    WCHAR *w = path + (keep_sep > s0 ? keep_sep : s0);
    for (WCHAR *p = w; *p; p++) if (*p != '\\' || w[-1] != '\\') *w++ = *p;
    *w = 0;
    bool unc_share = false;
    if (is_unc) mark = unc_root(path, &unc_share);
    WCHAR *root = path + mark, *p = root;
    auto cut = [](WCHAR *to, WCHAR *from) { memmove(to, from, (wlen(from) + 1) * sizeof(WCHAR)); };
    while (*p) {
        if (p[0] == '.' && (p[1] == '\\' || !p[1])) {                     /* "." */
            if (p[1]) { cut(p, p + 2); continue; }
            if (p > root) p--;
            *p = 0;
            break;
        }
        if (p[0] == '.' && p[1] == '.' && (p[2] == '\\' || !p[2])) {      /* ".." */
            WCHAR *next = p + (p[2] ? 3 : 2);
            bool last = !p[2];
            if (p > root) { p--; while (p > root && p[-1] != '\\') p--; }
            if (last) { if (p > root || (unc_share && p > path && p[-1] == '\\')) p--; *p = 0; break; }
            cut(p, next);
            continue;
        }
        while (*p && *p != '\\') p++;
        if (!*p) break;
        if (p > root && p[-1] == '.') cut(p - 1, p);                        /* "dir.\" -> "dir\" (one dot) */
        else p++;
    }
    p = path + wlen(path);
    while (p > root && (p[-1] == ' ' || p[-1] == '.')) p--;
    *p = 0;
}

/* the current directory with a trailing backslash (malloc'd) */
WCHAR *cwd_dir(void)
{
    /* (until it fits: another thread may change to a longer directory between the sizing and the copy. Review 100
     * F8: the second call's result was used unchecked, and a grown directory wrote past the buffer.) */
    DWORD cap = MAX_PATH, n;
    WCHAR *c = NULL;
    for (;;) {
        WCHAR *nc = (WCHAR *)realloc(c, (cap + 4) * sizeof(WCHAR));
        if (!nc) { free(c); return NULL; }
        c = nc;
        n = tt_cwd_w(cap, c);
        if (n < cap) break;
        cap = n + 1;
    }
    if (!n) { c[0] = 'C'; c[1] = ':'; n = 2; }
    if (c[n - 1] != '\\') c[n++] = '\\';
    c[n] = 0;
    return c;
}

/* the full path of name (malloc'd), 0 when it has none; *raw: its length before "." and ".." are collapsed */
WCHAR *full_name(const WCHAR *name, ULONG type, size_t *raw)
{
    const WCHAR *q = name;
    while (*q == ' ') q++;
    if (!*q) return NULL;                       /* only spaces */
    WCHAR *cwd = NULL, *env = NULL, *out = NULL;
    const WCHAR *pre = W_EMPTY; size_t prelen = 0, skip = 0, mark = 0;
    WCHAR drive[4] = { 0 };
    switch (type) {
    case PT_UNC: mark = 2; break;
    case PT_LOCAL_DEVICE: mark = 4; break;
    case PT_DRIVE_ABS: mark = 3; break;
    case PT_ROOT_LOCAL_DEVICE: pre = W_DEV; prelen = 4; skip = 3; mark = 4; break;
    case PT_DRIVE_REL:
        if (!(cwd = cwd_dir())) return NULL;
        skip = 2;
        if (up(cwd[0]) != up(name[0]) || cwd[1] != ':') {
            /* another drive: "=X:" is used only when the target directory exists on disk (Win11 26100 S126-RP-01), else root */
            static __thread bool checking_env_dir = false;
            char var[4] = { '=', (char)(name[0] < 0x80 ? name[0] : '?'), ':', 0 };
            char *v = (!checking_env_dir && name[0] < 0x80) ? tt_env_get(var) : NULL;
            if (v && ((v[0] >= 'A' && v[0] <= 'Z') || (v[0] >= 'a' && v[0] <= 'z')) && v[1] == ':' && (v[2] == '\\' || v[2] == '/')) {
                checking_env_dir = true;
                char *u = tt_win_to_unix(v);
                checking_env_dir = false;
                struct stat st;
                bool ok = u && !stat(u, &st) && S_ISDIR(st.st_mode);
                free(u);
                if (ok) {
                    WCHAR *e = tt_u2w(v, -1);
                    size_t l = e ? wlen(e) : 0;
                    if (e && (env = (WCHAR *)malloc((l + 2) * sizeof(WCHAR)))) {
                        memcpy(env, e, l * sizeof(WCHAR));
                        if (!l || l > 3 || !sep(env[l - 1])) env[l++] = '\\';
                        env[l] = 0;
                        pre = env; prelen = l;
                    }
                    free(e);
                }
            }
            free(v);
            if (!env) { drive[0] = up(name[0]); drive[1] = ':'; drive[2] = '\\'; pre = drive; prelen = 3; }
            mark = 3;
            break;
        }
        [[fallthrough]];
    case PT_RELATIVE:
        if (!cwd && !(cwd = cwd_dir())) return NULL;
        pre = cwd; prelen = wlen(cwd);
        mark = cwd[1] == ':' ? 3 : unc_prefix(cwd);
        break;
    case PT_ROOTED:
        if (!(cwd = cwd_dir())) return NULL;
        pre = cwd;
        if (cwd[1] == ':') { prelen = 2; mark = 3; }
        else { prelen = unc_prefix(cwd); mark = prelen; }
        break;
    default: return NULL;
    }
    size_t rest = wlen(name + skip);
    if ((out = (WCHAR *)malloc((prelen + rest + 1) * sizeof(WCHAR)))) {
        memcpy(out, pre, prelen * sizeof(WCHAR));
        memcpy(out + prelen, name + skip, (rest + 1) * sizeof(WCHAR));
        if (mark > prelen + rest) mark = prelen + rest;
        *raw = prelen + rest;
        collapse(out, mark, type == PT_UNC, env ? prelen : 0);
    }
    free(cwd); free(env);
    return out;
}
} // namespace

ULONG tt_dos_device(const WCHAR *name) { return dos_device(name); }

/* dos_device on a UTF-8 path, for every Win32 file call and the C runtime (one set of rules with GetFullPathName and
 * CreateFile; no allocation unless a device name follows a directory: every CreateFile passes here). 0: no device name; TT_PATH_DEVICE: a device, its name in
 * dev ("NUL", "COM1", "CONIN$"); TT_PATH_DEVICE_NODIR: "C:\missing\nul" (the directory does not exist:
 * ERROR_PATH_NOT_FOUND). (Review 100 R3: only CreateFile had the rules, DeleteFile("Z:\dir\nul") deleted a host
 * file named nul; R4: CreateFile converted every name starting with A, C, N, P or L to UTF-16 to look.) */
int tt_path_device(const char *p, char dev[8])
{
    if (!p) return 0;
    auto s8 = [](char c) { return c == '\\' || c == '/'; };
    const char *start = p;
    if (s8(p[0])) {
        if (s8(p[1])) return 0;                                         /* UNC, "\\.\", "\\?\" */
    } else if (p[0] && p[1] == ':') start = p + 2;
    for (const char *q = start; *q; q++) if (s8(*q)) start = q + 1;    /* the last component */
    const char *end = start;
    while (*end && *end != '.' && *end != ':' && *end != ' ') end++;
    size_t n = (size_t)(end - start);
    if (n < 3 || n > 7) return 0;
    int colons = 0;
    for (const char *q = end; *q; q++) {
        if (*q == ':') colons++;
        else if (*q != '.' && *q != ' ') return 0;
    }
    if (colons > 2) return 0;
    auto ieq8 = [](const char *a, const char *b, size_t k) { for (size_t i = 0; i < k; i++) if ((a[i] >= 'a' && a[i] <= 'z' ? a[i] - 32 : a[i]) != b[i]) return false; return true; };
    char digit = 0;   /* COMn/LPTn: 1-9, or the superscripts ¹ ² ³ (UTF-8 C2 B9, C2 B2, C2 B3) */
    if (n == 4 && start[3] >= '1' && start[3] <= '9') digit = start[3];
    else if (n == 5 && (unsigned char)start[3] == 0xC2) digit = (unsigned char)start[4] == 0xB9 ? '1' : (unsigned char)start[4] == 0xB2 ? '2' : (unsigned char)start[4] == 0xB3 ? '3' : 0;
    const char *name = NULL;
    if (start != p) { if (n == 3 && ieq8(start, "NUL", 3)) name = "NUL"; }   /* after a drive or a directory only NUL */
    else if (n == 3) { for (const char *d : { "AUX", "CON", "NUL", "PRN" }) if (ieq8(start, d, 3)) name = d; }
    else if (digit) { if (ieq8(start, "COM", 3)) name = "COM"; else if (ieq8(start, "LPT", 3)) name = "LPT"; }
    else if (n == 6 && ieq8(start, "CONIN$", 6)) name = "CONIN$";
    else if (n == 7 && ieq8(start, "CONOUT$", 7)) name = "CONOUT$";
    if (!name) return 0;
    size_t l = strlen(name);
    memcpy(dev, name, l);
    if (digit) dev[l++] = digit;
    dev[l] = 0;
    /* "C:\dir\nul": only in a directory that exists (RtlDosPathNameToNtPathName_U too); a root always does */
    size_t dl = (size_t)(start - p);
    bool root = dl <= 1 || (p[1] == ':' && dl <= 3);
    if (!root) {
        char *dir = (char *)malloc(dl + 1);
        if (!dir) return TT_PATH_DEVICE;
        memcpy(dir, p, dl); dir[dl] = 0;
        char *u = tt_win_to_unix(dir);
        struct stat st;
        bool ok = u && !stat(u, &st) && S_ISDIR(st.st_mode);
        free(u); free(dir);
        if (!ok) return TT_PATH_DEVICE_NODIR;
    }
    return TT_PATH_DEVICE;
}

/* The full path of name (malloc'd; NULL: it has none, or no memory), the device form "\\.\NAME" for a device name.
 * *file_off: the offset of the file part in characters, (size_t)-1 for none (a directory, a device, a root: also
 * the server and share of "\\server\share", review 100 F10). Computed once per call: GetFullPathNameW, the DOS ->
 * NT conversion and the internal users take the string as it is (review 100 F10: sized, then filled, both with
 * their own current directory and conversions). */
WCHAR *tt_rtl_full_alloc(const WCHAR *name, size_t *file_off, size_t *raw)
{
    size_t raw_len = 0;
    *file_off = (size_t)-1;
    if (!name || !*name) return NULL;
    ULONG type = path_type(name);
    if (ULONG dev = dos_device(name)) {
        ULONG off = dev >> 16, len = dev & 0xFFFF;
        WCHAR *b = (WCHAR *)malloc(len + 5 * sizeof(WCHAR));
        if (!b) return NULL;
        b[0] = b[1] = '\\'; b[2] = '.'; b[3] = '\\';
        memcpy(b + 4, name + off / 2, len); b[4 + len / 2] = 0;
        if (raw) *raw = 4 + len / 2;
        return b;
    }
    WCHAR *full = full_name(name, type, &raw_len);
    if (!full) return NULL;
    if (raw) *raw = raw_len;
    size_t last = (size_t)-1;
    for (size_t i = 0; full[i]; i++) if (full[i] == '\\') last = i;
    size_t root = path_type(full) == PT_UNC ? unc_prefix(full) : 2;   /* "\\server\share\" is a root, like "C:\" */
    if (last != (size_t)-1 && last + 1 >= root && full[last + 1]) *file_off = last + 1;
    return full;
}

/* bytes written without the NUL; the size needed with the NUL when the buffer is too small; 0 when name has no
 * full path (NULL, empty, only spaces). file_part: the last component, NULL for a directory or a device. */
DWORD tt_rtl_full_path(const WCHAR *name, ULONG size, WCHAR *buf, WCHAR **file_part, ULONG *type_out)
{
    if (!name || !*name) return 0;   /* buffer and file part untouched (Windows 8 on) */
    if (file_part) *file_part = NULL;
    if (type_out) *type_out = path_type(name);
    size_t fo, raw;
    WCHAR *full = tt_rtl_full_alloc(name, &fo, &raw);
    if (!full) return 0;
    size_t n = wlen(full), need = raw > n ? raw : n;
    /* Windows sizes the path before "." and ".." are collapsed, and needs that much room even when the result is
     * shorter (Win11 26100: "C:\a\..\..\..\b" into 5 characters is 16, nothing written) */
    if (need * sizeof(WCHAR) + sizeof(WCHAR) > size) { free(full); return (DWORD)(need * sizeof(WCHAR) + sizeof(WCHAR)); }
    size_t copy_bytes = (n + 1) * sizeof(WCHAR), off = 0;
    while (off < copy_bytes) {
        size_t done = 0;
        if (__builtin_expect(tt_poke_copy((char *)buf + off, (const char *)full + off, copy_bytes - off, &done), 1))
            break;
        off += done;
        tt::UnwindUndo undo_full(full, free);
        tt_raise_guest_fault(true);
        undo_full.end();
    }
    free(full);
    if (file_part && fo != (size_t)-1) *file_part = buf + fo;
    return (DWORD)(n * sizeof(WCHAR));
}

namespace {
struct KeepLastError {
    bool ok;
    DWORD e;
    KeepLastError() : ok(tt_thread_has_teb_ms()), e(ok ? tt_get_last_error() : 0) {}
    ~KeepLastError() { if (ok) tt_set_last_error(e); }
    KeepLastError(const KeepLastError &) = delete;
    KeepLastError &operator=(const KeepLastError &) = delete;
};
/* does dir (a DOS path) name an existing directory? */
bool is_directory(const WCHAR *dir)
{
    KeepLastError keep;
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    static const gfa_t gfa = (gfa_t)tt_builtin_lookup("kernel32", "GetFileAttributesW");
    DWORD a = gfa ? gfa(dir) : 0xFFFFFFFF;
    return a != 0xFFFFFFFF && (a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */);
}
WINAPI NTSTATUS_ dos_to_nt(const WCHAR *dos, UNICODE_STRING *nt, WCHAR **file_part)
{
    if (!dos || !*dos || !nt) return ST_OBJECT_NAME_INVALID;
    if (file_part) *file_part = NULL;
    size_t dl = wlen(dos);
    /* "\\?\..." and "\??\..." (something after it) are taken as they are: only the prefix becomes "\??\" */
    if ((dos[0] == '\\' && dos[1] == '\\' && dos[2] == '?' && dos[3] == '\\') ||
        (dos[0] == '\\' && dos[1] == '?' && dos[2] == '?' && dos[3] == '\\' && dos[4])) {
        if (dl * 2 + 2 > 0xFFFF) return ST_OBJECT_NAME_INVALID;
        WCHAR *b = (WCHAR *)tt_heap_alloc((dl + 1) * sizeof(WCHAR), false);
        if (!b) return ST_NO_MEMORY;
        tt::UnwindUndo undo_b(b, tt_heap_free);
        memcpy(b, dos, (dl + 1) * sizeof(WCHAR));
        b[1] = '?'; b[2] = '?';
        nt->Buffer = b; nt->Length = (USHORT)(dl * 2); nt->MaximumLength = (USHORT)(dl * 2 + 2);
        if (file_part) { WCHAR *s = NULL; for (WCHAR *p = b; *p; p++) if (*p == '\\') s = p; if (s && s[1]) *file_part = s + 1; }
        undo_b.end();
        return ST_SUCCESS;
    }
    if (ULONG dev = dos_device(dos)) {
        /* a device name after a directory: only if that directory exists ("C:\nonexistent\nul" is no name) */
        ULONG off = dev >> 16;
        if (off) {
            WCHAR *dir = (WCHAR *)malloc(off + sizeof(WCHAR));
            if (!dir) return ST_NO_MEMORY;
            tt::UnwindUndo undo_dir(dir, free);
            memcpy(dir, dos, off); dir[off / 2] = 0;
            bool ok = is_directory(dir);
            undo_dir.end();
            free(dir);
            if (!ok) return ST_OBJECT_NAME_INVALID;
        }
    }
    size_t fo;
    WCHAR *full = tt_rtl_full_alloc(dos, &fo, nullptr);
    if (!full) return ST_OBJECT_NAME_INVALID;
    tt::UnwindUndo undo_full(full, free);
    WCHAR *fp = fo != (size_t)-1 ? full + fo : NULL;
    size_t fl = wlen(full);
    const WCHAR *pre = W_NT, *body = full;
    switch (path_type(full)) {
    case PT_UNC: pre = W_NTUNC; body = full + 2; break;
    case PT_LOCAL_DEVICE: body = full + 4; break;
    default: break;
    }
    size_t pl = wlen(pre), bl = fl - (size_t)(body - full), total = pl + bl;
    if ((total + 1) * 2 > 0xFFFF) { undo_full.end(); free(full); return ST_OBJECT_NAME_INVALID; }
    WCHAR *b = (WCHAR *)tt_heap_alloc((total + 1) * sizeof(WCHAR), false);
    if (!b) { undo_full.end(); free(full); return ST_NO_MEMORY; }
    tt::UnwindUndo undo_b(b, tt_heap_free);
    memcpy(b, pre, pl * sizeof(WCHAR));
    memcpy(b + pl, body, (bl + 1) * sizeof(WCHAR));
    nt->Buffer = b; nt->Length = (USHORT)(total * 2); nt->MaximumLength = (USHORT)(total * 2 + 2);
    if (file_part && fp) *file_part = b + total - (fl - (size_t)(fp - full));
    undo_b.end();
    undo_full.end();
    free(full);
    return ST_SUCCESS;
}

/* NULL: the access violation of reading it (Win11 26100; a caller's SEH sees it) */
WINAPI __attribute__((noinline, cold)) ULONG raise_null_path_type(void)
{
    ULONG_PTR info[2] = { 0, 0 };
    tt_RaiseException(0xC0000005u, 0, 2, info);
    return PT_UNKNOWN;
}
WINAPI TT_NOSP ULONG tt_RtlDetermineDosPathNameType_U(const WCHAR *p)
{
    if (__builtin_expect(!p, 0)) return raise_null_path_type();
    return path_type(p);
}
WINAPI TT_NOSP ULONG tt_RtlIsDosDeviceName_U(const WCHAR *p) { return p ? dos_device(p) : 0; }
WINAPI __attribute__((noinline)) DWORD rtl_full_path_ms(const WCHAR *name, ULONG size, WCHAR *buf, WCHAR **file_part, ULONG *type_out)
{
    return tt_rtl_full_path(name, size, buf, file_part, type_out);
}
WINAPI ULONG tt_RtlGetFullPathName_U(const WCHAR *name, ULONG size, WCHAR *buf, WCHAR **file_part)
{
    DWORD r = tt_rtl_full_path(name, size, buf, file_part, NULL);
    /* a path that fits: the rest of the buffer is zeroed (Win11 26100) */
    if (buf && r && r + sizeof(WCHAR) < size) memset((char *)buf + r + sizeof(WCHAR), 0, size - r - sizeof(WCHAR));
    return r;
}
/* the newer form: Win11 26100 returns STATUS_SUCCESS even when buffer is too small, writing required size (with NUL) */
WINAPI TT_NOSP NTSTATUS_ tt_RtlGetFullPathName_UEx(const WCHAR *name, ULONG size, WCHAR *buf, WCHAR **file_part, ULONG *needed)
{
    if (needed) *needed = 0;
    if (!name || !*name) return ST_OBJECT_NAME_INVALID;
    if (!buf && size) return ST_INVALID_PARAMETER;
    DWORD r = rtl_full_path_ms(name, size, buf, file_part, NULL);
    if (!r) return ST_OBJECT_NAME_INVALID;
    if (needed) *needed = r;
    return ST_SUCCESS;
}
/* CURDIR / RTL_RELATIVE_NAME_U: no name relative to an open directory handle is given (all zero: "use the full name") */
WINAPI TT_NOSP NTSTATUS_ tt_RtlDosPathNameToNtPathName_U_WithStatus(const WCHAR *dos, UNICODE_STRING *nt, WCHAR **part, void *cd)
{
    if (cd) memset(cd, 0, sizeof(UNICODE_STRING) + sizeof(void *));   /* CURDIR { UNICODE_STRING DosPath; HANDLE Handle; } */
    return dos_to_nt(dos, nt, part);
}
WINAPI TT_NOSP BOOLEAN tt_RtlDosPathNameToNtPathName_U(const WCHAR *dos, UNICODE_STRING *nt, WCHAR **part, void *cd)
{
    return tt_RtlDosPathNameToNtPathName_U_WithStatus(dos, nt, part, cd) == ST_SUCCESS;
}
/* RTL_RELATIVE_NAME_U { UNICODE_STRING RelativeName; HANDLE ContainingDirectory; RTLP_CURDIR_REF *CurDirRef; } */
struct RTLP_CURDIR_REF_ {
    LONG RefCount;
    HANDLE Handle;
};
static_assert(sizeof(RTLP_CURDIR_REF_) == (TT_64 ? 16 : 8), "RTLP_CURDIR_REF layout");
struct RTL_RELATIVE_NAME_U_ {
    UNICODE_STRING RelativeName;
    HANDLE ContainingDirectory;
    RTLP_CURDIR_REF_ *CurDirRef;
};
static_assert(sizeof(RTL_RELATIVE_NAME_U_) == (TT_64 ? 32 : 16), "RTL_RELATIVE_NAME_U layout");

WINAPI TT_NOSP NTSTATUS_ tt_RtlDosPathNameToRelativeNtPathName_U_WithStatus(const WCHAR *dos, UNICODE_STRING *nt, WCHAR **part, void *rel)
{
    if (rel) memset(rel, 0, sizeof(RTL_RELATIVE_NAME_U_));
    return dos_to_nt(dos, nt, part);
}
WINAPI TT_NOSP BOOLEAN tt_RtlDosPathNameToRelativeNtPathName_U(const WCHAR *dos, UNICODE_STRING *nt, WCHAR **part, void *rel)
{
    return tt_RtlDosPathNameToRelativeNtPathName_U_WithStatus(dos, nt, part, rel) == ST_SUCCESS;
}
WINAPI void tt_RtlReleaseRelativeName(void *rel_ptr)
{
    RTL_RELATIVE_NAME_U_ *rel = (RTL_RELATIVE_NAME_U_ *)rel_ptr;
    if (!rel) return;
    RTLP_CURDIR_REF_ *ref = rel->CurDirRef;
    rel->CurDirRef = NULL;
    rel->ContainingDirectory = NULL;
    if (ref && __atomic_sub_fetch(&ref->RefCount, 1, __ATOMIC_ACQ_REL) == 0) {
        if (ref->Handle && ref->Handle != (HANDLE)(intptr_t)-1) {
            typedef NTSTATUS_ (WINAPI *ntclose_t)(HANDLE);
            static void *ntclose_slot_;
            auto pNtClose = (ntclose_t)tt_cached_builtin(&ntclose_slot_, "ntdll", "NtClose");
            if (pNtClose) pNtClose(ref->Handle);
        }
        tt_heap_free(ref);
    }
}
WINAPI TT_NOSP BOOLEAN tt_RtlDoesFileExists_U(const WCHAR *name)
{
    if (!name || !*name) return FALSE;
    KeepLastError keep;
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    static void *gfa_slot_;
    auto gfa = (gfa_t)tt_cached_builtin(&gfa_slot_, "kernel32", "GetFileAttributesW");
    return gfa && gfa(name) != 0xFFFFFFFF;
}
/* bytes without the NUL; the size needed with it when buflen (bytes) is too small. Without a trailing backslash
 * except for a root. */
WINAPI ULONG tt_RtlGetCurrentDirectory_U(ULONG buflen, WCHAR *buf)
{
    WCHAR *c = cwd_dir();
    if (!c) return 0;
    tt::UnwindUndo undo_c(c, free);
    size_t n = wlen(c);
    if (n > 3 && c[n - 1] == '\\') c[--n] = 0;
    ULONG r;
    if ((n + 1) * sizeof(WCHAR) > buflen || !buf) r = (ULONG)((n + 1) * sizeof(WCHAR));
    else { memcpy(buf, c, (n + 1) * sizeof(WCHAR)); r = (ULONG)(n * sizeof(WCHAR)); }
    undo_c.end();
    free(c);
    return r;
}
WINAPI NTSTATUS_ tt_RtlSetCurrentDirectory_U(const UNICODE_STRING *dir)
{
    KeepLastError keep;
    if (!dir) return ST_INVALID_PARAMETER;
    if (dir->Length == 0) return ST_OBJECT_NAME_INVALID;
    if (!dir->Buffer) return ST_INVALID_PARAMETER;
    size_t n = dir->Length / sizeof(WCHAR);
    WCHAR *s = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!s) return ST_NO_MEMORY;
    tt::UnwindUndo undo_s(s, free);
    memcpy(s, dir->Buffer, n * sizeof(WCHAR)); s[n] = 0;
    typedef BOOL (WINAPI *scd_t)(const WCHAR *);
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    static const scd_t scd = (scd_t)tt_builtin_lookup("kernel32", "SetCurrentDirectoryW");
    static const gfa_t gfa = (gfa_t)tt_builtin_lookup("kernel32", "GetFileAttributesW");
    auto err_to_status = [](DWORD le) -> NTSTATUS_ {
        if (le == 2 /* ERROR_FILE_NOT_FOUND */) return ST_OBJECT_NAME_NOT_FOUND;
        if (le == 123 /* ERROR_INVALID_NAME */) return ST_OBJECT_NAME_INVALID;
        if (le == 5 /* ERROR_ACCESS_DENIED */) return ST_ACCESS_DENIED;
        return ST_OBJECT_PATH_NOT_FOUND;
    };
    NTSTATUS_ st = ST_SUCCESS;
    DWORD a = gfa ? gfa(s) : 0xFFFFFFFF;
    if (a == 0xFFFFFFFF) st = err_to_status(tt_get_last_error());
    else if (!(a & 0x10)) st = ST_NOT_A_DIRECTORY;
    else {
        /* Win11 26100 (ntdll:path:789,796,803): reopen PEB CurrentDirectoryHandle after scd() succeeds
         * whenever input did not match the prior CWD verbatim (without trailing '\' for non-root paths). */
        bool need_reopen = false;
        if (WCHAR *prev = cwd_dir()) {
            size_t cl = wlen(prev);
            if (cl > 3 && prev[cl - 1] == '\\') cl--;
            need_reopen = (n != cl || memcmp(s, prev, cl * sizeof(WCHAR)) != 0);
            free(prev);
        }
        if (!scd || !scd(s)) st = err_to_status(tt_get_last_error());
        else if (need_reopen) ::tt_cwd_publish_reopen();
    }
    undo_s.end();
    free(s);
    return st;
}
} // namespace

TT_EXPORTS("ntdll", rtl_path,
    TT_X(RtlDetermineDosPathNameType_U), TT_X(RtlIsDosDeviceName_U), TT_X(RtlGetFullPathName_U), TT_X(RtlGetFullPathName_UEx),
    TT_X(RtlDosPathNameToNtPathName_U_WithStatus), TT_X(RtlDosPathNameToNtPathName_U),
    TT_X(RtlDosPathNameToRelativeNtPathName_U_WithStatus), TT_X(RtlDosPathNameToRelativeNtPathName_U), TT_X(RtlReleaseRelativeName),
    TT_X(RtlDoesFileExists_U), TT_X(RtlGetCurrentDirectory_U), TT_X(RtlSetCurrentDirectory_U))
