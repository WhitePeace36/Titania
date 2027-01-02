/*
 * Smaller builtin DLLs: shell32 known folders, ole32, winmm, dwmapi, imm32, version,
 * dbghelp, and a few kernel32/advapi32/msvcrt functions DXVK imports.
 */
#include "user.h"
#define TT_BUILTIN_CACHED(dll, name) __extension__ ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "util/retire_drain.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/take_msg.h"
#include "xwindow.h"
#include "proclist.h"
#include <sys/ioctl.h>
#include <linux/fiemap.h>
#include <linux/fs.h>
#include <linux/falloc.h>
#include "hid.h"
#include "com.h"
#include "util/com_cold.h"
#include "com_server.h"
#include "com_mta_retire.h"
#include "com_moniker.h"
#include "sxs_com.h"
#include "orpc.h"
#include "nt_hook_call.h"
#include "istream.h"
#include "nls.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/box_vec.h"
#include "util/com_identity.h"
#include "util/random.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/poke_rollback.h"
#include "util/k32_alloc.h"
#include "util/com_slots.h"
#include "util/istream_read.h"
#include "util/call_refs.h"
#include "util/guid.h"
#include "util/handle_rights.h"
#include "util/sa_copy.h"
#include "util/dos_attrib.h"
#include "util/open_eintr.h"
#include "util/reg_internal.h"
#include "util/sd_tail.h"
#include "util/volume.h"
#include "util/service_profile.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include "util/win_id.h"
#include "util/tid_fast.h"
#include "util/sysv_lock.h"
#include <initializer_list>
#include <algorithm>
#include <unordered_map>
#include <utility>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <fcntl.h>
#include <time.h>
#include <wctype.h>
#include <errno.h>
#include <signal.h>
#include <new>
extern "C" void tt_com_safe_release(void *);
extern "C" bool tt_custom_kf_get_path(const GUID *id, DWORD flags, WCHAR **out, HRESULT *out_hr);
extern "C" bool tt_shell_known_is_virtual(const GUID *id);

/* ------------------------------------------------------------------ shell32: known folders */

/* Create a directory and missing parents without traversing or accepting symlinks/non-dirs.
 * Returns 0 on creation; -1 with *out_errno set (EEXIST iff final path is a real directory,
 * ENOTDIR if a regular file blocks creation, ELOOP if any component is a symlink). */
static int mkdir_p_nofollow(const char *path, int *out_errno, bool *final_nondir = nullptr, const void *sa = nullptr)
{
    if (final_nondir) *final_nondir = false;
    if (!path || path[0] != '/') { if (out_errno) *out_errno = EINVAL; return -1; }
    int cur = -1;
    const char *p = path;
    size_t plen = tt_prefix ? strlen(tt_prefix) : 0;
    while (plen > 1 && tt_prefix[plen - 1] == '/') plen--;
    if (plen > 0 && strncmp(path, tt_prefix, plen) == 0 && (path[plen] == '/' || path[plen] == '\0')) {
        /* Allow symlinked prefix drive roots (drive_c and dosdevices/<letter>:) as the walk anchor,
         * then enforce O_NOFOLLOW on every component inside the drive. */
        size_t rlen = plen;
        const char *rest = path + plen;
        if (strncmp(rest, "/drive_c", 8) == 0 && (rest[8] == '/' || rest[8] == '\0')) {
            rlen = plen + 8;
        } else if (strncmp(rest, "/dosdevices/", 12) == 0 &&
                   ((rest[12] >= 'a' && rest[12] <= 'z') || (rest[12] >= 'A' && rest[12] <= 'Z')) &&
                   rest[13] == ':' && (rest[14] == '/' || rest[14] == '\0')) {
            rlen = plen + 14;
        }
        std::string root(path, rlen);
        do { cur = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (cur < 0 && errno == EINTR);
        if (cur >= 0) p = path + rlen;
    }
    if (cur < 0) {
        do { cur = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (cur < 0 && errno == EINTR);
        if (cur < 0) { if (out_errno) *out_errno = errno; return -1; }
    }
    std::vector<std::string> comps;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *q = p;
        while (*q && *q != '/') q++;
        std::string comp(p, (size_t)(q - p));
        if (comp == "..") { close(cur); if (out_errno) *out_errno = EACCES; return -1; }
        if (comp != ".") comps.push_back(std::move(comp));
        p = q;
    }
    if (comps.empty()) { close(cur); if (out_errno) *out_errno = EEXIST; return -1; }
    /* one folder of the way: with the descriptor of `sa`, or not at all */
    auto make = [&](const std::string &name) {
        if (mkdirat(cur, name.c_str(), 0755)) return false;
        if (!sa) return true;
        int d;
        do { d = openat(cur, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (d < 0 && errno == EINTR);
        bool kept = d >= 0 && !tt_sd_path_created(d, nullptr, true, sa);
        if (d >= 0) close(d);
        if (kept) return true;
        unlinkat(cur, name.c_str(), AT_REMOVEDIR);
        errno = ENOSPC;
        return false;
    };
    for (size_t i = 0; i + 1 < comps.size(); i++) {
        int next;
        do { next = openat(cur, comps[i].c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next < 0 && errno == EINTR);
        if (next < 0 && errno == ENOENT && strcasecmp(comps[i].c_str(), "nul")) {   /* (making "NUL" makes nothing: run17 sweep215 devname) */
            if (make(comps[i]) || errno == EEXIST) {
                do { next = openat(cur, comps[i].c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next < 0 && errno == EINTR);
            }
        }
        if (next < 0) { int e = errno; close(cur); if (out_errno) *out_errno = e; return -1; }
        close(cur);
        cur = next;
    }
    const std::string &last = comps.back();
    if (make(last)) { close(cur); return 0; }
    int e = errno;
    if (e == EEXIST) {
        struct stat st = {};
        if (fstatat(cur, last.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (S_ISDIR(st.st_mode)) {
                close(cur);
                if (out_errno) *out_errno = EEXIST;
                return -1;
            }
            if (S_ISLNK(st.st_mode)) {
                e = ELOOP;
            } else {
                e = ENOTDIR;
                if (final_nondir) *final_nondir = true;
            }
        } else {
            e = errno;
        }
    }
    close(cur);
    if (out_errno) *out_errno = e;
    return -1;
}

/* create a folder and its missing parents (CSIDL_FLAG_CREATE) */
static void ensure_dir(const char *winpath)
{
    char *u = tt_win_to_unix(winpath);
    if (!u) return;
    mkdir_p_nofollow(u, nullptr);
    free(u);
}

/* a folder redirected or set in ...\Explorer\User Shell Folders (HKCU, or HKLM for the common
 * folders): the shell resolves through that key, as on Windows (registry.cpp seeds it). RegGetValue
 * expands the REG_EXPAND_SZ value. */
static bool shell_folder_value(bool common, const char *name, char *out, size_t n)
{
    WCHAR *wn = tt_u2w(name, -1), buf[MAX_PATH];
    if (!wn) return false;
    DWORD len = sizeof buf;
    LONG r = tt_reg_internal_get_value((HANDLE)(ULONG_PTR)(common ? 0x80000002 : 0x80000001),
                 u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", (const char16_t *)wn,
                 0x6 /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ */, nullptr, buf, &len);
    free(wn);
    if (r || !buf[0]) return false;
    char *u = tt_w2u(buf, -1);
    if (!u) return false;
    snprintf(out, n, "%s", u);
    free(u);
    return true;
}
/* CSIDL -> its User Shell Folders value name (common: in HKLM) */
static const char *shell_folder_name(int csidl, bool *common)
{
    static const struct { int id; bool common; const char *name; } names[] = {
        { 0x00, false, "Desktop" }, { 0x10, false, "Desktop" }, { 0x02, false, "Programs" }, { 0x05, false, "Personal" },
        { 0x06, false, "Favorites" }, { 0x07, false, "Startup" }, { 0x08, false, "Recent" }, { 0x09, false, "SendTo" },
        { 0x0B, false, "Start Menu" }, { 0x0D, false, "My Music" }, { 0x0E, false, "My Video" }, { 0x13, false, "NetHood" },
        { 0x15, false, "Templates" }, { 0x1A, false, "AppData" }, { 0x1B, false, "PrintHood" }, { 0x1C, false, "Local AppData" },
        { 0x20, false, "Cache" }, { 0x21, false, "Cookies" }, { 0x22, false, "History" }, { 0x27, false, "My Pictures" },
        { 0x30, false, "Administrative Tools" }, { 0x3B, false, "CD Burning" },
        { 0x16, true, "Common Start Menu" }, { 0x17, true, "Common Programs" }, { 0x18, true, "Common Startup" },
        { 0x19, true, "Common Desktop" }, { 0x23, true, "Common AppData" }, { 0x2D, true, "Common Templates" },
        { 0x2E, true, "Common Documents" }, { 0x2F, true, "Common Administrative Tools" }, { 0x35, true, "CommonMusic" },
        { 0x36, true, "CommonPictures" }, { 0x37, true, "CommonVideo" },
    };
    for (const auto &e : names) if (e.id == csidl) { *common = e.common; return e.name; }
    return nullptr;
}
/* Profile root override for Default User ((HANDLE)-1) or service accounts (S-1-5-18/19/20);
 * NULL queries the thread's effective token (impersonation token if present, else process token). */
static bool shell_token_profile_root(HANDLE tok, char *out, size_t n)
{
    if (tok == (HANDLE)(LONG_PTR)-1) {
        snprintf(out, n, "C:\\Users\\Default");
        return true;
    }
    return tt_service_profile_root_u8(tok ? tok : (HANDLE)(LONG_PTR)-6, out, n);
}
/* CSIDL -> default Windows location; base: an environment variable (or a literal path) plus a suffix */
/* def: the default location (SHGFP_TYPE_DEFAULT), not a redirection in User Shell Folders */
static bool folder_path(int csidl, char *out, size_t n, bool def = false, bool *out_redirected = nullptr,
                        HANDLE tok = nullptr, const char *tok_prof_in = nullptr)
{
    if (out_redirected) *out_redirected = false;
    /* a 32-bit program on 64-bit Windows (WOW64) gets the (x86) folders for the plain CSIDLs */
#define PF_NATIVE (sizeof(void *) == 4 ? "C:\\Program Files (x86)" : "C:\\Program Files")
    static const struct { int id; const char *base, *sub; } map[] = {
        { 0x00, "USERPROFILE", "\\Desktop" },                                       /* CSIDL_DESKTOP */
        { 0x10, "USERPROFILE", "\\Desktop" },                                       /* CSIDL_DESKTOPDIRECTORY */
        { 0x02, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs" },          /* CSIDL_PROGRAMS */
        { 0x05, "USERPROFILE", "\\Documents" },                                     /* CSIDL_PERSONAL */
        { 0x06, "USERPROFILE", "\\Favorites" },                                     /* CSIDL_FAVORITES */
        { 0x07, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" }, /* CSIDL_STARTUP */
        { 0x08, "APPDATA", "\\Microsoft\\Windows\\Recent" },                        /* CSIDL_RECENT */
        { 0x09, "APPDATA", "\\Microsoft\\Windows\\SendTo" },                        /* CSIDL_SENDTO */
        { 0x0B, "APPDATA", "\\Microsoft\\Windows\\Start Menu" },                    /* CSIDL_STARTMENU */
        { 0x0D, "USERPROFILE", "\\Music" },                                         /* CSIDL_MYMUSIC */
        { 0x0E, "USERPROFILE", "\\Videos" },                                        /* CSIDL_MYVIDEO */
        { 0x13, "APPDATA", "\\Microsoft\\Windows\\Network Shortcuts" },             /* CSIDL_NETHOOD */
        { 0x14, "C:\\windows", "\\Fonts" },                                         /* CSIDL_FONTS */
        { 0x15, "APPDATA", "\\Microsoft\\Windows\\Templates" },                     /* CSIDL_TEMPLATES */
        { 0x16, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu" },            /* CSIDL_COMMON_STARTMENU */
        { 0x17, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs" },  /* CSIDL_COMMON_PROGRAMS */
        { 0x18, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup" },   /* CSIDL_COMMON_STARTUP */
        { 0x19, "C:\\users\\Public", "\\Desktop" },                                /* CSIDL_COMMON_DESKTOPDIRECTORY */
        { 0x1A, "APPDATA", "" },                                                    /* CSIDL_APPDATA */
        { 0x1B, "APPDATA", "\\Microsoft\\Windows\\Printer Shortcuts" },             /* CSIDL_PRINTHOOD */
        { 0x1C, "LOCALAPPDATA", "" },                                               /* CSIDL_LOCAL_APPDATA */
        { 0x20, "LOCALAPPDATA", "\\Microsoft\\Windows\\INetCache" },                /* CSIDL_INTERNET_CACHE */
        { 0x21, "LOCALAPPDATA", "\\Microsoft\\Windows\\INetCookies" },              /* CSIDL_COOKIES */
        { 0x22, "LOCALAPPDATA", "\\Microsoft\\Windows\\History" },                  /* CSIDL_HISTORY */
        { 0x23, "C:\\ProgramData", "" },                                            /* CSIDL_COMMON_APPDATA */
        { 0x24, "C:\\windows", "" },                                                /* CSIDL_WINDOWS */
        { 0x25, "C:\\windows", "\\system32" },                                      /* CSIDL_SYSTEM */
        { 0x29, "C:\\windows", "\\SysWOW64" },                                      /* CSIDL_SYSTEMX86 (64-bit Windows: both bitnesses) */
        { 0x26, PF_NATIVE, "" },                                                    /* CSIDL_PROGRAM_FILES (WOW64: the (x86) one) */
        { 0x2A, "C:\\Program Files (x86)", "" },                                    /* CSIDL_PROGRAM_FILESX86 */
        { 0x27, "USERPROFILE", "\\Pictures" },                                      /* CSIDL_MYPICTURES */
        { 0x28, "USERPROFILE", "" },                                                /* CSIDL_PROFILE */
        { 0x2B, PF_NATIVE, "\\Common Files" },                                      /* CSIDL_PROGRAM_FILES_COMMON */
        { 0x2C, "C:\\Program Files (x86)", "\\Common Files" },                      /* CSIDL_PROGRAM_FILES_COMMONX86 */
        { 0x2D, "C:\\ProgramData", "\\Microsoft\\Windows\\Templates" },             /* CSIDL_COMMON_TEMPLATES */
        { 0x2E, "C:\\users\\Public", "\\Documents" },                              /* CSIDL_COMMON_DOCUMENTS */
        { 0x2F, "C:\\ProgramData", "\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },   /* CSIDL_COMMON_ADMINTOOLS */
        { 0x30, "APPDATA", "\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools" },              /* CSIDL_ADMINTOOLS */
        { 0x35, "C:\\users\\Public", "\\Music" },                                  /* CSIDL_COMMON_MUSIC */
        { 0x36, "C:\\users\\Public", "\\Pictures" },                               /* CSIDL_COMMON_PICTURES */
        { 0x37, "C:\\users\\Public", "\\Videos" },                                 /* CSIDL_COMMON_VIDEO */
        { 0x38, "C:\\windows", "\\Resources" },                                     /* CSIDL_RESOURCES */
        { 0x3B, "LOCALAPPDATA", "\\Microsoft\\Windows\\Burn\\Burn" },                  /* CSIDL_CDBURN_AREA */
    };
    char tok_prof_buf[MAX_PATH * 4] = {};
    const char *tok_prof = tok_prof_in;
    bool has_tok_prof = tok_prof ? (*tok_prof != 0) : shell_token_profile_root(tok, tok_prof_buf, sizeof tok_prof_buf);
    if (!tok_prof && has_tok_prof) tok_prof = tok_prof_buf;
    for (const auto &e : map) {
        if (e.id != (csidl & 0xFF)) continue;
        bool common = false;
        const char *name = shell_folder_name(e.id, &common);
        char def_buf[MAX_PATH * 4] = {};
        if (e.base[1] == ':') {
            snprintf(def_buf, sizeof def_buf, "%s%s", e.base, e.sub);
        } else if (has_tok_prof) {
            const char *mid = !strcmp(e.base, "APPDATA") ? "\\AppData\\Roaming"
                            : !strcmp(e.base, "LOCALAPPDATA") ? "\\AppData\\Local"
                            : "";
            snprintf(def_buf, sizeof def_buf, "%s%s%s", tok_prof, mid, e.sub);
        } else {
            char *v = tt_env_get(e.base);
            if (v) { snprintf(def_buf, sizeof def_buf, "%s%s", v, e.sub); free(v); }
        }
        if (!name || def || (has_tok_prof && !common) || !shell_folder_value(common, name, out, n)) {
            if (!def_buf[0]) return false;
            snprintf(out, n, "%s", def_buf);
        } else if (out_redirected && def_buf[0] && strcasecmp(out, def_buf) != 0) {
            *out_redirected = true;
        }
        return true;
    }
    return false;
}
static bool dir_exists_win(const char *winpath)
{
    char *u = tt_win_to_unix(winpath);
    if (!u) return false;
    struct stat st = {};
    bool ok = (stat(u, &st) == 0 && S_ISDIR(st.st_mode));
    free(u);
    return ok;
}
/* the path is NUL-terminated even on failure; a CSIDL without a file system path (virtual folders,
 * unknown numbers) are E_INVALIDARG; of the flags only SHGFP_TYPE_DEFAULT (bit 0) counts (Windows: 2 is current) */
static bool valid_shell_tok(HANDLE tok)
{
    if (!tok || tok == (HANDLE)(LONG_PTR)-1 || tok == (HANDLE)(LONG_PTR)-4 ||
        tok == (HANDLE)(LONG_PTR)-5 || tok == (HANDLE)(LONG_PTR)-6) return true;
    tt::Ref r = tt::handle(tok, TT_OBJ_CUSTOM);
    return r && r->u.custom.kind == 'K';
}
static WINAPI LONG tt_SHGetFolderPathW(HWND h, int csidl, HANDLE tok, DWORD f, LPWSTR path)
{
    (void)h; char p[MAX_PATH * 4];   /* UTF-8: up to MAX_PATH characters (review F12: cut at 260 bytes) */
    if (!path) return E_INVALIDARG;  /* review F12: wrote through NULL */
    if (!valid_shell_tok(tok)) { tt_set_last_error(ERROR_INVALID_HANDLE); return (LONG)0x80070006u; } /* E_HANDLE */
    if (!tt_mem_writable(path, sizeof(WCHAR))) return E_INVALIDARG;
    if ((csidl & 0xFF) > 0x3D) return E_INVALIDARG;   /* past CSIDL_COMPUTERSNEARME: no such CSIDL, Win11 leaves the buffer alone */
    *path = 0;
    bool redirected = false;
    if (!folder_path(csidl, p, sizeof p, f & 1, &redirected, tok)) return E_INVALIDARG;
    if (csidl & 0x8000) ensure_dir(p);
    else if (redirected && !(f & 1) && !(csidl & 0x4000 /* CSIDL_FLAG_DONT_VERIFY */) && !dir_exists_win(p))
        return (LONG)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    WCHAR out[MAX_PATH] = {};
    int n = tt_utf8_to_utf16(p, -1, out, MAX_PATH);
    out[MAX_PATH - 1] = 0;
    size_t units = (n > 0 && n <= MAX_PATH) ? (size_t)n : (size_t)MAX_PATH;
    if (!tt_mem_writable(path, units * sizeof(WCHAR))) return E_INVALIDARG;
    memcpy(path, out, units * sizeof(WCHAR));
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI LONG tt_SHGetFolderPathA(HWND h, int csidl, HANDLE tok, DWORD f, LPSTR path)
{
    (void)h; char p[MAX_PATH * 4];
    if (!path) return E_INVALIDARG;
    if (!valid_shell_tok(tok)) { tt_set_last_error(ERROR_INVALID_HANDLE); return (LONG)0x80070006u; } /* E_HANDLE */
    if (!tt_mem_writable(path, 1)) return E_INVALIDARG;
    if ((csidl & 0xFF) > 0x3D) return E_INVALIDARG;   /* past CSIDL_COMPUTERSNEARME: no such CSIDL, Win11 leaves the buffer alone */
    char z0 = 0;
    if (!tt_poke_copy(path, &z0, 1)) return E_INVALIDARG;
    bool redirected = false;
    if (!folder_path(csidl, p, sizeof p, f & 1, &redirected, tok)) return E_INVALIDARG;
    if (csidl & 0x8000) ensure_dir(p);
    else if (redirected && !(f & 1) && !(csidl & 0x4000 /* CSIDL_FLAG_DONT_VERIFY */) && !dir_exists_win(p))
        return (LONG)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    tt::UA a(p);   /* the ANSI code page */
    if (!a.c_str()) return (LONG)0x8007000Eu;
    char out[MAX_PATH] = {};
    int n = snprintf(out, MAX_PATH, "%s", a.c_str());
    size_t len = (n >= 0 && n < MAX_PATH) ? (size_t)n + 1 : (size_t)MAX_PATH;
    if (!tt_poke_copy(path, out, len)) return E_INVALIDARG;
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI LONG tt_SHGetFolderPathAndSubDirW(HWND h, int csidl, HANDLE tok, DWORD f, LPCWSTR subdir, LPWSTR path)
{
    (void)h;
    if (!path) return E_INVALIDARG;
    if (!valid_shell_tok(tok)) { tt_set_last_error(ERROR_INVALID_HANDLE); return (LONG)0x80070006u; } /* E_HANDLE */
    if (!tt_mem_writable(path, MAX_PATH * sizeof(WCHAR))) return E_INVALIDARG;
    *path = 0;
    char base[MAX_PATH * 4];
    if (!folder_path(csidl, base, sizeof base, f & 1, nullptr, tok)) return E_INVALIDARG;

    WCHAR base_w[MAX_PATH + 4];
    int bn = tt_utf8_to_utf16(base, -1, base_w, MAX_PATH + 1);
    if (bn <= 0) return (LONG)0x800700CEu; /* HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE) */
    size_t blen = (size_t)(bn - 1);
    while (blen > 3 && (base_w[blen - 1] == '\\' || base_w[blen - 1] == '/')) blen--;
    base_w[blen] = 0;

    std::u16string combined((const char16_t *)base_w, blen);
    if (subdir) {
        std::u16string sub;
        tt_probe_str_status st = tt_peek_cstr_u16(subdir, sub, MAX_PATH + 4, false);
        if (st == TT_PROBE_STR_TOO_LONG) return (LONG)0x800700CEu;
        if (st == TT_PROBE_STR_OOM) return (LONG)0x8007000Eu;
        if (st != TT_PROBE_STR_OK) return E_INVALIDARG;
        if (!sub.empty()) {
            for (auto &ch : sub) {
                if (ch == u'/') ch = u'\\';
                if (ch == u':' || ch == u'*' || ch == u'?' || ch == u'"' || ch == u'<' || ch == u'>' || ch == u'|')
                    return E_INVALIDARG;
            }
            /* Reject any '..' traversal segment so subdir cannot escape the CSIDL base */
            size_t pos = 0;
            while (pos < sub.size()) {
                while (pos < sub.size() && sub[pos] == u'\\') pos++;
                size_t seg_start = pos;
                while (pos < sub.size() && sub[pos] != u'\\') pos++;
                size_t seg_len = pos - seg_start;
                if (seg_len == 2 && sub[seg_start] == u'.' && sub[seg_start + 1] == u'.')
                    return E_INVALIDARG;
            }
            size_t start = 0;
            while (start < sub.size() && sub[start] == u'\\') start++;
            if (start < sub.size()) {
                if (!combined.empty() && combined.back() != u'\\') combined.push_back(u'\\');
                combined.append(sub, start, sub.size() - start);
            }
            while (combined.size() > 3 && combined.back() == u'\\') combined.pop_back();
        }
    }
    if (combined.size() + 1 > MAX_PATH) return (LONG)0x800700CEu; /* HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE) */
    if (path) {
        memcpy(path, combined.c_str(), (combined.size() + 1) * sizeof(WCHAR));
    }
    if (csidl & 0x4000 /* CSIDL_FLAG_DONT_VERIFY */) return S_OK;

    tt::U8 full_u8((const WCHAR *)combined.c_str());
    if (!full_u8.c_str()) return (LONG)0x8007000Eu;
    char *unix_p = tt_win_to_unix(full_u8.c_str());
    struct stat st = {};
    if (unix_p && stat(unix_p, &st) == 0) {
        free(unix_p);
        if (!S_ISDIR(st.st_mode)) return (LONG)0x8007010Bu; /* HRESULT_FROM_WIN32(ERROR_DIRECTORY) */
        tt_set_last_error(0);
        return S_OK;
    }
    if (!(csidl & 0x8000 /* CSIDL_FLAG_CREATE */)) {
        free(unix_p);
        return (LONG)0x80070003u; /* HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) */
    }
    ensure_dir(full_u8.c_str());
    bool exists = unix_p && stat(unix_p, &st) == 0 && S_ISDIR(st.st_mode);
    free(unix_p);
    return exists ? S_OK : E_FAIL;
}
static WINAPI LONG tt_SHGetFolderPathAndSubDirA(HWND h, int csidl, HANDLE tok, DWORD f, LPCSTR subdir, LPSTR path)
{
    if (path) {
        char z0 = 0;
        if (!tt_mem_writable(path, MAX_PATH) || !tt_poke_copy(path, &z0, 1)) return E_INVALIDARG;
    }
    std::u16string sub_w;
    const WCHAR *sub_ptr = nullptr;
    if (subdir) {
        std::string tmp;
        tt_probe_str_status st = tt_peek_cstr_u8(subdir, tmp, MAX_PATH + 4, false);
        if (st == TT_PROBE_STR_TOO_LONG) return (LONG)0x800700CEu;
        if (st == TT_PROBE_STR_OOM) return (LONG)0x8007000Eu;
        if (st != TT_PROBE_STR_OK) return E_INVALIDARG;
        if (!tmp.empty()) {
            WCHAR *w = tt_acp2w(tmp.c_str(), -1);
            if (!w) return (LONG)0x8007000Eu;
            sub_w = (const char16_t *)w;
            free(w);
            sub_ptr = (const WCHAR *)sub_w.c_str();
        }
    }
    WCHAR wpath[MAX_PATH] = {};
    LONG hr = tt_SHGetFolderPathAndSubDirW(h, csidl, tok, f, sub_ptr, path ? wpath : nullptr);
    if (path && wpath[0]) {
        tt::U8 u8(wpath);
        if (!u8.c_str()) return (LONG)0x8007000Eu;
        tt::UA a(u8.c_str());
        if (!a.c_str()) return (LONG)0x8007000Eu;
        size_t len = strlen(a.c_str()) + 1;
        if (len > MAX_PATH) {
            char z0 = 0;
            (void)tt_poke_copy(path, &z0, 1);
            return (LONG)0x800700CEu;
        }
        if (!tt_poke_copy(path, a.c_str(), len)) return E_INVALIDARG;
    }
    return hr;
}
extern "C" { void tt_progman_dde_ensure(void); }

static WINAPI BOOL tt_SHGetSpecialFolderPathW(HWND h, LPWSTR p, int csidl, BOOL c)
{
    int base_csidl = csidl & 0xFF;
    if (base_csidl == 2 /* CSIDL_PROGRAMS */ || base_csidl == 0x17 /* CSIDL_COMMON_PROGRAMS */)
        tt_progman_dde_ensure();
    BOOL ok = tt_SHGetFolderPathW(h, csidl | (c ? 0x8000 : 0), NULL, 0, p) == S_OK;
    if (!ok) tt_set_last_error(0);
    return ok;
}
static WINAPI BOOL tt_SHGetSpecialFolderPathA(HWND h, LPSTR p, int csidl, BOOL c)
{
    int base_csidl = csidl & 0xFF;
    if (base_csidl == 2 /* CSIDL_PROGRAMS */ || base_csidl == 0x17 /* CSIDL_COMMON_PROGRAMS */)
        tt_progman_dde_ensure();
    BOOL ok = tt_SHGetFolderPathA(h, csidl | (c ? 0x8000 : 0), NULL, 0, p) == S_OK;
    if (!ok) tt_set_last_error(0);
    return ok;
}
static WINAPI LONG tt_SHGetKnownFolderPath(const GUID *id, DWORD f, HANDLE tok, LPWSTR *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (LPWSTR)NULL)) return E_INVALIDARG;
    GUID gid{};
    if (!id || !tt_peek_copy(&gid, id, sizeof(gid))) return E_INVALIDARG;
    if ((f & 0x200u /* KF_FLAG_NOT_PARENT_RELATIVE */) && !(f & 0x400u /* KF_FLAG_DEFAULT_PATH */)) return E_INVALIDARG;
    if (f & 0x80000000u /* KF_FLAG_ALIAS_ONLY */) return E_INVALIDARG;   /* Win11: rejected for every folder */
    if (!valid_shell_tok(tok)) { tt_set_last_error(0); return (LONG)0x80070006u; } /* E_HANDLE */
    static const struct { GUID id; int csidl; const char *path; const char *reg; bool x64_only; } kf[] = {
        { { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } }, 0x1A, NULL, NULL, false },   /* RoamingAppData */
        { { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } }, 0x1C, NULL, NULL, false },   /* LocalAppData */
        { { 0xA520A1A4, 0x1780, 0x4FF6, { 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16 } }, -1, "USERPROFILE\\AppData\\LocalLow", NULL, false },   /* LocalAppDataLow */
        { { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } }, 0x05, NULL, NULL, false },    /* Documents */
        { { 0x4C5C32FF, 0xBB9D, 0x43B0, { 0xB5, 0xB4, 0x2D, 0x72, 0xE5, 0x4E, 0xAA, 0xA4 } }, -1, "USERPROFILE\\Saved Games", "{4C5C32FF-BB9D-43b0-B5B4-2D72E54EAAA4}", false },   /* SavedGames */
        { { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } }, 0x23, NULL, NULL, false },   /* ProgramData */
        { { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } }, 0x28, NULL, NULL, false },   /* Profile */
        { { 0xB4BFCC3A, 0xDB2C, 0x424C, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } }, 0x10, NULL, NULL, false },    /* Desktop */
        { { 0x374DE290, 0x123F, 0x4565, { 0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B } }, -1, "USERPROFILE\\Downloads", "{374DE290-123F-4565-9164-39C4925E467B}", false },   /* Downloads */
        { { 0x5CD7AEE2, 0x2219, 0x4A67, { 0xB8, 0x5D, 0x6C, 0x9C, 0xE1, 0x56, 0x60, 0xCB } }, -1, "LOCALAPPDATA\\Programs", NULL, false },          /* UserProgramFiles */
        { { 0xBCBD3057, 0xCA5C, 0x4622, { 0xB4, 0x2D, 0xBC, 0x56, 0xDB, 0x0A, 0xE5, 0x16 } }, -1, "LOCALAPPDATA\\Programs\\Common", NULL, false },  /* UserProgramFilesCommon */
        { { 0x905E63B6, 0xC1BF, 0x494E, { 0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A } }, 0x26, NULL, NULL, false },   /* ProgramFiles */
        { { 0x7C5A40EF, 0xA0FB, 0x4BFC, { 0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E } }, 0x2A, NULL, NULL, false },   /* ProgramFilesX86 */
        { { 0x6D809377, 0x6AF0, 0x444B, { 0x89, 0x57, 0xA3, 0x77, 0x3F, 0x02, 0x20, 0x0E } }, -1, "C:\\Program Files", NULL, true },   /* ProgramFilesX64 */
        { { 0xF7F1ED05, 0x9F6D, 0x47A2, { 0xAA, 0xAE, 0x29, 0xD3, 0x17, 0xC6, 0xF0, 0x66 } }, 0x2B, NULL, NULL, false },   /* ProgramFilesCommon */
        { { 0xDE974D24, 0xD9C6, 0x4D3E, { 0xBF, 0x91, 0xF4, 0x45, 0x51, 0x20, 0xB9, 0x17 } }, 0x2C, NULL, NULL, false },   /* ProgramFilesCommonX86 */
        { { 0x6365D5A7, 0x0F0D, 0x45E5, { 0x87, 0xF6, 0x0D, 0xA5, 0x6B, 0x6A, 0x4F, 0x7D } }, -1, "C:\\Program Files\\Common Files", NULL, true },   /* ProgramFilesCommonX64 */
        { { 0xF38BF404, 0x1D43, 0x42F2, { 0x93, 0x05, 0x67, 0xDE, 0x0B, 0x28, 0xFC, 0x23 } }, 0x24, NULL, NULL, false },   /* Windows */
        { { 0x1AC14E77, 0x02E7, 0x4E5D, { 0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7 } }, 0x25, NULL, NULL, false },   /* System */
        { { 0xD65231B0, 0xB2F1, 0x4857, { 0xA4, 0xCE, 0xA8, 0xE7, 0xC6, 0xEA, 0x7D, 0x27 } }, -1, "C:\\windows\\SysWOW64", NULL, false },   /* SystemX86 */
        { { 0x33E28130, 0x4E1E, 0x4676, { 0x83, 0x5A, 0x98, 0x39, 0x5C, 0x3B, 0xC3, 0xBB } }, 0x27, NULL, NULL, false },    /* Pictures */
        { { 0x4BD8D571, 0x6D19, 0x48D3, { 0xBE, 0x97, 0x42, 0x22, 0x20, 0x08, 0x0E, 0x43 } }, 0x0D, NULL, NULL, false },    /* Music */
        { { 0x18989B1D, 0x99B5, 0x455B, { 0x84, 0x1C, 0xAB, 0x7C, 0x74, 0xE4, 0xDD, 0xFC } }, 0x0E, NULL, NULL, false },    /* Videos */
        { { 0xFD228CB7, 0xAE11, 0x4AE3, { 0x86, 0x4C, 0x16, 0xF3, 0x91, 0x0A, 0xB8, 0xFE } }, 0x14, NULL, NULL, false },   /* Fonts */
        { { 0xA77F5D77, 0x2E2B, 0x44C3, { 0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51 } }, 0x02, NULL, NULL, false },   /* Programs */
        { { 0x0139D44E, 0x6AFE, 0x49F2, { 0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8 } }, 0x17, NULL, NULL, false },   /* CommonPrograms */
        { { 0x625B53C3, 0xAB48, 0x4EC1, { 0xBA, 0x1F, 0xA1, 0xEF, 0x41, 0x46, 0xFC, 0x19 } }, 0x0B, NULL, NULL, false },   /* StartMenu */
        { { 0xA4115719, 0xD62E, 0x491D, { 0xAA, 0x7C, 0xE7, 0x4B, 0x8B, 0xE3, 0xB0, 0x67 } }, 0x16, NULL, NULL, false },   /* CommonStartMenu */
        { { 0xB97D20BB, 0xF46A, 0x4C97, { 0xBA, 0x10, 0x5E, 0x36, 0x08, 0x43, 0x08, 0x54 } }, 0x07, NULL, NULL, false },   /* Startup */
        { { 0x82A5EA35, 0xD9CD, 0x47C5, { 0x96, 0x29, 0xE1, 0x5D, 0x2F, 0x71, 0x4E, 0x6E } }, 0x18, NULL, NULL, false },   /* CommonStartup */
        { { 0xC4AA340D, 0xF20F, 0x4863, { 0xAF, 0xEF, 0xF8, 0x7E, 0xF2, 0xE6, 0xBA, 0x25 } }, 0x19, NULL, NULL, false },   /* PublicDesktop */
        { { 0xED4824AF, 0xDCE4, 0x45A8, { 0x81, 0xE2, 0xFC, 0x79, 0x65, 0x08, 0x36, 0x34 } }, 0x2E, NULL, NULL, false },   /* PublicDocuments */
        { { 0x3D644C9B, 0x1FB8, 0x4F30, { 0x9B, 0x45, 0xF6, 0x70, 0x23, 0x5F, 0x79, 0xC0 } }, -1, "C:\\users\\Public\\Downloads", NULL, false },   /* PublicDownloads */
        { { 0xDEBF2536, 0xE1A8, 0x4C59, { 0xB6, 0xA2, 0x41, 0x45, 0x86, 0x47, 0x6A, 0xEA } }, -1, "C:\\ProgramData\\Microsoft\\Windows\\GameExplorer", NULL, false },   /* PublicGameTasks */
        { { 0x48DAF80B, 0xE6CF, 0x4F4E, { 0xB8, 0x00, 0x0E, 0x69, 0xD8, 0x4E, 0xE3, 0x84 } }, -1, "C:\\users\\Public\\Libraries", NULL, false },   /* PublicLibraries */
        { { 0x3214FAB5, 0x9757, 0x4298, { 0xBB, 0x61, 0x92, 0xA9, 0xDE, 0xAA, 0x44, 0xFF } }, 0x35, NULL, NULL, false },   /* PublicMusic */
        { { 0xB6EBFB86, 0x6907, 0x413C, { 0x9A, 0xF7, 0x4F, 0xC2, 0xAB, 0xF0, 0x7C, 0xC5 } }, 0x36, NULL, NULL, false },   /* PublicPictures */
        { { 0xE555AB60, 0x153B, 0x4D17, { 0x9F, 0x04, 0xA5, 0xFE, 0x99, 0xFC, 0x15, 0xEC } }, -1, "C:\\ProgramData\\Microsoft\\Windows\\Ringtones", NULL, false },   /* PublicRingtones */
        { { 0x2400183A, 0x6185, 0x49FB, { 0xA2, 0xD8, 0x4A, 0x39, 0x2A, 0x60, 0x2B, 0xA3 } }, 0x37, NULL, NULL, false },   /* PublicVideos */
        { { 0x9E52AB10, 0xF80D, 0x49DF, { 0xAC, 0xB8, 0x43, 0x30, 0xF5, 0x68, 0x78, 0x55 } }, 0x3B, NULL, NULL, false },   /* CDBurning */
        { { 0x8AD10C31, 0x2ADB, 0x4296, { 0xA8, 0xF7, 0xE4, 0x70, 0x12, 0x32, 0xC9, 0x72 } }, 0x38, NULL, NULL, false },   /* ResourceDir */
        { { 0xDFDF76A2, 0xC82A, 0x4D63, { 0x90, 0x6A, 0x56, 0x44, 0xAC, 0x45, 0x73, 0x85 } }, -1, "C:\\users\\Public", NULL, false },   /* Public */
        { { 0x0762D272, 0xC50A, 0x4BB0, { 0xA3, 0x82, 0x69, 0x7D, 0xCD, 0x72, 0x9B, 0x80 } }, -1, "C:\\users", NULL, false },           /* UserProfiles */
        { { 0xA63293E8, 0x664E, 0x48DB, { 0xA0, 0x79, 0xDF, 0x75, 0x9E, 0x05, 0x09, 0xF7 } }, 0x15, NULL, NULL, false },   /* Templates */
        { { 0xC5ABBF53, 0xE17F, 0x4121, { 0x89, 0x00, 0x86, 0x62, 0x6F, 0xC2, 0xC9, 0x73 } }, 0x13, NULL, NULL, false },   /* NetHood */
        { { 0x9274BD8D, 0xCFD1, 0x41C3, { 0xB3, 0x5E, 0xB1, 0x3F, 0x55, 0xA7, 0x58, 0xF4 } }, 0x1B, NULL, NULL, false },   /* PrintHood */
        { { 0xAE50C081, 0xEBD2, 0x438A, { 0x86, 0x55, 0x8A, 0x09, 0x2E, 0x34, 0x98, 0x7A } }, 0x08, NULL, NULL, false },   /* Recent */
        { { 0x8983036C, 0x27C0, 0x404B, { 0x8F, 0x08, 0x10, 0x2D, 0x10, 0xDC, 0xFD, 0x74 } }, 0x09, NULL, NULL, false },   /* SendTo */
        { { 0x1777F761, 0x68AD, 0x4D8A, { 0x87, 0xBD, 0x30, 0xB7, 0x59, 0xFA, 0x33, 0xDD } }, 0x06, NULL, NULL, false },   /* Favorites */
        { { 0x352481E8, 0x33BE, 0x4251, { 0xBA, 0x85, 0x60, 0x07, 0xCA, 0xED, 0xCF, 0x9D } }, 0x20, NULL, NULL, false },   /* InternetCache */
        { { 0x2B0F765D, 0xC0E9, 0x4171, { 0x90, 0x8E, 0x08, 0xA6, 0x11, 0xB8, 0x4F, 0xF6 } }, 0x21, NULL, NULL, false },   /* Cookies */
        { { 0xD9DC8A3B, 0xB784, 0x432E, { 0xA7, 0x81, 0x5A, 0x11, 0x30, 0xA7, 0x59, 0x63 } }, 0x22, NULL, NULL, false },   /* History */
        { { 0x724EF170, 0xA42D, 0x4FEF, { 0x9F, 0x26, 0xB6, 0x0E, 0x84, 0x6F, 0xBA, 0x4F } }, 0x30, NULL, NULL, false },   /* AdminTools */
        { { 0xD0384E7D, 0xBAC3, 0x4797, { 0x8F, 0x14, 0xCB, 0xA2, 0x29, 0xB3, 0x92, 0xB5 } }, 0x2F, NULL, NULL, false },   /* CommonAdminTools */
        { { 0xB94237E7, 0x57AC, 0x4347, { 0x91, 0x51, 0xB0, 0x8C, 0x6C, 0x32, 0xD1, 0xF7 } }, 0x2D, NULL, NULL, false },   /* CommonTemplates */
        { { 0xDE92C1C7, 0x837F, 0x4F69, { 0xA3, 0xBB, 0x86, 0xE6, 0x31, 0x20, 0x4A, 0x23 } }, -1, "USERPROFILE\\Music\\Playlists", NULL, false },                /* Playlists */
        { { 0x054FAE61, 0x4DD8, 0x4787, { 0x80, 0xB6, 0x09, 0x02, 0x20, 0xC4, 0xB7, 0x00 } }, -1, "LOCALAPPDATA\\Microsoft\\Windows\\GameExplorer", NULL, false }, /* GameTasks */
    };
    char p[MAX_PATH * 4], tok_prof[MAX_PATH * 4] = {};
    bool has_tok_prof = shell_token_profile_root(tok, tok_prof, sizeof tok_prof);
    bool found = false, create = (f & 0x8000u /* KF_FLAG_CREATE */) != 0;
    bool dont_verify = (f & 0x4000u /* KF_FLAG_DONT_VERIFY */) != 0;
    bool def_path = (f & 0x0400u /* KF_FLAG_DEFAULT_PATH */) != 0;
    for (const auto &k : kf) {
        if (memcmp(&k.id, &gid, sizeof(GUID)) != 0) continue;
        /* Win11 26100 (shell32:shellpath:1990,2001): the X64 program folders are not supported for 32-bit
         * programs on 64-bit Windows: return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND). */
        if (sizeof(void *) == 4 && k.x64_only) return (LONG)0x80070002u;
        if (k.reg && !def_path && !has_tok_prof && shell_folder_value(false, k.reg, p, sizeof p)) found = true;
        else if (k.csidl >= 0) found = folder_path(k.csidl, p, sizeof p, def_path, nullptr, tok, has_tok_prof ? tok_prof : "");
        else if (!strncmp(k.path, "USERPROFILE", 11)) {
            if (has_tok_prof) { snprintf(p, sizeof p, "%s%s", tok_prof, k.path + 11); found = true; }
            else { char *v = tt_env_get("USERPROFILE"); if (v) { snprintf(p, sizeof p, "%s%s", v, k.path + 11); free(v); found = true; } }
        } else if (!strncmp(k.path, "LOCALAPPDATA", 12)) {
            if (has_tok_prof) { snprintf(p, sizeof p, "%s\\AppData\\Local%s", tok_prof, k.path + 12); found = true; }
            else { char *v = tt_env_get("LOCALAPPDATA"); if (v) { snprintf(p, sizeof p, "%s%s", v, k.path + 12); free(v); found = true; } }
        } else { snprintf(p, sizeof p, "%s", k.path); found = true; }
        if (found) {
            if (create) ensure_dir(p);
            if (!dont_verify && !dir_exists_win(p)) return (LONG)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
        }
        break;
    }
    if (!found) {
        HRESULT chr = E_FAIL;
        if (tt_custom_kf_get_path(&gid, f, out, &chr)) return chr;
        if (tt_shell_known_is_virtual(&gid)) return E_FAIL;
        return (LONG)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    }
    WCHAR *w = tt_u2w(p, -1);
    if (!w) return E_OUTOFMEMORY;
    size_t l = (tt_wcslen(w) + 1) * 2;
    LPWSTR res = (LPWSTR)tt_CoTaskMemAlloc(l);
    if (!res) { free(w); return E_OUTOFMEMORY; }
    memcpy(res, w, l); free(w);
    if (!tt_poke(out, res)) { tt_CoTaskMemFree(res); return E_INVALIDARG; }
    return S_OK;
}
static WINAPI LONG tt_SHCreateDirectoryExW(HWND h, LPCWSTR p, const void *sa)
{
    (void)h;
    if (!p) { tt_set_last_error(161 /* ERROR_BAD_PATHNAME */); return 161; }
    std::u16string wp;
    bool oom = false;
    if (!tt_peek_guest_wstr(p, wp, false, &oom)) {
        DWORD err = oom ? 8u : 998u /* ERROR_NOACCESS */;
        tt_set_last_error(err);
        return (LONG)err;
    }
    if (wp.empty()) { tt_set_last_error(161 /* ERROR_BAD_PATHNAME */); return 161; }
    bool qualified = ((wp.size() >= 3 && wp[0] && wp[1] == u':' && wp[2] == u'\\') ||
                      (wp.size() >= 2 && wp[0] == u'\\' && wp[1] == u'\\'));
    if (!qualified) { tt_set_last_error(161 /* ERROR_BAD_PATHNAME */); return 161; }
    for (char16_t ch : wp)
        if (ch == u'/') { tt_set_last_error(ERROR_PATH_NOT_FOUND); return ERROR_PATH_NOT_FOUND; }
    tt_sa_copy own;   /* one copy for every folder of the way */
    if (DWORD bad = own.check(sa)) { tt_set_last_error(bad); return (LONG)bad; }
    char *a = tt_w2u(reinterpret_cast<const WCHAR *>(wp.c_str()), -1);
    if (!a) { tt_set_last_error(8); return 8; }
    /* "C:\dir\NUL": the folders above it, never a folder NUL, and success, as CreateDirectory */
    char dev[8];
    bool device = tt_path_device(a, dev) != 0;
    if (device) { char *end = a + strlen(a); while (end > a && end[-1] != '\\' && end[-1] != '/') end--; *end = 0; }
    char *u = tt_win_to_unix(a); free(a);
    if (!u || !*u) { free(u); tt_set_last_error(161); return 161; }
    int e = 0;
    bool final_file = false;
    int r = mkdir_p_nofollow(u, &e, &final_file, sa);
    free(u);
    DWORD err = r == 0 || (device && e == EEXIST) ? 0 : (e == EEXIST || (final_file && !device)) ? ERROR_ALREADY_EXISTS
              : e == ENOSPC ? 112 /* ERROR_DISK_FULL */ : ERROR_PATH_NOT_FOUND;
    tt_set_last_error(err);
    return (LONG)err;
}
static WINAPI int tt_SHCreateDirectory(HWND h, LPCWSTR p)
{
    return (int)tt_SHCreateDirectoryExW(h, p, NULL);
}   /* shell32 #165 */
static WINAPI LONG tt_SHCreateDirectoryExA(HWND h, LPCSTR p, void *sa)
{
    if (!p) { tt_set_last_error(161 /* ERROR_BAD_PATHNAME */); return 161; }
    std::string ap;
    bool oom = false;
    if (!tt_peek_guest_astr(p, ap, false, &oom)) {
        DWORD err = oom ? 8u : 998u /* ERROR_NOACCESS */;
        tt_set_last_error(err);
        return (LONG)err;
    }
    if (ap.empty()) { tt_set_last_error(161 /* ERROR_BAD_PATHNAME */); return 161; }
    WCHAR *w = tt_acp2w(ap.c_str(), -1);
    if (!w) { tt_set_last_error(8); return 8; }
    LONG r = tt_SHCreateDirectoryExW(h, w, sa); free(w); return r;
}
/* A command line split into arguments by the C runtime's rules, in one block from alloc (argv, then the strings).
 * ucrt: the VC++ 2008+ runtime (ucrtbase); else msvcrt.dll's, which CommandLineToArgvW shares.
 * The program name (argv[0]) has no escapes: msvcrt.dll and CommandLineToArgvW take a leading quote to the next
 * one (the next argument may follow at once: "C:\a.exe"x), else up to a blank; the UCRT toggles on every quote up to
 * a blank outside quotes ("C:\a b"x is "C:\a bx"). A blank at the start makes it empty.
 * The others: 2n backslashes + quote are n backslashes and a quote toggle, 2n+1 backslashes + quote n backslashes
 * and a literal quote, other backslashes as they are. "" inside quotes is a literal quote: msvcrt.dll and
 * CommandLineToArgvW leave the quotes with it ("a""b c" is a"b and c, three quotes outside quotes one literal
 * quote), the UCRT stays inside (a"b c). Only space and tab separate.
 * quoted (optional, n / 2 + 3 entries): which arguments after argv[0] had a quoted part (msvcrt.dll expands no
 * wildcards there). */
extern "C" WCHAR **tt_cmdline_to_argv(const WCHAR *cl, bool ucrt, int *argc, void *(*alloc)(size_t), bool *quoted)
{
    size_t n = tt_wcslen(cl);
    /* at most n / 2 + 2 arguments (each one after argv[0] takes a character and a blank before the next) and the
     * NULL; the strings are no longer than the line, plus a terminator each */
    size_t np = n / 2 + 3;
    WCHAR **argv = (WCHAR **)alloc(sizeof(WCHAR *) * np + (n + np + 1) * sizeof(WCHAR));
    if (!argv) return NULL;
    WCHAR *o = (WCHAR *)(argv + np);
    const WCHAR *p = cl;
    int c = 0;
    argv[c++] = o;
    if (ucrt) {
        bool q = false; WCHAR ch;
        do {
            if (*p == '"') { q = !q; ch = *p++; continue; }
            *o++ = *p; ch = *p++;
        } while (ch && (q || (ch != ' ' && ch != '\t')));
        if (!ch) p--;          /* the terminator was copied */
        else o[-1] = 0;        /* the blank becomes it */
    } else {
        if (*p == '"') { p++; while (*p && *p != '"') *o++ = *p++; if (*p) p++; }
        else { while (*p > ' ') *o++ = *p++; if (*p) p++; }
        *o++ = 0;
    }
    bool q = false;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (quoted) quoted[c] = false;
        argv[c++] = o;
        for (;;) {
            bool copy = true; size_t bs = 0;
            while (*p == '\\') { p++; bs++; }
            if (*p == '"') {
                if (!(bs & 1)) {
                    bool dbl = q && p[1] == '"';
                    if (dbl) p++;      /* the second quote is the literal one */
                    else { copy = false; if (quoted) quoted[c - 1] = true; }
                    if (!dbl || !ucrt) q = !q;
                }
                bs /= 2;
            }
            while (bs--) *o++ = '\\';
            if (!*p || (!q && (*p == ' ' || *p == '\t'))) break;
            if (copy) *o++ = *p;
            p++;
        }
        *o++ = 0;
    }
    argv[c] = NULL;
    *argc = c;
    return argv;
}
static void *local_alloc_fixed(size_t n) { return tt_local_alloc(n, false); }
static WINAPI LPWSTR *tt_CommandLineToArgvW(LPCWSTR cl, int *argc)
{
    if (!argc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (!tt_mem_writable(argc, sizeof *argc)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return NULL; }
    std::u16string cl_snap;
    bool oom = false;
    if (cl && !tt_peek_guest_wstr(cl, cl_snap, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return NULL;
    }
    if (cl_snap.empty()) {   /* an empty line: the program's path, one argument */
        auto gmfn = TT_BUILTIN_FN("kernel32", GetModuleFileNameW, DWORD, HMODULE, WCHAR *, DWORD);
        std::vector<WCHAR> self;
        size_t cap = MAX_PATH + 1;
        DWORD l = 0;
        for (;;) {
            if (cap > (size_t)0x7FFFFFFFu || !tt::try_vec_grow(self, cap)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return NULL;
            }
            self.resize(cap);
            l = gmfn(NULL, self.data(), (DWORD)cap);
            if (l < cap) break;
            size_t next = 0;
            if (__builtin_mul_overflow(cap, (size_t)2u, &next)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return NULL;
            }
            cap = next;
        }
        self[l] = 0;
        size_t n = tt_wcslen(self.data());
        WCHAR **argv = (WCHAR **)tt_local_alloc(sizeof(WCHAR *) * 2 + (n + 1) * 2, false);
        if (!argv) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        argv[0] = (WCHAR *)(argv + 2); memcpy(argv[0], self.data(), (n + 1) * 2); argv[1] = NULL;
        int one = 1;
        if (!tt_probe_poke_copy(argc, &one, sizeof one)) {
            tt_LocalFree(argv);
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return NULL;
        }
        tt_set_last_error(0);   /* Windows reports success as 0 (oracle) */
        return argv;
    }
    /* the caller frees the result with LocalFree. Bug: "" inside quotes stayed inside (the UCRT's rule), so
     * "a""b c" was one argument where Windows makes two, and """ outside quotes opened a quoted string */
    int out_argc = 0;
    WCHAR **argv = tt_cmdline_to_argv(reinterpret_cast<const WCHAR *>(cl_snap.c_str()), false, &out_argc, local_alloc_fixed, NULL);
    if (!argv) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (!tt_probe_poke_copy(argc, &out_argc, sizeof out_argc)) {
        tt_LocalFree(argv);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return NULL;
    }
    tt_set_last_error(0);
    return argv;
}
bool tt_admin_enabled(void);   /* security.cpp */
static WINAPI BOOL tt_IsUserAnAdmin(void) { return tt_admin_enabled(); }   /* wrapper for CheckTokenMembership(NULL, Administrators) */

TT_EXPORTS("shell32", shell32,
    TT_X(SHGetFolderPathW), TT_X(SHGetFolderPathA), TT_X(SHGetFolderPathAndSubDirW), TT_X(SHGetFolderPathAndSubDirA),
    TT_X(SHGetSpecialFolderPathW), TT_X(SHGetSpecialFolderPathA), TT_X(SHGetKnownFolderPath),
    TT_X(SHCreateDirectoryExW), TT_X(SHCreateDirectoryExA), TT_X(SHCreateDirectory), { "#165", (void *)tt_SHCreateDirectory }, TT_X(CommandLineToArgvW), TT_X(IsUserAnAdmin))

/* ------------------------------------------------------------------ ole32 */

/* Apartments: each thread joins the MTA or its own STA (COINIT_APARTMENTTHREADED); the first STA
 * is the main STA. Joining with the other model fails with RPC_E_CHANGED_MODE, as on Windows. */
enum { APT_STA = 0, APT_MTA = 1, APT_MAINSTA = 3 };
static __thread int com_init;
static __thread int com_apt = -1;
static __thread tt::IUnknown *com_msg_filter;
tt::IUnknown *tt_com_current_message_filter(void) { return com_msg_filter; }
static int mta_users;           /* threads initialised into the MTA (implicit MTA for the others) */
static int g_com_apt_count;     /* total threads with an active COM apartment (STA + MTA) */
static bool main_sta_taken;
static bool com_security_set;   /* CoInitializeSecurity was called (or COM marshaling initialized default security); until the process' last apartment ends */
struct ComThreadHolds {
    int32_t apt_refs;
    int32_t mta_refs;
    int32_t main_sta;
};
static __thread ComThreadHolds com_holds;
int32_t tt_com_retired_mta_drops = 0;
static void com_drain_retired_mta(void);
void tt_com_mta_usage(int d);
void tt_com_revoke_apartment(long apt);
bool tt_com_has_any_apartment(void);
/* Drained strictly at unlocked COM/WinRT entry points & thread exit (never global TT_RETIRE_DRAIN_HOOK:
 * decrementing mta_users 1->0 invokes tt_com_revoke_apartment(0) -> guest COM Release + FreeLibrary/DllMain). */
WINAPI __attribute__((noinline, cold)) void tt_com_mta_drain_retired_slow(void)
{
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;
    int32_t rem = 0;
    tt::UnwindUndo rearm(nullptr, [](void *p) {
        int32_t left = (int32_t)(intptr_t)p;
        if (left > 0) __atomic_add_fetch(&tt_com_retired_mta_drops, left, __ATOMIC_RELEASE);
    }, /*at_end=*/true);
    {
        tt::NoStop ns;
        rem = __atomic_exchange_n(&tt_com_retired_mta_drops, 0, __ATOMIC_ACQ_REL);
        if (rem > 0) rearm.held((void *)(intptr_t)rem);
    }
    while (rem > 0) {
        bool revoke_mta = false;
        {
            tt::NoStop ns;
            rem--;
            rearm.held((void *)(intptr_t)rem);
            revoke_mta = (__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL) == 0);
        }
        if (revoke_mta) {
            tt_com_revoke_apartment(0);
            if (!tt_com_has_any_apartment()) __atomic_store_n(&com_security_set, false, __ATOMIC_RELEASE);
        }
    }
    rearm.end();
}
static void com_drain_retired_mta(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_com_retired_mta_drops, __ATOMIC_ACQUIRE) <= 0, 1)) return;
    tt_com_mta_drain_retired_slow();
}
void tt_com_mta_retire_drop(bool drain_now)
{
    __atomic_add_fetch(&tt_com_retired_mta_drops, 1, __ATOMIC_RELEASE);
    if (drain_now) com_drain_retired_mta();
}
void tt_com_mta_drain_retired(void)
{
    com_drain_retired_mta();
}
/* Runs from tt_com_thread_terminated(t) (on TerminateThread/THREAD_PARKS) and tt_com_thread_exit(): host-only, zero locks. */
static void com_thread_at_end(ComThreadHolds *h)
{
    if (!h) return;
    int32_t apt = __atomic_exchange_n(&h->apt_refs, 0, __ATOMIC_ACQ_REL);
    int32_t mta = __atomic_exchange_n(&h->mta_refs, 0, __ATOMIC_ACQ_REL);
    int32_t msta = __atomic_exchange_n(&h->main_sta, 0, __ATOMIC_ACQ_REL);
    if (msta) __atomic_store_n(&main_sta_taken, false, __ATOMIC_RELEASE);
    if (apt > 0) __atomic_sub_fetch(&g_com_apt_count, apt, __ATOMIC_ACQ_REL);
    if (mta > 0) {
        __atomic_add_fetch(&tt_com_retired_mta_drops, mta, __ATOMIC_RELEASE);
    } else if (apt > 0 && !tt_com_has_any_apartment()) {
        __atomic_store_n(&com_security_set, false, __ATOMIC_RELEASE);
    }
}
extern void tt_orpc_call_thread_terminated(tt_thread *t);
void tt_com_thread_terminated(tt_thread *t)
{
    if (!t) return;
    const bool self = pthread_equal(t->pthread, pthread_self());
    if (!self && __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != 1) return;
    const intptr_t there = self ? 0 : (intptr_t)t->pthread - (intptr_t)pthread_self();
    auto *h = (ComThreadHolds *)((intptr_t)&com_holds + there);
    tt::NoStop ns;
    com_thread_at_end(h);
    tt_orpc_call_thread_terminated(t);
}
void tt_com_mark_security_initialized(void)
{
    __atomic_store_n(&com_security_set, true, __ATOMIC_RELEASE);
}
bool tt_com_has_any_apartment(void)
{
    return __atomic_load_n(&g_com_apt_count, __ATOMIC_ACQUIRE) > 0 ||
           __atomic_load_n(&mta_users, __ATOMIC_ACQUIRE) > 0;
}
/* The TEB's ReservedForOle points to ole32's per-thread SOleTlsData, made at the thread's first CoInitializeEx and
 * kept until the thread ends (freed with the TEB, src/process.cpp). Programs read its apartment flags directly:
 * Chromium's base::win::GetComApartmentTypeForThread (WebView2's EmbeddedBrowserWebView.dll fails environment creation
 * with CO_E_NOTINITIALIZED when an STA thread has no such block). Layout as Windows: thread base, small allocator,
 * apartment id, flags, TLS map index, TLS slot, CoInitialize count, OleInitialize count; the rest is not used here. */
namespace {
struct OleTls { void *thread_base, *sm_allocator; DWORD apartment_id, flags; LONG tls_map_index; void **tls_slot; DWORD com_inits, ole_inits; BYTE rest[0x100]; };
static_assert(__builtin_offsetof(OleTls, flags) == 2 * sizeof(void *) + 4, "SOleTlsData dwFlags");
constexpr DWORD OLETLS_UUIDINITIALIZED = 0x2, OLETLS_DISABLE_OLE1DDE = 0x40, OLETLS_APARTMENTTHREADED = 0x80, OLETLS_MULTITHREADED = 0x100;
OleTls *ole_tls(bool make)
{
    OleTls *o = TEB_FIELD(OleTls *, TEB_ReservedForOle);
    if (!o && make && (o = (OleTls *)tt_heap_alloc(sizeof *o, true))) {
        o->apartment_id = tt_win_id((uint32_t)tt_tid_fast());
        TEB_FIELD(OleTls *, TEB_ReservedForOle) = o;
    }
    return o;
}
}
void *tt_ole_tls_alloc(void) { return ole_tls(true); }
void tt_ole_tls_set_uuid_initialized(void)
{
    if (OleTls *o = ole_tls(true)) o->flags |= OLETLS_UUIDINITIALIZED;
}
void tt_ole_tls_cleanup(void *tls)
{
    if (!tls) return;
    void *cur = TEB_FIELD(void *, TEB_ReservedForOle);
    if (cur != tls) return;
    TEB_FIELD(void *, TEB_ReservedForOle) = nullptr;
    tt_heap_free(cur);
}
static LONG enter_apartment(int want, DWORD m)
{
    if (com_init) {
        if ((com_apt == APT_MTA) != (want == APT_MTA)) return (LONG)0x80010106;   /* RPC_E_CHANGED_MODE */
        com_init++;
        if (OleTls *o = ole_tls(false)) o->com_inits++;
        return S_FALSE;
    }
    {
        tt::NoStop ns;
        com_init = 1;
        __atomic_add_fetch(&g_com_apt_count, 1, __ATOMIC_ACQ_REL);
        __atomic_add_fetch(&com_holds.apt_refs, 1, __ATOMIC_RELEASE);
        if (want == APT_MTA) {
            com_apt = APT_MTA;
            __atomic_add_fetch(&mta_users, 1, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&com_holds.mta_refs, 1, __ATOMIC_RELEASE);
        } else {
            bool took_main = !__atomic_exchange_n(&main_sta_taken, true, __ATOMIC_ACQ_REL);
            com_apt = took_main ? APT_MAINSTA : APT_STA;
            if (took_main) __atomic_store_n(&com_holds.main_sta, 1, __ATOMIC_RELEASE);
        }
    }
    if (OleTls *o = ole_tls(true)) {
        o->flags = (o->flags & ~(OLETLS_APARTMENTTHREADED | OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE)) |
                   (want == APT_MTA ? (OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE)
                                    : (OLETLS_APARTMENTTHREADED | ((m & 4 /* COINIT_DISABLE_OLE1DDE */) ? OLETLS_DISABLE_OLE1DDE : 0)));
        o->com_inits = 1;
    }
    return S_OK;
}
/* IInitializeSpy: what a thread registered here is told about its CoInitializeEx and CoUninitialize calls */
namespace tt_misc_com {
struct IInitializeSpy : tt::IUnknown {
    virtual HRESULT WINAPI PreInitialize(DWORD coinit, DWORD refs) = 0;
    virtual HRESULT WINAPI PostInitialize(HRESULT hr, DWORD coinit, DWORD refs) = 0;
    virtual HRESULT WINAPI PreUninitialize(DWORD refs) = 0;
    virtual HRESULT WINAPI PostUninitialize(DWORD refs) = 0;
};
}
using tt_misc_com::IInitializeSpy;
TT_GUID(IID_IInitializeSpy, 0x00000034, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
struct init_spy { init_spy *next; DWORD id; IInitializeSpy *spy; };
static __thread init_spy *init_spies;   /* the newest first */
/* calls fn for each spy of a snapshot: a spy may register and revoke spies during callbacks */
template <class F> static void tell_spies(F fn)
{
    if (!init_spies) [[likely]] return;
    struct SpySnap {
        struct Item { DWORD id; IInitializeSpy *spy; bool held; };
        std::vector<Item> v;
        static void drop(void *p)
        {
            auto *sn = static_cast<SpySnap *>(p);
            if (!sn) return;
            if (!tt_unwind_ending && !sn->v.empty()) {
                tt::UnwindUndo retry(sn, drop, false, true);
                while (!sn->v.empty()) {
                    Item it = sn->v.back();
                    sn->v.pop_back();
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (it.held) tt::com_release_safe(it.spy);
                }
                retry.end();
            }
            delete sn;
        }
    };
    auto *sn = new (std::nothrow) SpySnap();
    if (!sn) return;
    for (init_spy *s = init_spies; s; s = s->next) {
        if (!tt::try_vec_grow(sn->v, sn->v.size() + 1u)) break;
        sn->v.push_back({ s->id, s->spy, false });
    }
    auto is_alive = [](DWORD id, IInitializeSpy *spy) {
        for (init_spy *s = init_spies; s; s = s->next) if (s->id == id && s->spy == spy) return true;
        return false;
    };
    {
        tt::UnwindUndo undo(sn, SpySnap::drop);
        for (auto &it : sn->v) {
            if (is_alive(it.id, it.spy) && tt::com_addref_safe(it.spy)) it.held = true;
        }
        for (auto &it : sn->v) {
            if (!it.held) continue;
            if (is_alive(it.id, it.spy) && tt_probe_com_iface(it.spy, 7, true)) { tt::AppCall app; fn(it.spy); }
            it.held = false;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(it.spy);
        }
    }
    delete sn;
}
static WINAPI HRESULT tt_CoRegisterInitializeSpy(tt::IUnknown *spy, uint64_t *cookie)
{
    if (!spy || !cookie || !tt_mem_writable(cookie, sizeof *cookie)) return E_INVALIDARG;
    if (!tt_probe_com_iface(spy, 3, true)) return E_INVALIDARG;
    IInitializeSpy *s = nullptr;
    HRESULT hr;
    GUID iid = IID_IInitializeSpy;
    asm volatile("" : "+m"(iid));
    { tt::AppCall app; hr = spy->QueryInterface(iid, (void **)&s); }
    if (hr < 0 || !s) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(s, 3, true)) { tt::com_release_safe(s); return E_NOINTERFACE; }
    DWORD id = 0;   /* the lowest free one */
    for (init_spy *e = init_spies; e;) if (e->id == id) { id++; e = init_spies; } else e = e->next;
    init_spy *node = new (std::nothrow) init_spy{ init_spies, id, s };
    if (!node) { tt::com_release_safe(s); return E_OUTOFMEMORY; }
    uint64_t out_cookie = (uint64_t)tt_win_id((uint32_t)tt_tid_fast()) << 32 | id;
    if (!tt_poke_copy(cookie, &out_cookie, sizeof out_cookie)) {
        delete node;
        tt::com_release_safe(s);
        return E_POINTER;
    }
    init_spies = node;
    return S_OK;
}
static WINAPI HRESULT tt_CoRevokeInitializeSpy(uint64_t cookie)
{
    if ((DWORD)(cookie >> 32) != tt_win_id((uint32_t)tt_tid_fast())) return E_INVALIDARG;   /* only its own thread's */
    for (init_spy **p = &init_spies; *p; p = &(*p)->next) if ((*p)->id == (DWORD)cookie) {
        init_spy *e = *p;
        *p = e->next;
        IInitializeSpy *spy = e->spy;
        delete e;
        tt::com_release_safe(spy);
        return S_OK;
    }
    return E_INVALIDARG;
}
/* The apartment IMM makes. On Windows the first window of a thread that gets the focus activates the thread's input
 * context, and imm32 initialises COM as an STA on it: a program can create objects there without CoInitialize. The
 * program does not notice: its first own CoInitialize still returns S_OK, CoInitializeEx(COINIT_MULTITHREADED) ends
 * IMM's apartment and succeeds, and the apartment goes with the thread's last window. */
enum : uint8_t { IMM_ENTERED = 1, IMM_CREATED = 2, IMM_CAN_FREE = 4 /* com_init still counts IMM's call */, IMM_BROKEN = 8 /* the MTA took over */ };
static __thread uint8_t imm_apt;
static WINAPI void tt_CoUninitialize(void);
bool tt_com_imm_entered(void) { return imm_apt & IMM_ENTERED; }
void tt_com_imm_leave(void)
{
    if ((imm_apt & (IMM_ENTERED | IMM_BROKEN)) != IMM_ENTERED) return;
    bool uninit = (imm_apt & (IMM_CREATED | IMM_CAN_FREE)) == (IMM_CREATED | IMM_CAN_FREE);
    imm_apt = 0;
    if (uninit) tt_CoUninitialize();
}
static WINAPI LONG tt_CoInitializeEx(void *r, DWORD m)
{
    com_drain_retired_mta();
    if (r || (m & ~0xEu)) return E_INVALIDARG;
    int want = (m & 2 /* COINIT_APARTMENTTHREADED */) ? APT_STA : APT_MTA;
    tell_spies([&](IInitializeSpy *s) { s->PreInitialize(m, (DWORD)com_init); });
    if ((imm_apt & IMM_CREATED) && want == APT_MTA && com_init == 1 && com_apt != APT_MTA) { tt_com_imm_leave(); imm_apt = IMM_BROKEN; }
    LONG hr = enter_apartment(want, m);
    if ((imm_apt & IMM_CREATED) && hr == S_FALSE && com_init == 2) hr = S_OK;
    if (hr >= 0) imm_apt |= IMM_CAN_FREE;
    tell_spies([&](IInitializeSpy *s) { hr = s->PostInitialize(hr, m, (DWORD)com_init); });
    return hr;
}
void tt_com_imm_enter(void)
{
    if (imm_apt & (IMM_ENTERED | IMM_BROKEN)) return;
    imm_apt |= IMM_ENTERED;
    if (tt_CoInitializeEx(nullptr, 2) >= 0) imm_apt |= IMM_CREATED;
}
static WINAPI LONG tt_CoInitialize(void *reserved) { return tt_CoInitializeEx(reserved, 2); }   /* non-NULL: E_INVALIDARG */
void tt_com_revoke_apartment(long apt);                   /* com_runtime.cpp */
/* the calling thread's apartment for class registrations: its STA (the thread id), the MTA (0, also
 * implicitly while any thread keeps the MTA alive) or none (-1) */
static __thread bool orpc_dispatcher_mta;
void tt_com_set_dispatcher_mta(bool on) { orpc_dispatcher_mta = on; }
bool tt_com_mta_alive(void) { return __atomic_load_n(&mta_users, __ATOMIC_ACQUIRE) > 0; }
WINAPI __attribute__((no_stack_protector)) long tt_com_apartment(void)
{
    if (com_init && com_apt != APT_MTA) return (long)tt_tid_fast();
    return com_init || orpc_dispatcher_mta || __atomic_load_n(&mta_users, __ATOMIC_ACQUIRE) > 0 ? 0 : -1;
}
static __thread bool ro_mta_ref;
static bool ro_implicit_mta_held;   /* Win11 26100 (sweep119): implicit-MTA RoGetActivationFactory leaves 1 sticky process-wide MTA hold */
static __thread bool ole_dd_init;   /* drag-drop stays registered on mismatched CoUninitialize() until OleUninitialize() */
bool tt_com_thread_dirty(void) { return com_init != 0 || ro_mta_ref || imm_apt != 0 || ole_dd_init || init_spies != nullptr; }
extern "C" bool tt_com_ro_ensure_mta(void)
{
    if (tt_com_apartment() < 0) return false;
    if (com_init > 0) {
        if (com_apt != APT_MTA && !ro_mta_ref) {
            tt::NoStop ns;
            ro_mta_ref = true;
            __atomic_add_fetch(&mta_users, 1, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&com_holds.mta_refs, 1, __ATOMIC_RELEASE);
        }
    } else if (!__atomic_load_n(&ro_implicit_mta_held, __ATOMIC_ACQUIRE)) {
        tt_com_mta_usage(1);
        if (__atomic_exchange_n(&ro_implicit_mta_held, true, __ATOMIC_ACQ_REL))
            tt_com_mta_usage(-1);
    }
    return true;
}
namespace { void reset_sta_context(); }
static void leave_apartment(void)
{
    if (!com_init) return;
    OleTls *o = ole_tls(false);
    if (o && o->com_inits) o->com_inits--;
    if (--com_init) return;
    bool drop_ro_mta = false;
    if (ro_mta_ref) {
        tt::NoStop ns;
        ro_mta_ref = false;
        __atomic_sub_fetch(&com_holds.mta_refs, 1, __ATOMIC_RELEASE);
        drop_ro_mta = (__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL) == 0);
    }
    if (drop_ro_mta) {
        tt_com_revoke_apartment(0);
        if (!tt_com_has_any_apartment()) __atomic_store_n(&com_security_set, false, __ATOMIC_RELEASE);
    }
    /* Win11: CoUninitialize does not clear ole_inits; only OleUninitialize decrements it */
    { extern void tt_ole_errorinfo_clear(bool allow_guest); tt_ole_errorinfo_clear(true); }
    if (tt::IUnknown *mf = com_msg_filter) {
        com_msg_filter = nullptr;
        tt_com_safe_release(mf);
    }
    if (o) o->flags &= ~(OLETLS_APARTMENTTHREADED | OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE);   /* the block stays, as on Windows */
    int prev_apt = -1;
    bool revoke_mta = false;
    {
        tt::NoStop ns;
        __atomic_sub_fetch(&g_com_apt_count, 1, __ATOMIC_ACQ_REL);
        __atomic_sub_fetch(&com_holds.apt_refs, 1, __ATOMIC_RELEASE);
        prev_apt = com_apt;
        com_apt = -1;
        if (prev_apt == APT_MTA) {
            __atomic_sub_fetch(&com_holds.mta_refs, 1, __ATOMIC_RELEASE);
            revoke_mta = (__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL) == 0);
        } else if (prev_apt == APT_MAINSTA) {
            __atomic_store_n(&com_holds.main_sta, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&main_sta_taken, false, __ATOMIC_RELEASE);
        }
    }
    if (revoke_mta) {
        tt_com_revoke_apartment(0);
    } else if (prev_apt != APT_MTA) {
        reset_sta_context();
        tt_com_revoke_apartment((long)tt_tid_fast());
    }
    if (!tt_com_has_any_apartment()) __atomic_store_n(&com_security_set, false, __ATOMIC_RELEASE);
}
static WINAPI void tt_CoUninitialize(void)
{
    com_drain_retired_mta();
    tell_spies([](IInitializeSpy *s) { s->PreUninitialize((DWORD)com_init); });
    leave_apartment();
    if (!com_init) imm_apt &= (uint8_t)~IMM_CAN_FREE;
    else if (com_init == 1 && (imm_apt & IMM_CREATED) && !tt_imm_thread_has_window()) tt_com_imm_leave();
    tell_spies([](IInitializeSpy *s) { s->PostUninitialize((DWORD)com_init); });
}
/* a thread that ends in an apartment leaves it, as ole32 does it at DLL_THREAD_DETACH: an MTA thread would keep the
 * MTA for ever, and a later thread with its id would find its class registrations */
#if !TT_64
static __thread CONTEXT *i386_self_ctx_buf;
#endif
static void drain_init_spies_list(void *p)
{
    init_spy *head = static_cast<init_spy *>(p);
    if (!head) return;
    if (tt_unwind_ending) {
        while (head) { init_spy *next = head->next; delete head; head = next; }
        return;
    }
    tt::UnwindUndo retry(nullptr, drain_init_spies_list);
    while (head) {
        init_spy *e = head;
        head = e->next;
        IInitializeSpy *spy = e->spy;
        delete e;
        retry.held(head);
        if (tt_unwind_ending) {
            while (head) { init_spy *n = head->next; delete head; head = n; }
            retry.end();
            return;
        }
        if (spy) tt_com_safe_release(spy);
    }
    retry.end();
}
static void drain_init_spies(void)
{
    init_spy *head = init_spies;
    init_spies = nullptr;
    drain_init_spies_list(head);
}
void tt_com_thread_exit(void)
{
    imm_apt = 0;
    ole_dd_init = false;
    orpc_dispatcher_mta = false;
    if (com_init) { com_init = 1; leave_apartment(); }
    if (ro_mta_ref) {
        bool revoke_mta = false;
        {
            tt::NoStop ns;
            ro_mta_ref = false;
            __atomic_sub_fetch(&com_holds.mta_refs, 1, __ATOMIC_RELEASE);
            revoke_mta = (__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL) == 0);
        }
        if (revoke_mta) {
            tt_com_revoke_apartment(0);
            if (!tt_com_has_any_apartment()) __atomic_store_n(&com_security_set, false, __ATOMIC_RELEASE);
        }
    }
    com_thread_at_end(&com_holds);
    com_drain_retired_mta();
#if !TT_64
    if (CONTEXT *sc = i386_self_ctx_buf) { i386_self_ctx_buf = nullptr; tt_heap_free(sc); }
#endif
    drain_init_spies();
}
void tt_com_mta_usage(int d)
{
    if (__atomic_add_fetch(&mta_users, d, __ATOMIC_ACQ_REL) == 0) {
        tt_com_revoke_apartment(0);
        if (!tt_com_has_any_apartment()) __atomic_store_n(&com_security_set, false, __ATOMIC_RELEASE);
    }
    if (d < 0) com_drain_retired_mta();
}
/* CoIncrementMTAUsage keeps the MTA alive for threads that never call CoInitializeEx;
 * host-side fallible open-addressed set validates opaque cookies (0=empty, 1=tombstone, cookies>=3). */
static pthread_mutex_t mta_cookie_lock = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t *mta_cookie_tab;
static size_t mta_cookie_cap, mta_cookie_cnt, mta_cookie_used;
static uintptr_t mta_cookie_seq;
static bool mta_cookie_rehash(size_t ncap)
{
    uintptr_t *nt = (uintptr_t *)calloc(ncap, sizeof(uintptr_t));
    if (!nt) return false;
    size_t mask = ncap - 1;
    for (size_t i = 0; i < mta_cookie_cap; i++) {
        uintptr_t v = mta_cookie_tab[i];
        if (v < 2) continue;
        size_t s = (size_t)((v * 0x9e3779b1u) ^ (v >> 16)) & mask;
        while (nt[s]) s = (s + 1) & mask;
        nt[s] = v;
    }
    free(mta_cookie_tab);
    mta_cookie_tab = nt;
    mta_cookie_cap = ncap;
    mta_cookie_used = mta_cookie_cnt;
    return true;
}
static uintptr_t mta_cookie_alloc_locked(void)
{
    if (!mta_cookie_cap || (mta_cookie_used + 1) * 4 >= mta_cookie_cap * 3) {
        size_t ncap = mta_cookie_cap ? ((mta_cookie_cnt * 4 >= mta_cookie_cap) ? mta_cookie_cap * 2 : mta_cookie_cap) : 16;
        if (ncap < mta_cookie_cap || !mta_cookie_rehash(ncap)) return 0;
    }
    size_t mask = mta_cookie_cap - 1;
    for (;;) {
        uintptr_t id = ((++mta_cookie_seq) << 2) | 3u;
        size_t s = (size_t)((id * 0x9e3779b1u) ^ (id >> 16)) & mask;
        size_t ins = mta_cookie_cap;
        bool dup = false;
        while (mta_cookie_tab[s]) {
            if (mta_cookie_tab[s] == id) { dup = true; break; }
            if (mta_cookie_tab[s] == 1 && ins == mta_cookie_cap) ins = s;
            s = (s + 1) & mask;
        }
        if (dup) continue;
        if (ins == mta_cookie_cap) { ins = s; mta_cookie_used++; }
        mta_cookie_tab[ins] = id;
        mta_cookie_cnt++;
        return id;
    }
}
static bool mta_cookie_take_locked(uintptr_t id)
{
    if (id < 2 || !mta_cookie_cap) return false;
    size_t mask = mta_cookie_cap - 1;
    size_t s = (size_t)((id * 0x9e3779b1u) ^ (id >> 16)) & mask;
    while (mta_cookie_tab[s]) {
        if (mta_cookie_tab[s] == id) {
            mta_cookie_tab[s] = 1;
            mta_cookie_cnt--;
            return true;
        }
        s = (s + 1) & mask;
    }
    return false;
}
static WINAPI LONG tt_CoIncrementMTAUsage(void **cookie)
{
    com_drain_retired_mta();
    if (!cookie || !tt_mem_writable(cookie, sizeof *cookie)) return E_INVALIDARG;
    uintptr_t id = 0;
    {
        tt::SysvScopedLock l(mta_cookie_lock);
        id = mta_cookie_alloc_locked();
        if (id) tt_com_mta_usage(1);
    }
    if (!id) return E_OUTOFMEMORY;
    if (!tt_poke(cookie, (void *)id)) {
        bool taken = false;
        {
            tt::SysvScopedLock l(mta_cookie_lock);
            taken = mta_cookie_take_locked(id);
        }
        if (taken) tt_com_mta_usage(-1);
        return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI LONG tt_CoDecrementMTAUsage(void *cookie)
{
    com_drain_retired_mta();
    if (!cookie) return E_INVALIDARG;
    bool taken = false;
    {
        tt::SysvScopedLock l(mta_cookie_lock);
        taken = mta_cookie_take_locked((uintptr_t)cookie);
    }
    if (!taken) return E_INVALIDARG;
    tt_com_mta_usage(-1);
    return S_OK;
}
/* the calling thread's apartment; an uninitialised thread is in the implicit MTA when one exists */
static int current_apartment(bool *implicit)
{
    *implicit = false;
    if (com_init) return com_apt;
    if (orpc_dispatcher_mta || __atomic_load_n(&mta_users, __ATOMIC_ACQUIRE) > 0) { *implicit = true; return APT_MTA; }
    return -1;
}
static WINAPI LONG tt_CoGetApartmentType(int *type, int *qualifier)
{
    com_drain_retired_mta();
    if (!type || !qualifier) return E_INVALIDARG;
    bool implicit; int a = current_apartment(&implicit);
    if (a < 0) { *type = -1; *qualifier = 0; return (LONG)0x800401F0; }   /* CO_E_NOTINITIALIZED */
    *type = a == APT_MAINSTA ? APT_MAINSTA : a;
    *qualifier = implicit ? 1 /* APTTYPEQUALIFIER_IMPLICIT_MTA */ : 0;
    return S_OK;
}

/* The context object behind CoGetContextToken/CoGetObjectContext: .NET and others query it for
 * IComThreadingInfo to learn the apartment. One object for the MTA, one per STA thread. */
namespace tt_misc_com {
struct IComThreadingInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentApartmentType(int *type) = 0;
    virtual HRESULT WINAPI GetCurrentThreadType(int *type) = 0;
    virtual HRESULT WINAPI GetCurrentLogicalThreadId(GUID *id) = 0;
    virtual HRESULT WINAPI SetCurrentLogicalThreadId(const GUID &id) = 0;
};
struct IContextCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI ContextCallback(HRESULT (WINAPI *cb)(void *), void *param, const GUID *iid, int method, tt::IUnknown *unk) = 0;
};
struct IObjContext_ : tt::IUnknown {
    virtual HRESULT WINAPI SetProperty(const GUID &id, DWORD flags, tt::IUnknown *unk) = 0;
    virtual HRESULT WINAPI RemoveProperty(const GUID &id) = 0;
    virtual HRESULT WINAPI GetProperty(const GUID &id, DWORD *flags, tt::IUnknown **unk) = 0;
    virtual HRESULT WINAPI EnumContextProps(tt::IUnknown **out) = 0;
    virtual void WINAPI Reserved1() = 0;
    virtual void WINAPI Reserved2() = 0;
    virtual void WINAPI Reserved3() = 0;
    virtual void WINAPI Reserved4() = 0;
    virtual void WINAPI Reserved5() = 0;
    virtual void WINAPI Reserved6() = 0;
    virtual void WINAPI Reserved7() = 0;
};
struct ContextProperty_ {
    GUID policyId;
    DWORD flags;
    tt::IUnknown *pUnk;
};
struct IEnumContextProps_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, ContextProperty_ *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumContextProps_ **ppenum) = 0;
    virtual HRESULT WINAPI Count(ULONG *pcProperties) = 0;
};
} // namespace tt_misc_com
GUID &tt_com_logical_tid(void);   /* ole32_ext.cpp */
namespace {
using tt_misc_com::IComThreadingInfo_;
using tt_misc_com::IContextCallback_;
using tt_misc_com::IObjContext_;
using tt_misc_com::ContextProperty_;
using tt_misc_com::IEnumContextProps_;
TT_GUID(IID_IContextCallback_, 0x000001da, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IObjContext_, 0x000001c6, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContext_, 0x000001c0, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumContextProps_, 0x000001c1, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnterActivityWithNoLock_, 0xd7174f82, 0x36b8, 0x4aa8, 0x80, 0x0a, 0xe9, 0x63, 0xab, 0x2d, 0xfa, 0xb9);
TT_GUID(IID_IComThreadingInfo_, 0x000001ce, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IUnknown_ctx, 0x00000000, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

struct CtxPropEntry {
    GUID id;
    DWORD flags;
    tt::ComBox<tt::IUnknown> unk;
};
struct CtxStagedUnk {
    tt::IUnknown *p = nullptr;
    CtxStagedUnk() = default;
    explicit CtxStagedUnk(tt::IUnknown *u) : p(u) {}
    CtxStagedUnk(CtxStagedUnk &&o) noexcept : p(o.p) { o.p = nullptr; }
    CtxStagedUnk &operator=(CtxStagedUnk &&o) noexcept
    {
        if (this != &o) {
            tt::IUnknown *old = p;
            p = o.p;
            o.p = nullptr;
            if (old) tt::com_release_safe(old);
        }
        return *this;
    }
    ~CtxStagedUnk() { if (p) tt::com_release_safe(p); }
    CtxStagedUnk(const CtxStagedUnk &) = delete;
    CtxStagedUnk &operator=(const CtxStagedUnk &) = delete;
};

struct EnumContextPropsImpl final : IEnumContextProps_ {
    LONG refs = 1;
    pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    std::vector<CtxPropEntry> items;
    size_t idx = 0;

    explicit EnumContextPropsImpl(std::vector<CtxPropEntry> &&v, size_t start = 0)
        : items(std::move(v)), idx(start) {}
    ~EnumContextPropsImpl()
    {
        if (tt_unwind_ending) {
            for (auto &e : items) (void)e.unk.detach();
        }
        pthread_mutex_destroy(&mtx);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<EnumContextPropsImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            if (!self->items.empty()) {
                tt::UnwindUndo retry(self, destroy, false, true);
                while (!self->items.empty()) {
                    tt::ComBox<tt::IUnknown> cur = std::move(self->items.back().unk);
                    self->items.pop_back();
                }
                retry.end();
            }
            delete self;
        } else {
            for (auto &e : self->items) (void)e.unk.detach();
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown_ctx || *piid == IID_IEnumContextProps_) {
            *out = static_cast<IEnumContextProps_ *>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        ULONG r = (ULONG)__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return r;
    }
    HRESULT WINAPI Next(ULONG celt, ContextProperty_ *rgelt, ULONG *pceltFetched) override
    {
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched) {
            if (!tt_mem_writable(pceltFetched, sizeof(*pceltFetched)) || !tt_poke(pceltFetched, (ULONG)0))
                return E_POINTER;
        }
        if (celt == 0) return S_OK;
        size_t bytes = 0;
        if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(ContextProperty_), &bytes) || !tt_mem_writable(rgelt, bytes))
            return E_POINTER;
        tt::BoxVec<CtxPropEntry> batch;
        tt::BoxVec<CtxStagedUnk> staged;
        tt::BoxVec<ContextProperty_> out_props;
        if (!batch.v || !staged.v || !out_props.v) return E_OUTOFMEMORY;
        size_t start_idx = 0, avail = 0;
        {
            tt::SysvScopedLock lk(mtx);
            start_idx = idx;
            avail = idx < items.size() ? std::min<size_t>(celt, items.size() - idx) : 0u;
            if (avail) {
                if (!tt::try_vec_grow(*batch.v, avail) || !tt::try_vec_grow(*staged.v, avail) || !tt::try_vec_grow(*out_props.v, avail))
                    return E_OUTOFMEMORY;
                for (size_t k = 0; k < avail; k++) batch.v->push_back(items[idx + k]);
                idx += avail;
            }
        }
        if (!avail) return S_FALSE;
        auto rollback_idx = [&]() {
            tt::SysvScopedLock lk(mtx);
            if (idx == start_idx + avail) idx = start_idx;
        };
        for (auto &e : *batch.v) {
            tt::IUnknown *raw = e.unk.get();
            if (raw) {
                if (!tt::com_addref_safe(raw)) {
                    rollback_idx();
                    return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
                }
                staged.v->emplace_back(raw);
            }
            out_props.v->push_back(ContextProperty_{ e.id, e.flags, raw });
        }
        const size_t copy_bytes = avail * sizeof(ContextProperty_);
        bool ok = !pceltFetched || tt_poke(pceltFetched, (ULONG)avail);
        bool attempted_out = false;
        if (ok) {
            attempted_out = true;
            ok = tt_poke_copy(rgelt, out_props.v->data(), copy_bytes);
        }
        if (!ok) {
            if (pceltFetched) (void)tt_poke(pceltFetched, (ULONG)0);
            if (attempted_out) tt_poke_zero_rollback(rgelt, copy_bytes);
            rollback_idx();
            return E_POINTER;
        }
        for (auto &s : *staged.v) s.p = nullptr;
        staged.v->clear();
        return (ULONG)avail == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        tt::ScopedLock lk(mtx);
        if (celt > items.size() - idx) { idx = items.size(); return S_FALSE; }
        idx += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock lk(mtx);
        idx = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumContextProps_ **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = nullptr;
        std::vector<CtxPropEntry> copy;
        size_t cur = 0;
        {
            tt::SysvScopedLock lk(mtx);
            cur = idx;
            if (!tt::try_vec_grow(copy, items.size())) return E_OUTOFMEMORY;
            for (const auto &e : items) copy.push_back(e);
        }
        auto *cl = new (std::nothrow) EnumContextPropsImpl(std::move(copy), cur);
        if (!cl) return E_OUTOFMEMORY;
        *ppenum = cl;
        return S_OK;
    }
    HRESULT WINAPI Count(ULONG *pcProperties) override
    {
        if (!pcProperties || !tt_mem_writable(pcProperties, sizeof(*pcProperties))) return E_POINTER;
        ULONG n = 0;
        {
            tt::ScopedLock lk(mtx);
            n = (ULONG)items.size();
        }
        *pcProperties = n;
        return S_OK;
    }
};

struct ComContext final : IComThreadingInfo_, IContextCallback_, IObjContext_ {
    long apt;      /* the STA's thread; 0: the MTA */
    LONG refs;     /* the thread's slot (the MTA's: for ever) counts too, but is not reported, as on Windows */
    bool in_slot;
    bool frozen;   /* apartment default context is frozen on Win11: SetProperty/RemoveProperty return E_FAIL */
    pthread_mutex_t prop_mtx = PTHREAD_MUTEX_INITIALIZER;
    std::vector<CtxPropEntry> props;
    explicit ComContext(long a) : apt(a), refs(1), in_slot(true), frozen(true) {}
    ~ComContext()
    {
        if (tt_unwind_ending) {
            for (auto &e : props) (void)e.unk.detach();
        } else {
            props.clear();
        }
        pthread_mutex_destroy(&prop_mtx);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<ComContext *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            if (!self->props.empty()) {
                tt::UnwindUndo retry(self, destroy, false, true);
                while (!self->props.empty()) {
                    tt::ComBox<tt::IUnknown> cur = std::move(self->props.back().unk);
                    self->props.pop_back();
                }
                retry.end();
            }
            delete self;
        } else {
            for (auto &e : self->props) (void)e.unk.detach();
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (apt && apt == tt_com_apartment()) orpc::sta_ready();   /* other apartments may call into it */
        if (*piid == IID_IUnknown_ctx || *piid == IID_IComThreadingInfo_) *out = static_cast<IComThreadingInfo_ *>(this);
        else if (*piid == IID_IContextCallback_) *out = static_cast<IContextCallback_ *>(this);
        else if (*piid == IID_IObjContext_ || *piid == IID_IContext_) *out = static_cast<IObjContext_ *>(this);
        else return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL) - in_slot; }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        bool held = in_slot;
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) { if (apt) TT_COM_COLD(destroy(this)); return 0; }   /* (a program's Release too many does not free the MTA's) */
        return (ULONG)r - held;
    }
    void leave_slot() { in_slot = false; Release(); }
    HRESULT WINAPI ContextCallback(HRESULT (WINAPI *cb)(void *), void *param, const GUID *iid, int, tt::IUnknown *) override;
    HRESULT WINAPI SetProperty(const GUID &rPolicyId, DWORD flags, tt::IUnknown *pUnk) override
    {
        const GUID *pid = tt_refiid_ptr(rPolicyId);
        if (!pid || !tt_mem_readable(pid, sizeof(GUID))) return E_POINTER;
        if (!pUnk || !tt_probe_com_slots(pUnk, { 0, 1, 2 })) return E_INVALIDARG;
        if (frozen) return E_FAIL;
        GUID g{};
        memcpy(&g, pid, sizeof(g));
        auto *node = tt::ComBoxNode<tt::IUnknown>::retain(pUnk);
        if (!node) return E_OUTOFMEMORY;
        tt::ComBox<tt::IUnknown> held(node);
        tt::ComBox<tt::IUnknown> replaced;
        {
            tt::SysvScopedLock lk(prop_mtx);
            for (auto &e : props) {
                if (tt_guid_eq(e.id, g)) {
                    replaced = std::move(e.unk);
                    e.flags = flags;
                    e.unk = std::move(held);
                    return S_OK;
                }
            }
            if (!tt::try_vec_grow(props, props.size() + 1u)) return E_OUTOFMEMORY;
            props.push_back({ g, flags, std::move(held) });
        }
        /* `replaced` (if any) drops off-lock here via ComBox destructor */
        return S_OK;
    }
    HRESULT WINAPI RemoveProperty(const GUID &rPolicyId) override
    {
        const GUID *pid = tt_refiid_ptr(rPolicyId);
        if (!pid || !tt_mem_readable(pid, sizeof(GUID))) return E_POINTER;
        if (frozen) return E_FAIL;
        GUID g{};
        memcpy(&g, pid, sizeof(g));
        tt::ComBox<tt::IUnknown> removed;
        bool found = false;
        {
            tt::SysvScopedLock lk(prop_mtx);
            for (size_t i = 0; i < props.size(); i++) {
                if (tt_guid_eq(props[i].id, g)) {
                    removed = std::move(props[i].unk);
                    props.erase(props.begin() + (ptrdiff_t)i);
                    found = true;
                    break;
                }
            }
        }
        /* `removed` releases off-lock here via ComBox destructor */
        return found ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetProperty(const GUID &rGuid, DWORD *pFlags, tt::IUnknown **ppUnk) override
    {
        if (ppUnk) {
            if (!tt_mem_writable(ppUnk, sizeof(*ppUnk))) return E_POINTER;
            *ppUnk = nullptr;
        }
        if (pFlags) {
            if (!tt_mem_writable(pFlags, sizeof(*pFlags))) return E_POINTER;
            *pFlags = 0;
        }
        const GUID *pid = tt_refiid_ptr(rGuid);
        if (!pid || !tt_mem_readable(pid, sizeof(GUID)) || !pFlags || !ppUnk) return E_POINTER;
        GUID g{};
        memcpy(&g, pid, sizeof(g));
        tt::ComBoxPin<tt::IUnknown> found_box;
        DWORD found_flags = 0;
        {
            tt::SysvScopedLock lk(prop_mtx);
            for (const auto &e : props) {
                if (tt_guid_eq(e.id, g)) {
                    if (auto *n = e.unk.node()) { n->pin(); found_box.set(n); }
                    found_flags = e.flags;
                    break;
                }
            }
        }
        if (!found_box) return S_OK;
        tt::IUnknown *raw = found_box.get();
        if (!tt::com_addref_safe(raw)) return E_FAIL;
        if (!tt_mem_writable(pFlags, sizeof(*pFlags)) || !tt_poke(pFlags, found_flags) ||
            !tt_mem_writable(ppUnk, sizeof(*ppUnk)) || !tt_poke(ppUnk, raw)) {
            tt::com_release_safe(raw);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI EnumContextProps(tt::IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        std::vector<CtxPropEntry> snap;
        {
            tt::SysvScopedLock lk(prop_mtx);
            if (!tt::try_vec_grow(snap, props.size())) return E_OUTOFMEMORY;
            for (const auto &e : props) snap.push_back(e);
        }
        auto *en = new (std::nothrow) EnumContextPropsImpl(std::move(snap), 0);
        if (!en) return E_OUTOFMEMORY;
        *out = static_cast<IEnumContextProps_ *>(en);
        return S_OK;
    }
    void WINAPI Reserved1() override {}
    void WINAPI Reserved2() override {}
    void WINAPI Reserved3() override {}
    void WINAPI Reserved4() override {}
    void WINAPI Reserved5() override {}
    void WINAPI Reserved6() override {}
    void WINAPI Reserved7() override {}
    HRESULT WINAPI GetCurrentApartmentType(int *type) override
    {
        if (!type) return E_POINTER;
        bool implicit; int a = current_apartment(&implicit);
        if (a < 0) return (HRESULT)0x800401F0;
        *type = a;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentThreadType(int *type) override
    {
        if (!type) return E_POINTER;
        bool implicit; int a = current_apartment(&implicit);
        *type = a == APT_STA || a == APT_MAINSTA ? 1 /* THDTYPE_PROCESSMESSAGES */ : 0 /* THDTYPE_BLOCKMESSAGES */;
        return S_OK;
    }
    HRESULT WINAPI GetCurrentLogicalThreadId(GUID *id) override { if (!id) return E_INVALIDARG; *id = tt_com_logical_tid(); return S_OK; }
    HRESULT WINAPI SetCurrentLogicalThreadId(const GUID &id) override { tt_com_logical_tid() = id; return S_OK; }
};
ComContext mta_context(0);
struct StaContextSlot {
    ComContext *ctx = nullptr;
    ComContext *get() { if (!ctx) ctx = new (std::nothrow) ComContext(tt_com_apartment()); return ctx; }
    void reset() { if (ctx) { ctx->leave_slot(); ctx = nullptr; } }
    /* GCC drops the store of nullptr, dead at the end of the object, but the pthread key's destructor (ensure_thread_dtor) looks again */
    ~StaContextSlot() { reset(); __asm__ volatile("" : : "m"(ctx)); }
};
thread_local StaContextSlot sta_context;
void reset_sta_context() { sta_context.reset(); }
ComContext *current_context(void)
{
    bool implicit; int a = current_apartment(&implicit);
    if (a == APT_STA || a == APT_MAINSTA) return sta_context.get();
    return &mta_context;   /* the MTA (also the implicit one) */
}
struct ContextCall {
    HRESULT (WINAPI *cb)(void *); void *param; GUID logical; HRESULT hr;
    static void run(void *p)
    {
        ContextCall *c = (ContextCall *)p;
        if (!tt_code_callable((const void *)c->cb)) {
            c->hr = (HRESULT)0x80010105;   /* RPC_E_SERVERFAULT */
            return;
        }
        GUID &id = tt_com_logical_tid(), save = id;
        id = c->logical;   /* the caller's causality, also on the context's own thread */
        DWORD code = 0;
        if (!tt_seh_guard([](void *a) { ContextCall *c = (ContextCall *)a; tt::AppCall app; c->hr = c->cb(c->param); }, c, nullptr, nullptr, &code))
            c->hr = (HRESULT)0x80010105;   /* RPC_E_SERVERFAULT */
        tt_com_logical_tid() = save;
    }
};
/* C++/WinRT's apartment_context and .NET run code in the context an object was made in through this */
HRESULT WINAPI ComContext::ContextCallback(HRESULT (WINAPI *cb)(void *), void *param, const GUID *iid, int, tt::IUnknown *)
{
    if (!cb) return E_INVALIDARG;
    bool implicit;
    if (current_apartment(&implicit) < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    GUID logical = tt_com_logical_tid();
    if (iid) {
        GUID g{};
        if (!tt_probe_read_guid(iid, &g)) return E_INVALIDARG;
        if (g == IID_IEnterActivityWithNoLock_) logical = g;
    }
    ContextCall c = { cb, param, logical, S_OK };
    if (this == current_context()) ContextCall::run(&c);
    else if (apt) {
        HRESULT hr = orpc::call_sta(apt, ContextCall::run, &c);
        if (hr < 0) return hr;
    } else {   /* from an STA into the MTA: Windows calls on this thread, in the MTA for the time being */
        struct MtaFrame {
            int was, init;
            uint8_t imm;
            DWORD tls_flags, tls_inits;
            bool has_tls;
            bool active;
            static void restore(void *p) {
                auto *f = (MtaFrame *)p;
                if (!f || !f->active) return;
                f->active = false;
                bool revoke_mta = false;
                {
                    tt::NoStop ns;
                    bool in = com_init && com_apt == APT_MTA;
                    com_apt = f->was; com_init = f->init; imm_apt = f->imm;
                    if (in) {
                        __atomic_sub_fetch(&g_com_apt_count, 1, __ATOMIC_ACQ_REL);
                        __atomic_sub_fetch(&com_holds.apt_refs, 1, __ATOMIC_RELEASE);
                        __atomic_sub_fetch(&com_holds.mta_refs, 1, __ATOMIC_RELEASE);
                        revoke_mta = (__atomic_sub_fetch(&mta_users, 1, __ATOMIC_ACQ_REL) == 0);
                    }
                }
                if (f->has_tls) {
                    if (OleTls *o = ole_tls(false)) {
                        o->flags = f->tls_flags;
                        o->com_inits = f->tls_inits;
                    }
                }
                if (revoke_mta) {
                    tt_com_revoke_apartment(0);
                    if (!tt_com_has_any_apartment()) __atomic_store_n(&com_security_set, false, __ATOMIC_RELEASE);
                }
            }
        };
        MtaFrame *mf = new (std::nothrow) MtaFrame{};
        if (!mf) return E_OUTOFMEMORY;
        mf->was = com_apt; mf->init = com_init; mf->imm = imm_apt;
        OleTls *o = ole_tls(true);
        mf->has_tls = (o != nullptr);
        if (o) { mf->tls_flags = o->flags; mf->tls_inits = o->com_inits; }
        mf->active = true;
        tt::UnwindUndo undo(mf, [](void *p) {
            MtaFrame::restore(p);
            delete (MtaFrame *)p;
        });
        {
            tt::NoStop ns;
            com_apt = APT_MTA; com_init = 1; imm_apt = 0;
            __atomic_add_fetch(&g_com_apt_count, 1, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&com_holds.apt_refs, 1, __ATOMIC_RELEASE);
            __atomic_add_fetch(&mta_users, 1, __ATOMIC_ACQ_REL);
            __atomic_add_fetch(&com_holds.mta_refs, 1, __ATOMIC_RELEASE);
        }
        if (o) {
            o->flags = (o->flags & ~(OLETLS_APARTMENTTHREADED | OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE)) |
                       (OLETLS_MULTITHREADED | OLETLS_DISABLE_OLE1DDE);
            o->com_inits = 1;
        }
        ContextCall::run(&c);
        undo.end();
        MtaFrame::restore(mf);
        delete mf;
    }
    return c.hr;
}
}
static WINAPI LONG tt_CoGetContextToken(ULONG_PTR *token)
{
    com_drain_retired_mta();
    if (!token || !tt_mem_writable(token, sizeof *token)) return E_POINTER;
    bool implicit;
    if (current_apartment(&implicit) < 0) return (LONG)0x800401F0;   /* CO_E_NOTINITIALIZED */
    ComContext *c = current_context();
    if (!c) return E_OUTOFMEMORY;
    *token = (ULONG_PTR)static_cast<IObjContext_ *>(c);
    return S_OK;
}
static WINAPI LONG tt_CoGetObjectContext(const GUID *iid, void **out)
{
    com_drain_retired_mta();
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    if (!iid) { *out = NULL; return E_INVALIDARG; }
    GUID giid;
    if (!tt_probe_read_guid(iid, &giid)) { *out = NULL; return E_POINTER; }
    bool implicit;
    if (current_apartment(&implicit) < 0) { *out = NULL; return (LONG)0x800401F0; }
    ComContext *c = current_context();
    if (!c) { *out = NULL; return E_OUTOFMEMORY; }
    return c->QueryInterface(giid, out);
}
/* COM's wait: in an STA it runs incoming calls, sent messages and DDE/window messages as requested; in the MTA it is a plain wait.
 * COWAIT_WAITALL 1, COWAIT_ALERTABLE 2, COWAIT_INPUTAVAILABLE 4; a timeout is RPC_S_CALLPENDING. */
static LONG co_wait_impl(bool all, bool alertable, bool dispatch_calls, bool dispatch_dde, bool dispatch_msgs, bool reject_dispatch_msgs,
                         DWORD ms, ULONG n, const HANDLE *hs, DWORD *index)
{
    if (!index) return E_INVALIDARG;
    if (!tt_mem_writable(index, sizeof *index)) return E_POINTER;
    /* argument errors clear *index; a timeout gives WAIT_TIMEOUT in the MTA and leaves it as it was in an STA */
    if (!hs) { *index = 0; return E_INVALIDARG; }
    if (!n) { *index = 0; return (LONG)0x80010120; }   /* RPC_E_NO_SYNC */
    auto wfmo = TT_BUILTIN_FN("kernel32", WaitForMultipleObjectsEx, DWORD, DWORD, const HANDLE *, BOOL, DWORD, BOOL);
    auto mwfmo = TT_BUILTIN_FN("user32", MsgWaitForMultipleObjectsEx, DWORD, DWORD, const HANDLE *, DWORD, DWORD, DWORD);
    auto dmsg = TT_BUILTIN_FN("user32", DispatchMessageW, LRESULT, const void *);
    bool implicit; int apt = current_apartment(&implicit);
    bool sta = apt == APT_STA || apt == APT_MAINSTA;
    bool pump_any = dispatch_calls || dispatch_dde || dispatch_msgs;
    DWORD r;
    if (!sta || !pump_any || !mwfmo || n >= 64) r = wfmo(n, hs, all, ms, alertable);
    else {
        /* Win11: check handles/APCs first so already-signaled handles or queued APCs return without pumping */
        r = wfmo(n, hs, all, 0, alertable);
        /* COWAIT_DISPATCH_WINDOW_MESSAGES: Windows 11, sweep169 CoWaitForMultipleHandles.DISPATCH_WINDOW_MESSAGES.* */
        if (r == WAIT_TIMEOUT && reject_dispatch_msgs) return (LONG)0x80004021;   /* CO_E_NOT_SUPPORTED */
        /* For CoWaitForMultipleHandles only COM's own calls and DDE messages are handled; WM_QUIT always stays queued
         * (sweep169 CoWaitForMultipleHandles.*.two_DDE_and_WM_QUIT and WM_QUIT_and_WM_USER). */
        bool deferred_orpc = false;
        WPARAM deferred_orpc_seq = 0;
        tt::UnwindUndo orpc_repost(nullptr, [](void *seq_p) {
            if (!seq_p) return;
            if (HWND w = orpc::sta_window()) {
                auto post = TT_BUILTIN_FN("user32", PostMessageW, BOOL, HWND, UINT, WPARAM, LPARAM);
                if (post) post(w, orpc::WM_ORPC, (WPARAM)(uintptr_t)seq_p, 0);
            }
        });
        auto pump = [&](HWND h, UINT first, UINT last, bool stop_on_signal, bool skip_orpc) {
            tt::GuestScratch<MSG> msg_buf;
            if (!msg_buf) return;
            tt::UnwindUndo msg_undo(msg_buf.heap ? (void *)msg_buf.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
            while (tt_user_take_msg(msg_buf.get(), h, first, last)) {
                if (skip_orpc && msg_buf->message == orpc::WM_ORPC && msg_buf->hwnd && msg_buf->hwnd == orpc::sta_window()) {
                    if (!deferred_orpc || (LONG_PTR)(msg_buf->wParam - deferred_orpc_seq) > 0) {
                        deferred_orpc = true;
                        deferred_orpc_seq = msg_buf->wParam;
                        orpc_repost.held((void *)(uintptr_t)deferred_orpc_seq);
                    }
                    continue;
                }
                dmsg(msg_buf.get());
                if (stop_on_signal) {
                    r = wfmo(n, hs, all, 0, alertable);
                    if (r != WAIT_TIMEOUT) break;
                }
            }
        };
        uint64_t start = tt_monotonic_100ns();
        DWORD poll_ms = 1;
        while (r == WAIT_TIMEOUT) {
            HWND sta_w = orpc::sta_window();
            if (dispatch_msgs) {
                pump(NULL, 0, 0, true, !dispatch_calls);
            } else {
                if (dispatch_calls && sta_w) pump(sta_w, orpc::WM_ORPC, orpc::WM_ORPC, false, false);
                if (dispatch_dde) pump(NULL, 0x03E0 /* WM_DDE_FIRST */, 0x03E8 /* WM_DDE_LAST */, false, false);
            }
            if (r != WAIT_TIMEOUT) break;
            /* the calls come out of their own queue here: a peek marks every message as seen, and one more after the DDE
             * messages' would hide a DDE message that arrived in between from the wait */
            bool ran = dispatch_calls ? orpc::run_sta_calls() : false;
            r = wfmo(n, hs, all, 0, alertable);
            if (r != WAIT_TIMEOUT) break;
            DWORD left = ms;
            if (ms != INFINITE) {
                uint64_t el = (tt_monotonic_100ns() - start) / 10000;
                if (el >= ms) break;
                left = ms - (DWORD)el;
            }
            if (ran) { poll_ms = 1; continue; }   /* a call may have looked at the queue: again from the start */
            if (all && n > 1) {
                /* Do not pass MWMO_WAITALL (which requires ALL(hs) AND a message simultaneously).
                 * shortcut: all && n > 1 slices mwfmo(0) up to 10 ms to preserve WAITALL atomicity without modifying tt_wait_ex; upgrade if tt_wait_ex gains ALL||extra mode. */
                DWORD slice = (left == INFINITE || left > poll_ms) ? poll_ms : left;
                r = mwfmo(0, nullptr, slice, 0x04FF /* QS_ALLINPUT */, alertable ? 2 : 0);
                if (r == WAIT_OBJECT_0) { poll_ms = 1; r = WAIT_TIMEOUT; continue; }
                if (r != WAIT_TIMEOUT) break;
                r = wfmo(n, hs, TRUE, 0, alertable);
                if (r != WAIT_TIMEOUT) break;
                if (ms != INFINITE && (tt_monotonic_100ns() - start) / 10000 >= ms) break;
                if (poll_ms < 10) poll_ms = poll_ms * 2 < 10 ? poll_ms * 2 : 10;
            } else {
                /* n == 1 with COWAIT_WAITALL is equivalent to wait-any; never pass MWMO_WAITALL. */
                r = mwfmo(n, hs, left, 0x04FF /* QS_ALLINPUT */, alertable ? 2 : 0);
                if (r != WAIT_OBJECT_0 + n) break;
                r = WAIT_TIMEOUT;
            }
        }
        orpc_repost.end();
        if (deferred_orpc) {
            if (HWND w = orpc::sta_window()) {
                auto post = TT_BUILTIN_FN("user32", PostMessageW, BOOL, HWND, UINT, WPARAM, LPARAM);
                if (post) post(w, orpc::WM_ORPC, deferred_orpc_seq, 0);
            }
        }
    }
    if (r == WAIT_TIMEOUT) {
        if (!sta && !tt_poke(index, (DWORD)WAIT_TIMEOUT)) return E_POINTER;
        return (LONG)0x80010115;   /* RPC_S_CALLPENDING */
    }
    if (r == WAIT_IO_COMPLETION) return tt_poke(index, (DWORD)WAIT_IO_COMPLETION) ? S_OK : E_POINTER;
    if (r == WAIT_FAILED) { DWORD e = tt_get_last_error(); return e ? (LONG)(0x80070000u | (e & 0xFFFF)) : E_FAIL; }   /* HRESULT_FROM_WIN32 */
    DWORD out_idx = (r >= WAIT_ABANDONED_0 && r < WAIT_ABANDONED_0 + n) ? r : (r - WAIT_OBJECT_0);
    return tt_poke(index, out_idx) ? S_OK : E_POINTER;
}
static WINAPI LONG tt_CoWaitForMultipleHandles(DWORD flags, DWORD ms, ULONG n, const HANDLE *hs, DWORD *index)
{
    return co_wait_impl((flags & 1) != 0, (flags & 2) != 0, true, true, false, (flags & 0x10) != 0, ms, n, hs, index);
}
/* CoWaitForMultipleObjects (Windows 8+): CWMO_DEFAULT 0, CWMO_DISPATCH_CALLS 1, CWMO_DISPATCH_WINDOW_MESSAGES 2 */
static WINAPI LONG tt_CoWaitForMultipleObjects(DWORD flags, DWORD ms, ULONG n, const HANDLE *hs, DWORD *index)
{
    if (flags & ~3u) {
        if (!index) return E_INVALIDARG;
        return tt_poke(index, (DWORD)0) ? E_INVALIDARG : E_POINTER;
    }
    return co_wait_impl(false, false, (flags & 1) != 0, false, (flags & 2) != 0, false, ms, n, hs, index);
}
TT_EXPORTS("ole32", ole32_apartment, TT_X(CoGetApartmentType), TT_X(CoGetContextToken), TT_X(CoGetObjectContext),
    TT_X(CoWaitForMultipleHandles), TT_X(CoWaitForMultipleObjects))
static WINAPI LONG tt_OleInitialize(void *)
{
    LONG hr = tt_CoInitializeEx(nullptr, 2);   /* (the reserved pointer is not passed on: it was an IMalloc once) */
    if (hr < 0) return hr;
    ole_dd_init = true;
    OleTls *o = ole_tls(true);
    return (o && o->ole_inits++) ? S_FALSE : S_OK;   /* S_OK on first OleInitialize, S_FALSE thereafter (even across CoUninitialize) */
}
static WINAPI void tt_OleUninitialize(void)
{
    OleTls *o = ole_tls(false);
    if (!o || !o->ole_inits) return;   /* without its OleInitialize (one that failed, say) it ends nothing */
    if (!--o->ole_inits) {
        ole_dd_init = false;
        extern void tt_oleclip_apartment_teardown(long apt);
        tt_oleclip_apartment_teardown((long)tt_tid_fast());
    }
    tt_CoUninitialize();
}
bool tt_ole_initialized(void) { OleTls *o = ole_tls(false); return o && o->ole_inits; }
bool tt_ole_dragdrop_ready(void) { return ole_dd_init; }
/* builtin COM classes register themselves with TT_COM_CLASS (com.h) */
static tt_com_class *com_classes;
void tt_com_register(tt_com_class *c) { c->next = com_classes; com_classes = c; }
const tt_com_class *tt_com_classes_head(void) { return __atomic_load_n(&com_classes, __ATOMIC_ACQUIRE); }
struct com_hash_tab {
    tt_com_class *head;
    uint32_t mask;
    tt_com_class *slots[];
};
static com_hash_tab *com_class_ht;
static pthread_mutex_t com_class_ht_lock = PTHREAD_MUTEX_INITIALIZER;
static inline uint32_t com_guid_hash(const GUID &g)
{
    uint64_t a, b;
    memcpy(&a, &g, 8);
    memcpy(&b, (const char *)&g + 8, 8);
    uint64_t h = a ^ (b * 0x9E3779B97F4A7C15ull);
    h ^= h >> 33; h *= 0xff51afd7ed558ccdull; h ^= h >> 33;
    return (uint32_t)h;
}
static const com_hash_tab *com_class_ht_get(void)
{
    tt_com_class *head = __atomic_load_n(&com_classes, __ATOMIC_ACQUIRE);
    com_hash_tab *ht = __atomic_load_n(&com_class_ht, __ATOMIC_ACQUIRE);
    if (__builtin_expect(ht && ht->head == head, 1)) return ht;
    tt::SysvScopedLock l(com_class_ht_lock);
    head = __atomic_load_n(&com_classes, __ATOMIC_ACQUIRE);
    ht = __atomic_load_n(&com_class_ht, __ATOMIC_RELAXED);
    if (ht && ht->head == head) return ht;
    uint32_t n = 0;
    for (tt_com_class *c = head; c; c = c->next) n++;
    uint32_t cap = 64;
    while (cap < n * 2u + 16u) cap <<= 1;
    com_hash_tab *nht = (com_hash_tab *)calloc(1, sizeof(com_hash_tab) + cap * sizeof(tt_com_class *));
    if (!nht) return ht;
    nht->head = head;
    nht->mask = cap - 1u;
    for (tt_com_class *c = head; c; c = c->next) {
        uint32_t i = com_guid_hash(*c->clsid) & nht->mask;
        while (nht->slots[i]) i = (i + 1u) & nht->mask;
        nht->slots[i] = c;
    }
    __atomic_store_n(&com_class_ht, nht, __ATOMIC_RELEASE);
    return nht;
}
static tt_com_class *com_find(const GUID &clsid)
{
    if (const com_hash_tab *ht = com_class_ht_get()) {
        uint32_t i = com_guid_hash(clsid) & ht->mask;
        for (;;) {
            tt_com_class *c = ht->slots[i];
            if (!c) return nullptr;
            if (c->clsid->d1 == clsid.d1 && *c->clsid == clsid) return c;
            i = (i + 1u) & ht->mask;
        }
    }
    for (tt_com_class *c = com_classes; c; c = c->next) if (*c->clsid == clsid) return c;
    return nullptr;
}
HRESULT tt_com_create(const GUID &clsid, const GUID &iid, void **out)
{
    tt_com_class *c = com_find(clsid);
    if (!c) {
        TT_TRACE("CoCreateInstance(%s) -> class not registered\n", tt_guid_format_a(clsid, false, true).c_str());
        if (out) *out = nullptr;
        return REGDB_E_CLASSNOTREG;
    }
    TT_TRACE("CoCreateInstance(%s)\n", c->name);
    return c->create_agg ? c->create_agg(nullptr, iid, out) : c->create(iid, out);
}

namespace tt_misc_com {
struct IClassFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
} // namespace tt_misc_com
namespace {
using tt_misc_com::IClassFactory;
class ClassFactory final : public tt::Com<ClassFactory, IClassFactory> {
    tt_com_class *cls_;
public:
    explicit ClassFactory(tt_com_class *c) : cls_(c) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g;
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        return qi(g, out, { &IID_IClassFactory });
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (out && !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        GUID g;
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        if (cls_->create_agg) {
            if (!out) return E_POINTER;
            if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
            return cls_->create_agg(outer, g, out);
        }
        if (outer) return CLASS_E_NOAGGREGATION;
        /* Defer NULL-out HRESULT to cls_->create (dsound returns DSERR_INVALIDPARAM=E_INVALIDARG, others E_POINTER). */
        return cls_->create(g, out);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};
}

/* the class factory (or IPSFactoryBuffer for proxy/stub classes) of a builtin class;
 * CoGetClassObject/CoCreateInstance live in com_runtime.cpp */
TT_GUID(IID_IPSFactoryBuffer_misc, 0xD5F569D0, 0x593B, 0x101A, 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A);
static bool is_ole_std_guid(const GUID &g)
{
    if (g.d2 != 0 || g.d3 != 0 || g.d4[0] != 0xC0 || g.d4[7] != 0x46) return false;
    for (int i = 1; i < 7; i++) if (g.d4[i] != 0) return false;
    return true;
}
static bool is_oleaut_psfactory_clsid(const GUID &g)
{
    return is_ole_std_guid(g) &&
           (g.d1 == 0x0000002F /* CLSID_RecordInfo */ ||
            (g.d1 >= 0x00020420 && g.d1 <= 0x00020425)); /* PSDispatch..PSTypeComp */
}
/* Optional custom class-object factories for builtin CLSIDs (e.g., IClassFactory + IParseDisplayName or custom aggregation). */
struct custom_class_obj_entry {
    const GUID *clsid;
    tt_com_factory get_obj;
    custom_class_obj_entry *next;
};
static custom_class_obj_entry *custom_class_objs = nullptr;

void tt_com_register_class_object(const GUID *clsid, tt_com_factory get_obj)
{
    if (!clsid || !get_obj) return;
    auto *e = new (std::nothrow) custom_class_obj_entry{ clsid, get_obj, custom_class_objs };
    if (!e) return;
    custom_class_objs = e;
}

bool tt_com_is_builtin(const GUID &clsid)
{
    for (custom_class_obj_entry *e = custom_class_objs; e; e = e->next)
        if (*e->clsid == clsid) return true;
    return com_find(clsid) != nullptr;
}

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out)
{
    for (custom_class_obj_entry *e = custom_class_objs; e; e = e->next)
        if (*e->clsid == clsid) return e->get_obj(iid, out);
    tt_com_class *cls = com_find(clsid);
    if (!cls) { if (!tt::com_clear(out)) return E_POINTER; return REGDB_E_CLASSNOTREG; }
    if ((is_ole_std_guid(clsid) && clsid.d1 == 0x00000320 /* CLSID_PSFactoryBuffer */) ||
        (iid == IID_IPSFactoryBuffer_misc && is_oleaut_psfactory_clsid(clsid)))
        return cls->create(iid, out);
    ClassFactory *f = new (std::nothrow) ClassFactory(cls);
    if (!f) { if (!tt::com_clear(out)) return E_POINTER; return E_OUTOFMEMORY; }
    HRESULT hr = f->QueryInterface(iid, out);
    f->Release();
    return hr;
}
/* Direct builtin instantiation for CoCreateInstance: avoids heap-allocating a transient
 * ClassFactory on every call, with the same aggregation semantics. */
HRESULT tt_com_builtin_create_instance(const GUID &clsid, tt::IUnknown *outer, const GUID &iid, void **out)
{
    for (custom_class_obj_entry *e = custom_class_objs; e; e = e->next)
        if (*e->clsid == clsid) return REGDB_E_CLASSNOTREG;   /* its own class object: the caller takes that path */
    tt_com_class *cls = com_find(clsid);
    if (!cls) { (void)tt_poke(out, (void *)nullptr); return REGDB_E_CLASSNOTREG; }
    if (is_ole_std_guid(clsid) && clsid.d1 == 0x00000320 /* CLSID_PSFactoryBuffer */)
        return REGDB_E_CLASSNOTREG;   /* (no IClassFactory: the caller takes the class-object path) */
    if (!tt_poke(out, (void *)nullptr)) return E_POINTER;
    void *obj = nullptr;
    HRESULT hr;
    if (cls->create_agg) {
        if (outer && !(iid == IID_IUnknown)) return E_NOINTERFACE;
        hr = cls->create_agg(outer, iid, &obj);
    } else {
        if (outer) return CLASS_E_NOAGGREGATION;
        hr = cls->create(iid, &obj);
    }
    if (hr >= 0 && obj) {
        if (!tt_poke(out, obj)) { tt_com_safe_release(obj); return E_POINTER; }
        return S_OK;
    }
    if (obj) tt_com_safe_release(obj);
    (void)tt_poke(out, (void *)nullptr);
    return hr < 0 ? hr : E_NOINTERFACE;
}
namespace tt_misc_com {
struct IMallocSpy_ : tt::IUnknown {
    virtual SIZE_T WINAPI PreAlloc(SIZE_T cbRequest) = 0;
    virtual void *WINAPI PostAlloc(void *pActual) = 0;
    virtual void *WINAPI PreFree(void *pRequest, BOOL fSpyed) = 0;
    virtual void WINAPI PostFree(BOOL fSpyed) = 0;
    virtual SIZE_T WINAPI PreRealloc(void *pRequest, SIZE_T cbRequest, void **ppNewRequest, BOOL fSpyed) = 0;
    virtual void *WINAPI PostRealloc(void *pActual, BOOL fSpyed) = 0;
    virtual void *WINAPI PreGetSize(void *pRequest, BOOL fSpyed) = 0;
    virtual SIZE_T WINAPI PostGetSize(SIZE_T cbActual, BOOL fSpyed) = 0;
    virtual void *WINAPI PreDidAlloc(void *pRequest, BOOL fSpyed) = 0;
    virtual int WINAPI PostDidAlloc(void *pRequest, BOOL fSpyed, int fActual) = 0;
    virtual void WINAPI PreHeapMinimize() = 0;
    virtual void WINAPI PostHeapMinimize() = 0;
};
} // namespace tt_misc_com
tt::IUnknown *tt_ole32_pin_malloc_spy(void);
void tt_ole32_unpin_malloc_spy(tt::IUnknown *);
bool tt_ole32_malloc_spy_is_spied(void *);
void tt_ole32_malloc_spy_track_alloc(void *);
void tt_ole32_malloc_spy_track_free(void *);
static tt::FiberVal<bool> t_in_malloc_spy;
struct MallocSpyGuard {
    tt::IUnknown *raw = nullptr;
    tt_misc_com::IMallocSpy_ *spy = nullptr;
    tt::UnwindUndo on_unwind;   /* an exception out of the program's spy */
    __attribute__((always_inline)) MallocSpyGuard()
        : raw((tt_undo_left(), t_in_malloc_spy.get()) ? nullptr : tt_ole32_pin_malloc_spy()), spy(static_cast<tt_misc_com::IMallocSpy_ *>(raw)), on_unwind(raw, unwound)
    {
        if (raw) t_in_malloc_spy.set(true);
    }
    static void unwound(void *p) { if (p) { t_in_malloc_spy.set(false); tt_ole32_unpin_malloc_spy((tt::IUnknown *)p); } }
    __attribute__((always_inline)) ~MallocSpyGuard()
    {
        on_unwind.end();
        unwound(raw);
    }
};
extern int tt_ole32_malloc_spy_active;
extern WINAPI void *tt_heap_alloc_ms(size_t n, bool zero);
extern WINAPI void tt_heap_free_ms(void *p);
extern WINAPI void *tt_heap_realloc_ms(void *p, size_t n, bool zero_new);

static WINAPI __attribute__((noinline, cold)) void co_set_oom_slow(void)
{
    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
}
static WINAPI __attribute__((noinline, cold)) void *co_task_mem_alloc_slow(SIZE_T n)
{
    MallocSpyGuard g;
    if (!g.spy) {
        void *p = tt_heap_alloc(n, false);
        if (!p) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return p;
    }
    SIZE_T req = n;
    if (tt_probe_com_slots(g.spy, { 3 }, false)) { tt::AppCall app; req = g.spy->PreAlloc(n); }
    if (n && !req) return nullptr;   /* refused: no PostAlloc, the last error stays (Windows 11, sweep166 spy.CoTaskMemAlloc.PreAlloc_gives_0) */
    void *p = tt_heap_alloc(req, false);
    if (!p) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    if (tt_probe_com_slots(g.spy, { 4 }, false)) { tt::AppCall app; p = g.spy->PostAlloc(p); }
    tt_ole32_malloc_spy_track_alloc(p);
    return p;
}
static WINAPI __attribute__((noinline, cold)) void co_task_mem_free_slow(void *p)
{
    MallocSpyGuard g;
    if (!g.spy) { tt_heap_free(p); return; }
    BOOL sp = tt_ole32_malloc_spy_is_spied(p) ? TRUE : FALSE;
    void *actual = p;
    if (tt_probe_com_slots(g.spy, { 5 }, false)) { tt::AppCall app; actual = g.spy->PreFree(p, sp); }
    tt_ole32_malloc_spy_track_free(p);   /* first: once freed, another thread may get this address */
    tt_heap_free(actual);
    if (tt_probe_com_slots(g.spy, { 6 }, false)) { tt::AppCall app; g.spy->PostFree(sp); }
}
static WINAPI __attribute__((noinline, cold)) void *co_task_mem_realloc_slow(void *p, SIZE_T n)
{
    if (n == 0) { co_task_mem_free_slow(p); return nullptr; }   /* the spy sees a Free (Windows 11) */
    MallocSpyGuard g;
    if (!g.spy) {
        void *res = tt_heap_realloc(p, n, false);
        if (!res) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return res;
    }
    void *actual = p;
    BOOL sp = tt_ole32_malloc_spy_is_spied(p) ? TRUE : FALSE;
    SIZE_T req = n;
    if (tt_probe_com_slots(g.spy, { 7 }, false)) { tt::AppCall app; req = g.spy->PreRealloc(p, n, &actual, sp); }
    if (!req) return nullptr;   /* refused: the block stays as it is, no PostRealloc (sweep166 spy.CoTaskMemRealloc.*.PreRealloc_gives_0) */
    tt_ole32_malloc_spy_track_free(p);
    void *res = tt_heap_realloc(actual, req, false);
    if (!res) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        if (sp) tt_ole32_malloc_spy_track_alloc(p);   /* still there */
    }
    if (tt_probe_com_slots(g.spy, { 8 }, false)) { tt::AppCall app; res = g.spy->PostRealloc(res, sp); }
    tt_ole32_malloc_spy_track_alloc(res);   /* a block from before the spy is spied from here on */
    return res;
}
extern "C" WINAPI __attribute__((no_stack_protector)) void *tt_CoTaskMemAlloc(SIZE_T n)
{
    if (__builtin_expect(__atomic_load_n(&tt_ole32_malloc_spy_active, __ATOMIC_ACQUIRE) != 0, 0))
        return co_task_mem_alloc_slow(n);
    void *p = tt_heap_alloc_ms(n, false);
    if (__builtin_expect(!p, 0)) co_set_oom_slow();
    return p;
}
extern "C" WINAPI __attribute__((no_stack_protector)) void *tt_CoTaskMemRealloc(void *p, SIZE_T n)
{
    if (!p) return tt_CoTaskMemAlloc(n);
    if (__builtin_expect(__atomic_load_n(&tt_ole32_malloc_spy_active, __ATOMIC_ACQUIRE) != 0, 0))
        return co_task_mem_realloc_slow(p, n);
    if (n == 0) { tt_heap_free_ms(p); return nullptr; }
    void *res = tt_heap_realloc_ms(p, n, false);
    if (__builtin_expect(!res, 0)) co_set_oom_slow();
    return res;
}
extern "C" WINAPI __attribute__((no_stack_protector)) void tt_CoTaskMemFree(void *p)
{
    if (!p) return;
    if (__builtin_expect(__atomic_load_n(&tt_ole32_malloc_spy_active, __ATOMIC_ACQUIRE) != 0, 0)) {
        co_task_mem_free_slow(p);
        return;
    }
    tt_heap_free_ms(p);
}
extern "C" SIZE_T tt_CoTaskMemGetSize(void *p)
{
    if (!p) return (SIZE_T)-1;
    MallocSpyGuard g;
    if (!g.spy) return tt_heap_size(p);
    BOOL sp = tt_ole32_malloc_spy_is_spied(p) ? TRUE : FALSE;
    void *actual = p;
    if (tt_probe_com_slots(g.spy, { 9 }, false)) { tt::AppCall app; actual = g.spy->PreGetSize(p, sp); }
    SIZE_T sz = actual ? tt_heap_size(actual) : (SIZE_T)-1;
    if (tt_probe_com_slots(g.spy, { 10 }, false)) { tt::AppCall app; sz = g.spy->PostGetSize(sz, sp); }
    return sz;
}
extern "C" int tt_CoTaskMemDidAlloc(void *p)
{
    if (!p) return -1;
    MallocSpyGuard g;
    if (!g.spy) return tt_heap_size(p) != (SIZE_T)-1 ? 1 : 0;
    BOOL sp = tt_ole32_malloc_spy_is_spied(p) ? TRUE : FALSE;
    void *actual = p;
    if (tt_probe_com_slots(g.spy, { 11 }, false)) { tt::AppCall app; actual = g.spy->PreDidAlloc(p, sp); }
    int r = actual ? (tt_heap_size(actual) != (SIZE_T)-1 ? 1 : 0) : -1;
    if (tt_probe_com_slots(g.spy, { 12 }, false)) { tt::AppCall app; r = g.spy->PostDidAlloc(p, sp, r); }
    return r;
}
extern "C" void tt_CoTaskMemHeapMinimize(void)
{
    MallocSpyGuard g;
    if (!g.spy) return;
    if (tt_probe_com_slots(g.spy, { 13 }, false)) { tt::AppCall app; g.spy->PreHeapMinimize(); }
    if (tt_probe_com_slots(g.spy, { 14 }, false)) { tt::AppCall app; g.spy->PostHeapMinimize(); }
}
static WINAPI LONG tt_CoCreateGuid(GUID *g)
{
    if (!g) return E_INVALIDARG;
    if (!tt_getrandom_full(g, sizeof *g)) return E_FAIL;
    g->d3 = (WORD)((g->d3 & 0x0FFF) | 0x4000);
    g->d4[0] = (BYTE)((g->d4[0] & 0x3F) | 0x80);
    return S_OK;
}
static WINAPI __attribute__((no_stack_protector)) int tt_StringFromGUID2(const GUID *g, LPWSTR s, int n)
{
    if (!g || !s || n < 39) return 0;
    static constexpr char hex[17] = "0123456789ABCDEF";
    DWORD d1 = g->d1;
    WORD d2 = g->d2, d3 = g->d3;
    const BYTE *d4 = g->d4;
    s[0] = '{';
    for (int i = 0; i < 8; i++) s[1 + i] = (WCHAR)hex[(d1 >> (28 - i * 4)) & 0xFu];
    s[9] = '-';
    for (int i = 0; i < 4; i++) s[10 + i] = (WCHAR)hex[(d2 >> (12 - i * 4)) & 0xFu];
    s[14] = '-';
    for (int i = 0; i < 4; i++) s[15 + i] = (WCHAR)hex[(d3 >> (12 - i * 4)) & 0xFu];
    s[19] = '-';
    s[20] = (WCHAR)hex[d4[0] >> 4]; s[21] = (WCHAR)hex[d4[0] & 0xFu];
    s[22] = (WCHAR)hex[d4[1] >> 4]; s[23] = (WCHAR)hex[d4[1] & 0xFu];
    s[24] = '-';
    for (int i = 0; i < 6; i++) {
        BYTE b = d4[2 + i];
        s[25 + i * 2] = (WCHAR)hex[b >> 4];
        s[26 + i * 2] = (WCHAR)hex[b & 0xFu];
    }
    s[37] = '}';
    s[38] = 0;
    return 39;
}
static int guid_hex(WCHAR c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static bool guid_hex_u(const WCHAR *s, int n, uint32_t *out)
{
    uint32_t v = 0;
    for (int i = 0; i < n; i++) {
        int d = guid_hex(s[i]);
        if (d < 0) { *out = v; return false; }
        v = (v << 4) | (uint32_t)d;
    }
    *out = v;
    return true;
}
/* Win11 combase GUIDFromString writes each parsed field directly into *g without pre-zeroing (Data4: whole bytes only) */
static bool guid_from_string_inplace(LPCWSTR s, GUID *g)
{
    if (s[0] != '{') return false;
    uint32_t v = 0;
    if (!guid_hex_u(s + 1, 8, &v)) { g->d1 = v; return false; }
    g->d1 = v;
    if (s[9] != '-') return false;
    if (!guid_hex_u(s + 10, 4, &v)) { g->d2 = (WORD)v; return false; }
    g->d2 = (WORD)v;
    if (s[14] != '-') return false;
    if (!guid_hex_u(s + 15, 4, &v)) { g->d3 = (WORD)v; return false; }
    g->d3 = (WORD)v;
    if (s[19] != '-') return false;
    for (int i = 0; i < 2; i++) {
        if (!guid_hex_u(s + 20 + i * 2, 2, &v)) return false;   /* a bad byte pair is not stored */
        g->d4[i] = (BYTE)v;
    }
    if (s[24] != '-') return false;
    for (int i = 0; i < 6; i++) {
        if (!guid_hex_u(s + 25 + i * 2, 2, &v)) return false;
        g->d4[2 + i] = (BYTE)v;
    }
    return s[37] == '}' && s[38] == 0;
}
static WINAPI LONG tt_CLSIDFromString(LPCWSTR s, GUID *g)
{
    if (!g) return E_INVALIDARG;
    if (!s) { memset(g, 0, sizeof *g); return S_OK; }
    if (!s[0]) return (LONG)0x800401F3;
    return guid_from_string_inplace(s, g) ? S_OK : (LONG)0x800401F3;
}

/* the settings are not used (every client is the same user); once per process: Windows 11, sweep117 install.CoInitializeSecurity.* */
static WINAPI LONG tt_CoInitializeSecurity(void *, LONG, void *, void *, DWORD, DWORD, void *, DWORD, void *)
{
    com_drain_retired_mta();
    if (!tt_com_has_any_apartment()) return (LONG)0x800401F0;   /* CO_E_NOTINITIALIZED */
    return __atomic_exchange_n(&com_security_set, true, __ATOMIC_ACQ_REL) ? (LONG)0x80010119 /* RPC_E_TOO_LATE */ : S_OK;
}
static WINAPI LONG tt_CoSetProxyBlanket(void *a, DWORD b, DWORD c, void *d, DWORD e, DWORD f, void *g, DWORD h) { (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; return a ? S_OK : E_INVALIDARG; }
static WINAPI LONG tt_CoRegisterMessageFilter(tt::IUnknown *filter, tt::IUnknown **prev)
{
    com_drain_retired_mta();
    bool implicit = false;
    int apt = current_apartment(&implicit);
    if (apt < 0 || apt == APT_MTA) return (LONG)0x80004021;   /* CO_E_NOT_SUPPORTED (Win11: uninitialized and MTA both return CO_E_NOT_SUPPORTED) */
    if (prev && !tt_mem_writable(prev, sizeof *prev)) return E_POINTER;
    if (filter && !tt_probe_com_iface(filter, 3, true)) return E_INVALIDARG;
    if (filter) { tt::AppCall app; filter->AddRef(); }
    tt::IUnknown *old = com_msg_filter;
    if (prev && !tt_poke_copy(prev, &old, sizeof old)) {
        if (filter) tt::com_release_safe(filter);
        return E_POINTER;
    }
    com_msg_filter = filter;
    if (!prev && old) tt::com_release_safe(old);
    return S_OK;
}
/* COM server security. A thread that runs an incoming cross-process call (src/orpc.cpp sets
 * tt_com_call_client) has a call context: IServerSecurity (client and server are the same user here, so
 * impersonating the client changes nothing and only the state is kept) and ICallingProcessInfo (a handle
 * of the calling process; Microsoft's GameInput service checks its callers with it). Outside a call the
 * calls fail with RPC_E_CALL_COMPLETE as on Windows (MicrosoftEdgeUpdate.exe delay-loads them). */
#define RPC_E_CALL_COMPLETE_ ((LONG)0x80010117)
extern DWORD tt_com_call_client_get(void);
extern bool tt_com_call_impersonating_get(void);
extern bool tt_com_call_impersonating_set(bool v, DWORD expected_pid);   /* src/orpc.cpp: reverted at call end */
TT_GUID(IID_IServerSecurity_, 0x0000013E, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICallingProcessInfo_, 0x68C6A1B9, 0xDE39, 0x42C3, 0x8D, 0x28, 0xBF, 0x40, 0xA5, 0x12, 0x65, 0x41);
struct IServerSecurity_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryBlanket(DWORD *authn, DWORD *authz, WCHAR **princ, DWORD *level, DWORD *imp, void **privs, DWORD *caps) = 0;
    virtual HRESULT WINAPI ImpersonateClient() = 0;
    virtual HRESULT WINAPI RevertToSelf() = 0;
    virtual BOOL WINAPI IsImpersonating() = 0;
};
struct ICallingProcessInfo_ : tt::IUnknown { virtual HRESULT WINAPI OpenCallerProcessHandle(DWORD access, HANDLE *out) = 0; };
namespace {
struct CallContext;
struct CallingProcess final : tt::Com<CallingProcess, ICallingProcessInfo_> {   /* tear-off of CallContext */
    CallContext *outer;
    explicit CallingProcess(CallContext *o);
    ~CallingProcess();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI OpenCallerProcessHandle(DWORD access, HANDLE *out) override;
};
struct CallContext final : tt::Com<CallContext, IServerSecurity_> {
    DWORD pid;
    explicit CallContext(DWORD p) : pid(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_ICallingProcessInfo_) {
            auto *cp = new (std::nothrow) CallingProcess(this);
            if (!cp) return E_OUTOFMEMORY;
            *out = static_cast<ICallingProcessInfo_ *>(cp);
            return S_OK;
        }
        return qi(*piid, out, { &IID_IServerSecurity_ });
    }
    HRESULT WINAPI QueryBlanket(DWORD *authn, DWORD *authz, WCHAR **princ, DWORD *level, DWORD *imp, void **privs, DWORD *caps) override
    {
        if ((authn && !tt_mem_writable(authn, sizeof *authn)) ||
            (authz && !tt_mem_writable(authz, sizeof *authz)) ||
            (princ && !tt_mem_writable(princ, sizeof *princ)) ||
            (level && !tt_mem_writable(level, sizeof *level)) ||
            (imp   && !tt_mem_writable(imp,   sizeof *imp))   ||
            (privs && !tt_mem_writable(privs, sizeof *privs)) ||
            (caps  && !tt_mem_writable(caps,  sizeof *caps)))
            return E_POINTER;
        /* local RPC between processes of one user: NTLM-style defaults, as Windows reports for ncalrpc */
        if (authn) *authn = 10;   /* RPC_C_AUTHN_WINNT */
        if (authz) *authz = 0;    /* RPC_C_AUTHZ_NONE */
        if (princ) *princ = nullptr;
        if (level) *level = 6;    /* RPC_C_AUTHN_LEVEL_PKT_PRIVACY */
        if (imp) *imp = 3;        /* RPC_C_IMP_LEVEL_IMPERSONATE */
        if (privs) *privs = nullptr;
        if (caps) *caps = 0;
        return tt_com_call_client_get() == pid ? S_OK : RPC_E_CALL_COMPLETE_;
    }
    HRESULT WINAPI ImpersonateClient() override { return tt_com_call_impersonating_set(true, pid) ? S_OK : RPC_E_CALL_COMPLETE_; }
    HRESULT WINAPI RevertToSelf() override { return tt_com_call_impersonating_set(false, pid) ? S_OK : RPC_E_CALL_COMPLETE_; }
    BOOL WINAPI IsImpersonating() override { return tt_com_call_client_get() == pid && tt_com_call_impersonating_get(); }
};
CallingProcess::CallingProcess(CallContext *o) : outer(o) { outer->AddRef(); }
CallingProcess::~CallingProcess() { outer->Release(); }
HRESULT WINAPI CallingProcess::QueryInterface(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    const GUID *piid = tt_refiid_ptr(iid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
    if (!(*piid == IID_ICallingProcessInfo_)) return outer->QueryInterface(*piid, out);   /* IUnknown too: COM identity */
    return qi(*piid, out, { &IID_ICallingProcessInfo_ });
}
HRESULT WINAPI CallingProcess::OpenCallerProcessHandle(DWORD access, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    HANDLE h = ((op_t)TT_BUILTIN_CACHED("kernel32", "OpenProcess"))(access, FALSE, tt_win_id(outer->pid));
    if (!h) {
        DWORD e = ((DWORD (WINAPI *)(void))TT_BUILTIN_CACHED("kernel32", "GetLastError"))();
        return (HRESULT)(0x80070000u | (e & 0xFFFF));
    }
    *out = h;
    return S_OK;
}
}
static thread_local tt::IUnknown *t_switched_call_ctx = nullptr;
tt::IUnknown *tt_com_switch_call_context(tt::IUnknown *new_obj)
{
    tt::IUnknown *old = t_switched_call_ctx;
    t_switched_call_ctx = new_obj;
    return old;
}
static WINAPI LONG tt_CoGetCallContext(const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof *out)) return E_POINTER;
    if (!iid) { *out = NULL; return E_INVALIDARG; }
    GUID giid;
    if (!tt_probe_read_guid(iid, &giid)) return E_POINTER;
    DWORD client = tt_com_call_client_get();
    if (!t_switched_call_ctx && !client) return RPC_E_CALL_COMPLETE_;   /* *out is left alone */
    *out = NULL;
    if (t_switched_call_ctx) {
        tt::IUnknown *ctx = t_switched_call_ctx;
        if (!tt_probe_com_slots(ctx, { 0 }, false)) return E_POINTER;
        void *res = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = ctx->QueryInterface(giid, &res); }
        if (!tt_poke(out, res)) {
            if (hr >= 0 && res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
        return hr;
    }
    CallContext *c = new (std::nothrow) CallContext(client);
    if (!c) return E_OUTOFMEMORY;
    HRESULT hr = c->QueryInterface(giid, out);
    c->Release();
    return hr;
}
static WINAPI LONG tt_CoImpersonateClient(void) { return tt_com_call_impersonating_set(true, 0) ? S_OK : RPC_E_CALL_COMPLETE_; }
static WINAPI LONG tt_CoRevertToSelf(void) { return tt_com_call_impersonating_set(false, 0) ? S_OK : RPC_E_CALL_COMPLETE_; }
/* the server process reference count (CoAddRefServerProcess/CoReleaseServerProcess) */
static volatile LONG server_refs;
static WINAPI ULONG tt_CoAddRefServerProcess(void) { return (ULONG)__atomic_add_fetch(&server_refs, 1, __ATOMIC_ACQ_REL); }
static WINAPI ULONG tt_CoReleaseServerProcess(void)
{
    if (tt_com_apartment() < 0) return 0;   /* and nothing is counted, while CoAddRefServerProcess counts without COM */
    /* Win11: plain InterlockedDecrement without clamping at 0; suspends class objects when reaching 0 */
    LONG n = __atomic_sub_fetch(&server_refs, 1, __ATOMIC_ACQ_REL);
    if (n == 0) ((LONG (WINAPI *)(void))TT_BUILTIN_CACHED("ole32", "CoSuspendClassObjects"))();
    return (ULONG)n;
}
/* streams of a CLSID (WriteClassStm/ReadClassStm, OleSaveToStream) */
struct IPersistStream_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ *) = 0;
    virtual HRESULT WINAPI Save(IStream_ *, BOOL) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *) = 0;
};
TT_GUID(IID_IPersistStream_, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
static WINAPI LONG tt_WriteClassStm(IStream_ *s, const GUID *clsid)
{
    if (!s || !clsid) return E_INVALIDARG;
    GUID g{};
    if (!tt_peek_copy(&g, clsid, sizeof g) || !tt_probe_com_slots(s, { 4 })) return E_POINTER;
    return tt_istream_write_exact(s, &g, sizeof g, nullptr, (HRESULT)0x8003001D /* STG_E_WRITEFAULT */);
}
static WINAPI LONG tt_ReadClassStm(IStream_ *s, GUID *clsid)
{
    if (!s || !clsid) return E_INVALIDARG;
    if (!tt_mem_writable(clsid, sizeof(GUID)) || !tt_probe_com_slots(s, { 3 })) return E_POINTER;
    size_t got = 0;
    LONG hr = tt_istream_read_exact(s, clsid, sizeof(GUID), &got, (HRESULT)0x8003001E /* STG_E_READFAULT */, /*dst_is_guest=*/true);
    if (hr < 0 || got != sizeof(GUID)) {
        tt_poke_zero(clsid, sizeof *clsid);
        return hr < 0 ? hr : (LONG)0x8003001E /* STG_E_READFAULT */;
    }
    return S_OK;
}
static WINAPI LONG tt_OleSaveToStream(IPersistStream_ *obj, IStream_ *s)
{
    if (!s || !obj) return E_INVALIDARG;
    if (!tt_probe_com_slots(obj, { 3, 6 }) || !tt_probe_com_slots(s, { 4 })) return E_POINTER;
    GUID *g = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), true));
    if (!g) return E_OUTOFMEMORY;
    tt::UnwindUndo g_undo(g, tt_heap_free);
    LONG hr;
    { tt::AppCall app; hr = obj->GetClassID(g); }
    GUID clsid = *g;
    g_undo.end();
    tt_heap_free(g);
    if (hr >= 0) hr = tt_istream_write_exact(s, &clsid, sizeof clsid, nullptr, (HRESULT)0x8003001D /* STG_E_WRITEFAULT */);
    if (hr >= 0) { tt::AppCall app; hr = obj->Save(s, TRUE); }
    return hr;
}
/* OleLockRunning: through IRunnableObject when the object has it */
struct IRunnableObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetRunningClass(GUID *) = 0;
    virtual HRESULT WINAPI Run(void *) = 0;
    virtual BOOL WINAPI IsRunning() = 0;
    virtual HRESULT WINAPI LockRunning(BOOL, BOOL) = 0;
    virtual HRESULT WINAPI SetContainedObject(BOOL) = 0;
};
TT_GUID(IID_IRunnableObject_, 0x00000126, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
static WINAPI LONG tt_OleLockRunning(tt::IUnknown *obj, BOOL lock, BOOL last)
{
    if (!obj) return E_INVALIDARG;
    if (!tt_probe_com_slots(obj, {})) return E_POINTER;
    IRunnableObject_ *r = NULL;
    LONG qi_hr;
    GUID iid = IID_IRunnableObject_;
    asm volatile("" : "+m"(iid));
    { tt::AppCall app; qi_hr = obj->QueryInterface(iid, (void **)&r); }
    if (qi_hr < 0 || !r) return S_OK;
    if (!tt_probe_com_slots(r, { 6 })) {
        if (tt_probe_com_slots(r, { 2 }, false)) { tt::AppCall app; r->Release(); }
        return E_POINTER;
    }
    tt::CallRefs refs;
    refs.hold(r, [](void *p) { tt::AppCall app; ((IRunnableObject_ *)p)->Release(); });
    tt::AppCall app;
    return r->LockRunning(lock, last);
}
static WINAPI HRESULT tt_CLSIDFromStringOrProgID(LPCWSTR s, GUID *g);
/* CoGetObject: the class monikers "new:{clsid}" and "Elevation:Administrator!new:{clsid}" (the process
 * is elevated already) create the object; other display names go through MkParseDisplayName + BindToObject. */
/* Windows makes the elevation moniker's object in a process of its own, so it is a proxy there.
 * shortcut: the last 8 by address and without a reference: a later object of Titania at the same address counts too, which
 * only gives it S_OK in CoAllowSetForegroundWindow; a real server process would end this */
static void *elevated_objects[8];
static unsigned elevated_next;
bool tt_com_was_elevated(tt::IUnknown *unk)
{
    if (!__atomic_load_n(&elevated_next, __ATOMIC_RELAXED)) return false;
    void *id = tt::com_identity(unk);
    for (void *&e : elevated_objects) if (id && __atomic_load_n(&e, __ATOMIC_RELAXED) == id) return true;
    return false;
}
static WINAPI LONG tt_CoGetObject(const WCHAR *name, void *bind_opts, const GUID *iid, void **out)
{
    if (out && tt_mem_writable(out, sizeof(void *))) *out = NULL;
    if (!name || !iid || !out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    GUID want_iid{};
    if (!tt_probe_read_guid(iid, &want_iid)) return E_INVALIDARG;
    std::u16string n;
    if (!tt_read_guest_wstr(name, n)) return E_INVALIDARG;
    auto starts = [&](const char16_t *p) { size_t l = std::char_traits<char16_t>::length(p); if (n.size() < l) return false; for (size_t i = 0; i < l; i++) if (tt_upcase16_hot(n[i]) != tt_upcase16_hot(p[i])) return false; return true; };
    bool elevation = starts(u"Elevation:");
    if (elevation) {
        size_t bang = n.find(u'!');
        if (bang == std::u16string::npos) return (LONG)0x800401E4 /* MK_E_SYNTAX */;
        n = n.substr(bang + 1);
    }
    if (starts(u"new:")) {
        GUID clsid;
        {
            std::u16string raw = n.substr(4);
            if (tt_CLSIDFromStringOrProgID((const WCHAR *)raw.c_str(), &clsid) < 0) {
                std::u16string braced = (!raw.empty() && raw[0] != u'{') ? (u"{" + raw + u"}") : raw;
                if (tt_CLSIDFromString((const WCHAR *)braced.c_str(), &clsid) < 0) return (LONG)0x800401E4;
            }
        }
        std::u16string().swap(n);
        auto cci = TT_BUILTIN_FN("ole32", CoCreateInstance, LONG, const GUID &, void *, DWORD, const GUID &, void **);
        if (!cci) return (LONG)0x800401E4;
        void *res = nullptr;
        LONG hr = cci(clsid, NULL, 0x17 /* CLSCTX_ALL */, want_iid, &res);
        if (hr >= 0) {
            if (!tt_poke(out, res)) {
                if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
                return E_POINTER;
            }
            if (elevation && res)
                __atomic_store_n(&elevated_objects[__atomic_fetch_add(&elevated_next, 1, __ATOMIC_RELAXED) % 8], (void *)tt::com_identity((tt::IUnknown *)res), __ATOMIC_RELAXED);
        }
        return hr;
    }
    typedef HRESULT (WINAPI *cbc_t)(DWORD, ttcom::IBindCtx **);
    typedef HRESULT (WINAPI *mpdn_t)(ttcom::IBindCtx *, const WCHAR *, ULONG *, ttcom::IMoniker **);
    auto cbc = (cbc_t)TT_BUILTIN_CACHED("ole32", "CreateBindCtx");
    auto mpdn = (mpdn_t)TT_BUILTIN_CACHED("ole32", "MkParseDisplayName");
    if (!cbc || !mpdn) return (LONG)0x800401E4;
    auto *nbuf = new (std::nothrow) std::u16string(std::move(n));
    std::u16string().swap(n);
    if (!nbuf) return E_OUTOFMEMORY;
    tt::UnwindUndo n_undo(nbuf, [](void *p) { delete static_cast<std::u16string *>(p); });
    tt::CallRefs refs;
    ttcom::IBindCtx *bc = nullptr;
    ttcom::IMoniker *mk = nullptr;
    HRESULT hr = cbc(0, &bc);
    if (hr < 0 || !bc) { n_undo.end(); delete nbuf; return hr < 0 ? hr : E_OUTOFMEMORY; }
    refs.hold(bc, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (bind_opts) {
        { tt::AppCall app; hr = bc->SetBindOptions((ttcom::BIND_OPTS3 *)bind_opts); }
        if (hr < 0) { n_undo.end(); delete nbuf; return hr; }
    }
    ULONG eaten = 0;
    hr = mpdn(bc, (const WCHAR *)nbuf->c_str(), &eaten, &mk);
    n_undo.end();
    delete nbuf;
    if (hr >= 0 && mk) {
        refs.hold(mk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!tt_probe_com_slots(mk, { 8 })) return (HRESULT)0x8000FFFF;
        void *res = nullptr;
        { tt::AppCall app; hr = mk->BindToObject(bc, nullptr, want_iid, &res); }
        if (hr >= 0 && !tt_poke(out, res)) {
            if (res) tt::com_release_safe(static_cast<tt::IUnknown *>(res));
            return E_POINTER;
        }
    }
    return hr;
}

static WINAPI LONG tt_IIDFromString(LPCWSTR s, GUID *g)
{
    if (!g) return E_INVALIDARG;
    if (!s) { memset(g, 0, sizeof *g); return S_OK; }
    if (tt_wcslen(s) != 38) return E_INVALIDARG;
    return guid_from_string_inplace(s, g) ? S_OK : (LONG)0x800401F4 /* CO_E_IIDSTRING */;
}
static HRESULT clsid_from_progid(LPCWSTR progid, GUID *out, bool check_sxs);
/* CLSIDFromString (not IIDFromString): a non-empty string that does not start with '{' is a ProgID.
 * Unlike CLSIDFromProgID, CLSIDFromString does NOT consult the activation context (Win11 26100). */
static WINAPI HRESULT tt_CLSIDFromStringOrProgID(LPCWSTR s, GUID *g)
{
    if (!g) return E_INVALIDARG;
    if (!s) { memset(g, 0, sizeof *g); return S_OK; }
    if (!s[0]) return (HRESULT)0x800401F3;
    return s[0] != '{' ? clsid_from_progid(s, g, false) : tt_CLSIDFromString(s, g);
}
TT_EXPORTS("ole32", ole32,
    TT_X(CoInitializeEx), TT_X(CoInitialize), TT_X(CoUninitialize), TT_X(CoRegisterInitializeSpy), TT_X(CoRevokeInitializeSpy), TT_X(OleInitialize), TT_X(OleUninitialize),
    TT_X(CoIncrementMTAUsage), TT_X(CoDecrementMTAUsage), TT_X(CoTaskMemAlloc), TT_X(CoTaskMemRealloc), TT_X(CoTaskMemFree), TT_X(CoCreateGuid),
    TT_X(StringFromGUID2), { "CLSIDFromString", (void *)tt_CLSIDFromStringOrProgID }, TT_X(IIDFromString),
    TT_X(CoInitializeSecurity), TT_X(CoSetProxyBlanket), TT_X(CoRegisterMessageFilter), TT_X(CoGetCallContext), TT_X(CoImpersonateClient),
    TT_X(CoRevertToSelf), TT_X(CoAddRefServerProcess), TT_X(CoReleaseServerProcess), TT_X(WriteClassStm), TT_X(ReadClassStm), TT_X(OleSaveToStream),
    TT_X(OleLockRunning), TT_X(CoGetObject))

/* ------------------------------------------------------------------ winmm, dwmapi, imm32, version */

/* the finest period any caller asked for drives the KUSER_SHARED_DATA clocks (kuser.cpp), as
 * timeBeginPeriod drives the clock interrupt on Windows */
static int period_refs[16];   /* periods 1..15 ms; coarser ones change nothing */
static uint32_t nt_period_us; /* NtSetTimerResolution's one request per process (us, 0 = none) */
static bool nt_period_set;
static pthread_mutex_t period_lock = PTHREAD_MUTEX_INITIALIZER;
static void period_apply_locked(void)
{
    extern void tt_kuser_set_period_us(uint32_t us);
    uint32_t best_us = 0;
    for (uint32_t i = 1; i < 16 && !best_us; i++) if (period_refs[i]) best_us = i * 1000u;
    if (nt_period_us && (!best_us || nt_period_us < best_us)) best_us = nt_period_us;
    tt_kuser_set_period_us(best_us);
}
/* NtSetTimerResolution (process.cpp): Set=TRUE replaces the process's request (100 ns units,
 * honored down to 5000 = 0.5 ms), Set=FALSE drops it; STATUS_TIMER_RESOLUTION_NOT_SET when none */
LONG tt_timer_resolution_request(ULONG want, bool set)
{
    pthread_mutex_lock(&period_lock);
    LONG st = 0;
    if (set) {
        uint64_t us = (uint64_t)want / 10u;   /* round down so cur <= requested (ntdll/time.c) */
        nt_period_us = us < 500u ? 500u : us < 15625u ? (uint32_t)us : 0u;
        nt_period_set = true;
    } else if (nt_period_set) {
        nt_period_us = 0; nt_period_set = false;
    } else st = (LONG)0xC0000245;   /* STATUS_TIMER_RESOLUTION_NOT_SET */
    if (!st) period_apply_locked();
    pthread_mutex_unlock(&period_lock);
    return st;
}
static WINAPI UINT tt_timeBeginPeriod(UINT p)
{
    if (!p) return 97;   /* TIMERR_NOCANDO */
    if (p < 16) { pthread_mutex_lock(&period_lock); period_refs[p]++; period_apply_locked(); pthread_mutex_unlock(&period_lock); }
    return 0;
}
static WINAPI UINT tt_timeEndPeriod(UINT p)
{
    if (!p) return 97;
    if (p < 16) {
        pthread_mutex_lock(&period_lock);
        bool ok = period_refs[p] > 0;
        if (ok) { period_refs[p]--; period_apply_locked(); }
        pthread_mutex_unlock(&period_lock);
        if (!ok) return 97;
    }
    return 0;
}
/* TIMECAPS {wPeriodMin, wPeriodMax}; NULL or a short size is TIMERR_NOCANDO (Windows, Wine's timer.c; bug: NULL crashed) */
static WINAPI UINT tt_timeGetDevCaps(UINT *c, UINT n) { if (!c || n < 8) return 97 /* TIMERR_NOCANDO */; c[0] = 1; c[1] = 1000000; return 0; }
extern "C" WINAPI uint64_t tt_tick_fast_ms(void);      /* kernel32.cpp: shared monotonic invariant-TSC tick clock */
static WINAPI DWORD tt_winmm_timeGetTime(void) { return (DWORD)tt_tick_fast_ms(); }   /* exact same clock base as QPC / kernel32 timeGetTime / GetTickCount */

static WINAPI LONG tt_DwmIsCompositionEnabled(BOOL *e) { if (!e) return E_INVALIDARG; *e = TRUE; return S_OK; }
/* the monitor whose vblanks are "the composition" for this process: the one its focus window is on, without the focus the one
 * of the window that had it last or of the first one shown, else the primary. DwmFlush and DwmGetCompositionTimingInfo agree on it: a program that
 * predicts the next DwmFlush from qpcVBlank + qpcRefreshPeriod gets the grid it then waits on. */
static int dwm_monitor(void)
{
    int mon = tt_wl_focus_monitor();
    return mon < 0 || mon >= tt_wl_monitor_count() ? 0 : mon;
}
/* DwmFlush: returns at the next composition, i.e. the next vblank of dwm_monitor(), on the grid
 * of wp_presentation feedback. Not alertable. */
static WINAPI LONG tt_DwmFlush(void)
{
    tt_vblank_wait(dwm_monitor(), tt_vblank_now());
    return S_OK;
}
static bool dwm_is_desktop(HWND h)
{
    if (!h) return false;
    typedef HWND (WINAPI *gdw_t)(void);
    static void *slot_;
    auto fn = (gdw_t)tt_cached_builtin(&slot_, "user32", "GetDesktopWindow");
    return fn && h == fn();
}
struct dwm_attr_state {
    tt_window *win = nullptr;
    DWORD freeze_rep = 0;     /* 15: DWMWA_FREEZE_REPRESENTATION */
    DWORD passive_upd = 0;    /* 16: DWMWA_PASSIVE_UPDATE_MODE */
    DWORD host_backdrop = 0;  /* 19: DWMWA_USE_HOSTBACKDROPBRUSH */
    DWORD dark_mode = 0;      /* 20: DWMWA_USE_IMMERSIVE_DARK_MODE */
    DWORD corner_pref = 0;    /* 33: DWMWA_WINDOW_CORNER_PREFERENCE */
    DWORD backdrop_type = 0;  /* 38: DWMWA_SYSTEMBACKDROP_TYPE */
};
static pthread_mutex_t dwm_attr_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, dwm_attr_state> dwm_attr_map;
static uint32_t dwm_attr_count;
static size_t dwm_attr_gc_next = 64;
static void dwm_attr_gc(void)
{
    std::vector<std::pair<HWND, tt_window *>> snap;
    {
        tt::SysvScopedLock lk(dwm_attr_lock);
        if (dwm_attr_map.size() < dwm_attr_gc_next) return;
        if (!tt::try_vec_grow(snap, dwm_attr_map.size())) return;
        for (const auto &kv : dwm_attr_map) snap.push_back({ kv.first, kv.second.win });
    }
    std::vector<std::pair<HWND, tt_window *>> dead;
    for (const auto &e : snap) {
        tt_window *cur = tt_window_get(e.first);
        if (cur != e.second || (!cur && !dwm_is_desktop(e.first))) {
            if (tt::try_vec_grow(dead, dead.size() + 1u)) dead.push_back(e);
        }
    }
    tt::SysvScopedLock lk(dwm_attr_lock);
    for (const auto &e : dead) {
        auto it = dwm_attr_map.find(e.first);
        if (it != dwm_attr_map.end() && it->second.win == e.second) dwm_attr_map.erase(it);
    }
    __atomic_store_n(&dwm_attr_count, (uint32_t)dwm_attr_map.size(), __ATOMIC_RELEASE);
    dwm_attr_gc_next = dwm_attr_map.size() * 2u > 64u ? dwm_attr_map.size() * 2u : 64u;
}
static WINAPI LONG tt_DwmGetWindowAttribute(HWND h, DWORD a, void *v, DWORD n)
{
    if (!v) {
        if (!h && !a && !n) tt_set_last_error(0);
        return E_INVALIDARG;
    }
    /* Win11 10.0.26100 DwmGetWindowAttribute attribute/size/handle validation order:
     * - gettable 4-byte attrs (cb >= 4; attr 37 requires exact cb == 4): 1, 14, 15, 16, 19, 20, 33, 37, 38
     * - gettable 16-byte RECT attrs (cb < 16 -> E_NOT_SUFFICIENT_BUFFER before HWND check): 5, 9
     * - set-only / non-gettable attrs that validate HWND first (4-byte: 2,3,4,6,7,10,11,12,13,39; 16-byte: 40)
     * - all other attrs -> E_INVALIDARG before HWND check */
    bool get4 = (a == 1 || a == 14 || a == 15 || a == 16 || a == 19 || a == 20 || a == 33 || a == 37 || a == 38);
    bool get16 = (a == 5 || a == 9);
    bool setonly4 = (a == 2 || a == 3 || a == 4 || a == 6 || a == 7 || a == 10 || a == 11 || a == 12 || a == 13 || a == 39);
    bool setonly16 = (a == 40);
    if (!get4 && !get16 && !setonly4 && !setonly16) return E_INVALIDARG;
    if (a == 37) {
        if (n != 4) return E_INVALIDARG;
    } else if (get16 || setonly16) {
        if (n == 0) return E_INVALIDARG;
        if (n < 16) return (LONG)0x8007007Au;   /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
    } else if (n < 4) {
        return E_INVALIDARG;
    }
    tt_window *w = tt_window_get(h);
    tt_xwin_info xi = {};
    bool xw = !w && !dwm_is_desktop(h) && tt_xwin_query(h, &xi);
    if (!w && !dwm_is_desktop(h) && !xw) { tt_set_last_error(ERROR_INVALID_HANDLE); return (LONG)0x80070006; }   /* E_HANDLE */
    if (setonly4 || setonly16) return E_INVALIDARG;
    if (n && !tt_mem_writable(v, n)) { tt_set_last_error(ERROR_NOACCESS); return (LONG)0x800703e6; }
    if (a == 9 /* DWMWA_EXTENDED_FRAME_BOUNDS */) {
        if ((!w && !xw) || (w && (w->style & 0x40000000u /* WS_CHILD */)) || (xw && (xi.style & 0x40000000u))) return (LONG)0x80070006;   /* E_HANDLE */
        if (w) memcpy(v, &w->rect, 16);
        else memcpy(v, &xi.window, 16);
        return S_OK;
    }
    if (a == 5 /* DWMWA_CAPTION_BUTTON_BOUNDS */) {
        memset(v, 0, 16);
        return S_OK;
    }
    DWORD out = 0;
    if (a == 1 /* DWMWA_NCRENDERING_ENABLED */) out = TRUE;
    else if (a == 14 /* DWMWA_CLOAKED */) out = (w && w->dwm_cloaked) ? 1u : 0u;   /* DWM_CLOAKED_APP */
    else if (!xw && (a == 15 || a == 16 || a == 19 || a == 20 || a == 33 || a == 38) &&
             __atomic_load_n(&dwm_attr_count, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock lk(dwm_attr_lock);
        auto it = dwm_attr_map.find(h);
        if (it != dwm_attr_map.end() && it->second.win == w) {
            if (a == 15) out = it->second.freeze_rep;
            else if (a == 16) out = it->second.passive_upd;
            else if (a == 19) out = it->second.host_backdrop;
            else if (a == 20) out = it->second.dark_mode;
            else if (a == 33) out = it->second.corner_pref;
            else if (a == 38) out = it->second.backdrop_type;
        }
    }
    memcpy(v, &out, 4);
    return S_OK;
}
void tt_window_set_glass_margins(tt_window *w, const int32_t mg[4]);   /* user32_ext.cpp */
void tt_window_set_glass_blur(tt_window *w, bool on);
void tt_window_set_glass_attr(tt_window *w, DWORD a, DWORD val);
/* Audit 5.5 (was S_OK for anything): an invalid window is E_HANDLE; an attribute that cannot be set (the get-only
 * NCRENDERING_ENABLED 1, CAPTION_BUTTON_BOUNDS 5, EXTENDED_FRAME_BOUNDS 9, CLOAKED 14, VISIBLE_FRAME_BORDER_THICKNESS 37;
 * 0 and unknown ones), a size other than the 4 bytes of every settable one, or no value is E_INVALIDARG, as on Windows.
 * Known: 2-20 and 33-38, DWMWA_REDIRECTIONBITMAP_ALPHA 39 (SDK 26100) and the undocumented Mica switch 1029 (Windows 11 22000),
 * which apps still set by build number. Accepted values do not change how the compositor draws the window (no
 * server-side frame) */
static WINAPI LONG tt_DwmSetWindowAttribute(HWND h, DWORD a, const void *v, DWORD n)
{
    if (!v || !a || (a > 39 && a != 1029) || (a >= 21 && a <= 32) || a == 1 || a == 5 || a == 9 || a == 14 || a == 37 || n != 4)
        return E_INVALIDARG;   /* Win11 26100 also rejects the unnamed 21-32, before the window check */
    if (!tt_mem_readable(v, n)) { tt_set_last_error(ERROR_NOACCESS); return (LONG)0x800703e6; }
    DWORD val; memcpy(&val, v, 4);
    /* enum values out of range (Win11 26100): DWMFLIP3DWINDOWPOLICY 0-2, DWM_WINDOW_CORNER_PREFERENCE 0-3 */
    if ((a == 8 && val > 2) || (a == 33 && val > 3)) return E_INVALIDARG;
    tt_window *w = tt_window_get(h);
    if (!w && !dwm_is_desktop(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return (LONG)0x80070006; }   /* E_HANDLE */
    if (a == 13 /* DWMWA_CLOAK */ && w) {
        bool want = val != 0;
        if (__atomic_exchange_n(&w->dwm_cloaked, want, __ATOMIC_ACQ_REL) != want) {
            /* Hide/unhide Wayland surface while preserving WS_VISIBLE & w->visible state */
            tt_wl_window *wl = __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE);
            if (wl && !w->wl_parked && !w->destroyed && w->visible)
                tt_wl_show(wl, !want);
        }
    }
    if (a == 15 || a == 16 || a == 19 || a == 20 || a == 33 || a == 38) {
        bool need_gc = false;
        {
            tt::SysvScopedLock lk(dwm_attr_lock);
            auto it = dwm_attr_map.find(h);
            if (it == dwm_attr_map.end()) {
                if (!tt::try_hash_insert_probe(dwm_attr_map))
                    return E_OUTOFMEMORY;
                it = dwm_attr_map.emplace(h, dwm_attr_state{ w }).first;
            }
            auto &st = it->second;
            if (st.win != w) st = dwm_attr_state{ w };
            if (a == 15) st.freeze_rep = val != 0 ? 1u : 0u;
            else if (a == 16) st.passive_upd = val != 0 ? 1u : 0u;
            else if (a == 19) st.host_backdrop = val != 0 ? 1u : 0u;
            else if (a == 20) st.dark_mode = val != 0 ? 1u : 0u;
            else if (a == 33) st.corner_pref = val;
            else if (a == 38) st.backdrop_type = val;
            __atomic_store_n(&dwm_attr_count, (uint32_t)dwm_attr_map.size(), __ATOMIC_RELEASE);
            need_gc = dwm_attr_map.size() >= dwm_attr_gc_next;
        }
        if (need_gc) dwm_attr_gc();
    }
    /* frame/backdrop attributes affecting glass composition: NCRENDERING_POLICY, DARK_MODE, CAPTION_COLOR, BACKDROP, Mica */
    if (w && (a == 2 || a == 20 || a == 35 || a == 38 || a == 1029)) tt_window_set_glass_attr(w, a, val);
    return S_OK;
}
/* An invalid window or NULL margins is E_INVALIDARG (setting ERROR_INVALID_WINDOW_HANDLE on invalid HWND).
 * Any negative margin is the "sheet of glass"; positive/one-sided margins extend glass into those edges only (Win11 26100). */
static WINAPI LONG tt_DwmExtendFrameIntoClientArea(HWND h, const void *m)
{
    tt_window *w = tt_window_get(h);
    if (!w && !dwm_is_desktop(h)) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return E_INVALIDARG; }
    if (!m || !tt_mem_readable(m, 16)) return E_INVALIDARG;
    int32_t mg[4]; memcpy(mg, m, sizeof mg);
    if (w) tt_window_set_glass_margins(w, mg);
    return S_OK;
}
/* MMCSS scheduling of the process's DWM client: host Linux thread priorities/scheduling stay as they are (left to the
 * host scheduler), and Windows has no call that reads the state back: it is kept for the log only. */
static WINAPI LONG tt_DwmEnableMMCSS(BOOL fEnableMMCSS)
{
    if (__builtin_expect(tt_debug, 0)) {
        static int32_t enabled;
        static uint32_t transitions;
        int32_t want = fEnableMMCSS ? 1 : 0;
        int32_t prev = __atomic_exchange_n(&enabled, want, __ATOMIC_ACQ_REL);
        if (prev != want)
            TT_TRACE("DwmEnableMMCSS(%d): state %d -> %d (transitions=%u)\n", (int)fEnableMMCSS, (int)prev, (int)want,
                     __atomic_add_fetch(&transitions, 1, __ATOMIC_RELAXED));
    }
    return S_OK;
}
/* DWM_TIMING_INFO (pack 1, 292 bytes): the vblank grid DwmFlush waits on (dwm_monitor) as QPC
 * values. The grid is kept on CLOCK_MONOTONIC (the compositor's clock, vblank.cpp); QPC is CLOCK_BOOTTIME
 * and counts host suspend, so the times are shifted by the suspended time (tt_suspend_bias_ns_at: checked
 * against the clocks in the call, so the first query after a resume is right; bug: after a
 * resume qpcVBlank and qpcCompose lay the whole suspend behind QueryPerformanceCounter). Since Windows 8.1 hwnd must be NULL. Integer rates are {Hz, 1} as
 * Windows reports them, fractional ones {mHz, 1000}. The composition fields follow the refresh
 * (the compositor composes once per vblank). */
#pragma pack(push, 1)
struct DWM_TIMING_INFO_ {
    UINT32 cbSize; UINT32 rateRefresh[2]; ULONGLONG qpcRefreshPeriod; UINT32 rateCompose[2];
    ULONGLONG qpcVBlank, cRefresh; UINT cDXRefresh; ULONGLONG qpcCompose, cFrame; UINT cDXPresent;
    ULONGLONG cRefreshFrame, cFrameSubmitted; UINT cDXPresentSubmitted; ULONGLONG cFrameConfirmed;
    UINT cDXPresentConfirmed; ULONGLONG cRefreshConfirmed; UINT cDXRefreshConfirmed; ULONGLONG cFramesLate;
    UINT cFramesOutstanding; ULONGLONG cFrameDisplayed, qpcFrameDisplayed, cRefreshFrameDisplayed, cFrameComplete,
        qpcFrameComplete, cFramePending, qpcFramePending, cFramesDisplayed, cFramesComplete, cFramesPending,
        cFramesAvailable, cFramesDropped, cFramesMissed, cRefreshNextDisplayed, cRefreshNextPresented,
        cRefreshesDisplayed, cRefreshesPresented, cRefreshStarted, cPixelsReceived, cPixelsDrawn, cBuffersEmpty;
};
#pragma pack(pop)
static_assert(sizeof(DWM_TIMING_INFO_) == 292 && __builtin_offsetof(DWM_TIMING_INFO_, qpcVBlank) == 28
              && __builtin_offsetof(DWM_TIMING_INFO_, qpcCompose) == 48 && __builtin_offsetof(DWM_TIMING_INFO_, cFrame) == 56, "dwmapi.h layout");
static WINAPI LONG tt_DwmGetCompositionTimingInfo(HWND h, void *t)
{
    DWM_TIMING_INFO_ *ti = (DWM_TIMING_INFO_ *)t;
    if (!ti) return E_INVALIDARG;
    uint32_t cb = 0;
    if (!tt_peek_u32(&ti->cbSize, &cb)) return E_POINTER;
    if (cb != sizeof *ti) return (LONG)0x88980090;   /* MILERR_MISMATCHED_SIZE */
    if (h) return E_INVALIDARG;
    tt_vblank_info v;
    int64_t now = tt_vblank_now();
    tt_vblank_query(dwm_monitor(), now, &v);
    DWM_TIMING_INFO_ out{};
    out.cbSize = sizeof out;
    UINT num = v.refresh_mhz % 1000 ? (UINT)v.refresh_mhz : (UINT)(v.refresh_mhz / 1000), den = v.refresh_mhz % 1000 ? 1000 : 1;
    out.rateRefresh[0] = out.rateCompose[0] = num;
    out.rateRefresh[1] = out.rateCompose[1] = den;
    out.qpcRefreshPeriod = (ULONGLONG)(v.period_ns / 100);
    int64_t bias = tt_suspend_bias_ns_at(now);   /* one reading for both: their distance is the grid's */
    int64_t vb = v.last_ns + bias;
    int64_t cmp = (v.present_ns > 0 ? v.present_ns : v.last_ns) + bias;
    out.qpcVBlank = vb > 0 ? (ULONGLONG)(vb / 100) : 0;
    out.cRefresh = v.count;
    out.qpcCompose = cmp > 0 ? (ULONGLONG)(cmp / 100) : 0;
    out.cFrame = v.presents;
    return tt_poke_copy(ti, &out, sizeof out) ? S_OK : E_POINTER;
}
/* the test hook (TITANIA_TEST_HOOKS=1): feedback for monitor mon as a wp_presentation event would
 * give it (in: its time in ns, refresh ns, msc, vsync; NULL: none), then that monitor's state
 * now (out: period ns, last vblank ns, count, presents, anchored, refresh mHz). The times are on the
 * test's clock, QueryPerformanceCounter (* 100): shifted from and to the compositor's CLOCK_MONOTONIC here.
 * mon | 0x10000: a mode change instead, in[0] the new refresh in mHz as wl_output.mode gives it
 * (-1 restores the mode the monitor had at the first such call); mon | 0x20000: the same, seen
 * by a reader before the event thread told vblank.cpp. mon | 0x40000: out[0] is the monitor
 * DwmFlush and DwmGetCompositionTimingInfo use (mon ignored). mon | 0x80000: the feedback so far
 * is forgotten first (unanchored, no vsync seen, no presents). */
static WINAPI BOOL tt_TitaniaVblankTest(int mon, const LONGLONG *in, LONGLONG *out)
{
    static int saved_mhz[16], saved[16];
    const char *e = getenv("TITANIA_TEST_HOOKS");
    int op = mon & ~0xffff;
    mon &= 0xffff;
    if (!e || e[0] != '1' || mon >= tt_wl_monitor_count() || (op && op != 0x10000 && op != 0x20000 && op != 0x40000 && op != 0x80000)) return FALSE;
    if (op == 0x40000) { if (!out) return FALSE; out[0] = dwm_monitor(); return TRUE; }
    tt_monitor *m = tt_wl_monitor(mon);
    if (op == 0x80000) tt_vblank_test_forget(m->output);
    else if (op) {
        if (!in || mon >= 16) return FALSE;
        if (!saved[mon]) { saved[mon] = 1; saved_mhz[mon] = m->refresh_mhz; }
        m->refresh_mhz = in[0] == -1 ? saved_mhz[mon] : (int)in[0];
        if (op == 0x10000) tt_vblank_mode(m->output, m->refresh_mhz);
    } else if (in) {
        int64_t bias = tt_suspend_bias_ns(), ts;
        if (__builtin_sub_overflow((int64_t)in[0], bias, &ts)) ts = bias < 0 ? INT64_MAX : INT64_MIN;
        tt_vblank_feedback(m->output, ts, in[1], (uint64_t)in[2], in[3] != 0);
    }
    if (out) {
        tt_vblank_info v;
        tt_vblank_query(mon, tt_vblank_now(), &v);
        int64_t bias = tt_suspend_bias_ns(), last;
        if (__builtin_add_overflow(v.last_ns, bias, &last)) last = bias > 0 ? INT64_MAX : INT64_MIN;
        out[0] = v.period_ns; out[1] = last; out[2] = (LONGLONG)v.count; out[3] = (LONGLONG)v.presents;
        out[4] = v.anchored; out[5] = v.refresh_mhz;
    }
    return TRUE;
}
/* deprecated since Windows 8.1: validates window/parameters and returns E_NOTIMPL on Win10 */
static WINAPI LONG tt_DwmSetPresentParameters(HWND h, void *p)
{
    if (!h || !tt_window_get(h)) return E_NOTIMPL;
    if (!p || !tt_mem_readable(p, sizeof(DWORD))) return E_INVALIDARG;
    DWORD cb = 0;
    memcpy(&cb, p, sizeof cb);
    if (cb != 40u /* sizeof(DWM_PRESENT_PARAMETERS) */ || !tt_mem_readable(p, 40u))
        return E_INVALIDARG;
    return E_NOTIMPL;
}
static WINAPI LONG tt_DwmGetColorizationColor(DWORD *c, BOOL *o) { if (!c || !o) return E_INVALIDARG; *c = 0xFF336699; *o = TRUE; return S_OK; }
/* DWM_BLURBEHIND: same checks as DwmExtendFrameIntoClientArea. The window's alpha counts (tt_window_glass), whatever the
 * region is (recorded for none and an empty one); what is behind it shows without the blur */
static WINAPI LONG tt_DwmEnableBlurBehindWindow(HWND h, const void *b)
{
    if (!b) {
        if (!tt_window_get(h)) tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return E_INVALIDARG;
    }
    if (!h) return (LONG)0x80070006;   /* E_HANDLE */
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return E_INVALIDARG; }
    DWORD bb[2];   /* dwFlags, fEnable (valid with DWM_BB_ENABLE 1) */
    if (tt_peek_copy(bb, b, sizeof bb) && (bb[0] & 1)) tt_window_set_glass_blur(w, bb[1] != 0);
    return S_OK;
}
TT_EXPORTS("winmm", winmm,
    TT_X(timeBeginPeriod), TT_X(timeEndPeriod), TT_X(timeGetDevCaps), { "timeGetTime", (void *)tt_winmm_timeGetTime })
    /* timeSetEvent/timeKillEvent: winmm_timer.cpp; MIDI output: winmm_midi.cpp */
TT_EXPORTS("dwmapi", dwmapi,
    TT_X(DwmIsCompositionEnabled), TT_X(DwmFlush), TT_X(DwmGetWindowAttribute), TT_X(DwmSetWindowAttribute), TT_X(DwmExtendFrameIntoClientArea),
    TT_X(DwmEnableMMCSS), TT_X(DwmGetCompositionTimingInfo), TT_X(DwmSetPresentParameters), TT_X(TitaniaVblankTest), TT_X(DwmGetColorizationColor), TT_X(DwmEnableBlurBehindWindow))
/* ------------------------------------------------------------------ kernel32/advapi32/msvcrt extras DXVK imports */

/* the open file fd lies in the prefix's drive_c (not on Z:, the host) */
static bool in_prefix_drive(int fd)
{
    char link[64], *root = NULL;
    std::string at;
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    if (!tt_prefix || !tt_readlink_str(link, at)) return false;
    std::string d = std::string(tt_prefix) + "/drive_c";
    root = realpath(d.c_str(), NULL);
    size_t rlen = root ? strlen(root) : 0;
    bool r = root && at.size() >= rlen && !at.compare(0, rlen, root) &&
             (at.size() == rlen || at[rlen] == '/');
    free(root);
    return r;
}
/* FILE_ATTRIBUTE_SPARSE_FILE (FSCTL_SET_SPARSE) lives in user.DOSATTRIB with the other stored attributes */
DWORD tt_fd_dosattrib(int fd)
{
    tt_dos_attrib d;
    if (tt_dos_attrib_get(fd, &d)) return d.attrs;
    struct stat st;   /* none stored: a file is ARCHIVE (attrs_from_stat; bug: FSCTL_SET_SPARSE dropped it) */
    return !fstat(fd, &st) && S_ISDIR(st.st_mode) ? 0 : 0x20;
}
/* FSCTL_QUERY_ALLOCATED_RANGES: a file that is not sparse is allocated throughout; a sparse one where it has data,
 * in NTFS' 64 KB allocation units. Clipped to the query and the file size. A private descriptor seeks for
 * data/holes, so the handle's file pointer stays. false: STATUS_BUFFER_OVERFLOW (out holds what fitted) */
static bool allocated_ranges(int fd, int64_t off, int64_t len, BYTE *out, DWORD max, DWORD *n)
{
    struct stat st;
    int64_t end = fstat(fd, &st) ? off : std::min<int64_t>(off + len, st.st_size);
    int64_t last[2] = {};   /* the range written last: start, length (out is the caller's, maybe unaligned) */
    *n = 0;
    auto add = [&](int64_t a, int64_t b) {
        a = std::max(a, off); b = std::min(b, end);
        if (a >= b) return true;
        if (*n && last[0] + last[1] >= a) last[1] = b - last[0];
        else if (*n == max) return false;
        else { last[0] = a; last[1] = b - a; ++*n; }
        memcpy(out + (size_t)(*n - 1) * 16, last, 16);
        return true;
    };
    char path[40];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    int sfd = (tt_fd_dosattrib(fd) & 0x200 /* SPARSE_FILE */) ? tt_open_eintr(path, O_RDONLY | O_CLOEXEC) : -1;
    if (sfd < 0) return add(off, end);   /* not sparse (or no second descriptor): all of it */
    bool ok = true;
    for (int64_t pos = off; ok && pos < end;) {
        off_t d = lseek(sfd, pos, SEEK_DATA);
        if (d < 0 || d >= end) break;
        off_t hole = lseek(sfd, d, SEEK_HOLE);
        if (hole < 0) hole = end;
        ok = add((int64_t)d & ~(int64_t)0xFFFF, ((int64_t)hole + 0xFFFF) & ~(int64_t)0xFFFF);
        pos = hole;
    }
    close(sfd);
    return ok;
}
/* the bytes of fd's file below end that hold data, in whole units; -1 if it cannot be opened again or has more ranges */
static int64_t data_bytes(int fd, int64_t end, int64_t unit, int64_t ranges)
{
    char path[40];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    int sfd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);   /* its own file offset: the program's never moves */
    if (sfd < 0) return -1;
    int64_t sum = 0, done = 0;
    for (int64_t pos = 0; pos < end;) {
        off_t d = lseek(sfd, pos, SEEK_DATA);
        if (d < 0 || d >= end) break;
        if (!ranges--) { sum = -1; break; }
        off_t hole = lseek(sfd, d, SEEK_HOLE);
        if (hole < 0) hole = end;
        int64_t a = std::max<int64_t>((int64_t)d & -unit, done);
        int64_t b = std::min<int64_t>(((int64_t)hole + unit - 1) & -unit, end);
        if (b > a) { sum += b - a; done = b; }
        pos = hole;
    }
    close(sfd);
    return sum;
}
/* GetCompressedFileSize of a sparse file: the bytes QUERY_ALLOCATED_RANGES reports (whole 64 KB units, within the
 * file); -1 when fd is not a sparse file */
int64_t tt_sparse_allocated(int fd)
{
    struct stat st;
    if (!(tt_fd_dosattrib(fd) & 0x200) || fstat(fd, &st)) return -1;
    return data_bytes(fd, st.st_size, 0x10000, std::numeric_limits<int64_t>::max());
}
/* AllocationSize of the open file fd: st's blocks, minus unwritten tail/hole blocks on sparse files
 * without an artificial 16-range cap (loops dynamically across all FIEMAP extents or SEEK_DATA/SEEK_HOLE ranges). */
int64_t tt_file_allocated(int fd, const struct stat *st)
{
    const int64_t blocks = (int64_t)st->st_blocks * 512, unit = 0x1000;
    if (fd < 0 || !S_ISREG(st->st_mode) || !blocks || blocks >= st->st_size || !(tt_fd_dosattrib(fd) & 0x200 /* SPARSE_FILE */)) return blocks;
    int64_t unwritten = 0;
    uint64_t at = 0;
    const uint64_t file_end = (uint64_t)st->st_size;
    constexpr uint32_t kBatch = 32u;
    alignas(struct fiemap) char buf[sizeof(struct fiemap) + kBatch * sizeof(struct fiemap_extent)];
    for (;;) {
        memset(buf, 0, sizeof(struct fiemap));
        struct fiemap *m = (struct fiemap *)buf;
        m->fm_start = at;
        m->fm_length = FIEMAP_MAX_OFFSET - at;
        m->fm_extent_count = kBatch;
        if (ioctl(fd, FS_IOC_FIEMAP, m)) {   /* tmpfs / non-FIEMAP: SEEK_DATA passes over unwritten blocks */
            int64_t n = data_bytes(fd, ((int64_t)st->st_size + unit - 1) & -unit, unit, std::numeric_limits<int64_t>::max());
            return n < 0 ? blocks : std::min(n, blocks);
        }
        const uint32_t n = std::min(m->fm_mapped_extents, kBatch);
        if (n == 0) break;
        for (uint32_t i = 0; i < n; i++) {
            if ((m->fm_extents[i].fe_flags & FIEMAP_EXTENT_UNWRITTEN) && m->fm_extents[i].fe_length <= (uint64_t)unit)
                unwritten += (int64_t)m->fm_extents[i].fe_length;
        }
        const struct fiemap_extent &last = m->fm_extents[n - 1];
        if ((last.fe_flags & FIEMAP_EXTENT_LAST) || n < kBatch) break;
        uint64_t next_at = last.fe_logical + last.fe_length;
        if (next_at <= at || next_at >= file_end) break;
        at = next_at;
    }
    return std::max<int64_t>(blocks - unwritten, 0);
}
/* File-system FSCTLs shared by DeviceIoControl and NtFsControlFile (when NtFsControlFile is hooked and chains).
 * Returns true if the code was handled (setting *st_out and *info_out), false to fall through. */
bool tt_file_fsctl(tt_object *f, ULONG c, const void *i, ULONG in, void *o, ULONG on, NTSTATUS *st_out, ULONG *info_out, DWORD handle_access)
{
    auto ret = [&](NTSTATUS st, ULONG n = 0) { *st_out = st; *info_out = n; return true; };
    DWORD eff_acc = handle_access ? handle_access : (f->type == TT_OBJ_FILE ? f->u.file.access : 0);
    switch (c) {   /* what exFAT and FAT32 do not know (Win11 26100, run24 p51_sweep375 q1440.ops.*) */
    case 0x900C4: case 0x940CF: case 0x980C8: case 0x9C040: case 0x9003C:   /* FSCTL_SET_SPARSE, _QUERY_ALLOCATED_RANGES, _SET_ZERO_DATA, _SET_, _GET_COMPRESSION */
    case 0x90064: case 0x900EB: case 0x900C0:                               /* FSCTL_GET_NTFS_VOLUME_DATA, _READ_FILE_USN_DATA, _CREATE_OR_GET_OBJECT_ID */
        if (f->type == TT_OBJ_FILE && f->u.file.fd >= 0 && tt_fat_name(f->u.file.fd)) return ret((NTSTATUS)0xC0000010 /* STATUS_INVALID_DEVICE_REQUEST */);
    }
    if (f->type == TT_OBJ_FILE && !f->u.file.pipe && f->u.file.fd >= 0 && (c == 0x9C040 || c == 0x9003C)) {
        int fl = 0;
        bool have = ioctl(f->u.file.fd, FS_IOC_GETFLAGS, &fl) == 0;
        if (c == 0x9C040) {
            if (eff_acc && (eff_acc & 3) != 3) return ret((NTSTATUS)0xC0000022 /* STATUS_ACCESS_DENIED */);
            if (!i || in < 2) return ret((NTSTATUS)0xC000000D /* STATUS_INVALID_PARAMETER */);
            if (!tt_mem_readable(i, 2)) return ret((NTSTATUS)0xC0000005 /* STATUS_ACCESS_VIOLATION */);
            USHORT fmt; memcpy(&fmt, i, 2);
            if (fmt > 2 /* COMPRESSION_FORMAT_LZNT1 */) return ret((NTSTATUS)0xC000000D);
            if (have && !in_prefix_drive(f->u.file.fd)) have = false;
            if (have) { int nf = fmt ? (fl | FS_COMPR_FL) : (fl & ~FS_COMPR_FL); if (nf != fl && ioctl(f->u.file.fd, FS_IOC_SETFLAGS, &nf)) {} }
            return ret(0, 0);
        }
        if (!o || on < 2) return ret((NTSTATUS)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */);
        if (!tt_mem_writable(o, 2)) return ret((NTSTATUS)0xC0000005);
        USHORT fmt = have && (fl & FS_COMPR_FL) ? 2 : 0;
        memcpy(o, &fmt, 2);
        return ret(0, 2);
    }
    bool plain = f->type == TT_OBJ_FILE && !f->u.file.pipe && !f->u.file.sock && !f->u.file.comm && f->u.file.fd >= 0;
    if (plain && c == 0x900C4) {   /* FSCTL_SET_SPARSE: FILE_SET_SPARSE_BUFFER (BOOLEAN SetSparse) or none (TRUE) */
        if (eff_acc && !(eff_acc & (0x2 /* FILE_WRITE_DATA */ | 0x100 /* FILE_WRITE_ATTRIBUTES */)))
            return ret((NTSTATUS)0xC0000022);
        if (i && in && !tt_mem_readable(i, 1)) return ret((NTSTATUS)0xC0000005);
        bool set = !i || !in || *(const BYTE *)i;
        tt_dos_attrib d{ tt_fd_dosattrib(f->u.file.fd) };
        const DWORD a = d.attrs, na = set ? a | 0x200 : a & ~0x200u;
        tt_dos_attrib_get(f->u.file.fd, &d);   /* (the creation time stays) */
        d.attrs = na;
        if (na != a && tt_dos_attrib_set(f->u.file.fd, d) && errno != ENOTSUP)
            return ret((NTSTATUS)(0xC0070000u | tt_errno_to_win(errno)));
        return ret(0, 0);
    }
    if (plain && c == 0x980C8) {   /* FSCTL_SET_ZERO_DATA: FILE_ZERO_DATA_INFORMATION { FileOffset, BeyondFinalZero } */
        if (eff_acc && !(eff_acc & 0x2 /* FILE_WRITE_DATA */)) return ret((NTSTATUS)0xC0000022);
        LONGLONG z[2];
        if (!i || in < sizeof z) return ret((NTSTATUS)0xC000000D);
        if (!tt_mem_readable(i, sizeof z)) return ret((NTSTATUS)0xC0000005);
        memcpy(z, i, sizeof z);
        if (z[0] < 0 || z[1] < z[0]) return ret((NTSTATUS)0xC000000D);
        struct stat st;
        if (fstat(f->u.file.fd, &st)) return ret((NTSTATUS)(0xC0070000u | tt_errno_to_win(errno)));
        int64_t off = z[0], beyond = std::min<int64_t>(z[1], st.st_size);
        int fd = f->u.file.fd;
        auto write_zeros = [fd](int64_t pos, int64_t end) -> int {
            static const BYTE zeros[65536] = {};
            while (pos < end) {
                size_t chunk = (size_t)std::min<int64_t>(end - pos, (int64_t)sizeof zeros);
                ssize_t w;
                do w = pwrite(fd, zeros, chunk, (off_t)pos); while (w < 0 && errno == EINTR);
                if (w <= 0) return w < 0 ? errno : EIO;
                pos += w;
            }
            return 0;
        };
        /* NTFS frees only the whole 64 KB allocation units of a sparse file and writes zeros into the rest of the
         * range (allocating it: QUERY_ALLOCATED_RANGES then lists that unit); a file that is not sparse is zeroed */
        bool sparse = tt_fd_dosattrib(fd) & 0x200;
        int64_t a = (off + 0xFFFF) & ~(int64_t)0xFFFF, b = beyond & ~(int64_t)0xFFFF;
        int e = 0;
        if (off < beyond && (!sparse || a >= b)) e = write_zeros(off, beyond);
        else if (off < beyond) {
            int fr;
            do { fr = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, (off_t)a, (off_t)(b - a)); }
            while (fr < 0 && errno == EINTR);
            if (fr != 0) {
                e = errno;
                if (e == EOPNOTSUPP || e == ENOSYS || e == EINVAL) e = write_zeros(a, b);
            }
            if (!e) e = write_zeros(off, a);
            if (!e) e = write_zeros(b, beyond);
        }
        if (e) return ret((NTSTATUS)(0xC0070000u | tt_errno_to_win(e)));
        return ret(0, 0);
    }
    if (plain && c == 0x940CF) {   /* FSCTL_QUERY_ALLOCATED_RANGES: FILE_ALLOCATED_RANGE_BUFFER in, an array of them out */
        LONGLONG q[2];
        if (!i || in < sizeof q) return ret((NTSTATUS)0xC000000D);
        if (!tt_mem_readable(i, sizeof q)) return ret((NTSTATUS)0xC0000005);
        memcpy(q, i, sizeof q);
        if (q[0] < 0 || q[1] < 0 || q[0] > INT64_MAX - q[1]) return ret((NTSTATUS)0xC000000D);
        if (!o || on < sizeof q) return ret((NTSTATUS)0xC0000023);
        if (!tt_mem_writable(o, on)) return ret((NTSTATUS)0xC0000005);
        DWORD n = 0;
        bool all = allocated_ranges(f->u.file.fd, q[0], q[1], (BYTE *)o, on / 16, &n);
        if (all) return ret(0, n * 16);
        return ret((NTSTATUS)0x80000005 /* STATUS_BUFFER_OVERFLOW */, n * 16);
    }
    if (plain && c == 0x90028 /* FSCTL_IS_VOLUME_MOUNTED */) return ret(0, 0);
    if (plain && c == 0x90064 /* FSCTL_GET_NTFS_VOLUME_DATA */) {
        if (!o || on < 96 /* sizeof(NTFS_VOLUME_DATA_BUFFER) */) return ret((NTSTATUS)0xC0000023);
    }
    if (plain && c == 0x900C0 /* FSCTL_CREATE_OR_GET_OBJECT_ID */) {
        if (!o || on < 64 /* sizeof(FILE_OBJECTID_BUFFER) */) return ret((NTSTATUS)0xC0000023);
        if (!tt_mem_writable(o, 64)) return ret((NTSTATUS)0xC0000005);
        struct stat st;
        if (fstat(f->u.file.fd, &st)) return ret((NTSTATUS)(0xC0070000u | tt_errno_to_win(errno)));
        uint64_t buf8[8] = {
            (uint64_t)st.st_dev, (uint64_t)st.st_ino,
            (uint64_t)st.st_dev, 0x544954414E494101ULL,
            (uint64_t)st.st_dev, (uint64_t)st.st_ino,
            0ULL, 0ULL
        };
        memcpy(o, buf8, 64);
        return ret(0, 64);
    }
    if (plain && c == 0x900F4 /* FSCTL_QUERY_USN_JOURNAL */) {
        if (!o || on < 56 /* sizeof(USN_JOURNAL_DATA_V0) */) return ret((NTSTATUS)0xC00000E8 /* STATUS_INVALID_USER_BUFFER */);
    }
    return false;
}
static __attribute__((noinline)) WINAPI BOOL fsctl_via_nt(void *fn, HANDLE h, DWORD c, void *i, DWORD in, void *o, DWORD on, DWORD *r, void *ov)
{
    struct iosb_t { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; };
    struct ov_t { ULONG_PTR Internal, InternalHigh; DWORD Off, OffHi; HANDLE hEvent; };
    if (r && !tt_mem_writable(r, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (ov && !tt_mem_writable(ov, sizeof(ov_t))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt::GuestScratch<iosb_t> sc;
    if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo sc_undo(sc.heap ? (void *)sc.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    ov_t *ovp = (ov_t *)ov;
    HANDLE raw_ev = ovp ? ovp->hEvent : NULL;
    HANDLE ev = (HANDLE)((uintptr_t)raw_ev & ~(uintptr_t)1);
    void *apc_ctx = (ovp && !((uintptr_t)raw_ev & 1)) ? ovp : NULL;
    iosb_t *iop = ovp ? (iosb_t *)ovp : sc.get();
    if (ovp) ovp->Internal = 0x103 /* STATUS_PENDING */;
    NTSTATUS st = tt_hooked_nt(fn, h, ev, NULL, apc_ctx, iop, c, i, in, o, on);
    if (st == (NTSTATUS)0x103) {
        if (ovp) {   /* (a warning that completed at once has its count already: sweep111 x64 725) */
            uint32_t high;   /* (pending: the program may have freed its OVERLAPPED already) */
            if (tt_peek_u32(&ovp->InternalHigh, &high) && r && !tt_poke(r, high)) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            tt_set_last_error(ERROR_IO_PENDING);
            return FALSE;
        }
        static void *s_wfso;
        if (void *wfso = tt_ntdll_export_in_image(&s_wfso, "NtWaitForSingleObject")) tt_hooked_nt(wfso, h, FALSE, NULL);
        st = sc->Status;
    }
    auto write_info = [&]() -> bool {
        if (!r) return true;
        ULONG_PTR info = 0;
        if (ovp) {
            if (!tt_peek_copy(&info, &iop->Information, sizeof info)) return false;
        } else {
            info = iop->Information;
        }
        return tt_poke(r, (DWORD)info);
    };
    if (st < 0) {
        if (((ULONG)st >> 30) == 2 /* warning, e.g. STATUS_BUFFER_OVERFLOW */) {
            if (!write_info()) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        }
        tt_set_last_nt_error(st);
        return FALSE;
    }
    if (!write_info()) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_DeviceIoControl(HANDLE h, DWORD c, void *i, DWORD in, void *o, DWORD on, DWORD *r, void *ov)
{
    /* *r is left as it was when the request fails with an error status (Windows: only warnings/success report a count) */
    if (((c >> 16) & 0xFFFFu) == 9u /* FILE_DEVICE_FILE_SYSTEM */) {
        static void *s_ntfsctl;
        if (void *fn = tt_ntdll_hooked(&s_ntfsctl, "NtFsControlFile"))
            return fsctl_via_nt(fn, h, c, i, in, o, on, r, ov);
    }
    if (tt_is_pseudo_handle(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD h_acc = 0;
    tt::Ref f = tt_ref_rights(h, 0, &h_acc);
    if (!f || (f->type != TT_OBJ_FILE && f->type != TT_OBJ_SOCKET)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (r && !tt_mem_writable(r, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (ov && !tt_mem_writable(ov, sizeof(ULONG_PTR) * 2 + 8 + sizeof(HANDLE))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (ov) *(ULONG_PTR *)ov = 0x103 /* STATUS_PENDING */;   /* stays when the call fails (10.0.26100: sweep118 323-460) */
    if ((i && in && !tt_mem_readable(i, in)) || (o && on && !tt_mem_writable(o, on))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD eff_acc = h_acc ? h_acc : (f->type == TT_OBJ_FILE ? f->u.file.access : 0);
    const bool denied = eff_acc && (((c >> 14) & 3u) & ~eff_acc);   /* the access the code asks for: refused before the event is reset (sweep118 456) */
    if (ov && !denied) tt_overlapped_start(ov);
    if (f->type == TT_OBJ_FILE && f->u.file.hid) return tt_hid_ioctl(f.get(), c, i, in, o, on, r, ov);
    if (f->type == TT_OBJ_FILE && f->u.file.disk) {
        extern BOOL tt_disk_ioctl_access(tt_object *o, DWORD access, DWORD code, const void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, void *ov);
        return tt_disk_ioctl_access(f.get(), eff_acc, c, i, in, o, on, r, ov);
    }
    if (f->type == TT_OBJ_FILE && f->u.file.nsi) {
        extern void tt_nsi_ioctl(ULONG code, DWORD access, void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st_out, DWORD *win_err_out, ULONG *info_out);
        NTSTATUS st = 0; DWORD werr = 0; ULONG info = 0;
        tt_nsi_ioctl(c, eff_acc, i, in, o, on, &st, &werr, &info);
        if (!werr) {
            if (r) *r = info;
            if (ov) tt_overlapped_complete(f.get(), ov, 0, info, true);
            return TRUE;
        }
        if (werr == ERROR_MORE_DATA) {
            if (r) *r = info;
            if (ov) tt_overlapped_complete(f.get(), ov, (DWORD)st, info, false);
        }
        tt_set_last_error(werr);
        return FALSE;
    }
    if (f->type == TT_OBJ_FILE && f->u.file.ksecdd) {
        DWORD ctl_acc = (c >> 14) & 3u, acc = eff_acc;
        tt_set_last_error((((ctl_acc & 1u) && !(acc & 0x0001u)) || ((ctl_acc & 2u) && !(acc & 0x0002u)))
                              ? ERROR_ACCESS_DENIED : ERROR_INVALID_FUNCTION);
        return FALSE;
    }
    {
        extern bool tt_cmapi_has(tt_object *o);
        if (f->type == TT_OBJ_FILE && tt_cmapi_has(f.get())) {
            tt_set_last_error(ERROR_INVALID_FUNCTION);
            return FALSE;
        }
        extern bool tt_ndis_ioctl(tt_object *o, ULONG code, const void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st_out, ULONG *info_out);
        NTSTATUS nst = 0; ULONG ninfo = 0;
        if (f->type == TT_OBJ_FILE && tt_ndis_ioctl(f.get(), c, i, in, o, on, &nst, &ninfo)) {
            if (!nst) {
                if (r) *r = ninfo;
                if (ov) tt_overlapped_complete(f.get(), ov, 0, ninfo, true);
                return TRUE;
            }
            tt_set_last_nt_error(nst);
            return FALSE;
        }
    }
    if (f->type == TT_OBJ_FILE && f->u.file.xusb) return tt_xusb_ioctl(f.get(), c, i, in, o, on, r, ov);
    /* a warning that completed at once: pending for the caller of a handle with a completion port (sweep126 13-61) */
    auto pends = [&] { return ov && f->u.file.overlapped && __atomic_load_n(&f->port, __ATOMIC_ACQUIRE); };
    /* (bug: the OVERLAPPED of a request that succeeded was left as it was, its event not set) */
    auto done = [&](DWORD n) -> BOOL { if (r) *r = n; if (ov) tt_overlapped_complete(f.get(), ov, 0, n, true); return TRUE; };
    bool plain = f->type == TT_OBJ_FILE && !f->u.file.pipe && !f->u.file.sock && !f->u.file.comm && f->u.file.fd >= 0;
    if (plain && denied) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    {
        NTSTATUS fst = 0; ULONG fn = 0;
        if (tt_file_fsctl(f.get(), c, i, in, o, on, &fst, &fn, eff_acc)) {
            if (!fst) { if (c == 0x90028) tt_set_last_error(0); return done(fn); }
            if (((ULONG)fst >> 30) == 2) {
                if (r) *r = fn;
                if (ov) tt_overlapped_complete(f.get(), ov, (DWORD)fst, fn, false);
                if (pends()) fst = 0x103;
            }
            tt_set_last_error(((ULONG)fst >> 16) == 0xC007u ? (DWORD)(fst & 0xFFFFu) : tt_set_last_nt_error(fst));
            return FALSE;
        }
    }
    if (f->type == TT_OBJ_FILE && !f->u.file.pipe) {   /* FSCTL_GET/SET/DELETE_REPARSE_POINT (file_reparse.cpp) */
        if (plain && c == 0x900A8 /* FSCTL_GET_REPARSE_POINT */ && in != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        extern bool tt_reparse_fsctl(tt_object *o, ULONG code, const void *in, ULONG inl, void *out, ULONG outl, NTSTATUS *st, ULONG *ret, DWORD handle_access);
        NTSTATUS st; ULONG n;
        if (tt_reparse_fsctl(f.get(), c, i, in, o, on, &st, &n, eff_acc)) {
            if (!st) return done(n);
            if (((ULONG)st >> 30) != 3) {   /* a warning reports its count and completes OVERLAPPED, an error leaves *r */
                if (r) *r = n;
                if (ov) tt_overlapped_complete(f.get(), ov, (DWORD)st, n, false);
                if (pends()) st = 0x103;
            }
            tt_set_last_nt_error(st);
            return FALSE;
        }
    }
    if (f->type == TT_OBJ_FILE && f->u.file.pipe && (c >> 16) != 9 /* FILE_DEVICE_FILE_SYSTEM */) {
        tt_set_last_error(ERROR_INVALID_FUNCTION);
        return FALSE;
    }
    if (plain) {
        struct stat st;
        if ((c >> 16) == 9 /* FILE_DEVICE_FILE_SYSTEM */ && !fstat(f->u.file.fd, &st) && S_ISFIFO(st.st_mode)) {
            tt_set_last_error(ERROR_NOT_SUPPORTED);
            return FALSE;
        }
        tt_set_last_error((c >> 16) == 9 /* FILE_DEVICE_FILE_SYSTEM */ ? ERROR_INVALID_FUNCTION : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    TT_TRACE("DeviceIoControl(%p, %#x, in %u, out %u): not supported\n", h, c, in, on);
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
/* TITANIA_DEBUG=2: a context call, with the debug registers it read or set (anti-tamper code checks for hardware breakpoints) */
static __attribute__((noinline, cold)) void trace_thread_context(const char *what, HANDLE h, const CONTEXT *c, BOOL ok)
{
    static __thread unsigned gtc_n;
    if (ok && !strcmp(what, "GetThreadContext")) {
        unsigned n = ++gtc_n;
        if (n > 64) {
            if (n == 65) tt_log("GetThreadContext: further ok traces suppressed on this thread\n");
            return;
        }
    }
    tt_log("%s(%p, flags=%#x) -> %d err=%u\n", what, h, (unsigned)c->ContextFlags, ok, ok ? 0u : (unsigned)tt_get_last_error());
    if (ok && (c->ContextFlags & 0x10 /* CONTEXT_DEBUG_REGISTERS */))
        tt_log("  Dr0-3 %#llx %#llx %#llx %#llx Dr6 %#llx Dr7 %#llx\n", (unsigned long long)c->Dr0, (unsigned long long)c->Dr1,
               (unsigned long long)c->Dr2, (unsigned long long)c->Dr3, (unsigned long long)c->Dr6, (unsigned long long)c->Dr7);
}
static BOOL get_thread_context(HANDLE h, CONTEXT *c, tt_self_context *self)
{
    NTSTATUS pst;   /* as NtGetContextThread probes it: a bad or misaligned pointer is ERROR_NOACCESS */
    if (!c || !tt_probe_write_aligned(c, sizeof *c, TT_64 ? 16 : 4, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt_ymm y; y.state = 0;   /* CONTEXT_XSTATE: the YMM upper halves into the XSTATE behind it */
    bool xs = (c->ContextFlags & (CONTEXT_ARCH | 0x40)) == (CONTEXT_ARCH | 0x40) && (tt_xstate_flags() & TT_XS_AVX);
    BOOL ok = tt_thread_context(h, c, false, self, xs ? &y : nullptr);
    if (ok && xs) if (NTSTATUS st = tt_xstate_get(c, y.state ? y.h : nullptr)) { tt_set_last_nt_error(st); ok = FALSE; }
    if (__builtin_expect(tt_debug >= 2, 0)) trace_thread_context("GetThreadContext", h, c, ok);
    return ok;
}
static BOOL set_thread_context(HANDLE h, const CONTEXT *c, tt_self_context *self)
{
    NTSTATUS pst;   /* as NtSetContextThread probes it (bug: a bad pointer was read) */
    if (!c || !tt_probe_read_aligned(c, sizeof *c, TT_64 ? 16 : 4, &pst)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    BOOL ok = TRUE;
    if (h == (HANDLE)(LONG_PTR)-2 && c->ContextFlags == (CONTEXT_ARCH | 0x10u)) {
        tt_dr_set(tt_current(), c);   /* its own debug registers */
    } else {
        tt_ymm y;   /* CONTEXT_XSTATE with AVX in its Mask: the YMM upper halves to load (checked before anything applies) */
        NTSTATUS xst;
        y.state = tt_xstate_ymm_in(c, y.h, &xst) != nullptr;
        if (xst) { tt_set_last_nt_error(xst); return FALSE; }
        ok = tt_thread_context(h, (CONTEXT *)c, true, self, y.state ? &y : nullptr);
    }
    if (__builtin_expect(tt_debug >= 2, 0)) trace_thread_context("SetThreadContext", h, c, ok);
    return ok;
}
#ifdef __x86_64__
/* x64: the exports are seh_asm.S's entries (SELF_CTX_ENTRY), which capture the caller's frame for the calling thread's
 * own context and call these. */
extern "C" {
WINAPI BOOL tt_GetThreadContext(HANDLE h, CONTEXT *c);
WINAPI BOOL tt_SetThreadContext(HANDLE h, const CONTEXT *c);
__attribute__((visibility("hidden"))) WINAPI BOOL tt_get_thread_context_entry(HANDLE h, CONTEXT *c, tt_self_context *self)
{
    tt_self_context_init(self);
    return get_thread_context(h, c, self);
}
__attribute__((visibility("hidden"))) WINAPI BOOL tt_set_thread_context_entry(HANDLE h, const CONTEXT *c, tt_self_context *self)
{
    tt_self_context_init(self);
    DWORD64 rip = self->ctx.Rip, rsp = self->ctx.Rsp;
    BOOL ok = set_thread_context(h, c, self);
    /* On Windows the thread goes on with rax = STATUS_SUCCESS, the system call's. Where the context is this call's
     * own return (what a GetThreadContext from the same stack depth reported: the stub's "ret", this return slot)
     * that runs on through kernelbase's frame and SetThreadContext returns TRUE: so it does here. */
    if (ok && self->apply) tt_self_context_leave(self, self->ctx.Rip == rip && self->ctx.Rsp == rsp);
    return ok;
}
}
#else
/* caller: the program's registers at the call's entry (seh_asm.S), for the parts c does not carry */
[[gnu::noinline]] bool tt_i386_set_self_context(HANDLE h, const CONTEXT *c, NTSTATUS *nt_st_out, const CONTEXT *caller)
{
    bool is_self = (h == (HANDLE)(LONG_PTR)-2);
    DWORD rights = 0;
    if (!is_self) {
        tt::Ref r = tt_ref_rights(h, TT_OBJ_THREAD, &rights);
        if (r && r->u.thread.t == tt_current()) is_self = true;
    }
    if (!is_self) return false;
    NTSTATUS pst = 0;
    if (!c || !tt_probe_read_aligned(c, sizeof *c, 4, &pst)) {
        if (nt_st_out) *nt_st_out = pst ? pst : (NTSTATUS)0xC0000005;
        else tt_set_last_error(ERROR_NOACCESS);
        return true;
    }
    if (!tt_rights_any(rights, 0x10 /* THREAD_SET_CONTEXT */)) {
        if (nt_st_out) *nt_st_out = (NTSTATUS)0xC0000022;
        else tt_set_last_error(ERROR_ACCESS_DENIED);
        return true;
    }
    DWORD f = c->ContextFlags;
    if ((f & CONTEXT_ARCH) == CONTEXT_ARCH && (f & ~0xF801007Fu)) {
        if (nt_st_out) *nt_st_out = (NTSTATUS)0xC000000D;
        else tt_set_last_error(ERROR_INVALID_PARAMETER);
        return true;
    }
    DWORD parts = (f & CONTEXT_ARCH) == CONTEXT_ARCH ? (f & ~(DWORD)CONTEXT_ARCH) : 0;
    DWORD regs = parts & 0x2Bu;
    if (!regs) return false;
    tt_ymm y;
    NTSTATUS xst = 0;
    y.state = tt_xstate_ymm_in(c, y.h, &xst) != nullptr;
    if (xst) {
        if (nt_st_out) *nt_st_out = xst;
        else tt_set_last_nt_error(xst);
        return true;
    }
    if (parts & 0x10) tt_dr_set(tt_current(), c);
    if ((parts & 0x40) && y.state) tt_ymmh_load(y.h);
    /* Without CONTEXT_CONTROL, NtContinue returns into this frame; skip CONTEXT_INTEGER so PIC %ebx/%esi/%edi are never clobbered. */
    DWORD eff_regs = (regs & 1u) ? regs : (regs & ~2u);
    if (!eff_regs) {
        if (nt_st_out) *nt_st_out = 0;
        return true;
    }
    volatile int applied = 0;
    CONTEXT local_cur{};
    CONTEXT *curp = &local_cur;
    uintptr_t umax = tt_probe_user_max();
    uintptr_t lp = (uintptr_t)curp;
    if (lp > umax || umax - lp < sizeof(CONTEXT) - 1u) {
        if (!i386_self_ctx_buf) i386_self_ctx_buf = (CONTEXT *)tt_heap_alloc(sizeof(CONTEXT), true);
        curp = i386_self_ctx_buf;
        if (!curp) {
            if (nt_st_out) *nt_st_out = (NTSTATUS)0xC0000017u;
            else tt_set_last_nt_error((NTSTATUS)0xC0000017u);
            return true;
        }
        memset(curp, 0, sizeof(CONTEXT));
    }
    CONTEXT &cur = *curp;
    tt_capture_context_self(&cur);
    if (applied) {
        if (nt_st_out) *nt_st_out = 0;
        return true;
    }
    applied = 1;
    extern void tt_capture_fp_context32(CONTEXT *ctx);
    tt_capture_fp_context32(&cur);
    /* (bug: EBX, ESI, EDI and the XMM registers as the runtime's own code had left them) */
    if (eff_regs & 1u) {
        cur.Ebx = caller->Ebx; cur.Esi = caller->Esi; cur.Edi = caller->Edi; cur.Ecx = caller->Ecx; cur.Edx = caller->Edx;
        cur.Eax = 0;   /* STATUS_SUCCESS */
    }
    memcpy(cur.ExtendedRegisters + 24, caller->ExtendedRegisters + 24, 4);
    memcpy(cur.ExtendedRegisters + 160, caller->ExtendedRegisters + 160, 128);
    cur.ContextFlags = CONTEXT_ARCH | 0x2Fu;
    extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
    tt_context_copy(&cur, c, eff_regs | (parts & 4u) | CONTEXT_ARCH);
    cur.ContextFlags = CONTEXT_ARCH | 0x2Fu;
    typedef NTSTATUS (WINAPI *nt_cont_t)(CONTEXT *, BOOLEAN);
    static void *s_ntc;
    NTSTATUS ntc_st = 0;
    if (auto pNtContinue = (nt_cont_t)tt_cached_builtin(&s_ntc, "ntdll", "NtContinue"))
        ntc_st = pNtContinue(&cur, FALSE);
    if (nt_st_out) *nt_st_out = ntc_st;
    else if (ntc_st) tt_set_last_nt_error(ntc_st);
    return true;
}
static WINAPI BOOL tt_GetThreadContext(HANDLE h, CONTEXT *c) { return get_thread_context(h, c, NULL); }
extern "C" WINAPI BOOL tt_SetThreadContext(HANDLE h, const CONTEXT *c);   /* seh_asm.S */
extern "C" __attribute__((visibility("hidden"))) BOOL tt_set_thread_context_c(HANDLE h, const CONTEXT *c, const CONTEXT *caller)
{
    NTSTATUS st = 0;
    if (tt_i386_set_self_context(h, c, &st, caller)) {
        BOOL ok = st == 0;
        if (!ok) tt_set_last_nt_error(st);
        if (__builtin_expect(tt_debug >= 2, 0) && ok) trace_thread_context("SetThreadContext", h, c, ok);
        return ok;
    }
    return set_thread_context(h, c, NULL);
}
#endif
/* The rights asked for (bug: every handle could do everything). None at all: ERROR_ACCESS_DENIED (SeAccessCheck grants
 * nothing for an empty mask; bug: OpenProcess(0) gave a handle). Mandatory integrity as Windows labels processes
 * (NO_WRITE_UP | NO_READ_UP, the process token's default label policy): a caller below the target's level loses the
 * process mapping's GenericRead | GenericWrite except READ_CONTROL and SYNCHRONIZE, the rule of SeAccessCheck
 * (tt_mic_denied, as access_check in security_access.cpp; mapping: Wine server/process.c, Windows' PsProcessType),
 * so it keeps TERMINATE, QUERY/SET_LIMITED_INFORMATION, SYNCHRONIZE, READ_CONTROL and the standard rights. The target's level is the one we started it with (a child of ours), else what its broker says of
 * itself; asked only when the caller is not the full administrator (tt_access_limited). */
static bool open_mic_common(pid_t pid, DWORD *rights, bool max, DWORD gr, DWORD gw, DWORD gx, DWORD explicit_rights = 0)
{
    if (!tt_access_limited()) return true;
    extern int tt_thread_impersonation_level(void);
    int imp_lv = tt_thread_impersonation_level();
    if (imp_lv >= 0 && imp_lv < 2 /* SecurityImpersonation */) return false;
    if (pid == getpid() || tt_privilege_enabled(20 /* SeDebugPrivilege */)) return true;
    DWORD me = tt_caller_il(), target = 0;
    if (me >= 16384) return true;
    if (!tt_spawn_child_il(pid, &target)) {
        uint64_t il = 0;
        target = tt_hbroker_vm(pid, TT_VM_IL, 0, 0, 0, 0, 0, &il, NULL) ? 8192u : (DWORD)il;
    }
    if (target <= me) return true;
    const DWORD low_ok = 0x011FFFFFu & ~tt_mic_denied(3 /* NO_WRITE_UP | NO_READ_UP */, gr, gw, gx);
    if (max) {
        if ((explicit_rights & 0x011FFFFFu) & ~low_ok) return false;
        *rights = (low_ok & 0x001FFFFFu) | ((*rights & 0x01000000u) & low_ok) | TT_PROCESS_ACCESS_TRACKED;
        return true;   /* MAXIMUM_ALLOWED: what the label leaves, once explicit bits pass MIC */
    }
    return *rights && !(*rights & ~(low_ok | TT_PROCESS_ACCESS_TRACKED));
}
bool tt_open_process_mic(pid_t pid, DWORD *rights, bool max, DWORD explicit_rights)
{
    return open_mic_common(pid, rights, max, TT_PROCESS_GENERIC_READ, TT_PROCESS_GENERIC_WRITE, TT_PROCESS_GENERIC_EXECUTE, explicit_rights);
}
bool tt_open_process_mic(pid_t pid, DWORD *rights, bool max)
{
    return tt_open_process_mic(pid, rights, max, 0);
}
bool tt_open_thread_mic(pid_t pid, DWORD *rights, bool max, DWORD explicit_rights)
{
    return open_mic_common(pid, rights, max, 0x00020048u, 0x00020437u, 0x00121800u, explicit_rights);
}
bool tt_open_thread_mic(pid_t pid, DWORD *rights, bool max)
{
    return tt_open_thread_mic(pid, rights, max, 0);
}
static __attribute__((noinline, cold)) void trace_open_fail(DWORD pid, DWORD a, int known_scope)
{
    bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned n[64];
    if (tt_trace_budget(&n[tt_get_last_error() % 64], "OpenProcess failures"))
        TT_TRACE("OpenProcess(pid=%u access=0x%x) failed err=%u scope=%d\n", (unsigned)pid, (unsigned)a, (unsigned)tt_get_last_error(),
                 known_scope >= 0 ? known_scope : (int)tt_process_scope(tt_linux_id(pid)));
}
static WINAPI HANDLE tt_OpenProcess(DWORD a, BOOL i, DWORD pid)
{
    int fail_scope = -1;
    auto fail = [a, asked = pid, &fail_scope]() -> HANDLE {
        if (tt_debug >= 2) trace_open_fail(asked, a, fail_scope);
        return NULL;
    };
    pid = tt_linux_id(pid);
    if ((a & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
        return fail();
    }
    if (a & 0x0CE00000u) { tt_set_last_error(ERROR_ACCESS_DENIED); return fail(); }
    DWORD rights = tt_process_rights(a);
    if (a & 0x01000000u) rights = (rights ? rights : (0x001FFFFFu | TT_PROCESS_ACCESS_TRACKED)) | 0x01000000u;
    const bool max = (a & 0x02000000 /* MAXIMUM_ALLOWED */) != 0;
    DWORD exp_rights = 0;
    if (max) {
        DWORD non_max = a & ~0x02000000u;
        exp_rights = non_max & 0x011FFFFFu;
        if (non_max & 0x80000000u) exp_rights |= TT_PROCESS_GENERIC_READ;
        if (non_max & 0x40000000u) exp_rights |= TT_PROCESS_GENERIC_WRITE;
        if (non_max & 0x20000000u) exp_rights |= TT_PROCESS_GENERIC_EXECUTE;
        if (non_max & 0x10000000u) exp_rights |= 0x001FFFFFu;
    }
    if (rights == TT_PROCESS_ACCESS_TRACKED) {   /* no right asked for: refused, when there is such a process (one that has ended too, while a handle keeps it) */
        HANDLE h = tt_spawn_open_access(pid, 0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */ | TT_PROCESS_ACCESS_TRACKED);
        if (h) {
            tt::Ref r = tt::handle(h, TT_OBJ_PROCESS);
            if (r) tt_handle_close_if(h, r.get());
            tt_set_last_error(ERROR_ACCESS_DENIED);
        }
        return fail();
    }
    tt_scope scope = tt_process_scope(pid);
    fail_scope = (int)scope;
    if (tt_access_limited() && scope == TT_SCOPE_PREFIX && !tt_open_process_mic((pid_t)pid, &rights, max, exp_rights)) { tt_set_last_error(ERROR_ACCESS_DENIED); return fail(); }
    /* (only a process a program can see has an id, proclist.h; MAXIMUM_ALLOWED next to a right a host process does not grant is refused there) */
    bool pass_max = scope == TT_SCOPE_HOST ? (max && !(a & ~(0x02000000u | TT_HOST_PROCESS_RIGHTS))) : max;
    extern HANDLE tt_spawn_open_access_scoped(DWORD pid, DWORD access, bool max, bool inherit, tt_scope known_scope);
    HANDLE h = tt_spawn_open_access_scoped(pid, rights, pass_max, i != 0, scope);
    if (!h) return fail();   /* the last error is set */
    if (max && exp_rights) {
        DWORD got = 0;
        tt::Ref r = tt_ref_rights(h, TT_OBJ_PROCESS, &got);
        if ((got & TT_PROCESS_ACCESS_TRACKED) && (got & exp_rights) != exp_rights) {
            if (r) tt_handle_close_if(h, r.get());
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return fail();
        }
    }
    return h;
}
/* (bug, topic 581: any number was a process of session 1; Windows: ERROR_INVALID_PARAMETER for no process's id) */
static WINAPI BOOL tt_ProcessIdToSessionId(DWORD pid, DWORD *s)
{
    const pid_t id = tt_linux_id(pid);
    /* (System, pid 4, listed: its open is denied, spawn.cpp, so Windows' NtOpenProcess in here fails the same way) */
    if (!s || !tt_process_scope(id)) { tt_set_last_error(s && id == TT_SYSTEM_ID ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER); return FALSE; }
    *s = tt_process_session(id);
    return TRUE;
}
static WINAPI BOOL tt_AllocateLocallyUniqueId(void *luid)
{
    using fn_t = NTSTATUS (WINAPI *)(void *);
    NTSTATUS st = ((fn_t)TT_BUILTIN_CACHED("ntdll", "NtAllocateLocallyUniqueId"))(luid);
    if (st) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}
/* the psapi functions (K32* and the plain names) live in kernel32_ext.cpp */
typedef unsigned (WINAPI *beginthread_fn)(void *);
/* a _beginthread thread's own handle, which the CRT closes when the thread ends (by returning or _endthread) */
void tt_crt_close_own(tt_thread *t)
{
    if (!t) return;
    if (HANDLE h = __atomic_exchange_n(&t->crt_own, (HANDLE)NULL, __ATOMIC_ACQ_REL)) {
        static void *slot;
        ((BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&slot, "kernel32", "CloseHandle"))(h);
    }
}
/* The UCRT keeps the module of a _beginthread[ex] start routine loaded while the thread runs (a DLL may be freed
 * by its owner while its worker is still inside it) and drops the reference when the thread returns or calls
 * _endthread[ex]. The slot goes NULL -> module -> (void *)-1; a thread that ended before its creator stored the
 * module leaves -1 there and the creator drops the reference itself.
 * Only the UCRT does this: under msvcrt.dll (and msvcr<140) FreeLibrary detaches the DLL at once, which is how such
 * a DLL tells its worker to stop. */
static void crt_module_free(void *m)
{
    static void *slot;
    auto fl = (BOOL (WINAPI *)(void *))tt_cached_builtin(&slot, "kernel32", "FreeLibrary");
    fl(m);
}
void tt_crt_thread_module_release(tt_thread *t)
{
    if (!t) return;
    void *m = __atomic_exchange_n(&t->crt_module, (void *)-1, __ATOMIC_ACQ_REL);
    if (m && m != (void *)-1) crt_module_free(m);
}
static void *crt_module_of(void *fn)
{
    void *m = nullptr;
    static void *slot;
    auto gm = (BOOL (WINAPI *)(DWORD, const void *, void **))tt_cached_builtin(&slot, "kernel32", "GetModuleHandleExW");
    return gm(4 /* GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS */, fn, &m) ? m : nullptr;   /* NULL: not in a module (JIT code) */
}
/* h must still be the creator's handle (not a _beginthread handle, which the running thread may close) */
static void crt_module_attach(HANDLE h, void *m)
{
    void *expect = nullptr; bool stored = false;
    if (tt::Ref o = tt::handle(h, TT_OBJ_THREAD); o && o->u.thread.t)
        stored = __atomic_compare_exchange_n(&o->u.thread.t->crt_module, &expect, m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    if (!stored) crt_module_free(m);
}
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));   /* msvcrt.cpp */
/* errno (the CRT's is ours, msvcrt.cpp _errno): EINVAL for no routine (after the invalid-parameter handler), EAGAIN
 * when the thread cannot be made, as Microsoft's CRT.
 * Pass the guest start routine fn directly to CreateThread (never a host titania ELF wrapper) so
 * ThreadQuerySetWin32StartAddress / SystemProcessInformation report the real in-image start address and
 * t->counted evaluates true for guest CRT threads. */
static uintptr_t begin_thread(void *sec, unsigned stack, beginthread_fn fn, void *arg, unsigned flags, unsigned *tid, bool own, bool hold_module)
{
    if (!fn) { tt_crt_invalid_parameter(); errno = EINVAL; return 0; }
    static void *ct_slot;
    HANDLE (WINAPI *ct)(void *, SIZE_T, void *, void *, DWORD, DWORD *) = ((void* (WINAPI *)(void*, SIZE_T, void*, void*, DWORD, DWORD*))tt_cached_builtin(&ct_slot, "kernel32", "CreateThread"));
    /* _beginthread (all arches) and _beginthreadex (i386 esp=8 mod 16): start suspended so crt_kind/crt_own are
     * visible before the thread runs; on x64 _beginthreadex needs no wrapper or suspend round-trip at all. */
    bool need_setup = own || !TT_64;
    DWORD ct_flags = need_setup ? ((own ? 0u : (DWORD)flags) | 4u /* CREATE_SUSPENDED */) : (DWORD)flags;
    void *mod = hold_module ? crt_module_of((void *)fn) : nullptr;
    DWORD t = 0; HANDLE h = ct(sec, stack, (void *)fn, arg, ct_flags, &t);
    if (!h) { if (mod) crt_module_free(mod); errno = EAGAIN; return 0; }
    if (mod) crt_module_attach(h, mod);   /* before a _beginthread thread runs and closes h */
    if (need_setup) {
        if (tt::Ref o = tt::handle(h, TT_OBJ_THREAD); o && o->u.thread.t) {
            o->u.thread.t->crt_kind = own ? 2 : 1;
            if (own) __atomic_store_n(&o->u.thread.t->crt_own, h, __ATOMIC_RELEASE);
        }
        if (own || !(flags & 4u /* CREATE_SUSPENDED */)) {
            static void *rt_slot;
            if (((DWORD (WINAPI *)(HANDLE))tt_cached_builtin(&rt_slot, "kernel32", "ResumeThread"))(h) == (DWORD)-1)
                TT_TRACE("_beginthread%s: ResumeThread of thread %u failed, it stays suspended\n", own ? "" : "ex", (unsigned)t);
        }
    }
    if (tid) *tid = t;
    return (uintptr_t)h;
}
static CDECL uintptr_t tt__beginthreadex(void *sec, unsigned stack, beginthread_fn fn, void *arg, unsigned flags, unsigned *tid)
{
    return begin_thread(sec, stack, fn, arg, flags, tid, false, false);
}
static CDECL uintptr_t ucrt__beginthreadex(void *sec, unsigned stack, beginthread_fn fn, void *arg, unsigned flags, unsigned *tid)
{
    return begin_thread(sec, stack, fn, arg, flags, tid, false, true);
}
static CDECL void tt__endthreadex(unsigned code)
{
    static void *slot;
    auto et = (void (WINAPI *)(DWORD))tt_cached_builtin(&slot, "kernel32", "ExitThread");
    tt_crt_thread_module_release(tt_thread_has_teb() ? tt_current() : NULL);
    et(code);
}
/* the handle may already be closed when the caller gets it, as Microsoft's CRT; failure: -1 (_beginthreadex: 0) */
static CDECL uintptr_t tt__beginthread(void (WINAPI *fn)(void *), unsigned stack, void *arg)
{
    uintptr_t h = begin_thread(NULL, stack, (beginthread_fn)(void *)fn, arg, 0, NULL, true, false);
    return h ? h : (uintptr_t)-1;
}
static CDECL uintptr_t ucrt__beginthread(void (WINAPI *fn)(void *), unsigned stack, void *arg)
{
    uintptr_t h = begin_thread(NULL, stack, (beginthread_fn)(void *)fn, arg, 0, NULL, true, true);
    return h ? h : (uintptr_t)-1;
}
static CDECL void tt__endthread(void) { tt_crt_close_own(tt_thread_has_teb() ? tt_current() : NULL); tt__endthreadex(0); }

/* x86-64: through tt_ntb_bridge while ntdll is patched (they may call a program hook on an ntdll export) */
TT_NT_BRIDGE(DeviceIoControl)
TT_EXPORTS("kernel32", k32extra,
    TT_XNT(DeviceIoControl), TT_X(GetThreadContext), TT_X(SetThreadContext), TT_X(OpenProcess), TT_X(ProcessIdToSessionId),
    TT_X(AllocateLocallyUniqueId))
TT_EXPORTS("msvcrt", crtextra,
    TT_X(_beginthreadex), TT_X(_endthreadex), TT_X(_beginthread), TT_X(_endthread))
TT_EXPORTS("ucrtbase", ucrt_thread, { "_beginthreadex", (void *)ucrt__beginthreadex }, { "_beginthread", (void *)ucrt__beginthread })

/* ---- ProgIDs: HKCR\<ProgID>\CLSID first (native COM servers), then the builtin classes ---- */
struct progid_entry { const char *progid; const GUID *clsid; progid_entry *next; };
static progid_entry *progids;
void tt_com_register_progid(const char *progid, const GUID *clsid)
{
    progid_entry *e = (progid_entry *)calloc(1, sizeof *e);
    if (!e) return;
    e->progid = progid; e->clsid = clsid; e->next = progids; progids = e;
}
void tt_com_progids_visit(void (*cb)(const char *progid, const GUID *clsid, void *ctx), void *ctx)
{
    for (progid_entry *e = __atomic_load_n(&progids, __ATOMIC_ACQUIRE); e; e = e->next)
        cb(e->progid, e->clsid, ctx);
}
bool tt_com_class_value(const GUID &clsid, const char *sub, WCHAR *out, DWORD bytes);   /* src/com_runtime.cpp */
static bool hkcr_string(const std::u16string &key, WCHAR *out, DWORD bytes)
{
    return !tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000000 /* HKEY_CLASSES_ROOT */,
                                      key.c_str(), nullptr, 0x2 /* RRF_RT_REG_SZ */, nullptr, out, &bytes) && out[0];
}
static bool hkcr_key_exists(const std::u16string &key)
{
    return tt_reg_internal_key_exists((HANDLE)(ULONG_PTR)0x80000000 /* HKEY_CLASSES_ROOT */, key.c_str());
}
static HRESULT clsid_from_progid(LPCWSTR progid, GUID *out, bool check_sxs)
{
    if (!progid || !out) return E_INVALIDARG;
    char *a = tt_w2u(progid, -1);
    if (!a) return E_OUTOFMEMORY;
    if (check_sxs && tt_sxs_com_progid(a, out)) { free(a); return S_OK; }   /* an activation context's manifest */
    bool key_found = false, curver_loop = false;
    for (int pass = 0; pass < 2; pass++) {
        /* HKCR\<ProgID>\CLSID, or that of the ProgID its CurVer names (bounded: CurVers can form a circle) */
        std::u16string id((const char16_t *)progid, tt_wcslen(progid));
        if (pass == 0) key_found = hkcr_key_exists(id);
        for (int i = 0; i < 8 && id.size() < 280; i++) {
            WCHAR val[280];
            if (hkcr_string(id + u"\\CLSID", val, sizeof val)) {
                if (tt_CLSIDFromString(val, out)) break;
                free(a);
                return S_OK;
            }
            if (!hkcr_string(id + u"\\CurVer", val, sizeof val)) break;
            if (i == 7) curver_loop = true;
            id.assign((const char16_t *)val, tt_wcslen(val));
        }
        if (pass) break;
        for (progid_entry *e = progids; e; e = e->next)
            if (!strcasecmp(e->progid, a)) { free(a); *out = *e->clsid; return S_OK; }
        /* a ProgID of a Microsoft redistributable that is not installed (MSXML 4.0): installed now (the window), then
         * the registry has it */
        if (tt_redist_class(a, REDIST_CLASS_MISSING) != 2) break;
    }
    free(a);
    if (!check_sxs && key_found)
        return curver_loop ? (HRESULT)0x80040153 /* REGDB_E_INVALIDVALUE */ : (HRESULT)0x800401F3 /* CO_E_CLASSSTRING */;
    memset(out, 0, sizeof *out);
    return (HRESULT)0x800401F3;   /* CO_E_CLASSSTRING */
}
static WINAPI HRESULT tt_CLSIDFromProgID(LPCWSTR progid, GUID *out) { return clsid_from_progid(progid, out, true); }
static WINAPI HRESULT tt_CLSIDFromProgIDEx(LPCWSTR progid, GUID *out) { return tt_CLSIDFromProgID(progid, out); }
static WINAPI HRESULT tt_ProgIDFromCLSID(const GUID *clsid, LPWSTR *out)
{
    if (!clsid || !out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (LPWSTR)nullptr)) return E_POINTER;
    GUID g{};
    if (!tt_mem_readable(clsid, sizeof(g)) || !tt_peek_copy(&g, clsid, sizeof(g))) return E_POINTER;
    /* the activation context's manifest, then the registry (HKCR\CLSID\{...}\ProgID), then the builtin classes */
    tt_sxs_class c;
    WCHAR reg[280];
    size_t len = 0;
    if (tt_sxs_com_class(g, &c)) {
        if (c.progid.empty()) return REGDB_E_CLASSNOTREG;   /* named by the manifest without one */
        int n = tt_utf8_to_utf16(c.progid.c_str(), -1, reg, 280);
        len = n > 0 ? (size_t)n - 1 : 0;
    } else if (tt_com_class_value(g, "\\ProgID", reg, sizeof reg)) len = tt_wcslen(reg);
    if (len) {
        WCHAR *w = (WCHAR *)tt_CoTaskMemAlloc((len + 1) * sizeof(WCHAR));
        if (!w) return E_OUTOFMEMORY;
        memcpy(w, reg, (len + 1) * sizeof(WCHAR));
        if (!tt_poke(out, w)) { tt_CoTaskMemFree(w); return E_POINTER; }
        return S_OK;
    }
    for (progid_entry *e = progids; e; e = e->next)
        if (*e->clsid == g) {
            /* the most specific (longest) name registered for the class */
            const char *best = e->progid;
            for (progid_entry *f = e->next; f; f = f->next) if (*f->clsid == g && strlen(f->progid) > strlen(best)) best = f->progid;
            size_t n = strlen(best);
            WCHAR *w = (WCHAR *)tt_CoTaskMemAlloc((n + 1) * sizeof(WCHAR));   /* CoTaskMemFree */
            if (!w) return E_OUTOFMEMORY;
            for (size_t i = 0; i <= n; i++) w[i] = (WCHAR)best[i];
            if (!tt_poke(out, w)) { tt_CoTaskMemFree(w); return E_POINTER; }
            return S_OK;
        }
    return REGDB_E_CLASSNOTREG;
}
TT_EXPORTS("ole32", ole32_progid, TT_X(CLSIDFromProgID), TT_X(CLSIDFromProgIDEx), TT_X(ProgIDFromCLSID))
