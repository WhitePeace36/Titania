/*
 * Odds and ends installers need (NSIS, Inno, MSI front ends):
 *   user32: CharPrevW (the A ones are in codepage.cpp), the dialog-item helpers (GetDlgItem,
 *           Get/SetDlgItemText/Int, SendDlgItemMessage, CheckDlgButton, IsDlgButtonChecked);
 *   kernel32: GetDiskFreeSpace;
 *   shell32: SHFileOperation (rules in its section), SHFreeNameMappings.
 */
#include "titania.h"
#include "user.h"
#include "util/find_end.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
#include "util/k32_alloc.h"
#include "util/copy_over.h"
#include "util/readdir.h"
#include "util/trash.h"
#include "util/try_alloc.h"
#include "util/url_pct.h"
#include "util/volume.h"
#include "util/win_path.h"
#include <dirent.h>
#include <unistd.h>
#include <fnmatch.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <fcntl.h>
#include <time.h>
#include <string>
#include <vector>
void tt_link_mark_copy(const char *from, const struct stat *ls, const char *to, bool move);   /* file_path.cpp */
void tt_link_mark_drop(const char *path, const struct stat *ls);   /* file_path.cpp */

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
extern bool tt_drive_root_path(const char *u);   /* file_path.cpp */
extern bool tt_prefix_link(const char *u);       /* file_path.cpp */
extern DWORD tt_path_error(const char *unix_path, int e);   /* file.cpp */

/* ------------------------------------------------------------------ CharPrev / CharNextEx */

static WINAPI LPWSTR tt_CharPrevW(LPCWSTR start, LPCWSTR cur)
{
    /* Windows CharPrevW never reads memory: cur > start -> cur - 1, else cur (NULL/wild start safe). */
    return (LPWSTR)(cur > start ? cur - 1 : cur);
}

/* ------------------------------------------------------------------ dialog items */

static WINAPI HWND tt_GetDlgItem(HWND dlg, int id)
{
    if (!tt_window_get(dlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    typedef HWND (WINAPI *gw_t)(HWND, UINT);
    auto gw = api<gw_t>("user32", "GetWindow");
    /* Windows GetDlgItem searches ONLY direct children of dlg (never grandchildren, even WS_EX_CONTROLPARENT) */
    for (HWND h = gw(dlg, 5 /* GW_CHILD */); h; h = gw(h, 2 /* GW_HWNDNEXT */)) {
        tt_window *w = tt_window_get(h);
        if (w && (int)w->id == id) return h;
    }
    tt_set_last_error(1421 /* ERROR_CONTROL_ID_NOT_FOUND */);
    return NULL;
}
typedef LRESULT (WINAPI *send_t)(HWND, UINT, WPARAM, LPARAM);
static WINAPI LRESULT tt_SendDlgItemMessageW(HWND dlg, int id, UINT m, WPARAM w, LPARAM l)
{ HWND h = tt_GetDlgItem(dlg, id); return h ? api<send_t>("user32", "SendMessageW")(h, m, w, l) : 0; }
static WINAPI LRESULT tt_SendDlgItemMessageA(HWND dlg, int id, UINT m, WPARAM w, LPARAM l)
{ HWND h = tt_GetDlgItem(dlg, id); return h ? api<send_t>("user32", "SendMessageA")(h, m, w, l) : 0; }
static WINAPI BOOL tt_SetDlgItemTextW(HWND dlg, int id, LPCWSTR s)
{ typedef BOOL (WINAPI *swt_t)(HWND, LPCWSTR); HWND h = tt_GetDlgItem(dlg, id); return h ? api<swt_t>("user32", "SetWindowTextW")(h, s) : FALSE; }
static WINAPI BOOL tt_SetDlgItemTextA(HWND dlg, int id, LPCSTR s)
{ typedef BOOL (WINAPI *swt_t)(HWND, LPCSTR); HWND h = tt_GetDlgItem(dlg, id); return h ? api<swt_t>("user32", "SetWindowTextA")(h, s) : FALSE; }
static WINAPI UINT tt_GetDlgItemTextW(HWND dlg, int id, LPWSTR b, int n)
{
    typedef int (WINAPI *gwt_t)(HWND, LPWSTR, int);
    WCHAR z = 0;
    if (b && n > 0 && !tt_poke_copy(b, &z, sizeof z)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    HWND h = tt_GetDlgItem(dlg, id);
    return h ? (UINT)api<gwt_t>("user32", "GetWindowTextW")(h, b, n) : 0;
}
static WINAPI UINT tt_GetDlgItemTextA(HWND dlg, int id, LPSTR b, int n)
{
    typedef int (WINAPI *gwt_t)(HWND, LPSTR, int);
    char z = 0;
    if (b && n > 0 && !tt_poke_copy(b, &z, sizeof z)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    HWND h = tt_GetDlgItem(dlg, id);
    return h ? (UINT)api<gwt_t>("user32", "GetWindowTextA")(h, b, n) : 0;
}
static WINAPI UINT tt_GetDlgItemInt(HWND dlg, int id, BOOL *ok, BOOL sign)
{
    WCHAR b[65] = {};
    BOOL f = FALSE;
    if (ok && !tt_poke_copy(ok, &f, sizeof f)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    if (!tt_GetDlgItemTextW(dlg, id, b, 64)) return 0;
    b[64] = 0;
    const WCHAR *p = b;
    while (*p == ' ' || *p == '\t') p++;
    bool neg = false;
    if (sign && *p == '-') { neg = true; p++; }
    if (*p < '0' || *p > '9') return 0;
    uint64_t acc = 0;
    const uint64_t lim = sign ? (neg ? 0x80000000ull : 0x7FFFFFFFull) : 0xFFFFFFFFull;
    while (*p >= '0' && *p <= '9') {
        acc = acc * 10 + (uint64_t)(*p - '0');
        if (acc > lim) return 0;
        p++;
    }
    UINT val = sign && neg ? (UINT)(-(int64_t)acc) : (UINT)acc;
    if (*p || (sign && neg && acc == 0x80000000ull)) return val;
    BOOL t = TRUE;
    if (ok && !tt_poke_copy(ok, &t, sizeof t)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    return val;
}
static WINAPI BOOL tt_SetDlgItemInt(HWND dlg, int id, UINT v, BOOL sign)
{
    WCHAR b[32]; char a[32];
    /* Win11 user32 negates INT_MIN in 32 bits and prints "-0" (observed on 10.0.26100) */
    if (sign && v == 0x80000000u) snprintf(a, sizeof a, "-0");
    else snprintf(a, sizeof a, sign ? "%d" : "%u", v);
    int i = 0; for (; a[i]; i++) b[i] = (WCHAR)a[i]; b[i] = 0;
    return tt_SetDlgItemTextW(dlg, id, b);
}
static WINAPI BOOL tt_CheckDlgButton(HWND dlg, int id, UINT check)
{
    HWND h = tt_GetDlgItem(dlg, id);   /* no such item: FALSE with GetDlgItem's error */
    return h && api<send_t>("user32", "SendMessageW")(h, 0x00F1 /* BM_SETCHECK */, check, 0) == 0;
}
static WINAPI UINT tt_IsDlgButtonChecked(HWND dlg, int id) { return (UINT)tt_SendDlgItemMessageW(dlg, id, 0x00F0 /* BM_GETCHECK */, 0, 0); }

/* ------------------------------------------------------------------ GetDiskFreeSpace */

static WINAPI BOOL tt_GetDiskFreeSpaceW(LPCWSTR root, DWORD *spc, DWORD *bps, DWORD *free_clusters, DWORD *total_clusters)
{
    std::u16string wroot;
    if (root) {
        if (!tt_read_guest_wstr(root, wroot)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        if (wroot.empty()) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    }
    if ((spc && !tt_mem_writable_ms(spc, sizeof(DWORD))) ||
        (bps && !tt_mem_writable_ms(bps, sizeof(DWORD))) ||
        (free_clusters && !tt_mem_writable_ms(free_clusters, sizeof(DWORD))) ||
        (total_clusters && !tt_mem_writable_ms(total_clusters, sizeof(DWORD)))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    tt::U8 r(root ? (LPCWSTR)wroot.c_str() : (LPCWSTR)u"C:\\");
    char *u = tt_win_to_unix(r.c_str());
    struct statvfs st;
    int rc = u ? tt_statvfs(u, &st) : -1;
    /* a missing name in an existing directory: ERROR_FILE_NOT_FOUND, a missing directory on the way ERROR_PATH_NOT_FOUND
     * (Windows 11; libuv fs_get_system_error; bug: always ERROR_PATH_NOT_FOUND) */
    DWORD err = rc ? (u ? tt_path_error(u, errno) : ERROR_PATH_NOT_FOUND) : 0;
    /* a missing drive ("Q:\\"), non-drive device/volume path ("\\\\?\\NoSuch\\"), or trailing-slash dir path is ERROR_PATH_NOT_FOUND (Win11) */
    const char *w = r.c_str();
    size_t wl = strlen(w);
    if (rc && ((isalpha((unsigned char)w[0]) && w[1] == ':' && (!w[2] || ((w[2] == '\\' || w[2] == '/') && !w[3]))) ||
               (err == ERROR_FILE_NOT_FOUND && ((wl > 0 && (w[wl - 1] == '\\' || w[wl - 1] == '/')) ||
                (wl >= 4 && w[0] == '\\' && w[1] == '\\' && (w[2] == '?' || w[2] == '.') && w[3] == '\\' &&
                 !(isalpha((unsigned char)w[4]) && w[5] == ':'))))))
        err = ERROR_PATH_NOT_FOUND;
    struct stat ds;
    if (!rc && (stat(u, &ds) || !S_ISDIR(ds.st_mode))) { rc = -1; err = 267 /* ERROR_DIRECTORY */; }
    free(u);
    if (rc) { tt_set_last_error(err); return FALSE; }
    /* 4 KiB clusters as NTFS; counts clamp at 32 bits like the original API */
    unsigned long long cluster = 4096, f = (unsigned long long)st.f_bavail * st.f_frsize / cluster, t = (unsigned long long)st.f_blocks * st.f_frsize / cluster;
    DWORD spc_v = 8, bps_v = 512;
    DWORD free_v = f > 0xFFFFFFFFull ? 0xFFFFFFFFu : (DWORD)f;
    DWORD tot_v = t > 0xFFFFFFFFull ? 0xFFFFFFFFu : (DWORD)t;
    if ((spc && !tt_mem_writable_ms(spc, sizeof(DWORD))) ||
        (bps && !tt_mem_writable_ms(bps, sizeof(DWORD))) ||
        (free_clusters && !tt_mem_writable_ms(free_clusters, sizeof(DWORD))) ||
        (total_clusters && !tt_mem_writable_ms(total_clusters, sizeof(DWORD))) ||
        (spc && !tt_poke_copy(spc, &spc_v, sizeof spc_v)) ||
        (bps && !tt_poke_copy(bps, &bps_v, sizeof bps_v)) ||
        (free_clusters && !tt_poke_copy(free_clusters, &free_v, sizeof free_v)) ||
        (total_clusters && !tt_poke_copy(total_clusters, &tot_v, sizeof tot_v))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetDiskFreeSpaceA(LPCSTR root, DWORD *a, DWORD *b, DWORD *c, DWORD *d)
{
    if (!root) return tt_GetDiskFreeSpaceW(NULL, a, b, c, d);
    std::string aroot;
    if (!tt_read_guest_astr(root, aroot)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    WCHAR *w = tt_acp2w(aroot.c_str(), -1);
    if (!w) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
    BOOL r = tt_GetDiskFreeSpaceW(w, a, b, c, d);
    free(w);
    return r;
}

/* ------------------------------------------------------------------ SHFileOperation */

/* SHFileOperation on the Win32 file layer (share modes, read-only attributes, drive roots, case-insensitive names and
 * Titania's reparse-point view all come from DeleteFile/MoveFileEx/CopyFileEx/RemoveDirectory). The rules, from the
 * Windows results Wine's shell32 tests (tests/shlfileop.c) record:
 * - pFrom NULL: ERROR_INVALID_PARAMETER (fAnyOperationsAborted untouched); an unknown wFunc too; pTo NULL for
 *   copy/move/rename: ERROR_ACCESS_DENIED. An empty list is "\0" (or just ""). After the call GetLastError() is 0.
 * - Every non-wildcard source must exist before anything happens (ERROR_FILE_NOT_FOUND; DE_INVALIDFILES when its
 *   directory is missing, too, or the name is MAX_PATH or longer: then a copy or move still makes its target folder
 *   first, copying nothing); one gone by the time it is reached (an earlier
 *   item deleted it) is DE_INVALIDFILES. The first failing item ends the operation with its error: a legacy DE_*
 *   code for what the shell checks itself, the Win32 error of the failing call otherwise (32 for an open file).
 * - Wildcards (last component only; a host file of just that name is that file) match files and folders; FOF_FILESONLY drops the folders, while a folder named
 *   explicitly is still handled. FOF_NORECURSION: deletes stay recursive (as Windows); a copied folder gets its files
 *   but not its subfolders.
 * - Copy/move targets: FOF_MULTIDESTFILES with as many targets as sources pairs them exactly (a folder merges into an
 *   existing one, a file onto a folder is DE_FILEDESTISFLD); with another count each source goes into its own target
 *   folder (missing ones: the current directory). Otherwise pTo's first name is the target: a folder to copy into
 *   for several sources or a wildcard (an existing file there: DE_INVALIDFILES), else the new name unless it is an
 *   existing folder. Missing folders on the way are created (asked first without FOF_NOCONFIRMMKDIR). A wildcard
 *   in a used target: ERROR_INVALID_NAME. Into itself: DE_DESTSUBTREE; onto itself: DE_SAMEFILE / DE_DESTSAMETREE.
 * - Collisions: FOF_RENAMEONCOLLISION picks a new name as Windows 10 does ("x - Copy.txt", "x - Copy (2).txt" for a
 *   copy onto itself, "x (2).txt" otherwise; with FOF_WANTMAPPINGHANDLE hNameMappings lists them, freed with
 *   SHFreeNameMappings); FOF_NOCONFIRMATION replaces (also read-only files), else the user is asked (Yes/No/Cancel:
 *   No skips the item, both set fAnyOperationsAborted; Cancel returns ERROR_CANCELLED).
 * - Rename: one source (no wildcard; else DE_MANYSRC1DEST), the new name in the same folder (else DE_DIFFDIR).
 * - Delete: asks first without FOF_NOCONFIRMATION; read-only files go too. FOF_ALLOWUNDO moves the items to the
 *   desktop's trash, Titania's Recycle Bin, restorable from the file manager (XDG trash spec 1.0): an item on the file
 *   system of the home trash ($XDG_DATA_HOME/Trash) goes there, one on another file system (a game library disk)
 *   into that file system's own trash, $topdir/.Trash/$uid (a sticky, unlinked .Trash) or $topdir/.Trash-$uid
 *   (made 0700), as Windows has a $Recycle.Bin per drive. Only an item without a usable trash (read-only file
 *   system, no rights) is deleted for good, as Windows does on a drive without a bin (asked first without
 *   FOF_NOCONFIRMATION or with FOF_WANTNUKEWARNING). TITANIA_TRASH=0 turns the trash off: every drive is one
 *   without a bin. SHEmptyRecycleBin (shell32_fs.cpp) must never empty the whole desktop trash: only entries whose Path=
 *   lies under a Titania drive, or none.
 * - Links: a directory symlink (DIRECTORY|REPARSE_POINT) is never entered by a delete, move or copy walk: delete
 *   removes the link, move moves it, copy recreates it (COPY_FILE_COPY_SYMLINK semantics), so cycles and links to Z:\
 *   (the host's /) are harmless. Windows' shell would copy what a link inside the tree points to; that walks into the
 *   host. A recreated link leads to the same target: a relative one that stays inside the copied tree is kept
 *   (it leads to the copy's item), any other becomes the absolute real path of its target. Only a copy source named
 *   explicitly (no wildcard) that is itself a link is copied with its contents, as the caller asked for that folder;
 *   FOF_NORECURSEREPARSE copies even that as a link. File symlinks are their files (file_path.cpp tt_link_kind),
 *   but a link at a copy's target is replaced, never written through (it may be a runner's shared DLL).
 * - Moves to another file system: a folder is made there and its items moved one by one (FOF_NORECURSION does not
 *   apply), each file deleted only once its copy is complete; a skipped item stays in the source.
 * - Refused: a drive root, \\?\ and \\.\ spellings included, and a host mount point (a mounted volume's root) for
 *   delete/move (DE_ROOTDIR); moving or deleting the host's /, a folder directly in it, $HOME or any folder that
 *   contains it (ERROR_ACCESS_DENIED: Z: is the host's /). Compared as files (device and inode of the real path),
 *   so linked spellings (/home -> var/home) and bind mounts are the same folder; a delete or move walk never enters
 *   one of them or a mount point inside the tree either (ERROR_ACCESS_DENIED).
 * - FOF_NOCOPYSECURITYATTRIBS: copies never take the source's security descriptor (they inherit, as Explorer's copies
 *   do); with the flag a moved item drops its own descriptor too. Progress UI (FOF_SILENT, titles): none.
 * IFileOperation routes its file operations through SHFileOperationW (src/p2_launcher_ui_classes.cpp). */
#if defined(__i386__)
#pragma pack(push, 1)   /* shellapi.h: pshpack1 on 32-bit (fAnyOperationsAborted at offset 18) */
#endif
typedef struct { HWND hwnd; UINT wFunc; LPCWSTR pFrom, pTo; WORD fFlags; BOOL fAnyOperationsAborted; void *hNameMappings; LPCWSTR lpszProgressTitle; } SHFILEOPSTRUCTW_;
#if defined(__i386__)
#pragma pack(pop)
#endif
#define FO_MOVE 1
#define FO_COPY 2
#define FO_DELETE 3
#define FO_RENAME 4
#define FOF_MULTIDESTFILES 0x0001
#define FOF_RENAMEONCOLLISION 0x0008
#define FOF_NOCONFIRMATION 0x0010
#define FOF_WANTMAPPINGHANDLE 0x0020
#define FOF_ALLOWUNDO 0x0040
#define FOF_FILESONLY 0x0080
#define FOF_NOCONFIRMMKDIR 0x0200
#define FOF_NOERRORUI 0x0400
#define FOF_NOCOPYSECURITYATTRIBS 0x0800
#define FOF_NORECURSION 0x1000
#define FOF_WANTNUKEWARNING 0x4000
#define FOF_NORECURSEREPARSE 0x8000
#define DE_SAMEFILE 0x71
#define DE_MANYSRC1DEST 0x72
#define DE_DIFFDIR 0x73
#define DE_ROOTDIR 0x74
#define DE_DESTSUBTREE 0x76
#define DE_ACCESSDENIEDSRC 0x78
#define DE_INVALIDFILES 0x7C
#define DE_DESTSAMETREE 0x7D
#define DE_FLDDESTISFILE 0x7E
#define DE_FILEDESTISFLD 0x80
#define FA_RO 0x01
#define FA_DIR 0x10
#define FA_REPARSE 0x400
#define NO_ATTR 0xFFFFFFFFu
#define ERR_CANCELLED 1223
#define ERROR_INVALID_NAME_ 123
namespace tt_sec { extern uint64_t sd_gen; }   /* security_sd.cpp */
extern DWORD tt_file_xattr_access_check(const char *upath, bool is_dir, DWORD desired, DWORD *granted_out);   /* security_objects.cpp */
namespace fileop {
typedef std::u16string ws;
static const WCHAR *W(const ws &s) { return (const WCHAR *)s.c_str(); }
static ws S(const char16_t *s) { return ws(s); }
typedef struct { DWORD attr, times[6], size_hi, size_lo, r0, r1; WCHAR name[260], alt[14]; } find_data;
struct k32 {
    DWORD (WINAPI *GetFileAttributesW)(LPCWSTR);
    BOOL (WINAPI *SetFileAttributesW)(LPCWSTR, DWORD);
    BOOL (WINAPI *DeleteFileW)(LPCWSTR);
    BOOL (WINAPI *RemoveDirectoryW)(LPCWSTR);
    BOOL (WINAPI *CreateDirectoryW)(LPCWSTR, void *);
    BOOL (WINAPI *MoveFileExW)(LPCWSTR, LPCWSTR, DWORD);
    HANDLE (WINAPI *FindFirstFileW)(LPCWSTR, find_data *);
    BOOL (WINAPI *FindNextFileW)(HANDLE, find_data *);
    BOOL (WINAPI *FindClose)(HANDLE);
    DWORD (WINAPI *GetFullPathNameW)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    int (WINAPI *MessageBoxW)(HWND, LPCWSTR, LPCWSTR, UINT);
};
static const k32 &K()
{
    static const k32 t = {
        api<DWORD (WINAPI *)(LPCWSTR)>("kernel32", "GetFileAttributesW"), api<BOOL (WINAPI *)(LPCWSTR, DWORD)>("kernel32", "SetFileAttributesW"),
        api<BOOL (WINAPI *)(LPCWSTR)>("kernel32", "DeleteFileW"), api<BOOL (WINAPI *)(LPCWSTR)>("kernel32", "RemoveDirectoryW"),
        api<BOOL (WINAPI *)(LPCWSTR, void *)>("kernel32", "CreateDirectoryW"),
        api<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, DWORD)>("kernel32", "MoveFileExW"),
        api<HANDLE (WINAPI *)(LPCWSTR, find_data *)>("kernel32", "FindFirstFileW"), api<BOOL (WINAPI *)(HANDLE, find_data *)>("kernel32", "FindNextFileW"),
        api<BOOL (WINAPI *)(HANDLE)>("kernel32", "FindClose"), api<DWORD (WINAPI *)(LPCWSTR, DWORD, LPWSTR, LPWSTR *)>("kernel32", "GetFullPathNameW"),
        api<int (WINAPI *)(HWND, LPCWSTR, LPCWSTR, UINT)>("user32", "MessageBoxW"),
    };
    return t;
}
static DWORD attrs(const ws &p) { return K().GetFileAttributesW(W(p)); }
static bool is_dir_attr(DWORD a) { return a != NO_ATTR && (a & FA_DIR); }
/* a double-NUL list copied in a single fault-safe pass ("" alone is empty) */
static bool read_list_w(const void *l, std::vector<ws> &out)
{
    out.clear();
    if (!l) return false;
    const uint16_t *p = (const uint16_t *)l;
    for (;;) {
        ws cur;
        for (;;) {
            uint16_t ch = 0;
            if (!tt_peek_u16(p, &ch)) return false;
            p++;
            if (!ch) break;
            if (cur.size() == cur.capacity()) {
                size_t next = cur.capacity() ? cur.capacity() * 2 : 32;
                size_t bytes = 0;
                if (next < cur.size() + 1 || !tt::checked_mul(next + 1, sizeof(char16_t), &bytes) || !tt::try_alloc_probe(bytes))
                    return false;
            }
            cur.push_back((char16_t)ch);
        }
        if (cur.empty()) return true;
        if (out.size() == out.capacity()) {
            size_t next = out.capacity() ? out.capacity() * 2 : 16;
            size_t bytes = 0;
            if (!tt::checked_mul(next, sizeof(ws), &bytes) || !tt::try_alloc_probe(bytes))
                return false;
        }
        out.push_back(std::move(cur));
    }
}
static bool read_list_a(const void *l, WCHAR **out)
{
    *out = nullptr;
    if (!l) return false;
    const uint8_t *p = (const uint8_t *)l;
    tt::TryBuf wbytes;
    for (;;) {
        tt::TryBuf cur;
        for (;;) {
            uint8_t ch = 0;
            if (!tt_peek_u8(p, &ch)) return false;
            p++;
            if (!ch) break;
            if (!cur.append(&ch, 1)) return false;
        }
        if (!cur.size()) break;
        char nul = 0;
        if (!cur.append(&nul, 1)) return false;
        WCHAR *s = tt_acp2w(cur.data(), -1);
        if (!s) return false;
        size_t slen = tt_wcslen(s);
        bool ok = wbytes.append(s, (slen + 1) * sizeof(WCHAR));
        free(s);
        if (!ok) return false;
    }
    size_t n = wbytes.size() / sizeof(WCHAR);
    size_t total = 0;
    if (!tt::checked_add<size_t>(n, 2, &total)) return false;
    WCHAR *r = (WCHAR *)calloc(total, sizeof(WCHAR));
    if (!r) return false;
    if (wbytes.size()) memcpy(r, wbytes.data(), wbytes.size());
    *out = r;
    return true;
}
static ws full(const ws &p)
{
    WCHAR buf[1024];
    DWORD n = K().GetFullPathNameW(W(p), 1024, buf, nullptr);
    if (!n) return p;
    if (n < 1024) return ws((const char16_t *)buf, n);
    for (int tries = 0; tries < 4; tries++) {
        ws out;
        if (!tt::try_str_reset_resize(out, n)) return p;
        DWORD m = K().GetFullPathNameW(W(p), n, (WCHAR *)&out[0], nullptr);
        if (!m) return p;
        if (m < n) { out.resize(m); return out; }
        n = m;
    }
    return p;
}
/* a \\?\ name that the normalisation changes ("\\?\C:\d\x." is x then, "\\?\C:\d\ " the folder): refused, not its neighbour */
static bool verbatim_changes(const ws &p) { return !p.compare(0, 4, u"\\\\?\\") && full(p) != p; }
static size_t last_sep(const ws &p) { size_t s = p.find_last_of(u"\\/"); return s; }
static ws leaf(const ws &p) { size_t s = last_sep(p); return s == ws::npos ? p : p.substr(s + 1); }
static ws parent(const ws &p)
{
    size_t s = last_sep(p);
    if (s == ws::npos) return ws();
    return s == 2 && p[1] == ':' ? p.substr(0, 3) : p.substr(0, s);
}
/* the entry n of the folder d. A host name ending in a dot or a space is only reached with \\?\ ("C:\d\x." is x) */
static ws join(const ws &d, const ws &n)
{
    ws p = !d.empty() && (d.back() == '\\' || d.back() == '/') ? d + n : d + u"\\" + n;
    if (!n.empty() && (n.back() == '.' || n.back() == ' ')) {
        if (p.size() >= 2 && p[1] == ':') return u"\\\\?\\" + p;
        if (!p.compare(0, 4, u"\\\\.\\")) { p[2] = '?'; return p; }
    }
    return p;
}
static bool has_wild(const ws &p) { return leaf(p).find_first_of(u"*?") != ws::npos; }
static bool no_windows_name(const ws &n) { return !tt_is_safe_win_child_name(n, /*allow_trailing_dot_space=*/true); }   /* join() promotes trailing ./space to \\?\ */
static std::string ux(const ws &w)
{
    tt::U8 u(W(w));
    char *p = u.c_str() ? tt_win_to_unix(u.c_str()) : nullptr;
    std::string r = p ? p : "";
    free(p);
    return r;
}
/* a drive root in any spelling (X:\, \\?\X:\, \\.\X:\, //?/X:/): decided on the host path it names (review 227 M2) */
static bool drive_root(const ws &p)
{
    if (p.size() == 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')) return true;
    std::string u = ux(p);
    return !u.empty() && tt_drive_root_path(u.c_str());
}
/* a link to a directory (or a dangling link): never entered, copied as a link */
static bool dir_link(const std::string &u)
{
    struct stat st, t;
    if (u.empty() || lstat(u.c_str(), &st) || !S_ISLNK(st.st_mode)) return false;
    return stat(u.c_str(), &t) || S_ISDIR(t.st_mode);
}
static bool same_file(const std::string &a, const std::string &b)
{
    struct stat x, y;
    return a == b || (!lstat(a.c_str(), &x) && !lstat(b.c_str(), &y) && x.st_dev == y.st_dev && x.st_ino == y.st_ino);
}
/* the real path of u (links resolved) for the part that exists; keep_leaf: u's own last component stays as it is */
static std::string canon(const std::string &u, bool keep_leaf)
{
    size_t sl = u.rfind('/');
    std::string head = keep_leaf && sl != std::string::npos ? u.substr(0, sl) : u, tail = keep_leaf && sl != std::string::npos ? u.substr(sl) : "";
    while (!head.empty()) {
        if (char *r = realpath(head.c_str(), nullptr)) { std::string h = r; free(r); return (h == "/" && !tail.empty() ? "" : h) + tail; }
        size_t k = head.rfind('/');
        if (k == std::string::npos || k == 0) break;
        tail = head.substr(k) + tail; head.resize(k);
    }
    return u;
}
/* a host mount point (the root of a mounted volume; / included): never deleted or moved, never entered by a walk */
static bool mount_root(const std::string &u)
{
    struct statx a, b;
    if (u.empty() || u == "/") return true;
    if (statx(AT_FDCWD, u.c_str(), AT_SYMLINK_NOFOLLOW, STATX_MNT_ID, &a) || S_ISLNK(a.stx_mode)) return false;
    if (a.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT) return a.stx_attributes & STATX_ATTR_MOUNT_ROOT;
    size_t sl = u.rfind('/');
    std::string par = sl ? u.substr(0, sl) : "/";
    if (statx(AT_FDCWD, par.c_str(), 0, STATX_MNT_ID, &b)) return false;
    if (a.stx_mask & b.stx_mask & STATX_MNT_ID) return a.stx_mnt_id != b.stx_mnt_id;
    return a.stx_dev_major != b.stx_dev_major || a.stx_dev_minor != b.stx_dev_minor;
}
static void strip_sd(const std::string &u)
{
    struct stat st;
    if (lstat(u.c_str(), &st) || S_ISLNK(st.st_mode)) return;
    removexattr(u.c_str(), "user.wine.sd");
    __atomic_add_fetch(&tt_sec::sd_gen, 1, __ATOMIC_ACQ_REL);   /* (bug: what is inside kept showing the removed one for a second) */
    if (!S_ISDIR(st.st_mode)) return;
    if (DIR *d = opendir(u.c_str())) {
        while (dirent *e = tt_readdir(d)) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) strip_sd(u + "/" + e->d_name);
        closedir(d);
    }
}

struct item { ws path; DWORD attr; bool wild; };
struct op_state {
    SHFILEOPSTRUCTW_ *req;
    WORD f;
    bool aborted = false;
    std::vector<std::pair<ws, ws>> maps;
    ws failed;   /* the item of the error */
    dev_t top_dev = 0; ino_t top_ino = 0;   /* the folder a top-level copy makes: never copied into itself */
    std::string src_root;   /* the host path of the top-level item a copy or move walks (relative links inside it stay relative) */
    std::vector<std::pair<dev_t, ino_t>> guard;   /* /, $HOME and every folder that contains it */
    bool skip = false;   /* IFileOperation: folders that may not be listed are left out, the rest is done (Win11 26100: q1440.ifo.*) */
    std::vector<std::pair<dev_t, ino_t>> denied;   /* skip: these folders, by scan_tree */
};
/* the folders no operation removes and no walk enters: /, $HOME and each of its ancestors, in the spelling given and
 * as the real path (stat follows links): compared by device and inode, so /home/u and /var/home/u (/home -> var/home),
 * or a bind mount of $HOME elsewhere, are the same folder (review 227 H1: the 2026-12-01 incident's class) */
static std::vector<std::pair<dev_t, ino_t>> guard_ids()
{
    std::vector<std::pair<dev_t, ino_t>> r;
    auto add = [&](const std::string &p) { struct stat st; if (!stat(p.c_str(), &st)) r.push_back({st.st_dev, st.st_ino}); };
    add("/");
    const char *h = getenv("HOME");
    if (!h || *h != '/') return r;
    char *rp = realpath(h, nullptr);
    std::string spell[2] = { h, rp ? rp : "" };
    free(rp);
    for (std::string s : spell)
        for (;;) {
            while (s.size() > 1 && s.back() == '/') s.pop_back();
            if (s.size() <= 1) break;
            add(s);
            s.resize(s.rfind('/'));
        }
    return r;
}
static bool guarded(const op_state &o, const struct stat &st)
{
    for (auto &g : o.guard) if (g.first == st.st_dev && g.second == st.st_ino) return true;
    return false;
}
static bool left_out(const op_state &o, const ws &p)
{
    struct stat st;
    if (o.denied.empty() || stat(ux(p).c_str(), &st)) return false;
    for (auto &d : o.denied) if (d.first == st.st_dev && d.second == st.st_ino) return true;
    return false;
}
/* never moved or deleted wholesale (Z: is the host's /): /, a folder directly in it, a guarded folder; a link only
 * by where it is (it goes, never what it leads to) */
static bool host_protected(const op_state &o, const std::string &u)
{
    if (u.empty() || u[0] != '/') return true;
    struct stat ls;
    bool link = !lstat(u.c_str(), &ls) && S_ISLNK(ls.st_mode);
    std::string c = canon(u, link);
    while (c.size() > 1 && c.back() == '/') c.pop_back();
    if (c.empty() || c == "/" || c.find('/', 1) == std::string::npos) return true;
    if (link) return false;
    struct stat st;
    return !stat(c.c_str(), &st) && guarded(o, st);
}
/* a real folder a delete or move walk is about to enter: never a guarded one or a mount point (a bind mount of
 * $HOME inside the tree; Windows' walk does not enter a mounted volume's folder either) */
static bool walk_refused(const op_state &o, const std::string &u)
{
    struct stat st;
    return u.empty() || (!stat(u.c_str(), &st) && guarded(o, st)) || mount_root(u);
}
} // namespace fileop
/* dir (a Windows path, a folder) is one no recursive or "*" delete empties, whoever asks for it (SHFileOperation, cmd's
 * rd /s and del, DelNode, scrrun): the host's /, a folder directly in it, $HOME, what contains it, a mount point, the
 * root of a drive but C: ("rd /s %UNSET%\" on the user's own disk), a profile folder linked out of the prefix
 * (users\x\Documents -> $HOME/Documents: no reparse point to a walk). What lies in them goes by its own name. */
bool tt_host_protected(const WCHAR *dir)
{
    using namespace fileop;
    if (!dir || !*dir) return true;
    static const std::vector<std::pair<dev_t, ino_t>> guard = guard_ids();
    static const std::string c_root = canon(ux(u"C:\\"), false), prefix = canon(tt_prefix ? tt_prefix : "", false) + "/";
    std::string u = ux(S((const char16_t *)dir));
    if (u.empty()) return true;
    char *rp = realpath(u.c_str(), nullptr);
    if (!rp) return errno != ENOENT && errno != ENOTDIR;
    std::string c = rp;
    free(rp);
    struct stat st;
    if (stat(c.c_str(), &st)) return true;
    for (auto &g : guard) if (g.first == st.st_dev && g.second == st.st_ino) return true;
    if (c == c_root) return false;
    if (c.find('/', 1) == std::string::npos || mount_root(c) || tt_drive_root_path(u.c_str())) return true;
    return !lstat(u.c_str(), &st) && S_ISLNK(st.st_mode) && tt_prefix_link(u.c_str()) && c.compare(0, prefix.size(), prefix);
}
namespace fileop {
enum { ANS_YES, ANS_NO, ANS_CANCEL };
/* test hook (TITANIA_TEST_HOOKS=1): the process variable TITANIA_TEST_FILEOP_ANSWERS answers the next prompts, one
 * letter each ('y' Yes, 'n' No, else Cancel), instead of a message box; the letters left stay in the variable */
static int test_answer()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || h[0] != '1') return 0;
    char *v = tt_env_get("TITANIA_TEST_FILEOP_ANSWERS");
    int r = !v || !*v ? 0 : v[0] == 'y' ? 6 : v[0] == 'n' ? 7 : 2;
    if (r) api<BOOL (WINAPI *)(LPCSTR, LPCSTR)>("kernel32", "SetEnvironmentVariableA")("TITANIA_TEST_FILEOP_ANSWERS", v + 1);
    free(v);
    return r;
}
/* a Yes/No/Cancel box: IDYES, IDNO or IDCANCEL */
static int confirm_box(op_state &o, const ws &text)
{
    if (int r = test_answer()) return r;
    if (!K().MessageBoxW) return 2 /* IDCANCEL */;
    return K().MessageBoxW(o.req->hwnd, W(text), (const WCHAR *)u"Confirm", 0x33 /* MB_YESNOCANCEL | MB_ICONWARNING */);
}
static int ask(op_state &o, const ws &text)
{
    if (o.f & FOF_NOCONFIRMATION) return ANS_YES;
    int r = confirm_box(o, text);
    return r == 6 /* IDYES */ ? ANS_YES : r == 7 /* IDNO */ ? ANS_NO : ANS_CANCEL;
}
/* "x - Copy.txt" / "x - Copy (2).txt" (a copy onto itself) or "x (2).txt": Windows 10's names */
static ws unique_name(const ws &target, bool copy_of, bool dir)
{
    ws d = parent(target), l = leaf(target), ext;
    size_t dot = dir ? ws::npos : l.rfind('.');
    if (dot != ws::npos && dot > 0) { ext = l.substr(dot); l.resize(dot); }
    for (unsigned n = 1; n < 100000; n++) {
        char num[16]; snprintf(num, sizeof num, "%u", copy_of ? n : n + 1);
        ws ns; for (const char *c = num; *c; c++) ns += (char16_t)*c;
        ws cand = copy_of ? l + u" - Copy" + (n > 1 ? u" (" + ns + u")" : ws()) + ext : l + u" (" + ns + u")" + ext;
        ws p = join(d, cand);
        if (attrs(p) == NO_ATTR && !dir_link(ux(p))) return p;
    }
    return target;
}
/* a target that exists: 0 go on (replace/merge), 1 skip, 2 cancel; *target may get a new name */
static int collide(op_state &o, const ws &src, ws &target, bool copy_of, bool dir)
{
    if (o.f & FOF_RENAMEONCOLLISION) {
        target = unique_name(target, copy_of, dir);
        o.maps.push_back({src, target});
        return 0;
    }
    if (dir) return 0;   /* folders merge */
    switch (ask(o, u"The destination already has a file named \"" + leaf(target) + u"\". Replace it?")) {
    case ANS_YES: return 0;
    case ANS_NO: o.aborted = true; return 1;
    default: o.aborted = true; return 2;
    }
}
static DWORD last_error() { DWORD e = tt_get_last_error(); return e ? e : ERROR_ACCESS_DENIED; }
static DWORD fail(op_state &o, const ws &p, DWORD e) { if (e && e != ERR_CANCELLED && o.failed.empty()) o.failed = p; return e; }
/* a folder that could not be listed, or not to its end (bug, DATA LOSS: it counted as empty, and a copy without its files as complete) */
static DWORD list_error(op_state &o, const ws &dir, DWORD e) { return fail(o, dir, e == ERROR_ACCESS_DENIED ? DE_ACCESSDENIEDSRC : e); }
template <class F> static DWORD each_child(op_state &o, const ws &dir, F fn)
{
    find_data fd;
    HANDLE h = K().FindFirstFileW(W(join(dir, u"*")), &fd);
    DWORD end = last_error();
    if (h == INVALID_HANDLE_VALUE) return end == ERROR_FILE_NOT_FOUND ? 0 : list_error(o, dir, end);
    std::vector<std::pair<ws, DWORD>> kids;   /* listed first: the walk changes the folder */
    do {
        ws n((const char16_t *)fd.name);
        if (n != u"." && n != u"..") kids.push_back({n, fd.attr});
    } while (K().FindNextFileW(h, &fd));
    end = last_error();
    K().FindClose(h);
    if (tt_find_broke_off(end)) return list_error(o, dir, end);
    for (auto &k : kids) if (no_windows_name(k.first)) return fail(o, join(dir, k.first), ERROR_INVALID_NAME_);
    for (auto &k : kids) if (DWORD e = fn(join(dir, k.first), k.second)) return e;
    return 0;
}

/* Windows lists the whole tree before a copy or a delete: one folder in it that cannot be listed, and nothing is touched (sweep337 shell.COPY.* and
 * shell.DELETE.subfolder_not_listable, .subfolder_no_access; sweep350 op.*: an empty one too, and a move to another drive; a move on one drive goes through). u: the host path; deep: its folders too */
static DWORD scan_tree(op_state &o, const std::string &u, bool deep)
{
    DWORD granted, e = tt_file_xattr_access_check(u.c_str(), true, 1 /* FILE_LIST_DIRECTORY */, &granted);
    std::vector<std::string> sub;
    if (!e) {
        DIR *d = opendir(u.c_str());
        while (dirent *x = d ? tt_readdir(d) : nullptr) {
            struct stat st;
            if (!deep || !strcmp(x->d_name, ".") || !strcmp(x->d_name, "..")) continue;
            if (x->d_type == DT_DIR || (x->d_type == DT_UNKNOWN && !fstatat(dirfd(d), x->d_name, &st, AT_SYMLINK_NOFOLLOW) && S_ISDIR(st.st_mode))) sub.push_back(u + "/" + x->d_name);
        }
        e = errno == ENOENT ? 0 : tt_errno_to_win(errno);   /* gone meanwhile: the walk will see */
        if (d) closedir(d);
    }
    struct stat us;
    if (e == ERROR_ACCESS_DENIED && o.skip && !stat(u.c_str(), &us)) { o.denied.push_back({us.st_dev, us.st_ino}); o.aborted = true; return 0; }
    if (e) {
        char *w = tt_unix_to_win(u.c_str());
        WCHAR *p = w ? tt_u2w(w, -1) : nullptr;
        e = list_error(o, p ? ws((const char16_t *)p) : ws(), e);
        free(w); free(p);
        return e;
    }
    for (const std::string &s : sub) if ((e = scan_tree(o, s, true))) return e;
    return 0;
}
/* a move of the folder src to d (perhaps not there yet) is a copy to another file system */
static bool other_drive(const ws &src, ws d)
{
    struct stat a, b;
    if (stat(ux(src).c_str(), &a)) return false;
    while (stat(ux(d).c_str(), &b)) { ws p = parent(d); if (p.empty() || p == d) return false; d = p; }
    return a.st_dev != b.st_dev;
}
/* follow: a link to a folder is walked too */
static DWORD scan_item(op_state &o, const item &it, bool follow, bool deep)
{
    if (!is_dir_attr(it.attr)) return 0;
    std::string u = ux(it.path);
    return dir_link(u) && !follow ? 0 : scan_tree(o, u, deep);
}

/* ---- delete */
static DWORD delete_item(op_state &o, const ws &p, DWORD a)
{
    std::string u = a == NO_ATTR || is_dir_attr(a) ? ux(p) : std::string();
    if (!u.empty() && dir_link(u)) {
        /* a link: the link only, by what it is now (RemoveDirectory for one to a folder or a Windows-made directory link,
         * DeleteFile for another dangling one: a walk may have moved its target away, e.g. a link to a sibling in a move
         * to another file system) */
        BOOL ok = is_dir_attr(attrs(p)) ? K().RemoveDirectoryW(W(p)) : K().DeleteFileW(W(p));
        return ok ? 0 : fail(o, p, last_error());
    }
    if (is_dir_attr(a)) {
        if (walk_refused(o, u)) return fail(o, p, ERROR_ACCESS_DENIED);
        const bool out = left_out(o, p);   /* goes if it is empty */
        if (!out) if (DWORD e = each_child(o, p, [&](const ws &c, DWORD ca) { return delete_item(o, c, ca); })) return e;
        if (a & FA_RO) K().SetFileAttributesW(W(p), a & ~FA_RO);
        tt_shortcuts_changed_unix(nullptr);
        if (K().RemoveDirectoryW(W(p))) return 0;
        const DWORD e = last_error();
        if (out && (a & FA_RO)) K().SetFileAttributesW(W(p), a);
        return out || (!o.denied.empty() && e == 145 /* ERROR_DIR_NOT_EMPTY: one of those is in it */) ? 0 : fail(o, p, e);
    }
    /* links unlink directly without clearing the target's read-only bit (review 590 L2, rev-601 L2-R:
     * live file symlinks do not set FA_REPARSE, so check lstat !S_ISLNK as move_item does) */
    if (K().DeleteFileW(W(p))) return 0;
    DWORD e = last_error();
    if (a != NO_ATTR && (a & FA_RO) && !(a & FA_REPARSE)) {
        std::string up = ux(p);
        struct stat pst;
        if (!up.empty() && !lstat(up.c_str(), &pst) && S_ISREG(pst.st_mode)) {
            K().SetFileAttributesW(W(p), a & ~FA_RO);
            if (K().DeleteFileW(W(p))) return 0;
            e = last_error();
            K().SetFileAttributesW(W(p), a);
        }
    }
    return fail(o, p, e);
}
/* TITANIA_TRASH=0 (the process environment or the host's): no Recycle Bin anywhere */
static bool trash_enabled()
{
    char *v = tt_env_get("TITANIA_TRASH");
    if (!v) if (const char *h = getenv("TITANIA_TRASH")) v = strdup(h);
    bool off = v && !strcmp(v, "0");
    free(v);
    return !off;
}
static std::string trash_dir()
{
    const char *x = getenv("XDG_DATA_HOME"), *h = getenv("HOME");
    if (x && *x == '/') return std::string(x) + "/Trash";
    if (h && *h == '/') return std::string(h) + "/.local/share/Trash";
    return "";
}
/* Iterative O_NOFOLLOW|O_DIRECTORY mkdir -p: never traverses symlinks, rejects '..' and EEXIST-on-file. */
static bool mkdirs_host(const std::string &p, mode_t m)
{
    if (p.empty() || p[0] != '/') return false;
    int cur;
    do { cur = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC); } while (cur < 0 && errno == EINTR);
    if (cur < 0) return false;
    size_t i = 0;
    while (i < p.size()) {
        while (i < p.size() && p[i] == '/') i++;
        if (i >= p.size()) break;
        size_t j = i;
        while (j < p.size() && p[j] != '/') j++;
        std::string comp(p, i, j - i);
        i = j;
        if (comp == ".") continue;
        if (comp == "..") { close(cur); return false; }
        int next;
        do { next = openat(cur, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next < 0 && errno == EINTR);
        if (next < 0 && errno == ENOENT) {
            if (mkdirat(cur, comp.c_str(), m) == 0 || errno == EEXIST) {
                do { next = openat(cur, comp.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); } while (next < 0 && errno == EINTR);
            }
        }
        if (next < 0) { close(cur); return false; }
        close(cur);
        cur = next;
    }
    close(cur);
    return true;
}
/* test hook (TITANIA_TEST_HOOKS=1, process variable TITANIA_TEST_TRASH_NOMODES=1): trash folders behave as on a file
 * system without POSIX modes (every folder reads 0777, chmod changes nothing) */
static bool test_no_modes()
{
    const char *h = getenv("TITANIA_TEST_HOOKS");
    if (!h || h[0] != '1') return false;
    char *v = tt_env_get("TITANIA_TEST_TRASH_NOMODES");
    bool r = v && !strcmp(v, "1");
    free(v);
    return r;
}
/* t is on a file system without POSIX modes or owners (vfat, exFAT, NTFS: one owner and mode for the whole mount,
 * umask=000 in the usual fstab line for a library shared with Windows); a FUSE one (ntfs-3g, fuseblk) only if a
 * chmod just did nothing (chmod_ignored) */
static bool fs_without_modes(const std::string &t, bool chmod_ignored)
{
    struct statfs sf;
    if (statfs(t.c_str(), &sf)) return false;
    switch ((unsigned long)sf.f_type) {
    case 0x4d44:       /* MSDOS_SUPER_MAGIC */
    case 0x2011bab0:   /* EXFAT_SUPER_MAGIC */
    case 0x7366746e:   /* NTFS3 */
    case 0x5346544e:   /* NTFS_SB_MAGIC */
        return true;
    case 0x65735546:   /* FUSE_SUPER_MAGIC */
        return chmod_ignored;
    }
    return false;
}
/* a trash folder of ours: a real folder (no link) we own, with files/ and info/ (ours too) made in it; private_only:
 * not group/world-writable (a loose one of ours is chmod'ed 0700). On a file system without modes or owners only
 * "a real folder" counts (review 227 M5: else every ALLOWUNDO on an NTFS library mounted 0777 was a permanent
 * delete); another user's or a writable folder on a file system with them is never used. make false: only looked at */
static bool own_trash(const std::string &t, bool private_only, bool make = true)
{
    struct stat st, f, i;
    if (lstat(t.c_str(), &st) || !S_ISDIR(st.st_mode)) return false;
    bool hook = test_no_modes(), mine = st.st_uid == getuid();
    if (hook) st.st_mode |= 0777;
    bool loose = private_only && (st.st_mode & 022);
    if (loose && mine && !hook && make) {
        if (chmod(t.c_str(), 0700) || lstat(t.c_str(), &st) || !S_ISDIR(st.st_mode)) return false;
        loose = st.st_mode & 022;   /* still: the file system ignored the chmod */
    }
    bool nomodes = hook || ((loose || !mine) && fs_without_modes(t, mine && loose));
    if ((!mine || loose) && !nomodes) return false;
    if (make) { mkdir((t + "/files").c_str(), 0700); mkdir((t + "/info").c_str(), 0700); }
    return !lstat((t + "/files").c_str(), &f) && S_ISDIR(f.st_mode) && (nomodes || f.st_uid == getuid())
        && !lstat((t + "/info").c_str(), &i) && S_ISDIR(i.st_mode) && (nomodes || i.st_uid == getuid());
}
/* folder d (links followed) and the item at r (not followed) are on the same mount and file system */
static bool same_mount(const std::string &d, const std::string &r)
{
    struct statx a, b;
    if (statx(AT_FDCWD, d.c_str(), 0, STATX_MNT_ID, &a) || statx(AT_FDCWD, r.c_str(), AT_SYMLINK_NOFOLLOW, STATX_MNT_ID, &b)) return false;
    if (a.stx_dev_major != b.stx_dev_major || a.stx_dev_minor != b.stx_dev_minor) return false;
    return !(a.stx_mask & b.stx_mask & STATX_MNT_ID) || a.stx_mnt_id == b.stx_mnt_id;
}
/* the trash for the item at real host path r (XDG trash spec 1.0): the home trash if it is on r's file system, else
 * that file system's $topdir/.Trash/$uid (.Trash a sticky folder, no link) or $topdir/.Trash-$uid; topdir: "" for
 * the home trash (Path= absolute), else the top (Path= relative to it). "": no usable trash. */
static std::string disk_trash(const std::string &r, std::string &topdir, bool make);
static std::string trash_for(const std::string &r, std::string &topdir)
{
    struct stat ts;
    topdir.clear();
    std::string home = trash_dir();
    if (!home.empty()) {
        /* only for an item on the home trash's mount (a rename to it works; review 227 L8: by mount, not device, so a
         * bind mount or a btrfs subvolume of the same file system gets its own); made only then (L9) */
        std::string e = home;
        while (stat(e.c_str(), &ts)) { size_t k = e.rfind('/'); if (!k || k == std::string::npos) { e = "/"; break; } e.resize(k); }
        if (same_mount(e, r)) {
            struct stat hls;
            /* Preserve review 227 L9 (pre-existing symlinked home trash); otherwise create with O_NOFOLLOW + S_ISDIR. */
            bool ok = (!lstat(home.c_str(), &hls) && S_ISLNK(hls.st_mode)) || mkdirs_host(home, 0700);
            char *rh = ok ? realpath(home.c_str(), nullptr) : nullptr;   /* a home trash linked to another disk is followed (L9, as GIO) */
            std::string h = rh ? rh : "";
            free(rh);
            if (!h.empty() && same_mount(h, r) && own_trash(h, false)) return h;
        }
    }
    return disk_trash(r, topdir, true);
}
/* the second part of trash_for; make: a folder that is not there is made */
static std::string disk_trash(const std::string &r, std::string &topdir, bool make)
{
    struct stat is;
    if (lstat(r.c_str(), &is)) return "";
    /* the top of r's file system: up while the device stays and no mount point is passed */
    size_t sl = r.rfind('/');
    std::string top = sl ? r.substr(0, sl) : "/";
    struct stat ps;
    if (stat(top.c_str(), &ps) || ps.st_dev != is.st_dev) return "";
    while (top != "/" && !mount_root(top)) {
        size_t k = top.rfind('/');
        std::string up = k ? top.substr(0, k) : "/";
        if (stat(up.c_str(), &ps) || ps.st_dev != is.st_dev) break;
        top = up;
    }
    std::string base = top == "/" ? "" : top, uid = std::to_string(getuid());
    struct stat st;
    std::string shared = base + "/.Trash";
    if (!lstat(shared.c_str(), &st) && S_ISDIR(st.st_mode) && (st.st_mode & S_ISVTX)) {
        if (make) mkdir((shared + "/" + uid).c_str(), 0700);
        if (own_trash(shared + "/" + uid, false, make)) { topdir = top; return shared + "/" + uid; }
    }
    std::string mine = base + "/.Trash-" + uid;
    if (make) mkdir(mine.c_str(), 0700);
    if (own_trash(mine, true, make)) { topdir = top; return mine; }
    return "";
}
/* to the trash (files/<name> + info/<name>.trashinfo): 0 done, -1 no bin for it, else the error */
static DWORD trash_item(op_state &o, const ws &p)
{
    std::string up = ux(p);
    if (!trash_enabled() || up.empty() || up[0] != '/') return (DWORD)-1;
    std::string r = canon(up, true), top, t = trash_for(r, top);
    if (t.empty()) { tt_log("SHFileOperation: no usable trash for %s: deleted permanently\n", r.c_str()); return (DWORD)-1; }
    size_t sl = r.rfind('/');
    std::string base = r.substr(sl + 1), stem = base, ext, name, info;
    struct stat st;
    size_t dot = !lstat(r.c_str(), &st) && !S_ISDIR(st.st_mode) ? base.rfind('.') : std::string::npos;
    if (dot != std::string::npos && dot > 0) { stem = base.substr(0, dot); ext = base.substr(dot); }
    int fd = -1;
    for (unsigned n = 1; n < 100000 && fd < 0; n++) {
        name = n == 1 ? base : stem + "." + std::to_string(n) + ext;   /* "x.2.txt": the extension stays (GIO's names) */
        info = t + "/info/" + name + ".trashinfo";
        if (!lstat((t + "/files/" + name).c_str(), &st)) continue;
        do { fd = open(info.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
        if (fd < 0 && errno != EEXIST) { tt_log("SHFileOperation: trash %s: %s\n", t.c_str(), strerror(errno)); return (DWORD)-1; }
    }
    if (fd < 0) return (DWORD)-1;
    std::string body = "[Trash Info]\nPath=", path = top.empty() ? r : r.substr(top == "/" ? 1 : top.size() + 1);
    body += tt_pct_encode_pred(path, [](char ch) {
        unsigned char uc = (unsigned char)ch;
        return !tt_pct_is_unreserved(uc) && uc != '/';
    });
    time_t now = time(nullptr); struct tm tm; localtime_r(&now, &tm);
    char date[64]; strftime(date, sizeof date, "%Y-%m-%dT%H:%M:%S", &tm);
    body += "\nDeletionDate="; body += date; body += "\n";
    size_t off = 0;
    while (off < body.size()) {
        ssize_t w = write(fd, body.data() + off, body.size() - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
    bool ok = off == body.size();
    close(fd);
    char *wt = ok ? tt_unix_to_win((t + "/files/" + name).c_str()) : nullptr;
    WCHAR *w = wt ? tt_u2w(("\\\\?\\" + std::string(wt)).c_str(), -1) : nullptr;   /* (the name may end in a dot) */
    free(wt);
    DWORD e = (DWORD)-1;
    if (w) {
        bool dir = is_dir_attr(attrs(p));
        e = K().MoveFileExW(W(p), w, 0) ? 0 : last_error();
        if (!e && dir) tt_shortcuts_changed_unix(nullptr);
        free(w);
    }
    if (e) unlink(info.c_str());
    if (e == 17 /* ERROR_NOT_SAME_DEVICE: another mount of the file system */) { tt_log("SHFileOperation: %s: not on the trash's mount: deleted permanently\n", r.c_str()); return (DWORD)-1; }
    return e ? fail(o, p, e) : 0;
}

/* ---- copy */
static std::string lexical(const std::string &p)
{
    std::vector<std::string> parts;
    for (size_t i = 0; i <= p.size();) {
        size_t j = p.find('/', i); if (j == std::string::npos) j = p.size();
        std::string c = p.substr(i, j - i);
        if (c == "..") { if (!parts.empty()) parts.pop_back(); }
        else if (!c.empty() && c != ".") parts.push_back(c);
        i = j + 1;
    }
    std::string r;
    for (auto &c : parts) r += "/" + c;
    return r.empty() ? "/" : r;
}
static bool under(const std::string &p, const std::string &root)
{ return p.size() >= root.size() && !p.compare(0, root.size(), root) && (p.size() == root.size() || p[root.size()] == '/' || root == "/"); }
/* the text of the copy at ut of link us (text t) so it leads to the same target (review 227 M3): an absolute one as
 * it is; a relative one if the link stays in its folder, or the walk stays inside the copied tree (it leads to the
 * copy's item, as cp -a); else the target's absolute real path */
static std::string link_text(const op_state &o, const std::string &us, const std::string &ut, const std::string &t)
{
    if (t.empty() || t[0] == '/') return t;
    size_t a = us.rfind('/'), b = ut.rfind('/');
    std::string sd = a ? us.substr(0, a) : "/", td = b ? ut.substr(0, b) : "/";
    if (same_file(sd, td)) return t;
    const std::string &root = o.src_root;
    if (!root.empty() && root != us && under(sd, root)) {
        int depth = 0;
        for (size_t i = root.size(); i < sd.size(); i++) if (sd[i] == '/') depth++;
        bool inside = true;
        for (size_t i = 0; i <= t.size() && inside;) {
            size_t j = t.find('/', i); if (j == std::string::npos) j = t.size();
            std::string c = t.substr(i, j - i);
            if (c == "..") inside = --depth >= 0;
            else if (!c.empty() && c != ".") depth++;
            i = j + 1;
        }
        if (inside) {
            char *rt = realpath(us.c_str(), nullptr), *rr = realpath(root.c_str(), nullptr);
            bool ok = !rt || (rr && under(rt, rr));   /* no link inside the tree leads the walk out of it */
            free(rt); free(rr);
            if (ok) return t;
        }
    }
    if (char *rp = realpath(us.c_str(), nullptr)) { std::string r = rp; free(rp); return r; }
    return lexical(canon(sd, false) + "/" + t);   /* dangling: where it would lead */
}
static DWORD copy_item(op_state &o, const ws &src, DWORD a, ws target, bool top, bool follow_link);
/* replace: the collision was settled already (a move to another file system) */
static DWORD copy_link(op_state &o, const ws &src, ws target, bool replace)
{
    std::string us = ux(src);
    std::string link_buf;
    {
        char sbuf[512];
        ssize_t n = readlink(us.c_str(), sbuf, sizeof sbuf);
        if (n < 0) return fail(o, src, tt_errno_to_win(errno));
        if ((size_t)n < sizeof sbuf) {
            link_buf.assign(sbuf, (size_t)n);
        } else {
            for (size_t cap = 1024; ; ) {
                char *dyn = (char *)malloc(cap);
                if (!dyn) return fail(o, src, ERROR_NOT_ENOUGH_MEMORY);
                n = readlink(us.c_str(), dyn, cap);
                if (n < 0) { int e = errno; free(dyn); return fail(o, src, tt_errno_to_win(e)); }
                if ((size_t)n < cap) { link_buf.assign(dyn, (size_t)n); free(dyn); break; }
                free(dyn);
                if (cap > SIZE_MAX / 2) return fail(o, src, ERROR_NOT_ENOUGH_MEMORY);
                cap *= 2;
            }
        }
    }
    std::string ut = ux(target);
    struct stat st;
    if (!lstat(ut.c_str(), &st)) {
        if (!replace) {
            int c = collide(o, src, target, false, false);
            if (c) return c == 1 ? 0 : ERR_CANCELLED;
            ut = ux(target);
        }
        if (!lstat(ut.c_str(), &st)) {
            if (S_ISDIR(st.st_mode)) return fail(o, target, DE_FILEDESTISFLD);
            if (!S_ISLNK(st.st_mode) && !replace) return fail(o, target, ERROR_ALREADY_EXISTS);
            if (unlink(ut.c_str())) return fail(o, target, tt_errno_to_win(errno));
            tt_link_mark_drop(ut.c_str(), &st);   /* a replaced link's mark goes with it */
        }
    }
    if (symlink(link_text(o, us, ut, link_buf).c_str(), ut.c_str())) return fail(o, target, tt_errno_to_win(errno));
    tt_link_mark_copy(us.c_str(), nullptr, ut.c_str(), false);   /* a Windows-made link's copy is one too */
    return 0;
}
static DWORD copy_dir(op_state &o, const ws &src, DWORD a, ws target, bool top)
{
    if (left_out(o, src)) return 0;
    DWORD ta = attrs(target);
    if (ta != NO_ATTR && !(ta & FA_DIR)) return fail(o, target, DE_FLDDESTISFILE);
    if (ta != NO_ATTR && top && (o.f & FOF_RENAMEONCOLLISION)) { collide(o, src, target, false, true); ta = NO_ATTR; }
    if (ta == NO_ATTR && !K().CreateDirectoryW(W(target), nullptr)) return fail(o, target, last_error());
    tt_shortcuts_changed_unix(nullptr);
    struct stat st;
    if (top && !stat(ux(target).c_str(), &st)) { o.top_dev = st.st_dev; o.top_ino = st.st_ino; }
    DWORD e = each_child(o, src, [&](const ws &c, DWORD ca) -> DWORD {
        if (is_dir_attr(ca) && !(ca & FA_REPARSE) && (o.f & FOF_NORECURSION)) return 0;
        struct stat cs;
        if (o.top_ino && is_dir_attr(ca) && !lstat(ux(c).c_str(), &cs) && cs.st_dev == o.top_dev && cs.st_ino == o.top_ino) return 0;
        return copy_item(o, c, ca, join(target, leaf(c)), false, false);
    });
    if (ta == NO_ATTR) K().SetFileAttributesW(W(target), a & 0x27 /* RO HIDDEN SYSTEM ARCHIVE */);
    return e;
}
static DWORD copy_file(op_state &o, const ws &src, ws target)
{
    DWORD ta = attrs(target);
    if (ta != NO_ATTR || dir_link(ux(target))) {
        if (is_dir_attr(ta)) return fail(o, target, DE_FILEDESTISFLD);
        int c = collide(o, src, target, false, false);
        if (c) return c == 1 ? 0 : ERR_CANCELLED;
        /* a link there (dangling or to a file) is replaced, never written through: it may lead anywhere on the host,
         * e.g. a runner's d3d11.dll other prefixes share (review 227 L1) */
        std::string ut = ux(target);
        struct stat st;
        if (!ut.empty() && !lstat(ut.c_str(), &st)) {
            if (S_ISLNK(st.st_mode)) {
                if (unlink(ut.c_str())) return fail(o, target, tt_errno_to_win(errno));
                tt_link_mark_drop(ut.c_str(), &st);   /* a replaced link's mark goes with it */
            } else if (S_ISREG(st.st_mode) && (ta = attrs(target)) != NO_ATTR && (ta & FA_RO)) {
                K().SetFileAttributesW(W(target), ta & ~FA_RO);
            }
        }
    }
    if (tt_copy_file_over(W(src), W(target), FALSE)) return 0;
    return fail(o, src, last_error());
}
static DWORD copy_item(op_state &o, const ws &src, DWORD a, ws target, bool top, bool follow_link)
{
    bool link = dir_link(ux(src));
    if (link && !follow_link) return copy_link(o, src, target, false);
    if (is_dir_attr(a)) return copy_dir(o, src, a, target, top);
    return copy_file(o, src, target);
}

/* ---- move */
static DWORD move_item(op_state &o, const ws &src, DWORD a, ws target, bool top);
/* src's items into the folder target, one by one, then src itself (kept when the user skipped some) */
static DWORD move_children(op_state &o, const ws &src, DWORD a, const ws &target)
{
    if (walk_refused(o, ux(src))) return fail(o, src, ERROR_ACCESS_DENIED);
    DWORD e = each_child(o, src, [&](const ws &c, DWORD ca) { return move_item(o, c, ca, join(target, leaf(c)), false); });
    if (e == DE_ACCESSDENIEDSRC) {
        if (a & FA_RO) K().SetFileAttributesW(W(src), a & ~FA_RO);
        if (K().RemoveDirectoryW(W(src))) { o.failed.clear(); return 0; }   /* it was empty: nothing stayed behind */
        if (a & FA_RO) K().SetFileAttributesW(W(src), a);
    }
    if (e) return e;
    if (a & FA_RO) K().SetFileAttributesW(W(src), a & ~FA_RO);
    tt_shortcuts_changed_unix(nullptr);
    if (K().RemoveDirectoryW(W(src))) return 0;
    e = last_error();
    return o.aborted && e == 145 /* ERROR_DIR_NOT_EMPTY: the user skipped some */ ? 0 : fail(o, src, e);
}
static DWORD move_item(op_state &o, const ws &src, DWORD a, ws target, bool top)
{
    bool link = dir_link(ux(src)), dir = is_dir_attr(a) && !link;
    if (dir && left_out(o, src)) return 0;
    DWORD ta = attrs(target);
    bool texists = ta != NO_ATTR || dir_link(ux(target));
    if (texists) {
        if (dir && !is_dir_attr(ta)) return fail(o, target, DE_FLDDESTISFILE);
        if (!dir && is_dir_attr(ta)) return fail(o, target, DE_FILEDESTISFLD);
        if (dir && !(top && (o.f & FOF_RENAMEONCOLLISION))) return move_children(o, src, a, target);   /* merge into the existing folder */
        int c = collide(o, src, target, false, dir);
        if (c) return c == 1 ? 0 : ERR_CANCELLED;
        ta = attrs(target);
        std::string ut = ux(target);
        struct stat tst;
        if (ta == NO_ATTR && dir_link(ut) && !lstat(ut.c_str(), &tst) && !unlink(ut.c_str()))   /* a dangling link: the rename would not replace it (L7) */
            tt_link_mark_drop(ut.c_str(), &tst);
        if (ta != NO_ATTR && !(ta & FA_DIR) && (ta & FA_RO) && !ut.empty() && !lstat(ut.c_str(), &tst) && S_ISREG(tst.st_mode))
            K().SetFileAttributesW(W(target), ta & ~FA_RO);
    }
    if (dir || link) tt_shortcuts_changed_unix(nullptr);
    if (K().MoveFileExW(W(src), W(target), (dir || link ? 0 : 2 /* COPY_ALLOWED */) | (attrs(target) != NO_ATTR ? 1 /* REPLACE_EXISTING */ : 0))) {
        if (o.f & FOF_NOCOPYSECURITYATTRIBS) strip_sd(ux(target));
        return 0;
    }
    DWORD e = last_error();
    if (e != 17 /* ERROR_NOT_SAME_DEVICE: a folder or a link to another file system */ || !(dir || link)) return fail(o, src, e);
    /* the link is made there, then the source link goes */
    if (link) return (e = copy_link(o, src, target, true)) ? e : delete_item(o, src, a);
    /* a folder is made there and its items moved one by one (review 227 H2: FOF_NORECURSION is no move flag, and
     * nothing that was not moved is deleted: each file goes only once its copy is complete, a skipped one stays) */
    bool made = !is_dir_attr(attrs(target));
    if (made && !K().CreateDirectoryW(W(target), nullptr)) return fail(o, target, last_error());
    e = move_children(o, src, a, target);
    if (made) K().SetFileAttributesW(W(target), a & 0x27 /* RO HIDDEN SYSTEM ARCHIVE */);
    return e;
}

/* ---- the operation */
static DWORD expand(op_state &o, const ws &entry, UINT func, std::vector<item> &out)
{
    ws p = full(entry);
    if (p.size() >= MAX_PATH) return DE_INVALIDFILES;
    if (drive_root(p)) return DE_ROOTDIR;
    if (verbatim_changes(entry)) return DE_INVALIDFILES;
    struct stat st;
    std::string lit = ux(p);
    if (!has_wild(p) || (!lit.empty() && !lstat(lit.c_str(), &st))) {   /* a host name may contain * and ?: what exists is no pattern */
        DWORD a = attrs(p);
        if (a == NO_ATTR && !dir_link(ux(p))) return attrs(parent(p)) == NO_ATTR ? DE_INVALIDFILES : ERROR_FILE_NOT_FOUND;
        if (func != FO_COPY) {
            std::string u = ux(p);
            if (host_protected(o, u)) return ERROR_ACCESS_DENIED;
            if (mount_root(u)) return DE_ROOTDIR;
        }
        out.push_back({p, a, false});
        return 0;
    }
    ws d = parent(p);
    if (func != FO_COPY) {   /* review 227 L13: never everything in $HOME or a folder that contains it ($HOME\*) */
        std::string u = ux(d);
        if (!u.empty() && !stat(u.c_str(), &st) && guarded(o, st)) return ERROR_ACCESS_DENIED;
        if (leaf(p).find_first_not_of(u"*?.") == ws::npos && tt_host_protected(W(d))) return ERROR_ACCESS_DENIED;   /* everything in it */
    }
    find_data fd;
    DWORD granted;
    if (func != FO_MOVE && tt_file_xattr_access_check(ux(d).c_str(), true, 1 /* FILE_LIST_DIRECTORY */, &granted)) return fail(o, d, ERROR_ACCESS_DENIED);
    HANDLE h = K().FindFirstFileW(W(p), &fd);
    DWORD end = last_error();
    if (h == INVALID_HANDLE_VALUE && end == ERROR_ACCESS_DENIED) return fail(o, d, end);   /* (5, not 78h: q1440.op.COPY.star.top_folder_denied_*) */
    if (h == INVALID_HANDLE_VALUE) return tt_find_broke_off(end) ? list_error(o, d, end) : 0;
    do {
        ws n((const char16_t *)fd.name);
        if (n == u"." || n == u"..") continue;
        if ((o.f & FOF_FILESONLY) && (fd.attr & FA_DIR)) continue;
        ws c = join(d, n);
        DWORD refused = no_windows_name(n) ? ERROR_INVALID_NAME_ : drive_root(c) ? DE_ROOTDIR : 0;
        if (!refused && func != FO_COPY) {
            std::string u = ux(c);
            refused = host_protected(o, u) ? ERROR_ACCESS_DENIED : mount_root(u) ? DE_ROOTDIR : 0;
        }
        if (refused) { K().FindClose(h); return refused; }
        out.push_back({c, fd.attr, true});
    } while (K().FindNextFileW(h, &fd));
    end = last_error();
    K().FindClose(h);
    return tt_find_broke_off(end) ? list_error(o, d, end) : 0;
}
static DWORD make_dirs(op_state &o, const ws &d, bool asked)
{
    if (d.empty() || is_dir_attr(attrs(d))) return 0;
    if (!asked && !(o.f & FOF_NOCONFIRMMKDIR)) {
        int r = ask(o, u"The folder \"" + d + u"\" does not exist. Create it?");
        if (r != ANS_YES) { o.aborted = true; return ERR_CANCELLED; }
    }
    ws p = parent(d);
    if (!p.empty() && p != d) if (DWORD e = make_dirs(o, p, true)) return e;
    if (K().CreateDirectoryW(W(d), nullptr) || tt_get_last_error() == ERROR_ALREADY_EXISTS) return 0;
    return fail(o, d, last_error());
}
static DWORD run_delete(op_state &o, const std::vector<std::vector<item>> &all)
{
    bool undo = o.f & FOF_ALLOWUNDO;   /* an item without a usable trash is asked about on its own */
    if (!undo && !all.empty()) {
        size_t n = 0; for (auto &v : all) n += v.size();
        ws first;
        for (auto &v : all) if (!v.empty()) { first = v[0].path; break; }
        if (n && ask(o, n == 1 ? u"Are you sure you want to permanently delete \"" + leaf(first) + u"\"?"
                                : S(u"Are you sure you want to permanently delete these items?")) != ANS_YES) { o.aborted = true; return ERR_CANCELLED; }
    }
    if (!undo) for (auto &v : all) for (const item &it : v) if (DWORD e = scan_item(o, it, false, true)) return e;
    for (auto &v : all) for (const item &it : v) {
        DWORD a = attrs(it.path);
        if (a == NO_ATTR && !dir_link(ux(it.path))) return fail(o, it.path, DE_INVALIDFILES);
        if (undo) {
            DWORD e = trash_item(o, it.path);
            if (!e) continue;
            if (e != (DWORD)-1) return e;
            if ((o.f & FOF_WANTNUKEWARNING) || !(o.f & FOF_NOCONFIRMATION)) {
                int r = confirm_box(o, u"\"" + leaf(it.path) + u"\" cannot be moved to the Recycle Bin. Delete it permanently?");
                if (r == 7 /* IDNO */) { o.aborted = true; continue; }
                if (r != 6 /* IDYES */) { o.aborted = true; return ERR_CANCELLED; }
            }
            if ((e = scan_item(o, it, false, true))) return e;
        }
        if (DWORD e = delete_item(o, it.path, a)) return e;
    }
    return 0;
}
static DWORD run_rename(op_state &o, const std::vector<ws> &from, const std::vector<ws> &to)
{
    if (from.size() != 1 || has_wild(from[0])) return DE_MANYSRC1DEST;
    std::vector<item> v;
    if (DWORD e = expand(o, from[0], FO_RENAME, v)) return e;
    if (to.empty()) return DE_DIFFDIR;
    if (has_wild(to[0]) || verbatim_changes(to[0])) return ERROR_INVALID_NAME_;
    const item &it = v[0];
    ws target = full(to[0]);
    if (drive_root(target)) return DE_ROOTDIR;
    std::string ps = ux(parent(it.path)), pt = ux(parent(target));
    if (ps.empty() || !same_file(ps, pt)) return DE_DIFFDIR;
    DWORD ta = attrs(target);
    bool dir = is_dir_attr(it.attr) && !dir_link(ux(it.path));
    if (ta != NO_ATTR && !same_file(ux(it.path), ux(target))) {
        if (!dir && (ta & FA_DIR)) return DE_FILEDESTISFLD;
        if (dir && !(ta & FA_DIR)) return DE_FLDDESTISFILE;
    } else if (ta != NO_ATTR) {   /* the same entry: a change of case */
        return K().MoveFileExW(W(it.path), W(target), 0) ? 0 : fail(o, it.path, last_error());
    }
    return move_item(o, it.path, it.attr, target, true);
}
/* bad_source: a source name is MAX_PATH or longer, or one of several is missing; Windows makes the target folder first,
 * then fails before copying */
static DWORD run_copy_move(op_state &o, UINT func, const std::vector<ws> &from, const std::vector<ws> &to, const std::vector<std::vector<item>> &all,
                           bool bad_source)
{
    size_t n = from.size(), m = to.size();
    bool multi = o.req->fFlags & FOF_MULTIDESTFILES;
    bool pairwise = multi && n == m, spread = multi && n > 1 && n != m;
    ws cwd = full(u".");
    auto dest = [&](size_t i) -> ws { size_t k = pairwise || spread ? i : 0; return k < m ? full(to[k]) : cwd; };
    /* the targets that are used: no wildcards; exact pairs no longer than MAX_PATH */
    for (size_t i = 0; i < n; i++) {
        if (!(pairwise || spread) && i) break;
        size_t k = pairwise || spread ? i : 0;
        if (k >= m) continue;
        if (has_wild(to[k]) || verbatim_changes(to[k])) return ERROR_INVALID_NAME_;
        if (pairwise && full(to[k]).size() >= MAX_PATH) return ERROR_ACCESS_DENIED;
    }
    if (func == FO_COPY && !bad_source) for (auto &v : all) for (const item &it : v)
        if (DWORD e = scan_item(o, it, !it.wild && !(o.f & FOF_NORECURSEREPARSE), !(o.f & FOF_NORECURSION))) return e;
    if (func == FO_MOVE && !bad_source) for (size_t i = 0; i < n; i++) for (const item &it : all[i])
        if (is_dir_attr(it.attr) && other_drive(it.path, dest(i))) if (DWORD e = scan_item(o, it, false, true)) return e;
    for (size_t i = 0; i < n; i++) {
        const std::vector<item> &v = all[i];
        if (v.empty() && !bad_source) continue;
        ws d = dest(i);
        bool wild = !v.empty() && v[0].wild;
        DWORD da = attrs(d);
        bool into = wild || spread || (!pairwise && (n > 1 || is_dir_attr(da)));
        if (into) {
            if (da != NO_ATTR && !(da & FA_DIR)) return fail(o, d, DE_INVALIDFILES);
            if (DWORD e = make_dirs(o, d, false)) return e;
        }
        if (bad_source) return DE_INVALIDFILES;
        for (const item &it : v) {
            ws target = into ? join(d, leaf(it.path)) : d;
            DWORD a = attrs(it.path);
            std::string us = ux(it.path);
            if (a == NO_ATTR && !dir_link(us)) return fail(o, it.path, DE_INVALIDFILES);
            bool link = dir_link(us), follow = func == FO_COPY && link && !it.wild && !(o.f & FOF_NORECURSEREPARSE);
            bool dir = is_dir_attr(a) && (!link || follow);
            std::string ut = ux(target), rs = canon(us, !follow), rt = canon(ut, false);
            bool copy_of = false;
            if (dir && rt.size() > rs.size() && !rt.compare(0, rs.size(), rs) && rt[rs.size()] == '/') return fail(o, it.path, DE_DESTSUBTREE);
            if (same_file(us, ut)) {
                if (func == FO_COPY && (o.f & FOF_RENAMEONCOLLISION)) copy_of = true;
                else if (func == FO_MOVE && leaf(it.path) != leaf(target)) {   /* only the case changes */
                    if (!K().MoveFileExW(W(it.path), W(target), 0)) return fail(o, it.path, last_error());
                    continue;
                } else return fail(o, it.path, dir ? DE_DESTSAMETREE : DE_SAMEFILE);
            }
            if (copy_of) { ws t2 = unique_name(target, true, dir); o.maps.push_back({it.path, t2}); target = t2; }
            if (!into) { ws p = parent(target); if (DWORD e = make_dirs(o, p, true)) return e; }
            o.src_root = us;
            DWORD e = func == FO_COPY ? copy_item(o, it.path, a, target, true, follow)
                                      : move_item(o, it.path, a, target, true);
            if (e) return e;
        }
    }
    return 0;
}
/* hNameMappings: a DSA as Windows hands out ({ count, SHNAMEMAPPING *items, ... }), from LocalAlloc as comctl32's
 * (dpa.cpp): the header and one block of the items and their strings, so DSA_Destroy frees it as well (review 227 L5) */
struct mappings_hdr { UINT count; void *items; INT max, item_size, grow; };
static void *build_mappings(const std::vector<std::pair<ws, ws>> &maps, bool ansi)
{
    if (maps.empty()) return nullptr;
    struct mapping { void *old_path, *new_path; int cch_old, cch_new; };
    std::vector<std::string> conv;
    size_t bytes = maps.size() * sizeof(mapping);
    for (auto &p : maps) for (const ws *s : {&p.first, &p.second}) {
        if (ansi) { char *a = tt_w2acp(W(*s), -1); conv.push_back(a ? a : ""); free(a); bytes += conv.back().size() + 1; }
        else bytes += (s->size() + 1) * 2;
    }
    mappings_hdr *h = (mappings_hdr *)tt_LocalAlloc(0x40 /* LMEM_ZEROINIT */, sizeof(mappings_hdr));
    mapping *mp = h ? (mapping *)tt_LocalAlloc(0x40, bytes) : nullptr;
    if (!mp) { if (h) tt_LocalFree(h); return nullptr; }
    h->count = (UINT)maps.size(); h->items = mp; h->max = (INT)maps.size(); h->item_size = sizeof(mapping); h->grow = 1;
    char *s = (char *)(mp + maps.size());
    size_t ci = 0;
    for (size_t i = 0; i < maps.size(); i++) for (int k = 0; k < 2; k++) {
        const ws &w = k ? maps[i].second : maps[i].first;
        int cch;
        void *at = s;
        if (ansi) { const std::string &a = conv[ci++]; memcpy(s, a.c_str(), a.size() + 1); cch = (int)a.size(); s += a.size() + 1; }
        else { memcpy(s, w.c_str(), (w.size() + 1) * 2); cch = (int)w.size(); s += (w.size() + 1) * 2; }
        if (k) { mp[i].new_path = at; mp[i].cch_new = cch; } else { mp[i].old_path = at; mp[i].cch_old = cch; }
    }
    return h;
}
static int file_operation(SHFILEOPSTRUCTW_ *req, bool ansi, bool skip = false)
{
    SHFILEOPSTRUCTW_ snap{};
    if (!req || !tt_mem_writable_ms(req, sizeof(*req)) || !tt_peek_copy(&snap, req, sizeof snap) || !snap.pFrom)
        return ERROR_INVALID_PARAMETER;
    BOOL init_aborted = FALSE;
    if (!tt_poke_copy(&req->fAnyOperationsAborted, &init_aborted, sizeof init_aborted))
        return ERROR_INVALID_PARAMETER;
    UINT func = snap.wFunc;
    if (func < FO_MOVE || func > FO_RENAME) return ERROR_INVALID_PARAMETER;
    if (func != FO_DELETE && !snap.pTo) return ERROR_ACCESS_DENIED;
    std::vector<ws> from, to;
    if (!read_list_w(snap.pFrom, from) || (func != FO_DELETE && !read_list_w(snap.pTo, to))) return ERROR_INVALID_PARAMETER;
    op_state o;
    o.req = &snap; o.f = snap.fFlags; o.skip = skip;
    if (func != FO_COPY) o.guard = guard_ids();
    DWORD r = 0;
    if (func == FO_RENAME) r = run_rename(o, from, to);
    else {
        std::vector<std::vector<item>> all(from.size());
        DWORD bad_source = 0;
        for (size_t i = 0; i < from.size() && !r; i++) {
            r = expand(o, from[i], func, all[i]);
            if (func != FO_DELETE && ((r == DE_INVALIDFILES && full(from[i]).size() >= MAX_PATH) || (r == ERROR_FILE_NOT_FOUND && from.size() > 1))) {
                bad_source = r; r = 0; break;
            }
        }
        if (!r) r = func == FO_DELETE ? run_delete(o, all) : run_copy_move(o, func, from, to, all, bad_source != 0);
        if (bad_source == ERROR_FILE_NOT_FOUND && r != ERR_CANCELLED) r = bad_source;
    }
    if (r == ERR_CANCELLED) o.aborted = true;
    if (r && r != ERR_CANCELLED && !(o.f & FOF_NOERRORUI) && K().MessageBoxW) {
        char msg[64]; snprintf(msg, sizeof msg, " (error 0x%X).", (unsigned)r);
        ws m = u"Cannot complete the operation" + (o.failed.empty() ? ws() : u" on \"" + o.failed + u"\"");
        for (const char *c = msg; *c; c++) m += (char16_t)*c;
        K().MessageBoxW(snap.hwnd, W(m), (const WCHAR *)u"Error", 0x10 /* MB_ICONERROR */);
    }
    BOOL aborted_v = o.aborted ? TRUE : FALSE;
    void *maps_h = (o.f & FOF_WANTMAPPINGHANDLE) ? build_mappings(o.maps, ansi) : nullptr;
    if (tt_mem_writable_ms(&req->fAnyOperationsAborted, sizeof req->fAnyOperationsAborted))
        (void)tt_poke_copy(&req->fAnyOperationsAborted, &aborted_v, sizeof aborted_v);
    if (o.f & FOF_WANTMAPPINGHANDLE) {
        if (!tt_mem_writable_ms(&req->hNameMappings, sizeof req->hNameMappings) ||
            !tt_poke_copy(&req->hNameMappings, &maps_h, sizeof maps_h)) {
            if (maps_h) {
                tt_LocalFree(((mappings_hdr *)maps_h)->items);
                tt_LocalFree(maps_h);
            }
        }
    }
    tt_set_last_error(0);
    return (int)r;
}
} // namespace fileop
std::vector<tt_trash> tt_trash_places(const std::string &folder)
{
    using namespace fileop;
    std::vector<tt_trash> r;
    if (!trash_enabled()) return r;
    std::string top, home = trash_dir(), disk = disk_trash(folder + "/.", top, false);   /* (as for an item in it) */
    struct stat a, b;   /* a home trash that is a link to the other one: once, as the one that knows its top */
    if (!home.empty() && (disk.empty() || stat(home.c_str(), &a) || stat(disk.c_str(), &b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino)) r.push_back({ home, "" });
    if (!disk.empty()) r.push_back({ disk, top });
    return r;
}

int tt_file_operation_skip(void *op) { return fileop::file_operation((SHFILEOPSTRUCTW_ *)op, false, true); }   /* IFileOperation (p2_launcher_ui_classes.cpp) */
static WINAPI int tt_SHFileOperationW(SHFILEOPSTRUCTW_ *op) { return fileop::file_operation(op, false); }
static WINAPI int tt_SHFileOperationA(SHFILEOPSTRUCTW_ *op)
{
    SHFILEOPSTRUCTW_ w{};
    if (!op || !tt_mem_writable_ms(op, sizeof(*op)) || !tt_peek_copy(&w, op, sizeof w) || !w.pFrom)
        return ERROR_INVALID_PARAMETER;
    bool del = w.wFunc == FO_DELETE;
    WCHAR *f = nullptr, *t = nullptr;
    if (!fileop::read_list_a(w.pFrom, &f)) return ERROR_INVALID_PARAMETER;
    if (!del && w.pTo && !fileop::read_list_a(w.pTo, &t)) { free(f); return ERROR_INVALID_PARAMETER; }
    tt::UnwindUndo u_f(f, free);
    tt::UnwindUndo u_t(t, free);
    w.pFrom = f; w.pTo = t; w.hNameMappings = nullptr;
    int r = fileop::file_operation(&w, true);
    u_t.end();
    u_f.end();
    free(t); free(f);
    if (tt_mem_writable_ms(&op->fAnyOperationsAborted, sizeof op->fAnyOperationsAborted))
        (void)tt_poke_copy(&op->fAnyOperationsAborted, &w.fAnyOperationsAborted, sizeof w.fAnyOperationsAborted);
    if (w.fFlags & FOF_WANTMAPPINGHANDLE) {
        if (!tt_mem_writable_ms(&op->hNameMappings, sizeof op->hNameMappings) ||
            !tt_poke_copy(&op->hNameMappings, &w.hNameMappings, sizeof w.hNameMappings)) {
            if (w.hNameMappings) {
                tt_LocalFree(((fileop::mappings_hdr *)w.hNameMappings)->items);
                tt_LocalFree(w.hNameMappings);
            }
        }
    }
    return r;
}
static WINAPI void tt_SHFreeNameMappings(void *h)
{
    if (!h || !tt_mem_readable(h, sizeof(fileop::mappings_hdr))) return;
    tt_LocalFree(((fileop::mappings_hdr *)h)->items);
    tt_LocalFree(h);
}
/* SHBrowseForFolder: comdlg.cpp (the portal's folder picker) */

TT_EXPORTS("user32", installer_user,
    TT_X(CharPrevW),
    TT_X(GetDlgItem), TT_X(SendDlgItemMessageW), TT_X(SendDlgItemMessageA), TT_X(SetDlgItemTextW), TT_X(SetDlgItemTextA),
    TT_X(GetDlgItemTextW), TT_X(GetDlgItemTextA), TT_X(GetDlgItemInt), TT_X(SetDlgItemInt), TT_X(CheckDlgButton), TT_X(IsDlgButtonChecked))
TT_EXPORTS("kernel32", installer_k32, TT_X(GetDiskFreeSpaceW), TT_X(GetDiskFreeSpaceA))
TT_EXPORTS("shell32", installer_shell, TT_X(SHFileOperationW), TT_X(SHFileOperationA), { "SHFileOperation", (void *)tt_SHFileOperationA },
    TT_X(SHFreeNameMappings))
