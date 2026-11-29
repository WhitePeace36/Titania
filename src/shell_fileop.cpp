/*
 * Odds and ends installers need (NSIS, Inno, MSI front ends):
 *   user32: CharPrev(Ex), CharNextExA, MessageBoxIndirect, the dialog-item helpers (GetDlgItem,
 *           Get/SetDlgItemText/Int, SendDlgItemMessage, CheckDlgButton, IsDlgButtonChecked);
 *   kernel32: GetDiskFreeSpace;
 *   shell32: SHFileOperation (copy/move/delete/rename of double-NUL lists, recursive, wildcards in
 *            the last component), SHBrowseForFolder (no folder picker yet: the user "cancels").
 */
#include "titania.h"
#include "user.h"
#include <dirent.h>
#include <unistd.h>
#include <fnmatch.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <string>
#include <vector>

template <class F> static F api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

/* ------------------------------------------------------------------ CharPrev / CharNextEx */

static WINAPI LPWSTR tt_CharPrevW(LPCWSTR start, LPCWSTR cur)
{
    if (!start || !cur || cur <= start) return (LPWSTR)start;
    const WCHAR *p = cur - 1;
    if (p > start && p[0] >= 0xDC00 && p[0] <= 0xDFFF && p[-1] >= 0xD800 && p[-1] <= 0xDBFF) p--;   /* surrogate pair */
    return (LPWSTR)p;
}
/* the ANSI code page is UTF-8: step back over continuation bytes */
static WINAPI LPSTR tt_CharPrevA(LPCSTR start, LPCSTR cur)
{
    if (!start || !cur || cur <= start) return (LPSTR)start;
    const char *p = cur - 1;
    while (p > start && ((unsigned char)*p & 0xC0) == 0x80) p--;
    return (LPSTR)p;
}
static WINAPI LPSTR tt_CharPrevExA(WORD cp, LPCSTR start, LPCSTR cur, DWORD flags) { (void)cp; (void)flags; return tt_CharPrevA(start, cur); }
static WINAPI LPSTR tt_CharNextExA(WORD cp, LPCSTR s, DWORD flags)
{
    (void)cp; (void)flags;
    if (!s || !*s) return (LPSTR)s;
    const char *p = s + 1;
    while (*p && ((unsigned char)*p & 0xC0) == 0x80) p++;
    return (LPSTR)p;
}

/* ------------------------------------------------------------------ MessageBoxIndirect */

typedef struct { UINT cbSize; HWND hwndOwner; HINSTANCE hInstance; LPCWSTR lpszText, lpszCaption; DWORD dwStyle; LPCWSTR lpszIcon;
                 DWORD_PTR dwContextHelpId; void *lpfnMsgBoxCallback; DWORD dwLanguageId; } MSGBOXPARAMSW_;
static const WCHAR *res_string(HINSTANCE inst, LPCWSTR s, WCHAR *buf, int n)
{
    if ((uintptr_t)s >> 16 || !s) return s;
    typedef int (WINAPI *ls_t)(HINSTANCE, UINT, LPWSTR, int);
    buf[0] = 0;
    api<ls_t>("user32", "LoadStringW")(inst, (UINT)(uintptr_t)s, buf, n);
    return buf;
}
static WINAPI int tt_MessageBoxIndirectW(const MSGBOXPARAMSW_ *p)
{
    if (!p) return 0;
    WCHAR t[1024], c[256];
    typedef int (WINAPI *mb_t)(HWND, LPCWSTR, LPCWSTR, UINT);
    return api<mb_t>("user32", "MessageBoxW")(p->hwndOwner, res_string(p->hInstance, p->lpszText, t, 1024),
                                               res_string(p->hInstance, p->lpszCaption, c, 256), p->dwStyle & ~0x80u /* MB_USERICON */);
}
static WINAPI int tt_MessageBoxIndirectA(const MSGBOXPARAMSW_ *p)
{
    if (!p) return 0;
    MSGBOXPARAMSW_ w = *p;
    WCHAR *t = (uintptr_t)p->lpszText >> 16 ? tt_u2w((const char *)p->lpszText, -1) : NULL;
    WCHAR *c = (uintptr_t)p->lpszCaption >> 16 ? tt_u2w((const char *)p->lpszCaption, -1) : NULL;
    if (t) w.lpszText = t;
    if (c) w.lpszCaption = c;
    int r = tt_MessageBoxIndirectW(&w);
    free(t); free(c);
    return r;
}

/* ------------------------------------------------------------------ dialog items */

namespace { struct find_ctx { int id; HWND found; }; }
static WINAPI BOOL find_child(HWND h, LPARAM p)
{
    find_ctx *c = (find_ctx *)p;
    tt_window *w = tt_window_get(h);
    if (w && (int)w->id == c->id) { c->found = h; return FALSE; }
    return TRUE;
}
static WINAPI HWND tt_GetDlgItem(HWND dlg, int id)
{
    typedef BOOL (WINAPI *enum_t)(HWND, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    find_ctx c = { id, NULL };
    if (!tt_window_get(dlg)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    api<enum_t>("user32", "EnumChildWindows")(dlg, find_child, (LPARAM)&c);
    if (!c.found) tt_set_last_error(1421 /* ERROR_CONTROL_ID_NOT_FOUND */);
    return c.found;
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
    if (b && n > 0) b[0] = 0;
    HWND h = tt_GetDlgItem(dlg, id);
    return h ? (UINT)api<gwt_t>("user32", "GetWindowTextW")(h, b, n) : 0;
}
static WINAPI UINT tt_GetDlgItemTextA(HWND dlg, int id, LPSTR b, int n)
{
    typedef int (WINAPI *gwt_t)(HWND, LPSTR, int);
    if (b && n > 0) b[0] = 0;
    HWND h = tt_GetDlgItem(dlg, id);
    return h ? (UINT)api<gwt_t>("user32", "GetWindowTextA")(h, b, n) : 0;
}
static WINAPI UINT tt_GetDlgItemInt(HWND dlg, int id, BOOL *ok, BOOL sign)
{
    WCHAR b[64];
    if (ok) *ok = FALSE;
    if (!tt_GetDlgItemTextW(dlg, id, b, 64)) return 0;
    char a[64]; int i = 0; for (; b[i] && i < 63; i++) a[i] = (char)b[i]; a[i] = 0;
    char *e; long long v = sign ? strtoll(a, &e, 10) : (long long)strtoull(a, &e, 10);
    if (e == a || *e) return 0;
    if (ok) *ok = TRUE;
    return (UINT)v;
}
static WINAPI BOOL tt_SetDlgItemInt(HWND dlg, int id, UINT v, BOOL sign)
{
    WCHAR b[32]; char a[32];
    snprintf(a, sizeof a, sign ? "%d" : "%u", v);
    int i = 0; for (; a[i]; i++) b[i] = (WCHAR)a[i]; b[i] = 0;
    return tt_SetDlgItemTextW(dlg, id, b);
}
static WINAPI BOOL tt_CheckDlgButton(HWND dlg, int id, UINT check) { return tt_SendDlgItemMessageW(dlg, id, 0x00F1 /* BM_SETCHECK */, check, 0) == 0; }
static WINAPI UINT tt_IsDlgButtonChecked(HWND dlg, int id) { return (UINT)tt_SendDlgItemMessageW(dlg, id, 0x00F0 /* BM_GETCHECK */, 0, 0); }

/* ------------------------------------------------------------------ GetDiskFreeSpace */

static WINAPI BOOL tt_GetDiskFreeSpaceW(LPCWSTR root, DWORD *spc, DWORD *bps, DWORD *free_clusters, DWORD *total_clusters)
{
    tt::U8 r(root ? root : (LPCWSTR)u"C:\\");
    char *u = tt_win_to_unix(r.c_str());
    struct statvfs st;
    int rc = u ? statvfs(u, &st) : -1;
    free(u);
    if (rc) { tt_set_last_error(ERROR_PATH_NOT_FOUND); return FALSE; }
    /* 4 KiB clusters as NTFS; counts clamp at 32 bits like the original API */
    unsigned long long cluster = 4096, f = (unsigned long long)st.f_bavail * st.f_frsize / cluster, t = (unsigned long long)st.f_blocks * st.f_frsize / cluster;
    if (spc) *spc = 8;
    if (bps) *bps = 512;
    if (free_clusters) *free_clusters = f > 0xFFFFFFFFull ? 0xFFFFFFFFu : (DWORD)f;
    if (total_clusters) *total_clusters = t > 0xFFFFFFFFull ? 0xFFFFFFFFu : (DWORD)t;
    return TRUE;
}
static WINAPI BOOL tt_GetDiskFreeSpaceA(LPCSTR root, DWORD *a, DWORD *b, DWORD *c, DWORD *d)
{ WCHAR *w = root ? tt_u2w(root, -1) : NULL; BOOL r = tt_GetDiskFreeSpaceW(w, a, b, c, d); free(w); return r; }

/* ------------------------------------------------------------------ SHFileOperation */

typedef struct { HWND hwnd; UINT wFunc; LPCWSTR pFrom, pTo; WORD fFlags; BOOL fAnyOperationsAborted; void *hNameMappings; LPCWSTR lpszProgressTitle; } SHFILEOPSTRUCTW_;
#define FO_MOVE 1
#define FO_COPY 2
#define FO_DELETE 3
#define FO_RENAME 4
#define FOF_MULTIDESTFILES 0x0001
#define FOF_NOCONFIRMMKDIR 0x0200
static std::vector<std::string> split_list(const WCHAR *l)
{
    std::vector<std::string> r;
    if (!l) return r;
    for (const WCHAR *p = l; *p; p += tt_wcslen(p) + 1) { tt::U8 u(p); r.push_back(u.c_str()); }
    return r;
}
static std::string host(const std::string &win) { char *u = tt_win_to_unix(win.c_str()); std::string r = u ? u : ""; free(u); return r; }
/* expand a wildcard in the last component of a host path */
static std::vector<std::string> expand(const std::string &p)
{
    std::vector<std::string> r;
    size_t sl = p.rfind('/');
    std::string dir = sl == std::string::npos ? "." : p.substr(0, sl), pat = sl == std::string::npos ? p : p.substr(sl + 1);
    if (pat.find_first_of("*?") == std::string::npos) { r.push_back(p); return r; }
    if (pat == "*.*") pat = "*";
    if (DIR *d = opendir(dir.c_str())) {
        while (dirent *e = readdir(d)) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            if (!fnmatch(pat.c_str(), e->d_name, FNM_CASEFOLD)) r.push_back(dir + "/" + e->d_name);
        }
        closedir(d);
    }
    return r;
}
static bool remove_tree(const std::string &p)
{
    struct stat st;
    if (lstat(p.c_str(), &st)) return false;
    if (S_ISDIR(st.st_mode)) {
        if (DIR *d = opendir(p.c_str())) {
            while (dirent *e = readdir(d)) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) remove_tree(p + "/" + e->d_name);
            closedir(d);
        }
        return rmdir(p.c_str()) == 0;
    }
    if (unlink(p.c_str())) return false;
    tt_shortcuts_changed_unix(p.c_str());
    return true;
}
static bool copy_file(const std::string &a, const std::string &b)
{
    FILE *in = fopen(a.c_str(), "rb");
    if (!in) return false;
    FILE *out = fopen(b.c_str(), "wb");
    if (!out) { fclose(in); return false; }
    char buf[65536]; size_t n; bool ok = true;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) if (fwrite(buf, 1, n, out) != n) { ok = false; break; }
    fclose(in); ok = !fclose(out) && ok;
    struct stat st; if (!stat(a.c_str(), &st)) chmod(b.c_str(), st.st_mode & 0777);
    return ok;
}
static bool copy_tree(const std::string &a, const std::string &b)
{
    struct stat st;
    if (stat(a.c_str(), &st)) return false;
    if (!S_ISDIR(st.st_mode)) return copy_file(a, b);
    mkdir(b.c_str(), 0755);
    bool ok = true;
    if (DIR *d = opendir(a.c_str())) {
        while (dirent *e = readdir(d)) if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) ok = copy_tree(a + "/" + e->d_name, b + "/" + e->d_name) && ok;
        closedir(d);
    }
    return ok;
}
static void mkdirs_host(const std::string &p)
{
    std::string c = p;
    for (size_t i = 1; i < c.size(); i++) if (c[i] == '/') { c[i] = 0; mkdir(c.c_str(), 0755); c[i] = '/'; }
    mkdir(c.c_str(), 0755);
}
static bool is_dir(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISDIR(st.st_mode); }
static std::string base(const std::string &p) { size_t s = p.rfind('/'); return s == std::string::npos ? p : p.substr(s + 1); }
/* returns 0 or a DE_* / Win32 error, as Windows' SHFileOperation does */
static WINAPI int tt_SHFileOperationW(SHFILEOPSTRUCTW_ *op)
{
    if (!op) return ERROR_INVALID_PARAMETER;
    op->fAnyOperationsAborted = FALSE;
    std::vector<std::string> from = split_list(op->pFrom), to = split_list(op->pTo);
    if (from.empty()) return 0x7C /* DE_INVALIDFILES */;
    bool multi = op->fFlags & FOF_MULTIDESTFILES;
    int err = 0;
    for (size_t i = 0; i < from.size(); i++) {
        std::vector<std::string> srcs = expand(host(from[i]));
        if (srcs.empty() && op->wFunc != FO_DELETE) { err = 2 /* ERROR_FILE_NOT_FOUND */; continue; }
        std::string dst = to.empty() ? "" : host(multi && i < to.size() ? to[i] : to[0]);
        for (const std::string &src : srcs) {
            switch (op->wFunc) {
            case FO_DELETE: if (!remove_tree(src)) err = 2; break;
            case FO_RENAME: if (rename(src.c_str(), dst.c_str())) err = 0x71 /* DE_SAMEFILE */; else tt_shortcuts_changed_unix(is_dir(dst) ? nullptr : dst.c_str()); break;
            case FO_COPY: case FO_MOVE: {
                /* into an existing directory (or several sources, or a wildcard): keep the name */
                bool into = is_dir(dst) || srcs.size() > 1 || (from.size() > 1 && !multi);
                if (into) mkdirs_host(dst);
                else { size_t s = dst.rfind('/'); if (s != std::string::npos) mkdirs_host(dst.substr(0, s)); }
                std::string target = into ? dst + "/" + base(src) : dst;
                bool ok = op->wFunc == FO_MOVE ? (rename(src.c_str(), target.c_str()) == 0 || (copy_tree(src, target) && remove_tree(src)))
                                               : copy_tree(src, target);
                if (!ok) err = 0x75 /* DE_OPCANCELLED-like: could not copy */;
                else tt_shortcuts_changed_unix(is_dir(target) ? nullptr : target.c_str());   /* folders may hold shortcuts */
                break;
            }
            default: return ERROR_INVALID_PARAMETER;
            }
        }
    }
    return err;
}
static WINAPI int tt_SHFileOperationA(SHFILEOPSTRUCTW_ *op)
{
    if (!op) return ERROR_INVALID_PARAMETER;
    auto conv = [](const char *l) -> WCHAR * {   /* a double-NUL list */
        if (!l) return NULL;
        size_t n = 0; while (l[n] || l[n + 1]) n++;
        n += 2;
        WCHAR *w = (WCHAR *)calloc(n * 2 + 4, 1);
        size_t o = 0;
        for (const char *p = l; *p; p += strlen(p) + 1) { WCHAR *s = tt_u2w(p, -1); size_t k = tt_wcslen(s); memcpy(w + o, s, k * 2); o += k + 1; free(s); }
        return w;
    };
    SHFILEOPSTRUCTW_ w = *op;
    WCHAR *f = conv((const char *)op->pFrom), *t = conv((const char *)op->pTo);
    w.pFrom = f; w.pTo = t;
    int r = tt_SHFileOperationW(&w);
    op->fAnyOperationsAborted = w.fAnyOperationsAborted;
    free(f); free(t);
    return r;
}
/* SHBrowseForFolder: comdlg.cpp (the portal's folder picker) */

TT_EXPORTS("user32", installer_user,
    TT_X(CharPrevW), TT_X(CharPrevExA), TT_X(CharNextExA), TT_X(MessageBoxIndirectW), TT_X(MessageBoxIndirectA),
    TT_X(GetDlgItem), TT_X(SendDlgItemMessageW), TT_X(SendDlgItemMessageA), TT_X(SetDlgItemTextW), TT_X(SetDlgItemTextA),
    TT_X(GetDlgItemTextW), TT_X(GetDlgItemTextA), TT_X(GetDlgItemInt), TT_X(SetDlgItemInt), TT_X(CheckDlgButton), TT_X(IsDlgButtonChecked))
TT_EXPORTS("kernel32", installer_k32, TT_X(GetDiskFreeSpaceW), TT_X(GetDiskFreeSpaceA))
TT_EXPORTS("shell32", installer_shell, TT_X(SHFileOperationW), TT_X(SHFileOperationA))
