/*
 * Shell and COM pieces around the desktop: ShellExecute (documents and URLs open with the Linux
 * desktop's handler, xdg-open; programs start as Titania processes), drag and drop registration,
 * storage mediums, PROPVARIANT copies, agile references, and the parts of uxtheme, dwmapi,
 * imm32, oleacc and UI Automation that report "not available" the way Windows does when a
 * feature is switched off (no visual styles, no accessibility clients).
 */
#include "user.h"
#include "com.h"
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <wctype.h>
#include <string>
#include <vector>

extern char **environ;
template <class F> static F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }

#define E_NOTIMPL_ ((HRESULT)0x80004001)
#define E_INVALIDARG_ ((HRESULT)0x80070057)
#define E_HANDLE_ ((HRESULT)0x80070006)

/* ------------------------------------------------------------------ ShellExecute */

typedef struct {
    DWORD cbSize; ULONG fMask; HWND hwnd; LPCWSTR lpVerb, lpFile, lpParameters, lpDirectory; int nShow;
    HINSTANCE hInstApp; void *lpIDList; LPCWSTR lpClass; HANDLE hkeyClass; DWORD dwHotKey; HANDLE hIcon; HANDLE hProcess;
} SEIW;
TT_ASSERT64(sizeof(SEIW) == 112, "SHELLEXECUTEINFOW layout");
#define SEE_MASK_NOCLOSEPROCESS 0x40

static void *reap(void *p) { int st; waitpid((pid_t)(intptr_t)p, &st, 0); return nullptr; }
/* a host program, detached: the desktop's handler for documents and URLs. It (and the browser or
 * viewer it starts) outlives the program, so it gets its own session, /dev/null for stdin, stdout
 * and stderr and no other descriptor (bug: it inherited the program's terminal and pipes, so
 * `titania app.exe | tee log` lasted as long as the browser and its messages came after the
 * shell prompt). */
static bool xdg_open(const std::string &what)
{
    const char *argv[] = { "xdg-open", what.c_str(), nullptr };
    pid_t pid;
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, 1, 2);
    posix_spawn_file_actions_addclosefrom_np(&fa, 3);
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    sigset_t none, def; sigemptyset(&none); sigemptyset(&def); sigaddset(&def, SIGPIPE);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setsigdefault(&at, &def);   /* Titania ignores SIGPIPE; host programs expect the default */
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    int r = posix_spawnp(&pid, "xdg-open", &fa, &at, (char *const *)argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    TT_TRACE("ShellExecute: xdg-open %s: %s\n", what.c_str(), r ? strerror(r) : "started (own session, detached)");
    if (r) return false;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &a, reap, (void *)(intptr_t)pid);
    pthread_attr_destroy(&a);
    return true;
}
static bool ieq(const std::u16string &a, const char *b)
{
    size_t n = strlen(b);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++) if (towlower(a[i]) != (char16_t)tolower((unsigned char)b[i])) return false;
    return true;
}
static bool is_url(const std::u16string &f)
{
    size_t c = f.find(u':');
    if (c == std::u16string::npos || c < 2) return false;   /* "C:\..." is a path */
    for (size_t i = 0; i < c; i++) { char16_t ch = f[i]; if (!((ch >= u'a' && ch <= u'z') || (ch >= u'A' && ch <= u'Z') || (ch >= u'0' && ch <= u'9') || ch == u'+' || ch == u'-' || ch == u'.')) return false; }
    return true;
}
static int shell_execute(SEIW *e)
{
    if (!e->lpFile || !*e->lpFile) return 2;   /* SE_ERR_FNF */
    std::u16string verb = e->lpVerb ? (const char16_t *)e->lpVerb : u"", file = (const char16_t *)e->lpFile;
    if (!verb.empty() && !ieq(verb, "open") && !ieq(verb, "explore") && !ieq(verb, "runas") && !ieq(verb, "edit")) return 31;   /* SE_ERR_NOASSOC */
    tt::U8 f8(e->lpFile);
    if (is_url(file)) return xdg_open(f8.c_str()) ? 42 : 31;
    /* a path: programs run as Windows processes, everything else opens in the desktop's handler */
    std::u16string ext; size_t dot = file.rfind(u'.'), sl = file.find_last_of(u"\\/");
    if (dot != std::u16string::npos && (sl == std::u16string::npos || dot > sl)) ext = file.substr(dot);
    bool msi = ieq(ext, ".msi");
    if (ieq(ext, ".exe") || ieq(ext, ".com") || ieq(ext, ".bat") || ieq(ext, ".cmd") || msi) {
        /* a Windows Installer package opens in msiexec.exe /i (HKCR\Msi.Package\shell\Open) */
        std::u16string cmd = msi ? u"\"C:\\windows\\system32\\msiexec.exe\" /i \"" + file + u"\"" : u"\"" + file + u"\"";
        if (e->lpParameters && *e->lpParameters) cmd += u" " + std::u16string((const char16_t *)e->lpParameters);
        struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
        si.cb = sizeof si; si.flags = 1 /* STARTF_USESHOWWINDOW */; si.show = (WORD)e->nShow;
        struct { HANDLE p, t; DWORD pid, tid; } pi = {};
        typedef BOOL (WINAPI *cp_t)(LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, void *, void *);
        std::vector<WCHAR> buf(cmd.begin(), cmd.end()); buf.push_back(0);
        tt_spawn_elevate = ieq(verb, "runas");   /* UAC: the child runs elevated */
        BOOL ok = k32<cp_t>("CreateProcessW")(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, e->lpDirectory, &si, &pi);
        tt_spawn_elevate = false;
        if (!ok) return 2;
        k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(pi.t);
        if (e->fMask & SEE_MASK_NOCLOSEPROCESS) e->hProcess = pi.p; else k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(pi.p);
        return 42;
    }
    char *u = tt_win_to_unix(f8.c_str());
    if (!u) return 2;
    struct stat st;
    bool ok = !stat(u, &st) && xdg_open(u);
    int missing = stat(u, &st) ? 2 : 31;
    free(u);
    return ok ? 42 : missing;
}
static WINAPI BOOL tt_ShellExecuteExW(SEIW *e)
{
    if (!e || e->cbSize != sizeof(SEIW)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    e->hProcess = nullptr;
    int r = shell_execute(e);
    e->hInstApp = (HINSTANCE)(intptr_t)r;
    if (r <= 32) { tt_set_last_error(r == 2 ? 2 : 1155 /* ERROR_NO_ASSOCIATION */); return FALSE; }
    return TRUE;
}
static WINAPI HINSTANCE tt_ShellExecuteW(HWND h, LPCWSTR op, LPCWSTR file, LPCWSTR par, LPCWSTR dir, int show)
{
    SEIW e = {}; e.cbSize = sizeof e; e.hwnd = h; e.lpVerb = op; e.lpFile = file; e.lpParameters = par; e.lpDirectory = dir; e.nShow = show;
    return (HINSTANCE)(intptr_t)shell_execute(&e);
}
/* SHELLEXECUTEINFOA: the same layout with narrow strings */
typedef struct {
    DWORD cbSize; ULONG fMask; HWND hwnd; LPCSTR lpVerb, lpFile, lpParameters, lpDirectory; int nShow;
    HINSTANCE hInstApp; void *lpIDList; LPCSTR lpClass; HANDLE hkeyClass; DWORD dwHotKey; HANDLE hIcon; HANDLE hProcess;
} SEIA;
static WINAPI BOOL tt_ShellExecuteExA(SEIA *a)
{
    if (!a || a->cbSize != sizeof(SEIA)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::U16 verb(a->lpVerb), file(a->lpFile), par(a->lpParameters), dir(a->lpDirectory), cls(a->lpClass);
    SEIW w = {};
    w.cbSize = sizeof w; w.fMask = a->fMask; w.hwnd = a->hwnd; w.nShow = a->nShow; w.lpIDList = a->lpIDList;
    w.lpVerb = a->lpVerb ? verb.c_str() : nullptr; w.lpFile = a->lpFile ? file.c_str() : nullptr;
    w.lpParameters = a->lpParameters ? par.c_str() : nullptr; w.lpDirectory = a->lpDirectory ? dir.c_str() : nullptr;
    w.lpClass = a->lpClass ? cls.c_str() : nullptr; w.hkeyClass = a->hkeyClass; w.dwHotKey = a->dwHotKey; w.hIcon = a->hIcon;
    BOOL ok = tt_ShellExecuteExW(&w);
    a->hInstApp = w.hInstApp; a->hProcess = w.hProcess;
    return ok;
}
static WINAPI HINSTANCE tt_ShellExecuteA(HWND h, LPCSTR op, LPCSTR file, LPCSTR par, LPCSTR dir, int show)
{
    tt::U16 o(op), f(file), p(par), d(dir);
    return tt_ShellExecuteW(h, op ? o.c_str() : nullptr, file ? f.c_str() : nullptr, par ? p.c_str() : nullptr, dir ? d.c_str() : nullptr, show);
}

/* ------------------------------------------------------------------ shell32: the rest */

/* HDROP: an HGLOBAL with DROPFILES { pFiles, pt, fNC, fWide } and the double-NUL path list */
static std::vector<std::u16string> drop_files(HANDLE drop, POINT *pt, BOOL *nc)
{
    std::vector<std::u16string> out;
    typedef void *(WINAPI *gl_t)(HANDLE); typedef BOOL (WINAPI *gu_t)(HANDLE); typedef SIZE_T (WINAPI *gs_t)(HANDLE);
    const BYTE *p = drop ? (const BYTE *)k32<gl_t>("GlobalLock")(drop) : nullptr;
    if (!p) return out;
    SIZE_T size = k32<gs_t>("GlobalSize")(drop);
    DWORD off = *(const DWORD *)p; BOOL wide = *(const BOOL *)(p + 16);
    if (pt) { pt->x = *(const LONG *)(p + 4); pt->y = *(const LONG *)(p + 8); }
    if (nc) *nc = *(const BOOL *)(p + 12);
    for (SIZE_T o = off; o < size;) {
        std::u16string f;
        if (wide) { while (o + 1 < size && (p[o] || p[o + 1])) { f += (char16_t)(p[o] | p[o + 1] << 8); o += 2; } o += 2; }
        else { std::string a; while (o < size && p[o]) a += (char)p[o++]; o++; tt::U16 w(a.c_str()); f = (const char16_t *)w.c_str(); }
        if (f.empty()) break;
        out.push_back(f);
    }
    k32<gu_t>("GlobalUnlock")(drop);
    return out;
}
/* DragQueryFile: 0xFFFFFFFF counts the files; no buffer gives the length of file i, else it is copied */
static WINAPI UINT tt_DragQueryFileW(HANDLE drop, UINT i, LPWSTR buf, UINT n)
{
    std::vector<std::u16string> f = drop_files(drop, nullptr, nullptr);
    if (i == 0xFFFFFFFF) return (UINT)f.size();
    if (i >= f.size()) return 0;
    if (!buf) return (UINT)f[i].size();
    if (!n) return 0;
    UINT k = (UINT)f[i].size() < n - 1 ? (UINT)f[i].size() : n - 1;
    memcpy(buf, f[i].data(), k * 2); buf[k] = 0;
    return k;
}
static WINAPI UINT tt_DragQueryFileA(HANDLE drop, UINT i, LPSTR buf, UINT n)
{
    std::vector<std::u16string> f = drop_files(drop, nullptr, nullptr);
    if (i == 0xFFFFFFFF) return (UINT)f.size();
    if (i >= f.size()) return 0;
    tt::U8 a((const WCHAR *)f[i].c_str());
    UINT len = (UINT)strlen(a.c_str());
    if (!buf) return len;
    if (!n) return 0;
    UINT k = len < n - 1 ? len : n - 1;
    memcpy(buf, a.c_str(), k); buf[k] = 0;
    return k;
}
/* the drop point in the window's client coordinates; FALSE when it was in the non-client area */
static WINAPI BOOL tt_DragQueryPoint(HANDLE drop, POINT *pt)
{
    BOOL nc = TRUE;
    POINT p = { 0, 0 };
    if (!drop) return FALSE;
    drop_files(drop, &p, &nc);
    if (pt) *pt = p;
    return !nc;
}
/* DragAcceptFiles: WS_EX_ACCEPTFILES, which makes the window a target for files dropped from other programs */
static WINAPI void tt_DragAcceptFiles(HWND h, BOOL accept)
{
    typedef LONG_PTR (WINAPI *gwl_t)(HWND, int); typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    gwl_t gwl = (gwl_t)tt_builtin_lookup("user32", "GetWindowLongPtrW"); swl_t swl = (swl_t)tt_builtin_lookup("user32", "SetWindowLongPtrW");
    if (!tt_window_get(h)) return;
    LONG_PTR ex = gwl(h, -20 /* GWL_EXSTYLE */);
    swl(h, -20, accept ? (ex | 0x10) : (ex & ~(LONG_PTR)0x10));
}
static WINAPI void tt_DragFinish(HANDLE drop) { if (drop) k32<HANDLE (WINAPI *)(HANDLE)>("GlobalFree")(drop); }
static WINAPI UINT_PTR tt_SHAppBarMessage(DWORD msg, void *data) { (void)msg; (void)data; return 0; }   /* no taskbar */
static WINAPI void tt_SHChangeNotify(LONG ev, UINT flags, const void *a, const void *b) { (void)ev; (void)flags; (void)a; (void)b; }
static WINAPI HRESULT tt_SHQueryUserNotificationState(int *state) { if (!state) return E_INVALIDARG_; *state = 5; /* QUNS_ACCEPTS_NOTIFICATIONS */ return 0; }
static WINAPI BOOL tt_Shell_NotifyIconW(DWORD msg, void *data) { (void)msg; (void)data; return FALSE; }   /* no notification area yet */
static WINAPI DWORD_PTR tt_SHGetFileInfoW(LPCWSTR path, DWORD attrs, void *info, UINT n, UINT flags) { (void)path; (void)attrs; (void)flags; if (info && n) memset(info, 0, n); return 0; }
/* item ID lists for file system paths: comdlg.cpp */
static WINAPI void tt_ILFree(void *pidl) { if (pidl) ((void (WINAPI *)(void *))tt_builtin_lookup("ole32", "CoTaskMemFree"))(pidl); }
static WINAPI ULONG tt_SHChangeNotifyRegister(HWND h, int src, LONG ev, UINT msg, int n, const void *entries) { (void)h; (void)src; (void)ev; (void)msg; (void)n; (void)entries; return 0; }
static WINAPI BOOL tt_SHChangeNotifyDeregister(ULONG id) { (void)id; return FALSE; }
#define SHELL_NOTIMPL(name, ...) static WINAPI HRESULT tt_##name(__VA_ARGS__) { return E_NOTIMPL_; }
SHELL_NOTIMPL(SHGetDesktopFolder, void **out)
SHELL_NOTIMPL(SHOpenFolderAndSelectItems, const void *folder, UINT n, const void **items, DWORD flags)
SHELL_NOTIMPL(SHOpenWithDialog, HWND h, const void *info)
SHELL_NOTIMPL(SHCreateAssociationRegistration, const GUID *iid, void **out)
SHELL_NOTIMPL(SHGetStockIconInfo, int id, UINT flags, void *info)

/* SHGetMalloc / CoGetMalloc: an IMalloc on the CoTaskMem heap */
namespace {
struct IMalloc_ : tt::IUnknown {
    virtual void *WINAPI Alloc(SIZE_T) = 0;
    virtual void *WINAPI Realloc(void *, SIZE_T) = 0;
    virtual void WINAPI Free(void *) = 0;
    virtual SIZE_T WINAPI GetSize(void *) = 0;
    virtual int WINAPI DidAlloc(void *) = 0;
    virtual void WINAPI HeapMinimize() = 0;
};
TT_GUID(IID_IMalloc_, 0x00000002, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IUnknown_s, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
struct TaskMalloc final : IMalloc_ {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { if (iid == IID_IUnknown_s || iid == IID_IMalloc_) { *out = this; return 0; } *out = nullptr; return (HRESULT)0x80004002; }
    ULONG WINAPI AddRef() override { return 2; }   /* a static object */
    ULONG WINAPI Release() override { return 1; }
    void *WINAPI Alloc(SIZE_T n) override { return k32<void *(WINAPI *)(SIZE_T)>("CoTaskMemAlloc") ? ((void *(WINAPI *)(SIZE_T))tt_builtin_lookup("ole32", "CoTaskMemAlloc"))(n) : nullptr; }
    void *WINAPI Realloc(void *p, SIZE_T n) override { return ((void *(WINAPI *)(void *, SIZE_T))tt_builtin_lookup("ole32", "CoTaskMemRealloc"))(p, n); }
    void WINAPI Free(void *p) override { ((void (WINAPI *)(void *))tt_builtin_lookup("ole32", "CoTaskMemFree"))(p); }
    SIZE_T WINAPI GetSize(void *p) override { return p ? tt_heap_size(p) : (SIZE_T)-1; }
    int WINAPI DidAlloc(void *p) override { return p ? -1 : 0; }
    void WINAPI HeapMinimize() override {}
};
TaskMalloc task_malloc;
}
static WINAPI HRESULT tt_SHGetMalloc(void **out) { if (!out) return E_INVALIDARG_; *out = &task_malloc; return 0; }
static WINAPI HRESULT tt_CoGetMalloc(DWORD ctx, void **out) { (void)ctx; return tt_SHGetMalloc(out); }

/* ------------------------------------------------------------------ ole32 */

typedef struct { DWORD tymed; void *ptr; tt::IUnknown *pUnkForRelease; } STGMEDIUM_;
static WINAPI void tt_ReleaseStgMedium(STGMEDIUM_ *m)
{
    if (!m) return;
    if (m->pUnkForRelease) m->pUnkForRelease->Release();
    else switch (m->tymed) {
    case 1: if (m->ptr) k32<HANDLE (WINAPI *)(HANDLE)>("GlobalFree")(m->ptr); break;                 /* TYMED_HGLOBAL */
    case 2: if (m->ptr) { k32<BOOL (WINAPI *)(LPCWSTR)>("DeleteFileW")((LPCWSTR)m->ptr); tt_heap_free(m->ptr); } break;   /* TYMED_FILE */
    case 4: case 8: if (m->ptr) ((tt::IUnknown *)m->ptr)->Release(); break;                         /* ISTREAM, ISTORAGE */
    case 16: if (m->ptr) ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("gdi32", "DeleteObject"))(m->ptr); break;   /* TYMED_GDI */
    }
    m->tymed = 0; m->ptr = nullptr; m->pUnkForRelease = nullptr;
}
static WINAPI HANDLE tt_OleDuplicateData(HANDLE src, WORD fmt, UINT flags)
{
    (void)fmt; (void)flags;
    if (!src) return nullptr;
    size_t n = tt_heap_size(src);
    void *d = k32<void *(WINAPI *)(UINT, SIZE_T)>("GlobalAlloc")(0, n);
    if (d) memcpy(d, src, n);
    return d;
}
/* PROPVARIANT: 8 bytes of header, two pointers of value (24 bytes on x64, 16 on x86: copying 24
 * there overwrote the next 8 bytes of the caller's memory) */
typedef struct { WORD vt, r1, r2, r3; union { struct { void *p; ULONG_PTR n; }; uint8_t raw[2 * sizeof(void *)]; }; } PROPVARIANT_;
static_assert(sizeof(PROPVARIANT_) == (TT_64 ? 24 : 16), "PROPVARIANT layout");
static void *co_alloc(size_t n) { return ((void *(WINAPI *)(SIZE_T))tt_builtin_lookup("ole32", "CoTaskMemAlloc"))(n); }
static WINAPI HRESULT tt_PropVariantCopy(PROPVARIANT_ *dst, const PROPVARIANT_ *src)
{
    if (!dst || !src) return E_INVALIDARG_;
    PROPVARIANT_ t = *src;
    switch (src->vt) {
    case 0: case 1: case 2: case 3: case 4: case 5: case 6: case 7: case 10: case 11: case 14:   /* EMPTY NULL I2 I4 R4 R8 CY DATE ERROR BOOL DECIMAL */
    case 16: case 17: case 18: case 19: case 20: case 21: case 22: case 23: case 64:             /* I1 UI1 UI2 UI4 I8 UI8 INT UINT FILETIME */
        break;
    case 8: {   /* VT_BSTR */
        typedef void *(WINAPI *sas_t)(const WCHAR *, UINT);
        UINT len = src->p ? ((const UINT *)src->p)[-1] / 2 : 0;
        t.p = src->p ? ((sas_t)tt_builtin_lookup("oleaut32", "SysAllocStringLen"))((const WCHAR *)src->p, len) : nullptr;
        break;
    }
    case 30: { if (src->p) { size_t n = strlen((const char *)src->p) + 1; t.p = co_alloc(n); memcpy(t.p, src->p, n); } break; }        /* VT_LPSTR */
    case 31: { if (src->p) { size_t n = (tt_wcslen((const WCHAR *)src->p) + 1) * 2; t.p = co_alloc(n); memcpy(t.p, src->p, n); } break; }   /* VT_LPWSTR */
    case 72: { if (src->p) { t.p = co_alloc(16); memcpy(t.p, src->p, 16); } break; }                                          /* VT_CLSID */
    case 9: case 13: if (src->p) ((tt::IUnknown *)src->p)->AddRef(); break;                                                      /* DISPATCH UNKNOWN */
    case 65: {   /* VT_BLOB: { ULONG cbSize; BYTE *pBlobData } */
        const size_t P = sizeof(void *);   /* the pointer follows cbSize at pointer alignment */
        ULONG n; memcpy(&n, src->raw, 4); void *d; memcpy(&d, src->raw + P, P);
        void *c = n && d ? co_alloc(n) : nullptr; if (c) memcpy(c, d, n); memcpy(t.raw + P, &c, P);
        break;
    }
    default:
        TT_FIXME("PropVariantCopy: VT %#x\n", src->vt);
        return (HRESULT)0x80020008;   /* DISP_E_BADVARTYPE */
    }
    *dst = t;
    return 0;
}
static WINAPI HRESULT tt_StringFromCLSID(const GUID *g, WCHAR **out)
{
    if (!g || !out) return E_INVALIDARG_;
    WCHAR *s = (WCHAR *)co_alloc(39 * 2);
    if (!s) return (HRESULT)0x8007000E;
    ((int (WINAPI *)(const GUID *, WCHAR *, int))tt_builtin_lookup("ole32", "StringFromGUID2"))(g, s, 39);
    *out = s;
    return 0;
}
/* IInitializeSpy: registered and released; Titania does not call spies */
static WINAPI HRESULT tt_CoRegisterInitializeSpy(tt::IUnknown *spy, uint64_t *cookie)
{
    if (!spy || !cookie) return E_INVALIDARG_;
    static uint64_t next = 1;
    spy->AddRef();
    *cookie = __atomic_fetch_add(&next, 1, __ATOMIC_RELAXED) | ((uint64_t)(uintptr_t)spy << 16);
    return 0;
}
static WINAPI HRESULT tt_CoRevokeInitializeSpy(uint64_t cookie)
{
    tt::IUnknown *spy = (tt::IUnknown *)(uintptr_t)(cookie >> 16);
    if (!spy) return E_INVALIDARG_;
    spy->Release();
    return 0;
}
static WINAPI HRESULT tt_CoAllowSetForegroundWindow(tt::IUnknown *unk, void *r) { (void)unk; (void)r; return 0; }
/* RoGetAgileReference: Titania's objects are agile, the reference just holds the object */
namespace {
TT_GUID(IID_IAgileReference_, 0xC03F6A43, 0x65A4, 0x9818, 0x98, 0x7E, 0xE0, 0xB8, 0x10, 0xD2, 0xA6, 0xF2);
struct IAgileReference_ : tt::IUnknown { virtual HRESULT WINAPI Resolve(const GUID &, void **) = 0; };
struct AgileRef final : IAgileReference_ {
    LONG refs = 1; tt::IUnknown *obj;
    explicit AgileRef(tt::IUnknown *o) : obj(o) { obj->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { if (iid == IID_IUnknown_s || iid == IID_IAgileReference_) { AddRef(); *out = this; return 0; } *out = nullptr; return (HRESULT)0x80004002; }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) { obj->Release(); delete this; } return (ULONG)r; }
    HRESULT WINAPI Resolve(const GUID &iid, void **out) override { return obj->QueryInterface(iid, out); }
};
}
static WINAPI HRESULT tt_RoGetAgileReference(int options, const GUID &iid, tt::IUnknown *unk, void **out)
{
    (void)options;
    if (!unk || !out) return E_INVALIDARG_;
    *out = nullptr;
    void *probe = nullptr;
    HRESULT hr = unk->QueryInterface(iid, &probe);
    if (hr) return hr;
    ((tt::IUnknown *)probe)->Release();
    *out = static_cast<IAgileReference_ *>(new AgileRef(unk));
    return 0;
}

/* ------------------------------------------------------------------ uxtheme, dwmapi, imm32 */

/* no visual styles: applications draw the classic look */
static WINAPI HANDLE tt_OpenThemeData(HWND h, LPCWSTR classes) { (void)h; (void)classes; tt_set_last_error(0x80070490 /* E_PROP_ID_UNSUPPORTED */); return nullptr; }
static WINAPI HANDLE tt_OpenThemeDataForDpi(HWND h, LPCWSTR classes, UINT dpi) { (void)dpi; return tt_OpenThemeData(h, classes); }
static WINAPI HRESULT tt_CloseThemeData(HANDLE t) { (void)t; return 0; }
static WINAPI BOOL tt_IsThemeActive(void) { return FALSE; }
static WINAPI BOOL tt_IsAppThemed(void) { return FALSE; }
static WINAPI HRESULT tt_SetWindowTheme(HWND h, LPCWSTR app, LPCWSTR id) { (void)h; (void)app; (void)id; return 0; }
static WINAPI HRESULT tt_DrawThemeBackground(HANDLE t, HDC dc, int part, int state, const RECT *r, const RECT *clip) { (void)t; (void)dc; (void)part; (void)state; (void)r; (void)clip; return E_HANDLE_; }
static WINAPI HRESULT tt_GetThemePartSize(HANDLE t, HDC dc, int part, int state, const RECT *r, int kind, SIZE *sz) { (void)t; (void)dc; (void)part; (void)state; (void)r; (void)kind; (void)sz; return E_HANDLE_; }
static WINAPI HRESULT tt_GetThemeBackgroundContentRect(HANDLE t, HDC dc, int part, int state, const RECT *b, RECT *c) { (void)t; (void)dc; (void)part; (void)state; (void)b; (void)c; return E_HANDLE_; }
static WINAPI HRESULT tt_DrawThemeBackgroundEx(HANDLE t, HDC dc, int part, int state, const RECT *r, const void *opts) { (void)t; (void)dc; (void)part; (void)state; (void)r; (void)opts; return E_HANDLE_; }
/* buffered paint (Vista+): the "buffer" is the target DC itself, so the result is the same, only without
 * flicker protection. Delphi's VCL delay-loads these and raises 0xC06D007F if any is missing. */
struct paint_buffer { HDC target; RECT rc; };
static WINAPI HRESULT tt_BufferedPaintInit(void) { return 0; }
static WINAPI HRESULT tt_BufferedPaintUnInit(void) { return 0; }
static WINAPI HANDLE tt_BeginBufferedPaint(HDC target, const RECT *rc, int format, const void *params, HDC *out)
{
    (void)format; (void)params;
    if (!target || !rc || !out) { if (out) *out = nullptr; return nullptr; }
    paint_buffer *b = new paint_buffer{ target, *rc };
    *out = target;
    return (HANDLE)b;
}
static WINAPI HRESULT tt_EndBufferedPaint(HANDLE h, BOOL update) { (void)update; if (!h) return E_INVALIDARG_; delete (paint_buffer *)h; return 0; }
static WINAPI HDC tt_GetBufferedPaintDC(HANDLE h) { return h ? ((paint_buffer *)h)->target : nullptr; }
static WINAPI HDC tt_GetBufferedPaintTargetDC(HANDLE h) { return h ? ((paint_buffer *)h)->target : nullptr; }
static WINAPI HRESULT tt_GetBufferedPaintTargetRect(HANDLE h, RECT *r) { if (!h || !r) return E_INVALIDARG_; *r = ((paint_buffer *)h)->rc; return 0; }
static WINAPI HRESULT tt_GetBufferedPaintBits(HANDLE h, void **bits, int *row) { (void)h; if (bits) *bits = nullptr; if (row) *row = 0; return (HRESULT)0x80004005; }
static WINAPI HRESULT tt_BufferedPaintClear(HANDLE h, const RECT *r) { (void)r; return h ? 0 : E_INVALIDARG_; }
static WINAPI HRESULT tt_BufferedPaintSetAlpha(HANDLE h, const RECT *r, BYTE a) { (void)r; (void)a; return h ? 0 : E_INVALIDARG_; }
static WINAPI BOOL tt_BufferedPaintRenderAnimation(HWND w, HDC dc) { (void)w; (void)dc; return FALSE; }
static WINAPI HRESULT tt_BufferedPaintStopAllAnimations(HWND w) { (void)w; return 0; }
static WINAPI HANDLE tt_BeginBufferedAnimation(HWND w, HDC target, const RECT *rc, int fmt, const void *pp, const void *ap, HDC *from, HDC *to)
{
    (void)w; (void)target; (void)rc; (void)fmt; (void)pp; (void)ap;   /* NULL: the caller paints without animation */
    if (from) *from = nullptr;
    if (to) *to = nullptr;
    return nullptr;
}
static WINAPI HRESULT tt_EndBufferedAnimation(HANDLE h, BOOL update) { (void)h; (void)update; return E_INVALIDARG_; }
/* no theme handles exist (OpenThemeData fails), so the per-part functions report E_HANDLE */
static WINAPI HRESULT tt_DrawThemeText(HANDLE t, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, DWORD f2, const RECT *r)
{ (void)t; (void)dc; (void)part; (void)state; (void)s; (void)n; (void)f; (void)f2; (void)r; return E_HANDLE_; }
static WINAPI HRESULT tt_DrawThemeTextEx(HANDLE t, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, RECT *r, const void *o)
{ (void)t; (void)dc; (void)part; (void)state; (void)s; (void)n; (void)f; (void)r; (void)o; return E_HANDLE_; }
static WINAPI HRESULT tt_GetThemeTextExtent(HANDLE t, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, const RECT *b, RECT *e)
{ (void)t; (void)dc; (void)part; (void)state; (void)s; (void)n; (void)f; (void)b; (void)e; return E_HANDLE_; }
static WINAPI HRESULT tt_GetThemeColor(HANDLE t, int part, int state, int prop, DWORD *c) { (void)t; (void)part; (void)state; (void)prop; (void)c; return E_HANDLE_; }
static WINAPI BOOL tt_IsThemeBackgroundPartiallyTransparent(HANDLE t, int part, int state) { (void)t; (void)part; (void)state; return FALSE; }
static WINAPI HRESULT tt_DrawThemeParentBackground(HWND w, HDC dc, const RECT *r) { (void)w; (void)dc; (void)r; return 0; }
static WINAPI HRESULT tt_EnableThemeDialogTexture(HWND w, DWORD f) { (void)w; (void)f; return 0; }
static WINAPI HANDLE tt_GetWindowTheme(HWND w) { (void)w; return nullptr; }
static WINAPI BOOL tt_IsCompositionActive(void) { return FALSE; }
static WINAPI HRESULT tt_GetCurrentThemeName(LPWSTR name, int nn, LPWSTR color, int nc, LPWSTR size, int ns)
{
    if (name && nn > 0) name[0] = 0;
    if (color && nc > 0) color[0] = 0;
    if (size && ns > 0) size[0] = 0;
    return (HRESULT)0x80070490;   /* no theme active */
}
static WINAPI BOOL tt_DwmDefWindowProc(HWND h, UINT m, WPARAM w, LPARAM l, LRESULT *r) { (void)h; (void)m; (void)w; (void)l; if (r) *r = 0; return FALSE; }

/* ------------------------------------------------------------------ accessibility */

/* no accessibility clients are connected: raising events succeeds, client-side calls fail */
static WINAPI LRESULT tt_LresultFromObject(const GUID *iid, WPARAM w, tt::IUnknown *unk) { (void)iid; (void)w; (void)unk; return (LRESULT)E_NOTIMPL_; }
SHELL_NOTIMPL(AccessibleObjectFromWindow, HWND h, DWORD id, const GUID *iid, void **out)
SHELL_NOTIMPL(CreateStdAccessibleObject, HWND h, LONG id, const GUID *iid, void **out)
SHELL_NOTIMPL(AccessibleChildren, void *acc, LONG start, LONG n, void *out, LONG *got)
SHELL_NOTIMPL(WindowFromAccessibleObject, void *acc, HWND *out)
static WINAPI BOOL tt_UiaClientsAreListening(void) { return FALSE; }
/* UiaLookupId: the UIA_*Id of a property/pattern/event/control type/text attribute GUID (0: unknown) */
#include "uia_ids.h"
static WINAPI int tt_UiaLookupId(int type, const GUID *guid)
{
    if (!guid) return 0;
    const tt_uia_id *t; size_t n;
    switch (type) {
    case 0: t = uia_property_ids; n = sizeof uia_property_ids / sizeof *t; break;   /* AutomationIdentifierType_Property */
    case 1: t = uia_pattern_ids; n = sizeof uia_pattern_ids / sizeof *t; break;
    case 2: t = uia_event_ids; n = sizeof uia_event_ids / sizeof *t; break;
    case 3: t = uia_controltype_ids; n = sizeof uia_controltype_ids / sizeof *t; break;
    case 4: t = uia_textattribute_ids; n = sizeof uia_textattribute_ids / sizeof *t; break;
    default: return 0;   /* landmark types, annotations, changes, styles */
    }
    for (size_t i = 0; i < n; i++) if (!memcmp(&t[i].guid, guid, sizeof *guid)) return t[i].id;
    return 0;
}
static WINAPI LRESULT tt_UiaReturnRawElementProvider(HWND h, WPARAM w, LPARAM l, void *el) { (void)h; (void)w; (void)l; (void)el; return 0; }
SHELL_NOTIMPL(UiaHostProviderFromHwnd, HWND h, void **out)
static WINAPI HRESULT tt_UiaRaiseAutomationEvent(void *p, int id) { (void)p; (void)id; return 0; }
static WINAPI HRESULT tt_UiaRaiseAutomationPropertyChangedEvent(void *p, int id, uint8_t o[24], uint8_t n[24]) { (void)p; (void)id; (void)o; (void)n; return 0; }
static WINAPI HRESULT tt_UiaRaiseStructureChangedEvent(void *p, int t, int *ids, int n) { (void)p; (void)t; (void)ids; (void)n; return 0; }
static WINAPI HRESULT tt_UiaDisconnectProvider(void *p) { (void)p; return 0; }
static WINAPI HRESULT tt_UiaDisconnectAllProviders(void) { return 0; }
SHELL_NOTIMPL(UiaGetReservedMixedAttributeValue, void **out)
SHELL_NOTIMPL(UiaGetReservedNotSupportedValue, void **out)

/* ------------------------------------------------------------------ virtual desktops: there is one */

namespace {
TT_GUID(CLSID_VirtualDesktopManager_, 0xaa509086, 0x5ca9, 0x4c25, 0x8f, 0x95, 0x58, 0x9d, 0x3c, 0x07, 0xb4, 0x8a);
TT_GUID(IID_IVirtualDesktopManager_, 0xa5cd92ff, 0x29be, 0x454c, 0x8d, 0x04, 0xd8, 0x28, 0x79, 0xfb, 0x3f, 0x1b);
TT_GUID(desktop_id, 0x7469746e, 0x6961, 0x4400, 0x80, 0x00, 0x64, 0x65, 0x73, 0x6b, 0x00, 0x01);   /* the one desktop */
struct IVirtualDesktopManager_ : tt::IUnknown {
    virtual HRESULT WINAPI IsWindowOnCurrentVirtualDesktop(HWND, BOOL *) = 0;
    virtual HRESULT WINAPI GetWindowDesktopId(HWND, GUID *) = 0;
    virtual HRESULT WINAPI MoveWindowToDesktop(HWND, const GUID &) = 0;
};
struct VirtualDesktops final : tt::Com<VirtualDesktops, IVirtualDesktopManager_> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IVirtualDesktopManager_ }); }
    HRESULT WINAPI IsWindowOnCurrentVirtualDesktop(HWND h, BOOL *on) override
    {
        if (!on) return (HRESULT)0x80004003;
        if (!tt_window_get(h)) return E_INVALIDARG_;
        *on = TRUE;
        return 0;
    }
    HRESULT WINAPI GetWindowDesktopId(HWND h, GUID *id) override
    {
        if (!id) return (HRESULT)0x80004003;
        if (!tt_window_get(h)) return E_INVALIDARG_;
        *id = desktop_id;
        return 0;
    }
    HRESULT WINAPI MoveWindowToDesktop(HWND h, const GUID &id) override
    {
        if (!tt_window_get(h)) return E_INVALIDARG_;
        return id == desktop_id ? 0 : E_INVALIDARG_;
    }
};
HRESULT create_virtual_desktops(const GUID &iid, void **out)
{
    VirtualDesktops *v = new VirtualDesktops();
    HRESULT hr = v->QueryInterface(iid, out);
    v->Release();
    return hr;
}
}
TT_COM_CLASS(VirtualDesktopManager, CLSID_VirtualDesktopManager_, create_virtual_desktops)

/* ExtractIcon(Ex): icon groups of an executable, DLL or .ico. Titania's icons are stock handles for now
 * (LoadIcon returns IDI_APPLICATION), so an existing icon gives that handle; index -1 counts them. */
namespace { struct icon_enum { int want, seen; bool found; }; }
static WINAPI BOOL icon_enum_cb(HMODULE, LPCWSTR, LPWSTR name, LONG_PTR p)
{
    icon_enum *c = (icon_enum *)p;
    if (c->want >= 0 && c->seen == c->want) c->found = true;
    if (c->want < -1 && (uintptr_t)name == (uintptr_t)-c->want) c->found = true;   /* negative: a resource id */
    c->seen++;
    return TRUE;
}
static UINT icon_groups(const WCHAR *file, int index, bool *found)
{
    typedef HMODULE (WINAPI *lle_t)(LPCWSTR, HANDLE, DWORD);
    typedef BOOL (WINAPI *enr_t)(HMODULE, LPCWSTR, BOOL (WINAPI *)(HMODULE, LPCWSTR, LPWSTR, LONG_PTR), LONG_PTR);
    typedef BOOL (WINAPI *fl_t)(HMODULE);
    *found = false;
    size_t n = tt_wcslen(file);
    if (n > 4 && (file[n - 1] | 0x20) == 'o' && (file[n - 2] | 0x20) == 'c' && (file[n - 3] | 0x20) == 'i' && file[n - 4] == '.') {
        tt::U8 u(file); char *p = tt_win_to_unix(u.c_str()); struct stat st; bool ok = p && !stat(p, &st); free(p);
        *found = ok && (index == 0 || index == -1);
        return ok ? 1 : 0;
    }
    HMODULE h = k32<lle_t>("LoadLibraryExW")(file, nullptr, 0x2 /* LOAD_LIBRARY_AS_DATAFILE */);
    if (!h) return 0;
    icon_enum c = { index, 0, false };
    k32<enr_t>("EnumResourceNamesW")(h, (LPCWSTR)(uintptr_t)14 /* RT_GROUP_ICON */, icon_enum_cb, (LONG_PTR)&c);
    k32<fl_t>("FreeLibrary")(h);
    *found = c.found;
    return (UINT)c.seen;
}
static WINAPI HICON tt_ExtractIconW(HINSTANCE inst, LPCWSTR file, UINT index)
{
    (void)inst;
    if (!file) return nullptr;
    bool found;
    UINT n = icon_groups(file, (int)index, &found);
    if ((int)index == -1) return (HICON)(uintptr_t)n;
    return found ? (HICON)(uintptr_t)32512 : nullptr;
}
static WINAPI HICON tt_ExtractIconA(HINSTANCE inst, LPCSTR file, UINT index)
{
    if (!file) return nullptr;
    WCHAR *w = tt_u2w(file, -1); HICON r = tt_ExtractIconW(inst, w, index); free(w); return r;
}
static WINAPI UINT tt_ExtractIconExW(LPCWSTR file, int index, HICON *large, HICON *small, UINT n)
{
    if (!file) return 0;
    bool found;
    UINT total = icon_groups(file, -1, &found);
    if (index == -1 && !large && !small) return total;
    UINT got = 0;
    for (UINT i = 0; i < n; i++) {
        icon_groups(file, index + (int)i, &found);
        if (!found) break;
        if (large) large[i] = (HICON)(uintptr_t)32512;
        if (small) small[i] = (HICON)(uintptr_t)32512;
        got++;
    }
    return got;
}
static WINAPI UINT tt_ExtractIconExA(LPCSTR file, int index, HICON *large, HICON *small, UINT n)
{
    if (!file) return 0;
    WCHAR *w = tt_u2w(file, -1); UINT r = tt_ExtractIconExW(w, index, large, small, n); free(w); return r;
}
/* the process's explicit AppUserModelID (taskbar grouping; on Wayland the closest thing is the
 * xdg app id, which is set from the executable): kept and reported back as on Windows */
static pthread_mutex_t appid_lock = PTHREAD_MUTEX_INITIALIZER;
static WCHAR *explicit_appid;
static WINAPI HRESULT tt_SetCurrentProcessExplicitAppUserModelID(const WCHAR *id)
{
    if (!id) return E_INVALIDARG_;
    size_t n = tt_wcslen(id);
    if (n > 128 /* the documented maximum */) return E_INVALIDARG_;
    WCHAR *copy = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!copy) return (HRESULT)0x8007000E;   /* E_OUTOFMEMORY */
    memcpy(copy, id, (n + 1) * sizeof(WCHAR));
    pthread_mutex_lock(&appid_lock);
    WCHAR *old = explicit_appid; explicit_appid = copy;
    pthread_mutex_unlock(&appid_lock);
    free(old);
    return 0;
}
static WINAPI HRESULT tt_GetCurrentProcessExplicitAppUserModelID(WCHAR **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    pthread_mutex_lock(&appid_lock);
    HRESULT hr = (HRESULT)0x80004005;   /* E_FAIL: none was set */
    if (explicit_appid) {
        size_t bytes = (tt_wcslen(explicit_appid) + 1) * sizeof(WCHAR);
        if ((*out = (WCHAR *)co_alloc(bytes))) { memcpy(*out, explicit_appid, bytes); hr = 0; }
        else hr = (HRESULT)0x8007000E;
    }
    pthread_mutex_unlock(&appid_lock);
    return hr;
}
TT_EXPORTS("shell32", shell_icons, TT_X(ExtractIconW), TT_X(ExtractIconA), TT_X(ExtractIconExW), TT_X(ExtractIconExA))
TT_EXPORTS("shell32", shell_ext,
    TT_X(ShellExecuteExW), TT_X(ShellExecuteExA), TT_X(ShellExecuteW), TT_X(ShellExecuteA), TT_X(DragQueryFileW), TT_X(DragQueryFileA), { "DragQueryFile", (void *)tt_DragQueryFileA }, TT_X(DragQueryPoint), TT_X(DragAcceptFiles), TT_X(DragFinish),
    TT_X(SHAppBarMessage), TT_X(SHChangeNotify), TT_X(SHQueryUserNotificationState), TT_X(Shell_NotifyIconW), TT_X(SHGetFileInfoW),
    TT_X(ILFree), TT_X(SHChangeNotifyRegister), TT_X(SHChangeNotifyDeregister), TT_X(SHGetDesktopFolder),
    TT_X(SHOpenFolderAndSelectItems), TT_X(SHOpenWithDialog), TT_X(SHCreateAssociationRegistration), TT_X(SHGetStockIconInfo), TT_X(SHGetMalloc),
    TT_X(SetCurrentProcessExplicitAppUserModelID), TT_X(GetCurrentProcessExplicitAppUserModelID))
TT_EXPORTS("ole32", ole32_ext,
    TT_X(CoGetMalloc), TT_X(ReleaseStgMedium), TT_X(OleDuplicateData),
    TT_X(PropVariantCopy), TT_X(StringFromCLSID), TT_X(CoRegisterInitializeSpy), TT_X(CoRevokeInitializeSpy), TT_X(CoAllowSetForegroundWindow),
    TT_X(RoGetAgileReference))
TT_EXPORTS("uxtheme", uxtheme,
    TT_X(OpenThemeData), TT_X(OpenThemeDataForDpi), TT_X(CloseThemeData), TT_X(IsThemeActive), TT_X(IsAppThemed), TT_X(SetWindowTheme),
    TT_X(DrawThemeBackground), TT_X(DrawThemeBackgroundEx), TT_X(GetThemePartSize), TT_X(GetThemeBackgroundContentRect),
    TT_X(BufferedPaintInit), TT_X(BufferedPaintUnInit), TT_X(BeginBufferedPaint), TT_X(EndBufferedPaint), TT_X(GetBufferedPaintDC),
    TT_X(GetBufferedPaintTargetDC), TT_X(GetBufferedPaintTargetRect), TT_X(GetBufferedPaintBits), TT_X(BufferedPaintClear),
    TT_X(BufferedPaintSetAlpha), TT_X(BufferedPaintRenderAnimation), TT_X(BufferedPaintStopAllAnimations), TT_X(BeginBufferedAnimation),
    TT_X(EndBufferedAnimation), TT_X(DrawThemeText), TT_X(DrawThemeTextEx), TT_X(GetThemeTextExtent), TT_X(GetThemeColor),
    TT_X(IsThemeBackgroundPartiallyTransparent), TT_X(DrawThemeParentBackground), TT_X(EnableThemeDialogTexture), TT_X(GetWindowTheme),
    TT_X(IsCompositionActive), TT_X(GetCurrentThemeName))
TT_EXPORTS("dwmapi", dwm_ext, TT_X(DwmDefWindowProc))
TT_EXPORTS("oleacc", oleacc,
    TT_X(LresultFromObject), TT_X(AccessibleObjectFromWindow), TT_X(CreateStdAccessibleObject), TT_X(AccessibleChildren), TT_X(WindowFromAccessibleObject))
TT_EXPORTS("uiautomationcore", uia,
    TT_X(UiaClientsAreListening), TT_X(UiaLookupId), TT_X(UiaReturnRawElementProvider), TT_X(UiaHostProviderFromHwnd), TT_X(UiaRaiseAutomationEvent),
    TT_X(UiaRaiseAutomationPropertyChangedEvent), TT_X(UiaRaiseStructureChangedEvent), TT_X(UiaDisconnectProvider), TT_X(UiaDisconnectAllProviders),
    TT_X(UiaGetReservedMixedAttributeValue), TT_X(UiaGetReservedNotSupportedValue))
