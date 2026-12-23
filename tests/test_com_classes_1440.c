/* Where Windows makes its own COM classes, how ShellExecuteEx finds programs, and small shell faults:
 *  - context: CoCreateInstance and CoGetClassObject with INPROC_SERVER, INPROC_HANDLER, LOCAL_SERVER (W17-13, OWN5L-1)
 *  - start: a path without its extension, a bare name in lpDirectory (W17-14); a DDE conversation that fails (CONST-33)
 *  - notify: SHChangeNotifyRegister with two folders (CONST-18)
 *  - title: a window that reports a huge title length, asked by oleacc (SH-3)
 * Windows' answers: sweep183 q1440.front.*, sweep208 q1440.start.*, sweep209 q1440.classes.* */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <oleacc.h>
#include <limits.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ---- context */
#define NONE REGDB_E_CLASSNOTREG
static const struct { const char *name; const WCHAR *clsid; HRESULT in, handler, local; } classes[] = {
    { "UnsecuredApartment", L"{49BD2028-1523-11D1-AD79-00C04FD8FDFF}", NONE, NONE, S_OK },
    { "MsiServer", L"{000C101C-0000-0000-C000-000000000046}", NONE, NONE, S_OK },
    { "InternetExplorerManager", L"{DF4FCC34-067A-4E0A-8352-4A1A5095346E}", NONE, NONE, S_OK },
    { "SpSharedRecognizer", L"{3BEE4890-4FE9-4A37-8C1E-5E7E12791C1F}", S_OK, NONE, NONE },
    { "NetworkListManager", L"{DCB00C01-570F-4A9B-8D69-199FDBA5723B}", S_OK, NONE, NONE },
    /* INPROC_HANDLER was not asked for these (1: no check) */
    { "InternetExplorer", L"{0002DF01-0000-0000-C000-000000000046}", NONE, 1, S_OK },
    { "BackgroundCopyManager", L"{4991D34B-80A1-4291-83B6-3328366B9097}", NONE, 1, S_OK },
    { "WiaDevMgr2", L"{B6C292BC-7C88-41EE-8B54-8EC92617E599}", NONE, 1, S_OK },
    { "ShellBrowserWindow", L"{C08AFD90-F2A1-11D1-8455-00A0C91F3880}", NONE, 1, 1 /* 80004005 on the runner: com_server_state_1440 */ },
    { "ShellWindows", L"{9BA05972-F6A8-11CF-A442-00A0C90A8F39}", NONE, 1, 1 /* comlocal.c */ },
    { "ApplicationActivationManager", L"{45BA127D-10A8-46EA-8AB7-56EA9078943C}", S_OK, 1, S_OK },
    { "FileOperation", L"{3AD05575-8857-4850-9277-11B85BDB8E09}", S_OK, 1, S_OK },
    { "ShellLink", L"{00021401-0000-0000-C000-000000000046}", S_OK, S_OK /* not recorded: stays as it was */, S_OK },
    { "BackgroundCopyManager1_5", L"{F087771F-D74F-4C1A-BB8A-E16ACA9124EA}", S_OK, 1, S_OK },   /* not recorded: stays as it was */
    { "TaskScheduler", L"{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}", S_OK, 1, NONE },
    { "WebBrowser", L"{8856F961-340A-11D0-A96B-00C04FD705A2}", S_OK, 1, NONE },
    { "VirtualDesktopManager", L"{AA509086-5CA9-4C25-8F95-589D3C07B48A}", S_OK, 1, NONE },
};
static void ask(int i, DWORD ctx, HRESULT want)
{
    CLSID c;
    IUnknown *u = (IUnknown *)1, *f = (IUnknown *)1;
    if (want == 1) return;
    CLSIDFromString(classes[i].clsid, &c);
    HRESULT hr = CoCreateInstance(&c, NULL, ctx, &IID_IUnknown, (void **)&u);
    CHECK(hr == want && !u == (want != S_OK), "%s, context %#lx: %#lx with %p", classes[i].name, ctx, hr, (void *)u);
    if (hr == S_OK && u) IUnknown_Release(u);
    hr = CoGetClassObject(&c, ctx, NULL, &IID_IUnknown, (void **)&f);
    CHECK(hr == want && !f == (want != S_OK), "%s, class object, context %#lx: %#lx with %p", classes[i].name, ctx, hr, (void *)f);
    if (hr == S_OK && f) IUnknown_Release(f);
}
static void test_context(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (int i = 0; i < (int)(sizeof classes / sizeof *classes); i++) {
        ask(i, CLSCTX_INPROC_SERVER, classes[i].in);
        ask(i, CLSCTX_INPROC_HANDLER, classes[i].handler);
        ask(i, CLSCTX_LOCAL_SERVER, classes[i].local);
        if (classes[i].local != 1) ask(i, CLSCTX_ALL, S_OK);
    }
    CoUninitialize();
}

/* ---- start */
static WCHAR dir[MAX_PATH], self[MAX_PATH];
static const WCHAR *in_dir(const WCHAR *name) { static WCHAR p[MAX_PATH]; swprintf(p, MAX_PATH, L"%ls\\%ls", dir, name); return p; }
static BOOL shell_start(const WCHAR *file, const WCHAR *in, SHELLEXECUTEINFOW *e)
{
    ZeroMemory(e, sizeof *e);
    e->cbSize = sizeof *e; e->fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    e->lpFile = file; e->lpDirectory = in; e->lpParameters = L"child"; e->nShow = SW_SHOWNORMAL;
    SetLastError(0xDEAD);
    return ShellExecuteExW(e);
}
/* started: the program's name, or NULL when Windows finds none (2) */
static void start(const char *what, const WCHAR *file, const WCHAR *in, const WCHAR *started, DWORD code)
{
    SHELLEXECUTEINFOW e;
    WCHAR image[MAX_PATH] = L"";
    DWORD n = MAX_PATH, rc = 0;
    BOOL ok = shell_start(file, in, &e);
    DWORD err = GetLastError();
    if (!started) { CHECK(!ok && err == ERROR_FILE_NOT_FOUND && (INT_PTR)e.hInstApp == SE_ERR_FNF, "%s: %d, error %lu, hInstApp %Id", what, ok, err, (INT_PTR)e.hInstApp); return; }
    CHECK(ok && (INT_PTR)e.hInstApp > 32 && e.hProcess, "%s: %d, error %lu, hInstApp %Id", what, ok, err, (INT_PTR)e.hInstApp);
    if (!e.hProcess) return;
    QueryFullProcessImageNameW(e.hProcess, 0, image, &n);
    CHECK(WaitForSingleObject(e.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(e.hProcess, &rc) && rc == code, "%s: exit code %lu", what, rc);
    CloseHandle(e.hProcess);
    const WCHAR *base = wcsrchr(image, L'\\');
    CHECK(base && !_wcsicmp(base + 1, started), "%s starts %ls", what, image);
}
static void set_class(const WCHAR *key, const WCHAR *value)
{
    WCHAR k[200];
    swprintf(k, 200, L"Software\\Classes\\%ls", key);
    CHECK(RegSetValueW(HKEY_CURRENT_USER, k, REG_SZ, value, 0) == 0, "%ls", k);
}
static void test_start(void)
{
    static const WCHAR *const copies[] = { L"c.exe", L"d.scr", L"two.com", L"two.exe", L"x.ttdde", L"cmd.exe" };
    WCHAR cmd[MAX_PATH + 20];
    SHELLEXECUTEINFOW e;
    GetTempPathW(MAX_PATH, dir);
    wcscat(dir, L"tt_start_1440");
    CreateDirectoryW(dir, NULL);
    for (int i = 0; i < 6; i++) CHECK(CopyFileW(self, in_dir(copies[i]), FALSE), "%ls: %lu", copies[i], GetLastError());
    start("full path, c without its extension", in_dir(L"c"), NULL, L"c.exe", 77);
    start("full path, c.exe", in_dir(L"c.exe"), NULL, L"c.exe", 77);
    start("full path, d without its extension .scr", in_dir(L"d"), NULL, NULL, 0);
    start("full path, nothing there", in_dir(L"missing"), NULL, NULL, 0);
    start("bare name c in lpDirectory", L"c", dir, L"c.exe", 77);
    start("full path, two.com and two.exe", in_dir(L"two"), NULL, L"two.com", 77);
    /* a bare name the search path has: that program, not the one in lpDirectory (not recorded: stays as it was) */
    ZeroMemory(&e, sizeof e);
    e.cbSize = sizeof e; e.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    e.lpFile = L"cmd"; e.lpDirectory = dir; e.lpParameters = L"/c exit 5"; e.nShow = SW_HIDE;
    BOOL ran = ShellExecuteExW(&e);
    CHECK(ran && e.hProcess, "cmd: %d, error %lu", ran, GetLastError());
    if (e.hProcess) {
        WCHAR image[MAX_PATH] = L"";
        DWORD n = MAX_PATH, rc = 0;
        QueryFullProcessImageNameW(e.hProcess, 0, image, &n);
        CHECK(WaitForSingleObject(e.hProcess, 20000) == WAIT_OBJECT_0 && GetExitCodeProcess(e.hProcess, &rc) && rc == 5, "cmd: exit code %lu, %ls", rc, image);
        CloseHandle(e.hProcess);
    }
    /* the program runs, but nobody answers the conversation: SE_ERR_DDEFAIL (29), not SE_ERR_DDEBUSY (30) */
    swprintf(cmd, MAX_PATH + 20, L"\"%ls\" child", self);
    set_class(L".ttdde", L"TitaniaDde1440");
    set_class(L"TitaniaDde1440\\shell\\open\\command", cmd);
    set_class(L"TitaniaDde1440\\shell\\open\\ddeexec", L"[open(\"%1\")]");
    set_class(L"TitaniaDde1440\\shell\\open\\ddeexec\\application", L"TitaniaNobody1440");
    BOOL ok = shell_start(in_dir(L"x.ttdde"), NULL, &e);
    DWORD err = GetLastError();
    CHECK(!ok && err == ERROR_DDE_FAIL && (INT_PTR)e.hInstApp == 29, "DDE: %d, error %lu, hInstApp %Id", ok, err, (INT_PTR)e.hInstApp);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\.ttdde");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaDde1440");
    for (int i = 0; i < 6; i++) DeleteFileW(in_dir(copies[i]));
    RemoveDirectoryW(dir);
}

/* ---- notify */
#include <pshpack1.h>
typedef struct { LPITEMIDLIST pidl; BOOL recursive; } Entry;   /* SHChangeNotifyEntry of ShlObj_core.h */
#include <poppack.h>
C_ASSERT(sizeof(Entry) == sizeof(void *) + 4);
static int notified;
static LRESULT CALLBACK notify_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 1) { notified++; return 0; }
    return DefWindowProcW(w, m, wp, lp);
}
static void test_notify(void)
{
    WCHAR temp[MAX_PATH], name[3][MAX_PATH], file[MAX_PATH + 8];
    Entry e[3];
    WNDCLASSW wc = { .lpfnWndProc = notify_proc, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"tt_notify_1440" };
    RegisterClassW(&wc);
    HWND w = CreateWindowW(L"tt_notify_1440", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(w, "CreateWindow");
    GetTempPathW(MAX_PATH, temp);
    for (int i = 0; i < 3; i++) {
        swprintf(name[i], MAX_PATH, L"%lstt_notify_%d", temp, i);
        CreateDirectoryW(name[i], NULL);
        e[i].pidl = ILCreateFromPathW(name[i]);
        e[i].recursive = i == 1;
        CHECK(e[i].pidl, "ILCreateFromPath");
    }
    ULONG id = SHChangeNotifyRegister(w, SHCNRF_ShellLevel, SHCNE_CREATE, WM_APP + 1, 3, (const SHChangeNotifyEntry *)e);
    CHECK(id, "SHChangeNotifyRegister");
    for (int i = 0; i < 3; i++) {
        notified = 0;
        swprintf(file, MAX_PATH + 8, L"%ls\\a.txt", name[i]);
        SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSH, file, NULL);
        CHECK(notified == 1, "folder %d: %d notifications", i, notified);
        swprintf(file, MAX_PATH + 8, L"%ls\\b\\a.txt", name[i]);
        SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSH, file, NULL);
        CHECK(notified == 1 + (i == 1), "below folder %d: %d notifications", i, notified);
    }
    SHChangeNotifyDeregister(id);
    for (int i = 0; i < 3; i++) { ILFree(e[i].pidl); RemoveDirectoryW(name[i]); }
    DestroyWindow(w);
}

/* ---- title */
static WNDPROC old_proc;
static LRESULT reported;
static LRESULT CALLBACK title_proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    return m == WM_GETTEXTLENGTH ? reported : CallWindowProcW(old_proc, w, m, wp, lp);
}
static void test_title(void)
{
    static const struct { const WCHAR *cls; DWORD id; } windows[] = { { L"STATIC", OBJID_WINDOW }, { L"BUTTON", OBJID_CLIENT }, { L"EDIT", OBJID_CLIENT } };
    static const LRESULT lengths[] = { 3, 5000, INT_MAX - 1, INT_MAX, -1 };   /* "&Go" has 3 */
    VARIANT v = { .vt = VT_I4 };
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (int i = 0; i < 3; i++) {
        HWND w = CreateWindowW(windows[i].cls, L"&Go", WS_POPUP, 0, 0, 50, 20, NULL, NULL, NULL, NULL);
        IAccessible *a = NULL;
        CHECK(w && AccessibleObjectFromWindow(w, windows[i].id, &IID_IAccessible, (void **)&a) == S_OK && a, "%ls", windows[i].cls);
        if (!a) continue;
        old_proc = (WNDPROC)SetWindowLongPtrW(w, GWLP_WNDPROC, (LONG_PTR)title_proc);
        for (int j = 0; j < 5; j++) {
            BSTR name = NULL, key = NULL, value = NULL;
            printf("%ls, length %Id\n", windows[i].cls, lengths[j]);   /* which one ended the process */
            fflush(stdout);
            reported = lengths[j];
            HRESULT hn = IAccessible_get_accName(a, v, &name), hk = IAccessible_get_accKeyboardShortcut(a, v, &key), hv = IAccessible_get_accValue(a, v, &value);
            if (j < 2) {   /* the text is what the window gives, however long it said it is */
                if (i == 0) CHECK(hn == S_OK && name && !wcscmp(name, L"Go"), "name %#lx %ls", hn, name ? name : L"-");
                if (i == 1) CHECK(hn == S_OK && name && !wcscmp(name, L"Go"), "name %#lx %ls", hn, name ? name : L"-");
                if (i == 1) CHECK(hk == S_OK && key && SysStringLen(key) == 5, "key %#lx %ls", hk, key ? key : L"-");
                if (i == 2) CHECK(hv == S_OK && value && !wcscmp(value, L"&Go") && SysStringLen(value) == 3, "value %#lx %ls", hv, value ? value : L"-");
            }
            SysFreeString(name); SysFreeString(key); SysFreeString(value);
        }
        IAccessible_Release(a);
        DestroyWindow(w);
    }
    CoUninitialize();
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "child")) return 77;
    const char *only = argc > 1 ? argv[1] : "";
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (!*only || !strcmp(only, "context")) test_context();
    if (!*only || !strcmp(only, "start")) test_start();
    if (!*only || !strcmp(only, "notify")) test_notify();
    if (!*only || !strcmp(only, "title")) test_title();
    if (!fails) printf("TEST_COM_CLASSES_1440 OK\n");
    return fails != 0;
}
