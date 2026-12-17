/* Wave 1059, stub burn-down wave 6: shell32's Windows 11 ordinal-only exports that answered E_NOTIMPL or failed.
 *  1. #78 OleStrToStrN, #79 StrToOleStrN, #163 StrToOleStr: NT WCHAR copies (counts, truncation, bad input).
 *  2. #158 PathGetExtension: the extension after its dot, or the terminating NUL.
 *  3. #58 ParseField: INF-style "key=f1,f2" fields (key, quotes, "" escapes, white space, truncation, missing field).
 *  4. #209 Int64ToString / #210 LargeIntegerToString: plain and NUMBERFMT-formatted text, truncation, bad buffers.
 *  5. #525 RealDriveTypeFlags / #65 InvalidateDriveType: the drive type; out-of-range drives.
 *  6. #95 SHLogILFromFSIL, #186 ILGetDisplayNameEx (full / item / in-folder names, bad type, bad arguments).
 *  7. #181 RegisterShellHook: register, task manager window, deregister, unknown type, bad window.
 *  8. #70 SHCreateDefClassObject: the factory, its CreateInstance / LockServer rules and the DLL reference count.
 *  9. #653 PathProcessCommand: quoted and unquoted programs, shortest / longest / no directories, quotes, arguments,
 *     relative names, PATH search, sizes, failures.
 * 10. i386: every export pops exactly its stdcall arguments.
 * Prints WAVE_1059 OK. */
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static HMODULE shell32;
static FARPROC ord(int n) { return GetProcAddress(shell32, MAKEINTRESOURCEA(n)); }

static void test_ole_strings(void)
{
    /* NT: LPTSTR is WCHAR, all three are WCHAR copies returning the characters copied */
    int (WINAPI *ole_to_str)(LPWSTR, int, LPCWSTR, int) = (void *)ord(78);
    int (WINAPI *str_to_ole_n)(LPWSTR, int, LPCWSTR, int) = (void *)ord(79);
    int (WINAPI *str_to_ole)(LPWSTR, LPCWSTR) = (void *)ord(163);
    CHECK(ole_to_str && str_to_ole_n && str_to_ole);
    if (!ole_to_str || !str_to_ole_n || !str_to_ole) return;
    static const WCHAR uni[] = L"hello \u00e4\u00f6\u00fc";
    WCHAR w[16];
    int (WINAPI *copyn[2])(LPWSTR, int, LPCWSTR, int) = { ole_to_str, str_to_ole_n };
    for (int i = 0; i < 2; i++) {
        memset(w, 0x55, sizeof w);
        CHECK(copyn[i](w, 16, uni, -1) == 9 && !wcscmp(w, uni));
        CHECK(copyn[i](w, 16, uni, 3) == 3 && !wcscmp(w, L"hel"));          /* cchIn characters */
        CHECK(copyn[i](w, 16, uni, 0) == 0 && w[0] == 0);
        CHECK(copyn[i](w, 8, uni, -1) == 7 && !wcscmp(w, L"hello \u00e4")); /* truncated, NUL in cchOut */
        CHECK(copyn[i](w, 1, uni, -1) == 0 && w[0] == 0);
        w[0] = 'z';
        CHECK(copyn[i](w, 0, uni, -1) == 0 && w[0] == 'z');
        CHECK(copyn[i](w, -1, uni, -1) == 0 && w[0] == 'z');
        CHECK(copyn[i](NULL, 16, uni, -1) == 0);
        CHECK(copyn[i](w, 16, NULL, -1) == 0 && w[0] == 'z');
        CHECK(copyn[i](w, 16, (LPCWSTR)(ULONG_PTR)1, -1) == 0);
    }
    WCHAR big[MAX_PATH];
    CHECK(str_to_ole(big, uni) == 9 && !wcscmp(big, uni));
    CHECK(str_to_ole(big, L"") == 0 && big[0] == 0);
    big[0] = 'z';
    CHECK(str_to_ole(big, NULL) == 0 && big[0] == 'z');
    CHECK(str_to_ole(NULL, uni) == 0);
}

static void test_path_get_extension(void)
{
    LPWSTR (WINAPI *get_ext)(LPCWSTR, DWORD, DWORD) = (void *)ord(158);
    CHECK(get_ext != NULL);
    if (!get_ext) return;
    static const WCHAR with[] = L"C:\\dir.d\\file.txt", none[] = L"C:\\dir.d\\noext", dot[] = L"name.";
    CHECK(get_ext(with, 0, 0) == with + 14 && !wcscmp(get_ext(with, 0, 0), L"txt"));
    CHECK(get_ext(none, 0, 0) == none + wcslen(none));                /* the terminating NUL */
    CHECK(get_ext(dot, 0, 0) == dot + 5 && *get_ext(dot, 0, 0) == 0);
    CHECK(get_ext(NULL, 0, 0) == NULL);
    CHECK(get_ext((LPCWSTR)(ULONG_PTR)1, 0, 0) == NULL);             /* unreadable path */
}

static void test_parse_field(void)
{
    BOOL (WINAPI *parse)(LPCWSTR, int, LPWSTR, int) = (void *)ord(58);
    CHECK(parse != NULL);
    if (!parse) return;
    static const WCHAR line[] = L"key = one, \"two,2\" ,  three  ";
    WCHAR buf[32];
    CHECK(parse(line, 0, buf, 32) && !wcscmp(buf, L"key"));
    CHECK(parse(line, 1, buf, 32) && !wcscmp(buf, L"one"));
    CHECK(parse(line, 2, buf, 32) && !wcscmp(buf, L"two,2"));
    CHECK(parse(line, 3, buf, 32) && !wcscmp(buf, L"three"));
    buf[0] = 'z';
    CHECK(!parse(line, 4, buf, 32) && buf[0] == 0);                  /* no such field: emptied */
    CHECK(parse(line, 3, buf, 3) && !wcscmp(buf, L"th"));            /* iBufLen counts the NUL */
    CHECK(parse(line, 3, buf, 1) && buf[0] == 0);
    CHECK(parse(L"\"a\"\"b\",c", 1, buf, 32) && !wcscmp(buf, L"a\"b"));   /* "" in quotes is a quote */
    CHECK(parse(L"\"k=v\",x", 1, buf, 32) && !wcscmp(buf, L"k=v"));        /* quoted '=' is no key */
    CHECK(parse(L"a,b", 2, buf, 32) && !wcscmp(buf, L"b"));               /* no key: fields from the start */
    buf[0] = 'z';
    CHECK(!parse(L"a,b", 0, buf, 32) && buf[0] == 'z');                   /* no '=': no key, buffer untouched */
    CHECK(!parse(NULL, 1, buf, 32));
    CHECK(!parse(line, 1, NULL, 32));
    CHECK(parse(L"\"k=v\" = f1", 0, buf, 32) && !wcscmp(buf, L"k=v"));    /* quoted '=' stays in the key */
    CHECK(parse(L"\"k=v\" = f1", 1, buf, 32) && !wcscmp(buf, L"f1"));
    buf[0] = 'z';
    CHECK(!parse(L"\"k=v\",x", 0, buf, 32) && buf[0] == 'z');
    CHECK(parse(L"\"k=v\",x", 2, buf, 32) && !wcscmp(buf, L"x"));
    buf[0] = 'z';
    CHECK(!parse(line, 1, buf, 0) && buf[0] == 'z');                      /* no room for the NUL: untouched */
    CHECK(!parse(line, 1, buf, -1) && buf[0] == 'z');
    CHECK(!parse(line, -1, buf, 32) && buf[0] == 'z');
}

typedef struct { UINT NumDigits, LeadingZero, Grouping; LPWSTR lpDecimalSep, lpThousandSep; UINT NegativeOrder; } numfmt;

static void test_number_strings(void)
{
    int (WINAPI *i64)(LONGLONG, LPWSTR, UINT, BOOL, const numfmt *, DWORD) = (void *)ord(209);
    int (WINAPI *li)(const LARGE_INTEGER *, LPWSTR, UINT, BOOL, const numfmt *, DWORD) = (void *)ord(210);
    CHECK(i64 && li);
    if (!i64 || !li) return;
    WCHAR buf[64], ref[64];
    numfmt nf = { 0, 0, 3, (LPWSTR)L".", (LPWSTR)L",", 1 };
    CHECK(i64(-1234567, buf, 64, FALSE, NULL, 0) == 8 && !wcscmp(buf, L"-1234567"));
    CHECK(i64(0, buf, 64, FALSE, NULL, 0) == 1 && !wcscmp(buf, L"0"));
    CHECK(i64(0x7FFFFFFFFFFFFFFFLL, buf, 64, FALSE, NULL, 0) == 19 && !wcscmp(buf, L"9223372036854775807"));
    CHECK(i64((LONGLONG)0x8000000000000000ULL, buf, 64, FALSE, NULL, 0) == 20 && !wcscmp(buf, L"-9223372036854775808"));
    CHECK(i64(-1234567, buf, 4, FALSE, NULL, 0) == 3 && !wcscmp(buf, L"-12"));      /* truncated, NUL-terminated */
    CHECK(i64(1234567, buf, 64, TRUE, &nf, 0x3F) == 9 && !wcscmp(buf, L"1,234,567"));
    CHECK(i64(-1234567, buf, 64, TRUE, &nf, 0x3F) == 10 && !wcscmp(buf, L"-1,234,567"));
    nf.NumDigits = 2;
    nf.lpThousandSep = (LPWSTR)L".";
    nf.lpDecimalSep = (LPWSTR)L",";
    CHECK(i64(1234, buf, 64, TRUE, &nf, 0x3F) == 8 && !wcscmp(buf, L"1.234,00"));
    SetLastError(0xdead);
    CHECK(i64(1234567, buf, 5, TRUE, &nf, 0x3F) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    /* no NUMBERFMT: the user locale, as GetNumberFormatW formats it */
    int n = GetNumberFormatW(LOCALE_USER_DEFAULT, 0, L"1234", NULL, ref, 64);
    CHECK(n > 0 && i64(1234, buf, 64, TRUE, NULL, 0x3F) == n - 1 && !wcscmp(buf, ref));
    CHECK(i64(5, NULL, 64, FALSE, NULL, 0) == 0);
    CHECK(i64(5, buf, 0, FALSE, NULL, 0) == 0);

    LARGE_INTEGER v;
    v.QuadPart = 987654321;
    nf.NumDigits = 0;
    nf.lpThousandSep = (LPWSTR)L",";
    CHECK(li(&v, buf, 64, FALSE, NULL, 0) == 9 && !wcscmp(buf, L"987654321"));
    CHECK(li(&v, buf, 64, TRUE, &nf, 0x3F) == 11 && !wcscmp(buf, L"987,654,321"));
    CHECK(li(NULL, buf, 64, FALSE, NULL, 0) == 0);
}

static void test_drive_type(void)
{
    int (WINAPI *flags)(int, BOOL) = (void *)ord(525);
    int (WINAPI *invalidate)(int) = (void *)ord(65);
    CHECK(flags && invalidate);
    if (!flags || !invalidate) return;
    CHECK(flags(2, FALSE) == (int)GetDriveTypeW(L"C:\\"));
    CHECK(flags(2, TRUE) == (int)GetDriveTypeW(L"C:\\"));
    CHECK(flags(26, FALSE) == DRIVE_NO_ROOT_DIR);
    CHECK(flags(-1, FALSE) == DRIVE_NO_ROOT_DIR);
    CHECK(invalidate(2) == 0);
    CHECK(invalidate(-1) == 0);
    CHECK(flags(2, FALSE) == (int)GetDriveTypeW(L"C:\\"));
}

static void test_idlists(void)
{
    LPITEMIDLIST (WINAPI *log_il)(LPCITEMIDLIST) = (void *)ord(95);
    BOOL (WINAPI *name_ex)(IShellFolder *, LPCITEMIDLIST, LPWSTR, int) = (void *)ord(186);
    CHECK(log_il && name_ex);
    if (!log_il || !name_ex) return;
    WCHAR win[MAX_PATH], buf[MAX_PATH];
    UINT n = GetWindowsDirectoryW(win, MAX_PATH);
    CHECK(n > 3);
    LPITEMIDLIST pidl = ILCreateFromPathW(win);
    CHECK(pidl != NULL);
    if (!pidl) return;

    LPITEMIDLIST logical = log_il(pidl);
    CHECK(logical != NULL && logical != pidl && ILIsEqual(logical, pidl));
    ILFree(logical);
    CHECK(log_il(NULL) == NULL);

    CHECK(name_ex(NULL, pidl, buf, 0) && !_wcsicmp(buf, win));       /* ILGDN_FULLNAME: the parsing name */
    const WCHAR *leaf = wcsrchr(win, '\\') + 1;
    CHECK(name_ex(NULL, pidl, buf, 1) && !_wcsicmp(buf, leaf));      /* ILGDN_ITEMONLY */
    CHECK(name_ex(NULL, pidl, buf, 2) && !_wcsicmp(buf, leaf));      /* ILGDN_INFOLDER */
    IShellFolder *desktop = NULL;
    CHECK(SHGetDesktopFolder(&desktop) == S_OK && desktop);
    if (desktop) {
        CHECK(name_ex(desktop, pidl, buf, 0) && !_wcsicmp(buf, win));
        CHECK(name_ex(desktop, pidl, buf, 1) && !_wcsicmp(buf, leaf));
        IShellFolder_Release(desktop);
    }
    buf[0] = 'z';
    CHECK(!name_ex(NULL, pidl, buf, 3) && buf[0] == 0);              /* unknown type */
    buf[0] = 'z';
    CHECK(!name_ex(NULL, NULL, buf, 0) && buf[0] == 0);
    CHECK(!name_ex(NULL, pidl, NULL, 0));
    SHITEMID empty = { 0 };
    CHECK(name_ex(NULL, (LPCITEMIDLIST)&empty, buf, 1) && buf[0]);   /* the desktop's own name */
    ILFree(pidl);
}

static void test_shell_hook(void)
{
    BOOL (WINAPI *hook)(HWND, DWORD) = (void *)ord(181);
    HWND (WINAPI *get_taskman)(void) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "GetTaskmanWindow");
    HWND (WINAPI *set_taskman)(HWND) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "SetTaskmanWindow");
    CHECK(hook && get_taskman && set_taskman);
    if (!hook || !get_taskman || !set_taskman) return;
    HWND hwnd = CreateWindowExW(0, L"STATIC", L"w1059", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL);
    if (!hwnd) return;
    HWND old = get_taskman();
    CHECK(hook(hwnd, 1));                     /* RSH_REGISTER */
    CHECK(hook(hwnd, 0));                     /* RSH_DEREGISTER */
    CHECK(!hook(hwnd, 0));                    /* not registered any more */
    CHECK(hook(hwnd, 3) && get_taskman() == hwnd);   /* RSH_REGISTER_TASKMAN */
    CHECK(hook(hwnd, 0));
    CHECK(!hook(hwnd, 4));                    /* unknown type */
    SetLastError(0xdead);
    CHECK(!hook((HWND)(ULONG_PTR)0xdead0, 1) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
    set_taskman(old);
    DestroyWindow(hwnd);
}

/* ------------------------------------------------------------ SHCreateDefClassObject */
static LONG created, made_unknown;
static const GUID iid_thing = { 0x1059, 0x1, 0x2, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static const GUID iid_other = { 0x1059, 0x3, 0x4, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static HRESULT WINAPI create_cb(IUnknown *outer, REFIID riid, void **ppv)
{
    InterlockedIncrement(&created);
    if (outer) return E_UNEXPECTED;
    if (IsEqualGUID(riid, &IID_IUnknown)) made_unknown++;
    *ppv = (void *)(ULONG_PTR)0x1059;
    return S_OK;
}

static void test_def_class_object(void)
{
    HRESULT (WINAPI *create)(REFIID, void **, void *, LONG *, REFIID) = (void *)ord(70);
    CHECK(create != NULL);
    if (!create) return;
    LONG dll_refs = 0;
    void *pv = (void *)1;
    CHECK(create(&IID_IUnknown, &pv, create_cb, &dll_refs, NULL) == E_NOINTERFACE && pv == NULL);
    CHECK(create(&IID_IClassFactory, NULL, create_cb, &dll_refs, NULL) == E_POINTER);
    pv = (void *)1;
    CHECK(create(&IID_IClassFactory, &pv, NULL, &dll_refs, NULL) == E_INVALIDARG && pv == NULL);
    CHECK(dll_refs == 0);

    IClassFactory *cf = NULL;
    CHECK(create(&IID_IClassFactory, (void **)&cf, create_cb, &dll_refs, &iid_thing) == S_OK && cf);
    if (!cf) return;
    CHECK(dll_refs == 1);
    void *obj = NULL;
    CHECK(IClassFactory_CreateInstance(cf, NULL, &iid_thing, &obj) == S_OK && obj == (void *)(ULONG_PTR)0x1059);
    CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, &obj) == S_OK && made_unknown == 1);
    obj = (void *)1;
    CHECK(IClassFactory_CreateInstance(cf, NULL, &iid_other, &obj) == E_NOINTERFACE && obj == NULL);
    obj = (void *)1;
    CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)cf, &iid_thing, &obj) == CLASS_E_NOAGGREGATION && obj == NULL);
    CHECK(IClassFactory_CreateInstance(cf, NULL, &iid_thing, NULL) == E_POINTER);
    CHECK(created == 2);
    CHECK(IClassFactory_LockServer(cf, TRUE) == S_OK && dll_refs == 2);
    CHECK(IClassFactory_LockServer(cf, FALSE) == S_OK && dll_refs == 1);
    IUnknown *unk = NULL;
    CHECK(IClassFactory_QueryInterface(cf, &IID_IUnknown, (void **)&unk) == S_OK && unk == (IUnknown *)cf);
    if (unk) IUnknown_Release(unk);
    void *other = (void *)1;
    CHECK(IClassFactory_QueryInterface(cf, &iid_other, &other) == E_NOINTERFACE && other == NULL);
    CHECK(IClassFactory_Release(cf) == 0 && dll_refs == 0);

    /* no riidInst: any interface goes to the callback; no DLL count */
    CHECK(create(&IID_IClassFactory, (void **)&cf, create_cb, NULL, NULL) == S_OK && cf);
    if (cf) {
        CHECK(IClassFactory_CreateInstance(cf, NULL, &iid_other, &obj) == S_OK && created == 3);
        CHECK(IClassFactory_LockServer(cf, TRUE) == S_OK);
        CHECK(IClassFactory_Release(cf) == 0);
    }
}

/* ------------------------------------------------------------ PathProcessCommand */
static void make_file(const WCHAR *path)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}

static void test_process_command(void)
{
    LONG (WINAPI *ppc)(LPCWSTR, LPWSTR, int, DWORD) = (void *)ord(653);
    CHECK(ppc != NULL);
    if (!ppc) return;
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], app[MAX_PATH], sub[MAX_PATH], spaced[MAX_PATH], cmd[2 * MAX_PATH];
    WCHAR buf[2 * MAX_PATH], want[2 * MAX_PATH], cwd[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsw1059_%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL));
    swprintf(app, MAX_PATH, L"%ls\\app.exe", dir);
    swprintf(sub, MAX_PATH, L"%ls\\a", dir);
    swprintf(spaced, MAX_PATH, L"%ls\\a b.exe", dir);
    make_file(app);
    make_file(spaced);
    CHECK(CreateDirectoryW(sub, NULL));

    /* unquoted, no flags: the program alone; the size with its NUL, NULL buffer or not */
    swprintf(cmd, 2 * MAX_PATH, L"%ls  arg1 arg2", app);
    LONG need = (LONG)wcslen(app) + 1;
    CHECK(ppc(cmd, NULL, 0, 0) == need);
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 0) == need && !_wcsicmp(buf, app));
    CHECK(ppc(cmd, buf, need, 0) == need && !_wcsicmp(buf, app));          /* exactly enough */
    buf[0] = 'z';
    CHECK(ppc(cmd, buf, need - 1, 0) == -1 && buf[0] == 'z');             /* too small: untouched */
    /* PPCF_ADDARGUMENTS (with PPCF_ADDQUOTES): the rest of the line after one space */
    swprintf(want, 2 * MAX_PATH, L"%ls arg1 arg2", app);
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 3) == (LONG)wcslen(want) + 1 && !_wcsicmp(buf, want));
    /* quoted program: quotes kept only with PPCF_ADDQUOTES and a space in the path */
    swprintf(cmd, 2 * MAX_PATH, L"\"%ls\" -x", spaced);
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 0) == (LONG)wcslen(spaced) + 1 && !_wcsicmp(buf, spaced));
    swprintf(want, 2 * MAX_PATH, L"\"%ls\"", spaced);
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 1) == (LONG)wcslen(want) + 1 && !_wcsicmp(buf, want));
    swprintf(want, 2 * MAX_PATH, L"\"%ls\" -x", spaced);
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 3) == (LONG)wcslen(want) + 1 && !_wcsicmp(buf, want));
    /* unquoted with a space: "<dir>\a" (a directory) is the shortest name, unless directories are excluded or the
     * longest is wanted */
    swprintf(cmd, 2 * MAX_PATH, L"%ls -x", spaced);
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 0) > 0 && !_wcsicmp(buf, sub));
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 0x10) > 0 && !_wcsicmp(buf, spaced));
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 0x80) > 0 && !_wcsicmp(buf, spaced));
    swprintf(want, 2 * MAX_PATH, L"\"%ls\" -x", spaced);
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 0x10 | 3) > 0 && !_wcsicmp(buf, want));
    /* relative names are qualified against the current directory */
    GetCurrentDirectoryW(MAX_PATH, cwd);
    CHECK(SetCurrentDirectoryW(dir));
    CHECK(ppc(L"app.exe /q", buf, 2 * MAX_PATH, 0) == need && !_wcsicmp(buf, app));
    CHECK(ppc(L"\"app.exe\"", buf, 2 * MAX_PATH, 0) == need && !_wcsicmp(buf, app));
    SetCurrentDirectoryW(cwd);
    /* a bare program name: found along PATH with its extension */
    LONG r = ppc(L"cmd /c exit", buf, 2 * MAX_PATH, 0);
    size_t bl = wcslen(buf);
    CHECK(r > 8 && (size_t)r == bl + 1 && !_wcsicmp(buf + bl - 8, L"\\cmd.exe"));
    /* failures */
    CHECK(ppc(L"C:\\no\\such\\program.exe arg", buf, 2 * MAX_PATH, 0) == -1);
    CHECK(ppc(L"\"C:\\no\\such\\program.exe\"", buf, 2 * MAX_PATH, 0) == -1);
    CHECK(ppc(L"\"\"", buf, 2 * MAX_PATH, 0) == -1);
    CHECK(ppc(L"", buf, 2 * MAX_PATH, 0) == -1);
    CHECK(ppc(NULL, buf, 2 * MAX_PATH, 0) == -1);
    swprintf(cmd, 2 * MAX_PATH, L"%ls", sub);
    CHECK(ppc(cmd, buf, 2 * MAX_PATH, 0x10) == -1);                      /* only a directory */

    DeleteFileW(app);
    DeleteFileW(spaced);
    RemoveDirectoryW(sub);
    CHECK(RemoveDirectoryW(dir));
}

#ifdef __i386__
static void test_i386_arity(void)
{
    static const struct { int ord; int n; } calls[] = {
        { 58, 4 }, { 65, 1 }, { 70, 5 }, { 78, 4 }, { 79, 4 }, { 95, 1 }, { 158, 3 }, { 163, 2 }, { 181, 2 },
        { 186, 4 }, { 209, 7 }, { 210, 6 }, { 525, 2 }, { 653, 4 },
    };
    for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++) {
        unsigned args[8] = { 0 };
        FARPROC fn = ord(calls[i].ord);
        CHECK(fn != NULL);
        if (!fn) continue;
        int drift = abi32_esp_drift((const void *)fn, args, calls[i].n, 0, NULL);
        if (drift) printf("ordinal %d: esp drift %d\n", calls[i].ord, drift);
        CHECK(drift == 0);
    }
}
#endif

int main(void)
{
    shell32 = LoadLibraryA("shell32.dll");
    CHECK(shell32 != NULL);
    if (!shell32) return 1;
    CHECK(SUCCEEDED(CoInitialize(NULL)));
    test_ole_strings();
    test_path_get_extension();
    test_parse_field();
    test_number_strings();
    test_drive_type();
    test_idlists();
    test_shell_hook();
    test_def_class_object();
    test_process_command();
#ifdef __i386__
    test_i386_arity();
#endif
    CoUninitialize();
    if (fails) { printf("WAVE_1059 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1059 OK\n");
    return 0;
}
