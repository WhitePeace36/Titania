/*
 * oracle_pass11.h - Oracle pass 11: shell/path/URL/.lnk, credentials/ASN.1/KDF, legacy IPC, fibers + setjmp,
 * NT and cabinet compression. Included by errcode_oracle.c before main(); entry point: probe_pass11_all().
 * LastError is reported only where the API defines it (P11_END_NG / P11_END_BOOL reset it otherwise).
 */
#include <setjmp.h>
#include <malloc.h>

#ifdef _MSC_VER
#define P11_NOINLINE __declspec(noinline)
#else
#define P11_NOINLINE __attribute__((noinline))
#endif
#define P11_N(a) (sizeof(a) / sizeof((a)[0]))
#define P11_FN(dll, ret, name, args) \
    typedef ret (WINAPI *p11_t_##name) args; \
    p11_t_##name p_##name = (p11_t_##name)gpa(dll, #name)
/* Member idx of COM object o; the variadic part lists the argument types after `this`. */
#define P11_M(o, idx, ...) ((HRESULT (WINAPI *)(void *, __VA_ARGS__))(*(void ***)(o))[idx])
#define P11_BEGIN(id, need) if (!(need)) printf("%s\tSKIP\t-\t-\t\n", id); else PROBE_BEGIN(id)
#define P11_END_NG() SetLastError(GLE_SENTINEL); PROBE_END()
#define P11_END_BOOL() if (_ret) SetLastError(GLE_SENTINEL); PROBE_END()
#define P11_ID(...) snprintf(id, sizeof(id), __VA_ARGS__)
#define P11_X(...) snprintf(_extra, sizeof(_extra), __VA_ARGS__)

/* Append printable ASCII of w to a 128-byte _extra ('~' = CR/LF, '?' = other). */
static void p11_w(char *out, const WCHAR *w)
{
    size_t n = strlen(out);
    for (; w && *w && n < 126; w++)
        out[n++] = (*w >= 0x20 && *w < 0x7f) ? (char)*w : (*w == L'\r' || *w == L'\n') ? '~' : '?';
    out[n] = 0;
}

static void p11_hex(char *out, const BYTE *b, size_t cb)
{
    size_t n = strlen(out);
    for (size_t i = 0; i < cb && n < 125; i++) n += (size_t)snprintf(out + n, 128 - n, "%02x", b[i]);
}

static int p11_ends(const WCHAR *s, const WCHAR *suffix)
{
    size_t a = wcslen(s), b = wcslen(suffix);
    return a >= b && lstrcmpiW(s + a - b, suffix) == 0;
}

static void p11_release(void *o)
{
    if (o) ((ULONG (WINAPI *)(void *))(*(void ***)o)[2])(o);
}

static WCHAR p11_path[MAX_PATH];

static const WCHAR *p11_tmp(const WCHAR *tail)
{
    swprintf(p11_path, MAX_PATH, L"%ls\\tt_p11_%lu%ls", g_tmp_dir, (unsigned long)GetCurrentProcessId(), tail);
    return p11_path;
}

static int p11_write_file(const WCHAR *path, const void *data, DWORD cb)
{
    DWORD w = 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (cb) WriteFile(h, data, cb, &w, NULL);
    CloseHandle(h);
    return w == cb;
}

/* ================================================================== 1. shell */
static void p11_shell_path(void)
{
    char id[64];
    P11_FN("shlwapi.dll", BOOL, PathCanonicalizeW, (LPWSTR, LPCWSTR));
    P11_FN("shlwapi.dll", LPWSTR, PathCombineW, (LPWSTR, LPCWSTR, LPCWSTR));
    P11_FN("shlwapi.dll", BOOL, PathMatchSpecW, (LPCWSTR, LPCWSTR));

    static const WCHAR *const canon[] = {
        L"C:\\a\\..\\b", L"C:\\a\\.\\b", L"C:\\..", L"C:\\a\\..\\..\\..\\b", L"a\\..", L"..", L"",
        L"\\\\srv\\share\\..\\x", L"C:\\a\\b.", L"C:", L"/a/../b", L"\\\\?\\C:\\a\\..\\b" };
    for (unsigned i = 0; i < P11_N(canon); i++) {
        P11_ID("p11.shell.canon.%02u", i);
        P11_BEGIN(id, p_PathCanonicalizeW);
            WCHAR b[MAX_PATH] = { 0 };
            _ret = p_PathCanonicalizeW(b, canon[i]) ? 1 : 0;
            p11_w(_extra, b);
        P11_END_NG();
    }
    P11_BEGIN("p11.shell.canon.null_src", p_PathCanonicalizeW);
        WCHAR b[MAX_PATH] = { L'x', 0 };
        _ret = p_PathCanonicalizeW(b, NULL) ? 1 : 0;
        P11_X("b0=%x", b[0]);
    P11_END_BOOL();
    P11_BEGIN("p11.shell.canon.null_dst", p_PathCanonicalizeW);
        _ret = p_PathCanonicalizeW(NULL, L"C:\\a") ? 1 : 0;
    P11_END_BOOL();

    static const WCHAR *const comb[][2] = {
        { L"C:\\a", L"b" }, { L"C:\\a\\", L"b" }, { L"C:\\a", L"\\b" }, { L"C:\\a", L"D:\\b" }, { L"C:\\a", L"..\\b" },
        { L"C:\\a", L"" }, { L"", L"b" }, { L"C:\\a", L"\\\\srv\\sh" }, { NULL, L"b\\..\\c" }, { L"C:\\a", NULL }, { NULL, NULL } };
    for (unsigned i = 0; i < P11_N(comb); i++) {
        P11_ID("p11.shell.combine.%02u", i);
        P11_BEGIN(id, p_PathCombineW);
            WCHAR b[MAX_PATH] = { L'x', 0 };
            _ret = p_PathCombineW(b, comb[i][0], comb[i][1]) == b;
            p11_w(_extra, b);
        P11_END_NG();
    }

    static const WCHAR *const spec[][2] = {
        { L"a.txt", L"*.txt" }, { L"A.TXT", L"*.txt" }, { L"a.txt", L"*.doc;*.txt" }, { L"a.txt", L"*.doc; *.txt" },
        { L"a", L"*.*" }, { L"a.txt", L"?.txt" }, { L"ab.txt", L"?.txt" }, { L"", L"*" }, { L"a.txt", L"" },
        { L"abc", L"a*c" } };
    for (unsigned i = 0; i < P11_N(spec); i++) {
        P11_ID("p11.shell.match.%02u", i);
        P11_BEGIN(id, p_PathMatchSpecW);
            _ret = p_PathMatchSpecW(spec[i][0], spec[i][1]) ? 1 : 0;
        P11_END_NG();
    }
    P11_FN("shlwapi.dll", LPWSTR, PathFindExtensionW, (LPCWSTR));
    static const WCHAR *const ext[] = { L"C:\\a.b\\c.txt", L"C:\\a.b\\c", L"a.tar.gz", L".hidden", L"a.", L"a.b c", L"" };
    for (unsigned i = 0; i < P11_N(ext); i++) {
        P11_ID("p11.shell.ext.%02u", i);
        P11_BEGIN(id, p_PathFindExtensionW);
            LPWSTR r = p_PathFindExtensionW(ext[i]);
            _ret = r != NULL;
            p11_w(_extra, r);
        P11_END_NG();
    }
}

static void p11_shell_pathcch(void)
{
    char id[64];
    P11_FN("kernelbase.dll", HRESULT, PathCchCanonicalizeEx, (PWSTR, size_t, PCWSTR, ULONG));
    P11_FN("kernelbase.dll", HRESULT, PathCchCombineEx, (PWSTR, size_t, PCWSTR, PCWSTR, ULONG));

    static const struct { const WCHAR *in; size_t cch; ULONG fl; } can[] = {
        { L"C:\\a\\..\\b", 260, 0 }, { L"C:\\a\\..\\..\\b", 260, 0 }, { L"\\\\?\\C:\\a\\.\\b", 260, 0 },
        { L"\\\\?\\UNC\\s\\h\\..\\x", 260, 0 }, { L"C:\\a.", 260, 0 }, { L"a\\..", 260, 0 }, { L"", 260, 0 },
        { L"C:\\a", 260, 0x20 }, { L"C:\\a", 260, 0x10 }, { L"C:\\a", 260, 0x1 }, { L"C:\\a\\b", 4, 0 },
        { L"C:\\a", 0, 0 }, { NULL, 260, 0 }, { L"C:\\a", 260, 0x2 }, { L"C:\\a", 260, 0x80000000u },
        { L"C:\\*\\x", 260, 0 } };
    for (unsigned i = 0; i < P11_N(can); i++) {
        P11_ID("p11.shell.cch.canon.%02u", i);
        P11_BEGIN(id, p_PathCchCanonicalizeEx);
            WCHAR b[MAX_PATH] = { L'x', 0 };
            _ret = (uint32_t)p_PathCchCanonicalizeEx(b, can[i].cch, can[i].in, can[i].fl);
            p11_w(_extra, b);
        P11_END_NG();
    }
    static const struct { const WCHAR *a, *b; size_t cch; } com[] = {
        { L"C:\\a", L"b", 260 }, { L"C:\\a", L"\\b", 260 }, { L"C:\\a", L"D:\\b", 260 }, { L"C:\\a", L"..\\..\\b", 260 },
        { NULL, L"b", 260 }, { L"C:\\a", NULL, 260 }, { NULL, NULL, 260 }, { L"C:\\a", L"bcd", 5 },
        { L"\\\\s\\h", L"x", 260 }, { L"", L"", 260 } };
    for (unsigned i = 0; i < P11_N(com); i++) {
        P11_ID("p11.shell.cch.combine.%02u", i);
        P11_BEGIN(id, p_PathCchCombineEx);
            WCHAR b[MAX_PATH] = { L'x', 0 };
            _ret = (uint32_t)p_PathCchCombineEx(b, com[i].cch, com[i].a, com[i].b, 0);
            p11_w(_extra, b);
        P11_END_NG();
    }
}

static void p11_shell_url(void)
{
    char id[64];
    typedef HRESULT (WINAPI *p11_url4)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    P11_FN("shlwapi.dll", HRESULT, UrlCombineW, (LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD));
    P11_FN("shlwapi.dll", BOOL, UrlIsW, (LPCWSTR, int));

    static const struct { const char *fn; const WCHAR *in; DWORD fl; } u[] = {
        { "UrlCanonicalizeW", L"http://a/b/../c", 0 }, { "UrlCanonicalizeW", L"http://a/b/./c", 0 },
        { "UrlCanonicalizeW", L"HTTP://WWW.Example.COM/Path", 0 }, { "UrlCanonicalizeW", L"http://a/b c", 0x20000000 },
        { "UrlCanonicalizeW", L"http://a/b c", 0x04000000 }, { "UrlCanonicalizeW", L"http://a/%41%20", 0x10000000 },
        { "UrlCanonicalizeW", L"file://c:\\a\\..\\b", 0 }, { "UrlCanonicalizeW", L"c:\\a b\\c", 0 },
        { "UrlCanonicalizeW", L"http://a:80/", 0 }, { "UrlCanonicalizeW", L"mailto:x@y", 0 },
        { "UrlCanonicalizeW", L"http://a/b?q=1#f", 0 }, { "UrlCanonicalizeW", L"http://a/b/../../..", 0 },
        { "UrlCanonicalizeW", L"", 0 }, { "UrlCanonicalizeW", L"http://a/b/../c", 0x08000000 },
        { "UrlCanonicalizeW", L"http://a/%zz%", 0x1000 }, { "UrlCanonicalizeW", L"http://a/\xfc", 0x20040000 },
        { "UrlCanonicalizeW", L"file:///c:/a%20b", 0x00010000 }, { "UrlCanonicalizeW", L"a/b", 0 },
        { "UrlCreateFromPathW", L"C:\\a b\\c", 0 }, { "UrlCreateFromPathW", L"\\\\srv\\share\\x", 0 },
        { "UrlCreateFromPathW", L"a\\b", 0 }, { "UrlCreateFromPathW", L"C:", 0 }, { "UrlCreateFromPathW", L"", 0 },
        { "UrlCreateFromPathW", L"http://x", 0 }, { "UrlCreateFromPathW", L"C:\\a%20#b", 0 },
        { "PathCreateFromUrlW", L"file:///C:/a%20b", 0 }, { "PathCreateFromUrlW", L"file://C:/a", 0 },
        { "PathCreateFromUrlW", L"file://srv/share/x", 0 }, { "PathCreateFromUrlW", L"file:C:/a", 0 },
        { "PathCreateFromUrlW", L"file:///C|/a", 0 }, { "PathCreateFromUrlW", L"http://x", 0 },
        { "PathCreateFromUrlW", L"", 0 } };
    for (unsigned i = 0; i < P11_N(u); i++) {
        p11_url4 fn = (p11_url4)gpa("shlwapi.dll", u[i].fn);
        P11_ID("p11.shell.url.%s.%02u", u[i].fn, i);
        P11_BEGIN(id, fn);
            WCHAR in[64] = { 0 }, b[MAX_PATH] = { 0 };
            DWORD n = MAX_PATH;
            wcscpy(in, u[i].in);
            _ret = (uint32_t)fn(in, b, &n, u[i].fl);
            P11_X("n=%lu ", (unsigned long)n);
            p11_w(_extra, b);
        P11_END_NG();
    }
    static const char *const uf[] = { "UrlCanonicalizeW", "UrlCreateFromPathW" };
    for (unsigned i = 0; i < P11_N(uf); i++) {
        p11_url4 fn = (p11_url4)gpa("shlwapi.dll", uf[i]);
        P11_ID("p11.shell.url.%s.smallbuf", uf[i]);
        P11_BEGIN(id, fn);
            WCHAR b[4] = { 0 };
            DWORD n = 3;
            _ret = (uint32_t)fn(L"C:\\abc\\def", b, &n, 0);
            P11_X("n=%lu", (unsigned long)n);
        P11_END_NG();
        P11_ID("p11.shell.url.%s.null", uf[i]);
        P11_BEGIN(id, fn);
            DWORD n = 0;
            _ret = (uint32_t)fn(NULL, NULL, &n, 0);
        P11_END_NG();
    }

    /* RFC 3986 5.4 reference resolution */
    static const WCHAR *const rel[] = { L"g:h", L"g", L"./g", L"g/", L"/g", L"//g", L"?y", L"g?y", L"#s", L"g#s",
        L"..", L"../g", L"../../g", L"", L"../../../g" };
    for (unsigned i = 0; i < P11_N(rel); i++) {
        P11_ID("p11.shell.url.combine.%02u", i);
        P11_BEGIN(id, p_UrlCombineW);
            WCHAR b[MAX_PATH] = { 0 };
            DWORD n = MAX_PATH;
            _ret = (uint32_t)p_UrlCombineW(L"http://a/b/c/d;p?q", rel[i], b, &n, 0);
            p11_w(_extra, b);
        P11_END_NG();
    }
    static const struct { const WCHAR *u; int k; } is[] = { { L"http://x", 0 }, { L"x", 0 }, { L"mailto:x", 1 },
        { L"http://x", 1 }, { L"about:x", 2 }, { L"file:///c:/x", 3 }, { L"c:\\x", 3 }, { L"http://x/", 5 },
        { L"http://x/a", 5 }, { L"http://x?q", 6 }, { L"http://x", 99 } };
    for (unsigned i = 0; i < P11_N(is); i++) {
        P11_ID("p11.shell.url.is.%02u", i);
        P11_BEGIN(id, p_UrlIsW);
            _ret = p_UrlIsW(is[i].u, is[i].k) ? 1 : 0;
        P11_END_NG();
    }
}

/* CSIDL_WINDOWS..., SHCreateItemFromParsingName, associations, ShellExecuteExW */
typedef struct {
    DWORD cbSize; ULONG fMask; HWND hwnd; LPCWSTR lpVerb, lpFile, lpParameters, lpDirectory; int nShow;
    HINSTANCE hInstApp; void *lpIDList; LPCWSTR lpClass; HKEY hkeyClass; DWORD dwHotKey; HANDLE hIcon, hProcess;
} p11_shexec;

static void p11_shell_items(void)
{
    char id[64];
    P11_FN("shell32.dll", HRESULT, SHGetFolderPathW, (HWND, int, HANDLE, DWORD, LPWSTR));
    P11_FN("shell32.dll", HRESULT, SHCreateItemFromParsingName, (PCWSTR, void *, const GUID *, void **));
    P11_FN("shell32.dll", BOOL, ShellExecuteExW, (p11_shexec *));
    P11_FN("shlwapi.dll", HRESULT, AssocQueryStringW, (DWORD, DWORD, LPCWSTR, LPCWSTR, LPWSTR, DWORD *));
    P11_FN("ole32.dll", void, CoTaskMemFree, (void *));
    static const GUID iid_item = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };

    static const struct { const char *tag; int csidl; DWORD fl; const WCHAR *suffix; } fold[] = {
        { "windows", 0x24, 0, L"C:\\Windows" }, { "system", 0x25, 0, L"C:\\Windows\\system32" },
        { "systemx86", 0x29, 0, L"C:\\Windows\\SysWOW64" }, { "pf", 0x26, 0, L"C:\\Program Files" },
        { "pfx86", 0x2a, 0, L"C:\\Program Files (x86)" },
        { "appdata", 0x1a, 0, L"\\AppData\\Roaming" }, { "local", 0x1c, 0, L"\\AppData\\Local" },
        { "common_appdata", 0x23, 0, L"C:\\ProgramData" },
        { "bad_7fff", 0x7fff, 0, L"" }, { "bad_ff", 0xff, 0, L"" },
        { "windows_default", 0x24, 1, L"C:\\Windows" }, { "bad_type", 0x24, 2, L"C:\\Windows" } };
    for (unsigned i = 0; i < P11_N(fold); i++) {
        P11_ID("p11.shell.folder.%s", fold[i].tag);
        P11_BEGIN(id, p_SHGetFolderPathW);
            WCHAR b[MAX_PATH] = { 0 };
            _ret = (uint32_t)p_SHGetFolderPathW(NULL, fold[i].csidl, NULL, fold[i].fl, b);
            P11_X("set=%d suffix=%d", b[0] != 0, p11_ends(b, fold[i].suffix));
        P11_END_NG();
    }

    static const struct { const char *tag; const WCHAR *p; } parse[] = {
        { "windir", L"C:\\Windows" }, { "slash", L"C:/Windows" }, { "trailing", L"C:\\Windows\\" }, { "root", L"C:\\" },
        { "missing", L"C:\\tt_p11_missing" }, { "missing_deep", L"C:\\tt_p11_missing\\x" }, { "empty", L"" },
        { "null", NULL }, { "bare", L"tt_p11_missing" }, { "this_pc", L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}" },
        { "bad_clsid", L"::{00000000-0000-0000-0000-000000000000}" } };
    for (unsigned i = 0; i < P11_N(parse); i++) {
        P11_ID("p11.shell.item.%s", parse[i].tag);
        P11_BEGIN(id, p_SHCreateItemFromParsingName);
            void *it = NULL;
            _ret = (uint32_t)p_SHCreateItemFromParsingName(parse[i].p, NULL, &iid_item, &it);
            P11_X("obj=%d", it != NULL);
            p11_release(it);
        P11_END_NG();
    }
    void *win = NULL, *win2 = NULL;
    if (p_SHCreateItemFromParsingName) {
        p_SHCreateItemFromParsingName(L"C:\\Windows", NULL, &iid_item, &win);
        p_SHCreateItemFromParsingName(L"C:\\Windows", NULL, &iid_item, &win2);
    }
    static const struct { const char *tag; DWORD sigdn; } names[] = {
        { "normal", 0 }, { "parse_rel", 0x80018001u }, { "parse_abs", 0x80028000u }, { "edit_rel", 0x80031001u },
        { "edit_abs", 0x8004c000u }, { "fspath", 0x80058000u }, { "url", 0x80068000u } };
    for (unsigned i = 0; i < P11_N(names); i++) {
        P11_ID("p11.shell.item.name.%s", names[i].tag);
        P11_BEGIN(id, win);
            WCHAR *s = NULL;
            _ret = (uint32_t)P11_M(win, 5, DWORD, WCHAR **)(win, names[i].sigdn, &s);
            p11_w(_extra, s);
            if (s) p_CoTaskMemFree(s);
        P11_END_NG();
    }
    P11_BEGIN("p11.shell.item.attr", win);
        DWORD a = 0;
        _ret = (uint32_t)P11_M(win, 6, DWORD, DWORD *)(win, 0x60000000u, &a); /* SFGAO_FOLDER | SFGAO_FILESYSTEM */
        P11_X("a=%lx", (unsigned long)(a & 0x60000000u));
    P11_END_NG();
    P11_BEGIN("p11.shell.item.parent", win);
        void *par = NULL;
        WCHAR *s = NULL;
        _ret = (uint32_t)P11_M(win, 4, void **)(win, &par);
        if (par) P11_M(par, 5, DWORD, WCHAR **)(par, 0x80058000u, &s);
        p11_w(_extra, s);
        if (s) p_CoTaskMemFree(s);
        p11_release(par);
    P11_END_NG();
    P11_BEGIN("p11.shell.item.compare_equal", win && win2);
        int order = 99;
        _ret = (uint32_t)P11_M(win, 7, void *, DWORD, int *)(win, win2, 0x10000000u, &order);
        P11_X("order=%d", order);
    P11_END_NG();
    p11_release(win2);
    p11_release(win);

    /* 2 EXECUTABLE, 3 FRIENDLYDOCNAME, 20 PROGID; strings of .exe only (the others depend on installed programs) */
    static const struct { const char *tag; const WCHAR *ext; } exts[] = {
        { "txt", L".txt" }, { "exe", L".exe" }, { "none", L".nonexistent_tt_ext_999" } };
    static const DWORD as[] = { 2, 3 };
    for (unsigned i = 0; i < P11_N(exts); i++) {
        for (unsigned j = 0; j < P11_N(as); j++) {
            P11_ID("p11.shell.assoc.%s.%lu", exts[i].tag, (unsigned long)as[j]);
            P11_BEGIN(id, p_AssocQueryStringW);
                WCHAR b[MAX_PATH] = { 0 };
                DWORD n = MAX_PATH;
                _ret = (uint32_t)p_AssocQueryStringW(0, as[j], exts[i].ext, NULL, b, &n);
                if (i == 1) p11_w(_extra, b);
                else P11_X("set=%d", b[0] != 0);
            P11_END_NG();
        }
    }
    P11_BEGIN("p11.shell.assoc.size_query", p_AssocQueryStringW);
        DWORD n = 0;
        _ret = (uint32_t)p_AssocQueryStringW(0, 20, L".exe", NULL, NULL, &n);
        P11_X("n=%lu", (unsigned long)n);
    P11_END_NG();
    P11_BEGIN("p11.shell.assoc.smallbuf", p_AssocQueryStringW);
        WCHAR b[4] = { 0 };
        DWORD n = 3;
        _ret = (uint32_t)p_AssocQueryStringW(0, 20, L".exe", NULL, b, &n);
        P11_X("n=%lu", (unsigned long)n);
    P11_END_NG();
    P11_BEGIN("p11.shell.assoc.bad_str", p_AssocQueryStringW);
        WCHAR b[MAX_PATH] = { 0 };
        DWORD n = MAX_PATH;
        _ret = (uint32_t)p_AssocQueryStringW(0, 0x7fff, L".exe", NULL, b, &n);
    P11_END_NG();
    P11_BEGIN("p11.shell.assoc.null", p_AssocQueryStringW);
        WCHAR b[MAX_PATH] = { 0 };
        DWORD n = MAX_PATH;
        _ret = (uint32_t)p_AssocQueryStringW(0, 1, NULL, NULL, b, &n);
    P11_END_NG();
    static const struct { const char *tag; DWORD cb; const WCHAR *verb, *file; } ex[] = {
        { "missing_file", sizeof(p11_shexec), NULL, L"C:\\tt_p11_missing.exe" },
        { "missing_dir", sizeof(p11_shexec), L"open", L"C:\\tt_p11_missing\\a.txt" },
        { "bad_verb", sizeof(p11_shexec), L"tt_bogus_verb", g_tmp_file }, { "bad_size", 0, NULL, L"C:\\tt_p11_missing.exe" } };
    for (unsigned i = 0; i < P11_N(ex); i++) {
        P11_ID("p11.shell.exec.%s", ex[i].tag);
        P11_BEGIN(id, p_ShellExecuteExW);
            p11_shexec se;
            memset(&se, 0, sizeof(se));
            se.cbSize = ex[i].cb;
            se.fMask = 0x400; /* SEE_MASK_FLAG_NO_UI */
            se.lpVerb = ex[i].verb;
            se.lpFile = ex[i].file;
            _ret = p_ShellExecuteExW(&se) ? 1 : 0;
            P11_X("inst=%lu", (unsigned long)(uintptr_t)se.hInstApp);
        P11_END_BOOL();
    }
}

static void p11_shell_lnk(void)
{
    char id[64];
    WCHAR lnkpath[MAX_PATH], badpath[MAX_PATH];
    P11_FN("ole32.dll", HRESULT, CoCreateInstance, (const GUID *, void *, DWORD, const GUID *, void **));
    static const GUID clsid = { 0x00021401, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_lw = { 0x000214f9, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_la = { 0x000214ee, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_pf = { 0x0000010b, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_ps = { 0x00000109, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID iid_dl = { 0x45e2b4ae, 0xb1c3, 0x11d0, { 0xb9, 0x2f, 0x00, 0xa0, 0xc9, 0x03, 0x12, 0xe1 } };
    static const GUID iid_st = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
    static const GUID iid_no = { 0xdeadbeef, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
    const struct { const char *tag; const GUID *iid; } qi[] = { { "shelllinkw", &iid_lw }, { "shelllinka", &iid_la },
        { "persistfile", &iid_pf }, { "persiststream", &iid_ps }, { "datalist", &iid_dl }, { "propstore", &iid_st },
        { "bogus", &iid_no } };
    void *lnk[2] = { NULL, NULL }, *pf[2] = { NULL, NULL };

    wcscpy(lnkpath, p11_tmp(L".lnk"));
    wcscpy(badpath, p11_tmp(L"_bad.lnk"));
    p11_write_file(badpath, "this is not a shell link, only some text that fills a header's worth of bytes......", 82);
    for (unsigned i = 0; i < P11_N(qi); i++) {
        P11_ID("p11.shell.lnk.create.%s", qi[i].tag);
        P11_BEGIN(id, p_CoCreateInstance);
            void *o = NULL;
            _ret = (uint32_t)p_CoCreateInstance(&clsid, NULL, 1, qi[i].iid, &o);
            P11_X("obj=%d", o != NULL);
            p11_release(o);
        P11_END_NG();
    }
    for (unsigned k = 0; k < 2; k++) {
        if (p_CoCreateInstance && SUCCEEDED(p_CoCreateInstance(&clsid, NULL, 1, &iid_lw, &lnk[k])))
            P11_M(lnk[k], 0, const GUID *, void **)(lnk[k], &iid_pf, &pf[k]);
    }
    int ok = pf[0] && pf[1];
    /* stage 0: fresh, 1: set in memory, 2: reloaded from disk */
    for (unsigned st = 0; st < 3; st++) {
        static const char *const stage[] = { "fresh", "mem", "loaded" };
        void *l = lnk[st == 2], *p = pf[st == 2];
        if (st == 1) {
            static const struct { const char *tag; unsigned idx; const WCHAR *v; } set[] = {
                { "path", 20, L"C:\\Windows\\notepad.exe" }, { "desc", 7, L"Titania P11 link" },
                { "workdir", 9, L"C:\\Windows" }, { "args", 11, L"-a \"b c\"" } };
            for (unsigned i = 0; i < P11_N(set); i++) {
                P11_ID("p11.shell.lnk.set.%s", set[i].tag);
                P11_BEGIN(id, ok);
                    _ret = (uint32_t)P11_M(l, set[i].idx, LPCWSTR)(l, set[i].v);
                P11_END_NG();
            }
            P11_BEGIN("p11.shell.lnk.set.hotkey", ok);
                _ret = (uint32_t)P11_M(l, 13, WORD)(l, 0x0641);
            P11_END_NG();
            P11_BEGIN("p11.shell.lnk.set.show", ok);
                _ret = (uint32_t)P11_M(l, 15, int)(l, SW_SHOWMINNOACTIVE);
            P11_END_NG();
        } else if (st == 2) {
            P11_BEGIN("p11.shell.lnk.save", ok);
                _ret = (uint32_t)P11_M(pf[0], 6, LPCWSTR, BOOL)(pf[0], lnkpath, TRUE);
            P11_END_NG();
            P11_BEGIN("p11.shell.lnk.file_header", ok);
                BYTE h[20] = { 0 };
                DWORD n = 0;
                HANDLE f = CreateFileW(lnkpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                _ret = f != INVALID_HANDLE_VALUE;
                if (_ret) { ReadFile(f, h, 20, &n, NULL); CloseHandle(f); }
                p11_hex(_extra, h, n);
            P11_END_NG();
            P11_BEGIN("p11.shell.lnk.saved_dirty", ok);
                _ret = (uint32_t)((HRESULT (WINAPI *)(void *))(*(void ***)pf[0])[4])(pf[0]);
            P11_END_NG();
            P11_BEGIN("p11.shell.lnk.load", ok);
                _ret = (uint32_t)P11_M(p, 5, LPCWSTR, DWORD)(p, lnkpath, 0);
            P11_END_NG();
        }
        static const struct { const char *tag; unsigned idx; } get[] = { { "desc", 6 }, { "workdir", 8 }, { "args", 10 } };
        for (unsigned i = 0; i < P11_N(get); i++) {
            P11_ID("p11.shell.lnk.%s.%s", stage[st], get[i].tag);
            P11_BEGIN(id, ok);
                WCHAR b[MAX_PATH] = { L'x', 0 };
                _ret = (uint32_t)P11_M(l, get[i].idx, LPWSTR, int)(l, b, MAX_PATH);
                p11_w(_extra, b);
            P11_END_NG();
        }
        P11_ID("p11.shell.lnk.%s.path", stage[st]);
        P11_BEGIN(id, ok);
            WCHAR b[MAX_PATH] = { L'x', 0 };
            _ret = (uint32_t)P11_M(l, 3, LPWSTR, int, void *, DWORD)(l, b, MAX_PATH, NULL, 4); /* SLGP_RAWPATH */
            p11_w(_extra, b);
        P11_END_NG();
        P11_ID("p11.shell.lnk.%s.hotkey_show", stage[st]);
        P11_BEGIN(id, ok);
            WORD hk = 0xffff;
            int show = -1;
            _ret = (uint32_t)P11_M(l, 12, WORD *)(l, &hk);
            P11_M(l, 14, int *)(l, &show);
            P11_X("hk=%x show=%d", hk, show);
        P11_END_NG();
        P11_ID("p11.shell.lnk.%s.dirty", stage[st]);
        P11_BEGIN(id, ok);
            _ret = (uint32_t)((HRESULT (WINAPI *)(void *))(*(void ***)p)[4])(p);
        P11_END_NG();
    }
    P11_BEGIN("p11.shell.lnk.roundtrip", ok);
        WCHAR b[MAX_PATH] = { 0 }, d[MAX_PATH] = { 0 }, a[MAX_PATH] = { 0 };
        P11_M(lnk[1], 3, LPWSTR, int, void *, DWORD)(lnk[1], b, MAX_PATH, NULL, 0);
        P11_M(lnk[1], 6, LPWSTR, int)(lnk[1], d, MAX_PATH);
        P11_M(lnk[1], 10, LPWSTR, int)(lnk[1], a, MAX_PATH);
        _ret = !lstrcmpiW(b, L"C:\\Windows\\notepad.exe") && !wcscmp(d, L"Titania P11 link") && !wcscmp(a, L"-a \"b c\"");
    P11_END_NG();
    P11_BEGIN("p11.shell.lnk.load_missing", ok);
        _ret = (uint32_t)P11_M(pf[1], 5, LPCWSTR, DWORD)(pf[1], L"C:\\tt_p11_missing.lnk", 0);
    P11_END_NG();
    P11_BEGIN("p11.shell.lnk.load_garbage", ok);
        _ret = (uint32_t)P11_M(pf[1], 5, LPCWSTR, DWORD)(pf[1], badpath, 0);
    P11_END_NG();
    for (unsigned k = 0; k < 2; k++) { p11_release(pf[k]); p11_release(lnk[k]); }
    DeleteFileW(lnkpath);
    DeleteFileW(badpath);
}

/* ================================================================== 2. cred */
typedef struct { LPWSTR Keyword; DWORD Flags, ValueSize; BYTE *Value; } p11_credattr;
typedef struct {
    DWORD Flags, Type; LPWSTR TargetName, Comment; FILETIME LastWritten; DWORD CredentialBlobSize; BYTE *CredentialBlob;
    DWORD Persist, AttributeCount; p11_credattr *Attributes; LPWSTR TargetAlias, UserName;
} p11_credw;
typedef struct { DWORD cb; BYTE *pb; } p11_blob;

#define P11_CRED L"TitaniaOracleP11_TestCred"

static void p11_cred_store(void)
{
    char id[64];
    P11_FN("advapi32.dll", BOOL, CredWriteW, (p11_credw *, DWORD));
    P11_FN("advapi32.dll", BOOL, CredReadW, (LPCWSTR, DWORD, DWORD, p11_credw **));
    P11_FN("advapi32.dll", BOOL, CredEnumerateW, (LPCWSTR, DWORD, DWORD *, p11_credw ***));
    P11_FN("advapi32.dll", BOOL, CredDeleteW, (LPCWSTR, DWORD, DWORD));
    P11_FN("advapi32.dll", void, CredFree, (void *));
    static BYTE big[2561];
    WCHAR target[] = P11_CRED, user[] = L"tt_user", comment[] = L"tt_comment", kw[] = L"tt_kw";
    BYTE blob[] = { 1, 2, 3, 4, 5 }, val[] = { 9, 8, 7 };
    p11_credattr at = { kw, 0, 3, val };
    const p11_credw base = { 0, 1, target, comment, { 0, 0 }, 5, blob, 1, 0, NULL, NULL, user };
    int have = p_CredWriteW && p_CredReadW && p_CredEnumerateW && p_CredDeleteW && p_CredFree;

    if (have) p_CredDeleteW(P11_CRED, 1, 0);
    P11_BEGIN("p11.cred.read.missing", have);
        p11_credw *c = NULL;
        _ret = p_CredReadW(P11_CRED, 1, 0, &c) ? 1 : 0;
        if (_ret) p_CredFree(c);
    P11_END_BOOL();
    P11_BEGIN("p11.cred.delete.missing", have);
        _ret = p_CredDeleteW(P11_CRED, 1, 0) ? 1 : 0;
    P11_END_BOOL();

    /* Every malformed write must fail without leaving a credential behind */
    static const char *const wtag[] = { "bad_type0", "bad_type99", "bad_persist0", "bad_persist9", "big_blob",
        "null_target", "bad_flags" };
    for (unsigned i = 0; i < P11_N(wtag); i++) {
        P11_ID("p11.cred.write.%s", wtag[i]);
        P11_BEGIN(id, have);
            p11_credw c = base;
            DWORD fl = 0;
            switch (i) {
            case 0: c.Type = 0; break;
            case 1: c.Type = 99; break;
            case 2: c.Persist = 0; break;
            case 3: c.Persist = 9; break;
            case 4: c.CredentialBlob = big; c.CredentialBlobSize = sizeof(big); break;
            case 5: c.TargetName = NULL; break;
            default: fl = 0x80000000u; break;
            }
            _ret = p_CredWriteW(&c, fl) ? 1 : 0;
        P11_END_BOOL();
        if (have) p_CredDeleteW(P11_CRED, 1, 0);
    }

    P11_BEGIN("p11.cred.write.ok", have);
        p11_credw c = base;
        _ret = p_CredWriteW(&c, 0) ? 1 : 0;
    P11_END_BOOL();
    static const struct { const char *tag; const WCHAR *t; DWORD type, fl; } rd[] = {
        { "ok", P11_CRED, 1, 0 }, { "other_case", L"TITANIAORACLEP11_TESTCRED", 1, 0 }, { "bad_type0", P11_CRED, 0, 0 },
        { "bad_type99", P11_CRED, 99, 0 }, { "other_type", P11_CRED, 2, 0 }, { "bad_flags", P11_CRED, 1, 1 }, { "null_target", NULL, 1, 0 } };
    for (unsigned i = 0; i < P11_N(rd); i++) {
        P11_ID("p11.cred.read.%s", rd[i].tag);
        P11_BEGIN(id, have);
            p11_credw *c = NULL;
            _ret = p_CredReadW(rd[i].t, rd[i].type, rd[i].fl, &c) ? 1 : 0;
            if (_ret) {
                P11_X("f=%lx t=%lu p=%lu a=%lu blob=%d user=%d comment=%d ", (unsigned long)c->Flags, (unsigned long)c->Type,
                      (unsigned long)c->Persist, (unsigned long)c->AttributeCount,
                      c->CredentialBlobSize == 5 && !memcmp(c->CredentialBlob, blob, 5),
                      c->UserName && !wcscmp(c->UserName, user), c->Comment && !wcscmp(c->Comment, comment));
                p11_w(_extra, c->TargetName);
                p_CredFree(c);
            }
        P11_END_BOOL();
    }
    P11_BEGIN("p11.cred.write.overwrite_attr", have);
        p11_credw c = base, *r = NULL;
        c.CredentialBlobSize = 2;
        c.AttributeCount = 1;
        c.Attributes = &at;
        _ret = p_CredWriteW(&c, 0) ? 1 : 0;
        if (_ret && p_CredReadW(P11_CRED, 1, 0, &r)) {
            P11_X("blob=%lu n=%lu attr=%d", (unsigned long)r->CredentialBlobSize, (unsigned long)r->AttributeCount,
                  r->AttributeCount == 1 && r->Attributes[0].ValueSize == 3 && !memcmp(r->Attributes[0].Value, val, 3));
            p_CredFree(r);
        }
    P11_END_BOOL();
    P11_BEGIN("p11.cred.write.preserve_blob", have);
        p11_credw c = base, *r = NULL;
        c.CredentialBlobSize = 0;
        c.CredentialBlob = NULL;
        _ret = p_CredWriteW(&c, 1) ? 1 : 0;
        if (_ret && p_CredReadW(P11_CRED, 1, 0, &r)) {
            P11_X("blob=%lu", (unsigned long)r->CredentialBlobSize);
            p_CredFree(r);
        }
    P11_END_BOOL();
    static const struct { const char *tag; const WCHAR *filter; DWORD fl; } en[] = {
        { "prefix", L"TitaniaOracleP11_*", 0 }, { "exact", P11_CRED, 0 }, { "none", L"TitaniaOracleP11_No*", 0 }, { "bad_flags", L"TitaniaOracleP11_*", 0x80000000u } };
    for (unsigned i = 0; i < P11_N(en); i++) {
        P11_ID("p11.cred.enum.%s", en[i].tag);
        P11_BEGIN(id, have);
            DWORD n = 0;
            p11_credw **v = NULL;
            _ret = p_CredEnumerateW(en[i].filter, en[i].fl, &n, &v) ? 1 : 0;
            P11_X("n=%lu", (unsigned long)n);
            if (_ret) p_CredFree(v);
        P11_END_BOOL();
    }
    P11_BEGIN("p11.cred.delete.bad_type", have);
        _ret = p_CredDeleteW(P11_CRED, 0, 0) ? 1 : 0;
    P11_END_BOOL();
    P11_BEGIN("p11.cred.delete.ok", have);
        _ret = p_CredDeleteW(P11_CRED, 1, 0) ? 1 : 0;
    P11_END_BOOL();
    P11_BEGIN("p11.cred.delete.again", have);
        _ret = p_CredDeleteW(P11_CRED, 1, 0) ? 1 : 0;
    P11_END_BOOL();
    if (have) p_CredDeleteW(P11_CRED, 1, 0);

}

static void p11_cred_crypt(void)
{
    char id[64];
    P11_FN("crypt32.dll", BOOL, CryptStringToBinaryW, (LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *));
    P11_FN("crypt32.dll", BOOL, CryptBinaryToStringW, (const BYTE *, DWORD, DWORD, LPWSTR, DWORD *));
    P11_FN("crypt32.dll", BOOL, CryptEncodeObjectEx, (DWORD, LPCSTR, const void *, DWORD, void *, void *, DWORD *));
    P11_FN("crypt32.dll", BOOL, CryptDecodeObjectEx, (DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *));
    P11_FN("crypt32.dll", BOOL, PFXIsPFXBlob, (p11_blob *));
    P11_FN("crypt32.dll", void *, PFXImportCertStore, (p11_blob *, LPCWSTR, DWORD));

    static const struct { const char *tag; const WCHAR *s; DWORD fl; } dec[] = {
        { "b64", L"AQIDBAU=", 1 }, { "b64_nopad", L"AQIDBAU", 1 },
        { "b64_bad", L"AQ!DBAU=", 1 }, { "b64_strict_ok", L"AQIDBAU=", 0x20000001 }, { "b64_strict_bad", L"AQ!DBAU=", 0x20000001 },
        { "b64_empty", L"", 1 },
        { "hdr", L"-----BEGIN CERTIFICATE-----\r\nAQIDBAU=\r\n-----END CERTIFICATE-----\r\n", 0 },
        { "hdr_lead", L"junk\r\n-----BEGIN X-----\r\nAQIDBAU=\r\n-----END X-----\r\n", 0 }, { "hdr_none", L"AQIDBAU=", 0 },
        { "hdr_noend", L"-----BEGIN X-----\r\nAQIDBAU=\r\n", 0 }, { "hex", L"01 02 03 ff", 4 },
        { "hex_bad", L"01 zz", 4 }, { "hexraw", L"0102ff", 12 }, { "hexraw_bad", L"01 02 fg", 12 },
        { "hexany", L"0102ff", 8 }, { "any_b64", L"AQIDBAU=", 7 },
        { "any_hdr", L"-----BEGIN X-----\r\nAQIDBAU=\r\n-----END X-----\r\n", 7 },
        { "bad_flags", L"AQIDBAU=", 0x99 } };
    for (unsigned i = 0; i < P11_N(dec); i++) {
        P11_ID("p11.cred.str2bin.%s", dec[i].tag);
        P11_BEGIN(id, p_CryptStringToBinaryW);
            BYTE b[64] = { 0 };
            DWORD n = sizeof(b), skip = 99, fl = 99;
            _ret = p_CryptStringToBinaryW(dec[i].s, 0, dec[i].fl, b, &n, &skip, &fl) ? 1 : 0;
            if (_ret) {
                P11_X("n=%lu skip=%lu fl=%lx ", (unsigned long)n, (unsigned long)skip, (unsigned long)fl);
                p11_hex(_extra, b, n);
            }
        P11_END_BOOL();
    }
    P11_BEGIN("p11.cred.str2bin.size_query", p_CryptStringToBinaryW);
        DWORD n = 0;
        _ret = p_CryptStringToBinaryW(L"AQIDBAU=", 0, 1, NULL, &n, NULL, NULL) ? 1 : 0;
        P11_X("n=%lu", (unsigned long)n);
    P11_END_BOOL();
    P11_BEGIN("p11.cred.str2bin.smallbuf", p_CryptStringToBinaryW);
        BYTE b[2];
        DWORD n = 2;
        _ret = p_CryptStringToBinaryW(L"AQIDBAU=", 0, 1, b, &n, NULL, NULL) ? 1 : 0;
        P11_X("n=%lu", (unsigned long)n);
    P11_END_BOOL();
    P11_BEGIN("p11.cred.str2bin.null", p_CryptStringToBinaryW);
        DWORD n = 0;
        _ret = p_CryptStringToBinaryW(NULL, 0, 1, NULL, &n, NULL, NULL) ? 1 : 0;
    P11_END_BOOL();

    static const BYTE data[20] = { 0, 1, 2, 3, 0x41, 0x7f, 0x80, 0xff, 0xfb, 0xfe, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19 };
    static const struct { const char *tag; DWORD fl, cb; } enc[] = {
        { "hdr", 0, 5 }, { "b64", 1, 5 }, { "b64_nocrlf", 0x40000001, 5 }, { "binary", 2, 4 },
        { "hex", 4, 20 }, { "hexascii", 5, 4 },
        { "hexraw", 12, 20 }, { "hexraw_nocrlf", 0x4000000c, 20 }, { "b64uri", 13, 10 },
        { "empty", 1, 0 }, { "bad", 0x99, 5 } };
    for (unsigned i = 0; i < P11_N(enc); i++) {
        P11_ID("p11.cred.bin2str.%s", enc[i].tag);
        P11_BEGIN(id, p_CryptBinaryToStringW);
            WCHAR b[256] = { 0 };
            DWORD n = 256;
            _ret = p_CryptBinaryToStringW(data, enc[i].cb, enc[i].fl, b, &n) ? 1 : 0;
            if (_ret) P11_X("n=%lu ", (unsigned long)n);
            p11_w(_extra, b);
        P11_END_BOOL();
    }
    P11_BEGIN("p11.cred.bin2str.size_query", p_CryptBinaryToStringW);
        DWORD n = 0;
        _ret = p_CryptBinaryToStringW(data, 5, 1, NULL, &n) ? 1 : 0;
        P11_X("n=%lu", (unsigned long)n);
    P11_END_BOOL();
    P11_BEGIN("p11.cred.bin2str.smallbuf", p_CryptBinaryToStringW);
        WCHAR b[4];
        DWORD n = 4;
        _ret = p_CryptBinaryToStringW(data, 5, 1, b, &n) ? 1 : 0;
        P11_X("n=%lu", (unsigned long)n);
    P11_END_BOOL();

    /* ASN.1 struct types: 15 BASIC_CONSTRAINTS2, 25 OCTET_STRING, 27 INTEGER */
    struct { BOOL ca, has; DWORD len; } bc0 = { FALSE, FALSE, 0 }, bc1 = { TRUE, TRUE, 3 };
    int i0 = 0, i127 = 127, i128 = 128, ineg = -129, imax = 0x7fffffff;
    BYTE oct[3] = { 1, 2, 3 };
    p11_blob ob = { 3, oct };
    const struct { const char *tag; uintptr_t type; const void *v; } en[] = {
        { "bc2_false", 15, &bc0 }, { "bc2_ca_len", 15, &bc1 }, { "int0", 27, &i0 },
        { "int128", 27, &i128 }, { "intneg", 27, &ineg }, { "intmax", 27, &imax }, { "octet", 25, &ob },
        { "bad_type", 9999, &i0 } };
    for (unsigned i = 0; i < P11_N(en); i++) {
        P11_ID("p11.cred.asn1.enc.%s", en[i].tag);
        P11_BEGIN(id, p_CryptEncodeObjectEx);
            BYTE b[64] = { 0 };
            DWORD n = sizeof(b);
            _ret = p_CryptEncodeObjectEx(1, (LPCSTR)en[i].type, en[i].v, 0, NULL, b, &n) ? 1 : 0;
            if (_ret) p11_hex(_extra, b, n);
        P11_END_BOOL();
    }
    P11_BEGIN("p11.cred.asn1.enc.bad_encoding", p_CryptEncodeObjectEx);
        BYTE b[64];
        DWORD n = sizeof(b);
        _ret = p_CryptEncodeObjectEx(0, (LPCSTR)27, &i127, 0, NULL, b, &n) ? 1 : 0;
    P11_END_BOOL();
    P11_BEGIN("p11.cred.asn1.enc.bad_oid", p_CryptEncodeObjectEx);
        BYTE b[64];
        DWORD n = sizeof(b);
        _ret = p_CryptEncodeObjectEx(1, "1.2.3.4.5.6.7.8.9", &i127, 0, NULL, b, &n) ? 1 : 0;
    P11_END_BOOL();
    P11_BEGIN("p11.cred.asn1.enc.size_query", p_CryptEncodeObjectEx);
        DWORD n = 0;
        _ret = p_CryptEncodeObjectEx(1, (LPCSTR)25, &ob, 0, NULL, NULL, &n) ? 1 : 0;
        P11_X("n=%lu", (unsigned long)n);
    P11_END_BOOL();
    P11_BEGIN("p11.cred.asn1.enc.smallbuf", p_CryptEncodeObjectEx);
        BYTE b[2];
        DWORD n = 2;
        _ret = p_CryptEncodeObjectEx(1, (LPCSTR)25, &ob, 0, NULL, b, &n) ? 1 : 0;
        P11_X("n=%lu", (unsigned long)n);
    P11_END_BOOL();

    static const struct { const char *tag; uintptr_t type; BYTE b[10]; DWORD cb; } de[] = {
        { "int", 27, { 2, 1, 0x7f }, 3 }, { "int_neg", 27, { 2, 2, 0xff, 0x7f }, 4 }, { "int_trunc", 27, { 2, 4, 1 }, 3 },
        { "int_badtag", 27, { 4, 1, 1 }, 3 }, { "int_empty", 27, { 0 }, 0 },
        { "int_trailing", 27, { 2, 1, 5, 0xaa }, 4 },
        { "bc2_empty", 15, { 0x30, 0 }, 2 }, { "bc2_ca_len", 15, { 0x30, 6, 1, 1, 0xff, 2, 1, 3 }, 8 },
        { "bc2_bad", 15, { 0x30, 3, 2, 2 }, 4 }, { "octet", 25, { 4, 3, 1, 2, 3 }, 5 },
        { "octet_badlen", 25, { 4, 0x85, 1, 1, 1, 1, 1 }, 7 }, { "bad_type", 9999, { 2, 1, 1 }, 3 } };
    for (unsigned i = 0; i < P11_N(de); i++) {
        P11_ID("p11.cred.asn1.dec.%s", de[i].tag);
        P11_BEGIN(id, p_CryptDecodeObjectEx);
            union { int v; struct { BOOL ca, has; DWORD len; } bc; p11_blob o; BYTE raw[128]; } out;
            DWORD n = sizeof(out);
            memset(&out, 0, sizeof(out));
            _ret = p_CryptDecodeObjectEx(1, (LPCSTR)de[i].type, de[i].b, de[i].cb, 0, NULL, &out, &n) ? 1 : 0;
            if (_ret && de[i].type == 27) P11_X("v=%d n=%lu", out.v, (unsigned long)n);
            if (_ret && de[i].type == 15) P11_X("ca=%d has=%d len=%lu", out.bc.ca != 0, out.bc.has != 0, (unsigned long)out.bc.len);
            if (_ret && de[i].type == 25) { P11_X("cb=%lu ", (unsigned long)out.o.cb); p11_hex(_extra, out.o.pb, out.o.cb); }
        P11_END_BOOL();
    }
    P11_BEGIN("p11.cred.asn1.dec.smallbuf", p_CryptDecodeObjectEx);
        static const BYTE b[3] = { 2, 1, 5 };
        BYTE out[2];
        DWORD n = 2;
        _ret = p_CryptDecodeObjectEx(1, (LPCSTR)27, b, 3, 0, NULL, out, &n) ? 1 : 0;
        P11_X("n=%lu", (unsigned long)n);
    P11_END_BOOL();

    static BYTE junk[] = "this is certainly not a PFX", seq[] = { 0x30, 0x03, 0x02, 0x01, 0x03 },
                pfxhdr[] = { 0x30, 0x10, 0x02, 0x01, 0x03, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01 };
    p11_blob pb[] = { { sizeof(junk), junk }, { sizeof(seq), seq }, { sizeof(pfxhdr), pfxhdr }, { 0, NULL } };
    static const char *const pt[] = { "junk", "seq", "header_only", "empty" };
    for (unsigned i = 0; i < P11_N(pb); i++) {
        P11_ID("p11.cred.pfx.is.%s", pt[i]);
        P11_BEGIN(id, p_PFXIsPFXBlob);
            _ret = p_PFXIsPFXBlob(&pb[i]) ? 1 : 0;
        P11_END_NG();
        P11_ID("p11.cred.pfx.import.%s", pt[i]);
        P11_BEGIN(id, p_PFXImportCertStore);
            _ret = p_PFXImportCertStore(&pb[i], L"pw", 0) != NULL;
        P11_END_BOOL();
    }
}

typedef struct { ULONG cb, type; void *pv; } p11_bcbuf;
typedef struct { ULONG ver, n; p11_bcbuf *p; } p11_bcdesc;

static void p11_cred_kdf(void)
{
    char id[64];
    P11_FN("bcrypt.dll", NTSTATUS, BCryptOpenAlgorithmProvider, (void **, LPCWSTR, LPCWSTR, ULONG));
    P11_FN("bcrypt.dll", NTSTATUS, BCryptCloseAlgorithmProvider, (void *, ULONG));
    P11_FN("bcrypt.dll", NTSTATUS, BCryptDeriveKeyPBKDF2,
           (void *, const BYTE *, ULONG, const BYTE *, ULONG, ULONGLONG, BYTE *, ULONG, ULONG));
    P11_FN("bcrypt.dll", NTSTATUS, BCryptGenerateSymmetricKey, (void *, void **, BYTE *, ULONG, BYTE *, ULONG, ULONG));
    P11_FN("bcrypt.dll", NTSTATUS, BCryptSetProperty, (void *, LPCWSTR, BYTE *, ULONG, ULONG));
    P11_FN("bcrypt.dll", NTSTATUS, BCryptDestroyKey, (void *));
    P11_FN("bcrypt.dll", NTSTATUS, BCryptKeyDerivation, (void *, p11_bcdesc *, BYTE *, ULONG, ULONG *, ULONG));
    int have = p_BCryptOpenAlgorithmProvider && p_BCryptCloseAlgorithmProvider && p_BCryptDeriveKeyPBKDF2 &&
               p_BCryptGenerateSymmetricKey && p_BCryptSetProperty && p_BCryptDestroyKey && p_BCryptKeyDerivation;

    static const struct { const char *tag; const WCHAR *alg; ULONG oflags, cbpw, cbsalt, iter, cbout, flags; } kd[] = {
        { "sha256_c1", L"SHA256", 8, 8, 4, 1, 32, 0 }, { "sha256_c2", L"SHA256", 8, 8, 4, 2, 32, 0 },
        { "sha256_c4096", L"SHA256", 8, 8, 4, 4096, 32, 0 }, { "sha1_c1", L"SHA1", 8, 8, 4, 1, 20, 0 },
        { "sha512_c1", L"SHA512", 8, 8, 4, 1, 48, 0 },
        { "empty_pw", L"SHA256", 8, 0, 4, 1, 32, 0 },
        { "iter0", L"SHA256", 8, 8, 4, 0, 32, 0 }, { "out0", L"SHA256", 8, 8, 4, 1, 0, 0 },
        { "bad_flags", L"SHA256", 8, 8, 4, 1, 32, 1 }, { "no_hmac", L"SHA256", 0, 8, 4, 1, 32, 0 },
        { "aes_alg", L"AES", 0, 8, 4, 1, 32, 0 } };
    for (unsigned i = 0; i < P11_N(kd); i++) {
        P11_ID("p11.cred.pbkdf2.%s", kd[i].tag);
        P11_BEGIN(id, have);
            void *a = NULL;
            BYTE out[48] = { 0 };
            _ret = (uint32_t)p_BCryptOpenAlgorithmProvider(&a, kd[i].alg, NULL, kd[i].oflags);
            if (a) {
                _ret = (uint32_t)p_BCryptDeriveKeyPBKDF2(a, (const BYTE *)"password", kd[i].cbpw, (const BYTE *)"salt",
                                                         kd[i].cbsalt, kd[i].iter, out, kd[i].cbout, kd[i].flags);
                if (!_ret) p11_hex(_extra, out, kd[i].cbout);
                p_BCryptCloseAlgorithmProvider(a, 0);
            }
        P11_END_NG();
    }
    P11_BEGIN("p11.cred.pbkdf2.rfc_match", have);
        static const BYTE want[32] = { 0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8,
            0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b };
        void *a = NULL;
        BYTE out[32] = { 0 };
        if (!p_BCryptOpenAlgorithmProvider(&a, L"SHA256", NULL, 8)) {
            p_BCryptDeriveKeyPBKDF2(a, (const BYTE *)"password", 8, (const BYTE *)"salt", 4, 1, out, 32, 0);
            p_BCryptCloseAlgorithmProvider(a, 0);
        }
        _ret = !memcmp(out, want, 32);
    P11_END_NG();
    P11_BEGIN("p11.cred.pbkdf2.null_handle", have);
        BYTE out[32];
        _ret = (uint32_t)p_BCryptDeriveKeyPBKDF2(NULL, (const BYTE *)"p", 1, (const BYTE *)"s", 1, 1, out, 32, 0);
    P11_END_NG();
    P11_BEGIN("p11.cred.pbkdf2.pseudo_handle", have);
        BYTE out[32] = { 0 }; /* BCRYPT_HMAC_SHA256_ALG_HANDLE */
        _ret = (uint32_t)p_BCryptDeriveKeyPBKDF2((void *)(uintptr_t)0xb1, (const BYTE *)"password", 8, (const BYTE *)"salt", 4, 1, out, 32, 0);
        p11_hex(_extra, out, 32);
    P11_END_NG();

    /* BCryptKeyDerivation: buffer types 0 hash, 0xd label, 0xe context, 0xf salt, 0x10 iterations, 0x14 HKDF info */
    static WCHAR sha256[] = L"SHA256";
    static BYTE ikm[22], salt[13], info[10], label[] = "label", ctx[] = "context";
    static ULONGLONG iter = 2;
    for (unsigned i = 0; i < 22; i++) ikm[i] = 0x0b;
    for (unsigned i = 0; i < 13; i++) salt[i] = (BYTE)i;
    for (unsigned i = 0; i < 10; i++) info[i] = (BYTE)(0xf0 + i);
    p11_bcbuf b_hkdf[] = { { 10, 0x14, info } },
              b_pb[] = { { sizeof(sha256), 0, sha256 }, { 13, 0xf, salt }, { 8, 0x10, &iter } },
              b_sp[] = { { sizeof(sha256), 0, sha256 }, { 5, 0xd, label }, { 7, 0xe, ctx } };
    struct { const char *tag; const WCHAR *alg; p11_bcdesc d; ULONG cb; } kdf[] = {
        { "hkdf", L"HKDF", { 0, 1, b_hkdf }, 42 }, { "hkdf_noinfo", L"HKDF", { 0, 0, NULL }, 42 },
        { "pbkdf2", L"PBKDF2", { 0, 3, b_pb }, 32 },
        { "sp800_108", L"SP800_108_CTR_HMAC", { 0, 3, b_sp }, 32 },
        { "bogus_alg", L"TT_NO_KDF", { 0, 0, NULL }, 32 } };
    for (unsigned i = 0; i < P11_N(kdf); i++) {
        P11_ID("p11.cred.kdf.%s", kdf[i].tag);
        P11_BEGIN(id, have);
            void *a = NULL, *k = NULL;
            BYTE out[48] = { 0 };
            ULONG n = 0;
            NTSTATUS so = p_BCryptOpenAlgorithmProvider(&a, kdf[i].alg, NULL, 0), sk = 0, sh = 0, ss = 0;
            _ret = (uint32_t)so;
            if (a) {
                sk = p_BCryptGenerateSymmetricKey(a, &k, NULL, 0, ikm, 22, 0);
                _ret = (uint32_t)sk;
                if (k) {
                    if (i < 2) {
                        sh = p_BCryptSetProperty(k, L"HkdfHashAlgorithm", (BYTE *)sha256, sizeof(sha256), 0);
                        ss = p_BCryptSetProperty(k, L"HkdfSaltAndFinalize", salt, 13, 0);
                    }
                    _ret = (uint32_t)p_BCryptKeyDerivation(k, &kdf[i].d, out, kdf[i].cb, &n, 0);
                    p_BCryptDestroyKey(k);
                }
                p_BCryptCloseAlgorithmProvider(a, 0);
            }
            P11_X("h=%lx s=%lx n=%lu ", (unsigned long)sh, (unsigned long)ss, (unsigned long)n);
            p11_hex(_extra, out, n < 48 ? n : 48);
        P11_END_NG();
    }
    P11_BEGIN("p11.cred.kdf.hkdf_unfinalized", have);
        void *a = NULL, *k = NULL;
        BYTE out[32];
        ULONG n = 0;
        _ret = (uint32_t)p_BCryptOpenAlgorithmProvider(&a, L"HKDF", NULL, 0);
        if (a) {
            p_BCryptGenerateSymmetricKey(a, &k, NULL, 0, ikm, 22, 0);
            if (k) {
                _ret = (uint32_t)p_BCryptKeyDerivation(k, NULL, out, 32, &n, 0);
                p_BCryptDestroyKey(k);
            }
            p_BCryptCloseAlgorithmProvider(a, 0);
        }
    P11_END_NG();
}

/* ================================================================== 3. ipc */
static void p11_ipc_mailslot(void)
{
    char id[64];
    WCHAR name[64];
    HANDLE srv, cli;
    swprintf(name, 64, L"\\\\.\\mailslot\\tt_p11_%lu", (unsigned long)GetCurrentProcessId());

    static const struct { const char *tag; const WCHAR *n; } bad[] = { { "plain", L"tt_p11_slot" },
        { "root", L"\\\\.\\mailslot" }, { "root_slash", L"\\\\.\\mailslot\\" },
        { "empty", L"" }, { "file", L"C:\\tt_p11_slot" } };
    for (unsigned i = 0; i < P11_N(bad); i++) {
        P11_ID("p11.ipc.slot.create.%s", bad[i].tag);
        PROBE_BEGIN(id);
            HANDLE h = CreateMailslotW(bad[i].n, 0, 0, NULL);
            _ret = h != INVALID_HANDLE_VALUE;
            if (_ret) CloseHandle(h);
        P11_END_BOOL();
    }
    PROBE_BEGIN("p11.ipc.slot.open_noserver");
        HANDLE h = CreateFileW(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        _ret = h != INVALID_HANDLE_VALUE;
        if (_ret) CloseHandle(h);
    P11_END_BOOL();
    srv = CreateMailslotW(name, 64, 0, NULL);
    PROBE_BEGIN("p11.ipc.slot.create.ok");
        _ret = srv != INVALID_HANDLE_VALUE;
    P11_END_BOOL();
    PROBE_BEGIN("p11.ipc.slot.create.dup");
        HANDLE h = CreateMailslotW(name, 64, 0, NULL);
        _ret = h != INVALID_HANDLE_VALUE;
        DWORD e = GetLastError();
        if (_ret) CloseHandle(h);
        SetLastError(e);
    PROBE_END();
#define P11_SLOTINFO(idstr) \
    PROBE_BEGIN(idstr); \
        DWORD mx = 99, nx = 99, ct = 99, to = 99; \
        _ret = GetMailslotInfo(srv, &mx, &nx, &ct, &to) ? 1 : 0; \
        P11_X("max=%lu next=%lx count=%lu to=%lu", (unsigned long)mx, (unsigned long)nx, (unsigned long)ct, (unsigned long)to); \
    P11_END_BOOL()
    P11_SLOTINFO("p11.ipc.slot.info.empty");
    cli = CreateFileW(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    PROBE_BEGIN("p11.ipc.slot.open.ok");
        _ret = cli != INVALID_HANDLE_VALUE;
    P11_END_BOOL();
    static const struct { const char *tag; DWORD cb; } wr[] = { { "hello", 5 }, { "abc", 3 }, { "zero", 0 }, { "max", 64 }, { "over", 65 } };
    for (unsigned i = 0; i < P11_N(wr); i++) {
        P11_ID("p11.ipc.slot.write.%s", wr[i].tag);
        PROBE_BEGIN(id);
            static const char msg[66] = "helloabcdefghijklmnopqrstuvwxyz";
            DWORD n = 99;
            _ret = WriteFile(cli, msg, wr[i].cb, &n, NULL) ? 1 : 0;
            P11_X("n=%lu", (unsigned long)n);
        P11_END_BOOL();
    }
    P11_SLOTINFO("p11.ipc.slot.info.full");
    /* the first read is too small; then one per message and one on the empty slot (time-out 0) */
    static const struct { const char *tag; DWORD cb; } rdb[] = { { "small", 3 }, { "1", 64 }, { "2", 64 }, { "3", 64 }, { "4", 64 }, { "empty", 64 } };
    for (unsigned i = 0; i < P11_N(rdb); i++) {
        P11_ID("p11.ipc.slot.read.%s", rdb[i].tag);
        PROBE_BEGIN(id);
            char b[65] = { 0 };
            DWORD n = 99;
            _ret = ReadFile(srv, b, rdb[i].cb, &n, NULL) ? 1 : 0;
            b[5] = 0;
            P11_X("n=%lu %s", (unsigned long)n, b);
        P11_END_BOOL();
    }
    PROBE_BEGIN("p11.ipc.slot.set_timeout");
        _ret = SetMailslotInfo(srv, 60) ? 1 : 0;
    P11_END_BOOL();
    P11_SLOTINFO("p11.ipc.slot.info.timeout");
#undef P11_SLOTINFO
    PROBE_BEGIN("p11.ipc.slot.read.timeout60");
        char b[64];
        DWORD n = 99;
        ULONGLONG t = GetTickCount64();
        _ret = ReadFile(srv, b, 64, &n, NULL) ? 1 : 0;
        DWORD e = GetLastError();
        t = GetTickCount64() - t;
        P11_X("n=%lu waited=%d", (unsigned long)n, t >= 30 && t < 3000);
        SetLastError(e);
    PROBE_END();
    PROBE_BEGIN("p11.ipc.slot.info.allnull");
        _ret = GetMailslotInfo(srv, NULL, NULL, NULL, NULL) ? 1 : 0;
    P11_END_BOOL();
    PROBE_BEGIN("p11.ipc.slot.info.bogus");
        _ret = GetMailslotInfo(g_bogus_h, NULL, NULL, NULL, NULL) ? 1 : 0;
    P11_END_BOOL();
    if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
    PROBE_BEGIN("p11.ipc.slot.write.server_gone");
        DWORD n = 99;
        _ret = WriteFile(cli, "x", 1, &n, NULL) ? 1 : 0;
    P11_END_BOOL();
    if (cli != INVALID_HANDLE_VALUE) CloseHandle(cli);
}

static void p11_ipc_atom(void)
{
    char id[64];
    const struct {
        const char *tag;
        ATOM (WINAPI *add)(LPCWSTR); ATOM (WINAPI *find)(LPCWSTR); UINT (WINAPI *name)(ATOM, LPWSTR, int); ATOM (WINAPI *del)(ATOM);
    } t[2] = { { "local", AddAtomW, FindAtomW, GetAtomNameW, DeleteAtom },
               { "global", GlobalAddAtomW, GlobalFindAtomW, GlobalGetAtomNameW, GlobalDeleteAtom } };
    WCHAR nm[64], up[64], longs[257];
    swprintf(nm, 64, L"TitaniaAtom_p11_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(up, 64, L"TITANIAATOM_P11_%lu", (unsigned long)GetCurrentProcessId());
    for (unsigned i = 0; i < 256; i++) longs[i] = L'q';
    longs[256] = 0;

    for (unsigned k = 0; k < 2; k++) {
        ATOM a = t[k].add(nm);
        P11_ID("p11.ipc.atom.%s.add", t[k].tag);
        PROBE_BEGIN(id);
            _ret = a >= 0xC000;
        PROBE_END();
        P11_ID("p11.ipc.atom.%s.find_case", t[k].tag);
        PROBE_BEGIN(id);
            _ret = t[k].find(up) == a;
        P11_END_BOOL();
        P11_ID("p11.ipc.atom.%s.name_case", t[k].tag);
        PROBE_BEGIN(id);
            WCHAR b[64] = { 0 };
            UINT n = t[k].name(a, b, 64);
            _ret = !wcscmp(b, nm) && n == wcslen(nm);
        P11_END_BOOL();
        P11_ID("p11.ipc.atom.%s.name_small", t[k].tag);
        PROBE_BEGIN(id);
            WCHAR b[8] = { 0 };
            _ret = t[k].name(a, b, 5);
            DWORD e = GetLastError();
            p11_w(_extra, b);
            SetLastError(e);
        PROBE_END();
        P11_ID("p11.ipc.atom.%s.refcount", t[k].tag);
        PROBE_BEGIN(id);
            int same = t[k].add(up) == a;
            ATOM d1 = t[k].del(a);
            int still = t[k].find(nm) == a;
            ATOM d2 = t[k].del(a);
            int gone = t[k].find(nm) == 0;
            _ret = same && still && gone;
            P11_X("same=%d d1=%x still=%d d2=%x gone=%d", same, d1, still, d2, gone);
        P11_END_NG();
        P11_ID("p11.ipc.atom.%s.delete_gone", t[k].tag);
        PROBE_BEGIN(id);
            _ret = t[k].del(a) == a;
        PROBE_END();
        P11_ID("p11.ipc.atom.%s.find_gone", t[k].tag);
        PROBE_BEGIN(id);
            _ret = t[k].find(nm);
        PROBE_END();
        static const struct { const char *tag; const WCHAR *s; } add[] = { { "int42", MAKEINTRESOURCEW(42) }, { "int0", MAKEINTRESOURCEW(0) },
            { "hash42", L"#42" }, { "hash0", L"#0" }, { "hash49152", L"#49152" }, { "empty", L"" } };
        for (unsigned i = 0; i < P11_N(add); i++) {
            P11_ID("p11.ipc.atom.%s.add_%s", t[k].tag, add[i].tag);
            PROBE_BEGIN(id);
                ATOM r = t[k].add(add[i].s);
                DWORD e = GetLastError();
                _ret = r >= 0xC000 ? 0xFFFF : r; /* string atoms vary */
                if (r >= 0xC000) t[k].del(r);
                SetLastError(e);
            P11_END_BOOL();
        }
        P11_ID("p11.ipc.atom.%s.name_int42", t[k].tag);
        PROBE_BEGIN(id);
            WCHAR b[16] = { 0 };
            _ret = t[k].name(42, b, 16);
            p11_w(_extra, b);
        P11_END_BOOL();
        P11_ID("p11.ipc.atom.%s.delete_int42", t[k].tag);
        PROBE_BEGIN(id);
            _ret = t[k].del(42);
        PROBE_END();
        for (unsigned n = 255; n <= 256; n++) {
            P11_ID("p11.ipc.atom.%s.add_len%u", t[k].tag, n);
            PROBE_BEGIN(id);
                ATOM r = t[k].add(longs + (256 - n));
                DWORD e = GetLastError();
                _ret = r >= 0xC000;
                if (r) t[k].del(r);
                SetLastError(e);
            P11_END_BOOL();
        }
    }
}

static int p11_cd_ok, p11_cd_hits;

static LRESULT CALLBACK p11_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COPYDATA && l) {
        const COPYDATASTRUCT *c = (const COPYDATASTRUCT *)l;
        p11_cd_hits++;
        if (c->dwData == 0x1234) {
            p11_cd_ok = c->cbData == 6 && c->lpData && !memcmp(c->lpData, "hello", 6);
            return 0x5150;
        }
        if (c->dwData == 0x4321) {
            p11_cd_ok = c->cbData == 0;
            return 0x2121;
        }
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI p11_wnd_thread(void *arg)
{
    HANDLE *ev = (HANDLE *)arg; /* [0] = ready event, [1] = HWND out */
    MSG m;
    HWND h = CreateWindowExW(0, L"tt_p11_cls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    ev[1] = (HANDLE)h;
    SetEvent(ev[0]);
    if (!h) return 1;
    SetTimer(h, 1, 3000, NULL); /* bounds the pump if the quit message gets lost */
    while (GetMessageW(&m, NULL, 0, 0) > 0 && m.message != WM_APP && m.message != WM_TIMER) DispatchMessageW(&m);
    DestroyWindow(h);
    return 0;
}

static void p11_ipc_msg(void)
{
    char id[64];
    static const struct { const char *tag; const WCHAR *s; } rm[] = { { "name", L"tt_p11_message" }, { "case", L"TT_P11_MESSAGE" } };
    UINT m0 = RegisterWindowMessageW(L"tt_p11_message");
    for (unsigned i = 0; i < P11_N(rm); i++) {
        P11_ID("p11.ipc.regmsg.%s", rm[i].tag);
        PROBE_BEGIN(id);
            UINT m = RegisterWindowMessageW(rm[i].s);
            _ret = m == m0 && m >= 0xC000 && m <= 0xFFFF;
        P11_END_NG();
    }
    PROBE_BEGIN("p11.ipc.regmsg.empty");
        _ret = RegisterWindowMessageW(L"");
    P11_END_BOOL();
    PROBE_BEGIN("p11.ipc.regmsg.len256");
        WCHAR b[257];
        for (unsigned i = 0; i < 256; i++) b[i] = L'q';
        b[256] = 0;
        _ret = RegisterWindowMessageW(b);
    P11_END_BOOL();

    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = p11_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"tt_p11_cls";
    RegisterClassExW(&wc);
    HWND own = CreateWindowExW(0, L"tt_p11_cls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    HANDLE ev[2] = { CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    HANDLE th = CreateThread(NULL, 0, p11_wnd_thread, ev, 0, NULL);
    if (th) WaitForSingleObject(ev[0], 3000);
    const struct { const char *tag; HWND h; } to[] = { { "own", own }, { "thread", (HWND)ev[1] } };
    for (unsigned i = 0; i < P11_N(to); i++) {
        /* static: if a post were accepted, the window would read them after this block */
        static COPYDATASTRUCT cd = { 0x1234, 6, (void *)"hello" }, c0 = { 0x4321, 0, NULL }, cx = { 7, 0, NULL };
        const struct { const char *tag; COPYDATASTRUCT *c; } sm[] = { { "payload", &cd }, { "empty", &c0 }, { "unhandled", &cx } };
        for (unsigned j = 0; j < P11_N(sm); j++) {
            P11_ID("p11.ipc.copydata.%s.%s", to[i].tag, sm[j].tag);
            P11_BEGIN(id, to[i].h);
                DWORD_PTR r = 0;
                p11_cd_ok = 0;
                LRESULT s = SendMessageTimeoutW(to[i].h, WM_COPYDATA, 0, (LPARAM)sm[j].c, SMTO_NORMAL, 2000, &r);
                _ret = (uint64_t)r;
                P11_X("sent=%d ok=%d", s != 0, p11_cd_ok);
            P11_END_NG();
        }
        P11_ID("p11.ipc.copydata.%s.post", to[i].tag);
        P11_BEGIN(id, to[i].h);
            _ret = PostMessageW(to[i].h, WM_COPYDATA, 0, (LPARAM)&cd) ? 1 : 0;
        P11_END_BOOL();
    }
    P11_BEGIN("p11.ipc.copydata.own.send", own);
        COPYDATASTRUCT cd = { 0x1234, 6, (void *)"hello" };
        p11_cd_ok = 0;
        _ret = (uint64_t)SendMessageW(own, WM_COPYDATA, 0, (LPARAM)&cd);
        P11_X("ok=%d", p11_cd_ok);
    P11_END_NG();
    PROBE_BEGIN("p11.ipc.copydata.bad_hwnd");
        COPYDATASTRUCT cd = { 0x1234, 6, (void *)"hello" };
        _ret = (uint64_t)SendMessageW((HWND)(uintptr_t)0xdead0, WM_COPYDATA, 0, (LPARAM)&cd);
    PROBE_END();
    if (th) {
        if (ev[1]) PostMessageW((HWND)ev[1], WM_APP, 0, 0);
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    CloseHandle(ev[0]);
    if (own) DestroyWindow(own);
    UnregisterClassW(L"tt_p11_cls", wc.hInstance);
}

static void p11_ipc_mapping(void)
{
    char id[64];
    WCHAR path[MAX_PATH], name[64];
    static const struct { const char *tag; DWORD p; } prot[] = { { "ro", PAGE_READONLY }, { "rw", PAGE_READWRITE },
        { "wc", PAGE_WRITECOPY }, { "xr", PAGE_EXECUTE_READ }, { "xrw", PAGE_EXECUTE_READWRITE } };
    static const struct { const char *tag; DWORD a; } acc[] = { { "read", FILE_MAP_READ }, { "write", FILE_MAP_WRITE },
        { "copy", FILE_MAP_COPY }, { "all", FILE_MAP_ALL_ACCESS }, { "xread", FILE_MAP_EXECUTE | FILE_MAP_READ },
        { "xwrite", FILE_MAP_EXECUTE | FILE_MAP_WRITE } };
    for (unsigned i = 0; i < P11_N(prot); i++) {
        HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, prot[i].p, 0, 0x1000, NULL);
        for (unsigned j = 0; j < P11_N(acc); j++) {
            P11_ID("p11.ipc.map.%s.%s", prot[i].tag, acc[j].tag);
            P11_BEGIN(id, m);
                MEMORY_BASIC_INFORMATION mbi;
                void *v = MapViewOfFile(m, acc[j].a, 0, 0, 0);
                _ret = v != NULL;
                if (v && VirtualQuery(v, &mbi, sizeof(mbi))) {
                    P11_X("prot=%lx", (unsigned long)mbi.Protect);
                    UnmapViewOfFile(v);
                }
            P11_END_BOOL();
        }
        if (m) CloseHandle(m);
    }
    static const struct { const char *tag; DWORD prot, size; } cr[] = { { "size0", PAGE_READWRITE, 0 }, { "prot0", 0, 0x1000 },
        { "noaccess", PAGE_NOACCESS, 0x1000 }, { "nocache_ro", PAGE_READONLY | SEC_NOCACHE, 0x1000 },
        { "nocache_commit", PAGE_READWRITE | SEC_NOCACHE | SEC_COMMIT, 0x1000 }, { "reserve", PAGE_READWRITE | SEC_RESERVE, 0x10000 },
        { "reserve_commit", PAGE_READWRITE | SEC_RESERVE | SEC_COMMIT, 0x1000 }, { "image", PAGE_READONLY | SEC_IMAGE, 0x1000 },
        { "guard", PAGE_READWRITE | PAGE_GUARD, 0x1000 } };
    for (unsigned i = 0; i < P11_N(cr); i++) {
        P11_ID("p11.ipc.map.create.%s", cr[i].tag);
        PROBE_BEGIN(id);
            HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, cr[i].prot, 0, cr[i].size, NULL);
            _ret = m != NULL;
            if (m) CloseHandle(m);
        P11_END_BOOL();
    }

    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    static const struct { const char *tag; DWORD acc, off; SIZE_T n; } vw[] = { { "misaligned", FILE_MAP_READ, 0x1000, 0x1000 },
        { "offset64k", FILE_MAP_READ, 0x10000, 0x1000 }, { "past_end", FILE_MAP_READ, 0x20000, 0x1000 },
        { "too_long", FILE_MAP_READ, 0, 0x21000 }, { "acc0", 0, 0, 0x1000 } };
    for (unsigned i = 0; i < P11_N(vw); i++) {
        P11_ID("p11.ipc.map.view.%s", vw[i].tag);
        P11_BEGIN(id, m);
            void *v = MapViewOfFile(m, vw[i].acc, 0, vw[i].off, vw[i].n);
            _ret = v != NULL;
            if (v) UnmapViewOfFile(v);
        P11_END_BOOL();
    }
    P11_BEGIN("p11.ipc.map.view.coherent_copy", m);
        volatile BYTE *a = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0x1000), *b = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0x1000),
                      *c = MapViewOfFile(m, FILE_MAP_COPY, 0, 0, 0x1000);
        if (a && b && c) {
            a[0] = 11;
            int shared = b[0] == 11 && c[0] == 11;
            c[0] = 22;
            P11_X("shared=%d private=%d", shared, a[0] == 11 && b[0] == 11 && c[0] == 22);
            _ret = 1;
        }
        if (a) UnmapViewOfFile((void *)a);
        if (b) UnmapViewOfFile((void *)b);
        if (c) UnmapViewOfFile((void *)c);
    P11_END_NG();
    P11_BEGIN("p11.ipc.map.view.ex_occupied", m);
        void *a = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0x1000);
        void *b = MapViewOfFileEx(m, FILE_MAP_READ, 0, 0, 0x1000, a);
        DWORD e = GetLastError();
        _ret = b != NULL;
        if (a) UnmapViewOfFile(a);
        if (b) UnmapViewOfFile(b);
        SetLastError(e);
    P11_END_BOOL();
    P11_BEGIN("p11.ipc.map.unmap_twice", m);
        void *a = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0x1000);
        BOOL first = UnmapViewOfFile(a), second = UnmapViewOfFile(a);
        _ret = second ? 1 : 0;
        DWORD e = GetLastError();
        P11_X("first=%d", first != 0);
        SetLastError(e);
    P11_END_BOOL();
    if (m) CloseHandle(m);
    PROBE_BEGIN("p11.ipc.map.view.bogus_handle");
        _ret = MapViewOfFile(g_bogus_h, FILE_MAP_READ, 0, 0, 0) != NULL;
    P11_END_BOOL();

    swprintf(name, 64, L"tt_p11_map_%lu", (unsigned long)GetCurrentProcessId());
    PROBE_BEGIN("p11.ipc.map.name.open_missing");
        HANDLE h = OpenFileMappingW(FILE_MAP_READ, FALSE, name);
        _ret = h != NULL;
        if (h) CloseHandle(h);
    P11_END_BOOL();
    HANDLE n1 = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, name);
    PROBE_BEGIN("p11.ipc.map.name.already_exists");
        HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, name);
        DWORD e = GetLastError();
        _ret = h != NULL;
        if (h) CloseHandle(h);
        SetLastError(e);
    PROBE_END();
    PROBE_BEGIN("p11.ipc.map.name.event_clash");
        HANDLE h = CreateEventW(NULL, FALSE, FALSE, name);
        _ret = h != NULL;
        if (h) CloseHandle(h);
    P11_END_BOOL();
    PROBE_BEGIN("p11.ipc.map.name.open_ro_write");
        HANDLE h = OpenFileMappingW(FILE_MAP_READ, FALSE, name);
        void *v = h ? MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        DWORD e = GetLastError();
        _ret = v != NULL;
        if (v) UnmapViewOfFile(v);
        if (h) CloseHandle(h);
        SetLastError(e);
    P11_END_BOOL();
    if (n1) CloseHandle(n1);

    wcscpy(path, p11_tmp(L".bin"));
    p11_write_file(path, "", 0);
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    static const struct { const char *tag; DWORD prot, size; } fm[] = {
        { "empty", PAGE_READONLY, 0 }, { "ro_grow", PAGE_READONLY, 0x1000 }, { "rw_denied", PAGE_READWRITE, 0x1000 }, { "x_denied", PAGE_EXECUTE_READ, 0x1000 } };
    for (unsigned i = 0; i < P11_N(fm); i++) {
        P11_ID("p11.ipc.map.file.%s", fm[i].tag);
        PROBE_BEGIN(id);
            HANDLE h = CreateFileMappingW(f, NULL, fm[i].prot, 0, fm[i].size, NULL);
            _ret = h != NULL;
            if (h) CloseHandle(h);
        P11_END_BOOL();
    }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    p11_write_file(path, "not an image", 12);
    f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    static const struct { const char *tag; DWORD prot, size; } fi[] = {
        { "ok", PAGE_READONLY, 0 }, { "too_big", PAGE_READONLY, 0x1000 }, { "image", PAGE_READONLY | SEC_IMAGE, 0 },
        { "image_noexec", PAGE_READONLY | 0x11000000, 0 } };
    for (unsigned i = 0; i < P11_N(fi); i++) {
        P11_ID("p11.ipc.map.file12.%s", fi[i].tag);
        PROBE_BEGIN(id);
            HANDLE h = CreateFileMappingW(f, NULL, fi[i].prot, 0, fi[i].size, NULL);
            _ret = h != NULL;
            if (h) CloseHandle(h);
        P11_END_BOOL();
    }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    DeleteFileW(path);
}

/* ================================================================== 4. fiber */
typedef struct {
    void *self, *seen, *fls, *tls;
    uintptr_t val;
    int hits, isfiber, cur, stack, jmp, veh;
    DWORD gle;
} p11_fiber;

static void *p11_main_fiber;
static DWORD p11_fls, p11_tls;
static int p11_fls_calls, p11_veh_hits;
static uintptr_t p11_fls_last;
static DWORD p11_veh_args;
static ULONG_PTR p11_veh_info;
static jmp_buf p11_jb, p11_jb2;

static void WINAPI p11_fls_cb(void *v)
{
    p11_fls_calls++;
    p11_fls_last = (uintptr_t)v;
}

static LONG CALLBACK p11_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE0501101u) return EXCEPTION_CONTINUE_SEARCH;
    p11_veh_hits++;
    p11_veh_args = ep->ExceptionRecord->NumberParameters;
    p11_veh_info = p11_veh_args ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* Is the current stack pointer between the TEB's StackLimit and StackBase? */
static int p11_on_teb_stack(void)
{
    char here;
    uintptr_t p = (uintptr_t)&here;
    return p < read_teb_ptr(sizeof(void *)) && p >= read_teb_ptr(2 * sizeof(void *));
}

static P11_NOINLINE void p11_jump(int depth, int v)
{
    volatile char pad[64];
    pad[0] = (char)depth;
    if (pad[0] > 0) p11_jump(depth - 1, v);
    else if (!pad[0]) longjmp(p11_jb, v); /* the test keeps gcc from calling this an infinite recursion */
    pad[1] = pad[0];
}

static P11_NOINLINE int p11_setjmp(int depth, int v)
{
    volatile int n = 0, r;
    r = setjmp(p11_jb);
    n++;
    if (!r) p11_jump(depth, v);
    return r * 100 + n;
}

static P11_NOINLINE int p11_setjmp_nested(void)
{
    volatile int trace = 0;
    if (setjmp(p11_jb2) == 0) {
        trace = trace * 10 + 1;
        trace = trace * 10 + p11_setjmp(2, 3) % 10; /* inner pair returns 302 */
        longjmp(p11_jb2, 1);
    }
    return trace * 10 + 3;
}

static int p11_cmp_jump(const void *a, const void *b)
{
    (void)a; (void)b;
    longjmp(p11_jb, 9);
    return 0;
}

static P11_NOINLINE int p11_setjmp_qsort(void)
{
    int v[4] = { 3, 1, 2, 0 };
    if (setjmp(p11_jb) == 0) {
        qsort(v, 4, sizeof(v[0]), p11_cmp_jump);
        return 0;
    }
    return 9;
}

static P11_NOINLINE int p11_setjmp_loop(void)
{
    volatile int i = 0, sum = 0;
    for (i = 1; i <= 100; i++) {
        if (setjmp(p11_jb) == 0) longjmp(p11_jb, 1);
        sum += i;
    }
    return sum;
}

static void CALLBACK p11_fiber_proc(void *arg)
{
    p11_fiber *f = (p11_fiber *)arg;
    for (;;) {
        f->gle = GetLastError();
        f->hits++;
        f->isfiber = IsThreadAFiber();
        f->cur = GetCurrentFiber() == f->self && GetFiberData() == arg;
        f->stack = p11_on_teb_stack();
        f->fls = FlsGetValue(p11_fls);
        f->tls = TlsGetValue(p11_tls);
        if (f->hits == 1) {
            FlsSetValue(p11_fls, (void *)f->val);
            f->jmp = p11_setjmp(3, 4);
            int before = p11_veh_hits;
            RaiseException(0xE0501101u, 0, 0, NULL);
            f->veh = p11_veh_hits - before;
        }
        SetLastError(77);
        SwitchToFiber(p11_main_fiber); /* returning would end the thread */
    }
}

static DWORD WINAPI p11_fls_thread(void *arg)
{
    if (arg) ConvertThreadToFiber(NULL);
    FlsSetValue(p11_fls, (void *)(uintptr_t)0x7e57);
    return 0;
}

/* RtlCaptureContext on x86 reads the caller's frame through ebp; the alloca makes the compiler set one up. */
static P11_NOINLINE int p11_capture(volatile size_t n, CONTEXT *c)
{
    void (WINAPI *cap)(CONTEXT *) = (void (WINAPI *)(CONTEXT *))gpa("kernel32.dll", "RtlCaptureContext");
    volatile char *pad = (volatile char *)_alloca(n);
    pad[0] = 1;
    if (!cap) return 0;
    memset(c, 0, sizeof(*c));
    cap(c);
    return pad[0];
}

static void p11_fiber_probes(void)
{
    char id[64];
    static p11_fiber fa, fb;
    fa.val = 0xA1;
    fb.val = 0xB2;
    void *veh = AddVectoredExceptionHandler(1, p11_veh);

    PROBE_BEGIN("p11.fiber.is.before");
        _ret = IsThreadAFiber() ? 1 : 0;
    PROBE_END();
    PROBE_BEGIN("p11.fiber.tothread.not_fiber");
        _ret = ConvertFiberToThread() ? 1 : 0;
    PROBE_END();
    PROBE_BEGIN("p11.fiber.create.before_convert");
        void *f = CreateFiber(0, p11_fiber_proc, &fa);
        _ret = f != NULL;
        if (f) DeleteFiber(f);
    P11_END_NG();
    uintptr_t base0 = read_teb_ptr(sizeof(void *));
    void *mainfib = ConvertThreadToFiber((void *)(uintptr_t)0x1234);
    p11_main_fiber = mainfib;
    PROBE_BEGIN("p11.fiber.convert.ok");
        _ret = mainfib != NULL;
        P11_X("cur=%d data=%d", GetCurrentFiber() == mainfib, GetFiberData() == (void *)(uintptr_t)0x1234);
    P11_END_NG();
    PROBE_BEGIN("p11.fiber.is.after");
        _ret = IsThreadAFiber() ? 1 : 0;
    PROBE_END();
    PROBE_BEGIN("p11.fiber.convert.twice");
        _ret = ConvertThreadToFiber(NULL) != NULL;
    P11_END_BOOL();
    static const struct { const char *tag; SIZE_T commit, reserve; DWORD fl; } cx[] = { { "default", 0, 0, 0 }, { "sizes", 0x1000, 0x10000, 0 },
        { "float", 0, 0, 1 }, { "bad_flags", 0, 0, 0x80000000u }, { "commit_gt_reserve", 0x20000, 0x10000, 0 } };
    for (unsigned i = 0; i < P11_N(cx); i++) {
        P11_ID("p11.fiber.create_ex.%s", cx[i].tag);
        PROBE_BEGIN(id);
            void *f = CreateFiberEx(cx[i].commit, cx[i].reserve, cx[i].fl, p11_fiber_proc, &fa);
            _ret = f != NULL;
            if (f) DeleteFiber(f);
        P11_END_BOOL();
    }

    p11_fls = FlsAlloc(p11_fls_cb);
    p11_tls = TlsAlloc();
    fa.self = CreateFiber(0, p11_fiber_proc, &fa);
    fb.self = CreateFiberEx(0x1000, 0x40000, 1, p11_fiber_proc, &fb);
    int run = mainfib && fa.self && fb.self && p11_fls != FLS_OUT_OF_INDEXES && p11_tls != TLS_OUT_OF_INDEXES;
    P11_BEGIN("p11.fiber.pingpong", run);
        uintptr_t seh = read_teb_ptr(0); /* x86 exception list */
        for (int i = 0; i < 3; i++) SwitchToFiber(fa.self);
        _ret = (uint64_t)fa.hits;
        P11_X("isfiber=%d cur=%d stack=%d seh=%d", fa.isfiber != 0, fa.cur, fa.stack, read_teb_ptr(0) == seh);
    P11_END_NG();
    P11_BEGIN("p11.fiber.main_restored", run);
        _ret = GetCurrentFiber() == mainfib && read_teb_ptr(sizeof(void *)) == base0;
        P11_X("stack=%d", p11_on_teb_stack());
    P11_END_NG();
    P11_BEGIN("p11.fiber.setjmp_inside", run);
        _ret = (uint64_t)fa.jmp;
    P11_END_NG();
    P11_BEGIN("p11.fiber.veh_inside", run);
        _ret = (uint64_t)fa.veh;
    P11_END_NG();
    P11_BEGIN("p11.fiber.lasterror_shared", run);
        SetLastError(55);
        SwitchToFiber(fb.self);
        _ret = GetLastError();
        P11_X("fiber_saw=%lu", (unsigned long)fb.gle);
    P11_END_NG();
    P11_BEGIN("p11.fiber.tls_shared", run);
        TlsSetValue(p11_tls, (void *)(uintptr_t)0x715);
        SwitchToFiber(fa.self);
        _ret = (uint64_t)(uintptr_t)fa.tls;
    P11_END_NG();
    P11_BEGIN("p11.fiber.fls.per_fiber", run);
        FlsSetValue(p11_fls, (void *)(uintptr_t)0xC3);
        SwitchToFiber(fa.self);
        SwitchToFiber(fb.self);
        _ret = (uint64_t)(uintptr_t)FlsGetValue(p11_fls);
        P11_X("a=%lx b=%lx", (unsigned long)(uintptr_t)fa.fls, (unsigned long)(uintptr_t)fb.fls);
    P11_END_NG();
    P11_BEGIN("p11.fiber.fls.main_value", run);
        _ret = (uint64_t)(uintptr_t)FlsGetValue(p11_fls);
    PROBE_END();
    P11_BEGIN("p11.fiber.fls.delete_fiber_cb", run);
        p11_fls_calls = 0;
        p11_fls_last = 0;
        DeleteFiber(fa.self);
        _ret = (uint64_t)p11_fls_calls;
        P11_X("v=%lx", (unsigned long)p11_fls_last);
    P11_END_NG();
    for (unsigned k = 0; k < 2; k++) {
        P11_ID("p11.fiber.fls.thread_exit_cb.%s", k ? "fiber" : "thread");
        P11_BEGIN(id, run);
            p11_fls_calls = 0;
            p11_fls_last = 0;
            HANDLE t = CreateThread(NULL, 0, p11_fls_thread, k ? (void *)1 : NULL, 0, NULL);
            DWORD w = t ? WaitForSingleObject(t, 3000) : 0xffffffffu;
            if (t) CloseHandle(t);
            _ret = (uint64_t)p11_fls_calls;
            P11_X("w=%lx v=%lx", (unsigned long)w, (unsigned long)p11_fls_last);
        P11_END_NG();
    }
    P11_BEGIN("p11.fiber.fls.free_cb", run);
        p11_fls_calls = 0;
        _ret = FlsFree(p11_fls) ? 1 : 0;
        P11_X("calls=%d", p11_fls_calls); /* main and fiber b still hold values */
    P11_END_NG();
    P11_BEGIN("p11.fiber.fls.get_freed", run);
        _ret = (uint64_t)(uintptr_t)FlsGetValue(p11_fls);
    PROBE_END();
    P11_BEGIN("p11.fiber.fls.free_twice", run);
        _ret = FlsFree(p11_fls) ? 1 : 0;
    P11_END_BOOL();
    static const struct { const char *tag; DWORD ix; } bi[] = { { "max", 0xfffu }, { "over", 0x10000u }, { "none", 0xffffffffu } };
    for (unsigned i = 0; i < P11_N(bi); i++) {
        P11_ID("p11.fiber.fls.free_bad.%s", bi[i].tag);
        PROBE_BEGIN(id);
            _ret = FlsFree(bi[i].ix) ? 1 : 0;
        P11_END_BOOL();
    }
    PROBE_BEGIN("p11.fiber.fls.null_value_no_cb");
        DWORD ix = FlsAlloc(p11_fls_cb);
        p11_fls_calls = 0;
        FlsSetValue(ix, (void *)(uintptr_t)1);
        FlsSetValue(ix, NULL);
        _ret = FlsFree(ix) ? 1 : 0;
        P11_X("calls=%d", p11_fls_calls);
    P11_END_NG();
    if (fb.self) DeleteFiber(fb.self);
    if (p11_tls != TLS_OUT_OF_INDEXES) TlsFree(p11_tls);
    PROBE_BEGIN("p11.fiber.tothread.ok");
        _ret = ConvertFiberToThread() ? 1 : 0;
    P11_END_BOOL();
    PROBE_BEGIN("p11.fiber.is.restored");
        _ret = IsThreadAFiber() ? 1 : 0;
    PROBE_END();
    PROBE_BEGIN("p11.fiber.convert_ex.roundtrip");
        void *f = ConvertThreadToFiberEx(NULL, FIBER_FLAG_FLOAT_SWITCH);
        int is = IsThreadAFiber();
        BOOL back = ConvertFiberToThread();
        _ret = f && is && back && !IsThreadAFiber();
    P11_END_NG();
    PROBE_BEGIN("p11.fiber.convert_ex.bad_flags");
        void *f = ConvertThreadToFiberEx(NULL, 0x80000000u);
        _ret = f != NULL;
        if (f) ConvertFiberToThread();
    P11_END_BOOL();

    PROBE_BEGIN("p11.fiber.capture_context");
        CONTEXT c;
        HMODULE mod = NULL;
#ifdef _WIN64
        int got = p11_capture(64, &c);
        uintptr_t ip = (uintptr_t)c.Rip, sp = (uintptr_t)c.Rsp;
#else
        int got = p11_capture(64, &c);
        uintptr_t ip = (uintptr_t)c.Eip, sp = (uintptr_t)c.Esp;
#endif
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)ip, &mod);
        _ret = got && ip && sp && mod == GetModuleHandleW(NULL);
        P11_X("flags=%lx sp_in_stack=%d aligned=%d", (unsigned long)c.ContextFlags,
              sp < read_teb_ptr(sizeof(void *)) && sp >= read_teb_ptr(2 * sizeof(void *)), (sp & (sizeof(void *) - 1)) == 0);
    P11_END_NG();

    static const struct { const char *tag; int depth, v; } sj[] = { { "basic", 0, 5 }, { "deep", 6, 7 }, { "zero_is_one", 0, 0 },
        { "negative", 1, -3 } };
    for (unsigned i = 0; i < P11_N(sj); i++) {
        P11_ID("p11.fiber.setjmp.%s", sj[i].tag);
        PROBE_BEGIN(id);
            int r = p11_setjmp(sj[i].depth, sj[i].v);
            P11_X("r=%d", r);
        P11_END_NG();
    }
    PROBE_BEGIN("p11.fiber.setjmp.nested");
        _ret = (uint64_t)p11_setjmp_nested();
    P11_END_NG();
    PROBE_BEGIN("p11.fiber.setjmp.out_of_qsort");
        _ret = (uint64_t)p11_setjmp_qsort();
    P11_END_NG();
    PROBE_BEGIN("p11.fiber.setjmp.loop100");
        _ret = (uint64_t)p11_setjmp_loop();
    P11_END_NG();
    PROBE_BEGIN("p11.fiber.veh.continue");
        ULONG_PTR args[2] = { 0x41, 0x42 };
        p11_veh_hits = 0;
        RaiseException(0xE0501101u, 0, 2, args);
        _ret = (uint64_t)p11_veh_hits;
        P11_X("n=%lu i0=%lx", (unsigned long)p11_veh_args, (unsigned long)p11_veh_info);
    P11_END_NG();
    PROBE_BEGIN("p11.fiber.veh.remove");
        _ret = RemoveVectoredExceptionHandler(veh) != 0;
    P11_END_NG();
    PROBE_BEGIN("p11.fiber.veh.remove_twice");
        _ret = RemoveVectoredExceptionHandler(veh);
    P11_END_NG();
}

/* ================================================================== 5. comp */
static BYTE p11_src[4096], p11_out[16384], p11_dec[8192];

static void p11_fill(unsigned pattern)
{
    uint32_t x = 12345;
    for (unsigned i = 0; i < sizeof(p11_src); i++) {
        x = x * 1103515245u + 12345u;
        p11_src[i] = pattern == 0 ? (BYTE)"Titania oracle "[i % 15] : pattern == 1 ? 0 : (BYTE)(x >> 16);
    }
}

static const char *const p11_pat[] = { "text", "zero", "rand" };

static void p11_comp_nt(void)
{
    char id[64];
    P11_FN("ntdll.dll", NTSTATUS, RtlGetCompressionWorkSpaceSize, (USHORT, ULONG *, ULONG *));
    P11_FN("ntdll.dll", NTSTATUS, RtlCompressBuffer, (USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG, ULONG *, void *));
    P11_FN("ntdll.dll", NTSTATUS, RtlDecompressBuffer, (USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG *));
    P11_FN("ntdll.dll", NTSTATUS, RtlDecompressBufferEx, (USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG *, void *));
    P11_FN("ntdll.dll", NTSTATUS, RtlDecompressFragment, (USHORT, BYTE *, ULONG, BYTE *, ULONG, ULONG, ULONG *, void *));
    int have = p_RtlGetCompressionWorkSpaceSize && p_RtlCompressBuffer && p_RtlDecompressBuffer && p_RtlDecompressBufferEx &&
               p_RtlDecompressFragment;

    static const USHORT wf[] = { 0, 1, 2, 3, 4, 5, 0xff, 0x102, 0x202 };
    for (unsigned i = 0; i < P11_N(wf); i++) {
        P11_ID("p11.comp.nt.wsize.%03x", wf[i]);
        P11_BEGIN(id, have);
            ULONG a = 0, b = 0;
            _ret = (uint32_t)p_RtlGetCompressionWorkSpaceSize(wf[i], &a, &b);
            P11_X("c=%d f=%d", a != 0, b != 0);
        P11_END_NG();
    }
    static const struct { const char *tag; USHORT f; } fm[] = { { "lznt1", 2 }, { "xpress", 3 }, { "huff", 4 } };
    ULONG wsz = 0x100000; /* huff with the maximum engine needs more */
    for (unsigned i = 0; have && i < 2 * P11_N(fm); i++) {
        ULONG a = 0, b = 0;
        if (p_RtlGetCompressionWorkSpaceSize((USHORT)(fm[i / 2].f | (i & 1 ? 0x100 : 0)), &a, &b) >= 0) wsz = max(wsz, max(a, b));
    }
    BYTE *ws = (BYTE *)calloc(1, wsz);
    if (!ws) return;
    for (unsigned i = 0; i < P11_N(fm); i++) {
        USHORT f = fm[i].f;
        for (unsigned e = 0; e < 2; e++) {
            for (unsigned p = 0; p < 3; p++) {
                P11_ID("p11.comp.nt.roundtrip.%s.%s.%s", fm[i].tag, e ? "max" : "std", p11_pat[p]);
                p11_fill(p);
                memset(p11_dec, 0xcc, sizeof(p11_dec));
                P11_BEGIN(id, have);
                    ULONG c = 0, n = 0;
                    NTSTATUS s = p_RtlCompressBuffer((USHORT)(f | (e ? 0x100 : 0)), p11_src, 4096, p11_out, sizeof(p11_out), 4096, &c, ws);
                    _ret = (uint32_t)s;
                    if (s >= 0) {
                        NTSTATUS d = p_RtlDecompressBufferEx(f, p11_dec, 4096, p11_out, c, &n, ws);
                        P11_X("small=%d d=%lx n=%lu match=%d", c < 4096, (unsigned long)d, (unsigned long)n, !memcmp(p11_src, p11_dec, 4096));
                    }
                P11_END_NG();
            }
        }
        P11_ID("p11.comp.nt.plain_decompress.%s", fm[i].tag);
        p11_fill(0);
        P11_BEGIN(id, have);
            ULONG c = 0, n = 0;
            p_RtlCompressBuffer(f, p11_src, 4096, p11_out, sizeof(p11_out), 4096, &c, ws);
            _ret = (uint32_t)p_RtlDecompressBuffer(f, p11_dec, 4096, p11_out, c, &n);
            P11_X("n=%lu match=%d", (unsigned long)n, !memcmp(p11_src, p11_dec, 4096));
        P11_END_NG();
        P11_ID("p11.comp.nt.compress_small.%s", fm[i].tag);
        p11_fill(2);
        P11_BEGIN(id, have);
            ULONG c = 0;
            _ret = (uint32_t)p_RtlCompressBuffer(f, p11_src, 4096, p11_out, 16, 4096, &c, ws);
        P11_END_NG();
        P11_ID("p11.comp.nt.decompress_small.%s", fm[i].tag);
        p11_fill(0);
        P11_BEGIN(id, have);
            ULONG c = 0, n = 0;
            p_RtlCompressBuffer(f, p11_src, 4096, p11_out, sizeof(p11_out), 4096, &c, ws);
            _ret = (uint32_t)p_RtlDecompressBufferEx(f, p11_dec, 100, p11_out, c, &n, ws);
            P11_X("match=%d", n <= 100 && !memcmp(p11_src, p11_dec, n));
        P11_END_NG();
        P11_ID("p11.comp.nt.decompress_trunc.%s", fm[i].tag);
        p11_fill(2);
        P11_BEGIN(id, have);
            ULONG c = 0, n = 0;
            p_RtlCompressBuffer(f, p11_src, 4096, p11_out, sizeof(p11_out), 4096, &c, ws);
            _ret = (uint32_t)p_RtlDecompressBufferEx(f, p11_dec, 4096, p11_out, c / 2, &n, ws);
        P11_END_NG();
    }
    static const USHORT bf[] = { 0, 0xff };
    for (unsigned i = 0; i < P11_N(bf); i++) {
        P11_ID("p11.comp.nt.compress_badfmt.%03x", bf[i]);
        P11_BEGIN(id, have);
            ULONG c = 0;
            _ret = (uint32_t)p_RtlCompressBuffer(bf[i], p11_src, 4096, p11_out, sizeof(p11_out), 4096, &c, ws);
        P11_END_NG();
        P11_ID("p11.comp.nt.decompress_badfmt.%03x", bf[i]);
        P11_BEGIN(id, have);
            ULONG n = 0;
            _ret = (uint32_t)p_RtlDecompressBuffer(bf[i], p11_dec, 4096, p11_out, 16, &n);
        P11_END_NG();
    }
    /* Hand-made streams ([MS-XCA] for xpress) */
    static const struct { const char *tag; USHORT f; BYTE b[16]; ULONG cb, out; } vec[] = {
        { "lznt1_raw", 2, { 3, 0x30, 'a', 'b', 'c', 'd' }, 6, 64 },
        { "lznt1_literal", 2, { 4, 0xb0, 0, 'a', 'b', 'c', 'd' }, 7, 64 },
        { "lznt1_backref", 2, { 5, 0xb0, 8, 'a', 'b', 'c', 3, 0x20 }, 8, 64 },
        { "lznt1_backref_out4", 2, { 5, 0xb0, 8, 'a', 'b', 'c', 3, 0x20 }, 8, 4 },
        { "lznt1_bad_ref", 2, { 2, 0xb0, 1, 0, 0 }, 5, 64 },
        { "lznt1_trunc_chunk", 2, { 0x0f, 0xb0, 0, 'a' }, 4, 64 },
        { "lznt1_one_byte", 2, { 4 }, 1, 64 },
        { "lznt1_terminator", 2, { 0, 0 }, 2, 64 },
        { "lznt1_ff", 2, { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, 8, 64 },
        { "xpress_300abc", 3, { 0xff, 0xff, 0xff, 0x1f, 'a', 'b', 'c', 0x17, 0, 0x0f, 0xff, 0x26, 1 }, 13, 300 },
        { "xpress_ff", 3, { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, 8, 64 },
        { "xpress_short", 3, { 0xff, 0xff }, 2, 64 },
        { "huff_ff", 4, { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }, 8, 64 } };
    for (unsigned i = 0; i < P11_N(vec); i++) {
        P11_ID("p11.comp.nt.vector.%s", vec[i].tag);
        memset(p11_dec, 0, sizeof(p11_dec));
        P11_BEGIN(id, have);
            ULONG n = 0;
            _ret = (uint32_t)p_RtlDecompressBufferEx(vec[i].f, p11_dec, vec[i].out, (BYTE *)(uintptr_t)vec[i].b, vec[i].cb, &n, ws);
            if (!_ret) { P11_X("n=%lu ", (unsigned long)n); p11_hex(_extra, p11_dec, n < 12 ? n : 12); }
        P11_END_NG();
    }
    P11_BEGIN("p11.comp.nt.fragment", have);
        ULONG c = 0, n = 0;
        p11_fill(0);
        p_RtlCompressBuffer(2, p11_src, 4096, p11_out, sizeof(p11_out), 4096, &c, ws);
        _ret = (uint32_t)p_RtlDecompressFragment(2, p11_dec, 100, p11_out, c, 1000, &n, ws);
        P11_X("n=%lu match=%d", (unsigned long)n, !memcmp(p11_src + 1000, p11_dec, 100));
    P11_END_NG();
    free(ws);
}

static void p11_comp_cab(void)
{
    char id[64];
    typedef BOOL (WINAPI *p11_mk)(DWORD, void *, HANDLE *);
    typedef BOOL (WINAPI *p11_run)(HANDLE, const void *, SIZE_T, void *, SIZE_T, SIZE_T *);
    typedef BOOL (WINAPI *p11_h)(HANDLE);
    p11_mk mkc = (p11_mk)gpa("cabinet.dll", "CreateCompressor"), mkd = (p11_mk)gpa("cabinet.dll", "CreateDecompressor");
    p11_run cmp = (p11_run)gpa("cabinet.dll", "Compress"), dec = (p11_run)gpa("cabinet.dll", "Decompress");
    p11_h clc = (p11_h)gpa("cabinet.dll", "CloseCompressor"), cld = (p11_h)gpa("cabinet.dll", "CloseDecompressor");
    int have = mkc && mkd && cmp && dec && clc && cld;

    static const DWORD bad[] = { 0, 1, 6, 0xff };
    for (unsigned i = 0; i < P11_N(bad); i++) {
        for (unsigned d = 0; d < 2; d++) {
            P11_ID("p11.comp.cab.create_bad.%s.%lx", d ? "dec" : "cmp", (unsigned long)bad[i]);
            P11_BEGIN(id, have);
                HANDLE h = NULL;
                _ret = (d ? mkd : mkc)(bad[i], NULL, &h) ? 1 : 0;
                DWORD e = GetLastError();
                if (_ret) (d ? cld : clc)(h);
                SetLastError(e);
            P11_END_BOOL();
        }
    }
    P11_BEGIN("p11.comp.cab.close_null.cmp", have);
        _ret = clc(NULL) ? 1 : 0;
    P11_END_BOOL();
    P11_BEGIN("p11.comp.cab.close_null.dec", have);
        _ret = cld(NULL) ? 1 : 0;
    P11_END_BOOL();

    static const struct { const char *tag; DWORD a; } al[] = { { "mszip", 2 }, { "xpress", 3 }, { "huff", 4 }, { "lzms", 5 } };
    for (unsigned i = 0; i < P11_N(al); i++) {
        HANDLE hc = NULL, hd = NULL, hx = NULL;
        SIZE_T clen = 0;
        P11_ID("p11.comp.cab.create.%s", al[i].tag);
        P11_BEGIN(id, have);
            _ret = mkc(al[i].a, NULL, &hc) && mkd(al[i].a, NULL, &hd) && mkd(al[i].a == 2 ? 3 : 2, NULL, &hx);
        P11_END_BOOL();
        int ok = hc && hd && hx;
        for (unsigned p = 0; p < 3; p++) {
            P11_ID("p11.comp.cab.roundtrip.%s.%s", al[i].tag, p11_pat[p]);
            p11_fill(p);
            P11_BEGIN(id, ok);
                SIZE_T c = 0, n = 0;
                BOOL r = cmp(hc, p11_src, 4096, p11_out, sizeof(p11_out), &c);
                BOOL d = r && dec(hd, p11_out, c, p11_dec, 4096, &n);
                _ret = r && d;
                P11_X("small=%d n=%lu match=%d", c < 4096, (unsigned long)n, d && !memcmp(p11_src, p11_dec, 4096));
            P11_END_BOOL();
        }
        P11_ID("p11.comp.cab.compress_query.%s", al[i].tag);
        P11_BEGIN(id, ok);
            SIZE_T c = 0;
            _ret = cmp(hc, p11_src, 4096, NULL, 0, &c) ? 1 : 0;
            DWORD e = GetLastError();
            P11_X("c=%d", c != 0);
            SetLastError(e);
        P11_END_BOOL();
        p11_fill(0);
        memset(p11_out, 0, sizeof(p11_out));
        if (ok) cmp(hc, p11_src, 4096, p11_out, sizeof(p11_out), &clen);
        P11_ID("p11.comp.cab.decompress_query.%s", al[i].tag);
        P11_BEGIN(id, ok);
            SIZE_T n = 0;
            _ret = dec(hd, p11_out, clen, NULL, 0, &n) ? 1 : 0;
            DWORD e = GetLastError();
            P11_X("n=%lu", (unsigned long)n);
            SetLastError(e);
        P11_END_BOOL();
        P11_ID("p11.comp.cab.decompress_small.%s", al[i].tag);
        P11_BEGIN(id, ok);
            SIZE_T n = 0;
            _ret = dec(hd, p11_out, clen, p11_dec, 100, &n) ? 1 : 0;
            DWORD e = GetLastError();
            P11_X("n=%lu", (unsigned long)n);
            SetLastError(e);
        P11_END_BOOL();
        P11_ID("p11.comp.cab.decompress_wrong_alg.%s", al[i].tag);
        P11_BEGIN(id, ok);
            SIZE_T n = 0;
            _ret = dec(hx, p11_out, clen, p11_dec, 4096, &n) ? 1 : 0;
        P11_END_BOOL();
        P11_ID("p11.comp.cab.decompress_trunc.%s", al[i].tag);
        P11_BEGIN(id, ok);
            SIZE_T n = 0;
            _ret = dec(hd, p11_out, clen / 2, p11_dec, 4096, &n) ? 1 : 0;
        P11_END_BOOL();
        P11_ID("p11.comp.cab.decompress_junk.%s", al[i].tag);
        P11_BEGIN(id, ok);
            SIZE_T n = 0;
            _ret = dec(hd, p11_src, 64, p11_dec, 4096, &n) ? 1 : 0;
        P11_END_BOOL();
        if (hc) clc(hc);
        if (hd) cld(hd);
        if (hx) cld(hx);
    }
}

static void probe_pass11_all(void)
{
    P11_FN("ole32.dll", HRESULT, CoInitializeEx, (void *, DWORD));
    P11_FN("ole32.dll", void, CoUninitialize, (void));
    HRESULT co = p_CoInitializeEx ? p_CoInitializeEx(NULL, 2) : E_FAIL; /* COINIT_APARTMENTTHREADED */
    p11_shell_path();
    p11_shell_pathcch();
    p11_shell_url();
    p11_shell_items();
    p11_shell_lnk();
    if (SUCCEEDED(co)) p_CoUninitialize();
    p11_cred_store();
    p11_cred_crypt();
    p11_cred_kdf();
    p11_ipc_mailslot();
    p11_ipc_atom();
    p11_ipc_msg();
    p11_ipc_mapping();
    p11_fiber_probes();
    p11_comp_nt();
    p11_comp_cab();
}
