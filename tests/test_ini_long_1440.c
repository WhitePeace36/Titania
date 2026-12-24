/* Texts longer than a buffer somebody once chose, and what a read of an .ini file costs.
 * argv: long      values, keys, sections and lists of more than 65536 characters go into an .ini file whole, W and A; what is not
 *                 written is refused and leaves the file as it was
 *       others    the same for values of the registry, property values, messages and lengths (resutils, propsys, ntdll, snmpapi, rpcrt4)
 *       utf8      GetPrivateProfileStringA cuts a character (TITANIA_ACP=utf8)
 *       mapping   an IniFileMapping key that comes, goes or changes is seen by the next read, also one of another process
 *       names     what is kept of 40 file names of a million characters
 *       arrives   (TITANIA_TEST_SHARE_LOOK=1) a handle without sharing comes from another process and is closed there while a read asks
 *       cost      (under tests/step_count.py) a read does not open the registry
 *       readers   eight threads that read one file do not wait for each other
 *       child ... the other process of mapping and arrives */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fail;
#define CHECK(c, ...) do { DWORD gle_ = GetLastError(); if (!(c)) { InterlockedIncrement(&g_fail); \
    printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (gle=%lu)\n", (unsigned long)gle_); } } while (0)

static WCHAR g_dir[MAX_PATH], g_ini[MAX_PATH]; static char g_ini_a[MAX_PATH];
static char *g_file;   /* what the file holds, from slurp() */
static DWORD slurp(void)
{
    DWORD n = 0;
    HANDLE h = CreateFileW(g_ini, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    free(g_file); g_file = NULL;
    if (h == INVALID_HANDLE_VALUE) return 0;
    g_file = malloc(GetFileSize(h, NULL) + 1);
    if (!ReadFile(h, g_file, GetFileSize(h, NULL), &n, NULL)) n = 0;
    CloseHandle(h);
    return n;
}
static void put(const void *d, DWORD n)
{
    DWORD w = 0;
    HANDLE h = CreateFileW(g_ini, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, d, n, &w, NULL) && w == n, "the file");
    CloseHandle(h);
}
/* n characters a, b, c ... with an end that is not like the rest; the text of a W call is the same in 16 bits */
static char *text(int n)
{
    char *s = malloc(n + 1);
    for (int i = 0; i < n; i++) s[i] = (char)('a' + i % 26);
    s[n - 1] = '!'; s[n] = 0;
    return s;
}
static WCHAR *wide(const char *s, int n)   /* with NULs inside: n characters and one NUL */
{
    WCHAR *w = malloc((n + 1) * sizeof *w);
    for (int i = 0; i < n; i++) w[i] = (WCHAR)(unsigned char)s[i];
    w[n] = 0;
    return w;
}

static void test_long(void)
{
    static const int len[] = { 65535, 65536, 65537, 150000 };
    for (int a = 0; a < 2; a++) for (int i = 0; i < 4; i++) for (int what = 0; what < 3; what++) {   /* what: the value, the key, the section */
        const int n = len[i];
        char *s = text(n), *want = malloc(n + 64), *sec = what == 2 ? s : "s", *key = what == 1 ? s : "k", *val = what ? "v" : s;
        WCHAR *ws = wide(s, n), *wsec = what == 2 ? ws : L"s", *wkey = what == 1 ? ws : L"k", *wval = what ? L"v" : ws, *back = malloc((n + 8) * 2);
        const int nw = sprintf(want, "[%s]\r\n%s=%s\r\n", sec, key, val);
        DeleteFileW(g_ini);
        SetLastError(77);
        BOOL ok = a ? WritePrivateProfileStringA(sec, key, val, g_ini_a) : WritePrivateProfileStringW(wsec, wkey, wval, g_ini);
        CHECK(ok && GetLastError() == 77, "%c, %d characters, %d: %d", a ? 'A' : 'W', n, what, ok);
        const DWORD got = slurp();
        CHECK(got == (DWORD)nw && !memcmp(g_file, want, nw), "%c, %d characters, %d: %lu bytes in the file, not %d", a ? 'A' : 'W', n, what, got, nw);
        const DWORD r = GetPrivateProfileStringW(wsec, wkey, L"", back, n + 8, g_ini);
        CHECK(r == wcslen(wval) && !wcscmp(back, wval), "%c, %d characters, %d: %lu read back", a ? 'A' : 'W', n, what, r);
        if (!what) {   /* a default value */
            const DWORD d = a ? GetPrivateProfileStringA("s", "no", s, want, n + 8, g_ini_a) : GetPrivateProfileStringW(L"s", L"no", ws, back, n + 8, g_ini);
            CHECK(d == (DWORD)n && (a ? !strcmp(want, s) : !wcscmp(back, ws)), "%c, a default of %d characters: %lu", a ? 'A' : 'W', n, d);
        }
        free(s); free(ws); free(want); free(back);
    }
    /* a UTF-16 file */
    char *s = text(70000);
    WCHAR *ws = wide(s, 70000);
    put("\xFF\xFE[\0s\0]\0\r\0\n\0", 12);
    CHECK(WritePrivateProfileStringW(L"s", L"k", ws, g_ini) && slurp() == 12 + 2 * 70004 && !memcmp(g_file + 16, ws, 140000), "a UTF-16 file");
    free(ws);
    /* lists: long lines, and more than 2^20 characters of short ones */
    for (int a = 0; a < 2; a++) for (int many = 0; many < 2; many++) {
        char *list = malloc(3000000), *want = malloc(3000000), *p = list, *q = want + sprintf(want, "[s]\r\n");
        for (int i = 0; i < (many ? 1200 : 4); i++) {
            const int n = many ? 1000 : len[i];
            char *l = text(n);
            l[1] = '='; l[2] = (char)('A' + i % 26);
            memcpy(p, l, n + 1); p += n + 1;
            q += sprintf(q, "%s\r\n", l);
            free(l);
        }
        *p++ = 0;
        q += sprintf(q, "[t]\r\nz=1\r\n");
        put("[s]\r\nold=1\r\n[t]\r\nz=1\r\n", 22);
        WCHAR *w = wide(list, (int)(p - list));
        const BOOL ok = a ? WritePrivateProfileSectionA("s", list, g_ini_a) : WritePrivateProfileSectionW(L"s", w, g_ini);
        const DWORD got = slurp();
        CHECK(ok && got == (DWORD)(q - want) && !memcmp(g_file, want, got), "%c, a section of %d characters: %d, %lu bytes in the file, not %d", a ? 'A' : 'W', (int)(p - list), ok, got, (int)(q - want));
        free(w); free(list); free(want);
    }
    /* no NUL before the end of the memory: refused, however long; a value that is far too long: all of it or an error */
    const char keep[] = "[s]\r\nk=1\r\n";
    char *m = VirtualAlloc(NULL, 0x51000, MEM_RESERVE, PAGE_NOACCESS);
    VirtualAlloc(m, 0x50000, MEM_COMMIT, PAGE_READWRITE);
    memset(m, 'x', 0x50000);
    for (int n = 0x100; n <= 0x50000; n <<= 1) {
        char *u = m + 0x50000 - n;
        for (int k = 0; k < 4; k++) {
            put(keep, sizeof keep - 1);
            SetLastError(77);
            const BOOL ok = k == 0 ? WritePrivateProfileStringW(L"s", L"k", (WCHAR *)u, g_ini) : k == 1 ? WritePrivateProfileStringA("s", "k", u, g_ini_a)
                          : k == 2 ? WritePrivateProfileSectionW(L"s", (WCHAR *)u, g_ini) : WritePrivateProfileSectionA("s", u, g_ini_a);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "no NUL in %d bytes, call %d: %d", n, k, ok);
            CHECK(slurp() == sizeof keep - 1 && !memcmp(g_file, keep, sizeof keep - 1), "no NUL in %d bytes, call %d: the file changed", n, k);
        }
    }
    VirtualFree(m, 0, MEM_RELEASE);
    free(s);
    s = text(20000000);
    put(keep, sizeof keep - 1);
    const BOOL ok = WritePrivateProfileStringA("s", "k", s, g_ini_a);
    CHECK(slurp() == (ok ? 20000009 : sizeof keep - 1), "20000000 characters: %d", ok);
    free(s);
}

typedef struct { WORD vt, r[3]; union { void *p; struct { ULONG n; void *e; } v; ULONGLONG q[2]; } u; } PV_;
typedef struct { WCHAR *name, *key; DWORD format; ULONG_PTR def; DWORD min, max, flags, offset; } ITEM;
#define FN(ret, name, dll, args) ret (WINAPI *name) args = (void *)GetProcAddress(LoadLibraryA(dll), #name); CHECK(name != NULL, #name)
static void test_others(void)
{
    enum { N = 70000 };
    char *s = text(N);
    WCHAR *w = wide(s, N);
    PV_ in = { 31 /* VT_LPWSTR */ }, out = { 0 };
    void *blob = NULL; ULONG cb = 0;

    /* the registry */
    HKEY k;
    WCHAR *dup = NULL;
    DWORD type = 0, n = 0;
    FN(DWORD, ResUtilSetSzValue, "resutils", (HKEY, const WCHAR *, const WCHAR *, WCHAR **));
    FN(WCHAR *, ResUtilDupString, "resutils", (const WCHAR *));
    FN(DWORD, ResUtilDupParameterBlock, "resutils", (BYTE *, const BYTE *, const ITEM *));
    FN(DWORD, ResUtilPropertyListFromParameterBlock, "resutils", (const ITEM *, void *, DWORD *, const BYTE *, DWORD *, DWORD *));
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440long", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), "a key");
    CHECK(!ResUtilSetSzValue(k, L"v", w, &dup) && dup && !wcscmp(dup, w), "ResUtilSetSzValue: %d characters given back", dup ? (int)wcslen(dup) : -1);
    LocalFree(dup);
    WCHAR *r = calloc(N + 8, 2);
    n = (N + 8) * 2;
    CHECK(!RegQueryValueExW(k, L"v", NULL, &type, (BYTE *)r, &n) && type == REG_SZ && n == (N + 1) * 2 && !memcmp(r, w, n), "ResUtilSetSzValue wrote %lu bytes, not %d", n, (N + 1) * 2);
    RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440long");
    CHECK((dup = ResUtilDupString(w)) && !wcscmp(dup, w), "ResUtilDupString: %d", dup ? (int)wcslen(dup) : -1);
    LocalFree(dup);
    ITEM item[2] = { { L"p", NULL, 3 /* CLUSPROP_FORMAT_SZ */ } };
    WCHAR *block = w, *copy = NULL;
    CHECK(!ResUtilDupParameterBlock((BYTE *)&copy, (BYTE *)&block, item) && copy && !wcscmp(copy, w), "ResUtilDupParameterBlock: %d", copy ? (int)wcslen(copy) : -1);
    DWORD size = 0, got = 0, need = 0;
    ResUtilPropertyListFromParameterBlock(item, NULL, &size, (BYTE *)&block, &got, &need);
    CHECK(need > (N + 1) * 2, "ResUtilPropertyListFromParameterBlock: %lu bytes", need);

    /* property values */
    FN(HRESULT, StgSerializePropVariant, "propsys", (const PV_ *, void **, ULONG *));
    FN(HRESULT, InitPropVariantFromStrRet, "propsys", (void *, const void *, PV_ *));
    FN(HRESULT, InitPropVariantFromPropVariantVectorElem, "propsys", (const PV_ *, ULONG, PV_ *));
    FN(HRESULT, InitVariantFromStringArray, "propsys", (const WCHAR **, ULONG, VARIANT *));
    in.u.p = w;
    CHECK(StgSerializePropVariant(&in, &blob, &cb) == S_OK && cb >= 8 + (N + 1) * 2 && *(ULONG *)((char *)blob + 4) == N + 1 && !memcmp((char *)blob + 8, w, (N + 1) * 2), "StgSerializePropVariant: %lu bytes", cb);
    CoTaskMemFree(blob);
    struct { UINT type; union { const void *p; char c[MAX_PATH]; UINT off; } u; } sr = { 0 };
    sr.u.p = w;
    CHECK(InitPropVariantFromStrRet(&sr, NULL, &out) == S_OK && out.vt == 31 && !wcscmp(out.u.p, w), "InitPropVariantFromStrRet: %d", (int)wcslen(out.u.p));
    CoTaskMemFree(out.u.p);
    const WCHAR *vec[2] = { L"", w };
    PV_ v = { 0x1000 | 31 };
    v.u.v.n = 2; v.u.v.e = vec;
    CHECK(InitPropVariantFromPropVariantVectorElem(&v, 1, &out) == S_OK && out.vt == 31 && !wcscmp(out.u.p, w), "InitPropVariantFromPropVariantVectorElem: %d", (int)wcslen(out.u.p));
    CoTaskMemFree(out.u.p);
    VARIANT var; BSTR *b = NULL;
    CHECK(InitVariantFromStringArray(vec, 2, &var) == S_OK && var.vt == (VT_ARRAY | VT_BSTR) && !SafeArrayAccessData(var.parray, (void **)&b) && SysStringLen(b[1]) == N && !wcscmp(b[1], w),
          "InitVariantFromStringArray: %u", b ? SysStringLen(b[1]) : 0);
    SafeArrayUnaccessData(var.parray); VariantClear(&var);

    /* a message; lengths */
    FN(LONG, RtlFormatMessage, "ntdll", (const WCHAR *, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, void *, WCHAR *, ULONG, ULONG *));
    FN(DWORD, SnmpUtilStrlenW, "snmpapi", (const WCHAR *));
    FN(SIZE_T, MIDL_wchar_strlen, "rpcrt4", (const WCHAR *));
    n = 0;
    CHECK(!RtlFormatMessage(w, 0, TRUE, FALSE, FALSE, NULL, r, (N + 8) * 2, &n) && n == (N + 1) * 2 && !wcscmp(r, w), "RtlFormatMessage: %lu bytes", n);
    CHECK(SnmpUtilStrlenW(w) == N, "SnmpUtilStrlenW: %lu", SnmpUtilStrlenW(w));
    char *big = text(1100000);
    WCHAR *wbig = wide(big, 1100000);
    CHECK(MIDL_wchar_strlen(wbig) == 1100000, "MIDL_wchar_strlen: %lu", (unsigned long)MIDL_wchar_strlen(wbig));
    free(big); free(wbig); free(r); free(w); free(s);
}

/* win26100 run14 sweep148 q1440.acp.utf8.GetPrivateProfileStringA, x64 and x86 the same: size, return value, error, bytes */
static void test_utf8(void)
{
    static const struct { DWORD size, ret, err; const char *bytes; } c[] = {
        { 1, 0, 234, "" }, { 2, 1, 234, "a" }, { 3, 2, 234, "a\xFF" }, { 4, 3, 234, "a\xC3\xA9" }, { 5, 4, 234, "a\xC3\xA9\xFF" }, { 6, 5, 234, "a\xC3\xA9\xFF\xFF" },
        { 7, 6, 234, "a\xC3\xA9\xE4\xB8\xAD" }, { 8, 7, 234, "a\xC3\xA9\xE4\xB8\xAD" "b" }, { 20, 7, 0, "a\xC3\xA9\xE4\xB8\xAD" "b" } };
    char b[32];
    CHECK(GetACP() == 65001, "GetACP: %u", GetACP());
    CHECK(WritePrivateProfileStringW(L"s", L"k", L"a\x00E9\x4E2D" L"b", g_ini), "the file");
    for (int i = 0; i < 9; i++) {
        memset(b, '?', sizeof b);
        SetLastError(77);
        const DWORD r = GetPrivateProfileStringA("s", "k", "", b, c[i].size, g_ini_a), e = GetLastError();
        CHECK(r == c[i].ret && e == c[i].err && !memcmp(b, c[i].bytes, r + 1) && b[r + 1] == '?', "size %lu: %lu, error %lu, %02X %02X %02X %02X %02X %02X", c[i].size, r, e,
              (BYTE)b[0], (BYTE)b[1], (BYTE)b[2], (BYTE)b[3], (BYTE)b[4], (BYTE)b[5]);
    }
}

static const WCHAR MAPS[] = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping", MAP[] = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\IniFileMapping\\q1440m.ini";
static LSTATUS map_on(HKEY root, const WCHAR *path)
{
    HKEY m;
    LSTATUS e = RegCreateKeyExW(root, path, 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &m, NULL);
    if (e) return e;
    e = RegSetValueExW(m, L"s", 0, REG_SZ, (const BYTE *)L"USR:Software\\q1440m", 40);
    RegCloseKey(m);
    return e;
}
static LSTATUS map_off(void) { return RegDeleteKeyExW(HKEY_LOCAL_MACHINE, MAP, KEY_WOW64_64KEY, 0); }
static void reads(const WCHAR *want, const char *when)
{
    WCHAR b[16];
    for (int i = 0; i < 2; i++) {
        GetPrivateProfileStringW(L"s", L"k", L"none", b, 16, g_ini);
        CHECK(!wcscmp(b, want), "%s: '%ls', not '%ls'", when, b, want);
    }
}
static void other(const char *what)
{
    char self[MAX_PATH], c[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    sprintf(c, "\"%s\" child %s", self, what);
    CHECK(CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "%s", c);
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(!code, "%s: %lu", c, code);
}
static void test_mapping(void)
{
    HKEY t, h;
    CHECK(!RegCreateKeyW(HKEY_CURRENT_USER, L"Software\\q1440m", &t) && !RegSetValueExW(t, L"k", 0, REG_SZ, (const BYTE *)L"registry", 18), "the values");
    CHECK(WritePrivateProfileStringW(L"s", L"k", L"file", g_ini), "the file");
    reads(L"file", "no mapping");
    CHECK(!map_on(HKEY_LOCAL_MACHINE, MAP), "a mapping");
    reads(L"registry", "a mapping made here");
    CHECK(!map_off(), "no mapping");
    reads(L"file", "a mapping deleted here");
    other("on");
    reads(L"registry", "a mapping made by another process");
    other("off");
    reads(L"file", "a mapping deleted by another process");
    /* another key stands for HKEY_LOCAL_MACHINE for a while */
    CHECK(!map_on(HKEY_LOCAL_MACHINE, MAP) && !RegOverridePredefKey(HKEY_LOCAL_MACHINE, t), "RegOverridePredefKey");
    reads(L"file", "HKEY_LOCAL_MACHINE is a key without a mapping");
    CHECK(!RegOverridePredefKey(HKEY_LOCAL_MACHINE, NULL), "RegOverridePredefKey back");
    reads(L"registry", "HKEY_LOCAL_MACHINE is itself again");
    /* a long value goes there and comes back whole */
    enum { N = 9000000 };
    char *s = text(N);
    WCHAR *w = wide(s, N), *back = calloc(N + 8, 2);
    CHECK(WritePrivateProfileStringW(L"s", L"long", w, g_ini), "a mapped value of %d characters", N);
    const DWORD n = GetPrivateProfileStringW(L"s", L"long", L"default", back, N + 8, g_ini);
    CHECK(n == N && !wcscmp(back, w), "a mapped value of %d characters: %lu read back", N, n);
    free(s); free(w); free(back);
    CHECK(!map_off() && !RegOpenKeyExW(HKEY_LOCAL_MACHINE, MAPS, 0, KEY_READ | KEY_WOW64_64KEY, &h), "the mappings");
    RegCloseKey(h); RegCloseKey(t);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440m");
}

static SIZE_T private_bytes(void)
{
    PROCESS_MEMORY_COUNTERS_EX m = { sizeof m };
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&m, sizeof m), "GetProcessMemoryInfo");
    return m.PrivateUsage;
}
static void test_names(void)
{
    char *s = text(1000000);
    WCHAR *w = wide(s, 1000000), b[16];
    SIZE_T first = 0;
    for (int i = 0; i < 40; i++) {
        w[0] = (WCHAR)(L'A' + i); w[1] = L'x';
        GetPrivateProfileStringW(L"s", L"k", L"none", b, 16, w);
        CHECK(!wcscmp(b, L"none"), "name %d: %ls", i, b);
        if (i == 3) first = private_bytes();
    }
    const SIZE_T last = private_bytes();
    CHECK(last < first + (20 << 20), "36 more names of a million characters: %lu KB more", (unsigned long)((last - first) >> 10));
    free(s); free(w);
}

/* the other process: has the file open without sharing, gives the handle to its parent when told to and closes its own */
static int give(const char *pid, const char *go, const char *path)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL), e = (HANDLE)(ULONG_PTR)strtoul(go, NULL, 10), there = NULL;
    HANDLE p = OpenProcess(PROCESS_DUP_HANDLE, FALSE, strtoul(pid, NULL, 10));
    SetEvent(e);   /* open: the parent starts its read */
    Sleep(200);
    const BOOL ok = h != INVALID_HANDLE_VALUE && DuplicateHandle(GetCurrentProcess(), h, p, &there, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
    Sleep(3000);   /* (ended by the parent) */
    return ok ? 0 : 1;
}
static DWORD WINAPI look(void *b) { GetPrivateProfileStringW(L"s", L"k", L"none", b, 16, g_ini); return 0; }
static void test_arrives(void)
{
    char self[MAX_PATH], c[3 * MAX_PATH];
    WCHAR b[16];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE e = CreateEventW(&sa, FALSE, FALSE, NULL);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    put("[s]\r\nk=file\r\n", 13);
    GetModuleFileNameA(NULL, self, MAX_PATH);
    sprintf(c, "\"%s\" child give %lu %lu \"%s\"", self, GetCurrentProcessId(), (unsigned long)(ULONG_PTR)e, g_ini_a);
    CHECK(CreateProcessA(NULL, c, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "%s", c);
    CHECK(WaitForSingleObject(e, 5000) == WAIT_OBJECT_0, "the other process has the file open");
    HANDLE t = CreateThread(NULL, 0, look, b, 0, NULL);
    CHECK(WaitForSingleObject(t, 1500) == WAIT_OBJECT_0, "the handle did not arrive");   /* (the hook gives up after 2 s) */
    WaitForSingleObject(t, INFINITE);
    CHECK(!wcscmp(b, L"none"), "a file held without sharing all the time was read: %ls", b);
    TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, INFINITE);
    look(b);
    CHECK(!wcscmp(b, L"none"), "the handle that came still counts: %ls", b);
    CloseHandle(t); CloseHandle(e); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

static void read_one(void)
{
    WCHAR b[16];
    CHECK(GetPrivateProfileStringW(L"s", L"k", L"", b, 16, g_ini) == 4 && !wcscmp(b, L"file"), "a read");
}
static void test_cost(void)
{
    int n, locked;
    CHECK(WritePrivateProfileStringW(L"s", L"k", L"file", g_ini), "the file");
    Sleep(50);   /* a file changed just now is read again */
    read_one(); read_one();
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    read_one();
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    printf("a read: %d instructions, %d with a lock\n", n, locked);
    CHECK(n > 1000 && n < (sizeof(void *) == 8 ? 12500 : 16500), "a read of a file that did not change: %d instructions", n);   /* 16930 and 21271 with an open of the registry, 9594 and 12540 without */
}

enum { THREADS = 8, READS = 3000 };
static HANDLE g_go;
static volatile LONG g_slept;
static int sleeps(HANDLE f)
{
    char b[4096], *p; DWORD n = 0;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    ReadFile(f, b, sizeof b - 1, &n, NULL); b[n] = 0;
    p = strstr(b, "\nvoluntary_ctxt_switches:");
    return p ? atoi(p + 25) : -1;
}
static DWORD WINAPI reader(void *arg)
{
    HANDLE f = CreateFileA("Z:\\proc\\thread-self\\status", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    read_one(); sleeps(f);
    WaitForSingleObject(g_go, INFINITE);
    const int a = sleeps(f);
    for (int i = 0; i < READS; i++) read_one();
    const int b = sleeps(f);
    CHECK(a >= 0 && b >= a, "no count of sleeps");
    InterlockedExchangeAdd(&g_slept, b - a);
    CloseHandle(f);
    return 0;
}
static void test_readers(void)
{
    HANDLE t[THREADS];
    CHECK(WritePrivateProfileStringW(L"s", L"k", L"file", g_ini), "the file");
    Sleep(50);
    g_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < THREADS; i++) t[i] = CreateThread(NULL, 0, reader, NULL, 0, NULL);
    Sleep(50);
    SetEvent(g_go);
    WaitForMultipleObjects(THREADS, t, TRUE, INFINITE);
    for (int i = 0; i < THREADS; i++) CloseHandle(t[i]);
    printf("%d reads of one file by %d threads slept %ld times\n", THREADS * READS, THREADS, (long)g_slept);
    CHECK(g_slept < THREADS * READS / 100, "the readers wait for each other: %ld sleeps", (long)g_slept);
    /* a program that shares nothing is still seen, here and after its close */
    WCHAR b[16];
    HANDLE h = CreateFileW(g_ini, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    GetPrivateProfileStringW(L"s", L"k", L"none", b, 16, g_ini);
    CHECK(h != INVALID_HANDLE_VALUE && !wcscmp(b, L"none"), "a file held without sharing: %ls", b);
    CloseHandle(h);
    read_one();
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } part[] = {
        { "long", test_long }, { "others", test_others }, { "utf8", test_utf8 }, { "mapping", test_mapping }, { "names", test_names }, { "arrives", test_arrives },
        { "cost", test_cost }, { "readers", test_readers } };
    WCHAR t[MAX_PATH];
    if (argc > 5 && !strcmp(argv[1], "child")) return give(argv[3], argv[4], argv[5]);
    if (argc > 2 && !strcmp(argv[1], "child")) return !strcmp(argv[2], "on") ? map_on(HKEY_LOCAL_MACHINE, MAP) : map_off();
    GetTempPathW(MAX_PATH, t);
    swprintf(g_dir, MAX_PATH, L"%lsil1440.%lu", t, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_dir, NULL);
    swprintf(g_ini, MAX_PATH, L"%ls\\q1440m.ini", g_dir);
    sprintf(g_ini_a, "%ls", g_ini);
    for (int i = 0; i < (int)(sizeof part / sizeof *part); i++) if (argc > 1 && !strcmp(argv[1], part[i].name)) {
        part[i].fn();
        DeleteFileW(g_ini); RemoveDirectoryW(g_dir);
        if (g_fail) { printf("INI LONG %s FAILED: %ld\n", argv[1], (long)g_fail); return 1; }
        printf("INI LONG %s OK\n", argv[1]);
        return 0;
    }
    printf("which part?\n");
    return 2;
}
