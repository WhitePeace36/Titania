/* wave_1107: CPython test_winreg + sweep88 nt_reg_tx against live Windows 11 26100:
 * RegEnumValue of the performance keys hands out its values once the data block fits (CPython's EnumValue grew its
 * buffer forever: x86 MemoryError, x64 hang), RegQueryInfoKey sizes their value names; a new key's name holds at most
 * 256 characters (NtCreateKey/RegCreateKeyEx/NtRenameKey); NtOpenKeyEx with access 0 looks the key up first;
 * NtQueryKey(KeyFlagsInformation) reports REG_FLAG_VOLATILE / REG_FLAG_LINK. */
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static NTSTATUS (NTAPI *pNtCreateKey)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, ULONG, UNICODE_STRING *, ULONG, ULONG *);
static NTSTATUS (NTAPI *pNtOpenKeyEx)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, ULONG);
static NTSTATUS (NTAPI *pNtQueryKey)(HANDLE, int, void *, ULONG, ULONG *);
static NTSTATUS (NTAPI *pNtRenameKey)(HANDLE, UNICODE_STRING *);
static NTSTATUS (NTAPI *pNtDeleteKey)(HANDLE);
static NTSTATUS (NTAPI *pNtClose)(HANDLE);

#define ST_ACCESS_DENIED ((NTSTATUS)0xC0000022)
#define ST_NOT_FOUND ((NTSTATUS)0xC0000034)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define BASE L"Software\\TitaniaWave1107"

static void oa_init(OBJECT_ATTRIBUTES *oa, UNICODE_STRING *u, HANDLE root, const WCHAR *name)
{
    u->Length = (USHORT)(wcslen(name) * 2);
    u->MaximumLength = u->Length + 2;
    u->Buffer = (WCHAR *)name;
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = u;
    oa->Attributes = OBJ_CASE_INSENSITIVE;
}

/* CPython's winreg.EnumValue: name buffer from RegQueryInfoKey, data buffer doubled while ERROR_MORE_DATA */
static void perf_keys(void)
{
    DWORD nvals = 0, maxvn = 0, nl, dl, type, i;
    WCHAR name[64];
    char aname[64];
    LONG r = RegQueryInfoKeyW(HKEY_PERFORMANCE_DATA, NULL, NULL, NULL, NULL, NULL, NULL, &nvals, &maxvn, NULL, NULL, NULL);
    CHECK(r == ERROR_SUCCESS && nvals == 2 && maxvn >= 6);
    BYTE *buf = NULL;
    DWORD cap = 1;
    for (i = 0; i < 32; i++) {
        BYTE *nb = realloc(buf, cap);
        if (!nb) break;
        buf = nb;
        nl = maxvn + 1; dl = cap; type = 0xdead;
        r = RegEnumValueW(HKEY_PERFORMANCE_DATA, 0, name, &nl, NULL, &type, buf, &dl);
        if (r != ERROR_MORE_DATA) break;
        cap *= 2;
    }
    CHECK(r == ERROR_SUCCESS && i < 32);
    CHECK(nl == 6 && !wcscmp(name, L"Global") && type == REG_BINARY);
    CHECK(dl >= sizeof(PERF_DATA_BLOCK) && !memcmp(((PERF_DATA_BLOCK *)buf)->Signature, L"PERF", 8));
    CHECK(((PERF_DATA_BLOCK *)buf)->TotalByteLength == dl);
    /* the A function, the second value, and the end */
    nl = sizeof aname; dl = cap;
    CHECK(RegEnumValueA(HKEY_PERFORMANCE_DATA, 1, aname, &nl, NULL, &type, buf, &dl) == ERROR_SUCCESS && nl == 6 && type == REG_BINARY);
    nl = 64; dl = cap;
    CHECK(RegEnumValueW(HKEY_PERFORMANCE_DATA, 2, name, &nl, NULL, NULL, buf, &dl) == ERROR_NO_MORE_ITEMS);
    /* no data buffer, or too small a one: MORE_DATA, the sizes untouched (Win11 26100, Wine's test_performance_keys) */
    HKEY keys[3] = { HKEY_PERFORMANCE_DATA, HKEY_PERFORMANCE_TEXT, HKEY_PERFORMANCE_NLSTEXT };
    char *big = malloc(1u << 20);
    for (int k = 0; k < 3 && big; k++) {
        nl = 1u << 20;
        CHECK(RegEnumValueA(keys[k], 0, big, &nl, NULL, NULL, NULL, NULL) == ERROR_MORE_DATA && nl == 1u << 20);
        nl = 64; dl = 4;
        CHECK(RegEnumValueW(keys[k], 0, name, &nl, NULL, NULL, buf, &dl) == ERROR_MORE_DATA && nl == 64 && dl == 4);
    }
    /* too small a name buffer, a data buffer without its size */
    nl = 6; dl = cap;
    CHECK(RegEnumValueW(HKEY_PERFORMANCE_DATA, 0, name, &nl, NULL, NULL, buf, &dl) == ERROR_MORE_DATA && nl == 6);
    nl = 64;
    CHECK(RegEnumValueW(HKEY_PERFORMANCE_DATA, 0, name, &nl, NULL, NULL, buf, NULL) == ERROR_INVALID_PARAMETER);
    free(big);
    free(buf);
}

static void long_names(HKEY base)
{
    WCHAR n300[301], n256[257];
    for (int i = 0; i < 300; i++) n300[i] = (WCHAR)('A' + i % 26);
    n300[300] = 0;
    memcpy(n256, n300, 256 * 2);
    n256[256] = 0;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING u;
    HANDLE h = NULL;
    ULONG disp = 0xdead;
    oa_init(&oa, &u, base, n300);
    CHECK(pNtCreateKey(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp) == ST_INVALID_PARAMETER && !h);
    CHECK(pNtCreateKey(&h, KEY_ALL_ACCESS, &oa, 0, NULL, REG_OPTION_VOLATILE, &disp) == ST_INVALID_PARAMETER);
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(base, n300, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_INVALID_PARAMETER && !hk);
    DWORD nsub = 9;   /* nothing was made */
    CHECK(!RegQueryInfoKeyW(base, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL) && nsub == 0);
    /* 256 characters are fine (CPython's test_long_key), also as a rename target only up to that */
    oa_init(&oa, &u, base, n256);
    CHECK(pNtCreateKey(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp) == 0 && disp == REG_CREATED_NEW_KEY);
    if (h) {
        UNICODE_STRING to = { 600, 602, n300 };
        CHECK(pNtRenameKey(h, &to) == ST_INVALID_PARAMETER);
        pNtDeleteKey(h);
        pNtClose(h);
    }
}

static void open_no_access(HKEY base)
{
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING u;
    HANDLE h = NULL;
    HKEY b;
    CHECK(!RegCreateKeyExW(base, L"b", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &b, NULL));
    RegCloseKey(b);
    /* a missing key: not found before the access is looked at; an existing one: access denied */
    oa_init(&oa, &u, base, L"Vol\\x");
    CHECK(pNtOpenKeyEx(&h, 0, &oa, REG_OPTION_OPEN_LINK) == ST_NOT_FOUND && !h);
    CHECK(pNtOpenKeyEx(&h, 0, &oa, 0) == ST_NOT_FOUND);
    oa_init(&oa, &u, base, L"b");
    CHECK(pNtOpenKeyEx(&h, 0, &oa, REG_OPTION_OPEN_LINK) == ST_ACCESS_DENIED && !h);
    CHECK(pNtOpenKeyEx(&h, 0, &oa, 0) == ST_ACCESS_DENIED && !h);
    CHECK(pNtOpenKeyEx(&h, KEY_READ, &oa, 0) == 0 && h);
    if (h) pNtClose(h);
}

static ULONG key_flags(HANDLE h, NTSTATUS *st)
{
    ULONG f[3] = { 0xdead, 0xdead, 0xdead }, rl = 0;
    *st = pNtQueryKey(h, 5 /* KeyFlagsInformation */, f, sizeof f, &rl);
    return *st == 0 && rl == 12 && f[0] == 0 ? f[1] : 0xdead;
}

static void flags(HKEY base)
{
    HKEY v = NULL, c = NULL, p = NULL;
    NTSTATUS st;
    DWORD disp;
    CHECK(!RegCreateKeyExW(base, L"Vol", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &v, &disp) && disp == REG_CREATED_NEW_KEY);
    CHECK(key_flags(v, &st) == 1 /* REG_FLAG_VOLATILE */);
    CHECK(RegCreateKeyExW(v, L"y", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, NULL) == ERROR_CHILD_MUST_BE_VOLATILE);
    CHECK(!RegCreateKeyExW(v, L"x", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &c, NULL) && key_flags(c, &st) == 1);
    RegCloseKey(c);
    RegCloseKey(v);
    /* opened again (the sweep's every later step): still volatile */
    CHECK(!RegCreateKeyExW(base, L"Vol", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &v, &disp) && disp == REG_OPENED_EXISTING_KEY);
    CHECK(key_flags(v, &st) == 1);
    RegCloseKey(v);
    CHECK(!RegCreateKeyExW(base, L"plain", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &p, NULL) && key_flags(p, &st) == 0);
    RegCloseKey(p);
    /* a link key, opened as itself */
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING u;
    HANDLE h = NULL;
    ULONG d = 0;
    oa_init(&oa, &u, base, L"Lnk");
    CHECK(pNtCreateKey(&h, KEY_ALL_ACCESS | KEY_CREATE_LINK, &oa, 0, NULL, REG_OPTION_CREATE_LINK | REG_OPTION_VOLATILE, &d) == 0);
    if (h) {
        CHECK(key_flags(h, &st) == 3 /* REG_FLAG_VOLATILE | REG_FLAG_LINK */);
        pNtDeleteKey(h);
        pNtClose(h);
    }
    /* misuse: too small a buffer, no handle */
    ULONG f[3], rl = 0;
    CHECK(pNtQueryKey(base, 5, f, 8, &rl) == (NTSTATUS)0xC0000023 && rl == 12);
    CHECK(pNtQueryKey(NULL, 5, f, sizeof f, &rl) == (NTSTATUS)0xC0000008);
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtCreateKey = (void *)GetProcAddress(nt, "NtCreateKey");
    pNtOpenKeyEx = (void *)GetProcAddress(nt, "NtOpenKeyEx");
    pNtQueryKey = (void *)GetProcAddress(nt, "NtQueryKey");
    pNtRenameKey = (void *)GetProcAddress(nt, "NtRenameKey");
    pNtDeleteKey = (void *)GetProcAddress(nt, "NtDeleteKey");
    pNtClose = (void *)GetProcAddress(nt, "NtClose");
    if (!pNtCreateKey || !pNtOpenKeyEx || !pNtQueryKey || !pNtRenameKey || !pNtDeleteKey || !pNtClose) {
        printf("wave_1107: ntdll exports missing\n");
        return 1;
    }
    perf_keys();
    HKEY base;
    RegDeleteTreeW(HKEY_CURRENT_USER, BASE);
    if (RegCreateKeyExW(HKEY_CURRENT_USER, BASE, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &base, NULL)) {
        printf("wave_1107: no base key\n");
        return 1;
    }
    long_names(base);
    open_no_access(base);
    flags(base);
    RegCloseKey(base);
    RegDeleteTreeW(HKEY_CURRENT_USER, BASE);
    if (fails) { printf("wave_1107: %d failures\n", fails); return 1; }
    printf("WAVE_1107 OK\n");
    return 0;
}
