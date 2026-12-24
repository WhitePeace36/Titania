/*
 * Wave 1060 (Audit #36: ntdll VM/object syscalls, registry):
 *   1. A full handle table: RegOpenKeyEx / RegCreateKeyEx / NtOpenKey fail with no handle (bug: ERROR_SUCCESS with a
 *      NULL key, and the key object leaked); once a slot is free they work again.
 *   2. RtlCreateUnicodeString of a string longer than a UNICODE_STRING holds (32767 characters + NUL > 0xFFFE bytes)
 *      fails (Windows; bug: TRUE with Length/MaximumLength wrapped); 32766 characters fit exactly.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; PVOID Sd, Sqos; } OATTR;
typedef LONG (NTAPI *NtOpenKey_t)(HANDLE *, ACCESS_MASK, OATTR *);
typedef BOOLEAN (NTAPI *RtlCreateUnicodeString_t)(USTR *, const WCHAR *);
typedef void (NTAPI *RtlFreeUnicodeString_t)(USTR *);

#define MAX_DUPS 200000   /* tests/run_tests.sh ends the table at 65536 handles (TT_TEST_HANDLE_BLOCKS=1): without that this test fails */

static void test_full_handle_table(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtOpenKey_t pNtOpenKey = (NtOpenKey_t)(void *)GetProcAddress(nt, "NtOpenKey");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE *dups = (HANDLE *)malloc(MAX_DUPS * sizeof *dups);
    CHECK(ev && dups && pNtOpenKey);
    if (!ev || !dups || !pNtOpenKey) return;
    int n = 0;
    while (n < MAX_DUPS && DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &dups[n], 0, FALSE, DUPLICATE_SAME_ACCESS)) n++;
    if (n < MAX_DUPS) {
        HKEY k = (HKEY)(ULONG_PTR)0xBAD;
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k);
        LONG r_open = r; HKEY k_open = k;
        k = (HKEY)(ULONG_PTR)0xBAD;
        DWORD disp = 0;
        LONG r_create = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1060", 0, NULL, REG_OPTION_VOLATILE,
                                        KEY_ALL_ACCESS, NULL, &k, &disp);
        HKEY k_create = k;
        HKEY k_cr = (HKEY)(ULONG_PTR)0xBAD;
        LONG r_cr = RegOpenKeyExW(HKEY_CLASSES_ROOT, L"CLSID", 0, KEY_READ, &k_cr);
        static WCHAR path[] = L"\\Registry\\Machine\\Software";
        USTR u = { sizeof path - 2, sizeof path, path };
        OATTR oa = { sizeof oa, NULL, &u, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        HANDLE hk = (HANDLE)(ULONG_PTR)0xBAD;
        LONG st = pNtOpenKey(&hk, KEY_READ, &oa);
        /* one slot free again: it works */
        CloseHandle(dups[--n]);
        HKEY k2 = NULL;
        LONG r2 = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k2);
        while (n) CloseHandle(dups[--n]);
        CHECK(r_open == ERROR_NO_SYSTEM_RESOURCES && k_open == NULL);
        CHECK(r_create == ERROR_NO_SYSTEM_RESOURCES && k_create == NULL);
        CHECK(r_cr == ERROR_NO_SYSTEM_RESOURCES && k_cr == NULL);
        CHECK(st == (LONG)0xC000009A /* STATUS_INSUFFICIENT_RESOURCES */ && hk == NULL);
        CHECK(r2 == ERROR_SUCCESS && k2 != NULL);
        if (k2) RegCloseKey(k2);
        if (!r_open && k_open) RegCloseKey(k_open);
        if (!r_create && k_create) RegCloseKey(k_create);
        if (!r_cr && k_cr) RegCloseKey(k_cr);
        if (!st && hk) CloseHandle(hk);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1060");
    } else {
        while (n) CloseHandle(dups[--n]);
        printf("FAIL: the handle table is not full after %d handles\n", MAX_DUPS); fails++;
    }
    free(dups);
    CloseHandle(ev);
}

static void test_create_unicode_string_limit(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    RtlCreateUnicodeString_t pCreate = (RtlCreateUnicodeString_t)(void *)GetProcAddress(nt, "RtlCreateUnicodeString");
    RtlFreeUnicodeString_t pFree = (RtlFreeUnicodeString_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    CHECK(pCreate && pFree);
    if (!pCreate || !pFree) return;
    WCHAR *s = (WCHAR *)malloc(32768 * sizeof(WCHAR));
    if (!s) return;
    for (int i = 0; i < 32767; i++) s[i] = L'a';
    s[32767] = 0;
    USTR u = { 0x1234, 0x5678, (PWSTR)(ULONG_PTR)0xBAD };
    CHECK(!pCreate(&u, s));   /* 65536 bytes with the NUL */
    s[32766] = 0;
    memset(&u, 0, sizeof u);
    CHECK(pCreate(&u, s) && u.Length == 65532 && u.MaximumLength == 65534 && u.Buffer && u.Buffer[32766] == 0);
    if (u.Buffer) pFree(&u);
    free(s);
}

int main(void)
{
    test_full_handle_table();
    test_create_unicode_string_limit();
    if (fails) { printf("WAVE_1060 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1060 OK\n");
    return 0;
}
