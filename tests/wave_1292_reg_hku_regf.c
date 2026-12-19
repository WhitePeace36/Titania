/*
 * Wave 1292: Win11 registry engine fidelity regression test:
 *   1. Real HKEY_USERS SID enumeration (.DEFAULT, S-1-5-18 -> .DEFAULT, S-1-5-19,
 *      S-1-5-20, <UserSID> == HKCU, <UserSID>_Classes == HKCU\Software\Classes)
 *      via both RegEnumKeyExW and NtEnumerateKey, plus live bidirectional aliasing
 *      and delete/unload protection.
 *   2. Windows binary hive ("regf") format writer & reader (RegSaveKeyExW
 *      REG_LATEST_FORMAT / REG_STANDARD_FORMAT, valid 4KB base block + XOR checksum
 *      + hbin at 0x1000, nk/vk/lh/lf/ri/db round-trip via RegLoadAppKeyW &
 *      RegRestoreKeyW including Unicode names, all value types, >16KB big data,
 *      >500 subkeys, legacy text hive compat, and ERROR_BADDB on corrupt/truncated input).
 *   3. NtSetInformationKey(KeyWow64FlagsInformation) -> NtQueryKey(KeyFlagsInformation)
 *      user_flags round-trip alongside REG_FLAG_VOLATILE.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName;
    ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef NTSTATUS (NTAPI *pNtQueryKey_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtSetInformationKey_t)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *pNtEnumerateKey_t)(HANDLE, ULONG, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *pNtOpenKey_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS (NTAPI *pNtClose_t)(HANDLE);
typedef LONG (WINAPI *pRegLoadAppKeyW_t)(LPCWSTR, PHKEY, REGSAM, DWORD, DWORD);

#define ST_SUCCESS 0L
#ifndef REG_STANDARD_FORMAT
#define REG_STANDARD_FORMAT 1
#endif
#ifndef REG_LATEST_FORMAT
#define REG_LATEST_FORMAT 2
#endif

static int g_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fail++; } } while (0)

static pNtQueryKey_t          pNtQueryKey;
static pNtSetInformationKey_t pNtSetInformationKey;
static pNtEnumerateKey_t      pNtEnumerateKey;
static pNtOpenKey_t           pNtOpenKey;
static pNtClose_t             pNtClose;
static pRegLoadAppKeyW_t      pRegLoadAppKeyW;

static uint32_t rd32_le(const BYTE *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static uint32_t regf_xor_checksum(const BYTE *hdr)
{
    uint32_t sum = 0;
    for (int i = 0; i < 127; i++) sum ^= rd32_le(hdr + i * 4);
    if (sum == 0xFFFFFFFFu) return 0xFFFFFFFEu;
    if (sum == 0u) return 1u;
    return sum;
}

static int enable_priv(const WCHAR *name)
{
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return 0;
    TOKEN_PRIVILEGES tp;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    int ok = LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid)
          && AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    CloseHandle(tok);
    return ok;
}

static void get_current_user_sid(WCHAR *out, size_t cap)
{
    out[0] = 0;
    BYTE qbuf[512];
    ULONG rlen = 0;
    if (pNtQueryKey(HKEY_CURRENT_USER, 3 /* KeyNameInformation */, qbuf, sizeof(qbuf), &rlen) == ST_SUCCESS) {
        ULONG bytes = rd32_le(qbuf);
        if (bytes > 0 && bytes + 4 <= sizeof(qbuf)) {
            WCHAR path[256];
            size_t n = bytes / 2;
            if (n >= 256) n = 255;
            memcpy(path, qbuf + 4, n * 2);
            path[n] = 0;
            const WCHAR *slash = wcsrchr(path, L'\\');
            if (slash && slash[1]) {
                wcsncpy(out, slash + 1, cap - 1);
                out[cap - 1] = 0;
            }
        }
    }
}

/* 1. Real HKEY_USERS SID enumeration & bidirectional aliasing */
static void test_hkey_users_sids(void)
{
    WCHAR sid[128] = { 0 };
    get_current_user_sid(sid, 128);
    CHECK(wcsncmp(sid, L"S-1-5-21-", 9) == 0);

    WCHAR sid_cls[160];
    _snwprintf(sid_cls, 160, L"%ls_Classes", sid);

    DWORD nsub = 0;
    CHECK(RegQueryInfoKeyW(HKEY_USERS, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
    CHECK(nsub >= 6);

    int saw_def = 0, saw_18 = 0, saw_19 = 0, saw_20 = 0, saw_sid = 0, saw_cls = 0;
    for (DWORD i = 0;; i++) {
        WCHAR name[256] = { 0 };
        DWORD nlen = 256;
        LONG r = RegEnumKeyExW(HKEY_USERS, i, name, &nlen, NULL, NULL, NULL, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        CHECK(r == ERROR_SUCCESS);
        if (wcscmp(name, L".DEFAULT") == 0) saw_def = 1;
        else if (wcscmp(name, L"S-1-5-18") == 0) saw_18 = 1;
        else if (wcscmp(name, L"S-1-5-19") == 0) saw_19 = 1;
        else if (wcscmp(name, L"S-1-5-20") == 0) saw_20 = 1;
        else if (wcscmp(name, sid) == 0) saw_sid = 1;
        else if (wcscmp(name, sid_cls) == 0) saw_cls = 1;
    }
    CHECK(saw_def && saw_18 && saw_19 && saw_20 && saw_sid && saw_cls);

    /* Also verify NtEnumerateKey on \REGISTRY\USER lists all 6 SIDs */
    static const WCHAR uroot[] = L"\\REGISTRY\\USER";
    UNICODE_STRING_ us = { (USHORT)(wcslen(uroot) * 2), (USHORT)((wcslen(uroot) + 1) * 2), (PWSTR)uroot };
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };
    HANDLE hku = NULL;
    CHECK(pNtOpenKey(&hku, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &oa) == ST_SUCCESS && hku != NULL);
    if (hku) {
        int nt_def = 0, nt_18 = 0, nt_19 = 0, nt_20 = 0, nt_sid = 0, nt_cls = 0;
        for (ULONG i = 0;; i++) {
            BYTE buf[512];
            ULONG rl = 0;
            NTSTATUS st = pNtEnumerateKey(hku, i, 0 /* KeyBasicInformation */, buf, sizeof(buf), &rl);
            if (st == (NTSTATUS)0x8000001A /* STATUS_NO_MORE_ENTRIES */) break;
            CHECK(st == ST_SUCCESS);
            ULONG nbytes = rd32_le(buf + 12);
            WCHAR kname[200] = { 0 };
            size_t chars = nbytes / 2;
            if (chars >= 200) chars = 199;
            memcpy(kname, buf + 16, chars * 2);
            kname[chars] = 0;
            if (wcscmp(kname, L".DEFAULT") == 0) nt_def = 1;
            else if (wcscmp(kname, L"S-1-5-18") == 0) nt_18 = 1;
            else if (wcscmp(kname, L"S-1-5-19") == 0) nt_19 = 1;
            else if (wcscmp(kname, L"S-1-5-20") == 0) nt_20 = 1;
            else if (wcscmp(kname, sid) == 0) nt_sid = 1;
            else if (wcscmp(kname, sid_cls) == 0) nt_cls = 1;
        }
        CHECK(nt_def && nt_18 && nt_19 && nt_20 && nt_sid && nt_cls);
        pNtClose(hku);
    }

    /* Live bidirectional aliasing: HKCU <-> HKU\<UserSID> */
    HKEY k_hkcu = NULL, k_hku = NULL;
    WCHAR sid_sub[256];
    _snwprintf(sid_sub, 256, L"%ls\\Software\\TitaniaWave1292Alias", sid);
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Alias", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k_hkcu, NULL) == ERROR_SUCCESS);
    if (k_hkcu) {
        DWORD v1 = 0x12920001u, v2 = 0x12920002u, got = 0, ty = 0, cb = sizeof(got);
        CHECK(RegSetValueExW(k_hkcu, L"FromHKCU", 0, REG_DWORD, (const BYTE *)&v1, sizeof(v1)) == ERROR_SUCCESS);
        CHECK(RegOpenKeyExW(HKEY_USERS, sid_sub, 0, KEY_ALL_ACCESS, &k_hku) == ERROR_SUCCESS && k_hku != NULL);
        if (k_hku) {
            CHECK(RegQueryValueExW(k_hku, L"FromHKCU", NULL, &ty, (BYTE *)&got, &cb) == ERROR_SUCCESS && ty == REG_DWORD && got == v1);
            CHECK(RegSetValueExW(k_hku, L"FromHKU", 0, REG_DWORD, (const BYTE *)&v2, sizeof(v2)) == ERROR_SUCCESS);
            got = 0; cb = sizeof(got);
            CHECK(RegQueryValueExW(k_hkcu, L"FromHKU", NULL, &ty, (BYTE *)&got, &cb) == ERROR_SUCCESS && ty == REG_DWORD && got == v2);
            RegCloseKey(k_hku);
        }
        RegCloseKey(k_hkcu);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Alias");
    }

    /* Live bidirectional aliasing: HKCU\Software\Classes <-> HKU\<UserSID>_Classes <-> HKCR */
    WCHAR cls_sub[256];
    _snwprintf(cls_sub, 256, L"%ls\\TitaniaWave1292Cls", sid_cls);
    HKEY kc1 = NULL, kc2 = NULL, kc3 = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaWave1292Cls", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &kc1, NULL) == ERROR_SUCCESS);
    if (kc1) {
        static const WCHAR s1[] = L"from-classes";
        static const WCHAR s2[] = L"from-sid-classes";
        CHECK(RegSetValueExW(kc1, L"V1", 0, REG_SZ, (const BYTE *)s1, sizeof(s1)) == ERROR_SUCCESS);
        CHECK(RegOpenKeyExW(HKEY_USERS, cls_sub, 0, KEY_ALL_ACCESS, &kc2) == ERROR_SUCCESS && kc2 != NULL);
        if (kc2) {
            WCHAR buf[64] = { 0 }; DWORD ty = 0, cb = sizeof(buf);
            CHECK(RegQueryValueExW(kc2, L"V1", NULL, &ty, (BYTE *)buf, &cb) == ERROR_SUCCESS && wcscmp(buf, s1) == 0);
            CHECK(RegSetValueExW(kc2, L"V2", 0, REG_SZ, (const BYTE *)s2, sizeof(s2)) == ERROR_SUCCESS);
            RegCloseKey(kc2);
        }
        WCHAR buf2[64] = { 0 }; DWORD ty2 = 0, cb2 = sizeof(buf2);
        CHECK(RegQueryValueExW(kc1, L"V2", NULL, &ty2, (BYTE *)buf2, &cb2) == ERROR_SUCCESS && wcscmp(buf2, s2) == 0);
        CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, L"TitaniaWave1292Cls", 0, KEY_READ, &kc3) == ERROR_SUCCESS && kc3 != NULL);
        if (kc3) {
            WCHAR buf3[64] = { 0 }; DWORD ty3 = 0, cb3 = sizeof(buf3);
            CHECK(RegQueryValueExW(kc3, L"V2", NULL, &ty3, (BYTE *)buf3, &cb3) == ERROR_SUCCESS && wcscmp(buf3, s2) == 0);
            RegCloseKey(kc3);
        }
        RegCloseKey(kc1);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\TitaniaWave1292Cls");
    }

    /* Live aliasing: S-1-5-18 <-> .DEFAULT, plus S-1-5-19 and S-1-5-20 accessible */
    HKEY ks18 = NULL, kdef = NULL, ks19 = NULL, ks20 = NULL;
    CHECK(RegCreateKeyExW(HKEY_USERS, L"S-1-5-18\\Software\\TitaniaWave1292Sys", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ks18, NULL) == ERROR_SUCCESS);
    if (ks18) {
        DWORD v = 0x51518u, got = 0, ty = 0, cb = sizeof(got);
        CHECK(RegSetValueExW(ks18, L"Tag", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS);
        CHECK(RegOpenKeyExW(HKEY_USERS, L".DEFAULT\\Software\\TitaniaWave1292Sys", 0, KEY_READ, &kdef) == ERROR_SUCCESS && kdef != NULL);
        if (kdef) {
            CHECK(RegQueryValueExW(kdef, L"Tag", NULL, &ty, (BYTE *)&got, &cb) == ERROR_SUCCESS && got == v);
            RegCloseKey(kdef);
        }
        RegCloseKey(ks18);
        RegDeleteTreeW(HKEY_USERS, L".DEFAULT\\Software\\TitaniaWave1292Sys");
    }
    CHECK(RegOpenKeyExW(HKEY_USERS, L"S-1-5-19\\Software", 0, KEY_READ, &ks19) == ERROR_SUCCESS && ks19 != NULL);
    if (ks19) RegCloseKey(ks19);
    CHECK(RegOpenKeyExW(HKEY_USERS, L"S-1-5-20\\Software", 0, KEY_READ, &ks20) == ERROR_SUCCESS && ks20 != NULL);
    if (ks20) RegCloseKey(ks20);

    /* Built-in user hives cannot be deleted or unloaded */
    CHECK(RegDeleteKeyW(HKEY_USERS, L".DEFAULT") == ERROR_ACCESS_DENIED);
    CHECK(RegDeleteKeyW(HKEY_USERS, L"S-1-5-18") == ERROR_ACCESS_DENIED);
    CHECK(RegDeleteKeyW(HKEY_USERS, L"S-1-5-19") == ERROR_ACCESS_DENIED);
    CHECK(RegDeleteKeyW(HKEY_USERS, L"S-1-5-20") == ERROR_ACCESS_DENIED);
    CHECK(RegDeleteKeyW(HKEY_USERS, sid) == ERROR_ACCESS_DENIED);
    CHECK(RegUnLoadKeyW(HKEY_USERS, L".DEFAULT") == ERROR_ACCESS_DENIED);
    CHECK(RegUnLoadKeyW(HKEY_USERS, sid) == ERROR_ACCESS_DENIED);
}

static BYTE *read_whole_file(const WCHAR *path, DWORD *out_len)
{
    *out_len = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(f, NULL);
    if (sz == INVALID_FILE_SIZE) { CloseHandle(f); return NULL; }
    BYTE *buf = (BYTE *)malloc(sz ? sz : 1);
    DWORD got = 0;
    if (!buf || (sz && (!ReadFile(f, buf, sz, &got, NULL) || got != sz))) {
        free(buf);
        CloseHandle(f);
        return NULL;
    }
    CloseHandle(f);
    *out_len = sz;
    return buf;
}

static int write_whole_file(const WCHAR *path, const void *buf, DWORD len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD put = 0;
    int ok = (!len || (WriteFile(f, buf, len, &put, NULL) && put == len));
    CloseHandle(f);
    return ok;
}

static void verify_loaded_tree(HKEY root, const BYTE *big_expected, DWORD big_len)
{
    /* Default value */
    WCHAR szbuf[128] = { 0 };
    DWORD ty = 0, cb = sizeof(szbuf);
    CHECK(RegQueryValueExW(root, NULL, NULL, &ty, (BYTE *)szbuf, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_SZ && wcscmp(szbuf, L"DefaultVal") == 0);

    /* REG_SZ with Unicode */
    static const WCHAR uni_val[] = { L'H', L'i', L'_', 0x03A9, L'_', 0x65E5, 0x672C, 0 };
    cb = sizeof(szbuf);
    CHECK(RegQueryValueExW(root, L"SzUni", NULL, &ty, (BYTE *)szbuf, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_SZ && wcscmp(szbuf, uni_val) == 0);

    /* REG_EXPAND_SZ */
    cb = sizeof(szbuf);
    CHECK(RegQueryValueExW(root, L"ExpVal", NULL, &ty, (BYTE *)szbuf, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_EXPAND_SZ && wcscmp(szbuf, L"%SystemRoot%\\System32") == 0);

    /* REG_DWORD (inline <=4 B) */
    DWORD dw = 0; cb = sizeof(dw);
    CHECK(RegQueryValueExW(root, L"DwordVal", NULL, &ty, (BYTE *)&dw, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_DWORD && cb == 4 && dw == 0xCAFEBABEu);

    /* REG_QWORD */
    uint64_t qw = 0; cb = sizeof(qw);
    CHECK(RegQueryValueExW(root, L"QwordVal", NULL, &ty, (BYTE *)&qw, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_QWORD && cb == 8 && qw == 0x0123456789ABCDEFull);

    /* Small inline REG_BINARY (2 B) & empty REG_BINARY (0 B) */
    BYTE b2[4] = { 0 }; cb = sizeof(b2);
    CHECK(RegQueryValueExW(root, L"BinTiny", NULL, &ty, b2, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_BINARY && cb == 2 && b2[0] == 0x5Au && b2[1] == 0xA5u);

    cb = sizeof(b2);
    CHECK(RegQueryValueExW(root, L"BinEmpty", NULL, &ty, b2, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_BINARY && cb == 0);

    /* REG_MULTI_SZ */
    static const WCHAR msz_exp[] = L"Alpha\0Beta\0Gamma\0";
    WCHAR msz[64] = { 0 }; cb = sizeof(msz);
    CHECK(RegQueryValueExW(root, L"MultiVal", NULL, &ty, (BYTE *)msz, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_MULTI_SZ && cb == sizeof(msz_exp) && memcmp(msz, msz_exp, sizeof(msz_exp)) == 0);

    /* Large >16KB REG_BINARY (big-data db segments) */
    BYTE *big_got = (BYTE *)malloc(big_len);
    cb = big_len;
    CHECK(big_got != NULL && RegQueryValueExW(root, L"BigBin", NULL, &ty, big_got, &cb) == ERROR_SUCCESS);
    CHECK(ty == REG_BINARY && cb == big_len && memcmp(big_got, big_expected, big_len) == 0);
    free(big_got);

    /* Nested subkey with class & Unicode subkey name */
    HKEY ksub = NULL;
    CHECK(RegOpenKeyExW(root, L"Level1\\Level2\\Level3", 0, KEY_READ, &ksub) == ERROR_SUCCESS && ksub != NULL);
    if (ksub) {
        WCHAR cls[64] = { 0 }; DWORD clen = 64;
        CHECK(RegQueryInfoKeyW(ksub, cls, &clen, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        CHECK(wcscmp(cls, L"Wave1292Class") == 0);
        DWORD d3 = 0; cb = sizeof(d3);
        CHECK(RegQueryValueExW(ksub, L"Deep", NULL, &ty, (BYTE *)&d3, &cb) == ERROR_SUCCESS && d3 == 333u);
        RegCloseKey(ksub);
    }

    static const WCHAR uni_sub[] = { L'S', L'u', L'b', L'_', 0x03A9, L'_', 0x65E5, 0x672C, 0 };
    HKEY kuni = NULL;
    CHECK(RegOpenKeyExW(root, uni_sub, 0, KEY_READ, &kuni) == ERROR_SUCCESS && kuni != NULL);
    if (kuni) {
        DWORD du = 0; cb = sizeof(du);
        CHECK(RegQueryValueExW(kuni, L"UniTag", NULL, &ty, (BYTE *)&du, &cb) == ERROR_SUCCESS && du == 777u);
        RegCloseKey(kuni);
    }

    /* Multi-leaf (ri) subkey list with 520 subkeys */
    HKEY kmany = NULL;
    CHECK(RegOpenKeyExW(root, L"ManySubkeys", 0, KEY_READ, &kmany) == ERROR_SUCCESS && kmany != NULL);
    if (kmany) {
        DWORD cnt = 0;
        CHECK(RegQueryInfoKeyW(kmany, NULL, NULL, NULL, &cnt, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        CHECK(cnt == 520u);
        HKEY k519 = NULL;
        CHECK(RegOpenKeyExW(kmany, L"K_0519", 0, KEY_READ, &k519) == ERROR_SUCCESS && k519 != NULL);
        if (k519) RegCloseKey(k519);
        RegCloseKey(kmany);
    }
}

/* 2. Windows binary regf hive codec */
static void test_regf_codec(void)
{
    enable_priv(L"SeBackupPrivilege");
    enable_priv(L"SeRestorePrivilege");

    WCHAR tmpdir[MAX_PATH] = { 0 };
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);
    WCHAR hive_latest[MAX_PATH], hive_std[MAX_PATH], hive_bad[MAX_PATH], hive_txt[MAX_PATH];
    _snwprintf(hive_latest, MAX_PATH, L"%lswave1292_latest_%lu.hiv", tmpdir, (unsigned long)GetCurrentProcessId());
    _snwprintf(hive_std,    MAX_PATH, L"%lswave1292_std_%lu.hiv",    tmpdir, (unsigned long)GetCurrentProcessId());
    _snwprintf(hive_bad,    MAX_PATH, L"%lswave1292_bad_%lu.hiv",    tmpdir, (unsigned long)GetCurrentProcessId());
    _snwprintf(hive_txt,    MAX_PATH, L"%lswave1292_txt_%lu.hiv",    tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(hive_latest);
    DeleteFileW(hive_std);
    DeleteFileW(hive_bad);
    DeleteFileW(hive_txt);

    const DWORD big_len = 40000u; /* > 2 * 16344 -> 3 db segments */
    BYTE *big_data = (BYTE *)malloc(big_len);
    CHECK(big_data != NULL);
    for (DWORD i = 0; i < big_len; i++) big_data[i] = (BYTE)((i * 131u + 17u) & 0xFFu);

    HKEY src = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Src");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Src", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &src, NULL) == ERROR_SUCCESS);
    if (src) {
        static const WCHAR def_val[] = L"DefaultVal";
        static const WCHAR uni_val[] = { L'H', L'i', L'_', 0x03A9, L'_', 0x65E5, 0x672C, 0 };
        static const WCHAR exp_val[] = L"%SystemRoot%\\System32";
        static const WCHAR msz_val[] = L"Alpha\0Beta\0Gamma\0";
        DWORD dw = 0xCAFEBABEu;
        uint64_t qw = 0x0123456789ABCDEFull;
        BYTE b2[2] = { 0x5Au, 0xA5u };

        CHECK(RegSetValueExW(src, NULL, 0, REG_SZ, (const BYTE *)def_val, sizeof(def_val)) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(src, L"SzUni", 0, REG_SZ, (const BYTE *)uni_val, sizeof(uni_val)) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(src, L"ExpVal", 0, REG_EXPAND_SZ, (const BYTE *)exp_val, sizeof(exp_val)) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(src, L"DwordVal", 0, REG_DWORD, (const BYTE *)&dw, sizeof(dw)) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(src, L"QwordVal", 0, REG_QWORD, (const BYTE *)&qw, sizeof(qw)) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(src, L"BinTiny", 0, REG_BINARY, b2, sizeof(b2)) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(src, L"BinEmpty", 0, REG_BINARY, b2, 0) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(src, L"MultiVal", 0, REG_MULTI_SZ, (const BYTE *)msz_val, sizeof(msz_val)) == ERROR_SUCCESS);
        CHECK(RegSetValueExW(src, L"BigBin", 0, REG_BINARY, big_data, big_len) == ERROR_SUCCESS);

        HKEY k3 = NULL;
        CHECK(RegCreateKeyExW(src, L"Level1\\Level2\\Level3", 0, (LPWSTR)L"Wave1292Class", 0, KEY_ALL_ACCESS, NULL, &k3, NULL) == ERROR_SUCCESS);
        if (k3) {
            DWORD d3 = 333u;
            CHECK(RegSetValueExW(k3, L"Deep", 0, REG_DWORD, (const BYTE *)&d3, sizeof(d3)) == ERROR_SUCCESS);
            RegCloseKey(k3);
        }

        static const WCHAR uni_sub[] = { L'S', L'u', L'b', L'_', 0x03A9, L'_', 0x65E5, 0x672C, 0 };
        HKEY ku = NULL;
        CHECK(RegCreateKeyExW(src, uni_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ku, NULL) == ERROR_SUCCESS);
        if (ku) {
            DWORD du = 777u;
            CHECK(RegSetValueExW(ku, L"UniTag", 0, REG_DWORD, (const BYTE *)&du, sizeof(du)) == ERROR_SUCCESS);
            RegCloseKey(ku);
        }

        HKEY km = NULL;
        CHECK(RegCreateKeyExW(src, L"ManySubkeys", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &km, NULL) == ERROR_SUCCESS);
        if (km) {
            for (int i = 0; i < 520; i++) {
                WCHAR kn[32];
                _snwprintf(kn, 32, L"K_%04d", i);
                HKEY kc = NULL;
                if (RegCreateKeyExW(km, kn, 0, NULL, 0, KEY_WRITE, NULL, &kc, NULL) == ERROR_SUCCESS && kc)
                    RegCloseKey(kc);
            }
            RegCloseKey(km);
        }

        CHECK(RegSaveKeyExW(src, hive_latest, NULL, REG_LATEST_FORMAT) == ERROR_SUCCESS);
        CHECK(RegSaveKeyExW(src, hive_std, NULL, REG_STANDARD_FORMAT) == ERROR_SUCCESS);
        RegCloseKey(src);
    }

    /* Inspect binary regf header & hbin structure of hive_latest */
    DWORD flen = 0;
    BYTE *raw = read_whole_file(hive_latest, &flen);
    CHECK(raw != NULL && flen >= 0x2000u && (flen & 0xFFFu) == 0u);
    if (raw && flen >= 0x2000u) {
        CHECK(memcmp(raw, "regf", 4) == 0);
        CHECK(rd32_le(raw + 0x04) == rd32_le(raw + 0x08)); /* primary == secondary seq */
        CHECK(rd32_le(raw + 0x14) == 1u && rd32_le(raw + 0x18) == 5u);
        CHECK(rd32_le(raw + 0x24) == 0x20u);
        CHECK(rd32_le(raw + 0x28) == flen - 0x1000u);
        CHECK(rd32_le(raw + 0x1FC) == regf_xor_checksum(raw));
        CHECK(memcmp(raw + 0x1000, "hbin", 4) == 0);
        CHECK(rd32_le(raw + 0x1004) == 0u);
        CHECK(memcmp(raw + 0x1024, "nk", 2) == 0);
    }

    /* Inspect hive_std minor version == 3 */
    DWORD slen = 0;
    BYTE *sraw = read_whole_file(hive_std, &slen);
    CHECK(sraw != NULL && slen >= 0x2000u);
    if (sraw && slen >= 0x2000u) {
        CHECK(memcmp(sraw, "regf", 4) == 0);
        CHECK(rd32_le(sraw + 0x14) == 1u && rd32_le(sraw + 0x18) == 3u);
        CHECK(rd32_le(sraw + 0x1FC) == regf_xor_checksum(sraw));
        CHECK(memcmp(sraw + 0x1000, "hbin", 4) == 0);
    }
    free(sraw);

    /* Round-trip via RegLoadAppKeyW */
    if (pRegLoadAppKeyW) {
        HKEY appk = NULL;
        CHECK(pRegLoadAppKeyW(hive_latest, &appk, KEY_READ, 0, 0) == ERROR_SUCCESS && appk != NULL);
        if (appk) {
            verify_loaded_tree(appk, big_data, big_len);
            RegCloseKey(appk);
        }
    }

    /* Round-trip via RegRestoreKeyW for both REG_LATEST_FORMAT and REG_STANDARD_FORMAT */
    HKEY dst1 = NULL, dst2 = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Dst1");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Dst2");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Dst1", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &dst1, NULL) == ERROR_SUCCESS);
    if (dst1) {
        CHECK(RegRestoreKeyW(dst1, hive_latest, 0) == ERROR_SUCCESS);
        verify_loaded_tree(dst1, big_data, big_len);
        RegCloseKey(dst1);
    }
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Dst2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &dst2, NULL) == ERROR_SUCCESS);
    if (dst2) {
        CHECK(RegRestoreKeyW(dst2, hive_std, 0) == ERROR_SUCCESS);
        verify_loaded_tree(dst2, big_data, big_len);
        RegCloseKey(dst2);
    }

    /* Truncated / corrupt regf files MUST fail with ERROR_BADDB (1009) without crashing */
    HKEY bad_dst = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Bad", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &bad_dst, NULL) == ERROR_SUCCESS);
    if (bad_dst && raw && flen >= 0x2000u) {
        /* Case A: truncated header (100 bytes) */
        CHECK(write_whole_file(hive_bad, raw, 100u));
        CHECK(RegRestoreKeyW(bad_dst, hive_bad, 0) == ERROR_BADDB);

        /* Case B: header only (4096 bytes, no hbin) */
        CHECK(write_whole_file(hive_bad, raw, 0x1000u));
        CHECK(RegRestoreKeyW(bad_dst, hive_bad, 0) == ERROR_BADDB);

        /* Case C: bad header XOR checksum */
        raw[0x1FC] ^= 0xFFu;
        CHECK(write_whole_file(hive_bad, raw, flen));
        CHECK(RegRestoreKeyW(bad_dst, hive_bad, 0) == ERROR_BADDB);
        raw[0x1FC] ^= 0xFFu;

        /* Case D: corrupt hbin signature */
        raw[0x1000] = 'X';
        CHECK(write_whole_file(hive_bad, raw, flen));
        CHECK(RegRestoreKeyW(bad_dst, hive_bad, 0) == ERROR_BADDB);
        raw[0x1000] = 'h';

        /* Case E: corrupt root cell offset (unaligned) with recomputed checksum */
        uint32_t saved_root = rd32_le(raw + 0x24);
        uint32_t bad_root = 0x21u;
        memcpy(raw + 0x24, &bad_root, 4);
        uint32_t csum = regf_xor_checksum(raw);
        memcpy(raw + 0x1FC, &csum, 4);
        CHECK(write_whole_file(hive_bad, raw, flen));
        CHECK(RegRestoreKeyW(bad_dst, hive_bad, 0) == ERROR_BADDB);
        memcpy(raw + 0x24, &saved_root, 4);

        /* Case F: legacy TITANIA REGISTRY 1 text hive still loads cleanly */
        static const char legacy_txt[] = "TITANIA REGISTRY 1\n\n[] 0\n\"LegacyKey\"=dword:00000042\n";
        CHECK(write_whole_file(hive_txt, legacy_txt, (DWORD)(sizeof(legacy_txt) - 1)));
        CHECK(RegRestoreKeyW(bad_dst, hive_txt, 0) == ERROR_SUCCESS);
        DWORD lv = 0, ty = 0, cb = sizeof(lv);
        CHECK(RegQueryValueExW(bad_dst, L"LegacyKey", NULL, &ty, (BYTE *)&lv, &cb) == ERROR_SUCCESS && lv == 0x42u);

        RegCloseKey(bad_dst);
    }

    free(raw);
    free(big_data);
    DeleteFileW(hive_latest);
    DeleteFileW(hive_std);
    DeleteFileW(hive_bad);
    DeleteFileW(hive_txt);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Src");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Dst1");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Dst2");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Bad");
}

/* 3. NtQueryKey(KeyFlagsInformation) user_flags round-trip */
static void test_key_flags_user_flags(void)
{
    HKEY kn = NULL, kv = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Flags");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Flags", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &kn, NULL) == ERROR_SUCCESS);
    if (kn) {
        ULONG f[3] = { 0xDEADBEEFu, 0xDEADBEEFu, 0xDEADBEEFu }, rl = 0;
        CHECK(pNtQueryKey(kn, 5 /* KeyFlagsInformation */, f, sizeof(f), &rl) == ST_SUCCESS && rl == 12);
        CHECK(f[0] == 0u && f[1] == 0u);

        ULONG uf = 0x0000000Du;
        CHECK(pNtSetInformationKey(kn, 1 /* KeyWow64FlagsInformation */, &uf, sizeof(uf)) == ST_SUCCESS);
        CHECK(pNtQueryKey(kn, 5, f, sizeof(f), &rl) == ST_SUCCESS && rl == 12);
        CHECK(f[0] == uf && f[1] == 0u);

        CHECK(RegCreateKeyExW(kn, L"VolSub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &kv, NULL) == ERROR_SUCCESS);
        if (kv) {
            ULONG uf2 = 0x00000007u;
            CHECK(pNtSetInformationKey(kv, 1, &uf2, sizeof(uf2)) == ST_SUCCESS);
            CHECK(pNtQueryKey(kv, 5, f, sizeof(f), &rl) == ST_SUCCESS && rl == 12);
            CHECK(f[0] == uf2 && f[1] == 1u /* REG_FLAG_VOLATILE */);
            RegCloseKey(kv);
        }
        RegCloseKey(kn);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaWave1292Flags");
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    pNtQueryKey          = (pNtQueryKey_t)GetProcAddress(nt, "NtQueryKey");
    pNtSetInformationKey = (pNtSetInformationKey_t)GetProcAddress(nt, "NtSetInformationKey");
    pNtEnumerateKey      = (pNtEnumerateKey_t)GetProcAddress(nt, "NtEnumerateKey");
    pNtOpenKey           = (pNtOpenKey_t)GetProcAddress(nt, "NtOpenKey");
    pNtClose             = (pNtClose_t)GetProcAddress(nt, "NtClose");
    pRegLoadAppKeyW      = (pRegLoadAppKeyW_t)GetProcAddress(adv, "RegLoadAppKeyW");

    CHECK(pNtQueryKey && pNtSetInformationKey && pNtEnumerateKey && pNtOpenKey && pNtClose);
    if (pNtQueryKey && pNtSetInformationKey && pNtEnumerateKey && pNtOpenKey && pNtClose) {
        test_hkey_users_sids();
        test_regf_codec();
        test_key_flags_user_flags();
    }

    if (g_fail) {
        printf("WAVE_1292_REG_HKU_REGF FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1292_REG_HKU_REGF OK\n");
    return 0;
}
