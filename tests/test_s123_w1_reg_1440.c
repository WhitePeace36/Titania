/* Regression test for Sweep 123 Wave 1 (src/registry.cpp):
 *   S123-NFP-30 (P0): RegOpenUserClassesRoot token kind ('K', not 'T') & NULL rejection; RegQueryReflectionKey
 *   S123-NFP-21 (P1): RegGetValueW/A RRF_RT_DWORD/RRF_RT_QWORD accept <= 4 / <= 8 byte REG_BINARY
 *   S123-NFP-22 (P1): RegGetValueW/A 0-byte / 1-NUL REG_MULTI_SZ returns double-NUL (4B W / 2B A)
 *   S123-NFP-27 (P1): RegQueryMultipleValuesW/A 4-byte inter-value alignment padding (no trailing pad)
 *   S123-NFP-24 (P2): RegCreateKeyExW multipart trailing '\' disp=2 & RegQueryInfoKeyW *lpcchClass=room-1 on 122
 *   S123-NFP-25 (P2): RegQueryValueW/A unset default value returns 0 + unit even when cb < unit (without OOB write)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef HANDLE (WINAPI *pCreateTransaction_t)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);

static void test_nfp30_user_classes_and_reflection(HKEY root)
{
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok, "OpenProcessToken");

    HKEY hk = (HKEY)0x1234;
    LONG r = RegOpenUserClassesRoot(tok, 0, KEY_READ | KEY_WRITE, &hk);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "NFP-30 real token r=%ld hk=%p", r, (void *)hk);
    if (r == ERROR_SUCCESS) {
        DWORD v = 0x5123u, got = 0, cb = sizeof got;
        CHECK(RegSetValueExW(hk, L"TitaniaS123Ucr", 0, REG_DWORD, (const BYTE *)&v, sizeof v) == 0, "NFP-30 write");
        CHECK(RegGetValueW(HKEY_CURRENT_USER, L"Software\\Classes", L"TitaniaS123Ucr", RRF_RT_REG_DWORD, NULL, &got, &cb) == 0 && got == v,
              "NFP-30 maps to HKCU\\Software\\Classes");
        RegDeleteValueW(hk, L"TitaniaS123Ucr");
        RegCloseKey(hk);
    }

    hk = NULL;
    CHECK(RegOpenUserClassesRoot(tok, 1, KEY_READ, &hk) == ERROR_INVALID_PARAMETER, "NFP-30 bad opt");
    CHECK(RegOpenUserClassesRoot(NULL, 0, KEY_READ, &hk) == ERROR_INVALID_PARAMETER, "NFP-30 NULL token");
    CHECK(RegOpenUserClassesRoot(tok, 0, KEY_READ, NULL) == ERROR_INVALID_PARAMETER, "NFP-30 NULL out");

    /* Pseudo process/thread/effective token handles */
    static const LONG_PTR ptoks[3] = { -4, -5, -6 };
    for (int i = 0; i < 3; i++) {
        hk = NULL;
        r = RegOpenUserClassesRoot((HANDLE)ptoks[i], 0, KEY_READ, &hk);
        CHECK(r == ERROR_SUCCESS && hk != NULL, "NFP-30 pseudo token %d r=%ld", i, r);
        if (r == ERROR_SUCCESS) RegCloseKey(hk);
    }

    /* Bogus / non-token handles must fail with ERROR_INVALID_HANDLE */
    CHECK(RegOpenUserClassesRoot((HANDLE)(ULONG_PTR)0x1234, 0, KEY_READ, &hk) == ERROR_INVALID_HANDLE, "NFP-30 bogus handle");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (ev) {
        CHECK(RegOpenUserClassesRoot(ev, 0, KEY_READ, &hk) == ERROR_INVALID_HANDLE, "NFP-30 event handle rejected");
        CloseHandle(ev);
    }

    /* KTM transaction handle ('T' custom kind) must NOT be accepted as a token ('K') */
    HMODULE ktm = LoadLibraryW(L"ktmw32.dll");
    if (ktm) {
        pCreateTransaction_t pCreateTx = (pCreateTransaction_t)GetProcAddress(ktm, "CreateTransaction");
        if (pCreateTx) {
            HANDLE tx = pCreateTx(NULL, NULL, 0, 0, 0, 0, NULL);
            if (tx && tx != INVALID_HANDLE_VALUE) {
                CHECK(RegOpenUserClassesRoot(tx, 0, KEY_READ, &hk) == ERROR_INVALID_HANDLE, "NFP-30 KTM tx handle rejected");
                CloseHandle(tx);
            }
        }
        FreeLibrary(ktm);
    }

    CloseHandle(tok);

    /* RegQueryReflectionKey / RegDisableReflectionKey / RegEnableReflectionKey */
    BOOL dis = FALSE;
    CHECK(RegQueryReflectionKey(root, &dis) == ERROR_SUCCESS && dis == TRUE, "NFP-30 query valid key");
    dis = FALSE;
    CHECK(RegQueryReflectionKey(INVALID_HANDLE_VALUE, &dis) == ERROR_SUCCESS && dis == TRUE, "NFP-30 query INVALID_HANDLE_VALUE");
    dis = FALSE;
    CHECK(RegQueryReflectionKey((HKEY)(ULONG_PTR)0x1234, &dis) == ERROR_SUCCESS && dis == TRUE, "NFP-30 query bogus handle");
    CHECK(RegQueryReflectionKey(root, NULL) == ERROR_INVALID_PARAMETER, "NFP-30 query NULL out");
    CHECK(RegDisableReflectionKey(INVALID_HANDLE_VALUE) == ERROR_SUCCESS, "NFP-30 disable INVALID_HANDLE_VALUE");
    CHECK(RegEnableReflectionKey(INVALID_HANDLE_VALUE) == ERROR_SUCCESS, "NFP-30 enable INVALID_HANDLE_VALUE");
}

static void test_nfp21_rrf_binary_sizes(HKEY root)
{
    HKEY k = NULL;
    CHECK(RegCreateKeyExW(root, L"r21", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "NFP-21 create");
    const BYTE b9[9] = { 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    CHECK(RegSetValueExW(k, L"b0", 0, REG_BINARY, b9, 0) == 0, "set b0");
    CHECK(RegSetValueExW(k, L"b2", 0, REG_BINARY, b9, 2) == 0, "set b2");
    CHECK(RegSetValueExW(k, L"b4", 0, REG_BINARY, b9, 4) == 0, "set b4");
    CHECK(RegSetValueExW(k, L"b5", 0, REG_BINARY, b9, 5) == 0, "set b5");
    CHECK(RegSetValueExW(k, L"b8", 0, REG_BINARY, b9, 8) == 0, "set b8");
    CHECK(RegSetValueExW(k, L"b9", 0, REG_BINARY, b9, 9) == 0, "set b9");

    BYTE buf[16];
    DWORD type = 0, cb = sizeof buf;
    /* RRF_RT_DWORD accepts 0..4 byte REG_BINARY, rejects >= 5 */
    cb = sizeof buf; type = 0;
    CHECK(RegGetValueW(k, NULL, L"b0", RRF_RT_DWORD, &type, buf, &cb) == 0 && type == REG_BINARY && cb == 0, "NFP-21 dw b0");
    cb = sizeof buf; type = 0;
    memset(buf, 0xAA, sizeof buf);
    CHECK(RegGetValueW(k, NULL, L"b2", RRF_RT_DWORD, &type, buf, &cb) == 0 && type == REG_BINARY && cb == 2 && buf[0] == 1 && buf[1] == 2,
          "NFP-21 dw b2");
    cb = sizeof buf; type = 0;
    CHECK(RegGetValueW(k, NULL, L"b4", RRF_RT_DWORD, &type, buf, &cb) == 0 && type == REG_BINARY && cb == 4, "NFP-21 dw b4");
    cb = sizeof buf;
    CHECK(RegGetValueW(k, NULL, L"b5", RRF_RT_DWORD, NULL, buf, &cb) == ERROR_DATATYPE_MISMATCH, "NFP-21 dw b5 -> 1629");
    cb = sizeof buf;
    CHECK(RegGetValueW(k, NULL, L"b8", RRF_RT_DWORD, NULL, buf, &cb) == ERROR_DATATYPE_MISMATCH, "NFP-21 dw b8 -> 1629");

    /* RRF_RT_QWORD accepts 0..8 byte REG_BINARY, rejects >= 9 */
    cb = sizeof buf; type = 0;
    CHECK(RegGetValueW(k, NULL, L"b0", RRF_RT_QWORD, &type, buf, &cb) == 0 && type == REG_BINARY && cb == 0, "NFP-21 qw b0");
    cb = sizeof buf; type = 0;
    CHECK(RegGetValueW(k, NULL, L"b4", RRF_RT_QWORD, &type, buf, &cb) == 0 && type == REG_BINARY && cb == 4, "NFP-21 qw b4");
    cb = sizeof buf; type = 0;
    CHECK(RegGetValueW(k, NULL, L"b8", RRF_RT_QWORD, &type, buf, &cb) == 0 && type == REG_BINARY && cb == 8, "NFP-21 qw b8");
    cb = sizeof buf;
    CHECK(RegGetValueW(k, NULL, L"b9", RRF_RT_QWORD, NULL, buf, &cb) == ERROR_DATATYPE_MISMATCH, "NFP-21 qw b9 -> 1629");

    /* ANSI path shares the exact same logic */
    cb = sizeof buf; type = 0;
    CHECK(RegGetValueA(k, NULL, "b2", RRF_RT_DWORD, &type, buf, &cb) == 0 && type == REG_BINARY && cb == 2, "NFP-21 A dw b2");
    cb = sizeof buf;
    CHECK(RegGetValueA(k, NULL, "b8", RRF_RT_DWORD, NULL, buf, &cb) == ERROR_DATATYPE_MISMATCH, "NFP-21 A dw b8");
    cb = sizeof buf; type = 0;
    CHECK(RegGetValueA(k, NULL, "b4", RRF_RT_QWORD, &type, buf, &cb) == 0 && type == REG_BINARY && cb == 4, "NFP-21 A qw b4");
    cb = sizeof buf;
    CHECK(RegGetValueA(k, NULL, "b9", RRF_RT_QWORD, NULL, buf, &cb) == ERROR_DATATYPE_MISMATCH, "NFP-21 A qw b9");

    /* Mixed flag RRF_RT_DWORD | RRF_RT_REG_SZ allows arbitrary REG_BINARY */
    cb = sizeof buf;
    CHECK(RegGetValueW(k, NULL, L"b9", RRF_RT_DWORD | RRF_RT_REG_SZ, NULL, buf, &cb) == 0 && cb == 9, "NFP-21 mix b9");

    RegCloseKey(k);
}

static void test_nfp22_empty_multisz(HKEY root)
{
    HKEY k = NULL;
    CHECK(RegCreateKeyExW(root, L"r22", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "NFP-22 create");
    const WCHAR nul1[1] = { 0 };
    const WCHAR nul2[2] = { 0, 0 };
    const BYTE odd1[1] = { 'A' };
    CHECK(RegSetValueExW(k, L"m0", 0, REG_MULTI_SZ, (const BYTE *)nul1, 0) == 0, "set m0");
    CHECK(RegSetValueExW(k, L"m1nul", 0, REG_MULTI_SZ, (const BYTE *)nul1, 2) == 0, "set m1nul");
    CHECK(RegSetValueExW(k, L"m2nul", 0, REG_MULTI_SZ, (const BYTE *)nul2, 4) == 0, "set m2nul");
    CHECK(RegSetValueExW(k, L"modd1", 0, REG_MULTI_SZ, odd1, 1) == 0, "set modd1");

    WCHAR wbuf[16];
    DWORD cb = 0;
    /* m0 (0 bytes stored): NULL query -> 4, data read -> 4 bytes L"\0\0", cb=2 -> ERROR_MORE_DATA + 4 */
    CHECK(RegGetValueW(k, NULL, L"m0", RRF_RT_REG_MULTI_SZ, NULL, NULL, &cb) == 0 && cb == 4, "NFP-22 m0 null cb=%lu", cb);
    memset(wbuf, 0xCC, sizeof wbuf);
    cb = sizeof wbuf;
    CHECK(RegGetValueW(k, NULL, L"m0", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb) == 0 && cb == 4 && wbuf[0] == 0 && wbuf[1] == 0,
          "NFP-22 m0 read cb=%lu w0=%x w1=%x", cb, wbuf[0], wbuf[1]);
    cb = 2;
    CHECK(RegGetValueW(k, NULL, L"m0", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb) == ERROR_MORE_DATA && cb == 4,
          "NFP-22 m0 small2 cb=%lu", cb);

    /* Single-NUL and 1-byte odd REG_MULTI_SZ also yield double-NUL (4 bytes W) */
    memset(wbuf, 0xCC, sizeof wbuf);
    cb = sizeof wbuf;
    CHECK(RegGetValueW(k, NULL, L"m1nul", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb) == 0 && cb == 4 && wbuf[0] == 0 && wbuf[1] == 0,
          "NFP-22 m1nul read cb=%lu", cb);
    memset(wbuf, 0xCC, sizeof wbuf);
    cb = sizeof wbuf;
    CHECK(RegGetValueW(k, NULL, L"m2nul", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb) == 0 && cb == 4 && wbuf[0] == 0 && wbuf[1] == 0,
          "NFP-22 m2nul read cb=%lu", cb);
    memset(wbuf, 0xCC, sizeof wbuf);
    cb = sizeof wbuf;
    CHECK(RegGetValueW(k, NULL, L"modd1", RRF_RT_REG_MULTI_SZ, NULL, wbuf, &cb) == 0 && cb == 4 && wbuf[0] == 0 && wbuf[1] == 0,
          "NFP-22 modd1 read cb=%lu", cb);

    /* ANSI: 0-byte and 1-NUL REG_MULTI_SZ return 2 bytes "\0\0" */
    char abuf[16];
    memset(abuf, 0xCC, sizeof abuf);
    cb = sizeof abuf;
    CHECK(RegGetValueA(k, NULL, "m0", RRF_RT_REG_MULTI_SZ, NULL, abuf, &cb) == 0 && cb == 2 && abuf[0] == 0 && abuf[1] == 0,
          "NFP-22 A m0 read cb=%lu", cb);
    memset(abuf, 0xCC, sizeof abuf);
    cb = sizeof abuf;
    CHECK(RegGetValueA(k, NULL, "m1nul", RRF_RT_REG_MULTI_SZ, NULL, abuf, &cb) == 0 && cb == 2 && abuf[0] == 0 && abuf[1] == 0,
          "NFP-22 A m1nul read cb=%lu", cb);

    RegCloseKey(k);
}

static void test_nfp24_slashes_and_class_len(HKEY root)
{
    HKEY base = NULL, k1 = NULL, k2 = NULL, k3 = NULL, k4 = NULL, k5 = NULL;
    DWORD d1 = 0, d2 = 0, d3 = 0, d5 = 0;
    CHECK(RegCreateKeyExW(root, L"r24", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &base, NULL) == 0, "NFP-24 base");

    /* Multipart creation ending in '\' returns REG_OPENED_EXISTING_KEY (2) and still preserves class */
    CHECK(RegCreateKeyExW(base, L"SubA\\SubB\\", 0, (LPWSTR)L"MyCls", 0, KEY_ALL_ACCESS, NULL, &k1, &d1) == 0 && d1 == REG_OPENED_EXISTING_KEY,
          "NFP-24 multipart trailing slash d1=%lu", d1);
    CHECK(RegCreateKeyExW(base, L"SubA\\SubB", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k2, &d2) == 0 && d2 == REG_OPENED_EXISTING_KEY,
          "NFP-24 reopen existing d2=%lu", d2);
    /* Double backslash without trailing '\' returns REG_CREATED_NEW_KEY (1) */
    CHECK(RegCreateKeyExW(base, L"SubC\\\\SubD", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k3, &d3) == 0 && d3 == REG_CREATED_NEW_KEY,
          "NFP-24 double slash d3=%lu", d3);
    /* Leading slash -> ERROR_BAD_PATHNAME (161) */
    CHECK(RegCreateKeyExW(base, L"\\LeadSlash", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k4, NULL) == ERROR_BAD_PATHNAME,
          "NFP-24 lead slash");
    /* Single new component with trailing '\' (no missing parent) returns REG_CREATED_NEW_KEY (1) */
    CHECK(RegCreateKeyExW(base, L"Single\\", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k5, &d5) == 0 && d5 == REG_CREATED_NEW_KEY,
          "NFP-24 single trailing slash d5=%lu", d5);

    /* RegQueryInfoKeyW class buffer boundaries for 5-char L"MyCls" */
    WCHAR cls[16];
    DWORD cl = 0;
    cls[0] = L'Z';
    CHECK(RegQueryInfoKeyW(k1, cls, &cl, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && cl == 0 && cls[0] == L'Z',
          "NFP-24 cl=0 cl=%lu", cl);
    cl = 4; cls[0] = L'Z';
    CHECK(RegQueryInfoKeyW(k1, cls, &cl, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_MORE_DATA && cl == 5 && cls[0] == L'Z',
          "NFP-24 cl=4 cl=%lu", cl);
    cl = 5; cls[0] = L'Z';
    CHECK(RegQueryInfoKeyW(k1, cls, &cl, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_INSUFFICIENT_BUFFER && cl == 4 && cls[0] == L'Z',
          "NFP-24 cl=5 cl=%lu (want 4)", cl);
    cl = 6; cls[0] = 0;
    CHECK(RegQueryInfoKeyW(k1, cls, &cl, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && cl == 5 && wcscmp(cls, L"MyCls") == 0,
          "NFP-24 cl=6 cl=%lu", cl);

    /* RegQueryInfoKeyA cl=5 truncates to 4 chars + NUL and returns ERROR_MORE_DATA */
    char acls[16];
    cl = 5; memset(acls, 'Z', sizeof acls);
    CHECK(RegQueryInfoKeyA(k1, acls, &cl, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_MORE_DATA && cl == 4 && strcmp(acls, "MyCl") == 0,
          "NFP-24 A cl=5 cl=%lu '%s'", cl, acls);

    RegCloseKey(k5); RegCloseKey(k3); RegCloseKey(k2); RegCloseKey(k1); RegCloseKey(base);
}

static void test_nfp25_query_default_unset(HKEY root)
{
    HKEY base = NULL, sub = NULL;
    CHECK(RegCreateKeyExW(root, L"r25", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &base, NULL) == 0, "NFP-25 base");
    CHECK(RegCreateKeyExW(base, L"EmptySub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL) == 0, "NFP-25 sub");

    WCHAR wbuf[8];
    LONG cb = sizeof wbuf;
    wbuf[0] = L'X';
    CHECK(RegQueryValueW(base, L"EmptySub", wbuf, &cb) == ERROR_SUCCESS && cb == 2 && wbuf[0] == 0,
          "NFP-25 unset full cb=%ld", cb);

    /* cb = 1 (< sizeof(WCHAR)) and cb = 0 must return ERROR_SUCCESS, *lpcb = 2, and NOT write OOB */
    BYTE sentinel[4] = { 0x5A, 0xA5, 0x5A, 0xA5 };
    cb = 1;
    CHECK(RegQueryValueW(base, L"EmptySub", (LPWSTR)sentinel, &cb) == ERROR_SUCCESS && cb == 2 &&
          sentinel[0] == 0x5A && sentinel[1] == 0xA5,
          "NFP-25 unset cb=1 cb=%ld s0=%x s1=%x", cb, sentinel[0], sentinel[1]);
    cb = 0;
    CHECK(RegQueryValueW(base, L"EmptySub", (LPWSTR)sentinel, &cb) == ERROR_SUCCESS && cb == 2 &&
          sentinel[0] == 0x5A && sentinel[1] == 0xA5,
          "NFP-25 unset cb=0 cb=%ld", cb);

    /* ANSI: cb = 0 returns 0, *lpcb = 1, buffer untouched; cb = 1 writes NUL */
    cb = 0;
    CHECK(RegQueryValueA(base, "EmptySub", (LPSTR)sentinel, &cb) == ERROR_SUCCESS && cb == 1 && sentinel[0] == 0x5A,
          "NFP-25 A unset cb=0 cb=%ld", cb);
    cb = 1;
    CHECK(RegQueryValueA(base, "EmptySub", (LPSTR)sentinel, &cb) == ERROR_SUCCESS && cb == 1 && sentinel[0] == 0 && sentinel[1] == 0xA5,
          "NFP-25 A unset cb=1 cb=%ld", cb);

    /* Missing subkey still returns ERROR_FILE_NOT_FOUND */
    cb = sizeof wbuf;
    CHECK(RegQueryValueW(base, L"NoSuchSub", wbuf, &cb) == ERROR_FILE_NOT_FOUND, "NFP-25 missing subkey");

    RegCloseKey(sub); RegCloseKey(base);
}

static void test_nfp27_query_multiple_align(HKEY root)
{
    HKEY k = NULL;
    CHECK(RegCreateKeyExW(root, L"r27", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "NFP-27 create");
    const BYTE b1[1] = { 0x5A };
    const DWORD dw = 0x11223344u;
    CHECK(RegSetValueExW(k, L"v1", 0, REG_BINARY, b1, 1) == 0, "set v1");
    CHECK(RegSetValueExW(k, L"v2", 0, REG_DWORD, (const BYTE *)&dw, 4) == 0, "set v2");
    CHECK(RegSetValueExW(k, L"v3", 0, REG_SZ, (const BYTE *)L"Hi", 6) == 0, "set v3");
    CHECK(RegSetValueExW(k, L"v0", 0, REG_NONE, b1, 0) == 0, "set v0");

    VALENTW vals[3] = {
        { (LPWSTR)L"v1", 0, 0, 0 },
        { (LPWSTR)L"v2", 0, 0, 0 },
        { (LPWSTR)L"v3", 0, 0, 0 },
    };
    DWORD tot = 0;
    CHECK(RegQueryMultipleValuesW(k, vals, 3, NULL, &tot) == ERROR_MORE_DATA && tot == 14,
          "NFP-27 null query tot=%lu (want 14)", tot);

    BYTE buf[64];
    DWORD sm = 13;
    CHECK(RegQueryMultipleValuesW(k, vals, 3, (LPWSTR)buf, &sm) == ERROR_MORE_DATA && sm == 14,
          "NFP-27 small13 tot=%lu", sm);

    memset(buf, 0xCC, sizeof buf);
    DWORD cap = sizeof buf;
    LONG r = RegQueryMultipleValuesW(k, vals, 3, (LPWSTR)buf, &cap);
    DWORD_PTR off1 = vals[1].ve_valueptr - vals[0].ve_valueptr;
    DWORD_PTR off2 = vals[2].ve_valueptr - vals[0].ve_valueptr;
    CHECK(r == ERROR_SUCCESS && cap == 14 && vals[0].ve_valueptr == (DWORD_PTR)buf && off1 == 4 && off2 == 8,
          "NFP-27 ok r=%ld cap=%lu off1=%lu off2=%lu", r, cap, (unsigned long)off1, (unsigned long)off2);
    CHECK(*(const BYTE *)vals[0].ve_valueptr == 0x5A &&
          buf[1] == 0 && buf[2] == 0 && buf[3] == 0 &&
          *(const DWORD *)vals[1].ve_valueptr == 0x11223344u &&
          wcscmp((const WCHAR *)vals[2].ve_valueptr, L"Hi") == 0 &&
          buf[14] == 0xCC,
          "NFP-27 data & zeroed pad & no trailing overwrite");

    /* Exact-fit buffer (cap = 14) succeeds */
    cap = 14;
    CHECK(RegQueryMultipleValuesW(k, vals, 3, (LPWSTR)buf, &cap) == ERROR_SUCCESS && cap == 14, "NFP-27 exact14");

    /* 0-byte first value followed by 4-byte value needs no extra padding (off1 == 0) */
    VALENTW zvals[2] = { { (LPWSTR)L"v0", 0, 0, 0 }, { (LPWSTR)L"v2", 0, 0, 0 } };
    cap = sizeof buf;
    CHECK(RegQueryMultipleValuesW(k, zvals, 2, (LPWSTR)buf, &cap) == ERROR_SUCCESS && cap == 4 &&
          zvals[0].ve_valuelen == 0 && zvals[1].ve_valueptr == (DWORD_PTR)buf && *(const DWORD *)zvals[1].ve_valueptr == 0x11223344u,
          "NFP-27 zero-len first value cap=%lu", cap);

    /* ANSI alignment: 1B + 3B pad + 4B + 3B("Hi\0") = 11 */
    VALENTA avals[3] = {
        { (LPSTR)"v1", 0, 0, 0 },
        { (LPSTR)"v2", 0, 0, 0 },
        { (LPSTR)"v3", 0, 0, 0 },
    };
    memset(buf, 0xCC, sizeof buf);
    cap = sizeof buf;
    r = RegQueryMultipleValuesA(k, avals, 3, (LPSTR)buf, &cap);
    CHECK(r == ERROR_SUCCESS && cap == 11 &&
          avals[0].ve_valueptr == (DWORD_PTR)buf &&
          avals[1].ve_valueptr == (DWORD_PTR)(buf + 4) &&
          avals[2].ve_valueptr == (DWORD_PTR)(buf + 8) &&
          strcmp((const char *)avals[2].ve_valueptr, "Hi") == 0,
          "NFP-27 A align r=%ld cap=%lu", r, cap);

    RegCloseKey(k);
}

int main(void)
{
    WCHAR root_path[128];
    swprintf(root_path, 128, L"Software\\TitaniaS123W1Reg_%lu", (unsigned long)GetCurrentProcessId());
    RegDeleteTreeW(HKEY_CURRENT_USER, root_path);
    HKEY root = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &root, NULL) == 0, "create root");
    if (root) {
        test_nfp30_user_classes_and_reflection(root);
        test_nfp21_rrf_binary_sizes(root);
        test_nfp22_empty_multisz(root);
        test_nfp24_slashes_and_class_len(root);
        test_nfp25_query_default_unset(root);
        test_nfp27_query_multiple_align(root);
        RegCloseKey(root);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, root_path);
    if (g_fail) {
        fprintf(stderr, "TEST_S123_W1_REG_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S123_W1_REG_1440 OK\n");
    return 0;
}
