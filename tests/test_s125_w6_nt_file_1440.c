/* Sweep-125 Wave 6 regression test (S125-OPEN-6 [P0], 13, 14, 15, 16)
 * Real Win11 10.0.26100 parity (sweep125_win26100_{x64,x86}.tsv):
 *   S125-OPEN-6  (RP-11): NtQueryMultipleValueKey 4-byte inter-value alignment,
 *                         STATUS_BUFFER_OVERFLOW (0x80000005), *len = written, *ret = total
 *   S125-OPEN-13 (WO-38): GetVolumeInformationW & ByHandleW nFileSystemNameSize/nVolumeNameSize == 0 -> ERROR_MORE_DATA (234)
 *   S125-OPEN-14 (WO-40): QueryDosDeviceW/A device name containing '\\' -> ERROR_INVALID_HANDLE (6)
 *   S125-OPEN-15 (WO-42): GetFinalPathNameByHandleW/A ignores unknown high flag bits (0x10, 0x100)
 *   S125-OPEN-16 (WO-42): GetCompressedFileSizeW/A preserves LastError on success, preserves *hi on error,
 *                         and returns ERROR_PATH_NOT_FOUND (3) on missing/non-dir parent
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { USTR_ *ValueName; ULONG DataLength, DataOffset, Type; } KVE_;
typedef LONG (WINAPI *pNtQueryMultipleValueKey_t)(HANDLE, KVE_ *, ULONG, void *, ULONG *, ULONG *);

static void init_ustr(USTR_ *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static void test_open6_nt_query_multiple_value_key(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtQueryMultipleValueKey_t qmvk = nt ? (pNtQueryMultipleValueKey_t)(void *)GetProcAddress(nt, "NtQueryMultipleValueKey") : NULL;
    CHECK(qmvk != NULL, "NtQueryMultipleValueKey missing");
    if (!qmvk) return;

    WCHAR kpath[128];
    swprintf(kpath, 128, L"Software\\TitaniaS125W6_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kpath, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    BYTE v1 = 0x41;
    DWORD v2 = 0x11223344u;
    WCHAR v3[] = L"hi";
    RegSetValueExW(hk, L"v1", 0, REG_BINARY, &v1, 1);
    RegSetValueExW(hk, L"v2", 0, REG_DWORD, (const BYTE *)&v2, 4);
    RegSetValueExW(hk, L"v3", 0, REG_SZ, (const BYTE *)v3, sizeof(v3));
    RegSetValueExW(hk, L"z1", 0, REG_BINARY, &v1, 0);
    RegSetValueExW(hk, L"z2", 0, REG_BINARY, &v1, 0);

    WCHAR sn1[] = L"v1", sn2[] = L"v2", sn3[] = L"v3", sz1[] = L"z1", sz2[] = L"z2";
    USTR_ u1, u2, u3, uz1, uz2;
    init_ustr(&u1, sn1); init_ustr(&u2, sn2); init_ustr(&u3, sn3);
    init_ustr(&uz1, sz1); init_ustr(&uz2, sz2);

    KVE_ list[3] = { { &u1, 0, 0, 0 }, { &u2, 0, 0, 0 }, { &u3, 0, 0, 0 } };
    const LONG ST_OVERFLOW = (LONG)0x80000005u;

    /* 1. q0: NULL buf, len=0 -> STATUS_BUFFER_OVERFLOW, *len=0, *ret=14 */
    ULONG len = 0, ret = 99;
    LONG st = qmvk(hk, list, 3, NULL, &len, &ret);
    CHECK(st == ST_OVERFLOW && len == 0 && ret == 14,
          "q0 st=%#lx len=%lu ret=%lu", (unsigned long)st, len, ret);

    /* 2. NULL buf with non-zero len -> STATUS_BUFFER_OVERFLOW, *len=0, *ret=14 */
    len = 64; ret = 99;
    st = qmvk(hk, list, 3, NULL, &len, &ret);
    CHECK(st == ST_OVERFLOW && len == 0 && ret == 14,
          "qnull64 st=%#lx len=%lu ret=%lu", (unsigned long)st, len, ret);

    /* 3. qsm11: len=11 (v1 + 3B pad + v2 fit = 8B; v3 at 8+6=14 overflows) */
    BYTE buf[64];
    memset(buf, 0xCC, sizeof(buf));
    len = 11; ret = 99;
    st = qmvk(hk, list, 3, buf, &len, &ret);
    DWORD got2 = 0;
    memcpy(&got2, buf + 4, 4);
    CHECK(st == ST_OVERFLOW && len == 8 && ret == 14,
          "qsm11 st=%#lx len=%lu ret=%lu", (unsigned long)st, len, ret);
    CHECK(buf[0] == 0x41 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 && got2 == 0x11223344u,
          "qsm11 partial data b0=%02x pad=%02x%02x%02x v2=%#lx",
          buf[0], buf[1], buf[2], buf[3], (unsigned long)got2);

    /* 4. qsm3: len=3 (v1 fits = 1B; v2 starts at aligned offset 4 > 3) */
    memset(buf, 0xCC, sizeof(buf));
    len = 3; ret = 99;
    st = qmvk(hk, list, 3, buf, &len, &ret);
    CHECK(st == ST_OVERFLOW && len == 1 && ret == 14 && buf[0] == 0x41,
          "qsm3 st=%#lx len=%lu ret=%lu b0=%02x", (unsigned long)st, len, ret, buf[0]);

    /* 5. qexact14 & qok64: aligned offsets 0, 4, 8, lengths 1, 4, 6, total 14 */
    ULONG caps[2] = { 14, 64 };
    for (int ci = 0; ci < 2; ci++) {
        memset(buf, 0xCC, sizeof(buf));
        len = caps[ci]; ret = 99;
        st = qmvk(hk, list, 3, buf, &len, &ret);
        memcpy(&got2, buf + 4, 4);
        CHECK(st == 0 && len == 14 && ret == 14,
              "qok[%d] st=%#lx len=%lu ret=%lu", ci, (unsigned long)st, len, ret);
        CHECK(list[0].DataOffset == 0 && list[1].DataOffset == 4 && list[2].DataOffset == 8 &&
              list[0].DataLength == 1 && list[1].DataLength == 4 && list[2].DataLength == 6,
              "qok[%d] offs=%lu,%lu,%lu lens=%lu,%lu,%lu", ci,
              list[0].DataOffset, list[1].DataOffset, list[2].DataOffset,
              list[0].DataLength, list[1].DataLength, list[2].DataLength);
        CHECK(buf[0] == 0x41 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 &&
              got2 == 0x11223344u && memcmp(buf + 8, v3, 6) == 0,
              "qok[%d] payload mismatch", ci);
    }

    /* 6. Zero-length value & count==0 edge cases */
    KVE_ zonly[1] = { { &uz1, 0, 0, 0 } };
    len = 0; ret = 99;
    st = qmvk(hk, zonly, 1, NULL, &len, &ret);
    CHECK(st == 0 && len == 0 && ret == 0, "zonly st=%#lx len=%lu ret=%lu", (unsigned long)st, len, ret);

    KVE_ v1z2[2] = { { &u1, 0, 0, 0 }, { &uz2, 0, 0, 0 } };
    memset(buf, 0xCC, sizeof(buf));
    len = 3; ret = 99;
    st = qmvk(hk, v1z2, 2, buf, &len, &ret);
    CHECK(st == ST_OVERFLOW && len == 1 && ret == 4 && buf[0] == 0x41,
          "v1z2_sm3 st=%#lx len=%lu ret=%lu", (unsigned long)st, len, ret);

    memset(buf, 0xCC, sizeof(buf));
    len = 4; ret = 99;
    st = qmvk(hk, v1z2, 2, buf, &len, &ret);
    CHECK(st == 0 && len == 4 && ret == 4 &&
          v1z2[0].DataOffset == 0 && v1z2[1].DataOffset == 4 &&
          buf[0] == 0x41 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0,
          "v1z2_ok4 st=%#lx len=%lu ret=%lu", (unsigned long)st, len, ret);

    len = 0; ret = 99;
    st = qmvk(hk, NULL, 0, NULL, &len, &ret);
    CHECK(st == 0 && len == 0 && ret == 0, "count0 st=%#lx len=%lu ret=%lu", (unsigned long)st, len, ret);

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, kpath);
}

static void test_open13_volume_info_zero_size(HANDLE hf)
{
    WCHAR fs[32], lbl[32];
    DWORD ser = 0, mc = 0, fl = 0;

    SetLastError(0);
    CHECK(!GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, fs, 4) &&
          GetLastError() == ERROR_BAD_LENGTH,
          "GVIW fl=4 err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!GetVolumeInformationW(L"C:\\", NULL, 0, NULL, NULL, NULL, fs, 0) &&
          GetLastError() == ERROR_MORE_DATA,
          "GVIW fl=0 err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!GetVolumeInformationW(L"C:\\", lbl, 0, NULL, NULL, NULL, NULL, 0) &&
          GetLastError() == ERROR_MORE_DATA,
          "GVIW nl=0 err=%lu", GetLastError());

    CHECK(GetVolumeInformationW(L"C:\\", lbl, 32, &ser, &mc, &fl, fs, 32) &&
          mc == 255 && wcscmp(fs, L"NTFS") == 0,
          "GVIW ok err=%lu fs=%ls", GetLastError(), fs);

    /* Sibling: GetVolumeInformationByHandleW */
    SetLastError(0);
    CHECK(!GetVolumeInformationByHandleW(hf, NULL, 0, NULL, NULL, NULL, fs, 4) &&
          GetLastError() == ERROR_BAD_LENGTH,
          "GVIBHW fl=4 err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!GetVolumeInformationByHandleW(hf, NULL, 0, NULL, NULL, NULL, fs, 0) &&
          GetLastError() == ERROR_MORE_DATA,
          "GVIBHW fl=0 err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!GetVolumeInformationByHandleW(hf, lbl, 0, NULL, NULL, NULL, NULL, 0) &&
          GetLastError() == ERROR_MORE_DATA,
          "GVIBHW nl=0 err=%lu", GetLastError());

    CHECK(GetVolumeInformationByHandleW(hf, lbl, 32, &ser, &mc, &fl, fs, 32) &&
          mc == 255 && wcscmp(fs, L"NTFS") == 0,
          "GVIBHW ok err=%lu fs=%ls", GetLastError(), fs);
}

static void test_open14_query_dos_device_backslash(void)
{
    WCHAR wb[256];
    char ab[256];

    SetLastError(0);
    CHECK(QueryDosDeviceW(L"C:\\", wb, 256) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "QDDW C:\\ err=%lu", GetLastError());

    SetLastError(0);
    CHECK(QueryDosDeviceW(L"\\", wb, 256) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "QDDW \\ err=%lu", GetLastError());

    SetLastError(0);
    CHECK(QueryDosDeviceW(L"NUL\\sub", wb, 256) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "QDDW NUL\\sub err=%lu", GetLastError());

    SetLastError(0);
    CHECK(QueryDosDeviceA("C:\\", ab, 256) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "QDDA C:\\ err=%lu", GetLastError());

    SetLastError(0);
    CHECK(QueryDosDeviceW(L"", wb, 256) == 0 && GetLastError() == ERROR_INVALID_HANDLE,
          "QDDW empty err=%lu", GetLastError());

    SetLastError(0);
    CHECK(QueryDosDeviceW(L"NoSuchDev_S125W6", wb, 256) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND,
          "QDDW miss err=%lu", GetLastError());

    DWORD r = QueryDosDeviceW(L"C:", wb, 256);
    CHECK(r > 2 && wcsncmp(wb, L"\\Device\\", 8) == 0 && wb[r - 1] == 0 && wb[r - 2] == 0,
          "QDDW C: r=%lu err=%lu", r, GetLastError());
}

static void test_open15_final_path_high_flags(HANDLE hf)
{
    WCHAR base_dos[MAX_PATH], base_nt[MAX_PATH], base_none[MAX_PATH], out[MAX_PATH];
    char abase[MAX_PATH], aout[MAX_PATH];

    DWORD ldos = GetFinalPathNameByHandleW(hf, base_dos, MAX_PATH, VOLUME_NAME_DOS);
    DWORD lnt = GetFinalPathNameByHandleW(hf, base_nt, MAX_PATH, VOLUME_NAME_NT);
    DWORD lnone = GetFinalPathNameByHandleW(hf, base_none, MAX_PATH, VOLUME_NAME_NONE);
    DWORD lados = GetFinalPathNameByHandleA(hf, abase, MAX_PATH, VOLUME_NAME_DOS);
    CHECK(ldos > 0 && lnt > 0 && lnone > 0 && lados > 0, "base final paths failed");

    /* Unknown high bits must be ignored on Win11 26100 */
    DWORD hi_flags[] = { 0x10u, 0x100u, 0x10000u };
    for (size_t i = 0; i < sizeof(hi_flags) / sizeof(hi_flags[0]); i++) {
        SetLastError(0x12345678u);
        DWORD rw = GetFinalPathNameByHandleW(hf, out, MAX_PATH, hi_flags[i]);
        CHECK(rw == ldos && wcscmp(out, base_dos) == 0 && GetLastError() == 0,
              "GFPNBHW flag=%#lx r=%lu err=%lu", hi_flags[i], rw, GetLastError());

        SetLastError(0x12345678u);
        DWORD ra = GetFinalPathNameByHandleA(hf, aout, MAX_PATH, hi_flags[i]);
        CHECK(ra == lados && strcmp(aout, abase) == 0 && GetLastError() == 0,
              "GFPNBHA flag=%#lx r=%lu err=%lu", hi_flags[i], ra, GetLastError());
    }

    CHECK(GetFinalPathNameByHandleW(hf, out, MAX_PATH, 0x100u | VOLUME_NAME_NT) == lnt &&
          wcscmp(out, base_nt) == 0, "GFPNBHW 0x100|NT");
    CHECK(GetFinalPathNameByHandleW(hf, out, MAX_PATH, 0xFFFF0000u | VOLUME_NAME_NONE) == lnone &&
          wcscmp(out, base_none) == 0, "GFPNBHW 0xFFFF0000|NONE");

    /* Conflicting volume bits (vol in {3,5,6,7}) must still fail with ERROR_INVALID_PARAMETER */
    DWORD bad_flags[] = { 3u, 5u, 6u, 7u, 0x103u };
    for (size_t i = 0; i < sizeof(bad_flags) / sizeof(bad_flags[0]); i++) {
        SetLastError(0);
        CHECK(GetFinalPathNameByHandleW(hf, out, MAX_PATH, bad_flags[i]) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "GFPNBHW bad flag=%#lx err=%lu", bad_flags[i], GetLastError());
        SetLastError(0);
        CHECK(GetFinalPathNameByHandleA(hf, aout, MAX_PATH, bad_flags[i]) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "GFPNBHA bad flag=%#lx err=%lu", bad_flags[i], GetLastError());
    }
}

static void test_open16_compressed_file_size(const WCHAR *dir, const WCHAR *fpath)
{
    const DWORD SENTINEL_ERR = 0x13572468u;
    const DWORD SENTINEL_HI = 0x55555555u;
    char dir_a[MAX_PATH], fpath_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, dir, -1, dir_a, MAX_PATH, NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, fpath, -1, fpath_a, MAX_PATH, NULL, NULL);

    /* 1. Valid 5-byte file: LastError preserved, hi=0 */
    DWORD hi = SENTINEL_HI;
    SetLastError(SENTINEL_ERR);
    DWORD lo = GetCompressedFileSizeW(fpath, &hi);
    CHECK(lo == 5 && hi == 0 && GetLastError() == SENTINEL_ERR,
          "CFSW file lo=%lu hi=%#lx err=%#lx", lo, hi, GetLastError());

    hi = SENTINEL_HI;
    SetLastError(SENTINEL_ERR);
    lo = GetCompressedFileSizeA(fpath_a, &hi);
    CHECK(lo == 5 && hi == 0 && GetLastError() == SENTINEL_ERR,
          "CFSA file lo=%lu hi=%#lx err=%#lx", lo, hi, GetLastError());

    /* 2. Valid directory: returns 0, hi=0, LastError preserved */
    hi = SENTINEL_HI;
    SetLastError(SENTINEL_ERR);
    lo = GetCompressedFileSizeW(dir, &hi);
    CHECK(lo == 0 && hi == 0 && GetLastError() == SENTINEL_ERR,
          "CFSW dir lo=%lu hi=%#lx err=%#lx", lo, hi, GetLastError());

    /* 3. Missing file (existing parent): INVALID_FILE_SIZE, *hi untouched, ERROR_FILE_NOT_FOUND (2) */
    WCHAR miss[MAX_PATH];
    char miss_a[MAX_PATH];
    swprintf(miss, MAX_PATH, L"%ls\\no_such_file.txt", dir);
    WideCharToMultiByte(CP_ACP, 0, miss, -1, miss_a, MAX_PATH, NULL, NULL);
    hi = SENTINEL_HI;
    SetLastError(0);
    lo = GetCompressedFileSizeW(miss, &hi);
    CHECK(lo == INVALID_FILE_SIZE && hi == SENTINEL_HI && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CFSW miss lo=%#lx hi=%#lx err=%lu", lo, hi, GetLastError());

    hi = SENTINEL_HI;
    SetLastError(0);
    lo = GetCompressedFileSizeA(miss_a, &hi);
    CHECK(lo == INVALID_FILE_SIZE && hi == SENTINEL_HI && GetLastError() == ERROR_FILE_NOT_FOUND,
          "CFSA miss lo=%#lx hi=%#lx err=%lu", lo, hi, GetLastError());

    /* 4. Missing parent directory: INVALID_FILE_SIZE, *hi untouched, ERROR_PATH_NOT_FOUND (3) */
    WCHAR mpar[MAX_PATH];
    char mpar_a[MAX_PATH];
    swprintf(mpar, MAX_PATH, L"%ls\\no_such_dir\\f.txt", dir);
    WideCharToMultiByte(CP_ACP, 0, mpar, -1, mpar_a, MAX_PATH, NULL, NULL);
    hi = SENTINEL_HI;
    SetLastError(0);
    lo = GetCompressedFileSizeW(mpar, &hi);
    CHECK(lo == INVALID_FILE_SIZE && hi == SENTINEL_HI && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CFSW mpar lo=%#lx hi=%#lx err=%lu", lo, hi, GetLastError());

    hi = SENTINEL_HI;
    SetLastError(0);
    lo = GetCompressedFileSizeA(mpar_a, &hi);
    CHECK(lo == INVALID_FILE_SIZE && hi == SENTINEL_HI && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CFSA mpar lo=%#lx hi=%#lx err=%lu", lo, hi, GetLastError());

    /* 5. Non-directory parent (regular file used as dir): ERROR_PATH_NOT_FOUND (3), *hi untouched */
    WCHAR ndir[MAX_PATH];
    swprintf(ndir, MAX_PATH, L"%ls\\child.txt", fpath);
    hi = SENTINEL_HI;
    SetLastError(0);
    lo = GetCompressedFileSizeW(ndir, &hi);
    CHECK(lo == INVALID_FILE_SIZE && hi == SENTINEL_HI && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CFSW ndir lo=%#lx hi=%#lx err=%lu", lo, hi, GetLastError());

    /* 6. Unwritable lpFileSizeHigh on valid file: ERROR_NOACCESS */
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    if (ro) {
        SetLastError(0);
        lo = GetCompressedFileSizeW(fpath, (DWORD *)ro);
        CHECK(lo == INVALID_FILE_SIZE && GetLastError() == ERROR_NOACCESS,
              "CFSW ro hi lo=%#lx err=%lu", lo, GetLastError());
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

int main(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lss125w6_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(fpath, MAX_PATH, L"%ls\\fp.txt", dir);

    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW failed err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, "hello", 5, &wr, NULL) && wr == 5, "WriteFile failed");
        FlushFileBuffers(hf);
    }

    test_open6_nt_query_multiple_value_key();
    if (hf != INVALID_HANDLE_VALUE) {
        test_open13_volume_info_zero_size(hf);
        test_open14_query_dos_device_backslash();
        test_open15_final_path_high_flags(hf);
        test_open16_compressed_file_size(dir, fpath);
        CloseHandle(hf);
    }

    DeleteFileW(fpath);
    RemoveDirectoryW(dir);

    if (g_fails == 0) {
        printf("TEST_S125_W6_NT_FILE_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_S125_W6_NT_FILE_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
