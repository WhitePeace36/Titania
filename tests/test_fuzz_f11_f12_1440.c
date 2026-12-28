/*
 * Regression & end-to-end contract test for Pass-1 Win11 26100 Waves F11 + F12:
 *   46. src/file*.cpp: CreateFileW(CREATE_ALWAYS / TRUNCATE_EXISTING) & NtCreateFile(FILE_SUPERSEDE /
 *       FILE_OVERWRITE_IF / FILE_OVERWRITE) purge NTFS Alternate Data Streams on base file, while
 *       OPEN_EXISTING+SetEndOfFile, OPEN_ALWAYS, ADS-target CREATE_ALWAYS, and refused opens preserve them.
 *   47. src/nls_geo.cpp / src/nls_geo_table.inc: GetGeoInfoW/A(GEOID_NOT_AVAILABLE) returns 0 without
 *       modifying LastError; DE (94) and JP (122) lat/lon coordinates match Win11 26100.
 *   48. src/kernel32_p3_ext.cpp: profapi #104 (GetBasicProfileFolderPath) validates folder_id before
 *       path/cch (ProfApi104(0, NULL, NULL, 0) -> 0x80070032 ERROR_NOT_SUPPORTED).
 *   49. src/crypto.cpp: BCryptDecapsulate on finalized public-only ML-KEM key returns
 *       STATUS_INVALID_PARAMETER (0xC000000D), not STATUS_INVALID_HANDLE.
 *   50. src/cryptnet.cpp: I_CryptConvertIriToAsciiOrUnicodeWithFlags adjusts *pcchOutput by -7 for
 *       schemeless inputs under both TO_UNICODE (0x00020000) and TO_ASCII (0x02000000).
 *   51. src/crypt_sip.cpp / src/crypt32_ext.cpp: CryptSIPGetSealedDigest returns FALSE, GLE=632
 *       (ERROR_NOINTERFACE) leaving *pcbDigest untouched for Flat/CAT/CAB/MSI SIPs, and computes
 *       sealed digests for PE SIP (both wintrust.dll and crypt32.dll exports).
 *   52. src/wintrust_cat.cpp: WTHelperIsChainedToMicrosoft requires non-NULL HCERTSTORE hSiblingStore
 *       (FALSE, GLE=87 when NULL), returns FALSE + CERT_E_UNTRUSTEDROOT for self-signed certs with a
 *       valid store, and returns TRUE for a Microsoft Root CA with a valid store.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <mssip.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE       ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#endif
#ifndef ERROR_NOINTERFACE
#define ERROR_NOINTERFACE           632L
#endif

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static uint64_t fnv1a_bytes(const void *p, size_t n)
{
    const uint8_t *b = (const uint8_t *)p;
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)b[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

/* ============================================================================
 * 1. Bug #46: NTFS ADS purge on CREATE_ALWAYS / TRUNCATE_EXISTING / NtCreateFile
 * ============================================================================ */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName;
    ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService;
} OA_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;

typedef NTSTATUS (WINAPI *nt_create_file_t)(
    HANDLE *, ACCESS_MASK, OA_ *, IOSB_ *, LARGE_INTEGER *,
    ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *nt_qif_t)(HANDLE, IOSB_ *, void *, ULONG, ULONG);

static ULONG count_streams_k32(HANDLE h)
{
    BYTE buf[2048];
    memset(buf, 0, sizeof buf);
    if (!GetFileInformationByHandleEx(h, FileStreamInfo, buf, sizeof buf))
        return 0xFFFFFFFFu;
    ULONG cnt = 0;
    const BYTE *p = buf;
    for (;;) {
        const FILE_STREAM_INFO *fsi = (const FILE_STREAM_INFO *)p;
        cnt++;
        if (!fsi->NextEntryOffset) break;
        if ((size_t)(p - buf) + fsi->NextEntryOffset >= sizeof buf) break;
        p += fsi->NextEntryOffset;
    }
    return cnt;
}

static ULONG count_streams_nt(nt_qif_t pQif, HANDLE h)
{
    BYTE buf[2048];
    memset(buf, 0, sizeof buf);
    IOSB_ io;
    memset(&io, 0, sizeof io);
    NTSTATUS st = pQif(h, &io, buf, sizeof buf, 22 /* FileStreamInformation */);
    if (st != STATUS_SUCCESS) return 0xFFFFFFFFu;
    ULONG cnt = 0;
    const BYTE *p = buf;
    for (;;) {
        const FILE_STREAM_INFO *fsi = (const FILE_STREAM_INFO *)p;
        cnt++;
        if (!fsi->NextEntryOffset) break;
        if ((size_t)(p - buf) + fsi->NextEntryOffset >= sizeof buf) break;
        p += fsi->NextEntryOffset;
    }
    return cnt;
}

static BOOL write_stream(const WCHAR *path, const char *data)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(data);
    BOOL ok = WriteFile(h, data, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static BOOL read_stream_eq(const WCHAR *path, const char *expect)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    char buf[128];
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, sizeof buf - 1, &rd, NULL);
    CloseHandle(h);
    if (!ok) return FALSE;
    buf[rd] = 0;
    return strcmp(buf, expect) == 0;
}

static void test_bug46_ads_purge(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    nt_create_file_t pNtCreateFile = (nt_create_file_t)(void *)GetProcAddress(nt, "NtCreateFile");
    nt_qif_t pNtQif = (nt_qif_t)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    CHECK(pNtCreateFile && pNtQif, "46: ntdll file exports present");
    if (!pNtCreateFile || !pNtQif) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], base[MAX_PATH], ads1[MAX_PATH], ads2[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0, "46: GetTempPathW");
    _snwprintf(dir, MAX_PATH, L"%lsf11_ads_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "46: CreateDirectoryW");

    /* 46a. 0-byte base file created implicitly via ADS write, then CREATE_ALWAYS (exact p8s1 seed 7/10) */
    _snwprintf(base, MAX_PATH, L"%ls\\zero_base.bin", dir);
    _snwprintf(ads1, MAX_PATH, L"%ls:s1:$DATA", base);
    _snwprintf(ads2, MAX_PATH, L"%ls:meta:$DATA", base);
    CHECK(write_stream(ads1, "stream1-payload"), "46a: create ADS1 on new base");
    CHECK(write_stream(ads2, "meta-payload"), "46a: create ADS2 on new base");

    SetLastError(0);
    HANDLE hf = CreateFileW(base, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS,
          "46a: CREATE_ALWAYS on 0-byte base gle=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(count_streams_k32(hf) == 1, "46a: k32 stream count==1 after CREATE_ALWAYS (got %lu)",
              (unsigned long)count_streams_k32(hf));
        CHECK(count_streams_nt(pNtQif, hf) == 1, "46a: nt stream count==1 after CREATE_ALWAYS (got %lu)",
              (unsigned long)count_streams_nt(pNtQif, hf));
        CloseHandle(hf);
    }
    SetLastError(0);
    CHECK(!DeleteFileW(ads1) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "46a: DeleteFileW(ads1) -> FILE_NOT_FOUND (gle=%lu)", GetLastError());
    SetLastError(0);
    CHECK(!DeleteFileW(ads2) && GetLastError() == ERROR_FILE_NOT_FOUND,
          "46a: DeleteFileW(ads2) -> FILE_NOT_FOUND (gle=%lu)", GetLastError());

    /* 46b. Non-empty base + TRUNCATE_EXISTING (FILE_OVERWRITE) purges ADS */
    CHECK(write_stream(base, "main-body-data"), "46b: write non-empty base");
    CHECK(write_stream(ads1, "ads1-trunc"), "46b: write ads1");
    hf = CreateFileW(base, GENERIC_READ | GENERIC_WRITE,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "46b: TRUNCATE_EXISTING gle=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(GetFileSize(hf, NULL) == 0, "46b: truncated to 0");
        CHECK(count_streams_k32(hf) == 1, "46b: TRUNCATE_EXISTING purged ADS (cnt=%lu)",
              (unsigned long)count_streams_k32(hf));
        CloseHandle(hf);
    }
    CHECK(!DeleteFileW(ads1) && GetLastError() == ERROR_FILE_NOT_FOUND, "46b: ads1 gone after TRUNCATE_EXISTING");

    /* 46c. NtCreateFile(FILE_SUPERSEDE) on read-only file purges ADS */
    CHECK(write_stream(base, "supersede-body"), "46c: write base");
    CHECK(write_stream(ads1, "ads1-sup"), "46c: write ads1");
    CHECK(SetFileAttributesW(base, FILE_ATTRIBUTE_READONLY), "46c: mark base read-only");
    {
        WCHAR ntpath[MAX_PATH + 8];
        _snwprintf(ntpath, MAX_PATH + 8, L"\\??\\%ls", base);
        USTR_ us = { (USHORT)(wcslen(ntpath) * sizeof(WCHAR)), (USHORT)((wcslen(ntpath) + 1) * sizeof(WCHAR)), ntpath };
        OA_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.ObjectName = &us;
        oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
        IOSB_ io;
        memset(&io, 0, sizeof io);
        HANDLE hnt = NULL;
        NTSTATUS st = pNtCreateFile(&hnt, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL,
                                    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    0 /* FILE_SUPERSEDE */, 0x60 /* FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE */,
                                    NULL, 0);
        CHECK(st == STATUS_SUCCESS && hnt != NULL, "46c: NtCreateFile(FILE_SUPERSEDE) on RO st=0x%08lx", (unsigned long)st);
        if (hnt) {
            CHECK(count_streams_nt(pNtQif, hnt) == 1, "46c: FILE_SUPERSEDE purged ADS (cnt=%lu)",
                  (unsigned long)count_streams_nt(pNtQif, hnt));
            CloseHandle(hnt);
        }
        CHECK(!DeleteFileW(ads1) && GetLastError() == ERROR_FILE_NOT_FOUND, "46c: ads1 gone after FILE_SUPERSEDE");
    }

    /* 46d. Preservation contracts: OPEN_EXISTING+SetEndOfFile, OPEN_ALWAYS, ADS-target CREATE_ALWAYS, refused open */
    CHECK(write_stream(base, "preserve-base"), "46d: write base");
    CHECK(write_stream(ads1, "keep-ads1"), "46d: write ads1");
    CHECK(write_stream(ads2, "keep-ads2"), "46d: write ads2");

    /* OPEN_ALWAYS preserves ADS */
    hf = CreateFileW(base, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS, "46d: OPEN_ALWAYS");
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(count_streams_k32(hf) == 3, "46d: OPEN_ALWAYS kept all 3 streams (got %lu)", (unsigned long)count_streams_k32(hf));
        CloseHandle(hf);
    }

    /* OPEN_EXISTING + SetEndOfFile preserves ADS */
    hf = CreateFileW(base, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "46d: OPEN_EXISTING");
    if (hf != INVALID_HANDLE_VALUE) {
        CHECK(SetEndOfFile(hf), "46d: SetEndOfFile");
        CHECK(count_streams_k32(hf) == 3, "46d: SetEndOfFile kept ADS (got %lu)", (unsigned long)count_streams_k32(hf));
        CloseHandle(hf);
    }
    CHECK(read_stream_eq(ads1, "keep-ads1") && read_stream_eq(ads2, "keep-ads2"),
          "46d: ADS contents intact after SetEndOfFile");

    /* CREATE_ALWAYS targeting ADS1 only truncates ADS1, preserves base + ADS2 */
    CHECK(write_stream(base, "main-again"), "46d: rewrite base");
    CHECK(write_stream(ads1, "keep-ads1"), "46d: restore ads1");
    CHECK(write_stream(ads2, "keep-ads2"), "46d: restore ads2");
    CHECK(write_stream(ads1, "replaced-ads1"), "46d: CREATE_ALWAYS on ads1");
    CHECK(read_stream_eq(base, "main-again"), "46d: base intact after ADS1 CREATE_ALWAYS");
    CHECK(read_stream_eq(ads1, "replaced-ads1"), "46d: ads1 updated");
    CHECK(read_stream_eq(ads2, "keep-ads2"), "46d: sibling ads2 intact after ADS1 CREATE_ALWAYS");

    /* Refused CREATE_ALWAYS (read-only base) must NOT purge ADS */
    CHECK(SetFileAttributesW(base, FILE_ATTRIBUTE_READONLY), "46d: set base RO");
    hf = CreateFileW(base, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED,
          "46d: CREATE_ALWAYS on RO fails ACCESS_DENIED (gle=%lu)", GetLastError());
    CHECK(read_stream_eq(ads1, "replaced-ads1") && read_stream_eq(ads2, "keep-ads2"),
          "46d: refused CREATE_ALWAYS preserved ADS");
    SetFileAttributesW(base, FILE_ATTRIBUTE_NORMAL);

    /* Refused CREATE_ALWAYS (share violation) must NOT purge ADS */
    HANDLE hhold = CreateFileW(base, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hhold != INVALID_HANDLE_VALUE, "46d: open share-holding handle");
    if (hhold != INVALID_HANDLE_VALUE) {
        hf = CreateFileW(base, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
              "46d: share-violating CREATE_ALWAYS fails (gle=%lu)", GetLastError());
        CloseHandle(hhold);
    }
    CHECK(read_stream_eq(ads1, "replaced-ads1") && read_stream_eq(ads2, "keep-ads2"),
          "46d: share-violating CREATE_ALWAYS preserved ADS");

    /* 46e. Symlink overwrite: CREATE_ALWAYS through file symlink purges target's ADSes */
    {
        WCHAR sym_target[MAX_PATH], sym_ads[MAX_PATH], sym_link[MAX_PATH];
        _snwprintf(sym_target, MAX_PATH, L"%ls\\sym_target.bin", dir);
        _snwprintf(sym_ads, MAX_PATH, L"%ls:s1:$DATA", sym_target);
        _snwprintf(sym_link, MAX_PATH, L"%ls\\sym_link.bin", dir);
        CHECK(write_stream(sym_target, "target-body"), "46e: write symlink target");
        CHECK(write_stream(sym_ads, "target-ads-payload"), "46e: write target ADS");
        CHECK(CreateSymbolicLinkW(sym_link, sym_target, 0x2 /* SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE */),
              "46e: CreateSymbolicLinkW gle=%lu", GetLastError());
        hf = CreateFileW(sym_link, GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS,
              "46e: CREATE_ALWAYS via symlink gle=%lu", GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(count_streams_k32(hf) == 1, "46e: symlink CREATE_ALWAYS purged target ADS (cnt=%lu)",
                  (unsigned long)count_streams_k32(hf));
            CloseHandle(hf);
        }
        SetLastError(0);
        CHECK(!DeleteFileW(sym_ads) && GetLastError() == ERROR_FILE_NOT_FOUND,
              "46e: target:s1 gone after symlink CREATE_ALWAYS (gle=%lu)", GetLastError());
        DeleteFileW(sym_link);
        DeleteFileW(sym_target);
    }

    DeleteFileW(base);
    RemoveDirectoryW(dir);
}

/* ============================================================================
 * 2. Bug #47: GetGeoInfoW / A / Ex GEOID_NOT_AVAILABLE & DE/JP coordinates
 * ============================================================================ */
static void test_bug47_nls_geo(void)
{
    static const DWORD kTypes[6] = { GEO_LATITUDE, GEO_LONGITUDE, GEO_ISO2, GEO_ISO3, GEO_OFFICIALNAME, 99 };
    static const int   kLens[3]  = { 0, 2, 128 };
    WCHAR wbuf[128];
    char  abuf[128];

    /* GEOID_NOT_AVAILABLE (-1): returns 0 without modifying LastError */
    for (int t = 0; t < 6; t++) {
        int ln = kLens[t % 3];
        SetLastError(0x55AA1234u);
        int rw = GetGeoInfoW(GEOID_NOT_AVAILABLE, kTypes[t], ln ? wbuf : NULL, ln, 0x0409);
        DWORD gw = GetLastError();
        CHECK(rw == 0 && gw == 0x55AA1234u, "47: GetGeoInfoW(-1, t=%lu, ln=%d) r=%d gle=0x%lx",
              (unsigned long)kTypes[t], ln, rw, (unsigned long)gw);

        SetLastError(0x55AA1234u);
        int ra = GetGeoInfoA(GEOID_NOT_AVAILABLE, kTypes[t], ln ? abuf : NULL, ln, 0x0409);
        DWORD ga = GetLastError();
        CHECK(ra == 0 && ga == 0x55AA1234u, "47: GetGeoInfoA(-1, t=%lu, ln=%d) r=%d gle=0x%lx",
              (unsigned long)kTypes[t], ln, ra, (unsigned long)ga);
    }

    /* id=0: returns 0 AND sets ERROR_INVALID_PARAMETER */
    SetLastError(0x55AA1234u);
    CHECK(GetGeoInfoW(0, GEO_LATITUDE, wbuf, 128, 0x0409) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "47: GetGeoInfoW(0) -> ERROR_INVALID_PARAMETER");
    SetLastError(0x55AA1234u);
    CHECK(GetGeoInfoA(0, GEO_LATITUDE, abuf, 128, 0x0409) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "47: GetGeoInfoA(0) -> ERROR_INVALID_PARAMETER");

    /* Exact Win11 26100 coordinates & FNV-1a hashes for DE (94), JP (122), US (244) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef int (WINAPI *geo_ex_t)(LPCWSTR, DWORD, LPWSTR, int);
    geo_ex_t pEx = (geo_ex_t)(void *)GetProcAddress(k32, "GetGeoInfoEx");
    CHECK(pEx != NULL, "47: GetGeoInfoEx present");

    static const struct {
        LONG id; const WCHAR *loc; DWORD type; const WCHAR *want; uint64_t want_h;
    } vecs[] = {
        { 94,  L"DE", GEO_LATITUDE,  L"51.202",  0x992f58cda439020fULL },
        { 94,  L"DE", GEO_LONGITUDE, L"10.382",  0xb666e37f3c14d0d3ULL },
        { 122, L"JP", GEO_LATITUDE,  L"35.156",  0x8fe06d483ff68e57ULL },
        { 122, L"JP", GEO_LONGITUDE, L"136.060", 0x738f280e7e575451ULL },
        { 244, L"US", GEO_LATITUDE,  L"39.450",  0x614db11143273b98ULL },
        { 244, L"US", GEO_LONGITUDE, L"-98.908", 0x1cc748e7a04e79aeULL },
    };
    for (size_t i = 0; i < sizeof vecs / sizeof vecs[0]; i++) {
        memset(wbuf, 0, sizeof wbuf);
        SetLastError(0x55AA1234u);
        int rw = GetGeoInfoW(vecs[i].id, vecs[i].type, wbuf, 128, 0x0409);
        DWORD gw = GetLastError();
        uint64_t hw = rw > 0 ? fnv1a_bytes(wbuf, (size_t)rw * sizeof(WCHAR)) : 0;
        CHECK(rw == (int)wcslen(vecs[i].want) + 1 && gw == 0x55AA1234u &&
              wcscmp(wbuf, vecs[i].want) == 0 && hw == vecs[i].want_h,
              "47: GetGeoInfoW(%ld, %lu) got='%ls' h=%016llx",
              (long)vecs[i].id, (unsigned long)vecs[i].type, wbuf, (unsigned long long)hw);

        if (pEx) {
            memset(wbuf, 0, sizeof wbuf);
            SetLastError(0x55AA1234u);
            int re = pEx(vecs[i].loc, vecs[i].type, wbuf, 128);
            DWORD ge = GetLastError();
            uint64_t he = re > 0 ? fnv1a_bytes(wbuf, (size_t)re * sizeof(WCHAR)) : 0;
            CHECK(re == (int)wcslen(vecs[i].want) + 1 && ge == 0x55AA1234u &&
                  wcscmp(wbuf, vecs[i].want) == 0 && he == vecs[i].want_h,
                  "47: GetGeoInfoEx(%ls, %lu) got='%ls' h=%016llx",
                  vecs[i].loc, (unsigned long)vecs[i].type, wbuf, (unsigned long long)he);
        }
    }
}

/* ============================================================================
 * 3. Bug #48: profapi #104 (GetBasicProfileFolderPath)
 * ============================================================================ */
static void test_bug48_profapi_104(void)
{
    HMODULE prof = LoadLibraryA("profapi.dll");
    CHECK(prof != NULL, "48: LoadLibrary(profapi.dll)");
    if (!prof) return;
    typedef HRESULT (WINAPI *p104_t)(ULONG, LPCWSTR, LPWSTR, size_t);
    p104_t p104 = (p104_t)(void *)GetProcAddress(prof, MAKEINTRESOURCEA(104));
    CHECK(p104 != NULL, "48: profapi #104 present");
    if (p104) {
        /* Exact p8s1 case: invalid folder_id checked before NULL/0 buffer */
        CHECK(p104(0, NULL, NULL, 0) == (HRESULT)0x80070032u,
              "48: ProfApi104(0, NULL, NULL, 0) -> 0x80070032 (got 0x%08lx)", (unsigned long)p104(0, NULL, NULL, 0));
        CHECK(p104(99, NULL, NULL, 0) == (HRESULT)0x80070032u,
              "48: ProfApi104(99, NULL, NULL, 0) -> 0x80070032");

        /* Valid folder_id with NULL path or cch=0 -> E_INVALIDARG */
        WCHAR buf[MAX_PATH];
        CHECK(p104(1, NULL, NULL, MAX_PATH) == E_INVALIDARG, "48: fid=1 NULL buf -> E_INVALIDARG");
        CHECK(p104(1, NULL, buf, 0) == E_INVALIDARG, "48: fid=1 cch=0 -> E_INVALIDARG");
        CHECK(p104(5, NULL, buf, 2) == (HRESULT)0x8007007Au, "48: fid=5 short buf -> 0x8007007A");

        /* Happy path across folders 1..9 & service SID */
        for (ULONG fid = 1; fid <= 9; fid++) {
            memset(buf, 0, sizeof buf);
            HRESULT hr = p104(fid, L"S-1-5-18", buf, MAX_PATH);
            CHECK(hr == S_OK && buf[0] != 0 && buf[1] == L':',
                  "48: fid=%lu S-1-5-18 hr=0x%08lx path='%ls'", (unsigned long)fid, (unsigned long)hr, buf);
        }
    }
    FreeLibrary(prof);
}

/* ============================================================================
 * 4. Bug #49: ML-KEM BCryptDecapsulate on finalized public-only key
 * ============================================================================ */
static void test_bug49_mlkem_decap_pub(void)
{
    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "49: LoadLibrary(bcrypt.dll)");
    if (!bc) return;
    typedef NTSTATUS (WINAPI *enc_t)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PULONG, PUCHAR, ULONG, PULONG, ULONG);
    typedef NTSTATUS (WINAPI *dec_t)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, ULONG);
    enc_t pEnc = (enc_t)(void *)GetProcAddress(bc, "BCryptEncapsulate");
    dec_t pDec = (dec_t)(void *)GetProcAddress(bc, "BCryptDecapsulate");
    CHECK(pEnc && pDec, "49: BCryptEncapsulate/Decapsulate present");
    if (!pEnc || !pDec) { FreeLibrary(bc); return; }

    BCRYPT_ALG_HANDLE alg = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg, L"ML-KEM", NULL, 0) == STATUS_SUCCESS && alg, "49: open ML-KEM");
    if (!alg) { FreeLibrary(bc); return; }

    static const struct { const WCHAR *ps; ULONG ct; } sets[3] = {
        { L"512", 768 }, { L"768", 1088 }, { L"1024", 1568 }
    };
    for (int i = 0; i < 3; i++) {
        BCRYPT_KEY_HANDLE k = NULL, kpub = NULL, kunfin = NULL;
        ULONG pslen = (ULONG)((wcslen(sets[i].ps) + 1) * sizeof(WCHAR));
        CHECK(BCryptGenerateKeyPair(alg, &k, 0, 0) == STATUS_SUCCESS && k, "49: gen[%d]", i);
        CHECK(BCryptSetProperty(k, L"ParameterSetName", (PUCHAR)sets[i].ps, pslen, 0) == STATUS_SUCCESS, "49: set ps[%d]", i);
        CHECK(BCryptFinalizeKeyPair(k, 0) == STATUS_SUCCESS, "49: finalize[%d]", i);

        BYTE pub[2048], ct[2048], ss1[32], ss2[32], ss_bad[32];
        ULONG cb_pub = 0, cb_ct = 0, cb_ss = 0;
        CHECK(BCryptExportKey(k, NULL, L"MLKEMPUBLICBLOB", pub, sizeof pub, &cb_pub, 0) == STATUS_SUCCESS, "49: exp pub[%d]", i);
        CHECK(BCryptImportKeyPair(alg, NULL, L"MLKEMPUBLICBLOB", &kpub, pub, cb_pub, 0) == STATUS_SUCCESS && kpub, "49: imp pub[%d]", i);

        CHECK(pEnc(kpub, ss1, sizeof ss1, &cb_ss, ct, sets[i].ct, &cb_ct, 0) == STATUS_SUCCESS &&
              cb_ss == 32 && cb_ct == sets[i].ct, "49: encap[%d]", i);

        /* Bug #49: finalized public-only key -> STATUS_INVALID_PARAMETER (0xC000000D) */
        cb_ss = 99;
        NTSTATUS dp = pDec(kpub, ct, cb_ct, ss2, sizeof ss2, &cb_ss, 0);
        CHECK(dp == STATUS_INVALID_PARAMETER && cb_ss == 0,
              "49: decap public-only[%d] -> STATUS_INVALID_PARAMETER (got 0x%08lx cb=%lu)",
              i, (unsigned long)dp, (unsigned long)cb_ss);

        /* Unfinalized key still returns STATUS_INVALID_HANDLE */
        if (BCryptGenerateKeyPair(alg, &kunfin, 0, 0) == STATUS_SUCCESS && kunfin) {
            CHECK(pDec(kunfin, ct, cb_ct, ss2, sizeof ss2, &cb_ss, 0) == STATUS_INVALID_HANDLE,
                  "49: decap unfinalized[%d] -> STATUS_INVALID_HANDLE", i);
            BCryptDestroyKey(kunfin);
        }

        /* End-to-end private decap + implicit rejection */
        CHECK(pDec(k, ct, cb_ct, ss2, sizeof ss2, &cb_ss, 0) == STATUS_SUCCESS &&
              cb_ss == 32 && memcmp(ss1, ss2, 32) == 0, "49: decap roundtrip[%d]", i);
        ct[0] ^= 0xFF;
        CHECK(pDec(k, ct, cb_ct, ss_bad, sizeof ss_bad, &cb_ss, 0) == STATUS_SUCCESS &&
              cb_ss == 32 && memcmp(ss1, ss_bad, 32) != 0, "49: implicit rejection[%d]", i);

        if (kpub) BCryptDestroyKey(kpub);
        BCryptDestroyKey(k);
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    FreeLibrary(bc);
}

/* ============================================================================
 * 5. Bug #50: cryptnet!I_CryptConvertIriToAsciiOrUnicodeWithFlags
 * ============================================================================ */
static void test_bug50_cryptnet_iri(void)
{
    HMODULE cn = LoadLibraryA("cryptnet.dll");
    CHECK(cn != NULL, "50: LoadLibrary(cryptnet.dll)");
    if (!cn) return;
    typedef BOOL (WINAPI *iri_fl_t)(DWORD, LPCWSTR, DWORD *, LPWSTR);
    typedef BOOL (WINAPI *iri_t)(BOOL, LPCWSTR, DWORD *, LPWSTR);
    iri_fl_t pFl = (iri_fl_t)(void *)GetProcAddress(cn, "I_CryptConvertIriToAsciiOrUnicodeWithFlags");
    iri_t pIri = (iri_t)(void *)GetProcAddress(cn, "I_CryptConvertIriToAsciiOrUnicode");
    CHECK(pFl && pIri, "50: IRI exports present");
    if (!pFl || !pIri) { FreeLibrary(cn); return; }

    WCHAR buf[128];
    DWORD cch;

    /* Bug #50: TO_UNICODE (0x00020000) on schemeless punycode host -> cch = cap - 7 (121) */
    memset(buf, 0, sizeof buf);
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0x00020000u, L"xn--mnchen-3ya.de", &cch, buf) &&
          GetLastError() == 0x55AA1234u && cch == 121 && wcscmp(buf, L"xn--mnchen-3ya.de") == 0,
          "50: TO_UNICODE bare host cch=%lu gle=0x%lx", (unsigned long)cch, (unsigned long)GetLastError());

    /* Wrapper fToUnicode=TRUE also yields 121 */
    memset(buf, 0, sizeof buf);
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pIri(TRUE, L"xn--mnchen-3ya.de", &cch, buf) && cch == 121 && wcscmp(buf, L"xn--mnchen-3ya.de") == 0,
          "50: wrapper TO_UNICODE bare host cch=%lu", (unsigned long)cch);

    /* Schemed URL under TO_UNICODE keeps cch == 128 */
    memset(buf, 0, sizeof buf);
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0x00020000u, L"https://xn--bcher-kva.example/a", &cch, buf) &&
          GetLastError() == 0x55AA1234u && cch == 128 &&
          wcscmp(buf, L"https://xn--bcher-kva.example/a") == 0,
          "50: TO_UNICODE schemed URL cch=%lu", (unsigned long)cch);

    /* Empty string under TO_ASCII: cap=128 -> 121, small cap=4 -> 0 (no underflow) */
    cch = 128;
    SetLastError(0x55AA1234u);
    CHECK(pFl(0x02000000u, L"", &cch, buf) && cch == 121 && buf[0] == 0, "50: TO_ASCII empty cch=%lu", (unsigned long)cch);
    cch = 4;
    CHECK(pFl(0x02000000u, L"", &cch, buf) && cch == 0 && buf[0] == 0, "50: TO_ASCII empty cap=4 cch=%lu", (unsigned long)cch);

    /* Non-ASCII under TO_ASCII -> ERROR_INVALID_NAME, cch untouched */
    cch = 128;
    SetLastError(0);
    CHECK(!pFl(0x02000000u, L"m\u00fcnchen.de", &cch, buf) && GetLastError() == ERROR_INVALID_NAME && cch == 128,
          "50: TO_ASCII non-ASCII -> ERROR_INVALID_NAME");

    /* dwFlags=0 size query + copy */
    cch = 0;
    SetLastError(0);
    CHECK(!pFl(0, L"https://example.com/a", &cch, NULL) && GetLastError() == 0x80090028u && cch == 22,
          "50: fl=0 size query cch=%lu gle=0x%lx", (unsigned long)cch, (unsigned long)GetLastError());
    cch = 128;
    CHECK(pFl(0, L"https://example.com/a", &cch, buf) && cch == 128 && wcscmp(buf, L"https://example.com/a") == 0,
          "50: fl=0 copy cch=%lu", (unsigned long)cch);

    FreeLibrary(cn);
}

/* ============================================================================
 * 6. Bug #51: wintrust & crypt32 CryptSIPGetSealedDigest
 * ============================================================================ */
static void check_sealed_api(const char *dll_name)
{
    HMODULE mod = LoadLibraryA(dll_name);
    CHECK(mod != NULL, "51(%s): LoadLibrary", dll_name);
    if (!mod) return;
    typedef BOOL (WINAPI *sealed_t)(SIP_SUBJECTINFO *, const BYTE *, DWORD, BYTE *, DWORD *);
    sealed_t pSealed = (sealed_t)(void *)GetProcAddress(mod, "CryptSIPGetSealedDigest");
    CHECK(pSealed != NULL, "51(%s): GetProcAddress CryptSIPGetSealedDigest", dll_name);
    if (!pSealed) { FreeLibrary(mod); return; }

    static const GUID guid_flat = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    static const GUID guid_cat  = { 0xDE351A43, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    static const GUID guid_cab  = { 0xC689AABA, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
    static const GUID guid_msi  = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID guid_pe   = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

    BYTE payload[64];
    for (int i = 0; i < 64; i++) payload[i] = (BYTE)(i + 1);
    MS_ADDINFO_BLOB blob;
    memset(&blob, 0, sizeof blob);
    blob.cbStruct = sizeof blob;
    blob.cbMemObject = sizeof payload;
    blob.pbMemObject = payload;

    static const BYTE sig1[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    static const BYTE sig2[16] = { 9,8,7,6,5,4,3,2,1,0,11,12,13,14,15,16 };
    BYTE d1[64], d2[64], d3[64];

    /* Flat/CAT/CAB/MSI SIPs -> FALSE, GLE=632 (ERROR_NOINTERFACE), cb untouched */
    const GUID *unsup[4] = { &guid_flat, &guid_cat, &guid_cab, &guid_msi };
    for (int u = 0; u < 4; u++) {
        SIP_SUBJECTINFO si;
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si;
        si.pgSubjectType = (GUID *)unsup[u];
        si.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
        si.dwUnionChoice = MSSIP_ADDINFO_BLOB;
        si.psBlob = &blob;

        DWORD cb = 0;
        SetLastError(0);
        CHECK(!pSealed(&si, sig1, sizeof sig1, NULL, &cb) && GetLastError() == ERROR_NOINTERFACE && cb == 0,
              "51(%s): unsup[%d] sz -> FALSE/632 cb=%lu gle=%lu", dll_name, u, (unsigned long)cb, GetLastError());
        cb = 16;
        SetLastError(0);
        CHECK(!pSealed(&si, sig1, sizeof sig1, d1, &cb) && GetLastError() == ERROR_NOINTERFACE && cb == 16,
              "51(%s): unsup[%d] small -> FALSE/632 cb=%lu gle=%lu", dll_name, u, (unsigned long)cb, GetLastError());
        cb = sizeof d1;
        SetLastError(0);
        CHECK(!pSealed(&si, sig1, sizeof sig1, d1, &cb) && GetLastError() == ERROR_NOINTERFACE && cb == sizeof d1,
              "51(%s): unsup[%d] fill -> FALSE/632 cb=%lu gle=%lu", dll_name, u, (unsigned long)cb, GetLastError());
    }

    /* PE SIP positive end-to-end contract on our own executable */
    WCHAR exe_path[MAX_PATH];
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0) {
        SIP_SUBJECTINFO si;
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si;
        si.pgSubjectType = (GUID *)&guid_pe;
        si.pwsFileName = exe_path;
        si.DigestAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

        DWORD cb = 0;
        CHECK(pSealed(&si, sig1, sizeof sig1, NULL, &cb) && cb == 32,
              "51(%s): PE size query cb=%lu gle=%lu", dll_name, (unsigned long)cb, GetLastError());
        cb = 16;
        SetLastError(0);
        CHECK(!pSealed(&si, sig1, sizeof sig1, d1, &cb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cb == 32,
              "51(%s): PE small buf gle=%lu cb=%lu", dll_name, GetLastError(), (unsigned long)cb);
        cb = sizeof d1;
        CHECK(pSealed(&si, sig1, sizeof sig1, d1, &cb) && cb == 32, "51(%s): PE compute d1", dll_name);
        cb = sizeof d2;
        CHECK(pSealed(&si, sig1, sizeof sig1, d2, &cb) && cb == 32 && memcmp(d1, d2, 32) == 0,
              "51(%s): PE deterministic", dll_name);
        cb = sizeof d3;
        CHECK(pSealed(&si, sig2, sizeof sig2, d3, &cb) && cb == 32 && memcmp(d1, d3, 32) != 0,
              "51(%s): PE reflects pSig", dll_name);
    }

    /* Invalid args */
    DWORD cb = sizeof d1;
    SetLastError(0);
    CHECK(!pSealed(NULL, sig1, sizeof sig1, d1, &cb) && GetLastError() == ERROR_INVALID_PARAMETER,
          "51(%s): NULL subject -> ERROR_INVALID_PARAMETER", dll_name);

    FreeLibrary(mod);
}

static void test_bug51_sip_sealed(void)
{
    check_sealed_api("wintrust.dll");
    check_sealed_api("crypt32.dll");
}

/* ============================================================================
 * 7. Bug #52: WTHelperIsChainedToMicrosoft & FromStateData
 * ============================================================================ */
static void test_bug52_wthelper_ms(void)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "52: LoadLibrary(wintrust.dll)");
    if (!wt) return;
    typedef BOOL (WINAPI *wtms_t)(PCCERT_CONTEXT, HCERTSTORE, BOOL);
    typedef BOOL (WINAPI *wtms_sd_t)(HANDLE, BOOL);
    wtms_t pMs = (wtms_t)(void *)GetProcAddress(wt, "WTHelperIsChainedToMicrosoft");
    wtms_sd_t pSd = (wtms_sd_t)(void *)GetProcAddress(wt, "WTHelperIsChainedToMicrosoftFromStateData");
    CHECK(pMs && pSd, "52: WTHelperIsChainedToMicrosoft* exports present");
    if (!pMs || !pSd) { FreeLibrary(wt); return; }

    /* NULL cert / NULL store -> ERROR_INVALID_PARAMETER */
    SetLastError(0x55AA1234u);
    CHECK(!pMs(NULL, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "52: (NULL, NULL) -> 87 (gle=%lu)", GetLastError());
    SetLastError(0x55AA1234u);
    CHECK(!pSd(NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
          "52: FromStateData(NULL) -> 87 (gle=%lu)", GetLastError());

    /* Create a self-signed cert */
    BYTE subj_der[128];
    DWORD subj_len = sizeof subj_der;
    PCCERT_CONTEXT self = NULL;
    if (CertStrToNameW(X509_ASN_ENCODING, L"CN=F12SelfTest", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL)) {
        CERT_NAME_BLOB subj = { subj_len, subj_der };
        self = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    }
    CHECK(self != NULL, "52: create self-signed cert");
    if (self) {
        /* Bug #52 exact p8s2 case: valid cert + NULL hSiblingStore -> FALSE, GLE=87 */
        SetLastError(0x55AA1234u);
        CHECK(!pMs(self, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
              "52: (self, NULL) -> FALSE, GLE=87 (got gle=0x%lx)", (unsigned long)GetLastError());

        /* With a valid HCERTSTORE -> FALSE, GLE=CERT_E_UNTRUSTEDROOT */
        HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CHECK(mem != NULL, "52: open memory cert store");
        if (mem) {
            SetLastError(0x55AA1234u);
            CHECK(!pMs(self, mem, FALSE) && GetLastError() == (DWORD)CERT_E_UNTRUSTEDROOT,
                  "52: (self, mem) -> FALSE, CERT_E_UNTRUSTEDROOT (got gle=0x%lx)", (unsigned long)GetLastError());
            CertCloseStore(mem, 0);
        }
        CertFreeCertificateContext(self);
    }

    /* Positive contract: real Microsoft Root CA with valid HCERTSTORE -> TRUE */
    HCERTSTORE hRoot = CertOpenSystemStoreW(0, L"ROOT");
    CHECK(hRoot != NULL, "52: open ROOT store");
    if (hRoot) {
        PCCERT_CONTEXT cur = NULL;
        int found = 0;
        while ((cur = CertEnumCertificatesInStore(hRoot, cur)) != NULL) {
            char name[256] = { 0 };
            CertGetNameStringA(cur, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, name, sizeof name);
            if (strstr(name, "Microsoft Root Certificate Authority 2010") ||
                strstr(name, "Microsoft Root Certificate Authority 2011")) {
                found = 1;
                SetLastError(0x55AA1234u);
                CHECK(!pMs(cur, NULL, FALSE) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "52: (ms_root, NULL) -> FALSE, GLE=87");
                CHECK(pMs(cur, hRoot, FALSE) == TRUE,
                      "52: (ms_root '%s', hRoot) -> TRUE", name);
                CertFreeCertificateContext(cur);
                break;
            }
        }
        CHECK(found, "52: found Microsoft Root CA in ROOT store");
        CertCloseStore(hRoot, 0);
    }

    FreeLibrary(wt);
}

int main(void)
{
    test_bug46_ads_purge();
    test_bug47_nls_geo();
    test_bug48_profapi_104();
    test_bug49_mlkem_decap_pub();
    test_bug50_cryptnet_iri();
    test_bug51_sip_sealed();
    test_bug52_wthelper_ms();

    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_F11_F12_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_FUZZ_F11_F12_1440 OK\n");
    return 0;
}
