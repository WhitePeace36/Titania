/*
 * Wave F1 Win11 26100 Differential Fuzzer Regression + General-Behavior Tests:
 *   1. CreateDirectory2W/A DIRECTORY_FLAGS (0x0/0x2 valid, 0x1/0x3/0xFFFFFFFF -> GLE=87),
 *      handle lifecycle, duplicate/parent/NULL/SA errors, symlink redirect blocking, and
 *      RemoveDirectory2/DeleteFile2 flag parity.
 *   2. NtQueryInformationFile(FileStreamInformation = 22) & GetFileInformationByHandleEx(7):
 *      exact min-length threshold 32 (0..31 -> STATUS_INFO_LENGTH_MISMATCH / ERROR_BAD_LENGTH),
 *      overflow 32..64 (STATUS_BUFFER_OVERFLOW / ERROR_MORE_DATA), full ADS enumeration on
 *      files, ADS handles, and empty/ADS directories.
 *   3. RtlReplaceSystemDirectoryInPath(Destination, Machine, TargetMachine, IncludePathSeparator):
 *      exact Win11 26100 FNV-1a hashes & UTF-16 casing across x64/i386, all Machine/TargetMachine
 *      pairs (0x014C/0x8664/0xAA64/0x01C4/0x0001/0), prefixes, IncludePathSeparator, and RO safety.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct _F1_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} F1_UNICODE_STRING;

typedef struct _F1_IO_STATUS_BLOCK {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} F1_IO_STATUS_BLOCK;

typedef struct _F1_FILE_STREAM_INFO {
    ULONG         NextEntryOffset;
    ULONG         StreamNameLength;
    LARGE_INTEGER StreamSize;
    LARGE_INTEGER StreamAllocationSize;
    WCHAR         StreamName[1];
} F1_FILE_STREAM_INFO;

static const DWORD kGleSentinel = 0x55AA1234u;

static uint64_t fnv1a64(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* ---------------- 1. CreateDirectory2A/W + RemoveDirectory2/DeleteFile2 ---------------- */
static void test_create_directory2(const WCHAR *root)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "load kernelbase.dll");
    if (!kb) return;

    typedef HANDLE (WINAPI *pCreateDir2W)(LPCWSTR, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
    typedef HANDLE (WINAPI *pCreateDir2A)(LPCSTR, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
    typedef BOOL   (WINAPI *pRemoveDir2W)(LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *pRemoveDir2A)(LPCSTR, DWORD);
    typedef BOOL   (WINAPI *pDeleteFile2W)(LPCWSTR, DWORD);

    pCreateDir2W  fnCD2W = (pCreateDir2W)(void *)GetProcAddress(kb, "CreateDirectory2W");
    pCreateDir2A  fnCD2A = (pCreateDir2A)(void *)GetProcAddress(kb, "CreateDirectory2A");
    pRemoveDir2W  fnRD2W = (pRemoveDir2W)(void *)GetProcAddress(kb, "RemoveDirectory2W");
    pRemoveDir2A  fnRD2A = (pRemoveDir2A)(void *)GetProcAddress(kb, "RemoveDirectory2A");
    pDeleteFile2W fnDF2W = (pDeleteFile2W)(void *)GetProcAddress(kb, "DeleteFile2W");
    CHECK(fnCD2W && fnCD2A && fnRD2W && fnRD2A && fnDF2W, "File2/Dir2 exports present");
    if (!fnCD2W || !fnCD2A || !fnRD2W || !fnRD2A || !fnDF2W) return;

    /* Valid DIRECTORY_FLAGS on Win11 26100: 0x0 and 0x2 (preserve GLE) */
    static const DWORD kValidFlags[2] = { 0x0u, 0x2u };
    for (int i = 0; i < 2; i++) {
        WCHAR dp[MAX_PATH], fp[MAX_PATH];
        swprintf(dp, MAX_PATH, L"%ls\\cd2w_ok_%d", root, i);
        SetLastError(kGleSentinel);
        HANDLE hd = fnCD2W(dp, 0x00100001u, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           kValidFlags[i], NULL);
        DWORD gle = GetLastError();
        CHECK(hd != INVALID_HANDLE_VALUE && hd != NULL && gle == kGleSentinel,
              "CreateDirectory2W fl=0x%lx h=%p gle=0x%lx", (unsigned long)kValidFlags[i], hd, (unsigned long)gle);
        if (hd != INVALID_HANDLE_VALUE && hd != NULL) {
            /* End-to-end: directory exists and can hold a file while handle is open */
            swprintf(fp, MAX_PATH, L"%ls\\probe.txt", dp);
            HANDLE hf = CreateFileW(fp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "create file inside CreateDirectory2W dir");
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            CHECK(CloseHandle(hd), "CloseHandle CreateDirectory2W");
            CHECK(DeleteFileW(fp), "delete probe.txt");
            CHECK(RemoveDirectoryW(dp), "remove cd2w_ok_%d", i);
        }
    }

    /* Invalid DIRECTORY_FLAGS on Win11 26100: 0x1, 0x3, 0x4, 0x10000, 0x80000000, 0xFFFFFFFF -> GLE=87 */
    static const DWORD kBadFlags[6] = { 0x1u, 0x3u, 0x4u, 0x10000u, 0x80000000u, 0xFFFFFFFFu };
    for (int i = 0; i < 6; i++) {
        WCHAR dp[MAX_PATH];
        swprintf(dp, MAX_PATH, L"%ls\\cd2w_bad_%d", root, i);
        SetLastError(kGleSentinel);
        HANDLE hd = fnCD2W(dp, 0x00100001u, 7u, kBadFlags[i], NULL);
        DWORD gle = GetLastError();
        CHECK(hd == INVALID_HANDLE_VALUE && gle == ERROR_INVALID_PARAMETER,
              "CreateDirectory2W bad fl=0x%lx h=%p gle=%lu", (unsigned long)kBadFlags[i], hd, (unsigned long)gle);
        CHECK(GetFileAttributesW(dp) == INVALID_FILE_ATTRIBUTES, "bad flag did not create dir %d", i);
    }

    /* NULL path: fl=0 -> ERROR_PATH_NOT_FOUND (3), fl=1 -> ERROR_INVALID_PARAMETER (87) */
    SetLastError(kGleSentinel);
    HANDLE hNull0 = fnCD2W(NULL, 0x00100001u, 7u, 0x0u, NULL);
    CHECK(hNull0 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CreateDirectory2W(NULL, fl=0) gle=%lu", (unsigned long)GetLastError());
    SetLastError(kGleSentinel);
    HANDLE hNull1 = fnCD2W(NULL, 0x00100001u, 7u, 0x1u, NULL);
    CHECK(hNull1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateDirectory2W(NULL, fl=1) gle=%lu", (unsigned long)GetLastError());

    /* Duplicate & missing-parent errors + SECURITY_ATTRIBUTES inheritance & validation */
    WCHAR dupDir[MAX_PATH], missDir[MAX_PATH];
    swprintf(dupDir, MAX_PATH, L"%ls\\cd2_dup", root);
    swprintf(missDir, MAX_PATH, L"%ls\\no_parent\\child", root);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hDup = fnCD2W(dupDir, 0x00100001u, 7u, 0x2u, &sa);
    CHECK(hDup != INVALID_HANDLE_VALUE && hDup != NULL, "CreateDirectory2W with SA gle=%lu", (unsigned long)GetLastError());
    if (hDup != INVALID_HANDLE_VALUE && hDup != NULL) {
        DWORD hfFlags = 0;
        CHECK(GetHandleInformation(hDup, &hfFlags) && (hfFlags & HANDLE_FLAG_INHERIT), "SA inherit flag applied");
        SetLastError(0);
        HANDLE hDup2 = fnCD2W(dupDir, 0x00100001u, 7u, 0x2u, NULL);
        CHECK(hDup2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ALREADY_EXISTS,
              "CreateDirectory2W duplicate gle=%lu", (unsigned long)GetLastError());
        CloseHandle(hDup);
    }
    SetLastError(0);
    HANDLE hMiss = fnCD2W(missDir, 0x00100001u, 7u, 0x2u, NULL);
    CHECK(hMiss == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PATH_NOT_FOUND,
          "CreateDirectory2W missing parent gle=%lu", (unsigned long)GetLastError());

    SECURITY_ATTRIBUTES badSa = { 4u, NULL, FALSE };
    WCHAR badSaDir[MAX_PATH];
    swprintf(badSaDir, MAX_PATH, L"%ls\\cd2_badsa", root);
    SetLastError(0);
    HANDLE hBadSa = fnCD2W(badSaDir, 0x00100001u, 7u, 0x0u, &badSa);
    CHECK(hBadSa == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateDirectory2W undersized SA gle=%lu", (unsigned long)GetLastError());

    /* ANSI CreateDirectory2A flag parity: 0x0 & 0x2 succeed (preserve GLE), 0x1 & 0xFFFFFFFF fail 87 */
    char rootA[MAX_PATH], dirA[MAX_PATH + 32];
    if (WideCharToMultiByte(CP_ACP, 0, root, -1, rootA, MAX_PATH, NULL, NULL) > 0) {
        snprintf(dirA, sizeof(dirA), "%s\\cd2a_bad1", rootA);
        SetLastError(kGleSentinel);
        HANDLE hA1 = fnCD2A(dirA, 0x00100001u, 7u, 0x1u, NULL);
        CHECK(hA1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateDirectory2A fl=1 gle=%lu", (unsigned long)GetLastError());
        CHECK(GetFileAttributesA(dirA) == INVALID_FILE_ATTRIBUTES, "CreateDirectory2A fl=1 did not create dir");

        snprintf(dirA, sizeof(dirA), "%s\\cd2a_badff", rootA);
        SetLastError(kGleSentinel);
        HANDLE hAF = fnCD2A(dirA, 0x00100001u, 7u, 0xFFFFFFFFu, NULL);
        CHECK(hAF == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateDirectory2A fl=0xFFFFFFFF gle=%lu", (unsigned long)GetLastError());

        snprintf(dirA, sizeof(dirA), "%s\\cd2a_ok2", rootA);
        SetLastError(kGleSentinel);
        HANDLE hA2 = fnCD2A(dirA, 0x00100001u, 7u, 0x2u, NULL);
        CHECK(hA2 != INVALID_HANDLE_VALUE && hA2 != NULL && GetLastError() == kGleSentinel,
              "CreateDirectory2A fl=2 h=%p gle=0x%lx", hA2, (unsigned long)GetLastError());
        if (hA2 != INVALID_HANDLE_VALUE && hA2 != NULL) {
            CloseHandle(hA2);
            SetLastError(kGleSentinel);
            CHECK(fnRD2A(dirA, 0x1u) && GetLastError() == 0,
                  "RemoveDirectory2A fl=1 clears GLE gle=%lu", (unsigned long)GetLastError());
        }
    }

    /* Symlink redirect blocking: fl=0x2 blocks redirect, fl=0x0 follows redirect */
    WCHAR realDir[MAX_PATH], linkDir[MAX_PATH], viaBlocked[MAX_PATH], viaAllowed[MAX_PATH], realSub[MAX_PATH];
    swprintf(realDir, MAX_PATH, L"%ls\\cd2_real", root);
    swprintf(linkDir, MAX_PATH, L"%ls\\cd2_link", root);
    CreateDirectoryW(realDir, NULL);
    if (CreateSymbolicLinkW(linkDir, realDir, SYMBOLIC_LINK_FLAG_DIRECTORY)) {
        swprintf(viaBlocked, MAX_PATH, L"%ls\\blocked_sub", linkDir);
        SetLastError(0);
        HANDLE hBlk = fnCD2W(viaBlocked, 0x00100001u, 7u, 0x2u, NULL);
        CHECK(hBlk == INVALID_HANDLE_VALUE && GetLastError() != ERROR_SUCCESS,
              "CreateDirectory2W fl=0x2 blocks symlink redirect h=%p gle=%lu", hBlk, (unsigned long)GetLastError());
        if (hBlk != INVALID_HANDLE_VALUE) CloseHandle(hBlk);
        CHECK(GetFileAttributesW(viaBlocked) == INVALID_FILE_ATTRIBUTES, "blocked_sub not created");

        swprintf(viaAllowed, MAX_PATH, L"%ls\\allowed_sub", linkDir);
        swprintf(realSub, MAX_PATH, L"%ls\\allowed_sub", realDir);
        HANDLE hAlw = fnCD2W(viaAllowed, 0x00100001u, 7u, 0x0u, NULL);
        CHECK(hAlw != INVALID_HANDLE_VALUE && hAlw != NULL,
              "CreateDirectory2W fl=0x0 follows symlink gle=%lu", (unsigned long)GetLastError());
        if (hAlw != INVALID_HANDLE_VALUE && hAlw != NULL) CloseHandle(hAlw);
        CHECK(GetFileAttributesW(realSub) != INVALID_FILE_ATTRIBUTES, "allowed_sub created via symlink");

        /* RemoveDirectory2W fl=1 blocks symlink redirect but removes symlink itself (GLE=0) */
        CHECK(!fnRD2W(viaAllowed, 0x1u), "RemoveDirectory2W fl=1 blocks symlink redirect");
        CHECK(GetFileAttributesW(realSub) != INVALID_FILE_ATTRIBUTES, "allowed_sub preserved");
        SetLastError(kGleSentinel);
        CHECK(fnRD2W(linkDir, 0x1u) && GetLastError() == 0,
              "RemoveDirectory2W fl=1 removes symlink gle=%lu", (unsigned long)GetLastError());
        RemoveDirectoryW(realSub);
    }

    /* RemoveDirectory2W fl=0/1/2 GLE parity (Win11 26100 TSV lines 31-33) */
    for (DWORD fl = 0; fl <= 2; fl++) {
        WCHAR rd[MAX_PATH];
        swprintf(rd, MAX_PATH, L"%ls\\rd2_fl_%lu", root, (unsigned long)fl);
        CreateDirectoryW(rd, NULL);
        SetLastError(kGleSentinel);
        BOOL ok = fnRD2W(rd, fl);
        DWORD gle = GetLastError();
        DWORD wantGle = (fl == 1u) ? 0u : kGleSentinel;
        CHECK(ok && gle == wantGle, "RemoveDirectory2W fl=%lu ok=%d gle=0x%lx want=0x%lx",
              (unsigned long)fl, ok, (unsigned long)gle, (unsigned long)wantGle);
    }

    /* DeleteFile2W sanity (0x10000 clears GLE, 0x1 preserves GLE) */
    WCHAR dfp[MAX_PATH];
    swprintf(dfp, MAX_PATH, L"%ls\\df2.txt", root);
    for (int k = 0; k < 2; k++) {
        HANDLE hf = CreateFileW(dfp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        DWORD fl = k == 0 ? 0x00010000u : 0x1u;
        SetLastError(kGleSentinel);
        BOOL ok = fnDF2W(dfp, fl);
        DWORD gle = GetLastError();
        DWORD wantGle = k == 0 ? 0u : kGleSentinel;
        CHECK(ok && gle == wantGle, "DeleteFile2W fl=0x%lx ok=%d gle=0x%lx want=0x%lx",
              (unsigned long)fl, ok, (unsigned long)gle, (unsigned long)wantGle);
    }

    RemoveDirectoryW(realDir);
    RemoveDirectoryW(dupDir);
}

/* ---------------- 2. NtQueryInformationFile(FileStreamInformation = 22) ---------------- */
static void test_file_stream_info(const WCHAR *root)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pNtQIF)(HANDLE, F1_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
    pNtQIF fnQIF = (pNtQIF)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    CHECK(fnQIF != NULL, "NtQueryInformationFile lookup");
    if (!fnQIF) return;

    WCHAR fpath[MAX_PATH], s1[MAX_PATH], s2[MAX_PATH], dEmpty[MAX_PATH], dAds[MAX_PATH], dAdsStream[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\streams.txt", root);
    swprintf(s1, MAX_PATH, L"%ls:alpha", fpath);
    swprintf(s2, MAX_PATH, L"%ls:beta:$DATA", fpath);
    swprintf(dEmpty, MAX_PATH, L"%ls\\dir_empty", root);
    swprintf(dAds, MAX_PATH, L"%ls\\dir_ads", root);
    swprintf(dAdsStream, MAX_PATH, L"%ls:meta", dAds);

    CreateDirectoryW(dEmpty, NULL);
    CreateDirectoryW(dAds, NULL);

    DWORD bw = 0;
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create streams.txt");
    if (hf == INVALID_HANDLE_VALUE) return;
    WriteFile(hf, "hello world", 11, &bw, NULL);

    HANDLE hs = CreateFileW(s1, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    if (hs != INVALID_HANDLE_VALUE) { WriteFile(hs, "12345", 5, &bw, NULL); CloseHandle(hs); }
    hs = CreateFileW(s2, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    if (hs != INVALID_HANDLE_VALUE) { WriteFile(hs, "abcdefghi", 9, &bw, NULL); CloseHandle(hs); }
    hs = CreateFileW(dAdsStream, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
    if (hs != INVALID_HANDLE_VALUE) { WriteFile(hs, "dirdata", 7, &bw, NULL); CloseHandle(hs); }

    BYTE __attribute__((aligned(8))) buf[2048];

    /* Size sweep below sizeof(FILE_STREAM_INFORMATION) == 32:
     * Win11 26100 returns STATUS_INFO_LENGTH_MISMATCH (0xC0000004) / ERROR_BAD_LENGTH (24). */
    static const DWORD kUnder[7] = { 0, 1, 8, 23, 24, 25, 31 };
    for (int i = 0; i < 7; i++) {
        F1_IO_STATUS_BLOCK iosb;
        memset(&iosb, 0, sizeof(iosb));
        NTSTATUS st = fnQIF(hf, &iosb, kUnder[i] ? buf : NULL, kUnder[i], 22u);
        CHECK(st == (NTSTATUS)0xC0000004u && iosb.Information == 0,
              "NtQIF(22) sz=%lu st=0x%lx info=%lu (want 0xC0000004, 0)",
              (unsigned long)kUnder[i], (unsigned long)st, (unsigned long)iosb.Information);

        SetLastError(kGleSentinel);
        BOOL ok = GetFileInformationByHandleEx(hf, FileStreamInfo, kUnder[i] ? buf : NULL, kUnder[i]);
        CHECK(!ok && GetLastError() == ERROR_BAD_LENGTH,
              "GetFileInfoEx(FileStreamInfo) sz=%lu ok=%d gle=%lu",
              (unsigned long)kUnder[i], ok, (unsigned long)GetLastError());
    }

    /* Boundary 32..64: passes min_len=32, overflows with STATUS_BUFFER_OVERFLOW / ERROR_MORE_DATA */
    static const DWORD kOver[6] = { 32, 36, 38, 40, 48, 64 };
    for (int i = 0; i < 6; i++) {
        memset(buf, 0xCC, sizeof(buf));
        F1_IO_STATUS_BLOCK iosb;
        memset(&iosb, 0, sizeof(iosb));
        NTSTATUS st = fnQIF(hf, &iosb, buf, kOver[i], 22u);
        CHECK(st == (NTSTATUS)0x80000005u && iosb.Information > 0 && iosb.Information <= kOver[i],
              "NtQIF(22) overflow sz=%lu st=0x%lx info=%lu",
              (unsigned long)kOver[i], (unsigned long)st, (unsigned long)iosb.Information);
        if (kOver[i] == 40u) {
            /* First stream ::$DATA (24 + 14 = 38 bytes) fits completely; next stream overflows */
            const F1_FILE_STREAM_INFO *e0 = (const F1_FILE_STREAM_INFO *)buf;
            CHECK(iosb.Information == 38u && e0->NextEntryOffset == 0 &&
                  e0->StreamNameLength == 14u && e0->StreamSize.QuadPart == 11 &&
                  memcmp(e0->StreamName, L"::$DATA", 14) == 0,
                  "NtQIF(22) sz=40 first entry info=%lu next=%lu nlen=%lu sz=%lld",
                  (unsigned long)iosb.Information, (unsigned long)e0->NextEntryOffset,
                  (unsigned long)e0->StreamNameLength, (long long)e0->StreamSize.QuadPart);
        }

        SetLastError(kGleSentinel);
        BOOL ok = GetFileInformationByHandleEx(hf, FileStreamInfo, buf, kOver[i]);
        CHECK(!ok && GetLastError() == ERROR_MORE_DATA,
              "GetFileInfoEx(FileStreamInfo) overflow sz=%lu ok=%d gle=%lu",
              (unsigned long)kOver[i], ok, (unsigned long)GetLastError());
    }

    /* Full success on 2048-byte buffer: all 3 streams with 8-byte aligned NextEntryOffset */
    memset(buf, 0, sizeof(buf));
    F1_IO_STATUS_BLOCK iosb;
    memset(&iosb, 0, sizeof(iosb));
    NTSTATUS st = fnQIF(hf, &iosb, buf, sizeof(buf), 22u);
    CHECK(st == 0 && iosb.Information > 64u, "NtQIF(22) full st=0x%lx info=%lu",
          (unsigned long)st, (unsigned long)iosb.Information);
    if (st == 0) {
        int cnt = 0, gotMain = 0, gotAlpha = 0, gotBeta = 0;
        size_t off = 0;
        for (;;) {
            const F1_FILE_STREAM_INFO *e = (const F1_FILE_STREAM_INFO *)(buf + off);
            CHECK((off & 7u) == 0, "entry %d offset %zu 8-byte aligned", cnt, off);
            cnt++;
            if (e->StreamNameLength == 14u && memcmp(e->StreamName, L"::$DATA", 14) == 0 && e->StreamSize.QuadPart == 11)
                gotMain = 1;
            else if (e->StreamNameLength == 24u && memcmp(e->StreamName, L":alpha:$DATA", 24) == 0 && e->StreamSize.QuadPart == 5)
                gotAlpha = 1;
            else if (e->StreamNameLength == 22u && memcmp(e->StreamName, L":beta:$DATA", 22) == 0 && e->StreamSize.QuadPart == 9)
                gotBeta = 1;
            if (!e->NextEntryOffset) break;
            CHECK((e->NextEntryOffset & 7u) == 0, "NextEntryOffset 8-byte aligned");
            off += e->NextEntryOffset;
            if (off >= sizeof(buf) || cnt > 16) break;
        }
        CHECK(cnt == 3 && gotMain && gotAlpha && gotBeta,
              "NtQIF(22) streams cnt=%d main=%d alpha=%d beta=%d", cnt, gotMain, gotAlpha, gotBeta);
    }

    /* GetFileInformationByHandleEx(7) full success preserves GLE */
    SetLastError(kGleSentinel);
    BOOL okFull = GetFileInformationByHandleEx(hf, FileStreamInfo, buf, sizeof(buf));
    CHECK(okFull && GetLastError() == kGleSentinel,
          "GetFileInfoEx(FileStreamInfo) full ok=%d gle=0x%lx", okFull, (unsigned long)GetLastError());

    /* Empty directory: len=24 -> STATUS_INFO_LENGTH_MISMATCH, len=32/2048 -> STATUS_SUCCESS info=0 (Ex -> ERROR_HANDLE_EOF) */
    HANDLE hde = CreateFileW(dEmpty, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hde != INVALID_HANDLE_VALUE) {
        memset(&iosb, 0, sizeof(iosb));
        st = fnQIF(hde, &iosb, buf, 24u, 22u);
        CHECK(st == (NTSTATUS)0xC0000004u, "NtQIF(22) empty dir sz=24 st=0x%lx", (unsigned long)st);
        memset(&iosb, 0, sizeof(iosb));
        st = fnQIF(hde, &iosb, buf, 32u, 22u);
        CHECK(st == 0 && iosb.Information == 0, "NtQIF(22) empty dir sz=32 st=0x%lx info=%lu",
              (unsigned long)st, (unsigned long)iosb.Information);
        SetLastError(0);
        CHECK(!GetFileInformationByHandleEx(hde, FileStreamInfo, buf, sizeof(buf)) && GetLastError() == ERROR_HANDLE_EOF,
              "GetFileInfoEx(FileStreamInfo) empty dir gle=%lu", (unsigned long)GetLastError());
        CloseHandle(hde);
    }

    /* Directory with ADS enumerates :meta:$DATA */
    HANDLE hda = CreateFileW(dAds, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hda != INVALID_HANDLE_VALUE) {
        memset(&iosb, 0, sizeof(iosb));
        st = fnQIF(hda, &iosb, buf, sizeof(buf), 22u);
        const F1_FILE_STREAM_INFO *e = (const F1_FILE_STREAM_INFO *)buf;
        CHECK(st == 0 && iosb.Information >= 24u && e->NextEntryOffset == 0 &&
              e->StreamNameLength == 22u && memcmp(e->StreamName, L":meta:$DATA", 22) == 0 &&
              e->StreamSize.QuadPart == 7,
              "NtQIF(22) dir ADS st=0x%lx info=%lu", (unsigned long)st, (unsigned long)iosb.Information);
        CloseHandle(hda);
    }

    /* Pseudo-handle (-1 -> STATUS_OBJECT_TYPE_MISMATCH) & invalid handle (0xDEAD -> STATUS_INVALID_HANDLE) */
    memset(&iosb, 0, sizeof(iosb));
    st = fnQIF(INVALID_HANDLE_VALUE, &iosb, buf, sizeof(buf), 22u);
    CHECK(st == (NTSTATUS)0xC0000024u, "NtQIF(22) pseudo-handle -1 st=0x%lx", (unsigned long)st);
    memset(&iosb, 0, sizeof(iosb));
    st = fnQIF((HANDLE)(uintptr_t)0xDEADu, &iosb, buf, sizeof(buf), 22u);
    CHECK(st == (NTSTATUS)0xC0000008u, "NtQIF(22) bad handle 0xDEAD st=0x%lx", (unsigned long)st);
    SetLastError(0);
    CHECK(!GetFileInformationByHandleEx(INVALID_HANDLE_VALUE, FileStreamInfo, buf, sizeof(buf)) &&
          GetLastError() == ERROR_INVALID_HANDLE,
          "GetFileInfoEx(FileStreamInfo) bad handle gle=%lu", (unsigned long)GetLastError());

    CloseHandle(hf);
    DeleteFileW(s1);
    DeleteFileW(s2);
    DeleteFileW(fpath);
    DeleteFileW(dAdsStream);
    RemoveDirectoryW(dAds);
    RemoveDirectoryW(dEmpty);
}

/* ---------------- 3. RtlReplaceSystemDirectoryInPath ---------------- */
typedef NTSTATUS (WINAPI *pRtlReplaceSysDir)(F1_UNICODE_STRING *, USHORT, USHORT, ULONG);

static void check_replace(pRtlReplaceSysDir fn, const WCHAR *in, USHORT mach, USHORT target,
                          ULONG inc_sep, const WCHAR *want, uint64_t want_hash, const char *label)
{
    WCHAR buf[128];
    memset(buf, 0, sizeof(buf));
    wcsncpy(buf, in, 120);
    F1_UNICODE_STRING us;
    us.Buffer = buf;
    us.Length = (USHORT)(wcslen(buf) * 2u);
    us.MaximumLength = (USHORT)sizeof(buf);
    NTSTATUS st = fn(&us, mach, target, inc_sep);
    USHORT want_len = (USHORT)(wcslen(want) * 2u);
    uint64_t got_hash = (st == 0 && us.Length <= sizeof(buf)) ? fnv1a64(buf, us.Length) : 0;
    CHECK(st == 0 && us.Length == want_len && memcmp(buf, want, want_len) == 0,
          "%s: st=0x%lx len=%u want_len=%u got='%ls' want='%ls'",
          label, (unsigned long)st, (unsigned)us.Length, (unsigned)want_len, buf, want);
    if (want_hash) {
        CHECK(got_hash == want_hash, "%s: hash=%016llx want=%016llx",
              label, (unsigned long long)got_hash, (unsigned long long)want_hash);
    }
}

static void test_rtl_replace_sysdir(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlReplaceSysDir fn = (pRtlReplaceSysDir)(void *)GetProcAddress(nt, "RtlReplaceSystemDirectoryInPath");
    CHECK(fn != NULL, "RtlReplaceSystemDirectoryInPath lookup");
    if (!fn) return;

    /* Exact Win11 26100 p8s1 TSV matrix (both x64 & x86 identical!) */
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0x014Cu, 0x8664u, 0,
                  L"C:\\Windows\\System32\\ntdll.dll",    0xe12b11d02452890fULL, "p0_14c_8664");
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0x8664u, 0x8664u, 0,
                  L"C:\\Windows\\System32\\ntdll.dll",    0xe12b11d02452890fULL, "p0_8664_8664");
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0xAA64u, 0x8664u, 0,
                  L"C:\\Windows\\System32\\ntdll.dll",    0xe12b11d02452890fULL, "p0_aa64_8664");
    check_replace(fn, L"C:\\Windows\\SysWOW64\\kernel32.dll", 0x014Cu, 0x8664u, 0,
                  L"C:\\Windows\\System32\\kernel32.dll", 0x5293f24b7e92bb8bULL, "p1_14c_8664");
    check_replace(fn, L"C:\\Windows\\SysWOW64\\kernel32.dll", 0x8664u, 0x8664u, 0,
                  L"C:\\Windows\\SysWOW64\\kernel32.dll", 0x571b215bdc866e83ULL, "p1_8664_8664");
    check_replace(fn, L"C:\\Windows\\SysWOW64\\kernel32.dll", 0xAA64u, 0x8664u, 0,
                  L"C:\\Windows\\SysWOW64\\kernel32.dll", 0x571b215bdc866e83ULL, "p1_aa64_8664");
    check_replace(fn, L"C:\\Temp\\plain.bin",                 0x014Cu, 0x8664u, 0,
                  L"C:\\Temp\\plain.bin",                 0x4c5155161685e7c1ULL, "p2_plain");
    check_replace(fn, L"",                                    0x014Cu, 0x8664u, 0,
                  L"",                                    0xcbf29ce484222325ULL, "p3_empty");

    /* Reverse & full Machine/TargetMachine matrix (AMD64/ARM64/TARGET_HOST/native0/ARMNT) */
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0x8664u, 0x014Cu, 0,
                  L"C:\\Windows\\SysWOW64\\ntdll.dll",    0x01276f94ad9a6ae7ULL, "sys32_to_wow64_amd64");
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0xAA64u, 0x014Cu, 0,
                  L"C:\\Windows\\SysWOW64\\ntdll.dll",    0x01276f94ad9a6ae7ULL, "sys32_to_wow64_arm64");
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0x0001u, 0x014Cu, 0,
                  L"C:\\Windows\\SysWOW64\\ntdll.dll",    0x01276f94ad9a6ae7ULL, "sys32_to_wow64_host");
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0x0000u, 0x014Cu, 0,
                  L"C:\\Windows\\SysWOW64\\ntdll.dll",    0x01276f94ad9a6ae7ULL, "sys32_to_wow64_zero");
    check_replace(fn, L"C:\\Windows\\SysWOW64\\kernel32.dll", 0x8664u, 0x014Cu, 0,
                  L"C:\\Windows\\SysWOW64\\kernel32.dll", 0x571b215bdc866e83ULL, "wow64_unmatched_src8664");
    check_replace(fn, L"C:\\Windows\\SysWOW64\\kernel32.dll", 0x014Cu, 0x0000u, 0,
                  L"C:\\Windows\\System32\\kernel32.dll", 0x5293f24b7e92bb8bULL, "wow64_to_native0");
    check_replace(fn, L"C:\\Windows\\SysWOW64\\kernel32.dll", 0x014Cu, 0x0001u, 0,
                  L"C:\\Windows\\System32\\kernel32.dll", 0x5293f24b7e92bb8bULL, "wow64_to_target_host");
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0x8664u, 0x01C4u, 0,
                  L"C:\\Windows\\SysArm32\\ntdll.dll",    0, "sys32_to_arm32");
    check_replace(fn, L"C:\\Windows\\SysArm32\\ntdll.dll",    0x01C4u, 0xAA64u, 0,
                  L"C:\\Windows\\System32\\ntdll.dll",    0, "arm32_to_sys32");
    check_replace(fn, L"C:\\Windows\\SysWOW64\\ntdll.dll",    0x014Cu, 0x01C4u, 0,
                  L"C:\\Windows\\SysArm32\\ntdll.dll",    0, "wow64_to_arm32");
    check_replace(fn, L"C:\\Windows\\System32\\ntdll.dll",    0x9999u, 0x014Cu, 0,
                  L"C:\\Windows\\System32\\ntdll.dll",    0, "unknown_src_noop");

    /* Prefixes, case-insensitivity, boundary, and IncludePathSeparator */
    check_replace(fn, L"\\??\\C:\\Windows\\System32\\ntdll.dll", 0x8664u, 0x014Cu, 0,
                  L"\\??\\C:\\Windows\\SysWOW64\\ntdll.dll", 0, "nt_prefix");
    check_replace(fn, L"\\\\?\\C:\\Windows\\SysWOW64\\ntdll.dll", 0x014Cu, 0x8664u, 0,
                  L"\\\\?\\C:\\Windows\\System32\\ntdll.dll", 0, "dos_ext_prefix");
    check_replace(fn, L"\\SystemRoot\\system32\\ntdll.dll", 0x8664u, 0x014Cu, 0,
                  L"\\SystemRoot\\SysWOW64\\ntdll.dll", 0, "symroot_lowercase");
    check_replace(fn, L"C:\\Windows\\System32Extra\\a.dll", 0x8664u, 0x014Cu, 0,
                  L"C:\\Windows\\System32Extra\\a.dll", 0, "component_boundary");
    check_replace(fn, L"C:\\Windows\\SysWOW64", 0x014Cu, 0x8664u, 0,
                  L"C:\\Windows\\System32", 0, "bare_dir_incsep_0");
    check_replace(fn, L"C:\\Windows\\SysWOW64", 0x014Cu, 0x8664u, 1,
                  L"C:\\Windows\\SysWOW64", 0, "bare_dir_incsep_1_noop");
    check_replace(fn, L"C:\\Windows\\SysWOW64\\a.dll", 0x014Cu, 0x8664u, 1,
                  L"C:\\Windows\\System32\\a.dll", 0, "with_sep_incsep_1");

    /* Bad inputs & PAGE_READONLY no-op safety */
    CHECK(fn(NULL, 0x014Cu, 0x8664u, 0) == (NTSTATUS)0xC000000Du, "NULL path -> INVALID_PARAMETER");
    /* Win11 26100 (p8s1 step 47): short/malformed UNICODE_STRING {3, 2, NULL} is a no-op returning STATUS_SUCCESS (0). */
    F1_UNICODE_STRING bad = { 3, 2, NULL };
    CHECK(fn(&bad, 0x014Cu, 0x8664u, 0) == 0, "short/malformed UNICODE_STRING -> STATUS_SUCCESS");

    WCHAR *ro = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro) {
        wcscpy(ro, L"C:\\Windows\\System32\\ntdll.dll");
        DWORD oldP = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldP);
        F1_UNICODE_STRING roUs = { (USHORT)(wcslen(ro) * 2u), (USHORT)((wcslen(ro) + 1u) * 2u), ro };
        CHECK(fn(&roUs, 0x014Cu, 0x8664u, 0) == 0, "RO unmatched Machine no-op");
        CHECK(fn(&roUs, 0x8664u, 0x8664u, 0) == 0, "RO same Machine no-op");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

int main(void)
{
    WCHAR tmp[MAX_PATH], root[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(root, MAX_PATH, L"%lsfuzz_f1_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(root, NULL);

    test_create_directory2(root);
    test_file_stream_info(root);
    test_rtl_replace_sysdir();

    RemoveDirectoryW(root);

    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_F1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F1_1440 OK\n");
    return 0;
}
