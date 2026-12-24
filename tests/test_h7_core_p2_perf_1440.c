/*
 * Focused regression tests for H7-B11A-CORE-PERF-LOCKS:
 *   lpf5   LPF-5 (P2): stub_build off tt_loader_lock + pwrite into memfd (0 mmap/munmap, 0 writable view, multi-page stubs)
 *   lpf6   LPF-6 (P2): per-file file_lock mutex + kapply SBO (>16 overlapping locks, multi-file concurrency, cancel, close/relock)
 *   hpp6   HPP-6 (P2): st_dev fs_kind cache (0 statfs thrash on dir switches, no-xattr elision on tmpfs, xattr preserved on local FS)
 *   h7s5   H7S-5 (P2): GetLongPathNameW/GetShortPathNameW respect live PEB.IsLongPathAwareProcess (RH-2) + ANSI MAX_PATH preserved
 *   hpp9   HPP-9 (P2): x64 RtlLookupFunctionEntry, RtlVirtualUnwind, RtlImageNtHeader(Ex) parity + XMM6-15 preservation
 *   tmr3   TMR-3 (P2): KUSER_SHARED_DATA.TimeZoneBiasStamp (0x25C) increments on SetTimeZoneInformation / SetDynamicTimeZoneInformation
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;
typedef struct {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    ULONG FileAttributes;
    ULONG Pad;
} FBASIC_;
typedef struct {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    LARGE_INTEGER AllocationSize;
    LARGE_INTEGER EndOfFile;
    ULONG FileAttributes;
    ULONG Pad;
} FNETOPEN_;
typedef struct {
    LONG Bias;
    WCHAR StandardName[32];
    SYSTEMTIME StandardDate;
    LONG StandardBias;
    WCHAR DaylightName[32];
    SYSTEMTIME DaylightDate;
    LONG DaylightBias;
    WCHAR TimeZoneKeyName[128];
    BOOLEAN DynamicDaylightTimeDisabled;
} DTZI_;

typedef NTSTATUS_ (NTAPI *NtQueryAttributesFile_fn)(OA_ *, FBASIC_ *);
typedef NTSTATUS_ (NTAPI *NtQueryFullAttributesFile_fn)(OA_ *, FNETOPEN_ *);
typedef BOOLEAN (WINAPI *RtlAreLongPathsEnabled_fn)(void);
typedef BOOL (WINAPI *SetDynamicTimeZoneInformation_fn)(const DTZI_ *);
typedef PVOID (WINAPI *RtlImageNtHeader_fn)(PVOID);
typedef NTSTATUS_ (WINAPI *RtlImageNtHeaderEx_fn)(ULONG, PVOID, ULONGLONG, PVOID *);

/* ======================== TMR-3 ======================== */
static LONGLONG read_kuser_tz_bias(void)
{
    const volatile BYTE *k = (const volatile BYTE *)(ULONG_PTR)0x7FFE0000;
    LONG hi1, hi2;
    ULONG lo;
    do {
        hi1 = *(const volatile LONG *)(k + 0x024);
        lo  = *(const volatile ULONG *)(k + 0x020);
        hi2 = *(const volatile LONG *)(k + 0x028);
    } while (hi1 != hi2);
    return ((LONGLONG)hi1 << 32) | (LONGLONG)lo;
}

static DWORD read_kuser_tz_id(void)
{
    const volatile BYTE *k = (const volatile BYTE *)(ULONG_PTR)0x7FFE0000;
    return *(const volatile DWORD *)(k + 0x240);
}

static DWORD read_kuser_tz_stamp(void)
{
    const volatile BYTE *k = (const volatile BYTE *)(ULONG_PTR)0x7FFE0000;
    return *(const volatile DWORD *)(k + 0x25C);
}

static void test_tmr3(void)
{
    TIME_ZONE_INFORMATION orig;
    DWORD orig_id = GetTimeZoneInformation(&orig);
    CHECK(orig_id != TIME_ZONE_ID_INVALID, "GetTimeZoneInformation failed");

    DWORD s0 = read_kuser_tz_stamp();
    CHECK(s0 >= 1u, "initial TimeZoneBiasStamp=%lu (want >= 1)", (unsigned long)s0);

    /* Stability check when nothing changes */
    DWORD s0b = read_kuser_tz_stamp();
    CHECK(s0b == s0, "TimeZoneBiasStamp changed spuriously %lu -> %lu", (unsigned long)s0, (unsigned long)s0b);

    /* Shift 1: SetTimeZoneInformation with distinct bias, no DST */
    TIME_ZONE_INFORMATION tz1;
    memset(&tz1, 0, sizeof tz1);
    tz1.Bias = (orig.Bias == 180) ? -120 : 180;
    wcscpy(tz1.StandardName, L"H7TestStd1");
    CHECK(SetTimeZoneInformation(&tz1), "SetTimeZoneInformation(tz1)");

    DWORD s1 = read_kuser_tz_stamp();
    LONGLONG b1 = read_kuser_tz_bias();
    DWORD id1 = read_kuser_tz_id();
    CHECK(b1 == (LONGLONG)tz1.Bias * 60LL * 10000000LL, "tz1 bias=%lld want=%lld",
          (long long)b1, (long long)tz1.Bias * 60LL * 10000000LL);
    CHECK(id1 == TIME_ZONE_ID_UNKNOWN, "tz1 id=%lu want=0", (unsigned long)id1);
    CHECK(s1 != s0 && s1 != 0u, "TMR-3: TimeZoneBiasStamp did not increment on SetTimeZoneInformation (s0=%lu s1=%lu)",
          (unsigned long)s0, (unsigned long)s1);

    /* Shift 2: SetTimeZoneInformation with DST active (whole year DST: Jan 1 -> Dec 31) */
    TIME_ZONE_INFORMATION tz2;
    memset(&tz2, 0, sizeof tz2);
    tz2.Bias = -60;
    wcscpy(tz2.StandardName, L"H7TestStd2");
    wcscpy(tz2.DaylightName, L"H7TestDst2");
    tz2.StandardDate.wMonth = 12; tz2.StandardDate.wDay = 5; tz2.StandardDate.wDayOfWeek = 0; tz2.StandardDate.wHour = 23;
    tz2.DaylightDate.wMonth = 1;  tz2.DaylightDate.wDay = 1; tz2.DaylightDate.wDayOfWeek = 0; tz2.DaylightDate.wHour = 0;
    tz2.DaylightBias = -60;
    CHECK(SetTimeZoneInformation(&tz2), "SetTimeZoneInformation(tz2)");

    DWORD s2 = read_kuser_tz_stamp();
    CHECK(s2 != s1 && s2 != 0u, "TMR-3: TimeZoneBiasStamp did not increment on second TZ/DST shift (s1=%lu s2=%lu)",
          (unsigned long)s1, (unsigned long)s2);

    /* Shift 3: SetDynamicTimeZoneInformation */
    SetDynamicTimeZoneInformation_fn pSetDtz = (SetDynamicTimeZoneInformation_fn)(void *)
        GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetDynamicTimeZoneInformation");
    CHECK(pSetDtz != NULL, "SetDynamicTimeZoneInformation missing");
    if (pSetDtz) {
        DTZI_ dtz;
        memset(&dtz, 0, sizeof dtz);
        dtz.Bias = 300;
        wcscpy(dtz.StandardName, L"H7DynStd");
        wcscpy(dtz.TimeZoneKeyName, L"H7DynKey");
        dtz.DynamicDaylightTimeDisabled = TRUE;
        CHECK(pSetDtz(&dtz), "SetDynamicTimeZoneInformation(dtz)");
        DWORD s3 = read_kuser_tz_stamp();
        LONGLONG b3 = read_kuser_tz_bias();
        CHECK(b3 == 300LL * 60LL * 10000000LL, "dtz bias=%lld", (long long)b3);
        CHECK(s3 != s2 && s3 != 0u, "TMR-3: TimeZoneBiasStamp did not increment on SetDynamicTimeZoneInformation (s2=%lu s3=%lu)",
              (unsigned long)s2, (unsigned long)s3);
        s2 = s3;
    }

    /* Restore original timezone */
    if (orig_id != TIME_ZONE_ID_INVALID) {
        CHECK(SetTimeZoneInformation(&orig), "restore SetTimeZoneInformation");
        DWORD s_rest = read_kuser_tz_stamp();
        CHECK(s_rest != s2 && s_rest != 0u, "TMR-3: TimeZoneBiasStamp did not increment on restore (s2=%lu s_rest=%lu)",
              (unsigned long)s2, (unsigned long)s_rest);
    }
}

/* ======================== H7S-5 ======================== */
static BYTE *current_peb(void)
{
#ifdef _WIN64
    BYTE *teb;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
    return *(BYTE **)(teb + 0x60);
#else
    BYTE *teb;
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(teb));
    return *(BYTE **)(teb + 0x30);
#endif
}

static void test_h7s5(void)
{
    RtlAreLongPathsEnabled_fn pLongPaths = (RtlAreLongPathsEnabled_fn)(void *)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAreLongPathsEnabled");
    CHECK(pLongPaths != NULL, "RtlAreLongPathsEnabled missing");
    if (pLongPaths) CHECK(pLongPaths() == TRUE, "RH-2: RtlAreLongPathsEnabled should default to TRUE");

    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    if (!tn || tn >= MAX_PATH) return;

    /* Build a >280-char directory chain without \\?\ prefix */
    WCHAR dir[1024];
    swprintf(dir, 1024, L"%sh7s5_%lu", tmp, (unsigned long)GetCurrentProcessId());
    WCHAR dirs[8][1024];
    int ndirs = 0;

    CHECK(CreateDirectoryW(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "mkdir root");
    wcscpy(dirs[ndirs++], dir);
    while (wcslen(dir) < 250 && ndirs < 7) {
        wcscat(dir, L"\\LongSubDirectorySegment_1440_AlphaBetaGamma");
        CHECK(CreateDirectoryW(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "mkdir sub %d (len=%u)", ndirs, (unsigned)wcslen(dir));
        wcscpy(dirs[ndirs++], dir);
    }

    WCHAR file_w[1024];
    swprintf(file_w, 1024, L"%s\\MixedCaseLongFileName_1440.txt", dir);
    size_t flen = wcslen(file_w);
    CHECK(flen >= 280, "test path too short: %u", (unsigned)flen);

    HANDLE hf = CreateFileW(file_w, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW long path (len=%u)", (unsigned)flen);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    /* 1) Default (PEB.IsLongPathAwareProcess == 1): GetLongPathNameW & GetShortPathNameW MUST succeed without \\?\ */
    WCHAR out_long[1024] = {0}, out_short[1024] = {0}, out_rt[1024] = {0};
    SetLastError(0);
    DWORD nl = GetLongPathNameW(file_w, out_long, 1024);
    CHECK(nl > 0 && nl < 1024, "H7S-5: GetLongPathNameW failed on %u-char path (nl=%lu)", (unsigned)flen, (unsigned long)nl);
    if (nl > 0 && nl < 1024)
        CHECK(_wcsicmp(out_long, file_w) == 0, "GetLongPathNameW mismatch");

    SetLastError(0);
    DWORD ns = GetShortPathNameW(file_w, out_short, 1024);
    CHECK(ns > 0 && ns < 1024, "H7S-5: GetShortPathNameW failed on %u-char path (ns=%lu)", (unsigned)flen, (unsigned long)ns);
    if (ns > 0 && ns < 1024) {
        DWORD nrt = GetLongPathNameW(out_short, out_rt, 1024);
        CHECK(nrt > 0 && nrt < 1024 && _wcsicmp(out_rt, out_long) == 0,
              "GetShortPathNameW -> GetLongPathNameW roundtrip failed (nrt=%lu)", (unsigned long)nrt);
    }

    /* 2) ANSI GetLongPathNameA MUST still reject >= MAX_PATH without \\?\ */
    char file_a[1024] = {0}, out_a[1024] = {0};
    int alen = WideCharToMultiByte(CP_ACP, 0, file_w, -1, file_a, sizeof file_a, NULL, NULL);
    CHECK(alen > MAX_PATH, "ANSI path length=%d", alen);
    SetLastError(0);
    DWORD na = GetLongPathNameA(file_a, out_a, sizeof out_a);
    CHECK(na == 0 && GetLastError() == ERROR_PATH_NOT_FOUND,
          "GetLongPathNameA should reject >=MAX_PATH without \\\\?\\ (na=%lu gle=%lu)", (unsigned long)na, (unsigned long)GetLastError());

    /* 3) Live PEB.BitField bit 7 toggle -> 0: GetLongPathNameW & GetShortPathNameW MUST reject >= MAX_PATH without \\?\ */
    BYTE *peb = current_peb();
    CHECK(peb != NULL, "PEB is NULL");
    if (peb) {
        volatile BYTE *bf = (volatile BYTE *)(peb + 3);
        BYTE orig_bf = *bf;
        CHECK((orig_bf & 0x80) != 0, "PEB.BitField bit 7 not set initially (0x%02x)", orig_bf);

        *bf = (BYTE)(orig_bf & ~0x80u);
        if (pLongPaths) CHECK(pLongPaths() == FALSE, "RtlAreLongPathsEnabled should reflect cleared PEB bit 7");

        SetLastError(0);
        DWORD nl_off = GetLongPathNameW(file_w, out_long, 1024);
        CHECK(nl_off == 0 && GetLastError() == ERROR_PATH_NOT_FOUND,
              "GetLongPathNameW should fail when PEB bit 7=0 (nl=%lu gle=%lu)", (unsigned long)nl_off, (unsigned long)GetLastError());

        SetLastError(0);
        DWORD ns_off = GetShortPathNameW(file_w, out_short, 1024);
        CHECK(ns_off == 0 && GetLastError() == ERROR_PATH_NOT_FOUND,
              "GetShortPathNameW should fail when PEB bit 7=0 (ns=%lu gle=%lu)", (unsigned long)ns_off, (unsigned long)GetLastError());

        /* Extended-length \\?\ prefix MUST still succeed even when PEB bit 7 == 0 */
        WCHAR ext_w[1040];
        swprintf(ext_w, 1040, L"\\\\?\\%s", file_w);
        DWORD nl_ext = GetLongPathNameW(ext_w, out_long, 1024);
        CHECK(nl_ext > 0 && nl_ext < 1024, "GetLongPathNameW(\\\\?\\...) must succeed with PEB bit 7=0 (nl=%lu)", (unsigned long)nl_ext);

        /* Restore bit 7 and verify GetLongPathNameW works again */
        *bf = orig_bf;
        if (pLongPaths) CHECK(pLongPaths() == TRUE, "RtlAreLongPathsEnabled restored");
        DWORD nl_back = GetLongPathNameW(file_w, out_long, 1024);
        CHECK(nl_back > 0 && nl_back < 1024, "GetLongPathNameW after restoring PEB bit 7");
    }

    /* Cleanup */
    DeleteFileW(file_w);
    for (int i = ndirs - 1; i >= 0; i--) RemoveDirectoryW(dirs[i]);
}

/* ======================== HPP-6 ======================== */
static void test_hpp6(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    if (!tn || tn >= MAX_PATH) return;

    WCHAR d1[MAX_PATH], d2[MAX_PATH], f1[MAX_PATH], f2[MAX_PATH];
    swprintf(d1, MAX_PATH, L"%shpp6_a_%lu", tmp, (unsigned long)GetCurrentProcessId());
    swprintf(d2, MAX_PATH, L"%shpp6_b_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(d1, NULL);
    CreateDirectoryW(d2, NULL);
    swprintf(f1, MAX_PATH, L"%s\\a.dat", d1);
    swprintf(f2, MAX_PATH, L"%s\\b.dat", d2);

    HANDLE h1 = CreateFileW(f1, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(f2, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "create hpp6 files");
    if (h1 != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(h1, "abc", 3, &w, NULL); CloseHandle(h1); }
    if (h2 != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(h2, "defg", 4, &w, NULL); CloseHandle(h2); }

    /* Set DOS HIDDEN attribute on f1 on local FS (C:) */
    CHECK(SetFileAttributesW(f1, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_ARCHIVE), "SetFileAttributesW(HIDDEN)");

    /* Review finding 2 & 3 (HPP-6):
     * - Finding 3: cross-mount symlink (C: -> Z:\dev\shm) queried via NtQueryAttributesFile must not poison C:'s st_dev.
     * - Finding 2: 0-byte user.DOSATTRIB xattr queried right after a tmpfs EOPNOTSUPP must not inherit stale errno and poison C:'s st_dev. */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtQueryAttributesFile_fn pQaf = (NtQueryAttributesFile_fn)(void *)GetProcAddress(nt, "NtQueryAttributesFile");
    NtQueryFullAttributesFile_fn pQfaf = (NtQueryFullAttributesFile_fn)(void *)GetProcAddress(nt, "NtQueryFullAttributesFile");
    CHECK(pQaf != NULL && pQfaf != NULL, "NtQuery[Full]AttributesFile missing");

    WCHAR lnk[MAX_PATH];
    swprintf(lnk, MAX_PATH, L"%s\\lnk_shm", d1);
    if (CreateSymbolicLinkW(lnk, L"Z:\\dev\\shm", 1 /* SYMBOLIC_LINK_FLAG_DIRECTORY */)) {
        WCHAR nt_lnk[MAX_PATH + 8];
        swprintf(nt_lnk, MAX_PATH + 8, L"\\??\\%s", lnk);
        USTR_ ul = { (USHORT)(wcslen(nt_lnk) * 2), (USHORT)((wcslen(nt_lnk) + 1) * 2), nt_lnk };
        OA_ oal = { sizeof(OA_), NULL, &ul, 0x40, NULL, NULL };
        FBASIC_ fbl = {0};
        if (pQaf) CHECK(pQaf(&oal, &fbl) == 0 && (fbl.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT),
                        "cross-mount symlink NtQueryAttributesFile (attrs=0x%lx)", (unsigned long)fbl.FileAttributes);
    }

    /* Trigger guaranteed EOPNOTSUPP in host errno via procfs (Z:\proc\version lacks user xattrs on all Linux kernels),
     * then immediately query a 0-byte user.DOSATTRIB file on C: — must NOT inherit stale errno and poison C:'s st_dev! */
    DWORD ap = GetFileAttributesW(L"Z:\\proc\\version");
    CHECK(ap != INVALID_FILE_ATTRIBUTES, "GetFileAttributesW(Z:\\proc\\version)");
    WCHAR empty_xa[MAX_PATH] = {0};
    if (GetEnvironmentVariableW(L"H7_EMPTY_XATTR_WIN", empty_xa, MAX_PATH) > 0) {
        DWORD ae = GetFileAttributesW(empty_xa);
        CHECK(ae != INVALID_FILE_ATTRIBUTES, "GetFileAttributesW on 0-byte user.DOSATTRIB file");
        DWORD ah = GetFileAttributesW(f1);
        CHECK(ah != INVALID_FILE_ATTRIBUTES && (ah & FILE_ATTRIBUTE_HIDDEN),
              "HPP-6 finding 2: stale errno from 0-byte user.DOSATTRIB poisoned local C: volume (attrs=0x%lx)", (unsigned long)ah);
    }

    /* Probe tmpfs (Z:\dev\shm) if writable */
    WCHAR shmf[MAX_PATH];
    swprintf(shmf, MAX_PATH, L"Z:\\dev\\shm\\tt_hpp6_%lu.tmp", (unsigned long)GetCurrentProcessId());
    HANDLE hshm = CreateFileW(shmf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hshm != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION fi;
        FILETIME ct, at, wt;
        for (int i = 0; i < 64; i++) {
            DWORD a = GetFileAttributesW(shmf);
            CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY), "tmpfs GetFileAttributesW iter %d", i);
            WIN32_FILE_ATTRIBUTE_DATA fad;
            CHECK(GetFileAttributesExW(shmf, GetFileExInfoStandard, &fad), "tmpfs GetFileAttributesExW iter %d", i);
            CHECK(GetFileInformationByHandle(hshm, &fi), "tmpfs GetFileInformationByHandle iter %d", i);
            CHECK(GetFileTime(hshm, &ct, &at, &wt), "tmpfs GetFileTime iter %d", i);
        }
        CloseHandle(hshm);
        CHECK(DeleteFileW(shmf), "DeleteFileW tmpfs");
    }

    /* Now alternate queries between d1 and d2 via NtQueryAttributesFile, NtQueryFullAttributesFile,
     * GetFileAttributesW, GetFileAttributesExW, GetFileInformationByHandle — verifies:
     * 1) Local FS xattrs (HIDDEN on f1) were NOT disabled by probing tmpfs or 0-byte xattr or cross-mount symlink!
     * 2) Directory alternation returns accurate attributes and sizes! */

    WCHAR nt1[MAX_PATH + 8], nt2[MAX_PATH + 8];
    swprintf(nt1, MAX_PATH + 8, L"\\??\\%s", f1);
    swprintf(nt2, MAX_PATH + 8, L"\\??\\%s", f2);
    USTR_ u1 = { (USHORT)(wcslen(nt1) * 2), (USHORT)((wcslen(nt1) + 1) * 2), nt1 };
    USTR_ u2 = { (USHORT)(wcslen(nt2) * 2), (USHORT)((wcslen(nt2) + 1) * 2), nt2 };
    OA_ oa1 = { sizeof(OA_), NULL, &u1, 0x40, NULL, NULL };
    OA_ oa2 = { sizeof(OA_), NULL, &u2, 0x40, NULL, NULL };

    for (int i = 0; i < 64; i++) {
        DWORD a1 = GetFileAttributesW(f1);
        DWORD a2 = GetFileAttributesW(f2);
        CHECK(a1 != INVALID_FILE_ATTRIBUTES && (a1 & FILE_ATTRIBUTE_HIDDEN), "f1 lost HIDDEN at iter %d (0x%lx)", i, (unsigned long)a1);
        CHECK(a2 != INVALID_FILE_ATTRIBUTES && !(a2 & FILE_ATTRIBUTE_HIDDEN), "f2 unexpected HIDDEN at iter %d (0x%lx)", i, (unsigned long)a2);
        if (pQaf) {
            FBASIC_ fb1 = {0}, fb2 = {0};
            CHECK(pQaf(&oa1, &fb1) == 0 && (fb1.FileAttributes & FILE_ATTRIBUTE_HIDDEN), "NtQueryAttributesFile f1 iter %d", i);
            CHECK(pQaf(&oa2, &fb2) == 0 && !(fb2.FileAttributes & FILE_ATTRIBUTE_HIDDEN), "NtQueryAttributesFile f2 iter %d", i);
        }
        if (pQfaf) {
            FNETOPEN_ fn1 = {0}, fn2 = {0};
            CHECK(pQfaf(&oa1, &fn1) == 0 && fn1.EndOfFile.QuadPart == 3 && (fn1.FileAttributes & FILE_ATTRIBUTE_HIDDEN), "NtQueryFullAttributesFile f1");
            CHECK(pQfaf(&oa2, &fn2) == 0 && fn2.EndOfFile.QuadPart == 4, "NtQueryFullAttributesFile f2");
        }
    }

    /* Read-only delete refusal still works */
    CHECK(SetFileAttributesW(f1, FILE_ATTRIBUTE_READONLY), "SetFileAttributesW(READONLY)");
    CHECK(!DeleteFileW(f1) && GetLastError() == ERROR_ACCESS_DENIED, "DeleteFileW on READONLY must fail");
    CHECK(SetFileAttributesW(f1, FILE_ATTRIBUTE_NORMAL), "clear READONLY");
    RemoveDirectoryW(lnk);
    CHECK(DeleteFileW(f1), "DeleteFileW f1");
    CHECK(DeleteFileW(f2), "DeleteFileW f2");
    RemoveDirectoryW(d1);
    RemoveDirectoryW(d2);
}

/* ======================== LPF-6 ======================== */
typedef struct {
    WCHAR path[MAX_PATH];
    int iters;
    int err;
} lpf6_worker_arg;

static DWORD WINAPI lpf6_distinct_worker(LPVOID p)
{
    lpf6_worker_arg *a = (lpf6_worker_arg *)p;
    HANDLE h = CreateFileW(a->path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { a->err = 1; return 1; }
    BYTE buf[64] = {0};
    DWORD n = 0;
    WriteFile(h, buf, sizeof buf, &n, NULL);
    for (int i = 0; i < a->iters; i++) {
        DWORD off = (DWORD)((i & 7) * 8);
        if (!LockFile(h, off, 0, 8, 0)) { a->err = 2; break; }
        OVERLAPPED ov = {0};
        ov.Offset = off;
        if (!WriteFile(h, "1234", 4, &n, &ov) || n != 4) { a->err = 3; break; }
        if (!UnlockFile(h, off, 0, 8, 0)) { a->err = 4; break; }
    }
    CloseHandle(h);
    DeleteFileW(a->path);
    return 0;
}

typedef struct {
    HANDLE h;
    HANDLE ready;
    int ok;
} lpf6_blocker_arg;

static DWORD WINAPI lpf6_blocking_lock_thread(LPVOID p)
{
    lpf6_blocker_arg *a = (lpf6_blocker_arg *)p;
    OVERLAPPED ov = {0};
    ov.Offset = 0;
    SetEvent(a->ready);
    a->ok = LockFileEx(a->h, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &ov) ? 1 : 0;
    if (a->ok) UnlockFileEx(a->h, 0, 16, 0, &ov);
    return 0;
}

typedef struct {
    WCHAR path[MAX_PATH];
    volatile LONG stop;
    int err;
} lpf6_close_relock_arg;

static DWORD WINAPI lpf6_close_relock_worker(LPVOID p)
{
    lpf6_close_relock_arg *a = (lpf6_close_relock_arg *)p;
    for (int i = 0; i < 150 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        HANDLE h = CreateFileW(a->path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) { a->err = 1; break; }
        if (LockFile(h, 0, 0, 32, 0)) {
            /* Intentionally close WITHOUT explicit UnlockFile half the time to stress tt_flocks_release */
            if (i & 1) UnlockFile(h, 0, 0, 32, 0);
        }
        CloseHandle(h);
    }
    return 0;
}

typedef struct {
    volatile HANDLE h;
    HANDLE go_ev;
    HANDLE done_ev;
    volatile LONG stop;
} lpf6_ov_close_arg;

static DWORD WINAPI lpf6_ov_closer_thread(LPVOID p)
{
    lpf6_ov_close_arg *a = (lpf6_ov_close_arg *)p;
    while (WaitForSingleObject(a->go_ev, 5000) == WAIT_OBJECT_0) {
        if (InterlockedCompareExchange(&a->stop, 0, 0)) break;
        HANDLE h = a->h;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        SetEvent(a->done_ev);
    }
    return 0;
}

static void test_lpf6(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    if (!tn || tn >= MAX_PATH) return;

    /* 1) 4 threads locking/writing/unlocking 4 unrelated files concurrently */
    lpf6_worker_arg args[4];
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        swprintf(args[i].path, MAX_PATH, L"%slpf6_f%d_%lu.dat", tmp, i, (unsigned long)GetCurrentProcessId());
        args[i].iters = 1000;
        args[i].err = 0;
        ths[i] = CreateThread(NULL, 0, lpf6_distinct_worker, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread lpf6 worker %d", i);
    }
    CHECK(WaitForMultipleObjects(4, ths, TRUE, 5000) == WAIT_OBJECT_0, "lpf6 workers timed out");
    for (int i = 0; i < 4; i++) {
        CHECK(args[i].err == 0, "lpf6 worker %d err=%d", i, args[i].err);
        CloseHandle(ths[i]);
    }

    /* 2) Same-file multi-handle: >20 overlapping shared locks (kapply SBO overflow -> vector fallback),
     *    mandatory I/O lock enforcement, blocking LockFileEx wakeup, and overlapped CancelIoEx */
    WCHAR shared_p[MAX_PATH];
    swprintf(shared_p, MAX_PATH, L"%slpf6_shared_%lu.dat", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE ha = CreateFileW(shared_p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hb = CreateFileW(shared_p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hc = CreateFileW(shared_p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE, "open shared handles");
    if (ha != INVALID_HANDLE_VALUE && hb != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
        BYTE data[128];
        memset(data, 0x5A, sizeof data);
        DWORD n = 0;
        WriteFile(ha, data, sizeof data, &n, NULL);

        /* Stack 24 overlapping shared locks -> >16 kapply events (exercises heap fallback cleanly) */
        for (DWORD i = 0; i < 24; i++) {
            OVERLAPPED ov = {0};
            ov.Offset = i * 2;
            CHECK(LockFileEx(ha, LOCKFILE_FAIL_IMMEDIATELY, 0, 32, 0, &ov), "shared lock %lu", (unsigned long)i);
        }
        /* Exclusive lock on hb over [10, 26) must fail immediately */
        CHECK(!LockFile(hb, 10, 0, 16, 0) && GetLastError() == ERROR_LOCK_VIOLATION, "excl vs 24 shared must fail");
        /* WriteFile on hb over [10, 14) must fail with ERROR_LOCK_VIOLATION */
        SetFilePointer(hb, 10, NULL, FILE_BEGIN);
        CHECK(!WriteFile(hb, "ABCD", 4, &n, NULL) && GetLastError() == ERROR_LOCK_VIOLATION, "WriteFile vs shared lock");
        /* ReadFile on hb over [10, 14) must succeed */
        BYTE rbuf[4] = {0};
        SetFilePointer(hb, 10, NULL, FILE_BEGIN);
        CHECK(ReadFile(hb, rbuf, 4, &n, NULL) && n == 4 && rbuf[0] == 0x5A, "ReadFile vs shared lock");

        /* Unlock all 24 shared locks */
        for (DWORD i = 0; i < 24; i++) {
            OVERLAPPED ov = {0};
            ov.Offset = i * 2;
            CHECK(UnlockFileEx(ha, 0, 32, 0, &ov), "unlock shared %lu", (unsigned long)i);
        }

        /* Exclusive lock on ha, blocking LockFileEx on hb wakes when ha unlocks */
        CHECK(LockFile(ha, 0, 0, 16, 0), "excl lock ha");
        lpf6_blocker_arg ba = { hb, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
        HANDLE bt = CreateThread(NULL, 0, lpf6_blocking_lock_thread, &ba, 0, NULL);
        CHECK(bt != NULL && ba.ready != NULL, "create blocker");
        WaitForSingleObject(ba.ready, 2000);
        Sleep(20);
        CHECK(UnlockFile(ha, 0, 0, 16, 0), "unlock ha");
        CHECK(WaitForSingleObject(bt, 3000) == WAIT_OBJECT_0 && ba.ok == 1, "blocking LockFileEx did not wake (ok=%d)", ba.ok);
        CloseHandle(bt);
        CloseHandle(ba.ready);

        /* Pending overlapped LockFileEx on hc + CancelIoEx */
        CHECK(LockFile(ha, 0, 0, 16, 0), "excl lock ha for cancel");
        OVERLAPPED cov = {0};
        cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(!LockFileEx(hc, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &cov) && GetLastError() == ERROR_IO_PENDING,
              "overlapped LockFileEx should pend");
        CHECK(CancelIoEx(hc, &cov), "CancelIoEx on pending LockFileEx");
        DWORD xfer = 0;
        CHECK(!GetOverlappedResult(hc, &cov, &xfer, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED,
              "cancelled LockFileEx should abort");
        CloseHandle(cov.hEvent);
        CHECK(UnlockFile(ha, 0, 0, 16, 0), "unlock ha after cancel");
    }
    if (ha != INVALID_HANDLE_VALUE) CloseHandle(ha);
    if (hb != INVALID_HANDLE_VALUE) CloseHandle(hb);
    if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);

    /* 3) Review finding 1 (LPF-6): Overlapped LockFileEx vs concurrent last CloseHandle drain race.
     *    After BOTH LockFileEx and CloseHandle return, no detached lock_waiter may remain live to write freed OVERLAPPED. */
    {
        HANDLE hhold = CreateFileW(shared_p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hhold != INVALID_HANDLE_VALUE && LockFile(hhold, 0, 0, 16, 0), "lock hhold for ov-close race");
        lpf6_ov_close_arg oca = { INVALID_HANDLE_VALUE, CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL), 0 };
        HANDLE cth = CreateThread(NULL, 0, lpf6_ov_closer_thread, &oca, 0, NULL);
        CHECK(cth != NULL && oca.go_ev && oca.done_ev, "create ov-closer thread");
        if (hhold != INVALID_HANDLE_VALUE && cth && oca.go_ev && oca.done_ev) {
            for (int i = 0; i < 150; i++) {
                HANDLE hov = CreateFileW(shared_p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                         NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
                if (hov == INVALID_HANDLE_VALUE) { CHECK(0, "open hov iter %d", i); break; }
                OVERLAPPED *ovp = (OVERLAPPED *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (!ovp) { CloseHandle(hov); CHECK(0, "VirtualAlloc ovp"); break; }
                memset(ovp, 0, sizeof *ovp);
                ovp->hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
                oca.h = hov;
                SetEvent(oca.go_ev);
                BOOL ok = LockFileEx(hov, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, ovp);
                DWORD gle = ok ? 0 : GetLastError();
                CHECK(WaitForSingleObject(oca.done_ev, 3000) == WAIT_OBJECT_0, "ov-closer timed out iter %d", i);
                /* Both LockFileEx and CloseHandle have returned: ovp->Internal MUST NOT remain STATUS_PENDING (0x103),
                 * and releasing ovp immediately must never race a detached lock_waiter. */
                CHECK(!ok, "LockFileEx unexpectedly succeeded while hhold held lock iter %d", i);
                if (gle == ERROR_IO_PENDING) {
                    CHECK((DWORD)ovp->Internal != 0x103u, "LPF-6 finding 1: lock_waiter escaped CloseHandle drain (Internal=0x%lx) iter %d",
                          (unsigned long)ovp->Internal, i);
                }
                CloseHandle(ovp->hEvent);
                VirtualFree(ovp, 0, MEM_RELEASE);
            }
            InterlockedExchange(&oca.stop, 1);
            SetEvent(oca.go_ev);
            WaitForSingleObject(cth, 3000);
        }
        if (cth) CloseHandle(cth);
        if (oca.go_ev) CloseHandle(oca.go_ev);
        if (oca.done_ev) CloseHandle(oca.done_ev);
        if (hhold != INVALID_HANDLE_VALUE) { UnlockFile(hhold, 0, 0, 16, 0); CloseHandle(hhold); }
    }

    /* 4) Concurrent close + re-lock race on same file (exercises tt_flocks_release Step 2/Step 3) */
    lpf6_close_relock_arg cra;
    wcscpy(cra.path, shared_p);
    cra.stop = 0;
    cra.err = 0;
    HANDLE cths[3];
    for (int i = 0; i < 3; i++) cths[i] = CreateThread(NULL, 0, lpf6_close_relock_worker, &cra, 0, NULL);
    CHECK(WaitForMultipleObjects(3, cths, TRUE, 5000) == WAIT_OBJECT_0, "close/relock race timed out");
    CHECK(cra.err == 0, "close/relock race err=%d", cra.err);
    for (int i = 0; i < 3; i++) CloseHandle(cths[i]);
    DeleteFileW(shared_p);
}

/* ======================== HPP-9 ======================== */
#ifdef _WIN64
typedef struct {
    DWORD BeginAddress;
    DWORD EndAddress;
    DWORD UnwindData;
} RF64_;

typedef struct {
    DWORD64 ImageBase;
    RF64_ *FunctionEntry;
} UHT_ENTRY_;

typedef struct {
    DWORD Count;
    BYTE LocalHint;
    BYTE GlobalHint;
    BYTE Search;
    BYTE Once;
    DWORD64 LowAddress;
    DWORD64 HighAddress;
    UHT_ENTRY_ Entry[12];
} UHT_;

typedef RF64_ *(WINAPI *RtlLookupFunctionEntry_fn)(DWORD64, DWORD64 *, UHT_ *);
typedef PVOID (WINAPI *RtlVirtualUnwind_fn)(DWORD, DWORD64, DWORD64, RF64_ *, CONTEXT *, PVOID *, DWORD64 *, PVOID);

__attribute__((noinline))
static DWORD64 hpp9_probe_target(DWORD64 x)
{
    volatile DWORD64 v = x ^ 0x123456789ABCDEF0ULL;
    return v + 1;
}

/* Verify callee preserves all 10 non-volatile XMM6..XMM15 registers bit-for-bit across an ms_abi call */
static void fill_xmm_pattern(uint64_t pat[10][2], uint64_t seed)
{
    for (int i = 0; i < 10; i++) {
        pat[i][0] = seed ^ ((uint64_t)(i + 6) * 0x9E3779B97F4A7C15ULL);
        pat[i][1] = ~seed + ((uint64_t)(i + 6) * 0xBF58476D1CE4E5B9ULL);
    }
}

__attribute__((noinline))
static PVOID call_nthdr_check_xmm(RtlImageNtHeader_fn fn, PVOID mod, int *xmm_ok)
{
    __attribute__((aligned(16))) uint64_t before[10][2], after[10][2];
    fill_xmm_pattern(before, 0xCAFEBABE11223344ULL);
    __asm__ volatile(
        "movdqa 0(%0),  %%xmm6\n\t"
        "movdqa 16(%0), %%xmm7\n\t"
        "movdqa 32(%0), %%xmm8\n\t"
        "movdqa 48(%0), %%xmm9\n\t"
        "movdqa 64(%0), %%xmm10\n\t"
        "movdqa 80(%0), %%xmm11\n\t"
        "movdqa 96(%0), %%xmm12\n\t"
        "movdqa 112(%0), %%xmm13\n\t"
        "movdqa 128(%0), %%xmm14\n\t"
        "movdqa 144(%0), %%xmm15\n\t"
        : : "r"(before) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory");
    PVOID r = fn(mod);
    __asm__ volatile(
        "movdqa %%xmm6,  0(%0)\n\t"
        "movdqa %%xmm7,  16(%0)\n\t"
        "movdqa %%xmm8,  32(%0)\n\t"
        "movdqa %%xmm9,  48(%0)\n\t"
        "movdqa %%xmm10, 64(%0)\n\t"
        "movdqa %%xmm11, 80(%0)\n\t"
        "movdqa %%xmm12, 96(%0)\n\t"
        "movdqa %%xmm13, 112(%0)\n\t"
        "movdqa %%xmm14, 128(%0)\n\t"
        "movdqa %%xmm15, 144(%0)\n\t"
        : : "r"(after) : "memory");
    *xmm_ok = (memcmp(before, after, sizeof before) == 0);
    return r;
}

__attribute__((noinline))
static RF64_ *call_lookup_check_xmm(RtlLookupFunctionEntry_fn fn, DWORD64 pc, DWORD64 *base, UHT_ *ht, int *xmm_ok)
{
    __attribute__((aligned(16))) uint64_t before[10][2], after[10][2];
    fill_xmm_pattern(before, 0xDEADBEEF55667788ULL);
    __asm__ volatile(
        "movdqa 0(%0),  %%xmm6\n\t"
        "movdqa 16(%0), %%xmm7\n\t"
        "movdqa 32(%0), %%xmm8\n\t"
        "movdqa 48(%0), %%xmm9\n\t"
        "movdqa 64(%0), %%xmm10\n\t"
        "movdqa 80(%0), %%xmm11\n\t"
        "movdqa 96(%0), %%xmm12\n\t"
        "movdqa 112(%0), %%xmm13\n\t"
        "movdqa 128(%0), %%xmm14\n\t"
        "movdqa 144(%0), %%xmm15\n\t"
        : : "r"(before) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory");
    RF64_ *r = fn(pc, base, ht);
    __asm__ volatile(
        "movdqa %%xmm6,  0(%0)\n\t"
        "movdqa %%xmm7,  16(%0)\n\t"
        "movdqa %%xmm8,  32(%0)\n\t"
        "movdqa %%xmm9,  48(%0)\n\t"
        "movdqa %%xmm10, 64(%0)\n\t"
        "movdqa %%xmm11, 80(%0)\n\t"
        "movdqa %%xmm12, 96(%0)\n\t"
        "movdqa %%xmm13, 112(%0)\n\t"
        "movdqa %%xmm14, 128(%0)\n\t"
        "movdqa %%xmm15, 144(%0)\n\t"
        : : "r"(after) : "memory");
    *xmm_ok = (memcmp(before, after, sizeof before) == 0);
    return r;
}

__attribute__((noinline))
static PVOID call_unwind_check_xmm(RtlVirtualUnwind_fn fn, DWORD type, DWORD64 base, DWORD64 pc, RF64_ *fe, CONTEXT *ctx, PVOID *hdata, DWORD64 *est, int *xmm_ok)
{
    __attribute__((aligned(16))) uint64_t before[10][2], after[10][2];
    fill_xmm_pattern(before, 0x0123456789ABCDEFULL);
    __asm__ volatile(
        "movdqa 0(%0),  %%xmm6\n\t"
        "movdqa 16(%0), %%xmm7\n\t"
        "movdqa 32(%0), %%xmm8\n\t"
        "movdqa 48(%0), %%xmm9\n\t"
        "movdqa 64(%0), %%xmm10\n\t"
        "movdqa 80(%0), %%xmm11\n\t"
        "movdqa 96(%0), %%xmm12\n\t"
        "movdqa 112(%0), %%xmm13\n\t"
        "movdqa 128(%0), %%xmm14\n\t"
        "movdqa 144(%0), %%xmm15\n\t"
        : : "r"(before) : "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15","memory");
    PVOID r = fn(type, base, pc, fe, ctx, hdata, est, NULL);
    __asm__ volatile(
        "movdqa %%xmm6,  0(%0)\n\t"
        "movdqa %%xmm7,  16(%0)\n\t"
        "movdqa %%xmm8,  32(%0)\n\t"
        "movdqa %%xmm9,  48(%0)\n\t"
        "movdqa %%xmm10, 64(%0)\n\t"
        "movdqa %%xmm11, 80(%0)\n\t"
        "movdqa %%xmm12, 96(%0)\n\t"
        "movdqa %%xmm13, 112(%0)\n\t"
        "movdqa %%xmm14, 128(%0)\n\t"
        "movdqa %%xmm15, 144(%0)\n\t"
        : : "r"(after) : "memory");
    *xmm_ok = (memcmp(before, after, sizeof before) == 0);
    return r;
}
#endif

static void test_hpp9(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE self = GetModuleHandleW(NULL);
    RtlImageNtHeader_fn pNtHdr = (RtlImageNtHeader_fn)(void *)GetProcAddress(nt, "RtlImageNtHeader");
    RtlImageNtHeaderEx_fn pNtHdrEx = (RtlImageNtHeaderEx_fn)(void *)GetProcAddress(nt, "RtlImageNtHeaderEx");
    CHECK(pNtHdr != NULL && pNtHdrEx != NULL, "RtlImageNtHeader(Ex) missing");
    if (pNtHdr && pNtHdrEx) {
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)self;
        PVOID expected = (BYTE *)self + dos->e_lfanew;
        PVOID got = pNtHdr(self);
        CHECK(got == expected, "RtlImageNtHeader mismatch (%p vs %p)", got, expected);
        CHECK(pNtHdr(NULL) == NULL, "RtlImageNtHeader(NULL)");
        CHECK(pNtHdr((PVOID)(ULONG_PTR)0x1000) == NULL, "RtlImageNtHeader(unmapped)");

        PVOID out = NULL;
        CHECK(pNtHdrEx(1 /* NO_RANGE_CHECK */, self, 0, &out) == 0 && out == expected, "RtlImageNtHeaderEx(NO_RANGE_CHECK)");
        out = NULL;
        CHECK(pNtHdrEx(0, self, 0x10000, &out) == 0 && out == expected, "RtlImageNtHeaderEx(range_check)");
        out = (PVOID)(ULONG_PTR)1;
        CHECK(pNtHdrEx(0, self, 4, &out) == (NTSTATUS_)0xC000007B && out == NULL, "RtlImageNtHeaderEx(small size)");
        CHECK(pNtHdrEx(2, self, 0, &out) == (NTSTATUS_)0xC000000D, "RtlImageNtHeaderEx(bad flags)");
        CHECK(pNtHdrEx(1, self, 0, NULL) == (NTSTATUS_)0xC000000D, "RtlImageNtHeaderEx(NULL out)");
    }

#ifdef _WIN64
    if (pNtHdr) {
        int xmm_ok = 0;
        PVOID got = call_nthdr_check_xmm(pNtHdr, self, &xmm_ok);
        CHECK(got != NULL && xmm_ok, "RtlImageNtHeader XMM6-15 preservation");
    }

    RtlLookupFunctionEntry_fn pLookup = (RtlLookupFunctionEntry_fn)(void *)GetProcAddress(nt, "RtlLookupFunctionEntry");
    RtlVirtualUnwind_fn pUnwind = (RtlVirtualUnwind_fn)(void *)GetProcAddress(nt, "RtlVirtualUnwind");
    CHECK(pLookup != NULL && pUnwind != NULL, "RtlLookupFunctionEntry/RtlVirtualUnwind missing");
    if (pLookup && pUnwind) {
        DWORD64 pc = (DWORD64)(uintptr_t)&hpp9_probe_target + 4;
        UHT_ ht;
        memset(&ht, 0, sizeof ht);
        ht.Search = 1; /* UNWIND_HISTORY_TABLE_LOCAL */

        DWORD64 base1 = 0, base2 = 0;
        int xmm_ok1 = 0, xmm_ok2 = 0;
        /* Cold lookup populates ht */
        RF64_ *fe1 = call_lookup_check_xmm(pLookup, pc, &base1, &ht, &xmm_ok1);
        CHECK(fe1 != NULL && base1 == (DWORD64)(uintptr_t)self && ht.Count == 1,
              "RtlLookupFunctionEntry cold miss (fe=%p base=%llx cnt=%lu)", (void *)fe1, (unsigned long long)base1, (unsigned long)ht.Count);
        CHECK(xmm_ok1, "RtlLookupFunctionEntry cold XMM6-15 preservation");

        /* Warm lookup hits UNWIND_HISTORY_TABLE fast path */
        RF64_ *fe2 = call_lookup_check_xmm(pLookup, pc, &base2, &ht, &xmm_ok2);
        CHECK(fe2 == fe1 && base2 == base1, "RtlLookupFunctionEntry history hit mismatch");
        CHECK(xmm_ok2, "RtlLookupFunctionEntry history hit XMM6-15 preservation");

        /* Unwind a live captured frame via RtlVirtualUnwind + verify XMM6-15 preservation */
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        RtlCaptureContext(&ctx);
        DWORD64 ubase = 0, est = 0;
        PVOID hdata = NULL;
        RF64_ *ufe = pLookup(ctx.Rip, &ubase, &ht);
        CHECK(ufe != NULL && ubase == (DWORD64)(uintptr_t)self, "RtlLookupFunctionEntry(captured Rip)");
        if (ufe) {
            int xmm_u = 0;
            DWORD64 old_rsp = ctx.Rsp;
            call_unwind_check_xmm(pUnwind, 0, ubase, ctx.Rip, ufe, &ctx, &hdata, &est, &xmm_u);
            CHECK(xmm_u, "RtlVirtualUnwind(fe) XMM6-15 preservation");
            CHECK(ctx.Rsp > old_rsp && ctx.Rip != 0, "RtlVirtualUnwind(fe) advanced frame (rsp %llx -> %llx rip=%llx)",
                  (unsigned long long)old_rsp, (unsigned long long)ctx.Rsp, (unsigned long long)ctx.Rip);
        }

        /* Leaf unwind (fe == NULL) + verify XMM6-15 preservation */
        DWORD64 fake_stack[4] = { 0x1122334455667788ULL, 0, 0, 0 };
        CONTEXT leaf_ctx;
        memset(&leaf_ctx, 0, sizeof leaf_ctx);
        leaf_ctx.Rsp = (DWORD64)(uintptr_t)fake_stack;
        int xmm_l = 0;
        call_unwind_check_xmm(pUnwind, 0, 0, 0, NULL, &leaf_ctx, &hdata, &est, &xmm_l);
        CHECK(xmm_l, "RtlVirtualUnwind(NULL) XMM6-15 preservation");
        CHECK(leaf_ctx.Rip == 0x1122334455667788ULL && leaf_ctx.Rsp == (DWORD64)(uintptr_t)(fake_stack + 1),
              "RtlVirtualUnwind(NULL) leaf unwind result");
    }
    /* Keep hpp9_probe_target referenced */
    CHECK(hpp9_probe_target(1) != 0, "probe target");
#endif
}

/* ======================== LPF-5 ======================== */
static int write_stub_dll(const WCHAR *path, int nstubs)
{
    /* Minimal valid PE DLL with 1 section (.rdata at RVA 0x1000, raw 0x200, size 0x3000)
     * importing nstubs nonexistent symbols from kernel32.dll -> triggers stub_build nstubs times. */
    const DWORD hdr_sz = 0x200;
    const DWORD sec_raw = 0x3000;
    const DWORD total = hdr_sz + sec_raw;
    BYTE *img = (BYTE *)calloc(1, total);
    if (!img) return 0;

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x40);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_32BIT_MACHINE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000U;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x4000;
    nt->OptionalHeader.SizeOfHeaders = hdr_sz;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = 2 * sizeof(IMAGE_IMPORT_DESCRIPTOR);

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".rdata", 6);
    sec->Misc.VirtualSize = sec_raw;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = sec_raw;
    sec->PointerToRawData = hdr_sz;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    BYTE *s = img + hdr_sz; /* RVA 0x1000 */
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR *)s;
    imp[0].OriginalFirstThunk = 0x1100;
    imp[0].Name = 0x1080;
    imp[0].FirstThunk = 0x1800;
    strcpy((char *)(s + 0x080), "kernel32.dll");

    ULONG_PTR *ilt = (ULONG_PTR *)(s + 0x100);
    ULONG_PTR *iat = (ULONG_PTR *)(s + 0x800);
    for (int i = 0; i < nstubs; i++) {
        DWORD off = 0x1000u + (DWORD)i * 20u;
        ilt[i] = 0x1000u + off;
        iat[i] = 0x1000u + off;
        s[off] = 0; s[off + 1] = 0;
        snprintf((char *)(s + off + 2), 18, "TtH7Stub_%03d", i);
    }

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    int ok = 0;
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        ok = WriteFile(h, img, total, &w, NULL) && w == total;
        CloseHandle(h);
    }
    free(img);
    return ok;
}

typedef struct {
    volatile LONG stop;
    int lookups;
} lpf5_reader_arg;

static DWORD WINAPI lpf5_mod_reader(LPVOID p)
{
    lpf5_reader_arg *a = (lpf5_reader_arg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        if (GetModuleHandleW(L"kernel32.dll")) a->lookups++;
    }
    return 0;
}

static void test_lpf5(void)
{
    WCHAR tmp[MAX_PATH], dll_p[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    if (!tn || tn >= MAX_PATH) return;

    const int NSTUBS = 150; /* 150 * 32B = 4800B -> crosses 4 KiB page boundary in 64 KiB memfd pool */
    swprintf(dll_p, MAX_PATH, L"%sh7_stubs_%lu.dll", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(write_stub_dll(dll_p, NSTUBS), "write synthetic stub DLL");

    lpf5_reader_arg ra = { 0, 0 };
    HANDLE rt = CreateThread(NULL, 0, lpf5_mod_reader, &ra, 0, NULL);

    HMODULE m = LoadLibraryW(dll_p);
    InterlockedExchange(&ra.stop, 1);
    if (rt) { WaitForSingleObject(rt, 2000); CloseHandle(rt); }
    CHECK(m != NULL, "LoadLibraryW synthetic stub DLL");
    if (!m) { DeleteFileW(dll_p); return; }

    ULONG_PTR *iat = (ULONG_PTR *)((BYTE *)m + 0x1800);
    for (int i = 0; i < NSTUBS; i++) {
        CHECK(iat[i] != 0, "stub IAT[%d] is NULL", i);
    }
    CHECK(iat[0] != iat[NSTUBS - 1], "stub addresses should be distinct");

    /* Verify /proc/self/maps: stubs sit in r-x mapping, and ZERO titania-stubs mappings are writable (review 141 L4) */
    FILE *mf = fopen("Z:\\proc\\self\\maps", "r");
    CHECK(mf != NULL, "open Z:\\proc\\self\\maps");
    int found_first = 0, found_last = 0, wx = 0;
    if (mf) {
        char line[512];
        while (fgets(line, sizeof line, mf)) {
            unsigned long long lo, hi;
            char perms[8];
            if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) != 3) continue;
            if (strstr(line, "titania-stubs") && perms[1] == 'w') wx++;
            if ((unsigned long long)iat[0] >= lo && (unsigned long long)iat[0] < hi) {
                found_first = 1;
                CHECK(perms[0] == 'r' && perms[1] != 'w' && perms[2] == 'x', "first stub perms=%s", perms);
            }
            if ((unsigned long long)iat[NSTUBS - 1] >= lo && (unsigned long long)iat[NSTUBS - 1] < hi) {
                found_last = 1;
                CHECK(perms[0] == 'r' && perms[1] != 'w' && perms[2] == 'x', "last stub perms=%s", perms);
            }
        }
        fclose(mf);
    }
    CHECK(found_first && found_last, "stubs not found in /proc/self/maps (%d, %d)", found_first, found_last);
    CHECK(wx == 0, "LPF-5: found %d writable titania-stubs mapping(s)!", wx);

    /* Invoke stubs before and after the 4 KiB page boundary (proves pwrite into memfd is immediately executable) */
    typedef DWORD (WINAPI *stub0_fn)(void);
    SetLastError(0);
    DWORD r0 = ((stub0_fn)iat[0])();
    CHECK(r0 == 0 && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "stub[0] call (r=%lu gle=%lu)", (unsigned long)r0, (unsigned long)GetLastError());
    SetLastError(0);
    DWORD r1 = ((stub0_fn)iat[127])();
    CHECK(r1 == 0 && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "stub[127] call (r=%lu gle=%lu)", (unsigned long)r1, (unsigned long)GetLastError());
    SetLastError(0);
    DWORD r2 = ((stub0_fn)iat[NSTUBS - 1])();
    CHECK(r2 == 0 && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED, "stub[149] call (r=%lu gle=%lu)", (unsigned long)r2, (unsigned long)GetLastError());

    FreeLibrary(m);
    DeleteFileW(dll_p);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "core";
    if (!strcmp(mode, "core")) {
        test_tmr3();
        test_h7s5();
        test_hpp6();
        test_lpf6();
        test_hpp9();
        if (!g_fail) printf("TEST_H7_CORE_P2_PERF_1440 core OK\n");
    } else if (!strcmp(mode, "lpf5")) {
        test_lpf5();
        if (!g_fail) printf("TEST_H7_CORE_P2_PERF_1440 lpf5 OK\n");
    } else if (!strcmp(mode, "all")) {
        test_tmr3();
        test_h7s5();
        test_hpp6();
        test_lpf6();
        test_hpp9();
        test_lpf5();
        if (!g_fail) printf("TEST_H7_CORE_P2_PERF_1440 all OK\n");
    } else {
        fprintf(stderr, "unknown mode: %s\n", mode);
        return 2;
    }
    return g_fail ? 1 : 0;
}
