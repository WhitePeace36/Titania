/* Wave 1425 (Hunt-5) regression tests:
 *  1. NtQueryInformationFile with deliberately unaligned (buf + 1) output buffers across info classes
 *  2. 0-XMM NTDLL hot paths: RtlCopyUnicodeString, RtlInitializeAffinityEx, RtlGetCurrentThreadPrimaryGroup,
 *     RtlGetConsoleSessionForegroundProcessId, ntdll!_errno (main + worker thread TLS isolation)
 *  3. PE with < 15 data directories (NumberOfRvaAndSizes == 10): SEC_IMAGE + NtQuerySection(SectionImageInformation)
 *     does not misread section-table bytes at offset oh+dd[14] as a bogus COR20 header
 *  4. Named pipe case-insensitive lookup (tt_ascii_tolower), PID queries (tt_self_pid), and large async write/peek/read
 *  5. WinINet InternetCrackUrlA/W file:/// %XX decoding, malformed % handling, and ASCII scheme folding
 *  6. Comctl32 MakeDragList + DestroyWindow fast/slow path and Threadpool Create/Work/Close lifecycle
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wininet.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails;
static int g_checks;

#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    union { NTSTATUS Status; void *Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_;

typedef struct {
    USHORT Count;
    USHORT Size;
    ULONG Reserved;
    ULONG_PTR Bitmap[20];
} KAFFINITY_EX_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

typedef NTSTATUS (WINAPI *pNtQueryInformationFile_t)(HANDLE, IO_STATUS_BLOCK_ *, void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryAttributesFile_t)(OBJECT_ATTRIBUTES_ *, void *);
typedef NTSTATUS (WINAPI *pNtQueryInformationByName_t)(OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *, void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pNtQuerySection_t)(HANDLE, ULONG, void *, SIZE_T, SIZE_T *);
typedef void (WINAPI *pRtlCopyUnicodeString_t)(UNICODE_STRING_ *, const UNICODE_STRING_ *);
typedef SIZE_T (WINAPI *pRtlSizeOfAffinityEx_t)(USHORT);
typedef void (WINAPI *pRtlInitializeAffinityEx_t)(KAFFINITY_EX_ *, USHORT, BOOLEAN);
typedef void (WINAPI *pRtlAddGroupAffinityEx_t)(KAFFINITY_EX_ *, USHORT, ULONG_PTR);
typedef USHORT (WINAPI *pRtlGetCurrentThreadPrimaryGroup_t)(void);
typedef ULONG (WINAPI *pRtlGetConsoleSessionForegroundProcessId_t)(void);
typedef int *(__cdecl *pNtdllErrno_t)(void);

/* 1. NtQueryInformationFile alignment parity + minimally aligned (i386 +4 on 8B classes) & NtQuery*AttributesFile/ByName at buf+1 */
static void test_nt_query_info_file_unaligned(HMODULE ntdll)
{
    pNtQueryInformationFile_t pQIF = (pNtQueryInformationFile_t)GetProcAddress(ntdll, "NtQueryInformationFile");
    pNtQueryAttributesFile_t pQAF = (pNtQueryAttributesFile_t)GetProcAddress(ntdll, "NtQueryAttributesFile");
    pNtQueryAttributesFile_t pQFAF = (pNtQueryAttributesFile_t)GetProcAddress(ntdll, "NtQueryFullAttributesFile");
    pNtQueryInformationByName_t pQBN = (pNtQueryInformationByName_t)GetProcAddress(ntdll, "NtQueryInformationByName");
    CHECK(pQIF && pQAF && pQFAF && pQBN, "ntdll file-query exports");
    if (!pQIF) return;

    WCHAR tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    wsprintfW(path, L"%shunt5_qif_%lu.dat", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW temp");
    if (h == INVALID_HANDLE_VALUE) return;

    BYTE payload[123];
    for (int i = 0; i < 123; i++) payload[i] = (BYTE)(i * 3 + 7);
    DWORD wr = 0;
    CHECK(WriteFile(h, payload, sizeof(payload), &wr, NULL) && wr == 123, "WriteFile 123 bytes");
    CHECK(SetFilePointer(h, 37, NULL, FILE_BEGIN) == 37, "SetFilePointer 37");

    const size_t A8 = sizeof(void *) == 8 ? 8 : 4;
    static const struct { ULONG cls; ULONG len; ULONG align; const char *name; } cases[] = {
        {  4, 40,  8, "FileBasicInformation" },
        {  5, 24,  8, "FileStandardInformation" },
        {  6, 8,   8, "FileInternalInformation" },
        {  7, 4,   4, "FileEaInformation" },
        {  8, 4,   4, "FileAccessInformation" },
        {  9, 512, 4, "FileNameInformation" },
        { 14, 8,   8, "FilePositionInformation" },
        { 16, 4,   4, "FileModeInformation" },
        { 17, 4,   4, "FileAlignmentInformation" },
        { 18, 600, 8, "FileAllInformation" },
        { 22, 64,  8, "FileStreamInformation" },
        { 28, 16,  8, "FileCompressionInformation" },
        { 34, 56,  8, "FileNetworkOpenInformation" },
        { 35, 8,   4, "FileAttributeTagInformation" },
        { 47, (ULONG)(sizeof(ULONG_PTR) * 2), 8, "FileProcessIdsUsingFileInformation" },
        { 51, 1,   1, "FileIsRemoteDeviceInformation" },
        { 53, 2,   2, "FileNumaNodeInformation" },
        { 54, 12,  4, "FileStandardLinkInformation" },
        { 59, 24,  8, "FileIdInformation" },
        { 68, 72,  8, "FileStatInformation" },
        { 70, 96,  8, "FileStatLxInformation" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t req_align = cases[i].align == 8 ? A8 : (size_t)cases[i].align;
        /* Deliberately use the least-aligned valid offset (mod 8): e.g. +1 for 1B, +2 for 2B, +4 for 4B (including i386 8B classes!) */
        size_t min_off = (req_align < 8) ? req_align : 8;
        BYTE aligned_raw[656], min_raw[656], bad_raw[656];
        BYTE *aligned = (BYTE *)(((uintptr_t)aligned_raw + 15) & ~(uintptr_t)15);
        BYTE *minbuf = (BYTE *)(((uintptr_t)min_raw + 15) & ~(uintptr_t)15) + min_off;
        BYTE *badbuf = (BYTE *)(((uintptr_t)bad_raw + 15) & ~(uintptr_t)15) + 1;
        memset(aligned_raw, 0xCC, sizeof(aligned_raw));
        memset(min_raw, 0xA5, sizeof(min_raw));
        memset(bad_raw, 0x5A, sizeof(bad_raw));

        IO_STATUS_BLOCK_ io1 = {0}, io2 = {0}, io3 = {0};
        NTSTATUS st1 = pQIF(h, &io1, aligned, cases[i].len, cases[i].cls);
        NTSTATUS st2 = pQIF(h, &io2, minbuf, cases[i].len, cases[i].cls);
        CHECK(st1 == 0 && st2 == 0, "%s status aligned=%#lx min_off(%u)=%#lx",
              cases[i].name, (unsigned long)st1, (unsigned)min_off, (unsigned long)st2);
        CHECK(io1.Information == io2.Information && io1.Information > 0,
              "%s info %lu vs %lu", cases[i].name, (unsigned long)io1.Information, (unsigned long)io2.Information);
        CHECK(minbuf[-1] == 0xA5 && minbuf[cases[i].len] == 0xA5,
              "%s guard bytes intact", cases[i].name);
        if (st1 == 0 && st2 == 0 && io1.Information == io2.Information && io1.Information <= cases[i].len) {
            CHECK(memcmp(aligned, minbuf, (size_t)io1.Information) == 0,
                  "%s min-aligned bytes match aligned", cases[i].name);
        }
        if (req_align > 1) {
            NTSTATUS st_bad = pQIF(h, &io3, badbuf, cases[i].len, cases[i].cls);
            CHECK(st_bad == (NTSTATUS)0x80000002L /* STATUS_DATATYPE_MISALIGNMENT */,
                  "%s buf+1 misalignment st=%#lx", cases[i].name, (unsigned long)st_bad);
        }
        if (cases[i].cls == 5 && st2 == 0) {
            int64_t eof = 0;
            memcpy(&eof, minbuf + 8, 8);
            CHECK(eof == 123, "FileStandardInformation EndOfFile=%lld", (long long)eof);
        } else if (cases[i].cls == 14 && st2 == 0) {
            int64_t pos = 0;
            memcpy(&pos, minbuf, 8);
            CHECK(pos == 37, "FilePositionInformation pos=%lld", (long long)pos);
        } else if (cases[i].cls == 34 && st2 == 0) {
            int64_t eof = 0;
            memcpy(&eof, minbuf + 40, 8);
            CHECK(eof == 123, "FileNetworkOpenInformation EndOfFile=%lld", (long long)eof);
        } else if (cases[i].cls == 47 && st2 == 0) {
            ULONG cnt = 0;
            ULONG_PTR pid = 0;
            memcpy(&cnt, minbuf, 4);
            memcpy(&pid, minbuf + sizeof(ULONG_PTR), sizeof(pid));
            CHECK(cnt == 1 && pid == (ULONG_PTR)GetCurrentProcessId(),
                  "FileProcessIdsUsingFileInformation cnt=%lu pid=%lu", (unsigned long)cnt, (unsigned long)pid);
        } else if (cases[i].cls == 68 && st2 == 0) {
            int64_t eof = 0;
            memcpy(&eof, minbuf + 48, 8);
            CHECK(eof == 123, "FileStatInformation EndOfFile=%lld", (long long)eof);
        }
    }

    /* NtQueryAttributesFile / NtQueryFullAttributesFile / NtQueryInformationByName with buf+1 (1-byte unaligned) */
    WCHAR ntpath[MAX_PATH + 8];
    wsprintfW(ntpath, L"\\??\\%s", path);
    UNICODE_STRING_ us = { (USHORT)(wcslen(ntpath) * 2), (USHORT)((wcslen(ntpath) + 1) * 2), ntpath };
    OBJECT_ATTRIBUTES_ oa = { sizeof(oa), NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    if (pQAF && pQFAF && pQBN) {
        BYTE a_buf[128], u_raw[128];
        memset(a_buf, 0xCC, sizeof(a_buf));
        memset(u_raw, 0xA5, sizeof(u_raw));
        NTSTATUS s1 = pQFAF(&oa, a_buf);
        NTSTATUS s2 = pQFAF(&oa, u_raw + 1);
        CHECK(s1 == 0 && s2 == 0 && memcmp(a_buf, u_raw + 1, 56) == 0 && u_raw[0] == 0xA5 && u_raw[57] == 0xA5,
              "NtQueryFullAttributesFile buf+1 s1=%#lx s2=%#lx", (unsigned long)s1, (unsigned long)s2);
        int64_t eof = 0;
        memcpy(&eof, u_raw + 1 + 40, 8);
        CHECK(eof == 123, "NtQueryFullAttributesFile buf+1 EndOfFile=%lld", (long long)eof);

        static const struct { ULONG cls; ULONG len; const char *name; } bn_cases[] = {
            { 4, 40, "ByName Basic" },
            { 34, 56, "ByName NetworkOpen" },
            { 68, 72, "ByName Stat" },
            { 70, 96, "ByName StatLx" },
            { 71, 4, "ByName CaseSensitive" },
        };
        for (size_t i = 0; i < sizeof(bn_cases) / sizeof(bn_cases[0]); i++) {
            memset(a_buf, 0xCC, sizeof(a_buf));
            memset(u_raw, 0xA5, sizeof(u_raw));
            IO_STATUS_BLOCK_ io1 = {0}, io2 = {0};
            NTSTATUS b1 = pQBN(&oa, &io1, a_buf, bn_cases[i].len, bn_cases[i].cls);
            NTSTATUS b2 = pQBN(&oa, &io2, u_raw + 1, bn_cases[i].len, bn_cases[i].cls);
            CHECK(b1 == 0 && b2 == 0 && memcmp(a_buf, u_raw + 1, bn_cases[i].len) == 0 &&
                  u_raw[0] == 0xA5 && u_raw[1 + bn_cases[i].len] == 0xA5,
                  "%s buf+1 b1=%#lx b2=%#lx", bn_cases[i].name, (unsigned long)b1, (unsigned long)b2);
        }
    }

    CloseHandle(h);
    DeleteFileW(path);
}

/* 2. NTDLL 0-XMM hot paths */
typedef struct {
    pNtdllErrno_t fn;
    int seen_initial;
    int seen_after;
} errno_thr_ctx;

static DWORD WINAPI errno_worker(LPVOID arg)
{
    errno_thr_ctx *c = (errno_thr_ctx *)arg;
    int *ep = c->fn();
    c->seen_initial = *ep;
    *ep = 4242;
    c->seen_after = *c->fn();
    return 0;
}

static void test_ntdll_hotpaths(HMODULE ntdll)
{
    pRtlCopyUnicodeString_t pCopy = (pRtlCopyUnicodeString_t)GetProcAddress(ntdll, "RtlCopyUnicodeString");
    pRtlSizeOfAffinityEx_t pSizeAff = (pRtlSizeOfAffinityEx_t)GetProcAddress(ntdll, "RtlSizeOfAffinityEx");
    pRtlInitializeAffinityEx_t pInitAff = (pRtlInitializeAffinityEx_t)GetProcAddress(ntdll, "RtlInitializeAffinityEx");
    pRtlAddGroupAffinityEx_t pAddAff = (pRtlAddGroupAffinityEx_t)GetProcAddress(ntdll, "RtlAddGroupAffinityEx");
    pRtlGetCurrentThreadPrimaryGroup_t pGrp = (pRtlGetCurrentThreadPrimaryGroup_t)GetProcAddress(ntdll, "RtlGetCurrentThreadPrimaryGroup");
    pRtlGetConsoleSessionForegroundProcessId_t pFgPid =
        (pRtlGetConsoleSessionForegroundProcessId_t)GetProcAddress(ntdll, "RtlGetConsoleSessionForegroundProcessId");
    pNtdllErrno_t pErrno = (pNtdllErrno_t)GetProcAddress(ntdll, "_errno");

    CHECK(pCopy && pSizeAff && pInitAff && pAddAff && pGrp && pFgPid && pErrno, "ntdll exports present");
    if (!pCopy || !pSizeAff || !pInitAff || !pAddAff || !pGrp || !pFgPid || !pErrno) return;

    /* RtlCopyUnicodeString: normal, truncate, odd MaximumLength (no OOB NUL), NULL src/dst */
    WCHAR src_w[] = L"HelloTitania";
    UNICODE_STRING_ src = { (USHORT)(12 * 2), (USHORT)(13 * 2), src_w };
    WCHAR dst_w[16];
    memset(dst_w, 0x5A, sizeof(dst_w));
    UNICODE_STRING_ dst = { 0, (USHORT)(sizeof(dst_w)), dst_w };
    pCopy(&dst, &src);
    CHECK(dst.Length == 24 && memcmp(dst_w, src_w, 24) == 0 && dst_w[12] == 0, "RtlCopyUnicodeString normal");

    /* Truncate to exact fit (no room for NUL) */
    memset(dst_w, 0x5A, sizeof(dst_w));
    dst.Length = 0; dst.MaximumLength = 10; dst.Buffer = dst_w;
    pCopy(&dst, &src);
    CHECK(dst.Length == 10 && memcmp(dst_w, L"Hello", 10) == 0 && dst_w[5] == 0x5A5A,
          "RtlCopyUnicodeString exact trunc");

    /* Odd MaximumLength: must not write NUL past MaximumLength */
    BYTE odd_buf[16];
    memset(odd_buf, 0x7E, sizeof(odd_buf));
    dst.Length = 0; dst.MaximumLength = 7; dst.Buffer = (WCHAR *)odd_buf;
    UNICODE_STRING_ src6 = { 6, 8, src_w };
    pCopy(&dst, &src6);
    CHECK(dst.Length == 6 && odd_buf[6] == 0x7E && odd_buf[7] == 0x7E,
          "RtlCopyUnicodeString odd max len no OOB NUL");

    /* NULL src resets Length; NULL dst is a no-op */
    pCopy(&dst, NULL);
    CHECK(dst.Length == 0, "RtlCopyUnicodeString NULL src");
    pCopy(NULL, &src);

    /* RtlInitializeAffinityEx */
    KAFFINITY_EX_ aff;
    memset(&aff, 0xCC, sizeof(aff));
    pInitAff(&aff, 4, TRUE);
    CHECK(aff.Count == 1 && aff.Size == 4 && aff.Reserved == 0 &&
          aff.Bitmap[0] == 0 && aff.Bitmap[1] == 0 && aff.Bitmap[2] == 0 && aff.Bitmap[3] == 0,
          "RtlInitializeAffinityEx zero_init=TRUE");
    pAddAff(&aff, 2, 0x55);
    CHECK(aff.Count == 3 && aff.Bitmap[2] == 0x55, "RtlAddGroupAffinityEx group 2");

    memset(&aff, 0xDD, sizeof(aff));
    pInitAff(&aff, 4, FALSE);
    CHECK(aff.Count == 1 && aff.Size == 4 && aff.Bitmap[0] == 0 &&
          aff.Bitmap[1] == (ULONG_PTR)0xDDDDDDDDDDDDDDDDULL,
          "RtlInitializeAffinityEx zero_init=FALSE preserves Bitmap[1]");

    memset(&aff, 0xEE, sizeof(aff));
    pInitAff(&aff, 0, TRUE);
    CHECK(aff.Count == 1 && aff.Size == 1 && aff.Bitmap[0] == 0, "RtlInitializeAffinityEx max_groups=0");
    pInitAff(NULL, 4, TRUE);

    /* RtlGetCurrentThreadPrimaryGroup & RtlGetConsoleSessionForegroundProcessId */
    CHECK(pGrp() == 0, "RtlGetCurrentThreadPrimaryGroup == 0");
    CHECK(pFgPid() == GetCurrentProcessId(), "RtlGetConsoleSessionForegroundProcessId == self PID");

    /* ntdll!_errno roundtrip + thread isolation */
    int *me = pErrno();
    CHECK(me != NULL, "ntdll!_errno non-NULL");
    if (me) {
        int saved = *me;
        *me = 1337;
        CHECK(*pErrno() == 1337, "ntdll!_errno roundtrip main thread");
        errno_thr_ctx ctx = { pErrno, -1, -1 };
        HANDLE th = CreateThread(NULL, 0, errno_worker, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread errno_worker");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(ctx.seen_initial == 0 && ctx.seen_after == 4242, "worker _errno isolated (%d, %d)",
              ctx.seen_initial, ctx.seen_after);
        CHECK(*pErrno() == 1337, "main thread _errno untouched");
        *me = saved;
    }
}

/* 3. PE with < 15 data directories (NumberOfRvaAndSizes == 10) */
static void test_pe_short_data_dirs(HMODULE ntdll)
{
    pNtQuerySection_t pQS = (pNtQuerySection_t)GetProcAddress(ntdll, "NtQuerySection");
    CHECK(pQS != NULL, "NtQuerySection export");
    if (!pQS) return;

    /* Build a minimal valid PE32 image with NumberOfRvaAndSizes = 10 (opt_size = 96 + 10*8 = 176).
     * Immediately after the 10 data directories sits the .text section header, which overlaps the
     * offset where data directory 14 (COM/CLR) would have lived if NumberOfRvaAndSizes >= 15. */
    BYTE pe[0x600];
    memset(pe, 0, sizeof(pe));
    pe[0] = 'M'; pe[1] = 'Z';
    uint32_t lfanew = 0x80;
    memcpy(pe + 0x3C, &lfanew, 4);
    memcpy(pe + lfanew, "PE\0\0", 4);
    uint16_t machine = 0x014C; /* IMAGE_FILE_MACHINE_I386 */
    uint16_t nsec = 2;
    uint16_t opt_sz = 96 + 10 * 8; /* only 10 data directories! */
    uint16_t chars = 0x0102; /* EXECUTABLE_IMAGE | 32BIT_MACHINE */
    memcpy(pe + lfanew + 4, &machine, 2);
    memcpy(pe + lfanew + 6, &nsec, 2);
    memcpy(pe + lfanew + 20, &opt_sz, 2);
    memcpy(pe + lfanew + 22, &chars, 2);

    BYTE *opt = pe + lfanew + 24;
    uint16_t magic = 0x010B; /* PE32 */
    uint32_t ep = 0x1000, base_code = 0x1000, img_base = 0x00400000;
    uint32_t sec_align = 0x1000, file_align = 0x200;
    uint16_t os_maj = 6, sub_maj = 6, subsys = 3;
    uint32_t size_of_image = 0x3000, size_of_headers = 0x200;
    uint32_t num_dirs = 10;
    memcpy(opt + 0, &magic, 2);
    memcpy(opt + 4, &file_align, 4);
    memcpy(opt + 16, &ep, 4);
    memcpy(opt + 20, &base_code, 4);
    memcpy(opt + 28, &img_base, 4);
    memcpy(opt + 32, &sec_align, 4);
    memcpy(opt + 36, &file_align, 4);
    memcpy(opt + 40, &os_maj, 2);
    memcpy(opt + 48, &sub_maj, 2);
    memcpy(opt + 56, &size_of_image, 4);
    memcpy(opt + 60, &size_of_headers, 4);
    memcpy(opt + 68, &subsys, 2);
    memcpy(opt + 92, &num_dirs, 4);

    /* Section 0 (.text) at opt + 176 (overlaps opt + 96 + 14*8 = opt + 208!) */
    BYTE *s0 = opt + opt_sz;
    memcpy(s0, ".text\0\0\0", 8);
    uint32_t s0_vsz = 0x200, s0_va = 0x1000, s0_rsz = 0x200, s0_ptr = 0x200, s0_ch = 0x60000020;
    memcpy(s0 + 8, &s0_vsz, 4);
    memcpy(s0 + 12, &s0_va, 4);
    memcpy(s0 + 16, &s0_rsz, 4);
    memcpy(s0 + 20, &s0_ptr, 4);
    /* Put non-zero data at s0 + 32 (= opt + 208 = where DataDirectory[14].VirtualAddress would be!) */
    uint32_t bogus_rva = 0x1000;
    memcpy(s0 + 32, &bogus_rva, 4);
    memcpy(s0 + 36, &s0_ch, 4);

    /* Section 1 (.data) at opt + 216 */
    BYTE *s1 = s0 + 40;
    memcpy(s1, ".data\0\0\0", 8);
    uint32_t s1_vsz = 0x200, s1_va = 0x2000, s1_rsz = 0x200, s1_ptr = 0x400, s1_ch = 0xC0000040;
    memcpy(s1 + 8, &s1_vsz, 4);
    memcpy(s1 + 12, &s1_va, 4);
    memcpy(s1 + 16, &s1_rsz, 4);
    memcpy(s1 + 20, &s1_ptr, 4);
    memcpy(s1 + 36, &s1_ch, 4);

    /* Put fake COMIMAGE_FLAGS_ILONLY (1) at offset 0x200 + 16 so if bogus_rva=0x1000 were misread, it'd look IL-only! */
    uint32_t fake_il_cb = 72;
    uint16_t fake_maj = 2, fake_min = 5;
    uint32_t fake_flags = 1;
    memcpy(pe + 0x200 + 0, &fake_il_cb, 4);
    memcpy(pe + 0x200 + 4, &fake_maj, 2);
    memcpy(pe + 0x200 + 6, &fake_min, 2);
    memcpy(pe + 0x200 + 16, &fake_flags, 4);

    WCHAR tdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    wsprintfW(path, L"%s\\hunt5_shortdd_%lu.exe", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW shortdd PE");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    CHECK(WriteFile(hf, pe, sizeof(pe), &wr, NULL) && wr == sizeof(pe), "WriteFile shortdd PE");
    FlushFileBuffers(hf);

    HANDLE hmap = CreateFileMappingW(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    CHECK(hmap != NULL, "CreateFileMappingW(SEC_IMAGE) shortdd PE err=%lu", (unsigned long)GetLastError());
    if (hmap) {
        BYTE sii[64];
        memset(sii, 0, sizeof(sii));
        SIZE_T ret = 0;
        SIZE_T need = sizeof(void *) == 8 ? 64 : 48;
        NTSTATUS st = pQS(hmap, 1 /* SectionImageInformation */, sii, need, &ret);
        CHECK(st == 0, "NtQuerySection(SectionImageInformation) st=%#lx", (unsigned long)st);
        if (st == 0) {
            /* ImageFlags offset: 0x33 on x64, 0x23 on x86. ComPlusILOnly is bit 4 (0x10) / NativeReady bit 1 (0x02). */
            BYTE img_flags = sii[sizeof(void *) == 8 ? 0x33 : 0x23];
            CHECK((img_flags & 0x16) == 0, "short-dd PE must NOT report CLR/ILOnly flags (got %#x)", img_flags);
        }
        CloseHandle(hmap);
    }

    CloseHandle(hf);
    DeleteFileW(path);
}

/* 4. Named pipe case-insensitivity, PID query, and large async write/peek/read */
typedef struct {
    HANDLE srv;
    DWORD expected_len;
    BYTE *buf;
    BOOL ok;
} pipe_reader_ctx;

static DWORD WINAPI pipe_reader_thread(LPVOID arg)
{
    pipe_reader_ctx *c = (pipe_reader_ctx *)arg;
    OVERLAPPED ov = {0};
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD total = 0;
    /* Peek first to exercise peek path before draining */
    for (int tries = 0; tries < 50; tries++) {
        DWORD avail = 0;
        if (PeekNamedPipe(c->srv, NULL, 0, NULL, &avail, NULL) && avail > 0) break;
        Sleep(5);
    }
    while (total < c->expected_len) {
        ResetEvent(ov.hEvent);
        DWORD got = 0;
        BOOL r = ReadFile(c->srv, c->buf + total, c->expected_len - total, &got, &ov);
        if (!r) {
            if (GetLastError() != ERROR_IO_PENDING) break;
            if (WaitForSingleObject(ov.hEvent, 5000) != WAIT_OBJECT_0) break;
            if (!GetOverlappedResult(c->srv, &ov, &got, FALSE)) break;
        }
        if (got == 0) break;
        total += got;
    }
    CloseHandle(ov.hEvent);
    c->ok = (total == c->expected_len);
    return 0;
}

static void test_pipe_io_and_pid(void)
{
    WCHAR pname_srv[128], pname_cli[128];
    DWORD pid = GetCurrentProcessId();
    wsprintfW(pname_srv, L"\\\\.\\pipe\\Hunt5_PipeCase_%lu", (unsigned long)pid);
    wsprintfW(pname_cli, L"\\\\.\\pipe\\hunt5_pipecase_%lu", (unsigned long)pid);

    HANDLE srv = CreateNamedPipeW(pname_srv, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED cov = {0};
    cov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL cr = ConnectNamedPipe(srv, &cov);
    CHECK(cr || GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_PIPE_CONNECTED,
          "ConnectNamedPipe err=%lu", (unsigned long)GetLastError());

    HANDLE cli = CreateFileW(pname_cli, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                             OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe case-insensitive err=%lu", (unsigned long)GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(cov.hEvent); CloseHandle(srv); return; }

    DWORD dummy = 0;
    if (!cr && GetLastError() == ERROR_IO_PENDING)
        GetOverlappedResult(srv, &cov, &dummy, TRUE);
    CloseHandle(cov.hEvent);

    ULONG spid = 0, cpid = 0;
    CHECK(GetNamedPipeServerProcessId(cli, &spid) && spid == pid, "GetNamedPipeServerProcessId %lu vs %lu",
          (unsigned long)spid, (unsigned long)pid);
    CHECK(GetNamedPipeClientProcessId(srv, &cpid) && cpid == pid, "GetNamedPipeClientProcessId %lu vs %lu",
          (unsigned long)cpid, (unsigned long)pid);

    const DWORD big_sz = 262144; /* 256 KiB */
    BYTE *tx = (BYTE *)malloc(big_sz);
    BYTE *rx = (BYTE *)malloc(big_sz);
    CHECK(tx && rx, "malloc pipe buffers");
    if (tx && rx) {
        for (DWORD i = 0; i < big_sz; i++) tx[i] = (BYTE)((i * 131 + 17) & 0xFF);
        memset(rx, 0, big_sz);

        pipe_reader_ctx rctx = { srv, big_sz, rx, FALSE };
        HANDLE rth = CreateThread(NULL, 0, pipe_reader_thread, &rctx, 0, NULL);
        CHECK(rth != NULL, "CreateThread pipe_reader");

        OVERLAPPED wov = {0};
        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD wr = 0;
        BOOL ok = WriteFile(cli, tx, big_sz, &wr, &wov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            CHECK(WaitForSingleObject(wov.hEvent, 5000) == WAIT_OBJECT_0, "WriteFile pipe wait");
            ok = GetOverlappedResult(cli, &wov, &wr, FALSE);
        }
        CloseHandle(wov.hEvent);
        CHECK(ok && wr == big_sz, "WriteFile pipe 256KiB ok=%d wr=%lu", ok, (unsigned long)wr);

        if (rth) {
            WaitForSingleObject(rth, 5000);
            CloseHandle(rth);
        }
        CHECK(rctx.ok && memcmp(tx, rx, big_sz) == 0, "pipe 256KiB roundtrip exact match");
    }
    free(tx);
    free(rx);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* 5. WinINet InternetCrackUrlA/W %XX decoding & ASCII scheme folding */
static void test_wininet_url_pct(void)
{
    URL_COMPONENTSA uca;
    char scheme_a[32], host_a[64], path_a[256];
    memset(&uca, 0, sizeof(uca));
    uca.dwStructSize = sizeof(uca);
    uca.lpszScheme = scheme_a; uca.dwSchemeLength = sizeof(scheme_a);
    uca.lpszHostName = host_a; uca.dwHostNameLength = sizeof(host_a);
    uca.lpszUrlPath = path_a; uca.dwUrlPathLength = sizeof(path_a);

    const char *u1 = "FILE:///C:/dir%20one/sub%2Ffile%31.txt";
    CHECK(InternetCrackUrlA(u1, 0, 0, &uca), "InternetCrackUrlA file:/// pct");
    CHECK(uca.nScheme == INTERNET_SCHEME_FILE, "nScheme FILE got %d", uca.nScheme);
    CHECK(strcmp(path_a, "C:\\dir one\\sub/file1.txt") == 0, "decoded path_a='%s'", path_a);

    /* Malformed / truncated % sequences stay literal */
    memset(&uca, 0, sizeof(uca));
    uca.dwStructSize = sizeof(uca);
    uca.lpszUrlPath = path_a; uca.dwUrlPathLength = sizeof(path_a);
    const char *u2 = "file:///c:/bad%ZZ/end%2";
    CHECK(InternetCrackUrlA(u2, 0, 0, &uca), "InternetCrackUrlA malformed pct");
    CHECK(strcmp(path_a, "c:\\bad%ZZ\\end%2") == 0, "malformed path_a='%s'", path_a);

    /* Wide version + uppercase HTTP scheme */
    URL_COMPONENTSW ucw;
    WCHAR scheme_w[32], host_w[64], path_w[256];
    memset(&ucw, 0, sizeof(ucw));
    ucw.dwStructSize = sizeof(ucw);
    ucw.lpszScheme = scheme_w; ucw.dwSchemeLength = 32;
    ucw.lpszHostName = host_w; ucw.dwHostNameLength = 64;
    ucw.lpszUrlPath = path_w; ucw.dwUrlPathLength = 256;
    CHECK(InternetCrackUrlW(L"file:///D:/a%20b/c%41.bin", 0, 0, &ucw), "InternetCrackUrlW file:/// pct");
    CHECK(wcscmp(path_w, L"D:\\a b\\cA.bin") == 0, "decoded path_w");

    memset(&ucw, 0, sizeof(ucw));
    ucw.dwStructSize = sizeof(ucw);
    ucw.lpszScheme = scheme_w; ucw.dwSchemeLength = 32;
    ucw.lpszHostName = host_w; ucw.dwHostNameLength = 64;
    ucw.lpszUrlPath = path_w; ucw.dwUrlPathLength = 256;
    CHECK(InternetCrackUrlW(L"HTTPS://Example.COM/p", 0, 0, &ucw), "InternetCrackUrlW HTTPS");
    CHECK(ucw.nScheme == INTERNET_SCHEME_HTTPS, "nScheme HTTPS got %d", ucw.nScheme);
}

/* 6. Comctl32 MakeDragList/DestroyWindow, unaligned SysPager DTN_FORMATW notify & Threadpool lifecycle */
static int g_dtn_seen;
static LRESULT CALLBACK pager_ansi_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_NOTIFY && lp) {
        NMHDR hdr;
        memcpy(&hdr, (const void *)lp, sizeof(hdr));
        if (hdr.code == (UINT)-756 /* DTN_FORMATA */) {
            const size_t fmt_off = sizeof(void *) == 8 ? 24 : 12;
            const size_t disp_off = sizeof(void *) == 8 ? 48 : 32;
            const char *fmt_a = NULL;
            char *disp_a = NULL;
            memcpy(&fmt_a, (const BYTE *)lp + fmt_off, sizeof(fmt_a));
            memcpy(&disp_a, (const BYTE *)lp + disp_off, sizeof(disp_a));
            if (fmt_a && strcmp(fmt_a, "XX") == 0 && disp_a) {
                strcpy(disp_a, "OK42");
                g_dtn_seen++;
                return 77;
            }
        }
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static volatile LONG g_tp_ran;
static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    InterlockedIncrement(&g_tp_ran);
}

static void test_comctl32_and_threadpool(void)
{
    /* Normal window create/destroy hits atomic g_draglist_count == 0 fast path */
    HWND h1 = CreateWindowExW(0, L"STATIC", L"s", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(h1 != NULL, "CreateWindowExW STATIC");
    if (h1) CHECK(DestroyWindow(h1), "DestroyWindow STATIC");

    /* MakeDragList increments count, DestroyWindow decrements back to 0 */
    HWND hlb = CreateWindowExW(0, L"LISTBOX", L"lb", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(hlb != NULL, "CreateWindowExW LISTBOX");
    if (hlb) {
        CHECK(MakeDragList(hlb), "MakeDragList");
        CHECK(DestroyWindow(hlb), "DestroyWindow LISTBOX");
    }

    HWND h2 = CreateWindowExW(0, L"STATIC", L"s2", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (h2) CHECK(DestroyWindow(h2), "DestroyWindow STATIC post-draglist");

    /* Unaligned (buf + 1) DTN_FORMATW through SysPager -> ANSI parent conversion */
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_PAGESCROLLER_CLASS };
    InitCommonControlsEx(&icc);
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = pager_ansi_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Hunt5PagerParentA";
    RegisterClassA(&wc);
    HWND hpar = CreateWindowExA(0, "Hunt5PagerParentA", "p", WS_POPUP, 0, 0, 100, 40, NULL, NULL, wc.hInstance, NULL);
    HWND hpgr = hpar ? CreateWindowExW(0, L"SysPager", L"", WS_CHILD, 0, 0, 100, 40, hpar, NULL, wc.hInstance, NULL) : NULL;
    CHECK(hpar && hpgr, "CreateWindow ANSI parent + SysPager");
    if (hpar && hpgr) {
        BYTE raw[256];
        memset(raw, 0, sizeof(raw));
        BYTE *nm = raw + 1; /* deliberately 1-byte unaligned */
        NMHDR hdr = { hpgr, 1, (UINT)-743 /* DTN_FORMATW */ };
        const WCHAR *fmt_w = L"XX";
        const size_t fmt_off = sizeof(void *) == 8 ? 24 : 12;
        const size_t disp_off = sizeof(void *) == 8 ? 48 : 32;
        const size_t sz_off = sizeof(void *) == 8 ? 56 : 36;
        memcpy(nm, &hdr, sizeof(hdr));
        memcpy(nm + fmt_off, &fmt_w, sizeof(fmt_w));
        g_dtn_seen = 0;
        LRESULT r = SendMessageW(hpgr, WM_NOTIFY, 1, (LPARAM)nm);
        const WCHAR *restored_fmt = NULL;
        WCHAR *out_disp = NULL;
        memcpy(&restored_fmt, nm + fmt_off, sizeof(restored_fmt));
        memcpy(&out_disp, nm + disp_off, sizeof(out_disp));
        WCHAR out_w[8];
        memcpy(out_w, nm + sz_off, sizeof(out_w));
        CHECK(r == 77 && g_dtn_seen == 1 && restored_fmt == fmt_w &&
              out_disp == (WCHAR *)(nm + sz_off) && wcscmp(out_w, L"OK42") == 0,
              "unaligned DTN_FORMATW pager convert r=%ld seen=%d", (long)r, g_dtn_seen);
    }
    if (hpgr) DestroyWindow(hpgr);
    if (hpar) DestroyWindow(hpar);

    /* Threadpool create/work/close (exercises pe_view stack read + ~item_owner) */
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (pool) {
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, pool);
        g_tp_ran = 0;
        PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, &env);
        CHECK(w != NULL, "CreateThreadpoolWork");
        if (w) {
            SubmitThreadpoolWork(w);
            WaitForThreadpoolWorkCallbacks(w, FALSE);
            CloseThreadpoolWork(w);
            CHECK(g_tp_ran == 1, "Threadpool work ran (%ld)", (long)g_tp_ran);
        }
        DestroyThreadpoolEnvironment(&env);
        CloseThreadpool(pool);
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll.dll");
    if (ntdll) {
        test_nt_query_info_file_unaligned(ntdll);
        test_ntdll_hotpaths(ntdll);
        test_pe_short_data_dirs(ntdll);
    }
    test_pipe_io_and_pid();
    test_wininet_url_pct();
    test_comctl32_and_threadpool();

    if (g_fails) {
        printf("TEST_HUNT5_FD_PE_NT FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_HUNT5_FD_PE_NT OK (%d checks)\n", g_checks);
    return 0;
}
