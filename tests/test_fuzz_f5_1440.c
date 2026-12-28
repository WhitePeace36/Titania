/*
 * Wave F5 End-to-End Contract & Regression Tests:
 *  1. ntdll: RtlGetSystemGlobalData (strict 8B for id=2/3, live KUSER_SHARED_DATA contract)
 *  2. ntdll: RtlIsPartialPlaceholderFileInfo (cls=0/unsupported -> STATUS_NOT_SUPPORTED,
 *            cls>=84 -> STATUS_INVALID_INFO_CLASS, full supported class matrix)
 *  3. wimgapi: WIMEnumImageFiles 3-arg HRESULT callback ABI, WIM_FIND_DATA (656B/640B)
 *            bHash/uliResourceSize, re-entrant PWIM_ENUM_FILE subtree enum, S_FALSE/E_ABORT,
 *            WIMFindFirst/NextImageFile, full capture->load->enum->extract lifecycle
 *  4. dnsapi: DnsQueryEx (3-arg sync/async/validation) & DnsQueryExW/A/UTF8 (1-arg @4)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ===================================================================== 1 & 2. NTDLL RTL */
static void test_ntdll_rtl(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!nt) return;

    typedef LONG (WINAPI *fn_gsgd)(ULONG, void *, ULONG);
    typedef LONG (WINAPI *fn_ipph)(const void *, ULONG, BOOLEAN *);
    fn_gsgd pGSGD = (fn_gsgd)(void *)GetProcAddress(nt, "RtlGetSystemGlobalData");
    fn_ipph pIPPH = (fn_ipph)(void *)GetProcAddress(nt, "RtlIsPartialPlaceholderFileInfo");
    CHECK(pGSGD != NULL && pIPPH != NULL, "ntdll exports resolved");
    if (!pGSGD || !pIPPH) return;

    /* 1a. Wave F5 Bug #15: id=2 (InterruptTime) and id=3 (TimeZoneBias) strictly require 8 bytes */
    BYTE buf16[16];
    memset(buf16, 0xCC, sizeof(buf16));
    CHECK(pGSGD(2, buf16, 12) == (LONG)0xC0000206u, "GSGD(2, 12) -> INVALID_BUFFER_SIZE");
    CHECK(buf16[0] == 0xCC && buf16[11] == 0xCC, "GSGD(2, 12) leaves buffer untouched");
    CHECK(pGSGD(3, buf16, 12) == (LONG)0xC0000206u, "GSGD(3, 12) -> INVALID_BUFFER_SIZE");
    CHECK(buf16[0] == 0xCC && buf16[11] == 0xCC, "GSGD(3, 12) leaves buffer untouched");
    CHECK(pGSGD(2, buf16, 0)  == (LONG)0xC0000206u, "GSGD(2, 0) -> INVALID_BUFFER_SIZE");
    CHECK(pGSGD(2, buf16, 4)  == (LONG)0xC0000206u, "GSGD(2, 4) -> INVALID_BUFFER_SIZE");
    CHECK(pGSGD(3, buf16, 0)  == (LONG)0xC0000206u, "GSGD(3, 0) -> INVALID_BUFFER_SIZE");
    CHECK(pGSGD(3, buf16, 4)  == (LONG)0xC0000206u, "GSGD(3, 4) -> INVALID_BUFFER_SIZE");

    /* 1b. General end-to-end RtlGetSystemGlobalData contract */
    ULONGLONG t1 = 0, t2 = 0, tz = 0xDEADBEEFULL, rng = 0;
    CHECK(pGSGD(2, &t1, sizeof(t1)) == 0 && t1 > 0, "GSGD(2, 8) t1=%llu", (unsigned long long)t1);
    CHECK(pGSGD(2, &t2, sizeof(t2)) == 0 && t2 >= t1, "GSGD(2, 8) monotonic t2>=t1");
    CHECK(pGSGD(3, &tz, sizeof(tz)) == 0, "GSGD(3, 8) TimeZoneBias");
    CHECK(pGSGD(1, &rng, sizeof(rng)) == 0 && rng >= 1, "GSGD(1, 8) RngSeedVersion=%llu", (unsigned long long)rng);
    ULONG major = 0, minor = 99, tzid = 99, rit = 0, csid = 0;
    USHORT ilo = 0, ihi = 0;
    WCHAR sdrv = 0, sroot[260] = { 0 };
    CHECK(pGSGD(4, &ilo, 2) == 0 && ilo != 0, "GSGD(4, 2) ImageNumberLow");
    CHECK(pGSGD(5, &ihi, 2) == 0 && ihi != 0, "GSGD(5, 2) ImageNumberHigh");
    CHECK(pGSGD(6, &tzid, 4) == 0, "GSGD(6, 4) TimeZoneId");
    CHECK(pGSGD(7, &major, 4) == 0 && major == 10, "GSGD(7, 4) NtMajorVersion=%lu", (unsigned long)major);
    CHECK(pGSGD(8, &minor, 4) == 0 && minor == 0, "GSGD(8, 4) NtMinorVersion=%lu", (unsigned long)minor);
    CHECK(pGSGD(13, &rit, 4) == 0, "GSGD(13, 4) LastSystemRITEventTickCount");
    CHECK(pGSGD(15, &sdrv, 2) == 0 && sdrv == L'C', "GSGD(15, 2) SystemRootDrive");
    CHECK(pGSGD(15, sroot, sizeof(sroot)) == 0 && wcsncmp(sroot, L"C:\\Windows", 10) == 0, "GSGD(15, 520) SystemRoot");
    CHECK(pGSGD(19, &csid, 4) == 0 && csid >= 1, "GSGD(19, 4) ConsoleSessionId");
    CHECK(pGSGD(0, &major, 4) == (LONG)0xC000000Du, "GSGD(0) -> INVALID_PARAMETER");
    CHECK(pGSGD(255, &major, 4) == (LONG)0xC000000Du, "GSGD(255) -> INVALID_PARAMETER");
    CHECK(pGSGD(2, NULL, 8) == (LONG)0xC000000Du, "GSGD(2, NULL, 8) -> INVALID_PARAMETER");

    /* 2a. Wave F5 Bug #16: RtlIsPartialPlaceholderFileInfo cls=0/unsupported vs out-of-range */
    BYTE fi[128];
    memset(fi, 0, sizeof(fi));
    BOOLEAN p = 0xAA;
    CHECK(pIPPH(fi, 0, &p) == (LONG)0xC00000BBu && p == 0xAA, "IPPH(cls=0) -> NOT_SUPPORTED, partial untouched");
    CHECK(pIPPH(fi, 5, &p) == (LONG)0xC00000BBu && p == 0xAA, "IPPH(cls=5) -> NOT_SUPPORTED, partial untouched");
    CHECK(pIPPH(fi, 82, &p) == (LONG)0xC00000BBu && p == 0xAA, "IPPH(cls=82) -> NOT_SUPPORTED");
    CHECK(pIPPH(fi, 83, &p) == (LONG)0xC00000BBu && p == 0xAA, "IPPH(cls=83) -> NOT_SUPPORTED");
    CHECK(pIPPH(fi, 84, &p) == (LONG)0xC0000003u && p == 0xAA, "IPPH(cls=84) -> INVALID_INFO_CLASS");
    CHECK(pIPPH(fi, 255, &p) == (LONG)0xC0000003u && p == 0xAA, "IPPH(cls=255) -> INVALID_INFO_CLASS");
    CHECK(pIPPH(fi, 999, &p) == (LONG)0xC0000003u && p == 0xAA, "IPPH(cls=999) -> INVALID_INFO_CLASS");
    CHECK(pIPPH(NULL, 37, &p) == (LONG)0xC000000Du, "IPPH(NULL, 37) -> INVALID_PARAMETER");
    CHECK(pIPPH(fi, 37, NULL) == (LONG)0xC000000Du, "IPPH(fi, 37, NULL) -> INVALID_PARAMETER");

    /* 2b. General end-to-end RtlIsPartialPlaceholderFileInfo matrix across supported classes */
    /* Win11 26100 rejects FileBasicInformation (4) & FileNetworkOpenInformation (34) with STATUS_NOT_SUPPORTED. */
    p = 0xAA;
    CHECK(pIPPH(fi, 4, &p) == (LONG)0xC00000BBu && p == 0xAA, "IPPH(cls=4) -> NOT_SUPPORTED, partial untouched");
    CHECK(pIPPH(fi, 34, &p) == (LONG)0xC00000BBu && p == 0xAA, "IPPH(cls=34) -> NOT_SUPPORTED, partial untouched");
    static const struct { ULONG cls; size_t attr_off; int tag_off; } kClasses[] = {
        { 1, 56, -1 }, { 2, 56, 64 }, { 3, 56, 64 },
        { 35, 0, 4 }, { 37, 56, 64 }, { 38, 56, 64 },
        { 60, 56, 68 }, { 63, 56, 68 }, { 80, 56, 68 }, { 81, 56, 68 }
    };
    for (size_t i = 0; i < sizeof(kClasses) / sizeof(kClasses[0]); i++) {
        memset(fi, 0, sizeof(fi));
        *(DWORD *)(fi + kClasses[i].attr_off) = 0x00400000u; /* RECALL_ON_DATA_ACCESS */
        p = 0xAA;
        CHECK(pIPPH(fi, kClasses[i].cls, &p) == 0 && p == 1, "IPPH(cls=%lu, RECALL_ON_DATA) -> 1", (unsigned long)kClasses[i].cls);
        *(DWORD *)(fi + kClasses[i].attr_off) = 0x00001000u; /* OFFLINE only */
        p = 0xAA;
        CHECK(pIPPH(fi, kClasses[i].cls, &p) == 0 && p == 0, "IPPH(cls=%lu, OFFLINE) -> 0", (unsigned long)kClasses[i].cls);
        if (kClasses[i].tag_off >= 0) {
            *(DWORD *)(fi + kClasses[i].attr_off) = 0x00400400u; /* RECALL_ON_DATA | REPARSE */
            *(DWORD *)(fi + kClasses[i].tag_off)  = 0x9000001Au; /* IO_REPARSE_TAG_CLOUD */
            p = 0xAA;
            CHECK(pIPPH(fi, kClasses[i].cls, &p) == 0 && p == 1, "IPPH(cls=%lu, CLOUD_REPARSE) -> 1", (unsigned long)kClasses[i].cls);
        }
    }
}

/* ===================================================================== 3. WIMGAPI */
typedef struct {
    DWORD    dwFileAttributes;
    FILETIME ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD    nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR    cFileName[MAX_PATH];
    WCHAR    cAlternateFileName[14];
    BYTE     bHash[20];
    void    *pSecurityDescriptor;
    WCHAR  **ppszAlternateStreamNames;
    BYTE    *pbReparseData;
    DWORD    cbReparseData;
    uint64_t uliResourceSize;
} TEST_WIM_FIND_DATA;

#if defined(__x86_64__) || defined(_M_AMD64)
_Static_assert(sizeof(TEST_WIM_FIND_DATA) == 656, "WIM_FIND_DATA x64 layout");
#else
_Static_assert(sizeof(TEST_WIM_FIND_DATA) == 640, "WIM_FIND_DATA x86 layout");
#endif

typedef BOOL (WINAPI *fn_wim_enum_t)(HANDLE, void *, void *, void *);

typedef struct {
    uint32_t     canary_lo;
    HANDLE       himg;
    fn_wim_enum_t pEnum;
    int          count;
    int          non_null_ef;
    int          saw_hello;
    int          saw_dup;
    int          saw_sub_dir;
    int          sub_nested_count;
    int          stop_after;
    HRESULT      stop_hr;
    BYTE         hello_hash[20];
    BYTE         dup_hash[20];
    uint64_t     hello_res_sz;
    uint32_t     canary_hi;
} wim_enum_ctx_t;

static HRESULT WINAPI sub_enum_cb(TEST_WIM_FIND_DATA *fd, void *ef, void *ud)
{
    wim_enum_ctx_t *c = (wim_enum_ctx_t *)ud;
    if (fd && ef && c && wcscmp(fd->cFileName, L"nested.bin") == 0)
        c->sub_nested_count++;
    return S_OK;
}

static HRESULT WINAPI main_enum_cb(TEST_WIM_FIND_DATA *fd, void *ef, void *ud)
{
    wim_enum_ctx_t *c = (wim_enum_ctx_t *)ud;
    if (!fd || !c) return E_POINTER;
    c->count++;
    if (ef != NULL) c->non_null_ef++;
    if (wcscmp(fd->cFileName, L"hello.txt") == 0) {
        c->saw_hello = 1;
        memcpy(c->hello_hash, fd->bHash, 20);
        c->hello_res_sz = fd->uliResourceSize;
    } else if (wcscmp(fd->cFileName, L"dup.txt") == 0) {
        c->saw_dup = 1;
        memcpy(c->dup_hash, fd->bHash, 20);
    } else if ((fd->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && wcscmp(fd->cFileName, L"sub") == 0) {
        c->saw_sub_dir = 1;
        /* Re-entrant WIMEnumImageFiles using live PWIM_ENUM_FILE handle! */
        if (c->pEnum && c->himg && ef)
            c->pEnum(c->himg, ef, (void *)sub_enum_cb, c);
    }
    if (c->stop_after > 0 && c->count >= c->stop_after)
        return c->stop_hr;
    return S_OK;
}

static void *volatile g_stale_ef = NULL;
static void *g_blj_buf[5];
static jmp_buf g_lj_buf;

static HRESULT WINAPI blj_escape_cb(TEST_WIM_FIND_DATA *fd, void *ef, void *ud)
{
    (void)fd; (void)ud;
    g_stale_ef = ef;
    __builtin_longjmp(g_blj_buf, 1);
    return S_OK;
}

static HRESULT WINAPI lj_escape_cb(TEST_WIM_FIND_DATA *fd, void *ef, void *ud)
{
    (void)fd; (void)ud;
    g_stale_ef = ef;
    longjmp(g_lj_buf, 1);
    return S_OK;
}

static BOOL write_file_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static void test_wimgapi_enum(void)
{
    HMODULE hw = LoadLibraryA("wimgapi.dll");
    CHECK(hw != NULL, "LoadLibrary(wimgapi.dll)");
    if (!hw) return;

    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
    typedef BOOL   (WINAPI *ch_t)(HANDLE);
    typedef BOOL   (WINAPI *stp_t)(HANDLE, const WCHAR *);
    typedef HANDLE (WINAPI *cap_t)(HANDLE, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *load_t)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *ff_t)(HANDLE, const WCHAR *, TEST_WIM_FIND_DATA *);
    typedef BOOL   (WINAPI *fn_t)(HANDLE, TEST_WIM_FIND_DATA *);
    typedef BOOL   (WINAPI *ext_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD);

    cf_t   pCF  = (cf_t)(void *)GetProcAddress(hw, "WIMCreateFile");
    ch_t   pCH  = (ch_t)(void *)GetProcAddress(hw, "WIMCloseHandle");
    stp_t  pSTP = (stp_t)(void *)GetProcAddress(hw, "WIMSetTemporaryPath");
    cap_t  pCap = (cap_t)(void *)GetProcAddress(hw, "WIMCaptureImage");
    load_t pLd  = (load_t)(void *)GetProcAddress(hw, "WIMLoadImage");
    fn_wim_enum_t pEnm = (fn_wim_enum_t)(void *)GetProcAddress(hw, "WIMEnumImageFiles");
    ff_t   pFF  = (ff_t)(void *)GetProcAddress(hw, "WIMFindFirstImageFile");
    fn_t   pFN  = (fn_t)(void *)GetProcAddress(hw, "WIMFindNextImageFile");
    ext_t  pExt = (ext_t)(void *)GetProcAddress(hw, "WIMExtractImagePath");
    CHECK(pCF && pCH && pSTP && pCap && pLd && pEnm && pFF && pFN && pExt, "wimgapi exports resolved");
    if (!pCF || !pCH || !pSTP || !pCap || !pLd || !pEnm) return;

    WCHAR tmp[MAX_PATH], src[MAX_PATH], sub[MAX_PATH], wim_f[MAX_PATH], p1[MAX_PATH], p2[MAX_PATH], p3[MAX_PATH], ext_f[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    _snwprintf(src, MAX_PATH, L"%lsf5_wim_src_%lu", tmp, (unsigned long)pid);
    _snwprintf(sub, MAX_PATH, L"%ls\\sub", src);
    _snwprintf(wim_f, MAX_PATH, L"%lsf5_wim_%lu.wim", tmp, (unsigned long)pid);
    _snwprintf(ext_f, MAX_PATH, L"%lsf5_wim_ext_%lu.bin", tmp, (unsigned long)pid);
    _snwprintf(p1, MAX_PATH, L"%ls\\hello.txt", src);
    _snwprintf(p2, MAX_PATH, L"%ls\\dup.txt", src);
    _snwprintf(p3, MAX_PATH, L"%ls\\nested.bin", sub);

    CreateDirectoryW(src, NULL);
    CreateDirectoryW(sub, NULL);
    const char *d1 = "Wave F5 WIM payload with repeated data repeated data 1234567890!";
    const char *d2 = "Nested binary 0123456789ABCDEF";
    CHECK(write_file_w(p1, d1, (DWORD)strlen(d1)) && write_file_w(p2, d1, (DWORD)strlen(d1)) &&
          write_file_w(p3, d2, (DWORD)strlen(d2)), "WIM source tree created");

    DWORD cres = 99;
    HANDLE hfile = pCF(wim_f, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 1 /* XPRESS */, &cres);
    CHECK(hfile != NULL, "WIMCreateFile create");
    if (hfile) {
        pSTP(hfile, tmp);
        HANDLE hi = pCap(hfile, src, 0);
        CHECK(hi != NULL, "WIMCaptureImage");
        if (hi) pCH(hi);
        pCH(hfile);
    }

    hfile = pCF(wim_f, GENERIC_READ, OPEN_EXISTING, 0, 0, &cres);
    CHECK(hfile != NULL, "WIMCreateFile reopen");
    if (hfile) {
        pSTP(hfile, tmp);
        HANDLE hi = pLd(hfile, 1);
        CHECK(hi != NULL, "WIMLoadImage(1)");
        if (hi) {
            /* 3a. Full 3-arg HRESULT callback + WIM_FIND_DATA bHash/uliResourceSize + re-entrant PWIM_ENUM_FILE */
            wim_enum_ctx_t ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.canary_lo = 0x55AA1440u;
            ctx.canary_hi = 0xAA551440u;
            ctx.himg = hi;
            ctx.pEnum = pEnm;
            BOOL ok = pEnm(hi, NULL, (void *)main_enum_cb, &ctx);
            CHECK(ok && GetLastError() == 0, "WIMEnumImageFiles full enum ok=%d gle=%lu", ok, (unsigned long)GetLastError());
            CHECK(ctx.canary_lo == 0x55AA1440u && ctx.canary_hi == 0xAA551440u, "callback context canaries intact");
            CHECK(ctx.count >= 4 && ctx.non_null_ef == ctx.count, "enum count=%d non_null_ef=%d", ctx.count, ctx.non_null_ef);
            CHECK(ctx.saw_hello && ctx.saw_dup && ctx.saw_sub_dir, "saw hello=%d dup=%d sub=%d", ctx.saw_hello, ctx.saw_dup, ctx.saw_sub_dir);
            CHECK(ctx.sub_nested_count == 1, "re-entrant PWIM_ENUM_FILE subtree enum nested=%d", ctx.sub_nested_count);
            BYTE z20[20] = { 0 }, saved_hello_hash[20];
            memcpy(saved_hello_hash, ctx.hello_hash, 20);
            CHECK(memcmp(ctx.hello_hash, z20, 20) != 0 && memcmp(ctx.hello_hash, ctx.dup_hash, 20) == 0,
                  "WIM_FIND_DATA bHash populated & SHA-1 dedup matches");
            CHECK(ctx.hello_res_sz == (uint64_t)strlen(d1), "WIM_FIND_DATA uliResourceSize=%llu", (unsigned long long)ctx.hello_res_sz);

            /* 3b. S_FALSE stops cleanly with TRUE / GLE=0 */
            memset(&ctx, 0, sizeof(ctx));
            ctx.stop_after = 2;
            ctx.stop_hr = S_FALSE;
            ok = pEnm(hi, NULL, (void *)main_enum_cb, &ctx);
            CHECK(ok && GetLastError() == 0 && ctx.count == 2, "WIMEnumImageFiles S_FALSE stop ok=%d cnt=%d", ok, ctx.count);

            /* 3c. FAILED(hr) aborts with FALSE / GLE=hr */
            memset(&ctx, 0, sizeof(ctx));
            ctx.stop_after = 1;
            ctx.stop_hr = E_ABORT;
            ok = pEnm(hi, NULL, (void *)main_enum_cb, &ctx);
            CHECK(!ok && GetLastError() == (DWORD)E_ABORT && ctx.count == 1,
                  "WIMEnumImageFiles E_ABORT ok=%d gle=%#lx cnt=%d", ok, (unsigned long)GetLastError(), ctx.count);

            /* 3d. Error boundaries: NULL cb, invalid handle, forged PWIM_ENUM_FILE */
            CHECK(!pEnm(hi, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "WIMEnumImageFiles NULL cb");
            CHECK(!pEnm((HANDLE)(ULONG_PTR)0xDEAD, NULL, (void *)main_enum_cb, &ctx) && GetLastError() == ERROR_INVALID_HANDLE,
                  "WIMEnumImageFiles bad handle");
            DWORD bogus_ef[4] = { 16, 0, 0, 0 };
            CHECK(!pEnm(hi, bogus_ef, (void *)main_enum_cb, &ctx) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WIMEnumImageFiles forged PWIM_ENUM_FILE rejected");

            /* 3d2. Review regression: stale PWIM_ENUM_FILE after non-unwinding __builtin_longjmp and unwinding longjmp */
            g_stale_ef = NULL;
            if (__builtin_setjmp(g_blj_buf) == 0)
                pEnm(hi, NULL, (void *)blj_escape_cb, NULL);
            CHECK(g_stale_ef != NULL, "captured PWIM_ENUM_FILE across __builtin_longjmp");
            CHECK(!pEnm(hi, (void *)g_stale_ef, (void *)main_enum_cb, &ctx) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "stale PWIM_ENUM_FILE after non-unwinding jump rejected (no stack UAF)");

            g_stale_ef = NULL;
            if (setjmp(g_lj_buf) == 0)
                pEnm(hi, NULL, (void *)lj_escape_cb, NULL);
            CHECK(g_stale_ef != NULL, "captured PWIM_ENUM_FILE across longjmp");
            CHECK(!pEnm(hi, (void *)g_stale_ef, (void *)main_enum_cb, &ctx) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "stale PWIM_ENUM_FILE after unwinding longjmp rejected");

            /* 3e. WIMFindFirstImageFile / WIMFindNextImageFile populate full WIM_FIND_DATA */
            if (pFF && pFN) {
                TEST_WIM_FIND_DATA fd;
                memset(&fd, 0, sizeof(fd));
                HANDLE hf = pFF(hi, L"hello.txt", &fd);
                CHECK(hf != NULL && wcscmp(fd.cFileName, L"hello.txt") == 0 &&
                      memcmp(fd.bHash, saved_hello_hash, 20) == 0 && fd.uliResourceSize == (uint64_t)strlen(d1),
                      "WIMFindFirstImageFile full WIM_FIND_DATA match");
                if (hf) {
                    CHECK(!pFN(hf, &fd) && GetLastError() == ERROR_NO_MORE_FILES, "WIMFindNextImageFile end");
                    pCH(hf);
                }
            }

            /* 3f. End-to-end extract verification */
            if (pExt) {
                CHECK(pExt(hi, L"sub\\nested.bin", ext_f, 0), "WIMExtractImagePath nested.bin");
                HANDLE he = CreateFileW(ext_f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                BYTE rbuf[64] = { 0 }; DWORD rd = 0;
                CHECK(he != INVALID_HANDLE_VALUE && ReadFile(he, rbuf, sizeof(rbuf), &rd, NULL) &&
                      rd == (DWORD)strlen(d2) && memcmp(rbuf, d2, rd) == 0, "extracted nested.bin content exact");
                if (he != INVALID_HANDLE_VALUE) CloseHandle(he);
                DeleteFileW(ext_f);
            }
            pCH(hi);
        }
        pCH(hfile);
    }

    DeleteFileW(wim_f);
    DeleteFileW(p1); DeleteFileW(p2); DeleteFileW(p3);
    RemoveDirectoryW(sub); RemoveDirectoryW(src);
    FreeLibrary(hw);
}

/* ===================================================================== 4. DNSAPI */
typedef struct TEST_DNS_REC {
    struct TEST_DNS_REC *pNext;
    void  *pName;
    WORD   wType;
    WORD   wDataLength;
    DWORD  Flags;
    DWORD  dwTtl;
    DWORD  dwReserved;
    union { DWORD A; BYTE raw[32]; } Data;
} TEST_DNS_REC;

typedef struct {
    ULONG       Version;
    LONG        QueryStatus;
    ULONG64     QueryOptions;
    TEST_DNS_REC *pQueryRecords;
    void       *Reserved;
} TEST_DNS_QRES;

typedef void (WINAPI *fn_dns_done_cb)(void *ctx, TEST_DNS_QRES *res);

typedef struct {
    ULONG         Version;
    const WCHAR  *QueryName;
    WORD          QueryType;
    ULONG64       QueryOptions;
    void         *pDnsServerList;
    ULONG         InterfaceIndex;
    fn_dns_done_cb pQueryCompletionCallback;
    void         *pQueryContext;
} TEST_DNS_QREQ;

typedef struct {
    HANDLE        ev;
    LONG          status;
    TEST_DNS_REC *recs;
    int           fired;
} dns_async_ctx_t;

static void WINAPI dns_done_cb(void *ctx, TEST_DNS_QRES *res)
{
    dns_async_ctx_t *a = (dns_async_ctx_t *)ctx;
    if (a && res) {
        a->status = res->QueryStatus;
        a->recs = res->pQueryRecords;
        a->fired = 1;
        SetEvent(a->ev);
    }
}

static void test_dnsapi_qex(void)
{
    HMODULE hd = LoadLibraryA("dnsapi.dll");
    CHECK(hd != NULL, "LoadLibrary(dnsapi.dll)");
    if (!hd) return;

    typedef LONG (WINAPI *fn_qex)(TEST_DNS_QREQ *, TEST_DNS_QRES *, void *);
    typedef LONG (WINAPI *fn_qex1)(void *);
    typedef void (WINAPI *fn_free)(void *, int);
    fn_qex  pQEx  = (fn_qex)(void *)GetProcAddress(hd, "DnsQueryEx");
    fn_qex1 pQExW = (fn_qex1)(void *)GetProcAddress(hd, "DnsQueryExW");
    fn_qex1 pQExA = (fn_qex1)(void *)GetProcAddress(hd, "DnsQueryExA");
    fn_qex1 pQExU = (fn_qex1)(void *)GetProcAddress(hd, "DnsQueryExUTF8");
    fn_free pFree = (fn_free)(void *)GetProcAddress(hd, "DnsRecordListFree");
    CHECK(pQEx && pQExW && pQExA && pQExU && pFree, "dnsapi exports resolved");
    if (!pQEx || !pQExW || !pQExA || !pQExU || !pFree) return;

    /* 4a. 1-arg @4 DnsQueryExW/A/UTF8 NULL and 256B zeroed-buffer validation (stack-balanced on i386) */
    BYTE zbuf[256];
    memset(zbuf, 0, sizeof(zbuf));
    for (int i = 0; i < 4; i++) {
        CHECK(pQExW(NULL) == ERROR_INVALID_PARAMETER, "DnsQueryExW(NULL)=87");
        CHECK(pQExA(NULL) == ERROR_INVALID_PARAMETER, "DnsQueryExA(NULL)=87");
        CHECK(pQExU(NULL) == ERROR_INVALID_PARAMETER, "DnsQueryExUTF8(NULL)=87");
        CHECK(pQExW(zbuf) == ERROR_INVALID_PARAMETER, "DnsQueryExW(zbuf)=87");
        CHECK(pQExA(zbuf) == ERROR_INVALID_PARAMETER, "DnsQueryExA(zbuf)=87");
        CHECK(pQExU(zbuf) == ERROR_INVALID_PARAMETER, "DnsQueryExUTF8(zbuf)=87");
    }

    /* 4b. Documented 3-arg DnsQueryEx validation */
    TEST_DNS_QREQ rq;
    TEST_DNS_QRES rs;
    memset(&rq, 0, sizeof(rq));
    memset(&rs, 0, sizeof(rs));
    CHECK(pQEx(NULL, &rs, NULL) == ERROR_INVALID_PARAMETER, "DnsQueryEx(NULL, res)=87");
    CHECK(pQEx(&rq, NULL, NULL) == ERROR_INVALID_PARAMETER, "DnsQueryEx(req, NULL)=87");
    CHECK(pQEx(&rq, &rs, NULL)  == ERROR_INVALID_PARAMETER, "DnsQueryEx(ver=0)=87");

    /* 4c. Empty name + NO_WIRE_QUERY */
    rq.Version = 1; rq.QueryName = L""; rq.QueryType = 1; rq.QueryOptions = 0x10;
    rs.Version = 1;
    LONG st = pQEx(&rq, &rs, NULL);
    CHECK(st == 0 && rs.QueryStatus == 0 && rs.pQueryRecords == NULL, "DnsQueryEx(L\"\", NO_WIRE_QUERY)=%ld", (long)st);

    /* 4d. Sync localhost lookup */
    memset(&rq, 0, sizeof(rq));
    memset(&rs, 0, sizeof(rs));
    rq.Version = 1; rq.QueryName = L"localhost"; rq.QueryType = 1;
    rs.Version = 1;
    st = pQEx(&rq, &rs, NULL);
    CHECK(st == 0 && rs.QueryStatus == 0 && rs.pQueryRecords != NULL &&
          rs.pQueryRecords->Data.A == htonl(INADDR_LOOPBACK),
          "DnsQueryEx sync localhost st=%ld recs=%p", (long)st, (void *)rs.pQueryRecords);
    if (rs.pQueryRecords) pFree(rs.pQueryRecords, 1);

    /* 4e. Async localhost lookup + completion callback */
    dns_async_ctx_t actx;
    memset(&actx, 0, sizeof(actx));
    actx.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    memset(&rq, 0, sizeof(rq));
    memset(&rs, 0, sizeof(rs));
    rq.Version = 1; rq.QueryName = L"localhost"; rq.QueryType = 1;
    rq.pQueryCompletionCallback = dns_done_cb;
    rq.pQueryContext = &actx;
    rs.Version = 1;
    BYTE cancel[32] = { 0 };
    st = pQEx(&rq, &rs, cancel);
    CHECK(st == 9506 /* DNS_REQUEST_PENDING */ || st == 0, "DnsQueryEx async st=%ld", (long)st);
    if (st == 9506) {
        CHECK(WaitForSingleObject(actx.ev, 3000) == WAIT_OBJECT_0 && actx.fired && actx.status == 0 &&
              actx.recs != NULL && actx.recs->Data.A == htonl(INADDR_LOOPBACK),
              "DnsQueryEx async callback delivered localhost");
        if (actx.recs) pFree(actx.recs, 1);
    } else if (rs.pQueryRecords) {
        pFree(rs.pQueryRecords, 1);
    }
    if (actx.ev) CloseHandle(actx.ev);
    FreeLibrary(hd);
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    test_ntdll_rtl();
    test_wimgapi_enum();
    test_dnsapi_qex();
    WSACleanup();
    if (g_fail == 0) {
        printf("TEST_FUZZ_F5_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_FUZZ_F5_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
