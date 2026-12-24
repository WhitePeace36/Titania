/*
 * Regression tests for CORE-P2-H7-SWEEP:
 *   MXV-2  (src/util/sd_tail.h): legacy v1 SD tail compatibility + crash-safe v1->v2 upgrade
 *   UNF-7  (src/kernel32_ext.cpp): GetDateFormat/GetTimeFormat(NULL) obey SetTimeZoneInformation (64-bit clock)
 *   H7S-7  (src/kernel32_ext.cpp): GetUserProfileDirectoryW/A & GetAllUsersProfileDirectoryW with >=260-char env
 *   UNF-5  (src/oleaut32_ext.cpp + src/gdi_text.cpp): checked 64-bit DIB stride/size paths (OleLoadPicture + GetGlyphOutline)
 *   H7P-17 (src/odbc32.cpp): SQLGetPrivateProfileStringA bounded/fallible wbuf allocation (no 2x cbRetBuffer OOM/spike)
 *   H7P-18 (src/lzexpand.cpp): LZCopy >2 GiB stream does not overflow signed 32-bit LONG total
 *   H7P-19 (src/gdi_opm_icm_dpi.cpp): GdiGetBitmapBitsSize(biHeight == INT32_MIN) no UB, returns 0 / ERROR_INVALID_PARAMETER
 *   TMR-9  (src/display.cpp): HDR mode override keyed by stable monitor identity, not volatile slot index
 *   TMR-10 (src/kernel32.cpp): GetTimeZoneInformation/GetDynamicTimeZoneInformation invalidate zcache on host tzfile swap
 *   TMR-11 (src/proclist.cpp): tt_listed_handle_table uses monotonic age, not CLOCK_REALTIME create_time delta
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <aclapi.h>
#include <sddl.h>
#include <ole2.h>
#include <olectl.h>
#include <psapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Helpers ---- */
static void host_to_win_path(const char *in, WCHAR *out, size_t cap)
{
    if (in[0] == '/') {
        WCHAR *p = out;
        if (cap < 4) { if (cap) out[0] = 0; return; }
        *p++ = L'Z'; *p++ = L':';
        size_t rem = cap - 3;
        while (*in && rem--) {
            *p++ = (*in == '/') ? L'\\' : (WCHAR)(unsigned char)*in;
            in++;
        }
        *p = 0;
    } else {
        MultiByteToWideChar(CP_UTF8, 0, in, -1, out, (int)cap);
    }
}

static BOOL get_rundir_w(const char *arg_rundir, WCHAR *out, size_t cap)
{
    if (arg_rundir && arg_rundir[0]) {
        host_to_win_path(arg_rundir, out, cap);
        return TRUE;
    }
    char env[MAX_PATH * 2];
    DWORD n = GetEnvironmentVariableA("XDG_RUNTIME_DIR", env, sizeof env);
    if (!n || n >= sizeof env) return FALSE;
    host_to_win_path(env, out, cap);
    return TRUE;
}

/* ---- 1. MXV-2: legacy v1 SD tail read + enforcement + v1->v2 upgrade ---- */
static BOOL find_newest_file_in_dir(const WCHAR *dir, WCHAR *out_path, size_t cap, DWORD min_size)
{
    WCHAR pat[1024];
    swprintf(pat, 1024, L"%ls\\*", dir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    BOOL found = FALSE;
    ULONGLONG best_time = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (fd.nFileSizeLow < min_size && fd.nFileSizeHigh == 0) continue;
        ULONGLONG t = ((ULONGLONG)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
        if (!found || t >= best_time) {
            best_time = t;
            swprintf(out_path, cap, L"%ls\\%ls", dir, fd.cFileName);
            found = TRUE;
        }
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return found;
}

static void test_mxv2(const char *arg_rundir)
{
    WCHAR rundir[1024];
    if (!get_rundir_w(arg_rundir, rundir, 1024)) {
        CHECK(0, "MXV-2: could not locate XDG_RUNTIME_DIR");
        return;
    }
    WCHAR jobdir[1024];
    swprintf(jobdir, 1024, L"%ls\\titania-jobs", rundir);

    PSECURITY_DESCRIPTOR sd_allow = NULL, sd_deny = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;GA;;;WD)", SDDL_REVISION_1, &sd_allow, NULL),
          "MXV-2: build allow SD");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P", SDDL_REVISION_1, &sd_deny, NULL),
          "MXV-2: build deny SD");
    if (!sd_allow || !sd_deny) return;

    SECURITY_ATTRIBUTES sa = { sizeof sa, sd_allow, FALSE };
    WCHAR jname[128];
    swprintf(jname, 128, L"Local\\mxv2_job_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hJob = CreateJobObjectW(&sa, jname);
    CHECK(hJob != NULL, "MXV-2: CreateJobObjectW err=%lu", (unsigned long)GetLastError());
    if (!hJob) { LocalFree(sd_allow); LocalFree(sd_deny); return; }

    /* Find the newly created backing file in titania-jobs/ (size > 4096 because it has an SD tail). */
    WCHAR jobfile[1024] = { 0 };
    CHECK(find_newest_file_in_dir(jobdir, jobfile, 1024, 4097), "MXV-2: find job shm file in %ls", jobdir);
    if (jobfile[0]) {
        /* Read current v2 tail at offset 4096: [uint32_t n][uint32_t place][sd bytes at 4096+8+place*0x20100] */
        HANDLE hf = CreateFileW(jobfile, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "MXV-2: open job file err=%lu", (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            uint32_t hdr[2] = { 0, 0 };
            DWORD rd = 0, wr = 0;
            LARGE_INTEGER pos;
            pos.QuadPart = 4096;
            CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN), "MXV-2: seek 4096");
            CHECK(ReadFile(hf, hdr, sizeof hdr, &rd, NULL) && rd == 8, "MXV-2: read v2 header");
            CHECK(hdr[0] >= 20 && hdr[0] <= 4096 && hdr[1] <= 1, "MXV-2: v2 header n=%u place=%u", hdr[0], hdr[1]);
            BYTE sd_bytes[4096];
            if (hdr[0] >= 20 && hdr[0] <= sizeof sd_bytes && hdr[1] <= 1) {
                pos.QuadPart = 4096 + 8 + (LONGLONG)hdr[1] * 0x20100LL;
                CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) && ReadFile(hf, sd_bytes, hdr[0], &rd, NULL) && rd == hdr[0],
                      "MXV-2: read v2 sd bytes");
                /* Rewrite offset 4096 in legacy v1 format: [uint32_t n][sd bytes at +4], no place word! */
                pos.QuadPart = 4096;
                CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN), "MXV-2: seek v1 write");
                CHECK(WriteFile(hf, &hdr[0], 4, &wr, NULL) && wr == 4, "MXV-2: write v1 len");
                CHECK(WriteFile(hf, sd_bytes, hdr[0], &wr, NULL) && wr == hdr[0], "MXV-2: write v1 sd");
                CHECK(SetEndOfFile(hf), "MXV-2: truncate to v1 size");
                FlushFileBuffers(hf);

                /* 1) Legacy v1 allow-Everyone SD must open successfully (golden returns ERROR_ACCESS_DENIED!). */
                SetLastError(0);
                HANDLE hOpen = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, jname);
                CHECK(hOpen != NULL, "MXV-2: OpenJobObjectW on legacy v1 allow SD failed err=%lu", (unsigned long)GetLastError());
                if (hOpen) CloseHandle(hOpen);

                /* 2) Legacy v1 deny-all SD (empty DACL) must STILL be enforced (ERROR_ACCESS_DENIED). */
                DWORD deny_len = GetSecurityDescriptorLength(sd_deny);
                pos.QuadPart = 4096;
                CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) &&
                      WriteFile(hf, &deny_len, 4, &wr, NULL) && wr == 4 &&
                      WriteFile(hf, sd_deny, deny_len, &wr, NULL) && wr == deny_len &&
                      SetEndOfFile(hf), "MXV-2: write v1 deny SD (len=%lu)", (unsigned long)deny_len);
                FlushFileBuffers(hf);
                SetLastError(0);
                HANDLE hDenied = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, jname);
                CHECK(hDenied == NULL && GetLastError() == ERROR_ACCESS_DENIED,
                      "MXV-2: v1 deny SD must fail with 5, got h=%p err=%lu", hDenied, (unsigned long)GetLastError());
                if (hDenied) CloseHandle(hDenied);

                /* 3) Updating SD via SetKernelObjectSecurity upgrades v1 -> v2 cleanly and re-allows open. */
                CHECK(SetKernelObjectSecurity(hJob, DACL_SECURITY_INFORMATION, sd_allow),
                      "MXV-2: SetKernelObjectSecurity upgrade v1->v2 err=%lu", (unsigned long)GetLastError());
                HANDLE hUp = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, jname);
                CHECK(hUp != NULL, "MXV-2: OpenJobObjectW after v1->v2 upgrade err=%lu", (unsigned long)GetLastError());
                if (hUp) CloseHandle(hUp);

                /* 4) Legacy v1 4-byte zero length tail (no SD) must return "no SD" (allowed, not TT_SD_NOBODY). */
                uint32_t zero_len = 0;
                pos.QuadPart = 4096;
                CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN) &&
                      WriteFile(hf, &zero_len, 4, &wr, NULL) && wr == 4 &&
                      SetEndOfFile(hf), "MXV-2: write v1 4-byte zero tail");
                FlushFileBuffers(hf);
                HANDLE hZero = OpenJobObjectW(JOB_OBJECT_ALL_ACCESS, FALSE, jname);
                CHECK(hZero != NULL, "MXV-2: OpenJobObjectW on v1 4-byte zero tail err=%lu", (unsigned long)GetLastError());
                if (hZero) CloseHandle(hZero);
            }
            CloseHandle(hf);
        }
    }

    CloseHandle(hJob);
    LocalFree(sd_allow);
    LocalFree(sd_deny);
}

/* ---- 2. UNF-7: GetDateFormatW / GetTimeFormatW (NULL time) obey SetTimeZoneInformation ---- */
static void test_unf7(void)
{
    TIME_ZONE_INFORMATION orig;
    DWORD orig_id = GetTimeZoneInformation(&orig);
    CHECK(orig_id != TIME_ZONE_ID_INVALID, "UNF-7: save original TZ");

    TIME_ZONE_INFORMATION tz_utc = { 0 };
    tz_utc.Bias = 0;
    wcscpy(tz_utc.StandardName, L"UTC");
    wcscpy(tz_utc.DaylightName, L"UTC");
    CHECK(SetTimeZoneInformation(&tz_utc), "UNF-7: SetTimeZoneInformation(UTC) err=%lu", (unsigned long)GetLastError());

    SYSTEMTIME st1a, st1b;
    WCHAR t1[32] = { 0 }, d1[32] = { 0 };
    GetLocalTime(&st1a);
    CHECK(GetTimeFormatW(LOCALE_INVARIANT, 0, NULL, L"HH", t1, 32) > 0, "UNF-7: GetTimeFormatW(UTC)");
    CHECK(GetDateFormatW(LOCALE_INVARIANT, 0, NULL, L"yyyy-MM-dd", d1, 32) > 0, "UNF-7: GetDateFormatW(UTC)");
    GetLocalTime(&st1b);
    int h1 = _wtoi(t1);
    CHECK(h1 == st1a.wHour || h1 == st1b.wHour, "UNF-7: UTC hour fmt=%d local=%u/%u", h1, st1a.wHour, st1b.wHour);

    TIME_ZONE_INFORMATION tz_p6 = { 0 };
    tz_p6.Bias = -360; /* UTC+6 */
    wcscpy(tz_p6.StandardName, L"UTC+6");
    wcscpy(tz_p6.DaylightName, L"UTC+6");
    CHECK(SetTimeZoneInformation(&tz_p6), "UNF-7: SetTimeZoneInformation(UTC+6) err=%lu", (unsigned long)GetLastError());

    SYSTEMTIME st2a, st2b;
    WCHAR t2[32] = { 0 };
    GetLocalTime(&st2a);
    CHECK(GetTimeFormatW(LOCALE_INVARIANT, 0, NULL, L"HH", t2, 32) > 0, "UNF-7: GetTimeFormatW(UTC+6)");
    GetLocalTime(&st2b);
    int h2 = _wtoi(t2);
    CHECK(h2 == st2a.wHour || h2 == st2b.wHour, "UNF-7: UTC+6 hour fmt=%d local=%u/%u", h2, st2a.wHour, st2b.wHour);

    int diff = (h2 - h1 + 24) % 24;
    CHECK(diff == 6 || diff == 7, "UNF-7: GetTimeFormatW(NULL) ignored SetTimeZoneInformation: h1=%d h2=%d diff=%d", h1, h2, diff);

    /* Restore original TZ */
    if (orig_id != TIME_ZONE_ID_INVALID) SetTimeZoneInformation(&orig);
}

/* ---- 3. H7S-7: GetUserProfileDirectoryW/A & GetAllUsersProfileDirectoryW with >=260-char env ---- */
static void test_h7s7(void)
{
    HMODULE hUE = LoadLibraryA("userenv.dll");
    CHECK(hUE != NULL, "H7S-7: LoadLibrary userenv.dll");
    if (!hUE) return;
    typedef BOOL (WINAPI *gupdw_t)(HANDLE, LPWSTR, LPDWORD);
    typedef BOOL (WINAPI *gupda_t)(HANDLE, LPSTR, LPDWORD);
    typedef BOOL (WINAPI *gaupdw_t)(LPWSTR, LPDWORD);
    gupdw_t pW = (gupdw_t)GetProcAddress(hUE, "GetUserProfileDirectoryW");
    gupda_t pA = (gupda_t)GetProcAddress(hUE, "GetUserProfileDirectoryA");
    gaupdw_t pAll = (gaupdw_t)GetProcAddress(hUE, "GetAllUsersProfileDirectoryW");
    CHECK(pW && pA && pAll, "H7S-7: resolve userenv exports");
    if (!pW || !pA || !pAll) return;

    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok), "H7S-7: OpenProcessToken");
    if (!tok) return;

    WCHAR orig_up[2048] = { 0 }, orig_all[2048] = { 0 };
    DWORD orig_up_n = GetEnvironmentVariableW(L"USERPROFILE", orig_up, 2048);
    DWORD orig_all_n = GetEnvironmentVariableW(L"ALLUSERSPROFILE", orig_all, 2048);

    WCHAR long_up[400];
    char long_up_a[400];
    wcscpy(long_up, L"C:\\Users\\long_");
    strcpy(long_up_a, "C:\\Users\\long_");
    while (wcslen(long_up) < 320) {
        size_t l = wcslen(long_up);
        long_up[l] = L'x'; long_up[l + 1] = 0;
        long_up_a[l] = 'x'; long_up_a[l + 1] = 0;
    }
    CHECK(SetEnvironmentVariableW(L"USERPROFILE", long_up), "H7S-7: set long USERPROFILE");

    DWORD sz = 0;
    SetLastError(0);
    BOOL ok = pW(tok, NULL, &sz);
    CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 321,
          "H7S-7: query size ok=%d err=%lu sz=%lu", ok, (unsigned long)GetLastError(), (unsigned long)sz);

    WCHAR wbuf[512] = { 0 };
    sz = 512;
    ok = pW(tok, wbuf, &sz);
    CHECK(ok && sz == 321 && wcscmp(wbuf, long_up) == 0,
          "H7S-7: GetUserProfileDirectoryW ok=%d err=%lu sz=%lu", ok, (unsigned long)GetLastError(), (unsigned long)sz);

    char abuf[512] = { 0 };
    DWORD asz = 512;
    ok = pA(tok, abuf, &asz);
    CHECK(ok && asz == 321 && strcmp(abuf, long_up_a) == 0,
          "H7S-7: GetUserProfileDirectoryA ok=%d err=%lu sz=%lu", ok, (unsigned long)GetLastError(), (unsigned long)asz);

    /* Also test GetAllUsersProfileDirectoryW with >=260-char ALLUSERSPROFILE */
    CHECK(SetEnvironmentVariableW(L"ALLUSERSPROFILE", long_up), "H7S-7: set long ALLUSERSPROFILE");
    wbuf[0] = 0;
    sz = 512;
    ok = pAll(wbuf, &sz);
    CHECK(ok && sz == 321 && wcscmp(wbuf, long_up) == 0,
          "H7S-7: GetAllUsersProfileDirectoryW ok=%d err=%lu sz=%lu", ok, (unsigned long)GetLastError(), (unsigned long)sz);

    SetEnvironmentVariableW(L"USERPROFILE", orig_up_n ? orig_up : NULL);
    SetEnvironmentVariableW(L"ALLUSERSPROFILE", orig_all_n ? orig_all : NULL);
    CloseHandle(tok);
}

/* ---- 4. UNF-5: oleaut32_ext (gdip_bitmap_to_dib) + gdi_text (GetGlyphOutlineW) ---- */
static void test_unf5(void)
{
    /* gdi_text: GetGlyphOutlineW mono (GGO_BITMAP=1) & gray8 (GGO_GRAY8_BITMAP=6) */
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "UNF-5: CreateCompatibleDC");
    if (hdc) {
        HFONT hf = CreateFontW(-24, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                               DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Arial");
        HGDIOBJ oldf = hf ? SelectObject(hdc, hf) : NULL;
        MAT2 mat = { {0, 1}, {0, 0}, {0, 0}, {0, 1} };
        GLYPHMETRICS gm;
        DWORD sz1 = GetGlyphOutlineW(hdc, L'A', GGO_BITMAP, &gm, 0, NULL, &mat);
        CHECK(sz1 != GDI_ERROR && sz1 > 0 && sz1 < 65536, "UNF-5: GetGlyphOutlineW mono sz=%lu", (unsigned long)sz1);
        if (sz1 != GDI_ERROR && sz1 > 0 && sz1 < 65536) {
            BYTE *buf = (BYTE *)calloc(1, sz1);
            DWORD r1 = GetGlyphOutlineW(hdc, L'A', GGO_BITMAP, &gm, sz1, buf, &mat);
            CHECK(r1 == sz1, "UNF-5: GetGlyphOutlineW mono read r=%lu sz=%lu", (unsigned long)r1, (unsigned long)sz1);
            free(buf);
        }
        DWORD sz6 = GetGlyphOutlineW(hdc, L'A', GGO_GRAY8_BITMAP, &gm, 0, NULL, &mat);
        CHECK(sz6 != GDI_ERROR && sz6 > 0 && sz6 < 65536, "UNF-5: GetGlyphOutlineW gray8 sz=%lu", (unsigned long)sz6);
        if (sz6 != GDI_ERROR && sz6 > 0 && sz6 < 65536) {
            BYTE *buf = (BYTE *)calloc(1, sz6);
            DWORD r6 = GetGlyphOutlineW(hdc, L'A', GGO_GRAY8_BITMAP, &gm, sz6, buf, &mat);
            CHECK(r6 == sz6, "UNF-5: GetGlyphOutlineW gray8 read r=%lu sz=%lu", (unsigned long)r6, (unsigned long)sz6);
            free(buf);
        }
        if (oldf) SelectObject(hdc, oldf);
        if (hf) DeleteObject(hf);
        DeleteDC(hdc);
    }

    /* oleaut32_ext: OleLoadPicture on valid 1x1 24bpp PNG & 1x1 indexed GIF (exercises gdip_bitmap_to_dib) */
    static const BYTE gif_1x1[35] = {
        'G','I','F','8','9','a', 1,0, 1,0, 0x80, 0, 0,
        0xFF,0x00,0x00, 0x00,0x00,0x00,
        0x2C, 0,0, 0,0, 1,0, 1,0, 0,
        2, 2, 0x44, 0x01, 0, 0x3B
    };
    CoInitialize(NULL);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof gif_1x1);
    if (hg) {
        void *p = GlobalLock(hg);
        memcpy(p, gif_1x1, sizeof gif_1x1);
        GlobalUnlock(hg);
        IStream *stm = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(hg, TRUE, &stm)) && stm) {
            IPicture *pic = NULL;
            HRESULT hr = OleLoadPicture(stm, (LONG)sizeof gif_1x1, FALSE, &IID_IPicture, (void **)&pic);
            CHECK(SUCCEEDED(hr) && pic != NULL, "UNF-5: OleLoadPicture(1x1 GIF) hr=0x%lx", (unsigned long)hr);
            if (pic) {
                OLE_HANDLE hbm = 0;
                CHECK(SUCCEEDED(pic->lpVtbl->get_Handle(pic, &hbm)) && hbm != 0, "UNF-5: IPicture::get_Handle");
                pic->lpVtbl->Release(pic);
            }
            stm->lpVtbl->Release(stm);
        } else {
            GlobalFree(hg);
        }
    }
    CoUninitialize();
}

/* ---- 5. H7P-17: SQLGetPrivateProfileStringA bounded/fallible allocation ---- */
static void test_h7p17(void)
{
    HMODULE hOdbc = LoadLibraryA("odbccp32.dll");
    CHECK(hOdbc != NULL, "H7P-17: LoadLibrary odbccp32.dll");
    if (!hOdbc) return;
    typedef int (WINAPI *sgpps_t)(LPCSTR, LPCSTR, LPCSTR, LPSTR, int, LPCSTR);
    sgpps_t pGet = (sgpps_t)GetProcAddress(hOdbc, "SQLGetPrivateProfileString");
    CHECK(pGet != NULL, "H7P-17: resolve SQLGetPrivateProfileString");
    if (!pGet) return;

    /* Normal small buffer and truncation check */
    char small_buf[32] = { 0 };
    int r1 = pGet("NoSect_H7P17", "NoKey_H7P17", "abcdef", small_buf, sizeof small_buf, "h7p17_nonexistent.ini");
    CHECK(r1 == 6 && strcmp(small_buf, "abcdef") == 0, "H7P-17: small default r=%d '%s'", r1, small_buf);
    int r2 = pGet("NoSect_H7P17", "NoKey_H7P17", "abcdef", small_buf, 4, "h7p17_nonexistent.ini");
    CHECK(r2 == 3 && strcmp(small_buf, "abc") == 0, "H7P-17: trunc r=%d '%s'", r2, small_buf);

    /* Huge buffer (64 MiB): pre-fault guest buffer so PeakWorkingSetSize delta measures ONLY ODBC internal alloc! */
    const SIZE_T big_sz = 64u * 1024u * 1024u;
    char *big = (char *)VirtualAlloc(NULL, big_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big != NULL, "H7P-17: VirtualAlloc 64 MiB");
    if (big) {
        memset(big, 0, big_sz);
        PROCESS_MEMORY_COUNTERS pmc_before = { sizeof pmc_before }, pmc_after = { sizeof pmc_after };
        BOOL got_before = GetProcessMemoryInfo(GetCurrentProcess(), &pmc_before, sizeof pmc_before);
        int r3 = pGet("NoSect_H7P17", "NoKey_H7P17", "h7p17_ok", big, (int)big_sz, "h7p17_nonexistent.ini");
        BOOL got_after = GetProcessMemoryInfo(GetCurrentProcess(), &pmc_after, sizeof pmc_after);
        CHECK(r3 == 8 && strcmp(big, "h7p17_ok") == 0, "H7P-17: large buffer r=%d '%s'", r3, big);
        if (got_before && got_after) {
            SIZE_T delta = pmc_after.PeakWorkingSetSize > pmc_before.PeakWorkingSetSize
                           ? (pmc_after.PeakWorkingSetSize - pmc_before.PeakWorkingSetSize) : 0;
            CHECK(delta < 16u * 1024u * 1024u,
                  "H7P-17: PeakWorkingSetSize spiked by %lu MiB (2x cbRetBuffer alloc!)",
                  (unsigned long)(delta / (1024u * 1024u)));
        }
        VirtualFree(big, 0, MEM_RELEASE);
    }
}

/* ---- 6. H7P-18: LZCopy >2 GiB sparse stream does not overflow signed 32-bit LONG total ---- */
static void test_h7p18(void)
{
    HMODULE hLz = LoadLibraryA("lz32.dll");
    CHECK(hLz != NULL, "H7P-18: LoadLibrary lz32.dll");
    if (!hLz) return;
    typedef LONG (WINAPI *lzcopy_t)(INT, INT);
    lzcopy_t pLZCopy = (lzcopy_t)GetProcAddress(hLz, "LZCopy");
    CHECK(pLZCopy != NULL, "H7P-18: resolve LZCopy");
    if (!pLZCopy) return;

    WCHAR tmpdir[MAX_PATH], srcpath[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "H7P-18: GetTempPathW");
    swprintf(srcpath, MAX_PATH, L"%lsh7p18_sparse_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE hSrc = CreateFileW(srcpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hSrc != INVALID_HANDLE_VALUE, "H7P-18: create sparse src err=%lu", (unsigned long)GetLastError());
    if (hSrc == INVALID_HANDLE_VALUE) return;

    DWORD bytes_ret = 0;
    DeviceIoControl(hSrc, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &bytes_ret, NULL);
    LARGE_INTEGER sz;
    sz.QuadPart = 0x80001000LL; /* 2 GiB + 4 KiB: overflows signed 32-bit LONG! */
    CHECK(SetFilePointerEx(hSrc, sz, NULL, FILE_BEGIN) && SetEndOfFile(hSrc),
          "H7P-18: set sparse size 2GiB+4K err=%lu", (unsigned long)GetLastError());
    sz.QuadPart = 0;
    SetFilePointerEx(hSrc, sz, NULL, FILE_BEGIN);

    HANDLE hNul = CreateFileA("NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hNul != INVALID_HANDLE_VALUE, "H7P-18: open NUL err=%lu", (unsigned long)GetLastError());
    if (hNul != INVALID_HANDLE_VALUE) {
        LONG copied = pLZCopy((INT)(INT_PTR)hSrc, (INT)(INT_PTR)hNul);
        CHECK(copied == INT32_MAX, "H7P-18: LZCopy(>2GiB) returned %ld (expected INT32_MAX=%ld, overflow if <0)",
              (long)copied, (long)INT32_MAX);
        CloseHandle(hNul);
    }
    CloseHandle(hSrc);
    DeleteFileW(srcpath);
}

/* ---- 7. H7P-19: GdiGetBitmapBitsSize(biHeight == INT32_MIN) ---- */
static void test_h7p19(void)
{
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    CHECK(hGdi != NULL, "H7P-19: gdi32");
    if (!hGdi) return;
    typedef DWORD (WINAPI *ggbbs_t)(const BITMAPINFO *);
    ggbbs_t pFn = (ggbbs_t)GetProcAddress(hGdi, "GdiGetBitmapBitsSize");
    CHECK(pFn != NULL, "H7P-19: resolve GdiGetBitmapBitsSize");
    if (!pFn) return;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 1;
    bmi.bmiHeader.biHeight = INT32_MIN;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 8;
    bmi.bmiHeader.biCompression = BI_RGB;

    SetLastError(0);
    DWORD r = pFn(&bmi);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H7P-19: biHeight=INT32_MIN r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());

    bmi.bmiHeader.biHeight = -10;
    r = pFn(&bmi);
    CHECK(r == 40, "H7P-19: biHeight=-10 r=%lu (expected 40)", (unsigned long)r);

    bmi.bmiHeader.biHeight = -INT32_MAX;
    SetLastError(0);
    r = pFn(&bmi);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "H7P-19: biHeight=-INT32_MAX r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());
}

/* ---- 8. TMR-10: GetTimeZoneInformation / GetDynamicTimeZoneInformation zcache invalidation on /etc/localtime ---- */
static volatile LONG g_tmr10_stop = 0;
static volatile LONG g_tmr10_bad = 0;
static DWORD WINAPI tmr10_reader_thread(LPVOID unused)
{
    (void)unused;
    while (!InterlockedCompareExchange(&g_tmr10_stop, 0, 0)) {
        TIME_ZONE_INFORMATION tz = { 0 };
        DWORD id = GetTimeZoneInformation(&tz);
        if (id == TIME_ZONE_ID_INVALID || (tz.Bias != 0 && tz.Bias != -540)) {
            InterlockedIncrement(&g_tmr10_bad);
        }
    }
    return 0;
}

static BOOL overwrite_file_bump_mtime(const WCHAR *src, const WCHAR *dst, ULONGLONG bump_100ns)
{
    HANDLE hs = CreateFileW(src, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hs == INVALID_HANDLE_VALUE) return FALSE;
    BYTE data[4096];
    DWORD rd = 0;
    BOOL ok = ReadFile(hs, data, sizeof data, &rd, NULL) && rd > 0;
    CloseHandle(hs);
    if (!ok) return FALSE;

    HANDLE hd = CreateFileW(dst, GENERIC_WRITE | FILE_WRITE_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hd == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    LARGE_INTEGER z = { 0 };
    FILETIME ft = { 0 };
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    u.QuadPart += bump_100ns;
    ft.dwLowDateTime = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    ok = SetFilePointerEx(hd, z, NULL, FILE_BEGIN) &&
         WriteFile(hd, data, rd, &wr, NULL) && wr == rd &&
         SetEndOfFile(hd) &&
         SetFileTime(hd, NULL, &ft, &ft);
    FlushFileBuffers(hd);
    CloseHandle(hd);
    return ok;
}

static void test_tmr10(const char *arg_tzfile)
{
    if (!arg_tzfile || !arg_tzfile[0]) {
        CHECK(0, "TMR-10: missing --tzfile argument");
        return;
    }
    WCHAR tzfile[1024];
    host_to_win_path(arg_tzfile, tzfile, 1024);

    TIME_ZONE_INFORMATION tz1 = { 0 };
    DYNAMIC_TIME_ZONE_INFORMATION dtz1 = { 0 };
    CHECK(GetTimeZoneInformation(&tz1) != TIME_ZONE_ID_INVALID, "TMR-10: initial GetTimeZoneInformation");
    CHECK(GetDynamicTimeZoneInformation(&dtz1) != TIME_ZONE_ID_INVALID, "TMR-10: initial GetDynamicTimeZoneInformation");
    CHECK(tz1.Bias == 0 && dtz1.Bias == 0, "TMR-10: initial UTC Bias=%ld / %ld (expected 0)", (long)tz1.Bias, (long)dtz1.Bias);

    /* Concurrent reader thread verifies no transient invalid bias or environ/tzset race during /etc/localtime swap. */
    g_tmr10_stop = 0;
    g_tmr10_bad = 0;
    HANDLE hThr = CreateThread(NULL, 0, tmr10_reader_thread, NULL, 0, NULL);
    CHECK(hThr != NULL, "TMR-10: CreateThread reader");

    /* Update bind-mounted /etc/localtime target to Asia/Tokyo (UTC+9 -> Bias = -540) */
    CHECK(overwrite_file_bump_mtime(L"Z:\\usr\\share\\zoneinfo\\Asia\\Tokyo", tzfile, 100000000ULL),
          "TMR-10: overwrite /etc/localtime with Tokyo err=%lu", (unsigned long)GetLastError());

    /* Immediately query while 60s zcache is warm! */
    TIME_ZONE_INFORMATION tz2 = { 0 };
    DYNAMIC_TIME_ZONE_INFORMATION dtz2 = { 0 };
    CHECK(GetTimeZoneInformation(&tz2) != TIME_ZONE_ID_INVALID, "TMR-10: after-swap GetTimeZoneInformation");
    CHECK(GetDynamicTimeZoneInformation(&dtz2) != TIME_ZONE_ID_INVALID, "TMR-10: after-swap GetDynamicTimeZoneInformation");
    CHECK(tz2.Bias == -540 && dtz2.Bias == -540,
          "TMR-10: stale zcache after /etc/localtime swap! tz2.Bias=%ld dtz2.Bias=%ld (expected -540)",
          (long)tz2.Bias, (long)dtz2.Bias);

    /* Swap back to UTC and verify second invalidation works too */
    CHECK(overwrite_file_bump_mtime(L"Z:\\usr\\share\\zoneinfo\\UTC", tzfile, 200000000ULL),
          "TMR-10: overwrite /etc/localtime back to UTC err=%lu", (unsigned long)GetLastError());
    TIME_ZONE_INFORMATION tz3 = { 0 };
    CHECK(GetTimeZoneInformation(&tz3) != TIME_ZONE_ID_INVALID && tz3.Bias == 0,
          "TMR-10: after-restore Bias=%ld (expected 0)", (long)tz3.Bias);

    InterlockedExchange(&g_tmr10_stop, 1);
    if (hThr) {
        WaitForSingleObject(hThr, 5000);
        CloseHandle(hThr);
    }
    CHECK(g_tmr10_bad == 0, "TMR-10: concurrent reader saw %ld invalid/transient bias values", (long)g_tmr10_bad);
}

/* ---- 9. TMR-11: tt_listed_handle_table monotonic age (immune to CLOCK_REALTIME shift) ---- */
typedef struct {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} SYS_HANDLE_EX_ENTRY;

typedef struct {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYS_HANDLE_EX_ENTRY Handles[1];
} SYS_HANDLE_EX_INFO;

static BOOL find_child_proclist_entry(const WCHAR *rundir, DWORD child_pid, WCHAR *out_path, size_t cap)
{
    DWORD cand[2] = { child_pid >= 8u ? (child_pid / 4u - 1u) : 0u, child_pid };
    WCHAR pat[1024];
    swprintf(pat, 1024, L"%ls\\titania-*", rundir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    BOOL found = FALSE;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        for (int ci = 0; ci < 2 && !found; ci++) {
            if (!cand[ci]) continue;
            WCHAR ppat[1024];
            swprintf(ppat, 1024, L"%ls\\%ls\\procs\\%lu-*", rundir, fd.cFileName, (unsigned long)cand[ci]);
            WIN32_FIND_DATAW pfd;
            HANDLE phf = FindFirstFileW(ppat, &pfd);
            if (phf != INVALID_HANDLE_VALUE) {
                do {
                    size_t nl = wcslen(pfd.cFileName);
                    if (nl >= 2 && wcscmp(pfd.cFileName + nl - 2, L".t") == 0) continue;
                    if (wcsstr(pfd.cFileName, L".tmp") || wcsstr(pfd.cFileName, L".ptmp")) continue;
                    swprintf(out_path, cap, L"%ls\\%ls\\procs\\%ls", rundir, fd.cFileName, pfd.cFileName);
                    found = TRUE;
                    break;
                } while (FindNextFileW(phf, &pfd));
                FindClose(phf);
            }
        }
        if (found) break;
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    return found;
}

static BOOL backdate_proclist_created(const WCHAR *path, ULONGLONG delta_100ns)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    char buf[4096];
    DWORD rd = 0;
    BOOL ok = ReadFile(hf, buf, sizeof buf - 1, &rd, NULL) && rd > 0;
    if (!ok) { CloseHandle(hf); return FALSE; }
    buf[rd] = 0;
    char *p = strstr(buf, "created=");
    if (!p) { CloseHandle(hf); return FALSE; }
    char *val = p + 8;
    char *nl = strchr(val, '\n');
    if (!nl) { CloseHandle(hf); return FALSE; }
    ULONGLONG ct = _strtoui64(val, NULL, 10);
    if (ct <= delta_100ns) { CloseHandle(hf); return FALSE; }
    ULONGLONG new_ct = ct - delta_100ns;
    char out[4096];
    int n = snprintf(out, sizeof out, "%.*s%llu%s", (int)(val - buf), buf, (unsigned long long)new_ct, nl);
    if (n <= 0 || (size_t)n >= sizeof out) { CloseHandle(hf); return FALSE; }
    LARGE_INTEGER z = { 0 };
    DWORD wr = 0;
    ok = SetFilePointerEx(hf, z, NULL, FILE_BEGIN) &&
         WriteFile(hf, out, (DWORD)n, &wr, NULL) && wr == (DWORD)n &&
         SetEndOfFile(hf);
    FlushFileBuffers(hf);
    CloseHandle(hf);
    return ok;
}

static void test_tmr11(const char *arg_rundir)
{
    WCHAR rundir[1024];
    if (!get_rundir_w(arg_rundir, rundir, 1024)) {
        CHECK(0, "TMR-11: could not locate XDG_RUNTIME_DIR");
        return;
    }
    typedef LONG (WINAPI *ntqsi_t)(ULONG, PVOID, ULONG, PULONG);
    ntqsi_t pNtQSI = (ntqsi_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    CHECK(pNtQSI != NULL, "TMR-11: resolve NtQuerySystemInformation");
    if (!pNtQSI) return;

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE hEvt = CreateEventW(&sa, TRUE, FALSE, NULL);
    CHECK(hEvt != NULL, "TMR-11: CreateEventW");
    if (!hEvt) return;

    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64];
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" child_wait %llu", exe, (unsigned long long)(ULONG_PTR)hEvt);

    SetEnvironmentVariableW(L"TITANIA_TEST_HANDLES_DELAY", L"250");
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    BOOL spawned = CreateProcessW(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    SetEnvironmentVariableW(L"TITANIA_TEST_HANDLES_DELAY", NULL);
    CHECK(spawned, "TMR-11: CreateProcessW err=%lu", (unsigned long)GetLastError());
    if (!spawned) { CloseHandle(hEvt); return; }

    /* Backdate child's recorded `created=` FILETIME by 20 s (simulating a +20 s CLOCK_REALTIME NTP step). */
    WCHAR pfile[1024] = { 0 };
    CHECK(find_child_proclist_entry(rundir, pi.dwProcessId, pfile, 1024),
          "TMR-11: find child proclist entry for pid %lu", (unsigned long)pi.dwProcessId);
    if (pfile[0]) {
        CHECK(backdate_proclist_created(pfile, 200000000ULL), "TMR-11: backdate child created=");
    }

    /* Query SystemExtendedHandleInformation (64): must wait for child's handle table instead of giving up! */
    ULONG bufsz = 256u * 1024u;
    BYTE *buf = NULL;
    LONG st = 0;
    for (int tries = 0; tries < 6; tries++) {
        free(buf);
        buf = (BYTE *)malloc(bufsz);
        ULONG retlen = 0;
        st = pNtQSI(64 /* SystemExtendedHandleInformation */, buf, bufsz, &retlen);
        if (st == (LONG)0xC0000004L /* STATUS_INFO_LENGTH_MISMATCH */) {
            bufsz = retlen > bufsz ? retlen + 65536u : bufsz * 2u;
            continue;
        }
        break;
    }
    CHECK(st == 0, "TMR-11: NtQuerySystemInformation(64) st=0x%lx", (unsigned long)st);
    if (st == 0 && buf) {
        const SYS_HANDLE_EX_INFO *info = (const SYS_HANDLE_EX_INFO *)buf;
        ULONG found_handles = 0;
        for (ULONG_PTR i = 0; i < info->NumberOfHandles; i++) {
            if (info->Handles[i].UniqueProcessId == (ULONG_PTR)pi.dwProcessId) found_handles++;
        }
        CHECK(found_handles > 0,
              "TMR-11: child pid=%lu had 0 handles reported (CLOCK_REALTIME shift skipped handle-table wait!)",
              (unsigned long)pi.dwProcessId);
    }
    free(buf);

    SetEvent(hEvt);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hEvt);
}

/* ---- 10. TMR-9: HDR override keyed by stable monitor identity across hot-swap ---- */
typedef struct {
    DISPLAYCONFIG_DEVICE_INFO_HEADER header;
    UINT32 value;
    UINT32 colorEncoding;
    UINT32 bitsPerColorChannel;
} DC_GET_ADV_COLOR;

typedef struct {
    DISPLAYCONFIG_DEVICE_INFO_HEADER header;
    UINT32 value;
} DC_SET_HDR_STATE;

static BOOL write_text_file(const WCHAR *path, const char *txt)
{
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(txt);
    BOOL ok = WriteFile(hf, txt, len, &wr, NULL) && wr == len;
    CloseHandle(hf);
    return ok;
}

static void test_tmr9(const char *arg_drm)
{
    if (!arg_drm || !arg_drm[0]) {
        CHECK(0, "TMR-9: missing drm root argument");
        return;
    }
    WCHAR drm[1024], c0[1024], c0off[1024];
    host_to_win_path(arg_drm, drm, 1024);
    swprintf(c0, 1024, L"%ls\\card0-HEADLESS-1", drm);
    swprintf(c0off, 1024, L"%ls\\card0-HEADLESS-1.off", drm);

    UINT32 np = 0, nm = 0;
    CHECK(GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &np, &nm) == ERROR_SUCCESS && np >= 1,
          "TMR-9: GetDisplayConfigBufferSizes np=%u", np);
    DISPLAYCONFIG_PATH_INFO *pi = (DISPLAYCONFIG_PATH_INFO *)calloc(np, sizeof *pi);
    DISPLAYCONFIG_MODE_INFO *mi = (DISPLAYCONFIG_MODE_INFO *)calloc(nm, sizeof *mi);
    CHECK(QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &np, pi, &nm, mi, NULL) == ERROR_SUCCESS,
          "TMR-9: QueryDisplayConfig");
    LUID luid = pi[0].targetInfo.adapterId;
    UINT32 tid = pi[0].targetInfo.id;

    DC_GET_ADV_COLOR getc;
    memset(&getc, 0, sizeof getc);
    getc.header.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)9; /* GET_ADVANCED_COLOR_INFO */
    getc.header.size = sizeof getc;
    getc.header.adapterId = luid;
    getc.header.id = tid;
    CHECK(DisplayConfigGetDeviceInfo(&getc.header) == ERROR_SUCCESS, "TMR-9: initial GET_ADVANCED_COLOR_INFO");
    CHECK((getc.value & 1u) != 0 && (getc.value & 2u) == 0,
          "TMR-9: initial card0 HDR supported=1 enabled=0, got flags=0x%x", getc.value);

    /* Enable HDR override on card0-HEADLESS-1 */
    DC_SET_HDR_STATE setc;
    memset(&setc, 0, sizeof setc);
    setc.header.type = (DISPLAYCONFIG_DEVICE_INFO_TYPE)16; /* SET_HDR_STATE */
    setc.header.size = sizeof setc;
    setc.header.adapterId = luid;
    setc.header.id = tid;
    setc.value = 1;
    CHECK(DisplayConfigSetDeviceInfo(&setc.header) == ERROR_SUCCESS, "TMR-9: SET_HDR_STATE(1) on card0");

    memset(&getc.value, 0, sizeof getc - sizeof getc.header);
    CHECK(DisplayConfigGetDeviceInfo(&getc.header) == ERROR_SUCCESS && (getc.value & 2u) != 0,
          "TMR-9: card0 HDR enabled after override, flags=0x%x", getc.value);

    /* Hot-swap: unplug card0-HEADLESS-1 so card1-HEADLESS-1 shifts into slot 0, wait past 1s sysfs TTL */
    CHECK(MoveFileW(c0, c0off), "TMR-9: hide card0-HEADLESS-1 err=%lu", (unsigned long)GetLastError());
    Sleep(1100);

    memset(&getc.value, 0, sizeof getc - sizeof getc.header);
    CHECK(DisplayConfigGetDeviceInfo(&getc.header) == ERROR_SUCCESS, "TMR-9: GET_ADVANCED_COLOR_INFO on card1");
    CHECK((getc.value & 1u) != 0 && (getc.value & 2u) == 0,
          "TMR-9: card1 inherited card0's slot-0 HDR override! flags=0x%x (expected supported=1 enabled=0)", getc.value);

    /* Reconnect card0-HEADLESS-1: card0's override must still be preserved! */
    CHECK(MoveFileW(c0off, c0), "TMR-9: restore card0-HEADLESS-1 err=%lu", (unsigned long)GetLastError());
    Sleep(1100);

    memset(&getc.value, 0, sizeof getc - sizeof getc.header);
    CHECK(DisplayConfigGetDeviceInfo(&getc.header) == ERROR_SUCCESS, "TMR-9: GET_ADVANCED_COLOR_INFO back on card0");
    CHECK((getc.value & 2u) != 0,
          "TMR-9: card0 lost its HDR override after reconnect! flags=0x%x", getc.value);

    free(pi);
    free(mi);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "child_wait") == 0) {
        HANDLE h = (HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 10);
        WaitForSingleObject(h, 5000);
        return 0;
    }

    const char *mode = argc > 1 ? argv[1] : "core";
    const char *rundir = NULL;
    const char *tzfile = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--rundir") == 0 && i + 1 < argc) rundir = argv[++i];
        else if (strcmp(argv[i], "--tzfile") == 0 && i + 1 < argc) tzfile = argv[++i];
    }

    if (strcmp(mode, "tmr9") == 0) {
        test_tmr9(argc > 2 ? argv[2] : NULL);
        if (g_fails) { fprintf(stderr, "TEST_CORE_H7_CLEANUP_1440 TMR9 FAILED (%d)\n", g_fails); return 1; }
        printf("TEST_CORE_H7_CLEANUP_1440 TMR9 OK\n");
        return 0;
    }
    if (strcmp(mode, "h7p18") == 0) {
        test_h7p18();
        if (g_fails) { fprintf(stderr, "TEST_CORE_H7_CLEANUP_1440 H7P18 FAILED (%d)\n", g_fails); return 1; }
        printf("TEST_CORE_H7_CLEANUP_1440 H7P18 OK\n");
        return 0;
    }

    test_mxv2(rundir);
    test_unf7();
    test_h7s7();
    test_unf5();
    test_h7p17();
    test_h7p19();
    test_tmr10(tzfile);
    test_tmr11(rundir);

    if (g_fails) {
        fprintf(stderr, "TEST_CORE_H7_CLEANUP_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_CORE_H7_CLEANUP_1440 OK\n");
    return 0;
}
