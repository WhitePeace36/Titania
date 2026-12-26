/*
 * Regression tests for Hunt-9 Wave 4 Batch 4B (H9H-13, H9H-14, H9H-15, H9H-17, CLR-56):
 *  - H9H-13: SetPrinterDataExW/A, SetPrinterDataW, GetPrinterDataExW, DeletePrinterDataExW
 *            bounded key/val probing (page-boundary unterminated strings & bad ptrs) and
 *            16 MiB cb cap returning ERROR_NOT_ENOUGH_MEMORY without OOM abort.
 *  - H9H-14: Trayicon D-Bus disconnect/reconnect without POLLHUP spin (--tray-reconnect):
 *            empty-icons taskbar_waiters reconnect on late bus start, active bus drop+reconnect,
 *            and retry after transient open_icon() failure; plus headless Shell_NotifyIconW sanity.
 *  - H9H-15: StartDocPrinterW/WritePrinter/AbortPrinter print-to-file staging preserves
 *            pre-existing target file contents and does not truncate/unlink on abort;
 *            EndDocPrinter atomically replaces target file; NUL: sink works cleanly.
 *  - H9H-17: 64-bit time (past Y2038) in HTTP cookie expiry & InternetTimeToSystemTimeA,
 *            PDF /CreationDate, and MSI verbose logging timestamps.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    LPWSTR pDocName;
    LPWSTR pOutputFile;
    LPWSTR pDatatype;
} DOC_INFO_1W_;

typedef BOOL  (WINAPI *pOpenPrinterW)(LPWSTR, LPHANDLE, void *);
typedef BOOL  (WINAPI *pClosePrinter)(HANDLE);
typedef DWORD (WINAPI *pSetPrinterDataExW)(HANDLE, LPCWSTR, LPCWSTR, DWORD, LPBYTE, DWORD);
typedef DWORD (WINAPI *pSetPrinterDataExA)(HANDLE, LPCSTR, LPCSTR, DWORD, LPBYTE, DWORD);
typedef DWORD (WINAPI *pSetPrinterDataW)(HANDLE, LPWSTR, DWORD, LPBYTE, DWORD);
typedef DWORD (WINAPI *pGetPrinterDataExW)(HANDLE, LPCWSTR, LPCWSTR, LPDWORD, LPBYTE, DWORD, LPDWORD);
typedef DWORD (WINAPI *pDeletePrinterDataExW)(HANDLE, LPCWSTR, LPCWSTR);
typedef DWORD (WINAPI *pStartDocPrinterW)(HANDLE, DWORD, LPBYTE);
typedef BOOL  (WINAPI *pWritePrinter)(HANDLE, LPVOID, DWORD, LPDWORD);
typedef BOOL  (WINAPI *pEndDocPrinter)(HANDLE);
typedef BOOL  (WINAPI *pAbortPrinter)(HANDLE);

typedef BOOL (WINAPI *pInternetSetCookieW)(LPCWSTR, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pInternetGetCookieW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD);
typedef BOOL (WINAPI *pInternetTimeToSystemTimeA)(LPCSTR, SYSTEMTIME *, DWORD);
typedef BOOL (WINAPI *pInternetTimeFromSystemTimeA)(const SYSTEMTIME *, DWORD, LPSTR, DWORD);

typedef UINT (WINAPI *pMsiEnableLogW)(DWORD, LPCWSTR, DWORD);
typedef UINT (WINAPI *pMsiInstallProductW)(LPCWSTR, LPCWSTR);

typedef struct {
    DWORD cbSize;
    HWND  hWnd;
    UINT  uID;
    UINT  uFlags;
    UINT  uCallbackMessage;
    HICON hIcon;
    WCHAR szTip[64];
} NIDW_V1_;

typedef BOOL (WINAPI *pShell_NotifyIconW)(DWORD, const void *);

static int read_entire_file(const WCHAR *path, char *buf, DWORD cap, DWORD *out_len)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD rd = 0;
    BOOL ok = ReadFile(f, buf, cap, &rd, NULL);
    CloseHandle(f);
    if (!ok) return 0;
    if (out_len) *out_len = rd;
    return 1;
}

static int write_entire_file(const WCHAR *path, const char *data, DWORD len)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(f, data, len, &wr, NULL);
    CloseHandle(f);
    return ok && wr == len;
}

static int count_matching_files(const WCHAR *pattern)
{
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    int n = 0;
    do { n++; } while (FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

static void test_h9h15_print_to_file(HMODULE ws)
{
    pOpenPrinterW OpenPrinterW_ = (pOpenPrinterW)GetProcAddress(ws, "OpenPrinterW");
    pClosePrinter ClosePrinter_ = (pClosePrinter)GetProcAddress(ws, "ClosePrinter");
    pStartDocPrinterW StartDocPrinterW_ = (pStartDocPrinterW)GetProcAddress(ws, "StartDocPrinterW");
    pWritePrinter WritePrinter_ = (pWritePrinter)GetProcAddress(ws, "WritePrinter");
    pEndDocPrinter EndDocPrinter_ = (pEndDocPrinter)GetProcAddress(ws, "EndDocPrinter");
    pAbortPrinter AbortPrinter_ = (pAbortPrinter)GetProcAddress(ws, "AbortPrinter");
    CHECK(OpenPrinterW_ && ClosePrinter_ && StartDocPrinterW_ && WritePrinter_ && EndDocPrinter_ && AbortPrinter_,
          "winspool print exports missing");
    if (!OpenPrinterW_ || !ClosePrinter_ || !StartDocPrinterW_ || !WritePrinter_ || !EndDocPrinter_ || !AbortPrinter_)
        return;

    WCHAR tmpdir[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 64, "GetTempPathW failed");

    WCHAR subdir[MAX_PATH];
    wsprintfW(subdir, L"%sh9w4b_print_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(subdir, NULL);

    WCHAR target[MAX_PATH], fresh[MAX_PATH], stage_glob[MAX_PATH];
    wsprintfW(target, L"%s\\existing.dat", subdir);
    wsprintfW(fresh, L"%s\\fresh.dat", subdir);
    wsprintfW(stage_glob, L"%s\\.tt-print-*", subdir);

    const char *orig = "KEEP-EXISTING-USER-FILE-CONTENT-12345";
    const DWORD orig_len = (DWORD)strlen(orig);
    CHECK(write_entire_file(target, orig, orig_len), "seed existing.dat");

    HANDLE hp = NULL;
    CHECK(OpenPrinterW_((LPWSTR)L"Microsoft Print to PDF", &hp, NULL) && hp, "OpenPrinterW PDF");
    if (!hp) return;

    /* 1. StartDocPrinter + WritePrinter + AbortPrinter MUST NOT truncate or unlink pre-existing file */
    DOC_INFO_1W_ di = { (LPWSTR)L"AbortTest", target, (LPWSTR)L"RAW" };
    DWORD jid = StartDocPrinterW_(hp, 1, (LPBYTE)&di);
    CHECK(jid != 0, "StartDocPrinterW existing (abort) failed err=%lu", (unsigned long)GetLastError());

    char buf[256];
    DWORD rd = 0;
    CHECK(read_entire_file(target, buf, sizeof(buf), &rd) && rd == orig_len && memcmp(buf, orig, orig_len) == 0,
          "H9H-15: StartDocPrinter truncated pre-existing file before commit (rd=%lu)", (unsigned long)rd);

    const char *partial = "PARTIAL-ABORTED-DATA";
    DWORD wr = 0;
    CHECK(WritePrinter_(hp, (LPVOID)partial, (DWORD)strlen(partial), &wr) && wr == strlen(partial),
          "WritePrinter partial failed");
    CHECK(AbortPrinter_(hp), "AbortPrinter failed");

    rd = 0;
    CHECK(read_entire_file(target, buf, sizeof(buf), &rd) && rd == orig_len && memcmp(buf, orig, orig_len) == 0,
          "H9H-15: AbortPrinter destroyed or altered pre-existing user file (rd=%lu)", (unsigned long)rd);
    CHECK(count_matching_files(stage_glob) == 0, "H9H-15: leftover staging temp file after AbortPrinter");

    /* 2. StartDocPrinter + WritePrinter + EndDocPrinter atomically replaces target file */
    di.pDocName = (LPWSTR)L"CommitTest";
    jid = StartDocPrinterW_(hp, 1, (LPBYTE)&di);
    CHECK(jid != 0, "StartDocPrinterW existing (commit) failed");
    const char *final_data = "NEW-FINAL-OUTPUT-67890";
    const DWORD final_len = (DWORD)strlen(final_data);
    wr = 0;
    CHECK(WritePrinter_(hp, (LPVOID)final_data, final_len, &wr) && wr == final_len, "WritePrinter final failed");

    /* Still untouched before EndDocPrinter */
    rd = 0;
    CHECK(read_entire_file(target, buf, sizeof(buf), &rd) && rd == orig_len && memcmp(buf, orig, orig_len) == 0,
          "H9H-15: target modified before EndDocPrinter (rd=%lu)", (unsigned long)rd);

    CHECK(EndDocPrinter_(hp), "EndDocPrinter failed err=%lu", (unsigned long)GetLastError());
    rd = 0;
    CHECK(read_entire_file(target, buf, sizeof(buf), &rd) && rd == final_len && memcmp(buf, final_data, final_len) == 0,
          "H9H-15: EndDocPrinter did not atomically replace target (rd=%lu)", (unsigned long)rd);
    CHECK(count_matching_files(stage_glob) == 0, "H9H-15: leftover staging temp file after EndDocPrinter");

    /* 3. Brand-new non-existent target: AbortPrinter leaves no file; EndDocPrinter creates it */
    DeleteFileW(fresh);
    di.pDocName = (LPWSTR)L"FreshAbort";
    di.pOutputFile = fresh;
    jid = StartDocPrinterW_(hp, 1, (LPBYTE)&di);
    CHECK(jid != 0, "StartDocPrinterW fresh abort failed");
    CHECK(WritePrinter_(hp, (LPVOID)partial, (DWORD)strlen(partial), &wr), "WritePrinter fresh abort failed");
    CHECK(AbortPrinter_(hp), "AbortPrinter fresh failed");
    CHECK(GetFileAttributesW(fresh) == INVALID_FILE_ATTRIBUTES, "H9H-15: AbortPrinter left new target file behind");

    di.pDocName = (LPWSTR)L"FreshCommit";
    jid = StartDocPrinterW_(hp, 1, (LPBYTE)&di);
    CHECK(jid != 0, "StartDocPrinterW fresh commit failed");
    CHECK(WritePrinter_(hp, (LPVOID)final_data, final_len, &wr) && wr == final_len, "WritePrinter fresh commit failed");
    CHECK(EndDocPrinter_(hp), "EndDocPrinter fresh failed");
    rd = 0;
    CHECK(read_entire_file(fresh, buf, sizeof(buf), &rd) && rd == final_len && memcmp(buf, final_data, final_len) == 0,
          "H9H-15: EndDocPrinter fresh target mismatch");

    /* 4. NUL: sink works cleanly */
    di.pDocName = (LPWSTR)L"NulTest";
    di.pOutputFile = (LPWSTR)L"NUL:";
    jid = StartDocPrinterW_(hp, 1, (LPBYTE)&di);
    CHECK(jid != 0, "StartDocPrinterW NUL: failed");
    CHECK(WritePrinter_(hp, (LPVOID)"abc", 3, &wr) && wr == 3, "WritePrinter NUL: failed");
    CHECK(EndDocPrinter_(hp), "EndDocPrinter NUL: failed");

    ClosePrinter_(hp);

    /* 5. GDI PDF /CreationDate sanity (H9H-17) */
    WCHAR pdf_path[MAX_PATH];
    wsprintfW(pdf_path, L"%s\\out.pdf", subdir);
    HDC dc = CreateDCW(L"WINSPOOL", L"Microsoft Print to PDF", NULL, NULL);
    CHECK(dc != NULL, "CreateDCW Print to PDF failed");
    if (dc) {
        DOCINFOW gdi_di;
        memset(&gdi_di, 0, sizeof(gdi_di));
        gdi_di.cbSize = sizeof(gdi_di);
        gdi_di.lpszDocName = L"H9H17PdfDate";
        gdi_di.lpszOutput = pdf_path;
        CHECK(StartDocW(dc, &gdi_di) > 0, "StartDocW PDF failed");
        CHECK(StartPage(dc) > 0, "StartPage PDF failed");
        CHECK(EndPage(dc) > 0, "EndPage PDF failed");
        CHECK(EndDoc(dc) > 0, "EndDoc PDF failed");
        DeleteDC(dc);

        char pdf_buf[4096];
        DWORD pdf_rd = 0;
        CHECK(read_entire_file(pdf_path, pdf_buf, sizeof(pdf_buf) - 1, &pdf_rd) && pdf_rd > 64,
              "H9H-17: read generated PDF failed");
        if (pdf_rd > 64) {
            pdf_buf[pdf_rd] = '\0';
            CHECK(memcmp(pdf_buf, "%PDF-1.4", 8) == 0, "H9H-17: PDF header mismatch");
            const char *cd = strstr(pdf_buf, "/CreationDate (D:");
            CHECK(cd != NULL, "H9H-17: PDF /CreationDate missing");
            if (cd) {
                const char *ts = cd + strlen("/CreationDate (D:");
                int digits_ok = 1;
                for (int i = 0; i < 14; i++) {
                    if (ts[i] < '0' || ts[i] > '9') digits_ok = 0;
                }
                CHECK(digits_ok && ts[14] == 'Z' && ts[0] == '2' && ts[1] == '0',
                      "H9H-17: PDF /CreationDate malformed: %.16s", ts);
            }
        }
        DeleteFileW(pdf_path);
    }

    DeleteFileW(target);
    DeleteFileW(fresh);
    RemoveDirectoryW(subdir);
}

static void test_h9h13_printer_data(HMODULE ws, int run_fault_cases)
{
    pOpenPrinterW OpenPrinterW_ = (pOpenPrinterW)GetProcAddress(ws, "OpenPrinterW");
    pClosePrinter ClosePrinter_ = (pClosePrinter)GetProcAddress(ws, "ClosePrinter");
    pSetPrinterDataExW SetPrinterDataExW_ = (pSetPrinterDataExW)GetProcAddress(ws, "SetPrinterDataExW");
    pSetPrinterDataExA SetPrinterDataExA_ = (pSetPrinterDataExA)GetProcAddress(ws, "SetPrinterDataExA");
    pSetPrinterDataW SetPrinterDataW_ = (pSetPrinterDataW)GetProcAddress(ws, "SetPrinterDataW");
    pGetPrinterDataExW GetPrinterDataExW_ = (pGetPrinterDataExW)GetProcAddress(ws, "GetPrinterDataExW");
    pDeletePrinterDataExW DeletePrinterDataExW_ = (pDeletePrinterDataExW)GetProcAddress(ws, "DeletePrinterDataExW");

    CHECK(SetPrinterDataExW_ && SetPrinterDataExA_ && SetPrinterDataW_ && GetPrinterDataExW_ &&
          DeletePrinterDataExW_, "printer data exports missing");
    if (!OpenPrinterW_ || !ClosePrinter_ || !SetPrinterDataExW_ || !GetPrinterDataExW_) return;

    HANDLE hp = NULL;
    CHECK(OpenPrinterW_((LPWSTR)L"Microsoft Print to PDF", &hp, NULL) && hp, "OpenPrinterW for H9H-13");
    if (!hp) return;

    /* 1. Large cb (> 16 MiB, updated per H18F-14) MUST succeed & round-trip cleanly without OOM abort */
    const DWORD over_cap = 17u * 1024u * 1024u;
    void *big = VirtualAlloc(NULL, over_cap, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc 17 MiB failed");
    if (big) {
        BYTE *bb = (BYTE *)big;
        bb[0] = 0x5Au; bb[over_cap / 2] = 0xA5u; bb[over_cap - 1] = 0x3Cu;
        DWORD rc = SetPrinterDataExW_(hp, L"H9Key", L"BigVal", REG_BINARY, bb, over_cap);
        CHECK(rc == ERROR_SUCCESS,
              "H9H-13: SetPrinterDataExW 17 MiB expected ERROR_SUCCESS, got %lu", (unsigned long)rc);
        DWORD btype = 0, bneed = 0;
        rc = GetPrinterDataExW_(hp, L"H9Key", L"BigVal", &btype, NULL, 0, &bneed);
        CHECK(rc == ERROR_MORE_DATA && btype == REG_BINARY && bneed == over_cap,
              "H9H-13: GetPrinterDataExW 17 MiB query rc=%lu type=%lu need=%lu",
              (unsigned long)rc, (unsigned long)btype, (unsigned long)bneed);
        if (DeletePrinterDataExW_) DeletePrinterDataExW_(hp, L"H9Key", L"BigVal");

        memset(bb, 'M', over_cap - 2);
        bb[over_cap - 2] = '\0';
        bb[over_cap - 1] = '\0';
        rc = SetPrinterDataExA_(hp, "H9Key", "BigValA", REG_MULTI_SZ, bb, over_cap);
        CHECK(rc == ERROR_SUCCESS,
              "H9H-13: SetPrinterDataExA 17 MiB REG_MULTI_SZ expected ERROR_SUCCESS, got %lu", (unsigned long)rc);
        if (DeletePrinterDataExW_) DeletePrinterDataExW_(hp, L"H9Key", L"BigValA");
        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* NULL data with cb > 0 returns ERROR_INVALID_PARAMETER */
    DWORD rc = SetPrinterDataExW_(hp, L"H9Key", L"NullData", REG_BINARY, NULL, over_cap);
    CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: NULL data expected ERROR_INVALID_PARAMETER, got %lu", (unsigned long)rc);

    /* Normal round-trip still works */
    DWORD dw = 0x12345678u, out_dw = 0, type = 0, need = 0;
    rc = SetPrinterDataExW_(hp, L"H9Key", L"GoodVal", REG_DWORD, (LPBYTE)&dw, sizeof(dw));
    CHECK(rc == ERROR_SUCCESS, "SetPrinterDataExW normal failed rc=%lu", (unsigned long)rc);
    rc = GetPrinterDataExW_(hp, L"H9Key", L"GoodVal", &type, (LPBYTE)&out_dw, sizeof(out_dw), &need);
    CHECK(rc == ERROR_SUCCESS && type == REG_DWORD && need == 4 && out_dw == dw,
          "GetPrinterDataExW normal round-trip failed rc=%lu val=0x%lx", (unsigned long)rc, (unsigned long)out_dw);

    if (run_fault_cases) {
        /* 2. Page-boundary unterminated WCHAR/CHAR strings (first 2 bytes readable, followed by PAGE_NOACCESS) */
        char *guard = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(guard != NULL && VirtualAlloc(guard, 4096, MEM_COMMIT, PAGE_READWRITE) == guard,
              "VirtualAlloc page-boundary guard failed");
        if (guard) {
            WCHAR *bad_w = (WCHAR *)(guard + 4096 - 16);
            for (int i = 0; i < 8; i++) bad_w[i] = L'A'; /* no NUL before unmapped page */

            rc = SetPrinterDataExW_(hp, L"H9Key", bad_w, REG_DWORD, (LPBYTE)&dw, sizeof(dw));
            CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: bad val expected 87, got %lu", (unsigned long)rc);

            rc = SetPrinterDataExW_(hp, bad_w, L"V1", REG_DWORD, (LPBYTE)&dw, sizeof(dw));
            CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: bad key expected 87, got %lu", (unsigned long)rc);

            rc = SetPrinterDataExW_(hp, (LPCWSTR)(uintptr_t)0x1234, L"V1", REG_DWORD, (LPBYTE)&dw, sizeof(dw));
            CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: unmapped key expected 87, got %lu", (unsigned long)rc);

            rc = SetPrinterDataW_(hp, bad_w, REG_DWORD, (LPBYTE)&dw, sizeof(dw));
            CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: SetPrinterDataW bad val expected 87, got %lu", (unsigned long)rc);

            rc = GetPrinterDataExW_(hp, bad_w, L"GoodVal", &type, (LPBYTE)&out_dw, sizeof(out_dw), &need);
            CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: GetPrinterDataExW bad key expected 87, got %lu", (unsigned long)rc);

            rc = GetPrinterDataExW_(hp, L"H9Key", bad_w, &type, (LPBYTE)&out_dw, sizeof(out_dw), &need);
            CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: GetPrinterDataExW bad val expected 87, got %lu", (unsigned long)rc);

            if (DeletePrinterDataExW_) {
                rc = DeletePrinterDataExW_(hp, bad_w, L"GoodVal");
                CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: DeletePrinterDataExW bad key expected 87, got %lu", (unsigned long)rc);
                rc = DeletePrinterDataExW_(hp, L"H9Key", bad_w);
                CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: DeletePrinterDataExW bad val expected 87, got %lu", (unsigned long)rc);
            }

            char *bad_a = guard + 4096 - 16;
            memset(bad_a, 'B', 16);
            rc = SetPrinterDataExA_(hp, bad_a, "V1", REG_DWORD, (LPBYTE)&dw, sizeof(dw));
            CHECK(rc == ERROR_INVALID_PARAMETER, "H9H-13: SetPrinterDataExA bad key expected 87, got %lu", (unsigned long)rc);

            VirtualFree(guard, 0, MEM_RELEASE);
        }
    }

    if (DeletePrinterDataExW_) DeletePrinterDataExW_(hp, L"H9Key", L"GoodVal");
    ClosePrinter_(hp);
}

static void test_h9h17_http_and_msi(void)
{
    /* HTTP Y2038 cookie & date parsing */
    HMODULE inet = LoadLibraryW(L"wininet.dll");
    CHECK(inet != NULL, "LoadLibrary wininet.dll failed");
    if (inet) {
        pInternetSetCookieW SetCookieW_ = (pInternetSetCookieW)GetProcAddress(inet, "InternetSetCookieW");
        pInternetGetCookieW GetCookieW_ = (pInternetGetCookieW)GetProcAddress(inet, "InternetGetCookieW");
        pInternetTimeToSystemTimeA TimeToSysA_ = (pInternetTimeToSystemTimeA)GetProcAddress(inet, "InternetTimeToSystemTimeA");
        pInternetTimeFromSystemTimeA TimeFromSysA_ = (pInternetTimeFromSystemTimeA)GetProcAddress(inet, "InternetTimeFromSystemTimeA");
        CHECK(SetCookieW_ && GetCookieW_ && TimeToSysA_ && TimeFromSysA_, "wininet exports missing");

        if (SetCookieW_ && GetCookieW_) {
            const WCHAR *url = L"http://y2038.example.test/path";
            CHECK(SetCookieW_(url, L"c2049", L"alive; Expires=Fri, 01 Jan 2049 00:00:00 GMT"),
                  "H9H-17: InternetSetCookieW 2049 failed err=%lu", (unsigned long)GetLastError());
            CHECK(SetCookieW_(url, L"cmax", L"long; Max-Age=1000000000"),
                  "H9H-17: InternetSetCookieW Max-Age 1e9 failed err=%lu", (unsigned long)GetLastError());
            WCHAR out[512] = { 0 };
            DWORD sz = sizeof(out) / sizeof(out[0]);
            CHECK(GetCookieW_(url, NULL, out, &sz), "H9H-17: InternetGetCookieW failed err=%lu", (unsigned long)GetLastError());
            CHECK(wcsstr(out, L"c2049=alive") != NULL, "H9H-17: 2049 cookie missing");
            CHECK(wcsstr(out, L"cmax=long") != NULL, "H9H-17: Max-Age 1e9 cookie missing");
        }
        if (TimeToSysA_ && TimeFromSysA_) {
            SYSTEMTIME st;
            memset(&st, 0, sizeof(st));
            CHECK(TimeToSysA_("Mon, 15 Mar 2055 12:34:56 GMT", &st, 0), "H9H-17: TimeToSys 2055 failed");
            CHECK(st.wYear == 2055 && st.wMonth == 3 && st.wDay == 15 &&
                  st.wHour == 12 && st.wMinute == 34 && st.wSecond == 56,
                  "H9H-17: TimeToSys 2055 mismatch %u-%u-%u %u:%u:%u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            char fmt[64] = { 0 };
            CHECK(TimeFromSysA_(&st, 0, fmt, sizeof(fmt)), "H9H-17: TimeFromSys 2055 failed");
            CHECK(strstr(fmt, "15 Mar 2055 12:34:56 GMT") != NULL, "H9H-17: TimeFromSys 2055 got '%s'", fmt);

            /* Partial date (n < 4) hits current-time UTC fallback in tt_http_parse_date */
            memset(&st, 0, sizeof(st));
            CHECK(TimeToSysA_("Mon, 15 Mar", &st, 0), "H9H-17: TimeToSys partial date failed");
            CHECK(st.wHour <= 23 && st.wMinute <= 59 && st.wSecond <= 59,
                  "H9H-17: TimeToSys partial time invalid %u:%u:%u", st.wHour, st.wMinute, st.wSecond);
        }
        FreeLibrary(inet);
    }

    /* MSI timestamp logging sanity (msi_package.cpp log_stamp / log_write) */
    HMODULE msi = LoadLibraryW(L"msi.dll");
    CHECK(msi != NULL, "LoadLibrary msi.dll failed");
    if (msi) {
        pMsiEnableLogW MsiEnableLogW_ = (pMsiEnableLogW)GetProcAddress(msi, "MsiEnableLogW");
        pMsiInstallProductW MsiInstallProductW_ = (pMsiInstallProductW)GetProcAddress(msi, "MsiInstallProductW");
        CHECK(MsiEnableLogW_ && MsiInstallProductW_, "msi exports missing");
        if (MsiEnableLogW_ && MsiInstallProductW_) {
            WCHAR tmpdir[MAX_PATH], logp[MAX_PATH];
            GetTempPathW(MAX_PATH, tmpdir);
            wsprintfW(logp, L"%sh9w4b_msi_%lu.log", tmpdir, (unsigned long)GetCurrentProcessId());
            DeleteFileW(logp);
            CHECK(MsiEnableLogW_(0x00001FFF /* INSTALLLOGMODE_VERBOSE */, logp, 0) == ERROR_SUCCESS,
                  "MsiEnableLogW failed");
            (void)MsiInstallProductW_(L"C:\\h9w4b_nonexistent_pkg.msi", L"");
            MsiEnableLogW_(0, NULL, 0);

            char lbuf[4096];
            DWORD lrd = 0;
            CHECK(read_entire_file(logp, lbuf, sizeof(lbuf) - 1, &lrd) && lrd > 20,
                  "H9H-17: MSI verbose log missing or empty");
            if (lrd > 20) {
                lbuf[lrd] = '\0';
                CHECK(strstr(lbuf, "Verbose logging started:") != NULL && strstr(lbuf, "MSI (s) [") != NULL,
                      "H9H-17: MSI log timestamps missing");
            }
            DeleteFileW(logp);
        }
        FreeLibrary(msi);
    }
}

static void test_h9h14_trayicon_sanity(void)
{
    HMODULE sh = LoadLibraryW(L"shell32.dll");
    if (!sh) return;
    pShell_NotifyIconW SNI = (pShell_NotifyIconW)GetProcAddress(sh, "Shell_NotifyIconW");
    if (SNI) {
        NIDW_V1_ nid;
        memset(&nid, 0, sizeof(nid));
        nid.cbSize = sizeof(nid);
        nid.hWnd = NULL;
        nid.uID = 1;
        /* Invalid/headless NIM_ADD must fail cleanly without crashing or hanging */
        CHECK(SNI(0 /* NIM_ADD */, &nid) == FALSE, "Shell_NotifyIconW NULL hwnd unexpectedly succeeded");
    }
    FreeLibrary(sh);
}

static UINT g_tb_msg = 0;
static int g_tb_count = 0;

static LRESULT CALLBACK tray_test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (g_tb_msg && m == g_tb_msg) {
        g_tb_count++;
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static int count_substr_in_file(const WCHAR *path, const char *needle)
{
    char buf[16384];
    DWORD rd = 0;
    if (!read_entire_file(path, buf, sizeof(buf) - 1, &rd)) return 0;
    buf[rd] = '\0';
    int n = 0;
    size_t nlen = strlen(needle);
    for (const char *p = buf; (p = strstr(p, needle)) != NULL; p += nlen) n++;
    return n;
}

static int wait_file_count(const WCHAR *path, const char *needle, int want, DWORD max_ms)
{
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < max_ms) {
        if (count_substr_in_file(path, needle) >= want) return 1;
        Sleep(15);
    }
    return count_substr_in_file(path, needle) >= want;
}

static int wait_file_contains(const WCHAR *path, const char *needle, DWORD max_ms)
{
    return wait_file_count(path, needle, 1, max_ms);
}

static int pump_until_tb(int target, DWORD max_ms)
{
    DWORD t0 = GetTickCount();
    while (g_tb_count < target) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (g_tb_count >= target) return 1;
        DWORD elapsed = GetTickCount() - t0;
        if (elapsed >= max_ms) return 0;
        MsgWaitForMultipleObjects(0, NULL, FALSE, max_ms - elapsed < 50 ? max_ms - elapsed : 50, QS_ALLINPUT);
    }
    return 1;
}

static int run_tray_reconnect(const char *ctrl_dir_a)
{
    HMODULE sh = LoadLibraryW(L"shell32.dll");
    pShell_NotifyIconW SNI = sh ? (pShell_NotifyIconW)GetProcAddress(sh, "Shell_NotifyIconW") : NULL;
    CHECK(SNI != NULL, "Shell_NotifyIconW missing");
    if (!SNI) return 1;

    WCHAR ctrl_dir[MAX_PATH], p_go1[MAX_PATH], p_drop[MAX_PATH], p_stop[MAX_PATH], p_log[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, ctrl_dir_a, -1, ctrl_dir, MAX_PATH);
    wsprintfW(p_go1, L"%s\\go1", ctrl_dir);
    wsprintfW(p_drop, L"%s\\drop", ctrl_dir);
    wsprintfW(p_stop, L"%s\\stop", ctrl_dir);
    wsprintfW(p_log, L"%s\\sni.log", ctrl_dir);

    g_tb_msg = RegisterWindowMessageW(L"TaskbarCreated");
    CHECK(g_tb_msg != 0, "RegisterWindowMessageW TaskbarCreated failed");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = tray_test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H9W4BTrayReconnectCls";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"tray", 0, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (!hwnd) return 1;

    NIDW_V1_ nid;
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd;
    nid.uID = 42;
    nid.uFlags = 0x04 /* NIF_TIP */;
    lstrcpyW(nid.szTip, L"init");

    /* Phase 1 (review #1): bus starts down -> NIM_ADD fails, registers taskbar_waiter with 0 icons */
    CHECK(SNI(0 /* NIM_ADD */, &nid) == FALSE, "H9H-14: NIM_ADD unexpectedly succeeded while bus down");

    /* Bring bus proxy UP; sni_thread must retry open_mon() even with icons.empty() and send TaskbarCreated */
    CHECK(write_entire_file(p_go1, "1", 1), "write go1 marker");
    CHECK(pump_until_tb(1, 3000), "H9H-14: TaskbarCreated never arrived after late bus start (empty-icons wedge)");

    /* Now NIM_ADD + NIM_MODIFY must register and deliver NewTitle -> PROPS title=phase1 on fake_sni.py */
    CHECK(SNI(0 /* NIM_ADD */, &nid) == TRUE, "H9H-14: NIM_ADD failed after TaskbarCreated");
    CHECK(wait_file_count(p_log, "REGISTER org.kde.StatusNotifierItem-", 1, 2500),
          "H9H-14: initial REGISTER not seen in fake_sni log");
    lstrcpyW(nid.szTip, L"phase1");
    CHECK(SNI(1 /* NIM_MODIFY */, &nid) == TRUE, "H9H-14: initial NIM_MODIFY failed");
    CHECK(wait_file_contains(p_log, "title=phase1", 2500), "H9H-14: initial icon phase1 not seen in fake_sni log");

    /* Phase 2 (H9H-14 + review #2): drop all bus sockets for 180ms, then restore (dropping 1st icon attempt once) */
    FILETIME ct0, et0, kt0, ut0, ct1, et1, kt1, ut1;
    GetProcessTimes(GetCurrentProcess(), &ct0, &et0, &kt0, &ut0);
    CHECK(write_entire_file(p_drop, "1", 1), "write drop marker");
    Sleep(200);
    GetProcessTimes(GetCurrentProcess(), &ct1, &et1, &kt1, &ut1);
    ULONGLONG cpu0 = (((ULONGLONG)kt0.dwHighDateTime << 32) | kt0.dwLowDateTime) +
                     (((ULONGLONG)ut0.dwHighDateTime << 32) | ut0.dwLowDateTime);
    ULONGLONG cpu1 = (((ULONGLONG)kt1.dwHighDateTime << 32) | kt1.dwLowDateTime) +
                     (((ULONGLONG)ut1.dwHighDateTime << 32) | ut1.dwLowDateTime);
    ULONGLONG cpu_ms = (cpu1 >= cpu0) ? (cpu1 - cpu0) / 10000ULL : 0ULL;
    CHECK(cpu_ms < 140ULL, "H9H-14: excessive CPU during bus outage (%llu ms in 200 ms wall, POLLHUP spin?)",
          (unsigned long long)cpu_ms);

    /* Wait for proxy to restore bus, mon reconnect, and icon retry (2nd REGISTER after 1st open_icon rejected) */
    WCHAR p_up2[MAX_PATH];
    wsprintfW(p_up2, L"%s\\up2", ctrl_dir);
    {
        DWORD t0 = GetTickCount();
        while (GetFileAttributesW(p_up2) == INVALID_FILE_ATTRIBUTES && GetTickCount() - t0 < 2000) Sleep(10);
    }
    CHECK(GetFileAttributesW(p_up2) != INVALID_FILE_ATTRIBUTES, "H9H-14: proxy did not signal up2");
    CHECK(wait_file_count(p_log, "REGISTER org.kde.StatusNotifierItem-", 2, 3000),
          "H9H-14: icon did not re-register after bus drop + transient open_icon failure");
    lstrcpyW(nid.szTip, L"reconnected");
    CHECK(SNI(1 /* NIM_MODIFY */, &nid) == TRUE, "H9H-14: NIM_MODIFY failed after reconnect");
    CHECK(wait_file_contains(p_log, "title=reconnected", 3000),
          "H9H-14: reconnected icon did not deliver title=reconnected");

    CHECK(SNI(2 /* NIM_DELETE */, &nid) == TRUE, "H9H-14: NIM_DELETE failed");
    DestroyWindow(hwnd);
    write_entire_file(p_stop, "1", 1);
    FreeLibrary(sh);
    if (g_fail) {
        fprintf(stderr, "TEST_H9_W4B_SPOOL_DBUS_1440 TRAY_RECONNECT FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H9_W4B_SPOOL_DBUS_1440 TRAY_RECONNECT OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 2 && strcmp(argv[1], "--tray-reconnect") == 0)
        return run_tray_reconnect(argv[2]);

    int run_fault_cases = 1;
    if (argc > 1 && strcmp(argv[1], "--no-fault") == 0) run_fault_cases = 0;

    HMODULE ws = LoadLibraryW(L"winspool.drv");
    CHECK(ws != NULL, "LoadLibrary winspool.drv failed");
    if (ws) {
        test_h9h15_print_to_file(ws);
        test_h9h13_printer_data(ws, run_fault_cases);
        FreeLibrary(ws);
    }
    test_h9h17_http_and_msi();
    test_h9h14_trayicon_sanity();

    if (g_fail) {
        fprintf(stderr, "TEST_H9_W4B_SPOOL_DBUS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H9_W4B_SPOOL_DBUS_1440 OK\n");
    return 0;
}
