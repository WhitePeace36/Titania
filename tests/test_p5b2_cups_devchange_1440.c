/*
 * Phase 5 Wave 5B2: CUPS Printing Bridge (winspool) & Removable Drive/Device Hot-Plug (WM_DEVICECHANGE).
 * Pins:
 *  - EnumPrintersA/W, GetDefaultPrinterA/W, SetDefaultPrinterA/W, OpenPrinterA/W, GetPrinterA/W,
 *    DocumentPropertiesA/W, IsValidDevmodeA/W, DeviceCapabilitiesA/W, GetFormA/W, EnumJobs/GetJob
 *  - Non-blocking CUPS discovery inside bwrap --unshare-net (no hang even without TITANIA_PRINT_CUPS=0)
 *  - StartDocPrinter/StartPagePrinter/WritePrinter/EndPagePrinter/EndDocPrinter + GDI PDF-to-file round-trip (%PDF-)
 *  - Guest-pointer probing across winspool APIs (no crashes on PAGE_NOACCESS buffers)
 *  - RegisterDeviceNotificationA/W & UnregisterDeviceNotification (window/service handles, DBT_DEVTYP_DEVICEINTERFACE,
 *    DBT_DEVTYP_VOLUME, DEVICE_NOTIFY_ALL_INTERFACE_CLASSES, invalid flags/bad pointers/bad HWND, DestroyWindow cleanup)
 *  - End-to-end mountinfo diff -> WM_DEVICECHANGE (DBT_DEVICEARRIVAL / DBT_DEVICEREMOVECOMPLETE with DEV_BROADCAST_VOLUME
 *    + DBT_DEVNODES_CHANGED) + BroadcastSystemMessageW verification.
 */
#include <windows.h>
#include <winspool.h>
#include <dbt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fails++; \
    } \
} while (0)

_Static_assert(sizeof(DEVMODEW) == 220, "DEVMODEW size");
_Static_assert(sizeof(DEVMODEA) == 156, "DEVMODEA size");
_Static_assert(sizeof(DEV_BROADCAST_VOLUME) == 20, "DEV_BROADCAST_VOLUME size");

static const WCHAR kPdf[] = L"Microsoft Print to PDF";
static const GUID kHidGuid = { 0x4d1e55b2, 0xf16f, 0x11cf, { 0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

static int contains_bytes(const char *buf, DWORD len, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!buf || nlen == 0 || len < nlen) return 0;
    for (DWORD i = 0; i + nlen <= len; i++) {
        if (!memcmp(buf + i, needle, nlen)) return 1;
    }
    return 0;
}

static char *read_all_file(const WCHAR *path, DWORD *out_len)
{
    *out_len = 0;
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(hf, NULL), rd = 0;
    char *buf = (char *)malloc(sz + 1);
    if (!buf) { CloseHandle(hf); return NULL; }
    if (!ReadFile(hf, buf, sz, &rd, NULL)) { free(buf); CloseHandle(hf); return NULL; }
    CloseHandle(hf);
    buf[rd] = 0;
    *out_len = rd;
    return buf;
}

static void test_winspool_and_pdf(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    /* 1. Fast non-blocking EnumPrintersA/W & GetDefaultPrinterA/W */
    DWORD t0 = GetTickCount();
    DWORD need = 0, ret = 0;
    SetLastError(0);
    CHECK(!EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, &need, &ret) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0 && ret == 0,
          "EnumPrintersW size query");
    DWORD dt = GetTickCount() - t0;
    CHECK(dt < 2000, "EnumPrintersW must not hang in sandbox (took %lu ms)", dt);

    BYTE *buf = (BYTE *)malloc(need);
    CHECK(EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, buf, need, &need, &ret) && ret >= 1,
          "EnumPrintersW level 2");
    int found_pdf = 0;
    for (DWORD i = 0; i < ret; i++) {
        PRINTER_INFO_2W *p = (PRINTER_INFO_2W *)buf + i;
        if (p->pPrinterName && !wcscmp(p->pPrinterName, kPdf)) {
            found_pdf = (p->pDevMode && p->pDevMode->dmSize == sizeof(DEVMODEW));
        }
    }
    CHECK(found_pdf, "EnumPrintersW found Microsoft Print to PDF with valid DEVMODEW");
    free(buf);

    need = 0; ret = 0;
    EnumPrintersA(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, &need, &ret);
    CHECK(need > 0, "EnumPrintersA size query");
    buf = (BYTE *)malloc(need);
    CHECK(EnumPrintersA(PRINTER_ENUM_LOCAL, NULL, 2, buf, need, &need, &ret) && ret >= 1,
          "EnumPrintersA level 2");
    int found_pdf_a = 0;
    for (DWORD i = 0; i < ret; i++) {
        PRINTER_INFO_2A *p = (PRINTER_INFO_2A *)buf + i;
        if (p->pPrinterName && !strcmp(p->pPrinterName, "Microsoft Print to PDF")) {
            found_pdf_a = (p->pDevMode && p->pDevMode->dmSize == sizeof(DEVMODEA));
        }
    }
    CHECK(found_pdf_a, "EnumPrintersA found Microsoft Print to PDF with valid DEVMODEA");
    free(buf);

    WCHAR def_w[256] = { 0 };
    char def_a[256] = { 0 };
    DWORD cch = 256;
    CHECK(GetDefaultPrinterW(def_w, &cch) && def_w[0] && cch == wcslen(def_w) + 1, "GetDefaultPrinterW");
    cch = 256;
    CHECK(GetDefaultPrinterA(def_a, &cch) && def_a[0] && cch == strlen(def_a) + 1, "GetDefaultPrinterA");

    /* 2. OpenPrinter / GetPrinter / DocumentProperties / DeviceCapabilities */
    HANDLE h = NULL;
    CHECK(OpenPrinterW((LPWSTR)kPdf, &h, NULL) && h != NULL, "OpenPrinterW PDF");
    need = 0;
    CHECK(!GetPrinterW(h, 2, NULL, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0,
          "GetPrinterW size");
    buf = (BYTE *)malloc(need);
    CHECK(GetPrinterW(h, 2, buf, need, &need), "GetPrinterW level 2");
    free(buf);

    LONG dmsz_w = DocumentPropertiesW(NULL, h, (LPWSTR)kPdf, NULL, NULL, 0);
    LONG dmsz_a = DocumentPropertiesA(NULL, h, (LPSTR)"Microsoft Print to PDF", NULL, NULL, 0);
    CHECK(dmsz_w == (LONG)sizeof(DEVMODEW), "DocumentPropertiesW size=%ld", dmsz_w);
    CHECK(dmsz_a == (LONG)sizeof(DEVMODEA), "DocumentPropertiesA size=%ld", dmsz_a);

    DEVMODEW dmw = { 0 }, dmw_in = { 0 };
    CHECK(DocumentPropertiesW(NULL, h, NULL, &dmw, NULL, DM_OUT_BUFFER) == IDOK && dmw.dmSize == sizeof(DEVMODEW),
          "DocumentPropertiesW DM_OUT_BUFFER");
    dmw_in = dmw;
    dmw_in.dmFields = DM_ORIENTATION | DM_PAPERSIZE;
    dmw_in.dmOrientation = DMORIENT_LANDSCAPE;
    dmw_in.dmPaperSize = DMPAPER_A4;
    CHECK(DocumentPropertiesW(NULL, h, NULL, &dmw, &dmw_in, DM_IN_BUFFER | DM_OUT_BUFFER) == IDOK &&
          dmw.dmOrientation == DMORIENT_LANDSCAPE && dmw.dmPaperSize == DMPAPER_A4,
          "DocumentPropertiesW merge");
    CHECK(IsValidDevmodeW(&dmw, sizeof(dmw)), "IsValidDevmodeW valid");
    CHECK(!IsValidDevmodeW(noacc, sizeof(dmw)), "IsValidDevmodeW bad ptr");
    CHECK(!IsValidDevmodeA(noacc, sizeof(DEVMODEA)), "IsValidDevmodeA bad ptr");

    int npapers = DeviceCapabilitiesW(kPdf, NULL, DC_PAPERS, NULL, NULL);
    CHECK(npapers >= 10, "DeviceCapabilitiesW DC_PAPERS=%d", npapers);
    CHECK(DeviceCapabilitiesW(kPdf, NULL, DC_SIZE, NULL, NULL) == (int)sizeof(DEVMODEW), "DC_SIZE W");
    CHECK(DeviceCapabilitiesA("Microsoft Print to PDF", NULL, DC_SIZE, NULL, NULL) == (int)sizeof(DEVMODEA), "DC_SIZE A");

    /* 3. StartDocPrinter / StartPagePrinter / WritePrinter / EndPagePrinter / EndDocPrinter PDF-to-file round-trip */
    WCHAR tmp[MAX_PATH] = { 0 }, raw_pdf[MAX_PATH] = { 0 }, gdi_pdf[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(raw_pdf, L"%lsp5b2_raw_1440.pdf", tmp);
    wsprintfW(gdi_pdf, L"%lsp5b2_gdi_1440.pdf", tmp);
    DeleteFileW(raw_pdf);
    DeleteFileW(gdi_pdf);

    static const char kMiniPdf[] =
        "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        "2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n%%EOF\n";
    DOC_INFO_1W di = { (LPWSTR)L"p5b2 raw pdf", raw_pdf, (LPWSTR)L"RAW" };
    DWORD jid = StartDocPrinterW(h, 1, (LPBYTE)&di);
    CHECK(jid > 0, "StartDocPrinterW");
    CHECK(StartPagePrinter(h), "StartPagePrinter");
    DWORD written = 0;
    CHECK(WritePrinter(h, (LPVOID)kMiniPdf, (DWORD)(sizeof(kMiniPdf) - 1), &written) &&
          written == (DWORD)(sizeof(kMiniPdf) - 1), "WritePrinter");
    CHECK(EndPagePrinter(h), "EndPagePrinter");
    CHECK(EndDocPrinter(h), "EndDocPrinter");

    DWORD fsz = 0;
    char *fdata = read_all_file(raw_pdf, &fsz);
    CHECK(fdata && fsz == sizeof(kMiniPdf) - 1 && !memcmp(fdata, "%PDF-1.4", 8),
          "raw PDF-to-file round-trip verified (%lu bytes)", fsz);
    free(fdata);
    DeleteFileW(raw_pdf);

    /* GDI printer DC -> real generated %PDF-1.4 with page */
    HDC dc = CreateDCW(L"WINSPOOL", kPdf, NULL, &dmw);
    CHECK(dc != NULL, "CreateDCW PDF");
    if (dc) {
        DOCINFOW gdi_di = { sizeof(gdi_di), L"p5b2 gdi pdf", gdi_pdf, NULL, 0 };
        CHECK(StartDocW(dc, &gdi_di) > 0, "StartDocW GDI PDF");
        CHECK(StartPage(dc) > 0, "StartPage GDI PDF");
        Rectangle(dc, 20, 20, 200, 120);
        CHECK(EndPage(dc) > 0, "EndPage GDI PDF");
        CHECK(EndDoc(dc) > 0, "EndDoc GDI PDF");
        DeleteDC(dc);
        fdata = read_all_file(gdi_pdf, &fsz);
        CHECK(fdata && fsz > 200 && !memcmp(fdata, "%PDF-1.", 7) &&
              contains_bytes(fdata, fsz, "/Type /Page ") && contains_bytes(fdata, fsz, "%%EOF"),
              "GDI PDF output verified (%lu bytes)", fsz);
        free(fdata);
        DeleteFileW(gdi_pdf);
    }

    /* 4. Guest-pointer probing across winspool APIs (must fail cleanly, never AV) */
    HANDLE bad_h = NULL;
    CHECK(!OpenPrinterW((LPWSTR)noacc, &bad_h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "OpenPrinterW bad name");
    CHECK(!OpenPrinterW((LPWSTR)kPdf, (HANDLE *)noacc, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "OpenPrinterW bad out");
    CHECK(!OpenPrinterW((LPWSTR)kPdf, &bad_h, noacc) && GetLastError() == ERROR_INVALID_PARAMETER, "OpenPrinterW bad def");
    PRINTER_DEFAULTSW bad_def = { NULL, (LPDEVMODEW)noacc, PRINTER_ACCESS_USE };
    CHECK(!OpenPrinterW((LPWSTR)kPdf, &bad_h, &bad_def) && GetLastError() == ERROR_INVALID_PARAMETER, "OpenPrinterW bad pDevMode");
    CHECK(!OpenPrinterA((LPSTR)noacc, &bad_h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "OpenPrinterA bad name");
    CHECK(!GetPrinterW(h, 2, NULL, 0, (DWORD *)noacc), "GetPrinterW bad pcbNeeded");
    CHECK(!GetPrinterW(h, 2, (LPBYTE)noacc, 512, &need) && GetLastError() == ERROR_INVALID_USER_BUFFER, "GetPrinterW bad buf");
    CHECK(!GetPrinterDriverW(h, (LPWSTR)noacc, 2, NULL, 0, &need), "GetPrinterDriverW bad env");
    CHECK(!GetPrinterDriverW(h, NULL, 2, NULL, 0, (DWORD *)noacc), "GetPrinterDriverW bad needed");
    CHECK(!GetPrinterDriverW(h, NULL, 2, (LPBYTE)noacc, 256, &need) && GetLastError() == ERROR_INVALID_USER_BUFFER, "GetPrinterDriverW bad buf");
    CHECK(!SetDefaultPrinterW((LPCWSTR)noacc) && GetLastError() == ERROR_INVALID_PARAMETER, "SetDefaultPrinterW bad name");
    CHECK(!SetDefaultPrinterA((LPCSTR)noacc) && GetLastError() == ERROR_INVALID_PARAMETER, "SetDefaultPrinterA bad name");
    CHECK(DocumentPropertiesW(NULL, h, NULL, noacc, NULL, DM_OUT_BUFFER) < 0, "DocumentPropertiesW bad out");
    CHECK(DocumentPropertiesW(NULL, h, NULL, &dmw, noacc, DM_IN_BUFFER | DM_OUT_BUFFER) < 0, "DocumentPropertiesW bad in");
    CHECK(DocumentPropertiesW(NULL, NULL, (LPWSTR)noacc, NULL, NULL, 0) < 0, "DocumentPropertiesW bad device");
    CHECK(DeviceCapabilitiesW((LPCWSTR)noacc, NULL, DC_PAPERS, NULL, NULL) == -1, "DeviceCapabilitiesW bad device");
    CHECK(DeviceCapabilitiesW(kPdf, NULL, DC_PAPERS, (LPWSTR)noacc, NULL) == -1, "DeviceCapabilitiesW bad out");
    CHECK(DeviceCapabilitiesW(kPdf, NULL, DC_PAPERS, NULL, (const DEVMODEW *)noacc) == -1, "DeviceCapabilitiesW bad dm");
    CHECK(!GetFormW(h, (LPWSTR)noacc, 1, NULL, 0, &need), "GetFormW bad name");
    CHECK(!GetFormW(h, (LPWSTR)L"A4", 1, (LPBYTE)noacc, 256, &need), "GetFormW bad buf");
    CHECK(StartDocPrinterW(h, 1, (LPBYTE)noacc) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "StartDocPrinterW bad di");
    DOC_INFO_1W bad_di = { (LPWSTR)noacc, NULL, NULL };
    CHECK(StartDocPrinterW(h, 1, (LPBYTE)&bad_di) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "StartDocPrinterW bad pDocName");
    CHECK(!AddJobW(h, 1, (LPBYTE)noacc, 256, &need), "AddJobW bad buf");
    CHECK(!EnumJobsW(h, 0, 10, 1, (LPBYTE)noacc, 256, &need, &ret), "EnumJobsW bad buf");
    CHECK(!GetJobW(h, 1, 1, (LPBYTE)noacc, 256, &need), "GetJobW bad buf");

    /* 4b. Unterminated 32768-WCHAR string before guard page (must reject cleanly, never over-read) */
    BYTE *guard_buf = (BYTE *)VirtualAlloc(NULL, 65536 + 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard_buf != NULL, "VirtualAlloc unterminated guard buffer");
    if (guard_buf) {
        DWORD oldp = 0;
        WCHAR *unterm = (WCHAR *)guard_buf;
        for (int i = 0; i < 32768; i++) unterm[i] = L'A';
        CHECK(VirtualProtect(guard_buf + 65536, 4096, PAGE_NOACCESS, &oldp), "protect guard page");
        CHECK(!OpenPrinterW(unterm, &bad_h, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "OpenPrinterW unterminated 32768W");
        CHECK(!EnumPrintersW(PRINTER_ENUM_LOCAL, unterm, 2, NULL, 0, &need, &ret) && GetLastError() == ERROR_INVALID_PARAMETER, "EnumPrintersW unterminated 32768W");
        CHECK(!GetPrinterDriverW(h, unterm, 2, NULL, 0, &need) && GetLastError() == ERROR_INVALID_ENVIRONMENT, "GetPrinterDriverW unterminated 32768W");
        CHECK(!SetDefaultPrinterW(unterm) && GetLastError() == ERROR_INVALID_PARAMETER, "SetDefaultPrinterW unterminated 32768W");
        CHECK(DocumentPropertiesW(NULL, NULL, unterm, NULL, NULL, 0) < 0 && GetLastError() == ERROR_INVALID_PARAMETER, "DocumentPropertiesW unterminated 32768W");
        CHECK(DeviceCapabilitiesW(unterm, NULL, DC_PAPERS, NULL, NULL) == -1 && GetLastError() == ERROR_INVALID_PARAMETER, "DeviceCapabilitiesW unterminated 32768W");
        CHECK(!GetFormW(h, unterm, 1, NULL, 0, &need) && GetLastError() == ERROR_INVALID_PARAMETER, "GetFormW unterminated 32768W");
        VirtualFree(guard_buf, 0, MEM_RELEASE);
    }

    /* 4c. SeekPrinter with bad new_ptr must fail without mutating file offset */
    typedef BOOL (WINAPI *seek_printer_fn)(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD, BOOL);
    HMODULE hws = GetModuleHandleW(L"winspool.drv");
    if (!hws) hws = LoadLibraryW(L"winspool.drv");
    seek_printer_fn pSeek = hws ? (seek_printer_fn)GetProcAddress(hws, "SeekPrinter") : NULL;
    if (pSeek) {
        WCHAR seek_path[MAX_PATH] = { 0 };
        wsprintfW(seek_path, L"%lsp5b2_seek_1440.bin", tmp);
        DeleteFileW(seek_path);
        DOC_INFO_1W sdi = { (LPWSTR)L"seek test", seek_path, (LPWSTR)L"RAW" };
        CHECK(StartDocPrinterW(h, 1, (LPBYTE)&sdi) > 0, "StartDocPrinterW seek test");
        CHECK(WritePrinter(h, (LPVOID)"0123456789", 10, &written) && written == 10, "WritePrinter seek test");
        LARGE_INTEGER d2 = { { 2, 0 } }, d7 = { { 7, 0 } }, d0 = { { 0, 0 } }, pos = { { 0, 0 } };
        CHECK(pSeek(h, d2, &pos, FILE_BEGIN, FALSE) && pos.QuadPart == 2, "SeekPrinter to 2");
        CHECK(!pSeek(h, d7, (PLARGE_INTEGER)noacc, FILE_BEGIN, FALSE) && GetLastError() == ERROR_INVALID_USER_BUFFER,
              "SeekPrinter bad new_ptr fails");
        pos.QuadPart = -1;
        CHECK(pSeek(h, d0, &pos, FILE_CURRENT, FALSE) && pos.QuadPart == 2,
              "SeekPrinter bad new_ptr preserved file offset (got %lld)", (long long)pos.QuadPart);
        CHECK(AbortPrinter(h), "AbortPrinter seek test");
        DeleteFileW(seek_path);
    }

    CHECK(ClosePrinter(h), "ClosePrinter");
    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ================================================================== WM_DEVICECHANGE */

struct DevChangeLog {
    int arrivals;
    int removals;
    int devnodes;
    DWORD last_arrival_mask;
    WORD last_arrival_flags;
    DWORD last_removal_mask;
    WORD last_removal_flags;
};

static LRESULT CALLBACK devchange_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DEVICECHANGE) {
        struct DevChangeLog *log = (struct DevChangeLog *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        if (log) {
            if (wp == DBT_DEVNODES_CHANGED) {
                log->devnodes++;
            } else if ((wp == DBT_DEVICEARRIVAL || wp == DBT_DEVICEREMOVECOMPLETE) && lp) {
                DEV_BROADCAST_HDR *hdr = (DEV_BROADCAST_HDR *)lp;
                if (hdr->dbch_devicetype == DBT_DEVTYP_VOLUME && hdr->dbch_size >= sizeof(DEV_BROADCAST_VOLUME)) {
                    DEV_BROADCAST_VOLUME *vol = (DEV_BROADCAST_VOLUME *)lp;
                    if (wp == DBT_DEVICEARRIVAL) {
                        log->arrivals++;
                        log->last_arrival_mask |= vol->dbcv_unitmask;
                        log->last_arrival_flags |= vol->dbcv_flags;
                    } else {
                        log->removals++;
                        log->last_removal_mask |= vol->dbcv_unitmask;
                        log->last_removal_flags |= vol->dbcv_flags;
                    }
                }
            }
        }
        return TRUE;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void pump_messages(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static int write_text_file(const WCHAR *wpath, const char *text)
{
    HANDLE hf = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0, len = (DWORD)strlen(text);
    BOOL ok = (len == 0) || (WriteFile(hf, text, len, &w, NULL) && w == len);
    CloseHandle(hf);
    return ok ? 1 : 0;
}

static BOOL g_mounts;   /* argument "mounts": only the devices, while the real mounts change */
static void test_devnotify_and_hotplug(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = devchange_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"P5B2DevChangeCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    struct DevChangeLog top_log = { 0 }, msg_all_log = { 0 }, msg_mismatch_log = { 0 };
    HWND hwnd_top = CreateWindowExW(0, wc.lpszClassName, L"TopDevChange", WS_OVERLAPPEDWINDOW,
                                    0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    HWND hwnd_msg_all = CreateWindowExW(0, wc.lpszClassName, L"MsgAll", 0,
                                        0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    HWND hwnd_msg_mismatch = CreateWindowExW(0, wc.lpszClassName, L"MsgMismatch", 0,
                                             0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hwnd_top && hwnd_msg_all && hwnd_msg_mismatch, "CreateWindowExW test windows");
    SetWindowLongPtrW(hwnd_top, GWLP_USERDATA, (LONG_PTR)&top_log);
    SetWindowLongPtrW(hwnd_msg_all, GWLP_USERDATA, (LONG_PTR)&msg_all_log);
    SetWindowLongPtrW(hwnd_msg_mismatch, GWLP_USERDATA, (LONG_PTR)&msg_mismatch_log);

    /* 1. RegisterDeviceNotificationA/W validation & edge cases */
    DEV_BROADCAST_DEVICEINTERFACE_W dbi_w = { sizeof(dbi_w), DBT_DEVTYP_DEVICEINTERFACE, 0, kHidGuid, { 0 } };
    DEV_BROADCAST_DEVICEINTERFACE_A dbi_a = { sizeof(dbi_a), DBT_DEVTYP_DEVICEINTERFACE, 0, kHidGuid, { 0 } };
    DEV_BROADCAST_VOLUME dbv = { sizeof(dbv), DBT_DEVTYP_VOLUME, 0, 0, 0 };
    DEV_BROADCAST_HDR oem = { sizeof(oem), DBT_DEVTYP_OEM, 0 };

    /* Invalid flags */
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(hwnd_top, &dbi_w, 0x8000u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "invalid flags W");
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationA(hwnd_top, &dbi_a, 0x8u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "invalid flags A");

    /* Bad / NULL HWND */
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(NULL, &dbi_w, DEVICE_NOTIFY_WINDOW_HANDLE) &&
          GetLastError() == ERROR_INVALID_HANDLE, "NULL HWND");
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW((HANDLE)(ULONG_PTR)0x123456, &dbi_w, DEVICE_NOTIFY_WINDOW_HANDLE) &&
          GetLastError() == ERROR_INVALID_HANDLE, "bogus HWND");

    /* Bad service handle */
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(NULL, &dbi_w, DEVICE_NOTIFY_SERVICE_HANDLE) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "NULL service handle");

    /* Bad pointers & sizes */
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(hwnd_top, NULL, DEVICE_NOTIFY_WINDOW_HANDLE) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "NULL filter");
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(hwnd_top, noacc, DEVICE_NOTIFY_WINDOW_HANDLE) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "unreadable filter");
    DEV_BROADCAST_HDR tiny = { 8, DBT_DEVTYP_DEVICEINTERFACE, 0 };
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(hwnd_top, &tiny, DEVICE_NOTIFY_WINDOW_HANDLE) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "dbch_size < 12");
    DEV_BROADCAST_HDR trunc_iface = { 16, DBT_DEVTYP_DEVICEINTERFACE, 0 };
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(hwnd_top, &trunc_iface, DEVICE_NOTIFY_WINDOW_HANDLE) &&
          GetLastError() == ERROR_INVALID_DATA, "truncated DEVICEINTERFACE");
    DEV_BROADCAST_HDR trunc_vol = { 12, DBT_DEVTYP_VOLUME, 0 };
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(hwnd_top, &trunc_vol, DEVICE_NOTIFY_WINDOW_HANDLE) &&
          GetLastError() == ERROR_INVALID_DATA, "truncated VOLUME");
    SetLastError(0);
    CHECK(!RegisterDeviceNotificationW(hwnd_top, &oem, DEVICE_NOTIFY_WINDOW_HANDLE) &&
          GetLastError() == ERROR_INVALID_DATA, "DBT_DEVTYP_OEM rejected");

    /* Valid registrations: W iface, A iface + ALL_INTERFACE_CLASSES, service handle, VOLUME */
    HDEVNOTIFY h_w = RegisterDeviceNotificationW(hwnd_top, &dbi_w, DEVICE_NOTIFY_WINDOW_HANDLE);
    HDEVNOTIFY h_a = RegisterDeviceNotificationA(hwnd_top, &dbi_a, DEVICE_NOTIFY_WINDOW_HANDLE | DEVICE_NOTIFY_ALL_INTERFACE_CLASSES);
    HDEVNOTIFY h_svc = RegisterDeviceNotificationW((HANDLE)(ULONG_PTR)0xCAFE, &dbi_w, DEVICE_NOTIFY_SERVICE_HANDLE);
    HDEVNOTIFY h_vol_all = RegisterDeviceNotificationW(hwnd_msg_all, &dbv, DEVICE_NOTIFY_WINDOW_HANDLE);
    DEV_BROADCAST_VOLUME dbv_z = { sizeof(dbv_z), DBT_DEVTYP_VOLUME, 0, (1u << 25) /* Z: only */, 0 };
    HDEVNOTIFY h_vol_mis = RegisterDeviceNotificationW(hwnd_msg_mismatch, &dbv_z, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(h_w && h_a && h_svc && h_vol_all && h_vol_mis, "valid RegisterDeviceNotification handles");

    CHECK(UnregisterDeviceNotification(h_w), "unregister h_w");
    CHECK(!UnregisterDeviceNotification(h_w) && GetLastError() == ERROR_INVALID_HANDLE, "double unregister");
    CHECK(UnregisterDeviceNotification(h_a), "unregister h_a");
    CHECK(UnregisterDeviceNotification(h_svc), "unregister h_svc");
    CHECK(!UnregisterDeviceNotification(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "unregister NULL");
    CHECK(!UnregisterDeviceNotification((HDEVNOTIFY)(ULONG_PTR)0xdeadbeef) &&
          GetLastError() == ERROR_SERVICE_SPECIFIC_ERROR, "unregister faulting ptr");

    /* Window destruction automatically cleans up forgotten notifications + no handle ABA */
    HWND hwnd_tmp = CreateWindowExW(0, wc.lpszClassName, L"TempDestroy", 0,
                                    0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    HDEVNOTIFY h_tmp = RegisterDeviceNotificationW(hwnd_tmp, &dbv, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(hwnd_tmp && h_tmp, "temp window + registration");
    CHECK(DestroyWindow(hwnd_tmp), "DestroyWindow temp");
    HDEVNOTIFY fresh[16] = { 0 };
    for (int i = 0; i < 16; i++) {
        fresh[i] = RegisterDeviceNotificationW(hwnd_top, &dbv, DEVICE_NOTIFY_WINDOW_HANDLE);
        CHECK(fresh[i] != NULL && fresh[i] != h_tmp, "fresh handle %d distinct from destroyed handle (no ABA)", i);
    }
    SetLastError(0);
    CHECK(!UnregisterDeviceNotification(h_tmp) && GetLastError() == ERROR_INVALID_HANDLE,
          "stale destroyed-window handle fails with ERROR_INVALID_HANDLE without touching live handles");
    for (int i = 0; i < 16; i++) {
        CHECK(UnregisterDeviceNotification(fresh[i]), "live handle %d unaffected by stale unregister", i);
    }

    /* 2. End-to-end mountinfo diff -> WM_DEVICECHANGE (DBT_DEVICEARRIVAL / DBT_DEVICEREMOVECOMPLETE + DBT_DEVNODES_CHANGED) */
    typedef BOOL (WINAPI *test_mount_fn)(const char *);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    test_mount_fn pTestMount = u32 ? (test_mount_fn)GetProcAddress(u32, "TitaniaDevNotifyTestMount") : NULL;
    CHECK(pTestMount != NULL, "TitaniaDevNotifyTestMount available under TITANIA_TEST_HOOKS=1");
    if (pTestMount) {
        WCHAR mi_w[MAX_PATH] = { 0 };
        lstrcpyW(mi_w, L"Z:\\tmp\\p5b2_mountinfo_1440.txt");
        const char *mi_unix = "/tmp/p5b2_mountinfo_1440.txt";

        /* Baseline (root only, no removable mounts): must NOT trigger arrival */
        CHECK(pTestMount(NULL), "reset mount baseline");
        CHECK(write_text_file(mi_w, "20 1 8:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw\n"), "write baseline mountinfo");
        CHECK(pTestMount(mi_unix), "load baseline mountinfo");
        pump_messages();
        CHECK(top_log.arrivals == 0 && msg_all_log.arrivals == 0, "baseline produces 0 arrivals");

        /* Plug removable USB stick (/dev/sdb1 vfat at /tmp/tt_usb_1440) */
        CHECK(write_text_file(mi_w,
            "20 1 8:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw\n"
            "99 20 8:17 / /tmp/tt_usb_1440 rw,relatime - vfat /dev/sdb1 rw\n"), "write arrival mountinfo");
        CHECK(pTestMount(mi_unix), "trigger USB arrival");
        pump_messages();
        CHECK(top_log.arrivals == 1 && top_log.last_arrival_mask != 0 && (top_log.last_arrival_flags & DBTF_MEDIA) == 0,
              "top-level received USB DBT_DEVICEARRIVAL (cnt=%d mask=0x%lx flags=0x%x)",
              top_log.arrivals, top_log.last_arrival_mask, top_log.last_arrival_flags);
        CHECK(top_log.devnodes >= 1, "top-level received DBT_DEVNODES_CHANGED (%d)", top_log.devnodes);
        CHECK(msg_all_log.arrivals == 1 && msg_all_log.last_arrival_mask == top_log.last_arrival_mask,
              "HWND_MESSAGE volume listener received matching mask");
        CHECK(msg_mismatch_log.arrivals == 0, "non-matching unitmask listener did not receive USB arrival");
        DWORD usb_mask = top_log.last_arrival_mask;

        /* Plug optical media (iso9660 -> DBTF_MEDIA) */
        CHECK(write_text_file(mi_w,
            "20 1 8:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw\n"
            "99 20 8:17 / /tmp/tt_usb_1440 rw,relatime - vfat /dev/sdb1 rw\n"
            "100 20 11:0 / /tmp/tt_cd_1440 ro,relatime - iso9660 /dev/sr0 ro\n"), "write optical arrival");
        CHECK(pTestMount(mi_unix), "trigger optical arrival");
        pump_messages();
        CHECK(top_log.arrivals == 2 && (top_log.last_arrival_flags & DBTF_MEDIA) != 0,
              "optical DBT_DEVICEARRIVAL has DBTF_MEDIA (cnt=%d flags=0x%x)",
              top_log.arrivals, top_log.last_arrival_flags);
        DWORD cd_mask = top_log.last_arrival_mask & ~usb_mask;
        CHECK(cd_mask != 0, "optical got distinct drive bitmask (0x%lx)", cd_mask);

        /* Multi-registration merge on one HWND + per-flag class isolation on simultaneous unmount */
        struct DevChangeLog usb_only_log = { 0 }, multi_reg_log = { 0 };
        HWND hwnd_usb_only = CreateWindowExW(0, wc.lpszClassName, L"UsbOnly", 0,
                                             0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
        HWND hwnd_multi = CreateWindowExW(0, wc.lpszClassName, L"MultiReg", 0,
                                          0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
        SetWindowLongPtrW(hwnd_usb_only, GWLP_USERDATA, (LONG_PTR)&usb_only_log);
        SetWindowLongPtrW(hwnd_multi, GWLP_USERDATA, (LONG_PTR)&multi_reg_log);
        DEV_BROADCAST_VOLUME dbv_usb = { sizeof(dbv_usb), DBT_DEVTYP_VOLUME, 0, usb_mask, 0 };
        DEV_BROADCAST_VOLUME dbv_cd = { sizeof(dbv_cd), DBT_DEVTYP_VOLUME, 0, cd_mask, 0 };
        DEV_BROADCAST_VOLUME dbv_dummy = { sizeof(dbv_dummy), DBT_DEVTYP_VOLUME, 0, (1u << 24), 0 };
        HDEVNOTIFY h_uonly = RegisterDeviceNotificationW(hwnd_usb_only, &dbv_usb, DEVICE_NOTIFY_WINDOW_HANDLE);
        HDEVNOTIFY h_m1 = RegisterDeviceNotificationW(hwnd_multi, &dbv_dummy, DEVICE_NOTIFY_WINDOW_HANDLE);
        HDEVNOTIFY h_m2 = RegisterDeviceNotificationW(hwnd_multi, &dbv_cd, DEVICE_NOTIFY_WINDOW_HANDLE);
        CHECK(h_uonly && h_m1 && h_m2, "multi-reg & usb-only volume registrations");

        /* Unmount USB (flags=0) + optical (flags=DBTF_MEDIA) simultaneously */
        CHECK(write_text_file(mi_w, "20 1 8:1 / / rw,relatime - ext4 /dev/nvme0n1p1 rw\n"), "write removal mountinfo");
        if (g_mounts) {   /* tests/mount_loop.py: the watcher looks at the real mounts now, where stick and disc are not (RED3-20) */
            Sleep(100);
            pump_messages();
            CHECK(top_log.removals == 0 && msg_all_log.removals == 0, "the real mounts took the fed ones away (%d, %d)", top_log.removals, msg_all_log.removals);
        }
        CHECK(pTestMount(mi_unix), "trigger removal");
        pump_messages();
        CHECK(top_log.removals == 2 && (top_log.last_removal_mask & (usb_mask | cd_mask)) == (usb_mask | cd_mask),
              "top-level received separate DBT_DEVICEREMOVECOMPLETE per flag class (cnt=%d mask=0x%lx)",
              top_log.removals, top_log.last_removal_mask);
        CHECK(msg_all_log.removals == 2 && (msg_all_log.last_removal_mask & usb_mask) == usb_mask,
              "HWND_MESSAGE volume listener received both removals");
        CHECK(usb_only_log.removals == 1 && usb_only_log.last_removal_mask == usb_mask && usb_only_log.last_removal_flags == 0,
              "USB-only listener got flags=0 without DBTF_MEDIA bleed (cnt=%d mask=0x%lx flags=0x%x)",
              usb_only_log.removals, usb_only_log.last_removal_mask, usb_only_log.last_removal_flags);
        CHECK(multi_reg_log.removals == 1 && multi_reg_log.last_removal_mask == cd_mask &&
              (multi_reg_log.last_removal_flags & DBTF_MEDIA) != 0,
              "2nd DBT_DEVTYP_VOLUME registration on same HWND received optical removal (cnt=%d mask=0x%lx flags=0x%x)",
              multi_reg_log.removals, multi_reg_log.last_removal_mask, multi_reg_log.last_removal_flags);
        CHECK(msg_mismatch_log.removals == 0, "non-matching unitmask listener got 0 removals");

        CHECK(UnregisterDeviceNotification(h_uonly) && UnregisterDeviceNotification(h_m1) && UnregisterDeviceNotification(h_m2),
              "unregister usb-only & multi-reg");
        DestroyWindow(hwnd_multi);
        DestroyWindow(hwnd_usb_only);

        pTestMount(NULL);
        DeleteFileW(mi_w);
    }

    /* 3. BroadcastSystemMessageW with WM_DEVICECHANGE + DEV_BROADCAST_VOLUME */
    DWORD bsm_recips = BSM_APPLICATIONS;
    DEV_BROADCAST_VOLUME bsm_vol = { sizeof(bsm_vol), DBT_DEVTYP_VOLUME, 0, (1u << 4) /* E: */, 0 };
    int before_arr = top_log.arrivals;
    LONG bsm_r = BroadcastSystemMessageW(BSF_NOHANG, &bsm_recips, WM_DEVICECHANGE, DBT_DEVICEARRIVAL, (LPARAM)&bsm_vol);
    pump_messages();
    CHECK(bsm_r > 0 && top_log.arrivals == before_arr + 1 && (top_log.last_arrival_mask & (1u << 4)),
          "BroadcastSystemMessageW WM_DEVICECHANGE delivered E: arrival");

    CHECK(UnregisterDeviceNotification(h_vol_all), "unregister h_vol_all");
    CHECK(UnregisterDeviceNotification(h_vol_mis), "unregister h_vol_mis");
    DestroyWindow(hwnd_msg_mismatch);
    DestroyWindow(hwnd_msg_all);
    DestroyWindow(hwnd_top);
    VirtualFree(noacc, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    g_mounts = argc > 1 && !strcmp(argv[1], "mounts");
    if (!g_mounts) test_winspool_and_pdf();
    test_devnotify_and_hotplug();
    if (g_fails) {
        printf("TEST_P5B2_CUPS_DEVCHANGE_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P5B2_CUPS_DEVCHANGE_1440 OK\n");
    return 0;
}
