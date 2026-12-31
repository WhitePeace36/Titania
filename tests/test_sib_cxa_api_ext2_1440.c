/*
 * Regression test for cached tt_builtin_lookup wrappers & unguarded lookup sites
 * across 15 disjoint files (w1440-sib-cxa-api-ext2):
 *   oleaut32_ext, dshow_classes, winspool_ext, rasapi32_pbk, kernelbase_p3_ext,
 *   version, cmd_exe, user32_more, user32_ext, oleclip, shell_fileop,
 *   ole32_oleobj, crypt_cert, crypt_keys, dx8vb.
 *
 * Exercises both cold first-call lookup and hot cached repeat calls (including
 * multi-threaded concurrent calls) to verify per-call-site slots never alias
 * across different (dll, name) pairs and preserve exact Win11 behavior.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <olectl.h>
#include <ole2.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <winspool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

/* 1. oleaut32_ext: OleCreateFontIndirect, OleCreatePictureIndirect, VarFormatDateTime */
static void test_oleaut32_ext(void)
{
    for (int iter = 0; iter < 4; iter++) {
        FONTDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.cbSizeofstruct = sizeof(fd);
        fd.lpstrName = L"Arial";
        fd.cySize.int64 = 120000; /* 12 pt */
        fd.sWeight = FW_NORMAL;
        IFont *font = NULL;
        HRESULT hr = OleCreateFontIndirect(&fd, &IID_IFont, (void **)&font);
        CHECK(hr == S_OK && font != NULL, "OleCreateFontIndirect iter=%d hr=0x%lx", iter, (unsigned long)hr);
        if (font) {
            HFONT hf = NULL;
            hr = IFont_get_hFont(font, &hf);
            CHECK(hr == S_OK && hf != NULL, "IFont::get_hFont iter=%d hr=0x%lx", iter, (unsigned long)hr);
            IFont_Release(font);
        }

        HBITMAP hb = CreateBitmap(4, 4, 1, 32, NULL);
        CHECK(hb != NULL, "CreateBitmap iter=%d", iter);
        if (hb) {
            PICTDESC pd;
            memset(&pd, 0, sizeof(pd));
            pd.cbSizeofstruct = sizeof(pd);
            pd.picType = PICTYPE_BITMAP;
            pd.bmp.hbitmap = hb;
            IPicture *pic = NULL;
            hr = OleCreatePictureIndirect(&pd, &IID_IPicture, TRUE, (void **)&pic);
            CHECK(hr == S_OK && pic != NULL, "OleCreatePictureIndirect iter=%d hr=0x%lx", iter, (unsigned long)hr);
            if (pic) {
                OLE_XSIZE_HIMETRIC w = 0, h = 0;
                hr = IPicture_get_Width(pic, &w);
                CHECK(hr == S_OK && w > 0, "IPicture::get_Width iter=%d hr=0x%lx w=%ld", iter, (unsigned long)hr, (long)w);
                hr = IPicture_get_Height(pic, &h);
                CHECK(hr == S_OK && h > 0, "IPicture::get_Height iter=%d hr=0x%lx h=%ld", iter, (unsigned long)hr, (long)h);
                IPicture_Release(pic);
            } else {
                DeleteObject(hb);
            }
        }

        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_DATE;
        V_DATE(&v) = 45000.0;
        BSTR out = NULL;
        hr = VarFormatDateTime(&v, 0, 0, &out);
        CHECK(hr == S_OK && out != NULL && out[0] != 0, "VarFormatDateTime iter=%d hr=0x%lx", iter, (unsigned long)hr);
        if (out) SysFreeString(out);
    }
}

/* 2. dshow_classes: SystemDeviceEnum + FilterMapper2 */
static void test_dshow_classes(void)
{
    static const CLSID CLSID_SystemDeviceEnum_ =
        { 0x62BE5D10, 0x60EB, 0x11D0, { 0xBD, 0x3B, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };
    static const IID IID_ICreateDevEnum_ =
        { 0x29840822, 0x5B84, 0x11D0, { 0xBD, 0x3B, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };
    static const CLSID CLSID_AudioRendererCategory_ =
        { 0xE0F158E1, 0xCB04, 0x11D0, { 0xBD, 0x4E, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };
    static const CLSID CLSID_LegacyAmFilterCategory_ =
        { 0x083863F1, 0x70DE, 0x11D0, { 0xBD, 0x40, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };

    typedef struct ICreateDevEnum_v {
        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        HRESULT (WINAPI *CreateClassEnumerator)(void *, REFCLSID, IEnumMoniker **, DWORD);
    } ICreateDevEnum_v;
    typedef struct ICreateDevEnum_o { const ICreateDevEnum_v *lpVtbl; } ICreateDevEnum_o;

    for (int iter = 0; iter < 3; iter++) {
        ICreateDevEnum_o *de = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_SystemDeviceEnum_, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_ICreateDevEnum_, (void **)&de);
        CHECK(hr == S_OK && de != NULL, "CoCreateInstance(SystemDeviceEnum) iter=%d hr=0x%lx", iter, (unsigned long)hr);
        if (de) {
            IEnumMoniker *em = NULL;
            hr = de->lpVtbl->CreateClassEnumerator(de, &CLSID_AudioRendererCategory_, &em, 0);
            CHECK(hr == S_OK || hr == S_FALSE, "CreateClassEnumerator(Audio) iter=%d hr=0x%lx", iter, (unsigned long)hr);
            if (em) IEnumMoniker_Release(em);
            em = NULL;
            hr = de->lpVtbl->CreateClassEnumerator(de, &CLSID_LegacyAmFilterCategory_, &em, 0);
            CHECK(hr == S_OK || hr == S_FALSE, "CreateClassEnumerator(Legacy) iter=%d hr=0x%lx", iter, (unsigned long)hr);
            if (em) IEnumMoniker_Release(em);
            de->lpVtbl->Release(de);
        }
    }
}

/* 3. winspool_ext: localspl InitializePrintProvidor + spoolss/winspool.drv forwarding */
static void test_winspool_ext(void)
{
    HMODULE hlspl = LoadLibraryW(L"localspl.dll");
    if (hlspl) {
        typedef BOOL (WINAPI *init_prov_t)(void *, DWORD, LPWSTR);
        init_prov_t pInitProv = (init_prov_t)GetProcAddress(hlspl, "InitializePrintProvidor");
        CHECK(pInitProv != NULL, "localspl!InitializePrintProvidor present");
        if (pInitProv) {
            void *prov[40];
            for (int iter = 0; iter < 3; iter++) {
                memset(prov, 0, sizeof(prov));
                BOOL ok = pInitProv(prov, (DWORD)sizeof(prov), NULL);
                CHECK(ok, "InitializePrintProvidor iter=%d", iter);
                /* Verify distinct WS_API slots (OpenPrinterW, GetPrinterW, EnumPrintersW, GetPrinterDriverW, ClosePrinter, GetFormW, EnumFormsW) */
                CHECK(prov[0] != NULL && prov[7] != NULL && prov[8] != NULL && prov[11] != NULL &&
                      prov[31] != NULL && prov[34] != NULL && prov[36] != NULL,
                      "InitializePrintProvidor WS_API slots populated iter=%d", iter);
                CHECK(prov[0] != prov[31] && prov[7] != prov[8] && prov[34] != prov[36],
                      "InitializePrintProvidor WS_API slots distinct iter=%d", iter);
            }
        }
        FreeLibrary(hlspl);
    }

    HMODULE hspl = LoadLibraryW(L"spoolss.dll");
    if (hspl) {
        typedef BOOL (WINAPI *init_ws_t)(void **);
        typedef BOOL (WINAPI *enum_prn_t)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
        init_ws_t pInit = (init_ws_t)GetProcAddress(hspl, "SplInitializeWinSpoolDrv");
        enum_prn_t pEnum = (enum_prn_t)GetProcAddress(hspl, "EnumPrintersW");
        CHECK(pInit != NULL && pEnum != NULL, "spoolss exports present");
        if (pInit) {
            void *tbl[9];
            for (int iter = 0; iter < 3; iter++) {
                memset(tbl, 0, sizeof(tbl));
                BOOL ok = pInit(tbl);
                CHECK(ok, "SplInitializeWinSpoolDrv iter=%d", iter);
                CHECK(tbl[0] != NULL && tbl[8] != NULL && tbl[0] != tbl[8],
                      "SplInitializeWinSpoolDrv slots[0..8] populated iter=%d", iter);
            }
        }
        if (pEnum) {
            for (int iter = 0; iter < 3; iter++) {
                DWORD need = 0, ret = 0;
                SetLastError(0);
                pEnum(PRINTER_ENUM_LOCAL, NULL, 1, NULL, 0, &need, &ret);
                DWORD gle = GetLastError();
                CHECK(gle == 0 || gle == ERROR_INSUFFICIENT_BUFFER, "spoolss EnumPrintersW iter=%d gle=%lu", iter, (unsigned long)gle);
            }
        }
        FreeLibrary(hspl);
    }

    for (int iter = 0; iter < 3; iter++) {
        DWORD need = 0, ret = 0;
        SetLastError(0);
        EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 1, NULL, 0, &need, &ret);
        DWORD gle = GetLastError();
        CHECK(gle == 0 || gle == ERROR_INSUFFICIENT_BUFFER, "winspool EnumPrintersW iter=%d gle=%lu", iter, (unsigned long)gle);
    }
}

/* 4. rasapi32_pbk: RasEnumEntriesW (hits SHGetKnownFolderPath, CoTaskMemFree, GetFullPathNameW, CompareStringOrdinal) */
static void test_rasapi32_pbk(void)
{
    HMODULE hras = LoadLibraryW(L"rasapi32.dll");
    CHECK(hras != NULL, "LoadLibraryW(rasapi32.dll)");
    if (!hras) return;
    typedef DWORD (WINAPI *ras_enum_t)(LPCWSTR, LPCWSTR, void *, LPDWORD, LPDWORD);
    ras_enum_t pEnum = (ras_enum_t)GetProcAddress(hras, "RasEnumEntriesW");
    CHECK(pEnum != NULL, "GetProcAddress(RasEnumEntriesW)");
    if (pEnum) {
        for (int iter = 0; iter < 3; iter++) {
            DWORD cb = 0, cnt = 0;
            DWORD r = pEnum(NULL, NULL, NULL, &cb, &cnt);
            CHECK(r == 0 || r == 603 /* ERROR_BUFFER_TOO_SMALL */, "RasEnumEntriesW iter=%d r=%lu", iter, (unsigned long)r);
        }
    }
    FreeLibrary(hras);
}

/* 5. kernelbase_p3_ext: GetLocaleInfoW / SetLocaleInfoW (intl reg overrides) */
static void test_kernelbase_p3_ext(void)
{
    for (int iter = 0; iter < 3; iter++) {
        WCHAR buf[64] = {0};
        int n = GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SSHORTDATE, buf, 64);
        CHECK(n > 1 && buf[0] != 0, "GetLocaleInfoW(SSHORTDATE) iter=%d n=%d", iter, n);
        if (iter == 0 && n > 1) {
            BOOL ok = SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SSHORTDATE, buf);
            CHECK(ok, "SetLocaleInfoW(SSHORTDATE round-trip)");
        }
    }
}

/* 6. version.dll: VerLanguageNameW + GetFileVersionInfoSizeW/W + VerFindFileW */
static void test_version(void)
{
    for (int iter = 0; iter < 4; iter++) {
        WCHAR lang[128] = {0};
        DWORD len = VerLanguageNameW(0x0409, lang, 128);
        CHECK(len > 0 && lang[0] != 0, "VerLanguageNameW(0x0409) iter=%d len=%lu", iter, (unsigned long)len);

        DWORD dummy = 0;
        DWORD sz = GetFileVersionInfoSizeW(L"kernel32.dll", &dummy);
        CHECK(sz > 0, "GetFileVersionInfoSizeW(kernel32.dll) iter=%d sz=%lu", iter, (unsigned long)sz);
        if (sz > 0) {
            void *buf = malloc(sz);
            CHECK(buf != NULL, "malloc(%lu)", (unsigned long)sz);
            if (buf) {
                BOOL ok = GetFileVersionInfoW(L"kernel32.dll", 0, sz, buf);
                CHECK(ok, "GetFileVersionInfoW iter=%d", iter);
                free(buf);
            }
        }

        WCHAR cur[MAX_PATH] = {0}, dst[MAX_PATH] = {0};
        UINT cur_len = MAX_PATH, dst_len = MAX_PATH;
        DWORD fl = VerFindFileW(VFFF_ISSHAREDFILE, L"nonexistent_ext2_1440.dll", NULL, L"C:\\", cur, &cur_len, dst, &dst_len);
        CHECK(dst[0] != 0 && dst_len > 0, "VerFindFileW iter=%d fl=0x%lx", iter, (unsigned long)fl);
    }
}

/* 7. cmd_exe: run builtin cmd.exe /c exit /b 0 (exercises CLI_API SetConsoleMode) */
static void test_cmd_exe(void)
{
    for (int iter = 0; iter < 2; iter++) {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        WCHAR cmd[] = L"cmd.exe /c exit /b 0";
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW(cmd.exe) iter=%d", iter);
        if (ok) {
            DWORD w = WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "cmd.exe exit iter=%d w=%lu ec=%lu", iter, (unsigned long)w, (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

/* 8 & 9. user32_more + user32_ext */
static BOOL CALLBACK enum_cb(HWND h, LPARAM lp)
{
    (void)h;
    (*(int *)lp)++;
    return TRUE;
}
static int g_accel_cmd = 0;
static LRESULT CALLBACK ext2_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND) {
        g_accel_cmd = LOWORD(wp);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void test_user32_more_and_ext(void)
{
    /* user32_more: invalid handle checks + ShutdownBlockReason + CloseWindow + EnumDesktopWindows + OpenDesktopA */
    for (int iter = 0; iter < 3; iter++) {
        SetLastError(0);
        BOOL ok = CloseWindow(NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "CloseWindow(NULL) iter=%d", iter);
    }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = ext2_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Ext2CachedApiWnd";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"Ext2", WS_OVERLAPPEDWINDOW,
                             0, 0, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW");
    if (!h) return;

    for (int iter = 0; iter < 3; iter++) {
        CHECK(ShutdownBlockReasonCreate(h, L"ext2-reason"), "ShutdownBlockReasonCreate iter=%d", iter);
        WCHAR q[64] = {0};
        DWORD qlen = 64;
        CHECK(ShutdownBlockReasonQuery(h, q, &qlen) && wcscmp(q, L"ext2-reason") == 0, "ShutdownBlockReasonQuery iter=%d", iter);
        CHECK(ShutdownBlockReasonDestroy(h), "ShutdownBlockReasonDestroy iter=%d", iter);

        int count = 0;
        CHECK(EnumDesktopWindows(NULL, enum_cb, (LPARAM)&count), "EnumDesktopWindows iter=%d", iter);
        HDESK desk = OpenDesktopA("Default", 0, FALSE, GENERIC_READ);
        if (desk) CloseDesktop(desk);

        /* user32_ext: TranslateAcceleratorW, DisplayAffinity, SetWindowRgn, PrintWindow, LockWindowUpdate */
        ACCEL ac = { FVIRTKEY, 'A', 4242 };
        HACCEL ha = CreateAcceleratorTableW(&ac, 1);
        CHECK(ha != NULL, "CreateAcceleratorTableW iter=%d", iter);
        if (ha) {
            g_accel_cmd = 0;
            MSG msg;
            memset(&msg, 0, sizeof(msg));
            msg.hwnd = h;
            msg.message = WM_KEYDOWN;
            msg.wParam = 'A';
            int tr = TranslateAcceleratorW(h, ha, &msg);
            CHECK(tr != 0 && g_accel_cmd == 4242, "TranslateAcceleratorW iter=%d tr=%d cmd=%d", iter, tr, g_accel_cmd);
            DestroyAcceleratorTable(ha);
        }

        DWORD aff = 0xDEAD;
        CHECK(SetWindowDisplayAffinity(h, 1 /* WDA_MONITOR */), "SetWindowDisplayAffinity iter=%d", iter);
        CHECK(GetWindowDisplayAffinity(h, &aff) && aff == 1, "GetWindowDisplayAffinity iter=%d aff=%lu", iter, (unsigned long)aff);
        CHECK(SetWindowDisplayAffinity(h, 0), "SetWindowDisplayAffinity(0) iter=%d", iter);

        HRGN rgn = CreateRectRgn(0, 0, 50, 50);
        CHECK(SetWindowRgn(h, rgn, FALSE) != 0, "SetWindowRgn iter=%d", iter);
        CHECK(SetWindowRgn(h, NULL, FALSE) != 0, "SetWindowRgn(NULL) iter=%d", iter);

        HDC memdc = CreateCompatibleDC(NULL);
        HBITMAP bmp = CreateCompatibleBitmap(memdc, 64, 64);
        HGDIOBJ old = SelectObject(memdc, bmp);
        CHECK(PrintWindow(h, memdc, 0), "PrintWindow iter=%d", iter);
        SelectObject(memdc, old);
        DeleteObject(bmp);
        DeleteDC(memdc);

        CHECK(LockWindowUpdate(h), "LockWindowUpdate(h) iter=%d", iter);
        CHECK(LockWindowUpdate(NULL), "LockWindowUpdate(NULL) iter=%d", iter);
    }

    CHECK(CloseWindow(h), "CloseWindow(h)");
    DestroyWindow(h);
}

/* 10. oleclip: OleGetClipboard / OleSetClipboard / OleFlushClipboard */
static void test_oleclip(void)
{
    for (int iter = 0; iter < 3; iter++) {
        HRESULT hr = OleSetClipboard(NULL);
        CHECK(hr == S_OK, "OleSetClipboard(NULL) iter=%d hr=0x%lx", iter, (unsigned long)hr);
        IDataObject *obj = NULL;
        hr = OleGetClipboard(&obj);
        CHECK(hr == S_OK && obj != NULL, "OleGetClipboard iter=%d hr=0x%lx", iter, (unsigned long)hr);
        if (obj) IDataObject_Release(obj);
        hr = OleFlushClipboard();
        CHECK(hr == S_OK, "OleFlushClipboard iter=%d hr=0x%lx", iter, (unsigned long)hr);
    }
}

/* 11. shell_fileop: GetDlgItem/SetDlgItemTextW/GetDlgItemTextW + SHFileOperationW (FO_COPY + FO_DELETE) */
static void test_shell_fileop(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Ext2DlgHost";
    RegisterClassW(&wc);

    HWND dlg = CreateWindowExW(0, wc.lpszClassName, L"Host", WS_OVERLAPPEDWINDOW,
                               0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND child = dlg ? CreateWindowExW(0, L"STATIC", L"init", WS_CHILD,
                                       0, 0, 50, 20, dlg, (HMENU)(INT_PTR)101, wc.hInstance, NULL) : NULL;
    CHECK(dlg != NULL && child != NULL, "dialog host + child created");
    if (dlg && child) {
        for (int iter = 0; iter < 3; iter++) {
            CHECK(GetDlgItem(dlg, 101) == child, "GetDlgItem iter=%d", iter);
            CHECK(SetDlgItemTextW(dlg, 101, L"cached-text"), "SetDlgItemTextW iter=%d", iter);
            WCHAR txt[32] = {0};
            UINT n = GetDlgItemTextW(dlg, 101, txt, 32);
            CHECK(n == 11 && wcscmp(txt, L"cached-text") == 0, "GetDlgItemTextW iter=%d n=%u", iter, n);
        }
        DestroyWindow(dlg);
    }

    WCHAR tmpdir[MAX_PATH] = {0};
    DWORD tn = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tn > 0 && tn < MAX_PATH - 64, "GetTempPathW");
    if (tn > 0 && tn < MAX_PATH - 64) {
        for (int iter = 0; iter < 2; iter++) {
            WCHAR src[MAX_PATH + 2] = {0}, dst[MAX_PATH + 2] = {0};
            swprintf(src, MAX_PATH, L"%sext2_fo_src_%lu_%d.txt", tmpdir, (unsigned long)GetCurrentProcessId(), iter);
            swprintf(dst, MAX_PATH, L"%sext2_fo_dst_%lu_%d.txt", tmpdir, (unsigned long)GetCurrentProcessId(), iter);
            HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(src) iter=%d", iter);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD bw = 0;
                WriteFile(hf, "hello", 5, &bw, NULL);
                CloseHandle(hf);

                SHFILEOPSTRUCTW op;
                memset(&op, 0, sizeof(op));
                op.wFunc = FO_COPY;
                op.pFrom = src; /* double-NUL because zero-initialized */
                op.pTo = dst;
                op.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
                int r = SHFileOperationW(&op);
                CHECK(r == 0 && GetFileAttributesW(dst) != INVALID_FILE_ATTRIBUTES, "SHFileOperationW(FO_COPY) iter=%d r=%d", iter, r);

                memset(&op, 0, sizeof(op));
                op.wFunc = FO_DELETE;
                op.pFrom = dst;
                op.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI;
                r = SHFileOperationW(&op);
                CHECK(r == 0 && GetFileAttributesW(dst) == INVALID_FILE_ATTRIBUTES, "SHFileOperationW(FO_DELETE dst) iter=%d r=%d", iter, r);

                DeleteFileW(src);
            }
        }
    }
}

/* 12. ole32_oleobj: OleCreateFromFile / OleLoad */
static void test_ole32_oleobj(void)
{
    for (int iter = 0; iter < 3; iter++) {
        IStorage *stg = NULL;
        HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile iter=%d hr=0x%lx", iter, (unsigned long)hr);
        if (stg) {
            void *out = NULL;
            hr = OleCreateFromFile(&CLSID_NULL, L"C:\\nonexistent_ext2_1440.bin", &IID_IUnknown,
                                   OLERENDER_NONE, NULL, NULL, stg, &out);
            CHECK(FAILED(hr) && out == NULL, "OleCreateFromFile(missing) iter=%d hr=0x%lx", iter, (unsigned long)hr);
            IStorage_Release(stg);
        }
    }
}

/* 13 & 14. crypt_cert + crypt_keys: CertCreateSelfSignCertificate, CertEnumCertificatesInStore, CryptAcquireCertificatePrivateKey */
static void test_crypt_cert_and_keys(void)
{
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(store != NULL, "CertOpenStore(MEMORY)");
    if (!store) return;

    BYTE name_blob_buf[128];
    DWORD name_cb = sizeof(name_blob_buf);
    BOOL enc = CertStrToNameW(X509_ASN_ENCODING, L"CN=Ext2CachedApiTest", CERT_X500_NAME_STR,
                              NULL, name_blob_buf, &name_cb, NULL);
    CHECK(enc, "CertStrToNameW");
    if (enc) {
        CERT_NAME_BLOB subj = { name_cb, name_blob_buf };
        for (int iter = 0; iter < 2; iter++) {
            PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
            CHECK(cert != NULL, "CertCreateSelfSignCertificate iter=%d", iter);
            if (cert) {
                PCCERT_CONTEXT added = NULL;
                CHECK(CertAddCertificateContextToStore(store, cert, CERT_STORE_ADD_ALWAYS, &added) && added != NULL,
                      "CertAddCertificateContextToStore iter=%d", iter);
                if (added) {
                    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hkey = 0;
                    DWORD spec = 0;
                    BOOL free_it = FALSE;
                    BOOL acq = CryptAcquireCertificatePrivateKey(added, 0, NULL, &hkey, &spec, &free_it);
                    if (acq && free_it && hkey) {
                        if (spec != CERT_NCRYPT_KEY_SPEC) CryptReleaseContext(hkey, 0);
                    }
                    CertFreeCertificateContext(added);
                }
                CertFreeCertificateContext(cert);
            }
        }
        int cnt = 0;
        PCCERT_CONTEXT cur = NULL;
        while ((cur = CertEnumCertificatesInStore(store, cur)) != NULL) cnt++;
        CHECK(cnt == 2, "CertEnumCertificatesInStore count=%d (expected 2)", cnt);
    }
    CertCloseStore(store, 0);
}

/* 15. dx8vb: VB_NewBuffer + DXLockArray8 + DXUnlockArray8 (hits DX8_OA SafeArray*) */
static void test_dx8vb(void)
{
    HMODULE hdx = LoadLibraryW(L"dx8vb.dll");
    CHECK(hdx != NULL, "LoadLibraryW(dx8vb.dll)");
    if (!hdx) return;
    typedef HRESULT (WINAPI *newbuf_t)(SAFEARRAY **, LONG *);
    typedef HRESULT (WINAPI *lock_t)(SAFEARRAY **, void **);
    typedef HRESULT (WINAPI *unlock_t)(SAFEARRAY **);
    newbuf_t pNew = (newbuf_t)GetProcAddress(hdx, "VB_NewBuffer");
    lock_t pLock = (lock_t)GetProcAddress(hdx, "DXLockArray8");
    unlock_t pUnlock = (unlock_t)GetProcAddress(hdx, "DXUnlockArray8");
    CHECK(pNew != NULL && pLock != NULL && pUnlock != NULL, "dx8vb SafeArray exports present");
    if (pNew && pLock && pUnlock) {
        for (int iter = 0; iter < 3; iter++) {
            SAFEARRAY *sa = NULL;
            LONG off = -1;
            HRESULT hr = pNew(&sa, &off);
            CHECK(hr == S_OK && sa != NULL && off == 0, "VB_NewBuffer iter=%d hr=0x%lx", iter, (unsigned long)hr);
            if (sa) {
                void *pv = NULL;
                hr = pLock(&sa, &pv);
                CHECK(hr == S_OK, "DXLockArray8 iter=%d hr=0x%lx", iter, (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    hr = pUnlock(&sa);
                    CHECK(hr == S_OK, "DXUnlockArray8 iter=%d hr=0x%lx", iter, (unsigned long)hr);
                }
                SafeArrayDestroy(sa);
            }
        }
    }
    FreeLibrary(hdx);
}

/* 16. Multi-threaded concurrent cold/hot slot stress */
static DWORD WINAPI mt_worker(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 64; i++) {
        WCHAR lang[64] = {0};
        if (VerLanguageNameW(0x0409, lang, 64) == 0) return 1;
        SetLastError(0);
        if (CloseWindow(NULL) != FALSE || GetLastError() != ERROR_INVALID_WINDOW_HANDLE) return 2;
        WCHAR dt[64] = {0};
        if (GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SSHORTDATE, dt, 64) <= 1) return 3;
    }
    return 0;
}

static void test_mt_concurrent(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_worker, NULL, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            DWORD w = WaitForSingleObject(th[i], 15000);
            DWORD ec = 99;
            GetExitCodeThread(th[i], &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "mt_worker %d w=%lu ec=%lu", i, (unsigned long)w, (unsigned long)ec);
            CloseHandle(th[i]);
        }
    }
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%lx", (unsigned long)hr);

    test_oleaut32_ext();
    test_dshow_classes();
    test_winspool_ext();
    test_rasapi32_pbk();
    test_kernelbase_p3_ext();
    test_version();
    test_cmd_exe();
    test_user32_more_and_ext();
    test_oleclip();
    test_shell_fileop();
    test_ole32_oleobj();
    test_crypt_cert_and_keys();
    test_dx8vb();
    test_mt_concurrent();

    OleUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_SIB_CXA_API_EXT2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_API_EXT2_1440 OK\n");
    return 0;
}
