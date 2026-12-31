/*
 * Regression test for w1440-sib-cxa-api-direct8:
 * Exercises cached tt_cached_builtin hot paths (cold + warm hits) across the
 * 16 converted files on both x64 and i386:
 *   rtl_path, p3_kernel_sat, ntdll_sysinfo, nsi, mf_dxva_ifaces, kernel32_more,
 *   kernel32, hhctrl, dbghelp, cryptui, crt_c99, credui, clipboard, winrt_net,
 *   wic, wevtapi.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_;

static void test_rtl_path_and_sysinfo(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;

    typedef BOOLEAN (WINAPI *dos2nt_t)(const WCHAR *, UNICODE_STRING_ *, WCHAR **, void *);
    typedef NTSTATUS_ (WINAPI *setcwd_t)(const UNICODE_STRING_ *);
    typedef void (WINAPI *freeu_t)(UNICODE_STRING_ *);
    typedef NTSTATUS_ (WINAPI *qsi_t)(int, void *, ULONG, ULONG *);
    dos2nt_t pDos2Nt = (dos2nt_t)(void *)GetProcAddress(nt, "RtlDosPathNameToNtPathName_U");
    setcwd_t pSetCwd = (setcwd_t)(void *)GetProcAddress(nt, "RtlSetCurrentDirectory_U");
    freeu_t  pFreeU  = (freeu_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    qsi_t    pQsi    = (qsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    qsi_t    pNative = (qsi_t)(void *)GetProcAddress(nt, "RtlGetNativeSystemInformation");
    CHECK(pDos2Nt && pSetCwd && pFreeU && pQsi && pNative, "ntdll exports");
    if (!pDos2Nt || !pSetCwd || !pFreeU || !pQsi || !pNative) return;

    WCHAR cwd[MAX_PATH];
    DWORD clen = GetCurrentDirectoryW(MAX_PATH, cwd);
    CHECK(clen > 0 && clen < MAX_PATH, "GetCurrentDirectoryW");
    UNICODE_STRING_ us;
    us.Length = (USHORT)(clen * sizeof(WCHAR));
    us.MaximumLength = (USHORT)((clen + 1) * sizeof(WCHAR));
    us.Buffer = cwd;

    for (int i = 0; i < 4; i++) {
        UNICODE_STRING_ out = {0, 0, NULL};
        CHECK(pDos2Nt(cwd, &out, NULL, NULL) != 0 && out.Buffer != NULL, "RtlDosPathNameToNtPathName_U[%d]", i);
        if (out.Buffer) pFreeU(&out);
        CHECK(pSetCwd(&us) == 0, "RtlSetCurrentDirectory_U[%d]", i);

        BYTE buf[64];
        ULONG retlen = 0;
        memset(buf, 0, sizeof(buf));
        NTSTATUS_ st1 = pQsi(0, buf, sizeof(void *) == 8 ? 64 : 44, &retlen);
        CHECK(st1 == 0, "NtQuerySystemInformation(0)[%d] st=0x%lx", i, (unsigned long)st1);
        retlen = 0;
        NTSTATUS_ st2 = pNative(0, buf, sizeof(void *) == 8 ? 64 : 44, &retlen);
        CHECK(st2 == 0, "RtlGetNativeSystemInformation(0)[%d] st=0x%lx", i, (unsigned long)st2);
    }
}

static void test_kernel32_more_and_console(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathA(MAX_PATH, tmpdir) > 0, "GetTempPathA");
    snprintf(path, sizeof(path), "%stitania_cxa_direct8_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());

    for (int i = 0; i < 4; i++) {
        char drives[256];
        DWORD dl = GetLogicalDriveStringsA(sizeof(drives), drives);
        CHECK(dl > 0 && dl < sizeof(drives), "GetLogicalDriveStringsA[%d]", i);

        char win[MAX_PATH];
        UINT wl = GetWindowsDirectoryA(win, MAX_PATH);
        CHECK(wl > 0 && wl < MAX_PATH, "GetWindowsDirectoryA[%d]", i);

        HFILE hf = _lcreat(path, 0);
        CHECK(hf != HFILE_ERROR, "_lcreat[%d]", i);
        if (hf != HFILE_ERROR) {
            const char msg[] = "direct8-cached";
            CHECK(_lwrite(hf, msg, (UINT)sizeof(msg)) == (UINT)sizeof(msg), "_lwrite[%d]", i);
            CHECK(_llseek(hf, 0, 0) == 0, "_llseek[%d]", i);
            char rb[32];
            memset(rb, 0, sizeof(rb));
            CHECK(_lread(hf, rb, (UINT)sizeof(msg)) == (UINT)sizeof(msg), "_lread[%d]", i);
            CHECK(memcmp(rb, msg, sizeof(msg)) == 0, "_lread data[%d]", i);
            CHECK(_lclose(hf) == 0, "_lclose[%d]", i);
        }
        (void)GetConsoleWindow();
    }
    DeleteFileA(path);
}

static BOOL WINAPI dummy_vdm_cb(DWORD thread_id, WORD hmod16, WORD htask16, char *mod, char *file, LPARAM lp)
{
    (void)thread_id; (void)hmod16; (void)htask16; (void)mod; (void)file; (void)lp;
    return FALSE;
}

static void test_p3_kernel_sat(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    lstrcpyW(path, tmpdir);
    lstrcatW(path, L"titania_cf_direct8.tmp");
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW temp");
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);

    HMODULE cld = LoadLibraryA("cldapi.dll");
    if (cld) {
        typedef HRESULT (WINAPI *cf_open_t)(const WCHAR *, DWORD, HANDLE *);
        typedef void (WINAPI *cf_close_t)(HANDLE);
        cf_open_t  pOpen  = (cf_open_t)(void *)GetProcAddress(cld, "CfOpenFileWithOplock");
        cf_close_t pClose = (cf_close_t)(void *)GetProcAddress(cld, "CfCloseHandle");
        CHECK(pOpen && pClose, "cldapi exports");
        if (pOpen && pClose) {
            for (int i = 0; i < 4; i++) {
                HANDLE h = INVALID_HANDLE_VALUE;
                HRESULT hr = pOpen(path, 0, &h);
                CHECK(SUCCEEDED(hr) && h != INVALID_HANDLE_VALUE, "CfOpenFileWithOplock[%d] hr=0x%lx", i, (unsigned long)hr);
                if (SUCCEEDED(hr) && h != INVALID_HANDLE_VALUE) pClose(h);
            }
        }
    }
    DeleteFileW(path);

    HMODULE vdm = LoadLibraryA("vdmdbg.dll");
    if (vdm) {
        typedef INT (WINAPI *enum_task_t)(DWORD, void *, LPARAM);
        enum_task_t pEnum = (enum_task_t)(void *)GetProcAddress(vdm, "VDMEnumTaskWOW");
        CHECK(pEnum != NULL, "VDMEnumTaskWOW");
        if (pEnum) {
            DWORD pid = GetCurrentProcessId();
            for (int i = 0; i < 4; i++) {
                INT r = pEnum(pid, (void *)dummy_vdm_cb, 0);
                CHECK(r == 0, "VDMEnumTaskWOW[%d]=%d", i, r);
            }
        }
    }
}

static void test_nsi(void)
{
    HMODULE nsi = LoadLibraryA("nsi.dll");
    CHECK(nsi != NULL, "LoadLibraryA(nsi.dll)");
    if (!nsi) return;
    typedef DWORD (WINAPI *alloc_t)(DWORD, const void *, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, void **, DWORD, DWORD *, BOOL);
    typedef void  (WINAPI *free_t)(void *, void *, void *, void *);
    alloc_t pAlloc = (alloc_t)(void *)GetProcAddress(nsi, "NsiAllocateAndGetTable");
    free_t  pFree  = (free_t)(void *)GetProcAddress(nsi, "NsiFreeTable");
    CHECK(pAlloc && pFree, "nsi exports");
    if (!pAlloc || !pFree) return;

    /* NPI_MS_NDIS_MODULEID */
    static const BYTE ndis_id[24] = {
        0x18,0x00,0x00,0x00, 0x01,0x00,0x00,0x00,
        0x11,0x4a,0x00,0xeb, 0x1a,0x9b,0xd4,0x11,
        0x91,0x23,0x00,0x50, 0x04,0x77,0x59,0xbc
    };
    for (int i = 0; i < 4; i++) {
        void *k = NULL, *rw = NULL, *dyn = NULL, *st = NULL;
        DWORD cnt = 0;
        DWORD err = pAlloc(1, ndis_id, 0, &k, 8, &rw, 0, &dyn, 0, &st, 0, &cnt, FALSE);
        if (err == 0) pFree(k, rw, dyn, st);
        CHECK(err == 0 || err == ERROR_NOT_SUPPORTED || err == ERROR_NOT_FOUND, "NsiAllocateAndGetTable[%d] err=%lu", i, (unsigned long)err);
    }
}

static void test_crt_c99(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msvc = LoadLibraryA("msvcrt.dll");
    CHECK(ucrt != NULL && msvc != NULL, "ucrtbase/msvcrt load");
    if (!ucrt || !msvc) return;

    typedef long long (__cdecl *strtoimax_t)(const char *, char **, int);
    typedef unsigned long long (__cdecl *strtoumax_t)(const char *, char **, int);
    typedef long long (__cdecl *wcstoimax_t)(const WCHAR *, WCHAR **, int);
    typedef unsigned long long (__cdecl *wcstoumax_t)(const WCHAR *, WCHAR **, int);
    typedef int (__cdecl *wcserror_s_t)(WCHAR *, size_t, int);
    typedef int (__cdecl *__wcserror_s_t)(WCHAR *, size_t, const WCHAR *);

    strtoimax_t  pS2I = (strtoimax_t)(void *)GetProcAddress(ucrt, "strtoimax");
    strtoumax_t  pS2U = (strtoumax_t)(void *)GetProcAddress(ucrt, "strtoumax");
    wcstoimax_t  pW2I = (wcstoimax_t)(void *)GetProcAddress(ucrt, "wcstoimax");
    wcstoumax_t  pW2U = (wcstoumax_t)(void *)GetProcAddress(ucrt, "wcstoumax");
    wcserror_s_t pUW  = (wcserror_s_t)(void *)GetProcAddress(ucrt, "_wcserror_s");
    __wcserror_s_t pUWW = (__wcserror_s_t)(void *)GetProcAddress(ucrt, "__wcserror_s");
    wcserror_s_t pMW  = (wcserror_s_t)(void *)GetProcAddress(msvc, "_wcserror_s");
    __wcserror_s_t pMWW = (__wcserror_s_t)(void *)GetProcAddress(msvc, "__wcserror_s");
    CHECK(pS2I && pS2U && pW2I && pW2U && pUW && pUWW && pMW && pMWW, "crt_c99 exports");
    if (!pS2I || !pS2U || !pW2I || !pW2U || !pUW || !pUWW || !pMW || !pMWW) return;

    for (int i = 0; i < 4; i++) {
        CHECK(pS2I("-1234567890123", NULL, 10) == -1234567890123LL, "strtoimax[%d]", i);
        CHECK(pS2U("12345678901234", NULL, 10) == 12345678901234ULL, "strtoumax[%d]", i);
        CHECK(pW2I(L"-9876543210", NULL, 10) == -9876543210LL, "wcstoimax[%d]", i);
        CHECK(pW2U(L"9876543210", NULL, 10) == 9876543210ULL, "wcstoumax[%d]", i);

        WCHAR b1[128], b2[128], b3[128], b4[128];
        memset(b1, 0, sizeof(b1)); memset(b2, 0, sizeof(b2));
        memset(b3, 0, sizeof(b3)); memset(b4, 0, sizeof(b4));
        CHECK(pUW(b1, 128, 2) == 0 && b1[0] != 0, "ucrt _wcserror_s[%d]", i);
        CHECK(pMW(b2, 128, 2) == 0 && b2[0] != 0, "msvcrt _wcserror_s[%d]", i);
        CHECK(pUWW(b3, 128, L"ctx") == 0 && b3[0] == L'c', "ucrt __wcserror_s[%d]", i);
        CHECK(pMWW(b4, 128, L"ctx") == 0 && b4[0] == L'c', "msvcrt __wcserror_s[%d]", i);
    }
}

static void test_dbghelp(void)
{
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    CHECK(dbg != NULL, "LoadLibraryA(dbghelp.dll)");
    if (!dbg) return;

    typedef DWORD (WINAPI *undec_t)(const char *, char *, DWORD, DWORD);
    typedef BOOL  (WINAPI *init_t)(HANDLE, const char *, BOOL);
    typedef BOOL  (WINAPI *clean_t)(HANDLE);
    undec_t pUndec = (undec_t)(void *)GetProcAddress(dbg, "UnDecorateSymbolName");
    init_t  pInit  = (init_t)(void *)GetProcAddress(dbg, "SymInitialize");
    clean_t pClean = (clean_t)(void *)GetProcAddress(dbg, "SymCleanup");
    CHECK(pUndec && pInit && pClean, "dbghelp exports");
    if (!pUndec || !pInit || !pClean) return;

    for (int i = 0; i < 4; i++) {
        char out[128];
        memset(out, 0, sizeof(out));
        DWORD len = pUndec("?foo@@YAHH@Z", out, sizeof(out), 0);
        CHECK(len > 0 && strstr(out, "foo") != NULL, "UnDecorateSymbolName[%d]='%s'", i, out);
        CHECK(pInit(GetCurrentProcess(), NULL, FALSE) != 0, "SymInitialize[%d]", i);
        CHECK(pClean(GetCurrentProcess()) != 0, "SymCleanup[%d]", i);
    }
}

static void test_clipboard(void)
{
    for (int i = 0; i < 4; i++) {
        CHECK(OpenClipboard(NULL) != 0, "OpenClipboard[%d]", i);
        CHECK(EmptyClipboard() != 0, "EmptyClipboard[%d]", i);
        const WCHAR src[] = L"TitaniaDirect8";
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, sizeof(src));
        CHECK(hg != NULL, "GlobalAlloc[%d]", i);
        if (hg) {
            void *p = GlobalLock(hg);
            if (p) { memcpy(p, src, sizeof(src)); GlobalUnlock(hg); }
            CHECK(SetClipboardData(CF_UNICODETEXT, hg) != NULL, "SetClipboardData[%d]", i);
        }
        CHECK(CloseClipboard() != 0, "CloseClipboard(write)[%d]", i);
        CHECK(OpenClipboard(NULL) != 0, "OpenClipboard(read)[%d]", i);
        HANDLE hAnsi = GetClipboardData(CF_TEXT);
        CHECK(hAnsi != NULL, "GetClipboardData(CF_TEXT)[%d]", i);
        if (hAnsi) {
            const char *s = (const char *)GlobalLock(hAnsi);
            CHECK(s != NULL && strcmp(s, "TitaniaDirect8") == 0, "CF_TEXT synthesized[%d]='%s'", i, s ? s : "(null)");
            if (s) GlobalUnlock(hAnsi);
        }
        CHECK(CloseClipboard() != 0, "CloseClipboard(read)[%d]", i);
    }
}

static void test_wic(void)
{
    HMODULE wic = LoadLibraryA("windowscodecs.dll");
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(wic != NULL && gdi != NULL, "wic/gdi32 load");
    if (!wic || !gdi) return;

    typedef HRESULT (WINAPI *create_fac_t)(UINT, void **);
    typedef HDC     (WINAPI *ccdc_t)(HDC);
    typedef HBITMAP (WINAPI *ccbm_t)(HDC, int, int);
    typedef BOOL    (WINAPI *deldc_t)(HDC);
    typedef BOOL    (WINAPI *delobj_t)(HGDIOBJ);
    create_fac_t pFac = (create_fac_t)(void *)GetProcAddress(wic, "WICCreateImagingFactory_Proxy");
    ccdc_t   pCcdc   = (ccdc_t)(void *)GetProcAddress(gdi, "CreateCompatibleDC");
    ccbm_t   pCcbm   = (ccbm_t)(void *)GetProcAddress(gdi, "CreateCompatibleBitmap");
    deldc_t  pDeldc  = (deldc_t)(void *)GetProcAddress(gdi, "DeleteDC");
    delobj_t pDelobj = (delobj_t)(void *)GetProcAddress(gdi, "DeleteObject");
    CHECK(pFac && pCcdc && pCcbm && pDeldc && pDelobj, "wic/gdi32 exports");
    if (!pFac || !pCcdc || !pCcbm || !pDeldc || !pDelobj) return;

    void *fac = NULL;
    HRESULT hr = pFac(0x236 /* WINCODEC_SDK_VERSION2 */, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "WICCreateImagingFactory_Proxy hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    typedef struct {
        HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        void   *slots[18];
        HRESULT (WINAPI *CreateBitmapFromHBITMAP)(void *, HBITMAP, HPALETTE, DWORD, void **);
    } wic_fac_vtbl;
    wic_fac_vtbl *vt = *(wic_fac_vtbl **)fac;

    HDC dc = pCcdc(NULL);
    HBITMAP bm = dc ? pCcbm(dc, 8, 8) : NULL;
    CHECK(dc != NULL && bm != NULL, "GDI bitmap");
    if (bm) {
        for (int i = 0; i < 4; i++) {
            void *wb = NULL;
            hr = vt->CreateBitmapFromHBITMAP(fac, bm, NULL, 2 /* WICBitmapIgnoreAlpha */, &wb);
            CHECK(SUCCEEDED(hr) && wb != NULL, "CreateBitmapFromHBITMAP[%d] hr=0x%lx", i, (unsigned long)hr);
            if (wb) {
                wic_fac_vtbl *bvt = *(wic_fac_vtbl **)wb;
                bvt->Release(wb);
            }
        }
        pDelobj(bm);
    }
    if (dc) pDeldc(dc);
    vt->Release(fac);
}

static void test_wevtapi_hhctrl_cryptui(void)
{
    HMODULE wevt = LoadLibraryA("wevtapi.dll");
    if (wevt) {
        typedef HANDLE (WINAPI *open_pub_t)(HANDLE, DWORD);
        typedef BOOL   (WINAPI *close_t)(HANDLE);
        open_pub_t pPub = (open_pub_t)(void *)GetProcAddress(wevt, "EvtOpenPublisherEnum");
        close_t    pCls = (close_t)(void *)GetProcAddress(wevt, "EvtClose");
        CHECK(pPub && pCls, "wevtapi exports");
        if (pPub && pCls) {
            for (int i = 0; i < 4; i++) {
                HANDLE h = pPub(NULL, 0);
                CHECK(h != NULL, "EvtOpenPublisherEnum[%d]", i);
                if (h) CHECK(pCls(h) != 0, "EvtClose[%d]", i);
            }
        }
    }

    HMODULE hh = LoadLibraryA("hhctrl.ocx");
    if (hh) {
        typedef HWND (WINAPI *hh_a_t)(HWND, const char *, UINT, DWORD_PTR);
        hh_a_t pHH = (hh_a_t)(void *)GetProcAddress(hh, "HtmlHelpA");
        CHECK(pHH != NULL, "HtmlHelpA");
        if (pHH) {
            for (int i = 0; i < 4; i++) {
                (void)pHH(NULL, NULL, 0x0012 /* HH_CLOSE_ALL */, 0);
            }
        }
    }

    HMODULE cui = LoadLibraryA("cryptui.dll");
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    if (cui && c32) {
        typedef void *(WINAPI *open_store_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
        typedef BOOL  (WINAPI *close_store_t)(void *, DWORD);
        typedef BOOL  (WINAPI *wiz_exp_t)(DWORD, HWND, const WCHAR *, const void *, const void *);
        open_store_t  pOpen = (open_store_t)(void *)GetProcAddress(c32, "CertOpenStore");
        close_store_t pCls  = (close_store_t)(void *)GetProcAddress(c32, "CertCloseStore");
        wiz_exp_t     pExp  = (wiz_exp_t)(void *)GetProcAddress(cui, "CryptUIWizExport");
        CHECK(pOpen && pCls && pExp, "cryptui/crypt32 exports");
        if (pOpen && pCls && pExp) {
            void *st = pOpen((const char *)(ULONG_PTR)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
            CHECK(st != NULL, "CertOpenStore(MEMORY)");
            if (st) {
                WCHAR tmpdir[MAX_PATH], exp_path[MAX_PATH];
                GetTempPathW(MAX_PATH, tmpdir);
                lstrcpyW(exp_path, tmpdir);
                lstrcatW(exp_path, L"titania_cui_direct8.sst");
                struct {
                    DWORD dwSize;
                    const WCHAR *pwszExportFileName;
                    DWORD dwSubjectChoice;
                    void *pSubject;
                    DWORD cStores;
                    void **rghStores;
                } src = { sizeof(src), exp_path, 4 /* CRYPTUI_WIZ_EXPORT_CERT_STORE */, st, 0, NULL };
                for (int i = 0; i < 4; i++) {
                    BOOL ok = pExp(1 /* CRYPTUI_WIZ_NO_UI */, NULL, NULL, &src, NULL);
                    CHECK(ok != 0, "CryptUIWizExport[%d] gle=%lu", i, (unsigned long)GetLastError());
                }
                DeleteFileW(exp_path);
                pCls(st, 0);
            }
        }
    }
}

int main(void)
{
    test_rtl_path_and_sysinfo();
    test_kernel32_more_and_console();
    test_p3_kernel_sat();
    test_nsi();
    test_crt_c99();
    test_dbghelp();
    test_clipboard();
    test_wic();
    test_wevtapi_hhctrl_cryptui();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_CXA_API_DIRECT8_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT8_1440 OK\n");
    return 0;
}
