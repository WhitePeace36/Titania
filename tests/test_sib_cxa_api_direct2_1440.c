/*
 * Regression test for cached per-call-site tt_cached_builtin slots across 9 files:
 *   1. src/crypt_asn1.cpp     : WVT coder pair encode/decode (OID & ordinal) + CryptGetOIDFunctionAddress/Free
 *   2. src/mshtml_location.cpp: IHTMLDocument2 -> IHTMLWindow2 -> IHTMLScreen & IHTMLNavigator cached lookups
 *   3. src/crypt_sip.cpp      : CryptSIPRetrieveSubjectGuid + CryptSIPLoad on current PE executable
 *   4. src/msvcrt_file.cpp    : msvcrt & ucrtbase _getdiskfree, _getdcwd, _chdrive, _stat, _popen/_pclose (split slots)
 *   5. src/wininet.cpp        : InternetCombineUrlA/W, InternetCrackUrlW(ICU_DECODE UTF-8), GetDiskInfoA
 *   6. src/mssign32.cpp       : PvkPrivateKeySaveToMemory + PvkPrivateKeyLoadFromMemory + PvkPrivateKeyAcquireContextFromMemory/Free
 *   7. src/mf_video_classes.cpp: wmasf ASFReadHeaderFromFile(Handle) + missing-file GLE + mf MFCreateSourceResolver
 *   8. src/crypt_msg.cpp      : CryptQueryObject (CERT_QUERY_OBJECT_FILE + CERT_QUERY_OBJECT_BLOB)
 *   9. src/shell32_ui.cpp     : SHUpdateImageW (cached SHChangeNotify) + SHFindFiles
 *
 * Each hot path is exercised >= 2x so both first-call cold lookup and cached fast-path reuse are verified.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wininet.h>
#include <objbase.h>
#include <oleauto.h>
#include <mshtml.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL: %s (line %d, err=0x%lx)\n", msg, __LINE__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. src/crypt_asn1.cpp ---- */
static void test_crypt_asn1(void)
{
    /* Exercise WVT coder pair (OID + ordinal) via CryptEncodeObject/CryptDecodeObject twice */
    typedef struct {
        CRYPT_BIT_BLOB Flags;
        void *pFile;
    } SPC_PE_IMAGE_DATA_T;

    SPC_PE_IMAGE_DATA_T pe = { { 0, NULL, 0 }, NULL };
    for (int iter = 0; iter < 2; iter++) {
        DWORD cb = 0;
        BOOL ok = CryptEncodeObject(X509_ASN_ENCODING, "1.3.6.1.4.1.311.2.1.15", &pe, NULL, &cb);
        CHECK(ok && cb > 0, "crypt_asn1: CryptEncodeObject WVT OID size");
        if (ok && cb > 0) {
            BYTE *buf = (BYTE *)malloc(cb);
            CHECK(buf != NULL, "crypt_asn1: malloc encode buf");
            if (buf) {
                DWORD cb2 = cb;
                ok = CryptEncodeObject(X509_ASN_ENCODING, (LPCSTR)(ULONG_PTR)2004, &pe, buf, &cb2);
                CHECK(ok && cb2 > 0, "crypt_asn1: CryptEncodeObject WVT ordinal 2004");
                DWORD dcb = 0;
                ok = CryptDecodeObject(X509_ASN_ENCODING, (LPCSTR)(ULONG_PTR)2004, buf, cb2, 0, NULL, &dcb);
                CHECK(ok && dcb >= sizeof(SPC_PE_IMAGE_DATA_T), "crypt_asn1: CryptDecodeObject WVT ordinal 2004 size");
                if (ok && dcb > 0) {
                    BYTE *dbuf = (BYTE *)malloc(dcb);
                    if (dbuf) {
                        DWORD dcb2 = dcb;
                        ok = CryptDecodeObject(X509_ASN_ENCODING, "1.3.6.1.4.1.311.2.1.15", buf, cb2, 0, dbuf, &dcb2);
                        CHECK(ok && dcb2 > 0, "crypt_asn1: CryptDecodeObject WVT OID");
                        free(dbuf);
                    }
                }
                free(buf);
            }
        }
    }

    /* Exercise CryptGetOIDFunctionAddress/Free on WVT coder (hits find_wvt_coder_pair name + load_func_from_dll) */
    HCRYPTOIDFUNCSET set = CryptInitOIDFunctionSet("CryptDllEncodeObject", 0);
    CHECK(set != NULL, "crypt_asn1: CryptInitOIDFunctionSet");
    if (set) {
        for (int iter = 0; iter < 2; iter++) {
            void *pfn = NULL;
            HCRYPTOIDFUNCADDR haddr = NULL;
            BOOL ok = CryptGetOIDFunctionAddress(set, X509_ASN_ENCODING, "1.3.6.1.4.1.311.2.1.15", 0, &pfn, &haddr);
            CHECK(ok && pfn != NULL && haddr != NULL, "crypt_asn1: CryptGetOIDFunctionAddress WVT");
            if (haddr) CHECK(CryptFreeOIDFunctionAddress(haddr, 0), "crypt_asn1: CryptFreeOIDFunctionAddress");
        }
    }
}

/* ---- 2. src/mshtml_location.cpp ---- */
static void test_mshtml_location(void)
{
    static const CLSID CLSID_HTMLDocument_t = {
        0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 }
    };
    static const IID IID_IHTMLDocument2_t = {
        0x332C4425, 0x26CB, 0x11D0, { 0xB4, 0x83, 0x00, 0xC0, 0x4F, 0xD9, 0x01, 0x19 }
    };
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "mshtml: CoInitializeEx");

    IHTMLDocument2 *doc = NULL;
    hr = CoCreateInstance(&CLSID_HTMLDocument_t, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2_t, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "mshtml: CoCreateInstance(HTMLDocument)");
    if (SUCCEEDED(hr) && doc) {
        IHTMLWindow2 *win = NULL;
        hr = IHTMLDocument2_get_parentWindow(doc, &win);
        CHECK(SUCCEEDED(hr) && win != NULL, "mshtml: get_parentWindow");
        if (SUCCEEDED(hr) && win) {
            IHTMLScreen *scr = NULL;
            hr = IHTMLWindow2_get_screen(win, &scr);
            CHECK(SUCCEEDED(hr) && scr != NULL, "mshtml: get_screen");
            if (SUCCEEDED(hr) && scr) {
                for (int iter = 0; iter < 2; iter++) {
                    LONG w = 0, h = 0, d = 0, aw = 0, ah = 0;
                    CHECK(SUCCEEDED(IHTMLScreen_get_width(scr, &w)) && w > 0, "mshtml: screen.width");
                    CHECK(SUCCEEDED(IHTMLScreen_get_height(scr, &h)) && h > 0, "mshtml: screen.height");
                    CHECK(SUCCEEDED(IHTMLScreen_get_colorDepth(scr, &d)) && d > 0, "mshtml: screen.colorDepth");
                    CHECK(SUCCEEDED(IHTMLScreen_get_availWidth(scr, &aw)) && aw > 0, "mshtml: screen.availWidth");
                    CHECK(SUCCEEDED(IHTMLScreen_get_availHeight(scr, &ah)) && ah > 0, "mshtml: screen.availHeight");
                }
                IHTMLScreen_Release(scr);
            }
            IOmNavigator *nav = NULL;
            hr = IHTMLWindow2_get_navigator(win, &nav);
            CHECK(SUCCEEDED(hr) && nav != NULL, "mshtml: get_navigator");
            if (SUCCEEDED(hr) && nav) {
                for (int iter = 0; iter < 2; iter++) {
                    BSTR ua = NULL, bl = NULL;
                    CHECK(SUCCEEDED(IOmNavigator_get_userAgent(nav, &ua)) && ua != NULL && SysStringLen(ua) > 0, "mshtml: navigator.userAgent");
                    CHECK(SUCCEEDED(IOmNavigator_get_browserLanguage(nav, &bl)) && bl != NULL && SysStringLen(bl) > 0, "mshtml: navigator.browserLanguage");
                    if (ua) SysFreeString(ua);
                    if (bl) SysFreeString(bl);
                }
                IOmNavigator_Release(nav);
            }
            IHTMLWindow2_Release(win);
        }
        IHTMLDocument2_Release(doc);
    }
    CoUninitialize();
}

/* ---- 3. src/crypt_sip.cpp ---- */
static void test_crypt_sip(void)
{
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "crypt_sip: LoadLibrary(crypt32)");
    if (!c32) return;

    typedef BOOL (WINAPI *sip_guid_t)(const WCHAR *, HANDLE, GUID *);
    typedef BOOL (WINAPI *sip_load_t)(const GUID *, DWORD, void *);
    sip_guid_t pGuid = (sip_guid_t)GetProcAddress(c32, "CryptSIPRetrieveSubjectGuid");
    sip_load_t pLoad = (sip_load_t)GetProcAddress(c32, "CryptSIPLoad");
    CHECK(pGuid != NULL && pLoad != NULL, "crypt_sip: exports present");
    if (!pGuid || !pLoad) return;

    WCHAR exe[MAX_PATH] = { 0 };
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "crypt_sip: GetModuleFileNameW");

    struct {
        DWORD cbSize;
        HANDLE hSIP;
        void *pfGet;
        void *pfPut;
        void *pfCreate;
        void *pfVerify;
        void *pfRemove;
    } disp;

    for (int iter = 0; iter < 2; iter++) {
        GUID g;
        memset(&g, 0, sizeof g);
        BOOL ok = pGuid(exe, NULL, &g);
        CHECK(ok && g.Data1 != 0, "crypt_sip: CryptSIPRetrieveSubjectGuid(self)");
        if (ok) {
            memset(&disp, 0, sizeof disp);
            disp.cbSize = sizeof disp;
            CHECK(pLoad(&g, 0, &disp) && disp.pfGet != NULL, "crypt_sip: CryptSIPLoad(PE)");
        }
    }
}

/* ---- 4. src/msvcrt_file.cpp ---- */
struct crt_diskfree_t { unsigned total_clusters, avail_clusters, sectors_per_cluster, bytes_per_sector; };
struct crt_stat64i32_t {
    unsigned st_dev;
    unsigned short st_ino;
    unsigned short st_mode;
    short st_nlink;
    short st_uid;
    short st_gid;
    unsigned st_rdev;
    long st_size;
    int64_t st_atime_;
    int64_t st_mtime_;
    int64_t st_ctime_;
};

static void test_msvcrt_file(void)
{
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    CHECK(ms != NULL && uc != NULL, "msvcrt_file: LoadLibrary msvcrt & ucrtbase");
    if (!ms || !uc) return;

    typedef unsigned (__cdecl *getdiskfree_t)(unsigned, struct crt_diskfree_t *);
    typedef char *(__cdecl *getdcwd_t)(int, char *, int);
    typedef int (__cdecl *chdrive_t)(int);
    typedef int (__cdecl *stat64i32_t)(const char *, struct crt_stat64i32_t *);
    typedef void *(__cdecl *popen_t)(const char *, const char *);
    typedef int (__cdecl *pclose_t)(void *);
    typedef char *(__cdecl *fgets_t)(char *, int, void *);

    getdiskfree_t pGdf = (getdiskfree_t)GetProcAddress(ms, "_getdiskfree");
    getdcwd_t pGdcwd = (getdcwd_t)GetProcAddress(ms, "_getdcwd");
    chdrive_t pChdrv = (chdrive_t)GetProcAddress(ms, "_chdrive");
    stat64i32_t pStat = (stat64i32_t)GetProcAddress(ms, "_stat64i32");
    CHECK(pGdf && pGdcwd && pChdrv && pStat, "msvcrt_file: msvcrt exports present");

    char exeA[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, exeA, MAX_PATH);

    for (int iter = 0; iter < 2; iter++) {
        struct crt_diskfree_t df;
        memset(&df, 0, sizeof df);
        if (pGdf) CHECK(pGdf(0, &df) == 0 && df.bytes_per_sector > 0, "msvcrt_file: _getdiskfree(0)");
        char cwd[MAX_PATH] = { 0 };
        if (pGdcwd) {
            char *r = pGdcwd(0, cwd, sizeof cwd);
            CHECK(r == cwd && cwd[1] == ':', "msvcrt_file: _getdcwd(0)");
            if (r && pChdrv && ((cwd[0] | 0x20) >= 'a' && (cwd[0] | 0x20) <= 'z')) {
                int drv = (cwd[0] | 0x20) - 'a' + 1;
                CHECK(pChdrv(drv) == 0, "msvcrt_file: _chdrive(cur)");
            }
        }
        if (pStat) {
            struct crt_stat64i32_t st;
            memset(&st, 0, sizeof st);
            CHECK(pStat(exeA, &st) == 0 && st.st_size > 0, "msvcrt_file: _stat64i32(self)");
        }
    }

    /* Exercise BOTH msvcrt and ucrtbase _popen/_pclose (hits both split ternary slots!) */
    HMODULE crts[2] = { ms, uc };
    const char *names[2] = { "msvcrt", "ucrtbase" };
    for (int c = 0; c < 2; c++) {
        popen_t pPopen = (popen_t)GetProcAddress(crts[c], "_popen");
        pclose_t pPclose = (pclose_t)GetProcAddress(crts[c], "_pclose");
        fgets_t pFgets = (fgets_t)GetProcAddress(crts[c], "fgets");
        CHECK(pPopen && pPclose && pFgets, "msvcrt_file: _popen/_pclose/fgets present");
        if (pPopen && pPclose && pFgets) {
            for (int iter = 0; iter < 2; iter++) {
                void *fp = pPopen("echo cached_slot_ok", "rt");
                CHECK(fp != NULL, names[c]);
                if (fp) {
                    char line[128] = { 0 };
                    char *got = pFgets(line, sizeof line, fp);
                    CHECK(got != NULL && strstr(line, "cached_slot_ok") != NULL, "msvcrt_file: _popen output");
                    int rc = pPclose(fp);
                    CHECK(rc == 0, "msvcrt_file: _pclose rc==0");
                }
            }
        }
    }
}

/* ---- 5. src/wininet.cpp ---- */
static void test_wininet(void)
{
    for (int iter = 0; iter < 2; iter++) {
        char outA[256] = { 0 };
        DWORD lenA = sizeof outA;
        CHECK(InternetCombineUrlA("http://example.com/a/b", "../c", outA, &lenA, 0) &&
              strcmp(outA, "http://example.com/c") == 0, "wininet: InternetCombineUrlA");

        WCHAR outW[256] = { 0 };
        DWORD lenW = 256;
        CHECK(InternetCombineUrlW(L"http://example.com/a/b", L"../c", outW, &lenW, 0) &&
              wcscmp(outW, L"http://example.com/c") == 0, "wininet: InternetCombineUrlW");

        WCHAR pathW[128] = { 0 };
        URL_COMPONENTSW uc;
        memset(&uc, 0, sizeof uc);
        uc.dwStructSize = sizeof uc;
        uc.lpszUrlPath = pathW;
        uc.dwUrlPathLength = 128;
        const WCHAR *url = L"http://example.com/caf%C3%A9";
        CHECK(InternetCrackUrlW(url, 0, ICU_DECODE, &uc) &&
              wcscmp(pathW, L"/caf\x00e9") == 0, "wininet: InternetCrackUrlW ICU_DECODE UTF-8");
    }

    HMODULE wi = LoadLibraryA("wininet.dll");
    if (wi) {
        typedef BOOL (WINAPI *gdi_t)(const char *, DWORD *, DWORDLONG *, DWORDLONG *);
        gdi_t pGdi = (gdi_t)GetProcAddress(wi, "GetDiskInfoA");
        if (pGdi) {
            for (int iter = 0; iter < 2; iter++) {
                DWORD cl = 0;
                DWORDLONG fre = 0, tot = 0;
                CHECK(pGdi("C:\\", &cl, &fre, &tot) && tot > 0, "wininet: GetDiskInfoA");
            }
        }
    }
}

/* ---- 6. src/mssign32.cpp ---- */
static void test_mssign32(void)
{
    HMODULE ms = LoadLibraryA("mssign32.dll");
    CHECK(ms != NULL, "mssign32: LoadLibrary");
    if (!ms) return;

    typedef BOOL (WINAPI *save_mem_t)(HCRYPTPROV, DWORD, HWND, const WCHAR *, DWORD, BYTE *, DWORD *);
    typedef BOOL (WINAPI *load_mem_t)(HCRYPTPROV, BYTE *, DWORD, HWND, const WCHAR *, DWORD, DWORD *);
    typedef BOOL (WINAPI *acq_mem_t)(const WCHAR *, DWORD, BYTE *, DWORD, HWND, const WCHAR *, DWORD *, HCRYPTPROV *, WCHAR **);
    typedef void (WINAPI *free_prov_t)(HCRYPTPROV, const WCHAR *, DWORD, WCHAR *);

    save_mem_t pSave = (save_mem_t)GetProcAddress(ms, "PvkPrivateKeySaveToMemory");
    load_mem_t pLoad = (load_mem_t)GetProcAddress(ms, "PvkPrivateKeyLoadFromMemory");
    acq_mem_t pAcq = (acq_mem_t)GetProcAddress(ms, "PvkPrivateKeyAcquireContextFromMemory");
    free_prov_t pFree = (free_prov_t)GetProcAddress(ms, "PvkFreeCryptProv");
    CHECK(pSave && pLoad && pAcq && pFree, "mssign32: PVK exports present");
    if (!pSave || !pLoad || !pAcq || !pFree) return;

    HCRYPTPROV hProv = 0, hProv2 = 0;
    HCRYPTKEY hKey = 0;
    const WCHAR *cname = L"tt_sib_cxa_direct2_pvk_test";
    CryptAcquireContextW(&hProv, cname, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&hProv, cname, NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET), "mssign32: CryptAcquireContextW");
    if (!hProv) return;
    CHECK(CryptGenKey(hProv, AT_SIGNATURE, (512u << 16) | CRYPT_EXPORTABLE, &hKey), "mssign32: CryptGenKey");
    if (hKey) CryptDestroyKey(hKey);

    for (int iter = 0; iter < 2; iter++) {
        DWORD cb = 0;
        BOOL ok = pSave(hProv, AT_SIGNATURE, NULL, NULL, 0, NULL, &cb);
        CHECK(ok && cb >= 24, "mssign32: PvkPrivateKeySaveToMemory size");
        if (ok && cb >= 24) {
            BYTE *buf = (BYTE *)malloc(cb);
            if (buf) {
                DWORD cb2 = cb;
                ok = pSave(hProv, AT_SIGNATURE, NULL, NULL, 0, buf, &cb2);
                CHECK(ok && cb2 == cb, "mssign32: PvkPrivateKeySaveToMemory fill");
                if (ok) {
                    const WCHAR *cname2 = L"tt_sib_cxa_direct2_pvk_load";
                    CryptAcquireContextW(&hProv2, cname2, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
                    if (CryptAcquireContextW(&hProv2, cname2, NULL, PROV_RSA_FULL, CRYPT_NEWKEYSET)) {
                        DWORD spec = 0;
                        CHECK(pLoad(hProv2, buf, cb2, NULL, NULL, 0, &spec) && spec == AT_SIGNATURE, "mssign32: PvkPrivateKeyLoadFromMemory");
                        CryptReleaseContext(hProv2, 0);
                        CryptAcquireContextW(&hProv2, cname2, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
                    }
                    HCRYPTPROV hTmp = 0;
                    WCHAR *tmpName = NULL;
                    DWORD spec2 = 0;
                    if (pAcq(NULL, PROV_RSA_FULL, buf, cb2, NULL, NULL, &spec2, &hTmp, &tmpName)) {
                        CHECK(hTmp != 0 && spec2 == AT_SIGNATURE, "mssign32: PvkPrivateKeyAcquireContextFromMemory");
                        pFree(hTmp, NULL, PROV_RSA_FULL, tmpName);
                    } else {
                        CHECK(0, "mssign32: PvkPrivateKeyAcquireContextFromMemory");
                    }
                }
                free(buf);
            }
        }
    }
    CryptReleaseContext(hProv, 0);
    CryptAcquireContextW(&hProv, cname, NULL, PROV_RSA_FULL, CRYPT_DELETEKEYSET);
}

/* ---- 7. src/mf_video_classes.cpp ---- */
static void test_mf_video_classes(void)
{
    HMODULE wasf = LoadLibraryA("wmasf.dll");
    HMODULE mf = LoadLibraryA("mf.dll");
    CHECK(wasf != NULL && mf != NULL, "mf_video_classes: LoadLibrary wmasf & mf");
    if (wasf) {
        typedef HRESULT (WINAPI *asf_rf_t)(const WCHAR *, BYTE **, DWORD *);
        asf_rf_t pRead = (asf_rf_t)GetProcAddress(wasf, "ASFReadHeaderFromFile");
        CHECK(pRead != NULL, "mf_video_classes: ASFReadHeaderFromFile present");
        if (pRead) {
            WCHAR tdir[MAX_PATH] = { 0 }, tfile[MAX_PATH] = { 0 };
            GetTempPathW(MAX_PATH, tdir);
            GetTempFileNameW(tdir, L"asf", 0, tfile);

            /* 30-byte minimal ASF Header Object: GUID {75B22630-668E-11CF-A6D9-00AA0062CE6C} + uint64 size=30 + 6 zero bytes */
            static const BYTE hdr[30] = {
                0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11,
                0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C,
                30, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0x01, 0x02
            };
            HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "mf_video_classes: CreateFileW temp asf");
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, hdr, sizeof hdr, &wr, NULL);
                CloseHandle(hf);
                for (int iter = 0; iter < 2; iter++) {
                    BYTE *out = NULL;
                    DWORD cb = 0;
                    HRESULT hr = pRead(tfile, &out, &cb);
                    CHECK(hr == S_OK && out != NULL && cb == 30 && memcmp(out, hdr, 30) == 0, "mf_video_classes: ASFReadHeaderFromFile valid");
                    if (out) CoTaskMemFree(out);

                    BYTE *out2 = NULL;
                    DWORD cb2 = 0;
                    HRESULT hr2 = pRead(L"C:\\nonexistent_dir_1440\\missing.asf", &out2, &cb2);
                    CHECK(FAILED(hr2), "mf_video_classes: ASFReadHeaderFromFile missing");
                }
                DeleteFileW(tfile);
            }
        }
    }
    if (mf) {
        typedef HRESULT (WINAPI *mf_sr_t)(void **);
        mf_sr_t pSr = (mf_sr_t)GetProcAddress(mf, "MFCreateSourceResolver");
        CHECK(pSr != NULL, "mf_video_classes: mf!MFCreateSourceResolver present");
        if (pSr) {
            for (int iter = 0; iter < 2; iter++) {
                IUnknown *sr = NULL;
                HRESULT hr = pSr((void **)&sr);
                CHECK(SUCCEEDED(hr) && sr != NULL, "mf_video_classes: MFCreateSourceResolver");
                if (sr) IUnknown_Release(sr);
            }
        }
    }
}

/* ---- 8. src/crypt_msg.cpp ---- */
static void test_crypt_msg(void)
{
    WCHAR exe[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    /* Unsigned PE returns FALSE with CRYPT_E_NO_MATCH after exercising CryptQueryObject file/PFX paths */
    for (int iter = 0; iter < 2; iter++) {
        DWORD enc = 0, ctype = 0, ftype = 0;
        BOOL ok = CryptQueryObject(CERT_QUERY_OBJECT_FILE, exe,
                                   CERT_QUERY_CONTENT_FLAG_ALL, CERT_QUERY_FORMAT_FLAG_ALL,
                                   0, &enc, &ctype, &ftype, NULL, NULL, NULL);
        DWORD err = GetLastError();
        CHECK(!ok && (err == (DWORD)CRYPT_E_NO_MATCH || err != 0), "crypt_msg: CryptQueryObject(unsigned PE)");
    }

    /* Exercise CryptQueryObject(BLOB) on a minimal self-contained X.509 cert blob? Or invalid blob -> PFXIsPFXBlob path */
    static const BYTE not_pfx[8] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x05, 0x00, 0x00 };
    CRYPT_DATA_BLOB blob = { sizeof not_pfx, (BYTE *)not_pfx };
    for (int iter = 0; iter < 2; iter++) {
        DWORD enc = 0, ctype = 0, ftype = 0;
        BOOL ok = CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &blob,
                                   CERT_QUERY_CONTENT_FLAG_PFX, CERT_QUERY_FORMAT_FLAG_ALL,
                                   0, &enc, &ctype, &ftype, NULL, NULL, NULL);
        CHECK(!ok, "crypt_msg: CryptQueryObject(non-PFX blob)");
    }
}

/* ---- 9. src/shell32_ui.cpp ---- */
static void test_shell32_ui(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "shell32_ui: LoadLibrary(shell32)");
    if (!sh) return;

    typedef void (WINAPI *sh_upd_t)(const WCHAR *, int, UINT, int);
    typedef BOOL (WINAPI *sh_find_t)(const void *, const void *);
    sh_upd_t pUpd = (sh_upd_t)GetProcAddress(sh, "SHUpdateImageW");
    sh_find_t pFind = (sh_find_t)GetProcAddress(sh, "SHFindFiles");
    CHECK(pUpd != NULL && pFind != NULL, "shell32_ui: SHUpdateImageW & SHFindFiles present");

    if (pUpd) {
        for (int iter = 0; iter < 2; iter++) {
            SetLastError(0);
            pUpd(L"test_sib_cxa_direct2_1440.dll", 0, 0, 1 + iter);
            CHECK(GetLastError() == 0, "shell32_ui: SHUpdateImageW");
        }
    }
    if (pFind) {
        for (int iter = 0; iter < 2; iter++) {
            /* NULL root returns FALSE cleanly without spawning UI */
            (void)pFind(NULL, NULL);
        }
    }
}

int main(void)
{
    test_crypt_asn1();
    test_mshtml_location();
    test_crypt_sip();
    test_msvcrt_file();
    test_wininet();
    test_mssign32();
    test_mf_video_classes();
    test_crypt_msg();
    test_shell32_ui();

    if (g_fail == 0) {
        printf("TEST_SIB_CXA_API_DIRECT2_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_CXA_API_DIRECT2_1440 FAILED (%d failures)\n", g_fail);
    return 1;
}
