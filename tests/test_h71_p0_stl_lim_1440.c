/*
 * Regression test for Bug Hunt 71 Domain-2 fixes (Part B):
 *   - H71-AV-02: Guarded locked STL mutations / map operator[] / helpers
 *     (SafeArrayAddRef combined probe, odbc32 SQLSetDescRec/SQLBindCol/SQLBindParameter/SQLCopyDesc,
 *      wiasUpdateScanRect read-without-default-insert & multi-insert probe)
 *   - H71-LIM-01: Dynamic GetFullPathNameW loop in winmm_mci (>1024-char path)
 *     and unbounded fault-safe guest string reads (>32768 chars) across
 *     shreg, shlwapi_ui, file_path, dwrite, services, powrprof, crypt32.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. oleaut32!SafeArrayAddRef (combined descs+datas probe) ---- */
static void test_safearray_addref(void)
{
    HMODULE hOle = LoadLibraryA("oleaut32.dll");
    CHECK(hOle != NULL, "LoadLibraryA(oleaut32.dll)");
    if (!hOle) return;

    typedef HRESULT (WINAPI *addref_t)(SAFEARRAY *, PVOID *);
    typedef void    (WINAPI *reldesc_t)(SAFEARRAY *);
    typedef void    (WINAPI *reldata_t)(PVOID);
    addref_t  pAddRef  = (addref_t)GetProcAddress(hOle, "SafeArrayAddRef");
    reldesc_t pRelDesc = (reldesc_t)GetProcAddress(hOle, "SafeArrayReleaseDescriptor");
    reldata_t pRelData = (reldata_t)GetProcAddress(hOle, "SafeArrayReleaseData");
    CHECK(pAddRef && pRelDesc && pRelData, "SafeArrayAddRef/Release exports");
    if (!pAddRef || !pRelDesc || !pRelData) { FreeLibrary(hOle); return; }

    SAFEARRAY *psa = SafeArrayCreateVector(VT_UI4, 0, 16);
    CHECK(psa != NULL, "SafeArrayCreateVector");
    if (psa) {
        void *d1 = NULL, *d2 = NULL;
        HRESULT hr1 = pAddRef(psa, &d1);
        HRESULT hr2 = pAddRef(psa, &d2);
        CHECK(hr1 == S_OK && d1 != NULL, "SafeArrayAddRef #1 hr=0x%08lx", (unsigned long)hr1);
        CHECK(hr2 == S_OK && d2 == d1, "SafeArrayAddRef #2 hr=0x%08lx", (unsigned long)hr2);
        /* Destroy while pinned, then release both extra refs */
        CHECK(SafeArrayDestroy(psa) == S_OK, "SafeArrayDestroy while pinned");
        if (d1) pRelData(d1);
        if (d2) pRelData(d2);
        pRelDesc(psa);
        pRelDesc(psa);
    }
    FreeLibrary(hOle);
}

/* ---- 2. odbc32!SQLSetDescRec / SQLBindCol / SQLBindParameter / SQLCopyDesc ---- */
static void test_odbc32_desc_bind(void)
{
    HMODULE hOdbc = LoadLibraryA("odbc32.dll");
    CHECK(hOdbc != NULL, "LoadLibraryA(odbc32.dll)");
    if (!hOdbc) return;

    typedef short (WINAPI *alloc_t)(short, void *, void **);
    typedef short (WINAPI *free_t)(short, void *);
    typedef short (WINAPI *setenv_t)(void *, int, void *, int);
    typedef short (WINAPI *setrec_t)(void *, short, short, short, intptr_t, short, short, void *, intptr_t *, intptr_t *);
    typedef short (WINAPI *getrec_t)(void *, short, WCHAR *, short, short *, short *, short *, intptr_t *, short *, short *, short *);
    typedef short (WINAPI *copydesc_t)(void *, void *);
    typedef short (WINAPI *bindcol_t)(void *, unsigned short, short, void *, intptr_t, intptr_t *);
    typedef short (WINAPI *bindpar_t)(void *, unsigned short, short, short, short, uintptr_t, short, void *, intptr_t, intptr_t *);

    alloc_t    pAlloc   = (alloc_t)GetProcAddress(hOdbc, "SQLAllocHandle");
    free_t     pFree    = (free_t)GetProcAddress(hOdbc, "SQLFreeHandle");
    setenv_t   pSetEnv  = (setenv_t)GetProcAddress(hOdbc, "SQLSetEnvAttr");
    setrec_t   pSetRec  = (setrec_t)GetProcAddress(hOdbc, "SQLSetDescRec");
    getrec_t   pGetRecW = (getrec_t)GetProcAddress(hOdbc, "SQLGetDescRecW");
    copydesc_t pCopyD   = (copydesc_t)GetProcAddress(hOdbc, "SQLCopyDesc");
    bindcol_t  pBindCol = (bindcol_t)GetProcAddress(hOdbc, "SQLBindCol");
    bindpar_t  pBindPar = (bindpar_t)GetProcAddress(hOdbc, "SQLBindParameter");
    CHECK(pAlloc && pFree && pSetEnv && pSetRec && pGetRecW && pCopyD && pBindCol && pBindPar, "odbc32 desc/bind exports");
    if (!pAlloc || !pFree || !pSetEnv || !pSetRec || !pGetRecW || !pCopyD || !pBindCol || !pBindPar) {
        FreeLibrary(hOdbc);
        return;
    }

    void *env = NULL, *dbc = NULL, *stmt = NULL, *desc1 = NULL, *desc2 = NULL;
    CHECK(pAlloc(1, NULL, &env) == 0 && env, "SQLAllocHandle ENV");
    if (env) CHECK(pSetEnv(env, 200, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr ODBC3");
    CHECK(pAlloc(2, env, &dbc) == 0 && dbc, "SQLAllocHandle DBC");
    if (dbc) {
        if (pAlloc(4, dbc, &desc1) == 0 && desc1 && pAlloc(4, dbc, &desc2) == 0 && desc2) {
            int col_buf = 0;
            intptr_t slen = 0, ind = 0;
            CHECK(pSetRec(desc1, 1, 4 /* SQL_INTEGER */, 0, 4, 10, 0, &col_buf, &slen, &ind) == 0, "SQLSetDescRec rec 1");
            CHECK(pCopyD(desc1, desc2) == 0, "SQLCopyDesc");
            short dtype = 0, prec = 0, scale = 0, nullable = 0;
            intptr_t dlen = 0;
            CHECK(pGetRecW(desc2, 1, NULL, 0, NULL, &dtype, NULL, &dlen, &prec, &scale, &nullable) == 0 &&
                  dtype == 4 && dlen == 4 && prec == 10,
                  "SQLGetDescRecW after SQLCopyDesc dtype=%d dlen=%ld prec=%d", (int)dtype, (long)dlen, (int)prec);
        }
        if (desc2) pFree(4, desc2);
        if (desc1) pFree(4, desc1);

        if (pAlloc(3, dbc, &stmt) == 0 && stmt) {
            int bound_col = 0, bound_par = 42;
            intptr_t ind = 0;
            CHECK(pBindCol(stmt, 1, 4 /* SQL_C_LONG */, &bound_col, sizeof(bound_col), &ind) == 0, "SQLBindCol 1");
            CHECK(pBindCol(stmt, 1, 4, NULL, 0, NULL) == 0, "SQLBindCol unbind 1");
            CHECK(pBindPar(stmt, 1, 1 /* SQL_PARAM_INPUT */, 4, 4, 10, 0, &bound_par, sizeof(bound_par), &ind) == 0,
                  "SQLBindParameter 1");
            pFree(3, stmt);
        }
        pFree(2, dbc);
    }
    if (env) pFree(1, env);
    FreeLibrary(hOdbc);
}

/* ---- 3. wiaservc!wiasUpdateScanRect (read without default-insert + 6-key insert) ---- */
static void test_wias_update_scan_rect(void)
{
    HMODULE hWia = LoadLibraryA("wiaservc.dll");
#ifndef _WIN64
    CHECK(hWia == NULL, "wiaservc.dll absent on i386 (Win11 x64-only)");
    return;
#else
    CHECK(hWia != NULL, "LoadLibraryA(wiaservc.dll)");
    if (!hWia) return;

    typedef HRESULT (WINAPI *ccai_t)(BYTE *, LONG, BSTR, BSTR, BYTE **);
    typedef HRESULT (WINAPI *rpl_t)(BYTE *, ULONG, LONG *, LONG *, BOOL);
    typedef HRESULT (WINAPI *usr_t)(BYTE *, void *, LONG, LONG);
    ccai_t pCcai = (ccai_t)GetProcAddress(hWia, "wiasCreateChildAppItem");
    rpl_t  pRpl  = (rpl_t)GetProcAddress(hWia, "wiasReadPropLong");
    usr_t  pUsr  = (usr_t)GetProcAddress(hWia, "wiasUpdateScanRect");
    CHECK(pCcai && pRpl && pUsr, "wiaservc exports");
    if (!pCcai || !pRpl || !pUsr) { FreeLibrary(hWia); return; }

    BSTR n1 = SysAllocString(L"H71Root");
    BSTR f1 = SysAllocString(L"0000\\H71Root");
    BYTE *ctx = NULL;
    CHECK(pCcai(NULL, 0x0001, n1, f1, &ctx) == S_OK && ctx != NULL, "wiasCreateChildAppItem");
    if (ctx) {
        /* Before wiasUpdateScanRect, XPOS (6149) must NOT exist */
        LONG v = -1;
        CHECK(pRpl(ctx, 6149u, &v, NULL, TRUE) == E_FAIL, "XPOS absent before wiasUpdateScanRect");

        /* Invalid width must fail without inserting default props */
        struct { ULONG cProps; ULONG *pProps; BOOL *pChanged; } pctx = { 0, NULL, NULL };
        CHECK(pUsr(ctx, &pctx, 0, 480) == E_INVALIDARG, "wiasUpdateScanRect(lWidth=0) -> E_INVALIDARG");
        CHECK(pRpl(ctx, 6149u, &v, NULL, TRUE) == E_FAIL, "XPOS still absent after failed wiasUpdateScanRect");

        /* Valid call populates all 6 scan-rect props from default 0 without spurious read-inserts */
        CHECK(pUsr(ctx, &pctx, 640, 480) == S_OK, "wiasUpdateScanRect(640, 480)");
        LONG xpos = -1, ypos = -1, xext = -1, yext = -1, ppl = -1, nol = -1;
        CHECK(pRpl(ctx, 6149u, &xpos, NULL, TRUE) == S_OK && xpos == 0, "XPOS=%ld", (long)xpos);
        CHECK(pRpl(ctx, 6150u, &ypos, NULL, TRUE) == S_OK && ypos == 0, "YPOS=%ld", (long)ypos);
        CHECK(pRpl(ctx, 6151u, &xext, NULL, TRUE) == S_OK && xext == 640, "XEXTENT=%ld", (long)xext);
        CHECK(pRpl(ctx, 6152u, &yext, NULL, TRUE) == S_OK && yext == 480, "YEXTENT=%ld", (long)yext);
        CHECK(pRpl(ctx, 4103u, &ppl,  NULL, TRUE) == S_OK && ppl  == 640, "PIXELS_PER_LINE=%ld", (long)ppl);
        CHECK(pRpl(ctx, 4104u, &nol,  NULL, TRUE) == S_OK && nol  == 480, "NUMBER_OF_LINES=%ld", (long)nol);
    }
    SysFreeString(n1);
    SysFreeString(f1);
    FreeLibrary(hWia);
#endif
}

/* ---- 4. winmm_mci: long path > 1024 chars ---- */
static void test_mci_long_path(void)
{
    HMODULE hMm = LoadLibraryA("winmm.dll");
    CHECK(hMm != NULL, "LoadLibraryA(winmm.dll)");
    if (!hMm) return;

    typedef DWORD (WINAPI *mci_w_t)(LPCWSTR, LPWSTR, UINT, HWND);
    mci_w_t pMci = (mci_w_t)GetProcAddress(hMm, "mciSendStringW");
    CHECK(pMci != NULL, "mciSendStringW export");
    if (!pMci) { FreeLibrary(hMm); return; }

    /* Create a >1060-char nested directory path under %TEMP% using \\?\ prefix and place a dummy .mp3 */
    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH, "GetTempPathW");
    if (!tn) { FreeLibrary(hMm); return; }

    WCHAR *dirs[24];
    int ndirs = 0;
    WCHAR cur[2048];
    swprintf(cur, 2048, L"\\\\?\\%sh71mci_%lu", tmp, (unsigned long)GetCurrentProcessId());
    if (CreateDirectoryW(cur, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
        dirs[ndirs++] = _wcsdup(cur);
        for (int i = 0; i < 20 && wcslen(cur) < 1080; i++) {
            WCHAR seg[64];
            swprintf(seg, 64, L"\\d%02d_abcdefghijklmnopqrstuvwxyz_0123456789_abcdefg", i);
            wcscat(cur, seg);
            if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) break;
            dirs[ndirs++] = _wcsdup(cur);
        }
    }
    WCHAR fpath[2048];
    swprintf(fpath, 2048, L"%s\\probe_long.mp3", cur);
    size_t flen = wcslen(fpath);
    CHECK(flen > 1024, "constructed >1024-char path len=%u", (unsigned)flen);

    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        const char junk[32] = "NOT_A_VALID_MP3_HEADER_H71TEST!";
        WriteFile(hf, junk, sizeof(junk), &wr, NULL);
        CloseHandle(hf);

        /* Pass the plain (non-\\?\\) path or full path >1024 chars to MCI open mpegvideo:
         * With the old 1024-char GetFullPathNameW buffer, load_media failed with MCIERR_FILE_NOT_FOUND (275)
         * because GetFullPathNameW returned >1024 without writing the buffer.
         * With dynamic growth, GetFullPathNameW + GetFileAttributesW succeed and ffmpeg rejects the dummy
         * contents with MCIERR_INVALID_FILE (276) (or MCIERR_CANNOT_LOAD_DRIVER if ffmpeg absent). */
        const WCHAR *mci_path = (flen > 4 && wcsncmp(fpath, L"\\\\?\\", 4) == 0) ? (fpath + 4) : fpath;
        CHECK(wcslen(mci_path) > 1024, "mci_path len=%u > 1024", (unsigned)wcslen(mci_path));

        WCHAR cmd[2304];
        swprintf(cmd, 2304, L"open \"%s\" type mpegvideo alias h71long", mci_path);
        DWORD mr = pMci(cmd, NULL, 0, NULL);
        /* MCIERR_FILE_NOT_FOUND == 275; must NOT be 275! */
        CHECK(mr != 275u, "mciSendStringW(>1024-char path) must not fail MCIERR_FILE_NOT_FOUND (got %lu)",
              (unsigned long)mr);
        if (mr == 0) pMci(L"close h71long", NULL, 0, NULL);
        DeleteFileW(fpath);
    } else {
        CHECK(0, "CreateFileW long path failed err=%lu", (unsigned long)GetLastError());
    }
    for (int i = ndirs - 1; i >= 0; i--) {
        RemoveDirectoryW(dirs[i]);
        free(dirs[i]);
    }
    FreeLibrary(hMm);
}

/* ---- 5. Long guest strings (>32768 chars) across shreg/shlwapi_ui/file_path/dwrite/services/powrprof/crypt32 ---- */
static void WINAPI dummy_svc_handler(DWORD ctrl) { (void)ctrl; }

static void test_long_guest_strings(void)
{
    const size_t N40K = 40000;
    const size_t N70K = 70000;
    WCHAR *w40k = (WCHAR *)malloc((N40K + 1) * sizeof(WCHAR));
    WCHAR *w70k = (WCHAR *)malloc((N70K + 1) * sizeof(WCHAR));
    char  *a40k = (char *)malloc(N40K + 1);
    CHECK(w40k && w70k && a40k, "malloc long guest strings");
    if (!w40k || !w70k || !a40k) { free(w40k); free(w70k); free(a40k); return; }

    for (size_t i = 0; i < N40K; i++) {
        w40k[i] = (WCHAR)('a' + (i % 26));
        a40k[i] = (char)('a' + (i % 26));
    }
    w40k[N40K] = 0;
    a40k[N40K] = 0;
    for (size_t i = 0; i < N70K; i++) w70k[i] = (WCHAR)('a' + (i % 26));
    w70k[N70K] = 0;

    /* 5a. file_path.cpp: GetFullPathNameW (>32768 chars) */
    {
        SetLastError(0);
        DWORD need = GetFullPathNameW(w40k, 0, NULL, NULL);
        CHECK(need > N40K, "GetFullPathNameW(40k) need=%lu (err=%lu)", (unsigned long)need, (unsigned long)GetLastError());
    }

    /* 5b. shreg.cpp + shlwapi_ui.cpp */
    {
        HMODULE hSh = LoadLibraryA("shlwapi.dll");
        CHECK(hSh != NULL, "LoadLibraryA(shlwapi.dll)");
        if (hSh) {
            typedef LONG  (WINAPI *openus_t)(LPCWSTR, REGSAM, HANDLE, PHANDLE, BOOL);
            typedef LONG  (WINAPI *clsidw_t)(const GUID *, LPCWSTR, BOOL, BOOL, REGSAM, PHKEY);
            typedef LONG  (WINAPI *clsida_t)(const GUID *, LPCSTR, BOOL, BOOL, PHKEY);
            typedef DWORD (WINAPI *restr_t)(LPCWSTR, LPCWSTR, LPCWSTR);
            openus_t pOpenUs = (openus_t)GetProcAddress(hSh, "SHRegOpenUSKeyW");
            clsidw_t pClsidW = (clsidw_t)GetProcAddress(hSh, "SHRegGetCLSIDKeyW");
            clsida_t pClsidA = (clsida_t)GetProcAddress(hSh, "SHRegGetCLSIDKeyA");
            restr_t  pRestr  = (restr_t)GetProcAddress(hSh, "SHGetRestriction");

            if (pOpenUs) {
                HANDLE hkey = NULL;
                LONG r = pOpenUs(w70k, KEY_READ, NULL, &hkey, FALSE);
                /* Previously rejected at 65536 cap with ERROR_INVALID_PARAMETER (87) */
                CHECK(r != ERROR_INVALID_PARAMETER, "SHRegOpenUSKeyW(70k) r=%ld (must not hit 65536 cap)", (long)r);
                if (hkey) {
                    typedef LONG (WINAPI *closeus_t)(HANDLE);
                    closeus_t pCloseUs = (closeus_t)GetProcAddress(hSh, "SHRegCloseUSKey");
                    if (pCloseUs) pCloseUs(hkey);
                }
            }
            if (pClsidW && pClsidA) {
                GUID g = { 0x11223344u, 0x5566u, 0x7788u, { 1, 2, 3, 4, 5, 6, 7, 8 } };
                HKEY hk = NULL;
                LONG rw = pClsidW(&g, w40k, TRUE, FALSE, KEY_READ, &hk);
                CHECK(rw != ERROR_INVALID_PARAMETER, "SHRegGetCLSIDKeyW(40k) r=%ld", (long)rw);
                if (hk) RegCloseKey(hk);
                hk = NULL;
                LONG ra = pClsidA(&g, a40k, TRUE, FALSE, &hk);
                CHECK(ra != ERROR_INVALID_PARAMETER, "SHRegGetCLSIDKeyA(40k) r=%ld", (long)ra);
                if (hk) RegCloseKey(hk);
            }
            if (pRestr) {
                DWORD v = pRestr(w40k, w40k, w40k);
                CHECK(v == 0, "SHGetRestriction(40k) v=%lu", (unsigned long)v);
            }
            FreeLibrary(hSh);
        }
    }

    /* 5c. dwrite.cpp: IDWriteFactory::CreateFontFileReference with >32768-char path + non-NULL FILETIME */
    {
        HMODULE hDw = LoadLibraryA("dwrite.dll");
        CHECK(hDw != NULL, "LoadLibraryA(dwrite.dll)");
        if (hDw) {
            typedef HRESULT (WINAPI *dwcf_t)(int, const GUID *, void **);
            dwcf_t pCreate = (dwcf_t)GetProcAddress(hDw, "DWriteCreateFactory");
            static const GUID kIID_IDWriteFactory =
                { 0xb859ee5au, 0xd838u, 0x4b5bu, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
            void *fac = NULL;
            if (pCreate && pCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIID_IDWriteFactory, &fac) == S_OK && fac) {
                typedef HRESULT (WINAPI *cffr_t)(void *, const WCHAR *, const FILETIME *, void **);
                typedef ULONG   (WINAPI *rel_t)(void *);
                void **vt = *(void ***)fac;
                cffr_t pCffr = (cffr_t)vt[7];
                rel_t  pRel  = (rel_t)vt[2];
                FILETIME ft = { 1, 2 };
                void *ff = NULL;
                HRESULT hr = pCffr(fac, w40k, &ft, &ff);
                /* Previously rejected at 32768 cap with E_INVALIDARG */
                CHECK(hr == S_OK && ff != NULL, "IDWriteFactory::CreateFontFileReference(40k) hr=0x%08lx", (unsigned long)hr);
                if (ff) ((rel_t)(*(void ***)ff)[2])(ff);
                pRel(fac);
            } else {
                CHECK(0, "DWriteCreateFactory failed");
            }
            FreeLibrary(hDw);
        }
    }

    /* 5d. services.cpp: RegisterServiceCtrlHandlerW & EnumServicesStatusExW with >32768-char strings */
    {
        HMODULE hAdv = LoadLibraryA("advapi32.dll");
        CHECK(hAdv != NULL, "LoadLibraryA(advapi32.dll)");
        if (hAdv) {
            typedef void *(WINAPI *reg_t)(LPCWSTR, void *);
            reg_t pReg = (reg_t)GetProcAddress(hAdv, "RegisterServiceCtrlHandlerW");
            if (pReg) {
                SetLastError(0);
                void *r = pReg(w40k, (void *)dummy_svc_handler);
                DWORD e = GetLastError();
                /* Previously failed with ERROR_INVALID_ADDRESS (487) at the 32768 cap */
                CHECK(r == NULL && e != ERROR_INVALID_ADDRESS,
                      "RegisterServiceCtrlHandlerW(40k) err=%lu (must not be ERROR_INVALID_ADDRESS)", (unsigned long)e);
            }
            typedef SC_HANDLE (WINAPI *oscm_t)(LPCWSTR, LPCWSTR, DWORD);
            typedef BOOL (WINAPI *cshm_t)(SC_HANDLE);
            typedef BOOL (WINAPI *enum_t)(SC_HANDLE, int, DWORD, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD, LPDWORD, LPCWSTR);
            oscm_t pOpenScm = (oscm_t)GetProcAddress(hAdv, "OpenSCManagerW");
            cshm_t pCloseH  = (cshm_t)GetProcAddress(hAdv, "CloseServiceHandle");
            enum_t pEnumEx  = (enum_t)GetProcAddress(hAdv, "EnumServicesStatusExW");
            if (pOpenScm && pCloseH && pEnumEx) {
                SC_HANDLE scm = pOpenScm(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
                if (scm) {
                    DWORD need = 0, cnt = 0, resume = 0;
                    SetLastError(0);
                    BOOL ok = pEnumEx(scm, 0 /* SC_ENUM_PROCESS_INFO */, SERVICE_WIN32, SERVICE_STATE_ALL,
                                      NULL, 0, &need, &cnt, &resume, w40k);
                    DWORD e = GetLastError();
                    CHECK(ok || e != ERROR_INVALID_ADDRESS,
                          "EnumServicesStatusExW(40k group) ok=%d err=%lu", (int)ok, (unsigned long)e);
                    pCloseH(scm);
                }
            }
            FreeLibrary(hAdv);
        }
    }

    /* 5e. powrprof.cpp: DevicePowerSetDeviceState (>1024 / >32768 chars) */
    {
        HMODULE hPwr = LoadLibraryA("powrprof.dll");
        CHECK(hPwr != NULL, "LoadLibraryA(powrprof.dll)");
        if (hPwr) {
            typedef DWORD (WINAPI *dpsd_t)(LPCWSTR, ULONG, const void *);
            dpsd_t pDpsd = (dpsd_t)GetProcAddress(hPwr, "DevicePowerSetDeviceState");
            if (pDpsd) {
                DWORD r = pDpsd(w40k, 1u, NULL);
                /* Previously returned ERROR_INVALID_PARAMETER (87) at 1024 cap; now ERROR_NOT_FOUND (1168) */
                CHECK(r == ERROR_NOT_FOUND, "DevicePowerSetDeviceState(40k) r=%lu (want ERROR_NOT_FOUND=1168)",
                      (unsigned long)r);
            }
            FreeLibrary(hPwr);
        }
    }

    /* 5f. crypt32.cpp: CertOpenStore(CERT_STORE_PROV_SYSTEM_W, ..., 40k-char name) */
    {
        HMODULE hCr = LoadLibraryA("crypt32.dll");
        CHECK(hCr != NULL, "LoadLibraryA(crypt32.dll)");
        if (hCr) {
            typedef HANDLE (WINAPI *cos_t)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *);
            typedef BOOL   (WINAPI *ccs_t)(HANDLE, DWORD);
            cos_t pOpen  = (cos_t)GetProcAddress(hCr, "CertOpenStore");
            ccs_t pClose = (ccs_t)GetProcAddress(hCr, "CertCloseStore");
            if (pOpen && pClose) {
                SetLastError(0);
                /* CERT_STORE_PROV_SYSTEM_W = (LPCSTR)10, CERT_SYSTEM_STORE_CURRENT_USER = 0x10000,
                 * CERT_STORE_OPEN_EXISTING_FLAG = 0x4000 */
                HANDLE st = pOpen((LPCSTR)(uintptr_t)10, 0, 0, 0x00014000u, w40k);
                DWORD e = GetLastError();
                /* Previously failed with E_INVALIDARG (0x80070057) at the 32768 cap */
                CHECK(st == NULL && e != (DWORD)E_INVALIDARG,
                      "CertOpenStore(40k) st=%p err=0x%08lx (must not be E_INVALIDARG)", st, (unsigned long)e);
                if (st) pClose(st, 0);
            }
            FreeLibrary(hCr);
        }
    }

    free(w40k);
    free(w70k);
    free(a40k);
}

int main(void)
{
    test_safearray_addref();
    test_odbc32_desc_bind();
    test_wias_update_scan_rect();
    test_mci_long_path();
    test_long_guest_strings();
    if (g_fail) {
        fprintf(stderr, "TEST_H71_P0_STL_LIM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H71_P0_STL_LIM_1440 OK\n");
    return 0;
}
