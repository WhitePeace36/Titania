/*
 * Regression tests for Bug Hunt 34 + 35 P2 SC-10 & UNIFY-08/10 batch:
 *   1. msctf.cpp (H35-SC-10): TF_CUASAppFix removes write-only unbounded g_cuas_app_fixes leak
 *   2. p4_doc_satellites.cpp (H35-SC-10): __AddMachineCertToLicenseStore replaces active machine cert in place + DRMDeleteLicense reclaims it
 *   3. p4_tail_w2.cpp (H35-SC-10): PSetupInstallPrinterDriver / PSetupInstallMonitor backed by winspool.drv (reclaimable via DeletePrinterDriverW / DeleteMonitorW), dead shadow globals removed
 *   4. kernel32_console_vdm_ext.cpp (H35-UNIFY-08): DosPathToSessionPathW/A fallible string growth
 *   5. kernel32_nls_cal_ext.cpp (H35-UNIFY-08): EnumerateLocalComputerNamesA & HeapCreateTagsW/HeapDestroy fallible vector growth
 *   6. loadperf.cpp (H35-UNIFY-10 / H34-UNIFY-13): str_conv.h unification + KeepErrno on LoadPerfCounterTextStringsA/UnloadPerfCounterTextStringsA
 *   7. richedit_rtf.cpp (H35-UNIFY-10): str_conv.h + KeepErrno + fallible growth in RTF CP1251/UTF-8/Symbol decode/encode
 *   8. actctx.cpp (H34-UNIFY-10 / H34-UNIFY-12): dll_manifest_smallest_id can_alloc_hw + tt_pe_rva_to_off_raw_sections + open_reg_ro_nb via tt_open_regular_ro
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <richedit.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* 1. msctf.cpp: TF_CUASAppFix repeated distinct names + toggles + invalid inputs */
static void test_msctf_cuas(void)
{
    HMODULE h = LoadLibraryA("msctf.dll");
    CHECK(h != NULL, "LoadLibrary(msctf.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *cuas_fn)(LPCSTR);
    cuas_fn pCUAS = (cuas_fn)(void *)GetProcAddress(h, "TF_CUASAppFix");
    CHECK(pCUAS != NULL, "GetProcAddress(TF_CUASAppFix)");
    if (pCUAS) {
        CHECK(pCUAS(NULL) == FALSE, "TF_CUASAppFix(NULL)");
        CHECK(pCUAS("") == FALSE, "TF_CUASAppFix(empty)");
        CHECK(pCUAS("DisableCicero") == TRUE, "TF_CUASAppFix(DisableCicero)");
        CHECK(pCUAS("EnableCicero") == TRUE, "TF_CUASAppFix(EnableCicero)");
        CHECK(pCUAS("DisableCUAS") == TRUE, "TF_CUASAppFix(DisableCUAS)");
        CHECK(pCUAS("EnableCUAS") == TRUE, "TF_CUASAppFix(EnableCUAS)");
        int false_cnt = 0;
        for (int i = 0; i < 512; i++) {
            char name[64];
            snprintf(name, sizeof(name), "h35_unknown_app_%d.exe", i);
            if (pCUAS(name) == FALSE) false_cnt++;
        }
        CHECK(false_cnt == 512, "TF_CUASAppFix 512 distinct unknown apps -> FALSE (%d)", false_cnt);
    }
    FreeLibrary(h);
}

/* 2. p4_doc_satellites.cpp: msdrm machine cert in-place update + deletion */
static void test_msdrm_machine_certs(void)
{
    HMODULE h = LoadLibraryA("msdrm.dll");
    CHECK(h != NULL, "LoadLibrary(msdrm.dll)");
    if (!h) return;

    typedef ULONG DRMHSESSION_;
    typedef HRESULT (WINAPI *create_cli_fn)(void *, UINT, PWSTR, PWSTR, DRMHSESSION_ *);
    typedef HRESULT (WINAPI *close_sess_fn)(DRMHSESSION_);
    typedef HRESULT (WINAPI *add_mach_fn)(DRMHSESSION_, PWSTR, UINT);
    typedef HRESULT (WINAPI *enum_lic_fn)(DRMHSESSION_, UINT, UINT, BOOL *, UINT *, PWSTR);
    typedef HRESULT (WINAPI *del_lic_fn)(DRMHSESSION_, PWSTR);

    create_cli_fn pCreate = (create_cli_fn)(void *)GetProcAddress(h, "DRMCreateClientSession");
    close_sess_fn pClose  = (close_sess_fn)(void *)GetProcAddress(h, "DRMCloseSession");
    add_mach_fn   pAdd    = (add_mach_fn)(void *)GetProcAddress(h, "__AddMachineCertToLicenseStore");
    enum_lic_fn   pEnum   = (enum_lic_fn)(void *)GetProcAddress(h, "DRMEnumerateLicense");
    del_lic_fn    pDel    = (del_lic_fn)(void *)GetProcAddress(h, "DRMDeleteLicense");
    CHECK(pCreate && pClose && pAdd && pEnum && pDel, "msdrm exports resolved");
    if (pCreate && pClose && pAdd && pEnum && pDel) {
        DRMHSESSION_ cli = 0;
        HRESULT hr = pCreate(NULL, 0, (PWSTR)L"WindowsAuthProvider", NULL, &cli);
        CHECK(hr == S_OK && cli != 0, "DRMCreateClientSession hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK && cli) {
            WCHAR cert[128];
            for (int i = 0; i < 128; i++) {
                swprintf(cert, 128, L"<MACHCERT seq=\"%d\"/>", i);
                CHECK(pAdd(cli, cert, 0) == S_OK, "__AddMachineCertToLicenseStore #%d", i);
            }
            WCHAR out[128] = {0};
            UINT cch = 128;
            BOOL shared = FALSE;
            hr = pEnum(cli, 1u /* DRM_EL_MACHINE */, 0, &shared, &cch, out);
            CHECK(hr == S_OK && wcscmp(out, L"<MACHCERT seq=\"127\"/>") == 0 && shared == TRUE,
                  "DRMEnumerateLicense[0] replaced in place hr=0x%lx out=%ls", (unsigned long)hr, out);
            cch = 128;
            hr = pEnum(cli, 1u /* DRM_EL_MACHINE */, 1, &shared, &cch, out);
            CHECK(hr == (HRESULT)0x8004CF33u /* E_DRM_NO_MORE_DATA */,
                  "DRMEnumerateLicense[1] must be NO_MORE_DATA (no unbounded append) hr=0x%lx", (unsigned long)hr);

            CHECK(pDel(cli, (PWSTR)L"MACHINE-CERT") == S_OK, "DRMDeleteLicense(MACHINE-CERT)");
            cch = 128;
            hr = pEnum(cli, 1u, 0, &shared, &cch, out);
            CHECK(hr == (HRESULT)0x8004CF33u, "DRMEnumerateLicense empty after delete by id hr=0x%lx", (unsigned long)hr);

            CHECK(pAdd(cli, (PWSTR)L"<MACHCERT_BY_DATA/>", 0) == S_OK, "re-add machine cert");
            CHECK(pDel(cli, (PWSTR)L"<MACHCERT_BY_DATA/>") == S_OK, "DRMDeleteLicense by cert data");
            cch = 128;
            CHECK(pEnum(cli, 1u, 0, &shared, &cch, out) == (HRESULT)0x8004CF33u, "empty after delete by data");

            CHECK(pClose(cli) == S_OK, "DRMCloseSession");
        }
    }
    FreeLibrary(h);
}

/* 3. p4_tail_w2.cpp: ntprint backed by winspool.drv (reclaimable) + no dead container leaks */
static void test_ntprint_spooler_backing(void)
{
    HMODULE hnp = LoadLibraryA("ntprint.dll");
    HMODULE hws = LoadLibraryA("winspool.drv");
    CHECK(hnp != NULL && hws != NULL, "LoadLibrary(ntprint.dll, winspool.drv)");
    if (!hnp || !hws) {
        if (hnp) FreeLibrary(hnp);
        if (hws) FreeLibrary(hws);
        return;
    }

    typedef HANDLE (WINAPI *create_list_fn)(HWND);
    typedef BOOL   (WINAPI *destroy_list_fn)(HANDLE);
    typedef BOOL   (WINAPI *build_fn)(HANDLE, LPCWSTR, BOOL);
    typedef void * (WINAPI *from_name_fn)(HANDLE, LPCWSTR);
    typedef void   (WINAPI *destroy_sel_fn)(void *);
    typedef DWORD  (WINAPI *this_plat_fn)(void);
    typedef DWORD  (WINAPI *inst_drv_fn)(HANDLE, void *, DWORD, LPCWSTR, DWORD, HWND, LPCWSTR);
    typedef BOOL   (WINAPI *is_drv_fn)(LPCWSTR, LPCWSTR, DWORD, DWORD);
    typedef BOOL   (WINAPI *is_inf_fn)(LPCWSTR, void *, DWORD, DWORD);
    typedef BOOL   (WINAPI *inst_mon_fn)(HWND, LPCWSTR, LPCWSTR);
    typedef BOOL   (WINAPI *is_mon_fn)(LPCWSTR, LPCWSTR);
    typedef BOOL   (WINAPI *assoc_icm_fn)(void *, LPCWSTR);
    typedef BOOL   (WINAPI *proc_added_fn)(HANDLE, void *, LPCWSTR, HWND);
    typedef void   (WINAPI *kill_conn_fn)(void);
    typedef BOOL   (WINAPI *del_drv_fn)(LPWSTR, LPWSTR, LPWSTR);
    typedef BOOL   (WINAPI *del_mon_fn)(LPWSTR, LPWSTR, LPWSTR);

    create_list_fn pCreateList = (create_list_fn)(void *)GetProcAddress(hnp, "PSetupCreatePrinterDeviceInfoList");
    destroy_list_fn pDestroyList = (destroy_list_fn)(void *)GetProcAddress(hnp, "PSetupDestroyPrinterDeviceInfoList");
    build_fn       pBuild      = (build_fn)(void *)GetProcAddress(hnp, "PSetupBuildDriversFromPath");
    from_name_fn   pFromName   = (from_name_fn)(void *)GetProcAddress(hnp, "PSetupDriverInfoFromName");
    destroy_sel_fn pDestroySel = (destroy_sel_fn)(void *)GetProcAddress(hnp, "PSetupDestroySelectedDriverInfo");
    this_plat_fn   pThisPlat   = (this_plat_fn)(void *)GetProcAddress(hnp, "PSetupThisPlatform");
    inst_drv_fn    pInstDrv    = (inst_drv_fn)(void *)GetProcAddress(hnp, "PSetupInstallPrinterDriver");
    is_drv_fn      pIsDrv      = (is_drv_fn)(void *)GetProcAddress(hnp, "PSetupIsDriverInstalled");
    is_inf_fn      pIsInf      = (is_inf_fn)(void *)GetProcAddress(hnp, "PSetupIsTheDriverFoundInInfInstalled");
    inst_mon_fn    pInstMon    = (inst_mon_fn)(void *)GetProcAddress(hnp, "PSetupInstallMonitor");
    is_mon_fn      pIsMon      = (is_mon_fn)(void *)GetProcAddress(hnp, "PSetupIsMonitorInstalled");
    assoc_icm_fn   pAssocIcm   = (assoc_icm_fn)(void *)GetProcAddress(hnp, "PSetupAssociateICMProfiles");
    proc_added_fn  pProcAdded  = (proc_added_fn)(void *)GetProcAddress(hnp, "PSetupProcessPrinterAdded");
    kill_conn_fn   pKillConn   = (kill_conn_fn)(void *)GetProcAddress(hnp, "PSetupKillBadUserConnections");
    del_drv_fn     pDelDrv     = (del_drv_fn)(void *)GetProcAddress(hws, "DeletePrinterDriverW");
    del_mon_fn     pDelMon     = (del_mon_fn)(void *)GetProcAddress(hws, "DeleteMonitorW");

    CHECK(pCreateList && pDestroyList && pBuild && pFromName && pDestroySel && pThisPlat &&
          pInstDrv && pIsDrv && pIsInf && pInstMon && pIsMon && pAssocIcm && pProcAdded &&
          pKillConn && pDelDrv && pDelMon, "ntprint + winspool exports resolved");
    if (pCreateList && pDestroyList && pBuild && pFromName && pDestroySel && pThisPlat &&
        pInstDrv && pIsDrv && pIsInf && pInstMon && pIsMon && pAssocIcm && pProcAdded &&
        pKillConn && pDelDrv && pDelMon) {
        DWORD plat = pThisPlat();
        HANDLE dev = pCreateList(NULL);
        CHECK(dev != NULL, "PSetupCreatePrinterDeviceInfoList");

        WCHAR tmp[MAX_PATH] = {0}, inf[MAX_PATH] = {0};
        GetTempPathW(MAX_PATH, tmp);
        swprintf(inf, MAX_PATH, L"%sh35_sc10_drv_1440.inf", tmp);
        FILE *f = _wfopen(inf, L"wb");
        if (f) {
            fputs("[Version]\nSignature=\"$Windows NT$\"\n[H35Mfg]\n\"H35 Sc10 Printer 1440\" = H35_DRV\n", f);
            fclose(f);
            CHECK(pBuild(dev, inf, TRUE) == TRUE, "PSetupBuildDriversFromPath");
            void *si = pFromName(dev, L"H35 Sc10 Printer 1440");
            CHECK(si != NULL, "PSetupDriverInfoFromName");
            if (si) {
                CHECK(pIsDrv(NULL, L"H35 Sc10 Printer 1440", plat, 3) == FALSE, "driver not installed initially");
                CHECK(pInstDrv(dev, si, plat, NULL, 0, NULL, NULL) == ERROR_SUCCESS, "PSetupInstallPrinterDriver");
                CHECK(pIsDrv(NULL, L"H35 Sc10 Printer 1440", plat, 3) == TRUE, "driver installed in spooler");
                CHECK(pIsInf(NULL, si, plat, 3) == TRUE, "PSetupIsTheDriverFoundInInfInstalled == TRUE");
                CHECK(pDelDrv(NULL, NULL, (LPWSTR)L"H35 Sc10 Printer 1440") == TRUE, "DeletePrinterDriverW reclaims driver");
                CHECK(pIsDrv(NULL, L"H35 Sc10 Printer 1440", plat, 3) == FALSE, "driver gone after DeletePrinterDriverW");
                CHECK(pIsInf(NULL, si, plat, 3) == FALSE, "IsTheDriverFoundInInfInstalled == FALSE after delete");

                for (int i = 0; i < 64; i++) {
                    WCHAR pn[64];
                    swprintf(pn, 64, L"H35Printer_%d", i);
                    CHECK(pAssocIcm((void *)L"srgb.icm", pn) == TRUE, "PSetupAssociateICMProfiles #%d", i);
                    CHECK(pProcAdded(dev, si, pn, NULL) == TRUE, "PSetupProcessPrinterAdded #%d", i);
                }
                pKillConn();
                pDestroySel(si);
            }
            DeleteFileW(inf);
        }

        CHECK(pIsMon(NULL, L"H35Mon1440") == FALSE, "H35Mon1440 not installed initially");
        CHECK(pInstMon(NULL, NULL, L"H35Mon1440") == TRUE, "PSetupInstallMonitor");
        CHECK(pInstMon(NULL, NULL, L"H35Mon1440") == TRUE, "PSetupInstallMonitor idempotent");
        CHECK(pIsMon(NULL, L"H35Mon1440") == TRUE, "H35Mon1440 visible via PSetupIsMonitorInstalled");
        CHECK(pDelMon(NULL, NULL, (LPWSTR)L"H35Mon1440") == TRUE, "DeleteMonitorW reclaims monitor");
        CHECK(pIsMon(NULL, L"H35Mon1440") == FALSE, "H35Mon1440 gone after DeleteMonitorW");
        CHECK(pIsMon(NULL, L"Local Port") == TRUE, "builtin Local Port remains");

        CHECK(pDestroyList(dev) == TRUE, "PSetupDestroyPrinterDeviceInfoList");
    }
    FreeLibrary(hws);
    FreeLibrary(hnp);
}

/* 4. kernel32_console_vdm_ext.cpp: DosPathToSessionPathW/A */
static void test_k32_dos_path_session(void)
{
    HMODULE hk = GetModuleHandleA("kernel32.dll");
    CHECK(hk != NULL, "GetModuleHandle(kernel32.dll)");
    if (!hk) return;

    typedef BOOL (WINAPI *dpsw_fn)(DWORD, LPCWSTR, LPWSTR *);
    typedef BOOL (WINAPI *dpsa_fn)(DWORD, LPCSTR, LPSTR *);
    dpsw_fn pW = (dpsw_fn)(void *)GetProcAddress(hk, "DosPathToSessionPathW");
    dpsa_fn pA = (dpsa_fn)(void *)GetProcAddress(hk, "DosPathToSessionPathA");
    CHECK(pW && pA, "DosPathToSessionPathW/A resolved");
    if (pW && pA) {
        LPWSTR ow = NULL;
        CHECK(pW(2, L"\\\\?\\C:\\Temp\\file.txt", &ow) == TRUE && ow != NULL, "DosPathToSessionPathW");
        if (ow) {
            CHECK(wcscmp(ow, L"\\Sessions\\2\\DosDevices\\C:\\Temp\\file.txt") == 0,
                  "DosPathToSessionPathW result=%ls", ow);
            LocalFree(ow);
        }
        LPSTR oa = NULL;
        CHECK(pA(3, "C:\\Windows\\win.ini", &oa) == TRUE && oa != NULL, "DosPathToSessionPathA");
        if (oa) {
            CHECK(strcmp(oa, "\\Sessions\\3\\DosDevices\\C:\\Windows\\win.ini") == 0,
                  "DosPathToSessionPathA result=%s", oa);
            LocalFree(oa);
        }
        CHECK(pA(1, "", &oa) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "DosPathToSessionPathA empty");
    }
}

/* 5. kernel32_nls_cal_ext.cpp: EnumerateLocalComputerNamesA + HeapCreateTagsW/HeapDestroy */
static void test_k32_nls_cal_ext(void)
{
    HMODULE hk = GetModuleHandleA("kernel32.dll");
    if (!hk) return;

    typedef DWORD (WINAPI *add_alt_fn)(LPCWSTR, ULONG);
    typedef DWORD (WINAPI *rem_alt_fn)(LPCWSTR, ULONG);
    typedef DWORD (WINAPI *enum_a_fn)(int, ULONG, LPSTR, DWORD *);
    typedef DWORD (WINAPI *create_tags_fn)(HANDLE, DWORD, LPCWSTR, LPCWSTR);

    add_alt_fn pAdd = (add_alt_fn)(void *)GetProcAddress(hk, "AddLocalAlternateComputerNameW");
    rem_alt_fn pRem = (rem_alt_fn)(void *)GetProcAddress(hk, "RemoveLocalAlternateComputerNameW");
    enum_a_fn  pEnumA = (enum_a_fn)(void *)GetProcAddress(hk, "EnumerateLocalComputerNamesA");
    create_tags_fn pTags = (create_tags_fn)(void *)GetProcAddress(hk, "HeapCreateTagsW");

    if (pAdd && pRem && pEnumA) {
        CHECK(pAdd(L"H35ALTNAME", 0) == ERROR_SUCCESS, "AddLocalAlternateComputerNameW");
        DWORD cch = 0;
        CHECK(pEnumA(2, 0, NULL, &cch) == ERROR_MORE_DATA && cch > 12, "EnumerateLocalComputerNamesA size query cch=%lu", (unsigned long)cch);
        char *buf = (char *)calloc(cch + 4, 1);
        if (buf) {
            DWORD cap = cch;
            CHECK(pEnumA(2, 0, buf, &cap) == ERROR_SUCCESS, "EnumerateLocalComputerNamesA fill");
            int found = 0;
            for (const char *p = buf; *p; p += strlen(p) + 1) {
                if (_stricmp(p, "H35ALTNAME") == 0) found = 1;
            }
            CHECK(found == 1, "H35ALTNAME present in EnumerateLocalComputerNamesA");
            free(buf);
        }
        CHECK(pRem(L"H35ALTNAME", 0) == ERROR_SUCCESS, "RemoveLocalAlternateComputerNameW");
    }

    if (pTags) {
        HANDLE hh = HeapCreate(0, 4096, 0);
        CHECK(hh != NULL, "HeapCreate");
        if (hh) {
            DWORD tag = pTags(hh, 0, L"H35_", L"A\0B\0");
            CHECK(tag != 0, "HeapCreateTagsW tag=0x%lx", (unsigned long)tag);
            CHECK(HeapDestroy(hh) == TRUE, "HeapDestroy cleans up heap tags");
        }
    }
}

/* 6. loadperf.cpp: UTF-8/ACP conversion via str_conv.h + KeepErrno */
static void test_loadperf_str_conv(void)
{
    HMODULE h = LoadLibraryA("loadperf.dll");
    CHECK(h != NULL, "LoadLibrary(loadperf.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *lp_a_fn)(LPCSTR, BOOL);
    lp_a_fn pLoad = (lp_a_fn)(void *)GetProcAddress(h, "LoadPerfCounterTextStringsA");
    lp_a_fn pUnload = (lp_a_fn)(void *)GetProcAddress(h, "UnloadPerfCounterTextStringsA");
    CHECK(pLoad && pUnload, "loadperf A exports resolved");
    if (pLoad && pUnload) {
        char tmp[MAX_PATH] = {0}, hdr[MAX_PATH] = {0}, ini[MAX_PATH] = {0}, cmd[MAX_PATH + 32] = {0};
        GetTempPathA(MAX_PATH, tmp);
        snprintf(hdr, sizeof(hdr), "%sh35_lp_1440.h", tmp);
        snprintf(ini, sizeof(ini), "%sh35_lp_1440.ini", tmp);
        FILE *fh = fopen(hdr, "wb");
        if (fh) {
            fputs("#define H35_OBJ 0\n#define H35_CNT 2\n", fh);
            fclose(fh);
        }
        FILE *fi = fopen(ini, "wb");
        if (fi) {
            fprintf(fi,
                    "[info]\n"
                    "drivername=H35TestSvc1440\n"
                    "symbolfile=%s\n"
                    "[languages]\n"
                    "009=English\n"
                    "[text]\n"
                    "H35_OBJ_009_NAME=H35 Object Caf\xC3\xA9\n"
                    "H35_OBJ_009_HELP=H35 Help\n"
                    "H35_CNT_009_NAME=H35 Counter\n"
                    "H35_CNT_009_HELP=H35 Counter Help\n",
                    hdr);
            fclose(fi);
        }
        snprintf(cmd, sizeof(cmd), "lodctr \"%s\"", ini);
        DWORD rc = pLoad(cmd, TRUE);
        CHECK(rc == ERROR_SUCCESS, "LoadPerfCounterTextStringsA rc=%lu", (unsigned long)rc);
        DWORD urc = pUnload("unlodctr H35TestSvc1440", TRUE);
        CHECK(urc == ERROR_SUCCESS, "UnloadPerfCounterTextStringsA rc=%lu", (unsigned long)urc);
        CHECK(pLoad("lodctr C:\\definitely_nonexistent_h35_1440.ini", TRUE) == ERROR_INVALID_PARAMETER,
              "LoadPerfCounterTextStringsA missing file -> ERROR_INVALID_PARAMETER");
        DeleteFileA(ini);
        DeleteFileA(hdr);
    }
    FreeLibrary(h);
}

/* 7. richedit_rtf.cpp: UTF-8 / CP1251 / Symbol RTF decode & encode */
struct rtf_in_ctx { const char *data; size_t len; size_t pos; };
static DWORD CALLBACK rtf_in_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct rtf_in_ctx *c = (struct rtf_in_ctx *)(uintptr_t)cookie;
    size_t rem = c->len - c->pos;
    LONG take = (rem < (size_t)cb) ? (LONG)rem : cb;
    if (take > 0) {
        memcpy(buf, c->data + c->pos, (size_t)take);
        c->pos += (size_t)take;
    }
    *pcb = take;
    return 0;
}

struct rtf_out_ctx { char buf[512]; size_t len; };
static DWORD CALLBACK rtf_out_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct rtf_out_ctx *c = (struct rtf_out_ctx *)(uintptr_t)cookie;
    size_t space = sizeof(c->buf) - 1u - c->len;
    size_t take = ((size_t)cb < space) ? (size_t)cb : space;
    if (take > 0) {
        memcpy(c->buf + c->len, buf, take);
        c->len += take;
        c->buf[c->len] = '\0';
    }
    *pcb = cb;
    return 0;
}

static void test_richedit_rtf(void)
{
    HMODULE hr = LoadLibraryA("riched20.dll");
    CHECK(hr != NULL, "LoadLibrary(riched20.dll)");
    if (!hr) return;

    HWND w = CreateWindowExW(0, L"RichEdit20W", L"", WS_POPUP | ES_MULTILINE,
                             0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL, "CreateWindowExW(RichEdit20W)");
    if (w) {
        /* CP1251 (\fcharset204) 'П' = 0xCF -> U+041F + Symbol (\fcharset2) bullet 0xB7 -> U+2022 */
        const char *rtf = "{\\rtf1\\ansi\\ansicpg1252{\\fonttbl{\\f0\\fcharset204 Arial;}{\\f1\\fcharset2 Symbol;}}\\f0\\'cf\\f1\\'b7}";
        struct rtf_in_ctx ictx = { rtf, strlen(rtf), 0 };
        EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&ictx, 0, rtf_in_cb };
        SendMessageW(w, EM_STREAMIN, SF_RTF, (LPARAM)&es);

        WCHAR got[64] = {0};
        SendMessageW(w, WM_GETTEXT, 64, (LPARAM)got);
        CHECK(got[0] == 0x041Fu && got[1] == 0x2022u,
              "RTF CP1251+Symbol decode got[0]=0x%04x got[1]=0x%04x", (unsigned)got[0], (unsigned)got[1]);

        /* Stream out as UTF-8 via SF_TEXT | SF_USECODEPAGE */
        struct rtf_out_ctx octx;
        memset(&octx, 0, sizeof(octx));
        EDITSTREAM eso = { (DWORD_PTR)(uintptr_t)&octx, 0, rtf_out_cb };
        SendMessageW(w, EM_STREAMOUT, SF_TEXT | SF_USECODEPAGE | (CP_UTF8 << 16), (LPARAM)&eso);
        /* U+041F = D0 9F, U+2022 = E2 80 A2 */
        CHECK(octx.len >= 5 &&
              (unsigned char)octx.buf[0] == 0xD0u && (unsigned char)octx.buf[1] == 0x9Fu &&
              (unsigned char)octx.buf[2] == 0xE2u && (unsigned char)octx.buf[3] == 0x80u &&
              (unsigned char)octx.buf[4] == 0xA2u,
              "RTF UTF-8 stream out len=%u bytes=%02x %02x %02x %02x %02x",
              (unsigned)octx.len,
              (unsigned char)octx.buf[0], (unsigned char)octx.buf[1],
              (unsigned char)octx.buf[2], (unsigned char)octx.buf[3], (unsigned char)octx.buf[4]);

        /* Multi-chunk (>600 Cyrillic chars) CP1251 RTF exercises E2BIG loop in iconv_decode_with + cp_encode */
        char big_rtf[4096];
        size_t pos = (size_t)snprintf(big_rtf, sizeof(big_rtf),
                                      "{\\rtf1\\ansi\\ansicpg1252{\\fonttbl{\\f0\\fcharset204 Arial;}}\\f0");
        for (int i = 0; i < 600 && pos + 5 < sizeof(big_rtf); i++) {
            memcpy(big_rtf + pos, "\\'cf", 4);
            pos += 4;
        }
        big_rtf[pos++] = '}';
        big_rtf[pos] = '\0';
        struct rtf_in_ctx big_ictx = { big_rtf, pos, 0 };
        EDITSTREAM big_es = { (DWORD_PTR)(uintptr_t)&big_ictx, 0, rtf_in_cb };
        SendMessageW(w, EM_STREAMIN, SF_RTF, (LPARAM)&big_es);
        WCHAR big_got[620];
        memset(big_got, 0, sizeof(big_got));
        LRESULT n_got = SendMessageW(w, WM_GETTEXT, 620, (LPARAM)big_got);
        int all_ok = (n_got == 600);
        for (int i = 0; i < 600 && all_ok; i++) {
            if (big_got[i] != 0x041Fu) all_ok = 0;
        }
        CHECK(all_ok, "RTF multi-chunk CP1251 (600 chars, E2BIG loop) n_got=%ld", (long)n_got);

        DestroyWindow(w);
    }
    FreeLibrary(hr);
}

/* 8. actctx.cpp: dll_manifest_smallest_id with e_lfanew > 64 KiB + truncated-section rejection */
static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static int write_manifest_pe(const WCHAR *path, uint32_t e_lfanew, const char *xml, int truncate_section)
{
    uint32_t xml_len = (uint32_t)strlen(xml);
    /* Layout:
     *   [0x00 .. 0x3F]: DOS header (e_lfanew)
     *   [e_lfanew .. e_lfanew + 24 + 224 + 40]: PE32 header + 1 section ".rsrc"
     *   rsrc_file_off = e_lfanew + 0x1000, rsrc_rva = 0x2000
     *   Resource tree inside .rsrc:
     *     0x00: L1 dir (1 ID entry: id=24 -> subdir 0x18)
     *     0x18: L2 dir (1 ID entry: id=1  -> subdir 0x30)
     *     0x30: L3 dir (1 ID entry: id=0  -> data entry 0x48)
     *     0x48: IMAGE_RESOURCE_DATA_ENTRY (rva = rsrc_rva + 0x58, size = xml_len)
     *     0x58: xml bytes
     */
    uint32_t rsrc_off = e_lfanew + 0x1000u;
    uint32_t rsrc_rva = 0x2000u;
    uint32_t rsrc_raw_sz = truncate_section ? 0x60u : (0x58u + xml_len);
    uint32_t total = rsrc_off + 0x58u + xml_len;

    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return 0;

    buf[0] = 'M'; buf[1] = 'Z';
    put32(buf + 0x3Cu, e_lfanew);

    uint8_t *pe = buf + e_lfanew;
    put32(pe + 0, 0x00004550u);       /* PE\0\0 */
    put16(pe + 4, 0x014Cu);           /* IMAGE_FILE_MACHINE_I386 */
    put16(pe + 6, 1u);                /* NumberOfSections = 1 */
    put16(pe + 20, 224u);             /* SizeOfOptionalHeader (PE32) */
    put16(pe + 22, 0x2102u);          /* Characteristics (DLL) */

    uint8_t *opt = pe + 24;
    put16(opt + 0, 0x010Bu);          /* PE32 magic */
    put32(opt + 32, 0x1000u);         /* SectionAlignment */
    put32(opt + 36, 0x200u);          /* FileAlignment */
    put32(opt + 56, 0x4000u);         /* SizeOfImage */
    put32(opt + 60, 0x400u);          /* SizeOfHeaders */
    put32(opt + 92, 16u);             /* NumberOfRvaAndSizes */
    /* DataDirectory[2] = Resource */
    put32(opt + 96 + 2 * 8, rsrc_rva);
    put32(opt + 96 + 2 * 8 + 4, 0x58u + xml_len);

    uint8_t *sec = opt + 224;
    memcpy(sec, ".rsrc", 5);
    put32(sec + 8, 0x58u + xml_len);  /* VirtualSize */
    put32(sec + 12, rsrc_rva);        /* VirtualAddress */
    put32(sec + 16, rsrc_raw_sz);     /* SizeOfRawData */
    put32(sec + 20, rsrc_off);        /* PointerToRawData */

    uint8_t *rs = buf + rsrc_off;
    /* L1 dir at 0x00 */
    put16(rs + 0x00 + 14, 1u);
    put32(rs + 0x00 + 16, 24u);                  /* RT_MANIFEST */
    put32(rs + 0x00 + 20, 0x80000000u | 0x18u);
    /* L2 dir at 0x18 */
    put16(rs + 0x18 + 14, 1u);
    put32(rs + 0x18 + 16, 1u);                   /* Resource ID 1 */
    put32(rs + 0x18 + 20, 0x80000000u | 0x30u);
    /* L3 dir at 0x30 */
    put16(rs + 0x30 + 14, 1u);
    put32(rs + 0x30 + 16, 0u);                   /* Lang 0 */
    put32(rs + 0x30 + 20, 0x48u);
    /* Data entry at 0x48 */
    put32(rs + 0x48 + 0, rsrc_rva + 0x58u);
    put32(rs + 0x48 + 4, xml_len);
    memcpy(rs + 0x58u, xml, xml_len);

    FILE *f = _wfopen(path, L"wb");
    int ok = 0;
    if (f) {
        ok = (fwrite(buf, 1, total, f) == total);
        fclose(f);
    }
    free(buf);
    return ok;
}

static int write_cross_section_pe(const WCHAR *path, const char *xml)
{
    /* Crafted 2-section PE where data RVA starts in Sec0 and ends in Sec1 at the matching
     * linear file offset across an unbacked gap: rva_to_off64 must reject single-section breach. */
    uint32_t e_lfanew = 0x80u;
    uint32_t total = 0x2000u;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return 0;

    buf[0] = 'M'; buf[1] = 'Z';
    put32(buf + 0x3Cu, e_lfanew);

    uint8_t *pe = buf + e_lfanew;
    put32(pe + 0, 0x00004550u);
    put16(pe + 4, 0x014Cu);
    put16(pe + 6, 2u);                /* 2 sections */
    put16(pe + 20, 224u);
    put16(pe + 22, 0x2102u);

    uint8_t *opt = pe + 24;
    put16(opt + 0, 0x010Bu);
    put32(opt + 32, 0x1000u);
    put32(opt + 36, 0x200u);
    put32(opt + 56, 0x4000u);
    put32(opt + 60, 0x400u);
    put32(opt + 92, 16u);
    put32(opt + 96 + 2 * 8, 0x1000u); /* Resource RVA in Sec0 */
    put32(opt + 96 + 2 * 8 + 4, 0x200u);

    /* Sec0: va=0x1000, vsize=0x1000, raw_sz=0x200, raw_ptr=0x400 */
    uint8_t *s0 = opt + 224;
    memcpy(s0, ".rsrc", 5);
    put32(s0 + 8, 0x1000u);
    put32(s0 + 12, 0x1000u);
    put32(s0 + 16, 0x200u);
    put32(s0 + 20, 0x400u);

    /* Sec1: va=0x2000, vsize=0x1000, raw_sz=0x200, raw_ptr=0x1400 */
    uint8_t *s1 = s0 + 40;
    memcpy(s1, ".rsrc2", 6);
    put32(s1 + 8, 0x1000u);
    put32(s1 + 12, 0x2000u);
    put32(s1 + 16, 0x200u);
    put32(s1 + 20, 0x1400u);

    uint8_t *rs = buf + 0x400u;
    put16(rs + 0x00 + 14, 1u);
    put32(rs + 0x00 + 16, 24u);
    put32(rs + 0x00 + 20, 0x80000000u | 0x18u);
    put16(rs + 0x18 + 14, 1u);
    put32(rs + 0x18 + 16, 1u);
    put32(rs + 0x18 + 20, 0x80000000u | 0x30u);
    put16(rs + 0x30 + 14, 1u);
    put32(rs + 0x30 + 16, 0u);
    put32(rs + 0x30 + 20, 0x48u);
    /* Data entry: rva=0x1100 (Sec0 offset 0x500), size=0x1000 -> end RVA 0x20FF (Sec1 offset 0x14FF == 0x500 + 0xFFF) */
    put32(rs + 0x48 + 0, 0x1100u);
    put32(rs + 0x48 + 4, 0x1000u);
    /* Place valid XML at file offset 0x500 padded with spaces to 0x1000 so XML would parse if accepted */
    size_t xlen = strlen(xml);
    memset(buf + 0x500u, ' ', 0x1000u);
    if (xlen <= 0x1000u) memcpy(buf + 0x500u, xml, xlen);

    FILE *f = _wfopen(path, L"wb");
    int ok = 0;
    if (f) {
        ok = (fwrite(buf, 1, total, f) == total);
        fclose(f);
    }
    free(buf);
    return ok;
}

static void test_actctx_pe_manifest(void)
{
    WCHAR tmp[MAX_PATH] = {0}, dir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%sh35_actctx_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);

    const char *arch = (sizeof(void *) == 8) ? "amd64" : "x86";
    char asm_xml[512], app_xml[512], bad_app_xml[512];
    snprintf(asm_xml, sizeof(asm_xml),
             "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
             "<assemblyIdentity type=\"win32\" name=\"H35PrivAsm\" version=\"1.0.0.0\" processorArchitecture=\"%s\"/>"
             "<file name=\"h35_redir_target.dll\"/>"
             "</assembly>", arch);
    snprintf(app_xml, sizeof(app_xml),
             "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
             "<dependency><dependentAssembly>"
             "<assemblyIdentity type=\"win32\" name=\"H35PrivAsm\" version=\"1.0.0.0\" processorArchitecture=\"%s\"/>"
             "</dependentAssembly></dependency>"
             "</assembly>", arch);
    snprintf(bad_app_xml, sizeof(bad_app_xml),
             "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
             "<dependency><dependentAssembly>"
             "<assemblyIdentity type=\"win32\" name=\"H35TruncAsm\" version=\"1.0.0.0\" processorArchitecture=\"%s\"/>"
             "</dependentAssembly></dependency>"
             "</assembly>", arch);

    WCHAR dll_ok[MAX_PATH], dll_bad[MAX_PATH], man_ok[MAX_PATH], man_bad[MAX_PATH];
    swprintf(dll_ok, MAX_PATH, L"%s\\H35PrivAsm.dll", dir);
    swprintf(dll_bad, MAX_PATH, L"%s\\H35TruncAsm.dll", dir);
    swprintf(man_ok, MAX_PATH, L"%s\\app_ok.manifest", dir);
    swprintf(man_bad, MAX_PATH, L"%s\\app_bad.manifest", dir);

    /* e_lfanew = 0x20000 (128 KiB > 64 KiB initial hdr_len) exercises need_hdr + can_alloc_hw + tt_pe_rva_to_off_raw_sections */
    CHECK(write_manifest_pe(dll_ok, 0x20000u, asm_xml, 0), "write valid PE with e_lfanew=0x20000");

    char bad_asm_xml[512];
    snprintf(bad_asm_xml, sizeof(bad_asm_xml),
             "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
             "<assemblyIdentity type=\"win32\" name=\"H35TruncAsm\" version=\"1.0.0.0\" processorArchitecture=\"%s\"/>"
             "<file name=\"h35_trunc.dll\"/>"
             "</assembly>", arch);
    CHECK(write_manifest_pe(dll_bad, 0x20000u, bad_asm_xml, 1), "write truncated-section PE");

    FILE *f1 = _wfopen(man_ok, L"wb");
    if (f1) { fwrite(app_xml, 1, strlen(app_xml), f1); fclose(f1); }
    FILE *f2 = _wfopen(man_bad, L"wb");
    if (f2) { fwrite(bad_app_xml, 1, strlen(bad_app_xml), f2); fclose(f2); }

    ACTCTXW ctx = {0};
    ctx.cbSize = sizeof(ctx);
    ctx.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    ctx.lpSource = man_ok;
    ctx.lpAssemblyDirectory = dir;
    HANDLE hAct = CreateActCtxW(&ctx);
    CHECK(hAct != INVALID_HANDLE_VALUE, "CreateActCtxW resolves private DLL with e_lfanew=0x20000 err=%lu", (unsigned long)GetLastError());
    if (hAct != INVALID_HANDLE_VALUE) {
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(hAct, &cookie), "ActivateActCtx");
        ACTCTX_SECTION_KEYED_DATA kd = {0};
        kd.cbSize = sizeof(kd);
        BOOL found = FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"h35_redir_target.dll", &kd);
        CHECK(found == TRUE, "FindActCtxSectionStringW found h35_redir_target.dll from e_lfanew=0x20000 DLL");
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hAct);
    }

    ACTCTXW ctx_bad = {0};
    ctx_bad.cbSize = sizeof(ctx_bad);
    ctx_bad.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    ctx_bad.lpSource = man_bad;
    ctx_bad.lpAssemblyDirectory = dir;
    HANDLE hBad = CreateActCtxW(&ctx_bad);
    CHECK(hBad == INVALID_HANDLE_VALUE, "CreateActCtxW rejects truncated-section PE resource");
    if (hBad != INVALID_HANDLE_VALUE) ReleaseActCtx(hBad);

    /* Cross-section span PE: start in Sec0, end in Sec1 at matching file offset across unbacked gap -> must reject */
    WCHAR dll_xsec[MAX_PATH], man_xsec[MAX_PATH];
    swprintf(dll_xsec, MAX_PATH, L"%s\\H35XSecAsm.dll", dir);
    swprintf(man_xsec, MAX_PATH, L"%s\\app_xsec.manifest", dir);
    char xsec_asm_xml[512], xsec_app_xml[512];
    snprintf(xsec_asm_xml, sizeof(xsec_asm_xml),
             "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
             "<assemblyIdentity type=\"win32\" name=\"H35XSecAsm\" version=\"1.0.0.0\" processorArchitecture=\"%s\"/>"
             "<file name=\"h35_xsec.dll\"/>"
             "</assembly>", arch);
    snprintf(xsec_app_xml, sizeof(xsec_app_xml),
             "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
             "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
             "<dependency><dependentAssembly>"
             "<assemblyIdentity type=\"win32\" name=\"H35XSecAsm\" version=\"1.0.0.0\" processorArchitecture=\"%s\"/>"
             "</dependentAssembly></dependency>"
             "</assembly>", arch);
    CHECK(write_cross_section_pe(dll_xsec, xsec_asm_xml), "write cross-section span PE");
    FILE *f3 = _wfopen(man_xsec, L"wb");
    if (f3) { fwrite(xsec_app_xml, 1, strlen(xsec_app_xml), f3); fclose(f3); }
    ACTCTXW ctx_xsec = {0};
    ctx_xsec.cbSize = sizeof(ctx_xsec);
    ctx_xsec.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    ctx_xsec.lpSource = man_xsec;
    ctx_xsec.lpAssemblyDirectory = dir;
    HANDLE hXSec = CreateActCtxW(&ctx_xsec);
    CHECK(hXSec == INVALID_HANDLE_VALUE, "CreateActCtxW rejects cross-section span PE resource");
    if (hXSec != INVALID_HANDLE_VALUE) ReleaseActCtx(hXSec);

    DeleteFileW(dll_xsec);
    DeleteFileW(man_xsec);
    DeleteFileW(dll_ok);
    DeleteFileW(dll_bad);
    DeleteFileW(man_ok);
    DeleteFileW(man_bad);
    RemoveDirectoryW(dir);
}

int main(void)
{
    test_msctf_cuas();
    test_msdrm_machine_certs();
    test_ntprint_spooler_backing();
    test_k32_dos_path_session();
    test_k32_nls_cal_ext();
    test_loadperf_str_conv();
    test_richedit_rtf();
    test_actctx_pe_manifest();

    if (g_fail) {
        fprintf(stderr, "TEST_H35_P2_SC10_U10_1440 FAILED (%d errors)\n", g_fail);
        return 1;
    }
    printf("TEST_H35_P2_SC10_U10_1440 OK\n");
    return 0;
}
