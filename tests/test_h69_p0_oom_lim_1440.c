/*
 * Focused dual-arch regression test for Bug Hunt 69:
 *   - H69-AV-01 (P0): OOM-guarded locked STL mutations across etw, crypt32, comm, xusb, mfsession,
 *     quartz, msxml, services, comctl32, gdiplus_text, gdi_ddi_local_ext, gdi_font_emf_ext,
 *     kernelbase_state_ext, uiautomation, user32_rim_inject_ext, webservices, qmgr, snmp_net_ext,
 *     wer, pdh, hnetcfg, cfgmgr32_ext, samlib, winscard, p2_launcher_ui_classes,
 *     p2_web_mshtml_classes, p3_zero_empty.
 *   - H69-LIM-01 (P2): non-spec cap removals (PifMgr >4096 handles, WER >260/1024/4096 strings,
 *     shlwapi IPropertyBag >4096 prop names, kernel32 GetDurationFormatEx >2048 format strings,
 *     wevtapi >512/65536 strings, actctx module_path, crypt_msg nested sigs).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. H69-LIM-01: shell32 PifMgr_OpenProperties > 4096 handles ---- */
static void test_pifmgr_unbounded(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hsh != NULL, "LoadLibraryA(shell32.dll)");
    if (!hsh) return;
    typedef HANDLE (WINAPI *fn_open_t)(LPCWSTR, LPCWSTR, UINT, UINT);
    typedef HANDLE (WINAPI *fn_close_t)(HANDLE, UINT);
    fn_open_t pOpen = (fn_open_t)(void *)GetProcAddress(hsh, "PifMgr_OpenProperties");
    fn_close_t pClose = (fn_close_t)(void *)GetProcAddress(hsh, "PifMgr_CloseProperties");
    CHECK(pOpen && pClose, "PifMgr_OpenProperties/CloseProperties resolved");
    if (!pOpen || !pClose) return;

    enum { N = 4120 };
    HANDLE *hs = (HANDLE *)calloc(N, sizeof(HANDLE));
    CHECK(hs != NULL, "calloc PifMgr handle array");
    if (!hs) return;

    int ok_cnt = 0;
    for (int i = 0; i < N; i++) {
        hs[i] = pOpen(L"h69_test.exe", NULL, 0, 0);
        if (hs[i]) ok_cnt++;
    }
    CHECK(ok_cnt == N, "PifMgr_OpenProperties opened %d/%d handles (>4096 cap removed)", ok_cnt, N);
    for (int i = 0; i < N; i++) {
        if (hs[i]) pClose(hs[i], 0);
    }
    free(hs);
}

/* ---- 2. H69-LIM-01 + H69-AV-01: wer.dll long strings + locked mutations ---- */
static void test_wer_oom_and_lim(void)
{
    HMODULE hwer = LoadLibraryA("wer.dll");
    CHECK(hwer != NULL, "LoadLibraryA(wer.dll)");
    if (!hwer) return;

    typedef HRESULT (WINAPI *fn_create_t)(PCWSTR, int, void *, HANDLE *);
    typedef HRESULT (WINAPI *fn_close_t)(HANDLE);
    typedef HRESULT (WINAPI *fn_add_file_t)(HANDLE, PCWSTR, int, DWORD);
    typedef HRESULT (WINAPI *fn_add_dump_t)(HANDLE, HANDLE, HANDLE, int, void *, void *, DWORD);
    typedef HRESULT (WINAPI *fn_sec_t)(HANDLE, PCWSTR, PCWSTR);
    typedef HRESULT (WINAPI *fn_add_txt_t)(HANDLE, PCWSTR, PCWSTR);
    typedef HRESULT (WINAPI *fn_get_txt_t)(HANDLE, PCWSTR, HANDLE *);
    typedef HRESULT (WINAPI *fn_set_dyn_t)(HANDLE, PCWSTR, PCWSTR, DWORD);
    typedef HRESULT (WINAPI *fn_get_dyn_t)(HANDLE, PCWSTR, PWSTR, DWORD *);
    typedef HRESULT (WINAPI *fn_free_str_t)(HANDLE);

    fn_create_t pCreate = (fn_create_t)(void *)GetProcAddress(hwer, "WerReportCreate");
    fn_close_t pClose = (fn_close_t)(void *)GetProcAddress(hwer, "WerReportCloseHandle");
    fn_add_file_t pAddFile = (fn_add_file_t)(void *)GetProcAddress(hwer, "WerReportAddFile");
    fn_add_dump_t pAddDump = (fn_add_dump_t)(void *)GetProcAddress(hwer, "WerReportAddDump");
    fn_sec_t pAddSec = (fn_sec_t)(void *)GetProcAddress(hwer, "WerpAddSecondaryParameter");
    fn_add_txt_t pAddTxt = (fn_add_txt_t)(void *)GetProcAddress(hwer, "WerpAddTextToReport");
    fn_get_txt_t pGetTxt = (fn_get_txt_t)(void *)GetProcAddress(hwer, "WerpGetTextFromReport");
    fn_set_dyn_t pSetDyn = (fn_set_dyn_t)(void *)GetProcAddress(hwer, "WerpSetDynamicParameter");
    fn_get_dyn_t pGetDyn = (fn_get_dyn_t)(void *)GetProcAddress(hwer, "WerpGetDynamicParameter");
    fn_free_str_t pFreeStr = (fn_free_str_t)(void *)GetProcAddress(hwer, "WerpFreeString");

    CHECK(pCreate && pClose && pAddFile && pAddDump && pAddSec && pAddTxt && pGetTxt && pSetDyn && pGetDyn,
          "wer.dll exports resolved");
    if (!pCreate || !pClose) return;

    HANDLE rep = NULL;
    HRESULT hr = pCreate(L"H69TestEvent", 2 /* WerReportApplicationCrash */, NULL, &rep);
    CHECK(hr == S_OK && rep != NULL, "WerReportCreate hr=0x%lx", (unsigned long)hr);
    if (!rep) return;

    if (pAddFile) {
        hr = pAddFile(rep, L"C:\\h69_test.log", 2 /* WerFileTypeOther */, 0);
        CHECK(hr == S_OK, "WerReportAddFile hr=0x%lx", (unsigned long)hr);
    }
    if (pAddDump) {
        hr = pAddDump(rep, GetCurrentProcess(), GetCurrentThread(), 1 /* MiniDump */, NULL, NULL, 0);
        CHECK(hr == S_OK, "WerReportAddDump hr=0x%lx", (unsigned long)hr);
    }

    WCHAR long_key[320];
    WCHAR long_val[4300];
    for (int i = 0; i < 310; i++) long_key[i] = (WCHAR)(L'A' + (i % 26));
    long_key[310] = 0;
    for (int i = 0; i < 4250; i++) long_val[i] = (WCHAR)(L'a' + (i % 26));
    long_val[4250] = 0;

    if (pAddSec) {
        hr = pAddSec(rep, long_key, long_val);
        CHECK(hr == S_OK, "WerpAddSecondaryParameter (>260/>1024) hr=0x%lx", (unsigned long)hr);
    }
    if (pAddTxt && pGetTxt) {
        hr = pAddTxt(rep, long_key, long_val);
        CHECK(hr == S_OK, "WerpAddTextToReport (>260/>4096) hr=0x%lx", (unsigned long)hr);
        HANDLE hstr = NULL;
        hr = pGetTxt(rep, long_key, &hstr);
        CHECK(hr == S_OK && hstr != NULL, "WerpGetTextFromReport (>260 key) hr=0x%lx", (unsigned long)hr);
        if (hstr && pFreeStr) pFreeStr(hstr);
    }
    if (pSetDyn && pGetDyn) {
        hr = pSetDyn(rep, long_key, long_val, 0);
        CHECK(hr == S_OK, "WerpSetDynamicParameter (>260/>1024) hr=0x%lx", (unsigned long)hr);
        DWORD cch = 4300;
        WCHAR out[4300];
        out[0] = 0;
        hr = pGetDyn(rep, long_key, out, &cch);
        CHECK(hr == S_OK && cch == 4251 && wcscmp(out, long_val) == 0,
              "WerpGetDynamicParameter round-trip hr=0x%lx cch=%lu", (unsigned long)hr, (unsigned long)cch);
    }
    pClose(rep);

    /* Win11 MAX_PATH (259 WCHARs) spec parity on WerAddExcludedApplication */
    typedef HRESULT (WINAPI *fn_excl_t)(PCWSTR, BOOL);
    fn_excl_t pAddExcl = (fn_excl_t)(void *)GetProcAddress(hwer, "WerAddExcludedApplication");
    fn_excl_t pRemExcl = (fn_excl_t)(void *)GetProcAddress(hwer, "WerRemoveExcludedApplication");
    CHECK(pAddExcl && pRemExcl, "WerAdd/RemoveExcludedApplication resolved");
    if (pAddExcl && pRemExcl) {
        WCHAR p259[260];
        for (int i = 0; i < 251; i++) p259[i] = L'a';
        memcpy(p259 + 251, L"\\h69.exe", 9 * sizeof(WCHAR));
        CHECK(wcslen(p259) == 259, "p259 len == 259");
        CHECK(pAddExcl(p259, FALSE) == S_OK, "WerAddExcludedApplication(259 chars) == S_OK");
        CHECK(pRemExcl(p259, FALSE) == S_OK, "WerRemoveExcludedApplication(259 chars) == S_OK");

        WCHAR p260[261];
        for (int i = 0; i < 252; i++) p260[i] = L'a';
        memcpy(p260 + 252, L"\\h69.exe", 9 * sizeof(WCHAR));
        CHECK(wcslen(p260) == 260, "p260 len == 260");
        CHECK(pAddExcl(p260, FALSE) == E_INVALIDARG, "WerAddExcludedApplication(260 chars) == E_INVALIDARG");
    }
}

/* ---- 3. H69-LIM-01: shlwapi IPropertyBag >4096-char property name ---- */
typedef struct IPropBagVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, LPCWSTR, VARIANT *, void *);
    HRESULT (WINAPI *Write)(void *, LPCWSTR, VARIANT *);
} IPropBagVtbl_;
typedef struct IPropBag_ { IPropBagVtbl_ *lpVtbl; } IPropBag_;

static void test_shlwapi_propbag_long(void)
{
    HMODULE hshl = LoadLibraryA("shlwapi.dll");
    CHECK(hshl != NULL, "LoadLibraryA(shlwapi.dll)");
    if (!hshl) return;
    typedef HRESULT (WINAPI *fn_mkbag_t)(DWORD, REFIID, void **);
    fn_mkbag_t pMk = (fn_mkbag_t)(void *)GetProcAddress(hshl, "SHCreatePropertyBagOnMemory");
    CHECK(pMk != NULL, "SHCreatePropertyBagOnMemory resolved");
    if (!pMk) return;

    static const GUID iid_propbag = { 0x55272A00, 0x42CB, 0x11CE, { 0x81, 0x35, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51 } };
    IPropBag_ *bag = NULL;
    HRESULT hr = pMk(2 /* STGM_READWRITE */, &iid_propbag, (void **)&bag);
    CHECK(hr == S_OK && bag != NULL, "SHCreatePropertyBagOnMemory hr=0x%lx", (unsigned long)hr);
    if (!bag) return;

    WCHAR prop[4200];
    for (int i = 0; i < 4150; i++) prop[i] = (WCHAR)(L'P' + (i % 10));
    prop[4150] = 0;

    VARIANT v;
    VariantInit(&v);
    v.vt = VT_UI4;
    v.ulVal = 0x1440u;
    hr = bag->lpVtbl->Write(bag, prop, &v);
    CHECK(hr == S_OK, "IPropertyBag::Write (>4096 name) hr=0x%lx", (unsigned long)hr);

    VARIANT out;
    VariantInit(&out);
    out.vt = VT_UI4;
    hr = bag->lpVtbl->Read(bag, prop, &out, NULL);
    CHECK(hr == S_OK && out.vt == VT_UI4 && out.ulVal == 0x1440u,
          "IPropertyBag::Read (>4096 name) hr=0x%lx val=0x%lx", (unsigned long)hr, (unsigned long)out.ulVal);
    bag->lpVtbl->Release(bag);
}

/* ---- 4. H69-LIM-01: kernel32 GetDurationFormatEx >2048-char format string ---- */
static void test_kernel32_duration_long_fmt(void)
{
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    CHECK(hk32 != NULL, "kernel32.dll loaded");
    if (!hk32) return;
    typedef int (WINAPI *fn_dur_t)(LPCWSTR, DWORD, const SYSTEMTIME *, ULONGLONG, LPCWSTR, LPWSTR, int);
    fn_dur_t pDur = (fn_dur_t)(void *)GetProcAddress(hk32, "GetDurationFormatEx");
    CHECK(pDur != NULL, "GetDurationFormatEx resolved");
    if (!pDur) return;

    WCHAR fmt[2200];
    fmt[0] = L'\'';
    for (int i = 1; i <= 2100; i++) fmt[i] = L'x';
    fmt[2101] = L'\'';
    fmt[2102] = L's';
    fmt[2103] = 0;

    int need = pDur(L"en-US", 0, NULL, 50000000ULL /* 5s */, fmt, NULL, 0);
    CHECK(need == 2102, "GetDurationFormatEx (>2048 fmt) need=%d gle=%lu", need, (unsigned long)GetLastError());
    if (need > 0 && need < 2300) {
        WCHAR buf[2300];
        int got = pDur(L"en-US", 0, NULL, 50000000ULL, fmt, buf, 2300);
        CHECK(got == 2102 && buf[0] == L'x' && buf[2099] == L'x' && buf[2100] == L'5',
              "GetDurationFormatEx output got=%d", got);
    }
}

/* ---- 5. H69-AV-01: ETW EventAccessControl/Query/Remove ---- */
static void test_etw_acl(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!hadv) return;
    typedef ULONG (WINAPI *fn_ctl_t)(GUID *, ULONG, void *, ULONG, BOOLEAN);
    typedef ULONG (WINAPI *fn_qry_t)(GUID *, void *, ULONG *);
    typedef ULONG (WINAPI *fn_rem_t)(GUID *);
    fn_ctl_t pCtl = (fn_ctl_t)(void *)GetProcAddress(hadv, "EventAccessControl");
    fn_qry_t pQry = (fn_qry_t)(void *)GetProcAddress(hadv, "EventAccessQuery");
    fn_rem_t pRem = (fn_rem_t)(void *)GetProcAddress(hadv, "EventAccessRemove");
    CHECK(pCtl && pQry && pRem, "ETW EventAccess* exports resolved");
    if (!pCtl || !pQry || !pRem) return;

    GUID g = { 0x69696969, 0x1440, 0x4001, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &sid) && sid,
          "AllocateAndInitializeSid");
    if (!sid) return;

    CHECK(pCtl(&g, 2 /* AddDACL */, sid, 0x00120FFF, TRUE) == ERROR_SUCCESS, "EventAccessControl AddDACL");
    CHECK(pCtl(&g, 0 /* SetDACL */, sid, 0x00120FFF, TRUE) == ERROR_SUCCESS, "EventAccessControl SetDACL");
    CHECK(pCtl(&g, 1 /* SetSACL */, sid, 0x00120FFF, TRUE) == ERROR_SUCCESS, "EventAccessControl SetSACL");
    CHECK(pCtl(&g, 3 /* AddSACL */, sid, 0x00120FFF, FALSE) == ERROR_SUCCESS, "EventAccessControl AddSACL");
    ULONG need = 0;
    ULONG rc = pQry(&g, NULL, &need);
    CHECK(rc == ERROR_MORE_DATA && need > 0, "EventAccessQuery size=%lu rc=%lu", (unsigned long)need, (unsigned long)rc);
    CHECK(pRem(&g) == ERROR_SUCCESS, "EventAccessRemove");
    FreeSid(sid);
}

/* ---- 6. H69-AV-01: crypt32 collection store, comctl32 MRU, cfgmgr32 ranges, winscard, pdh, webservices ---- */
static void test_locked_containers_misc(void)
{
    /* crypt32 CertAddStoreToCollection */
    HMODULE hcr = LoadLibraryA("crypt32.dll");
    if (hcr) {
        typedef void *(WINAPI *fn_open_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *);
        typedef BOOL  (WINAPI *fn_add_t)(void *, void *, DWORD, DWORD);
        typedef void  (WINAPI *fn_rem_t)(void *, void *);
        typedef BOOL  (WINAPI *fn_cls_t)(void *, DWORD);
        fn_open_t pOpen = (fn_open_t)(void *)GetProcAddress(hcr, "CertOpenStore");
        fn_add_t  pAdd  = (fn_add_t)(void *)GetProcAddress(hcr, "CertAddStoreToCollection");
        fn_rem_t  pRem  = (fn_rem_t)(void *)GetProcAddress(hcr, "CertRemoveStoreFromCollection");
        fn_cls_t  pCls  = (fn_cls_t)(void *)GetProcAddress(hcr, "CertCloseStore");
        if (pOpen && pAdd && pRem && pCls) {
            void *coll = pOpen((const char *)(uintptr_t)11 /* CERT_STORE_PROV_COLLECTION */, 0, 0, 0, NULL);
            void *mem  = pOpen((const char *)(uintptr_t)2  /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
            CHECK(coll && mem, "CertOpenStore collection+memory");
            if (coll && mem) {
                CHECK(pAdd(coll, mem, 1, 0) != FALSE, "CertAddStoreToCollection");
                pRem(coll, mem);
            }
            if (mem) pCls(mem, 0);
            if (coll) pCls(coll, 0);
        }
    }

    /* comctl32 CreateMRUListW / AddMRUStringW */
    HMODULE hcc = LoadLibraryA("comctl32.dll");
    if (hcc) {
        typedef HANDLE (WINAPI *fn_mk_t)(const void *);
        typedef int    (WINAPI *fn_add_t)(HANDLE, LPCWSTR);
        typedef void   (WINAPI *fn_free_t)(HANDLE);
        fn_mk_t pMk = (fn_mk_t)(void *)GetProcAddress(hcc, "CreateMRUListW");
        fn_add_t pAdd = (fn_add_t)(void *)GetProcAddress(hcc, "AddMRUStringW");
        fn_free_t pFree = (fn_free_t)(void *)GetProcAddress(hcc, "FreeMRUList");
        if (pMk && pAdd && pFree) {
            struct { DWORD cbSize; UINT uMax; UINT fFlags; HKEY hKey; LPCWSTR lpszSubKey; void *lpfnCompare; } mi;
            memset(&mi, 0, sizeof(mi));
            mi.cbSize = sizeof(mi);
            mi.uMax = 2;
            mi.hKey = HKEY_CURRENT_USER;
            mi.lpszSubKey = L"Software\\TitaniaTest\\H69MRU";
            HANDLE hm = pMk(&mi);
            CHECK(hm != NULL, "CreateMRUListW");
            if (hm) {
                CHECK(pAdd(hm, L"first") >= 0, "AddMRUStringW 1");
                CHECK(pAdd(hm, L"second") >= 0, "AddMRUStringW 2");
                CHECK(pAdd(hm, L"third_evict") >= 0, "AddMRUStringW 3 (evict)");
                pFree(hm);
            }
        }
    }

    /* cfgmgr32 CM_Create_Range_List / CM_Add_Range / CM_Delete_Range */
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    if (hcm) {
        typedef DWORD (WINAPI *fn_cr_t)(ULONG_PTR *, ULONG);
        typedef DWORD (WINAPI *fn_ar_t)(ULONGLONG, ULONGLONG, ULONG_PTR, ULONG);
        typedef DWORD (WINAPI *fn_dr_t)(ULONGLONG, ULONGLONG, ULONG_PTR, ULONG);
        typedef DWORD (WINAPI *fn_fr_t)(ULONG_PTR, ULONG);
        fn_cr_t pCr = (fn_cr_t)(void *)GetProcAddress(hcm, "CM_Create_Range_List");
        fn_ar_t pAr = (fn_ar_t)(void *)GetProcAddress(hcm, "CM_Add_Range");
        fn_dr_t pDr = (fn_dr_t)(void *)GetProcAddress(hcm, "CM_Delete_Range");
        fn_fr_t pFr = (fn_fr_t)(void *)GetProcAddress(hcm, "CM_Free_Range_List");
        if (pCr && pAr && pDr && pFr) {
            ULONG_PTR rl = 0;
            CHECK(pCr(&rl, 0) == 0 && rl != 0, "CM_Create_Range_List");
            if (rl) {
                CHECK(pAr(0x1000, 0x2000, rl, 0) == 0, "CM_Add_Range");
                CHECK(pDr(0x1400, 0x1600, rl, 0) == 0, "CM_Delete_Range");
                CHECK(pFr(rl, 0) == 0, "CM_Free_Range_List");
            }
        }
    }

    /* winscard SCardIntroduceReaderW / SCardForgetReaderW */
    HMODULE hsc = LoadLibraryA("winscard.dll");
    if (hsc) {
        typedef LONG (WINAPI *fn_est_t)(DWORD, const void *, const void *, ULONG_PTR *);
        typedef LONG (WINAPI *fn_rel_t)(ULONG_PTR);
        typedef LONG (WINAPI *fn_int_t)(ULONG_PTR, LPCWSTR, LPCWSTR);
        typedef LONG (WINAPI *fn_fgt_t)(ULONG_PTR, LPCWSTR);
        fn_est_t pEst = (fn_est_t)(void *)GetProcAddress(hsc, "SCardEstablishContext");
        fn_rel_t pRel = (fn_rel_t)(void *)GetProcAddress(hsc, "SCardReleaseContext");
        fn_int_t pInt = (fn_int_t)(void *)GetProcAddress(hsc, "SCardIntroduceReaderW");
        fn_fgt_t pFgt = (fn_fgt_t)(void *)GetProcAddress(hsc, "SCardForgetReaderW");
        if (pEst && pRel && pInt && pFgt) {
            ULONG_PTR ctx = 0;
            CHECK(pEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx) == 0 && ctx != 0, "SCardEstablishContext");
            if (ctx) {
                CHECK(pInt(ctx, L"H69TestReader", L"H69TestDevice") == 0, "SCardIntroduceReaderW");
                CHECK(pFgt(ctx, L"H69TestReader") == 0, "SCardForgetReaderW");
                pRel(ctx);
            }
        }
    }

    /* pdh PdhPlaCreateW / PdhPlaAddItemW / PdhPlaDeleteW */
    HMODULE hpdh = LoadLibraryA("pdh.dll");
    if (hpdh) {
        typedef DWORD (WINAPI *fn_pc_t)(LPCWSTR, LPCWSTR, void *);
        typedef DWORD (WINAPI *fn_pa_t)(LPCWSTR, LPCWSTR, DWORD, void *);
        typedef DWORD (WINAPI *fn_pd_t)(LPCWSTR, LPCWSTR);
        fn_pc_t pPc = (fn_pc_t)(void *)GetProcAddress(hpdh, "PdhPlaCreateW");
        fn_pa_t pPa = (fn_pa_t)(void *)GetProcAddress(hpdh, "PdhPlaAddItemW");
        fn_pd_t pPd = (fn_pd_t)(void *)GetProcAddress(hpdh, "PdhPlaDeleteW");
        if (pPc && pPa && pPd) {
            CHECK(pPc(L"H69PlaTest", NULL, NULL) == 0, "PdhPlaCreateW");
            CHECK(pPa(L"H69PlaTest", NULL, 1, (void *)L"\\Processor(_Total)\\% Processor Time") == 0, "PdhPlaAddItemW");
            CHECK(pPd(L"H69PlaTest", NULL) == 0, "PdhPlaDeleteW");
        }
    }

    /* webservices WsCreateHeap / WsCreateXmlBuffer / WsFreeHeap */
    HMODULE hws = LoadLibraryA("webservices.dll");
    if (hws) {
        typedef HRESULT (WINAPI *fn_ch_t)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
        typedef HRESULT (WINAPI *fn_cb_t)(void *, const void *, ULONG, void **, void *);
        typedef void    (WINAPI *fn_fh_t)(void *);
        fn_ch_t pCh = (fn_ch_t)(void *)GetProcAddress(hws, "WsCreateHeap");
        fn_cb_t pCb = (fn_cb_t)(void *)GetProcAddress(hws, "WsCreateXmlBuffer");
        fn_fh_t pFh = (fn_fh_t)(void *)GetProcAddress(hws, "WsFreeHeap");
        if (pCh && pCb && pFh) {
            void *heap = NULL, *xbuf = NULL;
            CHECK(pCh(65536, 0, NULL, 0, &heap, NULL) == S_OK && heap != NULL, "WsCreateHeap");
            if (heap) {
                CHECK(pCb(heap, NULL, 0, &xbuf, NULL) == S_OK && xbuf != NULL, "WsCreateXmlBuffer");
                pFh(heap);
            }
        }
    }
}

/* ---- 7. H69-LIM-01: wevtapi >512 channel / >65536 bookmark XML ---- */
static void test_wevtapi_long(void)
{
    HMODULE hevt = LoadLibraryA("wevtapi.dll");
    CHECK(hevt != NULL, "LoadLibraryA(wevtapi.dll)");
    if (!hevt) return;
    typedef HANDLE (WINAPI *fn_bm_t)(LPCWSTR);
    typedef BOOL   (WINAPI *fn_cls_t)(HANDLE);
    fn_bm_t pBm = (fn_bm_t)(void *)GetProcAddress(hevt, "EvtCreateBookmark");
    fn_cls_t pCls = (fn_cls_t)(void *)GetProcAddress(hevt, "EvtClose");
    CHECK(pBm && pCls, "wevtapi EvtCreateBookmark/EvtClose resolved");
    if (!pBm || !pCls) return;

    const char *prefix = "<BookmarkList><Bookmark Channel='";
    const char *suffix = "' RecordId='1' IsCurrent='true'/></BookmarkList>";
    size_t pad_len = 66000;
    size_t total = strlen(prefix) + pad_len + strlen(suffix);
    WCHAR *xml = (WCHAR *)malloc((total + 1) * sizeof(WCHAR));
    CHECK(xml != NULL, "malloc >65536 bookmark XML");
    if (!xml) return;
    size_t pos = 0;
    for (size_t i = 0; prefix[i]; i++) xml[pos++] = (WCHAR)(unsigned char)prefix[i];
    for (size_t i = 0; i < pad_len; i++) xml[pos++] = L'C';
    for (size_t i = 0; suffix[i]; i++) xml[pos++] = (WCHAR)(unsigned char)suffix[i];
    xml[pos] = 0;

    HANDLE bm = pBm(xml);
    CHECK(bm != NULL, "EvtCreateBookmark (>65536 XML) gle=%lu", (unsigned long)GetLastError());
    if (bm) pCls(bm);
    free(xml);
}

/* ---- 8. Review fixes: BaseDllReadWriteIniFile >8192 multi-SZ, clusapi, kernelbase state ---- */
static void test_review_fixes(void)
{
    /* BaseDllReadWriteIniFile Unicode & ANSI >8192-char multi-SZ sections */
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    if (hk32) {
        typedef LONG (WINAPI *fn_ini_t)(BOOLEAN, BOOLEAN, BOOLEAN, const void *, const void *, const void *, void *, ULONG *);
        fn_ini_t pIni = (fn_ini_t)(void *)GetProcAddress(hk32, "BaseDllReadWriteIniFile");
        CHECK(pIni != NULL, "BaseDllReadWriteIniFile resolved");
        if (pIni) {
            WCHAR tmp_dir[MAX_PATH], ini_w[MAX_PATH];
            char ini_a[MAX_PATH];
            DWORD td = GetTempPathW(MAX_PATH, tmp_dir);
            CHECK(td > 0 && td < MAX_PATH - 32, "GetTempPathW");
            if (td > 0 && td < MAX_PATH - 32) {
                wsprintfW(ini_w, L"%sh69_ini_%lu.ini", tmp_dir, (unsigned long)GetCurrentProcessId());
                WideCharToMultiByte(CP_ACP, 0, ini_w, -1, ini_a, MAX_PATH, NULL, NULL);

                /* Unicode multi-SZ > 8192 WCHARs: 500 entries of "kNNN=123456789012345\0" (~10500 WCHARs) */
                const int N = 500;
                WCHAR *msz_w = (WCHAR *)calloc(16384, sizeof(WCHAR));
                CHECK(msz_w != NULL, "calloc msz_w");
                if (msz_w) {
                    size_t pos = 0;
                    for (int i = 0; i < N; i++) {
                        int w = wsprintfW(msz_w + pos, L"u%04d=0123456789abcdef", i);
                        pos += (size_t)w + 1;
                    }
                    msz_w[pos++] = 0;
                    CHECK(pos > 9000, "Unicode multi-SZ > 8192 WCHARs (%zu)", pos);
                    LONG st = pIni(TRUE, TRUE, TRUE, ini_w, L"SecU", NULL, msz_w, NULL);
                    CHECK(st == 0, "BaseDllReadWriteIniFile(Unicode, >8192) st=0x%lx", (unsigned long)st);
                    WCHAR got[64];
                    DWORD gl = GetPrivateProfileStringW(L"SecU", L"u0499", L"", got, 64, ini_w);
                    CHECK(gl == 16 && wcscmp(got, L"0123456789abcdef") == 0,
                          "Unicode >8192 last entry u0499 preserved (len=%lu)", (unsigned long)gl);
                    free(msz_w);
                }

                /* ANSI multi-SZ > 8192 bytes */
                char *msz_a = (char *)calloc(16384, 1);
                CHECK(msz_a != NULL, "calloc msz_a");
                if (msz_a) {
                    size_t pos = 0;
                    for (int i = 0; i < N; i++) {
                        int w = sprintf(msz_a + pos, "a%04d=fedcba9876543210", i);
                        pos += (size_t)w + 1;
                    }
                    msz_a[pos++] = 0;
                    CHECK(pos > 9000, "ANSI multi-SZ > 8192 bytes (%zu)", pos);
                    LONG st = pIni(FALSE, TRUE, TRUE, ini_a, "SecA", NULL, msz_a, NULL);
                    CHECK(st == 0, "BaseDllReadWriteIniFile(ANSI, >8192) st=0x%lx", (unsigned long)st);
                    WCHAR got[64];
                    DWORD gl = GetPrivateProfileStringW(L"SecA", L"a0499", L"", got, 64, ini_w);
                    CHECK(gl == 16 && wcscmp(got, L"fedcba9876543210") == 0,
                          "ANSI >8192 last entry a0499 preserved (len=%lu)", (unsigned long)gl);
                    free(msz_a);
                }
                DeleteFileW(ini_w);
            }
        }
    }

    /* clusapi: ClusNotifyPort std::list create/poll/close */
    HMODULE hcl = LoadLibraryA("clusapi.dll");
    if (hcl) {
        typedef HANDLE (WINAPI *fn_np_t)(HANDLE, HANDLE, DWORD, uintptr_t);
        typedef DWORD  (WINAPI *fn_gn_t)(HANDLE, uintptr_t *, DWORD *, WCHAR *, DWORD *, DWORD);
        typedef BOOL   (WINAPI *fn_cls_t)(HANDLE);
        fn_np_t  pNp  = (fn_np_t)(void *)GetProcAddress(hcl, "CreateClusterNotifyPort");
        fn_gn_t  pGn  = (fn_gn_t)(void *)GetProcAddress(hcl, "GetClusterNotify");
        fn_cls_t pCNp = (fn_cls_t)(void *)GetProcAddress(hcl, "CloseClusterNotifyPort");
        if (pNp && pGn && pCNp) {
            HANDLE np = pNp(INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE, 0, 0);
            CHECK(np != NULL, "CreateClusterNotifyPort(INVALID, INVALID)");
            if (np) {
                uintptr_t key = 0;
                DWORD flt = 0, cch = 32;
                WCHAR nb[32];
                CHECK(pGn(np, &key, &flt, nb, &cch, 0) == WAIT_TIMEOUT, "GetClusterNotify empty -> WAIT_TIMEOUT");
                CHECK(pCNp(np) != FALSE, "CloseClusterNotifyPort");
            }
        }
    }

    /* kernelbase: CreateStateChangeNotification / CloseStateChangeNotification */
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    if (hkb) {
        typedef HANDLE (WINAPI *fn_os_t)(HANDLE, LPCWSTR);
        typedef BOOL   (WINAPI *fn_cs_t)(HANDLE);
        typedef HANDLE (WINAPI *fn_cn_t)(HANDLE);
        typedef BOOL   (WINAPI *fn_cln_t)(HANDLE);
        fn_os_t  pOs  = (fn_os_t)(void *)GetProcAddress(hkb, "OpenStateExplicit");
        fn_cs_t  pCs  = (fn_cs_t)(void *)GetProcAddress(hkb, "CloseState");
        fn_cn_t  pCn  = (fn_cn_t)(void *)GetProcAddress(hkb, "CreateStateChangeNotification");
        fn_cln_t pCln = (fn_cln_t)(void *)GetProcAddress(hkb, "CloseStateChangeNotification");
        if (pOs && pCs && pCn && pCln) {
            HANDLE st = pOs(NULL, L"Titania.H69StateTest_1440");
            CHECK(st != NULL, "OpenStateExplicit");
            if (st) {
                HANDLE n1 = pCn(st);
                HANDLE n2 = pCn(st);
                CHECK(n1 != NULL && n2 != NULL, "CreateStateChangeNotification x2");
                if (n1) CHECK(pCln(n1) != FALSE, "CloseStateChangeNotification 1");
                if (n2) CHECK(pCln(n2) != FALSE, "CloseStateChangeNotification 2");
                HANDLE n3 = pCn(st);
                CHECK(n3 != NULL, "CreateStateChangeNotification reuse slot");
                if (n3) pCln(n3);
                pCs(st);
            }
        }
    }
}

int main(void)
{
    test_pifmgr_unbounded();
    test_wer_oom_and_lim();
    test_shlwapi_propbag_long();
    test_kernel32_duration_long_fmt();
    test_etw_acl();
    test_locked_containers_misc();
    test_wevtapi_long();
    test_review_fixes();

    if (g_fails == 0) {
        puts("TEST_H69_P0_OOM_LIM_1440 OK");
        return 0;
    }
    fprintf(stderr, "TEST_H69_P0_OOM_LIM_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
