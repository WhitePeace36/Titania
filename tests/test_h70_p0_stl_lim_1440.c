/*
 * Regression test for Bug Hunt 70 Domain-2 fixes:
 *   - H70-AV-01: Guarded locked STL container/map-operator[]/allocating-helper mutations
 *   - H70-LIM-01: Removal of non-spec artificial string-length & buffer/loop caps
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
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

/* ---- 1. ntdll!WinSqm* (ntdll_rtl_ext.cpp: g_sqm.sessions) ---- */
static void test_winsqm(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    CHECK(hNt != NULL, "GetModuleHandleA(ntdll)");
    if (!hNt) return;
    typedef HANDLE (WINAPI *start_t)(const void *, DWORD, DWORD);
    typedef LONG   (WINAPI *end_t)(HANDLE);
    typedef void   (WINAPI *set_t)(HANDLE, DWORD, DWORD);
    start_t pStart = (start_t)GetProcAddress(hNt, "WinSqmStartSession");
    end_t   pEnd   = (end_t)GetProcAddress(hNt, "WinSqmEndSession");
    set_t   pSet   = (set_t)GetProcAddress(hNt, "WinSqmSetDWORD");
    set_t   pInc   = (set_t)GetProcAddress(hNt, "WinSqmIncrementDWORD");
    set_t   pMax   = (set_t)GetProcAddress(hNt, "WinSqmSetIfMaxDWORD");
    CHECK(pStart && pEnd && pSet && pInc && pMax, "WinSqm exports present");
    if (!pStart || !pEnd || !pSet || !pInc || !pMax) return;

    HANDLE s = pStart(NULL, 1, 0);
    CHECK(s != NULL && s != INVALID_HANDLE_VALUE, "WinSqmStartSession valid handle");
    pSet(s, 100, 42);
    pInc(s, 100, 8);
    pInc(s, 101, 5);
    pMax(s, 100, 99);
    pMax(s, 102, 77);
    LONG st = pEnd(s);
    CHECK(st == 0, "WinSqmEndSession status=0x%08lx", (unsigned long)st);
}

/* ---- 2. odbc32 (odbc32.cpp: SQLGetConnectAttrW/A, SQLGetStmtAttrW, SQLSetDescField) ---- */
static void test_odbc32(void)
{
    HMODULE hOdbc = LoadLibraryA("odbc32.dll");
    CHECK(hOdbc != NULL, "LoadLibraryA(odbc32.dll)");
    if (!hOdbc) return;

    typedef short (WINAPI *alloc_t)(short, void *, void **);
    typedef short (WINAPI *free_t)(short, void *);
    typedef short (WINAPI *setenv_t)(void *, int, void *, int);
    typedef short (WINAPI *getca_w_t)(void *, int, void *, int, int *);
    typedef short (WINAPI *getca_a_t)(void *, int, void *, int, int *);
    typedef short (WINAPI *getsa_w_t)(void *, int, void *, int, int *);
    typedef short (WINAPI *setdf_a_t)(void *, short, short, void *, int);
    typedef short (WINAPI *getdf_w_t)(void *, short, short, void *, int, int *);

    alloc_t   pAlloc  = (alloc_t)GetProcAddress(hOdbc, "SQLAllocHandle");
    free_t    pFree   = (free_t)GetProcAddress(hOdbc, "SQLFreeHandle");
    setenv_t  pSetEnv = (setenv_t)GetProcAddress(hOdbc, "SQLSetEnvAttr");
    getca_w_t pGetCAW = (getca_w_t)GetProcAddress(hOdbc, "SQLGetConnectAttrW");
    getca_a_t pGetCAA = (getca_a_t)GetProcAddress(hOdbc, "SQLGetConnectAttr");
    getsa_w_t pGetSAW = (getsa_w_t)GetProcAddress(hOdbc, "SQLGetStmtAttrW");
    setdf_a_t pSetDFA = (setdf_a_t)GetProcAddress(hOdbc, "SQLSetDescField");
    getdf_w_t pGetDFW = (getdf_w_t)GetProcAddress(hOdbc, "SQLGetDescFieldW");
    CHECK(pAlloc && pFree && pSetEnv && pGetCAW && pGetCAA && pGetSAW && pSetDFA && pGetDFW, "odbc32 exports");
    if (!pAlloc || !pFree || !pSetEnv || !pGetCAW || !pGetCAA || !pGetSAW || !pSetDFA || !pGetDFW) {
        FreeLibrary(hOdbc);
        return;
    }

    void *env = NULL, *dbc = NULL, *stmt = NULL, *desc = NULL;
    CHECK(pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &env) == 0 && env != NULL, "SQLAllocHandle ENV");
    if (env) CHECK(pSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr ODBC3");
    CHECK(pAlloc(2 /* SQL_HANDLE_DBC */, env, &dbc) == 0 && dbc != NULL, "SQLAllocHandle DBC");
    if (dbc) {
        /* Read unset string & int connect attrs (must not spuriously insert or fail) */
        WCHAR wbuf[64] = { 0 };
        char abuf[64] = { 0 };
        int slen = -1;
        short rc = pGetCAW(dbc, 109 /* SQL_ATTR_CURRENT_CATALOG */, wbuf, sizeof(wbuf), &slen);
        CHECK(rc == 0, "SQLGetConnectAttrW(CURRENT_CATALOG) rc=%d", (int)rc);
        slen = -1;
        rc = pGetCAA(dbc, 109 /* SQL_ATTR_CURRENT_CATALOG */, abuf, sizeof(abuf), &slen);
        CHECK(rc == 0, "SQLGetConnectAttrA(CURRENT_CATALOG) rc=%d", (int)rc);

        DWORD uval = 0xDEADBEEFu;
        rc = pGetCAW(dbc, 103 /* SQL_ATTR_LOGIN_TIMEOUT */, &uval, sizeof(uval), &slen);
        CHECK(rc == 0, "SQLGetConnectAttrW(LOGIN_TIMEOUT) rc=%d", (int)rc);

        /* Statement attr read without spurious insert */
        rc = pAlloc(3 /* SQL_HANDLE_STMT */, dbc, &stmt);
        if (rc == 0 && stmt) {
            DWORD sval = 0xCAFEBABEu;
            rc = pGetSAW(stmt, 0 /* SQL_ATTR_QUERY_TIMEOUT */, &sval, sizeof(sval), &slen);
            CHECK(rc == 0, "SQLGetStmtAttrW(QUERY_TIMEOUT) rc=%d", (int)rc);
            pFree(3, stmt);
        }

        /* Explicit descriptor SQLSetDescFieldA(SQL_DESC_NAME) */
        rc = pAlloc(4 /* SQL_HANDLE_DESC */, dbc, &desc);
        if (rc == 0 && desc) {
            rc = pSetDFA(desc, 1, 1011 /* SQL_DESC_NAME */, (void *)"ColAlpha", -3 /* SQL_NTS */);
            CHECK(rc == 0, "SQLSetDescFieldA(SQL_DESC_NAME) rc=%d", (int)rc);
            WCHAR out_name[32] = { 0 };
            int out_len = 0;
            rc = pGetDFW(desc, 1, 1011, out_name, sizeof(out_name), &out_len);
            CHECK(rc == 0 && wcscmp(out_name, L"ColAlpha") == 0, "SQLGetDescFieldW name roundtrip rc=%d", (int)rc);
            pFree(4, desc);
        }
        pFree(2, dbc);
    }
    if (env) pFree(1, env);
    FreeLibrary(hOdbc);
}

/* ---- 3. kernel32!AddConsoleAliasW / GetConsoleAliasW (kernel32_p3_ext.cpp: g_con_aliases) ---- */
static void test_console_alias(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *add_t)(LPCWSTR, LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *get_t)(LPWSTR, LPWSTR, DWORD, LPWSTR);
    add_t pAdd = (add_t)GetProcAddress(hK32, "AddConsoleAliasW");
    get_t pGet = (get_t)GetProcAddress(hK32, "GetConsoleAliasW");
    CHECK(pAdd && pGet, "ConsoleAlias exports");
    if (!pAdd || !pGet) return;

    WCHAR exe[] = L"h70test.exe";
    WCHAR src[] = L"ll";
    WCHAR dst[] = L"dir /w";
    CHECK(pAdd(src, dst, exe) != FALSE, "AddConsoleAliasW insert");
    WCHAR out[64] = { 0 };
    DWORD n = pGet(src, out, sizeof(out), exe);
    CHECK(n > 0 && wcscmp(out, dst) == 0, "GetConsoleAliasW roundtrip n=%lu", (unsigned long)n);
    CHECK(pAdd(src, NULL, exe) != FALSE, "AddConsoleAliasW delete");
}

/* ---- 4. comctl32!MakeDragList + user32!SetWindowPlacement ---- */
static void test_ui_maps(void)
{
    HWND hLB = CreateWindowExW(0, L"LISTBOX", L"", WS_POPUP, 0, 0, 120, 120, NULL, NULL, NULL, NULL);
    CHECK(hLB != NULL, "CreateWindowExW(LISTBOX)");
    if (!hLB) return;

    HMODULE hCc = LoadLibraryA("comctl32.dll");
    if (hCc) {
        typedef BOOL (WINAPI *mdl_t)(HWND);
        mdl_t pMdl = (mdl_t)GetProcAddress(hCc, "MakeDragList");
        if (pMdl) CHECK(pMdl(hLB) != FALSE, "MakeDragList(hLB)");
        FreeLibrary(hCc);
    }

    WINDOWPLACEMENT wp;
    memset(&wp, 0, sizeof(wp));
    wp.length = sizeof(wp);
    wp.flags = WPF_SETMINPOSITION;
    wp.showCmd = SW_SHOWNORMAL;
    wp.ptMinPosition.x = 12;
    wp.ptMinPosition.y = 34;
    wp.rcNormalPosition.left = 10;
    wp.rcNormalPosition.top = 20;
    wp.rcNormalPosition.right = 210;
    wp.rcNormalPosition.bottom = 180;
    CHECK(SetWindowPlacement(hLB, &wp) != FALSE, "SetWindowPlacement");

    WINDOWPLACEMENT wp2;
    memset(&wp2, 0, sizeof(wp2));
    wp2.length = sizeof(wp2);
    CHECK(GetWindowPlacement(hLB, &wp2) != FALSE, "GetWindowPlacement");
    CHECK(wp2.ptMinPosition.x == 12 && wp2.ptMinPosition.y == 34, "GetWindowPlacement min_pos roundtrip");
    DestroyWindow(hLB);
}

/* ---- 5. pipe.cpp: SetNamedPipeAttribute / GetNamedPipeAttribute ---- */
static void test_pipe_attrs(void)
{
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *set_t)(HANDLE, DWORD, const char *, void *, SIZE_T);
    typedef BOOL (WINAPI *get_t)(HANDLE, DWORD, const char *, void *, SIZE_T *);
    set_t pSet = (set_t)GetProcAddress(hK32, "SetNamedPipeAttribute");
    get_t pGet = (get_t)GetProcAddress(hK32, "GetNamedPipeAttribute");
    if (!pSet || !pGet) return;

    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\tt_h70_stl_attr_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (hp == INVALID_HANDLE_VALUE) return;

    const char val[] = "h70_attr_payload";
    CHECK(pSet(hp, 0 /* PipeAttribute */, "H70Key", (void *)val, sizeof(val)) != FALSE, "SetNamedPipeAttribute");
    char out[64] = { 0 };
    SIZE_T out_sz = sizeof(out);
    CHECK(pGet(hp, 0, "H70Key", out, &out_sz) != FALSE, "GetNamedPipeAttribute");
    CHECK(out_sz == sizeof(val) && memcmp(out, val, sizeof(val)) == 0, "PipeAttribute roundtrip");
    CloseHandle(hp);
}

/* ---- 6. winscard!SCardEstablishContext + gdi32!StartFormPage / GdiDciInitialize ---- */
static void test_scard_and_gdi(void)
{
    HMODULE hSc = LoadLibraryA("winscard.dll");
    if (hSc) {
        typedef LONG (WINAPI *est_t)(DWORD, const void *, const void *, ULONG_PTR *);
        typedef LONG (WINAPI *rel_t)(ULONG_PTR);
        est_t pEst = (est_t)GetProcAddress(hSc, "SCardEstablishContext");
        rel_t pRel = (rel_t)GetProcAddress(hSc, "SCardReleaseContext");
        if (pEst && pRel) {
            ULONG_PTR ctx = 0;
            LONG rc = pEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx);
            CHECK(rc == 0 && ctx != 0, "SCardEstablishContext rc=0x%08lx", (unsigned long)rc);
            if (ctx) CHECK(pRel(ctx) == 0, "SCardReleaseContext");
        }
        FreeLibrary(hSc);
    }

    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    if (hGdi) {
        HDC hdc = CreateCompatibleDC(NULL);
        CHECK(hdc != NULL, "CreateCompatibleDC");
        if (hdc) {
            typedef BOOL (WINAPI *dci_t)(HDC);
            typedef int  (WINAPI *fp_t)(HDC);
            dci_t pDci = (dci_t)GetProcAddress(hGdi, "GdiDciInitialize");
            fp_t  pSfp = (fp_t)GetProcAddress(hGdi, "StartFormPage");
            fp_t  pEfp = (fp_t)GetProcAddress(hGdi, "EndFormPage");
            if (pDci) CHECK(pDci(hdc) != FALSE, "GdiDciInitialize");
            if (pSfp && pEfp) {
                CHECK(pSfp(hdc) > 0, "StartFormPage");
                CHECK(pEfp(hdc) > 0, "EndFormPage");
            }
            DeleteDC(hdc);
        }
    }
}

/* ---- 7. netapi32_ext.cpp: Netp*Config* (AV-01 + LIM-01 >256-char keyword) & NetpwNameValidate (>4096-char) ---- */
static void test_netapi32(void)
{
    HMODULE hNet = LoadLibraryA("netapi32.dll");
    CHECK(hNet != NULL, "LoadLibraryA(netapi32.dll)");
    if (!hNet) return;

    typedef DWORD (WINAPI *open_t)(LPVOID *, LPCWSTR, LPCWSTR, BOOL);
    typedef DWORD (WINAPI *close_t)(LPVOID);
    typedef DWORD (WINAPI *setdw_t)(LPVOID, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *getdw_t)(LPVOID, LPCWSTR, DWORD, LPDWORD);
    typedef DWORD (WINAPI *nv_t)(LPCWSTR, DWORD, DWORD);

    open_t  pOpen  = (open_t)GetProcAddress(hNet, "NetpOpenConfigData");
    close_t pClose = (close_t)GetProcAddress(hNet, "NetpCloseConfigData");
    setdw_t pSetDw = (setdw_t)GetProcAddress(hNet, "NetpSetConfigDword");
    getdw_t pGetDw = (getdw_t)GetProcAddress(hNet, "NetpGetConfigDword");
    nv_t    pVal   = (nv_t)GetProcAddress(hNet, "NetpwNameValidate");

    if (pOpen && pClose && pSetDw && pGetDw) {
        LPVOID hcfg = NULL;
        DWORD r = pOpen(&hcfg, NULL, L"LanmanWorkstation", FALSE);
        CHECK(r == 0 && hcfg != NULL, "NetpOpenConfigData r=%lu", (unsigned long)r);
        if (hcfg) {
            /* >256-char keyword: previously rejected/truncated by 256 cap in NetpSetConfigDword */
            WCHAR long_kw[400];
            for (int i = 0; i < 380; i++) long_kw[i] = (WCHAR)('A' + (i % 26));
            long_kw[380] = 0;
            r = pSetDw(hcfg, long_kw, 12345u);
            CHECK(r == 0, "NetpSetConfigDword(380-char kw) r=%lu", (unsigned long)r);
            DWORD got = 0;
            r = pGetDw(hcfg, long_kw, 0u, &got);
            CHECK(r == 0 && got == 12345u, "NetpGetConfigDword(380-char kw) r=%lu got=%lu",
                  (unsigned long)r, (unsigned long)got);
            pClose(hcfg);
        }
    }

    if (pVal) {
        /* >4096-char name: previously read_guest_wstr(..., 4096) returned ERROR_NOACCESS (998)
         * instead of validating and returning ERROR_INVALID_NAME (123). */
        size_t len = 5000;
        WCHAR *big = (WCHAR *)malloc((len + 1) * sizeof(WCHAR));
        CHECK(big != NULL, "malloc big netname");
        if (big) {
            for (size_t i = 0; i < len; i++) big[i] = L'a';
            big[len] = 0;
            DWORD r = pVal(big, 1 /* NAMETYPE_USER */, 0);
            CHECK(r != ERROR_NOACCESS, "NetpwNameValidate(5000 chars) must not fail with ERROR_NOACCESS (r=%lu)",
                  (unsigned long)r);
            free(big);
        }
    }
    FreeLibrary(hNet);
}

/* ---- 8. H70-LIM-01: snmp_net_ext (mgmtapi!SnmpMgrOpen >512-char), shlwapi (>32768-char), gdi_ext (>32768-char) ---- */
static void test_lim_unbounded_strings(void)
{
    /* mgmtapi!SnmpMgrOpen: previously capped agent & community at 512 chars */
    HMODULE hMgmt = LoadLibraryA("mgmtapi.dll");
    if (hMgmt) {
        typedef HANDLE (WINAPI *open_t)(const char *, const char *, INT, INT);
        typedef BOOL   (WINAPI *close_t)(HANDLE);
        open_t  pOpen  = (open_t)GetProcAddress(hMgmt, "SnmpMgrOpen");
        close_t pClose = (close_t)GetProcAddress(hMgmt, "SnmpMgrClose");
        if (pOpen && pClose) {
            char long_comm[700];
            memset(long_comm, 'c', 650);
            long_comm[650] = 0;
            HANDLE hs = pOpen("127.0.0.1", long_comm, 1000, 1);
            CHECK(hs != NULL, "SnmpMgrOpen(650-char community) must succeed (le=%lu)", (unsigned long)GetLastError());
            if (hs) CHECK(pClose(hs) != FALSE, "SnmpMgrClose");
        }
        FreeLibrary(hMgmt);
    }

    /* shlwapi!AssocQueryStringW + AssocIsDangerous + SHRegOpenUSKeyW with >35000-char strings */
    HMODULE hShl = LoadLibraryA("shlwapi.dll");
    if (hShl) {
        typedef HRESULT (WINAPI *aqs_t)(DWORD, DWORD, LPCWSTR, LPCWSTR, LPWSTR, DWORD *);
        typedef BOOL    (WINAPI *aid_t)(LPCWSTR);
        typedef LONG    (WINAPI *sro_t)(LPCWSTR, DWORD, HANDLE, HANDLE *, BOOL);
        aqs_t pAqs = (aqs_t)GetProcAddress(hShl, "AssocQueryStringW");
        aid_t pAid = (aid_t)GetProcAddress(hShl, "AssocIsDangerous");
        sro_t pSro = (sro_t)GetProcAddress(hShl, "SHRegOpenUSKeyW");

        size_t big_len = 36000;
        WCHAR *bigw = (WCHAR *)malloc((big_len + 1) * sizeof(WCHAR));
        CHECK(bigw != NULL, "malloc 36000 WCHAR");
        if (bigw) {
            bigw[0] = L'.';
            for (size_t i = 1; i < big_len; i++) bigw[i] = L'x';
            bigw[big_len] = 0;

            if (pAqs) {
                DWORD cch = 0;
                /* Previously returned E_INVALIDARG (0x80070057) from 32768 cap;
                 * unbounded reader proceeds to lookup and returns HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) or S_FALSE/E_FAIL, NOT E_INVALIDARG. */
                HRESULT hr = pAqs(0, 1 /* ASSOCSTR_COMMAND */, bigw, NULL, NULL, &cch);
                CHECK(hr != E_INVALIDARG, "AssocQueryStringW(36000-char ext) must not fail E_INVALIDARG (hr=0x%08lx)",
                      (unsigned long)hr);
            }
            if (pAid) {
                /* Should cleanly read and return FALSE without crashing */
                BOOL d = pAid(bigw);
                CHECK(d == FALSE, "AssocIsDangerous(36000-char .xxx) == FALSE");
            }
            if (pSro) {
                HANDLE hUs = NULL;
                /* Previously returned ERROR_INVALID_PARAMETER (87) from 32768 cap;
                 * unbounded reader returns ERROR_FILE_NOT_FOUND (2) or similar, NOT 87. */
                LONG lr = pSro(bigw + 1, KEY_READ, NULL, &hUs, FALSE);
                CHECK(lr != ERROR_INVALID_PARAMETER, "SHRegOpenUSKeyW(36000-char sub) must not fail ERROR_INVALID_PARAMETER (lr=%ld)", lr);
            }
            free(bigw);
        }
        FreeLibrary(hShl);
    }

    /* kernelbase!SaveStateRootFolderPath / BemCreateContractFrom (>32768-char) */
    HMODULE hKb = GetModuleHandleA("kernelbase.dll");
    if (hKb) {
        typedef HRESULT (WINAPI *bem_t)(const WCHAR *, const GUID *, const void *, void *, void **);
        bem_t pBem = (bem_t)GetProcAddress(hKb, "BemCreateContractFrom");
        if (pBem) {
            size_t big_len = 36000;
            WCHAR *bigw = (WCHAR *)malloc((big_len + 1) * sizeof(WCHAR));
            if (bigw) {
                for (size_t i = 0; i < big_len; i++) bigw[i] = L'a';
                bigw[big_len] = 0;
                GUID g = { 0x12345678u, 0x1234u, 0x5678u, { 1,2,3,4,5,6,7,8 } };
                DWORD desc = 1;
                void *ctr = NULL;
                HRESULT hr = pBem(bigw, &g, &desc, NULL, &ctr);
                CHECK(hr == S_OK && ctr != NULL, "BemCreateContractFrom(36000-char path) hr=0x%08lx", (unsigned long)hr);
                free(bigw);
            }
        }
    }

    /* icu!GetDefaultICUGroupingLetters + CloseDefaultICUGroupingLetters */
    HMODULE hIcu = LoadLibraryA("icu.dll");
    if (hIcu) {
        typedef HANDLE (WINAPI *g_open_t)(const WCHAR *);
        typedef BOOL   (WINAPI *g_close_t)(HANDLE);
        g_open_t  pOpen  = (g_open_t)GetProcAddress(hIcu, "GetDefaultICUGroupingLetters");
        g_close_t pClose = (g_close_t)GetProcAddress(hIcu, "CloseDefaultICUGroupingLetters");
        if (pOpen && pClose) {
            HANDLE hg = pOpen(L"en-US");
            CHECK(hg != NULL, "GetDefaultICUGroupingLetters");
            if (hg) CHECK(pClose(hg) != FALSE, "CloseDefaultICUGroupingLetters");
        }
        FreeLibrary(hIcu);
    }
}

int main(void)
{
    test_winsqm();
    test_odbc32();
    test_console_alias();
    test_ui_maps();
    test_pipe_attrs();
    test_scard_and_gdi();
    test_netapi32();
    test_lim_unbounded_strings();

    if (g_fail) {
        fprintf(stderr, "TEST_H70_P0_STL_LIM_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H70_P0_STL_LIM_1440 OK\n");
    return 0;
}
