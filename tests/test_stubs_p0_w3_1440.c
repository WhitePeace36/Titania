/*
 * test_stubs_p0_w3_1440.c — Whole-Codebase P0 Unimplemented Stubs Wave 3 regression test:
 *   1. odbc32:                 24+ statement & catalog APIs forward to loaded guest ODBC driver
 *   2. p2_web_script_classes:  FreeThreadedXMLHTTP60 real HTTP/HTTPS (GET/POST/headers/body/error)
 *                              + IActiveScript::AddTypeLib exposing enum constants to VBScript/JScript
 *   3. wmi:                    IWbemServices::CreateClassEnum, CreateClassEnumAsync, ExecNotificationQuery
 *   4. ieframe_webbrowser:     WebDocTearoff / WebWindowTearoff / WebLocationTearoff mshtml delegation
 *   5. user32_hooks:           WH_DEBUG hook firing before other hooks (pass-through + suppression)
 *   6. richedit:               EM_DISPLAYBAND rendering into memory DC + ITextServices::TxGetDropTarget
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <oaidl.h>
#include <activscp.h>
#include <wbemcli.h>
#include <exdisp.h>
#include <exdispid.h>
#include <ocidl.h>
#include <mshtml.h>
#include <richedit.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
#define RE_TC WINAPI
#else
#define RE_TC __thiscall
#endif

/* ==========================================================================
 * 1. Mock ODBC Driver exports (self-loaded via HKCU ODBC.INI DSN)
 * ========================================================================== */
typedef short SQLRETURN_T;
typedef short SQLSMALLINT_T;
typedef unsigned short SQLUSMALLINT_T;
typedef int SQLINTEGER_T;
typedef void *SQLHANDLE_T;
typedef void *SQLPOINTER_T;
typedef intptr_t SQLLEN_T;
typedef uintptr_t SQLULEN_T;
typedef unsigned char SQLCHAR_T;
typedef WCHAR SQLWCHAR_T;

#define SQL_SUCCESS_T 0
#define SQL_SUCCESS_WITH_INFO_T 1
#define SQL_ERROR_T (-1)
#define SQL_HANDLE_ENV_T 1
#define SQL_HANDLE_DBC_T 2
#define SQL_HANDLE_STMT_T 3
#define SQL_NTS_T (-3)

static int g_drv_env_id = 101;
static int g_drv_dbc_id = 202;
static int g_drv_stmt_id = 303;
static int g_drv_calls[32];
static char g_drv_last_table[64];
static WCHAR g_drv_last_col_w[64];

enum {
    DRV_FETCH_SCROLL = 0, DRV_EXT_FETCH, DRV_NUM_RES_COLS, DRV_NUM_PARAMS, DRV_DESC_PARAM,
    DRV_COL_ATTR_W, DRV_COL_ATTR_A, DRV_MORE_RESULTS, DRV_PARAM_DATA, DRV_PUT_DATA,
    DRV_SET_POS, DRV_BULK_OPS, DRV_GET_TYPE_INFO, DRV_TABLES_W, DRV_TABLES_A,
    DRV_COLUMNS_W, DRV_COL_PRIV_W, DRV_SPEC_COLS_W, DRV_STATS_W, DRV_PK_W,
    DRV_FK_W, DRV_PROCS_W, DRV_PROC_COLS_W, DRV_TBL_PRIV_W
};

__declspec(dllexport) SQLRETURN_T WINAPI SQLAllocHandle(SQLSMALLINT_T type, SQLHANDLE_T in, SQLHANDLE_T *out)
{
    (void)in;
    if (!out) return SQL_ERROR_T;
    if (type == SQL_HANDLE_ENV_T) *out = &g_drv_env_id;
    else if (type == SQL_HANDLE_DBC_T) *out = &g_drv_dbc_id;
    else if (type == SQL_HANDLE_STMT_T) *out = &g_drv_stmt_id;
    else return SQL_ERROR_T;
    return SQL_SUCCESS_T;
}
__declspec(dllexport) SQLRETURN_T WINAPI SQLFreeHandle(SQLSMALLINT_T type, SQLHANDLE_T h)
{ (void)type; (void)h; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLSetEnvAttr(SQLHANDLE_T h, SQLINTEGER_T a, SQLPOINTER_T v, SQLINTEGER_T l)
{ (void)h; (void)a; (void)v; (void)l; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLConnect(SQLHANDLE_T h, SQLCHAR_T *s1, SQLSMALLINT_T l1, SQLCHAR_T *s2, SQLSMALLINT_T l2, SQLCHAR_T *s3, SQLSMALLINT_T l3)
{ (void)h; (void)s1; (void)l1; (void)s2; (void)l2; (void)s3; (void)l3; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLDisconnect(SQLHANDLE_T h)
{ (void)h; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLGetInfo(SQLHANDLE_T h, SQLUSMALLINT_T it, SQLPOINTER_T val, SQLSMALLINT_T bl, SQLSMALLINT_T *sl)
{
    (void)h;
    if (it == 77 && val && bl >= 6) { memcpy(val, "03.80", 6); if (sl) *sl = 5; return SQL_SUCCESS_T; }
    if (sl) *sl = 0;
    return SQL_SUCCESS_T;
}
__declspec(dllexport) SQLRETURN_T WINAPI SQLFetchScroll(SQLHANDLE_T h, SQLSMALLINT_T ori, SQLLEN_T off)
{ (void)h; if (ori == 1 && off == 7) g_drv_calls[DRV_FETCH_SCROLL]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLExtendedFetch(SQLHANDLE_T h, SQLUSMALLINT_T ft, SQLLEN_T irow, SQLULEN_T *pcrow, SQLUSMALLINT_T *st)
{ (void)h; (void)ft; (void)irow; if (pcrow) *pcrow = 3; if (st) *st = 0; g_drv_calls[DRV_EXT_FETCH]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLNumResultCols(SQLHANDLE_T h, SQLSMALLINT_T *pccol)
{ (void)h; if (pccol) *pccol = 5; g_drv_calls[DRV_NUM_RES_COLS]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLNumParams(SQLHANDLE_T h, SQLSMALLINT_T *pcpar)
{ (void)h; if (pcpar) *pcpar = 2; g_drv_calls[DRV_NUM_PARAMS]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLDescribeParam(SQLHANDLE_T h, SQLUSMALLINT_T ip, SQLSMALLINT_T *dt, SQLULEN_T *sz, SQLSMALLINT_T *dd, SQLSMALLINT_T *nl)
{ (void)h; (void)ip; if (dt) *dt = 4; if (sz) *sz = 10; if (dd) *dd = 0; if (nl) *nl = 1; g_drv_calls[DRV_DESC_PARAM]++; return SQL_SUCCESS_T; }
/* Export only ANSI SQLColAttribute (not SQLColAttributeW) so SQLColAttributeW exercises W->A thunking + truncation length */
__declspec(dllexport) SQLRETURN_T WINAPI SQLColAttribute(SQLHANDLE_T h, SQLUSMALLINT_T col, SQLUSMALLINT_T fld, SQLPOINTER_T ca, SQLSMALLINT_T bl, SQLSMALLINT_T *sl, SQLLEN_T *na)
{
    (void)h; (void)col;
    g_drv_calls[DRV_COL_ATTR_A]++;
    if (fld == 1011 /* SQL_DESC_NAME */) {
        const char *name = "LongColAttrName";
        SQLSMALLINT_T n = (SQLSMALLINT_T)strlen(name);
        if (sl) *sl = n;
        if (ca && bl > 0) {
            SQLSMALLINT_T copy = (n < bl) ? n : (SQLSMALLINT_T)(bl - 1);
            memcpy(ca, name, (size_t)copy);
            ((char *)ca)[copy] = 0;
            return (n >= bl) ? SQL_SUCCESS_WITH_INFO_T : SQL_SUCCESS_T;
        }
        return SQL_SUCCESS_T;
    } else if (na) {
        *na = 43;
    }
    return SQL_SUCCESS_T;
}
__declspec(dllexport) SQLRETURN_T WINAPI SQLMoreResults(SQLHANDLE_T h)
{ (void)h; g_drv_calls[DRV_MORE_RESULTS]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLParamData(SQLHANDLE_T h, SQLPOINTER_T *v)
{ (void)h; if (v) *v = (void *)(uintptr_t)0x1234; g_drv_calls[DRV_PARAM_DATA]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLPutData(SQLHANDLE_T h, SQLPOINTER_T d, SQLLEN_T l)
{ (void)h; (void)d; (void)l; g_drv_calls[DRV_PUT_DATA]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLSetPos(SQLHANDLE_T h, SQLULEN_T r, SQLUSMALLINT_T op, SQLUSMALLINT_T lk)
{ (void)h; (void)r; (void)op; (void)lk; g_drv_calls[DRV_SET_POS]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLBulkOperations(SQLHANDLE_T h, SQLSMALLINT_T op)
{ (void)h; (void)op; g_drv_calls[DRV_BULK_OPS]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLGetTypeInfoW(SQLHANDLE_T h, SQLSMALLINT_T dt)
{ (void)h; (void)dt; g_drv_calls[DRV_GET_TYPE_INFO]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLTablesW(SQLHANDLE_T h, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *t, SQLSMALLINT_T tl, SQLWCHAR_T *tp, SQLSMALLINT_T tpl)
{
    (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)tp; (void)tpl;
    if (t) {
        size_t n = (tl == SQL_NTS_T) ? wcslen(t) : (size_t)tl;
        if (n >= 63) n = 63;
        memcpy(g_drv_last_col_w, t, n * sizeof(WCHAR));
        g_drv_last_col_w[n] = 0;
    }
    g_drv_calls[DRV_TABLES_W]++;
    return SQL_SUCCESS_T;
}
__declspec(dllexport) SQLRETURN_T WINAPI SQLTables(SQLHANDLE_T h, SQLCHAR_T *c, SQLSMALLINT_T cl, SQLCHAR_T *s, SQLSMALLINT_T sl, SQLCHAR_T *t, SQLSMALLINT_T tl, SQLCHAR_T *tp, SQLSMALLINT_T tpl)
{
    (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)tp; (void)tpl;
    if (t) {
        size_t n = (tl == SQL_NTS_T) ? strlen((const char *)t) : (size_t)tl;
        if (n >= 63) n = 63;
        memcpy(g_drv_last_table, t, n);
        g_drv_last_table[n] = 0;
    }
    g_drv_calls[DRV_TABLES_A]++;
    return SQL_SUCCESS_T;
}
__declspec(dllexport) SQLRETURN_T WINAPI SQLColumnsW(SQLHANDLE_T h, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *t, SQLSMALLINT_T tl, SQLWCHAR_T *col, SQLSMALLINT_T coll)
{ (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)t; (void)tl; (void)col; (void)coll; g_drv_calls[DRV_COLUMNS_W]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLColumnPrivilegesW(SQLHANDLE_T h, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *t, SQLSMALLINT_T tl, SQLWCHAR_T *col, SQLSMALLINT_T coll)
{ (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)t; (void)tl; (void)col; (void)coll; g_drv_calls[DRV_COL_PRIV_W]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLSpecialColumnsW(SQLHANDLE_T h, SQLUSMALLINT_T id, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *t, SQLSMALLINT_T tl, SQLUSMALLINT_T sc, SQLUSMALLINT_T nl)
{ (void)h; (void)id; (void)c; (void)cl; (void)s; (void)sl; (void)t; (void)tl; (void)sc; (void)nl; g_drv_calls[DRV_SPEC_COLS_W]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLStatisticsW(SQLHANDLE_T h, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *t, SQLSMALLINT_T tl, SQLUSMALLINT_T u, SQLUSMALLINT_T r)
{ (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)t; (void)tl; (void)u; (void)r; g_drv_calls[DRV_STATS_W]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLPrimaryKeysW(SQLHANDLE_T h, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *t, SQLSMALLINT_T tl)
{ (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)t; (void)tl; g_drv_calls[DRV_PK_W]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLForeignKeysW(SQLHANDLE_T h, SQLWCHAR_T *a, SQLSMALLINT_T al, SQLWCHAR_T *b, SQLSMALLINT_T bl, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *d, SQLSMALLINT_T dl, SQLWCHAR_T *e, SQLSMALLINT_T el, SQLWCHAR_T *f, SQLSMALLINT_T fl)
{ (void)h; (void)a; (void)al; (void)b; (void)bl; (void)c; (void)cl; (void)d; (void)dl; (void)e; (void)el; (void)f; (void)fl; g_drv_calls[DRV_FK_W]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLProceduresW(SQLHANDLE_T h, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *p, SQLSMALLINT_T pl)
{ (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)p; (void)pl; g_drv_calls[DRV_PROCS_W]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLProcedureColumnsW(SQLHANDLE_T h, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *p, SQLSMALLINT_T pl, SQLWCHAR_T *col, SQLSMALLINT_T coll)
{ (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)p; (void)pl; (void)col; (void)coll; g_drv_calls[DRV_PROC_COLS_W]++; return SQL_SUCCESS_T; }
__declspec(dllexport) SQLRETURN_T WINAPI SQLTablePrivilegesW(SQLHANDLE_T h, SQLWCHAR_T *c, SQLSMALLINT_T cl, SQLWCHAR_T *s, SQLSMALLINT_T sl, SQLWCHAR_T *t, SQLSMALLINT_T tl)
{ (void)h; (void)c; (void)cl; (void)s; (void)sl; (void)t; (void)tl; g_drv_calls[DRV_TBL_PRIV_W]++; return SQL_SUCCESS_T; }

static void test_odbc32_forwarding(void)
{
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    CHECK(odbc != NULL, "LoadLibrary(odbc32.dll)");
    if (!odbc) return;

    SQLRETURN_T (WINAPI *pAlloc)(SQLSMALLINT_T, SQLHANDLE_T, SQLHANDLE_T *) = (void *)GetProcAddress(odbc, "SQLAllocHandle");
    SQLRETURN_T (WINAPI *pFree)(SQLSMALLINT_T, SQLHANDLE_T) = (void *)GetProcAddress(odbc, "SQLFreeHandle");
    SQLRETURN_T (WINAPI *pSetEnv)(SQLHANDLE_T, SQLINTEGER_T, SQLPOINTER_T, SQLINTEGER_T) = (void *)GetProcAddress(odbc, "SQLSetEnvAttr");
    SQLRETURN_T (WINAPI *pConnW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLConnectW");
    SQLRETURN_T (WINAPI *pDisc)(SQLHANDLE_T) = (void *)GetProcAddress(odbc, "SQLDisconnect");
    SQLRETURN_T (WINAPI *pNumCols)(SQLHANDLE_T, SQLSMALLINT_T *) = (void *)GetProcAddress(odbc, "SQLNumResultCols");
    SQLRETURN_T (WINAPI *pNumPar)(SQLHANDLE_T, SQLSMALLINT_T *) = (void *)GetProcAddress(odbc, "SQLNumParams");
    SQLRETURN_T (WINAPI *pDescPar)(SQLHANDLE_T, SQLUSMALLINT_T, SQLSMALLINT_T *, SQLULEN_T *, SQLSMALLINT_T *, SQLSMALLINT_T *) = (void *)GetProcAddress(odbc, "SQLDescribeParam");
    SQLRETURN_T (WINAPI *pColAttrW)(SQLHANDLE_T, SQLUSMALLINT_T, SQLUSMALLINT_T, SQLPOINTER_T, SQLSMALLINT_T, SQLSMALLINT_T *, SQLLEN_T *) = (void *)GetProcAddress(odbc, "SQLColAttributeW");
    SQLRETURN_T (WINAPI *pColAttrA)(SQLHANDLE_T, SQLUSMALLINT_T, SQLUSMALLINT_T, SQLPOINTER_T, SQLSMALLINT_T, SQLSMALLINT_T *, SQLLEN_T *) = (void *)GetProcAddress(odbc, "SQLColAttribute");
    SQLRETURN_T (WINAPI *pFetchScr)(SQLHANDLE_T, SQLSMALLINT_T, SQLLEN_T) = (void *)GetProcAddress(odbc, "SQLFetchScroll");
    SQLRETURN_T (WINAPI *pExtFetch)(SQLHANDLE_T, SQLUSMALLINT_T, SQLLEN_T, SQLULEN_T *, SQLUSMALLINT_T *) = (void *)GetProcAddress(odbc, "SQLExtendedFetch");
    SQLRETURN_T (WINAPI *pMoreRes)(SQLHANDLE_T) = (void *)GetProcAddress(odbc, "SQLMoreResults");
    SQLRETURN_T (WINAPI *pParamData)(SQLHANDLE_T, SQLPOINTER_T *) = (void *)GetProcAddress(odbc, "SQLParamData");
    SQLRETURN_T (WINAPI *pPutData)(SQLHANDLE_T, SQLPOINTER_T, SQLLEN_T) = (void *)GetProcAddress(odbc, "SQLPutData");
    SQLRETURN_T (WINAPI *pSetPos)(SQLHANDLE_T, SQLULEN_T, SQLUSMALLINT_T, SQLUSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLSetPos");
    SQLRETURN_T (WINAPI *pBulkOps)(SQLHANDLE_T, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLBulkOperations");
    SQLRETURN_T (WINAPI *pTypeInfoW)(SQLHANDLE_T, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLGetTypeInfoW");
    SQLRETURN_T (WINAPI *pTablesW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLTablesW");
    SQLRETURN_T (WINAPI *pTablesA)(SQLHANDLE_T, SQLCHAR_T *, SQLSMALLINT_T, SQLCHAR_T *, SQLSMALLINT_T, SQLCHAR_T *, SQLSMALLINT_T, SQLCHAR_T *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLTables");
    SQLRETURN_T (WINAPI *pColsW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLColumnsW");
    SQLRETURN_T (WINAPI *pColPrivW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLColumnPrivilegesW");
    SQLRETURN_T (WINAPI *pSpecColsW)(SQLHANDLE_T, SQLUSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, SQLUSMALLINT_T, SQLUSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLSpecialColumnsW");
    SQLRETURN_T (WINAPI *pStatsW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, SQLUSMALLINT_T, SQLUSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLStatisticsW");
    SQLRETURN_T (WINAPI *pPKW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLPrimaryKeysW");
    SQLRETURN_T (WINAPI *pFKW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLForeignKeysW");
    SQLRETURN_T (WINAPI *pProcsW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLProceduresW");
    SQLRETURN_T (WINAPI *pProcColsW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLProcedureColumnsW");
    SQLRETURN_T (WINAPI *pTblPrivW)(SQLHANDLE_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T, WCHAR *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLTablePrivilegesW");
    SQLRETURN_T (WINAPI *pColsA)(SQLHANDLE_T, SQLCHAR_T *, SQLSMALLINT_T, SQLCHAR_T *, SQLSMALLINT_T, SQLCHAR_T *, SQLSMALLINT_T, SQLCHAR_T *, SQLSMALLINT_T) = (void *)GetProcAddress(odbc, "SQLColumns");

    WCHAR self_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"SOFTWARE\\ODBC\\ODBC.INI\\TitaniaP0W3Dsn", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0,
          "odbc: create DSN key");
    RegSetValueExW(hk, L"Driver", 0, REG_SZ, (const BYTE *)self_path, (DWORD)((wcslen(self_path) + 1) * sizeof(WCHAR)));
    RegCloseKey(hk);

    SQLHANDLE_T env = NULL, dbc = NULL, stmt = NULL;
    CHECK(pAlloc(SQL_HANDLE_ENV_T, NULL, &env) == SQL_SUCCESS_T, "odbc alloc env");
    CHECK(pSetEnv(env, 200, (SQLPOINTER_T)(uintptr_t)3, 0) == SQL_SUCCESS_T, "odbc set ver 3");
    CHECK(pAlloc(SQL_HANDLE_DBC_T, env, &dbc) == SQL_SUCCESS_T, "odbc alloc dbc");
    CHECK(pConnW(dbc, L"TitaniaP0W3Dsn", SQL_NTS_T, NULL, 0, NULL, 0) == SQL_SUCCESS_T, "odbc connect mock drv");
    CHECK(pAlloc(SQL_HANDLE_STMT_T, dbc, &stmt) == SQL_SUCCESS_T, "odbc alloc stmt");

    SQLSMALLINT_T n = 0;
    CHECK(pNumCols(stmt, &n) == SQL_SUCCESS_T && n == 5 && g_drv_calls[DRV_NUM_RES_COLS] == 1,
          "SQLNumResultCols forwarded n=%d calls=%d", n, g_drv_calls[DRV_NUM_RES_COLS]);
    n = 0;
    CHECK(pNumPar(stmt, &n) == SQL_SUCCESS_T && n == 2 && g_drv_calls[DRV_NUM_PARAMS] == 1,
          "SQLNumParams forwarded n=%d calls=%d", n, g_drv_calls[DRV_NUM_PARAMS]);
    SQLSMALLINT_T dt = 0, dd = 0, nl = 0; SQLULEN_T sz = 0;
    CHECK(pDescPar(stmt, 1, &dt, &sz, &dd, &nl) == SQL_SUCCESS_T && dt == 4 && sz == 10 && g_drv_calls[DRV_DESC_PARAM] == 1,
          "SQLDescribeParam forwarded");

    WCHAR cname_w[32] = { 0 }; SQLSMALLINT_T slen = 0; SQLLEN_T num = 0;
    CHECK(pColAttrW(stmt, 1, 1011, cname_w, sizeof(cname_w), &slen, &num) == SQL_SUCCESS_T && wcscmp(cname_w, L"LongColAttrName") == 0 && slen == 30,
          "SQLColAttributeW thunked string got '%ls' slen=%d", cname_w, slen);
    /* Short buffer truncation MUST report full required byte length (30), not truncated length */
    WCHAR short_w[4] = { 0 }; slen = 0;
    SQLRETURN_T trc = pColAttrW(stmt, 1, 1011, short_w, sizeof(short_w), &slen, &num);
    CHECK(trc == SQL_SUCCESS_WITH_INFO_T && slen == 30 && wcsncmp(short_w, L"Lon", 3) == 0,
          "SQLColAttributeW truncated rc=%d slen=%d got='%ls'", trc, slen, short_w);
    char cname_a[32] = { 0 }; slen = 0;
    CHECK(pColAttrA(stmt, 1, 1011, cname_a, sizeof(cname_a), &slen, &num) == SQL_SUCCESS_T && strcmp(cname_a, "LongColAttrName") == 0 && slen == 15,
          "SQLColAttributeA string forwarded got '%s' slen=%d", cname_a, slen);

    CHECK(pFetchScr(stmt, 1, 7) == SQL_SUCCESS_T && g_drv_calls[DRV_FETCH_SCROLL] == 1, "SQLFetchScroll forwarded");
    SQLULEN_T crows = 0; SQLUSMALLINT_T rstat = 99;
    CHECK(pExtFetch(stmt, 1, 0, &crows, &rstat) == SQL_SUCCESS_T && crows == 3 && g_drv_calls[DRV_EXT_FETCH] == 1, "SQLExtendedFetch forwarded");
    CHECK(pMoreRes(stmt) == SQL_SUCCESS_T && g_drv_calls[DRV_MORE_RESULTS] == 1, "SQLMoreResults forwarded");
    SQLPOINTER_T ptok = NULL;
    CHECK(pParamData(stmt, &ptok) == SQL_SUCCESS_T && ptok == (void *)(uintptr_t)0x1234 && g_drv_calls[DRV_PARAM_DATA] == 1, "SQLParamData forwarded");
    CHECK(pPutData(stmt, (void *)"abc", 3) == SQL_SUCCESS_T && g_drv_calls[DRV_PUT_DATA] == 1, "SQLPutData forwarded");
    CHECK(pSetPos(stmt, 1, 0, 0) == SQL_SUCCESS_T && g_drv_calls[DRV_SET_POS] == 1, "SQLSetPos forwarded");
    CHECK(pBulkOps(stmt, 4) == SQL_SUCCESS_T && g_drv_calls[DRV_BULK_OPS] == 1, "SQLBulkOperations forwarded");
    CHECK(pTypeInfoW(stmt, 0) == SQL_SUCCESS_T && g_drv_calls[DRV_GET_TYPE_INFO] == 1, "SQLGetTypeInfoW forwarded");

    CHECK(pTablesW(stmt, NULL, 0, NULL, 0, L"MyTblW", SQL_NTS_T, NULL, 0) == SQL_SUCCESS_T &&
          g_drv_calls[DRV_TABLES_W] == 1 && wcscmp(g_drv_last_col_w, L"MyTblW") == 0, "SQLTablesW forwarded");
    CHECK(pTablesA(stmt, NULL, 0, NULL, 0, (SQLCHAR_T *)"MyTblA", SQL_NTS_T, NULL, 0) == SQL_SUCCESS_T &&
          g_drv_calls[DRV_TABLES_A] == 1 && strcmp(g_drv_last_table, "MyTblA") == 0, "SQLTablesA forwarded");
    CHECK(pColsW(stmt, NULL, 0, NULL, 0, L"T", SQL_NTS_T, NULL, 0) == SQL_SUCCESS_T && g_drv_calls[DRV_COLUMNS_W] == 1, "SQLColumnsW forwarded");
    /* ANSI->W thunk: driver exports SQLColumnsW but NOT SQLColumns */
    CHECK(pColsA(stmt, NULL, 0, NULL, 0, (SQLCHAR_T *)"T", SQL_NTS_T, NULL, 0) == SQL_SUCCESS_T && g_drv_calls[DRV_COLUMNS_W] == 2,
          "SQLColumnsA thunked to SQLColumnsW");
    CHECK(pColPrivW(stmt, NULL, 0, NULL, 0, L"T", SQL_NTS_T, NULL, 0) == SQL_SUCCESS_T && g_drv_calls[DRV_COL_PRIV_W] == 1, "SQLColumnPrivilegesW forwarded");
    CHECK(pSpecColsW(stmt, 1, NULL, 0, NULL, 0, L"T", SQL_NTS_T, 0, 1) == SQL_SUCCESS_T && g_drv_calls[DRV_SPEC_COLS_W] == 1, "SQLSpecialColumnsW forwarded");
    CHECK(pStatsW(stmt, NULL, 0, NULL, 0, L"T", SQL_NTS_T, 0, 0) == SQL_SUCCESS_T && g_drv_calls[DRV_STATS_W] == 1, "SQLStatisticsW forwarded");
    CHECK(pPKW(stmt, NULL, 0, NULL, 0, L"T", SQL_NTS_T) == SQL_SUCCESS_T && g_drv_calls[DRV_PK_W] == 1, "SQLPrimaryKeysW forwarded");
    CHECK(pFKW(stmt, NULL, 0, NULL, 0, L"T", SQL_NTS_T, NULL, 0, NULL, 0, NULL, 0) == SQL_SUCCESS_T && g_drv_calls[DRV_FK_W] == 1, "SQLForeignKeysW forwarded");
    CHECK(pProcsW(stmt, NULL, 0, NULL, 0, L"P", SQL_NTS_T) == SQL_SUCCESS_T && g_drv_calls[DRV_PROCS_W] == 1, "SQLProceduresW forwarded");
    CHECK(pProcColsW(stmt, NULL, 0, NULL, 0, L"P", SQL_NTS_T, NULL, 0) == SQL_SUCCESS_T && g_drv_calls[DRV_PROC_COLS_W] == 1, "SQLProcedureColumnsW forwarded");
    CHECK(pTblPrivW(stmt, NULL, 0, NULL, 0, L"T", SQL_NTS_T) == SQL_SUCCESS_T && g_drv_calls[DRV_TBL_PRIV_W] == 1, "SQLTablePrivilegesW forwarded");

    pFree(SQL_HANDLE_STMT_T, stmt);
    pDisc(dbc);
    pFree(SQL_HANDLE_DBC_T, dbc);
    pFree(SQL_HANDLE_ENV_T, env);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"SOFTWARE\\ODBC\\ODBC.INI\\TitaniaP0W3Dsn");
}

/* ==========================================================================
 * 2A. FreeThreadedXMLHTTP60 real loopback HTTP test
 * ========================================================================== */
static const CLSID CLSID_FTXHR60 = { 0x88D96A09, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const IID IID_IXHR2 = { 0xE5D37DC0, 0x552A, 0x4D52, { 0x9C, 0xC0, 0xA1, 0x4D, 0x54, 0x6F, 0xBD, 0x04 } };
static const IID IID_IXHR3 = { 0xA1C9FEEE, 0x0617, 0x4F23, { 0x9D, 0x58, 0x89, 0x61, 0xEA, 0x43, 0x56, 0x7C } };
static const IID IID_IXHR2CB = { 0xA44A9299, 0xE321, 0x40DE, { 0x88, 0x66, 0x34, 0x1B, 0x41, 0x66, 0x91, 0x62 } };

typedef struct IXHR3_T IXHR3_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXHR3_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXHR3_T *);
    ULONG (WINAPI *Release)(IXHR3_T *);
    HRESULT (WINAPI *Open)(IXHR3_T *, const WCHAR *, const WCHAR *, IUnknown *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *Send)(IXHR3_T *, ISequentialStream *, ULONGLONG);
    HRESULT (WINAPI *Abort)(IXHR3_T *);
    HRESULT (WINAPI *SetCookie)(IXHR3_T *, const void *, DWORD *);
    HRESULT (WINAPI *SetCustomResponseStream)(IXHR3_T *, ISequentialStream *);
    HRESULT (WINAPI *SetProperty)(IXHR3_T *, DWORD, ULONGLONG);
    HRESULT (WINAPI *SetRequestHeader)(IXHR3_T *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetAllResponseHeaders)(IXHR3_T *, WCHAR **);
    HRESULT (WINAPI *GetCookie)(IXHR3_T *, const WCHAR *, const WCHAR *, DWORD, ULONG *, void **);
    HRESULT (WINAPI *GetResponseHeader)(IXHR3_T *, const WCHAR *, WCHAR **);
    HRESULT (WINAPI *SetClientCertificate)(IXHR3_T *, DWORD, const BYTE *, const WCHAR *);
} IXHR3_Vtbl;
struct IXHR3_T { const IXHR3_Vtbl *lpVtbl; };

typedef struct XhrCbObj XhrCbObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(XhrCbObj *, REFIID, void **);
    ULONG (WINAPI *AddRef)(XhrCbObj *);
    ULONG (WINAPI *Release)(XhrCbObj *);
    HRESULT (WINAPI *OnRedirect)(XhrCbObj *, IXHR3_T *, const WCHAR *);
    HRESULT (WINAPI *OnHeadersAvailable)(XhrCbObj *, IXHR3_T *, DWORD, const WCHAR *);
    HRESULT (WINAPI *OnDataAvailable)(XhrCbObj *, IXHR3_T *, ISequentialStream *);
    HRESULT (WINAPI *OnResponseReceived)(XhrCbObj *, IXHR3_T *, ISequentialStream *);
    HRESULT (WINAPI *OnError)(XhrCbObj *, IXHR3_T *, HRESULT);
} XhrCbVtbl;
struct XhrCbObj {
    const XhrCbVtbl *lpVtbl;
    LONG refs;
    HANDLE ev;
    DWORD status;
    WCHAR status_text[64];
    int hdr_calls, resp_calls, err_calls;
    HRESULT last_err;
    char body[256];
    ULONG body_len;
};

static HRESULT WINAPI xcb_qi(XhrCbObj *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IXHR2CB)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI xcb_addref(XhrCbObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI xcb_release(XhrCbObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI xcb_redir(XhrCbObj *s, IXHR3_T *x, const WCHAR *u) { (void)s; (void)x; (void)u; return S_OK; }
static HRESULT WINAPI xcb_hdrs(XhrCbObj *s, IXHR3_T *x, DWORD st, const WCHAR *txt)
{
    (void)x;
    s->hdr_calls++;
    s->status = st;
    if (txt) { wcsncpy(s->status_text, txt, 63); s->status_text[63] = 0; }
    return S_OK;
}
static HRESULT WINAPI xcb_data(XhrCbObj *s, IXHR3_T *x, ISequentialStream *st) { (void)s; (void)x; (void)st; return S_OK; }
static HRESULT WINAPI xcb_resp(XhrCbObj *s, IXHR3_T *x, ISequentialStream *st)
{
    (void)x;
    s->resp_calls++;
    s->body_len = 0;
    if (st) {
        ULONG got = 0;
        st->lpVtbl->Read(st, s->body, sizeof(s->body) - 1, &got);
        s->body_len = got;
        s->body[got] = 0;
    }
    SetEvent(s->ev);
    return S_OK;
}
static HRESULT WINAPI xcb_err(XhrCbObj *s, IXHR3_T *x, HRESULT hr)
{
    (void)x;
    s->err_calls++;
    s->last_err = hr;
    SetEvent(s->ev);
    return S_OK;
}
static const XhrCbVtbl g_xcb_vtbl = { xcb_qi, xcb_addref, xcb_release, xcb_redir, xcb_hdrs, xcb_data, xcb_resp, xcb_err };

/* Simple read-only ISequentialStream for POST body */
typedef struct MemSeqStream {
    const ISequentialStreamVtbl *lpVtbl;
    LONG refs;
    const char *data;
    ULONG len, pos;
} MemSeqStream;
static HRESULT WINAPI ms_qi(ISequentialStream *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream)) {
        i->lpVtbl->AddRef(i); *out = i; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_ar(ISequentialStream *i) { return (ULONG)InterlockedIncrement(&((MemSeqStream *)i)->refs); }
static ULONG WINAPI ms_rl(ISequentialStream *i) { return (ULONG)InterlockedDecrement(&((MemSeqStream *)i)->refs); }
static HRESULT WINAPI ms_rd(ISequentialStream *i, void *pv, ULONG cb, ULONG *pcb)
{
    MemSeqStream *m = (MemSeqStream *)i;
    ULONG avail = m->len - m->pos;
    ULONG take = cb < avail ? cb : avail;
    if (take && pv) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcb) *pcb = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ms_wr(ISequentialStream *i, const void *pv, ULONG cb, ULONG *pcb)
{ (void)i; (void)pv; (void)cb; (void)pcb; return E_NOTIMPL; }
static const ISequentialStreamVtbl g_ms_vtbl = { ms_qi, ms_ar, ms_rl, ms_rd, ms_wr };

/* Hostile ISequentialStream returning got > want to test bounds check */
typedef struct BadLenSeqStream {
    const ISequentialStreamVtbl *lpVtbl;
    LONG refs;
} BadLenSeqStream;
static HRESULT WINAPI bls_rd(ISequentialStream *i, void *pv, ULONG cb, ULONG *pcb)
{ (void)i; (void)pv; if (pcb) *pcb = cb + 128; return S_OK; }
static const ISequentialStreamVtbl g_bls_vtbl = { ms_qi, ms_ar, ms_rl, bls_rd, ms_wr };

typedef struct XhrCookieT {
    const WCHAR *pwszUrl;
    const WCHAR *pwszName;
    const WCHAR *pwszValue;
    const WCHAR *pwszP3PPolicy;
    FILETIME ftExpires;
    DWORD dwFlags;
} XhrCookieT;

typedef struct HttpSrvCtx {
    SOCKET listen_sock;
    int port;
    int max_reqs;
    HANDLE release_slow;
    char last_post_body[128];
} HttpSrvCtx;

static DWORD WINAPI http_srv_thread(void *arg)
{
    HttpSrvCtx *ctx = (HttpSrvCtx *)arg;
    for (int r = 0; r < ctx->max_reqs; r++) {
        SOCKET c = accept(ctx->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char buf[2048];
        int n = recv(c, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = 0;
            if (strncmp(buf, "GET /slow", 9) == 0) {
                if (ctx->release_slow) WaitForSingleObject(ctx->release_slow, 1500);
                const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nSlow";
                send(c, resp, (int)strlen(resp), 0);
            } else if (strncmp(buf, "POST /echo", 10) == 0) {
                char *sep = strstr(buf, "\r\n\r\n");
                int cl = 0;
                char *clp = strstr(buf, "Content-Length:");
                if (!clp) clp = strstr(buf, "content-length:");
                if (clp) cl = atoi(clp + 15);
                int have = sep ? (int)(buf + n - (sep + 4)) : 0;
                while (sep && have < cl && n < (int)sizeof(buf) - 1) {
                    int m = recv(c, buf + n, (int)sizeof(buf) - 1 - n, 0);
                    if (m <= 0) break;
                    n += m; buf[n] = 0;
                    have = (int)(buf + n - (sep + 4));
                }
                const char *b = sep ? sep + 4 : "";
                int bl = have > 0 ? have : 0;
                if (bl > 120) bl = 120;
                memcpy(ctx->last_post_body, b, (size_t)bl);
                ctx->last_post_body[bl] = 0;
                char resp[512];
                int rn = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nX-Echo: yes\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%.*s",
                    bl, bl, ctx->last_post_body);
                send(c, resp, rn, 0);
            } else if (strncmp(buf, "GET /sub/page.html", 18) == 0) {
                const char *html = "<html><head><title>IEFrameNet</title></head><body><p>OK</p></body></html>";
                char resp[512];
                int rn = snprintf(resp, sizeof(resp),
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
                    (int)strlen(html), html);
                send(c, resp, rn, 0);
            } else {
                const char *resp =
                    "HTTP/1.1 201 Created\r\n"
                    "X-P0-Test: TitaniaOK\r\n"
                    "Set-Cookie: p0sess=val42; Path=/\r\n"
                    "Content-Length: 13\r\n"
                    "Connection: close\r\n\r\n"
                    "HelloLoopback";
                send(c, resp, (int)strlen(resp), 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static void test_ft_xmlhttp60(int port, HttpSrvCtx *srv)
{
    IXHR3_T *xhr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FTXHR60, NULL, CLSCTX_INPROC_SERVER, &IID_IXHR3, (void **)&xhr);
    CHECK(hr == S_OK && xhr != NULL, "CoCreateInstance(FreeThreadedXMLHTTP60) hr=%#lx", (unsigned long)hr);
    if (!xhr) return;

    /* GET /hello -> 201 Created, real header, real body */
    XhrCbObj cb;
    memset(&cb, 0, sizeof(cb));
    cb.lpVtbl = &g_xcb_vtbl;
    cb.refs = 1;
    cb.ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    WCHAR url[128];
    swprintf(url, 128, L"http://127.0.0.1:%d/hello", port);
    CHECK(xhr->lpVtbl->Open(xhr, L"GET", url, (IUnknown *)&cb, NULL, NULL, NULL, NULL) == S_OK, "XHR GET Open");
    CHECK(xhr->lpVtbl->SetRequestHeader(xhr, L"X-Client", L"W3") == S_OK, "XHR SetRequestHeader");
    CHECK(xhr->lpVtbl->Send(xhr, NULL, 0) == S_OK, "XHR GET Send");
    CHECK(WaitForSingleObject(cb.ev, 4000) == WAIT_OBJECT_0, "XHR GET callback completed");
    CHECK(cb.hdr_calls == 1 && cb.resp_calls == 1 && cb.err_calls == 0,
          "XHR GET counts hdr=%d resp=%d err=%d", cb.hdr_calls, cb.resp_calls, cb.err_calls);
    CHECK(cb.status == 201, "XHR GET real status expected 201, got %lu", (unsigned long)cb.status);
    CHECK(strcmp(cb.body, "HelloLoopback") == 0, "XHR GET real body expected 'HelloLoopback', got '%s'", cb.body);

    WCHAR *hdr_val = NULL;
    CHECK(xhr->lpVtbl->GetResponseHeader(xhr, L"X-P0-Test", &hdr_val) == S_OK && hdr_val && wcscmp(hdr_val, L"TitaniaOK") == 0,
          "XHR GetResponseHeader(X-P0-Test) got '%ls'", hdr_val ? hdr_val : L"(null)");
    if (hdr_val) CoTaskMemFree(hdr_val);
    WCHAR *all_hdrs = NULL;
    CHECK(xhr->lpVtbl->GetAllResponseHeaders(xhr, &all_hdrs) == S_OK && all_hdrs && wcsstr(all_hdrs, L"X-P0-Test") != NULL,
          "XHR GetAllResponseHeaders contains X-P0-Test");
    if (all_hdrs) CoTaskMemFree(all_hdrs);

    /* Per-object cookie jar: response Set-Cookie visible in GetCookie, NOT leaked into global WinINet jar */
    ULONG ccnt = 0; void *cookies_raw = NULL;
    hr = xhr->lpVtbl->GetCookie(xhr, url, L"p0sess", 0, &ccnt, &cookies_raw);
    XhrCookieT *ck = (XhrCookieT *)cookies_raw;
    CHECK(hr == S_OK && ccnt == 1 && ck && ck[0].pwszValue && wcscmp(ck[0].pwszValue, L"val42") == 0,
          "XHR GetCookie(p0sess) hr=%#lx cnt=%lu val='%ls'",
          (unsigned long)hr, (unsigned long)ccnt, (ck && ccnt && ck[0].pwszValue) ? ck[0].pwszValue : L"(null)");
    if (cookies_raw) CoTaskMemFree(cookies_raw);
    HMODULE hwininet = LoadLibraryA("wininet.dll");
    if (hwininet) {
        BOOL (WINAPI *pIGCE)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD, LPVOID) =
            (void *)GetProcAddress(hwininet, "InternetGetCookieExW");
        if (pIGCE) {
            WCHAR cbuf[128] = { 0 }; DWORD clen = 128;
            BOOL found_global = pIGCE(url, L"p0sess", cbuf, &clen, 0, NULL);
            CHECK(!found_global, "XHR Set-Cookie must NOT leak into global WinINet jar (got '%ls')", cbuf);
        }
    }

    /* Hostile ISequentialStream::Read returning got > want must fail cleanly with E_FAIL */
    BadLenSeqStream bad_stream = { &g_bls_vtbl, 1 };
    CHECK(xhr->lpVtbl->Open(xhr, L"POST", url, (IUnknown *)&cb, NULL, NULL, NULL, NULL) == S_OK, "XHR bad-stream Open");
    CHECK(xhr->lpVtbl->Send(xhr, (ISequentialStream *)&bad_stream, 10) == E_FAIL,
          "XHR hostile stream got>want rejected with E_FAIL");

    /* Immediate Abort() on slow request must cancel and deliver OnError(E_ABORT), NOT 200 OK */
    ResetEvent(cb.ev);
    cb.hdr_calls = cb.resp_calls = cb.err_calls = 0; cb.status = 0; cb.last_err = 0;
    swprintf(url, 128, L"http://127.0.0.1:%d/slow", port);
    CHECK(xhr->lpVtbl->Open(xhr, L"GET", url, (IUnknown *)&cb, NULL, NULL, NULL, NULL) == S_OK, "XHR slow Open");
    CHECK(xhr->lpVtbl->Send(xhr, NULL, 0) == S_OK, "XHR slow Send");
    CHECK(xhr->lpVtbl->Abort(xhr) == S_OK, "XHR slow Abort");
    CHECK(WaitForSingleObject(cb.ev, 4000) == WAIT_OBJECT_0, "XHR slow Abort callback completed");
    CHECK(cb.err_calls == 1 && cb.last_err == E_ABORT && cb.resp_calls == 0,
          "XHR slow Abort fired OnError(E_ABORT) err=%d hr=%#lx resp=%d",
          cb.err_calls, (unsigned long)cb.last_err, cb.resp_calls);
    if (srv->release_slow) SetEvent(srv->release_slow);

    /* POST /echo with ISequentialStream body */
    ResetEvent(cb.ev);
    cb.hdr_calls = cb.resp_calls = cb.err_calls = 0; cb.status = 0; cb.body[0] = 0;
    swprintf(url, 128, L"http://127.0.0.1:%d/echo", port);
    MemSeqStream req_stream = { &g_ms_vtbl, 1, "PostBody42", 10, 0 };
    CHECK(xhr->lpVtbl->Open(xhr, L"POST", url, (IUnknown *)&cb, NULL, NULL, NULL, NULL) == S_OK, "XHR POST Open");
    CHECK(xhr->lpVtbl->Send(xhr, (ISequentialStream *)&req_stream, 10) == S_OK, "XHR POST Send");
    CHECK(WaitForSingleObject(cb.ev, 4000) == WAIT_OBJECT_0, "XHR POST callback completed");
    CHECK(cb.status == 200 && strcmp(cb.body, "PostBody42") == 0 && strcmp(srv->last_post_body, "PostBody42") == 0,
          "XHR POST echo expected 'PostBody42', got body='%s' srv='%s'", cb.body, srv->last_post_body);

    /* Closed port must deliver OnError, NOT fake 200 OK */
    SOCKET dead = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(dead, (struct sockaddr *)&sa, sizeof(sa));
    int slen = sizeof(sa); getsockname(dead, (struct sockaddr *)&sa, &slen);
    int closed_port = ntohs(sa.sin_port);
    closesocket(dead);

    ResetEvent(cb.ev);
    cb.hdr_calls = cb.resp_calls = cb.err_calls = 0; cb.status = 0; cb.last_err = 0;
    swprintf(url, 128, L"http://127.0.0.1:%d/fail", closed_port);
    CHECK(xhr->lpVtbl->Open(xhr, L"GET", url, (IUnknown *)&cb, NULL, NULL, NULL, NULL) == S_OK, "XHR closed Open");
    CHECK(xhr->lpVtbl->Send(xhr, NULL, 0) == S_OK, "XHR closed Send");
    CHECK(WaitForSingleObject(cb.ev, 4000) == WAIT_OBJECT_0, "XHR closed callback completed");
    CHECK(cb.err_calls == 1 && FAILED(cb.last_err) && cb.resp_calls == 0,
          "XHR closed port fires OnError (err_calls=%d hr=%#lx resp=%d)", cb.err_calls, (unsigned long)cb.last_err, cb.resp_calls);

    CloseHandle(cb.ev);
    xhr->lpVtbl->Release(xhr);
}

/* ==========================================================================
 * 2B. IActiveScript::AddTypeLib exposing enum constants
 * ========================================================================== */
static const CLSID CLSID_VBS = { 0xB54F3741, 0x5B07, 0x11CF, { 0xA4, 0xB0, 0x00, 0xAA, 0x00, 0x4A, 0x55, 0xE8 } };
static const CLSID CLSID_JS  = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
#ifdef __x86_64__
static const IID kIID_ActiveScriptParse = { 0xC7EF7658, 0xE1EE, 0x480E, { 0x97, 0xEA, 0xD5, 0x2C, 0xB4, 0xD7, 0x6D, 0x17 } };
#else
static const IID kIID_ActiveScriptParse = { 0xBB1A2AE2, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
#endif
static const GUID LIBID_P0W3 = { 0x7A9C1440, 0x33B0, 0x4F2A, { 0x91, 0x44, 0xA0, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5 } };

typedef struct MinScriptSite {
    const IActiveScriptSiteVtbl *lpVtbl;
    LONG refs;
} MinScriptSite;
static HRESULT WINAPI ss_qi(IActiveScriptSite *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IActiveScriptSite)) {
        s->lpVtbl->AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ss_ar(IActiveScriptSite *s) { return (ULONG)InterlockedIncrement(&((MinScriptSite *)s)->refs); }
static ULONG WINAPI ss_rl(IActiveScriptSite *s) { return (ULONG)InterlockedDecrement(&((MinScriptSite *)s)->refs); }
static HRESULT WINAPI ss_lcid(IActiveScriptSite *s, LCID *p) { (void)s; if (p) *p = 0x0409; return S_OK; }
static HRESULT WINAPI ss_item(IActiveScriptSite *s, LPCOLESTR n, DWORD m, IUnknown **u, ITypeInfo **t)
{ (void)s; (void)n; (void)m; if (u) *u = NULL; if (t) *t = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI ss_ver(IActiveScriptSite *s, BSTR *p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ss_term(IActiveScriptSite *s, const VARIANT *v, const EXCEPINFO *e) { (void)s; (void)v; (void)e; return S_OK; }
static HRESULT WINAPI ss_state(IActiveScriptSite *s, SCRIPTSTATE st) { (void)s; (void)st; return S_OK; }
static HRESULT WINAPI ss_err(IActiveScriptSite *s, IActiveScriptError *e) { (void)s; (void)e; return S_OK; }
static HRESULT WINAPI ss_enter(IActiveScriptSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI ss_leave(IActiveScriptSite *s) { (void)s; return S_OK; }
static const IActiveScriptSiteVtbl g_ss_vtbl = {
    ss_qi, ss_ar, ss_rl, ss_lcid, ss_item, ss_ver, ss_term, ss_state, ss_err, ss_enter, ss_leave
};

static void test_activescript_addtypelib(void)
{
    WCHAR tdir[MAX_PATH] = { 0 }, tlb_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tdir);
    swprintf(tlb_path, MAX_PATH, L"%stit_p0w3_enum_%lu.tlb", tdir, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctlb = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb_path, &ctlb);
    CHECK(hr == S_OK && ctlb != NULL, "CreateTypeLib2 hr=%#lx", (unsigned long)hr);
    if (!ctlb) return;

    ICreateTypeLib2_SetGuid(ctlb, &LIBID_P0W3);
    ICreateTypeLib2_SetVersion(ctlb, 1, 0);
    ICreateTypeLib2_SetName(ctlb, L"TitaniaP0W3Lib");

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctlb, L"P0W3Enum", TKIND_ENUM, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo(TKIND_ENUM) hr=%#lx", (unsigned long)hr);
    if (cti) {
        VARIANT v1, v2;
        VariantInit(&v1); v1.vt = VT_I4; v1.lVal = 4242;
        VariantInit(&v2); v2.vt = VT_I4; v2.lVal = 777;
        VARDESC vd1; memset(&vd1, 0, sizeof(vd1));
        vd1.memid = 1; vd1.varkind = VAR_CONST; vd1.lpvarValue = &v1;
        vd1.elemdescVar.tdesc.vt = VT_I4;
        VARDESC vd2; memset(&vd2, 0, sizeof(vd2));
        vd2.memid = 2; vd2.varkind = VAR_CONST; vd2.lpvarValue = &v2;
        vd2.elemdescVar.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddVarDesc(cti, 0, &vd1) == S_OK, "AddVarDesc 0");
        CHECK(ICreateTypeInfo_SetVarName(cti, 0, L"P0_MAGIC_CONST") == S_OK, "SetVarName 0");
        CHECK(ICreateTypeInfo_AddVarDesc(cti, 1, &vd2) == S_OK, "AddVarDesc 1");
        CHECK(ICreateTypeInfo_SetVarName(cti, 1, L"P0_SECOND_CONST") == S_OK, "SetVarName 1");
        ICreateTypeInfo_LayOut(cti);
        ICreateTypeInfo_Release(cti);
    }
    CHECK(ICreateTypeLib2_SaveAllChanges(ctlb) == S_OK, "SaveAllChanges tlb");
    ICreateTypeLib2_Release(ctlb);

    ITypeLib *tlb = NULL;
    CHECK(LoadTypeLibEx(tlb_path, REGKIND_NONE, &tlb) == S_OK && tlb != NULL, "LoadTypeLibEx");
    if (tlb) {
        hr = RegisterTypeLib(tlb, tlb_path, NULL);
        CHECK(hr == S_OK, "RegisterTypeLib hr=%#lx", (unsigned long)hr);
        ITypeLib_Release(tlb);
    }

    const CLSID *engines[2] = { &CLSID_VBS, &CLSID_JS };
    const char *enames[2] = { "VBScript", "JScript" };
    for (int ei = 0; ei < 2; ei++) {
        IActiveScript *as = NULL;
        hr = CoCreateInstance(engines[ei], NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript, (void **)&as);
        CHECK(hr == S_OK && as != NULL, "%s CoCreateInstance hr=%#lx", enames[ei], (unsigned long)hr);
        if (!as) continue;
        IActiveScriptParse *asp = NULL;
        CHECK(IActiveScript_QueryInterface(as, &kIID_ActiveScriptParse, (void **)&asp) == S_OK && asp, "%s QI Parse", enames[ei]);
        MinScriptSite site = { &g_ss_vtbl, 1 };
        CHECK(IActiveScript_SetScriptSite(as, (IActiveScriptSite *)&site) == S_OK, "%s SetScriptSite", enames[ei]);
        CHECK(asp->lpVtbl->InitNew(asp) == S_OK, "%s InitNew", enames[ei]);
        hr = IActiveScript_AddTypeLib(as, &LIBID_P0W3, 1, 0, 0);
        CHECK(hr == S_OK, "%s AddTypeLib hr=%#lx", enames[ei], (unsigned long)hr);
        CHECK(IActiveScript_SetScriptState(as, SCRIPTSTATE_STARTED) == S_OK, "%s SetScriptState", enames[ei]);
        VARIANT res; VariantInit(&res);
        EXCEPINFO ex; memset(&ex, 0, sizeof(ex));
        hr = asp->lpVtbl->ParseScriptText(asp, L"P0_MAGIC_CONST + P0_SECOND_CONST", NULL, NULL, NULL, 0, 0, SCRIPTTEXT_ISEXPRESSION, &res, &ex);
        LONG got = (res.vt == VT_I4) ? res.lVal : (res.vt == VT_R8 ? (LONG)res.dblVal : -1);
        CHECK(hr == S_OK && got == 5019, "%s AddTypeLib enum eval hr=%#lx vt=%u got=%ld (want 5019)",
              enames[ei], (unsigned long)hr, res.vt, (long)got);
        VariantClear(&res);
        IActiveScript_Close(as);
        asp->lpVtbl->Release(asp);
        IActiveScript_Release(as);
    }

    UnRegisterTypeLib(&LIBID_P0W3, 1, 0, 0, sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32);
    DeleteFileW(tlb_path);
}

/* ==========================================================================
 * 3. WMI CreateClassEnum, CreateClassEnumAsync, ExecNotificationQuery
 * ========================================================================== */
typedef struct WmiSink {
    const IWbemObjectSinkVtbl *lpVtbl;
    LONG refs;
    int indicated;
    int found_proc;
    int complete;
    HRESULT complete_hr;
    HANDLE rel_ev;
} WmiSink;
static HRESULT WINAPI ws_qi(IWbemObjectSink *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWbemObjectSink)) {
        s->lpVtbl->AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ws_ar(IWbemObjectSink *s) { return (ULONG)InterlockedIncrement(&((WmiSink *)s)->refs); }
static ULONG WINAPI ws_rl(IWbemObjectSink *s)
{
    WmiSink *w = (WmiSink *)s;
    LONG r = InterlockedDecrement(&w->refs);
    if (r == 1 && w->rel_ev) SetEvent(w->rel_ev);
    return (ULONG)r;
}
static HRESULT WINAPI ws_ind(IWbemObjectSink *s, LONG n, IWbemClassObject **arr)
{
    WmiSink *w = (WmiSink *)s;
    for (LONG i = 0; i < n; i++) {
        w->indicated++;
        VARIANT v; VariantInit(&v);
        if (arr[i] && IWbemClassObject_Get(arr[i], L"__CLASS", 0, &v, NULL, NULL) == S_OK && v.vt == VT_BSTR && v.bstrVal) {
            if (_wcsicmp(v.bstrVal, L"Win32_Process") == 0) w->found_proc = 1;
        }
        VariantClear(&v);
    }
    return S_OK;
}
static HRESULT WINAPI ws_st(IWbemObjectSink *s, LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj)
{
    (void)param; (void)obj;
    WmiSink *w = (WmiSink *)s;
    if (flags == WBEM_STATUS_COMPLETE) { w->complete = 1; w->complete_hr = hr; }
    return S_OK;
}
static const IWbemObjectSinkVtbl g_ws_vtbl = { ws_qi, ws_ar, ws_rl, ws_ind, ws_st };

static void test_wmi_p0(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "WMI CoCreateInstance(WbemLocator) hr=%#lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(hr == S_OK && svc != NULL, "WMI ConnectServer hr=%#lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); return; }

    /* CreateClassEnum(NULL, WBEM_FLAG_DEEP) */
    IEnumWbemClassObject *en = NULL;
    hr = IWbemServices_CreateClassEnum(svc, NULL, WBEM_FLAG_DEEP, NULL, &en);
    CHECK(hr == S_OK && en != NULL, "WMI CreateClassEnum(NULL, DEEP) hr=%#lx", (unsigned long)hr);
    if (en) {
        int count = 0, found_proc = 0, found_os = 0, all_class_genus = 1;
        for (;;) {
            IWbemClassObject *co = NULL; ULONG got = 0;
            HRESULT nhr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &co, &got);
            if (nhr != S_OK || got == 0 || !co) break;
            count++;
            VARIANT g, c; VariantInit(&g); VariantInit(&c);
            if (IWbemClassObject_Get(co, L"__GENUS", 0, &g, NULL, NULL) == S_OK) {
                if (g.vt != VT_I4 || g.lVal != WBEM_GENUS_CLASS) all_class_genus = 0;
            }
            if (IWbemClassObject_Get(co, L"__CLASS", 0, &c, NULL, NULL) == S_OK && c.vt == VT_BSTR && c.bstrVal) {
                if (_wcsicmp(c.bstrVal, L"Win32_Process") == 0) found_proc = 1;
                if (_wcsicmp(c.bstrVal, L"Win32_OperatingSystem") == 0) found_os = 1;
            }
            VariantClear(&g); VariantClear(&c);
            IWbemClassObject_Release(co);
        }
        CHECK(count >= 10 && found_proc && found_os && all_class_genus,
              "WMI CreateClassEnum count=%d proc=%d os=%d genus=%d", count, found_proc, found_os, all_class_genus);
        IEnumWbemClassObject_Release(en);
    }

    /* CreateClassEnum filtered by superclass CIM_LogicalElement */
    BSTR sup = SysAllocString(L"CIM_LogicalElement");
    en = NULL;
    hr = IWbemServices_CreateClassEnum(svc, sup, WBEM_FLAG_DEEP, NULL, &en);
    SysFreeString(sup);
    CHECK(hr == S_OK && en != NULL, "WMI CreateClassEnum(CIM_LogicalElement) hr=%#lx", (unsigned long)hr);
    if (en) {
        int found_proc = 0, count = 0;
        IWbemClassObject *co = NULL; ULONG got = 0;
        while (IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &co, &got) == S_OK && got == 1 && co) {
            count++;
            VARIANT c; VariantInit(&c);
            if (IWbemClassObject_Get(co, L"__CLASS", 0, &c, NULL, NULL) == S_OK && c.vt == VT_BSTR && c.bstrVal &&
                _wcsicmp(c.bstrVal, L"Win32_Process") == 0) found_proc = 1;
            VariantClear(&c);
            IWbemClassObject_Release(co);
        }
        CHECK(count >= 1 && found_proc, "WMI CreateClassEnum(CIM_LogicalElement) count=%d proc=%d", count, found_proc);
        IEnumWbemClassObject_Release(en);
    }

    /* CreateClassEnum filtered by superclass CIM_OperatingSystem (S136-RP-06 Win11 ground truth) */
    BSTR sup_os = SysAllocString(L"CIM_OperatingSystem");
    en = NULL;
    hr = IWbemServices_CreateClassEnum(svc, sup_os, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    SysFreeString(sup_os);
    CHECK(hr == S_OK && en != NULL, "WMI CreateClassEnum(CIM_OperatingSystem, 0x30) hr=%#lx", (unsigned long)hr);
    if (en) {
        IWbemClassObject *co = NULL; ULONG got = 0;
        HRESULT nhr = IEnumWbemClassObject_Next(en, 2000, 1, &co, &got);
        CHECK(nhr == S_OK && got == 1 && co != NULL, "WMI CreateClassEnum(CIM_OperatingSystem) Next hr=%#lx got=%lu", (unsigned long)nhr, (unsigned long)got);
        if (co) IWbemClassObject_Release(co);
        IEnumWbemClassObject_Release(en);
    }

    /* Invalid superclass -> WBEM_E_INVALID_CLASS (0x80041010, Win11 26100 S136-RP-06) */
    BSTR bad_sup = SysAllocString(L"NoSuchSuperClassXYZ");
    en = NULL;
    hr = IWbemServices_CreateClassEnum(svc, bad_sup, 0, NULL, &en);
    SysFreeString(bad_sup);
    CHECK(hr == (HRESULT)WBEM_E_INVALID_CLASS && en == NULL, "WMI CreateClassEnum invalid superclass hr=%#lx", (unsigned long)hr);

    /* CreateClassEnumAsync */
    WmiSink sink = { &g_ws_vtbl, 1, 0, 0, 0, E_FAIL, CreateEventW(NULL, TRUE, FALSE, NULL) };
    hr = IWbemServices_CreateClassEnumAsync(svc, NULL, WBEM_FLAG_DEEP, NULL, (IWbemObjectSink *)&sink);
    if (hr == S_OK && sink.rel_ev) WaitForSingleObject(sink.rel_ev, 5000);
    if (sink.rel_ev) CloseHandle(sink.rel_ev);
    CHECK(hr == S_OK && sink.complete && sink.complete_hr == S_OK && sink.indicated >= 10 && sink.found_proc,
          "WMI CreateClassEnumAsync hr=%#lx complete=%d chr=%#lx ind=%d proc=%d",
          (unsigned long)hr, sink.complete, (unsigned long)sink.complete_hr, sink.indicated, sink.found_proc);

    /* Synchronous ExecNotificationQuery */
    BSTR wql = SysAllocString(L"WQL");
    BSTR nq = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'");
    /* lFlags == 0 (missing WBEM_FLAG_FORWARD_ONLY|WBEM_FLAG_RETURN_IMMEDIATELY) -> WBEM_E_INVALID_PARAMETER (Win11 26100) */
    en = NULL;
    hr = IWbemServices_ExecNotificationQuery(svc, wql, nq, 0, NULL, &en);
    CHECK(hr == (HRESULT)WBEM_E_INVALID_PARAMETER && en == NULL, "WMI ExecNotificationQuery(lFlags=0) hr=%#lx", (unsigned long)hr);
    en = NULL;
    hr = IWbemServices_ExecNotificationQuery(svc, wql, nq, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    CHECK(hr == S_OK && en != NULL, "WMI ExecNotificationQuery hr=%#lx", (unsigned long)hr);
    if (en) {
        IWbemClassObject *ev = NULL; ULONG got = 99;
        HRESULT nhr = IEnumWbemClassObject_Next(en, -2, 1, &ev, &got);
        CHECK(nhr == (HRESULT)WBEM_E_INVALID_PARAMETER && got == 0 && ev == NULL,
              "WMI NotifEnum Next(-2) rejected hr=%#lx", (unsigned long)nhr);
        got = 99;
        nhr = IEnumWbemClassObject_Next(en, WBEM_NO_WAIT, 1, &ev, &got);
        CHECK(nhr == (HRESULT)WBEM_S_TIMEDOUT && got == 0 && ev == NULL,
              "WMI NotifEnum Next(WBEM_NO_WAIT) hr=%#lx got=%lu", (unsigned long)nhr, (unsigned long)got);
        got = 99;
        nhr = IEnumWbemClassObject_Next(en, 30, 1, &ev, &got);
        CHECK(nhr == (HRESULT)WBEM_S_TIMEDOUT && got == 0,
              "WMI NotifEnum Next(30ms) hr=%#lx got=%lu", (unsigned long)nhr, (unsigned long)got);
        IEnumWbemClassObject_Release(en);
    }
    BSTR badq = SysAllocString(L"NOT VALID WQL");
    en = NULL;
    hr = IWbemServices_ExecNotificationQuery(svc, wql, badq, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &en);
    CHECK(hr == (HRESULT)0x80041058L /* WBEM_E_UNPARSABLE_QUERY */ && en == NULL, "WMI ExecNotificationQuery bad WQL hr=%#lx", (unsigned long)hr);
    SysFreeString(badq);
    /* ExecQuery MUST reject WITHIN and support ISA */
    BSTR q_within = SysAllocString(L"SELECT * FROM Win32_Process WITHIN 1");
    en = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q_within, 0, NULL, &en);
    CHECK(hr == (HRESULT)WBEM_E_INVALID_QUERY && en == NULL, "WMI ExecQuery rejects WITHIN hr=%#lx", (unsigned long)hr);
    SysFreeString(q_within);
    BSTR q_isa = SysAllocString(L"SELECT * FROM Win32_Process WHERE __CLASS ISA 'CIM_Process'");
    en = NULL;
    hr = IWbemServices_ExecQuery(svc, wql, q_isa, 0, NULL, &en);
    CHECK(hr == S_OK && en != NULL, "WMI ExecQuery ISA hr=%#lx", (unsigned long)hr);
    if (en) {
        IWbemClassObject *co = NULL; ULONG got = 0;
        /* Win11 26100 (p8s6/wmi_notif_isa): __CLASS is CIM_STRING, so WHERE __CLASS ISA '...' returns 0 rows. */
        CHECK(IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &co, &got) == WBEM_S_FALSE && got == 0 && co == NULL,
              "WMI ExecQuery __CLASS ISA returned 0 rows got=%lu", (unsigned long)got);
        if (co) IWbemClassObject_Release(co);
        IEnumWbemClassObject_Release(en);
    }
    SysFreeString(q_isa);
    SysFreeString(nq);
    SysFreeString(wql);

    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
}

/* ==========================================================================
 * 4. IEFrame WebDocTearoff / WebWindowTearoff / WebLocationTearoff delegation
 * ========================================================================== */
/* Minimal DWebBrowserEvents2 sink that can cancel BeforeNavigate2 */
typedef struct WbCancelSink {
    const IDispatchVtbl *lpVtbl;
    LONG refs;
    int cancel_nav;
} WbCancelSink;
static HRESULT WINAPI wbs_qi(IDispatch *d, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDispatch) || IsEqualIID(iid, &DIID_DWebBrowserEvents2)) {
        d->lpVtbl->AddRef(d); *out = d; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wbs_ar(IDispatch *d) { return (ULONG)InterlockedIncrement(&((WbCancelSink *)d)->refs); }
static ULONG WINAPI wbs_rl(IDispatch *d) { return (ULONG)InterlockedDecrement(&((WbCancelSink *)d)->refs); }
static HRESULT WINAPI wbs_gtc(IDispatch *d, UINT *n) { (void)d; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI wbs_gti(IDispatch *d, UINT i, LCID l, ITypeInfo **t) { (void)d; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI wbs_gids(IDispatch *d, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids) { (void)d; (void)r; (void)n; (void)c; (void)l; (void)ids; return E_NOTIMPL; }
static HRESULT WINAPI wbs_inv(IDispatch *d, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)r; (void)l; (void)f; (void)res; (void)ei; (void)ae;
    WbCancelSink *s = (WbCancelSink *)d;
    if (id == DISPID_BEFORENAVIGATE2 && s->cancel_nav && dp && dp->cArgs >= 1 &&
        dp->rgvarg[0].vt == (VT_BOOL | VT_BYREF) && dp->rgvarg[0].pboolVal) {
        *dp->rgvarg[0].pboolVal = VARIANT_TRUE;
    }
    return S_OK;
}
static const IDispatchVtbl g_wbs_vtbl = { wbs_qi, wbs_ar, wbs_rl, wbs_gtc, wbs_gti, wbs_gids, wbs_inv };

static void test_ieframe_delegation(int port)
{
    IWebBrowser2 *wb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb);
    CHECK(hr == S_OK && wb != NULL, "IEFrame CoCreateInstance(WebBrowser) hr=%#lx", (unsigned long)hr);
    if (!wb) return;

    WCHAR url[128];
    swprintf(url, 128, L"http://127.0.0.1:%d/sub/page.html?q=1#sec", port);
    BSTR burl = SysAllocString(url);
    VARIANT empty; VariantInit(&empty);
    hr = IWebBrowser2_Navigate(wb, burl, &empty, &empty, &empty, &empty);
    SysFreeString(burl);
    CHECK(SUCCEEDED(hr), "IEFrame Navigate hr=%#lx", (unsigned long)hr);

    /* Pump messages briefly so async navigation completes */
    for (int i = 0; i < 100; i++) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        BSTR cur = NULL;
        if (IWebBrowser2_get_LocationURL(wb, &cur) == S_OK && cur) {
            int done = (wcsncmp(cur, L"http://", 7) == 0);
            SysFreeString(cur);
            if (done) break;
        }
        Sleep(10);
    }

    IDispatch *disp = NULL;
    hr = IWebBrowser2_get_Document(wb, &disp);
    CHECK(hr == S_OK && disp != NULL, "IEFrame get_Document hr=%#lx", (unsigned long)hr);
    if (disp) {
        IHTMLDocument2 *doc2 = NULL;
        hr = IDispatch_QueryInterface(disp, &IID_IHTMLDocument2, (void **)&doc2);
        CHECK(hr == S_OK && doc2 != NULL, "IEFrame QI IHTMLDocument2 hr=%#lx", (unsigned long)hr);
        if (doc2) {
            /* Write rich HTML so DOM collections are non-trivial */
            SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 1);
            VARIANT *v = NULL;
            SafeArrayAccessData(sa, (void **)&v);
            v->vt = VT_BSTR;
            v->bstrVal = SysAllocString(L"<html><head><title>IEFrameP0</title></head><body><a href='#top'>Go</a><form name='f1'></form></body></html>");
            SafeArrayUnaccessData(sa);
            CHECK(IHTMLDocument2_write(doc2, sa) == S_OK, "IEFrame doc.write");
            CHECK(IHTMLDocument2_close(doc2) == S_OK, "IEFrame doc.close");
            SafeArrayDestroy(sa);

            IHTMLElement *body = NULL;
            CHECK(IHTMLDocument2_get_body(doc2, &body) == S_OK && body != NULL, "IEFrame doc.get_body");
            if (body) IHTMLElement_Release(body);

            IHTMLElementCollection *all = NULL, *links = NULL, *forms = NULL;
            CHECK(IHTMLDocument2_get_all(doc2, &all) == S_OK && all != NULL, "IEFrame doc.get_all");
            if (all) IHTMLElementCollection_Release(all);
            LONG nlinks = -1;
            CHECK(IHTMLDocument2_get_links(doc2, &links) == S_OK && links != NULL &&
                  IHTMLElementCollection_get_length(links, &nlinks) == S_OK && nlinks >= 1,
                  "IEFrame doc.get_links n=%ld", (long)nlinks);
            if (links) IHTMLElementCollection_Release(links);
            CHECK(IHTMLDocument2_get_forms(doc2, &forms) == S_OK && forms != NULL, "IEFrame doc.get_forms");
            if (forms) IHTMLElementCollection_Release(forms);

            BSTR tag = SysAllocString(L"div");
            IHTMLElement *el = NULL;
            CHECK(IHTMLDocument2_createElement(doc2, tag, &el) == S_OK && el != NULL, "IEFrame doc.createElement");
            if (el) IHTMLElement_Release(el);
            SysFreeString(tag);

            IHTMLWindow2 *win = NULL;
            CHECK(IHTMLDocument2_get_parentWindow(doc2, &win) == S_OK && win != NULL, "IEFrame doc.get_parentWindow");
            if (win) {
                IOmNavigator *nav = NULL;
                IHTMLScreen *scr = NULL;
                IOmHistory *hist = NULL;
                CHECK(IHTMLWindow2_get_navigator(win, &nav) == S_OK && nav != NULL, "IEFrame win.get_navigator");
                if (nav) IOmNavigator_Release(nav);
                CHECK(IHTMLWindow2_get_screen(win, &scr) == S_OK && scr != NULL, "IEFrame win.get_screen");
                if (scr) IHTMLScreen_Release(scr);
                CHECK(IHTMLWindow2_get_history(win, &hist) == S_OK && hist != NULL, "IEFrame win.get_history");
                if (hist) IOmHistory_Release(hist);

                IHTMLLocation *loc = NULL;
                CHECK(IHTMLWindow2_get_location(win, &loc) == S_OK && loc != NULL, "IEFrame win.get_location");
                if (loc) {
                    BSTR proto = NULL, host = NULL, path = NULL, search = NULL, hash = NULL;
                    CHECK(IHTMLLocation_get_protocol(loc, &proto) == S_OK && proto && wcscmp(proto, L"http:") == 0,
                          "IEFrame loc.protocol='%ls'", proto ? proto : L"(null)");
                    CHECK(IHTMLLocation_get_hostname(loc, &host) == S_OK && host && wcscmp(host, L"127.0.0.1") == 0,
                          "IEFrame loc.hostname='%ls'", host ? host : L"(null)");
                    CHECK(IHTMLLocation_get_pathname(loc, &path) == S_OK && path && wcsstr(path, L"sub/page.html") != NULL,
                          "IEFrame loc.pathname='%ls'", path ? path : L"(null)");
                    CHECK(IHTMLLocation_get_search(loc, &search) == S_OK && search && wcscmp(search, L"?q=1") == 0,
                          "IEFrame loc.search='%ls'", search ? search : L"(null)");
                    CHECK(IHTMLLocation_get_hash(loc, &hash) == S_OK && hash && wcscmp(hash, L"#sec") == 0,
                          "IEFrame loc.hash='%ls'", hash ? hash : L"(null)");
                    SysFreeString(proto); SysFreeString(host); SysFreeString(path);
                    SysFreeString(search); SysFreeString(hash);

                    /* Cancelled BeforeNavigate2 on put_hash must NOT leave mshtml location desynced */
                    IConnectionPointContainer *cpc = NULL;
                    if (IWebBrowser2_QueryInterface(wb, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc) {
                        IConnectionPoint *cp = NULL;
                        if (IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_DWebBrowserEvents2, &cp) == S_OK && cp) {
                            WbCancelSink sink = { &g_wbs_vtbl, 1, 1 };
                            DWORD cookie = 0;
                            if (IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie) == S_OK) {
                                BSTR bblk = SysAllocString(L"#blocked");
                                IHTMLLocation_put_hash(loc, bblk);
                                SysFreeString(bblk);
                                BSTR h2 = NULL;
                                CHECK(IHTMLLocation_get_hash(loc, &h2) == S_OK && h2 && wcscmp(h2, L"#sec") == 0,
                                      "IEFrame cancelled put_hash resynced hash='%ls'", h2 ? h2 : L"(null)");
                                SysFreeString(h2);
                                IConnectionPoint_Unadvise(cp, cookie);
                            }
                            IConnectionPoint_Release(cp);
                        }
                        IConnectionPointContainer_Release(cpc);
                    }
                    IHTMLLocation_Release(loc);
                }
                IHTMLWindow2_Release(win);
            }
            /* doc.open() + doc.close() clears HTML -> delegated DOM must also clear (no stale links) */
            IDispatch *tmpw = NULL;
            IHTMLDocument2_open(doc2, NULL, empty, empty, empty, &tmpw);
            if (tmpw) IDispatch_Release(tmpw);
            IHTMLDocument2_close(doc2);
            IHTMLElementCollection *links2 = NULL; LONG nlinks2 = -1;
            CHECK(IHTMLDocument2_get_links(doc2, &links2) == S_OK && links2 != NULL &&
                  IHTMLElementCollection_get_length(links2, &nlinks2) == S_OK && nlinks2 == 0,
                  "IEFrame empty doc.open/close cleared DOM links=%ld", (long)nlinks2);
            if (links2) IHTMLElementCollection_Release(links2);
            IHTMLDocument2_Release(doc2);
        }
        IDispatch_Release(disp);
    }
    IWebBrowser2_Release(wb);
}

/* ==========================================================================
 * 5. User32 WH_DEBUG hook firing before other hooks
 * ========================================================================== */
static int g_dbg_calls = 0;
static int g_cwp_calls = 0;
static int g_dbg_order_ok = 0;
static int g_dbg_suppress = 0;
static DWORD g_dbg_seen_tid = 0;
static DWORD g_dbg_seen_inst = 0;
static WPARAM g_dbg_seen_hook = 0;
static int g_dbg_seen_code = -1;

static LRESULT CALLBACK dbg_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && wp == WH_CALLWNDPROC && lp) {
        const DEBUGHOOKINFO *dhi = (const DEBUGHOOKINFO *)lp;
        const CWPSTRUCT *cwp = (const CWPSTRUCT *)dhi->lParam;
        if (cwp && cwp->message == WM_APP + 77) {
            g_dbg_calls++;
            if (g_cwp_calls == 0) g_dbg_order_ok = 1;
            g_dbg_seen_tid = dhi->idThread;
            g_dbg_seen_inst = dhi->idThreadInstaller;
            g_dbg_seen_hook = wp;
            g_dbg_seen_code = dhi->code;
            if (g_dbg_suppress) return 1;
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK cwp_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HC_ACTION && lp) {
        const CWPSTRUCT *cwp = (const CWPSTRUCT *)lp;
        if (cwp->message == WM_APP + 77) g_cwp_calls++;
    }
    return CallNextHookEx(NULL, code, wp, lp);
}
static LRESULT CALLBACK dbg_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 77) return 0x55AA;
    return DefWindowProcW(h, m, w, l);
}

static void test_wh_debug_hook(void)
{
    WNDCLASSW wc; memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = dbg_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitP0W3DbgHookWnd";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"dbg", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "WH_DEBUG CreateWindow");
    if (!h) return;

    DWORD tid = GetCurrentThreadId();
    HHOOK hcwp = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook_proc, NULL, tid);
    HHOOK hdbg = SetWindowsHookExW(WH_DEBUG, dbg_hook_proc, NULL, tid);
    CHECK(hcwp != NULL && hdbg != NULL, "SetWindowsHookExW(WH_CALLWNDPROC + WH_DEBUG)");

    /* Pass 1: WH_DEBUG returns 0 -> fires BEFORE WH_CALLWNDPROC, then WH_CALLWNDPROC runs */
    g_dbg_calls = g_cwp_calls = g_dbg_order_ok = g_dbg_suppress = 0;
    LRESULT r = SendMessageW(h, WM_APP + 77, 0x11, 0x22);
    CHECK(r == 0x55AA, "SendMessage result=%#lx", (unsigned long)r);
    CHECK(g_dbg_calls == 1 && g_cwp_calls == 1 && g_dbg_order_ok == 1,
          "WH_DEBUG pass-through dbg=%d cwp=%d order=%d", g_dbg_calls, g_cwp_calls, g_dbg_order_ok);
    CHECK(g_dbg_seen_hook == WH_CALLWNDPROC && g_dbg_seen_tid == tid && g_dbg_seen_inst == tid && g_dbg_seen_code == HC_ACTION,
          "DEBUGHOOKINFO fields hook=%lu tid=%lu inst=%lu code=%d",
          (unsigned long)g_dbg_seen_hook, (unsigned long)g_dbg_seen_tid, (unsigned long)g_dbg_seen_inst, g_dbg_seen_code);

    /* Pass 2: WH_DEBUG returns non-zero -> suppresses WH_CALLWNDPROC */
    g_dbg_calls = g_cwp_calls = 0; g_dbg_suppress = 1;
    r = SendMessageW(h, WM_APP + 77, 0x33, 0x44);
    CHECK(r == 0x55AA && g_dbg_calls == 1 && g_cwp_calls == 0,
          "WH_DEBUG suppression dbg=%d cwp=%d", g_dbg_calls, g_cwp_calls);

    UnhookWindowsHookEx(hdbg);
    UnhookWindowsHookEx(hcwp);
    DestroyWindow(h);
}

/* ==========================================================================
 * 6. RichEdit EM_DISPLAYBAND & ITextServices::TxGetDropTarget
 * ========================================================================== */
typedef struct ReHost ReHost;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ReHost *, const IID *, void **);
    ULONG (WINAPI *AddRef)(ReHost *);
    ULONG (WINAPI *Release)(ReHost *);
    HDC (RE_TC *TxGetDC)(ReHost *);
    INT (RE_TC *TxReleaseDC)(ReHost *, HDC);
    BOOL (RE_TC *TxShowScrollBar)(ReHost *, INT, BOOL);
    BOOL (RE_TC *TxEnableScrollBar)(ReHost *, INT, INT);
    BOOL (RE_TC *TxSetScrollRange)(ReHost *, INT, LONG, INT, BOOL);
    BOOL (RE_TC *TxSetScrollPos)(ReHost *, INT, INT, BOOL);
    void (RE_TC *TxInvalidateRect)(ReHost *, const RECT *, BOOL);
    void (RE_TC *TxViewChange)(ReHost *, BOOL);
    BOOL (RE_TC *TxCreateCaret)(ReHost *, HBITMAP, INT, INT);
    BOOL (RE_TC *TxShowCaret)(ReHost *, BOOL);
    BOOL (RE_TC *TxSetCaretPos)(ReHost *, INT, INT);
    BOOL (RE_TC *TxSetTimer)(ReHost *, UINT, UINT);
    void (RE_TC *TxKillTimer)(ReHost *, UINT);
    void (RE_TC *TxScrollWindowEx)(ReHost *, INT, INT, const RECT *, const RECT *, HRGN, RECT *, UINT);
    void (RE_TC *TxSetCapture)(ReHost *, BOOL);
    void (RE_TC *TxSetFocus)(ReHost *);
    void (RE_TC *TxSetCursor)(ReHost *, HCURSOR, BOOL);
    BOOL (RE_TC *TxScreenToClient)(ReHost *, POINT *);
    BOOL (RE_TC *TxClientToScreen)(ReHost *, POINT *);
    HRESULT (RE_TC *TxActivate)(ReHost *, LONG *);
    HRESULT (RE_TC *TxDeactivate)(ReHost *, LONG);
    HRESULT (RE_TC *TxGetClientRect)(ReHost *, RECT *);
    HRESULT (RE_TC *TxGetViewInset)(ReHost *, RECT *);
    HRESULT (RE_TC *TxGetCharFormat)(ReHost *, const void **);
    HRESULT (RE_TC *TxGetParaFormat)(ReHost *, const void **);
    COLORREF (RE_TC *TxGetSysColor)(ReHost *, int);
    HRESULT (RE_TC *TxGetBackStyle)(ReHost *, int *);
    HRESULT (RE_TC *TxGetMaxLength)(ReHost *, DWORD *);
    HRESULT (RE_TC *TxGetScrollBars)(ReHost *, DWORD *);
    HRESULT (RE_TC *TxGetPasswordChar)(ReHost *, WCHAR *);
    HRESULT (RE_TC *TxGetAcceleratorPos)(ReHost *, LONG *);
    HRESULT (RE_TC *TxGetExtent)(ReHost *, SIZEL *);
    HRESULT (RE_TC *OnTxCharFormatChange)(ReHost *, const void *);
    HRESULT (RE_TC *OnTxParaFormatChange)(ReHost *, const void *);
    HRESULT (RE_TC *TxGetPropertyBits)(ReHost *, DWORD, DWORD *);
    HRESULT (RE_TC *TxNotify)(ReHost *, DWORD, void *);
    HANDLE (RE_TC *TxImmGetContext)(ReHost *);
    void (RE_TC *TxImmReleaseContext)(ReHost *, HANDLE);
    HRESULT (RE_TC *TxGetSelectionBarWidth)(ReHost *, LONG *);
} ReHostVtbl;
struct ReHost { const ReHostVtbl *lpVtbl; LONG ref; RECT rc; };

static HRESULT WINAPI rh_qi(ReHost *s, const IID *i, void **o) { (void)i; *o = s; s->ref++; return S_OK; }
static ULONG WINAPI rh_ar(ReHost *s) { return (ULONG)++s->ref; }
static ULONG WINAPI rh_rl(ReHost *s) { return (ULONG)--s->ref; }
static HDC RE_TC rh_gdc(ReHost *s) { (void)s; return NULL; }
static INT RE_TC rh_rdc(ReHost *s, HDC d) { (void)s; (void)d; return 1; }
static BOOL RE_TC rh_ssb(ReHost *s, INT b, BOOL v) { (void)s; (void)b; (void)v; return TRUE; }
static BOOL RE_TC rh_esb(ReHost *s, INT b, INT a) { (void)s; (void)b; (void)a; return TRUE; }
static BOOL RE_TC rh_ssr(ReHost *s, INT b, LONG mn, INT mx, BOOL r) { (void)s; (void)b; (void)mn; (void)mx; (void)r; return TRUE; }
static BOOL RE_TC rh_ssp(ReHost *s, INT b, INT p, BOOL r) { (void)s; (void)b; (void)p; (void)r; return TRUE; }
static void RE_TC rh_inv(ReHost *s, const RECT *r, BOOL e) { (void)s; (void)r; (void)e; }
static void RE_TC rh_vc(ReHost *s, BOOL u) { (void)s; (void)u; }
static BOOL RE_TC rh_cc(ReHost *s, HBITMAP b, INT w, INT h) { (void)s; (void)b; (void)w; (void)h; return TRUE; }
static BOOL RE_TC rh_sc(ReHost *s, BOOL v) { (void)s; (void)v; return TRUE; }
static BOOL RE_TC rh_scp(ReHost *s, INT x, INT y) { (void)s; (void)x; (void)y; return TRUE; }
static BOOL RE_TC rh_st(ReHost *s, UINT i, UINT t) { (void)s; (void)i; (void)t; return TRUE; }
static void RE_TC rh_kt(ReHost *s, UINT i) { (void)s; (void)i; }
static void RE_TC rh_sw(ReHost *s, INT dx, INT dy, const RECT *a, const RECT *b, HRGN r, RECT *c, UINT f) { (void)s; (void)dx; (void)dy; (void)a; (void)b; (void)r; (void)c; (void)f; }
static void RE_TC rh_cap(ReHost *s, BOOL c) { (void)s; (void)c; }
static void RE_TC rh_foc(ReHost *s) { (void)s; }
static void RE_TC rh_cur(ReHost *s, HCURSOR c, BOOL t) { (void)s; (void)c; (void)t; }
static BOOL RE_TC rh_s2c(ReHost *s, POINT *p) { (void)s; (void)p; return TRUE; }
static BOOL RE_TC rh_c2s(ReHost *s, POINT *p) { (void)s; (void)p; return TRUE; }
static HRESULT RE_TC rh_act(ReHost *s, LONG *o) { (void)s; if (o) *o = 0; return S_OK; }
static HRESULT RE_TC rh_deact(ReHost *s, LONG n) { (void)s; (void)n; return S_OK; }
static HRESULT RE_TC rh_gcr(ReHost *s, RECT *r) { *r = s->rc; return S_OK; }
static HRESULT RE_TC rh_gvi(ReHost *s, RECT *r) { memset(r, 0, sizeof(*r)); return S_OK; }
static HRESULT RE_TC rh_gcf(ReHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static HRESULT RE_TC rh_gpf(ReHost *s, const void **p) { (void)s; *p = NULL; return E_NOTIMPL; }
static COLORREF RE_TC rh_gsc(ReHost *s, int i) { (void)s; return GetSysColor(i); }
static HRESULT RE_TC rh_gbs(ReHost *s, int *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC rh_gml(ReHost *s, DWORD *p) { (void)s; *p = 65536; return S_OK; }
static HRESULT RE_TC rh_gsb(ReHost *s, DWORD *p) { (void)s; *p = 0; return S_OK; }
static HRESULT RE_TC rh_gpwd(ReHost *s, WCHAR *p) { (void)s; *p = 0; return S_FALSE; }
static HRESULT RE_TC rh_gacc(ReHost *s, LONG *p) { (void)s; *p = -1; return S_OK; }
static HRESULT RE_TC rh_gext(ReHost *s, SIZEL *p) { (void)s; p->cx = 3000; p->cy = 1000; return S_OK; }
static HRESULT RE_TC rh_ocf(ReHost *s, const void *p) { (void)s; (void)p; return S_OK; }
static HRESULT RE_TC rh_opf(ReHost *s, const void *p) { (void)s; (void)p; return S_OK; }
static HRESULT RE_TC rh_gpb(ReHost *s, DWORD m, DWORD *b) { (void)s; *b = m & 0x3u; return S_OK; }
static HRESULT RE_TC rh_ntf(ReHost *s, DWORD n, void *p) { (void)s; (void)n; (void)p; return S_OK; }
static HANDLE RE_TC rh_igc(ReHost *s) { (void)s; return NULL; }
static void RE_TC rh_irc(ReHost *s, HANDLE h) { (void)s; (void)h; }
static HRESULT RE_TC rh_gsbw(ReHost *s, LONG *p) { (void)s; *p = 0; return S_OK; }
static const ReHostVtbl g_rh_vtbl = {
    rh_qi, rh_ar, rh_rl, rh_gdc, rh_rdc, rh_ssb, rh_esb, rh_ssr, rh_ssp, rh_inv, rh_vc,
    rh_cc, rh_sc, rh_scp, rh_st, rh_kt, rh_sw, rh_cap, rh_foc, rh_cur, rh_s2c, rh_c2s,
    rh_act, rh_deact, rh_gcr, rh_gvi, rh_gcf, rh_gpf, rh_gsc, rh_gbs, rh_gml, rh_gsb,
    rh_gpwd, rh_gacc, rh_gext, rh_ocf, rh_opf, rh_gpb, rh_ntf, rh_igc, rh_irc, rh_gsbw
};

typedef struct ReTS ReTS;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ReTS *, const IID *, void **);
    ULONG (WINAPI *AddRef)(ReTS *);
    ULONG (WINAPI *Release)(ReTS *);
    HRESULT (RE_TC *TxSendMessage)(ReTS *, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (RE_TC *TxDraw)(ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, RECT *, BOOL (WINAPI *)(DWORD), DWORD, LONG);
    HRESULT (RE_TC *TxGetHScroll)(ReTS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *TxGetVScroll)(ReTS *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_TC *OnTxSetCursor)(ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT);
    HRESULT (RE_TC *TxQueryHitPoint)(ReTS *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT, DWORD *);
    HRESULT (RE_TC *OnTxInPlaceActivate)(ReTS *, const RECT *);
    HRESULT (RE_TC *OnTxInPlaceDeactivate)(ReTS *);
    HRESULT (RE_TC *OnTxUIActivate)(ReTS *);
    HRESULT (RE_TC *OnTxUIDeactivate)(ReTS *);
    HRESULT (RE_TC *TxGetText)(ReTS *, BSTR *);
    HRESULT (RE_TC *TxSetText)(ReTS *, LPCWSTR);
    HRESULT (RE_TC *TxGetCurTargetX)(ReTS *, LONG *);
    HRESULT (RE_TC *TxGetBaseLinePos)(ReTS *, LONG *);
    HRESULT (RE_TC *TxGetNaturalSize)(ReTS *, DWORD, HDC, HDC, void *, DWORD, const SIZEL *, LONG *, LONG *);
    HRESULT (RE_TC *TxGetDropTarget)(ReTS *, IDropTarget **);
    HRESULT (RE_TC *OnTxPropertyBitsChange)(ReTS *, DWORD, DWORD);
    HRESULT (RE_TC *TxGetCachedSize)(ReTS *, DWORD *, DWORD *);
} ReTSVtbl;
struct ReTS { const ReTSVtbl *lpVtbl; };

/* Minimal IDataObject supplying CF_UNICODETEXT (plus re-entrant release & non-HGLOBAL STGMEDIUM test modes) */
typedef struct RelTrackUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int released;
} RelTrackUnk;
static HRESULT WINAPI rtu_qi(IUnknown *u, REFIID iid, void **out)
{ (void)u; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rtu_ar(IUnknown *u) { return (ULONG)InterlockedIncrement(&((RelTrackUnk *)u)->refs); }
static ULONG WINAPI rtu_rl(IUnknown *u)
{
    RelTrackUnk *r = (RelTrackUnk *)u;
    r->released++;
    return (ULONG)InterlockedDecrement(&r->refs);
}
static const IUnknownVtbl g_rtu_vtbl = { rtu_qi, rtu_ar, rtu_rl };

typedef struct TextDataObj {
    const IDataObjectVtbl *lpVtbl;
    LONG refs;
    const WCHAR *text;
    IDropTarget *drop_self_target;
    IUnknown *bad_tymed_unk;
} TextDataObj;
static HRESULT WINAPI td_qi(IDataObject *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) {
        i->lpVtbl->AddRef(i); *out = i; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI td_ar(IDataObject *i) { return (ULONG)InterlockedIncrement(&((TextDataObj *)i)->refs); }
static ULONG WINAPI td_rl(IDataObject *i) { return (ULONG)InterlockedDecrement(&((TextDataObj *)i)->refs); }
static HRESULT WINAPI td_qgd(IDataObject *i, FORMATETC *f)
{
    TextDataObj *t = (TextDataObj *)i;
    if (!f) return E_INVALIDARG;
    if (t->drop_self_target) {
        IDropTarget *dt = t->drop_self_target;
        t->drop_self_target = NULL;
        IDropTarget_Release(dt);
    }
    return (f->cfFormat == CF_UNICODETEXT && (f->tymed & TYMED_HGLOBAL)) ? S_OK : DV_E_FORMATETC;
}
static HRESULT WINAPI td_gd(IDataObject *i, FORMATETC *f, STGMEDIUM *m)
{
    TextDataObj *t = (TextDataObj *)i;
    if (!f || !m) return E_INVALIDARG;
    if (t->drop_self_target) {
        IDropTarget *dt = t->drop_self_target;
        t->drop_self_target = NULL;
        IDropTarget_Release(dt);
    }
    if (f->cfFormat != CF_UNICODETEXT || !(f->tymed & TYMED_HGLOBAL)) return DV_E_FORMATETC;
    if (t->bad_tymed_unk) {
        m->tymed = TYMED_ISTREAM;
        m->pstm = NULL;
        m->pUnkForRelease = t->bad_tymed_unk;
        return S_OK;
    }
    size_t bytes = (wcslen(t->text) + 1) * sizeof(WCHAR);
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!g) return E_OUTOFMEMORY;
    void *p = GlobalLock(g);
    memcpy(p, t->text, bytes);
    GlobalUnlock(g);
    m->tymed = TYMED_HGLOBAL;
    m->hGlobal = g;
    m->pUnkForRelease = NULL;
    return S_OK;
}
static HRESULT WINAPI td_gdh(IDataObject *i, FORMATETC *f, STGMEDIUM *m) { (void)i; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI td_gcfe(IDataObject *i, FORMATETC *a, FORMATETC *b) { (void)i; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI td_sd(IDataObject *i, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)i; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI td_efe(IDataObject *i, DWORD d, IEnumFORMATETC **o) { (void)i; (void)d; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_da(IDataObject *i, FORMATETC *f, DWORD a, IAdviseSink *s, DWORD *c) { (void)i; (void)f; (void)a; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI td_dua(IDataObject *i, DWORD c) { (void)i; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI td_eda(IDataObject *i, IEnumSTATDATA **o) { (void)i; if (o) *o = NULL; return E_NOTIMPL; }
static const IDataObjectVtbl g_td_vtbl = { td_qi, td_ar, td_rl, td_gd, td_gdh, td_qgd, td_gcfe, td_sd, td_efe, td_da, td_dua, td_eda };

static void test_richedit_p0(void)
{
    HMODULE m = LoadLibraryA("riched20.dll");
    CHECK(m != NULL, "LoadLibrary(riched20.dll)");
    if (!m) return;

    /* 6A. EM_DISPLAYBAND rendering into a memory DIB */
    HWND re = CreateWindowExW(0, L"RichEdit20W", L"BandPrintTest", WS_POPUP | ES_MULTILINE,
                              0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(re != NULL, "CreateWindow(RichEdit20W)");
    if (re) {
        HDC memdc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi; memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 160;
        bmi.bmiHeader.biHeight = -64;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        DWORD *bits = NULL;
        HBITMAP dib = CreateDIBSection(memdc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        CHECK(memdc && dib && bits, "CreateDIBSection for EM_DISPLAYBAND");
        if (memdc && dib && bits) {
            HGDIOBJ old = SelectObject(memdc, dib);
            for (int i = 0; i < 160 * 64; i++) bits[i] = 0x00FFFFFFu;

            FORMATRANGE fr; memset(&fr, 0, sizeof(fr));
            fr.hdc = memdc;
            fr.hdcTarget = memdc;
            fr.rc.right = 160 * 15;   /* 160 px at 96 dpi in twips */
            fr.rc.bottom = 64 * 15;
            fr.rcPage = fr.rc;
            fr.chrg.cpMin = 0;
            fr.chrg.cpMax = -1;
            /* Win11 26100 S136-RP-05: EM_DISPLAYBAND returns 1 on NULL and pre-EM_FORMATRANGE */
            CHECK(SendMessageW(re, EM_DISPLAYBAND, 0, 0) == 1, "EM_DISPLAYBAND(NULL) returns 1");
            RECT band = fr.rc;
            CHECK(SendMessageW(re, EM_DISPLAYBAND, 0, (LPARAM)&band) == 1, "EM_DISPLAYBAND pre-FORMATRANGE returns 1");

            LRESULT end_cp = SendMessageW(re, EM_FORMATRANGE, 0 /* measure only */, (LPARAM)&fr);
            CHECK(end_cp > 0, "EM_FORMATRANGE measure returned %ld", (long)end_cp);

            LRESULT ok = SendMessageW(re, EM_DISPLAYBAND, 0, (LPARAM)&band);
            CHECK(ok == 1, "EM_DISPLAYBAND expected 1, got %ld", (long)ok);
            int ink = 0;
            for (int i = 0; i < 160 * 64; i++) if ((bits[i] & 0x00FFFFFFu) != 0x00FFFFFFu) ink++;
            CHECK(ink > 0, "EM_DISPLAYBAND painted ink=%d pixels", ink);

            /* Page 2 (chrg.cpMin > 0): line 1 blank spaces -> 0 ink; line 2 "MMMMMM" -> ink > 0 */
            SetWindowTextW(re, L"   \r\nMMMMMM");
            fr.rc.bottom = 18 * 15; /* 1 line tall */
            fr.rcPage = fr.rc;
            fr.chrg.cpMin = 0; fr.chrg.cpMax = -1;
            LRESULT cp1 = SendMessageW(re, EM_FORMATRANGE, 0, (LPARAM)&fr);
            for (int i = 0; i < 160 * 64; i++) bits[i] = 0x00FFFFFFu;
            band = fr.rc;
            SendMessageW(re, EM_DISPLAYBAND, 0, (LPARAM)&band);
            int ink1 = 0;
            for (int i = 0; i < 160 * 64; i++) if ((bits[i] & 0x00FFFFFFu) != 0x00FFFFFFu) ink1++;
            fr.chrg.cpMin = (LONG)cp1; fr.chrg.cpMax = -1;
            LRESULT cp2 = SendMessageW(re, EM_FORMATRANGE, 0, (LPARAM)&fr);
            for (int i = 0; i < 160 * 64; i++) bits[i] = 0x00FFFFFFu;
            SendMessageW(re, EM_DISPLAYBAND, 0, (LPARAM)&band);
            int ink2 = 0;
            for (int i = 0; i < 160 * 64; i++) if ((bits[i] & 0x00FFFFFFu) != 0x00FFFFFFu) ink2++;
            CHECK(cp1 > 0 && cp2 > cp1 && ink1 == 0 && ink2 > 0,
                  "EM_DISPLAYBAND page 2 cpMin>0 cp1=%ld cp2=%ld ink1=%d ink2=%d", (long)cp1, (long)cp2, ink1, ink2);

            SelectObject(memdc, old);
            DeleteObject(dib);
        }
        if (memdc) DeleteDC(memdc);
        DestroyWindow(re);
    }

    /* 6B. ITextServices::TxGetDropTarget */
    const IID *pTS = (const IID *)GetProcAddress(m, "IID_ITextServices");
    HRESULT (WINAPI *pCTS)(IUnknown *, void *, IUnknown **) = (void *)GetProcAddress(m, "CreateTextServices");
    CHECK(pTS && pCTS, "riched20 IID_ITextServices + CreateTextServices");
    if (pTS && pCTS) {
        ReHost host = { &g_rh_vtbl, 1, { 0, 0, 200, 80 } };
        IUnknown *unk = NULL;
        CHECK(pCTS(NULL, &host, &unk) == S_OK && unk != NULL, "CreateTextServices");
        if (unk) {
            ReTS *ts = NULL;
            CHECK(unk->lpVtbl->QueryInterface(unk, pTS, (void **)&ts) == S_OK && ts != NULL, "QI ITextServices");
            if (ts) {
                /* Win11 26100 S136-RP-05: TxGetDropTarget(NULL) -> E_INVALIDARG (0x80070057) */
                CHECK(ts->lpVtbl->TxGetDropTarget(ts, NULL) == E_INVALIDARG, "TxGetDropTarget(NULL) -> E_INVALIDARG");
                IDropTarget *dt = NULL;
                HRESULT hr = ts->lpVtbl->TxGetDropTarget(ts, &dt);
                CHECK(hr == S_OK && dt != NULL, "TxGetDropTarget hr=%#lx dt=%p", (unsigned long)hr, (void *)dt);
                if (dt) {
                    TextDataObj dobj = { &g_td_vtbl, 1, L"DroppedText!", NULL, NULL };
                    POINTL pt = { 10, 10 };
                    DWORD eff = DROPEFFECT_COPY | DROPEFFECT_MOVE;
                    CHECK(IDropTarget_DragEnter(dt, (IDataObject *)&dobj, 0, pt, &eff) == S_OK && eff != DROPEFFECT_NONE,
                          "IDropTarget::DragEnter eff=%lu", (unsigned long)eff);
                    eff = DROPEFFECT_COPY | DROPEFFECT_MOVE;
                    CHECK(IDropTarget_DragOver(dt, 0, pt, &eff) == S_OK && eff != DROPEFFECT_NONE,
                          "IDropTarget::DragOver eff=%lu", (unsigned long)eff);
                    eff = DROPEFFECT_COPY;
                    CHECK(IDropTarget_Drop(dt, (IDataObject *)&dobj, 0, pt, &eff) == S_OK && eff == DROPEFFECT_COPY,
                          "IDropTarget::Drop eff=%lu", (unsigned long)eff);
                    BSTR txt = NULL;
                    CHECK(ts->lpVtbl->TxGetText(ts, &txt) == S_OK && txt && wcsstr(txt, L"DroppedText!") != NULL,
                          "TxGetText after Drop='%ls'", txt ? txt : L"(null)");
                    if (txt) SysFreeString(txt);

                    /* Non-HGLOBAL STGMEDIUM returned with S_OK MUST still release pUnkForRelease */
                    RelTrackUnk rtu = { &g_rtu_vtbl, 1, 0 };
                    TextDataObj bad_stg = { &g_td_vtbl, 1, L"X", NULL, (IUnknown *)&rtu };
                    eff = DROPEFFECT_COPY;
                    CHECK(IDropTarget_Drop(dt, (IDataObject *)&bad_stg, 0, pt, &eff) == S_OK && rtu.released == 1,
                          "IDropTarget::Drop non-HGLOBAL STGMEDIUM released=%d", rtu.released);

                    /* Re-entrant Release during DragEnter must stay alive via self-pin */
                    TextDataObj reent = { &g_td_vtbl, 1, L"Y", dt, NULL };
                    eff = DROPEFFECT_COPY;
                    CHECK(IDropTarget_DragEnter(dt, (IDataObject *)&reent, 0, pt, &eff) == S_OK,
                          "IDropTarget::DragEnter re-entrant Release survived");
                    /* dt was already released inside QueryGetData */
                }
                ts->lpVtbl->Release(ts);
            }
            unk->lpVtbl->Release(unk);
        }
    }
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* Start loopback HTTP server for XHR (3 reqs: /hello, /slow, /echo) + IEFrame (1 req) */
    HttpSrvCtx srv;
    memset(&srv, 0, sizeof(srv));
    srv.max_reqs = 4;
    srv.release_slow = CreateEventW(NULL, TRUE, FALSE, NULL);
    srv.listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(srv.listen_sock, (struct sockaddr *)&sa, sizeof(sa));
    listen(srv.listen_sock, 4);
    int slen = sizeof(sa); getsockname(srv.listen_sock, (struct sockaddr *)&sa, &slen);
    srv.port = ntohs(sa.sin_port);
    HANDLE srv_th = CreateThread(NULL, 0, http_srv_thread, &srv, 0, NULL);

    test_odbc32_forwarding();
    test_ft_xmlhttp60(srv.port, &srv);
    test_activescript_addtypelib();
    test_wmi_p0();
    test_ieframe_delegation(srv.port);
    test_wh_debug_hook();
    test_richedit_p0();

    if (srv.release_slow) SetEvent(srv.release_slow);
    closesocket(srv.listen_sock);
    if (srv_th) { WaitForSingleObject(srv_th, 1000); CloseHandle(srv_th); }
    if (srv.release_slow) CloseHandle(srv.release_slow);
    CoUninitialize();
    WSACleanup();

    if (g_fail) {
        fprintf(stderr, "TEST_STUBS_P0_W3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_STUBS_P0_W3_1440 OK\n");
    return 0;
}
