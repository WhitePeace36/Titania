/*
 * Topic 439: P2-4 Accounts & Security 100% REAL-Wine & 0-Stub Closure test.
 * Covers: wldap32 (61 aliases), mpr (25), credui (12), cryptui (15), authz (7),
 * ntdsapi (10+5), ncrypt (7), srvcli (9), netapi32 (1), davclnt (2), scardsvr (1),
 * kerberos (2), msv1_0 (2), schannel (2), wtsapi32 (3), winscard (1).
 */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, #cond, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. wldap32 (61 unsuffixed aliases) ---- */
static void test_wldap32(void)
{
    HMODULE m = LoadLibraryA("wldap32.dll");
    CHECK(m != NULL);
    if (!m) return;

    static const char *const aliases[61] = {
        "cldap_open", "ldap_add", "ldap_add_ext", "ldap_add_ext_s", "ldap_add_s",
        "ldap_bind", "ldap_bind_s", "ldap_compare", "ldap_compare_ext", "ldap_compare_ext_s",
        "ldap_compare_s", "ldap_control_free", "ldap_controls_free", "ldap_count_values",
        "ldap_create_page_control", "ldap_create_sort_control", "ldap_delete", "ldap_delete_ext",
        "ldap_delete_ext_s", "ldap_delete_s", "ldap_dn2ufn", "ldap_err2string",
        "ldap_escape_filter_element", "ldap_explode_dn", "ldap_extended_operation",
        "ldap_first_attribute", "ldap_free_controls", "ldap_get_dn", "ldap_get_option",
        "ldap_get_values", "ldap_get_values_len", "ldap_init", "ldap_memfree",
        "ldap_modify", "ldap_modify_ext", "ldap_modify_ext_s", "ldap_modify_s",
        "ldap_modrdn", "ldap_modrdn2", "ldap_modrdn2_s", "ldap_modrdn_s",
        "ldap_next_attribute", "ldap_open", "ldap_parse_page_control", "ldap_parse_reference",
        "ldap_parse_result", "ldap_parse_sort_control", "ldap_rename_ext", "ldap_rename_ext_s",
        "ldap_search", "ldap_search_ext", "ldap_search_ext_s", "ldap_search_init_page",
        "ldap_search_s", "ldap_search_st", "ldap_set_option", "ldap_simple_bind",
        "ldap_simple_bind_s", "ldap_sslinit", "ldap_ufn2dn", "ldap_value_free"
    };
    for (int i = 0; i < 61; i++) {
        FARPROC p = GetProcAddress(m, aliases[i]);
        CHECK(p != NULL);
    }

    typedef char *(__cdecl *err2str_t)(ULONG);
    typedef ULONG (__cdecl *esc_t)(char *, ULONG, char *, ULONG);
    typedef char *(__cdecl *dn2ufn_t)(char *);
    typedef void  (__cdecl *memfree_t)(char *);
    typedef char **(__cdecl *explode_t)(char *, ULONG);
    typedef ULONG (__cdecl *valfree_t)(char **);
    typedef ULONG (__cdecl *cntval_t)(char **);

    err2str_t pErr = (err2str_t)(void *)GetProcAddress(m, "ldap_err2string");
    esc_t     pEsc = (esc_t)(void *)GetProcAddress(m, "ldap_escape_filter_element");
    dn2ufn_t  pUfn = (dn2ufn_t)(void *)GetProcAddress(m, "ldap_dn2ufn");
    memfree_t pMf  = (memfree_t)(void *)GetProcAddress(m, "ldap_memfree");
    explode_t pExp = (explode_t)(void *)GetProcAddress(m, "ldap_explode_dn");
    valfree_t pVf  = (valfree_t)(void *)GetProcAddress(m, "ldap_value_free");
    cntval_t  pCnt = (cntval_t)(void *)GetProcAddress(m, "ldap_count_values");

    CHECK(pErr && pErr(0) && strstr(pErr(0), "Success"));
    char dst[64] = {0};
    char src[] = "a*b(c)";
    CHECK(pEsc && pEsc(src, 6, dst, sizeof(dst)) == 0 && strstr(dst, "\\2A"));
    char dn[] = "CN=Alice,OU=Users,DC=corp,DC=local";
    char *ufn = pUfn ? pUfn(dn) : NULL;
    CHECK(ufn && strstr(ufn, "Alice"));
    if (ufn && pMf) pMf(ufn);
    char **parts = pExp ? pExp(dn, 0) : NULL;
    CHECK(parts && pCnt && pCnt(parts) == 4);
    if (parts && pVf) CHECK(pVf(parts) == 0);
}

/* ---- 2. mpr (25 exports) ---- */
static void test_mpr(void)
{
    HMODULE m = LoadLibraryA("mpr.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef DWORD (WINAPI *get_ph_t)(ULONG_PTR *);
    typedef DWORD (WINAPI *get_pn_t)(ULONG_PTR, LPCSTR *);
    typedef DWORD (WINAPI *set_ee_t)(DWORD, LPSTR);
    typedef void  (WINAPI *set_ct_t)(LPSTR);
    typedef DWORD (WINAPI *get_le_t)(DWORD *, LPSTR, DWORD, LPSTR, DWORD);
    typedef DWORD (WINAPI *copy_s_t)(LPCSTR, void *, DWORD *);
    typedef DWORD (WINAPI *dev_gn_t)(LPSTR, DWORD *, DWORD *);
    typedef DWORD (WINAPI *dev_gs_t)(DWORD, DWORD, LPSTR, DWORD *);
    typedef DWORD (WINAPI *not_reg_t)(DWORD, void *);
    typedef void *(WINAPI *not_ctx_t)(void *);
    typedef DWORD (WINAPI *authdlg_t)(void *);
    typedef DWORD (WINAPI *pwd_get_w_t)(LPCWSTR, DWORD, DWORD *);
    typedef DWORD (WINAPI *pwd_set_w_t)(LPCWSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pwd_get_a_t)(LPCSTR, DWORD, DWORD *);
    typedef DWORD (WINAPI *pwd_set_a_t)(LPCSTR, DWORD, DWORD);
    typedef DWORD (WINAPI *pwd_chg_a_t)(LPCSTR, HWND, DWORD, void *);
    typedef DWORD (WINAPI *pwd_chg_w_t)(LPCWSTR, HWND, DWORD, void *);
    typedef DWORD (WINAPI *cache_pw_t)(LPSTR, WORD, LPSTR, WORD, BYTE, WORD);
    typedef DWORD (WINAPI *logon_a_t)(LPCSTR, HWND);
    typedef DWORD (WINAPI *logon_w_t)(LPCWSTR, HWND);
    typedef DWORD (WINAPI *verify_a_t)(LPCSTR, BOOL *);
    typedef DWORD (WINAPI *verify_w_t)(LPCWSTR, BOOL *);
    typedef DWORD (WINAPI *errtxt_w_t)(LPWSTR, DWORD *, DWORD, DWORD);

    get_ph_t    pPh    = (get_ph_t)(void *)GetProcAddress(m, "NPSGetProviderHandleA");
    get_pn_t    pPn    = (get_pn_t)(void *)GetProcAddress(m, "NPSGetProviderNameA");
    get_pn_t    pSn    = (get_pn_t)(void *)GetProcAddress(m, "NPSGetSectionNameA");
    set_ee_t    pSee   = (set_ee_t)(void *)GetProcAddress(m, "NPSSetExtendedErrorA");
    set_ct_t    pSct   = (set_ct_t)(void *)GetProcAddress(m, "NPSSetCustomTextA");
    get_le_t    pGle   = (get_le_t)(void *)GetProcAddress(m, "WNetGetLastErrorA");
    copy_s_t    pCpy   = (copy_s_t)(void *)GetProcAddress(m, "NPSCopyStringA");
    dev_gn_t    pDgn   = (dev_gn_t)(void *)GetProcAddress(m, "NPSDeviceGetNumberA");
    dev_gs_t    pDgs   = (dev_gs_t)(void *)GetProcAddress(m, "NPSDeviceGetStringA");
    not_reg_t   pNreg  = (not_reg_t)(void *)GetProcAddress(m, "NPSNotifyRegisterA");
    not_ctx_t   pNctx  = (not_ctx_t)(void *)GetProcAddress(m, "NPSNotifyGetContextA");
    authdlg_t   pAdlg  = (authdlg_t)(void *)GetProcAddress(m, "NPSAuthenticationDialogA");
    pwd_get_w_t pPgW   = (pwd_get_w_t)(void *)GetProcAddress(m, "PwdGetPasswordStatusW");
    pwd_set_w_t pPsW   = (pwd_set_w_t)(void *)GetProcAddress(m, "PwdSetPasswordStatusW");
    pwd_get_a_t pPgA   = (pwd_get_a_t)(void *)GetProcAddress(m, "PwdGetPasswordStatusA");
    pwd_set_a_t pPsA   = (pwd_set_a_t)(void *)GetProcAddress(m, "PwdSetPasswordStatusA");
    pwd_chg_a_t pPcA   = (pwd_chg_a_t)(void *)GetProcAddress(m, "PwdChangePasswordA");
    pwd_chg_w_t pPcW   = (pwd_chg_w_t)(void *)GetProcAddress(m, "PwdChangePasswordW");
    cache_pw_t  pCpw   = (cache_pw_t)(void *)GetProcAddress(m, "WNetCachePassword");
    logon_a_t   pLonA  = (logon_a_t)(void *)GetProcAddress(m, "WNetLogonA");
    logon_w_t   pLonW  = (logon_w_t)(void *)GetProcAddress(m, "WNetLogonW");
    logon_a_t   pLofA  = (logon_a_t)(void *)GetProcAddress(m, "WNetLogoffA");
    logon_w_t   pLofW  = (logon_w_t)(void *)GetProcAddress(m, "WNetLogoffW");
    verify_a_t  pVerA  = (verify_a_t)(void *)GetProcAddress(m, "WNetVerifyPasswordA");
    verify_w_t  pVerW  = (verify_w_t)(void *)GetProcAddress(m, "WNetVerifyPasswordW");
    errtxt_w_t  pEtxtW = (errtxt_w_t)(void *)GetProcAddress(m, "MultinetGetErrorTextW");

    CHECK(pPh && pPn && pSn && pSee && pSct && pGle && pCpy && pDgn && pDgs && pNreg && pNctx && pAdlg);
    CHECK(pPgW && pPsW && pPgA && pPsA && pPcA && pPcW && pCpw && pLonA && pLonW && pLofA && pLofW && pVerA && pVerW && pEtxtW);
    if (!pPh || !pPn || !pSn || !pSee || !pGle || !pCpy || !pDgn || !pDgs) return;

    ULONG_PTR hProv = 0;
    CHECK(pPh(&hProv) == 0 && hProv != 0);
    LPCSTR pname = NULL, sname = NULL;
    CHECK(pPn(hProv, &pname) == 0 && pname && !strcmp(pname, "Microsoft Windows Network"));
    CHECK(pSn(hProv, &sname) == 0 && sname && !strcmp(sname, "LanmanWorkstation"));
    CHECK(pPn(0x1234, &pname) == ERROR_INVALID_HANDLE);

    CHECK(pSee(4242, (LPSTR)"custom mpr err") == 0);
    DWORD ecode = 0; char ebuf[64] = {0}, pbuf[64] = {0};
    CHECK(pGle(&ecode, ebuf, sizeof(ebuf), pbuf, sizeof(pbuf)) == 0 && ecode == 4242 && !strcmp(ebuf, "custom mpr err"));
    pSct((LPSTR)"custom text");

    char cbuf[16] = {0}; DWORD csz = 3;
    CHECK(pCpy("hello", cbuf, &csz) == ERROR_MORE_DATA && csz == 6);
    CHECK(pCpy("hello", cbuf, &csz) == 0 && !strcmp(cbuf, "hello"));

    DWORD dnum = 99, dtype = 99;
    CHECK(pDgn((LPSTR)"z:", &dnum, &dtype) == 0 && dnum == 25 && dtype == 1);
    CHECK(pDgn((LPSTR)"LPT3:", &dnum, &dtype) == 0 && dnum == 2 && dtype == 2);
    CHECK(pDgn((LPSTR)"BAD", &dnum, &dtype) == 1200 /* WN_BAD_LOCALNAME */);
    DWORD dsz = sizeof(cbuf);
    CHECK(pDgs(25, 1, cbuf, &dsz) == 0 && !strcmp(cbuf, "Z:"));
    dsz = sizeof(cbuf);
    CHECK(pDgs(2, 2, cbuf, &dsz) == 0 && !strcmp(cbuf, "LPT3:"));

    CHECK(pNreg(1, (void *)test_mpr) == 0);
    CHECK(pNctx((void *)test_mpr) != NULL);
    CHECK(pNctx((void *)test_wldap32) == NULL);
    CHECK(pAdlg(NULL) == ERROR_INVALID_ADDRESS);

    DWORD st = 99;
    CHECK(pPsW(L"TestProv", 3, 0x55AA) == 0);
    CHECK(pPgW(L"TestProv", 3, &st) == 0 && st == 0x55AA);
    CHECK(pPsA("TestProv", 4, 0x1234) == 0);
    CHECK(pPgA("TestProv", 4, &st) == 0 && st == 0x1234);
    CHECK(pPcA("TestProv", NULL, 0, NULL) == ERROR_CANCELLED);
    CHECK(pPcW(L"TestProv", NULL, 0, NULL) == ERROR_CANCELLED);

    CHECK(pCpw((LPSTR)"\\\\srv\\share", 11, (LPSTR)"secret", 6, 1, 0) == 0);
    CHECK(pCpw((LPSTR)"", 0, (LPSTR)"pw", 2, 1, 0) == ERROR_INVALID_PARAMETER);

    CHECK(pLonA(NULL, NULL) == 1222 /* WN_NO_NETWORK */);
    CHECK(pLonW(L"UnknownNet", NULL) == 1204 /* WN_BAD_PROVIDER */);
    CHECK(pLofA(NULL, NULL) == 1222);
    CHECK(pLofW(L"Microsoft Windows Network", NULL) == 1222);
    BOOL match = TRUE;
    CHECK(pVerA("pw", &match) == 1222 && match == FALSE);
    match = TRUE;
    CHECK(pVerW(L"pw", &match) == 1222 && match == FALSE);
    CHECK(pVerA("pw", NULL) == ERROR_INVALID_ADDRESS);

    WCHAR et[16] = {0}; DWORD esz = 16;
    CHECK(pEtxtW(et, &esz, 0, 0) == 0);
}

/* ---- 3. credui (12 exports) ---- */
static void test_credui(void)
{
    HMODULE m = LoadLibraryA("credui.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef BOOL  (WINAPI *init_c_t)(void);
    typedef DWORD (WINAPI *parse_t)(LPCWSTR, LPWSTR, ULONG, LPWSTR, ULONG);
    typedef BOOL  (WINAPI *pack_t)(DWORD, LPWSTR, LPWSTR, BYTE *, DWORD *);
    typedef BOOL  (WINAPI *unpack_t)(DWORD, void *, DWORD, LPWSTR, DWORD *, LPWSTR, DWORD *, LPWSTR, DWORD *);
    typedef DWORD (WINAPI *confirm_t)(LPCWSTR, BOOL);
    typedef DWORD (WINAPI *store_w_t)(LPCWSTR, LPCWSTR, LPCWSTR, BOOL);
    typedef DWORD (WINAPI *store_a_t)(LPCSTR, LPCSTR, LPCSTR, BOOL);
    typedef DWORD (WINAPI *read_w_t)(LPCWSTR, LPWSTR *);
    typedef DWORD (WINAPI *read_a_t)(LPCSTR, LPSTR *);
    typedef ULONG (WINAPI *sspi_p_t)(LPCWSTR, void *, DWORD, LPCWSTR, void *, void **, BOOL *, DWORD);

    init_c_t  pInit   = (init_c_t)(void *)GetProcAddress(m, "CredUIInitControls");
    parse_t   pParse  = (parse_t)(void *)GetProcAddress(m, "CredUIParseUserNameW");
    pack_t    pPack   = (pack_t)(void *)GetProcAddress(m, "CredPackAuthenticationBufferW");
    unpack_t  pUnpack = (unpack_t)(void *)GetProcAddress(m, "CredUnPackAuthenticationBufferW");
    confirm_t pConf   = (confirm_t)(void *)GetProcAddress(m, "CredUIConfirmCredentialsW");
    store_w_t pStW    = (store_w_t)(void *)GetProcAddress(m, "CredUIStoreSSOCredW");
    store_a_t pStA    = (store_a_t)(void *)GetProcAddress(m, "CredUIStoreSSOCredA");
    read_w_t  pRdW    = (read_w_t)(void *)GetProcAddress(m, "CredUIReadSSOCredW");
    read_a_t  pRdA    = (read_a_t)(void *)GetProcAddress(m, "CredUIReadSSOCredA");
    sspi_p_t  pSspi   = (sspi_p_t)(void *)GetProcAddress(m, "SspiPromptForCredentialsW");
    CHECK(pInit && pParse && pPack && pUnpack && pConf && pStW && pStA && pRdW && pRdA && pSspi);
    CHECK(GetProcAddress(m, "CredUIPromptForCredentialsW") != NULL);
    CHECK(GetProcAddress(m, "CredUIPromptForWindowsCredentialsW") != NULL);
    if (!pInit || !pParse || !pPack || !pUnpack || !pStW || !pRdW || !pRdA || !pSspi) return;

    CHECK(pInit() == TRUE);

    WCHAR u[64], d[64];
    CHECK(pParse(L"CORP\\alice", u, 64, d, 64) == 0 && !wcscmp(u, L"alice") && !wcscmp(d, L"CORP"));
    CHECK(pParse(L"bob@example.com", u, 64, d, 64) == 0 && !wcscmp(u, L"bob") && !wcscmp(d, L"example.com"));
    CHECK(pParse(L"charlie", u, 64, d, 64) == 0 && !wcscmp(u, L"charlie") && d[0] == 0);
    CHECK(pParse(L"CORP\\alice", u, 3, d, 64) == ERROR_INSUFFICIENT_BUFFER);
    CHECK(pParse(L"\\bad", u, 64, d, 64) == ERROR_INVALID_ACCOUNT_NAME);
    CHECK(pParse(NULL, u, 64, d, 64) == ERROR_INVALID_PARAMETER);

    DWORD cb = 0;
    SetLastError(0);
    CHECK(!pPack(0, (LPWSTR)L"ACME\\jdoe", (LPWSTR)L"s3cr3t!", NULL, &cb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cb > 0);
    BYTE *buf = (BYTE *)malloc(cb);
    CHECK(buf && pPack(0, (LPWSTR)L"ACME\\jdoe", (LPWSTR)L"s3cr3t!", buf, &cb));

    WCHAR uo[64] = {0}, do_[64] = {0}, po[64] = {0};
    DWORD ul = 64, dl = 64, pl = 64;
    CHECK(pUnpack(0, buf, cb, uo, &ul, do_, &dl, po, &pl));
    CHECK(!wcscmp(uo, L"ACME\\jdoe") && !wcscmp(do_, L"") && !wcscmp(po, L"s3cr3t!"));
    /* Without domain out-param -> combines DOMAIN\user */
    ul = 64; pl = 64;
    CHECK(pUnpack(0, buf, cb, uo, &ul, NULL, NULL, po, &pl));
    CHECK(!wcscmp(uo, L"ACME\\jdoe") && !wcscmp(po, L"s3cr3t!"));
    /* Invalid flags */
    SetLastError(0);
    CHECK(!pPack(0x8000, (LPWSTR)L"a", (LPWSTR)L"b", buf, &cb) && GetLastError() == ERROR_INVALID_FLAGS);
    free(buf);

    CHECK(pConf(NULL, TRUE) == ERROR_INVALID_PARAMETER);
    CHECK(pConf(L"nonexistent-target-439", TRUE) == ERROR_NOT_FOUND);

    CHECK(pStW(L"realm439", L"sso_user", L"sso_pw", FALSE) == 0);
    LPWSTR ssoW = NULL;
    CHECK(pRdW(L"realm439", &ssoW) == 0 && ssoW && !wcscmp(ssoW, L"sso_user"));
    if (ssoW) LocalFree(ssoW);
    LPSTR ssoA = NULL;
    CHECK(pRdA("realm439", &ssoA) == 0 && ssoA && !strcmp(ssoA, "sso_user"));
    if (ssoA) LocalFree(ssoA);
    CHECK(pStA("realmA439", "ansi_user", "pw", FALSE) == 0);
    ssoA = NULL;
    CHECK(pRdA("realmA439", &ssoA) == 0 && ssoA && !strcmp(ssoA, "ansi_user"));
    if (ssoA) LocalFree(ssoA);
    CHECK(pRdW(L"missing_realm", &ssoW) == ERROR_NOT_FOUND);

    void *outId = NULL; BOOL save = TRUE;
    CHECK(pSspi(L"srv", NULL, 0, L"BogusPkg", NULL, &outId, &save, 0) == 1364 /* ERROR_NO_SUCH_PACKAGE */);
    CHECK(pSspi(L"srv", NULL, 0, L"NTLM", NULL, &outId, &save, 0) == ERROR_CANCELLED && !save);
}

/* ---- 4. cryptui (15 exports) ---- */
static int g_cert_filter_hits = 0;
static BOOL WINAPI test_cert_filter(PCCERT_CONTEXT cert, BOOL *initSel, void *arg)
{
    (void)cert; (void)initSel;
    /* L3 regression: mutating caller store array during callback must not affect enumeration */
    if (arg) *(HCERTSTORE *)arg = NULL;
    g_cert_filter_hits++;
    return TRUE;
}

#pragma pack(push, 8)
typedef struct {
    DWORD dwSize;
    DWORD dwSubjectChoice;
    union { LPCWSTR pwszFileName; PCCERT_CONTEXT pCertContext; HCERTSTORE hCertStore; };
    DWORD dwFlags;
    LPCWSTR pwszPassword;
} T_CRYPTUI_IMPORT_SRC;

typedef struct {
    DWORD dwSize;
    LPCWSTR pwszExportFileName;
    DWORD dwSubjectChoice;
    union { PCCERT_CONTEXT pCertContext; HCERTSTORE hCertStore; };
    DWORD cStores;
    HCERTSTORE *rghStores;
} T_CRYPTUI_EXPORT_INFO;

typedef struct {
    DWORD dwSize;
    DWORD dwExportFormat;
    BOOL  fExportChain;
    BOOL  fExportPrivateKeys;
    LPCWSTR pwszPassword;
    BOOL  fStrongEncryption;
} T_CRYPTUI_EXPORT_CERT_INFO;

typedef struct {
    DWORD dwSize;
    HWND hwndParent;
    DWORD dwFlags;
    LPCWSTR szTitle;
    DWORD dwDontUseColumn;
    LPCWSTR szDisplayString;
    void *pFilterCallback;
    void *pDisplayCallback;
    void *pvCallbackData;
    DWORD cDisplayStores;
    HCERTSTORE *rghDisplayStores;
    DWORD cStores;
    HCERTSTORE *rghStores;
    DWORD cPropSheetPages;
    const void *rgPropSheetPages;
    HCERTSTORE hSelectedCertStore;
} T_CRYPTUI_SEL_CERT_W;

typedef struct {
    DWORD dwSize;
    GUID *pGuidSubject;
    DWORD cbBlob;
    BYTE *pbBlob;
    LPCWSTR pwszDisplayName;
} T_CRYPTUI_DS_BLOB;

typedef struct {
    DWORD dwSize;
    DWORD dwSubjectChoice;
    union { LPCWSTR pwszFileName; const T_CRYPTUI_DS_BLOB *pSignBlobInfo; };
    DWORD dwSigningCertChoice;
    union { PCCERT_CONTEXT pSigningCertContext; const void *pStore; const void *pPvk; };
    LPCWSTR pwszTimestampURL;
    DWORD dwAdditionalCertChoice;
    const void *pSignExtInfo;
} T_CRYPTUI_DS_INFO;

typedef struct {
    DWORD dwSize;
    DWORD cbBlob;
    BYTE *pbBlob;
} T_CRYPTUI_DS_CTX;
#pragma pack(pop)

static void test_cryptui(void)
{
    HMODULE m = LoadLibraryA("cryptui.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef BOOL (WINAPI *wiz_imp_t)(DWORD, HWND, LPCWSTR, const void *, HCERTSTORE);
    typedef BOOL (WINAPI *wiz_exp_t)(DWORD, HWND, LPCWSTR, const void *, void *);
    typedef BOOL (WINAPI *wiz_ds_t)(DWORD, HWND, LPCWSTR, const void *, T_CRYPTUI_DS_CTX **);
    typedef BOOL (WINAPI *wiz_free_ds_t)(T_CRYPTUI_DS_CTX *);
    typedef PCCERT_CONTEXT (WINAPI *sel_cert_w_t)(const void *);
    typedef PCCERT_CONTEXT (WINAPI *sel_from_t)(HCERTSTORE, HWND, LPCWSTR, LPCWSTR, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *view_ctx_t)(DWORD, void *, HWND, LPCWSTR, DWORD, void *);

    wiz_imp_t     pImp  = (wiz_imp_t)(void *)GetProcAddress(m, "CryptUIWizImport");
    wiz_exp_t     pExp  = (wiz_exp_t)(void *)GetProcAddress(m, "CryptUIWizExport");
    wiz_ds_t      pDs   = (wiz_ds_t)(void *)GetProcAddress(m, "CryptUIWizDigitalSign");
    wiz_free_ds_t pFds  = (wiz_free_ds_t)(void *)GetProcAddress(m, "CryptUIWizFreeDigitalSignContext");
    sel_cert_w_t  pSelW = (sel_cert_w_t)(void *)GetProcAddress(m, "CryptUIDlgSelectCertificateW");
    sel_from_t    pSelF = (sel_from_t)(void *)GetProcAddress(m, "CryptUIDlgSelectCertificateFromStore");
    view_ctx_t    pVctx = (view_ctx_t)(void *)GetProcAddress(m, "CryptUIDlgViewContext");

    CHECK(pImp && pExp && pDs && pFds && pSelW && pSelF && pVctx);
    CHECK(GetProcAddress(m, "CryptUIDlgCertMgr") != NULL);
    CHECK(GetProcAddress(m, "CryptUIDlgViewCertificateW") != NULL);
    CHECK(GetProcAddress(m, "CryptUIDlgViewCertificateA") != NULL);
    CHECK(GetProcAddress(m, "CryptUIDlgSelectCertificateA") != NULL);
    CHECK(GetProcAddress(m, "CryptUIDlgSelectStoreW") != NULL);
    CHECK(GetProcAddress(m, "CryptUIDlgSelectStoreA") != NULL);
    CHECK(GetProcAddress(m, "CryptUIDlgViewSignerInfoA") != NULL);
    if (!pImp || !pExp || !pDs || !pFds || !pSelW || !pVctx) return;

    /* Create a real self-signed certificate via crypt32 */
    BYTE nameBuf[256]; DWORD nameLen = sizeof(nameBuf);
    CHECK(CertStrToNameA(X509_ASN_ENCODING, "CN=TitaniaTest439", CERT_X500_NAME_STR, NULL, nameBuf, &nameLen, NULL));
    CERT_NAME_BLOB subj = { nameLen, nameBuf };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(cert != NULL);
    if (!cert) return;

    HCERTSTORE store1 = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(store1 && CertAddCertificateContextToStore(store1, cert, CERT_STORE_ADD_REPLACE_EXISTING, NULL));

    /* Export DER and Base64 PEM via CryptUIWizExport (CRYPTUI_WIZ_NO_UI = 1) */
    WCHAR tmpDir[MAX_PATH], derPath[MAX_PATH], pemPath[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpDir) > 0);
    swprintf(derPath, MAX_PATH, L"%sp2_439_cert.cer", tmpDir);
    swprintf(pemPath, MAX_PATH, L"%sp2_439_cert.pem", tmpDir);

    T_CRYPTUI_EXPORT_INFO ei;
    memset(&ei, 0, sizeof(ei));
    ei.dwSize = sizeof(ei);
    ei.pwszExportFileName = derPath;
    ei.dwSubjectChoice = 1; /* CERT_CONTEXT */
    ei.pCertContext = cert;
    T_CRYPTUI_EXPORT_CERT_INFO eci;
    memset(&eci, 0, sizeof(eci));
    eci.dwSize = sizeof(eci);
    eci.dwExportFormat = 1; /* DER */
    CHECK(pExp(1 /* NO_UI */, NULL, NULL, &ei, &eci));

    ei.pwszExportFileName = pemPath;
    eci.dwExportFormat = 4; /* BASE64 */
    CHECK(pExp(1, NULL, NULL, &ei, &eci));

    /* Import DER and PEM into fresh memory stores via CryptUIWizImport */
    HCERTSTORE dstDer = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    T_CRYPTUI_IMPORT_SRC isrc;
    memset(&isrc, 0, sizeof(isrc));
    isrc.dwSize = sizeof(isrc);
    isrc.dwSubjectChoice = 1; /* FILE */
    isrc.pwszFileName = derPath;
    CHECK(pImp(1, NULL, NULL, &isrc, dstDer));
    PCCERT_CONTEXT gotDer = CertEnumCertificatesInStore(dstDer, NULL);
    CHECK(gotDer && gotDer->cbCertEncoded == cert->cbCertEncoded &&
          memcmp(gotDer->pbCertEncoded, cert->pbCertEncoded, cert->cbCertEncoded) == 0);
    if (gotDer) CertFreeCertificateContext(gotDer);

    HCERTSTORE dstPem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    isrc.pwszFileName = pemPath;
    CHECK(pImp(1, NULL, NULL, &isrc, dstPem));
    PCCERT_CONTEXT gotPem = CertEnumCertificatesInStore(dstPem, NULL);
    CHECK(gotPem != NULL);
    if (gotPem) CertFreeCertificateContext(gotPem);

    /* Digital sign blob with our self-signed cert */
    BYTE payload[] = "Titania P2-4 Digital Sign Payload";
    T_CRYPTUI_DS_BLOB dsb = { sizeof(dsb), NULL, sizeof(payload), payload, L"payload" };
    T_CRYPTUI_DS_INFO dsi;
    memset(&dsi, 0, sizeof(dsi));
    dsi.dwSize = sizeof(dsi);
    dsi.dwSubjectChoice = 2; /* BLOB */
    dsi.pSignBlobInfo = &dsb;
    dsi.dwSigningCertChoice = 1; /* CERT_CONTEXT */
    dsi.pSigningCertContext = cert;
    T_CRYPTUI_DS_CTX *sctx = NULL;
    CHECK(pDs(1, NULL, NULL, &dsi, &sctx) && sctx && sctx->cbBlob > 0 && sctx->pbBlob);
    if (sctx) {
        CHECK(pFds(sctx));
        /* H3 regression: double-free and stack-constructed fake context rejected with E_INVALIDARG */
        SetLastError(0);
        CHECK(!pFds(sctx) && GetLastError() == (DWORD)E_INVALIDARG);
    }
    T_CRYPTUI_DS_CTX fakeCtx = { sizeof(fakeCtx), 4, payload };
    SetLastError(0);
    CHECK(!pFds(&fakeCtx) && GetLastError() == (DWORD)E_INVALIDARG);

    /* M4 regression: oversized cbBlob rejected cleanly */
    T_CRYPTUI_DS_BLOB bigBlob = { sizeof(bigBlob), NULL, 128u * 1024u * 1024u, payload, L"big" };
    dsi.pSignBlobInfo = &bigBlob;
    SetLastError(0);
    CHECK(!pDs(1, NULL, NULL, &dsi, &sctx) && GetLastError() == (DWORD)E_INVALIDARG);

    /* H2 regression: unmapped pwszPassword in PFX export rejected cleanly */
    ei.pwszExportFileName = derPath;
    eci.dwExportFormat = 2; /* PFX */
    eci.pwszPassword = (LPCWSTR)(ULONG_PTR)0x1234;
    SetLastError(0);
    CHECK(!pExp(1, NULL, NULL, &ei, &eci) && GetLastError() == (DWORD)E_INVALIDARG);

    /* SelectCertificateW invokes filter callback, tolerates array mutation (L3), and cancels cleanly */
    g_cert_filter_hits = 0;
    HCERTSTORE dispArr[1] = { store1 };
    T_CRYPTUI_SEL_CERT_W scw;
    memset(&scw, 0, sizeof(scw));
    scw.dwSize = sizeof(scw);
    scw.pFilterCallback = (void *)test_cert_filter;
    scw.pvCallbackData = &dispArr[0];
    scw.cDisplayStores = 1;
    scw.rghDisplayStores = dispArr;
    SetLastError(0);
    CHECK(pSelW(&scw) == NULL && GetLastError() == ERROR_CANCELLED && g_cert_filter_hits == 1);

    /* ViewContext rejects bad context type */
    SetLastError(0);
    CHECK(!pVctx(999, (void *)cert, NULL, NULL, 0, NULL) && GetLastError() == (DWORD)E_INVALIDARG);

    DeleteFileW(derPath);
    DeleteFileW(pemPath);
    CertCloseStore(dstDer, 0);
    CertCloseStore(dstPem, 0);
    CertCloseStore(store1, 0);
    CertFreeCertificateContext(cert);
}

/* ---- 5. authz (7 exports) ---- */
typedef struct {
    ACCESS_MASK DesiredAccess;
    PSID PrincipalSelfSid;
    void *ObjectTypeList;
    DWORD ObjectTypeListLength;
    void *OptionalArguments;
} T_AUTHZ_REQ;

typedef struct {
    DWORD ResultListLength;
    ACCESS_MASK *GrantedAccessMask;
    DWORD *SaclEvaluationResults;
    DWORD *Error;
} T_AUTHZ_REP;

typedef struct {
    DWORD dwFlags;
    LPWSTR szEventSourceName;
    LPWSTR szEventMessageFile;
    LPWSTR szEventSourceXmlSchemaFile;
    LPWSTR szEventAccessStringsFile;
    LPWSTR szExecutableImagePath;
    void *pProviderGuid;
    DWORD dwObjectTypeNameCount;
} T_AUTHZ_EVSRC;

static BOOL WINAPI fail_dyn_groups_cb(HANDLE ctx, void *args, void **sa, DWORD *cnt, void **rsa, DWORD *rcnt)
{
    (void)ctx; (void)args; (void)sa; (void)cnt; (void)rsa; (void)rcnt;
    SetLastError(ERROR_ACCESS_DENIED);
    return FALSE;
}

static BOOL WINAPI fail_dyn_acc_cb(HANDLE ctx, void *ace, void *args, BOOL *applicable)
{
    (void)ctx; (void)ace; (void)args; (void)applicable;
    SetLastError(ERROR_NOT_READY);
    return FALSE;
}

static void test_authz(void)
{
    HMODULE m = LoadLibraryA("authz.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef BOOL (WINAPI *init_rm_t)(DWORD, void *, void *, void *, LPCWSTR, HANDLE *);
    typedef BOOL (WINAPI *free_rm_t)(HANDLE);
    typedef BOOL (WINAPI *inst_es_t)(DWORD, T_AUTHZ_EVSRC *);
    typedef BOOL (WINAPI *init_sid_t)(DWORD, PSID, HANDLE, LARGE_INTEGER *, LUID, void *, HANDLE *);
    typedef BOOL (WINAPI *init_tok_t)(DWORD, HANDLE, HANDLE, LARGE_INTEGER *, LUID, void *, HANDLE *);
    typedef BOOL (WINAPI *free_ctx_t)(HANDLE);
    typedef BOOL (WINAPI *free_hdl_t)(HANDLE);
    typedef BOOL (WINAPI *acc_chk_t)(DWORD, HANDLE, T_AUTHZ_REQ *, HANDLE, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, DWORD, T_AUTHZ_REP *, HANDLE *);

    init_rm_t  pInitRm  = (init_rm_t)(void *)GetProcAddress(m, "AuthzInitializeResourceManager");
    free_rm_t  pFreeRm  = (free_rm_t)(void *)GetProcAddress(m, "AuthzFreeResourceManager");
    inst_es_t  pInstEs  = (inst_es_t)(void *)GetProcAddress(m, "AuthzInstallSecurityEventSource");
    init_sid_t pInitSid = (init_sid_t)(void *)GetProcAddress(m, "AuthzInitializeContextFromSid");
    init_tok_t pInitTok = (init_tok_t)(void *)GetProcAddress(m, "AuthzInitializeContextFromToken");
    free_ctx_t pFreeCtx = (free_ctx_t)(void *)GetProcAddress(m, "AuthzFreeContext");
    free_hdl_t pFreeHdl = (free_hdl_t)(void *)GetProcAddress(m, "AuthzFreeHandle");
    acc_chk_t  pAccChk  = (acc_chk_t)(void *)GetProcAddress(m, "AuthzAccessCheck");
    CHECK(pInitRm && pFreeRm && pInstEs && pInitSid && pInitTok && pFreeCtx && pFreeHdl && pAccChk);
    if (!pInitRm || !pFreeRm || !pInstEs || !pInitSid || !pInitTok || !pFreeCtx || !pFreeHdl || !pAccChk) return;

    HANDLE rm = NULL;
    CHECK(pInitRm(1 /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, NULL, NULL, L"TestRM439", &rm) && rm);

    T_AUTHZ_EVSRC es;
    memset(&es, 0, sizeof(es));
    es.szEventSourceName = (LPWSTR)L"TestEventSrc439";
    CHECK(pInstEs(0, &es));
    CHECK(!pInstEs(1, &es));

    /* Build SID S-1-5-21-1-2-3-1001 */
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID testSid = NULL;
    CHECK(AllocateAndInitializeSid(&ntAuth, 5, 21, 1, 2, 3, 1001, 0, 0, 0, &testSid));

    LUID luid = { 1, 0 };
    HANDLE ctxSid = NULL;
    CHECK(pInitSid(0, testSid, rm, NULL, luid, NULL, &ctxSid) && ctxSid);

    /* Build SD with DACL: DENY 0x0002, ALLOW 0x0003 for testSid */
    BYTE sdBuf[SECURITY_DESCRIPTOR_MIN_LENGTH];
    PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)sdBuf;
    CHECK(InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION));
    BYTE aclBuf[256];
    PACL acl = (PACL)aclBuf;
    CHECK(InitializeAcl(acl, sizeof(aclBuf), ACL_REVISION));
    CHECK(AddAccessDeniedAce(acl, ACL_REVISION, 0x0002, testSid));
    CHECK(AddAccessAllowedAce(acl, ACL_REVISION, 0x0003, testSid));
    CHECK(SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE));

    ACCESS_MASK granted = 0; DWORD err = 99;
    T_AUTHZ_REQ req = { 0x0001, NULL, NULL, 0, NULL };
    T_AUTHZ_REP rep = { 1, &granted, NULL, &err };
    CHECK(pAccChk(0, ctxSid, &req, NULL, sd, NULL, 0, &rep, NULL) && err == 0 && granted == 0x0001);

    req.DesiredAccess = 0x0002;
    granted = 99; err = 0;
    CHECK(pAccChk(0, ctxSid, &req, NULL, sd, NULL, 0, &rep, NULL) && err == ERROR_ACCESS_DENIED && granted == 0);

    req.DesiredAccess = MAXIMUM_ALLOWED;
    granted = 0; err = 99;
    CHECK(pAccChk(0, ctxSid, &req, NULL, sd, NULL, 0, &rep, NULL) && err == 0 && granted == 0x0001);

    /* Context from current process token + NULL DACL + AuthzFreeHandle (M5) */
    HANDLE hTok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok) && hTok);
    HANDLE ctxTok = NULL;
    CHECK(pInitTok(0, hTok, rm, NULL, luid, NULL, &ctxTok) && ctxTok);
    CHECK(SetSecurityDescriptorDacl(sd, TRUE, NULL, FALSE));
    req.DesiredAccess = 0x000F;
    HANDLE resHdl = NULL;
    CHECK(pAccChk(0, ctxTok, &req, NULL, sd, NULL, 0, &rep, &resHdl) && err == 0 && granted == 0x000F && resHdl);
    CHECK(pFreeHdl(resHdl));
    CHECK(!pFreeHdl(resHdl));

    /* H1 regression: crafted truncated ACE (AceSize=12 claiming 15 subauthorities) must not crash */
    {
        BYTE badAclBuf[64];
        memset(badAclBuf, 0, sizeof(badAclBuf));
        ACL *badAcl = (ACL *)badAclBuf;
        badAcl->AclRevision = ACL_REVISION;
        badAcl->AclSize = sizeof(badAclBuf);
        badAcl->AceCount = 1;
        BYTE *ace = badAclBuf + sizeof(ACL);
        ace[0] = 0; /* ACCESS_ALLOWED_ACE_TYPE */
        ace[1] = 0;
        *(WORD *)(ace + 2) = 12; /* AceSize=12, only 4 bytes at SidStart */
        *(DWORD *)(ace + 4) = 0x0001;
        ace[8] = 1;  /* SID rev 1 */
        ace[9] = 15; /* claims 68 bytes > AceSize */
        CHECK(SetSecurityDescriptorDacl(sd, TRUE, badAcl, FALSE));
        req.DesiredAccess = 0x0001;
        granted = 99; err = 0;
        SetLastError(0);
        BOOL okBad = pAccChk(0, ctxSid, &req, NULL, sd, NULL, 0, &rep, NULL);
        CHECK((!okBad && GetLastError() == ERROR_INVALID_PARAMETER) || (okBad && err == ERROR_ACCESS_DENIED && granted == 0));

        /* Also test callback ACE (type 9) with AceSize=16 and SubAuthorityCount=15 (direct H1 bounds check) */
        ace[0] = 9; /* ACCESS_ALLOWED_CALLBACK_ACE_TYPE */
        *(WORD *)(ace + 2) = 16; /* AceSize=16, claims 8+60=68 > 16 */
        CHECK(SetSecurityDescriptorDacl(sd, TRUE, badAcl, FALSE));
        granted = 99; err = 0;
        okBad = pAccChk(0, ctxSid, &req, NULL, sd, NULL, 0, &rep, NULL);
        CHECK((!okBad && GetLastError() == ERROR_INVALID_PARAMETER) || (okBad && err == ERROR_ACCESS_DENIED && granted == 0));
    }

    /* M3 regression: failing compute_dyn_groups fails context init; failing access_checker aborts AuthzAccessCheck */
    {
        HANDLE rmFail = NULL, ctxFail = NULL;
        CHECK(pInitRm(1, (void *)fail_dyn_acc_cb, (void *)fail_dyn_groups_cb, NULL, L"FailRM", &rmFail) && rmFail);
        SetLastError(0);
        CHECK(!pInitSid(0, testSid, rmFail, NULL, luid, NULL, &ctxFail) && ctxFail == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(pFreeRm(rmFail));

        HANDLE rmCb = NULL, ctxCb = NULL;
        CHECK(pInitRm(1, (void *)fail_dyn_acc_cb, NULL, NULL, L"CbRM", &rmCb) && rmCb);
        CHECK(pInitSid(0, testSid, rmCb, NULL, luid, NULL, &ctxCb) && ctxCb);
        BYTE cbAclBuf[128];
        memset(cbAclBuf, 0, sizeof(cbAclBuf));
        ACL *cbAcl = (ACL *)cbAclBuf;
        cbAcl->AclRevision = ACL_REVISION;
        cbAcl->AclSize = sizeof(cbAclBuf);
        cbAcl->AceCount = 1;
        DWORD sidLen = GetLengthSid(testSid);
        BYTE *cace = cbAclBuf + sizeof(ACL);
        cace[0] = 9; /* ACCESS_ALLOWED_CALLBACK_ACE_TYPE */
        cace[1] = 0;
        *(WORD *)(cace + 2) = (WORD)(8 + sidLen);
        *(DWORD *)(cace + 4) = 0x0001;
        memcpy(cace + 8, testSid, sidLen);
        CHECK(SetSecurityDescriptorDacl(sd, TRUE, cbAcl, FALSE));
        req.DesiredAccess = 0x0001;
        SetLastError(0);
        CHECK(!pAccChk(0, ctxCb, &req, NULL, sd, NULL, 0, &rep, NULL) && GetLastError() == ERROR_NOT_READY);
        CHECK(pFreeCtx(ctxCb));
        CHECK(pFreeRm(rmCb));
    }

    CHECK(pFreeCtx(ctxTok));
    CHECK(pFreeCtx(ctxSid));
    CHECK(!pFreeCtx(ctxSid)); /* double free rejected */
    CHECK(pFreeRm(rm));
    CHECK(!pFreeRm(rm));
    CloseHandle(hTok);
    FreeSid(testSid);
}

/* ---- 6. ntdsapi (10+5 exports) ---- */
typedef struct { DWORD status; LPWSTR pDomain; LPWSTR pName; } T_DS_ITEM_W;
typedef struct { DWORD cItems; T_DS_ITEM_W *rItems; } T_DS_RES_W;
typedef struct { DWORD status; LPSTR pDomain; LPSTR pName; } T_DS_ITEM_A;
typedef struct { DWORD cItems; T_DS_ITEM_A *rItems; } T_DS_RES_A;

static void test_ntdsapi(void)
{
    HMODULE m = LoadLibraryA("ntdsapi.dll");
    CHECK(m != NULL);
    if (!m) return;

    typedef DWORD (WINAPI *bind_w_t)(LPCWSTR, LPCWSTR, HANDLE *);
    typedef DWORD (WINAPI *bind_a_t)(LPCSTR, LPCSTR, HANDLE *);
    typedef DWORD (WINAPI *mkspn_w_t)(LPCWSTR, LPCWSTR, LPCWSTR, USHORT, LPCWSTR, DWORD *, LPWSTR);
    typedef DWORD (WINAPI *mkspn_a_t)(LPCSTR, LPCSTR, LPCSTR, USHORT, LPCSTR, DWORD *, LPSTR);
    typedef DWORD (WINAPI *clispn_w_t)(LPCWSTR, LPCWSTR, DWORD *, LPWSTR);
    typedef DWORD (WINAPI *getspn_a_t)(DWORD, LPCSTR, LPCSTR, USHORT, USHORT, LPCSTR *, const USHORT *, DWORD *, LPSTR **);
    typedef void  (WINAPI *freespn_a_t)(DWORD, LPSTR *);
    typedef DWORD (WINAPI *regspn_w_t)(DWORD, LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *regspn_a_t)(DWORD, LPCSTR, LPCSTR);
    typedef DWORD (WINAPI *crack_w_t)(HANDLE, DWORD, DWORD, DWORD, DWORD, LPCWSTR *, T_DS_RES_W **);
    typedef DWORD (WINAPI *crack_a_t)(HANDLE, DWORD, DWORD, DWORD, DWORD, LPCSTR *, T_DS_RES_A **);
    typedef void  (WINAPI *freeres_w_t)(T_DS_RES_W *);
    typedef void  (WINAPI *freeres_a_t)(T_DS_RES_A *);

    bind_w_t    pBindW   = (bind_w_t)(void *)GetProcAddress(m, "DsBindW");
    bind_a_t    pBindA   = (bind_a_t)(void *)GetProcAddress(m, "DsBindA");
    mkspn_w_t   pMkW     = (mkspn_w_t)(void *)GetProcAddress(m, "DsMakeSpnW");
    mkspn_a_t   pMkA     = (mkspn_a_t)(void *)GetProcAddress(m, "DsMakeSpnA");
    clispn_w_t  pCliW    = (clispn_w_t)(void *)GetProcAddress(m, "DsClientMakeSpnForTargetServerW");
    getspn_a_t  pGetA    = (getspn_a_t)(void *)GetProcAddress(m, "DsGetSpnA");
    freespn_a_t pFreeSpn = (freespn_a_t)(void *)GetProcAddress(m, "DsFreeSpnArrayA");
    regspn_w_t  pRegW    = (regspn_w_t)(void *)GetProcAddress(m, "DsServerRegisterSpnW");
    regspn_a_t  pRegA    = (regspn_a_t)(void *)GetProcAddress(m, "DsServerRegisterSpnA");
    crack_w_t   pCrkW    = (crack_w_t)(void *)GetProcAddress(m, "DsCrackNamesW");
    crack_a_t   pCrkA    = (crack_a_t)(void *)GetProcAddress(m, "DsCrackNamesA");
    freeres_w_t pFrW     = (freeres_w_t)(void *)GetProcAddress(m, "DsFreeNameResultW");
    freeres_a_t pFrA     = (freeres_a_t)(void *)GetProcAddress(m, "DsFreeNameResultA");

    CHECK(pBindW && pBindA && pMkW && pMkA && pCliW && pGetA && pFreeSpn && pRegW && pRegA && pCrkW && pCrkA && pFrW && pFrA);
    if (!pMkW || !pMkA || !pCliW || !pGetA || !pCrkW || !pCrkA) return;

    HANDLE hds = (HANDLE)1;
    CHECK(pBindW(NULL, NULL, &hds) == ERROR_NO_SUCH_DOMAIN && hds == NULL);
    CHECK(pBindA(NULL, NULL, &hds) == ERROR_NO_SUCH_DOMAIN);

    WCHAR spnW[128]; DWORD len = 2;
    CHECK(pMkW(L"HTTP", L"www.corp.local", L"web01", 8080, NULL, &len, spnW) == ERROR_BUFFER_OVERFLOW);
    CHECK(pMkW(L"HTTP", L"www.corp.local", L"web01", 8080, NULL, &len, spnW) == 0 &&
          !wcscmp(spnW, L"HTTP/web01:8080/www.corp.local"));

    /* IPv4 with referrer appends /ref; non-IP ignores referrer */
    len = 128;
    CHECK(pMkW(L"HTTP", L"10.0.0.5", NULL, 0, L"corp.local", &len, spnW) == 0 &&
          !wcscmp(spnW, L"HTTP/10.0.0.5/corp.local"));
    len = 128;
    CHECK(pMkW(L"HTTP", L"host.local", NULL, 0, L"corp.local", &len, spnW) == 0 &&
          !wcscmp(spnW, L"HTTP/host.local"));

    char spnA[128]; len = 128;
    CHECK(pMkA("LDAP", "dc.corp.local", NULL, 389, NULL, &len, spnA) == 0 &&
          !strcmp(spnA, "LDAP/dc.corp.local:389"));

    len = 128;
    CHECK(pCliW(L"HOST", L"srv01.corp.local", &len, spnW) == 0 &&
          !wcscmp(spnW, L"HOST/srv01.corp.local"));

    LPCSTR insts[2] = { "n1", "n2" };
    USHORT ports[2] = { 1433, 1434 };
    DWORD cSpn = 0; LPSTR *arr = NULL;
    CHECK(pGetA(0, "MSSQLSvc", "db.local", 0, 2, insts, ports, &cSpn, &arr) == 0 && cSpn == 2 && arr);
    if (arr) {
        CHECK(!strcmp(arr[0], "MSSQLSvc/n1:1433/db.local"));
        CHECK(!strcmp(arr[1], "MSSQLSvc/n2:1434/db.local"));
        pFreeSpn(cSpn, arr);
        /* M5 regression: double-free and untracked pointer must be ignored safely */
        pFreeSpn(cSpn, arr);
        char *fakeSpn[1] = { (char *)"fake" };
        pFreeSpn(1, fakeSpn);
    }

    CHECK(pRegW(99, L"HTTP", NULL) == ERROR_INVALID_PARAMETER);
    CHECK(pRegW(0, L"HTTP", NULL) == ERROR_NO_SUCH_DOMAIN);
    CHECK(pRegA(0, "HTTP", NULL) == ERROR_NO_SUCH_DOMAIN);

    LPCWSTR namesW[2] = { L"CN=Alice,OU=Users,DC=corp,DC=local", L"CORP\\bob" };
    T_DS_RES_W *resW = NULL;
    CHECK(pCrkW(NULL, 1 /* SYNTACTICAL */, 1 /* FQDN */, 7 /* CANONICAL */, 1, &namesW[0], &resW) == 0 && resW && resW->cItems == 1);
    if (resW) {
        CHECK(resW->rItems[0].status == 0 && resW->rItems[0].pName && !wcscmp(resW->rItems[0].pName, L"corp.local/Users/Alice"));
        pFrW(resW);
        pFrW(resW); /* M5 regression: double-free safe */
    }
    T_DS_RES_W fakeResW = { 0, NULL };
    pFrW(&fakeResW); /* M5 regression: untracked pointer safe */
    LPCSTR namesA[1] = { "CORP\\bob" };
    T_DS_RES_A *resA = NULL;
    CHECK(pCrkA(NULL, 1, 2 /* NT4 */, 8 /* UPN */, 1, namesA, &resA) == 0 && resA && resA->cItems == 1);
    if (resA) {
        CHECK(resA->rItems[0].status == 0 && resA->rItems[0].pName && !strcmp(resA->rItems[0].pName, "bob@CORP"));
        pFrA(resA);
    }
}

/* ---- 7. ncrypt (7 CNG config exports) ---- */
typedef struct { ULONG cFunctions; LPWSTR *rgpszFunctions; } T_CRYPT_CTX_FUNCS;
typedef struct { ULONG cAliases; LPWSTR *rgpszAliases; void *pUM; void *pKM; } T_CRYPT_PROV_REG;

static void test_ncrypt_cfg(void)
{
    HMODULE m = LoadLibraryA("ncrypt.dll");
    HMODULE b = LoadLibraryA("bcrypt.dll");
    CHECK(m != NULL && b != NULL);
    if (!m || !b) return;

    typedef LONG (WINAPI *add_cf_t)(ULONG, LPCWSTR, ULONG, LPCWSTR, ULONG);
    typedef LONG (WINAPI *rem_cf_t)(ULONG, LPCWSTR, ULONG, LPCWSTR);
    typedef LONG (WINAPI *add_cfp_t)(ULONG, LPCWSTR, ULONG, LPCWSTR, LPCWSTR, ULONG);
    typedef LONG (WINAPI *rem_cfp_t)(ULONG, LPCWSTR, ULONG, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *enum_cf_t)(ULONG, LPCWSTR, ULONG, ULONG *, T_CRYPT_CTX_FUNCS **);
    typedef LONG (WINAPI *reg_p_t)(LPCWSTR, ULONG, T_CRYPT_PROV_REG *);
    typedef LONG (WINAPI *unreg_p_t)(LPCWSTR);
    typedef void (WINAPI *free_b_t)(void *);

    add_cf_t  pAdd   = (add_cf_t)(void *)GetProcAddress(m, "BCryptAddContextFunction");
    rem_cf_t  pRem   = (rem_cf_t)(void *)GetProcAddress(m, "BCryptRemoveContextFunction");
    add_cfp_t pAddP  = (add_cfp_t)(void *)GetProcAddress(m, "BCryptAddContextFunctionProvider");
    rem_cfp_t pRemP  = (rem_cfp_t)(void *)GetProcAddress(m, "BCryptRemoveContextFunctionProvider");
    enum_cf_t pEnum  = (enum_cf_t)(void *)GetProcAddress(m, "BCryptEnumContextFunctions");
    reg_p_t   pReg   = (reg_p_t)(void *)GetProcAddress(m, "BCryptRegisterProvider");
    unreg_p_t pUnreg = (unreg_p_t)(void *)GetProcAddress(m, "BCryptUnregisterProvider");
    free_b_t  pFree  = (free_b_t)(void *)GetProcAddress(b, "BCryptFreeBuffer");
    CHECK(pAdd && pRem && pAddP && pRemP && pEnum && pReg && pUnreg && pFree);
    if (!pAdd || !pRem || !pAddP || !pRemP || !pEnum || !pReg || !pUnreg || !pFree) return;

    ULONG blen = 0; T_CRYPT_CTX_FUNCS *cf = NULL;
    CHECK(pEnum(1 /* CRYPT_LOCAL */, L"SSL", 0x00010002 /* NCRYPT_SCHANNEL_INTERFACE */, &blen, &cf) == 0 && cf && cf->cFunctions > 0);
    if (cf) pFree(cf);

    CHECK(pAdd(1, L"SSL", 0x00010002, L"TLS_TEST_CIPHER_439", 0 /* TOP */) == 0);
    /* L2 regression: explicit 0-based priority index */
    CHECK(pAdd(1, L"SSL", 0x00010002, L"TLS_TEST_CIPHER_IDX1", 1) == 0);
    cf = NULL; blen = 0;
    CHECK(pEnum(1, L"SSL", 0x00010002, &blen, &cf) == 0 && cf && cf->cFunctions >= 2 &&
          !wcscmp(cf->rgpszFunctions[0], L"TLS_TEST_CIPHER_439") &&
          !wcscmp(cf->rgpszFunctions[1], L"TLS_TEST_CIPHER_IDX1"));
    if (cf) pFree(cf);

    CHECK(pRem(1, L"SSL", 0x00010002, L"TLS_TEST_CIPHER_IDX1") == 0);
    CHECK(pRem(1, L"SSL", 0x00010002, L"TLS_TEST_CIPHER_439") == 0);
    CHECK(pRem(1, L"SSL", 0x00010002, L"TLS_TEST_CIPHER_439") == (LONG)0xC0000225); /* STATUS_NOT_FOUND */

    CHECK(pAddP(1, L"Default", 2, L"SHA256", L"TestProv439", 0) == 0);
    CHECK(pRemP(1, L"Default", 2, L"SHA256", L"TestProv439") == 0);
    CHECK(pRemP(1, L"Default", 2, L"SHA256", L"TestProv439") == (LONG)0xC0000225);

    T_CRYPT_PROV_REG reg = { 0, NULL, NULL, NULL };
    CHECK(pReg(L"CustomCngProv439", 0, &reg) == 0);
    CHECK(pReg(L"CustomCngProv439", 0, &reg) == (LONG)0xC0000035); /* STATUS_OBJECT_NAME_COLLISION */
    CHECK(pReg(L"CustomCngProv439", 1 /* CRYPT_OVERWRITE */, &reg) == 0);
    CHECK(pUnreg(L"CustomCngProv439") == 0);
    CHECK(pUnreg(L"CustomCngProv439") == (LONG)0xC0000225);
}

/* ---- 8. srvcli, netapi32, davclnt, scardsvr, kerberos, msv1_0, schannel, wtsapi32, winscard ---- */
typedef struct { ULONG fCaps; USHORT wVer; USHORT wRpc; ULONG cbMax; LPWSTR Name; LPWSTR Comment; } T_SECPKG_INFO_W;
typedef struct { void *fn[38]; } T_LSA_TBL;
typedef struct { void *fn[14]; } T_USR_TBL;

static void test_misc_security_dlls(void)
{
    /* srvcli (9) */
    HMODULE srv = LoadLibraryA("srvcli.dll");
    CHECK(srv != NULL);
    if (srv) {
        static const char *const fns[9] = {
            "NetFileEnum", "NetRemoteTOD", "NetServerDiskEnum", "NetServerGetInfo",
            "NetSessionEnum", "NetShareAdd", "NetShareDel", "NetShareEnum", "NetShareGetInfo"
        };
        for (int i = 0; i < 9; i++) CHECK(GetProcAddress(srv, fns[i]) != NULL);
        typedef DWORD (WINAPI *srv_info_t)(LPCWSTR, DWORD, BYTE **);
        typedef DWORD (WINAPI *buf_free_t)(void *);
        srv_info_t pGet = (srv_info_t)(void *)GetProcAddress(srv, "NetServerGetInfo");
        HMODULE nu = LoadLibraryA("netapi32.dll");
        buf_free_t pFree = nu ? (buf_free_t)(void *)GetProcAddress(nu, "NetApiBufferFree") : NULL;
        BYTE *buf = NULL;
        CHECK(pGet && pGet(NULL, 100, &buf) == 0 && buf != NULL);
        if (buf && pFree) pFree(buf);
    }

    /* netapi32!NetpNetBiosStatusToApiStatus */
    HMODULE na = LoadLibraryA("netapi32.dll");
    CHECK(na != NULL);
    if (na) {
        typedef DWORD (WINAPI *nb_map_t)(DWORD);
        nb_map_t pMap = (nb_map_t)(void *)GetProcAddress(na, "NetpNetBiosStatusToApiStatus");
        CHECK(pMap && pMap(0x00) == 0 && pMap(0x01) == 2136u /* NERR_NetworkError */ &&
              pMap(0x05) == ERROR_SEM_TIMEOUT && pMap(0xFF) == ERROR_IO_PENDING);
    }

    /* davclnt (2) */
    HMODULE dav = LoadLibraryA("davclnt.dll");
    CHECK(dav != NULL);
    if (dav) {
        typedef DWORD (WINAPI *dav_reg_t)(void *, ULONG);
        typedef void  (WINAPI *dav_unreg_t)(DWORD);
        dav_reg_t pR = (dav_reg_t)(void *)GetProcAddress(dav, "DavRegisterAuthCallback");
        dav_unreg_t pU = (dav_unreg_t)(void *)GetProcAddress(dav, "DavUnregisterAuthCallback");
        CHECK(pR && pU);
        if (pR && pU) {
            CHECK(pR(NULL, 1) == 0);
            CHECK(pR((void *)test_misc_security_dlls, 99) == 0);
            DWORD h1 = pR((void *)test_misc_security_dlls, 1);
            DWORD h2 = pR((void *)test_misc_security_dlls, 1);
            CHECK(h1 != 0 && h2 != 0 && h1 != h2);
            pU(h1);
            pU(h2);
        }
    }

    /* scardsvr (1) */
    HMODULE scs = LoadLibraryA("scardsvr.dll");
    CHECK(scs != NULL);
    if (scs) {
        typedef void (WINAPI *calais_t)(DWORD, LPWSTR *);
        calais_t pC = (calais_t)(void *)GetProcAddress(scs, "CalaisMain");
        CHECK(pC != NULL);
        if (pC) pC(0, NULL); /* outside SCM -> returns cleanly without hanging */
    }

    /* kerberos, msv1_0, schannel SpLsaModeInitialize & SpUserModeInitialize */
    typedef LONG (WINAPI *sp_lsa_t)(ULONG, ULONG *, T_LSA_TBL **, ULONG *);
    typedef LONG (WINAPI *sp_usr_t)(ULONG, ULONG *, T_USR_TBL **, ULONG *);
    typedef LONG (WINAPI *sp_getinfo_t)(T_SECPKG_INFO_W *);
    struct { const char *dll; ULONG expect_cnt; const WCHAR *expect_name; } pkgs[3] = {
        { "kerberos.dll", 1, L"Kerberos" },
        { "msv1_0.dll",   1, L"NTLM" },
        { "schannel.dll", 2, L"Microsoft Unified Security Protocol Provider" },
    };
    for (int i = 0; i < 3; i++) {
        HMODULE pm = LoadLibraryA(pkgs[i].dll);
        CHECK(pm != NULL);
        if (!pm) continue;
        sp_lsa_t pLsa = (sp_lsa_t)(void *)GetProcAddress(pm, "SpLsaModeInitialize");
        sp_usr_t pUsr = (sp_usr_t)(void *)GetProcAddress(pm, "SpUserModeInitialize");
        CHECK(pLsa && pUsr);
        if (!pLsa || !pUsr) continue;
        ULONG pver = 0, cnt = 0;
        T_LSA_TBL *lt = NULL;
        /* L1 regression: SpLsaModeInitialize accepts LsaVersion=0 as on Windows/Wine */
        CHECK(pLsa(0, &pver, &lt, &cnt) == 0 && cnt == pkgs[i].expect_cnt && lt && lt[0].fn[10]);
        CHECK(pLsa(0x10000, &pver, &lt, &cnt) == 0 && cnt == pkgs[i].expect_cnt && lt && lt[0].fn[10]);
        if (lt && lt[0].fn[10]) {
            T_SECPKG_INFO_W info;
            memset(&info, 0, sizeof(info));
            sp_getinfo_t pInfo = (sp_getinfo_t)lt[0].fn[10];
            CHECK(pInfo(&info) == 0 && info.Name && !wcscmp(info.Name, pkgs[i].expect_name));
        }
        T_USR_TBL *ut = NULL; pver = 0; cnt = 0;
        CHECK(pUsr(0x10000, &pver, &ut, &cnt) == 0 && cnt == pkgs[i].expect_cnt && ut && ut[0].fn[0]);
        CHECK(pUsr(0x9999, &pver, &ut, &cnt) != 0);
    }

    /* wtsapi32 (3 virtual channel functions) */
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL);
    if (wts) {
        typedef BOOL (WINAPI *vc_fn_t)(HANDLE);
        vc_fn_t pClose = (vc_fn_t)(void *)GetProcAddress(wts, "WTSVirtualChannelClose");
        vc_fn_t pPin   = (vc_fn_t)(void *)GetProcAddress(wts, "WTSVirtualChannelPurgeInput");
        vc_fn_t pPout  = (vc_fn_t)(void *)GetProcAddress(wts, "WTSVirtualChannelPurgeOutput");
        CHECK(pClose && pPin && pPout);
        if (pClose && pPin && pPout) {
            /* Win11 26100: NULL returns ERROR_INVALID_PARAMETER; non-NULL invalid handles return ERROR_INVALID_HANDLE */
            SetLastError(0); CHECK(!pClose(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0); CHECK(!pPin((HANDLE)(ULONG_PTR)0x9999) && GetLastError() == ERROR_INVALID_HANDLE);
            SetLastError(0); CHECK(!pPout(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);
        }
    }

    /* winscard!ClassInstall32 */
    HMODULE wsc = LoadLibraryA("winscard.dll");
    CHECK(wsc != NULL);
    if (wsc) {
        typedef DWORD (WINAPI *ci_t)(DWORD, void *, void *);
        ci_t pCi = (ci_t)(void *)GetProcAddress(wsc, "ClassInstall32");
        CHECK(pCi != NULL);
        if (pCi) {
            struct { DWORD cbSize; GUID ClassGuid; DWORD DevInst; ULONG_PTR Reserved; } did;
            memset(&did, 0, sizeof(did));
            did.cbSize = sizeof(did);
            CHECK(pCi(2, NULL, &did) == ERROR_INVALID_HANDLE);
            CHECK(pCi(2, INVALID_HANDLE_VALUE, &did) == ERROR_INVALID_HANDLE);
            CHECK(pCi(0, (void *)(ULONG_PTR)1, &did) == ERROR_INVALID_PARAMETER);
            CHECK(pCi(2, (void *)(ULONG_PTR)1, &did) == 0xE000020Eu); /* ERROR_DI_DO_DEFAULT */
            did.cbSize = 4;
            CHECK(pCi(2, (void *)(ULONG_PTR)1, &did) == ERROR_INVALID_PARAMETER);
        }
    }
}

int main(void)
{
    test_wldap32();
    test_mpr();
    test_credui();
    test_cryptui();
    test_authz();
    test_ntdsapi();
    test_ncrypt_cfg();
    test_misc_security_dlls();
    printf(g_fails ? "P2_SEC_439 FAILED (%d)\n" : "P2_SEC_439 OK\n", g_fails);
    return g_fails != 0;
}
