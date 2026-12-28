/*
 * Phase 6 Wave 6A regression test (w1440-p6a-oauth-cred-webauthn):
 *   1. OAuth custom URI scheme round-trips (HKCR\testoauth1440 + URL Protocol -> ShellExecuteW/ExW,
 *      exact URI delivery without quoting corruption, quote/space anti-injection encoding,
 *      bad-pointer probing, plus CLI --sync-uri-handlers / --open-uri / --remove-uri-handlers).
 *   2. Persistent Credential Manager & DPAPI (CredWriteW -> child process CredReadW/EnumerateW/DeleteW,
 *      cold prefix restart: LOCAL_MACHINE & ENTERPRISE survive while SESSION clears,
 *      wildcard enumeration, blob size limits, CredProtectW/A & CredUnprotectW/A tamper rejection,
 *      bad-pointer probing; DPAPI CryptProtectData/UnprotectData across processes with entropy,
 *      CRYPTPROTECT_LOCAL_MACHINE, szDataDescr, tamper rejection, CryptProtectMemory scopes & block sizes).
 *   3. webauthn.dll FIDO2 / Passkey API (all 13 exports, Win11 v7 API version, error/DOM mappings,
 *      cancellation IDs, headless/default honest NTE_NOT_SUPPORTED, opt-in software platform
 *      authenticator with real CBOR/CTAP2/COSE_Key ES256 keygen & signing verified via BCrypt,
 *      exclude/allow lists, GetPlatformCredentialList/DeletePlatformCredential, and bad-pointer/version probing).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <wincred.h>
#include <wincrypt.h>
#include <shellapi.h>
#include <bcrypt.h>

/* Vista+/Win11 CRED_MAX_CREDENTIAL_BLOB_SIZE (mingw-w64 still defines XP's 512) */
#define TT_CRED_MAX_BLOB (5 * 512)
#ifndef CRED_ENUMERATE_ALL_CREDENTIALS
#define CRED_ENUMERATE_ALL_CREDENTIALS 1
#endif
#ifndef CRYPTPROTECT_LOCAL_MACHINE
#define CRYPTPROTECT_LOCAL_MACHINE 0x4
#endif
#ifndef CRYPTPROTECT_UI_FORBIDDEN
#define CRYPTPROTECT_UI_FORBIDDEN 0x1
#endif
#ifndef CRYPTPROTECTMEMORY_SAME_PROCESS
#define CRYPTPROTECTMEMORY_SAME_PROCESS 0
#define CRYPTPROTECTMEMORY_CROSS_PROCESS 1
#define CRYPTPROTECTMEMORY_SAME_LOGON 2
#endif

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt " (gle=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal WebAuthN ABI declarations matching Win11 webauthn.h ---- */
typedef struct {
    DWORD dwVersion;
    const WCHAR *pwszId;
    const WCHAR *pwszName;
    const WCHAR *pwszIcon;
} WA_RP_INFO;

typedef struct {
    DWORD dwVersion;
    DWORD cbId;
    BYTE *pbId;
    const WCHAR *pwszName;
    const WCHAR *pwszIcon;
    const WCHAR *pwszDisplayName;
} WA_USER_INFO;

typedef struct {
    DWORD dwVersion;
    DWORD cbClientDataJSON;
    BYTE *pbClientDataJSON;
    const WCHAR *pwszHashAlgId;
} WA_CLIENT_DATA;

typedef struct {
    DWORD dwVersion;
    const WCHAR *pwszCredentialType;
    LONG lAlg;
} WA_COSE_PARAM;

typedef struct {
    DWORD cCredentialParameters;
    WA_COSE_PARAM *pCredentialParameters;
} WA_COSE_PARAMS;

typedef struct {
    DWORD dwVersion;
    DWORD cbId;
    BYTE *pbId;
    const WCHAR *pwszCredentialType;
} WA_CREDENTIAL;

typedef struct {
    DWORD cCredentials;
    WA_CREDENTIAL *pCredentials;
} WA_CREDENTIALS;

typedef struct {
    DWORD dwVersion;
    DWORD cbId;
    BYTE *pbId;
    const WCHAR *pwszCredentialType;
    DWORD dwTransports;
} WA_CREDENTIAL_EX;

typedef struct {
    DWORD cCredentials;
    WA_CREDENTIAL_EX **ppCredentials;
} WA_CREDENTIAL_LIST;

typedef struct {
    const WCHAR *pwszExtensionIdentifier;
    DWORD cbExtension;
    void *pvExtension;
} WA_EXTENSION;

typedef struct {
    DWORD cExtensions;
    WA_EXTENSION *pExtensions;
} WA_EXTENSIONS;

typedef struct {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    WA_CREDENTIALS CredentialList;
    WA_EXTENSIONS Extensions;
    DWORD dwAuthenticatorAttachment;
    BOOL bRequireResidentKey;
    DWORD dwUserVerificationRequirement;
    DWORD dwAttestationConveyancePreference;
    DWORD dwFlags;
    GUID *pCancellationId;
    WA_CREDENTIAL_LIST *pExcludeCredentialList;
    DWORD dwEnterpriseAttestation;
    DWORD dwLargeBlobSupport;
    BOOL bPreferResidentKey;
} WA_MAKE_CRED_OPTS;

typedef struct {
    DWORD dwVersion;
    DWORD dwTimeoutMilliseconds;
    WA_CREDENTIALS CredentialList;
    WA_EXTENSIONS Extensions;
    DWORD dwAuthenticatorAttachment;
    DWORD dwUserVerificationRequirement;
    DWORD dwFlags;
    const WCHAR *pwszU2fAppId;
    BOOL *pbU2fAppId;
    GUID *pCancellationId;
    WA_CREDENTIAL_LIST *pAllowCredentialList;
    DWORD dwCredLargeBlobOperation;
    DWORD cbCredLargeBlob;
    BYTE *pbCredLargeBlob;
} WA_GET_ASSERT_OPTS;

typedef struct {
    DWORD dwVersion;
    const WCHAR *pwszFormatType;
    DWORD cbAuthenticatorData;
    BYTE *pbAuthenticatorData;
    DWORD cbAttestation;
    BYTE *pbAttestation;
    DWORD dwAttestationDecodeType;
    void *pvAttestationDecode;
    DWORD cbAttestationObject;
    BYTE *pbAttestationObject;
    DWORD cbCredentialId;
    BYTE *pbCredentialId;
    WA_EXTENSIONS Extensions;
    DWORD dwUsedTransport;
    BOOL bEpAtt;
    BOOL bLargeBlobSupported;
    BOOL bResidentKey;
} WA_CRED_ATTESTATION;

typedef struct {
    DWORD dwVersion;
    DWORD cbAuthenticatorData;
    BYTE *pbAuthenticatorData;
    DWORD cbSignature;
    BYTE *pbSignature;
    WA_CREDENTIAL Credential;
    DWORD cbUserId;
    BYTE *pbUserId;
    WA_EXTENSIONS Extensions;
    DWORD cbCredLargeBlob;
    BYTE *pbCredLargeBlob;
    DWORD dwCredLargeBlobStatus;
} WA_ASSERTION;

typedef struct {
    DWORD dwVersion;
    const WCHAR *pwszRpId;
    BOOL bBrowserInPrivateMode;
} WA_GET_CREDS_OPTS;

typedef struct {
    DWORD dwVersion;
    DWORD cbCredentialID;
    BYTE *pbCredentialID;
    WA_RP_INFO *pRpInformation;
    WA_USER_INFO *pUserInformation;
    BOOL bRemovable;
    BOOL bBackedUp;
} WA_CRED_DETAILS;

typedef struct {
    DWORD cCredentialDetails;
    WA_CRED_DETAILS **ppCredentialDetails;
} WA_CRED_DETAILS_LIST;

typedef DWORD (WINAPI *fn_GetApiVer)(void);
typedef HRESULT (WINAPI *fn_IsUvpa)(BOOL *);
typedef const WCHAR *(WINAPI *fn_GetErrName)(HRESULT);
typedef HRESULT (WINAPI *fn_GetDomErr)(HRESULT);
typedef HRESULT (WINAPI *fn_GetCancelId)(GUID *);
typedef HRESULT (WINAPI *fn_CancelOp)(const GUID *);
typedef HRESULT (WINAPI *fn_MakeCred)(HWND, const WA_RP_INFO *, const WA_USER_INFO *,
                                      const WA_COSE_PARAMS *, const WA_CLIENT_DATA *,
                                      const WA_MAKE_CRED_OPTS *, WA_CRED_ATTESTATION **);
typedef HRESULT (WINAPI *fn_GetAssert)(HWND, const WCHAR *, const WA_CLIENT_DATA *,
                                       const WA_GET_ASSERT_OPTS *, WA_ASSERTION **);
typedef void (WINAPI *fn_FreeAttest)(WA_CRED_ATTESTATION *);
typedef void (WINAPI *fn_FreeAssert)(WA_ASSERTION *);
typedef HRESULT (WINAPI *fn_GetList)(const WA_GET_CREDS_OPTS *, WA_CRED_DETAILS_LIST **);
typedef void (WINAPI *fn_FreeList)(WA_CRED_DETAILS_LIST *);
typedef HRESULT (WINAPI *fn_DelCred)(DWORD, const BYTE *);

/* ---- Small file helpers ---- */
static void get_temp_file(const WCHAR *name, WCHAR *out, DWORD cch)
{
    WCHAR tmp[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(out, cch, L"%ls%ls", tmp, name);
}

static BOOL write_all(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, len, &w, NULL) && w == len;
    CloseHandle(h);
    return ok;
}

static BOOL read_all(const WCHAR *path, BYTE *buf, DWORD cap, DWORD *got_out)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, cap, &got, NULL);
    CloseHandle(h);
    if (ok && got_out) *got_out = got;
    return ok;
}

static int run_self_child(const WCHAR *args, BOOL set_wa_platform)
{
    WCHAR exe[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH * 2] = {0};
    _snwprintf(cmd, MAX_PATH * 2, L"\"%ls\" %ls", exe, args);
    if (set_wa_platform) SetEnvironmentVariableW(L"TITANIA_WEBAUTHN_PLATFORM", L"1");
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    if (set_wa_platform) SetEnvironmentVariableW(L"TITANIA_WEBAUTHN_PLATFORM", NULL);
    if (!ok) return -1;
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 99;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)code;
}

/* ---- Register custom URI scheme HKCU\Software\Classes\testoauth1440 ---- */
static BOOL register_test_scheme(void)
{
    WCHAR exe[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR cmd[MAX_PATH + 64] = {0};
    _snwprintf(cmd, MAX_PATH + 64, L"\"%ls\" --uri-cb \"%%1\"", exe);

    HKEY k_root = NULL, k_cmd = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\testoauth1440", 0, NULL, 0,
                        KEY_ALL_ACCESS, NULL, &k_root, NULL) != ERROR_SUCCESS)
        return FALSE;
    const WCHAR empty = 0;
    LONG r1 = RegSetValueExW(k_root, L"URL Protocol", 0, REG_SZ, (const BYTE *)&empty, sizeof(WCHAR));
    LONG r2 = RegCreateKeyExW(k_root, L"shell\\open\\command", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k_cmd, NULL);
    LONG r3 = (r2 == ERROR_SUCCESS)
        ? RegSetValueExW(k_cmd, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)((wcslen(cmd) + 1) * sizeof(WCHAR)))
        : r2;
    if (k_cmd) RegCloseKey(k_cmd);
    RegCloseKey(k_root);
    return r1 == ERROR_SUCCESS && r2 == ERROR_SUCCESS && r3 == ERROR_SUCCESS;
}

/* ---- Part 1: OAuth Custom URI Scheme Round-Trips ---- */
static void test_oauth_uri(void)
{
    WCHAR out_path[MAX_PATH];
    get_temp_file(L"p6a_uri_cb.txt", out_path, MAX_PATH);
    DeleteFileW(out_path);

    CHECK(register_test_scheme(), "register HKCU\\Software\\Classes\\testoauth1440");

    /* 1a. Exact URI delivery via ShellExecuteExW */
    SHELLEXECUTEINFOW se;
    memset(&se, 0, sizeof se);
    se.cbSize = sizeof se;
    se.fMask = SEE_MASK_NOCLOSEPROCESS;
    se.lpVerb = L"open";
    se.lpFile = L"testoauth1440://cb?code=abc&state=123";
    se.nShow = SW_SHOWNORMAL;
    CHECK(ShellExecuteExW(&se) && se.hProcess != NULL, "ShellExecuteExW custom URI");
    if (se.hProcess) {
        WaitForSingleObject(se.hProcess, 30000);
        DWORD ec = 99;
        GetExitCodeProcess(se.hProcess, &ec);
        CloseHandle(se.hProcess);
        CHECK(ec == 0, "URI handler exit code=%lu", (unsigned long)ec);
    }
    BYTE buf[1024] = {0};
    DWORD got = 0;
    CHECK(read_all(out_path, buf, sizeof(buf) - 1, &got), "read URI callback output");
    buf[got] = 0;
    CHECK(strcmp((char *)buf, "argc=3|testoauth1440://cb?code=abc&state=123") == 0,
          "URI exact match got='%s'", (char *)buf);

    /* 1b. Anti-injection: quotes and spaces stay ONE encoded argument (argc=3, never split) */
    DeleteFileW(out_path);
    memset(&se, 0, sizeof se);
    se.cbSize = sizeof se;
    se.fMask = SEE_MASK_NOCLOSEPROCESS;
    se.lpVerb = L"open";
    se.lpFile = L"testoauth1440://cb?q=\"a b\"&state=456";
    se.nShow = SW_SHOWNORMAL;
    CHECK(ShellExecuteExW(&se) && se.hProcess != NULL, "ShellExecuteExW quoted URI");
    if (se.hProcess) {
        WaitForSingleObject(se.hProcess, 30000);
        CloseHandle(se.hProcess);
    }
    memset(buf, 0, sizeof buf);
    got = 0;
    CHECK(read_all(out_path, buf, sizeof(buf) - 1, &got), "read quoted URI callback output");
    buf[got] = 0;
    CHECK(strcmp((char *)buf, "argc=3|testoauth1440://cb?q=%22a%20b%22&state=456") == 0,
          "quoted URI single-arg encoded got='%s'", (char *)buf);

    /* 1c. Unregistered scheme returns ERROR_NO_ASSOCIATION */
    SetLastError(0);
    HINSTANCE hi = ShellExecuteW(NULL, L"open", L"no-such-scheme-1440://x", NULL, NULL, SW_SHOWNORMAL);
    CHECK((intptr_t)hi <= 32 && GetLastError() == ERROR_NO_ASSOCIATION,
          "unregistered scheme hi=%ld gle=%lu", (long)(intptr_t)hi, (unsigned long)GetLastError());

    /* 1d. Bad guest pointer probing on ShellExecuteExW / ShellExecuteExA */
    SetLastError(0);
    CHECK(!ShellExecuteExW((SHELLEXECUTEINFOW *)(uintptr_t)0x1000) && GetLastError() == ERROR_NOACCESS,
          "ShellExecuteExW bad ptr");
    SetLastError(0);
    CHECK(!ShellExecuteExA((SHELLEXECUTEINFOA *)(uintptr_t)0x1000) && GetLastError() == ERROR_NOACCESS,
          "ShellExecuteExA bad ptr");
    DeleteFileW(out_path);
}

/* ---- Part 2: Persistent Credential Manager & DPAPI ---- */
static const BYTE kEntropyBytes[] = "p6a-entropy-1440";
static const char kSecretUser[] = "dpapi-user-secret-1440";
static const char kSecretMachine[] = "dpapi-machine-secret-1440";

static void test_cred_and_dpapi(void)
{
    /* Clean slate */
    CredDeleteW(L"p6a-cred-local", CRED_TYPE_GENERIC, 0);
    CredDeleteW(L"p6a-cred-ent", CRED_TYPE_GENERIC, 0);
    CredDeleteW(L"p6a-cred-sess", CRED_TYPE_GENERIC, 0);
    CredDeleteW(L"p6a-cred-child", CRED_TYPE_GENERIC, 0);

    /* 2a. CredWriteW (LOCAL_MACHINE, ENTERPRISE, SESSION) + bad-pointer & size probing */
    static const BYTE blob_loc[] = "local-secret-blob";
    static const BYTE blob_ent[] = "enterprise-secret-blob";
    static const BYTE blob_ses[] = "session-secret-blob";
    CREDENTIALW c;
    memset(&c, 0, sizeof c);
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = L"p6a-cred-local";
    c.UserName = L"alice";
    c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    c.CredentialBlob = (BYTE *)blob_loc;
    c.CredentialBlobSize = sizeof(blob_loc) - 1;
    CHECK(CredWriteW(&c, 0), "CredWriteW LOCAL_MACHINE");

    c.TargetName = L"p6a-cred-ent";
    c.UserName = L"bob";
    c.Persist = CRED_PERSIST_ENTERPRISE;
    c.CredentialBlob = (BYTE *)blob_ent;
    c.CredentialBlobSize = sizeof(blob_ent) - 1;
    CHECK(CredWriteW(&c, 0), "CredWriteW ENTERPRISE");

    c.TargetName = L"p6a-cred-sess";
    c.UserName = L"carol";
    c.Persist = CRED_PERSIST_SESSION;
    c.CredentialBlob = (BYTE *)blob_ses;
    c.CredentialBlobSize = sizeof(blob_ses) - 1;
    CHECK(CredWriteW(&c, 0), "CredWriteW SESSION");

    /* Oversized blob -> RPC_X_BAD_STUB_DATA */
    static BYTE overblob[TT_CRED_MAX_BLOB + 1];
    c.CredentialBlob = overblob;
    c.CredentialBlobSize = sizeof overblob;
    SetLastError(0);
    CHECK(!CredWriteW(&c, 0) && GetLastError() == RPC_X_BAD_STUB_DATA, "CredWriteW oversized blob");

    /* Bad-pointer probing across CredWrite/Read/Enumerate/Delete */
    SetLastError(0);
    CHECK(!CredWriteW((CREDENTIALW *)(uintptr_t)0x1000, 0) && GetLastError() == ERROR_NOACCESS,
          "CredWriteW bad struct ptr");
    c.CredentialBlob = (BYTE *)(uintptr_t)0x1000;
    c.CredentialBlobSize = 16;
    SetLastError(0);
    CHECK(!CredWriteW(&c, 0) && GetLastError() == ERROR_NOACCESS, "CredWriteW bad blob ptr");
    c.CredentialBlob = (BYTE *)blob_ses;
    c.CredentialBlobSize = 4;
    c.TargetName = (WCHAR *)(uintptr_t)0x1000;
    SetLastError(0);
    CHECK(!CredWriteW(&c, 0) && GetLastError() == ERROR_NOACCESS, "CredWriteW bad target ptr");
    SetLastError(0);
    CHECK(!CredReadW(L"p6a-cred-local", CRED_TYPE_GENERIC, 0, (PCREDENTIALW *)(uintptr_t)0x1000) &&
          GetLastError() == ERROR_NOACCESS, "CredReadW bad out ptr");
    DWORD cnt = 0;
    PCREDENTIALW *elist = NULL;
    SetLastError(0);
    CHECK(!CredEnumerateW((WCHAR *)(uintptr_t)0x1000, 0, &cnt, &elist) &&
          GetLastError() == ERROR_NOACCESS, "CredEnumerateW bad filter ptr");
    SetLastError(0);
    CHECK(!CredEnumerateW(L"p6a-*", 0, (DWORD *)(uintptr_t)0x1000, &elist) &&
          GetLastError() == ERROR_NOACCESS, "CredEnumerateW bad count ptr");

    /* 2b. DPAPI CryptProtectData (user + entropy + description, and LOCAL_MACHINE) -> pass to child */
    DATA_BLOB in_u = { (DWORD)strlen(kSecretUser) + 1, (BYTE *)kSecretUser };
    DATA_BLOB ent = { sizeof(kEntropyBytes) - 1, (BYTE *)kEntropyBytes };
    DATA_BLOB out_u = {0, NULL};
    CHECK(CryptProtectData(&in_u, L"p6a-desc", &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_u),
          "CryptProtectData user+entropy");

    DATA_BLOB in_m = { (DWORD)strlen(kSecretMachine) + 1, (BYTE *)kSecretMachine };
    DATA_BLOB out_m = {0, NULL};
    CHECK(CryptProtectData(&in_m, L"p6a-mach", NULL, NULL, NULL,
                           CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE, &out_m),
          "CryptProtectData LOCAL_MACHINE");

    WCHAR u_path[MAX_PATH], m_path[MAX_PATH];
    get_temp_file(L"p6a_dpapi_u.bin", u_path, MAX_PATH);
    get_temp_file(L"p6a_dpapi_m.bin", m_path, MAX_PATH);
    CHECK(out_u.pbData && write_all(u_path, out_u.pbData, out_u.cbData), "save user DPAPI blob");
    CHECK(out_m.pbData && write_all(m_path, out_m.pbData, out_m.cbData), "save machine DPAPI blob");

    /* Tamper rejection (flip ciphertext byte -> ERROR_INVALID_DATA) */
    if (out_u.pbData && out_u.cbData > 4) {
        DATA_BLOB dec = {0, NULL};
        out_u.pbData[out_u.cbData - 1] ^= 0x55;
        SetLastError(0);
        CHECK(!CryptUnprotectData(&out_u, NULL, &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec) &&
              GetLastError() == ERROR_INVALID_DATA, "DPAPI tamper rejection");
        out_u.pbData[out_u.cbData - 1] ^= 0x55;
    }
    /* Missing entropy rejection */
    if (out_u.pbData) {
        DATA_BLOB dec = {0, NULL};
        SetLastError(0);
        CHECK(!CryptUnprotectData(&out_u, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &dec) &&
              GetLastError() == ERROR_INVALID_DATA, "DPAPI missing entropy rejection");
    }
    /* Bad prompt pointer probing */
    {
        DATA_BLOB tmp_out = {0, NULL};
        SetLastError(0);
        CHECK(!CryptProtectData(&in_u, NULL, NULL, NULL, (void *)(uintptr_t)0x1000, 0, &tmp_out) &&
              GetLastError() == ERROR_NOACCESS, "CryptProtectData bad prompt ptr");
    }
    if (out_u.pbData) LocalFree(out_u.pbData);
    if (out_m.pbData) LocalFree(out_m.pbData);

    /* 2c. Spawn child process to verify cross-process CredRead/Enumerate/Delete + DPAPI unprotect */
    int rc = run_self_child(L"--xproc-check", FALSE);
    CHECK(rc == 0, "xproc child failed rc=%d", rc);

    /* Verify child deleted p6a-cred-sess and wrote p6a-cred-child */
    PCREDENTIALW pc = NULL;
    SetLastError(0);
    CHECK(!CredReadW(L"p6a-cred-sess", CRED_TYPE_GENERIC, 0, &pc) && GetLastError() == ERROR_NOT_FOUND,
          "child deleted session cred");
    CHECK(CredReadW(L"p6a-cred-child", CRED_TYPE_GENERIC, 0, &pc) && pc && wcscmp(pc->UserName, L"child-u") == 0,
          "parent reads cred written by child");
    if (pc) CredFree(pc);

    CredDeleteW(L"p6a-cred-local", CRED_TYPE_GENERIC, 0);
    CredDeleteW(L"p6a-cred-ent", CRED_TYPE_GENERIC, 0);
    CredDeleteW(L"p6a-cred-child", CRED_TYPE_GENERIC, 0);
    DeleteFileW(u_path);
    DeleteFileW(m_path);

    /* 2d. CredProtectW/A + CredIsProtectedW/A + CredUnprotectW/A (DPAPI AES-256-GCM + tamper reject) */
    HMODULE hadv = GetModuleHandleA("advapi32.dll");
    typedef BOOL (WINAPI *pCredProtW)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *pCredUnprotW)(BOOL, WCHAR *, DWORD, WCHAR *, DWORD *);
    typedef BOOL (WINAPI *pCredIsProtW)(WCHAR *, DWORD *);
    pCredProtW fnProtW = (pCredProtW)GetProcAddress(hadv, "CredProtectW");
    pCredUnprotW fnUnprotW = (pCredUnprotW)GetProcAddress(hadv, "CredUnprotectW");
    pCredIsProtW fnIsProtW = (pCredIsProtW)GetProcAddress(hadv, "CredIsProtectedW");
    CHECK(fnProtW && fnUnprotW && fnIsProtW, "CredProtectW/UnprotectW/IsProtectedW exports");
    if (fnProtW && fnUnprotW && fnIsProtW) {
        WCHAR sec[] = L"P6A-Secret-Token-1440";
        WCHAR prot[512] = {0};
        DWORD plen = 512, ptype = 0;
        CHECK(fnProtW(FALSE, sec, (DWORD)wcslen(sec) + 1, prot, &plen, &ptype) && ptype == 1,
              "CredProtectW roundtrip");
        DWORD is_t = 99;
        CHECK(fnIsProtW(prot, &is_t) && is_t == 1, "CredIsProtectedW protected=1");
        CHECK(fnIsProtW(sec, &is_t) && is_t == 0, "CredIsProtectedW plain=0");
        WCHAR back[128] = {0};
        DWORD blen = 128;
        CHECK(fnUnprotW(FALSE, prot, (DWORD)wcslen(prot), back, &blen) && wcscmp(back, sec) == 0,
              "CredUnprotectW exact recovery");
        /* Tamper a Base64 char in the encrypted payload -> AES-GCM tag rejects with ERROR_INVALID_DATA */
        size_t idx = wcslen(prot) - 4;
        prot[idx] = (prot[idx] == L'A') ? L'B' : L'A';
        blen = 128;
        SetLastError(0);
        CHECK(!fnUnprotW(FALSE, prot, (DWORD)wcslen(prot), back, &blen) &&
              GetLastError() == ERROR_INVALID_DATA, "CredUnprotectW rejects tampered ciphertext");
    }

    /* 2d2. CredProtectA / CredIsProtectedA / CredUnprotectA + legacy TTCP1: compat */
    {
        typedef BOOL (WINAPI *pCredProtA)(BOOL, char *, DWORD, char *, DWORD *, DWORD *);
        typedef BOOL (WINAPI *pCredUnprotA)(BOOL, char *, DWORD, char *, DWORD *);
        typedef BOOL (WINAPI *pCredIsProtA)(char *, DWORD *);
        pCredProtA fnProtA = (pCredProtA)GetProcAddress(hadv, "CredProtectA");
        pCredUnprotA fnUnprotA = (pCredUnprotA)GetProcAddress(hadv, "CredUnprotectA");
        pCredIsProtA fnIsProtA = (pCredIsProtA)GetProcAddress(hadv, "CredIsProtectedA");
        CHECK(fnProtA && fnUnprotA && fnIsProtA, "CredProtectA/UnprotectA/IsProtectedA exports");
        if (fnProtA && fnUnprotA && fnIsProtA) {
            char seca[] = "Ansi-Secret-1440";
            char prota[512] = {0};
            DWORD plen = 512, ptype = 0;
            CHECK(fnProtA(FALSE, seca, (DWORD)strlen(seca) + 1, prota, &plen, &ptype) && ptype == 1,
                  "CredProtectA roundtrip");
            DWORD is_t = 99;
            CHECK(fnIsProtA(prota, &is_t) && is_t == 1, "CredIsProtectedA protected=1");
            CHECK(fnIsProtA(seca, &is_t) && is_t == 0, "CredIsProtectedA plain=0");
            char backa[128] = {0};
            DWORD blen = 128;
            CHECK(fnUnprotA(FALSE, prota, (DWORD)strlen(prota), backa, &blen) && strcmp(backa, seca) == 0,
                  "CredUnprotectA exact recovery");
            size_t idx = strlen(prota) - 4;
            prota[idx] = (prota[idx] == 'A') ? 'B' : 'A';
            blen = 128;
            SetLastError(0);
            CHECK(!fnUnprotA(FALSE, prota, (DWORD)strlen(prota), backa, &blen) &&
                  GetLastError() == ERROR_INVALID_DATA, "CredUnprotectA rejects tampered ciphertext");

            /* Legacy TTCP1: backward-compatibility check (per-process key, strict Base64 + WCHAR even-byte check) */
            is_t = 99;
            CHECK(fnIsProtA("TTCP1:AAAA", &is_t) && is_t == 1, "CredIsProtectedA legacy TTCP1:");
            blen = sizeof backa;
            CHECK(fnUnprotA(FALSE, "TTCP1:AAAA", 10, backa, &blen) && blen == 3,
                  "CredUnprotectA legacy TTCP1: decode (len=%lu)", (unsigned long)blen);
            SetLastError(0);
            blen = sizeof backa;
            CHECK(!fnUnprotA(FALSE, "TTCP1:AAA", 9, backa, &blen) && GetLastError() == ERROR_INVALID_DATA,
                  "CredUnprotectA legacy TTCP1: rejects unpadded Base64");
        }
    }

    /* 2e. CryptProtectMemory / CryptUnprotectMemory (scopes + block-size validation) */
    BYTE mem16[32], orig16[32];
    for (int i = 0; i < 32; i++) mem16[i] = orig16[i] = (BYTE)(0x30 + i);
    DWORD scopes[3] = { CRYPTPROTECTMEMORY_SAME_PROCESS, CRYPTPROTECTMEMORY_CROSS_PROCESS, CRYPTPROTECTMEMORY_SAME_LOGON };
    for (int i = 0; i < 3; i++) {
        CHECK(CryptProtectMemory(mem16, 32, scopes[i]) && memcmp(mem16, orig16, 32) != 0,
              "CryptProtectMemory scope %lu", (unsigned long)scopes[i]);
        CHECK(CryptUnprotectMemory(mem16, 32, scopes[i]) && memcmp(mem16, orig16, 32) == 0,
              "CryptUnprotectMemory scope %lu", (unsigned long)scopes[i]);
    }
    SetLastError(0);
    CHECK(!CryptProtectMemory(mem16, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptProtectMemory 0B");
    SetLastError(0);
    CHECK(!CryptProtectMemory(mem16, 15, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptProtectMemory 15B");
    SetLastError(0);
    CHECK(!CryptProtectMemory(mem16, 16, 3) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptProtectMemory flags=3");
    SetLastError(0);
    CHECK(!CryptProtectMemory((void *)(uintptr_t)0x1000, 16, 0) && GetLastError() == ERROR_NOACCESS,
          "CryptProtectMemory bad ptr");
}

/* ---- Part 3: webauthn.dll ---- */

/* Minimal ASN.1 DER ECDSA signature (SEQUENCE { INTEGER r, INTEGER s }) -> raw 64-byte (r||s) for BCrypt */
static BOOL der_ecdsa_to_raw64(const BYTE *der, DWORD len, BYTE raw[64])
{
    memset(raw, 0, 64);
    if (len < 8 || der[0] != 0x30) return FALSE;
    DWORD pos = 2;
    if (der[1] & 0x80) return FALSE;
    if (pos + der[1] != len) return FALSE;
    for (int part = 0; part < 2; part++) {
        if (pos + 2 > len || der[pos] != 0x02) return FALSE;
        DWORD ilen = der[pos + 1];
        pos += 2;
        if (pos + ilen > len || ilen == 0) return FALSE;
        const BYTE *p = der + pos;
        pos += ilen;
        while (ilen > 0 && *p == 0) { p++; ilen--; }
        if (ilen > 32) return FALSE;
        memcpy(raw + part * 32 + (32 - ilen), p, ilen);
    }
    return pos == len;
}

static BOOL verify_es256_sig_bcrypt(const BYTE pub_x[32], const BYTE pub_y[32],
                                    const BYTE *auth_data, DWORD auth_len,
                                    const BYTE *client_json, DWORD json_len,
                                    const BYTE *der_sig, DWORD der_len)
{
    BYTE raw_sig[64];
    if (!der_ecdsa_to_raw64(der_sig, der_len, raw_sig)) return FALSE;

    BCRYPT_ALG_HANDLE h_sha = NULL, h_ec = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;
    BCRYPT_KEY_HANDLE hk = NULL;
    BYTE cd_hash[32], msg_hash[32];
    BOOL ok = FALSE;

    if (BCryptOpenAlgorithmProvider(&h_sha, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) goto out;
    if (BCryptCreateHash(h_sha, &hh, NULL, 0, NULL, 0, 0) != 0) goto out;
    if (BCryptHashData(hh, (PUCHAR)client_json, json_len, 0) != 0) goto out;
    if (BCryptFinishHash(hh, cd_hash, 32, 0) != 0) goto out;
    BCryptDestroyHash(hh); hh = NULL;

    if (BCryptCreateHash(h_sha, &hh, NULL, 0, NULL, 0, 0) != 0) goto out;
    if (BCryptHashData(hh, (PUCHAR)auth_data, auth_len, 0) != 0) goto out;
    if (BCryptHashData(hh, cd_hash, 32, 0) != 0) goto out;
    if (BCryptFinishHash(hh, msg_hash, 32, 0) != 0) goto out;

    if (BCryptOpenAlgorithmProvider(&h_ec, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) != 0) goto out;
    struct {
        BCRYPT_ECCKEY_BLOB hdr;
        BYTE x[32];
        BYTE y[32];
    } blob;
    blob.hdr.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    blob.hdr.cbKey = 32;
    memcpy(blob.x, pub_x, 32);
    memcpy(blob.y, pub_y, 32);
    if (BCryptImportKeyPair(h_ec, NULL, BCRYPT_ECCPUBLIC_BLOB, &hk, (PUCHAR)&blob, sizeof blob, 0) != 0) goto out;
    ok = (BCryptVerifySignature(hk, NULL, msg_hash, 32, raw_sig, 64, 0) == 0);

out:
    if (hk) BCryptDestroyKey(hk);
    if (h_ec) BCryptCloseAlgorithmProvider(h_ec, 0);
    if (hh) BCryptDestroyHash(hh);
    if (h_sha) BCryptCloseAlgorithmProvider(h_sha, 0);
    return ok;
}

static void test_webauthn_default(void)
{
    HMODULE hwa = LoadLibraryW(L"webauthn.dll");
    CHECK(hwa != NULL, "LoadLibraryW(webauthn.dll)");
    if (!hwa) return;

    fn_GetApiVer pVer = (fn_GetApiVer)GetProcAddress(hwa, "WebAuthNGetApiVersionNumber");
    fn_IsUvpa pUvpa = (fn_IsUvpa)GetProcAddress(hwa, "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable");
    fn_GetErrName pErrName = (fn_GetErrName)GetProcAddress(hwa, "WebAuthNGetErrorName");
    fn_GetDomErr pDomErr = (fn_GetDomErr)GetProcAddress(hwa, "WebAuthNGetW3CExceptionDOMError");
    fn_GetCancelId pCancelId = (fn_GetCancelId)GetProcAddress(hwa, "WebAuthNGetCancellationId");
    fn_CancelOp pCancel = (fn_CancelOp)GetProcAddress(hwa, "WebAuthNCancelCurrentOperation");
    fn_MakeCred pMake = (fn_MakeCred)GetProcAddress(hwa, "WebAuthNAuthenticatorMakeCredential");
    fn_GetAssert pAssert = (fn_GetAssert)GetProcAddress(hwa, "WebAuthNAuthenticatorGetAssertion");
    fn_FreeAttest pFreeAtt = (fn_FreeAttest)GetProcAddress(hwa, "WebAuthNFreeCredentialAttestation");
    fn_FreeAssert pFreeAs = (fn_FreeAssert)GetProcAddress(hwa, "WebAuthNFreeAssertion");
    fn_GetList pGetList = (fn_GetList)GetProcAddress(hwa, "WebAuthNGetPlatformCredentialList");
    fn_FreeList pFreeList = (fn_FreeList)GetProcAddress(hwa, "WebAuthNFreePlatformCredentialList");
    fn_DelCred pDelCred = (fn_DelCred)GetProcAddress(hwa, "WebAuthNDeletePlatformCredential");

    CHECK(pVer && pUvpa && pErrName && pDomErr && pCancelId && pCancel &&
          pMake && pAssert && pFreeAtt && pFreeAs && pGetList && pFreeList && pDelCred,
          "all 13 webauthn.dll exports present");
    if (!pVer || !pUvpa || !pErrName || !pDomErr || !pCancelId || !pCancel ||
        !pMake || !pAssert || !pFreeAtt || !pFreeAs || !pGetList || !pFreeList || !pDelCred) {
        FreeLibrary(hwa);
        return;
    }

    CHECK(pVer() == 7, "WebAuthNGetApiVersionNumber == 7 (got %lu)", (unsigned long)pVer());

    BOOL avail = TRUE;
    CHECK(pUvpa(&avail) == S_OK && avail == FALSE, "UVPA default FALSE");
    /* Win11 26100 (S144-OPEN-3 / S144-RP-18 + own-tests/table.tsv): NULL pbAvailable returns S_OK */
    CHECK(pUvpa(NULL) == S_OK, "UVPA NULL");
    CHECK(pUvpa((BOOL *)(uintptr_t)0x1000) == (HRESULT)0x800703E6u, "UVPA bad ptr");

    CHECK(wcscmp(pErrName(S_OK), L"Success") == 0, "GetErrorName S_OK");
    CHECK(wcscmp(pErrName((HRESULT)0x8009000Fu), L"InvalidStateError") == 0, "GetErrorName NTE_EXISTS");
    CHECK(wcscmp(pErrName((HRESULT)0x80090029u), L"ConstraintError") == 0, "GetErrorName NTE_NOT_SUPPORTED");
    CHECK(wcscmp(pErrName((HRESULT)0x80090036u), L"NotAllowedError") == 0, "GetErrorName NTE_USER_CANCELLED");
    CHECK(wcscmp(pErrName(E_ACCESSDENIED), L"SecurityError") == 0, "GetErrorName E_ACCESSDENIED");

    CHECK(pDomErr(S_OK) == S_OK, "GetW3CExceptionDOMError S_OK");
    CHECK(pDomErr((HRESULT)0x8009000Fu) == (HRESULT)0x8070000Bu, "GetW3CExceptionDOMError NTE_EXISTS");
    CHECK(pDomErr((HRESULT)0x80090029u) == (HRESULT)0x8070001Au, "GetW3CExceptionDOMError NTE_NOT_SUPPORTED");
    CHECK(pDomErr((HRESULT)0x800704C7u) == (HRESULT)0x80700023u, "GetW3CExceptionDOMError ERROR_CANCELLED");

    GUID cid1 = {0}, cid2 = {0};
    CHECK(pCancelId(&cid1) == S_OK && pCancelId(&cid2) == S_OK && memcmp(&cid1, &cid2, sizeof cid1) != 0,
          "WebAuthNGetCancellationId unique v4 UUIDs");
    CHECK(pCancelId(NULL) == E_INVALIDARG && pCancelId((GUID *)(uintptr_t)0x1000) == (HRESULT)0x800703E6u,
          "WebAuthNGetCancellationId bad ptr");
    CHECK(pCancel(&cid1) == S_OK, "WebAuthNCancelCurrentOperation");
    CHECK(pCancel(NULL) == E_INVALIDARG && pCancel((const GUID *)(uintptr_t)0x1000) == (HRESULT)0x800703E6u,
          "WebAuthNCancelCurrentOperation bad ptr");

    /* MakeCredential / GetAssertion validation + cancellation + default NTE_NOT_SUPPORTED + bad ptrs */
    WA_RP_INFO rp = { 1, L"example.com", L"Example", NULL };
    BYTE uid[] = { 1, 2, 3, 4 };
    WA_USER_INFO user = { 1, sizeof uid, uid, L"alice@example.com", NULL, L"Alice" };
    WA_COSE_PARAM cp = { 1, L"public-key", -7 };
    WA_COSE_PARAMS cps = { 1, &cp };
    const char *json = "{\"type\":\"webauthn.create\",\"challenge\":\"AAAA\",\"origin\":\"https://example.com\"}";
    WA_CLIENT_DATA cd = { 1, (DWORD)strlen(json), (BYTE *)json, L"SHA-256" };
    WA_MAKE_CRED_OPTS mopts;
    memset(&mopts, 0, sizeof mopts);
    mopts.dwVersion = 4;
    mopts.pCancellationId = &cid1;
    WA_CRED_ATTESTATION *att = (WA_CRED_ATTESTATION *)(uintptr_t)0xdead;
    HWND hwnd = GetDesktopWindow();

    CHECK(pMake(NULL, &rp, &user, &cps, &cd, &mopts, &att) == (HRESULT)0x80090027u && att == NULL,
          "MakeCredential NULL hWnd -> NTE_INVALID_PARAMETER");
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, &mopts, &att) == (HRESULT)0x80090036u && att == NULL,
          "MakeCredential cancelled -> NTE_USER_CANCELLED");
    mopts.pCancellationId = &cid2;
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, &mopts, &att) == (HRESULT)0x80090029u && att == NULL,
          "MakeCredential headless default -> NTE_NOT_SUPPORTED");
    /* Bad struct version & bad pointers (Win11 26100 S150-RP-29: NTE_INVALID_PARAMETER = 0x80090027) */
    mopts.dwVersion = 99;
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, &mopts, &att) == (HRESULT)0x80090027u, "MakeCredential bad dwVersion");
    CHECK(pMake(hwnd, (WA_RP_INFO *)(uintptr_t)0x1000, &user, &cps, &cd, NULL, &att) == (HRESULT)0x800703E6u,
          "MakeCredential bad rp ptr");
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, NULL, (WA_CRED_ATTESTATION **)(uintptr_t)0x1000) == (HRESULT)0x800703E6u,
          "MakeCredential bad out ptr");

    WA_GET_ASSERT_OPTS aopts;
    memset(&aopts, 0, sizeof aopts);
    aopts.dwVersion = 5;
    aopts.pCancellationId = &cid1;
    WA_ASSERTION *as = (WA_ASSERTION *)(uintptr_t)0xdead;
    CHECK(pAssert(NULL, L"example.com", &cd, &aopts, &as) == (HRESULT)0x80090027u && as == NULL,
          "GetAssertion NULL hWnd -> NTE_INVALID_PARAMETER");
    CHECK(pAssert(hwnd, L"example.com", &cd, &aopts, &as) == (HRESULT)0x80090036u && as == NULL,
          "GetAssertion cancelled -> NTE_USER_CANCELLED");
    aopts.pCancellationId = &cid2;
    CHECK(pAssert(hwnd, L"example.com", &cd, &aopts, &as) == (HRESULT)0x80090029u && as == NULL,
          "GetAssertion headless default -> NTE_NOT_SUPPORTED");
    CHECK(pAssert(hwnd, (const WCHAR *)(uintptr_t)0x1000, &cd, NULL, &as) == (HRESULT)0x800703E6u,
          "GetAssertion bad rpId ptr");

    /* Safe no-op frees */
    pFreeAtt(NULL);
    pFreeAtt((WA_CRED_ATTESTATION *)(uintptr_t)0x12345678);
    pFreeAs(NULL);
    pFreeAs((WA_ASSERTION *)(uintptr_t)0x12345678);
    pFreeList(NULL);
    pFreeList((WA_CRED_DETAILS_LIST *)(uintptr_t)0x12345678);
    CHECK(pDelCred(4, (const BYTE *)(uintptr_t)0x1000) == (HRESULT)0x800703E6u, "DeletePlatformCredential bad ptr");

    FreeLibrary(hwa);

    /* Run child with TITANIA_WEBAUTHN_PLATFORM=1 to exercise real ES256 CBOR/CTAP2 + BCrypt verify */
    int rc = run_self_child(L"--webauthn-platform", TRUE);
    CHECK(rc == 0, "webauthn platform child failed rc=%d", rc);
}

static int run_webauthn_platform_child(void)
{
    HMODULE hwa = LoadLibraryW(L"webauthn.dll");
    CHECK(hwa != NULL, "child LoadLibraryW(webauthn.dll)");
    if (!hwa) return 1;

    fn_IsUvpa pUvpa = (fn_IsUvpa)GetProcAddress(hwa, "WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable");
    fn_MakeCred pMake = (fn_MakeCred)GetProcAddress(hwa, "WebAuthNAuthenticatorMakeCredential");
    fn_GetAssert pAssert = (fn_GetAssert)GetProcAddress(hwa, "WebAuthNAuthenticatorGetAssertion");
    fn_FreeAttest pFreeAtt = (fn_FreeAttest)GetProcAddress(hwa, "WebAuthNFreeCredentialAttestation");
    fn_FreeAssert pFreeAs = (fn_FreeAssert)GetProcAddress(hwa, "WebAuthNFreeAssertion");
    fn_GetList pGetList = (fn_GetList)GetProcAddress(hwa, "WebAuthNGetPlatformCredentialList");
    fn_FreeList pFreeList = (fn_FreeList)GetProcAddress(hwa, "WebAuthNFreePlatformCredentialList");
    fn_DelCred pDelCred = (fn_DelCred)GetProcAddress(hwa, "WebAuthNDeletePlatformCredential");

    BOOL avail = FALSE;
    CHECK(pUvpa(&avail) == S_OK && avail == TRUE, "platform UVPA == TRUE");

    WA_RP_INFO rp = { 1, L"login.titania.test", L"Titania Auth", NULL };
    BYTE uid[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x42 };
    WA_USER_INFO user = { 1, sizeof uid, uid, L"player1", NULL, L"Player One" };
    WA_COSE_PARAM cp = { 1, L"public-key", -7 };
    WA_COSE_PARAMS cps = { 1, &cp };
    const char *cjson = "{\"type\":\"webauthn.create\",\"challenge\":\"Y2hhbGxlbmdl\",\"origin\":\"https://login.titania.test\"}";
    WA_CLIENT_DATA cd = { 1, (DWORD)strlen(cjson), (BYTE *)cjson, L"SHA-256" };
    WA_MAKE_CRED_OPTS mopts;
    memset(&mopts, 0, sizeof mopts);
    mopts.dwVersion = 4;
    mopts.bRequireResidentKey = TRUE;

    HWND hwnd = GetDesktopWindow();
    WA_CRED_ATTESTATION *att = NULL;
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, &mopts, &att) == S_OK && att != NULL, "platform MakeCredential");
    if (!att) return 2;

    CHECK(att->dwVersion == 4 && att->pwszFormatType && wcscmp(att->pwszFormatType, L"none") == 0,
          "attestation format none");
    CHECK(att->cbCredentialId == 32 && att->pbCredentialId != NULL, "credId 32B");
    CHECK(att->cbAuthenticatorData == 164 && att->pbAuthenticatorData != NULL,
          "authData 164B (got %lu)", (unsigned long)att->cbAuthenticatorData);
    CHECK(att->pbAuthenticatorData[32] == 0x45, "authData flags UP|UV|AT");
    CHECK(att->cbAttestationObject > att->cbAuthenticatorData && att->pbAttestationObject[0] == 0xA3,
          "CBOR attestationObject map(3)");

    /* Extract (X, Y) from canonical COSE_Key at offset 32+1+4+16+2+32 = 87 */
    BYTE pub_x[32], pub_y[32], cred_id[32];
    const BYTE *cose = att->pbAuthenticatorData + 87;
    CHECK(cose[0] == 0xA5 && cose[1] == 0x01 && cose[2] == 0x02 && cose[3] == 0x03 && cose[4] == 0x26 &&
          cose[5] == 0x20 && cose[6] == 0x01 && cose[7] == 0x21 && cose[8] == 0x58 && cose[9] == 0x20 &&
          cose[42] == 0x22 && cose[43] == 0x58 && cose[44] == 0x20, "COSE_Key ES256 P-256 CBOR structure");
    memcpy(pub_x, cose + 10, 32);
    memcpy(pub_y, cose + 45, 32);
    memcpy(cred_id, att->pbCredentialId, 32);
    pFreeAtt(att);

    /* Exclude list rejects duplicate credential with NTE_EXISTS */
    WA_CREDENTIAL_EX ex = { 1, 32, cred_id, L"public-key", 0x10 };
    WA_CREDENTIAL_EX *ex_arr[1] = { &ex };
    WA_CREDENTIAL_LIST ex_list = { 1, ex_arr };
    mopts.pExcludeCredentialList = &ex_list;
    WA_CRED_ATTESTATION *att2 = NULL;
    CHECK(pMake(hwnd, &rp, &user, &cps, &cd, &mopts, &att2) == (HRESULT)0x8009000Fu && att2 == NULL,
          "MakeCredential exclude -> NTE_EXISTS");

    /* Platform credential list contains our credential */
    WA_GET_CREDS_OPTS lopts = { 1, L"login.titania.test", FALSE };
    WA_CRED_DETAILS_LIST *clist = NULL;
    CHECK(pGetList(&lopts, &clist) == S_OK && clist && clist->cCredentialDetails >= 1,
          "GetPlatformCredentialList");
    if (clist) {
        BOOL found = FALSE;
        for (DWORD i = 0; i < clist->cCredentialDetails; i++) {
            WA_CRED_DETAILS *d = clist->ppCredentialDetails[i];
            if (d->cbCredentialID == 32 && memcmp(d->pbCredentialID, cred_id, 32) == 0 &&
                d->pRpInformation && wcscmp(d->pRpInformation->pwszId, L"login.titania.test") == 0 &&
                d->pUserInformation && d->pUserInformation->cbId == sizeof uid &&
                memcmp(d->pUserInformation->pbId, uid, sizeof uid) == 0)
                found = TRUE;
        }
        CHECK(found, "GetPlatformCredentialList matched created passkey");
        pFreeList(clist);
    }

    /* GetAssertion + real cryptographic ECDSA P-256 verification via BCrypt + signCount increment */
    const char *ajson = "{\"type\":\"webauthn.get\",\"challenge\":\"YXNzZXJ0\",\"origin\":\"https://login.titania.test\"}";
    WA_CLIENT_DATA acd = { 1, (DWORD)strlen(ajson), (BYTE *)ajson, L"SHA-256" };
    WA_GET_ASSERT_OPTS aopts;
    memset(&aopts, 0, sizeof aopts);
    aopts.dwVersion = 5;
    aopts.pAllowCredentialList = &ex_list;

    WA_ASSERTION *as1 = NULL, *as2 = NULL;
    CHECK(pAssert(hwnd, L"login.titania.test", &acd, &aopts, &as1) == S_OK && as1 != NULL, "GetAssertion #1");
    if (as1) {
        CHECK(as1->cbAuthenticatorData == 37 && as1->pbAuthenticatorData[32] == 0x05, "assertion authData 37B");
        DWORD sc1 = ((DWORD)as1->pbAuthenticatorData[33] << 24) | ((DWORD)as1->pbAuthenticatorData[34] << 16) |
                    ((DWORD)as1->pbAuthenticatorData[35] << 8) | as1->pbAuthenticatorData[36];
        CHECK(sc1 == 1, "signCount #1 == 1 (got %lu)", (unsigned long)sc1);
        CHECK(as1->cbSignature >= 64 && as1->cbSignature <= 73 && as1->pbSignature[0] == 0x30,
              "DER ECDSA signature present (len=%lu)", (unsigned long)as1->cbSignature);
        CHECK(verify_es256_sig_bcrypt(pub_x, pub_y, as1->pbAuthenticatorData, as1->cbAuthenticatorData,
                                      (const BYTE *)ajson, (DWORD)strlen(ajson),
                                      as1->pbSignature, as1->cbSignature),
              "BCrypt ECDSA P-256 verified WebAuthN assertion signature!");
        CHECK(as1->cbUserId == sizeof uid && memcmp(as1->pbUserId, uid, sizeof uid) == 0, "assertion userId");
        pFreeAs(as1);
    }

    CHECK(pAssert(hwnd, L"login.titania.test", &acd, &aopts, &as2) == S_OK && as2 != NULL, "GetAssertion #2");
    if (as2) {
        DWORD sc2 = ((DWORD)as2->pbAuthenticatorData[33] << 24) | ((DWORD)as2->pbAuthenticatorData[34] << 16) |
                    ((DWORD)as2->pbAuthenticatorData[35] << 8) | as2->pbAuthenticatorData[36];
        CHECK(sc2 == 2, "signCount #2 == 2 (got %lu)", (unsigned long)sc2);
        pFreeAs(as2);
    }

    /* Delete credential -> subsequent GetAssertion returns NTE_NOT_FOUND */
    CHECK(pDelCred(32, cred_id) == S_OK, "DeletePlatformCredential");
    CHECK(pDelCred(32, cred_id) == (HRESULT)0x80090011u, "DeletePlatformCredential 2nd -> NTE_NOT_FOUND");
    WA_ASSERTION *as3 = NULL;
    CHECK(pAssert(hwnd, L"login.titania.test", &acd, &aopts, &as3) == (HRESULT)0x80090011u && as3 == NULL,
          "GetAssertion after delete -> NTE_NOT_FOUND");

    FreeLibrary(hwa);
    return g_fails ? 1 : 0;
}

/* ---- Child modes ---- */
static DWORD WINAPI suspend_probe_worker(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    PCREDENTIALW c = NULL;
    if (CredReadW(L"P6A-CRED-LOCAL", CRED_TYPE_GENERIC, 0, &c) && c) CredFree(c);
    SetEvent(ev);
    Sleep(500);
    return 0;
}

static int run_xproc_child(void)
{
    PCREDENTIALW c = NULL;
    CHECK(CredReadW(L"P6A-CRED-LOCAL", CRED_TYPE_GENERIC, 0, &c) && c &&
          wcscmp(c->UserName, L"alice") == 0 && c->Persist == CRED_PERSIST_LOCAL_MACHINE,
          "xproc CredReadW LOCAL_MACHINE");
    if (c) CredFree(c);
    /* Verify zero tt_nosuspend leak on second process joining active session (Review #1) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, suspend_probe_worker, ev, 0, NULL);
        CHECK(ev && th, "create suspend_probe_worker");
        if (ev && th) {
            WaitForSingleObject(ev, 5000);
            DWORD sc = SuspendThread(th);
            CHECK(sc == 0, "SuspendThread after CredReadW in 2nd process (sc=%lu)", (unsigned long)sc);
            if (sc != (DWORD)-1) {
                DWORD rc = ResumeThread(th);
                CHECK(rc == 1, "ResumeThread after SuspendThread (rc=%lu)", (unsigned long)rc);
            }
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        if (ev) CloseHandle(ev);
    }
    c = NULL;
    CHECK(CredReadW(L"p6a-cred-ent", CRED_TYPE_GENERIC, 0, &c) && c &&
          wcscmp(c->UserName, L"bob") == 0 && c->Persist == CRED_PERSIST_ENTERPRISE,
          "xproc CredReadW ENTERPRISE");
    if (c) CredFree(c);
    c = NULL;
    CHECK(CredReadW(L"p6a-cred-sess", CRED_TYPE_GENERIC, 0, &c) && c &&
          wcscmp(c->UserName, L"carol") == 0 && c->Persist == CRED_PERSIST_SESSION,
          "xproc CredReadW SESSION (live parent)");
    if (c) CredFree(c);

    DWORD cnt = 0;
    PCREDENTIALW *list = NULL;
    CHECK(CredEnumerateW(L"p6a-cred-*", 0, &cnt, &list) && cnt == 3,
          "xproc CredEnumerateW wildcard cnt=%lu", (unsigned long)cnt);
    if (list) CredFree(list);

    CHECK(CredDeleteW(L"p6a-cred-sess", CRED_TYPE_GENERIC, 0), "xproc CredDeleteW SESSION");

    CREDENTIALW cw;
    memset(&cw, 0, sizeof cw);
    cw.Type = CRED_TYPE_GENERIC;
    cw.TargetName = L"p6a-cred-child";
    cw.UserName = L"child-u";
    cw.Persist = CRED_PERSIST_LOCAL_MACHINE;
    cw.CredentialBlob = (BYTE *)"ok";
    cw.CredentialBlobSize = 2;
    CHECK(CredWriteW(&cw, 0), "xproc CredWriteW from child");

    /* Decrypt parent's user + machine DPAPI blobs */
    WCHAR u_path[MAX_PATH], m_path[MAX_PATH];
    get_temp_file(L"p6a_dpapi_u.bin", u_path, MAX_PATH);
    get_temp_file(L"p6a_dpapi_m.bin", m_path, MAX_PATH);
    BYTE buf[4096];
    DWORD got = 0;
    DATA_BLOB ent = { sizeof(kEntropyBytes) - 1, (BYTE *)kEntropyBytes };
    if (read_all(u_path, buf, sizeof buf, &got)) {
        DATA_BLOB in = { got, buf }, out = {0, NULL};
        WCHAR *desc = NULL;
        CHECK(CryptUnprotectData(&in, &desc, &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out) &&
              out.cbData == strlen(kSecretUser) + 1 && strcmp((char *)out.pbData, kSecretUser) == 0 &&
              desc && wcscmp(desc, L"p6a-desc") == 0, "xproc CryptUnprotectData user+entropy");
        if (out.pbData) LocalFree(out.pbData);
        if (desc) LocalFree(desc);
    } else {
        CHECK(0, "read user DPAPI blob");
    }
    if (read_all(m_path, buf, sizeof buf, &got)) {
        DATA_BLOB in = { got, buf }, out = {0, NULL};
        WCHAR *desc = NULL;
        CHECK(CryptUnprotectData(&in, &desc, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out) &&
              out.cbData == strlen(kSecretMachine) + 1 && strcmp((char *)out.pbData, kSecretMachine) == 0 &&
              desc && wcscmp(desc, L"p6a-mach") == 0, "xproc CryptUnprotectData LOCAL_MACHINE");
        if (out.pbData) LocalFree(out.pbData);
        if (desc) LocalFree(desc);
    } else {
        CHECK(0, "read machine DPAPI blob");
    }
    return g_fails ? 1 : 0;
}

static int run_setup_cold(void)
{
    CHECK(register_test_scheme(), "cold setup register scheme");
    CREDENTIALW c;
    memset(&c, 0, sizeof c);
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = L"p6a-cold-local";
    c.UserName = L"cold-loc";
    c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    c.CredentialBlob = (BYTE *)"cold-local-secret";
    c.CredentialBlobSize = 17;
    CHECK(CredWriteW(&c, 0), "cold write LOCAL_MACHINE");

    c.TargetName = L"p6a-cold-ent";
    c.UserName = L"cold-ent";
    c.Persist = CRED_PERSIST_ENTERPRISE;
    c.CredentialBlob = (BYTE *)"cold-ent-secret";
    c.CredentialBlobSize = 15;
    CHECK(CredWriteW(&c, 0), "cold write ENTERPRISE");

    c.TargetName = L"p6a-cold-sess";
    c.UserName = L"cold-ses";
    c.Persist = CRED_PERSIST_SESSION;
    c.CredentialBlob = (BYTE *)"cold-sess-secret";
    c.CredentialBlobSize = 16;
    CHECK(CredWriteW(&c, 0), "cold write SESSION");

    DATA_BLOB in_u = { (DWORD)strlen(kSecretUser) + 1, (BYTE *)kSecretUser };
    DATA_BLOB ent = { sizeof(kEntropyBytes) - 1, (BYTE *)kEntropyBytes };
    DATA_BLOB out_u = {0, NULL};
    CHECK(CryptProtectData(&in_u, L"cold-u", &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_u),
          "cold CryptProtectData user");
    WCHAR p[MAX_PATH];
    get_temp_file(L"p6a_cold_dpapi.bin", p, MAX_PATH);
    CHECK(out_u.pbData && write_all(p, out_u.pbData, out_u.cbData), "save cold DPAPI blob");
    if (out_u.pbData) LocalFree(out_u.pbData);
    return g_fails ? 1 : 0;
}

static int run_verify_cold(void)
{
    PCREDENTIALW c = NULL;
    CHECK(CredReadW(L"p6a-cold-local", CRED_TYPE_GENERIC, 0, &c) && c &&
          c->CredentialBlobSize == 17 && memcmp(c->CredentialBlob, "cold-local-secret", 17) == 0,
          "cold LOCAL_MACHINE persisted");
    if (c) CredFree(c);
    c = NULL;
    CHECK(CredReadW(L"p6a-cold-ent", CRED_TYPE_GENERIC, 0, &c) && c &&
          c->CredentialBlobSize == 15 && memcmp(c->CredentialBlob, "cold-ent-secret", 15) == 0,
          "cold ENTERPRISE persisted");
    if (c) CredFree(c);
    c = NULL;
    SetLastError(0);
    CHECK(!CredReadW(L"p6a-cold-sess", CRED_TYPE_GENERIC, 0, &c) && GetLastError() == ERROR_NOT_FOUND,
          "cold SESSION cleared across cold restart");

    WCHAR p[MAX_PATH];
    get_temp_file(L"p6a_cold_dpapi.bin", p, MAX_PATH);
    BYTE buf[4096];
    DWORD got = 0;
    DATA_BLOB ent = { sizeof(kEntropyBytes) - 1, (BYTE *)kEntropyBytes };
    if (read_all(p, buf, sizeof buf, &got)) {
        DATA_BLOB in = { got, buf }, out = {0, NULL};
        WCHAR *desc = NULL;
        CHECK(CryptUnprotectData(&in, &desc, &ent, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out) &&
              out.cbData == strlen(kSecretUser) + 1 && strcmp((char *)out.pbData, kSecretUser) == 0 &&
              desc && wcscmp(desc, L"cold-u") == 0, "cold DPAPI persisted across cold restart");
        if (out.pbData) LocalFree(out.pbData);
        if (desc) LocalFree(desc);
    } else {
        CHECK(0, "read cold DPAPI blob");
    }

    WCHAR uri_p[MAX_PATH];
    get_temp_file(L"p6a_uri_cb.txt", uri_p, MAX_PATH);
    BYTE ubuf[512] = {0};
    DWORD ugot = 0;
    CHECK(read_all(uri_p, ubuf, sizeof(ubuf) - 1, &ugot), "read --open-uri callback file");
    ubuf[ugot] = 0;
    CHECK(strcmp((char *)ubuf, "argc=3|testoauth1440://cb?code=oauth_xyz&state=s99") == 0,
          "--open-uri callback mismatch got='%s'", (char *)ubuf);

    printf(g_fails ? "COLD_VERIFY FAIL (%d)\n" : "COLD_VERIFY OK\n", g_fails);
    return g_fails ? 1 : 0;
}

/* Review #2a: parent writes CRED_PERSIST_SESSION, spawns child, and exits immediately. */
static int run_handover_parent(void)
{
    CREDENTIALW c;
    memset(&c, 0, sizeof c);
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = L"p6a-handover-sess";
    c.UserName = L"handover";
    c.Persist = CRED_PERSIST_SESSION;
    c.CredentialBlob = (BYTE *)"handover-token";
    c.CredentialBlobSize = 14;
    if (!CredWriteW(&c, 0)) return 1;

    WCHAR exe[MAX_PATH] = {0}, cmd[MAX_PATH * 2] = {0};
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    _snwprintf(cmd, MAX_PATH * 2, L"\"%ls\" --handover-child", exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 2;
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    /* Exit immediately without waiting for child! */
    return 0;
}

static int run_handover_child(void)
{
    /* Wait so parent has definitely exited before we touch CredReadW. */
    Sleep(300);
    PCREDENTIALW c = NULL;
    BOOL ok = CredReadW(L"p6a-handover-sess", CRED_TYPE_GENERIC, 0, &c) && c &&
              c->CredentialBlobSize == 14 && memcmp(c->CredentialBlob, "handover-token", 14) == 0;
    if (c) CredFree(c);
    WCHAR p[MAX_PATH];
    get_temp_file(L"p6a_handover.txt", p, MAX_PATH);
    write_all(p, ok ? "HANDOVER_OK" : "HANDOVER_FAIL", ok ? 11 : 13);
    return ok ? 0 : 1;
}

/* Review #2b: live launcher parent never calls Cred* until after short-lived OAuth helper writes & exits. */
static int run_helper_parent(void)
{
    int rc = run_self_child(L"--helper-write-session", FALSE);
    CHECK(rc == 0, "helper-write-session exited rc=%d", rc);
    PCREDENTIALW c = NULL;
    CHECK(CredReadW(L"p6a-helper-sess", CRED_TYPE_GENERIC, 0, &c) && c &&
          c->CredentialBlobSize == 12 && memcmp(c->CredentialBlob, "helper-token", 12) == 0,
          "live parent reads session cred written by exited helper");
    if (c) CredFree(c);
    printf(g_fails ? "HELPER_PARENT FAIL\n" : "HELPER_PARENT OK\n");
    return g_fails ? 1 : 0;
}

static int run_helper_write_session(void)
{
    CREDENTIALW c;
    memset(&c, 0, sizeof c);
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = L"p6a-helper-sess";
    c.UserName = L"oauth-helper";
    c.Persist = CRED_PERSIST_SESSION;
    c.CredentialBlob = (BYTE *)"helper-token";
    c.CredentialBlobSize = 12;
    return CredWriteW(&c, 0) ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--uri-cb") == 0) {
        WCHAR out_path[MAX_PATH];
        get_temp_file(L"p6a_uri_cb.txt", out_path, MAX_PATH);
        char line[1024];
        snprintf(line, sizeof line, "argc=%d|%s", argc, argv[2]);
        return write_all(out_path, line, (DWORD)strlen(line)) ? 0 : 1;
    }
    if (argc >= 2 && strcmp(argv[1], "--xproc-check") == 0) return run_xproc_child();
    if (argc >= 2 && strcmp(argv[1], "--webauthn-platform") == 0) return run_webauthn_platform_child();
    if (argc >= 2 && strcmp(argv[1], "--setup-cold") == 0) return run_setup_cold();
    if (argc >= 2 && strcmp(argv[1], "--verify-cold") == 0) return run_verify_cold();
    if (argc >= 2 && strcmp(argv[1], "--handover-parent") == 0) return run_handover_parent();
    if (argc >= 2 && strcmp(argv[1], "--handover-child") == 0) return run_handover_child();
    if (argc >= 2 && strcmp(argv[1], "--helper-parent") == 0) return run_helper_parent();
    if (argc >= 2 && strcmp(argv[1], "--helper-write-session") == 0) return run_helper_write_session();

    test_oauth_uri();
    test_cred_and_dpapi();
    test_webauthn_default();

    if (g_fails) {
        printf("TEST_P6A_OAUTH_CRED_WEBAUTHN_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_P6A_OAUTH_CRED_WEBAUTHN_1440 OK\n");
    return 0;
}
