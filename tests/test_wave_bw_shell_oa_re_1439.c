/* Wave BW (1439) regression test:
 * 1. GetSecurityInfo / SetSecurityInfo(SE_REGISTRY_KEY, SACL_SECURITY_INFORMATION) enforces
 *    SeSecurityPrivilege at call time rather than requiring ACCESS_SYSTEM_SECURITY on the HKEY,
 *    while preserving ERROR_INVALID_HANDLE precedence and READ_CONTROL on non-SACL parts.
 * 2. GetSecurityInfo(SE_WMIGUID_OBJECT) accepts process/thread pseudo-handles while
 *    SE_FILE_OBJECT still rejects INVALID_HANDLE_VALUE and SE_REGISTRY_KEY still rejects them.
 * 3. CreateWellKnownSid / IsWellKnownSid / LookupAccountSid / LookupAccountName for
 *    WinThisOrganizationCertificateSid (82 -> S-1-5-65-1) and domain-relative account SIDs
 *    72 (RID 571), 73 (RID 572), and 77 (RID 498).
 * 4. HKLM\Software\Microsoft\Cryptography\Defaults\Provider and Provider Types match
 *    CryptEnumProvidersA / CryptEnumProviderTypesA / CryptGetDefaultProviderA on both arches.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "FAIL %s:%d: %s (gle=%lu)\n", __FILE__, __LINE__, #expr, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static BOOL set_priv(HANDLE tok, const char *name, BOOL enable, TOKEN_PRIVILEGES *prev, DWORD *prev_len)
{
    LUID luid;
    TOKEN_PRIVILEGES tp;
    if (!LookupPrivilegeValueA(NULL, name, &luid)) return FALSE;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    return AdjustTokenPrivileges(tok, FALSE, &tp, prev_len ? *prev_len : 0, prev, prev_len) &&
           GetLastError() == ERROR_SUCCESS;
}

static void test_reg_sacl_and_wmiguid_secinfo(void)
{
    static const WCHAR key_path[] = L"Software\\TitaniaWaveBw1439Test";
    HANDLE tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok));
    if (!tok) return;

    BYTE prev_buf[128];
    DWORD prev_len = sizeof(prev_buf);
    BOOL had_priv = set_priv(tok, SE_SECURITY_NAME, TRUE, (TOKEN_PRIVILEGES *)prev_buf, &prev_len);
    CHECK(had_priv);

    HKEY h_sacl = NULL;
    LONG lr = RegCreateKeyExW(HKEY_LOCAL_MACHINE, key_path, 0, NULL, 0,
                              KEY_READ | ACCESS_SYSTEM_SECURITY, NULL, &h_sacl, NULL);
    CHECK(lr == ERROR_SUCCESS && h_sacl != NULL);

    /* Invalid handle must fail with ERROR_INVALID_HANDLE even before privilege check */
    CHECK(set_priv(tok, SE_SECURITY_NAME, FALSE, NULL, NULL));
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL sacl = NULL;
    DWORD err = GetSecurityInfo(GetCurrentProcess(), SE_REGISTRY_KEY, SACL_SECURITY_INFORMATION,
                                NULL, NULL, NULL, &sacl, &sd);
    CHECK(err == ERROR_INVALID_HANDLE);

    /* Handle opened WITH ACCESS_SYSTEM_SECURITY, but SeSecurityPrivilege now disabled -> must fail */
    err = GetSecurityInfo(h_sacl, SE_REGISTRY_KEY, SACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, &sacl, &sd);
    CHECK(err == ERROR_PRIVILEGE_NOT_HELD);

    BYTE empty_acl_buf[sizeof(ACL) + 16];
    PACL empty_acl = (PACL)empty_acl_buf;
    CHECK(InitializeAcl(empty_acl, sizeof(empty_acl_buf), ACL_REVISION));
    err = SetSecurityInfo(h_sacl, SE_REGISTRY_KEY, SACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, empty_acl);
    CHECK(err == ERROR_PRIVILEGE_NOT_HELD);

    /* Re-enable SeSecurityPrivilege: both h_sacl and a KEY_READ-only handle succeed */
    CHECK(set_priv(tok, SE_SECURITY_NAME, TRUE, NULL, NULL));
    sd = NULL; sacl = NULL;
    err = GetSecurityInfo(h_sacl, SE_REGISTRY_KEY, SACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, &sacl, &sd);
    CHECK(err == ERROR_SUCCESS && sd != NULL);
    if (sd) LocalFree(sd);

    HKEY h_ro = NULL;
    lr = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path, 0, KEY_READ, &h_ro);
    CHECK(lr == ERROR_SUCCESS && h_ro != NULL);
    sd = NULL; sacl = NULL;
    err = GetSecurityInfo(h_ro, SE_REGISTRY_KEY, SACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, &sacl, &sd);
    CHECK(err == ERROR_SUCCESS && sd != NULL);
    if (sd) LocalFree(sd);

    err = SetSecurityInfo(h_ro, SE_REGISTRY_KEY, SACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, empty_acl);
    CHECK(err == ERROR_SUCCESS);

    /* Combined DACL | SACL with SeSecurityPrivilege still enforces WRITE_DAC / READ_CONTROL */
    err = SetSecurityInfo(h_ro, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION,
                          NULL, NULL, empty_acl, empty_acl);
    CHECK(err == ERROR_ACCESS_DENIED);

    /* Non-SACL and combined DACL | SACL queries still enforce READ_CONTROL on the handle */
    HKEY h_wo = NULL;
    lr = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path, 0, KEY_SET_VALUE, &h_wo);
    CHECK(lr == ERROR_SUCCESS && h_wo != NULL);
    sd = NULL;
    err = GetSecurityInfo(h_wo, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, NULL, &sd);
    CHECK(err == ERROR_ACCESS_DENIED);
    sd = NULL;
    err = GetSecurityInfo(h_wo, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, &sacl, &sd);
    CHECK(err == ERROR_ACCESS_DENIED);
    if (h_wo) RegCloseKey(h_wo);
    if (h_ro) RegCloseKey(h_ro);
    if (h_sacl) RegCloseKey(h_sacl);

    /* Restore original privilege state and clean up */
    AdjustTokenPrivileges(tok, FALSE, (TOKEN_PRIVILEGES *)prev_buf, 0, NULL, NULL);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, key_path);
    CloseHandle(tok);

    /* SE_WMIGUID_OBJECT accepts process/thread pseudo-handles; SE_FILE_OBJECT still rejects INVALID_HANDLE_VALUE */
    sd = NULL;
    err = GetSecurityInfo(GetCurrentProcess(), SE_WMIGUID_OBJECT, DACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, NULL, &sd);
    CHECK(err == ERROR_SUCCESS && sd != NULL);
    if (sd) LocalFree(sd);

    sd = NULL;
    err = GetSecurityInfo(GetCurrentThread(), SE_WMIGUID_OBJECT, DACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, NULL, &sd);
    CHECK(err == ERROR_SUCCESS && sd != NULL);
    if (sd) LocalFree(sd);

    sd = NULL;
    err = GetSecurityInfo(INVALID_HANDLE_VALUE, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                          NULL, NULL, NULL, NULL, &sd);
    CHECK(err == ERROR_INVALID_HANDLE);
}

static void test_well_known_sids(void)
{
    BYTE buf[SECURITY_MAX_SID_SIZE];
    DWORD cb = sizeof(buf);
    char *s = NULL;

    /* WinThisOrganizationCertificateSid (82): S-1-5-65-1, no domain required */
    CHECK(CreateWellKnownSid((WELL_KNOWN_SID_TYPE)82, NULL, buf, &cb));
    CHECK(IsValidSid(buf));
    CHECK(IsWellKnownSid(buf, (WELL_KNOWN_SID_TYPE)82));
    CHECK(ConvertSidToStringSidA(buf, &s) && s && strcmp(s, "S-1-5-65-1") == 0);
    if (s) LocalFree(s);

    char name[128] = {0}, dom[128] = {0};
    DWORD nlen = sizeof(name), dlen = sizeof(dom);
    SID_NAME_USE use = SidTypeUnknown;
    CHECK(LookupAccountSidA(NULL, buf, name, &nlen, dom, &dlen, &use));
    CHECK(strcmp(name, "This Organization Certificate") == 0);
    CHECK(strcmp(dom, "NT AUTHORITY") == 0);
    CHECK(use == SidTypeWellKnownGroup);

    BYTE rt_sid[SECURITY_MAX_SID_SIZE];
    DWORD rt_len = sizeof(rt_sid);
    dlen = sizeof(dom);
    use = SidTypeUnknown;
    CHECK(LookupAccountNameA(NULL, "NT AUTHORITY\\This Organization Certificate",
                             rt_sid, &rt_len, dom, &dlen, &use));
    CHECK(EqualSid(buf, rt_sid));
    CHECK(use == SidTypeWellKnownGroup);

    /* Empty domain prefix before backslash must fail with ERROR_NONE_MAPPED like all NT AUTHORITY SIDs */
    rt_len = sizeof(rt_sid);
    dlen = sizeof(dom);
    SetLastError(0xdeadbeef);
    CHECK(!LookupAccountNameA(NULL, "\\This Organization Certificate",
                              rt_sid, &rt_len, dom, &dlen, &use) &&
          GetLastError() == ERROR_NONE_MAPPED);

    /* Domain-relative well-known SIDs 72 (571), 73 (572), 77 (498) */
    SID_IDENTIFIER_AUTHORITY nt_auth = { SECURITY_NT_AUTHORITY };
    PSID dom_sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 6, SECURITY_NT_NON_UNIQUE,
                                   12, 23, 34, 45, 56, 0, 0, &dom_sid));
    static const struct { int type; const char *expect; } dom_cases[] = {
        { 72, "S-1-5-21-12-23-34-45-56-571" },
        { 73, "S-1-5-21-12-23-34-45-56-572" },
        { 77, "S-1-5-21-12-23-34-45-56-498" },
    };
    for (size_t i = 0; i < sizeof(dom_cases) / sizeof(dom_cases[0]); i++) {
        cb = sizeof(buf);
        SetLastError(0xdeadbeef);
        CHECK(!CreateWellKnownSid((WELL_KNOWN_SID_TYPE)dom_cases[i].type, NULL, buf, &cb) &&
              GetLastError() == ERROR_INVALID_PARAMETER);
        cb = sizeof(buf);
        CHECK(CreateWellKnownSid((WELL_KNOWN_SID_TYPE)dom_cases[i].type, dom_sid, buf, &cb));
        s = NULL;
        CHECK(ConvertSidToStringSidA(buf, &s) && s && strcmp(s, dom_cases[i].expect) == 0);
        if (s) LocalFree(s);
    }
    if (dom_sid) FreeSid(dom_sid);
}

static void test_crypto_defaults_registry(void)
{
    HKEY hk = NULL;
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Cryptography\\Defaults\\Provider",
                        0, KEY_READ, &hk) == ERROR_SUCCESS);
    if (hk) {
        DWORD reg_provs = 0, max_len = 0;
        CHECK(RegQueryInfoKeyA(hk, NULL, NULL, NULL, &reg_provs, &max_len, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        CHECK(reg_provs == 11);

        DWORD api_provs = 0, ptype = 0, plen = 0;
        while (CryptEnumProvidersA(api_provs, NULL, 0, &ptype, NULL, &plen)) api_provs++;
        CHECK(api_provs == reg_provs);

        char reg_name[256] = {0}, api_name[256] = {0};
        DWORD rlen = sizeof(reg_name);
        CHECK(RegEnumKeyExA(hk, 0, reg_name, &rlen, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        plen = sizeof(api_name);
        CHECK(CryptEnumProvidersA(0, NULL, 0, &ptype, api_name, &plen));
        CHECK(strcmp(reg_name, api_name) == 0);

        HKEY sub = NULL;
        CHECK(RegOpenKeyExA(hk, reg_name, 0, KEY_READ, &sub) == ERROR_SUCCESS);
        if (sub) {
            DWORD rtype = 0, sz = sizeof(rtype);
            CHECK(RegQueryValueExA(sub, "Type", NULL, NULL, (BYTE *)&rtype, &sz) == ERROR_SUCCESS && rtype == ptype);
            char dll[64] = {0};
            sz = sizeof(dll);
            CHECK(RegQueryValueExA(sub, "Image Path", NULL, NULL, (BYTE *)dll, &sz) == ERROR_SUCCESS && dll[0] != 0);
            RegCloseKey(sub);
        }
        RegCloseKey(hk);
    }

    hk = NULL;
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Cryptography\\Defaults\\Provider Types",
                        0, KEY_READ, &hk) == ERROR_SUCCESS);
    if (hk) {
        DWORD reg_types = 0;
        CHECK(RegQueryInfoKeyA(hk, NULL, NULL, NULL, &reg_types, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_SUCCESS);
        CHECK(reg_types == 7);

        DWORD api_types = 0, tval = 0, tlen = 0;
        while (CryptEnumProviderTypesA(api_types, NULL, 0, &tval, NULL, &tlen)) api_types++;
        CHECK(api_types == reg_types);

        HKEY t001 = NULL;
        CHECK(RegOpenKeyExA(hk, "Type 001", 0, KEY_READ, &t001) == ERROR_SUCCESS);
        if (t001) {
            char reg_def[256] = {0}, api_def[256] = {0}, tname[256] = {0};
            DWORD sz = sizeof(reg_def);
            CHECK(RegQueryValueExA(t001, "Name", NULL, NULL, (BYTE *)reg_def, &sz) == ERROR_SUCCESS);
            sz = sizeof(tname);
            CHECK(RegQueryValueExA(t001, "TypeName", NULL, NULL, (BYTE *)tname, &sz) == ERROR_SUCCESS);
            DWORD alen = sizeof(api_def);
            CHECK(CryptGetDefaultProviderA(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, api_def, &alen));
            CHECK(strcmp(reg_def, api_def) == 0);
            CHECK(strcmp(tname, "RSA Full (Signature and Key Exchange)") == 0);
            RegCloseKey(t001);
        }
        RegCloseKey(hk);
    }
}

int main(void)
{
    test_reg_sacl_and_wmiguid_secinfo();
    test_well_known_sids();
    test_crypto_defaults_registry();
    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_BW_SHELL_OA_RE_1439 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_BW_SHELL_OA_RE_1439 OK\n");
    return 0;
}
