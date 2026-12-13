/* Wave 857: Pass 26 Win11 26100 oracle parity for Secur32/Schannel, Advapi32 Deep,
 * WLDAP32, NetAPI32/MPR, and SysUtil (credui, imagehlp, lz32, apphelp). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " #cond " -- ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}

static jmp_buf g_jmp;
static volatile int g_in_probe = 0;
static volatile DWORD g_exc_code = 0;
static LONG CALLBACK wave857_veh(EXCEPTION_POINTERS *ep)
{
    if (g_in_probe) {
        g_exc_code = ep->ExceptionRecord->ExceptionCode;
        g_in_probe = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* 1. Secur32 / Schannel (5 probes) */
static void test_secur32(void)
{
    typedef struct { ULONG_PTR dwLower, dwUpper; } SecHandle_;
    typedef struct { ULONG caps; USHORT ver, rpcid; ULONG maxtok; WCHAR *Name, *Comment; } SecPkgInfoW_;
    typedef struct {
        DWORD ver, cCreds; void *paCred, *hRootStore; DWORD cMappers; void *aphMappers;
        DWORD cAlgs; void *pAlgs; DWORD protos, minBits, maxBits, lifespan, flags, fmt;
    } SchCred_;
    typedef struct { DWORD cAlgs; DWORD *pAlgs; } SupAlgs_;
    typedef struct { DWORD minBits, maxBits; } CipherStr_;

    LONG (WINAPI *pEnum)(ULONG *, SecPkgInfoW_ **) = gpa("secur32.dll", "EnumerateSecurityPackagesW");
    LONG (WINAPI *pQueryPkg)(WCHAR *, SecPkgInfoW_ **) = gpa("secur32.dll", "QuerySecurityPackageInfoW");
    LONG (WINAPI *pFree)(void *) = gpa("secur32.dll", "FreeContextBuffer");
    LONG (WINAPI *pAcq)(WCHAR *, WCHAR *, ULONG, void *, void *, void *, void *, SecHandle_ *, LARGE_INTEGER *) =
        gpa("secur32.dll", "AcquireCredentialsHandleW");
    LONG (WINAPI *pQueryCred)(SecHandle_ *, ULONG, void *) = gpa("secur32.dll", "QueryCredentialsAttributesW");
    LONG (WINAPI *pQueryCredEx)(SecHandle_ *, ULONG, void *, ULONG) = gpa("secur32.dll", "QueryCredentialsAttributesExW");
    LONG (WINAPI *pFreeCred)(SecHandle_ *) = gpa("secur32.dll", "FreeCredentialsHandle");
    CHECK(pEnum && pQueryPkg && pFree && pAcq && pQueryCred && pFreeCred, "secur32 exports");
    if (!pEnum || !pQueryPkg || !pFree || !pAcq || !pQueryCred || !pFreeCred) return;

    ULONG cnt = 0;
    SecPkgInfoW_ *pkgs = NULL;
    CHECK(pEnum(&cnt, &pkgs) == 0 && pkgs != NULL, "EnumerateSecurityPackagesW");
    unsigned mask = 0;
    for (ULONG i = 0; pkgs && i < cnt; i++) {
        if (!pkgs[i].Name) continue;
        if (_wcsicmp(pkgs[i].Name, L"Negotiate") == 0) mask |= 1u;
        else if (_wcsicmp(pkgs[i].Name, L"NTLM") == 0) mask |= 2u;
        else if (_wcsicmp(pkgs[i].Name, L"Schannel") == 0) mask |= 4u;
        else if (_wcsicmp(pkgs[i].Name, L"WDigest") == 0) mask |= 8u;
    }
    if (pkgs) pFree(pkgs);
    CHECK(mask == 0xFu, "enum_pkgs mask=0x%x (want 0xf)", mask);

    SecPkgInfoW_ *info = NULL;
    CHECK(pQueryPkg((WCHAR *)L"Schannel", &info) == 0 && info && info->Name && wcscmp(info->Name, L"Schannel") == 0,
          "QuerySecurityPackageInfoW(Schannel) returns Schannel");
    if (info) { pFree(info); info = NULL; }
    CHECK(pQueryPkg((WCHAR *)L"Microsoft Unified Security Protocol Provider", &info) == 0 && info && info->Name &&
          wcscmp(info->Name, L"Microsoft Unified Security Protocol Provider") == 0,
          "QuerySecurityPackageInfoW(MUSPP) preserves MUSPP");
    if (info) { pFree(info); info = NULL; }
    CHECK(pQueryPkg((WCHAR *)L"WDigest", &info) == 0 && info && info->Name && wcscmp(info->Name, L"WDigest") == 0,
          "QuerySecurityPackageInfoW(WDigest)");
    if (info) { pFree(info); info = NULL; }

    SecHandle_ neg = { 0, 0 }, sch = { 0, 0 };
    LARGE_INTEGER exp = { 0 };
    CHECK(pAcq(NULL, (WCHAR *)L"Negotiate", 2, NULL, NULL, NULL, NULL, &neg, &exp) == 0, "Acq Negotiate");
    BYTE dummy[32] = { 0 };
    LONG st = pQueryCred(&neg, 0xFFFFu, dummy);
    CHECK(st == (LONG)0x80090308u, "Negotiate QueryCred bad attr=0x%08lx (want SEC_E_INVALID_TOKEN)", (unsigned long)st);
    CHECK(pFreeCred(&neg) == 0, "FreeCred Negotiate");

    SchCred_ scd;
    memset(&scd, 0, sizeof scd);
    scd.ver = 4;
    CHECK(pAcq(NULL, (WCHAR *)L"Schannel", 2, NULL, &scd, NULL, NULL, &sch, &exp) == 0, "Acq Schannel");
    SupAlgs_ algs = { 0, NULL };
    st = pQueryCred(&sch, 0x56 /* SECPKG_ATTR_SUPPORTED_ALGS */, &algs);
    CHECK(st == 0 && algs.cAlgs > 0 && algs.pAlgs != NULL, "Schannel SUPPORTED_ALGS st=0x%08lx n=%lu", (unsigned long)st, (unsigned long)algs.cAlgs);
    if (algs.pAlgs) pFree(algs.pAlgs);

    CipherStr_ cs = { 0, 0 };
    st = pQueryCred(&sch, 0x57 /* SECPKG_ATTR_CIPHER_STRENGTHS */, &cs);
    CHECK(st == 0 && cs.minBits >= 128 && cs.maxBits >= 128, "Schannel CIPHER_STRENGTHS st=0x%08lx min=%lu max=%lu",
          (unsigned long)st, (unsigned long)cs.minBits, (unsigned long)cs.maxBits);

    st = pQueryCred(&sch, 0x7FFFu, dummy);
    CHECK(st == (LONG)0x80090302u, "Schannel bad attr=0x%08lx (want SEC_E_UNSUPPORTED_FUNCTION)", (unsigned long)st);
    if (pQueryCredEx) {
        SupAlgs_ algs_ex = { 0, NULL };
        CHECK(pQueryCredEx(&sch, 0x56, &algs_ex, 4) == (LONG)0x80090321u, "QueryCredEx SUPPORTED_ALGS small buf");
        CHECK(pQueryCredEx(&sch, 0x56, &algs_ex, sizeof algs_ex) == 0 && algs_ex.cAlgs > 0 && algs_ex.pAlgs != NULL,
              "QueryCredEx SUPPORTED_ALGS");
        if (algs_ex.pAlgs) pFree(algs_ex.pAlgs);
        CipherStr_ cs_ex = { 0, 0 };
        CHECK(pQueryCredEx(&sch, 0x57, &cs_ex, 4) == (LONG)0x80090321u, "QueryCredEx CIPHER_STRENGTHS small buf");
        CHECK(pQueryCredEx(&sch, 0x57, &cs_ex, sizeof cs_ex) == 0 && cs_ex.maxBits >= 128, "QueryCredEx CIPHER_STRENGTHS");
    }
    CHECK(pFreeCred(&sch) == 0, "FreeCred Schannel");
}

/* 2. Advapi32 Deep + TDH (5 probes) */
static void test_advapi_tdh(const WCHAR *tmp_file)
{
    typedef struct { ULONG Length; HANDLE Root; void *Name; ULONG Attrs; void *SD, *SQOS; } OA_;
    typedef struct { ULONG NumberOfProviders, Reserved; } TDH_HDR_;

    BOOL (WINAPI *pEfs)(LPCWSTR, LPDWORD) = gpa("advapi32.dll", "FileEncryptionStatusW");
    LONG (WINAPI *pLsaOpen)(void *, OA_ *, DWORD, HANDLE *) = gpa("advapi32.dll", "LsaOpenPolicy");
    LONG (WINAPI *pLsaOpenSce)(void *, OA_ *, DWORD, HANDLE *) = gpa("advapi32.dll", "LsaOpenPolicySce");
    LONG (WINAPI *pLsaClose)(HANDLE) = gpa("advapi32.dll", "LsaClose");
    BOOL (WINAPI *pSaferCreate)(DWORD, DWORD, DWORD, HANDLE *, void *) = gpa("advapi32.dll", "SaferCreateLevel");
    BOOL (WINAPI *pSaferGet)(HANDLE, DWORD, void *, DWORD, DWORD *) = gpa("advapi32.dll", "SaferGetLevelInformation");
    BOOL (WINAPI *pSaferClose)(HANDLE) = gpa("advapi32.dll", "SaferCloseLevel");
    ULONG (WINAPI *pTdhEnum)(void *, ULONG *) = gpa("tdh.dll", "TdhEnumerateProviders");

    CHECK(pEfs && pLsaOpen && pLsaClose && pSaferCreate && pSaferGet && pSaferClose && pTdhEnum, "advapi/tdh exports");
    if (!pEfs || !pLsaOpen || !pLsaClose || !pSaferCreate || !pSaferGet || !pSaferClose || !pTdhEnum) return;

    DWORD efs_st = 0xDEADu;
    CHECK(pEfs(tmp_file, &efs_st) && efs_st == 0u, "FileEncryptionStatusW tmpfile st=0x%lx", (unsigned long)efs_st);

    OA_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    HANDLE pol = NULL;
    LONG lst = pLsaOpen(NULL, &oa, 0xFFFFFFFFu, &pol);
    CHECK(lst == (LONG)0xC0000022u, "LsaOpenPolicy(0xFFFFFFFF)=0x%08lx", (unsigned long)lst);
    if (lst == 0 && pol) pLsaClose(pol);
    if (pLsaOpenSce) {
        pol = NULL;
        lst = pLsaOpenSce(NULL, &oa, 0xFFFFFFFFu, &pol);
        CHECK(lst == (LONG)0xC0000022u, "LsaOpenPolicySce(0xFFFFFFFF)=0x%08lx", (unsigned long)lst);
        if (lst == 0 && pol) pLsaClose(pol);
    }

    HANDLE hbad = NULL;
    SetLastError(0);
    CHECK(!pSaferCreate(2, 0x99999u, 1, &hbad, NULL) && GetLastError() == ERROR_NOT_FOUND,
          "SaferCreateLevel bad level gle=%lu", (unsigned long)GetLastError());

    HANDLE hlvl = NULL;
    CHECK(pSaferCreate(2, 0x20000u, 1, &hlvl, NULL) && hlvl != NULL, "SaferCreateLevel normal");
    if (hlvl) {
        WCHAR smallbuf[1] = { 0 };
        DWORD outsz = 0;
        SetLastError(0);
        BOOL ok = pSaferGet(hlvl, 4 /* SaferObjectDescription */, smallbuf, sizeof smallbuf, &outsz);
        CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && outsz > 2,
              "SaferGetLevelInformation(desc, smallbuf) ok=%d gle=%lu outsz=%lu", ok, (unsigned long)GetLastError(), (unsigned long)outsz);
        CHECK(pSaferClose(hlvl), "SaferCloseLevel");
    }

    ULONG sz = 4;
    BYTE tiny[4];
    CHECK(pTdhEnum(tiny, &sz) == ERROR_INSUFFICIENT_BUFFER && sz >= 8, "TdhEnumerateProviders tinybuf sz=%lu", (unsigned long)sz);
    ULONG alloc_sz = sz + 4096u;
    void *pbuf = malloc(alloc_sz);
    CHECK(pbuf != NULL, "malloc tdh");
    if (pbuf) {
        ULONG rc = pTdhEnum(pbuf, &alloc_sz);
        TDH_HDR_ *hdr = (TDH_HDR_ *)pbuf;
        CHECK(rc == 0 && hdr->NumberOfProviders > 0, "TdhEnumerateProviders full rc=%lu n=%lu",
              (unsigned long)rc, (unsigned long)hdr->NumberOfProviders);
        ULONG (WINAPI *pTdhField)(GUID *, ULONG, void *, ULONG *) = gpa("tdh.dll", "TdhEnumerateProviderFieldInformation");
        if (rc == 0 && hdr->NumberOfProviders > 0 && pTdhField) {
            typedef struct { GUID ProviderGuid; ULONG SchemaSource; ULONG ProviderNameOffset; } TDH_PROV_;
            TDH_PROV_ *arr = (TDH_PROV_ *)((BYTE *)pbuf + sizeof(TDH_HDR_));
            ULONG fsz = 0;
            ULONG frc = pTdhField(&arr[0].ProviderGuid, 0, NULL, &fsz);
            CHECK(frc == ERROR_INSUFFICIENT_BUFFER && fsz >= 8, "TdhEnumerateProviderFieldInformation builtin rc=%lu sz=%lu",
                  (unsigned long)frc, (unsigned long)fsz);
        }
        free(pbuf);
    }
}

/* 3. WLDAP32 (3 probes) */
static void test_wldap32(void)
{
    void *(__cdecl *pInit)(WCHAR *, ULONG) = gpa("wldap32.dll", "ldap_initW");
    ULONG (__cdecl *pGetOpt)(void *, int, void *) = gpa("wldap32.dll", "ldap_get_optionW");
    ULONG (__cdecl *pUnbind)(void *) = gpa("wldap32.dll", "ldap_unbind");
    WCHAR *(__cdecl *pDn2Ufn)(WCHAR *) = gpa("wldap32.dll", "ldap_dn2ufnW");
    ULONG (__cdecl *pUfn2Dn)(WCHAR *, WCHAR **) = gpa("wldap32.dll", "ldap_ufn2dnW");
    void  (__cdecl *pMemFree)(WCHAR *) = gpa("wldap32.dll", "ldap_memfreeW");
    CHECK(pInit && pGetOpt && pUnbind && pDn2Ufn && pUfn2Dn && pMemFree, "wldap32 exports");
    if (!pInit || !pGetOpt || !pUnbind || !pDn2Ufn || !pUfn2Dn || !pMemFree) return;

    void *ld = pInit(NULL, 389);
    int ver = -1;
    CHECK(ld != NULL && pGetOpt(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &ver) == 0 && ver == 2,
          "ldap_initW default ver=%d (want 2)", ver);
    if (ld) pUnbind(ld);

    WCHAR *ufn = pDn2Ufn((WCHAR *)L"CN=Alice,OU=Users,DC=example,DC=com");
    CHECK(ufn && wcscmp(ufn, L"CN=Alice, OU=Users, DC=example, DC=com") == 0, "ldap_dn2ufnW");
    if (ufn) pMemFree(ufn);

    WCHAR *dn = NULL;
    CHECK(pUfn2Dn((WCHAR *)L"Alice, Users, example.com", &dn) == 0 && dn &&
          wcscmp(dn, L"CN=Alice,O=Users,C=example.com") == 0, "ldap_ufn2dnW");
    if (dn) pMemFree(dn);
}

/* 4. NetAPI32 + MPR (2 probes) */
static void test_net_mpr(void)
{
    DWORD (WINAPI *pVal)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD) = gpa("netapi32.dll", "NetValidateName");
    DWORD (WINAPI *pUnivW)(LPCWSTR, DWORD, void *, DWORD *) = gpa("mpr.dll", "WNetGetUniversalNameW");
    DWORD (WINAPI *pUnivA)(LPCSTR, DWORD, void *, DWORD *) = gpa("mpr.dll", "WNetGetUniversalNameA");
    CHECK(pVal && pUnivW && pUnivA, "netapi32/mpr exports");
    if (!pVal || !pUnivW || !pUnivA) return;

    DWORD rc = pVal(NULL, L"BAD/NAME*?", NULL, NULL, 2 /* NetSetupWorkgroup */);
    CHECK(rc == 2695u /* NERR_InvalidWorkgroupName */, "NetValidateName bad workgroup=%lu (want 2695)", (unsigned long)rc);

    BYTE ubuf[256];
    DWORD ulen = sizeof ubuf;
    rc = pUnivW(L"C:\\Windows", 99, ubuf, &ulen);
    CHECK(rc == 124u /* ERROR_INVALID_LEVEL */, "WNetGetUniversalNameW bad lvl=%lu (want 124)", (unsigned long)rc);
    ulen = sizeof ubuf;
    rc = pUnivA("C:\\Windows", 99, ubuf, &ulen);
    CHECK(rc == 124u /* ERROR_INVALID_LEVEL */, "WNetGetUniversalNameA bad lvl=%lu (want 124)", (unsigned long)rc);
}

/* 5. SysUtil: credui, imagehlp, lz32, apphelp (6 probes) */
static void test_sysutil(const WCHAR *tmp_dir, const WCHAR *tmp_file)
{
    /* credui */
    BOOL (WINAPI *pPack)(DWORD, LPWSTR, LPWSTR, BYTE *, DWORD *) = gpa("credui.dll", "CredPackAuthenticationBufferW");
    BOOL (WINAPI *pUnpack)(DWORD, void *, DWORD, LPWSTR, DWORD *, LPWSTR, DWORD *, LPWSTR, DWORD *) =
        gpa("credui.dll", "CredUnPackAuthenticationBufferW");
    CHECK(pPack && pUnpack, "credui exports");
    if (pPack && pUnpack) {
        BYTE cbuf[512];
        DWORD cb = sizeof cbuf;
        CHECK(pPack(0, (LPWSTR)L"p26dom\\alice", (LPWSTR)L"S3cret!", cbuf, &cb), "CredPack");
        WCHAR u[64] = {0}, d[64] = {0}, p[64] = {0};
        DWORD cu = 64, cd = 64, cp = 64;
        CHECK(pUnpack(0, cbuf, cb, u, &cu, d, &cd, p, &cp) &&
              wcscmp(u, L"p26dom\\alice") == 0 && d[0] == 0 && wcscmp(p, L"S3cret!") == 0,
              "CredUnPack basic");
    }

    /* imagehlp */
    BOOL (WINAPI *pEnumCerts)(HANDLE, WORD, DWORD *, DWORD *, DWORD) = gpa("imagehlp.dll", "ImageEnumerateCertificates");
    CHECK(pEnumCerts != NULL, "imagehlp export");
    if (pEnumCerts) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open tmp for imagehlp");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD cnt = 0xDEADu;
            SetLastError(0);
            BOOL ok = pEnumCerts(hf, 0xFFFFu, &cnt, NULL, 0);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && cnt == 0xDEADu,
                  "ImageEnumerateCertificates non-PE ok=%d gle=%lu cnt=%lu", ok, (unsigned long)GetLastError(), (unsigned long)cnt);
            CloseHandle(hf);
        }
    }

    /* lz32 */
    INT  (WINAPI *pLzRead)(INT, LPSTR, INT) = gpa("lz32.dll", "LZRead");
    LONG (WINAPI *pLzSeek)(INT, LONG, INT) = gpa("lz32.dll", "LZSeek");
    INT  (WINAPI *pGetExpW)(LPWSTR, LPWSTR) = gpa("lz32.dll", "GetExpandedNameW");
    CHECK(pLzRead && pLzSeek && pGetExpW, "lz32 exports");
    if (pLzRead && pLzSeek && pGetExpW) {
        char tmp[4];
        CHECK(pLzRead(-1, tmp, 4) == -1 && pLzSeek(-1, 0, 0) == -1, "LZRead/LZSeek(-1) == LZERROR_BADINHANDLE");

        WCHAR szdd_path[MAX_PATH], out[MAX_PATH];
        swprintf(szdd_path, MAX_PATH, L"%ls\\w857_lz_%lu.tx_", tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE h = CreateFileW(szdd_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            static const BYTE hdr[14] = { 'S','Z','D','D',0x88,0xF0,0x27,0x33,'A','t',4,0,0,0 };
            DWORD w = 0; WriteFile(h, hdr, sizeof hdr, &w, NULL); CloseHandle(h);
        }
        memset(out, 0, sizeof out);
        INT r1 = pGetExpW((LPWSTR)tmp_file, out);
        const WCHAR *ext1 = wcsrchr(out, L'.');
        CHECK(r1 == 0 && ext1 && wcscmp(ext1, L".txt") == 0, "GetExpandedNameW plain r=%d", r1);

        memset(out, 0, sizeof out);
        INT r2 = pGetExpW(szdd_path, out);
        const WCHAR *ext2 = wcsrchr(out, L'.');
        CHECK(r2 == 0 && ext2 && wcscmp(ext2, L".txT") == 0, "GetExpandedNameW szdd r=%d", r2);
        DeleteFileW(szdd_path);
    }

    /* apphelp */
    DWORD (WINAPI *pTagSz)(void *, DWORD) = gpa("apphelp.dll", "SdbGetTagDataSize");
    CHECK(pTagSz != NULL, "apphelp export");
    if (pTagSz) {
        g_exc_code = 0;
        if (setjmp(g_jmp) == 0) {
            g_in_probe = 1;
            volatile DWORD r = pTagSz(NULL, 0);
            (void)r;
            g_in_probe = 0;
        }
        CHECK(g_exc_code == 0xC0000005u, "SdbGetTagDataSize(NULL, 0) exc=0x%08lx (want 0xc0000005)", (unsigned long)g_exc_code);
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, wave857_veh);
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    if (tl > 0 && tmp_dir[tl - 1] == L'\\') tmp_dir[tl - 1] = 0;
    swprintf(tmp_file, MAX_PATH, L"%ls\\w857_tmp_%lu.txt", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD w = 0; WriteFile(hf, "hello", 5, &w, NULL); CloseHandle(hf);
    }

    test_secur32();
    test_advapi_tdh(tmp_file);
    test_wldap32();
    test_net_mpr();
    test_sysutil(tmp_dir, tmp_file);

    DeleteFileW(tmp_file);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "WAVE_857 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_857 OK (%d passed)\n", g_pass);
    return 0;
}
