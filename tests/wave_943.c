/* Wave 943: Win11 10.0.26100 parity for LSA / SID / privileges / ACL / NetAPI / NCrypt / CryptoAPI / SSPI / RPC (sweep pack 6). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c, fmt, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: " fmt, __LINE__, ##__VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

static FARPROC gpa(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SD, *QoS; } OA_;

static void test_lsa(void)
{
    LONG (WINAPI *pOpen)(US_ *, OA_ *, DWORD, HANDLE *) = (void *)gpa("advapi32.dll", "LsaOpenPolicy");
    LONG (WINAPI *pQuery)(HANDLE, ULONG, void **) = (void *)gpa("advapi32.dll", "LsaQueryInformationPolicy");
    LONG (WINAPI *pFree)(void *) = (void *)gpa("advapi32.dll", "LsaFreeMemory");
    LONG (WINAPI *pClose)(HANDLE) = (void *)gpa("advapi32.dll", "LsaClose");
    CHECK(pOpen && pQuery && pFree && pClose, "LSA exports");
    if (!pOpen || !pQuery || !pFree || !pClose) return;
    OA_ oa = { sizeof(oa) };
    HANDLE h = (HANDLE)(ULONG_PTR)0xDEAD;
    CHECK(pOpen(NULL, &oa, 0xFFFFFFFFu, &h) == (LONG)0xC0000022 && h == NULL, "open all bits");
    h = (HANDLE)(ULONG_PTR)0xDEAD;
    CHECK(pOpen(NULL, NULL, 1, &h) == (LONG)0xC000000D && h == NULL, "open oa NULL");
    WCHAR ab[] = L"ab";
    US_ odd = { 3, 6, ab }, nullbuf = { 4, 4, NULL };
    CHECK(pOpen(&odd, &oa, 1, &h) == (LONG)0xC0020017 && h == NULL, "open odd length name");
    CHECK(pOpen(&nullbuf, &oa, 1, &h) == 0 && h, "open NULL-buffer name is local");
    if (h) pClose(h);
    h = NULL;
    CHECK(pOpen(NULL, &oa, 1 /* POLICY_VIEW_LOCAL_INFORMATION */, &h) == 0 && h, "open view local");
    if (!h) return;
    static const struct { ULONG cls; LONG st; } q[] = {
        { 0, (LONG)0xC000000D }, { 4, (LONG)0xC0000022 }, { 7, 0 }, { 9, (LONG)0xC000000D }, { 10, (LONG)0xC000000D },
        { 11, (LONG)0xC000000D }, { 14, 0 }, { 15, 0 }, { 16, 0 }, { 17, (LONG)0xC000000D }, { 20, (LONG)0xC000000D },
    };
    for (size_t i = 0; i < sizeof q / sizeof q[0]; i++) {
        void *buf = (void *)(ULONG_PTR)0xDEAD;
        LONG st = pQuery(h, q[i].cls, &buf);
        CHECK(st == q[i].st && (st ? buf == NULL : buf != NULL), "query cls %lu = %#lx", (unsigned long)q[i].cls, (unsigned long)st);
        if (!st && buf) pFree(buf);
    }
    void *buf = (void *)(ULONG_PTR)0xDEAD;
    CHECK(pQuery(h, 13, &buf) == (LONG)0xC000000D && buf == (void *)(ULONG_PTR)0xDEAD, "query cls 13 untouched");
    CHECK(pQuery((HANDLE)(ULONG_PTR)0xBAD0, 13, &buf) == (LONG)0xC000000D, "query cls 13 before the handle");
    pClose(h);
    h = NULL;
    if (pOpen(NULL, &oa, 4 /* POLICY_GET_PRIVATE_INFORMATION */, &h) == 0 && h) {
        buf = NULL;
        CHECK(pQuery(h, 4, &buf) == 0 && buf != NULL, "query cls 4 with GET_PRIVATE_INFORMATION");
        if (buf) pFree(buf);
        pClose(h);
    }
}

static void test_sid_priv(void)
{
    static const struct { int type; DWORD cb; } wk[] = {
        { 5, 12 }, { 6, 12 }, { 8, 12 }, { 10, 12 }, { 14, 12 }, { 19, 12 }, { 20, 12 }, { 51, 16 }, { 52, 16 },
        { 53, 16 }, { 55, 12 }, { 56, 16 }, { 59, 16 }, { 60, 16 }, { 63, 12 }, { 74, 12 },
    };
    for (size_t i = 0; i < sizeof wk / sizeof wk[0]; i++) {
        BYTE sid[68]; DWORD cb = 0;
        SetLastError(0xdead);
        CHECK(!CreateWellKnownSid(wk[i].type, NULL, NULL, &cb) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cb == wk[i].cb, "wksid %d size %lu", wk[i].type, (unsigned long)cb);
        cb = sizeof sid;
        CHECK(CreateWellKnownSid(wk[i].type, NULL, sid, &cb) && cb == wk[i].cb && IsWellKnownSid(sid, wk[i].type), "wksid %d", wk[i].type);
    }
    PSID s = NULL;
    SetLastError(0xdead);
    CHECK(ConvertStringSidToSidW(L"S-2-1-0", &s) && GetLastError() == 0 && s && GetLengthSid(s) == 12 && ((BYTE *)s)[0] == 2, "S-2-1-0 converts");
    if (s) LocalFree(s);
    s = NULL;
    CHECK(!ConvertStringSidToSidW(L"S-257-1-0", &s) && GetLastError() == ERROR_INVALID_SID && !s, "S-257-1-0 rejected (no mod-256 wrap)");

    LUID l;
    SetLastError(0xdead);
    CHECK(LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &l) && l.LowPart == 20 && GetLastError() == 0, "LPV success clears LastError");
    memset(&l, 0xCC, sizeof l);
    CHECK(!LookupPrivilegeValueW(NULL, L"SeTitaniaBogus", &l) && GetLastError() == ERROR_NO_SUCH_PRIVILEGE && !l.LowPart && !l.HighPart, "LPV failure zeroes the LUID");
    WCHAR name[128]; DWORD cch = 128;
    l.LowPart = 20; l.HighPart = 0;
    SetLastError(0xdead);
    CHECK(LookupPrivilegeNameW(NULL, &l, name, &cch) && cch == 16 && GetLastError() == 0, "LPN success clears LastError");

    /* LookupAccountSid: one buffer too small writes neither */
    PSID ev = NULL;
    ConvertStringSidToSidW(L"S-1-1-0", &ev);
    WCHAR n[2], d[2] = { 0xCCCC, 0xCCCC }; DWORD cn = 2, cd = 2; SID_NAME_USE use;
    CHECK(!LookupAccountSidW(NULL, ev, n, &cn, d, &cd, &use) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cn == 9 && cd == 1 && d[0] == 0xCCCC, "LAS buf2 cn=%lu cd=%lu", (unsigned long)cn, (unsigned long)cd);

    /* ACL / SD */
    BYTE acl[64];
    InitializeAcl((PACL)acl, sizeof acl, ACL_REVISION);
    CHECK(!AddAccessAllowedAce((PACL)acl, 5, GENERIC_READ, ev) && GetLastError() == ERROR_REVISION_MISMATCH, "ACE rev 5");
    CHECK(AddAccessAllowedAce((PACL)acl, 0, GENERIC_READ, ev), "ACE rev 0");
    CHECK(!GetAclInformation((PACL)acl, NULL, 0, AclRevisionInformation) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "acl info 1 NULL");
    CHECK(!GetAclInformation((PACL)acl, NULL, 0, AclSizeInformation) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "acl info 2 NULL");
    CHECK(!GetAclInformation((PACL)acl, NULL, 0, (ACL_INFORMATION_CLASS)3) && GetLastError() == ERROR_INVALID_PARAMETER, "acl info 3 NULL");
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    BOOL pres = 7, def = 7; PACL dacl = (PACL)(ULONG_PTR)0xDEAD;
    CHECK(GetSecurityDescriptorDacl(&sd, &pres, &dacl, &def) && !pres && !def && dacl == (PACL)(ULONG_PTR)0xDEAD, "no DACL: defaulted cleared, pointer kept");
    pres = 7; def = 7; dacl = (PACL)(ULONG_PTR)0xDEAD;
    CHECK(GetSecurityDescriptorSacl(&sd, &pres, &dacl, &def) && !pres && !def && dacl == (PACL)(ULONG_PTR)0xDEAD, "no SACL: defaulted cleared, pointer kept");
    LocalFree(ev);
}

static void test_netapi(void)
{
    DWORD (WINAPI *pSrv)(LPWSTR, DWORD, LPBYTE *) = (void *)gpa("netapi32.dll", "NetServerGetInfo");
    DWORD (WINAPI *pWk)(LPWSTR, DWORD, LPBYTE *) = (void *)gpa("netapi32.dll", "NetWkstaGetInfo");
    DWORD (WINAPI *pFree)(void *) = (void *)gpa("netapi32.dll", "NetApiBufferFree");
    CHECK(pSrv && pWk && pFree, "netapi exports");
    if (!pSrv || !pWk || !pFree) return;
    static const DWORD ok[] = { 103, 502, 503 };
    for (size_t i = 0; i < 3; i++) {
        LPBYTE b = NULL;
        CHECK(pSrv(NULL, ok[i], &b) == 0 && b, "NetServerGetInfo %lu", (unsigned long)ok[i]);
        if (b) pFree(b);
    }
    LPBYTE b = NULL;
    CHECK(pSrv(NULL, 599, &b) == ERROR_INVALID_LEVEL && !b, "NetServerGetInfo 599");
    CHECK(pWk(NULL, 502, &b) == 0 && b, "NetWkstaGetInfo 502");
    if (b) pFree(b);
}

static void test_ncrypt(void)
{
    typedef ULONG_PTR NH;
    LONG (WINAPI *pOpen)(NH *, LPCWSTR, DWORD) = (void *)gpa("ncrypt.dll", "NCryptOpenStorageProvider");
    LONG (WINAPI *pGet)(NH, LPCWSTR, PBYTE, DWORD, DWORD *, DWORD) = (void *)gpa("ncrypt.dll", "NCryptGetProperty");
    LONG (WINAPI *pSet)(NH, LPCWSTR, PBYTE, DWORD, DWORD) = (void *)gpa("ncrypt.dll", "NCryptSetProperty");
    LONG (WINAPI *pFree)(NH) = (void *)gpa("ncrypt.dll", "NCryptFreeObject");
    CHECK(pOpen && pGet && pSet && pFree, "ncrypt exports");
    if (!pOpen || !pGet || !pSet || !pFree) return;
    NH p = 0;
    CHECK(pOpen(&p, L"Microsoft Software Key Storage Provider", 0) == 0 && p, "open KSP");
    if (!p) return;
    BYTE buf[64]; DWORD res = 0xDEAD, d = 0;
    CHECK(pGet(p, L"Algorithm Name", buf, sizeof buf, &res, 0) == (LONG)0x80090029 && res == 0, "unsupported provider property zeroes pcbResult");
    res = 0xDEAD;
    CHECK(pGet(p, L"Use Context", buf, sizeof buf, &res, 0) == (LONG)0x80090011 && res == 0, "Use Context NTE_NOT_FOUND");
    CHECK(pGet(p, L"Security Descr", NULL, 0, &res, 0) == (LONG)0x80090029, "Security Descr NTE_NOT_SUPPORTED");
    CHECK(pGet(p, NULL, NULL, 0, &res, 0) == (LONG)0x80090027, "NULL property");
    CHECK(pGet(p, L"Impl Type", buf, sizeof buf, NULL, 0) == (LONG)0x80090027, "NULL pcbResult");
    CHECK(pSet(p, NULL, (PBYTE)&d, 4, 0) == (LONG)0x80090027, "set NULL property");
    pFree(p);
}

static void test_capi(void)
{
    HCRYPTPROV h = (HCRYPTPROV)0xDEAD;
    CHECK(!CryptAcquireContextW(&h, NULL, NULL, PROV_RSA_SIG, CRYPT_VERIFYCONTEXT) && GetLastError() == (DWORD)NTE_PROV_TYPE_NOT_DEF && h == (HCRYPTPROV)0xDEAD, "PROV_RSA_SIG has no default");
    CHECK(!CryptAcquireContextW(&h, NULL, NULL, 99, CRYPT_VERIFYCONTEXT) && h == (HCRYPTPROV)0xDEAD, "type 99 leaves the handle");
    HCRYPTPROV p = 0;
    CHECK(CryptAcquireContextW(&p, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) && p, "acquire AES");
    if (!p) return;
    BYTE buf[64]; DWORD len = sizeof buf;
    CHECK(!CryptGetProvParam(p, PP_CONTAINER, buf, &len, 0) && GetLastError() == (DWORD)NTE_BAD_TYPE, "PP_CONTAINER on a verify context");
    len = sizeof buf;
    CHECK(!CryptGetProvParam(p, PP_KEYSET_SEC_DESCR, buf, &len, 0) && GetLastError() == (DWORD)NTE_BAD_FLAGS, "PP_KEYSET_SEC_DESCR without flags");
    len = 4;
    CHECK(CryptGetProvParam(p, PP_UNIQUE_CONTAINER, buf, &len, 0) && len > 0, "PP_UNIQUE_CONTAINER on a verify context");
    len = sizeof buf;
    CHECK(CryptGetProvParam(p, 40 /* PP_ENUMEX_SIGNING_PROT */, buf, &len, 0) && len == 0, "PP_ENUMEX_SIGNING_PROT");
    HCRYPTHASH hh = (HCRYPTHASH)0xDEAD;
    CHECK(!CryptCreateHash(p, 0, 0, 0, &hh) && GetLastError() == (DWORD)NTE_BAD_ALGID && hh == (HCRYPTHASH)0xDEAD, "hash alg 0");
    CHECK(!CryptCreateHash(p, CALG_AES_128, 0, 0, &hh) && GetLastError() == ERROR_NOT_SUPPORTED && hh == (HCRYPTHASH)0xDEAD, "hash with a cipher");
    CryptReleaseContext(p, 0);
}

static void test_sspi_rpc(void)
{
    typedef struct { ULONG fCapabilities; USHORT wVersion, wRPCID; ULONG cbMaxToken; WCHAR *Name, *Comment; } PKG;
    LONG (WINAPI *pQ)(const WCHAR *, PKG **) = (void *)gpa("secur32.dll", "QuerySecurityPackageInfoW");
    LONG (WINAPI *pF)(void *) = (void *)gpa("secur32.dll", "FreeContextBuffer");
    CHECK(pQ && pF, "sspi exports");
    if (pQ && pF) {
        static const struct { const WCHAR *n; ULONG caps; USHORT rpc; } k[] = {
            { L"Schannel", 0x004107b3, 14 }, { L"Negotiate", 0x00883bb3, 9 }, { L"NTLM", 0x02882b37, 10 },
            { L"Kerberos", 0x028f3bbf, 16 }, { L"WDigest", 0x00800304, 21 }, { L"CredSSP", 0x00810733, 0xFFFF }, { L"TSSSP", 0x00810230, 22 },
        };
        for (size_t i = 0; i < sizeof k / sizeof k[0]; i++) {
            PKG *pi = NULL;
            CHECK(pQ(k[i].n, &pi) == 0 && pi && pi->fCapabilities == k[i].caps && pi->wRPCID == k[i].rpc && pi->cbMaxToken, "package %ls", k[i].n);
            if (pi) pF(pi);
        }
    }
    LONG (WINAPI *pU)(const WCHAR *, GUID *) = (void *)gpa("rpcrt4.dll", "UuidFromStringW");
    LONG (WINAPI *pP)(const WCHAR *, WCHAR **, WCHAR **, WCHAR **, WCHAR **, WCHAR **) = (void *)gpa("rpcrt4.dll", "RpcStringBindingParseW");
    CHECK(pU && pP, "rpc exports");
    if (!pU || !pP) return;
    GUID g;
    CHECK(pU(L"", &g) == 1705 /* RPC_S_INVALID_STRING_UUID */, "UuidFromString empty");
    CHECK(pU(NULL, &g) == 0, "UuidFromString NULL is nil");
    WCHAR *o, *p, *a, *e, *x;
    CHECK(pP(L"ncalrpc:[ep0", &o, &p, &a, &e, &x) == 1706 /* RPC_S_INVALID_ENDPOINT_FORMAT */, "unclosed endpoint");
}

int main(void)
{
    test_lsa();
    test_sid_priv();
    test_netapi();
    test_ncrypt();
    test_capi();
    test_sspi_rpc();
    if (fails) {
        fprintf(stderr, "WAVE_943 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_943 OK\n");
    return 0;
}
