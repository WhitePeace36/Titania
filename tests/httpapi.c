/* httpapi.dll: HttpInitialize/HttpTerminate and the service configuration store (URL reservations,
 * HttpServiceConfigUrlAclInfo), as installers use it (the .NET Framework's ServiceModelReg.exe). */
#include <winsock2.h>
#include <windows.h>
#include <http.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static ULONG query(const WCHAR *url, void *buf, ULONG len, ULONG *ret)
{
    HTTP_SERVICE_CONFIG_URLACL_QUERY q = { 0 };
    q.QueryDesc = HttpServiceConfigQueryExact;
    q.KeyDesc.pUrlPrefix = (WCHAR *)url;
    return HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &q, sizeof q, buf, len, ret, NULL);
}

int main(void)
{
    HTTPAPI_VERSION v1 = HTTPAPI_VERSION_1, v2 = HTTPAPI_VERSION_2, bad = { 3, 7 };
    /* HttpInitialize / HttpTerminate */
    CHECK(HttpInitialize(v1, HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR);
    CHECK(HttpInitialize(v2, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR);
    CHECK(HttpInitialize(bad, HTTP_INITIALIZE_CONFIG, NULL) == ERROR_INVALID_PARAMETER);   /* unknown version */
    CHECK(HttpInitialize(v1, 0, NULL) == ERROR_INVALID_PARAMETER);                          /* no flags */
    CHECK(HttpInitialize(v1, 0x100, NULL) == ERROR_INVALID_PARAMETER);                      /* unknown flag */
    CHECK(HttpInitialize(v1, HTTP_INITIALIZE_CONFIG, (void *)1) == ERROR_INVALID_PARAMETER); /* reserved */

    /* Enable registry handle-rights enforcement (tt_reg_checks) so delete's key access mask is checked */
    {
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaHttpApiSecCheck", 0, NULL, 0,
                            KEY_ALL_ACCESS | WRITE_DAC, NULL, &hk, NULL) == ERROR_SUCCESS) {
            SECURITY_DESCRIPTOR sd;
            InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
            CHECK(RegSetKeySecurity(hk, DACL_SECURITY_INFORMATION, &sd) == ERROR_SUCCESS);
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaHttpApiSecCheck");
        }
    }

    /* a URL reservation: delete on missing key does not create it, then set, query, enum, delete */
    WCHAR url[] = L"http://+:8731/TitaniaTest/", sddl[] = L"D:(A;;GX;;;WD)";
    HTTP_SERVICE_CONFIG_URLACL_SET set = { 0 };
    set.KeyDesc.pUrlPrefix = url;
    set.ParamDesc.pStringSecurityDescriptor = sddl;
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_FILE_NOT_FOUND);
    {
        HKEY chk = NULL;
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                               L"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\UrlAclInfo",
                               0, KEY_READ, &chk);
        CHECK(r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND);
        if (chk) RegCloseKey(chk);
    }
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == NO_ERROR);
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_ALREADY_EXISTS);
    ULONG need = 0;
    CHECK(query(url, NULL, 0, &need) == ERROR_INSUFFICIENT_BUFFER && need >= sizeof(HTTP_SERVICE_CONFIG_URLACL_SET) + sizeof url + sizeof sddl);
    CHECK(query(url, NULL, 16, &need) == ERROR_INVALID_PARAMETER);   /* NULL buffer with non-zero length */
    static BYTE buf[4096];
    ULONG got = 0;
    CHECK(query(url, buf, sizeof buf, &got) == NO_ERROR && got == need);
    CHECK(query(url, buf, sizeof buf, NULL) == NO_ERROR);            /* optional pReturnLength */
    CHECK(query(url, buf, 4, NULL) == ERROR_INSUFFICIENT_BUFFER);
    HTTP_SERVICE_CONFIG_URLACL_SET *out = (HTTP_SERVICE_CONFIG_URLACL_SET *)buf;
    CHECK(!wcscmp(out->KeyDesc.pUrlPrefix, url) && !wcscmp(out->ParamDesc.pStringSecurityDescriptor, sddl));
    /* unaligned caller buffers for set, query, delete */
    {
        BYTE raw_in[sizeof(HTTP_SERVICE_CONFIG_URLACL_QUERY) + 4];
        BYTE raw_ret[sizeof(ULONG) + 4];
        HTTP_SERVICE_CONFIG_URLACL_QUERY uq = { 0 };
        uq.QueryDesc = HttpServiceConfigQueryExact;
        uq.KeyDesc.pUrlPrefix = url;
        memcpy(raw_in + 1, &uq, sizeof uq);
        ULONG uret = 0;
        CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, raw_in + 1, sizeof uq,
                                            buf + 1, sizeof buf - 1, (ULONG *)(raw_ret + 1), NULL) == NO_ERROR);
        memcpy(&uret, raw_ret + 1, sizeof uret);
        CHECK(uret == need);
    }
    HTTP_SERVICE_CONFIG_URLACL_QUERY q = { 0 };
    q.QueryDesc = HttpServiceConfigQueryNext;
    int seen = 0;
    for (q.dwToken = 0; q.dwToken < 100; q.dwToken++) {
        ULONG r = HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &q, sizeof q, buf, sizeof buf, &got, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        CHECK(r == NO_ERROR);
        if (r == NO_ERROR && !wcscmp(out->KeyDesc.pUrlPrefix, url)) seen++;
    }
    CHECK(seen == 1);
    /* regression: HttpDeleteServiceConfiguration must open UrlAclInfo with KEY_SET_VALUE (not KEY_READ) */
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == NO_ERROR);
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_FILE_NOT_FOUND);
    CHECK(query(url, buf, sizeof buf, &got) == ERROR_FILE_NOT_FOUND);

    /* long URL (> 1024 WCHARs) round-trip through QueryNext and unaligned Set/Delete */
    {
        static WCHAR long_url[1200];
        const WCHAR *pfx = L"http://+:8731/";
        size_t plen = wcslen(pfx);
        memcpy(long_url, pfx, plen * sizeof(WCHAR));
        for (size_t i = plen; i < 1150; i++) long_url[i] = L'a';
        long_url[1150] = L'/';
        long_url[1151] = 0;
        HTTP_SERVICE_CONFIG_URLACL_SET lset = { 0 };
        lset.KeyDesc.pUrlPrefix = long_url;
        lset.ParamDesc.pStringSecurityDescriptor = sddl;
        BYTE raw_set[sizeof lset + 4];
        memcpy(raw_set + 1, &lset, sizeof lset);
        CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, raw_set + 1, sizeof lset, NULL) == NO_ERROR);
        HTTP_SERVICE_CONFIG_URLACL_QUERY lq = { 0 };
        lq.QueryDesc = HttpServiceConfigQueryNext;
        int lseen = 0;
        for (lq.dwToken = 0; lq.dwToken < 100; lq.dwToken++) {
            ULONG r = HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &lq, sizeof lq, buf, sizeof buf, &got, NULL);
            if (r == ERROR_NO_MORE_ITEMS) break;
            CHECK(r == NO_ERROR);
            if (r == NO_ERROR && !wcscmp(out->KeyDesc.pUrlPrefix, long_url)) lseen++;
        }
        CHECK(lseen == 1);
        CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, raw_set + 1, sizeof lset, NULL) == NO_ERROR);
    }

    /* wrong use: not a URL prefix (no trailing slash, no scheme, empty host), no descriptor, short input, a handle, overlapped */
    WCHAR noslash[] = L"http://+:8731/x", noscheme[] = L"+:8731/x/", emptyhost[] = L"https:///";
    set.KeyDesc.pUrlPrefix = noslash;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.KeyDesc.pUrlPrefix = noscheme;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.KeyDesc.pUrlPrefix = emptyhost;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.KeyDesc.pUrlPrefix = url; set.ParamDesc.pStringSecurityDescriptor = NULL;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.ParamDesc.pStringSecurityDescriptor = sddl;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, 4, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpSetServiceConfiguration((HANDLE)1, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    OVERLAPPED ov = { 0 };
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, &ov) == ERROR_INVALID_PARAMETER);
    CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, NULL, 0, buf, sizeof buf, &got, NULL) == ERROR_INVALID_PARAMETER);
    /* configuration kinds this store does not keep */
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &set, sizeof set, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &set, sizeof set, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &q, sizeof q, buf, sizeof buf, &got, NULL) == ERROR_NOT_SUPPORTED);

    CHECK(HttpTerminate(HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR);
    CHECK(HttpTerminate(0, NULL) == ERROR_INVALID_PARAMETER);
    printf(fails ? "HTTPAPI FAILED (%d)\n" : "HTTPAPI OK\n", fails);
    return fails != 0;
}
