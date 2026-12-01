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

    /* a URL reservation: set, query, the same again, query enumeration, delete */
    WCHAR url[] = L"http://+:8731/TitaniaTest/", sddl[] = L"D:(A;;GX;;;WD)";
    HTTP_SERVICE_CONFIG_URLACL_SET set = { 0 };
    set.KeyDesc.pUrlPrefix = url;
    set.ParamDesc.pStringSecurityDescriptor = sddl;
    HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL);   /* from an earlier run */
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == NO_ERROR);
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_ALREADY_EXISTS);
    ULONG need = 0;
    CHECK(query(url, NULL, 0, &need) == ERROR_INSUFFICIENT_BUFFER && need >= sizeof(HTTP_SERVICE_CONFIG_URLACL_SET) + sizeof url + sizeof sddl);
    static BYTE buf[1024];
    ULONG got = 0;
    CHECK(query(url, buf, sizeof buf, &got) == NO_ERROR && got == need);
    HTTP_SERVICE_CONFIG_URLACL_SET *out = (HTTP_SERVICE_CONFIG_URLACL_SET *)buf;
    CHECK(!wcscmp(out->KeyDesc.pUrlPrefix, url) && !wcscmp(out->ParamDesc.pStringSecurityDescriptor, sddl));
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
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == NO_ERROR);
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_FILE_NOT_FOUND);
    CHECK(query(url, buf, sizeof buf, &got) == ERROR_FILE_NOT_FOUND);
    /* wrong use: not a URL prefix (no trailing slash, no scheme), no descriptor, short input, a handle, overlapped */
    WCHAR noslash[] = L"http://+:8731/x", noscheme[] = L"+:8731/x/";
    set.KeyDesc.pUrlPrefix = noslash;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.KeyDesc.pUrlPrefix = noscheme;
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

    CHECK(HttpTerminate(HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR);
    CHECK(HttpTerminate(0, NULL) == ERROR_INVALID_PARAMETER);
    printf(fails ? "HTTPAPI FAILED (%d)\n" : "HTTPAPI OK\n", fails);
    return fails != 0;
}
