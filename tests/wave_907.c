/* Wave 907: Combined Wine Conformance & Win11 26100 Matrix OK->EXC Zero-Kill
 * regression test for urlmon.dll, wininet.dll, and winhttp.dll. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal COM vtable structs (dual-arch safe, no SDK version drift) ---- */
typedef struct IUnknown_v {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnknown_v;

typedef struct IEnumFORMATETC_v {
    IUnknown_v base;
    HRESULT (WINAPI *Next)(void *, ULONG, void *, ULONG *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
} IEnumFORMATETC_v;

typedef struct IUri_v {
    IUnknown_v base;
    HRESULT (WINAPI *GetPropertyBSTR)(void *, DWORD, WCHAR **, DWORD);
    HRESULT (WINAPI *GetPropertyLength)(void *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *GetPropertyDWORD)(void *, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *HasProperty)(void *, DWORD, BOOL *);
    HRESULT (WINAPI *GetAbsoluteUri)(void *, WCHAR **);
    HRESULT (WINAPI *GetAuthority)(void *, WCHAR **);
    HRESULT (WINAPI *GetDisplayUri)(void *, WCHAR **);
    HRESULT (WINAPI *GetDomain)(void *, WCHAR **);
    HRESULT (WINAPI *GetExtension)(void *, WCHAR **);
    HRESULT (WINAPI *GetFragment)(void *, WCHAR **);
    HRESULT (WINAPI *GetHost)(void *, WCHAR **);
    HRESULT (WINAPI *GetPassword)(void *, WCHAR **);
    HRESULT (WINAPI *GetPath)(void *, WCHAR **);
    HRESULT (WINAPI *GetPathAndQuery)(void *, WCHAR **);
    HRESULT (WINAPI *GetQuery)(void *, WCHAR **);
    HRESULT (WINAPI *GetRawUri)(void *, WCHAR **);
    HRESULT (WINAPI *GetSchemeName)(void *, WCHAR **);
    HRESULT (WINAPI *GetUserInfo)(void *, WCHAR **);
    HRESULT (WINAPI *GetUserName)(void *, WCHAR **);
    HRESULT (WINAPI *GetHostType)(void *, DWORD *);
    HRESULT (WINAPI *GetPort)(void *, DWORD *);
    HRESULT (WINAPI *GetScheme)(void *, DWORD *);
    HRESULT (WINAPI *GetZone)(void *, DWORD *);
    HRESULT (WINAPI *GetProperties)(void *, DWORD *);
    HRESULT (WINAPI *IsEqual)(void *, void *, BOOL *);
} IUri_v;

typedef struct IUriBuilder_v {
    IUnknown_v base;
    HRESULT (WINAPI *CreateUriSimple)(void *, DWORD, DWORD_PTR, void **);
    HRESULT (WINAPI *CreateUri)(void *, DWORD, DWORD, DWORD_PTR, void **);
    HRESULT (WINAPI *CreateUriWithFlags)(void *, DWORD, DWORD, DWORD, DWORD_PTR, void **);
    HRESULT (WINAPI *GetIUri)(void *, void **);
    HRESULT (WINAPI *SetIUri)(void *, void *);
    HRESULT (WINAPI *GetFragment)(void *, DWORD *, const WCHAR **);
    HRESULT (WINAPI *GetHost)(void *, DWORD *, const WCHAR **);
    HRESULT (WINAPI *GetPassword)(void *, DWORD *, const WCHAR **);
    HRESULT (WINAPI *GetPath)(void *, DWORD *, const WCHAR **);
    HRESULT (WINAPI *GetPort)(void *, BOOL *, DWORD *);
    HRESULT (WINAPI *GetQuery)(void *, DWORD *, const WCHAR **);
    HRESULT (WINAPI *GetSchemeName)(void *, DWORD *, const WCHAR **);
    HRESULT (WINAPI *GetUserName)(void *, DWORD *, const WCHAR **);
    HRESULT (WINAPI *SetFragment)(void *, const WCHAR *);
    HRESULT (WINAPI *SetHost)(void *, const WCHAR *);
    HRESULT (WINAPI *SetPassword)(void *, const WCHAR *);
    HRESULT (WINAPI *SetPath)(void *, const WCHAR *);
    HRESULT (WINAPI *SetPort)(void *, BOOL, DWORD);
    HRESULT (WINAPI *SetQuery)(void *, const WCHAR *);
    HRESULT (WINAPI *SetSchemeName)(void *, const WCHAR *);
    HRESULT (WINAPI *SetUserName)(void *, const WCHAR *);
    HRESULT (WINAPI *RemoveProperties)(void *, DWORD);
    HRESULT (WINAPI *HasBeenModified)(void *, BOOL *);
} IUriBuilder_v;

typedef struct IInternetSecurityManager_v {
    IUnknown_v base;
    HRESULT (WINAPI *SetSecuritySite)(void *, void *);
    HRESULT (WINAPI *GetSecuritySite)(void *, void **);
    HRESULT (WINAPI *MapUrlToZone)(void *, const WCHAR *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSecurityId)(void *, const WCHAR *, BYTE *, DWORD *, DWORD_PTR);
} IInternetSecurityManager_v;

typedef struct {
    WORD  cfFormat;
    void *ptd;
    DWORD dwAspect;
    LONG  lindex;
    DWORD tymed;
} TT_FORMATETC;

typedef struct {
    DWORD dwStructSize;
    char *lpszScheme;
    DWORD dwSchemeLength;
    int   nScheme;
    char *lpszHostName;
    DWORD dwHostNameLength;
    WORD  nPort;
    char *lpszUserName;
    DWORD dwUserNameLength;
    char *lpszPassword;
    DWORD dwPasswordLength;
    char *lpszUrlPath;
    DWORD dwUrlPathLength;
    char *lpszExtraInfo;
    DWORD dwExtraInfoLength;
} TT_URL_COMPONENTSA;

typedef struct {
    DWORD  dwStructSize;
    WCHAR *lpszScheme;
    DWORD  dwSchemeLength;
    int    nScheme;
    WCHAR *lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    WCHAR *lpszUserName;
    DWORD  dwUserNameLength;
    WCHAR *lpszPassword;
    DWORD  dwPasswordLength;
    WCHAR *lpszUrlPath;
    DWORD  dwUrlPathLength;
    WCHAR *lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} TT_URL_COMPONENTSW;

typedef struct {
    DWORD    dwStructSize;
    WCHAR   *lpszSourceUrlName;
    WCHAR   *lpszLocalFileName;
    DWORD    CacheEntryType;
    DWORD    dwUseCount;
    DWORD    dwHitRate;
    DWORD    dwSizeLow;
    DWORD    dwSizeHigh;
    FILETIME LastModifiedTime;
    FILETIME ExpireTime;
    FILETIME LastAccessTime;
    FILETIME LastSyncTime;
    WCHAR   *lpHeaderInfo;
    DWORD    dwHeaderInfoSize;
    WCHAR   *lpszFileExtension;
    DWORD    dwExemptDelta;
} TT_CACHE_ENTRY_INFOW;

typedef struct {
    DWORD dwStructSize;
    DWORD dwContainer;
    DWORD dwQuota;
    DWORD dwReserved4;
    BOOL  fPerUser;
    DWORD dwSyncMode;
    DWORD dwNumCachePaths;
    WCHAR CachePath[MAX_PATH];
    DWORD dwCacheSize;
    DWORD dwNormalUsage;
    DWORD dwExemptUsage;
} TT_CACHE_CONFIG_INFOW;

static void (WINAPI *pCoTaskMemFree)(void *);
static void (WINAPI *pSysFreeString)(WCHAR *);
static UINT (WINAPI *pSysStringLen)(WCHAR *);

/* ---- 1. Matrix OK->EXC zero-kill checks ---- */
static void test_matrix_ok_to_exc(HMODULE hUrlmon, HMODULE hWininet)
{
    void *bad = (void *)(uintptr_t)0x1;

    typedef HRESULT (WINAPI *fn_feat_url)(DWORD, DWORD, const WCHAR *, void *);
    typedef HRESULT (WINAPI *fn_zone_elev)(const WCHAR *, const WCHAR *, void *, DWORD);
    typedef HRESULT (WINAPI *fn_hlink_mk)(void *, const WCHAR *, const WCHAR *, void *, void *, void *, DWORD, DWORD);
    typedef HRESULT (WINAPI *fn_hlink_str)(const WCHAR *, const WCHAR *, const WCHAR *, void *, void *, void *, DWORD, DWORD);

    fn_feat_url pFeatUrl = (fn_feat_url)GetProcAddress(hUrlmon, "CoInternetIsFeatureEnabledForUrl");
    fn_zone_elev pZoneElev = (fn_zone_elev)GetProcAddress(hUrlmon, "CoInternetIsFeatureZoneElevationEnabled");
    fn_hlink_mk pHlinkMk = (fn_hlink_mk)GetProcAddress(hUrlmon, "HlinkSimpleNavigateToMoniker");
    fn_hlink_str pHlinkStr = (fn_hlink_str)GetProcAddress(hUrlmon, "HlinkSimpleNavigateToString");

    CHECK(pFeatUrl != NULL, "CoInternetIsFeatureEnabledForUrl missing");
    CHECK(pZoneElev != NULL, "CoInternetIsFeatureZoneElevationEnabled missing");
    CHECK(pHlinkMk != NULL, "HlinkSimpleNavigateToMoniker missing");
    CHECK(pHlinkStr != NULL, "HlinkSimpleNavigateToString missing");

    if (pFeatUrl) {
        HRESULT hr = pFeatUrl(0, 0x2, L"http://example.com/", bad);
        CHECK(hr == S_OK || hr == S_FALSE || FAILED(hr), "CoInternetIsFeatureEnabledForUrl bad secmgr");
    }
    if (pZoneElev) {
        HRESULT hr = pZoneElev(L"http://example.com/", L"file:///c:/a.txt", bad, 0x2);
        CHECK(hr == S_OK || hr == S_FALSE || FAILED(hr), "CoInternetIsFeatureZoneElevationEnabled bad secmgr");
    }
    if (pHlinkMk) {
        CHECK(pHlinkMk(bad, NULL, NULL, bad, NULL, NULL, 0, 1) == E_INVALIDARG,
              "HlinkSimpleNavigateToMoniker dwReserved!=0");
    }
    if (pHlinkStr) {
        CHECK(pHlinkStr(L"http://example.com/", NULL, NULL, bad, NULL, NULL, 0, 1) == E_INVALIDARG,
              "HlinkSimpleNavigateToString dwReserved!=0");
    }

    typedef void *(WINAPI *fn_openA)(const char *, DWORD, const char *, const char *, DWORD);
    typedef void *(WINAPI *fn_openW)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
    typedef void *(WINAPI *fn_reqA)(void *, const char *, const char *, const char *, const char *, const char **, DWORD, DWORD_PTR);
    typedef void *(WINAPI *fn_reqW)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *fn_getcookieA)(const char *, const char *, char *, DWORD *);
    typedef BOOL  (WINAPI *fn_cache_infoA)(const char *, void *, DWORD *);
    typedef BOOL  (WINAPI *fn_cache_delW)(const WCHAR *);

    fn_openA pOpenA = (fn_openA)GetProcAddress(hWininet, "InternetOpenA");
    fn_openW pOpenW = (fn_openW)GetProcAddress(hWininet, "InternetOpenW");
    fn_reqA pReqA = (fn_reqA)GetProcAddress(hWininet, "HttpOpenRequestA");
    fn_reqW pReqW = (fn_reqW)GetProcAddress(hWininet, "HttpOpenRequestW");
    fn_getcookieA pGetCookieA = (fn_getcookieA)GetProcAddress(hWininet, "InternetGetCookieA");
    fn_cache_infoA pCacheInfoA = (fn_cache_infoA)GetProcAddress(hWininet, "GetUrlCacheEntryInfoA");
    fn_cache_delW pCacheDelW = (fn_cache_delW)GetProcAddress(hWininet, "DeleteUrlCacheEntryW");

    SetLastError(0);
    CHECK(pOpenA((const char *)bad, 0xFFFF, (const char *)bad, (const char *)bad, 0) == NULL, "InternetOpenA bad");
    CHECK(pOpenW((const WCHAR *)bad, 0xFFFF, (const WCHAR *)bad, (const WCHAR *)bad, 0) == NULL, "InternetOpenW bad");
    CHECK(pReqA(bad, (const char *)bad, (const char *)bad, (const char *)bad, (const char *)bad, (const char **)bad, 0, 0) == NULL,
          "HttpOpenRequestA bad handle+args");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "HttpOpenRequestA bad handle GLE=%lu", GetLastError());
    CHECK(pReqW(bad, (const WCHAR *)bad, (const WCHAR *)bad, (const WCHAR *)bad, (const WCHAR *)bad, (const WCHAR **)bad, 0, 0) == NULL,
          "HttpOpenRequestW bad handle+args");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "HttpOpenRequestW bad handle GLE=%lu", GetLastError());
    DWORD sz = 16;
    char cbuf[16];
    CHECK(!pGetCookieA((const char *)bad, (const char *)bad, cbuf, &sz), "InternetGetCookieA bad");
    CHECK(!pCacheInfoA((const char *)bad, cbuf, &sz), "GetUrlCacheEntryInfoA bad");
    CHECK(!pCacheDelW((const WCHAR *)bad), "DeleteUrlCacheEntryW bad");
}

/* ---- 2. WinINet conformance tests ---- */
static void test_wininet(HMODULE hWininet)
{
    typedef BOOL  (WINAPI *fn_crackA)(const char *, DWORD, DWORD, TT_URL_COMPONENTSA *);
    typedef BOOL  (WINAPI *fn_createA)(TT_URL_COMPONENTSA *, DWORD, char *, DWORD *);
    typedef BOOL  (WINAPI *fn_canonA)(const char *, char *, DWORD *, DWORD);
    typedef DWORD (WINAPI *fn_setcookieExA)(const char *, const char *, const char *, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *fn_getcookieA)(const char *, const char *, char *, DWORD *);
    typedef BOOL  (WINAPI *fn_connExW)(DWORD *, WCHAR *, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_errdlg)(HWND, void *, DWORD, DWORD, void **);
    typedef BOOL  (WINAPI *fn_create_cacheW)(const WCHAR *, DWORD, const WCHAR *, WCHAR *, DWORD);
    typedef BOOL  (WINAPI *fn_commit_cacheW)(const WCHAR *, const WCHAR *, FILETIME, FILETIME, DWORD, WCHAR *, DWORD, const WCHAR *, const WCHAR *);
    typedef BOOL  (WINAPI *fn_info_exW)(const WCHAR *, TT_CACHE_ENTRY_INFOW *, DWORD *, WCHAR *, DWORD *, void *, DWORD);
    typedef BOOL  (WINAPI *fn_retrW)(const WCHAR *, TT_CACHE_ENTRY_INFOW *, DWORD *, DWORD);
    typedef BOOL  (WINAPI *fn_unlockW)(const WCHAR *, DWORD);
    typedef BOOL  (WINAPI *fn_delW)(const WCHAR *);
    typedef BOOL  (WINAPI *fn_cfgW)(TT_CACHE_CONFIG_INFOW *, DWORD *, DWORD);
    typedef BOOL  (WINAPI *fn_diskA)(const char *, DWORD *, DWORDLONG *, DWORDLONG *);

    fn_crackA pCrackA = (fn_crackA)GetProcAddress(hWininet, "InternetCrackUrlA");
    fn_createA pCreateA = (fn_createA)GetProcAddress(hWininet, "InternetCreateUrlA");
    fn_canonA pCanonA = (fn_canonA)GetProcAddress(hWininet, "InternetCanonicalizeUrlA");
    fn_setcookieExA pSetCookieExA = (fn_setcookieExA)GetProcAddress(hWininet, "InternetSetCookieExA");
    fn_getcookieA pGetCookieA = (fn_getcookieA)GetProcAddress(hWininet, "InternetGetCookieA");
    fn_connExW pConnExW = (fn_connExW)GetProcAddress(hWininet, "InternetGetConnectedStateExW");
    fn_errdlg pErrDlg = (fn_errdlg)GetProcAddress(hWininet, "InternetErrorDlg");
    fn_create_cacheW pCreateCacheW = (fn_create_cacheW)GetProcAddress(hWininet, "CreateUrlCacheEntryW");
    fn_commit_cacheW pCommitCacheW = (fn_commit_cacheW)GetProcAddress(hWininet, "CommitUrlCacheEntryW");
    fn_info_exW pInfoExW = (fn_info_exW)GetProcAddress(hWininet, "GetUrlCacheEntryInfoExW");
    fn_retrW pRetrW = (fn_retrW)GetProcAddress(hWininet, "RetrieveUrlCacheEntryFileW");
    fn_unlockW pUnlockW = (fn_unlockW)GetProcAddress(hWininet, "UnlockUrlCacheEntryFileW");
    fn_delW pDelW = (fn_delW)GetProcAddress(hWininet, "DeleteUrlCacheEntryW");
    fn_cfgW pCfgW = (fn_cfgW)GetProcAddress(hWininet, "GetUrlCacheConfigInfoW");
    fn_diskA pDiskA = (fn_diskA)GetProcAddress(hWininet, (LPCSTR)102 /* GetDiskInfoA: ordinal-only */);

    /* InternetCrackUrlA: embedded NUL stop + ICU_DECODE zero-len error + extra merge into path */
    {
        TT_URL_COMPONENTSA uc;
        char path[64];
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        SetLastError(0);
        CHECK(!pCrackA("http://example.com/a%20b", 0, 0x10000000u /* ICU_DECODE */, &uc),
              "CrackUrl ICU_DECODE all-zero should fail");
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "CrackUrl ICU_DECODE GLE=%lu", GetLastError());

        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.lpszUrlPath = path;
        uc.dwUrlPathLength = sizeof(path);
        const char with_nul[] = "http://example.com/ok?q=1\0/ignored";
        CHECK(pCrackA(with_nul, sizeof(with_nul) - 1, 0, &uc), "CrackUrl embedded NUL + extra merge");
        CHECK(strcmp(path, "/ok?q=1") == 0, "CrackUrl path='%s' expected '/ok?q=1'", path);
    }

    /* InternetCreateUrlA: password-without-user, invalid nScheme, about:blank */
    {
        TT_URL_COMPONENTSA uc;
        char out[128];
        DWORD len = sizeof(out);
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.lpszScheme = (char *)"http";
        uc.lpszHostName = (char *)"example.com";
        uc.lpszPassword = (char *)"secret";
        SetLastError(0);
        CHECK(!pCreateA(&uc, 0, out, &len), "CreateUrl pass without user should fail");
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "CreateUrl pass-no-user GLE=%lu", GetLastError());

        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.nScheme = 99;
        len = sizeof(out);
        CHECK(!pCreateA(&uc, 0, out, &len), "CreateUrl invalid nScheme should fail");
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "CreateUrl invalid nScheme GLE=%lu", GetLastError());

        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.lpszScheme = (char *)"about";
        uc.lpszUrlPath = (char *)"blank";
        len = sizeof(out);
        CHECK(pCreateA(&uc, 0, out, &len), "CreateUrl about:blank");
        CHECK(strcmp(out, "about:blank") == 0, "CreateUrl about:blank got '%s'", out);
    }

    /* InternetCanonicalizeUrlA: NULL out, trailing whitespace, #fragment, file:/// decode */
    {
        char out[128];
        DWORD len = sizeof(out);
        SetLastError(0);
        CHECK(!pCanonA("http://example.com/", NULL, &len, 0), "CanonUrl NULL out should fail");
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "CanonUrl NULL out GLE=%lu", GetLastError());

        len = sizeof(out);
        CHECK(pCanonA("http://example.com/a#frag   ", out, &len, 0), "CanonUrl trailing space + #frag");
        CHECK(strcmp(out, "http://example.com/a#frag") == 0, "CanonUrl got '%s'", out);

        len = sizeof(out);
        CHECK(pCanonA("file:///C:/dir/a%20b.txt", out, &len, 0x30000000u /* ICU_DECODE | ICU_NO_ENCODE */), "CanonUrl file:/// decode");
        CHECK(strcmp(out, "file://C:\\dir\\a b.txt") == 0, "CanonUrl file decode got '%s'", out);
    }

    /* Cookies: trailing slash boundary, com.pl PSL rejection, HttpOnly REJECT, 5000-char URL */
    {
        SetLastError(0);
        DWORD st = pSetCookieExA("http://sub.com.pl/", "psl", "1; domain=com.pl", 0, 0);
        CHECK(st == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SetCookieEx com.pl st=%lu gle=%lu", st, GetLastError());
        DWORD st_ho = pSetCookieExA("http://w907.test/", "ho", "1; HttpOnly", 0, 0);
        CHECK(st_ho == 5 /* COOKIE_STATE_REJECT */, "SetCookieEx HttpOnly expected REJECT(5), got %lu", st_ho);

        CHECK(pSetCookieExA("http://w907.test/dir/", "k1", "v1; path=/dir/", 0, 0) != 0, "SetCookie /dir/");
        char buf[256];
        DWORD blen = sizeof(buf);
        CHECK(!pGetCookieA("http://w907.test/dir", NULL, buf, &blen), "Cookie path=/dir/ must not match /dir");
        blen = sizeof(buf);
        CHECK(pGetCookieA("http://w907.test/dir/sub", NULL, buf, &blen), "Cookie path=/dir/ must match /dir/sub");
        CHECK(strstr(buf, "k1=v1") != NULL, "Cookie /dir/sub got '%s'", buf);

        char long_url[5100];
        memcpy(long_url, "http://w907long.test/", 21);
        memset(long_url + 21, 'a', 4980);
        long_url[5001] = 0;
        CHECK(pSetCookieExA(long_url, "big", "ok", 0, 0) != 0, "SetCookie 5000-char URL");
        blen = sizeof(buf);
        CHECK(pGetCookieA(long_url, "big", buf, &blen) && strstr(buf, "big=ok") != NULL,
              "GetCookie 5000-char URL");
    }

    /* InternetGetConnectedStateExW + InternetErrorDlg */
    {
        typedef void *(WINAPI *fn_openA)(const char *, DWORD, const char *, const char *, DWORD);
        typedef void *(WINAPI *fn_connA)(void *, const char *, WORD, const char *, const char *, DWORD, DWORD, DWORD_PTR);
        typedef void *(WINAPI *fn_reqA)(void *, const char *, const char *, const char *, const char *, const char **, DWORD, DWORD_PTR);
        typedef BOOL  (WINAPI *fn_close)(void *);
        fn_openA pOpenA = (fn_openA)GetProcAddress(hWininet, "InternetOpenA");
        fn_connA pConnA = (fn_connA)GetProcAddress(hWininet, "InternetConnectA");
        fn_reqA pReqA = (fn_reqA)GetProcAddress(hWininet, "HttpOpenRequestA");
        fn_close pClose = (fn_close)GetProcAddress(hWininet, "InternetCloseHandle");
        DWORD fl = 0;
        WCHAR name[64] = L"init";
        pConnExW(&fl, name, 64, 0);
        void *hs = pOpenA("w907", 1, NULL, NULL, 0);
        void *hc = hs ? pConnA(hs, "localhost", 80, NULL, NULL, 3, 0, 0) : NULL;
        void *hr = hc ? pReqA(hc, "GET", "/", NULL, NULL, NULL, 0, 0) : NULL;
        CHECK(pErrDlg != NULL && hr != NULL, "InternetErrorDlg setup");
        if (pErrDlg && hr) {
            CHECK(pErrDlg(NULL, hr, 12062, 0x8 /* NO_UI */, NULL) == ERROR_CANCELLED, "InternetErrorDlg 12062");
            CHECK(pErrDlg(NULL, hr, 12166, 0x8 /* NO_UI */, NULL) == ERROR_CANCELLED, "InternetErrorDlg 12166");
        }
        if (hr) pClose(hr);
        if (hc) pClose(hc);
        if (hs) pClose(hs);
    }

    /* URL Cache: empty host, fileless commit, pending delete, config info, GetDiskInfoA */
    {
        WCHAR fname[MAX_PATH] = {0};
        SetLastError(0);
        CHECK(!pCreateCacheW(L"http:///nohost", 0, L"txt", fname, 0), "CreateUrlCacheEntry empty host");
        CHECK(GetLastError() == 12005, "CreateUrlCacheEntry empty host GLE=%lu", GetLastError());

        SetLastError(0);
        CHECK(!pInfoExW(L"", NULL, NULL, NULL, NULL, NULL, 0), "GetUrlCacheEntryInfoEx empty URL");
        CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "GetUrlCacheEntryInfoEx empty URL GLE=%lu", GetLastError());

        FILETIME zft = {0, 0};
        const WCHAR *fl_url = L"http://w907cache.test/fileless";
        CHECK(pCommitCacheW(fl_url, NULL, zft, zft, 0x00000001u, NULL, 0, NULL, NULL), "Commit fileless");
        CHECK(pInfoExW(fl_url, NULL, NULL, NULL, NULL, NULL, 0), "InfoEx NULL,NULL existence check");
        BYTE ibuf[2048];
        DWORD isz = sizeof(ibuf);
        TT_CACHE_ENTRY_INFOW *ci = (TT_CACHE_ENTRY_INFOW *)ibuf;
        ci->dwStructSize = sizeof(*ci);
        CHECK(pInfoExW(fl_url, ci, &isz, NULL, NULL, NULL, 0), "InfoEx fileless");
        CHECK((ci->CacheEntryType & 0x00200000u) != 0, "Fileless entry should set URLHISTORY_CACHE_ENTRY");
        CHECK(pCommitCacheW(fl_url, NULL, zft, zft, 0x00000004u /* STICKY */, NULL, 0, NULL, NULL), "Recommit sticky");
        isz = sizeof(ibuf);
        CHECK(pInfoExW(fl_url, ci, &isz, NULL, NULL, NULL, 0), "InfoEx sticky");
        CHECK(ci->dwExemptDelta == 86400, "Sticky default dwExemptDelta=%lu expected 86400", ci->dwExemptDelta);
        isz = sizeof(ibuf);
        SetLastError(0);
        CHECK(!pRetrW(fl_url, ci, &isz, 0), "RetrieveUrlCacheEntryFile on fileless should fail");
        CHECK(GetLastError() == ERROR_INVALID_DATA, "Retrieve fileless GLE=%lu", GetLastError());
        CHECK(pDelW(fl_url), "Delete fileless");

        /* Locked pending delete */
        const WCHAR *lk_url = L"http://w907cache.test/locked.txt";
        CHECK(pCreateCacheW(lk_url, 0, L"txt", fname, 0), "CreateUrlCacheEntryW locked");
        HANDLE hf = CreateFileW(fname, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr; WriteFile(hf, "hi", 2, &wr, NULL); CloseHandle(hf); }
        CHECK(pCommitCacheW(lk_url, fname, zft, zft, 0x00000001u, NULL, 0, L"txt", NULL), "Commit locked");
        isz = sizeof(ibuf);
        CHECK(pRetrW(lk_url, ci, &isz, 0), "Retrieve locked");
        SetLastError(0);
        CHECK(!pDelW(lk_url), "Delete while locked should fail");
        CHECK(GetLastError() == ERROR_SHARING_VIOLATION, "Delete while locked GLE=%lu", GetLastError());
        CHECK(pUnlockW(lk_url, 0), "Unlock pending-delete entry");
        CHECK(!pInfoExW(lk_url, NULL, NULL, NULL, NULL, NULL, 0), "Pending-delete entry removed on unlock");

        /* GetUrlCacheConfigInfoW + GetDiskInfoA */
        TT_CACHE_CONFIG_INFOW cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.dwStructSize = sizeof(cfg);
        DWORD cfgsz = sizeof(cfg);
        CHECK(pCfgW(&cfg, &cfgsz, 0x00000100u /* CACHE_CONFIG_CONTENT_PATHS_FC */), "GetUrlCacheConfigInfoW");
        CHECK(cfg.dwStructSize == sizeof(cfg), "GetUrlCacheConfigInfoW dwStructSize preserved");
        CHECK(wcsstr(cfg.CachePath, L"INetCache\\IE\\") != NULL, "CachePath should contain INetCache\\IE\\");

        CHECK(pDiskA != NULL, "GetDiskInfoA missing");
        if (pDiskA) {
            DWORD cl = 0;
            DWORDLONG avail = 0, total = 0;
            CHECK(pDiskA("C:\\", &cl, &avail, &total) && cl > 0 && total > 0, "GetDiskInfoA C:\\");
        }

        /* R2 #3: DeleteUrlCacheEntry preserves LastError even if backing file is already gone */
        {
            const WCHAR *gle_url = L"http://w907cache.test/gle_preserve.txt";
            WCHAR gfile[MAX_PATH] = {0};
            CHECK(pCreateCacheW(gle_url, 0, L"txt", gfile, 0), "CreateUrlCacheEntryW gle");
            HANDLE hfg = CreateFileW(gfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hfg != INVALID_HANDLE_VALUE) { DWORD wr; WriteFile(hfg, "x", 1, &wr, NULL); CloseHandle(hfg); }
            CHECK(pCommitCacheW(gle_url, gfile, zft, zft, 0x00000001u, NULL, 0, L"txt", NULL), "Commit gle");
            DeleteFileW(gfile); /* remove file externally so DeleteFileW inside cache_delete fails */
            SetLastError(0x1234u);
            CHECK(pDelW(gle_url), "DeleteUrlCacheEntryW missing backing file");
            CHECK(GetLastError() == 0x1234u, "DeleteUrlCacheEntryW polluted LastError=%#lx", GetLastError());
        }

        /* R2 #6: cache_encode_url_w with userinfo + IDN / IPv6 */
        {
            const WCHAR *ui_url = L"http://user:pass@m\x00FCnchen.example/p";
            const WCHAR *v6_url = L"http://user:pass@[::1]:8080/p";
            CHECK(pCommitCacheW(ui_url, NULL, zft, zft, 0x00000001u, NULL, 0, NULL, NULL), "Commit userinfo+IDN");
            CHECK(pInfoExW(ui_url, NULL, NULL, NULL, NULL, NULL, 0), "InfoEx userinfo+IDN");
            CHECK(pDelW(ui_url), "Delete userinfo+IDN");
            CHECK(pCommitCacheW(v6_url, NULL, zft, zft, 0x00000001u, NULL, 0, NULL, NULL), "Commit userinfo+IPv6");
            CHECK(pInfoExW(v6_url, NULL, NULL, NULL, NULL, NULL, 0), "InfoEx userinfo+IPv6");
            CHECK(pDelW(v6_url), "Delete userinfo+IPv6");
        }
    }

    /* R2 #2: set_per_conn_option flags before proxy server */
    {
        typedef void *(WINAPI *fn_openW)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
        typedef BOOL  (WINAPI *fn_soptW)(void *, DWORD, void *, DWORD);
        typedef BOOL  (WINAPI *fn_qoptW)(void *, DWORD, void *, DWORD *);
        typedef BOOL  (WINAPI *fn_close)(void *);
        fn_openW pOpenW = (fn_openW)GetProcAddress(hWininet, "InternetOpenW");
        fn_soptW pSOptW = (fn_soptW)GetProcAddress(hWininet, "InternetSetOptionW");
        fn_qoptW pQOptW = (fn_qoptW)GetProcAddress(hWininet, "InternetQueryOptionW");
        fn_close pClose = (fn_close)GetProcAddress(hWininet, "InternetCloseHandle");
        typedef struct {
            DWORD dwOption;
            union { DWORD dwValue; WCHAR *pszValue; FILETIME ftValue; } Value;
        } TT_PER_CONN_OPTW;
        typedef struct {
            DWORD dwSize;
            WCHAR *pszConnection;
            DWORD dwOptionCount;
            DWORD dwOptionError;
            TT_PER_CONN_OPTW *pOptions;
        } TT_PER_CONN_LISTW;
        void *hs = pOpenW(L"w907-proxy", 1, NULL, NULL, 0);
        if (hs) {
            TT_PER_CONN_OPTW opts[2];
            memset(opts, 0, sizeof(opts));
            opts[0].dwOption = 1; /* INTERNET_PER_CONN_FLAGS */
            opts[0].Value.dwValue = 3; /* PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY */
            opts[1].dwOption = 2; /* INTERNET_PER_CONN_PROXY_SERVER */
            opts[1].Value.pszValue = (WCHAR *)L"http://127.0.0.1:8888";
            TT_PER_CONN_LISTW list = { sizeof(list), NULL, 2, 0, opts };
            CHECK(pSOptW(hs, 75 /* INTERNET_OPTION_PER_CONNECTION_OPTION */, &list, sizeof(list)),
                  "SetPerConnOption flags before proxy");
            TT_PER_CONN_OPTW qopt;
            memset(&qopt, 0, sizeof(qopt));
            qopt.dwOption = 1;
            TT_PER_CONN_LISTW qlist = { sizeof(qlist), NULL, 1, 0, &qopt };
            DWORD qsz = sizeof(qlist);
            CHECK(pQOptW(hs, 75, &qlist, &qsz) && qopt.Value.dwValue == 3,
                  "QueryPerConnOption flags preserved=%lu expected 3", qopt.Value.dwValue);
            pClose(hs);
        }
    }

    /* R2 #4: WinINet HttpAddRequestHeadersA REPLACE-only on missing header
     * (Win11 26100 S137-RP-01: non-empty inserts + clears GLE=0; empty -> FALSE/12150) */
    {
        typedef void *(WINAPI *fn_openA)(const char *, DWORD, const char *, const char *, DWORD);
        typedef void *(WINAPI *fn_connA)(void *, const char *, WORD, const char *, const char *, DWORD, DWORD, DWORD_PTR);
        typedef void *(WINAPI *fn_reqA)(void *, const char *, const char *, const char *, const char *, const char **, DWORD, DWORD_PTR);
        typedef BOOL  (WINAPI *fn_addA)(void *, const char *, DWORD, DWORD);
        typedef BOOL  (WINAPI *fn_close)(void *);
        fn_openA pOpenA = (fn_openA)GetProcAddress(hWininet, "InternetOpenA");
        fn_connA pConnA = (fn_connA)GetProcAddress(hWininet, "InternetConnectA");
        fn_reqA pReqA = (fn_reqA)GetProcAddress(hWininet, "HttpOpenRequestA");
        fn_addA pAddA = (fn_addA)GetProcAddress(hWininet, "HttpAddRequestHeadersA");
        fn_close pClose = (fn_close)GetProcAddress(hWininet, "InternetCloseHandle");
        void *hs = pOpenA("w907-hdr", 1, NULL, NULL, 0);
        void *hc = hs ? pConnA(hs, "localhost", 80, NULL, NULL, 3, 0, 0) : NULL;
        void *hr = hc ? pReqA(hc, "GET", "/", NULL, NULL, NULL, 0, 0) : NULL;
        if (hr) {
            SetLastError(12345);
            CHECK(pAddA(hr, "X-Missing: val", (DWORD)-1, 0x80000000u /* REPLACE only */),
                  "WinINet HttpAddRequestHeadersA REPLACE non-empty missing inserts");
            CHECK(GetLastError() == 0,
                  "WinINet REPLACE non-empty missing GLE=%lu expected 0", GetLastError());
            SetLastError(0);
            CHECK(!pAddA(hr, "X-Missing-Empty:", (DWORD)-1, 0x80000000u /* REPLACE only */),
                  "WinINet HttpAddRequestHeadersA REPLACE empty missing fails");
            CHECK(GetLastError() == 12150 /* ERROR_HTTP_HEADER_NOT_FOUND */,
                  "WinINet REPLACE empty missing GLE=%lu expected 12150", GetLastError());
        }
        if (hr) pClose(hr);
        if (hc) pClose(hc);
        if (hs) pClose(hs);
    }

    /* R2 #5: Cookie overwrite across 3800-byte boundary leaves no duplicates */
    {
        const char *bu = "http://w907bnd.test/";
        static char long_val[4100];
        memset(long_val, 'Z', 4000);
        long_val[4000] = 0;
        static char cbuf[4500];
        DWORD clen = sizeof(cbuf);

        CHECK(pSetCookieExA(bu, "ck", "short1", 0, 0) == 1, "Set short cookie");
        CHECK(pSetCookieExA(bu, "ck", long_val, 0, 0) == 1, "Overwrite with long cookie");
        clen = sizeof(cbuf);
        CHECK(pGetCookieA(bu, NULL, cbuf, &clen) && strstr(cbuf, "short1") == NULL && strstr(cbuf, "ZZZZ") != NULL,
              "Long overwrite must not keep short duplicate");

        CHECK(pSetCookieExA(bu, "ck", "short2", 0, 0) == 1, "Overwrite back with short cookie");
        clen = sizeof(cbuf);
        CHECK(pGetCookieA(bu, NULL, cbuf, &clen) && strcmp(cbuf, "ck=short2") == 0,
              "Short overwrite must not keep long duplicate, got len=%lu", (unsigned long)strlen(cbuf));
    }

    /* R2 #7: Huge dw*Length rejected cleanly in InternetCreateUrlA */
    {
        TT_URL_COMPONENTSA uc;
        char out[64];
        DWORD len = sizeof(out);
        memset(&uc, 0, sizeof(uc));
        uc.dwStructSize = sizeof(uc);
        uc.lpszScheme = (char *)"http";
        uc.lpszHostName = (char *)"example.com";
        uc.lpszUserName = (char *)"u";
        uc.dwUserNameLength = 0x20000000u;
        SetLastError(0);
        CHECK(!pCreateA(&uc, 0, out, &len) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateUrl huge dwUserNameLength rejected GLE=%lu", GetLastError());
    }
}

/* ---- 3. WinHTTP conformance tests ---- */
static void test_winhttp(HMODULE hWinhttp)
{
    typedef void *(WINAPI *fn_open)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
    typedef void *(WINAPI *fn_connect)(void *, const WCHAR *, WORD, DWORD);
    typedef void *(WINAPI *fn_openreq)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
    typedef BOOL  (WINAPI *fn_close)(void *);
    typedef BOOL  (WINAPI *fn_timeouts)(void *, int, int, int, int);
    typedef BOOL  (WINAPI *fn_qopt)(void *, DWORD, void *, DWORD *);
    typedef BOOL  (WINAPI *fn_sopt)(void *, DWORD, void *, DWORD);
    typedef BOOL  (WINAPI *fn_addhdr)(void *, const WCHAR *, DWORD, DWORD);
    typedef BOOL  (WINAPI *fn_qhdr)(void *, DWORD, const WCHAR *, void *, DWORD *, DWORD *);

    fn_open pOpen = (fn_open)GetProcAddress(hWinhttp, "WinHttpOpen");
    fn_connect pConnect = (fn_connect)GetProcAddress(hWinhttp, "WinHttpConnect");
    fn_openreq pOpenReq = (fn_openreq)GetProcAddress(hWinhttp, "WinHttpOpenRequest");
    fn_close pClose = (fn_close)GetProcAddress(hWinhttp, "WinHttpCloseHandle");
    fn_timeouts pSetTimeouts = (fn_timeouts)GetProcAddress(hWinhttp, "WinHttpSetTimeouts");
    fn_qopt pQOpt = (fn_qopt)GetProcAddress(hWinhttp, "WinHttpQueryOption");
    fn_sopt pSOpt = (fn_sopt)GetProcAddress(hWinhttp, "WinHttpSetOption");
    fn_addhdr pAddHdr = (fn_addhdr)GetProcAddress(hWinhttp, "WinHttpAddRequestHeaders");
    fn_qhdr pQHdr = (fn_qhdr)GetProcAddress(hWinhttp, "WinHttpQueryHeaders");

    void *ses = pOpen(L"w907", 1 /* NO_PROXY */, NULL, NULL, 0);
    CHECK(ses != NULL, "WinHttpOpen");
    if (!ses) return;

    /* Timeouts + inheritance + K_CONNECT rejection */
    CHECK(!pSetTimeouts(ses, -2, 0, 0, 0), "SetTimeouts <-1 rejected");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetTimeouts <-1 GLE=%lu", GetLastError());
    CHECK(pSetTimeouts(ses, 1111, 2222, 3333, 4444), "SetTimeouts session");

    void *con = pConnect(ses, L"localhost", 80, 0);
    CHECK(con != NULL, "WinHttpConnect");
    SetLastError(0);
    CHECK(!pSetTimeouts(con, 5, 5, 5, 5), "SetTimeouts on K_CONNECT rejected");
    CHECK(GetLastError() == 12018 /* ERROR_WINHTTP_INCORRECT_HANDLE_TYPE */, "SetTimeouts K_CONNECT GLE=%lu", GetLastError());

    DWORD v = 0, sz = sizeof(v);
    CHECK(pQOpt(con, 2 /* RESOLVE_TIMEOUT */, &v, &sz) && v == 1111, "K_CONNECT queries session resolve_ms=%lu", v);
    CHECK(GetLastError() == 0, "WinHttpQueryOption success GLE=%lu", GetLastError());

    void *req = pOpenReq(con, L"GET", L"/test", NULL, NULL, NULL, 0);
    CHECK(req != NULL, "WinHttpOpenRequest");
    sz = sizeof(v);
    CHECK(pQOpt(req, 5 /* SEND_TIMEOUT */, &v, &sz) && v == 3333, "K_REQUEST inherits send_ms=%lu", v);
    sz = sizeof(v);
    CHECK(pQOpt(req, 6 /* RECEIVE_TIMEOUT */, &v, &sz) && v == 4444, "K_REQUEST inherits recv_ms=%lu", v);

    /* WORKER_THREAD_COUNT (80; 101 is USE_GLOBAL_SERVER_CREDENTIALS) */
    sz = sizeof(v);
    CHECK(pQOpt(NULL, 80, &v, &sz) && v == 0, "WORKER_THREAD_COUNT(80) query");

    /* SECURITY_FLAGS initial 0 + invalid mask */
    v = 0xDEADBEEF; sz = sizeof(v);
    CHECK(pQOpt(req, 31 /* SECURITY_FLAGS */, &v, &sz) && v == 0, "SECURITY_FLAGS initial=%#lx", v);
    v = 0x1;
    CHECK(!pSOpt(req, 31, &v, sizeof(v)) && GetLastError() == ERROR_INVALID_PARAMETER, "SECURITY_FLAGS invalid bit");
    v = 0x3300;
    CHECK(pSOpt(req, 31, &v, sizeof(v)) && GetLastError() == 0, "SECURITY_FLAGS 0x3300 set");

    /* Write-only & session-only options */
    sz = sizeof(v);
    CHECK(!pQOpt(req, 63 /* DISABLE_FEATURE */, &v, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "DISABLE_FEATURE write-only");
    sz = sizeof(v);
    CHECK(!pQOpt(req, 79 /* ENABLE_FEATURE */, &v, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "ENABLE_FEATURE write-only");
    sz = sizeof(v);
    CHECK(!pQOpt(req, 118 /* DECOMPRESSION */, &v, &sz) && GetLastError() == ERROR_INVALID_PARAMETER, "DECOMPRESSION write-only");
    v = 0x80;
    CHECK(!pSOpt(req, 84 /* SECURE_PROTOCOLS */, &v, sizeof(v)) && GetLastError() == 12018, "SECURE_PROTOCOLS session-only");
    v = 0;
    CHECK(!pSOpt(req, 88 /* REDIRECT_POLICY */, &v, 2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "REDIRECT_POLICY short len");

    /* R2 #1 & #8: ENABLE_FEATURE(1) and unreadable non-NULL buf for DWORD options */
    {
        void *bad = (void *)(uintptr_t)0x1;
        v = 1; /* WINHTTP_DISABLE_COOKIES */
        CHECK(pSOpt(req, 63, &v, sizeof(v)), "DISABLE_FEATURE cookies");
        v = 1; /* WINHTTP_ENABLE_SSL_REVOCATION */
        CHECK(pSOpt(req, 79, &v, sizeof(v)), "ENABLE_FEATURE ssl revocation");
        v = 2;
        CHECK(!pSOpt(req, 79, &v, sizeof(v)) && GetLastError() == ERROR_INVALID_PARAMETER, "ENABLE_FEATURE invalid value");

        static const DWORD dw_opts[] = { 2, 31, 63, 79, 88, 118 };
        for (size_t i = 0; i < sizeof(dw_opts) / sizeof(dw_opts[0]); i++) {
            SetLastError(0);
            CHECK(!pSOpt(req, dw_opts[i], bad, sizeof(DWORD)) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WinHttpSetOption(%lu, unreadable) GLE=%lu", dw_opts[i], GetLastError());
        }
        /* Verify unreadable opt 2 did NOT overwrite resolve_ms with 0 */
        sz = sizeof(v);
        CHECK(pQOpt(req, 2, &v, &sz) && v == 1111, "resolve_ms unchanged after unreadable SetOption=%lu", v);
    }

    /* Header splitting on \r, bad header name, REPLACE without ADD, index preservation */
    CHECK(pAddHdr(req, L"Test5: Value5\rTest6: Value6", (DWORD)-1, 0x20000000u /* ADD */), "AddRequestHeaders \\r split");
    CHECK(!pAddHdr(req, L"Bad Name: Value", (DWORD)-1, 0x20000000u), "AddRequestHeaders space in name rejected");
    CHECK(!pAddHdr(req, L"Missing: Val", (DWORD)-1, 0x80000000u /* REPLACE only */), "AddRequestHeaders REPLACE missing");
    CHECK(GetLastError() == 12150 /* HEADER_NOT_FOUND */, "REPLACE missing GLE=%lu", GetLastError());

    WCHAR hbuf[512];
    DWORD hlen = sizeof(hbuf), idx = 0;
    CHECK(pQHdr(req, 0xFFFFu | 0x80000000u /* CUSTOM | REQUEST_HEADERS */, L"Test5", hbuf, &hlen, &idx) &&
          wcscmp(hbuf, L"Value5") == 0 && idx == 1, "QueryHeaders Test5");
    hlen = sizeof(hbuf); idx = 0;
    CHECK(pQHdr(req, 0xFFFFu | 0x80000000u, L"Test6", hbuf, &hlen, &idx) &&
          wcscmp(hbuf, L"Value6") == 0 && idx == 1, "QueryHeaders Test6");
    hlen = sizeof(hbuf); idx = 0;
    CHECK(pQHdr(req, 22 /* RAW_HEADERS_CRLF */ | 0x80000000u, NULL, hbuf, &hlen, &idx) && idx == 0,
          "RAW_HEADERS_CRLF preserves index=0, got %lu", idx);

    pClose(req);
    pClose(con);
    pClose(ses);
}

/* ---- 4. URLMon conformance tests ---- */
static void check_uri_str(void *uri, DWORD prop, const WCHAR *expected, const char *label)
{
    IUri_v *vt = *(IUri_v **)uri;
    WCHAR *b = NULL;
    HRESULT hr = vt->GetPropertyBSTR(uri, prop, &b, 0);
    if (!expected) {
        CHECK(hr == S_FALSE, "%s: expected S_FALSE, got %#lx", label, hr);
    } else {
        CHECK(hr == S_OK && b && wcscmp(b, expected) == 0, "%s: hr=%#lx got '%ls' expected '%ls'",
              label, hr, b ? b : L"(null)", expected);
    }
    if (b) pSysFreeString(b);
}

static void test_urlmon(HMODULE hUrlmon)
{
    typedef HRESULT (WINAPI *fn_map_ua)(const void *, WCHAR **);
    typedef HRESULT (WINAPI *fn_create_fmt)(UINT, TT_FORMATETC *, void **);
    typedef HRESULT (WINAPI *fn_create_uri)(const WCHAR *, DWORD, DWORD_PTR, void **);
    typedef HRESULT (WINAPI *fn_create_builder)(void *, DWORD, DWORD_PTR, void **);
    typedef HRESULT (WINAPI *fn_combine_iuri)(void *, void *, DWORD, void **, DWORD_PTR);
    typedef HRESULT (WINAPI *fn_parse_url)(const WCHAR *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, DWORD);
    typedef HRESULT (WINAPI *fn_get_securl)(const WCHAR *, WCHAR **, DWORD, DWORD);
    typedef HRESULT (WINAPI *fn_create_secmgr)(void *, void **, DWORD);

    fn_map_ua pMapUA = (fn_map_ua)GetProcAddress(hUrlmon, "MapBrowserEmulationModeToUserAgent");
    fn_map_ua pMapUAOrd = (fn_map_ua)GetProcAddress(hUrlmon, (LPCSTR)(uintptr_t)445);
    fn_create_fmt pCreateFmt = (fn_create_fmt)GetProcAddress(hUrlmon, "CreateFormatEnumerator");
    fn_create_uri pCreateUri = (fn_create_uri)GetProcAddress(hUrlmon, "CreateUri");
    fn_create_builder pCreateBuilder = (fn_create_builder)GetProcAddress(hUrlmon, "CreateIUriBuilder");
    fn_combine_iuri pCombineIUri = (fn_combine_iuri)GetProcAddress(hUrlmon, "CoInternetCombineIUri");
    fn_parse_url pParseUrl = (fn_parse_url)GetProcAddress(hUrlmon, "CoInternetParseUrl");
    fn_get_securl pGetSecUrl = (fn_get_securl)GetProcAddress(hUrlmon, "CoInternetGetSecurityUrl");
    fn_create_secmgr pCreateSecMgr = (fn_create_secmgr)GetProcAddress(hUrlmon, "CoInternetCreateSecurityManager");

    /* MapBrowserEmulationModeToUserAgent + ordinal 445 */
    CHECK(pMapUA != NULL && pMapUA == pMapUAOrd, "MapBrowserEmulationModeToUserAgent export & ord 445");
    if (pMapUA) {
        DWORD emu = 11;
        WCHAR *ua = NULL;
        CHECK(pMapUA(&emu, &ua) == S_OK && ua != NULL && wcsstr(ua, L"Trident") != NULL, "MapBrowserEmulationModeToUserAgent(11)");
        if (ua) pCoTaskMemFree(ua);
    }

    /* CreateFormatEnumerator */
    {
        void *en = NULL;
        TT_FORMATETC f = { 1, (void *)(uintptr_t)0xdeadbeef, 1, -1, 1 };
        CHECK(pCreateFmt(0, &f, &en) == E_FAIL, "CreateFormatEnumerator(0) == E_FAIL");
        CHECK(pCreateFmt(1, &f, &en) == S_OK && en != NULL, "CreateFormatEnumerator(1)");
        if (en) {
            IEnumFORMATETC_v *vt = *(IEnumFORMATETC_v **)en;
            TT_FORMATETC out[2];
            memset(out, 0, sizeof(out));
            CHECK(vt->Next(en, 2, out, NULL) == S_FALSE && out[0].ptd == f.ptd,
                  "EnumFORMATETC Next(2, NULL) + shallow ptd");
            CHECK(vt->Clone(en, NULL) == E_INVALIDARG, "EnumFORMATETC Clone(NULL) == E_INVALIDARG");
            vt->base.Release(en);
        }
    }

    /* IUri properties & validation */
    {
        void *u = NULL;
        DWORD dw = 0;

        CHECK(pCreateUri(L"http://127.001/", 0, 0, &u) == S_OK && u != NULL, "CreateUri 127.001");
        if (u) {
            IUri_v *vt = *(IUri_v **)u;
            CHECK(vt->GetHostType(u, &dw) == S_OK && dw == 2 /* Uri_HOST_IPV4 */, "127.001 HostType=%lu", dw);
            check_uri_str(u, 3 /* DOMAIN */, NULL, "127.001 no domain");
            /* GetPropertyBSTR(ZONE) == S_FALSE + empty BSTR; NULL out-ptrs == E_INVALIDARG */
            WCHAR *zb = NULL;
            CHECK(vt->GetPropertyBSTR(u, 18 /* ZONE */, &zb, 0) == S_FALSE && zb != NULL && pSysStringLen(zb) == 0,
                  "GetPropertyBSTR(ZONE)");
            if (zb) pSysFreeString(zb);
            CHECK(vt->GetPropertyDWORD(u, 15, NULL, 0) == E_INVALIDARG, "GetPropertyDWORD NULL");
            CHECK(vt->GetPropertyLength(u, 0, NULL, 0) == E_INVALIDARG, "GetPropertyLength NULL");
            CHECK(vt->GetProperties(u, NULL) == E_INVALIDARG, "GetProperties NULL");
            CHECK(vt->HasProperty(u, 0, NULL) == E_INVALIDARG, "HasProperty NULL");
            vt->base.Release(u);
        }

        CHECK(pCreateUri(L"zip://GOOGLE.com/", 0, 0, &u) == S_OK, "zip://GOOGLE.com/");
        if (u) {
            check_uri_str(u, 6 /* HOST */, L"GOOGLE.com", "zip preserves host case");
            (*(IUri_v **)u)->base.Release(u);
        }
        CHECK(pCreateUri(L"zip://%xy:word@winehq.org/", 0, 0, &u) == S_OK, "zip userinfo");
        if (u) {
            check_uri_str(u, 2 /* DISPLAY_URI */, L"zip://%xy:word@winehq.org/", "zip DISPLAY_URI keeps userinfo");
            (*(IUri_v **)u)->base.Release(u);
        }
        CHECK(pCreateUri(L"zip://google.com:65536:25", 0, 0, &u) == S_OK, "zip multi-colon host");
        if (u) {
            BOOL hp = TRUE;
            CHECK((*(IUri_v **)u)->HasProperty(u, 16 /* PORT */, &hp) == S_OK && !hp, "zip multi-colon no PORT");
            (*(IUri_v **)u)->base.Release(u);
        }
        CHECK(pCreateUri(L"ftp://\" \"weird@ftp.google.com/", 0, 0, &u) == S_OK, "ftp forbidden userinfo");
        if (u) {
            check_uri_str(u, 0 /* ABSOLUTE_URI */, L"ftp://%22%20%22weird@ftp.google.com/", "ftp encoded userinfo");
            (*(IUri_v **)u)->base.Release(u);
        }
        CHECK(pCreateUri(L"http://.com", 0, 0, &u) == S_OK, "http://.com");
        if (u) {
            check_uri_str(u, 3 /* DOMAIN */, L".com", "http://.com domain");
            (*(IUri_v **)u)->base.Release(u);
        }
        CHECK(pCreateUri(L"http://google.com:00035", 0x00000010u /* NO_CANONICALIZE */, 0, &u) == S_OK, "NO_CANONICALIZE no path");
        if (u) {
            check_uri_str(u, 8 /* PATH */, NULL, "NO_CANONICALIZE empty path is S_FALSE");
            (*(IUri_v **)u)->base.Release(u);
        }
        CHECK(pCreateUri(L"http://[xyz:12345.com/test", 0, 0, &u) == S_OK, "unclosed [ host succeeds");
        if (u) (*(IUri_v **)u)->base.Release(u);

        CHECK(pCreateUri(L"http://www.winehq.org/?query=%xx", 0x00000080u /* NO_DECODE_EXTRA_INFO */, 0, &u) == S_OK,
              "NO_DECODE_EXTRA_INFO allows %xx");
        if (u) (*(IUri_v **)u)->base.Release(u);
        CHECK(pCreateUri(L"http://www.winehq.org/?query=%xx", 0, 0, &u) == E_INVALIDARG, "default rejects %xx in query");
        CHECK(pCreateUri(L"http://[1:2:3:4]", 0, 0, &u) == E_INVALIDARG, "short IPv6 rejected");
        CHECK(pCreateUri(L"http://[1:2:3:4:5:6:7:8:9]", 0, 0, &u) == E_INVALIDARG, "long IPv6 rejected");
        CHECK(pCreateUri(L"http://[::192.0]", 0, 0, &u) == E_INVALIDARG, "partial IPv4-in-IPv6 rejected");
        CHECK(pCreateUri(L"file://c:\\test<test", 0x00000020u /* FILE_USE_DOS_PATH */, 0, &u) == E_INVALIDARG, "DOS < rejected");
        CHECK(pCreateUri(L"res://c:\\te<st\\test/test", 0, 0, &u) == E_INVALIDARG, "res < rejected");
        CHECK(pCreateUri(L"res://c:\\test/te%xxst", 0, 0, &u) == E_INVALIDARG, "res %xx rejected");

        /* IUriBuilder::RemoveProperties */
        void *b = NULL;
        CHECK(pCreateBuilder(NULL, 0, 0, &b) == S_OK && b != NULL, "CreateIUriBuilder");
        if (b) {
            IUriBuilder_v *bvt = *(IUriBuilder_v **)b;
            CHECK(bvt->RemoveProperties(b, 1u << 2 /* DISPLAY_URI */) == E_INVALIDARG, "RemoveProperties DISPLAY_URI invalid");
            CHECK(bvt->RemoveProperties(b, 1u << 10 /* QUERY */) == S_OK, "RemoveProperties QUERY ok");
            bvt->base.Release(b);
        }

        /* CoInternetCombineIUri URL_FILE_USE_PATHURL preserves UNC host */
        void *ub = NULL, *ur = NULL, *uc = NULL;
        CHECK(pCreateUri(L"file://test.com/test/test", 0, 0, &ub) == S_OK, "base UNC");
        CHECK(pCreateUri(L"/testing.mp3", 0x00000001u /* ALLOW_RELATIVE */, 0, &ur) == S_OK, "rel path");
        if (ub && ur) {
            CHECK(pCombineIUri(ub, ur, 0x00010000u /* URL_FILE_USE_PATHURL */, &uc, 0) == S_OK && uc != NULL,
                  "CombineIUri URL_FILE_USE_PATHURL");
            if (uc) {
                check_uri_str(uc, 6 /* HOST */, L"test.com", "CombineIUri UNC host preserved");
                check_uri_str(uc, 0 /* ABSOLUTE_URI */, L"file://\\\\test.com\\testing.mp3", "CombineIUri UNC abs");
                (*(IUri_v **)uc)->base.Release(uc);
            }
            (*(IUri_v **)ub)->base.Release(ub);
            (*(IUri_v **)ur)->base.Release(ur);
        }
    }

    /* CoInternetParseUrl + CoInternetGetSecurityUrl + res:// SecurityManager */
    {
        WCHAR buf[256];
        DWORD sz = 0;
        CHECK(pParseUrl(L"http://www.winehq.org", 4 /* PARSE_ROOTDOCUMENT */, 0, buf, 256, &sz, 0) == S_OK &&
              wcscmp(buf, L"http://www.winehq.org") == 0, "PARSE_ROOTDOCUMENT no trailing slash");
        CHECK(pParseUrl(L"res://mshtml.dll/blank.htm", 4, 0, buf, 256, &sz, 0) == E_FAIL, "PARSE_ROOTDOCUMENT res E_FAIL");
        CHECK(pParseUrl(L"index.htm", 13 /* PARSE_SCHEMA */, 0, buf, 256, &sz, 0) == S_OK && sz == 0, "PARSE_SCHEMA relative empty");
        CHECK(pParseUrl(L"index.htm", 9 /* PARSE_PATH_FROM_URL */, 0, buf, 256, &sz, 0) == E_INVALIDARG, "PARSE_PATH_FROM_URL relative");
        CHECK(pParseUrl(L"file://c:\\Index.htm", 15 /* PARSE_DOMAIN */, 0, buf, 256, &sz, 0) == S_OK && sz == 0, "PARSE_DOMAIN file empty");
        CHECK(pParseUrl(L"http://www.winehq.org", 3 /* PARSE_SECURITY_URL */, 0, buf, 256, &sz, 0) == E_FAIL, "PARSE_SECURITY_URL http E_FAIL");
        CHECK(pParseUrl(L"about:blank", 3, 0, buf, 256, &sz, 0) == S_OK, "PARSE_SECURITY_URL about S_OK");

        WCHAR *sec = NULL;
        CHECK(pGetSecUrl(L"index.htm", &sec, 1 /* PSU_DEFAULT */, 0) == S_OK && sec && wcscmp(sec, L"index.htm") == 0,
              "CoInternetGetSecurityUrl relative");
        if (sec) { pCoTaskMemFree(sec); sec = NULL; }
        CHECK(pGetSecUrl(L"http://www.zone3.winetest/site/about", &sec, 1, 0) == S_OK && sec &&
              wcscmp(sec, L"http:www.zone3.winetest") == 0, "CoInternetGetSecurityUrl PSU_DEFAULT");
        if (sec) { pCoTaskMemFree(sec); sec = NULL; }
        CHECK(pGetSecUrl(L"http://www.zone3.winetest/site/about", &sec, 2 /* PSU_SECURITY_URL_ONLY */, 0) == S_OK && sec &&
              wcscmp(sec, L"http://www.zone3.winetest/site/about") == 0, "CoInternetGetSecurityUrl PSU_SECURITY_URL_ONLY");
        if (sec) { pCoTaskMemFree(sec); sec = NULL; }

        void *sm = NULL;
        CHECK(pCreateSecMgr(NULL, &sm, 0) == S_OK && sm != NULL, "CoInternetCreateSecurityManager");
        if (sm) {
            IInternetSecurityManager_v *svt = *(IInternetSecurityManager_v **)sm;
            DWORD zone = 99;
            BYTE sid[64];
            DWORD sidlen = sizeof(sid);
            CHECK(svt->MapUrlToZone(sm, L"res://mshtml.dll/blank.htm", &zone, 0) == S_OK && zone == 0, "res:// zone=0");
            CHECK(svt->GetSecurityId(sm, L"res://mshtml.dll/blank.htm", sid, &sidlen, 0) == S_OK &&
                  sidlen == 9 && memcmp(sid, "file:\0\0\0\0", 9) == 0, "res:// 9-byte file: secid");
            svt->base.Release(sm);
        }
    }
}

int main(void)
{
    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    HMODULE hOleAut = LoadLibraryA("oleaut32.dll");
    HMODULE hUrlmon = LoadLibraryA("urlmon.dll");
    HMODULE hWininet = LoadLibraryA("wininet.dll");
    HMODULE hWinhttp = LoadLibraryA("winhttp.dll");

    CHECK(hOle32 && hOleAut && hUrlmon && hWininet && hWinhttp, "LoadLibrary core web DLLs");
    if (!hOle32 || !hOleAut || !hUrlmon || !hWininet || !hWinhttp) return 1;

    pCoTaskMemFree = (void (WINAPI *)(void *))GetProcAddress(hOle32, "CoTaskMemFree");
    pSysFreeString = (void (WINAPI *)(WCHAR *))GetProcAddress(hOleAut, "SysFreeString");
    pSysStringLen  = (UINT (WINAPI *)(WCHAR *))GetProcAddress(hOleAut, "SysStringLen");

    test_matrix_ok_to_exc(hUrlmon, hWininet);
    test_wininet(hWininet);
    test_winhttp(hWinhttp);
    test_urlmon(hUrlmon);

    if (g_fail) {
        fprintf(stderr, "WAVE_907 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_907 OK\n");
    return 0;
}
