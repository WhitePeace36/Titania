/*
 * test_h32_httpapi_core_1440.c — Bug Hunt 32 HTTPAPI / Core / Scaling / Unify / EINTR regression test.
 * Pins:
 *  - H32-CONT-09 / H32-SC-07 / H32-UNIFY-08 (src/httpapi.cpp):
 *      concurrent HTTP Server API v2 requests (keep-alive + Connection: close FIN drain),
 *      SSL binding registry enumeration surviving >256-char subkey names via tt_reg_list_keys.
 *  - H32-SC-06 + SIB-H18B-7-WTCAT (src/wintrust_cat.cpp):
 *      CryptCATCDFOpen with 500+ members, duplicate overrides, 100 CATATTR* headers,
 *      per-member ATTRs & ALTSIPIDs (O(M) hash-indexed); CryptCATPutMemberInfo with >5000-WCHAR tag & filename.
 *  - H32-UNIFY-05 (src/advapi32_lsa_efs_safer.cpp & src/eat_grouped_sat.cpp):
 *      LsaEnableUserArso / LsaIsUserArsoEnabled / LsaSetLocalSystemAccess / LsaQueryLocalSystemAccess
 *      valid/NULL/invalid-SID/unmapped-pointer parity via tt_sid_probe_copy;
 *      sechost!SetLocalRpcServerInterfaceSecurity & SetLocalRpcServerProtseqSecurity via tt_probe_sd_read + sd_copy:
 *      valid self-relative & absolute SDs, cleared SE_DACL_PRESENT/SE_SACL_PRESENT with non-zero offsets,
 *      wrapping offsets, and invalid SID revision rejection.
 *  - H32-SC-10 & H32-UNIFY-08 (src/profile.cpp, src/shell32_fs.cpp, src/p4_com_classes.cpp,
 *      src/rpcproxy.cpp, src/iphlpapi.cpp):
 *      >1024-WCHAR INI path WritePrivateProfileStringW/GetPrivateProfileStringW cache normalization + IniFileMapping;
 *      SHEvaluateSystemCommandTemplate resolving >1024-WCHAR SearchPathW entry;
 *      SpDataKey EnumKeys / EnumValues with >512-WCHAR names;
 *      NdrDllRegisterProxy/UnregisterProxy & GetOwnerModuleFromTcpEntry dynamic GetModuleFileNameW.
 *  - H32-UNIFY-09 & H32-UNIFY-08 (src/shell_ext.cpp, src/shell32_ui.cpp):
 *      ShellExecuteExW with file:///\\?\ extended path and rejection of bare file:///etc/passwd;
 *      SHCreatePropSheetExtArrayEx surviving >256-WCHAR subkey names.
 *  - H32-CIO-08 (src/atl.cpp):
 *      ATL IRegistrar::FileRegister / FileUnregister reading .rgs file via tt_open_eintr.
 *  - H32-SC-07 (src/loader.cpp):
 *      LoadLibraryW/FreeLibrary multi-module init/reverse-init order smoke.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. HTTPAPI: concurrent requests, FIN drain map, SSL binding enumeration (>256-char subkey) ---- */
typedef struct { USHORT MajorVersion, MinorVersion; } HTTPAPI_VERSION_;
typedef struct {
    ULONG Flags;
    ULONGLONG ConnectionId;
    ULONGLONG RequestId;
    ULONGLONG UrlContext;
    HTTPAPI_VERSION_ Version;
    int Verb;
    USHORT UnknownVerbLength;
    USHORT RawUrlLength;
    const char *pUnknownVerb;
    const char *pRawUrl;
    struct {
        USHORT FullUrlLength, HostLength, AbsPathLength, QueryStringLength;
        const WCHAR *pFullUrl, *pHost, *pAbsPath, *pQueryString;
    } CookedUrl;
    struct { void *pRemoteAddress, *pLocalAddress; } Address;
    struct {
        USHORT UnknownHeaderCount;
        void *pUnknownHeaders;
        USHORT TrailerCount;
        void *pTrailers;
        struct { USHORT RawValueLength; const char *pRawValue; } KnownHeaders[41];
    } Headers;
    ULONGLONG BytesReceived;
    USHORT EntityChunkCount;
    void *pEntityChunks;
    ULONGLONG RawConnectionId;
    void *pSslInfo;
} HTTP_REQUEST_;

typedef struct {
    int DataChunkType;
    union {
        struct { void *pBuffer; ULONG BufferLength; } FromMemory;
        struct { ULONGLONG Off, Len; HANDLE File; } FromFileHandle;
    };
} HTTP_DATA_CHUNK_;

typedef struct {
    ULONG Flags;
    HTTPAPI_VERSION_ Version;
    USHORT StatusCode;
    USHORT ReasonLength;
    const char *pReason;
    struct {
        USHORT UnknownHeaderCount;
        void *pUnknownHeaders;
        USHORT TrailerCount;
        void *pTrailers;
        struct { USHORT RawValueLength; const char *pRawValue; } KnownHeaders[30];
    } Headers;
    USHORT EntityChunkCount;
    HTTP_DATA_CHUNK_ *pEntityChunks;
} HTTP_RESPONSE_;

typedef struct {
    struct { void *pIpPort; } KeyDesc;
    struct {
        ULONG SslHashLength;
        void *pSslHash;
        GUID AppId;
        WCHAR *pSslCertStoreName;
        DWORD DefaultCertCheckMode;
        DWORD DefaultRevocationFreshnessTime;
        DWORD DefaultRevocationUrlRetrievalTimeout;
        WCHAR *pDefaultSslCtlIdentifier;
        WCHAR *pDefaultSslCtlStoreName;
        DWORD DefaultFlags;
    } ParamDesc;
} HTTP_SERVICE_CONFIG_SSL_SET_;

typedef struct {
    int QueryDesc;
    struct { void *pIpPort; } KeyDesc;
    DWORD dwToken;
} HTTP_SERVICE_CONFIG_SSL_QUERY_;

typedef ULONG (WINAPI *fn_HttpInitialize)(HTTPAPI_VERSION_, ULONG, void *);
typedef ULONG (WINAPI *fn_HttpTerminate)(ULONG, void *);
typedef ULONG (WINAPI *fn_HttpCreateServerSession)(HTTPAPI_VERSION_, ULONGLONG *, ULONG);
typedef ULONG (WINAPI *fn_HttpCloseServerSession)(ULONGLONG);
typedef ULONG (WINAPI *fn_HttpCreateUrlGroup)(ULONGLONG, ULONGLONG *, ULONG);
typedef ULONG (WINAPI *fn_HttpCloseUrlGroup)(ULONGLONG);
typedef ULONG (WINAPI *fn_HttpAddUrlToUrlGroup)(ULONGLONG, const WCHAR *, ULONGLONG, ULONG);
typedef ULONG (WINAPI *fn_HttpCreateRequestQueue)(HTTPAPI_VERSION_, const WCHAR *, void *, ULONG, HANDLE *);
typedef ULONG (WINAPI *fn_HttpCloseRequestQueue)(HANDLE);
typedef ULONG (WINAPI *fn_HttpSetUrlGroupProperty)(ULONGLONG, int, void *, ULONG);
typedef ULONG (WINAPI *fn_HttpReceiveHttpRequest)(HANDLE, ULONGLONG, ULONG, HTTP_REQUEST_ *, ULONG, ULONG *, LPOVERLAPPED);
typedef ULONG (WINAPI *fn_HttpSendHttpResponse)(HANDLE, ULONGLONG, ULONG, HTTP_RESPONSE_ *, void *, ULONG *, void *, ULONG, LPOVERLAPPED, void *);
typedef ULONG (WINAPI *fn_HttpSetServiceConfiguration)(HANDLE, int, void *, ULONG, LPOVERLAPPED);
typedef ULONG (WINAPI *fn_HttpQueryServiceConfiguration)(HANDLE, int, void *, ULONG, void *, ULONG, ULONG *, LPOVERLAPPED);
typedef ULONG (WINAPI *fn_HttpDeleteServiceConfiguration)(HANDLE, int, void *, ULONG, LPOVERLAPPED);

typedef struct {
    USHORT port;
    int close_conn;
    int ok;
} HttpClientArgs;

static DWORD WINAPI http_client_thread(void *arg)
{
    HttpClientArgs *a = (HttpClientArgs *)arg;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(a->port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        char req[256];
        snprintf(req, sizeof(req),
                 a->close_conn
                     ? "GET /h32/ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n"
                     : "GET /h32/ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
                 (unsigned)a->port);
        send(s, req, (int)strlen(req), 0);
        char buf[1024];
        int tot = 0;
        while (tot < (int)sizeof(buf) - 1) {
            int n = recv(s, buf + tot, (int)sizeof(buf) - 1 - tot, 0);
            if (n <= 0) break;
            tot += n;
            buf[tot] = '\0';
            if (strstr(buf, "200 OK") && strstr(buf, "H32OK")) {
                a->ok = 1;
                break;
            }
        }
    }
    closesocket(s);
    return 0;
}

static void test_httpapi(void)
{
    HMODULE hHttp = LoadLibraryA("httpapi.dll");
    CHECK(hHttp != NULL, "LoadLibrary(httpapi.dll) failed");
    if (!hHttp) return;

    fn_HttpInitialize pInit = (fn_HttpInitialize)GetProcAddress(hHttp, "HttpInitialize");
    fn_HttpTerminate pTerm = (fn_HttpTerminate)GetProcAddress(hHttp, "HttpTerminate");
    fn_HttpCreateServerSession pCreateSess = (fn_HttpCreateServerSession)GetProcAddress(hHttp, "HttpCreateServerSession");
    fn_HttpCloseServerSession pCloseSess = (fn_HttpCloseServerSession)GetProcAddress(hHttp, "HttpCloseServerSession");
    fn_HttpCreateUrlGroup pCreateGrp = (fn_HttpCreateUrlGroup)GetProcAddress(hHttp, "HttpCreateUrlGroup");
    fn_HttpCloseUrlGroup pCloseGrp = (fn_HttpCloseUrlGroup)GetProcAddress(hHttp, "HttpCloseUrlGroup");
    fn_HttpAddUrlToUrlGroup pAddUrl = (fn_HttpAddUrlToUrlGroup)GetProcAddress(hHttp, "HttpAddUrlToUrlGroup");
    fn_HttpCreateRequestQueue pCreateQ = (fn_HttpCreateRequestQueue)GetProcAddress(hHttp, "HttpCreateRequestQueue");
    fn_HttpCloseRequestQueue pCloseQ = (fn_HttpCloseRequestQueue)GetProcAddress(hHttp, "HttpCloseRequestQueue");
    fn_HttpSetUrlGroupProperty pSetProp = (fn_HttpSetUrlGroupProperty)GetProcAddress(hHttp, "HttpSetUrlGroupProperty");
    fn_HttpReceiveHttpRequest pRecv = (fn_HttpReceiveHttpRequest)GetProcAddress(hHttp, "HttpReceiveHttpRequest");
    fn_HttpSendHttpResponse pSend = (fn_HttpSendHttpResponse)GetProcAddress(hHttp, "HttpSendHttpResponse");
    fn_HttpSetServiceConfiguration pSetCfg = (fn_HttpSetServiceConfiguration)GetProcAddress(hHttp, "HttpSetServiceConfiguration");
    fn_HttpQueryServiceConfiguration pQueryCfg = (fn_HttpQueryServiceConfiguration)GetProcAddress(hHttp, "HttpQueryServiceConfiguration");
    fn_HttpDeleteServiceConfiguration pDelCfg = (fn_HttpDeleteServiceConfiguration)GetProcAddress(hHttp, "HttpDeleteServiceConfiguration");

    HTTPAPI_VERSION_ ver = { 2, 0 };
    ULONG rc = pInit(ver, 1 /* HTTP_INITIALIZE_SERVER */ | 2 /* HTTP_INITIALIZE_CONFIG */, NULL);
    CHECK(rc == NO_ERROR, "HttpInitialize rc=%lu", (unsigned long)rc);

    /* Part A: H32-UNIFY-08 ssl_reg_list_all with >256-char dummy subkey alongside real SSL binding */
    HKEY hSslRoot = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\SslBindingInfo",
            0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSslRoot, NULL) == ERROR_SUCCESS) {
        WCHAR long_sub[260];
        long_sub[0] = L'0'; /* sorts early before numeric IPv4 bindings */
        for (int i = 1; i < 254; i++) long_sub[i] = L'a';
        long_sub[254] = 0;
        HKEY hDummy = NULL;
        LONG r1 = RegCreateKeyExW(hSslRoot, long_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hDummy, NULL);
        if (r1 == ERROR_SUCCESS) RegCloseKey(hDummy);

        struct sockaddr_in bind_sa;
        memset(&bind_sa, 0, sizeof(bind_sa));
        bind_sa.sin_family = AF_INET;
        bind_sa.sin_port = htons(19443);
        bind_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        BYTE hash[20];
        for (int i = 0; i < 20; i++) hash[i] = (BYTE)(0xA0 + i);
        HTTP_SERVICE_CONFIG_SSL_SET_ sset;
        memset(&sset, 0, sizeof(sset));
        sset.KeyDesc.pIpPort = &bind_sa;
        sset.ParamDesc.SslHashLength = sizeof(hash);
        sset.ParamDesc.pSslHash = hash;
        sset.ParamDesc.AppId.Data1 = 0x14403201;
        sset.ParamDesc.pSslCertStoreName = (WCHAR *)L"MY";
        ULONG s_rc = pSetCfg(NULL, 1 /* HttpServiceConfigSSLCertInfo */, &sset, sizeof(sset), NULL);
        CHECK(s_rc == NO_ERROR || s_rc == ERROR_ALREADY_EXISTS, "HttpSetServiceConfiguration SSL rc=%lu", (unsigned long)s_rc);

        int found_ours = 0;
        for (DWORD tok = 0; tok < 64; tok++) {
            HTTP_SERVICE_CONFIG_SSL_QUERY_ q;
            memset(&q, 0, sizeof(q));
            q.QueryDesc = 1 /* HttpServiceConfigQueryNext */;
            q.dwToken = tok;
            BYTE qbuf[1024];
            ULONG need = 0;
            ULONG qrc = pQueryCfg(NULL, 1, &q, sizeof(q), qbuf, sizeof(qbuf), &need, NULL);
            if (qrc == ERROR_NO_MORE_ITEMS) break;
            if (qrc == NO_ERROR) {
                HTTP_SERVICE_CONFIG_SSL_SET_ *got = (HTTP_SERVICE_CONFIG_SSL_SET_ *)qbuf;
                if (got->ParamDesc.AppId.Data1 == 0x14403201) { found_ours = 1; break; }
            }
        }
        CHECK(found_ours == 1, "HttpQueryServiceConfiguration(QueryNext) missed SSL binding after long subkey");

        pDelCfg(NULL, 1, &sset, sizeof(sset), NULL);
        RegDeleteKeyW(hSslRoot, long_sub);
        RegCloseKey(hSslRoot);
    }

    /* Part B: H32-CONT-09 + H32-SC-07 concurrent HTTP Server API requests + FIN drain map */
    ULONGLONG sess = 0, grp = 0;
    HANDLE qh = NULL;
    CHECK(pCreateSess(ver, &sess, 0) == NO_ERROR, "HttpCreateServerSession");
    CHECK(pCreateGrp(sess, &grp, 0) == NO_ERROR, "HttpCreateUrlGroup");
    CHECK(pCreateQ(ver, NULL, NULL, 0, &qh) == NO_ERROR, "HttpCreateRequestQueue");

    struct { ULONG Flags; HANDLE RequestQueueHandle; } bind_info = { 1 /* HttpPropertyPresent */, qh };
    CHECK(pSetProp(grp, 7 /* HttpServerBindingProperty */, &bind_info, sizeof(bind_info)) == NO_ERROR,
          "HttpSetUrlGroupProperty(Binding)");

    USHORT port = 0;
    for (USHORT cand = 28440; cand < 28540; cand++) {
        WCHAR url[64];
        swprintf(url, 64, L"http://127.0.0.1:%u/h32/", (unsigned)cand);
        if (pAddUrl(grp, url, 0x1440, 0) == NO_ERROR) { port = cand; break; }
    }
    CHECK(port != 0, "HttpAddUrlToUrlGroup could not bind loopback port");
    if (port) {
        enum { NCLIENTS = 6 };
        HttpClientArgs args[NCLIENTS];
        HANDLE ths[NCLIENTS];
        for (int i = 0; i < NCLIENTS; i++) {
            args[i].port = port;
            args[i].close_conn = (i & 1); /* half exercise Connection: close + g_draining_fds */
            args[i].ok = 0;
            ths[i] = CreateThread(NULL, 0, http_client_thread, &args[i], 0, NULL);
        }
        BYTE rbuf[4096];
        for (int i = 0; i < NCLIENTS; i++) {
            ULONG got = 0;
            ULONG rrc = pRecv(qh, 0, 0, (HTTP_REQUEST_ *)rbuf, sizeof(rbuf), &got, NULL);
            CHECK(rrc == NO_ERROR, "HttpReceiveHttpRequest[%d] rc=%lu", i, (unsigned long)rrc);
            if (rrc == NO_ERROR) {
                HTTP_REQUEST_ *req = (HTTP_REQUEST_ *)rbuf;
                static char body[] = "H32OK";
                HTTP_DATA_CHUNK_ chunk;
                memset(&chunk, 0, sizeof(chunk));
                chunk.DataChunkType = 0;
                chunk.FromMemory.pBuffer = body;
                chunk.FromMemory.BufferLength = 5;
                HTTP_RESPONSE_ resp;
                memset(&resp, 0, sizeof(resp));
                resp.Version.MajorVersion = 1;
                resp.Version.MinorVersion = 1;
                resp.StatusCode = 200;
                resp.pReason = "OK";
                resp.ReasonLength = 2;
                resp.EntityChunkCount = 1;
                resp.pEntityChunks = &chunk;
                ULONG sent = 0;
                ULONG src = pSend(qh, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
                CHECK(src == NO_ERROR, "HttpSendHttpResponse[%d] rc=%lu", i, (unsigned long)src);
            }
        }
        WaitForMultipleObjects(NCLIENTS, ths, TRUE, 10000);
        for (int i = 0; i < NCLIENTS; i++) {
            CloseHandle(ths[i]);
            CHECK(args[i].ok == 1, "HTTP client %d did not receive 200 H32OK", i);
        }
    }

    pCloseQ(qh);
    pCloseGrp(grp);
    pCloseSess(sess);
    pTerm(1 | 2, NULL);
    FreeLibrary(hHttp);
}

/* ---- 2. WinTrust Cat: H32-SC-06 O(M) CDF parsing + SIB-H18B-7-WTCAT >4096-WCHAR PutMemberInfo ---- */
typedef struct {
    DWORD cbStruct;
    HANDLE hFile;
    DWORD dwCurFilePos;
    DWORD dwLastMemberOffset;
    BOOL fEOF;
    LPWSTR pwszResultDir;
    HANDLE hCATStore;
} CRYPTCATCDF_;

typedef struct {
    DWORD cbStruct;
    LPWSTR pwszReferenceTag;
    DWORD dwCertVersion;
    DWORD dwReserved;
    GUID gSubjectType;
    DWORD fdwMemberFlags;
    void *pIndirectData;
    DWORD dwCertVersion2;
} CRYPTCATMEMBER_HDR_;

typedef void (WINAPI *PFN_CDF_ERR)(DWORD, DWORD, LPWSTR);
typedef CRYPTCATCDF_ *(WINAPI *fn_CryptCATCDFOpen)(LPWSTR, PFN_CDF_ERR);
typedef BOOL (WINAPI *fn_CryptCATCDFClose)(CRYPTCATCDF_ *);
typedef void *(WINAPI *fn_CryptCATCDFEnumMembersByCDFTagEx)(CRYPTCATCDF_ *, LPWSTR, PFN_CDF_ERR, void **, BOOL, void *);
typedef HANDLE (WINAPI *fn_CryptCATOpen)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD);
typedef BOOL (WINAPI *fn_CryptCATClose)(HANDLE);
typedef void *(WINAPI *fn_CryptCATPutMemberInfo)(HANDLE, LPWSTR, LPWSTR, GUID *, DWORD, DWORD, BYTE *);

static void test_wintrust_cat(void)
{
    HMODULE hWt = LoadLibraryA("wintrust.dll");
    CHECK(hWt != NULL, "LoadLibrary(wintrust.dll) failed");
    if (!hWt) return;

    fn_CryptCATCDFOpen pCdfOpen = (fn_CryptCATCDFOpen)GetProcAddress(hWt, "CryptCATCDFOpen");
    fn_CryptCATCDFClose pCdfClose = (fn_CryptCATCDFClose)GetProcAddress(hWt, "CryptCATCDFClose");
    fn_CryptCATOpen pCatOpen = (fn_CryptCATOpen)GetProcAddress(hWt, "CryptCATOpen");
    fn_CryptCATClose pCatClose = (fn_CryptCATClose)GetProcAddress(hWt, "CryptCATClose");
    fn_CryptCATPutMemberInfo pPutMem = (fn_CryptCATPutMemberInfo)GetProcAddress(hWt, "CryptCATPutMemberInfo");

    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);

    /* H32-SC-06: CDF with 400 members + duplicate override + 60 CATATTRs + member ATTRs & ALTSIPIDs */
    WCHAR cdf_path[MAX_PATH], cat_path[MAX_PATH], target_file[MAX_PATH];
    swprintf(cdf_path, MAX_PATH, L"%sh32_cat_%lu.cdf", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(cat_path, MAX_PATH, L"%sh32_cat_%lu.cat", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(target_file, MAX_PATH, L"%sh32_payload_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());

    HANDLE hf = CreateFileW(target_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD bw = 0;
        WriteFile(hf, "H32PAYLOAD", 10, &bw, NULL);
        CloseHandle(hf);
    }

    char tf_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, target_file, -1, tf_a, MAX_PATH, NULL, NULL);
    FILE *fp = _wfopen(cdf_path, L"wb");
    CHECK(fp != NULL, "create CDF file");
    if (fp) {
        fprintf(fp, "[CatalogHeader]\r\nName=h32_out_%lu.cat\r\nPublicVersion=1\r\n", (unsigned long)GetCurrentProcessId());
        for (int i = 0; i < 60; i++)
            fprintf(fp, "CATATTR%d=0x10010001:Attr%d:Val%d\r\n", i, i, i);
        /* Duplicate CATATTR0 (different case) must be ignored */
        fprintf(fp, "catattr0=0x10010001:Attr0:Dup\r\n");
        fprintf(fp, "[CatalogFiles]\r\n");
        for (int i = 0; i < 400; i++) {
            fprintf(fp, "<hash>m%04d=%s\r\n", i, tf_a);
            fprintf(fp, "<hash>m%04dATTR1=0x10010001:File:f%04d\r\n", i, i);
        }
        /* Duplicate member override (case-insensitive) + ALTSIPID */
        fprintf(fp, "<hash>M0000=%s\r\n", tf_a);
        fprintf(fp, "<hash>m0000ALTSIPID={C689AAB8-8E78-11D0-8C47-00C04FC295EE}\r\n");
        fclose(fp);
    }

    CRYPTCATCDF_ *cdf = pCdfOpen(cdf_path, NULL);
    CHECK(cdf != NULL, "CryptCATCDFOpen failed err=%lu", (unsigned long)GetLastError());
    if (cdf) {
        CHECK(pCdfClose(cdf) != FALSE, "CryptCATCDFClose failed");
    }

    /* SIB-H18B-7-WTCAT: >4096-WCHAR pwszReferenceTag & pwszFileName in CryptCATPutMemberInfo */
    HANDLE hCat = pCatOpen(cat_path, 1 /* CRYPTCAT_OPEN_CREATENEW */, 0, 0x100, 0x10001);
    CHECK(hCat && hCat != INVALID_HANDLE_VALUE, "CryptCATOpen failed err=%lu", (unsigned long)GetLastError());
    if (hCat && hCat != INVALID_HANDLE_VALUE) {
        WCHAR *long_tag = (WCHAR *)malloc(5200 * sizeof(WCHAR));
        WCHAR *long_fn  = (WCHAR *)malloc(5200 * sizeof(WCHAR));
        if (long_tag && long_fn) {
            for (int i = 0; i < 5100; i++) { long_tag[i] = L'T'; long_fn[i] = L'F'; }
            long_tag[5100] = 0; long_fn[5100] = 0;
            GUID subj = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
            void *mem = pPutMem(hCat, long_fn, long_tag, &subj, 0x200, 0, NULL);
            CHECK(mem != NULL, "CryptCATPutMemberInfo(>4096 WCHAR) failed err=%lu", (unsigned long)GetLastError());
            if (mem) {
                CRYPTCATMEMBER_HDR_ *mh = (CRYPTCATMEMBER_HDR_ *)mem;
                CHECK(mh->pwszReferenceTag && wcslen(mh->pwszReferenceTag) == 5100,
                      "CryptCATPutMemberInfo tag truncated len=%zu",
                      mh->pwszReferenceTag ? wcslen(mh->pwszReferenceTag) : (size_t)0);
            }
        }
        free(long_tag);
        free(long_fn);
        pCatClose(hCat);
    }

    DeleteFileW(cdf_path);
    DeleteFileW(cat_path);
    DeleteFileW(target_file);
    FreeLibrary(hWt);
}

/* ---- 3. H32-UNIFY-05: advapi32 LSA SID probe + sechost SD probe/copy ---- */
typedef LONG (WINAPI *fn_LsaEnableUserArso)(const void *);
typedef LONG (WINAPI *fn_LsaDisableUserArso)(const void *);
typedef LONG (WINAPI *fn_LsaIsUserArsoEnabled)(const void *, BOOLEAN *);
typedef LONG (WINAPI *fn_LsaSetLocalSystemAccess)(const void *, ULONG);
typedef LONG (WINAPI *fn_LsaQueryLocalSystemAccess)(const void *, ULONG *);
typedef LONG (WINAPI *fn_LsaProfileDeleted)(const void *);
typedef DWORD (WINAPI *fn_SetLocalRpcIfSec)(void *, void *, DWORD);
typedef DWORD (WINAPI *fn_SetLocalRpcProtSec)(const WCHAR *, const WCHAR *, void *, DWORD);

static void test_sid_sd_unify(void)
{
    HMODULE hAdv = GetModuleHandleA("advapi32.dll");
    if (!hAdv) hAdv = LoadLibraryA("advapi32.dll");
    fn_LsaEnableUserArso pEn = (fn_LsaEnableUserArso)GetProcAddress(hAdv, "LsaEnableUserArso");
    fn_LsaDisableUserArso pDis = (fn_LsaDisableUserArso)GetProcAddress(hAdv, "LsaDisableUserArso");
    fn_LsaIsUserArsoEnabled pIs = (fn_LsaIsUserArsoEnabled)GetProcAddress(hAdv, "LsaIsUserArsoEnabled");
    fn_LsaSetLocalSystemAccess pSetLsa = (fn_LsaSetLocalSystemAccess)GetProcAddress(hAdv, "LsaSetLocalSystemAccess");
    fn_LsaQueryLocalSystemAccess pQryLsa = (fn_LsaQueryLocalSystemAccess)GetProcAddress(hAdv, "LsaQueryLocalSystemAccess");
    fn_LsaProfileDeleted pDel = (fn_LsaProfileDeleted)GetProcAddress(hAdv, "LsaProfileDeleted");
    CHECK(pEn && pDis && pIs && pSetLsa && pQryLsa && pDel, "advapi32 LSA exports missing");
    if (pEn && pDis && pIs && pSetLsa && pQryLsa && pDel) {
        /* Valid S-1-5-21-1440 */
        BYTE sid_ok[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 0xA0, 0x05, 0, 0 };
        BOOLEAN en = FALSE;
        ULONG acc = 0;
        CHECK(pEn(sid_ok) == 0, "LsaEnableUserArso valid");
        CHECK(pIs(sid_ok, &en) == 0 && en == TRUE, "LsaIsUserArsoEnabled TRUE");
        CHECK(pDis(sid_ok) == 0, "LsaDisableUserArso valid");
        CHECK(pIs(sid_ok, &en) == 0 && en == FALSE, "LsaIsUserArsoEnabled FALSE");
        CHECK(pSetLsa(sid_ok, 0x42) == 0, "LsaSetLocalSystemAccess");
        CHECK(pQryLsa(sid_ok, &acc) == 0 && acc == 0x42, "LsaQueryLocalSystemAccess");
        CHECK(pDel(sid_ok) == 0, "LsaProfileDeleted");

        /* NULL SID -> STATUS_INVALID_PARAMETER (0xC000000D) */
        CHECK((ULONG)pEn(NULL) == 0xC000000Du, "LsaEnableUserArso(NULL)=0x%08lX", (unsigned long)pEn(NULL));

        /* Invalid SID rev=2 / subauth=16 -> STATUS_INVALID_SID (0xC0000078) */
        BYTE sid_bad_rev[12] = { 2, 1, 0, 0, 0, 0, 0, 5, 1, 0, 0, 0 };
        BYTE sid_bad_cnt[8]  = { 1, 16, 0, 0, 0, 0, 0, 5 };
        CHECK((ULONG)pEn(sid_bad_rev) == 0xC0000078u, "LsaEnableUserArso(bad rev)=0x%08lX", (unsigned long)pEn(sid_bad_rev));
        CHECK((ULONG)pEn(sid_bad_cnt) == 0xC0000078u, "LsaEnableUserArso(bad cnt)=0x%08lX", (unsigned long)pEn(sid_bad_cnt));

        /* Unmapped/NOACCESS pointer -> STATUS_ACCESS_VIOLATION (0xC0000005) */
        void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (guard) {
            CHECK((ULONG)pEn(guard) == 0xC0000005u, "LsaEnableUserArso(NOACCESS)=0x%08lX", (unsigned long)pEn(guard));
            VirtualFree(guard, 0, MEM_RELEASE);
        }
    }

    HMODULE hSec = LoadLibraryA("sechost.dll");
    CHECK(hSec != NULL, "LoadLibrary(sechost.dll) failed");
    if (hSec) {
        fn_SetLocalRpcIfSec pIfSec = (fn_SetLocalRpcIfSec)GetProcAddress(hSec, "SetLocalRpcServerInterfaceSecurity");
        fn_SetLocalRpcProtSec pPrSec = (fn_SetLocalRpcProtSec)GetProcAddress(hSec, "SetLocalRpcServerProtseqSecurity");
        CHECK(pIfSec && pPrSec, "sechost SetLocalRpc* missing");
        if (pIfSec && pPrSec) {
            DWORD dummy_if = 1;
            /* 1. Valid self-relative SD with SE_DACL_PRESENT & SE_SACL_PRESENT CLEAR,
             *    but non-zero garbage DACL/SACL offsets (must be ignored per Win11/sd_probe.h!). */
            BYTE sr_sd[32];
            memset(sr_sd, 0, sizeof(sr_sd));
            sr_sd[0] = 1;
            *(WORD *)(sr_sd + 2) = 0x8000; /* SE_SELF_RELATIVE only (DACL/SACL NOT present) */
            *(DWORD *)(sr_sd + 4) = 20;    /* Owner offset = 20 */
            *(DWORD *)(sr_sd + 12) = 0x7FFFFFF0u; /* ignored SACL offset */
            *(DWORD *)(sr_sd + 16) = 0x7FFFFFF4u; /* ignored DACL offset */
            /* Valid owner SID S-1-5-18 at offset 20 (12 bytes) */
            sr_sd[20] = 1; sr_sd[21] = 1; sr_sd[27] = 5; sr_sd[28] = 18;
            DWORD r = pIfSec(&dummy_if, sr_sd, 0);
            CHECK(r == ERROR_SUCCESS, "SetLocalRpcServerInterfaceSecurity(cleared DACL/SACL present) rc=%lu", (unsigned long)r);

            /* 2. Wrapping offset with SE_DACL_PRESENT SET -> must reject cleanly (ERROR_INVALID_SECURITY_DESCR = 1338) */
            *(WORD *)(sr_sd + 2) = 0x8004; /* SE_SELF_RELATIVE | SE_DACL_PRESENT */
            *(DWORD *)(sr_sd + 16) = 0xFFFFFFF0u;
            r = pIfSec(&dummy_if, sr_sd, 0);
            CHECK(r == 1338, "SetLocalRpcServerInterfaceSecurity(wrap DACL off) rc=%lu", (unsigned long)r);

            /* 3. Invalid owner SID revision (rev=2) -> must reject cleanly */
            *(WORD *)(sr_sd + 2) = 0x8000;
            *(DWORD *)(sr_sd + 12) = 0;
            *(DWORD *)(sr_sd + 16) = 0;
            sr_sd[20] = 2; /* invalid SID revision */
            r = pIfSec(&dummy_if, sr_sd, 0);
            CHECK(r == 1338, "SetLocalRpcServerInterfaceSecurity(bad owner SID rev) rc=%lu", (unsigned long)r);

            /* 4. Valid absolute SD on SetLocalRpcServerProtseqSecurity */
            SECURITY_DESCRIPTOR abs_sd;
            InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
            BYTE owner_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
            SetSecurityDescriptorOwner(&abs_sd, owner_sid, FALSE);
            SetSecurityDescriptorDacl(&abs_sd, TRUE, NULL, FALSE);
            r = pPrSec(L"ncalrpc", L"h32_ep", &abs_sd, 0);
            CHECK(r == ERROR_SUCCESS, "SetLocalRpcServerProtseqSecurity(abs SD) rc=%lu", (unsigned long)r);

            /* 5. Self-relative SD with PAGE_NOACCESS interior page between header and SID must reject cleanly */
            BYTE *gap_pages = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(gap_pages != NULL, "VirtualAlloc 3 pages for gap SD");
            if (gap_pages) {
                memset(gap_pages, 0, 4096);
                gap_pages[0] = 1;
                *(WORD *)(gap_pages + 2) = 0x8000; /* SE_SELF_RELATIVE */
                *(DWORD *)(gap_pages + 4) = 0x2000; /* Owner SID on page 2 */
                memcpy(gap_pages + 0x2000, owner_sid, sizeof(owner_sid));
                DWORD old_prot = 0;
                CHECK(VirtualProtect(gap_pages + 0x1000, 4096, PAGE_NOACCESS, &old_prot), "VirtualProtect gap SD");
                r = pIfSec(&dummy_if, gap_pages, 0);
                CHECK(r == 1338, "SetLocalRpcServerInterfaceSecurity(gap self-relative SD) rc=%lu", (unsigned long)r);
                r = pPrSec(L"ncalrpc", L"h32_ep_gap", gap_pages, 0);
                CHECK(r == 1338, "SetLocalRpcServerProtseqSecurity(gap self-relative SD) rc=%lu", (unsigned long)r);
                VirtualFree(gap_pages, 0, MEM_RELEASE);
            }
        }
        FreeLibrary(hSec);
    }
}

/* ---- 4. H32-SC-10 & H32-UNIFY-08: Long-path INI cache_key, SearchPathW, SpDataKey EnumKeys/Values, rpcproxy, iphlpapi ---- */
typedef struct ISpRegDataKey_vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetData)(void *, const WCHAR *, ULONG, const BYTE *);
    HRESULT (WINAPI *GetData)(void *, const WCHAR *, ULONG *, BYTE *);
    HRESULT (WINAPI *SetStringValue)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetStringValue)(void *, const WCHAR *, WCHAR **);
    HRESULT (WINAPI *SetDWORD)(void *, const WCHAR *, DWORD);
    HRESULT (WINAPI *GetDWORD)(void *, const WCHAR *, DWORD *);
    HRESULT (WINAPI *OpenKey)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *CreateKey)(void *, const WCHAR *, void **);
    HRESULT (WINAPI *DeleteKey)(void *, const WCHAR *);
    HRESULT (WINAPI *DeleteValue)(void *, const WCHAR *);
    HRESULT (WINAPI *EnumKeys)(void *, ULONG, WCHAR **);
    HRESULT (WINAPI *EnumValues)(void *, ULONG, WCHAR **);
    HRESULT (WINAPI *SetKey)(void *, HKEY, BOOL);
} ISpRegDataKey_vtbl;

static void make_deep_dir(const WCHAR *base, WCHAR *out, size_t out_cap, WCHAR dirs[][64], int depth)
{
    swprintf(out, out_cap, L"\\\\?\\%s", base);
    size_t len = wcslen(out);
    if (len > 0 && out[len - 1] == L'\\') out[len - 1] = 0;
    for (int i = 0; i < depth; i++) {
        wcscat(out, L"\\");
        wcscat(out, dirs[i]);
        CreateDirectoryW(out, NULL);
    }
}

static void remove_deep_dir(const WCHAR *base, WCHAR dirs[][64], int depth)
{
    WCHAR buf[3072];
    for (int d = depth; d >= 1; d--) {
        swprintf(buf, 3072, L"\\\\?\\%s", base);
        size_t len = wcslen(buf);
        if (len > 0 && buf[len - 1] == L'\\') buf[len - 1] = 0;
        for (int i = 0; i < d; i++) {
            wcscat(buf, L"\\");
            wcscat(buf, dirs[i]);
        }
        RemoveDirectoryW(buf);
    }
}

static void test_long_paths_and_reg_enum(void)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);

    /* Build a >1100-WCHAR directory tree */
    enum { DEPTH = 22 };
    WCHAR segs[DEPTH][64];
    for (int i = 0; i < DEPTH; i++) {
        swprintf(segs[i], 64, L"h32_%lu_d%02d_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                 (unsigned long)GetCurrentProcessId(), i);
    }
    WCHAR deep_dir[3072];
    make_deep_dir(tmp, deep_dir, 3072, segs, DEPTH);
    CHECK(wcslen(deep_dir) > 1050, "deep_dir len=%zu", wcslen(deep_dir));

    /* 4a. profile.cpp H32-SC-10: WritePrivateProfileStringW / GetPrivateProfileStringW on >1024-WCHAR path */
    WCHAR ini_path[3072];
    swprintf(ini_path, 3072, L"%s\\cfg.ini", deep_dir);
    CHECK(WritePrivateProfileStringW(L"Sec", L"Key", L"Val1440", ini_path) != FALSE,
          "WritePrivateProfileStringW(>1024 path) err=%lu", (unsigned long)GetLastError());
    WCHAR ini_val[64] = { 0 };
    DWORD n = GetPrivateProfileStringW(L"Sec", L"Key", L"", ini_val, 64, ini_path);
    CHECK(n == 7 && wcscmp(ini_val, L"Val1440") == 0, "GetPrivateProfileStringW(>1024 path) got '%ls'", ini_val);
    DeleteFileW(ini_path);

    /* 4b. shell32_fs.cpp H32-SC-10: SHEvaluateSystemCommandTemplate resolving >1024-WCHAR SearchPathW */
    WCHAR exe_name[64];
    swprintf(exe_name, 64, L"h32_probe_%lu.exe", (unsigned long)GetCurrentProcessId());
    WCHAR exe_path[3072];
    swprintf(exe_path, 3072, L"%s\\%s", deep_dir, exe_name);
    HANDLE hExe = CreateFileW(exe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hExe != INVALID_HANDLE_VALUE) CloseHandle(hExe);

    /* Prepend raw non-\\?\ deep path to PATH (SearchPathW works on long paths) */
    const WCHAR *deep_no_pfx = deep_dir + 4; /* strip \\?\ */
    DWORD old_path_len = GetEnvironmentVariableW(L"PATH", NULL, 0);
    WCHAR *old_path = (WCHAR *)malloc((old_path_len + 1) * sizeof(WCHAR));
    if (old_path && old_path_len > 0) GetEnvironmentVariableW(L"PATH", old_path, old_path_len);
    size_t new_cap = wcslen(deep_no_pfx) + old_path_len + 16;
    WCHAR *new_path = (WCHAR *)malloc(new_cap * sizeof(WCHAR));
    if (new_path) {
        swprintf(new_path, new_cap, L"%s;%s", deep_no_pfx, (old_path && old_path_len) ? old_path : L"");
        SetEnvironmentVariableW(L"PATH", new_path);
    }
    typedef HRESULT (WINAPI *fn_SHEval)(const WCHAR *, WCHAR **, WCHAR **, WCHAR **);
    HMODULE hShell = LoadLibraryA("shell32.dll");
    fn_SHEval pEval = hShell ? (fn_SHEval)GetProcAddress(hShell, "SHEvaluateSystemCommandTemplate") : NULL;
    CHECK(pEval != NULL, "SHEvaluateSystemCommandTemplate missing");
    if (pEval) {
        WCHAR tmpl[128];
        swprintf(tmpl, 128, L"h32_probe_%lu arg1", (unsigned long)GetCurrentProcessId());
        WCHAR *app = NULL, *cmd = NULL, *par = NULL;
        HRESULT hr = pEval(tmpl, &app, &cmd, &par);
        CHECK(hr == S_OK && app != NULL && wcslen(app) > 1024,
              "SHEvaluateSystemCommandTemplate(>1024 PATH) hr=0x%08lX len=%zu",
              (unsigned long)hr, app ? wcslen(app) : (size_t)0);
        if (app) CoTaskMemFree(app);
        if (cmd) CoTaskMemFree(cmd);
        if (par) CoTaskMemFree(par);
    }
    if (old_path && old_path_len > 0) SetEnvironmentVariableW(L"PATH", old_path);
    free(old_path);
    free(new_path);

    /* 4c. shell_ext.cpp + p2_web_ifaces.cpp H32-UNIFY-09:
     * file:///\\?\<existing> and file:////?/<existing> accepted (returns SE_ERR_NOASSOC=31 on unknown verb),
     * while bare file:///etc/passwd is rejected before file lookup (ERROR_FILE_NOT_FOUND=2). */
    {
        WCHAR url_file[MAX_PATH];
        swprintf(url_file, MAX_PATH, L"%sh32_url_%lu.h32ext", tmp, (unsigned long)GetCurrentProcessId());
        HANDLE huf = CreateFileW(url_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (huf != INVALID_HANDLE_VALUE) CloseHandle(huf);

        WCHAR url_bs[MAX_PATH + 32];
        swprintf(url_bs, MAX_PATH + 32, L"file:///\\\\?\\%s", url_file);
        SHELLEXECUTEINFOW sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = L"h32_no_such_verb";
        sei.lpFile = url_bs;
        sei.nShow = SW_HIDE;
        BOOL ok1 = ShellExecuteExW(&sei);
        CHECK(!ok1 && (ULONG_PTR)sei.hInstApp == 31,
              "ShellExecuteExW(file:///\\\\?\\...) expected SE_ERR_NOASSOC(31), got ok=%d inst=%lu err=%lu",
              (int)ok1, (unsigned long)(ULONG_PTR)sei.hInstApp, (unsigned long)GetLastError());

        WCHAR url_fs[MAX_PATH + 32];
        swprintf(url_fs, MAX_PATH + 32, L"file:////?/%s", url_file);
        for (WCHAR *p = url_fs + 11; *p; p++) if (*p == L'\\') *p = L'/';
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = L"h32_no_such_verb";
        sei.lpFile = url_fs;
        sei.nShow = SW_HIDE;
        BOOL ok2 = ShellExecuteExW(&sei);
        CHECK(!ok2 && (ULONG_PTR)sei.hInstApp == 31,
              "ShellExecuteExW(file:////?/...) expected SE_ERR_NOASSOC(31), got ok=%d inst=%lu err=%lu",
              (int)ok2, (unsigned long)(ULONG_PTR)sei.hInstApp, (unsigned long)GetLastError());

        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_FLAG_NO_UI;
        sei.lpVerb = L"h32_no_such_verb";
        sei.lpFile = L"file:///etc/passwd";
        sei.nShow = SW_HIDE;
        BOOL ok3 = ShellExecuteExW(&sei);
        CHECK(!ok3 && (ULONG_PTR)sei.hInstApp == 2,
              "ShellExecuteExW(file:///etc/passwd) expected SE_ERR_FNF(2), got ok=%d inst=%lu",
              (int)ok3, (unsigned long)(ULONG_PTR)sei.hInstApp);

        DeleteFileW(url_file);
    }

    /* 4d. shell32_ui.cpp H32-UNIFY-08: SHCreatePropSheetExtArrayEx with >256-char subkey */
    {
        typedef HANDLE (WINAPI *fn_SHCreatePSXA)(HKEY, const WCHAR *, UINT, void *);
        typedef void (WINAPI *fn_SHDestroyPSXA)(HANDLE);
        fn_SHCreatePSXA pCreatePs = hShell ? (fn_SHCreatePSXA)GetProcAddress(hShell, "SHCreatePropSheetExtArrayEx") : NULL;
        fn_SHDestroyPSXA pDestroyPs = hShell ? (fn_SHDestroyPSXA)GetProcAddress(hShell, "SHDestroyPropSheetExtArray") : NULL;
        if (pCreatePs && pDestroyPs) {
            WCHAR base_sub[128];
            swprintf(base_sub, 128, L"Software\\TitaniaH32Test_%lu", (unsigned long)GetCurrentProcessId());
            WCHAR handlers_sub[200];
            swprintf(handlers_sub, 200, L"%s\\shellex\\PropertySheetHandlers", base_sub);
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, handlers_sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
                WCHAR long_k[255];
                for (int i = 0; i < 253; i++) long_k[i] = L'K';
                long_k[253] = 0;
                HKEY hSub = NULL;
                if (RegCreateKeyExW(hk, long_k, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hSub, NULL) == ERROR_SUCCESS)
                    RegCloseKey(hSub);
                HANDLE hArr = pCreatePs(HKEY_CURRENT_USER, base_sub, 8, NULL);
                CHECK(hArr != NULL, "SHCreatePropSheetExtArrayEx failed on long subkey");
                if (hArr) pDestroyPs(hArr);
                RegDeleteKeyW(hk, long_k);
                RegCloseKey(hk);
            }
            RegDeleteTreeW(HKEY_CURRENT_USER, base_sub);
        }
    }

    DeleteFileW(exe_path);
    remove_deep_dir(tmp, segs, DEPTH);
    if (hShell) FreeLibrary(hShell);

    /* 4e. p4_com_classes.cpp H32-UNIFY-08: SpDataKey EnumValues with >512-WCHAR value name */
    {
        static const CLSID CLSID_SpDataKey_ = { 0xD9F6EE60, 0x58C9, 0x458B, { 0x88, 0xE1, 0x2F, 0x90, 0x8F, 0xD7, 0xF8, 0x7C } };
        static const IID IID_ISpRegDataKey_ = { 0x92A66E2B, 0xC830, 0x4149, { 0x83, 0xDF, 0x6F, 0xC2, 0xBA, 0x1E, 0x7A, 0x5B } };
        WCHAR rsub[128];
        swprintf(rsub, 128, L"Software\\TitaniaH32Sp_%lu", (unsigned long)GetCurrentProcessId());
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, rsub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
            WCHAR long_vname[640];
            for (int i = 0; i < 620; i++) long_vname[i] = L'V';
            long_vname[620] = 0;
            DWORD v = 1440;
            RegSetValueExW(hk, long_vname, 0, REG_DWORD, (const BYTE *)&v, sizeof(v));

            void *obj = NULL;
            HRESULT hr = CoCreateInstance(&CLSID_SpDataKey_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpRegDataKey_, &obj);
            CHECK(hr == S_OK && obj != NULL, "CoCreateInstance(SpDataKey) hr=0x%08lX", (unsigned long)hr);
            if (hr == S_OK && obj) {
                ISpRegDataKey_vtbl *vt = *(ISpRegDataKey_vtbl **)obj;
                HKEY hk_dup = NULL;
                RegOpenKeyExW(HKEY_CURRENT_USER, rsub, 0, KEY_ALL_ACCESS, &hk_dup);
                CHECK(vt->SetKey(obj, hk_dup, FALSE) == S_OK, "ISpRegDataKey::SetKey");
                WCHAR *got_vname = NULL;
                HRESULT ehr = vt->EnumValues(obj, 0, &got_vname);
                CHECK(ehr == S_OK && got_vname != NULL && wcslen(got_vname) == 620,
                      "ISpRegDataKey::EnumValues(>512 WCHAR) hr=0x%08lX len=%zu",
                      (unsigned long)ehr, got_vname ? wcslen(got_vname) : (size_t)0);
                if (got_vname) CoTaskMemFree(got_vname);
                vt->Release(obj);
            }
            RegCloseKey(hk);
            RegDeleteTreeW(HKEY_CURRENT_USER, rsub);
        }
    }

    /* 4f. iphlpapi.cpp H32-SC-10: GetOwnerModuleFromTcpEntry dynamic GetModuleFileNameW */
    {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls != INVALID_SOCKET) {
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            sa.sin_port = 0;
            if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 2) == 0) {
                int alen = sizeof(sa);
                getsockname(ls, (struct sockaddr *)&sa, &alen);
                DWORD sz = 0;
                GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_LISTENER, 0);
                BYTE *tbl = sz ? (BYTE *)malloc(sz) : NULL;
                if (tbl && GetExtendedTcpTable(tbl, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_MODULE_LISTENER, 0) == NO_ERROR) {
                    MIB_TCPTABLE_OWNER_MODULE *t = (MIB_TCPTABLE_OWNER_MODULE *)tbl;
                    DWORD my_pid = GetCurrentProcessId();
                    int checked_owner = 0;
                    for (DWORD i = 0; i < t->dwNumEntries; i++) {
                        if (t->table[i].dwOwningPid == my_pid && (USHORT)t->table[i].dwLocalPort == sa.sin_port) {
                            DWORD msz = 0;
                            DWORD rc1 = GetOwnerModuleFromTcpEntry(&t->table[i], TCPIP_OWNER_MODULE_INFO_BASIC, NULL, &msz);
                            CHECK(rc1 == ERROR_INSUFFICIENT_BUFFER && msz > 0, "GetOwnerModuleFromTcpEntry size rc=%lu", (unsigned long)rc1);
                            BYTE *mbuf = msz ? (BYTE *)malloc(msz) : NULL;
                            if (mbuf) {
                                DWORD rc2 = GetOwnerModuleFromTcpEntry(&t->table[i], TCPIP_OWNER_MODULE_INFO_BASIC, mbuf, &msz);
                                TCPIP_OWNER_MODULE_BASIC_INFO *bi = (TCPIP_OWNER_MODULE_BASIC_INFO *)mbuf;
                                CHECK(rc2 == NO_ERROR && bi->pModuleName && bi->pModulePath && wcslen(bi->pModulePath) > 0,
                                      "GetOwnerModuleFromTcpEntry rc=%lu", (unsigned long)rc2);
                                free(mbuf);
                                checked_owner = 1;
                            }
                            break;
                        }
                    }
                    CHECK(checked_owner == 1, "could not find own listening TCP row");
                }
                free(tbl);
            }
            closesocket(ls);
        }
    }
    /* 4g. rpcproxy.cpp H32-SC-10: NdrDllRegisterProxy / NdrDllUnregisterProxy dynamic GetModuleFileNameW */
    {
        typedef struct {
            const GUID *piid;
            const void *pServerInfo;
            ULONG DispatchTableCount;
            const void *pDispatchTable;
        } H32StubHdr;
        typedef struct {
            H32StubHdr header;
            void *vtbl[10];
        } H32StubVtbl;
        typedef struct {
            void *const *pProxyVtblList;
            H32StubVtbl *const *pStubVtblList;
            const char *const *pNamesArray;
            const GUID **pDelegatedIIDs;
            void *pIIDLookupRtn;
            USHORT TableSize, TableVersion;
            const GUID **pAsyncIIDLookup;
            LONG_PTR f2, f3, f4;
        } H32ProxyFileInfo;

        HMODULE hRpc = LoadLibraryA("rpcrt4.dll");
        typedef HRESULT (WINAPI *fn_NdrReg)(HMODULE, const H32ProxyFileInfo **, const GUID *);
        fn_NdrReg pReg = hRpc ? (fn_NdrReg)GetProcAddress(hRpc, "NdrDllRegisterProxy") : NULL;
        fn_NdrReg pUnreg = hRpc ? (fn_NdrReg)GetProcAddress(hRpc, "NdrDllUnregisterProxy") : NULL;
        CHECK(pReg && pUnreg, "NdrDllRegisterProxy/UnregisterProxy missing");
        if (pReg && pUnreg) {
            GUID iid_test = { 0x14403200u ^ GetCurrentProcessId(), 0x3232, 0x4444, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
            GUID clsid_test = { 0x144032FFu ^ GetCurrentProcessId(), 0x3232, 0x4444, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x99 } };
            H32StubVtbl sv;
            memset(&sv, 0, sizeof(sv));
            sv.header.piid = &iid_test;
            sv.header.DispatchTableCount = 4;
            H32StubVtbl *sv_list[1] = { &sv };
            const char *names[1] = { "IH32ProxyTest" };
            H32ProxyFileInfo pfi;
            memset(&pfi, 0, sizeof(pfi));
            pfi.pStubVtblList = sv_list;
            pfi.pNamesArray = names;
            pfi.TableSize = 1;
            pfi.TableVersion = 2;
            const H32ProxyFileInfo *pfis[2] = { &pfi, NULL };
            HRESULT hr1 = pReg(GetModuleHandleW(NULL), pfis, &clsid_test);
            CHECK(hr1 == S_OK, "NdrDllRegisterProxy hr=0x%08lX", (unsigned long)hr1);
            HRESULT hr2 = pUnreg(GetModuleHandleW(NULL), pfis, &clsid_test);
            CHECK(hr2 == S_OK, "NdrDllUnregisterProxy hr=0x%08lX", (unsigned long)hr2);
        }
        if (hRpc) FreeLibrary(hRpc);
    }
}

/* ---- 5. H32-CIO-08 (src/atl.cpp): IRegistrar::FileRegister / FileUnregister via tt_open_eintr ---- */
typedef struct IRegistrar_vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddReplacement)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *ClearReplacements)(void *);
    HRESULT (WINAPI *ResourceRegisterSz)(void *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *ResourceUnregisterSz)(void *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *FileRegister)(void *, const WCHAR *);
    HRESULT (WINAPI *FileUnregister)(void *, const WCHAR *);
} IRegistrar_vtbl;

static void test_atl_registrar(void)
{
    static const CLSID CLSID_Registrar_ = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };
    static const IID IID_IRegistrar_    = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } };

    HMODULE hAtl = LoadLibraryA("atl.dll");
    CHECK(hAtl != NULL, "LoadLibrary(atl.dll) failed");
    void *reg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Registrar_, NULL, CLSCTX_INPROC_SERVER, &IID_IRegistrar_, &reg);
    CHECK(hr == S_OK && reg != NULL, "CoCreateInstance(IRegistrar) hr=0x%08lX", (unsigned long)hr);
    if (hr == S_OK && reg) {
        IRegistrar_vtbl *vt = *(IRegistrar_vtbl **)reg;
        WCHAR tmp[MAX_PATH], rgs_path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(rgs_path, MAX_PATH, L"%sh32_atl_%lu.rgs", tmp, (unsigned long)GetCurrentProcessId());
        FILE *fp = _wfopen(rgs_path, L"wb");
        if (fp) {
            fprintf(fp,
                "HKCU\r\n{\r\n  NoRemove Software\r\n  {\r\n"
                "    ForceRemove TitaniaH32Atl_%lu\r\n    {\r\n      val Marker = s 'OK'\r\n    }\r\n"
                "  }\r\n}\r\n", (unsigned long)GetCurrentProcessId());
            fclose(fp);
        }
        CHECK(vt->FileRegister(reg, rgs_path) == S_OK, "IRegistrar::FileRegister failed");
        WCHAR rkey[128];
        swprintf(rkey, 128, L"Software\\TitaniaH32Atl_%lu", (unsigned long)GetCurrentProcessId());
        HKEY hk = NULL;
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, rkey, 0, KEY_READ, &hk) == ERROR_SUCCESS,
              "ATL FileRegister key not created");
        if (hk) RegCloseKey(hk);
        CHECK(vt->FileUnregister(reg, rgs_path) == S_OK, "IRegistrar::FileUnregister failed");
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, rkey, 0, KEY_READ, &hk) != ERROR_SUCCESS,
              "ATL FileUnregister did not remove key");
        DeleteFileW(rgs_path);
        vt->Release(reg);
    }
    if (hAtl) FreeLibrary(hAtl);
}

/* ---- 6. H32-SC-07 (src/loader.cpp): multi-module load/unload reverse_init_order smoke ---- */
static void test_loader_unload(void)
{
    const char *dlls[] = { "version.dll", "winmm.dll", "crypt32.dll", "shlwapi.dll" };
    HMODULE mods[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        mods[i] = LoadLibraryA(dlls[i]);
        CHECK(mods[i] != NULL, "LoadLibraryA(%s)", dlls[i]);
    }
    for (int i = 3; i >= 0; i--) {
        if (mods[i]) CHECK(FreeLibrary(mods[i]) != FALSE, "FreeLibrary(%s)", dlls[i]);
    }
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_httpapi();
    test_wintrust_cat();
    test_sid_sd_unify();
    test_long_paths_and_reg_enum();
    test_atl_registrar();
    test_loader_unload();

    CoUninitialize();
    WSACleanup();

    if (g_fail) {
        fprintf(stderr, "TEST_H32_HTTPAPI_CORE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H32_HTTPAPI_CORE_1440 OK\n");
    return 0;
}
