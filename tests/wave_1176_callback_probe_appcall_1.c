/*
 * Wave 1176: Unprobed guest function-pointer callbacks + tt::AppCall regression test (Pass 1).
 * Verifies invalid/unmapped callback pointers fail cleanly without crashing the host,
 * and valid guest callbacks still execute cleanly across both x86_64 and i386.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s (gle=0x%lx)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); } \
} while (0)

#define GPA(mod, type, name) ((type)(void *)GetProcAddress((mod), (name)))
#define BAD_FN ((void *)(uintptr_t)0x1000)

/* ---- 1. CryptEnumOIDInfo ---- */
static int g_oid_count = 0;
static BOOL WINAPI oid_enum_cb(const void *info, void *arg)
{
    (void)info;
    int *cnt = (int *)arg;
    (*cnt)++;
    return (*cnt < 3) ? TRUE : FALSE;
}

static void test_crypt_enum_oid_info(HMODULE hCrypt)
{
    typedef BOOL (WINAPI *fn_CryptEnumOIDInfo)(DWORD, DWORD, void *, void *);
    fn_CryptEnumOIDInfo pEnum = GPA(hCrypt, fn_CryptEnumOIDInfo, "CryptEnumOIDInfo");
    CHECK(pEnum != NULL, "CryptEnumOIDInfo resolves");
    if (!pEnum) return;

    SetLastError(0);
    CHECK(!pEnum(0, 0, NULL, BAD_FN), "CryptEnumOIDInfo(BAD_FN) returns FALSE");
    CHECK(GetLastError() == (DWORD)E_INVALIDARG, "CryptEnumOIDInfo(BAD_FN) gle == E_INVALIDARG");

    g_oid_count = 0;
    BOOL ok = pEnum(0, 0, &g_oid_count, (void *)oid_enum_cb);
    CHECK(!ok && g_oid_count == 3, "CryptEnumOIDInfo valid callback stops cleanly after 3 items");
}

/* ---- 2. CryptEncodeObjectEx (CRYPT_ENCODE_PARA pfnAlloc/pfnFree) ---- */
typedef struct {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(size_t);
    void (WINAPI *pfnFree)(void *);
} TT_CRYPT_ENCODE_PARA;

static int g_alloc_calls = 0;
static void *WINAPI test_crypt_alloc(size_t cb)
{
    g_alloc_calls++;
    return malloc(cb ? cb : 1);
}
static void WINAPI test_crypt_free(void *p)
{
    free(p);
}

static void test_crypt_encode_para(HMODULE hCrypt)
{
    typedef BOOL (WINAPI *fn_CryptEncodeObjectEx)(DWORD, LPCSTR, const void *, DWORD,
                                                  TT_CRYPT_ENCODE_PARA *, void *, DWORD *);
    fn_CryptEncodeObjectEx pEnc = GPA(hCrypt, fn_CryptEncodeObjectEx, "CryptEncodeObjectEx");
    CHECK(pEnc != NULL, "CryptEncodeObjectEx resolves");
    if (!pEnc) return;

    int val = 42;
    BYTE *encoded = NULL;
    DWORD cb = 0;
    TT_CRYPT_ENCODE_PARA bad_alloc = { sizeof(bad_alloc), (void *(WINAPI *)(size_t))BAD_FN, test_crypt_free };
    SetLastError(0);
    CHECK(!pEnc(1 /* X509_ASN_ENCODING */, (LPCSTR)(uintptr_t)27 /* X509_INTEGER */,
                &val, 0x8000 /* CRYPT_ENCODE_ALLOC_FLAG */, &bad_alloc, &encoded, &cb),
          "CryptEncodeObjectEx(bad pfnAlloc) fails cleanly");
    CHECK(encoded == NULL, "CryptEncodeObjectEx(bad pfnAlloc) leaves out NULL");

    TT_CRYPT_ENCODE_PARA bad_free = { sizeof(bad_free), test_crypt_alloc, (void (WINAPI *)(void *))BAD_FN };
    SetLastError(0);
    CHECK(!pEnc(1, (LPCSTR)(uintptr_t)27, &val, 0x8000, &bad_free, &encoded, &cb),
          "CryptEncodeObjectEx(bad pfnFree) fails cleanly");

    g_alloc_calls = 0;
    TT_CRYPT_ENCODE_PARA good_para = { sizeof(good_para), test_crypt_alloc, test_crypt_free };
    CHECK(pEnc(1, (LPCSTR)(uintptr_t)27, &val, 0x8000, &good_para, &encoded, &cb),
          "CryptEncodeObjectEx(valid pfnAlloc) succeeds");
    CHECK(g_alloc_calls == 1 && encoded != NULL && cb >= 3,
          "CryptEncodeObjectEx(valid pfnAlloc) invoked guest allocator");
    if (encoded) free(encoded);
}

/* ---- 3. CryptMsgOpenToEncode + CryptMsgUpdate (pfnStreamOutput) ---- */
typedef struct {
    DWORD cbContent;
    BOOL (WINAPI *pfnStreamOutput)(const void *, BYTE *, DWORD, BOOL);
    void *pvArg;
} TT_CMSG_STREAM_INFO;

static int g_cmsg_calls = 0;
static DWORD g_cmsg_bytes = 0;
static BOOL WINAPI test_cmsg_stream_out(const void *arg, BYTE *data, DWORD cb, BOOL final_flag)
{
    (void)arg; (void)data; (void)final_flag;
    g_cmsg_calls++;
    g_cmsg_bytes += cb;
    return TRUE;
}

static void test_crypt_cmsg_stream(HMODULE hCrypt)
{
    typedef void *(WINAPI *fn_OpenToEncode)(DWORD, DWORD, DWORD, const void *, LPCSTR, TT_CMSG_STREAM_INFO *);
    typedef BOOL  (WINAPI *fn_Update)(void *, const BYTE *, DWORD, BOOL);
    typedef BOOL  (WINAPI *fn_Close)(void *);
    fn_OpenToEncode pOpen = GPA(hCrypt, fn_OpenToEncode, "CryptMsgOpenToEncode");
    fn_Update pUpd = GPA(hCrypt, fn_Update, "CryptMsgUpdate");
    fn_Close pClose = GPA(hCrypt, fn_Close, "CryptMsgClose");
    CHECK(pOpen && pUpd && pClose, "CryptMsgOpenToEncode/Update/Close resolve");
    if (!pOpen || !pUpd || !pClose) return;

    const BYTE payload[] = "hello-stream";
    TT_CMSG_STREAM_INFO bad_si = { (DWORD)sizeof(payload),
                                   (BOOL (WINAPI *)(const void *, BYTE *, DWORD, BOOL))BAD_FN, NULL };
    void *h = pOpen(0x10001 /* PKCS_7_ASN_ENCODING | X509_ASN_ENCODING */, 0, 1 /* CMSG_DATA */, NULL, NULL, &bad_si);
    CHECK(h != NULL, "CryptMsgOpenToEncode(bad stream cb) opens handle");
    if (h) {
        SetLastError(0);
        CHECK(!pUpd(h, payload, (DWORD)sizeof(payload), TRUE),
              "CryptMsgUpdate(bad pfnStreamOutput) fails cleanly");
        CHECK(GetLastError() == 0xC0000005u, "CryptMsgUpdate(bad pfnStreamOutput) gle == STATUS_ACCESS_VIOLATION");
        pClose(h);
    }

    g_cmsg_calls = 0;
    g_cmsg_bytes = 0;
    TT_CMSG_STREAM_INFO good_si = { (DWORD)sizeof(payload), test_cmsg_stream_out, NULL };
    h = pOpen(0x10001, 0, 1, NULL, NULL, &good_si);
    CHECK(h != NULL, "CryptMsgOpenToEncode(valid stream cb) opens handle");
    if (h) {
        CHECK(pUpd(h, payload, (DWORD)sizeof(payload), TRUE), "CryptMsgUpdate(valid pfnStreamOutput) succeeds");
        CHECK(g_cmsg_calls >= 1 && g_cmsg_bytes >= sizeof(payload),
              "CryptMsgUpdate(valid pfnStreamOutput) delivered encoded bytes");
        pClose(h);
    }
}

/* ---- 4. CryptXmlEnumAlgorithmInfo ---- */
static int g_cxml_count = 0;
static BOOL WINAPI test_cxml_enum_cb(const void *info, void *arg)
{
    (void)info;
    int *cnt = (int *)arg;
    (*cnt)++;
    return (*cnt < 2) ? TRUE : FALSE;
}

static void test_cryptxml(void)
{
    HMODULE hXml = LoadLibraryW(L"cryptxml.dll");
    CHECK(hXml != NULL, "LoadLibraryW(cryptxml.dll)");
    if (!hXml) return;

    typedef HRESULT (WINAPI *fn_EnumAlg)(DWORD, DWORD, void *, void *);
    fn_EnumAlg pEnum = GPA(hXml, fn_EnumAlg, "CryptXmlEnumAlgorithmInfo");
    CHECK(pEnum != NULL, "CryptXmlEnumAlgorithmInfo resolves");
    if (!pEnum) return;

    CHECK(pEnum(0, 0, NULL, BAD_FN) == E_INVALIDARG, "CryptXmlEnumAlgorithmInfo(BAD_FN) == E_INVALIDARG");
    g_cxml_count = 0;
    CHECK(pEnum(0, 0, &g_cxml_count, (void *)test_cxml_enum_cb) == S_OK && g_cxml_count == 2,
          "CryptXmlEnumAlgorithmInfo valid callback succeeds");
}

/* ---- 5. CryptInstallCancelRetrieval (cryptnet) ---- */
static BOOL WINAPI test_cancel_cb(DWORD flags, void *arg)
{
    (void)flags; (void)arg;
    return FALSE;
}

static void test_cryptnet(void)
{
    HMODULE hNet = LoadLibraryW(L"cryptnet.dll");
    CHECK(hNet != NULL, "LoadLibraryW(cryptnet.dll)");
    if (!hNet) return;

    typedef BOOL (WINAPI *fn_Install)(void *, const void *, DWORD, void *);
    typedef BOOL (WINAPI *fn_Uninstall)(DWORD, void *);
    fn_Install pInst = GPA(hNet, fn_Install, "CryptInstallCancelRetrieval");
    fn_Uninstall pUninst = GPA(hNet, fn_Uninstall, "CryptUninstallCancelRetrieval");
    CHECK(pInst && pUninst, "CryptInstall/UninstallCancelRetrieval resolve");
    if (!pInst || !pUninst) return;

    SetLastError(0);
    CHECK(!pInst(BAD_FN, NULL, 0, NULL), "CryptInstallCancelRetrieval(BAD_FN) returns FALSE");
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "CryptInstallCancelRetrieval(BAD_FN) gle == INVALID_PARAMETER");

    CHECK(pInst((void *)test_cancel_cb, NULL, 0, NULL), "CryptInstallCancelRetrieval(valid) returns TRUE");
    CHECK(pUninst(0, NULL), "CryptUninstallCancelRetrieval returns TRUE");
}

/* ---- 6. SetupScanFileQueueW/A, SetupCommitFileQueueW, DriverStoreEnumDriverPackageW/A ---- */
static int g_scan_w_calls = 0;
static UINT WINAPI test_scan_cb_w(void *ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)notif; (void)p1; (void)p2;
    int *cnt = (int *)ctx;
    (*cnt)++;
    return 0;
}
static int g_scan_a_calls = 0;
static UINT WINAPI test_scan_cb_a(void *ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    (void)notif; (void)p1; (void)p2;
    int *cnt = (int *)ctx;
    (*cnt)++;
    return 0;
}
static BOOL WINAPI test_drv_enum_w(const WCHAR *inf, void *ctx)
{
    (void)inf; (void)ctx;
    return TRUE;
}
static BOOL WINAPI test_drv_enum_a(const char *inf, void *ctx)
{
    (void)inf; (void)ctx;
    return TRUE;
}

static void test_setupapi(void)
{
    HMODULE hSetup = LoadLibraryW(L"setupapi.dll");
    CHECK(hSetup != NULL, "LoadLibraryW(setupapi.dll)");
    if (!hSetup) return;

    typedef void *(WINAPI *fn_OpenQ)(void);
    typedef BOOL  (WINAPI *fn_CloseQ)(void *);
    typedef BOOL  (WINAPI *fn_QueueCopyW)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef BOOL  (WINAPI *fn_ScanW)(void *, DWORD, HWND, void *, void *, DWORD *);
    typedef BOOL  (WINAPI *fn_ScanA)(void *, DWORD, HWND, void *, void *, DWORD *);
    typedef BOOL  (WINAPI *fn_CommitW)(HWND, void *, void *, void *);
    typedef LONG  (WINAPI *fn_DrvEnumW)(void *, void *);
    typedef LONG  (WINAPI *fn_DrvEnumA)(void *, void *);

    fn_OpenQ pOpenQ = GPA(hSetup, fn_OpenQ, "SetupOpenFileQueue");
    fn_CloseQ pCloseQ = GPA(hSetup, fn_CloseQ, "SetupCloseFileQueue");
    fn_QueueCopyW pQueueCopyW = GPA(hSetup, fn_QueueCopyW, "SetupQueueCopyW");
    fn_ScanW pScanW = GPA(hSetup, fn_ScanW, "SetupScanFileQueueW");
    fn_ScanA pScanA = GPA(hSetup, fn_ScanA, "SetupScanFileQueueA");
    fn_CommitW pCommitW = GPA(hSetup, fn_CommitW, "SetupCommitFileQueueW");
    fn_DrvEnumW pDrvEnumW = GPA(hSetup, fn_DrvEnumW, "DriverStoreEnumDriverPackageW");
    fn_DrvEnumA pDrvEnumA = GPA(hSetup, fn_DrvEnumA, "DriverStoreEnumDriverPackageA");

    CHECK(pOpenQ && pCloseQ && pQueueCopyW && pScanW && pScanA && pCommitW, "setupapi queue funcs resolve");
    if (pOpenQ && pCloseQ && pQueueCopyW && pScanW && pScanA && pCommitW) {
        void *q = pOpenQ();
        CHECK(q != INVALID_HANDLE_VALUE && q != NULL, "SetupOpenFileQueue succeeds");
        if (q != INVALID_HANDLE_VALUE && q != NULL) {
            CHECK(pQueueCopyW(q, L"C:\\src", NULL, L"a.txt", NULL, NULL, L"C:\\dst", L"a.txt", 0),
                  "SetupQueueCopyW succeeds");
            DWORD res = 99;
            SetLastError(0);
            CHECK(!pScanW(q, 0x00000008 /* SPQ_SCAN_USE_CALLBACK */, NULL, BAD_FN, NULL, &res),
                  "SetupScanFileQueueW(BAD_FN) returns FALSE");
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetupScanFileQueueW(BAD_FN) gle == INVALID_PARAMETER");

            SetLastError(0);
            CHECK(!pScanA(q, 0x00000008, NULL, BAD_FN, NULL, &res),
                  "SetupScanFileQueueA(BAD_FN) returns FALSE");
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetupScanFileQueueA(BAD_FN) gle == INVALID_PARAMETER");

            SetLastError(0);
            CHECK(!pCommitW(NULL, q, BAD_FN, NULL), "SetupCommitFileQueueW(BAD_FN) returns FALSE");
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetupCommitFileQueueW(BAD_FN) gle == INVALID_PARAMETER");

            g_scan_w_calls = 0;
            CHECK(pScanW(q, 0x00000008, NULL, (void *)test_scan_cb_w, &g_scan_w_calls, &res) && g_scan_w_calls == 1,
                  "SetupScanFileQueueW(valid cb) invokes callback once");

            g_scan_a_calls = 0;
            CHECK(pScanA(q, 0x00000008, NULL, (void *)test_scan_cb_a, &g_scan_a_calls, &res) && g_scan_a_calls == 1,
                  "SetupScanFileQueueA(valid cb) invokes callback once");

            pCloseQ(q);
        }
    }

    CHECK(pDrvEnumW && pDrvEnumA, "DriverStoreEnumDriverPackageW/A resolve");
    if (pDrvEnumW && pDrvEnumA) {
        CHECK(pDrvEnumW(BAD_FN, NULL) == E_INVALIDARG, "DriverStoreEnumDriverPackageW(BAD_FN) == E_INVALIDARG");
        CHECK(pDrvEnumA(BAD_FN, NULL) == E_INVALIDARG, "DriverStoreEnumDriverPackageA(BAD_FN) == E_INVALIDARG");
        CHECK(pDrvEnumW((void *)test_drv_enum_w, NULL) == 0, "DriverStoreEnumDriverPackageW(valid) succeeds");
        CHECK(pDrvEnumA((void *)test_drv_enum_a, NULL) == 0, "DriverStoreEnumDriverPackageA(valid) succeeds");
    }
}

/* ---- 7. AuthzInitializeResourceManager / AuthzInitializeContextFromSid / AuthzFreeContext ---- */
typedef struct {
    void *Sid;
    DWORD Attributes;
} TT_SID_ATTR;

static int g_authz_compute_calls = 0;
static int g_authz_free_calls = 0;
static int g_authz_access_calls = 0;
static BYTE g_everyone_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };

static BOOL WINAPI test_authz_compute(HANDLE hctx, void *arg, TT_SID_ATTR **sa, DWORD *cnt,
                                      TT_SID_ATTR **rsa, DWORD *rcnt)
{
    (void)hctx; (void)arg;
    g_authz_compute_calls++;
    TT_SID_ATTR *arr = (TT_SID_ATTR *)malloc(sizeof(TT_SID_ATTR));
    if (!arr) return FALSE;
    arr[0].Sid = g_everyone_sid;
    arr[0].Attributes = 4 /* SE_GROUP_ENABLED */;
    *sa = arr;
    *cnt = 1;
    *rsa = NULL;
    *rcnt = 0;
    return TRUE;
}
static void WINAPI test_authz_free(TT_SID_ATTR *p)
{
    g_authz_free_calls++;
    free(p);
}
static BOOL WINAPI test_authz_access(HANDLE hctx, void *ace, void *args, BOOL *applicable)
{
    (void)hctx; (void)ace; (void)args;
    g_authz_access_calls++;
    *applicable = TRUE;
    return TRUE;
}

typedef struct {
    DWORD  DesiredAccess;
    void  *PrincipalSelfSid;
    void  *ObjectTypeList;
    DWORD  ObjectTypeListLength;
    void  *OptionalArguments;
} TT_AUTHZ_ACCESS_REQUEST;

typedef struct {
    DWORD  ResultListLength;
    DWORD *GrantedAccessMask;
    DWORD *SaclEvaluationResults;
    DWORD *Error;
} TT_AUTHZ_ACCESS_REPLY;

static void test_authz(void)
{
    HMODULE hAuthz = LoadLibraryW(L"authz.dll");
    CHECK(hAuthz != NULL, "LoadLibraryW(authz.dll)");
    if (!hAuthz) return;

    typedef BOOL (WINAPI *fn_InitRM)(DWORD, void *, void *, void *, LPCWSTR, HANDLE *);
    typedef BOOL (WINAPI *fn_FreeRM)(HANDLE);
    typedef BOOL (WINAPI *fn_InitCtxSid)(DWORD, void *, HANDLE, int64_t *, LUID, void *, HANDLE *);
    typedef BOOL (WINAPI *fn_FreeCtx)(HANDLE);
    typedef BOOL (WINAPI *fn_AccessCheck)(DWORD, HANDLE, TT_AUTHZ_ACCESS_REQUEST *, HANDLE,
                                          void *, void **, DWORD, TT_AUTHZ_ACCESS_REPLY *, HANDLE *);

    fn_InitRM pInitRM = GPA(hAuthz, fn_InitRM, "AuthzInitializeResourceManager");
    fn_FreeRM pFreeRM = GPA(hAuthz, fn_FreeRM, "AuthzFreeResourceManager");
    fn_InitCtxSid pInitCtx = GPA(hAuthz, fn_InitCtxSid, "AuthzInitializeContextFromSid");
    fn_FreeCtx pFreeCtx = GPA(hAuthz, fn_FreeCtx, "AuthzFreeContext");
    fn_AccessCheck pAccessCheck = GPA(hAuthz, fn_AccessCheck, "AuthzAccessCheck");
    CHECK(pInitRM && pFreeRM && pInitCtx && pFreeCtx && pAccessCheck, "authz funcs resolve");
    if (!pInitRM || !pFreeRM || !pInitCtx || !pFreeCtx || !pAccessCheck) return;

    HANDLE rm = NULL;
    SetLastError(0);
    CHECK(!pInitRM(0, BAD_FN, NULL, NULL, L"rm", &rm) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AuthzInitializeResourceManager(bad access_cb) -> INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!pInitRM(0, NULL, BAD_FN, NULL, L"rm", &rm) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AuthzInitializeResourceManager(bad compute_cb) -> INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!pInitRM(0, NULL, NULL, BAD_FN, L"rm", &rm) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AuthzInitializeResourceManager(bad free_cb) -> INVALID_PARAMETER");

    CHECK(pInitRM(0, (void *)test_authz_access, (void *)test_authz_compute, (void *)test_authz_free, L"rm", &rm) && rm != NULL,
          "AuthzInitializeResourceManager(valid callbacks) succeeds");
    if (rm) {
        g_authz_compute_calls = 0;
        g_authz_free_calls = 0;
        g_authz_access_calls = 0;
        LUID id = { 1, 0 };
        HANDLE ctx = NULL;
        CHECK(pInitCtx(0, g_everyone_sid, rm, NULL, id, NULL, &ctx) && ctx != NULL,
              "AuthzInitializeContextFromSid(valid compute cb) succeeds");
        CHECK(g_authz_compute_calls == 1, "Authz compute_dyn_groups callback ran once");
        if (ctx) {
            BYTE acl_buf[64];
            memset(acl_buf, 0, sizeof(acl_buf));
            PACL acl = (PACL)acl_buf;
            SECURITY_DESCRIPTOR sd;
            struct {
                ACE_HEADER hdr;
                DWORD mask;
                BYTE sid[12];
            } cb_ace;
            cb_ace.hdr.AceType = 9 /* ACCESS_ALLOWED_CALLBACK_ACE_TYPE */;
            cb_ace.hdr.AceFlags = 0;
            cb_ace.hdr.AceSize = (WORD)sizeof(cb_ace);
            cb_ace.mask = 0x1u;
            memcpy(cb_ace.sid, g_everyone_sid, sizeof(g_everyone_sid));
            if (InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION) &&
                AddAce(acl, ACL_REVISION, MAXDWORD, &cb_ace, sizeof(cb_ace)) &&
                InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
                SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE)) {
                TT_AUTHZ_ACCESS_REQUEST req = { 0x1u, NULL, NULL, 0, NULL };
                DWORD granted = 0, err = 99;
                TT_AUTHZ_ACCESS_REPLY rep = { 1, &granted, NULL, &err };
                CHECK(pAccessCheck(0, ctx, &req, NULL, &sd, NULL, 0, &rep, NULL),
                      "AuthzAccessCheck(callback ACE) succeeds");
                CHECK(g_authz_access_calls == 1 && granted == 0x1u && err == ERROR_SUCCESS,
                      "AuthzAccessCheck invoked access_check_cb and granted access");
            }
            CHECK(pFreeCtx(ctx), "AuthzFreeContext succeeds");
            CHECK(g_authz_free_calls == 1, "Authz free_dyn_groups callback ran once");
        }
        CHECK(pFreeRM(rm), "AuthzFreeResourceManager succeeds");
    }
}

/* ---- 8. shell32 CDefFolderMenu_Create2 + ole32 OleConvertIStorageToOLESTREAM ---- */
static void test_shell32_and_ole32(void)
{
    HMODULE hSh = LoadLibraryW(L"shell32.dll");
    if (hSh) {
        typedef HRESULT (WINAPI *fn_Create2)(const void *, HWND, UINT, const void **, void *, void *, UINT, const HANDLE *, void **);
        fn_Create2 pCreate2 = GPA(hSh, fn_Create2, "CDefFolderMenu_Create2");
        CHECK(pCreate2 != NULL, "CDefFolderMenu_Create2 resolves");
        if (pCreate2) {
            void *cm = NULL;
            CHECK(pCreate2(NULL, NULL, 0, NULL, NULL, BAD_FN, 0, NULL, &cm) == E_INVALIDARG && cm == NULL,
                  "CDefFolderMenu_Create2(BAD_FN) == E_INVALIDARG");
        }
    }

    HMODULE hOle = LoadLibraryW(L"ole32.dll");
    if (hOle) {
        typedef HRESULT (WINAPI *fn_Conv)(void *, void *);
        fn_Conv pConv = GPA(hOle, fn_Conv, "OleConvertIStorageToOLESTREAM");
        CHECK(pConv != NULL, "OleConvertIStorageToOLESTREAM resolves");
        if (pConv) {
            struct { void *Get; void *Put; } bad_vtbl = { BAD_FN, BAD_FN };
            struct { void *lpstbl; } bad_os = { &bad_vtbl };
            CHECK(pConv((void *)(uintptr_t)0x1234, &bad_os) == E_INVALIDARG,
                  "OleConvertIStorageToOLESTREAM(bad Put fn) == E_INVALIDARG");
        }
    }
}

int main(void)
{
    HMODULE hCrypt = LoadLibraryW(L"crypt32.dll");
    CHECK(hCrypt != NULL, "LoadLibraryW(crypt32.dll)");
    if (hCrypt) {
        test_crypt_enum_oid_info(hCrypt);
        test_crypt_encode_para(hCrypt);
        test_crypt_cmsg_stream(hCrypt);
    }
    test_cryptxml();
    test_cryptnet();
    test_setupapi();
    test_authz();
    test_shell32_and_ole32();

    printf("wave_1176_callback_probe_appcall_1: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("WAVE_1176 OK\n");
        return 0;
    }
    return 1;
}
