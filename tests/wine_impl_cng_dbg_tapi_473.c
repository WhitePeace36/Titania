/* Comprehensive tests for Topic 473:
 * 100% Wine .spec + real Windows parity for bcrypt.dll (62), ncrypt.dll (138),
 * dbghelp.dll (215+), and tapi32.dll (183). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_fail++; \
    } \
} while (0)

/* Walk the in-memory PE Export Address Table (EAT) of an HMODULE */
static DWORD count_eat_exports(HMODULE mod, const char **required, size_t nreq)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE);
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    CHECK(nt->Signature == IMAGE_NT_SIGNATURE);
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    CHECK(dd->VirtualAddress != 0 && dd->Size != 0);
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);

    for (size_t r = 0; r < nreq; r++) {
        int found = 0;
        for (DWORD i = 0; i < ed->NumberOfNames; i++) {
            const char *nm = (const char *)(base + names[i]);
            if (strcmp(nm, required[r]) == 0) { found = 1; break; }
        }
        if (!found) {
            fprintf(stderr, "FAIL EAT missing export: %s\n", required[r]);
            g_fail++;
        }
        if (!GetProcAddress(mod, required[r])) {
            fprintf(stderr, "FAIL GetProcAddress missing: %s\n", required[r]);
            g_fail++;
        }
    }
    return ed->NumberOfNames;
}

/* ---- 1. bcrypt.dll tests ---- */
typedef struct { LPWSTR pszProviderName; } T_BCRYPT_PROVIDER_NAME;
typedef struct { ULONG cItems; LPWSTR *rgpszItems; } T_CRYPT_STR_LIST;
typedef struct { ULONG dwFlags; ULONG dwReserved; } T_CRYPT_CTX_CFG;
typedef struct { LPWSTR pszImage; ULONG cInterfaces; void **rgpInterfaces; } T_CRYPT_IMAGE_REG;
typedef struct { ULONG cAliases; LPWSTR *rgpszAliases; T_CRYPT_IMAGE_REG *pUM; T_CRYPT_IMAGE_REG *pKM; } T_CRYPT_PROV_REG;
typedef struct { LPWSTR pszImage; ULONG dwFlags; } T_CRYPT_IMAGE_REF;
typedef struct { ULONG dwInterface; LPWSTR pszFunction; LPWSTR pszProvider; ULONG cProps; void **rgpProps; T_CRYPT_IMAGE_REF *pUM; T_CRYPT_IMAGE_REF *pKM; } T_CRYPT_PROV_REF;
typedef struct { ULONG cProviders; T_CRYPT_PROV_REF **rgpProviders; } T_CRYPT_PROV_REFS;

static void test_bcrypt(void)
{
    HMODULE m = LoadLibraryA("bcrypt.dll");
    CHECK(m != NULL);
    if (!m) return;

    const char *req[] = {
        "BCryptEnumProviders", "BCryptEnumRegisteredProviders", "BCryptQueryProviderRegistration",
        "BCryptCreateContext", "BCryptDeleteContext", "BCryptEnumContexts",
        "BCryptConfigureContext", "BCryptQueryContextConfiguration",
        "BCryptConfigureContextFunction", "BCryptQueryContextFunctionConfiguration",
        "BCryptEnumContextFunctionProviders", "BCryptSetContextFunctionProperty",
        "BCryptQueryContextFunctionProperty", "BCryptResolveProviders",
        "BCryptRegisterConfigChangeNotify", "BCryptUnregisterConfigChangeNotify",
        "BCryptSetAuditingInterface",
        "GetAsymmetricEncryptionInterface", "GetCipherInterface", "GetHashInterface",
        "GetRngInterface", "GetSecretAgreementInterface", "GetSignatureInterface"
    };
    DWORD n = count_eat_exports(m, req, sizeof(req) / sizeof(req[0]));
    CHECK(n >= 62);

    typedef LONG (WINAPI *fn_FreeBuf)(void *);
    typedef LONG (WINAPI *fn_EnumProv)(LPCWSTR, ULONG *, T_BCRYPT_PROVIDER_NAME **, ULONG);
    typedef LONG (WINAPI *fn_EnumRegProv)(ULONG *, T_CRYPT_STR_LIST **);
    typedef LONG (WINAPI *fn_QueryProvReg)(LPCWSTR, ULONG, ULONG, ULONG *, T_CRYPT_PROV_REG **);
    typedef LONG (WINAPI *fn_CreateCtx)(ULONG, LPCWSTR, T_CRYPT_CTX_CFG *);
    typedef LONG (WINAPI *fn_DeleteCtx)(ULONG, LPCWSTR);
    typedef LONG (WINAPI *fn_EnumCtx)(ULONG, ULONG *, T_CRYPT_STR_LIST **);
    typedef LONG (WINAPI *fn_CfgCtx)(ULONG, LPCWSTR, T_CRYPT_CTX_CFG *);
    typedef LONG (WINAPI *fn_QueryCtxCfg)(ULONG, LPCWSTR, ULONG *, T_CRYPT_CTX_CFG **);
    typedef LONG (WINAPI *fn_AddCtxFn)(ULONG, LPCWSTR, ULONG, LPCWSTR, ULONG);
    typedef LONG (WINAPI *fn_CfgCtxFn)(ULONG, LPCWSTR, ULONG, LPCWSTR, T_CRYPT_CTX_CFG *);
    typedef LONG (WINAPI *fn_QueryCtxFnCfg)(ULONG, LPCWSTR, ULONG, LPCWSTR, ULONG *, T_CRYPT_CTX_CFG **);
    typedef LONG (WINAPI *fn_EnumCtxFnProv)(ULONG, LPCWSTR, ULONG, LPCWSTR, ULONG *, T_CRYPT_STR_LIST **);
    typedef LONG (WINAPI *fn_SetProp)(ULONG, LPCWSTR, ULONG, LPCWSTR, LPCWSTR, ULONG, BYTE *);
    typedef LONG (WINAPI *fn_QueryProp)(ULONG, LPCWSTR, ULONG, LPCWSTR, LPCWSTR, ULONG *, BYTE **);
    typedef LONG (WINAPI *fn_Resolve)(LPCWSTR, ULONG, LPCWSTR, LPCWSTR, ULONG, ULONG, ULONG *, T_CRYPT_PROV_REFS **);
    typedef LONG (WINAPI *fn_RegNotify)(HANDLE *);
    typedef LONG (WINAPI *fn_UnregNotify)(HANDLE);
    typedef LONG (WINAPI *fn_GetRngIf)(LPCWSTR, void **, ULONG);

    fn_FreeBuf pFree = (fn_FreeBuf)GetProcAddress(m, "BCryptFreeBuffer");
    fn_EnumProv pEnumProv = (fn_EnumProv)GetProcAddress(m, "BCryptEnumProviders");
    fn_EnumRegProv pEnumReg = (fn_EnumRegProv)GetProcAddress(m, "BCryptEnumRegisteredProviders");
    fn_QueryProvReg pQueryProv = (fn_QueryProvReg)GetProcAddress(m, "BCryptQueryProviderRegistration");
    fn_CreateCtx pCreateCtx = (fn_CreateCtx)GetProcAddress(m, "BCryptCreateContext");
    fn_DeleteCtx pDeleteCtx = (fn_DeleteCtx)GetProcAddress(m, "BCryptDeleteContext");
    fn_EnumCtx pEnumCtx = (fn_EnumCtx)GetProcAddress(m, "BCryptEnumContexts");
    fn_CfgCtx pCfgCtx = (fn_CfgCtx)GetProcAddress(m, "BCryptConfigureContext");
    fn_QueryCtxCfg pQueryCtx = (fn_QueryCtxCfg)GetProcAddress(m, "BCryptQueryContextConfiguration");
    fn_AddCtxFn pAddFn = (fn_AddCtxFn)GetProcAddress(m, "BCryptAddContextFunction");
    fn_CfgCtxFn pCfgFn = (fn_CfgCtxFn)GetProcAddress(m, "BCryptConfigureContextFunction");
    fn_QueryCtxFnCfg pQueryFn = (fn_QueryCtxFnCfg)GetProcAddress(m, "BCryptQueryContextFunctionConfiguration");
    fn_EnumCtxFnProv pEnumFnProv = (fn_EnumCtxFnProv)GetProcAddress(m, "BCryptEnumContextFunctionProviders");
    fn_SetProp pSetProp = (fn_SetProp)GetProcAddress(m, "BCryptSetContextFunctionProperty");
    fn_QueryProp pQueryProp = (fn_QueryProp)GetProcAddress(m, "BCryptQueryContextFunctionProperty");
    fn_Resolve pResolve = (fn_Resolve)GetProcAddress(m, "BCryptResolveProviders");
    fn_RegNotify pRegNotify = (fn_RegNotify)GetProcAddress(m, "BCryptRegisterConfigChangeNotify");
    fn_UnregNotify pUnregNotify = (fn_UnregNotify)GetProcAddress(m, "BCryptUnregisterConfigChangeNotify");
    fn_GetRngIf pGetRngIf = (fn_GetRngIf)GetProcAddress(m, "GetRngInterface");

    /* BCryptEnumProviders */
    ULONG cnt = 0;
    T_BCRYPT_PROVIDER_NAME *plist = NULL;
    CHECK(pEnumProv(L"AES", &cnt, &plist, 0) == 0);
    CHECK(cnt == 1 && plist && wcscmp(plist[0].pszProviderName, L"Microsoft Primitive Provider") == 0);
    pFree(plist);
    CHECK(pEnumProv(L"NO_SUCH_ALG_XYZ", &cnt, &plist, 0) == (LONG)0xC0000225u);
    CHECK(pEnumProv(L"AES", (ULONG *)0x1234, &plist, 0) == (LONG)0xC000000Du);

    /* BCryptEnumRegisteredProviders + BCryptQueryProviderRegistration */
    ULONG cb = 0;
    T_CRYPT_STR_LIST *regp = NULL;
    CHECK(pEnumReg(&cb, &regp) == 0);
    CHECK(regp && regp->cItems >= 2 && cb > sizeof(*regp));
    pFree(regp);

    cb = 0;
    T_CRYPT_PROV_REG *preg = NULL;
    CHECK(pQueryProv(L"Microsoft Primitive Provider", 1 /* CRYPT_UM */, 0, &cb, &preg) == 0);
    CHECK(preg && preg->pUM && preg->pUM->pszImage && wcscmp(preg->pUM->pszImage, L"bcryptprimitives.dll") == 0);
    pFree(preg);

    /* Change notify + CreateContext/Configure/Query/Property/Resolve/Delete */
    HANDLE hEv = NULL;
    CHECK(pRegNotify(&hEv) == 0 && hEv != NULL);
    CHECK(WaitForSingleObject(hEv, 0) == WAIT_TIMEOUT);

    T_CRYPT_CTX_CFG ccfg = { 0x11, 0 };
    CHECK(pCreateCtx(1, L"TestCtx473", &ccfg) == 0);
    CHECK(WaitForSingleObject(hEv, 0) == WAIT_OBJECT_0);
    CHECK(pCreateCtx(1, L"TestCtx473", &ccfg) == (LONG)0xC0000035u);

    cb = 0;
    T_CRYPT_STR_LIST *ctxs = NULL;
    CHECK(pEnumCtx(1, &cb, &ctxs) == 0 && ctxs);
    int saw_ctx = 0;
    for (ULONG i = 0; i < ctxs->cItems; i++)
        if (wcscmp(ctxs->rgpszItems[i], L"TestCtx473") == 0) saw_ctx = 1;
    CHECK(saw_ctx == 1);
    pFree(ctxs);

    ccfg.dwFlags = 0x22;
    CHECK(pCfgCtx(1, L"TestCtx473", &ccfg) == 0);
    cb = 0; T_CRYPT_CTX_CFG *qcfg = NULL;
    CHECK(pQueryCtx(1, L"TestCtx473", &cb, &qcfg) == 0 && qcfg && qcfg->dwFlags == 0x22);
    pFree(qcfg);

    CHECK(pAddFn(1, L"TestCtx473", 1 /* CIPHER */, L"AES", 0) == 0);
    T_CRYPT_CTX_CFG fcfg = { 0x33, 0 };
    CHECK(pCfgFn(1, L"TestCtx473", 1, L"AES", &fcfg) == 0);
    cb = 0; T_CRYPT_CTX_CFG *qfcfg = NULL;
    CHECK(pQueryFn(1, L"TestCtx473", 1, L"AES", &cb, &qfcfg) == 0 && qfcfg && qfcfg->dwFlags == 0x33);
    pFree(qfcfg);

    BYTE prop_in[6] = { 1, 2, 3, 4, 5, 6 };
    CHECK(pSetProp(1, L"TestCtx473", 1, L"AES", L"CustomProp", sizeof(prop_in), prop_in) == 0);
    BYTE small_buf[2];
    BYTE *pbuf = small_buf;
    cb = sizeof(small_buf);
    CHECK(pQueryProp(1, L"TestCtx473", 1, L"AES", L"CustomProp", &cb, &pbuf) == (LONG)0xC0000023u && cb == 6);
    BYTE *alloc_prop = NULL; cb = 0;
    CHECK(pQueryProp(1, L"TestCtx473", 1, L"AES", L"CustomProp", &cb, &alloc_prop) == 0 && cb == 6 && memcmp(alloc_prop, prop_in, 6) == 0);
    pFree(alloc_prop);

    cb = 0; T_CRYPT_STR_LIST *fprovs = NULL;
    CHECK(pEnumFnProv(1, L"TestCtx473", 1, L"AES", &cb, &fprovs) == 0 && fprovs && fprovs->cItems == 1);
    pFree(fprovs);

    cb = 0; T_CRYPT_PROV_REFS *refs = NULL;
    CHECK(pResolve(L"Default", 1, L"AES", NULL, 1, 0, &cb, &refs) == 0 && refs && refs->cProviders >= 1);
    CHECK(wcscmp(refs->rgpProviders[0]->pszFunction, L"AES") == 0);
    pFree(refs);

    CHECK(pDeleteCtx(1, L"TestCtx473") == 0);
    CHECK(pDeleteCtx(1, L"TestCtx473") == (LONG)0xC0000225u);
    CHECK(pUnregNotify(hEv) == 0);

    void *tbl = (void *)0xdead;   /* Win11 26100: the primitive provider's RNG function table */
    CHECK(pGetRngIf(L"Microsoft Primitive Provider", &tbl, 0) == 0 && tbl != NULL && tbl != (void *)0xdead);
}

/* ---- 2. ncrypt.dll (DPAPI-NG + KeyProtector + Ssl*) tests ---- */
typedef struct {
    BYTE *buf;
    SIZE_T len;
    int final_seen;
} stream_acc_t;

static LONG WINAPI test_stream_cb(void *ctx, const BYTE *data, SIZE_T cb, BOOL is_final)
{
    stream_acc_t *a = (stream_acc_t *)ctx;
    if (cb > 0) {
        a->buf = (BYTE *)realloc(a->buf, a->len + cb);
        memcpy(a->buf + a->len, data, cb);
        a->len += cb;
    }
    if (is_final) a->final_seen = 1;
    return 0;
}

typedef struct { LONG (WINAPI *cb)(void *, const BYTE *, SIZE_T, BOOL); void *ctx; } T_STREAM_INFO;
typedef struct {
    DWORD dwProtocol, dwCipherSuite, dwBaseCipherSuite;
    WCHAR szCipherSuite[64], szCipher[64];
    DWORD dwCipherLen, dwCipherBlockLen;
    WCHAR szHash[64]; DWORD dwHashLen;
    WCHAR szExchange[64]; DWORD dwMinExch, dwMaxExch;
    WCHAR szCert[64]; DWORD dwKeyType;
} T_SSL_SUITE;
typedef struct { DWORD cbLength, dwHeaderLen, dwFixedLength, dwMaxCipherLen, dwTrailerLen; } T_SSL_LENGTHS;
typedef struct { WCHAR szCurveName[64]; DWORD dwCurveId, dwCurveType, dwFlags; } T_SSL_CURVE;
typedef struct { ULONG cbBuffer, BufferType; void *pvBuffer; } T_NC_BUF;
typedef struct { ULONG ulVersion, cBuffers; T_NC_BUF *pBuffers; } T_NC_BUFDESC;

static void test_ncrypt(void)
{
    HMODULE m = LoadLibraryA("ncrypt.dll");
    CHECK(m != NULL);
    if (!m) return;

    const char *req[] = {
        "BCryptEnumProviders", "BCryptResolveProviders", "BCryptCreateContext",
        "GetIsolationServerInterface", "GetKeyStorageInterface", "GetSChannelInterface",
        "NCryptSetAuditingInterface",
        "NCryptCreateProtectionDescriptor", "NCryptCloseProtectionDescriptor",
        "NCryptGetProtectionDescriptorInfo", "NCryptProtectSecret", "NCryptUnprotectSecret",
        "NCryptRegisterProtectionDescriptorName", "NCryptQueryProtectionDescriptorName",
        "NCryptStreamOpenToProtect", "NCryptStreamOpenToUnprotect", "NCryptStreamOpenToUnprotectEx",
        "NCryptStreamUpdate", "NCryptStreamClose",
        "NCryptOpenKeyProtector", "NCryptCloseKeyProtector", "NCryptDuplicateKeyProtectorHandle",
        "NCryptProtectKey", "NCryptUnprotectKey",
        "SslOpenProvider", "SslFreeObject", "SslFreeBuffer",
        "SslIncrementProviderReferenceCount", "SslDecrementProviderReferenceCount",
        "SslEnumProtocolProviders", "SslEnumCipherSuites", "SslEnumEccCurves",
        "SslLookupCipherSuiteInfo", "SslLookupCipherLengths", "SslGetCipherSuitePRFHashAlgorithm",
        "SslGetProviderProperty", "SslGetKeyProperty", "SslOpenPrivateKey", "SslCreateEphemeralKey",
        "SslCreateHandshakeHash", "SslHashHandshake", "SslComputeSessionHash", "SslComputeFinishedHash",
        "SslCreateClientAuthHash", "SslComputeClientAuthHash",
        "SslGeneratePreMasterKey", "SslGenerateMasterKey", "SslImportMasterKey", "SslGenerateSessionKeys",
        "SslExportKey", "SslImportKey", "SslEncryptPacket", "SslDecryptPacket",
        "SslSignHash", "SslVerifySignature", "SslExportKeyingMaterial", "SslComputeEapKeyBlock",
        "SslChangeNotify"
    };
    DWORD n = count_eat_exports(m, req, sizeof(req) / sizeof(req[0]));
    CHECK(n >= 138);

    /* DPAPI-NG Descriptor Name + ProtectSecret / UnprotectSecret */
    typedef LONG (WINAPI *fn_RegDesc)(LPCWSTR, LPCWSTR, DWORD);
    typedef LONG (WINAPI *fn_QryDesc)(LPCWSTR, LPWSTR, SIZE_T *, DWORD);
    typedef LONG (WINAPI *fn_CreateDesc)(LPCWSTR, DWORD, void **);
    typedef LONG (WINAPI *fn_CloseDesc)(void *);
    typedef LONG (WINAPI *fn_GetDescInfo)(void *, const void *, DWORD, void **);
    typedef LONG (WINAPI *fn_ProtSec)(void *, DWORD, const BYTE *, ULONG, const void *, HWND, BYTE **, ULONG *);
    typedef LONG (WINAPI *fn_UnprotSec)(void **, DWORD, const BYTE *, ULONG, const void *, HWND, BYTE **, ULONG *);
    typedef LONG (WINAPI *fn_StreamProt)(void *, DWORD, HWND, T_STREAM_INFO *, void **);
    typedef LONG (WINAPI *fn_StreamUnprot)(T_STREAM_INFO *, DWORD, HWND, void **);
    typedef LONG (WINAPI *fn_StreamUpd)(void *, const BYTE *, SIZE_T, BOOL);
    typedef LONG (WINAPI *fn_StreamCls)(void *);
    typedef LONG (WINAPI *fn_OpenKP)(LPCWSTR, DWORD, void **);
    typedef LONG (WINAPI *fn_DupKP)(void *, void **, DWORD);
    typedef LONG (WINAPI *fn_CloseKP)(void *);
    typedef LONG (WINAPI *fn_ProtKey)(void *, const BYTE *, ULONG, DWORD, BYTE *, ULONG, ULONG *, void *);
    typedef LONG (WINAPI *fn_UnprotKey)(void *, const BYTE *, ULONG, DWORD, BYTE *, ULONG, ULONG *);

    fn_RegDesc pRegDesc = (fn_RegDesc)GetProcAddress(m, "NCryptRegisterProtectionDescriptorName");
    fn_QryDesc pQryDesc = (fn_QryDesc)GetProcAddress(m, "NCryptQueryProtectionDescriptorName");
    fn_CreateDesc pCreateDesc = (fn_CreateDesc)GetProcAddress(m, "NCryptCreateProtectionDescriptor");
    fn_CloseDesc pCloseDesc = (fn_CloseDesc)GetProcAddress(m, "NCryptCloseProtectionDescriptor");
    fn_GetDescInfo pGetDescInfo = (fn_GetDescInfo)GetProcAddress(m, "NCryptGetProtectionDescriptorInfo");
    fn_ProtSec pProtSec = (fn_ProtSec)GetProcAddress(m, "NCryptProtectSecret");
    fn_UnprotSec pUnprotSec = (fn_UnprotSec)GetProcAddress(m, "NCryptUnprotectSecret");
    fn_StreamProt pStreamProt = (fn_StreamProt)GetProcAddress(m, "NCryptStreamOpenToProtect");
    fn_StreamUnprot pStreamUnprot = (fn_StreamUnprot)GetProcAddress(m, "NCryptStreamOpenToUnprotect");
    fn_StreamUnprot pStreamUnprotEx = (fn_StreamUnprot)GetProcAddress(m, "NCryptStreamOpenToUnprotectEx");
    fn_StreamUpd pStreamUpd = (fn_StreamUpd)GetProcAddress(m, "NCryptStreamUpdate");
    fn_StreamCls pStreamCls = (fn_StreamCls)GetProcAddress(m, "NCryptStreamClose");
    fn_OpenKP pOpenKP = (fn_OpenKP)GetProcAddress(m, "NCryptOpenKeyProtector");
    fn_DupKP pDupKP = (fn_DupKP)GetProcAddress(m, "NCryptDuplicateKeyProtectorHandle");
    fn_CloseKP pCloseKP = (fn_CloseKP)GetProcAddress(m, "NCryptCloseKeyProtector");
    fn_ProtKey pProtKey = (fn_ProtKey)GetProcAddress(m, "NCryptProtectKey");
    fn_UnprotKey pUnprotKey = (fn_UnprotKey)GetProcAddress(m, "NCryptUnprotectKey");

    CHECK(pRegDesc(L"MyRule473", L"LOCAL=user", 0) == 0);
    SIZE_T cch = 0;
    CHECK(pQryDesc(L"MyRule473", NULL, &cch, 0) == 0 && cch == 11);
    WCHAR rbuf[32] = {0};
    SIZE_T tiny = 2;
    CHECK(pQryDesc(L"MyRule473", rbuf, &tiny, 0) == (LONG)0x80090028u && tiny == 11);
    CHECK(pQryDesc(L"MyRule473", rbuf, &cch, 0) == 0 && wcscmp(rbuf, L"LOCAL=user") == 0);

    void *hDesc = NULL;
    CHECK(pCreateDesc(L"MyRule473", 1 /* NCRYPT_NAMED_DESCRIPTOR_FLAG */, &hDesc) == 0 && hDesc != NULL);
    LPWSTR info_str = NULL;
    CHECK(pGetDescInfo(hDesc, NULL, 1, (void **)&info_str) == 0 && info_str && wcscmp(info_str, L"LOCAL=user") == 0);
    LocalFree(info_str);

    const BYTE secret[] = "TopSecretDPAPI-NG-Payload-473!";
    BYTE *blob = NULL; ULONG cb_blob = 0;
    CHECK(pProtSec(hDesc, 0x40, secret, sizeof(secret), NULL, NULL, &blob, &cb_blob) == 0 && blob && cb_blob > sizeof(secret));

    void *hDescOut = NULL;
    BYTE *plain = NULL; ULONG cb_plain = 0;
    CHECK(pUnprotSec(&hDescOut, 0x40, blob, cb_blob, NULL, NULL, &plain, &cb_plain) == 0);
    CHECK(cb_plain == sizeof(secret) && memcmp(plain, secret, sizeof(secret)) == 0 && hDescOut != NULL);
    LocalFree(plain);
    CHECK(pCloseDesc(hDescOut) == 0);

    /* Tamper detection + NCRYPT_UNPROTECT_NO_DECRYPT (M7) */
    void *hDescNoDec = NULL;
    CHECK(pUnprotSec(&hDescNoDec, 0x41 /* SILENT | NO_DECRYPT */, blob, cb_blob, NULL, NULL, NULL, NULL) == 0 && hDescNoDec != NULL);
    LPWSTR info_nd = NULL;
    CHECK(pGetDescInfo(hDescNoDec, NULL, 1, (void **)&info_nd) == 0 && info_nd && wcscmp(info_nd, L"LOCAL=user") == 0);
    LocalFree(info_nd);
    CHECK(pCloseDesc(hDescNoDec) == 0);

    blob[cb_blob - 1] ^= 0xFF;
    CHECK(pUnprotSec(NULL, 0x40, blob, cb_blob, NULL, NULL, &plain, &cb_plain) == (LONG)0x80090005u);
    LocalFree(blob);

    /* DPAPI-NG Streaming Protect -> Unprotect & UnprotectEx */
    stream_acc_t enc_acc = {0}, dec_acc = {0}, dec_acc2 = {0};
    T_STREAM_INFO si_enc = { test_stream_cb, &enc_acc };
    void *hs = NULL;
    CHECK(pStreamProt(hDesc, 0x40, NULL, &si_enc, &hs) == 0 && hs != NULL);
    CHECK(pStreamUpd(hs, secret, 10, FALSE) == 0);
    CHECK(pStreamUpd(hs, secret + 10, sizeof(secret) - 10, TRUE) == 0);
    CHECK(pStreamCls(hs) == 0 && enc_acc.final_seen && enc_acc.len > sizeof(secret));

    T_STREAM_INFO si_dec = { test_stream_cb, &dec_acc };
    CHECK(pStreamUnprot(&si_dec, 0x40, NULL, &hs) == 0);
    CHECK(pStreamUpd(hs, enc_acc.buf, enc_acc.len / 2, FALSE) == 0);
    CHECK(pStreamUpd(hs, enc_acc.buf + enc_acc.len / 2, enc_acc.len - enc_acc.len / 2, TRUE) == 0);
    CHECK(pStreamCls(hs) == 0 && dec_acc.final_seen && dec_acc.len == sizeof(secret) && memcmp(dec_acc.buf, secret, sizeof(secret)) == 0);

    T_STREAM_INFO si_dec2 = { test_stream_cb, &dec_acc2 };
    CHECK(pStreamUnprotEx(&si_dec2, 0x40, NULL, &hs) == 0);
    CHECK(pStreamUpd(hs, enc_acc.buf, enc_acc.len, TRUE) == 0);
    CHECK(pStreamCls(hs) == 0 && dec_acc2.len == sizeof(secret) && memcmp(dec_acc2.buf, secret, sizeof(secret)) == 0);
    free(enc_acc.buf); free(dec_acc.buf); free(dec_acc2.buf);
    CHECK(pCloseDesc(hDesc) == 0);
    CHECK(pRegDesc(L"MyRule473", NULL, 0) == 0);

    /* Key Protector */
    void *hKP = NULL, *hKP2 = NULL;
    CHECK(pOpenKP(L"LOCAL=user", 0, &hKP) == 0 && hKP);
    CHECK(pDupKP(hKP, &hKP2, 0) == 0 && hKP2);
    BYTE kraw[32] = { 0x42, 0x11, 0x99, 0xAB };
    ULONG ksz = 0;
    CHECK(pProtKey(hKP, kraw, sizeof(kraw), 0, NULL, 0, &ksz, NULL) == 0 && ksz > sizeof(kraw));
    BYTE *ksealed = (BYTE *)malloc(ksz);
    CHECK(pProtKey(hKP, kraw, sizeof(kraw), 0, ksealed, ksz, &ksz, NULL) == 0);
    ULONG koutsz = 0;
    CHECK(pUnprotKey(hKP2, ksealed, ksz, 0, NULL, 0, &koutsz) == 0 && koutsz == sizeof(kraw));
    BYTE kplain[32] = {0};
    CHECK(pUnprotKey(hKP2, ksealed, ksz, 0, kplain, sizeof(kplain), &koutsz) == 0 && memcmp(kplain, kraw, sizeof(kraw)) == 0);
    free(ksealed);
    CHECK(pCloseKP(hKP) == 0 && pCloseKP(hKP2) == 0);

    /* CNG Ssl* Provider round-trip */
    typedef LONG (WINAPI *fn_SslOpen)(ULONG_PTR *, LPCWSTR, DWORD);
    typedef LONG (WINAPI *fn_SslFreeObj)(ULONG_PTR, DWORD);
    typedef LONG (WINAPI *fn_SslFreeBuf)(void *);
    typedef LONG (WINAPI *fn_SslEnumProv)(DWORD *, void **, DWORD);
    typedef LONG (WINAPI *fn_SslEnumSuites)(ULONG_PTR, ULONG_PTR, T_SSL_SUITE **, void **, DWORD);
    typedef LONG (WINAPI *fn_SslEnumCurves)(ULONG_PTR, DWORD *, T_SSL_CURVE **, DWORD);
    typedef LONG (WINAPI *fn_SslLookupSuite)(ULONG_PTR, DWORD, DWORD, DWORD, T_SSL_SUITE *, DWORD);
    typedef LONG (WINAPI *fn_SslLookupLen)(ULONG_PTR, DWORD, DWORD, DWORD, T_SSL_LENGTHS *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_SslPrfHash)(ULONG_PTR, DWORD, DWORD, DWORD, WCHAR *, DWORD);
    typedef LONG (WINAPI *fn_SslCreateHash)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD);
    typedef LONG (WINAPI *fn_SslHashHs)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_SslCompSess)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_SslCompFin)(ULONG_PTR, ULONG_PTR, ULONG_PTR, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_SslCreateEph)(ULONG_PTR, ULONG_PTR *, DWORD, DWORD, DWORD, DWORD, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_SslGenMaster)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR *, DWORD, DWORD, T_NC_BUFDESC *, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_SslGenSess)(ULONG_PTR, ULONG_PTR, ULONG_PTR *, ULONG_PTR *, T_NC_BUFDESC *, DWORD);
    typedef LONG (WINAPI *fn_SslEnc)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, ULONGLONG, DWORD, DWORD);
    typedef LONG (WINAPI *fn_SslDec)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, ULONGLONG, DWORD);
    typedef LONG (WINAPI *fn_SslSign)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *fn_SslVerify)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_SslEkm)(ULONG_PTR, ULONG_PTR, char *, BYTE *, DWORD, BYTE *, WORD, BYTE *, DWORD, DWORD);
    typedef LONG (WINAPI *fn_SslEap)(ULONG_PTR, ULONG_PTR, BYTE *, DWORD, BYTE *, DWORD, DWORD *, DWORD);

    fn_SslOpen pSslOpen = (fn_SslOpen)GetProcAddress(m, "SslOpenProvider");
    fn_SslFreeObj pSslFreeObj = (fn_SslFreeObj)GetProcAddress(m, "SslFreeObject");
    fn_SslFreeBuf pSslFreeBuf = (fn_SslFreeBuf)GetProcAddress(m, "SslFreeBuffer");
    fn_SslEnumProv pSslEnumProv = (fn_SslEnumProv)GetProcAddress(m, "SslEnumProtocolProviders");
    fn_SslEnumSuites pSslEnumSuites = (fn_SslEnumSuites)GetProcAddress(m, "SslEnumCipherSuites");
    fn_SslEnumCurves pSslEnumCurves = (fn_SslEnumCurves)GetProcAddress(m, "SslEnumEccCurves");
    fn_SslLookupSuite pSslLookupSuite = (fn_SslLookupSuite)GetProcAddress(m, "SslLookupCipherSuiteInfo");
    fn_SslLookupLen pSslLookupLen = (fn_SslLookupLen)GetProcAddress(m, "SslLookupCipherLengths");
    fn_SslPrfHash pSslPrfHash = (fn_SslPrfHash)GetProcAddress(m, "SslGetCipherSuitePRFHashAlgorithm");
    fn_SslCreateHash pSslCreateHash = (fn_SslCreateHash)GetProcAddress(m, "SslCreateHandshakeHash");
    fn_SslHashHs pSslHashHs = (fn_SslHashHs)GetProcAddress(m, "SslHashHandshake");
    fn_SslCompSess pSslCompSess = (fn_SslCompSess)GetProcAddress(m, "SslComputeSessionHash");
    fn_SslCompFin pSslCompFin = (fn_SslCompFin)GetProcAddress(m, "SslComputeFinishedHash");
    fn_SslCreateEph pSslCreateEph = (fn_SslCreateEph)GetProcAddress(m, "SslCreateEphemeralKey");
    fn_SslGenMaster pSslGenMaster = (fn_SslGenMaster)GetProcAddress(m, "SslGenerateMasterKey");
    fn_SslGenSess pSslGenSess = (fn_SslGenSess)GetProcAddress(m, "SslGenerateSessionKeys");
    fn_SslEnc pSslEnc = (fn_SslEnc)GetProcAddress(m, "SslEncryptPacket");
    fn_SslDec pSslDec = (fn_SslDec)GetProcAddress(m, "SslDecryptPacket");
    fn_SslSign pSslSign = (fn_SslSign)GetProcAddress(m, "SslSignHash");
    fn_SslVerify pSslVerify = (fn_SslVerify)GetProcAddress(m, "SslVerifySignature");
    fn_SslEkm pSslEkm = (fn_SslEkm)GetProcAddress(m, "SslExportKeyingMaterial");
    fn_SslEap pSslEap = (fn_SslEap)GetProcAddress(m, "SslComputeEapKeyBlock");

    DWORD pcnt = 0; void *plist = NULL;
    CHECK(pSslEnumProv(&pcnt, &plist, 0) == 0 && pcnt == 1 && plist != NULL);
    pSslFreeBuf(plist);

    typedef LONG (WINAPI *fn_SslIncRef)(ULONG_PTR);
    typedef LONG (WINAPI *fn_SslDecRef)(ULONG_PTR);
    typedef LONG (WINAPI *fn_SslImportKey)(ULONG_PTR, ULONG_PTR *, LPCWSTR, BYTE *, DWORD, DWORD);
    fn_SslIncRef pSslIncRef = (fn_SslIncRef)GetProcAddress(m, "SslIncrementProviderReferenceCount");
    fn_SslDecRef pSslDecRef = (fn_SslDecRef)GetProcAddress(m, "SslDecrementProviderReferenceCount");
    fn_SslImportKey pSslImportKey = (fn_SslImportKey)GetProcAddress(m, "SslImportKey");

    ULONG_PTR hProv = 0;
    CHECK(pSslOpen(&hProv, L"Microsoft SSL Protocol Provider", 0) == 0 && hProv != 0);

    /* H2: SslIncrementProviderReferenceCount keeps handle alive across SslFreeObject until refcount reaches 0 */
    CHECK(pSslIncRef(hProv) == 0);
    CHECK(pSslFreeObj(hProv, 0) == 0); /* refcount 2 -> 1, must stay valid */
    CHECK(pSslIncRef(hProv) == 0);     /* refcount 1 -> 2 */
    CHECK(pSslDecRef(hProv) == 0);     /* refcount 2 -> 1 */

    /* C1: SslImportKey i386 32-bit wraparound blob (hdr[2]=16, hdr[3]=0xFFFFFFE0) must fail cleanly */
    {
        uint32_t bad_hdr[8] = { 0x0303u, 0xC02Fu, 16u, 0xFFFFFFE0u, 0, 0, 0, 0 };
        ULONG_PTR bad_k = 0;
        CHECK(pSslImportKey(hProv, &bad_k, L"OPAQUEKEYBLOB", (BYTE *)bad_hdr, sizeof(bad_hdr), 0) == (LONG)0x80090005u);
        CHECK(bad_k == 0);
    }

    /* M4: SslGenerateMasterKey rejects invalid non-zero h_priv */
    {
        ULONG_PTR bad_m = 0;
        CHECK(pSslGenMaster(hProv, (ULONG_PTR)0xDEAD1234u, 0, &bad_m, 0x0303, 0xC02F, NULL, NULL, 0, NULL, 1) == (LONG)0x80090026u);
        CHECK(bad_m == 0);
    }

    T_SSL_SUITE *suite = NULL; void *estate = NULL; int scount = 0;
    while (pSslEnumSuites(hProv, 0, &suite, &estate, 0) == 0) { scount++; pSslFreeBuf(suite); }
    CHECK(scount >= 10);
    if (estate) pSslFreeBuf(estate);

    DWORD ccnt = 0; T_SSL_CURVE *curves = NULL;
    CHECK(pSslEnumCurves(hProv, &ccnt, &curves, 0) == 0 && ccnt >= 3 && curves[0].dwCurveId == 23);
    pSslFreeBuf(curves);

    T_SSL_SUITE sinfo = {0};
    CHECK(pSslLookupSuite(hProv, 0x0303, 0xC02F, 0, &sinfo, 0) == 0 && sinfo.dwCipherLen == 128);
    T_SSL_LENGTHS slens = {0};
    CHECK(pSslLookupLen(hProv, 0x0303, 0xC02F, 0, &slens, sizeof(slens), 0) == 0 && slens.dwHeaderLen == 8 && slens.dwTrailerLen == 16);
    WCHAR prf[64] = {0};
    CHECK(pSslPrfHash(hProv, 0x0303, 0xC030, 0, prf, 0) == 0 && wcscmp(prf, L"SHA384") == 0);

    /* Handshake hash + ECDHE Master Key + Finished + EKM + EAP + AES-GCM packet round-trip */
    ULONG_PTR hHash = 0;
    CHECK(pSslCreateHash(hProv, &hHash, 0x0303, 0xC02F, 0) == 0 && hHash);
    BYTE hsmsg[] = "ClientHello+ServerHello";
    CHECK(pSslHashHs(hProv, hHash, hsmsg, sizeof(hsmsg), 0) == 0);
    DWORD shlen = 0; BYTE sh[64] = {0};
    CHECK(pSslCompSess(hProv, hHash, 0x0303, NULL, 0, &shlen, 0) == 0 && shlen == 32);
    CHECK(pSslCompSess(hProv, hHash, 0x0303, sh, sizeof(sh), &shlen, 0) == 0 && shlen == 32);

    ULONG_PTR hK1 = 0, hK2 = 0, hMasterC = 0, hMasterS = 0;
    CHECK(pSslCreateEph(hProv, &hK1, 0x0303, 0xC02F, 0, 256, NULL, 0, 0) == 0 && hK1);
    CHECK(pSslCreateEph(hProv, &hK2, 0x0303, 0xC02F, 0, 256, NULL, 0, 0) == 0 && hK2);

    BYTE crnd[32], srnd[32];
    for (int i = 0; i < 32; i++) { crnd[i] = (BYTE)(i + 1); srnd[i] = (BYTE)(0x80 + i); }
    T_NC_BUF bufs[2] = { { 32, 20, crnd }, { 32, 21, srnd } };
    T_NC_BUFDESC bdesc = { 0, 2, bufs };
    CHECK(pSslGenMaster(hProv, hK1, hK2, &hMasterC, 0x0303, 0xC02F, &bdesc, NULL, 0, NULL, 1) == 0);
    CHECK(pSslGenMaster(hProv, hK2, hK1, &hMasterS, 0x0303, 0xC02F, &bdesc, NULL, 0, NULL, 2) == 0);

    BYTE finC[12] = {0}, finS[12] = {0};
    CHECK(pSslCompFin(hProv, hMasterC, hHash, finC, 12, 1) == 0);
    CHECK(pSslCompFin(hProv, hMasterS, hHash, finS, 12, 1) == 0);
    CHECK(memcmp(finC, finS, 12) == 0); /* Both sides derived identical ECDHE master secret! */

    BYTE ekm1[32] = {0}, ekm2[32] = {0};
    CHECK(pSslEkm(hProv, hMasterC, "EXPORTER-test", crnd, 32, srnd, 16, ekm1, 32, 0) == 0);
    CHECK(pSslEkm(hProv, hMasterS, "EXPORTER-test", crnd, 32, srnd, 16, ekm2, 32, 0) == 0);
    CHECK(memcmp(ekm1, ekm2, 32) == 0);

    BYTE eap[128] = {0}; DWORD eap_len = 0;
    CHECK(pSslEap(hProv, hMasterC, crnd, 32, NULL, 0, &eap_len, 0) == 0 && eap_len == 128);
    CHECK(pSslEap(hProv, hMasterC, crnd, 32, eap, sizeof(eap), &eap_len, 0) == 0 && eap_len == 128);

    ULONG_PTR hCRead = 0, hCWrite = 0, hSRead = 0, hSWrite = 0;
    CHECK(pSslGenSess(hProv, hMasterC, &hCRead, &hCWrite, &bdesc, 1) == 0);
    CHECK(pSslGenSess(hProv, hMasterS, &hSRead, &hSWrite, &bdesc, 2) == 0);

    BYTE msg[] = "Hello TLS 1.2 AES-GCM over CNG SslEncryptPacket!";
    DWORD ct_len = 0;
    CHECK(pSslEnc(hProv, hCWrite, msg, sizeof(msg), NULL, 0, &ct_len, 7ULL, 23, 0) == 0 && ct_len == sizeof(msg) + 24);
    BYTE ct[128] = {0}, pt[128] = {0};
    CHECK(pSslEnc(hProv, hCWrite, msg, sizeof(msg), ct, sizeof(ct), &ct_len, 7ULL, 23, 0) == 0);
    DWORD pt_len = 0;
    CHECK(pSslDec(hProv, hSRead, ct, ct_len, pt, sizeof(pt), &pt_len, 7ULL, 23) == 0);
    CHECK(pt_len == sizeof(msg) && memcmp(pt, msg, sizeof(msg)) == 0);

    /* H1: In-place encrypt & decrypt (pb_out == pb_in) must not corrupt payload */
    BYTE inplace[128] = {0};
    memcpy(inplace, msg, sizeof(msg));
    DWORD ip_ct_len = 0, ip_pt_len = 0;
    CHECK(pSslEnc(hProv, hCWrite, inplace, sizeof(msg), inplace, sizeof(inplace), &ip_ct_len, 8ULL, 23, 0) == 0);
    CHECK(ip_ct_len == sizeof(msg) + 24);
    CHECK(pSslDec(hProv, hSRead, inplace, ip_ct_len, inplace, sizeof(inplace), &ip_pt_len, 8ULL, 23) == 0);
    CHECK(ip_pt_len == sizeof(msg) && memcmp(inplace, msg, sizeof(msg)) == 0);

    /* H1: Empty payload (cb_in == 0) must not pollute l1 with AAD length */
    BYTE empty_ct[24] = {0}, empty_pt[1] = { 0xCC };
    DWORD e_ct_len = 0, e_pt_len = 99;
    CHECK(pSslEnc(hProv, hCWrite, empty_pt, 0, empty_ct, sizeof(empty_ct), &e_ct_len, 9ULL, 23, 0) == 0 && e_ct_len == 24);
    CHECK(pSslDec(hProv, hSRead, empty_ct, e_ct_len, empty_pt, 0, &e_pt_len, 9ULL, 23) == 0 && e_pt_len == 0 && empty_pt[0] == 0xCC);

    /* H1: Tampered GCM tag must NOT leak unauthenticated plaintext into pb_out */
    memset(pt, 0xA5, sizeof(pt));
    ct[ct_len - 1] ^= 0x55; /* tamper tag */
    CHECK(pSslDec(hProv, hSRead, ct, ct_len, pt, sizeof(pt), &pt_len, 7ULL, 23) == (LONG)0x80090005u);
    CHECK(pt[0] == 0xA5 && pt[sizeof(msg) - 1] == 0xA5);

    /* SslSignHash / SslVerifySignature on ECDSA P-256 key */
    DWORD sig_len = 0; BYTE sig[128] = {0};
    CHECK(pSslSign(hProv, hK1, sh, 32, NULL, 0, &sig_len, 0) == 0 && sig_len > 0 && sig_len <= sizeof(sig));
    CHECK(pSslSign(hProv, hK1, sh, 32, sig, sizeof(sig), &sig_len, 0) == 0);
    CHECK(pSslVerify(hProv, hK1, sh, 32, sig, sig_len, 0) == 0);
    sig[0] ^= 0xFF;
    CHECK(pSslVerify(hProv, hK1, sh, 32, sig, sig_len, 0) != 0);

    CHECK(pSslFreeObj(hCRead, 0) == 0 && pSslFreeObj(hCWrite, 0) == 0);
    CHECK(pSslFreeObj(hSRead, 0) == 0 && pSslFreeObj(hSWrite, 0) == 0);
    CHECK(pSslFreeObj(hMasterC, 0) == 0 && pSslFreeObj(hMasterS, 0) == 0);
    CHECK(pSslFreeObj(hK1, 0) == 0 && pSslFreeObj(hK2, 0) == 0);
    CHECK(pSslFreeObj(hHash, 0) == 0 && pSslFreeObj(hProv, 0) == 0);
}

/* ---- 3. dbghelp.dll tests ---- */
static int g_saw_self_proc = 0;
static BOOL WINAPI enum_proc_cb(HANDLE h, void *ctx)
{
    if (h == (HANDLE)ctx) g_saw_self_proc = 1;
    return TRUE;
}
static int g_saw_sym_addr = 0;
typedef struct {
    ULONG SizeOfStruct, TypeIndex;
    ULONG64 Reserved[2];
    ULONG Index, Size;
    ULONG64 ModBase;
    ULONG Flags;
    ULONG64 Value, Address;
    ULONG Register, Scope, Tag, NameLen, MaxNameLen;
    char Name[1];
} T_SYM_INFO;
static BOOL WINAPI enum_sym_cb(T_SYM_INFO *si, ULONG sz, void *ctx)
{
    (void)sz; (void)ctx;
    if (si && strcmp(si->Name, "CustomSym473") == 0) g_saw_sym_addr = 1;
    return TRUE;
}
static int g_tok_cnt = 0;
static BOOL WINAPI enum_tok_cb(void *tok, size_t sz)
{
    if (tok && sz > 0) g_tok_cnt++;
    return TRUE;
}

static void test_dbghelp(void)
{
    HMODULE m = LoadLibraryA("dbghelp.dll");
    CHECK(m != NULL);
    if (!m) return;

    const char *req[] = {
        "DbgHelpCreateUserDump", "DbgHelpCreateUserDumpW",
        "FindFileInPath", "FindFileInSearchPath",
        "MapDebugInformation", "UnmapDebugInformation",
        "SymAddSourceStream", "SymAddSourceStreamA", "SymAddSourceStreamW",
        "SymCompareInlineTrace", "SymDeleteSymbol", "SymDeleteSymbolW",
        "SymEnumProcesses", "SymEnumSourceFileTokens", "SymEnumSym",
        "SymEnumSymbolsForAddr", "SymEnumSymbolsForAddrW",
        "SymEnumerateSymbolsW", "SymEnumerateSymbolsW64",
        "SymFindDebugInfoFile", "SymFindDebugInfoFileW",
        "SymFindExecutableImage", "SymFindExecutableImageW",
        "SymFromToken", "SymFromTokenW",
        "SymGetFileLineOffsets64", "SymGetHomeDirectory", "SymGetHomeDirectoryW",
        "SymGetLineFromAddrW", "SymGetOmapBlockBase",
        "SymGetScope", "SymGetScopeW",
        "SymGetSourceFile", "SymGetSourceFileW",
        "SymGetSourceFileFromToken", "SymGetSourceFileFromTokenW",
        "SymGetSourceVarFromToken", "SymGetSourceVarFromTokenW",
        "SymGetTypeFromNameW", "SymGetTypeInfoEx", "SymGetUnwindInfo",
        "SymNext", "SymNextW", "SymPrev", "SymPrevW",
        "SymSetSymWithAddr64",
        "SymSrvDeltaName", "SymSrvDeltaNameW",
        "SymSrvGetFileIndexString", "SymSrvGetFileIndexStringW",
        "SymSrvGetSupplement", "SymSrvGetSupplementW",
        "SymSrvIsStore", "SymSrvIsStoreW",
        "SymSrvStoreFile", "SymSrvStoreFileW",
        "SymSrvStoreSupplement", "SymSrvStoreSupplementW",
        "dbghelp", "block", "chksym", "lmi", "sym", "symsrv"
    };
    DWORD n = count_eat_exports(m, req, sizeof(req) / sizeof(req[0]));
    CHECK(n >= 215);

    typedef BOOL (WINAPI *fn_SymInit)(HANDLE, LPCSTR, BOOL);
    typedef BOOL (WINAPI *fn_SymClean)(HANDLE);
    typedef BOOL (WINAPI *fn_EnumProcs)(BOOL (WINAPI *)(HANDLE, void *), void *);
    typedef char *(WINAPI *fn_SetHome)(HANDLE, LPCSTR);
    typedef char *(WINAPI *fn_GetHome)(DWORD, char *, size_t);
    typedef WCHAR *(WINAPI *fn_GetHomeW)(DWORD, WCHAR *, size_t);
    typedef BOOL (WINAPI *fn_AddSym)(HANDLE, ULONG64, LPCSTR, DWORD64, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_DelSym)(HANDLE, ULONG64, LPCSTR, DWORD64, DWORD);
    typedef BOOL (WINAPI *fn_EnumForAddr)(HANDLE, DWORD64, BOOL (WINAPI *)(T_SYM_INFO *, ULONG, void *), void *);
    typedef BOOL (WINAPI *fn_SymNextPrev)(HANDLE, T_SYM_INFO *);
    typedef BOOL (WINAPI *fn_AddSrc)(HANDLE, ULONG64, LPCSTR, BYTE *, size_t);
    typedef BOOL (WINAPI *fn_GetSrcTok)(HANDLE, ULONG64, LPCSTR, void **, DWORD *);
    typedef BOOL (WINAPI *fn_EnumToks)(HANDLE, ULONG64, BOOL (WINAPI *)(void *, size_t));
    typedef BOOL (WINAPI *fn_GetSrcVar)(HANDLE, void *, LPCSTR, LPCSTR, char *, DWORD);
    typedef BOOL (WINAPI *fn_GetSrcFromTok)(HANDLE, void *, LPCSTR, char *, DWORD);
    typedef BOOL (WINAPI *fn_SrvIsStore)(HANDLE, LPCSTR);
    typedef BOOL (WINAPI *fn_SrvIdxStr)(HANDLE, LPCSTR, LPCSTR, char *, size_t, DWORD);
    typedef BOOL (WINAPI *fn_CreateDumpW)(LPCWSTR, void *, void *);
    typedef void *(WINAPI *fn_MapDbg)(HANDLE, char *, char *, DWORD);
    typedef BOOL (WINAPI *fn_UnmapDbg)(void *);

    fn_SymInit pInit = (fn_SymInit)GetProcAddress(m, "SymInitialize");
    fn_SymClean pClean = (fn_SymClean)GetProcAddress(m, "SymCleanup");
    fn_EnumProcs pEnumProcs = (fn_EnumProcs)GetProcAddress(m, "SymEnumProcesses");
    fn_SetHome pSetHome = (fn_SetHome)GetProcAddress(m, "SymSetHomeDirectory");
    fn_GetHome pGetHome = (fn_GetHome)GetProcAddress(m, "SymGetHomeDirectory");
    fn_GetHomeW pGetHomeW = (fn_GetHomeW)GetProcAddress(m, "SymGetHomeDirectoryW");
    fn_AddSym pAddSym = (fn_AddSym)GetProcAddress(m, "SymAddSymbol");
    fn_DelSym pDelSym = (fn_DelSym)GetProcAddress(m, "SymDeleteSymbol");
    fn_EnumForAddr pEnumForAddr = (fn_EnumForAddr)GetProcAddress(m, "SymEnumSymbolsForAddr");
    fn_SymNextPrev pSymNext = (fn_SymNextPrev)GetProcAddress(m, "SymNext");
    fn_SymNextPrev pSymPrev = (fn_SymNextPrev)GetProcAddress(m, "SymPrev");
    fn_AddSrc pAddSrc = (fn_AddSrc)GetProcAddress(m, "SymAddSourceStream");
    fn_GetSrcTok pGetSrcTok = (fn_GetSrcTok)GetProcAddress(m, "SymGetSourceFileToken");
    fn_EnumToks pEnumToks = (fn_EnumToks)GetProcAddress(m, "SymEnumSourceFileTokens");
    fn_GetSrcVar pGetSrcVar = (fn_GetSrcVar)GetProcAddress(m, "SymGetSourceVarFromToken");
    fn_GetSrcFromTok pGetSrcFromTok = (fn_GetSrcFromTok)GetProcAddress(m, "SymGetSourceFileFromToken");
    fn_SrvIsStore pSrvIsStore = (fn_SrvIsStore)GetProcAddress(m, "SymSrvIsStore");
    fn_SrvIdxStr pSrvIdxStr = (fn_SrvIdxStr)GetProcAddress(m, "SymSrvGetFileIndexString");
    fn_CreateDumpW pCreateDumpW = (fn_CreateDumpW)GetProcAddress(m, "DbgHelpCreateUserDumpW");
    fn_MapDbg pMapDbg = (fn_MapDbg)GetProcAddress(m, "MapDebugInformation");
    fn_UnmapDbg pUnmapDbg = (fn_UnmapDbg)GetProcAddress(m, "UnmapDebugInformation");

    HANDLE hp = GetCurrentProcess();
    CHECK(pInit(hp, NULL, TRUE));
    g_saw_self_proc = 0;
    CHECK(pEnumProcs(enum_proc_cb, hp) && g_saw_self_proc == 1);

    CHECK(pSetHome(NULL, "C:\\SymHome473") != NULL);
    char hbuf[256] = {0};
    CHECK(pGetHome(0, hbuf, sizeof(hbuf)) != NULL && strcmp(hbuf, "C:\\SymHome473") == 0);
    CHECK(pGetHome(1, hbuf, sizeof(hbuf)) != NULL && strcmp(hbuf, "C:\\SymHome473\\sym") == 0);
    WCHAR hwbuf[256] = {0};
    CHECK(pGetHomeW(2, hwbuf, 256) != NULL && wcscmp(hwbuf, L"C:\\SymHome473\\src") == 0);

    HMODULE self = GetModuleHandleA(NULL);
    DWORD64 base = (DWORD64)(uintptr_t)self;
    CHECK(pAddSym(hp, base, "CustomSym473", base + 0x1000, 0x40, 0));
    CHECK(pAddSym(hp, base, "CustomSym473B", base + 0x1040, 0x40, 0));
    g_saw_sym_addr = 0;
    CHECK(pEnumForAddr(hp, base + 0x1010, enum_sym_cb, NULL) && g_saw_sym_addr == 1);

    struct { T_SYM_INFO si; char extra[256]; } sb;
    memset(&sb, 0, sizeof(sb));
    sb.si.SizeOfStruct = sizeof(T_SYM_INFO);
    sb.si.MaxNameLen = 256;
    sb.si.ModBase = base;
    sb.si.Address = base + 0x1000;
    CHECK(pSymNext(hp, &sb.si) && sb.si.Address >= base + 0x1000 && sb.si.NameLen > 0);
    DWORD64 next_addr = sb.si.Address;
    CHECK(pSymPrev(hp, &sb.si) && sb.si.Address <= next_addr && sb.si.NameLen > 0);

    /* H5: SymNext near a PAGE_NOACCESS guard page with overstated MaxNameLen must fail cleanly, not SIGSEGV */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL);
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
            T_SYM_INFO *guard_si = (T_SYM_INFO *)(pages + 4096 - sizeof(T_SYM_INFO));
            memset(guard_si, 0, sizeof(T_SYM_INFO));
            guard_si->SizeOfStruct = sizeof(T_SYM_INFO);
            guard_si->MaxNameLen = 256;
            guard_si->ModBase = base;
            guard_si->Address = base + 0x1000;
            CHECK(!pSymNext(hp, guard_si) && GetLastError() == ERROR_INVALID_PARAMETER);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* C2: SymGetTypeInfoEx rejects unwritable Buffer and small ReqSizes safely */
    {
        typedef struct {
            ULONG SizeOfStruct, Flags, NumIds;
            ULONG *TypeIds;
            ULONG64 TagFilter;
            ULONG NumReqs;
            DWORD *ReqKinds;
            ULONG_PTR *ReqOffsets;
            ULONG *ReqSizes;
            ULONG_PTR ReqStride, BufferSize;
            void *Buffer;
            ULONG EntriesMatched, EntriesFilled;
            ULONG64 TagsFound, AllReqsValid;
            ULONG NumReqsValid;
            ULONG64 *ReqsValid;
        } T_GTIE_PARAMS;
        typedef BOOL (WINAPI *fn_GetTypeInfoEx)(HANDLE, DWORD64, T_GTIE_PARAMS *);
        fn_GetTypeInfoEx pGTIE = (fn_GetTypeInfoEx)GetProcAddress(m, "SymGetTypeInfoEx");
        ULONG tids[1] = { 1 };
        DWORD rkinds[1] = { 2 /* TI_GET_LENGTH (8 bytes) */ };
        ULONG_PTR roffs[1] = { 7 };
        ULONG rsizes[1] = { 1 }; /* too small for 8B TI_GET_LENGTH */
        T_GTIE_PARAMS gp;
        memset(&gp, 0, sizeof(gp));
        gp.SizeOfStruct = sizeof(gp);
        gp.NumIds = 1; gp.TypeIds = tids;
        gp.NumReqs = 1; gp.ReqKinds = rkinds; gp.ReqOffsets = roffs; gp.ReqSizes = rsizes;
        gp.ReqStride = 8; gp.BufferSize = 8; gp.Buffer = (void *)0x1234;
        CHECK(!pGTIE(hp, base, &gp) && GetLastError() == ERROR_INVALID_PARAMETER);
        BYTE tiny_row[8] = {0};
        gp.Buffer = tiny_row;
        CHECK(!pGTIE(hp, base, &gp));
    }

    CHECK(pDelSym(hp, base, "CustomSym473", base + 0x1000, 0));
    CHECK(!pDelSym(hp, base, "CustomSym473", base + 0x1000, 0));

    /* SRCSRV round-trip */
    const char *srcsrv =
        "SRCSRV: ini ------------------------------------------------\r\n"
        "VERSION=1\r\n"
        "SRCSRV: variables ------------------------------------------\r\n"
        "REPO=https://example.invalid/repo\r\n"
        "SRCSRV: source files ---------------------------------------\r\n"
        "C:\\src\\foo.c*main*rev42\r\n"
        "SRCSRV: end ------------------------------------------------\r\n";
    CHECK(pAddSrc(hp, base, NULL, (BYTE *)srcsrv, strlen(srcsrv)));
    g_tok_cnt = 0;
    CHECK(pEnumToks(hp, base, enum_tok_cb) && g_tok_cnt >= 1);
    void *tok = NULL; DWORD tsz = 0;
    CHECK(pGetSrcTok(hp, base, "foo.c", &tok, &tsz) && tok != NULL);
    char vbuf[256] = {0};
    CHECK(pGetSrcVar(hp, tok, NULL, "var2", vbuf, sizeof(vbuf)) && strcmp(vbuf, "main") == 0);
    CHECK(pGetSrcVar(hp, tok, NULL, "REPO", vbuf, sizeof(vbuf)) && strcmp(vbuf, "https://example.invalid/repo") == 0);
    CHECK(pGetSrcFromTok(hp, tok, NULL, vbuf, sizeof(vbuf)) && strcmp(vbuf, "C:\\src\\foo.c") == 0);

    CHECK(pSrvIsStore(hp, "srv*C:\\symbols*https://msdl.microsoft.com/download/symbols"));
    char exe_path[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, exe_path, MAX_PATH);
    char idxstr[128] = {0};
    CHECK(pSrvIdxStr(hp, NULL, exe_path, idxstr, sizeof(idxstr), 0) && strlen(idxstr) >= 8);

    void *mdbg = pMapDbg(NULL, exe_path, NULL, 0);
    CHECK(mdbg != NULL && pUnmapDbg(mdbg) && !pUnmapDbg(mdbg));

    /* DbgHelpCreateUserDumpW writes a real MDMP file */
    WCHAR dpath[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, dpath);
    wcscat(dpath, L"titania_473_test.dmp");
    CHECK(pCreateDumpW(dpath, NULL, NULL));
    HANDLE hd = CreateFileW(dpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE);
    if (hd != INVALID_HANDLE_VALUE) {
        char sig[4] = {0}; DWORD rd = 0;
        CHECK(ReadFile(hd, sig, 4, &rd, NULL) && rd == 4 && memcmp(sig, "MDMP", 4) == 0);
        CloseHandle(hd);
    }
    DeleteFileW(dpath);
    CHECK(pClean(hp));
}

/* ---- 4. tapi32.dll tests ---- */
typedef struct {
    DWORD dwTotalSize, dwNeededSize, dwUsedSize, dwOptions;
    HANDLE hEvent;
    DWORD dwCompletionKey;
} T_LINE_INIT_EX;
typedef struct {
    DWORD dwTotalSize, dwNeededSize, dwUsedSize;
    DWORD dwNumCountries, dwCountryListSize, dwCountryListOffset;
} T_LINE_COUNTRIES;
typedef struct {
    DWORD dwTotalSize, dwNeededSize, dwUsedSize;
    DWORD dwNumLocations, dwLocationListSize, dwLocationListOffset, dwCurrentLocationID;
    DWORD dwNumCards, dwCardListSize, dwCardListOffset, dwCurrentPreferredCardID;
} T_LINE_TCAPS;
typedef struct {
    DWORD dwTotalSize, dwNeededSize, dwUsedSize;
    DWORD dwDialableSize, dwDialableOffset;
    DWORD dwDisplayableSize, dwDisplayableOffset;
    DWORD dwCurrentCountry, dwDestCountry, dwTranslateResults;
} T_LINE_TOUT;
typedef struct {
    DWORD dwTotalSize, dwNeededSize, dwUsedSize;
    DWORD dwNumProviders, dwProviderListSize, dwProviderListOffset;
} T_LINE_PROVS;

static void test_tapi32(void)
{
    HMODULE m = LoadLibraryA("tapi32.dll");
    CHECK(m != NULL);
    if (!m) return;

    const char *req[] = {
        "lineInitialize", "lineInitializeExA", "lineInitializeExW", "lineShutdown",
        "lineNegotiateAPIVersion", "lineGetDevCapsA", "lineGetDevCapsW",
        "lineOpenA", "lineOpenW", "lineClose", "lineMakeCallA", "lineMakeCallW",
        "lineDrop", "lineDeallocateCall", "lineGetTranslateCapsA", "lineGetTranslateCapsW",
        "lineTranslateAddressA", "lineTranslateAddressW", "lineGetCountryA", "lineGetCountryW",
        "lineGetProviderListA", "lineGetProviderListW",
        "phoneInitialize", "phoneInitializeExA", "phoneInitializeExW", "phoneShutdown",
        "phoneOpen", "phoneClose",
        "tapiGetLocationInfoA", "tapiGetLocationInfoW",
        "tapiRequestMakeCallA", "tapiRequestDrop", "tapiRequestMediaCall"
    };
    DWORD n = count_eat_exports(m, req, sizeof(req) / sizeof(req[0]));
    CHECK(n >= 183);

    typedef LONG (WINAPI *fn_LineInitExW)(DWORD *, HINSTANCE, void *, LPCWSTR, DWORD *, DWORD *, T_LINE_INIT_EX *);
    typedef LONG (WINAPI *fn_LineShut)(DWORD);
    typedef LONG (WINAPI *fn_LineNegApi)(DWORD, DWORD, DWORD, DWORD, DWORD *, void *);
    typedef LONG (WINAPI *fn_LineCountryW)(DWORD, DWORD, T_LINE_COUNTRIES *);
    typedef LONG (WINAPI *fn_LineTCapsW)(DWORD, DWORD, T_LINE_TCAPS *);
    typedef LONG (WINAPI *fn_LineTransW)(DWORD, DWORD, DWORD, LPCWSTR, DWORD, DWORD, T_LINE_TOUT *);
    typedef LONG (WINAPI *fn_LineSetLoc)(DWORD, DWORD);
    typedef LONG (WINAPI *fn_LineProvsW)(DWORD, T_LINE_PROVS *);
    typedef LONG (WINAPI *fn_TapiLocW)(LPWSTR, LPWSTR);
    typedef LONG (WINAPI *fn_TapiMakeCallA)(LPCSTR, LPCSTR, LPCSTR, LPCSTR);
    typedef LONG (WINAPI *fn_PhoneInitExW)(DWORD *, HINSTANCE, void *, LPCWSTR, DWORD *, DWORD *, T_LINE_INIT_EX *);
    typedef LONG (WINAPI *fn_PhoneShut)(DWORD);

    fn_LineInitExW pLInit = (fn_LineInitExW)GetProcAddress(m, "lineInitializeExW");
    fn_LineShut pLShut = (fn_LineShut)GetProcAddress(m, "lineShutdown");
    fn_LineNegApi pLNeg = (fn_LineNegApi)GetProcAddress(m, "lineNegotiateAPIVersion");
    fn_LineCountryW pLCountry = (fn_LineCountryW)GetProcAddress(m, "lineGetCountryW");
    fn_LineTCapsW pLTCaps = (fn_LineTCapsW)GetProcAddress(m, "lineGetTranslateCapsW");
    fn_LineTransW pLTrans = (fn_LineTransW)GetProcAddress(m, "lineTranslateAddressW");
    fn_LineSetLoc pLSetLoc = (fn_LineSetLoc)GetProcAddress(m, "lineSetCurrentLocation");
    fn_LineProvsW pLProvs = (fn_LineProvsW)GetProcAddress(m, "lineGetProviderListW");
    fn_TapiLocW pTLoc = (fn_TapiLocW)GetProcAddress(m, "tapiGetLocationInfoW");
    fn_TapiMakeCallA pTCall = (fn_TapiMakeCallA)GetProcAddress(m, "tapiRequestMakeCallA");
    fn_PhoneInitExW pPInit = (fn_PhoneInitExW)GetProcAddress(m, "phoneInitializeExW");
    fn_PhoneShut pPShut = (fn_PhoneShut)GetProcAddress(m, "phoneShutdown");

    DWORD hLineApp = 0, numDevs = 99, apiVer = 0x00020002u;
    T_LINE_INIT_EX ex = {0};
    ex.dwTotalSize = sizeof(ex);
    ex.dwOptions = 2; /* LINEINITIALIZEEXOPTION_USEEVENT */
    CHECK(pLInit(&hLineApp, GetModuleHandleA(NULL), NULL, L"TestTapi473", &numDevs, &apiVer, &ex) == 0);
    CHECK(hLineApp != 0 && numDevs == 0 && apiVer == 0x00020002u && ex.hEvent != NULL);

    /* Bad pointer checks */
    CHECK(pLInit((DWORD *)0x1234, NULL, NULL, L"X", &numDevs, &apiVer, &ex) == (LONG)0x80000035u);
    DWORD negVer = 0, extId[4] = {0};
    CHECK(pLNeg(hLineApp, 0, 0x00010003, 0x00020002, &negVer, extId) == (LONG)0x80000002u); /* BADDEVICEID */

    /* lineGetCountryW size-query + full fetch */
    T_LINE_COUNTRIES c_hdr = {0};
    c_hdr.dwTotalSize = sizeof(c_hdr);
    CHECK(pLCountry(0, 0x00020002, &c_hdr) == 0 && c_hdr.dwNeededSize > sizeof(c_hdr));
    T_LINE_COUNTRIES *c_full = (T_LINE_COUNTRIES *)calloc(1, c_hdr.dwNeededSize);
    c_full->dwTotalSize = c_hdr.dwNeededSize;
    CHECK(pLCountry(0, 0x00020002, c_full) == 0 && c_full->dwNumCountries >= 5);
    free(c_full);

    /* lineGetTranslateCapsW */
    T_LINE_TCAPS tc_hdr = {0};
    tc_hdr.dwTotalSize = sizeof(tc_hdr);
    CHECK(pLTCaps(hLineApp, 0x00020002, &tc_hdr) == 0 && tc_hdr.dwNeededSize > sizeof(tc_hdr));
    T_LINE_TCAPS *tc_full = (T_LINE_TCAPS *)calloc(1, tc_hdr.dwNeededSize);
    tc_full->dwTotalSize = tc_hdr.dwNeededSize;
    CHECK(pLTCaps(hLineApp, 0x00020002, tc_full) == 0 && tc_full->dwNumLocations == 1 && tc_full->dwNumCards == 1);
    free(tc_full);

    /* lineTranslateAddressW: Win11 26100 returns LINEERR_INIFILECORRUPT before location is configured (sweep103 s103_tapi_odbc.006);
     * configure location 1 via lineSetCurrentLocation before exercising long distance & international translation. */
    BYTE tbuf[512];
    memset(tbuf, 0, sizeof(tbuf));
    T_LINE_TOUT *tout = (T_LINE_TOUT *)tbuf;
    tout->dwTotalSize = sizeof(tbuf);
    CHECK(pLTrans(hLineApp, 0, 0x00020002, L"+1 (425) 555-0199", 0, 0, tout) == (LONG)0x8000000Eu);
    CHECK(pLSetLoc && pLSetLoc(hLineApp, 1) == 0);
    memset(tbuf, 0, sizeof(tbuf));
    tout->dwTotalSize = sizeof(tbuf);
    CHECK(pLTrans(hLineApp, 0, 0x00020002, L"+1 (425) 555-0199", 0, 0, tout) == 0);
    CHECK(tout->dwCurrentCountry == 1 && tout->dwDestCountry == 1 && (tout->dwTranslateResults & 5u) == 5u);
    CHECK(wcscmp((const WCHAR *)(tbuf + tout->dwDialableOffset), L"14255550199") == 0);

    memset(tbuf, 0, sizeof(tbuf));
    tout->dwTotalSize = sizeof(tbuf);
    CHECK(pLTrans(hLineApp, 0, 0x00020002, L"+49 (30) 123456", 0, 0, tout) == 0);
    CHECK(tout->dwDestCountry == 49 && (tout->dwTranslateResults & 3u) == 3u);
    CHECK(wcscmp((const WCHAR *)(tbuf + tout->dwDialableOffset), L"0114930123456") == 0);

    /* lineGetProviderListW + tapiGetLocationInfoW + tapiRequestMakeCallA */
    BYTE pbuf[512];
    memset(pbuf, 0, sizeof(pbuf));
    T_LINE_PROVS *pl = (T_LINE_PROVS *)pbuf;
    pl->dwTotalSize = sizeof(pbuf);
    CHECK(pLProvs(0x00020002, pl) == 0 && pl->dwNumProviders >= 1);

    WCHAR cc[16] = {0}, city[16] = {0};
    CHECK(pTLoc(cc, city) == 0 && wcscmp(cc, L"1") == 0 && wcscmp(city, L"206") == 0);
    /* L5: tapiGetLocationInfoW probes both pointers before writing either */
    wcscpy(cc, L"KEEP");
    CHECK(pTLoc(cc, (LPWSTR)0x1234) == (LONG)0x80000035u && wcscmp(cc, L"KEEP") == 0);
    CHECK(pTCall("+1 (425) 555-0199", "App", "Bob", "Hi") == -2);
    /* Win11 26100 (sweep103 s103_tapi_odbc.017/021): empty dest -> 0, NULL dest -> TAPIERR_INVALDESTADDRESS (-4). */
    CHECK(pTCall("", "App", "Bob", "Hi") == 0);
    CHECK(pTCall(NULL, "App", "Bob", "Hi") == -4);

    /* H6 + L5: exact #pragma pack(1) 28-byte x64 / 24-byte i386 LINEINITIALIZEEXPARAMS right before guard page */
    {
#pragma pack(push, 1)
        typedef struct {
            DWORD dwTotalSize, dwNeededSize, dwUsedSize, dwOptions;
            HANDLE hEvent;
            DWORD dwCompletionKey;
        } T_PACKED_INIT_EX;
#pragma pack(pop)
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL);
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
            T_PACKED_INIT_EX *pex_guard = (T_PACKED_INIT_EX *)(pages + 4096 - sizeof(T_PACKED_INIT_EX));
            memset(pex_guard, 0, sizeof(*pex_guard));
            pex_guard->dwTotalSize = sizeof(*pex_guard);
            pex_guard->dwOptions = 0x101u; /* invalid upper bit -> LINEERR_INVALPARAM */
            DWORD hBad = 0, nBad = 0, vBad = 0x00020002u;
            CHECK(pLInit(&hBad, NULL, NULL, L"BadOpt", &nBad, &vBad, (T_LINE_INIT_EX *)pex_guard) == (LONG)0x80000032u);
            pex_guard->dwOptions = 1u; /* valid USEHIDDENWINDOW */
            DWORD hPacked = 0, nPacked = 99, vPacked = 0x00020002u;
            CHECK(pLInit(&hPacked, NULL, NULL, L"Packed28", &nPacked, &vPacked, (T_LINE_INIT_EX *)pex_guard) == 0);
            CHECK(hPacked != 0 && pex_guard->dwUsedSize == sizeof(*pex_guard));
            CHECK(pLShut(hPacked) == 0);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    CHECK(pLShut(hLineApp) == 0);
    CHECK(pLShut(hLineApp) == (LONG)0x80000014u); /* INVALAPPHANDLE */

    /* phoneInitializeExW / phoneShutdown */
    DWORD hPhoneApp = 0, pDevs = 99, pApi = 0x00020002u;
    T_LINE_INIT_EX pex = {0};
    pex.dwTotalSize = sizeof(pex);
    pex.dwOptions = 1;
    CHECK(pPInit(&hPhoneApp, GetModuleHandleA(NULL), NULL, L"TestPhone473", &pDevs, &pApi, &pex) == 0);
    CHECK(hPhoneApp != 0 && pDevs == 0);
    CHECK(pPShut(hPhoneApp) == 0);
    CHECK(pPShut(hPhoneApp) == (LONG)0x90000007u); /* PHONEERR_INVALAPPHANDLE */
}

int main(void)
{
    test_bcrypt();
    test_ncrypt();
    test_dbghelp();
    test_tapi32();
    if (g_fail) {
        fprintf(stderr, "WINE_IMPL_CNG_DBG_TAPI_473 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("WINE_IMPL_CNG_DBG_TAPI_473 OK\n");
    return 0;
}
