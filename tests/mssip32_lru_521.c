/*
 * Topic 521 verification:
 *   1. mssip32.dll P1 SIP parity (LoadLibrary, on-disk stub, clean 9-export PE EAT,
 *      all 7 CryptSIP* exports + DllRegisterServer/DllUnregisterServer, size-query,
 *      buffer-too-small, MSSIP_ADDINFO_BLOB, real PE sign/read/verify/remove,
 *      cbSize / NULL / read-only output pointer hardening).
 *   2. crypt32.dll I_Crypt*Lru* refcounted LRU cache (Create/AddRef/Release/Insert/
 *      Find/FindData/Remove/Touch/GetData/GetIdentifier/Flush/Free, deferred free
 *      callback only when refcount hits 0, real LRU eviction order, free-cache-with-
 *      held-entry safety, NULL/invalid args, multithreaded concurrency stress).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <mssip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL: %s (line %d, err=0x%lx)\n", msg, __LINE__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    DWORD cbSize;
    DWORD dwVersion;
    BOOL isMultiSign;
    DWORD dwFlags;
} SIP_CAP_SET_V3_T;

static const GUID GUID_SIP_PE = {
    0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE }
};

static int count_eat_exports(HMODULE mod, const char *const *expected, int n_expected, int *exact_match)
{
    BYTE *base = (BYTE *)mod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return -1;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return -1;
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return 0;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(base + dir.VirtualAddress);
    DWORD *names = (DWORD *)(base + ed->AddressOfNames);
    int matched = 0;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        for (int j = 0; j < n_expected; j++) {
            if (strcmp(nm, expected[j]) == 0) { matched++; break; }
        }
    }
    if (exact_match) *exact_match = ((int)ed->NumberOfNames == n_expected && matched == n_expected);
    return (int)ed->NumberOfNames;
}

static void test_mssip32(void)
{
    /* Verify on-disk system32 stub exists */
    WCHAR sys_path[MAX_PATH];
    UINT slen = GetSystemDirectoryW(sys_path, MAX_PATH);
    CHECK(slen > 0 && slen + 16 < MAX_PATH, "GetSystemDirectoryW");
    wcscat(sys_path, L"\\mssip32.dll");
    DWORD attr = GetFileAttributesW(sys_path);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY),
          "system32\\mssip32.dll on-disk stub exists");

    HMODULE ms = LoadLibraryW(L"mssip32.dll");
    CHECK(ms != NULL, "LoadLibraryW(mssip32.dll)");
    if (!ms) return;

    static const char *const expected_exports[9] = {
        "CryptSIPCreateIndirectData",
        "CryptSIPGetInfo",
        "CryptSIPGetRegWorkingFlags",
        "CryptSIPGetSignedDataMsg",
        "CryptSIPPutSignedDataMsg",
        "CryptSIPRemoveSignedDataMsg",
        "CryptSIPVerifyIndirectData",
        "DllRegisterServer",
        "DllUnregisterServer",
    };
    int exact = 0;
    int n_exp = count_eat_exports(ms, expected_exports, 9, &exact);
    CHECK(n_exp == 9 && exact, "mssip32.dll EAT has exact 9 exports (zero shared-group pollution)");

    typedef BOOL (WINAPI *fn_create_t)(SIP_SUBJECTINFO *, DWORD *, SIP_INDIRECT_DATA *);
    typedef BOOL (WINAPI *fn_verify_t)(SIP_SUBJECTINFO *, SIP_INDIRECT_DATA *);
    typedef BOOL (WINAPI *fn_get_t)(SIP_SUBJECTINFO *, DWORD *, DWORD, DWORD *, BYTE *);
    typedef BOOL (WINAPI *fn_put_t)(SIP_SUBJECTINFO *, DWORD, DWORD *, DWORD, BYTE *);
    typedef BOOL (WINAPI *fn_remove_t)(SIP_SUBJECTINFO *, DWORD);
    typedef BOOL (WINAPI *fn_info_t)(void *);
    typedef BOOL (WINAPI *fn_flags_t)(DWORD *);
    typedef HRESULT (WINAPI *fn_reg_t)(void);

    fn_create_t pCreate = (fn_create_t)GetProcAddress(ms, "CryptSIPCreateIndirectData");
    fn_verify_t pVerify = (fn_verify_t)GetProcAddress(ms, "CryptSIPVerifyIndirectData");
    fn_get_t    pGet    = (fn_get_t)GetProcAddress(ms, "CryptSIPGetSignedDataMsg");
    fn_put_t    pPut    = (fn_put_t)GetProcAddress(ms, "CryptSIPPutSignedDataMsg");
    fn_remove_t pRemove = (fn_remove_t)GetProcAddress(ms, "CryptSIPRemoveSignedDataMsg");
    fn_info_t   pInfo   = (fn_info_t)GetProcAddress(ms, "CryptSIPGetInfo");
    fn_flags_t  pFlags  = (fn_flags_t)GetProcAddress(ms, "CryptSIPGetRegWorkingFlags");
    fn_reg_t    pReg    = (fn_reg_t)GetProcAddress(ms, "DllRegisterServer");
    fn_reg_t    pUnreg  = (fn_reg_t)GetProcAddress(ms, "DllUnregisterServer");

    CHECK(pCreate && pVerify && pGet && pPut && pRemove && pInfo && pFlags && pReg && pUnreg,
          "all 9 mssip32 exports resolved via GetProcAddress");
    if (!(pCreate && pVerify && pGet && pPut && pRemove && pInfo && pFlags && pReg && pUnreg)) {
        FreeLibrary(ms);
        return;
    }

    /* CryptSIPGetInfo & CryptSIPGetRegWorkingFlags */
    DWORD info_buf[4] = { 16, 0, 0, 0 };
    SetLastError(0);
    CHECK(!pInfo(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptSIPGetInfo(NULL) -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(!pInfo(info_buf) && GetLastError() == ERROR_NOT_SUPPORTED, "CryptSIPGetInfo(valid) -> ERROR_NOT_SUPPORTED");

    DWORD wflags = 0xDEADBEEF;
    SetLastError(0);
    CHECK(!pFlags(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptSIPGetRegWorkingFlags(NULL)");
    CHECK(pFlags(&wflags) && wflags == 0, "CryptSIPGetRegWorkingFlags(&flags) == 0");

    /* Copy self PE to a temp file for live sign/verify/read/remove tests */
    WCHAR self_exe[MAX_PATH], tmp_dir[MAX_PATH], pe_path[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self_exe, MAX_PATH) > 0, "GetModuleFileNameW");
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"s521", 0, pe_path) != 0, "GetTempFileNameW");
    CHECK(CopyFileW(self_exe, pe_path, FALSE), "CopyFileW self -> temp PE");

    SIP_SUBJECTINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.pgSubjectType = (GUID *)&GUID_SIP_PE;
    si.pwsFileName = pe_path;
    si.DigestAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.2.1"; /* SHA-256 */

    /* Invalid / cbSize==0 / NULL arg checks */
    SIP_SUBJECTINFO bad_si = si;
    bad_si.cbSize = 0;
    DWORD cb_ind = 0, enc = 0, idx = 0, sig_len = 0;
    BYTE dummy_sig[16] = { 0x30, 0x0E, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0xA0, 0x01, 0x00 };

    SetLastError(0);
    CHECK(!pCreate(NULL, &cb_ind, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CreateIndirectData(NULL si)");
    SetLastError(0);
    CHECK(!pCreate(&bad_si, &cb_ind, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CreateIndirectData(cbSize=0)");
    SetLastError(0);
    CHECK(!pCreate(&si, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CreateIndirectData(NULL pcb)");

    /* CreateIndirectData: size query -> too small -> full fill */
    CHECK(pCreate(&si, &cb_ind, NULL) && cb_ind > sizeof(SIP_INDIRECT_DATA), "CreateIndirectData size query");
    BYTE *ind_buf = (BYTE *)calloc(1, cb_ind + 16);
    DWORD small_cb = 8;
    SetLastError(0);
    CHECK(!pCreate(&si, &small_cb, (SIP_INDIRECT_DATA *)ind_buf) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && small_cb == cb_ind,
          "CreateIndirectData buffer too small updates required size");
    DWORD fill_cb = cb_ind;
    CHECK(pCreate(&si, &fill_cb, (SIP_INDIRECT_DATA *)ind_buf) && fill_cb == cb_ind, "CreateIndirectData fill");

    SIP_INDIRECT_DATA *ind = (SIP_INDIRECT_DATA *)ind_buf;
    CHECK(ind->Data.pszObjId && strcmp(ind->Data.pszObjId, "1.3.6.1.4.1.311.2.1.15") == 0,
          "CreateIndirectData SPC_PE_IMAGE_DATA_OBJID");
    CHECK(ind->Digest.cbData == 32 && ind->Digest.pbData != NULL, "CreateIndirectData SHA-256 32-byte digest");

    /* VerifyIndirectData */
    CHECK(pVerify(&si, ind), "VerifyIndirectData matches unsigned PE");
    SetLastError(0);
    CHECK(!pVerify(&bad_si, ind) && GetLastError() == ERROR_INVALID_PARAMETER, "VerifyIndirectData(cbSize=0)");
    SetLastError(0);
    CHECK(!pVerify(&si, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "VerifyIndirectData(NULL ind)");

    /* PutSignedDataMsg invalid args + real put */
    SetLastError(0);
    CHECK(!pPut(&bad_si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof dummy_sig, dummy_sig) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "PutSignedDataMsg(cbSize=0)");
    SetLastError(0);
    CHECK(!pPut(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, NULL, sizeof dummy_sig, dummy_sig) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "PutSignedDataMsg(NULL pdwIndex)");
    SetLastError(0);
    CHECK(!pPut(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, 0, dummy_sig) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "PutSignedDataMsg(cb=0)");
    CHECK(pPut(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, &idx, sizeof dummy_sig, dummy_sig) && idx == 0,
          "PutSignedDataMsg real PE");
    CHECK(pVerify(&si, ind), "VerifyIndirectData still matches after PutSignedDataMsg");

    /* GetSignedDataMsg: invalid args, size query (pb==NULL), too-small (cb==0 & cb==4), real read */
    SetLastError(0);
    CHECK(!pGet(&bad_si, &enc, 0, &sig_len, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetSignedDataMsg(cbSize=0)");
    SetLastError(0);
    CHECK(!pGet(&si, NULL, 0, &sig_len, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetSignedDataMsg(NULL pdwEncodingType)");
    SetLastError(0);
    CHECK(!pGet(&si, &enc, 0, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetSignedDataMsg(NULL pcb)");
    SetLastError(0);
    CHECK(!pGet(&si, &enc, 1, &sig_len, NULL) && GetLastError() == (DWORD)CRYPT_E_NO_MATCH,
          "GetSignedDataMsg(dwIndex=1) -> CRYPT_E_NO_MATCH");

    sig_len = 0; enc = 0;
    CHECK(pGet(&si, &enc, 0, &sig_len, NULL) && sig_len == sizeof dummy_sig &&
          enc == (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING),
          "GetSignedDataMsg size query (pb==NULL)");

    BYTE got_sig[64];
    DWORD zero_cb = 0;
    SetLastError(0);
    CHECK(!pGet(&si, &enc, 0, &zero_cb, got_sig) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && zero_cb == sizeof dummy_sig,
          "GetSignedDataMsg buffer-too-small (cb==0)");
    DWORD tiny_cb = 4;
    SetLastError(0);
    CHECK(!pGet(&si, &enc, 0, &tiny_cb, got_sig) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && tiny_cb == sizeof dummy_sig,
          "GetSignedDataMsg buffer-too-small (cb==4)");
    DWORD ok_cb = sizeof got_sig;
    memset(got_sig, 0, sizeof got_sig);
    CHECK(pGet(&si, &enc, 0, &ok_cb, got_sig) && ok_cb == sizeof dummy_sig &&
          memcmp(got_sig, dummy_sig, sizeof dummy_sig) == 0,
          "GetSignedDataMsg real read matches bytes");

    /* MSSIP_ADDINFO_BLOB pbMemSignedMsg path */
    MS_ADDINFO_BLOB blob;
    memset(&blob, 0, sizeof blob);
    blob.cbStruct = sizeof blob;
    blob.cbMemSignedMsg = sizeof dummy_sig;
    blob.pbMemSignedMsg = dummy_sig;
    SIP_SUBJECTINFO si_blob;
    memset(&si_blob, 0, sizeof si_blob);
    si_blob.cbSize = sizeof si_blob;
    si_blob.pgSubjectType = (GUID *)&GUID_SIP_PE;
    si_blob.dwUnionChoice = MSSIP_ADDINFO_BLOB;
    si_blob.psBlob = &blob;
    DWORD b_len = 0, b_enc = 0;
    CHECK(pGet(&si_blob, &b_enc, 0, &b_len, NULL) && b_len == sizeof dummy_sig,
          "GetSignedDataMsg MSSIP_ADDINFO_BLOB size query");
    memset(got_sig, 0, sizeof got_sig);
    CHECK(pGet(&si_blob, &b_enc, 0, &b_len, got_sig) && b_len == sizeof dummy_sig &&
          memcmp(got_sig, dummy_sig, sizeof dummy_sig) == 0,
          "GetSignedDataMsg MSSIP_ADDINFO_BLOB read");

    /* RemoveSignedDataMsg */
    SetLastError(0);
    CHECK(!pRemove(NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "RemoveSignedDataMsg(NULL)");
    SetLastError(0);
    CHECK(!pRemove(&bad_si, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "RemoveSignedDataMsg(cbSize=0)");
    SetLastError(0);
    CHECK(!pRemove(&si, 1) && GetLastError() == (DWORD)CRYPT_E_NO_MATCH, "RemoveSignedDataMsg(dwIndex=1)");
    CHECK(pRemove(&si, 0), "RemoveSignedDataMsg real PE");
    SetLastError(0);
    CHECK(!pGet(&si, &enc, 0, &sig_len, NULL) && GetLastError() == (DWORD)TRUST_E_NOSIGNATURE,
          "GetSignedDataMsg after Remove -> TRUST_E_NOSIGNATURE");
    SetLastError(0);
    CHECK(!pRemove(&si, 0) && GetLastError() == (DWORD)TRUST_E_NOSIGNATURE,
          "RemoveSignedDataMsg second call -> TRUST_E_NOSIGNATURE");

    /* Tamper digest -> VerifyIndirectData fails with TRUST_E_BAD_DIGEST */
    ind->Digest.pbData[0] ^= 0xFF;
    SetLastError(0);
    CHECK(!pVerify(&si, ind) && GetLastError() == (DWORD)TRUST_E_BAD_DIGEST,
          "VerifyIndirectData tampered digest -> TRUST_E_BAD_DIGEST");

    /* Read-only output pointer hardening (PAGE_READONLY page) */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc RO test page");
    if (ro) {
        DWORD oldp = 0;
        memset(ro, 0, 4096);
        ((SIP_DISPATCH_INFO *)ro)->cbSize = sizeof(SIP_DISPATCH_INFO);
        ((SIP_CAP_SET_V3_T *)ro)->cbSize = sizeof(SIP_CAP_SET_V3_T);
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

        SetLastError(0);
        CHECK(!pPut(&si, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (DWORD *)ro, sizeof dummy_sig, dummy_sig) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "PutSignedDataMsg rejects RO pdwIndex");
        SetLastError(0);
        CHECK(!CryptSIPRetrieveSubjectGuid(pe_path, NULL, (GUID *)ro) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "CryptSIPRetrieveSubjectGuid rejects RO pgSubject");
        SetLastError(0);
        CHECK(!CryptSIPLoad(&GUID_SIP_PE, 0, (SIP_DISPATCH_INFO *)ro) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "CryptSIPLoad rejects RO pSipDispatch");
        HMODULE c32 = GetModuleHandleA("crypt32.dll");
        BOOL (WINAPI *pCaps)(SIP_SUBJECTINFO *, SIP_CAP_SET_V3_T *) =
            (BOOL (WINAPI *)(SIP_SUBJECTINFO *, SIP_CAP_SET_V3_T *))GetProcAddress(c32, "CryptSIPGetCaps");
        if (pCaps) {
            SetLastError(0);
            CHECK(!pCaps(&si, (SIP_CAP_SET_V3_T *)ro) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptSIPGetCaps rejects RO pCaps");
        }
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* DllRegisterServer / DllUnregisterServer */
    CHECK(pReg() == S_OK, "mssip32 DllRegisterServer");
    CHECK(pUnreg() == S_OK, "mssip32 DllUnregisterServer");

    free(ind_buf);
    DeleteFileW(pe_path);
    FreeLibrary(ms);
}

/* ================================================================== I_Crypt*Lru* tests */

typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} LRU_CFG_T;

static CRITICAL_SECTION g_cb_cs;
static LONG g_cb_count = 0;
static void *g_cb_last_data = NULL;
static void *g_cb_last_ctx = NULL;
static int g_cb_log_n = 0;
static void *g_cb_log_data[64];
static void *g_cb_log_ctx[64];

static void reset_cb_log(void)
{
    EnterCriticalSection(&g_cb_cs);
    g_cb_count = 0;
    g_cb_last_data = NULL;
    g_cb_last_ctx = NULL;
    g_cb_log_n = 0;
    LeaveCriticalSection(&g_cb_cs);
}

static void WINAPI test_lru_on_removal(void *pvData, void *pvCtx)
{
    EnterCriticalSection(&g_cb_cs);
    g_cb_count++;
    g_cb_last_data = pvData;
    g_cb_last_ctx = pvCtx;
    if (g_cb_log_n < 64) {
        g_cb_log_data[g_cb_log_n] = pvData;
        g_cb_log_ctx[g_cb_log_n] = pvCtx;
        g_cb_log_n++;
    }
    LeaveCriticalSection(&g_cb_cs);
}

typedef BOOL  (WINAPI *pCreateLru_t)(void *, void **);
typedef BOOL  (WINAPI *pCreateEnt_t)(void *, ULONG_PTR, ULONG_PTR);
typedef void *(WINAPI *pFindEnt_t)(ULONG_PTR, ULONG_PTR);
typedef void *(WINAPI *pFindData_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR);
typedef void  (WINAPI *pAddRefEnt_t)(void *);
typedef void  (WINAPI *pReleaseEnt_t)(void *);
typedef BOOL  (WINAPI *pInsertEnt_t)(void *, void *);
typedef void  (WINAPI *pRemoveEnt_t)(void *, DWORD, void *);
typedef void  (WINAPI *pTouchEnt_t)(void *, DWORD);
typedef void *(WINAPI *pGetData_t)(void *);
typedef CRYPT_DATA_BLOB *(WINAPI *pGetId_t)(void *);
typedef DWORD (WINAPI *pFlushLru_t)(void *, ULONG_PTR, ULONG_PTR);
typedef void *(WINAPI *pFreeLru_t)(void *, ULONG_PTR, ULONG_PTR);

typedef struct {
    void *cache;
    int tid;
    pCreateEnt_t pCreateEnt;
    pFindEnt_t pFindEnt;
    pAddRefEnt_t pAddRef;
    pReleaseEnt_t pRelease;
    pTouchEnt_t pTouch;
} MT_ARGS_T;

static LONG g_mt_freed = 0;
static void WINAPI mt_on_removal(void *pvData, void *pvCtx)
{
    (void)pvData; (void)pvCtx;
    InterlockedIncrement(&g_mt_freed);
}

static DWORD WINAPI lru_mt_worker(LPVOID arg)
{
    MT_ARGS_T *a = (MT_ARGS_T *)arg;
    for (int i = 0; i < 300; i++) {
        char kbuf[16];
        int klen = sprintf(kbuf, "t%d_%d", a->tid, i % 16);
        CRYPT_DATA_BLOB kb = { (DWORD)klen, (BYTE *)kbuf };
        a->pCreateEnt(a->cache, (ULONG_PTR)&kb, (ULONG_PTR)(0x10000 + a->tid * 1000 + i));
        void *h = a->pFindEnt((ULONG_PTR)a->cache, (ULONG_PTR)&kb);
        if (h) {
            a->pAddRef(h);
            a->pTouch(h, 0);
            a->pRelease(h);
            a->pRelease(h);
        }
    }
    return 0;
}

static void test_crypt32_lru(void)
{
    InitializeCriticalSection(&g_cb_cs);
    HMODULE c32 = LoadLibraryW(L"crypt32.dll");
    CHECK(c32 != NULL, "LoadLibraryW(crypt32.dll)");
    if (!c32) return;

    pCreateLru_t  pCreateLru  = (pCreateLru_t)GetProcAddress(c32, "I_CryptCreateLruCache");
    pCreateEnt_t  pCreateEnt  = (pCreateEnt_t)GetProcAddress(c32, "I_CryptCreateLruEntry");
    pFindEnt_t    pFindEnt    = (pFindEnt_t)GetProcAddress(c32, "I_CryptFindLruEntry");
    pFindData_t   pFindData   = (pFindData_t)GetProcAddress(c32, "I_CryptFindLruEntryData");
    pAddRefEnt_t  pAddRef     = (pAddRefEnt_t)GetProcAddress(c32, "I_CryptAddRefLruEntry");
    pReleaseEnt_t pRelease    = (pReleaseEnt_t)GetProcAddress(c32, "I_CryptReleaseLruEntry");
    pInsertEnt_t  pInsert     = (pInsertEnt_t)GetProcAddress(c32, "I_CryptInsertLruEntry");
    pRemoveEnt_t  pRemove     = (pRemoveEnt_t)GetProcAddress(c32, "I_CryptRemoveLruEntry");
    pTouchEnt_t   pTouch      = (pTouchEnt_t)GetProcAddress(c32, "I_CryptTouchLruEntry");
    pGetData_t    pGetData    = (pGetData_t)GetProcAddress(c32, "I_CryptGetLruEntryData");
    pGetId_t      pGetId      = (pGetId_t)GetProcAddress(c32, "I_CryptGetLruEntryIdentifier");
    pFlushLru_t   pFlush      = (pFlushLru_t)GetProcAddress(c32, "I_CryptFlushLruCache");
    pFreeLru_t    pFree       = (pFreeLru_t)GetProcAddress(c32, "I_CryptFreeLruCache");

    CHECK(pCreateLru && pCreateEnt && pFindEnt && pFindData && pAddRef && pRelease &&
          pInsert && pRemove && pTouch && pGetData && pGetId && pFlush && pFree,
          "all 13 I_Crypt*Lru* exports resolved");
    if (!(pCreateLru && pCreateEnt && pFindEnt && pFindData && pAddRef && pRelease &&
          pInsert && pRemove && pTouch && pGetData && pGetId && pFlush && pFree))
        return;

    /* 1. NULL / invalid args safety */
    void *cache = NULL;
    LRU_CFG_T cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pfnOnRemoval = test_lru_on_removal;
    cfg.cMaxEntries = 2;

    CHECK(!pCreateLru(NULL, &cache), "CreateLruCache(NULL cfg)");
    CHECK(!pCreateLru(&cfg, NULL), "CreateLruCache(NULL out)");
    CHECK(!pCreateEnt(NULL, 0, 0), "CreateLruEntry(NULL cache)");
    CHECK(pFindEnt(0, 0) == NULL, "FindLruEntry(NULL)");
    CHECK(pFindData(0, 0, 0) == NULL, "FindLruEntryData(NULL)");
    CHECK(!pInsert(NULL, NULL), "InsertLruEntry(NULL)");
    CHECK(!pInsert((void *)(ULONG_PTR)0x1234, NULL), "InsertLruEntry(bogus)");
    pAddRef(NULL);
    pAddRef((void *)(ULONG_PTR)0x1234);
    pRelease(NULL);
    pRelease((void *)(ULONG_PTR)0x1234);
    pRemove(NULL, 0, NULL);
    pRemove((void *)(ULONG_PTR)0x1234, 0, NULL);
    pTouch(NULL, 0);
    CHECK(pGetData(NULL) == NULL && pGetData((void *)(ULONG_PTR)0x1234) == NULL, "GetLruEntryData(invalid)");
    CHECK(pGetId(NULL) == NULL && pGetId((void *)(ULONG_PTR)0x1234) == NULL, "GetLruEntryIdentifier(invalid)");
    pFlush(NULL, 0, 0);
    pFree(NULL, 0, 0);

    /* 2. Refcount lifecycle: AddRef / Remove / Insert / Release -> free callback ONLY at refcount == 0 */
    reset_cb_log();
    CHECK(pCreateLru(&cfg, &cache) && cache != NULL, "CreateLruCache(max=2, on_removal)");

    CRYPT_DATA_BLOB kA = { 4, (BYTE *)"keyA" };
    void *dataA = (void *)(ULONG_PTR)0xA001;
    void *ctx1 = (void *)(ULONG_PTR)0xC001;
    void *ctx2 = (void *)(ULONG_PTR)0xC002;

    CHECK(pCreateEnt(cache, (ULONG_PTR)&kA, (ULONG_PTR)dataA), "CreateLruEntry(A)");
    CHECK(g_cb_count == 0, "no callback on Create");

    void *hA = pFindEnt((ULONG_PTR)cache, (ULONG_PTR)&kA); /* refs: 1(cache) + 1(hA) = 2 */
    CHECK(hA != NULL, "FindLruEntry(A)");
    CHECK(pGetData(hA) == dataA, "GetLruEntryData(hA)");
    CRYPT_DATA_BLOB *gotId = pGetId(hA);
    CHECK(gotId && gotId->cbData == 4 && memcmp(gotId->pbData, "keyA", 4) == 0, "GetLruEntryIdentifier(hA)");

    pAddRef(hA); /* refs = 3 */
    pRemove(hA, 0, ctx1); /* detached from cache, refs = 2 */
    CHECK(pFindEnt((ULONG_PTR)cache, (ULONG_PTR)&kA) == NULL, "RemoveLruEntry detaches A from cache");
    CHECK(g_cb_count == 0, "callback NOT called while refcount == 2");

    pRelease(hA); /* refs = 1 */
    CHECK(g_cb_count == 0, "callback NOT called while refcount == 1");

    /* Re-insert detached entry while still holding ref */
    CHECK(pInsert(hA, NULL), "InsertLruEntry re-inserts detached entry A"); /* refs = 2 */
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&kA, 0) == dataA, "FindLruEntryData finds re-inserted A");

    pRemove(hA, 0, ctx2); /* detached again, refs = 1 */
    pRemove(hA, 0, ctx1); /* idempotent second Remove must not drop refcount again! */
    CHECK(g_cb_count == 0, "second RemoveLruEntry is idempotent, refcount still 1");

    pRelease(hA); /* refs = 0 -> invokes on_removal(dataA, ctx2) */
    CHECK(g_cb_count == 1 && g_cb_last_data == dataA && g_cb_last_ctx == ctx2,
          "ReleaseLruEntry invokes free callback exactly when refcount hits 0");

    /* Double-release after free is safe no-op */
    pRelease(hA);
    CHECK(g_cb_count == 1, "double ReleaseLruEntry is safe no-op");

    /* 3. Real LRU eviction order (cMaxEntries = 2) + eviction with held caller ref */
    reset_cb_log();
    CRYPT_DATA_BLOB k1 = { 2, (BYTE *)"K1" };
    CRYPT_DATA_BLOB k2 = { 2, (BYTE *)"K2" };
    CRYPT_DATA_BLOB k3 = { 2, (BYTE *)"K3" };
    CRYPT_DATA_BLOB k4 = { 2, (BYTE *)"K4" };
    void *d1 = (void *)(ULONG_PTR)0x1001;
    void *d2 = (void *)(ULONG_PTR)0x1002;
    void *d3 = (void *)(ULONG_PTR)0x1003;
    void *d4 = (void *)(ULONG_PTR)0x1004;

    CHECK(pCreateEnt(cache, (ULONG_PTR)&k1, (ULONG_PTR)d1), "Create K1");
    CHECK(pCreateEnt(cache, (ULONG_PTR)&k2, (ULONG_PTR)d2), "Create K2");
    /* Touch K1 via FindLruEntryData(entry_out=0) so K2 becomes LRU, K1 becomes MRU */
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&k1, 0) == d1, "FindData K1 touches MRU");
    CHECK(pCreateEnt(cache, (ULONG_PTR)&k3, (ULONG_PTR)d3), "Create K3 evicts LRU (K2)");
    CHECK(g_cb_count == 1 && g_cb_last_data == d2, "LRU evicted K2 (not K1)");
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&k2, 0) == NULL, "K2 gone after eviction");
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&k1, 0) == d1, "K1 still cached");
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&k3, 0) == d3, "K3 cached");

    /* Hold caller ref on K1, touch K3 so K1 is LRU, insert K4 -> K1 evicted from cache but callback deferred */
    void *h1 = NULL;
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&k1, (ULONG_PTR)&h1) == d1 && h1 != NULL, "FindData K1 with out handle");
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&k3, 0) == d3, "touch K3 -> K1 is LRU");
    CHECK(pCreateEnt(cache, (ULONG_PTR)&k4, (ULONG_PTR)d4), "Create K4 evicts K1");
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&k1, 0) == NULL, "K1 evicted from cache");
    CHECK(g_cb_count == 1, "evicted K1 callback deferred while caller holds h1");
    pRelease(h1);
    CHECK(g_cb_count == 2 && g_cb_last_data == d1, "Release(h1) fires deferred callback for K1");

    /* 4. FlushLruCache & FreeLruCache with held caller refs */
    reset_cb_log();
    void *ctxFlush = (void *)(ULONG_PTR)0xF105;
    void *ctxFree  = (void *)(ULONG_PTR)0xF2EE;
    void *h3 = pFindEnt((ULONG_PTR)cache, (ULONG_PTR)&k3); /* hold K3 across Flush */
    CHECK(h3 != NULL, "Find K3 before Flush");
    pFlush(cache, 0, (ULONG_PTR)ctxFlush);
    /* K4 had no caller ref -> freed immediately with ctxFlush; K3 still held -> deferred */
    CHECK(g_cb_count == 1 && g_cb_last_data == d4 && g_cb_last_ctx == ctxFlush,
          "Flush immediately frees unheld K4, defers held K3");
    CHECK(pFindData((ULONG_PTR)cache, (ULONG_PTR)&k3, 0) == NULL, "K3 cleared from cache by Flush");

    /* Put K2 in cache, hold ref across FreeLruCache */
    CHECK(pCreateEnt(cache, (ULONG_PTR)&k2, (ULONG_PTR)d2), "Create K2 before Free");
    void *h2 = pFindEnt((ULONG_PTR)cache, (ULONG_PTR)&k2);
    CHECK(h2 != NULL, "Find K2 before Free");
    pFree(cache, 0, (ULONG_PTR)ctxFree);
    CHECK(g_cb_count == 1, "FreeLruCache defers held K2 callback");
    /* Dead cache and detached entry after FreeLruCache must fail cleanly without UAF */
    CHECK(!pCreateEnt(cache, (ULONG_PTR)&k1, (ULONG_PTR)d1), "CreateLruEntry on freed cache rejected");
    CHECK(!pInsert(h2, NULL), "InsertLruEntry after cache freed rejected cleanly");
    CHECK(!pInsert(h3, NULL), "InsertLruEntry on previously flushed entry after cache freed rejected cleanly");
    pFree(cache, 0, 0); /* double FreeLruCache is safe */

    pRelease(h3);
    CHECK(g_cb_count == 2 && g_cb_last_data == d3 && g_cb_last_ctx == ctxFlush,
          "Release(h3) after FreeLruCache fires callback with Flush context");
    pRelease(h2);
    CHECK(g_cb_count == 3 && g_cb_last_data == d2 && g_cb_last_ctx == ctxFree,
          "Release(h2) after FreeLruCache fires callback with Free context");

    /* 5. Multithreaded stress test: 4 threads x 300 entries = 1200 creates -> 1200 callbacks */
    g_mt_freed = 0;
    LRU_CFG_T mt_cfg;
    memset(&mt_cfg, 0, sizeof mt_cfg);
    mt_cfg.pfnOnRemoval = mt_on_removal;
    mt_cfg.cMaxEntries = 8;
    void *mt_cache = NULL;
    CHECK(pCreateLru(&mt_cfg, &mt_cache) && mt_cache != NULL, "CreateLruCache MT");

    HANDLE th[4];
    MT_ARGS_T args[4];
    for (int t = 0; t < 4; t++) {
        args[t].cache = mt_cache;
        args[t].tid = t;
        args[t].pCreateEnt = pCreateEnt;
        args[t].pFindEnt = pFindEnt;
        args[t].pAddRef = pAddRef;
        args[t].pRelease = pRelease;
        args[t].pTouch = pTouch;
        th[t] = CreateThread(NULL, 0, lru_mt_worker, &args[t], 0, NULL);
        CHECK(th[t] != NULL, "CreateThread MT LRU");
    }
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int t = 0; t < 4; t++) CloseHandle(th[t]);
    pFree(mt_cache, 0, 0);
    CHECK(g_mt_freed == 1200, "MT LRU stress freed all 1200 entries with zero leaks/double-frees");

    DeleteCriticalSection(&g_cb_cs);
}

int main(void)
{
    test_mssip32();
    test_crypt32_lru();
    if (g_fail) {
        printf("MSSIP32_LRU_521 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("MSSIP32_LRU_521 OK\n");
    return 0;
}
