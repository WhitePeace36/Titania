/* Wave 881: Schannel lock-free atomic handle slot table stress + Class B Tier 2 bad-pointer safety tests. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL [%d]: %s\n", __LINE__, msg); \
    } \
} while (0)

typedef LONG SECURITY_STATUS_;
typedef struct { ULONG_PTR dwLower; ULONG_PTR dwUpper; } SecHandle_;
typedef struct { ULONG cbBuffer; ULONG BufferType; void *pvBuffer; } SecBuffer_;
typedef struct { ULONG ulVersion; ULONG cBuffers; SecBuffer_ *pBuffers; } SecBufferDesc_;
typedef struct { ULONG cbHeader, cbTrailer, cbMaximumMessage, cBuffers, cbBlockSize; } StreamSizes_;
typedef struct { ULONG cbMaxToken, cbMaxSignature, cbBlockSize, cbSecurityTrailer; } ContextSizes_;

#define SEC_E_OK_                   ((SECURITY_STATUS_)0)
#define SEC_I_CONTINUE_NEEDED_      ((SECURITY_STATUS_)0x00090312L)
#define SEC_E_INVALID_HANDLE_       ((SECURITY_STATUS_)0x80090301L)
#define SECBUFFER_DATA_             1u
#define SECBUFFER_TOKEN_            2u
#define SECPKG_CRED_INBOUND_        1u
#define SECPKG_CRED_OUTBOUND_       2u
#define SECPKG_ATTR_SIZES_          0u
#define SECPKG_ATTR_SUPPORTED_PROTOCOLS_ 0x58u
#define ISC_REQ_CONFIDENTIALITY_    0x00000010u
#define ISC_REQ_INTEGRITY_          0x00010000u

typedef SECURITY_STATUS_ (WINAPI *fn_AcquireCredentialsHandleW)(
    const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, SecHandle_ *, LARGE_INTEGER *);
typedef SECURITY_STATUS_ (WINAPI *fn_FreeCredentialsHandle)(SecHandle_ *);
typedef SECURITY_STATUS_ (WINAPI *fn_QueryCredentialsAttributesW)(SecHandle_ *, ULONG, void *);
typedef SECURITY_STATUS_ (WINAPI *fn_InitializeSecurityContextW)(
    SecHandle_ *, SecHandle_ *, const WCHAR *, ULONG, ULONG, ULONG, SecBufferDesc_ *, ULONG,
    SecHandle_ *, SecBufferDesc_ *, ULONG *, LARGE_INTEGER *);
typedef SECURITY_STATUS_ (WINAPI *fn_AcceptSecurityContext)(
    SecHandle_ *, SecHandle_ *, SecBufferDesc_ *, ULONG, ULONG,
    SecHandle_ *, SecBufferDesc_ *, ULONG *, LARGE_INTEGER *);
typedef SECURITY_STATUS_ (WINAPI *fn_DeleteSecurityContext)(SecHandle_ *);
typedef SECURITY_STATUS_ (WINAPI *fn_QueryContextAttributesW)(SecHandle_ *, ULONG, void *);
typedef SECURITY_STATUS_ (WINAPI *fn_EncryptMessage)(SecHandle_ *, ULONG, SecBufferDesc_ *, ULONG);
typedef SECURITY_STATUS_ (WINAPI *fn_DecryptMessage)(SecHandle_ *, SecBufferDesc_ *, ULONG, ULONG *);

static fn_AcquireCredentialsHandleW pAcqCredW;
static fn_FreeCredentialsHandle pFreeCred;
static fn_QueryCredentialsAttributesW pQueryCredW;
static fn_InitializeSecurityContextW pISC_W;
static fn_AcceptSecurityContext pASC;
static fn_DeleteSecurityContext pDelCtx;
static fn_QueryContextAttributesW pQueryCtxW;
static fn_EncryptMessage pEncrypt;
static fn_DecryptMessage pDecrypt;

static BOOL ntlm_handshake(SecHandle_ *cli_cred, SecHandle_ *srv_cred, SecHandle_ *cli_ctx, SecHandle_ *srv_ctx)
{
    BYTE tok1[256], tok2[256], tok3[256];
    SecBuffer_ sb1 = { sizeof(tok1), SECBUFFER_TOKEN_, tok1 };
    SecBufferDesc_ d1 = { 0, 1, &sb1 };
    ULONG attr = 0;
    LARGE_INTEGER exp = {{0, 0}};
    SecHandle_ c1 = {0, 0}, c2 = {0, 0}, s1 = {0, 0}, s2 = {0, 0};

    SECURITY_STATUS_ st = pISC_W(cli_cred, NULL, L"localhost",
                                 ISC_REQ_CONFIDENTIALITY_ | ISC_REQ_INTEGRITY_,
                                 0, 0x10, NULL, 0, &c1, &d1, &attr, &exp);
    if (st != SEC_I_CONTINUE_NEEDED_) return FALSE;
    CHECK(c1.dwLower != 0 && c1.dwLower != ~(ULONG_PTR)0 && c1.dwUpper != 0 && c1.dwUpper != ~(ULONG_PTR)0,
          "ntlm cli handle valid non-zero/non-~0");

    SecBuffer_ sb2 = { sizeof(tok2), SECBUFFER_TOKEN_, tok2 };
    SecBufferDesc_ d2 = { 0, 1, &sb2 };
    st = pASC(srv_cred, NULL, &d1, ISC_REQ_CONFIDENTIALITY_ | ISC_REQ_INTEGRITY_, 0x10,
              &s1, &d2, &attr, &exp);
    if (st != SEC_I_CONTINUE_NEEDED_) { pDelCtx(&c1); return FALSE; }

    SecBuffer_ sb3 = { sizeof(tok3), SECBUFFER_TOKEN_, tok3 };
    SecBufferDesc_ d3 = { 0, 1, &sb3 };
    c2.dwLower = c2.dwUpper = 0xdeadbeef;
    st = pISC_W(cli_cred, &c1, L"localhost",
                ISC_REQ_CONFIDENTIALITY_ | ISC_REQ_INTEGRITY_,
                0, 0x10, &d2, 0, &c2, &d3, &attr, &exp);
    if (st != SEC_E_OK_) { pDelCtx(&c1); pDelCtx(&s1); return FALSE; }
    CHECK(c2.dwLower == c1.dwLower && c2.dwUpper == c1.dwUpper, "ISC continuation preserves SecHandle");

    s2.dwLower = s2.dwUpper = 0xdeadbeef;
    st = pASC(srv_cred, &s1, &d3, ISC_REQ_CONFIDENTIALITY_ | ISC_REQ_INTEGRITY_, 0x10,
              &s2, NULL, &attr, &exp);
    if (st != SEC_E_OK_) { pDelCtx(&c1); pDelCtx(&s1); return FALSE; }
    CHECK(s2.dwLower == s1.dwLower && s2.dwUpper == s1.dwUpper, "ASC continuation preserves SecHandle");

    *cli_ctx = c1;
    *srv_ctx = s1;
    return TRUE;
}

typedef struct {
    SecHandle_ *pcctx;
    SecHandle_ *psctx;
    volatile LONG *stop;
    LONG iters;
} SchWorkerArg;

static DWORD WINAPI sch_hot_worker(void *param)
{
    SchWorkerArg *a = (SchWorkerArg *)param;
    for (LONG i = 0; i < a->iters && !*a->stop; i++) {
        SecHandle_ hc = *a->pcctx;
        SecHandle_ hs = *a->psctx;
        ContextSizes_ sz = {0};
        SECURITY_STATUS_ st = pQueryCtxW(&hc, SECPKG_ATTR_SIZES_, &sz);
        if (st != SEC_E_OK_ && st != SEC_E_INVALID_HANDLE_) {
            InterlockedIncrement(&g_fails);
            printf("FAIL: worker QueryContextAttributesW unexpected %#lx\n", (unsigned long)st);
            break;
        }
        BYTE trailer[64], payload[32];
        memset(payload, 0x5A, sizeof(payload));
        SecBuffer_ bufs[2] = {
            { sizeof(trailer), SECBUFFER_TOKEN_, trailer },
            { sizeof(payload), SECBUFFER_DATA_, payload },
        };
        SecBufferDesc_ desc = { 0, 2, bufs };
        st = pEncrypt(&hc, 0, &desc, (ULONG)i);
        if (st == SEC_E_OK_) {
            ULONG qop = 0;
            st = pDecrypt(&hs, &desc, (ULONG)i, &qop);
            if (st != SEC_E_OK_ && st != SEC_E_INVALID_HANDLE_) {
                InterlockedIncrement(&g_fails);
                printf("FAIL: worker DecryptMessage unexpected %#lx\n", (unsigned long)st);
                break;
            }
        } else if (st != SEC_E_INVALID_HANDLE_) {
            InterlockedIncrement(&g_fails);
            printf("FAIL: worker EncryptMessage unexpected %#lx\n", (unsigned long)st);
            break;
        }
    }
    return 0;
}

static void test_schannel_lockfree_table(void)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "load secur32.dll");
    if (!sec) return;
    pAcqCredW   = (fn_AcquireCredentialsHandleW)GetProcAddress(sec, "AcquireCredentialsHandleW");
    pFreeCred   = (fn_FreeCredentialsHandle)GetProcAddress(sec, "FreeCredentialsHandle");
    pQueryCredW = (fn_QueryCredentialsAttributesW)GetProcAddress(sec, "QueryCredentialsAttributesW");
    pISC_W      = (fn_InitializeSecurityContextW)GetProcAddress(sec, "InitializeSecurityContextW");
    pASC        = (fn_AcceptSecurityContext)GetProcAddress(sec, "AcceptSecurityContext");
    pDelCtx     = (fn_DeleteSecurityContext)GetProcAddress(sec, "DeleteSecurityContext");
    pQueryCtxW  = (fn_QueryContextAttributesW)GetProcAddress(sec, "QueryContextAttributesW");
    pEncrypt    = (fn_EncryptMessage)GetProcAddress(sec, "EncryptMessage");
    pDecrypt    = (fn_DecryptMessage)GetProcAddress(sec, "DecryptMessage");
    CHECK(pAcqCredW && pFreeCred && pQueryCredW && pISC_W && pASC && pDelCtx && pQueryCtxW && pEncrypt && pDecrypt,
          "resolve secur32 functions");
    if (!pAcqCredW || !pFreeCred || !pQueryCredW || !pISC_W || !pASC || !pDelCtx || !pQueryCtxW || !pEncrypt || !pDecrypt)
        return;

    LARGE_INTEGER exp = {{0, 0}};
    SecHandle_ cli_cred = {0, 0}, srv_cred = {0, 0};
    CHECK(pAcqCredW(NULL, L"NTLM", SECPKG_CRED_OUTBOUND_, NULL, NULL, NULL, NULL, &cli_cred, &exp) == SEC_E_OK_,
          "acquire NTLM client cred");
    CHECK(pAcqCredW(NULL, L"NTLM", SECPKG_CRED_INBOUND_, NULL, NULL, NULL, NULL, &srv_cred, &exp) == SEC_E_OK_,
          "acquire NTLM server cred");

    /* Forged / zero / ~0 / cross-type handle rejection */
    SecHandle_ bad_zero = { 0, 0 };
    SecHandle_ bad_inv  = { ~(ULONG_PTR)0, ~(ULONG_PTR)0 };
    SecHandle_ bad_forg = { 0x00010001u, 0x53540000u };
    ContextSizes_ sz = {0};
    CHECK(pQueryCtxW(&bad_zero, SECPKG_ATTR_SIZES_, &sz) == SEC_E_INVALID_HANDLE_, "zero ctx rejected");
    CHECK(pQueryCtxW(&bad_inv, SECPKG_ATTR_SIZES_, &sz) == SEC_E_INVALID_HANDLE_, "~0 ctx rejected");
    CHECK(pQueryCtxW(&bad_forg, SECPKG_ATTR_SIZES_, &sz) == SEC_E_INVALID_HANDLE_, "forged ctx rejected");
    CHECK(pQueryCtxW(&cli_cred, SECPKG_ATTR_SIZES_, &sz) == SEC_E_INVALID_HANDLE_, "cred as ctx rejected");
    CHECK(pDelCtx(&bad_inv) == SEC_E_INVALID_HANDLE_, "DeleteSecurityContext(~0) -> INVALID_HANDLE");
    CHECK(pDelCtx(&bad_zero) == SEC_E_OK_, "DeleteSecurityContext(0,0) -> SEC_E_OK");
    CHECK(pFreeCred(&bad_forg) == SEC_E_INVALID_HANDLE_, "FreeCredentialsHandle(forged) -> INVALID_HANDLE");

    /* ABA generation safety: delete context, allocate fresh contexts (recycling slots), stale handle stays invalid */
    SecHandle_ c0 = {0, 0}, s0 = {0, 0};
    CHECK(ntlm_handshake(&cli_cred, &srv_cred, &c0, &s0), "initial NTLM handshake");
    SecHandle_ stale_c0 = c0;
    CHECK(pQueryCtxW(&c0, SECPKG_ATTR_SIZES_, &sz) == SEC_E_OK_, "live ctx query succeeds");
    CHECK(pDelCtx(&c0) == SEC_E_OK_, "delete live ctx");
    CHECK(c0.dwLower == ~(ULONG_PTR)0 && c0.dwUpper == ~(ULONG_PTR)0, "deleted ctx cleared to ~0");
    CHECK(pDelCtx(&stale_c0) == SEC_E_INVALID_HANDLE_, "double delete stale ctx rejected");
    CHECK(pQueryCtxW(&stale_c0, SECPKG_ATTR_SIZES_, &sz) == SEC_E_INVALID_HANDLE_, "stale ctx query rejected");
    pDelCtx(&s0);

    /* Multi-threaded concurrent EncryptMessage/DecryptMessage/QueryContextAttributes + DeleteSecurityContext */
    for (int round = 0; round < 32; round++) {
        SecHandle_ cctx = {0, 0}, sctx = {0, 0};
        CHECK(ntlm_handshake(&cli_cred, &srv_cred, &cctx, &sctx), "round handshake");
        SecHandle_ shared_c = cctx, shared_s = sctx;
        volatile LONG stop = 0;
        SchWorkerArg arg = { &shared_c, &shared_s, &stop, 400 };
        HANDLE th[4];
        for (int t = 0; t < 4; t++)
            th[t] = CreateThread(NULL, 0, sch_hot_worker, &arg, 0, NULL);
        Sleep(1);
        /* Concurrently delete while all 4 workers are hammering Query/Encrypt/Decrypt */
        SECURITY_STATUS_ dst = pDelCtx(&cctx);
        CHECK(dst == SEC_E_OK_, "concurrent DeleteSecurityContext -> SEC_E_OK");
        WaitForMultipleObjects(4, th, TRUE, 10000);
        for (int t = 0; t < 4; t++) CloseHandle(th[t]);
        CHECK(pQueryCtxW(&shared_c, SECPKG_ATTR_SIZES_, &sz) == SEC_E_INVALID_HANDLE_, "post-delete stale handle invalid");
        CHECK(pQueryCtxW(&stale_c0, SECPKG_ATTR_SIZES_, &sz) == SEC_E_INVALID_HANDLE_, "ABA old-gen handle stays invalid");
        pDelCtx(&sctx);
    }

    /* Credential slot reuse + ABA check */
    SecHandle_ sc = {0, 0};
    CHECK(pAcqCredW(NULL, L"Schannel", SECPKG_CRED_OUTBOUND_, NULL, NULL, NULL, NULL, &sc, &exp) == SEC_E_OK_,
          "acquire Schannel cred");
    SecHandle_ stale_sc = sc;
    DWORD prot = 0;
    CHECK(pQueryCredW(&sc, SECPKG_ATTR_SUPPORTED_PROTOCOLS_, &prot) == SEC_E_OK_ && prot != 0, "query Schannel cred");
    CHECK(pFreeCred(&sc) == SEC_E_OK_, "free Schannel cred");
    CHECK(sc.dwLower == 0 && sc.dwUpper == 0, "freed cred zeroed");
    CHECK(pFreeCred(&stale_sc) == SEC_E_INVALID_HANDLE_, "double free stale cred rejected");
    SecHandle_ sc2 = {0, 0};
    CHECK(pAcqCredW(NULL, L"Schannel", SECPKG_CRED_OUTBOUND_, NULL, NULL, NULL, NULL, &sc2, &exp) == SEC_E_OK_,
          "re-acquire Schannel cred");
    CHECK(pQueryCredW(&stale_sc, SECPKG_ATTR_SUPPORTED_PROTOCOLS_, &prot) == SEC_E_INVALID_HANDLE_,
          "stale Schannel cred stays invalid after slot reuse");
    CHECK(pFreeCred(&sc2) == SEC_E_OK_, "free sc2");

    CHECK(pFreeCred(&cli_cred) == SEC_E_OK_, "free cli_cred");
    CHECK(pFreeCred(&srv_cred) == SEC_E_OK_, "free srv_cred");
    FreeLibrary(sec);
}

static void test_classb_bad_pointers(void)
{
    /* Allocate a PAGE_READONLY page and a PAGE_NOACCESS page for bad-pointer testing */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    BYTE *na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro != NULL && na != NULL, "alloc RO/NOACCESS guard pages");
    if (!ro || !na) return;

    /* 1. dbghelp.dll: SymGetLineFromAddr64 / SymGetLineFromName64 / SymGetLineNext64 / SymGetUnwindInfo / RangeMap */
    {
        HMODULE dh = LoadLibraryA("dbghelp.dll");
        CHECK(dh != NULL, "load dbghelp.dll");
        if (dh) {
            typedef BOOL (WINAPI *fn_SymInit)(HANDLE, const char *, BOOL);
            typedef BOOL (WINAPI *fn_SymClean)(HANDLE);
            typedef BOOL (WINAPI *fn_LineAddr)(HANDLE, DWORD64, DWORD *, void *);
            typedef BOOL (WINAPI *fn_LineName)(HANDLE, const char *, const char *, DWORD, LONG *, void *);
            typedef BOOL (WINAPI *fn_LineNext)(HANDLE, void *);
            typedef void *(WINAPI *fn_RMCreate)(void);
            typedef void (WINAPI *fn_RMFree)(void *);
            typedef BOOL (WINAPI *fn_RMWrite)(void *, ULONG64, void *, DWORD, DWORD, DWORD *);
            typedef BOOL (WINAPI *fn_RMRead)(void *, ULONG64, void *, DWORD, DWORD, DWORD *);

            fn_SymInit pInit = (fn_SymInit)GetProcAddress(dh, "SymInitialize");
            fn_SymClean pClean = (fn_SymClean)GetProcAddress(dh, "SymCleanup");
            fn_LineAddr pLA = (fn_LineAddr)GetProcAddress(dh, "SymGetLineFromAddr64");
            fn_LineName pLN = (fn_LineName)GetProcAddress(dh, "SymGetLineFromName64");
            fn_LineNext pLX = (fn_LineNext)GetProcAddress(dh, "SymGetLineNext64");
            fn_RMCreate pRMC = (fn_RMCreate)GetProcAddress(dh, "RangeMapCreate");
            fn_RMFree pRMF = (fn_RMFree)GetProcAddress(dh, "RangeMapFree");
            fn_RMWrite pRMW = (fn_RMWrite)GetProcAddress(dh, "RangeMapWrite");
            fn_RMRead pRMR = (fn_RMRead)GetProcAddress(dh, "RangeMapRead");

            HANDLE hproc = (HANDLE)(ULONG_PTR)0x88101;
            if (pInit && pClean && pLA && pLN && pLX) {
                /* Invalid handle precedence before bad line pointer */
                SetLastError(0);
                CHECK(!pLA((HANDLE)(ULONG_PTR)0xBAD881, 0x1000, NULL, ro), "SymGetLineFromAddr64 bad handle");
                CHECK(GetLastError() == ERROR_INVALID_HANDLE, "SymGetLineFromAddr64 bad handle GLE");

                CHECK(pInit(hproc, NULL, FALSE), "SymInitialize");
                DWORD disp = 0;
                SetLastError(0);
                CHECK(!pLA(hproc, 0x1000, &disp, ro), "SymGetLineFromAddr64 RO line");
                CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SymGetLineFromAddr64 RO line GLE");
                SetLastError(0);
                CHECK(!pLN(hproc, NULL, "foo.c", 1, NULL, ro), "SymGetLineFromName64 RO line");
                CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SymGetLineFromName64 RO line GLE");
                SetLastError(0);
                CHECK(!pLX(hproc, ro), "SymGetLineNext64 RO line");
                CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SymGetLineNext64 RO line GLE");
                pClean(hproc);
            }
            if (pRMC && pRMF && pRMW && pRMR) {
                void *rm = pRMC();
                CHECK(rm != NULL, "RangeMapCreate");
                if (rm) {
                    BYTE data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, out[8] = {0};
                    DWORD wr = 0, rd = 0;
                    CHECK(!pRMW(rm, 0x100, na, 8, 0, &wr), "RangeMapWrite NOACCESS");
                    CHECK(pRMW(rm, 0x100, data, 8, 0, (DWORD *)ro), "RangeMapWrite with RO written* still writes");
                    CHECK(!pRMR(rm, 0x100, ro, 8, 0, &rd), "RangeMapRead RO buf");
                    CHECK(pRMR(rm, 0x100, out, 8, 0, &rd) && rd == 8 && memcmp(out, data, 8) == 0, "RangeMapRead valid");
                    pRMF(rm);
                }
            }
            FreeLibrary(dh);
        }
    }

    /* 2. pdh.dll: PdhGetFormattedCounterArrayW / PdhGetRawCounterArrayW / PdhGetCounterInfoW with RO buffer */
    {
        HMODULE pdh = LoadLibraryA("pdh.dll");
        CHECK(pdh != NULL, "load pdh.dll");
        if (pdh) {
            typedef LONG (WINAPI *fn_OpenQ)(const WCHAR *, DWORD_PTR, HANDLE *);
            typedef LONG (WINAPI *fn_CloseQ)(HANDLE);
            typedef LONG (WINAPI *fn_AddC)(HANDLE, const WCHAR *, DWORD_PTR, HANDLE *);
            typedef LONG (WINAPI *fn_Collect)(HANDLE);
            typedef LONG (WINAPI *fn_GetFmtArr)(HANDLE, DWORD, DWORD *, DWORD *, void *);
            typedef LONG (WINAPI *fn_GetRawArr)(HANDLE, DWORD *, DWORD *, void *);
            typedef LONG (WINAPI *fn_GetInfo)(HANDLE, BOOLEAN, DWORD *, void *);

            fn_OpenQ pOpen = (fn_OpenQ)GetProcAddress(pdh, "PdhOpenQueryW");
            fn_CloseQ pClose = (fn_CloseQ)GetProcAddress(pdh, "PdhCloseQuery");
            fn_AddC pAdd = (fn_AddC)GetProcAddress(pdh, "PdhAddCounterW");
            fn_Collect pCol = (fn_Collect)GetProcAddress(pdh, "PdhCollectQueryData");
            fn_GetFmtArr pFmt = (fn_GetFmtArr)GetProcAddress(pdh, "PdhGetFormattedCounterArrayW");
            fn_GetRawArr pRaw = (fn_GetRawArr)GetProcAddress(pdh, "PdhGetRawCounterArrayW");
            fn_GetInfo pInfo = (fn_GetInfo)GetProcAddress(pdh, "PdhGetCounterInfoW");
            if (pOpen && pClose && pAdd && pCol && pFmt && pRaw && pInfo) {
                HANDLE q = NULL, c = NULL;
                CHECK(pOpen(NULL, 0, &q) == 0 && q != NULL, "PdhOpenQueryW");
                if (q && pAdd(q, L"\\Processor(_Total)\\% Processor Time", 0, &c) == 0 && c) {
                    pCol(q);
                    DWORD sz = 4096, cnt = 0;
                    CHECK(pFmt(c, 0x00000100u /* PDH_FMT_LONG */, &sz, &cnt, ro) == (LONG)0xC0000BBDU /* PDH_INVALID_ARGUMENT */,
                          "PdhGetFormattedCounterArrayW RO buf -> PDH_INVALID_ARGUMENT");
                    sz = 4096; cnt = 0;
                    CHECK(pRaw(c, &sz, &cnt, ro) == (LONG)0xC0000BBDU,
                          "PdhGetRawCounterArrayW RO buf -> PDH_INVALID_ARGUMENT");
                    sz = 4096;
                    CHECK(pInfo(c, TRUE, &sz, ro) == (LONG)0xC0000BBDU,
                          "PdhGetCounterInfoW RO buf -> PDH_INVALID_ARGUMENT");
                    BYTE okbuf[4096];
                    sz = sizeof(okbuf);
                    CHECK(pInfo(c, TRUE, &sz, okbuf) == 0, "PdhGetCounterInfoW valid buf succeeds");
                }
                if (q) pClose(q);
            }
            FreeLibrary(pdh);
        }
    }

    /* 3. powrprof.dll: SetActivePwrScheme with unmapped lpGlobal/lpPower + precedence */
    {
        HMODULE pp = LoadLibraryA("powrprof.dll");
        CHECK(pp != NULL, "load powrprof.dll");
        if (pp) {
            typedef BOOLEAN (WINAPI *fn_SetActive)(UINT, void *, void *);
            fn_SetActive pSet = (fn_SetActive)GetProcAddress(pp, "SetActivePwrScheme");
            if (pSet) {
                SetLastError(0);
                CHECK(!pSet(99999u, na, NULL), "SetActivePwrScheme bad ID + NA global");
                CHECK(GetLastError() == ERROR_FILE_NOT_FOUND, "SetActivePwrScheme bad ID precedence");
                SetLastError(0);
                CHECK(!pSet(0u, na, NULL), "SetActivePwrScheme valid ID + NA global");
                CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetActivePwrScheme NA global GLE");
                SetLastError(0);
                CHECK(!pSet(0u, NULL, na), "SetActivePwrScheme valid ID + NA power");
                CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetActivePwrScheme NA power GLE");
            }
            FreeLibrary(pp);
        }
    }

    /* 4. mscms.dll: InternalSetDeviceConfig + InternalGetDeviceConfig with RO buffer */
    {
        HMODULE cms = LoadLibraryA("mscms.dll");
        CHECK(cms != NULL, "load mscms.dll");
        if (cms) {
            typedef BOOL (WINAPI *fn_SetCfg)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD);
            typedef BOOL (WINAPI *fn_GetCfg)(LPCWSTR, LPCWSTR, DWORD, DWORD, void *, DWORD *);
            fn_SetCfg pSet = (fn_SetCfg)GetProcAddress(cms, "InternalSetDeviceConfig");
            fn_GetCfg pGet = (fn_GetCfg)GetProcAddress(cms, "InternalGetDeviceConfig");
            if (pSet && pGet) {
                BYTE payload[16] = "Wave881CmsData!";
                CHECK(pSet(NULL, L"W881_DEV", 1, 1, payload, sizeof(payload)), "InternalSetDeviceConfig");
                DWORD sz = sizeof(payload);
                SetLastError(0);
                CHECK(!pGet(NULL, L"W881_DEV", 1, 1, ro, &sz), "InternalGetDeviceConfig RO buf");
                CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "InternalGetDeviceConfig RO buf GLE");
                BYTE got[16] = {0};
                sz = sizeof(got);
                CHECK(pGet(NULL, L"W881_DEV", 1, 1, got, &sz) && sz == sizeof(payload) && memcmp(got, payload, sizeof(payload)) == 0,
                      "InternalGetDeviceConfig valid buf");
            }
            FreeLibrary(cms);
        }
    }

    /* 5. esent.dll: JetSetSystemParameterW / JetGetSystemParameterW / JetInit2 with bad pointers */
    {
        HMODULE ese = LoadLibraryA("esent.dll");
        CHECK(ese != NULL, "load esent.dll");
        if (ese) {
            typedef LONG (WINAPI *fn_JetSetSysW)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, const WCHAR *);
            typedef LONG (WINAPI *fn_JetGetSysW)(ULONG_PTR, ULONG_PTR, ULONG, ULONG_PTR *, WCHAR *, ULONG);
            typedef LONG (WINAPI *fn_JetInit2)(ULONG_PTR *, ULONG);
            typedef LONG (WINAPI *fn_JetGetTciW)(ULONG_PTR, ULONG_PTR, const WCHAR *, void *, ULONG, ULONG);
            fn_JetSetSysW pSet = (fn_JetSetSysW)GetProcAddress(ese, "JetSetSystemParameterW");
            fn_JetGetSysW pGet = (fn_JetGetSysW)GetProcAddress(ese, "JetGetSystemParameterW");
            fn_JetInit2 pInit2 = (fn_JetInit2)GetProcAddress(ese, "JetInit2");
            fn_JetGetTciW pTci = (fn_JetGetTciW)GetProcAddress(ese, "JetGetTableColumnInfoW");
            if (pSet && pGet && pInit2) {
                CHECK(pSet((ULONG_PTR *)na, 0, 1, 42, NULL) == -1003 /* JET_errInvalidParameter */,
                      "JetSetSystemParameterW NA pinstance");
                CHECK(pGet(0, 0, 1, (ULONG_PTR *)ro, NULL, 0) == -1003,
                      "JetGetSystemParameterW RO plParam");
                CHECK(pGet(0xDEAD881u, 0, 1, (ULONG_PTR *)ro, NULL, 0) == -1085 /* JET_errInvalidInstance */,
                      "JetGetSystemParameterW bad instance precedence");
                CHECK(pInit2((ULONG_PTR *)ro, 0) == -1003, "JetInit2 RO pinstance");
            }
            if (pTci) {
                BYTE colbuf[64] = {0};
                CHECK(pTci(0xDEAD881u, 0, (const WCHAR *)(ULONG_PTR)0x1, colbuf, sizeof(colbuf), 0 /* JET_ColInfo */) == -1104 /* JET_errInvalidSesid */,
                      "JetGetTableColumnInfoW bad sesid + unmapped szColumnName no crash");
            }
            FreeLibrary(ese);
        }
    }

    /* 6. setupapi.dll: SetupGetFileQueueFlags / StringTableStringFromIdEx with RO buffer */
    {
        HMODULE sa = LoadLibraryA("setupapi.dll");
        CHECK(sa != NULL, "load setupapi.dll");
        if (sa) {
            typedef void *(WINAPI *fn_OpenQ)(void);
            typedef BOOL (WINAPI *fn_CloseQ)(void *);
            typedef BOOL (WINAPI *fn_GetQFlags)(void *, DWORD *);
            typedef void *(WINAPI *fn_STInit)(void);
            typedef void (WINAPI *fn_STDestroy)(void *);
            typedef DWORD (WINAPI *fn_STAdd)(void *, const WCHAR *, DWORD);
            typedef BOOL (WINAPI *fn_STStrEx)(void *, DWORD, WCHAR *, DWORD *);
            fn_OpenQ pOQ = (fn_OpenQ)GetProcAddress(sa, "SetupOpenFileQueue");
            fn_CloseQ pCQ = (fn_CloseQ)GetProcAddress(sa, "SetupCloseFileQueue");
            fn_GetQFlags pGF = (fn_GetQFlags)GetProcAddress(sa, "SetupGetFileQueueFlags");
            fn_STInit pSTI = (fn_STInit)GetProcAddress(sa, "pSetupStringTableInitialize");
            fn_STDestroy pSTD = (fn_STDestroy)GetProcAddress(sa, "pSetupStringTableDestroy");
            fn_STAdd pSTA = (fn_STAdd)GetProcAddress(sa, "pSetupStringTableAddString");
            fn_STStrEx pSTS = (fn_STStrEx)GetProcAddress(sa, "pSetupStringTableStringFromIdEx");
            if (pOQ && pCQ && pGF) {
                void *q = pOQ();
                CHECK(q != NULL && q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue");
                if (q && q != INVALID_HANDLE_VALUE) {
                    SetLastError(0);
                    CHECK(!pGF(q, (DWORD *)ro), "SetupGetFileQueueFlags RO out");
                    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "SetupGetFileQueueFlags RO out GLE");
                    DWORD fl = 0;
                    CHECK(pGF(q, &fl), "SetupGetFileQueueFlags valid out");
                    pCQ(q);
                }
            }
            if (pSTI && pSTD && pSTA && pSTS) {
                void *st = pSTI();
                if (st) {
                    DWORD id = pSTA(st, L"Wave881Entry", 1 /* case-sensitive */);
                    CHECK(id != (DWORD)-1, "StringTableAddString");
                    DWORD len = 256;
                    CHECK(!pSTS(st, id, (WCHAR *)ro, &len), "StringTableStringFromIdEx RO buf");
                    WCHAR out[64] = {0};
                    len = sizeof(out);
                    CHECK(pSTS(st, id, out, &len) && _wcsicmp(out, L"Wave881Entry") == 0,
                          "StringTableStringFromIdEx valid buf");
                    pSTD(st);
                }
            }
            FreeLibrary(sa);
        }
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(na, 0, MEM_RELEASE);
}

int main(void)
{
    test_schannel_lockfree_table();
    test_classb_bad_pointers();
    if (g_fails) {
        printf("WAVE_881 FAIL (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("WAVE_881 OK\n");
    return 0;
}
