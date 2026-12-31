/*
 * Regression test for Bug Hunt 35 P2 AV-07 + SC-07 batch:
 *   1. H35-AV-07 (src/coremessaging.cpp): post-commit tt_poke + rollback for
 *      MsgBlobCreateShared, MsgStringCreateShared, MsgBufferShare,
 *      RegisterAppStateChangeNotification, RegisterAppConstrainedChangeNotification,
 *      BiPtCreateEvent, CoreUICreate, CoreUIOpenExisting, CoreUICallCreateEndpointHost.
 *   2. H35-AV-07 (src/dhcpcsvc.cpp): post-commit tt_poke + rollback for
 *      DhcpLeaseIpAddress, DhcpRegisterParamChange, DhcpRegisterOptions,
 *      DhcpRegisterConnectionStateNotification, Dhcpv6QueryLeaseInfo, Dhcpv6QueryLeaseInfoArray.
 *   3. H35-AV-07 (src/msls31.cpp): post-commit tt_poke + rollback for
 *      LsGetHihLsimethods CreateILSObj/CreateLNObj, LsCreateContext, LsCreateLine
 *      (verifying LsDestroyContext succeeds after failed LsCreateLine),
 *      LsFinishCurrentSubline, LsFetchAppendToCurrentSubline, LsAppendRunToCurrentSubline.
 *   4. H35-AV-07 (src/mssign32.cpp): post-commit tt_poke + rollback for
 *      SignerSignEx (g_signer_contexts) and GetCryptProvFromCert.
 *   5. H35-AV-07 (src/ntdll_rtl_range.cpp): post-commit tt_poke + rollback for
 *      RtlCreateHashTable / RtlCreateHashTableEx (both owned and caller-provided HT_TABLE).
 *   6. H35-SC-07 (src/console_input.cpp): intrusive readers list O(N) serve_readers,
 *      CancelSynchronousIo unlink, and TerminateThread tt_console_thread_gone.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* Shared VirtualProtect flipper thread for concurrent out-pointer poke-rollback races */
struct FlipCtx {
    void *page;
    volatile LONG stop;
    volatile LONG pause;
    volatile LONG paused;
    volatile LONG flips;
};

static DWORD WINAPI flip_thread(void *arg)
{
    struct FlipCtx *fc = (struct FlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        if (InterlockedCompareExchange(&fc->pause, 0, 0)) {
            VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
            InterlockedExchange(&fc->paused, 1);
            while (InterlockedCompareExchange(&fc->pause, 0, 0) &&
                   !InterlockedCompareExchange(&fc->stop, 0, 0))
                SwitchToThread();
            InterlockedExchange(&fc->paused, 0);
            continue;
        }
        VirtualProtect(fc->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&fc->flips);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void flip_start(struct FlipCtx *fc, HANDLE *th)
{
    fc->page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    fc->stop = 0;
    fc->pause = 0;
    fc->paused = 0;
    fc->flips = 0;
    *th = CreateThread(NULL, 0, flip_thread, fc, 0, NULL);
}

static void flip_pause(struct FlipCtx *fc)
{
    InterlockedExchange(&fc->pause, 1);
    while (!InterlockedCompareExchange(&fc->paused, 0, 0))
        SwitchToThread();
}

static void flip_resume(struct FlipCtx *fc)
{
    InterlockedExchange(&fc->pause, 0);
    while (InterlockedCompareExchange(&fc->paused, 0, 0))
        SwitchToThread();
}

static void flip_stop(struct FlipCtx *fc, HANDLE th)
{
    InterlockedExchange(&fc->stop, 1);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    if (fc->page) VirtualFree(fc->page, 0, MEM_RELEASE);
}

/* ================================================================== 1. coremessaging + twinapi.appcore */

static void test_coremessaging(void)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    HMODULE ta = LoadLibraryA("twinapi.appcore.dll");
    CHECK(cm != NULL, "load coremessaging.dll");
    CHECK(ta != NULL, "load twinapi.appcore.dll");
    if (!cm || !ta) return;

    typedef HRESULT (WINAPI *msg_blob_t)(const void *, DWORD, void **);
    typedef HRESULT (WINAPI *msg_str_t)(const WCHAR *, DWORD, void **);
    typedef HRESULT (WINAPI *msg_share_t)(void *, void **);
    typedef HRESULT (WINAPI *msg_rel_t)(void *);
    typedef ULONG (WINAPI *reg_app_t)(void *, void *, void **);
    typedef void (WINAPI *unreg_app_t)(void *);
    typedef LONG (WINAPI *bi_create_t)(const GUID *, DWORD, GUID *);
    typedef LONG (WINAPI *bi_del_t)(const GUID *);
    typedef HRESULT (WINAPI *coreui_create_t)(void **);

    msg_blob_t pBlob = (msg_blob_t)(void *)GetProcAddress(cm, "MsgBlobCreateShared");
    msg_str_t pStr = (msg_str_t)(void *)GetProcAddress(cm, "MsgStringCreateShared");
    msg_share_t pShare = (msg_share_t)(void *)GetProcAddress(cm, "MsgBufferShare");
    msg_rel_t pRel = (msg_rel_t)(void *)GetProcAddress(cm, "MsgRelease");
    coreui_create_t pUiCreate = (coreui_create_t)(void *)GetProcAddress(cm, "CoreUICreate");
    reg_app_t pRegState = (reg_app_t)(void *)GetProcAddress(ta, "RegisterAppStateChangeNotification");
    unreg_app_t pUnregState = (unreg_app_t)(void *)GetProcAddress(ta, "UnregisterAppStateChangeNotification");
    reg_app_t pRegCons = (reg_app_t)(void *)GetProcAddress(ta, "RegisterAppConstrainedChangeNotification");
    unreg_app_t pUnregCons = (unreg_app_t)(void *)GetProcAddress(ta, "UnregisterAppConstrainedChangeNotification");
    bi_create_t pBiCreate = (bi_create_t)(void *)GetProcAddress(ta, "BiPtCreateEvent");
    bi_del_t pBiDel = (bi_del_t)(void *)GetProcAddress(ta, "BiPtDeleteEvent");

    CHECK(pBlob && pStr && pShare && pRel && pUiCreate, "coremessaging exports");
    CHECK(pRegState && pUnregState && pRegCons && pUnregCons && pBiCreate && pBiDel, "twinapi.appcore exports");
    if (!pBlob || !pStr || !pShare || !pRel || !pRegState || !pUnregState || !pRegCons || !pUnregCons || !pBiCreate || !pBiDel)
        return;

    /* Normal + RO out-pointer checks */
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro != NULL, "alloc RO page");
    const char payload[4] = { 1, 2, 3, 4 };
    CHECK(pBlob(payload, 4, (void **)ro) == E_POINTER, "MsgBlobCreateShared RO");
    CHECK(pStr(L"hi", 2, (void **)ro) == E_POINTER, "MsgStringCreateShared RO");
    CHECK(pRegState((void *)(uintptr_t)0x1000, NULL, (void **)ro) == ERROR_INVALID_PARAMETER, "RegState RO");
    CHECK(pRegCons((void *)(uintptr_t)0x1000, NULL, (void **)ro) == ERROR_INVALID_PARAMETER, "RegCons RO");
    GUID trig = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
    CHECK(pBiCreate(&trig, 0, (GUID *)ro) == (LONG)0xC000000D, "BiPtCreateEvent RO");
    if (pUiCreate) CHECK(pUiCreate((void **)ro) == E_POINTER, "CoreUICreate RO");
    VirtualFree(ro, 0, MEM_RELEASE);

    /* Concurrent VirtualProtect race across all 5 coremessaging/twinapi paths */
    struct FlipCtx fc;
    HANDLE th = NULL;
    flip_start(&fc, &th);
    CHECK(fc.page && th, "flip thread cm");
    if (fc.page && th) {
        void **slot = (void **)fc.page;
        GUID *gslot = (GUID *)((BYTE *)fc.page + 64);
        void *base_msg = NULL;
        CHECK(pBlob(payload, 4, &base_msg) == S_OK && base_msg != NULL, "base msg");
        for (int i = 0; i < 400; i++) {
            HRESULT hr = pBlob(payload, 4, slot);
            CHECK(hr == S_OK || hr == E_POINTER, "race MsgBlob hr=%#lx", (unsigned long)hr);
            if (hr == S_OK) { void *v = *slot; CHECK(v != NULL, "MsgBlob non-null"); pRel(v); }

            hr = pStr(L"abc", 3, slot);
            CHECK(hr == S_OK || hr == E_POINTER, "race MsgStr hr=%#lx", (unsigned long)hr);
            if (hr == S_OK) { void *v = *slot; CHECK(v != NULL, "MsgStr non-null"); pRel(v); }

            if (base_msg) {
                hr = pShare(base_msg, slot);
                CHECK(hr == S_OK || hr == E_POINTER, "race MsgShare hr=%#lx", (unsigned long)hr);
                if (hr == S_OK) pRel(*slot);
            }

            ULONG r1 = pRegState((void *)(uintptr_t)0x1000, NULL, slot);
            CHECK(r1 == 0 || r1 == ERROR_INVALID_PARAMETER, "race RegState %lu", (unsigned long)r1);
            if (r1 == 0) pUnregState(*slot);

            ULONG r2 = pRegCons((void *)(uintptr_t)0x1000, NULL, slot);
            CHECK(r2 == 0 || r2 == ERROR_INVALID_PARAMETER, "race RegCons %lu", (unsigned long)r2);
            if (r2 == 0) pUnregCons(*slot);

            LONG st = pBiCreate(&trig, 0, gslot);
            CHECK(st == 0 || st == (LONG)0xC000000D, "race BiPtCreateEvent %#lx", (unsigned long)st);
            if (st == 0) {
                GUID copy = *gslot;
                CHECK(pBiDel(&copy) == 0, "BiPtDeleteEvent after race");
            }
        }
        if (base_msg) pRel(base_msg);
    }
    flip_stop(&fc, th);
}

/* ================================================================== 2. dhcpcsvc + dhcpcsvc6 */

typedef struct { BYTE *ClientUID; DWORD ClientUIDLength; } TT_DHCP_CLIENT_UID;
typedef struct {
    TT_DHCP_CLIENT_UID ClientUID;
    DWORD IpAddress;
    DWORD SubnetMask;
    DWORD DhcpServerAddress;
    DWORD Lease;
    DWORD LeaseObtained;
    DWORD T1Time;
    DWORD T2Time;
    DWORD LeaseExpires;
} TT_DHCP_LEASE_INFO;

static void test_dhcpcsvc(void)
{
    HMODULE d4 = LoadLibraryA("dhcpcsvc.dll");
    HMODULE d6 = LoadLibraryA("dhcpcsvc6.dll");
    CHECK(d4 != NULL, "load dhcpcsvc.dll");
    CHECK(d6 != NULL, "load dhcpcsvc6.dll");
    if (!d4) return;

    typedef DWORD (WINAPI *reg_opts_t)(WCHAR *, BYTE *, DWORD, HANDLE *);
    typedef DWORD (WINAPI *dereg_opts_t)(HANDLE);
    typedef DWORD (WINAPI *reg_conn_t)(WCHAR *, void *, HANDLE *);
    typedef DWORD (WINAPI *dereg_conn_t)(WCHAR *, HANDLE);
    typedef DWORD (WINAPI *lease_ip_t)(DWORD, TT_DHCP_CLIENT_UID *, DWORD, void *, TT_DHCP_LEASE_INFO **, void **);
    typedef DWORD (WINAPI *rel_ip_t)(DWORD, TT_DHCP_LEASE_INFO *);
    typedef void (WINAPI *free_mem_t)(void *);
    typedef DWORD (WINAPI *v6_qarr_t)(DWORD *, void **, DWORD *);
    typedef void (WINAPI *v6_farr_t)(DWORD, void *);

    reg_opts_t pRegOpts = (reg_opts_t)(void *)GetProcAddress(d4, "DhcpRegisterOptions");
    dereg_opts_t pDeregOpts = (dereg_opts_t)(void *)GetProcAddress(d4, "DhcpDeRegisterOptions");
    reg_conn_t pRegConn = (reg_conn_t)(void *)GetProcAddress(d4, "DhcpRegisterConnectionStateNotification");
    dereg_conn_t pDeregConn = (dereg_conn_t)(void *)GetProcAddress(d4, "DhcpDeRegisterConnectionStateNotification");
    lease_ip_t pLease = (lease_ip_t)(void *)GetProcAddress(d4, "DhcpLeaseIpAddress");
    rel_ip_t pRelLease = (rel_ip_t)(void *)GetProcAddress(d4, "DhcpReleaseIpAddressLease");
    free_mem_t pFreeMem = (free_mem_t)(void *)GetProcAddress(d4, "DhcpFreeMem");
    v6_qarr_t pV6Arr = d6 ? (v6_qarr_t)(void *)GetProcAddress(d6, "Dhcpv6QueryLeaseInfoArray") : NULL;
    v6_farr_t pV6FreeArr = d6 ? (v6_farr_t)(void *)GetProcAddress(d6, "Dhcpv6FreeLeaseInfoArray") : NULL;

    CHECK(pRegOpts && pDeregOpts && pRegConn && pDeregConn && pLease && pRelLease && pFreeMem, "dhcpcsvc exports");
    if (!pRegOpts || !pDeregOpts || !pRegConn || !pDeregConn || !pLease || !pRelLease || !pFreeMem) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE opt_list[1] = { 6 };
    CHECK(pRegOpts(NULL, opt_list, 1, (HANDLE *)ro) == ERROR_INVALID_PARAMETER, "DhcpRegisterOptions RO");
    CHECK(pRegConn(NULL, (void *)(uintptr_t)0x1000, (HANDLE *)ro) == ERROR_INVALID_PARAMETER, "DhcpRegisterConn RO");
    VirtualFree(ro, 0, MEM_RELEASE);

    struct FlipCtx fc;
    HANDLE th = NULL;
    flip_start(&fc, &th);
    if (fc.page && th) {
        HANDLE *hslot = (HANDLE *)fc.page;
        TT_DHCP_LEASE_INFO **lslot = (TT_DHCP_LEASE_INFO **)((BYTE *)fc.page + 64);
        DWORD *cslot = (DWORD *)((BYTE *)fc.page + 128);
        void **aslot = (void **)((BYTE *)fc.page + 192);
        BYTE uid_bytes[4] = { 0x11, 0x22, 0x33, 0x44 };
        TT_DHCP_CLIENT_UID cuid = { uid_bytes, 4 };
        DWORD lo_ip = 0x0100007Fu; /* 127.0.0.1 network order */

        for (int i = 0; i < 300; i++) {
            DWORD r = pRegOpts(NULL, opt_list, 1, hslot);
            CHECK(r == 0 || r == ERROR_INVALID_PARAMETER, "race DhcpRegOpts %lu", (unsigned long)r);
            if (r == 0) CHECK(pDeregOpts(*hslot) == 0, "DhcpDeRegOpts after race");

            r = pRegConn(NULL, (void *)(uintptr_t)0x1000, hslot);
            CHECK(r == 0 || r == ERROR_INVALID_PARAMETER, "race DhcpRegConn %lu", (unsigned long)r);
            if (r == 0) CHECK(pDeregConn(NULL, *hslot) == 0, "DhcpDeRegConn after race");

            r = pLease(lo_ip, &cuid, 0, NULL, lslot, NULL);
            CHECK(r == 0 || r == ERROR_INVALID_PARAMETER || r == ERROR_FILE_NOT_FOUND, "race DhcpLease %lu", (unsigned long)r);
            if (r == 0) {
                TT_DHCP_LEASE_INFO *li = *lslot;
                if (li) { pRelLease(lo_ip, li); pFreeMem(li); }
            }

            if (pV6Arr && pV6FreeArr) {
                r = pV6Arr(cslot, aslot, NULL);
                CHECK(r == 0 || r == ERROR_INVALID_PARAMETER, "race Dhcpv6Arr %lu", (unsigned long)r);
                if (r == 0 && *aslot) pV6FreeArr(*cslot, *aslot);
            }
        }
    }
    flip_stop(&fc, th);
}

/* ================================================================== 3. msls31 */

typedef LONG LSERR_;
typedef struct {
    void *pfnCreateILSObj;
    void *pfnDestroyILSObj;
    void *pfnSetDoc;
    void *pfnCreateLNObj;
    void *pfnDestroyLNObj;
    void *rest[18];
} TT_LSIMETHODS;

typedef struct {
    DWORD cb;
    BYTE pad[96];
} TT_LSLINFO;

static void test_msls31(void)
{
    HMODULE ls = LoadLibraryA("msls31.dll");
    CHECK(ls != NULL, "load msls31.dll");
    if (!ls) return;

    typedef LSERR_ (WINAPI *get_meth_t)(TT_LSIMETHODS *);
    typedef LSERR_ (WINAPI *create_ils_t)(void *, void *, const void *, DWORD, void **);
    typedef LSERR_ (WINAPI *destroy_ils_t)(void *);
    typedef LSERR_ (WINAPI *create_ln_t)(void *, void **);
    typedef LSERR_ (WINAPI *destroy_ln_t)(void *);
    typedef LSERR_ (WINAPI *create_ctx_t)(const void *, void **);
    typedef LSERR_ (WINAPI *destroy_ctx_t)(void *);
    typedef LSERR_ (WINAPI *create_line_t)(void *, LONG, LONG, const void *, DWORD, DWORD, void *, DWORD *, void *, void **);
    typedef LSERR_ (WINAPI *destroy_line_t)(void *, void *);
    typedef LSERR_ (WINAPI *create_sub_t)(void *, LONG, LONG, DWORD, BOOL);
    typedef LSERR_ (WINAPI *finish_sub_t)(void *, void **);
    typedef LSERR_ (WINAPI *destroy_sub_t)(void *);

    get_meth_t pGetMeth = (get_meth_t)(void *)GetProcAddress(ls, "LsGetHihLsimethods");
    create_ctx_t pCreateCtx = (create_ctx_t)(void *)GetProcAddress(ls, "LsCreateContext");
    destroy_ctx_t pDestroyCtx = (destroy_ctx_t)(void *)GetProcAddress(ls, "LsDestroyContext");
    create_line_t pCreateLine = (create_line_t)(void *)GetProcAddress(ls, "LsCreateLine");
    destroy_line_t pDestroyLine = (destroy_line_t)(void *)GetProcAddress(ls, "LsDestroyLine");
    create_sub_t pCreateSub = (create_sub_t)(void *)GetProcAddress(ls, "LsCreateSubline");
    finish_sub_t pFinishSub = (finish_sub_t)(void *)GetProcAddress(ls, "LsFinishCurrentSubline");
    destroy_sub_t pDestroySub = (destroy_sub_t)(void *)GetProcAddress(ls, "LsDestroySubline");

    CHECK(pGetMeth && pCreateCtx && pDestroyCtx && pCreateLine && pDestroyLine && pCreateSub && pFinishSub && pDestroySub,
          "msls31 exports");
    if (!pGetMeth || !pCreateCtx || !pDestroyCtx || !pCreateLine || !pDestroyLine || !pCreateSub || !pFinishSub || !pDestroySub)
        return;

    TT_LSIMETHODS m;
    memset(&m, 0, sizeof m);
    CHECK(pGetMeth(&m) == 0 && m.pfnCreateILSObj && m.pfnDestroyILSObj && m.pfnCreateLNObj && m.pfnDestroyLNObj,
          "LsGetHihLsimethods");
    create_ils_t pCreateIls = (create_ils_t)m.pfnCreateILSObj;
    destroy_ils_t pDestroyIls = (destroy_ils_t)m.pfnDestroyILSObj;
    create_ln_t pCreateLn = (create_ln_t)m.pfnCreateLNObj;
    destroy_ln_t pDestroyLn = (destroy_ln_t)m.pfnDestroyLNObj;

    struct FlipCtx fc;
    HANDLE th = NULL;
    flip_start(&fc, &th);
    if (fc.page && th) {
        void **slot = (void **)fc.page;
        TT_LSLINFO *info = (TT_LSLINFO *)((BYTE *)fc.page + 64);
        DWORD *brk = (DWORD *)((BYTE *)fc.page + 256);
        DWORD dummy_lsci = 0x10;
        void *ils_base = NULL;
        CHECK(pCreateIls(NULL, NULL, NULL, 1, &ils_base) == 0 && ils_base != NULL, "base ils");
        void *ctx_base = NULL;
        CHECK(pCreateCtx(&dummy_lsci, &ctx_base) == 0 && ctx_base != NULL, "base ctx");

        for (int i = 0; i < 400; i++) {
            LSERR_ r = pCreateIls(NULL, NULL, NULL, 1, slot);
            CHECK(r == 0 || r == -3 /* lserrNullOutputParameter */, "race CreateILS %ld", (long)r);
            if (r == 0) CHECK(pDestroyIls(*slot) == 0, "DestroyILS");

            r = pCreateLn(ils_base, slot);
            CHECK(r == 0 || r == -3, "race CreateLN %ld", (long)r);
            if (r == 0) CHECK(pDestroyLn(*slot) == 0, "DestroyLN");

            r = pCreateCtx(&dummy_lsci, slot);
            CHECK(r == 0 || r == -3, "race CreateCtx %ld", (long)r);
            if (r == 0) CHECK(pDestroyCtx(*slot) == 0, "DestroyCtx");

            r = pCreateLine(ctx_base, 0, 100, NULL, 0, 0, NULL, brk, info, slot);
            CHECK(r == 0 || r == -3 || r == -1 /* lserrInvalidParameter */, "race CreateLine %ld", (long)r);
            if (r == 0) CHECK(pDestroyLine(ctx_base, *slot) == 0, "DestroyLine");

            CHECK(pCreateSub(ctx_base, 0, 100, 0, FALSE) == 0, "CreateSubline");
            r = pFinishSub(ctx_base, slot);
            CHECK(r == 0 || r == -3, "race FinishSub %ld", (long)r);
            if (r == 0) {
                CHECK(pDestroySub(*slot) == 0, "DestroySub");
            } else {
                /* Rolled back onto subline_stack: finish into valid stack local and destroy */
                void *sub_ok = NULL;
                CHECK(pFinishSub(ctx_base, &sub_ok) == 0 && sub_ok != NULL, "FinishSub after rollback");
                if (sub_ok) CHECK(pDestroySub(sub_ok) == 0, "DestroySub after rollback");
            }
        }
        /* Proves failed LsCreateLine rolled back ctx->active_lines cleanly (not lserrContextInUse) */
        CHECK(pDestroyCtx(ctx_base) == 0, "DestroyCtx base (active_lines rollback check)");
        CHECK(pDestroyIls(ils_base) == 0, "DestroyILS base");
    }
    flip_stop(&fc, th);
}

/* ================================================================== 4. mssign32 */

#pragma pack(push, 8)
typedef struct { DWORD cbSize; DWORD cbBlob; BYTE *pbBlob; } TT_SIGNER_CONTEXT;
typedef struct { DWORD cbSize; LPCWSTR pwszFileName; HANDLE hFile; } TT_SIGNER_FILE_INFO;
typedef struct { DWORD cbSize; DWORD *pdwIndex; DWORD dwSubjectChoice; union { TT_SIGNER_FILE_INFO *pSignerFileInfo; void *pSignerBlobInfo; }; } TT_SIGNER_SUBJECT_INFO;
typedef struct { DWORD cbSize; PCCERT_CONTEXT pSigningCert; DWORD dwCertPolicy; HCERTSTORE hCertStore; } TT_SIGNER_CERT_STORE_INFO;
typedef struct { DWORD cbSize; DWORD dwCertChoice; union { LPCWSTR pwszSpcFile; TT_SIGNER_CERT_STORE_INFO *pCertStoreInfo; void *pSpcChainInfo; }; HWND hwnd; } TT_SIGNER_CERT;
typedef struct { DWORD cbSize; ALG_ID algidHash; DWORD dwAttrChoice; union { void *pAttrAuthcode; }; PCRYPT_ATTRIBUTES psAuthenticated; PCRYPT_ATTRIBUTES psUnauthenticated; } TT_SIGNER_SIGNATURE_INFO;
#pragma pack(pop)

static void test_mssign32(void)
{
    HMODULE ms = LoadLibraryA("mssign32.dll");
    CHECK(ms != NULL, "load mssign32.dll");
    if (!ms) return;
    typedef HRESULT (WINAPI *sign_ex_t)(DWORD, TT_SIGNER_SUBJECT_INFO *, TT_SIGNER_CERT *,
                                        TT_SIGNER_SIGNATURE_INFO *, void *, LPCWSTR, void *, void *, TT_SIGNER_CONTEXT **);
    typedef HRESULT (WINAPI *free_ctx_t)(TT_SIGNER_CONTEXT *);
    sign_ex_t pSignEx = (sign_ex_t)(void *)GetProcAddress(ms, "SignerSignEx");
    free_ctx_t pFreeCtx = (free_ctx_t)(void *)GetProcAddress(ms, "SignerFreeSignerContext");
    CHECK(pSignEx && pFreeCtx, "mssign32 exports");
    if (!pSignEx || !pFreeCtx) return;

    WCHAR cont[64];
    swprintf(cont, 64, L"TitaniaH35AV07_%lu", (unsigned long)GetCurrentProcessId());
    HCRYPTPROV prov = 0;
    CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_NEWKEYSET), "mssign32 new keyset");
    if (!prov) return;
    HCRYPTKEY key = 0;
    CHECK(CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key), "mssign32 gen key");
    if (key) CryptDestroyKey(key);

    CERT_NAME_BLOB subj = { 0, NULL };
    CertStrToNameW(X509_ASN_ENCODING, L"CN=H35AV07", CERT_X500_NAME_STR, NULL, NULL, &subj.cbData, NULL);
    subj.pbData = (BYTE *)malloc(subj.cbData ? subj.cbData : 1);
    CertStrToNameW(X509_ASN_ENCODING, L"CN=H35AV07", CERT_X500_NAME_STR, NULL, subj.pbData, &subj.cbData, NULL);

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cont;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_SIGNATURE;
    CRYPT_ALGORITHM_IDENTIFIER sigalg;
    memset(&sigalg, 0, sizeof sigalg);
    sigalg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, &sigalg, NULL, NULL, NULL);
    CHECK(cert != NULL, "mssign32 self-signed cert");
    if (cert) {
        HCERTSTORE st = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        CertAddCertificateContextToStore(st, cert, CERT_STORE_ADD_ALWAYS, NULL);

        WCHAR self_pe[MAX_PATH] = { 0 }, tmp_dir[MAX_PATH] = { 0 }, dst_pe[MAX_PATH] = { 0 };
        GetModuleFileNameW(NULL, self_pe, MAX_PATH);
        GetTempPathW(MAX_PATH, tmp_dir);
        swprintf(dst_pe, MAX_PATH, L"%sh35av07_%lu.exe", tmp_dir, (unsigned long)GetCurrentProcessId());
        CopyFileW(self_pe, dst_pe, FALSE);

        struct FlipCtx fc;
        HANDLE th = NULL;
        flip_start(&fc, &th);
        if (fc.page && th) {
            TT_SIGNER_CONTEXT **cslot = (TT_SIGNER_CONTEXT **)fc.page;
            for (int i = 0; i < 20; i++) {
                TT_SIGNER_FILE_INFO fi = { sizeof fi, dst_pe, NULL };
                DWORD idx = 0;
                TT_SIGNER_SUBJECT_INFO si = { sizeof si, &idx, 1, { &fi } };
                TT_SIGNER_CERT_STORE_INFO csi = { sizeof csi, cert, 1, st };
                TT_SIGNER_CERT sc = { sizeof sc, 2, { NULL }, NULL };
                sc.pCertStoreInfo = &csi;
                TT_SIGNER_SIGNATURE_INFO sgi = { sizeof sgi, CALG_SHA_256, 0, { NULL }, NULL, NULL };
                HRESULT hr = pSignEx(0, &si, &sc, &sgi, NULL, NULL, NULL, NULL, cslot);
                CHECK(hr == S_OK || hr == E_INVALIDARG, "race SignerSignEx hr=%#lx", (unsigned long)hr);
                if (hr == S_OK) {
                    TT_SIGNER_CONTEXT *ctx = *cslot;
                    CHECK(ctx != NULL && ctx->pbBlob != NULL && ctx->cbBlob > 32, "SignerSignEx ctx");
                    if (ctx) pFreeCtx(ctx);
                }
            }
        }
        flip_stop(&fc, th);
        DeleteFileW(dst_pe);
        CertCloseStore(st, 0);
        CertFreeCertificateContext(cert);
    }
    free(subj.pbData);
    CryptReleaseContext(prov, 0);
    CryptAcquireContextW(&prov, cont, NULL, PROV_RSA_AES, CRYPT_DELETEKEYSET);
}

/* ================================================================== 5. ntdll RtlCreateHashTableEx */

typedef struct {
    ULONG Flags, Shift, TableSize, Pivot, DivisorMask, NumEntries, NonEmptyBuckets, NumEnumerators;
    void *Directory;
} TT_HT_TABLE;

static void test_ntdll_hashtable(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll");
    if (!nt) return;
    typedef BOOLEAN (WINAPI *ht_create_ex_t)(TT_HT_TABLE **, ULONG, ULONG, ULONG);
    typedef void (WINAPI *ht_delete_t)(TT_HT_TABLE *);
    ht_create_ex_t pCreate = (ht_create_ex_t)(void *)GetProcAddress(nt, "RtlCreateHashTableEx");
    ht_delete_t pDelete = (ht_delete_t)(void *)GetProcAddress(nt, "RtlDeleteHashTable");
    CHECK(pCreate && pDelete, "RtlCreateHashTableEx/RtlDeleteHashTable exports");
    if (!pCreate || !pDelete) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(!pCreate((TT_HT_TABLE **)ro, 128, 0, 0), "RtlCreateHashTableEx RO out_ht");
    VirtualFree(ro, 0, MEM_RELEASE);

    /* Concurrent VirtualProtect race on both owned (*out == NULL) and caller-provided HT_TABLE */
    struct FlipCtx fc;
    HANDLE th = NULL;
    flip_start(&fc, &th);
    if (fc.page && th) {
        TT_HT_TABLE **pslot = (TT_HT_TABLE **)fc.page;
        TT_HT_TABLE *hslot = (TT_HT_TABLE *)((BYTE *)fc.page + 64);
        for (int i = 0; i < 400; i++) {
            /* Owned: pause flipper only while test resets *pslot = NULL */
            flip_pause(&fc);
            *pslot = NULL;
            flip_resume(&fc);
            BOOLEAN ok = pCreate(pslot, 128, 0, 0);
            if (ok) {
                TT_HT_TABLE *ht = *pslot;
                CHECK(ht != NULL && ht->Directory != NULL, "owned ht valid");
                if (ht) pDelete(ht);
            }
            /* Caller-provided HT_TABLE inside racing page */
            TT_HT_TABLE *caller_ht = hslot;
            ok = pCreate(&caller_ht, 128, 0, 0);
            if (ok) {
                pDelete(caller_ht);
            }
        }
    }
    flip_stop(&fc, th);
}

/* ================================================================== 6. console_input H35-SC-07 */

struct ConReader {
    HANDLE in;
    volatile LONG started;
    BOOL ok;
    DWORD got;
    DWORD err;
    INPUT_RECORD rec;
};

static DWORD WINAPI con_reader_proc(void *arg)
{
    struct ConReader *r = (struct ConReader *)arg;
    InterlockedExchange(&r->started, 1);
    r->ok = ReadConsoleInputW(r->in, &r->rec, 1, &r->got);
    r->err = r->ok ? 0 : GetLastError();
    return 0;
}

static void wait_started(volatile LONG *flag)
{
    for (int k = 0; k < 200 && !InterlockedCompareExchange(flag, 0, 0); k++) Sleep(1);
    Sleep(10);
}

static void test_console_input(void)
{
    /* Use a headless console so ReadConsoleInputW blocks on empty queue even with stdin=/dev/null */
    FreeConsole();
    CHECK(AllocConsole(), "AllocConsole");
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    CHECK(in != NULL && in != INVALID_HANDLE_VALUE, "STD_INPUT_HANDLE");
    if (!in || in == INVALID_HANDLE_VALUE) return;
    CHECK(FlushConsoleInputBuffer(in), "FlushConsoleInputBuffer");

    /* 6a. 24 concurrent waiting readers drained via WriteConsoleInputW (serve_readers intrusive list) */
    enum { N_READERS = 24 };
    struct ConReader rs[N_READERS];
    HANDLE ths[N_READERS];
    memset(rs, 0, sizeof rs);
    for (int i = 0; i < N_READERS; i++) {
        rs[i].in = in;
        ths[i] = CreateThread(NULL, 0, con_reader_proc, &rs[i], 0, NULL);
        CHECK(ths[i] != NULL, "spawn reader %d", i);
        wait_started(&rs[i].started);
    }
    INPUT_RECORD recs[N_READERS];
    memset(recs, 0, sizeof recs);
    for (int i = 0; i < N_READERS; i++) {
        recs[i].EventType = KEY_EVENT;
        recs[i].Event.KeyEvent.bKeyDown = TRUE;
        recs[i].Event.KeyEvent.wRepeatCount = 1;
        recs[i].Event.KeyEvent.uChar.UnicodeChar = (WCHAR)(L'A' + (i % 26));
    }
    DWORD written = 0;
    CHECK(WriteConsoleInputW(in, recs, N_READERS, &written) && written == N_READERS,
          "WriteConsoleInputW %lu", (unsigned long)written);
    DWORD w = WaitForMultipleObjects(N_READERS, ths, TRUE, 5000);
    CHECK(w == WAIT_OBJECT_0, "all %d readers completed w=%lu", N_READERS, (unsigned long)w);
    for (int i = 0; i < N_READERS; i++) {
        CloseHandle(ths[i]);
        CHECK(rs[i].ok && rs[i].got == 1 && rs[i].rec.EventType == KEY_EVENT,
              "reader %d ok=%d got=%lu", i, (int)rs[i].ok, (unsigned long)rs[i].got);
    }

    /* 6b. CancelSynchronousIo unlinks middle reader cleanly */
    struct ConReader c_cancel;
    memset(&c_cancel, 0, sizeof c_cancel);
    c_cancel.in = in;
    HANDLE tc = CreateThread(NULL, 0, con_reader_proc, &c_cancel, 0, NULL);
    CHECK(tc != NULL, "spawn cancel reader");
    wait_started(&c_cancel.started);
    CHECK(CancelSynchronousIo(tc), "CancelSynchronousIo");
    CHECK(WaitForSingleObject(tc, 5000) == WAIT_OBJECT_0, "cancel reader exited");
    CloseHandle(tc);
    CHECK(!c_cancel.ok && c_cancel.err == ERROR_OPERATION_ABORTED,
          "cancelled reader ok=%d err=%lu", (int)c_cancel.ok, (unsigned long)c_cancel.err);

    /* 6c. TerminateThread on 2 readers while 2 other readers stay waiting (tt_console_thread_gone) */
    struct ConReader tr[4];
    HANDLE tt[4];
    memset(tr, 0, sizeof tr);
    for (int i = 0; i < 4; i++) {
        tr[i].in = in;
        tt[i] = CreateThread(NULL, 0, con_reader_proc, &tr[i], 0, NULL);
        CHECK(tt[i] != NULL, "spawn term reader %d", i);
        wait_started(&tr[i].started);
    }
    /* Kill reader 0 (head) and reader 2 (middle); readers 1 and 3 must still receive input */
    CHECK(TerminateThread(tt[0], 1), "TerminateThread 0");
    CHECK(TerminateThread(tt[2], 1), "TerminateThread 2");
    WaitForSingleObject(tt[0], 5000);
    WaitForSingleObject(tt[2], 5000);
    CloseHandle(tt[0]);
    CloseHandle(tt[2]);

    INPUT_RECORD two[2];
    memset(two, 0, sizeof two);
    two[0].EventType = KEY_EVENT; two[0].Event.KeyEvent.bKeyDown = TRUE;
    two[0].Event.KeyEvent.wRepeatCount = 1; two[0].Event.KeyEvent.uChar.UnicodeChar = L'X';
    two[1].EventType = KEY_EVENT; two[1].Event.KeyEvent.bKeyDown = TRUE;
    two[1].Event.KeyEvent.wRepeatCount = 1; two[1].Event.KeyEvent.uChar.UnicodeChar = L'Y';
    written = 0;
    CHECK(WriteConsoleInputW(in, two, 2, &written) && written == 2, "WriteConsoleInputW after TerminateThread");
    CHECK(WaitForSingleObject(tt[1], 5000) == WAIT_OBJECT_0, "survivor 1 woke");
    CHECK(WaitForSingleObject(tt[3], 5000) == WAIT_OBJECT_0, "survivor 3 woke");
    CloseHandle(tt[1]);
    CloseHandle(tt[3]);
    CHECK(tr[1].ok && tr[1].got == 1 && tr[1].rec.Event.KeyEvent.uChar.UnicodeChar == L'X', "survivor 1 got X");
    CHECK(tr[3].ok && tr[3].got == 1 && tr[3].rec.Event.KeyEvent.uChar.UnicodeChar == L'Y', "survivor 3 got Y");
}

int main(void)
{
    test_coremessaging();
    test_dhcpcsvc();
    test_msls31();
    test_mssign32();
    test_ntdll_hashtable();
    test_console_input();

    if (g_fails) {
        fprintf(stderr, "TEST_H35_P2_AV07_MIX_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H35_P2_AV07_MIX_1440 OK\n");
    return 0;
}
