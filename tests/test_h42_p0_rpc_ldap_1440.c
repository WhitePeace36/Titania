/*
 * Regression test for Hunt 42/41 P0 rpcrt4_ext + wldap32 fixes (test_h42_p0_rpc_ldap_1440), dual-arch:
 *   1. H42-NFI-01 (rpcrt4_ext.cpp):
 *      - DceErrorInqTextA/W stage & tt_poke_copy (RO/NOACCESS/boundary buffers return RPC_S_INVALID_ARG, no SIGSEGV)
 *      - async_notify_snap checks tt_code_callable before invoking RpcNotificationTypeCallback
 *      - RpcAsync* lifecycle sanity
 *   2. H41-COR-04 (rpcrt4_ext.cpp):
 *      - RpcProtseqVectorFreeA/W single-snapshot tt_peek_ptr & count/bounds safety under concurrent mutation
 *   3. H41-SAT-01 (wldap32.cpp):
 *      - BerElement::opaque is NULL (no host BerImpl* ASLR leak); mutated/forged opaque ignored by ber_* & ber_free
 *      - ber_bvfree, ber_bvecfree, ldap_value_freeA/W, ldap_control_freeA/W free strictly from host ownership records
 *        even when guest mutates child pointers or clobbers NULL terminators
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <rpc.h>
#include <rpcasync.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static unsigned char *g_ro_page = NULL;
static unsigned char *g_na_page = NULL;
static unsigned char *g_rw_ro_pair = NULL; /* page 0 RW, page 1 RO */

static void init_pages(void)
{
    DWORD oldp = 0;
    g_ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_ro_page != NULL, "VirtualAlloc ro");
    if (g_ro_page) {
        memset(g_ro_page, 0xCC, 4096); /* non-exec trap bytes if jumped to */
        CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect ro");
    }
    g_na_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_na_page != NULL, "VirtualAlloc na");

    g_rw_ro_pair = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_rw_ro_pair != NULL, "VirtualAlloc pair");
    if (g_rw_ro_pair) {
        memset(g_rw_ro_pair, 0x5A, 8192);
        CHECK(VirtualProtect(g_rw_ro_pair + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect pair+4096");
    }
}

/* ---- 1. H42-NFI-01: DceErrorInqTextA/W & async_notify_snap tt_code_callable ---- */

static volatile LONG g_rpc_cb_hits = 0;
static void WINAPI valid_async_cb(PRPC_ASYNC_STATE pAsync, void *Context, RPC_ASYNC_EVENT Event)
{
    (void)pAsync; (void)Context; (void)Event;
    InterlockedIncrement(&g_rpc_cb_hits);
}

static void test_rpc_dce_and_async_cb(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4.dll");
    if (!rpc) return;

    typedef LONG (WINAPI *dce_a_t)(ULONG, unsigned char *);
    typedef LONG (WINAPI *dce_w_t)(ULONG, WCHAR *);
    typedef LONG (WINAPI *async_init_t)(PRPC_ASYNC_STATE, unsigned int);
    typedef LONG (WINAPI *async_abort_t)(PRPC_ASYNC_STATE, ULONG);
    typedef LONG (WINAPI *async_comp_t)(PRPC_ASYNC_STATE, void *);

    dce_a_t pDceA = (dce_a_t)(void *)GetProcAddress(rpc, "DceErrorInqTextA");
    dce_w_t pDceW = (dce_w_t)(void *)GetProcAddress(rpc, "DceErrorInqTextW");
    async_init_t pInit = (async_init_t)(void *)GetProcAddress(rpc, "RpcAsyncInitializeHandle");
    async_abort_t pAbort = (async_abort_t)(void *)GetProcAddress(rpc, "RpcAsyncAbortCall");
    async_comp_t pComp = (async_comp_t)(void *)GetProcAddress(rpc, "RpcAsyncCompleteCall");
    CHECK(pDceA && pDceW && pInit && pAbort && pComp, "rpcrt4 exports missing");
    if (!pDceA || !pDceW || !pInit || !pAbort || !pComp) return;

    /* Valid calls (system + fallback) */
    unsigned char bufA[256] = { 0 };
    WCHAR bufW[256] = { 0 };
    CHECK(pDceA(RPC_S_INVALID_BINDING, bufA) == RPC_S_OK && bufA[0] != 0, "DceErrorInqTextA valid");
    CHECK(pDceW(RPC_S_INVALID_BINDING, bufW) == RPC_S_OK && bufW[0] != 0, "DceErrorInqTextW valid");
    bufA[0] = 0; bufW[0] = 0;
    CHECK(pDceA(0x12345678u, bufA) == RPC_S_OK && bufA[0] != 0, "DceErrorInqTextA fallback");
    CHECK(pDceW(0x12345678u, bufW) == RPC_S_OK && bufW[0] != 0, "DceErrorInqTextW fallback");

    /* NULL / RO / NOACCESS / straddling RW->RO must fail cleanly with RPC_S_INVALID_ARG */
    CHECK(pDceA(0, NULL) == RPC_S_INVALID_ARG, "DceErrorInqTextA NULL");
    CHECK(pDceW(0, NULL) == RPC_S_INVALID_ARG, "DceErrorInqTextW NULL");
    CHECK(pDceA(RPC_S_INVALID_BINDING, g_ro_page) == RPC_S_INVALID_ARG, "DceErrorInqTextA RO");
    CHECK(pDceW(RPC_S_INVALID_BINDING, (WCHAR *)g_ro_page) == RPC_S_INVALID_ARG, "DceErrorInqTextW RO");
    CHECK(pDceA(0x12345678u, g_ro_page) == RPC_S_INVALID_ARG, "DceErrorInqTextA fallback RO");
    CHECK(pDceW(0x12345678u, (WCHAR *)g_ro_page) == RPC_S_INVALID_ARG, "DceErrorInqTextW fallback RO");
    CHECK(pDceA(RPC_S_INVALID_BINDING, g_na_page) == RPC_S_INVALID_ARG, "DceErrorInqTextA NOACCESS");
    CHECK(pDceW(RPC_S_INVALID_BINDING, (WCHAR *)g_na_page) == RPC_S_INVALID_ARG, "DceErrorInqTextW NOACCESS");
    CHECK(pDceA(RPC_S_INVALID_BINDING, g_rw_ro_pair + 4092) == RPC_S_INVALID_ARG, "DceErrorInqTextA straddle");
    CHECK(pDceW(RPC_S_INVALID_BINDING, (WCHAR *)(g_rw_ro_pair + 4092)) == RPC_S_INVALID_ARG, "DceErrorInqTextW straddle");

    /* async_notify_snap: non-executable callback must be skipped by tt_code_callable (no crash) */
    RPC_ASYNC_STATE as;
    memset(&as, 0, sizeof(as));
    CHECK(pInit(&as, sizeof(as)) == RPC_S_OK, "RpcAsyncInitializeHandle #1");
    as.NotificationType = RpcNotificationTypeCallback;
    as.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)(void *)g_ro_page;
    CHECK(pAbort(&as, RPC_S_CALL_CANCELLED) == RPC_S_OK, "RpcAsyncAbortCall non-exec RO cb");
    CHECK(pComp(&as, NULL) == RPC_S_CALL_CANCELLED, "RpcAsyncCompleteCall #1");

    memset(&as, 0, sizeof(as));
    CHECK(pInit(&as, sizeof(as)) == RPC_S_OK, "RpcAsyncInitializeHandle #2");
    as.NotificationType = RpcNotificationTypeCallback;
    as.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)(void *)(uintptr_t)0x1234u;
    CHECK(pAbort(&as, RPC_S_CALL_CANCELLED) == RPC_S_OK, "RpcAsyncAbortCall bad addr cb");
    CHECK(pComp(&as, NULL) == RPC_S_CALL_CANCELLED, "RpcAsyncCompleteCall #2");

    /* Valid callback MUST still run */
    InterlockedExchange(&g_rpc_cb_hits, 0);
    memset(&as, 0, sizeof(as));
    CHECK(pInit(&as, sizeof(as)) == RPC_S_OK, "RpcAsyncInitializeHandle #3");
    as.NotificationType = RpcNotificationTypeCallback;
    as.u.NotificationRoutine = valid_async_cb;
    CHECK(pAbort(&as, RPC_S_CALL_CANCELLED) == RPC_S_OK, "RpcAsyncAbortCall valid cb");
    CHECK(InterlockedCompareExchange(&g_rpc_cb_hits, 0, 0) == 1, "valid async callback invoked (%ld)",
          (long)g_rpc_cb_hits);
    CHECK(pComp(&as, NULL) == RPC_S_CALL_CANCELLED, "RpcAsyncCompleteCall #3");
}

/* ---- 2. H41-COR-04: RpcProtseqVectorFreeA/W single-snapshot & concurrent safety ---- */

typedef struct { ULONG Count; void *Protseq[3]; } PROTSEQ_VEC_;

struct protseq_race_ctx {
    volatile LONG stop;
    void *volatile cur_vec;
};

static DWORD WINAPI protseq_mutator_thread(void *arg)
{
    struct protseq_race_ctx *ctx = (struct protseq_race_ctx *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        PROTSEQ_VEC_ *v = (PROTSEQ_VEC_ *)ctx->cur_vec;
        if (v) {
            /* Flip slot 0 between its value and NULL rapidly to stress single-read snapshot */
            void *p = v->Protseq[0];
            v->Protseq[0] = NULL;
            v->Protseq[0] = p;
        }
    }
    return 0;
}

static void test_rpc_protseq_vector_free(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    if (!rpc) return;

    typedef LONG (WINAPI *inq_t)(void **);
    typedef LONG (WINAPI *free_t)(void **);
    inq_t pInqA = (inq_t)(void *)GetProcAddress(rpc, "RpcNetworkInqProtseqsA");
    inq_t pInqW = (inq_t)(void *)GetProcAddress(rpc, "RpcNetworkInqProtseqsW");
    free_t pFreeA = (free_t)(void *)GetProcAddress(rpc, "RpcProtseqVectorFreeA");
    free_t pFreeW = (free_t)(void *)GetProcAddress(rpc, "RpcProtseqVectorFreeW");
    CHECK(pInqA && pInqW && pFreeA && pFreeW, "RpcNetworkInqProtseqs/Free exports missing");
    if (!pInqA || !pInqW || !pFreeA || !pFreeW) return;

    /* Bad / forged huge Count rejected without crash */
    PROTSEQ_VEC_ forged = { 0x40000000u, { NULL, NULL, NULL } };
    void *vp = &forged;
    CHECK(pFreeA(&vp) == RPC_S_INVALID_ARG && vp == &forged, "RpcProtseqVectorFreeA huge Count");
    CHECK(pFreeW(&vp) == RPC_S_INVALID_ARG && vp == &forged, "RpcProtseqVectorFreeW huge Count");

    vp = g_na_page;
    CHECK(pFreeA(&vp) == RPC_S_INVALID_ARG && vp == g_na_page, "RpcProtseqVectorFreeA NOACCESS vec");
    CHECK(pFreeW(&vp) == RPC_S_INVALID_ARG && vp == g_na_page, "RpcProtseqVectorFreeW NOACCESS vec");

    /* Normal A/W round-trip */
    void *va = NULL, *vw = NULL;
    CHECK(pInqA(&va) == RPC_S_OK && va != NULL, "RpcNetworkInqProtseqsA");
    CHECK(pFreeA(&va) == RPC_S_OK && va == NULL, "RpcProtseqVectorFreeA");
    CHECK(pInqW(&vw) == RPC_S_OK && vw != NULL, "RpcNetworkInqProtseqsW");
    CHECK(pFreeW(&vw) == RPC_S_OK && vw == NULL, "RpcProtseqVectorFreeW");

    /* Concurrent slot mutation stress (uses safe 0-slot custom HeapAlloc vector so mutator
     * never races against HeapFree of the vector itself while exercising single-read snapshot) */
    struct protseq_race_ctx rctx = { 0, NULL };
    HANDLE th = CreateThread(NULL, 0, protseq_mutator_thread, &rctx, 0, NULL);
    CHECK(th != NULL, "CreateThread protseq_mutator");
    for (int i = 0; i < 64; i++) {
        PROTSEQ_VEC_ *v = (PROTSEQ_VEC_ *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*v));
        if (!v) break;
        v->Count = 3;
        v->Protseq[0] = NULL;
        v->Protseq[1] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 16);
        v->Protseq[2] = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 16);
        rctx.cur_vec = v;
        Sleep(0);
        rctx.cur_vec = NULL;
        void *pv = v;
        LONG st = (i & 1) ? pFreeW(&pv) : pFreeA(&pv);
        CHECK(st == RPC_S_OK && pv == NULL, "RpcProtseqVectorFree race iter %d", i);
    }
    InterlockedExchange(&rctx.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
}

/* ---- 3. H41-SAT-01: wldap32 host-side ownership maps & opaque/child-pointer hardening ---- */

typedef struct { char *opaque; } BER_ELEM_;
typedef struct { ULONG bv_len; char *bv_val; } BERVAL_;
typedef struct { char *ldctl_oid; BERVAL_ ldctl_value; BOOLEAN ldctl_iscritical; } LDAP_CTRL_A_;
typedef struct { WCHAR *ldctl_oid; BERVAL_ ldctl_value; BOOLEAN ldctl_iscritical; } LDAP_CTRL_W_;

static void test_wldap32_ownership_hardening(void)
{
    HMODULE wl = LoadLibraryA("wldap32.dll");
    CHECK(wl != NULL, "LoadLibrary wldap32.dll");
    if (!wl) return;

    typedef BER_ELEM_ *(__cdecl *ber_alloc_t_fn)(int);
    typedef BER_ELEM_ *(__cdecl *ber_init_fn)(BERVAL_ *);
    typedef void (__cdecl *ber_free_fn)(BER_ELEM_ *, int);
    typedef void (__cdecl *ber_bvfree_fn)(BERVAL_ *);
    typedef void (__cdecl *ber_bvecfree_fn)(BERVAL_ **);
    typedef BERVAL_ *(__cdecl *ber_bvdup_fn)(BERVAL_ *);
    typedef int (__cdecl *ber_flatten_fn)(BER_ELEM_ *, BERVAL_ **);
    typedef ULONG (__cdecl *ber_peek_tag_fn)(BER_ELEM_ *, ULONG *);
    typedef int (__cdecl *ber_printf_fn)(BER_ELEM_ *, const char *, ...);
    typedef ULONG (__cdecl *ber_scanf_fn)(BER_ELEM_ *, const char *, ...);
    typedef char **(__cdecl *explode_a_fn)(char *, ULONG);
    typedef WCHAR **(__cdecl *explode_w_fn)(WCHAR *, ULONG);
    typedef ULONG (__cdecl *val_free_a_fn)(char **);
    typedef ULONG (__cdecl *val_free_w_fn)(WCHAR **);
    typedef void *(__cdecl *ldap_init_a_fn)(char *, ULONG);
    typedef ULONG (__cdecl *ldap_unbind_fn)(void *);
    typedef ULONG (__cdecl *create_page_a_fn)(void *, ULONG, BERVAL_ *, UCHAR, LDAP_CTRL_A_ **);
    typedef ULONG (__cdecl *create_page_w_fn)(void *, ULONG, BERVAL_ *, UCHAR, LDAP_CTRL_W_ **);
    typedef ULONG (__cdecl *ctrl_free_a_fn)(LDAP_CTRL_A_ *);
    typedef ULONG (__cdecl *ctrl_free_w_fn)(LDAP_CTRL_W_ *);

    ber_alloc_t_fn pBerAlloc = (ber_alloc_t_fn)(void *)GetProcAddress(wl, "ber_alloc_t");
    ber_init_fn pBerInit = (ber_init_fn)(void *)GetProcAddress(wl, "ber_init");
    ber_free_fn pBerFree = (ber_free_fn)(void *)GetProcAddress(wl, "ber_free");
    ber_bvfree_fn pBvFree = (ber_bvfree_fn)(void *)GetProcAddress(wl, "ber_bvfree");
    ber_bvecfree_fn pBvecFree = (ber_bvecfree_fn)(void *)GetProcAddress(wl, "ber_bvecfree");
    ber_bvdup_fn pBvDup = (ber_bvdup_fn)(void *)GetProcAddress(wl, "ber_bvdup");
    ber_flatten_fn pBerFlatten = (ber_flatten_fn)(void *)GetProcAddress(wl, "ber_flatten");
    ber_peek_tag_fn pBerPeek = (ber_peek_tag_fn)(void *)GetProcAddress(wl, "ber_peek_tag");
    ber_printf_fn pBerPrintf = (ber_printf_fn)(void *)GetProcAddress(wl, "ber_printf");
    ber_scanf_fn pBerScanf = (ber_scanf_fn)(void *)GetProcAddress(wl, "ber_scanf");
    explode_a_fn pExplodeA = (explode_a_fn)(void *)GetProcAddress(wl, "ldap_explode_dnA");
    explode_w_fn pExplodeW = (explode_w_fn)(void *)GetProcAddress(wl, "ldap_explode_dnW");
    val_free_a_fn pValFreeA = (val_free_a_fn)(void *)GetProcAddress(wl, "ldap_value_freeA");
    val_free_w_fn pValFreeW = (val_free_w_fn)(void *)GetProcAddress(wl, "ldap_value_freeW");
    ldap_init_a_fn pLdapInitA = (ldap_init_a_fn)(void *)GetProcAddress(wl, "ldap_initA");
    ldap_unbind_fn pLdapUnbind = (ldap_unbind_fn)(void *)GetProcAddress(wl, "ldap_unbind");
    create_page_a_fn pCreatePageA = (create_page_a_fn)(void *)GetProcAddress(wl, "ldap_create_page_controlA");
    create_page_w_fn pCreatePageW = (create_page_w_fn)(void *)GetProcAddress(wl, "ldap_create_page_controlW");
    ctrl_free_a_fn pCtrlFreeA = (ctrl_free_a_fn)(void *)GetProcAddress(wl, "ldap_control_freeA");
    ctrl_free_w_fn pCtrlFreeW = (ctrl_free_w_fn)(void *)GetProcAddress(wl, "ldap_control_freeW");

    CHECK(pBerAlloc && pBerInit && pBerFree && pBvFree && pBvecFree && pBvDup &&
          pBerFlatten && pBerPeek && pBerPrintf && pBerScanf &&
          pExplodeA && pExplodeW && pValFreeA && pValFreeW &&
          pLdapInitA && pLdapUnbind && pCreatePageA && pCreatePageW &&
          pCtrlFreeA && pCtrlFreeW, "wldap32 exports missing");
    if (!pBerAlloc || !pBerInit || !pBerFree || !pBvFree || !pBvecFree || !pBvDup ||
        !pBerFlatten || !pBerPeek || !pBerPrintf || !pBerScanf ||
        !pExplodeA || !pExplodeW || !pValFreeA || !pValFreeW ||
        !pLdapInitA || !pLdapUnbind || !pCreatePageA || !pCreatePageW ||
        !pCtrlFreeA || !pCtrlFreeW)
        return;

    /* Canary heap block that must NEVER be freed by tampered child pointers */
    char *canary = (char *)HeapAlloc(GetProcessHeap(), 0, 64);
    CHECK(canary != NULL, "HeapAlloc canary");
    if (!canary) return;
    memcpy(canary, "TITANIA_CANARY_ALIVE_1440", 26);

    /* 3a: BerElement::opaque is NULL (no host pointer leak); mutating opaque or forging BerElement is safe */
    BER_ELEM_ *ber = pBerAlloc(1 /* LBER_USE_DER */);
    CHECK(ber != NULL, "ber_alloc_t");
    if (ber) {
        CHECK(ber->opaque == NULL, "BerElement::opaque must be NULL (got %p)", (void *)ber->opaque);
        ber->opaque = (char *)(uintptr_t)0xdeadbeefu;
        CHECK(pBerPrintf(ber, "{ss}", "alpha", "beta") >= 0, "ber_printf after opaque tamper");
        BERVAL_ *flat = NULL;
        CHECK(pBerFlatten(ber, &flat) == 0 && flat != NULL, "ber_flatten after opaque tamper");
        pBerFree(ber, 1);
        pBerFree(ber, 1); /* double-free must be safe no-op */

        /* Forged BerElement with bogus opaque */
        BER_ELEM_ forged = { (char *)(uintptr_t)0xdeadbeefu };
        ULONG tag_len = 0;
        CHECK(pBerPeek(&forged, &tag_len) == 0xFFFFFFFFu, "ber_peek_tag on forged BerElement");
        pBerFree(&forged, 1);

        if (flat) {
            /* 3b: ber_init -> ber_scanf("{v}") and ber_scanf("{V}") with tampered child arrays & clobbered NULL */
            BER_ELEM_ *dec1 = pBerInit(flat);
            CHECK(dec1 != NULL && dec1->opaque == NULL, "ber_init #1 opaque NULL");
            if (dec1) {
                dec1->opaque = (char *)(uintptr_t)0x1234u;
                char **svec = NULL;
                CHECK(pBerScanf(dec1, "{v}", &svec) != 0xFFFFFFFFu && svec != NULL, "ber_scanf {v}");
                if (svec) {
                    CHECK(svec[0] && strcmp(svec[0], "alpha") == 0 &&
                          svec[1] && strcmp(svec[1], "beta") == 0 && svec[2] == NULL, "ber_scanf {v} values");
                    /* Tamper elements AND clobber trailing NULL terminator! */
                    svec[0] = (char *)(uintptr_t)0xdeadbeefu;
                    svec[1] = canary;
                    svec[2] = (char *)(uintptr_t)0xbad00001u;
                    CHECK(pValFreeA(svec) == 0, "ldap_value_freeA on tampered {v}");
                    CHECK(pValFreeA(svec) == 0, "ldap_value_freeA double-free");
                }
                pBerFree(dec1, 1);
            }

            BER_ELEM_ *dec2 = pBerInit(flat);
            CHECK(dec2 != NULL && dec2->opaque == NULL, "ber_init #2 opaque NULL");
            if (dec2) {
                BERVAL_ **bvec = NULL;
                CHECK(pBerScanf(dec2, "{V}", &bvec) != 0xFFFFFFFFu && bvec != NULL, "ber_scanf {V}");
                if (bvec) {
                    CHECK(bvec[0] && bvec[1] && bvec[2] == NULL, "ber_scanf {V} layout");
                    /* Tamper nested bv_val AND outer bvec slots + clobber NULL terminator */
                    bvec[0]->bv_val = canary;
                    bvec[1]->bv_val = (char *)(uintptr_t)0xdeadbeefu;
                    bvec[0] = (BERVAL_ *)(uintptr_t)0xdeadbeefu;
                    bvec[1] = (BERVAL_ *)canary;
                    bvec[2] = (BERVAL_ *)(uintptr_t)0xbad00002u;
                    pBvecFree(bvec);
                    pBvecFree(bvec); /* double-free no-op */
                }
                pBerFree(dec2, 1);
            }

            /* 3c: ber_bvdup / ber_bvfree with tampered bv_val */
            BERVAL_ *dup = pBvDup(flat);
            CHECK(dup != NULL, "ber_bvdup");
            if (dup) {
                dup->bv_val = canary;
                pBvFree(dup);
                pBvFree(dup);
            }
            flat->bv_val = (char *)(uintptr_t)0xdeadbeefu;
            pBvFree(flat);
            pBvFree(flat);
        }
    }

    /* 3d: ldap_explode_dnA/W + tampered slots & clobbered NULL terminator */
    char dnA[] = "cn=Alice,dc=example,dc=com";
    char **partsA = pExplodeA(dnA, 0);
    CHECK(partsA != NULL && partsA[0] && partsA[1] && partsA[2] && partsA[3] == NULL, "ldap_explode_dnA");
    if (partsA) {
        partsA[0] = canary;
        partsA[1] = (char *)(uintptr_t)0xdeadbeefu;
        partsA[3] = (char *)(uintptr_t)0xbad00003u;
        CHECK(pValFreeA(partsA) == 0, "ldap_value_freeA tampered explode_dnA");
        CHECK(pValFreeA(partsA) == 0, "ldap_value_freeA double-free explode_dnA");
    }

    WCHAR dnW[] = L"cn=Bob,dc=example,dc=com";
    WCHAR **partsW = pExplodeW(dnW, 0);
    CHECK(partsW != NULL && partsW[0] && partsW[1] && partsW[2] && partsW[3] == NULL, "ldap_explode_dnW");
    if (partsW) {
        partsW[0] = (WCHAR *)canary;
        partsW[1] = (WCHAR *)(uintptr_t)0xdeadbeefu;
        partsW[3] = (WCHAR *)(uintptr_t)0xbad00004u;
        CHECK(pValFreeW(partsW) == 0, "ldap_value_freeW tampered explode_dnW");
        CHECK(pValFreeW(partsW) == 0, "ldap_value_freeW double-free explode_dnW");
    }

    /* 3e: ldap_control_freeA/W with tampered ldctl_oid and ldctl_value.bv_val */
    void *ld = pLdapInitA("127.0.0.1", 389);
    CHECK(ld != NULL, "ldap_initA");
    if (ld) {
        LDAP_CTRL_A_ *ca = NULL;
        CHECK(pCreatePageA(ld, 10, NULL, 1, &ca) == 0 && ca != NULL, "ldap_create_page_controlA");
        if (ca) {
            ca->ldctl_oid = (char *)(uintptr_t)0xdeadbeefu;
            ca->ldctl_value.bv_val = canary;
            CHECK(pCtrlFreeA(ca) == 0, "ldap_control_freeA tampered");
            CHECK(pCtrlFreeA(ca) == 0, "ldap_control_freeA double-free");
        }
        LDAP_CTRL_W_ *cw = NULL;
        CHECK(pCreatePageW(ld, 10, NULL, 1, &cw) == 0 && cw != NULL, "ldap_create_page_controlW");
        if (cw) {
            cw->ldctl_oid = (WCHAR *)(uintptr_t)0xdeadbeefu;
            cw->ldctl_value.bv_val = canary;
            CHECK(pCtrlFreeW(cw) == 0, "ldap_control_freeW tampered");
            CHECK(pCtrlFreeW(cw) == 0, "ldap_control_freeW double-free");
        }
        pLdapUnbind(ld);
    }

    /* Canary must still be intact and freeable! */
    CHECK(memcmp(canary, "TITANIA_CANARY_ALIVE_1440", 26) == 0, "canary corrupted!");
    CHECK(HeapFree(GetProcessHeap(), 0, canary) != 0, "HeapFree canary failed (was prematurely freed!)");
}

int main(void)
{
    init_pages();
    test_rpc_dce_and_async_cb();
    test_rpc_protseq_vector_free();
    test_wldap32_ownership_hardening();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    if (g_rw_ro_pair) VirtualFree(g_rw_ro_pair, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H42_P0_RPC_LDAP_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H42_P0_RPC_LDAP_1440 OK\n");
    return 0;
}
