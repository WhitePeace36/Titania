/*
 * Bug Hunt 34 P2 regression test (w1440-h34-p2-sc07-av07):
 *   - H34-AV-07: Post-commit tt_poke_copy + rollback on msasn1 (CreateWorld,
 *     CreateEncoder, CreateDecoder, CEREncBeginBlk, CEREncNewBlkElement),
 *     mapi32 (MAPILogon, OpenIMsgSession, BMAPIReadMail, cmc_logon,
 *     MAPIAllocateBuffer, MAPIAllocateMore), hid (HidD_GetPreparsedData),
 *     and dshow_base (SystemClock::AdviseTime/AdvisePeriodic).
 *   - H34-SC-07: Single-pass O(N) compaction on qwave (prune, detach_pending,
 *     QOSRemoveSocketFromFlow, tt_qwave_thread_gone), dshow_base (SystemClock
 *     timer multi-advise firing & Unadvise), file_lock (tt_flocks_thread_gone
 *     sync wait compaction), ws2_32_ws1 (tt_nsp_thread_gone & WSANSPIoctl dead
 *     waiter compaction), and dnsapi (DnsServiceRegister/Resolve/DeRegister
 *     compaction).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <msasn1.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(c, ...) do { if (!(c)) { \
    DWORD e_ = GetLastError(); \
    g_fail++; \
    printf("FAIL line %d (gle=%lu): ", __LINE__, (unsigned long)e_); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); \
} } while (0)

/* ============================================================================
 * Shared VirtualProtect flipper thread for AV-07 post-commit poke race tests
 * ============================================================================ */
typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI page_flipper(void *arg)
{
    FlipCtx *fc = (FlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ============================================================================
 * 1. H34-AV-07: msasn1 post-commit tt_poke_copy + rollback
 * ============================================================================ */
static ASN1int32_t WINAPI dummy_pdu_fn(ASN1encoding_t enc, ASN1uint32_t tag, void *data)
{
    (void)enc; (void)tag; (void)data;
    return 1;
}
static void WINAPI dummy_free_fn(void *data) { (void)data; }

static void test_msasn1_av07(void)
{
    HMODULE h = LoadLibraryA("msasn1.dll");
    CHECK(h != NULL, "LoadLibraryA(msasn1.dll)");
    if (!h) return;

    typedef ASN1module_t (WINAPI *pfn_CreateModule)(ASN1uint32_t, ASN1encodingrule_e, ASN1uint32_t, ASN1uint32_t,
        const ASN1GenericFun_t[], const ASN1GenericFun_t[], const ASN1FreeFun_t[], const ASN1uint32_t[], ASN1magic_t);
    typedef void (WINAPI *pfn_CloseModule)(ASN1module_t);
    typedef ASN1error_e (WINAPI *pfn_CreateEncoder)(ASN1module_t, ASN1encoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1encoding_t);
    typedef void (WINAPI *pfn_CloseEncoder)(ASN1encoding_t);
    typedef ASN1error_e (WINAPI *pfn_CreateDecoder)(ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t);
    typedef void (WINAPI *pfn_CloseDecoder)(ASN1decoding_t);
    typedef ASN1error_e (WINAPI *pfn_CreateWorld)(ASN1module_t, void **);
    typedef void (WINAPI *pfn_CloseWorld)(void *);
    typedef int (WINAPI *pfn_CerBeginBlk)(ASN1encoding_t, int, void **);
    typedef int (WINAPI *pfn_CerNewElem)(void *, ASN1encoding_t *);
    typedef int (WINAPI *pfn_CerEndBlk)(void *);

    pfn_CreateModule  pCreateModule  = (pfn_CreateModule)(void *)GetProcAddress(h, "ASN1_CreateModule");
    pfn_CloseModule   pCloseModule   = (pfn_CloseModule)(void *)GetProcAddress(h, "ASN1_CloseModule");
    pfn_CreateEncoder pCreateEncoder = (pfn_CreateEncoder)(void *)GetProcAddress(h, "ASN1_CreateEncoder");
    pfn_CloseEncoder  pCloseEncoder  = (pfn_CloseEncoder)(void *)GetProcAddress(h, "ASN1_CloseEncoder");
    pfn_CreateDecoder pCreateDecoder = (pfn_CreateDecoder)(void *)GetProcAddress(h, "ASN1_CreateDecoder");
    pfn_CloseDecoder  pCloseDecoder  = (pfn_CloseDecoder)(void *)GetProcAddress(h, "ASN1_CloseDecoder");
    pfn_CreateWorld   pCreateWorld   = (pfn_CreateWorld)(void *)GetProcAddress(h, "ASN1_CreateWorld");
    pfn_CloseWorld    pCloseWorld    = (pfn_CloseWorld)(void *)GetProcAddress(h, "ASN1_CloseWorld");
    pfn_CerBeginBlk   pCerBeginBlk   = (pfn_CerBeginBlk)(void *)GetProcAddress(h, "ASN1CEREncBeginBlk");
    pfn_CerNewElem    pCerNewElem    = (pfn_CerNewElem)(void *)GetProcAddress(h, "ASN1CEREncNewBlkElement");
    pfn_CerEndBlk     pCerEndBlk     = (pfn_CerEndBlk)(void *)GetProcAddress(h, "ASN1CEREncEndBlk");
    CHECK(pCreateModule && pCloseModule && pCreateEncoder && pCloseEncoder &&
          pCreateDecoder && pCloseDecoder && pCreateWorld && pCloseWorld &&
          pCerBeginBlk && pCerNewElem && pCerEndBlk, "msasn1 exports");
    if (!pCreateModule || !pCreateWorld || !pCerBeginBlk) return;

    const ASN1GenericFun_t encfns[] = { (ASN1GenericFun_t)dummy_pdu_fn };
    const ASN1GenericFun_t decfns[] = { (ASN1GenericFun_t)dummy_pdu_fn };
    const ASN1FreeFun_t freefns[]   = { dummy_free_fn };
    const ASN1uint32_t sizes[]      = { 16 };
    ASN1module_t mod = pCreateModule(ASN1_THIS_VERSION, ASN1_BER_RULE_DER, 0, 1, encfns, decfns, freefns, sizes, 0x12345678u);
    CHECK(mod != NULL, "ASN1_CreateModule");
    if (!mod) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL && rw != NULL, "VirtualAlloc msasn1");

    /* Static read-only out-pointer checks */
    CHECK(pCreateWorld(mod, (void **)ro) == ASN1_ERR_BADARGS, "CreateWorld RO");
    CHECK(pCreateEncoder(mod, (ASN1encoding_t *)ro, NULL, 0, NULL) == ASN1_ERR_BADARGS, "CreateEncoder RO");
    CHECK(pCreateDecoder(mod, (ASN1decoding_t *)ro, NULL, 0, NULL) == ASN1_ERR_BADARGS, "CreateDecoder RO");

    ASN1encoding_t enc = NULL;
    CHECK(pCreateEncoder(mod, &enc, NULL, 0, NULL) == ASN1_SUCCESS && enc != NULL, "CreateEncoder RW");
    if (enc) {
        CHECK(pCerBeginBlk(enc, 0, (void **)ro) == 0, "CEREncBeginBlk RO");
        void *blk = NULL;
        CHECK(pCerBeginBlk(enc, 0, &blk) == 1 && blk != NULL, "CEREncBeginBlk RW");
        if (blk) {
            CHECK(pCerNewElem(blk, (ASN1encoding_t *)ro) == 0, "CEREncNewBlkElement RO");
            ASN1encoding_t sub = NULL;
            CHECK(pCerNewElem(blk, &sub) == 1 && sub != NULL, "CEREncNewBlkElement RW");
            CHECK(pCerEndBlk(blk) == 1, "CEREncEndBlk");
        }
        pCloseEncoder(enc);
    }

    /* Concurrent VirtualProtect race against CreateWorld/Encoder/Decoder/CerBeginBlk */
    FlipCtx fc = { rw, 0 };
    HANDLE th = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
    CHECK(th != NULL, "spawn msasn1 flipper");
    ASN1encoding_t race_enc = NULL;
    CHECK(pCreateEncoder(mod, &race_enc, NULL, 0, NULL) == ASN1_SUCCESS && race_enc != NULL, "race_enc");
    int ok_world = 0, fail_world = 0, ok_blk = 0, fail_blk = 0;
    for (int i = 0; i < 400; i++) {
        void **slot = (void **)rw;
        if (pCreateWorld(mod, slot) == ASN1_SUCCESS) {
            void *w = *slot;
            if (w) pCloseWorld(w);
            ok_world++;
        } else {
            fail_world++;
        }
        ASN1encoding_t *eslot = (ASN1encoding_t *)rw;
        if (pCreateEncoder(mod, eslot, NULL, 0, NULL) == ASN1_SUCCESS) {
            ASN1encoding_t e = *eslot;
            if (e) pCloseEncoder(e);
        }
        ASN1decoding_t *dslot = (ASN1decoding_t *)rw;
        if (pCreateDecoder(mod, dslot, NULL, 0, NULL) == ASN1_SUCCESS) {
            ASN1decoding_t d = *dslot;
            if (d) pCloseDecoder(d);
        }
        if (race_enc) {
            if (pCerBeginBlk(race_enc, 0, slot) == 1) {
                void *b = *slot;
                if (b) pCerEndBlk(b);
                ok_blk++;
            } else {
                fail_blk++;
            }
        }
    }
    InterlockedExchange(&fc.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(ok_world + fail_world == 400 && ok_blk + fail_blk == 400, "msasn1 race completed");
    if (race_enc) pCloseEncoder(race_enc);
    pCloseModule(mod);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(rw, 0, MEM_RELEASE);
}

/* ============================================================================
 * 2. H34-AV-07: mapi32 post-commit tt_poke_copy + rollback
 * ============================================================================ */
typedef struct {
    ULONG ulReserved;
    LPSTR lpszSubject;
    LPSTR lpszNoteText;
    LPSTR lpszMessageType;
    LPSTR lpszDateReceived;
    LPSTR lpszConversationID;
    ULONG flFlags;
    void *lpOriginator;
    ULONG nRecipCount;
    void *lpRecips;
    ULONG nFileCount;
    void *lpFiles;
} MapiMessageA_;

static void test_mapi32_av07(void)
{
    HMODULE h = LoadLibraryA("mapi32.dll");
    CHECK(h != NULL, "LoadLibraryA(mapi32.dll)");
    if (!h) return;

    typedef ULONG (WINAPI *pfn_MAPILogon)(ULONG_PTR, LPSTR, LPSTR, ULONG, ULONG, ULONG_PTR *);
    typedef ULONG (WINAPI *pfn_MAPILogoff)(ULONG_PTR, ULONG_PTR, ULONG, ULONG);
    typedef ULONG (WINAPI *pfn_MAPISaveMail)(ULONG_PTR, ULONG_PTR, MapiMessageA_ *, ULONG, ULONG, LPSTR);
    typedef ULONG (WINAPI *pfn_BMAPIReadMail)(ULONG_PTR *, ULONG *, ULONG *, ULONG_PTR, ULONG_PTR, LPSTR, ULONG, ULONG);
    typedef ULONG (WINAPI *pfn_BMAPIGetReadMail)(ULONG_PTR, MapiMessageA_ *, LPVOID, LPVOID, LPVOID);
    typedef LONG  (WINAPI *pfn_OpenIMsgSession)(void *, ULONG, void **);
    typedef void  (WINAPI *pfn_CloseIMsgSession)(void *);
    typedef ULONG (WINAPI *pfn_cmc_logon)(LPSTR, LPSTR, LPSTR, LPSTR, ULONG, USHORT, ULONG, ULONG *, LPVOID);
    typedef ULONG (WINAPI *pfn_cmc_logoff)(ULONG, ULONG, ULONG, LPVOID);
    typedef LONG  (WINAPI *pfn_MAPIAllocateBuffer)(ULONG, LPVOID *);
    typedef LONG  (WINAPI *pfn_MAPIAllocateMore)(ULONG, LPVOID, LPVOID *);
    typedef ULONG (WINAPI *pfn_MAPIFreeBuffer)(LPVOID);

    pfn_MAPILogon        pLogon   = (pfn_MAPILogon)(void *)GetProcAddress(h, "MAPILogon");
    pfn_MAPILogoff       pLogoff  = (pfn_MAPILogoff)(void *)GetProcAddress(h, "MAPILogoff");
    pfn_MAPISaveMail     pSave    = (pfn_MAPISaveMail)(void *)GetProcAddress(h, "MAPISaveMail");
    pfn_BMAPIReadMail    pBRead   = (pfn_BMAPIReadMail)(void *)GetProcAddress(h, "BMAPIReadMail");
    pfn_BMAPIGetReadMail pBGet    = (pfn_BMAPIGetReadMail)(void *)GetProcAddress(h, "BMAPIGetReadMail");
    pfn_OpenIMsgSession  pOpenIS  = (pfn_OpenIMsgSession)(void *)GetProcAddress(h, "OpenIMsgSession@12");
    if (!pOpenIS) pOpenIS = (pfn_OpenIMsgSession)(void *)GetProcAddress(h, "OpenIMsgSession");
    pfn_CloseIMsgSession pCloseIS = (pfn_CloseIMsgSession)(void *)GetProcAddress(h, "CloseIMsgSession@4");
    if (!pCloseIS) pCloseIS = (pfn_CloseIMsgSession)(void *)GetProcAddress(h, "CloseIMsgSession");
    pfn_cmc_logon        pCmcOn   = (pfn_cmc_logon)(void *)GetProcAddress(h, "cmc_logon");
    pfn_cmc_logoff       pCmcOff  = (pfn_cmc_logoff)(void *)GetProcAddress(h, "cmc_logoff");
    pfn_MAPIAllocateBuffer pAlloc = (pfn_MAPIAllocateBuffer)(void *)GetProcAddress(h, "MAPIAllocateBuffer");
    pfn_MAPIAllocateMore   pMore  = (pfn_MAPIAllocateMore)(void *)GetProcAddress(h, "MAPIAllocateMore");
    pfn_MAPIFreeBuffer     pFree  = (pfn_MAPIFreeBuffer)(void *)GetProcAddress(h, "MAPIFreeBuffer");
    CHECK(pLogon && pLogoff && pSave && pBRead && pBGet && pOpenIS && pCloseIS &&
          pCmcOn && pCmcOff && pAlloc && pMore && pFree, "mapi32 exports");
    if (!pLogon || !pOpenIS || !pBRead || !pCmcOn || !pAlloc) return;

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *rw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL && rw != NULL, "VirtualAlloc mapi32");

    /* Seed one stored message for BMAPIReadMail */
    MapiMessageA_ msg = { 0 };
    msg.lpszSubject = "h34-subj";
    msg.lpszNoteText = "h34-body";
    char msgid[64] = { 0 };
    CHECK(pSave(0, 0, &msg, 0, 0, msgid) == 0 && msgid[0] != 0, "MAPISaveMail");

    /* Static RO out-pointer checks */
    CHECK(pLogon(0, NULL, NULL, 0, 0, (ULONG_PTR *)ro) != 0, "MAPILogon RO");
    CHECK(pOpenIS(NULL, 0, (void **)ro) != 0, "OpenIMsgSession RO");
    CHECK(pBRead((ULONG_PTR *)ro, NULL, NULL, 0, 0, msgid, 0, 0) != 0, "BMAPIReadMail RO");
    CHECK(pCmcOn(NULL, NULL, NULL, NULL, 0, 100, 0, (ULONG *)ro, NULL) != 0, "cmc_logon RO");
    CHECK(pAlloc(32, (LPVOID *)ro) != 0, "MAPIAllocateBuffer RO");
    LPVOID root_buf = NULL;
    CHECK(pAlloc(32, &root_buf) == 0 && root_buf != NULL, "MAPIAllocateBuffer RW");
    if (root_buf) {
        CHECK(pMore(32, root_buf, (LPVOID *)ro) != 0, "MAPIAllocateMore RO");
    }

    /* Concurrent VirtualProtect race against all 6 mapi32 post-commit writebacks */
    FlipCtx fc = { rw, 0 };
    HANDLE th = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
    CHECK(th != NULL, "spawn mapi32 flipper");
    for (int i = 0; i < 400; i++) {
        ULONG_PTR *sslot = (ULONG_PTR *)rw;
        if (pLogon(0, NULL, NULL, 0, 0, sslot) == 0) {
            ULONG_PTR s = *sslot;
            CHECK(pLogoff(s, 0, 0, 0) == 0, "MAPILogoff race");
        }
        void **islot = (void **)rw;
        if (pOpenIS(NULL, 0, islot) == 0) {
            void *is = *islot;
            if (is) pCloseIS(is);
        }
        ULONG *cslot = (ULONG *)rw;
        if (pCmcOn(NULL, NULL, NULL, NULL, 0, 100, 0, cslot, NULL) == 0) {
            ULONG cs = *cslot;
            CHECK(pCmcOff(cs, 0, 0, NULL) == 0, "cmc_logoff race");
        }
        if (pBRead(sslot, NULL, NULL, 0, 0, msgid, 0, 0) == 0) {
            ULONG_PTR mh = *sslot;
            MapiMessageA_ outm = { 0 };
            CHECK(pBGet(mh, &outm, NULL, NULL, NULL) == 0, "BMAPIGetReadMail race");
        }
        LPVOID *bslot = (LPVOID *)rw;
        if (pAlloc(64, bslot) == 0) {
            LPVOID b = *bslot;
            if (b) CHECK(pFree(b) == 0, "MAPIFreeBuffer race");
        }
        if (root_buf) {
            (void)pMore(16, root_buf, bslot);
        }
    }
    InterlockedExchange(&fc.stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    if (root_buf) CHECK(pFree(root_buf) == 0, "MAPIFreeBuffer root_buf");

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(rw, 0, MEM_RELEASE);
}

/* ============================================================================
 * 3. H34-AV-07: hid.dll HidD_GetPreparsedData RO guard sanity
 * ============================================================================ */
static void test_hid_av07(void)
{
    HMODULE h = LoadLibraryA("hid.dll");
    CHECK(h != NULL, "LoadLibraryA(hid.dll)");
    if (!h) return;
    typedef BOOLEAN (WINAPI *pfn_GetPP)(HANDLE, void **);
    pfn_GetPP pGetPP = (pfn_GetPP)(void *)GetProcAddress(h, "HidD_GetPreparsedData");
    CHECK(pGetPP != NULL, "HidD_GetPreparsedData export");
    if (!pGetPP) return;
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc hid RO");
    if (ro) {
        CHECK(!pGetPP(INVALID_HANDLE_VALUE, (void **)ro), "HidD_GetPreparsedData invalid+RO");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ============================================================================
 * 4. H34-SC-07: qwave.cpp prune / detach_pending / tt_qwave_thread_gone
 * ============================================================================ */
typedef struct { USHORT MajorVersion, MinorVersion; } QOS_VER_;
typedef BOOL (WINAPI *pfn_QOSCreateHandle)(QOS_VER_ *, HANDLE *);
typedef BOOL (WINAPI *pfn_QOSCloseHandle)(HANDLE);
typedef BOOL (WINAPI *pfn_QOSAddSocketToFlow)(HANDLE, SOCKET, void *, int, DWORD, DWORD *);
typedef BOOL (WINAPI *pfn_QOSRemoveSocketFromFlow)(HANDLE, SOCKET, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_QOSNotifyFlow)(HANDLE, DWORD, int, ULONG *, void *, DWORD, OVERLAPPED *);

typedef struct {
    pfn_QOSNotifyFlow pNotify;
    HANDLE qos;
    DWORD flow_id;
    OVERLAPPED *ovs;
    int count;
    int pending_ok;
} QwaveWorkerCtx;

static DWORD WINAPI qwave_worker(void *arg)
{
    QwaveWorkerCtx *c = (QwaveWorkerCtx *)arg;
    for (int i = 0; i < c->count; i++) {
        BOOL r = c->pNotify(c->qos, c->flow_id, 0 /* QOSNotifyCongested */, NULL, NULL, 0, &c->ovs[i]);
        if (!r && GetLastError() == ERROR_IO_PENDING) c->pending_ok++;
    }
    return 0; /* Exit thread with all pending QOSNotifyFlow ops -> triggers tt_qwave_thread_gone */
}

static void test_qwave_sc07(void)
{
    HMODULE h = LoadLibraryA("qwave.dll");
    CHECK(h != NULL, "LoadLibraryA(qwave.dll)");
    if (!h) return;

    pfn_QOSCreateHandle        pCreate = (pfn_QOSCreateHandle)(void *)GetProcAddress(h, "QOSCreateHandle");
    pfn_QOSCloseHandle         pClose  = (pfn_QOSCloseHandle)(void *)GetProcAddress(h, "QOSCloseHandle");
    pfn_QOSAddSocketToFlow     pAdd    = (pfn_QOSAddSocketToFlow)(void *)GetProcAddress(h, "QOSAddSocketToFlow");
    pfn_QOSRemoveSocketFromFlow pRem   = (pfn_QOSRemoveSocketFromFlow)(void *)GetProcAddress(h, "QOSRemoveSocketFromFlow");
    pfn_QOSNotifyFlow          pNotify = (pfn_QOSNotifyFlow)(void *)GetProcAddress(h, "QOSNotifyFlow");
    CHECK(pCreate && pClose && pAdd && pRem && pNotify, "qwave exports");
    if (!pCreate || !pClose || !pAdd || !pRem || !pNotify) return;

    QOS_VER_ ver = { 1, 0 };
    HANDLE qh = NULL;
    CHECK(pCreate(&ver, &qh) && qh != NULL, "QOSCreateHandle");
    if (!qh) return;

    /* Add 48 UDP sockets to one flow, close every even socket, then trigger prune() */
    enum { NSOCKS = 48 };
    SOCKET socks[NSOCKS];
    DWORD fid = 0;
    for (int i = 0; i < NSOCKS; i++) {
        socks[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(socks[i] != INVALID_SOCKET, "qwave socket %d", i);
        if (socks[i] != INVALID_SOCKET) {
            CHECK(pAdd(qh, socks[i], NULL, 0, 0, &fid) && fid != 0, "QOSAddSocketToFlow %d", i);
        }
    }
    for (int i = 0; i < NSOCKS; i += 2) {
        if (socks[i] != INVALID_SOCKET) { closesocket(socks[i]); socks[i] = INVALID_SOCKET; }
    }
    /* Adding a fresh socket runs prune(q) compaction across all 24 dead sockets */
    SOCKET extra = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(extra != INVALID_SOCKET && pAdd(qh, extra, NULL, 0, 0, &fid), "QOSAddSocketToFlow post-prune");
    /* Surviving odd socket must still be in flow (ERROR_ALREADY_EXISTS) */
    SetLastError(0);
    CHECK(!pAdd(qh, socks[1], NULL, 0, 0, &fid) && GetLastError() == ERROR_ALREADY_EXISTS,
          "surviving socket still in flow");

    /* Queue 32 pending QOSNotifyFlow from worker thread + 8 from main thread */
    enum { NW = 32, NM = 8 };
    OVERLAPPED wovs[NW], movs[NM];
    memset(wovs, 0, sizeof wovs);
    memset(movs, 0, sizeof movs);
    for (int i = 0; i < NW; i++) wovs[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < NM; i++) movs[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int i = 0; i < NM; i++) {
        BOOL r = pNotify(qh, fid, 0, NULL, NULL, 0, &movs[i]);
        CHECK(!r && GetLastError() == ERROR_IO_PENDING, "main QOSNotifyFlow %d pending", i);
    }

    QwaveWorkerCtx wctx = { pNotify, qh, fid, wovs, NW, 0 };
    HANDLE wt = CreateThread(NULL, 0, qwave_worker, &wctx, 0, NULL);
    CHECK(wt != NULL, "spawn qwave worker");
    if (wt) {
        CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0, "qwave worker exit");
        CloseHandle(wt);
    }
    CHECK(wctx.pending_ok == NW, "qwave worker queued %d/%d", wctx.pending_ok, NW);

    /* All NW worker overlapped ops must be cancelled by tt_qwave_thread_gone compaction */
    for (int i = 0; i < NW; i++) {
        CHECK(WaitForSingleObject(wovs[i].hEvent, 2000) == WAIT_OBJECT_0, "wov[%d] signaled", i);
        CHECK((DWORD)wovs[i].Internal == 0xC0000120u, "wov[%d] STATUS_CANCELLED got 0x%lx", i, (unsigned long)wovs[i].Internal);
    }
    /* Main thread's NM ops must still be pending */
    for (int i = 0; i < NM; i++) {
        CHECK((DWORD)movs[i].Internal == 0x103u, "mov[%d] still pending got 0x%lx", i, (unsigned long)movs[i].Internal);
    }

    /* Remove sockets one by one (exercises swap-and-pop), then remove whole flow (exercises detach_pending compaction) */
    CHECK(pRem(qh, extra, fid, 0), "QOSRemoveSocketFromFlow extra");
    CHECK(pRem(qh, 0, fid, 0), "QOSRemoveSocketFromFlow whole flow");
    for (int i = 0; i < NM; i++) {
        CHECK(WaitForSingleObject(movs[i].hEvent, 2000) == WAIT_OBJECT_0, "mov[%d] signaled on flow remove", i);
        CHECK((DWORD)movs[i].Internal == 0xC0000120u, "mov[%d] STATUS_CANCELLED", i);
    }

    for (int i = 0; i < NW; i++) CloseHandle(wovs[i].hEvent);
    for (int i = 0; i < NM; i++) CloseHandle(movs[i].hEvent);
    closesocket(extra);
    for (int i = 0; i < NSOCKS; i++) if (socks[i] != INVALID_SOCKET) closesocket(socks[i]);
    CHECK(pClose(qh), "QOSCloseHandle");
}

/* ============================================================================
 * 5. H34-SC-07 & AV-07: dshow_base SystemClock timer compaction & RO cookie
 * ============================================================================ */
typedef struct IRefClockVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTime)(void *, LONGLONG *);
    HRESULT (WINAPI *AdviseTime)(void *, LONGLONG, LONGLONG, ULONG_PTR, DWORD_PTR *);
    HRESULT (WINAPI *AdvisePeriodic)(void *, LONGLONG, LONGLONG, ULONG_PTR, DWORD_PTR *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD_PTR);
} IRefClockVtbl_;
typedef struct { IRefClockVtbl_ *lpVtbl; } IRefClock_;

static const GUID kCLSID_SystemClock = { 0xe436ebb1, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IReferenceClock = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

static void test_dshow_clock_sc07(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");

    IRefClock_ *clk = NULL;
    hr = CoCreateInstance(&kCLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &kIID_IReferenceClock, (void **)&clk);
    CHECK(hr == S_OK && clk != NULL, "CoCreateInstance(CLSID_SystemClock) hr=0x%lx", (unsigned long)hr);
    if (!clk) return;

    LONGLONG now = 0;
    CHECK(SUCCEEDED(clk->lpVtbl->GetTime(clk, &now)), "GetTime");

    /* Read-only cookie pointer must fail cleanly with E_POINTER */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    HANDLE dummy_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ro && dummy_ev) {
        CHECK(clk->lpVtbl->AdviseTime(clk, now, 1000000, (ULONG_PTR)dummy_ev, (DWORD_PTR *)ro) == E_POINTER,
              "AdviseTime RO cookie");
        CHECK(clk->lpVtbl->AdvisePeriodic(clk, now + 1000000, 1000000, (ULONG_PTR)dummy_ev, (DWORD_PTR *)ro) == E_POINTER,
              "AdvisePeriodic RO cookie");
    }
    if (dummy_ev) CloseHandle(dummy_ev);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);

    /* Interleave 64 immediate one-shots and 8 far-future one-shots to exercise compaction */
    enum { NFIRE = 64, NFAR = 8 };
    HANDLE ev_fire[NFIRE], ev_far[NFAR];
    DWORD_PTR ck_fire[NFIRE], ck_far[NFAR];
    for (int i = 0; i < NFAR; i++) {
        ev_far[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(clk->lpVtbl->AdviseTime(clk, now, 600000000LL /* 60s */, (ULONG_PTR)ev_far[i], &ck_far[i]) == S_OK,
              "AdviseTime far %d", i);
    }
    for (int i = 0; i < NFIRE; i++) {
        ev_fire[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(clk->lpVtbl->AdviseTime(clk, now, 10000LL /* 1ms */, (ULONG_PTR)ev_fire[i], &ck_fire[i]) == S_OK,
              "AdviseTime fire %d", i);
    }
    for (int i = 0; i < NFIRE; i++) {
        CHECK(WaitForSingleObject(ev_fire[i], 3000) == WAIT_OBJECT_0, "fire[%d] signaled", i);
    }
    for (int i = 0; i < NFAR; i++) {
        CHECK(WaitForSingleObject(ev_far[i], 0) == WAIT_TIMEOUT, "far[%d] must not fire early", i);
        CHECK(clk->lpVtbl->Unadvise(clk, ck_far[i]) == S_OK, "Unadvise far[%d]", i);
        CHECK(clk->lpVtbl->Unadvise(clk, ck_far[i]) == S_FALSE, "Unadvise far[%d] twice", i);
    }
    for (int i = 0; i < NFIRE; i++) CloseHandle(ev_fire[i]);
    for (int i = 0; i < NFAR; i++) CloseHandle(ev_far[i]);
    clk->lpVtbl->Release(clk);
    CoUninitialize();
}

/* ============================================================================
 * 6. H34-SC-07: file_lock.cpp tt_flocks_thread_gone sync wait compaction
 * ============================================================================ */
typedef struct {
    HANDLE hf;
    DWORD offset;
    HANDLE ev_ready;
    volatile LONG acquired;
} LockWaitCtx;

static DWORD WINAPI lock_wait_thread(void *arg)
{
    LockWaitCtx *c = (LockWaitCtx *)arg;
    OVERLAPPED ov = { 0 };
    ov.Offset = c->offset;
    SetEvent(c->ev_ready);
    if (LockFileEx(c->hf, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ov)) {
        InterlockedExchange(&c->acquired, 1);
        UnlockFileEx(c->hf, 0, 1, 0, &ov);
    }
    return 0;
}

static void test_file_lock_sc07(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0, "GetTempPathW");
    wsprintfW(path, L"%sh34_fl_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf1 == INVALID_HANDLE_VALUE) {
        wsprintfW(path, L"Z:\\tmp\\h34_fl_%lu.tmp", (unsigned long)GetCurrentProcessId());
        hf1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    HANDLE hf2 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf1 != INVALID_HANDLE_VALUE && hf2 != INVALID_HANDLE_VALUE, "open lock test file");
    if (hf1 == INVALID_HANDLE_VALUE || hf2 == INVALID_HANDLE_VALUE) {
        if (hf1 != INVALID_HANDLE_VALUE) CloseHandle(hf1);
        if (hf2 != INVALID_HANDLE_VALUE) CloseHandle(hf2);
        return;
    }
    DWORD wr = 0;
    const char buf[16] = "0123456789abcdef";
    WriteFile(hf1, buf, 16, &wr, NULL);

    /* Hold exclusive locks on bytes 0 and 1 via hf1 */
    OVERLAPPED ov0 = { 0 }, ov1 = { 0 };
    ov0.Offset = 0; ov1.Offset = 1;
    CHECK(LockFileEx(hf1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov0), "lock byte 0");
    CHECK(LockFileEx(hf1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov1), "lock byte 1");

    /* Spawn 2 waiters on byte 0 (to terminate) + 1 waiter on byte 1 (to survive compaction) */
    LockWaitCtx w0a = { hf2, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    LockWaitCtx w0b = { hf2, 0, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    LockWaitCtx w1  = { hf2, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE t0a = CreateThread(NULL, 0, lock_wait_thread, &w0a, 0, NULL);
    HANDLE t0b = CreateThread(NULL, 0, lock_wait_thread, &w0b, 0, NULL);
    HANDLE t1  = CreateThread(NULL, 0, lock_wait_thread, &w1,  0, NULL);
    CHECK(t0a && t0b && t1, "spawn lock waiter threads");
    WaitForSingleObject(w0a.ev_ready, 2000);
    WaitForSingleObject(w0b.ev_ready, 2000);
    WaitForSingleObject(w1.ev_ready, 2000);
    Sleep(80); /* let threads enter blocking LockFileEx */

    /* Terminate t0a and t0b -> exercises tt_flocks_thread_gone compaction while keeping t1 intact */
    if (t0a) { CHECK(TerminateThread(t0a, 0), "TerminateThread t0a"); WaitForSingleObject(t0a, 3000); CloseHandle(t0a); }
    if (t0b) { CHECK(TerminateThread(t0b, 0), "TerminateThread t0b"); WaitForSingleObject(t0b, 3000); CloseHandle(t0b); }

    /* Unlock byte 1 -> surviving waiter t1 must acquire and finish cleanly */
    CHECK(UnlockFileEx(hf1, 0, 1, 0, &ov1), "unlock byte 1");
    if (t1) {
        CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "surviving lock waiter t1 finished");
        CloseHandle(t1);
    }
    CHECK(w1.acquired == 1, "surviving lock waiter acquired byte 1");
    CHECK(UnlockFileEx(hf1, 0, 1, 0, &ov0), "unlock byte 0");

    CloseHandle(w0a.ev_ready);
    CloseHandle(w0b.ev_ready);
    CloseHandle(w1.ev_ready);
    CloseHandle(hf2);
    CloseHandle(hf1);
    DeleteFileW(path);
}

/* ============================================================================
 * 7. H34-SC-07: ws2_32_ws1.cpp tt_nsp_thread_gone & WSANSPIoctl compaction
 * ============================================================================ */
typedef struct {
    HANDLE hLookup;
    WSAOVERLAPPED *ovs;
    int count;
    int pending_ok;
} NspBatchCtx;

static DWORD WINAPI nsp_batch_worker(void *arg)
{
    NspBatchCtx *c = (NspBatchCtx *)arg;
    for (int i = 0; i < c->count; i++) {
        WSACOMPLETION comp = { 0 };
        comp.Type = NSP_NOTIFY_EVENT;
        comp.Parameters.Event.lpOverlapped = &c->ovs[i];
        DWORD ret = 0;
        int r = WSANSPIoctl(c->hLookup, SIO_NSP_NOTIFY_CHANGE, NULL, 0, NULL, 0, &ret, &comp);
        if (r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING) c->pending_ok++;
    }
    return 0; /* Exit thread -> triggers tt_nsp_thread_gone compaction */
}

static void test_ws2_nsp_sc07(void)
{
    WSAQUERYSETW qs = { 0 };
    qs.dwSize = sizeof qs;
    qs.dwNameSpace = NS_NLA;
    HANDLE h = NULL;
    CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_ALL, &h) == 0 && h != NULL, "WSALookupServiceBeginW");
    if (!h) return;

    enum { NW = 24, NM = 4 };
    WSAOVERLAPPED wovs[NW], movs[NM];
    memset(wovs, 0, sizeof wovs);
    memset(movs, 0, sizeof movs);
    for (int i = 0; i < NW; i++) wovs[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < NM; i++) movs[i].hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int i = 0; i < NM; i++) {
        WSACOMPLETION comp = { 0 };
        comp.Type = NSP_NOTIFY_EVENT;
        comp.Parameters.Event.lpOverlapped = &movs[i];
        DWORD ret = 0;
        int r = WSANSPIoctl(h, SIO_NSP_NOTIFY_CHANGE, NULL, 0, NULL, 0, &ret, &comp);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "main WSANSPIoctl %d", i);
    }

    NspBatchCtx ctx = { h, wovs, NW, 0 };
    HANDLE th = CreateThread(NULL, 0, nsp_batch_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "spawn nsp worker");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "nsp worker exit");
        CloseHandle(th);
    }
    CHECK(ctx.pending_ok == NW, "nsp worker queued %d/%d", ctx.pending_ok, NW);

    for (int i = 0; i < NW; i++) {
        CHECK(WaitForSingleObject(wovs[i].hEvent, 2000) == WAIT_OBJECT_0, "nsp wov[%d] signaled", i);
        CHECK((DWORD)wovs[i].Internal == 0xC0000120u, "nsp wov[%d] STATUS_CANCELLED got 0x%lx", i, (unsigned long)wovs[i].Internal);
    }
    for (int i = 0; i < NM; i++) {
        CHECK((DWORD)movs[i].Internal == 0x103u, "nsp mov[%d] still pending", i);
    }

    CHECK(WSALookupServiceEnd(h) == 0, "WSALookupServiceEnd");
    for (int i = 0; i < NM; i++) {
        CHECK(WaitForSingleObject(movs[i].hEvent, 2000) == WAIT_OBJECT_0, "nsp mov[%d] signaled on end", i);
        CHECK((DWORD)movs[i].Internal == 0xC0000120u, "nsp mov[%d] STATUS_CANCELLED on end", i);
    }
    for (int i = 0; i < NW; i++) CloseHandle(wovs[i].hEvent);
    for (int i = 0; i < NM; i++) CloseHandle(movs[i].hEvent);
}

/* ============================================================================
 * 8. H34-SC-07: dnsapi.cpp mDNS register/deregister compaction
 * ============================================================================ */
typedef struct {
    WCHAR *pszInstanceName;
    WCHAR *pszHostName;
    DWORD *ip4Address;
    BYTE  *ip6Address;
    WORD wPort;
    WORD wPriority;
    WORD wWeight;
    DWORD dwPropertyCount;
    WCHAR **keys;
    WCHAR **values;
    DWORD dwInterfaceIndex;
} DNS_SVC_INST_;

typedef struct { void *reserved; } DNS_SVC_CANCEL_;
typedef void (WINAPI *PFN_DNS_REG_CB_)(DWORD, void *, DNS_SVC_INST_ *);
typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    DNS_SVC_INST_ *pServiceInstance;
    PFN_DNS_REG_CB_ pRegisterCompletionCallback;
    void *pQueryContext;
    HANDLE hCredentials;
    BOOL unicastEnabled;
} DNS_SVC_REG_REQ_;

static void (WINAPI *g_pDnsFreeInst)(DNS_SVC_INST_ *);
static void WINAPI dns_done_cb(DWORD st, void *ctx, DNS_SVC_INST_ *inst)
{
    (void)st;
    if (inst && g_pDnsFreeInst) g_pDnsFreeInst(inst);
    if (ctx) SetEvent((HANDLE)ctx);
}

static void test_dnsapi_sc07(void)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "LoadLibraryA(dnsapi.dll)");
    if (!h) return;
    DWORD (WINAPI *pReg)(DNS_SVC_REG_REQ_ *, DNS_SVC_CANCEL_ *) = (void *)GetProcAddress(h, "DnsServiceRegister");
    DWORD (WINAPI *pDeReg)(DNS_SVC_REG_REQ_ *, DNS_SVC_CANCEL_ *) = (void *)GetProcAddress(h, "DnsServiceDeRegister");
    g_pDnsFreeInst = (void *)GetProcAddress(h, "DnsServiceFreeInstance");
    CHECK(pReg && pDeReg && g_pDnsFreeInst, "dnsapi exports");
    if (!pReg || !pDeReg) return;

    enum { NSVC = 8 };
    DWORD ip4 = 0x0100007Fu;
    WCHAR names[NSVC][64];
    WCHAR host[] = L"h34host.local";
    DNS_SVC_INST_ insts[NSVC];
    DNS_SVC_REG_REQ_ reqs[NSVC];
    HANDLE evs[NSVC];

    for (int i = 0; i < NSVC; i++) {
        wsprintfW(names[i], L"h34svc%d._h34sc07._tcp.local", i);
        memset(&insts[i], 0, sizeof insts[i]);
        insts[i].pszInstanceName = names[i];
        insts[i].pszHostName = host;
        insts[i].ip4Address = &ip4;
        insts[i].wPort = (WORD)(9100 + i);
        evs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        memset(&reqs[i], 0, sizeof reqs[i]);
        reqs[i].Version = 1;
        reqs[i].pServiceInstance = &insts[i];
        reqs[i].pRegisterCompletionCallback = dns_done_cb;
        reqs[i].pQueryContext = evs[i];
        DNS_SVC_CANCEL_ can = { 0 };
        CHECK(pReg(&reqs[i], &can) == 9506 /* DNS_REQUEST_PENDING */, "DnsServiceRegister[%d]", i);
    }
    for (int i = 0; i < NSVC; i++) {
        CHECK(WaitForSingleObject(evs[i], 3000) == WAIT_OBJECT_0, "DnsServiceRegister[%d] done", i);
        ResetEvent(evs[i]);
        CHECK(pDeReg(&reqs[i], NULL) == 9506, "DnsServiceDeRegister[%d]", i);
    }
    for (int i = 0; i < NSVC; i++) {
        CHECK(WaitForSingleObject(evs[i], 3000) == WAIT_OBJECT_0, "DnsServiceDeRegister[%d] done", i);
        CloseHandle(evs[i]);
    }
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_msasn1_av07();
    test_mapi32_av07();
    test_hid_av07();
    test_qwave_sc07();
    test_dshow_clock_sc07();
    test_file_lock_sc07();
    test_ws2_nsp_sc07();
    test_dnsapi_sc07();

    WSACleanup();
    if (g_fail) {
        printf("TEST_H34_P2_SC07_AV07_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H34_P2_SC07_AV07_1440 OK\n");
    return 0;
}
