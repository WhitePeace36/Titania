/*
 * Hunt-13 Wave 10C-1 regression tests:
 *   H13R-1  (mapi32):       MNLS_CompareStringW@24 & SzFindLastCh@8 __stdcall arity & x64 param parity
 *   H13R-2  (winscard):     SCardGetStatusChange/LocateCards/EstablishContext/GetDeviceTypeId/GetProviderId off-lock guest access
 *   H13R-3  (dde):          DdeCreateDataHandle / DdeAddData off-lock guest memcpy under concurrent VirtualProtect
 *   H13R-4  (dde):          DDEML PFNCALLBACK tt_code_callable, tt::AppCall, tt::UnwindUndo on SEH unwind
 *   H13R-5  (cabinet):      FDI, FCI & Compression API callback tt_code_callable, tt::AppCall & tt::UnwindUndo cleanup
 *   H13R-6  (mpr):          WNetEnumResourceW/A & WNetOpenEnumW off-lock guest writes under concurrent VirtualProtect
 *   H13R-12 (mapi32):       MAPISaveMail / MAPIFindNext off-lock guest writes under concurrent VirtualProtect
 *   H13R-13 (winspool_ext): XcvDataW AddPort/DeletePort off-lock *pdwStatus writes under concurrent VirtualProtect
 *   H13R-20 (mapi32):       UlAddRef@4 / UlRelease@4 COM vtable probe + tt::AppCall SEH unwind
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ---- Dual-arch SEH unwind helper (VEH -> longjmp triggers RtlUnwind/RtlUnwindEx) ---- */
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile DWORD g_seh_want = 0;
static volatile LONG g_seh_caught = 0;
static volatile LONG g_av_caught = 0;
static volatile int g_catch_av = 0;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_seh_want != 0 && code == g_seh_want) {
        g_seh_want = 0;
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    if (g_catch_av && code == EXCEPTION_ACCESS_VIOLATION) {
        InterlockedIncrement(&g_av_caught);
        longjmp(g_seh_jmp, 2);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Shared VirtualProtect race helper ---- */
struct FlipCtx {
    void *page;
    volatile LONG stop;
    HANDLE ready;
};

static DWORD WINAPI flip_page_thread(LPVOID arg)
{
    struct FlipCtx *c = (struct FlipCtx *)arg;
    SetEvent(c->ready);
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD old = 0;
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &old);
        SwitchToThread();
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
        SwitchToThread();
    }
    DWORD old = 0;
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ================================================================== H13R-1 & H13R-20 & H13R-12 (mapi32) */

typedef int (WINAPI *pMNLS_CompareStringW_t)(LCID, DWORD, LPCWSTR, int, LPCWSTR, int);
typedef LPSTR (WINAPI *pSzFindLastCh_t)(LPCSTR, USHORT);
typedef ULONG (WINAPI *pUlRef_t)(void *);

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

typedef ULONG (WINAPI *pMAPILogon_t)(ULONG_PTR, LPSTR, LPSTR, ULONG, ULONG, ULONG_PTR *);
typedef ULONG (WINAPI *pMAPILogoff_t)(ULONG_PTR, ULONG_PTR, ULONG, ULONG);
typedef ULONG (WINAPI *pMAPISaveMail_t)(ULONG_PTR, ULONG_PTR, MapiMessageA_ *, ULONG, ULONG, LPSTR);
typedef ULONG (WINAPI *pMAPIFindNext_t)(ULONG_PTR, ULONG_PTR, LPSTR, LPSTR, ULONG, ULONG, LPSTR);

/* Fake guest COM object for H13R-20 */
typedef struct FakeComVtbl {
    HRESULT (WINAPI *QI)(void *, const void *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
} FakeComVtbl;

typedef struct FakeComObj {
    const FakeComVtbl *vtbl;
    LONG refs;
    int throw_on_release;
} FakeComObj;

static HRESULT WINAPI fake_qi(void *self, const void *riid, void **out) { (void)self; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fake_addref(void *self) { return (ULONG)InterlockedIncrement(&((FakeComObj *)self)->refs); }
static ULONG WINAPI fake_release(void *self)
{
    FakeComObj *o = (FakeComObj *)self;
    if (o->throw_on_release) RaiseException(0xE0001320u, 0, 0, NULL);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static const FakeComVtbl g_fake_vtbl = { fake_qi, fake_addref, fake_release };

static void test_mapi32(void)
{
    HMODULE hMapi = LoadLibraryA("mapi32.dll");
    CHECK(hMapi != NULL, "LoadLibrary(mapi32.dll)");
    if (!hMapi) return;

    /* H13R-1: MNLS_CompareStringW@24 & SzFindLastCh@8 */
    pMNLS_CompareStringW_t pCmp = (pMNLS_CompareStringW_t)GetProcAddress(hMapi, "MNLS_CompareStringW@24");
    pSzFindLastCh_t pFindLast = (pSzFindLastCh_t)GetProcAddress(hMapi, "SzFindLastCh@8");
    CHECK(pCmp != NULL, "GetProcAddress(MNLS_CompareStringW@24)");
    CHECK(pFindLast != NULL, "GetProcAddress(SzFindLastCh@8)");

    if (pCmp) {
        /* Repeated calls catch i386 %esp corruption immediately across loop iterations */
        volatile uint32_t canary_lo = 0x13572468u;
        for (int i = 0; i < 8; i++) {
            int r_eq = pCmp(LOCALE_USER_DEFAULT, NORM_IGNORECASE, L"abc", 3, L"ABC", 3);
            int r_lt = pCmp(LOCALE_USER_DEFAULT, 0, L"aaa", -1, L"bbb", -1);
            int r_gt = pCmp(LOCALE_USER_DEFAULT, 0, L"zzz", -1, L"aaa", -1);
            int r_nul = pCmp(LOCALE_USER_DEFAULT, 0, NULL, 0, L"a", 1);
            CHECK(r_eq == CSTR_EQUAL, "MNLS_CompareStringW(ignorecase) got %d (iter %d)", r_eq, i);
            CHECK(r_lt == CSTR_LESS_THAN, "MNLS_CompareStringW(lt) got %d (iter %d)", r_lt, i);
            CHECK(r_gt == CSTR_GREATER_THAN, "MNLS_CompareStringW(gt) got %d (iter %d)", r_gt, i);
            CHECK(r_nul == 0, "MNLS_CompareStringW(NULL) got %d (iter %d)", r_nul, i);
        }
        CHECK(canary_lo == 0x13572468u, "stack canary intact after MNLS_CompareStringW@24");
    }

    if (pFindLast) {
        volatile uint32_t canary_hi = 0x24681357u;
        const char *s = "a/b/c";
        for (int i = 0; i < 8; i++) {
            LPSTR p1 = pFindLast(s, '/');
            LPSTR p2 = pFindLast(s, 'z');
            LPSTR p3 = pFindLast(s, 0);
            LPSTR p4 = pFindLast(NULL, '/');
            CHECK(p1 == s + 3 && strcmp(p1, "/c") == 0, "SzFindLastCh('/') got %p", (void *)p1);
            CHECK(p2 == NULL, "SzFindLastCh('z') got %p", (void *)p2);
            CHECK(p3 == s + 5, "SzFindLastCh(0) got %p", (void *)p3);
            CHECK(p4 == NULL, "SzFindLastCh(NULL) got %p", (void *)p4);
        }
        CHECK(canary_hi == 0x24681357u, "stack canary intact after SzFindLastCh@8");
    }

    /* H13R-20: UlAddRef@4 & UlRelease@4 probe + AppCall SEH unwind */
    pUlRef_t pUlAdd = (pUlRef_t)GetProcAddress(hMapi, "UlAddRef@4");
    pUlRef_t pUlRel = (pUlRef_t)GetProcAddress(hMapi, "UlRelease@4");
    CHECK(pUlAdd != NULL && pUlRel != NULL, "GetProcAddress(UlAddRef@4/UlRelease@4)");
    if (pUlAdd && pUlRel) {
        CHECK(pUlAdd(NULL) == 0 && pUlRel(NULL) == 0, "UlAddRef/Release(NULL) == 0");
        /* Corrupt vtable pointer must return 0 cleanly, not crash */
        void *bad_vtbl = (void *)(uintptr_t)0x1234u;
        CHECK(pUlAdd(&bad_vtbl) == 0, "UlAddRef(bad vtbl) == 0");
        CHECK(pUlRel(&bad_vtbl) == 0, "UlRelease(bad vtbl) == 0");

        FakeComObj obj = { &g_fake_vtbl, 1, 0 };
        CHECK(pUlAdd(&obj) == 2, "UlAddRef valid == 2");
        CHECK(pUlRel(&obj) == 1, "UlRelease valid == 1");

        /* SEH unwind inside Release via UlRelease */
        obj.throw_on_release = 1;
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_want = 0xE0001320u;
        if (setjmp(g_seh_jmp) == 0) {
            pUlRel(&obj);
        }
        g_seh_want = 0;
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "H13R-20: UlRelease SEH caught cleanly");
    }

    /* H13R-12: MAPISaveMail / MAPIFindNext off-lock lpszMessageID write race */
    pMAPILogon_t pLogon = (pMAPILogon_t)GetProcAddress(hMapi, "MAPILogon");
    pMAPILogoff_t pLogoff = (pMAPILogoff_t)GetProcAddress(hMapi, "MAPILogoff");
    pMAPISaveMail_t pSave = (pMAPISaveMail_t)GetProcAddress(hMapi, "MAPISaveMail");
    pMAPIFindNext_t pFind = (pMAPIFindNext_t)GetProcAddress(hMapi, "MAPIFindNext");
    if (pLogon && pLogoff && pSave && pFind) {
        ULONG_PTR sess = 0;
        CHECK(pLogon(0, NULL, NULL, 0, 0, &sess) == 0, "MAPILogon");
        char *page = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc for MAPI race");
        if (page) {
            MapiMessageA_ msg;
            memset(&msg, 0, sizeof(msg));
            msg.lpszSubject = (LPSTR)"h13r12";
            msg.lpszNoteText = (LPSTR)"body";
            CHECK(pSave(sess, 0, &msg, 0, 0, page) == 0, "MAPISaveMail baseline");
            CHECK(strncmp(page, "TTMAIL-", 7) == 0, "MAPISaveMail id format");

            int saved_ok = 1;
            struct FlipCtx fc = { page, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, flip_page_thread, &fc, 0, NULL);
            WaitForSingleObject(fc.ready, 2000);
            g_seh_tid = GetCurrentThreadId();
            g_catch_av = 1;
            for (int i = 0; i < 400; i++) {
                if (setjmp(g_seh_jmp) == 0) {
                    pFind(sess, 0, NULL, NULL, 0, 0, page);
                    if ((i & 3) == 0) {
                        if (pSave(sess, 0, &msg, 0, 0, page) == 0) saved_ok++;
                    }
                }
            }
            g_catch_av = 0;
            g_seh_tid = 0;
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            CloseHandle(fc.ready);
            VirtualFree(page, 0, MEM_RELEASE);

            /* Review #1 regression check: failed MAPISaveMail must not orphan phantom messages */
            int found_cnt = 0;
            char seed[64] = {0}, next_id[64] = {0};
            while (pFind(sess, 0, NULL, seed[0] ? seed : NULL, 0, 0, next_id) == 0) {
                found_cnt++;
                strcpy(seed, next_id);
                if (found_cnt > saved_ok + 10) break;
            }
            CHECK(found_cnt == saved_ok, "H13R-12 rollback: found %d mails != %d successful saves", found_cnt, saved_ok);
        }
        /* Must not deadlock g_mapi_mu */
        CHECK(pLogoff(sess, 0, 0, 0) == 0, "MAPILogoff after race");
    }
}

/* ================================================================== H13R-2 (winscard) */

typedef ULONG_PTR SCARDCONTEXT_;
typedef struct {
    LPCWSTR szReader;
    LPVOID pvUserData;
    DWORD dwCurrentState;
    DWORD dwEventState;
    DWORD cbAtr;
    BYTE rgbAtr[36];
} SCARD_READERSTATEW_;

typedef LONG (WINAPI *pSCardEstablishContext_t)(DWORD, LPCVOID, LPCVOID, SCARDCONTEXT_ *);
typedef LONG (WINAPI *pSCardReleaseContext_t)(SCARDCONTEXT_);
typedef LONG (WINAPI *pSCardGetStatusChangeW_t)(SCARDCONTEXT_, DWORD, SCARD_READERSTATEW_ *, DWORD);
typedef LONG (WINAPI *pSCardIntroduceReaderW_t)(SCARDCONTEXT_, LPCWSTR, LPCWSTR);
typedef LONG (WINAPI *pSCardForgetReaderW_t)(SCARDCONTEXT_, LPCWSTR);
typedef LONG (WINAPI *pSCardLocateCardsW_t)(SCARDCONTEXT_, LPCWSTR, SCARD_READERSTATEW_ *, DWORD);
typedef LONG (WINAPI *pSCardCancel_t)(SCARDCONTEXT_);
typedef LONG (WINAPI *pSCardConnectW_t)(SCARDCONTEXT_, LPCWSTR, DWORD, DWORD, ULONG_PTR *, LPDWORD);
typedef LONG (WINAPI *pSCardDisconnect_t)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pSCardSetAttrib_t)(ULONG_PTR, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *pSCardGetTransmitCount_t)(ULONG_PTR, LPDWORD);
typedef LONG (WINAPI *pSCardListCardsW_t)(SCARDCONTEXT_, const BYTE *, const GUID *, DWORD, LPWSTR, LPDWORD);

struct ScardWaitArg {
    pSCardGetStatusChangeW_t fn;
    SCARDCONTEXT_ ctx;
    SCARD_READERSTATEW_ *rg;
    HANDLE started;
    LONG rc;
};

static DWORD WINAPI scard_wait_thread(LPVOID arg)
{
    struct ScardWaitArg *a = (struct ScardWaitArg *)arg;
    SetEvent(a->started);
    a->rc = a->fn(a->ctx, 2000, a->rg, 1);
    return 0;
}

static void test_winscard(void)
{
    HMODULE hSc = LoadLibraryA("winscard.dll");
    CHECK(hSc != NULL, "LoadLibrary(winscard.dll)");
    if (!hSc) return;

    pSCardEstablishContext_t pEst = (pSCardEstablishContext_t)GetProcAddress(hSc, "SCardEstablishContext");
    pSCardReleaseContext_t pRel = (pSCardReleaseContext_t)GetProcAddress(hSc, "SCardReleaseContext");
    pSCardGetStatusChangeW_t pGsc = (pSCardGetStatusChangeW_t)GetProcAddress(hSc, "SCardGetStatusChangeW");
    pSCardIntroduceReaderW_t pIntro = (pSCardIntroduceReaderW_t)GetProcAddress(hSc, "SCardIntroduceReaderW");
    pSCardForgetReaderW_t pForget = (pSCardForgetReaderW_t)GetProcAddress(hSc, "SCardForgetReaderW");
    pSCardLocateCardsW_t pLoc = (pSCardLocateCardsW_t)GetProcAddress(hSc, "SCardLocateCardsW");
    pSCardCancel_t pCancel = (pSCardCancel_t)GetProcAddress(hSc, "SCardCancel");
    pSCardConnectW_t pConn = (pSCardConnectW_t)GetProcAddress(hSc, "SCardConnectW");
    pSCardDisconnect_t pDisc = (pSCardDisconnect_t)GetProcAddress(hSc, "SCardDisconnect");
    pSCardSetAttrib_t pSetAttr = (pSCardSetAttrib_t)GetProcAddress(hSc, "SCardSetAttrib");
    pSCardGetTransmitCount_t pGetTx = (pSCardGetTransmitCount_t)GetProcAddress(hSc, "SCardGetTransmitCount");
    pSCardListCardsW_t pListCards = (pSCardListCardsW_t)GetProcAddress(hSc, "SCardListCardsW");
    if (!pEst || !pRel || !pGsc || !pIntro || !pForget || !pLoc || !pCancel ||
        !pConn || !pDisc || !pSetAttr || !pGetTx || !pListCards) {
        CHECK(0, "winscard exports missing");
        return;
    }

    SCARDCONTEXT_ ctx = 0;
    CHECK(pEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx) == 0, "SCardEstablishContext");

    /* Deterministic H13R-2 trigger:
     * 1. Query current PnP count so dwCurrentState matches -> next call parks in pthread_cond_clockwait.
     * 2. VirtualProtect(PAGE_NOACCESS) on rgReaderStates while worker is parked.
     * 3. SCardIntroduceReaderW wakes worker -> golden re-evaluates rgReaderStates[0] UNDER g_scard_lock -> tt_host_fault_fatal!
     */
    SCARD_READERSTATEW_ *rg = (SCARD_READERSTATEW_ *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rg != NULL, "VirtualAlloc for winscard");
    if (rg) {
        /* Introduce a seed reader so PnP count >= 1 (making dwCurrentState non-zero / non-UNAWARE) */
        pIntro(ctx, L"H13R2SeedReader", L"H13R2SeedDev");
        memset(rg, 0, sizeof(*rg));
        rg->szReader = L"\\\\?PnP?\\Notification";
        rg->dwCurrentState = 0; /* SCARD_STATE_UNAWARE */
        CHECK(pGsc(ctx, 0, rg, 1) == 0, "SCardGetStatusChangeW initial PnP query");
        rg->dwCurrentState = rg->dwEventState & ~0x0002u; /* non-zero (count<<16), clear SCARD_STATE_CHANGED */
        CHECK(rg->dwCurrentState != 0, "H13R-2: non-zero PnP state so worker parks in condwait");

        struct ScardWaitArg wa = { pGsc, ctx, rg, CreateEventW(NULL, TRUE, FALSE, NULL), -1 };
        HANDLE th = CreateThread(NULL, 0, scard_wait_thread, &wa, 0, NULL);
        WaitForSingleObject(wa.started, 2000);
        Sleep(40); /* worker is now blocked inside pthread_cond_clockwait */

        DWORD old = 0;
        VirtualProtect(rg, 4096, PAGE_NOACCESS, &old);
        /* Wake the blocked waiter without cancelling so evaluate() runs on wake */
        pIntro(ctx, L"H13R2TestReader", L"H13R2TestDev");
        DWORD wr = WaitForSingleObject(th, 3000);
        CHECK(wr == WAIT_OBJECT_0, "H13R-2: SCardGetStatusChangeW thread exited cleanly (wr=%lu)", (unsigned long)wr);
        CHECK(wa.rc == (LONG)0x80100004u /* SCARD_E_INVALID_PARAMETER */, "H13R-2: expected SCARD_E_INVALID_PARAMETER on unmapped rg, got 0x%08lX", (unsigned long)wa.rc);
        CloseHandle(th);
        CloseHandle(wa.started);

        VirtualProtect(rg, 4096, PAGE_READWRITE, &old);
        pForget(ctx, L"H13R2TestReader");
        pForget(ctx, L"H13R2SeedReader");

        /* Also test SCardLocateCardsW baseline + clean lock state */
        rg->szReader = L"NonexistentReader";
        rg->dwCurrentState = 0;
        CHECK(pLoc(ctx, NULL, rg, 1) == 0, "SCardLocateCardsW after H13R-2");
        CHECK((rg->dwEventState & 0x0004u /* SCARD_STATE_UNKNOWN */) != 0, "SCardLocateCardsW unknown state");

        /* Review #4 regression check: race SCardEstablishContext, SCardSetAttrib, SCardGetTransmitCount & SCardListCardsW */
        pIntro(ctx, L"H13R2AttrReader", L"H13R2AttrDev");
        ULONG_PTR hCard = 0;
        DWORD proto = 0;
        CHECK(pConn(ctx, L"H13R2AttrReader", 3 /* SCARD_SHARE_DIRECT */, 0, &hCard, &proto) == 0 && hCard != 0,
              "SCardConnectW direct for H13R-2 attr/tx race");
        struct FlipCtx fc = { rg, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE fth = CreateThread(NULL, 0, flip_page_thread, &fc, 0, NULL);
        WaitForSingleObject(fc.ready, 2000);
        g_seh_tid = GetCurrentThreadId();
        g_catch_av = 1;
        for (int i = 0; i < 200; i++) {
            if (setjmp(g_seh_jmp) == 0) {
                SCARDCONTEXT_ c2 = 0;
                if (pEst(0, NULL, NULL, (SCARDCONTEXT_ *)rg) == 0) {
                    DWORD o2 = 0;
                    VirtualProtect(rg, 4096, PAGE_READWRITE, &o2);
                    c2 = *(SCARDCONTEXT_ *)rg;
                    if (c2) pRel(c2);
                }
                if (hCard) {
                    pSetAttr(hCard, 0x00010100u, (const BYTE *)rg, 16);
                    pGetTx(hCard, (LPDWORD)rg);
                }
                DWORD cch = 0;
                pListCards(ctx, (const BYTE *)rg, (const GUID *)rg, 1, NULL, &cch);
            }
        }
        g_catch_av = 0;
        g_seh_tid = 0;
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(fth, 2000);
        CloseHandle(fth);
        CloseHandle(fc.ready);
        if (hCard) CHECK(pDisc(hCard, 0) == 0, "SCardDisconnect after attr/tx race");
        pForget(ctx, L"H13R2AttrReader");
        VirtualFree(rg, 0, MEM_RELEASE);
    }

    /* Verify g_scard_lock is completely healthy */
    SCARDCONTEXT_ ctx2 = 0;
    CHECK(pEst(0, NULL, NULL, &ctx2) == 0, "SCardEstablishContext post-race");
    CHECK(pRel(ctx2) == 0, "SCardReleaseContext post-race");
    CHECK(pRel(ctx) == 0, "SCardReleaseContext original");
}

/* ================================================================== H13R-3 & H13R-4 (dde) */

typedef HANDLE (CALLBACK *pDdeCb_t)(UINT, UINT, HANDLE, HANDLE, HANDLE, HANDLE, ULONG_PTR, ULONG_PTR);
typedef UINT (WINAPI *pDdeInitializeW_t)(DWORD *, pDdeCb_t, DWORD, DWORD);
typedef BOOL (WINAPI *pDdeUninitialize_t)(DWORD);
typedef HANDLE (WINAPI *pDdeCreateStringHandleW_t)(DWORD, LPCWSTR, int);
typedef BOOL (WINAPI *pDdeFreeStringHandle_t)(DWORD, HANDLE);
typedef HANDLE (WINAPI *pDdeNameService_t)(DWORD, HANDLE, HANDLE, UINT);
typedef HANDLE (WINAPI *pDdeConnect_t)(DWORD, HANDLE, HANDLE, void *);
typedef BOOL (WINAPI *pDdeDisconnect_t)(HANDLE);
typedef HANDLE (WINAPI *pDdeCreateDataHandle_t)(DWORD, LPBYTE, DWORD, DWORD, HANDLE, UINT, UINT);
typedef HANDLE (WINAPI *pDdeAddData_t)(HANDLE, LPBYTE, DWORD, DWORD);
typedef BOOL (WINAPI *pDdeFreeDataHandle_t)(HANDLE);
typedef HANDLE (WINAPI *pDdeClientTransaction_t)(LPBYTE, DWORD, HANDLE, HANDLE, UINT, UINT, DWORD, DWORD *);
typedef BOOL (WINAPI *pDdePostAdvise_t)(DWORD, HANDLE, HANDLE);
typedef UINT (WINAPI *pDdeGetLastError_t)(DWORD);

static volatile int g_dde_throw_poke = 0;
static volatile int g_dde_throw_advreq = 0;
static volatile int g_dde_throw_reg = 0;
static volatile int g_dde_throw_unreg = 0;
static volatile LONG g_dde_poke_ok_count = 0;

static HANDLE CALLBACK dde_srv_cb(UINT uType, UINT uFmt, HANDLE hConv, HANDLE hsz1, HANDLE hsz2,
                                  HANDLE hData, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)uFmt; (void)hConv; (void)hsz1; (void)hsz2; (void)hData; (void)d1; (void)d2;
    if (uType == 0x1062u /* XTYP_CONNECT */) return (HANDLE)(uintptr_t)1;
    if (uType == 0x4090u /* XTYP_POKE */) {
        if (g_dde_throw_poke) RaiseException(0xE0001304u, 0, 0, NULL);
        InterlockedIncrement(&g_dde_poke_ok_count);
        return (HANDLE)(uintptr_t)0x8000u; /* DDE_FACK */
    }
    if (uType == 0x1030u /* XTYP_ADVSTART */) return (HANDLE)(uintptr_t)1;
    if (uType == 0x2022u /* XTYP_ADVREQ */) {
        if (g_dde_throw_advreq) RaiseException(0xE0001305u, 0, 0, NULL);
        return NULL;
    }
    return NULL;
}

static HANDLE CALLBACK dde_cli_cb(UINT uType, UINT uFmt, HANDLE hConv, HANDLE hsz1, HANDLE hsz2,
                                  HANDLE hData, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)uFmt; (void)hConv; (void)hsz1; (void)hsz2; (void)hData; (void)d1; (void)d2;
    if (uType == 0x80A2u /* XTYP_REGISTER */ && g_dde_throw_reg)
        RaiseException(0xE0001308u, 0, 0, NULL);
    if (uType == 0x80D2u /* XTYP_UNREGISTER */ && g_dde_throw_unreg)
        RaiseException(0xE0001309u, 0, 0, NULL);
    return (HANDLE)(uintptr_t)0x8000u;
}

static void test_dde(void)
{
    HMODULE hU32 = LoadLibraryA("user32.dll");
    CHECK(hU32 != NULL, "LoadLibrary(user32.dll)");
    if (!hU32) return;

    pDdeInitializeW_t pInit = (pDdeInitializeW_t)GetProcAddress(hU32, "DdeInitializeW");
    pDdeUninitialize_t pUninit = (pDdeUninitialize_t)GetProcAddress(hU32, "DdeUninitialize");
    pDdeCreateStringHandleW_t pMkHsz = (pDdeCreateStringHandleW_t)GetProcAddress(hU32, "DdeCreateStringHandleW");
    pDdeFreeStringHandle_t pFreeHsz = (pDdeFreeStringHandle_t)GetProcAddress(hU32, "DdeFreeStringHandle");
    pDdeNameService_t pNameSvc = (pDdeNameService_t)GetProcAddress(hU32, "DdeNameService");
    pDdeConnect_t pConn = (pDdeConnect_t)GetProcAddress(hU32, "DdeConnect");
    pDdeDisconnect_t pDisc = (pDdeDisconnect_t)GetProcAddress(hU32, "DdeDisconnect");
    pDdeCreateDataHandle_t pMkData = (pDdeCreateDataHandle_t)GetProcAddress(hU32, "DdeCreateDataHandle");
    pDdeAddData_t pAddData = (pDdeAddData_t)GetProcAddress(hU32, "DdeAddData");
    pDdeFreeDataHandle_t pFreeData = (pDdeFreeDataHandle_t)GetProcAddress(hU32, "DdeFreeDataHandle");
    pDdeClientTransaction_t pXact = (pDdeClientTransaction_t)GetProcAddress(hU32, "DdeClientTransaction");
    pDdePostAdvise_t pPostAdv = (pDdePostAdvise_t)GetProcAddress(hU32, "DdePostAdvise");
    pDdeGetLastError_t pGetErr = (pDdeGetLastError_t)GetProcAddress(hU32, "DdeGetLastError");
    if (!pInit || !pUninit || !pMkHsz || !pFreeHsz || !pNameSvc || !pConn || !pDisc ||
        !pMkData || !pAddData || !pFreeData || !pXact || !pPostAdv || !pGetErr) {
        CHECK(0, "DDEML exports missing");
        return;
    }

    /* H13R-3: DdeCreateDataHandle & DdeAddData off-lock guest memcpy race */
    DWORD inst_data = 0;
    CHECK(pInit(&inst_data, dde_cli_cb, 0x00000010u /* APPCMD_CLIENTONLY */, 0) == 0, "DdeInitializeW data inst");
    BYTE *big = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc for DDE race");
    if (big) {
        memset(big, 0x5A, 65536);
        HANDLE hd0 = pMkData(inst_data, big, 4096, 0, NULL, CF_TEXT, 0);
        CHECK(hd0 != NULL, "DdeCreateDataHandle baseline");
        struct FlipCtx fc = { big, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, flip_page_thread, &fc, 0, NULL);
        WaitForSingleObject(fc.ready, 2000);
        g_seh_tid = GetCurrentThreadId();
        g_catch_av = 1;
        for (int i = 0; i < 300; i++) {
            if (setjmp(g_seh_jmp) == 0) {
                HANDLE h = pMkData(inst_data, big, 65536, 0, NULL, CF_TEXT, 0);
                if (h) pFreeData(h);
                if (hd0) pAddData(hd0, big, 4096, 0);
            }
        }
        g_catch_av = 0;
        g_seh_tid = 0;
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(fc.ready);
        if (hd0) CHECK(pFreeData(hd0) != 0, "DdeFreeDataHandle after race");
        VirtualFree(big, 0, MEM_RELEASE);
    }
    CHECK(pUninit(inst_data) != 0, "DdeUninitialize data inst");

    /* H13R-4a: Non-executable callback pointer must NOT crash */
    DWORD bad_srv = 0, cli = 0;
    BYTE *rw_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_page != NULL, "VirtualAlloc non-exec page");
    if (rw_page) {
        CHECK(pInit(&bad_srv, (pDdeCb_t)(void *)rw_page, 0, 0) == 0, "DdeInitializeW non-exec cb");
        CHECK(pInit(&cli, dde_cli_cb, 0x00000010u, 0) == 0, "DdeInitializeW cli");
        HANDLE hSvcBad = pMkHsz(bad_srv, L"H13R4BadSvc", 1200);
        HANDLE hTop = pMkHsz(cli, L"H13R4Top", 1200);
        HANDLE hSvcCli = pMkHsz(cli, L"H13R4BadSvc", 1200);
        pNameSvc(bad_srv, hSvcBad, NULL, 1 /* DNS_REGISTER */);
        HANDLE cbad = pConn(cli, hSvcCli, hTop, NULL);
        CHECK(cbad == NULL, "H13R-4: non-exec DDE callback rejected cleanly without crash");
        pFreeHsz(bad_srv, hSvcBad);
        pFreeHsz(cli, hTop);
        pFreeHsz(cli, hSvcCli);
        CHECK(pUninit(bad_srv) != 0, "DdeUninitialize bad_srv");
        CHECK(pUninit(cli) != 0, "DdeUninitialize cli");
        VirtualFree(rw_page, 0, MEM_RELEASE);
    }

    /* H13R-4b: SEH unwind inside XTYP_POKE and XTYP_ADVREQ */
    DWORD srv = 0;
    cli = 0;
    CHECK(pInit(&srv, dde_srv_cb, 0, 0) == 0, "DdeInitializeW srv");
    CHECK(pInit(&cli, dde_cli_cb, 0, 0) == 0, "DdeInitializeW cli2");
    HANDLE hSvc = pMkHsz(srv, L"H13R4Srv", 1200);
    HANDLE hSvcC = pMkHsz(cli, L"H13R4Srv", 1200);
    HANDLE hTop = pMkHsz(cli, L"H13R4Topic", 1200);
    HANDLE hItem = pMkHsz(cli, L"H13R4Item", 1200);
    HANDLE hTopS = pMkHsz(srv, L"H13R4Topic", 1200);
    HANDLE hItemS = pMkHsz(srv, L"H13R4Item", 1200);
    pNameSvc(srv, hSvc, NULL, 1 /* DNS_REGISTER */);
    HANDLE hConv = pConn(cli, hSvcC, hTop, NULL);
    CHECK(hConv != NULL, "DdeConnect valid server");
    if (hConv) {
        BYTE payload[8] = "hello!!";
        g_dde_throw_poke = 1;
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_want = 0xE0001304u;
        if (setjmp(g_seh_jmp) == 0) {
            pXact(payload, sizeof(payload), hConv, hItem, CF_TEXT, 0x4090u /* XTYP_POKE */, 1000, NULL);
        }
        g_seh_want = 0;
        g_seh_tid = 0;
        g_dde_throw_poke = 0;
        CHECK(g_seh_caught == 1, "H13R-4: XTYP_POKE SEH caught cleanly");

        /* Subsequent transaction must still work cleanly */
        g_dde_poke_ok_count = 0;
        HANDLE ok = pXact(payload, sizeof(payload), hConv, hItem, CF_TEXT, 0x4090u, 1000, NULL);
        CHECK(ok != NULL && g_dde_poke_ok_count == 1, "H13R-4: post-unwind XTYP_POKE succeeded");

        /* Advise + SEH inside XTYP_ADVREQ during DdePostAdvise */
        CHECK(pXact(NULL, 0, hConv, hItem, CF_TEXT, 0x1030u /* XTYP_ADVSTART */, 1000, NULL) != NULL, "XTYP_ADVSTART");
        g_dde_throw_advreq = 1;
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_want = 0xE0001305u;
        if (setjmp(g_seh_jmp) == 0) {
            pPostAdv(srv, hTopS, hItemS);
        }
        g_seh_want = 0;
        g_seh_tid = 0;
        g_dde_throw_advreq = 0;
        CHECK(g_seh_caught == 1, "H13R-4: XTYP_ADVREQ SEH caught cleanly");

        CHECK(pDisc(hConv) != 0, "DdeDisconnect");
    }
    pFreeHsz(srv, hSvc);
    pFreeHsz(srv, hTopS);
    pFreeHsz(srv, hItemS);
    pFreeHsz(cli, hSvcC);
    pFreeHsz(cli, hTop);
    pFreeHsz(cli, hItem);
    CHECK(pUninit(cli) != 0, "DdeUninitialize cli2");
    CHECK(pUninit(srv) != 0, "DdeUninitialize srv");

    /* Review #3 regression check: SEH in XTYP_REGISTER (DdeNameService) and XTYP_UNREGISTER (DdeUninitialize)
     * must not leak held_hszs or wedge DdeInstance as uninitializing=true. */
    DWORD srv3 = 0, peer3 = 0;
    CHECK(pInit(&srv3, dde_srv_cb, 0, 0) == 0, "DdeInitializeW srv3");
    CHECK(pInit(&peer3, dde_cli_cb, 0, 0) == 0, "DdeInitializeW peer3");
    HANDLE hSvc3 = pMkHsz(srv3, L"H13R4UnregSvc", 1200);
    g_dde_throw_reg = 1;
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_want = 0xE0001308u;
    if (setjmp(g_seh_jmp) == 0) {
        pNameSvc(srv3, hSvc3, NULL, 1 /* DNS_REGISTER */);
    }
    g_seh_want = 0;
    g_seh_tid = 0;
    g_dde_throw_reg = 0;
    CHECK(g_seh_caught == 1, "H13R-4: DdeNameService XTYP_REGISTER SEH caught");

    g_dde_throw_unreg = 1;
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_want = 0xE0001309u;
    if (setjmp(g_seh_jmp) == 0) {
        pUninit(srv3);
    }
    g_seh_want = 0;
    g_seh_tid = 0;
    g_dde_throw_unreg = 0;
    CHECK(g_seh_caught == 1, "H13R-4: DdeUninitialize XTYP_UNREGISTER SEH caught");
    /* Instance must be fully erased (not wedged as uninitializing=true) */
    CHECK(pUninit(srv3) == FALSE, "H13R-4: srv3 already torn down on unwind");
    CHECK(pGetErr(srv3) == 0x4006u /* DMLERR_INVALIDPARAMETER */, "H13R-4: srv3 absent from instances table");
    CHECK(pUninit(peer3) != 0, "DdeUninitialize peer3");
}

/* ================================================================== H13R-5 (cabinet FDI/FCI/Compression) */

typedef struct { int oper, type; BOOL error; } ERF_;
typedef struct {
    LONG cb;
    char *psz1, *psz2, *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder;
    int fdie;
} FDINOTIFICATION_;
typedef struct {
    LONG cb, cbFolderThresh;
    UINT cbReserveCFHeader, cbReserveCFFolder, cbReserveCFData;
    int iCab, iDisk, fFailOnIncompressible;
    USHORT setID;
    char szDisk[256], szCab[256], szCabPath[256];
} CCAB_;

typedef void *(__cdecl *fdi_alloc_t)(ULONG);
typedef void (__cdecl *fdi_free_t)(void *);
typedef INT_PTR (__cdecl *fdi_open_t)(char *, int, int);
typedef UINT (__cdecl *fdi_rw_t)(INT_PTR, void *, UINT);
typedef int (__cdecl *fdi_close_t)(INT_PTR);
typedef LONG (__cdecl *fdi_seek_t)(INT_PTR, LONG, int);
typedef INT_PTR (__cdecl *fdi_notify_t)(int, FDINOTIFICATION_ *);

typedef void *(__cdecl *pFDICreate_t)(fdi_alloc_t, fdi_free_t, fdi_open_t, fdi_rw_t, fdi_rw_t, fdi_close_t, fdi_seek_t, int, ERF_ *);
typedef BOOL (__cdecl *pFDICopy_t)(void *, char *, char *, int, fdi_notify_t, void *, void *);
typedef BOOL (__cdecl *pFDIDestroy_t)(void *);

typedef int (__cdecl *fci_file_placed_t)(CCAB_ *, char *, LONG, BOOL, void *);
typedef INT_PTR (__cdecl *fci_open_t)(char *, int, int, int *, void *);
typedef UINT (__cdecl *fci_rw_t)(INT_PTR, void *, UINT, int *, void *);
typedef int (__cdecl *fci_close_t)(INT_PTR, int *, void *);
typedef LONG (__cdecl *fci_seek_t)(INT_PTR, LONG, int, int *, void *);
typedef int (__cdecl *fci_del_t)(char *, int *, void *);
typedef BOOL (__cdecl *fci_temp_t)(char *, int, void *);
typedef BOOL (__cdecl *fci_next_t)(CCAB_ *, ULONG, void *);
typedef LONG (__cdecl *fci_status_t)(UINT, ULONG, ULONG, void *);
typedef INT_PTR (__cdecl *fci_goi_t)(char *, USHORT *, USHORT *, USHORT *, int *, void *);

typedef void *(__cdecl *pFCICreate_t)(ERF_ *, fci_file_placed_t, fdi_alloc_t, fdi_free_t,
                                      fci_open_t, fci_rw_t, fci_rw_t, fci_close_t, fci_seek_t,
                                      fci_del_t, fci_temp_t, CCAB_ *, void *);
typedef BOOL (__cdecl *pFCIAddFile_t)(void *, char *, char *, BOOL, fci_next_t, fci_status_t, fci_goi_t, USHORT);
typedef BOOL (__cdecl *pFCIFlushCabinet_t)(void *, BOOL, fci_next_t, fci_status_t);
typedef BOOL (__cdecl *pFCIDestroy_t)(void *);

typedef PVOID (__cdecl *pCompAlloc_t)(PVOID, SIZE_T);
typedef VOID (__cdecl *pCompFree_t)(PVOID, PVOID);
typedef struct { pCompAlloc_t Allocate; pCompFree_t Free; PVOID UserContext; } COMP_ALLOC_;
typedef BOOL (WINAPI *pCreateCompressor_t)(DWORD, COMP_ALLOC_ *, HANDLE *);
typedef BOOL (WINAPI *pCompress_t)(HANDLE, LPCVOID, SIZE_T, PVOID, SIZE_T, PSIZE_T);
typedef BOOL (WINAPI *pCloseCompressor_t)(HANDLE);

/* Minimal in-memory CAB storage for FCI -> FDI tests */
static BYTE g_cab_buf[8192];
static size_t g_cab_len = 0;
static LONG g_cab_pos = 0;
static volatile LONG g_fdi_live_allocs = 0;
static volatile LONG g_fdi_open_handles = 0;
static volatile LONG g_fci_live_allocs = 0;
static volatile LONG g_fci_src_open = 0;
static int g_fci_throw_temp = 0;
static int g_fci_throw_read = 0;
static void *g_fdi_handle_for_reentrant = NULL;
static pFDIDestroy_t g_pFDIDestroy = NULL;

static void *__cdecl test_fdi_alloc(ULONG cb) { InterlockedIncrement(&g_fdi_live_allocs); return malloc(cb); }
static void __cdecl test_fdi_free(void *p) { if (p) { InterlockedDecrement(&g_fdi_live_allocs); free(p); } }
static INT_PTR __cdecl test_fdi_open(char *name, int oflag, int pmode)
{
    (void)name; (void)oflag; (void)pmode;
    g_cab_pos = 0;
    InterlockedIncrement(&g_fdi_open_handles);
    return 100;
}
static UINT __cdecl test_fdi_read(INT_PTR hf, void *pv, UINT cb)
{
    (void)hf;
    if ((size_t)g_cab_pos >= g_cab_len) return 0;
    size_t rem = g_cab_len - (size_t)g_cab_pos;
    if (cb > rem) cb = (UINT)rem;
    memcpy(pv, g_cab_buf + g_cab_pos, cb);
    g_cab_pos += (LONG)cb;
    return cb;
}
static UINT __cdecl test_fdi_write(INT_PTR hf, void *pv, UINT cb) { (void)hf; (void)pv; return cb; }
static int __cdecl test_fdi_close(INT_PTR hf) { (void)hf; InterlockedDecrement(&g_fdi_open_handles); return 0; }
static LONG __cdecl test_fdi_seek(INT_PTR hf, LONG dist, int whence)
{
    (void)hf;
    if (whence == 0) g_cab_pos = dist;
    else if (whence == 1) g_cab_pos += dist;
    else if (whence == 2) g_cab_pos = (LONG)g_cab_len + dist;
    return g_cab_pos;
}
static INT_PTR __cdecl test_fdi_notify_throw(int fdint, FDINOTIFICATION_ *pfdin)
{
    (void)pfdin;
    if (fdint == 2 /* fdintCOPY_FILE */) {
        /* Destroy FDI reentrantly inside FDICopy, then unwind via SEH!
         * Without UnwindUndo on FdiUse + open handles, f->in_copy stays 1 (leaking hfdi) and hf leaks! */
        if (g_pFDIDestroy && g_fdi_handle_for_reentrant) {
            g_pFDIDestroy(g_fdi_handle_for_reentrant);
            g_fdi_handle_for_reentrant = NULL;
        }
        RaiseException(0xE0001351u, 0, 0, NULL);
    }
    return 0;
}

/* FCI callbacks */
static const char g_src_data[] = "hello cabinet world for H13R-5!";
static size_t g_src_pos = 0;

static void *__cdecl test_fci_alloc(ULONG cb) { InterlockedIncrement(&g_fci_live_allocs); return malloc(cb); }
static void __cdecl test_fci_free(void *p) { if (p) { InterlockedDecrement(&g_fci_live_allocs); free(p); } }
static int __cdecl test_fci_fp(CCAB_ *pccab, char *fn, LONG cb, BOOL cont, void *pv) { (void)pccab; (void)fn; (void)cb; (void)cont; (void)pv; return 0; }
static INT_PTR __cdecl test_fci_open(char *fn, int of, int pm, int *err, void *pv)
{
    (void)of; (void)pm; (void)err; (void)pv;
    if (strcmp(fn, "tmp.cab") == 0) return 200;
    g_cab_len = 0;
    return 201;
}
static UINT __cdecl test_fci_read(INT_PTR hf, void *pv, UINT cb, int *err, void *ctx)
{
    (void)err; (void)ctx;
    if (hf == 300) {
        if (g_fci_throw_read) RaiseException(0xE0001352u, 0, 0, NULL);
        size_t slen = sizeof(g_src_data) - 1;
        if (g_src_pos >= slen) return 0;
        size_t rem = slen - g_src_pos;
        if (cb > rem) cb = (UINT)rem;
        memcpy(pv, g_src_data + g_src_pos, cb);
        g_src_pos += cb;
        return cb;
    }
    return 0;
}
static UINT __cdecl test_fci_write(INT_PTR hf, void *pv, UINT cb, int *err, void *ctx)
{
    (void)err; (void)ctx;
    if (hf == 201 && g_cab_len + cb <= sizeof(g_cab_buf)) {
        memcpy(g_cab_buf + g_cab_len, pv, cb);
        g_cab_len += cb;
    }
    return cb;
}
static int __cdecl test_fci_close(INT_PTR hf, int *err, void *ctx)
{
    (void)err; (void)ctx;
    if (hf == 300) InterlockedDecrement(&g_fci_src_open);
    return 0;
}
static LONG __cdecl test_fci_seek(INT_PTR hf, LONG dist, int st, int *err, void *ctx) { (void)hf; (void)dist; (void)st; (void)err; (void)ctx; return 0; }
static int __cdecl test_fci_del(char *fn, int *err, void *ctx) { (void)fn; (void)err; (void)ctx; return 0; }
static BOOL __cdecl test_fci_temp(char *buf, int cb, void *ctx)
{
    (void)ctx;
    if (g_fci_throw_temp) RaiseException(0xE0001353u, 0, 0, NULL);
    if (cb < 8) return FALSE;
    strcpy(buf, "tmp.cab");
    return TRUE;
}
static BOOL __cdecl test_fci_next(CCAB_ *pccab, ULONG cb, void *ctx) { (void)pccab; (void)cb; (void)ctx; return TRUE; }
static LONG __cdecl test_fci_status(UINT st, ULONG cb1, ULONG cb2, void *ctx) { (void)st; (void)cb1; (void)cb2; (void)ctx; return 0; }
static INT_PTR __cdecl test_fci_goi(char *fn, USHORT *d, USHORT *t, USHORT *a, int *err, void *ctx)
{
    (void)fn; (void)err; (void)ctx;
    *d = 0; *t = 0; *a = 0;
    g_src_pos = 0;
    InterlockedIncrement(&g_fci_src_open);
    return 300;
}

/* Compression API custom allocator */
static volatile LONG g_comp_live = 0;
static volatile LONG g_comp_alloc_calls = 0;
static int g_comp_throw_on_2nd = 0;

static PVOID __cdecl test_comp_alloc(PVOID ctx, SIZE_T sz)
{
    (void)ctx;
    LONG n = InterlockedIncrement(&g_comp_alloc_calls);
    if (g_comp_throw_on_2nd && n == 2) RaiseException(0xE0001354u, 0, 0, NULL);
    InterlockedIncrement(&g_comp_live);
    return malloc(sz);
}
static VOID __cdecl test_comp_free(PVOID ctx, PVOID ptr)
{
    (void)ctx;
    if (ptr) {
        InterlockedDecrement(&g_comp_live);
        free(ptr);
    }
}

static void test_cabinet(void)
{
    HMODULE hCab = LoadLibraryA("cabinet.dll");
    CHECK(hCab != NULL, "LoadLibrary(cabinet.dll)");
    if (!hCab) return;

    pFDICreate_t pFDICreate = (pFDICreate_t)GetProcAddress(hCab, "FDICreate");
    pFDICopy_t pFDICopy = (pFDICopy_t)GetProcAddress(hCab, "FDICopy");
    pFDIDestroy_t pFDIDestroy = (pFDIDestroy_t)GetProcAddress(hCab, "FDIDestroy");
    pFCICreate_t pFCICreate = (pFCICreate_t)GetProcAddress(hCab, "FCICreate");
    pFCIAddFile_t pFCIAddFile = (pFCIAddFile_t)GetProcAddress(hCab, "FCIAddFile");
    pFCIFlushCabinet_t pFCIFlush = (pFCIFlushCabinet_t)GetProcAddress(hCab, "FCIFlushCabinet");
    pFCIDestroy_t pFCIDestroy = (pFCIDestroy_t)GetProcAddress(hCab, "FCIDestroy");
    pCreateCompressor_t pCreateComp = (pCreateCompressor_t)GetProcAddress(hCab, "CreateCompressor");
    pCompress_t pComp = (pCompress_t)GetProcAddress(hCab, "Compress");
    pCloseCompressor_t pCloseComp = (pCloseCompressor_t)GetProcAddress(hCab, "CloseCompressor");
    g_pFDIDestroy = pFDIDestroy;

    /* 1. Non-executable callbacks must fail cleanly without crashing */
    BYTE *rw_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_page != NULL, "VirtualAlloc non-exec for cabinet");
    if (rw_page) {
        ERF_ erf = { 0, 0, 0 };
        CHECK(pFDICreate((fdi_alloc_t)(void *)rw_page, test_fdi_free, test_fdi_open, test_fdi_read,
                         test_fdi_write, test_fdi_close, test_fdi_seek, -1, &erf) == NULL,
              "H13R-5: FDICreate rejects non-exec alloc");

        CCAB_ ccab;
        memset(&ccab, 0, sizeof(ccab));
        ccab.cb = 1024 * 1024;
        strcpy(ccab.szCab, "out.cab");
        CHECK(pFCICreate(&erf, test_fci_fp, (fdi_alloc_t)(void *)rw_page, test_fci_free,
                         test_fci_open, test_fci_read, test_fci_write, test_fci_close, test_fci_seek,
                         test_fci_del, test_fci_temp, &ccab, NULL) == NULL,
              "H13R-5: FCICreate rejects non-exec alloc");

        COMP_ALLOC_ bad_ca = { (pCompAlloc_t)(void *)rw_page, test_comp_free, NULL };
        HANDLE hc = NULL;
        CHECK(!pCreateComp(2 /* MSZIP */, &bad_ca, &hc), "H13R-5: CreateCompressor rejects non-exec Allocate");
        VirtualFree(rw_page, 0, MEM_RELEASE);
    }

    /* 2. Build a real in-memory CAB with FCI, then test FCI & FDI SEH unwinds */
    ERF_ erf = { 0, 0, 0 };
    CCAB_ ccab;
    memset(&ccab, 0, sizeof(ccab));
    ccab.cb = 1024 * 1024;
    strcpy(ccab.szCab, "test.cab");

    /* 2a. FCICreate SEH unwind inside pfnfcigtf must free fh */
    g_fci_live_allocs = 0;
    g_fci_throw_temp = 1;
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_seh_want = 0xE0001353u;
    if (setjmp(g_seh_jmp) == 0) {
        pFCICreate(&erf, test_fci_fp, test_fci_alloc, test_fci_free,
                   test_fci_open, test_fci_read, test_fci_write, test_fci_close, test_fci_seek,
                   test_fci_del, test_fci_temp, &ccab, NULL);
    }
    g_seh_want = 0;
    g_seh_tid = 0;
    g_fci_throw_temp = 0;
    CHECK(g_seh_caught == 1, "H13R-5: FCICreate temp callback SEH caught");
    CHECK(g_fci_live_allocs == 0, "H13R-5: FCICreate unwind freed FCIHandle (live=%ld)", (long)g_fci_live_allocs);

    /* 2b. FCIAddFile SEH unwind inside pfnread must close hf_src */
    void *hfci = pFCICreate(&erf, test_fci_fp, test_fci_alloc, test_fci_free,
                            test_fci_open, test_fci_read, test_fci_write, test_fci_close, test_fci_seek,
                            test_fci_del, test_fci_temp, &ccab, NULL);
    CHECK(hfci != NULL, "FCICreate valid");
    if (hfci) {
        g_fci_src_open = 0;
        g_fci_throw_read = 1;
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_want = 0xE0001352u;
        if (setjmp(g_seh_jmp) == 0) {
            pFCIAddFile(hfci, (char *)"src.txt", (char *)"src.txt", FALSE, test_fci_next, test_fci_status, test_fci_goi, 0);
        }
        g_seh_want = 0;
        g_seh_tid = 0;
        g_fci_throw_read = 0;
        CHECK(g_seh_caught == 1, "H13R-5: FCIAddFile read SEH caught");
        CHECK(g_fci_src_open == 0, "H13R-5: FCIAddFile unwind closed hf_src (open=%ld)", (long)g_fci_src_open);

        /* Now actually add a file & flush cabinet so g_cab_buf holds a valid CAB */
        CHECK(pFCIAddFile(hfci, (char *)"src.txt", (char *)"src.txt", FALSE, test_fci_next, test_fci_status, test_fci_goi, 0),
              "FCIAddFile normal");
        CHECK(pFCIFlush(hfci, FALSE, test_fci_next, test_fci_status), "FCIFlushCabinet");
        CHECK(pFCIDestroy(hfci), "FCIDestroy");
        CHECK(g_fci_live_allocs == 0, "FCIDestroy freed FCIHandle (live=%ld)", (long)g_fci_live_allocs);
    }

    /* 2c. FDICopy SEH unwind after reentrant FDIDestroy must close hf AND free hfdi */
    CHECK(g_cab_len > 36, "FCI produced valid CAB (%u bytes)", (unsigned)g_cab_len);
    g_fdi_live_allocs = 0;
    g_fdi_open_handles = 0;
    void *hfdi = pFDICreate(test_fdi_alloc, test_fdi_free, test_fdi_open, test_fdi_read,
                            test_fdi_write, test_fdi_close, test_fdi_seek, -1, &erf);
    CHECK(hfdi != NULL && g_fdi_live_allocs == 1, "FDICreate valid");
    if (hfdi) {
        g_fdi_handle_for_reentrant = hfdi;
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_want = 0xE0001351u;
        if (setjmp(g_seh_jmp) == 0) {
            pFDICopy(hfdi, (char *)"test.cab", (char *)"", 0, test_fdi_notify_throw, NULL, NULL);
        }
        g_seh_want = 0;
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "H13R-5: FDICopy notify SEH caught");
        CHECK(g_fdi_open_handles == 0, "H13R-5: FDICopy unwind closed cab handle (open=%ld)", (long)g_fdi_open_handles);
        CHECK(g_fdi_live_allocs == 0, "H13R-5: FDICopy unwind decremented in_copy & freed destroyed hfdi (live=%ld)", (long)g_fdi_live_allocs);
    }

    /* 3. Compression API SEH unwind inside custom Allocate must not leak shared_ptr<CompObj> */
    if (pCreateComp && pComp && pCloseComp) {
        g_comp_live = 0;
        g_comp_alloc_calls = 0;
        g_comp_throw_on_2nd = 1;
        COMP_ALLOC_ ca = { test_comp_alloc, test_comp_free, NULL };
        HANDLE hc = NULL;
        CHECK(pCreateComp(2 /* MSZIP */, &ca, &hc) && hc != NULL, "CreateCompressor with custom alloc");
        CHECK(g_comp_live == 1, "CreateCompressor allocated scratch");
        if (hc) {
            BYTE in[32] = "compress me with custom alloc";
            BYTE out[256];
            SIZE_T out_sz = 0;
            g_seh_caught = 0;
            g_seh_tid = GetCurrentThreadId();
            g_seh_want = 0xE0001354u;
            if (setjmp(g_seh_jmp) == 0) {
                pComp(hc, in, sizeof(in), out, sizeof(out), &out_sz);
            }
            g_seh_want = 0;
            g_seh_tid = 0;
            g_comp_throw_on_2nd = 0;
            CHECK(g_seh_caught == 1, "H13R-5: Compress custom Allocate SEH caught");
            CHECK(pCloseComp(hc), "CloseCompressor after SEH unwind");
            CHECK(g_comp_live == 0, "H13R-5: CloseCompressor freed CompObj scratch (no shared_ptr leak; live=%ld)", (long)g_comp_live);
        }
    }
}

/* ================================================================== H13R-6 (mpr) */

typedef DWORD (WINAPI *pWNetOpenEnumW_t)(DWORD, DWORD, DWORD, void *, HANDLE *);
typedef DWORD (WINAPI *pWNetEnumResourceW_t)(HANDLE, LPDWORD, LPVOID, LPDWORD);
typedef DWORD (WINAPI *pWNetEnumResourceA_t)(HANDLE, LPDWORD, LPVOID, LPDWORD);
typedef DWORD (WINAPI *pWNetCloseEnum_t)(HANDLE);

static void test_mpr(void)
{
    HMODULE hMpr = LoadLibraryA("mpr.dll");
    CHECK(hMpr != NULL, "LoadLibrary(mpr.dll)");
    if (!hMpr) return;

    pWNetOpenEnumW_t pOpen = (pWNetOpenEnumW_t)GetProcAddress(hMpr, "WNetOpenEnumW");
    pWNetEnumResourceW_t pEnumW = (pWNetEnumResourceW_t)GetProcAddress(hMpr, "WNetEnumResourceW");
    pWNetEnumResourceA_t pEnumA = (pWNetEnumResourceA_t)GetProcAddress(hMpr, "WNetEnumResourceA");
    pWNetCloseEnum_t pClose = (pWNetCloseEnum_t)GetProcAddress(hMpr, "WNetCloseEnum");
    if (!pOpen || !pEnumW || !pEnumA || !pClose) {
        CHECK(0, "mpr exports missing");
        return;
    }

    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc for MPR race");
    if (page) {
        struct FlipCtx fc = { page, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, flip_page_thread, &fc, 0, NULL);
        WaitForSingleObject(fc.ready, 2000);
        g_seh_tid = GetCurrentThreadId();
        g_catch_av = 1;
        for (int i = 0; i < 300; i++) {
            HANDLE he = NULL;
            if (pOpen(2 /* RESOURCE_GLOBALNET */, 0 /* RESOURCETYPE_ANY */, 0, NULL, &he) == 0 && he) {
                DWORD cnt = 0xFFFFFFFFu;
                DWORD sz = 2048;
                DWORD rc = 0xFFFFFFFFu;
                if (setjmp(g_seh_jmp) == 0) {
                    if (i & 1) rc = pEnumW(he, &cnt, page, &sz);
                    else rc = pEnumA(he, &cnt, page, &sz);
                }
                /* Review #2 regression check: failed WNetEnumResource must not skip entries (cursor rollback) */
                if (rc != 0) {
                    BYTE good[2048];
                    DWORD gcnt = 0xFFFFFFFFu, gsz = sizeof(good);
                    DWORD grc = (i & 1) ? pEnumW(he, &gcnt, good, &gsz) : pEnumA(he, &gcnt, good, &gsz);
                    CHECK(grc == 0 && gcnt >= 1, "H13R-6 rollback: after failed enum (rc=%lu), retry got grc=%lu gcnt=%lu",
                          (unsigned long)rc, (unsigned long)grc, (unsigned long)gcnt);
                }
                CHECK(pClose(he) == 0, "WNetCloseEnum after race");
            }
        }
        g_catch_av = 0;
        g_seh_tid = 0;
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(fc.ready);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* Baseline post-race enum still works */
    HANDLE he = NULL;
    CHECK(pOpen(2, 0, 0, NULL, &he) == 0 && he != NULL, "WNetOpenEnumW post-race");
    if (he) {
        BYTE buf[2048];
        DWORD cnt = 0xFFFFFFFFu, sz = sizeof(buf);
        DWORD rc = pEnumW(he, &cnt, buf, &sz);
        CHECK(rc == 0 && cnt >= 1, "WNetEnumResourceW post-race rc=%lu cnt=%lu", (unsigned long)rc, (unsigned long)cnt);
        CHECK(pClose(he) == 0, "WNetCloseEnum post-race");
    }
}

/* ================================================================== H13R-13 (winspool_ext) */

typedef BOOL (WINAPI *pOpenPrinterW_t)(LPWSTR, LPHANDLE, void *);
typedef BOOL (WINAPI *pClosePrinter_t)(HANDLE);
typedef BOOL (WINAPI *pXcvDataW_t)(HANDLE, LPCWSTR, PBYTE, DWORD, PBYTE, DWORD, PDWORD, PDWORD);
typedef BOOL (WINAPI *pEnumPortsW_t)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);

static void test_winspool_ext(void)
{
    HMODULE hSp = LoadLibraryA("winspool.drv");
    CHECK(hSp != NULL, "LoadLibrary(winspool.drv)");
    if (!hSp) return;

    pOpenPrinterW_t pOpen = (pOpenPrinterW_t)GetProcAddress(hSp, "OpenPrinterW");
    pClosePrinter_t pClose = (pClosePrinter_t)GetProcAddress(hSp, "ClosePrinter");
    pXcvDataW_t pXcv = (pXcvDataW_t)GetProcAddress(hSp, "XcvDataW");
    pEnumPortsW_t pEnumPorts = (pEnumPortsW_t)GetProcAddress(hSp, "EnumPortsW");
    if (!pOpen || !pClose || !pXcv || !pEnumPorts) {
        CHECK(0, "winspool exports missing");
        return;
    }

    HANDLE hXcv = NULL;
    WCHAR mon[] = L",XcvMonitor Local Port";
    CHECK(pOpen(mon, &hXcv, NULL) && hXcv != NULL, "OpenPrinterW(XcvMonitor Local Port)");
    if (!hXcv) return;

    DWORD *page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc for winspool race");
    if (page) {
        WCHAR pname[] = L"H13R13PORT:";
        DWORD needed = 0;
        DWORD st = 0;
        CHECK(pXcv(hXcv, L"AddPort", (PBYTE)pname, (DWORD)sizeof(pname), NULL, 0, &needed, &st) && st == 0,
              "XcvDataW AddPort baseline");

        struct FlipCtx fc = { page, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, flip_page_thread, &fc, 0, NULL);
        WaitForSingleObject(fc.ready, 2000);
        g_seh_tid = GetCurrentThreadId();
        g_catch_av = 1;
        for (int i = 0; i < 400; i++) {
            if (setjmp(g_seh_jmp) == 0) {
                /* AddPort on existing port hits ERR_ALREADY_EXISTS_; DeletePort on missing hits ERR_FILE_NOT_FOUND_ */
                pXcv(hXcv, L"AddPort", (PBYTE)pname, (DWORD)sizeof(pname), NULL, 0, &needed, page);
                pXcv(hXcv, L"DeletePort", (PBYTE)L"H13R13NOPE:", 24, NULL, 0, &needed, page);
            }
        }
        g_catch_av = 0;
        g_seh_tid = 0;
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
        CloseHandle(fc.ready);
        VirtualFree(page, 0, MEM_RELEASE);

        /* Clean up test port & verify spooler_state::mu is not deadlocked */
        CHECK(pXcv(hXcv, L"DeletePort", (PBYTE)pname, (DWORD)sizeof(pname), NULL, 0, &needed, &st) && st == 0,
              "XcvDataW DeletePort post-race");
        DWORD cbNeeded = 0, cReturned = 0;
        pEnumPorts(NULL, 1, NULL, 0, &cbNeeded, &cReturned);
        CHECK(cbNeeded > 0, "EnumPortsW post-race cbNeeded=%lu", (unsigned long)cbNeeded);
    }
    CHECK(pClose(hXcv), "ClosePrinter(hXcv)");
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    test_mapi32();
    test_winscard();
    test_dde();
    test_cabinet();
    test_mpr();
    test_winspool_ext();
    RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("TEST_H13_W10C1_MAPI_CAB_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H13_W10C1_MAPI_CAB_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
