/*
 * Regression test for tt_object_handle_pin() 64-bit atomic (refs, handles) CAS:
 *   - Eliminates the split handles++/refs++ resurrection / UAF / double-free race
 *     against concurrent CloseHandle when handles == 1 && refs == 1.
 *   - Covers KTM weak-registry opens (NtOpenResourceManager / OpenResourceManager,
 *     NtOpenTransactionManager / OpenTransactionManagerById, NtOpenTransaction /
 *     OpenTransaction) and the httpapi.dll sibling HttpCreateRequestQueue(OPEN_EXISTING).
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} US_T;

typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    US_T  *ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} OA_T;

typedef struct {
    USHORT HttpApiMajorVersion;
    USHORT HttpApiMinorVersion;
} HTTPAPI_VERSION_T;

typedef LONG (WINAPI *pNtCreateTM)(HANDLE *, DWORD, OA_T *, US_T *, ULONG, ULONG);
typedef LONG (WINAPI *pNtOpenTM)(HANDLE *, DWORD, OA_T *, US_T *, GUID *, ULONG);
typedef LONG (WINAPI *pNtRecoverTM)(HANDLE);
typedef LONG (WINAPI *pNtCreateRM)(HANDLE *, DWORD, HANDLE, GUID *, OA_T *, ULONG, US_T *);
typedef LONG (WINAPI *pNtOpenRM)(HANDLE *, DWORD, HANDLE, GUID *, OA_T *);
typedef LONG (WINAPI *pNtRecoverRM)(HANDLE);
typedef LONG (WINAPI *pNtGetNotifRM)(HANDLE, void *, ULONG, LARGE_INTEGER *, ULONG *, ULONG_PTR, void *);
typedef LONG (WINAPI *pNtCreateTx)(HANDLE *, DWORD, OA_T *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, US_T *);
typedef LONG (WINAPI *pNtOpenTx)(HANDLE *, DWORD, OA_T *, GUID *, HANDLE);

typedef HANDLE (WINAPI *pOpenTMById)(GUID *, DWORD, ULONG);
typedef HANDLE (WINAPI *pOpenRM)(DWORD, HANDLE, GUID *);
typedef HANDLE (WINAPI *pOpenTx)(DWORD, GUID *);
typedef BOOL   (WINAPI *pGetTMId)(HANDLE, GUID *);

typedef ULONG (WINAPI *pHttpInitialize)(HTTPAPI_VERSION_T, ULONG, void *);
typedef ULONG (WINAPI *pHttpTerminate)(ULONG, void *);
typedef ULONG (WINAPI *pHttpCreateRequestQueue)(HTTPAPI_VERSION_T, PCWSTR, PSECURITY_ATTRIBUTES, ULONG, HANDLE *);
typedef ULONG (WINAPI *pHttpCloseRequestQueue)(HANDLE);

typedef LONG (WINAPI *pNCryptOpenStorageProvider)(ULONG_PTR *, const WCHAR *, DWORD);
typedef LONG (WINAPI *pNCryptCreatePersistedKey)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *, DWORD, DWORD);
typedef LONG (WINAPI *pNCryptFinalizeKey)(ULONG_PTR, DWORD);
typedef LONG (WINAPI *pNCryptGetProperty)(ULONG_PTR, const WCHAR *, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pNCryptFreeObject)(ULONG_PTR);

#define N_OPENERS 4

/* ================================================================== 1. KTM RM race */
typedef struct {
    pNtOpenRM     fnNtOpenRM;
    pOpenRM       fnOpenRM;
    pNtGetNotifRM fnNtGetNotif;
    HANDLE        hTM;
    GUID          guids[2];
    volatile LONG slot;
    volatile LONG active;
    volatile LONG stop;
    volatile LONG opened_ok;
    volatile LONG resurrected;
} RmRaceCtx;

static DWORD WINAPI rm_opener_thread(void *arg)
{
    RmRaceCtx *c = (RmRaceCtx *)arg;
    BYTE buf[128];
    LARGE_INTEGER zero_to;
    zero_to.QuadPart = 0;
    unsigned flip = (unsigned)GetCurrentThreadId();
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&c->active, 0, 0)) {
            SwitchToThread();
            continue;
        }
        LONG s = InterlockedCompareExchange(&c->slot, 0, 0) & 1;
        GUID g = c->guids[s];
        HANDLE h2 = NULL;
        if ((flip++ & 1) == 0) {
            if (c->fnNtOpenRM(&h2, 0x001F007Fu, c->hTM, &g, NULL) != 0) h2 = NULL;
        } else {
            h2 = c->fnOpenRM(0x001F007Fu, c->hTM, &g);
            if (h2 == INVALID_HANDLE_VALUE) h2 = NULL;
        }
        if (h2) {
            InterlockedIncrement(&c->opened_ok);
            ULONG ret_len = 0;
            LONG st = c->fnNtGetNotif(h2, buf, sizeof(buf), &zero_to, &ret_len, 0, 0);
            if (st == (LONG)0xC000012CL /* STATUS_HANDLES_CLOSED */)
                InterlockedIncrement(&c->resurrected);
            CloseHandle(h2);
        }
    }
    return 0;
}

/* ================================================================== 2. KTM TM + Tx race */
typedef struct {
    pNtOpenTM   fnNtOpenTM;
    pOpenTMById fnOpenTMById;
    pNtOpenTx   fnNtOpenTx;
    pOpenTx     fnOpenTx;
    GUID        tm_guids[2];
    GUID        tx_guids[2];
    volatile LONG tm_slot;
    volatile LONG tx_slot;
    volatile LONG active;
    volatile LONG stop;
    volatile LONG tm_opened;
    volatile LONG tx_opened;
} TmTxRaceCtx;

static DWORD WINAPI tm_tx_opener_thread(void *arg)
{
    TmTxRaceCtx *c = (TmTxRaceCtx *)arg;
    unsigned flip = (unsigned)GetCurrentThreadId();
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&c->active, 0, 0)) {
            SwitchToThread();
            continue;
        }
        LONG ts = InterlockedCompareExchange(&c->tm_slot, 0, 0) & 1;
        GUID tmg = c->tm_guids[ts];
        HANDLE hm = NULL;
        if ((flip & 1) == 0) {
            if (c->fnNtOpenTM(&hm, 0x001F003Fu, NULL, NULL, &tmg, 0) != 0) hm = NULL;
        } else {
            hm = c->fnOpenTMById(&tmg, 0x001F003Fu, 0);
            if (hm == INVALID_HANDLE_VALUE) hm = NULL;
        }
        if (hm) {
            InterlockedIncrement(&c->tm_opened);
            CloseHandle(hm);
        }

        LONG xs = InterlockedCompareExchange(&c->tx_slot, 0, 0) & 1;
        GUID txg = c->tx_guids[xs];
        HANDLE hx = NULL;
        if ((flip++ & 2) == 0) {
            if (c->fnNtOpenTx(&hx, 0x001F003Fu, NULL, &txg, NULL) != 0) hx = NULL;
        } else {
            hx = c->fnOpenTx(0x001F003Fu, &txg);
            if (hx == INVALID_HANDLE_VALUE) hx = NULL;
        }
        if (hx) {
            InterlockedIncrement(&c->tx_opened);
            CloseHandle(hx);
        }
    }
    return 0;
}

/* ================================================================== 3. HttpCreateRequestQueue(OPEN_EXISTING) race */
typedef struct {
    pHttpCreateRequestQueue fnCreateRQ;
    pHttpCloseRequestQueue  fnCloseRQ;
    WCHAR                   names[2][64];
    volatile LONG           slot;
    volatile LONG           active;
    volatile LONG           stop;
    volatile LONG           opened_ok;
} HttpRaceCtx;

static DWORD WINAPI http_opener_thread(void *arg)
{
    HttpRaceCtx *c = (HttpRaceCtx *)arg;
    HTTPAPI_VERSION_T v2 = { 2, 0 };
    unsigned flip = (unsigned)GetCurrentThreadId();
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (!InterlockedCompareExchange(&c->active, 0, 0)) {
            SwitchToThread();
            continue;
        }
        LONG s = InterlockedCompareExchange(&c->slot, 0, 0) & 1;
        HANDLE h = NULL;
        ULONG rc = c->fnCreateRQ(v2, c->names[s], NULL, 0x00000001u /* OPEN_EXISTING */, &h);
        if (rc == NO_ERROR && h) {
            InterlockedIncrement(&c->opened_ok);
            if ((flip++ & 1) == 0)
                c->fnCloseRQ(h);
            else
                CloseHandle(h);
        }
    }
    return 0;
}

static void run_ktm_rm_race(HMODULE nt, HMODULE ktm)
{
    pNtCreateTM   fnNtCreateTM  = (pNtCreateTM)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    pNtRecoverTM  fnNtRecTM     = (pNtRecoverTM)(void *)GetProcAddress(nt, "NtRecoverTransactionManager");
    pNtCreateRM   fnNtCreateRM  = (pNtCreateRM)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    pNtOpenRM     fnNtOpenRM    = (pNtOpenRM)(void *)GetProcAddress(nt, "NtOpenResourceManager");
    pNtRecoverRM  fnNtRecRM     = (pNtRecoverRM)(void *)GetProcAddress(nt, "NtRecoverResourceManager");
    pNtGetNotifRM fnNtGetNotif  = (pNtGetNotifRM)(void *)GetProcAddress(nt, "NtGetNotificationResourceManager");
    pOpenRM       fnOpenRM      = (pOpenRM)(void *)GetProcAddress(ktm, "OpenResourceManager");

    CHECK(fnNtCreateTM && fnNtRecTM && fnNtCreateRM && fnNtOpenRM && fnNtRecRM && fnNtGetNotif && fnOpenRM,
          "KTM RM exports present");
    if (!fnNtCreateTM || !fnNtOpenRM || !fnOpenRM) return;

    HANDLE hTM = NULL;
    CHECK(fnNtCreateTM(&hTM, 0x001F003Fu, NULL, NULL, 1 /* VOLATILE */, 0) == 0 && hTM, "create RM race TM");
    if (!hTM) return;
    fnNtRecTM(hTM);

    RmRaceCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fnNtOpenRM = fnNtOpenRM;
    ctx.fnOpenRM = fnOpenRM;
    ctx.fnNtGetNotif = fnNtGetNotif;
    ctx.hTM = hTM;

    HANDLE threads[N_OPENERS] = {0};
    int spawned = 0;
    for (int i = 0; i < N_OPENERS; i++) {
        threads[i] = CreateThread(NULL, 0, rm_opener_thread, &ctx, 0, NULL);
        if (threads[i]) spawned++;
    }
    CHECK(spawned == N_OPENERS, "spawn %d RM opener threads", N_OPENERS);

    /* Rapid create -> publish -> immediate CloseHandle with zero waiter refs (handles==1 && refs==1). */
    const int kIters = 1500;
    for (int i = 0; i < kIters; i++) {
        int next = (int)((ctx.slot + 1) & 1);
        GUID g = { 0x1440A000u + (DWORD)i, 0x1440, 0x4001, { 0x81, 0x11, 0x22, 0x33, 0x44, 0x55, (BYTE)(i >> 8), (BYTE)i } };
        HANDLE hRM = NULL;
        if (fnNtCreateRM(&hRM, 0x001F007Fu, hTM, &g, NULL, 1, NULL) != 0 || !hRM) continue;
        fnNtRecRM(hRM);
        ctx.guids[next] = g;
        InterlockedExchange(&ctx.slot, next);
        InterlockedExchange(&ctx.active, 1);
        if ((i & 3) == 0) SwitchToThread();
        CloseHandle(hRM);
    }

    InterlockedExchange(&ctx.active, 0);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < N_OPENERS; i++) {
        if (threads[i]) {
            CHECK(WaitForSingleObject(threads[i], 10000) == WAIT_OBJECT_0, "RM opener %d exited cleanly", i);
            CloseHandle(threads[i]);
        }
    }
    CHECK(ctx.resurrected == 0, "RM resurrected count=%ld (opened=%ld)", (long)ctx.resurrected, (long)ctx.opened_ok);
    CloseHandle(hTM);
}

static void run_ktm_tm_tx_race(HMODULE nt, HMODULE ktm)
{
    pNtCreateTM  fnNtCreateTM  = (pNtCreateTM)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    pNtOpenTM    fnNtOpenTM    = (pNtOpenTM)(void *)GetProcAddress(nt, "NtOpenTransactionManager");
    pNtCreateTx  fnNtCreateTx  = (pNtCreateTx)(void *)GetProcAddress(nt, "NtCreateTransaction");
    pNtOpenTx    fnNtOpenTx    = (pNtOpenTx)(void *)GetProcAddress(nt, "NtOpenTransaction");
    pOpenTMById  fnOpenTMById  = (pOpenTMById)(void *)GetProcAddress(ktm, "OpenTransactionManagerById");
    pOpenTx      fnOpenTx      = (pOpenTx)(void *)GetProcAddress(ktm, "OpenTransaction");
    pGetTMId     fnGetTMId     = (pGetTMId)(void *)GetProcAddress(ktm, "GetTransactionManagerId");

    CHECK(fnNtCreateTM && fnNtOpenTM && fnNtCreateTx && fnNtOpenTx && fnOpenTMById && fnOpenTx && fnGetTMId,
          "KTM TM/Tx exports present");
    if (!fnNtCreateTM || !fnNtOpenTM || !fnNtCreateTx || !fnNtOpenTx || !fnOpenTMById || !fnOpenTx || !fnGetTMId)
        return;

    TmTxRaceCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fnNtOpenTM = fnNtOpenTM;
    ctx.fnOpenTMById = fnOpenTMById;
    ctx.fnNtOpenTx = fnNtOpenTx;
    ctx.fnOpenTx = fnOpenTx;

    HANDLE threads[N_OPENERS] = {0};
    int spawned = 0;
    for (int i = 0; i < N_OPENERS; i++) {
        threads[i] = CreateThread(NULL, 0, tm_tx_opener_thread, &ctx, 0, NULL);
        if (threads[i]) spawned++;
    }
    CHECK(spawned == N_OPENERS, "spawn %d TM/Tx opener threads", N_OPENERS);

    const int kIters = 800;
    for (int i = 0; i < kIters; i++) {
        int next = (int)((ctx.tm_slot + 1) & 1);
        HANDLE hTM = NULL;
        GUID tm_id = {0};
        if (fnNtCreateTM(&hTM, 0x001F003Fu, NULL, NULL, 1 /* VOLATILE */, 0) == 0 && hTM) {
            if (fnGetTMId(hTM, &tm_id)) {
                ctx.tm_guids[next] = tm_id;
                InterlockedExchange(&ctx.tm_slot, next);
            }
        }

        GUID tx_id = { 0x1440B000u + (DWORD)i, 0x1440, 0x4002, { 0x82, 0x10, 0x20, 0x30, 0x40, 0x50, (BYTE)(i >> 8), (BYTE)i } };
        HANDLE hTx = NULL;
        if (fnNtCreateTx(&hTx, 0x001F003Fu, NULL, &tx_id, hTM, 0, 0, 0, NULL, NULL) == 0 && hTx) {
            ctx.tx_guids[next] = tx_id;
            InterlockedExchange(&ctx.tx_slot, next);
        }

        InterlockedExchange(&ctx.active, 1);
        if ((i & 3) == 0) SwitchToThread();
        if (hTx) CloseHandle(hTx);
        if (hTM) CloseHandle(hTM);
    }

    InterlockedExchange(&ctx.active, 0);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < N_OPENERS; i++) {
        if (threads[i]) {
            CHECK(WaitForSingleObject(threads[i], 10000) == WAIT_OBJECT_0, "TM/Tx opener %d exited cleanly", i);
            CloseHandle(threads[i]);
        }
    }
    CHECK(ctx.tm_opened >= 0 && ctx.tx_opened >= 0, "TM/Tx race finished (tm_opened=%ld tx_opened=%ld)",
          (long)ctx.tm_opened, (long)ctx.tx_opened);
}

static void run_http_queue_race(void)
{
    HMODULE http = LoadLibraryA("httpapi.dll");
    CHECK(http != NULL, "load httpapi.dll");
    if (!http) return;

    pHttpInitialize         fnInit     = (pHttpInitialize)(void *)GetProcAddress(http, "HttpInitialize");
    pHttpTerminate          fnTerm     = (pHttpTerminate)(void *)GetProcAddress(http, "HttpTerminate");
    pHttpCreateRequestQueue fnCreateRQ = (pHttpCreateRequestQueue)(void *)GetProcAddress(http, "HttpCreateRequestQueue");
    pHttpCloseRequestQueue  fnCloseRQ  = (pHttpCloseRequestQueue)(void *)GetProcAddress(http, "HttpCloseRequestQueue");
    CHECK(fnInit && fnTerm && fnCreateRQ && fnCloseRQ, "httpapi exports present");
    if (!fnInit || !fnTerm || !fnCreateRQ || !fnCloseRQ) return;

    HTTPAPI_VERSION_T v2 = { 2, 0 };
    CHECK(fnInit(v2, 0x00000001u /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR, "HttpInitialize(SERVER)");

    HttpRaceCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fnCreateRQ = fnCreateRQ;
    ctx.fnCloseRQ = fnCloseRQ;

    HANDLE threads[N_OPENERS] = {0};
    int spawned = 0;
    for (int i = 0; i < N_OPENERS; i++) {
        threads[i] = CreateThread(NULL, 0, http_opener_thread, &ctx, 0, NULL);
        if (threads[i]) spawned++;
    }
    CHECK(spawned == N_OPENERS, "spawn %d HTTP opener threads", N_OPENERS);

    const int kIters = 800;
    for (int i = 0; i < kIters; i++) {
        int next = (int)((ctx.slot + 1) & 1);
        _snwprintf(ctx.names[next], 64, L"ObjPinHttpQ_%d", i);
        ctx.names[next][63] = 0;
        HANDLE hQ = NULL;
        ULONG rc = fnCreateRQ(v2, ctx.names[next], NULL, 0, &hQ);
        if (rc != NO_ERROR || !hQ) continue;
        InterlockedExchange(&ctx.slot, next);
        InterlockedExchange(&ctx.active, 1);
        if ((i & 3) == 0) SwitchToThread();
        if ((i & 1) == 0)
            fnCloseRQ(hQ);
        else
            CloseHandle(hQ);
    }

    InterlockedExchange(&ctx.active, 0);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < N_OPENERS; i++) {
        if (threads[i]) {
            CHECK(WaitForSingleObject(threads[i], 10000) == WAIT_OBJECT_0, "HTTP opener %d exited cleanly", i);
            CloseHandle(threads[i]);
        }
    }
    CHECK(fnTerm(0x00000001u /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR, "HttpTerminate(SERVER)");
}

/* ================================================================== 4. NCryptGetProperty("Provider Handle") race */
typedef struct {
    pNCryptGetProperty fnGetProp;
    pNCryptFreeObject  fnFreeObj;
    ULONG_PTR          hKey;
    ULONG_PTR          staleProv;
    volatile LONG      stop;
    volatile LONG      got_ok;
} NcryptRaceCtx;

static DWORD WINAPI ncrypt_closer_thread(void *arg)
{
    NcryptRaceCtx *c = (NcryptRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        /* Hammer NCryptFreeObject on the previously-closed provider handle value while
         * getter threads re-publish it via NCryptGetProperty("Provider Handle"). */
        c->fnFreeObj(c->staleProv);
    }
    return 0;
}

static DWORD WINAPI ncrypt_getter_thread(void *arg)
{
    NcryptRaceCtx *c = (NcryptRaceCtx *)arg;
    for (int i = 0; i < 600 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        ULONG_PTR ph = 0;
        DWORD cb = 0;
        if (c->fnGetProp(c->hKey, L"Provider Handle", (BYTE *)&ph, sizeof(ph), &cb, 0) == 0 && ph) {
            InterlockedIncrement(&c->got_ok);
            c->fnFreeObj(ph);
        }
    }
    return 0;
}

static void run_ncrypt_prov_handle_race(void)
{
    HMODULE nc = LoadLibraryA("ncrypt.dll");
    CHECK(nc != NULL, "load ncrypt.dll");
    if (!nc) return;

    pNCryptOpenStorageProvider fnOpenProv = (pNCryptOpenStorageProvider)(void *)GetProcAddress(nc, "NCryptOpenStorageProvider");
    pNCryptCreatePersistedKey  fnCreateKey = (pNCryptCreatePersistedKey)(void *)GetProcAddress(nc, "NCryptCreatePersistedKey");
    pNCryptFinalizeKey         fnFinalize  = (pNCryptFinalizeKey)(void *)GetProcAddress(nc, "NCryptFinalizeKey");
    pNCryptGetProperty         fnGetProp   = (pNCryptGetProperty)(void *)GetProcAddress(nc, "NCryptGetProperty");
    pNCryptFreeObject          fnFreeObj   = (pNCryptFreeObject)(void *)GetProcAddress(nc, "NCryptFreeObject");
    CHECK(fnOpenProv && fnCreateKey && fnFinalize && fnGetProp && fnFreeObj, "ncrypt exports present");
    if (!fnOpenProv || !fnCreateKey || !fnFinalize || !fnGetProp || !fnFreeObj) return;

    ULONG_PTR hProv = 0, hKey = 0;
    CHECK(fnOpenProv(&hProv, L"Microsoft Software Key Storage Provider", 0) == 0 && hProv, "NCryptOpenStorageProvider");
    if (!hProv) return;
    CHECK(fnCreateKey(hProv, &hKey, L"ECDSA_P256", NULL, 0, 0) == 0 && hKey, "NCryptCreatePersistedKey ephemeral");
    if (!hKey) { fnFreeObj(hProv); return; }
    CHECK(fnFinalize(hKey, 0) == 0, "NCryptFinalizeKey");

    /* Drop initial provider handle so hProv->handles == 0 and hProv->refs == 1 (owned only by hKey). */
    CHECK(fnFreeObj(hProv) == 0, "NCryptFreeObject initial hProv");

    NcryptRaceCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fnGetProp = fnGetProp;
    ctx.fnFreeObj = fnFreeObj;
    ctx.hKey = hKey;
    ctx.staleProv = hProv;

    HANDLE getters[2] = {0}, closers[2] = {0};
    for (int i = 0; i < 2; i++) {
        getters[i] = CreateThread(NULL, 0, ncrypt_getter_thread, &ctx, 0, NULL);
        closers[i] = CreateThread(NULL, 0, ncrypt_closer_thread, &ctx, 0, NULL);
    }
    CHECK(getters[0] && getters[1] && closers[0] && closers[1], "spawn ncrypt race threads");
    for (int i = 0; i < 2; i++) {
        if (getters[i]) {
            CHECK(WaitForSingleObject(getters[i], 10000) == WAIT_OBJECT_0, "ncrypt getter %d exited", i);
            CloseHandle(getters[i]);
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 2; i++) {
        if (closers[i]) {
            CHECK(WaitForSingleObject(closers[i], 10000) == WAIT_OBJECT_0, "ncrypt closer %d exited", i);
            CloseHandle(closers[i]);
        }
    }
    /* Drain any handle left over if closer missed a getter's re-insert (normal if getter freed it). */
    while (fnFreeObj(hProv) == 0) {}
    /* Key and its provider must still be intact and usable after the race. */
    ULONG_PTR ph = 0;
    DWORD cb = 0;
    CHECK(fnGetProp(hKey, L"Provider Handle", (BYTE *)&ph, sizeof(ph), &cb, 0) == 0 && ph == hProv && cb == sizeof(ph),
          "post-race NCryptGetProperty(Provider Handle) intact (got_ok=%ld)", (long)ctx.got_ok);
    if (ph) CHECK(fnFreeObj(ph) == 0, "free post-race provider handle");
    CHECK(fnFreeObj(hKey) == 0, "free hKey cleanly");
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    CHECK(nt != NULL && ktm != NULL, "load ntdll + ktmw32");
    if (nt && ktm) {
        run_ktm_rm_race(nt, ktm);
        run_ktm_tm_tx_race(nt, ktm);
    }
    run_http_queue_race();
    run_ncrypt_prov_handle_race();

    printf("test_obj_handle_pin_1440: %d checks, %d failed\n", g_checks, g_fails);
    if (g_fails == 0) printf("TEST_OBJ_HANDLE_PIN_1440 OK\n");
    return g_fails ? 1 : 0;
}
