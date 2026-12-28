/*
 * Bug Hunt 29 KTM / ALPC / LPC / CoreMessaging / BaseGetNamedObjectDirectory regression test:
 *  1. H29-CMC-08 #3: BaseGetNamedObjectDirectory read-only / no-access / racing output pointer.
 *  2. H29-CMC-02 #3: DispatcherQueueController::ShutdownQueueAsync bad/racing operation pointer (no deadlock).
 *  3. H29-CMC-06:    ktmw32!GetNotificationResourceManager bad ret_len, TerminateThread ref-leak, ExitProcess non-hang.
 *  4. H29-CMC-07 #2: ntdll!NtGetNotificationResourceManager TerminateThread ref-leak.
 *  5. H29-CMC-07 #1: ALPC/LPC TerminateThread while blocked in NtListenPort, NtReplyWaitReceivePortEx,
 *                    NtAlpcSendWaitReceivePort (recv + sync req), NtAlpcConnectPort, NtConnectPort,
 *                    and NtRequestWaitReplyPort (PortChannel ref + pending_connects/waiting_replies/pending_replies cleanup).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static void ascii_to_us(const char *s, WCHAR *buf, UNICODE_STRING *us)
{
    size_t i = 0;
    for (; s[i]; i++) buf[i] = (WCHAR)(unsigned char)s[i];
    buf[i] = 0;
    us->Buffer = buf;
    us->Length = (USHORT)(i * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((i + 1) * sizeof(WCHAR));
}

/* ================================================================== 1. BaseGetNamedObjectDirectory */
typedef struct {
    void *page;
    volatile LONG stop;
} ProtectRaceArg;

static DWORD WINAPI protect_race_thread(void *p)
{
    ProtectRaceArg *a = (ProtectRaceArg *)p;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->page, 4096, PAGE_READONLY, &oldp);
        Sleep(0);
        VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
        Sleep(0);
    }
    return 0;
}

static void test_base_get_named_object_directory(void)
{
    typedef NTSTATUS (WINAPI *bgnod_t)(HANDLE *);
    bgnod_t pBgno = (bgnod_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "BaseGetNamedObjectDirectory");
    CHECK(pBgno != NULL, "BaseGetNamedObjectDirectory export");
    if (!pBgno) return;

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(page != NULL, "VirtualAlloc RO page");
    if (!page) return;

    NTSTATUS st = pBgno((HANDLE *)page);
    CHECK(st == (NTSTATUS)0xC0000005u, "BaseGetNamedObjectDirectory RO expected STATUS_ACCESS_VIOLATION got 0x%08lx", (unsigned long)st);

    DWORD oldp = 0;
    VirtualProtect(page, 4096, PAGE_NOACCESS, &oldp);
    st = pBgno((HANDLE *)page);
    CHECK(st == (NTSTATUS)0xC0000005u, "BaseGetNamedObjectDirectory NOACCESS got 0x%08lx", (unsigned long)st);

    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    HANDLE dir = NULL;
    st = pBgno(&dir);
    CHECK(st == 0 && dir != NULL, "BaseGetNamedObjectDirectory RW st=0x%08lx dir=%p", (unsigned long)st, dir);

    /* Concurrent VirtualProtect race: never SIGSEGV, always 0 or STATUS_ACCESS_VIOLATION */
    ProtectRaceArg ra = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, protect_race_thread, &ra, 0, NULL);
    int bad_st = 0;
    for (int i = 0; i < 400; i++) {
        NTSTATUS r = pBgno((HANDLE *)page);
        if (r != 0 && r != (NTSTATUS)0xC0000005u) bad_st++;
    }
    InterlockedExchange(&ra.stop, 1);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    CHECK(bad_st == 0, "BaseGetNamedObjectDirectory race bad_st=%d", bad_st);

    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== 2. CoreMessaging ShutdownQueueAsync */
typedef struct T_IAsyncAction T_IAsyncAction;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAsyncAction *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAsyncAction *);
    ULONG   (WINAPI *Release)(T_IAsyncAction *);
} T_IUnknownVtbl;
struct T_IAsyncAction { const T_IUnknownVtbl *lpVtbl; };

typedef struct T_IDQCtrl T_IDQCtrl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDQCtrl *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDQCtrl *);
    ULONG   (WINAPI *Release)(T_IDQCtrl *);
    HRESULT (WINAPI *GetIids)(T_IDQCtrl *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(T_IDQCtrl *, void **);
    HRESULT (WINAPI *GetTrustLevel)(T_IDQCtrl *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(T_IDQCtrl *, void **);
    HRESULT (WINAPI *ShutdownQueueAsync)(T_IDQCtrl *, T_IAsyncAction **);
} T_IDQCtrlVtbl;
struct T_IDQCtrl { const T_IDQCtrlVtbl *lpVtbl; };

typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DQ_OPTS;

static void test_coremessaging_shutdown_bad_ptr(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;
    typedef HRESULT (WINAPI *cdqc_t)(DQ_OPTS, T_IDQCtrl **);
    cdqc_t pCreate = (cdqc_t)(void *)GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(pCreate != NULL, "CreateDispatcherQueueController export");
    if (!pCreate) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO page");
    if (!ro_page) return;

    DQ_OPTS opts = { sizeof(opts), 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
    T_IDQCtrl *ctrl = NULL;
    HRESULT hr = pCreate(opts, &ctrl);
    CHECK(hr == S_OK && ctrl != NULL, "CreateDispatcherQueueController hr=0x%08lx", (unsigned long)hr);
    if (ctrl) {
        CHECK(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, NULL) == E_POINTER, "ShutdownQueueAsync(NULL)");
        CHECK(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, (T_IAsyncAction **)ro_page) == E_POINTER,
              "ShutdownQueueAsync(RO) -> E_POINTER");

        /* Queue lock must NOT be deadlocked after RO fault; normal shutdown must succeed */
        T_IAsyncAction *act = NULL;
        hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act);
        CHECK(hr == S_OK && act != NULL, "ShutdownQueueAsync(valid after RO) hr=0x%08lx", (unsigned long)hr);
        if (act) act->lpVtbl->Release(act);

        /* Let dedicated thread finish shutdown and test ShutDown state with RO pointer too */
        Sleep(30);
        CHECK(ctrl->lpVtbl->ShutdownQueueAsync(ctrl, (T_IAsyncAction **)ro_page) == E_POINTER,
              "ShutdownQueueAsync(RO after ShutDown) -> E_POINTER");
        T_IAsyncAction *act2 = NULL;
        hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act2);
        CHECK(hr == S_OK && act2 != NULL, "ShutdownQueueAsync(valid after ShutDown) hr=0x%08lx", (unsigned long)hr);
        if (act2) act2->lpVtbl->Release(act2);

        ctrl->lpVtbl->Release(ctrl);
    }

    /* Concurrent VirtualProtect race across fresh dedicated queues: no deadlock, no crash */
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READWRITE, &oldp);
    ProtectRaceArg ra = { ro_page, 0 };
    HANDLE th = CreateThread(NULL, 0, protect_race_thread, &ra, 0, NULL);
    int bad_hr = 0;
    for (int i = 0; i < 16; i++) {
        T_IDQCtrl *c = NULL;
        if (pCreate(opts, &c) == S_OK && c) {
            HRESULT r = c->lpVtbl->ShutdownQueueAsync(c, (T_IAsyncAction **)ro_page);
            if (r == S_OK) {
                /* Wait until writable to read back & release the returned action safely */
                T_IAsyncAction *a = NULL;
                DWORD op2 = 0;
                VirtualProtect(ro_page, 4096, PAGE_READWRITE, &op2);
                a = *(T_IAsyncAction **)ro_page;
                if (a) a->lpVtbl->Release(a);
            } else if (r != E_POINTER) {
                bad_hr++;
            } else {
                /* Verify not deadlocked: a valid shutdown still works */
                T_IAsyncAction *a = NULL;
                if (c->lpVtbl->ShutdownQueueAsync(c, &a) != S_OK || !a) bad_hr++;
                else a->lpVtbl->Release(a);
            }
            c->lpVtbl->Release(c);
        }
    }
    InterlockedExchange(&ra.stop, 1);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    CHECK(bad_hr == 0, "CoreMessaging ShutdownQueueAsync race bad_hr=%d", bad_hr);

    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ================================================================== 3 & 4. KTM GetNotificationResourceManager */
typedef HANDLE (WINAPI *pCreateTM_t)(void *, LPWSTR, ULONG, ULONG);
typedef HANDLE (WINAPI *pCreateRM_t)(void *, GUID *, DWORD, HANDLE, LPWSTR);
typedef BOOL   (WINAPI *pRecoverRM_t)(HANDLE);
typedef BOOL   (WINAPI *pGetNotifRM_t)(HANDLE, void *, ULONG, DWORD, ULONG *);

typedef NTSTATUS (WINAPI *pNtCreateRM_t)(HANDLE *, DWORD, HANDLE, const GUID *, OBJECT_ATTRIBUTES *, ULONG, UNICODE_STRING *);
typedef NTSTATUS (WINAPI *pNtGetNotifRM_t)(HANDLE, void *, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);

typedef struct {
    HANDLE rm;
    HANDLE ready;
    pGetNotifRM_t fn_w32;
    pNtGetNotifRM_t fn_nt;
} KtmWaitArg;

static DWORD WINAPI ktm_wait_w32_thread(void *p)
{
    KtmWaitArg *a = (KtmWaitArg *)p;
    BYTE buf[64];
    ULONG ret = 0;
    SetEvent(a->ready);
    a->fn_w32(a->rm, buf, sizeof buf, INFINITE, &ret);
    return 0;
}

static DWORD WINAPI ktm_wait_nt_thread(void *p)
{
    KtmWaitArg *a = (KtmWaitArg *)p;
    BYTE buf[64];
    ULONG ret = 0;
    SetEvent(a->ready);
    a->fn_nt(a->rm, buf, sizeof buf, NULL, &ret, 0, 0);
    return 0;
}

static int run_ktm_exit_child(void)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    if (!ktm) return 2;
    pCreateTM_t pCTM = (pCreateTM_t)(void *)GetProcAddress(ktm, "CreateTransactionManager");
    pCreateRM_t pCRM = (pCreateRM_t)(void *)GetProcAddress(ktm, "CreateResourceManager");
    pRecoverRM_t pRRM = (pRecoverRM_t)(void *)GetProcAddress(ktm, "RecoverResourceManager");
    pGetNotifRM_t pGNRM = (pGetNotifRM_t)(void *)GetProcAddress(ktm, "GetNotificationResourceManager");
    if (!pCTM || !pCRM || !pRRM || !pGNRM) return 3;

    HANDLE tm = pCTM(NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    if (!tm || tm == INVALID_HANDLE_VALUE) return 4;
    GUID g = { 0x29000001u, 0x1440, 0x4000, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE rm = pCRM(NULL, &g, 1 /* RESOURCE_MANAGER_VOLATILE */, tm, NULL);
    if (!rm || rm == INVALID_HANDLE_VALUE) return 5;
    pRRM(rm);
    /* Drain END_OF_LOG queued by RecoverResourceManager so the waiter actually blocks in INFINITE wait */
    { BYTE d[64]; ULONG rl = 0; while (pGNRM(rm, d, sizeof d, 0, &rl)) {} }

    KtmWaitArg arg = { rm, CreateEventA(NULL, TRUE, FALSE, NULL), pGNRM, NULL };
    HANDLE th = CreateThread(NULL, 0, ktm_wait_w32_thread, &arg, 0, NULL);
    if (!th) return 6;
    WaitForSingleObject(arg.ready, 2000);
    Sleep(30);
    if (WaitForSingleObject(th, 0) != WAIT_TIMEOUT) return 7;
    /* Must NOT hang on the thread blocked inside GetNotificationResourceManager(..., INFINITE, ...) */
    ExitProcess(77);
    return 99;
}

static void test_ktm_get_notification(const char *self_exe)
{
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(ktm != NULL && nt != NULL, "LoadLibrary ktmw32.dll");
    if (!ktm || !nt) return;

    pCreateTM_t pCTM = (pCreateTM_t)(void *)GetProcAddress(ktm, "CreateTransactionManager");
    pCreateRM_t pCRM = (pCreateRM_t)(void *)GetProcAddress(ktm, "CreateResourceManager");
    pRecoverRM_t pRRM = (pRecoverRM_t)(void *)GetProcAddress(ktm, "RecoverResourceManager");
    pGetNotifRM_t pGNRM = (pGetNotifRM_t)(void *)GetProcAddress(ktm, "GetNotificationResourceManager");
    pNtCreateRM_t pNtCRM = (pNtCreateRM_t)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    pNtGetNotifRM_t pNtGNRM = (pNtGetNotifRM_t)(void *)GetProcAddress(nt, "NtGetNotificationResourceManager");
    CHECK(pCTM && pCRM && pRRM && pGNRM && pNtCRM && pNtGNRM, "KTM exports");
    if (!pCTM || !pCRM || !pRRM || !pGNRM || !pNtCRM || !pNtGNRM) return;

    HANDLE tm = pCTM(NULL, NULL, 1 /* VOLATILE */, 0);
    CHECK(tm != NULL && tm != INVALID_HANDLE_VALUE, "CreateTransactionManager");
    if (!tm || tm == INVALID_HANDLE_VALUE) return;

    /* 3a. Win32 GetNotificationResourceManager bad ret_len + concurrent race */
    GUID g1 = { 0x29000010u ^ GetCurrentProcessId(), 0x1440, 0x4100, { 0xA1, 0xB2, 0xC3, 0xD4, 1, 2, 3, 4 } };
    HANDLE rm1 = pCRM(NULL, &g1, 1 /* VOLATILE */, tm, NULL);
    CHECK(rm1 != NULL && rm1 != INVALID_HANDLE_VALUE, "CreateResourceManager g1");
    if (rm1 && rm1 != INVALID_HANDLE_VALUE) {
        pRRM(rm1);
        /* Drain END_OF_LOG queued by RecoverResourceManager so queue is empty */
        { BYTE d[64]; ULONG rl = 0; while (pGNRM(rm1, d, sizeof d, 0, &rl)) {} }
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        BYTE buf[64];
        SetLastError(0);
        BOOL ok = pGNRM(rm1, buf, sizeof buf, 0, (ULONG *)ro);
        CHECK(!ok && GetLastError() == 998 /* ERROR_NOACCESS */,
              "GetNotificationResourceManager RO ret_len ok=%d err=%lu", ok, (unsigned long)GetLastError());

        SetLastError(0);
        ok = pGNRM(rm1, buf, 4, 0, (ULONG *)ro);
        CHECK(!ok && GetLastError() == 998,
              "GetNotificationResourceManager small buf + RO ret_len err=%lu", (unsigned long)GetLastError());

        /* Concurrent VirtualProtect race on ret_len with timeout=0 (exercises line 773 tt_poke_copy) */
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READWRITE, &oldp);
        ProtectRaceArg ra = { ro, 0 };
        HANDLE rth = CreateThread(NULL, 0, protect_race_thread, &ra, 0, NULL);
        int bad_err = 0;
        for (int i = 0; i < 300; i++) {
            SetLastError(0);
            BOOL r = pGNRM(rm1, buf, sizeof buf, 0, (ULONG *)ro);
            DWORD e = GetLastError();
            if (r || (e != 1460 /* ERROR_TIMEOUT */ && e != 998 /* ERROR_NOACCESS */)) bad_err++;
        }
        InterlockedExchange(&ra.stop, 1);
        if (rth) { WaitForSingleObject(rth, 2000); CloseHandle(rth); }
        CHECK(bad_err == 0, "GetNotificationResourceManager ret_len race bad_err=%d", bad_err);
        VirtualFree(ro, 0, MEM_RELEASE);

        /* 3b. Win32 GetNotificationResourceManager TerminateThread -> no o->refs leak (GUID reusable) */
        KtmWaitArg wa = { rm1, CreateEventA(NULL, TRUE, FALSE, NULL), pGNRM, NULL };
        HANDLE wth = CreateThread(NULL, 0, ktm_wait_w32_thread, &wa, 0, NULL);
        CHECK(wth != NULL, "spawn w32 KTM waiter");
        if (wth) {
            WaitForSingleObject(wa.ready, 2000);
            Sleep(30);
            CHECK(WaitForSingleObject(wth, 0) == WAIT_TIMEOUT, "w32 KTM waiter blocked in wait");
            CHECK(TerminateThread(wth, 0), "TerminateThread w32 KTM waiter");
            CHECK(WaitForSingleObject(wth, 2000) == WAIT_OBJECT_0, "w32 KTM waiter exited");
            CloseHandle(wth);
        }
        CloseHandle(wa.ready);
        CloseHandle(rm1);

        /* If o->refs leaked, rm_destroy never ran and g1 would fail with ERROR_ALREADY_EXISTS */
        HANDLE rm1_re = pCRM(NULL, &g1, 1 /* VOLATILE */, tm, NULL);
        CHECK(rm1_re != NULL && rm1_re != INVALID_HANDLE_VALUE,
              "CreateResourceManager(g1) after TerminateThread+CloseHandle err=%lu", (unsigned long)GetLastError());
        if (rm1_re && rm1_re != INVALID_HANDLE_VALUE) CloseHandle(rm1_re);
    }

    /* 3c. Win32 GetNotificationResourceManager ExitProcess non-hang */
    {
        char cmd[MAX_PATH + 64];
        snprintf(cmd, sizeof cmd, "\"%s\" --ktm-exit-child", self_exe);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL sp = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(sp != FALSE, "spawn --ktm-exit-child err=%lu", (unsigned long)GetLastError());
        if (sp) {
            DWORD w = WaitForSingleObject(pi.hProcess, 2500);
            DWORD ec = 0;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 77,
                  "KTM ExitProcess child w=%lu ec=%lu (expected WAIT_OBJECT_0, 77)", (unsigned long)w, (unsigned long)ec);
            if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* 4. NT NtGetNotificationResourceManager TerminateThread -> no o->refs leak */
    {
        GUID g2 = { 0x29000020u ^ GetCurrentProcessId(), 0x1440, 0x4200, { 0x11, 0x22, 0x33, 0x44, 5, 6, 7, 8 } };
        HANDLE rm2 = NULL;
        NTSTATUS st = pNtCRM(&rm2, 0x001F007Fu /* RM_ALL_ACCESS */, tm, &g2, NULL, 1 /* VOLATILE */, NULL);
        CHECK(st == 0 && rm2 != NULL, "NtCreateResourceManager g2 st=0x%08lx", (unsigned long)st);
        if (st == 0 && rm2) {
            KtmWaitArg wa = { rm2, CreateEventA(NULL, TRUE, FALSE, NULL), NULL, pNtGNRM };
            HANDLE wth = CreateThread(NULL, 0, ktm_wait_nt_thread, &wa, 0, NULL);
            CHECK(wth != NULL, "spawn NT KTM waiter");
            if (wth) {
                WaitForSingleObject(wa.ready, 2000);
                Sleep(30);
                CHECK(WaitForSingleObject(wth, 0) == WAIT_TIMEOUT, "NT KTM waiter blocked in wait");
                CHECK(TerminateThread(wth, 0), "TerminateThread NT KTM waiter");
                CHECK(WaitForSingleObject(wth, 2000) == WAIT_OBJECT_0, "NT KTM waiter exited");
                CloseHandle(wth);
            }
            CloseHandle(wa.ready);
            CloseHandle(rm2);

            HANDLE rm2_re = NULL;
            st = pNtCRM(&rm2_re, 0x001F007Fu, tm, &g2, NULL, 1, NULL);
            CHECK(st == 0 && rm2_re != NULL,
                  "NtCreateResourceManager(g2) after TerminateThread+CloseHandle st=0x%08lx", (unsigned long)st);
            if (rm2_re) CloseHandle(rm2_re);
        }
    }

    CloseHandle(tm);
}

/* ================================================================== 5. ALPC / LPC TerminateThread */
typedef struct {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    };
} H29_PORT_MSG;

typedef struct {
    H29_PORT_MSG hdr;
    BYTE body[64];
} H29_PORT_BUF;

typedef NTSTATUS (WINAPI *pNtCreatePort_t)(HANDLE *, OBJECT_ATTRIBUTES *, ULONG, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtConnectPort_t)(HANDLE *, UNICODE_STRING *, void *, void *, void *, ULONG *, void *, ULONG *);
typedef NTSTATUS (WINAPI *pNtListenPort_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtAcceptConnectPort_t)(HANDLE *, ULONG_PTR, void *, BOOLEAN, void *, void *);
typedef NTSTATUS (WINAPI *pNtCompleteConnectPort_t)(HANDLE);
typedef NTSTATUS (WINAPI *pNtRequestWaitReplyPort_t)(HANDLE, void *, void *);
typedef NTSTATUS (WINAPI *pNtReplyPort_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtReplyWaitReplyPort_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtReplyWaitReceivePortEx_t)(HANDLE, ULONG_PTR *, void *, void *, LARGE_INTEGER *);

typedef NTSTATUS (WINAPI *pNtAlpcCreatePort_t)(HANDLE *, OBJECT_ATTRIBUTES *, void *);
typedef NTSTATUS (WINAPI *pNtAlpcConnectPort_t)(HANDLE *, UNICODE_STRING *, OBJECT_ATTRIBUTES *, void *, DWORD, void *, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtAlpcAcceptConnectPort_t)(HANDLE *, HANDLE, DWORD, OBJECT_ATTRIBUTES *, void *, void *, void *, void *, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtAlpcSendWaitReceivePort_t)(HANDLE, DWORD, void *, void *, void *, SIZE_T *, void *, LARGE_INTEGER *);

typedef struct {
    HANDLE port;
    HANDLE ready;
    UNICODE_STRING *name;
    pNtListenPort_t pListen;
    pNtReplyWaitReceivePortEx_t pRwr;
    pNtAlpcSendWaitReceivePort_t pAlpcSwr;
    pNtAlpcConnectPort_t pAlpcConn;
    pNtConnectPort_t pLpcConn;
    pNtRequestWaitReplyPort_t pReqWait;
} PortThreadArg;

static DWORD WINAPI th_listen(void *p)
{
    PortThreadArg *a = (PortThreadArg *)p;
    H29_PORT_BUF b;
    memset(&b, 0, sizeof b);
    SetEvent(a->ready);
    a->pListen(a->port, &b.hdr);
    return 0;
}

static DWORD WINAPI th_rwr(void *p)
{
    PortThreadArg *a = (PortThreadArg *)p;
    H29_PORT_BUF b;
    ULONG_PTR ctx = 0;
    memset(&b, 0, sizeof b);
    SetEvent(a->ready);
    a->pRwr(a->port, &ctx, NULL, &b.hdr, NULL);
    return 0;
}

static DWORD WINAPI th_alpc_recv(void *p)
{
    PortThreadArg *a = (PortThreadArg *)p;
    H29_PORT_BUF b;
    SIZE_T sz = sizeof b;
    memset(&b, 0, sizeof b);
    SetEvent(a->ready);
    a->pAlpcSwr(a->port, 0, NULL, NULL, &b.hdr, &sz, NULL, NULL);
    return 0;
}

static DWORD WINAPI th_alpc_sync_req(void *p)
{
    PortThreadArg *a = (PortThreadArg *)p;
    H29_PORT_BUF s, r;
    memset(&s, 0, sizeof s);
    memset(&r, 0, sizeof r);
    memcpy(s.body, "PING", 4);
    s.hdr.u1.s1.DataLength = 4;
    s.hdr.u1.s1.TotalLength = (USHORT)(sizeof(H29_PORT_MSG) + 4);
    SIZE_T rsz = sizeof r;
    SetEvent(a->ready);
    a->pAlpcSwr(a->port, 0x20000 /* ALPC_MSGFLG_SYNC_REQUEST */, &s.hdr, NULL, &r.hdr, &rsz, NULL, NULL);
    return 0;
}

static DWORD WINAPI th_alpc_conn(void *p)
{
    PortThreadArg *a = (PortThreadArg *)p;
    HANDLE cli = NULL;
    SetEvent(a->ready);
    a->pAlpcConn(&cli, a->name, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
    if (cli) CloseHandle(cli);
    return 0;
}

static DWORD WINAPI th_lpc_conn(void *p)
{
    PortThreadArg *a = (PortThreadArg *)p;
    HANDLE cli = NULL;
    SetEvent(a->ready);
    a->pLpcConn(&cli, a->name, NULL, NULL, NULL, NULL, NULL, NULL);
    if (cli) CloseHandle(cli);
    return 0;
}

static DWORD WINAPI th_lpc_req_wait(void *p)
{
    PortThreadArg *a = (PortThreadArg *)p;
    H29_PORT_BUF s, r;
    memset(&s, 0, sizeof s);
    memset(&r, 0, sizeof r);
    memcpy(s.body, "REQ!", 4);
    s.hdr.u1.s1.DataLength = 4;
    s.hdr.u1.s1.TotalLength = (USHORT)(sizeof(H29_PORT_MSG) + 4);
    SetEvent(a->ready);
    a->pReqWait(a->port, &s.hdr, &r.hdr);
    return 0;
}

typedef struct {
    HANDLE srv;
    HANDLE comm;
    pNtAlpcSendWaitReceivePort_t pAlpcSwr;
    pNtAlpcAcceptConnectPort_t pAlpcAcc;
    pNtListenPort_t pListen;
    pNtAcceptConnectPort_t pLpcAcc;
    pNtCompleteConnectPort_t pLpcComp;
    int ok;
} AcceptHelperArg;

static DWORD WINAPI th_alpc_accept_once(void *p)
{
    AcceptHelperArg *a = (AcceptHelperArg *)p;
    H29_PORT_BUF req;
    memset(&req, 0, sizeof req);
    SIZE_T sz = sizeof req;
    if (a->pAlpcSwr(a->srv, 0, NULL, NULL, &req.hdr, &sz, NULL, NULL) != 0) return 1;
    if (a->pAlpcAcc(&a->comm, a->srv, 0, NULL, NULL, NULL, &req.hdr, NULL, TRUE) != 0) return 2;
    a->ok = 1;
    return 0;
}

static DWORD WINAPI th_lpc_accept_once(void *p)
{
    AcceptHelperArg *a = (AcceptHelperArg *)p;
    H29_PORT_BUF req;
    memset(&req, 0, sizeof req);
    if (a->pListen(a->srv, &req.hdr) != 0) return 1;
    if (a->pLpcAcc(&a->comm, 0, &req.hdr, TRUE, NULL, NULL) != 0) return 2;
    if (a->pLpcComp(a->comm) != 0) return 3;
    a->ok = 1;
    return 0;
}

static void kill_waiter(LPTHREAD_START_ROUTINE fn, PortThreadArg *arg, const char *label)
{
    ResetEvent(arg->ready);
    HANDLE th = CreateThread(NULL, 0, fn, arg, 0, NULL);
    CHECK(th != NULL, "spawn %s", label);
    if (!th) return;
    WaitForSingleObject(arg->ready, 2000);
    Sleep(30);
    CHECK(WaitForSingleObject(th, 0) == WAIT_TIMEOUT, "%s blocked in wait", label);
    CHECK(TerminateThread(th, 0), "TerminateThread %s", label);
    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "%s exited", label);
    CloseHandle(th);
}

typedef struct {
    HANDLE port;
    HANDLE ready;
    H29_PORT_BUF *msg;
    pNtReplyWaitReplyPort_t pReplyWaitReply;
} ReplyWaitReplyArg;

static DWORD WINAPI th_reply_wait_reply(void *p)
{
    ReplyWaitReplyArg *a = (ReplyWaitReplyArg *)p;
    SetEvent(a->ready);
    a->pReplyWaitReply(a->port, &a->msg->hdr);
    return 0;
}

static void test_alpc_lpc_terminate(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreatePort_t pCreatePort = (pNtCreatePort_t)(void *)GetProcAddress(nt, "NtCreatePort");
    pNtConnectPort_t pConnectPort = (pNtConnectPort_t)(void *)GetProcAddress(nt, "NtConnectPort");
    pNtListenPort_t pListenPort = (pNtListenPort_t)(void *)GetProcAddress(nt, "NtListenPort");
    pNtAcceptConnectPort_t pAccept = (pNtAcceptConnectPort_t)(void *)GetProcAddress(nt, "NtAcceptConnectPort");
    pNtCompleteConnectPort_t pComplete = (pNtCompleteConnectPort_t)(void *)GetProcAddress(nt, "NtCompleteConnectPort");
    pNtRequestWaitReplyPort_t pReqWait = (pNtRequestWaitReplyPort_t)(void *)GetProcAddress(nt, "NtRequestWaitReplyPort");
    pNtReplyPort_t pReplyPort = (pNtReplyPort_t)(void *)GetProcAddress(nt, "NtReplyPort");
    pNtReplyWaitReplyPort_t pReplyWaitReply = (pNtReplyWaitReplyPort_t)(void *)GetProcAddress(nt, "NtReplyWaitReplyPort");
    pNtReplyWaitReceivePortEx_t pRwr = (pNtReplyWaitReceivePortEx_t)(void *)GetProcAddress(nt, "NtReplyWaitReceivePortEx");
    pNtAlpcCreatePort_t pAlpcCreate = (pNtAlpcCreatePort_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcConnectPort_t pAlpcConnect = (pNtAlpcConnectPort_t)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    pNtAlpcAcceptConnectPort_t pAlpcAccept = (pNtAlpcAcceptConnectPort_t)(void *)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    pNtAlpcSendWaitReceivePort_t pAlpcSwr = (pNtAlpcSendWaitReceivePort_t)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");

    CHECK(pCreatePort && pConnectPort && pListenPort && pAccept && pComplete &&
          pReqWait && pReplyPort && pReplyWaitReply && pRwr && pAlpcCreate && pAlpcConnect && pAlpcAccept && pAlpcSwr,
          "ALPC/LPC exports");
    if (!pCreatePort || !pAlpcCreate) return;

    DWORD pid = GetCurrentProcessId();
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    PortThreadArg arg;
    memset(&arg, 0, sizeof arg);
    arg.ready = ready;
    arg.pListen = pListenPort;
    arg.pRwr = pRwr;
    arg.pAlpcSwr = pAlpcSwr;
    arg.pAlpcConn = pAlpcConnect;
    arg.pLpcConn = pConnectPort;
    arg.pReqWait = pReqWait;

    /* 5a. NtListenPort TerminateThread + port name reuse */
    {
        char na[96]; WCHAR nw[96]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa;
        snprintf(na, sizeof na, "\\RPC Control\\H29LpcListen_%lu", (unsigned long)pid);
        ascii_to_us(na, nw, &us);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        HANDLE srv = NULL;
        CHECK(pCreatePort(&srv, &oa, 64, 256, NULL) == 0 && srv, "NtCreatePort listen");
        if (srv) {
            arg.port = srv;
            kill_waiter(th_listen, &arg, "NtListenPort");
            CloseHandle(srv);
            HANDLE srv2 = NULL;
            NTSTATUS st = pCreatePort(&srv2, &oa, 64, 256, NULL);
            CHECK(st == 0 && srv2 != NULL, "recreate port after NtListenPort TerminateThread st=0x%08lx", (unsigned long)st);
            if (srv2) CloseHandle(srv2);
        }
    }

    /* 5b. NtReplyWaitReceivePortEx TerminateThread + port name reuse */
    {
        char na[96]; WCHAR nw[96]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa;
        snprintf(na, sizeof na, "\\RPC Control\\H29LpcRwr_%lu", (unsigned long)pid);
        ascii_to_us(na, nw, &us);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        HANDLE srv = NULL;
        CHECK(pCreatePort(&srv, &oa, 64, 256, NULL) == 0 && srv, "NtCreatePort rwr");
        if (srv) {
            arg.port = srv;
            kill_waiter(th_rwr, &arg, "NtReplyWaitReceivePortEx");
            CloseHandle(srv);
            HANDLE srv2 = NULL;
            NTSTATUS st = pCreatePort(&srv2, &oa, 64, 256, NULL);
            CHECK(st == 0 && srv2 != NULL, "recreate port after NtReplyWaitReceivePortEx TerminateThread st=0x%08lx", (unsigned long)st);
            if (srv2) CloseHandle(srv2);
        }
    }

    /* 5c. NtAlpcSendWaitReceivePort (recv + sync request) TerminateThread + reply mismatch proof */
    {
        char na[96]; WCHAR nw[96]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa;
        snprintf(na, sizeof na, "\\RPC Control\\H29AlpcSwr_%lu", (unsigned long)pid);
        ascii_to_us(na, nw, &us);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        HANDLE srv = NULL;
        CHECK(pAlpcCreate(&srv, &oa, NULL) == 0 && srv, "NtAlpcCreatePort swr");
        if (srv) {
            arg.port = srv;
            kill_waiter(th_alpc_recv, &arg, "NtAlpcSendWaitReceivePort(recv)");

            /* Connect client and terminate while blocked in ALPC sync request */
            AcceptHelperArg acc = { srv, NULL, pAlpcSwr, pAlpcAccept, NULL, NULL, NULL, 0 };
            HANDLE ath = CreateThread(NULL, 0, th_alpc_accept_once, &acc, 0, NULL);
            HANDLE cli = NULL;
            NTSTATUS st = pAlpcConnect(&cli, &us, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
            if (ath) { WaitForSingleObject(ath, 2000); CloseHandle(ath); }
            CHECK(st == 0 && cli && acc.ok && acc.comm, "ALPC connect st=0x%08lx ok=%d", (unsigned long)st, acc.ok);
            if (cli && acc.comm) {
                arg.port = cli;
                ResetEvent(arg.ready);
                HANDLE cth = CreateThread(NULL, 0, th_alpc_sync_req, &arg, 0, NULL);
                CHECK(cth != NULL, "spawn ALPC sync req");
                if (cth) {
                    H29_PORT_BUF req;
                    memset(&req, 0, sizeof req);
                    SIZE_T sz = sizeof req;
                    NTSTATUS rst = pAlpcSwr(srv, 0, NULL, NULL, &req.hdr, &sz, NULL, NULL);
                    CHECK(rst == 0 && req.hdr.MessageId != 0, "server recv ALPC sync req st=0x%08lx mid=%lu",
                          (unsigned long)rst, (unsigned long)req.hdr.MessageId);
                    Sleep(20);
                    CHECK(TerminateThread(cth, 0), "TerminateThread ALPC sync req");
                    CHECK(WaitForSingleObject(cth, 2000) == WAIT_OBJECT_0, "ALPC sync req exited");
                    CloseHandle(cth);

                    /* Reply via listening port MUST fail with STATUS_PORT_DISCONNECTED (pending_replies[mid] erased) */
                    NTSTATUS rep_srv = pAlpcSwr(srv, 0, &req.hdr, NULL, NULL, NULL, NULL, NULL);
                    CHECK(rep_srv == (NTSTATUS)0xC0000037u /* STATUS_PORT_DISCONNECTED */,
                          "ALPC reply on srv after TerminateThread expected PORT_DISCONNECTED got 0x%08lx", (unsigned long)rep_srv);
                    /* Reply via comm port MUST fail with STATUS_INVALID_MESSAGE (waiting_replies erased) */
                    NTSTATUS rep_comm = pAlpcSwr(acc.comm, 0, &req.hdr, NULL, NULL, NULL, NULL, NULL);
                    CHECK(rep_comm == (NTSTATUS)0xC0000702u /* STATUS_INVALID_MESSAGE */ ||
                          rep_comm == (NTSTATUS)0xC00002F0u /* STATUS_OBJECTID_NOT_FOUND */,
                          "ALPC reply on comm after TerminateThread expected INVALID_MESSAGE got 0x%08lx", (unsigned long)rep_comm);
                }
                CloseHandle(cli);
                CloseHandle(acc.comm);
            }
            CloseHandle(srv);
            HANDLE srv2 = NULL;
            st = pAlpcCreate(&srv2, &oa, NULL);
            CHECK(st == 0 && srv2 != NULL, "recreate ALPC port after TerminateThread st=0x%08lx", (unsigned long)st);
            if (srv2) CloseHandle(srv2);
        }
    }

    /* 5d. NtAlpcConnectPort + NtConnectPort TerminateThread -> pending_connects[mid] unlinked */
    {
        char na[96]; WCHAR nw[96]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa;
        snprintf(na, sizeof na, "\\RPC Control\\H29AlpcConn_%lu", (unsigned long)pid);
        ascii_to_us(na, nw, &us);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        HANDLE srv = NULL;
        CHECK(pAlpcCreate(&srv, &oa, NULL) == 0 && srv, "NtAlpcCreatePort conn");
        if (srv) {
            arg.name = &us;
            ResetEvent(arg.ready);
            HANDLE cth = CreateThread(NULL, 0, th_alpc_conn, &arg, 0, NULL);
            if (cth) {
                H29_PORT_BUF req;
                memset(&req, 0, sizeof req);
                SIZE_T sz = sizeof req;
                NTSTATUS rst = pAlpcSwr(srv, 0, NULL, NULL, &req.hdr, &sz, NULL, NULL);
                CHECK(rst == 0 && req.hdr.MessageId != 0, "ALPC recv conn req st=0x%08lx", (unsigned long)rst);
                Sleep(20);
                CHECK(TerminateThread(cth, 0), "TerminateThread NtAlpcConnectPort");
                CHECK(WaitForSingleObject(cth, 2000) == WAIT_OBJECT_0, "NtAlpcConnectPort exited");
                CloseHandle(cth);

                HANDLE comm = NULL;
                NTSTATUS ast = pAlpcAccept(&comm, srv, 0, NULL, NULL, NULL, &req.hdr, NULL, TRUE);
                CHECK(ast == (NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */,
                      "NtAlpcAcceptConnectPort after client TerminateThread expected INVALID_PARAMETER got 0x%08lx",
                      (unsigned long)ast);
                if (comm) CloseHandle(comm);
            }
            CloseHandle(srv);
        }

        snprintf(na, sizeof na, "\\RPC Control\\H29LpcConn_%lu", (unsigned long)pid);
        ascii_to_us(na, nw, &us);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        srv = NULL;
        CHECK(pCreatePort(&srv, &oa, 64, 256, NULL) == 0 && srv, "NtCreatePort conn");
        if (srv) {
            arg.name = &us;
            ResetEvent(arg.ready);
            HANDLE cth = CreateThread(NULL, 0, th_lpc_conn, &arg, 0, NULL);
            if (cth) {
                H29_PORT_BUF req;
                memset(&req, 0, sizeof req);
                NTSTATUS rst = pListenPort(srv, &req.hdr);
                CHECK(rst == 0 && req.hdr.MessageId != 0, "LPC listen conn req st=0x%08lx", (unsigned long)rst);
                Sleep(20);
                CHECK(TerminateThread(cth, 0), "TerminateThread NtConnectPort");
                CHECK(WaitForSingleObject(cth, 2000) == WAIT_OBJECT_0, "NtConnectPort exited");
                CloseHandle(cth);

                HANDLE comm = NULL;
                NTSTATUS ast = pAccept(&comm, 0, &req.hdr, TRUE, NULL, NULL);
                CHECK(ast == (NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */,
                      "NtAcceptConnectPort after client TerminateThread expected INVALID_PARAMETER got 0x%08lx",
                      (unsigned long)ast);
                if (comm) CloseHandle(comm);
            }
            CloseHandle(srv);
        }
    }

    /* 5e. NtRequestWaitReplyPort TerminateThread -> waiting_replies & pending_replies cleaned */
    {
        char na[96]; WCHAR nw[96]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa;
        snprintf(na, sizeof na, "\\RPC Control\\H29LpcReq_%lu", (unsigned long)pid);
        ascii_to_us(na, nw, &us);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        HANDLE srv = NULL;
        CHECK(pCreatePort(&srv, &oa, 64, 256, NULL) == 0 && srv, "NtCreatePort req");
        if (srv) {
            AcceptHelperArg acc = { srv, NULL, NULL, NULL, pListenPort, pAccept, pComplete, 0 };
            HANDLE ath = CreateThread(NULL, 0, th_lpc_accept_once, &acc, 0, NULL);
            HANDLE cli = NULL;
            NTSTATUS st = pConnectPort(&cli, &us, NULL, NULL, NULL, NULL, NULL, NULL);
            if (ath) { WaitForSingleObject(ath, 2000); CloseHandle(ath); }
            CHECK(st == 0 && cli && acc.ok && acc.comm, "LPC connect st=0x%08lx ok=%d", (unsigned long)st, acc.ok);
            if (cli && acc.comm) {
                arg.port = cli;
                ResetEvent(arg.ready);
                HANDLE cth = CreateThread(NULL, 0, th_lpc_req_wait, &arg, 0, NULL);
                if (cth) {
                    H29_PORT_BUF req;
                    ULONG_PTR ctx = 0;
                    memset(&req, 0, sizeof req);
                    NTSTATUS rst = pRwr(srv, &ctx, NULL, &req.hdr, NULL);
                    CHECK(rst == 0 && req.hdr.MessageId != 0, "LPC recv req st=0x%08lx", (unsigned long)rst);
                    Sleep(20);
                    CHECK(TerminateThread(cth, 0), "TerminateThread NtRequestWaitReplyPort");
                    CHECK(WaitForSingleObject(cth, 2000) == WAIT_OBJECT_0, "NtRequestWaitReplyPort exited");
                    CloseHandle(cth);

                    /* Reply via listening port -> STATUS_PORT_DISCONNECTED (pending_replies[mid] erased) */
                    NTSTATUS rep_srv = pReplyPort(srv, &req.hdr);
                    CHECK(rep_srv == (NTSTATUS)0xC0000037u /* STATUS_PORT_DISCONNECTED */,
                          "NtReplyPort on srv after TerminateThread expected PORT_DISCONNECTED got 0x%08lx",
                          (unsigned long)rep_srv);
                    /* Reply via comm port -> STATUS_REPLY_MESSAGE_MISMATCH (waiting_replies erased) */
                    NTSTATUS rep_comm = pReplyPort(acc.comm, &req.hdr);
                    CHECK(rep_comm == (NTSTATUS)0xC000021Fu /* STATUS_REPLY_MESSAGE_MISMATCH */,
                          "NtReplyPort on comm after TerminateThread expected REPLY_MESSAGE_MISMATCH got 0x%08lx",
                          (unsigned long)rep_comm);
                }
                CloseHandle(cli);
                CloseHandle(acc.comm);
            }
            CloseHandle(srv);
        }
    }

    /* 5f. NtReplyWaitReplyPort TerminateThread -> waiting_replies & pending_replies cleaned + port name reuse */
    {
        char na[96]; WCHAR nw[96]; UNICODE_STRING us; OBJECT_ATTRIBUTES oa;
        snprintf(na, sizeof na, "\\RPC Control\\H29LpcRwRep_%lu", (unsigned long)pid);
        ascii_to_us(na, nw, &us);
        InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
        HANDLE srv = NULL;
        CHECK(pCreatePort(&srv, &oa, 64, 256, NULL) == 0 && srv, "NtCreatePort rwrep");
        if (srv) {
            AcceptHelperArg acc = { srv, NULL, NULL, NULL, pListenPort, pAccept, pComplete, 0 };
            HANDLE ath = CreateThread(NULL, 0, th_lpc_accept_once, &acc, 0, NULL);
            HANDLE cli = NULL;
            NTSTATUS st = pConnectPort(&cli, &us, NULL, NULL, NULL, NULL, NULL, NULL);
            if (ath) { WaitForSingleObject(ath, 2000); CloseHandle(ath); }
            CHECK(st == 0 && cli && acc.ok && acc.comm, "LPC connect rwrep st=0x%08lx ok=%d", (unsigned long)st, acc.ok);
            if (cli && acc.comm) {
                arg.port = cli;
                ResetEvent(arg.ready);
                HANDLE cth = CreateThread(NULL, 0, th_lpc_req_wait, &arg, 0, NULL);
                if (cth) {
                    H29_PORT_BUF req;
                    ULONG_PTR ctx = 0;
                    memset(&req, 0, sizeof req);
                    NTSTATUS rst = pRwr(srv, &ctx, NULL, &req.hdr, NULL);
                    CHECK(rst == 0 && req.hdr.MessageId != 0, "LPC recv rwrep req st=0x%08lx", (unsigned long)rst);

                    /* Server replies via NtReplyWaitReplyPort on srv -> unblocks client and blocks server */
                    HANDLE rwr_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
                    ReplyWaitReplyArg rwa = { srv, rwr_ready, &req, pReplyWaitReply };
                    HANDLE sth = CreateThread(NULL, 0, th_reply_wait_reply, &rwa, 0, NULL);
                    CHECK(sth != NULL, "spawn NtReplyWaitReplyPort thread");
                    /* Wait for client thread to receive the first reply and exit */
                    CHECK(WaitForSingleObject(cth, 2000) == WAIT_OBJECT_0, "client received reply from NtReplyWaitReplyPort");
                    CloseHandle(cth);
                    if (sth) {
                        WaitForSingleObject(rwr_ready, 2000);
                        Sleep(30);
                        CHECK(WaitForSingleObject(sth, 0) == WAIT_TIMEOUT, "NtReplyWaitReplyPort blocked in wait");
                        CHECK(TerminateThread(sth, 0), "TerminateThread NtReplyWaitReplyPort");
                        CHECK(WaitForSingleObject(sth, 2000) == WAIT_OBJECT_0, "NtReplyWaitReplyPort exited");
                        CloseHandle(sth);
                    }
                    CloseHandle(rwr_ready);

                    /* Client replying back to terminated server thread's MessageId MUST fail */
                    NTSTATUS rep_cli = pReplyPort(cli, &req.hdr);
                    CHECK(rep_cli == (NTSTATUS)0xC000021Fu /* STATUS_REPLY_MESSAGE_MISMATCH */,
                          "NtReplyPort(cli) after NtReplyWaitReplyPort TerminateThread expected REPLY_MESSAGE_MISMATCH got 0x%08lx",
                          (unsigned long)rep_cli);
                }
                CloseHandle(cli);
                CloseHandle(acc.comm);
            }
            CloseHandle(srv);
            HANDLE srv2 = NULL;
            st = pCreatePort(&srv2, &oa, 64, 256, NULL);
            CHECK(st == 0 && srv2 != NULL, "recreate port after NtReplyWaitReplyPort TerminateThread st=0x%08lx", (unsigned long)st);
            if (srv2) CloseHandle(srv2);
        }
    }

    CloseHandle(ready);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--ktm-exit-child") == 0)
        return run_ktm_exit_child();

    test_base_get_named_object_directory();
    test_coremessaging_shutdown_bad_ptr();
    test_ktm_get_notification(argv[0]);
    test_alpc_lpc_terminate();

    if (g_fails == 0) {
        printf("TEST_H29_KTM_ALPC_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H29_KTM_ALPC_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
    return 1;
}
