/*
 * test_h24_unwind_b2_1440.c — Bug Hunt 24 Wave B2 regression tests.
 * Pins TerminateThread + SEH unwind safety for at_end=true UnwindUndo fixes across:
 *   1. httpapi (sync_op_undo: intrusive retire + abandoned sync op skipping)
 *   2. winmm_mci (wait_undo: intrusive Device::next_orphan + reap)
 *   3. winscard (undo_scard_wait: intrusive g_retired_contexts + reap)
 *   4. wldap32 (excl_undo / session_exclusive_unwind: deferred TLS/SASL/buffer cleanup)
 *   5. wnf (watcher_ended: no thread spawn under TerminateThread + clean restart)
 *   6. user32_hooks + user32_window (on_sent + wev_sync_drop SEH & TerminateThread)
 *   7. etw (proc_undo: deferred clear_consumer_slot_locked + reap)
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#include <evntprov.h>
#include <evntrace.h>
#include <evntcons.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define EXC_H24_B2 0xE024B201u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK b2_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H24_B2)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

/* =========================================================================
 * 1. httpapi: TerminateThread on sync HttpReceiveHttpRequest + subsequent recv
 * ========================================================================= */
typedef struct { USHORT Major; USHORT Minor; } HTTP_VER_;
typedef ULONG (WINAPI *fn_HttpInitialize)(HTTP_VER_, ULONG, PVOID);
typedef ULONG (WINAPI *fn_HttpTerminate)(ULONG, PVOID);
typedef ULONG (WINAPI *fn_HttpCreateHttpHandle)(PHANDLE, ULONG);
typedef ULONG (WINAPI *fn_HttpAddUrl)(HANDLE, LPCWSTR, PVOID);
typedef ULONG (WINAPI *fn_HttpRemoveUrl)(HANDLE, LPCWSTR);
typedef ULONG (WINAPI *fn_HttpReceiveHttpRequest)(HANDLE, ULONGLONG, ULONG, PVOID, ULONG, PULONG, LPOVERLAPPED);

static fn_HttpReceiveHttpRequest g_http_recv;

typedef struct {
    HANDLE queue;
    HANDLE started;
} HttpWaitArgs;

static DWORD WINAPI http_wait_proc(void *p)
{
    HttpWaitArgs *a = (HttpWaitArgs *)p;
    BYTE buf[4096];
    ULONG got = 0;
    SetEvent(a->started);
    g_http_recv(a->queue, 0, 0, buf, sizeof(buf), &got, NULL);
    return 0;
}

static void test_httpapi_term(void)
{
    HMODULE hmod = LoadLibraryA("httpapi.dll");
    CHECK(hmod != NULL, "LoadLibrary(httpapi.dll)");
    if (!hmod) return;
    fn_HttpInitialize pInit = (fn_HttpInitialize)(void *)GetProcAddress(hmod, "HttpInitialize");
    fn_HttpTerminate pTerm = (fn_HttpTerminate)(void *)GetProcAddress(hmod, "HttpTerminate");
    fn_HttpCreateHttpHandle pCreate = (fn_HttpCreateHttpHandle)(void *)GetProcAddress(hmod, "HttpCreateHttpHandle");
    fn_HttpAddUrl pAddUrl = (fn_HttpAddUrl)(void *)GetProcAddress(hmod, "HttpAddUrl");
    fn_HttpRemoveUrl pRemUrl = (fn_HttpRemoveUrl)(void *)GetProcAddress(hmod, "HttpRemoveUrl");
    g_http_recv = (fn_HttpReceiveHttpRequest)(void *)GetProcAddress(hmod, "HttpReceiveHttpRequest");
    CHECK(pInit && pTerm && pCreate && pAddUrl && pRemUrl && g_http_recv, "httpapi exports");
    if (!pInit || !pTerm || !pCreate || !pAddUrl || !pRemUrl || !g_http_recv) return;

    HTTP_VER_ ver = { 1, 0 };
    CHECK(pInit(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL) == NO_ERROR, "HttpInitialize");

    HANDLE q = NULL;
    CHECK(pCreate(&q, 0) == NO_ERROR && q != NULL, "HttpCreateHttpHandle");
    if (!q) { pTerm(1, NULL); return; }

    /* Bind an ephemeral loopback port */
    WCHAR url[128];
    USHORT port = 0;
    ULONG add_rc = ERROR_ACCESS_DENIED;
    for (USHORT p = 41820; p < 41920; p++) {
        swprintf(url, 128, L"http://127.0.0.1:%u/h24b2/", (unsigned)p);
        add_rc = pAddUrl(q, url, NULL);
        if (add_rc == NO_ERROR) { port = p; break; }
    }
    CHECK(add_rc == NO_ERROR && port != 0, "HttpAddUrl rc=%lu", (unsigned long)add_rc);

    /* Spawn 2 sync waiters and TerminateThread them while blocked in wait_sync_op_unlock */
    for (int i = 0; i < 2; i++) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HttpWaitArgs a = { q, ev };
        HANDLE th = CreateThread(NULL, 0, http_wait_proc, &a, 0, NULL);
        CHECK(th != NULL, "CreateThread http_wait %d", i);
        if (th) {
            WaitForSingleObject(ev, 1000);
            Sleep(25);
            CHECK(TerminateThread(th, 0xB201u), "TerminateThread http_wait %d", i);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "http_wait %d terminated", i);
            CloseHandle(th);
        }
        CloseHandle(ev);
    }

    /* Now send a real HTTP request and verify a clean waiter receives it past abandoned ops */
    if (port) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(port);
        if (s != INVALID_SOCKET && connect(s, (struct sockaddr *)&sin, sizeof(sin)) == 0) {
            const char *req = "GET /h24b2/ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
            send(s, req, (int)strlen(req), 0);
            BYTE rbuf[4096];
            ULONG rgot = 0;
            ULONG rrc = g_http_recv(q, 0, 0, rbuf, sizeof(rbuf), &rgot, NULL);
            CHECK(rrc == NO_ERROR && rgot > 0, "clean HttpReceiveHttpRequest after term rc=%lu got=%lu",
                  (unsigned long)rrc, (unsigned long)rgot);
        }
        if (s != INVALID_SOCKET) closesocket(s);
        pRemUrl(q, url);
    }
    CloseHandle(q);
    pTerm(1, NULL);
}

/* =========================================================================
 * 2. winmm_mci: TerminateThread on "play ... wait" after close -> intrusive orphan
 * ========================================================================= */
static DWORD WINAPI mci_play_wait_proc(void *p)
{
    HANDLE ev = (HANDLE)p;
    SetEvent(ev);
    mciSendStringW(L"play h24b2wav wait", NULL, 0, NULL);
    return 0;
}

static void test_winmm_mci_orphan(void)
{
    WCHAR tdir[MAX_PATH], wav_path[MAX_PATH], cmd[MAX_PATH + 64];
    DWORD n = GetTempPathW(MAX_PATH, tdir);
    if (!n || n >= MAX_PATH - 32) return;
    swprintf(wav_path, MAX_PATH, L"%sh24_b2_%lu.wav", tdir, (unsigned long)GetCurrentProcessId());

    /* Write a 0.5 s silent 8000 Hz 8-bit mono PCM WAV (4000 bytes data) */
    const DWORD data_sz = 4000;
    BYTE hdr[44];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr + 0, "RIFF", 4);
    *(DWORD *)(hdr + 4) = 36 + data_sz;
    memcpy(hdr + 8, "WAVEfmt ", 8);
    *(DWORD *)(hdr + 16) = 16;
    *(WORD  *)(hdr + 20) = 1; /* PCM */
    *(WORD  *)(hdr + 22) = 1; /* mono */
    *(DWORD *)(hdr + 24) = 8000;
    *(DWORD *)(hdr + 28) = 8000;
    *(WORD  *)(hdr + 32) = 1;
    *(WORD  *)(hdr + 34) = 8;
    memcpy(hdr + 36, "data", 4);
    *(DWORD *)(hdr + 40) = data_sz;

    HANDLE hf = CreateFileW(wav_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp wav");
    if (hf == INVALID_HANDLE_VALUE) return;
    BYTE silence[4000];
    memset(silence, 0x80, sizeof(silence));
    DWORD wr = 0;
    WriteFile(hf, hdr, sizeof(hdr), &wr, NULL);
    WriteFile(hf, silence, sizeof(silence), &wr, NULL);
    CloseHandle(hf);

    swprintf(cmd, MAX_PATH + 64, L"open \"%s\" type waveaudio alias h24b2wav", wav_path);
    MCIERROR err = mciSendStringW(cmd, NULL, 0, NULL);
    CHECK(err == 0, "mci open wav err=%lu", (unsigned long)err);
    if (err == 0) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, mci_play_wait_proc, ev, 0, NULL);
        CHECK(th != NULL, "CreateThread mci_play_wait");
        if (th) {
            WaitForSingleObject(ev, 1000);
            Sleep(40);
            /* Close device while waiter is active (sets dev->closed=true), then TerminateThread waiter */
            mciSendStringW(L"close h24b2wav", NULL, 0, NULL);
            CHECK(TerminateThread(th, 0xB202u), "TerminateThread mci_play_wait");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "mci_play_wait terminated");
            CloseHandle(th);
        }
        CloseHandle(ev);
        /* Trigger reap() of intrusive closed_orphans list */
        MCIERROR err2 = mciSendStringW(L"open new type waveaudio alias h24b2reap", NULL, 0, NULL);
        CHECK(err2 == 0, "mci open after orphan err=%lu", (unsigned long)err2);
        if (err2 == 0) mciSendStringW(L"close h24b2reap", NULL, 0, NULL);
    }
    DeleteFileW(wav_path);
}

/* =========================================================================
 * 3. winscard: SuspendThread + SCardReleaseContext + TerminateThread -> retired ctx
 * ========================================================================= */
typedef struct {
    LPCWSTR szReader;
    void *pvUserData;
    DWORD dwCurrentState;
    DWORD dwEventState;
    DWORD cbAtr;
    BYTE rgbAtr[36];
} SCARD_RS_W_;

typedef LONG (WINAPI *fn_SCardEstablishContext)(DWORD, LPCVOID, LPCVOID, ULONG_PTR *);
typedef LONG (WINAPI *fn_SCardReleaseContext)(ULONG_PTR);
typedef LONG (WINAPI *fn_SCardGetStatusChangeW)(ULONG_PTR, DWORD, SCARD_RS_W_ *, DWORD);

static fn_SCardGetStatusChangeW g_scard_wait;

typedef struct {
    ULONG_PTR ctx;
    DWORD cur_state;
    HANDLE started;
} ScardWaitArgs;

static DWORD WINAPI scard_wait_proc(void *p)
{
    ScardWaitArgs *a = (ScardWaitArgs *)p;
    SCARD_RS_W_ rs;
    memset(&rs, 0, sizeof(rs));
    rs.szReader = L"\\\\?PnP?\\Notification";
    rs.dwCurrentState = a->cur_state;
    SetEvent(a->started);
    g_scard_wait(a->ctx, INFINITE, &rs, 1);
    return 0;
}

static void test_winscard_term(void)
{
    HMODULE hmod = LoadLibraryA("winscard.dll");
    CHECK(hmod != NULL, "LoadLibrary(winscard.dll)");
    if (!hmod) return;
    fn_SCardEstablishContext pEst = (fn_SCardEstablishContext)(void *)GetProcAddress(hmod, "SCardEstablishContext");
    fn_SCardReleaseContext pRel = (fn_SCardReleaseContext)(void *)GetProcAddress(hmod, "SCardReleaseContext");
    g_scard_wait = (fn_SCardGetStatusChangeW)(void *)GetProcAddress(hmod, "SCardGetStatusChangeW");
    CHECK(pEst && pRel && g_scard_wait, "winscard exports");
    if (!pEst || !pRel || !g_scard_wait) return;

    ULONG_PTR ctx = 0;
    CHECK(pEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &ctx) == 0 && ctx != 0, "SCardEstablishContext");
    if (!ctx) return;

    /* Probe current PnP state so the blocking call actually sleeps */
    SCARD_RS_W_ probe;
    memset(&probe, 0, sizeof(probe));
    probe.szReader = L"\\\\?PnP?\\Notification";
    probe.dwCurrentState = 0; /* SCARD_STATE_UNAWARE */
    LONG rc = g_scard_wait(ctx, 0, &probe, 1);
    CHECK(rc == 0, "SCardGetStatusChangeW initial probe rc=0x%lx", (unsigned long)rc);

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ScardWaitArgs a = { ctx, probe.dwEventState & ~0x0002u /* clear CHANGED */, ev };
    HANDLE th = CreateThread(NULL, 0, scard_wait_proc, &a, 0, NULL);
    CHECK(th != NULL, "CreateThread scard_wait");
    if (th) {
        WaitForSingleObject(ev, 1000);
        Sleep(30);
        /* Suspend waiter while ctx->waiting == 1, release ctx (alive=false), then TerminateThread
         * so undo_scard_wait hits (!ctx->alive && ctx->waiting == 0 && tt_unwind_ending). */
        SuspendThread(th);
        CHECK(pRel(ctx) == 0, "SCardReleaseContext while waiter suspended");
        CHECK(TerminateThread(th, 0xB203u), "TerminateThread scard_wait");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "scard_wait terminated");
        CloseHandle(th);
    }
    CloseHandle(ev);

    /* Establish & release a fresh context to trigger reap_retired_contexts() */
    ULONG_PTR ctx2 = 0;
    CHECK(pEst(0, NULL, NULL, &ctx2) == 0 && ctx2 != 0, "SCardEstablishContext after term");
    if (ctx2) CHECK(pRel(ctx2) == 0, "SCardReleaseContext after term");
}

/* =========================================================================
 * 4. wldap32: TerminateThread during StartTLS handshake -> excl_undo safe
 * ========================================================================= */
typedef void *(__cdecl *fn_ldap_initW)(WCHAR *, ULONG);
typedef ULONG (__cdecl *fn_ldap_set_optionW)(void *, int, const void *);
typedef ULONG (__cdecl *fn_ldap_connect)(void *, void *);
typedef ULONG (__cdecl *fn_ldap_start_tls_sW)(void *, ULONG *, void **, void **, void **);
typedef ULONG (__cdecl *fn_ldap_unbind)(void *);

static fn_ldap_start_tls_sW g_ldap_start_tls;

typedef struct {
    SOCKET lsock;
    HANDLE replied;
    HANDLE stop;
} LdapSrvArgs;

static DWORD WINAPI fake_ldap_srv(void *p)
{
    LdapSrvArgs *a = (LdapSrvArgs *)p;
    SOCKET c = accept(a->lsock, NULL, NULL);
    if (c != INVALID_SOCKET) {
        char buf[512];
        int n = recv(c, buf, sizeof(buf), 0);
        if (n > 0) {
            /* Minimal LDAPv3 ExtendedResponse (msgid=1, resultCode=0 success) */
            static const unsigned char resp[] = {
                0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07,
                0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
            };
            send(c, (const char *)resp, (int)sizeof(resp), 0);
            SetEvent(a->replied);
            /* Stall TLS handshake until main thread finishes TerminateThread */
            WaitForSingleObject(a->stop, 2000);
        }
        closesocket(c);
    }
    return 0;
}

static DWORD WINAPI ldap_tls_proc(void *p)
{
    g_ldap_start_tls(p, NULL, NULL, NULL, NULL);
    return 0;
}

static void test_wldap32_term(void)
{
    HMODULE hmod = LoadLibraryA("wldap32.dll");
    CHECK(hmod != NULL, "LoadLibrary(wldap32.dll)");
    if (!hmod) return;
    fn_ldap_initW pInit = (fn_ldap_initW)(void *)GetProcAddress(hmod, "ldap_initW");
    fn_ldap_set_optionW pSetOpt = (fn_ldap_set_optionW)(void *)GetProcAddress(hmod, "ldap_set_optionW");
    fn_ldap_connect pConn = (fn_ldap_connect)(void *)GetProcAddress(hmod, "ldap_connect");
    g_ldap_start_tls = (fn_ldap_start_tls_sW)(void *)GetProcAddress(hmod, "ldap_start_tls_sW");
    fn_ldap_unbind pUnbind = (fn_ldap_unbind)(void *)GetProcAddress(hmod, "ldap_unbind");
    CHECK(pInit && pSetOpt && pConn && g_ldap_start_tls && pUnbind, "wldap32 exports");
    if (!pInit || !pSetOpt || !pConn || !g_ldap_start_tls || !pUnbind) return;

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    int slen = sizeof(sin);
    CHECK(ls != INVALID_SOCKET && bind(ls, (struct sockaddr *)&sin, sizeof(sin)) == 0 &&
          listen(ls, 2) == 0 && getsockname(ls, (struct sockaddr *)&sin, &slen) == 0,
          "fake ldap listener");
    if (ls == INVALID_SOCKET) return;
    USHORT port = ntohs(sin.sin_port);

    HANDLE replied = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    LdapSrvArgs sa = { ls, replied, stop };
    HANDLE sth = CreateThread(NULL, 0, fake_ldap_srv, &sa, 0, NULL);

    WCHAR host[] = L"127.0.0.1";
    void *ld = pInit(host, port);
    CHECK(ld != NULL, "ldap_initW");
    if (ld) {
        ULONG ver = 3;
        pSetOpt(ld, 0x11 /* LDAP_OPT_PROTOCOL_VERSION */, &ver);
        CHECK(pConn(ld, NULL) == 0, "ldap_connect");
        HANDLE th = CreateThread(NULL, 0, ldap_tls_proc, ld, 0, NULL);
        CHECK(th != NULL, "CreateThread ldap_tls");
        if (th) {
            CHECK(WaitForSingleObject(replied, 2000) == WAIT_OBJECT_0, "fake ldap StartTLS reply");
            Sleep(30);
            CHECK(TerminateThread(th, 0xB204u), "TerminateThread ldap_tls");
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "ldap_tls terminated");
            CloseHandle(th);
        }
        /* Session exclusive must be released & marked dead (no hang on subsequent StartTLS / unbind) */
        ULONG rc2 = g_ldap_start_tls(ld, NULL, NULL, NULL, NULL);
        CHECK(rc2 != 0, "ldap_start_tls after term fails cleanly rc=%lu", (unsigned long)rc2);
        CHECK(pUnbind(ld) == 0, "ldap_unbind after term");
    }
    SetEvent(stop);
    if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
    closesocket(ls);
    CloseHandle(replied);
    CloseHandle(stop);
}

/* =========================================================================
 * 5. wnf: TerminateThread on watcher thread -> no thread spawn in at_end, clean restart
 * ========================================================================= */
typedef LONG (WINAPI *fn_RtlSubscribeWnf)(void **, uint64_t, ULONG, void *, void *, const void *, ULONG, ULONG);
typedef LONG (WINAPI *fn_RtlUnsubscribeWnf)(void *);

static volatile LONG g_wnf_tid = 0;
static HANDLE g_wnf_in_cb = NULL;
static HANDLE g_wnf_restarted = NULL;

static LONG WINAPI wnf_block_cb(uint64_t st, ULONG stamp, const void *tp, void *ctx, const void *buf, ULONG sz)
{
    (void)st; (void)stamp; (void)tp; (void)buf; (void)sz;
    if (ctx == (void *)1) {
        InterlockedExchange(&g_wnf_tid, (LONG)GetCurrentThreadId());
        SetEvent(g_wnf_in_cb);
        Sleep(INFINITE);
    } else if (ctx == (void *)2) {
        SetEvent(g_wnf_restarted);
    }
    return 0;
}

static void test_wnf_term(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlSubscribeWnf pSub = (fn_RtlSubscribeWnf)(void *)GetProcAddress(nt, "RtlSubscribeWnfStateChangeNotification");
    fn_RtlUnsubscribeWnf pUnsub = (fn_RtlUnsubscribeWnf)(void *)GetProcAddress(nt, "RtlUnsubscribeWnfNotificationWaitForCompletion");
    CHECK(pSub && pUnsub, "wnf exports");
    if (!pSub || !pUnsub) return;

    g_wnf_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_wnf_restarted = CreateEventW(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_wnf_tid, 0);

    void *sub1 = NULL;
    LONG st = pSub(&sub1, 0x0D83063EA3BC7875ULL, 12345, (void *)wnf_block_cb, (void *)1, NULL, 0, 0);
    CHECK(st == 0 && sub1 != NULL, "wnf sub1 st=0x%lx", (unsigned long)st);
    if (st == 0 && sub1) {
        CHECK(WaitForSingleObject(g_wnf_in_cb, 2000) == WAIT_OBJECT_0, "wnf watcher entered cb");
        DWORD wtid = (DWORD)InterlockedCompareExchange(&g_wnf_tid, 0, 0);
        HANDLE hw = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, wtid);
        CHECK(hw != NULL, "OpenThread wnf watcher tid=%lu", (unsigned long)wtid);
        if (hw) {
            CHECK(TerminateThread(hw, 0xB205u), "TerminateThread wnf watcher");
            CHECK(WaitForSingleObject(hw, 2000) == WAIT_OBJECT_0, "wnf watcher terminated");
            CloseHandle(hw);
        }
        /* Unsubscribe must NOT hang waiting for terminated watcher's running callback */
        CHECK(pUnsub(sub1) == 0, "wnf unsub1 after term");

        /* A subsequent subscribe must cleanly restart the watcher on a clean thread */
        void *sub2 = NULL;
        LONG st2 = pSub(&sub2, 0x0D83063EA3BC7875ULL, 12345, (void *)wnf_block_cb, (void *)2, NULL, 0, 0);
        CHECK(st2 == 0 && sub2 != NULL, "wnf sub2 restart st=0x%lx", (unsigned long)st2);
        if (st2 == 0 && sub2) {
            CHECK(WaitForSingleObject(g_wnf_restarted, 2000) == WAIT_OBJECT_0, "wnf watcher restarted");
            CHECK(pUnsub(sub2) == 0, "wnf unsub2");
        }
    }
    CloseHandle(g_wnf_in_cb);
    CloseHandle(g_wnf_restarted);
}

/* =========================================================================
 * 6. user32_window (wev_sync_drop SEH + TerminateThread) & user32_hooks (on_sent)
 * ========================================================================= */
static volatile LONG g_wev_mode = 0; /* 1 = raise SEH, 2 = sleep for TerminateThread */
static HANDLE g_wev_entered = NULL;

static void CALLBACK b2_wev_cb(HWINEVENTHOOK h, DWORD ev, HWND hwnd, LONG obj, LONG child, DWORD tid, DWORD t)
{
    (void)h; (void)ev; (void)hwnd; (void)obj; (void)child; (void)tid; (void)t;
    LONG m = InterlockedCompareExchange(&g_wev_mode, 0, 0);
    if (m == 1) {
        InterlockedExchange(&g_wev_mode, 0);
        RaiseException(EXC_H24_B2, 0, 0, NULL);
    } else if (m == 2) {
        SetEvent(g_wev_entered);
        Sleep(INFINITE);
    }
}

static DWORD WINAPI wev_worker_proc(void *p)
{
    (void)p;
    HWND w = CreateWindowExW(0, L"STATIC", L"b2term", WS_POPUP, 0, 0, 8, 8, NULL, NULL, NULL, NULL);
    if (w) DestroyWindow(w);
    return 0;
}

static HANDLE g_ll_ready = NULL;
static HANDLE g_ll_entered = NULL;
static HANDLE g_ll_release = NULL;
static volatile LONG g_ll_quit = 0;

static LRESULT CALLBACK b2_ll_kbd_cb(int code, WPARAM wp, LPARAM lp)
{
    if (code >= 0) {
        SetEvent(g_ll_entered);
        WaitForSingleObject(g_ll_release, 2000);
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static DWORD WINAPI ll_owner_proc(void *p)
{
    (void)p;
    HHOOK hk = SetWindowsHookExW(WH_KEYBOARD_LL, b2_ll_kbd_cb, GetModuleHandleW(NULL), 0);
    SetEvent(g_ll_ready);
    if (!hk) return 1;
    MSG msg;
    while (!InterlockedCompareExchange(&g_ll_quit, 0, 0)) {
        if (MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT) == WAIT_OBJECT_0) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    UnhookWindowsHookEx(hk);
    return 0;
}

static DWORD WINAPI ll_sender_proc(void *p)
{
    (void)p;
    INPUT in;
    memset(&in, 0, sizeof(in));
    in.type = INPUT_KEYBOARD;
    in.ki.wVk = VK_F24;
    SendInput(1, &in, sizeof(in));
    return 0;
}

static void test_user32_unwind(void)
{
    /* 6a: user32_window wev_sync_drop on SEH unwind & TerminateThread */
    g_wev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    HWINEVENTHOOK wh = SetWinEventHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_CREATE, GetModuleHandleW(NULL),
                                       b2_wev_cb, GetCurrentProcessId(), 0, WINEVENT_INCONTEXT);
    CHECK(wh != NULL, "SetWinEventHook WINEVENT_INCONTEXT");
    if (wh) {
        int caught = 0;
        InterlockedExchange(&g_wev_mode, 1);
        g_seh_tid = GetCurrentThreadId();
        if (!setjmp(g_seh_jb)) {
            InterlockedExchange(&g_seh_armed, 1);
            HWND w = CreateWindowExW(0, L"STATIC", L"b2seh", WS_POPUP, 0, 0, 8, 8, NULL, NULL, NULL, NULL);
            if (w) DestroyWindow(w);
        } else {
            caught = 1;
        }
        InterlockedExchange(&g_seh_armed, 0);
        CHECK(caught == 1, "wev_sync_drop SEH unwind caught");

        /* TerminateThread inside in-context WinEvent callback */
        InterlockedExchange(&g_wev_mode, 2);
        HANDLE wt = CreateThread(NULL, 0, wev_worker_proc, NULL, 0, NULL);
        CHECK(wt != NULL, "CreateThread wev_worker");
        if (wt) {
            CHECK(WaitForSingleObject(g_wev_entered, 2000) == WAIT_OBJECT_0, "wev_worker entered cb");
            CHECK(TerminateThread(wt, 0xB206u), "TerminateThread wev_worker");
            CHECK(WaitForSingleObject(wt, 2000) == WAIT_OBJECT_0, "wev_worker terminated");
            CloseHandle(wt);
        }
        InterlockedExchange(&g_wev_mode, 0);
        UnhookWinEvent(wh);
    }
    CloseHandle(g_wev_entered);

    /* 6b: user32_hooks WH_KEYBOARD_LL on_sent TerminateThread */
    g_ll_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ll_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ll_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_ll_quit, 0);

    HANDLE owner = CreateThread(NULL, 0, ll_owner_proc, NULL, 0, NULL);
    CHECK(owner != NULL, "CreateThread ll_owner");
    if (owner) {
        WaitForSingleObject(g_ll_ready, 2000);
        HANDLE sender = CreateThread(NULL, 0, ll_sender_proc, NULL, 0, NULL);
        CHECK(sender != NULL, "CreateThread ll_sender");
        if (sender) {
            if (WaitForSingleObject(g_ll_entered, 1500) == WAIT_OBJECT_0) {
                CHECK(TerminateThread(sender, 0xB207u), "TerminateThread ll_sender");
                CHECK(WaitForSingleObject(sender, 2000) == WAIT_OBJECT_0, "ll_sender terminated");
            } else {
                WaitForSingleObject(sender, 1000);
            }
            CloseHandle(sender);
        }
        SetEvent(g_ll_release);
        InterlockedExchange(&g_ll_quit, 1);
        WaitForSingleObject(owner, 2000);
        CloseHandle(owner);
    }
    CloseHandle(g_ll_ready);
    CloseHandle(g_ll_entered);
    CloseHandle(g_ll_release);
}

/* =========================================================================
 * 7. etw: TerminateThread on ProcessTrace after CloseTrace -> deferred slot clear
 * ========================================================================= */
static HANDLE g_etw_in_cb = NULL;

static ULONG WINAPI etw_buf_cb(PEVENT_TRACE_LOGFILEW lf)
{
    (void)lf;
    SetEvent(g_etw_in_cb);
    Sleep(INFINITE);
    return TRUE;
}

static void WINAPI etw_ev_cb(PEVENT_RECORD rec)
{
    (void)rec;
}

static DWORD WINAPI etw_proc_thread(void *p)
{
    TRACEHANDLE h = *(TRACEHANDLE *)p;
    ProcessTrace(&h, 1, NULL, NULL);
    return 0;
}

static void test_etw_term(void)
{
    static const WCHAR sess_name[] = L"H24B2EtwSess";
    size_t props_sz = sizeof(EVENT_TRACE_PROPERTIES) + 256;
    EVENT_TRACE_PROPERTIES *props = (EVENT_TRACE_PROPERTIES *)calloc(1, props_sz);
    CHECK(props != NULL, "alloc etw props");
    if (!props) return;
    props->Wnode.BufferSize = (ULONG)props_sz;
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    TRACEHANDLE hSess = 0;
    ULONG rc = StartTraceW(&hSess, sess_name, props);
    CHECK(rc == ERROR_SUCCESS && hSess != 0, "StartTraceW rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS) {
        EVENT_TRACE_LOGFILEW lf;
        memset(&lf, 0, sizeof(lf));
        lf.LoggerName = (LPWSTR)sess_name;
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.BufferCallback = etw_buf_cb;
        lf.EventRecordCallback = etw_ev_cb;
        TRACEHANDLE hTrace = OpenTraceW(&lf);
        CHECK(hTrace != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW");
        if (hTrace != INVALID_PROCESSTRACE_HANDLE) {
            g_etw_in_cb = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE th = CreateThread(NULL, 0, etw_proc_thread, &hTrace, 0, NULL);
            CHECK(th != NULL, "CreateThread etw_proc");
            if (th) {
                /* Wait briefly so ProcessTrace pins c->in_process++ and enters real-time loop/cb */
                WaitForSingleObject(g_etw_in_cb, 150);
                SuspendThread(th);
                ULONG crc = CloseTrace(hTrace);
                CHECK(crc == ERROR_SUCCESS || crc == ERROR_CTX_CLOSE_PENDING,
                      "CloseTrace while ProcessTrace pinned crc=%lu", (unsigned long)crc);
                CHECK(TerminateThread(th, 0xB208u), "TerminateThread etw_proc");
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "etw_proc terminated");
                CloseHandle(th);
            }
            CloseHandle(g_etw_in_cb);

            /* Re-open & close a fresh consumer to exercise reap_consumer_slots_locked() */
            TRACEHANDLE hTrace2 = OpenTraceW(&lf);
            CHECK(hTrace2 != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW after term");
            if (hTrace2 != INVALID_PROCESSTRACE_HANDLE)
                CHECK(CloseTrace(hTrace2) == ERROR_SUCCESS, "CloseTrace after term");
        }
        ControlTraceW(hSess, sess_name, props, EVENT_TRACE_CONTROL_STOP);
    }
    free(props);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    PVOID veh = AddVectoredExceptionHandler(1, b2_veh);

    test_httpapi_term();
    test_winmm_mci_orphan();
    test_winscard_term();
    test_wldap32_term();
    test_wnf_term();
    test_user32_unwind();
    test_etw_term();

    if (veh) RemoveVectoredExceptionHandler(veh);
    WSACleanup();

    if (g_fails) {
        printf("TEST_H24_UNWIND_B2_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H24_UNWIND_B2_1440 OK (%d checks)\n", g_checks);
    return 0;
}
