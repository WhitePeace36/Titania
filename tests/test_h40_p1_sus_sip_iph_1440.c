/*
 * Regression tests for H40-P1-SUS-SIP-IPH:
 *   H40-CORE-01: tt_cond_clockwait / tt_cond_wait_look arm tt_blocked_futex so suspend_handler relays
 *                single-waiter pthread_cond_signal wakes if a woken waiter is suspended or terminated.
 *   H40-SEC-05:  CryptSIPGetCaps pCaps RW->RO zero-clobber + CryptSIPGetCaps/CryptSIPGetSealedDigest
 *                (and CryptSIPLoad failure) zero LoadLibraryW refcount leak + custom callback GetLastError parity.
 *   H40-I386-05: iphlpapi MIB table exports allocate from guest heap (<= lpMaximumApplicationAddress on i386)
 *                and free cleanly via FreeMibTable.
 *   H40-DLK-02:  tt_flock_unlock_ns retries flock(fd, LOCK_UN) on EINTR without leaking cross-OFD flocks
 *                under heavy SIG_SUSPEND signal delivery.
 */
#define _CRT_SECURE_NO_WARNINGS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " #cond " -- ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef LONG (WINAPI *fn_RegionTest)(int, DWORD);

/* ==================== H40-CORE-01: condvar tt_blocked_futex relay ==================== */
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
} H40_PORT_MESSAGE;

typedef struct {
    H40_PORT_MESSAGE hdr;
    BYTE body[64];
} H40_PORT_BUF;

typedef NTSTATUS (WINAPI *fn_AlpcCreatePort)(HANDLE *, OBJECT_ATTRIBUTES *, void *);
typedef NTSTATUS (WINAPI *fn_AlpcConnectPort)(HANDLE *, UNICODE_STRING *, OBJECT_ATTRIBUTES *, void *, DWORD, void *, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *fn_AlpcAcceptConnectPort)(HANDLE *, HANDLE, DWORD, void *, void *, void *, void *, void *, BOOLEAN);
typedef NTSTATUS (WINAPI *fn_AlpcSWR)(HANDLE, DWORD, void *, void *, void *, SIZE_T *, void *, LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *fn_AlpcDisc)(HANDLE, ULONG);

typedef struct {
    HANDLE port;
    fn_AlpcSWR pSWR;
    volatile LONG waiting;
    volatile LONG received;
    volatile LONG stop;
    HANDLE recv_ev;
} alpc_waiter_t;

static DWORD WINAPI alpc_recv_worker(void *p)
{
    alpc_waiter_t *w = (alpc_waiter_t *)p;
    H40_PORT_BUF buf;
    while (!InterlockedCompareExchange(&w->stop, 0, 0)) {
        memset(&buf, 0, sizeof buf);
        SIZE_T sz = sizeof buf;
        LARGE_INTEGER to;
        to.QuadPart = -20000000LL; /* 2 s relative timeout */
        InterlockedIncrement(&w->waiting);
        NTSTATUS st = w->pSWR(w->port, 0, NULL, NULL, &buf.hdr, &sz, NULL, &to);
        InterlockedDecrement(&w->waiting);
        if (st == 0 && buf.hdr.u1.s1.DataLength > 0) {
            InterlockedIncrement(&w->received);
            if (w->recv_ev) SetEvent(w->recv_ev);
        } else if (st != (NTSTATUS)0x00000102L /* STATUS_TIMEOUT */) {
            break;
        }
    }
    return 0;
}

typedef struct {
    HANDLE srv_port;
    HANDLE comm_port;
    fn_AlpcSWR pSWR;
    fn_AlpcAcceptConnectPort pAcc;
    HANDLE ready_ev;
} alpc_accept_ctx_t;

static DWORD WINAPI alpc_accept_worker(void *p)
{
    alpc_accept_ctx_t *a = (alpc_accept_ctx_t *)p;
    H40_PORT_BUF req;
    memset(&req, 0, sizeof req);
    SIZE_T sz = sizeof req;
    SetEvent(a->ready_ev);
    if (a->pSWR(a->srv_port, 0, NULL, NULL, &req.hdr, &sz, NULL, NULL) != 0) return 1;
    a->pAcc(&a->comm_port, a->srv_port, 0, NULL, NULL, (void *)(uintptr_t)0x1234, &req.hdr, NULL, TRUE);
    return 0;
}

static void test_h40_core_01_cond_futex_relay(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_AlpcCreatePort pCreate = (fn_AlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    fn_AlpcConnectPort pConn = (fn_AlpcConnectPort)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    fn_AlpcAcceptConnectPort pAcc = (fn_AlpcAcceptConnectPort)(void *)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    fn_AlpcSWR pSWR = (fn_AlpcSWR)(void *)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    fn_AlpcDisc pDisc = (fn_AlpcDisc)(void *)GetProcAddress(nt, "NtAlpcDisconnectPort");
    CHECK(pCreate && pConn && pAcc && pSWR && pDisc, "CORE-01: resolve ALPC exports");
    if (!pCreate || !pConn || !pAcc || !pSWR || !pDisc) return;

    WCHAR pname_buf[64];
    swprintf(pname_buf, 64, L"\\RPC Control\\H40Core01_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING pname;
    pname.Buffer = pname_buf;
    pname.Length = (USHORT)(wcslen(pname_buf) * 2);
    pname.MaximumLength = pname.Length + 2;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &pname, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE srv_port = NULL;
    CHECK(pCreate(&srv_port, &oa, NULL) == 0 && srv_port, "CORE-01: NtAlpcCreatePort");
    if (!srv_port) return;

    alpc_accept_ctx_t actx = { srv_port, NULL, pSWR, pAcc, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE ath = CreateThread(NULL, 0, alpc_accept_worker, &actx, 0, NULL);
    WaitForSingleObject(actx.ready_ev, 5000);

    HANDLE cli_port = NULL;
    CHECK(pConn(&cli_port, &pname, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && cli_port,
          "CORE-01: NtAlpcConnectPort");
    WaitForSingleObject(ath, 5000);
    CloseHandle(ath);
    CloseHandle(actx.ready_ev);
    if (!cli_port || !actx.comm_port) {
        if (cli_port) CloseHandle(cli_port);
        if (actx.comm_port) CloseHandle(actx.comm_port);
        CloseHandle(srv_port);
        return;
    }

    /* Phase 1: Two ALPC waiters on srv_port (tt_cond_wait_look); suspend one waiter right as
     * pthread_cond_signal wakes a single waiter -> other waiter must never be stranded. */
    HANDLE recv_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    alpc_waiter_t st = { srv_port, pSWR, 0, 0, 0, recv_ev };
    HANDLE w1 = CreateThread(NULL, 0, alpc_recv_worker, &st, 0, NULL);
    HANDLE w2 = CreateThread(NULL, 0, alpc_recv_worker, &st, 0, NULL);
    CHECK(w1 && w2, "CORE-01: spawn waiters");
    if (w1 && w2) {
        for (int i = 0; i < 200 && InterlockedCompareExchange(&st.waiting, 0, 0) < 2; i++) Sleep(1);
        Sleep(10);

        int delivered = 0;
        for (int round = 0; round < 16; round++) {
            HANDLE victim = (round & 1) ? w2 : w1;
            ResetEvent(recv_ev);
            H40_PORT_BUF msg;
            memset(&msg, 0, sizeof msg);
            msg.hdr.u1.s1.DataLength = 4;
            msg.hdr.u1.s1.TotalLength = (USHORT)(sizeof(H40_PORT_MESSAGE) + 4);
            memcpy(msg.body, "PING", 4);
            /* Send single-waiter wake + suspend victim back-to-back */
            NTSTATUS sst = pSWR(cli_port, 0, &msg.hdr, NULL, NULL, NULL, NULL, NULL);
            CHECK(sst == 0, "CORE-01: send round %d st=0x%lx", round, (unsigned long)sst);
            DWORD sc = SuspendThread(victim);
            CHECK(sc != (DWORD)-1, "CORE-01: SuspendThread round %d", round);
            /* The non-suspended waiter must receive the message promptly (never stranded until 2s timeout).
             * If recv_ev didn't fire yet, check whether victim had already dequeued the message before
             * SuspendThread struck (inbox empty) vs message genuinely stranded in inbox (H40-CORE-01 bug). */
            DWORD wr = WaitForSingleObject(recv_ev, 500);
            if (wr != WAIT_OBJECT_0) {
                H40_PORT_BUF probe;
                memset(&probe, 0, sizeof probe);
                SIZE_T psz = sizeof probe;
                LARGE_INTEGER zero_to;
                zero_to.QuadPart = 0;
                NTSTATUS pst = pSWR(srv_port, 0, NULL, NULL, &probe.hdr, &psz, NULL, &zero_to);
                CHECK(pst != 0, "CORE-01: round %d message stranded in inbox while other waiter slept!", round);
                if (sc != (DWORD)-1) ResumeThread(victim);
                wr = WaitForSingleObject(recv_ev, 1000);
                CHECK(wr == WAIT_OBJECT_0, "CORE-01: round %d victim did not finish after resume (wr=%lu)", round, (unsigned long)wr);
            } else {
                if (sc != (DWORD)-1) ResumeThread(victim);
            }
            if (wr == WAIT_OBJECT_0) delivered++;
            /* Wait briefly for both waiters to settle back into wait */
            for (int i = 0; i < 50 && InterlockedCompareExchange(&st.waiting, 0, 0) < 2; i++) Sleep(1);
        }
        CHECK(delivered == 16, "CORE-01: phase 1 delivered=%d/16", delivered);

        InterlockedExchange(&st.stop, 1);
        /* Wake any sleeping waiter by sending 2 dummy msgs */
        for (int k = 0; k < 2; k++) {
            H40_PORT_BUF msg;
            memset(&msg, 0, sizeof msg);
            msg.hdr.u1.s1.DataLength = 1;
            msg.hdr.u1.s1.TotalLength = (USHORT)(sizeof(H40_PORT_MESSAGE) + 1);
            msg.body[0] = 'X';
            pSWR(cli_port, 0, &msg.hdr, NULL, NULL, NULL, NULL, NULL);
        }
        WaitForSingleObject(w1, 5000);
        WaitForSingleObject(w2, 5000);
    }
    if (w1) CloseHandle(w1);
    if (w2) CloseHandle(w2);

    /* Phase 2: Terminate one waiter right as pthread_cond_signal fires -> survivor receives promptly */
    int term_ok = 0;
    for (int round = 0; round < 8; round++) {
        ResetEvent(recv_ev);
        alpc_waiter_t st2 = { srv_port, pSWR, 0, 0, 0, recv_ev };
        HANDLE tw1 = CreateThread(NULL, 0, alpc_recv_worker, &st2, 0, NULL);
        HANDLE tw2 = CreateThread(NULL, 0, alpc_recv_worker, &st2, 0, NULL);
        if (!tw1 || !tw2) {
            if (tw1) { TerminateThread(tw1, 1); CloseHandle(tw1); }
            if (tw2) { TerminateThread(tw2, 1); CloseHandle(tw2); }
            break;
        }
        for (int i = 0; i < 200 && InterlockedCompareExchange(&st2.waiting, 0, 0) < 2; i++) Sleep(1);
        Sleep(5);

        H40_PORT_BUF msg;
        memset(&msg, 0, sizeof msg);
        msg.hdr.u1.s1.DataLength = 4;
        msg.hdr.u1.s1.TotalLength = (USHORT)(sizeof(H40_PORT_MESSAGE) + 4);
        memcpy(msg.body, "TERM", 4);
        pSWR(cli_port, 0, &msg.hdr, NULL, NULL, NULL, NULL, NULL);
        TerminateThread(tw1, 0x77);
        WaitForSingleObject(tw1, 5000);
        CloseHandle(tw1);

        DWORD wr = WaitForSingleObject(recv_ev, 500);
        if (wr != WAIT_OBJECT_0) {
            /* Only valid if tw1 already dequeued the message before TerminateThread killed it (inbox empty).
             * If the message is still sitting in srv_port's inbox while tw2 sleeps, the wake was stranded! */
            H40_PORT_BUF probe;
            memset(&probe, 0, sizeof probe);
            SIZE_T psz = sizeof probe;
            LARGE_INTEGER zero_to;
            zero_to.QuadPart = 0;
            NTSTATUS pst = pSWR(srv_port, 0, NULL, NULL, &probe.hdr, &psz, NULL, &zero_to);
            CHECK(pst != 0, "CORE-01: phase 2 round %d message stranded in inbox while survivor slept!", round);
            if (pst != 0) term_ok++;
        } else {
            term_ok++;
        }

        InterlockedExchange(&st2.stop, 1);
        pSWR(cli_port, 0, &msg.hdr, NULL, NULL, NULL, NULL, NULL);
        WaitForSingleObject(tw2, 5000);
        CloseHandle(tw2);
    }
    CHECK(term_ok == 8, "CORE-01: phase 2 delivered=%d/8", term_ok);

    CloseHandle(recv_ev);
    pDisc(cli_port, 0);
    CloseHandle(cli_port);
    CloseHandle(actx.comm_port);
    CloseHandle(srv_port);
}

/* ==================== H40-SEC-05: CryptSIP refcount leak & pCaps RW->RO ==================== */
#pragma pack(push, 8)
typedef struct {
    DWORD cbData;
    BYTE *pbData;
} SIP_BLOB_T_;

typedef struct {
    char *pszObjId;
    SIP_BLOB_T_ Parameters;
} SIP_ALGID_T_;

typedef struct {
    DWORD cbSize;
    GUID *pgSubjectType;
    HANDLE hFile;
    const WCHAR *pwsFileName;
    const WCHAR *pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    ULONG_PTR hProv;
    SIP_ALGID_T_ DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    void *psUnion;
    void *pClientData;
} SIP_SUBJECTINFO_T_;

typedef struct {
    DWORD cbSize;
    DWORD dwVersion;
    BOOL isMultiSign;
    DWORD dwFlags;
} SIP_CAP_SET_V3_T_;
#pragma pack(pop)

typedef BOOL (WINAPI *fn_SipCaps)(void *, SIP_CAP_SET_V3_T_ *);
typedef BOOL (WINAPI *fn_SipSealed)(void *, const BYTE *, DWORD, BYTE *, DWORD *);
typedef LONG (WINAPI *fn_RegCreateKeyExW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, void *, PHKEY, LPDWORD);
typedef LONG (WINAPI *fn_RegSetValueExW)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *fn_RegCloseKey)(HKEY);
typedef LONG (WINAPI *fn_RegDeleteKeyW)(HKEY, LPCWSTR);

static volatile LONG g_custom_caps_hits = 0;
static volatile LONG g_custom_sealed_hits = 0;

__declspec(dllexport) BOOL WINAPI H40TestCustomGetCaps(SIP_SUBJECTINFO_T_ *si, SIP_CAP_SET_V3_T_ *caps)
{
    (void)si;
    InterlockedIncrement(&g_custom_caps_hits);
    if (caps && caps->cbSize >= sizeof *caps) {
        caps->dwVersion = 77;
        caps->isMultiSign = TRUE;
        caps->dwFlags = 0x55AAu;
    }
    SetLastError(0x13572468u);
    return FALSE; /* verify custom GetLastError survives FreeLibrary(temp_mod) */
}

__declspec(dllexport) BOOL WINAPI H40TestCustomGetSealed(SIP_SUBJECTINFO_T_ *si, const BYTE *sig, DWORD cbSig, BYTE *dig, DWORD *cbDig)
{
    (void)si; (void)sig; (void)cbSig; (void)dig;
    InterlockedIncrement(&g_custom_sealed_hits);
    if (cbDig) *cbDig = 42;
    SetLastError(0x24681357u);
    return FALSE; /* verify custom GetLastError survives FreeLibrary(temp_mod) */
}

static void reg_set_sip(fn_RegCreateKeyExW pCreate, fn_RegSetValueExW pSet, fn_RegCloseKey pClose,
                        const WCHAR *subkey, const WCHAR *guid_str, const WCHAR *dll, const WCHAR *fn)
{
    WCHAR path[256];
    swprintf(path, 256, L"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDll%ls\\%ls", subkey, guid_str);
    HKEY k = NULL;
    if (pCreate(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) == 0 && k) {
        pSet(k, L"Dll", 0, REG_SZ, (const BYTE *)dll, (DWORD)((wcslen(dll) + 1) * sizeof(WCHAR)));
        pSet(k, L"FuncName", 0, REG_SZ, (const BYTE *)fn, (DWORD)((wcslen(fn) + 1) * sizeof(WCHAR)));
        pClose(k);
    }
}

static void reg_del_sip(fn_RegDeleteKeyW pDel, const WCHAR *subkey, const WCHAR *guid_str)
{
    WCHAR path[256];
    swprintf(path, 256, L"Software\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDll%ls\\%ls", subkey, guid_str);
    pDel(HKEY_LOCAL_MACHINE, path);
}

static void test_h40_sec_05_crypt_sip(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(adv && wt, "SEC-05: LoadLibrary advapi32/wintrust");
    if (!adv || !wt) return;

    fn_RegCreateKeyExW pRegCreate = (fn_RegCreateKeyExW)(void *)GetProcAddress(adv, "RegCreateKeyExW");
    fn_RegSetValueExW pRegSet = (fn_RegSetValueExW)(void *)GetProcAddress(adv, "RegSetValueExW");
    fn_RegCloseKey pRegClose = (fn_RegCloseKey)(void *)GetProcAddress(adv, "RegCloseKey");
    fn_RegDeleteKeyW pRegDel = (fn_RegDeleteKeyW)(void *)GetProcAddress(adv, "RegDeleteKeyW");
    fn_SipCaps pCaps = (fn_SipCaps)(void *)GetProcAddress(wt, "CryptSIPGetCaps");
    fn_SipSealed pSealed = (fn_SipSealed)(void *)GetProcAddress(wt, "CryptSIPGetSealedDigest");
    CHECK(pRegCreate && pRegSet && pRegClose && pRegDel && pCaps && pSealed, "SEC-05: resolve exports");
    if (!pRegCreate || !pRegSet || !pRegClose || !pRegDel || !pCaps || !pSealed) return;

    /* (a) pCaps RW->RO zero-partial-clobber & PAGE_NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "SEC-05a: VirtualAlloc");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 0x1000, 0x1000, PAGE_READONLY, &oldp);
        VirtualProtect(pages + 0x2000, 0x1000, PAGE_NOACCESS, &oldp);
        BYTE *ro = pages + 0x1000;
        BYTE *noacc = pages + 0x2000;

        static const GUID GUID_PE = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
        GUID g = GUID_PE;
        SIP_SUBJECTINFO_T_ si;
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si;
        si.pgSubjectType = &g;

        /* Straddle pCaps: 8 bytes in RW page (cbSize + dwVersion), 8 bytes in RO page (isMultiSign + dwFlags) */
        SIP_CAP_SET_V3_T_ *straddle = (SIP_CAP_SET_V3_T_ *)(ro - 8);
        straddle->cbSize = sizeof *straddle;
        straddle->dwVersion = 0xDEADBEEFu;
        SetLastError(0);
        CHECK(!pCaps(&si, straddle) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SEC-05a: pCaps RW->RO rejected err=%lu", (unsigned long)GetLastError());
        CHECK(straddle->cbSize == sizeof *straddle && straddle->dwVersion == 0xDEADBEEFu,
              "SEC-05a: pCaps RW->RO zero partial clobber (ver=0x%lx)", (unsigned long)straddle->dwVersion);

        SetLastError(0);
        CHECK(!pCaps(&si, (SIP_CAP_SET_V3_T_ *)noacc) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SEC-05a: pCaps PAGE_NOACCESS rejected err=%lu", (unsigned long)GetLastError());

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* (b) Zero LoadLibraryW refcount leak in CryptSIPGetCaps & CryptSIPLoad failure path:
     *     Register a GetCaps-only GUID pointing to an unloaded builtin DLL ("crypt32.dll", "CryptSIPGetCaps").
     *     Both CryptSIPLoad (fails: no core 5 funcs) and CryptSIPGetCaps fallback load crypt32.dll and must FreeLibrary it. */
    static const GUID G1 = { 0x40404001, 0x1440, 0x4005, { 0x80, 0x01, 0x40, 0x05, 0x14, 0x40, 0x00, 0x01 } };
    const WCHAR *G1_STR = L"{40404001-1440-4005-8001-400514400001}";
    reg_set_sip(pRegCreate, pRegSet, pRegClose, L"GetCaps", G1_STR, L"crypt32.dll", L"CryptSIPGetCaps");

    HMODULE hc = LoadLibraryW(L"crypt32.dll");
    CHECK(hc != NULL, "SEC-05b: LoadLibrary crypt32.dll");
    if (hc) {
        GUID g1 = G1;
        SIP_SUBJECTINFO_T_ si1;
        memset(&si1, 0, sizeof si1);
        si1.cbSize = sizeof si1;
        si1.pgSubjectType = &g1;
        SIP_CAP_SET_V3_T_ caps;
        for (int i = 0; i < 4; i++) {
            memset(&caps, 0, sizeof caps);
            caps.cbSize = sizeof caps;
            CHECK(pCaps(&si1, &caps) && caps.dwVersion == 2,
                  "SEC-05b: GetCaps self-recursion fallthrough iter=%d err=%lu", i, (unsigned long)GetLastError());
        }
        /* Freeing our explicit handle drops crypt32 refcount back to wintrust's single dependency ref.
         * After FreeLibrary(wt) below, both wintrust.dll AND crypt32.dll must unload completely to NULL! */
        CHECK(FreeLibrary(hc), "SEC-05b: FreeLibrary(crypt32.dll)");
    }
    reg_del_sip(pRegDel, L"GetCaps", G1_STR);

    /* (c) Custom GetCaps & GetSealedDigest callbacks execute cleanly & preserve GetLastError across FreeLibrary */
    WCHAR exe_path[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    CHECK(elen > 0, "SEC-05c: GetModuleFileNameW");
    if (elen > 0) {
        static const GUID G3 = { 0x40404003, 0x1440, 0x4005, { 0x80, 0x03, 0x40, 0x05, 0x14, 0x40, 0x00, 0x03 } };
        const WCHAR *G3_STR = L"{40404003-1440-4005-8003-400514400003}";
#ifdef _WIN64
        const WCHAR *caps_fn = L"H40TestCustomGetCaps";
        const WCHAR *sealed_fn = L"H40TestCustomGetSealed";
#else
        const WCHAR *caps_fn = L"H40TestCustomGetCaps@8";
        const WCHAR *sealed_fn = L"H40TestCustomGetSealed@20";
#endif
        reg_set_sip(pRegCreate, pRegSet, pRegClose, L"GetCaps", G3_STR, exe_path, caps_fn);
        reg_set_sip(pRegCreate, pRegSet, pRegClose, L"GetSealedDigest", G3_STR, exe_path, sealed_fn);

        GUID g3 = G3;
        SIP_SUBJECTINFO_T_ si3;
        memset(&si3, 0, sizeof si3);
        si3.cbSize = sizeof si3;
        si3.pgSubjectType = &g3;

        SIP_CAP_SET_V3_T_ caps;
        memset(&caps, 0, sizeof caps);
        caps.cbSize = sizeof caps;
        SetLastError(0);
        BOOL cr = pCaps(&si3, &caps);
        CHECK(!cr && GetLastError() == 0x13572468u && g_custom_caps_hits == 1 && caps.dwVersion == 77 && caps.dwFlags == 0x55AAu,
              "SEC-05c: custom GetCaps ran & preserved GetLastError (cr=%d err=0x%lx hits=%ld ver=%lu)",
              (int)cr, (unsigned long)GetLastError(), (long)g_custom_caps_hits, (unsigned long)caps.dwVersion);

        DWORD cb_dig = 0;
        SetLastError(0);
        BOOL sr = pSealed(&si3, NULL, 0, NULL, &cb_dig);
        CHECK(!sr && GetLastError() == 0x24681357u && g_custom_sealed_hits == 1 && cb_dig == 42,
              "SEC-05c: custom GetSealedDigest ran & preserved GetLastError (sr=%d err=0x%lx hits=%ld cb=%lu)",
              (int)sr, (unsigned long)GetLastError(), (long)g_custom_sealed_hits, (unsigned long)cb_dig);

        reg_del_sip(pRegDel, L"GetCaps", G3_STR);
        reg_del_sip(pRegDel, L"GetSealedDigest", G3_STR);
    }

    /* (d) Zero LoadLibraryW refcount leak in CryptSIPGetSealedDigest:
     *     Use wintrust.dll itself with GetSealedDigest-only GUID; after calling 4 times and FreeLibrary(wt) once,
     *     GetModuleHandleW(L"wintrust.dll") must become NULL! */
    static const GUID G2 = { 0x40404002, 0x1440, 0x4005, { 0x80, 0x02, 0x40, 0x05, 0x14, 0x40, 0x00, 0x02 } };
    const WCHAR *G2_STR = L"{40404002-1440-4005-8002-400514400002}";
    reg_set_sip(pRegCreate, pRegSet, pRegClose, L"GetSealedDigest", G2_STR, L"wintrust.dll", L"CryptSIPGetSealedDigest");
    {
        GUID g2 = G2;
        SIP_SUBJECTINFO_T_ si2;
        memset(&si2, 0, sizeof si2);
        si2.cbSize = sizeof si2;
        si2.pgSubjectType = &g2;
        for (int i = 0; i < 4; i++) {
            DWORD cb = 99;
            SetLastError(0);
            BOOL r = pSealed(&si2, NULL, 0, NULL, &cb);
            CHECK(!r && GetLastError() == (DWORD)0x800B0003u /* TRUST_E_SUBJECT_FORM_UNKNOWN */ && cb == 0,
                  "SEC-05d: GetSealedDigest iter=%d r=%d err=0x%lx cb=%lu", i, (int)r, (unsigned long)GetLastError(), (unsigned long)cb);
        }
    }
    reg_del_sip(pRegDel, L"GetSealedDigest", G2_STR);

    CHECK(FreeLibrary(wt), "SEC-05d: FreeLibrary(wintrust.dll)");
    CHECK(GetModuleHandleW(L"wintrust.dll") == NULL,
          "SEC-05d: wintrust.dll refcount leaked after CryptSIPGetSealedDigest!");
    CHECK(GetModuleHandleW(L"crypt32.dll") == NULL,
          "SEC-05b: crypt32.dll refcount leaked after CryptSIPGetCaps!");
    FreeLibrary(adv);
}

/* ==================== H40-I386-05: iphlpapi MIB tables on guest heap ==================== */
typedef DWORD (WINAPI *fn_GetIfTable2)(void **);
typedef DWORD (WINAPI *fn_GetIfTable2Ex)(int, void **);
typedef DWORD (WINAPI *fn_GetFamTable)(USHORT, void **);
typedef DWORD (WINAPI *fn_GetStackTable)(void **);
typedef void  (WINAPI *fn_FreeMibTable)(void *);
typedef struct { SOCKADDR_IN6 *src, *dst; } H40_IN6_PAIR;
typedef DWORD (WINAPI *fn_CreateSortedPairs)(const void *, ULONG, const SOCKADDR_IN6 *, ULONG, ULONG, H40_IN6_PAIR **, ULONG *);

static void check_mib_ptr(const char *name, void *p, uintptr_t max_app, size_t align, fn_FreeMibTable pFree)
{
    CHECK(p != NULL, "I386-05: %s returned NULL", name);
    if (!p) return;
    CHECK((uintptr_t)p <= max_app,
          "I386-05: %s ptr %p > lpMaximumApplicationAddress %p", name, p, (void *)max_app);
    CHECK(((uintptr_t)p & (align - 1u)) == 0,
          "I386-05: %s ptr %p misaligned (align=%zu)", name, p, align);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    SIZE_T vq = VirtualQuery(p, &mbi, sizeof mbi);
    CHECK(vq != 0 && mbi.State == MEM_COMMIT,
          "I386-05: %s VirtualQuery failed or not MEM_COMMIT (vq=%zu state=0x%lx)", name, (size_t)vq, (unsigned long)mbi.State);
    CHECK(!IsBadReadPtr(p, 8), "I386-05: %s IsBadReadPtr failed", name);
    pFree(p);
    /* Double-free must be ignored cleanly */
    pFree(p);
}

static void test_h40_i386_05_iphlpapi_mib_heap(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    uintptr_t max_app = (uintptr_t)si.lpMaximumApplicationAddress;

#ifndef _WIN64
    /* Punch a 16 MiB hole above 2 GiB (if non-LAA) so raw glibc calloc would land >2 GiB! */
    fn_RegionTest region = (fn_RegionTest)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (region && region(0, 0) == 0) {
        (void)region(47, 0);
    }
#endif

    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "I386-05: LoadLibrary iphlpapi.dll");
    if (!iph) return;

    fn_FreeMibTable pFree = (fn_FreeMibTable)(void *)GetProcAddress(iph, "FreeMibTable");
    fn_GetIfTable2 pIf2 = (fn_GetIfTable2)(void *)GetProcAddress(iph, "GetIfTable2");
    fn_GetIfTable2Ex pIf2Ex = (fn_GetIfTable2Ex)(void *)GetProcAddress(iph, "GetIfTable2Ex");
    fn_GetFamTable pUni = (fn_GetFamTable)(void *)GetProcAddress(iph, "GetUnicastIpAddressTable");
    fn_GetFamTable pAny = (fn_GetFamTable)(void *)GetProcAddress(iph, "GetAnycastIpAddressTable");
    fn_GetFamTable pMcast = (fn_GetFamTable)(void *)GetProcAddress(iph, "GetMulticastIpAddressTable");
    fn_GetFamTable pFwd = (fn_GetFamTable)(void *)GetProcAddress(iph, "GetIpForwardTable2");
    fn_GetFamTable pNet = (fn_GetFamTable)(void *)GetProcAddress(iph, "GetIpNetTable2");
    fn_GetStackTable pStack = (fn_GetStackTable)(void *)GetProcAddress(iph, "GetIfStackTable");
    fn_GetStackTable pInvStack = (fn_GetStackTable)(void *)GetProcAddress(iph, "GetInvertedIfStackTable");
    fn_GetFamTable pFlVif = (fn_GetFamTable)(void *)GetProcAddress(iph, "GetFlVirtualInterfaceTable");
    fn_CreateSortedPairs pPairs = (fn_CreateSortedPairs)(void *)GetProcAddress(iph, "CreateSortedAddressPairs");
    CHECK(pFree && pIf2 && pIf2Ex && pUni && pAny && pMcast && pFwd && pNet && pStack && pInvStack && pFlVif && pPairs,
          "I386-05: resolve iphlpapi MIB exports");
    if (!pFree || !pIf2 || !pIf2Ex || !pUni || !pAny || !pMcast || !pFwd || !pNet || !pStack || !pInvStack || !pFlVif || !pPairs) {
        FreeLibrary(iph);
        return;
    }

    pFree(NULL); /* NULL is a clean no-op */

    void *t = NULL;
    CHECK(pIf2(&t) == NO_ERROR, "I386-05: GetIfTable2");
    check_mib_ptr("GetIfTable2", t, max_app, 8, pFree);

    t = NULL;
    CHECK(pIf2Ex(0, &t) == NO_ERROR, "I386-05: GetIfTable2Ex");
    check_mib_ptr("GetIfTable2Ex", t, max_app, 8, pFree);

    t = NULL;
    CHECK(pUni(AF_UNSPEC, &t) == NO_ERROR, "I386-05: GetUnicastIpAddressTable");
    check_mib_ptr("GetUnicastIpAddressTable", t, max_app, 8, pFree);

    t = NULL;
    CHECK(pAny(AF_UNSPEC, &t) == NO_ERROR, "I386-05: GetAnycastIpAddressTable");
    check_mib_ptr("GetAnycastIpAddressTable", t, max_app, 8, pFree);

    t = NULL;
    CHECK(pMcast(AF_UNSPEC, &t) == NO_ERROR, "I386-05: GetMulticastIpAddressTable");
    check_mib_ptr("GetMulticastIpAddressTable", t, max_app, 8, pFree);

    t = NULL;
    CHECK(pFwd(AF_UNSPEC, &t) == NO_ERROR, "I386-05: GetIpForwardTable2");
    check_mib_ptr("GetIpForwardTable2", t, max_app, 8, pFree);

    t = NULL;
    CHECK(pNet(AF_UNSPEC, &t) == NO_ERROR, "I386-05: GetIpNetTable2");
    check_mib_ptr("GetIpNetTable2", t, max_app, 8, pFree);

    t = NULL;
    CHECK(pStack(&t) == NO_ERROR, "I386-05: GetIfStackTable");
    check_mib_ptr("GetIfStackTable", t, max_app, 4, pFree);

    t = NULL;
    CHECK(pInvStack(&t) == NO_ERROR, "I386-05: GetInvertedIfStackTable");
    check_mib_ptr("GetInvertedIfStackTable", t, max_app, 4, pFree);

    t = NULL;
    CHECK(pFlVif(AF_UNSPEC, &t) == NO_ERROR, "I386-05: GetFlVirtualInterfaceTable");
    check_mib_ptr("GetFlVirtualInterfaceTable", t, max_app, 8, pFree);

    SOCKADDR_IN6 dsts[2];
    memset(dsts, 0, sizeof dsts);
    dsts[0].sin6_family = AF_INET6;
    dsts[0].sin6_addr.s6_addr[15] = 1; /* ::1 */
    dsts[1].sin6_family = AF_INET6;
    dsts[1].sin6_addr.s6_addr[0] = 0xfe;
    dsts[1].sin6_addr.s6_addr[1] = 0x80;
    dsts[1].sin6_addr.s6_addr[15] = 2;
    H40_IN6_PAIR *pairs = NULL;
    ULONG npairs = 0;
    CHECK(pPairs(NULL, 0, dsts, 2, 0, &pairs, &npairs) == NO_ERROR && npairs == 2 && pairs != NULL,
          "I386-05: CreateSortedAddressPairs");
    if (pairs) {
        CHECK((uintptr_t)pairs <= max_app, "I386-05: pairs %p <= max_app %p", (void *)pairs, (void *)max_app);
        for (ULONG k = 0; k < npairs; k++) {
            CHECK((uintptr_t)pairs[k].src <= max_app && (uintptr_t)pairs[k].dst <= max_app,
                  "I386-05: pairs[%lu] src=%p dst=%p <= max_app %p",
                  (unsigned long)k, (void *)pairs[k].src, (void *)pairs[k].dst, (void *)max_app);
        }
        check_mib_ptr("CreateSortedAddressPairs", pairs, max_app, 4, pFree);
    }

    FreeLibrary(iph);
}

/* ==================== H40-DLK-02: tt_flock_unlock_ns EINTR retry ==================== */
typedef struct {
    const WCHAR *ini_path;
    volatile LONG stop;
    volatile LONG ops;
    int id;
} profile_worker_t;

static DWORD WINAPI profile_flock_worker(void *p)
{
    profile_worker_t *w = (profile_worker_t *)p;
    WCHAR key[32], val[32], out[32];
    swprintf(key, 32, L"k%d", w->id);
    for (int i = 0; !InterlockedCompareExchange(&w->stop, 0, 0) && i < 200; i++) {
        swprintf(val, 32, L"v%d_%d", w->id, i);
        WritePrivateProfileStringW(L"sec", key, val, w->ini_path);
        GetPrivateProfileStringW(L"sec", key, L"", out, 32, w->ini_path);
        InterlockedIncrement(&w->ops);
    }
    return 0;
}

static void test_h40_dlk_02_flock_unlock_eintr(void)
{
    WCHAR tmp_dir[MAX_PATH], ini_path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "DLK-02: GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"flk", 0, ini_path) != 0, "DLK-02: GetTempFileNameW");

    profile_worker_t w1 = { ini_path, 0, 0, 1 };
    profile_worker_t w2 = { ini_path, 0, 0, 2 };
    HANDLE t1 = CreateThread(NULL, 0, profile_flock_worker, &w1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, profile_flock_worker, &w2, 0, NULL);
    CHECK(t1 && t2, "DLK-02: spawn profile workers");
    if (t1 && t2) {
        /* Hammer t1 with SIG_SUSPEND while it runs tt_flock_lock_ns / tt_flock_unlock_ns,
         * verifying t2 (separate OFD) is never deadlocked by a leaked LOCK_EX. */
        for (int i = 0; i < 60; i++) {
            DWORD sc = SuspendThread(t1);
            if (sc != (DWORD)-1) ResumeThread(t1);
            Sleep(1);
        }
        InterlockedExchange(&w1.stop, 1);
        InterlockedExchange(&w2.stop, 1);
        CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "DLK-02: worker 1 finished (no flock deadlock)");
        CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "DLK-02: worker 2 finished (no flock deadlock)");
        CHECK(w1.ops > 0 && w2.ops > 0, "DLK-02: both workers made progress (w1=%ld w2=%ld)", (long)w1.ops, (long)w2.ops);
    }
    if (t1) CloseHandle(t1);
    if (t2) CloseHandle(t2);

    /* Confirm main thread can acquire & release the profile file lock cleanly afterward */
    CHECK(WritePrivateProfileStringW(L"sec", L"final", L"ok", ini_path), "DLK-02: final write ok");
    WCHAR out[32] = { 0 };
    GetPrivateProfileStringW(L"sec", L"final", L"", out, 32, ini_path);
    CHECK(wcscmp(out, L"ok") == 0, "DLK-02: final read ok");
    DeleteFileW(ini_path);
}

int main(void)
{
    test_h40_core_01_cond_futex_relay();
    test_h40_sec_05_crypt_sip();
    test_h40_i386_05_iphlpapi_mib_heap();
    test_h40_dlk_02_flock_unlock_eintr();
    if (g_fails) {
        fprintf(stderr, "TEST_H40_P1_SUS_SIP_IPH_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H40_P1_SUS_SIP_IPH_1440 OK\n");
    return 0;
}
