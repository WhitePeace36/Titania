/*
 * Dual-arch regression tests for Networking sibling bugs:
 *   - SIB-BA-18  (src/winhttp.cpp): WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT non-LAA i386 DuplicateHandle
 *   - LT-C3-04   (src/winhttp.cpp): WinHttpGetProxySettingsVersion off-lock guest write
 *   - SIB-BA-19  (src/ws2_32_ext.cpp): WahOpenCurrentThread non-LAA i386 DuplicateHandle
 *   - SIB-BA-20  (src/ws2_32_ext.cpp): ProcessSocketNotifications non-LAA i386 GetQueuedCompletionStatusEx
 *   - LT-C2-07   (src/ws2_32_ext.cpp): WahEnumerateHandleContexts tt_code_callable check
 *   - SIB-BA-26  (src/netapi32_ext.cpp): NetpAccessCheck & NetpAccessCheckAndAudit non-LAA i386
 *   - SIB-ACP-5  (src/netapi32_ext.cpp): DsValidateSubnetNameA ACP decoding
 *   - SIB-BA-06  (src/rasapi32.cpp): RasQueryRedialOnLinkFailure & DwCloneEntry unterminated guard page
 *   - SIB-ACP-3  (src/dplay.cpp): IDirectPlay8Address BuildFromURLA / GetURLA / STRING_ANSI ACP
 *   - LT-C2-05/7 (src/dplay.cpp): DP8Net handler & DirectPlayEnumerateA/W tt_code_callable check
 *   - LT-C1-03   (src/dplay.cpp): dpwsockx!SPInit TOCTOU snapshot, tt_code_callable & AppCall
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <objbase.h>
#include <rpc.h>
#include <rpcndr.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. WinHTTP (SIB-BA-18, LT-C3-04) */

typedef DWORD (WINAPI *pfn_WinHttpGetProxySettingsVersion)(HINTERNET, DWORD *);

typedef struct {
    DWORD *page;
    volatile LONG stop;
} ProtRaceCtx;

static DWORD WINAPI prot_toggler(void *arg)
{
    ProtRaceCtx *c = (ProtRaceCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_winhttp(void)
{
    HINTERNET hSess = WinHttpOpen(L"SibNetTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(hSess != NULL, "WinHttpOpen failed gle=%lu", GetLastError());
    if (!hSess) return;

    /* SIB-BA-18: WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT (99) uses DuplicateHandle */
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev1 != NULL && ev2 != NULL, "CreateEvent failed");

    BOOL ok = WinHttpSetOption(hSess, 99 /* WINHTTP_OPTION_UNLOAD_NOTIFY_EVENT */, &ev1, sizeof(ev1));
    CHECK(ok == TRUE, "SIB-BA-18: WinHttpSetOption(UNLOAD_NOTIFY_EVENT, ev1) failed gle=%lu", GetLastError());

    /* Replace with ev2, then clear with NULL, then set ev2 again before closing */
    ok = WinHttpSetOption(hSess, 99, &ev2, sizeof(ev2));
    CHECK(ok == TRUE, "SIB-BA-18: replace UNLOAD_NOTIFY_EVENT failed gle=%lu", GetLastError());

    HANDLE null_ev = NULL;
    ok = WinHttpSetOption(hSess, 99, &null_ev, sizeof(null_ev));
    CHECK(ok == TRUE, "SIB-BA-18: clear UNLOAD_NOTIFY_EVENT failed gle=%lu", GetLastError());

    /* Invalid handle must fail with ERROR_INVALID_PARAMETER */
    HANDLE bad_ev = (HANDLE)(ULONG_PTR)0xDEADBEF0u;
    SetLastError(0);
    ok = WinHttpSetOption(hSess, 99, &bad_ev, sizeof(bad_ev));
    CHECK(ok == FALSE && GetLastError() == ERROR_INVALID_PARAMETER,
          "SIB-BA-18: bad event handle ok=%d gle=%lu", (int)ok, GetLastError());

    /* Re-arm ev2 and verify close signals it */
    ok = WinHttpSetOption(hSess, 99, &ev2, sizeof(ev2));
    CHECK(ok == TRUE, "SIB-BA-18: re-arm ev2 failed gle=%lu", GetLastError());

    /* LT-C3-04: WinHttpGetProxySettingsVersion off-lock write */
    HMODULE hWh = GetModuleHandleW(L"winhttp.dll");
    pfn_WinHttpGetProxySettingsVersion pGetVer =
        (pfn_WinHttpGetProxySettingsVersion)(void *)GetProcAddress(hWh, "WinHttpGetProxySettingsVersion");
    CHECK(pGetVer != NULL, "WinHttpGetProxySettingsVersion missing");
    if (pGetVer) {
        DWORD ver = 0;
        DWORD r = pGetVer(hSess, &ver);
        CHECK(r == 0 && ver >= 1, "LT-C3-04: basic GetProxySettingsVersion r=%lu ver=%lu", r, ver);
        CHECK(pGetVer(hSess, NULL) == ERROR_INVALID_PARAMETER, "LT-C3-04: NULL version");

        DWORD *pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pg != NULL, "VirtualAlloc failed");
        if (pg) {
            DWORD old = 0;
            VirtualProtect(pg, 4096, PAGE_READONLY, &old);
            CHECK(pGetVer(hSess, pg) == ERROR_INVALID_PARAMETER, "LT-C3-04: RO version");
            VirtualProtect(pg, 4096, PAGE_READWRITE, &old);

            ProtRaceCtx rctx = { pg, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_toggler, &rctx, 0, NULL);
            CHECK(th != NULL, "CreateThread failed");
            if (th) {
                for (int i = 0; i < 2000; i++) {
                    DWORD rv = pGetVer(hSess, pg);
                    if (rv != 0 && rv != ERROR_INVALID_PARAMETER) {
                        CHECK(0, "LT-C3-04: unexpected rv=%lu at iter %d", rv, i);
                        break;
                    }
                }
                InterlockedExchange(&rctx.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            VirtualFree(pg, 0, MEM_RELEASE);
        }
    }

    WinHttpCloseHandle(hSess);
    CHECK(WaitForSingleObject(ev2, 1000) == WAIT_OBJECT_0, "SIB-BA-18: unload event not signaled on session close");
    CloseHandle(ev1);
    CloseHandle(ev2);
}

/* ------------------------------------------------------------------ 2. WS2_32 ext (SIB-BA-19, SIB-BA-20, LT-C2-07) */

typedef struct { HANDLE Handle; LONG RefCount; } WAH_CTX;
typedef struct { HANDLE ThreadHandle; DWORD_PTR Reserved; } WAH_TID;

typedef DWORD (WINAPI *pfn_WahOpenApcHelper)(HANDLE *);
typedef DWORD (WINAPI *pfn_WahCloseApcHelper)(HANDLE);
typedef DWORD (WINAPI *pfn_WahOpenCurrentThread)(HANDLE, WAH_TID *);
typedef DWORD (WINAPI *pfn_WahCloseThread)(HANDLE, WAH_TID *);
typedef DWORD (WINAPI *pfn_WahCreateHandleContextTable)(void **);
typedef DWORD (WINAPI *pfn_WahDestroyHandleContextTable)(void *);
typedef WAH_CTX *(WINAPI *pfn_WahInsertHandleContext)(void *, WAH_CTX *);
typedef BOOL  (WINAPI *pfn_WahEnumerateHandleContexts)(void *, BOOL (WINAPI *)(void *, WAH_CTX *), void *);
typedef DWORD (WINAPI *pfn_ProcessSocketNotifications)(HANDLE, UINT32, void *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);

static BOOL WINAPI wah_enum_cb(void *arg, WAH_CTX *ctx)
{
    (void)ctx;
    (*(int *)arg)++;
    return TRUE;
}

static void test_ws2_ext(void *nx_code)
{
    HMODULE hWs = LoadLibraryW(L"ws2_32.dll");
    CHECK(hWs != NULL, "LoadLibrary(ws2_32) failed");
    if (!hWs) return;

    /* SIB-BA-19: WahOpenCurrentThread on non-LAA i386 */
    pfn_WahOpenApcHelper pOpenApc = (pfn_WahOpenApcHelper)(void *)GetProcAddress(hWs, "WahOpenApcHelper");
    pfn_WahCloseApcHelper pCloseApc = (pfn_WahCloseApcHelper)(void *)GetProcAddress(hWs, "WahCloseApcHelper");
    pfn_WahOpenCurrentThread pOpenCur = (pfn_WahOpenCurrentThread)(void *)GetProcAddress(hWs, "WahOpenCurrentThread");
    pfn_WahCloseThread pCloseTh = (pfn_WahCloseThread)(void *)GetProcAddress(hWs, "WahCloseThread");
    CHECK(pOpenApc && pCloseApc && pOpenCur && pCloseTh, "Wah APC exports missing");
    if (pOpenApc && pCloseApc && pOpenCur && pCloseTh) {
        HANDLE hApc = NULL;
        DWORD r = pOpenApc(&hApc);
        CHECK(r == 0 && hApc != NULL, "WahOpenApcHelper r=%lu", r);
        if (r == 0) {
            WAH_TID tid;
            memset(&tid, 0, sizeof(tid));
            r = pOpenCur(hApc, &tid);
            CHECK(r == 0 && tid.ThreadHandle != NULL,
                  "SIB-BA-19: WahOpenCurrentThread failed r=%lu h=%p", r, tid.ThreadHandle);
            if (r == 0) {
                CHECK(pCloseTh(hApc, &tid) == 0, "WahCloseThread failed");
            }
            CHECK(pCloseApc(hApc) == 0, "WahCloseApcHelper failed");
        }
    }

    /* SIB-BA-20: ProcessSocketNotifications on non-LAA i386 */
    pfn_ProcessSocketNotifications pPSN =
        (pfn_ProcessSocketNotifications)(void *)GetProcAddress(hWs, "ProcessSocketNotifications");
    CHECK(pPSN != NULL, "ProcessSocketNotifications missing");
    if (pPSN) {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        CHECK(iocp != NULL, "CreateIoCompletionPort failed");
        if (iocp) {
            CHECK(PostQueuedCompletionStatus(iocp, 42, (ULONG_PTR)0x1234, NULL), "PostQueuedCompletionStatus failed");
            OVERLAPPED_ENTRY ent;
            memset(&ent, 0, sizeof(ent));
            UINT32 got = 0xDEADBEEFu;
            DWORD r = pPSN(iocp, 0, NULL, 0, 1, &ent, &got);
            CHECK(r == 0 && got == 1 && ent.lpCompletionKey == (ULONG_PTR)0x1234 && ent.dwNumberOfBytesTransferred == 42,
                  "SIB-BA-20: ProcessSocketNotifications r=%lu got=%u key=%p bytes=%lu",
                  r, (unsigned)got, (void *)ent.lpCompletionKey, ent.dwNumberOfBytesTransferred);

            /* Empty IOCP timeout returns WAIT_TIMEOUT (258) */
            got = 99;
            r = pPSN(iocp, 0, NULL, 0, 1, &ent, &got);
            CHECK(r == WAIT_TIMEOUT && got == 0, "SIB-BA-20: empty PSN r=%lu got=%u", r, (unsigned)got);
            CloseHandle(iocp);
        }
    }

    /* LT-C2-07: WahEnumerateHandleContexts must reject non-executable callback */
    pfn_WahCreateHandleContextTable pCreateTbl =
        (pfn_WahCreateHandleContextTable)(void *)GetProcAddress(hWs, "WahCreateHandleContextTable");
    pfn_WahDestroyHandleContextTable pDestroyTbl =
        (pfn_WahDestroyHandleContextTable)(void *)GetProcAddress(hWs, "WahDestroyHandleContextTable");
    pfn_WahInsertHandleContext pInsertCtx =
        (pfn_WahInsertHandleContext)(void *)GetProcAddress(hWs, "WahInsertHandleContext");
    pfn_WahEnumerateHandleContexts pEnumCtx =
        (pfn_WahEnumerateHandleContexts)(void *)GetProcAddress(hWs, "WahEnumerateHandleContexts");
    CHECK(pCreateTbl && pDestroyTbl && pInsertCtx && pEnumCtx, "Wah table exports missing");
    if (pCreateTbl && pDestroyTbl && pInsertCtx && pEnumCtx) {
        void *tbl = NULL;
        CHECK(pCreateTbl(&tbl) == 0 && tbl != NULL, "WahCreateHandleContextTable failed");
        if (tbl) {
            WAH_CTX ctx = { (HANDLE)(ULONG_PTR)0x1234, 1 };
            pInsertCtx(tbl, &ctx);
            BOOL ok_nx = pEnumCtx(tbl, (BOOL (WINAPI *)(void *, WAH_CTX *))nx_code, NULL);
            CHECK(ok_nx == FALSE, "LT-C2-07: WahEnumerateHandleContexts accepted NX proc");
            int cnt = 0;
            BOOL ok_real = pEnumCtx(tbl, wah_enum_cb, &cnt);
            CHECK(ok_real == TRUE && cnt == 1, "LT-C2-07: WahEnumerateHandleContexts real cb ok=%d cnt=%d", (int)ok_real, cnt);
            pDestroyTbl(tbl);
        }
    }
}

/* ------------------------------------------------------------------ 3. Netapi32 ext (SIB-BA-26, SIB-ACP-5) */

typedef DWORD (WINAPI *pfn_NetpAccessCheck)(LPVOID, DWORD, LPVOID);
typedef DWORD (WINAPI *pfn_NetpAccessCheckAndAudit)(LPCWSTR, LPCWSTR, LPVOID, DWORD, LPVOID);
typedef DWORD (WINAPI *pfn_DsValidateSubnetNameA)(const char *);
typedef DWORD (WINAPI *pfn_DsValidateSubnetNameW)(LPCWSTR);

static pfn_NetpAccessCheckAndAudit g_pAudit = NULL;
static void *g_allow_sd = NULL;
static void *g_deny_sd = NULL;
static GENERIC_MAPPING g_gm = { 1, 2, 4, 7 };

static const GUID kAuditIf = { 0x1440E101, 0x2222, 0x4333, { 0x81, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } };
static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } }, { 2, 0 }
};

static void __RPC_STUB stub_netp_audit(PRPC_MESSAGE m)
{
    DWORD r_allow = g_pAudit(L"NetSub", L"NetObj", g_allow_sd, 1, &g_gm);
    DWORD r_deny  = g_pAudit(L"NetSub", L"NetObj", g_deny_sd,  1, &g_gm);
    m->BufferLength = 8;
    if (!I_RpcGetBuffer(m)) {
        DWORD *out = (DWORD *)m->Buffer;
        out[0] = r_allow;
        out[1] = r_deny;
    }
}

static BOOL g_netp_as_system = FALSE;
static void test_netapi32_ext(void)
{
    HMODULE hNet = LoadLibraryW(L"netapi32.dll");
    CHECK(hNet != NULL, "LoadLibrary(netapi32) failed");
    if (!hNet) return;

    pfn_NetpAccessCheck pAc = (pfn_NetpAccessCheck)(void *)GetProcAddress(hNet, "NetpAccessCheck");
    g_pAudit = (pfn_NetpAccessCheckAndAudit)(void *)GetProcAddress(hNet, "NetpAccessCheckAndAudit");
    pfn_DsValidateSubnetNameA pSubA = (pfn_DsValidateSubnetNameA)(void *)GetProcAddress(hNet, "DsValidateSubnetNameA");
    pfn_DsValidateSubnetNameW pSubW = (pfn_DsValidateSubnetNameW)(void *)GetProcAddress(hNet, "DsValidateSubnetNameW");
    CHECK(pAc && g_pAudit && pSubA && pSubW, "netapi32 exports missing");

    /* Build allow-all and deny-all SDs */
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("O:WDG:WDD:(A;;FA;;;WD)", SDDL_REVISION_1, &g_allow_sd, NULL),
          "SDDL allow failed");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("O:WDG:WDD:", SDDL_REVISION_1, &g_deny_sd, NULL),
          "SDDL deny failed");

    if (pAc && g_allow_sd && g_deny_sd) {
        /* Without impersonation token: ERROR_NO_TOKEN (1008), NOT ERROR_NOACCESS (998) */
        DWORD r_no_tok = pAc(g_allow_sd, 1, &g_gm);
        CHECK(r_no_tok == ERROR_NO_TOKEN, "SIB-BA-26: NetpAccessCheck without token r=%lu (want 1008)", r_no_tok);

        /* With impersonation token: grant & deny */
        CHECK(ImpersonateSelf(SecurityImpersonation), "ImpersonateSelf failed gle=%lu", GetLastError());
        DWORD r_allow = pAc(g_allow_sd, 1, &g_gm);
        DWORD r_deny  = pAc(g_deny_sd,  1, &g_gm);
        RevertToSelf();
        CHECK(r_allow == 0, "SIB-BA-26: NetpAccessCheck allow r=%lu (want 0)", r_allow);
        CHECK(r_deny == ERROR_ACCESS_DENIED, "SIB-BA-26: NetpAccessCheck deny r=%lu (want 5)", r_deny);
    }

    if (g_pAudit && g_allow_sd && g_deny_sd) {
        /* Outside RPC call: RPC_S_NO_CALL_ACTIVE (1725) */
        DWORD r_no_rpc = g_pAudit(L"NetSub", L"NetObj", g_allow_sd, 1, &g_gm);
        CHECK(r_no_rpc == RPC_S_NO_CALL_ACTIVE, "SIB-BA-26: NetpAccessCheckAndAudit outside RPC r=%lu", r_no_rpc);

        /* Inside an in-process ncalrpc call: exercises NtAccessCheckAndAuditAlarm with guest scratch */
        static RPC_DISPATCH_FUNCTION fns[] = { stub_netp_audit };
        static RPC_DISPATCH_TABLE dt = { 1, fns, 0 };
        char ep[64];
        sprintf(ep, "netp_audit_1440_%lu", GetCurrentProcessId());
        RPC_STATUS rst = RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL);
        if (rst == RPC_S_OK || rst == RPC_S_DUPLICATE_ENDPOINT) {
            RPC_SERVER_INTERFACE srv;
            memset(&srv, 0, sizeof(srv));
            srv.Length = sizeof(srv);
            srv.InterfaceId.SyntaxGUID = kAuditIf;
            srv.InterfaceId.SyntaxVersion.MajorVersion = 1;
            srv.TransferSyntax = kNdr20;
            srv.DispatchTable = &dt;
            if (RpcServerRegisterIfEx(&srv, NULL, NULL, RPC_IF_ALLOW_LOCAL_ONLY, 10, NULL) == RPC_S_OK) {
                RpcServerListen(1, 10, TRUE);
                char sb[96];
                sprintf(sb, "ncalrpc:[%s]", ep);
                RPC_BINDING_HANDLE bh = NULL;
                if (RpcBindingFromStringBindingA((RPC_CSTR)sb, &bh) == RPC_S_OK && bh) {
                    RPC_CLIENT_INTERFACE ci;
                    memset(&ci, 0, sizeof(ci));
                    ci.Length = sizeof(ci);
                    ci.InterfaceId.SyntaxGUID = kAuditIf;
                    ci.InterfaceId.SyntaxVersion.MajorVersion = 1;
                    ci.TransferSyntax = kNdr20;
                    RPC_MESSAGE msg;
                    memset(&msg, 0, sizeof(msg));
                    msg.Handle = bh;
                    msg.RpcInterfaceInformation = &ci;
                    msg.BufferLength = 4;
                    if (I_RpcGetBuffer(&msg) == RPC_S_OK) {
                        *(DWORD *)msg.Buffer = 0;
                        RPC_STATUS cst = I_RpcSendReceive(&msg);
                        CHECK(cst == RPC_S_OK && msg.BufferLength >= 8, "RPC audit call st=%ld", cst);
                        if (cst == RPC_S_OK && msg.BufferLength >= 8) {
                            DWORD *out = (DWORD *)msg.Buffer;
                            if (g_netp_as_system) {
                                CHECK(out[0] == 0, "SIB-BA-26: NetpAccessCheckAndAudit(SYSTEM) allow r=%lu (want 0)", out[0]);
                                CHECK(out[1] == ERROR_ACCESS_DENIED, "SIB-BA-26: NetpAccessCheckAndAudit(SYSTEM) deny r=%lu (want 5)", out[1]);
                            } else {
                                CHECK(out[0] == ERROR_PRIVILEGE_NOT_HELD, "SIB-BA-26: NetpAccessCheckAndAudit without SeAuditPrivilege r=%lu (want 1314)", out[0]);
                                CHECK(out[1] == ERROR_PRIVILEGE_NOT_HELD, "SIB-BA-26: NetpAccessCheckAndAudit deny without SeAuditPrivilege r=%lu (want 1314)", out[1]);
                            }
                        }
                        if (cst == RPC_S_OK) I_RpcFreeBuffer(&msg);
                    }
                    RpcBindingFree(&bh);
                }
                RpcMgmtStopServerListening(NULL);
                RpcServerUnregisterIf(&srv, NULL, TRUE);
            }
        }
    }

    if (g_allow_sd) { LocalFree(g_allow_sd); g_allow_sd = NULL; }
    if (g_deny_sd)  { LocalFree(g_deny_sd);  g_deny_sd = NULL; }

    /* SIB-ACP-5: DsValidateSubnetNameA */
    if (pSubA && pSubW) {
        CHECK(pSubA("10.0.0.0/24") == 0, "DsValidateSubnetNameA valid v4");
        CHECK(pSubA("2001:db8::/32") == 0, "DsValidateSubnetNameA valid v6");
        CHECK(pSubA(NULL) == 1212u, "DsValidateSubnetNameA NULL");
        CHECK(pSubA("10.0.0.0/33") == ERROR_INVALID_NAME, "DsValidateSubnetNameA bad v4 prefix");
        CHECK(pSubA("\xE9/24") == ERROR_INVALID_NAME, "SIB-ACP-5: DsValidateSubnetNameA non-ASCII ACP");
        CHECK(pSubW(L"10.0.0.0/24") == 0, "DsValidateSubnetNameW valid v4");
    }
}

/* ------------------------------------------------------------------ 4. RASAPI32 (SIB-BA-06) */

typedef DWORD (WINAPI *pfn_RasQueryRedialOnLinkFailure)(LPCWSTR, LPCWSTR, BOOL *);
typedef DWORD (WINAPI *pfn_DwCloneEntry)(LPCWSTR, LPCWSTR, LPCWSTR);

static void test_rasapi32(void)
{
    HMODULE hRas = LoadLibraryW(L"rasapi32.dll");
    CHECK(hRas != NULL, "LoadLibrary(rasapi32) failed");
    if (!hRas) return;

    pfn_RasQueryRedialOnLinkFailure pQuery =
        (pfn_RasQueryRedialOnLinkFailure)(void *)GetProcAddress(hRas, "RasQueryRedialOnLinkFailure");
    pfn_DwCloneEntry pClone =
        (pfn_DwCloneEntry)(void *)GetProcAddress(hRas, "DwCloneEntry");
    CHECK(pQuery && pClone, "rasapi32 exports missing");
    if (!pQuery || !pClone) return;

    /* Allocate 64 KiB (32768 WCHARs) RW followed immediately by 4 KiB PAGE_NOACCESS guard page */
    const SIZE_T data_sz = 32768 * sizeof(WCHAR);
    BYTE *region = (BYTE *)VirtualAlloc(NULL, data_sz + 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(region != NULL, "VirtualAlloc for RAS guard test failed");
    if (!region) return;
    DWORD old = 0;
    CHECK(VirtualProtect(region + data_sz, 4096, PAGE_NOACCESS, &old), "VirtualProtect NOACCESS failed");
    WCHAR *unterm = (WCHAR *)region;
    for (size_t i = 0; i < 32768; i++) unterm[i] = L'A';

    /* SIB-BA-06: unterminated 32768-WCHAR strings must return ERROR_INVALID_PARAMETER, not SIGSEGV */
    BOOL redial = TRUE;
    DWORD r1 = pQuery(NULL, unterm, &redial);
    CHECK(r1 == ERROR_INVALID_PARAMETER && redial == FALSE,
          "SIB-BA-06: RasQueryRedialOnLinkFailure unterm r=%lu", r1);

    DWORD r2 = pClone(NULL, unterm, L"ValidDstEntry");
    CHECK(r2 == ERROR_INVALID_PARAMETER,
          "SIB-BA-06: DwCloneEntry unterm src r=%lu", r2);

    DWORD r3 = pClone(NULL, L"ValidSrcEntry", unterm);
    CHECK(r3 == ERROR_INVALID_PARAMETER,
          "SIB-BA-06: DwCloneEntry unterm dst r=%lu", r3);

    /* Valid nonexistent entry still returns ERROR_CANNOT_FIND_PHONEBOOK_ENTRY (623) */
    redial = TRUE;
    DWORD r4 = pQuery(NULL, L"NoSuchRasEntry1440", &redial);
    CHECK(r4 == 623u && redial == FALSE, "RAS normal missing entry r=%lu", r4);

    VirtualFree(region, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 5. DirectPlay (SIB-ACP-3, LT-C2-05/7, LT-C1-03) */

static const GUID kCLSID_DP8Address = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kIID_IDP8Address  = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID kCLSID_DP8Peer    = { 0x286f484d, 0x375e, 0x4458, { 0xa2,0x72,0xb1,0x38,0xe2,0xf8,0x0a,0x6a } };
static const GUID kIID_IDP8Peer     = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kCLSID_DP8Client  = { 0x743f1dc6, 0x5aba, 0x429f, { 0x8b,0xdf,0xc5,0x4d,0x03,0x25,0x3d,0xc2 } };
static const GUID kIID_IDP8Client   = { 0x5102dacd, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kDPSPGUID_TCPIP   = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID kCLSID_DirectPlay = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d,0x97,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID kIID_IDirectPlay4 = { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad1[7];
    HRESULT (WINAPI *EnumGroupPlayers)(void *, DWORD, GUID *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumGroups)(void *, GUID *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumPlayers)(void *, GUID *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSessions)(void *, void *, DWORD, void *, void *, DWORD);
    void   *pad2[9];
    HRESULT (WINAPI *Initialize)(void *, const GUID *);
    void   *pad3[11];
    HRESULT (WINAPI *EnumConnections)(void *, const GUID *, void *, void *, DWORD);
} DP4Vtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *Connect;
    void   *CreateAddress;
    HRESULT (WINAPI *EnumAddress)(void *, void *, const void *, DWORD, void *);
    HRESULT (WINAPI *EnumAddressTypes)(void *, void *, const GUID *, void *, DWORD);
} DPLobbyVtbl;

static volatile LONG g_dpl_cb_cnt = 0;
static BOOL WINAPI real_dpl_addr_cb(const GUID *g, DWORD sz, const void *d, void *ctx)
{
    (void)g; (void)sz; (void)d; (void)ctx;
    InterlockedIncrement(&g_dpl_cb_cnt);
    return TRUE;
}
static BOOL WINAPI real_dpl_type_cb(const GUID *g, void *ctx, DWORD f)
{
    (void)g; (void)ctx; (void)f;
    InterlockedIncrement(&g_dpl_cb_cnt);
    return TRUE;
}

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BuildFromURLW)(void *, WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(void *, char *);
    HRESULT (WINAPI *Duplicate)(void *, void **);
    HRESULT (WINAPI *SetEqual)(void *, void *);
    HRESULT (WINAPI *IsEqual)(void *, void *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *GetURLW)(void *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetURLA)(void *, char *, DWORD *);
    HRESULT (WINAPI *GetSP)(void *, GUID *);
    HRESULT (WINAPI *GetUserData)(void *, void *, DWORD *);
    HRESULT (WINAPI *SetSP)(void *, const GUID *);
    HRESULT (WINAPI *SetUserData)(void *, const void *, DWORD);
    HRESULT (WINAPI *GetNumComponents)(void *, DWORD *);
    HRESULT (WINAPI *GetComponentByName)(void *, const WCHAR *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetComponentByIndex)(void *, DWORD, WCHAR *, DWORD *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *AddComponent)(void *, const WCHAR *, const void *, DWORD, DWORD);
} DP8AddrVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SendTo)(void *, DWORD, const void *, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetSendQ)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *Host)(void *, const void *, void **, DWORD, const void *, const void *, void *, DWORD);
    void *pad[14];
    HRESULT (WINAPI *Close)(void *, DWORD);
    HRESULT (WINAPI *EnumHosts)(void *, void *, void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
} DP8PeerVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumHosts)(void *, void *, void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, DWORD *, DWORD);
    void *pad[6];
    HRESULT (WINAPI *Close)(void *, DWORD);
} DP8ClientVtbl;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidInstance;
    GUID  guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    WCHAR *pwszSessionName;
    WCHAR *pwszPassword;
    void  *pvReservedData;
    DWORD dwReservedDataSize;
    void  *pvApplicationReservedData;
    DWORD dwApplicationReservedDataSize;
} MY_DPN_APP_DESC;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[10];
    HRESULT (WINAPI *SetSPData)(void *, void *, DWORD, DWORD);
} FakeSPVtbl;

typedef struct { FakeSPVtbl *lpVtbl; } FakeSP;

typedef struct {
    DWORD dwSize, dwVersion;
    void *slots[22];
} FakeCallbacks;

typedef struct {
    FakeCallbacks *lpCB;
    FakeSP        *lpISP;
    WCHAR         *lpszName;
    GUID          *lpGuid;
    DWORD          dwReserved1;
    DWORD          dwReserved2;
    DWORD          dwSPHeaderSize;
    void          *lpAddress;
    DWORD          dwAddressSize;
    DWORD          dwSPVersion;
} FakeSPInitData;

static volatile LONG g_dp_msg_cnt = 0;
static HRESULT WINAPI real_dp_handler(void *ctx, DWORD msg, void *data)
{
    (void)ctx; (void)msg; (void)data;
    InterlockedIncrement(&g_dp_msg_cnt);
    return S_OK;
}

static volatile LONG g_set_sp_cnt = 0;
static HRESULT WINAPI fake_set_sp_data(void *self, void *data, DWORD sz, DWORD flags)
{
    (void)self; (void)data; (void)sz; (void)flags;
    InterlockedIncrement(&g_set_sp_cnt);
    return S_OK;
}

static void test_dplay(void *nx_code)
{
    /* 1. SIB-ACP-3: IDirectPlay8Address ACP URL & STRING_ANSI roundtrip */
    void *addr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DP8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Address, &addr);
    CHECK(hr == S_OK && addr != NULL, "CoCreateInstance(DP8Address) hr=%08lx", (unsigned long)hr);
    if (addr) {
        DP8AddrVtbl *vt = *(DP8AddrVtbl **)addr;

        /* BuildFromURLA with raw Windows-1252 0xE9 ('e' acute, U+00E9) */
        char url_acp[] = "x-directplay:/hostname=caf\xE9";
        hr = vt->BuildFromURLA(addr, url_acp);
        CHECK(hr == S_OK, "SIB-ACP-3: BuildFromURLA hr=%08lx", (unsigned long)hr);
        WCHAR wbuf[64];
        DWORD wsz = sizeof(wbuf), wtype = 0;
        memset(wbuf, 0, sizeof(wbuf));
        hr = vt->GetComponentByName(addr, L"hostname", wbuf, &wsz, &wtype);
        CHECK(hr == S_OK && wtype == 1 && wbuf[0] == L'c' && wbuf[1] == L'a' && wbuf[2] == L'f' && wbuf[3] == 0x00E9 && wbuf[4] == 0,
              "SIB-ACP-3: BuildFromURLA decoded hostname[3]=0x%04x (want 0x00E9)", (unsigned)wbuf[3]);

        /* AddComponent with DPNA_DATATYPE_STRING_ANSI (5) + non-ASCII component name */
        const char ansi_val[] = "r\xE9sum\xE9";
        const WCHAR wkey[] = { L'c', L'a', L'f', 0x00E9, 0 };
        hr = vt->AddComponent(addr, wkey, ansi_val, (DWORD)sizeof(ansi_val), 5 /* DPNA_DATATYPE_STRING_ANSI */);
        CHECK(hr == S_OK, "SIB-ACP-3: AddComponent STRING_ANSI hr=%08lx", (unsigned long)hr);
        wsz = sizeof(wbuf); wtype = 0;
        memset(wbuf, 0, sizeof(wbuf));
        hr = vt->GetComponentByName(addr, wkey, wbuf, &wsz, &wtype);
        CHECK(hr == S_OK && wbuf[0] == L'r' && wbuf[1] == 0x00E9 && wbuf[5] == 0x00E9,
              "SIB-ACP-3: STRING_ANSI decoded wbuf[1]=0x%04x wbuf[5]=0x%04x", (unsigned)wbuf[1], (unsigned)wbuf[5]);

        /* GetURLA must emit ACP 0xE9 for component name, NOT UTF-8 0xC3 0xA9 */
        char abuf[256];
        DWORD alen = sizeof(abuf);
        memset(abuf, 0, sizeof(abuf));
        hr = vt->GetURLA(addr, abuf, &alen);
        CHECK(hr == S_OK, "SIB-ACP-3: GetURLA hr=%08lx", (unsigned long)hr);
        CHECK(strstr(abuf, "caf\xE9=") != NULL && strstr(abuf, "caf\xC3\xA9=") == NULL,
              "SIB-ACP-3: GetURLA emitted wrong encoding: '%s'", abuf);

        vt->Release(addr);
    }

    /* 2. LT-C2-05 & LT-C2-07: DP8Peer & DP8Client with NX handler must NOT crash */
    void *peer = NULL;
    hr = CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, &peer);
    CHECK(hr == S_OK && peer != NULL, "CoCreateInstance(DP8Peer) hr=%08lx", (unsigned long)hr);
    if (peer) {
        DP8PeerVtbl *vt = *(DP8PeerVtbl **)peer;
        CHECK(vt->Initialize(peer, NULL, nx_code, 0) == S_OK, "DP8Peer Initialize(nx)");
        MY_DPN_APP_DESC ad;
        memset(&ad, 0, sizeof(ad));
        ad.dwSize = sizeof(ad);
        ad.guidApplication = kAuditIf;
        CHECK(vt->Host(peer, &ad, NULL, 0, NULL, NULL, NULL, 0) == S_OK, "LT-C2-07: DP8Peer Host(nx)");
        DWORD ah = 0;
        CHECK(vt->EnumHosts(peer, &ad, NULL, NULL, NULL, 0, 1, 0, 0, NULL, &ah, 0) == (HRESULT)0x0015800E,
              "LT-C2-07: DP8Peer EnumHosts(nx)");
        CHECK(vt->CancelAsync(peer, ah, 0) == S_OK, "LT-C2-07: DP8Peer CancelAsync(nx)");
        CHECK(vt->Close(peer, 0) == S_OK, "LT-C2-07: DP8Peer Close(nx)");
        vt->Release(peer);
    }

    /* Client with NX handler (LT-C2-05: dp8net_ConnectClient) */
    void *cli = NULL;
    hr = CoCreateInstance(&kCLSID_DP8Client, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Client, &cli);
    CHECK(hr == S_OK && cli != NULL, "CoCreateInstance(DP8Client) hr=%08lx", (unsigned long)hr);
    if (cli) {
        DP8ClientVtbl *vt = *(DP8ClientVtbl **)cli;
        CHECK(vt->Initialize(cli, NULL, nx_code, 0) == S_OK, "DP8Client Initialize(nx)");
        MY_DPN_APP_DESC ad;
        memset(&ad, 0, sizeof(ad));
        ad.dwSize = sizeof(ad);
        DWORD dummy_addr = 0;
        hr = vt->Connect(cli, &ad, &dummy_addr, &dummy_addr, NULL, NULL, NULL, 0, NULL, NULL, 0x80000000u);
        CHECK(hr == S_OK, "LT-C2-05: DP8Client Connect(nx) hr=%08lx", (unsigned long)hr);
        vt->Close(cli, 0);
        vt->Release(cli);
    }

    /* Real executable handler still gets invoked on Host + Close */
    peer = NULL;
    g_dp_msg_cnt = 0;
    if (CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, &peer) == S_OK && peer) {
        DP8PeerVtbl *vt = *(DP8PeerVtbl **)peer;
        MY_DPN_APP_DESC ad;
        memset(&ad, 0, sizeof(ad));
        ad.dwSize = sizeof(ad);
        vt->Initialize(peer, NULL, (void *)real_dp_handler, 0);
        vt->Host(peer, &ad, NULL, 0, NULL, NULL, NULL, 0);
        vt->Close(peer, 0);
        CHECK(g_dp_msg_cnt == 2, "DP8Peer real handler count=%ld (want 2)", (long)g_dp_msg_cnt);
        vt->Release(peer);
    }

    /* DirectPlayEnumerateA/W with NX callback must return E_INVALIDARG without crashing */
    HMODULE hDpx = LoadLibraryW(L"dplayx.dll");
    if (hDpx) {
        typedef HRESULT (WINAPI *pfn_DPEnum)(void *, void *);
        pfn_DPEnum pEnumA = (pfn_DPEnum)(void *)GetProcAddress(hDpx, "DirectPlayEnumerateA");
        pfn_DPEnum pEnumW = (pfn_DPEnum)(void *)GetProcAddress(hDpx, "DirectPlayEnumerateW");
        if (pEnumA) CHECK(pEnumA(nx_code, NULL) == E_INVALIDARG, "DirectPlayEnumerateA(nx) should fail");
        if (pEnumW) CHECK(pEnumW(nx_code, NULL) == E_INVALIDARG, "DirectPlayEnumerateW(nx) should fail");

        /* R1 siblings: DP4 & DPLobby enumerators must reject NX callbacks + wrap DPLobby in AppCall */
        void *dp4 = NULL;
        if (CoCreateInstance(&kCLSID_DirectPlay, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectPlay4, &dp4) == S_OK && dp4) {
            DP4Vtbl *vt = *(DP4Vtbl **)dp4;
            CHECK(vt->Initialize(dp4, &kDPSPGUID_TCPIP) == S_OK, "DP4 Initialize");
            CHECK(vt->EnumGroupPlayers(dp4, 1, NULL, nx_code, NULL, 0) == E_INVALIDARG,
                  "R1: DP4 EnumGroupPlayers(nx) should return E_INVALIDARG");
            CHECK(vt->EnumGroups(dp4, NULL, nx_code, NULL, 0) == E_INVALIDARG,
                  "R1: DP4 EnumGroups(nx) should return E_INVALIDARG");
            CHECK(vt->EnumPlayers(dp4, NULL, nx_code, NULL, 0) == E_INVALIDARG,
                  "R1: DP4 EnumPlayers(nx) should return E_INVALIDARG");
            BYTE sd_buf[80];
            memset(sd_buf, 0, sizeof(sd_buf));
            *(DWORD *)sd_buf = sizeof(sd_buf);
            CHECK(vt->EnumSessions(dp4, sd_buf, 0, nx_code, NULL, 0) == E_INVALIDARG,
                  "R1: DP4 EnumSessions(nx) should return E_INVALIDARG");
            CHECK(vt->EnumSessions(dp4, sd_buf, 0, nx_code, NULL, 0x20u /* STOPASYNC */) == E_INVALIDARG,
                  "R1: DP4 EnumSessions(STOPASYNC, nx) should return E_INVALIDARG");
            CHECK(vt->EnumConnections(dp4, NULL, nx_code, NULL, 0) == E_INVALIDARG,
                  "R1: DP4 EnumConnections(nx) should return E_INVALIDARG");
            vt->Release(dp4);
        }

        typedef HRESULT (WINAPI *pfn_DPLCreateW)(const GUID *, void **, void *, void *, DWORD);
        pfn_DPLCreateW pDplCreate = (pfn_DPLCreateW)(void *)GetProcAddress(hDpx, "DirectPlayLobbyCreateW");
        if (pDplCreate) {
            void *dpl = NULL;
            if (pDplCreate(NULL, &dpl, NULL, NULL, 0) == S_OK && dpl) {
                DPLobbyVtbl *vt = *(DPLobbyVtbl **)dpl;
                BYTE chunk[24];
                memset(chunk, 0, sizeof(chunk));
                memcpy(chunk, &kDPSPGUID_TCPIP, 16);
                DWORD csz = 4;
                memcpy(chunk + 16, &csz, 4);
                CHECK(vt->EnumAddress(dpl, nx_code, chunk, sizeof(chunk), NULL) == E_INVALIDARG,
                      "R1: DPLobby EnumAddress(nx) should return E_INVALIDARG");
                CHECK(vt->EnumAddressTypes(dpl, nx_code, &kDPSPGUID_TCPIP, NULL, 0) == E_INVALIDARG,
                      "R1: DPLobby EnumAddressTypes(nx) should return E_INVALIDARG");

                /* Valid executable callbacks still run via AppCall */
                g_dpl_cb_cnt = 0;
                CHECK(vt->EnumAddress(dpl, (void *)real_dpl_addr_cb, chunk, sizeof(chunk), NULL) == S_OK && g_dpl_cb_cnt == 1,
                      "R1: DPLobby EnumAddress(real) cnt=%ld", (long)g_dpl_cb_cnt);
                g_dpl_cb_cnt = 0;
                CHECK(vt->EnumAddressTypes(dpl, (void *)real_dpl_type_cb, &kDPSPGUID_TCPIP, NULL, 0) == S_OK && g_dpl_cb_cnt == 1,
                      "R1: DPLobby EnumAddressTypes(real) cnt=%ld", (long)g_dpl_cb_cnt);
                vt->Release(dpl);
            }
        }
    }

    /* 3. LT-C1-03: dpwsockx!SPInit with NX SetSPData vs executable SetSPData */
    HMODULE hSp = LoadLibraryW(L"dpwsockx.dll");
    CHECK(hSp != NULL, "LoadLibrary(dpwsockx) failed");
    if (hSp) {
        typedef HRESULT (WINAPI *pfn_SPInit)(FakeSPInitData *);
        pfn_SPInit pSPInit = (pfn_SPInit)(void *)GetProcAddress(hSp, "SPInit");
        CHECK(pSPInit != NULL, "dpwsockx!SPInit missing");
        if (pSPInit) {
            FakeCallbacks cb;
            memset(&cb, 0, sizeof(cb));
            cb.dwSize = sizeof(cb);
            GUID g = kDPSPGUID_TCPIP;

            /* NX SetSPData must be skipped safely without DEP/NX crash */
            FakeSPVtbl nx_vt;
            memset(&nx_vt, 0, sizeof(nx_vt));
            nx_vt.SetSPData = (HRESULT (WINAPI *)(void *, void *, DWORD, DWORD))nx_code;
            FakeSP nx_isp = { &nx_vt };
            FakeSPInitData d;
            memset(&d, 0, sizeof(d));
            d.lpCB = &cb;
            d.lpISP = &nx_isp;
            d.lpGuid = &g;
            hr = pSPInit(&d);
            CHECK(hr == S_OK && d.dwSPHeaderSize == 20 && d.dwSPVersion == 0x00060000u,
                  "LT-C1-03: SPInit(nx SetSPData) hr=%08lx hdr=%lu ver=%08lx",
                  (unsigned long)hr, d.dwSPHeaderSize, d.dwSPVersion);

            /* Real executable SetSPData must be invoked cleanly via AppCall */
            g_set_sp_cnt = 0;
            FakeSPVtbl ok_vt;
            memset(&ok_vt, 0, sizeof(ok_vt));
            ok_vt.SetSPData = fake_set_sp_data;
            FakeSP ok_isp = { &ok_vt };
            memset(&d, 0, sizeof(d));
            d.lpCB = &cb;
            d.lpISP = &ok_isp;
            d.lpGuid = &g;
            hr = pSPInit(&d);
            CHECK(hr == S_OK && g_set_sp_cnt == 1,
                  "LT-C1-03: SPInit(real SetSPData) hr=%08lx cnt=%ld", (unsigned long)hr, (long)g_set_sp_cnt);
        }
    }
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (argc > 1 && strcmp(argv[1], "as_system") == 0) {
        g_netp_as_system = TRUE;
        test_netapi32_ext();
        CoUninitialize();
        return g_fails != 0;
    }

    /* Readable, non-executable page containing a 'ret' instruction to catch missing tt_code_callable */
    BYTE *nx_code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_code != NULL, "VirtualAlloc(nx_code) failed");
    if (nx_code) nx_code[0] = 0xC3; /* ret */

    /* Run non-crashing checks first so red-before reports all behavioral failures before guard/NX crashes */
    test_winhttp();
    test_netapi32_ext();
    {
        HANDLE stok = NULL;
        STARTUPINFOA si; memset(&si, 0, sizeof si); si.cb = sizeof si;
        PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
        char self[MAX_PATH], cmd[] = "test_sib_net_http_1440.exe as_system";
        DWORD code = 99;
        GetModuleFileNameA(NULL, self, sizeof self);
        CHECK(LogonUserA("SYSTEM", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &stok) && stok &&
              CreateProcessAsUserA(stok, self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
              "spawn SYSTEM child for NetpAccessCheckAndAudit: %lu", GetLastError());
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 &&
                  GetExitCodeProcess(pi.hProcess, &code) && code == 0,
                  "SYSTEM child NetpAccessCheckAndAudit exit=%lu", (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (stok) CloseHandle(stok);
    }
    test_ws2_ext(nx_code);
    test_rasapi32();
    test_dplay(nx_code);

    if (nx_code) VirtualFree(nx_code, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_SIB_NET_HTTP_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_SIB_NET_HTTP_1440 FAILED (%d failures)\n", g_fails);
    fflush(stdout);
    return 1;
}
