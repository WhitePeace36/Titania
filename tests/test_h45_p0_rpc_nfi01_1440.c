/*
 * Regression tests for Bug Hunt 45 P0 H45-NFI-01 + P1 H45-NFI-08 (src/rpc_rt.cpp):
 *   1. H45-NFI-01: I_RpcAllocate/I_RpcFree, I_RpcGetBuffer/I_RpcFreeBuffer single-snapshot
 *      BufferLength/Buffer (including i386 0xFFFFFFF8 + 8 wrap & concurrent racer mutating
 *      msg.BufferLength and msg.Buffer), RO/PAGE_NOACCESS pointers across RpcStringFreeA/W,
 *      RpcStringBindingCompose/Parse, RpcBindingFrom/ToStringBinding, RpcBindingCopy/Free,
 *      RpcBindingSet/InqObject, RpcServerInqBindings, RpcBindingVectorFree, RpcEpRegister/Unregister,
 *      RpcSs/SmDestroyClientContext, I_RpcBindingInqTransportType, RpcBindingServerFromClient.
 *   2. H45-NFI-08: tt_rpc_account_name() off-guard atomic publication (no __cxa_guard_acquire
 *      or guest-hookable GetUserNameExW) tested via concurrent RpcServerInqDefaultPrincNameA/W
 *      and live ncalrpc server stub RpcBindingInqAuthClientA/W + I_RpcBindingInqLocalClientPID.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <rpc.h>
#include <rpcndr.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef void *(WINAPI *pI_RpcAllocate_t)(unsigned int);
typedef void  (WINAPI *pI_RpcFree_t)(void *);
typedef RPC_STATUS (WINAPI *pI_RpcBindingInqLocalClientPID_t)(RPC_BINDING_HANDLE, unsigned long *);
typedef RPC_STATUS (WINAPI *pI_RpcBindingInqTransportType_t)(RPC_BINDING_HANDLE, unsigned int *);

static const RPC_SYNTAX_IDENTIFIER g_ndr = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};

static const RPC_SYNTAX_IDENTIFIER g_if_id = {
    { 0x45A01440u, 0x1440, 0x4501, { 0x9A, 0xB1, 0x45, 0x01, 0x08, 0x14, 0x40, 0xAA } },
    { 1, 0 }
};

/* ================================================================== 1. I_RpcAllocate/I_RpcFree & I_RpcGetBuffer/I_RpcFreeBuffer */

typedef struct {
    RPC_MESSAGE *msg;
    volatile LONG stop;
} GetBufRaceArg;

static DWORD WINAPI getbuf_racer_fn(void *arg)
{
    GetBufRaceArg *r = (GetBufRaceArg *)arg;
    unsigned n = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        r->msg->BufferLength = (n & 1u) ? 0xFFFFFFF8u : 64u;
        r->msg->Buffer = (void *)(uintptr_t)0x1234u;
        n++;
    }
    return 0;
}

static void test_rpc_alloc_and_getbuffer(void *ro_page, void *noacc_page)
{
    HMODULE rpc = GetModuleHandleA("rpcrt4.dll");
    if (!rpc) rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "rpcrt4.dll handle missing");
    if (!rpc) return;

    pI_RpcAllocate_t pAlloc = (pI_RpcAllocate_t)(void *)GetProcAddress(rpc, "I_RpcAllocate");
    pI_RpcFree_t pFree = (pI_RpcFree_t)(void *)GetProcAddress(rpc, "I_RpcFree");
    CHECK(pAlloc != NULL && pFree != NULL, "I_RpcAllocate/I_RpcFree missing");
    if (pAlloc && pFree) {
        void *p1 = pAlloc(128);
        CHECK(p1 != NULL, "I_RpcAllocate(128) failed");
        if (p1) { memset(p1, 0x5A, 128); pFree(p1); }
        void *p0 = pAlloc(0);
        CHECK(p0 != NULL, "I_RpcAllocate(0) failed");
        if (p0) pFree(p0);
        pFree(NULL);
    }

    RPC_BINDING_HANDLE bh = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[h45_getbuf_ep]", &bh) == 0 && bh != NULL,
          "RpcBindingFromStringBindingA failed");
    if (!bh) return;

    /* Valid I_RpcGetBuffer + I_RpcFreeBuffer + repeat free */
    RPC_MESSAGE m;
    memset(&m, 0, sizeof m);
    m.Handle = bh;
    m.BufferLength = 64;
    CHECK(I_RpcGetBuffer(&m) == 0 && m.Buffer != NULL, "I_RpcGetBuffer(64) failed");
    if (m.Buffer) {
        memset(m.Buffer, 0xA5, 64);
        CHECK(I_RpcFreeBuffer(&m) == 0, "I_RpcFreeBuffer failed");
        CHECK(I_RpcFreeBuffer(&m) == 0, "repeat I_RpcFreeBuffer must not double-free");
    }

    /* Overflow / oversized BufferLength (0xFFFFFFF8 + 8 wraps to 0 on i386) */
    memset(&m, 0, sizeof m);
    m.Handle = bh;
    m.BufferLength = 0xFFFFFFF8u;
    m.Buffer = (void *)(uintptr_t)0x5678u;
    CHECK(I_RpcGetBuffer(&m) == RPC_S_OUT_OF_MEMORY && m.Buffer == (void *)(uintptr_t)0x5678u,
          "I_RpcGetBuffer(0xFFFFFFF8) must return RPC_S_OUT_OF_MEMORY without touching Buffer");

    m.BufferLength = 0x7FFFFFF1u;
    CHECK(I_RpcGetBuffer(&m) == RPC_S_OUT_OF_MEMORY, "I_RpcGetBuffer(0x7FFFFFF1) must return RPC_S_OUT_OF_MEMORY");

    /* NULL / PAGE_NOACCESS / PAGE_READONLY RPC_MESSAGE* */
    CHECK(I_RpcGetBuffer(NULL) == RPC_S_INVALID_ARG, "I_RpcGetBuffer(NULL)");
    CHECK(I_RpcGetBuffer((RPC_MESSAGE *)noacc_page) == RPC_S_INVALID_ARG, "I_RpcGetBuffer(NOACCESS)");
    CHECK(I_RpcGetBuffer((RPC_MESSAGE *)ro_page) == RPC_S_INVALID_ARG, "I_RpcGetBuffer(RO)");

    CHECK(I_RpcFreeBuffer(NULL) == RPC_S_INVALID_ARG, "I_RpcFreeBuffer(NULL)");
    CHECK(I_RpcFreeBuffer((RPC_MESSAGE *)noacc_page) == RPC_S_INVALID_ARG, "I_RpcFreeBuffer(NOACCESS)");

    /* RO RPC_MESSAGE pointing at a live allocated buffer should read & free cleanly */
    {
        DWORD oldp = 0;
        RPC_MESSAGE *ro_m = (RPC_MESSAGE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_m != NULL, "VirtualAlloc ro_m");
        if (ro_m) {
            memset(ro_m, 0, sizeof *ro_m);
            ro_m->Handle = bh;
            ro_m->BufferLength = 32;
            CHECK(I_RpcGetBuffer(ro_m) == 0 && ro_m->Buffer != NULL, "I_RpcGetBuffer(ro_m)");
            VirtualProtect(ro_m, 4096, PAGE_READONLY, &oldp);
            CHECK(I_RpcGetBuffer(ro_m) == RPC_S_INVALID_ARG, "I_RpcGetBuffer(ro_m after RO)");
            CHECK(I_RpcFreeBuffer(ro_m) == 0, "I_RpcFreeBuffer(ro_m RO)");
            VirtualFree(ro_m, 0, MEM_RELEASE);
        }
    }

    /* Concurrent race: racer mutates BufferLength (64 <-> 0xFFFFFFF8) and Buffer (0x1234) */
    {
        RPC_MESSAGE race_m;
        memset(&race_m, 0, sizeof race_m);
        race_m.Handle = bh;
        race_m.BufferLength = 64;
        GetBufRaceArg rarg = { &race_m, 0 };
        HANDLE th = CreateThread(NULL, 0, getbuf_racer_fn, &rarg, 0, NULL);
        CHECK(th != NULL, "CreateThread getbuf_racer_fn");
        if (th) {
            int ok_cnt = 0, oom_cnt = 0;
            for (int i = 0; i < 400; i++) {
                race_m.BufferLength = 64;
                RPC_STATUS st = I_RpcGetBuffer(&race_m);
                if (st == 0) {
                    ok_cnt++;
                    I_RpcFreeBuffer(&race_m);
                } else if (st == RPC_S_OUT_OF_MEMORY) {
                    oom_cnt++;
                } else {
                    CHECK(0, "unexpected I_RpcGetBuffer race status %ld", (long)st);
                    break;
                }
            }
            InterlockedExchange(&rarg.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            /* Verify bogus 0x1234 was NEVER tracked into g_rpc_bufs */
            RPC_MESSAGE bogus;
            memset(&bogus, 0, sizeof bogus);
            bogus.Buffer = (void *)(uintptr_t)0x1234u;
            CHECK(I_RpcFreeBuffer(&bogus) == 0, "bogus 0x1234 must not be tracked/freed");
            CHECK(ok_cnt + oom_cnt == 400, "race loop completed (%d ok, %d oom)", ok_cnt, oom_cnt);
        }
    }

    CHECK(RpcBindingFree(&bh) == 0 && bh == NULL, "RpcBindingFree after getbuffer tests");
}

/* ================================================================== 2. String/Binding/Context RO & NOACCESS hardening */

static void test_string_and_binding_probes(void *ro_page, void *noacc_page)
{
    /* RpcStringFreeA/W: valid, NULL-inner, NULL-ptr, RO, NOACCESS */
    RPC_CSTR sa = NULL;
    RPC_WSTR sw = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)"ep_a", NULL, &sa) == 0 && sa != NULL,
          "RpcStringBindingComposeA");
    CHECK(RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"ep_w", NULL, &sw) == 0 && sw != NULL,
          "RpcStringBindingComposeW");

    CHECK(RpcStringFreeA(NULL) == RPC_S_INVALID_ARG, "RpcStringFreeA(NULL)");
    CHECK(RpcStringFreeA((RPC_CSTR *)ro_page) == RPC_S_INVALID_ARG, "RpcStringFreeA(RO)");
    CHECK(RpcStringFreeA((RPC_CSTR *)noacc_page) == RPC_S_INVALID_ARG, "RpcStringFreeA(NOACCESS)");
    CHECK(RpcStringFreeW(NULL) == RPC_S_INVALID_ARG, "RpcStringFreeW(NULL)");
    CHECK(RpcStringFreeW((RPC_WSTR *)ro_page) == RPC_S_INVALID_ARG, "RpcStringFreeW(RO)");
    CHECK(RpcStringFreeW((RPC_WSTR *)noacc_page) == RPC_S_INVALID_ARG, "RpcStringFreeW(NOACCESS)");

    CHECK(RpcStringFreeA(&sa) == 0 && sa == NULL, "RpcStringFreeA(valid)");
    CHECK(RpcStringFreeA(&sa) == 0 && sa == NULL, "RpcStringFreeA(already NULL)");
    CHECK(RpcStringFreeW(&sw) == 0 && sw == NULL, "RpcStringFreeW(valid)");
    CHECK(RpcStringFreeW(&sw) == 0 && sw == NULL, "RpcStringFreeW(already NULL)");

    /* Compose / Parse with RO & NOACCESS inputs/outputs */
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)"ep", NULL, (RPC_CSTR *)ro_page) == RPC_S_INVALID_ARG,
          "ComposeA RO out");
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)noacc_page, NULL, NULL, NULL, &sa) == RPC_S_INVALID_ARG,
          "ComposeA NOACCESS in");
    CHECK(RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncalrpc", NULL, (RPC_WSTR)L"ep", NULL, (RPC_WSTR *)ro_page) == RPC_S_INVALID_ARG,
          "ComposeW RO out");
    CHECK(RpcStringBindingComposeW(NULL, (RPC_WSTR)noacc_page, NULL, NULL, NULL, &sw) == RPC_S_INVALID_ARG,
          "ComposeW NOACCESS in");

    CHECK(RpcStringBindingParseA((RPC_CSTR)"ncalrpc:[ep]", NULL, (RPC_CSTR *)ro_page, NULL, NULL, NULL) == RPC_S_INVALID_ARG,
          "ParseA RO out");
    CHECK(RpcStringBindingParseA((RPC_CSTR)noacc_page, NULL, &sa, NULL, NULL, NULL) == RPC_S_INVALID_ARG,
          "ParseA NOACCESS in");
    CHECK(RpcStringBindingParseW((RPC_WSTR)L"ncalrpc:[ep]", NULL, (RPC_WSTR *)ro_page, NULL, NULL, NULL) == RPC_S_INVALID_ARG,
          "ParseW RO out");
    CHECK(RpcStringBindingParseW((RPC_WSTR)noacc_page, NULL, &sw, NULL, NULL, NULL) == RPC_S_INVALID_ARG,
          "ParseW NOACCESS in");

    RPC_CSTR p_ps = NULL, p_ep = NULL;
    CHECK(RpcStringBindingParseA((RPC_CSTR)"ncalrpc:[ep1]", NULL, &p_ps, NULL, &p_ep, NULL) == 0 &&
          p_ps && strcmp((const char *)p_ps, "ncalrpc") == 0 && p_ep && strcmp((const char *)p_ep, "ep1") == 0,
          "ParseA valid");
    RpcStringFreeA(&p_ps);
    RpcStringFreeA(&p_ep);

    /* RpcBindingFromStringBinding / ToStringBinding / Copy / SetObject / InqObject / Free */
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[ep]", (RPC_BINDING_HANDLE *)ro_page) == RPC_S_INVALID_ARG,
          "FromStringA RO out");
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)noacc_page, (RPC_BINDING_HANDLE *)noacc_page) == RPC_S_INVALID_ARG,
          "FromStringA NOACCESS");
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)L"ncalrpc:[ep]", (RPC_BINDING_HANDLE *)ro_page) == RPC_S_INVALID_ARG,
          "FromStringW RO out");
    CHECK(RpcBindingFromStringBindingW((RPC_WSTR)noacc_page, (RPC_BINDING_HANDLE *)noacc_page) == RPC_S_INVALID_ARG,
          "FromStringW NOACCESS");

    RPC_BINDING_HANDLE h = NULL, h2 = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[ep_probe]", &h) == 0 && h != NULL, "FromStringA valid");
    CHECK(RpcBindingToStringBindingA(h, (RPC_CSTR *)ro_page) == RPC_S_INVALID_ARG, "ToStringA RO");
    CHECK(RpcBindingToStringBindingW(h, (RPC_WSTR *)noacc_page) == RPC_S_INVALID_ARG, "ToStringW NOACCESS");
    CHECK(RpcBindingToStringBindingA(h, &sa) == 0 && sa && strstr((const char *)sa, "ep_probe") != NULL, "ToStringA valid");
    RpcStringFreeA(&sa);
    CHECK(RpcBindingToStringBindingW(h, &sw) == 0 && sw && wcsstr(sw, L"ep_probe") != NULL, "ToStringW valid");
    RpcStringFreeW(&sw);

    CHECK(RpcBindingCopy(h, (RPC_BINDING_HANDLE *)ro_page) == RPC_S_INVALID_ARG, "BindingCopy RO");
    CHECK(RpcBindingCopy(h, &h2) == 0 && h2 != NULL, "BindingCopy valid");

    UUID u_in = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } }, u_out;
    memset(&u_out, 0, sizeof u_out);
    CHECK(RpcBindingSetObject(h, (UUID *)noacc_page) == RPC_S_INVALID_ARG, "SetObject NOACCESS");
    CHECK(RpcBindingSetObject(h, &u_in) == 0, "SetObject valid");
    CHECK(RpcBindingInqObject(h, (UUID *)ro_page) == RPC_S_INVALID_ARG, "InqObject RO");
    CHECK(RpcBindingInqObject(h, &u_out) == 0 && memcmp(&u_in, &u_out, sizeof u_in) == 0, "InqObject valid");

    /* RpcBindingFree on RO pointer must fail cleanly without freeing h */
    {
        DWORD oldp = 0;
        RPC_BINDING_HANDLE *ro_h = (RPC_BINDING_HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_h != NULL, "VirtualAlloc ro_h");
        if (ro_h) {
            *ro_h = h;
            VirtualProtect(ro_h, 4096, PAGE_READONLY, &oldp);
            CHECK(RpcBindingFree(ro_h) == RPC_S_INVALID_ARG, "RpcBindingFree(RO) must return RPC_S_INVALID_ARG");
            VirtualFree(ro_h, 0, MEM_RELEASE);
        }
        /* h must still be valid */
        CHECK(RpcBindingToStringBindingA(h, &sa) == 0 && sa != NULL, "h remained valid after RpcBindingFree(RO)");
        RpcStringFreeA(&sa);
    }
    CHECK(RpcBindingFree((RPC_BINDING_HANDLE *)noacc_page) == RPC_S_INVALID_ARG, "RpcBindingFree(NOACCESS)");
    CHECK(RpcBindingFree(&h) == 0 && h == NULL, "RpcBindingFree(h)");
    CHECK(RpcBindingFree(&h2) == 0 && h2 == NULL, "RpcBindingFree(h2)");

    /* RpcBindingVectorFree / RpcSsDestroyClientContext / RpcSmDestroyClientContext with RO/NOACCESS */
    CHECK(RpcBindingVectorFree(NULL) == RPC_S_INVALID_ARG, "RpcBindingVectorFree(NULL)");
    CHECK(RpcBindingVectorFree((RPC_BINDING_VECTOR **)ro_page) == RPC_S_INVALID_ARG, "RpcBindingVectorFree(RO)");
    CHECK(RpcBindingVectorFree((RPC_BINDING_VECTOR **)noacc_page) == RPC_S_INVALID_ARG, "RpcBindingVectorFree(NOACCESS)");

    RpcSsDestroyClientContext(NULL);
    RpcSsDestroyClientContext((void **)ro_page);
    RpcSsDestroyClientContext((void **)noacc_page);
    CHECK((DWORD)RpcSmDestroyClientContext((void **)ro_page) == 0xC0000005u, "RpcSmDestroyClientContext(RO)");
    CHECK((DWORD)RpcSmDestroyClientContext((void **)noacc_page) == 0xC0000005u, "RpcSmDestroyClientContext(NOACCESS)");
}

/* ================================================================== 3. H45-NFI-08: tt_rpc_account_name & server auth/PID/transport */

static void *g_ro_page = NULL;
static void *g_noacc_page = NULL;
static volatile LONG g_stub_ran = 0;
static volatile LONG g_stub_ok = 0;

static void __RPC_STUB rpc_auth_probe_stub(PRPC_MESSAGE m)
{
    int ok = 1;
    InterlockedIncrement(&g_stub_ran);

    HMODULE rpc = GetModuleHandleA("rpcrt4.dll");
    pI_RpcBindingInqLocalClientPID_t pInqPid = (pI_RpcBindingInqLocalClientPID_t)(void *)GetProcAddress(rpc, "I_RpcBindingInqLocalClientPID");
    pI_RpcBindingInqTransportType_t pInqTrans = (pI_RpcBindingInqTransportType_t)(void *)GetProcAddress(rpc, "I_RpcBindingInqTransportType");

    /* RpcBindingInqAuthClientW valid + RO/NOACCESS */
    RPC_AUTHZ_HANDLE privs = NULL;
    RPC_WSTR princ_w = (RPC_WSTR)(uintptr_t)0x1234u;
    unsigned long level = 0, svc = 0, authz = 99;
    if (RpcBindingInqAuthClientW(m->Handle, &privs, &princ_w, &level, &svc, &authz) != 0) ok = 0;
#ifndef _WIN64
    if ((uintptr_t)privs >= 0x80000000u) ok = 0; /* non-LAA i386: guest < 2 GiB */
#endif
    if (!privs || !wcschr((const WCHAR *)privs, L'\\')) ok = 0;
    if (princ_w != NULL) ok = 0; /* LRPC sets princ = NULL */
    if (level != RPC_C_AUTHN_LEVEL_PKT_PRIVACY || svc != RPC_C_AUTHN_WINNT || authz != 0) ok = 0;

    if (RpcBindingInqAuthClientW(m->Handle, (RPC_AUTHZ_HANDLE *)g_ro_page, NULL, NULL, NULL, NULL) != RPC_S_INVALID_ARG) ok = 0;
    if (RpcBindingInqAuthClientW(m->Handle, NULL, NULL, (unsigned long *)g_noacc_page, NULL, NULL) != RPC_S_INVALID_ARG) ok = 0;

    /* RpcBindingInqAuthClientA valid + RO/NOACCESS */
    RPC_CSTR princ_a = (RPC_CSTR)(uintptr_t)0x1234u;
    privs = NULL; level = 0; svc = 0; authz = 99;
    if (RpcBindingInqAuthClientA(m->Handle, &privs, &princ_a, &level, &svc, &authz) != 0) ok = 0;
#ifndef _WIN64
    if ((uintptr_t)privs >= 0x80000000u) ok = 0; /* non-LAA i386: guest < 2 GiB */
#endif
    if (!privs || princ_a != NULL || level != RPC_C_AUTHN_LEVEL_PKT_PRIVACY || svc != RPC_C_AUTHN_WINNT || authz != 0) ok = 0;
    if (RpcBindingInqAuthClientA(m->Handle, NULL, (RPC_CSTR *)g_ro_page, NULL, NULL, NULL) != RPC_S_INVALID_ARG) ok = 0;

    /* I_RpcBindingInqLocalClientPID valid + RO/NOACCESS */
    if (pInqPid) {
        unsigned long cpid = 0;
        if (pInqPid(m->Handle, &cpid) != 0 || cpid != GetCurrentProcessId()) ok = 0;
        if (pInqPid(m->Handle, (unsigned long *)g_ro_page) != RPC_S_INVALID_ARG) ok = 0;
        if (pInqPid(m->Handle, (unsigned long *)g_noacc_page) != RPC_S_INVALID_ARG) ok = 0;
    }

    /* I_RpcBindingInqTransportType valid + RO/NOACCESS */
    if (pInqTrans) {
        unsigned int tt = 0;
        if (pInqTrans(m->Handle, &tt) != 0 || tt != 4u /* TRANSPORT_TYPE_LPC */) ok = 0;
        if (pInqTrans(m->Handle, (unsigned int *)g_ro_page) != RPC_S_INVALID_ARG) ok = 0;
        if (pInqTrans(m->Handle, (unsigned int *)g_noacc_page) != RPC_S_INVALID_ARG) ok = 0;
    }

    /* RpcBindingServerFromClient valid + RO/NOACCESS */
    RPC_BINDING_HANDLE srv_b = NULL;
    if (RpcBindingServerFromClient(m->Handle, (RPC_BINDING_HANDLE *)g_ro_page) != RPC_S_INVALID_ARG) ok = 0;
    if (RpcBindingServerFromClient(m->Handle, &srv_b) != 0 || !srv_b) ok = 0;
    else RpcBindingFree(&srv_b);

    if (ok) InterlockedIncrement(&g_stub_ok);

    m->BufferLength = 4;
    if (I_RpcGetBuffer(m) == 0) {
        DWORD resp = ok ? 0x00C0FFEEu : 0xBAD00001u;
        memcpy(m->Buffer, &resp, 4);
    }
}

typedef struct {
    WCHAR expected_w[512];
    int ok_count;
} PrincWorkerArg;

static DWORD WINAPI princ_worker_fn(void *arg)
{
    PrincWorkerArg *a = (PrincWorkerArg *)arg;
    a->ok_count = 0;
    for (int i = 0; i < 40; i++) {
        RPC_WSTR pw = NULL;
        RPC_CSTR pa = NULL;
        if (RpcServerInqDefaultPrincNameW(RPC_C_AUTHN_WINNT, &pw) == 0 && pw) {
            if (_wcsicmp(pw, a->expected_w) == 0) a->ok_count++;
            RpcStringFreeW(&pw);
        }
        if (RpcServerInqDefaultPrincNameA(RPC_C_AUTHN_GSS_NEGOTIATE, &pa) == 0 && pa) {
            if (strchr((const char *)pa, '\\') != NULL) a->ok_count++;
            RpcStringFreeA(&pa);
        }
    }
    return 0;
}

static void test_account_name_and_server_paths(void *ro_page, void *noacc_page)
{
    g_ro_page = ro_page;
    g_noacc_page = noacc_page;

    /* Expected DOMAIN\user */
    WCHAR comp[256] = { 0 }, user[256] = { 0 }, expected[512] = { 0 };
    DWORD cn = 256, un = 256;
    CHECK(GetComputerNameW(comp, &cn), "GetComputerNameW");
    CHECK(GetUserNameW(user, &un), "GetUserNameW");
    _snwprintf(expected, 512, L"%ls\\%ls", comp, user);

    /* Concurrent threads hitting tt_rpc_account_name() on first init */
    HANDLE ths[4];
    PrincWorkerArg pargs[4];
    for (int i = 0; i < 4; i++) {
        wcscpy(pargs[i].expected_w, expected);
        pargs[i].ok_count = 0;
        ths[i] = CreateThread(NULL, 0, princ_worker_fn, &pargs[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread princ_worker %d", i);
    }
    WaitForMultipleObjects(4, ths, TRUE, 10000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(ths[i]);
        CHECK(pargs[i].ok_count == 80, "princ_worker %d ok_count=%d expected 80", i, pargs[i].ok_count);
    }

    CHECK(RpcServerInqDefaultPrincNameW(RPC_C_AUTHN_WINNT, (RPC_WSTR *)ro_page) == RPC_S_INVALID_ARG,
          "RpcServerInqDefaultPrincNameW(RO)");
    CHECK(RpcServerInqDefaultPrincNameA(RPC_C_AUTHN_WINNT, (RPC_CSTR *)noacc_page) == RPC_S_INVALID_ARG,
          "RpcServerInqDefaultPrincNameA(NOACCESS)");

    /* Start ncalrpc server & test RpcServerInqBindings / EpRegister / EpUnregister / live call */
    static RPC_DISPATCH_FUNCTION fns[] = { rpc_auth_probe_stub };
    static RPC_DISPATCH_TABLE dt = { 1, fns, 0 };
    static RPC_SERVER_INTERFACE srv_if;
    memset(&srv_if, 0, sizeof srv_if);
    srv_if.Length = sizeof srv_if;
    srv_if.InterfaceId = g_if_id;
    srv_if.TransferSyntax = g_ndr;
    srv_if.DispatchTable = &dt;

    char ep[64], sb[128];
    snprintf(ep, sizeof ep, "h45_nfi01_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(sb, sizeof sb, "ncalrpc:[%s]", ep);

    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == 0, "RpcServerUseProtseqEpA");
    CHECK(RpcServerRegisterIf(&srv_if, NULL, NULL) == 0, "RpcServerRegisterIf");

    CHECK(RpcServerInqBindings((RPC_BINDING_VECTOR **)ro_page) == RPC_S_INVALID_ARG, "RpcServerInqBindings(RO)");
    RPC_BINDING_VECTOR *bvec = NULL;
    CHECK(RpcServerInqBindings(&bvec) == 0 && bvec && bvec->Count >= 1, "RpcServerInqBindings valid");
    if (bvec) {
        CHECK(RpcEpRegisterA(&srv_if, (RPC_BINDING_VECTOR *)noacc_page, NULL, NULL) == RPC_S_INVALID_ARG,
              "RpcEpRegisterA(NOACCESS vec)");
        CHECK(RpcEpRegisterA((RPC_IF_HANDLE)noacc_page, bvec, NULL, NULL) == RPC_S_INVALID_ARG,
              "RpcEpRegisterA(NOACCESS if)");
        CHECK(RpcEpRegisterA(&srv_if, bvec, NULL, NULL) == 0, "RpcEpRegisterA valid");
        CHECK(RpcEpUnregister((RPC_IF_HANDLE)noacc_page, bvec, NULL) == RPC_S_INVALID_ARG,
              "RpcEpUnregister(NOACCESS if)");
        CHECK(RpcEpUnregister(&srv_if, bvec, NULL) == 0, "RpcEpUnregister valid");
        CHECK(RpcBindingVectorFree(&bvec) == 0 && bvec == NULL, "RpcBindingVectorFree valid");
    }

    CHECK(RpcServerListen(1, 10, TRUE) == 0, "RpcServerListen");

    RPC_CLIENT_INTERFACE ci;
    memset(&ci, 0, sizeof ci);
    ci.Length = sizeof ci;
    ci.InterfaceId = g_if_id;
    ci.TransferSyntax = g_ndr;

    RPC_BINDING_HANDLE ch = NULL;
    CHECK(RpcBindingFromStringBindingA((RPC_CSTR)sb, &ch) == 0 && ch != NULL, "client FromString");
    if (ch) {
        RPC_MESSAGE m;
        memset(&m, 0, sizeof m);
        m.Handle = ch;
        m.RpcInterfaceInformation = &ci;
        m.BufferLength = 4;
        CHECK(I_RpcGetBuffer(&m) == 0 && m.Buffer != NULL, "client I_RpcGetBuffer");
        if (m.Buffer) {
            DWORD req = 0x12345678u;
            memcpy(m.Buffer, &req, 4);
            RPC_STATUS st = I_RpcSendReceive(&m);
            CHECK(st == 0 && m.Buffer && m.BufferLength >= 4, "I_RpcSendReceive st=%ld", (long)st);
            if (st == 0 && m.Buffer && m.BufferLength >= 4) {
                DWORD resp = 0;
                memcpy(&resp, m.Buffer, 4);
                CHECK(resp == 0x00C0FFEEu, "server stub auth/PID/transport checks resp=0x%08lx", (unsigned long)resp);
                I_RpcFreeBuffer(&m);
            }
        }
        RpcBindingFree(&ch);
    }

    CHECK(g_stub_ran == 1 && g_stub_ok == 1, "server stub ran=%ld ok=%ld", g_stub_ran, g_stub_ok);
    CHECK(RpcMgmtStopServerListening(NULL) == 0, "RpcMgmtStopServerListening");
    CHECK(RpcMgmtWaitServerListen() == 0, "RpcMgmtWaitServerListen");
    CHECK(RpcServerUnregisterIf(&srv_if, NULL, 1) == 0, "RpcServerUnregisterIf");
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noacc_page != NULL, "VirtualAlloc guard pages");
    if (!ro_page || !noacc_page) return 1;
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_rpc_alloc_and_getbuffer(ro_page, noacc_page);
    test_string_and_binding_probes(ro_page, noacc_page);
    test_account_name_and_server_paths(ro_page, noacc_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noacc_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H45_P0_RPC_NFI01_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H45_P0_RPC_NFI01_1440 OK (%d checks)\n", g_checks);
    return 0;
}
