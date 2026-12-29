/*
 * Regression test for Hunt-8 Wave 2 Batch 2B (6 bugs):
 *   1. H8-J-1  (P1, rpcrt4_ext.cpp): Async RPC worker_done ordering before guest
 *              as->Event/Reserved[1] write, off-lock tt_peek_ptr(as->RuntimeInfo),
 *              and ac->notifying UnwindUndo on callback ExitThread.
 *   2. H8P-11  (P2, rpcrt4_ext.cpp): NdrPipeSendReceive unprobed sm->RpcMsg->Handle.
 *   3. H8-H-1  (P2, rpc_rt.cpp, kernelbase_appmodel_ext.cpp): guest memory writes
 *              under host ScopedLock (tt_rpc_sctx_marshal, GetPackageStatus*).
 *   4. H8P-6   (P1, orpc.cpp): read_msg pre-allocating up to 512 MiB throwing vector
 *              from untrusted 48-byte peer wire header before payload arrives.
 *   5. H8P-3   (P1, security_access.cpp): AccessCheckByTypeResultList unprobed
 *              granted/status writes + uncapped nlist throwing std::vector OOM.
 *   6. H8HP-12 (P3, security_access.cpp): token_snap SBO inline arrays for
 *              restrict_sids (SBO 4) & cap_sids (SBO 8) + heap spill parity.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcasync.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((LONG)0xC0000005L)
#endif
#ifndef STATUS_INSUFFICIENT_RESOURCES
#define STATUS_INSUFFICIENT_RESOURCES ((LONG)0xC000009AL)
#endif
#ifndef ERROR_NO_SYSTEM_RESOURCES
#define ERROR_NO_SYSTEM_RESOURCES 1450u
#endif

/* ================================================================== 1. H8P-11: NdrPipeSendReceive */

static void test_h8p11_ndr_pipe_sr(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!rpc) return;

    typedef void (WINAPI *fn_PipesInit)(PMIDL_STUB_MESSAGE, void *, void *, void *);
    typedef void (WINAPI *fn_GetPipeBuf)(PMIDL_STUB_MESSAGE, ULONG, void *);
    typedef void (WINAPI *fn_PipePull)(char *, void *, ULONG, ULONG *);
    typedef void (WINAPI *fn_PipeSR)(PMIDL_STUB_MESSAGE, void *);
    typedef void (WINAPI *fn_PipesDone)(PMIDL_STUB_MESSAGE);
    typedef void (WINAPI *fn_FreePB)(PRPC_MESSAGE);

    fn_PipesInit pInit = (fn_PipesInit)GetProcAddress(rpc, "NdrPipesInitialize");
    fn_GetPipeBuf pGetPB = (fn_GetPipeBuf)GetProcAddress(rpc, "NdrGetPipeBuffer");
    fn_PipePull pPull = (fn_PipePull)GetProcAddress(rpc, "NdrPipePull");
    fn_PipeSR pPipeSR = (fn_PipeSR)GetProcAddress(rpc, "NdrPipeSendReceive");
    fn_PipesDone pDone = (fn_PipesDone)GetProcAddress(rpc, "NdrPipesDone");
    fn_FreePB pFreePB = (fn_FreePB)GetProcAddress(rpc, "I_RpcFreePipeBuffer");
    CHECK(pInit && pGetPB && pPull && pPipeSR && pDone, "NdrPipe* exports missing");
    if (!pInit || !pGetPB || !pPull || !pPipeSR || !pDone) return;

    /* 1a: Invalid non-NULL sm->RpcMsg (0x1) MUST NOT crash host with SIGSEGV */
    MIDL_STUB_MESSAGE bad_sm;
    memset(&bad_sm, 0, sizeof bad_sm);
    bad_sm.RpcMsg = (PRPC_MESSAGE)(uintptr_t)0x1;
    pPipeSR(&bad_sm, NULL);

    /* 1b: PAGE_NOACCESS sm->RpcMsg MUST NOT crash host */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (noacc) {
        memset(&bad_sm, 0, sizeof bad_sm);
        bad_sm.RpcMsg = (PRPC_MESSAGE)noacc;
        pPipeSR(&bad_sm, NULL);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* 1c: Valid NdrPipeSendReceive -> NdrPipePull still works */
    RPC_MESSAGE pmsg;
    MIDL_STUB_MESSAGE psm;
    memset(&pmsg, 0, sizeof pmsg);
    memset(&psm, 0, sizeof psm);
    psm.RpcMsg = &pmsg;
    char pipe_desc[64];
    memset(pipe_desc, 0, sizeof pipe_desc);
    pInit(&psm, pipe_desc, NULL, NULL);
    pGetPB(&psm, 64, NULL);
    CHECK(psm.Buffer != NULL, "NdrGetPipeBuffer");
    if (psm.Buffer) {
        memcpy(psm.Buffer, "H8P1", 4);
        psm.Buffer += 4;
        pPipeSR(&psm, pipe_desc);
        char pulled[16];
        memset(pulled, 0, sizeof pulled);
        ULONG got = 0;
        pPull(pipe_desc, pulled, sizeof pulled, &got);
        CHECK(got == 4 && memcmp(pulled, "H8P1", 4) == 0, "NdrPipeSendReceive roundtrip got=%lu", (unsigned long)got);
    }
    pDone(&psm);
    if (pmsg.Buffer && pFreePB) pFreePB(&pmsg);
}

/* ================================================================== 2. H8P-3: AccessCheckByTypeResultList */

static void test_h8p3_access_check_result_list(void)
{
    HANDLE proc_tok = NULL, imp_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &proc_tok), "OpenProcessToken");
    if (!proc_tok) return;
    CHECK(DuplicateToken(proc_tok, SecurityImpersonation, &imp_tok), "DuplicateToken");
    CloseHandle(proc_tok);
    if (!imp_tok) return;

    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("O:WDG:WDD:(A;;0x000F000F;;;WD)", SDDL_REVISION_1, &sd, NULL),
          "ConvertStringSecurityDescriptorToSecurityDescriptorA");
    if (!sd) { CloseHandle(imp_tok); return; }

    GENERIC_MAPPING gm = { 0x00010001u, 0x00020002u, 0x00040004u, 0x000F000Fu };
    GUID g_root = { 0x11111111, 0x2222, 0x3333, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    GUID g_child = { 0x44444444, 0x5555, 0x6666, { 8, 7, 6, 5, 4, 3, 2, 1 } };
    OBJECT_TYPE_LIST otl[2] = {
        { 0, 0, &g_root },
        { 1, 0, &g_child },
    };

    BYTE priv_buf[256];
    DWORD priv_len = sizeof priv_buf;
    DWORD granted[2] = { 0, 0 };
    DWORD status[2] = { 99, 99 };

    /* 2a: Valid AccessCheckByTypeResultList still succeeds */
    BOOL ok = AccessCheckByTypeResultList(sd, NULL, imp_tok, 0x00010001u, otl, 2, &gm,
                                          (PPRIVILEGE_SET)priv_buf, &priv_len, granted, status);
    CHECK(ok && granted[0] == 0x00010001u && granted[1] == 0x00010001u && status[0] == 0 && status[1] == 0,
          "valid AccessCheckByTypeResultList ok=%d err=%lu g0=%#lx s0=%lu", ok, (unsigned long)GetLastError(),
          (unsigned long)granted[0], (unsigned long)status[0]);

    /* 2b: Read-only granted[] / status[] MUST NOT SIGSEGV -> FALSE + ERROR_NOACCESS */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (ro_page) {
        priv_len = sizeof priv_buf;
        SetLastError(0);
        ok = AccessCheckByTypeResultList(sd, NULL, imp_tok, 0x00010001u, otl, 2, &gm,
                                         (PPRIVILEGE_SET)priv_buf, &priv_len, (DWORD *)ro_page, status);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "RO granted ok=%d err=%lu (expected 998)", ok, (unsigned long)GetLastError());

        priv_len = sizeof priv_buf;
        SetLastError(0);
        ok = AccessCheckByTypeResultList(sd, NULL, imp_tok, 0x00010001u, otl, 2, &gm,
                                         (PPRIVILEGE_SET)priv_buf, &priv_len, granted, (DWORD *)ro_page);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "RO status ok=%d err=%lu (expected 998)", ok, (unsigned long)GetLastError());
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* 2c: Invalid non-NULL granted pointer (0x1) -> FALSE + ERROR_NOACCESS */
    priv_len = sizeof priv_buf;
    SetLastError(0);
    ok = AccessCheckByTypeResultList(sd, NULL, imp_tok, 0x00010001u, otl, 2, &gm,
                                     (PPRIVILEGE_SET)priv_buf, &priv_len, (DWORD *)(uintptr_t)0x1, status);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "bad ptr granted ok=%d err=%lu", ok, (unsigned long)GetLastError());

    /* 2d: nlist multiplication overflow (0x40000001 * 4 overflows 32-bit size_t) -> ERROR_NOACCESS */
    priv_len = sizeof priv_buf;
    SetLastError(0);
    ok = AccessCheckByTypeResultList(sd, NULL, imp_tok, 0x00010001u, otl, 0x40000001u, &gm,
                                     (PPRIVILEGE_SET)priv_buf, &priv_len, granted, status);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "overflow nlist ok=%d err=%lu", ok, (unsigned long)GetLastError());

    /* 2e: Valid mapped nlist = 65537 succeeds without artificial 65536 cap (H20-S5-37) */
    const DWORD big_n = 65537u;
    OBJECT_TYPE_LIST *big_list = (OBJECT_TYPE_LIST *)VirtualAlloc(NULL, big_n * sizeof(OBJECT_TYPE_LIST), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD *big_g = (DWORD *)VirtualAlloc(NULL, big_n * sizeof(DWORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD *big_s = (DWORD *)VirtualAlloc(NULL, big_n * sizeof(DWORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_list && big_g && big_s, "VirtualAlloc big_n arrays");
    if (big_list && big_g && big_s) {
        big_list[0].Level = 0;
        big_list[0].Sbz = 0;
        big_list[0].ObjectType = &g_root;
        for (DWORD i = 1; i < big_n; i++) {
            big_list[i].Level = 1;
            big_list[i].Sbz = 0;
            big_list[i].ObjectType = &g_child;
        }
        priv_len = sizeof priv_buf;
        SetLastError(0);
        ok = AccessCheckByTypeResultList(sd, NULL, imp_tok, 0x00010001u, big_list, big_n, &gm,
                                         (PPRIVILEGE_SET)priv_buf, &priv_len, big_g, big_s);
        CHECK(ok && big_s[0] == 0 && big_s[big_n - 1] == 0 && (big_g[0] & 0x00010001u) == 0x00010001u,
              "nlist=65537 Win32 ok=%d err=%lu st0=%lu stLast=%lu",
              ok, (unsigned long)GetLastError(), (unsigned long)big_s[0], (unsigned long)big_s[big_n - 1]);

        typedef LONG (WINAPI *fn_NtACRL)(PSECURITY_DESCRIPTOR, PSID, HANDLE, DWORD, POBJECT_TYPE_LIST, ULONG,
                                         PGENERIC_MAPPING, PPRIVILEGE_SET, PULONG, LPDWORD, LONG *);
        fn_NtACRL pNtACRL = (fn_NtACRL)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtAccessCheckByTypeResultList");
        CHECK(pNtACRL != NULL, "NtAccessCheckByTypeResultList export");
        if (pNtACRL) {
            ULONG np = sizeof priv_buf;
            LONG st = pNtACRL(sd, NULL, imp_tok, 0x00010001u, big_list, big_n, &gm,
                              (PPRIVILEGE_SET)priv_buf, &np, big_g, (LONG *)big_s);
            CHECK(st == 0 && big_s[0] == 0 && big_s[big_n - 1] == 0,
                  "nlist=65537 Nt st=%#lx", (unsigned long)st);
        }
    }
    if (big_list) VirtualFree(big_list, 0, MEM_RELEASE);
    if (big_g) VirtualFree(big_g, 0, MEM_RELEASE);
    if (big_s) VirtualFree(big_s, 0, MEM_RELEASE);

    LocalFree(sd);
    CloseHandle(imp_tok);
}

/* ================================================================== 3. H8HP-12: SBO inline + heap spill */

static PSID make_custom_sid(DWORD sub0, DWORD sub1)
{
    SID_IDENTIFIER_AUTHORITY auth = { { 0, 0, 0, 0, 0, 15 } }; /* SECURITY_APP_PACKAGE_AUTHORITY */
    PSID sid = NULL;
    if (!AllocateAndInitializeSid(&auth, 2, sub0, sub1, 0, 0, 0, 0, 0, 0, &sid)) return NULL;
    return sid;
}

static BOOL build_sd_for_sids(PSID owner_sid, PSID allow1, PSID allow2, PSECURITY_DESCRIPTOR *out_sd, PACL *out_dacl)
{
    DWORD dacl_sz = sizeof(ACL) + 2 * (sizeof(ACCESS_ALLOWED_ACE) + 68);
    PACL dacl = (PACL)LocalAlloc(LPTR, dacl_sz);
    PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH);
    if (!dacl || !sd) { LocalFree(dacl); LocalFree(sd); return FALSE; }
    if (!InitializeAcl(dacl, dacl_sz, ACL_REVISION) ||
        !AddAccessAllowedAce(dacl, ACL_REVISION, 0x00010001u, allow1) ||
        (allow2 && !AddAccessAllowedAce(dacl, ACL_REVISION, 0x00010001u, allow2)) ||
        !InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(sd, owner_sid, FALSE) ||
        !SetSecurityDescriptorGroup(sd, owner_sid, FALSE) ||
        !SetSecurityDescriptorDacl(sd, TRUE, dacl, FALSE)) {
        LocalFree(dacl);
        LocalFree(sd);
        return FALSE;
    }
    *out_sd = sd;
    *out_dacl = dacl;
    return TRUE;
}

static void test_h8hp12_sbo_tokens(void)
{
    HANDLE proc_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc_tok), "OpenProcessToken");
    if (!proc_tok) return;

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID wd = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &wd), "World SID");
    if (!wd) { CloseHandle(proc_tok); return; }

    GENERIC_MAPPING gm = { 0x00010001u, 0x00020002u, 0x00040004u, 0x000F000Fu };

    /* 3a: Restricted tokens: 2 SIDs (inline SBO <= 4) and 6 SIDs (heap spill > 4) */
    PSID rsids[6];
    SID_AND_ATTRIBUTES r_attr[6];
    for (int i = 0; i < 6; i++) {
        rsids[i] = make_custom_sid(90, (DWORD)(100 + i));
        CHECK(rsids[i] != NULL, "make_custom_sid r[%d]", i);
        r_attr[i].Sid = rsids[i];
        r_attr[i].Attributes = 0;
    }
    PSID r_unheld = make_custom_sid(90, 999);
    for (int pass = 0; pass < 2; pass++) {
        DWORD cnt = (pass == 0) ? 2u : 6u;
        HANDLE rtok = NULL, rimp = NULL;
        CHECK(CreateRestrictedToken(proc_tok, 0, 0, NULL, 0, NULL, cnt, r_attr, &rtok),
              "CreateRestrictedToken cnt=%lu err=%lu", (unsigned long)cnt, (unsigned long)GetLastError());
        if (rtok) {
            CHECK(DuplicateToken(rtok, SecurityImpersonation, &rimp), "DuplicateToken rtok");
            CloseHandle(rtok);
        }
        if (rimp) {
            /* Match last restricting SID (index 1 for SBO, index 5 for heap spill) + Everyone */
            PSECURITY_DESCRIPTOR sd_ok = NULL, sd_no = NULL;
            PACL dacl_ok = NULL, dacl_no = NULL;
            CHECK(build_sd_for_sids(wd, wd, rsids[cnt - 1], &sd_ok, &dacl_ok), "build sd_ok r");
            CHECK(build_sd_for_sids(wd, wd, r_unheld, &sd_no, &dacl_no), "build sd_no r");
            if (sd_ok && sd_no) {
                BYTE pb[128]; DWORD pl = sizeof pb, gr = 0; BOOL st = FALSE;
                CHECK(AccessCheck(sd_ok, rimp, 0x00010001u, &gm, (PPRIVILEGE_SET)pb, &pl, &gr, &st) && st && gr == 0x00010001u,
                      "Restricted cnt=%lu match-last failed st=%d gr=%#lx err=%lu",
                      (unsigned long)cnt, st, (unsigned long)gr, (unsigned long)GetLastError());
                pl = sizeof pb; gr = 0; st = TRUE;
                CHECK(AccessCheck(sd_no, rimp, 0x00010001u, &gm, (PPRIVILEGE_SET)pb, &pl, &gr, &st) && !st,
                      "Restricted cnt=%lu unheld should deny st=%d", (unsigned long)cnt, st);
            }
            LocalFree(sd_ok); LocalFree(dacl_ok);
            LocalFree(sd_no); LocalFree(dacl_no);
            CloseHandle(rimp);
        }
    }
    for (int i = 0; i < 6; i++) if (rsids[i]) FreeSid(rsids[i]);
    if (r_unheld) FreeSid(r_unheld);

    /* 3b: AppContainer LowBox tokens: 2 caps (inline SBO <= 8) and 10 caps (heap spill > 8) */
    typedef LONG (WINAPI *fn_NtCreateLowBoxToken)(HANDLE *, HANDLE, ACCESS_MASK, const void *, const void *,
                                                  ULONG, const SID_AND_ATTRIBUTES *, ULONG, const HANDLE *);
    fn_NtCreateLowBoxToken pCLB = (fn_NtCreateLowBoxToken)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateLowBoxToken");
    CHECK(pCLB != NULL, "NtCreateLowBoxToken export");
    if (pCLB) {
        PSID pkg_sid = make_custom_sid(2, 12345);
        PSID caps[10];
        SID_AND_ATTRIBUTES cap_attr[10];
        for (int i = 0; i < 10; i++) {
            caps[i] = make_custom_sid(3, (DWORD)(200 + i));
            CHECK(caps[i] != NULL, "make_custom_sid cap[%d]", i);
            cap_attr[i].Sid = caps[i];
            cap_attr[i].Attributes = SE_GROUP_ENABLED;
        }
        PSID cap_unheld = make_custom_sid(3, 999);
        for (int pass = 0; pass < 2; pass++) {
            ULONG cnt = (pass == 0) ? 2u : 10u;
            HANDLE lb = NULL, lb_imp = NULL;
            LONG nt = pCLB(&lb, proc_tok, TOKEN_ALL_ACCESS, NULL, pkg_sid, cnt, cap_attr, 0, NULL);
            CHECK(nt == STATUS_SUCCESS && lb != NULL, "NtCreateLowBoxToken cnt=%lu st=%#lx", (unsigned long)cnt, (unsigned long)nt);
            if (lb) {
                CHECK(DuplicateToken(lb, SecurityImpersonation, &lb_imp), "DuplicateToken lowbox");
                CloseHandle(lb);
            }
            if (lb_imp) {
                /* DACL grants Everyone (pass 1) + last capability SID (AppContainer pass) */
                PSECURITY_DESCRIPTOR sd_ok = NULL, sd_no = NULL;
                PACL dacl_ok = NULL, dacl_no = NULL;
                CHECK(build_sd_for_sids(wd, wd, caps[cnt - 1], &sd_ok, &dacl_ok), "build sd_ok cap");
                CHECK(build_sd_for_sids(wd, wd, cap_unheld, &sd_no, &dacl_no), "build sd_no cap");
                if (sd_ok && sd_no) {
                    BYTE pb[128]; DWORD pl = sizeof pb, gr = 0; BOOL st = FALSE;
                    CHECK(AccessCheck(sd_ok, lb_imp, 0x00010001u, &gm, (PPRIVILEGE_SET)pb, &pl, &gr, &st) && st && gr == 0x00010001u,
                          "LowBox cnt=%lu match-last-cap failed st=%d gr=%#lx err=%lu",
                          (unsigned long)cnt, st, (unsigned long)gr, (unsigned long)GetLastError());
                    pl = sizeof pb; gr = 0; st = TRUE;
                    CHECK(AccessCheck(sd_no, lb_imp, 0x00010001u, &gm, (PPRIVILEGE_SET)pb, &pl, &gr, &st) && !st,
                          "LowBox cnt=%lu unheld-cap should deny st=%d", (unsigned long)cnt, st);
                }
                LocalFree(sd_ok); LocalFree(dacl_ok);
                LocalFree(sd_no); LocalFree(dacl_no);
                CloseHandle(lb_imp);
            }
        }
        for (int i = 0; i < 10; i++) if (caps[i]) FreeSid(caps[i]);
        if (cap_unheld) FreeSid(cap_unheld);
        if (pkg_sid) FreeSid(pkg_sid);
    }

    FreeSid(wd);
    CloseHandle(proc_tok);
}

/* ================================================================== 4. H8-H-1: GetPackageStatus* & sctx */

typedef struct {
    void *page;
    volatile LONG stop;
} ProtFlipArg;

static DWORD WINAPI prot_flip_thread(void *p)
{
    ProtFlipArg *a = (ProtFlipArg *)p;
    DWORD old = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->page, 4096, (flip++ & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
    }
    VirtualProtect(a->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h8h1_guest_writes_under_lock(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "LoadLibraryA(kernelbase.dll)");
    if (!kb) return;

    typedef LONG (WINAPI *fn_GetPkgSt)(const WCHAR *, UINT32 *);
    typedef LONG (WINAPI *fn_GetPkgStU)(void *, const WCHAR *, UINT32 *);
    typedef LONG (WINAPI *fn_UpdPkgSt)(const WCHAR *, UINT32, UINT32);
    typedef LONG (WINAPI *fn_UpdPkgStU)(void *, const WCHAR *, UINT32, UINT32);

    fn_GetPkgSt pGet = (fn_GetPkgSt)GetProcAddress(kb, "GetPackageStatus");
    fn_GetPkgStU pGetU = (fn_GetPkgStU)GetProcAddress(kb, "GetPackageStatusForUser");
    fn_GetPkgStU pGetEff = (fn_GetPkgStU)GetProcAddress(kb, "GetEffectivePackageStatusForUser");
    fn_UpdPkgSt pUpd = (fn_UpdPkgSt)GetProcAddress(kb, "UpdatePackageStatus");
    fn_UpdPkgStU pUpdU = (fn_UpdPkgStU)GetProcAddress(kb, "UpdatePackageStatusForUser");
    CHECK(pGet && pGetU && pGetEff && pUpd && pUpdU, "AppModel status exports missing");
    if (!pGet || !pGetU || !pGetEff || !pUpd || !pUpdU) return;

    const WCHAR pkg[] = L"Titania.H8W2BTest_1.0.0.0_x64__8wekyb3d8bbwe";
    CHECK(pUpd(pkg, 0x10u, 0) == ERROR_SUCCESS, "UpdatePackageStatus");
    CHECK(pUpdU(NULL, pkg, 0x20u, 0) == ERROR_SUCCESS, "UpdatePackageStatusForUser");

    UINT32 v = 0;
    CHECK(pGet(pkg, &v) == ERROR_SUCCESS && v == 0x10u, "GetPackageStatus v=%#x", v);
    CHECK(pGetU(NULL, pkg, &v) == ERROR_SUCCESS && v == 0x20u, "GetPackageStatusForUser v=%#x", v);
    CHECK(pGetEff(NULL, pkg, &v) == ERROR_SUCCESS && v == 0x30u, "GetEffectivePackageStatusForUser v=%#x", v);

    /* Concurrent VirtualProtect flipping PAGE_READONLY <-> PAGE_READWRITE: MUST NOT tt_host_fault_fatal */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc flip page");
    if (page) {
        ProtFlipArg fa = { page, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fa, 0, NULL);
        CHECK(th != NULL, "CreateThread prot_flip");
        for (int i = 0; i < 2000; i++) {
            LONG r1 = pGet(pkg, (UINT32 *)page);
            LONG r2 = pGetU(NULL, pkg, (UINT32 *)page);
            LONG r3 = pGetEff(NULL, pkg, (UINT32 *)page);
            CHECK(r1 == ERROR_SUCCESS || r1 == ERROR_NOACCESS, "GetPackageStatus race r1=%ld", (long)r1);
            CHECK(r2 == ERROR_SUCCESS || r2 == ERROR_NOACCESS, "GetPackageStatusForUser race r2=%ld", (long)r2);
            CHECK(r3 == ERROR_SUCCESS || r3 == ERROR_NOACCESS, "GetEffectivePackageStatusForUser race r3=%ld", (long)r3);
        }
        InterlockedExchange(&fa.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

/* ================================================================== 5. H8-J-1: Async RPC */

#ifdef _WIN64
#define P_SZ 8
#else
#define P_SZ 4
#endif
#define U16(x) (unsigned char)((x) & 0xFF), (unsigned char)(((x) >> 8) & 0xFF)

static const GUID kIfH8Async = { 0x8b2b1440, 0x4838, 0x4a31, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};

void * __RPC_USER MIDL_user_allocate(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
void __RPC_USER MIDL_user_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }

static HANDLE g_srv_in, g_srv_go;
static volatile LONG g_sctx_ok;
static LONG __stdcall srv_slow_add(handle_t h, LONG a, LONG b, LONG *sum)
{
    (void)h;
    if (a == 777) {
        /* Exercise tt_rpc_sctx_marshal (H8-H-1) inside a real RPC server call:
         * first registration (UuidCreate + write wire off-lock) and re-marshal + RO-flip race. */
        HMODULE rpc = GetModuleHandleA("rpcrt4.dll");
        typedef NDR_SCONTEXT (WINAPI *fn_Unm)(void *, ULONG);
        typedef void (WINAPI *fn_Mar)(NDR_SCONTEXT, void *, NDR_RUNDOWN);
        fn_Unm pUnm = rpc ? (fn_Unm)GetProcAddress(rpc, "NDRSContextUnmarshall") : NULL;
        fn_Mar pMar = rpc ? (fn_Mar)GetProcAddress(rpc, "NDRSContextMarshall") : NULL;
        if (pUnm && pMar) {
            BYTE wire[20];
            memset(wire, 0xCC, sizeof wire);
            NDR_SCONTEXT sc = pUnm(NULL, 0x10);
            if (sc) {
                sc->userContext = (void *)(uintptr_t)0x1234;
                pMar(sc, wire, NULL);
                /* Non-zero UUID must be written at wire+4..19 and 0 at wire+0..3 */
                int nz = 0;
                for (int k = 4; k < 20; k++) nz |= wire[k];
                if (wire[0] == 0 && wire[1] == 0 && wire[2] == 0 && wire[3] == 0 && nz != 0) {
                    /* Unmarshal same context and close it cleanly */
                    NDR_SCONTEXT sc2 = pUnm(wire, 0x10);
                    if (sc2 && sc2->userContext == (void *)(uintptr_t)0x1234) {
                        sc2->userContext = NULL;
                        pMar(sc2, wire, NULL);
                        InterlockedExchange(&g_sctx_ok, 1);
                    }
                }
            }
        }
        *sum = a + b;
        return a + b + 100;
    }
    SetEvent(g_srv_in);
    WaitForSingleObject(g_srv_go, 5000);
    *sum = a + b;
    return a + b + 100;
}

static const unsigned char kTypeFmt[] = { 0x00, 0x00 };
static const unsigned char kSrvProcFmt[] = {
    0x00, 0x00, U16(0), U16(4 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x04,
    U16(0x0048), U16(1 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(4 * P_SZ), 0x08, 0x00,
};
static const unsigned char kCliProcFmt[] = {
    0x00, 0x00, U16(0), U16(5 * P_SZ),
    0x32, 0x00, U16(1 * P_SZ),
    0x00, 0x00, 0x00, 0x00, 0x84, 0x04,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0048), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(4 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(5 * P_SZ), 0x08, 0x00,
};
static const unsigned short kOffsets[] = { 0 };
static const SERVER_ROUTINE kRoutines[] = { (SERVER_ROUTINE)srv_slow_add };
static RPC_DISPATCH_FUNCTION kDispFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kDisp = { 1, kDispFns, 0 };
static RPC_SERVER_INTERFACE kSrvIf;
static RPC_CLIENT_INTERFACE kCliIf;
static MIDL_STUB_DESC kSrvDesc, kCliDesc;
static MIDL_SERVER_INFO kSrvInfo;

static void init_async_if(void)
{
    kSrvIf.Length = sizeof kSrvIf;
    kSrvIf.InterfaceId.SyntaxGUID = kIfH8Async;
    kSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kSrvIf.TransferSyntax = kNdr20;
    kSrvIf.DispatchTable = &kDisp;
    kSrvIf.InterpreterInfo = &kSrvInfo;
    kCliIf.Length = sizeof kCliIf;
    kCliIf.InterfaceId = kSrvIf.InterfaceId;
    kCliIf.TransferSyntax = kNdr20;
    kSrvDesc.RpcInterfaceInformation = &kSrvIf;
    kSrvDesc.pfnAllocate = MIDL_user_allocate;
    kSrvDesc.pfnFree = MIDL_user_free;
    kSrvDesc.pFormatTypes = kTypeFmt;
    kSrvDesc.Version = 0x50002;
    kSrvDesc.MIDLVersion = 0x8000253;
    kCliDesc = kSrvDesc;
    kCliDesc.RpcInterfaceInformation = &kCliIf;
    kSrvInfo.pStubDesc = &kSrvDesc;
    kSrvInfo.DispatchTable = kRoutines;
    kSrvInfo.ProcString = kSrvProcFmt;
    kSrvInfo.FmtStringOffset = kOffsets;
}

static void call_async_slow_add(PRPC_ASYNC_STATE as, handle_t h, LONG a, LONG b, LONG *sum)
{
#ifdef _WIN64
    NdrAsyncClientCall(&kCliDesc, kCliProcFmt, as, h, a, b, sum);
#else
    void *frame[5] = { as, h, (void *)(intptr_t)a, (void *)(intptr_t)b, sum };
    NdrAsyncClientCall(&kCliDesc, kCliProcFmt, frame);
#endif
}

static HANDLE g_cb_entered;
static void WINAPI async_exit_thread_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)as; (void)ctx; (void)ev;
    SetEvent(g_cb_entered);
    ExitThread(0);
}

static void test_h8j1_async_rpc(void)
{
    init_async_if();
    g_srv_in = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_srv_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_cb_entered = CreateEventA(NULL, FALSE, FALSE, NULL);

    char ep[64];
    snprintf(ep, sizeof ep, "h8w2b_ep_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == RPC_S_OK, "RpcServerUseProtseqEpA");
    CHECK(RpcServerRegisterIf(&kSrvIf, NULL, NULL) == RPC_S_OK, "RpcServerRegisterIf");
    CHECK(RpcServerListen(1, 10, TRUE) == RPC_S_OK, "RpcServerListen");

    RPC_CSTR sb = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK, "Compose");
    RPC_BINDING_HANDLE h = NULL;
    CHECK(RpcBindingFromStringBindingA(sb, &h) == RPC_S_OK, "FromStringBinding");
    RpcStringFreeA(&sb);
    if (!h) return;

    /* 5a: Callback calls ExitThread(0) -> UnwindUndo MUST clear ac->notifying so CompleteCall never deadlocks! */
    {
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof as) == RPC_S_OK, "RpcAsyncInitializeHandle 5a");
        as.NotificationType = RpcNotificationTypeCallback;
        as.u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)async_exit_thread_cb;
        ResetEvent(g_srv_in);
        ResetEvent(g_srv_go);
        ResetEvent(g_cb_entered);
        LONG out_sum = -1;
        call_async_slow_add(&as, h, 17, 25, &out_sum);
        CHECK(WaitForSingleObject(g_srv_in, 2000) == WAIT_OBJECT_0, "5a server entered");
        SetEvent(g_srv_go);
        CHECK(WaitForSingleObject(g_cb_entered, 2000) == WAIT_OBJECT_0, "5a callback entered");
        /* Without H8-J-1 fix, ac->notifying stays true forever and RpcAsyncCompleteCall deadlocks! */
        LONG ret = 0;
        RPC_STATUS st = RpcAsyncCompleteCall(&as, &ret);
        CHECK(st == RPC_S_OK && ret == 142 && out_sum == 42,
              "5a CompleteCall after callback ExitThread st=%ld ret=%ld sum=%ld", (long)st, (long)ret, (long)out_sum);
    }

    /* 5b: worker_done published AFTER as->Event/Reserved[1] write: protect page immediately after status != PENDING */
    {
        RPC_ASYNC_STATE *as = (RPC_ASYNC_STATE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(as != NULL, "VirtualAlloc as 5b");
        if (as) {
            for (int iter = 0; iter < 16; iter++) {
                CHECK(RpcAsyncInitializeHandle(as, sizeof *as) == RPC_S_OK, "Init 5b");
                as->NotificationType = RpcNotificationTypeNone;
                as->Event = RpcSendComplete; /* non-zero sentinel; worker must overwrite with 0 before worker_done */
                ResetEvent(g_srv_in);
                SetEvent(g_srv_go);
                LONG out_sum = 0;
                call_async_slow_add(as, h, 3, iter, &out_sum);
                RPC_STATUS st = RPC_S_ASYNC_CALL_PENDING;
                DWORD t0 = GetTickCount();
                while ((st = RpcAsyncGetCallStatus(as)) == RPC_S_ASYNC_CALL_PENDING && GetTickCount() - t0 < 2000)
                    SwitchToThread();
                CHECK(st == RPC_S_OK, "5b iter=%d st=%ld", iter, (long)st);
                /* Must already be written BEFORE worker_done became visible! */
                CHECK(as->Event == RpcCallComplete && as->Reserved[1] == 0,
                      "5b iter=%d Event=%d Reserved[1]=%ld (expected 0, 0)", iter, (int)as->Event, (long)as->Reserved[1]);
                DWORD old = 0;
                VirtualProtect(as, 4096, PAGE_READONLY, &old);
                SwitchToThread();
                VirtualProtect(as, 4096, PAGE_READWRITE, &old);
                LONG ret = 0;
                CHECK(RpcAsyncCompleteCall(as, &ret) == RPC_S_OK && ret == 103 + iter && out_sum == 3 + iter,
                      "5b CompleteCall iter=%d ret=%ld", iter, (long)ret);
            }
            VirtualFree(as, 0, MEM_RELEASE);
        }
    }

    /* 5c: Concurrent VirtualProtect(PAGE_NOACCESS <-> PAGE_READWRITE) on RPC_ASYNC_STATE during RpcAsyncGetCallStatus */
    {
        RPC_ASYNC_STATE *as = (RPC_ASYNC_STATE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (as) {
            CHECK(RpcAsyncInitializeHandle(as, sizeof *as) == RPC_S_OK, "Init 5c");
            as->NotificationType = RpcNotificationTypeNone;
            ResetEvent(g_srv_in);
            ResetEvent(g_srv_go);
            LONG out_sum = 0;
            call_async_slow_add(as, h, 5, 6, &out_sum);
            CHECK(WaitForSingleObject(g_srv_in, 2000) == WAIT_OBJECT_0, "5c server entered");

            ProtFlipArg fa = { as, 0 };
            HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fa, 0, NULL);
            for (int i = 0; i < 500; i++) {
                RPC_STATUS st = RpcAsyncGetCallStatus(as);
                (void)st;
            }
            InterlockedExchange(&fa.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }

            SetEvent(g_srv_go);
            DWORD t0 = GetTickCount();
            while (RpcAsyncGetCallStatus(as) == RPC_S_ASYNC_CALL_PENDING && GetTickCount() - t0 < 2000)
                SwitchToThread();
            LONG ret = 0;
            CHECK(RpcAsyncCompleteCall(as, &ret) == RPC_S_OK && ret == 111 && out_sum == 11, "5c CompleteCall");
            VirtualFree(as, 0, MEM_RELEASE);
        }
    }

    /* 5d: Exercise tt_rpc_sctx_marshal inside a real RPC server call (H8-H-1) */
    {
        RPC_ASYNC_STATE as;
        CHECK(RpcAsyncInitializeHandle(&as, sizeof as) == RPC_S_OK, "Init 5d");
        as.NotificationType = RpcNotificationTypeEvent;
        as.u.hEvent = CreateEventA(NULL, FALSE, FALSE, NULL);
        LONG out_sum = 0;
        InterlockedExchange(&g_sctx_ok, 0);
        call_async_slow_add(&as, h, 777, 1, &out_sum);
        CHECK(WaitForSingleObject(as.u.hEvent, 2000) == WAIT_OBJECT_0, "5d sctx call event");
        LONG ret = 0;
        CHECK(RpcAsyncCompleteCall(&as, &ret) == RPC_S_OK && ret == 878 && out_sum == 778, "5d CompleteCall");
        CHECK(InterlockedCompareExchange(&g_sctx_ok, 0, 0) == 1, "5d NDRSContextMarshall roundtrip failed");
        CloseHandle(as.u.hEvent);
    }

    RpcBindingFree(&h);
    RpcMgmtStopServerListening(NULL);
    RpcServerUnregisterIf(&kSrvIf, NULL, TRUE);
    CloseHandle(g_srv_in);
    CloseHandle(g_srv_go);
    CloseHandle(g_cb_entered);
}

/* ================================================================== 6. H8P-6: ORPC read_msg 512 MiB header */

static size_t read_proc_status_field(const char *field)
{
    HANDLE f = CreateFileA("Z:\\proc\\self\\status", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    char buf[4096];
    DWORD got = 0;
    BOOL ok = ReadFile(f, buf, sizeof(buf) - 1, &got, NULL);
    CloseHandle(f);
    if (!ok || !got) return 0;
    buf[got] = 0;
    const char *p = strstr(buf, field);
    if (!p) return 0;
    return (size_t)strtoull(p + strlen(field), NULL, 10);
}

static size_t read_proc_vmsize_kb(void) { return read_proc_status_field("VmSize:"); }

static HRESULT WINAPI dummy_qi(IClassFactory *self, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IClassFactory *self) { (void)self; return 2; }
static ULONG WINAPI dummy_release(IClassFactory *self) { (void)self; return 1; }
static HRESULT WINAPI dummy_create(IClassFactory *self, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)self; (void)outer; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI dummy_lock(IClassFactory *self, BOOL lock) { (void)self; (void)lock; return S_OK; }

static IClassFactoryVtbl g_cf_vtbl = { dummy_qi, dummy_addref, dummy_release, dummy_create, dummy_lock };
static IClassFactory g_cf = { &g_cf_vtbl };

static BOOL path_exists_find(const char *path)
{
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(path, &fd);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    FindClose(h);
    return TRUE;
}

static BOOL find_orpc_socket_path(char *out, size_t cap)
{
    DWORD pid = (DWORD)read_proc_status_field("\nPid:");
    if (!pid) pid = GetCurrentProcessId();
    char xdg[260] = "";
    char search[320], cand[360];
    WIN32_FIND_DATAA fd;
    out[0] = 0;

    if (GetEnvironmentVariableA("XDG_RUNTIME_DIR", xdg, sizeof xdg) > 0) {
        for (char *q = xdg; *q; q++) if (*q == '/') *q = '\\';
        snprintf(search, sizeof search, "Z:%s\\titania-*", xdg);
        HANDLE hf = FindFirstFileA(search, &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                if (fd.cFileName[0] == '.') continue;
                snprintf(cand, sizeof cand, "Z:%s\\%s\\com\\c%lu", xdg, fd.cFileName, (unsigned long)pid);
                if (path_exists_find(cand)) { snprintf(out, cap, "%s", cand); FindClose(hf); return TRUE; }
            } while (FindNextFileA(hf, &fd));
            FindClose(hf);
        }
    }
    HANDLE hf = FindFirstFileA("Z:\\tmp\\titania-*", &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (fd.cFileName[0] == '.') continue;
            char sub[320];
            WIN32_FIND_DATAA fd2;
            snprintf(sub, sizeof sub, "Z:\\tmp\\%s\\*", fd.cFileName);
            HANDLE hf2 = FindFirstFileA(sub, &fd2);
            if (hf2 != INVALID_HANDLE_VALUE) {
                do {
                    if (fd2.cFileName[0] == '.') continue;
                    snprintf(cand, sizeof cand, "Z:\\tmp\\%s\\%s\\com\\c%lu", fd.cFileName, fd2.cFileName, (unsigned long)pid);
                    if (path_exists_find(cand)) { snprintf(out, cap, "%s", cand); FindClose(hf2); FindClose(hf); return TRUE; }
                } while (FindNextFileA(hf2, &fd2));
                FindClose(hf2);
            }
        } while (FindNextFileA(hf, &fd));
        FindClose(hf);
    }
    return FALSE;
}

typedef struct {
    uint32_t len, type;
    uint64_t oid;
    GUID iid;
    uint32_t method, aux;
    int32_t status;
    uint32_t pad;
} OrpcHdr;

struct sockaddr_un_win {
    unsigned short sun_family;
    char sun_path[108];
};

static void test_h8p6_orpc_header_oom(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    static const GUID clsid = { 0x8b2b1440, 0x0006, 0x4838, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22 } };
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&clsid, (IUnknown *)&g_cf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject hr=%#lx", (unsigned long)hr);
    if (FAILED(hr)) { CoUninitialize(); return; }

    char sock_win[320] = "";
    CHECK(find_orpc_socket_path(sock_win, sizeof sock_win), "find_orpc_socket_path failed");
    if (sock_win[0]) {
        WSADATA wsa;
        CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
        SOCKET socks[8];
        int nopen = 0;
        OrpcHdr hdr;
        memset(&hdr, 0, sizeof hdr);
        hdr.len = 512u << 20; /* 512 MiB claimed length, 0 payload bytes sent! */
        hdr.type = 1;         /* M_CALL */

        /* Connect all 8 peers and send 4 bytes first so dispatcher threads & stacks are already created */
        for (int i = 0; i < 8; i++) {
            socks[i] = socket(AF_UNIX, SOCK_STREAM, 0);
            if (socks[i] == INVALID_SOCKET) break;
            struct sockaddr_un_win sa;
            memset(&sa, 0, sizeof sa);
            sa.sun_family = AF_UNIX;
            snprintf(sa.sun_path, sizeof sa.sun_path, "%s", sock_win);
            if (connect(socks[i], (struct sockaddr *)&sa, (int)sizeof sa) != 0) {
                closesocket(socks[i]);
                socks[i] = INVALID_SOCKET;
                break;
            }
            CHECK(send(socks[i], (const char *)&hdr, 4, 0) == 4, "send partial hdr %d", i);
            nopen++;
        }
        CHECK(nopen == 8, "connected %d/8 ORPC sockets to %s", nopen, sock_win);
        Sleep(50);
        size_t vm_before = read_proc_vmsize_kb();
        /* Now complete all eight 48-byte headers claiming 512 MiB each */
        for (int i = 0; i < nopen; i++) {
            int rem = (int)sizeof(hdr) - 4;
            CHECK(send(socks[i], (const char *)&hdr + 4, rem, 0) == rem, "send hdr rest %d", i);
        }
        Sleep(50);
        size_t vm_after = read_proc_vmsize_kb();
        size_t delta_kb = (vm_after > vm_before) ? (vm_after - vm_before) : 0;
        /* Unfixed read_msg pre-allocates 8 * 512 MiB = 4 GiB (aborts i386, spikes x64 by ~4,194,304 KiB).
         * Fixed TryBuf grows incrementally -> delta is ~0 KiB (< 64 MiB). */
        CHECK(vm_before > 0 && vm_after > 0 && delta_kb < 64u * 1024u,
              "ORPC 8x512MiB header spiked VmSize by %zu KiB (before=%zu after=%zu)",
              delta_kb, vm_before, vm_after);
        for (int i = 0; i < nopen; i++) closesocket(socks[i]);
        WSACleanup();
    }

    CoRevokeClassObject(cookie);
    CoUninitialize();
}

int main(void)
{
    test_h8p11_ndr_pipe_sr();
    test_h8p3_access_check_result_list();
    test_h8hp12_sbo_tokens();
    test_h8h1_guest_writes_under_lock();
    test_h8j1_async_rpc();
    test_h8p6_orpc_header_oom();

    if (g_fail) {
        fprintf(stderr, "TEST_H8_W2B_RPC_SEC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H8_W2B_RPC_SEC_1440 OK\n");
    return 0;
}
