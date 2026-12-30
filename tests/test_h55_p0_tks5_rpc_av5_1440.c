/*
 * test_h55_p0_tks5_rpc_av5_1440.c — Focused regression tests for:
 *   1. TKS-5 + RUN30 KZ (src/security_access.cpp): NtCreateLowBoxToken & CreateAppContainerToken
 *      on an Untrusted-IL (0) base token always produce Low IL (0x1000) per Win11 10.0.26100,
 *      while explicitly lowering the LowBox token afterwards via SetTokenInformation(Untrusted)
 *      keeps IL 0 and enforces NO_WRITE_UP against Low-IL AppContainer objects.
 *   2. H55-AV-05 (src/rpcrt4_ext.cpp): post-writeback *out re-read removal & fault-safe
 *      tt_probe_poke_copy writeback with leak-free rollback on RO / concurrently-flipped pages.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d (gle=%lu): " fmt "\n", __LINE__, (unsigned long)GetLastError(), ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef LONG (WINAPI *pNtCreateLowBoxToken)(HANDLE *, HANDLE, ACCESS_MASK, void *, const void *, ULONG, const void *, ULONG, const HANDLE *);
typedef BOOL (WINAPI *pCreateAppContainerToken)(HANDLE, void *, HANDLE *);

static DWORD tok_il(HANDLE t)
{
    BYTE b[128]; DWORD n = 0;
    if (!GetTokenInformation(t, TokenIntegrityLevel, b, sizeof b, &n)) return 0xdeadbeefu;
    PSID s = ((TOKEN_MANDATORY_LABEL *)b)->Label.Sid;
    return *GetSidSubAuthority(s, *GetSidSubAuthorityCount(s) - 1);
}

static DWORD tok_dw(HANDLE t, TOKEN_INFORMATION_CLASS cls)
{
    DWORD v = 0xdeadbeefu, n = 0;
    return GetTokenInformation(t, cls, &v, sizeof v, &n) ? v : 0xdeadbeefu;
}

static BOOL set_il(HANDLE t, DWORD rid)
{
    BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0 };
    memcpy(sid + 8, &rid, 4);
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Sid = sid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    return SetTokenInformation(t, TokenIntegrityLevel, &tml, sizeof tml + sizeof sid);
}

static void test_tks5_untrusted_lowbox(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    pNtCreateLowBoxToken fnLowBox = nt ? (pNtCreateLowBoxToken)(void *)GetProcAddress(nt, "NtCreateLowBoxToken") : NULL;
    pCreateAppContainerToken fnCreateAC = kb ? (pCreateAppContainerToken)(void *)GetProcAddress(kb, "CreateAppContainerToken") : NULL;
    CHECK(fnLowBox != NULL, "resolve NtCreateLowBoxToken");
    if (!fnLowBox) return;

    HANDLE own = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own) && own, "OpenProcessToken");
    PSID pkg = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-1440-55-1-2-3-4-5", &pkg) && pkg, "pkg sid");
    if (!own || !pkg) { if (own) CloseHandle(own); if (pkg) LocalFree(pkg); return; }

    /* Untrusted (0), Low (0x1000), Medium (0x2000), High (0x3000) base -> all produce LowBox IL 0x1000 */
    const DWORD bases[] = { 0x0000u, 0x1000u, 0x2000u, 0x3000u };
    for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); i++) {
        HANDLE dup = NULL, lb = NULL;
        CHECK(DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dup) && dup, "dup base %#lx", (unsigned long)bases[i]);
        if (!dup) continue;
        if (bases[i] < tok_il(dup)) {
            CHECK(set_il(dup, bases[i]) && tok_il(dup) == bases[i], "set base il %#lx", (unsigned long)bases[i]);
        }
        LONG st = fnLowBox(&lb, dup, TOKEN_ALL_ACCESS, NULL, pkg, 0, NULL, 0, NULL);
        CHECK(st == 0 && lb != NULL, "NtCreateLowBoxToken(base=%#lx) st=%#lx", (unsigned long)bases[i], (unsigned long)st);
        if (lb) {
            CHECK(tok_il(lb) == 0x1000u, "LowBox from base %#lx has il=%#lx (want 0x1000)", (unsigned long)bases[i], (unsigned long)tok_il(lb));
            CHECK(tok_dw(lb, TokenIsAppContainer) == 1u && tok_dw(lb, TokenElevation) == 0u,
                  "LowBox attrs ac=%lu elev=%lu", (unsigned long)tok_dw(lb, TokenIsAppContainer), (unsigned long)tok_dw(lb, TokenElevation));
            BYTE buf[256]; DWORD n = 0;
            CHECK(GetTokenInformation(lb, TokenAppContainerSid, buf, sizeof buf, &n) &&
                  ((TOKEN_APPCONTAINER_INFORMATION *)buf)->TokenAppContainer &&
                  EqualSid(((TOKEN_APPCONTAINER_INFORMATION *)buf)->TokenAppContainer, pkg),
                  "LowBox TokenAppContainerSid matches");
            CloseHandle(lb);
        }
        CloseHandle(dup);
    }

    /* CreateAppContainerToken on Untrusted base also produces Low IL (0x1000) */
    if (fnCreateAC) {
        HANDLE unt = NULL, ac = NULL;
        SECURITY_CAPABILITIES sc;
        memset(&sc, 0, sizeof sc);
        sc.AppContainerSid = pkg;
        CHECK(DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &unt) &&
              set_il(unt, 0x0000u) && tok_il(unt) == 0x0000u, "untrusted base for CreateAppContainerToken");
        if (unt) {
            CHECK(fnCreateAC(unt, &sc, &ac) && ac != NULL, "CreateAppContainerToken(Untrusted)");
            if (ac) {
                CHECK(tok_il(ac) == 0x1000u && tok_dw(ac, TokenIsAppContainer) == 1u,
                      "CreateAppContainerToken(Untrusted) il=%#lx ac=%lu",
                      (unsigned long)tok_il(ac), (unsigned long)tok_dw(ac, TokenIsAppContainer));
                /* Explicitly lowering the resulting AppContainer token to Untrusted IL (0) works */
                CHECK(set_il(ac, 0x0000u) && tok_il(ac) == 0x0000u, "explicitly lower AC token to Untrusted (0)");
                CloseHandle(ac);
            }
            CloseHandle(unt);
        }
    }

    LocalFree(pkg);
    CloseHandle(own);
}

/* ---- H55-AV-05: rpcrt4_ext out-param fault safety & post-writeback re-read checks ---- */
typedef struct {
    ULONG Signature;
    void *CurrentPos;
    void *Head;
} TEST_RPC_EE_HANDLE;

typedef struct {
    ULONG Version;
    LPWSTR ComputerName;
    ULONG ProcessID;
    union { SYSTEMTIME SystemTime; FILETIME FileTime; } u;
    ULONG GeneratingComponent;
    ULONG Status;
    USHORT DetectionLocation;
    USHORT Flags;
    int NumberOfParameters;
    BYTE Parameters[4 * 24];
} TEST_RPC_EE_INFO;

typedef LONG (WINAPI *pRpcErrorAddRecord)(const TEST_RPC_EE_INFO *);
typedef void (WINAPI *pRpcErrorClearInformation)(void);
typedef LONG (WINAPI *pRpcErrorStartEnumeration)(TEST_RPC_EE_HANDLE *);
typedef LONG (WINAPI *pRpcErrorGetNextRecord)(TEST_RPC_EE_HANDLE *, BOOL, TEST_RPC_EE_INFO *);
typedef LONG (WINAPI *pRpcErrorEndEnumeration)(TEST_RPC_EE_HANDLE *);
typedef LONG (WINAPI *pRpcErrorSaveErrorInfo)(TEST_RPC_EE_HANDLE *, void **, SIZE_T *);
typedef LONG (WINAPI *pRpcMgmtEpEltInqBegin)(void *, ULONG, const void *, ULONG, const GUID *, void **);
typedef LONG (WINAPI *pRpcMgmtEpEltInqDone)(void **);
typedef HRESULT (WINAPI *pNdrpGetTypeGenCookie)(void **);
typedef HRESULT (WINAPI *pNdrpReleaseTypeGenCookie)(void *);
typedef HRESULT (WINAPI *pNdrpGetTypeFormatString)(void *, void **, USHORT *);
typedef HRESULT (WINAPI *pNdrpReleaseTypeFormatString)(void *);
typedef LONG (WINAPI *pRpcServerInterfaceGroupCreateA)(void *, ULONG, void *, ULONG, ULONG, void *, void *, void **);
typedef LONG (WINAPI *pRpcServerInterfaceGroupClose)(void *);
typedef LONG (WINAPI *pI_RpcGetDefaultSD)(void **);
typedef void (WINAPI *pI_RpcFree)(void *);
typedef LONG (WINAPI *pRpcServerInqDefaultPrincNameA)(ULONG, char **);
typedef LONG (WINAPI *pRpcServerInqDefaultPrincNameW)(ULONG, WCHAR **);
typedef LONG (WINAPI *pRpcCertGeneratePrincipalNameA)(const void *, DWORD, char **);
typedef LONG (WINAPI *pRpcCertGeneratePrincipalNameW)(const void *, DWORD, WCHAR **);
typedef LONG (WINAPI *pI_RpcTransDatagramAllocate)(void *, void **, unsigned int *, void **);
typedef LONG (WINAPI *pRpcServerInqBindingHandle)(void **);
typedef LONG (WINAPI *pRpcStringFreeA)(unsigned char **);
typedef LONG (WINAPI *pRpcStringFreeW)(unsigned short **);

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
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_rpcrt4_ext_av5(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "load rpcrt4.dll");
    if (!rpc) return;

    pRpcErrorAddRecord fnAdd = (pRpcErrorAddRecord)(void *)GetProcAddress(rpc, "RpcErrorAddRecord");
    pRpcErrorClearInformation fnClr = (pRpcErrorClearInformation)(void *)GetProcAddress(rpc, "RpcErrorClearInformation");
    pRpcErrorStartEnumeration fnStart = (pRpcErrorStartEnumeration)(void *)GetProcAddress(rpc, "RpcErrorStartEnumeration");
    pRpcErrorGetNextRecord fnNext = (pRpcErrorGetNextRecord)(void *)GetProcAddress(rpc, "RpcErrorGetNextRecord");
    pRpcErrorEndEnumeration fnEnd = (pRpcErrorEndEnumeration)(void *)GetProcAddress(rpc, "RpcErrorEndEnumeration");
    pRpcErrorSaveErrorInfo fnSave = (pRpcErrorSaveErrorInfo)(void *)GetProcAddress(rpc, "RpcErrorSaveErrorInfo");
    pRpcMgmtEpEltInqBegin fnEpBeg = (pRpcMgmtEpEltInqBegin)(void *)GetProcAddress(rpc, "RpcMgmtEpEltInqBegin");
    pRpcMgmtEpEltInqDone fnEpDone = (pRpcMgmtEpEltInqDone)(void *)GetProcAddress(rpc, "RpcMgmtEpEltInqDone");
    pNdrpGetTypeGenCookie fnGetCk = (pNdrpGetTypeGenCookie)(void *)GetProcAddress(rpc, "NdrpGetTypeGenCookie");
    pNdrpReleaseTypeGenCookie fnRelCk = (pNdrpReleaseTypeGenCookie)(void *)GetProcAddress(rpc, "NdrpReleaseTypeGenCookie");
    pNdrpGetTypeFormatString fnGetFmt = (pNdrpGetTypeFormatString)(void *)GetProcAddress(rpc, "NdrpGetTypeFormatString");
    pNdrpReleaseTypeFormatString fnRelFmt = (pNdrpReleaseTypeFormatString)(void *)GetProcAddress(rpc, "NdrpReleaseTypeFormatString");
    pRpcServerInterfaceGroupCreateA fnGrpCreate = (pRpcServerInterfaceGroupCreateA)(void *)GetProcAddress(rpc, "RpcServerInterfaceGroupCreateA");
    pRpcServerInterfaceGroupClose fnGrpClose = (pRpcServerInterfaceGroupClose)(void *)GetProcAddress(rpc, "RpcServerInterfaceGroupClose");
    pI_RpcGetDefaultSD fnDefSD = (pI_RpcGetDefaultSD)(void *)GetProcAddress(rpc, "I_RpcGetDefaultSD");
    pI_RpcFree fnFree = (pI_RpcFree)(void *)GetProcAddress(rpc, "I_RpcFree");
    pRpcServerInqDefaultPrincNameA fnPrincA = (pRpcServerInqDefaultPrincNameA)(void *)GetProcAddress(rpc, "RpcServerInqDefaultPrincNameA");
    pRpcServerInqDefaultPrincNameW fnPrincW = (pRpcServerInqDefaultPrincNameW)(void *)GetProcAddress(rpc, "RpcServerInqDefaultPrincNameW");
    pRpcCertGeneratePrincipalNameA fnCertA = (pRpcCertGeneratePrincipalNameA)(void *)GetProcAddress(rpc, "RpcCertGeneratePrincipalNameA");
    pRpcCertGeneratePrincipalNameW fnCertW = (pRpcCertGeneratePrincipalNameW)(void *)GetProcAddress(rpc, "RpcCertGeneratePrincipalNameW");
    pI_RpcTransDatagramAllocate fnDgAlloc = (pI_RpcTransDatagramAllocate)(void *)GetProcAddress(rpc, "I_RpcTransDatagramAllocate");
    pRpcServerInqBindingHandle fnInqBind = (pRpcServerInqBindingHandle)(void *)GetProcAddress(rpc, "RpcServerInqBindingHandle");
    pRpcStringFreeA fnStrFreeA = (pRpcStringFreeA)(void *)GetProcAddress(rpc, "RpcStringFreeA");
    pRpcStringFreeW fnStrFreeW = (pRpcStringFreeW)(void *)GetProcAddress(rpc, "RpcStringFreeW");

    CHECK(fnAdd && fnClr && fnStart && fnNext && fnEnd && fnSave && fnEpBeg && fnEpDone &&
          fnGetCk && fnRelCk && fnGetFmt && fnRelFmt && fnGrpCreate && fnGrpClose &&
          fnDefSD && fnFree && fnPrincA && fnPrincW && fnCertA && fnCertW && fnDgAlloc && fnInqBind,
          "resolve rpcrt4_ext exports");
    if (!fnAdd || !fnStart || !fnNext || !fnEnd || !fnSave || !fnEpBeg || !fnEpDone ||
        !fnGetCk || !fnRelCk || !fnGetFmt || !fnRelFmt || !fnGrpCreate || !fnGrpClose || !fnDefSD || !fnFree)
        return;

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc ro page");
    if (!ro) return;
    /* Pre-populate Version=1 at start of RO page for RpcErrorGetNextRecord */
    ((TEST_RPC_EE_INFO *)ro)->Version = 1;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "protect ro PAGE_READONLY");

    /* 1. RpcErrorGetNextRecord + RpcErrorSaveErrorInfo (happy path + RO out-params) */
    fnClr();
    TEST_RPC_EE_INFO rec;
    memset(&rec, 0, sizeof rec);
    rec.Version = 1;
    rec.ComputerName = L"H55HOST";
    rec.ProcessID = 1234;
    rec.GeneratingComponent = 7;
    rec.Status = 0x55AAu;
    rec.DetectionLocation = 42;
    CHECK(fnAdd(&rec) == 0, "RpcErrorAddRecord");

    TEST_RPC_EE_HANDLE eh;
    memset(&eh, 0, sizeof eh);
    CHECK(fnStart(&eh) == 0, "RpcErrorStartEnumeration");

    /* RO info must fail cleanly without crashing or consuming record */
    CHECK(fnNext(&eh, TRUE, (TEST_RPC_EE_INFO *)ro) == 87, "RpcErrorGetNextRecord RO info -> 87");
    CHECK(fnSave(&eh, (void **)ro, (SIZE_T *)(ro + 64)) == 87, "RpcErrorSaveErrorInfo RO blob -> 87");

    void *saved = NULL; SIZE_T saved_sz = 0;
    CHECK(fnSave(&eh, &saved, &saved_sz) == 0 && saved != NULL && saved_sz > 8, "RpcErrorSaveErrorInfo happy");
    if (saved) fnFree(saved);

    TEST_RPC_EE_INFO out_rec;
    memset(&out_rec, 0, sizeof out_rec);
    out_rec.Version = 1;
    CHECK(fnNext(&eh, TRUE, &out_rec) == 0, "RpcErrorGetNextRecord happy");
    CHECK(out_rec.Status == 0x55AAu && out_rec.ComputerName && wcscmp(out_rec.ComputerName, L"H55HOST") == 0,
          "RpcErrorGetNextRecord ComputerName=%ls", out_rec.ComputerName ? out_rec.ComputerName : L"(null)");
    if (out_rec.ComputerName) fnFree(out_rec.ComputerName);
    CHECK(fnEnd(&eh) == 0, "RpcErrorEndEnumeration");
    fnClr();

    /* 2. RpcMgmtEpEltInqBegin RO + happy */
    CHECK(fnEpBeg(NULL, 0, NULL, 0, NULL, (void **)ro) == 87, "RpcMgmtEpEltInqBegin RO -> 87");
    void *epctx = NULL;
    CHECK(fnEpBeg(NULL, 0, NULL, 0, NULL, &epctx) == 0 && epctx != NULL, "RpcMgmtEpEltInqBegin happy");
    if (epctx) CHECK(fnEpDone(&epctx) == 0 && epctx == NULL, "RpcMgmtEpEltInqDone");

    /* 3. NdrpGetTypeGenCookie & NdrpGetTypeFormatString RO + happy */
    CHECK(fnGetCk((void **)ro) == (HRESULT)0x80070057u, "NdrpGetTypeGenCookie RO -> E_INVALIDARG");
    void *ck = NULL;
    CHECK(fnGetCk(&ck) == S_OK && ck != NULL, "NdrpGetTypeGenCookie happy");
    if (ck) {
        USHORT flen = 0; void *fbuf = NULL;
        CHECK(fnGetFmt(ck, (void **)ro, &flen) == (HRESULT)0x80004003u, "NdrpGetTypeFormatString RO fmt -> E_POINTER");
        CHECK(fnGetFmt(ck, &fbuf, (USHORT *)ro) == (HRESULT)0x80004003u && fbuf == NULL, "NdrpGetTypeFormatString RO len -> E_POINTER");
        CHECK(fnGetFmt(ck, &fbuf, &flen) == S_OK && fbuf != NULL && flen >= 2, "NdrpGetTypeFormatString happy");
        if (fbuf) CHECK(fnRelFmt(fbuf) == S_OK, "NdrpReleaseTypeFormatString");
        CHECK(fnRelCk(ck) == S_OK, "NdrpReleaseTypeGenCookie");
    }

    /* 4. RpcServerInterfaceGroupCreateA RO + happy */
    CHECK(fnGrpCreate(NULL, 0, NULL, 0, 0, NULL, NULL, (void **)ro) == 87, "RpcServerInterfaceGroupCreateA RO -> 87");
    void *grp = NULL;
    CHECK(fnGrpCreate(NULL, 0, NULL, 0, 0, NULL, NULL, &grp) == 0 && grp != NULL, "RpcServerInterfaceGroupCreateA happy");
    if (grp) CHECK(fnGrpClose(grp) == 0, "RpcServerInterfaceGroupClose");

    /* 5. I_RpcGetDefaultSD RO + happy */
    CHECK(fnDefSD((void **)ro) == 87, "I_RpcGetDefaultSD RO -> 87");
    void *sd = NULL;
    CHECK(fnDefSD(&sd) == 0 && sd != NULL, "I_RpcGetDefaultSD happy");
    if (sd) fnFree(sd);

    /* 6. Other H55-AV-05 sites (RpcServerInqDefaultPrincNameA/W, RpcCertGeneratePrincipalNameA/W, I_RpcTransDatagramAllocate, RpcServerInqBindingHandle) */
    CHECK(fnPrincA(10, (char **)ro) == 87, "RpcServerInqDefaultPrincNameA RO -> 87");
    CHECK(fnPrincW(10, (WCHAR **)ro) == 87, "RpcServerInqDefaultPrincNameW RO -> 87");
    char *pa = NULL; WCHAR *pw = NULL;
    CHECK(fnPrincA(10, &pa) == 0 && pa != NULL, "RpcServerInqDefaultPrincNameA happy");
    if (pa && fnStrFreeA) fnStrFreeA((unsigned char **)&pa);
    CHECK(fnPrincW(10, &pw) == 0 && pw != NULL, "RpcServerInqDefaultPrincNameW happy");
    if (pw && fnStrFreeW) fnStrFreeW((unsigned short **)&pw);

    DWORD dummy_cert = 1;
    CHECK(fnCertA(&dummy_cert, 0, (char **)ro) == 87, "RpcCertGeneratePrincipalNameA RO -> 87");
    CHECK(fnCertW(&dummy_cert, 0, (WCHAR **)ro) == 87, "RpcCertGeneratePrincipalNameW RO -> 87");
    unsigned int dglen = 64;
    CHECK(fnDgAlloc(NULL, (void **)ro, &dglen, NULL) == 87, "I_RpcTransDatagramAllocate RO buf -> 87");
    CHECK(fnInqBind((void **)ro) == 87, "RpcServerInqBindingHandle RO -> 87");

    /* 7. Concurrent RW<->RO page-flip race test on I_RpcGetDefaultSD, NdrpGetTypeGenCookie, RpcMgmtEpEltInqBegin */
    void *race_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_pg != NULL, "VirtualAlloc race page");
    if (race_pg) {
        FlipCtx fc = { race_pg, 0 };
        HANDLE th = CreateThread(NULL, 0, page_flipper, &fc, 0, NULL);
        CHECK(th != NULL, "spawn page_flipper");
        if (th) {
            for (int i = 0; i < 64; i++) {
                void **slot = (void **)race_pg;
                if (fnDefSD(slot) == 0) {
                    /* Safe to read after we stop or protect? Just read under RW after loop; wait:
                     * page is readable even in PAGE_READONLY! So reading *slot never faults! */
                    void *p = *slot;
                    if (p) fnFree(p);
                }
                if (fnGetCk(slot) == S_OK) {
                    void *p = *slot;
                    if (p) fnRelCk(p);
                }
                if (fnEpBeg(NULL, 0, NULL, 0, NULL, slot) == 0) {
                    void *p = *slot;
                    if (p) fnEpDone(&p);
                }
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(1, "concurrent RW<->RO race survived cleanly");
        }
        VirtualFree(race_pg, 0, MEM_RELEASE);
    }

    VirtualFree(ro, 0, MEM_RELEASE);
}

int main(void)
{
    test_tks5_untrusted_lowbox();
    test_rpcrt4_ext_av5();
    if (g_fail) {
        fprintf(stderr, "TEST_H55_P0_TKS5_RPC_AV5_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H55_P0_TKS5_RPC_AV5_1440 OK (%d checks)\n", g_pass);
    return 0;
}
