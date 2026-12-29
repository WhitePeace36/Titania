/*
 * Regression test for Hunt 44/45 P1/P2 sibling & ABA fixes:
 *  1. H45-SIB-02 (src/ntdll_ldr.cpp): LdrQueryImageFileExecutionOptions upfront
 *     multi-output tt_probe_write_range + tt_poke_copy (RW->RO no-clobber & race).
 *  2. H45-SIW-08 (src/loader_api.cpp): live PEB->ImageBaseAddress parity &
 *     fault-safe TEB->Peb read in peb_image_base() / resource fallbacks.
 *  3. H45-SIB-03 (src/ntdll_sec_syscalls.cpp): NtImpersonateThread routes through
 *     impersonation_apply_downgrade -> SecurityIdentification (1) when caller lacks
 *     SeImpersonatePrivilege (both in-process SYSTEM token and restricted child).
 *  4. H45-SIB-04 (src/process_suspend.cpp): GetThreadContext on asleep-suspended
 *     threads (TT_SUSP_IN_SLEEP) and concurrent SuspendThread/ResumeThread race.
 *  5. H44-SCW-05 + H44-SCW-08 (src/sync.cpp): SetHandleInformation atomic under
 *     hstripe_lock (normal/invalid/tagged/ABA race) + KeepErrno around internal
 *     fstat/access/getrusage (preserving CRT errno across CreatePipe, cross-process
 *     named mutex wait owner_gone(), and thread teardown).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS_         ((NTSTATUS_)0x00000000L)
#define ST_GUARD_PAGE_      ((NTSTATUS_)0x80000001L)
#define ST_BUFFER_OVERFLOW_ ((NTSTATUS_)0x80000005L)
#define ST_ACCESS_VIOL_     ((NTSTATUS_)0xC0000005L)
#define ST_OBJ_NOT_FOUND_   ((NTSTATUS_)0xC0000034L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USTR_;

typedef NTSTATUS_ (WINAPI *pLdrQueryIFEO_t)(
    const USTR_ *key, const WCHAR *value, ULONG type,
    void *data, ULONG in_size, ULONG *out_size);
typedef NTSTATUS_ (WINAPI *pNtImpersonateThread_t)(
    HANDLE server_thread, HANDLE client_thread, const SECURITY_QUALITY_OF_SERVICE *sqos);

static DWORD query_tok_dword(HANDLE tok, TOKEN_INFORMATION_CLASS cls)
{
    DWORD val = 0xdeadbeefu, rl = 0;
    if (!GetTokenInformation(tok, cls, &val, sizeof val, &rl)) return 0xdeadbeefu;
    return val;
}

/* ---- Child helpers ---- */

typedef struct {
    pNtImpersonateThread_t pImp;
    HANDLE client_th;
    int rc;
} child_srv_arg_t;

static DWORD WINAPI child_srv_proc(LPVOID p)
{
    child_srv_arg_t *a = (child_srv_arg_t *)p;
    SECURITY_QUALITY_OF_SERVICE sqos = { sizeof sqos, SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE };
    NTSTATUS_ st = a->pImp((HANDLE)(LONG_PTR)-2, a->client_th, &sqos);
    if (st != ST_SUCCESS_) {
        fprintf(stderr, "child_srv: NtImpersonateThread(client) st=0x%lx\n", (unsigned long)st);
        a->rc = 21;
        return 0;
    }
    HANDLE tt = NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
        fprintf(stderr, "child_srv: OpenThreadToken gle=%lu\n", (unsigned long)GetLastError());
        RevertToSelf();
        a->rc = 22;
        return 0;
    }
    DWORD lvl = query_tok_dword(tt, TokenImpersonationLevel);
    CloseHandle(tt);
    RevertToSelf();
    if (lvl != SecurityIdentification) {
        fprintf(stderr, "child_srv: NtImpersonateThread lvl=%lu expected SecurityIdentification(1)\n", (unsigned long)lvl);
        a->rc = 23;
        return 0;
    }

    /* Same-process restricted token self-impersonation must still preserve SecurityImpersonation(2). */
    st = a->pImp((HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-2, &sqos);
    if (st != ST_SUCCESS_) {
        fprintf(stderr, "child_srv: self NtImpersonateThread st=0x%lx\n", (unsigned long)st);
        a->rc = 24;
        return 0;
    }
    tt = NULL;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt)) {
        RevertToSelf();
        a->rc = 25;
        return 0;
    }
    lvl = query_tok_dword(tt, TokenImpersonationLevel);
    CloseHandle(tt);
    RevertToSelf();
    if (lvl != SecurityImpersonation) {
        fprintf(stderr, "child_srv: self NtImpersonateThread lvl=%lu expected SecurityImpersonation(2)\n", (unsigned long)lvl);
        a->rc = 26;
        return 0;
    }
    a->rc = 0;
    return 0;
}

static int run_imp_nt_child_real(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtImpersonateThread_t pImp = ntdll ? (pNtImpersonateThread_t)(void *)GetProcAddress(ntdll, "NtImpersonateThread") : NULL;
    if (!pImp) return 10;

    HANDLE cur_real = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                         &cur_real, THREAD_ALL_ACCESS, FALSE, 0))
        return 11;

    child_srv_arg_t arg = { pImp, cur_real, 99 };
    HANDLE w = CreateThread(NULL, 64 * 1024, child_srv_proc, &arg, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!w) { CloseHandle(cur_real); return 12; }
    WaitForSingleObject(w, 10000);
    CloseHandle(w);
    CloseHandle(cur_real);
    return arg.rc;
}

static int run_mtx_holder_child(const char *mtx_name, const char *ready_ev_name, const char *release_ev_name)
{
    HANDLE mtx = OpenMutexA(SYNCHRONIZE | MUTEX_MODIFY_STATE, FALSE, mtx_name);
    HANDLE rev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_ev_name);
    HANDLE rel = OpenEventA(SYNCHRONIZE, FALSE, release_ev_name);
    if (!mtx || !rev || !rel) return 31;
    if (WaitForSingleObject(mtx, 5000) != WAIT_OBJECT_0) return 32;
    SetEvent(rev);
    WaitForSingleObject(rel, 10000);
    ReleaseMutex(mtx);
    CloseHandle(mtx);
    CloseHandle(rev);
    CloseHandle(rel);
    return 0;
}

/* ---- 1. H45-SIB-02: LdrQueryImageFileExecutionOptions RW->RO no-clobber & race ---- */

struct ifeo_race_ctx {
    BYTE *page;
    volatile LONG stop;
};

static DWORD WINAPI ifeo_race_thread(LPVOID arg)
{
    struct ifeo_race_ctx *c = (struct ifeo_race_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD oldp = 0;
        VirtualProtect(c->page, 4096, (i++ & 1u) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
    }
    return 0;
}

static void test_h45_sib_02_ifeo(HMODULE ntdll)
{
    pLdrQueryIFEO_t pIFEO = (pLdrQueryIFEO_t)(void *)GetProcAddress(ntdll, "LdrQueryImageFileExecutionOptions");
    CHECK(pIFEO != NULL, "resolve LdrQueryImageFileExecutionOptions");
    if (!pIFEO) return;

    WCHAR base[96], sub[256], img[160];
    wsprintfW(base, L"titania_h45_sib02_%lu.exe", (unsigned long)GetCurrentProcessId());
    wsprintfW(sub, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\%ls", base);
    wsprintfW(img, L"C:\\fake\\%ls", base);
    USTR_ img_us = { (USHORT)(lstrlenW(img) * sizeof(WCHAR)), (USHORT)((lstrlenW(img) + 1) * sizeof(WCHAR)), img };

    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, REG_OPTION_VOLATILE,
                              KEY_READ | KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW IFEO rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    BYTE payload[256];
    for (int i = 0; i < 256; i++) payload[i] = (BYTE)(i ^ 0xA5u);
    DWORD dw_val = 0x13572468u;
    WCHAR hex_val[] = L"BEEF";
    CHECK(RegSetValueExW(hk, L"BinOpt", 0, REG_BINARY, payload, sizeof payload) == ERROR_SUCCESS, "set BinOpt");
    CHECK(RegSetValueExW(hk, L"DwOpt", 0, REG_DWORD, (const BYTE *)&dw_val, sizeof dw_val) == ERROR_SUCCESS, "set DwOpt");
    CHECK(RegSetValueExW(hk, L"HexOpt", 0, REG_SZ, (const BYTE *)hex_val, sizeof hex_val) == ERROR_SUCCESS, "set HexOpt");

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc ifeo pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect page1 RO");

        /* 1a. Happy paths + size query */
        ULONG rlen = 0;
        memset(pages, 0, 256);
        NTSTATUS_ st = pIFEO(&img_us, L"BinOpt", REG_BINARY, pages, 256, &rlen);
        CHECK(st == ST_SUCCESS_ && rlen == 256 && memcmp(pages, payload, 256) == 0,
              "IFEO BinOpt happy st=0x%lx rlen=%lu", (unsigned long)st, (unsigned long)rlen);

        rlen = 0;
        st = pIFEO(&img_us, L"BinOpt", REG_BINARY, NULL, 0, &rlen);
        CHECK(st == ST_BUFFER_OVERFLOW_ && rlen == 256,
              "IFEO BinOpt size query st=0x%lx rlen=%lu", (unsigned long)st, (unsigned long)rlen);

        DWORD out_dw = 0;
        rlen = 0;
        st = pIFEO(&img_us, L"DwOpt", REG_DWORD, &out_dw, sizeof out_dw, &rlen);
        CHECK(st == ST_SUCCESS_ && out_dw == dw_val && rlen == 4,
              "IFEO DwOpt happy st=0x%lx dw=0x%lx rlen=%lu", (unsigned long)st, (unsigned long)out_dw, (unsigned long)rlen);

        out_dw = 0;
        rlen = 0;
        st = pIFEO(&img_us, L"HexOpt", REG_DWORD, &out_dw, sizeof out_dw, &rlen);
        CHECK(st == ST_SUCCESS_ && out_dw == 0xBEEFu && rlen == 4,
              "IFEO HexOpt happy st=0x%lx dw=0x%lx rlen=%lu", (unsigned long)st, (unsigned long)out_dw, (unsigned long)rlen);

        /* 1b. RO data -> AV, out_size untouched (both REG_BINARY and REG_DWORD) */
        rlen = 0xDEAD1111u;
        st = pIFEO(&img_us, L"BinOpt", REG_BINARY, pages + 4096, 256, &rlen);
        CHECK(st == ST_ACCESS_VIOL_ && rlen == 0xDEAD1111u,
              "IFEO BinOpt RO data st=0x%lx rlen=0x%lx", (unsigned long)st, (unsigned long)rlen);

        rlen = 0xDEAD2222u;
        st = pIFEO(&img_us, L"DwOpt", REG_DWORD, pages + 4096, 4, &rlen);
        CHECK(st == ST_ACCESS_VIOL_ && rlen == 0xDEAD2222u,
              "IFEO DwOpt RO data st=0x%lx rlen=0x%lx", (unsigned long)st, (unsigned long)rlen);

        /* 1c. RW->RO straddling data -> AV, zero RW partial clobber, out_size untouched */
        memset(pages + 4096 - 16, 0x6D, 16);
        rlen = 0xDEAD3333u;
        st = pIFEO(&img_us, L"BinOpt", REG_BINARY, pages + 4096 - 16, 256, &rlen);
        int intact = 1;
        for (int i = 0; i < 16; i++) if (pages[4096 - 16 + i] != 0x6D) intact = 0;
        CHECK(st == ST_ACCESS_VIOL_ && intact && rlen == 0xDEAD3333u,
              "IFEO BinOpt RW->RO st=0x%lx intact=%d rlen=0x%lx", (unsigned long)st, intact, (unsigned long)rlen);

        pages[4096 - 2] = 0x5A;
        pages[4096 - 1] = 0x5B;
        rlen = 0xDEAD4444u;
        st = pIFEO(&img_us, L"DwOpt", REG_DWORD, pages + 4096 - 2, 4, &rlen);
        CHECK(st == ST_ACCESS_VIOL_ && pages[4096 - 2] == 0x5A && pages[4096 - 1] == 0x5B && rlen == 0xDEAD4444u,
              "IFEO DwOpt RW->RO st=0x%lx b0=0x%x b1=0x%x rlen=0x%lx",
              (unsigned long)st, (unsigned)pages[4096 - 2], (unsigned)pages[4096 - 1], (unsigned long)rlen);

        /* 1d. RO out_size -> AV, RW data untouched */
        memset(pages, 0x3C, 256);
        st = pIFEO(&img_us, L"BinOpt", REG_BINARY, pages, 256, (ULONG *)(pages + 4096));
        CHECK(st == ST_ACCESS_VIOL_ && pages[0] == 0x3C && pages[255] == 0x3C,
              "IFEO BinOpt RO out_size st=0x%lx b0=0x%x", (unsigned long)st, (unsigned)pages[0]);

        out_dw = 0xCAFEBABEu;
        st = pIFEO(&img_us, L"DwOpt", REG_DWORD, &out_dw, 4, (ULONG *)(pages + 4096));
        CHECK(st == ST_ACCESS_VIOL_ && out_dw == 0xCAFEBABEu,
              "IFEO DwOpt RO out_size st=0x%lx dw=0x%lx", (unsigned long)st, (unsigned long)out_dw);

        /* 1e. Concurrent RW<->RO race during LdrQueryImageFileExecutionOptions */
        BYTE *flip_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(flip_page != NULL, "VirtualAlloc flip_page");
        if (flip_page) {
            struct ifeo_race_ctx rctx = { flip_page, 0 };
            HANDLE th = CreateThread(NULL, 64 * 1024, ifeo_race_thread, &rctx, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            CHECK(th != NULL, "CreateThread ifeo_race");
            if (th) {
                int ok_c = 0, av_c = 0, other_c = 0;
                for (int i = 0; i < 300; i++) {
                    NTSTATUS_ rst = (i & 1)
                        ? pIFEO(&img_us, L"BinOpt", REG_BINARY, flip_page, 256, (ULONG *)(flip_page + 512))
                        : pIFEO(&img_us, L"DwOpt", REG_DWORD, flip_page, 4, (ULONG *)(flip_page + 512));
                    if (rst == ST_SUCCESS_) ok_c++;
                    else if (rst == ST_ACCESS_VIOL_ || rst == ST_GUARD_PAGE_) av_c++;
                    else other_c++;
                }
                InterlockedExchange(&rctx.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                CHECK(other_c == 0 && (ok_c + av_c) == 300,
                      "IFEO RW<->RO race ok=%d av=%d other=%d", ok_c, av_c, other_c);
            }
            VirtualFree(flip_page, 0, MEM_RELEASE);
        }

        /* 1f. Max-length 32767-WCHAR value name must not wrap vs.MaximumLength to 0 (STATUS_INVALID_PARAMETER) */
        WCHAR *max_vname = (WCHAR *)VirtualAlloc(NULL, 32768u * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(max_vname != NULL, "VirtualAlloc max_vname");
        if (max_vname) {
            for (size_t i = 0; i < 32767u; i++) max_vname[i] = L'V';
            max_vname[32767u] = 0;
            out_dw = 0x11223344u;
            rlen = 0x55667788u;
            st = pIFEO(&img_us, max_vname, REG_DWORD, &out_dw, sizeof out_dw, &rlen);
            CHECK(st == ST_OBJ_NOT_FOUND_ && out_dw == 0x11223344u && rlen == 0x55667788u,
                  "IFEO 32767-WCHAR value st=0x%lx expected 0xC0000034 dw=0x%lx rlen=0x%lx",
                  (unsigned long)st, (unsigned long)out_dw, (unsigned long)rlen);
            VirtualFree(max_vname, 0, MEM_RELEASE);
        }

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);
}

/* ---- 2. H45-SIW-08: Live PEB->ImageBaseAddress parity ---- */

static void *read_peb_ptr(void)
{
    void *peb = NULL;
#if defined(__x86_64__)
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ volatile("mov %%fs:0x30, %0" : "=r"(peb));
#endif
    return peb;
}

static void test_h45_siw_08_peb_image_base(void)
{
    uint8_t *peb = (uint8_t *)read_peb_ptr();
    CHECK(peb != NULL, "read PEB from TEB");
    if (!peb) return;
    /* PEB.ImageBaseAddress is at offset 0x10 on x64 and 0x08 on i386 */
    void **img_slot = (void **)(peb + (sizeof(void *) == 8 ? 0x10 : 0x08));
    HMODULE orig = (HMODULE)*img_slot;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(orig != NULL && k32 != NULL && orig == GetModuleHandleW(NULL),
          "initial PEB ImageBase=%p GMH(NULL)=%p k32=%p", (void *)orig, (void *)GetModuleHandleW(NULL), (void *)k32);

    /* Temporarily point PEB->ImageBaseAddress at kernel32 and verify GetModuleHandleW(NULL) follows live PEB */
    *img_slot = (void *)k32;
    HMODULE live_h = GetModuleHandleW(NULL);
    /* Exercise FindResourceExW(NULL, ...) while PEB->ImageBaseAddress is redirected (must not crash) */
    (void)FindResourceExW(NULL, (LPCWSTR)(uintptr_t)16, (LPCWSTR)(uintptr_t)1, 0);
    *img_slot = (void *)orig;

    CHECK(live_h == k32, "GetModuleHandleW(NULL) live PEB=%p expected k32=%p", (void *)live_h, (void *)k32);
    CHECK(GetModuleHandleW(NULL) == orig, "GetModuleHandleW(NULL) restored=%p expected orig=%p",
          (void *)GetModuleHandleW(NULL), (void *)orig);
}

/* ---- 3. H45-SIB-03: NtImpersonateThread downgrade to SecurityIdentification ---- */

typedef struct {
    HANDLE sys_tok;
    HANDLE ready_ev;
    HANDLE done_ev;
    BOOL imp_ok;
} cli_imp_arg_t;

static DWORD WINAPI cli_imp_thread(LPVOID p)
{
    cli_imp_arg_t *a = (cli_imp_arg_t *)p;
    a->imp_ok = ImpersonateLoggedOnUser(a->sys_tok);
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->done_ev, 10000);
    RevertToSelf();
    return 0;
}

static void test_h45_sib_03_impersonate_thread(HMODULE ntdll)
{
    pNtImpersonateThread_t pImp = (pNtImpersonateThread_t)(void *)GetProcAddress(ntdll, "NtImpersonateThread");
    CHECK(pImp != NULL, "resolve NtImpersonateThread");
    if (!pImp) return;

    HANDLE proc = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &proc) && proc, "OpenProcessToken");
    if (!proc) return;

    /* Part A: In-process cross-account SYSTEM client thread -> disabling SeImpersonatePrivilege
     * must downgrade NtImpersonateThread(self, cli, SecurityImpersonation) to SecurityIdentification(1). */
    HANDLE t_sys = NULL;
    CHECK(LogonUserW(L"System", L"NT AUTHORITY", L"", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &t_sys) && t_sys,
          "LogonUserW System gle=%lu", (unsigned long)GetLastError());
    if (t_sys) {
        cli_imp_arg_t ca = { t_sys, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), FALSE };
        HANDLE cli_th = CreateThread(NULL, 64 * 1024, cli_imp_thread, &ca, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(cli_th != NULL && ca.ready_ev && ca.done_ev, "create cli_imp_thread");
        if (cli_th && ca.ready_ev && ca.done_ev) {
            CHECK(WaitForSingleObject(ca.ready_ev, 5000) == WAIT_OBJECT_0 && ca.imp_ok, "cli_imp ready ok=%d", ca.imp_ok);

            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid.LowPart = 29; /* SeImpersonatePrivilege */
            tp.Privileges[0].Luid.HighPart = 0;
            tp.Privileges[0].Attributes = 0; /* disable */
            CHECK(AdjustTokenPrivileges(proc, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS,
                  "disable SeImpersonatePrivilege");

            SECURITY_QUALITY_OF_SERVICE sqos = { sizeof sqos, SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE };
            NTSTATUS_ st = pImp((HANDLE)(LONG_PTR)-2, cli_th, &sqos);
            CHECK(st == ST_SUCCESS_, "NtImpersonateThread(SYSTEM, no priv) st=0x%lx", (unsigned long)st);
            HANDLE tt = NULL;
            CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt) && tt, "OpenThreadToken after NtImpersonateThread");
            if (tt) {
                DWORD lvl = query_tok_dword(tt, TokenImpersonationLevel);
                CHECK(lvl == SecurityIdentification,
                      "NtImpersonateThread(SYSTEM, no priv) lvl=%lu expected SecurityIdentification(1)", (unsigned long)lvl);
                CloseHandle(tt);
            }
            RevertToSelf();

            /* Re-enable SeImpersonatePrivilege -> SecurityImpersonation(2) restored */
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            CHECK(AdjustTokenPrivileges(proc, FALSE, &tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS,
                  "re-enable SeImpersonatePrivilege");
            st = pImp((HANDLE)(LONG_PTR)-2, cli_th, &sqos);
            CHECK(st == ST_SUCCESS_, "NtImpersonateThread(SYSTEM, with priv) st=0x%lx", (unsigned long)st);
            tt = NULL;
            CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &tt) && tt, "OpenThreadToken 2");
            if (tt) {
                DWORD lvl = query_tok_dword(tt, TokenImpersonationLevel);
                CHECK(lvl == SecurityImpersonation,
                      "NtImpersonateThread(SYSTEM, with priv) lvl=%lu expected SecurityImpersonation(2)", (unsigned long)lvl);
                CloseHandle(tt);
            }
            RevertToSelf();

            SetEvent(ca.done_ev);
            WaitForSingleObject(cli_th, 5000);
            CloseHandle(cli_th);
        }
        if (ca.ready_ev) CloseHandle(ca.ready_ev);
        if (ca.done_ev) CloseHandle(ca.done_ev);
        CloseHandle(t_sys);
    }

    /* Part B: Restricted Low-IL child process whose suspended primary thread received parent's
     * unrestricted SecurityImpersonation token via SetThreadToken; child worker calling
     * NtImpersonateThread(worker, main_thread, SecurityImpersonation) must downgrade to SecurityIdentification(1). */
    HANDLE low_prim = NULL, par_imp = NULL;
    CHECK(CreateRestrictedToken(proc, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &low_prim) && low_prim,
          "CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)");
    CHECK(DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &par_imp) && par_imp,
          "DuplicateTokenEx parent imp");
    if (low_prim && par_imp) {
        SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
        PSID low_sid = NULL;
        if (AllocateAndInitializeSid(&ml, 1, SECURITY_MANDATORY_LOW_RID, 0, 0, 0, 0, 0, 0, 0, &low_sid)) {
            TOKEN_MANDATORY_LABEL tml = { { low_sid, SE_GROUP_INTEGRITY } };
            SetTokenInformation(low_prim, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(low_sid));
            FreeSid(low_sid);
        }
        WCHAR exe[MAX_PATH], cmd[512];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, 512, L"\"%ls\" --imp-nt-child", exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL spawned = CreateProcessAsUserW(low_prim, exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(spawned, "CreateProcessAsUserW(CREATE_SUSPENDED) gle=%lu", (unsigned long)GetLastError());
        if (spawned) {
            CHECK(SetThreadToken(&pi.hThread, par_imp), "SetThreadToken on child primary thread gle=%lu", (unsigned long)GetLastError());
            CHECK(ResumeThread(pi.hThread) != (DWORD)-1, "ResumeThread child");
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "wait restricted child");
            DWORD code = 99;
            GetExitCodeProcess(pi.hProcess, &code);
            CHECK(code == 0, "restricted child NtImpersonateThread downgrade exit=%lu", (unsigned long)code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    if (par_imp) CloseHandle(par_imp);
    if (low_prim) CloseHandle(low_prim);
    CloseHandle(proc);
}

/* ---- 4. H45-SIB-04: GetThreadContext on asleep-suspended thread + concurrent Suspend/Resume race ---- */

typedef struct {
    HANDLE ready_ev;
    HANDLE block_ev;
} sleeper_arg_t;

static DWORD WINAPI asleep_worker(LPVOID p)
{
    sleeper_arg_t *a = (sleeper_arg_t *)p;
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->block_ev, INFINITE);
    return 0;
}

typedef struct {
    HANDLE target_th;
    volatile LONG stop;
} susp_racer_arg_t;

static DWORD WINAPI susp_racer_proc(LPVOID p)
{
    susp_racer_arg_t *a = (susp_racer_arg_t *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        DWORD prev = SuspendThread(a->target_th);
        if (prev != (DWORD)-1) {
            SwitchToThread();
            ResumeThread(a->target_th);
        }
    }
    return 0;
}

static void test_h45_sib_04_asleep_get_context(void)
{
    HANDLE ready_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE block_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ready_ev && block_ev, "create sleep events");
    if (!ready_ev || !block_ev) return;

    sleeper_arg_t sa = { ready_ev, block_ev };
    HANDLE th = CreateThread(NULL, 64 * 1024, asleep_worker, &sa, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "CreateThread asleep_worker");
    if (th) {
        CHECK(WaitForSingleObject(ready_ev, 5000) == WAIT_OBJECT_0, "asleep_worker ready");
        Sleep(15); /* let worker enter wait_core (TT_SLEEP_STOPPABLE) */

        /* 4a. Direct SuspendThread while asleep -> GetThreadContext returns valid IP/SP */
        DWORD prev = SuspendThread(th);
        CHECK(prev == 0, "SuspendThread asleep prev=%lu", (unsigned long)prev);
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        BOOL ok = GetThreadContext(th, &ctx);
#if defined(__x86_64__)
        CHECK(ok && ctx.Rip != 0 && ctx.Rsp != 0, "GetThreadContext asleep ok=%d rip=0x%llx rsp=0x%llx",
              ok, (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp);
#else
        CHECK(ok && ctx.Eip != 0 && ctx.Esp != 0, "GetThreadContext asleep ok=%d eip=0x%lx esp=0x%lx",
              ok, (unsigned long)ctx.Eip, (unsigned long)ctx.Esp);
#endif
        CHECK(ResumeThread(th) == 1, "ResumeThread asleep");

        /* 4b. Concurrent SuspendThread/ResumeThread racer vs GetThreadContext on sleeping thread */
        susp_racer_arg_t ra = { th, 0 };
        HANDLE racer = CreateThread(NULL, 64 * 1024, susp_racer_proc, &ra, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(racer != NULL, "CreateThread susp_racer");
        if (racer) {
            int ok_cnt = 0, bad_reg_cnt = 0;
            for (int i = 0; i < 120; i++) {
                memset(&ctx, 0, sizeof ctx);
                ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
                if (GetThreadContext(th, &ctx)) {
                    ok_cnt++;
#if defined(__x86_64__)
                    if (ctx.Rip == 0 || ctx.Rsp == 0) bad_reg_cnt++;
#else
                    if (ctx.Eip == 0 || ctx.Esp == 0) bad_reg_cnt++;
#endif
                }
            }
            InterlockedExchange(&ra.stop, 1);
            WaitForSingleObject(racer, 5000);
            CloseHandle(racer);
            CHECK(ok_cnt > 0 && bad_reg_cnt == 0,
                  "asleep GetThreadContext race ok=%d bad_reg=%d", ok_cnt, bad_reg_cnt);
        }

        SetEvent(block_ev);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "join asleep_worker");
        CloseHandle(th);
    }

    CloseHandle(ready_ev);
    CloseHandle(block_ev);
}

/* ---- 5. H44-SCW-05 + H44-SCW-08: SetHandleInformation ABA & KeepErrno ---- */

typedef struct {
    volatile uintptr_t shared_h;
    volatile LONG stop;
} aba_ctx_t;

static DWORD WINAPI aba_setter_proc(LPVOID p)
{
    aba_ctx_t *a = (aba_ctx_t *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        HANDLE h = (HANDLE)a->shared_h;
        if (h) {
            SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
            SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
        }
    }
    return 0;
}

static DWORD WINAPI noop_errno_thread(LPVOID p)
{
    (void)p;
    errno = 55;
    return 0;
}

static void test_h44_scw_05_08_handle_flags_and_errno(void)
{
    /* 5a. Normal, tagged, mask=0, invalid, and pseudo-handle SetHandleInformation */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent for SetHandleInformation");
    if (ev) {
        DWORD fl = 0xdeadbeefu;
        CHECK(GetHandleInformation(ev, &fl) && fl == 0, "initial flags=0x%lx", (unsigned long)fl);
        CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "set INHERIT");
        CHECK(GetHandleInformation(ev, &fl) && fl == HANDLE_FLAG_INHERIT, "got INHERIT=0x%lx", (unsigned long)fl);
        /* Tagged handle value (h | 1) addresses the same slot */
        HANDLE tagged = (HANDLE)((uintptr_t)ev | 1u);
        CHECK(SetHandleInformation(tagged, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "set PROTECT via tagged");
        CHECK(GetHandleInformation(ev, &fl) && fl == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE),
              "got both flags=0x%lx", (unsigned long)fl);
        /* Mask == 0 succeeds on valid handle without altering flags */
        CHECK(SetHandleInformation(ev, 0, 0), "mask=0 on valid handle");
        CHECK(GetHandleInformation(ev, &fl) && fl == (HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE),
              "mask=0 preserved flags=0x%lx", (unsigned long)fl);
        CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "clear both flags");
        CHECK(CloseHandle(ev), "CloseHandle ev");
        /* Closed handle fails with ERROR_INVALID_HANDLE */
        SetLastError(0);
        CHECK(!SetHandleInformation(ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) && GetLastError() == ERROR_INVALID_HANDLE,
              "closed handle gle=%lu", (unsigned long)GetLastError());
    }

    SetLastError(0);
    CHECK(!SetHandleInformation(NULL, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) && GetLastError() == ERROR_INVALID_HANDLE,
          "NULL handle gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetHandleInformation((HANDLE)(uintptr_t)0x3FFF00, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) && GetLastError() == ERROR_INVALID_HANDLE,
          "invalid handle gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetHandleInformation(GetCurrentProcess(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) && GetLastError() == ERROR_ACCESS_DENIED,
          "pseudo -1 gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetHandleInformation(GetCurrentThread(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) && GetLastError() == ERROR_ACCESS_DENIED,
          "pseudo -2 gle=%lu", (unsigned long)GetLastError());

    /* 5b. Concurrent open/close vs SetHandleInformation stress (zero crash / corruption) */
    aba_ctx_t aba = { 0, 0 };
    HANDLE st = CreateThread(NULL, 64 * 1024, aba_setter_proc, &aba, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(st != NULL, "CreateThread aba_setter");
    if (st) {
        for (int i = 0; i < 2000; i++) {
            HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
            if (!e) break;
            aba.shared_h = (uintptr_t)e;
            CloseHandle(e);
        }
        aba.shared_h = 0;
        InterlockedExchange(&aba.stop, 1);
        WaitForSingleObject(st, 5000);
        CloseHandle(st);
    }

    /* 5c. H44-SCW-08: CRT errno preservation across CreatePipe(SA) (tt_handle_alloc_sa fstat),
     * SetHandleInformation, thread join, and cross-process named mutex wait (owner_gone access()). */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    errno = 42;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe with SA");
    CHECK(errno == 42, "CreatePipe(SA) preserved errno=%d expected 42", errno);
    if (rd) {
        errno = 43;
        CHECK(SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0), "SetHandleInformation rd");
        CHECK(errno == 43, "SetHandleInformation preserved errno=%d expected 43", errno);
        CloseHandle(rd);
    }
    if (wr) CloseHandle(wr);

    HANDLE nt = CreateThread(NULL, 64 * 1024, noop_errno_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(nt != NULL, "CreateThread noop_errno");
    if (nt) {
        errno = 44;
        CHECK(WaitForSingleObject(nt, 5000) == WAIT_OBJECT_0, "join noop_errno");
        CHECK(errno == 44, "join thread preserved errno=%d expected 44", errno);
        CloseHandle(nt);
    }

    /* Cross-process named mutex owned by a child process -> parent WaitForSingleObject(mtx, 0)
     * invokes owner_gone(child_tid) -> access("/proc/self/task/<child_tid>") (ENOENT) -> must preserve errno! */
    char mtx_name[96], rev_name[96], rel_name[96];
    DWORD pid = GetCurrentProcessId();
    snprintf(mtx_name, sizeof mtx_name, "Local\\h44_scw08_mtx_%lu", (unsigned long)pid);
    snprintf(rev_name, sizeof rev_name, "Local\\h44_scw08_rev_%lu", (unsigned long)pid);
    snprintf(rel_name, sizeof rel_name, "Local\\h44_scw08_rel_%lu", (unsigned long)pid);
    HANDLE mtx = CreateMutexA(NULL, FALSE, mtx_name);
    HANDLE rev = CreateEventA(NULL, TRUE, FALSE, rev_name);
    HANDLE rel = CreateEventA(NULL, TRUE, FALSE, rel_name);
    CHECK(mtx && rev && rel, "create cross-proc mutex/events");
    if (mtx && rev && rel) {
        WCHAR exe[MAX_PATH], cmd[512];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, 512, L"\"%ls\" --mtx-holder %hs %hs %hs", exe, mtx_name, rev_name, rel_name);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW mtx-holder gle=%lu", (unsigned long)GetLastError());
        if (ok) {
            CHECK(WaitForSingleObject(rev, 5000) == WAIT_OBJECT_0, "wait mtx-holder ready");
            errno = 45;
            DWORD w = WaitForSingleObject(mtx, 0);
            int after_e = errno;
            CHECK(w == WAIT_TIMEOUT && after_e == 45,
                  "cross-proc mutex WaitForSingleObject(0) w=%lu errno=%d expected 45",
                  (unsigned long)w, after_e);
            SetEvent(rel);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    if (mtx) CloseHandle(mtx);
    if (rev) CloseHandle(rev);
    if (rel) CloseHandle(rel);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--imp-nt-child") == 0)
        return run_imp_nt_child_real();
    if (argc >= 5 && strcmp(argv[1], "--mtx-holder") == 0)
        return run_mtx_holder_child(argv[2], argv[3], argv[4]);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleW(ntdll)");
    if (ntdll) {
        test_h45_sib_02_ifeo(ntdll);
        test_h45_siw_08_peb_image_base();
        test_h45_sib_03_impersonate_thread(ntdll);
        test_h45_sib_04_asleep_get_context();
        test_h44_scw_05_08_handle_flags_and_errno();
    }

    if (g_fails) {
        printf("TEST_H45_P1_SIB_SUS_SYNC_1440 FAIL (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H45_P1_SIB_SUS_SYNC_1440 OK\n");
    return 0;
}
