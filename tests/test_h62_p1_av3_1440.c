/*
 * Regression test for Hunt 62 P1/P2 (w1440-h62-p1-av3):
 *   - H62-LIM-01:
 *       * user32_pointer: GetWindowFeedbackSetting & GetGestureConfig walk >100-level
 *         acyclic window hierarchies via SBO+visited-set cycle detection (no depth < 100 cap).
 *       * shell32_fs: RegenerateUserEnvironment copies >256 Ki WCHAR (>512 KiB) env blocks
 *         without truncation at 262,144 WCHARs and handles bad/RO ppEnv safely.
 *   - H62-AV-03:
 *       * Fault-safe tt_peek_copy/tt_poke_copy output publishing with rollback across
 *         advapi32_ext, advapi32_sec_audit_ext, combase_proxy_ext, crypto_ncrypt,
 *         mf_ext, mf_ext_asf, shell32_pidl, urlmon, wintrust_cat, p3_nobuiltin_c,
 *         plus core post-probe TOCTOU sites in ntdll_syscalls_ext, kernel32_ext,
 *         process_suspend, file, crypto, advpack.
 *       * Concurrent VirtualProtect(RO <-> RW) TOCTOU stress proving zero host SIGSEGV.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

static BYTE *g_na = NULL;
static BYTE *g_ro = NULL;

static jmp_buf g_jmp;
static volatile LONG g_expect_av = 0;
static volatile DWORD g_last_exc = 0;

static LONG CALLBACK veh_catch(EXCEPTION_POINTERS *ep)
{
    if (g_expect_av &&
        (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_GUARD_PAGE)) {
        g_last_exc = ep->ExceptionRecord->ExceptionCode;
        g_expect_av = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV_OR_RUN(did_fault_var, stmt) do { \
    g_last_exc = 0; \
    if (setjmp(g_jmp) == 0) { \
        g_expect_av = 1; \
        stmt; \
        g_expect_av = 0; \
        (did_fault_var) = 0; \
    } else { \
        (did_fault_var) = 1; \
    } \
} while (0)

static void setup_pages(void)
{
    g_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_ro) {
        memset(g_ro, 0, 4096);
        DWORD old = 0;
        VirtualProtect(g_ro, 4096, PAGE_READONLY, &old);
    }
    CHECK(g_na && g_ro, "VirtualAlloc probe pages");
}

/* ---- 1. H62-LIM-01: >100-level window hierarchy feedback & gesture config ---- */
typedef struct {
    DWORD dwID;
    DWORD dwWant;
    DWORD dwBlock;
} TEST_GESTURECONFIG;

static void test_lim01_window_depth(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *set_fb_t)(HWND, UINT, DWORD, UINT, const void *);
    typedef BOOL (WINAPI *get_fb_t)(HWND, UINT, DWORD, UINT *, void *);
    typedef BOOL (WINAPI *set_gc_t)(HWND, DWORD, UINT, const TEST_GESTURECONFIG *, UINT);
    typedef BOOL (WINAPI *get_gc_t)(HWND, DWORD, DWORD, UINT *, TEST_GESTURECONFIG *, UINT);
    set_fb_t pSetFb = (set_fb_t)(void *)GetProcAddress(u32, "SetWindowFeedbackSetting");
    get_fb_t pGetFb = (get_fb_t)(void *)GetProcAddress(u32, "GetWindowFeedbackSetting");
    set_gc_t pSetGc = (set_gc_t)(void *)GetProcAddress(u32, "SetGestureConfig");
    get_gc_t pGetGc = (get_gc_t)(void *)GetProcAddress(u32, "GetGestureConfig");
    CHECK(pSetFb && pGetFb && pSetGc && pGetGc, "user32 feedback/gesture exports");
    if (!pSetFb || !pGetFb || !pSetGc || !pGetGc) return;

    enum { DEPTH = 120 };
    HWND hwnds[DEPTH];
    memset(hwnds, 0, sizeof(hwnds));
    hwnds[0] = CreateWindowExA(0, "STATIC", "h62_root", WS_OVERLAPPEDWINDOW,
                               0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(hwnds[0] != NULL, "create root hwnd");
    if (!hwnds[0]) return;

    int built = 1;
    for (int i = 1; i < DEPTH; i++) {
        hwnds[i] = CreateWindowExA(0, "STATIC", "h62_child", WS_CHILD,
                                   0, 0, 50, 50, hwnds[i - 1], NULL, NULL, NULL);
        if (!hwnds[i]) break;
        built++;
    }
    CHECK(built == DEPTH, "built %d/%d nested windows", built, DEPTH);

    if (built == DEPTH) {
        BOOL fb_on = TRUE;
        CHECK(pSetFb(hwnds[0], 1 /* FEEDBACK_TOUCH_CONTACTVISUALIZATION */, 0, sizeof(BOOL), &fb_on),
              "SetWindowFeedbackSetting on root");

        UINT sz = sizeof(BOOL);
        BOOL got = FALSE;
        BOOL ok = pGetFb(hwnds[DEPTH - 1], 1, 1 /* GWFS_INCLUDE_ANCESTORS */, &sz, &got);
        CHECK(ok && got == TRUE, "GetWindowFeedbackSetting at depth %d ok=%d got=%d", DEPTH - 1, (int)ok, (int)got);

        TEST_GESTURECONFIG set_cfg = { 3 /* GID_ZOOM */, 1u, 0u };
        CHECK(pSetGc(hwnds[0], 0, 1, &set_cfg, sizeof(set_cfg)), "SetGestureConfig on root");

        TEST_GESTURECONFIG get_cfg = { 3 /* GID_ZOOM */, 0u, 0u };
        UINT cnt = 1;
        BOOL gok = pGetGc(hwnds[DEPTH - 1], 0, 1 /* GCF_INCLUDE_ANCESTORS */, &cnt, &get_cfg, sizeof(get_cfg));
        CHECK(gok && get_cfg.dwWant == 1u && get_cfg.dwBlock == 0u,
              "GetGestureConfig at depth %d ok=%d want=%lu block=%lu",
              DEPTH - 1, (int)gok, (unsigned long)get_cfg.dwWant, (unsigned long)get_cfg.dwBlock);
    }

    DestroyWindow(hwnds[0]);
}

/* ---- 2. H62-LIM-01 + H62-AV-03: RegenerateUserEnvironment >256Ki WCHARs & bad ppEnv ---- */
static void test_lim01_large_env(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    typedef BOOL (WINAPI *regen_t)(void **, BOOL);
    regen_t pRegen = sh ? (regen_t)(void *)GetProcAddress(sh, "RegenerateUserEnvironment") : NULL;
    CHECK(pRegen != NULL, "shell32 RegenerateUserEnvironment");
    if (!pRegen) return;

    /* Bad/RO ppEnv must fail safely without crashing */
    CHECK(!pRegen((void **)g_ro, FALSE), "RegenerateUserEnvironment(RO) fails");
    CHECK(!pRegen((void **)g_na, FALSE), "RegenerateUserEnvironment(NOACCESS) fails");

    /* Populate > 262,144 WCHARs (~300,000 WCHARs) in process environment */
    enum { NVARS = 100, VAL_LEN = 3000 };
    WCHAR *val = (WCHAR *)malloc((VAL_LEN + 1) * sizeof(WCHAR));
    CHECK(val != NULL, "malloc env val");
    if (!val) return;
    for (int i = 0; i < VAL_LEN; i++) val[i] = L'X';
    val[VAL_LEN] = 0;

    WCHAR name[64];
    for (int i = 0; i < NVARS; i++) {
        swprintf(name, 64, L"TT_H62_BIGENV_%03d", i);
        CHECK(SetEnvironmentVariableW(name, val), "SetEnvironmentVariableW %d", i);
    }
    CHECK(SetEnvironmentVariableW(L"ZZZ_TT_H62_TAIL_SENTINEL", L"PAST_256K_OK"),
          "SetEnvironmentVariableW tail sentinel");

    void *env_blk = NULL;
    BOOL ok = pRegen(&env_blk, FALSE);
    CHECK(ok && env_blk != NULL, "RegenerateUserEnvironment large env ok=%d blk=%p", (int)ok, env_blk);
    if (ok && env_blk) {
        const WCHAR *p = (const WCHAR *)env_blk;
        size_t total_wchars = 0;
        int found_tail = 0;
        while (*p) {
            size_t len = wcslen(p);
            if (wcsncmp(p, L"ZZZ_TT_H62_TAIL_SENTINEL=PAST_256K_OK", 37) == 0)
                found_tail = 1;
            total_wchars += len + 1;
            p += len + 1;
        }
        CHECK(total_wchars > 262144u, "RegenerateUserEnvironment total_wchars=%lu > 262144",
              (unsigned long)total_wchars);
        CHECK(found_tail == 1, "RegenerateUserEnvironment preserved tail sentinel past 256Ki WCHARs");
        HeapFree(GetProcessHeap(), 0, env_blk);
    }

    /* Clean up env vars */
    for (int i = 0; i < NVARS; i++) {
        swprintf(name, 64, L"TT_H62_BIGENV_%03d", i);
        SetEnvironmentVariableW(name, NULL);
    }
    SetEnvironmentVariableW(L"ZZZ_TT_H62_TAIL_SENTINEL", NULL);
    free(val);
}

/* ---- 3. H62-AV-03: Subsystem output-poke & core post-probe TOCTOU checks ---- */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} TEST_LSA_US;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    TEST_LSA_US *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} TEST_LSA_OA;

typedef struct {
    WCHAR szGUID[59];
    WCHAR szDispName[128];
    WCHAR szLocale[10];
    WCHAR szStub[260 * 4];
    WCHAR szVersion[32];
    WCHAR szCompID[128];
    DWORD dwIsInstalled;
    BOOL bRollback;
} TEST_PERUSERSECTIONW;

typedef struct {
    char szGUID[59];
    char szDispName[128];
    char szLocale[10];
    char szStub[260 * 4];
    char szVersion[32];
    char szCompID[128];
    DWORD dwIsInstalled;
    BOOL bRollback;
} TEST_PERUSERSECTIONA;

typedef struct {
    ULONG NativeSystemPageSize;
    ULONG CpuFlags;
    USHORT NativeMachineType;
    USHORT EmulatedMachineType;
    ULONG_PTR Reserved[4];
} TEST_WOW64INFO;

static void test_av03_subsystems(void)
{
    /* advapi32: LsaQueryInformationPolicy + LsaGetUserName + AuditLookupCategoryNameA */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    if (adv) {
        typedef LONG (WINAPI *lsa_open_t)(TEST_LSA_US *, TEST_LSA_OA *, DWORD, HANDLE *);
        typedef LONG (WINAPI *lsa_query_t)(HANDLE, int, void **);
        typedef LONG (WINAPI *lsa_free_t)(void *);
        typedef LONG (WINAPI *lsa_close_t)(HANDLE);
        typedef LONG (WINAPI *lsa_user_t)(void **, void **);
        lsa_open_t pOpen = (lsa_open_t)(void *)GetProcAddress(adv, "LsaOpenPolicy");
        lsa_query_t pQuery = (lsa_query_t)(void *)GetProcAddress(adv, "LsaQueryInformationPolicy");
        lsa_free_t pFree = (lsa_free_t)(void *)GetProcAddress(adv, "LsaFreeMemory");
        lsa_close_t pClose = (lsa_close_t)(void *)GetProcAddress(adv, "LsaClose");
        lsa_user_t pUser = (lsa_user_t)(void *)GetProcAddress(adv, "LsaGetUserName");
        if (pOpen && pQuery && pFree && pClose) {
            TEST_LSA_OA oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            HANDLE pol = NULL;
            LONG st = pOpen(NULL, &oa, 0x00000003u /* VIEW_LOCAL_INFO | VIEW_AUDIT_INFO */, &pol);
            CHECK(st == 0 && pol != NULL, "LsaOpenPolicy st=0x%08lx", (unsigned long)st);
            if (st == 0 && pol) {
                void *buf = NULL;
                CHECK(pQuery(pol, 2 /* PolicyAuditEventsInformation */, &buf) == 0 && buf != NULL,
                      "LsaQueryInformationPolicy(2) valid");
                if (buf) pFree(buf);
                CHECK(pQuery(pol, 2, (void **)g_ro) != 0, "LsaQueryInformationPolicy(2, RO) fails");
                CHECK(pQuery(pol, 3, (void **)g_ro) != 0, "LsaQueryInformationPolicy(3, RO) fails");
                pClose(pol);
            }
        }
        if (pUser && pFree) {
            void *u = NULL, *d = NULL;
            CHECK(pUser(&u, &d) == 0 && u && d, "LsaGetUserName valid");
            if (u) pFree(u);
            if (d) pFree(d);
            CHECK(pUser((void **)g_ro, NULL) != 0, "LsaGetUserName(RO) fails");
        }

        typedef BOOLEAN (WINAPI *audit_cat_t)(const GUID *, char **);
        typedef void (WINAPI *audit_free_t)(void *);
        audit_cat_t pCatA = (audit_cat_t)(void *)GetProcAddress(adv, "AuditLookupCategoryNameA");
        audit_free_t pAFree = (audit_free_t)(void *)GetProcAddress(adv, "AuditFree");
        if (pCatA && pAFree) {
            /* Audit_System = {69979848-797A-11D9-BED3-505054503030} */
            GUID cat = { 0x69979848u, 0x797Au, 0x11D9u, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };
            char *nm = NULL;
            if (pCatA(&cat, &nm) && nm) pAFree(nm);
            CHECK(!pCatA(&cat, (char **)g_ro), "AuditLookupCategoryNameA(RO) fails");
        }
    }

    /* combase/ole32: CoQueryAuthenticationServices */
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (ole) {
        typedef HRESULT (WINAPI *cqas_t)(DWORD *, void **);
        cqas_t pCqas = (cqas_t)(void *)GetProcAddress(ole, "CoQueryAuthenticationServices");
        if (pCqas) {
            DWORD cnt = 0;
            void *arr = NULL;
            CHECK(SUCCEEDED(pCqas(&cnt, &arr)) && cnt >= 1 && arr != NULL, "CoQueryAuthenticationServices valid");
            if (arr) CoTaskMemFree(arr);
            CHECK(FAILED(pCqas((DWORD *)g_ro, &arr)), "CoQueryAuthenticationServices(RO cnt) fails");
            CHECK(FAILED(pCqas(&cnt, (void **)g_ro)), "CoQueryAuthenticationServices(RO arr) fails");
        }
    }

    /* mf.dll: MFCreateASFSplitter / Multiplexer / Indexer */
    HMODULE mf = LoadLibraryA("mf.dll");
    if (mf) {
        typedef HRESULT (WINAPI *mk_t)(IUnknown **);
        const char *fns[3] = { "MFCreateASFSplitter", "MFCreateASFMultiplexer", "MFCreateASFIndexer" };
        for (int i = 0; i < 3; i++) {
            mk_t fn = (mk_t)(void *)GetProcAddress(mf, fns[i]);
            if (fn) {
                IUnknown *unk = NULL;
                CHECK(SUCCEEDED(fn(&unk)) && unk != NULL, "%s valid", fns[i]);
                if (unk) unk->lpVtbl->Release(unk);
                CHECK(FAILED(fn((IUnknown **)g_ro)), "%s(RO) fails", fns[i]);
            }
        }
    }

    /* urlmon: GetMarkOfTheWeb */
    HMODULE um = LoadLibraryA("urlmon.dll");
    if (um) {
        typedef HRESULT (WINAPI *motw_t)(const char *, const char *, DWORD, char **);
        motw_t pMotw = (motw_t)(void *)GetProcAddress(um, "GetMarkOfTheWeb");
        if (pMotw) {
            char *mark = NULL;
            CHECK(SUCCEEDED(pMotw("https://example.com/", NULL, 0, &mark)) && mark != NULL,
                  "GetMarkOfTheWeb valid");
            if (mark) CoTaskMemFree(mark);
            CHECK(FAILED(pMotw("https://example.com/", NULL, 0, (char **)g_ro)),
                  "GetMarkOfTheWeb(RO) fails");
        }
    }

    /* wintrust: MsCatConstructHashTag */
    HMODULE wt = LoadLibraryA("wintrust.dll");
    if (wt) {
        typedef BOOL (WINAPI *mcat_t)(DWORD, BYTE *, WCHAR **);
        typedef void (WINAPI *mfree_t)(WCHAR *);
        mcat_t pCat = (mcat_t)(void *)GetProcAddress(wt, "MsCatConstructHashTag");
        mfree_t pFree = (mfree_t)(void *)GetProcAddress(wt, "MsCatFreeHashTag");
        if (pCat && pFree) {
            BYTE dig[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
            WCHAR *tag = NULL;
            CHECK(pCat(sizeof(dig), dig, &tag) && tag && wcscmp(tag, L"DEADBEEF") == 0,
                  "MsCatConstructHashTag valid");
            if (tag) pFree(tag);
            CHECK(!pCat(sizeof(dig), dig, (WCHAR **)g_ro), "MsCatConstructHashTag(RO out) fails");
            CHECK(!pCat(sizeof(dig), g_na, &tag), "MsCatConstructHashTag(NOACCESS in) fails");
        }
    }

    /* npptools: blob string & marshal & etype/sap */
    HMODULE npp = LoadLibraryA("npptools.dll");
    if (npp) {
        typedef DWORD (WINAPI *create_t)(void **);
        typedef DWORD (WINAPI *destroy_t)(void *);
        typedef DWORD (WINAPI *setstr_t)(void *, const char *, const char *, const char *, const char *);
        typedef DWORD (WINAPI *getstr_t)(void *, const char *, const char *, const char *, const char **);
        typedef DWORD (WINAPI *marshal_t)(void *, DWORD *, BYTE **);
        create_t pCreate = (create_t)(void *)GetProcAddress(npp, "CreateBlob");
        destroy_t pDestroy = (destroy_t)(void *)GetProcAddress(npp, "DestroyBlob");
        setstr_t pSet = (setstr_t)(void *)GetProcAddress(npp, "SetStringInBlob");
        getstr_t pGet = (getstr_t)(void *)GetProcAddress(npp, "GetStringFromBlob");
        marshal_t pMar = (marshal_t)(void *)GetProcAddress(npp, "MarshalBlob");
        if (pCreate && pDestroy && pSet && pGet && pMar) {
            void *blob = NULL;
            if (pCreate(&blob) == 0 && blob) {
                CHECK(pSet(blob, "own", "cat", "tag", "val") == 0, "SetStringInBlob");
                const char *s = NULL;
                CHECK(pGet(blob, "own", "cat", "tag", &s) == 0 && s && strcmp(s, "val") == 0,
                      "GetStringFromBlob valid");
                CHECK(pGet(blob, "own", "cat", "tag", (const char **)g_ro) != 0,
                      "GetStringFromBlob(RO) fails");
                DWORD sz = 0;
                BYTE *mb = NULL;
                CHECK(pMar(blob, &sz, &mb) == 0 && sz > 0 && mb != NULL, "MarshalBlob valid");
                if (mb) HeapFree(GetProcessHeap(), 0, mb);
                CHECK(pMar(blob, (DWORD *)g_ro, &mb) != 0, "MarshalBlob(RO sz) fails");
                CHECK(pMar(blob, &sz, (BYTE **)g_ro) != 0, "MarshalBlob(RO buf) fails");
                pDestroy(blob);
            }
        }
    }

    /* ntdll: RtlWow64GetSharedInfoProcess */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll) {
        typedef LONG (WINAPI *wow_t)(HANDLE, BOOLEAN *, TEST_WOW64INFO *);
        wow_t pWow = (wow_t)(void *)GetProcAddress(ntdll, "RtlWow64GetSharedInfoProcess");
        if (pWow) {
            BOOLEAN is_w = 0;
            TEST_WOW64INFO wi;
            memset(&wi, 0, sizeof(wi));
            CHECK(pWow(GetCurrentProcess(), &is_w, &wi) == 0, "RtlWow64GetSharedInfoProcess valid");
            CHECK(pWow(GetCurrentProcess(), (BOOLEAN *)g_ro, &wi) == (LONG)0xC0000005u,
                  "RtlWow64GetSharedInfoProcess(RO is_wow64) -> STATUS_ACCESS_VIOLATION");
            CHECK(pWow(GetCurrentProcess(), &is_w, (TEST_WOW64INFO *)g_ro) == (LONG)0xC0000005u,
                  "RtlWow64GetSharedInfoProcess(RO info) -> STATUS_ACCESS_VIOLATION");
        }
    }

    /* kernel32: GetProcessInformation(ProcessAppMemoryInfo) & GetExitCodeThread & pipe-dir GetFileInformationByHandle */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (k32) {
        typedef BOOL (WINAPI *gpi_t)(HANDLE, int, void *, DWORD);
        gpi_t pGpi = (gpi_t)(void *)GetProcAddress(k32, "GetProcessInformation");
        if (pGpi) {
            uint64_t ami[4] = {0, 0, 0, 0};
            CHECK(pGpi(GetCurrentProcess(), 2 /* ProcessAppMemoryInfo */, ami, sizeof(ami)),
                  "GetProcessInformation(ProcessAppMemoryInfo) valid");
            int faulted = 0;
            EXPECT_AV_OR_RUN(faulted, { pGpi(GetCurrentProcess(), 2, g_ro, sizeof(ami)); });
            CHECK(faulted == 1 && g_last_exc == EXCEPTION_ACCESS_VIOLATION,
                  "GetProcessInformation(RO) raises AV (faulted=%d exc=0x%08lx)", faulted, (unsigned long)g_last_exc);
        }

        int faulted = 0;
        EXPECT_AV_OR_RUN(faulted, { GetExitCodeThread(GetCurrentThread(), (DWORD *)g_ro); });
        CHECK(faulted == 1 && g_last_exc == EXCEPTION_ACCESS_VIOLATION,
              "GetExitCodeThread(RO) raises AV (faulted=%d exc=0x%08lx)", faulted, (unsigned long)g_last_exc);

        HANDLE hpipe = CreateFileA("\\\\.\\pipe\\", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, 0, NULL);
        if (hpipe != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION fi;
            memset(&fi, 0, sizeof(fi));
            CHECK(GetFileInformationByHandle(hpipe, &fi) && (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
                  "GetFileInformationByHandle(\\\\.\\pipe\\) valid");
            faulted = 0;
            EXPECT_AV_OR_RUN(faulted, { GetFileInformationByHandle(hpipe, (BY_HANDLE_FILE_INFORMATION *)g_ro); });
            CHECK(faulted == 1 && g_last_exc == EXCEPTION_ACCESS_VIOLATION,
                  "GetFileInformationByHandle(pipe-dir, RO) raises AV");
            CloseHandle(hpipe);
        }
    }

    /* advpack: SetPerUserSecValuesW / A */
    HMODULE ap = LoadLibraryA("advpack.dll");
    if (ap) {
        typedef LONG (WINAPI *spuw_t)(TEST_PERUSERSECTIONW *);
        typedef LONG (WINAPI *spua_t)(TEST_PERUSERSECTIONA *);
        spuw_t pW = (spuw_t)(void *)GetProcAddress(ap, "SetPerUserSecValuesW");
        spua_t pA = (spua_t)(void *)GetProcAddress(ap, "SetPerUserSecValuesA");
        if (pW) {
            TEST_PERUSERSECTIONW w;
            memset(&w, 0, sizeof(w));
            CHECK(pW(&w) == S_OK, "SetPerUserSecValuesW(empty GUID) S_OK");
            int faulted = 0;
            EXPECT_AV_OR_RUN(faulted, { pW((TEST_PERUSERSECTIONW *)g_na); });
            CHECK(faulted == 1 && g_last_exc == EXCEPTION_ACCESS_VIOLATION,
                  "SetPerUserSecValuesW(NOACCESS) raises AV");
        }
        if (pA) {
            TEST_PERUSERSECTIONA a;
            memset(&a, 0, sizeof(a));
            CHECK(pA(&a) == S_OK, "SetPerUserSecValuesA(empty GUID) S_OK");
            int faulted = 0;
            EXPECT_AV_OR_RUN(faulted, { pA((TEST_PERUSERSECTIONA *)g_na); });
            CHECK(faulted == 1 && g_last_exc == EXCEPTION_ACCESS_VIOLATION,
                  "SetPerUserSecValuesA(NOACCESS) raises AV");
        }
    }
}

/* ---- 4. Concurrent VirtualProtect(RO <-> RW) TOCTOU stress ---- */
typedef struct {
    void *page;
    volatile LONG stop;
} flip_ctx;

static DWORD WINAPI flip_thread(void *arg)
{
    flip_ctx *c = (flip_ctx *)arg;
    DWORD old = 0;
    int flip = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (flip & 1) ? PAGE_READONLY : PAGE_READWRITE, &old);
        flip++;
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_toctou_race(void)
{
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc race page");
    if (!page) return;

    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE wt = LoadLibraryA("wintrust.dll");
    HMODULE um = LoadLibraryA("urlmon.dll");
    typedef HRESULT (WINAPI *cqas_t)(DWORD *, void **);
    typedef BOOL (WINAPI *mcat_t)(DWORD, BYTE *, WCHAR **);
    typedef void (WINAPI *mfree_t)(WCHAR *);
    typedef HRESULT (WINAPI *motw_t)(const char *, const char *, DWORD, char **);
    cqas_t pCqas = ole ? (cqas_t)(void *)GetProcAddress(ole, "CoQueryAuthenticationServices") : NULL;
    mcat_t pCat = wt ? (mcat_t)(void *)GetProcAddress(wt, "MsCatConstructHashTag") : NULL;
    mfree_t pFree = wt ? (mfree_t)(void *)GetProcAddress(wt, "MsCatFreeHashTag") : NULL;
    motw_t pMotw = um ? (motw_t)(void *)GetProcAddress(um, "GetMarkOfTheWeb") : NULL;

    flip_ctx ctx = { page, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread flip_thread");
    if (th) {
        BYTE dig[4] = { 1, 2, 3, 4 };
        for (int i = 0; i < 400; i++) {
            DWORD *pcnt = (DWORD *)page;
            void **parr = (void **)((BYTE *)page + 64);
            if (pCqas) {
                HRESULT hr = pCqas(pcnt, parr);
                if (SUCCEEDED(hr)) {
                    DWORD old = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
                    void *a = *parr;
                    *parr = NULL;
                    if (a) CoTaskMemFree(a);
                }
            }
            if (pCat && pFree) {
                WCHAR **ptag = (WCHAR **)((BYTE *)page + 128);
                if (pCat(sizeof(dig), dig, ptag)) {
                    DWORD old = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
                    WCHAR *t = *ptag;
                    *ptag = NULL;
                    if (t) pFree(t);
                }
            }
            if (pMotw) {
                char **pm = (char **)((BYTE *)page + 192);
                if (SUCCEEDED(pMotw("https://example.com/", NULL, 0, pm))) {
                    DWORD old = 0;
                    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
                    char *m = *pm;
                    *pm = NULL;
                    if (m) CoTaskMemFree(m);
                }
            }
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    VirtualFree(page, 0, MEM_RELEASE);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, veh_catch);
    setup_pages();
    test_lim01_window_depth();
    test_lim01_large_env();
    test_av03_subsystems();
    test_toctou_race();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_na) VirtualFree(g_na, 0, MEM_RELEASE);
    if (g_ro) VirtualFree(g_ro, 0, MEM_RELEASE);
    if (g_fail) {
        fprintf(stderr, "TEST_H62_P1_AV3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H62_P1_AV3_1440 OK\n");
    return 0;
}
