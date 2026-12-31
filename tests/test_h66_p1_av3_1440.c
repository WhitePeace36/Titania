/*
 * Focused dual-arch regression tests for Hunt 66 P1/AV3 & LIM-01 fixes:
 *   1. kernel32_ext.cpp:
 *      - SetThreadPreferredUILanguages2: UI_SNAP_MAX=4096 cap removed, concurrent
 *        fault rollback on *snap (no leak, thread UI language restored).
 *      - K32GetModuleBaseNameW/A: bad buf probe/poke (ERROR_NOACCESS), dynamic
 *        growth past 256 WCHARs, concurrent fault safety.
 *      - CreateEnvironmentBlock: bad env probe/poke + concurrent fault rollback.
 *      - DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName &
 *        GetAppContainerFolderPath: >256 WCHAR SID accepted, poke + CoTaskMemFree rollback.
 *   2. spawn.cpp:
 *      - SetInformationJobObject: single tt_peek_copy snapshot across classes 2/4/6/7/9/15
 *        (bad info + concurrent VirtualProtect race).
 *   3. user32_dwm_band_ext.cpp:
 *      - CreateWindowInBand: >4096 WCHAR window name & >512 WCHAR class name accepted
 *        (no artificial ERROR_NOACCESS), bad pointers still ERROR_NOACCESS.
 *   4. ws2_32_dns.cpp:
 *      - gethostbyname, WSAAsyncGetHostByName, GetAddrInfoExW, GetAddrInfoExA:
 *        >1024 / >4096 char strings do not fail with artificial WSAEFAULT; bad ptrs do.
 *   5. p4_tail_w4.cpp (wminet_utils BlessIWbemServices), fwpuclnt.cpp (wfpdiagW),
 *      hnetcfg.cpp (INetFwRule::put_Interfaces SAFEARRAY walk).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

typedef struct {
    void *page;
    DWORD prot;
    volatile LONG stop;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        VirtualProtect(fa->page, 4096, fa->prot, &oldp);
        VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ---- 1a. SetThreadPreferredUILanguages2 ---- */
static void test_ui_langs2(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef BOOL (WINAPI *set2_t)(DWORD, const WCHAR *, ULONG *, void **);
    typedef void (WINAPI *rest_t)(void *);
    typedef BOOL (WINAPI *get_t)(DWORD, ULONG *, WCHAR *, ULONG *);
    set2_t pSet2 = kb ? (set2_t)GetProcAddress(kb, "SetThreadPreferredUILanguages2") : NULL;
    rest_t pRest = kb ? (rest_t)GetProcAddress(kb, "RestoreThreadPreferredUILanguages") : NULL;
    get_t  pGet  = (get_t)GetProcAddress(k32, "GetThreadPreferredUILanguages");
    CHECK(pSet2 && pRest && pGet, "SetThreadPreferredUILanguages2 exports present");
    if (!pSet2 || !pRest || !pGet) return;

    /* Establish baseline language en-US */
    ULONG num = 0;
    CHECK(pSet2(MUI_LANGUAGE_NAME, L"en-US\0", &num, NULL), "baseline en-US");

    /* Bad snap pointers must fail and preserve en-US */
    SetLastError(0);
    CHECK(!pSet2(MUI_LANGUAGE_NAME, L"fr-FR\0", &num, (void **)g_ro_page), "SetThreadPreferredUILanguages2 RO snap");
    CHECK(!pSet2(MUI_LANGUAGE_NAME, L"fr-FR\0", &num, (void **)g_na_page), "SetThreadPreferredUILanguages2 NA snap");

    WCHAR cur[64]; ULONG cur_sz = 64; ULONG cur_n = 0;
    CHECK(pGet(MUI_LANGUAGE_NAME, &cur_n, cur, &cur_sz) && cur_n == 1 && wcscmp(cur, L"en-US") == 0,
          "thread UI lang unchanged after bad snap (got %ls)", cur);

    /* Create >4096 live snapshots (old UI_SNAP_MAX = 4096 cap removed) */
    enum { N_SNAPS = 4120 };
    void **snaps = (void **)calloc(N_SNAPS, sizeof(void *));
    CHECK(snaps != NULL, "calloc snaps");
    if (snaps) {
        int created = 0;
        for (int i = 0; i < N_SNAPS; i++) {
            const WCHAR *lang = (i & 1) ? L"en-US\0" : L"de-DE\0";
            if (!pSet2(MUI_LANGUAGE_NAME, lang, &num, &snaps[i]) || !snaps[i]) {
                CHECK(0, "SetThreadPreferredUILanguages2 failed at %d (err=%lu)", i, GetLastError());
                break;
            }
            created++;
        }
        CHECK(created == N_SNAPS, "created %d / %d snapshots (>4096)", created, N_SNAPS);
        for (int i = created - 1; i >= 0; i--) pRest(snaps[i]);
        free(snaps);

        cur_sz = 64; cur_n = 0; cur[0] = 0;
        CHECK(pGet(MUI_LANGUAGE_NAME, &cur_n, cur, &cur_sz) && wcscmp(cur, L"en-US") == 0,
              "restored to en-US after %d snaps (got %ls)", created, cur);
    }

    /* Concurrent VirtualProtect race on *snap: verify rollback restores en-US on fault */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "alloc race_page ui_langs2");
    if (race_page) {
        FlipArg fa = { race_page, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 400; i++) {
            SetLastError(0);
            BOOL ok = pSet2(MUI_LANGUAGE_NAME, L"ja-JP\0", &num, (void **)race_page);
            if (ok) {
                void *snap_val = *(void *volatile *)race_page;
                if (snap_val) pRest(snap_val);
            } else {
                cur_sz = 64; cur_n = 0; cur[0] = 0;
                CHECK(pGet(MUI_LANGUAGE_NAME, &cur_n, cur, &cur_sz) && wcscmp(cur, L"en-US") == 0,
                      "SetThreadPreferredUILanguages2 rollback on fault left %ls", cur);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }
    pSet2(MUI_LANGUAGE_NAME, NULL, &num, NULL);
}

/* ---- 1b. K32GetModuleBaseNameW / A ---- */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} TT_USTR;

static void test_k32_mod_base_name(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef DWORD (WINAPI *base_w_t)(HANDLE, HMODULE, WCHAR *, DWORD);
    typedef DWORD (WINAPI *base_a_t)(HANDLE, HMODULE, char *, DWORD);
    base_w_t pW = (base_w_t)GetProcAddress(k32, "K32GetModuleBaseNameW");
    base_a_t pA = (base_a_t)GetProcAddress(k32, "K32GetModuleBaseNameA");
    CHECK(pW && pA, "K32GetModuleBaseNameW/A present");
    if (!pW || !pA) return;

    HANDLE self = GetCurrentProcess();
    SetLastError(0);
    CHECK(pW(self, NULL, (WCHAR *)g_ro_page, 64) == 0 && GetLastError() == ERROR_NOACCESS,
          "K32GetModuleBaseNameW RO buf (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(pW(self, NULL, (WCHAR *)g_na_page, 64) == 0 && GetLastError() == ERROR_NOACCESS,
          "K32GetModuleBaseNameW NA buf (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(pA(self, NULL, (char *)g_ro_page, 64) == 0 && GetLastError() == ERROR_NOACCESS,
          "K32GetModuleBaseNameA RO buf (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(pA(self, NULL, (char *)g_na_page, 64) == 0 && GetLastError() == ERROR_NOACCESS,
          "K32GetModuleBaseNameA NA buf (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(pW(self, NULL, NULL, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "K32GetModuleBaseNameW NULL buf");
    SetLastError(0);
    CHECK(pA(self, NULL, NULL, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "K32GetModuleBaseNameA NULL buf");

    WCHAR wb[260]; char ab[260];
    DWORD wn = pW(self, NULL, wb, 260);
    DWORD an = pA(self, NULL, ab, 260);
    CHECK(wn > 0 && an == wn, "K32GetModuleBaseNameW/A normal len (wn=%lu an=%lu)", wn, an);

    /* Dynamically grow past old WCHAR w[256] cap in K32GetModuleBaseNameA */
    uint8_t *peb = NULL;
#if defined(_WIN64)
    __asm__("mov %%gs:0x60, %0" : "=r"(peb));
    uint8_t *ldr = *(uint8_t **)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x10);
    uint8_t *entry = (uint8_t *)head->Flink;
    void *dll_base = *(void **)(entry + 0x30);
    TT_USTR *base_name_us = (TT_USTR *)(entry + 0x58);
#else
    __asm__("mov %%fs:0x30, %0" : "=r"(peb));
    uint8_t *ldr = *(uint8_t **)(peb + 0x0C);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x0C);
    uint8_t *entry = (uint8_t *)head->Flink;
    void *dll_base = *(void **)(entry + 0x18);
    TT_USTR *base_name_us = (TT_USTR *)(entry + 0x2C);
#endif
    CHECK(dll_base == (void *)GetModuleHandleW(NULL), "PEB main LDR entry matches GetModuleHandleW(NULL)");
    if (dll_base == (void *)GetModuleHandleW(NULL)) {
        WCHAR long_name[340];
        for (int i = 0; i < 320; i++) long_name[i] = (WCHAR)(L'a' + (i % 26));
        long_name[320] = L'.'; long_name[321] = L'e'; long_name[322] = L'x'; long_name[323] = L'e'; long_name[324] = 0;
        TT_USTR saved = *base_name_us;
        base_name_us->Length = 324 * sizeof(WCHAR);
        base_name_us->MaximumLength = 325 * sizeof(WCHAR);
        base_name_us->Buffer = long_name;

        WCHAR out_w[400]; char out_a[400];
        DWORD lwn = pW(self, NULL, out_w, 400);
        DWORD lan = pA(self, NULL, out_a, 400);
        *base_name_us = saved;

        CHECK(lwn == 324, "K32GetModuleBaseNameW >256 chars (got %lu)", lwn);
        CHECK(lan == 324 && strcmp(out_a + 320, ".exe") == 0,
              "K32GetModuleBaseNameA dynamic grow >256 chars (got %lu, tail=%s)", lan, lan >= 324 ? out_a + 320 : "short");
    }

    /* Concurrent VirtualProtect race on buf */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_page) {
        FlipArg fa = { race_page, PAGE_NOACCESS, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 400; i++) {
            pW(self, NULL, (WCHAR *)race_page, 260);
            pA(self, NULL, (char *)race_page, 260);
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }
}

/* ---- 1c/1d. CreateEnvironmentBlock, GetAppContainerFolderPath, DeriveRestrictedAppContainerSid ---- */
static void test_userenv(void)
{
    HMODULE ue = LoadLibraryA("userenv.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ue && adv && ole, "load userenv/advapi32/ole32");
    if (!ue || !adv || !ole) return;

    typedef BOOL (WINAPI *ceb_t)(void **, HANDLE, BOOL);
    typedef BOOL (WINAPI *deb_t)(void *);
    typedef LONG (WINAPI *gacfp_t)(const WCHAR *, WCHAR **);
    typedef LONG (WINAPI *dracs_t)(void *, const WCHAR *, void **);
    typedef LONG (WINAPI *dacs_t)(const WCHAR *, void **);
    typedef void *(WINAPI *fsid_t)(void *);
    typedef void (WINAPI *ctmf_t)(void *);

    ceb_t pCeb = (ceb_t)GetProcAddress(ue, "CreateEnvironmentBlock");
    deb_t pDeb = (deb_t)GetProcAddress(ue, "DestroyEnvironmentBlock");
    gacfp_t pFolder = (gacfp_t)GetProcAddress(ue, "GetAppContainerFolderPath");
    dracs_t pDeriveRest = (dracs_t)GetProcAddress(ue, "DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName");
    dacs_t pDerive = (dacs_t)GetProcAddress(ue, "DeriveAppContainerSidFromAppContainerName");
    fsid_t pFreeSid = (fsid_t)GetProcAddress(adv, "FreeSid");
    ctmf_t pCoTaskMemFree = (ctmf_t)GetProcAddress(ole, "CoTaskMemFree");

    CHECK(pCeb && pDeb && pFolder && pDeriveRest && pDerive && pFreeSid && pCoTaskMemFree,
          "userenv exports present");
    if (!pCeb || !pDeb || !pFolder || !pDeriveRest || !pDerive || !pFreeSid || !pCoTaskMemFree) return;

    /* CreateEnvironmentBlock bad ptrs + normal + concurrent fault */
    CHECK(!pCeb(NULL, NULL, FALSE), "CreateEnvironmentBlock NULL");
    CHECK(!pCeb((void **)g_ro_page, NULL, FALSE), "CreateEnvironmentBlock RO");
    CHECK(!pCeb((void **)g_na_page, NULL, FALSE), "CreateEnvironmentBlock NA");
    void *env = NULL;
    CHECK(pCeb(&env, NULL, FALSE) && env != NULL, "CreateEnvironmentBlock valid");
    if (env) pDeb(env);

    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_page) {
        FlipArg fa = { race_page, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 200; i++) {
            if (pCeb((void **)race_page, NULL, FALSE)) {
                void *got = *(void *volatile *)race_page;
                if (got) pDeb(got);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    /* GetAppContainerFolderPath: bad ptrs + >256 WCHAR SID + concurrent fault */
    CHECK(pFolder(L"S-1-15-2-1", (WCHAR **)g_ro_page) == (LONG)0x80070057u, "GetAppContainerFolderPath RO out");
    CHECK(pFolder(L"S-1-15-2-1", (WCHAR **)g_na_page) == (LONG)0x80070057u, "GetAppContainerFolderPath NA out");
    WCHAR *path = NULL;
    CHECK(pFolder((const WCHAR *)g_na_page, &path) == (LONG)0x80070057u, "GetAppContainerFolderPath NA sid");
    CHECK(pFolder(L"", &path) == (LONG)0x80070057u, "GetAppContainerFolderPath empty sid");

    WCHAR long_sid[340];
    memcpy(long_sid, L"S-1-15-2-", 9 * sizeof(WCHAR));
    for (int i = 9; i < 330; i++) long_sid[i] = L'1';
    long_sid[330] = 0;
    CHECK(pFolder(long_sid, &path) == 0 && path != NULL, "GetAppContainerFolderPath >256 WCHAR sid");
    if (path) {
        size_t plen = wcslen(path);
        CHECK(plen > 330 && wcsstr(path, long_sid) != NULL, "GetAppContainerFolderPath contains full 330-char sid");
        pCoTaskMemFree(path);
    }

    race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_page) {
        FlipArg fa = { race_page, PAGE_READONLY, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 200; i++) {
            if (pFolder(long_sid, (WCHAR **)race_page) == 0) {
                WCHAR *got = *(WCHAR *volatile *)race_page;
                if (got) pCoTaskMemFree(got);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    /* DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName */
    void *base_sid = NULL, *rest_sid = NULL;
    CHECK(pDerive(L"TestContainer", &base_sid) == 0 && base_sid != NULL, "DeriveAppContainerSid base");
    if (base_sid) {
        CHECK(pDeriveRest(base_sid, L"sub", (void **)g_ro_page) == (LONG)0x80070057u, "DeriveRestricted RO out");
        CHECK(pDeriveRest(base_sid, (const WCHAR *)g_na_page, &rest_sid) == (LONG)0x80070057u, "DeriveRestricted NA name");
        CHECK(pDeriveRest(base_sid, long_sid, &rest_sid) == (LONG)0x80070057u, "DeriveRestricted >256 WCHAR name cleanly rejected");
        CHECK(pDeriveRest(base_sid, L"RestrictedSub", &rest_sid) == 0 && rest_sid != NULL, "DeriveRestricted valid");
        if (rest_sid) pFreeSid(rest_sid);
        pFreeSid(base_sid);
    }
}

/* ---- 2. SetInformationJobObject ---- */
static void test_job_set_info(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL, "CreateJobObjectW");
    if (!job) return;

    /* Bad info pointers for classes 2, 4, 6, 7, 9, 15 */
    CHECK(!SetInformationJobObject(job, JobObjectBasicLimitInformation, g_na_page, sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION)),
          "SetInfoJob cls 2 NA");
    CHECK(!SetInformationJobObject(job, JobObjectBasicUIRestrictions, g_na_page, sizeof(JOBOBJECT_BASIC_UI_RESTRICTIONS)),
          "SetInfoJob cls 4 NA");
    CHECK(!SetInformationJobObject(job, JobObjectEndOfJobTimeInformation, g_na_page, sizeof(JOBOBJECT_END_OF_JOB_TIME_INFORMATION)),
          "SetInfoJob cls 6 NA");
    CHECK(!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, g_na_page, sizeof(JOBOBJECT_ASSOCIATE_COMPLETION_PORT)),
          "SetInfoJob cls 7 NA");
    CHECK(!SetInformationJobObject(job, JobObjectExtendedLimitInformation, g_na_page, sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)),
          "SetInfoJob cls 9 NA");
    CHECK(!SetInformationJobObject(job, JobObjectCpuRateControlInformation, g_na_page, sizeof(JOBOBJECT_CPU_RATE_CONTROL_INFORMATION)),
          "SetInfoJob cls 15 NA");

    /* Valid calls across classes 2, 4, 6, 7, 9, 15 */
    JOBOBJECT_BASIC_LIMIT_INFORMATION bl = {0};
    bl.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    bl.ActiveProcessLimit = 16;
    CHECK(SetInformationJobObject(job, JobObjectBasicLimitInformation, &bl, sizeof(bl)), "SetInfoJob cls 2 valid");

    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {0};
    ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES;
    CHECK(SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui)), "SetInfoJob cls 4 valid");

    JOBOBJECT_END_OF_JOB_TIME_INFORMATION eoj = {0};
    eoj.EndOfJobTimeAction = JOB_OBJECT_POST_AT_END_OF_JOB;
    CHECK(SetInformationJobObject(job, JobObjectEndOfJobTimeInformation, &eoj, sizeof(eoj)), "SetInfoJob cls 6 valid");

    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp = {0};
    CHECK(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof(acp)), "SetInfoJob cls 7 valid");

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION el = {0};
    el.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    CHECK(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &el, sizeof(el)), "SetInfoJob cls 9 valid");

    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu = {0};
    cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE;
    cpu.CpuRate = 5000;
    CHECK(SetInformationJobObject(job, JobObjectCpuRateControlInformation, &cpu, sizeof(cpu)), "SetInfoJob cls 15 valid");

    /* Concurrent VirtualProtect race across classes 2/4/6/7/9/15 */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_page) {
        memcpy(race_page, &el, sizeof(el));
        FlipArg fa = { race_page, PAGE_NOACCESS, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 200; i++) {
            SetInformationJobObject(job, JobObjectBasicLimitInformation, race_page, sizeof(bl));
            SetInformationJobObject(job, JobObjectBasicUIRestrictions, race_page, sizeof(ui));
            SetInformationJobObject(job, JobObjectEndOfJobTimeInformation, race_page, sizeof(eoj));
            SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, race_page, sizeof(acp));
            SetInformationJobObject(job, JobObjectExtendedLimitInformation, race_page, sizeof(el));
            SetInformationJobObject(job, JobObjectCpuRateControlInformation, race_page, sizeof(cpu));
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    CloseHandle(job);
}

/* ---- 3. CreateWindowInBand long strings ---- */
static void test_create_window_in_band(void)
{
    HMODULE u32 = LoadLibraryA("user32.dll");
    typedef HWND (WINAPI *cwib_t)(DWORD, const WCHAR *, const WCHAR *, DWORD,
                                  int, int, int, int, HWND, HMENU, HINSTANCE, void *, DWORD);
    typedef BOOL (WINAPI *dw_t)(HWND);
    cwib_t pCwib = (cwib_t)GetProcAddress(u32, "CreateWindowInBand");
    dw_t pDestroy = (dw_t)GetProcAddress(u32, "DestroyWindow");
    CHECK(pCwib && pDestroy, "CreateWindowInBand present");
    if (!pCwib || !pDestroy) return;

    /* Bad pointers still ERROR_NOACCESS */
    SetLastError(0);
    CHECK(pCwib(0, (const WCHAR *)g_na_page, L"x", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL, 1) == NULL &&
          GetLastError() == ERROR_NOACCESS, "CreateWindowInBand NA class (err=%lu)", GetLastError());
    SetLastError(0);
    CHECK(pCwib(0, L"STATIC", (const WCHAR *)g_na_page, WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL, 1) == NULL &&
          GetLastError() == ERROR_NOACCESS, "CreateWindowInBand NA title (err=%lu)", GetLastError());

    /* >4096 WCHAR window title succeeds (old 4096 cap removed) */
    WCHAR *long_title = (WCHAR *)malloc(5200 * sizeof(WCHAR));
    WCHAR *long_cls   = (WCHAR *)malloc(700 * sizeof(WCHAR));
    CHECK(long_title && long_cls, "alloc long window strings");
    if (long_title && long_cls) {
        for (int i = 0; i < 5000; i++) long_title[i] = L'T';
        long_title[5000] = 0;
        for (int i = 0; i < 650; i++) long_cls[i] = L'C';
        long_cls[650] = 0;

        SetLastError(0);
        HWND hw = pCwib(0, L"STATIC", long_title, WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL, 1);
        CHECK(hw != NULL, "CreateWindowInBand 5000-WCHAR title succeeded (err=%lu)", GetLastError());
        if (hw) pDestroy(hw);

        /* >512 WCHAR unregistered class name fails with ERROR_CANNOT_FIND_WND_CLASS, NOT ERROR_NOACCESS */
        SetLastError(0);
        HWND hw2 = pCwib(0, long_cls, L"x", WS_OVERLAPPED, 0, 0, 10, 10, NULL, NULL, NULL, NULL, 1);
        CHECK(hw2 == NULL && GetLastError() != ERROR_NOACCESS,
              "CreateWindowInBand 650-WCHAR class not rejected as ERROR_NOACCESS (err=%lu)", GetLastError());
    }
    free(long_title);
    free(long_cls);
}

/* ---- 4. ws2_32_dns long strings ---- */
static void test_ws2_dns(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "load ws2_32.dll");
    if (!ws) return;

    typedef int (WINAPI *wsa_start_t)(WORD, void *);
    typedef int (WINAPI *wsa_clean_t)(void);
    typedef int (WINAPI *wsa_gle_t)(void);
    typedef void *(WINAPI *ghbn_t)(const char *);
    typedef HANDLE (WINAPI *aghbn_t)(HWND, UINT, const char *, char *, int);
    typedef int (WINAPI *acancel_t)(HANDLE);
    typedef int (WINAPI *gaiew_t)(const WCHAR *, const WCHAR *, DWORD, void *, const void *, void **, void *, void *, void *, HANDLE *);
    typedef int (WINAPI *gaiea_t)(const char *, const char *, DWORD, void *, const void *, void **, void *, void *, void *, HANDLE *);
    typedef void (WINAPI *faiew_t)(void *);

    wsa_start_t pStart = (wsa_start_t)GetProcAddress(ws, "WSAStartup");
    wsa_clean_t pClean = (wsa_clean_t)GetProcAddress(ws, "WSACleanup");
    wsa_gle_t   pGle   = (wsa_gle_t)GetProcAddress(ws, "WSAGetLastError");
    ghbn_t      pGhbn  = (ghbn_t)GetProcAddress(ws, "gethostbyname");
    aghbn_t     pAghbn = (aghbn_t)GetProcAddress(ws, "WSAAsyncGetHostByName");
    acancel_t   pAcanc = (acancel_t)GetProcAddress(ws, "WSACancelAsyncRequest");
    gaiew_t     pGaiW  = (gaiew_t)GetProcAddress(ws, "GetAddrInfoExW");
    gaiea_t     pGaiA  = (gaiea_t)GetProcAddress(ws, "GetAddrInfoExA");
    faiew_t     pFaiW  = (faiew_t)GetProcAddress(ws, "FreeAddrInfoExW");
    CHECK(pStart && pClean && pGle && pGhbn && pAghbn && pAcanc && pGaiW && pGaiA && pFaiW, "ws2_32 exports");
    if (!pStart || !pClean || !pGle || !pGhbn || !pAghbn || !pAcanc || !pGaiW || !pGaiA || !pFaiW) return;

    char wsadata[512];
    CHECK(pStart(0x0202, wsadata) == 0, "WSAStartup");

    enum { WSAEFAULT_ = 10014 };
    /* Bad pointers -> WSAEFAULT */
    CHECK(pGhbn((const char *)g_na_page) == NULL && pGle() == WSAEFAULT_, "gethostbyname NA");
    char hbuf[1024];
    CHECK(pAghbn(NULL, WM_USER, (const char *)g_na_page, hbuf, sizeof(hbuf)) == NULL && pGle() == WSAEFAULT_,
          "WSAAsyncGetHostByName NA");
    void *res = NULL;
    CHECK(pGaiW((const WCHAR *)g_na_page, NULL, 0, NULL, NULL, &res, NULL, NULL, NULL, NULL) == WSAEFAULT_,
          "GetAddrInfoExW NA name");
    CHECK(pGaiA((const char *)g_na_page, NULL, 0, NULL, NULL, &res, NULL, NULL, NULL, NULL) == WSAEFAULT_,
          "GetAddrInfoExA NA name");

    /* Valid >1024 / >4096 char hostnames must NOT return WSAEFAULT */
    char *long_a = (char *)malloc(5200);
    WCHAR *long_w = (WCHAR *)malloc(5200 * sizeof(WCHAR));
    CHECK(long_a && long_w, "alloc long dns strings");
    if (long_a && long_w) {
        for (int i = 0; i < 5000; i++) {
            char c = (i % 50 == 49) ? '.' : 'a';
            long_a[i] = c;
            long_w[i] = (WCHAR)c;
        }
        memcpy(long_a + 5000, ".invalid", 9);
        const WCHAR suf[] = L".invalid";
        memcpy(long_w + 5000, suf, sizeof(suf));

        /* gethostbyname >1024 chars */
        CHECK(pGhbn(long_a) == NULL && pGle() != WSAEFAULT_,
              "gethostbyname >1024 chars not WSAEFAULT (err=%d)", pGle());

        /* WSAAsyncGetHostByName >1024 chars */
        HANDLE ah = pAghbn(NULL, WM_USER, long_a, hbuf, sizeof(hbuf));
        CHECK(ah != NULL || pGle() != WSAEFAULT_,
              "WSAAsyncGetHostByName >1024 chars not WSAEFAULT (err=%d)", pGle());
        if (ah) pAcanc(ah);

        /* GetAddrInfoExW >4096 WCHARs */
        int rw = pGaiW(long_w, NULL, 0, NULL, NULL, &res, NULL, NULL, NULL, NULL);
        CHECK(rw != 0 && rw != WSAEFAULT_, "GetAddrInfoExW >4096 WCHAR name not WSAEFAULT (rc=%d)", rw);
        int rws = pGaiW(L"127.0.0.1", long_w, 0, NULL, NULL, &res, NULL, NULL, NULL, NULL);
        CHECK(rws != 0 && rws != WSAEFAULT_, "GetAddrInfoExW >4096 WCHAR service not WSAEFAULT (rc=%d)", rws);

        /* GetAddrInfoExA >4096 chars */
        int ra = pGaiA(long_a, NULL, 0, NULL, NULL, &res, NULL, NULL, NULL, NULL);
        CHECK(ra != 0 && ra != WSAEFAULT_, "GetAddrInfoExA >4096 char name not WSAEFAULT (rc=%d)", ra);
        int ras = pGaiA("127.0.0.1", long_a, 0, NULL, NULL, &res, NULL, NULL, NULL, NULL);
        CHECK(ras != 0 && ras != WSAEFAULT_, "GetAddrInfoExA >4096 char service not WSAEFAULT (rc=%d)", ras);

        /* Normal loopback still resolves */
        res = NULL;
        CHECK(pGaiW(L"127.0.0.1", L"80", 0, NULL, NULL, &res, NULL, NULL, NULL, NULL) == 0 && res != NULL,
              "GetAddrInfoExW 127.0.0.1 ok");
        if (res) { pFaiW(res); res = NULL; }
        CHECK(pGaiA("127.0.0.1", "80", 0, NULL, NULL, &res, NULL, NULL, NULL, NULL) == 0 && res != NULL,
              "GetAddrInfoExA 127.0.0.1 ok");
        if (res) { pFaiW(res); res = NULL; }
    }
    free(long_a);
    free(long_w);
    pClean();
}

/* ---- 5a. wminet_utils BlessIWbemServices ---- */
typedef struct DummyUnk {
    const void *lpVtbl;
} DummyUnk;
static HRESULT WINAPI dummy_qi(void *t, REFIID r, void **p) { (void)t; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_addref(void *t) { (void)t; return 2; }
static ULONG WINAPI dummy_release(void *t) { (void)t; return 1; }
static const void *const g_dummy_vtbl[3] = { (const void *)dummy_qi, (const void *)dummy_addref, (const void *)dummy_release };

static void test_wminet_bless(void)
{
    HMODULE wm = LoadLibraryA("wminet_utils.dll");
    CHECK(wm != NULL, "load wminet_utils.dll");
    if (!wm) return;
    typedef HRESULT (WINAPI *bless_t)(void *, BSTR, BSTR, BSTR, DWORD, DWORD);
    bless_t pBless = (bless_t)GetProcAddress(wm, "BlessIWbemServices");
    CHECK(pBless != NULL, "BlessIWbemServices present");
    if (!pBless) return;

    DummyUnk unk = { g_dummy_vtbl };
    CHECK(pBless(&unk, (BSTR)g_na_page, NULL, NULL, 3, 2) == E_INVALIDARG, "BlessIWbemServices NA strUser");

    WCHAR *long_s = (WCHAR *)malloc(5000 * sizeof(WCHAR));
    if (long_s) {
        for (int i = 0; i < 4500; i++) long_s[i] = L'u';
        long_s[4500] = 0;
        CHECK(pBless(&unk, (BSTR)long_s, (BSTR)long_s, (BSTR)long_s, 3, 2) == S_OK,
              "BlessIWbemServices >4096 WCHAR strings accepted");
        free(long_s);
    }
}

/* ---- 5b. fwpuclnt wfpdiagW ---- */
static void test_wfpdiag(void)
{
    HMODULE fwp = LoadLibraryA("fwpuclnt.dll");
    CHECK(fwp != NULL, "load fwpuclnt.dll");
    if (!fwp) return;
    typedef DWORD (WINAPI *diag_t)(int, WCHAR **);
    diag_t pDiag = (diag_t)GetProcAddress(fwp, "wfpdiagW");
    CHECK(pDiag != NULL, "wfpdiagW present");
    if (!pDiag) return;

    CHECK(pDiag(-1, NULL) == ERROR_INVALID_PARAMETER, "wfpdiagW argc=-1");
    CHECK(pDiag(1, (WCHAR **)g_na_page) == ERROR_INVALID_PARAMETER, "wfpdiagW NA argv");
    WCHAR *bad_arr[1] = { (WCHAR *)g_na_page };
    CHECK(pDiag(1, bad_arr) == ERROR_INVALID_PARAMETER, "wfpdiagW NA argv[0]");

    /* argc > 64 and >512 WCHAR arg string */
    enum { N_ARGS = 80 };
    WCHAR *long_arg = (WCHAR *)malloc(1200 * sizeof(WCHAR));
    WCHAR *args[N_ARGS];
    if (long_arg) {
        for (int i = 0; i < 1000; i++) long_arg[i] = L'x';
        long_arg[1000] = 0;
        for (int i = 0; i < N_ARGS; i++) args[i] = (i == 0) ? long_arg : (WCHAR *)L"arg";
        CHECK(pDiag(N_ARGS, args) == 0, "wfpdiagW argc=80 & 1000-WCHAR arg accepted");
        free(long_arg);
    }

    /* Concurrent VirtualProtect race on argv */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_page) {
        WCHAR **rargs = (WCHAR **)race_page;
        for (int i = 0; i < 8; i++) rargs[i] = (WCHAR *)L"ok";
        FlipArg fa = { race_page, PAGE_NOACCESS, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 200; i++) pDiag(8, rargs);
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }
}

/* ---- 5c. hnetcfg INetFwRule::put_Interfaces SAFEARRAY walk ---- */
static void test_hnetcfg_safearray(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE oa  = LoadLibraryA("oleaut32.dll");
    if (!ole || !oa) return;

    typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
    typedef void    (WINAPI *couninit_t)(void);
    typedef HRESULT (WINAPI *cocreate_t)(REFCLSID, IUnknown *, DWORD, REFIID, void **);
    typedef SAFEARRAY *(WINAPI *sacv_t)(VARTYPE, LONG, ULONG);
    typedef HRESULT (WINAPI *saad_t)(SAFEARRAY *, void **);
    typedef HRESULT (WINAPI *saud_t)(SAFEARRAY *);
    typedef HRESULT (WINAPI *sad_t)(SAFEARRAY *);
    typedef BSTR    (WINAPI *sas_t)(const OLECHAR *);
    typedef void    (WINAPI *vinit_t)(VARIANT *);
    typedef HRESULT (WINAPI *vclr_t)(VARIANT *);

    coinit_t   pInit   = (coinit_t)GetProcAddress(ole, "CoInitializeEx");
    couninit_t pUninit = (couninit_t)GetProcAddress(ole, "CoUninitialize");
    cocreate_t pCreate = (cocreate_t)GetProcAddress(ole, "CoCreateInstance");
    sacv_t     pSaVec  = (sacv_t)GetProcAddress(oa, "SafeArrayCreateVector");
    saad_t     pSaAcc  = (saad_t)GetProcAddress(oa, "SafeArrayAccessData");
    saud_t     pSaUn   = (saud_t)GetProcAddress(oa, "SafeArrayUnaccessData");
    sad_t      pSaDes  = (sad_t)GetProcAddress(oa, "SafeArrayDestroy");
    sas_t      pSysStr = (sas_t)GetProcAddress(oa, "SysAllocString");
    vinit_t    pVInit  = (vinit_t)GetProcAddress(oa, "VariantInit");
    vclr_t     pVClr   = (vclr_t)GetProcAddress(oa, "VariantClear");
    CHECK(pInit && pUninit && pCreate && pSaVec && pSaAcc && pSaUn && pSaDes && pSysStr && pVInit && pVClr,
          "ole32/oleaut32 exports present");
    if (!pInit || !pUninit || !pCreate || !pSaVec || !pSaAcc || !pSaUn || !pSaDes || !pSysStr || !pVInit || !pVClr) return;

    pInit(NULL, COINIT_APARTMENTTHREADED);

    static const GUID kClsidNetFwRule = { 0x2c5bc43e, 0x3369, 0x4c33, { 0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4 } };
    IDispatch *disp = NULL;
    HRESULT hr = pCreate(&kClsidNetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "CoCreateInstance(CLSID_NetFwRule) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && disp) {
        /* Valid SAFEARRAY of VT_VARIANT containing VT_BSTRs */
        SAFEARRAY *sa = pSaVec(VT_VARIANT, 0, 3);
        CHECK(sa != NULL, "SafeArrayCreateVector(VT_VARIANT, 3)");
        if (sa) {
            VARIANT *elems = NULL;
            if (SUCCEEDED(pSaAcc(sa, (void **)&elems))) {
                for (int i = 0; i < 3; i++) {
                    pVInit(&elems[i]);
                    elems[i].vt = VT_BSTR;
                    elems[i].bstrVal = pSysStr(i == 0 ? L"Ethernet" : i == 1 ? L"Wi-Fi" : L"Loopback");
                }
                pSaUn(sa);
            }
            VARIANT arg;
            pVInit(&arg);
            arg.vt = VT_ARRAY | VT_VARIANT;
            arg.parray = sa;
            DISPID put_id = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &arg, &put_id, 1, 1 };
            hr = IDispatch_Invoke(disp, 12 /* put_Interfaces */, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
            CHECK(SUCCEEDED(hr), "INetFwRule::put_Interfaces valid VT_VARIANT array hr=0x%08lx", (unsigned long)hr);
            pVClr(&arg);
        }

        /* Non-plain element (VT_UNKNOWN inside VT_VARIANT array) must be rejected with E_INVALIDARG */
        SAFEARRAY *bad_sa = pSaVec(VT_VARIANT, 0, 1);
        if (bad_sa) {
            VARIANT *elems = NULL;
            if (SUCCEEDED(pSaAcc(bad_sa, (void **)&elems))) {
                pVInit(&elems[0]);
                elems[0].vt = VT_UNKNOWN;
                elems[0].punkVal = NULL;
                pSaUn(bad_sa);
            }
            VARIANT arg;
            pVInit(&arg);
            arg.vt = VT_ARRAY | VT_VARIANT;
            arg.parray = bad_sa;
            DISPID put_id = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &arg, &put_id, 1, 1 };
            hr = IDispatch_Invoke(disp, 12, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
            CHECK(hr == E_INVALIDARG, "INetFwRule::put_Interfaces non-plain element E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);
            pVClr(&arg);
        }
        IDispatch_Release(disp);
    }
    pUninit();
}

int main(void)
{
    init_bad_pages();
    test_ui_langs2();
    test_k32_mod_base_name();
    test_userenv();
    test_job_set_info();
    test_create_window_in_band();
    test_ws2_dns();
    test_wminet_bless();
    test_wfpdiag();
    test_hnetcfg_safearray();

    if (g_fails) {
        fprintf(stderr, "TEST_H66_P1_AV3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H66_P1_AV3_1440 OK\n");
    return 0;
}
