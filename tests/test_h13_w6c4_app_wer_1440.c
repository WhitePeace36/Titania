/*
 * test_h13_w6c4_app_wer_1440.c — Regression test for Hunt-13 Wave 6C-4:
 *   - H13X-2  (P0): appmodel GetPackagesByPackageFamily short-subkey underflow,
 *                   family validation, delimiter check, and (c | 0x20) case-fold fix
 *   - H13X-10 (P1): power_events NoSuspend on lock in tt_power_new_id/wait_told/supply_wanted
 *   - H13X-12 (P1): kernelbase_state_ext WilFailureWatcherSubscribe code-ptr validation &
 *                   WilFailureNotifyWatchers tt::AppCall + re-probe
 *   - H13X-15 (P2): kernelbase_appmodel_ext PackagePublisherIdFromPublisher real hash,
 *                   VerifyPackageName(A) DOS/dot checks, off-lock AddPackageNameAliasesByPackageDependency
 *   - H13X-16 (P2): wer.cpp off-lock guest reads/writes in 7 Werp* APIs + atomic enum_idx
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define MS_PUBLISHER L"CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
#define REPO_KEY L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages"

/* ---- VEH helper for SEH-inside-callback & concurrent VirtualProtect AV catching ---- */
static jmp_buf g_jmp;
static volatile LONG g_jmp_armed;
static volatile DWORD g_jmp_tid;
static volatile DWORD g_jmp_code;
static volatile LONG g_av_caught;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != (DWORD)g_jmp_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == g_jmp_code && InterlockedCompareExchange(&g_jmp_armed, 0, 1) == 1) {
        if (code == STATUS_ACCESS_VIOLATION) InterlockedIncrement(&g_av_caught);
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- 1. H13X-2: appmodel.cpp ---- */
#pragma pack(push, 4)
typedef struct { USHORT Revision, Build, Minor, Major; } PKG_VERSION_T;
typedef struct {
    UINT32 reserved, processorArchitecture;
    PKG_VERSION_T version;
    WCHAR *name, *publisher, *resourceId, *publisherId;
} PKG_ID_T;
#pragma pack(pop)

typedef LONG (WINAPI *PackageIdFromFullName_t)(const WCHAR *, UINT32, UINT32 *, BYTE *);
typedef LONG (WINAPI *GetPackagesByPackageFamily_t)(const WCHAR *, UINT32 *, WCHAR **, UINT32 *, WCHAR *);

static void test_h13x2_appmodel(HMODULE kb)
{
    PackageIdFromFullName_t pIdFromFull = (PackageIdFromFullName_t)(void *)GetProcAddress(kb, "PackageIdFromFullName");
    GetPackagesByPackageFamily_t pByFamily = (GetPackagesByPackageFamily_t)(void *)GetProcAddress(kb, "GetPackagesByPackageFamily");
    CHECK(pIdFromFull != NULL, "missing PackageIdFromFullName");
    CHECK(pByFamily != NULL, "missing GetPackagesByPackageFamily");
    if (!pIdFromFull || !pByFamily) return;

    /* Control-char and non-ASCII arch strings must NOT match via (c | 0x20) */
    BYTE idbuf[512];
    UINT32 len = sizeof(idbuf);
    WCHAR ctrl_arch[] = L"TestPkg_1.0.0.0_x\x0016\x0014__8wekyb3d8bbwe";
    LONG rc = pIdFromFull(ctrl_arch, 0, &len, idbuf);
    CHECK(rc == ERROR_INVALID_PARAMETER, "ctrl arch expected ERROR_INVALID_PARAMETER, got %ld", rc);

    len = sizeof(idbuf);
    WCHAR nonascii_arch[] = L"TestPkg_1.0.0.0_\x0158" L"64__8wekyb3d8bbwe";
    rc = pIdFromFull(nonascii_arch, 0, &len, idbuf);
    CHECK(rc == ERROR_INVALID_PARAMETER, "non-ASCII arch expected ERROR_INVALID_PARAMETER, got %ld", rc);

    /* Valid uppercase ASCII arch still works */
    len = sizeof(idbuf);
    rc = pIdFromFull(L"TestPkg_1.0.0.0_X64__8wekyb3d8bbwe", 0, &len, idbuf);
    CHECK(rc == ERROR_SUCCESS && ((PKG_ID_T *)idbuf)->processorArchitecture == 9u,
          "uppercase X64 failed: rc=%ld arch=%u", rc, ((PKG_ID_T *)idbuf)->processorArchitecture);

    /* Invalid family names must be rejected with ERROR_INVALID_PARAMETER */
    UINT32 cnt = 0, chars = 0;
    CHECK(pByFamily(L"ab_8wekyb3d8bbwe", &cnt, NULL, &chars, NULL) == ERROR_INVALID_PARAMETER,
          "short family name accepted");
    CHECK(pByFamily(L".bad_8wekyb3d8bbwe", &cnt, NULL, &chars, NULL) == ERROR_INVALID_PARAMETER,
          "leading dot family name accepted");
    CHECK(pByFamily(L"GoodName_8wekyb3d8bbwi", &cnt, NULL, &chars, NULL) == ERROR_INVALID_PARAMETER,
          "non-Crockford 'i' publisherId accepted");
    CHECK(pByFamily(L"Good\x0001_8wekyb3d8bbwe", &cnt, NULL, &chars, NULL) == ERROR_INVALID_PARAMETER,
          "control char in family name accepted");

    /* Malformed short & undelimited subkeys under PackageRepository\Packages */
    static const WCHAR *const bad_keys[] = {
        L"T1440W6____",                    /* len=11 < 13: heap underflow before fix */
        L"T1440W6__1_2_X8wekyb3d8bbwe",    /* 4 underscores, k[n-14] == 'X' != '_' */
    };
    WCHAR kpath[512];
    for (int i = 0; i < 2; i++) {
        swprintf(kpath, 512, L"%ls\\%ls", REPO_KEY, bad_keys[i]);
        HKEY hk = NULL;
        LONG cr = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
        CHECK(cr == ERROR_SUCCESS, "RegCreateKeyExW(%d) failed: %ld", i, cr);
        if (hk) RegCloseKey(hk);
    }

    cnt = 0; chars = 0;
    rc = pByFamily(L"T1440W6_8wekyb3d8bbwe", &cnt, NULL, &chars, NULL);
    CHECK(rc == ERROR_SUCCESS && cnt == 0 && chars == 0,
          "malformed subkeys matched family: rc=%ld cnt=%u chars=%u", rc, cnt, chars);

    /* Also confirm a genuinely valid entry still matches case-insensitively */
    const WCHAR *good_key = L"T1440W6_1.0.0.0_x64__8wekyb3d8bbwe";
    swprintf(kpath, 512, L"%ls\\%ls", REPO_KEY, good_key);
    HKEY hk_good = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, kpath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk_good, NULL) == ERROR_SUCCESS,
          "create good pkg key");
    if (hk_good) RegCloseKey(hk_good);

    cnt = 0; chars = 0;
    rc = pByFamily(L"t1440w6_8WEKYB3D8BBWE", &cnt, NULL, &chars, NULL);
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER && cnt == 1 && chars == (UINT32)wcslen(good_key) + 1,
          "valid case-insensitive family query: rc=%ld cnt=%u chars=%u", rc, cnt, chars);
    WCHAR *names[4], nbuf[256];
    cnt = 4; chars = 256;
    rc = pByFamily(L"t1440w6_8WEKYB3D8BBWE", &cnt, names, &chars, nbuf);
    CHECK(rc == ERROR_SUCCESS && cnt == 1 && wcscmp(names[0], good_key) == 0,
          "valid case-insensitive family fetch: rc=%ld cnt=%u", rc, cnt);

    RegDeleteKeyW(HKEY_LOCAL_MACHINE, kpath);
    for (int i = 0; i < 2; i++) {
        swprintf(kpath, 512, L"%ls\\%ls", REPO_KEY, bad_keys[i]);
        RegDeleteKeyW(HKEY_LOCAL_MACHINE, kpath);
    }
}

/* ---- 2. H13X-15: kernelbase_appmodel_ext.cpp ---- */
typedef LONG (WINAPI *PackagePublisherIdFromPublisher_t)(const WCHAR *, UINT32 *, WCHAR *);
typedef LONG (WINAPI *VerifyPackageName_t)(const WCHAR *);
typedef LONG (WINAPI *VerifyPackageNameA_t)(const char *);
typedef HRESULT (WINAPI *TryCreatePackageDependency_t)(HANDLE, const WCHAR *, ULONG64, DWORD, DWORD, const WCHAR *, DWORD, WCHAR **);
typedef HRESULT (WINAPI *AddPackageNameAliasesByPackageDependency_t)(const WCHAR *, UINT32, const WCHAR *const *);
typedef HRESULT (WINAPI *DeletePackageDependency_t)(const WCHAR *);

static void test_h13x15_appmodel_ext(HMODULE kb)
{
    PackagePublisherIdFromPublisher_t pPubId = (PackagePublisherIdFromPublisher_t)(void *)GetProcAddress(kb, "PackagePublisherIdFromPublisher");
    VerifyPackageName_t pVerW = (VerifyPackageName_t)(void *)GetProcAddress(kb, "VerifyPackageName");
    VerifyPackageNameA_t pVerA = (VerifyPackageNameA_t)(void *)GetProcAddress(kb, "VerifyPackageNameA");
    TryCreatePackageDependency_t pTryCreate = (TryCreatePackageDependency_t)(void *)GetProcAddress(kb, "TryCreatePackageDependency");
    AddPackageNameAliasesByPackageDependency_t pAddAliases = (AddPackageNameAliasesByPackageDependency_t)(void *)GetProcAddress(kb, "AddPackageNameAliasesByPackageDependency");
    DeletePackageDependency_t pDelDep = (DeletePackageDependency_t)(void *)GetProcAddress(kb, "DeletePackageDependency");
    CHECK(pPubId && pVerW && pVerA && pTryCreate && pAddAliases && pDelDep, "missing appmodel_ext exports");
    if (!pPubId || !pVerW || !pVerA || !pTryCreate || !pAddAliases || !pDelDep) return;

    /* 2a. PackagePublisherIdFromPublisher computes real SHA-256 Crockford base32 ID */
    UINT32 len = 0;
    WCHAR pid[32] = {0};
    LONG rc = pPubId(MS_PUBLISHER, &len, NULL);
    CHECK(rc == ERROR_INSUFFICIENT_BUFFER && len == 14u, "pubid size query: rc=%ld len=%u", rc, len);
    len = 5;
    CHECK(pPubId(MS_PUBLISHER, &len, NULL) == ERROR_INVALID_PARAMETER, "pubid NULL buf with non-zero len");
    len = 32;
    rc = pPubId(MS_PUBLISHER, &len, pid);
    CHECK(rc == ERROR_SUCCESS && len == 14u && wcscmp(pid, L"8wekyb3d8bbwe") == 0,
          "pubid mismatch: rc=%ld len=%u pid=%ls", rc, len, pid);

    /* Distinct publisher yields distinct non-zero ID */
    WCHAR pid2[32] = {0};
    len = 32;
    rc = pPubId(L"CN=TitaniaTestPublisher", &len, pid2);
    CHECK(rc == ERROR_SUCCESS && len == 14u && wcscmp(pid2, L"0000000000000") != 0 && wcscmp(pid2, pid) != 0,
          "distinct pubid: rc=%ld pid2=%ls", rc, pid2);

    /* 2b. VerifyPackageName / VerifyPackageNameA reject DOS reserved names & leading/trailing dots;
     * Win11 26100 accepts consecutive internal dots ("a..b", verified via p8r2_win26100_{x64,x86}.tsv:4). */
    static const WCHAR *const bad_w[] = { L"CON", L"NUL", L"PRN", L"AUX", L"COM1", L"LPT9.ext", L".bad", L"bad.", L"ab" };
    static const char *const bad_a[] = { "CON", "NUL", "PRN", "AUX", "COM1", "LPT9.ext", ".bad", "bad.", "ab" };
    for (int i = 0; i < (int)(sizeof(bad_w) / sizeof(bad_w[0])); i++) {
        CHECK(pVerW(bad_w[i]) == ERROR_INVALID_PARAMETER, "VerifyPackageName(%ls) accepted", bad_w[i]);
        CHECK(pVerA(bad_a[i]) == ERROR_INVALID_PARAMETER, "VerifyPackageNameA(%s) accepted", bad_a[i]);
    }
    CHECK(pVerW(L"a..b") == ERROR_SUCCESS, "VerifyPackageName(a..b) rejected");
    CHECK(pVerA("a..b") == ERROR_SUCCESS, "VerifyPackageNameA(a..b) rejected");
    CHECK(pVerW(L"Microsoft.Windows-App1") == ERROR_SUCCESS, "VerifyPackageName valid rejected");
    CHECK(pVerA("Microsoft.Windows-App1") == ERROR_SUCCESS, "VerifyPackageNameA valid rejected");

    /* 2c. AddPackageNameAliasesByPackageDependency handles bad alias element safely off-lock */
    WCHAR *depId = NULL;
    HRESULT hr = pTryCreate(NULL, L"Titania.DepTest_8wekyb3d8bbwe", 0, 0, 0, NULL, 1 /* DoNotVerify */, &depId);
    CHECK(hr == S_OK && depId != NULL, "TryCreatePackageDependency failed: 0x%08lx", (unsigned long)hr);
    if (depId) {
        const WCHAR *arr[2] = { L"Alias.One", (const WCHAR *)(uintptr_t)0x1000 };
        hr = pAddAliases(depId, 2, arr);
        CHECK(hr == S_OK, "AddPackageNameAliasesByPackageDependency failed: 0x%08lx", (unsigned long)hr);
        CHECK(pDelDep(depId) == S_OK, "DeletePackageDependency failed");
        HeapFree(GetProcessHeap(), 0, depId);
    }
}

/* ---- 3. H13X-12: kernelbase_state_ext.cpp WIL Failure Watcher ---- */
typedef void (WINAPI *WilCb_t)(void *, const void *);
typedef HRESULT (WINAPI *WilSubscribe_t)(WilCb_t, void *, DWORD, void **);
typedef void (WINAPI *WilUnsubscribe_t)(void *);
typedef void (WINAPI *WilSuspend_t)(void *);
typedef void (WINAPI *WilResume_t)(void *);
typedef void (WINAPI *WilNotify_t)(UINT32, const void *, void *);

static volatile LONG g_wil_calls;
static volatile LONG g_wil_seh_ok;
static void *g_wil_seen_ctx;
static const void *g_wil_seen_info;

static void WINAPI wil_test_cb(void *ctx, const void *info)
{
    InterlockedIncrement(&g_wil_calls);
    g_wil_seen_ctx = ctx;
    g_wil_seen_info = info;
    /* Exercise Win32 syscall + guest SEH inside callback (verifies tt::AppCall) */
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) VirtualFree(p, 0, MEM_RELEASE);
    g_jmp_tid = GetCurrentThreadId();
    g_jmp_code = STATUS_ACCESS_VIOLATION;
    if (setjmp(g_jmp) == 0) {
        InterlockedExchange(&g_jmp_armed, 1);
        volatile int *bad = (volatile int *)(uintptr_t)0x10;
        *bad = 42;
        InterlockedExchange(&g_jmp_armed, 0);
    } else {
        InterlockedIncrement(&g_wil_seh_ok);
    }
}

static volatile LONG g_wil_unwind_calls;

static void WINAPI wil_unwind_cb(void *ctx, const void *info)
{
    (void)ctx; (void)info;
    InterlockedIncrement(&g_wil_unwind_calls);
    RaiseException(0xE0001440u, 0, 0, NULL);
}

static void test_h13x12_wil(HMODULE kb)
{
    WilSubscribe_t pSub = (WilSubscribe_t)(void *)GetProcAddress(kb, "WilFailureWatcherSubscribe");
    WilUnsubscribe_t pUnsub = (WilUnsubscribe_t)(void *)GetProcAddress(kb, "WilFailureWatcherUnsubscribe");
    WilSuspend_t pSusp = (WilSuspend_t)(void *)GetProcAddress(kb, "WilFailureWatcherSuspend");
    WilResume_t pRes = (WilResume_t)(void *)GetProcAddress(kb, "WilFailureWatcherResume");
    WilNotify_t pNotify = (WilNotify_t)(void *)GetProcAddress(kb, "WilFailureNotifyWatchers");
    CHECK(pSub && pUnsub && pSusp && pRes && pNotify, "missing WilFailureWatcher* exports");
    if (!pSub || !pUnsub || !pSusp || !pRes || !pNotify) return;

    /* Unmapped and non-executable callback addresses must be rejected */
    void *sub = NULL;
    HRESULT hr = pSub((WilCb_t)(uintptr_t)0x1000, NULL, 0, &sub);
    CHECK(hr == E_INVALIDARG, "unmapped cb expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
    char non_exec[16] = {0};
    hr = pSub((WilCb_t)(void *)non_exec, NULL, 0, &sub);
    CHECK(hr == E_INVALIDARG, "non-exec cb expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

    /* Valid callback with Win32 syscall + SEH */
    int tag_ctx = 123, tag_info = 456;
    hr = pSub(wil_test_cb, &tag_ctx, 0, &sub);
    CHECK(hr == S_OK && sub != NULL, "valid subscribe failed: 0x%08lx", (unsigned long)hr);
    if (hr == S_OK && sub) {
        pNotify(0, &tag_info, NULL);
        CHECK(g_wil_calls == 1 && g_wil_seh_ok == 1 && g_wil_seen_ctx == &tag_ctx && g_wil_seen_info == &tag_info,
              "notify mismatch: calls=%ld seh=%ld", g_wil_calls, g_wil_seh_ok);
        pSusp(sub);
        pNotify(0, &tag_info, NULL);
        CHECK(g_wil_calls == 1, "suspended watcher still fired");
        pRes(sub);
        pNotify(0, &tag_info, NULL);
        CHECK(g_wil_calls == 2 && g_wil_seh_ok == 2, "resumed watcher failed: calls=%ld seh=%ld", g_wil_calls, g_wil_seh_ok);
        pUnsub(sub);
    }

    /* Exception unwinding OUT of WilFailureNotifyWatchers (caught outside via VEH + longjmp) */
    void *sub_unwind = NULL;
    hr = pSub(wil_unwind_cb, NULL, 0, &sub_unwind);
    CHECK(hr == S_OK && sub_unwind != NULL, "unwind cb subscribe failed: 0x%08lx", (unsigned long)hr);
    if (hr == S_OK && sub_unwind) {
        int unwound = 0;
        for (int i = 0; i < 8; i++) {
            g_jmp_tid = GetCurrentThreadId();
            g_jmp_code = 0xE0001440u;
            if (setjmp(g_jmp) == 0) {
                InterlockedExchange(&g_jmp_armed, 1);
                pNotify(0, &tag_info, NULL);
                InterlockedExchange(&g_jmp_armed, 0);
            } else {
                unwound++;
            }
        }
        CHECK(unwound == 8 && g_wil_unwind_calls == 8,
              "outer SEH unwind out of WilFailureNotifyWatchers: unwound=%d calls=%ld",
              unwound, g_wil_unwind_calls);
        pUnsub(sub_unwind);
    }

    /* Subscribed executable stub that is later freed must be skipped safely on notify */
    BYTE *stub = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(stub != NULL, "VirtualAlloc RWX stub");
    if (stub) {
#ifdef _WIN64
        stub[0] = 0xC3; /* ret */
#else
        stub[0] = 0xC2; stub[1] = 0x08; stub[2] = 0x00; /* ret 8 */
#endif
        void *sub2 = NULL;
        hr = pSub((WilCb_t)(void *)stub, NULL, 0, &sub2);
        CHECK(hr == S_OK && sub2 != NULL, "stub subscribe failed: 0x%08lx", (unsigned long)hr);
        VirtualFree(stub, 0, MEM_RELEASE);
        pNotify(0, &tag_info, NULL); /* must skip freed stub without crashing */
        if (sub2) pUnsub(sub2);
    }
}

/* ---- 4. H13X-10: power_events.cpp SuspendThread stress ---- */
#ifndef DEVICE_NOTIFY_CALLBACK
#define DEVICE_NOTIFY_CALLBACK 2
#endif
typedef struct { ULONG (CALLBACK *Callback)(void *, ULONG, void *); void *Context; } PWR_SUB_T;
typedef DWORD (WINAPI *PowerRegSR_t)(DWORD, HANDLE, HANDLE *);
typedef DWORD (WINAPI *PowerUnregSR_t)(HANDLE);

DEFINE_GUID(g_test_acdc, 0x5d3e9a59, 0xe9d5, 0x4b00, 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48);

static ULONG CALLBACK dummy_pwr_cb(void *ctx, ULONG type, void *setting)
{
    (void)ctx; (void)type; (void)setting;
    return 0;
}

static volatile LONG g_pwr_stop;
static volatile LONG g_pwr_iters;
static PowerRegSR_t g_pRegSR;
static PowerUnregSR_t g_pUnregSR;

static DWORD WINAPI power_reg_worker(void *arg)
{
    (void)arg;
    PWR_SUB_T sub = { dummy_pwr_cb, NULL };
    while (!InterlockedCompareExchange(&g_pwr_stop, 0, 0)) {
        HANDLE h = NULL;
        if (g_pRegSR(DEVICE_NOTIFY_CALLBACK, &sub, &h) == ERROR_SUCCESS && h) {
            g_pUnregSR(h);
        }
        HPOWERNOTIFY hp = RegisterPowerSettingNotification(&sub, &g_test_acdc, DEVICE_NOTIFY_CALLBACK);
        if (hp) UnregisterPowerSettingNotification(hp);
        InterlockedIncrement(&g_pwr_iters);
    }
    return 0;
}

static void test_h13x10_power_events(void)
{
    HMODULE powr = LoadLibraryA("powrprof.dll");
    g_pRegSR = powr ? (PowerRegSR_t)(void *)GetProcAddress(powr, "PowerRegisterSuspendResumeNotification") : NULL;
    g_pUnregSR = powr ? (PowerUnregSR_t)(void *)GetProcAddress(powr, "PowerUnregisterSuspendResumeNotification") : NULL;
    CHECK(g_pRegSR && g_pUnregSR, "missing PowerRegister/UnregisterSuspendResumeNotification");
    if (!g_pRegSR || !g_pUnregSR) return;

    HANDLE t = CreateThread(NULL, 0, power_reg_worker, NULL, 0, NULL);
    CHECK(t != NULL, "CreateThread power_reg_worker");
    if (!t) return;

    for (int i = 0; i < 80; i++) {
        if (SuspendThread(t) != (DWORD)-1) {
            SwitchToThread();
            ResumeThread(t);
        }
        /* Concurrently exercise power registration on main thread while worker may be suspended */
        PWR_SUB_T sub = { dummy_pwr_cb, NULL };
        HANDLE h = NULL;
        if (g_pRegSR(DEVICE_NOTIFY_CALLBACK, &sub, &h) == ERROR_SUCCESS && h) g_pUnregSR(h);
    }
    InterlockedExchange(&g_pwr_stop, 1);
    DWORD wr = WaitForSingleObject(t, 3000);
    CHECK(wr == WAIT_OBJECT_0, "power_reg_worker deadlocked under SuspendThread: wr=%lu iters=%ld", wr, g_pwr_iters);
    CloseHandle(t);
}

/* ---- 5. H13X-16: wer.cpp off-lock guest reads/writes + atomic enum_idx ---- */
typedef struct {
    DWORD  dwSize;
    HANDLE hProcess;
    WCHAR  wzConsentKey[64];
    WCHAR  wzFriendlyEventName[128];
    WCHAR  wzApplicationName[128];
    WCHAR  wzApplicationPath[260];
    WCHAR  wzDescription[512];
    HWND   hwndParent;
} WER_INFO_T;

typedef HRESULT (WINAPI *WerReportCreate_t)(const WCHAR *, int, const void *, HANDLE *);
typedef HRESULT (WINAPI *WerReportCloseHandle_t)(HANDLE);
typedef HRESULT (WINAPI *WerReportAddFile_t)(HANDLE, const WCHAR *, int, DWORD);
typedef HRESULT (WINAPI *WerpAddSecondaryParameter_t)(HANDLE, const WCHAR *, const WCHAR *);
typedef HRESULT (WINAPI *WerpGetNumFiles_t)(HANDLE, DWORD *);
typedef HRESULT (WINAPI *WerpGetNumSecParams_t)(HANDLE, DWORD *);
typedef HRESULT (WINAPI *WerpGetReportFlags_t)(HANDLE, DWORD *);
typedef HRESULT (WINAPI *WerpSetReportFlags_t)(HANDLE, DWORD);
typedef HRESULT (WINAPI *WerpGetReportInformation_t)(HANDLE, WER_INFO_T *);
typedef HRESULT (WINAPI *WerpSetReportInformation_t)(HANDLE, WER_INFO_T *);
typedef HRESULT (WINAPI *WerpSetReportTime_t)(HANDLE, const uint64_t *);
typedef HRESULT (WINAPI *WerpGetReportTime_t)(HANDLE, uint64_t *);
typedef HRESULT (WINAPI *WerpGetReportType_t)(HANDLE, int *);
typedef HRESULT (WINAPI *WerStoreOpen_t)(DWORD, HANDLE *);
typedef HRESULT (WINAPI *WerStoreClose_t)(HANDLE);
typedef HRESULT (WINAPI *WerpEnumerateStoreStart_t)(HANDLE);

static volatile LONG g_wer_flip_stop;
static void *g_wer_flip_page;

static DWORD WINAPI wer_flip_worker(void *arg)
{
    (void)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&g_wer_flip_stop, 0, 0)) {
        VirtualProtect(g_wer_flip_page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(g_wer_flip_page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(g_wer_flip_page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h13x16_wer(void)
{
    HMODULE wer = LoadLibraryA("wer.dll");
    CHECK(wer != NULL, "LoadLibrary(wer.dll)");
    if (!wer) return;

    WerReportCreate_t pCreate = (WerReportCreate_t)(void *)GetProcAddress(wer, "WerReportCreate");
    WerReportCloseHandle_t pClose = (WerReportCloseHandle_t)(void *)GetProcAddress(wer, "WerReportCloseHandle");
    WerReportAddFile_t pAddFile = (WerReportAddFile_t)(void *)GetProcAddress(wer, "WerReportAddFile");
    WerpAddSecondaryParameter_t pAddSec = (WerpAddSecondaryParameter_t)(void *)GetProcAddress(wer, "WerpAddSecondaryParameter");
    WerpGetNumFiles_t pNumFiles = (WerpGetNumFiles_t)(void *)GetProcAddress(wer, "WerpGetNumFiles");
    WerpGetNumSecParams_t pNumSec = (WerpGetNumSecParams_t)(void *)GetProcAddress(wer, "WerpGetNumSecParams");
    WerpGetReportFlags_t pGetFlags = (WerpGetReportFlags_t)(void *)GetProcAddress(wer, "WerpGetReportFlags");
    WerpSetReportFlags_t pSetFlags = (WerpSetReportFlags_t)(void *)GetProcAddress(wer, "WerpSetReportFlags");
    WerpGetReportInformation_t pGetInfo = (WerpGetReportInformation_t)(void *)GetProcAddress(wer, "WerpGetReportInformation");
    WerpSetReportInformation_t pSetInfo = (WerpSetReportInformation_t)(void *)GetProcAddress(wer, "WerpSetReportInformation");
    WerpSetReportTime_t pSetTime = (WerpSetReportTime_t)(void *)GetProcAddress(wer, "WerpSetReportTime");
    WerpGetReportTime_t pGetTime = (WerpGetReportTime_t)(void *)GetProcAddress(wer, "WerpGetReportTime");
    WerpGetReportType_t pGetType = (WerpGetReportType_t)(void *)GetProcAddress(wer, "WerpGetReportType");
    WerStoreOpen_t pStoreOpen = (WerStoreOpen_t)(void *)GetProcAddress(wer, "WerStoreOpen");
    WerStoreClose_t pStoreClose = (WerStoreClose_t)(void *)GetProcAddress(wer, "WerStoreClose");
    WerpEnumerateStoreStart_t pEnumStart = (WerpEnumerateStoreStart_t)(void *)GetProcAddress(wer, "WerpEnumerateStoreStart");
    CHECK(pCreate && pClose && pAddFile && pAddSec && pNumFiles && pNumSec &&
          pGetFlags && pSetFlags && pGetInfo && pSetInfo && pSetTime && pGetTime &&
          pGetType && pStoreOpen && pStoreClose && pEnumStart, "missing wer exports");
    if (!pCreate || !pClose || !pAddFile || !pAddSec || !pNumFiles || !pNumSec ||
        !pGetFlags || !pSetFlags || !pGetInfo || !pSetInfo || !pSetTime || !pGetTime ||
        !pGetType || !pStoreOpen || !pStoreClose || !pEnumStart) return;

    HANDLE hRep = NULL;
    CHECK(pCreate(L"TitaniaH13W6C4", 2 /* WerReportApplicationCrash */, NULL, &hRep) == S_OK && hRep,
          "WerReportCreate failed");
    if (!hRep) return;

    CHECK(pAddFile(hRep, L"C:\\temp\\a.log", 2, 0) == S_OK, "WerReportAddFile");
    CHECK(pAddSec(hRep, L"k1", L"v1") == S_OK, "WerpAddSecondaryParameter");
    CHECK(pSetFlags(hRep, 0x1234u) == S_OK, "WerpSetReportFlags");

    DWORD nfiles = 0, nsec = 0, flags = 0;
    int rtype = -1;
    CHECK(pNumFiles(hRep, &nfiles) == S_OK && nfiles == 1, "WerpGetNumFiles: %lu", nfiles);
    CHECK(pNumSec(hRep, &nsec) == S_OK && nsec == 1, "WerpGetNumSecParams: %lu", nsec);
    CHECK(pGetFlags(hRep, &flags) == S_OK && flags == 0x1234u, "WerpGetReportFlags: 0x%lx", flags);
    CHECK(pGetType(hRep, &rtype) == S_OK && rtype == 2, "WerpGetReportType: %d", rtype);

    uint64_t t_in = 0x01DB123456789ABCULL, t_out = 0;
    CHECK(pSetTime(hRep, &t_in) == S_OK, "WerpSetReportTime");
    CHECK(pGetTime(hRep, &t_out) == S_OK && t_out == t_in, "WerpGetReportTime");

    WER_INFO_T info_in = {0}, info_out = {0};
    info_in.dwSize = sizeof(info_in);
    wcscpy(info_in.wzApplicationName, L"TitaniaApp");
    wcscpy(info_in.wzDescription, L"H13X-16 test");
    CHECK(pSetInfo(hRep, &info_in) == S_OK, "WerpSetReportInformation");
    CHECK(pGetInfo(hRep, &info_out) == S_OK && wcscmp(info_out.wzApplicationName, L"TitaniaApp") == 0 &&
          wcscmp(info_out.wzDescription, L"H13X-16 test") == 0, "WerpGetReportInformation roundtrip");

    /* Concurrent VirtualProtect race: any fault must happen OFF rep->lock (catchable via VEH, never fatal) */
    g_wer_flip_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_wer_flip_page != NULL, "VirtualAlloc wer flip page");
    if (g_wer_flip_page) {
        g_wer_flip_stop = 0;
        HANDLE tf = CreateThread(NULL, 0, wer_flip_worker, NULL, 0, NULL);
        CHECK(tf != NULL, "CreateThread wer_flip_worker");
        if (tf) {
            WER_INFO_T *rp = (WER_INFO_T *)g_wer_flip_page;
            g_jmp_tid = GetCurrentThreadId();
            g_jmp_code = STATUS_ACCESS_VIOLATION;
            for (int i = 0; i < 400; i++) {
                if (setjmp(g_jmp) == 0) {
                    InterlockedExchange(&g_jmp_armed, 1);
                    if (i & 1) pGetInfo(hRep, rp);
                    else pSetInfo(hRep, rp);
                    InterlockedExchange(&g_jmp_armed, 0);
                }
            }
            InterlockedExchange(&g_wer_flip_stop, 1);
            WaitForSingleObject(tf, 2000);
            CloseHandle(tf);
        }
        VirtualFree(g_wer_flip_page, 0, MEM_RELEASE);
    }

    /* Verify rep->lock is still healthy after race */
    flags = 0;
    CHECK(pGetFlags(hRep, &flags) == S_OK && flags == 0x1234u, "rep->lock corrupted after race");
    CHECK(pClose(hRep) == S_OK, "WerReportCloseHandle");

    /* WerpEnumerateStoreStart */
    HANDLE hStore = NULL;
    if (pStoreOpen(0, &hStore) == S_OK && hStore) {
        CHECK(pEnumStart(hStore) == S_OK, "WerpEnumerateStoreStart");
        pStoreClose(hStore);
    }
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, test_veh);
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "LoadLibrary(kernelbase.dll)");
    if (kb) {
        test_h13x2_appmodel(kb);
        test_h13x15_appmodel_ext(kb);
        test_h13x12_wil(kb);
    }
    test_h13x10_power_events();
    test_h13x16_wer();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_W6C4_APP_WER_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W6C4_APP_WER_1440 OK\n");
    return 0;
}
