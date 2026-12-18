/*
 * sweep97_oracle.c - Wave #19 Sweep Pack 97:
 *                    P1/P2 Un-stubbed Exports & Anti-Cheat Audits 1-3 Oracle (5 x 200 = 1,000 steps)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s97_setup_shell       (200 steps): setupapi.dll (MemoryInitialize/MyMalloc/MyRealloc/MyFree,
 *                                   InstallStop/InstallStopEx, SetupInstallLogCreate/CloseEventGroup,
 *                                   pSetupCreate/CloseTextLogSectionA/W, Pnp*, pSetupDoLastKnownGoodBackup,
 *                                   pSetupUninstallCatalog, pSetupIsLocalSystem/TrustedInstaller) +
 *                                   shell32.dll (PrintersGetCommand_RunDLL/A/W invalid-arg only,
 *                                   SHELL32_IconCache*, StampIconForFile, GetDPIAdjustedLogicalSize,
 *                                   VerifySaferTrust, SHIsVirtualDevice, SHUpdateRecycleBinIcon,
 *                                   ShowHideIconOnlyOnDesktop).
 *   2. fuzz.s97_ole_comctl_dwm    (200 steps): ole32.dll (ReadStorageProperties/WriteStorageProperties,
 *                                   CleanROTForApartment, CoHandlePriorityEventsFromMessagePump,
 *                                   CheckInitDde, CLIPFORMAT_UserSize/HGLOBAL_UserSize round-trips) +
 *                                   comctl32.dll (#383 DoReaderMode non-blocking invalid-arg only,
 *                                   #389 SHGetProcessDword) + dwmapi.dll (#136/#137 SecurityDescriptor,
 *                                   #112 GraphicsStreamTransformHint, #114 QueryThumbnailType,
 *                                   #118/#119/#120 Assessment*) + ntdll.dll (ApiSetQueryApiSetPresenceEx).
 *   3. fuzz.s97_netapi_cm_twin    (200 steps): netapi32.dll (I_NetDatabaseRedo, I_NetDfs*, I_NetLogon*,
 *                                   I_NetServer*, NetRpl*, RxNetAccessDel, RxNetUserPasswordSet — local/
 *                                   invalid args only, zero remote SMB/NetBIOS timeouts) + coremessaging.dll
 *                                   (CoreUICall* CDECL, CoreUIConfigureUserIntegration,
 *                                   CoreUIInitializeTestService, CoreUIRouteToTestRegistrar,
 *                                   SvchostPushServiceGlobals) + twinapi.appcore.dll
 *                                   (ValidateSystemShutdown EWX_* masks, Bi*, Psm*).
 *   4. fuzz.s97_bt_cryptui_newdev (200 steps): bluetoothapis.dll (find handle lifecycle/mismatch,
 *                                   BluetoothEnableDiscovery/IncomingConnections, BluetoothGetServicePnpInstance,
 *                                   SDP BluetoothFind+ServiceEx, BthpInnerRecord/BthpNextRecord,
 *                                   BthpRegisterForAuthentication, ShouldForceAuthentication, Bthp*) +
 *                                   cryptui.dll (CryptUIFreeViewSignaturesPagesA/W, CryptUIStartCertMgr
 *                                   invalid-arg + CBT-guarded, WizardFree(NULL)) + newdev.dll
 *                                   (DeviceInternetSettingUiW invalid-arg + CBT-guarded,
 *                                   pDiDeviceInstallActionW/NotificationW) + sfc.dll
 *                                   (SfcGetNextProtectedFile, SfpVerifyFile).
 *   5. fuzz.s97_ac_sec_net_vm     (200 steps): Anti-Cheat Audits 1-3: NtQuerySystemInformation(88),
 *                                   RtlUnicodeStringToAnsiString(MaxLen=0), QueryWorkingSetEx +
 *                                   NtQueryVirtualMemory(1,4), CheckTokenMembership(+Ex) restricted SIDs,
 *                                   GetExtendedUdpTable(AF_INET6, UDP_TABLE_BASIC/OWNER_PID),
 *                                   DnsValidateName_W IDN, GetSystemFirmwareTable('RSMB', 0) header,
 *                                   BCrypt AEAD chained AAD (GCM/CCM) + PAD_PSS salt + DuplicateKey,
 *                                   WinVerifyTrust WTD_CHOICE_CERT, AcquireCredentialsHandleW SCH_CREDENTIALS v5,
 *                                   ControlServiceExW / SCM error codes.
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress).
 * Compiles cleanly with MSVC (/O2 /std:c11) and MinGW-w64 (x64 & x86, -O2 -Wall -Wextra -Werror).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winsvc.h>
#include <ole2.h>
#include <objidl.h>
#include <rpcndr.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <bcrypt.h>
#include <sspi.h>
#include <schannel.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#if defined(_MSC_VER) && defined(_M_IX86)
/* Keep frame pointers on x86 so any undocumented stdcall delta cannot corrupt caller ESP on return. */
#pragma optimize("y", off)
#endif

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    size_t i;
    for (i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

static int step_catch(DWORD c)
{
    if (c == EXCEPTION_STACK_OVERFLOW || c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP || c == EXCEPTION_GUARD_PAGE)
        return 0;
    if ((c & 0xE0000000u) == 0xC0000000u) return 1; /* NTSTATUS errors */
    if ((c & 0xF0000000u) == 0x80000000u) return 1; /* HRESULT / DATATYPE_MISALIGNMENT */
    if (c >= 1u && c <= 0xFFFFu) return 1;          /* Win32 / RPC_S_* / RPC_X_* via RpcRaiseException */
    return 0;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#define GUARD_TRY __try { for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {}
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#define GUARD_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int gonce_ = 1; gonce_; gonce_ = 0) {
#define GUARD_END } g_step_armed = 0; }
#endif

#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define LOAD_ORD(mod, ord, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), MAKEINTRESOURCEA(ord)) : NULL; \
                                    if (!fp_ && (mod)) fp_ = GetProcAddress((mod), #fn); \
                                    memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))

/* ---- Shared globals & anti-UI CBT guard ---- */
static WCHAR g_tmp[MAX_PATH];
static void *g_noaccess;
static void *g_ro_page;
static HMODULE g_user32;
static ATOM (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static HICON (WINAPI *p_LoadIconW)(HINSTANCE, LPCWSTR);
static BOOL (WINAPI *p_DestroyIcon)(HICON);
static UINT (WINAPI *p_RegisterClipboardFormatA)(LPCSTR);
static HHOOK (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);

static HHOOK g_cbt_hook;
static volatile LONG g_cbt_blocked;

static LRESULT CALLBACK sw97_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) {
        InterlockedIncrement(&g_cbt_blocked);
        return 1;
    }
    return p_CallNextHookEx ? p_CallNextHookEx(g_cbt_hook, code, wp, lp) : 0;
}

static void cbt_arm(void)
{
    g_cbt_blocked = 0;
    if (!g_cbt_hook && p_SetWindowsHookExW)
        g_cbt_hook = p_SetWindowsHookExW(WH_CBT, sw97_cbt_block, NULL, GetCurrentThreadId());
}

static void cbt_disarm(void)
{
    if (g_cbt_hook && p_UnhookWindowsHookEx) {
        p_UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
    }
}

static LRESULT CALLBACK hidden_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return p_DefWindowProcW ? p_DefWindowProcW(h, m, wp, lp) : 0;
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    DWORD oldp = 0;
    if (!n || n >= MAX_PATH - 48) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_ro_page) {
        memset(g_ro_page, 0xAA, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }

    g_user32 = LoadLibraryA("user32.dll");
    LOAD(g_user32, RegisterClassExW);
    LOAD(g_user32, UnregisterClassW);
    LOAD(g_user32, CreateWindowExW);
    LOAD(g_user32, DestroyWindow);
    LOAD(g_user32, DefWindowProcW);
    LOAD(g_user32, LoadIconW);
    LOAD(g_user32, DestroyIcon);
    LOAD(g_user32, RegisterClipboardFormatA);
    LOAD(g_user32, SetWindowsHookExW);
    LOAD(g_user32, UnhookWindowsHookEx);
    LOAD(g_user32, CallNextHookEx);
}

static void common_cleanup(void)
{
    cbt_disarm();
    if (g_ro_page) { VirtualFree(g_ro_page, 0, MEM_RELEASE); g_ro_page = NULL; }
    if (g_noaccess) { VirtualFree(g_noaccess, 0, MEM_RELEASE); g_noaccess = NULL; }
}

static void tmp_path(WCHAR *o, size_t on, const WCHAR *name)
{
    if (!g_tmp[0]) { o[0] = 0; return; }
    _snwprintf(o, on, L"%ls%ls", g_tmp, name);
    o[on - 1] = 0;
}

static int write_temp_file(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, data, len, &wr, NULL);
    CloseHandle(h);
    return ok && wr == len;
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    volatile int step;
    for (step = 0; step < 200; step++) {
        char k[48], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        {
            volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
            STEP_TRY
            if (!ok) { emit(k, stage, "0", "-"); continue; }
            fn(op, a, b, c, d, v, sizeof(v));
            emit(k, v, "0", "-");
            STEP_END(k)
            cbt_disarm();
        }
    }
}

/* =========================================================================
 * Domain 1: fuzz.s97_setup_shell (200 steps)
 *   setupapi.dll + shell32.dll newly un-stubbed P1 exports.
 * ========================================================================= */
static BOOL  (WINAPI *p_MemoryInitialize)(BOOL);
static void *(WINAPI *p_MyMalloc)(DWORD);
static void *(WINAPI *p_MyRealloc)(void *, DWORD);
static void  (WINAPI *p_MyFree)(void *);
static BOOL  (WINAPI *p_InstallStop)(BOOL);
static BOOL  (WINAPI *p_InstallStopEx)(BOOL, DWORD);
static BOOL  (WINAPI *p_SetupInstallLogCreateEventGroup)(uint64_t, DWORD, DWORD, uint64_t *);
static BOOL  (WINAPI *p_SetupInstallLogCloseEventGroup)(uint64_t, DWORD);
static DWORD (WINAPI *p_pSetupCreateTextLogSectionW)(const WCHAR *, DWORD, const WCHAR *, uint64_t *);
static DWORD (WINAPI *p_pSetupCreateTextLogSectionA)(const char *, DWORD, const char *, uint64_t *);
static DWORD (WINAPI *p_pSetupCloseTextLogSection)(uint64_t, DWORD);
static DWORD (WINAPI *p_PnpEnumDrpFile)(void *, void *);
static BOOL  (WINAPI *p_PnpIsFileAclIntact)(const WCHAR *, BOOL *);
static BOOL  (WINAPI *p_PnpIsFileContentIntact)(const WCHAR *, BOOL *);
static BOOL  (WINAPI *p_PnpIsFilePnpDriver)(const WCHAR *, BOOL *);
static DWORD (WINAPI *p_PnpRepairWindowsProtectedDriver)(const WCHAR *);
static BOOL  (WINAPI *p_pSetupDoLastKnownGoodBackup)(const WCHAR *, DWORD);
static DWORD (WINAPI *p_pSetupUninstallCatalog)(const WCHAR *);
static BOOL  (WINAPI *p_pSetupIsLocalSystem)(void);
static BOOL  (WINAPI *p_pSetupIsUserTrustedInstaller)(void);

static void    (WINAPI *p_PrintersGetCommand_RunDLL)(HWND, HINSTANCE, const char *, int);
static void    (WINAPI *p_PrintersGetCommand_RunDLLA)(HWND, HINSTANCE, const char *, int);
static void    (WINAPI *p_PrintersGetCommand_RunDLLW)(HWND, HINSTANCE, const WCHAR *, int);
static HRESULT (WINAPI *p_SHELL32_IconCacheCreate)(void);
static void    (WINAPI *p_SHELL32_IconCacheDestroy)(void);
static void    (WINAPI *p_SHELL32_IconCacheHandleAssociationChanged)(void);
static BOOL    (WINAPI *p_SHELL32_IconCacheRestore)(BOOL);
static void    (WINAPI *p_SHELL32_IconCache_AboutToExtractIcons)(void);
static void    (WINAPI *p_SHELL32_IconCache_DoneExtractingIcons)(void);
static int     (WINAPI *p_SHELL32_AddToBackIconTable)(const WCHAR *, int, UINT, int);
static int     (WINAPI *p_SHELL32_AddToFrontIconTable)(const WCHAR *, int, UINT, int);
static int     (WINAPI *p_SHELL32_LookupBackIconIndex)(const WCHAR *, int, UINT);
static int     (WINAPI *p_SHELL32_LookupFrontIconIndex)(const WCHAR *, int, UINT);
static void    (WINAPI *p_SHELL32_PurgeSystemIcon)(int);
static int     (WINAPI *p_SHELL32_SHAddSparseIcon)(const WCHAR *, int, UINT);
static HRESULT (WINAPI *p_SHELL32_StampIconForFile)(const WCHAR *, HICON, HICON *);
static HRESULT (WINAPI *p_SHELL32_GetDPIAdjustedLogicalSize)(HWND, int, int *);
static HRESULT (WINAPI *p_SHELL32_ShowHideIconOnlyOnDesktop)(const GUID *);
static HRESULT (WINAPI *p_SHELL32_VerifySaferTrust)(const WCHAR *, HANDLE, HWND, DWORD, DWORD *);
static BOOL    (WINAPI *p_SHELL32_SHIsVirtualDevice)(const WCHAR *);
static HRESULT (WINAPI *p_SHUpdateRecycleBinIcon)(void);

static struct {
    WCHAR tmpf[MAX_PATH];
    WCHAR catf[MAX_PATH];
    uint64_t grp[2];
    uint64_t sec[2];
    int ic_ready;
    HICON app_icon;
} D1;

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const WCHAR *const kMissing = L"C:\\sw97_no_such_file_99999.dat";
    static const GUID kBogusDeskGuid = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    (void)d;

    switch (op) {
    case 0: { /* MemoryInitialize + MyMalloc/MyRealloc/MyFree */
        DWORD sz1 = 16u + (a % 112u), sz2 = sz1 + 16u + (b % 64u);
        BOOL mi1 = FALSE, mi2 = FALSE, mi3 = FALSE;
        int match = 0;
        uint32_t h = 0;
        if (!p_MemoryInitialize || !p_MyMalloc || !p_MyRealloc || !p_MyFree) { snprintf(v, vn, "sa_mem:noexp"); break; }
        mi1 = p_MemoryInitialize(TRUE);
        {
            unsigned char *p = (unsigned char *)p_MyMalloc(sz1);
            if (p) {
                unsigned char fill = (unsigned char)(0x21u + (c & 0x5Fu));
                memset(p, fill, sz1);
                {
                    unsigned char *p2 = (unsigned char *)p_MyRealloc(p, sz2);
                    if (p2) {
                        match = (p2[0] == fill && p2[sz1 - 1] == fill) ? 1 : 0;
                        h = afnv(p2, sz1);
                        p_MyFree(p2);
                    } else {
                        p_MyFree(p);
                    }
                }
            }
        }
        if ((c & 3u) == 0u) {
            mi2 = p_MemoryInitialize(FALSE);
            mi3 = p_MemoryInitialize(TRUE);
        }
        snprintf(v, vn, "sa_mem:mi%d/%d/%d,m%d,h%08X", mi1 ? 1 : 0, mi2 ? 1 : 0, mi3 ? 1 : 0, match, h);
        break;
    }
    case 1: { /* InstallStop / InstallStopEx */
        BOOL r1 = FALSE, r2 = FALSE;
        DWORD e1 = 0, e2 = 0;
        if (!p_InstallStop || !p_InstallStopEx) { snprintf(v, vn, "sa_stop:noexp"); break; }
        SetLastError(0);
        r1 = p_InstallStop((a & 1u) ? TRUE : FALSE);
        e1 = GetLastError();
        SetLastError(0);
        r2 = p_InstallStopEx((b & 1u) ? TRUE : FALSE, c & 3u);
        e2 = GetLastError();
        snprintf(v, vn, "sa_stop:r%d/%lu,x%d/%lu", r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2));
        break;
    }
    case 2: { /* SetupInstallLogCreateEventGroup / CloseEventGroup */
        uint32_t sl = a & 1u, act = b % 4u;
        BOOL r = FALSE;
        DWORD e = 0;
        if (!p_SetupInstallLogCreateEventGroup || !p_SetupInstallLogCloseEventGroup) { snprintf(v, vn, "sa_evgrp:noexp"); break; }
        SetLastError(0);
        if (act == 0u) {
            r = p_SetupInstallLogCreateEventGroup(0, 0, 0, NULL);
            e = GetLastError();
            snprintf(v, vn, "sa_evgrp:null:r%d,e%lu", r ? 1 : 0, H(e));
        } else if (act == 1u) {
            uint64_t tok = 0;
            if (D1.grp[sl]) { p_SetupInstallLogCloseEventGroup(0, (DWORD)D1.grp[sl]); D1.grp[sl] = 0; }
            r = p_SetupInstallLogCreateEventGroup(0, 0, 0, &tok);
            e = GetLastError();
            if (r && tok) D1.grp[sl] = tok;
            snprintf(v, vn, "sa_evgrp:cr%u:r%d,nz%d,e%lu", sl, r ? 1 : 0, tok != 0, H(e));
        } else if (act == 2u) {
            uint64_t old = D1.grp[sl];
            if (old) {
                BOOL r2;
                DWORD e2;
                r = p_SetupInstallLogCloseEventGroup(0, (DWORD)old);
                e = GetLastError();
                SetLastError(0);
                r2 = p_SetupInstallLogCloseEventGroup(0, (DWORD)old);
                e2 = GetLastError();
                D1.grp[sl] = 0;
                snprintf(v, vn, "sa_evgrp:cl%u:r%d/%lu,dbl%d/%lu", sl, r ? 1 : 0, H(e), r2 ? 1 : 0, H(e2));
            } else {
                r = p_SetupInstallLogCloseEventGroup(0, 0);
                e = GetLastError();
                snprintf(v, vn, "sa_evgrp:cl0:r%d,e%lu", r ? 1 : 0, H(e));
            }
        } else {
            r = p_SetupInstallLogCloseEventGroup(0, 0);
            e = GetLastError();
            snprintf(v, vn, "sa_evgrp:z:r%d,e%lu", r ? 1 : 0, H(e));
        }
        break;
    }
    case 3: { /* pSetupCreateTextLogSectionW/A + pSetupCloseTextLogSection */
        uint32_t sl = a & 1u, act = b % 5u;
        DWORD rc = 0;
        if (!p_pSetupCreateTextLogSectionW || !p_pSetupCreateTextLogSectionA || !p_pSetupCloseTextLogSection) {
            snprintf(v, vn, "sa_tlog:noexp");
            break;
        }
        if (act == 0u) {
            rc = p_pSetupCreateTextLogSectionW(L"sw97_sec", 0, NULL, NULL);
            snprintf(v, vn, "sa_tlog:null:rc%lu", H(rc));
        } else if (act == 1u) {
            uint64_t t = 0;
            if (D1.sec[sl]) { p_pSetupCloseTextLogSection(D1.sec[sl], 0); D1.sec[sl] = 0; }
            rc = p_pSetupCreateTextLogSectionW(L"sw97_secW", 0, L"sw97.inf", &t);
            if (rc == 0 && t) D1.sec[sl] = t;
            snprintf(v, vn, "sa_tlog:crW%u:rc%lu,nz%d", sl, H(rc), t != 0);
        } else if (act == 2u) {
            uint64_t t = 0;
            if (D1.sec[sl]) { p_pSetupCloseTextLogSection(D1.sec[sl], 0); D1.sec[sl] = 0; }
            rc = p_pSetupCreateTextLogSectionA("sw97_secA", 0, "sw97.inf", &t);
            if (rc == 0 && t) D1.sec[sl] = t;
            snprintf(v, vn, "sa_tlog:crA%u:rc%lu,nz%d", sl, H(rc), t != 0);
        } else if (act == 3u) {
            uint64_t old = D1.sec[sl];
            if (old) {
                DWORD rc2;
                rc = p_pSetupCloseTextLogSection(old, 0);
                rc2 = p_pSetupCloseTextLogSection(old, 0);
                D1.sec[sl] = 0;
                snprintf(v, vn, "sa_tlog:cl%u:rc%lu,dbl%lu", sl, H(rc), H(rc2));
            } else {
                rc = p_pSetupCloseTextLogSection(0, 0);
                snprintf(v, vn, "sa_tlog:cl0:rc%lu", H(rc));
            }
        } else {
            uint64_t t = 0;
            rc = p_pSetupCreateTextLogSectionW((const WCHAR *)g_noaccess, 0, NULL, &t);
            snprintf(v, vn, "sa_tlog:bad:rc%lu,nz%d", H(rc), t != 0);
        }
        break;
    }
    case 4: { /* PnpEnumDrpFile(NULL), PnpIsFileAcl/Content/PnpDriver, PnpRepairWindowsProtectedDriver */
        uint32_t kind = a % 5u;
        const WCHAR *p = (b % 3u == 0u) ? NULL : ((b % 3u == 1u) ? kMissing : D1.tmpf);
        BOOL fl = (c & 1u) ? TRUE : FALSE;
        BOOL *pfl = (c & 2u) ? NULL : &fl;
        DWORD e = 0, rc = 0;
        BOOL r = FALSE;
        SetLastError(0);
        if (kind == 0u) {
            if (!p_PnpEnumDrpFile) { snprintf(v, vn, "sa_pnp:en:noexp"); break; }
            rc = p_PnpEnumDrpFile(NULL, (b & 1u) ? NULL : g_noaccess);
            snprintf(v, vn, "sa_pnp:en:rc%lu", H(rc));
        } else if (kind == 1u) {
            if (!p_PnpIsFileAclIntact) { snprintf(v, vn, "sa_pnp:acl:noexp"); break; }
            r = p_PnpIsFileAclIntact(p, pfl);
            e = GetLastError();
            snprintf(v, vn, "sa_pnp:acl%u,%u:r%d,f%d,e%lu", b % 3u, pfl ? 1u : 0u, r ? 1 : 0, fl ? 1 : 0, H(e));
        } else if (kind == 2u) {
            if (!p_PnpIsFileContentIntact) { snprintf(v, vn, "sa_pnp:cnt:noexp"); break; }
            r = p_PnpIsFileContentIntact(p, pfl);
            e = GetLastError();
            snprintf(v, vn, "sa_pnp:cnt%u,%u:r%d,f%d,e%lu", b % 3u, pfl ? 1u : 0u, r ? 1 : 0, fl ? 1 : 0, H(e));
        } else if (kind == 3u) {
            if (!p_PnpIsFilePnpDriver) { snprintf(v, vn, "sa_pnp:drv:noexp"); break; }
            r = p_PnpIsFilePnpDriver(p, pfl);
            e = GetLastError();
            snprintf(v, vn, "sa_pnp:drv%u,%u:r%d,f%d,e%lu", b % 3u, pfl ? 1u : 0u, r ? 1 : 0, fl ? 1 : 0, H(e));
        } else {
            if (!p_PnpRepairWindowsProtectedDriver) { snprintf(v, vn, "sa_pnp:rep:noexp"); break; }
            rc = p_PnpRepairWindowsProtectedDriver(p);
            snprintf(v, vn, "sa_pnp:rep%u:rc%lu", b % 3u, H(rc));
        }
        break;
    }
    case 5: { /* pSetupDoLastKnownGoodBackup, pSetupUninstallCatalog, pSetupIsLocalSystem/TrustedInstaller */
        uint32_t kind = a % 4u;
        if (kind == 0u) {
            const WCHAR *p = (b % 3u == 0u) ? NULL : ((b % 3u == 1u) ? kMissing : D1.tmpf);
            BOOL r;
            DWORD e;
            if (!p_pSetupDoLastKnownGoodBackup) { snprintf(v, vn, "sa_lkg:noexp"); break; }
            SetLastError(0);
            r = p_pSetupDoLastKnownGoodBackup(p, 0);
            e = GetLastError();
            snprintf(v, vn, "sa_lkg%u:r%d,e%lu", b % 3u, r ? 1 : 0, H(e));
        } else if (kind == 1u) {
            const WCHAR *p;
            DWORD rc;
            int gone = 0;
            if (!p_pSetupUninstallCatalog) { snprintf(v, vn, "sa_cat:noexp"); break; }
            if (b % 3u == 0u) p = NULL;
            else if (b % 3u == 1u) p = kMissing;
            else {
                write_temp_file(D1.catf, "SW97CAT", 7);
                p = D1.catf;
            }
            rc = p_pSetupUninstallCatalog(p);
            if (b % 3u == 2u) {
                gone = (GetFileAttributesW(D1.catf) == INVALID_FILE_ATTRIBUTES) ? 1 : 0;
                DeleteFileW(D1.catf);
            }
            snprintf(v, vn, "sa_cat%u:rc%lu,g%d", b % 3u, H(rc), gone);
        } else if (kind == 2u) {
            BOOL ls = p_pSetupIsLocalSystem ? p_pSetupIsLocalSystem() : -1;
            snprintf(v, vn, "sa_sys:ls%d", ls ? 1 : 0);
        } else {
            BOOL ti = p_pSetupIsUserTrustedInstaller ? p_pSetupIsUserTrustedInstaller() : -1;
            snprintf(v, vn, "sa_sys:ti%d", ti ? 1 : 0);
        }
        break;
    }
    case 6: { /* PrintersGetCommand_RunDLL / A / W — invalid commands only + CBT guard */
        static const char *const kBadA[4] = { NULL, "", "not_a_num,sw97", "999,sw97_bad" };
        static const WCHAR *const kBadW[4] = { NULL, L"", L"not_a_num,sw97", L"999,sw97_bad" };
        uint32_t var = a % 3u, idx = b & 3u;
        DWORD e = 0;
        cbt_arm();
        SetLastError(0);
        if (var == 0u && p_PrintersGetCommand_RunDLL) {
            p_PrintersGetCommand_RunDLL(NULL, NULL, kBadA[idx], SW_HIDE);
            e = GetLastError();
        } else if (var == 1u && p_PrintersGetCommand_RunDLLA) {
            p_PrintersGetCommand_RunDLLA(NULL, NULL, kBadA[idx], SW_HIDE);
            e = GetLastError();
        } else if (var == 2u && p_PrintersGetCommand_RunDLLW) {
            p_PrintersGetCommand_RunDLLW(NULL, NULL, kBadW[idx], SW_HIDE);
            e = GetLastError();
        } else {
            cbt_disarm();
            snprintf(v, vn, "sh_prn:noexp");
            break;
        }
        cbt_disarm();
        snprintf(v, vn, "sh_prn%u,%u:e%lu", var, idx, H(e));
        break;
    }
    case 7: { /* SHELL32_IconCache* stateful table ops */
        static const WCHAR *const kPaths[3] = {
            L"C:\\SW97\\AppA.exe", L"c:\\sw97\\appa.exe", L"C:\\SW97\\AppB.exe"
        };
        uint32_t act = a % 6u;
        if (!p_SHELL32_IconCacheCreate || !p_SHELL32_AddToBackIconTable || !p_SHELL32_LookupBackIconIndex) {
            snprintf(v, vn, "sh_ic:noexp");
            break;
        }
        if (!D1.ic_ready) {
            if (SUCCEEDED(p_SHELL32_IconCacheCreate())) D1.ic_ready = 1;
        }
        if (act == 0u) {
            HRESULT hr = p_SHELL32_IconCacheCreate();
            if (p_SHELL32_IconCache_AboutToExtractIcons) p_SHELL32_IconCache_AboutToExtractIcons();
            if (p_SHELL32_IconCache_DoneExtractingIcons) {
                p_SHELL32_IconCache_DoneExtractingIcons();
                p_SHELL32_IconCache_DoneExtractingIcons();
            }
            snprintf(v, vn, "sh_ic:init:%08lX", H(hr));
        } else if (act == 1u) {
            int r0 = p_SHELL32_AddToBackIconTable(NULL, 0, 0, 5);
            int idx = 10 + (int)(b % 50u);
            int r1 = p_SHELL32_AddToBackIconTable(kPaths[0], (int)(c & 3u), 1u, idx);
            int r2 = p_SHELL32_LookupBackIconIndex(kPaths[1], (int)(c & 3u), 1u);
            int r3 = p_SHELL32_LookupBackIconIndex(NULL, 0, 0);
            snprintf(v, vn, "sh_ic:back:n%d,a%d,l%d,ln%d", r0, r1 == idx ? 1 : 0, r2 == idx ? 1 : 0, r3);
        } else if (act == 2u) {
            int idx = 60 + (int)(b % 50u);
            int r1 = p_SHELL32_AddToFrontIconTable ? p_SHELL32_AddToFrontIconTable(kPaths[2], (int)(c & 3u), 0u, idx) : -2;
            int r2 = p_SHELL32_LookupFrontIconIndex ? p_SHELL32_LookupFrontIconIndex(kPaths[2], (int)(c & 3u), 0u) : -2;
            snprintf(v, vn, "sh_ic:front:a%d,l%d", r1 == idx ? 1 : 0, r2 == idx ? 1 : 0);
        } else if (act == 3u) {
            int idx = 10 + (int)(b % 50u);
            if (p_SHELL32_PurgeSystemIcon) p_SHELL32_PurgeSystemIcon(idx);
            {
                int lk = p_SHELL32_LookupBackIconIndex(kPaths[0], (int)(c & 3u), 1u);
                snprintf(v, vn, "sh_ic:purge:gone%d", lk == -1 ? 1 : 0);
            }
        } else if (act == 4u) {
            BOOL rest = FALSE;
            if (p_SHELL32_IconCacheHandleAssociationChanged) p_SHELL32_IconCacheHandleAssociationChanged();
            if (p_SHELL32_IconCacheRestore) rest = p_SHELL32_IconCacheRestore((b & 1u) ? TRUE : FALSE);
            snprintf(v, vn, "sh_ic:assoc:r%d", rest ? 1 : 0);
        } else {
            int r0 = p_SHELL32_SHAddSparseIcon ? p_SHELL32_SHAddSparseIcon(NULL, 0, 0) : -2;
            int r1 = p_SHELL32_SHAddSparseIcon ? p_SHELL32_SHAddSparseIcon(L"C:\\Windows\\System32\\shell32.dll", 0, 0) : -2;
            int lk = (r1 >= 0) ? p_SHELL32_LookupBackIconIndex(L"C:\\Windows\\System32\\shell32.dll", 0, 0) : -2;
            snprintf(v, vn, "sh_ic:sparse:n%d,ok%d,m%d", r0, r1 >= 0 ? 1 : 0, (r1 >= 0 && lk == r1) ? 1 : 0);
        }
        break;
    }
    case 8: { /* SHELL32_StampIconForFile + SHELL32_GetDPIAdjustedLogicalSize */
        uint32_t kind = a & 1u;
        if (kind == 0u) {
            HRESULT h1, h2, h3 = E_FAIL;
            HICON out = (HICON)(uintptr_t)0xdead;
            int got = 0;
            if (!p_SHELL32_StampIconForFile) { snprintf(v, vn, "sh_stamp:noexp"); break; }
            h1 = p_SHELL32_StampIconForFile(L"C:\\sw97.txt", NULL, NULL);
            h2 = p_SHELL32_StampIconForFile(NULL, NULL, &out);
            if (D1.app_icon) {
                HICON o2 = NULL;
                h3 = p_SHELL32_StampIconForFile(L"C:\\sw97.txt", D1.app_icon, &o2);
                if (o2) {
                    got = 1;
                    if (o2 != D1.app_icon && p_DestroyIcon) p_DestroyIcon(o2);
                }
            }
            snprintf(v, vn, "sh_stamp:%08lX,%08lX(z%d),%08lX(g%d)", H(h1), H(h2), out == NULL ? 1 : 0, H(h3), got);
        } else {
            static const int kSizes[4] = { 16, 24, 32, 96 };
            int sz = kSizes[b & 3u], out = -1;
            HRESULT h1, h2;
            if (!p_SHELL32_GetDPIAdjustedLogicalSize) { snprintf(v, vn, "sh_dpi:noexp"); break; }
            h1 = p_SHELL32_GetDPIAdjustedLogicalSize(NULL, sz, NULL);
            h2 = p_SHELL32_GetDPIAdjustedLogicalSize(NULL, sz, &out);
            snprintf(v, vn, "sh_dpi%d:%08lX,%08lX,ge%d", sz, H(h1), H(h2), (SUCCEEDED(h2) && out >= sz) ? 1 : 0);
        }
        break;
    }
    case 9: { /* VerifySaferTrust, SHIsVirtualDevice, SHUpdateRecycleBinIcon, ShowHideIconOnlyOnDesktop */
        uint32_t kind = a % 4u;
        if (kind == 0u) {
            DWORD trust = 99;
            HRESULT h1, h2, h3;
            if (!p_SHELL32_VerifySaferTrust) { snprintf(v, vn, "sh_trust:noexp"); break; }
            h1 = p_SHELL32_VerifySaferTrust(NULL, NULL, NULL, 0, &trust);
            h2 = p_SHELL32_VerifySaferTrust((const WCHAR *)g_noaccess, NULL, NULL, 0, &trust);
            h3 = p_SHELL32_VerifySaferTrust(L"C:\\Windows\\System32\\kernel32.dll", NULL, NULL, 0, &trust);
            snprintf(v, vn, "sh_trust:%08lX,%08lX,%08lX", H(h1), H(h2), H(h3));
        } else if (kind == 1u) {
            BOOL v1, v2, v3;
            if (!p_SHELL32_SHIsVirtualDevice) { snprintf(v, vn, "sh_vdev:noexp"); break; }
            v1 = p_SHELL32_SHIsVirtualDevice(NULL);
            v2 = p_SHELL32_SHIsVirtualDevice((const WCHAR *)g_noaccess);
            v3 = p_SHELL32_SHIsVirtualDevice(L"C:\\Windows");
            snprintf(v, vn, "sh_vdev:%d,%d,%d", v1 ? 1 : 0, v2 ? 1 : 0, v3 ? 1 : 0);
        } else if (kind == 2u) {
            HRESULT hr = p_SHUpdateRecycleBinIcon ? p_SHUpdateRecycleBinIcon() : E_NOTIMPL;
            snprintf(v, vn, "sh_rb:%08lX", H(hr));
        } else {
            HRESULT h1, h2;
            if (!p_SHELL32_ShowHideIconOnlyOnDesktop) { snprintf(v, vn, "sh_desk:noexp"); break; }
            h1 = p_SHELL32_ShowHideIconOnlyOnDesktop(NULL);
            h2 = p_SHELL32_ShowHideIconOnlyOnDesktop(&kBogusDeskGuid);
            snprintf(v, vn, "sh_desk:%08lX,%08lX", H(h1), H(h2));
        }
        break;
    }
    }
}

static void fuzz_s97_setup_shell(void)
{
    const uint64_t seed = 0x9701534554555001ULL;
    HMODULE msa = LoadLibraryA("setupapi.dll");
    HMODULE msh = LoadLibraryA("shell32.dll");
    int ok;

    memset(&D1, 0, sizeof(D1));
    tmp_path(D1.tmpf, MAX_PATH, L"sw97_pnp_tmp.dat");
    tmp_path(D1.catf, MAX_PATH, L"sw97_tmp.cat");
    if (D1.tmpf[0]) write_temp_file(D1.tmpf, "SW97TMP", 7);
    if (p_LoadIconW) D1.app_icon = p_LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);

    LOAD(msa, MemoryInitialize); LOAD(msa, MyMalloc); LOAD(msa, MyRealloc); LOAD(msa, MyFree);
    LOAD(msa, InstallStop); LOAD(msa, InstallStopEx);
    LOAD(msa, SetupInstallLogCreateEventGroup); LOAD(msa, SetupInstallLogCloseEventGroup);
    LOAD(msa, pSetupCreateTextLogSectionW); LOAD(msa, pSetupCreateTextLogSectionA); LOAD(msa, pSetupCloseTextLogSection);
    LOAD(msa, PnpEnumDrpFile); LOAD(msa, PnpIsFileAclIntact); LOAD(msa, PnpIsFileContentIntact);
    LOAD(msa, PnpIsFilePnpDriver); LOAD(msa, PnpRepairWindowsProtectedDriver);
    LOAD(msa, pSetupDoLastKnownGoodBackup); LOAD(msa, pSetupUninstallCatalog);
    LOAD(msa, pSetupIsLocalSystem); LOAD(msa, pSetupIsUserTrustedInstaller);

    LOAD(msh, PrintersGetCommand_RunDLL); LOAD(msh, PrintersGetCommand_RunDLLA); LOAD(msh, PrintersGetCommand_RunDLLW);
    LOAD(msh, SHELL32_IconCacheCreate); LOAD(msh, SHELL32_IconCacheDestroy);
    LOAD(msh, SHELL32_IconCacheHandleAssociationChanged); LOAD(msh, SHELL32_IconCacheRestore);
    LOAD(msh, SHELL32_IconCache_AboutToExtractIcons); LOAD(msh, SHELL32_IconCache_DoneExtractingIcons);
    LOAD(msh, SHELL32_AddToBackIconTable); LOAD(msh, SHELL32_AddToFrontIconTable);
    LOAD(msh, SHELL32_LookupBackIconIndex); LOAD(msh, SHELL32_LookupFrontIconIndex);
    LOAD(msh, SHELL32_PurgeSystemIcon); LOAD(msh, SHELL32_SHAddSparseIcon);
    LOAD(msh, SHELL32_StampIconForFile); LOAD(msh, SHELL32_GetDPIAdjustedLogicalSize);
    LOAD(msh, SHELL32_ShowHideIconOnlyOnDesktop); LOAD(msh, SHELL32_VerifySaferTrust);
    LOAD(msh, SHELL32_SHIsVirtualDevice); LOAD(msh, SHUpdateRecycleBinIcon);

    ok = (msa != NULL || msh != NULL);
    run_domain("s97_setup_shell", seed, 10, ok, "nodll", d1_step);

    GUARD_TRY
    for (int i = 0; i < 2; i++) {
        if (D1.grp[i] && p_SetupInstallLogCloseEventGroup) p_SetupInstallLogCloseEventGroup(0, (DWORD)D1.grp[i]);
        if (D1.sec[i] && p_pSetupCloseTextLogSection) p_pSetupCloseTextLogSection(D1.sec[i], 0);
    }
    if (D1.ic_ready && p_SHELL32_IconCacheDestroy) p_SHELL32_IconCacheDestroy();
    GUARD_END

    if (D1.tmpf[0]) DeleteFileW(D1.tmpf);
    if (D1.catf[0]) DeleteFileW(D1.catf);
}

/* =========================================================================
 * Domain 2: fuzz.s97_ole_comctl_dwm (200 steps)
 *   ole32 + comctl32 (#383, #389) + dwmapi (ordinals) + ntdll ApiSetPresenceEx.
 * ========================================================================= */
typedef struct {
    double S_11, S_12, S_21, S_22, DX, DY;
} SW97_MIL_MATRIX;

typedef struct {
    UINT cbSize;
    HWND hwnd;
    DWORD fFlags;
    RECT *prc;
    void *pfnScroll;
    void *pfnTranslateDispatch;
    LPARAM lParam;
} SW97_READERMODEINFO;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SW97_USTR;

static BOOL CALLBACK d2_dummy_scroll(void *prmi, int dx, int dy) { (void)prmi; (void)dx; (void)dy; return TRUE; }

static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static HRESULT (WINAPI *p_CreateILockBytesOnHGlobal)(HGLOBAL, BOOL, ILockBytes **);
static HRESULT (WINAPI *p_StgCreateDocfileOnILockBytes)(ILockBytes *, DWORD, DWORD, IStorage **);
static HRESULT (WINAPI *p_PropVariantClear)(PROPVARIANT *);
static HRESULT (WINAPI *p_ReadStorageProperties)(IStorage *, const GUID *, DWORD, ULONG, const PROPSPEC *, PROPVARIANT *);
static HRESULT (WINAPI *p_WriteStorageProperties)(IStorage *, const GUID *, DWORD, ULONG, const PROPSPEC *, const PROPVARIANT *);
static HRESULT (WINAPI *p_CleanROTForApartment)(DWORD);
static void    (WINAPI *p_CoHandlePriorityEventsFromMessagePump)(void);
static HRESULT (WINAPI *p_CheckInitDde)(BOOL);
static ULONG   (WINAPI *p_CLIPFORMAT_UserSize)(ULONG *, ULONG, CLIPFORMAT *);
static BYTE   *(WINAPI *p_CLIPFORMAT_UserMarshal)(ULONG *, BYTE *, CLIPFORMAT *);
static BYTE   *(WINAPI *p_CLIPFORMAT_UserUnmarshal)(ULONG *, BYTE *, CLIPFORMAT *);
static void    (WINAPI *p_CLIPFORMAT_UserFree)(ULONG *, CLIPFORMAT *);
static ULONG   (WINAPI *p_HGLOBAL_UserSize)(ULONG *, ULONG, HGLOBAL *);
static BYTE   *(WINAPI *p_HGLOBAL_UserMarshal)(ULONG *, BYTE *, HGLOBAL *);
static BYTE   *(WINAPI *p_HGLOBAL_UserUnmarshal)(ULONG *, BYTE *, HGLOBAL *);
static void    (WINAPI *p_HGLOBAL_UserFree)(ULONG *, HGLOBAL *);

static void    (WINAPI *p_DoReaderMode)(const SW97_READERMODEINFO *);
static DWORD   (WINAPI *p_SHGetProcessDword)(DWORD, LONG);

static HRESULT (WINAPI *p_DwmpAllocateSecurityDescriptor)(DWORD, void **);
static HRESULT (WINAPI *p_DwmpFreeSecurityDescriptor)(void *);
static HRESULT (WINAPI *p_DwmpSetGraphicsStreamTransformHint)(UINT, const SW97_MIL_MATRIX *);
static HRESULT (WINAPI *p_DwmGetGraphicsStreamTransformHint)(UINT, SW97_MIL_MATRIX *);
static HRESULT (WINAPI *p_DwmRegisterThumbnail)(HWND, HWND, HANDLE *);
static HRESULT (WINAPI *p_DwmUnregisterThumbnail)(HANDLE);
static HRESULT (WINAPI *p_DwmpQueryThumbnailType)(HANDLE, DWORD *);
static HRESULT (WINAPI *p_DwmpGetAssessment)(DWORD *);
static HRESULT (WINAPI *p_DwmpGetAssessmentUsage)(DWORD *);
static HRESULT (WINAPI *p_DwmpSetAssessmentUsage)(DWORD);

static BOOL    (WINAPI *p_IsValidSecurityDescriptor)(PSECURITY_DESCRIPTOR);
static LONG    (WINAPI *p_ApiSetQueryApiSetPresenceEx)(const SW97_USTR *, BOOLEAN *, BOOLEAN *);

static struct {
    int com_inited;
    ILockBytes *lb;
    IStorage *stg;
    HWND h1, h2;
    CLIPFORMAT reg_cf;
} D2;

static void d2_init_ustr(SW97_USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void *WINAPI d2_midl_alloc(size_t n) { return malloc(n); }
static void  WINAPI d2_midl_free(void *p)   { free(p); }

static void d2_init_umcb(USER_MARSHAL_CB *umcb, MIDL_STUB_MESSAGE *sm, RPC_MESSAGE *rm,
                         unsigned char *base, unsigned char *cur, ULONG sz, DWORD ctx,
                         USER_MARSHAL_CB_TYPE cb_type)
{
    memset(rm, 0, sizeof(*rm));
    rm->Buffer = base;
    rm->BufferLength = sz;
    rm->DataRepresentation = NDR_LOCAL_DATA_REPRESENTATION;

    memset(sm, 0, sizeof(*sm));
    sm->RpcMsg = rm;
    sm->Buffer = cur;
    sm->BufferStart = base;
    sm->BufferEnd = base ? (base + sz) : NULL;
    sm->pfnAllocate = d2_midl_alloc;
    sm->pfnFree = d2_midl_free;

    memset(umcb, 0, sizeof(*umcb));
    umcb->Flags = MAKELONG(ctx, NDR_LOCAL_DATA_REPRESENTATION);
    umcb->pStubMsg = sm;
    umcb->Signature = 0x55535243u; /* USER_MARSHAL_CB_SIGNATURE ('USRC') */
    umcb->CBType = cb_type;
}

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const GUID kFmtId = { 0xA1B2C3D4, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
    static const GUID kMissFmt = { 0xDEADBEEF, 0x0000, 0x0000, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
    (void)d;

    switch (op) {
    case 0: { /* ReadStorageProperties / WriteStorageProperties */
        uint32_t act = a % 4u;
        if (!p_ReadStorageProperties || !p_WriteStorageProperties || !D2.stg) { snprintf(v, vn, "ole_prop:noexp"); break; }
        if (act == 0u) {
            HRESULT h1 = p_WriteStorageProperties(NULL, &kFmtId, 0, 0, NULL, NULL);
            HRESULT h2 = p_ReadStorageProperties(NULL, &kFmtId, 0, 0, NULL, NULL);
            HRESULT h3 = p_WriteStorageProperties(D2.stg, NULL, 0, 0, NULL, NULL);
            HRESULT h4 = p_WriteStorageProperties(D2.stg, &kFmtId, 0, 1, NULL, NULL);
            snprintf(v, vn, "ole_prop:inv:%08lX,%08lX,%08lX,%08lX", H(h1), H(h2), H(h3), H(h4));
        } else if (act == 1u || act == 2u) {
            PROPSPEC specs[2];
            PROPVARIANT wv[2], rv[2];
            WCHAR wstr[32];
            HRESULT hw, hr;
            int ok = 0;
            uint32_t val = 0x10000000u ^ (b << 8) ^ c;
            specs[0].ulKind = PRSPEC_PROPID; specs[0].propid = 2 + (b & 3u);
            specs[1].ulKind = PRSPEC_PROPID; specs[1].propid = 10 + (c & 3u);
            memset(wv, 0, sizeof(wv));
            memset(rv, 0, sizeof(rv));
            _snwprintf(wstr, 32, L"sw97_p_%u", (unsigned)(b & 0xFFu));
            wstr[31] = 0;
            wv[0].vt = VT_UI4; wv[0].ulVal = val;
            wv[1].vt = VT_LPWSTR; wv[1].pwszVal = wstr;
            hw = p_WriteStorageProperties(D2.stg, &kFmtId, 0, 2, specs, wv);
            hr = p_ReadStorageProperties(D2.stg, &kFmtId, 0, 2, specs, rv);
            if (SUCCEEDED(hr) && rv[0].vt == VT_UI4 && rv[0].ulVal == val &&
                rv[1].vt == VT_LPWSTR && rv[1].pwszVal && wcscmp(rv[1].pwszVal, wstr) == 0)
                ok = 1;
            if (p_PropVariantClear) { p_PropVariantClear(&rv[0]); p_PropVariantClear(&rv[1]); }
            snprintf(v, vn, "ole_prop:rw:w%08lX,r%08lX,ok%d", H(hw), H(hr), ok);
        } else {
            PROPSPEC sp;
            PROPVARIANT rv;
            HRESULT hr;
            sp.ulKind = PRSPEC_PROPID; sp.propid = 2;
            memset(&rv, 0, sizeof(rv));
            hr = p_ReadStorageProperties(D2.stg, &kMissFmt, 0, 1, &sp, &rv);
            if (p_PropVariantClear) p_PropVariantClear(&rv);
            snprintf(v, vn, "ole_prop:miss:%08lX", H(hr));
        }
        break;
    }
    case 1: { /* CleanROTForApartment, CoHandlePriorityEventsFromMessagePump, CheckInitDde */
        HRESULT h1 = p_CleanROTForApartment ? p_CleanROTForApartment((a & 1u) ? 0u : 0xDEADu) : E_NOTIMPL;
        HRESULT h2;
        if (p_CoHandlePriorityEventsFromMessagePump) p_CoHandlePriorityEventsFromMessagePump();
        h2 = p_CheckInitDde ? p_CheckInitDde((b & 1u) ? TRUE : FALSE) : E_NOTIMPL;
        snprintf(v, vn, "ole_misc:rot%08lX,dde%08lX", H(h1), H(h2));
        break;
    }
    case 2: { /* CLIPFORMAT_UserSize/Marshal/Unmarshal/Free */
        static const DWORD kCtx[3] = { MSHCTX_INPROC, MSHCTX_LOCAL, MSHCTX_DIFFERENTMACHINE };
        DWORD ctx = kCtx[a % 3u];
        USER_MARSHAL_CB umcb;
        MIDL_STUB_MESSAGE sm;
        RPC_MESSAGE rm;
        ULONG start = b & 7u;
        CLIPFORMAT cf = (c % 3u == 0u) ? CF_TEXT : ((c % 3u == 1u) ? CF_UNICODETEXT : D2.reg_cf);
        ULONG sz, wdelta = 0, udelta = 0;
        int eq = 0, untouched = 1;
        if (!p_CLIPFORMAT_UserSize || !p_CLIPFORMAT_UserMarshal || !p_CLIPFORMAT_UserUnmarshal || !p_CLIPFORMAT_UserFree) {
            snprintf(v, vn, "ole_cf:noexp");
            break;
        }
        d2_init_umcb(&umcb, &sm, &rm, NULL, NULL, 0, ctx, USER_MARSHAL_CB_BUFFER_SIZE);
        sz = p_CLIPFORMAT_UserSize(&umcb.Flags, start, &cf);
        if (sz >= start && sz <= 512u) {
            union { uint64_t a; unsigned char b[520]; } ubuf;
            unsigned char *buf = ubuf.b;
            unsigned char *end, *uend;
            CLIPFORMAT cf2 = 0;
            memset(buf, 0xCC, sizeof(ubuf.b));
            d2_init_umcb(&umcb, &sm, &rm, buf, buf + start, sz, ctx, USER_MARSHAL_CB_MARSHALL);
            end = p_CLIPFORMAT_UserMarshal(&umcb.Flags, buf + start, &cf);
            wdelta = (ULONG)(end - buf);
            for (ULONG i = wdelta; i < sz; i++) {
                if (buf[i] != 0xCC) { untouched = 0; break; }
            }
            d2_init_umcb(&umcb, &sm, &rm, buf, buf + start, sz, ctx, USER_MARSHAL_CB_UNMARSHALL);
            uend = p_CLIPFORMAT_UserUnmarshal(&umcb.Flags, buf + start, &cf2);
            udelta = (ULONG)(uend - buf);
            eq = (cf2 == cf) ? 1 : 0;
            d2_init_umcb(&umcb, &sm, &rm, NULL, NULL, 0, ctx, USER_MARSHAL_CB_FREE);
            p_CLIPFORMAT_UserFree(&umcb.Flags, &cf2);
        }
        snprintf(v, vn, "ole_cf:c%u,s%lu,t%u:sz%lu,w%lu,u%lu,eq%d,ut%d",
                 a % 3u, H(start), c % 3u, H(sz), H(wdelta), H(udelta), eq, untouched);
        break;
    }
    case 3: { /* HGLOBAL_UserSize/Marshal/Unmarshal/Free */
        static const DWORD kCtx[3] = { MSHCTX_INPROC, MSHCTX_LOCAL, MSHCTX_DIFFERENTMACHINE };
        DWORD ctx = kCtx[a % 3u];
        USER_MARSHAL_CB umcb;
        MIDL_STUB_MESSAGE sm;
        RPC_MESSAGE rm;
        int is_null = (b & 1u) ? 1 : 0;
        SIZE_T req = 1u + (c % 24u);
        HGLOBAL hg = NULL;
        ULONG sz = 0, actual = 0, wdelta = 0, udelta = 0;
        int match = 0;
        if (!p_HGLOBAL_UserSize || !p_HGLOBAL_UserMarshal || !p_HGLOBAL_UserUnmarshal || !p_HGLOBAL_UserFree) {
            snprintf(v, vn, "ole_hg:noexp");
            break;
        }
        if (!is_null) {
            hg = GlobalAlloc(GMEM_MOVEABLE, req);
            if (hg) {
                unsigned char *p = (unsigned char *)GlobalLock(hg);
                if (p) {
                    for (SIZE_T i = 0; i < req; i++) p[i] = (unsigned char)(0x40u + ((i + c) & 0x3Fu));
                    GlobalUnlock(hg);
                }
                actual = (ULONG)GlobalSize(hg);
            }
        }
        d2_init_umcb(&umcb, &sm, &rm, NULL, NULL, 0, ctx, USER_MARSHAL_CB_BUFFER_SIZE);
        sz = p_HGLOBAL_UserSize(&umcb.Flags, 0, &hg);
        if (sz <= 512u) {
            union { uint64_t a; unsigned char b[528]; } uwire;
            unsigned char *wire = uwire.b;
            unsigned char *end, *uend;
            HGLOBAL hg2 = NULL;
            memset(wire, 0xCC, sizeof(uwire.b));
            d2_init_umcb(&umcb, &sm, &rm, wire, wire, sz, ctx, USER_MARSHAL_CB_MARSHALL);
            end = p_HGLOBAL_UserMarshal(&umcb.Flags, wire, &hg);
            wdelta = (ULONG)(end - wire);
            d2_init_umcb(&umcb, &sm, &rm, wire, wire, sz, ctx, USER_MARSHAL_CB_UNMARSHALL);
            uend = p_HGLOBAL_UserUnmarshal(&umcb.Flags, wire, &hg2);
            udelta = (ULONG)(uend - wire);
            if (is_null) {
                match = (hg2 == NULL) ? 1 : 0;
            } else if (hg2) {
                unsigned char *p1 = (unsigned char *)GlobalLock(hg);
                unsigned char *p2 = (unsigned char *)GlobalLock(hg2);
                if (p1 && p2 && memcmp(p1, p2, req) == 0) match = 1;
                if (p1) GlobalUnlock(hg);
                if (p2) GlobalUnlock(hg2);
            }
            if (hg2 && hg2 != hg) {
                d2_init_umcb(&umcb, &sm, &rm, NULL, NULL, 0, ctx, USER_MARSHAL_CB_FREE);
                p_HGLOBAL_UserFree(&umcb.Flags, &hg2);
            }
        }
        if (hg) GlobalFree(hg);
        /* Subtract GlobalSize(hg) only for non-inproc (payload-bearing) contexts so heap granularity cannot flake */
        if (a % 3u == 0u) {
            snprintf(v, vn, "ole_hg:c0,n%d:sz%lu,w%lu,u%lu,m%d", is_null, H(sz), H(wdelta), H(udelta), match);
        } else {
            snprintf(v, vn, "ole_hg:c%u,n%d:ov%ld,wo%ld,uo%ld,m%d",
                     a % 3u, is_null, (long)(sz - actual), (long)(wdelta - actual), (long)(udelta - actual), match);
        }
        break;
    }
    case 4: { /* comctl32 #383 DoReaderMode — non-blocking invalid-arg paths ONLY + CBT guard */
        uint32_t kind = a % 5u;
        DWORD e = 0;
        if (!p_DoReaderMode) { snprintf(v, vn, "cc_rm:noexp"); break; }
        cbt_arm();
        SetLastError(0);
        if (kind == 0u) {
            p_DoReaderMode(NULL);
        } else if (kind == 1u) {
            SW97_READERMODEINFO ri;
            memset(&ri, 0, sizeof(ri));
            ri.cbSize = (b & 1u) ? 0u : 4u;
            p_DoReaderMode(&ri);
        } else if (kind == 2u) {
            SW97_READERMODEINFO ri;
            RECT rc = { 0, 0, 32, 32 };
            memset(&ri, 0, sizeof(ri));
            ri.cbSize = sizeof(ri);
            ri.hwnd = NULL;
            ri.prc = &rc;
            ri.pfnScroll = (void *)d2_dummy_scroll;
            p_DoReaderMode(&ri);
        } else if (kind == 3u) {
            SW97_READERMODEINFO ri;
            RECT rc = { 0, 0, 32, 32 };
            memset(&ri, 0, sizeof(ri));
            ri.cbSize = sizeof(ri);
            ri.hwnd = D2.h1;
            ri.prc = &rc;
            ri.pfnScroll = NULL;
            p_DoReaderMode(&ri);
        } else {
            SW97_READERMODEINFO ri;
            RECT rc = { 0, 0, 32, 32 };
            memset(&ri, 0, sizeof(ri));
            ri.cbSize = sizeof(ri);
            ri.hwnd = (HWND)(uintptr_t)0x00123456u;
            ri.prc = &rc;
            ri.pfnScroll = (void *)d2_dummy_scroll;
            p_DoReaderMode(&ri);
        }
        e = GetLastError();
        cbt_disarm();
        snprintf(v, vn, "cc_rm%u:e%lu,blk%ld", kind, H(e), (long)g_cbt_blocked);
        break;
    }
    case 5: { /* comctl32 #389 SHGetProcessDword */
        static const LONG kIdx[5] = { -4, 0, -8, 4, 999 };
        DWORD pid = (a % 3u == 0u) ? 0u : ((a % 3u == 1u) ? GetCurrentProcessId() : 0x7FFFFFFEu);
        LONG idx = kIdx[b % 5u];
        DWORD res, self_hinst = (DWORD)(uintptr_t)GetModuleHandleW(NULL);
        if (!p_SHGetProcessDword) { snprintf(v, vn, "cc_gpd:noexp"); break; }
        res = p_SHGetProcessDword(pid, idx);
        if (idx == -4 && (a % 3u != 2u))
            snprintf(v, vn, "cc_gpd:p%u,i%ld:eq%d", a % 3u, (long)idx, res == self_hinst ? 1 : 0);
        else
            snprintf(v, vn, "cc_gpd:p%u,i%ld:nz%d", a % 3u, (long)idx, res != 0u ? 1 : 0);
        break;
    }
    case 6: { /* dwmapi #136/#137 DwmpAllocateSecurityDescriptor / FreeSecurityDescriptor */
        void *sd = NULL;
        HRESULT h1, h2, h3 = E_NOTIMPL, h4;
        int valid = 0;
        if (!p_DwmpAllocateSecurityDescriptor || !p_DwmpFreeSecurityDescriptor) { snprintf(v, vn, "dwm_sd:noexp"); break; }
        h1 = p_DwmpAllocateSecurityDescriptor(0, NULL);
        h2 = p_DwmpAllocateSecurityDescriptor(a & 1u, &sd);
        if (SUCCEEDED(h2) && sd) {
            valid = (p_IsValidSecurityDescriptor && p_IsValidSecurityDescriptor(sd)) ? 1 : 0;
            h3 = p_DwmpFreeSecurityDescriptor(sd);
        }
        h4 = p_DwmpFreeSecurityDescriptor(NULL);
        snprintf(v, vn, "dwm_sd:%08lX,%08lX(v%d,f%08lX),fn%08lX", H(h1), H(h2), valid, H(h3), H(h4));
        break;
    }
    case 7: { /* dwmapi #112 DwmpSetGraphicsStreamTransformHint + DwmGetGraphicsStreamTransformHint */
        SW97_MIL_MATRIX m_in = { 2.0, 0.5, -0.5, 2.0, (double)(a & 15u), (double)(b & 15u) };
        SW97_MIL_MATRIX m_out;
        SW97_MIL_MATRIX ident = { 1.0, 0.0, 0.0, 1.0, 0.0, 0.0 };
        HRESULT h1, h2, h3, h4;
        int eq = 0;
        if (!p_DwmpSetGraphicsStreamTransformHint || !p_DwmGetGraphicsStreamTransformHint) {
            snprintf(v, vn, "dwm_xf:noexp");
            break;
        }
        memset(&m_out, 0, sizeof(m_out));
        h1 = p_DwmpSetGraphicsStreamTransformHint(1u + (c & 3u), &m_in);
        h2 = p_DwmpSetGraphicsStreamTransformHint(0u, NULL);
        h3 = p_DwmpSetGraphicsStreamTransformHint(0u, &m_in);
        h4 = p_DwmGetGraphicsStreamTransformHint(0u, &m_out);
        if (SUCCEEDED(h3) && SUCCEEDED(h4) && m_out.S_11 == m_in.S_11 && m_out.DX == m_in.DX && m_out.DY == m_in.DY)
            eq = 1;
        p_DwmpSetGraphicsStreamTransformHint(0u, &ident);
        snprintf(v, vn, "dwm_xf:%08lX,%08lX,%08lX,%08lX,eq%d", H(h1), H(h2), H(h3), H(h4), eq);
        break;
    }
    case 8: { /* dwmapi #114 QueryThumbnailType + #118/#119/#120 Assessment* */
        uint32_t kind = a & 1u;
        if (kind == 0u) {
            DWORD tt = 99, tt1 = 99, tt2 = 99;
            HRESULT h1, h2, h3, hr = E_FAIL, hq = E_FAIL, hu = E_FAIL, hq2 = E_FAIL;
            HANDLE th = NULL;
            if (!p_DwmpQueryThumbnailType) { snprintf(v, vn, "dwm_th:noexp"); break; }
            h1 = p_DwmpQueryThumbnailType(NULL, NULL);
            h2 = p_DwmpQueryThumbnailType(NULL, &tt);
            h3 = p_DwmpQueryThumbnailType((HANDLE)(uintptr_t)0xdeadbeefu, &tt);
            if (D2.h1 && D2.h2 && p_DwmRegisterThumbnail && p_DwmUnregisterThumbnail) {
                hr = p_DwmRegisterThumbnail(D2.h1, D2.h2, &th);
                if (SUCCEEDED(hr) && th) {
                    hq = p_DwmpQueryThumbnailType(th, &tt1);
                    hu = p_DwmUnregisterThumbnail(th);
                    hq2 = p_DwmpQueryThumbnailType(th, &tt2);
                }
            }
            snprintf(v, vn, "dwm_th:%08lX,%08lX,%08lX|r%08lX,q%08lX(t%lu),u%08lX,q2%08lX(t%lu)",
                     H(h1), H(h2), H(h3), H(hr), H(hq), H(tt1), H(hu), H(hq2), H(tt2));
        } else {
            DWORD val = 0, use = 0, want = 1u + (b & 63u);
            HRESULT h1, h2, h3, h4, h5;
            if (!p_DwmpGetAssessment || !p_DwmpGetAssessmentUsage || !p_DwmpSetAssessmentUsage) {
                snprintf(v, vn, "dwm_as:noexp");
                break;
            }
            h1 = p_DwmpGetAssessment(NULL);
            h2 = p_DwmpGetAssessment(&val);
            h3 = p_DwmpGetAssessmentUsage(NULL);
            h4 = p_DwmpSetAssessmentUsage(want);
            h5 = p_DwmpGetAssessmentUsage(&use);
            p_DwmpSetAssessmentUsage(0);
            snprintf(v, vn, "dwm_as:%08lX,%08lX(gt0=%d),%08lX,%08lX,%08lX(eq%d)",
                     H(h1), H(h2), val > 0u ? 1 : 0, H(h3), H(h4), H(h5), use == want ? 1 : 0);
        }
        break;
    }
    case 9: { /* ntdll!ApiSetQueryApiSetPresenceEx (*in_schema / *present zeroing + probes) */
        static const WCHAR *const kNames[7] = {
            L"kernel32", L"foo", L"foo.dll", L"",
            L"api-ms-win-core-console-l1-1-0",
            L"api-ms-win-sw97-nonexistent-l1-1-0",
            L"ext-ms-win-sw97-nonexistent-l1-1-0"
        };
        uint32_t mode = a % 11u;
        BOOLEAN ins = 0xAA, pres = 0xBB;
        LONG st;
        if (!p_ApiSetQueryApiSetPresenceEx) { snprintf(v, vn, "apiset:noexp"); break; }
        if (mode < 7u) {
            SW97_USTR u;
            d2_init_ustr(&u, kNames[mode]);
            st = p_ApiSetQueryApiSetPresenceEx(&u, &ins, &pres);
            snprintf(v, vn, "apiset:n%u:%08lX,i%u,p%u", mode, H(st), (unsigned)ins, (unsigned)pres);
        } else if (mode == 7u) {
            WCHAR w[] = L"api-ms-win-core-console-l1-1-0";
            SW97_USTR uodd = { 3, 4, w };
            st = p_ApiSetQueryApiSetPresenceEx(&uodd, &ins, &pres);
            snprintf(v, vn, "apiset:odd:%08lX,i%u,p%u", H(st), (unsigned)ins, (unsigned)pres);
        } else if (mode == 8u) {
            st = p_ApiSetQueryApiSetPresenceEx(NULL, &ins, &pres);
            snprintf(v, vn, "apiset:null:%08lX,i%u,p%u", H(st), (unsigned)ins, (unsigned)pres);
        } else if (mode == 9u) {
            SW97_USTR u;
            d2_init_ustr(&u, L"foo");
            st = p_ApiSetQueryApiSetPresenceEx(&u, (b & 1u) ? NULL : &ins, (b & 1u) ? &pres : NULL);
            snprintf(v, vn, "apiset:nout%u:%08lX,i%u,p%u", b & 1u, H(st), (unsigned)ins, (unsigned)pres);
        } else {
            SW97_USTR u;
            d2_init_ustr(&u, L"foo");
            if ((b % 3u) == 0u) st = p_ApiSetQueryApiSetPresenceEx(&u, (BOOLEAN *)g_ro_page, &pres);
            else if ((b % 3u) == 1u) st = p_ApiSetQueryApiSetPresenceEx(&u, &ins, (BOOLEAN *)g_ro_page);
            else st = p_ApiSetQueryApiSetPresenceEx((const SW97_USTR *)g_noaccess, &ins, &pres);
            snprintf(v, vn, "apiset:prb%u:%08lX,i%u,p%u", b % 3u, H(st), (unsigned)ins, (unsigned)pres);
        }
        break;
    }
    }
}

static void fuzz_s97_ole_comctl_dwm(void)
{
    const uint64_t seed = 0x97024F4C45434302ULL;
    HMODULE mole = LoadLibraryA("ole32.dll");
    HMODULE mcc  = LoadLibraryA("comctl32.dll");
    HMODULE mdwm = LoadLibraryA("dwmapi.dll");
    HMODULE madv = LoadLibraryA("advapi32.dll");
    HMODULE mnt  = GetModuleHandleW(L"ntdll.dll");
    int ok;

    memset(&D2, 0, sizeof(D2));

    LOAD(mole, CoInitializeEx); LOAD(mole, CoUninitialize);
    LOAD(mole, CreateILockBytesOnHGlobal); LOAD(mole, StgCreateDocfileOnILockBytes);
    LOAD(mole, PropVariantClear);
    LOAD(mole, ReadStorageProperties); LOAD(mole, WriteStorageProperties);
    LOAD(mole, CleanROTForApartment); LOAD(mole, CoHandlePriorityEventsFromMessagePump);
    LOAD(mole, CheckInitDde);
    LOAD(mole, CLIPFORMAT_UserSize); LOAD(mole, CLIPFORMAT_UserMarshal);
    LOAD(mole, CLIPFORMAT_UserUnmarshal); LOAD(mole, CLIPFORMAT_UserFree);
    LOAD(mole, HGLOBAL_UserSize); LOAD(mole, HGLOBAL_UserMarshal);
    LOAD(mole, HGLOBAL_UserUnmarshal); LOAD(mole, HGLOBAL_UserFree);

    LOAD_ORD(mcc, 383, DoReaderMode);
    LOAD_ORD(mcc, 389, SHGetProcessDword);

    LOAD_ORD(mdwm, 136, DwmpAllocateSecurityDescriptor);
    LOAD_ORD(mdwm, 137, DwmpFreeSecurityDescriptor);
    LOAD_ORD(mdwm, 112, DwmpSetGraphicsStreamTransformHint);
    LOAD(mdwm, DwmGetGraphicsStreamTransformHint);
    LOAD(mdwm, DwmRegisterThumbnail);
    LOAD(mdwm, DwmUnregisterThumbnail);
    LOAD_ORD(mdwm, 114, DwmpQueryThumbnailType);
    LOAD_ORD(mdwm, 118, DwmpGetAssessment);
    LOAD_ORD(mdwm, 119, DwmpGetAssessmentUsage);
    LOAD_ORD(mdwm, 120, DwmpSetAssessmentUsage);

    LOAD(madv, IsValidSecurityDescriptor);
    LOAD(mnt, ApiSetQueryApiSetPresenceEx);

    if (p_CoInitializeEx && SUCCEEDED(p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) D2.com_inited = 1;
    if (p_CreateILockBytesOnHGlobal && p_StgCreateDocfileOnILockBytes) {
        if (SUCCEEDED(p_CreateILockBytesOnHGlobal(NULL, TRUE, &D2.lb)) && D2.lb) {
            p_StgCreateDocfileOnILockBytes(D2.lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &D2.stg);
        }
    }
    if (p_RegisterClipboardFormatA) D2.reg_cf = (CLIPFORMAT)p_RegisterClipboardFormatA("SW97ClipFmt");
    if (p_RegisterClassExW && p_CreateWindowExW) {
        WNDCLASSEXW wc;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = hidden_wndproc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SW97D2Host";
        p_RegisterClassExW(&wc);
        D2.h1 = p_CreateWindowExW(0, L"SW97D2Host", L"d2_1", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
        D2.h2 = p_CreateWindowExW(0, L"SW97D2Host", L"d2_2", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    }

    ok = (mole != NULL || mcc != NULL || mdwm != NULL || mnt != NULL);
    run_domain("s97_ole_comctl_dwm", seed, 10, ok, "nodll", d2_step);

    if (D2.h1 && p_DestroyWindow) p_DestroyWindow(D2.h1);
    if (D2.h2 && p_DestroyWindow) p_DestroyWindow(D2.h2);
    if (p_UnregisterClassW) p_UnregisterClassW(L"SW97D2Host", GetModuleHandleW(NULL));
    if (D2.stg) IStorage_Release(D2.stg);
    if (D2.lb) ILockBytes_Release(D2.lb);
    if (D2.com_inited && p_CoUninitialize) p_CoUninitialize();
}

/* =========================================================================
 * Domain 3: fuzz.s97_netapi_cm_twin (200 steps)
 *   netapi32 (local/invalid only — zero remote SMB timeouts!) +
 *   coremessaging (CoreUICall* CDECL + config/test/svchost) +
 *   twinapi.appcore (ValidateSystemShutdown + Bi* + Psm*).
 * ========================================================================= */
static LONG  (WINAPI *p_I_NetDatabaseRedo)(LPCWSTR, LPCWSTR, LPVOID, LPVOID, LPVOID, DWORD, LPVOID);
static DWORD (WINAPI *p_I_NetDfsCreateExitPoint)(LPCWSTR, LPVOID, LPCWSTR, DWORD, DWORD, LPVOID);
static DWORD (WINAPI *p_I_NetDfsCreateLocalPartition)(LPCWSTR, LPCWSTR, LPVOID, LPCWSTR, LPCWSTR, LPVOID, DWORD);
static DWORD (WINAPI *p_I_NetDfsDeleteExitPoint)(LPCWSTR, LPVOID, LPCWSTR, DWORD);
static DWORD (WINAPI *p_I_NetDfsDeleteLocalPartition)(LPCWSTR, LPVOID, LPCWSTR);
static DWORD (WINAPI *p_I_NetDfsModifyPrefix)(LPCWSTR, LPVOID, LPCWSTR);
static DWORD (WINAPI *p_I_NetDfsSetLocalVolumeState)(LPCWSTR, LPVOID, LPCWSTR, DWORD);
static DWORD (WINAPI *p_I_NetDfsSetServerInfo)(LPCWSTR, LPVOID, LPCWSTR);
static LONG  (WINAPI *p_I_NetLogonSamLogoff)(LPCWSTR, LPCWSTR, LPVOID, LPVOID, DWORD, LPVOID);
static DWORD (WINAPI *p_I_NetLogonUasLogoff)(LPCWSTR, LPCWSTR, LPVOID);
static DWORD (WINAPI *p_I_NetLogonUasLogon)(LPCWSTR, LPCWSTR, LPVOID);
static LONG  (WINAPI *p_I_NetServerAuthenticate)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID);
static LONG  (WINAPI *p_I_NetServerAuthenticate2)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID, LPDWORD);
static LONG  (WINAPI *p_I_NetServerPasswordSet)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID, LPVOID);
static LONG  (WINAPI *p_I_NetServerReqChallenge)(LPCWSTR, LPCWSTR, LPVOID, LPVOID);
static DWORD (WINAPI *p_NetRplClose)(LPVOID);
static DWORD (WINAPI *p_NetRplSetSecurity)(LPVOID, LPCWSTR, DWORD, DWORD);
static DWORD (WINAPI *p_NetRplAdapterDel)(LPVOID, LPCWSTR);
static DWORD (WINAPI *p_NetRplBootDel)(LPVOID, LPCWSTR, LPCWSTR);
static DWORD (WINAPI *p_NetRplConfigDel)(LPVOID, LPCWSTR);
static DWORD (WINAPI *p_NetRplProfileClone)(LPVOID, LPCWSTR, LPCWSTR, LPCWSTR);
static DWORD (WINAPI *p_NetRplProfileDel)(LPVOID, LPCWSTR);
static DWORD (WINAPI *p_NetRplVendorDel)(LPVOID, LPCWSTR);
static DWORD (WINAPI *p_NetRplWkstaClone)(LPVOID, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
static DWORD (WINAPI *p_NetRplWkstaDel)(LPVOID, LPCWSTR);
static DWORD (WINAPI *p_RxNetAccessDel)(LPCWSTR, LPCWSTR);
static DWORD (WINAPI *p_RxNetUserPasswordSet)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);

typedef HRESULT (__cdecl *SW97_CM_CALL)(void *, int, int);
static SW97_CM_CALL p_cm_calls[8];
static HRESULT (WINAPI *p_CoreUIConfigureUserIntegration)(DWORD);
static HRESULT (WINAPI *p_CoreUIInitializeTestService)(void *, void *, void *);
static HRESULT (WINAPI *p_CoreUIRouteToTestRegistrar)(void *, void *);
static void    (WINAPI *p_SvchostPushServiceGlobals)(void *);

static HRESULT (WINAPI *p_ValidateSystemShutdown)(DWORD);
static DWORD   (WINAPI *p_BiGetCancellationTimeoutInMs)(DWORD *);
static LONG    (WINAPI *p_BiIsApplicationTerminateSensitive)(const WCHAR *, BOOLEAN *);
static LONG    (WINAPI *p_BiPtCreateEvent)(GUID *, DWORD, void *);
static LONG    (WINAPI *p_BiPtDeleteEvent)(const GUID *);
static LONG    (WINAPI *p_BiQueryWorkItemForUser)(void *, const GUID *, void **);
static LONG    (WINAPI *p_PsmQueryCurrentAppState)(HANDLE, DWORD *);
static LONG    (WINAPI *p_PsmIsProcessInApplication)(HANDLE, const WCHAR *, BOOLEAN *);
static LONG    (WINAPI *p_PsmTimerInitialize)(void **);
static LONG    (WINAPI *p_PsmTimerStart)(void *, uint64_t);
static LONG    (WINAPI *p_PsmTimerElapsedResourceTimeGet)(void *, uint64_t *);
static LONG    (WINAPI *p_PsmTimerRemainingResourceTimeGet)(void *, uint64_t *);
static LONG    (WINAPI *p_PsmTimerCleanup)(void *);

static DWORD g_cm_static_host[64];

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const GUID kUid = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    (void)c; (void)d;

    switch (op) {
    case 0: { /* I_NetDatabaseRedo (local/invalid args only) */
        BYTE auth[12] = { 1 }, rauth[12] = { 0x55 }, logent[8] = { 2 };
        void *retbuf = (void *)(uintptr_t)0xdeadbeefu;
        LONG st;
        uint32_t mode = a % 4u;
        if (!p_I_NetDatabaseRedo) { snprintf(v, vn, "na_redo:noexp"); break; }
        if (mode == 0u) st = p_I_NetDatabaseRedo(NULL, L"SW97PC", auth, rauth, logent, sizeof(logent), NULL);
        else if (mode == 1u) st = p_I_NetDatabaseRedo(NULL, L"SW97PC", auth, rauth, logent, sizeof(logent), g_ro_page);
        else if (mode == 2u) st = p_I_NetDatabaseRedo(NULL, NULL, auth, rauth, logent, sizeof(logent), &retbuf);
        else st = p_I_NetDatabaseRedo(NULL, L"SW97PC", auth, rauth, logent, sizeof(logent), &retbuf);
        snprintf(v, vn, "na_redo%u:%08lX,rz%d,az%d", mode, H(st), retbuf == NULL ? 1 : 0, rauth[0] == 0 ? 1 : 0);
        break;
    }
    case 1: { /* I_NetDfs* group 1 */
        WCHAR spfx[32];
        GUID g = kUid;
        DWORD rc;
        uint32_t fn = a % 4u, sub = b % 3u;
        memset(spfx, 0, sizeof(spfx));
        if (fn == 0u) {
            if (!p_I_NetDfsCreateExitPoint) { snprintf(v, vn, "na_dfs1:0:noexp"); break; }
            if (sub == 0u) rc = p_I_NetDfsCreateExitPoint(NULL, &g, NULL, 1, 32, spfx);
            else if (sub == 1u) rc = p_I_NetDfsCreateExitPoint(NULL, &g, L"\\pfx", 1, 32, g_ro_page);
            else rc = p_I_NetDfsCreateExitPoint(NULL, &g, L"\\pfx", 1, 32, spfx);
        } else if (fn == 1u) {
            if (!p_I_NetDfsCreateLocalPartition) { snprintf(v, vn, "na_dfs1:1:noexp"); break; }
            if (sub == 0u) rc = p_I_NetDfsCreateLocalPartition(NULL, NULL, &g, L"\\pfx", NULL, NULL, 0);
            else if (sub == 1u) rc = p_I_NetDfsCreateLocalPartition(NULL, L"sh", g_noaccess, L"\\pfx", NULL, NULL, 0);
            else rc = p_I_NetDfsCreateLocalPartition(NULL, L"sh", &g, L"\\pfx", L"sh", NULL, 0);
        } else if (fn == 2u) {
            if (!p_I_NetDfsDeleteExitPoint) { snprintf(v, vn, "na_dfs1:2:noexp"); break; }
            rc = p_I_NetDfsDeleteExitPoint(NULL, (sub == 0u) ? NULL : &g, L"\\pfx", 1);
        } else {
            if (!p_I_NetDfsDeleteLocalPartition) { snprintf(v, vn, "na_dfs1:3:noexp"); break; }
            rc = p_I_NetDfsDeleteLocalPartition(NULL, &g, (sub == 0u) ? L"" : L"\\pfx");
        }
        snprintf(v, vn, "na_dfs1:%u,%u:rc%lu", fn, sub, H(rc));
        break;
    }
    case 2: { /* I_NetDfs* group 2 */
        GUID g = kUid;
        DWORD rc;
        uint32_t fn = a % 3u, sub = b & 1u;
        if (fn == 0u) {
            if (!p_I_NetDfsModifyPrefix) { snprintf(v, vn, "na_dfs2:0:noexp"); break; }
            rc = p_I_NetDfsModifyPrefix(NULL, sub ? &g : g_noaccess, L"\\pfx");
        } else if (fn == 1u) {
            if (!p_I_NetDfsSetLocalVolumeState) { snprintf(v, vn, "na_dfs2:1:noexp"); break; }
            rc = p_I_NetDfsSetLocalVolumeState(NULL, &g, L"\\pfx", sub ? 1u : 0u);
        } else {
            if (!p_I_NetDfsSetServerInfo) { snprintf(v, vn, "na_dfs2:2:noexp"); break; }
            rc = p_I_NetDfsSetServerInfo(NULL, &g, sub ? L"\\pfx" : NULL);
        }
        snprintf(v, vn, "na_dfs2:%u,%u:rc%lu", fn, sub, H(rc));
        break;
    }
    case 3: { /* I_NetLogon* & I_NetServer* (local NULL server only) */
        BYTE a12[12] = { 1 }, ra12[12] = { 0xCC }, c8[8] = { 2 }, s8[8] = { 0xDD }, pw16[16] = { 3 };
        DWORD neg = 0, rc = 0;
        LONG st = 0;
        uint32_t fn = a % 7u, sub = b % 3u;
        if (fn == 0u) {
            if (!p_I_NetLogonSamLogoff) { snprintf(v, vn, "na_lg:0:noexp"); break; }
            if (sub == 0u) st = p_I_NetLogonSamLogoff(NULL, NULL, a12, ra12, 2, c8);
            else if (sub == 1u) st = p_I_NetLogonSamLogoff(NULL, L"PC1", a12, ra12, 99, c8);
            else st = p_I_NetLogonSamLogoff(NULL, L"PC1", a12, ra12, 2, c8);
            snprintf(v, vn, "na_lg0,%u:%08lX,az%d", sub, H(st), ra12[0] == 0 ? 1 : 0);
        } else if (fn == 1u) {
            if (!p_I_NetLogonUasLogoff) { snprintf(v, vn, "na_lg:1:noexp"); break; }
            rc = p_I_NetLogonUasLogoff(NULL, sub ? L"sw97u" : NULL, (LPVOID)L"WK");
            snprintf(v, vn, "na_lg1,%u:rc%lu", sub, H(rc));
        } else if (fn == 2u) {
            if (!p_I_NetLogonUasLogon) { snprintf(v, vn, "na_lg:2:noexp"); break; }
            rc = p_I_NetLogonUasLogon(NULL, L"sw97u", sub ? (LPVOID)L"WK" : NULL);
            snprintf(v, vn, "na_lg2,%u:rc%lu", sub, H(rc));
        } else if (fn == 3u) {
            if (!p_I_NetServerAuthenticate) { snprintf(v, vn, "na_lg:3:noexp"); break; }
            if (sub == 0u) st = p_I_NetServerAuthenticate(NULL, L"PC1$", 99, L"PC1", c8, s8);
            else if (sub == 1u) st = p_I_NetServerAuthenticate(NULL, L"PC1$", 2, L"PC1", c8, g_ro_page);
            else st = p_I_NetServerAuthenticate(NULL, L"PC1$", 2, L"PC1", c8, s8);
            snprintf(v, vn, "na_lg3,%u:%08lX,sz%d", sub, H(st), s8[0] == 0 ? 1 : 0);
        } else if (fn == 4u) {
            if (!p_I_NetServerAuthenticate2) { snprintf(v, vn, "na_lg:4:noexp"); break; }
            if (sub == 0u) st = p_I_NetServerAuthenticate2(NULL, L"PC1$", 2, L"PC1", c8, s8, NULL);
            else if (sub == 1u) st = p_I_NetServerAuthenticate2(NULL, L"PC1$", 2, L"PC1", c8, s8, (LPDWORD)g_ro_page);
            else st = p_I_NetServerAuthenticate2(NULL, L"PC1$", 2, L"PC1", c8, s8, &neg);
            snprintf(v, vn, "na_lg4,%u:%08lX", sub, H(st));
        } else if (fn == 5u) {
            if (!p_I_NetServerPasswordSet) { snprintf(v, vn, "na_lg:5:noexp"); break; }
            st = p_I_NetServerPasswordSet(NULL, L"PC1$", 2, L"PC1", a12, ra12, sub ? pw16 : NULL);
            snprintf(v, vn, "na_lg5,%u:%08lX,az%d", sub, H(st), ra12[0] == 0 ? 1 : 0);
        } else {
            if (!p_I_NetServerReqChallenge) { snprintf(v, vn, "na_lg:6:noexp"); break; }
            st = p_I_NetServerReqChallenge(NULL, L"PC1", sub ? c8 : NULL, s8);
            snprintf(v, vn, "na_lg6,%u:%08lX,sz%d", sub, H(st), s8[0] == 0 ? 1 : 0);
        }
        break;
    }
    case 4: { /* NetRpl* */
        void *dh = (b & 1u) ? (void *)(uintptr_t)0x1234u : NULL;
        DWORD rc = 0;
        uint32_t fn = a % 10u;
        int has = 1;
        switch (fn) {
        case 0: if (p_NetRplClose) rc = p_NetRplClose(dh); else has = 0; break;
        case 1: if (p_NetRplSetSecurity) rc = p_NetRplSetSecurity(dh, (b & 2u) ? L"n" : (LPCWSTR)g_noaccess, 0, 0); else has = 0; break;
        case 2: if (p_NetRplAdapterDel) rc = p_NetRplAdapterDel(dh, (b & 2u) ? L"a" : NULL); else has = 0; break;
        case 3: if (p_NetRplBootDel) rc = p_NetRplBootDel(dh, L"b", (b & 2u) ? L"v" : NULL); else has = 0; break;
        case 4: if (p_NetRplConfigDel) rc = p_NetRplConfigDel(dh, (b & 2u) ? L"c" : NULL); else has = 0; break;
        case 5: if (p_NetRplProfileClone) rc = p_NetRplProfileClone(dh, L"s", (b & 2u) ? L"d" : NULL, L"c"); else has = 0; break;
        case 6: if (p_NetRplProfileDel) rc = p_NetRplProfileDel(dh, (b & 2u) ? L"p" : NULL); else has = 0; break;
        case 7: if (p_NetRplVendorDel) rc = p_NetRplVendorDel(dh, (b & 2u) ? L"v" : NULL); else has = 0; break;
        case 8: if (p_NetRplWkstaClone) rc = p_NetRplWkstaClone(dh, (b & 2u) ? L"s" : NULL, L"d", L"c", L"a", 0); else has = 0; break;
        default: if (p_NetRplWkstaDel) rc = p_NetRplWkstaDel(dh, (b & 2u) ? L"w" : NULL); else has = 0; break;
        }
        if (!has) snprintf(v, vn, "na_rpl%u:noexp", fn);
        else snprintf(v, vn, "na_rpl%u,%u:rc%lu", fn, b & 3u, H(rc));
        break;
    }
    case 5: { /* RxNetAccessDel + RxNetUserPasswordSet (local only) */
        DWORD rc;
        uint32_t sub = b % 3u;
        if (a & 1u) {
            if (!p_RxNetAccessDel) { snprintf(v, vn, "na_rx:del:noexp"); break; }
            if (sub == 0u) rc = p_RxNetAccessDel(NULL, NULL);
            else if (sub == 1u) rc = p_RxNetAccessDel(NULL, (LPCWSTR)g_noaccess);
            else rc = p_RxNetAccessDel(NULL, L"C:\\sw97_test");
            snprintf(v, vn, "na_rx:del%u:rc%lu", sub, H(rc));
        } else {
            if (!p_RxNetUserPasswordSet) { snprintf(v, vn, "na_rx:pwd:noexp"); break; }
            if (sub == 0u) rc = p_RxNetUserPasswordSet(NULL, NULL, L"o", L"n");
            else if (sub == 1u) rc = p_RxNetUserPasswordSet(NULL, (LPCWSTR)g_noaccess, L"o", L"n");
            else rc = p_RxNetUserPasswordSet(NULL, L"sw97_no_such_user_xyz", L"o", L"n");
            snprintf(v, vn, "na_rx:pwd%u:rc%lu", sub, H(rc));
        }
        break;
    }
    case 6: { /* coremessaging CoreUICall* (CDECL) */
        uint32_t idx = a & 7u, mode = b % 3u;
        void *arg = (mode == 0u) ? NULL : ((mode == 1u) ? g_noaccess : (void *)g_cm_static_host);
        HRESULT hr;
        if (!p_cm_calls[idx]) { snprintf(v, vn, "cm_call%u:noexp", idx); break; }
        hr = p_cm_calls[idx](arg, 1, 2);
        snprintf(v, vn, "cm_call%u,%u:%08lX", idx, mode, H(hr));
        break;
    }
    case 7: { /* CoreUIConfigureUserIntegration, CoreUIInitializeTestService, CoreUIRouteToTestRegistrar, SvchostPushServiceGlobals */
        uint32_t kind = a & 3u;
        if (kind == 0u) {
            static const DWORD kFlags[3] = { 0u, 1u, 0xFFFF0000u };
            HRESULT hr = p_CoreUIConfigureUserIntegration ? p_CoreUIConfigureUserIntegration(kFlags[b % 3u]) : E_NOTIMPL;
            snprintf(v, vn, "cm_cfg%u:%08lX", b % 3u, H(hr));
        } else if (kind == 1u) {
            void *out = (void *)(uintptr_t)0xdeadbeefu;
            HRESULT hr;
            uint32_t m = b % 4u;
            if (!p_CoreUIInitializeTestService) { snprintf(v, vn, "cm_its:noexp"); break; }
            if (m == 0u) hr = p_CoreUIInitializeTestService(NULL, NULL, NULL);
            else if (m == 1u) hr = p_CoreUIInitializeTestService(NULL, NULL, g_ro_page);
            else if (m == 2u) hr = p_CoreUIInitializeTestService(g_noaccess, NULL, &out);
            else hr = p_CoreUIInitializeTestService((void *)L"sw97", g_cm_static_host, &out);
            snprintf(v, vn, "cm_its%u:%08lX,oz%d", m, H(hr), out == NULL ? 1 : 0);
        } else if (kind == 2u) {
            void *out = (void *)(uintptr_t)0xdeadbeefu;
            HRESULT hr;
            uint32_t m = b % 3u;
            if (!p_CoreUIRouteToTestRegistrar) { snprintf(v, vn, "cm_rt:noexp"); break; }
            if (m == 0u) hr = p_CoreUIRouteToTestRegistrar(NULL, g_ro_page);
            else if (m == 1u) hr = p_CoreUIRouteToTestRegistrar(g_noaccess, &out);
            else hr = p_CoreUIRouteToTestRegistrar((void *)L"sw97ep", &out);
            snprintf(v, vn, "cm_rt%u:%08lX,oz%d", m, H(hr), out == NULL ? 1 : 0);
        } else {
            if (!p_SvchostPushServiceGlobals) { snprintf(v, vn, "cm_svc:noexp"); break; }
            p_SvchostPushServiceGlobals((b & 1u) ? (void *)g_cm_static_host : g_noaccess);
            p_SvchostPushServiceGlobals(NULL);
            snprintf(v, vn, "cm_svc%u:ok", b & 1u);
        }
        break;
    }
    case 8: { /* twinapi.appcore ValidateSystemShutdown EWX_* masks */
        static const DWORD kMasks[12] = {
            0x00000000u, 0x00000001u, 0x00000002u, 0x00000004u,
            0x00000008u, 0x00000010u, 0x00000040u, 0x10000000u,
            0x00000080u, 0x00000100u, 0x80000000u, 0xFFFFFFFFu
        };
        uint32_t idx = a % 12u;
        HRESULT hr;
        if (!p_ValidateSystemShutdown) { snprintf(v, vn, "tw_shut:noexp"); break; }
        hr = p_ValidateSystemShutdown(kMasks[idx]);
        snprintf(v, vn, "tw_shut%u(%08lX):%08lX", idx, H(kMasks[idx]), H(hr));
        break;
    }
    case 9: { /* twinapi.appcore Bi* / Psm* */
        uint32_t kind = a % 6u;
        if (kind == 0u) {
            DWORD ms = 0, r1, r2;
            if (!p_BiGetCancellationTimeoutInMs) { snprintf(v, vn, "tw_bi:to:noexp"); break; }
            r1 = p_BiGetCancellationTimeoutInMs(NULL);
            r2 = p_BiGetCancellationTimeoutInMs(&ms);
            snprintf(v, vn, "tw_bi:to:%lu,%lu,gt0=%d", H(r1), H(r2), ms > 0u ? 1 : 0);
        } else if (kind == 1u) {
            BOOLEAN sens = 0xAA;
            LONG s1, s2;
            if (!p_BiIsApplicationTerminateSensitive) { snprintf(v, vn, "tw_bi:ts:noexp"); break; }
            s1 = p_BiIsApplicationTerminateSensitive(L"SW97Pkg", NULL);
            s2 = p_BiIsApplicationTerminateSensitive(L"SW97Pkg", &sens);
            snprintf(v, vn, "tw_bi:ts:%08lX,%08lX,v%u", H(s1), H(s2), (unsigned)sens);
        } else if (kind == 2u) {
            GUID g;
            LONG s1, s2, s3 = -1, s4 = -1;
            memset(&g, 0, sizeof(g));
            if (!p_BiPtCreateEvent || !p_BiPtDeleteEvent) { snprintf(v, vn, "tw_bi:ev:noexp"); break; }
            s1 = p_BiPtCreateEvent(NULL, 0, NULL);
            s2 = p_BiPtCreateEvent(&g, 0, NULL);
            if (s2 == 0) {
                s3 = p_BiPtDeleteEvent(&g);
                s4 = p_BiPtDeleteEvent(&g);
            }
            snprintf(v, vn, "tw_bi:ev:%08lX,%08lX,%08lX,%08lX", H(s1), H(s2), H(s3), H(s4));
        } else if (kind == 3u) {
            void *out = (void *)(uintptr_t)0xdead;
            LONG st;
            if (!p_BiQueryWorkItemForUser) { snprintf(v, vn, "tw_bi:qwi:noexp"); break; }
            st = p_BiQueryWorkItemForUser(NULL, &kUid, &out);
            snprintf(v, vn, "tw_bi:qwi:%08lX,oz%d", H(st), out == NULL ? 1 : 0);
        } else if (kind == 4u) {
            DWORD stv = 0;
            BOOLEAN ina = 0xAA;
            LONG s1 = p_PsmQueryCurrentAppState ? p_PsmQueryCurrentAppState(GetCurrentProcess(), &stv) : -1;
            LONG s2 = p_PsmIsProcessInApplication ? p_PsmIsProcessInApplication(GetCurrentProcess(), L"SW97App", &ina) : -1;
            snprintf(v, vn, "tw_psm:q:%08lX(v%lu),%08lX(i%u)", H(s1), H(stv), H(s2), (unsigned)ina);
        } else {
            void *tm = NULL;
            LONG s1, s2 = -1, s3 = -1, s4 = -1, s5 = -1;
            uint64_t el = 0, rem = 0, lim = 10000000ULL;
            if (!p_PsmTimerInitialize || !p_PsmTimerStart || !p_PsmTimerCleanup) {
                snprintf(v, vn, "tw_psm:tm:noexp");
                break;
            }
            s1 = p_PsmTimerInitialize(&tm);
            if (s1 == 0 && tm) {
                s2 = p_PsmTimerStart(tm, lim);
                if (p_PsmTimerElapsedResourceTimeGet) s3 = p_PsmTimerElapsedResourceTimeGet(tm, &el);
                if (p_PsmTimerRemainingResourceTimeGet) s4 = p_PsmTimerRemainingResourceTimeGet(tm, &rem);
                s5 = p_PsmTimerCleanup(tm);
            }
            snprintf(v, vn, "tw_psm:tm:%08lX,%08lX,%08lX,%08lX(le%d),%08lX",
                     H(s1), H(s2), H(s3), H(s4), (rem <= lim) ? 1 : 0, H(s5));
        }
        break;
    }
    }
}

static void fuzz_s97_netapi_cm_twin(void)
{
    const uint64_t seed = 0x97034E4554434D03ULL;
    HMODULE mna = LoadLibraryA("netapi32.dll");
    HMODULE mcm = LoadLibraryA("coremessaging.dll");
    HMODULE mtw = LoadLibraryA("twinapi.appcore.dll");
    static const char *const kCmNames[8] = {
        "CoreUICallComputeMaximumMessageSize",
        "CoreUICallCreateConversationHost",
        "CoreUICallCreateEndpointHost",
        "CoreUICallCreateEndpointHostWithSendPriority",
        "CoreUICallGetAddressOfParameterInBuffer",
        "CoreUICallReceive",
        "CoreUICallSend",
        "CoreUICallSendVaList"
    };
    int ok;

    memset(g_cm_static_host, 0, sizeof(g_cm_static_host));
    g_cm_static_host[0] = 1;

    LOAD(mna, I_NetDatabaseRedo);
    LOAD(mna, I_NetDfsCreateExitPoint); LOAD(mna, I_NetDfsCreateLocalPartition);
    LOAD(mna, I_NetDfsDeleteExitPoint); LOAD(mna, I_NetDfsDeleteLocalPartition);
    LOAD(mna, I_NetDfsModifyPrefix); LOAD(mna, I_NetDfsSetLocalVolumeState); LOAD(mna, I_NetDfsSetServerInfo);
    LOAD(mna, I_NetLogonSamLogoff); LOAD(mna, I_NetLogonUasLogoff); LOAD(mna, I_NetLogonUasLogon);
    LOAD(mna, I_NetServerAuthenticate); LOAD(mna, I_NetServerAuthenticate2);
    LOAD(mna, I_NetServerPasswordSet); LOAD(mna, I_NetServerReqChallenge);
    LOAD(mna, NetRplClose); LOAD(mna, NetRplSetSecurity); LOAD(mna, NetRplAdapterDel);
    LOAD(mna, NetRplBootDel); LOAD(mna, NetRplConfigDel); LOAD(mna, NetRplProfileClone);
    LOAD(mna, NetRplProfileDel); LOAD(mna, NetRplVendorDel); LOAD(mna, NetRplWkstaClone); LOAD(mna, NetRplWkstaDel);
    LOAD(mna, RxNetAccessDel); LOAD(mna, RxNetUserPasswordSet);

    for (int i = 0; i < 8; i++) {
        FARPROC fp = mcm ? GetProcAddress(mcm, kCmNames[i]) : NULL;
        memcpy(&p_cm_calls[i], &fp, sizeof(fp));
    }
    LOAD(mcm, CoreUIConfigureUserIntegration);
    LOAD(mcm, CoreUIInitializeTestService);
    LOAD(mcm, CoreUIRouteToTestRegistrar);
    LOAD(mcm, SvchostPushServiceGlobals);

    LOAD(mtw, ValidateSystemShutdown);
    LOAD(mtw, BiGetCancellationTimeoutInMs);
    LOAD(mtw, BiIsApplicationTerminateSensitive);
    LOAD(mtw, BiPtCreateEvent);
    LOAD(mtw, BiPtDeleteEvent);
    LOAD(mtw, BiQueryWorkItemForUser);
    LOAD(mtw, PsmQueryCurrentAppState);
    LOAD(mtw, PsmIsProcessInApplication);
    LOAD(mtw, PsmTimerInitialize);
    LOAD(mtw, PsmTimerStart);
    LOAD(mtw, PsmTimerElapsedResourceTimeGet);
    LOAD(mtw, PsmTimerRemainingResourceTimeGet);
    LOAD(mtw, PsmTimerCleanup);

    ok = (mna != NULL || mcm != NULL || mtw != NULL);
    run_domain("s97_netapi_cm_twin", seed, 10, ok, "nodll", d3_step);
}

/* =========================================================================
 * Domain 4: fuzz.s97_bt_cryptui_newdev (200 steps)
 *   bluetoothapis + cryptui + newdev + sfc.
 * ========================================================================= */
typedef HANDLE (WINAPI *SW97_BT_FF)(void *, void *);
typedef BOOL   (WINAPI *SW97_BT_FN)(HANDLE, void *);
typedef BOOL   (WINAPI *SW97_BT_CL)(HANDLE);

static SW97_BT_FF p_BluetoothFindFirstRadio;
static SW97_BT_FN p_BluetoothFindNextRadio;
static SW97_BT_CL p_BluetoothFindRadioClose;
static SW97_BT_FF p_BluetoothFindFirstDevice;
static SW97_BT_FN p_BluetoothFindNextDevice;
static SW97_BT_CL p_BluetoothFindDeviceClose;
static BOOL  (WINAPI *p_BluetoothEnableDiscovery)(HANDLE, BOOL);
static BOOL  (WINAPI *p_BluetoothEnableIncomingConnections)(HANDLE, BOOL);
static DWORD (WINAPI *p_BluetoothGetServicePnpInstance)(const void *, const GUID *, ULONG, WCHAR *, DWORD *, DWORD);
static SW97_BT_FF p_bt_ff[6];
static SW97_BT_FN p_bt_fn[6];
static SW97_BT_CL p_bt_cl[6];
static HANDLE (WINAPI *p_BluetoothFindFirstServiceEx)(void *, void *, void *);
static DWORD (WINAPI *p_BthpInnerRecord)(const void *, uintptr_t, void **);
static DWORD (WINAPI *p_BthpNextRecord)(const void *, void **);
static DWORD (WINAPI *p_BthpRegisterForAuthentication)(const void *, HANDLE *, void *, void *, void *, void *, void *);
static BOOL  (WINAPI *p_BluetoothUnregisterAuthentication)(HANDLE);
static BOOL  (WINAPI *p_ShouldForceAuthentication)(const void *);
static DWORD (WINAPI *p_BthpGATTCloseSession)(HANDLE, ULONG);
static BOOL  (WINAPI *p_BthpIsDiscoverable)(HANDLE);
static DWORD (WINAPI *p_BthpEnableConnectableAndDiscoverable)(HANDLE, BOOL, BOOL);
static DWORD (WINAPI *p_BthpFindPnpInfo)(void *, void *, void *, void *);
static DWORD (WINAPI *p_BthpEnableAllServices)(HANDLE, const void *);
static DWORD (WINAPI *p_BthpCleanupBRDeviceNode)(void *, void *);
static DWORD (WINAPI *p_BthpCleanupDeviceLocalServices)(void *);
static DWORD (WINAPI *p_BthpCleanupDeviceRemoteServices)(void *);
static DWORD (WINAPI *p_BthpCleanupLEDeviceNodes)(void *, void *, void *, void *);
static BOOL  (WINAPI *p_BthpIsTopOfServiceGroup)(void *, void *, void *, void *, void *, void *);

static BOOL  (WINAPI *p_CryptUIFreeViewSignaturesPagesA)(void *, DWORD);
static BOOL  (WINAPI *p_CryptUIFreeViewSignaturesPagesW)(void *, DWORD);
static void  (WINAPI *p_CryptUIStartCertMgr)(HWND, HINSTANCE, char *, int);
static void  (WINAPI *p_WizardFree)(void *);

static void  (WINAPI *p_DeviceInternetSettingUiW)(HWND, HINSTANCE, LPCWSTR, int);
static DWORD (WINAPI *p_pDiDeviceInstallActionW)(HWND, HINSTANCE, LPCWSTR, int);
static DWORD (WINAPI *p_pDiDeviceInstallNotificationW)(HWND, HINSTANCE, LPCWSTR, int);

typedef struct {
    WCHAR FileName[MAX_PATH];
    DWORD FileNumber;
} SW97_PFD;

static BOOL  (WINAPI *p_SfcGetNextProtectedFile)(HANDLE, SW97_PFD *);
static BOOL  (WINAPI *p_SfpVerifyFile)(const char *, char *, DWORD);

static BOOL WINAPI d4_bth_auth_cb(void *pvParam, void *pDevice) { (void)pvParam; (void)pDevice; return FALSE; }

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const GUID kSppGuid = { 0x00001101, 0, 0x1000, { 0x80, 0, 0, 0x80, 0x5F, 0x9B, 0x34, 0xFB } };
    BYTE dev_info[560];
    (void)c; (void)d;

    memset(dev_info, 0, sizeof(dev_info));
    *(DWORD *)dev_info = sizeof(dev_info);

    switch (op) {
    case 0: { /* Radio/Device find handle lifecycle/mismatch + EnableDiscovery/IncomingConnections */
        uint32_t kind = a % 4u;
        HANDLE badh = (b & 1u) ? NULL : (HANDLE)(uintptr_t)0x1234u;
        BOOL r = FALSE;
        DWORD e = 0;
        SetLastError(0);
        if (kind == 0u) {
            if (!p_BluetoothFindRadioClose) { snprintf(v, vn, "bt_f0:noexp"); break; }
            r = p_BluetoothFindRadioClose(badh);
            e = GetLastError();
            snprintf(v, vn, "bt_rcl%u:r%d,e%lu", b & 1u, r ? 1 : 0, H(e));
        } else if (kind == 1u) {
            if (!p_BluetoothFindDeviceClose) { snprintf(v, vn, "bt_f1:noexp"); break; }
            r = p_BluetoothFindDeviceClose(badh);
            e = GetLastError();
            snprintf(v, vn, "bt_dcl%u:r%d,e%lu", b & 1u, r ? 1 : 0, H(e));
        } else if (kind == 2u) {
            if (!p_BluetoothEnableDiscovery) { snprintf(v, vn, "bt_ed:noexp"); break; }
            r = p_BluetoothEnableDiscovery(badh, (b & 2u) ? TRUE : FALSE);
            e = GetLastError();
            snprintf(v, vn, "bt_ed%u:r%d,e%lu", b & 3u, r ? 1 : 0, H(e));
        } else {
            if (!p_BluetoothEnableIncomingConnections) { snprintf(v, vn, "bt_ec:noexp"); break; }
            r = p_BluetoothEnableIncomingConnections(badh, (b & 2u) ? TRUE : FALSE);
            e = GetLastError();
            snprintf(v, vn, "bt_ec%u:r%d,e%lu", b & 3u, r ? 1 : 0, H(e));
        }
        break;
    }
    case 1: { /* BluetoothGetServicePnpInstance */
        WCHAR buf[64];
        DWORD cch = 64, rc;
        uint32_t m = a % 3u;
        if (!p_BluetoothGetServicePnpInstance) { snprintf(v, vn, "bt_pnp:noexp"); break; }
        memset(buf, 0, sizeof(buf));
        if (m == 0u) rc = p_BluetoothGetServicePnpInstance(NULL, &kSppGuid, 0, buf, &cch, 0);
        else if (m == 1u) rc = p_BluetoothGetServicePnpInstance(dev_info, &kSppGuid, 0, buf, (DWORD *)g_ro_page, 0);
        else rc = p_BluetoothGetServicePnpInstance(dev_info, &kSppGuid, 0, buf, &cch, 0);
        snprintf(v, vn, "bt_pnp%u:rc%lu,c%lu", m, H(rc), H(cch));
        break;
    }
    case 2: { /* 6 SDP FindFirst/Next/Close families + BluetoothFindFirstServiceEx */
        DWORD sp_bad[4] = { 0, 0, 0, 0 };
        DWORD sp_ok[4]  = { sizeof(sp_ok), 0, 0, 0 };
        DWORD out_buf[8] = { 0 };
        uint32_t fam = a % 7u, sub = b % 5u;
        DWORD e = 0;
        SetLastError(0);
        if (fam < 6u) {
            if (sub < 3u) {
                HANDLE h;
                if (!p_bt_ff[fam]) { snprintf(v, vn, "bt_sdp%u:noexp", fam); break; }
                if (sub == 0u) h = p_bt_ff[fam](NULL, out_buf);
                else if (sub == 1u) h = p_bt_ff[fam](sp_bad, out_buf);
                else h = p_bt_ff[fam](sp_ok, (b & 8u) ? g_ro_page : (void *)out_buf);
                e = GetLastError();
                if (h && p_bt_cl[fam]) p_bt_cl[fam](h);
                snprintf(v, vn, "bt_sdp%u:ff%u,%u:h%d,e%lu", fam, sub, (b & 8u) ? 1u : 0u, h != NULL ? 1 : 0, H(e));
            } else if (sub == 3u) {
                BOOL r;
                if (!p_bt_fn[fam]) { snprintf(v, vn, "bt_sdp%u:fn:noexp", fam); break; }
                r = p_bt_fn[fam]((b & 8u) ? NULL : (HANDLE)(uintptr_t)0x1234u, out_buf);
                e = GetLastError();
                snprintf(v, vn, "bt_sdp%u:fn%u:r%d,e%lu", fam, (b & 8u) ? 1u : 0u, r ? 1 : 0, H(e));
            } else {
                BOOL r;
                if (!p_bt_cl[fam]) { snprintf(v, vn, "bt_sdp%u:cl:noexp", fam); break; }
                r = p_bt_cl[fam]((b & 8u) ? NULL : (HANDLE)(uintptr_t)0x1234u);
                e = GetLastError();
                snprintf(v, vn, "bt_sdp%u:cl%u:r%d,e%lu", fam, (b & 8u) ? 1u : 0u, r ? 1 : 0, H(e));
            }
        } else {
            HANDLE h;
            if (!p_BluetoothFindFirstServiceEx) { snprintf(v, vn, "bt_sdpx:noexp"); break; }
            h = p_BluetoothFindFirstServiceEx(sp_ok, out_buf, (sub & 1u) ? g_noaccess : NULL);
            e = GetLastError();
            if (h && p_bt_cl[5]) p_bt_cl[5](h);
            snprintf(v, vn, "bt_sdpx%u:h%d,e%lu", sub & 1u, h != NULL ? 1 : 0, H(e));
        }
        break;
    }
    case 3: { /* BthpInnerRecord / BthpNextRecord SDP traversal */
        BYTE seq[7] = { 0x35, 0x05, 0x08, 0x11, 0x09, 0x22, 0x33 };
        BYTE non_seq[2] = { 0x08, 0x42 };
        void *in_p = NULL, *n1 = NULL, *n2 = NULL;
        DWORD r1, r2 = 999, r3 = 999;
        uint32_t mode = a % 4u;
        if (!p_BthpInnerRecord || !p_BthpNextRecord) { snprintf(v, vn, "bt_rec:noexp"); break; }
        if (mode == 0u) {
            r1 = p_BthpInnerRecord(NULL, sizeof(seq), &in_p);
            r2 = p_BthpNextRecord(NULL, &n1);
            snprintf(v, vn, "bt_rec:null:%lu,%lu", H(r1), H(r2));
        } else if (mode == 1u) {
            r1 = p_BthpInnerRecord(seq, sizeof(seq), (void **)g_ro_page);
            snprintf(v, vn, "bt_rec:ro:%lu", H(r1));
        } else if (mode == 2u) {
            r1 = p_BthpInnerRecord(non_seq, sizeof(non_seq), &in_p);
            snprintf(v, vn, "bt_rec:non:%lu", H(r1));
        } else {
            int o0 = -1, o1 = -1, o2 = -1;
            r1 = p_BthpInnerRecord(seq, sizeof(seq), &in_p);
            if (r1 == 0 && in_p) {
                o0 = (int)((const BYTE *)in_p - seq);
                r2 = p_BthpNextRecord(in_p, &n1);
                if (r2 == 0 && n1) {
                    o1 = (int)((const BYTE *)n1 - seq);
                    r3 = p_BthpNextRecord(n1, &n2);
                    if (r3 == 0 && n2) o2 = (int)((const BYTE *)n2 - seq);
                }
            }
            snprintf(v, vn, "bt_rec:walk:%lu/%d,%lu/%d,%lu/%d", H(r1), o0, H(r2), o1, H(r3), o2);
        }
        break;
    }
    case 4: { /* BthpRegisterForAuthentication + ShouldForceAuthentication */
        if (a & 1u) {
            HANDLE hReg = NULL;
            DWORD r1, r2;
            BOOL u1 = FALSE;
            if (!p_BthpRegisterForAuthentication || !p_BluetoothUnregisterAuthentication) {
                snprintf(v, vn, "bt_auth:noexp");
                break;
            }
            r1 = p_BthpRegisterForAuthentication(dev_info, (HANDLE *)g_ro_page, (void *)d4_bth_auth_cb, NULL, NULL, NULL, NULL);
            r2 = p_BthpRegisterForAuthentication(dev_info, &hReg, (void *)d4_bth_auth_cb, NULL, NULL, NULL, NULL);
            if (hReg) u1 = p_BluetoothUnregisterAuthentication(hReg);
            snprintf(v, vn, "bt_auth:ro%lu,reg%lu(h%d,u%d)", H(r1), H(r2), hReg != NULL ? 1 : 0, u1 ? 1 : 0);
        } else {
            uint32_t m = b & 3u;
            BOOL r;
            DWORD e;
            if (!p_ShouldForceAuthentication) { snprintf(v, vn, "bt_sfa:noexp"); break; }
            SetLastError(0);
            if (m == 0u) {
                r = p_ShouldForceAuthentication(NULL);
            } else {
                *(ULONG *)(dev_info + 16) = (m == 3u) ? 0x000400u : 0x000540u;
                *(BOOL *)(dev_info + 28)  = (m == 2u) ? TRUE : FALSE;
                r = p_ShouldForceAuthentication(dev_info);
            }
            e = GetLastError();
            snprintf(v, vn, "bt_sfa%u:r%d,e%lu", m, r ? 1 : 0, H(e));
        }
        break;
    }
    case 5: { /* Bthp* misc (GATTCloseSession, IsDiscoverable, EnableCD, FindPnpInfo, EnableAllServices, Cleanup*, IsTopOfServiceGroup) */
        DWORD darg = 1, rc = 0, e = 0;
        uint32_t fn = a % 7u;
        SetLastError(0);
        if (fn == 0u) {
            if (!p_BthpGATTCloseSession) { snprintf(v, vn, "bt_m0:noexp"); break; }
            rc = p_BthpGATTCloseSession((b & 1u) ? NULL : (HANDLE)(uintptr_t)0x1234u, (b & 2u) ? 1u : 0u);
            snprintf(v, vn, "bt_gatt%u:rc%lu", b & 3u, H(rc));
        } else if (fn == 1u) {
            BOOL r;
            if (!p_BthpIsDiscoverable) { snprintf(v, vn, "bt_m1:noexp"); break; }
            r = p_BthpIsDiscoverable((b & 1u) ? NULL : (HANDLE)(uintptr_t)0x1234u);
            e = GetLastError();
            snprintf(v, vn, "bt_isd%u:r%d,e%lu", b & 1u, r ? 1 : 0, H(e));
        } else if (fn == 2u) {
            if (!p_BthpEnableConnectableAndDiscoverable) { snprintf(v, vn, "bt_m2:noexp"); break; }
            /* Only invalid combinations / bad handle — never mutate a real BT radio */
            if (b & 1u) rc = p_BthpEnableConnectableAndDiscoverable(NULL, FALSE, TRUE);
            else rc = p_BthpEnableConnectableAndDiscoverable((HANDLE)(uintptr_t)0x1234u, TRUE, TRUE);
            snprintf(v, vn, "bt_ecd%u:rc%lu", b & 1u, H(rc));
        } else if (fn == 3u) {
            uint64_t addr = 0x001122334455ULL;
            void *pOut = (void *)(uintptr_t)0xdead;
            DWORD dwOut = 0xdead;
            if (!p_BthpFindPnpInfo) { snprintf(v, vn, "bt_m3:noexp"); break; }
            if ((b % 3u) == 0u) rc = p_BthpFindPnpInfo(NULL, (void *)&kSppGuid, &pOut, &dwOut);
            else if ((b % 3u) == 1u) rc = p_BthpFindPnpInfo(&addr, (void *)&kSppGuid, g_ro_page, &dwOut);
            else rc = p_BthpFindPnpInfo(&addr, (void *)&kSppGuid, &pOut, &dwOut);
            snprintf(v, vn, "bt_fpnp%u:rc%lu,z%d/%d", b % 3u, H(rc), pOut == NULL ? 1 : 0, dwOut == 0 ? 1 : 0);
        } else if (fn == 4u) {
            if (!p_BthpEnableAllServices) { snprintf(v, vn, "bt_m4:noexp"); break; }
            if ((b % 3u) == 0u) rc = p_BthpEnableAllServices(NULL, NULL);
            else if ((b % 3u) == 1u) rc = p_BthpEnableAllServices(INVALID_HANDLE_VALUE, dev_info);
            else rc = p_BthpEnableAllServices(NULL, dev_info);
            snprintf(v, vn, "bt_eas%u:rc%lu", b % 3u, H(rc));
        } else if (fn == 5u) {
            uint32_t sub = b & 3u;
            if (sub == 0u && p_BthpCleanupBRDeviceNode) rc = p_BthpCleanupBRDeviceNode((b & 4u) ? &darg : NULL, NULL);
            else if (sub == 1u && p_BthpCleanupDeviceLocalServices) rc = p_BthpCleanupDeviceLocalServices((b & 4u) ? &darg : g_noaccess);
            else if (sub == 2u && p_BthpCleanupDeviceRemoteServices) rc = p_BthpCleanupDeviceRemoteServices((b & 4u) ? &darg : NULL);
            else if (sub == 3u && p_BthpCleanupLEDeviceNodes) rc = p_BthpCleanupLEDeviceNodes((b & 4u) ? &darg : NULL, NULL, NULL, NULL);
            else { snprintf(v, vn, "bt_cln%u:noexp", sub); break; }
            snprintf(v, vn, "bt_cln%u,%u:rc%lu", sub, (b & 4u) ? 1u : 0u, H(rc));
        } else {
            BOOL r;
            if (!p_BthpIsTopOfServiceGroup) { snprintf(v, vn, "bt_top:noexp"); break; }
            r = p_BthpIsTopOfServiceGroup((b & 1u) ? &darg : NULL, (b & 1u) ? &darg : NULL, NULL, NULL, NULL, NULL);
            e = GetLastError();
            snprintf(v, vn, "bt_top%u:r%d,e%lu", b & 1u, r ? 1 : 0, H(e));
        }
        break;
    }
    case 6: { /* cryptui CryptUIFreeViewSignaturesPagesA/W + WizardFree(NULL) */
        uint32_t m = a % 5u;
        DWORD zero_page = 0;
        BOOL r = FALSE;
        DWORD e = 0;
        SetLastError(0);
        if (m < 2u) {
            if (!p_CryptUIFreeViewSignaturesPagesA) { snprintf(v, vn, "cu_fa:noexp"); break; }
            if (m == 0u) r = p_CryptUIFreeViewSignaturesPagesA(NULL, (b & 1u) ? 1u : 0u);
            else r = p_CryptUIFreeViewSignaturesPagesA((b & 1u) ? (void *)&zero_page : g_noaccess, 1u);
            e = GetLastError();
            snprintf(v, vn, "cu_fa%u,%u:r%d,e%lu", m, b & 1u, r ? 1 : 0, H(e));
        } else if (m < 4u) {
            if (!p_CryptUIFreeViewSignaturesPagesW) { snprintf(v, vn, "cu_fw:noexp"); break; }
            if (m == 2u) r = p_CryptUIFreeViewSignaturesPagesW(NULL, (b & 1u) ? 1u : 0u);
            else r = p_CryptUIFreeViewSignaturesPagesW((b & 1u) ? (void *)&zero_page : g_noaccess, 1u);
            e = GetLastError();
            snprintf(v, vn, "cu_fw%u,%u:r%d,e%lu", m - 2u, b & 1u, r ? 1 : 0, H(e));
        } else {
            if (!p_WizardFree) { snprintf(v, vn, "cu_wf:noexp"); break; }
            p_WizardFree(NULL);
            snprintf(v, vn, "cu_wf:null:ok");
        }
        break;
    }
    case 7: { /* cryptui CryptUIStartCertMgr — INVALID args ONLY + CBT guard (never open UI!) */
        DWORD e = 0;
        if (!p_CryptUIStartCertMgr) { snprintf(v, vn, "cu_cm:noexp"); break; }
        cbt_arm();
        SetLastError(0);
        p_CryptUIStartCertMgr((a & 1u) ? NULL : (HWND)(uintptr_t)0x00123456u, NULL, (char *)g_noaccess, SW_HIDE);
        e = GetLastError();
        cbt_disarm();
        snprintf(v, vn, "cu_cm%u:e%lu", a & 1u, H(e));
        break;
    }
    case 8: { /* newdev DeviceInternetSettingUiW (invalid args + CBT guard) + pDiDeviceInstallActionW/NotificationW */
        uint32_t kind = a % 3u;
        if (kind == 0u) {
            DWORD e = 0;
            if (!p_DeviceInternetSettingUiW) { snprintf(v, vn, "nd_ui:noexp"); break; }
            cbt_arm();
            SetLastError(0);
            p_DeviceInternetSettingUiW((b & 1u) ? NULL : (HWND)(uintptr_t)0x00123456u, NULL, (LPCWSTR)g_noaccess, SW_HIDE);
            e = GetLastError();
            cbt_disarm();
            snprintf(v, vn, "nd_ui%u:e%lu", b & 1u, H(e));
        } else {
            DWORD (WINAPI *fn)(HWND, HINSTANCE, LPCWSTR, int) = (kind == 1u) ? p_pDiDeviceInstallActionW : p_pDiDeviceInstallNotificationW;
            uint32_t sub = b & 3u;
            LPCWSTR arg = (sub == 0u) ? NULL : ((sub == 1u) ? L"" : ((sub == 2u) ? (LPCWSTR)g_noaccess : L"SW97\\NONEXISTENT_DEV\\0000"));
            DWORD rc;
            if (!fn) { snprintf(v, vn, "nd_di%u:noexp", kind); break; }
            rc = fn(NULL, NULL, arg, SW_HIDE);
            snprintf(v, vn, "nd_di%u,%u:rc%08lX", kind, sub, H(rc));
        }
        break;
    }
    case 9: { /* sfc SfcGetNextProtectedFile + SfpVerifyFile */
        if (a & 1u) {
            SW97_PFD pfd;
            BOOL r;
            DWORD e;
            uint32_t sub = b & 3u;
            if (!p_SfcGetNextProtectedFile) { snprintf(v, vn, "sfc_next:noexp"); break; }
            memset(&pfd, 0, sizeof(pfd));
            SetLastError(0);
            if (sub == 0u) {
                r = p_SfcGetNextProtectedFile(NULL, NULL);
                e = GetLastError();
                snprintf(v, vn, "sfc_next:null:r%d,e%lu", r ? 1 : 0, H(e));
            } else if (sub == 1u) {
                r = p_SfcGetNextProtectedFile(NULL, (SW97_PFD *)g_ro_page);
                e = GetLastError();
                snprintf(v, vn, "sfc_next:ro:r%d,e%lu", r ? 1 : 0, H(e));
            } else if (sub == 2u) {
                pfd.FileNumber = 0;
                r = p_SfcGetNextProtectedFile(NULL, &pfd);
                e = GetLastError();
                snprintf(v, vn, "sfc_next:0:r%d,e%lu,fn%d", r ? 1 : 0, H(e), pfd.FileNumber > 0 ? 1 : 0);
            } else {
                pfd.FileNumber = 0x7FFFFFFFu;
                r = p_SfcGetNextProtectedFile(NULL, &pfd);
                e = GetLastError();
                snprintf(v, vn, "sfc_next:end:r%d,e%lu", r ? 1 : 0, H(e));
            }
        } else {
            char ebuf[32];
            BOOL r;
            DWORD e;
            if (!p_SfpVerifyFile) { snprintf(v, vn, "sfc_ver:noexp"); break; }
            memset(ebuf, 0, sizeof(ebuf));
            SetLastError(0);
            r = p_SfpVerifyFile((b & 1u) ? "C:\\Windows\\System32\\kernel32.dll" : NULL, (b & 2u) ? ebuf : NULL, (b & 2u) ? 32u : 0u);
            e = GetLastError();
            snprintf(v, vn, "sfc_ver%u:r%d,e%lu", b & 3u, r ? 1 : 0, H(e));
        }
        break;
    }
    }
}

static void fuzz_s97_bt_cryptui_newdev(void)
{
    const uint64_t seed = 0x9704425443554904ULL;
    HMODULE mbt = LoadLibraryA("bluetoothapis.dll");
    HMODULE mcu = LoadLibraryA("cryptui.dll");
    HMODULE mnd = LoadLibraryA("newdev.dll");
    HMODULE msf = LoadLibraryA("sfc.dll");
    static const char *const kSdp[6][3] = {
        { "BluetoothFindFirstBrowseGroup",             "BluetoothFindNextBrowseGroup",             "BluetoothFindBrowseGroupClose" },
        { "BluetoothFindFirstClassId",                 "BluetoothFindNextClassId",                 "BluetoothFindClassIdClose" },
        { "BluetoothFindFirstProfileDescriptor",       "BluetoothFindNextProfileDescriptor",       "BluetoothFindProfileDescriptorClose" },
        { "BluetoothFindFirstProtocolDescriptorStack", "BluetoothFindNextProtocolDescriptorStack", "BluetoothFindProtocolDescriptorStackClose" },
        { "BluetoothFindFirstProtocolEntry",           "BluetoothFindNextProtocolEntry",           "BluetoothFindProtocolEntryClose" },
        { "BluetoothFindFirstService",                 "BluetoothFindNextService",                 "BluetoothFindServiceClose" }
    };
    int ok;

    LOAD(mbt, BluetoothFindFirstRadio); LOAD(mbt, BluetoothFindNextRadio); LOAD(mbt, BluetoothFindRadioClose);
    LOAD(mbt, BluetoothFindFirstDevice); LOAD(mbt, BluetoothFindNextDevice); LOAD(mbt, BluetoothFindDeviceClose);
    LOAD(mbt, BluetoothEnableDiscovery); LOAD(mbt, BluetoothEnableIncomingConnections);
    LOAD(mbt, BluetoothGetServicePnpInstance);
    for (int i = 0; i < 6; i++) {
        FARPROC f0 = mbt ? GetProcAddress(mbt, kSdp[i][0]) : NULL;
        FARPROC f1 = mbt ? GetProcAddress(mbt, kSdp[i][1]) : NULL;
        FARPROC f2 = mbt ? GetProcAddress(mbt, kSdp[i][2]) : NULL;
        memcpy(&p_bt_ff[i], &f0, sizeof(f0));
        memcpy(&p_bt_fn[i], &f1, sizeof(f1));
        memcpy(&p_bt_cl[i], &f2, sizeof(f2));
    }
    LOAD(mbt, BluetoothFindFirstServiceEx);
    LOAD(mbt, BthpInnerRecord); LOAD(mbt, BthpNextRecord);
    LOAD(mbt, BthpRegisterForAuthentication); LOAD(mbt, BluetoothUnregisterAuthentication);
    LOAD(mbt, ShouldForceAuthentication);
    LOAD(mbt, BthpGATTCloseSession); LOAD(mbt, BthpIsDiscoverable);
    LOAD(mbt, BthpEnableConnectableAndDiscoverable); LOAD(mbt, BthpFindPnpInfo);
    LOAD(mbt, BthpEnableAllServices);
    LOAD(mbt, BthpCleanupBRDeviceNode); LOAD(mbt, BthpCleanupDeviceLocalServices);
    LOAD(mbt, BthpCleanupDeviceRemoteServices); LOAD(mbt, BthpCleanupLEDeviceNodes);
    LOAD(mbt, BthpIsTopOfServiceGroup);

    LOAD(mcu, CryptUIFreeViewSignaturesPagesA); LOAD(mcu, CryptUIFreeViewSignaturesPagesW);
    LOAD(mcu, CryptUIStartCertMgr); LOAD(mcu, WizardFree);

    LOAD(mnd, DeviceInternetSettingUiW);
    LOAD(mnd, pDiDeviceInstallActionW); LOAD(mnd, pDiDeviceInstallNotificationW);

    LOAD(msf, SfcGetNextProtectedFile); LOAD(msf, SfpVerifyFile);

    ok = (mbt != NULL || mcu != NULL || mnd != NULL || msf != NULL);
    run_domain("s97_bt_cryptui_newdev", seed, 10, ok, "nodll", d4_step);
}

/* =========================================================================
 * Domain 5: fuzz.s97_ac_sec_net_vm (200 steps)
 *   Anti-Cheat Audits 1-3 verification on real Windows 11 26100.
 * ========================================================================= */
/* Offline 2020-2045 RSA-2048 self-signed Root + Leaf DER certificates */
static const BYTE kSw97RootDer[778] = {
    0x30, 0x82, 0x03, 0x06, 0x30, 0x82, 0x01, 0xEE, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x03, 0x00, 0x97, 0x01, 0x30, 0x0D,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x30, 0x33, 0x31, 0x0B, 0x30, 0x09, 0x06,
    0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x07, 0x54,
    0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x09, 0x53, 0x57, 0x39,
    0x37, 0x20, 0x52, 0x6F, 0x6F, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x5A, 0x17, 0x0D, 0x34, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x33,
    0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55,
    0x04, 0x0A, 0x0C, 0x07, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x09, 0x53, 0x57, 0x39, 0x37, 0x20, 0x52, 0x6F, 0x6F, 0x74, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A,
    0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00, 0x30, 0x82, 0x01, 0x0A, 0x02,
    0x82, 0x01, 0x01, 0x00, 0xD3, 0x16, 0xCC, 0xE3, 0x6F, 0x72, 0xEF, 0xA0, 0x5E, 0x02, 0xF3, 0x27, 0x4E, 0x0A, 0x1F, 0x31,
    0x45, 0x9F, 0xE1, 0x73, 0xD4, 0x86, 0x66, 0x64, 0xB0, 0xDA, 0x95, 0x6E, 0xEC, 0xC1, 0xEB, 0x70, 0x82, 0x97, 0x4A, 0x59,
    0x0B, 0x66, 0x0D, 0x2A, 0x2B, 0xE0, 0x3D, 0x13, 0xFF, 0x94, 0x31, 0x35, 0x0C, 0xC6, 0xC3, 0x4A, 0x57, 0x5F, 0xD8, 0x1A,
    0xD3, 0x87, 0x62, 0xF1, 0xB0, 0x7E, 0xF8, 0xC4, 0xB0, 0x24, 0x05, 0x10, 0xE0, 0xB4, 0x15, 0x66, 0xF5, 0x2E, 0x0D, 0x2F,
    0x7F, 0x41, 0xA4, 0xFF, 0x9E, 0xE5, 0xA5, 0x68, 0x9E, 0x34, 0xB1, 0x8E, 0x5E, 0xF7, 0xBD, 0xDA, 0xED, 0xDF, 0x3D, 0x87,
    0xF2, 0x80, 0x05, 0xC8, 0x55, 0x44, 0xE9, 0x7F, 0xD1, 0x9E, 0x4A, 0x19, 0x6B, 0x52, 0x9E, 0x1E, 0x2B, 0xEF, 0xD4, 0xBA,
    0x7E, 0x1A, 0x31, 0x15, 0x87, 0x21, 0xE4, 0x4C, 0x7D, 0xBA, 0x58, 0x75, 0x22, 0x03, 0x10, 0x12, 0x8D, 0x7B, 0xD9, 0xA1,
    0x46, 0xE9, 0x9E, 0x5D, 0xC4, 0x11, 0xF3, 0x36, 0x4E, 0x30, 0xFE, 0x6E, 0xBF, 0x32, 0x6A, 0xC8, 0x52, 0x67, 0xA2, 0xA5,
    0x6A, 0xB3, 0x3B, 0x4C, 0x65, 0x1B, 0x07, 0xA3, 0xEE, 0x58, 0x5B, 0x2D, 0xB4, 0x0C, 0xAE, 0xB9, 0xAE, 0x1D, 0x9E, 0x38,
    0x41, 0xD6, 0x2F, 0x92, 0x01, 0x75, 0x95, 0xBD, 0x07, 0x92, 0x63, 0x56, 0x3A, 0xBB, 0xBA, 0x4D, 0xC5, 0xDC, 0x36, 0xA0,
    0xA7, 0xAA, 0xBD, 0x48, 0xFA, 0xBB, 0xB4, 0x2E, 0x86, 0x49, 0x96, 0x6D, 0x15, 0xA0, 0xFA, 0xEA, 0x37, 0x48, 0x5D, 0x38,
    0xB7, 0xE0, 0x74, 0x1F, 0xD1, 0xC3, 0x31, 0x42, 0xEE, 0x94, 0x8A, 0x0F, 0x7A, 0xF6, 0x7E, 0xC8, 0x95, 0x2C, 0x8D, 0x23,
    0x02, 0xC0, 0x72, 0xC0, 0xBE, 0xE3, 0xEF, 0x71, 0x40, 0x1E, 0x56, 0x10, 0x80, 0xD9, 0x49, 0x5A, 0x50, 0x9B, 0x3B, 0xB7,
    0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x23, 0x30, 0x21, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04,
    0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02,
    0x01, 0x06, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x82, 0x01,
    0x01, 0x00, 0x1B, 0x5E, 0x43, 0xE7, 0x30, 0x0D, 0xF6, 0x13, 0x90, 0xDF, 0x56, 0x9C, 0xD8, 0xDE, 0x4E, 0xF9, 0xF9, 0x83,
    0xE0, 0x70, 0x12, 0x60, 0xA2, 0xDF, 0x87, 0xE2, 0xC4, 0xF0, 0xA5, 0xAF, 0xB8, 0x5C, 0x68, 0xD9, 0x3B, 0xDA, 0x0C, 0xC2,
    0xB1, 0xE7, 0x2A, 0x66, 0x00, 0xE6, 0x21, 0x34, 0xEF, 0x20, 0xD4, 0xAD, 0x11, 0x51, 0x92, 0xCE, 0x44, 0x28, 0xDD, 0xC7,
    0x29, 0xA7, 0x71, 0x19, 0x0F, 0x01, 0x05, 0xCB, 0x14, 0x15, 0x41, 0x6C, 0x1D, 0xD9, 0xB2, 0xF7, 0xD7, 0x1F, 0xAC, 0x0D,
    0x06, 0x32, 0x92, 0x59, 0x5D, 0xED, 0xF6, 0x23, 0xCF, 0x4E, 0xA2, 0xDF, 0x53, 0xA9, 0x5A, 0x89, 0x3D, 0x13, 0xB2, 0x5A,
    0xC2, 0x2F, 0x6C, 0x33, 0xC2, 0x4F, 0x1A, 0x8E, 0x8F, 0xDF, 0xBE, 0xE9, 0x75, 0x87, 0x98, 0x49, 0x9E, 0x37, 0xCA, 0xA3,
    0xDF, 0xBF, 0x6A, 0x74, 0x07, 0xF1, 0xB0, 0x51, 0xEF, 0x99, 0x1C, 0x39, 0xF8, 0xED, 0xE6, 0xE9, 0x6A, 0xA0, 0xF0, 0xD9,
    0x7C, 0x1F, 0x85, 0xDC, 0x79, 0xCE, 0x14, 0x93, 0xC9, 0xC1, 0x93, 0x74, 0x9F, 0x87, 0xC8, 0x6C, 0xD9, 0x92, 0xA9, 0x7B,
    0xF0, 0x4C, 0x42, 0xB9, 0xEE, 0x82, 0x86, 0x03, 0xA5, 0x61, 0x29, 0xE0, 0x5B, 0xE7, 0x28, 0xCE, 0x77, 0x85, 0x2C, 0x81,
    0x14, 0xD4, 0x14, 0x8C, 0x68, 0xEE, 0x69, 0x3B, 0x74, 0x76, 0x0C, 0x44, 0x29, 0x42, 0x15, 0x43, 0xA0, 0x74, 0x89, 0x69,
    0xCC, 0x39, 0xBF, 0xB7, 0xC5, 0xC2, 0x1B, 0x12, 0x38, 0xBA, 0x8D, 0xAA, 0x10, 0x34, 0x3E, 0x7F, 0xDB, 0xA7, 0xB0, 0xD7,
    0xDC, 0x84, 0xCC, 0x5D, 0x3E, 0x5F, 0xD2, 0x72, 0xB1, 0x12, 0x02, 0x2B, 0x3F, 0xF7, 0x26, 0x15, 0xD4, 0x8D, 0x6D, 0xD3,
    0x47, 0xCE, 0xDA, 0x40, 0x17, 0xDC, 0xB5, 0x03, 0xE3, 0x0F, 0x78, 0x86, 0x10, 0x39, 0x2D, 0x38, 0xB3, 0x04,
};
static const BYTE kSw97LeafDer[790] = {
    0x30, 0x82, 0x03, 0x12, 0x30, 0x82, 0x01, 0xFA, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x03, 0x00, 0x97, 0x02, 0x30, 0x0D,
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x30, 0x33, 0x31, 0x0B, 0x30, 0x09, 0x06,
    0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x0C, 0x07, 0x54,
    0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x09, 0x53, 0x57, 0x39,
    0x37, 0x20, 0x52, 0x6F, 0x6F, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x5A, 0x17, 0x0D, 0x34, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5A, 0x30, 0x33,
    0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55,
    0x04, 0x0A, 0x0C, 0x07, 0x54, 0x69, 0x74, 0x61, 0x6E, 0x69, 0x61, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x09, 0x53, 0x57, 0x39, 0x37, 0x20, 0x4C, 0x65, 0x61, 0x66, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A,
    0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00, 0x30, 0x82, 0x01, 0x0A, 0x02,
    0x82, 0x01, 0x01, 0x00, 0xAC, 0xAF, 0x53, 0x42, 0xF8, 0xC4, 0xA9, 0x03, 0x58, 0xC2, 0xC9, 0x18, 0x45, 0xF5, 0xAD, 0xB9,
    0x65, 0x6E, 0x6B, 0xD2, 0xA8, 0xEF, 0xC9, 0x7C, 0xAB, 0x4E, 0xDF, 0x7A, 0x8A, 0xD4, 0x7A, 0xE7, 0x96, 0x2B, 0x87, 0xA1,
    0xD3, 0x53, 0x67, 0xC5, 0xF8, 0xA2, 0xF9, 0x77, 0x67, 0x22, 0xC2, 0x48, 0x85, 0x7E, 0xA8, 0x18, 0x50, 0x78, 0xF9, 0x52,
    0x4D, 0x13, 0xF2, 0x05, 0xC5, 0x30, 0x8B, 0x94, 0x39, 0xA6, 0x60, 0x79, 0xC3, 0x7C, 0x3D, 0x4C, 0xE8, 0x49, 0x73, 0xB1,
    0xCE, 0x0C, 0x7D, 0x97, 0xEE, 0x71, 0x44, 0x58, 0x47, 0x90, 0x72, 0x86, 0xC9, 0x3F, 0x1C, 0x4E, 0xC9, 0xC9, 0x6B, 0x56,
    0x36, 0x67, 0x8B, 0x29, 0xEB, 0x0E, 0xBC, 0x78, 0xE9, 0xF4, 0xFB, 0x4E, 0x01, 0x13, 0x9A, 0xFC, 0xF1, 0x28, 0x4D, 0x8B,
    0x74, 0x7E, 0x75, 0x5D, 0x01, 0xE6, 0x44, 0x44, 0x80, 0x31, 0x9E, 0x87, 0xB4, 0x51, 0xEB, 0xCB, 0xB1, 0xAD, 0x13, 0x0A,
    0x73, 0x7C, 0x11, 0xEA, 0xAA, 0xC9, 0x3C, 0xCC, 0x7E, 0x16, 0x4D, 0xF6, 0xBA, 0xC2, 0xBE, 0x85, 0x50, 0x04, 0x64, 0x30,
    0x67, 0x22, 0x30, 0x2E, 0x28, 0x7C, 0xD4, 0x5E, 0xE8, 0x6E, 0x78, 0x8F, 0xBA, 0xBB, 0x32, 0x9A, 0x67, 0xA8, 0xB9, 0xF7,
    0xB0, 0x82, 0xE3, 0x79, 0xB7, 0x67, 0x4E, 0x04, 0x3A, 0xE6, 0x7F, 0x5B, 0x10, 0x13, 0x7D, 0x08, 0x69, 0x47, 0xF8, 0xA8,
    0xFE, 0x9C, 0x5F, 0x46, 0xF0, 0x8E, 0x48, 0xD2, 0x37, 0x13, 0x62, 0x7A, 0x44, 0x19, 0x78, 0xA4, 0x4B, 0xE3, 0xFB, 0x47,
    0x7D, 0xA7, 0xDD, 0xCF, 0xBD, 0x5E, 0x67, 0xEC, 0xDC, 0x1B, 0xA9, 0x7B, 0x52, 0xF2, 0x13, 0x9E, 0x74, 0xA3, 0x95, 0x86,
    0x89, 0xB9, 0xE3, 0xDD, 0x69, 0x84, 0xD3, 0x30, 0x2E, 0xD9, 0xE2, 0xDA, 0x0A, 0xD8, 0x6B, 0x02, 0xC5, 0xB9, 0xA3, 0xFB,
    0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x2F, 0x30, 0x2D, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x04, 0x02, 0x30, 0x00,
    0x30, 0x0B, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1D, 0x25,
    0x04, 0x0C, 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86,
    0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x38, 0x41, 0x61, 0xBB, 0x87, 0xC1,
    0x80, 0x78, 0xD3, 0x57, 0x47, 0xBF, 0x89, 0xE8, 0x15, 0x50, 0x84, 0xD4, 0x78, 0xF1, 0x0E, 0x0F, 0xD4, 0x10, 0x79, 0x56,
    0x1A, 0xB3, 0xAD, 0xEE, 0xA9, 0x29, 0x29, 0xA6, 0x9B, 0xF5, 0x5C, 0x36, 0x19, 0x52, 0xB5, 0x40, 0xE9, 0xC0, 0x7B, 0x22,
    0x8C, 0xA5, 0x38, 0xFA, 0x38, 0x03, 0xE9, 0x57, 0xDC, 0x54, 0xA3, 0x3D, 0xC3, 0x86, 0xBE, 0x37, 0x83, 0x5A, 0x22, 0xFC,
    0x77, 0x45, 0xDC, 0x6A, 0xE0, 0x31, 0x2E, 0xA4, 0x30, 0x8C, 0xBF, 0x9F, 0xD2, 0x5F, 0x2A, 0x56, 0xDD, 0xD4, 0x42, 0x97,
    0x68, 0x85, 0xD9, 0x2D, 0x9F, 0x17, 0x51, 0x3D, 0xEE, 0x26, 0xEB, 0x4C, 0xC4, 0x79, 0x6C, 0xCF, 0x52, 0xD5, 0xCB, 0x5B,
    0x65, 0xA9, 0xD6, 0x2B, 0x37, 0x0B, 0x72, 0xD3, 0xDD, 0xEE, 0xC6, 0xB5, 0x71, 0x5A, 0xD8, 0x4D, 0x67, 0x92, 0xD0, 0xE0,
    0x15, 0x6D, 0x56, 0x85, 0x17, 0x25, 0xA6, 0xA8, 0x16, 0x2E, 0xB4, 0x4A, 0x7C, 0x76, 0xD2, 0x84, 0x03, 0x1C, 0x4A, 0x47,
    0x95, 0x4F, 0x0B, 0x5D, 0xA1, 0xFD, 0x8E, 0xCF, 0x17, 0xA9, 0x26, 0xB0, 0xF2, 0xFB, 0xB8, 0x0B, 0x56, 0x32, 0x12, 0xC4,
    0xAC, 0xDB, 0x09, 0x87, 0xD0, 0x65, 0x1E, 0xB2, 0x40, 0xA2, 0x61, 0x4E, 0x7D, 0xD4, 0x4F, 0x97, 0x88, 0xE3, 0x18, 0xCD,
    0x43, 0x6D, 0xC2, 0xD7, 0x2F, 0xDC, 0x83, 0x97, 0xD1, 0x9B, 0xB9, 0xB6, 0x97, 0x4C, 0x47, 0x97, 0x57, 0x58, 0x60, 0xE9,
    0x17, 0xC9, 0xD9, 0x22, 0x08, 0x9E, 0x48, 0xDA, 0xA8, 0x53, 0x7E, 0x53, 0x71, 0x5A, 0x9C, 0xB3, 0x84, 0x77, 0x62, 0x5A,
    0x54, 0x9B, 0xC3, 0xE6, 0x1E, 0x98, 0xB4, 0x15, 0x3E, 0x42, 0xB0, 0xA0, 0x70, 0x09, 0x11, 0x61, 0xA8, 0xB4, 0xAB, 0x84,
    0x28, 0xAF, 0xCD, 0x88, 0x4D, 0x81, 0x5F, 0x08, 0x7E, 0x28,
};

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PSTR   Buffer;
} SW97_ASTR;

typedef struct {
    HANDLE ProcessId;
    SW97_USTR ImageName;
} SW97_PII;

typedef struct {
    void *va;
    ULONG_PTR attrs;
} SW97_WSEX;

typedef struct {
    DWORD cAlpnIds;
    void *rgstrAlpnIds;
    DWORD grbitDisabledProtocols;
    DWORD cDisabledCrypto;
    void *pDisabledCrypto;
    DWORD dwFlags;
} SW97_TLS_PARAMETERS;

typedef struct {
    DWORD dwVersion;
    DWORD dwCredFormat;
    DWORD cCreds;
    const PCCERT_CONTEXT *paCred;
    HCERTSTORE hRootStore;
    DWORD cMappers;
    void **aphMappers;
    DWORD dwSessionLifespan;
    DWORD dwFlags;
    DWORD cTlsParameters;
    SW97_TLS_PARAMETERS *pTlsParameters;
} SW97_SCH_CREDENTIALS;

static LONG  (WINAPI *p_NtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
static LONG  (WINAPI *p_NtQueryVirtualMemory)(HANDLE, const void *, ULONG, void *, SIZE_T, SIZE_T *);
static LONG  (WINAPI *p_RtlUnicodeStringToAnsiString)(SW97_ASTR *, const SW97_USTR *, BOOLEAN);
static void  (WINAPI *p_RtlFreeAnsiString)(SW97_ASTR *);
static BOOL  (WINAPI *p_K32QueryWorkingSetEx)(HANDLE, void *, DWORD);
static UINT  (WINAPI *p_GetSystemFirmwareTable)(DWORD, DWORD, PVOID, DWORD);

static BOOL  (WINAPI *p_CreateWellKnownSid)(WELL_KNOWN_SID_TYPE, PSID, PSID, DWORD *);
static BOOL  (WINAPI *p_OpenProcessToken)(HANDLE, DWORD, PHANDLE);
static BOOL  (WINAPI *p_DuplicateTokenEx)(HANDLE, DWORD, LPSECURITY_ATTRIBUTES, SECURITY_IMPERSONATION_LEVEL, TOKEN_TYPE, PHANDLE);
static BOOL  (WINAPI *p_CreateRestrictedToken)(HANDLE, DWORD, DWORD, PSID_AND_ATTRIBUTES, DWORD, PLUID_AND_ATTRIBUTES, DWORD, PSID_AND_ATTRIBUTES, PHANDLE);
static BOOL  (WINAPI *p_CheckTokenMembership)(HANDLE, PSID, PBOOL);
static BOOL  (WINAPI *p_CheckTokenMembershipEx)(HANDLE, PSID, DWORD, PBOOL);

static int   (WSAAPI *p_WSAStartup)(WORD, LPWSADATA);
static int   (WSAAPI *p_WSACleanup)(void);
static SOCKET (WSAAPI *p_socket)(int, int, int);
static int   (WSAAPI *p_bind)(SOCKET, const struct sockaddr *, int);
static int   (WSAAPI *p_getsockname)(SOCKET, struct sockaddr *, int *);
static int   (WSAAPI *p_closesocket)(SOCKET);
static DWORD (WINAPI *p_GetExtendedUdpTable)(PVOID, PDWORD, BOOL, ULONG, int, ULONG);
static LONG  (WINAPI *p_DnsValidateName_W)(LPCWSTR, int);

static NTSTATUS (WINAPI *p_BCryptOpenAlgorithmProvider)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
static NTSTATUS (WINAPI *p_BCryptCloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
static NTSTATUS (WINAPI *p_BCryptSetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptGenerateSymmetricKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptGenerateKeyPair)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptFinalizeKeyPair)(BCRYPT_KEY_HANDLE, ULONG);
static NTSTATUS (WINAPI *p_BCryptDuplicateKey)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptDestroyKey)(BCRYPT_KEY_HANDLE);
static NTSTATUS (WINAPI *p_BCryptEncrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptSignHash)(BCRYPT_KEY_HANDLE, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptVerifySignature)(BCRYPT_KEY_HANDLE, void *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);

static PCCERT_CONTEXT (WINAPI *p_CertCreateCertificateContext)(DWORD, const BYTE *, DWORD);
static BOOL (WINAPI *p_CertFreeCertificateContext)(PCCERT_CONTEXT);
static HCERTSTORE (WINAPI *p_CertOpenStore)(LPCSTR, DWORD, HCRYPTPROV_LEGACY, DWORD, const void *);
static BOOL (WINAPI *p_CertCloseStore)(HCERTSTORE, DWORD);
static BOOL (WINAPI *p_CertAddEncodedCertificateToStore)(HCERTSTORE, DWORD, const BYTE *, DWORD, DWORD, PCCERT_CONTEXT *);
static LONG (WINAPI *p_WinVerifyTrust)(HWND, GUID *, LPVOID);
static CRYPT_PROVIDER_DATA *(WINAPI *p_WTHelperProvDataFromStateData)(HANDLE);
static CRYPT_PROVIDER_SGNR *(WINAPI *p_WTHelperGetProvSignerFromChain)(CRYPT_PROVIDER_DATA *, DWORD, BOOL, DWORD);

static SECURITY_STATUS (WINAPI *p_AcquireCredentialsHandleW)(LPWSTR, LPWSTR, unsigned long, void *, void *, SEC_GET_KEY_FN, void *, PCredHandle, PTimeStamp);
static SECURITY_STATUS (WINAPI *p_QueryCredentialsAttributesW)(PCredHandle, unsigned long, void *);
static SECURITY_STATUS (WINAPI *p_FreeCredentialsHandle)(PCredHandle);

static SC_HANDLE (WINAPI *p_OpenSCManagerW)(LPCWSTR, LPCWSTR, DWORD);
static SC_HANDLE (WINAPI *p_OpenServiceW)(SC_HANDLE, LPCWSTR, DWORD);
static BOOL      (WINAPI *p_CloseServiceHandle)(SC_HANDLE);
static BOOL      (WINAPI *p_ControlServiceExW)(SC_HANDLE, DWORD, DWORD, PVOID);

static struct {
    BYTE *priv, *noacc, *view, *guard_pages;
    HANDLE map;
    BYTE sid_world[SECURITY_MAX_SID_SIZE], sid_users[SECURITY_MAX_SID_SIZE];
    int has_sids;
    HANDLE imp_tok, rest_tok;
    int wsa_ok;
    SOCKET udp6;
    USHORT udp6_port;
    BCRYPT_ALG_HANDLE gcm_alg, ccm_alg, rsa_alg;
    BCRYPT_KEY_HANDLE gcm_key, ccm_key, rsa_key;
    PCCERT_CONTEXT leaf_ctx;
    HCERTSTORE extra_store;
    SC_HANDLE scm, evlog;
} D5;

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)d;

    switch (op) {
    case 0: { /* NtQuerySystemInformation(SystemProcessIdInformation = 88) */
        uint32_t mode = a % 8u;
        ULONG rl = 0xDEADu;
        LONG st;
        if (!p_NtQuerySystemInformation) { snprintf(v, vn, "ac_pii:noexp"); break; }
        if (mode == 0u) {
            st = p_NtQuerySystemInformation(88, NULL, (b & 1u) ? (ULONG)sizeof(SW97_PII) : 4u, &rl);
            snprintf(v, vn, "ac_pii:null%u:%08lX,r%d", b & 1u, H(st), rl == sizeof(SW97_PII) ? 1 : (rl == 0xDEADu ? -1 : 2));
        } else if (mode == 1u) {
            SW97_PII pii;
            ULONG lens[3] = { 0u, 4u, (ULONG)sizeof(SW97_PII) - 1u };
            memset(&pii, 0, sizeof(pii));
            pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
            st = p_NtQuerySystemInformation(88, &pii, lens[b % 3u], &rl);
            snprintf(v, vn, "ac_pii:len%u:%08lX,r%d", b % 3u, H(st), rl == sizeof(SW97_PII) ? 1 : 0);
        } else if (mode == 2u) {
            SW97_PII pii;
            memset(&pii, 0, sizeof(pii));
            pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
            pii.ImageName.Length = 2;
            st = p_NtQuerySystemInformation(88, &pii, (ULONG)sizeof(pii), &rl);
            snprintf(v, vn, "ac_pii:nzlen:%08lX", H(st));
        } else if (mode == 3u) {
            SW97_PII pii;
            memset(&pii, 0, sizeof(pii));
            pii.ProcessId = (HANDLE)(ULONG_PTR)((b & 1u) ? 0u : 4u);
            st = p_NtQuerySystemInformation(88, &pii, (ULONG)sizeof(pii), &rl);
            snprintf(v, vn, "ac_pii:sys%u:%08lX,l%u", b & 1u, H(st), (unsigned)pii.ImageName.Length);
        } else if (mode == 4u || mode == 5u) {
            /* MaximumLength preservation check (x64 updates to need; WoW64 preserves caller's) */
            SW97_PII pii;
            WCHAR tiny[4];
            USHORT init_max = (mode == 4u) ? 0u : 4u;
            memset(&pii, 0, sizeof(pii));
            pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
            pii.ImageName.MaximumLength = init_max;
            pii.ImageName.Buffer = (mode == 4u) ? NULL : tiny;
            st = p_NtQuerySystemInformation(88, &pii, (ULONG)sizeof(pii), &rl);
            snprintf(v, vn, "ac_pii:small%u:%08lX,pres%d,gt%d",
                     mode - 4u, H(st), pii.ImageName.MaximumLength == init_max ? 1 : 0,
                     pii.ImageName.MaximumLength > init_max ? 1 : 0);
        } else if (mode == 6u) {
            SW97_PII pii;
            memset(&pii, 0, sizeof(pii));
            pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
            pii.ImageName.MaximumLength = 512;
            pii.ImageName.Buffer = (PWSTR)((b & 1u) ? g_noaccess : g_ro_page);
            st = p_NtQuerySystemInformation(88, &pii, (ULONG)sizeof(pii), &rl);
            snprintf(v, vn, "ac_pii:badb%u:%08lX", b & 1u, H(st));
        } else {
            SW97_PII pii;
            WCHAR ibuf[512];
            memset(&pii, 0, sizeof(pii));
            memset(ibuf, 0, sizeof(ibuf));
            pii.ProcessId = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
            pii.ImageName.MaximumLength = sizeof(ibuf);
            pii.ImageName.Buffer = ibuf;
            st = p_NtQuerySystemInformation(88, &pii, (ULONG)sizeof(pii), &rl);
            snprintf(v, vn, "ac_pii:ok:%08lX,lgt0=%d,bs%d", H(st),
                     pii.ImageName.Length > 0 ? 1 : 0, (pii.ImageName.Length >= 2 && ibuf[0] == L'\\') ? 1 : 0);
        }
        break;
    }
    case 1: { /* RtlUnicodeStringToAnsiString (MaxLen=0 + truncation + alloc) */
        static const WCHAR kSrc[] = L"hello";
        static const USHORT kMaxs[6] = { 0, 1, 3, 5, 6, 16 };
        SW97_USTR src = { 10, 12, (PWSTR)kSrc };
        uint32_t m = a % 7u;
        if (!p_RtlUnicodeStringToAnsiString) { snprintf(v, vn, "ac_u2a:noexp"); break; }
        if (m < 6u) {
            char buf[20];
            SW97_ASTR dst;
            LONG st;
            memset(buf, 'Z', sizeof(buf));
            dst.Length = 99;
            dst.MaximumLength = kMaxs[m];
            dst.Buffer = buf;
            st = p_RtlUnicodeStringToAnsiString(&dst, &src, FALSE);
            snprintf(v, vn, "ac_u2a:m%u:%08lX,l%u,b0=%02X", (unsigned)kMaxs[m], H(st), (unsigned)dst.Length, (unsigned)(unsigned char)buf[0]);
        } else {
            SW97_ASTR dst;
            LONG st;
            int eq = 0;
            memset(&dst, 0, sizeof(dst));
            st = p_RtlUnicodeStringToAnsiString(&dst, &src, TRUE);
            if (st == 0 && dst.Buffer && dst.Length == 5 && memcmp(dst.Buffer, "hello", 5) == 0) eq = 1;
            if (st == 0 && p_RtlFreeAnsiString) p_RtlFreeAnsiString(&dst);
            snprintf(v, vn, "ac_u2a:alloc:%08lX,eq%d", H(st), eq);
        }
        break;
    }
    case 2: { /* QueryWorkingSetEx + NtQueryVirtualMemory(cls=1,4) */
        if (!p_K32QueryWorkingSetEx || !p_NtQueryVirtualMemory || !D5.priv || !D5.noacc || !D5.view) {
            snprintf(v, vn, "ac_ws:noexp");
            break;
        }
        if (a & 1u) {
            SW97_WSEX ent[4];
            BOOL ok;
            DWORD gle;
            SIZE_T rl = 0;
            LONG st;
            D5.priv[0] = (BYTE)(a & 0xFFu);
            D5.view[0] = (BYTE)(b & 0xFFu);
            memset(ent, 0, sizeof(ent));
            ent[0].va = D5.priv;
            ent[1].va = D5.view;
            ent[2].va = D5.noacc;
            ent[3].va = NULL;
            SetLastError(0x12345678u);
            ok = p_K32QueryWorkingSetEx(GetCurrentProcess(), ent, (DWORD)sizeof(ent));
            gle = GetLastError();
            {
                int p_ok = ((ent[0].attrs & 1u) && ((ent[0].attrs >> 1) & 7u) == 0u && ((ent[0].attrs >> 15) & 1u) == 0u) ? 1 : 0;
                int v_ok = ((ent[1].attrs & 1u) && ((ent[1].attrs >> 15) & 1u) == 1u) ? 1 : 0;
                int na_z = (ent[2].attrs == 0u) ? 1 : 0;
                SetLastError(0x55AA3311u);
                st = p_NtQueryVirtualMemory(GetCurrentProcess(), NULL, 4, ent, sizeof(ent), &rl);
                snprintf(v, vn, "ac_wsex:ok%d,le%d,p%d,v%d,na%d|q%08lX,rl%d,le2=%d",
                         ok ? 1 : 0, gle == 0x12345678u ? 1 : 0, p_ok, v_ok, na_z,
                         H(st), rl == sizeof(ent) ? 1 : 0, GetLastError() == 0x55AA3311u ? 1 : 0);
            }
        } else {
            ULONG_PTR small_ws[2] = { 0, 0 };
            SIZE_T ret = 0xDEADBEEFu;
            LONG st = p_NtQueryVirtualMemory(GetCurrentProcess(), NULL, 1, small_ws, sizeof(small_ws), &ret);
            snprintf(v, vn, "ac_ws1:%08lX,ngt1=%d,unch%d", H(st), small_ws[0] > 1u ? 1 : 0, ret == (SIZE_T)0xDEADBEEFu ? 1 : 0);
        }
        break;
    }
    case 3: { /* CheckTokenMembership (+Ex) restricted SIDs & pointer probes */
        uint32_t m = a % 5u;
        BOOL mem = TRUE, r = FALSE;
        DWORD e = 0;
        if (!p_CheckTokenMembership || !D5.has_sids) { snprintf(v, vn, "ac_tok:noexp"); break; }
        SetLastError(0);
        if (m == 0u) {
            r = p_CheckTokenMembership(NULL, D5.sid_world, (BOOL *)g_ro_page);
            e = GetLastError();
            snprintf(v, vn, "ac_tok:ro:r%d,e%lu", r ? 1 : 0, H(e));
        } else if (m == 1u) {
            r = p_CheckTokenMembership(NULL, g_noaccess, &mem);
            e = GetLastError();
            snprintf(v, vn, "ac_tok:na:r%d,e%lu", r ? 1 : 0, H(e));
        } else if (m == 2u) {
            if (!p_CheckTokenMembershipEx) { snprintf(v, vn, "ac_tok:ex:noexp"); break; }
            r = p_CheckTokenMembershipEx(NULL, D5.sid_world, 0xFFu, (BOOL *)g_ro_page);
            e = GetLastError();
            snprintf(v, vn, "ac_tok:exro:r%d,e%lu", r ? 1 : 0, H(e));
        } else if (m == 3u) {
            if (!D5.rest_tok) { snprintf(v, vn, "ac_tok:norest"); break; }
            {
                BOOL mw = FALSE, mu = TRUE;
                BOOL r1 = p_CheckTokenMembership(D5.rest_tok, D5.sid_world, &mw);
                BOOL r2 = p_CheckTokenMembership(D5.rest_tok, D5.sid_users, &mu);
                snprintf(v, vn, "ac_tok:rest:w%d/%d,u%d/%d", r1 ? 1 : 0, mw ? 1 : 0, r2 ? 1 : 0, mu ? 1 : 0);
            }
        } else {
            if (!D5.imp_tok) { snprintf(v, vn, "ac_tok:noimp"); break; }
            {
                BOOL mw = FALSE, mu = FALSE;
                BOOL r1 = p_CheckTokenMembership(D5.imp_tok, D5.sid_world, &mw);
                BOOL r2 = p_CheckTokenMembership(D5.imp_tok, D5.sid_users, &mu);
                snprintf(v, vn, "ac_tok:imp:w%d/%d,u%d/%d", r1 ? 1 : 0, mw ? 1 : 0, r2 ? 1 : 0, mu ? 1 : 0);
            }
        }
        break;
    }
    case 4: { /* GetExtendedUdpTable(AF_INET6, UDP_TABLE_BASIC / UDP_TABLE_OWNER_PID) */
        DWORD sz = 0, pid_sz = 0, rc1, rc2 = 999, rc3;
        int s24 = 0, s28 = 0, found = 0, exact_ok = 0;
        if (!p_GetExtendedUdpTable || D5.udp6 == INVALID_SOCKET || !D5.guard_pages) {
            snprintf(v, vn, "ac_udp6:noexp");
            break;
        }
        rc1 = p_GetExtendedUdpTable(NULL, &sz, FALSE, AF_INET6, 0 /* UDP_TABLE_BASIC */, 0);
        s24 = (rc1 == ERROR_INSUFFICIENT_BUFFER && sz >= 4u + 24u && ((sz - 4u) % 24u) == 0u) ? 1 : 0;
        for (int tries = 0; tries < 4 && s24 && sz <= 4096u; tries++) {
            BYTE *exact = D5.guard_pages + 4096u - sz;
            DWORD sz2 = sz;
            rc2 = p_GetExtendedUdpTable(exact, &sz2, FALSE, AF_INET6, 0, 0);
            if (rc2 == ERROR_INSUFFICIENT_BUFFER) { sz = sz2; continue; }
            if (rc2 == NO_ERROR) {
                DWORD n = 0;
                memcpy(&n, exact, 4);
                exact_ok = (n >= 1u && 4u + n * 24u <= sz2) ? 1 : 0;
                for (DWORD i = 0; i < n; i++) {
                    DWORD port = 0;
                    memcpy(&port, exact + 4u + i * 24u + 20u, 4);
                    if ((USHORT)port == D5.udp6_port) { found = 1; break; }
                }
            }
            break;
        }
        rc3 = p_GetExtendedUdpTable(NULL, &pid_sz, FALSE, AF_INET6, 1 /* UDP_TABLE_OWNER_PID */, 0);
        s28 = (rc3 == ERROR_INSUFFICIENT_BUFFER && pid_sz >= 4u + 28u && ((pid_sz - 4u) % 28u) == 0u) ? 1 : 0;
        snprintf(v, vn, "ac_udp6:s24=%d,ex%d,f%d,s28=%d", s24, exact_ok, found, s28);
        break;
    }
    case 5: { /* DnsValidateName_W IDN + ASCII + invalid formats */
        static const WCHAR *const kDns[11] = {
            L"x\x00E9.example",
            L"caf\x00E9.test",
            L"\x00FC" L"ber.de",
            L"host.example",
            L"a_b.example",
            L"-bad.example",
            L"bad-.example",
            L"a..b",
            L"*.example",
            L"",
            NULL
        };
        uint32_t ni = a % 11u;
        int fmt = (int)(b % 6u);
        LONG rc;
        if (!p_DnsValidateName_W) { snprintf(v, vn, "ac_dns:noexp"); break; }
        rc = p_DnsValidateName_W(kDns[ni], fmt);
        snprintf(v, vn, "ac_dns:%u,f%d:rc%lu", ni, fmt, H(rc));
        break;
    }
    case 6: { /* GetSystemFirmwareTable('RSMB', 0) header layout */
        UINT rsz, bad_r, tiny_r;
        DWORD bad_e = 0, tiny_e = 0;
        BYTE tiny[4];
        int gt8 = 0, hmatch = 0, vok = 0;
        if (!p_GetSystemFirmwareTable) { snprintf(v, vn, "ac_rsmb:noexp"); break; }
        SetLastError(0);
        bad_r = p_GetSystemFirmwareTable(0x58585858u /* XXXX */, 0, NULL, 0);
        bad_e = GetLastError();
        rsz = p_GetSystemFirmwareTable(0x52534D42u /* RSMB */, 0, NULL, 0);
        gt8 = (rsz > 8u) ? 1 : 0;
        SetLastError(0);
        tiny_r = p_GetSystemFirmwareTable(0x52534D42u, 0, tiny, sizeof(tiny));
        tiny_e = GetLastError();
        if (rsz > 8u && rsz <= 262144u) {
            BYTE *buf = (BYTE *)malloc(rsz);
            if (buf) {
                UINT got = p_GetSystemFirmwareTable(0x52534D42u, 0, buf, rsz);
                if (got == rsz) {
                    DWORD pay_len = 0;
                    memcpy(&pay_len, buf + 4, 4);
                    hmatch = (pay_len + 8u == rsz) ? 1 : 0;
                    vok = (buf[1] >= 2u) ? 1 : 0;
                }
                free(buf);
            }
        }
        snprintf(v, vn, "ac_rsmb:b%u/%lu,gt8=%d,t%d/%lu,hm%d,v%d",
                 bad_r, H(bad_e), gt8, tiny_r == rsz ? 1 : 0, H(tiny_e), hmatch, vok);
        break;
    }
    case 7: { /* BCrypt AEAD chained AAD (GCM & CCM) + PAD_PSS salt + DuplicateKey */
        if (!p_BCryptEncrypt || !p_BCryptDecrypt || !p_BCryptSignHash || !p_BCryptVerifySignature) {
            snprintf(v, vn, "ac_bc:noexp");
            break;
        }
        if (a & 1u) {
            BCRYPT_KEY_HANDLE key = (b & 1u) ? D5.ccm_key : D5.gcm_key;
            BYTE nonce[12] = { 0xA1,0xA2,0xA3,0xA4,0xA5,0xA6,0xA7,0xA8,0xA9,0xAA,0xAB,0xAC };
            BYTE aad[24], pt[32], ref_ct[32], ref_tag[16], ch_ct[32], ch_tag[16], dec[32], mac[16];
            ULONG n = 0, a1 = 1u + (c % 23u), a2 = 24u - a1;
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
            NTSTATUS s0, s1, s2, s3, s4, d1, d2, d3, d4;
            int eq_enc = 0, eq_dec = 0, cb_ok = 0;
            if (!key) { snprintf(v, vn, "ac_bc:nokey"); break; }
            for (int i = 0; i < 24; i++) aad[i] = (BYTE)(0x30 + i + (b & 7));
            for (int i = 0; i < 32; i++) pt[i]  = (BYTE)(0x50 + i + (c & 7));

            memset(&ai, 0, sizeof(ai));
            ai.cbSize = sizeof(ai); ai.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
            ai.pbNonce = nonce; ai.cbNonce = 12; ai.pbAuthData = aad; ai.cbAuthData = 24;
            ai.pbTag = ref_tag; ai.cbTag = 16;
            s0 = p_BCryptEncrypt(key, pt, 32, &ai, NULL, 0, ref_ct, 32, &n, 0);

            memset(mac, 0, sizeof(mac)); memset(ch_tag, 0, sizeof(ch_tag));
            memset(&ai, 0, sizeof(ai));
            ai.cbSize = sizeof(ai); ai.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
            ai.pbNonce = nonce; ai.cbNonce = 12; ai.pbTag = ch_tag; ai.cbTag = 16;
            ai.pbMacContext = mac; ai.cbMacContext = sizeof(mac);
            ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            ai.pbAuthData = aad; ai.cbAuthData = a1;
            s1 = p_BCryptEncrypt(key, NULL, 0, &ai, NULL, 0, NULL, 0, &n, 0);
            cb_ok = (ai.cbAAD == a1 && (ai.dwFlags & BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG) != 0) ? 1 : 0;
            ai.pbAuthData = aad + a1; ai.cbAuthData = a2;
            s2 = p_BCryptEncrypt(key, NULL, 0, &ai, NULL, 0, NULL, 0, &n, 0);
            cb_ok &= (ai.cbAAD == 24u) ? 1 : 0;
            ai.pbAuthData = NULL; ai.cbAuthData = 0;
            s3 = p_BCryptEncrypt(key, pt, 16, &ai, NULL, 0, ch_ct, 16, &n, 0);
            ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            s4 = p_BCryptEncrypt(key, pt + 16, 16, &ai, NULL, 0, ch_ct + 16, 16, &n, 0);
            if (s0 == 0 && s4 == 0 && memcmp(ch_ct, ref_ct, 32) == 0 && memcmp(ch_tag, ref_tag, 16) == 0) eq_enc = 1;

            memset(mac, 0, sizeof(mac)); memset(dec, 0, sizeof(dec));
            memset(&ai, 0, sizeof(ai));
            ai.cbSize = sizeof(ai); ai.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
            ai.pbNonce = nonce; ai.cbNonce = 12; ai.pbTag = ch_tag; ai.cbTag = 16;
            ai.pbMacContext = mac; ai.cbMacContext = sizeof(mac);
            ai.dwFlags = BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            ai.pbAuthData = aad; ai.cbAuthData = a1;
            d1 = p_BCryptDecrypt(key, NULL, 0, &ai, NULL, 0, NULL, 0, &n, 0);
            ai.pbAuthData = aad + a1; ai.cbAuthData = a2;
            d2 = p_BCryptDecrypt(key, NULL, 0, &ai, NULL, 0, NULL, 0, &n, 0);
            ai.pbAuthData = NULL; ai.cbAuthData = 0;
            d3 = p_BCryptDecrypt(key, ch_ct, 16, &ai, NULL, 0, dec, 16, &n, 0);
            ai.dwFlags &= ~BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG;
            d4 = p_BCryptDecrypt(key, ch_ct + 16, 16, &ai, NULL, 0, dec + 16, 16, &n, 0);
            if (d1 == 0 && d2 == 0 && d3 == 0 && d4 == 0 && memcmp(dec, pt, 32) == 0) eq_dec = 1;

            snprintf(v, vn, "ac_aead%u:s%08lX/%08lX/%08lX/%08lX,cb%d,e%d,d%d",
                     b & 1u, H(s1), H(s2), H(s3), H(s4), cb_ok, eq_enc, eq_dec);
        } else {
            static const ULONG kBadSalts[5] = { 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFDu, 257u, 0x80000000u };
            BYTE hash[32], sig[256], tmp[256];
            ULONG sn = 0, tn = 0;
            BCRYPT_PSS_PADDING_INFO ok_pi, bad_pi;
            NTSTATUS ss, sv, bs, bv, ds = -1, dv = -1;
            BCRYPT_KEY_HANDLE dup = NULL;
            if (!D5.rsa_key) { snprintf(v, vn, "ac_pss:nokey"); break; }
            memset(hash, (int)(b & 0xFFu), sizeof(hash));
            ok_pi.pszAlgId = BCRYPT_SHA256_ALGORITHM;
            ok_pi.cbSalt = (c & 1u) ? 32u : 0u;
            ss = p_BCryptSignHash(D5.rsa_key, &ok_pi, hash, 32, sig, sizeof(sig), &sn, BCRYPT_PAD_PSS);
            sv = (ss == 0) ? p_BCryptVerifySignature(D5.rsa_key, &ok_pi, hash, 32, sig, sn, BCRYPT_PAD_PSS) : ss;
            bad_pi.pszAlgId = BCRYPT_SHA256_ALGORITHM;
            bad_pi.cbSalt = kBadSalts[b % 5u];
            bs = p_BCryptSignHash(D5.rsa_key, &bad_pi, hash, 32, tmp, sizeof(tmp), &tn, BCRYPT_PAD_PSS);
            bv = p_BCryptVerifySignature(D5.rsa_key, &bad_pi, hash, 32, sig, sn, BCRYPT_PAD_PSS);
            if (p_BCryptDuplicateKey && p_BCryptDestroyKey && ss == 0) {
                ds = p_BCryptDuplicateKey(D5.rsa_key, &dup, NULL, 0, 0);
                if (ds == 0 && dup) {
                    dv = p_BCryptVerifySignature(dup, &ok_pi, hash, 32, sig, sn, BCRYPT_PAD_PSS);
                    p_BCryptDestroyKey(dup);
                }
            }
            snprintf(v, vn, "ac_pss%u:ok%08lX/%08lX(n%lu),bad%08lX/%08lX,dup%08lX/%08lX",
                     b % 5u, H(ss), H(sv), H(sn), H(bs), H(bv), H(ds), H(dv));
        }
        break;
    }
    case 8: { /* WinVerifyTrust WTD_CHOICE_CERT */
        static const GUID kCertVerify = { 0x189A3842, 0x3041, 0x11D1, { 0x85, 0xE1, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
        GUID act = kCertVerify;
        WINTRUST_DATA wd;
        WINTRUST_CERT_INFO wci;
        LONG r1, rcl = 0;
        uint32_t m = a % 4u;
        int has_sd = 0, ch_len = 0;
        if (!p_WinVerifyTrust || !D5.leaf_ctx || !D5.extra_store) { snprintf(v, vn, "ac_wvt:noexp"); break; }
        memset(&wd, 0, sizeof(wd));
        memset(&wci, 0, sizeof(wci));
        wd.cbStruct = sizeof(wd);
        wd.dwUIChoice = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwUnionChoice = WTD_CHOICE_CERT;
        wci.cbStruct = sizeof(wci);
        wci.pcwszDisplayName = L"SW97Cert";

        if (m == 0u) {
            wd.pCert = NULL;
            wd.dwStateAction = WTD_STATEACTION_IGNORE;
            r1 = p_WinVerifyTrust(NULL, &act, &wd);
            snprintf(v, vn, "ac_wvt:null:%08lX", H(r1));
        } else if (m == 1u) {
            wci.psCertContext = NULL;
            wd.pCert = &wci;
            wd.dwStateAction = WTD_STATEACTION_IGNORE;
            r1 = p_WinVerifyTrust(NULL, &act, &wd);
            snprintf(v, vn, "ac_wvt:nctx:%08lX", H(r1));
        } else if (m == 2u) {
            wci.psCertContext = (CERT_CONTEXT *)D5.leaf_ctx;
            wd.pCert = &wci;
            wd.dwStateAction = WTD_STATEACTION_IGNORE;
            r1 = p_WinVerifyTrust(NULL, &act, &wd);
            snprintf(v, vn, "ac_wvt:part:%08lX", H(r1));
        } else {
            HCERTSTORE st = D5.extra_store;
            wci.psCertContext = (CERT_CONTEXT *)D5.leaf_ctx;
            wci.chStores = 1;
            wci.pahStores = &st;
            wd.pCert = &wci;
            wd.dwStateAction = WTD_STATEACTION_VERIFY;
            r1 = p_WinVerifyTrust(NULL, &act, &wd);
            if (wd.hWVTStateData) {
                has_sd = 1;
                if (p_WTHelperProvDataFromStateData && p_WTHelperGetProvSignerFromChain) {
                    CRYPT_PROVIDER_DATA *pd = p_WTHelperProvDataFromStateData(wd.hWVTStateData);
                    CRYPT_PROVIDER_SGNR *sg = pd ? p_WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
                    if (sg) ch_len = (int)sg->csCertChain;
                }
                wd.dwStateAction = WTD_STATEACTION_CLOSE;
                rcl = p_WinVerifyTrust(NULL, &act, &wd);
            }
            snprintf(v, vn, "ac_wvt:root:%08lX,sd%d,ch%d,cl%08lX", H(r1), has_sd, ch_len, H(rcl));
        }
        break;
    }
    case 9: { /* AcquireCredentialsHandleW SCH_CREDENTIALS v5 + ControlServiceExW / SCM error codes */
        if (a & 1u) {
            SW97_TLS_PARAMETERS tp;
            SW97_SCH_CREDENTIALS sc;
            CredHandle ch;
            TimeStamp ts;
            SECURITY_STATUS r1, rq = -1;
            SecPkgCred_SupportedProtocols sp;
            uint32_t m = b % 3u;
            if (!p_AcquireCredentialsHandleW || !p_FreeCredentialsHandle) { snprintf(v, vn, "ac_sch:noexp"); break; }
            memset(&tp, 0, sizeof(tp));
            memset(&sc, 0, sizeof(sc));
            memset(&ch, 0, sizeof(ch));
            memset(&ts, 0, sizeof(ts));
            memset(&sp, 0, sizeof(sp));
            sc.dwVersion = 5;
            sc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_DISABLE_RECONNECTS;
            if (m == 1u) {
                tp.grbitDisabledProtocols = 0x00002000u; /* SP_PROT_TLS1_3_CLIENT */
                sc.cTlsParameters = 1;
                sc.pTlsParameters = &tp;
            } else if (m == 2u) {
                tp.grbitDisabledProtocols = 0xFFFFFFFFu;
                sc.cTlsParameters = 1;
                sc.pTlsParameters = &tp;
            }
            r1 = p_AcquireCredentialsHandleW(NULL, (LPWSTR)L"Microsoft Unified Security Protocol Provider",
                                             SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL, &ch, &ts);
            if (r1 == SEC_E_OK) {
                if (p_QueryCredentialsAttributesW)
                    rq = p_QueryCredentialsAttributesW(&ch, SECPKG_ATTR_SUPPORTED_PROTOCOLS, &sp);
                p_FreeCredentialsHandle(&ch);
            }
            snprintf(v, vn, "ac_sch%u:%08lX,q%08lX,t12=%d,t13=%d",
                     m, H(r1), H(rq),
                     (sp.grbitProtocol & 0x00000800u) ? 1 : 0,
                     (sp.grbitProtocol & 0x00002000u) ? 1 : 0);
        } else {
            uint32_t m = b % 4u;
            if (!p_ControlServiceExW || !D5.scm) { snprintf(v, vn, "ac_scm:noexp"); break; }
            if (m == 0u) {
                SC_HANDLE bad = NULL;
                DWORD e;
                SetLastError(0);
                bad = p_OpenServiceW ? p_OpenServiceW(D5.scm, L"SW97_NoSuchService_XYZ", SERVICE_QUERY_STATUS) : NULL;
                e = GetLastError();
                if (bad && p_CloseServiceHandle) p_CloseServiceHandle(bad);
                snprintf(v, vn, "ac_scm:miss:h%d,e%lu", bad != NULL ? 1 : 0, H(e));
            } else if (m == 1u) {
                SERVICE_CONTROL_STATUS_REASON_PARAMSW p;
                BOOL r;
                DWORD e;
                memset(&p, 0, sizeof(p));
                SetLastError(0);
                r = p_ControlServiceExW(NULL, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STATUS_REASON_INFO, &p);
                e = GetLastError();
                snprintf(v, vn, "ac_scm:nullh:r%d,e%lu", r ? 1 : 0, H(e));
            } else if (m == 2u) {
                /* Guard-page probe: 7 DWORDs writable, last 2 DWORDs of ServiceStatus hit PAGE_NOACCESS */
                if (!D5.evlog || !D5.guard_pages) { snprintf(v, vn, "ac_scm:noev"); break; }
                {
                    size_t short_sz = 2 * sizeof(void *) + 7 * sizeof(DWORD);
                    BYTE *edge = D5.guard_pages + 4096u - short_sz;
                    BOOL r;
                    DWORD e;
                    memset(edge, 0, short_sz);
                    SetLastError(0);
                    r = p_ControlServiceExW(D5.evlog, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STATUS_REASON_INFO, edge);
                    e = GetLastError();
                    snprintf(v, vn, "ac_scm:edge:r%d,e%lu", r ? 1 : 0, H(e));
                }
            } else {
                SERVICE_CONTROL_STATUS_REASON_PARAMSW p;
                BOOL r;
                DWORD e;
                if (!D5.evlog) { snprintf(v, vn, "ac_scm:noev"); break; }
                memset(&p, 0xCC, sizeof(p));
                p.dwReason = 0; p.pszComment = NULL;
                SetLastError(0);
                r = p_ControlServiceExW(D5.evlog, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_STATUS_REASON_INFO, &p);
                e = GetLastError();
                snprintf(v, vn, "ac_scm:ok:r%d,e%lu,run%d,pnz%d,fz%d",
                         r ? 1 : 0, H(e),
                         (r && p.ServiceStatus.dwCurrentState == SERVICE_RUNNING) ? 1 : 0,
                         (r && p.ServiceStatus.dwProcessId != 0u && p.ServiceStatus.dwProcessId != 0xCCCCCCCCu) ? 1 : 0,
                         (r && p.ServiceStatus.dwServiceFlags == 0u) ? 1 : 0);
            }
        }
        break;
    }
    }
}

static void fuzz_s97_ac_sec_net_vm(void)
{
    const uint64_t seed = 0x9705414353454305ULL;
    HMODULE mnt  = GetModuleHandleW(L"ntdll.dll");
    HMODULE mk32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE mkb  = GetModuleHandleW(L"kernelbase.dll");
    HMODULE madv = LoadLibraryA("advapi32.dll");
    HMODULE mws2 = LoadLibraryA("ws2_32.dll");
    HMODULE miph = LoadLibraryA("iphlpapi.dll");
    HMODULE mdns = LoadLibraryA("dnsapi.dll");
    HMODULE mbcr = LoadLibraryA("bcrypt.dll");
    HMODULE mc32 = LoadLibraryA("crypt32.dll");
    HMODULE mwt  = LoadLibraryA("wintrust.dll");
    HMODULE msec = LoadLibraryA("secur32.dll");
    DWORD oldp = 0;
    int ok;

    memset(&D5, 0, sizeof(D5));
    D5.udp6 = INVALID_SOCKET;

    LOAD(mnt, NtQuerySystemInformation);
    LOAD(mnt, NtQueryVirtualMemory);
    LOAD(mnt, RtlUnicodeStringToAnsiString);
    LOAD(mnt, RtlFreeAnsiString);
    LOAD(mk32, K32QueryWorkingSetEx);
    LOAD(mk32, GetSystemFirmwareTable);

    LOAD(madv, CreateWellKnownSid);
    LOAD(madv, OpenProcessToken);
    LOAD(madv, DuplicateTokenEx);
    LOAD(madv, CreateRestrictedToken);
    LOAD(madv, CheckTokenMembership);
    LOAD(mkb, CheckTokenMembershipEx);

    LOAD(mws2, WSAStartup); LOAD(mws2, WSACleanup);
    LOAD(mws2, socket); LOAD(mws2, bind); LOAD(mws2, getsockname); LOAD(mws2, closesocket);
    LOAD(miph, GetExtendedUdpTable);
    LOAD(mdns, DnsValidateName_W);

    LOAD(mbcr, BCryptOpenAlgorithmProvider); LOAD(mbcr, BCryptCloseAlgorithmProvider);
    LOAD(mbcr, BCryptSetProperty); LOAD(mbcr, BCryptGenerateSymmetricKey);
    LOAD(mbcr, BCryptGenerateKeyPair); LOAD(mbcr, BCryptFinalizeKeyPair);
    LOAD(mbcr, BCryptDuplicateKey); LOAD(mbcr, BCryptDestroyKey);
    LOAD(mbcr, BCryptEncrypt); LOAD(mbcr, BCryptDecrypt);
    LOAD(mbcr, BCryptSignHash); LOAD(mbcr, BCryptVerifySignature);

    LOAD(mc32, CertCreateCertificateContext); LOAD(mc32, CertFreeCertificateContext);
    LOAD(mc32, CertOpenStore); LOAD(mc32, CertCloseStore); LOAD(mc32, CertAddEncodedCertificateToStore);
    LOAD(mwt, WinVerifyTrust); LOAD(mwt, WTHelperProvDataFromStateData); LOAD(mwt, WTHelperGetProvSignerFromChain);

    LOAD(msec, AcquireCredentialsHandleW); LOAD(msec, QueryCredentialsAttributesW); LOAD(msec, FreeCredentialsHandle);
    LOAD(madv, OpenSCManagerW); LOAD(madv, OpenServiceW); LOAD(madv, CloseServiceHandle); LOAD(madv, ControlServiceExW);

    /* WorkingSet pages + guard page pair */
    D5.priv = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    D5.noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    D5.map = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    if (D5.map) D5.view = (BYTE *)MapViewOfFile(D5.map, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 4096);
    D5.guard_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (D5.guard_pages) VirtualProtect(D5.guard_pages + 4096, 4096, PAGE_NOACCESS, &oldp);

    /* SIDs + impersonation & restricted tokens */
    if (p_CreateWellKnownSid) {
        DWORD l1 = sizeof(D5.sid_world), l2 = sizeof(D5.sid_users);
        if (p_CreateWellKnownSid(WinWorldSid, NULL, D5.sid_world, &l1) &&
            p_CreateWellKnownSid(WinBuiltinUsersSid, NULL, D5.sid_users, &l2)) {
            D5.has_sids = 1;
            if (p_OpenProcessToken && p_DuplicateTokenEx && p_CreateRestrictedToken) {
                HANDLE proc = NULL;
                if (p_OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &proc) && proc) {
                    if (p_DuplicateTokenEx(proc, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &D5.imp_tok) && D5.imp_tok) {
                        SID_AND_ATTRIBUTES rest;
                        rest.Sid = D5.sid_world;
                        rest.Attributes = 0;
                        p_CreateRestrictedToken(D5.imp_tok, 0, 0, NULL, 0, NULL, 1, &rest, &D5.rest_tok);
                    }
                    CloseHandle(proc);
                }
            }
        }
    }

    /* Bound IPv6 UDP socket for GetExtendedUdpTable */
    if (p_WSAStartup && p_socket && p_bind && p_getsockname) {
        WSADATA wsa;
        if (p_WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            D5.wsa_ok = 1;
            D5.udp6 = p_socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
            if (D5.udp6 != INVALID_SOCKET) {
                struct sockaddr_in6 sin6;
                int slen = (int)sizeof(sin6);
                memset(&sin6, 0, sizeof(sin6));
                sin6.sin6_family = AF_INET6;
                sin6.sin6_addr.s6_addr[15] = 1;
                if (p_bind(D5.udp6, (struct sockaddr *)&sin6, (int)sizeof(sin6)) == 0 &&
                    p_getsockname(D5.udp6, (struct sockaddr *)&sin6, &slen) == 0) {
                    D5.udp6_port = sin6.sin6_port;
                } else {
                    p_closesocket(D5.udp6);
                    D5.udp6 = INVALID_SOCKET;
                }
            }
        }
    }

    /* BCrypt reusable keys (generated once so 200 steps finish in <1s) */
    if (p_BCryptOpenAlgorithmProvider && p_BCryptSetProperty && p_BCryptGenerateSymmetricKey) {
        BYTE kb[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        if (p_BCryptOpenAlgorithmProvider(&D5.gcm_alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 &&
            p_BCryptSetProperty(D5.gcm_alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                (ULONG)((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(WCHAR)), 0) == 0)
            p_BCryptGenerateSymmetricKey(D5.gcm_alg, &D5.gcm_key, NULL, 0, kb, 16, 0);
        if (p_BCryptOpenAlgorithmProvider(&D5.ccm_alg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0 &&
            p_BCryptSetProperty(D5.ccm_alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CCM,
                                (ULONG)((wcslen(BCRYPT_CHAIN_MODE_CCM) + 1) * sizeof(WCHAR)), 0) == 0)
            p_BCryptGenerateSymmetricKey(D5.ccm_alg, &D5.ccm_key, NULL, 0, kb, 16, 0);
    }
    if (p_BCryptOpenAlgorithmProvider && p_BCryptGenerateKeyPair && p_BCryptFinalizeKeyPair) {
        if (p_BCryptOpenAlgorithmProvider(&D5.rsa_alg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0 &&
            p_BCryptGenerateKeyPair(D5.rsa_alg, &D5.rsa_key, 2048, 0) == 0) {
            if (p_BCryptFinalizeKeyPair(D5.rsa_key, 0) != 0 && p_BCryptDestroyKey) {
                p_BCryptDestroyKey(D5.rsa_key);
                D5.rsa_key = NULL;
            }
        }
    }

    /* Offline DER cert + memory store for WTD_CHOICE_CERT */
    if (p_CertCreateCertificateContext && p_CertOpenStore && p_CertAddEncodedCertificateToStore) {
        D5.leaf_ctx = p_CertCreateCertificateContext(X509_ASN_ENCODING, kSw97LeafDer, sizeof(kSw97LeafDer));
        D5.extra_store = p_CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        if (D5.extra_store)
            p_CertAddEncodedCertificateToStore(D5.extra_store, X509_ASN_ENCODING, kSw97RootDer, sizeof(kSw97RootDer),
                                               CERT_STORE_ADD_ALWAYS, NULL);
    }

    /* Read-only SCM handle for EventLog */
    if (p_OpenSCManagerW && p_OpenServiceW) {
        D5.scm = p_OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (D5.scm) D5.evlog = p_OpenServiceW(D5.scm, L"EventLog", SERVICE_INTERROGATE | SERVICE_QUERY_STATUS);
    }

    ok = (mnt != NULL);
    run_domain("s97_ac_sec_net_vm", seed, 10, ok, "nodll", d5_step);

    if (D5.evlog && p_CloseServiceHandle) p_CloseServiceHandle(D5.evlog);
    if (D5.scm && p_CloseServiceHandle) p_CloseServiceHandle(D5.scm);
    if (D5.extra_store && p_CertCloseStore) p_CertCloseStore(D5.extra_store, 0);
    if (D5.leaf_ctx && p_CertFreeCertificateContext) p_CertFreeCertificateContext(D5.leaf_ctx);
    if (D5.rsa_key && p_BCryptDestroyKey) p_BCryptDestroyKey(D5.rsa_key);
    if (D5.rsa_alg && p_BCryptCloseAlgorithmProvider) p_BCryptCloseAlgorithmProvider(D5.rsa_alg, 0);
    if (D5.ccm_key && p_BCryptDestroyKey) p_BCryptDestroyKey(D5.ccm_key);
    if (D5.ccm_alg && p_BCryptCloseAlgorithmProvider) p_BCryptCloseAlgorithmProvider(D5.ccm_alg, 0);
    if (D5.gcm_key && p_BCryptDestroyKey) p_BCryptDestroyKey(D5.gcm_key);
    if (D5.gcm_alg && p_BCryptCloseAlgorithmProvider) p_BCryptCloseAlgorithmProvider(D5.gcm_alg, 0);
    if (D5.udp6 != INVALID_SOCKET && p_closesocket) p_closesocket(D5.udp6);
    if (D5.wsa_ok && p_WSACleanup) p_WSACleanup();
    if (D5.rest_tok) CloseHandle(D5.rest_tok);
    if (D5.imp_tok) CloseHandle(D5.imp_tok);
    if (D5.guard_pages) VirtualFree(D5.guard_pages, 0, MEM_RELEASE);
    if (D5.view) UnmapViewOfFile(D5.view);
    if (D5.map) CloseHandle(D5.map);
    if (D5.noacc) VirtualFree(D5.noacc, 0, MEM_RELEASE);
    if (D5.priv) VirtualFree(D5.priv, 0, MEM_RELEASE);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    common_init();
    printf("# sweep97_oracle: 5 stateful P1/P2-Stub-Burndown & Anti-Cheat-Audit-1-3 domains x 200 steps = 1000 transitions\n");
    fuzz_s97_setup_shell();
    fuzz_s97_ole_comctl_dwm();
    fuzz_s97_netapi_cm_twin();
    fuzz_s97_bt_cryptui_newdev();
    fuzz_s97_ac_sec_net_vm();
    common_cleanup();
    fflush(stdout);
    return 0;
}
