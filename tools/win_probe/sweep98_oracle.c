/*
 * sweep98_oracle.c - Wave #19 Sweep Pack 98:
 *                    Remaining Newly-Implemented / Un-stubbed P1 + P2 DLLs Oracle (5 x 200 = 1,000 steps)
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless, offline, deterministic:
 *   1. fuzz.s98_core_icu_print    (200 steps): ntdll (RtlCheckForOrphanedCriticalSections,
 *                                  RtlInit/SetSize/Commit/Revert/Lock/UnlockMemoryStream),
 *                                  kernel32 (BasepFreeAppCompatData), icu.dll (SortGetHandle,
 *                                  SortCloseHandle, SortGetSearchKey, GetDefaultICUGroupingLetters,
 *                                  GetICUGroupingLetter, CloseDefaultICUGroupingLetters),
 *                                  winspool.drv (PrinterMessageBoxW invalid/non-UI args only,
 *                                  SetAllocFailCount, ConvertAnsi/UnicodeDevModeTo*Devmode),
 *                                  wer.dll (WerpShowNXNotification / invalid-arg consent/upsell),
 *                                  comdlg32.dll (LoadAlterBitmap invalid/valid resource IDs),
 *                                  plus kernelbase/ntdsapi/ucrtbase/msvcrt/wmvcore tail.
 *   2. fuzz.s98_net_sec_web_msi   (200 steps): wininet (7 un-stubbed + 3 new/ordinal exports,
 *                                  offline/invalid-URL only), dnsapi (DnsValidateServerStatus
 *                                  non-routable/invalid only, Dns_GetRandomXid, DnsValidateName*,
 *                                  DnsRecordStringForType/TypeForName, DnsFree), schannel
 *                                  (SslGetMaximumKeySize, SslEmptyCacheW, SslCrackCertificate),
 *                                  kerberos (KerbDomainChangeCallback, KerbKdcCallBack),
 *                                  msv1_0 (SpInitialize/SpShutdown, LsaApLogonTerminated,
 *                                  Msv1_0SubAuthenticationPresent, MsvSamLogoff),
 *                                  urlmon (CoInstall, PrivateCoInstall, CoInternetGetProtocolFlags,
 *                                  #108/#111 + ole32!CoInstall), shdocvw (DllRegisterWindowClasses),
 *                                  msi (MsiSetOfflineContextW), dplayx (gdwDPlaySPRefCount / #6).
 *   3. fuzz.s98_d3d_ddraw_dx      (200 steps): d3dcompiler_46 & d3dcompiler_47 (D3DCompile,
 *                                  D3DCompile2, D3DPreprocess, D3DReflect, DebugSetMute,
 *                                  D3DReturnFailure1), d3d10 & d3d10_1 (D3D10GetVersion,
 *                                  D3D10RegisterLayers), ddraw (DirectDrawCreateEx,
 *                                  DirectDrawEnumerateExW, DDInternalLock/Unlock, DSoundHelp),
 *                                  d3dim (all 13 exports) & d3dim700 (all 18 exports) wrapped in SEH.
 *   4. fuzz.s98_rpc_dbg_esent_pdh (200 steps): dbghelp (ExtensionApiVersion, WinDbgExtensionDllInit,
 *                                  dbghelp + WinDbg extension commands), pdh (PdhVb*, PdhiPla*,
 *                                  PlaTimeInfoToMilliSeconds, PdhPla* lifecycle), esent
 *                                  (JetBackup*, JetRestore*, JetBegin/EndExternal/SurrogateBackup,
 *                                  JetOSSnapshot*, JetSnapshotStart/Stop, JetCompact*,
 *                                  JetDefragment*, JetSet/GetResourceParam, JetFreeBuffer, etc.),
 *                                  rpcrt4 (NdrUserMarshalSimpleTypeConvert, NdrMesType*3,
 *                                  NdrpGetTypeFormatString, NdrServer*Marshall/Unmarshall,
 *                                  data_*_ndr/tree_*_ndr, RpcSsSetThreadHandle, RpcServerTestCancel,
 *                                  I_RpcNsBindingSetEntryName*, I_RpcSystemFunction001,
 *                                  RpcMgmtSetServerStackSize).
 *   5. fuzz.s98_winrt_storage_ui  (200 steps): windows.storage (147 export presence + 12 ordinals,
 *                                  PIDL IL*, Path*, KnownFolder, ShellItemArray, SortColumnArray,
 *                                  Assoc, ChangeNotifications, Link Serialize/Deserialize,
 *                                  StorageItem & AccessList helpers), windows.media.mediacontrol
 *                                  (all 8 Create{Render,Capture}AudioStateMonitor*), windows.ui
 *                                  (CreateControlInput/Ex + ICoreInputSourceBase/ICoreInputInterop),
 *                                  msftedit (RichListBoxWndProc #14, RichComboBoxWndProc #15,
 *                                  REListBox20W / REComboBox20W), qmgr (DllGetClassObject,
 *                                  DllCanUnloadNow, export presence).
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
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winspool.h>
#include <ole2.h>
#include <objidl.h>
#include <rpcndr.h>
#include <setjmp.h>
#include <stdarg.h>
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
                                    memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)
#define H(x) ((unsigned long)(x))

/* ---- Shared globals & anti-UI CBT guard ---- */
static WCHAR g_tmp[MAX_PATH];
static void *g_noaccess;
static void *g_ro_page;

static HMODULE g_user32;
static HMODULE g_gdi32;
static HMODULE g_ole32;
static HWND    (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static HWND    (WINAPI *p_CreateWindowExA)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL    (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefWindowProcA)(HWND, UINT, WPARAM, LPARAM);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL    (WINAPI *p_GetClassInfoW)(HINSTANCE, LPCWSTR, LPWNDCLASSW);
static HHOOK   (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL    (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static BOOL    (WINAPI *p_DeleteObject)(HGDIOBJ);
static int     (WINAPI *p_GetObjectW)(HANDLE, int, LPVOID);
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void    (WINAPI *p_CoUninitialize)(void);
static void    (WINAPI *p_CoTaskMemFree)(LPVOID);

static HHOOK g_cbt_hook;

static LRESULT CALLBACK sw98_cbt_block(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND) return 1;
    return p_CallNextHookEx ? p_CallNextHookEx(g_cbt_hook, code, wp, lp) : 0;
}

static void cbt_arm(void)
{
    if (!g_cbt_hook && p_SetWindowsHookExW)
        g_cbt_hook = p_SetWindowsHookExW(WH_CBT, sw98_cbt_block, NULL, GetCurrentThreadId());
}

static void cbt_disarm(void)
{
    if (g_cbt_hook && p_UnhookWindowsHookEx) {
        p_UnhookWindowsHookEx(g_cbt_hook);
        g_cbt_hook = NULL;
    }
}

static void common_init(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    DWORD oldp = 0;
    if (!n || n >= MAX_PATH - 64) g_tmp[0] = 0;
    else if (g_tmp[n - 1] != L'\\') { g_tmp[n] = L'\\'; g_tmp[n + 1] = 0; }

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_ro_page) {
        memset(g_ro_page, 0xAA, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }

    g_user32 = LoadLibraryA("user32.dll");
    g_gdi32  = LoadLibraryA("gdi32.dll");
    g_ole32  = LoadLibraryA("ole32.dll");
    LOAD(g_user32, CreateWindowExW);
    LOAD(g_user32, CreateWindowExA);
    LOAD(g_user32, DestroyWindow);
    LOAD(g_user32, DefWindowProcA);
    LOAD(g_user32, SendMessageW);
    LOAD(g_user32, GetClassInfoW);
    LOAD(g_user32, SetWindowsHookExW);
    LOAD(g_user32, UnhookWindowsHookEx);
    LOAD(g_user32, CallNextHookEx);
    LOAD(g_gdi32,  DeleteObject);
    LOAD(g_gdi32,  GetObjectW);
    LOAD(g_ole32,  CoInitializeEx);
    LOAD(g_ole32,  CoUninitialize);
    LOAD(g_ole32,  CoTaskMemFree);
}

static void common_cleanup(void)
{
    cbt_disarm();
    if (g_ro_page) { VirtualFree(g_ro_page, 0, MEM_RELEASE); g_ro_page = NULL; }
    if (g_noaccess) { VirtualFree(g_noaccess, 0, MEM_RELEASE); g_noaccess = NULL; }
}

static void tmp_pathW(WCHAR *o, size_t on, const WCHAR *name)
{
    if (!g_tmp[0]) { o[0] = 0; return; }
    _snwprintf(o, on, L"%ls%ls", g_tmp, name);
    o[on - 1] = 0;
}

static void rm_tree_shallowW(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], item[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE hf;
    if (!dir || !dir[0]) return;
    _snwprintf(pat, MAX_PATH, L"%ls\\*", dir);
    pat[MAX_PATH - 1] = 0;
    hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            _snwprintf(item, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
            item[MAX_PATH - 1] = 0;
            DeleteFileW(item);
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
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
 * Domain 1: fuzz.s98_core_icu_print (200 steps)
 *   ntdll + kernel32 + icu + winspool.drv + wer + comdlg32 + tail DLLs.
 * ========================================================================= */
static void    (WINAPI *p_RtlCheckForOrphanedCriticalSections)(HANDLE);
static HRESULT (WINAPI *p_RtlInitMemoryStream)(void *);
static HRESULT (WINAPI *p_RtlSetMemoryStreamSize)(void *, ULARGE_INTEGER);
static HRESULT (WINAPI *p_RtlCommitMemoryStream)(void *, DWORD);
static HRESULT (WINAPI *p_RtlRevertMemoryStream)(void *);
static HRESULT (WINAPI *p_RtlLockMemoryStreamRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
static HRESULT (WINAPI *p_RtlUnlockMemoryStreamRegion)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
static BOOL    (WINAPI *p_BasepFreeAppCompatData)(void *, void *, void *);

static HANDLE  (WINAPI *p_SortGetHandle)(LPCWSTR, DWORD, void *);
static BOOL    (WINAPI *p_SortCloseHandle)(HANDLE);
static int     (WINAPI *p_SortGetSearchKey)(HANDLE, DWORD, LPCWSTR, int, BYTE *, int);
static HANDLE  (WINAPI *p_GetDefaultICUGroupingLetters)(LPCWSTR);
static BOOL    (WINAPI *p_CloseDefaultICUGroupingLetters)(HANDLE);
static int     (WINAPI *p_GetICUGroupingLetter)(HANDLE, LPCWSTR, int, LPWSTR, int);

static DWORD   (WINAPI *p_PrinterMessageBoxW)(HANDLE, DWORD, HWND, LPWSTR, LPWSTR, DWORD);
static BOOL    (WINAPI *p_SetAllocFailCount)(HANDLE, DWORD, DWORD, DWORD, DWORD);
static BOOL    (WINAPI *p_ConvertAnsiDevModeToUnicodeDevmode)(const void *, void *, DWORD, DWORD);
static BOOL    (WINAPI *p_ConvertUnicodeDevModeToAnsiDevmode)(const void *, void *, DWORD, DWORD);
static BOOL    (WINAPI *p_OpenPrinterW)(LPWSTR, LPHANDLE, LPPRINTER_DEFAULTSW);
static BOOL    (WINAPI *p_ClosePrinter)(HANDLE);

static HRESULT (WINAPI *p_WerpShowNXNotification)(const void *);
static HRESULT (WINAPI *p_WerpShowSecondLevelConsent)(HANDLE, HWND, int *);
static HRESULT (WINAPI *p_WerpShowUpsellUI)(HANDLE, HWND);
static HRESULT (WINAPI *p_WerpPromtUser)(HANDLE, HWND, DWORD, int *);

static HBITMAP (WINAPI *p_LoadAlterBitmap)(int, DWORD, DWORD);

static void    (WINAPI *p_DsFreeDomainControllerInfoW)(DWORD, DWORD, void *);
static void    (__cdecl *p__NLG_Return)(void);
static int     (__cdecl *p___get_app_type)(void);
static HRESULT (WINAPI *p_WMCreateBackupRestorer)(void *, void **);
static HRESULT (WINAPI *p_WMCreateBackupRestorerPrivate)(void *, void **);

static struct {
    HANDLE h_prn;
    HANDLE h_sort;
    HANDLE h_grp;
} D1;

static void d1_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)d;
    switch (op) {
    case 0: { /* ntdll RtlCheckForOrphanedCriticalSections + Rtl*MemoryStream* */
        uint64_t ms[8];
        ULARGE_INTEGER u;
        HRESULT h1, h2, h3, h4, h5;
        uint32_t sub = a % 3u;
        memset(ms, 0, sizeof(ms));
        u.QuadPart = 16u + (b & 63u);
        if (p_RtlCheckForOrphanedCriticalSections) {
            HANDLE th = (sub == 0u) ? NULL : ((sub == 1u) ? GetCurrentThread() : (HANDLE)(uintptr_t)0xDEADBEEFu);
            p_RtlCheckForOrphanedCriticalSections(th);
        }
        if (!p_RtlInitMemoryStream || !p_RtlSetMemoryStreamSize || !p_RtlCommitMemoryStream ||
            !p_RtlRevertMemoryStream || !p_RtlLockMemoryStreamRegion || !p_RtlUnlockMemoryStreamRegion) {
            snprintf(v, vn, "nt_ms:noexp");
            break;
        }
        if (sub == 0u) {
            p_RtlInitMemoryStream(ms);
            h1 = p_RtlSetMemoryStreamSize(ms, u);
            h2 = p_RtlCommitMemoryStream(ms, 0);
            h3 = p_RtlRevertMemoryStream(ms);
            h4 = p_RtlLockMemoryStreamRegion(ms, u, u, 1);
            h5 = p_RtlUnlockMemoryStreamRegion(ms, u, u, 1);
        } else {
            h1 = p_RtlSetMemoryStreamSize(NULL, u);
            h2 = p_RtlCommitMemoryStream(NULL, 0);
            h3 = p_RtlRevertMemoryStream(NULL);
            h4 = p_RtlLockMemoryStreamRegion(NULL, u, u, 1);
            h5 = p_RtlUnlockMemoryStreamRegion(NULL, u, u, 1);
        }
        snprintf(v, vn, "nt_ms%u:%08lX,%08lX,%08lX,%08lX,%08lX", sub, H(h1), H(h2), H(h3), H(h4), H(h5));
        break;
    }
    case 1: { /* kernel32 BasepFreeAppCompatData */
        uint32_t m = a % 3u;
        if (!p_BasepFreeAppCompatData) { snprintf(v, vn, "k32_ac:noexp"); break; }
        if (m == 0u) {
            BOOL r;
            SetLastError(0x12345u);
            r = p_BasepFreeAppCompatData(NULL, NULL, NULL);
            snprintf(v, vn, "k32_ac:null:r%d,le%d", r ? 1 : 0, GetLastError() == 0x12345u ? 1 : 0);
        } else if (m == 1u) {
            void *p1 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void *p2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            void *p3 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BOOL r = FALSE;
            int f1 = 0, f2 = 0, f3 = 0;
            if (p1 && p2 && p3) {
                MEMORY_BASIC_INFORMATION mbi;
                SetLastError(0x23456u);
                r = p_BasepFreeAppCompatData(p1, p2, p3);
                memset(&mbi, 0, sizeof(mbi));
                if (VirtualQuery(p1, &mbi, sizeof(mbi))) f1 = (mbi.State == MEM_FREE) ? 1 : 0;
                memset(&mbi, 0, sizeof(mbi));
                if (VirtualQuery(p2, &mbi, sizeof(mbi))) f2 = (mbi.State == MEM_FREE) ? 1 : 0;
                memset(&mbi, 0, sizeof(mbi));
                if (VirtualQuery(p3, &mbi, sizeof(mbi))) f3 = (mbi.State == MEM_FREE) ? 1 : 0;
                if (!f1) VirtualFree(p1, 0, MEM_RELEASE);
                if (!f2) VirtualFree(p2, 0, MEM_RELEASE);
                if (!f3) VirtualFree(p3, 0, MEM_RELEASE);
            } else {
                if (p1) VirtualFree(p1, 0, MEM_RELEASE);
                if (p2) VirtualFree(p2, 0, MEM_RELEASE);
                if (p3) VirtualFree(p3, 0, MEM_RELEASE);
            }
            snprintf(v, vn, "k32_ac:vm:r%d,f%d%d%d,le%d", r ? 1 : 0, f1, f2, f3, GetLastError() == 0x23456u ? 1 : 0);
        } else {
            BOOL r;
            SetLastError(0x34567u);
            r = p_BasepFreeAppCompatData((void *)(uintptr_t)0x10000u, NULL, NULL);
            snprintf(v, vn, "k32_ac:bad:r%d,le%d", r ? 1 : 0, GetLastError() == 0x34567u ? 1 : 0);
        }
        break;
    }
    case 2: { /* icu SortGetHandle / SortCloseHandle / SortGetSearchKey */
        uint32_t m = a % 4u;
        if (!p_SortGetHandle || !p_SortCloseHandle || !p_SortGetSearchKey) { snprintf(v, vn, "icu_sort:noexp"); break; }
        if (m == 0u) {
            HANDLE h;
            DWORD e;
            SetLastError(0);
            h = p_SortGetHandle((LPCWSTR)g_noaccess, 0, NULL);
            e = GetLastError();
            if (h) p_SortCloseHandle(h);
            snprintf(v, vn, "icu_sort:bad:h%d,e%lu", h != NULL ? 1 : 0, H(e));
        } else if (m == 1u) {
            HANDLE hs = p_SortGetHandle(L"en-US", 0, NULL);
            int na = 0, nb = 0, lt = 0, ci_eq = 0, small_r = -1;
            DWORD small_e = 0;
            BOOL cl1 = FALSE, cl2 = FALSE;
            DWORD cl2_e = 0;
            if (hs) {
                BYTE ka[128], kb[128], k1[128], k2[128];
                int need_a = p_SortGetSearchKey(hs, 0, L"apple", -1, NULL, 0);
                int need_b = p_SortGetSearchKey(hs, 0, L"banana", -1, NULL, 0);
                SetLastError(0);
                small_r = p_SortGetSearchKey(hs, 0, L"apple", -1, ka, 1);
                small_e = GetLastError();
                na = p_SortGetSearchKey(hs, 0, L"apple", -1, ka, sizeof(ka));
                nb = p_SortGetSearchKey(hs, 0, L"banana", -1, kb, sizeof(kb));
                if (na > 0 && nb > 0 && na == need_a && nb == need_b) {
                    int ml = na < nb ? na : nb;
                    lt = (memcmp(ka, kb, (size_t)ml) < 0) ? 1 : 0;
                }
                {
                    int n1 = p_SortGetSearchKey(hs, NORM_IGNORECASE, L"Apple", -1, k1, sizeof(k1));
                    int n2 = p_SortGetSearchKey(hs, NORM_IGNORECASE, L"apple", -1, k2, sizeof(k2));
                    ci_eq = (n1 > 0 && n1 == n2 && memcmp(k1, k2, (size_t)n1) == 0) ? 1 : 0;
                }
                cl1 = p_SortCloseHandle(hs);
                SetLastError(0);
                cl2 = p_SortCloseHandle(hs);
                cl2_e = GetLastError();
            }
            snprintf(v, vn, "icu_sort:ok:h%d,sm%d/%lu,lt%d,ci%d,cl%d/%d/%lu",
                     hs != NULL ? 1 : 0, small_r, H(small_e), lt, ci_eq, cl1 ? 1 : 0, cl2 ? 1 : 0, H(cl2_e));
        } else if (m == 2u) {
            BYTE buf[32];
            int r1, r2;
            DWORD e1, e2;
            SetLastError(0);
            r1 = D1.h_sort ? p_SortGetSearchKey(D1.h_sort, 0, NULL, -1, buf, sizeof(buf)) : -1;
            e1 = GetLastError();
            SetLastError(0);
            r2 = p_SortGetSearchKey(NULL, 0, L"abc", -1, buf, sizeof(buf));
            e2 = GetLastError();
            snprintf(v, vn, "icu_sort:null:r%d/%lu,r%d/%lu", r1, H(e1), r2, H(e2));
        } else {
            BOOL cl;
            DWORD e;
            SetLastError(0);
            cl = p_SortCloseHandle((b & 1u) ? NULL : (HANDLE)(uintptr_t)0x1234u);
            e = GetLastError();
            snprintf(v, vn, "icu_sort:badcl%u:r%d,e%lu", b & 1u, cl ? 1 : 0, H(e));
        }
        break;
    }
    case 3: { /* icu GetDefaultICUGroupingLetters / GetICUGroupingLetter / CloseDefaultICUGroupingLetters */
        static const WCHAR kEcole[] = { 0x00E9, 'c', 'o', 'l', 'e', 0 };
        const WCHAR *const kWords[5] = { L"apple", kEcole, L"42", L"@home", L"" };
        uint32_t m = a % 3u;
        if (!p_GetDefaultICUGroupingLetters || !p_GetICUGroupingLetter || !p_CloseDefaultICUGroupingLetters) {
            snprintf(v, vn, "icu_grp:noexp");
            break;
        }
        if (m == 0u) {
            HANDLE hg = p_GetDefaultICUGroupingLetters(L"en-US");
            WCHAR gb[8];
            int nsz = 0, nsm = -1, n1 = 0;
            DWORD esm = 0, ecl2 = 0;
            BOOL cl1 = FALSE, cl2 = FALSE;
            memset(gb, 0, sizeof(gb));
            if (hg) {
                const WCHAR *w = kWords[b % 5u];
                nsz = p_GetICUGroupingLetter(hg, w, -1, NULL, 0);
                SetLastError(0);
                nsm = p_GetICUGroupingLetter(hg, w, -1, gb, 1);
                esm = GetLastError();
                n1 = p_GetICUGroupingLetter(hg, w, -1, gb, 8);
                cl1 = p_CloseDefaultICUGroupingLetters(hg);
                SetLastError(0);
                cl2 = p_CloseDefaultICUGroupingLetters(hg);
                ecl2 = GetLastError();
            }
            snprintf(v, vn, "icu_grp:w%u:h%d,sz%d,sm%d/%lu,n%d,c%04X,cl%d/%d/%lu",
                     b % 5u, hg != NULL ? 1 : 0, nsz, nsm, H(esm), n1, (unsigned)gb[0],
                     cl1 ? 1 : 0, cl2 ? 1 : 0, H(ecl2));
        } else if (m == 1u) {
            WCHAR gb[8];
            int r;
            DWORD e;
            SetLastError(0);
            r = p_GetICUGroupingLetter(NULL, L"apple", -1, gb, 8);
            e = GetLastError();
            snprintf(v, vn, "icu_grp:nullh:r%d,e%lu", r, H(e));
        } else {
            BOOL cl;
            DWORD e;
            SetLastError(0);
            cl = p_CloseDefaultICUGroupingLetters((b & 1u) ? NULL : (HANDLE)(uintptr_t)0x5678u);
            e = GetLastError();
            snprintf(v, vn, "icu_grp:badcl%u:r%d,e%lu", b & 1u, cl ? 1 : 0, H(e));
        }
        break;
    }
    case 4: { /* winspool PrinterMessageBoxW — INVALID/NON-UI handles ONLY + CBT guard */
        const HANDLE kBadH[3] = { NULL, INVALID_HANDLE_VALUE, (HANDLE)(uintptr_t)0x1234u };
        uint32_t idx = a % 3u;
        DWORD r, e;
        if (!p_PrinterMessageBoxW) { snprintf(v, vn, "ws_pmb:noexp"); break; }
        cbt_arm();
        SetLastError(0);
        r = p_PrinterMessageBoxW(kBadH[idx], 0, NULL, L"sw98", L"sw98", MB_OK);
        e = GetLastError();
        cbt_disarm();
        snprintf(v, vn, "ws_pmb%u:r%lu,e%lu", idx, H(r), H(e));
        break;
    }
    case 5: { /* winspool SetAllocFailCount + ConvertAnsi/UnicodeDevModeTo*Devmode */
        if (a & 1u) {
            uint32_t m = b % 4u;
            BOOL r = FALSE;
            DWORD e = 0;
            if (!p_SetAllocFailCount) { snprintf(v, vn, "ws_afc:noexp"); break; }
            SetLastError(0);
            if (m == 0u) r = p_SetAllocFailCount(NULL, 0, 0, 0, 0);
            else if (m == 1u) r = p_SetAllocFailCount((HANDLE)(uintptr_t)0x1234u, 1, 2, 0, 0);
            else if (m == 2u) r = D1.h_prn ? p_SetAllocFailCount(D1.h_prn, 1, 2, 0, 1) : FALSE;
            else r = D1.h_prn ? p_SetAllocFailCount(D1.h_prn, 1, 2, 0xFFu, 0) : FALSE;
            e = GetLastError();
            snprintf(v, vn, "ws_afc%u:r%d,e%lu", m, r ? 1 : 0, H(e));
        } else {
            DEVMODEA dma, dma2;
            DEVMODEW dmw;
            BOOL r1, r2, r3, r4;
            int eq = 0;
            if (!p_ConvertAnsiDevModeToUnicodeDevmode || !p_ConvertUnicodeDevModeToAnsiDevmode) {
                snprintf(v, vn, "ws_dm:noexp");
                break;
            }
            memset(&dma, 0, sizeof(dma));
            strcpy((char *)dma.dmDeviceName, "SW98Prn");
            dma.dmSize = sizeof(DEVMODEA);
            dma.dmFields = DM_ORIENTATION;
            dma.dmOrientation = DMORIENT_LANDSCAPE;
            memset(&dmw, 0, sizeof(dmw));
            memset(&dma2, 0, sizeof(dma2));
            r1 = p_ConvertAnsiDevModeToUnicodeDevmode(&dma, &dmw, sizeof(dmw), 0);
            r2 = p_ConvertUnicodeDevModeToAnsiDevmode(&dmw, &dma2, sizeof(dma2), 0);
            if (r1 && r2 && wcscmp(dmw.dmDeviceName, L"SW98Prn") == 0 &&
                strcmp((char *)dma2.dmDeviceName, "SW98Prn") == 0 &&
                dma2.dmOrientation == DMORIENT_LANDSCAPE)
                eq = 1;
            r3 = p_ConvertAnsiDevModeToUnicodeDevmode(NULL, &dmw, sizeof(dmw), 0);
            r4 = p_ConvertUnicodeDevModeToAnsiDevmode(&dmw, &dma2, 4, 0);
            snprintf(v, vn, "ws_dm:r%d%d,eq%d,inv%d%d", r1 ? 1 : 0, r2 ? 1 : 0, eq, r3 ? 1 : 0, r4 ? 1 : 0);
        }
        break;
    }
    case 6: { /* wer.dll invalid-arg/headless probes + CBT guard */
        uint32_t m = a % 6u;
        HRESULT hr = E_NOTIMPL;
        int out = -1;
        cbt_arm();
        if (m < 3u) {
            if (!p_WerpShowNXNotification) { cbt_disarm(); snprintf(v, vn, "wer_nx:noexp"); break; }
            if (m == 0u) hr = p_WerpShowNXNotification(NULL);
            else if (m == 1u) hr = p_WerpShowNXNotification(L"");
            else hr = p_WerpShowNXNotification(g_noaccess);
            cbt_disarm();
            snprintf(v, vn, "wer_nx%u:%08lX", m, H(hr));
        } else if (m == 3u) {
            if (!p_WerpShowSecondLevelConsent) { cbt_disarm(); snprintf(v, vn, "wer_slc:noexp"); break; }
            hr = p_WerpShowSecondLevelConsent(NULL, NULL, (b & 1u) ? &out : NULL);
            cbt_disarm();
            snprintf(v, vn, "wer_slc%u:%08lX,o%d", b & 1u, H(hr), out);
        } else if (m == 4u) {
            if (!p_WerpShowUpsellUI) { cbt_disarm(); snprintf(v, vn, "wer_up:noexp"); break; }
            hr = p_WerpShowUpsellUI(NULL, NULL);
            cbt_disarm();
            snprintf(v, vn, "wer_up:%08lX", H(hr));
        } else {
            if (!p_WerpPromtUser) { cbt_disarm(); snprintf(v, vn, "wer_pu:noexp"); break; }
            hr = p_WerpPromtUser(NULL, NULL, 0, (b & 1u) ? &out : NULL);
            cbt_disarm();
            snprintf(v, vn, "wer_pu%u:%08lX,o%d", b & 1u, H(hr), out);
        }
        break;
    }
    case 7:
    case 8: { /* comdlg32 LoadAlterBitmap invalid & valid resource IDs */
        static const int kIds[7] = { 0, -1, 9999, 100, 500, 600, 700 };
        uint32_t idx = (op == 7u) ? (a % 4u) : (3u + (a % 4u));
        DWORD rgb1 = (b & 1u) ? 0x00FFFFFFu : 0x00C0C0C0u;
        DWORD rgb2 = (c & 1u) ? 0x00000000u : 0x00112233u;
        HBITMAP hb;
        DWORD e;
        int w = 0, h = 0;
        if (!p_LoadAlterBitmap) { snprintf(v, vn, "cd_lab:noexp"); break; }
        SetLastError(0);
        hb = p_LoadAlterBitmap(kIds[idx], rgb1, rgb2);
        e = GetLastError();
        if (hb) {
            BITMAP bm;
            memset(&bm, 0, sizeof(bm));
            if (p_GetObjectW && p_GetObjectW(hb, sizeof(bm), &bm) > 0) {
                w = bm.bmWidth;
                h = bm.bmHeight;
            }
            if (p_DeleteObject) p_DeleteObject(hb);
        }
        snprintf(v, vn, "cd_lab%d:ok%d,e%lu,wh%dx%d", kIds[idx], hb != NULL ? 1 : 0, H(e), w, h);
        break;
    }
    case 9: { /* Wave 1164 tail: DsFreeDomainControllerInfoW, _NLG_Return, __get_app_type, WMCreateBackupRestorer */
        uint32_t m = a & 3u;
        if (m == 0u) {
            DWORD dummy = 0;
            if (!p_DsFreeDomainControllerInfoW) { snprintf(v, vn, "tl_ds:noexp"); break; }
            p_DsFreeDomainControllerInfoW(1, 0, NULL);
            p_DsFreeDomainControllerInfoW(0, 1, &dummy);
            snprintf(v, vn, "tl_ds:ok");
        } else if (m == 1u) {
            if (!p__NLG_Return) { snprintf(v, vn, "tl_nlg:noexp"); break; }
            p__NLG_Return();
            snprintf(v, vn, "tl_nlg:ok");
        } else if (m == 2u) {
            int t;
            if (!p___get_app_type) { snprintf(v, vn, "tl_at:noexp"); break; }
            t = p___get_app_type();
            snprintf(v, vn, "tl_at:ok%d", (t >= 0 && t <= 2) ? 1 : 0);
        } else {
            void *sent = (void *)(uintptr_t)0x1234u;
            HRESULT h1 = p_WMCreateBackupRestorer ? p_WMCreateBackupRestorer(NULL, &sent) : E_NOTIMPL;
            HRESULT h2 = p_WMCreateBackupRestorerPrivate ? p_WMCreateBackupRestorerPrivate(NULL, &sent) : E_NOTIMPL;
            snprintf(v, vn, "tl_wmv:%08lX,%08lX,unch%d", H(h1), H(h2), sent == (void *)(uintptr_t)0x1234u ? 1 : 0);
        }
        break;
    }
    }
}

static void fuzz_s98_core_icu_print(void)
{
    const uint64_t seed = 0x9801434F52450001ULL;
    HMODULE mnt   = GetModuleHandleW(L"ntdll.dll");
    HMODULE mk32  = GetModuleHandleW(L"kernel32.dll");
    HMODULE mkb   = GetModuleHandleW(L"kernelbase.dll");
    HMODULE micu  = LoadLibraryA("icu.dll");
    HMODULE mwsp  = LoadLibraryA("winspool.drv");
    HMODULE mwer  = LoadLibraryA("wer.dll");
    HMODULE mcd   = LoadLibraryA("comdlg32.dll");
    HMODULE mucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE mmsv  = LoadLibraryA("msvcrt.dll");
    HMODULE mwmv  = LoadLibraryA("wmvcore.dll");
    int ok;

    memset(&D1, 0, sizeof(D1));
    LOAD(mnt, RtlCheckForOrphanedCriticalSections);
    LOAD(mnt, RtlInitMemoryStream);
    LOAD(mnt, RtlSetMemoryStreamSize);
    LOAD(mnt, RtlCommitMemoryStream);
    LOAD(mnt, RtlRevertMemoryStream);
    LOAD(mnt, RtlLockMemoryStreamRegion);
    LOAD(mnt, RtlUnlockMemoryStreamRegion);
    LOAD(mk32, BasepFreeAppCompatData);

    LOAD(micu, SortGetHandle);
    LOAD(micu, SortCloseHandle);
    LOAD(micu, SortGetSearchKey);
    LOAD(micu, GetDefaultICUGroupingLetters);
    LOAD(micu, CloseDefaultICUGroupingLetters);
    LOAD(micu, GetICUGroupingLetter);

    LOAD(mwsp, PrinterMessageBoxW);
    LOAD(mwsp, SetAllocFailCount);
    LOAD(mwsp, ConvertAnsiDevModeToUnicodeDevmode);
    LOAD(mwsp, ConvertUnicodeDevModeToAnsiDevmode);
    LOAD(mwsp, OpenPrinterW);
    LOAD(mwsp, ClosePrinter);

    LOAD(mwer, WerpShowNXNotification);
    LOAD(mwer, WerpShowSecondLevelConsent);
    LOAD(mwer, WerpShowUpsellUI);
    LOAD(mwer, WerpPromtUser);
    LOAD(mcd,  LoadAlterBitmap);

    LOAD(mkb,   DsFreeDomainControllerInfoW);
    LOAD(mucrt, _NLG_Return);
    LOAD(mmsv,  __get_app_type);
    LOAD(mwmv,  WMCreateBackupRestorer);
    LOAD(mwmv,  WMCreateBackupRestorerPrivate);

    if (p_OpenPrinterW) p_OpenPrinterW(NULL, &D1.h_prn, NULL);
    if (p_SortGetHandle) D1.h_sort = p_SortGetHandle(L"en-US", 0, NULL);
    if (p_GetDefaultICUGroupingLetters) D1.h_grp = p_GetDefaultICUGroupingLetters(L"en-US");

    ok = (mnt != NULL || mk32 != NULL);
    run_domain("s98_core_icu_print", seed, 10, ok, "nodll", d1_step);

    if (D1.h_grp && p_CloseDefaultICUGroupingLetters) p_CloseDefaultICUGroupingLetters(D1.h_grp);
    if (D1.h_sort && p_SortCloseHandle) p_SortCloseHandle(D1.h_sort);
    if (D1.h_prn && p_ClosePrinter) p_ClosePrinter(D1.h_prn);
}

/* =========================================================================
 * Domain 2: fuzz.s98_net_sec_web_msi (200 steps)
 *   wininet + dnsapi + schannel + kerberos + msv1_0 + urlmon + shdocvw + msi + dplayx.
 * ========================================================================= */
static BOOL    (WINAPI *p_InternetAutodialCallback)(DWORD, const void *);
static BOOL    (WINAPI *p_InternetQueryFortezzaStatus)(DWORD *, DWORD_PTR);
static BOOL    (WINAPI *p_InternetShowSecurityInfoByURLA)(LPSTR, HWND);
static BOOL    (WINAPI *p_InternetShowSecurityInfoByURLW)(LPWSTR, HWND);
static BOOL    (WINAPI *p_LoadUrlCacheContent)(void);
static DWORD   (WINAPI *p_ParseX509EncodedCertificateForListBoxEntry)(const BYTE *, DWORD, char *, DWORD *);
static BOOL    (WINAPI *p_DoConnectoidsExist)(void);
static BOOL    (WINAPI *p_HttpCheckDavComplianceA)(const char *, const char *, BOOL *, HWND, void *);
static BOOL    (WINAPI *p_HttpCheckDavComplianceW)(const WCHAR *, const WCHAR *, BOOL *, HWND, void *);
static BOOL    (WINAPI *p_ImportCookieFileW)(const WCHAR *);
static BOOL    (WINAPI *p_ExportCookieFileW)(const WCHAR *, BOOL);
static DWORD   (WINAPI *p_UrlCacheGetGlobalCacheSize)(DWORD, ULONGLONG *, ULONGLONG *);
static BOOL    (WINAPI *p_IsDomainLegalCookieDomainW)(const WCHAR *, const WCHAR *);
static DWORD   (WINAPI *p_InternetSetSecureLegacyServersAppCompat)(DWORD);

static DWORD   (WINAPI *p_DnsValidateServerStatus)(const void *, const WCHAR *, DWORD *);
static WORD    (WINAPI *p_Dns_GetRandomXid)(void *);
static LONG    (WINAPI *p_DnsValidateName_A)(const char *, int);
static LONG    (WINAPI *p_DnsValidateName_UTF8)(const char *, int);
static const char *(WINAPI *p_DnsRecordStringForType)(WORD);
static WORD    (WINAPI *p_DnsRecordTypeForName)(const char *, DWORD);
static LONG    (WINAPI *p_DnsValidateNameOrIp_TempW)(const WCHAR *, int);

static DWORD   (WINAPI *p_SslGetMaximumKeySize)(DWORD);
static BOOL    (WINAPI *p_SslEmptyCacheW)(LPWSTR, DWORD);
static BOOL    (WINAPI *p_SslCrackCertificate)(PUCHAR, DWORD, DWORD, void **);

static LONG    (WINAPI *p_KerbDomainChangeCallback)(DWORD);
static LONG    (WINAPI *p_KerbKdcCallBack)(void *);

static LONG    (WINAPI *p_SpInitialize)(ULONG_PTR, void *, void *);
static LONG    (WINAPI *p_SpShutdown)(void);
static void    (WINAPI *p_LsaApLogonTerminated)(void *);
static BOOL    (WINAPI *p_Msv1_0SubAuthenticationPresent)(ULONG);
static LONG    (WINAPI *p_MsvSamLogoff)(void *, void *, void *);

static HRESULT (WINAPI *p_CoInternetGetProtocolFlags)(LPCWSTR, DWORD *, DWORD);
static HRESULT (WINAPI *p_urlmon_CoInstall)(void *, DWORD, void *, void *, LPWSTR);
static HRESULT (WINAPI *p_PrivateCoInstall)(void *, DWORD, void *, void *, LPWSTR);
static HRESULT (WINAPI *p_ole32_CoInstall)(void *, DWORD, void *, void *, LPWSTR);
static BOOL    (WINAPI *p_IsInternetESCEnabledLocal)(void);
static HRESULT (__cdecl *p_IsProtectedModeURL)(LPCWSTR);

static BOOL    (WINAPI *p_DllRegisterWindowClasses)(const void *);
static UINT    (WINAPI *p_MsiSetOfflineContextW)(ULONG64);
static DWORD  *p_gdwDPlaySPRefCount;
static DWORD  *p_gdwDPlaySPRefCount_ord;
static HRESULT (WINAPI *p_DirectPlayEnumerateA)(void *, void *);

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* wininet un-stubbed exports */
        uint32_t m = a % 6u;
        DWORD e = 0;
        if (m == 0u) {
            BOOL r;
            if (!p_InternetAutodialCallback) { snprintf(v, vn, "wi_ad:noexp"); break; }
            SetLastError(0);
            if ((b % 3u) == 0u) r = p_InternetAutodialCallback(0, NULL);
            else if ((b % 3u) == 1u) r = p_InternetAutodialCallback(99, NULL);
            else r = p_InternetAutodialCallback(1, g_noaccess);
            e = GetLastError();
            snprintf(v, vn, "wi_ad%u:r%d,e%lu", b % 3u, r ? 1 : 0, H(e));
        } else if (m == 1u) {
            DWORD st = 0xDEADBEEFu;
            BOOL r;
            if (!p_InternetQueryFortezzaStatus) { snprintf(v, vn, "wi_fz:noexp"); break; }
            SetLastError(0);
            r = p_InternetQueryFortezzaStatus((b & 1u) ? &st : NULL, 0);
            e = GetLastError();
            snprintf(v, vn, "wi_fz%u:r%d,st%lu,e%lu", b & 1u, r ? 1 : 0, H(st), H(e));
        } else if (m == 2u || m == 3u) {
            BOOL r = FALSE;
            cbt_arm();
            SetLastError(0);
            if (m == 2u) {
                if (!p_InternetShowSecurityInfoByURLA) { cbt_disarm(); snprintf(v, vn, "wi_sa:noexp"); break; }
                r = p_InternetShowSecurityInfoByURLA((b & 1u) ? NULL : (LPSTR)"", NULL);
            } else {
                if (!p_InternetShowSecurityInfoByURLW) { cbt_disarm(); snprintf(v, vn, "wi_sw:noexp"); break; }
                r = p_InternetShowSecurityInfoByURLW((b & 1u) ? NULL : (LPWSTR)L"", NULL);
            }
            e = GetLastError();
            cbt_disarm();
            snprintf(v, vn, "wi_sec%u,%u:r%d,e%lu", m - 2u, b & 1u, r ? 1 : 0, H(e));
        } else if (m == 4u) {
            BOOL r;
            if (!p_LoadUrlCacheContent) { snprintf(v, vn, "wi_luc:noexp"); break; }
            r = p_LoadUrlCacheContent();
            snprintf(v, vn, "wi_luc:r%d", r ? 1 : 0);
        } else {
            DWORD outlen = 0, rc;
            BYTE bad[4] = { 0x30, 0x02, 0xFF, 0xFF };
            if (!p_ParseX509EncodedCertificateForListBoxEntry) { snprintf(v, vn, "wi_x509:noexp"); break; }
            rc = (b & 1u)
                ? p_ParseX509EncodedCertificateForListBoxEntry(NULL, 0, NULL, &outlen)
                : p_ParseX509EncodedCertificateForListBoxEntry(bad, sizeof(bad), NULL, &outlen);
            snprintf(v, vn, "wi_x509%u:rc%lu", b & 1u, H(rc));
        }
        break;
    }
    case 1: { /* wininet ordinals #101/#104/#105/#108-#111 + domain/cache helpers (offline only) */
        uint32_t m = a % 5u;
        if (m == 0u) {
            BOOL r = p_DoConnectoidsExist ? p_DoConnectoidsExist() : -1;
            snprintf(v, vn, "wi_conn:%d", r == -1 ? -1 : (r ? 1 : 0));
        } else if (m == 1u) {
            BOOL found = 7, r;
            DWORD e;
            if (!p_HttpCheckDavComplianceA || !p_HttpCheckDavComplianceW) { snprintf(v, vn, "wi_dav:noexp"); break; }
            SetLastError(0);
            if ((b % 3u) == 0u) r = p_HttpCheckDavComplianceA(NULL, "1", &found, NULL, NULL);
            else if ((b % 3u) == 1u) r = p_HttpCheckDavComplianceW(L"not a url", L"1", &found, NULL, NULL);
            else r = p_HttpCheckDavComplianceA("not a url", "1", &found, NULL, NULL);
            e = GetLastError();
            snprintf(v, vn, "wi_dav%u:r%d,f%d,e%lu", b % 3u, r ? 1 : 0, found ? 1 : 0, H(e));
        } else if (m == 2u) {
            BOOL r1, r2;
            if (!p_IsDomainLegalCookieDomainW) { snprintf(v, vn, "wi_dom:noexp"); break; }
            r1 = p_IsDomainLegalCookieDomainW(L"example.com", L"sub.example.com");
            r2 = p_IsDomainLegalCookieDomainW(L"com", L"example.com");
            snprintf(v, vn, "wi_dom:%d,%d", r1 ? 1 : 0, r2 ? 1 : 0);
        } else if (m == 3u) {
            DWORD rc = p_InternetSetSecureLegacyServersAppCompat ? p_InternetSetSecureLegacyServersAppCompat(b & 1u) : 0xDEADu;
            ULONGLONG sz = 0, lim = 0;
            DWORD gc = p_UrlCacheGetGlobalCacheSize ? p_UrlCacheGetGlobalCacheSize(0, &sz, &lim) : 0xDEADu;
            snprintf(v, vn, "wi_misc:leg%lu,gc%lu", H(rc), H(gc));
        } else {
            BOOL r1, r2 = FALSE;
            DWORD e1, e2 = 0;
            if (!p_ImportCookieFileW) { snprintf(v, vn, "wi_imp:noexp"); break; }
            SetLastError(0);
            r1 = p_ImportCookieFileW((b & 1u) ? NULL : L"C:\\sw98_no_such_cookie_9999.txt");
            e1 = GetLastError();
            if (p_ExportCookieFileW) {
                SetLastError(0);
                r2 = p_ExportCookieFileW(NULL, FALSE);
                e2 = GetLastError();
            }
            snprintf(v, vn, "wi_imp%u:r%d/%lu,ex%d/%lu", b & 1u, r1 ? 1 : 0, H(e1), r2 ? 1 : 0, H(e2));
        }
        break;
    }
    case 2: { /* dnsapi (non-routable/offline checks ONLY!) */
        uint32_t m = a % 5u;
        if (m == 0u) {
            struct sockaddr_in sa;
            DWORD st = 77, rc;
            uint32_t sub = b % 6u;
            if (!p_DnsValidateServerStatus) { snprintf(v, vn, "dns_vss:noexp"); break; }
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            if (sub == 0u) rc = p_DnsValidateServerStatus(NULL, L"example.com", &st);
            else if (sub == 1u) rc = p_DnsValidateServerStatus(&sa, NULL, &st);
            else if (sub == 2u) rc = p_DnsValidateServerStatus(&sa, L"example.com", NULL);
            else if (sub == 3u) rc = p_DnsValidateServerStatus(&sa, L"example.com", &st); /* 0.0.0.0 */
            else if (sub == 4u) {
                sa.sin_addr.s_addr = 0xFFFFFFFFu; /* INADDR_BROADCAST (rejected without network I/O) */
                rc = p_DnsValidateServerStatus(&sa, L"example.com", &st);
            } else {
                sa.sin_addr.s_addr = 0x0100007Fu; /* 127.0.0.1 network byte order */
                rc = p_DnsValidateServerStatus(&sa, L"a..b", &st);
            }
            snprintf(v, vn, "dns_vss%u:rc%lu,st%lu", sub, H(rc), H(st));
        } else if (m == 1u) {
            WORD x[16];
            int seq = 0, same = 0;
            if (!p_Dns_GetRandomXid) { snprintf(v, vn, "dns_xid:noexp"); break; }
            for (int i = 0; i < 16; i++) x[i] = p_Dns_GetRandomXid(NULL);
            for (int i = 1; i < 16; i++) {
                if (x[i] == (WORD)(x[i - 1] + 1)) seq++;
                if (x[i] == x[i - 1]) same++;
            }
            snprintf(v, vn, "dns_xid:ok%d", (seq < 6 && same < 6) ? 1 : 0);
        } else if (m == 2u) {
            static const char *const kN[4] = { "host.example", "a..b", "-bad.test", NULL };
            LONG r1 = p_DnsValidateName_A ? p_DnsValidateName_A(kN[b & 3u], 0) : -1;
            LONG r2 = p_DnsValidateName_UTF8 ? p_DnsValidateName_UTF8(kN[b & 3u], 0) : -1;
            snprintf(v, vn, "dns_vn%u:%lu,%lu", b & 3u, H(r1), H(r2));
        } else if (m == 3u) {
            static const WORD kTypes[4] = { 1 /* A */, 28 /* AAAA */, 16 /* TXT */, 65000 };
            const char *s = p_DnsRecordStringForType ? p_DnsRecordStringForType(kTypes[b & 3u]) : NULL;
            WORD rt = (s && p_DnsRecordTypeForName) ? p_DnsRecordTypeForName(s, (DWORD)strlen(s)) : 0;
            snprintf(v, vn, "dns_ty%u:%s,%u", b & 3u, s ? s : "null", (unsigned)rt);
        } else {
            LONG r1 = p_DnsValidateNameOrIp_TempW ? p_DnsValidateNameOrIp_TempW(L"127.0.0.1", 0) : -1;
            LONG r2 = p_DnsValidateNameOrIp_TempW ? p_DnsValidateNameOrIp_TempW(L"a..b", 0) : -1;
            snprintf(v, vn, "dns_ip:%lu,%lu", H(r1), H(r2));
        }
        break;
    }
    case 3: { /* schannel */
        uint32_t m = a % 3u;
        if (m == 0u) {
            DWORD r0, e0, r1, e1;
            if (!p_SslGetMaximumKeySize) { snprintf(v, vn, "sch_mk:noexp"); break; }
            SetLastError(99);
            r0 = p_SslGetMaximumKeySize(0);
            e0 = GetLastError();
            SetLastError(0);
            r1 = p_SslGetMaximumKeySize(1);
            e1 = GetLastError();
            snprintf(v, vn, "sch_mk:%lu/%lu,%lu/%lu", H(r0), H(e0), H(r1), H(e1));
        } else if (m == 1u) {
            BOOL r;
            if (!p_SslEmptyCacheW) { snprintf(v, vn, "sch_ec:noexp"); break; }
            r = p_SslEmptyCacheW((b & 1u) ? NULL : (LPWSTR)L"", 0);
            snprintf(v, vn, "sch_ec%u:r%d", b & 1u, r ? 1 : 0);
        } else {
            void *cert = NULL;
            BOOL r;
            BYTE junk[4] = { 1, 2, 3, 4 };
            if (!p_SslCrackCertificate) { snprintf(v, vn, "sch_cc:noexp"); break; }
            r = p_SslCrackCertificate((b & 1u) ? NULL : junk, (b & 1u) ? 0u : 4u, 0, &cert);
            snprintf(v, vn, "sch_cc%u:r%d,nz%d", b & 1u, r ? 1 : 0, cert != NULL ? 1 : 0);
        }
        break;
    }
    case 4: { /* kerberos */
        if (a & 1u) {
            static const DWORD kOps[3] = { 0u, 12u, 99u };
            LONG st;
            if (!p_KerbDomainChangeCallback) { snprintf(v, vn, "krb_dom:noexp"); break; }
            st = p_KerbDomainChangeCallback(kOps[b % 3u]);
            snprintf(v, vn, "krb_dom%u:%08lX", b % 3u, H(st));
        } else {
            DWORD dummy = 1;
            LONG st;
            uint32_t sub = b % 3u;
            if (!p_KerbKdcCallBack) { snprintf(v, vn, "krb_kdc:noexp"); break; }
            st = p_KerbKdcCallBack((sub == 0u) ? NULL : ((sub == 1u) ? (void *)&dummy : g_noaccess));
            snprintf(v, vn, "krb_kdc%u:%08lX", sub, H(st));
        }
        break;
    }
    case 5: { /* msv1_0 */
        uint32_t m = a % 4u;
        if (m == 0u) {
            uint32_t sub = b % 3u;
            LONG st;
            if (!p_SpInitialize) { snprintf(v, vn, "msv_spi:noexp"); break; }
            if (sub == 0u) st = p_SpInitialize(2, NULL, NULL);
            else if (sub == 1u) st = p_SpInitialize(2, g_noaccess, NULL);
            else st = p_SpInitialize(2, NULL, g_noaccess);
            snprintf(v, vn, "msv_spi%u:%08lX,sd%d", sub, H(st), p_SpShutdown != NULL ? 1 : 0);
        } else if (m == 1u) {
            LUID luid = { 0x11223344u, 0 };
            uint32_t sub = b % 3u;
            if (!p_LsaApLogonTerminated) { snprintf(v, vn, "msv_lt:noexp"); break; }
            p_LsaApLogonTerminated((sub == 0u) ? NULL : ((sub == 1u) ? (void *)&luid : g_noaccess));
            snprintf(v, vn, "msv_lt%u:ok", sub);
        } else if (m == 2u) {
            static const ULONG kIds[4] = { 0u, 199u, 255u, 256u };
            BOOL r;
            if (!p_Msv1_0SubAuthenticationPresent) { snprintf(v, vn, "msv_sa:noexp"); break; }
            r = p_Msv1_0SubAuthenticationPresent(kIds[b & 3u]);
            snprintf(v, vn, "msv_sa%u:r%d", b & 3u, r ? 1 : 0);
        } else {
            BYTE good_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
            BYTE bad_sid[8]   = { 2, 1, 0, 0, 0, 0, 0, 5 };
            DWORD info = 1;
            LONG st;
            uint32_t sub = b & 3u;
            if (!p_MsvSamLogoff) { snprintf(v, vn, "msv_lo:noexp"); break; }
            if (sub == 0u) st = p_MsvSamLogoff(NULL, NULL, NULL);
            else if (sub == 1u) st = p_MsvSamLogoff((void *)(uintptr_t)1, g_noaccess, NULL);
            else if (sub == 2u) st = p_MsvSamLogoff((void *)(uintptr_t)1, &info, bad_sid);
            else st = p_MsvSamLogoff((void *)(uintptr_t)1, &info, good_sid);
            snprintf(v, vn, "msv_lo%u:%08lX", sub, H(st));
        }
        break;
    }
    case 6: { /* urlmon + ole32!CoInstall */
        uint32_t m = a % 4u;
        if (m == 0u) {
            static const LPCWSTR kUrls[4] = { NULL, L"https://example.com/a", L"file:///C:/a.txt", L"xyzproto://foo" };
            DWORD fl = 0xDEADBEEFu;
            uint32_t sub = b % 6u;
            HRESULT hr;
            if (!p_CoInternetGetProtocolFlags) { snprintf(v, vn, "url_pf:noexp"); break; }
            if (sub < 4u) hr = p_CoInternetGetProtocolFlags(kUrls[sub], &fl, 0);
            else if (sub == 4u) hr = p_CoInternetGetProtocolFlags(L"https://example.com", NULL, 0);
            else hr = p_CoInternetGetProtocolFlags(L"https://example.com", &fl, 1);
            snprintf(v, vn, "url_pf%u:%08lX,f%lu", sub, H(hr), H(fl));
        } else if (m == 1u || m == 2u) {
            struct { DWORD tyspec; GUID clsid; } spec;
            HRESULT h1, h2, h3;
            memset(&spec, 0, sizeof(spec));
            spec.clsid.Data1 = 0xDEADBEEFu;
            h1 = p_urlmon_CoInstall ? p_urlmon_CoInstall(NULL, 0, (m == 1u) ? NULL : &spec, NULL, NULL) : E_NOTIMPL;
            h2 = p_PrivateCoInstall ? p_PrivateCoInstall(NULL, 0, (m == 1u) ? NULL : &spec, NULL, NULL) : E_NOTIMPL;
            h3 = p_ole32_CoInstall  ? p_ole32_CoInstall(NULL, 0, (m == 1u) ? NULL : &spec, NULL, NULL) : E_NOTIMPL;
            snprintf(v, vn, "url_ci%u:%08lX,%08lX,%08lX", m - 1u, H(h1), H(h2), H(h3));
        } else {
            BOOL esc = p_IsInternetESCEnabledLocal ? p_IsInternetESCEnabledLocal() : -1;
            HRESULT pm = p_IsProtectedModeURL ? p_IsProtectedModeURL(L"https://example.com/") : E_NOTIMPL;
            snprintf(v, vn, "url_ord:esc%d,pm%08lX", esc == -1 ? -1 : (esc ? 1 : 0), H(pm));
        }
        break;
    }
    case 7: { /* shdocvw DllRegisterWindowClasses */
        BOOL r1, r2;
        DWORD e1;
        int c1 = 0, c2 = 0;
        if (!p_DllRegisterWindowClasses) { snprintf(v, vn, "shd_rc:noexp"); break; }
        SetLastError(0);
        r1 = p_DllRegisterWindowClasses(g_noaccess);
        e1 = GetLastError();
        r2 = p_DllRegisterWindowClasses(NULL);
        if (p_GetClassInfoW) {
            WNDCLASSW wc;
            memset(&wc, 0, sizeof(wc));
            c1 = p_GetClassInfoW(NULL, L"Shell Embedding", &wc) ? 1 : 0;
            memset(&wc, 0, sizeof(wc));
            c2 = p_GetClassInfoW(NULL, L"Shell DocObject View", &wc) ? 1 : 0;
        }
        snprintf(v, vn, "shd_rc:bad%d/%lu,ok%d,c%d%d", r1 ? 1 : 0, H(e1), r2 ? 1 : 0, c1, c2);
        break;
    }
    case 8: { /* msi MsiSetOfflineContextW */
        static const ULONG64 kCtx[4] = { 0ULL, 1ULL, 0x10000ULL, 0xFFFFFFFF00000000ULL };
        uint32_t idx = a & 3u;
        UINT r1, r2;
        if (!p_MsiSetOfflineContextW) { snprintf(v, vn, "msi_off:noexp"); break; }
        r1 = p_MsiSetOfflineContextW(kCtx[idx]);
        r2 = p_MsiSetOfflineContextW(0ULL);
        snprintf(v, vn, "msi_off%u:%u,%u", idx, r1, r2);
        break;
    }
    case 9: { /* dplayx gdwDPlaySPRefCount (#6) + DirectPlayEnumerateA(NULL) */
        int eq = (p_gdwDPlaySPRefCount && p_gdwDPlaySPRefCount == p_gdwDPlaySPRefCount_ord) ? 1 : 0;
        DWORD refv = p_gdwDPlaySPRefCount ? *p_gdwDPlaySPRefCount : 0xDEADu;
        HRESULT hr = p_DirectPlayEnumerateA ? p_DirectPlayEnumerateA(NULL, NULL) : E_NOTIMPL;
        snprintf(v, vn, "dpx:p%d,eq%d,v%lu,en%08lX", p_gdwDPlaySPRefCount != NULL ? 1 : 0, eq, H(refv), H(hr));
        break;
    }
    }
}

static void fuzz_s98_net_sec_web_msi(void)
{
    const uint64_t seed = 0x98024E4554530002ULL;
    HMODULE mwi  = LoadLibraryA("wininet.dll");
    HMODULE mdns = LoadLibraryA("dnsapi.dll");
    HMODULE msch = LoadLibraryA("schannel.dll");
    HMODULE mkrb = LoadLibraryA("kerberos.dll");
    HMODULE mmsv = LoadLibraryA("msv1_0.dll");
    HMODULE murl = LoadLibraryA("urlmon.dll");
    HMODULE mshd = LoadLibraryA("shdocvw.dll");
    HMODULE mmsi = LoadLibraryA("msi.dll");
    HMODULE mdpx = LoadLibraryA("dplayx.dll");
    FARPROC fp;
    int ok;

    LOAD(mwi, InternetAutodialCallback);
    LOAD(mwi, InternetQueryFortezzaStatus);
    LOAD(mwi, InternetShowSecurityInfoByURLA);
    LOAD(mwi, InternetShowSecurityInfoByURLW);
    LOAD(mwi, LoadUrlCacheContent);
    LOAD(mwi, ParseX509EncodedCertificateForListBoxEntry);
    LOAD_ORD(mwi, 101, DoConnectoidsExist);
    LOAD_ORD(mwi, 104, HttpCheckDavComplianceA);
    LOAD_ORD(mwi, 105, HttpCheckDavComplianceW);
    LOAD_ORD(mwi, 110, ImportCookieFileW);
    LOAD_ORD(mwi, 111, ExportCookieFileW);
    LOAD(mwi, UrlCacheGetGlobalCacheSize);
    LOAD_ORD(mwi, 117, IsDomainLegalCookieDomainW);
    LOAD(mwi, InternetSetSecureLegacyServersAppCompat);

    LOAD(mdns, DnsValidateServerStatus);
    LOAD(mdns, Dns_GetRandomXid);
    LOAD(mdns, DnsValidateName_A);
    LOAD(mdns, DnsValidateName_UTF8);
    LOAD(mdns, DnsRecordStringForType);
    LOAD(mdns, DnsRecordTypeForName);
    LOAD(mdns, DnsValidateNameOrIp_TempW);

    LOAD(msch, SslGetMaximumKeySize);
    LOAD(msch, SslEmptyCacheW);
    LOAD(msch, SslCrackCertificate);

    LOAD(mkrb, KerbDomainChangeCallback);
    LOAD(mkrb, KerbKdcCallBack);

    LOAD(mmsv, SpInitialize);
    LOAD(mmsv, SpShutdown);
    LOAD(mmsv, LsaApLogonTerminated);
    LOAD(mmsv, Msv1_0SubAuthenticationPresent);
    LOAD(mmsv, MsvSamLogoff);

    LOAD(murl, CoInternetGetProtocolFlags);
    fp = murl ? GetProcAddress(murl, "CoInstall") : NULL;
    memcpy(&p_urlmon_CoInstall, &fp, sizeof(fp));
    LOAD(murl, PrivateCoInstall);
    fp = g_ole32 ? GetProcAddress(g_ole32, "CoInstall") : NULL;
    memcpy(&p_ole32_CoInstall, &fp, sizeof(fp));
    LOAD_ORD(murl, 108, IsInternetESCEnabledLocal);
    LOAD_ORD(murl, 111, IsProtectedModeURL);

    LOAD(mshd, DllRegisterWindowClasses);
    LOAD(mmsi, MsiSetOfflineContextW);
    p_gdwDPlaySPRefCount = mdpx ? (DWORD *)(uintptr_t)GetProcAddress(mdpx, "gdwDPlaySPRefCount") : NULL;
    p_gdwDPlaySPRefCount_ord = mdpx ? (DWORD *)(uintptr_t)GetProcAddress(mdpx, MAKEINTRESOURCEA(6)) : NULL;
    LOAD(mdpx, DirectPlayEnumerateA);

    ok = (mwi != NULL || mdns != NULL || murl != NULL);
    run_domain("s98_net_sec_web_msi", seed, 10, ok, "nodll", d2_step);
}

/* =========================================================================
 * Domain 3: fuzz.s98_d3d_ddraw_dx (200 steps)
 *   d3dcompiler_46/47 + d3d10/10_1 + ddraw + d3dim + d3dim700.
 * ========================================================================= */
static const GUID kIID_IDirectDraw7       = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
static const GUID kIID_IDirect3DHALDevice = { 0x84e63de0, 0x46aa, 0x11cf, { 0x81, 0x6f, 0x00, 0x00, 0xc0, 0x20, 0x15, 0x6e } };
static const GUID kIID_ID3D11ShaderRefl   = { 0x8d536ca1, 0x0cca, 0x4956, { 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };

typedef struct {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount;
    DWORD dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
} SW98_DDPF;
typedef struct { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; } SW98_DDSCAPS2;
typedef struct { DWORD lo, hi; } SW98_DDCK;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    SW98_DDCK ckDestOverlay, ckDestBlt, ckSrcOverlay, ckSrcBlt;
    SW98_DDPF pf;
    SW98_DDSCAPS2 caps;
    DWORD dwTextureStage;
} SW98_DDSD2;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *(WINAPI *GetBufferPointer)(void *);
    SIZE_T  (WINAPI *GetBufferSize)(void *);
} SW98_ID3DBlobVtbl;
typedef struct { SW98_ID3DBlobVtbl *lpVtbl; } SW98_ID3DBlob;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Compact)(void *);
    HRESULT (WINAPI *CreateClipper)(void *, DWORD, void **, void *);
    HRESULT (WINAPI *CreatePalette)(void *, DWORD, PALETTEENTRY *, void **, void *);
    HRESULT (WINAPI *CreateSurface)(void *, SW98_DDSD2 *, void **, void *);
    HRESULT (WINAPI *DuplicateSurface)(void *, void *, void **);
    HRESULT (WINAPI *EnumDisplayModes)(void *, DWORD, SW98_DDSD2 *, void *, void *);
    HRESULT (WINAPI *EnumSurfaces)(void *, DWORD, SW98_DDSD2 *, void *, void *);
    HRESULT (WINAPI *FlipToGDISurface)(void *);
    HRESULT (WINAPI *GetCaps)(void *, void *, void *);
    HRESULT (WINAPI *GetDisplayMode)(void *, SW98_DDSD2 *);
    HRESULT (WINAPI *GetFourCCCodes)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetGDISurface)(void *, void **);
    HRESULT (WINAPI *GetMonitorFrequency)(void *, DWORD *);
    HRESULT (WINAPI *GetScanLine)(void *, DWORD *);
    HRESULT (WINAPI *GetVerticalBlankStatus)(void *, BOOL *);
    HRESULT (WINAPI *Initialize)(void *, GUID *);
    HRESULT (WINAPI *RestoreDisplayMode)(void *);
    HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
} SW98_IDD7Vtbl;
typedef struct { SW98_IDD7Vtbl *lpVtbl; } SW98_IDD7;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} SW98_IUnkVtbl;
typedef struct { SW98_IUnkVtbl *lpVtbl; } SW98_IUnk;

typedef HRESULT (WINAPI *FN_D3DCompile)(const void *, SIZE_T, LPCSTR, const void *, void *, LPCSTR, LPCSTR, UINT, UINT, void **, void **);
typedef HRESULT (WINAPI *FN_D3DCompile2)(const void *, SIZE_T, LPCSTR, const void *, void *, LPCSTR, LPCSTR, UINT, UINT, UINT, const void *, SIZE_T, void **, void **);
typedef HRESULT (WINAPI *FN_D3DPreprocess)(const void *, SIZE_T, LPCSTR, const void *, void *, void **, void **);
typedef HRESULT (WINAPI *FN_D3DReflect)(const void *, SIZE_T, const GUID *, void **);
typedef BOOL    (WINAPI *FN_DebugSetMute)(void);
typedef HRESULT (WINAPI *FN_D3DReturnFailure1)(HRESULT, DWORD, const char *);
typedef DWORD   (WINAPI *FN_D3D10GetVersion)(void);
typedef HRESULT (WINAPI *FN_D3D10RegisterLayers)(void);

static struct {
    HMODULE m_c[2];
    FN_D3DCompile        c_compile[2];
    FN_D3DCompile2       c_compile2[2];
    FN_D3DPreprocess     c_preproc[2];
    FN_D3DReflect        c_reflect[2];
    FN_DebugSetMute      c_mute[2];
    FN_D3DReturnFailure1 c_retfail[2];
    FN_D3D10GetVersion     d10_ver[2];
    FN_D3D10RegisterLayers d10_reg[2];

    HMODULE m_dd, m_d3d, m_d3d7;
    HRESULT (WINAPI *dd_CreateEx)(GUID *, void **, const GUID *, void *);
    HRESULT (WINAPI *dd_EnumExW)(void *, void *, DWORD);
    HRESULT (WINAPI *dd_IntLock)(void *, void **);
    HRESULT (WINAPI *dd_IntUnlock)(void *);
    HRESULT (WINAPI *dd_DSoundHelp)(HWND, void *, DWORD);
    SW98_IDD7 *dd7;
    SW98_IUnk *surf;
    SW98_IUnk *pal;
    HWND hwnd;

    HRESULT (WINAPI *d3d_Malloc)(void **, size_t);
    HRESULT (WINAPI *d3d_Realloc)(void **, size_t);
    void    (WINAPI *d3d_Free)(void *);
    HRESULT (WINAPI *d3d_Create)(void *, void **, void *);
    HRESULT (WINAPI *d3d_CreateDev)(const GUID *, void *, void *, void **, void *);
    HRESULT (WINAPI *d3d_CreateTex)(void *, void *, void **, void *);
    HRESULT (WINAPI *d3d_ZPixFmts)(void *, DWORD *);
    HRESULT (WINAPI *d3d_HalClean)(void *, DWORD);
    HRESULT (WINAPI *d3d_Flush)(void *);
    HRESULT (WINAPI *d3d_Flush2)(void *);
    HRESULT (WINAPI *d3d_PalAssoc)(void *, DWORD, DWORD, void *);
    HRESULT (WINAPI *d3d_PalUpd)(void *, DWORD, DWORD, DWORD, void *);
    HRESULT (WINAPI *d3d_FlipNot)(void *);

    HRESULT (WINAPI *d7_CreateTex)(void *);
    HRESULT (WINAPI *d7_BreakVB)(void *);
    void    (WINAPI *d7_Free)(void *);
    HRESULT (WINAPI *d7_Malloc)(void **, size_t);
    HRESULT (WINAPI *d7_Realloc)(void **, size_t);
    HRESULT (WINAPI *d7_TexUpd)(void *);
    HRESULT (WINAPI *d7_DestroyTex)(void *);
    HRESULT (WINAPI *d7_Create)(void *, void **, void *);
    HRESULT (WINAPI *d7_CreateDev)(const GUID *, void *, void *, void **, void *);
    HRESULT (WINAPI *d7_HalClean)(void *, DWORD);
    HRESULT (WINAPI *d7_Flush)(void *);
    HRESULT (WINAPI *d7_GetLOD)(void *, DWORD *);
    HRESULT (WINAPI *d7_GetPrio)(void *, DWORD *);
    HRESULT (WINAPI *d7_PalAssoc)(void *, DWORD, DWORD, void *);
    HRESULT (WINAPI *d7_PalUpd)(void *, DWORD, DWORD, DWORD, void *);
    HRESULT (WINAPI *d7_SetLOD)(void *, DWORD);
    HRESULT (WINAPI *d7_SetPrio)(void *, DWORD);
    HRESULT (WINAPI *d7_FlipNot)(void *);
} D3;

static void d3_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const char kVsSrc[] = "float4 main() : SV_Position { return float4(0,0,0,1); }";
    static const char kBadSrc[] = "float4 main( { syntax_err";
    static const char kPreSrc[] = "#define SW98_V 1\nfloat f(){return SW98_V;}\n";
    (void)c; (void)d;

    switch (op) {
    case 0: { /* d3dcompiler_46 / 47 DebugSetMute + D3DReturnFailure1 */
        uint32_t di = a & 1u;
        BOOL mu;
        HRESULT h1, h2, h3;
        if (!D3.c_mute[di] || !D3.c_retfail[di]) { snprintf(v, vn, "d3dc%u_mr:noexp", di); break; }
        mu = D3.c_mute[di]();
        h1 = D3.c_retfail[di](E_FAIL, 42, "sw98.hlsl");
        h2 = D3.c_retfail[di](S_OK, 0, NULL);
        h3 = D3.c_retfail[di](E_INVALIDARG, 1, (b & 1u) ? "a.hlsl" : (const char *)g_noaccess);
        snprintf(v, vn, "d3dc%u_mr:m%d,%08lX,%08lX,%08lX", di, mu ? 1 : 0, H(h1), H(h2), H(h3));
        break;
    }
    case 1: { /* d3dcompiler_46 / 47 D3DCompile + D3DCompile2 */
        uint32_t di = a & 1u, m = b % 3u;
        SW98_ID3DBlob *code = NULL, *err = NULL;
        HRESULT hr;
        int gt0 = 0;
        if (!D3.c_compile[di] || !D3.c_compile2[di]) { snprintf(v, vn, "d3dc%u_cp:noexp", di); break; }
        if (m == 0u) {
            hr = D3.c_compile[di](kVsSrc, sizeof(kVsSrc) - 1, "sw98.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, (void **)&code, (void **)&err);
        } else if (m == 1u) {
            hr = D3.c_compile2[di](kVsSrc, sizeof(kVsSrc) - 1, "sw98.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, 0, NULL, 0, (void **)&code, (void **)&err);
        } else {
            hr = D3.c_compile[di](kBadSrc, sizeof(kBadSrc) - 1, "bad.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, (void **)&code, (void **)&err);
        }
        if (code) {
            gt0 = (code->lpVtbl->GetBufferSize(code) > 0) ? 1 : 0;
            code->lpVtbl->Release(code);
        }
        if (err) err->lpVtbl->Release(err);
        snprintf(v, vn, "d3dc%u_cp%u:%08lX,gt%d", di, m, H(hr), gt0);
        break;
    }
    case 2: { /* d3dcompiler_46 / 47 D3DPreprocess + D3DReflect */
        uint32_t di = a & 1u;
        if (b & 1u) {
            SW98_ID3DBlob *txt = NULL, *err = NULL;
            HRESULT hr;
            int has1 = 0;
            if (!D3.c_preproc[di]) { snprintf(v, vn, "d3dc%u_pp:noexp", di); break; }
            hr = D3.c_preproc[di](kPreSrc, sizeof(kPreSrc) - 1, "p.hlsl", NULL, NULL, (void **)&txt, (void **)&err);
            if (txt) {
                const char *s = (const char *)txt->lpVtbl->GetBufferPointer(txt);
                if (s && strstr(s, "return 1")) has1 = 1;
                txt->lpVtbl->Release(txt);
            }
            if (err) err->lpVtbl->Release(err);
            snprintf(v, vn, "d3dc%u_pp:%08lX,ok%d", di, H(hr), has1);
        } else {
            SW98_ID3DBlob *code = NULL, *err = NULL;
            SW98_IUnk *refl = NULL;
            HRESULT h1, h2 = E_FAIL, h3;
            if (!D3.c_compile[di] || !D3.c_reflect[di]) { snprintf(v, vn, "d3dc%u_rf:noexp", di); break; }
            h1 = D3.c_reflect[di](NULL, 0, &kIID_ID3D11ShaderRefl, (void **)&refl);
            h3 = D3.c_compile[di](kVsSrc, sizeof(kVsSrc) - 1, "r.hlsl", NULL, NULL, "main", "vs_4_0", 0, 0, (void **)&code, (void **)&err);
            if (SUCCEEDED(h3) && code) {
                h2 = D3.c_reflect[di](code->lpVtbl->GetBufferPointer(code), code->lpVtbl->GetBufferSize(code),
                                      &kIID_ID3D11ShaderRefl, (void **)&refl);
                if (refl) refl->lpVtbl->Release(refl);
                code->lpVtbl->Release(code);
            }
            if (err) err->lpVtbl->Release(err);
            snprintf(v, vn, "d3dc%u_rf:n%08lX,ok%08lX", di, H(h1), H(h2));
        }
        break;
    }
    case 3: { /* d3d10 / d3d10_1 D3D10GetVersion + D3D10RegisterLayers */
        uint32_t di = a & 1u;
        DWORD ver;
        HRESULT reg;
        if (!D3.d10_ver[di] || !D3.d10_reg[di]) { snprintf(v, vn, "d10_%u:noexp", di); break; }
        ver = D3.d10_ver[di]();
        reg = D3.d10_reg[di]();
        snprintf(v, vn, "d10_%u:nz%d,reg%08lX", di, ver != 0u ? 1 : 0, H(reg));
        break;
    }
    case 4: { /* ddraw DirectDrawEnumerateExW + DDInternalLock/Unlock + DSoundHelp */
        uint32_t m = a % 3u;
        if (m == 0u) {
            HRESULT hr = D3.dd_EnumExW ? D3.dd_EnumExW(NULL, NULL, 0) : E_NOTIMPL;
            snprintf(v, vn, "dd_en:%08lX", H(hr));
        } else if (m == 1u) {
            void *bits = (void *)(uintptr_t)1u;
            HRESULT h0, h1, h2 = E_NOTIMPL, h3 = E_NOTIMPL, h4 = E_NOTIMPL, h5 = E_NOTIMPL;
            if (!D3.dd_IntLock || !D3.dd_IntUnlock) { snprintf(v, vn, "dd_lk:noexp"); break; }
            h0 = D3.dd_IntLock(NULL, &bits);
            h1 = D3.dd_IntUnlock(NULL);
            if (D3.surf) {
                h2 = D3.dd_IntLock(D3.surf, &bits);
                h3 = D3.dd_IntLock(D3.surf, &bits);
                h4 = D3.dd_IntUnlock(D3.surf);
                h5 = D3.dd_IntUnlock(D3.surf);
            }
            snprintf(v, vn, "dd_lk:%08lX,%08lX|%08lX,%08lX,%08lX,%08lX", H(h0), H(h1), H(h2), H(h3), H(h4), H(h5));
        } else {
            HRESULT h0, h1 = E_NOTIMPL, h2 = E_NOTIMPL;
            if (!D3.dd_DSoundHelp) { snprintf(v, vn, "dd_ds:noexp"); break; }
            h0 = D3.dd_DSoundHelp(NULL, NULL, 0);
            if (D3.hwnd && p_DefWindowProcA) {
                h1 = D3.dd_DSoundHelp(D3.hwnd, (void *)(uintptr_t)p_DefWindowProcA, GetCurrentProcessId());
                h2 = D3.dd_DSoundHelp(D3.hwnd, NULL, 0);
            }
            snprintf(v, vn, "dd_ds:%08lX,%08lX,%08lX", H(h0), H(h1), H(h2));
        }
        break;
    }
    case 5: { /* d3dim allocators + Direct3DCreate/Device/Texture */
        uint32_t m = a % 4u;
        if (m == 0u) {
            void *mem = NULL;
            HRESULT h0, h1, h2 = E_FAIL, h3 = E_FAIL;
            if (!D3.d3d_Malloc || !D3.d3d_Realloc || !D3.d3d_Free) { snprintf(v, vn, "d3im_al:noexp"); break; }
            h0 = D3.d3d_Malloc(NULL, 16);
            h1 = D3.d3d_Malloc(&mem, 64);
            if (SUCCEEDED(h1) && mem) {
                memset(mem, 0x5A, 64);
                h2 = D3.d3d_Realloc(&mem, 256);
                if (SUCCEEDED(h2) && mem) h3 = D3.d3d_Realloc(&mem, 0);
                else if (mem) D3.d3d_Free(mem);
            }
            D3.d3d_Free(NULL);
            snprintf(v, vn, "d3im_al:%08lX,%08lX,%08lX,%08lX,z%d", H(h0), H(h1), H(h2), H(h3), mem == NULL ? 1 : 0);
        } else if (m == 1u) {
            SW98_IUnk *o = NULL;
            HRESULT h1, h2, h3 = E_NOTIMPL;
            if (!D3.d3d_Create) { snprintf(v, vn, "d3im_cr:noexp"); break; }
            h1 = D3.d3d_Create(NULL, (void **)&o, NULL);
            h2 = D3.dd7 ? D3.d3d_Create(D3.dd7, (void **)&o, (void *)(uintptr_t)1u) : E_NOTIMPL;
            if (D3.dd7) {
                h3 = D3.d3d_Create(D3.dd7, (void **)&o, NULL);
                if (SUCCEEDED(h3) && o) o->lpVtbl->Release(o);
            }
            snprintf(v, vn, "d3im_cr:%08lX,%08lX,%08lX", H(h1), H(h2), H(h3));
        } else if (m == 2u) {
            SW98_IUnk *dev = NULL;
            HRESULT h1, h2 = E_NOTIMPL;
            if (!D3.d3d_CreateDev) { snprintf(v, vn, "d3im_dv:noexp"); break; }
            h1 = D3.d3d_CreateDev(NULL, NULL, D3.surf, (void **)&dev, NULL);
            if (D3.surf) {
                h2 = D3.d3d_CreateDev(&kIID_IDirect3DHALDevice, NULL, D3.surf, (void **)&dev, NULL);
                if (SUCCEEDED(h2) && dev) dev->lpVtbl->Release(dev);
            }
            snprintf(v, vn, "d3im_dv:%08lX,%08lX", H(h1), H(h2));
        } else {
            SW98_IUnk *tex = NULL;
            HRESULT h1, h2 = E_NOTIMPL;
            if (!D3.d3d_CreateTex) { snprintf(v, vn, "d3im_tx:noexp"); break; }
            h1 = D3.d3d_CreateTex(NULL, NULL, (void **)&tex, NULL);
            if (D3.surf) {
                h2 = D3.d3d_CreateTex(NULL, D3.surf, (void **)&tex, NULL);
                if (SUCCEEDED(h2) && tex) tex->lpVtbl->Release(tex);
            }
            snprintf(v, vn, "d3im_tx:%08lX,%08lX", H(h1), H(h2));
        }
        break;
    }
    case 6: { /* d3dim ZPixFmts / HALCleanUp / Flush / Palette / Flip */
        uint32_t m = a % 4u;
        if (m == 0u) {
            DWORD cnt = 0;
            SW98_DDPF zf[4];
            HRESULT h0, h1, h2 = E_FAIL;
            if (!D3.d3d_ZPixFmts) { snprintf(v, vn, "d3im_z:noexp"); break; }
            memset(zf, 0, sizeof(zf));
            h0 = D3.d3d_ZPixFmts(NULL, NULL);
            h1 = D3.d3d_ZPixFmts(NULL, &cnt);
            if (SUCCEEDED(h1) && cnt > 0 && cnt <= 4) h2 = D3.d3d_ZPixFmts(zf, &cnt);
            snprintf(v, vn, "d3im_z:%08lX,%08lX(c%lu),%08lX", H(h0), H(h1), H(cnt), H(h2));
        } else if (m == 1u) {
            void *cb = NULL;
            HRESULT h0, h1;
            if (!D3.d3d_HalClean) { snprintf(v, vn, "d3im_hc:noexp"); break; }
            h0 = D3.d3d_HalClean(NULL, 0);
            h1 = D3.d3d_HalClean(&cb, GetCurrentProcessId());
            snprintf(v, vn, "d3im_hc:%08lX,%08lX", H(h0), H(h1));
        } else if (m == 2u) {
            HRESULT h1 = D3.d3d_Flush  ? D3.d3d_Flush(NULL)  : E_NOTIMPL;
            HRESULT h2 = D3.d3d_Flush2 ? D3.d3d_Flush2(NULL) : E_NOTIMPL;
            HRESULT h3 = D3.d3d_FlipNot ? D3.d3d_FlipNot(NULL) : E_NOTIMPL;
            snprintf(v, vn, "d3im_fl:%08lX,%08lX,%08lX", H(h1), H(h2), H(h3));
        } else {
            PALETTEENTRY upd[2] = { { 1, 2, 3, 0 }, { 4, 5, 6, 0 } };
            HRESULT h1 = D3.d3d_PalAssoc ? D3.d3d_PalAssoc(NULL, 0, 0, NULL) : E_NOTIMPL;
            HRESULT h2 = D3.d3d_PalUpd   ? D3.d3d_PalUpd(NULL, 0, 0, 1, upd) : E_NOTIMPL;
            snprintf(v, vn, "d3im_pl:%08lX,%08lX", H(h1), H(h2));
        }
        break;
    }
    case 7: { /* d3dim700 allocators + Direct3DCreate/Device/HALCleanUp/Flush */
        uint32_t m = a % 3u;
        if (m == 0u) {
            void *mem = NULL;
            HRESULT h0, h1, h2 = E_FAIL;
            if (!D3.d7_Malloc || !D3.d7_Realloc || !D3.d7_Free) { snprintf(v, vn, "d7_al:noexp"); break; }
            h0 = D3.d7_Malloc(NULL, 16);
            h1 = D3.d7_Malloc(&mem, 32);
            if (SUCCEEDED(h1) && mem) h2 = D3.d7_Realloc(&mem, 0);
            D3.d7_Free(NULL);
            snprintf(v, vn, "d7_al:%08lX,%08lX,%08lX", H(h0), H(h1), H(h2));
        } else if (m == 1u) {
            SW98_IUnk *o = NULL;
            HRESULT h1, h2 = E_NOTIMPL;
            if (!D3.d7_Create) { snprintf(v, vn, "d7_cr:noexp"); break; }
            h1 = D3.d7_Create(NULL, (void **)&o, NULL);
            if (D3.dd7) {
                h2 = D3.d7_Create(D3.dd7, (void **)&o, NULL);
                if (SUCCEEDED(h2) && o) o->lpVtbl->Release(o);
            }
            snprintf(v, vn, "d7_cr:%08lX,%08lX", H(h1), H(h2));
        } else {
            HRESULT h1 = D3.d7_HalClean ? D3.d7_HalClean(NULL, 0) : E_NOTIMPL;
            HRESULT h2 = D3.d7_Flush    ? D3.d7_Flush(NULL)       : E_NOTIMPL;
            HRESULT h3 = D3.d7_CreateDev ? D3.d7_CreateDev(NULL, NULL, NULL, NULL, NULL) : E_NOTIMPL;
            snprintf(v, vn, "d7_hf:%08lX,%08lX,%08lX", H(h1), H(h2), H(h3));
        }
        break;
    }
    case 8: { /* d3dim700 texture/LOD/Priority/BreakVBLock (NULL args + safe SEH) */
        DWORD lod = 99, prio = 99;
        HRESULT h1 = D3.d7_CreateTex  ? D3.d7_CreateTex(NULL)       : E_NOTIMPL;
        HRESULT h2 = D3.d7_TexUpd     ? D3.d7_TexUpd(NULL)          : E_NOTIMPL;
        HRESULT h3 = D3.d7_SetLOD     ? D3.d7_SetLOD(NULL, 1)       : E_NOTIMPL;
        HRESULT h4 = D3.d7_GetLOD     ? D3.d7_GetLOD(NULL, &lod)    : E_NOTIMPL;
        HRESULT h5 = D3.d7_SetPrio    ? D3.d7_SetPrio(NULL, 1)      : E_NOTIMPL;
        HRESULT h6 = D3.d7_GetPrio    ? D3.d7_GetPrio(NULL, &prio)  : E_NOTIMPL;
        HRESULT h7 = D3.d7_DestroyTex ? D3.d7_DestroyTex(NULL)      : E_NOTIMPL;
        HRESULT h8 = D3.d7_BreakVB    ? D3.d7_BreakVB(NULL)         : E_NOTIMPL;
        snprintf(v, vn, "d7_tx:%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX,%08lX",
                 H(h1), H(h2), H(h3), H(h4), H(h5), H(h6), H(h7), H(h8));
        break;
    }
    case 9: { /* d3dim / d3dim700 export presence + notify NULL checks */
        int n13 = (D3.d3d_Malloc != NULL) + (D3.d3d_Realloc != NULL) + (D3.d3d_Free != NULL) +
                  (D3.d3d_Create != NULL) + (D3.d3d_CreateDev != NULL) + (D3.d3d_CreateTex != NULL) +
                  (D3.d3d_ZPixFmts != NULL) + (D3.d3d_HalClean != NULL) + (D3.d3d_Flush != NULL) +
                  (D3.d3d_Flush2 != NULL) + (D3.d3d_PalAssoc != NULL) + (D3.d3d_PalUpd != NULL) +
                  (D3.d3d_FlipNot != NULL);
        int n18 = (D3.d7_CreateTex != NULL) + (D3.d7_BreakVB != NULL) + (D3.d7_Free != NULL) +
                  (D3.d7_Malloc != NULL) + (D3.d7_Realloc != NULL) + (D3.d7_TexUpd != NULL) +
                  (D3.d7_DestroyTex != NULL) + (D3.d7_Create != NULL) + (D3.d7_CreateDev != NULL) +
                  (D3.d7_HalClean != NULL) + (D3.d7_Flush != NULL) + (D3.d7_GetLOD != NULL) +
                  (D3.d7_GetPrio != NULL) + (D3.d7_PalAssoc != NULL) + (D3.d7_PalUpd != NULL) +
                  (D3.d7_SetLOD != NULL) + (D3.d7_SetPrio != NULL) + (D3.d7_FlipNot != NULL);
        HRESULT h1 = D3.d7_PalAssoc ? D3.d7_PalAssoc(NULL, 0, 0, NULL) : E_NOTIMPL;
        HRESULT h2 = D3.d7_PalUpd   ? D3.d7_PalUpd(NULL, 0, 0, 0, NULL) : E_NOTIMPL;
        HRESULT h3 = D3.d7_FlipNot  ? D3.d7_FlipNot(NULL) : E_NOTIMPL;
        snprintf(v, vn, "d3_exp:13=%d,18=%d|%08lX,%08lX,%08lX", n13, n18, H(h1), H(h2), H(h3));
        break;
    }
    }
}

static void fuzz_s98_d3d_ddraw_dx(void)
{
    const uint64_t seed = 0x9803443344580003ULL;
    static const char *const kComp[2] = { "d3dcompiler_46.dll", "d3dcompiler_47.dll" };
    static const char *const kD10[2]  = { "d3d10.dll", "d3d10_1.dll" };
    FARPROC fp;
    int ok;

    memset(&D3, 0, sizeof(D3));
    for (int i = 0; i < 2; i++) {
        HMODULE hc = LoadLibraryA(kComp[i]);
        HMODULE hd = LoadLibraryA(kD10[i]);
        D3.m_c[i] = hc;
        if (hc) {
            fp = GetProcAddress(hc, "D3DCompile");        memcpy(&D3.c_compile[i], &fp, sizeof(fp));
            fp = GetProcAddress(hc, "D3DCompile2");       memcpy(&D3.c_compile2[i], &fp, sizeof(fp));
            fp = GetProcAddress(hc, "D3DPreprocess");     memcpy(&D3.c_preproc[i], &fp, sizeof(fp));
            fp = GetProcAddress(hc, "D3DReflect");        memcpy(&D3.c_reflect[i], &fp, sizeof(fp));
            fp = GetProcAddress(hc, "DebugSetMute");      memcpy(&D3.c_mute[i], &fp, sizeof(fp));
            fp = GetProcAddress(hc, "D3DReturnFailure1"); memcpy(&D3.c_retfail[i], &fp, sizeof(fp));
        }
        if (hd) {
            fp = GetProcAddress(hd, "D3D10GetVersion");     memcpy(&D3.d10_ver[i], &fp, sizeof(fp));
            fp = GetProcAddress(hd, "D3D10RegisterLayers"); memcpy(&D3.d10_reg[i], &fp, sizeof(fp));
        }
    }

    D3.m_dd   = LoadLibraryA("ddraw.dll");
    D3.m_d3d  = LoadLibraryA("d3dim.dll");
    D3.m_d3d7 = LoadLibraryA("d3dim700.dll");
    if (D3.m_dd) {
        fp = GetProcAddress(D3.m_dd, "DirectDrawCreateEx");     memcpy(&D3.dd_CreateEx, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_dd, "DirectDrawEnumerateExW"); memcpy(&D3.dd_EnumExW, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_dd, "DDInternalLock");         memcpy(&D3.dd_IntLock, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_dd, "DDInternalUnlock");       memcpy(&D3.dd_IntUnlock, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_dd, "DSoundHelp");             memcpy(&D3.dd_DSoundHelp, &fp, sizeof(fp));
    }
    if (D3.m_d3d) {
        fp = GetProcAddress(D3.m_d3d, "D3DMalloc");                memcpy(&D3.d3d_Malloc, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "D3DRealloc");               memcpy(&D3.d3d_Realloc, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "D3DFree");                  memcpy(&D3.d3d_Free, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "Direct3DCreate");           memcpy(&D3.d3d_Create, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "Direct3DCreateDevice");     memcpy(&D3.d3d_CreateDev, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "Direct3DCreateTexture");    memcpy(&D3.d3d_CreateTex, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "Direct3DGetSWRastZPixFmts");memcpy(&D3.d3d_ZPixFmts, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "Direct3D_HALCleanUp");      memcpy(&D3.d3d_HalClean, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "FlushD3DDevices");          memcpy(&D3.d3d_Flush, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "FlushD3DDevices2");         memcpy(&D3.d3d_Flush2, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "PaletteAssociateNotify");   memcpy(&D3.d3d_PalAssoc, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "PaletteUpdateNotify");      memcpy(&D3.d3d_PalUpd, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d, "SurfaceFlipNotify");        memcpy(&D3.d3d_FlipNot, &fp, sizeof(fp));
    }
    if (D3.m_d3d7) {
        fp = GetProcAddress(D3.m_d3d7, "CreateTexture");          memcpy(&D3.d7_CreateTex, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "D3DBreakVBLock");         memcpy(&D3.d7_BreakVB, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "D3DFree");                memcpy(&D3.d7_Free, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "D3DMalloc");              memcpy(&D3.d7_Malloc, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "D3DRealloc");             memcpy(&D3.d7_Realloc, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "D3DTextureUpdate");       memcpy(&D3.d7_TexUpd, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "DestroyTexture");         memcpy(&D3.d7_DestroyTex, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "Direct3DCreate");         memcpy(&D3.d7_Create, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "Direct3DCreateDevice");   memcpy(&D3.d7_CreateDev, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "Direct3D_HALCleanUp");    memcpy(&D3.d7_HalClean, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "FlushD3DDevices");        memcpy(&D3.d7_Flush, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "GetLOD");                 memcpy(&D3.d7_GetLOD, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "GetPriority");            memcpy(&D3.d7_GetPrio, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "PaletteAssociateNotify"); memcpy(&D3.d7_PalAssoc, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "PaletteUpdateNotify");    memcpy(&D3.d7_PalUpd, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "SetLOD");                 memcpy(&D3.d7_SetLOD, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "SetPriority");            memcpy(&D3.d7_SetPrio, &fp, sizeof(fp));
        fp = GetProcAddress(D3.m_d3d7, "SurfaceFlipNotify");      memcpy(&D3.d7_FlipNot, &fp, sizeof(fp));
    }

    GUARD_TRY
    if (D3.dd_CreateEx && SUCCEEDED(D3.dd_CreateEx(NULL, (void **)&D3.dd7, &kIID_IDirectDraw7, NULL)) && D3.dd7) {
        SW98_DDSD2 dsd;
        PALETTEENTRY pe[256];
        D3.dd7->lpVtbl->SetCooperativeLevel(D3.dd7, NULL, 0x00000008u /* DDSCL_NORMAL */);
        memset(&dsd, 0, sizeof(dsd));
        dsd.dwSize = sizeof(dsd);
        dsd.dwFlags = 0x00001007u; /* CAPS|HEIGHT|WIDTH|PIXELFORMAT */
        dsd.dwWidth = 64;
        dsd.dwHeight = 64;
        dsd.caps.dwCaps = 0x00000840u; /* OFFSCREENPLAIN|SYSTEMMEMORY */
        dsd.pf.dwSize = sizeof(dsd.pf);
        dsd.pf.dwFlags = 0x00000040u; /* DDPF_RGB */
        dsd.pf.dwRGBBitCount = 32;
        dsd.pf.dwRBitMask = 0x00FF0000u;
        dsd.pf.dwGBitMask = 0x0000FF00u;
        dsd.pf.dwBBitMask = 0x000000FFu;
        D3.dd7->lpVtbl->CreateSurface(D3.dd7, &dsd, (void **)&D3.surf, NULL);
        memset(pe, 0, sizeof(pe));
        D3.dd7->lpVtbl->CreatePalette(D3.dd7, 0x00000004u /* DDPCAPS_8BIT */, pe, (void **)&D3.pal, NULL);
    }
    if (p_CreateWindowExA)
        D3.hwnd = p_CreateWindowExA(0, "STATIC", "sw98_dd", 0, 0, 0, 32, 32, NULL, NULL, GetModuleHandleA(NULL), NULL);
    GUARD_END

    ok = (D3.m_c[1] != NULL || D3.m_dd != NULL);
    run_domain("s98_d3d_ddraw_dx", seed, 10, ok, "nodll", d3_step);

    GUARD_TRY
    if (D3.hwnd && p_DestroyWindow) p_DestroyWindow(D3.hwnd);
    if (D3.pal)  D3.pal->lpVtbl->Release(D3.pal);
    if (D3.surf) D3.surf->lpVtbl->Release(D3.surf);
    if (D3.dd7)  D3.dd7->lpVtbl->Release(D3.dd7);
    GUARD_END
}

/* =========================================================================
 * Domain 4: fuzz.s98_rpc_dbg_esent_pdh (200 steps)
 *   dbghelp + pdh + esent + rpcrt4.
 * ========================================================================= */
static char   g_wdbg_buf[2048];
static size_t g_wdbg_len;

static void __cdecl d4_wdbg_out(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (g_wdbg_len + 1 < sizeof(g_wdbg_buf)) {
        int n = vsnprintf(g_wdbg_buf + g_wdbg_len, sizeof(g_wdbg_buf) - g_wdbg_len, fmt, ap);
        if (n > 0) {
            size_t add = (size_t)n;
            if (g_wdbg_len + add >= sizeof(g_wdbg_buf)) add = sizeof(g_wdbg_buf) - 1 - g_wdbg_len;
            g_wdbg_len += add;
        }
    }
    va_end(ap);
}
static ULONG64 WINAPI d4_wdbg_expr(const char *s) { (void)s; return 0; }
static ULONG   WINAPI d4_wdbg_chkcc(void) { return 0; }
static ULONG   WINAPI d4_wdbg_readmem(ULONG64 addr, PVOID buf, ULONG sz, PULONG got)
{
    (void)addr; (void)buf; (void)sz;
    if (got) *got = 0;
    return 0;
}

typedef struct {
    ULONG nSize;
    void    (__cdecl *lpOutputRoutine)(const char *, ...);
    ULONG64 (WINAPI  *lpGetExpressionRoutine)(const char *);
    void    (WINAPI  *lpGetSymbolRoutine)(ULONG64, unsigned char *, ULONG64 *);
    ULONG   (WINAPI  *lpDisasmRoutine)(ULONG64 *, char *, ULONG);
    ULONG   (WINAPI  *lpCheckControlCRoutine)(void);
    ULONG   (WINAPI  *lpReadProcessMemoryRoutine)(ULONG64, PVOID, ULONG, PULONG);
    void    *pad[24];
} SW98_WINDBG_APIS;

typedef struct {
    WORD wType, wDataType;
    DWORD dwValue;
    ULONGLONG llDateTime;
} SW98_PLA_TIME;

static void   *WINAPI d4_midl_alloc(size_t n) { return malloc(n); }
static void    WINAPI d4_midl_free(void *p)   { free(p); }

static void   *(WINAPI *p_ExtensionApiVersion)(void);
static void    (WINAPI *p_WinDbgExtensionDllInit)(void *, WORD, WORD);
static HRESULT (WINAPI *p_dbghelp_cmd)(void *, const char *);
static void    (WINAPI *p_wdbg_cmds[6])(HANDLE, HANDLE, ULONG64, ULONG, const char *);
static BOOL    (WINAPI *p_SymInitialize)(HANDLE, LPCSTR, BOOL);
static BOOL    (WINAPI *p_SymCleanup)(HANDLE);
static DWORD   (WINAPI *p_SymGetOptions)(void);
static DWORD   (WINAPI *p_SymSetOptions)(DWORD);

static DWORD   (WINAPI *p_PdhVbCreateCounterPathList)(DWORD, DWORD);
static DWORD   (WINAPI *p_PdhVbGetCounterPathFromList)(DWORD, char *, DWORD);
static LONG    (WINAPI *p_PdhVbGetCounterPathElements)(const char *, char *, char *, char *, char *, char *, DWORD);
static BOOL    (WINAPI *p_PdhVbIsGoodStatus)(LONG);
static LONG    (WINAPI *p_PdhVbOpenQuery)(void **);
static LONG    (WINAPI *p_PdhVbAddCounter)(void *, const char *, void **);
static LONG    (WINAPI *p_PdhCloseQuery)(void *);
static BOOL    (WINAPI *p_PdhiPla2003SP1Installed)(const WCHAR *);
static LONG    (WINAPI *p_PdhiPlaFormatBlanksA)(const char *, char *);
static LONG    (WINAPI *p_PdhiPlaFormatBlanksW)(const WCHAR *, WCHAR *);
static LONG    (WINAPI *p_PdhiPlaGetVersion)(const WCHAR *, DWORD *);
static DWORD   (WINAPI *p_PlaTimeInfoToMilliSeconds)(const void *);
static LONG    (WINAPI *p_PdhPlaCreateA)(const char *, const char *, void *);
static LONG    (WINAPI *p_PdhPlaDeleteA)(const char *, const char *);
static LONG    (WINAPI *p_PdhPlaAddItemA)(const char *, const char *, DWORD, void *);
static LONG    (WINAPI *p_PdhPlaRemoveAllItemsA)(const char *, const char *);
static LONG    (WINAPI *p_PdhPlaEnumCollectionsA)(const char *, DWORD *, char *);
static LONG    (WINAPI *p_PdhPlaGetInfoA)(const char *, const char *, DWORD *, void *);
static LONG    (WINAPI *p_PdhPlaStartA)(const char *, const char *);
static LONG    (WINAPI *p_PdhPlaStopA)(const char *, const char *);

static LONG    (WINAPI *p_JetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
static LONG    (WINAPI *p_JetSetSystemParameterW)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, const WCHAR *);
static LONG    (WINAPI *p_JetInit)(ULONG_PTR *);
static LONG    (WINAPI *p_JetTerm)(ULONG_PTR);
static LONG    (WINAPI *p_JetBeginSessionW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
static LONG    (WINAPI *p_JetEndSession)(ULONG_PTR, ULONG);
static LONG    (WINAPI *p_JetBackupInstanceW)(ULONG_PTR, const WCHAR *, ULONG, void *);
static LONG    (WINAPI *p_JetRestoreW)(const WCHAR *, void *);
static LONG    (WINAPI *p_JetBeginExternalBackupInstance)(ULONG_PTR, ULONG);
static LONG    (WINAPI *p_JetEndExternalBackupInstance)(ULONG_PTR);
static LONG    (WINAPI *p_JetEndExternalBackupInstance2)(ULONG_PTR, ULONG);
static LONG    (WINAPI *p_JetBeginSurrogateBackup)(ULONG_PTR, ULONG, ULONG, ULONG);
static LONG    (WINAPI *p_JetEndSurrogateBackup)(ULONG_PTR, ULONG);
static LONG    (WINAPI *p_JetOSSnapshotPrepare)(ULONG_PTR *, ULONG);
static LONG    (WINAPI *p_JetOSSnapshotPrepareInstance)(ULONG_PTR, ULONG_PTR, ULONG);
static LONG    (WINAPI *p_JetOSSnapshotFreezeW)(ULONG_PTR, ULONG *, void **, ULONG);
static LONG    (WINAPI *p_JetOSSnapshotThaw)(ULONG_PTR, ULONG);
static LONG    (WINAPI *p_JetOSSnapshotAbort)(ULONG_PTR, ULONG);
static LONG    (WINAPI *p_JetOSSnapshotEnd)(ULONG_PTR, ULONG);
static LONG    (WINAPI *p_JetCompactW)(ULONG_PTR, const WCHAR *, const WCHAR *, void *, void *, ULONG);
static LONG    (WINAPI *p_JetDefragmentW)(ULONG_PTR, ULONG, const WCHAR *, ULONG *, ULONG *, ULONG);
static LONG    (WINAPI *p_JetSetResourceParam)(ULONG_PTR, ULONG, ULONG, ULONG_PTR);
static LONG    (WINAPI *p_JetGetResourceParam)(ULONG_PTR, ULONG, ULONG, ULONG_PTR *);
static LONG    (WINAPI *p_JetFreeBuffer)(char *);

static ULONG   (WINAPI *p_NdrUserMarshalSimpleTypeConvert)(ULONG *, unsigned char *, unsigned char);
static SIZE_T  (WINAPI *p_NdrMesTypeAlignSize3)(void *, const void *, const void *, const void **, ULONG, const void *);
static void    (WINAPI *p_NdrMesTypeDecode3)(void *, const void *, const void *, const void **, ULONG, void *);
static void    (WINAPI *p_NdrMesTypeEncode3)(void *, const void *, const void *, const void **, ULONG, const void *);
static void    (WINAPI *p_NdrMesTypeFree3)(void *, const void *, const void *, const void **, ULONG, void *);
static HRESULT (WINAPI *p_NdrpGetTypeFormatString)(void *, void **, USHORT *);
static void    (WINAPI *p_RpcSsSetThreadHandle)(void *);
static LONG    (WINAPI *p_RpcSmSetThreadHandle)(void *);
static LONG    (WINAPI *p_RpcServerTestCancel)(void *);
static LONG    (WINAPI *p_I_RpcNsBindingSetEntryNameA)(void *, ULONG, char *);
static LONG    (WINAPI *p_I_RpcNsBindingSetEntryNameW)(void *, ULONG, WCHAR *);
static LONG    (WINAPI *p_I_RpcSystemFunction001)(unsigned char *, unsigned char *, unsigned char *);
static LONG    (WINAPI *p_RpcMgmtSetServerStackSize)(ULONG);
static void    (WINAPI *p_data_size_ndr)(void *, PRPC_MESSAGE, char *, unsigned char);
static void    (WINAPI *p_tree_size_ndr)(void *, PRPC_MESSAGE, char *, unsigned char);

static struct {
    int sym_ok;
    DWORD pdh_vb_cnt;
    SW98_WINDBG_APIS wdbg_apis;
    WCHAR ese_dir[MAX_PATH];
    WCHAR ese_bkp[MAX_PATH];
    ULONG_PTR ese_inst;
    ULONG_PTR ese_ses;
} D4;

static void d4_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* dbghelp ExtensionApiVersion + WinDbgExtensionDllInit + dbghelp cmd */
        WORD maj = 0;
        HRESULT h0 = E_NOTIMPL, h1 = E_NOTIMPL;
        int has_out = 0;
        if (p_ExtensionApiVersion) {
            WORD *ver = (WORD *)p_ExtensionApiVersion();
            if (ver) maj = ver[0];
        }
        if (p_WinDbgExtensionDllInit) p_WinDbgExtensionDllInit(&D4.wdbg_apis, 10, 0);
        if (p_dbghelp_cmd) {
            g_wdbg_buf[0] = 0; g_wdbg_len = 0;
            h0 = p_dbghelp_cmd(NULL, NULL);
            h1 = p_dbghelp_cmd(&D4.wdbg_apis, "help");
            has_out = (g_wdbg_len > 0) ? 1 : 0;
        }
        snprintf(v, vn, "dbg_init:m%d,h%08lX,%08lX,o%d", maj > 0 ? 1 : 0, H(h0), H(h1), has_out);
        break;
    }
    case 1: { /* dbghelp WinDbg extension commands (homedir, sym, symsrv, dh, lmi, chksym) */
        uint32_t ci = a % 6u;
        if (!p_wdbg_cmds[ci]) { snprintf(v, vn, "dbg_cmd%u:noexp", ci); break; }
        g_wdbg_buf[0] = 0; g_wdbg_len = 0;
        if (ci == 1u && p_SymGetOptions && p_SymSetOptions) {
            DWORD orig = p_SymGetOptions();
            p_wdbg_cmds[ci](GetCurrentProcess(), NULL, 0, 0, (b & 1u) ? "noisy" : "quiet");
            p_SymSetOptions(orig);
        } else {
            p_wdbg_cmds[ci](GetCurrentProcess(), NULL, 0, 0, "");
        }
        snprintf(v, vn, "dbg_cmd%u,%u:ok", ci, b & 1u);
        break;
    }
    case 2: { /* pdh PdhVb* */
        uint32_t m = a % 3u;
        if (m == 0u) {
            DWORD cnt = D4.pdh_vb_cnt, n0 = 0, n1 = 0, noob = 0;
            char pbuf[256];
            if (!p_PdhVbCreateCounterPathList || !p_PdhVbGetCounterPathFromList) { snprintf(v, vn, "pdh_vbl:noexp"); break; }
            n0 = p_PdhVbGetCounterPathFromList(0, pbuf, sizeof(pbuf));
            n1 = (cnt > 0) ? p_PdhVbGetCounterPathFromList(1, pbuf, sizeof(pbuf)) : 0;
            noob = p_PdhVbGetCounterPathFromList(cnt + 5, pbuf, sizeof(pbuf));
            snprintf(v, vn, "pdh_vbl:gt0=%d,z%lu,n1=%d,oob%lu", cnt > 0 ? 1 : 0, H(n0), n1 > 0 ? 1 : 0, H(noob));
        } else if (m == 1u) {
            char ma[64], ob[64], in[64], pa[64], ct[64];
            LONG r1, r2;
            if (!p_PdhVbGetCounterPathElements) { snprintf(v, vn, "pdh_vbe:noexp"); break; }
            memset(ob, 0, sizeof(ob)); memset(in, 0, sizeof(in)); memset(ct, 0, sizeof(ct));
            r1 = p_PdhVbGetCounterPathElements("\\Processor(_Total)\\% Processor Time", ma, ob, in, pa, ct, 64);
            r2 = p_PdhVbGetCounterPathElements("invalid", ma, ob, in, pa, ct, 64);
            snprintf(v, vn, "pdh_vbe:%08lX(eq%d),%08lX", H(r1),
                     (r1 == 0 && strcmp(ob, "Processor") == 0 && strcmp(in, "_Total") == 0) ? 1 : 0, H(r2));
        } else {
            BOOL g0 = p_PdhVbIsGoodStatus ? p_PdhVbIsGoodStatus(0) : -1;
            BOOL g1 = p_PdhVbIsGoodStatus ? p_PdhVbIsGoodStatus((LONG)0xC0000BBDu) : -1;
            void *q = NULL, *ctr = NULL;
            LONG rq = p_PdhVbOpenQuery ? p_PdhVbOpenQuery(&q) : -1;
            LONG ra = (rq == 0 && q && p_PdhVbAddCounter) ? p_PdhVbAddCounter(q, "\\Processor(_Total)\\% Processor Time", &ctr) : -1;
            if (q && p_PdhCloseQuery) p_PdhCloseQuery(q);
            snprintf(v, vn, "pdh_vbq:g%d%d,q%08lX,a%08lX", g0 == 1 ? 1 : 0, g1 == 1 ? 1 : 0, H(rq), H(ra));
        }
        break;
    }
    case 3: { /* pdh PdhiPla* + PlaTimeInfoToMilliSeconds */
        uint32_t m = a % 4u;
        if (m == 0u) {
            BOOL r1 = p_PdhiPla2003SP1Installed ? p_PdhiPla2003SP1Installed(NULL) : -1;
            DWORD ver = 0;
            LONG rv = p_PdhiPlaGetVersion ? p_PdhiPlaGetVersion(NULL, &ver) : -1;
            snprintf(v, vn, "pdh_pi0:sp%d,v%08lX(nz%d)", r1 == -1 ? -1 : (r1 ? 1 : 0), H(rv), ver != 0u ? 1 : 0);
        } else if (m == 1u) {
            char sa[64] = "  sw98  ";
            LONG r1, r2;
            if (!p_PdhiPlaFormatBlanksA) { snprintf(v, vn, "pdh_ba:noexp"); break; }
            r1 = p_PdhiPlaFormatBlanksA(NULL, sa);
            r2 = p_PdhiPlaFormatBlanksA(NULL, NULL);
            snprintf(v, vn, "pdh_ba:%08lX(eq%d),%08lX", H(r1), strcmp(sa, "sw98") == 0 ? 1 : 0, H(r2));
        } else if (m == 2u) {
            WCHAR sw[64] = L"  sw98  ";
            LONG r1, r2;
            if (!p_PdhiPlaFormatBlanksW) { snprintf(v, vn, "pdh_bw:noexp"); break; }
            r1 = p_PdhiPlaFormatBlanksW(NULL, sw);
            r2 = p_PdhiPlaFormatBlanksW(NULL, NULL);
            snprintf(v, vn, "pdh_bw:%08lX(eq%d),%08lX", H(r1), wcscmp(sw, L"sw98") == 0 ? 1 : 0, H(r2));
        } else {
            SW98_PLA_TIME ti;
            DWORD ms;
            if (!p_PlaTimeInfoToMilliSeconds) { snprintf(v, vn, "pdh_tm:noexp"); break; }
            memset(&ti, 0, sizeof(ti));
            ti.wType = 0x0001; /* PLA_TT_DTYPE_SECONDS / duration */
            ti.wDataType = 2;  /* PLA_TT_DTYPE_UNITS */
            ti.dwValue = 5;
            ms = p_PlaTimeInfoToMilliSeconds(&ti);
            snprintf(v, vn, "pdh_tm:nz%d,n%lu", ms > 0 ? 1 : 0, H(p_PlaTimeInfoToMilliSeconds(NULL)));
        }
        break;
    }
    case 4: { /* pdh PdhPla* invalid/missing checks (no persistent host PLA mutation) */
        uint32_t m = a % 4u;
        if (m == 0u) {
            LONG r1 = p_PdhPlaCreateA ? p_PdhPlaCreateA("", NULL, NULL) : -1;
            LONG r2 = p_PdhPlaDeleteA ? p_PdhPlaDeleteA("SW98_NoSuchPla_9999", NULL) : -1;
            snprintf(v, vn, "pdh_pla0:%08lX,%08lX", H(r1), H(r2));
        } else if (m == 1u) {
            LONG r1 = p_PdhPlaAddItemA ? p_PdhPlaAddItemA("SW98_NoSuchPla_9999", NULL, 1, (void *)"\\Memory\\Available Bytes") : -1;
            LONG r2 = p_PdhPlaRemoveAllItemsA ? p_PdhPlaRemoveAllItemsA("SW98_NoSuchPla_9999", NULL) : -1;
            snprintf(v, vn, "pdh_pla1:%08lX,%08lX", H(r1), H(r2));
        } else if (m == 2u) {
            DWORD sz = 0;
            LONG r1 = p_PdhPlaGetInfoA ? p_PdhPlaGetInfoA("SW98_NoSuchPla_9999", NULL, &sz, NULL) : -1;
            LONG r2 = p_PdhPlaStartA ? p_PdhPlaStartA("SW98_NoSuchPla_9999", NULL) : -1;
            LONG r3 = p_PdhPlaStopA  ? p_PdhPlaStopA("SW98_NoSuchPla_9999", NULL)  : -1;
            snprintf(v, vn, "pdh_pla2:%08lX,%08lX,%08lX", H(r1), H(r2), H(r3));
        } else {
            DWORD cch = 0;
            LONG r1 = p_PdhPlaEnumCollectionsA ? p_PdhPlaEnumCollectionsA(NULL, &cch, NULL) : -1;
            snprintf(v, vn, "pdh_pla3:%08lX", H(r1));
        }
        break;
    }
    case 5: { /* esent JetBackup / JetRestore / ExternalBackup / SurrogateBackup */
        uint32_t m = a % 3u;
        if (m == 0u) {
            LONG r1 = p_JetBackupInstanceW ? p_JetBackupInstanceW((ULONG_PTR)0xDEADu, D4.ese_bkp, 0, NULL) : -9999;
            LONG r2 = p_JetRestoreW ? p_JetRestoreW(L"C:\\SW98_NoSuchBkp_9999", NULL) : -9999;
            snprintf(v, vn, "ese_br:%ld,%ld", (long)r1, (long)r2);
        } else if (m == 1u) {
            LONG r1 = -9999, r2 = -9999, r3 = -9999;
            if (D4.ese_inst && p_JetBeginExternalBackupInstance && p_JetEndExternalBackupInstance && p_JetEndExternalBackupInstance2) {
                r1 = p_JetBeginExternalBackupInstance(D4.ese_inst, 0);
                r2 = p_JetEndExternalBackupInstance(D4.ese_inst);
                r3 = p_JetEndExternalBackupInstance2(D4.ese_inst, 0);
            }
            snprintf(v, vn, "ese_ext:%ld,%ld,%ld", (long)r1, (long)r2, (long)r3);
        } else {
            LONG r1 = -9999, r2 = -9999, r3 = -9999;
            if (D4.ese_inst && p_JetBeginSurrogateBackup && p_JetEndSurrogateBackup) {
                r1 = p_JetBeginSurrogateBackup(D4.ese_inst, 5, 2, 0);
                r2 = p_JetBeginSurrogateBackup(D4.ese_inst, 1, 5, 0);
                r3 = p_JetEndSurrogateBackup(D4.ese_inst, 0);
            }
            snprintf(v, vn, "ese_sur:%ld,%ld,%ld", (long)r1, (long)r2, (long)r3);
        }
        break;
    }
    case 6: { /* esent JetOSSnapshot* */
        ULONG_PTR sid = 0;
        ULONG cnt = 0;
        void *info = NULL;
        LONG r1, r2 = -9999, r3 = -9999, r4 = -9999, r5 = -9999;
        if (!p_JetOSSnapshotPrepare || !p_JetOSSnapshotAbort || !p_JetOSSnapshotEnd) {
            snprintf(v, vn, "ese_oss:noexp");
            break;
        }
        r1 = p_JetOSSnapshotPrepare(&sid, 0);
        if (r1 == 0) {
            if (D4.ese_inst && p_JetOSSnapshotPrepareInstance)
                r2 = p_JetOSSnapshotPrepareInstance(sid, D4.ese_inst, 0);
            if ((b & 1u) && p_JetOSSnapshotFreezeW && p_JetOSSnapshotThaw) {
                r3 = p_JetOSSnapshotFreezeW(sid, &cnt, &info, 0);
                if (info && p_JetFreeBuffer) p_JetFreeBuffer((char *)info);
                r4 = p_JetOSSnapshotThaw(sid, 0);
            } else {
                r3 = p_JetOSSnapshotAbort(sid, 0);
            }
            r5 = p_JetOSSnapshotEnd(sid, 0);
        }
        snprintf(v, vn, "ese_oss%u:%ld,%ld,%ld,%ld,%ld", b & 1u, (long)r1, (long)r2, (long)r3, (long)r4, (long)r5);
        break;
    }
    case 7: { /* esent JetCompact / JetDefragment / ResourceParam / JetFreeBuffer */
        uint32_t m = a % 3u;
        if (m == 0u) {
            ULONG_PTR rv = 0;
            LONG r1 = p_JetGetResourceParam ? p_JetGetResourceParam(D4.ese_inst, 0, 0, &rv) : -9999;
            LONG r2 = p_JetSetResourceParam ? p_JetSetResourceParam(D4.ese_inst, 0, 0, 0) : -9999;
            LONG r3 = p_JetFreeBuffer ? p_JetFreeBuffer(NULL) : -9999;
            snprintf(v, vn, "ese_rp:%ld,%ld,%ld", (long)r1, (long)r2, (long)r3);
        } else if (m == 1u) {
            LONG r1 = (D4.ese_ses && p_JetCompactW) ? p_JetCompactW(D4.ese_ses, L"C:\\SW98_NoSuch.edb", L"C:\\SW98_Out.edb", NULL, NULL, 0) : -9999;
            snprintf(v, vn, "ese_cmp:%ld", (long)r1);
        } else {
            ULONG ps = 0, sc = 0;
            LONG r1 = (D4.ese_ses && p_JetDefragmentW) ? p_JetDefragmentW(D4.ese_ses, 0, L"SW98_NoTbl", &ps, &sc, 0) : -9999;
            snprintf(v, vn, "ese_df:%ld", (long)r1);
        }
        break;
    }
    case 8: { /* rpcrt4 NDR / Mes3 / data_size_ndr / tree_size_ndr */
        uint32_t m = a % 4u;
        if (m == 0u) {
            ULONG flags = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);
            unsigned char buf[16];
            ULONG r;
            if (!p_NdrUserMarshalSimpleTypeConvert) { snprintf(v, vn, "rpc_stc:noexp"); break; }
            memset(buf, 0, sizeof(buf));
            r = p_NdrUserMarshalSimpleTypeConvert(&flags, buf, 0x08 /* FC_LONG */);
            snprintf(v, vn, "rpc_stc:%lu", H(r));
        } else if (m == 1u) {
            MIDL_STUB_DESC desc;
            unsigned char fmt_u32[2] = { 0x09, 0x5b };
            const void *tbl[1];
            ULONG val = 0x12345678u;
            SIZE_T r = 0;
            tbl[0] = fmt_u32;
            if (!p_NdrMesTypeAlignSize3) { snprintf(v, vn, "rpc_m3:noexp"); break; }
            memset(&desc, 0, sizeof(desc));
            desc.pfnAllocate = d4_midl_alloc;
            desc.pfnFree = d4_midl_free;
            r = p_NdrMesTypeAlignSize3(NULL, NULL, &desc, tbl, 0xFFFFFFFFu, &val);
            snprintf(v, vn, "rpc_m3:%lu", H(r));
        } else if (m == 2u) {
            void *fmt = NULL;
            USHORT flen = 0;
            HRESULT hr;
            if (!p_NdrpGetTypeFormatString) { snprintf(v, vn, "rpc_tfs:noexp"); break; }
            hr = p_NdrpGetTypeFormatString(NULL, &fmt, &flen);
            snprintf(v, vn, "rpc_tfs:%08lX,l%u", H(hr), (unsigned)flen);
        } else {
            RPC_MESSAGE rm;
            struct { ULONG x, y; } src = { 1, 2 };
            unsigned char wire[32];
            ULONG l1 = 0, l2 = 0;
            if (!p_data_size_ndr || !p_tree_size_ndr) { snprintf(v, vn, "rpc_dce:noexp"); break; }
            memset(&rm, 0, sizeof(rm));
            rm.Buffer = wire; rm.BufferLength = 0;
            p_data_size_ndr(&src, &rm, "ll", 0);
            l1 = rm.BufferLength;
            rm.BufferLength = 0;
            p_tree_size_ndr(&src, &rm, "ll", 0);
            l2 = rm.BufferLength;
            snprintf(v, vn, "rpc_dce:%lu,%lu", H(l1), H(l2));
        }
        break;
    }
    case 9: { /* rpcrt4 RpcSsSetThreadHandle, RpcServerTestCancel, I_RpcNsBindingSetEntryName*, I_RpcSystemFunction001, RpcMgmtSetServerStackSize */
        uint32_t m = a % 5u;
        if (m == 0u) {
            LONG r = p_RpcSmSetThreadHandle ? p_RpcSmSetThreadHandle(NULL) : -1;
            if (p_RpcSsSetThreadHandle) p_RpcSsSetThreadHandle(NULL);
            snprintf(v, vn, "rpc_th:%ld", (long)r);
        } else if (m == 1u) {
            LONG r = p_RpcServerTestCancel ? p_RpcServerTestCancel(NULL) : -1;
            snprintf(v, vn, "rpc_tc:%ld", (long)r);
        } else if (m == 2u) {
            LONG r1 = p_I_RpcNsBindingSetEntryNameA ? p_I_RpcNsBindingSetEntryNameA(NULL, 0, "sw98") : -1;
            LONG r2 = p_I_RpcNsBindingSetEntryNameW ? p_I_RpcNsBindingSetEntryNameW(NULL, 0, (WCHAR *)L"sw98") : -1;
            snprintf(v, vn, "rpc_ns:%ld,%ld", (long)r1, (long)r2);
        } else if (m == 3u) {
            unsigned char data[8] = { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 };
            unsigned char key[7]  = { 0x01,0x23,0x45,0x67,0x89,0xAB,0xCD };
            unsigned char out[8];
            LONG r;
            if (!p_I_RpcSystemFunction001) { snprintf(v, vn, "rpc_sf1:noexp"); break; }
            memset(out, 0, sizeof(out));
            r = p_I_RpcSystemFunction001(data, key, out);
            snprintf(v, vn, "rpc_sf1:%08lX,%02X%02X%02X%02X", H(r), out[0], out[1], out[2], out[3]);
        } else {
            static const ULONG kSz[4] = { 0u, 4096u, 65536u, 0x7FFFFFFFu };
            LONG r = p_RpcMgmtSetServerStackSize ? p_RpcMgmtSetServerStackSize(kSz[b & 3u]) : -1;
            snprintf(v, vn, "rpc_stk%u:%ld", b & 3u, (long)r);
        }
        break;
    }
    }
}

static void fuzz_s98_rpc_dbg_esent_pdh(void)
{
    const uint64_t seed = 0x9804525043440004ULL;
    HMODULE mdbg = LoadLibraryA("dbghelp.dll");
    HMODULE mpdh = LoadLibraryA("pdh.dll");
    HMODULE mese = LoadLibraryA("esent.dll");
    HMODULE mrpc = LoadLibraryA("rpcrt4.dll");
    static const char *const kDbgCmds[6] = { "homedir", "sym", "symsrv", "dh", "lmi", "chksym" };
    FARPROC fp;
    int ok;

    memset(&D4, 0, sizeof(D4));
    D4.wdbg_apis.nSize = sizeof(D4.wdbg_apis);
    D4.wdbg_apis.lpOutputRoutine = d4_wdbg_out;
    D4.wdbg_apis.lpGetExpressionRoutine = d4_wdbg_expr;
    D4.wdbg_apis.lpCheckControlCRoutine = d4_wdbg_chkcc;
    D4.wdbg_apis.lpReadProcessMemoryRoutine = d4_wdbg_readmem;

    LOAD(mdbg, ExtensionApiVersion);
    LOAD(mdbg, WinDbgExtensionDllInit);
    fp = mdbg ? GetProcAddress(mdbg, "dbghelp") : NULL;
    memcpy(&p_dbghelp_cmd, &fp, sizeof(fp));
    for (int i = 0; i < 6; i++) {
        fp = mdbg ? GetProcAddress(mdbg, kDbgCmds[i]) : NULL;
        memcpy(&p_wdbg_cmds[i], &fp, sizeof(fp));
    }
    LOAD(mdbg, SymInitialize);
    LOAD(mdbg, SymCleanup);
    LOAD(mdbg, SymGetOptions);
    LOAD(mdbg, SymSetOptions);

    LOAD(mpdh, PdhVbCreateCounterPathList);
    LOAD(mpdh, PdhVbGetCounterPathFromList);
    LOAD(mpdh, PdhVbGetCounterPathElements);
    LOAD(mpdh, PdhVbIsGoodStatus);
    LOAD(mpdh, PdhVbOpenQuery);
    LOAD(mpdh, PdhVbAddCounter);
    LOAD(mpdh, PdhCloseQuery);
    LOAD(mpdh, PdhiPla2003SP1Installed);
    LOAD(mpdh, PdhiPlaFormatBlanksA);
    LOAD(mpdh, PdhiPlaFormatBlanksW);
    LOAD(mpdh, PdhiPlaGetVersion);
    LOAD(mpdh, PlaTimeInfoToMilliSeconds);
    LOAD(mpdh, PdhPlaCreateA);
    LOAD(mpdh, PdhPlaDeleteA);
    LOAD(mpdh, PdhPlaAddItemA);
    LOAD(mpdh, PdhPlaRemoveAllItemsA);
    LOAD(mpdh, PdhPlaEnumCollectionsA);
    LOAD(mpdh, PdhPlaGetInfoA);
    LOAD(mpdh, PdhPlaStartA);
    LOAD(mpdh, PdhPlaStopA);

    LOAD(mese, JetCreateInstanceW);
    LOAD(mese, JetSetSystemParameterW);
    LOAD(mese, JetInit);
    LOAD(mese, JetTerm);
    LOAD(mese, JetBeginSessionW);
    LOAD(mese, JetEndSession);
    LOAD(mese, JetBackupInstanceW);
    LOAD(mese, JetRestoreW);
    LOAD(mese, JetBeginExternalBackupInstance);
    LOAD(mese, JetEndExternalBackupInstance);
    LOAD(mese, JetEndExternalBackupInstance2);
    LOAD(mese, JetBeginSurrogateBackup);
    LOAD(mese, JetEndSurrogateBackup);
    LOAD(mese, JetOSSnapshotPrepare);
    LOAD(mese, JetOSSnapshotPrepareInstance);
    LOAD(mese, JetOSSnapshotFreezeW);
    LOAD(mese, JetOSSnapshotThaw);
    LOAD(mese, JetOSSnapshotAbort);
    LOAD(mese, JetOSSnapshotEnd);
    LOAD(mese, JetCompactW);
    LOAD(mese, JetDefragmentW);
    LOAD(mese, JetSetResourceParam);
    LOAD(mese, JetGetResourceParam);
    LOAD(mese, JetFreeBuffer);

    LOAD(mrpc, NdrUserMarshalSimpleTypeConvert);
    LOAD(mrpc, NdrMesTypeAlignSize3);
    LOAD(mrpc, NdrMesTypeDecode3);
    LOAD(mrpc, NdrMesTypeEncode3);
    LOAD(mrpc, NdrMesTypeFree3);
    LOAD(mrpc, NdrpGetTypeFormatString);
    LOAD(mrpc, RpcSsSetThreadHandle);
    LOAD(mrpc, RpcSmSetThreadHandle);
    LOAD(mrpc, RpcServerTestCancel);
    LOAD(mrpc, I_RpcNsBindingSetEntryNameA);
    LOAD(mrpc, I_RpcNsBindingSetEntryNameW);
    LOAD(mrpc, I_RpcSystemFunction001);
    LOAD(mrpc, RpcMgmtSetServerStackSize);
    LOAD(mrpc, data_size_ndr);
    LOAD(mrpc, tree_size_ndr);

    if (p_SymInitialize && p_SymInitialize(GetCurrentProcess(), NULL, FALSE)) D4.sym_ok = 1;
    GUARD_TRY
    if (p_PdhVbCreateCounterPathList) D4.pdh_vb_cnt = p_PdhVbCreateCounterPathList(100 /* PERF_DETAIL_NOVICE */, 0);
    GUARD_END

    tmp_pathW(D4.ese_dir, MAX_PATH, L"sw98_ese_run");
    tmp_pathW(D4.ese_bkp, MAX_PATH, L"sw98_ese_bkp");
    if (D4.ese_dir[0]) {
        rm_tree_shallowW(D4.ese_dir);
        rm_tree_shallowW(D4.ese_bkp);
        CreateDirectoryW(D4.ese_dir, NULL);
        CreateDirectoryW(D4.ese_bkp, NULL);
    }
    GUARD_TRY
    if (D4.ese_dir[0] && p_JetCreateInstanceW && p_JetSetSystemParameterW && p_JetInit) {
        WCHAR dir_slash[MAX_PATH];
        _snwprintf(dir_slash, MAX_PATH, L"%ls\\", D4.ese_dir);
        dir_slash[MAX_PATH - 1] = 0;
        if (p_JetCreateInstanceW(&D4.ese_inst, L"SW98Inst") == 0 && D4.ese_inst) {
            p_JetSetSystemParameterW(&D4.ese_inst, 0, 0 /* SystemPath */, 0, dir_slash);
            p_JetSetSystemParameterW(&D4.ese_inst, 0, 1 /* TempPath */, 0, dir_slash);
            p_JetSetSystemParameterW(&D4.ese_inst, 0, 2 /* LogFilePath */, 0, dir_slash);
            p_JetSetSystemParameterW(&D4.ese_inst, 0, 17 /* CircularLog */, 1, NULL);
            if (p_JetInit(&D4.ese_inst) == 0 && p_JetBeginSessionW) {
                p_JetBeginSessionW(D4.ese_inst, &D4.ese_ses, NULL, NULL);
            } else {
                if (p_JetTerm) p_JetTerm(D4.ese_inst);
                D4.ese_inst = 0;
            }
        }
    }
    GUARD_END

    ok = (mdbg != NULL || mpdh != NULL || mese != NULL || mrpc != NULL);
    run_domain("s98_rpc_dbg_esent_pdh", seed, 10, ok, "nodll", d4_step);

    GUARD_TRY
    if (D4.ese_ses && p_JetEndSession) p_JetEndSession(D4.ese_ses, 0);
    if (D4.ese_inst && p_JetTerm) p_JetTerm(D4.ese_inst);
    if (D4.sym_ok && p_SymCleanup) p_SymCleanup(GetCurrentProcess());
    GUARD_END
    rm_tree_shallowW(D4.ese_dir);
    rm_tree_shallowW(D4.ese_bkp);
}

/* =========================================================================
 * Domain 5: fuzz.s98_winrt_storage_ui (200 steps)
 *   windows.storage + windows.media.mediacontrol + windows.ui + msftedit + qmgr.
 * ========================================================================= */
static const GUID kIID_IUnknown_98          = { 0x00000000, 0x0000, 0x0000, { 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ICoreInputSourceBase = { 0x9f488807, 0x4580, 0x4be8, { 0xbe,0x68, 0x92,0xa9,0x31,0x17,0x13,0xbb } };
static const GUID kIID_ICoreInputInterop    = { 0x40bfe3e3, 0xb75a, 0x4479, { 0xac,0x96, 0x47,0x53,0x65,0x74,0x9b,0xb8 } };
static const GUID kIID_SW98Bogus            = { 0x11111111, 0x2222, 0x3333, { 0x44,0x55, 0x66,0x77,0x88,0x99,0xaa,0xbb } };
static const GUID kIID_IShellItem_98        = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc,0x55, 0xa1,0xe2,0x61,0xc3,0x7b,0xfe } };
static const GUID kIID_IShellItemArray_98   = { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1,0x9c, 0x48,0x15,0x9e,0xfa,0x85,0x8b } };
static const GUID kIID_ISortColumnArray_98  = { 0x6dfc60fb, 0xf2e9, 0x459b, { 0xbe,0xb5, 0x28,0x8f,0x1a,0x7c,0x7d,0x54 } };
static const GUID kIID_IPropertyStore_98    = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02, 0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };
static const GUID kFOLDERID_LocalAppData_98 = { 0xf1b32785, 0x6fba, 0x4fcf, { 0x9d,0x55, 0x7b,0x8e,0x7f,0x15,0x70,0x91 } };

typedef struct { GUID fmtid; DWORD pid; int dir; } SW98_SORTCOL;

static struct {
    int com_inited;
    HMODULE m_ws, m_mc, m_ui, m_me, m_qm;

    /* windows.storage */
    void   *(WINAPI *ws_ILClone)(const void *);
    void   *(WINAPI *ws_ILCombine)(const void *, const void *);
    void    (WINAPI *ws_ILFree)(void *);
    UINT    (WINAPI *ws_ILGetSize)(const void *);
    BOOL    (WINAPI *ws_ILIsEqual)(const void *, const void *);
    BOOL    (WINAPI *ws_ILRemoveLastID)(void *);
    int     (WINAPI *ws_PathCleanupSpec)(LPCWSTR, LPWSTR);
    BOOL    (WINAPI *ws_PathIsExe)(LPCWSTR);
    HRESULT (WINAPI *ws_RebaseOnDriveLetter)(LPCWSTR, LPCWSTR, LPWSTR, UINT);
    HRESULT (WINAPI *ws_SHGetKnownFolderPath)(const GUID *, DWORD, HANDLE, PWSTR *);
    HRESULT (WINAPI *ws_SHGetDesktopFolder)(void **);
    HRESULT (WINAPI *ws_SHCreateItemFromParsingName)(LPCWSTR, void *, const GUID *, void **);
    HRESULT (WINAPI *ws_SHCreateShellItemArrayFromShellItem)(void *, const GUID *, void **);
    HRESULT (WINAPI *ws_CreateSortColumnArray)(int, const SW98_SORTCOL *, UINT, const GUID *, void **);
    HRESULT (WINAPI *ws_GetSelectionStateFromItemArray)(void *, DWORD *);
    HRESULT (WINAPI *ws_RegisterChangeNotifications)(HWND, DWORD, const void *, DWORD *);
    HRESULT (WINAPI *ws_UnregisterChangeNotifications)(DWORD);
    HRESULT (WINAPI *ws_GetFileUndoText)(DWORD, WCHAR *, UINT);
    HRESULT (WINAPI *ws_PredictReasonableImpact)(const void *, UINT, DWORD *);
    HRESULT (WINAPI *ws_QueryStorageAccessForPackage)(LPCWSTR, LPCWSTR, DWORD, BOOL *);
    HRESULT (WINAPI *ws_GetAccessListForPackage)(LPCWSTR, const GUID *, void **);

    /* windows.media.mediacontrol */
    HRESULT (WINAPI *mc_Ren)(void **);
    HRESULT (WINAPI *mc_RenCat)(int, void **);
    HRESULT (WINAPI *mc_RenRole)(int, int, void **);
    HRESULT (WINAPI *mc_RenId)(int, const WCHAR *, void **);
    HRESULT (WINAPI *mc_Cap)(void **);
    HRESULT (WINAPI *mc_CapCat)(int, void **);
    HRESULT (WINAPI *mc_CapRole)(int, int, void **);
    HRESULT (WINAPI *mc_CapId)(int, const WCHAR *, void **);

    /* windows.ui */
    HRESULT (WINAPI *ui_Create)(const GUID *, void **);
    HRESULT (WINAPI *ui_CreateEx)(IUnknown *, const GUID *, void **);

    /* msftedit */
    WNDPROC me_lb, me_cb, me_lb_ord, me_cb_ord;

    /* qmgr */
    HRESULT (WINAPI *qm_CanUnload)(void);
    HRESULT (WINAPI *qm_GetClassObj)(const GUID *, const GUID *, void **);
    int qm_exp_cnt;
} D5;

static void d5_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)c; (void)d;
    switch (op) {
    case 0: { /* windows.storage export presence + ordinal checks */
        static const char *const kSample[24] = {
            "ILAppendID", "ILClone", "ILCombine", "ILFree", "ILGetSize", "ILIsEqual",
            "PathCleanupSpec", "PathIsExe", "SHGetKnownFolderPath", "SHGetDesktopFolder",
            "SHCreateItemFromParsingName", "SHCreateShellItemArrayFromShellItem",
            "CreateSortColumnArray", "GetSelectionStateFromItemArray",
            "CreateStorageItemFromPath_FullTrustCaller",
            "CreateStorageItemFromPath_PartialTrustCaller",
            "CreateStorageItemFromShellItem",
            "QueryStorageAccess_FullTrustCaller_ForPackage",
            "Storage_Internal_GetAccessListForPackage",
            "RegisterChangeNotifications", "UnregisterChangeNotifications",
            "GetFileUndoText", "RebaseOnDriveLetter", "AssocCreateForClasses"
        };
        static const struct { WORD ord; const char *name; } kOrds[6] = {
            { 5, "CreateStorageItemFromPath_FullTrustCaller" },
            { 6, "CreateStorageItemFromPath_FullTrustCaller_ForPackage" },
            { 7, "GatherProviderSettings" },
            { 8, "GetUserChoiceForUrl" },
            { 10, "RegisterChangeNotifications" },
            { 11, "UnregisterChangeNotifications" }
        };
        int found = 0, omatch = 0;
        if (!D5.m_ws) { snprintf(v, vn, "ws_exp:nodll"); break; }
        for (int i = 0; i < 24; i++) if (GetProcAddress(D5.m_ws, kSample[i])) found++;
        for (int i = 0; i < 6; i++) {
            FARPROC f1 = GetProcAddress(D5.m_ws, MAKEINTRESOURCEA(kOrds[i].ord));
            FARPROC f2 = GetProcAddress(D5.m_ws, kOrds[i].name);
            if (f1 && f1 == f2) omatch++;
        }
        snprintf(v, vn, "ws_exp:n%d/24,o%d/6", found, omatch);
        break;
    }
    case 1: { /* windows.storage PIDL & Path helpers */
        if (a & 1u) {
            BYTE pidl[8] = { 6, 0, 'A', 'B', 'C', 0, 0, 0 };
            void *cl;
            UINT sz = 0;
            BOOL eq = FALSE, rem = FALSE;
            if (!D5.ws_ILClone || !D5.ws_ILFree || !D5.ws_ILGetSize || !D5.ws_ILIsEqual || !D5.ws_ILRemoveLastID) {
                snprintf(v, vn, "ws_il:noexp");
                break;
            }
            cl = D5.ws_ILClone(pidl);
            if (cl) {
                sz = D5.ws_ILGetSize(cl);
                eq = D5.ws_ILIsEqual(pidl, cl);
                rem = D5.ws_ILRemoveLastID(cl);
                D5.ws_ILFree(cl);
            }
            snprintf(v, vn, "ws_il:sz%u,eq%d,rm%d", sz, eq ? 1 : 0, rem ? 1 : 0);
        } else {
            WCHAR spec[32] = L"a:b*c?d.txt";
            WCHAR rebased[64];
            int pc = D5.ws_PathCleanupSpec ? D5.ws_PathCleanupSpec(L"C:\\", spec) : -1;
            BOOL e1 = D5.ws_PathIsExe ? D5.ws_PathIsExe(L"C:\\app.exe") : -1;
            BOOL e2 = D5.ws_PathIsExe ? D5.ws_PathIsExe(L"C:\\doc.txt") : -1;
            HRESULT rb = D5.ws_RebaseOnDriveLetter ? D5.ws_RebaseOnDriveLetter(L"C:\\Games\\Foo", L"D:\\", rebased, 64) : E_NOTIMPL;
            snprintf(v, vn, "ws_pth:pc%d,ex%d%d,rb%08lX", pc != 0 ? 1 : 0, e1 == 1 ? 1 : 0, e2 == 1 ? 1 : 0, H(rb));
        }
        break;
    }
    case 2: { /* windows.storage KnownFolder & DesktopFolder */
        PWSTR kf = NULL;
        SW98_IUnk *desk = NULL;
        HRESULT h1 = D5.ws_SHGetKnownFolderPath ? D5.ws_SHGetKnownFolderPath(&kFOLDERID_LocalAppData_98, 0, NULL, &kf) : E_NOTIMPL;
        HRESULT h2 = D5.ws_SHGetDesktopFolder ? D5.ws_SHGetDesktopFolder((void **)&desk) : E_NOTIMPL;
        int klen = (SUCCEEDED(h1) && kf && kf[0]) ? 1 : 0;
        if (kf && p_CoTaskMemFree) p_CoTaskMemFree(kf);
        if (desk) desk->lpVtbl->Release(desk);
        snprintf(v, vn, "ws_kf:%08lX(nz%d),df%08lX", H(h1), klen, H(h2));
        break;
    }
    case 3: { /* windows.storage ShellItemArray + SortColumnArray + ChangeNotifications + UndoText */
        uint32_t m = a % 3u;
        if (m == 0u) {
            SW98_IUnk *si = NULL, *arr = NULL;
            DWORD st = 99;
            HRESULT h1, h2 = E_FAIL, h3 = E_FAIL;
            if (!D5.ws_SHCreateItemFromParsingName || !D5.ws_SHCreateShellItemArrayFromShellItem) {
                snprintf(v, vn, "ws_arr:noexp");
                break;
            }
            h1 = D5.ws_SHCreateItemFromParsingName(L"C:\\Windows", NULL, &kIID_IShellItem_98, (void **)&si);
            if (SUCCEEDED(h1) && si) {
                h2 = D5.ws_SHCreateShellItemArrayFromShellItem(si, &kIID_IShellItemArray_98, (void **)&arr);
                if (SUCCEEDED(h2) && arr) {
                    if (D5.ws_GetSelectionStateFromItemArray) h3 = D5.ws_GetSelectionStateFromItemArray(arr, &st);
                    arr->lpVtbl->Release(arr);
                }
                si->lpVtbl->Release(si);
            }
            snprintf(v, vn, "ws_arr:%08lX,%08lX,%08lX(s%lu)", H(h1), H(h2), H(h3), H(st));
        } else if (m == 1u) {
            SW98_SORTCOL cols[2];
            SW98_IUnk *sca = NULL;
            HRESULT hr;
            UINT cnt = 0;
            cols[0].fmtid = kIID_IShellItem_98;   cols[0].pid = 10; cols[0].dir = 1;
            cols[1].fmtid = kIID_IPropertyStore_98; cols[1].pid = 20; cols[1].dir = -1;
            if (!D5.ws_CreateSortColumnArray) { snprintf(v, vn, "ws_sca:noexp"); break; }
            hr = D5.ws_CreateSortColumnArray(1, cols, 2, &kIID_ISortColumnArray_98, (void **)&sca);
            if (SUCCEEDED(hr) && sca) {
                typedef HRESULT (WINAPI *FN_GC)(void *, UINT *);
                void **vt = *(void ***)sca;
                FN_GC pGC = NULL;
                memcpy(&pGC, &vt[3], sizeof(pGC));
                if (pGC) pGC(sca, &cnt);
                sca->lpVtbl->Release(sca);
            }
            snprintf(v, vn, "ws_sca:%08lX,c%u", H(hr), cnt);
        } else {
            WCHAR ubuf[32];
            DWORD imp = 99;
            int ops[2] = { 1, 2 };
            HRESULT h1 = D5.ws_GetFileUndoText ? D5.ws_GetFileUndoText(2, ubuf, 32) : E_NOTIMPL;
            HRESULT h2 = D5.ws_PredictReasonableImpact ? D5.ws_PredictReasonableImpact(ops, 2, &imp) : E_NOTIMPL;
            snprintf(v, vn, "ws_misc:%08lX,%08lX(i%lu)", H(h1), H(h2), H(imp));
        }
        break;
    }
    case 4: { /* windows.storage AccessList / QueryStorageAccess invalid-arg checks */
        BOOL acc = 99;
        void *al = NULL;
        HRESULT h1 = D5.ws_QueryStorageAccessForPackage ? D5.ws_QueryStorageAccessForPackage(NULL, NULL, 0, &acc) : E_NOTIMPL;
        HRESULT h2 = D5.ws_GetAccessListForPackage ? D5.ws_GetAccessListForPackage(NULL, &kIID_SW98Bogus, &al) : E_NOTIMPL;
        if (al) ((SW98_IUnk *)al)->lpVtbl->Release(al);
        snprintf(v, vn, "ws_acc:%08lX,%08lX", H(h1), H(h2));
        break;
    }
    case 5: { /* windows.media.mediacontrol CreateRenderAudioStateMonitor* */
        void *mon = NULL;
        uint32_t m = a % 5u;
        HRESULT hr;
        if (!D5.mc_Ren) { snprintf(v, vn, "mc_ren:noexp"); break; }
        if (m == 0u) {
            hr = D5.mc_Ren(NULL);
            snprintf(v, vn, "mc_ren:null:%08lX", H(hr));
        } else if (m == 1u) {
            hr = D5.mc_RenCat ? D5.mc_RenCat(99, &mon) : E_NOTIMPL;
            if (mon) ((SW98_IUnk *)mon)->lpVtbl->Release(mon);
            snprintf(v, vn, "mc_ren:bcat:%08lX", H(hr));
        } else if (m == 2u) {
            hr = D5.mc_RenRole ? D5.mc_RenRole(0, 99, &mon) : E_NOTIMPL;
            if (mon) ((SW98_IUnk *)mon)->lpVtbl->Release(mon);
            snprintf(v, vn, "mc_ren:brol:%08lX", H(hr));
        } else if (m == 3u) {
            hr = D5.mc_RenId ? D5.mc_RenId(0, (b & 1u) ? NULL : L"", &mon) : E_NOTIMPL;
            if (mon) ((SW98_IUnk *)mon)->lpVtbl->Release(mon);
            snprintf(v, vn, "mc_ren:bid%u:%08lX", b & 1u, H(hr));
        } else {
            int lvl = -1;
            hr = D5.mc_Ren(&mon);
            if (SUCCEEDED(hr) && mon) {
                typedef int (WINAPI *FN_GL)(void *);
                void **vt = *(void ***)mon;
                FN_GL pGL = NULL;
                memcpy(&pGL, &vt[5], sizeof(pGL));
                if (pGL) lvl = pGL(mon);
                ((SW98_IUnk *)mon)->lpVtbl->Release(mon);
            }
            snprintf(v, vn, "mc_ren:ok:%08lX,l%d", H(hr), (lvl >= 0 && lvl <= 2) ? 1 : -1);
        }
        break;
    }
    case 6: { /* windows.media.mediacontrol CreateCaptureAudioStateMonitor* */
        void *mon = NULL;
        uint32_t m = a % 4u;
        HRESULT hr;
        if (!D5.mc_Cap) { snprintf(v, vn, "mc_cap:noexp"); break; }
        if (m == 0u) {
            hr = D5.mc_Cap(NULL);
            snprintf(v, vn, "mc_cap:null:%08lX", H(hr));
        } else if (m == 1u) {
            hr = D5.mc_CapCat ? D5.mc_CapCat(99, &mon) : E_NOTIMPL;
            if (mon) ((SW98_IUnk *)mon)->lpVtbl->Release(mon);
            snprintf(v, vn, "mc_cap:bcat:%08lX", H(hr));
        } else if (m == 2u) {
            hr = D5.mc_CapId ? D5.mc_CapId(0, L"", &mon) : E_NOTIMPL;
            if (mon) ((SW98_IUnk *)mon)->lpVtbl->Release(mon);
            snprintf(v, vn, "mc_cap:bid:%08lX", H(hr));
        } else {
            hr = D5.mc_Cap(&mon);
            if (SUCCEEDED(hr) && mon) ((SW98_IUnk *)mon)->lpVtbl->Release(mon);
            snprintf(v, vn, "mc_cap:ok:%08lX", H(hr));
        }
        break;
    }
    case 7: { /* windows.ui CreateControlInput / CreateControlInputEx */
        void *pv = (void *)(uintptr_t)0x1234u;
        uint32_t m = a % 5u;
        HRESULT hr;
        if (!D5.ui_Create || !D5.ui_CreateEx) { snprintf(v, vn, "wui:noexp"); break; }
        if (m == 0u) {
            hr = D5.ui_Create(&kIID_ICoreInputSourceBase, NULL);
            snprintf(v, vn, "wui:npv:%08lX", H(hr));
        } else if (m == 1u) {
            hr = D5.ui_Create(NULL, &pv);
            snprintf(v, vn, "wui:nriid:%08lX,z%d", H(hr), pv == NULL ? 1 : 0);
        } else if (m == 2u) {
            hr = D5.ui_Create(&kIID_SW98Bogus, &pv);
            snprintf(v, vn, "wui:bog:%08lX,z%d", H(hr), pv == NULL ? 1 : 0);
        } else if (m == 3u) {
            hr = D5.ui_CreateEx(NULL, &kIID_ICoreInputSourceBase, &pv);
            snprintf(v, vn, "wui:exn:%08lX,z%d", H(hr), pv == NULL ? 1 : 0);
        } else {
            void *src = NULL, *iop = NULL;
            HRESULT hqi = E_FAIL;
            hr = D5.ui_Create(&kIID_ICoreInputSourceBase, &src);
            if (SUCCEEDED(hr) && src) {
                hqi = ((SW98_IUnk *)src)->lpVtbl->QueryInterface(src, &kIID_ICoreInputInterop, &iop);
                if (iop) ((SW98_IUnk *)iop)->lpVtbl->Release(iop);
                ((SW98_IUnk *)src)->lpVtbl->Release(src);
            }
            snprintf(v, vn, "wui:ok:%08lX,qi%08lX", H(hr), H(hqi));
        }
        break;
    }
    case 8: { /* msftedit RichListBoxWndProc (#14) + RichComboBoxWndProc (#15) */
        uint32_t m = a % 3u;
        if (m == 0u) {
            int lb_eq = (D5.me_lb && D5.me_lb == D5.me_lb_ord) ? 1 : 0;
            int cb_eq = (D5.me_cb && D5.me_cb == D5.me_cb_ord) ? 1 : 0;
            LRESULT r1 = D5.me_lb ? D5.me_lb(NULL, WM_NULL, 0, 0) : -1;
            LRESULT r2 = D5.me_cb ? D5.me_cb(NULL, WM_NULL, 0, 0) : -1;
            snprintf(v, vn, "me_wp:eq%d%d,r%ld,%ld", lb_eq, cb_eq, (long)r1, (long)r2);
        } else if (m == 1u) {
            HWND hlb = p_CreateWindowExW ? p_CreateWindowExW(0, L"REListBox20W", L"", WS_POPUP, 0, 0, 120, 80, NULL, NULL, NULL, NULL) : NULL;
            LRESULT idx = -1, cnt = -1;
            if (hlb && p_SendMessageW) {
                idx = p_SendMessageW(hlb, LB_ADDSTRING, 0, (LPARAM)L"SW98Item");
                cnt = p_SendMessageW(hlb, LB_GETCOUNT, 0, 0);
            }
            if (hlb && p_DestroyWindow) p_DestroyWindow(hlb);
            snprintf(v, vn, "me_lb:h%d,i%ld,c%ld", hlb != NULL ? 1 : 0, (long)idx, (long)cnt);
        } else {
            HWND hcb = p_CreateWindowExW ? p_CreateWindowExW(0, L"REComboBox20W", L"", WS_POPUP | CBS_DROPDOWNLIST, 0, 0, 120, 80, NULL, NULL, NULL, NULL) : NULL;
            LRESULT idx = -1, cnt = -1;
            if (hcb && p_SendMessageW) {
                idx = p_SendMessageW(hcb, CB_ADDSTRING, 0, (LPARAM)L"SW98Opt");
                cnt = p_SendMessageW(hcb, CB_GETCOUNT, 0, 0);
            }
            if (hcb && p_DestroyWindow) p_DestroyWindow(hcb);
            snprintf(v, vn, "me_cb:h%d,i%ld,c%ld", hcb != NULL ? 1 : 0, (long)idx, (long)cnt);
        }
        break;
    }
    case 9: { /* qmgr DllGetClassObject / DllCanUnloadNow / export presence */
        void *pv = (void *)(uintptr_t)1u;
        HRESULT hcu = D5.qm_CanUnload ? D5.qm_CanUnload() : E_NOTIMPL;
        HRESULT hg1 = D5.qm_GetClassObj ? D5.qm_GetClassObj(&kIID_SW98Bogus, &kIID_IUnknown_98, NULL) : E_NOTIMPL;
        HRESULT hg2 = D5.qm_GetClassObj ? D5.qm_GetClassObj(&kIID_SW98Bogus, &kIID_IUnknown_98, &pv) : E_NOTIMPL;
        snprintf(v, vn, "qmgr:e%d,cu%08lX,g1=%08lX,g2=%08lX(z%d)", D5.qm_exp_cnt, H(hcu), H(hg1), H(hg2), pv == NULL ? 1 : 0);
        break;
    }
    }
}

static void fuzz_s98_winrt_storage_ui(void)
{
    const uint64_t seed = 0x980557494E520005ULL;
    FARPROC fp;
    int ok;

    memset(&D5, 0, sizeof(D5));
    if (p_CoInitializeEx && SUCCEEDED(p_CoInitializeEx(NULL, COINIT_MULTITHREADED))) D5.com_inited = 1;

    D5.m_ws = LoadLibraryA("windows.storage.dll");
    D5.m_mc = LoadLibraryA("windows.media.mediacontrol.dll");
    D5.m_ui = LoadLibraryA("windows.ui.dll");
    D5.m_me = LoadLibraryA("msftedit.dll");
    D5.m_qm = LoadLibraryA("qmgr.dll");

    if (D5.m_ws) {
        fp = GetProcAddress(D5.m_ws, "ILClone");                                memcpy(&D5.ws_ILClone, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "ILCombine");                              memcpy(&D5.ws_ILCombine, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "ILFree");                                 memcpy(&D5.ws_ILFree, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "ILGetSize");                              memcpy(&D5.ws_ILGetSize, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "ILIsEqual");                              memcpy(&D5.ws_ILIsEqual, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "ILRemoveLastID");                         memcpy(&D5.ws_ILRemoveLastID, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "PathCleanupSpec");                        memcpy(&D5.ws_PathCleanupSpec, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "PathIsExe");                              memcpy(&D5.ws_PathIsExe, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "RebaseOnDriveLetter");                    memcpy(&D5.ws_RebaseOnDriveLetter, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "SHGetKnownFolderPath");                   memcpy(&D5.ws_SHGetKnownFolderPath, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "SHGetDesktopFolder");                     memcpy(&D5.ws_SHGetDesktopFolder, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "SHCreateItemFromParsingName");            memcpy(&D5.ws_SHCreateItemFromParsingName, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "SHCreateShellItemArrayFromShellItem");    memcpy(&D5.ws_SHCreateShellItemArrayFromShellItem, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "CreateSortColumnArray");                  memcpy(&D5.ws_CreateSortColumnArray, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "GetSelectionStateFromItemArray");         memcpy(&D5.ws_GetSelectionStateFromItemArray, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "RegisterChangeNotifications");            memcpy(&D5.ws_RegisterChangeNotifications, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "UnregisterChangeNotifications");          memcpy(&D5.ws_UnregisterChangeNotifications, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "GetFileUndoText");                        memcpy(&D5.ws_GetFileUndoText, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "_PredictReasonableImpact");               memcpy(&D5.ws_PredictReasonableImpact, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "QueryStorageAccess_FullTrustCaller_ForPackage"); memcpy(&D5.ws_QueryStorageAccessForPackage, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ws, "Storage_Internal_GetAccessListForPackage");      memcpy(&D5.ws_GetAccessListForPackage, &fp, sizeof(fp));
    }
    if (D5.m_mc) {
        fp = GetProcAddress(D5.m_mc, "CreateRenderAudioStateMonitor");                        memcpy(&D5.mc_Ren, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_mc, "CreateRenderAudioStateMonitorForCategory");             memcpy(&D5.mc_RenCat, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_mc, "CreateRenderAudioStateMonitorForCategoryAndDeviceRole");memcpy(&D5.mc_RenRole, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_mc, "CreateRenderAudioStateMonitorForCategoryAndDeviceId");  memcpy(&D5.mc_RenId, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_mc, "CreateCaptureAudioStateMonitor");                       memcpy(&D5.mc_Cap, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_mc, "CreateCaptureAudioStateMonitorForCategory");            memcpy(&D5.mc_CapCat, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_mc, "CreateCaptureAudioStateMonitorForCategoryAndDeviceRole");memcpy(&D5.mc_CapRole, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_mc, "CreateCaptureAudioStateMonitorForCategoryAndDeviceId"); memcpy(&D5.mc_CapId, &fp, sizeof(fp));
    }
    if (D5.m_ui) {
        fp = GetProcAddress(D5.m_ui, "CreateControlInput");   memcpy(&D5.ui_Create, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_ui, "CreateControlInputEx"); memcpy(&D5.ui_CreateEx, &fp, sizeof(fp));
    }
    if (D5.m_me) {
        fp = GetProcAddress(D5.m_me, "RichListBoxWndProc");    memcpy(&D5.me_lb, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_me, "RichComboBoxWndProc");   memcpy(&D5.me_cb, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_me, MAKEINTRESOURCEA(14));    memcpy(&D5.me_lb_ord, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_me, MAKEINTRESOURCEA(15));    memcpy(&D5.me_cb_ord, &fp, sizeof(fp));
    }
    if (D5.m_qm) {
        fp = GetProcAddress(D5.m_qm, "DllCanUnloadNow");    memcpy(&D5.qm_CanUnload, &fp, sizeof(fp));
        fp = GetProcAddress(D5.m_qm, "DllGetClassObject");  memcpy(&D5.qm_GetClassObj, &fp, sizeof(fp));
        D5.qm_exp_cnt = (GetProcAddress(D5.m_qm, "ServiceMain") != NULL) +
                        (GetProcAddress(D5.m_qm, "DllRegisterServer") != NULL) +
                        (GetProcAddress(D5.m_qm, "DllUnregisterServer") != NULL) +
                        (D5.qm_CanUnload != NULL) + (D5.qm_GetClassObj != NULL);
    }

    ok = (D5.m_ws != NULL || D5.m_mc != NULL || D5.m_ui != NULL || D5.m_me != NULL || D5.m_qm != NULL);
    run_domain("s98_winrt_storage_ui", seed, 10, ok, "nodll", d5_step);

    if (D5.com_inited && p_CoUninitialize) p_CoUninitialize();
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
    printf("# sweep98_oracle: 5 stateful P1/P2-Remaining-DLLs domains x 200 steps = 1000 transitions\n");
    fuzz_s98_core_icu_print();
    fuzz_s98_net_sec_web_msi();
    fuzz_s98_d3d_ddraw_dx();
    fuzz_s98_rpc_dbg_esent_pdh();
    fuzz_s98_winrt_storage_ui();
    common_cleanup();
    fflush(stdout);
    return 0;
}
