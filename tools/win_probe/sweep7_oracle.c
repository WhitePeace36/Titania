/*
 * sweep7_oracle.c — Sweep Pack 7 Oracle
 *
 * Covers 5 deterministic userspace Win32/NT surfaces:
 *   1. WindowStation / Desktop / Hooks / Keyboard / Clipboard (user32)
 *   2. Input / HID / Audio (user32, hid, xinput1_4, winmm, ole32 MMDeviceEnumerator)
 *   3. Console (kernel32 — non-console handles only, never mutates real stdio)
 *   4. SxS / Activation Context / Unwind / Threadpool / Sync (kernel32, ntdll)
 *   5. Path / Env / FormatMessage / Time (kernel32, kernelbase)
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror),
 * requiring zero extra import libraries beyond default kernel32.
 *
 * 100% non-destructive, SEH/VEH-guarded, CI-safe even under elevated
 * Administrator tokens (disables 23 dangerous privileges at startup),
 * and 100% deterministic 4-column TSV:
 *   <key>\t<status_or_ret>\t<aux>\tmutated=<0|1>
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

typedef LONG NTSTATUS;

#define RL_SENTINEL  0xDEADBEEFu
#define GLE_SENTINEL 0x55AA1234u
#define FILL_BYTE    0xA5u

/* =========================================================================
 * Manual ABI Structs + _Static_assert Checks (x64 & x86)
 * ========================================================================= */
typedef struct _SW_RAWINPUTDEVICELIST {
    HANDLE hDevice;
    DWORD  dwType;
} SW_RAWINPUTDEVICELIST;

typedef struct _SW_RAWINPUTDEVICE {
    USHORT usUsagePage;
    USHORT usUsage;
    DWORD  dwFlags;
    HWND   hwndTarget;
} SW_RAWINPUTDEVICE;

typedef struct _SW_HIDD_ATTRIBUTES {
    ULONG  Size;
    USHORT VendorID;
    USHORT ProductID;
    USHORT VersionNumber;
} SW_HIDD_ATTRIBUTES;

typedef struct _SW_XINPUT_GAMEPAD {
    WORD  wButtons;
    BYTE  bLeftTrigger;
    BYTE  bRightTrigger;
    SHORT sThumbLX;
    SHORT sThumbLY;
    SHORT sThumbRX;
    SHORT sThumbRY;
} SW_XINPUT_GAMEPAD;

typedef struct _SW_XINPUT_STATE {
    DWORD             dwPacketNumber;
    SW_XINPUT_GAMEPAD Gamepad;
} SW_XINPUT_STATE;

typedef struct _SW_XINPUT_VIBRATION {
    WORD wLeftMotorSpeed;
    WORD wRightMotorSpeed;
} SW_XINPUT_VIBRATION;

typedef struct _SW_XINPUT_CAPABILITIES {
    BYTE                Type;
    BYTE                SubType;
    WORD                Flags;
    SW_XINPUT_GAMEPAD   Gamepad;
    SW_XINPUT_VIBRATION Vibration;
} SW_XINPUT_CAPABILITIES;

#pragma pack(push, 1)
typedef struct _SW_WAVEFORMATEX {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} SW_WAVEFORMATEX;
#pragma pack(pop)

typedef struct _SW_CONSOLE_SCREEN_BUFFER_INFOEX {
    ULONG      cbSize;
    COORD      dwSize;
    COORD      dwCursorPosition;
    WORD       wAttributes;
    SMALL_RECT srWindow;
    COORD      dwMaximumWindowSize;
    WORD       wPopupAttributes;
    BOOL       bFullscreenSupported;
    COLORREF   ColorTable[16];
} SW_CONSOLE_SCREEN_BUFFER_INFOEX;

typedef struct _SW_ACTCTXW {
    ULONG   cbSize;
    DWORD   dwFlags;
    LPCWSTR lpSource;
    USHORT  wProcessorArchitecture;
    LANGID  wLangId;
    LPCWSTR lpAssemblyDirectory;
    LPCWSTR lpResourceName;
    LPCWSTR lpApplicationName;
    HMODULE hModule;
} SW_ACTCTXW;

typedef struct _SW_RUNTIME_FUNCTION {
    DWORD BeginAddress;
    DWORD EndAddress;
    DWORD UnwindData;
} SW_RUNTIME_FUNCTION;

_Static_assert(sizeof(SW_RAWINPUTDEVICELIST) == (sizeof(void *) == 8 ? 16u : 8u),
               "SW_RAWINPUTDEVICELIST ABI size mismatch");
_Static_assert(sizeof(SW_RAWINPUTDEVICE) == (sizeof(void *) == 8 ? 16u : 12u),
               "SW_RAWINPUTDEVICE ABI size mismatch");
_Static_assert(sizeof(SW_HIDD_ATTRIBUTES) == 12u,
               "SW_HIDD_ATTRIBUTES ABI size mismatch");
_Static_assert(sizeof(SW_XINPUT_GAMEPAD) == 12u,
               "SW_XINPUT_GAMEPAD ABI size mismatch");
_Static_assert(sizeof(SW_XINPUT_STATE) == 16u,
               "SW_XINPUT_STATE ABI size mismatch");
_Static_assert(sizeof(SW_XINPUT_CAPABILITIES) == 20u,
               "SW_XINPUT_CAPABILITIES ABI size mismatch");
_Static_assert(sizeof(SW_WAVEFORMATEX) == 18u,
               "SW_WAVEFORMATEX ABI size mismatch");
_Static_assert(sizeof(SW_CONSOLE_SCREEN_BUFFER_INFOEX) == 96u,
               "SW_CONSOLE_SCREEN_BUFFER_INFOEX ABI size mismatch");
_Static_assert(sizeof(SW_ACTCTXW) == (sizeof(void *) == 8 ? 56u : 32u),
               "SW_ACTCTXW ABI size mismatch");
_Static_assert(sizeof(SW_RUNTIME_FUNCTION) == 12u,
               "SW_RUNTIME_FUNCTION ABI size mismatch");

/* =========================================================================
 * Core Helpers: Dynamic Loading, SEH/VEH Guard, 4-Column TSV Emitters
 * ========================================================================= */
static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, fn);
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK sweep_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
            c != EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define SW_TRY_BEGIN() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define SW_TRY_END()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define SW_TRY_DONE()  (void)_exc; (void)_exc_code; } while (0)
#else
#define SW_TRY_BEGIN() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define SW_TRY_END()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define SW_TRY_DONE()  (void)_exc; (void)_exc_code; } while (0)
#endif

static int buf_mutated(const void *p, size_t len, unsigned char fill)
{
    const unsigned char *b = (const unsigned char *)p;
    if (!b || !len) return 0;
    for (size_t i = 0; i < len; i++) {
        if (b[i] != fill) return 1;
    }
    return 0;
}

static void fmt_rl(char *dst, size_t cap, ULONG_PTR rl, int var_size)
{
    if (rl == (ULONG_PTR)RL_SENTINEL) {
        snprintf(dst, cap, "UNCHANGED");
    } else if (rl == 0) {
        snprintf(dst, cap, "0");
    } else if (var_size || rl > 4096u) {
        snprintf(dst, cap, ">0");
    } else {
        snprintf(dst, cap, "%lu", (unsigned long)rl);
    }
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) {
        snprintf(dst, cap, "UNCHANGED");
    } else {
        snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
    }
}

static void emit_nt(const char *key, int exc, DWORD exc_code, NTSTATUS st,
                    const char *aux, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\taux=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        printf("%s\tstatus=0x%08lx\t%s\tmutated=%d\n",
               key, (unsigned long)(uint32_t)st, (aux && aux[0]) ? aux : "aux=-", mut);
    }
}

static void emit_w32(const char *key, int exc, DWORD exc_code, int ok, DWORD gle,
                     ULONG_PTR rl, int var_size, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\tretlen=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        char gs[24], rls[32];
        fmt_gle(gs, sizeof(gs), gle);
        fmt_rl(rls, sizeof(rls), rl, var_size);
        printf("%s\tok=%d,gle=%s\tretlen=%s\tmutated=%d\n",
               key, ok ? 1 : 0, gs, rls, mut);
    }
}

static void emit_w32_aux(const char *key, int exc, DWORD exc_code, int ok, DWORD gle,
                         const char *aux, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\taux=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        char gs[24];
        fmt_gle(gs, sizeof(gs), gle);
        printf("%s\tok=%d,gle=%s\t%s\tmutated=%d\n",
               key, ok ? 1 : 0, gs, (aux && aux[0]) ? aux : "aux=-", mut);
    }
}

static void emit_rc_aux(const char *key, int exc, DWORD exc_code, DWORD rc,
                        const char *aux, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\taux=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        printf("%s\trc=0x%08lx\t%s\tmutated=%d\n",
               key, (unsigned long)rc, (aux && aux[0]) ? aux : "aux=-", mut);
    }
}

static void emit_hr_aux(const char *key, int exc, DWORD exc_code, HRESULT hr,
                        const char *aux, int mut)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\taux=-\tmutated=%d\n",
               key, (unsigned long)exc_code, mut);
    } else {
        printf("%s\thr=0x%08lx\t%s\tmutated=%d\n",
               key, (unsigned long)(uint32_t)hr, (aux && aux[0]) ? aux : "aux=-", mut);
    }
}

static void emit_missing(const char *key)
{
    printf("%s\tstatus=MISSING\taux=-\tmutated=0\n", key);
}

/* Disable dangerous privileges on elevated CI runners so probes stay non-destructive. */
static void disable_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege",
        L"SeSystemEnvironmentPrivilege",
        L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege",
        L"SeShutdownPrivilege",
        L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege",
        L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege",
        L"SeSystemProfilePrivilege",
        L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege",
        L"SeManageVolumePrivilege",
        L"SeBackupPrivilege",
        L"SeRestorePrivilege",
        L"SeTimeZonePrivilege",
        L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege",
        L"SeImpersonatePrivilege",
        L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege",
        L"SeIncreaseWorkingSetPrivilege",
        L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa("advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < sizeof(privs) / sizeof(privs[0]); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = 0;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

/* =========================================================================
 * Section 1: WindowStation / Desktop / Hooks / Keyboard / Clipboard (user32)
 * ========================================================================= */
typedef LRESULT (WINAPI *fn_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static fn_CallNextHookEx g_pCallNextHookEx = NULL;

static LRESULT CALLBACK dummy_hook_proc(int code, WPARAM wp, LPARAM lp)
{
    return g_pCallNextHookEx ? g_pCallNextHookEx(NULL, code, wp, lp) : 0;
}

static void probe_winsta_hooks_kbd_clip(HANDLE h_bad)
{
    typedef HWINSTA (WINAPI *fn_GetProcWinsta)(void);
    typedef HDESK   (WINAPI *fn_GetThrDesk)(DWORD);
    typedef BOOL    (WINAPI *fn_GetUOI)(HANDLE, int, PVOID, DWORD, LPDWORD);
    typedef HWINSTA (WINAPI *fn_OpenWinsta)(LPCWSTR, BOOL, DWORD);
    typedef BOOL    (WINAPI *fn_CloseWinsta)(HWINSTA);
    typedef HDESK   (WINAPI *fn_OpenDesk)(LPCWSTR, DWORD, BOOL, DWORD);
    typedef BOOL    (WINAPI *fn_CloseDesk)(HDESK);
    typedef HHOOK   (WINAPI *fn_SetHook)(int, HOOKPROC, HINSTANCE, DWORD);
    typedef BOOL    (WINAPI *fn_Unhook)(HHOOK);
    typedef UINT    (WINAPI *fn_MapVK)(UINT, UINT);
    typedef int     (WINAPI *fn_GetKbdType)(int);
    typedef UINT    (WINAPI *fn_RegClipFmt)(LPCWSTR);
    typedef int     (WINAPI *fn_GetClipFmtName)(UINT, LPWSTR, int);

    fn_GetProcWinsta pGetWinsta   = (fn_GetProcWinsta)gpa("user32.dll", "GetProcessWindowStation");
    fn_GetThrDesk    pGetDesk     = (fn_GetThrDesk)gpa("user32.dll", "GetThreadDesktop");
    fn_GetUOI        pGetUOI      = (fn_GetUOI)gpa("user32.dll", "GetUserObjectInformationW");
    fn_OpenWinsta    pOpenWinsta  = (fn_OpenWinsta)gpa("user32.dll", "OpenWindowStationW");
    fn_CloseWinsta   pCloseWinsta = (fn_CloseWinsta)gpa("user32.dll", "CloseWindowStation");
    fn_OpenDesk      pOpenDesk    = (fn_OpenDesk)gpa("user32.dll", "OpenDesktopW");
    fn_CloseDesk     pCloseDesk   = (fn_CloseDesk)gpa("user32.dll", "CloseDesktop");
    fn_SetHook       pSetHook     = (fn_SetHook)gpa("user32.dll", "SetWindowsHookExW");
    fn_Unhook        pUnhook      = (fn_Unhook)gpa("user32.dll", "UnhookWindowsHookEx");
    fn_MapVK         pMapVK       = (fn_MapVK)gpa("user32.dll", "MapVirtualKeyW");
    fn_GetKbdType    pGetKbdType  = (fn_GetKbdType)gpa("user32.dll", "GetKeyboardType");
    fn_RegClipFmt    pRegClipFmt  = (fn_RegClipFmt)gpa("user32.dll", "RegisterClipboardFormatW");
    fn_GetClipFmtName pGetClipNm  = (fn_GetClipFmtName)gpa("user32.dll", "GetClipboardFormatNameW");
    g_pCallNextHookEx             = (fn_CallNextHookEx)gpa("user32.dll", "CallNextHookEx");

    static unsigned char buf[128];
    static WCHAR wbuf[128];
    char key[128];
    char aux[96];
    DWORD cur_tid = GetCurrentThreadId();

    /* 1a. GetUserObjectInformationW: nIndex 1..10 x {winsta, desk, bad, null} x {null0, buf4, buf64}. */
    {
        HANDLE h_winsta = pGetWinsta ? (HANDLE)pGetWinsta() : NULL;
        HANDLE h_desk   = pGetDesk ? (HANDLE)pGetDesk(cur_tid) : NULL;
        const char *hnames[4] = { "winsta", "desk", "bad", "null" };
        HANDLE hs[4] = { h_winsta, h_desk, h_bad, NULL };
        const char *bnames[3] = { "null0", "buf4", "buf64" };
        void *bptrs[3] = { NULL, buf, buf };
        DWORD blens[3] = { 0u, 4u, 64u };

        for (int idx = 1; idx <= 10; idx++) {
            /* UOI_NAME(2) and UOI_USER_SID(4) lengths are host/session-dependent. */
            int var_sz = (idx == 2 || idx == 4);
            for (int h = 0; h < 4; h++) {
                for (int b = 0; b < 3; b++) {
                    snprintf(key, sizeof(key), "user32.GetUserObjectInformationW.%d.%s.%s",
                             idx, hnames[h], bnames[b]);
                    if (!pGetUOI) { emit_missing(key); continue; }
                    DWORD need = RL_SENTINEL, gle = GLE_SENTINEL;
                    BOOL ok = FALSE;
                    if (b > 0) memset(buf, FILL_BYTE, blens[b]);
                    SW_TRY_BEGIN();
                        SetLastError(GLE_SENTINEL);
                        ok = pGetUOI(hs[h], idx, bptrs[b], blens[b], &need);
                        gle = GetLastError();
                    SW_TRY_END();
                    int mut = (b > 0) ? buf_mutated(buf, blens[b], FILL_BYTE) : 0;
                    emit_w32(key, _exc, _exc_code, ok != FALSE, gle, (ULONG_PTR)need, var_sz, mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 1b. OpenWindowStationW & OpenDesktopW invalid/nonexistent probes. */
    {
        struct ows_case { const char *name; LPCWSTR ws; BOOL inh; DWORD acc; };
        static const struct ows_case ows_cases[] = {
            { "null",                NULL,                   FALSE, READ_CONTROL },
            { "empty",               L"",                    FALSE, READ_CONTROL },
            { "nonexistent",         L"TitaniaNoSuchWinSta7", FALSE, READ_CONTROL },
            { "zero_acc",            L"TitaniaNoSuchWinSta7", FALSE, 0u },
            { "bad_acc",             L"TitaniaNoSuchWinSta7", FALSE, 0xFFFFFFFFu },
            { "inherit_nonexistent", L"TitaniaNoSuchWinSta7", TRUE,  READ_CONTROL }
        };
        for (size_t i = 0; i < sizeof(ows_cases) / sizeof(ows_cases[0]); i++) {
            snprintf(key, sizeof(key), "user32.OpenWindowStationW.%s", ows_cases[i].name);
            if (!pOpenWinsta) { emit_missing(key); continue; }
            HWINSTA h = NULL;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                h = pOpenWinsta(ows_cases[i].ws, ows_cases[i].inh, ows_cases[i].acc);
                gle = GetLastError();
            SW_TRY_END();
            if (h && pCloseWinsta) pCloseWinsta(h);
            emit_w32_aux(key, _exc, _exc_code, h != NULL, gle, "aux=-", 0);
            SW_TRY_DONE();
        }

        struct odk_case { const char *name; LPCWSTR dk; DWORD fl; BOOL inh; DWORD acc; };
        static const struct odk_case odk_cases[] = {
            { "null",              NULL,                    0u,          FALSE, READ_CONTROL },
            { "empty",             L"",                     0u,          FALSE, READ_CONTROL },
            { "nonexistent",       L"TitaniaNoSuchDesktop7", 0u,         FALSE, READ_CONTROL },
            { "bad_flags",         L"TitaniaNoSuchDesktop7", 0x80000000u, FALSE, READ_CONTROL },
            { "zero_acc",          L"TitaniaNoSuchDesktop7", 0u,         FALSE, 0u },
            { "bad_acc",           L"TitaniaNoSuchDesktop7", 0u,         FALSE, 0xFFFFFFFFu },
            { "default_bad_flags", L"Default",              0x80000000u, FALSE, READ_CONTROL }
        };
        for (size_t i = 0; i < sizeof(odk_cases) / sizeof(odk_cases[0]); i++) {
            snprintf(key, sizeof(key), "user32.OpenDesktopW.%s", odk_cases[i].name);
            if (!pOpenDesk) { emit_missing(key); continue; }
            HDESK h = NULL;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                h = pOpenDesk(odk_cases[i].dk, odk_cases[i].fl, odk_cases[i].inh, odk_cases[i].acc);
                gle = GetLastError();
            SW_TRY_END();
            if (h && pCloseDesk) pCloseDesk(h);
            emit_w32_aux(key, _exc, _exc_code, h != NULL, gle, "aux=-", 0);
            SW_TRY_DONE();
        }
    }

    /* 1c. SetWindowsHookExW: WH_* -2..16 x {null_proc, bad_hmod, bad_tid} + valid local thread hooks. */
    {
        const char *vnames[3] = { "null_proc", "bad_hmod", "bad_tid" };
        HINSTANCE bad_hmod = (HINSTANCE)(uintptr_t)0x12340000u;

        for (int id = -2; id <= 16; id++) {
            for (int v = 0; v < 3; v++) {
                snprintf(key, sizeof(key), "user32.SetWindowsHookExW.%d.%s", id, vnames[v]);
                if (!pSetHook) { emit_missing(key); continue; }
                HOOKPROC fn = (v == 0) ? NULL : dummy_hook_proc;
                HINSTANCE hm = (v == 1) ? bad_hmod : NULL;
                DWORD tid = (v == 0) ? cur_tid : (v == 1) ? 0u : 0xFFFFFFFEu;
                HHOOK hhk = NULL;
                DWORD gle = GLE_SENTINEL;
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    hhk = pSetHook(id, fn, hm, tid);
                    gle = GetLastError();
                SW_TRY_END();
                if (hhk && pUnhook) pUnhook(hhk);
                emit_w32_aux(key, _exc, _exc_code, hhk != NULL, gle, "aux=-", 0);
                SW_TRY_DONE();
            }
        }

        struct local_hk { const char *name; int id; };
        static const struct local_hk lhooks[] = {
            { "wh_keyboard", 2 },
            { "wh_getmsg",   3 },
            { "wh_callwnd",  4 },
            { "wh_cbt",      5 }
        };
        for (size_t i = 0; i < sizeof(lhooks) / sizeof(lhooks[0]); i++) {
            snprintf(key, sizeof(key), "user32.SetWindowsHookExW.local.%s", lhooks[i].name);
            if (!pSetHook || !pUnhook) { emit_missing(key); continue; }
            HHOOK hhk = NULL;
            BOOL unhk = FALSE;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                hhk = pSetHook(lhooks[i].id, dummy_hook_proc, NULL, cur_tid);
                gle = GetLastError();
                if (hhk) unhk = pUnhook(hhk);
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "unhook=%d", unhk ? 1 : 0);
            emit_w32_aux(key, _exc, _exc_code, hhk != NULL, gle, aux, 0);
            SW_TRY_DONE();
        }

        const char *uh_names[2] = { "null", "bad" };
        HHOOK uh_hs[2] = { NULL, (HHOOK)h_bad };
        for (int i = 0; i < 2; i++) {
            snprintf(key, sizeof(key), "user32.UnhookWindowsHookEx.%s", uh_names[i]);
            if (!pUnhook) { emit_missing(key); continue; }
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = pUnhook(uh_hs[i]);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, "aux=-", 0);
            SW_TRY_DONE();
        }
    }

    /* 1d. MapVirtualKeyW (map types 0..5 x 6 VK/VSC codes) & GetKeyboardType. */
    {
        struct vk_entry { const char *name; UINT code; };
        static const struct vk_entry vks[] = {
            { "vk_return", 0x0Du },
            { "vk_escape", 0x1Bu },
            { "vk_shift",  0x10u },
            { "vk_a",      0x41u },
            { "zero",      0x00u },
            { "ffff",      0xFFFFu }
        };
        for (UINT mt = 0; mt <= 5; mt++) {
            for (size_t k = 0; k < sizeof(vks) / sizeof(vks[0]); k++) {
                snprintf(key, sizeof(key), "user32.MapVirtualKeyW.t%u.%s", mt, vks[k].name);
                if (!pMapVK) { emit_missing(key); continue; }
                UINT r = 0;
                DWORD gle = GLE_SENTINEL;
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    r = pMapVK(vks[k].code, mt);
                    gle = GetLastError();
                SW_TRY_END();
                char gs[24];
                fmt_gle(gs, sizeof(gs), gle);
                snprintf(aux, sizeof(aux), "gle=%s", gs);
                emit_rc_aux(key, _exc, _exc_code, r, aux, 0);
                SW_TRY_DONE();
            }
        }

        static const int ktypes[5] = { 0, 1, 2, 3, -1 };
        static const char *const ktnames[5] = { "0", "1", "2", "3", "neg1" };
        for (size_t i = 0; i < 5; i++) {
            snprintf(key, sizeof(key), "user32.GetKeyboardType.%s", ktnames[i]);
            if (!pGetKbdType) { emit_missing(key); continue; }
            int r = 0;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = pGetKbdType(ktypes[i]);
                gle = GetLastError();
            SW_TRY_END();
            char gs[24];
            fmt_gle(gs, sizeof(gs), gle);
            /* Type 0 varies between PS/2 (4) and USB/HID (7) across hosts; bucket nonzero. */
            if (ktypes[i] == 0) {
                snprintf(aux, sizeof(aux), "nonzero=%d", r > 0 ? 1 : 0);
                emit_w32_aux(key, _exc, _exc_code, r != 0, gle, aux, 0);
            } else {
                snprintf(aux, sizeof(aux), "gle=%s", gs);
                emit_rc_aux(key, _exc, _exc_code, (DWORD)r, aux, 0);
            }
            SW_TRY_DONE();
        }
    }

    /* 1e. RegisterClipboardFormatW & GetClipboardFormatNameW (never touches clipboard contents). */
    {
        UINT reg_fmt = 0;
        struct rcf_case { const char *name; LPCWSTR fmt; };
        static const struct rcf_case rcf_cases[] = {
            { "null",        NULL },
            { "empty",       L"" },
            { "valid",       L"TitaniaSweep7Fmt" },
            { "repeat_same", L"TitaniaSweep7Fmt" }
        };
        for (size_t i = 0; i < sizeof(rcf_cases) / sizeof(rcf_cases[0]); i++) {
            snprintf(key, sizeof(key), "user32.RegisterClipboardFormatW.%s", rcf_cases[i].name);
            if (!pRegClipFmt) { emit_missing(key); continue; }
            UINT r = 0;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = pRegClipFmt(rcf_cases[i].fmt);
                gle = GetLastError();
            SW_TRY_END();
            if (i == 2) reg_fmt = r;
            if (i == 3) {
                snprintf(aux, sizeof(aux), "in_range=%d,same=%d",
                         (r >= 0xC000u && r <= 0xFFFFu) ? 1 : 0, (r != 0 && r == reg_fmt) ? 1 : 0);
            } else {
                snprintf(aux, sizeof(aux), "in_range=%d", (r >= 0xC000u && r <= 0xFFFFu) ? 1 : 0);
            }
            emit_w32_aux(key, _exc, _exc_code, r != 0, gle, aux, 0);
            SW_TRY_DONE();
        }

        const char *bnames[3] = { "null0", "buf2", "buf64" };
        LPWSTR bptrs[3] = { NULL, wbuf, wbuf };
        int blens[3] = { 0, 2, 64 };

        for (UINT cf = 1; cf <= 17; cf++) {
            for (int b = 0; b < 3; b++) {
                snprintf(key, sizeof(key), "user32.GetClipboardFormatNameW.std%u.%s", cf, bnames[b]);
                if (!pGetClipNm) { emit_missing(key); continue; }
                int r = 0;
                DWORD gle = GLE_SENTINEL;
                if (b > 0) memset(wbuf, FILL_BYTE, (size_t)blens[b] * sizeof(WCHAR));
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    r = pGetClipNm(cf, bptrs[b], blens[b]);
                    gle = GetLastError();
                SW_TRY_END();
                int mut = (b > 0) ? buf_mutated(wbuf, (size_t)blens[b] * sizeof(WCHAR), FILL_BYTE) : 0;
                emit_w32(key, _exc, _exc_code, r > 0, gle, (ULONG_PTR)(unsigned int)r, 0, mut);
                SW_TRY_DONE();
            }
        }

        const char *ef_names[2] = { "reg", "bogus_ffff" };
        UINT ef_vals[2] = { reg_fmt, 0xFFFFu };
        for (int f = 0; f < 2; f++) {
            for (int b = 0; b < 3; b++) {
                snprintf(key, sizeof(key), "user32.GetClipboardFormatNameW.%s.%s", ef_names[f], bnames[b]);
                if (!pGetClipNm) { emit_missing(key); continue; }
                int r = 0;
                DWORD gle = GLE_SENTINEL;
                if (b > 0) memset(wbuf, FILL_BYTE, (size_t)blens[b] * sizeof(WCHAR));
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    r = pGetClipNm(ef_vals[f], bptrs[b], blens[b]);
                    gle = GetLastError();
                SW_TRY_END();
                int mut = (b > 0) ? buf_mutated(wbuf, (size_t)blens[b] * sizeof(WCHAR), FILL_BYTE) : 0;
                if (f == 0 && b == 2 && !_exc && r > 0) {
                    snprintf(aux, sizeof(aux), "len=%d,match=%d", r,
                             wcscmp(wbuf, L"TitaniaSweep7Fmt") == 0 ? 1 : 0);
                    emit_w32_aux(key, _exc, _exc_code, r > 0, gle, aux, mut);
                } else {
                    emit_w32(key, _exc, _exc_code, r > 0, gle, (ULONG_PTR)(unsigned int)r, 0, mut);
                }
                SW_TRY_DONE();
            }
        }
    }
}

/* =========================================================================
 * Section 2: Input / HID / XInput / WinMM / MMDeviceEnumerator
 * ========================================================================= */
typedef struct _SW_IMMDE_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *EnumAudioEndpoints)(void *This, int dataFlow, DWORD dwStateMask, void **ppDevices);
    HRESULT (WINAPI *GetDefaultAudioEndpoint)(void *This, int dataFlow, int role, void **ppEndpoint);
    HRESULT (WINAPI *GetDevice)(void *This, LPCWSTR pwstrId, void **ppDevice);
} SW_IMMDE_VTBL;

typedef struct _SW_IMMDE {
    SW_IMMDE_VTBL *lpVtbl;
} SW_IMMDE;

typedef struct _SW_IUNK_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
} SW_IUNK_VTBL;

typedef struct _SW_IUNK {
    SW_IUNK_VTBL *lpVtbl;
} SW_IUNK;

static void probe_input_hid_audio(HANDLE h_bad, HANDLE h_file)
{
    typedef UINT    (WINAPI *fn_GetRIDList)(PVOID, PUINT, UINT);
    typedef UINT    (WINAPI *fn_GetRegRID)(PVOID, PUINT, UINT);
    typedef void    (WINAPI *fn_HidGetGuid)(GUID *);
    typedef BOOLEAN (WINAPI *fn_HidGetAttr)(HANDLE, SW_HIDD_ATTRIBUTES *);
    typedef BOOLEAN (WINAPI *fn_HidGetStr)(HANDLE, PVOID, ULONG);
    typedef DWORD   (WINAPI *fn_XIGetState)(DWORD, SW_XINPUT_STATE *);
    typedef DWORD   (WINAPI *fn_XIGetCaps)(DWORD, DWORD, SW_XINPUT_CAPABILITIES *);
    typedef UINT    (WINAPI *fn_GetDevCaps)(UINT_PTR, PVOID, UINT);
    typedef UINT    (WINAPI *fn_WaveOutOpen)(HANDLE *, UINT, const SW_WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef UINT    (WINAPI *fn_WaveOutClose)(HANDLE);
    typedef HRESULT (WINAPI *fn_CoInitEx)(LPVOID, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);

    fn_GetRIDList  pGetRIDList = (fn_GetRIDList)gpa("user32.dll", "GetRawInputDeviceList");
    fn_GetRegRID   pGetRegRID  = (fn_GetRegRID)gpa("user32.dll", "GetRegisteredRawInputDevices");
    fn_HidGetGuid  pHidGuid    = (fn_HidGetGuid)gpa("hid.dll", "HidD_GetHidGuid");
    fn_HidGetAttr  pHidAttr    = (fn_HidGetAttr)gpa("hid.dll", "HidD_GetAttributes");
    fn_HidGetStr   pHidProd    = (fn_HidGetStr)gpa("hid.dll", "HidD_GetProductString");
    fn_HidGetStr   pHidMfg     = (fn_HidGetStr)gpa("hid.dll", "HidD_GetManufacturerString");
    fn_XIGetState  pXIState    = (fn_XIGetState)gpa("xinput1_4.dll", "XInputGetState");
    fn_XIGetCaps   pXICaps     = (fn_XIGetCaps)gpa("xinput1_4.dll", "XInputGetCapabilities");
    fn_GetDevCaps  pWOCaps     = (fn_GetDevCaps)gpa("winmm.dll", "waveOutGetDevCapsW");
    fn_GetDevCaps  pWICaps     = (fn_GetDevCaps)gpa("winmm.dll", "waveInGetDevCapsW");
    fn_GetDevCaps  pMOCaps     = (fn_GetDevCaps)gpa("winmm.dll", "midiOutGetDevCapsW");
    fn_GetDevCaps  pMXCaps     = (fn_GetDevCaps)gpa("winmm.dll", "mixerGetDevCapsW");
    fn_WaveOutOpen pWOOpen     = (fn_WaveOutOpen)gpa("winmm.dll", "waveOutOpen");
    fn_WaveOutClose pWOClose   = (fn_WaveOutClose)gpa("winmm.dll", "waveOutClose");
    fn_CoInitEx    pCoInitEx   = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit    pCoUninit   = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_CoCreate    pCoCreate   = (fn_CoCreate)gpa("ole32.dll", "CoCreateInstance");

    static unsigned char buf[256];
    char key[128];
    char aux[96];

    /* 2a. GetRawInputDeviceList (never emit exact host device count). */
    {
        struct rid_case { const char *name; int use_buf; int null_pnum; UINT init_n; UINT cb; };
        static const struct rid_case cases[] = {
            { "null0",     0, 0, RL_SENTINEL, (UINT)sizeof(SW_RAWINPUTDEVICELIST) },
            { "buf4",      1, 0, 0u,          (UINT)sizeof(SW_RAWINPUTDEVICELIST) },
            { "null_pnum", 0, 1, 0u,          (UINT)sizeof(SW_RAWINPUTDEVICELIST) },
            { "bad_cb0",   0, 0, RL_SENTINEL, 0u },
            { "bad_cb1",   0, 0, RL_SENTINEL, 1u },
            { "bad_cb99",  0, 0, RL_SENTINEL, 99u },
            { "buf_cb0",   1, 0, 1u,          0u },
            { "buf_cb1",   1, 0, 1u,          1u },
            { "buf_cb99",  1, 0, 1u,          99u }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            snprintf(key, sizeof(key), "input.GetRawInputDeviceList.%s", cases[i].name);
            if (!pGetRIDList) { emit_missing(key); continue; }
            UINT n = cases[i].init_n;
            UINT rc = 0;
            DWORD gle = GLE_SENTINEL;
            if (cases[i].use_buf) memset(buf, FILL_BYTE, 64);
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                rc = pGetRIDList(cases[i].use_buf ? (PVOID)buf : NULL,
                                 cases[i].null_pnum ? NULL : &n,
                                 cases[i].cb);
                gle = GetLastError();
            SW_TRY_END();
            int mut = cases[i].use_buf ? buf_mutated(buf, 64, FILL_BYTE) : 0;
            char gs[24], ns[24];
            fmt_gle(gs, sizeof(gs), gle);
            fmt_rl(ns, sizeof(ns), (ULONG_PTR)n, 1);
            /* Bucket rc: (UINT)-1 -> 0xffffffff, 0 -> 0, >0 -> >0 */
            if (_exc) {
                emit_rc_aux(key, _exc, _exc_code, 0, NULL, mut);
            } else {
                const char *rcs = (rc == 0xFFFFFFFFu) ? "0xffffffff" : (rc == 0u ? "0" : ">0");
                printf("%s\trc=%s,gle=%s\tcnt=%s\tmutated=%d\n", key, rcs, gs, ns, mut);
            }
            SW_TRY_DONE();
        }
    }

    /* 2b. GetRegisteredRawInputDevices (fresh process always has 0 registered). */
    {
        struct rrid_case { const char *name; int use_buf; int null_pnum; UINT init_n; UINT cb; };
        static const struct rrid_case cases[] = {
            { "null0",     0, 0, RL_SENTINEL, (UINT)sizeof(SW_RAWINPUTDEVICE) },
            { "buf4",      1, 0, 0u,          (UINT)sizeof(SW_RAWINPUTDEVICE) },
            { "buf1",      1, 0, 1u,          (UINT)sizeof(SW_RAWINPUTDEVICE) },
            { "null_pnum", 0, 1, 0u,          (UINT)sizeof(SW_RAWINPUTDEVICE) },
            { "bad_cb0",   0, 0, RL_SENTINEL, 0u },
            { "bad_cb1",   0, 0, RL_SENTINEL, 1u },
            { "bad_cb99",  0, 0, RL_SENTINEL, 99u },
            { "buf_cb0",   1, 0, 1u,          0u },
            { "buf_cb1",   1, 0, 1u,          1u },
            { "buf_cb99",  1, 0, 1u,          99u }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            snprintf(key, sizeof(key), "input.GetRegisteredRawInputDevices.%s", cases[i].name);
            if (!pGetRegRID) { emit_missing(key); continue; }
            UINT n = cases[i].init_n;
            UINT rc = 0;
            DWORD gle = GLE_SENTINEL;
            if (cases[i].use_buf) memset(buf, FILL_BYTE, 64);
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                rc = pGetRegRID(cases[i].use_buf ? (PVOID)buf : NULL,
                                cases[i].null_pnum ? NULL : &n,
                                cases[i].cb);
                gle = GetLastError();
            SW_TRY_END();
            int mut = cases[i].use_buf ? buf_mutated(buf, 64, FILL_BYTE) : 0;
            char gs[24], ns[24];
            fmt_gle(gs, sizeof(gs), gle);
            fmt_rl(ns, sizeof(ns), (ULONG_PTR)n, 0);
            snprintf(aux, sizeof(aux), "gle=%s,cnt=%s", gs, ns);
            emit_rc_aux(key, _exc, _exc_code, rc, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 2c. HID: HidD_GetHidGuid, HidD_GetAttributes, HidD_GetProductString, HidD_GetManufacturerString. */
    {
        static const GUID k_hid_guid = {
            0x4D1E55B2u, 0xF16Fu, 0x11CFu,
            { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 }
        };
        snprintf(key, sizeof(key), "hid.HidD_GetHidGuid");
        if (!pHidGuid) {
            emit_missing(key);
        } else {
            GUID g;
            memset(&g, FILL_BYTE, sizeof(g));
            SW_TRY_BEGIN();
                pHidGuid(&g);
            SW_TRY_END();
            int match = (!_exc && memcmp(&g, &k_hid_guid, sizeof(GUID)) == 0) ? 1 : 0;
            int mut = buf_mutated(&g, sizeof(g), FILL_BYTE);
            snprintf(aux, sizeof(aux), "match=%d", match);
            emit_rc_aux(key, _exc, _exc_code, (DWORD)match, aux, mut);
            SW_TRY_DONE();
        }

        const char *hnames[4] = { "null", "inv", "bad", "file" };
        HANDLE hs[4] = { NULL, INVALID_HANDLE_VALUE, h_bad, h_file };

        const char *anames[3] = { "valid", "cb0", "null_out" };
        for (int h = 0; h < 4; h++) {
            for (int v = 0; v < 3; v++) {
                snprintf(key, sizeof(key), "hid.HidD_GetAttributes.%s.%s", hnames[h], anames[v]);
                if (!pHidAttr) { emit_missing(key); continue; }
                SW_HIDD_ATTRIBUTES attr;
                memset(&attr, FILL_BYTE, sizeof(attr));
                attr.Size = (v == 0) ? (ULONG)sizeof(attr) : 0u;
                BOOLEAN ok = FALSE;
                DWORD gle = GLE_SENTINEL;
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    ok = pHidAttr(hs[h], (v == 2) ? NULL : &attr);
                    gle = GetLastError();
                SW_TRY_END();
                int mut = (v < 2) ? buf_mutated((const unsigned char *)&attr + sizeof(ULONG),
                                                sizeof(attr) - sizeof(ULONG), FILL_BYTE) : 0;
                emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, "aux=-", mut);
                SW_TRY_DONE();
            }
        }

        const char *sfn_names[2] = { "HidD_GetProductString", "HidD_GetManufacturerString" };
        fn_HidGetStr sfns[2] = { pHidProd, pHidMfg };
        const char *bnames[3] = { "null0", "buf4", "buf64" };
        void *bptrs[3] = { NULL, buf, buf };
        ULONG blens[3] = { 0u, 4u, 64u };

        for (int f = 0; f < 2; f++) {
            for (int h = 0; h < 4; h++) {
                for (int b = 0; b < 3; b++) {
                    snprintf(key, sizeof(key), "hid.%s.%s.%s", sfn_names[f], hnames[h], bnames[b]);
                    if (!sfns[f]) { emit_missing(key); continue; }
                    BOOLEAN ok = FALSE;
                    DWORD gle = GLE_SENTINEL;
                    if (b > 0) memset(buf, FILL_BYTE, blens[b]);
                    SW_TRY_BEGIN();
                        SetLastError(GLE_SENTINEL);
                        ok = sfns[f](hs[h], bptrs[b], blens[b]);
                        gle = GetLastError();
                    SW_TRY_END();
                    int mut = (b > 0) ? buf_mutated(buf, blens[b], FILL_BYTE) : 0;
                    emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, "aux=-", mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 2d. XInput: XInputGetState & XInputGetCapabilities. */
    {
        static const DWORD uids[6] = { 0u, 1u, 2u, 3u, 4u, 0xFFu };
        for (size_t u = 0; u < 6; u++) {
            for (int nul = 0; nul < 2; nul++) {
                snprintf(key, sizeof(key), "xinput.XInputGetState.u%lu.%s",
                         (unsigned long)uids[u], nul ? "null_out" : "valid");
                if (!pXIState) { emit_missing(key); continue; }
                SW_XINPUT_STATE st;
                memset(&st, FILL_BYTE, sizeof(st));
                DWORD rc = 0;
                SW_TRY_BEGIN();
                    rc = pXIState(uids[u], nul ? NULL : &st);
                SW_TRY_END();
                int mut = nul ? 0 : buf_mutated(&st, sizeof(st), FILL_BYTE);
                emit_rc_aux(key, _exc, _exc_code, rc, "aux=-", mut);
                SW_TRY_DONE();
            }
        }

        static const DWORD xflags[3] = { 0u, 1u, 99u };
        for (size_t u = 0; u < 6; u++) {
            for (size_t fl = 0; fl < 3; fl++) {
                for (int nul = 0; nul < 2; nul++) {
                    snprintf(key, sizeof(key), "xinput.XInputGetCapabilities.u%lu.f%lu.%s",
                             (unsigned long)uids[u], (unsigned long)xflags[fl],
                             nul ? "null_out" : "valid");
                    if (!pXICaps) { emit_missing(key); continue; }
                    SW_XINPUT_CAPABILITIES caps;
                    memset(&caps, FILL_BYTE, sizeof(caps));
                    DWORD rc = 0;
                    SW_TRY_BEGIN();
                        rc = pXICaps(uids[u], xflags[fl], nul ? NULL : &caps);
                    SW_TRY_END();
                    int mut = nul ? 0 : buf_mutated(&caps, sizeof(caps), FILL_BYTE);
                    emit_rc_aux(key, _exc, _exc_code, rc, "aux=-", mut);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 2e. WinMM: *GetDevCapsW + waveOutOpen (invalid device/format/size probes only). */
    {
        const char *cnames[4] = {
            "waveOutGetDevCapsW", "waveInGetDevCapsW", "midiOutGetDevCapsW", "mixerGetDevCapsW"
        };
        fn_GetDevCaps cfns[4] = { pWOCaps, pWICaps, pMOCaps, pMXCaps };

        const char *bad_id_names[2] = { "id_fe", "id_100" };
        UINT_PTR bad_ids[2] = { (UINT_PTR)0xFFFFFFFEu, (UINT_PTR)0x100u };
        const char *bnames[4] = { "null0", "buf0", "buf4", "buf128" };
        void *bptrs[4] = { NULL, buf, buf, buf };
        UINT blens[4] = { 0u, 0u, 4u, 128u };

        for (int f = 0; f < 4; f++) {
            for (int id = 0; id < 2; id++) {
                for (int b = 0; b < 4; b++) {
                    snprintf(key, sizeof(key), "winmm.%s.%s.%s", cnames[f], bad_id_names[id], bnames[b]);
                    if (!cfns[f]) { emit_missing(key); continue; }
                    UINT rc = 0;
                    if (b > 0 && blens[b] > 0) memset(buf, FILL_BYTE, blens[b]);
                    SW_TRY_BEGIN();
                        rc = cfns[f](bad_ids[id], bptrs[b], blens[b]);
                    SW_TRY_END();
                    int mut = (b > 0 && blens[b] > 0) ? buf_mutated(buf, blens[b], FILL_BYTE) : 0;
                    emit_rc_aux(key, _exc, _exc_code, rc, "aux=-", mut);
                    SW_TRY_DONE();
                }
            }

            /* WAVE_MAPPER ((UINT)-1) with cb=0, cb=4, NULL only (host-device independent). */
            const char *mnames[4] = { "null0", "buf0", "buf4", "null64" };
            void *mptrs[4] = { NULL, buf, buf, NULL };
            UINT mlens[4] = { 0u, 0u, 4u, 64u };
            for (int b = 0; b < 4; b++) {
                snprintf(key, sizeof(key), "winmm.%s.mapper.%s", cnames[f], mnames[b]);
                if (!cfns[f]) { emit_missing(key); continue; }
                UINT rc = 0;
                if (mptrs[b] && mlens[b] > 0) memset(buf, FILL_BYTE, mlens[b]);
                SW_TRY_BEGIN();
                    rc = cfns[f]((UINT_PTR)(UINT)0xFFFFFFFFu, mptrs[b], mlens[b]);
                SW_TRY_END();
                int mut = (mptrs[b] && mlens[b] > 0) ? buf_mutated(buf, mlens[b], FILL_BYTE) : 0;
                emit_rc_aux(key, _exc, _exc_code, rc, "aux=-", mut);
                SW_TRY_DONE();
            }
        }

        /* waveOutOpen invalid args & WAVE_FORMAT_QUERY invalid formats. */
        static const SW_WAVEFORMATEX good_pcm  = { 1, 2, 44100, 176400, 4, 16, 0 };
        static const SW_WAVEFORMATEX pcm_ch0   = { 1, 0, 44100, 0,      0, 16, 0 };
        static const SW_WAVEFORMATEX pcm_rate0 = { 1, 2, 0,     0,      4, 16, 0 };
        static const SW_WAVEFORMATEX bad_tag   = { 0x9999, 2, 44100, 176400, 4, 16, 0 };
        static const SW_WAVEFORMATEX bad_bits  = { 1, 2, 44100, 176400, 4, 13, 0 };
        static const SW_WAVEFORMATEX bad_align = { 1, 2, 44100, 176400, 0, 16, 0 };

        struct woo_case {
            const char *name;
            int pass_phwo;
            UINT dev_id;
            const SW_WAVEFORMATEX *fmt;
            DWORD flags;
        };
        static const struct woo_case woo_cases[] = {
            { "null_phwo_bad_id", 0, 0x100u,      &good_pcm,  0u },
            { "bad_id_100",       1, 0x100u,      &good_pcm,  0u },
            { "bad_id_fe",        1, 0xFFFFFFFEu, &good_pcm,  0u },
            { "null_pwfx",        1, 0xFFFFFFFFu, NULL,       0u },
            { "null_pwfx_query",  0, 0xFFFFFFFFu, NULL,       0x0001u },
            { "query_ch0",        0, 0xFFFFFFFFu, &pcm_ch0,   0x0001u },
            { "query_rate0",      0, 0xFFFFFFFFu, &pcm_rate0, 0x0001u },
            { "query_bad_tag",    0, 0xFFFFFFFFu, &bad_tag,   0x0001u },
            { "query_bad_bits",   0, 0xFFFFFFFFu, &bad_bits,  0x0001u },
            { "query_bad_align",  0, 0xFFFFFFFFu, &bad_align, 0x0001u },
            { "bad_flags",        1, 0xFFFFFFFFu, &good_pcm,  0x80000000u }
        };
        for (size_t i = 0; i < sizeof(woo_cases) / sizeof(woo_cases[0]); i++) {
            snprintf(key, sizeof(key), "winmm.waveOutOpen.%s", woo_cases[i].name);
            if (!pWOOpen) { emit_missing(key); continue; }
            HANDLE hwo = NULL;
            UINT rc = 0;
            SW_TRY_BEGIN();
                rc = pWOOpen(woo_cases[i].pass_phwo ? &hwo : NULL,
                             woo_cases[i].dev_id, woo_cases[i].fmt, 0, 0, woo_cases[i].flags);
            SW_TRY_END();
            if (hwo && pWOClose) pWOClose(hwo);
            emit_rc_aux(key, _exc, _exc_code, rc, "aux=-", 0);
            SW_TRY_DONE();
        }
    }

    /* 2f. COM MMDeviceEnumerator invalid-arg probes (strictly hardware-independent). */
    {
        static const GUID k_clsid_mmde = {
            0xBCDE0395u, 0xE52Fu, 0x467Cu,
            { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E }
        };
        static const GUID k_iid_immde = {
            0xA95664D2u, 0x9614u, 0x4F35u,
            { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 }
        };

        int com_init = 0;
        if (pCoInitEx) {
            HRESULT hr_ci = pCoInitEx(NULL, 0x0u /* COINIT_MULTITHREADED */);
            if (hr_ci == S_OK || hr_ci == S_FALSE) com_init = 1;
        }

        SW_IMMDE *mmde = NULL;
        snprintf(key, sizeof(key), "audio.MMDeviceEnumerator.CoCreateInstance");
        if (!pCoCreate) {
            emit_missing(key);
        } else {
            HRESULT hr = E_FAIL;
            SW_TRY_BEGIN();
                hr = pCoCreate(&k_clsid_mmde, NULL, 0x17u /* CLSCTX_ALL */, &k_iid_immde, (void **)&mmde);
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "nonnull=%d", mmde != NULL ? 1 : 0);
            emit_hr_aux(key, _exc, _exc_code, hr, aux, 0);
            SW_TRY_DONE();
        }

        struct gdae_case { const char *name; int flow; int role; int null_out; };
        static const struct gdae_case gdae_cases[] = {
            { "flow3_r0",      3,  0,  0 },
            { "flow99_r0",     99, 0,  0 },
            { "flow0_r3",      0,  3,  0 },
            { "flow0_r99",     0,  99, 0 },
            { "flow3_r3",      3,  3,  0 },
            { "flow0_r0_null", 0,  0,  1 },
            { "flow1_r0_null", 1,  0,  1 },
            { "flow3_r0_null", 3,  0,  1 }
        };
        for (size_t i = 0; i < sizeof(gdae_cases) / sizeof(gdae_cases[0]); i++) {
            snprintf(key, sizeof(key), "audio.MMDeviceEnumerator.GetDefaultAudioEndpoint.%s",
                     gdae_cases[i].name);
            if (!mmde) { emit_missing(key); continue; }
            void *ep = (void *)(uintptr_t)0xDEADBEEFu;
            HRESULT hr = E_FAIL;
            SW_TRY_BEGIN();
                hr = mmde->lpVtbl->GetDefaultAudioEndpoint(
                    mmde, gdae_cases[i].flow, gdae_cases[i].role,
                    gdae_cases[i].null_out ? NULL : &ep);
            SW_TRY_END();
            if (!_exc && hr >= 0 && !gdae_cases[i].null_out && ep &&
                ep != (void *)(uintptr_t)0xDEADBEEFu) {
                ((SW_IUNK *)ep)->lpVtbl->Release(ep);
            }
            emit_hr_aux(key, _exc, _exc_code, hr, "aux=-", 0);
            SW_TRY_DONE();
        }

        struct eae_case { const char *name; int flow; DWORD mask; int null_out; };
        static const struct eae_case eae_cases[] = {
            { "flow3_m1",      3, 1u, 0 },
            { "flow0_m0",      0, 0u, 0 },
            { "flow0_m1_null", 0, 1u, 1 }
        };
        for (size_t i = 0; i < sizeof(eae_cases) / sizeof(eae_cases[0]); i++) {
            snprintf(key, sizeof(key), "audio.MMDeviceEnumerator.EnumAudioEndpoints.%s",
                     eae_cases[i].name);
            if (!mmde) { emit_missing(key); continue; }
            void *coll = NULL;
            HRESULT hr = E_FAIL;
            SW_TRY_BEGIN();
                hr = mmde->lpVtbl->EnumAudioEndpoints(
                    mmde, eae_cases[i].flow, eae_cases[i].mask,
                    eae_cases[i].null_out ? NULL : &coll);
            SW_TRY_END();
            if (!_exc && hr >= 0 && coll) ((SW_IUNK *)coll)->lpVtbl->Release(coll);
            emit_hr_aux(key, _exc, _exc_code, hr, "aux=-", 0);
            SW_TRY_DONE();
        }

        struct gd_case { const char *name; LPCWSTR id; int null_out; };
        static const struct gd_case gd_cases[] = {
            { "null_id",     NULL,                                                        0 },
            { "null_out",    L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}",  1 },
            { "nonexistent", L"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000000}",  0 }
        };
        for (size_t i = 0; i < sizeof(gd_cases) / sizeof(gd_cases[0]); i++) {
            snprintf(key, sizeof(key), "audio.MMDeviceEnumerator.GetDevice.%s", gd_cases[i].name);
            if (!mmde) { emit_missing(key); continue; }
            void *ep = NULL;
            HRESULT hr = E_FAIL;
            SW_TRY_BEGIN();
                hr = mmde->lpVtbl->GetDevice(mmde, gd_cases[i].id, gd_cases[i].null_out ? NULL : &ep);
            SW_TRY_END();
            if (!_exc && hr >= 0 && ep) ((SW_IUNK *)ep)->lpVtbl->Release(ep);
            emit_hr_aux(key, _exc, _exc_code, hr, "aux=-", 0);
            SW_TRY_DONE();
        }

        if (mmde) mmde->lpVtbl->Release(mmde);
        if (com_init && pCoUninit) pCoUninit();
    }
}

/* =========================================================================
 * Section 3: Console (kernel32 — strictly non-console handles only!)
 * ========================================================================= */
static void probe_console(HANDLE h_bad, HANDLE h_file, HANDLE h_pipe)
{
    typedef BOOL (WINAPI *fn_GetCSBIEx)(HANDLE, SW_CONSOLE_SCREEN_BUFFER_INFOEX *);
    fn_GetCSBIEx pGetCSBIEx = (fn_GetCSBIEx)gpa("kernel32.dll", "GetConsoleScreenBufferInfoEx");

    char key[128];
    char aux[64];

    /* 3a. GetStdHandle (classify returned handle; never print raw handle value). */
    {
        struct sh_case { const char *name; DWORD id; };
        static const struct sh_case cases[] = {
            { "in_m10",  (DWORD)-10 },
            { "out_m11", (DWORD)-11 },
            { "err_m12", (DWORD)-12 },
            { "zero",    0u },
            { "m1",      (DWORD)-1 },
            { "m99",     (DWORD)-99 },
            { "p100",    100u }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            snprintf(key, sizeof(key), "console.GetStdHandle.%s", cases[i].name);
            HANDLE h = INVALID_HANDLE_VALUE;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                h = GetStdHandle(cases[i].id);
                gle = GetLastError();
            SW_TRY_END();
            const char *cls = (h == INVALID_HANDLE_VALUE) ? "inv" : (h == NULL ? "null" : "valid");
            snprintf(aux, sizeof(aux), "handle=%s", cls);
            emit_w32_aux(key, _exc, _exc_code, h != INVALID_HANDLE_VALUE, gle, aux, 0);
            SW_TRY_DONE();
        }
    }

    const char *hnames[5] = { "null", "inv", "bad", "file", "pipe" };
    HANDLE hs[5] = { NULL, INVALID_HANDLE_VALUE, h_bad, h_file, h_pipe };

    /* 3b. GetConsoleMode on non-console handles. */
    for (int h = 0; h < 5; h++) {
        for (int nul = 0; nul < 2; nul++) {
            snprintf(key, sizeof(key), "console.GetConsoleMode.%s.%s",
                     hnames[h], nul ? "null_out" : "valid");
            DWORD mode = RL_SENTINEL, gle = GLE_SENTINEL;
            BOOL ok = FALSE;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = GetConsoleMode(hs[h], nul ? NULL : &mode);
                gle = GetLastError();
            SW_TRY_END();
            int mut = nul ? 0 : (mode != RL_SENTINEL);
            emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, "aux=-", mut);
            SW_TRY_DONE();
        }
    }

    /* 3c. SetConsoleMode on non-console handles only (never touches real console!). */
    {
        static const DWORD modes[2] = { 0u, 7u };
        static const char *const mnames[2] = { "m0", "m7" };
        for (int h = 0; h < 5; h++) {
            for (int m = 0; m < 2; m++) {
                snprintf(key, sizeof(key), "console.SetConsoleMode.%s.%s", hnames[h], mnames[m]);
                DWORD gle = GLE_SENTINEL;
                BOOL ok = FALSE;
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    ok = SetConsoleMode(hs[h], modes[m]);
                    gle = GetLastError();
                SW_TRY_END();
                emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, "aux=-", 0);
                SW_TRY_DONE();
            }
        }
    }

    /* 3d. GetConsoleScreenBufferInfo on non-console handles. */
    for (int h = 0; h < 5; h++) {
        for (int nul = 0; nul < 2; nul++) {
            snprintf(key, sizeof(key), "console.GetConsoleScreenBufferInfo.%s.%s",
                     hnames[h], nul ? "null_out" : "valid");
            CONSOLE_SCREEN_BUFFER_INFO csbi;
            memset(&csbi, FILL_BYTE, sizeof(csbi));
            DWORD gle = GLE_SENTINEL;
            BOOL ok = FALSE;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = GetConsoleScreenBufferInfo(hs[h], nul ? NULL : &csbi);
                gle = GetLastError();
            SW_TRY_END();
            int mut = nul ? 0 : buf_mutated(&csbi, sizeof(csbi), FILL_BYTE);
            emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, "aux=-", mut);
            SW_TRY_DONE();
        }
    }

    /* 3e. GetConsoleScreenBufferInfoEx on non-console handles. */
    {
        const char *vnames[3] = { "cb96", "cb0", "null_out" };
        for (int h = 0; h < 5; h++) {
            for (int v = 0; v < 3; v++) {
                snprintf(key, sizeof(key), "console.GetConsoleScreenBufferInfoEx.%s.%s",
                         hnames[h], vnames[v]);
                if (!pGetCSBIEx) { emit_missing(key); continue; }
                SW_CONSOLE_SCREEN_BUFFER_INFOEX ex;
                memset(&ex, FILL_BYTE, sizeof(ex));
                ex.cbSize = (v == 0) ? (ULONG)sizeof(ex) : 0u;
                DWORD gle = GLE_SENTINEL;
                BOOL ok = FALSE;
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    ok = pGetCSBIEx(hs[h], (v == 2) ? NULL : &ex);
                    gle = GetLastError();
                SW_TRY_END();
                int mut = (v < 2) ? buf_mutated((const unsigned char *)&ex + sizeof(ULONG),
                                                sizeof(ex) - sizeof(ULONG), FILL_BYTE) : 0;
                emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, "aux=-", mut);
                SW_TRY_DONE();
            }
        }
    }

    /* 3f. GetNumberOfConsoleInputEvents on non-console handles. */
    for (int h = 0; h < 5; h++) {
        for (int nul = 0; nul < 2; nul++) {
            snprintf(key, sizeof(key), "console.GetNumberOfConsoleInputEvents.%s.%s",
                     hnames[h], nul ? "null_out" : "valid");
            DWORD cnt = RL_SENTINEL, gle = GLE_SENTINEL;
            BOOL ok = FALSE;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = GetNumberOfConsoleInputEvents(hs[h], nul ? NULL : &cnt);
                gle = GetLastError();
            SW_TRY_END();
            int mut = nul ? 0 : (cnt != RL_SENTINEL);
            emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, "aux=-", mut);
            SW_TRY_DONE();
        }
    }

    /* 3g. GetConsoleCP & GetConsoleOutputCP (>0 check only, never exact host CP). */
    {
        UINT cp = 0;
        DWORD gle = GLE_SENTINEL;
        SW_TRY_BEGIN();
            SetLastError(GLE_SENTINEL);
            cp = GetConsoleCP();
            gle = GetLastError();
        SW_TRY_END();
        snprintf(aux, sizeof(aux), "nonzero=%d", cp > 0 ? 1 : 0);
        emit_w32_aux("console.GetConsoleCP", _exc, _exc_code, cp > 0, gle, aux, 0);
        SW_TRY_DONE();

        cp = 0;
        gle = GLE_SENTINEL;
        SW_TRY_BEGIN();
            SetLastError(GLE_SENTINEL);
            cp = GetConsoleOutputCP();
            gle = GetLastError();
        SW_TRY_END();
        snprintf(aux, sizeof(aux), "nonzero=%d", cp > 0 ? 1 : 0);
        emit_w32_aux("console.GetConsoleOutputCP", _exc, _exc_code, cp > 0, gle, aux, 0);
        SW_TRY_DONE();
    }
}

/* =========================================================================
 * Section 4: SxS / Activation Context / Unwind / Threadpool / Sync
 * ========================================================================= */
#if defined(_M_X64) || defined(__x86_64__)
static volatile uint32_t g_unwind_data_probe = 0x12345678u;
#endif

static void NTAPI tp_work_cb(PVOID inst, PVOID ctx, PVOID work)
{
    (void)inst;
    (void)work;
    if (ctx) InterlockedIncrement((LONG *)ctx);
}

static void NTAPI tp_timer_cb(PVOID inst, PVOID ctx, PVOID timer)
{
    (void)inst;
    (void)ctx;
    (void)timer;
}

static void NTAPI tp_wait_cb(PVOID inst, PVOID ctx, PVOID wait, ULONG res)
{
    (void)inst;
    (void)ctx;
    (void)wait;
    (void)res;
}

static BOOL CALLBACK init_once_cb(PVOID io, PVOID param, PVOID *ctx)
{
    (void)io;
    if (param == (PVOID)(uintptr_t)1u) {
        SetLastError(ERROR_GEN_FAILURE);
        return FALSE;
    }
    if (ctx) *ctx = (PVOID)(uintptr_t)0x1234u;
    return TRUE;
}

static void probe_sxs_unwind_tp_sync(void)
{
    typedef HANDLE   (WINAPI *fn_CreateActCtxW)(SW_ACTCTXW *);
    typedef void     (WINAPI *fn_ReleaseActCtx)(HANDLE);
    typedef BOOL     (WINAPI *fn_QueryActCtxW)(DWORD, HANDLE, PVOID, ULONG, PVOID, SIZE_T, SIZE_T *);
    typedef NTSTATUS (NTAPI  *fn_TpAllocPool)(PVOID *, PVOID);
    typedef void     (NTAPI  *fn_TpReleasePool)(PVOID);
    typedef NTSTATUS (NTAPI  *fn_TpSetPoolMin)(PVOID, DWORD);
    typedef void     (NTAPI  *fn_TpSetPoolMax)(PVOID, DWORD);
    typedef NTSTATUS (NTAPI  *fn_TpAllocCG)(PVOID *);
    typedef void     (NTAPI  *fn_TpRelCG)(PVOID);
    typedef void     (NTAPI  *fn_TpRelCGMem)(PVOID, ULONG, PVOID);
    typedef NTSTATUS (NTAPI  *fn_TpAllocWork)(PVOID *, PVOID, PVOID, PVOID);
    typedef void     (NTAPI  *fn_TpPostWork)(PVOID);
    typedef void     (NTAPI  *fn_TpWaitWork)(PVOID, ULONG);
    typedef void     (NTAPI  *fn_TpRelWork)(PVOID);
    typedef NTSTATUS (NTAPI  *fn_TpAllocTimer)(PVOID *, PVOID, PVOID, PVOID);
    typedef void     (NTAPI  *fn_TpRelTimer)(PVOID);
    typedef NTSTATUS (NTAPI  *fn_TpAllocWait)(PVOID *, PVOID, PVOID, PVOID);
    typedef void     (NTAPI  *fn_TpRelWait)(PVOID);
    typedef void     (WINAPI *fn_InitSRW)(PVOID *);
    typedef void     (WINAPI *fn_AcqSRW)(PVOID *);
    typedef void     (WINAPI *fn_RelSRW)(PVOID *);
    typedef BOOLEAN  (WINAPI *fn_TrySRW)(PVOID *);
    typedef void     (WINAPI *fn_InitCV)(PVOID *);
    typedef BOOL     (WINAPI *fn_SleepCVSRW)(PVOID *, PVOID *, DWORD, ULONG);
    typedef BOOL     (WINAPI *fn_IOExec)(PVOID *, PVOID, PVOID, LPVOID *);
    typedef BOOL     (WINAPI *fn_IOBegin)(PVOID *, DWORD, PBOOL, LPVOID *);

    fn_CreateActCtxW pCreateActCtx = (fn_CreateActCtxW)gpa("kernel32.dll", "CreateActCtxW");
    fn_ReleaseActCtx pRelActCtx    = (fn_ReleaseActCtx)gpa("kernel32.dll", "ReleaseActCtx");
    fn_QueryActCtxW  pQueryActCtx  = (fn_QueryActCtxW)gpa("kernel32.dll", "QueryActCtxW");

    fn_TpAllocPool   pTpAllocPool  = (fn_TpAllocPool)gpa("ntdll.dll", "TpAllocPool");
    fn_TpReleasePool pTpRelPool    = (fn_TpReleasePool)gpa("ntdll.dll", "TpReleasePool");
    fn_TpSetPoolMin  pTpSetMin     = (fn_TpSetPoolMin)gpa("ntdll.dll", "TpSetPoolMinThreads");
    fn_TpSetPoolMax  pTpSetMax     = (fn_TpSetPoolMax)gpa("ntdll.dll", "TpSetPoolMaxThreads");
    fn_TpAllocCG     pTpAllocCG    = (fn_TpAllocCG)gpa("ntdll.dll", "TpAllocCleanupGroup");
    fn_TpRelCG       pTpRelCG      = (fn_TpRelCG)gpa("ntdll.dll", "TpReleaseCleanupGroup");
    fn_TpRelCGMem    pTpRelCGMem   = (fn_TpRelCGMem)gpa("ntdll.dll", "TpReleaseCleanupGroupMembers");
    fn_TpAllocWork   pTpAllocWork  = (fn_TpAllocWork)gpa("ntdll.dll", "TpAllocWork");
    fn_TpPostWork    pTpPostWork   = (fn_TpPostWork)gpa("ntdll.dll", "TpPostWork");
    fn_TpWaitWork    pTpWaitWork   = (fn_TpWaitWork)gpa("ntdll.dll", "TpWaitForWork");
    fn_TpRelWork     pTpRelWork    = (fn_TpRelWork)gpa("ntdll.dll", "TpReleaseWork");
    fn_TpAllocTimer  pTpAllocTimer = (fn_TpAllocTimer)gpa("ntdll.dll", "TpAllocTimer");
    fn_TpRelTimer    pTpRelTimer   = (fn_TpRelTimer)gpa("ntdll.dll", "TpReleaseTimer");
    fn_TpAllocWait   pTpAllocWait  = (fn_TpAllocWait)gpa("ntdll.dll", "TpAllocWait");
    fn_TpRelWait     pTpRelWait    = (fn_TpRelWait)gpa("ntdll.dll", "TpReleaseWait");

    fn_InitSRW       pInitSRW      = (fn_InitSRW)gpa("kernel32.dll", "InitializeSRWLock");
    fn_AcqSRW        pAcqExcl      = (fn_AcqSRW)gpa("kernel32.dll", "AcquireSRWLockExclusive");
    fn_RelSRW        pRelExcl      = (fn_RelSRW)gpa("kernel32.dll", "ReleaseSRWLockExclusive");
    fn_AcqSRW        pAcqShr       = (fn_AcqSRW)gpa("kernel32.dll", "AcquireSRWLockShared");
    fn_RelSRW        pRelShr       = (fn_RelSRW)gpa("kernel32.dll", "ReleaseSRWLockShared");
    fn_TrySRW        pTryExcl      = (fn_TrySRW)gpa("kernel32.dll", "TryAcquireSRWLockExclusive");
    fn_TrySRW        pTryShr       = (fn_TrySRW)gpa("kernel32.dll", "TryAcquireSRWLockShared");
    fn_InitCV        pInitCV       = (fn_InitCV)gpa("kernel32.dll", "InitializeConditionVariable");
    fn_SleepCVSRW    pSleepCVSRW   = (fn_SleepCVSRW)gpa("kernel32.dll", "SleepConditionVariableSRW");
    fn_IOExec        pIOExec       = (fn_IOExec)gpa("kernel32.dll", "InitOnceExecuteOnce");
    fn_IOBegin       pIOBegin      = (fn_IOBegin)gpa("kernel32.dll", "InitOnceBeginInitialize");

    static unsigned char buf[128];
    char key[128];
    char aux[96];
    HMODULE self_mod = GetModuleHandleW(NULL);

    /* 4a. CreateActCtxW. */
    {
        struct ac_case {
            const char *name;
            int pass_null;
            ULONG cb;
            DWORD flags;
            LPCWSTR src;
            int use_res;
        };
        static const struct ac_case cases[] = {
            { "null",             1, 0u,                       0u,          NULL,                                0 },
            { "cb0",              0, 0u,                       0u,          NULL,                                0 },
            { "cb4",              0, 4u,                       0u,          NULL,                                0 },
            { "cb_empty",         0, (ULONG)sizeof(SW_ACTCTXW), 0u,         NULL,                                0 },
            { "bad_flags",        0, (ULONG)sizeof(SW_ACTCTXW), 0x80000000u, NULL,                               0 },
            { "missing_manifest", 0, (ULONG)sizeof(SW_ACTCTXW), 0u,         L"C:\\TitaniaNoSuchManifest7.xml",   0 },
            { "missing_res",      0, (ULONG)sizeof(SW_ACTCTXW), 0x88u,      NULL,                                1 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            snprintf(key, sizeof(key), "sxs.CreateActCtxW.%s", cases[i].name);
            if (!pCreateActCtx) { emit_missing(key); continue; }
            SW_ACTCTXW ac;
            memset(&ac, 0, sizeof(ac));
            ac.cbSize = cases[i].cb;
            ac.dwFlags = cases[i].flags;
            ac.lpSource = cases[i].src;
            if (cases[i].use_res) {
                ac.lpResourceName = (LPCWSTR)(uintptr_t)9999u;
                ac.hModule = self_mod;
            }
            HANDLE h = INVALID_HANDLE_VALUE;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                h = pCreateActCtx(cases[i].pass_null ? NULL : &ac);
                gle = GetLastError();
            SW_TRY_END();
            int ok = (h != INVALID_HANDLE_VALUE && h != NULL);
            if (ok && pRelActCtx) pRelActCtx(h);
            emit_w32_aux(key, _exc, _exc_code, ok, gle, "aux=-", 0);
            SW_TRY_DONE();
        }
    }

    /* 4b. QueryActCtxW: cls 0..8 x {0, ACTIVE, HMODULE} x {null, inv, hmod} x {null0, buf4, buf64}. */
    {
        static const DWORD qflags[3] = { 0u, 0x00000001u, 0x00000008u };
        static const char *const fnames[3] = { "0", "active", "hmod" };
        const char *hnames[3] = { "null", "inv", "hmod" };
        HANDLE hs[3] = { NULL, INVALID_HANDLE_VALUE, (HANDLE)self_mod };
        const char *bnames[3] = { "null0", "buf4", "buf64" };
        void *bptrs[3] = { NULL, buf, buf };
        SIZE_T blens[3] = { 0u, 4u, 64u };

        for (ULONG cls = 0; cls <= 8; cls++) {
            int var_sz = (cls != 1);
            for (int f = 0; f < 3; f++) {
                for (int h = 0; h < 3; h++) {
                    for (int b = 0; b < 3; b++) {
                        snprintf(key, sizeof(key), "sxs.QueryActCtxW.c%lu.f%s.%s.%s",
                                 (unsigned long)cls, fnames[f], hnames[h], bnames[b]);
                        if (!pQueryActCtx) { emit_missing(key); continue; }
                        SIZE_T wr = (SIZE_T)RL_SENTINEL;
                        DWORD gle = GLE_SENTINEL;
                        BOOL ok = FALSE;
                        if (b > 0) memset(buf, FILL_BYTE, blens[b]);
                        SW_TRY_BEGIN();
                            SetLastError(GLE_SENTINEL);
                            ok = pQueryActCtx(qflags[f], hs[h], NULL, cls, bptrs[b], blens[b], &wr);
                            gle = GetLastError();
                        SW_TRY_END();
                        int mut = (b > 0) ? buf_mutated(buf, blens[b], FILL_BYTE) : 0;
                        emit_w32(key, _exc, _exc_code, ok != FALSE, gle, (ULONG_PTR)wr, var_sz, mut);
                        SW_TRY_DONE();
                    }
                }
            }
        }
    }

    /* 4c. Unwind (x64 only): RtlLookupFunctionEntry, RtlAddFunctionTable, RtlDeleteFunctionTable. */
#if defined(_M_X64) || defined(__x86_64__)
    {
        typedef PVOID   (NTAPI *fn_RtlLookupFE)(ULONG64, PULONG64, PVOID);
        typedef BOOLEAN (NTAPI *fn_RtlAddFT)(SW_RUNTIME_FUNCTION *, DWORD, ULONG64);
        typedef BOOLEAN (NTAPI *fn_RtlDelFT)(SW_RUNTIME_FUNCTION *);

        fn_RtlLookupFE pLookupFE = (fn_RtlLookupFE)gpa("ntdll.dll", "RtlLookupFunctionEntry");
        fn_RtlAddFT    pAddFT    = (fn_RtlAddFT)gpa("ntdll.dll", "RtlAddFunctionTable");
        fn_RtlDelFT    pDelFT    = (fn_RtlDelFT)gpa("ntdll.dll", "RtlDeleteFunctionTable");

        volatile uint32_t stack_var = 0xCAFEBABEu;
        ULONG64 self_base = (ULONG64)(uintptr_t)self_mod;
        const char *pnames[5] = { "own_fn", "zero", "low_1000", "stack", "data_global" };
        ULONG64 pcs[5] = {
            (ULONG64)(uintptr_t)&probe_sxs_unwind_tp_sync,
            0ULL,
            0x1000ULL,
            (ULONG64)(uintptr_t)&stack_var,
            (ULONG64)(uintptr_t)&g_unwind_data_probe
        };

        for (int i = 0; i < 5; i++) {
            snprintf(key, sizeof(key), "unwind.RtlLookupFunctionEntry.%s", pnames[i]);
            if (!pLookupFE) { emit_missing(key); continue; }
            ULONG64 ib = 0xDEADBEEFCAFEBABEULL;
            PVOID fe = NULL;
            SW_TRY_BEGIN();
                fe = pLookupFE(pcs[i], &ib, NULL);
            SW_TRY_END();
            int ib_match = (ib == self_base) ? 1 : 0;
            const char *ibs = (ib == 0xDEADBEEFCAFEBABEULL) ? "UNCHANGED"
                            : (ib == 0ULL ? "0" : (ib_match ? "self" : "other"));
            snprintf(aux, sizeof(aux), "img=%s", ibs);
            emit_rc_aux(key, _exc, _exc_code, fe != NULL ? 1u : 0u, aux,
                        ib != 0xDEADBEEFCAFEBABEULL);
            SW_TRY_DONE();
        }

        void *dyn_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        ULONG64 dyn_base = (ULONG64)(uintptr_t)dyn_pg;
        SW_RUNTIME_FUNCTION rf;
        rf.BeginAddress = 0x10u;
        rf.EndAddress   = 0x40u;
        rf.UnwindData   = 0x100u;

        /* count=0 */
        snprintf(key, sizeof(key), "unwind.RtlAddFunctionTable.count0");
        if (!pAddFT) {
            emit_missing(key);
        } else {
            BOOLEAN ok = FALSE;
            SW_TRY_BEGIN();
                ok = pAddFT(&rf, 0u, dyn_base);
            SW_TRY_END();
            if (ok && pDelFT) pDelFT(&rf);
            emit_rc_aux(key, _exc, _exc_code, ok ? 1u : 0u, "aux=-", 0);
            SW_TRY_DONE();
        }

        /* valid 1-entry round-trip: add -> lookup hit -> delete -> lookup miss -> delete again */
        BOOLEAN added = FALSE;
        snprintf(key, sizeof(key), "unwind.RtlAddFunctionTable.valid_1");
        if (!pAddFT || !dyn_pg) {
            emit_missing(key);
        } else {
            SW_TRY_BEGIN();
                added = pAddFT(&rf, 1u, dyn_base);
            SW_TRY_END();
            emit_rc_aux(key, _exc, _exc_code, added ? 1u : 0u, "aux=-", 0);
            SW_TRY_DONE();
        }

        snprintf(key, sizeof(key), "unwind.RtlLookupFunctionEntry.dyn_hit");
        if (!pLookupFE || !dyn_pg) {
            emit_missing(key);
        } else {
            ULONG64 ib = 0;
            PVOID fe = NULL;
            SW_TRY_BEGIN();
                fe = pLookupFE(dyn_base + 0x20u, &ib, NULL);
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "img_match=%d", (ib == dyn_base) ? 1 : 0);
            emit_rc_aux(key, _exc, _exc_code, fe != NULL ? 1u : 0u, aux, 0);
            SW_TRY_DONE();
        }

        snprintf(key, sizeof(key), "unwind.RtlDeleteFunctionTable.valid_1");
        if (!pDelFT || !added) {
            emit_missing(key);
        } else {
            BOOLEAN ok = FALSE;
            SW_TRY_BEGIN();
                ok = pDelFT(&rf);
            SW_TRY_END();
            emit_rc_aux(key, _exc, _exc_code, ok ? 1u : 0u, "aux=-", 0);
            SW_TRY_DONE();
        }

        snprintf(key, sizeof(key), "unwind.RtlLookupFunctionEntry.dyn_after_del");
        if (!pLookupFE || !dyn_pg) {
            emit_missing(key);
        } else {
            ULONG64 ib = 0xDEADBEEFCAFEBABEULL;
            PVOID fe = NULL;
            SW_TRY_BEGIN();
                fe = pLookupFE(dyn_base + 0x20u, &ib, NULL);
            SW_TRY_END();
            emit_rc_aux(key, _exc, _exc_code, fe != NULL ? 1u : 0u, "aux=-", 0);
            SW_TRY_DONE();
        }

        snprintf(key, sizeof(key), "unwind.RtlDeleteFunctionTable.twice");
        if (!pDelFT) {
            emit_missing(key);
        } else {
            BOOLEAN ok = FALSE;
            SW_TRY_BEGIN();
                ok = pDelFT(&rf);
            SW_TRY_END();
            emit_rc_aux(key, _exc, _exc_code, ok ? 1u : 0u, "aux=-", 0);
            SW_TRY_DONE();
        }

        if (dyn_pg) VirtualFree(dyn_pg, 0, MEM_RELEASE);
    }
#endif

    /* 4d. NT Threadpool (ntdll): pool, min/max threads, cleanup group, work, timer, wait. */
    {
        PVOID pool = NULL;

        /* TpAllocPool: null_out, bad_reserved, valid */
        if (!pTpAllocPool) {
            emit_missing("tp.TpAllocPool.null_out");
            emit_missing("tp.TpAllocPool.bad_reserved");
            emit_missing("tp.TpAllocPool.valid");
        } else {
            NTSTATUS st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocPool(NULL, NULL);
            SW_TRY_END();
            emit_nt("tp.TpAllocPool.null_out", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            PVOID bad_p = NULL;
            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocPool(&bad_p, (PVOID)(uintptr_t)1u);
            SW_TRY_END();
            if (!_exc && st >= 0 && bad_p && pTpRelPool) pTpRelPool(bad_p);
            emit_nt("tp.TpAllocPool.bad_reserved", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocPool(&pool, NULL);
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "nonnull=%d", pool != NULL ? 1 : 0);
            emit_nt("tp.TpAllocPool.valid", _exc, _exc_code, st, aux, pool != NULL);
            SW_TRY_DONE();
        }

        /* TpSetPoolMinThreads & TpSetPoolMaxThreads on private pool */
        if (!pTpSetMin || !pool) {
            emit_missing("tp.TpSetPoolMinThreads.min0");
            emit_missing("tp.TpSetPoolMinThreads.min1");
            emit_missing("tp.TpSetPoolMinThreads.min0_reset");
        } else {
            static const DWORD mins[3] = { 0u, 1u, 0u };
            static const char *const mnames[3] = { "min0", "min1", "min0_reset" };
            for (int i = 0; i < 3; i++) {
                snprintf(key, sizeof(key), "tp.TpSetPoolMinThreads.%s", mnames[i]);
                NTSTATUS st = 0;
                SW_TRY_BEGIN();
                    st = pTpSetMin(pool, mins[i]);
                SW_TRY_END();
                emit_nt(key, _exc, _exc_code, st, "aux=-", 0);
                SW_TRY_DONE();
            }
        }

        if (!pTpSetMax || !pool) {
            emit_missing("tp.TpSetPoolMaxThreads.max2");
        } else {
            SW_TRY_BEGIN();
                pTpSetMax(pool, 2u);
            SW_TRY_END();
            emit_rc_aux("tp.TpSetPoolMaxThreads.max2", _exc, _exc_code, _exc ? 0u : 1u, "aux=-", 0);
            SW_TRY_DONE();
        }

        /* TpAllocCleanupGroup */
        if (!pTpAllocCG) {
            emit_missing("tp.TpAllocCleanupGroup.null_out");
            emit_missing("tp.TpAllocCleanupGroup.valid");
        } else {
            NTSTATUS st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocCG(NULL);
            SW_TRY_END();
            emit_nt("tp.TpAllocCleanupGroup.null_out", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            PVOID cg = NULL;
            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocCG(&cg);
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "nonnull=%d", cg != NULL ? 1 : 0);
            emit_nt("tp.TpAllocCleanupGroup.valid", _exc, _exc_code, st, aux, cg != NULL);
            if (!_exc && st >= 0 && cg) {
                if (pTpRelCGMem) pTpRelCGMem(cg, 1u, NULL);
                if (pTpRelCG) pTpRelCG(cg);
            }
            SW_TRY_DONE();
        }

        /* TpAllocWork + post/wait/release */
        if (!pTpAllocWork) {
            emit_missing("tp.TpAllocWork.null_out");
            emit_missing("tp.TpAllocWork.null_cb");
            emit_missing("tp.TpAllocWork.valid_post_wait");
        } else {
            NTSTATUS st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocWork(NULL, (PVOID)(uintptr_t)&tp_work_cb, NULL, NULL);
            SW_TRY_END();
            emit_nt("tp.TpAllocWork.null_out", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            PVOID wk = NULL;
            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocWork(&wk, NULL, NULL, NULL);
            SW_TRY_END();
            if (!_exc && st >= 0 && wk && pTpRelWork) pTpRelWork(wk);
            emit_nt("tp.TpAllocWork.null_cb", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            wk = NULL;
            static LONG ran = 0;
            ran = 0;
            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocWork(&wk, (PVOID)(uintptr_t)&tp_work_cb, (PVOID)&ran, NULL);
                if (st >= 0 && wk) {
                    if (pTpPostWork && pTpWaitWork) {
                        pTpPostWork(wk);
                        pTpWaitWork(wk, 0u);
                    }
                    if (pTpRelWork) pTpRelWork(wk);
                }
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "ran=%ld", (long)ran);
            emit_nt("tp.TpAllocWork.valid_post_wait", _exc, _exc_code, st, aux, ran != 0);
            SW_TRY_DONE();
        }

        /* TpAllocTimer */
        if (!pTpAllocTimer) {
            emit_missing("tp.TpAllocTimer.null_out");
            emit_missing("tp.TpAllocTimer.null_cb");
            emit_missing("tp.TpAllocTimer.valid");
        } else {
            NTSTATUS st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocTimer(NULL, (PVOID)(uintptr_t)&tp_timer_cb, NULL, NULL);
            SW_TRY_END();
            emit_nt("tp.TpAllocTimer.null_out", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            PVOID tm = NULL;
            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocTimer(&tm, NULL, NULL, NULL);
            SW_TRY_END();
            if (!_exc && st >= 0 && tm && pTpRelTimer) pTpRelTimer(tm);
            emit_nt("tp.TpAllocTimer.null_cb", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            tm = NULL;
            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocTimer(&tm, (PVOID)(uintptr_t)&tp_timer_cb, NULL, NULL);
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "nonnull=%d", tm != NULL ? 1 : 0);
            if (!_exc && st >= 0 && tm && pTpRelTimer) pTpRelTimer(tm);
            emit_nt("tp.TpAllocTimer.valid", _exc, _exc_code, st, aux, tm != NULL);
            SW_TRY_DONE();
        }

        /* TpAllocWait */
        if (!pTpAllocWait) {
            emit_missing("tp.TpAllocWait.null_out");
            emit_missing("tp.TpAllocWait.null_cb");
            emit_missing("tp.TpAllocWait.valid");
        } else {
            NTSTATUS st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocWait(NULL, (PVOID)(uintptr_t)&tp_wait_cb, NULL, NULL);
            SW_TRY_END();
            emit_nt("tp.TpAllocWait.null_out", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            PVOID wt = NULL;
            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocWait(&wt, NULL, NULL, NULL);
            SW_TRY_END();
            if (!_exc && st >= 0 && wt && pTpRelWait) pTpRelWait(wt);
            emit_nt("tp.TpAllocWait.null_cb", _exc, _exc_code, st, "aux=-", 0);
            SW_TRY_DONE();

            wt = NULL;
            st = 0;
            SW_TRY_BEGIN();
                st = pTpAllocWait(&wt, (PVOID)(uintptr_t)&tp_wait_cb, NULL, NULL);
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "nonnull=%d", wt != NULL ? 1 : 0);
            if (!_exc && st >= 0 && wt && pTpRelWait) pTpRelWait(wt);
            emit_nt("tp.TpAllocWait.valid", _exc, _exc_code, st, aux, wt != NULL);
            SW_TRY_DONE();
        }

        if (pool && pTpRelPool) pTpRelPool(pool);
    }

    /* 4e. SRWLock + SleepConditionVariableSRW + InitOnceExecuteOnce. */
    {
        if (pInitSRW && pTryExcl && pTryShr && pRelExcl && pRelShr) {
            PVOID srw = NULL;
            pInitSRW(&srw);

            BOOLEAN b1 = pTryExcl(&srw);
            emit_rc_aux("sync.SRWLock.try_excl_free", 0, 0, b1 ? 1u : 0u, "aux=-", 0);

            BOOLEAN b2 = pTryExcl(&srw);
            emit_rc_aux("sync.SRWLock.try_excl_held", 0, 0, b2 ? 1u : 0u, "aux=-", 0);

            BOOLEAN b3 = pTryShr(&srw);
            emit_rc_aux("sync.SRWLock.try_shared_while_excl", 0, 0, b3 ? 1u : 0u, "aux=-", 0);
            if (b1) pRelExcl(&srw);

            BOOLEAN b4 = pTryShr(&srw);
            emit_rc_aux("sync.SRWLock.try_shared_free", 0, 0, b4 ? 1u : 0u, "aux=-", 0);

            BOOLEAN b5 = pTryShr(&srw);
            emit_rc_aux("sync.SRWLock.try_shared_nested", 0, 0, b5 ? 1u : 0u, "aux=-", 0);

            BOOLEAN b6 = pTryExcl(&srw);
            emit_rc_aux("sync.SRWLock.try_excl_while_shared", 0, 0, b6 ? 1u : 0u, "aux=-", 0);
            if (b5) pRelShr(&srw);
            if (b4) pRelShr(&srw);
        } else {
            emit_missing("sync.SRWLock.try_excl_free");
            emit_missing("sync.SRWLock.try_excl_held");
            emit_missing("sync.SRWLock.try_shared_while_excl");
            emit_missing("sync.SRWLock.try_shared_free");
            emit_missing("sync.SRWLock.try_shared_nested");
            emit_missing("sync.SRWLock.try_excl_while_shared");
        }

        if (pInitSRW && pInitCV && pAcqExcl && pRelExcl && pAcqShr && pRelShr && pSleepCVSRW) {
            PVOID srw = NULL, cv = NULL;
            pInitSRW(&srw);
            pInitCV(&cv);

            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                pAcqExcl(&srw);
                SetLastError(GLE_SENTINEL);
                ok = pSleepCVSRW(&cv, &srw, 0u, 0u);
                gle = GetLastError();
                pRelExcl(&srw);
            SW_TRY_END();
            emit_w32_aux("sync.SleepConditionVariableSRW.excl_t0", _exc, _exc_code,
                         ok != FALSE, gle, "aux=-", 0);
            SW_TRY_DONE();

            ok = FALSE;
            gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                pAcqShr(&srw);
                SetLastError(GLE_SENTINEL);
                ok = pSleepCVSRW(&cv, &srw, 0u, 1u /* CONDITION_VARIABLE_LOCKMODE_SHARED */);
                gle = GetLastError();
                pRelShr(&srw);
            SW_TRY_END();
            emit_w32_aux("sync.SleepConditionVariableSRW.shared_t0", _exc, _exc_code,
                         ok != FALSE, gle, "aux=-", 0);
            SW_TRY_DONE();
        } else {
            emit_missing("sync.SleepConditionVariableSRW.excl_t0");
            emit_missing("sync.SleepConditionVariableSRW.shared_t0");
        }

        if (pIOExec && pIOBegin) {
            PVOID io = NULL;
            BOOL pend = FALSE, ok = FALSE;
            LPVOID ctx = NULL;
            DWORD gle = GLE_SENTINEL;

            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = pIOBegin(&io, 1u /* INIT_ONCE_CHECK_ONLY */, &pend, &ctx);
                gle = GetLastError();
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "pend=%d,ctx=0x%lx", pend ? 1 : 0, (unsigned long)(uintptr_t)ctx);
            emit_w32_aux("sync.InitOnce.check_before", _exc, _exc_code, ok != FALSE, gle, aux, 0);
            SW_TRY_DONE();

            ctx = NULL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = pIOExec(&io, (PVOID)(uintptr_t)&init_once_cb, (PVOID)(uintptr_t)1u, &ctx);
                gle = GetLastError();
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "ctx=0x%lx", (unsigned long)(uintptr_t)ctx);
            emit_w32_aux("sync.InitOnce.exec_fail", _exc, _exc_code, ok != FALSE, gle, aux, 0);
            SW_TRY_DONE();

            pend = FALSE; ctx = NULL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = pIOBegin(&io, 1u, &pend, &ctx);
                gle = GetLastError();
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "pend=%d,ctx=0x%lx", pend ? 1 : 0, (unsigned long)(uintptr_t)ctx);
            emit_w32_aux("sync.InitOnce.check_after_fail", _exc, _exc_code, ok != FALSE, gle, aux, 0);
            SW_TRY_DONE();

            ctx = NULL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = pIOExec(&io, (PVOID)(uintptr_t)&init_once_cb, (PVOID)(uintptr_t)2u, &ctx);
                gle = GetLastError();
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "ctx=0x%lx", (unsigned long)(uintptr_t)ctx);
            emit_w32_aux("sync.InitOnce.exec_ok", _exc, _exc_code, ok != FALSE, gle, aux, ctx != NULL);
            SW_TRY_DONE();

            ctx = NULL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = pIOExec(&io, (PVOID)(uintptr_t)&init_once_cb, (PVOID)(uintptr_t)1u, &ctx);
                gle = GetLastError();
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "ctx=0x%lx", (unsigned long)(uintptr_t)ctx);
            emit_w32_aux("sync.InitOnce.exec_again", _exc, _exc_code, ok != FALSE, gle, aux, ctx != NULL);
            SW_TRY_DONE();

            pend = TRUE; ctx = NULL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = pIOBegin(&io, 1u, &pend, &ctx);
                gle = GetLastError();
            SW_TRY_END();
            snprintf(aux, sizeof(aux), "pend=%d,ctx=0x%lx", pend ? 1 : 0, (unsigned long)(uintptr_t)ctx);
            emit_w32_aux("sync.InitOnce.check_after_ok", _exc, _exc_code, ok != FALSE, gle, aux, ctx != NULL);
            SW_TRY_DONE();
        } else {
            emit_missing("sync.InitOnce.check_before");
            emit_missing("sync.InitOnce.exec_fail");
            emit_missing("sync.InitOnce.check_after_fail");
            emit_missing("sync.InitOnce.exec_ok");
            emit_missing("sync.InitOnce.exec_again");
            emit_missing("sync.InitOnce.check_after_ok");
        }
    }
}

/* =========================================================================
 * Section 5: Path / Env / FormatMessage / Time (kernel32, kernelbase)
 * ========================================================================= */
static void probe_path_env_fmt_time(void)
{
    typedef HRESULT (WINAPI *fn_PathCchCanonEx)(PWSTR, size_t, PCWSTR, ULONG);
    typedef HRESULT (WINAPI *fn_PathCchCombEx)(PWSTR, size_t, PCWSTR, PCWSTR, ULONG);

    fn_PathCchCanonEx pCanonEx = (fn_PathCchCanonEx)gpa("api-ms-win-core-path-l1-1-0.dll", "PathCchCanonicalizeEx");
    if (!pCanonEx)    pCanonEx = (fn_PathCchCanonEx)gpa("kernelbase.dll", "PathCchCanonicalizeEx");
    fn_PathCchCombEx  pCombEx  = (fn_PathCchCombEx)gpa("api-ms-win-core-path-l1-1-0.dll", "PathCchCombineEx");
    if (!pCombEx)     pCombEx  = (fn_PathCchCombEx)gpa("kernelbase.dll", "PathCchCombineEx");

    static WCHAR wbuf[512];
    static WCHAR long_in[320];
    char key[128];
    char aux[96];

    /* 5a. GetFullPathNameW. */
    {
        struct gfp_case {
            const char *name;
            LPCWSTR path;
            DWORD nbuf;
            int use_buf;
            int var_len;
            LPCWSTR expect;
        };
        static const struct gfp_case cases[] = {
            { "null",           NULL,                  64u,  1, 0, NULL },
            { "empty",          L"",                   64u,  1, 0, NULL },
            { "dot_null0",      L".",                  0u,   0, 1, NULL },
            { "dot_buf2",       L".",                  2u,   1, 1, NULL },
            { "dot_buf260",     L".",                  260u, 1, 1, NULL },
            { "rel_null0",      L"C:\\a\\..\\b",       0u,   0, 0, NULL },
            { "rel_buf2",       L"C:\\a\\..\\b",       2u,   1, 0, NULL },
            { "rel_buf64",      L"C:\\a\\..\\b",       64u,  1, 0, L"C:\\b" },
            { "ext_null0",      L"\\\\?\\C:\\a\\..\\b", 0u,  0, 0, NULL },
            { "ext_buf2",       L"\\\\?\\C:\\a\\..\\b", 2u,  1, 0, NULL },
            { "ext_buf64",      L"\\\\?\\C:\\a\\..\\b", 64u, 1, 0, L"\\\\?\\C:\\a\\..\\b" },
            { "root_clamp",     L"C:\\..\\..\\x",      64u,  1, 0, L"C:\\x" },
            { "trailing_slash", L"C:\\a\\b\\",         64u,  1, 0, L"C:\\a\\b\\" }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            snprintf(key, sizeof(key), "path.GetFullPathNameW.%s", cases[i].name);
            DWORD r = 0, gle = GLE_SENTINEL;
            LPWSTR fp = (LPWSTR)(uintptr_t)0xDEADBEEFu;
            if (cases[i].use_buf) memset(wbuf, FILL_BYTE, cases[i].nbuf * sizeof(WCHAR));
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = GetFullPathNameW(cases[i].path, cases[i].nbuf,
                                     cases[i].use_buf ? wbuf : NULL,
                                     cases[i].use_buf ? &fp : NULL);
                gle = GetLastError();
            SW_TRY_END();
            int mut = cases[i].use_buf ? buf_mutated(wbuf, cases[i].nbuf * sizeof(WCHAR), FILL_BYTE) : 0;
            if (!_exc && cases[i].expect && r > 0 && r < cases[i].nbuf) {
                int fp_off = (!fp) ? -1
                           : (fp >= wbuf && fp <= wbuf + r) ? (int)(fp - wbuf) : -2;
                snprintf(aux, sizeof(aux), "len=%lu,match=%d,fpoff=%d",
                         (unsigned long)r, wcscmp(wbuf, cases[i].expect) == 0 ? 1 : 0, fp_off);
                emit_w32_aux(key, _exc, _exc_code, r > 0, gle, aux, mut);
            } else {
                emit_w32(key, _exc, _exc_code, r > 0, gle, (ULONG_PTR)r, cases[i].var_len, mut);
            }
            SW_TRY_DONE();
        }
    }

    /* 5b. PathCchCanonicalizeEx & PathCchCombineEx. */
    {
        /* Build deterministic 290-char path: C:\aaa...\b */
        long_in[0] = L'C'; long_in[1] = L':'; long_in[2] = L'\\';
        for (int i = 3; i < 285; i++) long_in[i] = (i % 50 == 0) ? L'\\' : L'a';
        long_in[285] = L'\\'; long_in[286] = L'b'; long_in[287] = 0;

        struct pcc_case {
            const char *name;
            int use_buf;
            size_t cch;
            LPCWSTR in_path;
            ULONG flags;
            LPCWSTR expect;
        };
        const struct pcc_case ccases[] = {
            { "null_out",       0, 64u,  L"C:\\a\\..\\b",   0u, NULL },
            { "zero_cch",       1, 0u,   L"C:\\a\\..\\b",   0u, NULL },
            { "null_in",        1, 64u,  NULL,              0u, NULL },
            { "collapse",       1, 64u,  L"C:\\a\\..\\b",   0u, L"C:\\b" },
            { "root_clamp",     1, 64u,  L"C:\\..\\..\\b",  0u, L"C:\\b" },
            { "dots",           1, 64u,  L"C:\\a\\.\\b\\.", 0u, L"C:\\a\\b" },
            { "too_small",      1, 4u,   L"C:\\a\\..\\b",   0u, NULL },
            { "exact_fit",      1, 5u,   L"C:\\a\\..\\b",   0u, L"C:\\b" },
            { "allow_long",     1, 64u,  L"C:\\a\\..\\b",   1u, L"C:\\b" },
            { "long300_noflag", 1, 512u, long_in,           0u, NULL },
            { "long300_allow",  1, 512u, long_in,           1u, NULL }
        };
        for (size_t i = 0; i < sizeof(ccases) / sizeof(ccases[0]); i++) {
            snprintf(key, sizeof(key), "path.PathCchCanonicalizeEx.%s", ccases[i].name);
            if (!pCanonEx) { emit_missing(key); continue; }
            HRESULT hr = E_FAIL;
            if (ccases[i].use_buf && ccases[i].cch > 0) {
                memset(wbuf, FILL_BYTE, ccases[i].cch * sizeof(WCHAR));
            }
            SW_TRY_BEGIN();
                hr = pCanonEx(ccases[i].use_buf ? wbuf : NULL, ccases[i].cch,
                              ccases[i].in_path, ccases[i].flags);
            SW_TRY_END();
            int mut = (ccases[i].use_buf && ccases[i].cch > 0)
                      ? buf_mutated(wbuf, ccases[i].cch * sizeof(WCHAR), FILL_BYTE) : 0;
            if (!_exc && hr >= 0 && ccases[i].use_buf && ccases[i].cch > 0) {
                if (ccases[i].expect) {
                    snprintf(aux, sizeof(aux), "len=%lu,match=%d",
                             (unsigned long)wcslen(wbuf),
                             wcscmp(wbuf, ccases[i].expect) == 0 ? 1 : 0);
                } else {
                    int ext_pfx = (wcsncmp(wbuf, L"\\\\?\\", 4) == 0) ? 1 : 0;
                    snprintf(aux, sizeof(aux), "len=%lu,ext=%d",
                             (unsigned long)wcslen(wbuf), ext_pfx);
                }
            } else {
                snprintf(aux, sizeof(aux), "aux=-");
            }
            emit_hr_aux(key, _exc, _exc_code, hr, aux, mut);
            SW_TRY_DONE();
        }

        struct pcmb_case {
            const char *name;
            int use_buf;
            size_t cch;
            LPCWSTR p1;
            LPCWSTR p2;
            ULONG flags;
            LPCWSTR expect;
        };
        static const struct pcmb_case mcases[] = {
            { "null_out",   0, 64u, L"C:\\a",    L"b",     0u, NULL },
            { "zero_cch",   1, 0u,  L"C:\\a",    L"b",     0u, NULL },
            { "both_null",  1, 64u, NULL,        NULL,     0u, L"" },
            { "null_in",    1, 64u, NULL,        L"b",     0u, L"b" },
            { "null_more",  1, 64u, L"C:\\a",    NULL,     0u, L"C:\\a" },
            { "basic",      1, 64u, L"C:\\a",    L"b\\c",  0u, L"C:\\a\\b\\c" },
            { "dotdot",     1, 64u, L"C:\\a\\x", L"..\\b", 0u, L"C:\\a\\b" },
            { "root_more",  1, 64u, L"C:\\a\\x", L"\\b",   0u, L"C:\\b" },
            { "abs_more",   1, 64u, L"C:\\a",    L"D:\\b", 0u, L"D:\\b" },
            { "too_small",  1, 4u,  L"C:\\a",    L"b",     0u, NULL },
            { "exact_fit",  1, 7u,  L"C:\\a",    L"b",     0u, L"C:\\a\\b" },
            { "allow_long", 1, 64u, L"C:\\a",    L"..\\b", 1u, L"C:\\b" }
        };
        for (size_t i = 0; i < sizeof(mcases) / sizeof(mcases[0]); i++) {
            snprintf(key, sizeof(key), "path.PathCchCombineEx.%s", mcases[i].name);
            if (!pCombEx) { emit_missing(key); continue; }
            HRESULT hr = E_FAIL;
            if (mcases[i].use_buf && mcases[i].cch > 0) {
                memset(wbuf, FILL_BYTE, mcases[i].cch * sizeof(WCHAR));
            }
            SW_TRY_BEGIN();
                hr = pCombEx(mcases[i].use_buf ? wbuf : NULL, mcases[i].cch,
                             mcases[i].p1, mcases[i].p2, mcases[i].flags);
            SW_TRY_END();
            int mut = (mcases[i].use_buf && mcases[i].cch > 0)
                      ? buf_mutated(wbuf, mcases[i].cch * sizeof(WCHAR), FILL_BYTE) : 0;
            if (!_exc && hr >= 0 && mcases[i].expect) {
                snprintf(aux, sizeof(aux), "len=%lu,match=%d",
                         (unsigned long)wcslen(wbuf),
                         wcscmp(wbuf, mcases[i].expect) == 0 ? 1 : 0);
            } else {
                snprintf(aux, sizeof(aux), "aux=-");
            }
            emit_hr_aux(key, _exc, _exc_code, hr, aux, mut);
            SW_TRY_DONE();
        }
    }

    /* 5c. GetEnvironmentVariableW & ExpandEnvironmentStringsW (private vars cleaned up). */
    {
        SetEnvironmentVariableW(L"TT_SWEEP7_V", L"abcde");
        SetEnvironmentVariableW(L"TT_SWEEP7_EMPTY", L"");
        SetEnvironmentVariableW(L"TT_SWEEP7_UNSET", NULL);

        struct gev_case {
            const char *name;
            LPCWSTR var;
            int use_buf;
            DWORD nbuf;
            LPCWSTR expect;
        };
        static const struct gev_case gcases[] = {
            { "missing_null0", L"TT_SWEEP7_UNSET", 0, 0u,  NULL },
            { "missing_buf64", L"TT_SWEEP7_UNSET", 1, 64u, NULL },
            { "empty_null0",   L"TT_SWEEP7_EMPTY", 0, 0u,  NULL },
            { "empty_buf64",   L"TT_SWEEP7_EMPTY", 1, 64u, L"" },
            { "val_null0",     L"TT_SWEEP7_V",     0, 0u,  NULL },
            { "val_buf2",      L"TT_SWEEP7_V",     1, 2u,  NULL },
            { "val_buf5",      L"TT_SWEEP7_V",     1, 5u,  NULL },
            { "val_buf6",      L"TT_SWEEP7_V",     1, 6u,  L"abcde" },
            { "val_buf64",     L"TT_SWEEP7_V",     1, 64u, L"abcde" },
            { "empty_name",    L"",                1, 64u, NULL }
        };
        for (size_t i = 0; i < sizeof(gcases) / sizeof(gcases[0]); i++) {
            snprintf(key, sizeof(key), "env.GetEnvironmentVariableW.%s", gcases[i].name);
            DWORD r = 0, gle = GLE_SENTINEL;
            if (gcases[i].use_buf) memset(wbuf, FILL_BYTE, gcases[i].nbuf * sizeof(WCHAR));
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = GetEnvironmentVariableW(gcases[i].var, gcases[i].use_buf ? wbuf : NULL,
                                            gcases[i].nbuf);
                gle = GetLastError();
            SW_TRY_END();
            int mut = gcases[i].use_buf ? buf_mutated(wbuf, gcases[i].nbuf * sizeof(WCHAR), FILL_BYTE) : 0;
            if (!_exc && gcases[i].expect && r < gcases[i].nbuf) {
                snprintf(aux, sizeof(aux), "len=%lu,match=%d",
                         (unsigned long)r, wcscmp(wbuf, gcases[i].expect) == 0 ? 1 : 0);
                emit_w32_aux(key, _exc, _exc_code, (r > 0 || gcases[i].expect[0] == 0), gle, aux, mut);
            } else {
                emit_w32(key, _exc, _exc_code, r > 0, gle, (ULONG_PTR)r, 0, mut);
            }
            SW_TRY_DONE();
        }

        struct ees_case {
            const char *name;
            LPCWSTR src;
            int use_buf;
            DWORD nbuf;
            LPCWSTR expect;
        };
        static const struct ees_case ecases[] = {
            { "var_null0",    L"%TT_SWEEP7_V%",                     0, 0u,  NULL },
            { "var_buf2",     L"%TT_SWEEP7_V%",                     1, 2u,  NULL },
            { "var_buf5",     L"%TT_SWEEP7_V%",                     1, 5u,  NULL },
            { "var_buf6",     L"%TT_SWEEP7_V%",                     1, 6u,  L"abcde" },
            { "var_buf64",    L"%TT_SWEEP7_V%",                     1, 64u, L"abcde" },
            { "unset_buf64",  L"x%UNSET_SWEEP7%y",                  1, 64u, L"x%UNSET_SWEEP7%y" },
            { "mixed_buf64",  L"[%TT_SWEEP7_V%:%UNSET_SWEEP7%]",    1, 64u, L"[abcde:%UNSET_SWEEP7%]" },
            { "empty_str",    L"",                                  1, 64u, L"" },
            { "unclosed_pct", L"%TT_SWEEP7_V",                      1, 64u, L"%TT_SWEEP7_V" }
        };
        for (size_t i = 0; i < sizeof(ecases) / sizeof(ecases[0]); i++) {
            snprintf(key, sizeof(key), "env.ExpandEnvironmentStringsW.%s", ecases[i].name);
            DWORD r = 0, gle = GLE_SENTINEL;
            if (ecases[i].use_buf) memset(wbuf, FILL_BYTE, ecases[i].nbuf * sizeof(WCHAR));
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = ExpandEnvironmentStringsW(ecases[i].src, ecases[i].use_buf ? wbuf : NULL,
                                              ecases[i].nbuf);
                gle = GetLastError();
            SW_TRY_END();
            int mut = ecases[i].use_buf ? buf_mutated(wbuf, ecases[i].nbuf * sizeof(WCHAR), FILL_BYTE) : 0;
            if (!_exc && ecases[i].expect && r > 0 && r <= ecases[i].nbuf) {
                snprintf(aux, sizeof(aux), "len=%lu,match=%d",
                         (unsigned long)r, wcscmp(wbuf, ecases[i].expect) == 0 ? 1 : 0);
                emit_w32_aux(key, _exc, _exc_code, r > 0, gle, aux, mut);
            } else {
                emit_w32(key, _exc, _exc_code, r > 0, gle, (ULONG_PTR)r, 0, mut);
            }
            SW_TRY_DONE();
        }

        SetEnvironmentVariableW(L"TT_SWEEP7_V", NULL);
        SetEnvironmentVariableW(L"TT_SWEEP7_EMPTY", NULL);
    }

    /* 5d. FormatMessageW: FROM_SYSTEM (bucket >0 length, never locale text) + FROM_STRING + invalid flags. */
    {
        static const DWORD codes[8] = { 0u, 1u, 2u, 5u, 6u, 87u, 122u, 0xDEAD1234u };
        static const char *const cnames[8] = { "0", "1", "2", "5", "6", "87", "122", "dead1234" };
        const char *bnames[3] = { "null0", "buf2", "buf256" };
        LPWSTR bptrs[3] = { NULL, wbuf, wbuf };
        DWORD blens[3] = { 0u, 2u, 256u };

        for (size_t c = 0; c < 8; c++) {
            for (int b = 0; b < 3; b++) {
                snprintf(key, sizeof(key), "fmt.FormatMessageW.sys.%s.%s", cnames[c], bnames[b]);
                DWORD r = 0, gle = GLE_SENTINEL;
                if (b > 0) memset(wbuf, FILL_BYTE, blens[b] * sizeof(WCHAR));
                SW_TRY_BEGIN();
                    SetLastError(GLE_SENTINEL);
                    r = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                       NULL, codes[c], 0u, bptrs[b], blens[b], NULL);
                    gle = GetLastError();
                SW_TRY_END();
                int mut = (b > 0) ? buf_mutated(wbuf, blens[b] * sizeof(WCHAR), FILL_BYTE) : 0;
                emit_w32(key, _exc, _exc_code, r > 0, gle, (ULONG_PTR)r, 1, mut);
                SW_TRY_DONE();
            }
        }

        /* FROM_STRING with %1!u! and %1!s!:%2!04X! (exact deterministic strings) */
        {
            DWORD_PTR args1[2] = { (DWORD_PTR)42u, 0 };
            DWORD r = 0, gle = GLE_SENTINEL;
            memset(wbuf, FILL_BYTE, 64 * sizeof(WCHAR));
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY,
                                   L"val=%1!u!", 0u, 0u, wbuf, 64u, (va_list *)(void *)args1);
                gle = GetLastError();
            SW_TRY_END();
            int mut = buf_mutated(wbuf, 64 * sizeof(WCHAR), FILL_BYTE);
            snprintf(aux, sizeof(aux), "len=%lu,match=%d", (unsigned long)r,
                     (!_exc && r > 0 && wcscmp(wbuf, L"val=42") == 0) ? 1 : 0);
            emit_w32_aux("fmt.FormatMessageW.str.arg_u", _exc, _exc_code, r > 0, gle, aux, mut);
            SW_TRY_DONE();

            DWORD_PTR args2[2] = { (DWORD_PTR)L"ok", (DWORD_PTR)0xABu };
            r = 0; gle = GLE_SENTINEL;
            memset(wbuf, FILL_BYTE, 64 * sizeof(WCHAR));
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = FormatMessageW(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY,
                                   L"%1!s!:%2!04X!", 0u, 0u, wbuf, 64u, (va_list *)(void *)args2);
                gle = GetLastError();
            SW_TRY_END();
            int mut = buf_mutated(wbuf, 64 * sizeof(WCHAR), FILL_BYTE);
            snprintf(aux, sizeof(aux), "len=%lu,match=%d", (unsigned long)r,
                     (!_exc && r > 0 && wcscmp(wbuf, L"ok:00AB") == 0) ? 1 : 0);
            emit_w32_aux("fmt.FormatMessageW.str.arg_s_hex", _exc, _exc_code, r > 0, gle, aux, mut);
            SW_TRY_DONE();
        }

        struct fm_case {
            const char *name;
            DWORD flags;
            LPCVOID src;
            DWORD id;
            int use_buf;
            DWORD nbuf;
            LPCWSTR expect;
        };
        static const struct fm_case fcases[] = {
            { "ignore_ins",  FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"raw=%1!u!", 0u, 1, 64u, L"raw=%1!u!" },
            { "null0",       FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"abc",       0u, 0, 0u,  NULL },
            { "short",       FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS, L"abcdef",    0u, 1, 3u,  NULL },
            { "flags0",      0u,                                                         NULL,         0u, 1, 64u, NULL },
            { "sys_and_str", FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
                                                                                         L"hi",        1u, 1, 64u, NULL },
            { "hmod_null",   FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,        1u, 1, 64u, NULL },
            { "alloc_null",  FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_IGNORE_INSERTS,
                                                                                         L"hi",        0u, 0, 0u,  NULL }
        };
        for (size_t i = 0; i < sizeof(fcases) / sizeof(fcases[0]); i++) {
            snprintf(key, sizeof(key), "fmt.FormatMessageW.str.%s", fcases[i].name);
            DWORD r = 0, gle = GLE_SENTINEL;
            if (fcases[i].use_buf) memset(wbuf, FILL_BYTE, fcases[i].nbuf * sizeof(WCHAR));
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = FormatMessageW(fcases[i].flags, fcases[i].src, fcases[i].id, 0u,
                                   fcases[i].use_buf ? wbuf : NULL, fcases[i].nbuf, NULL);
                gle = GetLastError();
            SW_TRY_END();
            int mut = fcases[i].use_buf ? buf_mutated(wbuf, fcases[i].nbuf * sizeof(WCHAR), FILL_BYTE) : 0;
            if (!_exc && fcases[i].expect && r > 0 && r < fcases[i].nbuf) {
                snprintf(aux, sizeof(aux), "len=%lu,match=%d",
                         (unsigned long)r, wcscmp(wbuf, fcases[i].expect) == 0 ? 1 : 0);
                emit_w32_aux(key, _exc, _exc_code, r > 0, gle, aux, mut);
            } else {
                emit_w32(key, _exc, _exc_code, r > 0, gle, (ULONG_PTR)r, 0, mut);
            }
            SW_TRY_DONE();
        }

        /* ALLOCATE_BUFFER valid -> immediately LocalFree */
        {
            LPWSTR ap = NULL;
            DWORD r = 0, gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                r = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_STRING |
                                   FORMAT_MESSAGE_IGNORE_INSERTS,
                                   L"hi", 0u, 0u, (LPWSTR)&ap, 0u, NULL);
                gle = GetLastError();
            SW_TRY_END();
            int alloc_ok = (ap != NULL) ? 1 : 0;
            int match = (!_exc && ap && wcscmp(ap, L"hi") == 0) ? 1 : 0;
            if (ap) LocalFree(ap);
            snprintf(aux, sizeof(aux), "len=%lu,match=%d", (unsigned long)r, match);
            emit_w32_aux("fmt.FormatMessageW.str.alloc_valid", _exc, _exc_code, r > 0, gle, aux, alloc_ok);
            SW_TRY_DONE();
        }
    }

    /* 5e. SystemTimeToFileTime & FileTimeToSystemTime edge/invalid date matrix. */
    {
        struct st_case { const char *name; SYSTEMTIME st; };
        static const struct st_case st_cases[] = {
            { "y1600",       { 1600,  12, 0,  31, 23, 59, 59, 999 } },
            { "y1601_min",   { 1601,  1,  0,  1,  0,  0,  0,  0   } },
            { "y1970_epoch", { 1970,  1,  0,  1,  0,  0,  0,  0   } },
            { "y2024_feb29", { 2024,  2,  0,  29, 12, 0,  0,  0   } },
            { "y2023_feb29", { 2023,  2,  0,  29, 12, 0,  0,  0   } },
            { "y2000_feb29", { 2000,  2,  0,  29, 0,  0,  0,  0   } },
            { "y1900_feb29", { 1900,  2,  0,  29, 0,  0,  0,  0   } },
            { "y30827_max",  { 30827, 12, 0,  31, 23, 59, 59, 999 } },
            { "y30828_over", { 30828, 1,  0,  1,  0,  0,  0,  0   } },
            { "m0",          { 2024,  0,  0,  1,  0,  0,  0,  0   } },
            { "m13",         { 2024,  13, 0,  1,  0,  0,  0,  0   } },
            { "d0",          { 2024,  1,  0,  0,  0,  0,  0,  0   } },
            { "d32",         { 2024,  1,  0,  32, 0,  0,  0,  0   } },
            { "apr31",       { 2024,  4,  0,  31, 0,  0,  0,  0   } },
            { "h24",         { 2024,  1,  0,  1,  24, 0,  0,  0   } },
            { "min60",       { 2024,  1,  0,  1,  0,  60, 0,  0   } },
            { "sec60",       { 2024,  1,  0,  1,  0,  0,  60, 0   } },
            { "ms1000",      { 2024,  1,  0,  1,  0,  0,  0,  1000 } },
            { "dow_ignored", { 2024,  1,  99, 1,  0,  0,  0,  0   } }
        };
        for (size_t i = 0; i < sizeof(st_cases) / sizeof(st_cases[0]); i++) {
            snprintf(key, sizeof(key), "time.SystemTimeToFileTime.%s", st_cases[i].name);
            FILETIME ft;
            memset(&ft, FILL_BYTE, sizeof(ft));
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = SystemTimeToFileTime(&st_cases[i].st, &ft);
                gle = GetLastError();
            SW_TRY_END();
            int mut = buf_mutated(&ft, sizeof(ft), FILL_BYTE);
            if (!_exc && ok) {
                snprintf(aux, sizeof(aux), "ft=0x%08lx%08lx",
                         (unsigned long)ft.dwHighDateTime, (unsigned long)ft.dwLowDateTime);
            } else {
                snprintf(aux, sizeof(aux), "ft=UNCHANGED");
            }
            emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, aux, mut);
            SW_TRY_DONE();
        }

        struct ft_case { const char *name; DWORD hi; DWORD lo; };
        static const struct ft_case ft_cases[] = {
            { "zero",        0x00000000u, 0x00000000u },
            { "epoch1970",   0x019DB1DEu, 0xD53E8000u },
            { "leap2024",    0x01DA6B07u, 0x47686000u },
            { "sub_ms_9999", 0x00000000u, 0x0000270Fu },
            { "max_pos",     0x7FFFFFFFu, 0xFFFFFFFFu },
            { "min_neg",     0x80000000u, 0x00000000u },
            { "all_ones",    0xFFFFFFFFu, 0xFFFFFFFFu }
        };
        for (size_t i = 0; i < sizeof(ft_cases) / sizeof(ft_cases[0]); i++) {
            snprintf(key, sizeof(key), "time.FileTimeToSystemTime.%s", ft_cases[i].name);
            FILETIME ft;
            ft.dwHighDateTime = ft_cases[i].hi;
            ft.dwLowDateTime  = ft_cases[i].lo;
            SYSTEMTIME st;
            memset(&st, FILL_BYTE, sizeof(st));
            BOOL ok = FALSE;
            DWORD gle = GLE_SENTINEL;
            SW_TRY_BEGIN();
                SetLastError(GLE_SENTINEL);
                ok = FileTimeToSystemTime(&ft, &st);
                gle = GetLastError();
            SW_TRY_END();
            int mut = buf_mutated(&st, sizeof(st), FILL_BYTE);
            if (!_exc && ok) {
                snprintf(aux, sizeof(aux), "st=%u-%02u-%02u/%u/%02u:%02u:%02u.%03u",
                         (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
                         (unsigned)st.wDayOfWeek, (unsigned)st.wHour, (unsigned)st.wMinute,
                         (unsigned)st.wSecond, (unsigned)st.wMilliseconds);
            } else {
                snprintf(aux, sizeof(aux), "st=UNCHANGED");
            }
            emit_w32_aux(key, _exc, _exc_code, ok != FALSE, gle, aux, mut);
            SW_TRY_DONE();
        }
    }
}

int main(void)
{
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep_veh);
#endif
    disable_dangerous_privileges();

    /* Create disposable temp file & named pipe handles (cleaned up before exit). */
    WCHAR tmp_dir[MAX_PATH];
    WCHAR tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    if (tl > 0 && tmp_dir[tl - 1] == L'\\') tmp_dir[tl - 1] = 0;
    swprintf(tmp_file, MAX_PATH, L"%ls\\tt_sweep7_tmp_%lu.txt",
             tmp_dir, (unsigned long)GetCurrentProcessId());
    int created_tmp = 0;
    {
        HANDLE hw = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        if (hw != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hw, "sweep7", 6, &w, NULL);
            CloseHandle(hw);
            created_tmp = 1;
        }
    }
    HANDLE h_file = CreateFileW(tmp_file, GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    WCHAR pipe_name[128];
    swprintf(pipe_name, sizeof(pipe_name) / sizeof(pipe_name[0]),
             L"\\\\.\\pipe\\tt_sweep7_pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE h_pipe = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT,
                                     1, 4096, 4096, 0, NULL);
    HANDLE h_bad = (HANDLE)(uintptr_t)0xdeadbeefULL;

    printf("# sweep7_oracle arch=%s ptr=%zu\n",
           sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    probe_winsta_hooks_kbd_clip(h_bad);
    probe_input_hid_audio(h_bad, h_file);
    probe_console(h_bad, h_file, h_pipe);
    probe_sxs_unwind_tp_sync();
    probe_path_env_fmt_time();

    if (h_pipe != INVALID_HANDLE_VALUE) CloseHandle(h_pipe);
    if (h_file != INVALID_HANDLE_VALUE) CloseHandle(h_file);
    if (created_tmp) DeleteFileW(tmp_file);
    fflush(stdout);
    return 0;
}
