/*
 * state_oracle.c - Blueprint #7: Windows 11 system-state snapshot diff oracle (oracle-TSV v2, suite=state).
 *
 * Dumps include-listed system state as shape (present / type / size class) and, only where Windows defines the
 * value, the value itself. No machine names, users, SIDs, serials, MACs, times, addresses or hardware counts:
 * host values are reduced to invariants (eq=1 against the documented API that must agree, nonzero=1, buckets).
 *   state.reg       registry allowlist (CurrentVersion, Session Manager, Nls, ProductOptions, services, HKCR,
 *                   Fonts, Time Zones, HKCU\Control Panel)
 *   state.objns     object namespace (\, \KnownDlls[32], \GLOBAL??, \??\ links, \Device, \BaseNamedObjects,
 *                   \ObjectTypes, the session's named-object directory)
 *   state.kuser     KUSER_SHARED_DATA OS-defined fields at 0x7FFE0000
 *   state.peb       TEB/PEB structural invariants (KernelCallbackTable before/after user32)
 *   state.infoclass NtQuery{System,InformationProcess,InformationThread,Object,VirtualMemory} class sweeps.
 *                   sweep25 already logs QSI/QIP/QIT at sizes {0,4,64,4096}; this adds size 1, a buffer grown
 *                   to fit, and for fixed-size classes the exact need with need-1 / need+16.
 *   state.ui_wmi    GetSystemMetrics (non-screen), GetSysColor[Brush], WMI class schemas (no instances)
 * Row: key \t status \t ret \t err \t detail. Static imports: kernel32 + CRT only; every check runs under its own
 * SEH guard (MSVC __try, MinGW unhandled-exception filter + __builtin_longjmp): "<check>.exc  EXC:<code>".
 * Build: cl /nologo /O2 /std:c11 state_oracle.c  |  {x86_64,i686}-w64-mingw32-gcc -O2 -Wall -Wextra -std=c11
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

typedef LONG NTS;
#define NT_OK(s) ((NTS)(s) >= 0)
#define CNT(a) (sizeof(a) / sizeof((a)[0]))

static OSVERSIONINFOEXW g_vi;
static WCHAR g_windir[MAX_PATH];
static int g_kct_before = -1;   /* PEB KernelCallbackTable != NULL at entry, before anything loads user32 */

static void *sym(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void out(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
}

/* n WCHARs -> printable ASCII (others '?', NUL '|' for MULTI_SZ), at most cap-1 chars */
static const char *w2a(const WCHAR *s, size_t n, char *buf, size_t cap)
{
    size_t i;
    for (i = 0; i < n && i + 1 < cap; i++)
        buf[i] = !s[i] ? '|' : (s[i] >= 0x20 && s[i] < 0x7F && s[i] != '\t') ? (char)s[i] : '?';
    buf[i] = 0;
    return buf;
}

/* ---- per-check exception guard ---- */
#ifdef _MSC_VER
static void guard(const char *name, void (*fn)(void *), void *ctx)
{
    __try {
        fn(ctx);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out("%s.exc\tEXC:%08lX\t-\t-\t-", name, (unsigned long)GetExceptionCode());
    }
}
#else
static void *g_jb[5];
static volatile LONG g_armed;
static volatile DWORD g_code;

/* top-level filter, not a VEH: exceptions a DLL raises and handles itself (RPC, probing) never reach it */
static LONG WINAPI guard_filter(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_armed && c != EXCEPTION_STACK_OVERFLOW) {
        g_armed = 0;
        g_code = c;
        __builtin_longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void guard(const char *name, void (*fn)(void *), void *ctx)
{
#ifdef _M_IX86
    void *volatile saved_seh = NULL;
    __asm__ __volatile__("movl %%fs:0, %0" : "=r"(saved_seh));
#elif defined(__i386__)
    void *volatile saved_seh = NULL;
    __asm__ __volatile__("movl %%fs:0, %0" : "=r"(saved_seh));
#endif
    if (__builtin_setjmp(g_jb) == 0) {
        g_armed = 1;
        fn(ctx);
        g_armed = 0;
    } else {
#if defined(_M_IX86) || defined(__i386__)
        __asm__ __volatile__("movl %0, %%fs:0" : : "r"(saved_seh) : "memory");
#endif
        out("%s.exc\tEXC:%08lX\t-\t-\t-", name, (unsigned long)g_code);
    }
}
#endif

static const char *bucket(DWORD n)
{
    return n == 0 ? "0" : n < 10 ? "<10" : n < 100 ? "<100" : ">=100";
}

/* =========================================================================================================
 * state.reg
 * ========================================================================================================= */
typedef LONG (WINAPI *RegOpenKeyExW_t)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LONG (WINAPI *RegQueryValueExW_t)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG (WINAPI *RegQueryInfoKeyW_t)(HKEY, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD,
                                          LPDWORD, LPDWORD, LPDWORD, PFILETIME);
typedef LONG (WINAPI *RegCloseKey_t)(HKEY);
static RegOpenKeyExW_t p_RegOpenKeyExW;
static RegQueryValueExW_t p_RegQueryValueExW;
static RegQueryInfoKeyW_t p_RegQueryInfoKeyW;
static RegCloseKey_t p_RegCloseKey;

enum { R_KEY, V_SHAPE, V_VALUE, V_EQ };   /* key shape | value shape | + exact value | + eq=<matches expect> */
enum { HKLM_, HKCU_, HKCR_ };
typedef struct { const char *key; int root; const WCHAR *path; const WCHAR *name; int mode; const WCHAR *expect; } RV;

#define CV  L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
#define SM  L"SYSTEM\\CurrentControlSet\\Control\\Session Manager"
#define SVC L"SYSTEM\\CurrentControlSet\\Services\\"
#define TZ  CV L"\\Time Zones"
#define CP  L"Control Panel\\"

static const RV g_rv[] = {
    { "cv", HKLM_, CV, NULL, R_KEY, NULL },
    { "cv.CurrentVersion", HKLM_, CV, L"CurrentVersion", V_VALUE, NULL },
    { "cv.CurrentBuild", HKLM_, CV, L"CurrentBuild", V_EQ, L"$BUILD" },
    { "cv.CurrentBuildNumber", HKLM_, CV, L"CurrentBuildNumber", V_EQ, L"$BUILD" },
    { "cv.CurrentMajorVersionNumber", HKLM_, CV, L"CurrentMajorVersionNumber", V_VALUE, NULL },
    { "cv.CurrentMinorVersionNumber", HKLM_, CV, L"CurrentMinorVersionNumber", V_VALUE, NULL },
    { "cv.SystemRoot", HKLM_, CV, L"SystemRoot", V_EQ, L"$WINDIR" },
    { "cv.ProductName", HKLM_, CV, L"ProductName", V_SHAPE, NULL },
    { "cv.EditionID", HKLM_, CV, L"EditionID", V_SHAPE, NULL },
    { "cv.UBR", HKLM_, CV, L"UBR", V_SHAPE, NULL },
    { "sm", HKLM_, SM, NULL, R_KEY, NULL },
    { "sm.KnownDLLs", HKLM_, SM L"\\KnownDLLs", NULL, R_KEY, NULL },
    { "sm.KnownDLLs.kernel32", HKLM_, SM L"\\KnownDLLs", L"kernel32", V_EQ, L"kernel32.dll" },
    { "sm.KnownDLLs.user32", HKLM_, SM L"\\KnownDLLs", L"user32", V_EQ, L"user32.dll" },
    { "sm.KnownDLLs.gdi32", HKLM_, SM L"\\KnownDLLs", L"gdi32", V_EQ, L"gdi32.dll" },
    { "sm.KnownDLLs.advapi32", HKLM_, SM L"\\KnownDLLs", L"advapi32", V_EQ, L"advapi32.dll" },
    { "sm.KnownDLLs.ole32", HKLM_, SM L"\\KnownDLLs", L"ole32", V_EQ, L"ole32.dll" },
    { "sm.KnownDLLs.shell32", HKLM_, SM L"\\KnownDLLs", L"SHELL32", V_EQ, L"SHELL32.dll" },
    { "sm.KnownDLLs.ws2_32", HKLM_, SM L"\\KnownDLLs", L"WS2_32", V_EQ, L"WS2_32.dll" },
    { "sm.KnownDLLs.rpcrt4", HKLM_, SM L"\\KnownDLLs", L"RPCRT4", V_EQ, L"rpcrt4.dll" },
    { "sm.KnownDLLs.sechost", HKLM_, SM L"\\KnownDLLs", L"sechost", V_EQ, L"sechost.dll" },
    { "sm.KnownDLLs.ucrtbase", HKLM_, SM L"\\KnownDLLs", L"ucrtbase", V_EQ, L"ucrtbase.dll" },
    { "sm.Environment", HKLM_, SM L"\\Environment", NULL, R_KEY, NULL },
    { "sm.Environment.ComSpec", HKLM_, SM L"\\Environment", L"ComSpec", V_SHAPE, NULL },
    { "sm.Environment.OS", HKLM_, SM L"\\Environment", L"OS", V_VALUE, NULL },
    { "sm.Environment.PROCESSOR_ARCHITECTURE", HKLM_, SM L"\\Environment", L"PROCESSOR_ARCHITECTURE", V_VALUE, NULL },
    { "sm.Environment.Path", HKLM_, SM L"\\Environment", L"Path", V_SHAPE, NULL },
    { "sm.Environment.PATHEXT", HKLM_, SM L"\\Environment", L"PATHEXT", V_SHAPE, NULL },
    { "sm.Environment.windir", HKLM_, SM L"\\Environment", L"windir", V_VALUE, NULL },
    { "sm.Environment.TEMP", HKLM_, SM L"\\Environment", L"TEMP", V_SHAPE, NULL },
    { "sm.Environment.TMP", HKLM_, SM L"\\Environment", L"TMP", V_SHAPE, NULL },
    { "sm.Environment.NUMBER_OF_PROCESSORS", HKLM_, SM L"\\Environment", L"NUMBER_OF_PROCESSORS", V_SHAPE, NULL },
    { "sm.Environment.USERNAME", HKLM_, SM L"\\Environment", L"USERNAME", V_VALUE, NULL },
    { "sm.SubSystems", HKLM_, SM L"\\SubSystems", NULL, R_KEY, NULL },
    { "sm.SubSystems.Windows", HKLM_, SM L"\\SubSystems", L"Windows", V_SHAPE, NULL },
    { "sm.SubSystems.Required", HKLM_, SM L"\\SubSystems", L"Required", V_SHAPE, NULL },
    { "nls.CodePage", HKLM_, L"SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage", NULL, R_KEY, NULL },
    { "nls.CodePage.ACP", HKLM_, L"SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage", L"ACP", V_EQ, L"$ACP" },
    { "nls.CodePage.OEMCP", HKLM_, L"SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage", L"OEMCP", V_EQ, L"$OEMCP" },
    { "nls.CodePage.MACCP", HKLM_, L"SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage", L"MACCP", V_SHAPE, NULL },
    { "po", HKLM_, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", NULL, R_KEY, NULL },
    { "po.ProductType", HKLM_, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", L"ProductType", V_EQ, L"$PTYPE" },
    { "po.ProductSuite", HKLM_, L"SYSTEM\\CurrentControlSet\\Control\\ProductOptions", L"ProductSuite", V_SHAPE, NULL },
    { "svc.Tcpip", HKLM_, SVC L"Tcpip", NULL, R_KEY, NULL },
    { "svc.Tcpip.Type", HKLM_, SVC L"Tcpip", L"Type", V_VALUE, NULL },
    { "svc.Tcpip.Start", HKLM_, SVC L"Tcpip", L"Start", V_SHAPE, NULL },
    { "svc.Afd", HKLM_, SVC L"Afd", NULL, R_KEY, NULL },
    { "svc.Afd.Type", HKLM_, SVC L"Afd", L"Type", V_VALUE, NULL },
    { "svc.Afd.Start", HKLM_, SVC L"Afd", L"Start", V_SHAPE, NULL },
    { "svc.Null", HKLM_, SVC L"Null", NULL, R_KEY, NULL },
    { "svc.Null.Type", HKLM_, SVC L"Null", L"Type", V_VALUE, NULL },
    { "svc.Null.Start", HKLM_, SVC L"Null", L"Start", V_SHAPE, NULL },
    { "svc.MountMgr", HKLM_, SVC L"MountMgr", NULL, R_KEY, NULL },
    { "svc.MountMgr.Type", HKLM_, SVC L"MountMgr", L"Type", V_VALUE, NULL },
    { "svc.MountMgr.Start", HKLM_, SVC L"MountMgr", L"Start", V_SHAPE, NULL },
    { "svc.Dhcp", HKLM_, SVC L"Dhcp", NULL, R_KEY, NULL },
    { "svc.Dhcp.Type", HKLM_, SVC L"Dhcp", L"Type", V_VALUE, NULL },
    { "svc.Dhcp.Start", HKLM_, SVC L"Dhcp", L"Start", V_SHAPE, NULL },
    { "svc.Dnscache", HKLM_, SVC L"Dnscache", NULL, R_KEY, NULL },
    { "svc.Dnscache.Type", HKLM_, SVC L"Dnscache", L"Type", V_VALUE, NULL },
    { "svc.Dnscache.Start", HKLM_, SVC L"Dnscache", L"Start", V_SHAPE, NULL },
    { "svc.Winmgmt", HKLM_, SVC L"Winmgmt", NULL, R_KEY, NULL },
    { "svc.Winmgmt.Type", HKLM_, SVC L"Winmgmt", L"Type", V_VALUE, NULL },
    { "svc.Winmgmt.Start", HKLM_, SVC L"Winmgmt", L"Start", V_SHAPE, NULL },
    { "hkcr..exe", HKCR_, L".exe", L"", V_VALUE, NULL },
    { "hkcr..dll", HKCR_, L".dll", L"", V_VALUE, NULL },
    { "hkcr..txt", HKCR_, L".txt", L"", V_SHAPE, NULL },
    { "hkcr..bat", HKCR_, L".bat", L"", V_VALUE, NULL },
    { "hkcr.exefile", HKCR_, L"exefile", L"", V_SHAPE, NULL },
    { "hkcr.exefile.shell.open.command", HKCR_, L"exefile\\shell\\open\\command", L"", V_VALUE, NULL },
    { "fonts", HKLM_, CV L"\\Fonts", NULL, R_KEY, NULL },
    { "tz", HKLM_, TZ, NULL, R_KEY, NULL },
    { "tz.UTC", HKLM_, TZ L"\\UTC", NULL, R_KEY, NULL },
    { "tz.UTC.TZI", HKLM_, TZ L"\\UTC", L"TZI", V_SHAPE, NULL },
    { "tz.Pacific_Standard_Time", HKLM_, TZ L"\\Pacific Standard Time", NULL, R_KEY, NULL },
    { "tz.Pacific_Standard_Time.TZI", HKLM_, TZ L"\\Pacific Standard Time", L"TZI", V_SHAPE, NULL },
    { "tz.W._Europe_Standard_Time", HKLM_, TZ L"\\W. Europe Standard Time", NULL, R_KEY, NULL },
    { "tz.W._Europe_Standard_Time.TZI", HKLM_, TZ L"\\W. Europe Standard Time", L"TZI", V_SHAPE, NULL },
    { "cpl.Desktop", HKCU_, CP L"Desktop", NULL, R_KEY, NULL },
    { "cpl.Desktop.WheelScrollLines", HKCU_, CP L"Desktop", L"WheelScrollLines", V_VALUE, NULL },
    { "cpl.Desktop.MenuShowDelay", HKCU_, CP L"Desktop", L"MenuShowDelay", V_VALUE, NULL },
    { "cpl.Desktop.DragFullWindows", HKCU_, CP L"Desktop", L"DragFullWindows", V_SHAPE, NULL },
    { "cpl.Desktop.CursorBlinkRate", HKCU_, CP L"Desktop", L"CursorBlinkRate", V_VALUE, NULL },
    { "cpl.Desktop.UserPreferencesMask", HKCU_, CP L"Desktop", L"UserPreferencesMask", V_SHAPE, NULL },
    { "cpl.International", HKCU_, CP L"International", NULL, R_KEY, NULL },
    { "cpl.International.Locale", HKCU_, CP L"International", L"Locale", V_SHAPE, NULL },
    { "cpl.International.LocaleName", HKCU_, CP L"International", L"LocaleName", V_SHAPE, NULL },
    { "cpl.International.sShortDate", HKCU_, CP L"International", L"sShortDate", V_SHAPE, NULL },
    { "cpl.International.sDecimal", HKCU_, CP L"International", L"sDecimal", V_SHAPE, NULL },
    { "cpl.International.iCountry", HKCU_, CP L"International", L"iCountry", V_SHAPE, NULL },
    { "cpl.Mouse", HKCU_, CP L"Mouse", NULL, R_KEY, NULL },
    { "cpl.Mouse.DoubleClickSpeed", HKCU_, CP L"Mouse", L"DoubleClickSpeed", V_VALUE, NULL },
    { "cpl.Mouse.MouseSpeed", HKCU_, CP L"Mouse", L"MouseSpeed", V_VALUE, NULL },
    { "cpl.Mouse.MouseThreshold1", HKCU_, CP L"Mouse", L"MouseThreshold1", V_VALUE, NULL },
    { "cpl.Mouse.SwapMouseButtons", HKCU_, CP L"Mouse", L"SwapMouseButtons", V_VALUE, NULL },
    { "cpl.Mouse.MouseSensitivity", HKCU_, CP L"Mouse", L"MouseSensitivity", V_VALUE, NULL },
    { "cpl.Colors", HKCU_, CP L"Colors", NULL, R_KEY, NULL },
    { "cpl.Colors.Window", HKCU_, CP L"Colors", L"Window", V_SHAPE, NULL },
    { "cpl.Colors.WindowText", HKCU_, CP L"Colors", L"WindowText", V_SHAPE, NULL },
    { "cpl.Colors.ButtonFace", HKCU_, CP L"Colors", L"ButtonFace", V_SHAPE, NULL },
    { "cpl.Colors.Background", HKCU_, CP L"Colors", L"Background", V_SHAPE, NULL },
    { "cpl.Colors.Hilight", HKCU_, CP L"Colors", L"Hilight", V_SHAPE, NULL },
};

/* "$X" tokens: the value another documented API must agree with on the same machine */
static const WCHAR *reg_expect(const WCHAR *e, WCHAR *buf, size_t cap)
{
    if (!wcscmp(e, L"$BUILD")) _snwprintf(buf, cap, L"%lu", (unsigned long)g_vi.dwBuildNumber);
    else if (!wcscmp(e, L"$WINDIR")) _snwprintf(buf, cap, L"%ls", g_windir);
    else if (!wcscmp(e, L"$ACP")) _snwprintf(buf, cap, L"%u", GetACP());
    else if (!wcscmp(e, L"$OEMCP")) _snwprintf(buf, cap, L"%u", GetOEMCP());
    else if (!wcscmp(e, L"$PTYPE"))
        _snwprintf(buf, cap, L"%ls", g_vi.wProductType == VER_NT_WORKSTATION ? L"WinNT"
                                     : g_vi.wProductType == VER_NT_DOMAIN_CONTROLLER ? L"LanmanNT" : L"ServerNT");
    else return e;
    buf[cap - 1] = 0;
    return buf;
}

static void reg_check(void *ctx)
{
    const RV *r = (const RV *)ctx;
    static const HKEY roots[] = { HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER, HKEY_CLASSES_ROOT };
    static union { BYTE b[8192]; WCHAR w[4096]; DWORD d; ULONGLONG q; } v;
    HKEY h;
    DWORD type = 0, len = sizeof(v) - 2 * sizeof(WCHAR), nsub = 0, nval = 0;
    LONG e = p_RegOpenKeyExW(roots[r->root], r->path, 0, KEY_READ, &h);
    char s[128] = "", d[192];
    int nonempty;

    if (e) {
        out("state.reg.%s\tOK\t0\t%ld\t-", r->key, e);
        return;
    }
    if (r->mode == R_KEY) {
        e = p_RegQueryInfoKeyW(h, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL);
        p_RegCloseKey(h);
        out("state.reg.%s\tOK\t1\t%ld\tsubkeys=%s,values=%s", r->key, e, bucket(nsub), bucket(nval));
        return;
    }
    memset(&v, 0, sizeof(v));
    e = p_RegQueryValueExW(h, r->name, NULL, &type, v.b, &len);
    p_RegCloseKey(h);
    if (e && e != ERROR_MORE_DATA) {
        out("state.reg.%s\tOK\t0\t%ld\t-", r->key, e);
        return;
    }
    if (e) {   /* ERROR_MORE_DATA: present, over 8 KiB, contents not returned */
        nonempty = 1;
        strcpy(s, "<long>");
    } else if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
        size_t n = len / sizeof(WCHAR);
        while (n && !v.w[n - 1]) n--;
        nonempty = n > 0;
        w2a(v.w, n, s, sizeof(s));
    } else {
        nonempty = len > 0;
        if (type == REG_DWORD && len == 4) snprintf(s, sizeof(s), "%lu", (unsigned long)v.d);
        else if (type == REG_QWORD && len == 8) snprintf(s, sizeof(s), "%llu", (unsigned long long)v.q);
    }
    /* binary data has an OS-defined size (TZI = 44); string lengths are host paths */
    snprintf(d, sizeof(d), "type=%lu,nonempty=%d", (unsigned long)type, nonempty);
    if (type == REG_BINARY) snprintf(d + strlen(d), sizeof(d) - strlen(d), ",len=%lu", (unsigned long)len);
    if (r->mode == V_VALUE) {
        out("state.reg.%s\tOK\t1\t%ld\t%s,val=%s", r->key, e, d, s);
    } else if (r->mode == V_EQ) {
        WCHAR eb[MAX_PATH], vb[32];
        const WCHAR *x = reg_expect(r->expect, eb, CNT(eb)), *got = v.w;
        if (type == REG_DWORD) {
            _snwprintf(vb, CNT(vb), L"%lu", (unsigned long)v.d);
            vb[CNT(vb) - 1] = 0;
            got = vb;
        }
        out("state.reg.%s\tOK\t1\t%ld\t%s,eq=%d", r->key, e, d, !e && !_wcsicmp(got, x));
    } else {
        out("state.reg.%s\tOK\t1\t%ld\t%s", r->key, e, d);
    }
}

static void d_reg(void)
{
    char g[96];
    size_t i;
    p_RegOpenKeyExW = (RegOpenKeyExW_t)sym("advapi32.dll", "RegOpenKeyExW");
    p_RegQueryValueExW = (RegQueryValueExW_t)sym("advapi32.dll", "RegQueryValueExW");
    p_RegQueryInfoKeyW = (RegQueryInfoKeyW_t)sym("advapi32.dll", "RegQueryInfoKeyW");
    p_RegCloseKey = (RegCloseKey_t)sym("advapi32.dll", "RegCloseKey");
    if (!p_RegOpenKeyExW || !p_RegQueryValueExW || !p_RegQueryInfoKeyW || !p_RegCloseKey) {
        out("state.reg.api\tSKIP:advapi32\t-\t-\t-");
        return;
    }
    for (i = 0; i < CNT(g_rv); i++) {
        snprintf(g, sizeof(g), "state.reg.%s", g_rv[i].key);
        guard(g, reg_check, (void *)&g_rv[i]);
    }
}

/* =========================================================================================================
 * Native API (shared by objns / peb / infoclass)
 * ========================================================================================================= */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US;
typedef struct { ULONG Length; HANDLE Root; US *Name; ULONG Attr; void *Sd, *Qos; } OA;
typedef struct { US Name, TypeName; } ODI;
typedef NTS (NTAPI *NtOpenObj_t)(HANDLE *, ACCESS_MASK, OA *);
typedef NTS (NTAPI *NtQueryDirectoryObject_t)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
typedef NTS (NTAPI *NtQuerySymbolicLinkObject_t)(HANDLE, US *, ULONG *);
typedef NTS (NTAPI *NtQueryInfo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);   /* Process/Thread/Object */
typedef NTS (NTAPI *NtQuerySystemInformation_t)(ULONG, void *, ULONG, ULONG *);
typedef NTS (NTAPI *NtQueryVirtualMemory_t)(HANDLE, void *, ULONG, void *, SIZE_T, SIZE_T *);
typedef NTS (NTAPI *NtClose_t)(HANDLE);
static NtOpenObj_t p_NtOpenDirectoryObject, p_NtOpenSymbolicLinkObject;
static NtQueryDirectoryObject_t p_NtQueryDirectoryObject;
static NtQuerySymbolicLinkObject_t p_NtQuerySymbolicLinkObject;
static NtQueryInfo_t p_NtQueryInformationProcess, p_NtQueryInformationThread, p_NtQueryObject;
static NtQuerySystemInformation_t p_NtQuerySystemInformation;
static NtQueryVirtualMemory_t p_NtQueryVirtualMemory;
static NtClose_t p_NtClose;

static void nt_init(void)
{
    p_NtOpenDirectoryObject = (NtOpenObj_t)sym("ntdll.dll", "NtOpenDirectoryObject");
    p_NtOpenSymbolicLinkObject = (NtOpenObj_t)sym("ntdll.dll", "NtOpenSymbolicLinkObject");
    p_NtQueryDirectoryObject = (NtQueryDirectoryObject_t)sym("ntdll.dll", "NtQueryDirectoryObject");
    p_NtQuerySymbolicLinkObject = (NtQuerySymbolicLinkObject_t)sym("ntdll.dll", "NtQuerySymbolicLinkObject");
    p_NtQueryInformationProcess = (NtQueryInfo_t)sym("ntdll.dll", "NtQueryInformationProcess");
    p_NtQueryInformationThread = (NtQueryInfo_t)sym("ntdll.dll", "NtQueryInformationThread");
    p_NtQueryObject = (NtQueryInfo_t)sym("ntdll.dll", "NtQueryObject");
    p_NtQuerySystemInformation = (NtQuerySystemInformation_t)sym("ntdll.dll", "NtQuerySystemInformation");
    p_NtQueryVirtualMemory = (NtQueryVirtualMemory_t)sym("ntdll.dll", "NtQueryVirtualMemory");
    p_NtClose = (NtClose_t)sym("ntdll.dll", "NtClose");
}

static NTS nt_open(NtOpenObj_t fn, const WCHAR *path, ACCESS_MASK access, HANDLE *h)
{
    US u;
    OA oa;
    *h = NULL;
    if (!fn) return (NTS)0xC0000002;   /* STATUS_NOT_IMPLEMENTED: export missing */
    u.Length = (USHORT)(wcslen(path) * sizeof(WCHAR));
    u.MaximumLength = (USHORT)(u.Length + sizeof(WCHAR));
    u.Buffer = (WCHAR *)path;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.Name = &u;
    oa.Attr = 0x40;   /* OBJ_CASE_INSENSITIVE */
    return fn(h, access, &oa);
}

/* ObjectTypeInformation starts with the type name UNICODE_STRING */
static const char *obj_type(HANDLE h, char *s, size_t cap)
{
    static union { US u; BYTE b[1024]; } t;
    ULONG rl = 0;
    s[0] = 0;
    if (p_NtQueryObject && NT_OK(p_NtQueryObject(h, 2, &t, sizeof(t), &rl)) && t.u.Buffer)
        w2a(t.u.Buffer, t.u.Length / sizeof(WCHAR), s, cap);
    return s;
}

/* =========================================================================================================
 * state.objns
 * ========================================================================================================= */
typedef struct { const char *tag; const WCHAR *dir; const WCHAR *names[20]; } DIRCHK;

static const DIRCHK g_dirs[] = {
    { "root", L"\\", { L"KnownDlls", L"KnownDlls32", L"BaseNamedObjects", L"Device", L"Driver", L"FileSystem",
                       L"GLOBAL??", L"Sessions", L"ObjectTypes", L"Callback", L"KernelObjects", L"Windows",
                       L"RPC Control", L"DosDevices", NULL } },
    { "knowndlls", L"\\KnownDlls", { L"kernel32.dll", L"user32.dll", L"gdi32.dll", L"advapi32.dll", L"ole32.dll",
                                     L"shell32.dll", L"ws2_32.dll", L"rpcrt4.dll", L"sechost.dll", L"ucrtbase.dll",
                                     L"KnownDllPath", NULL } },
    { "knowndlls32", L"\\KnownDlls32", { L"kernel32.dll", L"user32.dll", L"gdi32.dll", L"advapi32.dll", L"ole32.dll",
                                         L"shell32.dll", L"ws2_32.dll", L"rpcrt4.dll", L"sechost.dll",
                                         L"ucrtbase.dll", L"KnownDllPath", NULL } },
    { "global", L"\\GLOBAL??", { L"C:", L"NUL", L"PIPE", L"MAILSLOT", L"GLOBALROOT", L"CONIN$", L"CONOUT$", NULL } },
    { "device", L"\\Device", { L"Null", L"Afd", L"NamedPipe", L"Mailslot", L"MountPointManager", L"Beep", L"KsecDD",
                               L"ConDrv", NULL } },
    { "bno", L"\\BaseNamedObjects", { L"Global", L"Local", L"Session", NULL } },
    { "objtypes", L"\\ObjectTypes", { L"Type", L"Directory", L"SymbolicLink", L"Token", L"Job", L"Process",
                                      L"Thread", L"Event", L"Mutant", L"Semaphore", L"Timer", L"IoCompletion",
                                      L"File", L"Section", L"Key", L"ALPC Port", L"WindowStation", L"Desktop",
                                      NULL } },
};

static void dir_check(void *ctx)
{
    const DIRCHK *c = (const DIRCHK *)ctx;
    static union { ODI e; BYTE b[4096]; } buf;
    char types[20][40], nm[64], ty[40];
    HANDLE h;
    ULONG ictx = 0, rl, n = 0, i;
    NTS st = nt_open(p_NtOpenDirectoryObject, c->dir, 3 /* DIRECTORY_QUERY|TRAVERSE */, &h), qst = 0;

    memset(types, 0, sizeof(types));
    if (NT_OK(st)) {
        obj_type(h, ty, sizeof(ty));
        for (; n < 200000; n++) {
            qst = p_NtQueryDirectoryObject(h, &buf, sizeof(buf), TRUE, n == 0, &ictx, &rl);
            if (qst != 0 && qst != 0x105 /* STATUS_MORE_ENTRIES */) break;
            for (i = 0; c->names[i]; i++)
                if (buf.e.Name.Length == wcslen(c->names[i]) * sizeof(WCHAR) &&
                    !_wcsnicmp(buf.e.Name.Buffer, c->names[i], buf.e.Name.Length / sizeof(WCHAR)))
                    w2a(buf.e.TypeName.Buffer, buf.e.TypeName.Length / sizeof(WCHAR), types[i], sizeof(types[i]));
        }
        p_NtClose(h);
        out("state.objns.%s\tOK\t1\t%08lX\ttype=%s,entries=%s,end=%08lX", c->tag, (unsigned long)st, ty, bucket(n),
            (unsigned long)qst);
    } else {
        out("state.objns.%s\tOK\t0\t%08lX\t-", c->tag, (unsigned long)st);
    }
    for (i = 0; c->names[i]; i++)
        out("state.objns.%s.%s\tOK\t%d\t-\ttype=%s", c->tag,
            w2a(c->names[i], wcslen(c->names[i]), nm, sizeof(nm)), types[i][0] != 0, types[i][0] ? types[i] : "-");
}

typedef struct { const char *key; const WCHAR *path; const WCHAR *expect; } LNK;   /* expect: eq= (else target) */
static WCHAR g_sys32[MAX_PATH], g_wow64[MAX_PATH];
static const LNK g_links[] = {
    { "dosdev.C:", L"\\??\\C:", NULL },
    { "dosdev.NUL", L"\\??\\NUL", NULL },
    { "dosdev.PIPE", L"\\??\\PIPE", NULL },
    { "dosdev.MAILSLOT", L"\\??\\MAILSLOT", NULL },
    { "dosdev.GLOBALROOT", L"\\??\\GLOBALROOT", NULL },
    { "dosdev.CONIN$", L"\\??\\CONIN$", NULL },
    { "dosdev.CONOUT$", L"\\??\\CONOUT$", NULL },
    { "knowndlls.KnownDllPath.target", L"\\KnownDlls\\KnownDllPath", g_sys32 },
    { "knowndlls32.KnownDllPath.target", L"\\KnownDlls32\\KnownDllPath", g_wow64 },
};

static void link_check(void *ctx)
{
    const LNK *l = (const LNK *)ctx;
    WCHAR tb[520];
    US t;
    char s[160], ty[40];
    HANDLE h;
    ULONG rl = 0;
    size_t n;
    NTS st = nt_open(p_NtOpenSymbolicLinkObject, l->path, 1 /* SYMBOLIC_LINK_QUERY */, &h), qst;

    if (!NT_OK(st)) {
        out("state.objns.%s\tOK\t0\t%08lX\t-", l->key, (unsigned long)st);
        return;
    }
    t.Length = 0;
    t.MaximumLength = sizeof(tb);
    t.Buffer = tb;
    qst = p_NtQuerySymbolicLinkObject(h, &t, &rl);
    obj_type(h, ty, sizeof(ty));
    p_NtClose(h);
    n = NT_OK(qst) ? t.Length / sizeof(WCHAR) : 0;
    if (l->expect) {
        out("state.objns.%s\tOK\t1\t%08lX\ttype=%s,eq=%d", l->key, (unsigned long)qst, ty,
            n == wcslen(l->expect) && !_wcsnicmp(tb, l->expect, n));
        return;
    }
    w2a(tb, n, s, sizeof(s));
    for (n = strlen(s); n && s[n - 1] >= '0' && s[n - 1] <= '9'; n--) s[n - 1] = '#';   /* HarddiskVolume<n> */
    out("state.objns.%s\tOK\t1\t%08lX\ttype=%s,target=%s", l->key, (unsigned long)qst, ty, s);
}

/* Local\ and Global\ names land in the caller's session directory (\BaseNamedObjects in session 0) */
static void session_bno(void *ctx)
{
    static union { US u; BYTE b[1024]; } nb;
    static const WCHAR *const pre[] = { L"Local\\", L"Global\\" };
    WCHAR name[64], want[96];
    DWORD sid = 0, i;
    char s[16];
    (void)ctx;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    for (i = 0; i < 2; i++) {
        ULONG rl = 0;
        NTS st = -1;
        HANDLE h;
        _snwprintf(name, CNT(name), L"%lsTitaniaStateOracle%lu", pre[i], (unsigned long)GetCurrentProcessId());
        name[CNT(name) - 1] = 0;
        h = CreateEventW(NULL, TRUE, FALSE, name);
        if (i == 0 && sid)
            _snwprintf(want, CNT(want), L"\\Sessions\\%lu\\BaseNamedObjects\\%ls", (unsigned long)sid,
                       name + wcslen(pre[i]));
        else
            _snwprintf(want, CNT(want), L"\\BaseNamedObjects\\%ls", name + wcslen(pre[i]));
        want[CNT(want) - 1] = 0;
        memset(&nb, 0, sizeof(nb));
        if (h) st = p_NtQueryObject(h, 1 /* ObjectNameInformation */, &nb, sizeof(nb), &rl);
        out("state.objns.session.%s\tOK\t%d\t%08lX\teq=%d", w2a(pre[i], wcslen(pre[i]) - 1, s, sizeof(s)), h != NULL,
            (unsigned long)st, NT_OK(st) && nb.u.Buffer && nb.u.Length == wcslen(want) * sizeof(WCHAR) &&
            !_wcsnicmp(nb.u.Buffer, want, nb.u.Length / sizeof(WCHAR)));
        if (h) CloseHandle(h);
    }
}

static void d_objns(void)
{
    char g[96];
    size_t i;
    if (!p_NtOpenDirectoryObject || !p_NtQueryDirectoryObject || !p_NtQuerySymbolicLinkObject || !p_NtQueryObject ||
        !p_NtClose) {
        out("state.objns.api\tSKIP:ntdll\t-\t-\t-");
        return;
    }
    _snwprintf(g_sys32, CNT(g_sys32), L"%ls\\System32", g_windir);
    _snwprintf(g_wow64, CNT(g_wow64), L"%ls\\SysWOW64", g_windir);
    g_sys32[CNT(g_sys32) - 1] = g_wow64[CNT(g_wow64) - 1] = 0;
    for (i = 0; i < CNT(g_dirs); i++) {
        snprintf(g, sizeof(g), "state.objns.%s", g_dirs[i].tag);
        guard(g, dir_check, (void *)&g_dirs[i]);
    }
    for (i = 0; i < CNT(g_links); i++) {
        snprintf(g, sizeof(g), "state.objns.%s", g_links[i].key);
        guard(g, link_check, (void *)&g_links[i]);
    }
    guard("state.objns.session", session_bno, NULL);
}

/* =========================================================================================================
 * state.kuser: KUSER_SHARED_DATA (layout fixed since NT 4 / Windows 10)
 * ========================================================================================================= */
#define KU(t, off) (*(const volatile t *)(uintptr_t)(0x7FFE0000u + (off)))

/* KSYSTEM_TIME: LowPart, High1Time, High2Time; a torn read shows High1 != High2, retry like the kernel's readers */
static int ksystime(ULONG off, ULONGLONG *v)
{
    int i;
    for (i = 0; i < 1000; i++) {
        LONG h1 = KU(LONG, off + 4);
        ULONG lo = KU(ULONG, off);
        LONG h2 = KU(LONG, off + 8);
        if (h1 == h2) {
            *v = ((ULONGLONG)(ULONG)h1 << 32) | lo;
            return 1;
        }
    }
    return 0;
}

static void kuser_check(void *ctx)
{
    static const int pf[] = { 2, 3, 6, 8, 9, 10, 12, 13, 14, 23, 32 };   /* baseline x86-64 ISA bits */
    WCHAR root[261];
    ULONGLONG t;
    char s[16];
    size_t i;
    int ok;
    (void)ctx;
    out("state.kuser.NtMajorVersion\tOK\t%lu\t-\t-", (unsigned long)KU(ULONG, 0x26C));
    out("state.kuser.NtMinorVersion\tOK\t%lu\t-\t-", (unsigned long)KU(ULONG, 0x270));
    out("state.kuser.NtBuildNumber\tOK\t%lX\t-\teq_rtl=%d", (unsigned long)(KU(ULONG, 0x260) >> 28),
        (KU(ULONG, 0x260) & 0xFFFF) == g_vi.dwBuildNumber);
    out("state.kuser.NtProductType\tOK\t%d\t-\tvalid=%u,eq_rtl=%d", KU(ULONG, 0x264) != 0, KU(BYTE, 0x268),
        KU(ULONG, 0x264) == g_vi.wProductType);
    out("state.kuser.SuiteMask\tOK\t-\t-\teq_rtl=%d", (KU(ULONG, 0x2D0) & 0xFFFF) == g_vi.wSuiteMask);
    out("state.kuser.TickCountMultiplier\tOK\t%d\t-\t-", KU(ULONG, 0x004) != 0);
    out("state.kuser.ImageNumber\tOK\t%04X-%04X\t-\t-", KU(USHORT, 0x02C), KU(USHORT, 0x02E));
    out("state.kuser.NativeProcessorArchitecture\tOK\t%u\t-\t-", KU(USHORT, 0x26A));
    out("state.kuser.LargePageMinimum\tOK\t%lX\t-\t-", (unsigned long)KU(ULONG, 0x244));
    out("state.kuser.KdDebuggerEnabled\tOK\t%u\t-\t-", KU(BYTE, 0x2D4));
    out("state.kuser.SafeBootMode\tOK\t%u\t-\t-", KU(BYTE, 0x2EC));
    out("state.kuser.NumberOfPhysicalPages\tOK\t%d\t-\t-", KU(ULONG, 0x2E8) != 0);
    out("state.kuser.TestRetInstruction\tOK\t%llX\t-\t-", (unsigned long long)KU(ULONGLONG, 0x2F8));
    out("state.kuser.QpcFrequency\tOK\t%d\t-\t-", KU(LONGLONG, 0x300) > 0);
    out("state.kuser.SystemCall\tINFO\t%lu\t-\t-", (unsigned long)KU(ULONG, 0x308));
    out("state.kuser.Cookie\tOK\t%d\t-\t-", KU(ULONG, 0x330) != 0);
    out("state.kuser.ActiveProcessorCount\tOK\t%d\t-\tgroups_ge1=%d", KU(ULONG, 0x3C0) > 0, KU(BYTE, 0x3C4) >= 1);
    out("state.kuser.XState.EnabledFeatures\tOK\t-\t-\tx87_sse=%d", (KU(ULONGLONG, 0x3D8) & 3) == 3);
    ok = ksystime(0x008, &t);
    out("state.kuser.InterruptTime\tOK\t%d\t-\tconsistent=%d", ok && t != 0, ok);
    ok = ksystime(0x014, &t);
    out("state.kuser.SystemTime\tOK\t%d\t-\tconsistent=%d", ok && t != 0, ok);
    ok = ksystime(0x320, &t);
    out("state.kuser.TickCount\tOK\t%d\t-\tconsistent=%d", ok && t != 0, ok);
    for (i = 0; i < 260; i++) root[i] = KU(WCHAR, 0x030 + 2 * i);
    root[260] = 0;
    out("state.kuser.NtSystemRoot\tOK\t%d\t-\teq_windir=%d", !_wcsnicmp(root, L"C:\\Windows", 10),
        !_wcsicmp(root, g_windir));
    for (i = 0; i < CNT(pf); i++) {
        snprintf(s, sizeof(s), "%d", pf[i]);
        out("state.kuser.ProcessorFeatures.%s\tOK\t%u\t-\teq_api=%d", s, KU(BYTE, 0x274 + pf[i]),
            (KU(BYTE, 0x274 + pf[i]) != 0) == (IsProcessorFeaturePresent(pf[i]) != 0));
    }
}

/* =========================================================================================================
 * state.peb
 * ========================================================================================================= */
#ifdef _WIN64
enum { T_SELF = 0x30, T_CID = 0x40, T_PEB = 0x60, T_LASTERR = 0x68, T_SUS = 0x1258, T_SUB = 0x1268,
       P_IMG = 0x10, P_LDR = 0x18, P_PARAMS = 0x20, P_HEAP = 0x30, P_KCT = 0x58, P_APISET = 0x68, P_ACP = 0xA0,
       P_NGF = 0xBC, P_CSTO = 0xC0, P_NHEAPS = 0xE8, P_HEAPS = 0xF0, P_OSMAJ = 0x118, P_OSMIN = 0x11C,
       P_OSBUILD = 0x120, P_OSPLAT = 0x124, P_SUBSYS = 0x128, P_SUBMAJ = 0x12C, P_SUBMIN = 0x130, P_SESSION = 0x2C0 };
#else
enum { T_SELF = 0x18, T_CID = 0x20, T_PEB = 0x30, T_LASTERR = 0x34, T_SUS = 0xBF8, T_SUB = 0xC00,
       P_IMG = 0x08, P_LDR = 0x0C, P_PARAMS = 0x10, P_HEAP = 0x18, P_KCT = 0x2C, P_APISET = 0x38, P_ACP = 0x58,
       P_NGF = 0x68, P_CSTO = 0x70, P_NHEAPS = 0x88, P_HEAPS = 0x90, P_OSMAJ = 0xA4, P_OSMIN = 0xA8,
       P_OSBUILD = 0xAC, P_OSPLAT = 0xB0, P_SUBSYS = 0xB4, P_SUBMAJ = 0xB8, P_SUBMIN = 0xBC, P_SESSION = 0x1D4 };
#endif
#define AT(t, base, off) (*(t *)((BYTE *)(base) + (off)))

static BYTE *peb_ptr(void)
{
    return AT(BYTE *, NtCurrentTeb(), T_PEB);
}

static void teb_check(void *ctx)
{
    BYTE *teb = (BYTE *)NtCurrentTeb();
    NT_TIB *tib = (NT_TIB *)teb;
    US *sus = (US *)(teb + T_SUS);
    DWORD le;
    (void)ctx;
    out("state.peb.teb.Self\tOK\t%d\t-\t-", (BYTE *)AT(void *, teb, T_SELF) == teb);
    out("state.peb.teb.ProcessEnvironmentBlock\tOK\t%d\t-\t-", peb_ptr() != NULL);
    out("state.peb.teb.Stack\tOK\t%d\t-\tlocal_inside=%d", tib->StackBase > tib->StackLimit,
        (BYTE *)&le < (BYTE *)tib->StackBase && (BYTE *)&le >= (BYTE *)tib->StackLimit);
    out("state.peb.teb.ClientId\tOK\t%d\t-\teq_api=%d",
        AT(ULONG_PTR, teb, T_CID) != 0 && AT(ULONG_PTR, teb, T_CID + sizeof(void *)) != 0,
        AT(ULONG_PTR, teb, T_CID) == GetCurrentProcessId() &&
            AT(ULONG_PTR, teb, T_CID + sizeof(void *)) == GetCurrentThreadId());
    SetLastError(0x0BADF00Du);
    le = AT(DWORD, teb, T_LASTERR);
    SetLastError(0);
    out("state.peb.teb.LastErrorValue\tOK\t%d\t-\t-", le == 0x0BADF00Du);
    out("state.peb.teb.StaticUnicodeString\tOK\t%u\t-\tbuffer_in_teb=%d", sus->MaximumLength,
        (BYTE *)sus->Buffer == teb + T_SUB);
}

static void peb_check(void *ctx)
{
    BYTE *peb = peb_ptr();
    BYTE *img = (BYTE *)GetModuleHandleW(NULL);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + ((IMAGE_DOS_HEADER *)img)->e_lfanew);
    void **heaps = AT(void **, peb, P_HEAPS);
    DWORD sid = 0;
    (void)ctx;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    out("state.peb.BeingDebugged\tOK\t%u\t-\t-", peb[2]);
    out("state.peb.ImageBaseAddress\tOK\t-\t-\teq_module=%d", AT(BYTE *, peb, P_IMG) == img);
    out("state.peb.Ldr\tOK\t%d\t-\t-", AT(void *, peb, P_LDR) != NULL);
    out("state.peb.ProcessParameters\tOK\t%d\t-\t-", AT(void *, peb, P_PARAMS) != NULL);
    out("state.peb.ProcessHeap\tOK\t-\t-\teq_api=%d", AT(HANDLE, peb, P_HEAP) == GetProcessHeap());
    out("state.peb.ProcessHeaps\tOK\t%d\t-\tfirst_is_default=%d", AT(ULONG, peb, P_NHEAPS) >= 1,
        heaps && heaps[0] == AT(HANDLE, peb, P_HEAP));
    out("state.peb.ApiSetMap\tOK\t%d\t-\t-", AT(void *, peb, P_APISET) != NULL);
    out("state.peb.AnsiCodePageData\tOK\t%d\t-\t-", AT(void *, peb, P_ACP) != NULL);
    out("state.peb.NtGlobalFlag\tOK\t%lX\t-\t-", (unsigned long)AT(ULONG, peb, P_NGF));
    out("state.peb.CriticalSectionTimeout\tOK\t%lld\t-\t-", (long long)(AT(LONGLONG, peb, P_CSTO) / -10000000));
    out("state.peb.OSMajorVersion\tOK\t%lu\t-\t-", (unsigned long)AT(ULONG, peb, P_OSMAJ));
    out("state.peb.OSMinorVersion\tOK\t%lu\t-\t-", (unsigned long)AT(ULONG, peb, P_OSMIN));
    out("state.peb.OSBuildNumber\tOK\t-\t-\teq_rtl=%d", AT(USHORT, peb, P_OSBUILD) == (g_vi.dwBuildNumber & 0xFFFF));
    out("state.peb.OSPlatformId\tOK\t%lu\t-\t-", (unsigned long)AT(ULONG, peb, P_OSPLAT));
    out("state.peb.ImageSubsystem\tOK\t%lu\t-\teq_pe=%d", (unsigned long)AT(ULONG, peb, P_SUBSYS),
        AT(ULONG, peb, P_SUBSYS) == nt->OptionalHeader.Subsystem &&
            AT(ULONG, peb, P_SUBMAJ) == nt->OptionalHeader.MajorSubsystemVersion &&
            AT(ULONG, peb, P_SUBMIN) == nt->OptionalHeader.MinorSubsystemVersion);
    out("state.peb.SessionId\tOK\t-\t-\teq_api=%d", AT(ULONG, peb, P_SESSION) == sid);
    out("state.peb.KernelCallbackTable.before_user32\tOK\t%d\t-\t-", g_kct_before);
    LoadLibraryA("user32.dll");
    out("state.peb.KernelCallbackTable.after_user32\tOK\t%d\t-\t-", AT(void *, peb, P_KCT) != NULL);
}

/* =========================================================================================================
 * state.infoclass
 * ========================================================================================================= */
#define ST_LEN_MISMATCH 0xC0000004
#define ST_BUF_TOO_SMALL 0xC0000023
#define ST_BUF_OVERFLOW 0x80000005
#define RL_SENT 0xDEADBEEFu
#define BIG_MAX (64u << 20)

typedef struct {
    const char *tag;
    int api;          /* 0 QSI, 1 QIP, 2 QIT, 3 QO, 4 QVM */
    HANDLE h;
    void *addr;       /* QVM */
    ULONG maxcls;
    const unsigned char *fixed;   /* classes with an OS-defined size: need, need-1, need+16 */
    size_t nfixed;
    ULONG cls;
} QS;

static BYTE *g_qbuf;
static ULONG g_qcap;

static NTS qcall(const QS *q, void *buf, ULONG len, ULONG *rl)
{
    SIZE_T srl = RL_SENT;
    NTS st;
    *rl = RL_SENT;
    if (buf) memset(buf, 0, len < 65536 ? len : 65536);
    switch (q->api) {
    case 0: return p_NtQuerySystemInformation(q->cls, buf, len, rl);
    case 1: return p_NtQueryInformationProcess(q->h, q->cls, buf, len, rl);
    case 2: return p_NtQueryInformationThread(q->h, q->cls, buf, len, rl);
    case 3: return p_NtQueryObject(q->h, q->cls, buf, len, rl);
    default:
        st = p_NtQueryVirtualMemory(GetCurrentProcess(), q->addr, q->cls, buf, len, &srl);
        *rl = srl == RL_SENT ? RL_SENT : (ULONG)srl;
        return st;
    }
}

static char rlc(ULONG rl)
{
    return rl == RL_SENT ? 'u' : rl ? '+' : '0';
}

static int qbuf_fit(ULONG len)
{
    if (len <= g_qcap) return 1;
    if (g_qbuf) VirtualFree(g_qbuf, 0, MEM_RELEASE);
    g_qcap = (len + 0xFFFF) & ~0xFFFFu;
    g_qbuf = (BYTE *)VirtualAlloc(NULL, g_qcap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_qbuf) g_qcap = 0;
    return g_qbuf != NULL;
}

static void q_class(void *ctx)
{
    const QS *q = (const QS *)ctx;
    static const ULONG sz[3] = { 0, 1, 4 };
    NTS st[3], big;
    ULONG rl[3], brl, len = 65536, i, need = 0;
    char rls[4];
    int fixed = 0;

    for (i = 0; i < 3; i++) {
        st[i] = qcall(q, sz[i] ? g_qbuf : NULL, sz[i], &rl[i]);
        rls[i] = rlc(rl[i]);
    }
    rls[3] = 0;
    /* buffer grown to what the class reports it needs (live lists: processes, handles, modules) */
    for (i = 0;; i++) {
        big = qcall(q, g_qbuf, len, &brl);
        if (i >= 6 || ((ULONG)big != ST_LEN_MISMATCH && (ULONG)big != ST_BUF_TOO_SMALL &&
                       (ULONG)big != ST_BUF_OVERFLOW) || brl == RL_SENT || brl <= len || brl > BIG_MAX)
            break;
        len = brl + 65536;
        if (!qbuf_fit(len)) break;
    }
    out("state.infoclass.%s.%03lu\tOK\t%08lX\t-\tsz0=%08lX,sz1=%08lX,sz4=%08lX,rl=%s%c", q->tag,
        (unsigned long)q->cls, (unsigned long)big, (unsigned long)st[0], (unsigned long)st[1], (unsigned long)st[2],
        rls, rlc(brl));
    for (i = 0; i < q->nfixed; i++) fixed |= q->fixed[i] == q->cls;
    if (!fixed) return;
    for (len = 1; len <= 1024; len++) {
        if (NT_OK(qcall(q, g_qbuf, len, &brl))) {
            need = len;
            break;
        }
    }
    if (!need) {
        out("state.infoclass.%s.%03lu.need\tOK\tnone\t-\t-", q->tag, (unsigned long)q->cls);
        return;
    }
    st[0] = qcall(q, g_qbuf, need, &rl[0]);
    st[1] = qcall(q, g_qbuf, need - 1, &rl[1]);
    st[2] = qcall(q, g_qbuf, need + 16, &rl[2]);
    out("state.infoclass.%s.%03lu.need\tOK\t%lu\t%08lX\trl_eq=%d,m1=%08lX,m1_rl_eq=%d,p16=%08lX,p16_rl_eq=%d",
        q->tag, (unsigned long)q->cls, (unsigned long)need, (unsigned long)st[0], rl[0] == need,
        (unsigned long)st[1], rl[1] == need, (unsigned long)st[2], rl[2] == need);
}

/* MEMORY_BASIC_INFORMATION of a page whose protection and type Windows defines */
static void qvm_basic(void *ctx)
{
    const QS *q = (const QS *)ctx;
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T rl = 0;
    NTS st;
    memset(&mbi, 0, sizeof(mbi));
    st = p_NtQueryVirtualMemory(GetCurrentProcess(), q->addr, 0, &mbi, sizeof(mbi), &rl);
    out("state.infoclass.%s.basic\tOK\t%08lX\t-\tstate=%lX,protect=%lX,alloc_protect=%lX,type=%lX,"
        "base_off=%lX,size=%lX",
        q->tag, (unsigned long)st, (unsigned long)mbi.State, (unsigned long)mbi.Protect,
        (unsigned long)mbi.AllocationProtect, (unsigned long)mbi.Type,
        (unsigned long)((BYTE *)mbi.BaseAddress - (BYTE *)mbi.AllocationBase), (unsigned long)mbi.RegionSize);
}

static void q_sweep(QS *q)
{
    char g[96];
    for (q->cls = 0; q->cls <= q->maxcls; q->cls++) {
        snprintf(g, sizeof(g), "state.infoclass.%s.%03lu", q->tag, (unsigned long)q->cls);
        guard(g, q_class, q);
    }
}

static void d_infoclass(void)
{
    static const unsigned char qsi_fixed[] = { 0, 1, 2, 3, 7, 21, 28, 35, 37, 44, 90 };
    static const unsigned char qip_fixed[] = { 0, 1, 2, 3, 4, 7, 12, 14, 18, 20, 22, 24, 26, 29, 30, 31, 33, 34,
                                               36, 37, 38, 39, 61 };
    static const unsigned char qit_fixed[] = { 0, 1, 11, 12, 14, 16, 17, 18, 20, 22, 23, 24, 30, 33, 35 };
    static const unsigned char qo_fixed[] = { 0, 1, 2, 4, 5 };   /* 3 (all types) lists Titania's own type set */
    static const unsigned char qvm_fixed[] = { 0, 3, 5, 6 };
    HANDLE ev = NULL, dir = NULL;
    void *page = NULL;
    QS q;

    if (!p_NtQuerySystemInformation || !p_NtQueryInformationProcess || !p_NtQueryInformationThread ||
        !p_NtQueryObject || !p_NtQueryVirtualMemory || !qbuf_fit(65536)) {
        out("state.infoclass.api\tSKIP:ntdll\t-\t-\t-");
        return;
    }
    ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    page = VirtualAlloc(NULL, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    q = (QS){ "qsi", 0, NULL, NULL, 95, qsi_fixed, sizeof(qsi_fixed), 0 };
    q_sweep(&q);
    q = (QS){ "qip", 1, GetCurrentProcess(), NULL, 64, qip_fixed, sizeof(qip_fixed), 0 };
    q_sweep(&q);
    q = (QS){ "qit", 2, GetCurrentThread(), NULL, 45, qit_fixed, sizeof(qit_fixed), 0 };
    q_sweep(&q);
    q = (QS){ "qo_event", 3, ev, NULL, 5, qo_fixed, sizeof(qo_fixed), 0 };
    out("state.infoclass.qo_event\tOK\t%d\t-\t-", ev != NULL);
    if (ev) q_sweep(&q);
    nt_open(p_NtOpenDirectoryObject, L"\\KnownDlls", 3, &dir);
    q = (QS){ "qo_dir", 3, dir, NULL, 5, qo_fixed, sizeof(qo_fixed), 0 };
    out("state.infoclass.qo_dir\tOK\t%d\t-\t-", dir != NULL);
    if (dir) q_sweep(&q);
    q = (QS){ "qvm_code", 4, NULL, (void *)(uintptr_t)&d_infoclass, 6, qvm_fixed, sizeof(qvm_fixed), 0 };
    guard("state.infoclass.qvm_code.basic", qvm_basic, &q);
    q_sweep(&q);
    q = (QS){ "qvm_alloc", 4, NULL, page, 6, qvm_fixed, sizeof(qvm_fixed), 0 };
    out("state.infoclass.qvm_alloc\tOK\t%d\t-\t-", page != NULL);
    if (page) {
        guard("state.infoclass.qvm_alloc.basic", qvm_basic, &q);
        q_sweep(&q);
        VirtualFree(page, 0, MEM_RELEASE);
    }
    if (ev) CloseHandle(ev);
    if (dir) p_NtClose(dir);
    VirtualFree(g_qbuf, 0, MEM_RELEASE);
    g_qbuf = NULL;
    g_qcap = 0;
}

/* =========================================================================================================
 * state.ui_wmi
 * ========================================================================================================= */
static void metrics_check(void *ctx)
{
    /* mode 0 exact, 1 ">0", 2 "&1"; screen sizes and DPI-scaled layout beyond these are host-specific */
    static const struct { const char *name; int idx, mode; } m[] = {
        { "SM_CLEANBOOT", 67, 0 }, { "SM_DEBUG", 22, 0 }, { "SM_SLOWMACHINE", 73, 0 }, { "SM_NETWORK", 63, 2 },
        { "SM_SWAPBUTTON", 23, 0 },
        { "SM_CXICON", 11, 0 }, { "SM_CYICON", 12, 0 }, { "SM_CXSMICON", 49, 0 }, { "SM_CYSMICON", 50, 0 },
        { "SM_CXCURSOR", 13, 0 }, { "SM_CYCURSOR", 14, 0 }, { "SM_CYCAPTION", 4, 1 }, { "SM_CXBORDER", 5, 0 },
        { "SM_CYBORDER", 6, 0 }, { "SM_CXFRAME", 32, 1 }, { "SM_CXVSCROLL", 2, 1 }, { "SM_CYHSCROLL", 3, 1 },
        { "SM_SECURE", 44, 0 }, { "SM_IMMENABLED", 82, 0 }, { "SM_MEDIACENTER", 87, 0 }, { "SM_STARTER", 88, 0 },
        { "SM_SHUTTINGDOWN", 0x2000, 0 },
    };
    typedef int (WINAPI *GetSystemMetrics_t)(int);
    GetSystemMetrics_t gsm = (GetSystemMetrics_t)sym("user32.dll", "GetSystemMetrics");
    size_t i;
    (void)ctx;
    if (!gsm) {
        out("state.ui_wmi.metrics\tSKIP:user32\t-\t-\t-");
        return;
    }
    for (i = 0; i < CNT(m); i++) {
        int v = gsm(m[i].idx);
        out("state.ui_wmi.metrics.%s\tOK\t%d\t-\t%s", m[i].name, m[i].mode == 1 ? v > 0 : m[i].mode == 2 ? v & 1 : v,
            m[i].mode == 1 ? "gt0" : m[i].mode == 2 ? "and1" : "-");
    }
}

static void syscolor_check(void *ctx)
{
    typedef DWORD (WINAPI *GetSysColor_t)(int);
    typedef HBRUSH (WINAPI *GetSysColorBrush_t)(int);
    GetSysColor_t gsc = (GetSysColor_t)sym("user32.dll", "GetSysColor");
    GetSysColorBrush_t gsb = (GetSysColorBrush_t)sym("user32.dll", "GetSysColorBrush");
    char c[32], b[32];
    int i;
    (void)ctx;
    if (!gsc || !gsb) {
        out("state.ui_wmi.syscolor\tSKIP:user32\t-\t-\t-");
        return;
    }
    for (i = 0; i <= 30; i++) {
        c[i] = (gsc(i) >> 24) == 0 ? '1' : '0';   /* a COLORREF has a zero high byte */
        b[i] = gsb(i) ? '1' : '0';
    }
    c[31] = b[31] = 0;
    out("state.ui_wmi.syscolor.valid_0_30\tOK\t%s\t-\t-", c);
    out("state.ui_wmi.syscolorbrush.nonnull_0_30\tOK\t%s\t-\t-", b);
    out("state.ui_wmi.syscolorbrush.99\tOK\t%d\t-\t-", gsb(99) != NULL);
}

/* WMI COM vtable slots (wbemcli.h) */
typedef struct { void **vt; } COMOBJ;
#define VT(o, i, ty) ((ty)((COMOBJ *)(o))->vt[i])
typedef ULONG (STDMETHODCALLTYPE *Release_t)(void *);
typedef HRESULT (STDMETHODCALLTYPE *ConnectServer_t)(void *, BSTR, BSTR, BSTR, BSTR, long, BSTR, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *GetObject_t)(void *, BSTR, long, void *, void **, void **);
typedef HRESULT (STDMETHODCALLTYPE *Get_t)(void *, LPCWSTR, long, VARIANT *, long *, long *);
typedef HRESULT (STDMETHODCALLTYPE *GetNames_t)(void *, LPCWSTR, long, VARIANT *, SAFEARRAY **);
typedef HRESULT (WINAPI *CoInitializeEx_t)(void *, DWORD);
typedef HRESULT (WINAPI *CoInitializeSecurity_t)(void *, LONG, void *, void *, DWORD, DWORD, void *, DWORD, void *);
typedef HRESULT (WINAPI *CoCreateInstance_t)(const GUID *, void *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *CoSetProxyBlanket_t)(void *, DWORD, DWORD, OLECHAR *, DWORD, DWORD, void *, DWORD);
typedef void (WINAPI *CoUninitialize_t)(void);
typedef BSTR (WINAPI *SysAllocString_t)(const OLECHAR *);
typedef void (WINAPI *SysFreeString_t)(BSTR);
typedef HRESULT (WINAPI *VariantClear_t)(VARIANT *);
typedef HRESULT (WINAPI *SafeArrayBound_t)(SAFEARRAY *, UINT, LONG *);
typedef HRESULT (WINAPI *SafeArrayDestroy_t)(SAFEARRAY *);

static const GUID CLSID_WbemLocator_ = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const GUID IID_IWbemLocator_ = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };

typedef struct { const WCHAR *cls; const WCHAR *props[11]; } WCLS;
static const WCLS g_wcls[] = {
    { L"Win32_OperatingSystem", { L"Caption", L"Version", L"BuildNumber", L"OSArchitecture", L"ProductType",
                                  L"SerialNumber", L"TotalVisibleMemorySize", L"LastBootUpTime", L"Locale", NULL } },
    { L"Win32_Processor", { L"Name", L"Manufacturer", L"NumberOfCores", L"NumberOfLogicalProcessors", L"ProcessorId",
                            L"MaxClockSpeed", L"Architecture", L"L2CacheSize", L"DeviceID", NULL } },
    { L"Win32_VideoController", { L"Name", L"AdapterRAM", L"DriverVersion", L"PNPDeviceID", L"VideoProcessor",
                                  L"CurrentHorizontalResolution", NULL } },
    { L"Win32_BaseBoard", { L"Manufacturer", L"Product", L"SerialNumber", L"Version", NULL } },
    { L"Win32_BIOS", { L"Manufacturer", L"SMBIOSBIOSVersion", L"SerialNumber", L"ReleaseDate", L"Version", NULL } },
    { L"Win32_DiskDrive", { L"Model", L"SerialNumber", L"Size", L"InterfaceType", L"PNPDeviceID", L"Index", NULL } },
    { L"Win32_NetworkAdapter", { L"MACAddress", L"Name", L"PNPDeviceID", L"AdapterTypeId", L"PhysicalAdapter",
                                 L"GUID", NULL } },
    { L"Win32_ComputerSystem", { L"Name", L"Manufacturer", L"Model", L"TotalPhysicalMemory", L"NumberOfProcessors",
                                 L"Domain", L"UserName", L"SystemType", NULL } },
    { L"Win32_PhysicalMemory", { L"Capacity", L"Speed", L"Manufacturer", L"PartNumber", L"SerialNumber",
                                 L"BankLabel", NULL } },
    { L"Win32_TitaniaNoSuchClass", { NULL } },
};

static VariantClear_t p_VariantClear;

static void wmi_prop(void *obj, const char *cls, const WCHAR *p)
{
    VARIANT v;
    long cim = -1;
    char b[64];
    HRESULT hr;
    memset(&v, 0, sizeof(v));
    hr = VT(obj, 4, Get_t)(obj, p, 0, &v, &cim, NULL);
    p_VariantClear(&v);
    out("state.ui_wmi.wmi.%s.%s\tOK\t%08lX\t-\tcim=%ld", cls, w2a(p, wcslen(p), b, sizeof(b)), (unsigned long)hr,
        SUCCEEDED(hr) ? cim : -1L);
}

static void wmi_check(void *ctx)
{
    CoInitializeEx_t coinit = (CoInitializeEx_t)sym("ole32.dll", "CoInitializeEx");
    CoInitializeSecurity_t cosec = (CoInitializeSecurity_t)sym("ole32.dll", "CoInitializeSecurity");
    CoCreateInstance_t cocreate = (CoCreateInstance_t)sym("ole32.dll", "CoCreateInstance");
    CoSetProxyBlanket_t coblanket = (CoSetProxyBlanket_t)sym("ole32.dll", "CoSetProxyBlanket");
    CoUninitialize_t couninit = (CoUninitialize_t)sym("ole32.dll", "CoUninitialize");
    SysAllocString_t bstr = (SysAllocString_t)sym("oleaut32.dll", "SysAllocString");
    SysFreeString_t bfree = (SysFreeString_t)sym("oleaut32.dll", "SysFreeString");
    SafeArrayBound_t lbound = (SafeArrayBound_t)sym("oleaut32.dll", "SafeArrayGetLBound");
    SafeArrayBound_t ubound = (SafeArrayBound_t)sym("oleaut32.dll", "SafeArrayGetUBound");
    SafeArrayDestroy_t sadestroy = (SafeArrayDestroy_t)sym("oleaut32.dll", "SafeArrayDestroy");
    void *loc = NULL, *svc = NULL;
    HRESULT hr, init;
    BSTR ns;
    size_t i, j;
    char a[64];
    (void)ctx;
    p_VariantClear = (VariantClear_t)sym("oleaut32.dll", "VariantClear");
    if (!coinit || !cosec || !cocreate || !coblanket || !couninit || !bstr || !bfree || !p_VariantClear || !lbound ||
        !ubound || !sadestroy) {
        out("state.ui_wmi.wmi\tSKIP:ole32\t-\t-\t-");
        return;
    }
    init = coinit(NULL, COINIT_MULTITHREADED);
    cosec(NULL, -1, NULL, NULL, 0 /* RPC_C_AUTHN_LEVEL_DEFAULT */, 3 /* IMPERSONATE */, NULL, 0, NULL);
    hr = cocreate(&CLSID_WbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_, &loc);
    out("state.ui_wmi.wmi.locator\tOK\t%08lX\t-\t-", (unsigned long)hr);
    if (SUCCEEDED(hr) && loc) {
        ns = bstr(L"ROOT\\CIMV2");
        hr = VT(loc, 3, ConnectServer_t)(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        bfree(ns);
        out("state.ui_wmi.wmi.connect\tOK\t%08lX\t-\t-", (unsigned long)hr);
        if (FAILED(hr)) svc = NULL;
        if (svc) coblanket(svc, 10 /* WINNT */, 0, NULL, 3 /* CALL */, 3 /* IMPERSONATE */, NULL, 0);
    }
    for (i = 0; svc && i < CNT(g_wcls); i++) {
        BSTR cn = bstr(g_wcls[i].cls);
        void *obj = NULL;
        SAFEARRAY *sa = NULL;
        LONG lo = 0, up = -1;
        hr = VT(svc, 6, GetObject_t)(svc, cn, 0, NULL, &obj, NULL);
        bfree(cn);
        w2a(g_wcls[i].cls, wcslen(g_wcls[i].cls), a, sizeof(a));
        if (FAILED(hr) || !obj) {
            out("state.ui_wmi.wmi.%s\tOK\t%08lX\t-\t-", a, (unsigned long)hr);
            continue;
        }
        /* GetNames(NULL, WBEM_FLAG_NONSYSTEM_ONLY): the class's own property count is schema, not host state */
        if (SUCCEEDED(VT(obj, 7, GetNames_t)(obj, NULL, 0x40, NULL, &sa)) && sa) {
            lbound(sa, 1, &lo);
            ubound(sa, 1, &up);
            sadestroy(sa);
        }
        out("state.ui_wmi.wmi.%s\tOK\t%08lX\t-\tprops=%ld", a, (unsigned long)hr, (long)(up - lo + 1));
        for (j = 0; g_wcls[i].props[j]; j++) wmi_prop(obj, a, g_wcls[i].props[j]);
        wmi_prop(obj, a, L"TitaniaNoSuchProp");
        VT(obj, 2, Release_t)(obj);
    }
    if (svc) VT(svc, 2, Release_t)(svc);
    if (loc) VT(loc, 2, Release_t)(loc);
    if (SUCCEEDED(init)) couninit();
}

/* ========================================================================================================= */
int main(void)
{
    typedef LONG (WINAPI *RtlGetVersion_t)(OSVERSIONINFOEXW *);
    typedef HRESULT (WINAPI *WerSetFlags_t)(DWORD);
    RtlGetVersion_t rgv = (RtlGetVersion_t)sym("ntdll.dll", "RtlGetVersion");
    WerSetFlags_t wsf = (WerSetFlags_t)sym("kernel32.dll", "WerSetFlags");
    BOOL wow = FALSE;

    g_kct_before = AT(void *, peb_ptr(), P_KCT) != NULL;
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    if (wsf) wsf(0x20u);   /* WER_FAULT_REPORTING_NO_UI */
#ifndef _MSC_VER
    SetUnhandledExceptionFilter(guard_filter);
#endif
    memset(&g_vi, 0, sizeof(g_vi));
    g_vi.dwOSVersionInfoSize = sizeof(g_vi);
    if (rgv) rgv(&g_vi);
    IsWow64Process(GetCurrentProcess(), &wow);
    GetSystemWindowsDirectoryW(g_windir, MAX_PATH);
    printf("#oracle v2 suite=state arch=%s flavor=%s os=%lu.%lu.%lu product=%u wow64=%d seed=0\n",
           sizeof(void *) == 8 ? "x64" : "x86",
#if defined(__MINGW32__)
           "mingw",
#elif defined(_DLL)
           "md",
#else
           "mt",
#endif
           (unsigned long)g_vi.dwMajorVersion, (unsigned long)g_vi.dwMinorVersion,
           (unsigned long)g_vi.dwBuildNumber, (unsigned)g_vi.wProductType, wow != 0);

    nt_init();
    d_reg();
    d_objns();
    guard("state.kuser", kuser_check, NULL);
    guard("state.peb.teb", teb_check, NULL);
    guard("state.peb", peb_check, NULL);
    d_infoclass();
    guard("state.ui_wmi.metrics", metrics_check, NULL);
    guard("state.ui_wmi.syscolor", syscolor_check, NULL);
    guard("state.ui_wmi.wmi", wmi_check, NULL);
#ifdef STATE_ORACLE_GUARD_SELFTEST   /* -D...: the guard must turn a fault into a row and carry on */
    guard("state.selftest", (void (*)(void *))(uintptr_t)8, NULL);
#endif
    out("state.done\tOK\t1\t-\t-");
    return 0;
}
