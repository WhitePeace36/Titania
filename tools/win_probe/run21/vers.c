/* vers.c - what a program is told about the version of Windows (WW7-6). vers.exe, and vers.dll (-DDLL) that asks the same from inside a DLL. sweep326_oracle.c writes the variants.
 * vers.exe FOLDER [DLL [ctx]]: rows "name=value" */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
typedef LONG (NTAPI *PV)(OSVERSIONINFOEXW *);
static void ver_of(const char *n, const WCHAR *f)
{
    static BYTE b[70000]; int k; HMODULE v = LoadLibraryW(L"version.dll"); 
    BOOL (WINAPI *gi)(const WCHAR *, DWORD, DWORD, void *) = (void *)GetProcAddress(v, "GetFileVersionInfoW"), (WINAPI *gx)(DWORD, const WCHAR *, DWORD, DWORD, void *) = (void *)GetProcAddress(v, "GetFileVersionInfoExW"), (WINAPI *q)(const void *, const WCHAR *, void **, UINT *) = (void *)GetProcAddress(v, "VerQueryValueW");
    DWORD (WINAPI *gs)(const WCHAR *, DWORD *) = (void *)GetProcAddress(v, "GetFileVersionInfoSizeW");
    for (k = 0; k < 2; k++) { VS_FIXEDFILEINFO *i = 0; UINT l = 0; WCHAR *s = 0, *p = 0, sub[80]; WORD *tr = 0; DWORD z = 0; BOOL ok; memset(b, 0, sizeof b); SetLastError(0); ok = k ? gx(2 /* FILE_VER_GET_NEUTRAL */, f, 0, sizeof b, b) : gi(f, 0, sizeof b, b); printf("%s.%s=%d/%lu size %s", n, k ? "neutral" : "plain", ok, ok ? 0 : GetLastError(), gs(f, &z) ? "yes" : "0"); if (!ok) { puts(""); continue; }
        q(b, L"\\", (void **)&i, &l); if (i) printf(" file %u.%u.%u product %u.%u.%u", HIWORD(i->dwFileVersionMS), LOWORD(i->dwFileVersionMS), HIWORD(i->dwFileVersionLS), HIWORD(i->dwProductVersionMS), LOWORD(i->dwProductVersionMS), HIWORD(i->dwProductVersionLS));
        if (q(b, L"\\VarFileInfo\\Translation", (void **)&tr, &l) && l >= 4) { wsprintfW(sub, L"\\StringFileInfo\\%04x%04x\\FileVersion", tr[0], tr[1]); q(b, sub, (void **)&s, &l); wsprintfW(sub, L"\\StringFileInfo\\%04x%04x\\ProductVersion", tr[0], tr[1]); q(b, sub, (void **)&p, &l); if (s) printf(" text %.10ls", s); if (p) printf(" / %.10ls", p); } puts(""); }
}
static void verify(const char *n, DWORD mask, BYTE op, DWORD ma, DWORD mi, DWORD bu)
{
    OSVERSIONINFOEXW v = { sizeof v }; DWORDLONG c = 0; BOOL a; DWORD e; LONG s; LONG (NTAPI *rv)(OSVERSIONINFOEXW *, ULONG, ULONGLONG) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "RtlVerifyVersionInfo");
    v.dwMajorVersion = ma; v.dwMinorVersion = mi; v.dwBuildNumber = bu; if (mask & VER_MAJORVERSION) c = VerSetConditionMask(c, VER_MAJORVERSION, op); if (mask & VER_MINORVERSION) c = VerSetConditionMask(c, VER_MINORVERSION, op); if (mask & VER_BUILDNUMBER) c = VerSetConditionMask(c, VER_BUILDNUMBER, op); if (mask & VER_SERVICEPACKMAJOR) c = VerSetConditionMask(c, VER_SERVICEPACKMAJOR, op);
    SetLastError(0); a = VerifyVersionInfoW(&v, mask, c); e = a ? 0 : GetLastError(); s = rv(&v, mask, c); printf("verify.%s=%d/%lu Rtl %08lX\n", n, a, e, (ULONG)s);
}
static void report(const WCHAR *dir)
{
    static const WCHAR *const sys[] = { L"kernel32.dll", L"ntdll.dll", L"user32.dll", L"kernelbase.dll", L"notepad.exe" }; HMODULE nt = GetModuleHandleW(L"ntdll"); OSVERSIONINFOEXW x = { sizeof x }; OSVERSIONINFOA a = { sizeof a }; DWORD g = GetVersion(), ma = 0, mi = 0, bu = 0; BYTE *peb, *ku = (BYTE *)0x7FFE0000; int i, w = sizeof(void *) == 8; WCHAR p[MAX_PATH], win[MAX_PATH]; HKEY k; void (NTAPI *nn)(DWORD *, DWORD *, DWORD *) = (void *)GetProcAddress(nt, "RtlGetNtVersionNumbers");
    BOOL r = GetVersionExW((OSVERSIONINFOW *)&x);
#ifdef _WIN64
    peb = *(BYTE **)(__readgsqword(0x30) + 0x60);
#else
    peb = *(BYTE **)(__readfsdword(0x18) + 0x30);
#endif
    printf("GetVersion=%u.%u.%u platform bit %lu\n", LOBYTE(g), HIBYTE(g), HIWORD(g) & 0x7FFF, g >> 31);
    printf("GetVersionExW=%d %lu.%lu.%lu platform %lu csd \"%ls\" sp %u.%u suite %X type %u\n", r, x.dwMajorVersion, x.dwMinorVersion, x.dwBuildNumber, x.dwPlatformId, x.szCSDVersion, x.wServicePackMajor, x.wServicePackMinor, x.wSuiteMask, x.wProductType);
    r = GetVersionExA(&a); printf("GetVersionExA=%d %lu.%lu.%lu platform %lu csd \"%s\"\n", r, a.dwMajorVersion, a.dwMinorVersion, a.dwBuildNumber, a.dwPlatformId, a.szCSDVersion);
    memset(&x, 0, sizeof x); x.dwOSVersionInfoSize = sizeof x; ((PV)(void *)GetProcAddress(nt, "RtlGetVersion"))(&x); printf("RtlGetVersion=%lu.%lu.%lu\n", x.dwMajorVersion, x.dwMinorVersion, x.dwBuildNumber);
    nn(&ma, &mi, &bu); printf("RtlGetNtVersionNumbers=%lu.%lu.%lu %lX\n", ma, mi, bu & 0xFFFF, bu >> 28);
    printf("PEB=%lu.%lu.%u csd %u platform %lu subsystem %lu %lu.%lu\n", *(DWORD *)(peb + (w ? 0x118 : 0xA4)), *(DWORD *)(peb + (w ? 0x11C : 0xA8)), *(WORD *)(peb + (w ? 0x120 : 0xAC)), *(WORD *)(peb + (w ? 0x122 : 0xAE)), *(DWORD *)(peb + (w ? 0x124 : 0xB0)), *(DWORD *)(peb + (w ? 0x128 : 0xB4)), *(DWORD *)(peb + (w ? 0x12C : 0xB8)), *(DWORD *)(peb + (w ? 0x130 : 0xBC)));
    printf("KUSER=%lu.%lu.%lu\n", *(DWORD *)(ku + 0x26C), *(DWORD *)(ku + 0x270), *(DWORD *)(ku + 0x260) & 0xFFFF);
    { BYTE q[1200]; SIZE_T n = 0; DWORD *d = (DWORD *)q; memset(q, 0, sizeof q); r = QueryActCtxW(0, NULL, NULL, CompatibilityInformationInActivationContext, q, sizeof q, &n); printf("actctx=%d/%lu elements %lu", r, r ? 0 : GetLastError(), d[0]); if (r) for (i = 0; i < (int)d[0] && i < 8; i++) { int at = w ? 8 + i * 32 : 4 + i * 24; printf(" {%08lX type %lu}", *(DWORD *)(q + at), *(DWORD *)(q + at + 16)); } puts(""); }
    verify("build_ge_22000", VER_BUILDNUMBER, VER_GREATER_EQUAL, 0, 0, 22000); verify("build_eq_9200", VER_BUILDNUMBER, VER_EQUAL, 0, 0, 9200); verify("build_eq_26100", VER_BUILDNUMBER, VER_EQUAL, 0, 0, 26100); verify("build_eq_9600", VER_BUILDNUMBER, VER_EQUAL, 0, 0, 9600); verify("major_ge_10", VER_MAJORVERSION, VER_GREATER_EQUAL, 10, 0, 0); verify("major_eq_6", VER_MAJORVERSION, VER_EQUAL, 6, 0, 0); verify("6_2_eq", VER_MAJORVERSION | VER_MINORVERSION, VER_EQUAL, 6, 2, 0); verify("6_3_eq", VER_MAJORVERSION | VER_MINORVERSION, VER_EQUAL, 6, 3, 0); verify("6_1_eq", VER_MAJORVERSION | VER_MINORVERSION, VER_EQUAL, 6, 1, 0);
    verify("IsWindows8", VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL, 6, 2, 0); verify("IsWindows8Point1", VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL, 6, 3, 0); verify("IsWindows10", VER_MAJORVERSION | VER_MINORVERSION | VER_SERVICEPACKMAJOR, VER_GREATER_EQUAL, 10, 0, 0); verify("10_0_build_ge_22000", VER_MAJORVERSION | VER_MINORVERSION | VER_BUILDNUMBER, VER_GREATER_EQUAL, 10, 0, 22000);
    GetSystemDirectoryW(win, MAX_PATH); ver_of("kernel32.by_name", L"kernel32.dll"); for (i = 0; i < 5; i++) { char n[60]; wsprintfW(p, L"%ls\\%ls", win, sys[i]); sprintf(n, "%ls.full_path", sys[i]); ver_of(n, p); }
    GetWindowsDirectoryW(win, MAX_PATH); wsprintfW(p, L"%ls\\explorer.exe", win); ver_of("explorer", p); wsprintfW(p, L"%ls\\k32copy.dll", dir); ver_of("copy_of_kernel32", p); wsprintfW(p, L"%ls\\expcopy.exe", dir); ver_of("copy_of_explorer", p);
    { WCHAR s[60] = L"?"; DWORD l = sizeof s; if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &k)) { RegQueryValueExW(k, L"CurrentVersion", 0, 0, (BYTE *)s, &l); printf("registry=CurrentVersion %ls", s); l = sizeof s; RegQueryValueExW(k, L"CurrentBuild", 0, 0, (BYTE *)s, &l); printf(" build %ls\n", s); } }
    fflush(stdout);
}
#ifdef DLL
__declspec(dllexport) void ask(const WCHAR *d) { report(d); }
#else
int wmain(int c, WCHAR **v)
{
    setvbuf(stdout, 0, _IOFBF, 1 << 16); if (c < 2) return 2;
    if (c == 2) report(v[1]);
    else { HMODULE m = LoadLibraryW(v[2]); void (*f)(const WCHAR *) = (void *)GetProcAddress(m, "ask"); if (!f) { printf("dll=%lu\n", GetLastError()); return 1; }
        if (c > 3) { ACTCTXW x = { sizeof x }; HANDLE h; ULONG_PTR k; x.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID; x.lpSource = v[2]; x.lpResourceName = MAKEINTRESOURCEW(2); h = CreateActCtxW(&x); printf("CreateActCtx=%d/%lu", h != INVALID_HANDLE_VALUE, h != INVALID_HANDLE_VALUE ? 0 : GetLastError()); printf(" activated %d\n", ActivateActCtx(h, &k)); }
        f(v[1]); }
    return 0;
}
#endif
