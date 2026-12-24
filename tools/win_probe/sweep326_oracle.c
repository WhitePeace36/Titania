/*
 * sweep326_oracle.c - suite "q1440vers": what a program is told about the version of Windows (WW7-6), by its manifest and by its header.
 *   m  vers.exe (run21/vers.c, bytes in vers.inc) with each manifest;  h  without a manifest and other versions in the header;  d  asked from a DLL
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include "vers.inc"
#include "bytes_run.inc"
#define G7 "{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"
#define G8 "{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"
#define G81 "{1f676c76-80e1-4239-95bb-83d0f6d0da78}"
#define G10 "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"
#define GV "{e2011457-1546-43c5-a5fe-008deee3d3f0}"
#define A_ "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>"
#define Z_ "</assembly>"
#define C_ "<compatibility xmlns='urn:schemas-microsoft-com:compatibility.v1'><application>"
#define D_ "</application></compatibility>"
#define OS(g) "<supportedOS Id='" g "'/>"
#define UAC "<trustInfo xmlns='urn:schemas-microsoft-com:asm.v3'><security><requestedPrivileges><requestedExecutionLevel level='asInvoker' uiAccess='false'/></requestedPrivileges></security></trustInfo>"
static const struct { const char *n, *m; WORD os, sub; } x[] = {   /* os, sub: major << 8 | minor, 0 as built */
    { "no_manifest", NULL, 0x600, 0x600 }, { "only_assembly", A_ Z_, 0x600, 0x600 }, { "only_trustInfo", A_ UAC Z_, 0x600, 0x600 }, { "empty_compatibility", A_ C_ D_ Z_, 0x600, 0x600 },
    { "vista", A_ C_ OS(GV) D_ Z_, 0x600, 0x600 }, { "win7", A_ C_ OS(G7) D_ Z_, 0x600, 0x600 }, { "win8", A_ C_ OS(G8) D_ Z_, 0x600, 0x600 }, { "win81", A_ C_ OS(G81) D_ Z_, 0x600, 0x600 }, { "win10", A_ C_ OS(G10) D_ Z_, 0x600, 0x600 },
    { "vista_to_win81", A_ C_ OS(GV) OS(G7) OS(G8) OS(G81) D_ Z_, 0x600, 0x600 }, { "win7_win10", A_ C_ OS(G7) OS(G10) D_ Z_, 0x600, 0x600 }, { "unknown_guid", A_ C_ OS("{11111111-2222-3333-4444-555555555555}") D_ Z_, 0x600, 0x600 },
    { "os_6_3", NULL, 0x603, 0x600 }, { "os_10_0", NULL, 0xA00, 0x600 }, { "subsystem_10_0", NULL, 0x600, 0xA00 }, { "os_and_subsystem_10_0", NULL, 0xA00, 0xA00 }, { "os_and_subsystem_6_3", NULL, 0x603, 0x603 }, { "os_4_0_subsystem_5_2", NULL, 0x400, 0x502 }, { "win81.os_and_subsystem_10_0", A_ C_ OS(G81) D_ Z_, 0xA00, 0xA00 }, { "only_assembly.os_and_subsystem_10_0", A_ Z_, 0xA00, 0xA00 } };
static int make(const WCHAR *f, const unsigned long long *d, DWORD n, const char *m, int id, WORD os, WORD sub)
{
    BYTE *b = malloc(n); IMAGE_NT_HEADERS *h; HANDLE u; int ok; memcpy(b, d, n); h = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew); h->OptionalHeader.MajorOperatingSystemVersion = os >> 8; h->OptionalHeader.MinorOperatingSystemVersion = os & 255; h->OptionalHeader.MajorSubsystemVersion = sub >> 8; h->OptionalHeader.MinorSubsystemVersion = sub & 255;
    ok = drop(f, b, n); free(b); u = BeginUpdateResourceW(f, TRUE); if (!u) return -(int)GetLastError(); if (m && !UpdateResourceA(u, (char *)24, (char *)(ULONG_PTR)id, 0x409, (void *)m, (DWORD)strlen(m))) ok = 0; if (!EndUpdateResourceW(u, FALSE)) ok = -(int)GetLastError(); return ok;
}
static void files(void) { WCHAR s[MAX_PATH], t[MAX_PATH]; GetSystemDirectoryW(s, MAX_PATH); wcscat(s, L"\\kernel32.dll"); CopyFileW(s, path_in(t, L"k32copy.dll"), FALSE); GetWindowsDirectoryW(s, MAX_PATH); wcscat(s, L"\\explorer.exe"); CopyFileW(s, path_in(t, L"expcopy.exe"), FALSE); }
static void grp_exe(int arg)
{
    int i; WCHAR f[MAX_PATH], a[MAX_PATH + 20], n[40]; files(); for (i = arg ? 12 : 0; i < (arg ? 20 : 12); i++) { int ok; _snwprintf(n, 40, L"vers%d.exe", i); ok = make(path_in(f, n), x_exe, n_exe, x[i].m, 1, x[i].os, x[i].sub); if (CASE("%s.made", x[i].n)) { g_ret = 0; ROWST("%d", ok); } _snwprintf(a, MAX_PATH + 20, L" \"%ls\"", g_dir); run_lines(x[i].n, f, a, g_dir, 6000); }
}
static void grp_dll(int arg)
{
    static const struct { const char *n; int exe, dll, ctx; } c[] = { { "exe_none.dll_none", 0, 0, 0 }, { "exe_none.dll_win10", 0, 8, 0 }, { "exe_none.dll_win10.context_active", 0, 8, 1 }, { "exe_win10.dll_win7", 8, 5, 0 }, { "exe_win10.dll_win7.context_active", 8, 5, 1 }, { "exe_win10.dll_none", 8, 0, 0 } };
    int i; WCHAR f[MAX_PATH], d[MAX_PATH], a[2 * MAX_PATH + 20], n[40]; (void)arg; files(); for (i = 0; i < 6; i++) { int ok; _snwprintf(n, 40, L"e%d.exe", i); ok = make(path_in(f, n), x_exe, n_exe, x[c[i].exe].m, 1, 0x600, 0x600); _snwprintf(n, 40, L"d%d.dll", i); ok = 10 * ok + make(path_in(d, n), x_dll, n_dll, x[c[i].dll].m, 2, 0x600, 0x600); if (CASE("%s.made", c[i].n)) { g_ret = 0; ROWST("%d", ok); } _snwprintf(a, 2 * MAX_PATH + 20, L" \"%ls\" \"%ls\"%ls", g_dir, d, c[i].ctx ? L" ctx" : L""); run_lines(c[i].n, f, a, g_dir, 6000); }
}
static const Group groups[] = { { "m", grp_exe, 0, 0, 30000 }, { "h", grp_exe, 1, 0, 25000 }, { "d", grp_dll, 0, 0, 25000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440vers"); }
