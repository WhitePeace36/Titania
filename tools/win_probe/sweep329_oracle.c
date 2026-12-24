/*
 * sweep329_oracle.c - suite "q1440wow": questions 395 to 402.
 *   subsys  WW7-6: a program with other versions in its header, with and without a load configuration
 *   regedit, regtext  scans/wave4-32bit.md 1 and 2: regedit.exe and strings a 32-bit program writes to the registry;  data  the same 3: datafiles of 3 GB and more
 *   r8  the same 4: VarR8Pow and VarR8FromDec by control word;  full  the same 5 and scans/wave4-oom.md 1, 3, 4: calls without address space;  write  wave4-oom.md 2: WinHttpWriteData
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <winhttp.h>
#include <oleauto.h>
#include <float.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "winhttp.lib")
#endif
static void sv_work(int m) { (void)m; }
static DWORD exec(const WCHAR *app, const WCHAR *line, DWORD ms, char *out, DWORD n, BOOL *wow) /* exit code, FFFFFFFF not started */
{
    WCHAR c[1200], f[MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE h; DWORD e = 0xFFFFFFFF, g = 0; path_in(f, L"exec.txt"); h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = h; if (out) *out = 0;
    _snwprintf(c, 1200, L"%ls", line); if (CreateProcessW(app, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { if (wow) IsWow64Process(pi.hProcess, wow); if (WaitForSingleObject(pi.hProcess, ms)) TerminateProcess(pi.hProcess, 0xDEAD); GetExitCodeProcess(pi.hProcess, &e); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); if (out) { SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, out, n - 1, &g, NULL); out[g] = 0; } } CloseHandle(h); return e;
}
/* ==== subsys ==== */
static int subsys_child(void) { OSVERSIONINFOEXW v; BYTE *peb; void *pbi[6]; memset(&v, 0, sizeof v); v.dwOSVersionInfoSize = sizeof v; GetVersionExW((OSVERSIONINFOW *)&v); g_nt = GetModuleHandleW(L"ntdll.dll"); NT(LONG, "NtQueryInformationProcess", HANDLE, int, void *, ULONG, ULONG *)(GetCurrentProcess(), 0, pbi, sizeof pbi, NULL); peb = pbi[1]; peb += sizeof(void *) == 8 ? 0x118 : 0xA4; printf("GetVersionEx %lu.%lu.%lu PEB %lu.%lu.%u subsystem %lu.%lu", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber, ((DWORD *)peb)[0], ((DWORD *)peb)[1], *(WORD *)(peb + 8), ((DWORD *)peb)[5], ((DWORD *)peb)[6]); return 0; }
static void grp_subsys(int arg)
{
    static const struct { WORD os, sub; int man; } x[] = { { 0x600, 0x600, 0 }, { 0x600, 0x601, 0 }, { 0x600, 0x602, 0 }, { 0x600, 0x603, 0 }, { 0x600, 0xA00, 0 }, { 0x603, 0x603, 0 }, { 0xA00, 0xA00, 0 }, { 0xA00, 0x600, 0 }, { 0x600, 0xA00, 1 }, { 0xA00, 0xA00, 1 }, { 0xA00, 0x600, 1 }, { 0x603, 0x600, 1 }, { 0x600, 0xA00, 2 }, { 0xA00, 0xA00, 2 }, { 0xA00, 0xA01, 0 }, { 0x602, 0x600, 0 }, { 0x601, 0x600, 0 }, { 0xB00, 0x600, 0 }, { 0x600, 0x60A, 0 } }; static const char *const mn[] = { "", ".manifest_without_compatibility", ".manifest_8.1" };
    static const char m1[] = "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'></assembly>", m2[] = "<?xml version='1.0' encoding='UTF-8' standalone='yes'?><assembly xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'><compatibility xmlns='urn:schemas-microsoft-com:compatibility.v1'><application><supportedOS Id='{1f676c76-80e1-4239-95bb-83d0f6d0da78}'/></application></compatibility></assembly>";
    int i, k; (void)arg; for (k = 0; k < 2; k++) for (i = 0; i < 19; i++) if (CASE("%s.os_%d.%d.subsystem_%d.%d%s", k ? "no_load_configuration" : "as_built", x[i].os >> 8, x[i].os & 255, x[i].sub >> 8, x[i].sub & 255, mn[x[i].man])) {
        WCHAR f[MAX_PATH], me[MAX_PATH], n[30], c[MAX_PATH + 20]; char out[400]; HANDLE u, h; IMAGE_DOS_HEADER d; IMAGE_NT_HEADERS nt; DWORD g, e; const char *m = x[i].man == 1 ? m1 : m2; int lc; _snwprintf(n, 30, L"sub%d_%d.exe", k, i); GetModuleFileNameW(NULL, me, MAX_PATH); path_in(f, n); CopyFileW(me, f, FALSE); u = BeginUpdateResourceW(f, TRUE); if (x[i].man) UpdateResourceA(u, (char *)24, (char *)1, 0x409, (void *)m, (DWORD)strlen(m)); e = EndUpdateResourceW(u, FALSE) ? 0 : GetLastError();
        h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); ReadFile(h, &d, sizeof d, &g, NULL); SetFilePointer(h, d.e_lfanew, NULL, FILE_BEGIN); ReadFile(h, &nt, sizeof nt, &g, NULL); lc = nt.OptionalHeader.DataDirectory[10].Size != 0; nt.OptionalHeader.MajorOperatingSystemVersion = x[i].os >> 8; nt.OptionalHeader.MinorOperatingSystemVersion = x[i].os & 255; nt.OptionalHeader.MajorSubsystemVersion = x[i].sub >> 8; nt.OptionalHeader.MinorSubsystemVersion = x[i].sub & 255; if (k) memset(&nt.OptionalHeader.DataDirectory[10], 0, sizeof(IMAGE_DATA_DIRECTORY)); SetFilePointer(h, d.e_lfanew, NULL, FILE_BEGIN); WriteFile(h, &nt, sizeof nt, &g, NULL); CloseHandle(h);
        _snwprintf(c, MAX_PATH + 20, L"\"%ls\" subsys", f); o_[0] = 0; SetLastError(0); g = exec(NULL, c, 5000, out, sizeof out, NULL); SAY("load configuration in the file: %d; ", lc); if (e) SAY("resources: %lu; ", e); if (g == 0xFFFFFFFF) SAY("not started"); else SAY("exit code=%lX %s", g, out); put_row(); DeleteFileW(f); }
}
/* ==== regedit, regtext ==== */
#if defined(_WIN64)
#define RDIR(x) (void)(x)
#else
#define RDIR(x) do { static void *old; if (x) Wow64DisableWow64FsRedirection(&old); else Wow64RevertWow64FsRedirection(old); } while (0)
#endif
static void grp_regedit(int arg)
{
    static const WCHAR *const p[] = { L"C:\\Windows\\regedit.exe", L"C:\\Windows\\SysWOW64\\regedit.exe", L"C:\\Windows\\system32\\reg.exe", L"C:\\Windows\\notepad.exe", L"C:\\Windows\\explorer.exe", L"C:\\Windows\\REGEDIT.EXE", L"C:\\Windows\\.\\regedit.exe", L"C:\\Windows\\system32\\..\\regedit.exe" }; int i, k; (void)arg;
    for (i = 0; i < 8; i++) for (k = 0; k < 2; k++) if (CASE("machine.%d_%ls%s", i, wcsrchr(p[i], '\\') + 1, k ? ".redirection_off" : "")) { HANDLE h; BYTE b[1024]; DWORD g = 0; WCHAR fin[MAX_PATH] = L""; o_[0] = 0; SAY("%ls ", p[i]); if (k) RDIR(1); h = CreateFileW(p[i], GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) SAY("error %lu", GetLastError()); else { ReadFile(h, b, sizeof b, &g, NULL); GetFinalPathNameByHandleW(h, fin, MAX_PATH, 0); SAY("machine=%X final=%ls", *(WORD *)(b + *(DWORD *)(b + 0x3C) + 4), fin); CloseHandle(h); } if (k) RDIR(0); put_row(); }
    for (i = 0; i < 4; i++) if (CASE("import_by.%s", i == 0 ? "regedit_full_path" : i == 1 ? "SysWOW64_regedit" : i == 2 ? "regedit_name_only" : "regedit_application_name")) { WCHAR f[MAX_PATH], c[2 * MAX_PATH]; HANDLE h; DWORD g, e; BOOL w = 9; HKEY y; static const char t[] = "REGEDIT4\r\n\r\n[HKEY_LOCAL_MACHINE\\Software\\q1440import]\r\n\"v\"=\"x\"\r\n\r\n"; path_in(f, L"x.reg"); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, t, sizeof t - 1, &g, NULL); CloseHandle(h);
        _snwprintf(c, 2 * MAX_PATH, L"%ls /s \"%ls\"", i == 1 ? p[1] : i == 2 ? L"regedit" : p[0], f); o_[0] = 0; SetLastError(0); e = exec(i == 3 ? p[0] : NULL, c, 8000, NULL, 0, &w); SAY("exit code=%lX/%lu IsWow64Process=%d", e, e == 0xFFFFFFFF ? GetLastError() : 0, w); SAY(" 64-bit view=%s", RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\q1440import", 0, KEY_READ | KEY_WOW64_64KEY, &y) ? "no" : "written"); SAY(" 32-bit view=%s", RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\q1440import", 0, KEY_READ | KEY_WOW64_32KEY, &y) ? "no" : "written"); RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"Software\\q1440import", KEY_WOW64_64KEY, 0); RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"Software\\q1440import", KEY_WOW64_32KEY, 0); put_row(); }
}
static void grp_regtext(int arg)
{
    static const struct { const char *n; HKEY r; const WCHAR *k; } ks[] = { { "HKCU_Software", HKEY_CURRENT_USER, L"Software\\q1440t" }, { "HKLM_Software", HKEY_LOCAL_MACHINE, L"Software\\q1440t" }, { "HKCU_Classes", HKEY_CURRENT_USER, L"Software\\Classes\\q1440t" }, { "HKLM_Classes_CLSID_InprocServer32", HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\{14401440-1440-1440-1440-144014401440}\\InprocServer32" }, { "HKLM_App_Paths", HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\q1440t.exe" }, { "HKLM_Uninstall", HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\q1440t" }, { "HKLM_SYSTEM", HKEY_LOCAL_MACHINE, L"SYSTEM\\q1440t" } };
    static const WCHAR *const tx[] = { L"%ProgramFiles%\\x", L"%programfiles%\\x", L"%commonprogramfiles%\\x", L"%CommonProgramFiles%\\x", L" %ProgramFiles%\\x", L"C:\\Windows\\system32\\x.dll", L"%SystemRoot%\\system32\\x.dll", L"%ProgramFiles%", L"C:\\Program Files\\x", L"\"%ProgramFiles%\\x\"", L"%ProgramW6432%\\x" }; static const DWORD ty[] = { REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ }; static const char *const tn[] = { "REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ" }; int i, w, t, j, nt; (void)arg;
    for (i = 0; i < 7; i++) for (w = 0; w < 2; w++) for (nt = 0; nt < 2; nt++) for (t = 0; t < 3; t++) if ((!nt || i < 2) && CASE("%s.%s%s.%s", ks[i].n, nt ? "NtSetValueKey" : "RegSetValueExW", w ? ".KEY_WOW64_64KEY" : "", tn[t])) { HKEY y, z; WCHAR n[8], b[80]; DWORD l, ty2; o_[0] = 0; if (RegCreateKeyExW(ks[i].r, ks[i].k, 0, NULL, 0, KEY_ALL_ACCESS | (w ? KEY_WOW64_64KEY : 0), NULL, &y, NULL)) { SAY("no key"); put_row(); continue; }
        for (j = 0; j < 11; j++) { memset(b, 0, sizeof b); wcscpy(b, tx[j]); l = (DWORD)(2 * wcslen(b) + 2 + (t == 2 ? 2 : 0)); _snwprintf(n, 8, L"v%d", j); if (nt) { UStr u; ustr(&u, n); NT(NTS, "NtSetValueKey", HANDLE, UStr *, ULONG, ULONG, void *, ULONG)(y, &u, 0, ty[t], b, l); } else RegSetValueExW(y, n, 0, ty[t], (BYTE *)b, l); }
        z = y; for (j = 0; j < 11; j++) { memset(b, 0, sizeof b); l = sizeof b - 4; ty2 = 0; _snwprintf(n, 8, L"v%d", j); RegQueryValueExW(z, n, NULL, &ty2, (BYTE *)b, &l); if (wcscmp(b, tx[j])) SAY(" [%ls -> %ls, %lu bytes]", tx[j], b, l); } if (!o_[0]) SAY("read here: nothing changed"); SAY(";");
        { WCHAR c[600]; static char out[6000]; char *q; DWORD e; const WCHAR *root = ks[i].r == HKEY_CURRENT_USER ? L"HKCU" : L"HKLM"; int ch = 0; _snwprintf(c, 600, L"C:\\Windows\\%ls\\reg.exe query \"%ls\\%ls\" %ls", sizeof(void *) == 4 ? L"Sysnative" : L"System32", root, ks[i].k, w || sizeof(void *) == 8 ? L"/reg:64" : L"/reg:32"); e = exec(NULL, c, 6000, out, sizeof out, NULL); SAY(" a 64-bit program reads (%lX):", e); for (j = 0; j < 11 && !e; j++) { char v[12], want[80]; sprintf(v, "    v%d  ", j); q = strstr(out, v); if (!q) { SAY(" v%d missing", j); continue; } q += strlen(v); while (*q == ' ') q++; q = strstr(q, "  "); if (!q) continue; while (*q == ' ') q++; wcstombs(want, tx[j], 80); { size_t wl = strcspn(q, "\r\n"); if (tx[j][0] == ' ') continue; if (wl != strlen(want) || strncmp(q, want, wl)) { ch++; SAY(" [%s -> %.*s]", want, (int)wl, q); } } } if (!ch && !e) SAY(" nothing changed"); }
        put_row(); RegCloseKey(y); RegDeleteKeyExW(ks[i].r, ks[i].k, w ? KEY_WOW64_64KEY : 0, 0); if (i == 3) { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\{14401440-1440-1440-1440-144014401440}", w ? KEY_WOW64_64KEY : 0, 0); } }
}
/* ==== data ==== */
static void grp_data(int arg)
{
    static const ULONGLONG sz[] = { 0x100000, 0x7FFF0000, 0xC0000000ull, 0xFFFF0000ull, 0x100000000ull, 0x100010000ull }; static const struct { const char *n; DWORD f; } fl[] = { { "DATAFILE", 2 }, { "IMAGE_RESOURCE", 0x20 }, { "none", 0 }, { "DATAFILE_EXCLUSIVE", 0x40 } }; int i, k; (void)arg;
    for (i = 0; i < 6; i++) for (k = 0; k < 4; k++) if (CASE("size_%llX.%s", (unsigned long long)sz[i], fl[k].n)) { WCHAR f[MAX_PATH], me[MAX_PATH]; HANDLE h, m; LARGE_INTEGER l; DWORD g; HMODULE q; path_in(f, L"big.dll"); GetModuleFileNameW(NULL, me, MAX_PATH); CopyFileW(me, f, FALSE); h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); g = 0; DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &g, NULL); l.QuadPart = (LONGLONG)sz[i]; SetFilePointerEx(h, l, NULL, FILE_BEGIN); o_[0] = 0; if (!SetEndOfFile(h)) SAY("SetEndOfFile=%lu ", GetLastError()); CloseHandle(h);
        SetLastError(0); q = LoadLibraryExW(f, NULL, fl[k].f); g = GetLastError(); SAY("LoadLibraryEx=%s/%lu", q ? "loaded" : "NULL", q ? 0 : g); if (q) FreeLibrary(q); h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); m = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL); SAY(" CreateFileMapping=%s/%lu", m ? "ok" : "NULL", m ? 0 : GetLastError()); { void *v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0); SAY(" MapViewOfFile(whole)=%s/%lu", v ? "ok" : "NULL", v ? 0 : GetLastError()); if (v) UnmapViewOfFile(v); } CloseHandle(m); CloseHandle(h); put_row(); DeleteFileW(f); }
}
/* ==== r8 ==== */
static void grp_r8(int arg)
{
    static const double a[][2] = { { 7, 250.3 }, { 10, 300 }, { 1.05, 30 }, { 2, 0.5 }, { 10, -5 }, { 1.0000001, 1e7 }, { 0.1, 3 } }; int m, i; (void)arg;
    for (m = 0; m < 3; m++) if (CASE("control_word_%s", m == 0 ? "53_bits" : m == 1 ? "24_bits" : "64_bits")) { o_[0] = 0;
#if defined(_WIN64)
        if (m) { SKIPROW("no_x87_precision_on_x64"); continue; }
#else
        _controlfp(m == 0 ? _PC_53 : m == 1 ? _PC_24 : _PC_64, _MCW_PC);
#endif
        for (i = 0; i < 7; i++) { double r = 0; unsigned long long b; HRESULT h = VarR8Pow(a[i][0], a[i][1], &r); memcpy(&b, &r, 8); SAY(" %g^%g=%08lX %016llX", a[i][0], a[i][1], (unsigned long)h, b); } for (i = 11; i <= 28; i++) { DECIMAL d; double r = 0; unsigned long long b; memset(&d, 0, sizeof d); d.Lo64 = 1234567890123ull; d.scale = (BYTE)i; VarR8FromDec(&d, &r); memcpy(&b, &r, 8); SAY(" dec%d=%016llX", i, b); }
        put_row(); }
}
/* ==== full ==== */
static void eat(SIZE_T least) { SIZE_T z; for (z = 0x10000000; z >= least; z /= 2) while (VirtualAlloc(NULL, z, MEM_RESERVE, PAGE_NOACCESS)) ; }
static void grp_full(int arg)
{
    static const char *const cn[] = { "RegSetValueEx_96_MB.room", "RegSetValueEx_96_MB.no_room", "CreateDIBPatternBrushPt_100_MB.room", "CreateDIBPatternBrushPt_100_MB.no_room", "SetWindowTextA_96_MB.EDIT.room", "SetWindowTextA_96_MB.EDIT.no_room", "SetWindowTextA_96_MB.STATIC.room", "SetWindowTextA_96_MB.STATIC.no_room", "SetEnvironmentVariableA_96_MB.room", "SetEnvironmentVariableA_96_MB.no_room", "SetEnvironmentVariableW_96_MB.room", "LoadLibraryA_winmm.no_room", "LoadLibraryA_winmm.no_room_datafile", "LoadLibraryA_three_dlls.4_MB_pieces_left" }; int i; (void)arg;
    for (i = 0; i < 14; i++) if (CASE("%s", cn[i])) { SIZE_T n = i == 2 || i == 3 ? 100u << 20 : 96u << 20; char *b = VirtualAlloc(NULL, n + 0x1000, MEM_COMMIT, PAGE_READWRITE); HWND w = CreateWindowExW(0, i < 6 ? L"EDIT" : L"STATIC", L"", WS_POPUP, 0, 0, 9, 9, NULL, NULL, NULL, NULL); HKEY y = NULL; o_[0] = 0; if (i > 10) { VirtualFree(b, 0, MEM_RELEASE); b = NULL; } else memset(b, 'a', n - 1); if (i < 2) RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440big", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &y, NULL);
        if ((i & 1 && i < 10) || i > 10) { if (sizeof(void *) == 8) { SKIPROW("only_for_32_bits"); NEXT_PROCESS(); } eat(i == 13 ? 0x400000 : 0x10000); }
        switch (i) { case 0: case 1: { LONG r = RegSetValueExW(y, L"v", 0, REG_BINARY, (BYTE *)b, (DWORD)n); SAY("%ld", r); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440big"); break; } case 2: case 3: { BITMAPINFO *bi = (void *)b; HBRUSH h; memset(b, 0, 2000); bi->bmiHeader.biSize = 40; bi->bmiHeader.biWidth = 5000; bi->bmiHeader.biHeight = 5000; bi->bmiHeader.biPlanes = 1; bi->bmiHeader.biBitCount = 32; SetLastError(0); h = CreateDIBPatternBrushPt(b, DIB_RGB_COLORS); SAY("%s/%lu", h ? "a brush" : "NULL", h ? 0 : GetLastError()); break; }
        case 4: case 5: case 6: case 7: YES("SetWindowTextA", SetWindowTextA(w, b)); SAY(" length afterwards=%d", GetWindowTextLengthA(w)); break; case 8: case 9: YES("SetEnvironmentVariableA", SetEnvironmentVariableA("Q1440BIG", b)); SAY(" length afterwards=%lu", GetEnvironmentVariableA("Q1440BIG", NULL, 0)); break; case 10: { WCHAR *v = (WCHAR *)b; SIZE_T j; for (j = 0; j < n / 2 - 1; j++) v[j] = 'a'; v[j] = 0; YES("SetEnvironmentVariableW(48M characters)", SetEnvironmentVariableW(L"Q1440BIG", v)); SAY(" length afterwards=%lu", GetEnvironmentVariableW(L"Q1440BIG", NULL, 0)); break; }
        case 11: case 12: { HMODULE m; SetLastError(0); m = LoadLibraryExA("winmm.dll", NULL, i == 12 ? 2 : 0); SAY("%s/%lu", m ? "loaded" : "NULL", m ? 0 : GetLastError()); break; } default: { static const char *const d[] = { "winmm.dll", "setupapi.dll", "mfplat.dll" }; int j; for (j = 0; j < 3; j++) { HMODULE m; SetLastError(0); m = LoadLibraryA(d[j]); SAY(" %s=%s/%lu", d[j], m ? "loaded" : "NULL", m ? 0 : GetLastError()); } } }
        put_row(); NEXT_PROCESS(); }
}
/* ==== write ==== */
static SOCKET ws_s; static volatile LONG ws_done, ws_err; static HANDLE ws_e;
static DWORD WINAPI ws_srv(void *a) { SOCKET c = accept(ws_s, NULL, NULL); char b[4000]; int n = 0, r; while (n < 3900 && (r = recv(c, b + n, 1, 0)) > 0) { n += r; b[n] = 0; if (strstr(b, "\r\n\r\n")) break; } if (a) { static char z[65536]; Sleep(1500); while (recv(c, z, sizeof z, 0) > 0) ; } else Sleep(20000); return 0; }
static void CALLBACK ws_cb(HINTERNET h, DWORD_PTR c, DWORD s, void *i, DWORD n) { (void)h; (void)c; (void)i; (void)n; if (s == WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE || s == WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE) { ws_done++; SetEvent(ws_e); } if (s == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) { ws_err = (LONG)((WINHTTP_ASYNC_RESULT *)i)->dwError; SetEvent(ws_e); } }
static HINTERNET ws_r; static volatile LONGLONG ws_sent; static volatile LONG ws_last; static DWORD ws_chunk; static DWORD WINAPI ws_w(void *a) { char *b = calloc(1, ws_chunk); DWORD g; (void)a; for (;;) { if (!WinHttpWriteData(ws_r, b, ws_chunk, &g)) { ws_last = (LONG)GetLastError(); return 0; } ws_sent += g; } }
static void grp_write(int arg)
{
    int i; (void)arg; for (i = 0; i < 6; i++) if (CASE("%s", i == 0 ? "synchronous.4_KB" : i == 1 ? "synchronous.64_KB" : i == 2 ? "synchronous.1_MB" : i == 3 ? "asynchronous.64_KB" : i == 4 ? "asynchronous.1_MB" : "synchronous.64_KB.server_reads_after_1500_ms")) { WSADATA wd; struct sockaddr_in a; int z = sizeof a, k; HINTERNET s, c; BOOL b; char q[300]; (void)q; o_[0] = 0; WSAStartup(0x202, &wd); ws_s = socket(AF_INET, SOCK_STREAM, 0); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(ws_s, (void *)&a, sizeof a); listen(ws_s, 1); getsockname(ws_s, (void *)&a, &z); CloseHandle(CreateThread(NULL, 0, ws_srv, (void *)(INT_PTR)(i == 5), 0, NULL)); ws_e = CreateEventW(NULL, 0, 0, NULL); ws_chunk = i == 0 ? 4096 : i == 2 || i == 4 ? 1u << 20 : 65536;
        s = WinHttpOpen(L"q", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, i == 3 || i == 4 ? WINHTTP_FLAG_ASYNC : 0); WinHttpSetTimeouts(s, 3000, 3000, 6000, 6000); c = WinHttpConnect(s, L"127.0.0.1", ntohs(a.sin_port), 0); ws_r = WinHttpOpenRequest(c, L"POST", L"/", NULL, NULL, NULL, 0); if (i == 3 || i == 4) WinHttpSetStatusCallback(ws_r, ws_cb, WINHTTP_CALLBACK_FLAG_ALL_COMPLETIONS, 0); b = WinHttpSendRequest(ws_r, NULL, 0, NULL, 0, 512u << 20, 1); SAY("send=%d/%lu", b, b ? 0 : GetLastError());
        if (i < 3 || i == 5) { LONGLONG last = -1; HANDLE t = CreateThread(NULL, 0, ws_w, NULL, 0, NULL); for (k = 0; k < 30; k++) { Sleep(100); if (k == 9 && i == 5) SAY(" after 1 s: %lld KB;", (long long)(ws_sent / 65536 * 64)); last = ws_sent; } SAY(" after 3 s: %lld KB taken,", (long long)(last / 1024)); SAY(" the thread %s", WaitForSingleObject(t, i == 5 ? 0 : 7000) ? "still waits" : "has ended"); SAY(" error=%ld", ws_last); }
        else { int n = 0; LONG d0; char *p = calloc(1, ws_chunk); WaitForSingleObject(ws_e, 3000); for (k = 0; k < 400; k++) { d0 = ws_done; b = WinHttpWriteData(ws_r, p, ws_chunk, NULL); if (!b) { SAY(" WriteData=0/%lu", GetLastError()); break; } if (WaitForSingleObject(ws_e, 1500) || ws_done == d0) break; n++; } SAY(" completed writes=%d (%lu KB), then %s", n, (unsigned long)(n * (ws_chunk / 1024)), k == 400 ? "still going" : ws_err ? "an error" : "no WRITE_COMPLETE for 1.5 s"); b = WinHttpWriteData(ws_r, p, ws_chunk, NULL); SAY(" a second write meanwhile=%d/%lu", b, b ? 0 : GetLastError()); if (WaitForSingleObject(ws_e, 6000)) SAY(" nothing for 6 s more"); else SAY(" then error=%ld", ws_err); }
        put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = { { "subsys", grp_subsys, 0, 0, 15000 }, { "regedit", grp_regedit, 0, 0, 25000 }, { "regtext", grp_regtext, 0, 0, 25000 }, { "data", grp_data, 0, 0, 15000 }, { "r8", grp_r8, 0, 0, 3000 }, { "full", grp_full, 0, 0, 40000 }, { "write", grp_write, 0, 0, 60000 } };
#ifndef Q329_PART
#define Q329_PART 0, 6
#endif
static int part_of(int a, int b, int c) { return c ? b : a; }
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; if (argc > 1 && !strcmp(argv[1], "subsys")) return subsys_child(); return frame_main(argc, argv, groups + part_of(Q329_PART, 0), part_of(Q329_PART, 1), "q1440wow"); }
