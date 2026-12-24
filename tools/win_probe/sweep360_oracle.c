/*
 * sweep360_oracle.c - suite "q1440lang": which of several languages of a resource a program gets.
 *   sets     copies of this program with resources in several languages; FindResource, FindResourceEx, LoadString, FormatMessage, dialog and menu in threads with other language settings
 *   process  the same after SetProcessPreferredUILanguages      user   the same with another locale and UI language of the user (put back afterwards)
 *   mui      the same with <language>\name.exe.mui files made by the SDK's muirct      acp   activeCodePage in 18 forms
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif
static void sv_work(int m) { (void)m; }
#define XD "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
#define X16 "<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
#define A1 "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
#define ACP_(ns, x) A1 "<application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings><activeCodePage xmlns=\"http://schemas.microsoft.com/SMI/" ns "/WindowsSettings\">" x "</activeCodePage></windowsSettings></application></assembly>"
#define ACP(ns, x) XD ACP_(ns, x)
/* ---- the child: one line per state ---- */
static const char *w8(const WCHAR *w) { static char b[4][200]; static int n; char *d = b[n++ & 3]; int i; for (i = 0; w[i] && i < 190; i++) d[i] = w[i] < 127 && w[i] > 31 ? (char)w[i] : '?'; d[i] = 0; return d; }
static INT_PTR CALLBACK dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return FALSE; }
static void put_res(HMODULE m, const char *n, HRSRC r) { DWORD e = GetLastError(), z; HGLOBAL g; const char *p; if (!r) { printf(" %s=error_%lu", n, e); return; } z = SizeofResource(m, r); g = LoadResource(m, r); p = g ? LockResource(g) : NULL; printf(" %s=%.*s", n, p ? (int)z : 0, p ? p : ""); }
static void look(void)
{
    static const WORD ex[] = { 0, 0x0400, 0x0800, 0x0C00, 0x1000, 0x1400, 0x0407, 0x0807, 0x0007, 0x0009, 0x0411 }; HMODULE m = GetModuleHandleW(NULL); WCHAR b[100]; char k[20]; int i; HMENU mn; HWND d; DWORD n;
    SetLastError(77); put_res(m, "find", FindResourceW(m, MAKEINTRESOURCEW(100), (LPCWSTR)RT_RCDATA)); SetLastError(77); put_res(m, "findA", FindResourceA(m, MAKEINTRESOURCEA(100), (LPCSTR)RT_RCDATA));
    for (i = 0; i < 11; i++) { sprintf(k, "ex%04X", ex[i]); SetLastError(77); put_res(m, k, FindResourceExW(m, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(100), ex[i])); }
    b[0] = 0; SetLastError(77); if (LoadStringW(m, 100, b, 100)) printf(" string=%s", w8(b)); else printf(" string=error_%lu", GetLastError());
    b[0] = 0; SetLastError(77); n = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, m, 100, 0, b, 100, NULL); if (n) printf(" message=%s", w8(b)); else printf(" message=error_%lu", GetLastError());
    b[0] = 0; SetLastError(77); n = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, m, 100, 0x0400, b, 100, NULL); if (n) printf(" message0400=%s", w8(b)); else printf(" message0400=error_%lu", GetLastError());
    SetLastError(77); mn = LoadMenuW(m, MAKEINTRESOURCEW(100)); if (mn) { b[0] = 0; GetMenuStringW(mn, 0, b, 100, MF_BYPOSITION); printf(" menu=%s", w8(b)); DestroyMenu(mn); } else printf(" menu=error_%lu", GetLastError());
    SetLastError(77); d = CreateDialogParamW(m, MAKEINTRESOURCEW(100), NULL, dlg_proc, 0); if (d) { b[0] = 0; GetWindowTextW(d, b, 100); printf(" dialog=%s", w8(b)); DestroyWindow(d); } else printf(" dialog=error_%lu", GetLastError());
}
static void langs(void)
{
    BOOL (WINAPI *g)(DWORD, ULONG *, WCHAR *, ULONG *) = GET(GetModuleHandleW(L"kernel32.dll"), "GetThreadPreferredUILanguages"); ULONG n = 0, z = 200; WCHAR b[202] = { 0 }; char o[200]; int i; printf(" uilang=%04X", GetThreadUILanguage());
    if (g && g(0x38 | 8, &n, b, &z)) { for (i = 0; i < (int)z && i < 190; i++) o[i] = b[i] ? (char)b[i] : ','; o[i] = 0; printf(" list=%lu:%s", n, o); } else printf(" list=error_%lu", GetLastError());
}
typedef BOOL (WINAPI *setp_t)(DWORD, const WCHAR *, ULONG *);
static const struct { const char *n; char k; DWORD a; const WCHAR *l; } sta_[] = {
    { "start", 0, 0, NULL }, { "SetThreadUILanguage(0407)", 'u', 0x407, NULL }, { "SetThreadUILanguage(040C)", 'u', 0x40C, NULL }, { "SetThreadUILanguage(0411)", 'u', 0x411, NULL }, { "SetThreadUILanguage(0807)", 'u', 0x807, NULL }, { "SetThreadUILanguage(0416)", 'u', 0x416, NULL }, { "SetThreadUILanguage(0409)", 'u', 0x409, NULL }, { "SetThreadUILanguage(0407_then_0)", 'z', 0x407, NULL },
    { "Preferred(de-DE)", 'p', 8, L"de-DE\0" }, { "Preferred(fr-FR,de-DE)", 'p', 8, L"fr-FR\0de-DE\0" }, { "Preferred(pt-BR,ja-JP)", 'p', 8, L"pt-BR\0ja-JP\0" }, { "Preferred(de-CH)", 'p', 8, L"de-CH\0" }, { "Preferred(de)", 'p', 8, L"de\0" }, { "Preferred(id_0407)", 'p', 4, L"0407\0" }, { "Preferred(id_0007)", 'p', 4, L"0007\0" }, { "Preferred(en-US,de-DE)", 'p', 8, L"en-US\0de-DE\0" },
    { "SetThreadLocale(0407)", 'l', 0x407, NULL }, { "SetThreadLocale(040C)", 'l', 0x40C, NULL }, { "SetThreadLocale(0411)", 'l', 0x411, NULL }, { "SetThreadLocale(0407).SetThreadUILanguage(040C)", 'b', 0x40C, NULL } };
static DWORD WINAPI state_thread(void *p)
{
    int i = (int)(INT_PTR)p; ULONG n = 0; setp_t s = (setp_t)GET(GetModuleHandleW(L"kernel32.dll"), "SetThreadPreferredUILanguages"); printf("%s=", sta_[i].n); SetLastError(77);
    switch (sta_[i].k) { case 'u': printf("set=%04X", SetThreadUILanguage((LANGID)sta_[i].a)); break; case 'z': SetThreadUILanguage((LANGID)sta_[i].a); printf("set=%04X", SetThreadUILanguage(0)); break; case 'l': printf("set=%d", SetThreadLocale(sta_[i].a)); break; case 'b': SetThreadLocale(0x407); printf("set=%04X", SetThreadUILanguage((LANGID)sta_[i].a)); break; case 'p': { BOOL ok = s ? s(sta_[i].a, sta_[i].l, &n) : 0; DWORD e = GetLastError(); printf("set=%d/%lu,%lu", ok, e, n); break; } }
    langs(); look(); printf("\n"); fflush(stdout); return 0;
}
/* lang_ [few] [process languages: names with commas] */
static int lang_child(int argc, char **argv)
{
    int i, few = argc > 2 && !strcmp(argv[2], "few"); printf("process=user=%04lX system=%04lX userui=%04X systemui=%04X", GetUserDefaultLCID(), GetSystemDefaultLCID(), GetUserDefaultUILanguage(), GetSystemDefaultUILanguage());
    if (argc > 3) { setp_t s = (setp_t)GET(GetModuleHandleW(L"kernel32.dll"), "SetProcessPreferredUILanguages"); WCHAR w[200]; ULONG n = 0; BOOL ok; DWORD e; const char *a = argv[3]; for (i = 0; a[i]; i++) w[i] = a[i] == ',' ? 0 : (WCHAR)a[i]; w[i] = w[i + 1] = 0; SetLastError(77); ok = s ? s(8, w, &n) : 0; e = GetLastError(); printf(" set=%d/%lu,%lu", ok, e, n); }
    printf("\n"); fflush(stdout);
    for (i = 0; i < (int)(sizeof sta_ / sizeof *sta_); i++) { HANDLE t; if (few && i && i != 2 && i != 8 && i != 11 && i != 17) continue; t = CreateThread(NULL, 0, state_thread, (void *)(INT_PTR)i, 0, NULL); if (WaitForSingleObject(t, 6000)) { printf("\nstands_still=%d\n", i); fflush(stdout); return 3; } CloseHandle(t); }
    return 0;
}
/* ---- the parent: a copy of this program with resources ---- */
static BYTE *wtext(BYTE *p, const char *s, int zero) { do { WORD c = (BYTE)*s; if (!c && !zero) break; memcpy(p, &c, 2); p += 2; } while (*s++); return p; }
static void add_lang(HANDLE u, WORD l)
{
    char t[8]; BYTE b[600], *p; DWORD x[4]; WORD v; int i; sprintf(t, "%04X", l);
    UpdateResourceW(u, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(100), l, t, 4);
    for (p = b, i = 0; i < 16; i++) { v = i == 4 ? 4 : 0; memcpy(p, &v, 2); p += 2; if (v) p = wtext(p, t, 0); } UpdateResourceW(u, (LPCWSTR)RT_STRING, MAKEINTRESOURCEW(7), l, b, (DWORD)(p - b));
    memset(b, 0, sizeof b); p = b + 4; v = MF_END; memcpy(p, &v, 2); v = 5; memcpy(p + 2, &v, 2); p = wtext(p + 4, t, 1); UpdateResourceW(u, (LPCWSTR)RT_MENU, MAKEINTRESOURCEW(100), l, b, (DWORD)(p - b));
    memset(b, 0, sizeof b); x[0] = WS_POPUP | WS_CAPTION; memcpy(b, x, 4); b[14] = 50; b[16] = 20; p = wtext(b + 22, t, 1); UpdateResourceW(u, (LPCWSTR)RT_DIALOG, MAKEINTRESOURCEW(100), l, b, (DWORD)(p - b));
    memset(b, 0, sizeof b); x[0] = 1; x[1] = x[2] = 100; x[3] = 16; memcpy(b, x, 16); v = 16; memcpy(b + 16, &v, 2); v = 1; memcpy(b + 18, &v, 2); wtext(b + 20, t, 1); UpdateResourceW(u, (LPCWSTR)RT_MESSAGETABLE, MAKEINTRESOURCEW(1), l, b, 32);
}
static void add_version(HANDLE u, WORD l) { BYTE b[92] = { 0 }; VS_FIXEDFILEINFO f; WORD v = 92; memset(&f, 0, sizeof f); memcpy(b, &v, 2); v = 52; memcpy(b + 2, &v, 2); wtext(b + 6, "VS_VERSION_INFO", 1); f.dwSignature = 0xFEEF04BD; f.dwStrucVersion = 0x10000; f.dwFileVersionMS = f.dwProductVersionMS = 0x10000; f.dwFileFlagsMask = 0x3F; f.dwFileOS = 0x40004; f.dwFileType = 1; memcpy(b + 40, &f, 52); UpdateResourceW(u, (LPCWSTR)RT_VERSION, MAKEINTRESOURCEW(1), l, b, 92); }
static int lang_copy(const WCHAR *f, const WORD *l, int n, int version) { WCHAR me[MAX_PATH]; HANDLE u; int i; GetModuleFileNameW(NULL, me, MAX_PATH); if (!CopyFileW(me, f, FALSE) || !(u = BeginUpdateResourceW(f, TRUE))) return 0; for (i = 0; i < n; i++) { add_lang(u, l[i]); if (version) add_version(u, l[i]); } return EndUpdateResourceW(u, FALSE); }
static const struct { const char *n; WORD l[6]; int c; } set_[] = { { "0000,0407,0409,040C,0411", { 0, 0x407, 0x409, 0x40C, 0x411 }, 5 }, { "0407,0409,0411", { 0x407, 0x409, 0x411 }, 3 }, { "0407,0411", { 0x407, 0x411 }, 2 }, { "0000,0407,0411", { 0, 0x407, 0x411 }, 3 }, { "0000,0409", { 0, 0x409 }, 2 }, { "0407", { 0x407 }, 1 }, { "0C07,0411", { 0xC07, 0x411 }, 2 }, { "0007,0409", { 7, 0x409 }, 2 }, { "0407,0809", { 0x407, 0x809 }, 2 }, { "0009,0407,0411", { 9, 0x407, 0x411 }, 3 }, { "0400,0407,0411", { 0x400, 0x407, 0x411 }, 3 }, { "0407,0807,0C07,0409", { 0x407, 0x807, 0xC07, 0x409 }, 4 }, { "0411,0804,0C04", { 0x411, 0x804, 0xC04 }, 3 } };
static void run_set(int i, const char *what, const WCHAR *args) { WCHAR f[MAX_PATH], n[30]; _snwprintf(n, 30, L"s%d_%d.exe", i, (int)GetCurrentProcessId()); if (!lang_copy(path_in(f, n), set_[i].l, set_[i].c, 0)) { if (CASE("%s.not_made", what)) SKIPROW("resources could not be written"); return; } run_lines(what, f, args, g_dir, 9000); DeleteFileW(f); }
static void grp_sets(int arg) { int i; for (i = arg; i < (int)(sizeof set_ / sizeof *set_); i += 2) run_set(i, set_[i].n, L" lang_ all"); }
static void grp_process(int arg)
{
    static const WCHAR *const p[] = { L"de-DE", L"fr-FR,de-DE", L"ja-JP", L"de-CH", L"en-US,de-DE", L"pt-BR" }; static const int s[] = { 0, 2, 3, 11 }; int i, k; char w[100]; WCHAR a[60]; (void)arg;
    for (k = 0; k < 4; k++) for (i = 0; i < 6; i++) { snprintf(w, sizeof w, "%s.process_%s", set_[s[k]].n, w8(p[i])); _snwprintf(a, 60, L" lang_ few %ls", p[i]); run_set(s[k], w, a); }
}
static void grp_user(int arg)
{
    static const int s[] = { 0, 2, 3, 4, 6 }; LCID old = 0; int i, j; char w[100]; HKEY k; WCHAR on[90] = { 0 }, ol[20] = { 0 }; DWORD z; NTSTATUS st; (void)arg; NT(NTSTATUS, "NtQueryDefaultLocale", BOOLEAN, LCID *)(TRUE, &old);
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Control Panel\\International", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL); z = sizeof on - 2; RegQueryValueExW(k, L"LocaleName", NULL, NULL, (BYTE *)on, &z); z = sizeof ol - 2; RegQueryValueExW(k, L"Locale", NULL, NULL, (BYTE *)ol, &z);
    for (j = 0; j < 2; j++) {
        LCID n = j ? 0x40C : 0x407; const WCHAR *nm = j ? L"fr-FR" : L"de-DE", *id = j ? L"0000040C" : L"00000407"; st = NT(NTSTATUS, "NtSetDefaultLocale", BOOLEAN, LCID)(TRUE, n); RegSetValueExW(k, L"LocaleName", 0, REG_SZ, (const BYTE *)nm, 12); RegSetValueExW(k, L"Locale", 0, REG_SZ, (const BYTE *)id, 18);
        if (CASE("%s.NtSetDefaultLocale", w8(nm))) { o_[0] = 0; SAY("%08lX, was %04lX", st, old); put_row(); }
        for (i = 0; i < 5; i++) { snprintf(w, sizeof w, "%s.%s", w8(nm), set_[s[i]].n); run_set(s[i], w, L" lang_ few"); }
    }
    NT(NTSTATUS, "NtSetDefaultLocale", BOOLEAN, LCID)(TRUE, old); if (on[0]) RegSetValueExW(k, L"LocaleName", 0, REG_SZ, (BYTE *)on, (DWORD)(2 * wcslen(on) + 2)); if (ol[0]) RegSetValueExW(k, L"Locale", 0, REG_SZ, (BYTE *)ol, (DWORD)(2 * wcslen(ol) + 2)); RegCloseKey(k);
}
/* ---- mui: a language-neutral program and its satellites ---- */
static const char rcc_[] = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<localization><resources><win32Resources fileType=\"Application\"><neutralResources><resourceType typeNameId=\"#16\"/></neutralResources><localizedResources><resourceType typeNameId=\"#4\"/><resourceType typeNameId=\"#5\"/><resourceType typeNameId=\"#6\"/><resourceType typeNameId=\"#10\"/><resourceType typeNameId=\"#11\"/><resourceType typeNameId=\"#16\"/></localizedResources></win32Resources></resources></localization>";
static int find_muirct(WCHAR *o)
{
    static const WCHAR root[] = L"C:\\Program Files (x86)\\Windows Kits\\10\\bin"; WCHAR p[MAX_PATH]; WIN32_FIND_DATAW d; HANDLE h; int ok = 0; _snwprintf(p, MAX_PATH, L"%ls\\10.*", root); h = FindFirstFileW(p, &d); if (h == INVALID_HANDLE_VALUE) return 0;
    do { _snwprintf(p, MAX_PATH, L"%ls\\%ls\\x64\\muirct.exe", root, d.cFileName); if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) { wcscpy(o, p); ok = 1; } } while (FindNextFileW(h, &d)); FindClose(h); return ok;
}
static void split(const char *what, const WCHAR *tool, const WCHAR *args) { WCHAR o[MAX_PATH]; HANDLE h = outfile(o, 60), p = start(tool, args, h); DWORD c = 0xAAAA; char *b, *q; if (p) { if (WaitForSingleObject(p, 6000)) TerminateProcess(p, 0xDEAD); GetExitCodeProcess(p, &c); CloseHandle(p); } b = slurp(h); if (!CASE("%s", what)) { free(b); return; } for (q = b; *q; q++) if (*q < 32) *q = ' '; o_[0] = 0; SAY("exit code=%lX %.1500s", c, b); put_row(); free(b); }
static void hexrow(const char *what, const WCHAR *f, WORD l) { HMODULE m = LoadLibraryExW(f, NULL, 0x22); HRSRC r = m ? FindResourceExW(m, L"MUI", MAKEINTRESOURCEW(1), l) : NULL; const BYTE *p; DWORD i, z; if (!CASE("%s", what)) return; o_[0] = 0; if (!m) SAY("not loaded %lu", GetLastError()); else if (!r) SAY("no MUI resource %lu", GetLastError()); else { z = SizeofResource(m, r); p = LockResource(LoadResource(m, r)); SAY("size=%lu ", z); for (i = 0; i < z && i < 1000; i++) SAY("%02X", p[i]); } put_row(); if (m) FreeLibrary(m); }
static void grp_mui(int arg)
{
    static const WORD l[] = { 0x409, 0x407, 0x40C, 0x411 }; static const WCHAR *const n[] = { L"en-US", L"de-DE", L"fr-FR", L"ja-JP" }; WCHAR tool[MAX_PATH], f[MAX_PATH], a[1200], t[MAX_PATH]; char w[80]; int i, made = 0; (void)arg;
    if (!find_muirct(tool)) { if (CASE("muirct")) SKIPROW("no muirct.exe here"); return; } drop(path_in(f, L"c.rcconfig"), rcc_, sizeof rcc_ - 1);
    for (i = 0; i < 4; i++) {
        _snwprintf(t, MAX_PATH, L"src%d.exe", i); lang_copy(path_in(f, t), &l[i], 1, 1); CreateDirectoryW(path_in(f, n[i]), NULL);
        if (!i) _snwprintf(a, 1200, L"-q c.rcconfig -x 0x%04X -g 0x0409 src0.exe pm.exe en-US\\pm.exe.mui", l[i]); else _snwprintf(a, 1200, L"-q c.rcconfig -c pm.exe -x 0x%04X -g 0x0409 src%d.exe ln%d.exe %ls\\pm.exe.mui", l[i], i, i, n[i]);
        snprintf(w, sizeof w, "muirct.%s", w8(n[i])); split(w, tool, a); _snwprintf(t, MAX_PATH, L"%ls\\pm.exe.mui", n[i]); path_in(f, t); snprintf(w, sizeof w, "MUI_resource.%s", w8(n[i])); hexrow(w, f, l[i]); if (GetFileAttributesW(f) != INVALID_FILE_ATTRIBUTES) made++;
    }
    path_in(f, L"pm.exe"); hexrow("MUI_resource.program", f, 0x409); if (!made) return;
    run_lines("all_four", f, L" lang_ all", g_dir, 9000); run_lines("all_four.process_de-DE", f, L" lang_ few de-DE", g_dir, 6000); run_lines("all_four.process_pt-BR", f, L" lang_ few pt-BR", g_dir, 6000); run_lines("all_four.process_de-CH,fr-FR", f, L" lang_ few de-CH,fr-FR", g_dir, 6000);
    MoveFileW(path_in(t, L"en-US"), path_in(a, L"x-US")); run_lines("without_en-US", f, L" lang_ all", g_dir, 9000); run_lines("without_en-US.process_de-DE", f, L" lang_ few de-DE", g_dir, 6000);
    MoveFileW(path_in(t, L"x-US"), path_in(a, L"en-US")); path_in(t, L"de-DE\\pm.exe.mui"); DeleteFileW(t); CopyFileW(path_in(a, L"src1.exe"), t, FALSE); run_lines("de-DE_is_a_whole_program_without_a_MUI_resource", f, L" lang_ few de-DE", g_dir, 6000);
}
/* ---- acp: asked before with the namespace at the wrong element ---- */
static int copy_with(const WCHAR *f, const char *m, int how)
{
    WCHAR me[MAX_PATH]; static WCHAR w[3000]; HANDLE u; int i, j = 0; GetModuleFileNameW(NULL, me, MAX_PATH); if (!CopyFileW(me, f, FALSE) || !(u = BeginUpdateResourceW(f, TRUE))) return 0;
    if (!m) UpdateResourceA(u, (char *)10, (char *)1, 0x409, (void *)"x", 1); else { if (how == 2) { w[j++] = 0xFEFF; for (i = 0; m[i]; i++) w[j++] = (BYTE)m[i]; } UpdateResourceA(u, (char *)24, (char *)1, 0x409, how == 2 ? (void *)w : (void *)m, how == 2 ? (DWORD)j * 2 : (DWORD)strlen(m)); } return EndUpdateResourceW(u, FALSE);
}
static void acp_child(void)
{
    CPINFOEXA c; WCHAR w[10] = { 0 }; char b[20] = { 0 }; int n, i; printf("GetACP=%u GetOEMCP=%u", GetACP(), GetOEMCP()); memset(&c, 0, sizeof c); i = GetCPInfoExA(CP_ACP, 0, &c); printf(" CP_ACP=%d/%u", i, c.CodePage); i = GetCPInfoExA(CP_OEMCP, 0, &c); printf(" CP_OEMCP=%d/%u", i, c.CodePage); n = MultiByteToWideChar(CP_ACP, 0, "\x82\xA0\xC3\xA9", 4, w, 9); printf(" 82A0C3A9=%d:", n); for (i = 0; i < n; i++) printf("%04X ", w[i]); n = WideCharToMultiByte(CP_ACP, 0, L"\x3042\xE9", 2, b, 19, NULL, NULL); printf("3042 E9=%d:", n); for (i = 0; i < n; i++) printf("%02X", (BYTE)b[i]);
}
static void grp_acp(int arg)
{
    static const struct { const char *n, *m; int how; } a[] = { { "none", NULL, 0 }, { "UTF-8", ACP("2019", "UTF-8"), 0 }, { "UTF-8.UTF-16_file", X16 ACP_("2019", "UTF-8"), 2 }, { "utf-8_small", ACP("2019", "utf-8"), 0 }, { "UTF-8_with_blanks", ACP("2019", " UTF-8\r\n "), 0 }, { "ja-JP", ACP("2019", "ja-JP"), 0 }, { "ja", ACP("2019", "ja"), 0 }, { "de-DE", ACP("2019", "de-DE"), 0 }, { "ru-RU", ACP("2019", "ru-RU"), 0 }, { "hi-IN", ACP("2019", "hi-IN"), 0 }, { "Legacy", ACP("2019", "Legacy"), 0 }, { "legacy", ACP("2019", "legacy"), 0 }, { "xx-YY", ACP("2019", "xx-YY"), 0 }, { "1251", ACP("2019", "1251"), 0 }, { "empty", ACP("2019", ""), 0 }, { "namespace_2016", ACP("2016", "UTF-8"), 0 }, { "en-US", ACP("2019", "en-US"), 0 }, { "zh-TW", ACP("2019", "zh-TW"), 0 }, { "UTF-8_behind_a_comment", XD A1 "<!-- <activeCodePage>ja-JP</activeCodePage> --><application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings><!-- x --><activeCodePage xmlns=\"http://schemas.microsoft.com/SMI/2019/WindowsSettings\">UTF-8</activeCodePage></windowsSettings></application></assembly>", 0 } }; int i; (void)arg;
    for (i = 0; i < (int)(sizeof a / sizeof *a); i++) if (CASE("%s", a[i].n)) { WCHAR f[MAX_PATH], n[20], o[MAX_PATH]; HANDLE h, p; DWORD c = 0; char *b; o_[0] = 0; _snwprintf(n, 20, L"a%d.exe", i); if (!copy_with(path_in(f, n), a[i].m, a[i].how)) SAY("not made %lu ", GetLastError()); h = outfile(o, 78); p = start(f, L"acp_", h); if (!p) { SAY("not started %lu", GetLastError()); CloseHandle(h); } else { WaitForSingleObject(p, 5000); GetExitCodeProcess(p, &c); CloseHandle(p); b = slurp(h); SAY("%s", b); if (c) SAY(" exit code=%lX", c); free(b); } put_row(); DeleteFileW(f); }
}
static const Group groups[] = { { "sets", grp_sets, 0, 0, 15000 }, { "sets", grp_sets, 1, 0, 15000 }, { "process", grp_process, 0, 0, 15000 }, { "mui", grp_mui, 0, 0, 15000 }, { "acp", grp_acp, 0, 0, 10000 }, { "user", grp_user, 0, 0, 14000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)guarded; (void)sv_run; (void)restart_rows; if (argc > 1 && !strcmp(argv[1], "acp_")) { acp_child(); return 0; } if (argc > 1 && !strcmp(argv[1], "lang_")) return lang_child(argc, argv);
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440lang");
}
