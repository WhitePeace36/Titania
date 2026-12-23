/*
 * sweep295_oracle.c - suite "q1440setup": what the directives of SetupInstallFromInfSection do (rows SW-6, SW-12, SWR-7, SWF-1, SWF-2).
 *   inis      UpdateInis on a section with three device= lines: old entry, new entry, flags; the whole section afterwards
 *   fields    UpdateIniFields
 *   ini2reg   Ini2Reg, bitreg BitReg, addreg AddReg: also with lines that fail; does the next line run, does AddReg run
 *   profile   ProfileItems; verify SetupVerifyInfFile and SetupOpenInfFile; copyinf CopyINF
 * Only files of its own folder, HKEY_CURRENT_USER\Software\q1440su and links called Q1440*. In the rows | is an end of line. Frame and output: q1440.h.
 */
#include "q1440.h"
#include <setupapi.h>
#include <shlobj.h>
#ifdef _MSC_VER
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#endif
static char g_adir[MAX_PATH]; static char g_inf[6000], g_o[3000];
static void write_file(const WCHAR *name, const char *text) { WCHAR p[MAX_PATH]; DWORD n; HANDLE h; path_in(p, name); SetFileAttributesW(p, 128); h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, text, (DWORD)strlen(text), &n, NULL); CloseHandle(h); }
static char *read_ini(void) { static char b[3000]; WCHAR p[MAX_PATH]; DWORD n = 0, i; int m = 0; HANDLE h; path_in(p, L"t.ini"); WritePrivateProfileStringW(NULL, NULL, NULL, p); h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) return "(no file)"; ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); for (i = 0; i < n; i++) if (b[i] != '\r') g_o[m++] = b[i] == '\n' ? '|' : b[i] == '\t' ? '>' : b[i]; g_o[m] = 0; return g_o; }
static void begin(void) { WideCharToMultiByte(CP_ACP, 0, g_dir, -1, g_adir, MAX_PATH, NULL, NULL); strcpy(g_inf, "[Version]\r\nSignature=\"$Windows NT$\"\r\n"); }
static void add(const char *fmt, ...) { va_list a; size_t n = strlen(g_inf); va_start(a, fmt); vsnprintf(g_inf + n, sizeof g_inf - n, fmt, a); va_end(a); }
/* installs the section S of g_inf: g_ret, g_err */
static void install(UINT flags)
{
    static int k; WCHAR p[MAX_PATH], nm[40]; HINF h; UINT bad = 0; _snwprintf(nm, 40, L"s%d_%lu.inf", ++k, GetCurrentProcessId()); write_file(nm, g_inf); h = SetupOpenInfFileW(path_in(p, nm), NULL, INF_STYLE_WIN4, &bad);
    if (h == INVALID_HANDLE_VALUE) { g_ret = -1; g_err = GetLastError(); g_exc = 0; sprintf(g_o, "inf not opened, line %u", bad); return; }
    CALL(SetupInstallFromInfSectionW(NULL, h, L"S", flags, HKEY_CURRENT_USER, NULL, 0, NULL, NULL, NULL, NULL)); SetupCloseInfFile(h); DeleteFileW(p);
}
static const char INI[] = "; first\r\n[other]\r\nx=1\r\n\r\n[dev]\r\n; remark\r\ndevice=a.386\r\n\r\ndevice=b.386\r\nname=1\r\n device = c.386\r\n; end\r\n\r\n[last]\r\ny=2\r\n";
static void grp_inis(int arg)
{
    static const char *const old[] = { "", "device=b.386", "device=*", "device", "device=zz", "name=1", "name=zz", "name", "none=1", "DEVICE=B.386" }, *const neu[] = { "", "device=n.386", "device=c.386", "device=b.386", "name=2", "new=5", "new" };
    int o, n, f; (void)arg;
    for (o = 0; o < 10; o++) for (n = 0; n < 7; n++) for (f = 0; f < 4; f++) {
        if (!o && !n) continue;
        if (!CASE("old[%s].new[%s].flags_%d", old[o], neu[n], f)) continue;
        begin(); write_file(L"t.ini", INI); add("[S]\r\nUpdateInis=U\r\n[U]\r\n\"%s\\t.ini\",dev,%s%s%s,%s%s%s,%d\r\n", g_adir, o ? "\"" : "", old[o], o ? "\"" : "", n ? "\"" : "", neu[n], n ? "\"" : "", f); install(SPINST_INIFILES); { LONGLONG r = g_ret; DWORD e = g_err; char *t = read_ini(), *s = strstr(t, "[dev]"); g_ret = r; g_err = e; ROW("%s", !strncmp(t, "; first|[other]|x=1||[dev]", 26) && strstr(t, "[last]|y=2") ? s : t); }
    }
    for (f = 0; f < 6; f++) if (CASE("special.%s", f == 0 ? "file_missing" : f == 1 ? "section_missing" : f == 2 ? "file_read_only" : f == 3 ? "file_open_without_sharing" : f == 4 ? "folder_missing" : "file_missing_only_an_old_entry")) {
        HANDLE h = NULL; WCHAR p[MAX_PATH]; DWORD a = 0, z = sizeof a; begin(); write_file(L"t.ini", INI); path_in(p, L"t.ini"); if (f == 0 || f == 5) DeleteFileW(p); if (f == 2) SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY); if (f == 3) h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\q1440su");
        add("[S]\r\nUpdateInis=U\r\nAddReg=A\r\n[U]\r\n\"%s\\%st.ini\",%s,%s,%s\r\n[A]\r\nHKCU,Software\\q1440su,done,0x10001,1\r\n", g_adir, f == 4 ? "nofolder\\" : "", f == 1 ? "newsect" : "dev", f == 5 ? "\"device=b.386\"" : "", f == 5 ? "" : "\"device=n.386\""); install(SPINST_INIFILES | SPINST_REGISTRY); if (h) CloseHandle(h); { LONGLONG r = g_ret; DWORD e = g_err; char *t = read_ini(); LONG q = RegGetValueW(HKEY_CURRENT_USER, L"Software\\q1440su", L"done", RRF_RT_REG_DWORD, NULL, &a, &z); g_ret = r; g_err = e; ROW("AddReg_ran=%d %s", !q, t); } SetFileAttributesW(p, 128);
    }
}
static void grp_fields(int arg)
{
    static const char *const name[] = { "dirs", "space", "words", "comma", "missing" }, *const old[] = { "", "C:\\b", "C:\\a", "c:\\B", "zz" }, *const neu[] = { "", "C:\\n" }; int k, o, n, f; (void)arg;
    for (k = 0; k < 5; k++) for (o = 0; o < 5; o++) for (n = 0; n < 2; n++) for (f = 0; f < 4; f++) {
        char *t, *s; LONGLONG r; DWORD e; if (!o && !n) continue; if (!CASE("%s.old[%s].new[%s].flags_%d", name[k], old[o], neu[n], f)) continue;
        begin(); write_file(L"t.ini", "[p]\r\n; remark\r\ndirs=C:\\a;C:\\b\r\nspace=C:\\a ;C:\\b\r\nwords=C:\\a C:\\b x\r\ncomma=C:\\a,C:\\b\r\nend=1\r\n"); add("[S]\r\nUpdateIniFields=U\r\n[U]\r\n\"%s\\t.ini\",p,%s,%s%s%s,%s%s%s,%d\r\n", g_adir, name[k], o ? "\"" : "", old[o], o ? "\"" : "", n ? "\"" : "", neu[n], n ? "\"" : "", f);
        install(SPINST_INIFILES); r = g_ret; e = g_err; t = read_ini(); s = strstr(t, k == 4 ? "end=1" : name[k]); if (s && k < 4 && strchr(s, '|')) *strchr(s, '|') = 0; g_ret = r; g_err = e; ROW("%s", k == 4 ? t : s ? s : t);
    }
}
#define KEY_ L"Software\\q1440su"
static void show_key(void)      /* name(type)=value of KEY_ and KEY_\sub */
{
    int k; g_o[0] = 0; for (k = 0; k < 2; k++) { HKEY h; DWORD i, t, zn, zd; WCHAR nm[60]; BYTE d[200]; if (RegOpenKeyExW(HKEY_CURRENT_USER, k ? KEY_ L"\\sub" : KEY_, 0, KEY_READ, &h)) { sprintf(g_o + strlen(g_o), "%s(no key)", k ? " sub:" : ""); continue; } if (k) strcat(g_o, " sub:"); for (i = 0; memset(d, 0, sizeof d), zn = 60, zd = 190, !RegEnumValueW(h, i, nm, &zn, NULL, &t, d, &zd); i++) { sprintf(g_o + strlen(g_o), " %ls(%lu)=", nm, t); if (t == REG_SZ || t == REG_EXPAND_SZ) sprintf(g_o + strlen(g_o), "%ls", (WCHAR *)d); else { DWORD j; for (j = 0; j < zd && j < 20; j++) sprintf(g_o + strlen(g_o), "%02x", d[j]); } } RegCloseKey(h); }
}
static void fresh_key(void) { HKEY h; BYTE b[4] = { 0x11, 0x22, 0x33, 0x44 }; DWORD d = 0x44332211; RegDeleteTreeW(HKEY_CURRENT_USER, KEY_); RegCreateKeyExW(HKEY_CURRENT_USER, KEY_, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &h, NULL); RegSetValueExW(h, L"bin", 0, REG_BINARY, b, 4); RegSetValueExW(h, L"dw", 0, REG_DWORD, (BYTE *)&d, 4); RegSetValueExW(h, L"sz", 0, REG_SZ, (BYTE *)L"abc", 8); RegSetValueExW(h, L"name", 0, REG_SZ, (BYTE *)L"old", 8); RegCloseKey(h); }
static void one_line(const char *dir, const char *first, const char *second, UINT flag, int swap)
{
    LONGLONG r; DWORD e; begin(); fresh_key(); write_file(L"t.ini", "[p]\r\nname=val\r\nsecond=2\r\nnum=5\r\nempty=\r\nquoted=\"q\"\r\n"); add("[S]\r\n%s%s=L\r\n%s[L]\r\n%s\r\n%s\r\n[A]\r\nHKCU,Software\\q1440su,done,0x10001,1\r\n", swap ? "AddReg=A\r\n" : "", dir, swap ? "" : "AddReg=A\r\n", first, second);
    install(flag | SPINST_REGISTRY); r = g_ret; e = g_err; show_key(); g_ret = r; g_err = e; ROW("%s", g_o); RegDeleteTreeW(HKEY_CURRENT_USER, KEY_);
}
static void grp_reg(int arg)
{
    static const struct { const char *n, *l; } ir[] = { { "good.flags_0", "\"@\\t.ini\",p,name,HKCU,Software\\q1440su,0" }, { "good.flags_1", "\"@\\t.ini\",p,name,HKCU,Software\\q1440su,1" }, { "good.flags_2", "\"@\\t.ini\",p,name,HKCU,Software\\q1440su,2" }, { "good.flags_3", "\"@\\t.ini\",p,name,HKCU,Software\\q1440su,3" }, { "good.no_flags", "\"@\\t.ini\",p,name,HKCU,Software\\q1440su" },
        { "other_value_name.flags_0", "\"@\\t.ini\",p,num,HKCU,Software\\q1440su,0" }, { "new_subkey.flags_0", "\"@\\t.ini\",p,name,HKCU,Software\\q1440su\\sub,0" }, { "new_subkey.flags_2", "\"@\\t.ini\",p,name,HKCU,Software\\q1440su\\sub,2" }, { "no_ini_key.whole_section", "\"@\\t.ini\",p,,HKCU,Software\\q1440su\\sub,0" }, { "no_ini_key.whole_section.flags_1", "\"@\\t.ini\",p,,HKCU,Software\\q1440su\\sub,1" }, { "no_subkey", "\"@\\t.ini\",p,name,HKCU,,0" },
        { "quoted", "\"@\\t.ini\",p,quoted,HKCU,Software\\q1440su,0" }, { "empty", "\"@\\t.ini\",p,empty,HKCU,Software\\q1440su,0" }, { "ini_key_missing", "\"@\\t.ini\",p,none,HKCU,Software\\q1440su,0" }, { "ini_section_missing", "\"@\\t.ini\",none,name,HKCU,Software\\q1440su,0" }, { "ini_file_missing", "\"@\\none.ini\",p,name,HKCU,Software\\q1440su,0" }, { "unknown_root", "\"@\\t.ini\",p,name,HKXX,Software\\q1440su,0" }, { "no_root", "\"@\\t.ini\",p,name,,Software\\q1440su,0" }, { "no_file", ",p,name,HKCU,Software\\q1440su,0" }, { "no_section", "\"@\\t.ini\",,name,HKCU,Software\\q1440su,0" } };
    static const struct { const char *n, *l; } br[] = { { "clear", "HKCU,Software\\q1440su,bin,0,0x10,0" }, { "set", "HKCU,Software\\q1440su,bin,1,0x0C,1" }, { "last_byte", "HKCU,Software\\q1440su,bin,1,0xFF,3" }, { "index_behind_the_end", "HKCU,Software\\q1440su,bin,1,0x01,4" }, { "index_far_behind", "HKCU,Software\\q1440su,bin,1,0x01,100" }, { "mask_100", "HKCU,Software\\q1440su,bin,1,0x100,0" }, { "mask_102", "HKCU,Software\\q1440su,bin,1,0x102,0" }, { "mask_0", "HKCU,Software\\q1440su,bin,1,0,0" }, { "flags_2", "HKCU,Software\\q1440su,bin,2,0x0C,1" }, { "flags_4000", "HKCU,Software\\q1440su,bin,0x4001,0x0C,1" }, { "no_flags", "HKCU,Software\\q1440su,bin,,0x01,0" }, { "no_index", "HKCU,Software\\q1440su,bin,1,0x0C" }, { "no_mask", "HKCU,Software\\q1440su,bin,1" },
        { "value_missing", "HKCU,Software\\q1440su,none,1,0x01,0" }, { "value_REG_SZ", "HKCU,Software\\q1440su,sz,1,0x02,0" }, { "value_REG_DWORD", "HKCU,Software\\q1440su,dw,1,0x0C,1" }, { "key_missing", "HKCU,Software\\q1440su\\sub,bin,1,0x01,0" }, { "unknown_root", "HKXX,Software\\q1440su,bin,1,0x0C,1" }, { "no_root", ",Software\\q1440su,bin,1,0x0C,1" }, { "no_value_name", "HKCU,Software\\q1440su,,1,0x0C,1" }, { "HKR", "HKR,Software\\q1440su,bin,1,0x0C,1" } };
    static const struct { const char *n, *l; } ar[] = { { "unknown_root", "HKXX,Software\\q1440su,x,,1" }, { "no_root", ",Software\\q1440su,x,,1" }, { "bad_number", "HKCU,Software\\q1440su,x,0x10001,zz" }, { "HKR", "HKR,Software\\q1440su,x,,1" } };
    int i, s; char l[700]; (void)arg; WideCharToMultiByte(CP_ACP, 0, g_dir, -1, g_adir, MAX_PATH, NULL, NULL);
    for (s = 0; s < 2; s++) for (i = 0; i < 20; i++) if (CASE("Ini2Reg.%s.%s", ir[i].n, s ? "AddReg_line_first" : "AddReg_line_second")) { const char *at = strchr(ir[i].l, '@'); char two[400]; if (at) _snprintf(l, 700, "%.*s%s%s", (int)(at - ir[i].l), ir[i].l, g_adir, at + 1); else strcpy(l, ir[i].l); _snprintf(two, 400, "\"%s\\t.ini\",p,second,HKCU,Software\\q1440su,0", g_adir); one_line("Ini2Reg", l, two, SPINST_INI2REG, s); }
    for (s = 0; s < 2; s++) for (i = 0; i < 21; i++) if (CASE("BitReg.%s.%s", br[i].n, s ? "AddReg_line_first" : "AddReg_line_second")) one_line("BitReg", br[i].l, "HKCU,Software\\q1440su,bin,1,0x80,2", SPINST_BITREG, s);
    for (i = 0; i < 4; i++) if (CASE("AddReg.%s", ar[i].n)) one_line("AddReg", ar[i].l, "HKCU,Software\\q1440su,second,,2", SPINST_REGISTRY, 0);
    for (i = 0; i < 3; i++) if (CASE("section_that_is_missing.%s", i == 0 ? "UpdateInis" : i == 1 ? "Ini2Reg" : "BitReg")) { begin(); fresh_key(); add("[S]\r\n%s=None\r\nAddReg=A\r\n[A]\r\nHKCU,Software\\q1440su,done,0x10001,1\r\n", i == 0 ? "UpdateInis" : i == 1 ? "Ini2Reg" : "BitReg"); install(SPINST_INIFILES | SPINST_INI2REG | SPINST_BITREG | SPINST_REGISTRY); { LONGLONG r = g_ret; DWORD e = g_err; show_key(); g_ret = r; g_err = e; ROW("%s", g_o); } RegDeleteTreeW(HKEY_CURRENT_USER, KEY_); }
}
static void grp_verify(int arg)
{
    static const struct { const char *n, *t; } v[] = { { "good", "[Version]\r\nSignature=\"$Windows NT$\"\r\n[abc]\r\na=1\r\n" }, { "later_line_[abc", "[Version]\r\nSignature=\"$Windows NT$\"\r\n[abc\r\na=1\r\n" }, { "no_Version", "[abc]\r\na=1\r\n" }, { "Signature_wrong", "[Version]\r\nSignature=\"x\"\r\n" }, { "Signature_Chicago", "[Version]\r\nSignature=\"$CHICAGO$\"\r\n" }, { "no_Signature", "[Version]\r\na=1\r\n" }, { "empty_file", "" }, { "text_before_the_first_section", "x=1\r\n[Version]\r\nSignature=\"$Windows NT$\"\r\n" }, { "quote_without_end", "[Version]\r\nSignature=\"$Windows NT$\"\r\n[abc]\r\na=\"1\r\nb=2\r\n" }, { "NUL_name", "[Version]\r\nSignature=\"$Windows NT$\"\r\n[]\r\na=1\r\n" } }; int i, k; WCHAR p[MAX_PATH]; (void)arg;
    for (i = 0; i < 10; i++) for (k = 0; k < 4; k++) if (CASE("%s.%s", k == 0 ? "SetupVerifyInfFileW" : k == 1 ? "SetupOpenInfFileW.WIN4" : k == 2 ? "SetupOpenInfFileW.OLDNT" : "SetupOpenInfFileW.both", v[i].n)) { UINT bad = 0xAAAA; write_file(L"v.inf", v[i].t); path_in(p, L"v.inf"); if (!k) { SP_INF_SIGNER_INFO_W si; memset(&si, 0, sizeof si); si.cbSize = sizeof si; CALL(SetupVerifyInfFileW(p, NULL, &si)); ROW("error=%08lX", g_err); } else { HINF h = NULL; CALL((h = SetupOpenInfFileW(p, NULL, k == 1 ? 2 : k == 2 ? 1 : 3, &bad)) != INVALID_HANDLE_VALUE); if (h != INVALID_HANDLE_VALUE) SetupCloseInfFile(h); ROW("error=%08lX line=%u", g_err, bad); } }
}
static char g_found[600];
static void look(void)
{
    static const WCHAR *const nm[] = { L"Q1440A.lnk", L"Q1440A", L"Q1440A\\B.lnk", L"Q1440A\\B", L"Q1440G\\Q1440A.lnk", L"Q1440G\\Q1440A", L"Q1440G", L"B.lnk", L"B" }; static const int id[] = { 2, 23, 0, 25, 11, 22 }; static const char *const in[] = { "PROGRAMS", "COMMON_PROGRAMS", "DESKTOP", "COMMON_DESKTOP", "STARTMENU", "COMMON_STARTMENU" }; int i, k; WCHAR d[MAX_PATH], p[2 * MAX_PATH]; g_found[0] = 0;
    for (i = 0; i < 6; i++) { if (SHGetFolderPathW(NULL, id[i], NULL, 0, d)) continue; for (k = 0; k < 9; k++) { _snwprintf(p, 2 * MAX_PATH, L"%ls\\%ls", d, nm[k]); if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES && strlen(g_found) < 500) sprintf(g_found + strlen(g_found), " %s:%ls", in[i], nm[k]); } for (k = 0; k < 9; k++) { _snwprintf(p, 2 * MAX_PATH, L"%ls\\%ls", d, nm[k]); if (!DeleteFileW(p)) RemoveDirectoryW(p); } for (k = 0; k < 9; k++) { _snwprintf(p, 2 * MAX_PATH, L"%ls\\%ls", d, nm[k]); RemoveDirectoryW(p); } }
}
static void grp_profile(int arg)
{
    static const char *const name[] = { "Q1440A", "Q1440A,1", "Q1440A,4", "Q1440A,5", "Q1440A,8", "Q1440A,8,0", "Q1440A,8,25", "Q1440A,9,0", "Q1440A,2", "Q1440A,6", "\"Q1440A\\B\"", "\"Q1440A\\B\",4", "\"Q1440A\\B\",1", "\"..\\Q1440A\"", "\"Q1440A.lnk\"" }; static const char *const more[] = { "CmdLine=11,,reg.exe\r\n", "SubDir=Q1440G\r\nCmdLine=11,,reg.exe\r\n", "", "CmdLine=11,,none.exe\r\n", "CmdLine=99,,reg.exe\r\n" }; int i, k; (void)arg; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    look(); for (i = 0; i < 15; i++) for (k = 0; k < 5; k++) if (CASE("Name=%s.%s", name[i], k == 0 ? "CmdLine" : k == 1 ? "SubDir_and_CmdLine" : k == 2 ? "no_CmdLine" : k == 3 ? "CmdLine_missing_file" : "CmdLine_unknown_dirid")) { LONGLONG r; DWORD e; if (k > 2 && i > 0) { SKIPROW("not_asked"); continue; } begin(); add("[S]\r\nProfileItems=P\r\n[P]\r\nName=%s\r\n%s", name[i], more[k]); install(SPINST_PROFILEITEMS); r = g_ret; e = g_err; look(); g_ret = r; g_err = e; ROW("there:%s", g_found[0] ? g_found : " nothing"); }
}
static void grp_copyinf(int arg)
{
    int i; WCHAR p[MAX_PATH]; (void)arg; for (i = 0; i < 2; i++) if (CASE("CopyINF.%s", i ? "missing.inf_and_AddReg" : "dot_dot_backslash_missing.inf")) { LONGLONG r; DWORD e; begin(); fresh_key(); add("[S]\r\nCopyINF=%s\r\nAddReg=A\r\n[A]\r\nHKCU,Software\\q1440su,done,0x10001,1\r\n", i ? "q1440missing.inf" : "..\\q1440missing.inf"); install(0x200 | SPINST_REGISTRY); r = g_ret; e = g_err; show_key(); g_ret = r; g_err = e; ROW("%s", g_o); RegDeleteTreeW(HKEY_CURRENT_USER, KEY_); } (void)p;
}
static const Group groups[] = { { "inis", grp_inis, 0, 0, 25000 }, { "fields", grp_fields, 0, 0, 15000 }, { "reg", grp_reg, 0, 0, 12000 }, { "verify", grp_verify, 0, 0, 5000 }, { "profile", grp_profile, 0, 0, 15000 }, { "copyinf", grp_copyinf, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440setup"); }
