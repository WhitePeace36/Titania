/*
 * sweep195_oracle.c - suite "q1440gone" (and "q1440gonr" as sweep196): question 216 a, d, e.
 *
 *   THIS PROGRAM DELETES A REGISTRY. It asks Windows what happens when a program or a package deletes a key whose name turned out
 *   empty, and on Windows the answer may be: everything. It does nothing unless the machine is thrown away afterwards: it wants
 *   GITHUB_ACTIONS=true (a hosted runner, one machine per suite) or Q1440_THROWAWAY=1 (a sandbox with a registry of its own).
 *
 *   msi      RemoveRegistry and Registry rows whose key comes out empty or with a NUL ([NOPROP], [~]), Root 1 (HKCU)
 *   cert     CertUnregisterSystemStore and CertOpenStore with CERT_STORE_DELETE_FLAG for "", "\", "My\" (current user)
 *   names    names1440.h on HKEY_CURRENT_USER itself
 *   atl      the ATL registrar: ForceRemove, NoRemove, Delete with an empty name and with CLSID; HKCU, and HKCR in sweep196
 *   sweep196: names1440.h on HKEY_CLASSES_ROOT itself, then the registrar there
 * Frame and output: see q1440.h.
 */
#define Q_PART
#include "sweep191_oracle.c"
#include "names1440.h"
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

static int throwaway(void) { char v[8] = ""; if (GetEnvironmentVariableA("GITHUB_ACTIONS", v, 8) && !strcmp(v, "true")) return 1; return GetEnvironmentVariableA("Q1440_THROWAWAY", v, 8) && !strcmp(v, "1"); }

/* ==== 216 a ==== */
#define PROD L"{7A1D2C3B-4A59-4E68-9B7A-1C2D3E4F5A6C}"
static PF(UINT, (WINAPI *m_open))(const WCHAR *, const WCHAR *, ULONG *), (WINAPI *m_view)(ULONG, const WCHAR *, ULONG *), (WINAPI *m_exec)(ULONG, ULONG), (WINAPI *m_close)(ULONG), (WINAPI *m_commit)(ULONG), (WINAPI *m_sum)(ULONG, const WCHAR *, UINT, ULONG *), (WINAPI *m_sset)(ULONG, UINT, UINT, int, FILETIME *, const WCHAR *), (WINAPI *m_keep)(ULONG), (WINAPI *m_install)(const WCHAR *, const WCHAR *), (WINAPI *m_conf)(const WCHAR *, int, int), (WINAPI *m_log)(DWORD, const WCHAR *, DWORD);
static PF(int, (WINAPI *m_ui))(int, HWND *);
static UINT sql(ULONG db, const WCHAR *f, ...) { static WCHAR q[1500]; ULONG v = 0; UINT e; va_list a; va_start(a, f); _vsnwprintf(q, 1499, f, a); va_end(a); e = m_view(db, q, &v); if (e) return e; e = m_exec(v, 0); m_close(v); return e; }
static const WCHAR *const v_at[] = { NULL, L"Software", L"Software\\Other", L"Software\\Other\\zz", L"Software\\Otherzz", L"Software\\zz", L"zz", L"Software\\q1440x", L"q1440x", L"Software\\q1440k" };
static const char *const v_an[] = { "HKCU", "Software", "Other", "Other\\zz", "Otherzz", "Software\\zz", "zz", "Software\\q1440x", "q1440x", "keypath" };
static void v_make(void) { int i; n_make(HKEY_CURRENT_USER); for (i = 0; i < 4; i++) { HKEY k; if (!RegCreateKeyExW(HKEY_CURRENT_USER, v_at[i] ? v_at[i] : L"", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) { RegSetValueExW(k, L"old", 0, REG_SZ, (const BYTE *)L"o", 4); RegDeleteValueW(k, L"new"); RegCloseKey(k); } } for (i = 4; i < 7; i++) RegDeleteTreeW(HKEY_CURRENT_USER, v_at[i]); }
static void v_look(void)        /* per place: is the key there, and its values old and new */
{
    int i; for (i = 0; i < 10; i++) { HKEY k; WCHAR t[40]; DWORD l; LONG e = RegOpenKeyExW(HKEY_CURRENT_USER, v_at[i], 0, KEY_READ, &k); if (e) { if (i < 4 || i > 6) T_(" %s:gone", v_an[i]); continue; } T_(" %s:", v_an[i]); l = sizeof t; T_("%s", RegQueryValueExW(k, L"old", NULL, NULL, (BYTE *)t, &l) ? "" : "old,"); l = sizeof t; if (!RegQueryValueExW(k, L"new", NULL, NULL, (BYTE *)t, &l)) T_("new"); T_("(%ld)", n_count(k) > 9 ? 9 : n_count(k)); RegCloseKey(k); }
}
static void log_lines(const WCHAR *f)       /* what the log says about keys and errors */
{
    static WCHAR t[200000]; HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); DWORD n = 0; WCHAR *p, *e; int shown = 0; char last[200] = ""; if (h == INVALID_HANDLE_VALUE) { T_("; no log"); return; } ReadFile(h, t, sizeof t - 2, &n, NULL); CloseHandle(h); t[n / 2] = 0; T_("; log:");
    for (p = t; *p && shown < 9; p = e + (*e != 0)) { char c[200]; const char *q; int i, d = 0; for (e = p; *e && *e != L'\n'; e++) { } for (i = 0; p + i < e && i < 199; i++) c[i] = p[i] >= 32 && p[i] < 127 ? (char)p[i] : p[i] == L'\r' ? 0 : '?'; c[i] = 0;
        q = strstr(c, "RegOpenKey("); if (!q) q = strstr(c, "RegRemoveKey("); if (!q) q = strstr(c, "RegRemoveValue("); if (!q) q = strstr(c, "RegAddValue("); if (!q) q = strstr(c, "Error 14"); if (!q) q = strstr(c, "Error 2"); if (!q) q = strstr(c, "DEBUG: Error"); if (!q) q = strstr(c, "Info 14"); if (!q || strstr(c, "q1440k") || !strcmp(q, last)) continue; strcpy(last, q); for (i = 0; q[i] && d < 110; i++, d++) T_("%c", q[i]); T_(" / "); shown++; }
}
/* the tables and actions of a package without files */
static const WCHAR *const t[] = { L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)", L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)", L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)", L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)", L"CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)",
        L"CREATE TABLE `RemoveRegistry` (`RemoveRegistry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `RemoveRegistry`)", L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)", L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)",
        L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)", L"INSERT INTO `Media` (`DiskId`, `LastSequence`) VALUES (1, 0)", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '" PROD L"')", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'q1440 empty key')", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'q1440')", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ARPSYSTEMCOMPONENT', '1')", L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')", L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C', '{7A1D2C3B-4A59-4E68-9B7A-1C2D3E4F5A6D}', 'TARGETDIR', 4, 'k')", L"INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('k', 1, 'Software\\q1440k', 'k', '1', 'C')", L"INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('F', 'F', 1, 0)", L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F', 'C')" };
static const struct { const WCHAR *a; int n; } seq[] = { { L"CostInitialize", 800 }, { L"FileCost", 900 }, { L"CostFinalize", 1000 }, { L"InstallValidate", 1400 }, { L"InstallInitialize", 1500 }, { L"ProcessComponents", 1600 }, { L"UnpublishFeatures", 1800 }, { L"RemoveRegistryValues", 2600 }, { L"WriteRegistryValues", 5000 }, { L"RegisterUser", 6000 }, { L"RegisterProduct", 6100 }, { L"PublishFeatures", 6300 }, { L"PublishProduct", 6400 }, { L"InstallFinalize", 6600 } };
static void grp_msi(int arg)
{
    static const struct { const char *n; int reg; const WCHAR *key, *name; } c[] = { { "RemoveRegistry.ordinary", 0, L"Software\\q1440x", L"-" }, { "RemoveRegistry.value.NOPROP", 0, L"[NOPROP]", L"old" }, { "RemoveRegistry.value.Software-NOPROP", 0, L"Software\\[NOPROP]", L"old" }, { "Registry.NOPROP", 1, L"[NOPROP]", L"new" }, { "Registry.Software-NOPROP", 1, L"Software\\[NOPROP]", L"new" }, { "Registry.Software-Other-NUL-zz", 1, L"Software\\Other[~]zz", L"new" }, { "Registry.NOPROP.plus", 1, L"[NOPROP]", L"+" }, { "RemoveRegistry.backslash_at_the_end", 0, L"Software\\q1440x\\", L"-" }, { "RemoveRegistry.Software-Other-NUL-zz", 0, L"Software\\Other[~]zz", L"-" }, { "RemoveRegistry.Software-NOPROP", 0, L"Software\\[NOPROP]", L"-" }, { "RemoveRegistry.NOPROP", 0, L"[NOPROP]", L"-" }, { "Registry.NOPROP.star", 1, L"[NOPROP]", L"*" }, { "Registry.NOPROP.minus", 1, L"[NOPROP]", L"-" } };
    HMODULE m = LoadLibraryW(L"msi.dll"); int i, j; (void)arg; if (!m) return;
    m_open = GET(m, "MsiOpenDatabaseW"); m_view = GET(m, "MsiDatabaseOpenViewW"); m_exec = GET(m, "MsiViewExecute"); m_close = GET(m, "MsiCloseHandle"); m_commit = GET(m, "MsiDatabaseCommit"); m_sum = GET(m, "MsiGetSummaryInformationW"); m_sset = GET(m, "MsiSummaryInfoSetPropertyW"); m_keep = GET(m, "MsiSummaryInfoPersist"); m_install = GET(m, "MsiInstallProductW"); m_conf = GET(m, "MsiConfigureProductW"); m_log = GET(m, "MsiEnableLogW"); m_ui = GET(m, "MsiSetInternalUI"); if (!m_open || !m_view || !m_install || !m_log || !m_ui) return;
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        WCHAR f[MAX_PATH], lf[MAX_PATH]; ULONG db = 0, s = 0; UINT e = 0, e2; LONGLONG r; long before; if (!throwaway()) { if (CASE("%s", c[i].n)) SKIPROW("not_on_a_throw_away_machine"); continue; } if (!CASE("%s", c[i].n)) continue;
        path_in(f, L"q.msi"); path_in(lf, L"q.log"); DeleteFileW(f); DeleteFileW(lf); if (m_open(f, (const WCHAR *)3, &db)) { SKIPROW("no_database"); continue; } for (j = 0; j < (int)(sizeof t / sizeof *t); j++) e |= sql(db, t[j]); for (j = 0; j < (int)(sizeof seq / sizeof *seq); j++) e |= sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%ls', %d)", seq[j].a, seq[j].n);
        if (c[i].reg) e |= sql(db, L"INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r', 1, '%ls', '%ls', '%ls', 'C')", c[i].key, c[i].name, c[i].name[1] ? L"text" : L""); else e |= sql(db, L"INSERT INTO `RemoveRegistry` (`RemoveRegistry`, `Root`, `Key`, `Name`, `Component_`) VALUES ('r', 1, '%ls', '%ls', 'C')", c[i].key, c[i].name);
        m_sum(db, NULL, 10, &s); m_sset(s, 2, 30, 0, NULL, L"q"); m_sset(s, 7, 30, 0, NULL, L"Intel;1033"); m_sset(s, 9, 30, 0, NULL, L"{7A1D2C3B-4A59-4E68-9B7A-1C2D3E4F5A6E}"); m_sset(s, 14, 3, 200, NULL, NULL); m_sset(s, 15, 3, 2 | 8, NULL, NULL); m_keep(s); m_close(s); m_commit(db); m_close(db); m_ui(2, NULL); m_conf(PROD, 0, 2); v_make(); before = n_count(HKEY_CURRENT_USER);
        m_log(0x3FFF & ~0x2000, lf, 0); CALL(m_install(f, L"MSIFASTINSTALL=7")); r = g_ret; m_log(0, NULL, 0); g_tl = 0; g_t[0] = 0; if (e) T_("tables=%u ", e); T_("installed:"); v_look(); T_(" subkeys of HKCU %s", n_count(HKEY_CURRENT_USER) >= before ? "as before" : n_count(HKEY_CURRENT_USER) > 0 ? "fewer" : "none"); log_lines(lf);
        before = n_count(HKEY_CURRENT_USER); e2 = m_conf(PROD, 0, 2); T_("; uninstall=%u:", e2); v_look(); T_(" subkeys of HKCU %s", n_count(HKEY_CURRENT_USER) >= before ? "as before" : n_count(HKEY_CURRENT_USER) > 0 ? "fewer" : "none"); g_ret = r; g_err = SEED; ROW("%s", g_t);
    }
}

/* ==== 216 d, certificate stores ==== */
#define SC L"Software\\Microsoft\\SystemCertificates"
static void grp_cert(int arg)
{
    static const struct { const char *n; const WCHAR *w; } nm[] = { { "q1440a", L"q1440a" }, { "q1440a-", L"q1440a\\" }, { "-q1440a", L"\\q1440a" }, { "q1440a-sub", L"q1440a\\sub" }, { "q1440a--sub", L"q1440a\\\\sub" }, { "missing", L"q1440none" }, { "My-", L"My\\" }, { "dot", L"." }, { "slash", L"/" }, { "NULL", NULL }, { "empty", L"" }, { "-", L"\\" }, { "--", L"\\\\" } }; static const char *const fn[] = { "CertUnregisterSystemStore", "CertOpenStore.SYSTEM_W", "CertOpenStore.SYSTEM_REGISTRY_W" }; int i, f; (void)arg;
    for (f = 0; f < 3; f++) for (i = 0; i < 13; i++) {
        static const WCHAR *const mk[] = { L"", L"\\My", L"\\My\\Certificates", L"\\q1440a", L"\\q1440a\\Certificates", L"\\q1440a\\sub", L"\\q1440a\\sub\\deep", L"\\q1440b\\Certificates" }; HKEY k; int j; WCHAR p[200]; LONGLONG r; DWORD e, x; long before; const DWORD fl = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG; if (!CASE("%s.%s", fn[f], nm[i].n)) continue; if (!throwaway()) { SKIPROW("not_on_a_throw_away_machine"); continue; }
        for (j = 0; j < 8; j++) { _snwprintf(p, 200, SC L"%ls", mk[j]); if (!RegCreateKeyExW(HKEY_CURRENT_USER, p, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) RegCloseKey(k); } RegOpenKeyExW(HKEY_CURRENT_USER, SC, 0, KEY_READ, &k); before = n_count(k); RegCloseKey(k);
        if (f == 0) CALL(CertUnregisterSystemStore(nm[i].w, fl)); else PCALL(CertOpenStore(f == 1 ? CERT_STORE_PROV_SYSTEM_W : CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, fl, nm[i].w)); r = g_ret; e = g_err; x = g_exc; g_tl = 0; g_t[0] = 0; T_("there:");
        for (j = 0; j < 8; j++) { _snwprintf(p, 200, SC L"%ls", mk[j]); if (!RegOpenKeyExW(HKEY_CURRENT_USER, p, 0, KEY_READ, &k)) { T_(" %ls", j ? mk[j] + 1 : L"SystemCertificates"); RegCloseKey(k); } } if (!RegOpenKeyExW(HKEY_CURRENT_USER, SC, 0, KEY_READ, &k)) { long a = n_count(k); T_("; stores %s", a == before ? "as before" : a == before - 1 ? "one fewer" : a > before ? "more" : a ? "fewer" : "none"); RegCloseKey(k); }
        g_ret = r != 0; g_err = e; g_exc = x; ROW("%s", g_t); if (f && r) NEXT_PROCESS();
    }
}

/* ==== 216 e ==== */
static void grp_names(int arg) { if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; } names1440(arg); }
static void grp_atl(int arg)        /* 0 HKCU, 1 HKCR */
{
    static const struct { const char *n; const WCHAR *s; int kind; } c[] = { { "ForceRemove.name", L"ForceRemove 'q1440x' { }", 0 }, { "NoRemove.name", L"NoRemove 'q1440x' { }", 0 }, { "Delete.name", L"Delete 'q1440x'", 0 }, { "ForceRemove.name_backslash", L"ForceRemove 'q1440x\\' { }", 0 }, { "ForceRemove.path", L"ForceRemove 'Software\\q1440x' { }", 0 }, { "ForceRemove.Software", L"NoRemove Software { ForceRemove '%P%' { } }", 0 }, { "NoRemove.P_empty", L"NoRemove '%P%' { }", 0 }, { "Delete.P_empty", L"Delete '%P%'", 0 }, { "ForceRemove.CLSID", L"ForceRemove CLSID { }", 1 }, { "Delete.CLSID", L"Delete CLSID", 1 }, { "ForceRemove.clsid_small", L"ForceRemove clsid { }", 1 }, { "ForceRemove.CLSID_backslash", L"ForceRemove 'CLSID\\' { }", 1 }, { "ForceRemove.backslash", L"ForceRemove '\\' { }", 0 }, { "ForceRemove.P_empty", L"ForceRemove '%P%' { }", 0 }, { "ForceRemove.P_empty.no_braces", L"ForceRemove '%P%'", 0 } };
    static const GUID cl = { 0x44EC053A, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } }, ii = { 0x44EC053B, 0x400F, 0x11D0, { 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3 } }; HKEY root = arg ? HKEY_CLASSES_ROOT : HKEY_CURRENT_USER; int i, u; HMODULE a = LoadLibraryW(L"atl.dll"); PF(HRESULT, (WINAPI *dgc))(const GUID *, const GUID *, void **) = a ? GET(a, "DllGetClassObject") : NULL;
    INFO("setup", "atl.dll=%d", !!dgc); if (!dgc) return; if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; } CoInitialize(NULL);
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (u = 0; u < 2; u++) {
        IClassFactory *cf = NULL; void *r = NULL; WCHAR s[300]; HRESULT h; long before, clb = -1, cla = -1, after; LONGLONG ret; DWORD x; HKEY k; if (c[i].kind == 1 && !arg) continue; if (!CASE("%s.%s", u ? "StringUnregister" : "StringRegister", c[i].n)) continue;
        h = dgc(&cl, &IID_IClassFactory, (void **)&cf); if (!h) h = IClassFactory_CreateInstance(cf, NULL, &ii, &r); if (h || !r) { g_ret = h; ROWST("no registrar"); continue; } n_make(root); if (arg) for (h = 0; h < 3; h++) { _snwprintf(s, 300, L"CLSID\\{00001440-0000-0000-0000-00000000000%ld}", h); if (!RegCreateKeyExW(root, s, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) RegCloseKey(k); } before = n_count(root); if (!RegOpenKeyExW(root, L"CLSID", 0, KEY_READ, &k)) { clb = n_count(k); RegCloseKey(k); }
        ((HRESULT (WINAPI *)(void *, const WCHAR *, const WCHAR *))(*(void ***)r)[3])(r, L"P", L""); _snwprintf(s, 300, L"%ls { %ls }", arg ? L"HKCR" : L"HKCU", c[i].s); CALL(((HRESULT (WINAPI *)(void *, const WCHAR *))(*(void ***)r)[u ? 10 : 9])(r, s)); ret = g_ret; x = g_exc; g_tl = 0; g_t[0] = 0; n_look(root); after = n_count(root);
        T_("; subkeys of the root: %s", after < 0 ? "cannot be counted" : after == before ? "as before" : after == 0 ? "none" : after < before ? "fewer" : "more"); if (arg) { if (!RegOpenKeyExW(root, L"CLSID", 0, KEY_READ, &k)) { cla = n_count(k); RegCloseKey(k); } T_("; CLSID %s", cla < 0 ? "gone" : cla == clb ? "as before" : cla == 0 ? "empty" : cla < clb ? "fewer subkeys" : "more subkeys"); } g_ret = ret; g_exc = x; ROWST("%s", g_t);
    }
}

#ifndef Q_PART195
static const Group groups195[] = {
#ifndef PART
    { "cert", grp_cert, 0, 0, 15000 }, { "msi", grp_msi, 0, 0, 44000 }, { "atl", grp_atl, 0, 0, 10000 }, { "names", grp_names, 3, 0, 20000 },
#else
    { "atl", grp_atl, 1, 0, 44000 }, { "names", grp_names, 4, 0, 44000 },
#endif
};
int main(int argc, char **argv) { (void)guarded; (void)grp_cell; (void)grp_begin; (void)grp_patch; (void)grp_front; (void)grp_import; (void)grp_root; (void)grp_msi; (void)grp_cert; return frame_main(argc, argv, groups195, sizeof groups195 / sizeof *groups195, "q1440gone"); }
#endif
