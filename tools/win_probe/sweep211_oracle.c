/*
 * sweep211_oracle.c - suite "q1440keys" (and "q1440keyv" as sweep213): rest of question 216, MSI key and value names with an empty
 * property, a property that ends in a backslash, [\\], nested brackets, groups in braces and [~].
 *   keydel   RemoveRegistry and Registry rows whose Name is - (or comes out as -)
 *   keyval   the same keys with an ordinary value, written and removed again
 * Every key lies below HKEY_CURRENT_USER\Software\q1440x, which the program makes itself. It installs packages, so it wants
 * GITHUB_ACTIONS=true or Q1440_THROWAWAY=1 like sweep195_oracle.c, whose helpers it uses. Frame and output: see q1440.h.
 */
#define Q_PART195
#include "sweep195_oracle.c"

#define K L"Software\\q1440x"
static const struct { const char *n; const WCHAR *key; } kk[] = {
    { "Other", K L"\\Other" }, { "Other-NOPROP", K L"\\Other[NOPROP]" }, { "NOPROP-Other", K L"\\[NOPROP]Other" }, { "Other-NOPROP.deep", K L"\\Other[NOPROP]\\deep" }, { "NOPROP.deep", K L"\\[NOPROP]\\deep" }, { "NOPROP_alone", K L"\\[NOPROP]" }, { "group_NOPROP_directly_behind", K L"{\\[NOPROP]}" }, { "Other-nested_unknown", K L"\\Other[[GOOD]]" }, { "Other-group_NOPROP", K L"\\Other{\\[NOPROP]}" }, { "Other-group_GOOD", K L"\\Other{\\[GOOD]}" },
    { "BSL_ends_in_a_backslash", K L"\\[BSL]" }, { "GOOD_then_a_backslash", K L"\\[GOOD]\\" }, { "literal_piece_alone", K L"\\[\\\\]" }, { "literal_piece_as_separator", K L"[\\\\]Other" }, { "literal_piece_at_the_end", K L"\\Other[\\\\]" }, { "SEP_as_separator", K L"[SEP]Other" }, { "SEP_at_the_end", K L"\\Other[SEP]" }, { "OTH-NOPROP_nested", K L"\\[OTH[NOPROP]]" }, { "NUL_then_zz", K L"\\Other[~]zz" }, { "two_backslashes", K L"\\\\Other" }, { "backslash_first", L"\\" K L"\\Other" } };
#define NK2 ((int)(sizeof kk / sizeof *kk))
static const struct { const char *n; const WCHAR *w; } kd[] = { { "minus", L"-" }, { "minus-NOPROP", L"-[NOPROP]" }, { "star-NOPROP", L"*[NOPROP]" }, { "DASH", L"[DASH]" } }, kw[] = { { "V", L"V" }, { "V-NUL-zz", L"V[~]zz" }, { "NOPROP", L"[NOPROP]" }, { "V-NOPROP", L"V[NOPROP]" } };
static void k_put(const WCHAR *at) { HKEY k; if (!RegCreateKeyExW(HKEY_CURRENT_USER, at, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) { RegSetValueExW(k, L"V", 0, REG_SZ, (const BYTE *)L"old", 8); RegSetValueExW(k, NULL, 0, REG_SZ, (const BYTE *)L"def", 8); RegCloseKey(k); } }
static void k_make(void) { static const WCHAR *const w[] = { K, K L"\\Other", K L"\\Other\\deep", K L"\\zz", K L"\\deep", K L"\\B" }; int i; RegDeleteTreeW(HKEY_CURRENT_USER, K); for (i = 0; i < 6; i++) k_put(w[i]); }
static void k_tree(HKEY up, const WCHAR *name, int depth)
{
    HKEY k; DWORD i, n, l; WCHAR w[80], v[40]; if (RegOpenKeyExW(up, name, 0, KEY_READ, &k)) { T_("gone"); return; } T_("(");
    for (i = 0;; i++) { int j; char c[200]; n = 80; l = sizeof v - 2; memset(v, 0, sizeof v); if (RegEnumValueW(k, i, w, &n, NULL, NULL, (BYTE *)v, &l)) break; for (j = 0; j < (int)n && j < 60; j++) c[j] = w[j] >= 32 && w[j] < 127 ? (char)w[j] : '?'; c[j] = 0; T_("%s%s=%ls", i ? "," : "", n ? c : "@", v); }
    T_(")"); for (i = 0; depth < 5; i++) { int j; char c[80]; n = 80; if (RegEnumKeyExW(k, i, w, &n, NULL, NULL, NULL, NULL)) break; for (j = 0; j < (int)n && j < 70; j++) c[j] = w[j] >= 32 && w[j] < 127 ? (char)w[j] : '?'; c[j] = 0; T_("%s%s", i ? " " : "{", c); k_tree(k, w, depth + 1); } if (i) T_("}"); RegCloseKey(k);
}
static void k_case(int table, const WCHAR *key, const WCHAR *name)      /* table 0 RemoveRegistry, 1 Registry */
{
    static const WCHAR *const pr[][2] = { { L"GOOD", L"zz" }, { L"SEP", L"\\" }, { L"BSL", L"zz\\" }, { L"OTH", L"Other" }, { L"DASH", L"-" } }; WCHAR f[MAX_PATH], lf[MAX_PATH]; ULONG db = 0, s = 0; UINT e = 0, e2; int j; LONGLONG r;
    path_in(f, L"k.msi"); path_in(lf, L"k.log"); DeleteFileW(f); DeleteFileW(lf); if (m_open(f, (const WCHAR *)3, &db)) { SKIPROW("no_database"); return; } for (j = 0; j < (int)(sizeof t / sizeof *t); j++) e |= sql(db, t[j]); for (j = 0; j < (int)(sizeof seq / sizeof *seq); j++) e |= sql(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%ls', %d)", seq[j].a, seq[j].n);
    for (j = 0; j < 5; j++) e |= sql(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('%ls', '%ls')", pr[j][0], pr[j][1]);
    if (table) e |= sql(db, L"INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r', 1, '%ls', '%ls', '%ls', 'C')", key, name, name[0] == L'-' || name[0] == L'*' || !wcscmp(name, L"[DASH]") ? L"" : L"text"); else e |= sql(db, L"INSERT INTO `RemoveRegistry` (`RemoveRegistry`, `Root`, `Key`, `Name`, `Component_`) VALUES ('r', 1, '%ls', '%ls', 'C')", key, name);
    m_sum(db, NULL, 10, &s); m_sset(s, 2, 30, 0, NULL, L"q"); m_sset(s, 7, 30, 0, NULL, L"Intel;1033"); m_sset(s, 9, 30, 0, NULL, L"{7A1D2C3B-4A59-4E68-9B7A-1C2D3E4F5A6E}"); m_sset(s, 14, 3, 200, NULL, NULL); m_sset(s, 15, 3, 2 | 8, NULL, NULL); m_keep(s); m_close(s); m_commit(db); m_close(db); m_ui(2, NULL); m_conf(PROD, 0, 2); k_make();
    m_log(0x3FFF & ~0x2000, lf, 0); CALL(m_install(f, L"MSIFASTINSTALL=7")); r = g_ret; m_log(0, NULL, 0); g_tl = 0; g_t[0] = 0; if (e) T_("tables=%u ", e); T_("installed: "); k_tree(HKEY_CURRENT_USER, K, 0); log_lines(lf);
    if (table) { k_make(); if (name[0] != L'-' && name[0] != L'*' && name[0] != L'[') T_("; (tree made again)"); } e2 = m_conf(PROD, 0, 2); T_("; uninstall=%u: ", e2); if (table) k_tree(HKEY_CURRENT_USER, K, 0); g_ret = r; g_err = SEED; ROW("%s", g_t);
}
static int k_load(void)
{
    HMODULE m = LoadLibraryW(L"msi.dll"); if (!m) return 0;
    m_open = GET(m, "MsiOpenDatabaseW"); m_view = GET(m, "MsiDatabaseOpenViewW"); m_exec = GET(m, "MsiViewExecute"); m_close = GET(m, "MsiCloseHandle"); m_commit = GET(m, "MsiDatabaseCommit"); m_sum = GET(m, "MsiGetSummaryInformationW"); m_sset = GET(m, "MsiSummaryInfoSetPropertyW"); m_keep = GET(m, "MsiSummaryInfoPersist"); m_install = GET(m, "MsiInstallProductW"); m_conf = GET(m, "MsiConfigureProductW"); m_log = GET(m, "MsiEnableLogW"); m_ui = GET(m, "MsiSetInternalUI"); return 1;
}
static void grp_keydel(int arg)
{
    int i, j; (void)arg; if (!k_load()) return; if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; }
    for (i = 0; i < NK2; i++) if (CASE("RemoveRegistry.minus.%s", kk[i].n)) k_case(0, kk[i].key, L"-");
    for (j = 1; j < 4; j++) if (CASE("RemoveRegistry.%s.Other", kd[j].n)) k_case(0, kk[0].key, kd[j].w);
    for (j = 0; j < 4; j++) if (CASE("Registry.%s.Other", kd[j].n)) k_case(1, kk[0].key, kd[j].w);
    for (i = 1; i < NK2; i++) if (CASE("Registry.minus.%s", kk[i].n)) k_case(1, kk[i].key, L"-");
    RegDeleteTreeW(HKEY_CURRENT_USER, K);
}
static void grp_keyval(int arg)
{
    int i, j; (void)arg; if (!k_load()) return; if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; }
    for (i = 0; i < NK2; i++) if (CASE("Registry.V.%s", kk[i].n)) k_case(1, kk[i].key, L"V");
    for (j = 1; j < 4; j++) if (CASE("Registry.%s.Other", kw[j].n)) k_case(1, kk[0].key, kw[j].w);
    for (i = 1; i < NK2; i++) if (CASE("RemoveRegistry.V.%s", kk[i].n)) k_case(0, kk[i].key, L"V");
    for (j = 0; j < 4; j++) if (CASE("RemoveRegistry.%s.Other", kw[j].n)) k_case(0, kk[0].key, kw[j].w);
    RegDeleteTreeW(HKEY_CURRENT_USER, K);
}
#ifndef HALF
#define HALF 0
#endif
static const Group groups[] = {
#if HALF
    { "keyval", grp_keyval, 0, 0, 80000 },
#else
    { "keydel", grp_keydel, 0, 0, 80000 },
#endif
};
int main(int argc, char **argv) { (void)guarded; (void)grp_cell; (void)grp_begin; (void)grp_patch; (void)grp_front; (void)grp_import; (void)grp_root; (void)grp_msi; (void)grp_cert; (void)grp_atl; (void)grp_names; (void)grp_keydel; (void)grp_keyval; return frame_main(argc, argv, groups, 1, HALF ? "q1440keyv" : "q1440keys"); }
