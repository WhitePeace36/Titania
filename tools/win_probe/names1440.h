/*
 * names1440.h - odd key names given to the functions that delete keys, for sweep194 (a key of our own) and sweep195/196
 * (HKEY_CURRENT_USER and HKEY_CLASSES_ROOT themselves; those two run on machines only that are thrown away).
 * Row: return value; which of the marker keys are there afterwards; how many other subkeys the root has, compared with before.
 */
static const WCHAR *const n_mark[] = { L"q1440x", L"q1440x\\c", L"Software", L"Software\\q1440x", L"Software\\q1440x\\c", L"Software\\q1440y" };
static void n_make(HKEY r) { int i; for (i = 0; i < 6; i++) { HKEY k; if (!RegCreateKeyExW(r, n_mark[i], 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) { RegSetValueExW(k, L"v", 0, REG_SZ, (const BYTE *)L"m", 4); RegCloseKey(k); } } }
static void n_look(HKEY r) { int i; T_("there:"); for (i = 0; i < 6; i++) { HKEY k; LONG e = RegOpenKeyExW(r, n_mark[i], 0, KEY_READ, &k); if (!e) { T_(" %ls", n_mark[i]); RegCloseKey(k); } else if (e != 2) T_(" %ls(%ld)", n_mark[i], e); } }
static long n_count(HKEY r) { DWORD n = 0; LONG e = RegQueryInfoKeyW(r, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL); return e ? -e : (long)n; }
static HKEY n_root; static int n_fn; static const WCHAR *n_name; static LONGLONG n_ret; static DWORD n_err, n_exc; static HKEY n_got;
static DWORD WINAPI n_call(void *p)
{
    PF(DWORD, (WINAPI *shdel))(HKEY, const WCHAR *) = GET(LoadLibraryW(L"shlwapi.dll"), "SHDeleteKeyW"); char a[100]; (void)p; if (n_name) sprintf(a, "%ls", n_name);
    switch (n_fn) { case 0: CALL(RegOpenKeyExW(n_root, n_name, 0, KEY_READ, &n_got)); break; case 1: CALL(RegDeleteKeyW(n_root, n_name)); break; case 2: CALL(RegDeleteKeyExW(n_root, n_name, 0, 0)); break; case 3: CALL(RegDeleteTreeW(n_root, n_name)); break; case 4: CALL(RegDeleteTreeA(n_root, n_name ? a : NULL)); break; case 5: CALL(shdel(n_root, n_name)); break; }
    n_ret = g_ret; n_err = g_err; n_exc = g_exc; return 0;
}
/* what: 0 a handle of our own, 1 and 2 HKCU and HKCR redirected to that key, 3 HKCU, 4 HKCR themselves */
static void names1440(int what)
{
    static const struct { const char *n; const WCHAR *w; } nm[] = { { "Software--q1440x", L"Software\\\\q1440x" }, { "Software-q1440x-", L"Software\\q1440x\\" }, { "Software-q1440x--", L"Software\\q1440x\\\\" }, { "-Software-q1440x", L"\\Software\\q1440x" }, { "--Software-q1440x", L"\\\\Software\\q1440x" }, { "q1440x-", L"q1440x\\" }, { "-q1440x", L"\\q1440x" }, { "--q1440x", L"\\\\q1440x" }, { "--", L"\\\\" }, { "-", L"\\" }, { "empty", L"" }, { "NULL", NULL } };
    static const char *const fn[] = { "RegOpenKeyExW", "RegDeleteKeyW", "RegDeleteKeyExW", "RegDeleteTreeW", "RegDeleteTreeA", "SHDeleteKeyW" }; int i, f;
    for (i = 0; i < 12; i++) for (f = 0; f < 6; f++) {
        HKEY own = NULL, seen; long before, after; HANDLE t; DWORD w; int cut;
        if (!CASE("%s.%s", fn[f], nm[i].n)) continue;
        if (what < 3) { RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\q1440base"); RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440base", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &own, NULL); }
        n_root = what == 0 ? own : what == 1 || what == 3 ? HKEY_CURRENT_USER : HKEY_CLASSES_ROOT; seen = what < 3 ? own : n_root; n_make(seen); before = n_count(seen); if (what == 1 || what == 2) RegOverridePredefKey(n_root, own);
        n_fn = f; n_name = nm[i].w; n_got = NULL; g_tl = 0; g_t[0] = 0; t = CreateThread(NULL, 0, n_call, NULL, 0, NULL); w = WaitForSingleObject(t, 20000); cut = w != 0;
        if (!cut && f == 0 && !n_ret) { HKEY k; T_("opened:"); if (n_got == n_root) T_(" the_root_handle_itself"); if (!RegOpenKeyExW(n_got, L"c", 0, KEY_READ, &k)) { T_(" a_key_with_c"); RegCloseKey(k); } if (!RegOpenKeyExW(n_got, L"q1440y", 0, KEY_READ, &k)) { T_(" Software"); RegCloseKey(k); } if (!RegOpenKeyExW(n_got, L"Software", 0, KEY_READ, &k)) { T_(" the_root"); RegCloseKey(k); } T_("; "); }
        if (what == 1 || what == 2) RegOverridePredefKey(n_root, NULL);
        n_look(seen); after = n_count(seen); T_("; subkeys of the root: %s", after < 0 ? "cannot be counted" : after == before ? "as before" : after == 0 ? "none" : after < before ? "fewer" : "more"); if (cut) T_("; STILL RUNNING after 20 s");
        if (own) { RegCloseKey(own); RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\q1440base"); }
        g_ret = cut ? -1 : n_ret; g_err = cut ? SEED : n_err; g_exc = cut ? 0 : n_exc; ROW("%s", g_t); if (cut) NEXT_PROCESS();
    }
}
