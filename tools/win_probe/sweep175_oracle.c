/*
 * sweep175_oracle.c - suite "q1440loss" (question 183): which changes a file keeps, and who can use it meanwhile.
 *   direct  installer database, open mode DIRECT and TRANSACT: rows changed in a table that exists, closed without a commit
 *   fresh   a new database file (CREATE, CREATEDIRECT) closed without a commit
 *   left    a view, record or summary handle that is left over after MsiCloseHandle(database): does it still hold the file
 *   res     EndUpdateResourceW on a file that another handle holds
 *   ini     GetPrivateProfile* while a range of the file is locked
 *   mf      share modes of MFCreateFile, the source reader and the source resolver
 *   patch   ApplyPatchToFileW over a file that is read-only, held or missing
 *   multi   the installer's [~] in a registry value over lists with empty strings, and its removal
 * Database helpers from sweep152_oracle.c. Frame and output: see q1440.h.
 */
#define Q_NO_MAIN
#include "sweep152_oracle.c"
#include <mfidl.h>
#include <mfreadwrite.h>
/* mfapi.h of the SDK does not compile here for x86 */
STDAPI MFStartup(ULONG version, DWORD flags);
STDAPI MFShutdown(void);
STDAPI MFCreateFile(MF_FILE_ACCESSMODE access, MF_FILE_OPENMODE open, MF_FILE_FLAGS flags, LPCWSTR url, IMFByteStream **stream);
#ifndef MF_VERSION
#define MF_VERSION 0x20070
#endif
#ifndef MFSTARTUP_FULL
#define MFSTARTUP_FULL 0
#endif
#ifndef MFSTARTUP_LITE
#define MFSTARTUP_LITE 1
#endif
#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfreadwrite.lib")
#pragma comment(lib, "mfuuid.lib")

static PF(UINT, (WINAPI *m_fetch))(ULONG, ULONG *), (WINAPI *m_str)(ULONG, UINT, WCHAR *, DWORD *), (WINAPI *m_modify)(ULONG, int, ULONG), (WINAPI *m_sum)(ULONG, const WCHAR *, UINT, ULONG *),
    (WINAPI *m_sset)(ULONG, UINT, UINT, int, FILETIME *, const WCHAR *), (WINAPI *m_spersist)(ULONG), (WINAPI *m_setstr)(ULONG, UINT, const WCHAR *), (WINAPI *m_install)(const WCHAR *, const WCHAR *), (WINAPI *m_conf)(const WCHAR *, int, int), (WINAPI *m_vclose)(ULONG);
static PF(ULONG, (WINAPI *m_rec))(UINT); static PF(int, (WINAPI *m_ui))(int, HWND *);
static int more(void)
{
    HMODULE m; if (!msi_load()) return 0; m = GetModuleHandleW(L"msi.dll");
    m_fetch = GET(m, "MsiViewFetch"); m_str = GET(m, "MsiRecordGetStringW"); m_modify = GET(m, "MsiViewModify"); m_sum = GET(m, "MsiGetSummaryInformationW"); m_sset = GET(m, "MsiSummaryInfoSetPropertyW"); m_spersist = GET(m, "MsiSummaryInfoPersist");
    m_setstr = GET(m, "MsiRecordSetStringW"); m_rec = GET(m, "MsiCreateRecord"); m_install = GET(m, "MsiInstallProductW"); m_conf = GET(m, "MsiConfigureProductW"); m_ui = GET(m, "MsiSetInternalUI"); m_vclose = GET(m, "MsiViewClose");
    return m_fetch && m_str && m_modify && m_sum && m_sset && m_spersist && m_setstr && m_rec && m_install && m_conf && m_ui && m_vclose;
}
static UINT sql(ULONG db, const WCHAR *q) { ULONG v = 0; UINT e = m_view(db, q, &v); if (e) return e; e = m_exec(v, 0); m_vclose(v); m_close(v); return e; }
static UINT sqlf(ULONG db, const WCHAR *f, ...) { static WCHAR q[1500]; va_list a; va_start(a, f); _vsnwprintf(q, 1499, f, a); va_end(a); return sql(db, q); }
/* Old: rows 1 one, 2 two, 3 three; committed */
static UINT old_db(const WCHAR *f)
{
    ULONG db = 0; UINT e; DeleteFileW(f); e = m_open(f, (const WCHAR *)3, &db); if (e) return e;
    table(db, L"Old"); sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (1, 'one')"); sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (2, 'two')"); sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (3, 'three')");
    e = m_commit(db); m_close(db); return e;
}
static void rows_of(ULONG db, const WCHAR *t, char *o)
{
    WCHAR q[100]; ULONG v = 0, r = 0; UINT e; int n = 0;
    _snwprintf(q, 100, L"SELECT * FROM `%ls`", t); e = m_view(db, q, &v); if (!e) e = m_exec(v, 0); if (e) { sprintf(o + strlen(o), " %ls=error %u", t, e); if (v) m_close(v); return; }
    sprintf(o + strlen(o), " %ls={", t);
    while (n < 8 && !m_fetch(v, &r)) { WCHAR a[20] = L"", b[40] = L""; DWORD x = 20, y = 40; m_str(r, 1, a, &x); m_str(r, 2, b, &y); m_close(r); sprintf(o + strlen(o), "%s%ls:%ls", n++ ? " " : "", a, b); }
    strcat(o, "}"); m_close(v);
}
static void file_of(const WCHAR *f, char *o) { ULONG db = 0; UINT e = m_open(f, (const WCHAR *)0, &db); if (e) { sprintf(o + strlen(o), " open=%u", e); return; } rows_of(db, L"Old", o); rows_of(db, L"New", o); m_close(db); }

static void grp_direct(int arg)
{
    static const char *const on[] = { "nothing", "INSERT", "INSERT_known_text", "UPDATE", "UPDATE_known_text", "DELETE", "INSERT_UPDATE_DELETE", "INSERT_TEMPORARY", "MsiViewModify_INSERT", "MsiViewModify_DELETE", "CREATE_TABLE", "CREATE_TABLE_and_INSERT_into_it", "INSERT_then_CREATE_TABLE", "CREATE_TABLE_then_INSERT",
        "CREATE_TABLE_and_INSERT_into_it_and_INSERT", "UPDATE_then_CREATE_TABLE", "DELETE_then_CREATE_TABLE", "DROP_TABLE", "ALTER_TABLE_ADD", "INSERT_view_left_open", "commit_then_INSERT", "INSERT_then_commit_then_DELETE", "INSERT_then_failing_INSERT", "UPDATE_of_a_long_text", "summary_Persist", "summary_Persist_and_INSERT", "INSERT_300_rows" };
    static const char *const mn[] = { "", "TRANSACT", "DIRECT" }, *const fin[] = { "MsiCloseHandle", "MsiDatabaseCommit", "process_ends" };
    WCHAR f[MAX_PATH]; int m, k, c; (void)arg;
    if (!more()) { INFO("setup", "no msi.dll"); return; }
    path_in(f, L"d.msi");
    for (m = 2; m > 0; m--) for (c = 0; c < 2; c++) for (k = 0; k < 27; k++) {
        ULONG db = 0, v = 0, r = 0, s = 0; UINT e0, e = 0, ec = 0; ULONG before; char o[900] = "", w[900] = ""; int i; static WCHAR big[3000];
        const WCHAR *ins = L"INSERT INTO `Old` (`A`, `B`) VALUES (5, 'five')", *cnew = L"CREATE TABLE `New` (`A` SHORT NOT NULL, `B` CHAR(72) PRIMARY KEY `A`)", *inew = L"INSERT INTO `New` (`A`, `B`) VALUES (7, 'seven')";
        if (c == 1 && k != 1 && k != 3 && k != 5 && k != 14 && k != 24) continue;
        if (!CASE("%s.%s.%s", mn[m], on[k], fin[c])) continue;
        old_db(f); before = sum(f); e0 = m_open(f, (const WCHAR *)(ULONG_PTR)m, &db);
        switch (k) {
        case 1: e = sql(db, ins); break; case 2: e = sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (5, 'one')"); break; case 3: e = sql(db, L"UPDATE `Old` SET `B`='changed' WHERE `A`=2"); break; case 4: e = sql(db, L"UPDATE `Old` SET `B`='one' WHERE `A`=2"); break;
        case 5: e = sql(db, L"DELETE FROM `Old` WHERE `A`=2"); break; case 6: e = sql(db, ins); e = e * 10000 + sql(db, L"UPDATE `Old` SET `B`='changed' WHERE `A`=1"); e = e * 10000 + sql(db, L"DELETE FROM `Old` WHERE `A`=2"); break;
        case 7: e = sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (5, 'five') TEMPORARY"); break;
        case 8: m_view(db, L"SELECT * FROM `Old`", &v); m_exec(v, 0); r = m_rec(2); m_setstr(r, 1, L"5"); m_setstr(r, 2, L"five"); e = m_modify(v, 1 /* INSERT */, r); m_close(r); m_close(v); break;
        case 9: m_view(db, L"SELECT * FROM `Old`", &v); m_exec(v, 0); m_fetch(v, &r); e = m_modify(v, 6 /* DELETE */, r); m_close(r); m_close(v); break;
        case 10: e = sql(db, cnew); break; case 11: e = sql(db, cnew); e = e * 10000 + sql(db, inew); break; case 12: e = sql(db, ins); e = e * 10000 + sql(db, cnew); break; case 13: e = sql(db, cnew); e = e * 10000 + sql(db, ins); break;
        case 14: e = sql(db, cnew); e = e * 10000 + sql(db, inew); e = e * 10000 + sql(db, ins); break; case 15: e = sql(db, L"UPDATE `Old` SET `B`='changed' WHERE `A`=2"); e = e * 10000 + sql(db, cnew); break; case 16: e = sql(db, L"DELETE FROM `Old` WHERE `A`=2"); e = e * 10000 + sql(db, cnew); break;
        case 17: e = sql(db, L"DROP TABLE `Old`"); break; case 18: e = sql(db, L"ALTER TABLE `Old` ADD `C` CHAR(20)"); break; case 19: e = m_view(db, ins, &v); e = e * 10000 + m_exec(v, 0); break;
        case 20: e = m_commit(db); e = e * 10000 + sql(db, ins); break; case 21: e = sql(db, ins); e = e * 10000 + m_commit(db); e = e * 10000 + sql(db, L"DELETE FROM `Old` WHERE `A`=5"); break; case 22: e = sql(db, ins); sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (1, 'twice')"); break;
        case 23: r = m_rec(1); wmemset(big, L'b', 2000); m_setstr(r, 1, big); e = m_view(db, L"UPDATE `Old` SET `B`=? WHERE `A`=2", &v); e = e * 10000 + m_exec(v, r); m_close(v); m_close(r); break;
        case 24: case 25: e = m_sum(db, NULL, 5, &s); m_sset(s, 4 /* author */, 30, 0, NULL, L"me"); e = e * 10000 + m_spersist(s); m_close(s); if (k == 25) e = e * 10000 + sql(db, ins); break;
        case 26: for (i = 0; i < 300 && !e; i++) e = sqlf(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (%d, 'row number %d')", 10 + i, i); break;
        }
        if (c == 1) ec = m_commit(db);
        rows_of(db, L"Old", w); if (k == 23) w[60] = 0;
        CALL(m_close(db)); g_err = SEED; if (v && k == 19) m_close(v); file_of(f, o); if (k == 23) o[60] = 0;
        ROW("open=%u change=%u commit=%u; before the close%s; afterwards%s; file bytes as before=%d", e0, e, ec, w, o, sum(f) == before); DeleteFileW(f);
    }
}
static void grp_fresh(int arg)
{
    static const char *const on[] = { "nothing", "CREATE_TABLE", "CREATE_TABLE_and_INSERT", "nothing.commit", "CREATE_TABLE_and_INSERT.commit", "CREATE_TABLE_and_INSERT.commit.INSERT", "CREATE_TABLE.commit.INSERT", "CREATE_TABLE_and_INSERT.commit.DELETE", "CREATE_TABLE_and_INSERT.commit.CREATE_TABLE", "summary_Persist", "summary_Persist.commit" };
    WCHAR f[MAX_PATH]; int m, k; (void)arg;
    if (!more()) { INFO("setup", "no msi.dll"); return; }
    path_in(f, L"n.msi");
    for (m = 3; m < 5; m++) for (k = 0; k < 11; k++) {
        ULONG db = 0, s = 0; UINT e0, e = 0; char o[600] = ""; LONGLONG mid, after;
        if (!CASE("%s.%s.MsiCloseHandle", m == 3 ? "CREATE" : "CREATEDIRECT", on[k])) continue;
        DeleteFileW(f); e0 = m_open(f, (const WCHAR *)(ULONG_PTR)m, &db);
        if ((k >= 1 && k <= 2) || (k >= 4 && k <= 8)) e = table(db, L"Old");
        if (k == 2 || k == 4 || k == 5 || k == 7 || k == 8) e = e * 10000 + sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (1, 'one')");
        if (k >= 9) { m_sum(db, NULL, 5, &s); m_sset(s, 4, 30, 0, NULL, L"me"); e = m_spersist(s); m_close(s); }
        if (k == 3 || (k >= 4 && k <= 8) || k == 10) e = e * 10000 + m_commit(db);
        if (k == 5 || k == 6) e = e * 10000 + sql(db, L"INSERT INTO `Old` (`A`, `B`) VALUES (2, 'two')"); if (k == 7) e = e * 10000 + sql(db, L"DELETE FROM `Old` WHERE `A`=1"); if (k == 8) e = e * 10000 + table(db, L"New");
        mid = size_of(f); CALL(m_close(db)); g_err = SEED; after = size_of(f); file_of(f, o);
        ROW("open=%u changes=%u; size while open=%lld, afterwards=%lld; a read-only open gives%s", e0, e, mid, after, o); DeleteFileW(f);
    }
}
static void grp_left(int arg)
{
    static const char *const hn[] = { "nothing", "view", "view_not_executed", "view_half_fetched", "record", "summary_reading", "summary_changing", "summary_of_the_file_itself", "database_still_open" }, *const mn[] = { "READONLY", "TRANSACT", "DIRECT" };
    WCHAR f[MAX_PATH]; int m, k; (void)arg;
    if (!more()) { INFO("setup", "no msi.dll"); return; }
    path_in(f, L"l.msi");
    for (m = 0; m < 3; m++) for (k = 0; k < 9; k++) {
        ULONG db = 0, x = 0, r = 0; UINT e = 0, c; DWORD a[5], b, d2; char o[200] = "";
        if (!CASE("%s.%s", mn[m], hn[k])) continue;
        old_db(f); m_open(f, (const WCHAR *)(ULONG_PTR)m, &db);
        if (k >= 1 && k <= 4) { e = m_view(db, L"SELECT * FROM `Old`", &x); if (k != 2) m_exec(x, 0); if (k >= 3) m_fetch(x, &r); if (k == 4) { m_close(x); x = r; } }
        if (k == 5) e = m_sum(db, NULL, 0, &x); if (k == 6) { e = m_sum(db, NULL, 3, &x); m_sset(x, 4, 30, 0, NULL, L"me"); } if (k == 7) { m_close(db); db = 0; e = m_sum(0, f, m ? 3 : 0, &x); }
        CALL(db && k != 8 ? m_close(db) : 0); c = (UINT)g_ret;
        a[0] = opens(f, GENERIC_READ, 1); a[1] = opens(f, GENERIC_READ, 7); a[2] = opens(f, GENERIC_READ, 0); a[3] = opens(f, GENERIC_WRITE, 7);
        if (k == 1 || k == 3) { ULONG q = 0; UINT u = m_fetch(x, &q); sprintf(o, " MsiViewFetch=%u", u); if (q) m_close(q); }
        CALL(DeleteFileW(f)); b = GetFileAttributesW(f); if (x) c = c * 10000 + m_close(x); if (k == 3 && r) m_close(r); if (k == 8) m_close(db); d2 = b == INVALID_FILE_ATTRIBUTES ? 0 : DeleteFileW(f) ? 0 : GetLastError();
        ROW("(DeleteFileW) left handle=%u MsiCloseHandle=%u;%s read/share_read=%lu read/share_all=%lu read/share_0=%lu write/share_all=%lu; DeleteFileW after the left handle is closed=%lu", e, c, o, a[0], a[1], a[2], a[3], d2); DeleteFileW(f);
    }
}

/* ==== resources ==== */
static int files_in_dir(void) { WCHAR p[MAX_PATH]; WIN32_FIND_DATAW d; HANDLE h; int n = 0; path_in(p, L"*"); h = FindFirstFileW(p, &d); if (h == INVALID_HANDLE_VALUE) return -1; do n++; while (FindNextFileW(h, &d)); FindClose(h); return n - 2; }
static void grp_res(int arg)
{
    static const struct { const char *n; DWORD acc, share; } hold[] = { { "nobody", 0, 0 }, { "read_share_all", GENERIC_READ, 7 }, { "read_share_read_write", GENERIC_READ, 3 }, { "read_share_read_delete", GENERIC_READ, 5 }, { "read_share_read", GENERIC_READ, 1 }, { "read_share_0", GENERIC_READ, 0 }, { "write_share_all", GENERIC_READ | GENERIC_WRITE, 7 }, { "write_share_read", GENERIC_READ | GENERIC_WRITE, 1 },
        { "LoadLibraryEx_DATAFILE", 1, 0 }, { "LoadLibraryEx_IMAGE_RESOURCE", 2, 0 }, { "mapped_view", 3, 0 }, { "read_only_attribute", 4, 0 }, { "deleted", 5, 0 } };
    WCHAR me[MAX_PATH], f[MAX_PATH]; int k, w, d; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH); path_in(f, L"r.exe");
    for (w = 0; w < 2; w++) for (d = 0; d < 2; d++) for (k = 0; k < 13; k++) {
        HANDLE h = INVALID_HANDLE_VALUE, u, map = NULL; void *view = NULL; HMODULE m = NULL; BOOL up, there; DWORD he = 0; ULONG s0; int nf;
        if ((k == 0 && w) || (d && (k != 0 && k != 4)) || (k == 12 && !w)) continue;
        if (!CASE("%s.%s.held_%s", d ? "EndUpdateResourceW_discard" : "EndUpdateResourceW", hold[k].n, w ? "after_Begin" : "before_Begin")) continue;
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f); CopyFileW(me, f, FALSE); SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); s0 = sum(f); nf = files_in_dir(); u = NULL;
        if (w) u = BeginUpdateResourceW(f, FALSE);
        SetLastError(0);
        if (hold[k].acc >= 0x10000) { h = CreateFileW(f, hold[k].acc, hold[k].share, NULL, OPEN_EXISTING, 0, NULL); he = h == INVALID_HANDLE_VALUE ? GetLastError() : 0; }
        else if (hold[k].acc == 1 || hold[k].acc == 2) { m = LoadLibraryExW(f, NULL, hold[k].acc == 1 ? LOAD_LIBRARY_AS_DATAFILE : LOAD_LIBRARY_AS_IMAGE_RESOURCE); he = m ? 0 : GetLastError(); }
        else if (hold[k].acc == 3) { h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); map = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL); view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0); CloseHandle(map); CloseHandle(h); h = INVALID_HANDLE_VALUE; he = view ? 0 : GetLastError(); }
        else if (hold[k].acc == 4) SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY); else if (hold[k].acc == 5) { DeleteFileW(f); he = GetLastError(); }
        if (!w) u = BeginUpdateResourceW(f, FALSE); up = UpdateResourceW(u, MAKEINTRESOURCEW(77), MAKEINTRESOURCEW(5), 0, (void *)"hello", 5);
        CALL(EndUpdateResourceW(u, d));
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h); if (m) FreeLibrary(m); if (view) UnmapViewOfFile(view);
        m = LoadLibraryExW(f, NULL, LOAD_LIBRARY_AS_DATAFILE); there = m && FindResourceW(m, MAKEINTRESOURCEW(5), MAKEINTRESOURCEW(77)); if (m) FreeLibrary(m);
        ROW("holder=%lu BeginUpdateResourceW=%s UpdateResourceW=%d; afterwards the resource is there=%d, bytes as before=%d, files more in the folder=%d", he, u ? "handle" : "NULL", up, there, sum(f) == s0, files_in_dir() - nf);
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
    }
}

/* ==== profile ==== */
static WCHAR i_v[200]; static DWORD i_ret, i_err; static int i_fn;
static DWORD WINAPI ini_read(void *f)
{
    memset(i_v, 0, sizeof i_v); SetLastError(SEED);
    i_ret = i_fn == 0 ? GetPrivateProfileStringW(L"s", L"k", L"(none)", i_v, 100, f) : i_fn == 1 ? (DWORD)GetPrivateProfileIntW(L"s", L"n", -1, f) : i_fn == 2 ? GetPrivateProfileSectionW(L"s", i_v, 100, f) : i_fn == 3 ? GetPrivateProfileSectionNamesW(i_v, 100, f) : GetPrivateProfileStringA("s", "k", "(none)", (char *)i_v, 100, "\0");
    i_err = GetLastError(); return 0;
}
static void grp_ini(int arg)
{
    static const char *const fn[] = { "GetPrivateProfileStringW", "GetPrivateProfileIntW", "GetPrivateProfileSectionW", "GetPrivateProfileSectionNamesW" };
    static const struct { const char *n; DWORD fl, off, len, share, acc; } l[] = { { "nothing", 9, 0, 0, 7, GENERIC_READ }, { "whole_file.exclusive", LOCKFILE_EXCLUSIVE_LOCK, 0, 1000, 7, GENERIC_READ }, { "whole_file.shared", 0, 0, 1000, 7, GENERIC_READ }, { "first_byte.exclusive", LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 7, GENERIC_READ }, { "last_byte.exclusive", LOCKFILE_EXCLUSIVE_LOCK, 0xFFFF, 1, 7, GENERIC_READ },
        { "beyond_the_end.exclusive", LOCKFILE_EXCLUSIVE_LOCK, 100000, 1, 7, GENERIC_READ }, { "open_share_0", 9, 0, 0, 0, GENERIC_READ }, { "open_share_read", 9, 0, 0, 1, GENERIC_READ }, { "open_for_writing_share_all", 9, 0, 0, 7, GENERIC_WRITE }, { "open_for_writing_share_read", 9, 0, 0, 1, GENERIC_WRITE } };
    int i; (void)arg;
    for (i_fn = 0; i_fn < 4; i_fn++) for (i = 0; i < 10; i++) {
        WCHAR f[MAX_PATH]; HANDLE h, t; DWORD n, w1, w2; int k; BOOL lk = TRUE;
        if (!CASE("%s.another_handle.%s", fn[i_fn], l[i].n)) continue;
        path_in(f, L"g.ini"); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "[s]\r\nk=old\r\nn=5\r\n", 17, &n, NULL); CloseHandle(h);
        h = CreateFileW(f, l[i].acc, l[i].share, NULL, OPEN_EXISTING, 0, NULL);
        if (l[i].fl != 9) { OVERLAPPED o; memset(&o, 0, sizeof o); o.Offset = l[i].off == 0xFFFF ? 16 : l[i].off; lk = LockFileEx(h, l[i].fl | LOCKFILE_FAIL_IMMEDIATELY, 0, l[i].len, 0, &o); }
        t = CreateThread(NULL, 0, ini_read, f, 0, NULL); w1 = WaitForSingleObject(t, 700); CloseHandle(h); w2 = WaitForSingleObject(t, 4000);
        for (k = 0; k < 99; k++) if (!i_v[k] && i_v[k + 1]) i_v[k] = L'|'; else if (!i_v[k]) break;
        g_exc = 0; g_ret = i_ret; g_err = i_err; ROW("lock=%d %s value=%ls", lk, !w1 ? "at_once" : !w2 ? "waits_until_the_holder_is_gone" : "hangs", i_v); CloseHandle(t); DeleteFileW(f);
    }
}

/* ==== Media Foundation ==== */
static void wav(const WCHAR *f)
{
    BYTE b[44 + 16000]; DWORD n; HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); static const BYTE hd[44] = { 'R', 'I', 'F', 'F', 0xA4, 0x3E, 0, 0, 'W', 'A', 'V', 'E', 'f', 'm', 't', ' ', 16, 0, 0, 0, 1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x80, 0x3E, 0, 0, 2, 0, 16, 0, 'd', 'a', 't', 'a', 0x80, 0x3E, 0, 0 };
    memset(b, 0, sizeof b); memcpy(b, hd, 44); WriteFile(h, b, sizeof b, &n, NULL); CloseHandle(h);
}
static IUnknown *mf_open(int what, const WCHAR *f, HRESULT *hr)
{
    IMFByteStream *b = NULL; IMFSourceReader *r = NULL; IMFSourceResolver *sr = NULL; IUnknown *u = NULL; MF_OBJECT_TYPE t;
    if (what < 10) { *hr = MFCreateFile((MF_FILE_ACCESSMODE)(what % 5 == 0 ? 1 : what % 5 == 1 ? 1 : what % 5 == 2 ? 2 : what % 5 == 3 ? 2 : 3), MF_OPENMODE_FAIL_IF_NOT_EXIST, what % 5 == 1 || what % 5 == 3 ? MF_FILEFLAGS_ALLOW_WRITE_SHARING : MF_FILEFLAGS_NONE, f, &b); return (IUnknown *)b; }
    if (what == 10) { *hr = MFCreateSourceReaderFromURL(f, NULL, &r); return (IUnknown *)r; }
    *hr = MFCreateSourceResolver(&sr); if (*hr) return NULL;
    *hr = sr->lpVtbl->CreateObjectFromURL(sr, f, what == 11 ? MF_RESOLUTION_MEDIASOURCE : MF_RESOLUTION_BYTESTREAM, NULL, &t, &u); sr->lpVtbl->Release(sr); return u;
}
static void grp_mf(int arg)
{
    static const char *const wn[] = { "MFCreateFile.READ", "MFCreateFile.READ.ALLOW_WRITE_SHARING", "MFCreateFile.WRITE", "MFCreateFile.WRITE.ALLOW_WRITE_SHARING", "MFCreateFile.READWRITE", "", "", "", "", "", "MFCreateSourceReaderFromURL", "CreateObjectFromURL.MEDIASOURCE", "CreateObjectFromURL.BYTESTREAM" };
    static const struct { const char *n; DWORD acc, share; } h[] = { { "nobody", 0, 0 }, { "read_share_all", GENERIC_READ, 7 }, { "read_share_read", GENERIC_READ, 1 }, { "read_share_0", GENERIC_READ, 0 }, { "write_share_all", GENERIC_WRITE, 7 }, { "write_share_read_write", GENERIC_WRITE, 3 }, { "write_share_read", GENERIC_WRITE, 1 }, { "write_share_0", GENERIC_WRITE, 0 }, { "MFCreateFile_READ", 1, 0 }, { "MFCreateFile_READ_ALLOW", 1, 1 }, { "MFCreateFile_WRITE", 1, 2 }, { "MFCreateFile_WRITE_ALLOW", 1, 3 }, { "read_only_file", 2, 0 } };
    static const struct { const char *n; DWORD acc, share; } p[] = { { "read/1", GENERIC_READ, 1 }, { "read/3", GENERIC_READ, 3 }, { "read/7", GENERIC_READ, 7 }, { "read/0", GENERIC_READ, 0 }, { "write/1", GENERIC_WRITE, 1 }, { "write/2", GENERIC_WRITE, 2 }, { "write/3", GENERIC_WRITE, 3 }, { "write/7", GENERIC_WRITE, 7 }, { "delete/7", DELETE, 7 }, { "delete/3", DELETE, 3 } };
    WCHAR f[MAX_PATH]; int w, i, k; (void)arg; path_in(f, L"m.wav"); CoInitializeEx(NULL, COINIT_MULTITHREADED); if (MFStartup(MF_VERSION, 0)) { INFO("setup", "MFStartup fails"); return; }
    for (w = 0; w < 13; w++) for (i = 0; i < 13; i++) {
        HANDLE q = INVALID_HANDLE_VALUE; IUnknown *u, *o = NULL; HRESULT hr = 0, oh = 0; DWORD he = 0; char s[300] = "";
        if (!*wn[w] || !CASE("%s.file_held_by_%s", wn[w], h[i].n)) continue;
        SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); wav(f); SetLastError(0);
        if (h[i].acc > 2) { q = CreateFileW(f, h[i].acc, h[i].share, NULL, OPEN_EXISTING, 0, NULL); he = q == INVALID_HANDLE_VALUE ? GetLastError() : 0; } else if (h[i].acc == 1) o = mf_open((int)h[i].share, f, &oh); else if (h[i].acc == 2) SetFileAttributesW(f, FILE_ATTRIBUTE_READONLY);
        CALL((u = mf_open(w, f, &hr), hr));
        if (!i && u) { for (k = 0; k < 10; k++) sprintf(s + strlen(s), " %s=%lu", p[k].n, opens(f, p[k].acc, p[k].share)); }
        ROWST("holder=%lu/%08lX%s%s", he, (long)oh, *s ? "; others while it is open (access/share):" : "", s);
        if (u) { if (w == 11) ((IMFMediaSource *)u)->lpVtbl->Shutdown((IMFMediaSource *)u); IUnknown_Release(u); } if (o) IUnknown_Release(o); if (q != INVALID_HANDLE_VALUE) CloseHandle(q); SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f);
    }
    MFShutdown();
}

/* ==== patches ==== */
static DWORD crc(const BYTE *p, int n) { DWORD c = ~0u; int i; while (n--) { c ^= *p++; for (i = 0; i < 8; i++) c = c & 1 ? (c >> 1) ^ 0xEDB88320u : c >> 1; } return ~c; }
static void spit(const WCHAR *f, const void *b, DWORD n) { HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD w; WriteFile(h, b, n, &w, NULL); CloseHandle(h); }
static const char *slurp(const WCHAR *f) { static char b[60]; HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); DWORD n = 0; if (h == INVALID_HANDLE_VALUE) { sprintf(b, "(cannot be opened, %lu)", GetLastError()); return b; } ReadFile(h, b, 40, &n, NULL); b[n] = 0; CloseHandle(h); return n ? b : "(empty)"; }
static void grp_patch(int arg)
{
    static const char *const cn[] = { "no_file", "file", "read_only_file", "read_only_hidden_file", "held_read_share_all", "held_read_share_read", "held_read_share_read_write", "held_read_share_0", "a_folder", "folder_is_missing", "same_file_as_the_old_one", "read_only_same_file_as_the_old_one" };
    WCHAR fo[MAX_PATH], fp[MAX_PATH], fn[MAX_PATH], t[MAX_PATH]; BYTE b[128]; int n = 0, i, w, made = 0; DWORD v; const char *od = "ABCDEFGH", *nd = "12345678";
    HMODULE ma = LoadLibraryW(L"mspatcha.dll"), mc = LoadLibraryW(L"mspatchc.dll"); PF(BOOL, (WINAPI *apply))(const WCHAR *, const WCHAR *, const WCHAR *, ULONG) = ma ? GET(ma, "ApplyPatchToFileW") : NULL; PF(BOOL, (WINAPI *create))(const WCHAR *, const WCHAR *, const WCHAR *, ULONG, void *) = mc ? GET(mc, "CreatePatchFileW") : NULL; (void)arg;
    path_in(fo, L"old.bin"); path_in(fp, L"p.pat"); path_in(t, L"new.bin"); spit(fo, od, 8); spit(t, nd, 8);
#define L4(x) (v = (x), memcpy(b + n, &v, 4), n += 4)
#define L2(x) (v = (x), memcpy(b + n, &v, 2), n += 2)
    memcpy(b, "PA19", 4); n = 4; L4(0x40000); b[n++] = 0x88; L4(crc((const BYTE *)nd, 8)); b[n++] = 1; b[n++] = 0x80; L4(crc((const BYTE *)od, 8)); b[n++] = 0; b[n++] = 0; b[n++] = 0x80; b[n++] = 0x80 | 26; L2(24); L2(0x3000); L2(0x80); L4(1); L4(1); L4(1); memcpy(b + n, nd, 8); n += 8; L4(~crc(b, n));
    if (create && create(fo, t, fp, 0, NULL)) made = 1; else spit(fp, b, (DWORD)n);
    INFO("setup", "mspatcha=%d mspatchc=%d patch made by %s", apply != NULL, create != NULL, made ? "CreatePatchFileW" : "the probe"); if (!apply) return;
    for (w = 0; w < 2; w++) for (i = 0; i < 12; i++) {
        HANDLE h = INVALID_HANDLE_VALUE; static const DWORD sh[] = { 7, 1, 3, 0 }; DWORD at; const char *oth; char o1[60];
        if (!CASE("ApplyPatchToFileW.%s.new_file_is.%s", w ? "wrong_old_file" : "good", cn[i])) continue;
        SetFileAttributesW(fo, FILE_ATTRIBUTE_NORMAL); spit(fo, w ? "ABCDEFGX" : od, 8); path_in(fn, i == 8 ? L"sub" : i == 9 ? L"missing\\n.bin" : i >= 10 ? L"old.bin" : L"n.bin"); if (i >= 1 && i <= 7) spit(fn, "before", 6); if (i == 8) CreateDirectoryW(fn, NULL);
        if (i == 2 || i == 3 || i == 11) SetFileAttributesW(fn, FILE_ATTRIBUTE_READONLY | (i == 3 ? FILE_ATTRIBUTE_HIDDEN : 0)); if (i >= 4 && i <= 7) h = CreateFileW(fn, GENERIC_READ, sh[i - 4], NULL, OPEN_EXISTING, 0, NULL);
        CALL(apply(fp, fo, fn, 0)); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); at = GetFileAttributesW(fn); strcpy(o1, slurp(fn)); oth = slurp(fo);
        ROW("the new file afterwards: %s attributes=%lX; the old file: %s", o1, at, oth); SetFileAttributesW(fn, FILE_ATTRIBUTE_NORMAL); DeleteFileW(fn); RemoveDirectoryW(fn);
    }
}

/* ==== [~] ==== */
#define PROD L"{6F1D2C3B-4A59-4E68-9B7A-1C2D3E4F5A6B}"
static const struct { const char *n; int type, len; const WCHAR *v; } had[] = { { "no_value", 0, 0, NULL }, { "a|b||", 7, 5, L"a\0b\0" }, { "a||b||", 7, 6, L"a\0\0b\0" }, { "|a||", 7, 4, L"\0a\0" }, { "|", 7, 1, L"" }, { "||", 7, 2, L"\0" }, { "0_bytes", 7, 0, L"" }, { "a|b|_one_end", 7, 4, L"a\0b" }, { "a|b_no_end", 7, 3, L"a\0b" }, { "a|n||", 7, 5, L"a\0n\0" }, { "a|||b||", 7, 7, L"a\0\0\0b\0" }, { "REG_SZ_x", 1, 2, L"x" }, { "REG_DWORD", 4, 2, L"\1" } };
static const struct { const char *n; const WCHAR *v; } giv[] = { { "[~]n", L"[~]n" }, { "n[~]", L"n[~]" }, { "[~]n[~]", L"[~]n[~]" }, { "n[~]m", L"n[~]m" }, { "[~]", L"[~]" }, { "[~][~]", L"[~][~]" }, { "[~]n[~]m", L"[~]n[~]m" }, { "[~]n[~][~]m", L"[~]n[~][~]m" }, { "n[~][~]m", L"n[~][~]m" }, { "[~][~]n", L"[~][~]n" }, { "n[~][~]", L"n[~][~]" }, { "[~]n[~]m[~]", L"[~]n[~]m[~]" }, { "[~]b", L"[~]b" } };
enum { NH = sizeof had / sizeof *had, NG = sizeof giv / sizeof *giv };
static void val(HKEY k, const WCHAR *n, char *o)
{
    WCHAR v[60]; DWORD t = 0, l = sizeof v, i; LONG e = RegQueryValueExW(k, n, NULL, &t, (BYTE *)v, &l); if (e) { sprintf(o, "error %ld", e); return; }
    sprintf(o, "type %lu, %lu bytes: ", t, l); o += strlen(o); for (i = 0; i < l / 2; i++) *o++ = v[i] >= 32 && v[i] < 127 ? (char)v[i] : v[i] ? '?' : '|'; *o = 0;
}
static void grp_multi(int arg)
{
    WCHAR f[MAX_PATH], log[MAX_PATH]; ULONG db = 0, s = 0; int h, g, i; UINT e = 1, e2 = 1; HKEY k; static char after[NH][NG][120], gone[NH][NG][120]; (void)arg;
    static const WCHAR *const t[] = { L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)", L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)",
        L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
        L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
        L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)", L"CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)",
        L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)", L"CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)",
        L"CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)", L"INSERT INTO `Media` (`DiskId`, `LastSequence`) VALUES (1, 0)",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '" PROD L"')", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'q1440 list probe')", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'q1440')", L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
        L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ARPSYSTEMCOMPONENT', '1')", L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')", L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`, `KeyPath`) VALUES ('C', '{6F1D2C3B-4A59-4E68-9B7A-1C2D3E4F5A6C}', 'TARGETDIR', 4, 'r_0_0')",
        L"INSERT INTO `Feature` (`Feature`, `Title`, `Level`, `Attributes`) VALUES ('F', 'F', 1, 0)", L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('F', 'C')" };
    static const struct { const WCHAR *a; int n; } seq[] = { { L"CostInitialize", 800 }, { L"FileCost", 900 }, { L"CostFinalize", 1000 }, { L"InstallValidate", 1400 }, { L"InstallInitialize", 1500 }, { L"ProcessComponents", 1600 }, { L"UnpublishFeatures", 1800 }, { L"RemoveRegistryValues", 2600 }, { L"WriteRegistryValues", 5000 }, { L"RegisterUser", 6000 }, { L"RegisterProduct", 6100 }, { L"PublishFeatures", 6300 }, { L"PublishProduct", 6400 }, { L"InstallFinalize", 6600 } };
    if (!more()) { INFO("setup", "no msi.dll"); return; }
    path_in(f, L"q.msi"); path_in(log, L"q.log"); DeleteFileW(f); m_open(f, (const WCHAR *)3, &db); for (i = 0; i < (int)(sizeof t / sizeof *t); i++) e2 = sql(db, t[i]);
    for (i = 0; i < (int)(sizeof seq / sizeof *seq); i++) sqlf(db, L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('%ls', %d)", seq[i].a, seq[i].n);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440lists"); RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440lists", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    for (h = 0; h < NH; h++) for (g = 0; g < NG; g++) { WCHAR n[20]; _snwprintf(n, 20, L"v_%d_%d", h, g); if (had[h].type) RegSetValueExW(k, n, 0, (DWORD)had[h].type, (const BYTE *)had[h].v, (DWORD)had[h].len * 2); sqlf(db, L"INSERT INTO `Registry` (`Registry`, `Root`, `Key`, `Name`, `Value`, `Component_`) VALUES ('r_%d_%d', 1, 'Software\\q1440lists', '%ls', '%ls', 'C')", h, g, n, giv[g].v); }
    m_sum(db, NULL, 10, &s); m_sset(s, 2, 30, 0, NULL, L"q"); m_sset(s, 7, 30, 0, NULL, L"Intel;1033"); m_sset(s, 9, 30, 0, NULL, L"{6F1D2C3B-4A59-4E68-9B7A-1C2D3E4F5A6D}"); m_sset(s, 14, 3, 200, NULL, NULL); m_sset(s, 15, 3, 2 | 8, NULL, NULL); m_spersist(s); m_close(s); m_commit(db); m_close(db);
    m_ui(2, NULL); m_conf(PROD, 0, 2); e = m_install(f, L"MSIFASTINSTALL=7"); for (h = 0; h < NH; h++) for (g = 0; g < NG; g++) { WCHAR n[20]; _snwprintf(n, 20, L"v_%d_%d", h, g); val(k, n, after[h][g]); }
    e2 = m_conf(PROD, 0, 2 /* absent */); for (h = 0; h < NH; h++) for (g = 0; g < NG; g++) { WCHAR n[20]; _snwprintf(n, 20, L"v_%d_%d", h, g); val(k, n, gone[h][g]); }
    INFO("setup", "MsiInstallProductW=%u uninstall=%u", e, e2); RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440lists"); if (e) return;
    for (h = 0; h < NH; h++) for (g = 0; g < NG; g++) if (CASE("%s.over_%s", giv[g].n, had[h].n)) { g_ret = 0; g_err = SEED; g_exc = 0; ROW("installed: %s; uninstalled: %s", after[h][g], gone[h][g]); }
}

static const Group groups[] = {
#ifndef PART
    { "direct", grp_direct, 0, 0, 40000 }, { "fresh", grp_fresh, 0, 0, 15000 }, { "left", grp_left, 0, 0, 15000 }, { "patch", grp_patch, 0, 0, 10000 },
};
int main(int argc, char **argv) { (void)grp_res; (void)grp_ini; (void)grp_mf; (void)grp_multi; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440loss"); }
#else
    { "res", grp_res, 0, 0, 15000 }, { "ini", grp_ini, 0, 0, 25000 }, { "mf", grp_mf, 0, 0, 20000 }, { "multi", grp_multi, 0, 0, 46000 },
};
int main(int argc, char **argv) { (void)grp_direct; (void)grp_fresh; (void)grp_left; (void)grp_patch; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440lossb"); }
#endif
