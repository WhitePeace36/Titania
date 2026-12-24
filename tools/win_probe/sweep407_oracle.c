/*
 * sweep407_oracle.c - suite "q1440tx": names inside an open transaction (TRV-6, TRV-8, KTR-1, KTR-2, DELR2-4).
 *   out    a transaction does SETUP and stays open; a call without a transaction (OP) uses the name; then the commit and what is there
 *   two    the same with a second transaction, its commit, then that of the first      ways   the name by a linked folder or a second name (hard link)
 *   mixed  several steps in one transaction, then commit or rollback      disp    DELETE_ON_CLOSE and MoveFileTransacted(REPLACE_EXISTING)
 * Files: a holds "aa", b is missing, c holds "cc", x holds "xx" (the outsider's own). "a=aa b=- " is what an outsider reads. Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static HANDLE (WINAPI *ct)(void *, GUID *, DWORD, DWORD, DWORD, DWORD, WCHAR *); static BOOL (WINAPI *cm)(HANDLE), (WINAPI *rb)(HANDLE), (WINAPI *mv)(LPCWSTR, LPCWSTR, void *, void *, DWORD, HANDLE), (WINAPI *cd)(LPCWSTR, LPCWSTR, void *, HANDLE), (WINAPI *de)(LPCWSTR, HANDLE), (WINAPI *rd)(LPCWSTR, HANDLE), (WINAPI *hl)(LPCWSTR, LPCWSTR, void *, HANDLE); static HANDLE (WINAPI *cr)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, USHORT *, void *);
static int load(void)
{
    HMODULE k = LoadLibraryW(L"ktmw32.dll"); *(void **)&ct = GET(k, "CreateTransaction"); *(void **)&cm = GET(k, "CommitTransaction"); *(void **)&rb = GET(k, "RollbackTransaction"); *(void **)&mv = GET(g_k32, "MoveFileTransactedW"); *(void **)&cd = GET(g_k32, "CreateDirectoryTransactedW"); *(void **)&de = GET(g_k32, "DeleteFileTransactedW"); *(void **)&rd = GET(g_k32, "RemoveDirectoryTransactedW"); *(void **)&hl = GET(g_k32, "CreateHardLinkTransactedW"); *(void **)&cr = GET(g_k32, "CreateFileTransactedW");
    return ct && cm && rb && mv && cd && de && rd && hl && cr;
}
static int serial; static WCHAR D[MAX_PATH];     /* a folder of its own for every case */
static WCHAR *P(const WCHAR *n) { static WCHAR b[8][MAX_PATH]; static int i; i = (i + 1) & 7; _snwprintf(b[i], MAX_PATH, L"%ls\\%ls", D, n); return b[i]; }
static void put_file(const WCHAR *p, const char *s) { DWORD n; HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, s, (DWORD)strlen(s), &n, NULL); CloseHandle(h); }
static void fresh(void) { WCHAR n[40]; _snwprintf(n, 40, L"d%lu_%d", GetCurrentProcessId(), ++serial); path_in(D, n); CreateDirectoryW(D, NULL); put_file(P(L"a"), "aa"); put_file(P(L"c"), "cc"); put_file(P(L"x"), "xx"); o_[0] = 0; }
static void what(const WCHAR *f) { char b[32]; DWORD n = 0, a = GetFileAttributesW(P(f)); HANDLE h; SAY(" %ls=", f); if (a == INVALID_FILE_ATTRIBUTES) { DWORD e = GetLastError(); if (e == 2) SAY("-"); else SAY("(%lu)", e); return; } if (a & 16) { SAY("folder"); return; } h = CreateFileW(P(f), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { SAY("(open %lu)", GetLastError()); return; } if (!ReadFile(h, b, 31, &n, NULL)) n = 0; b[n] = 0; CloseHandle(h); SAY("%s", n ? b : "empty"); }
static void all(const char *w) { SAY(" [%s:", w); what(L"a"); what(L"b"); what(L"c"); what(L"x"); SAY("]"); }
static HANDLE tx(void) { HANDLE t = ct(NULL, NULL, 0, 0, 0, 0, NULL); if (t == INVALID_HANDLE_VALUE) SAY(" NO TRANSACTION %lu", GetLastError()); return t; }
/* opens inside t, writes "tt" when it may, closes */
static void opn(const char *w, const WCHAR *f, DWORD acc, DWORD disp, HANDLE t) { HANDLE h; DWORD n; if (t) PCALL(cr(f, acc, 7, NULL, disp, 0, NULL, t, NULL, NULL)); else PCALL(CreateFileW(f, acc, 7, NULL, disp, 0, NULL)); h = (HANDLE)(LONG_PTR)g_ret; if (g_exc) { SAY(" %s=EXC", w); return; } if (h == INVALID_HANDLE_VALUE) { SAY(" %s=no/%lu", w, g_err); return; } SAY(" %s=yes", w); if (g_err != SEED) SAY("/%lu", g_err); if (acc & (GENERIC_WRITE | MAXIMUM_ALLOWED)) { if (!WriteFile(h, t ? "tt" : "oo", 2, &n, NULL)) SAY("(write %lu)", GetLastError()); } CloseHandle(h); }
enum { NSET = 11 }; static const char *const sn[NSET] = { "move_a_to_b", "move_a_over_c", "CREATE_ALWAYS_b", "CREATE_ALWAYS_a", "OPEN_ALWAYS_b", "OPEN_ALWAYS_a", "delete_a", "CREATE_NEW_b", "read_a", "hard_link_b_of_a", "folder_b" };
static void setup(int s, HANDLE t)
{
    switch (s) { case 0: YES("move", mv(P(L"a"), P(L"b"), NULL, NULL, 0, t)); break; case 1: YES("move", mv(P(L"a"), P(L"c"), NULL, NULL, MOVEFILE_REPLACE_EXISTING, t)); break; case 2: opn("create", P(L"b"), GENERIC_WRITE, CREATE_ALWAYS, t); break; case 3: opn("create", P(L"a"), GENERIC_WRITE, CREATE_ALWAYS, t); break; case 4: opn("open", P(L"b"), GENERIC_WRITE, OPEN_ALWAYS, t); break; case 5: opn("open", P(L"a"), GENERIC_WRITE, OPEN_ALWAYS, t); break; case 6: YES("delete", de(P(L"a"), t)); break; case 7: opn("create", P(L"b"), GENERIC_WRITE, CREATE_NEW, t); break; case 8: opn("open", P(L"a"), GENERIC_READ, OPEN_EXISTING, t); break; case 9: YES("link", hl(P(L"b"), P(L"a"), NULL, t)); break; default: YES("folder", cd(NULL, P(L"b"), NULL, t)); break; }
}
static const WCHAR *const target[NSET][2] = { { L"a", L"b" }, { L"a", L"c" }, { L"b", NULL }, { L"a", NULL }, { L"b", NULL }, { L"a", NULL }, { L"a", NULL }, { L"b", NULL }, { L"a", NULL }, { L"b", L"a" }, { L"b", NULL } };
enum { NOP = 21 }; static const char *const on[NOP] = { "CREATE_NEW", "CREATE_ALWAYS", "OPEN_ALWAYS", "OPEN_EXISTING.read", "OPEN_EXISTING.write", "OPEN_EXISTING.MAXIMUM_ALLOWED", "OPEN_EXISTING.DELETE", "OPEN_EXISTING.no_rights", "CREATE_ALWAYS.read_only", "TRUNCATE_EXISTING", "DeleteFile", "CreateDirectory", "MoveFileEx_x_onto_it", "MoveFileEx_x_onto_it.REPLACE", "MoveFileEx_away", "CopyFile_x_onto_it", "CopyFile_x_onto_it.fail_if_exists", "CreateHardLink_it_of_x", "ReplaceFile_it_by_x", "SetFileAttributes", "CreateHardLink_y_of_it" };
static void op(int o, const WCHAR *n, HANDLE t)
{
    WCHAR *p = P(n), *x = P(L"x"); const char *w = "op";
    switch (o) { case 0: opn(w, p, GENERIC_WRITE, CREATE_NEW, t); break; case 1: opn(w, p, GENERIC_WRITE, CREATE_ALWAYS, t); break; case 2: opn(w, p, GENERIC_WRITE, OPEN_ALWAYS, t); break; case 3: opn(w, p, GENERIC_READ, OPEN_EXISTING, t); break; case 4: opn(w, p, GENERIC_WRITE, OPEN_EXISTING, t); break; case 5: opn(w, p, MAXIMUM_ALLOWED, OPEN_EXISTING, t); break; case 6: opn(w, p, DELETE, OPEN_EXISTING, t); break; case 7: opn(w, p, 0, OPEN_EXISTING, t); break; case 8: opn(w, p, GENERIC_READ, CREATE_ALWAYS, t); break; case 9: opn(w, p, GENERIC_WRITE, TRUNCATE_EXISTING, t); break;
    case 10: if (t) YES(w, de(p, t)); else YES(w, DeleteFileW(p)); break; case 11: if (t) YES(w, cd(NULL, p, NULL, t)); else YES(w, CreateDirectoryW(p, NULL)); break; case 12: if (t) YES(w, mv(x, p, NULL, NULL, 0, t)); else YES(w, MoveFileExW(x, p, 0)); break; case 13: if (t) YES(w, mv(x, p, NULL, NULL, 1, t)); else YES(w, MoveFileExW(x, p, 1)); break; case 14: if (t) YES(w, mv(p, P(L"y"), NULL, NULL, 0, t)); else YES(w, MoveFileExW(p, P(L"y"), 0)); break; case 15: YES(w, CopyFileW(x, p, FALSE)); break; case 16: YES(w, CopyFileW(x, p, TRUE)); break; case 17: if (t) YES(w, hl(p, x, NULL, t)); else YES(w, CreateHardLinkW(p, x, NULL)); break; case 18: YES(w, ReplaceFileW(p, x, NULL, 0, NULL, NULL)); break; case 19: YES(w, SetFileAttributesW(p, FILE_ATTRIBUTE_HIDDEN)); SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); break; default: if (t) YES(w, hl(P(L"y"), p, NULL, t)); else YES(w, CreateHardLinkW(P(L"y"), p, NULL)); break; }
}
static int grp_ok(void) { if (load()) return 1; INFO("exports", "missing"); return 0; }
static void grp_out(int arg)
{
    int s, n, o; HANDLE t; if (!grp_ok()) return;
    for (s = 0; s < NSET; s++) { if (s % 2 != arg) continue; for (n = 0; n < 2; n++) for (o = 0; o < NOP; o++) if (target[s][n] && CASE("%s.outside_%s_on_%ls", sn[s], on[o], target[s][n])) { fresh(); t = tx(); setup(s, t); SAY(";"); op(o, target[s][n], NULL); all("open"); YES("commit", cm(t)); all("after"); CloseHandle(t); put_row(); } }
}
static void grp_two(int arg)
{
    static const int os[] = { 0, 1, 2, 3, 4, 5, 10, 11, 12, 13, 14, 17 }; int s, n, i, w; HANDLE t, t2; if (!grp_ok()) return;
    for (s = 0; s < NSET; s++) { if (s % 2 != arg) continue; for (n = 0; n < 2; n++) for (i = 0; i < 12; i++) for (w = 0; w < 2; w++) if (target[s][n] && (!w || i == 1 || i == 9) && CASE("%s.second_transaction_%s_on_%ls%s", sn[s], on[os[i]], target[s][n], w ? ".first_commits_first" : "")) { fresh(); t = tx(); t2 = tx(); setup(s, t); SAY("; 2:"); op(os[i], target[s][n], t2); all("both open"); if (w) { YES("commit1", cm(t)); all("1 done"); } YES("commit2", cm(t2)); all(w ? "after" : "2 done"); if (!w) { YES("commit1", cm(t)); all("after"); } CloseHandle(t); CloseHandle(t2); put_row(); } }
}
static void grp_ways(int arg)
{
    static const int os[] = { 0, 1, 3, 4, 5, 10, 12, 13, 15 }; static const int ss[] = { 0, 2, 3, 6, 7 }; int s, i, w, n; HANDLE t; WCHAR l[MAX_PATH], v[40]; (void)arg; if (!grp_ok()) return;
    for (w = 0; w < 3; w++) for (s = 0; s < 5; s++) for (n = 0; n < 2; n++) for (i = 0; i < 9; i++) { const WCHAR *q = target[ss[s]][n]; if (!q || (w && wcscmp(q, L"a"))) continue; if (!CASE("%s.%s.%s_on_%ls", w == 0 ? "by_a_linked_folder" : w == 1 ? "by_the_second_name" : "transaction_by_the_second_name", sn[ss[s]], on[os[i]], q)) continue;
        fresh(); if (w == 0) { _snwprintf(l, MAX_PATH, L"%ls_link", D); if (!CreateSymbolicLinkW(l, D, 1)) SAY(" NO LINK %lu;", GetLastError()); _snwprintf(v, 40, L"..\\%ls\\%ls", wcsrchr(l, L'\\') + 1, q); } else { CreateHardLinkW(P(L"a2"), P(L"a"), NULL); wcscpy(v, w == 1 ? L"a2" : L"a"); }
        t = tx(); if (w == 2) { if (ss[s] == 0) YES("move", mv(P(L"a2"), P(L"b"), NULL, NULL, 0, t)); else if (ss[s] == 6) YES("delete", de(P(L"a2"), t)); else opn("create", P(L"a2"), GENERIC_WRITE, CREATE_ALWAYS, t); } else setup(ss[s], t); SAY(";"); op(os[i], v, NULL); all("open"); YES("commit", cm(t)); all("after"); if (w) what(L"a2"); CloseHandle(t); if (w == 0) RemoveDirectoryW(l); put_row(); }
}
static void grp_mixed(int arg)
{
    static const char *const n[] = { "delete_a.CREATE_ALWAYS_a", "delete_a.CREATE_NEW_a", "delete_a.OPEN_ALWAYS_a", "delete_a.move_x_to_a", "delete_a.folder_a", "delete_a.OPEN_EXISTING_a", "delete_a.delete_a", "CREATE_NEW_b.delete_b", "CREATE_NEW_b.CREATE_NEW_b", "CREATE_NEW_b.move_b_to_y", "CREATE_NEW_b.move_a_over_b", "move_a_to_b.CREATE_NEW_a", "move_a_to_b.move_b_to_a", "move_a_to_b.move_x_to_a", "move_a_to_b.delete_b", "move_a_over_c.delete_c", "move_a_over_c.move_x_over_c", "CREATE_ALWAYS_a.delete_a", "CREATE_ALWAYS_a.move_a_to_b", "swap_a_and_c", "folder_b.remove_b", "CREATE_NEW_b.CREATE_ALWAYS_b", "delete_a.CREATE_ALWAYS_a.delete_a" }; int i, e; HANDLE t; (void)arg; if (!grp_ok()) return;
    for (i = 0; i < 23; i++) for (e = 0; e < 2; e++) if (CASE("%s.%s", n[i], e ? "rollback" : "commit")) { WCHAR *a, *b, *c, *x, *y; fresh(); a = P(L"a"); b = P(L"b"); c = P(L"c"); x = P(L"x"); y = P(L"y"); t = tx();
        if (i < 7 || i == 22) YES("delete a", de(a, t)); else if (i < 11 || i == 21) opn("create b", b, GENERIC_WRITE, CREATE_NEW, t); else if (i < 15) YES("move a to b", mv(a, b, NULL, NULL, 0, t)); else if (i < 17) YES("move a over c", mv(a, c, NULL, NULL, 1, t)); else if (i < 19) opn("create a", a, GENERIC_WRITE, CREATE_ALWAYS, t);
        switch (i) { case 0: case 22: opn("create a", a, GENERIC_WRITE, CREATE_ALWAYS, t); if (i) YES("delete a", de(a, t)); break; case 1: case 11: opn("create a", a, GENERIC_WRITE, CREATE_NEW, t); break; case 2: opn("open a", a, GENERIC_WRITE, OPEN_ALWAYS, t); break; case 3: case 13: YES("move x to a", mv(x, a, NULL, NULL, 0, t)); break; case 4: YES("folder a", cd(NULL, a, NULL, t)); break; case 5: opn("open a", a, GENERIC_READ, OPEN_EXISTING, t); break; case 6: case 17: YES("delete a", de(a, t)); break; case 7: case 14: YES("delete b", de(b, t)); break; case 8: opn("create b", b, GENERIC_WRITE, CREATE_NEW, t); break; case 21: opn("create b", b, GENERIC_WRITE, CREATE_ALWAYS, t); break; case 9: YES("move b to y", mv(b, y, NULL, NULL, 0, t)); break; case 10: YES("move a over b", mv(a, b, NULL, NULL, 1, t)); break; case 12: YES("move b to a", mv(b, a, NULL, NULL, 0, t)); break; case 15: YES("delete c", de(c, t)); break; case 16: YES("move x over c", mv(x, c, NULL, NULL, 1, t)); break; case 18: YES("move a to b", mv(a, b, NULL, NULL, 0, t)); break; case 19: YES("a to y", mv(a, y, NULL, NULL, 0, t)); YES("c to a", mv(c, a, NULL, NULL, 0, t)); YES("y to c", mv(y, c, NULL, NULL, 0, t)); break; case 20: YES("folder b", cd(NULL, b, NULL, t)); YES("remove b", rd(b, t)); break; default: break; }
        all("open"); if (e) YES("rollback", rb(t)); else YES("commit", cm(t)); all("after"); what(L"y"); CloseHandle(t); put_row(); }
}
static void grp_disp(int arg)
{
    static const char *const n[] = { "DELETE_ON_CLOSE_a.move_over_c.close.commit", "DELETE_ON_CLOSE_a.move_over_c.commit.close", "DELETE_ON_CLOSE_a.move_to_b.close.commit", "DELETE_ON_CLOSE_a.close.commit", "DELETE_ON_CLOSE_a.commit.close", "DELETE_ON_CLOSE_a.close.rollback", "DELETE_ON_CLOSE_a.move_over_c.close.rollback", "DELETE_ON_CLOSE_new_b.close.commit" }; int i; HANDLE t, h; (void)arg; if (!grp_ok()) return;
    for (i = 0; i < 8; i++) if (CASE("%s", n[i])) { fresh(); t = tx(); PCALL(cr(P(i == 7 ? L"b" : L"a"), GENERIC_WRITE | DELETE, 7, NULL, i == 7 ? CREATE_NEW : OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL, t, NULL, NULL)); h = (HANDLE)(LONG_PTR)g_ret; SAY("open=%s", h != INVALID_HANDLE_VALUE ? "yes" : "no"); if (h == INVALID_HANDLE_VALUE) SAY("/%lu", g_err); if (i < 2 || i == 6) YES("move over c", mv(P(L"a"), P(L"c"), NULL, NULL, 1, t)); if (i == 2) YES("move to b", mv(P(L"a"), P(L"b"), NULL, NULL, 0, t)); if (i != 1 && i != 4) YES("close", CloseHandle(h)); all("then"); if (i == 5 || i == 6) YES("rollback", rb(t)); else YES("commit", cm(t)); all("after"); if (i == 1 || i == 4) { YES("close", CloseHandle(h)); all("closed"); } CloseHandle(t); put_row(); }
}
static const Group groups[] = { { "out", grp_out, 0, 0, 20000 }, { "out2", grp_out, 1, 0, 20000 }, { "two", grp_two, 0, 0, 20000 }, { "two2", grp_two, 1, 0, 20000 }, { "ways", grp_ways, 0, 0, 15000 }, { "mixed", grp_mixed, 0, 0, 10000 }, { "disp", grp_disp, 0, 0, 6000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; return frame_main(argc, argv, groups, 7, "q1440tx"); }
