/*
 * sweep239_oracle.c - suite "q1440names3": question 235, third addition: what a rename to a stream name (":x") does to the file that stays.
 *   meta     times, ids, attributes and names (FindFirstFileNameW, link count) before and behind the rename, with another hard link and without
 *   reuse    the handle afterwards: a second rename, deleting it, writing; a second handle that was open before
 * Helpers: sweep237_oracle.c, sweep215_oracle.c. Frame and output: see q1440.h.
 */
#define Q237_PART
#include "sweep237_oracle.c"
static char m_o[2500];
static void m_say(const char *f, ...) { va_list a; size_t n = strlen(m_o); va_start(a, f); vsnprintf(m_o + n, sizeof m_o - n, f, a); va_end(a); }
static const char *names_of(const WCHAR *p)     /* every hard link of p, without the folders */
{
    static char b[4][200]; static int k; char *r = b[k++ & 3], one[60]; WCHAR w[600], *t; DWORD n = 600; HANDLE h; int c = 0; r[0] = 0; SetLastError(0); h = FindFirstFileNameW(p, 0, &n, w); if (h == INVALID_HANDLE_VALUE) { sprintf(r, "error_%lu", GetLastError()); return r; }
    do { t = wcsrchr(w, L'\\'); narrow(t ? t + 1 : w, one, 50); if (strlen(r) < 140) sprintf(r + strlen(r), "%s%s", c++ ? "+" : "", one); n = 600; } while (FindNextFileNameW(h, &n, w)); sprintf(r + strlen(r), "(end:%lu)", GetLastError()); FindClose(h); return r;
}
typedef struct { ULONGLONG id; FILETIME c, w; DWORD at, links, err; ULONGLONG size; BYTE id128[16]; FILETIME change; } Meta;
static void meta_h(HANDLE h, Meta *m) { BY_HANDLE_FILE_INFORMATION i; FILE_ID_INFO f; FILE_BASIC_INFO b; memset(m, 0, sizeof *m); if (!GetFileInformationByHandle(h, &i)) { m->err = GetLastError(); return; } m->id = id_of(h); m->c = i.ftCreationTime; m->w = i.ftLastWriteTime; m->at = i.dwFileAttributes; m->links = i.nNumberOfLinks; m->size = (ULONGLONG)i.nFileSizeHigh << 32 | i.nFileSizeLow; if (GetFileInformationByHandleEx(h, FileIdInfo, &f, sizeof f)) memcpy(m->id128, &f.FileId, 16); if (GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof b)) memcpy(&m->change, &b.ChangeTime, 8); }
static void meta_p(const WCHAR *name, Meta *m) { WCHAR p[MAX_PATH * 2]; HANDLE h; in_D(p, name); h = CreateFileW(p, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { memset(m, 0, sizeof *m); m->err = GetLastError(); return; } meta_h(h, m); CloseHandle(h); }
static const char *cmp_t(FILETIME a, FILETIME b) { LONG c = CompareFileTime(&a, &b); return !c ? "same" : c < 0 ? "earlier" : "later"; }
static void m_tell(const char *what, const Meta *a, const Meta *b) { if (b->err) { m_say(" %s:error_%lu", what, b->err); return; } m_say(" %s:id=%s,id128=%s,created=%s,written=%s,changed=%s,attributes=%lX,links=%lu,size=%llu", what, b->id == a->id ? "same" : "another", memcmp(a->id128, b->id128, 16) ? "another" : "same", cmp_t(b->c, a->c), cmp_t(b->w, a->w), cmp_t(b->change, a->change), b->at, b->links, b->size); }
static void grp_meta(int arg)
{
    static const struct { const char *n; const WCHAR *from, *to; } t[] = { { "old_to_-x", L"old", L":x" }, { "old-s_to_-t", L"old:s", L":t" }, { "old_to_new", L"old", L"new" } }; int i, l, v, ro; (void)arg; init();
    for (i = 0; i < 3; i++) for (l = 0; l < 2; l++) for (ro = 0; ro < 2; ro++) for (v = 0; v < 10; v++) {
        WCHAR p[MAX_PATH * 2], q[MAX_PATH * 2]; HANDLE h, h2; Meta a, b; LONGLONG r; DWORD e, x; static const FILETIME past = { 0, 0x01D00000 }; if (ro && v != 4) continue; if (!CASE("%s%s%s.%s", t[i].n, l ? ".two_hard_links" : "", ro ? ".hidden_and_system" : "", va[v].n)) continue; m_o[0] = 0;
        fresh(1, 0); old_s(); in_D(p, L"old"); in_D(q, L"old2"); if (l && !CreateHardLinkW(q, p, NULL)) m_say(" no_link_%lu", GetLastError()); if (ro) SetFileAttributesW(p, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        h = CreateFileW(p, FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); SetFileTime(h, &past, &past, &past); CloseHandle(h); meta_p(L"old", &a); m_say(" names_before=%s", names_of(p)); SetCurrentDirectoryW(g_E);
        in_D(q, t[i].from); h = CreateFileW(q, GENERIC_READ | DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL); h2 = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { SKIPROW("no_handle"); continue; }
        if (i == 2) { WCHAR to[400]; make_name(to, 2, va[v].nt, t[i].to); set_name(h, v, to, NULL); } else set_name(h, v, t[i].to, NULL); r = g_ret; e = g_err; x = g_exc;
        meta_h(h, &b); m_tell("the_handle", &a, &b); meta_h(h2, &b); m_tell("a_second_handle_of_old", &a, &b); m_say(",its_name=%s", name_of(h2)); meta_p(L"old", &b); m_tell("old", &a, &b); meta_p(L"old2", &b); m_tell("old2", &a, &b); in_D(q, i ? L"old:t" : L"old:x"); m_say(" names_of_old=%s names_of_the_stream=%s", names_of(p), names_of(q)); in_D(q, L"old2:x"); m_say(" old2:x=%s", text_of(q)); CloseHandle(h); CloseHandle(h2);
        g_ret = r; g_err = va[v].nt ? SEED : e; g_exc = x; (va[v].nt ? ROWST : ROW)("%s", m_o); }
}
static void grp_reuse(int arg)
{
    static const char *const wn[] = { "delete_it", "rename_it_to_new", "rename_it_to_-y", "rename_it_to_--DATA", "rename_it_to_--DATA.REPLACE", "write_3_bytes", "delete_on_close_of_old" }; int k; (void)arg; init();
    for (k = 0; k < 7; k++) { WCHAR p[MAX_PATH * 2], to[400]; HANDLE h; char o[700]; LONGLONG r; DWORD e, n; FILE_DISPOSITION_INFO di = { TRUE }; if (!CASE("%s", wn[k])) continue; m_o[0] = 0; fresh(1, 0); SetCurrentDirectoryW(g_E); in_D(p, L"old"); h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, k == 6 ? FILE_FLAG_DELETE_ON_CLOSE : 0, NULL); if (h == INVALID_HANDLE_VALUE) { SKIPROW("no_handle"); continue; }
        set_name(h, 0, L":x", NULL); m_say(" rename_to_-x=%lld/%lu", (long long)g_ret, g_err == SEED ? 0 : g_err);
        if (k == 0) CALL(k_set(h, 4, &di, sizeof di)); else if (k == 1) { make_name(to, 2, 0, L"new"); set_name(h, 0, to, NULL); } else if (k == 2) set_name(h, 0, L":y", NULL); else if (k == 3 || k == 4) set_name(h, k == 3 ? 0 : 1, L"::$DATA", NULL); else if (k == 5) CALL(WriteFile(h, "abc", 3, &n, NULL)); else { g_ret = 1; g_err = SEED; }
        r = g_ret; e = g_err; CloseHandle(h); state(o, sizeof o, 0); g_ret = r; g_err = e; ROW("%s; %s", m_o, o); }
}
static const Group groups[] = { { "meta", grp_meta, 0, 0, 40000 }, { "reuse", grp_reuse, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; (void)grp_from; (void)grp_colon; (void)grp_after; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440names3"); }
