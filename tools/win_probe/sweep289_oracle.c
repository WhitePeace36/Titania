/*
 * sweep289_oracle.c - suite "q1440files6": streams as source and target of a copy, read-only files (FOL-26), a move to another drive whose source cannot
 * be deleted or that fails over a file that is there (FOL-9, FOL-29), which pages QueryWorkingSetEx calls resident (FW-4, FW-7).
 * From scans/probe-stream-copies.c and probe-first-write-*.c. Frame and output: q1440.h; the small volume Q: is that of sweep113.
 */
#define Q113_PART
#define _WIN32_WINNT 0x0A00
#include "sweep113_oracle.c"
#include <psapi.h>
static char D[MAX_PATH];
static const char *at(const char *leaf) { static char p[8][MAX_PATH]; static int i; char *r = p[i++ & 7]; if (leaf[1] == ':' && leaf[2] == '\\') return leaf; snprintf(r, MAX_PATH, "%s\\%s", D, leaf); return r; }
static void put_f(const char *leaf, char c, int bytes)
{
    static char b[4096]; DWORD n; HANDLE f = CreateFileA(at(leaf), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); memset(b, c, sizeof b); if (f == INVALID_HANDLE_VALUE) return;
    for (; bytes > 0; bytes -= (int)sizeof b) if (!WriteFile(f, b, bytes < (int)sizeof b ? (DWORD)bytes : sizeof b, &n, NULL)) break;
    CloseHandle(f);
}
static char first(const char *leaf) { char c = '-'; DWORD n; HANDLE f = CreateFileA(at(leaf), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (f != INVALID_HANDLE_VALUE) { ReadFile(f, &c, 1, &n, NULL); CloseHandle(f); } return c; }
static long long size(const char *leaf)
{
    LARGE_INTEGER s; HANDLE f = CreateFileA(at(leaf), 0x80, 7, NULL, OPEN_EXISTING, 0, NULL); if (f == INVALID_HANDLE_VALUE) return -(long long)GetLastError();
    if (!GetFileSizeEx(f, &s)) s.QuadPart = -9999; CloseHandle(f); return s.QuadPart;
}
static void sizes(const char *const *leaf) { char b[800] = "(size and first byte, negative = error)"; for (; *leaf; leaf++) sprintf(b + strlen(b), " %s=%lld,%c", *leaf + (leaf[0][1] == ':' && leaf[0][2] == '\\' ? 3 : 0), size(*leaf), first(*leaf)); ROW("%s", b); }
#define put put_f
#define SROW(name, call, ...) do { if (CASE("%s", name)) { const char *const l_[] = { __VA_ARGS__, NULL }; CALL(call); sizes(l_); } } while (0)
static void gone(const char *leaf) { SetFileAttributesA(at(leaf), FILE_ATTRIBUTE_NORMAL); DeleteFileA(at(leaf)); }
static void a_with_streams(int s) { gone("a"); put("a", 'a', 100); put("a:s", 's', s); put("a:t", 't', 30); }
static HANDLE opened;
static BOOL create(const char *leaf, DWORD access, DWORD how)
{
    opened = CreateFileA(at(leaf), access, 7, NULL, how, 0, NULL);
    const DWORD e = GetLastError();
    if (opened != INVALID_HANDLE_VALUE) CloseHandle(opened);
    SetLastError(e); return opened != INVALID_HANDLE_VALUE;
}

static void grp_streams(int arg)
{
    (void)arg; WideCharToMultiByte(CP_ACP, 0, g_dir, -1, D, MAX_PATH, NULL, NULL);
/* the source is a stream of the target: does it stay, does the other stream? */
    a_with_streams(20); SROW("own.CopyFile.a:s_to_a", CopyFileA(at("a:s"), at("a"), FALSE), "a", "a:s", "a:t");
    a_with_streams(20); SROW("own.CopyFile.a:s_to_a.fail_if_exists", CopyFileA(at("a:s"), at("a"), TRUE), "a", "a:s", "a:t");
    a_with_streams(20); SROW("own.CopyFile.a_to_a:s", CopyFileA(at("a"), at("a:s"), FALSE), "a", "a:s", "a:t");
    a_with_streams(20); SROW("own.CopyFile.a:s_to_a:t", CopyFileA(at("a:s"), at("a:t"), FALSE), "a", "a:s", "a:t");
    /* the main stream written anew, alone and while a stream is open */
    a_with_streams(20); SROW("anew.CREATE_ALWAYS", create("a", GENERIC_WRITE, CREATE_ALWAYS), "a", "a:s", "a:t");
    a_with_streams(20);
    HANDLE h = CreateFileA(at("a:s"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    SROW("anew.CREATE_ALWAYS.a:s_open", create("a", GENERIC_WRITE, CREATE_ALWAYS), "a", "a:s", "a:t"); CloseHandle(h);
    
    a_with_streams(20); SROW("anew.TRUNCATE_EXISTING", create("a", GENERIC_WRITE, TRUNCATE_EXISTING), "a", "a:s", "a:t");
    /* a stream of a read-only file */
    gone("ro"); put("ro", 'r', 10); put("ro:old", 'o', 5); SetFileAttributesA(at("ro"), FILE_ATTRIBUTE_READONLY);
    SROW("ro.CreateFile.new.CREATE_ALWAYS", create("ro:s", GENERIC_WRITE, CREATE_ALWAYS), "ro", "ro:s", "ro:old");
    SROW("ro.CreateFile.new.CREATE_NEW", create("ro:n", GENERIC_WRITE, CREATE_NEW), "ro", "ro:n");
    SROW("ro.CreateFile.new.OPEN_ALWAYS.read", create("ro:r", GENERIC_READ, OPEN_ALWAYS), "ro", "ro:r");
    SROW("ro.CreateFile.old.OPEN_EXISTING.write", create("ro:old", GENERIC_WRITE, OPEN_EXISTING), "ro:old");
    SROW("ro.DeleteFile.stream", DeleteFileA(at("ro:old")), "ro", "ro:old");
    gone("src"); put("src", 'x', 7); SROW("ro.CopyFile.to_stream", CopyFileA(at("src"), at("ro:c"), FALSE), "ro", "ro:c");
    /* ReplaceFile with a read-only backup */
    gone("t"); gone("n"); gone("bak"); put("t", 't', 1); put("n", 'n', 2); put("bak", 'b', 3); SetFileAttributesA(at("bak"), FILE_ATTRIBUTE_READONLY);
    SROW("ReplaceFile.backup_readonly", ReplaceFileA(at("t"), at("n"), at("bak"), 0, NULL, NULL), "t", "n", "bak");
    gone("a"); gone("ro"); gone("src"); gone("t"); gone("n"); gone("bak");
}
static int volume(void)
{
    WCHAR script[900]; DWORD code; int i; path_in(g_vhd, L"v.vhdx"); if (is_ours(g_n, L"Q1440N")) return 1; if ((GetLogicalDrives() >> 16) & 3) { INFO("setup", "drive letters taken"); return 0; }
    _snwprintf(script, 900, L"create vdisk file=\"%ls\" maximum=6000 type=expandable\r\nselect vdisk file=\"%ls\"\r\nattach vdisk\r\nconvert mbr\r\ncreate partition primary size=64\r\nformat fs=ntfs quick label=Q1440N\r\nassign letter=Q\r\n"
        L"create partition primary\r\nformat fs=fat32 quick label=Q1440F\r\nassign letter=R\r\n", g_vhd, g_vhd);
    code = diskpart(script); for (i = 0; i < 20 && !is_ours(g_n, L"Q1440N"); i++) Sleep(100); INFO("setup", "diskpart=%lu ntfs=%d fat32=%d", code, is_ours(g_n, L"Q1440N"), is_ours(g_f, L"Q1440F")); return is_ours(g_n, L"Q1440N");
}
static void deny(const char *path, DWORD bits)      /* bits 0: everything allowed again */
{
    static SID world = { 1, 1, { SECURITY_WORLD_SID_AUTHORITY }, { 0 } }; EXPLICIT_ACCESSA a[2]; ACL *acl = NULL; memset(a, 0, sizeof a);
    a[0].grfAccessPermissions = bits ? bits : GENERIC_ALL; a[0].grfAccessMode = bits ? DENY_ACCESS : GRANT_ACCESS; a[0].Trustee.TrusteeForm = TRUSTEE_IS_SID; a[0].Trustee.ptstrName = (char *)&world;
    a[1] = a[0]; a[1].grfAccessPermissions = GENERIC_ALL; a[1].grfAccessMode = GRANT_ACCESS;
    SetEntriesInAclA(bits ? 2 : 1, a, NULL, &acl); SetNamedSecurityInfoA((char *)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL); LocalFree(acl);
}
static void grp_move(int arg)
{
    static const char *const src[] = { "plain", "no_DELETE_and_no_DELETE_CHILD", "open_without_FILE_SHARE_DELETE", "read_only", "running_view_of_the_file" }, *const over[] = { "new_name", "over_a_file" };
    int i, k, m; HANDLE h; (void)arg; WideCharToMultiByte(CP_ACP, 0, g_dir, -1, D, MAX_PATH, NULL, NULL); if (!volume()) return;
    for (i = 0; i < 5; i++) for (k = 0; k < 2; k++) for (m = 0; m < 2; m++) if (CASE("%s.other_drive.%s.%s", m ? "MoveFileExA_COPY_ALLOWED_WRITE_THROUGH" : "MoveFileExA_COPY_ALLOWED", src[i], over[k])) {
        const char *const l[] = { "d\\a", "Q:\\a", NULL }; HANDLE map = NULL; void *v = NULL; char f[MAX_PATH], d[MAX_PATH]; h = INVALID_HANDLE_VALUE;
        CreateDirectoryA(at("d"), NULL); put("d\\a", 'a', 100); if (k) put("Q:\\a", 'o', 7); else DeleteFileA("Q:\\a"); strcpy(f, at("d\\a")); strcpy(d, at("d"));
        if (i == 1) { deny(f, DELETE); deny(d, FILE_DELETE_CHILD); } if (i == 2) h = CreateFileA(f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); if (i == 3) SetFileAttributesA(f, FILE_ATTRIBUTE_READONLY);
        if (i == 4) { h = CreateFileA(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); map = CreateFileMappingA(h, NULL, PAGE_READONLY, 0, 0, NULL); v = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0); CloseHandle(map); CloseHandle(h); h = INVALID_HANDLE_VALUE; }
        CALL(MoveFileExA(f, "Q:\\a", 2 | (k ? 1 : 0) | (m ? 8 : 0))); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); sizes(l); if (v) UnmapViewOfFile(v); deny(d, 0); deny(f, 0); SetFileAttributesA(f, FILE_ATTRIBUTE_NORMAL); DeleteFileA(f); RemoveDirectoryA(d); SetFileAttributesA("Q:\\a", FILE_ATTRIBUTE_NORMAL); DeleteFileA("Q:\\a");
    }
    for (m = 0; m < 2; m++) for (i = 0; i < 6; i++) {        /* fails half way: over an existing file with a stream of its own */
        static const char *const why[] = { "nothing_wrong", "stream_of_the_source_locked", "source_locked", "too_big_for_the_drive", "stream_too_big_for_the_drive", "target_FAT32" }; const char *t = i == 5 ? "R:\\a" : "Q:\\a", *ts = i == 5 ? "R:\\a:s" : "Q:\\a:s", *to = i == 5 ? "R:\\a:old" : "Q:\\a:old"; const char *const l[] = { "a", "a:s", t, ts, to, NULL };
        if (!CASE("%s.over_a_file_on_another_drive.%s", m ? "CopyFileA" : "MoveFileExA_COPY_ALLOWED_REPLACE", why[i])) continue;
        put(t, 'o', 7); put(to, 'O', 9); gone("a"); put("a", 'a', i == 3 ? 80 << 20 : 100); put("a:s", 's', i == 4 ? 80 << 20 : 20); h = i == 1 || i == 2 ? CreateFileA(at(i == 1 ? "a:s" : "a"), GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
        CALL(m ? CopyFileA(at("a"), t, FALSE) : MoveFileExA(at("a"), t, 3)); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); sizes(l); gone("a"); DeleteFileA(t);
    }
    /* FOL-39: a read-only file with a second hard link goes to another drive: which name keeps the attribute */
    for (m = 0; m < 2; m++) for (k = 0; k < 2; k++) if (CASE("hard_link.MoveFileExA_COPY_ALLOWED.%s.%s", m ? "file_read_only" : "file_plain", k ? "source_open_without_FILE_SHARE_DELETE" : "source_closed")) {
        DWORD aa, ab, ac; BOOL ln; BY_HANDLE_FILE_INFORMATION bi; put("a", 'a', 100); ln = CreateHardLinkA(at("b"), at("a"), NULL); if (m) SetFileAttributesA(at("a"), FILE_ATTRIBUTE_READONLY); DeleteFileA("Q:\\a");
        h = k ? CreateFileA(at("a"), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE; CALL(MoveFileExA(at("a"), "Q:\\a", 2)); if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        aa = GetFileAttributesA(at("a")); ab = GetFileAttributesA(at("b")); ac = GetFileAttributesA("Q:\\a"); memset(&bi, 0, sizeof bi); h = CreateFileA(at("b"), 0x80, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { GetFileInformationByHandle(h, &bi); CloseHandle(h); }
        ROW("linked=%d attributes: source=%lX other_name=%lX target=%lX, links of the other name=%lu", ln, aa, ab, ac, bi.nNumberOfLinks); gone("a"); gone("b"); gone("Q:\\a");
    }
    /* the copy of a stream over its own file finds no room: 40 MB in the stream, 64 MB on the drive */
    for (m = 0; m < 2; m++) if (CASE("full.CopyFile.a:s_to_a.%s", m ? "stream_of_5_MB_that_has_room" : "stream_of_40_MB")) { const char *const l[] = { "Q:\\a", "Q:\\a:s", "Q:\\a:t", NULL }; put("Q:\\a", 'a', 100); put("Q:\\a:s", 's', (m ? 5 : 40) << 20); put("Q:\\a:t", 't', 30); CALL(CopyFileA("Q:\\a:s", "Q:\\a", FALSE)); sizes(l); DeleteFileA("Q:\\a"); }
    i = (int)disk(0); for (k = 0; k < 20 && !DeleteFileW(g_vhd); k++) Sleep(100); INFO("remove", "error=%X file_deleted=%d", i, k < 20);
}

/* ==== resident pages ==== */
#define MB_ (1u << 20)
typedef BOOL (WINAPI *qws_t)(HANDLE, void *, DWORD); static qws_t qws;
static ULONG_PTR ws(void *p) { PSAPI_WORKING_SET_EX_INFORMATION w; memset(&w, 0, sizeof w); w.VirtualAddress = p; return qws(GetCurrentProcess(), &w, sizeof w) ? w.VirtualAttributes.Flags : ~(ULONG_PTR)0; }
static unsigned resident(char *b, SIZE_T n) { unsigned v = 0; SIZE_T i; for (i = 0; i < n; i += 4096) v += (unsigned)(ws(b + i) & 1); return v; }
static SIZE_T wset(void) { PROCESS_MEMORY_COUNTERS c; c.cb = sizeof c; K32GetProcessMemoryInfo(GetCurrentProcess(), &c, sizeof c); return c.WorkingSetSize; }
static void grp_resident(int arg)
{
    static const char *const kind[] = { "private", "pagefile_view", "file_view" }, *const act[] = { "untouched", "one_page_read", "one_page_written", "one_page_VirtualLock", "locked_and_unlocked", "all_written", "all_written_then_MEM_RESET", "PrefetchVirtualMemory", "written_then_NOACCESS", "written_then_EmptyWorkingSet" };
    int k, a, s; (void)arg; qws = (qws_t)GET(g_k32, "K32QueryWorkingSetEx");
    for (k = 0; k < 3; k++) for (s = 0; s < 3; s++) for (a = 0; a < 10; a++) {
        static const SIZE_T sz[] = { 0x10000, 2 * MB_, 4 * MB_ }; SIZE_T n = sz[s], i, w0, w1; char *b, *t; HANDLE m = NULL, f = INVALID_HANDLE_VALUE; WCHAR p[MAX_PATH]; DWORD o; volatile char c; ULONG_PTR x, y; unsigned r;
        if (!CASE("%s.%lu_KB.%s", kind[k], (unsigned long)(n >> 10), act[a])) continue;
        if (k == 0) b = VirtualAlloc(NULL, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        else { if (k == 2) { LARGE_INTEGER z; z.QuadPart = (LONGLONG)n; f = CreateFileW(path_in(p, L"view.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL); SetFilePointerEx(f, z, NULL, FILE_BEGIN); SetEndOfFile(f); }
            m = CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, (DWORD)n, NULL); b = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0); }
        if (!b) { SKIPROW("no_memory"); continue; } t = b + n / 2; g_exc = 0; ws(b); w0 = wset(); CALL(1);
        if (a == 1) c = *(volatile char *)t; if (a == 2 || a == 8 || a == 9) *t = 1; if (a == 3 || a == 4) CALL(VirtualLock(t, 4096)); if (a == 4) VirtualUnlock(t, 4096); if (a >= 5 && a <= 6) for (i = 0; i < n; i += 4096) b[i] = 1;
        if (a == 6) CALL(VirtualAlloc(b, n, MEM_RESET, PAGE_READWRITE) != NULL); if (a == 7) { WIN32_MEMORY_RANGE_ENTRY e; e.VirtualAddress = b; e.NumberOfBytes = n; CALL(PrefetchVirtualMemory(GetCurrentProcess(), 1, &e, 0)); Sleep(100); }
        if (a == 8) CALL(VirtualProtect(t, 4096, PAGE_NOACCESS, &o)); if (a == 9) CALL(K32EmptyWorkingSet(GetCurrentProcess()));
        (void)c; w1 = wset(); x = ws(t); y = ws(t + 4096); r = resident(b, n);
#define V(q) (unsigned)((q) & 1), (unsigned)((q) >> 1 & 7), (unsigned)((q) >> 4 & 0x7FF), (unsigned)((q) >> 15 & 1), (unsigned)((q) >> 22 & 1)
        ROW("resident pages=%u of %lu; the page: valid=%u share=%u prot=%u shared=%u locked=%u; its neighbour: valid=%u share=%u prot=%u shared=%u locked=%u; working set %s", r, (unsigned long)(n >> 12), V(x), V(y), a != 2 ? "not asked" : (LONG_PTR)(w1 - w0) < 0x20000 ? "below 128 KB more" : "128 KB and more");
        if (k == 0) VirtualFree(b, 0, MEM_RELEASE); else { UnmapViewOfFile(b); CloseHandle(m); if (f != INVALID_HANDLE_VALUE) CloseHandle(f); }
    }
    for (k = 0; k < 2; k++) for (s = 0; s < 2; s++) if (CASE("sixteen_blocks.%s.%d_MB", k ? "after_16_filled" : "fresh", s ? 4 : 2)) {
        SIZE_T n = (s ? 4 : 2) * MB_, q; char *f[16]; unsigned tot = 0, more = 0, before = 0, al = 0; int i; if (k) for (i = 0; i < 16; i++) { char *g = VirtualAlloc(NULL, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); for (q = 0; q < n; q += 4096) g[q] = 1; }
        for (i = 0; i < 16; i++) { unsigned v; f[i] = VirtualAlloc(NULL, n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); al += !((ULONG_PTR)f[i] & (2 * MB_ - 1)); before += resident(f[i], n); f[i][n / 2] = 1; v = resident(f[i], n); tot += v; more += v > 1; }
        CALL(1); ROW("%s, resident before %u, after one touched page each %u, blocks with more than one %u", al == 16 ? "all on 2 MB" : "not all on 2 MB", before, tot, more);
    }
}
#undef put
static const Group groups[] = { { "streams", grp_streams, 0, 0, 10000 }, { "resident", grp_resident, 0, 0, 25000 }, { "move", grp_move, 0, 0, 45000 } };
int main(int argc, char **argv) { (void)grp_volume; (void)grp_rename; (void)grp_link; (void)grp_names; (void)grp_load; (void)grp_commit; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440files6"); }
