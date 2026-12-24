/*
 * sweep347_oracle.c - suite "q1440files2": open questions about files, loading, ports and waits.
 *   ren     NTF-9: names of NtSetInformationFile(10) without a root     alloc   NTF-5: allocation size of NUL, pipes, sparse and mapped files
 *   attr    FD-3: NtCreateFile that overwrites hidden, system and read-only files      leaf   SHR-R6: MoveFileEx to long names
 *   load    WW7R-4, WW7R-2: LdrRegisterDllNotification, order of names, and the three lists of the loader
 *   port    POR2-Q1: a suspended waiter of a completion port            suffix  CT-13: PathFindSuffixArray
 *   timer   TIM2-10 on x86 (group timer of sweep327 with QueueUserAPC2)
 * Frame and output: q1440.h, q20.h.
 */
#define Q327_PART
#include "sweep327_oracle.c"
static LONG set_info(HANDLE h, void *b, ULONG n, ULONG c, ULONG_PTR *inf) { struct { ULONG_PTR st, inf; } io = { 0x5555, 0x5555 }; LONG s = NT(LONG, "NtSetInformationFile", HANDLE, void *, void *, ULONG, ULONG)(h, &io, b, n, c); if (inf) *inf = io.inf; return s; }
static void ls(const WCHAR *dir, const WCHAR *pre) { WCHAR p[2 * MAX_PATH]; WIN32_FIND_DATAW f; HANDLE h; _snwprintf(p, 2 * MAX_PATH, L"\\\\?\\%ls\\*", dir); h = FindFirstFileW(p, &f); if (h == INVALID_HANDLE_VALUE) return; do { if (!wcscmp(f.cFileName, L".") || !wcscmp(f.cFileName, L"..")) continue; SAY(" [%ls%ls]%s%lu", pre, f.cFileName, f.dwFileAttributes & 16 ? "dir" : "", f.nFileSizeLow); if (f.dwFileAttributes & 16) { WCHAR q[2 * MAX_PATH], r[MAX_PATH]; _snwprintf(q, 2 * MAX_PATH, L"%ls\\%ls", dir, f.cFileName); _snwprintf(r, MAX_PATH, L"%ls%ls/", pre, f.cFileName); ls(q, r); } } while (FindNextFileW(h, &f)); FindClose(h); }
static HANDLE mk(const WCHAR *p, int n) { HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, 0, NULL); DWORD w; WriteFile(h, "0123456789", n, &w, NULL); return h; }
static void grp_ren(int arg)
{
    static const struct { const char *n; const WCHAR *w; } r[] = { { "new", L"new" }, { "new_dot", L"new." }, { "new_blank", L"new " }, { "there_backslash", L"there\\" }, { "sub_backslash_y", L"sub\\y" }, { "dotdot_y", L"..\\y" }, { "a_slash_b", L"a/b" }, { "sub_slash_y", L"sub/y" }, { "dot", L"." }, { "dotdot", L".." }, { "dot_backslash_y", L".\\y" }, { "NUL", L"NUL" }, { "backslash_y", L"\\y" }, { "empty", L"" }, { "a_star", L"a*b" }, { "C_colon_y", L"C:y" }, { "sub", L"sub" }, { "case_of_itself", L"OLD" }, { "itself", L"old" } }; int i, c, rep; (void)arg;
    for (c = 0; c < 2; c++) for (rep = 0; rep < 2; rep++) for (i = 0; i < 19; i++) if (CASE("%s.%s.%s", c ? "link" : "rename", r[i].n, rep ? "REPLACE" : "plain")) {
        WCHAR d[MAX_PATH], w[MAX_PATH], p[MAX_PATH]; ULONGLONG b[60]; FILE_RENAME_INFO *f = (FILE_RENAME_INFO *)b; HANDLE h; LONG s; { WCHAR nm[20]; _snwprintf(nm, 20, L"ren%d", (c * 2 + rep) * 19 + i); path_in(d, nm); /* "new." of a case before cannot be deleted by its plain name */ } CreateDirectoryW(d, NULL); _snwprintf(w, MAX_PATH, L"%ls\\in", d); CreateDirectoryW(w, NULL); _snwprintf(p, MAX_PATH, L"%ls\\sub", w); CreateDirectoryW(p, NULL); _snwprintf(p, MAX_PATH, L"%ls\\there", w); CloseHandle(mk(p, 3)); _snwprintf(p, MAX_PATH, L"%ls\\old", w); h = mk(p, 5);
        memset(b, 0, sizeof b); f->ReplaceIfExists = (BOOLEAN)rep; f->FileNameLength = (DWORD)(2 * wcslen(r[i].w)); memcpy(f->FileName, r[i].w, f->FileNameLength); o_[0] = 0; s = set_info(h, b, sizeof b, c ? 11 : 10, NULL); SAY("%lX", s); CloseHandle(h); ls(d, L""); put_row(); }
}
static const char *alloc_of(HANDLE h) { static char o[90]; LARGE_INTEGER x[3] = { { { 0 } } }; struct { ULONG_PTR st, inf; } io; LONG s = NT(LONG, "NtQueryInformationFile", HANDLE, void *, void *, ULONG, ULONG)(h, &io, x, sizeof x, 5); if (s) snprintf(o, sizeof o, "query=%lX", s); else snprintf(o, sizeof o, "alloc=%lld eof=%lld", x[0].QuadPart, x[1].QuadPart); return o; }
static void grp_alloc(int arg)
{
    static const char *const on[] = { "NUL", "pipe_write_end", "pipe_read_end", "sparse", "sparse_with_a_hole", "mapped_section_open", "mapped_view_open", "mapped_view_only", "plain", "opened_with_FILE_WRITE_ATTRIBUTES" }; static const LONGLONG sz[] = { 0, 1, 4096, 8000, 8192, 100000, 1ll << 46, -1 }; int i, j, k; (void)arg;
    for (k = 0; k < 2; k++) for (i = 0; i < 10; i++) if (CASE("%s.%s", k ? "class_20_end_of_file" : "class_19_allocation", on[i])) { WCHAR p[MAX_PATH]; o_[0] = 0; path_in(p, L"alloc.bin");
        for (j = 0; j < 8; j++) { HANDLE h, r = NULL, m = NULL, w; void *v = NULL; DWORD n; LONG s; LARGE_INTEGER x; if (i == 0) h = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); else if (i < 3) { CreatePipe(&r, &h, NULL, 0); if (i == 2) { w = h; h = r; r = w; } } else { static BYTE z[8192]; h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (i == 3 || i == 4) DeviceIoControl(h, 0x900C4, NULL, 0, NULL, 0, &n, NULL); if (i == 4) { SetFilePointer(h, 1 << 20, NULL, 0); } WriteFile(h, z, 8192, &n, NULL); if (i > 4 && i < 8) { m = CreateFileMappingW(h, NULL, PAGE_READWRITE, 0, 0, NULL); if (i > 5) v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0); if (i == 7) { CloseHandle(m); m = NULL; } } if (i == 9) { CloseHandle(h); h = CreateFileW(p, FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); } }
            x.QuadPart = sz[j]; s = set_info(h, &x, 8, k ? 20 : 19, NULL); SAY(" | %lld: %lX %s", sz[j], s, alloc_of(h)); if (v) UnmapViewOfFile(v); if (m) CloseHandle(m); if (r) CloseHandle(r); CloseHandle(h); DeleteFileW(p); } put_row(); }
}
static void grp_attr(int arg)
{
    static const struct { const char *n; DWORD a; } at[] = { { "NORMAL", 0x80 }, { "HIDDEN", 2 }, { "SYSTEM", 4 }, { "HIDDEN_SYSTEM", 6 }, { "READONLY", 1 }, { "ARCHIVE", 0x20 } }; static const struct { const char *n; ULONG d; } di[] = { { "SUPERSEDE", 0 }, { "OVERWRITE", 4 }, { "OVERWRITE_IF", 5 } }; int d, i, j; (void)arg;
    for (d = 0; d < 3; d++) for (i = 0; i < 6; i++) if (CASE("%s.file_%s", di[d].n, at[i].n)) { o_[0] = 0; for (j = 0; j < 6; j++) { WCHAR p[MAX_PATH], q[MAX_PATH + 8]; HANDLE h; struct { ULONG_PTR st, inf; } io = { 0, 0x55 }; LONG s; UStr u; OAttr a; WIN32_FILE_ATTRIBUTE_DATA f; path_in(p, L"attr.bin"); SetFileAttributesW(p, 0x80); DeleteFileW(p); CloseHandle(mk(p, 5)); SetFileAttributesW(p, at[i].a); _snwprintf(q, MAX_PATH + 8, L"\\??\\%ls", p);
            s = NT(LONG, "NtCreateFile", HANDLE *, ULONG, OAttr *, void *, void *, ULONG, ULONG, ULONG, ULONG, void *, ULONG)(&h, 0x100000 | GENERIC_WRITE, oattr(&a, &u, q, NULL, 0x40, NULL), &io, NULL, at[j].a, 7, di[d].d, 0x20, NULL, 0); if (!s) CloseHandle(h); memset(&f, 0, sizeof f); GetFileAttributesExW(p, 0, &f); SAY(" | %s: %lX info=%lX size=%lu attributes=%lX", at[j].n, s, s ? 0 : (unsigned long)io.inf, f.nFileSizeLow, f.dwFileAttributes); } put_row(); }
}
static void grp_leaf(int arg)
{
    static const int ln[] = { 254, 255, 256, 257, 300, 600 }; int i, k; (void)arg;
    for (k = 0; k < 6; k++) if (CASE("%s", k == 0 ? "MoveFileEx.long_path" : k == 1 ? "MoveFileEx.plain" : k == 2 ? "CreateFile.long_path" : k == 3 ? "CreateDirectory.long_path" : k == 4 ? "CreateHardLink.long_path" : "MoveFileEx.long_path.COPY_ALLOWED")) { o_[0] = 0; for (i = 0; i < 6; i++) { static WCHAR p[1200], s[MAX_PATH]; size_t n; BOOL ok; HANDLE h; path_in(s, L"src"); CloseHandle(mk(s, 5)); _snwprintf(p, 1200, L"%ls%ls\\", k == 1 ? L"" : L"\\\\?\\", g_dir); n = wcslen(p); wmemset(p + n, L'n', ln[i]); p[n + ln[i]] = 0; SetLastError(0);
            if (k == 2) { h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); ok = h != INVALID_HANDLE_VALUE; SAY(" %d: %d/%lu", ln[i], ok, ok ? 0 : GetLastError()); if (ok) CloseHandle(h); } else { ok = k == 3 ? CreateDirectoryW(p, NULL) : k == 4 ? CreateHardLinkW(p, s, NULL) : MoveFileExW(s, p, k == 5 ? 3 : 1); SAY(" %d: %d/%lu", ln[i], ok, ok ? 0 : GetLastError()); } if (k == 3) RemoveDirectoryW(p); else DeleteFileW(p); DeleteFileW(s); } put_row(); }
}
/* ==== load ==== */
typedef struct { ULONG flags; const UStr *full, *base; void *at; ULONG size; } NoteData;
static char ld_n[4000];
static void CALLBACK ld_note(ULONG why, const NoteData *d, void *c) { (void)c; snprintf(ld_n + strlen(ld_n), sizeof ld_n - strlen(ld_n), " %c%.*ls", why == 1 ? '+' : '-', d->base->Length / 2, d->base->Buffer); }
static void ld_list(const char *n, int o) /* Ldr list at offset o of PEB_LDR_DATA; the links are the o-th pair of the entry */
{
    BYTE *peb =
#ifdef _WIN64
        (BYTE *)__readgsqword(0x60);
#else
        (BYTE *)__readfsdword(0x30);
#endif
    const int P = sizeof(void *); BYTE *ldr = *(BYTE **)(peb + 3 * P); LIST_ENTRY *hd = (LIST_ENTRY *)(ldr + (P == 8 ? 0x10 : 0xC) + o * 2 * P), *e; SAY(" | %s:", n); for (e = hd->Flink; e != hd; e = e->Flink) { UStr *b = (UStr *)((BYTE *)e - o * 2 * P + (P == 8 ? 0x58 : 0x2C)); if (o == 2 && !b->Buffer) break; SAY(" %.*ls", b->Length / 2, b->Buffer); }
}
static void grp_load(int arg)
{
    static const WCHAR *const dll[] = { L"advapi32.dll", L"shell32.dll", L"version.dll", L"ole32.dll", L"user32.dll", L"winhttp.dll", L"comctl32.dll", L"wininet.dll" }; int i; (void)arg;
    for (i = 0; i < 8; i++) if (CASE("%ls", dll[i])) { void *ck = NULL; HMODULE m; LONG s = NT(LONG, "LdrRegisterDllNotification", ULONG, void *, void *, void **)(0, (void *)ld_note, NULL, &ck); int had = GetModuleHandleW(dll[i]) != NULL; o_[0] = 0; SAY("register=%lX loaded before=%d", s, had); m = LoadLibraryW(dll[i]); SAY(" load:%s", ld_n); ld_n[0] = 0; ld_list("load order", 0); ld_list("initialization order", 2); FreeLibrary(m); SAY(" | free:%s", ld_n); ld_n[0] = 0; m = LoadLibraryW(dll[i]); SAY(" | again:%s", ld_n); put_row(); NEXT_PROCESS(); }
}
/* ==== port ==== */
static HANDLE po_h; static volatile LONG po_got[3], po_n;
static DWORD WINAPI po_th(void *p) { DWORD n; ULONG_PTR k; OVERLAPPED *o; int i = (int)(INT_PTR)p; if (GetQueuedCompletionStatus(po_h, &n, &k, &o, 3000)) po_got[i] = InterlockedIncrement(&po_n); return 0; }
static void grp_port(int arg)
{
    int i; (void)arg;
    for (i = 0; i < 4; i++) if (CASE("%s", i == 0 ? "last_waiter_suspended" : i == 1 ? "first_waiter_suspended" : i == 2 ? "all_suspended" : "only_one_and_suspended")) { HANDLE t[3]; int k, n = i == 3 ? 1 : 3; LONG a[3]; po_h = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 3); for (k = 0; k < n; k++) { t[k] = CreateThread(NULL, 0, po_th, (void *)(INT_PTR)k, 0, NULL); Sleep(60); } for (k = 0; k < n; k++) if (i == 2 || i == 3 || k == (i ? 0 : 2)) SuspendThread(t[k]); PostQueuedCompletionStatus(po_h, 1, 0, NULL); Sleep(250); for (k = 0; k < 3; k++) a[k] = po_got[k]; o_[0] = 0; SAY("one packet, while suspended: thread 0=%ld 1=%ld 2=%ld", a[0], a[1], a[2]); { DWORD b; ULONG_PTR y; OVERLAPPED *o; SetLastError(0); SAY(" packet still in the port="); SAY("%d", GetQueuedCompletionStatus(po_h, &b, &y, &o, 0)); }
            for (k = 0; k < n; k++) ResumeThread(t[k]); Sleep(250); SAY(" after ResumeThread: 0=%ld 1=%ld 2=%ld", po_got[0], po_got[1], po_got[2]); put_row(); NEXT_PROCESS(); }
}
static void grp_suffix(int arg)
{
    static const WCHAR *const suf[] = { L"bar", L".bar", L".BAR", L"foo.bar", L"xfoo.bar", L"", L"o.bar" }; int i; (void)arg;
    for (i = 0; i < 7; i++) if (CASE("PathFindSuffixArrayW.%ls", suf[i][0] ? suf[i] : L"empty")) { WCHAR p[] = L"foo.bar"; const WCHAR *l[2], *r; l[0] = L"nothing"; l[1] = suf[i]; r = ((const WCHAR *(WINAPI *)(const WCHAR *, const WCHAR **, int))GET(LoadLibraryW(L"shlwapi.dll"), "PathFindSuffixArrayW"))(p, l, 2); o_[0] = 0; if (!r) SAY("NULL"); else if (r >= p && r <= p + 7) SAY("path + %d", (int)(r - p)); else if (r == l[1]) SAY("entry 1 of the list"); else if (r == l[0]) SAY("entry 0"); else SAY("another pointer: %ls", r); put_row(); }
}
static const Group groups347[] = { { "ren", grp_ren, 0, 0, 15000 }, { "alloc", grp_alloc, 0, 0, 12000 }, { "attr", grp_attr, 0, 0, 10000 }, { "leaf", grp_leaf, 0, 0, 8000 }, { "load", grp_load, 0, 0, 20000 }, { "port", grp_port, 0, 0, 15000 }, { "suffix", grp_suffix, 0, 0, 5000 }, { "timer", grp_timer, 0, 0, 25000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups347, 8, "q1440files2"); }
