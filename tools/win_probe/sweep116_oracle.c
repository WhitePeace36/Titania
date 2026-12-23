/*
 * sweep116_oracle.c - files, handles, pipes and mappings, wave 1440 questions 46, 47, 49, 51, 52 (frame and rows: q1440.h).
 *   mapped    shrinking a file that is mapped, in this process and in another one
 *   create    NtCreateFile dispositions and the directory options over files and directories
 *   devnames  con, nul, com1 ... as the target of renames, links, copies and new directories
 *   closing   a handle closed while a request on it runs: share mode, delete on close, byte-range locks
 *   broken    a blocked or pending pipe write or lock whose handle or other end is closed
 *   extend    NtExtendSection past the largest file; long names without \\?\
 */
#include "q1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

typedef NTS (WINAPI *ntcreate_t)(HANDLE *, DWORD, OAttr *, Iosb *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
static HANDLE op(const WCHAR *p, DWORD acc, DWORD share, DWORD disp, DWORD fl) { return CreateFileW(p, acc, share, NULL, disp, fl, NULL); }
static void mkc(const WCHAR *path, DWORD size)
{
    static BYTE z[65536];
    DWORD n;
    HANDLE h = op(path, GENERIC_WRITE, 7, CREATE_ALWAYS, 0);
    while (h != INVALID_HANDLE_VALUE && size) { DWORD k = size > sizeof z ? (DWORD)sizeof z : size; if (!WriteFile(h, z, k, &n, NULL) || !n) break; size -= n; }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
static LONGLONG size_of(const WCHAR *p)
{
    WIN32_FILE_ATTRIBUTE_DATA d;
    return GetFileAttributesExW(p, GetFileExInfoStandard, &d) ? ((LONGLONG)d.nFileSizeHigh << 32) | d.nFileSizeLow : -1;
}
static BOOL rename_to(HANDLE h, const WCHAR *to, DWORD replace)
{
    static union { BYTE b[sizeof(FILE_RENAME_INFO) + 1400]; FILE_RENAME_INFO ri; } u;
    memset(&u, 0, sizeof u);
    memcpy(u.b, &replace, 4);
    u.ri.FileNameLength = (DWORD)(wcslen(to) * 2);
    memcpy(u.b + offsetof(FILE_RENAME_INFO, FileName), to, u.ri.FileNameLength + 2);
    return SetFileInformationByHandle(h, FileRenameInfo, &u, sizeof u);
}

/* ==== shrinking a mapped file ==== */
static const char *const g_kind[] = { "rw", "ro", "image" }, *const g_state[] = { "section_and_view", "section_only", "view_only" };
static HANDLE g_sec;
static void *g_view;
static int hold(const WCHAR *p, int kind, int state)
{
    HANDLE f = op(p, kind == 0 ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ, 7, OPEN_EXISTING, 0);
    g_sec = CreateFileMappingW(f, NULL, kind == 0 ? PAGE_READWRITE : kind == 1 ? PAGE_READONLY : PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    CloseHandle(f);
    g_view = g_sec && state != 1 ? MapViewOfFile(g_sec, FILE_MAP_READ, 0, 0, 0) : NULL;
    if (g_view) (void)*(volatile BYTE *)g_view;
    if (g_sec && state == 2) { CloseHandle(g_sec); g_sec = NULL; }
    return g_sec || g_view;
}
static void release(void) { if (g_view) UnmapViewOfFile(g_view); if (g_sec) CloseHandle(g_sec); g_view = NULL; g_sec = NULL; }
static int hold_child(int argc, char **argv)       /* hold KIND STATE READY-EVENT PATH: until the parent ends it */
{
    WCHAR p[MAX_PATH];
    HANDLE ev;
    (void)argc;
    MultiByteToWideChar(CP_ACP, 0, argv[5], -1, p, MAX_PATH);
    if (!hold(p, atoi(argv[2]), atoi(argv[3]))) return 1;
    ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[4]);
    SetEvent(ev);
    Sleep(8000);
    return 0;
}
static void grp_mapped(int other)
{
    static const char *const an[] = { "SetEndOfFile.smaller", "SetEndOfFile.zero", "SetEndOfFile.same_page", "SetEndOfFile.larger", "FileEndOfFileInfo.smaller", "FileAllocationInfo.smaller", "FileAllocationInfo.zero",
        "CREATE_ALWAYS", "TRUNCATE_EXISTING", "NtCreateFile.OVERWRITE", "NtCreateFile.SUPERSEDE", "DeleteFile", "MoveFileEx.replace_it", "open_for_writing", "WriteFile.inside" };
    WCHAR self[MAX_PATH], nm[32], p[MAX_PATH];
    int k, st, a;
    ntcreate_t ncf = GET(g_nt, "NtCreateFile");
    GetModuleFileNameW(NULL, self, MAX_PATH);
    for (k = 0; k < 3; k++) for (st = 0; st < 3; st++) {
        PROCESS_INFORMATION pi;
        HANDLE ev = NULL;
        int ready = 0;
        pi.hProcess = NULL;
        for (a = 0; a < 15; a++) {
            HANDLE h;
            LARGE_INTEGER z;
            FILE_END_OF_FILE_INFO ei;
            DWORD n;
            LONGLONG size;
            if (!CASE("%s.%s.%s", g_kind[k], g_state[st], an[a])) continue;
            /* a fresh file for every call; the other process holds one file per call, too */
            _snwprintf(nm, 32, L"m%d_%d_%d_%d.bin", other, k, st, a);
            path_in(p, nm);
            if (k == 2) CopyFileW(self, p, FALSE); else mkc(p, 300000);
            size = size_of(p);
            if (!other) ready = hold(p, k, st);
            else {
                STARTUPINFOA si;
                char cmd[2 * MAX_PATH + 100], ex[MAX_PATH], pa[MAX_PATH], en[40];
                snprintf(en, sizeof en, "q1440m%lu_%d", GetCurrentProcessId(), a);
                ev = CreateEventA(NULL, TRUE, FALSE, en);
                GetModuleFileNameA(NULL, ex, MAX_PATH);
                WideCharToMultiByte(CP_ACP, 0, p, -1, pa, MAX_PATH, NULL, NULL);
                snprintf(cmd, sizeof cmd, "\"%s\" hold %d %d %s \"%s\"", ex, k, st, en, pa);
                memset(&si, 0, sizeof si);
                si.cb = sizeof si;
                ready = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi) && WaitForSingleObject(ev, 5000) == 0;
            }
            if (!ready) { SKIPROW("not_mapped"); }
            else {
                h = a < 7 || a == 14 ? op(p, GENERIC_READ | GENERIC_WRITE, 7, OPEN_EXISTING, 0) : INVALID_HANDLE_VALUE;
                z.QuadPart = a == 1 || a == 6 ? 0 : a == 2 ? size - 1 : a == 3 ? size + 100000 : 8192;
                ei.EndOfFile = z;
                n = 0;
                if ((a < 7 || a == 14) && h == INVALID_HANDLE_VALUE) { CALL(h != INVALID_HANDLE_VALUE); g_err = GetLastError(); ROW("could not open it for writing"); }
                else {
                    if (a < 4) { SetFilePointerEx(h, z, NULL, FILE_BEGIN); CALL(SetEndOfFile(h)); }
                    else if (a == 4) CALL(SetFileInformationByHandle(h, FileEndOfFileInfo, &ei, sizeof ei));
                    else if (a <= 6) CALL(SetFileInformationByHandle(h, FileAllocationInfo, &z, sizeof z));
                    else if (a <= 8) CALL((h = op(p, GENERIC_READ | GENERIC_WRITE, 7, a == 7 ? CREATE_ALWAYS : TRUNCATE_EXISTING, 0)) != INVALID_HANDLE_VALUE);
                    else if (a <= 10) {
                        UStr u;
                        OAttr oa;
                        Iosb io;
                        WCHAR nt[MAX_PATH + 8];
                        _snwprintf(nt, MAX_PATH + 8, L"\\??\\%ls", p);
                        u.Buffer = nt; u.Length = (USHORT)(wcslen(nt) * 2); u.MaximumLength = u.Length;
                        memset(&oa, 0, sizeof oa);
                        oa.Length = sizeof oa; oa.ObjectName = &u; oa.Attributes = 0x40;
                        h = NULL;
                        CALL(ncf(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE | DELETE, &oa, &io, NULL, 0, 7, a == 9 ? 4 : 0, 0x20, NULL, 0));
                        if (!h) h = INVALID_HANDLE_VALUE;
                    }
                    else if (a == 11) CALL(DeleteFileW(p));
                    else if (a == 12) { WCHAR o[MAX_PATH]; mkc(path_in(o, L"other.bin"), 5); CALL(MoveFileExW(o, p, MOVEFILE_REPLACE_EXISTING)); }
                    else if (a == 13) CALL((h = op(p, GENERIC_WRITE, 7, OPEN_EXISTING, 0)) != INVALID_HANDLE_VALUE);
                    else CALL(WriteFile(h, "abc", 3, &n, NULL));
                    {
                        LONGLONG now = size_of(p);
                        const char *r = now == size ? "same" : now < 0 ? "gone" : now == 0 ? "0" : now == 8192 ? "8192" : now > size ? "larger" : "other";
                        if (a == 9 || a == 10) ROWST("size=%s", r); else ROW("size=%s", r);
                    }
                }
                if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            }
            if (!other) release();
            else { if (pi.hProcess) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 2000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); pi.hProcess = NULL; } CloseHandle(ev); }
            DeleteFileW(p);
        }
    }
}

/* ==== NtCreateFile dispositions ==== */
static void grp_create(int arg)
{
    static const char *const dn[] = { "SUPERSEDE", "OPEN", "CREATE", "OPEN_IF", "OVERWRITE", "OVERWRITE_IF" }, *const on[] = { "no_option", "DIRECTORY", "NON_DIRECTORY", "both" }, *const en[] = { "missing", "file", "directory" };
    ntcreate_t ncf = GET(g_nt, "NtCreateFile");
    int d, o, e;
    (void)arg;
    for (e = 0; e < 3; e++) for (o = 0; o < 4; o++) for (d = 0; d < 6; d++) {
        WCHAR p[MAX_PATH], nt[MAX_PATH + 8], nm[32];
        UStr u;
        OAttr oa;
        Iosb io = { { 0x5555 }, 0x5555 };
        HANDLE h = NULL;
        DWORD at;
        if (!CASE("%s.%s.%s", en[e], on[o], dn[d])) continue;
        _snwprintf(nm, 32, L"c%d_%d_%d", e, o, d);
        path_in(p, nm);
        if (e == 1) mkc(p, 5);
        if (e == 2) CreateDirectoryW(p, NULL);
        _snwprintf(nt, MAX_PATH + 8, L"\\??\\%ls", p);
        u.Buffer = nt; u.Length = (USHORT)(wcslen(nt) * 2); u.MaximumLength = u.Length;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa; oa.ObjectName = &u; oa.Attributes = 0x40;
        CALL(ncf(&h, GENERIC_READ | SYNCHRONIZE | DELETE, &oa, &io, NULL, 0x80, 7, d, 0x20 | (o & 1 ? 1 : 0) | (o & 2 ? 0x40 : 0), NULL, 0));
        if (h) CloseHandle(h);
        at = GetFileAttributesW(p);
        ROWST("information=%llX handle=%d now=%s", (unsigned long long)io.Information, h != NULL, at == INVALID_FILE_ATTRIBUTES ? "missing" : at & FILE_ATTRIBUTE_DIRECTORY ? "directory" : "file");
    }
}

/* ==== device names as targets ==== */
static void grp_devnames(int arg)
{
    static const WCHAR *const nm[] = { L"con", L"con.txt", L"nul", L"nul.txt", L"aux", L"com1", L"com1.txt", L"lpt1", L"conin$", L"com0" };
    static const char *const fn[] = { "CreateHardLink", "MoveFileEx", "FileRenameInfo", "CreateDirectory", "CopyFile", "CreateFile.CREATE_NEW", "GetFileAttributes", "DeleteFile" };
    int i, f, full;
    (void)arg;
    for (full = 0; full < 3; full++) for (i = 0; i < 10; i++) for (f = 0; f < 8; f++) {      /* full: 0 in a folder, 1 the bare name, 2 in a folder with \\?\ */
        WCHAR src[MAX_PATH], t[700], raw[700];
        HANDLE h = NULL;
        WIN32_FIND_DATAW fd;
        HANDLE ff;
        if (!CASE("%s.%ls.%s", full == 0 ? "folder" : full == 1 ? "bare" : "prefix", nm[i], fn[f])) continue;
        mkc(path_in(src, L"src.txt"), 5);
        _snwprintf(raw, 700, L"\\\\?\\%ls\\%ls", g_dir, nm[i]);
        if (full == 1) wcscpy(t, nm[i]); else _snwprintf(t, 700, L"%ls%ls\\%ls", full == 2 ? L"\\\\?\\" : L"", g_dir, nm[i]);
        SetCurrentDirectoryW(g_dir);
        switch (f) {
        case 0: CALL(CreateHardLinkW(t, src, NULL)); break;
        case 1: CALL(MoveFileExW(src, t, 0)); break;
        case 2: h = op(src, DELETE | SYNCHRONIZE, 7, OPEN_EXISTING, 0); CALL(rename_to(h, t, 0)); { DWORD e = g_err; CloseHandle(h); g_err = e; } break;
        case 3: CALL(CreateDirectoryW(t, NULL)); break;
        case 4: CALL(CopyFileW(src, t, FALSE)); break;
        case 5: CALL((h = op(t, GENERIC_WRITE, 7, CREATE_NEW, 0)) != INVALID_HANDLE_VALUE); if (g_ret) CloseHandle(h); break;
        case 6: PCALL(GetFileAttributesW(t)); g_ret &= 0xFFFFFFFF; break;
        case 7: CALL(DeleteFileW(t)); break;
        }
        ff = FindFirstFileW(raw, &fd);
        ROW("entry_in_the_folder=%d", ff != INVALID_HANDLE_VALUE);
        if (ff != INVALID_HANDLE_VALUE) FindClose(ff);
        SetCurrentDirectoryW(L"C:\\");
        DeleteFileW(raw);
        RemoveDirectoryW(raw);
    }
}

/* ==== a handle closed while its request runs ==== */

static BYTE *g_big;
static void grp_closing(int arg)
{
    enum { ROUNDS = 60 };
    static const char *const cn[] = { "directory.share_mode", "directory.delete_on_close", "directory.RemoveDirectory", "file_unbuffered_write.share_mode", "file_unbuffered_write.delete_on_close",
        "file_oplock.share_mode", "file_oplock.delete_on_close", "file_waiting_lock.own_locks", "file_waiting_lock.share_mode", "file_waiting_lock.the_awaited_range" };
    int c, i;
    (void)arg;
    g_big = VirtualAlloc(NULL, 8 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (c = 0; c < 10; c++) {
        int bad = 0, notpending = 0, later = 0, never = 0;
        DWORD e1 = 0;
        if (!CASE("%s", cn[c])) continue;
        for (i = 0; i < ROUNDS; i++) {
            static OVERLAPPED ov, o2, o3;        /* they outlive the closed handle */
            static BYTE nb[4096];
            WCHAR p[MAX_PATH], nm[32];
            HANDLE h, h1 = NULL, x;
            DWORD n, e, pend, e_now = 0;
            int ok = 0, try_;
            _snwprintf(nm, 32, L"cl%d_%d", c, i);
            path_in(p, nm);
            memset(&ov, 0, sizeof ov); memset(&o2, 0, sizeof o2); memset(&o3, 0, sizeof o3);
            if (c < 3) {
                CreateDirectoryW(p, NULL);
                h = op(p, FILE_LIST_DIRECTORY | DELETE, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED | (c == 1 ? FILE_FLAG_DELETE_ON_CLOSE : 0));
                pend = ReadDirectoryChangesW(h, nb, sizeof nb, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
            } else if (c < 5) {
                h = op(p, GENERIC_READ | GENERIC_WRITE | DELETE, 0, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING | (c == 4 ? FILE_FLAG_DELETE_ON_CLOSE : 0));
                pend = !WriteFile(h, g_big, 8 << 20, NULL, &ov) && GetLastError() == ERROR_IO_PENDING;
            } else if (c < 7) {
                h = op(p, GENERIC_READ | GENERIC_WRITE | DELETE, 0, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | (c == 6 ? FILE_FLAG_DELETE_ON_CLOSE : 0));
                pend = !DeviceIoControl(h, FSCTL_REQUEST_BATCH_OPLOCK, NULL, 0, NULL, 0, &n, &ov) && GetLastError() == ERROR_IO_PENDING;
            } else {
                mkc(p, 1000);
                h1 = op(p, GENERIC_READ, 7, OPEN_EXISTING, 0);
                LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &o2);        /* the range the other waits for */
                h = op(p, GENERIC_READ | GENERIC_WRITE, 7, OPEN_EXISTING, FILE_FLAG_OVERLAPPED);
                o3.Offset = 100;
                LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &o3);
                pend = !LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &ov) && GetLastError() == ERROR_IO_PENDING;
            }
            if (!pend) notpending++;
            CloseHandle(h);
            for (try_ = 0; try_ < 40 && !ok; try_++) {
                if (try_) Sleep(5);
                SetLastError(0);
                switch (c) {
                case 0: x = op(p, FILE_LIST_DIRECTORY, 0, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS); ok = x != INVALID_HANDLE_VALUE; e = GetLastError(); if (ok) CloseHandle(x); break;
                case 1: case 4: case 6: ok = GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND; e = GetLastError(); break;
                case 2: ok = RemoveDirectoryW(p); e = GetLastError(); break;
                case 3: case 5: x = op(p, GENERIC_READ, 0, OPEN_EXISTING, 0); ok = x != INVALID_HANDLE_VALUE; e = GetLastError(); if (ok) CloseHandle(x); break;
                case 7: { OVERLAPPED t; memset(&t, 0, sizeof t); t.Offset = 100; ok = LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &t); e = GetLastError(); break; }
                case 8: x = op(p, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, 0); ok = x != INVALID_HANDLE_VALUE; e = GetLastError(); if (ok) CloseHandle(x); break;
                default: { OVERLAPPED t; memset(&t, 0, sizeof t); if (!try_) UnlockFileEx(h1, 0, 10, 0, &t); ok = LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &t); e = GetLastError(); break; }
                }
                if (!try_ && !ok) { bad++; e_now = e; }
            }
            if (e_now) e1 = e_now;
            if (ok && try_ > 1) later++;
            if (!ok) never++;
            if (h1) CloseHandle(h1);
            DeleteFileW(p); RemoveDirectoryW(p);
        }
        g_ret = bad; g_err = bad ? e1 : SEED;
        ROW("rounds=%d not_at_once=%d later=%d never=%d request_was_not_pending=%d", i, bad, later, never, notpending);
    }
}

/* ==== the other end or the own handle goes away ==== */
typedef struct { HANDLE h; int what; LONGLONG ret; DWORD err, n; volatile LONG done; OVERLAPPED ov; } Job;
static DWORD WINAPI worker(void *q)
{
    Job *j = q;
    SetLastError(SEED);
    switch (j->what) {
    case 0: j->ret = WriteFile(j->h, g_big, 1 << 20, &j->n, NULL); break;
    case 1: j->ret = ReadFile(j->h, g_big, 100, &j->n, NULL); break;
    case 2: j->ret = LockFileEx(j->h, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &j->ov); break;
    case 3: j->ret = LockFile(j->h, 0, 0, 10, 0); break;
    case 4: j->ret = ConnectNamedPipe(j->h, NULL); break;
    case 5: j->ret = ReadDirectoryChangesW(j->h, g_big, 4096, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, &j->n, NULL, NULL); break;
    }
    j->err = GetLastError();
    InterlockedExchange(&j->done, 1);
    return 0;
}
/* the closing call in a thread of its own: it may wait for the running request */
typedef struct { HANDLE h, t; int w; volatile LONG ret; } Closer;
static DWORD WINAPI closer(void *q)
{
    Closer *c = q;
    c->ret = c->w <= 1 ? CloseHandle(c->h) : c->w == 2 ? DisconnectNamedPipe(c->h) : c->w == 3 ? CancelIoEx(c->h, NULL) : CancelSynchronousIo(c->t);
    return 0;
}
static HANDLE do_close(Closer *c, HANDLE h, HANDLE t, int w) { c->h = h; c->t = t; c->w = w; c->ret = -1; return CreateThread(NULL, 0, closer, c, 0, NULL); }
static void grp_broken(int arg)
{
    static const char *const kn[] = { "CreatePipe", "named_byte", "named_message" }, *const wn[] = { "other_end_closed", "own_handle_closed", "DisconnectNamedPipe", "CancelIoEx", "CancelSynchronousIo" };
    int k, w, o, dir;
    static int serial;
    (void)arg;
    if (!g_big) g_big = VirtualAlloc(NULL, 8 << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (dir = 0; dir < 2; dir++) for (k = 0; k < 3; k++) for (o = 0; o < 2; o++) for (w = 0; w < 5; w++) {       /* dir 0 write, 1 read; o 0 blocking, 1 overlapped */
        HANDLE a = NULL, b = NULL, t = NULL;        /* a: the side that works (the server for named pipes), b the other */
        WCHAR pn[80];
        Job *j;
        BOOL c_ret = -1;
        if (k == 0 && (o || w == 2)) continue;
        if (!CASE("%s.%s.%s.%s", dir ? "read" : "write", kn[k], o ? "overlapped" : "blocking", wn[w])) continue;
        if (o && w == 4) { SKIPROW("only_for_blocking_calls"); continue; }
        j = calloc(1, sizeof *j);       /* a call that never ends keeps it */
        if (k == 0) { if (dir) CreatePipe(&a, &b, NULL, 4096); else CreatePipe(&b, &a, NULL, 4096); }
        else {
            _snwprintf(pn, 80, L"\\\\.\\pipe\\q1440b_%lu_%d", GetCurrentProcessId(), ++serial);
            a = CreateNamedPipeW(pn, PIPE_ACCESS_DUPLEX | (o ? FILE_FLAG_OVERLAPPED : 0), k == 2 ? PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE : 0, 1, 4096, 4096, 0, NULL);
            b = op(pn, GENERIC_READ | GENERIC_WRITE, 0, OPEN_EXISTING, 0);
        }
        j->h = a; j->what = dir;
        if (!o) { t = CreateThread(NULL, 0, worker, j, 0, NULL); Sleep(60); }
        else {
            j->ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            SetLastError(SEED);
            j->ret = dir ? ReadFile(a, g_big, 100, NULL, &j->ov) : WriteFile(a, g_big, 1 << 20, NULL, &j->ov);
            j->err = GetLastError();
        }
        {
            int before = o ? j->err != ERROR_IO_PENDING : j->done;
            HANDLE cl = w == 0 ? b : a;
            Closer *cr = calloc(1, sizeof *cr);
            HANDLE ct = do_close(cr, cl, t, w);
            int c_ms = WaitForSingleObject(ct, 500) != 0;
            DWORD gone;
            c_ret = cr->ret;
            if (!o) {
                gone = WaitForSingleObject(t, 700);
                g_ret = j->done ? j->ret : -99; g_err = j->done ? j->err : SEED;
                ROW("ended_before=%d ends=%d transferred=%lu the_close=%d close_waits=%d", before, gone == 0, j->done ? j->n : 0, c_ret, c_ms);
                if (gone) CancelSynchronousIo(t);
            } else {
                DWORD n = 0, ge = 0;
                BOOL gr = 0;
                gone = WaitForSingleObject(j->ov.hEvent, 700);
                if (w != 1 && !gone) { SetLastError(SEED); gr = GetOverlappedResult(a, &j->ov, &n, FALSE); ge = GetLastError(); }
                g_ret = j->ret; g_err = j->err;
                ROW("ends=%d internal=%08lX internal_high=%lu result=%d/%ld the_close=%d", gone == 0, (unsigned long)j->ov.Internal, (unsigned long)j->ov.InternalHigh, gr, ge == SEED ? 0L : (long)ge, c_ret);
            }
            if (w != 0) CloseHandle(b);
            WaitForSingleObject(ct, 500);
            if (w != 1 && !c_ms) CloseHandle(a);
        }
    }
    for (k = 2; k < 6; k++) for (w = 0; w < 3; w++) {       /* locks, ConnectNamedPipe and ReadDirectoryChangesW on a synchronous handle; the own handle is closed */
        static const char *const ln[] = { "LockFileEx", "LockFile", "ConnectNamedPipe", "ReadDirectoryChangesW" }, *const vn[] = { "own_handle_closed", "CancelIoEx", "CancelSynchronousIo" };
        WCHAR p[MAX_PATH];
        HANDLE h1 = NULL, h, t;
        OVERLAPPED z;
        Job *j;
        BOOL c;
        DWORD gone, e_free = 0;
        int ms;
        Closer *cr = calloc(1, sizeof *cr);
        HANDLE ct;
        BOOL free_ = -1;
        if (!CASE("%s.%s", ln[k - 2], vn[w])) continue;
        memset(&z, 0, sizeof z);
        j = calloc(1, sizeof *j);
        j->what = k;
        if (k <= 3) { mkc(path_in(p, L"lk.bin"), 100); h1 = op(p, GENERIC_READ, 7, OPEN_EXISTING, 0); LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK, 0, 10, 0, &z); }
        if (k == 3) { SKIPROW("LockFile_does_not_wait"); CloseHandle(h1); continue; }
        if (k == 4) { _snwprintf(p, MAX_PATH, L"\\\\.\\pipe\\q1440c_%lu_%d", GetCurrentProcessId(), ++serial); h = CreateNamedPipeW(p, PIPE_ACCESS_DUPLEX, 0, 1, 4096, 4096, 0, NULL); }
        else if (k == 5) h = op(g_dir, FILE_LIST_DIRECTORY, 7, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS);
        else h = op(p, GENERIC_READ | GENERIC_WRITE, 7, OPEN_EXISTING, 0);
        j->h = h;
        t = CreateThread(NULL, 0, worker, j, 0, NULL);
        Sleep(60);
        ct = do_close(cr, h, t, w ? w + 2 : 0);
        ms = WaitForSingleObject(ct, 500) != 0;
        c = cr->ret;
        gone = WaitForSingleObject(t, 700);
        if (k == 2) {       /* the first owner gives the range back: does the closed handle get it after all? */
            UnlockFileEx(h1, 0, 10, 0, &z);
            Sleep(50);
            SetLastError(0);
            free_ = LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 10, 0, &z);
            e_free = free_ ? 0 : GetLastError();
            CloseHandle(h1);
        }
        g_ret = gone ? -99 : j->ret; g_err = gone ? SEED : j->err;
        ROW("ends=%d the_close=%d close_waits=%d range_free_afterwards=%d/%lu", gone == 0, c, ms, free_, e_free);
        if (gone) CancelSynchronousIo(t);
        if (w) CloseHandle(h);
    }
}

static void grp_extend(int arg)
{
    typedef NTS (WINAPI *cs_t)(HANDLE *, DWORD, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    typedef NTS (WINAPI *es_t)(HANDLE, LARGE_INTEGER *);
    static const LONGLONG z[] = { 1 << 20, 1LL << 40, (1LL << 44) - 65536, 1LL << 44, 1LL << 50, 1LL << 60, -1 };
    static const char *const zn[] = { "1M", "1T", "16T-64K", "16T", "1P", "1E", "minus1" };
    static const int len[] = { 240, 247, 248, 255, 256, 299 };
    WCHAR p[MAX_PATH], n[320];
    int i, f;
    (void)arg;
    for (i = 0; i < 7; i++) if (CASE("NtExtendSection.%s", zn[i])) {
        HANDLE h, s = NULL;
        LARGE_INTEGER v;
        mkc(path_in(p, L"ext.bin"), 5000);
        h = op(p, GENERIC_READ | GENERIC_WRITE, 7, OPEN_EXISTING, 0);
        ((cs_t)GET(g_nt, "NtCreateSection"))(&s, 0xF001F, NULL, NULL, PAGE_READWRITE, SEC_COMMIT, h);
        v.QuadPart = z[i];
        CALL(((es_t)GET(g_nt, "NtExtendSection"))(s, &v));
        ROWST("size_out=%llX file=%lld", (unsigned long long)v.QuadPart, size_of(p));
        CloseHandle(s); CloseHandle(h);
    }
    for (i = 0; i < 6; i++) for (f = 0; f < 6; f++) {        /* a relative name with this many characters, no prefix */
        static const char *const fn[] = { "CreateDirectoryW", "CreateDirectoryA", "CreateFileW", "DeleteFileW", "GetFileAttributesW", "RemoveDirectoryW" };
        char a[320];
        int k;
        HANDLE h;
        if (!CASE("long_relative_name.%d.%s", len[i], fn[f])) continue;
        SetCurrentDirectoryW(g_dir);
        for (k = 0; k < len[i]; k++) { n[k] = L'n'; a[k] = 'n'; }
        n[k] = 0; a[k] = 0;
        switch (f) {
        case 0: CALL(CreateDirectoryW(n, NULL)); break;
        case 1: CALL(CreateDirectoryA(a, NULL)); break;
        case 2: CALL((h = op(n, GENERIC_WRITE, 7, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE)) != INVALID_HANDLE_VALUE); if (g_ret) CloseHandle(h); break;
        case 3: CALL(DeleteFileW(n)); break;
        case 4: CALL(GetFileAttributesW(n) != INVALID_FILE_ATTRIBUTES); break;
        case 5: CALL(RemoveDirectoryW(n)); break;
        }
        ROW(NULL);
        RemoveDirectoryW(n);
        SetCurrentDirectoryW(L"C:\\");
    }
}

static const Group groups[] = {
    { "file_env", grp_env, 0, 0, 10000 },
    { "mapped.same_process", grp_mapped, 0, 0, 10000 },
    { "mapped.other_process", grp_mapped, 1, 0, 30000 },
    { "create", grp_create, 0, 0, 10000 },
    { "devnames", grp_devnames, 0, 0, 15000 },
    { "closing", grp_closing, 0, 0, 25000 },
    { "broken", grp_broken, 0, 0, 40000 },
    { "extend", grp_extend, 0, 0, 10000 },
};

int main(int argc, char **argv)
{
    if (argc == 6 && !strcmp(argv[1], "hold")) return hold_child(argc, argv);

    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440file");
}
