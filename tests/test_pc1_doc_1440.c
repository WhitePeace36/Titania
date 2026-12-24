/* PC-1, SHR-R5, DELR-3, MPV-1/2/4/8, MPW-1..4, MPY-1..5: DELETE_ON_CLOSE & per-name delete state (src/share.cpp, src/spawn.cpp).
 * argv: ends       PC-1 (return/ExitProcess/TerminateProcess/crash/kill, file+dir+written, second handle, moved+reused name,
 *                  non-empty dir), SHR-R5 (inherited handle, parent closes first, child ends without closing), DELR-3 (inherited
 *                  and DuplicateHandle with DELETE_ON_CLOSE and Ex 3 POSIX delete, both close orders and take-back).
 *       names      Windows 11 26100 KU two-names rules (MPV-1/2/4/8, MPW-1..4, MPY-4 CreateHardLink, FALSE/Ex0/Ex8/Ex9).
 *       linux ...  helper subcommands driven by tests/pc1_doc_linux.sh (unseen SIGKILL + MPY-1..5 native mv/ln/rm/write/SIGSTOP).
 *       child ...  peer process for ends and names. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "linux_id.h"

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA;
typedef LONG (WINAPI *pNtQueryAttributesFile)(OA *, void *);
typedef LONG (WINAPI *pNtDeleteFile)(OA *);
static pNtQueryAttributesFile g_nt_qattr;
static pNtDeleteFile g_nt_del;

static LONG nt_path_call(const WCHAR *winpath, int is_del)
{
    WCHAR nt[MAX_PATH + 16];
    swprintf(nt, MAX_PATH + 16, L"\\??\\%ls", winpath);
    USTR us = { (USHORT)(wcslen(nt) * 2), (USHORT)((wcslen(nt) + 1) * 2), nt };
    OA oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    unsigned char buf[64] = { 0 };
    return is_del ? g_nt_del(&oa) : g_nt_qattr(&oa, buf);
}

static int g_fail;
#define CHECK(cond, fmt, ...) do { const int ok_ = !!(cond); const DWORD gle_ = GetLastError(); if (!ok_ && g_fail++ < 40) \
    fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)gle_); } while (0)

static WCHAR g_dir[MAX_PATH], g_self[MAX_PATH];
static HANDLE g_up, g_go;

static const WCHAR *in_dir(WCHAR *p, const WCHAR *n) { swprintf(p, MAX_PATH, L"%ls\\%ls", g_dir, n); return p; }
static BOOL put_text(const WCHAR *p, const char *s)
{
    DWORD w = 0, len = (DWORD)strlen(s);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    BOOL ok = h != INVALID_HANDLE_VALUE && WriteFile(h, s, len, &w, NULL) && w == len;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    return ok;
}
static BOOL put(const WCHAR *p) { return put_text(p, "data1234"); }
static int there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
static int on_disk(const WCHAR *p) { return there(p) || GetLastError() == ERROR_ACCESS_DENIED; }
static DWORD try_open(const WCHAR *p)
{
    HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError();
    CloseHandle(h);
    return 0;
}
static HANDLE open_f(const WCHAR *p, DWORD flags, BOOL inh)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, inh };
    return CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, &sa, OPEN_EXISTING, flags, NULL);
}
static BOOL set_disp(HANDLE h, BOOLEAN del)
{
    return SetFileInformationByHandle(h, FileDispositionInfo, &del, sizeof del);
}
static BOOL set_disp_ex(HANDLE h, DWORD flags)
{
    return SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21 /* FileDispositionInfoEx */, &flags, sizeof flags);
}
static void events(DWORD pid)
{
    WCHAR n[64];
    swprintf(n, 64, L"Local\\tt_pc1_up_%lu", pid); g_up = CreateEventW(NULL, FALSE, FALSE, n);
    swprintf(n, 64, L"Local\\tt_pc1_go_%lu", pid); g_go = CreateEventW(NULL, FALSE, FALSE, n);
}
static HANDLE start_child(const WCHAR *args, BOOL inh)
{
    WCHAR cmd[3 * MAX_PATH];
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    swprintf(cmd, 3 * MAX_PATH, L"\"%ls\" child %lu %ls", g_self, GetCurrentProcessId(), args);
    if (!CreateProcessW(g_self, cmd, NULL, NULL, inh, 0, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static BOOL came(HANDLE proc)
{
    HANDLE h[2] = { g_up, proc };
    return WaitForMultipleObjects(2, h, FALSE, 15000) == WAIT_OBJECT_0;
}
static DWORD finish_proc(HANDLE proc)
{
    DWORD code = 0xDEAD;
    CHECK(WaitForSingleObject(proc, 15000) == WAIT_OBJECT_0 && GetExitCodeProcess(proc, &code), "child did not finish");
    ResetEvent(g_go);
    CloseHandle(proc);
    return code;
}

enum { W_RETURN, W_EXIT, W_TERM_SELF, W_CRASH, W_KILL, W_COUNT };
static const char *const W_NAME[W_COUNT] = { "return", "ExitProcess", "TerminateProcess(self)", "crash", "TerminateProcess" };

static DWORD end_way(int way)
{
    if (way == W_EXIT) ExitProcess(7);
    if (way == W_TERM_SELF) TerminateProcess(GetCurrentProcess(), 7);
    if (way == W_CRASH) { SetErrorMode(3); *(volatile int *)16 = 0; }
    if (way == W_KILL) Sleep(20000);
    return 7;
}
static void run_end(HANDLE c, int way)
{
    if (way == W_KILL) TerminateProcess(c, 7);
    DWORD code = finish_proc(c);
    CHECK(code == (way == W_CRASH ? 0xC0000005u : 7u), "%s: exit %#lx", W_NAME[way], (unsigned long)code);
}

/* ---- Part 1: ends (PC-1, SHR-R5, DELR-3) ---- */
static void part_ends(void)
{
    WCHAR p[MAX_PATH], q[MAX_PATH], args[2 * MAX_PATH];
    /* PC-1: all 5 exit ways x (file, dir, written file) */
    for (int way = 0; way < W_COUNT; way++) {
        for (int kind = 0; kind < 3; kind++) { /* 0=file, 1=dir, 2=written file */
            swprintf(q, MAX_PATH, L"e_%d_%d", way, kind);
            in_dir(p, q);
            CHECK(kind == 1 ? CreateDirectoryW(p, NULL) : put(p), "make %ls", p);
            swprintf(args, 2 * MAX_PATH, L"hold %d %d \"%ls\"", way, kind, p);
            HANDLE c = start_child(args, FALSE);
            CHECK(c && came(c), "PC-1 %s kind %d start", W_NAME[way], kind);
            CHECK(there(p), "PC-1 %s kind %d gone too early", W_NAME[way], kind);
            SetEvent(g_go);
            run_end(c, way);
            CHECK(!there(p), "PC-1 %s kind %d stayed on disk", W_NAME[way], kind);
        }
    }

    /* PC-1: second handle in parent holds file until closed; moved file + reused name; non-empty dir */
    for (int i = 0; i < 2; i++) {
        int way = i ? W_KILL : W_RETURN;
        swprintf(q, MAX_PATH, L"second_%d", i); in_dir(p, q);
        CHECK(put(p), "put %ls", p);
        HANDLE h = open_f(p, 0, FALSE);
        CHECK(h != INVALID_HANDLE_VALUE, "open second");
        swprintf(args, 2 * MAX_PATH, L"hold %d 0 \"%ls\"", way, p);
        HANDLE c = start_child(args, FALSE);
        CHECK(c && came(c), "second %s", W_NAME[way]);
        SetEvent(g_go);
        run_end(c, way);
        CHECK(on_disk(p), "second %s: deleted under open handle", W_NAME[way]);
        CHECK(try_open(p) == ERROR_ACCESS_DENIED, "second %s: expected 5 on pending", W_NAME[way]);
        CloseHandle(h);
        CHECK(!there(p), "second %s: stayed after last close", W_NAME[way]);

        /* Moved file + reused original name: moved goes, new original stays */
        swprintf(q, MAX_PATH, L"orig_%d", i); in_dir(p, q);
        swprintf(args, MAX_PATH, L"moved_%d", i); in_dir(q, args);
        CHECK(put(p), "put orig");
        swprintf(args, 2 * MAX_PATH, L"hold %d 0 \"%ls\"", way, p);
        c = start_child(args, FALSE);
        CHECK(c && came(c), "moved %s", W_NAME[way]);
        CHECK(MoveFileW(p, q), "MoveFile");
        CHECK(put_text(p, "reused"), "recreate orig");
        SetEvent(g_go);
        run_end(c, way);
        CHECK(there(p), "reused %s: new file under old name deleted!", W_NAME[way]);
        CHECK(!there(q), "moved %s: renamed DOC file stayed", W_NAME[way]);
        DeleteFileW(p);
    }

    /* Non-empty directory with DELETE_ON_CLOSE stays */
    in_dir(p, L"nonempty_dir");
    swprintf(q, MAX_PATH, L"%ls\\inside", p);
    CHECK(CreateDirectoryW(p, NULL) && put(q), "nonempty dir");
    swprintf(args, 2 * MAX_PATH, L"hold %d 1 \"%ls\"", W_KILL, p);
    {
        HANDLE c = start_child(args, FALSE);
        CHECK(c && came(c), "nonempty dir start");
        SetEvent(g_go);
        run_end(c, W_KILL);
        CHECK(there(p) && there(q), "nonempty dir or child deleted");
        DeleteFileW(q); RemoveDirectoryW(p);
    }

    /* SHR-R5: inherited DELETE_ON_CLOSE, parent closes immediately, child ends without closing (return + kill, incl. child write) */
    for (int i = 0; i < 3; i++) {
        int way = i == 0 ? W_RETURN : W_KILL;
        int do_wr = i == 2 ? 1 : 0;
        swprintf(q, MAX_PATH, L"shrr5_%d", i); in_dir(p, q);
        CHECK(put(p), "put shrr5");
        HANDLE h = open_f(p, FILE_FLAG_DELETE_ON_CLOSE, TRUE);
        CHECK(h != INVALID_HANDLE_VALUE, "open shrr5");
        swprintf(args, 2 * MAX_PATH, L"inh_end %d %lu %d", way, (unsigned long)(ULONG_PTR)h, do_wr);
        HANDLE c = start_child(args, TRUE);
        CloseHandle(h); /* parent closes immediately before child runs */
        CHECK(c && came(c), "SHR-R5 %d child alive & read", i);
        CHECK(there(p), "SHR-R5 %d: parent close deleted file under child!", i);
        SetEvent(g_go);
        run_end(c, way);
        CHECK(!there(p), "SHR-R5 %d: file stayed after child ended", i);
    }

    /* DELR-3: inherited & DuplicateHandle with DELETE_ON_CLOSE and POSIX Ex(3), both close orders + take-back + late Ex(3) */
    for (int mode = 0; mode < 4; mode++) {
        /* 0: inh DOC, 1: dup DOC, 2: inh POSIX, 3: inh late POSIX (MPF-3) */
        for (int ord = 0; ord < 3; ord++) {
            /* 0: parent closes first, 1: child closes first, 2: child takes back */
            swprintf(q, MAX_PATH, L"delr3_%d_%d", mode, ord); in_dir(p, q);
            CHECK(put(p), "put delr3");
            HANDLE h = open_f(p, mode < 2 ? FILE_FLAG_DELETE_ON_CLOSE : 0, mode != 1);
            CHECK(h != INVALID_HANDLE_VALUE, "open delr3");
            if (mode == 2) CHECK(set_disp_ex(h, 3), "set Ex 3 before inherit");
            HANDLE c;
            if (mode == 1) {
                c = start_child(L"dup_peer", FALSE);
                CHECK(c && came(c), "dup peer up");
                HANDLE dh = NULL;
                CHECK(DuplicateHandle(GetCurrentProcess(), h, c, &dh, 0, FALSE, DUPLICATE_SAME_ACCESS), "DupHandle");
                WCHAR m[MAX_PATH];
                swprintf(m, MAX_PATH, L"%ls\\dup_h_%d_%d", g_dir, mode, ord);
                char buf[32]; sprintf(buf, "%lu %d", (unsigned long)(ULONG_PTR)dh, ord);
                put_text(m, buf);
                SetEvent(g_go);
            } else {
                swprintf(args, 2 * MAX_PATH, L"delr3 %d %d %lu", mode, ord, (unsigned long)(ULONG_PTR)h);
                c = start_child(args, TRUE);
                CHECK(c && came(c), "delr3 %d %d child up", mode, ord);
            }
            if (mode == 3) CHECK(set_disp_ex(h, 3), "set late Ex 3");
            if (mode == 1) CHECK(came(c), "dup child got handle");
            if (ord == 0) {
                CloseHandle(h);
                if (mode < 2) CHECK(there(p), "DELR-3 mode %d parent-first: not plain before child closed!", mode);
                else CHECK(!there(p) && GetLastError() == ERROR_ACCESS_DENIED, "DELR-3 mode %d parent-first: expected delete-pending (5) before child closed!", mode);
                SetEvent(g_go);
                CHECK(came(c), "DELR-3 mode %d child closed", mode);
                CHECK(!on_disk(p), "DELR-3 mode %d parent-first: stayed after child closed", mode);
            } else if (ord == 1) {
                SetEvent(g_go);
                CHECK(came(c), "DELR-3 mode %d child closed first", mode);
                if (mode < 2) CHECK(there(p), "DELR-3 mode %d child-first: not plain before parent closed!", mode);
                else CHECK(!there(p) && GetLastError() == ERROR_ACCESS_DENIED, "DELR-3 mode %d child-first: expected delete-pending (5) before parent closed!", mode);
                CloseHandle(h);
                CHECK(!on_disk(p), "DELR-3 mode %d child-first: stayed after parent closed", mode);
            } else {
                SetEvent(g_go);
                CHECK(came(c), "DELR-3 mode %d child took back & closed", mode);
                CHECK(there(p), "DELR-3 mode %d take-back: deleted after child close", mode);
                CloseHandle(h);
                CHECK(there(p), "DELR-3 mode %d take-back: deleted after parent close", mode);
                DeleteFileW(p);
            }
            SetEvent(g_go);
            CHECK(finish_proc(c) == 0, "DELR-3 mode %d ord %d exit", mode, ord);
        }
    }
}

/* ---- Part 2: names (KU two-names rules: MPV-1/2/4/8, MPW-1..4, MPY-4 CreateHardLink) ---- */
static void make_pair(const WCHAR *tag, WCHAR *u, WCHAR *t)
{
    WCHAR n[64];
    swprintf(n, 64, L"%ls_u", tag); in_dir(u, n);
    swprintf(n, 64, L"%ls_t", tag); in_dir(t, n);
    CHECK(put(u) && CreateHardLinkW(t, u, NULL), "pair %ls", tag);
}

static void part_names(void)
{
    WCHAR u[MAX_PATH], t[MAX_PATH], u2[MAX_PATH], t2[MAX_PATH], args[3 * MAX_PATH];

    /* KU Rule 5: FALSE, Ex 0, Ex 9 do NOT take back DELETE_ON_CLOSE; Ex 8 DOES */
    for (int op = 0; op < 4; op++) {
        WCHAR tag[32]; swprintf(tag, 32, L"tb_%d", op);
        make_pair(tag, u, t);
        HANDLE h = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        CHECK(h != INVALID_HANDLE_VALUE, "tb open");
        if (op == 0) CHECK(set_disp(h, FALSE), "FALSE");
        else if (op == 1) CHECK(set_disp_ex(h, 0), "Ex 0");
        else if (op == 2) CHECK(set_disp_ex(h, 9), "Ex 9");
        else CHECK(set_disp_ex(h, 8), "Ex 8");
        CloseHandle(h);
        int expect_u = (op == 3);
        CHECK(there(u) == expect_u && there(t) == 1, "KU takeback op %d: u=%d(want %d) t=%d", op, there(u), expect_u, there(t));
        DeleteFileW(u); DeleteFileW(t);
    }

    /* MPV-4: FileDispositionInfo TRUE on u, t open in another process -> u goes on c1, t stays! */
    make_pair(L"mpv4a", u, t);
    {
        HANDLE h1 = open_f(u, 0, FALSE);
        swprintf(args, 3 * MAX_PATH, L"open_wait 0 \"%ls\"", t);
        HANDLE c = start_child(args, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE && c && came(c), "MPV-4a setup");
        CHECK(set_disp(h1, TRUE), "MPV-4a set TRUE");
        CHECK(try_open(u) == ERROR_ACCESS_DENIED, "MPV-4a u should be 5");
        CHECK(try_open(t) == 0, "MPV-4a t should be openable");
        CloseHandle(h1);
        CHECK(!there(u) && there(t), "MPV-4a after c1: u=%d t=%d", there(u), there(t));
        SetEvent(g_go);
        CHECK(finish_proc(c) == 0, "MPV-4a child");
        CHECK(!there(u) && there(t), "MPV-4a end: u=%d t=%d", there(u), there(t));
        DeleteFileW(t);
    }

    /* MPV-4 + MPV-2: 1=uD 2=u 3=t (in child) -> c1 makes u(5) and T openable; f3 on t does nothing; c2 deletes u, t stays! */
    make_pair(L"mpv2", u, t);
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        HANDLE h2 = open_f(u, 0, FALSE);
        swprintf(args, 3 * MAX_PATH, L"open_false \"%ls\"", t);
        HANDLE c = start_child(args, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE && c && came(c), "MPV-2 setup");
        CloseHandle(h1);
        CHECK(on_disk(u) && try_open(u) == ERROR_ACCESS_DENIED, "MPV-2 u should be pending 5");
        CHECK(try_open(t) == 0, "MPV-2 t should be openable");
        SetEvent(g_go); /* child calls FileDispositionInfo(FALSE) on t */
        CHECK(came(c), "MPV-2 child FALSE on t");
        CHECK(try_open(u) == ERROR_ACCESS_DENIED, "MPV-2 FALSE on t cleared u!");
        CloseHandle(h2);
        CHECK(!there(u) && there(t), "MPV-2 after c2: u=%d t=%d", there(u), there(t));
        SetEvent(g_go);
        CHECK(finish_proc(c) == 0, "MPV-2 child");
        CHECK(!there(u) && there(t), "MPV-2 end: u=%d t=%d", there(u), there(t));
        DeleteFileW(t);
    }

    /* MPW-1: 1=uD 2=u 3=t 5=tD c1 f2 c2 c3 c5 -> u stays, t goes! */
    make_pair(L"mpw1", u, t);
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        HANDLE h2 = open_f(u, 0, FALSE);
        HANDLE h3 = open_f(t, 0, FALSE);
        swprintf(args, 3 * MAX_PATH, L"open_wait 1 \"%ls\"", t);
        HANDLE c = start_child(args, FALSE);
        CHECK(c && came(c), "MPW-1 setup");
        CloseHandle(h1);
        CHECK(try_open(u) == ERROR_ACCESS_DENIED && try_open(t) == 0, "MPW-1 after c1");
        CHECK(set_disp(h2, FALSE), "MPW-1 f2");
        CHECK(try_open(u) == 0, "MPW-1 after f2 u openable");
        CloseHandle(h2);
        CHECK(there(u) && there(t), "MPW-1 after c2");
        CloseHandle(h3);
        SetEvent(g_go);
        CHECK(finish_proc(c) == 0, "MPW-1 child");
        CHECK(there(u) && !there(t), "MPW-1 end: u=%d t=%d", there(u), there(t));
        DeleteFileW(u);
    }

    /* MPW-2: 1=uD 5=tD Dt 81 c1 (return + kill) -> u stays! */
    for (int i = 0; i < 2; i++) {
        int way = i ? W_KILL : W_RETURN;
        WCHAR tag[32]; swprintf(tag, 32, L"mpw2_%d", i);
        make_pair(tag, u, t);
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        swprintf(args, 3 * MAX_PATH, L"hold %d 0 \"%ls\"", way, t);
        HANDLE c = start_child(args, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE && c && came(c), "MPW-2 %d setup", i);
        CHECK(DeleteFileW(t) && !there(t), "MPW-2 %d Dt", i);
        CHECK(set_disp_ex(h1, 8), "MPW-2 %d Ex 8", i);
        CloseHandle(h1);
        SetEvent(g_go);
        run_end(c, way);
        CHECK(there(u) && !there(t), "MPW-2 %d end: u=%d t=%d", i, there(u), there(t));
        DeleteFileW(u);
    }

    /* MPW-3: 1=uD 5=tD 3=t c5 81 c1 c3 -> u stays, t goes! */
    make_pair(L"mpw3", u, t);
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        HANDLE h3 = open_f(t, 0, FALSE);
        swprintf(args, 3 * MAX_PATH, L"open_wait 1 \"%ls\"", t);
        HANDLE c = start_child(args, FALSE);
        CHECK(c && came(c), "MPW-3 setup");
        SetEvent(g_go);
        CHECK(finish_proc(c) == 0, "MPW-3 child c5");
        CHECK(try_open(t) == ERROR_ACCESS_DENIED && try_open(u) == 0, "MPW-3 after c5");
        CHECK(set_disp_ex(h1, 8), "MPW-3 Ex 8");
        CloseHandle(h1);
        CHECK(there(u) && on_disk(t), "MPW-3 after c1: u=%d t_on=%d", there(u), on_disk(t));
        CloseHandle(h3);
        CHECK(there(u) && !there(t), "MPW-3 end: u=%d t=%d", there(u), there(t));
        DeleteFileW(u);
    }

    /* MPW-4: 1=uD 1~5 85 c5 6=tD c6 c1 -> u stays, t goes! */
    make_pair(L"mpw4", u, t);
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, TRUE);
        swprintf(args, 3 * MAX_PATH, L"mpw4 %lu \"%ls\"", (unsigned long)(ULONG_PTR)h1, t);
        HANDLE c = start_child(args, TRUE);
        CHECK(h1 != INVALID_HANDLE_VALUE && c && came(c), "MPW-4 setup");
        SetEvent(g_go);
        CHECK(finish_proc(c) == 0, "MPW-4 child");
        CHECK(there(u) && !there(t), "MPW-4 after child: u=%d t=%d", there(u), there(t));
        CloseHandle(h1);
        CHECK(there(u) && !there(t), "MPW-4 end: u=%d t=%d", there(u), there(t));
        DeleteFileW(u);
    }

    /* MPV-1 + MPV-8: 5=uD Mt (kill/return) -> u goes, t2 stays; 5=uD Mu (kill/return) -> u2 goes, t stays */
    for (int i = 0; i < 2; i++) {
        int way = i ? W_KILL : W_RETURN;
        WCHAR tag[32]; swprintf(tag, 32, L"mpv1t_%d", i);
        make_pair(tag, u, t);
        swprintf(args, MAX_PATH, L"mpv1t_%d_t2", i); in_dir(t2, args);
        swprintf(args, 3 * MAX_PATH, L"hold %d 0 \"%ls\"", way, u);
        HANDLE c = start_child(args, FALSE);
        CHECK(c && came(c), "MPV-1 Mt %d", i);
        CHECK(MoveFileW(t, t2), "MoveFile t->t2");
        SetEvent(g_go);
        run_end(c, way);
        CHECK(!there(u) && !there(t) && there(t2), "MPV-1 Mt %d: u=%d t=%d t2=%d", i, there(u), there(t), there(t2));
        DeleteFileW(t2);

        swprintf(tag, 32, L"mpv1u_%d", i);
        make_pair(tag, u, t);
        swprintf(args, MAX_PATH, L"mpv1u_%d_u2", i); in_dir(u2, args);
        swprintf(args, 3 * MAX_PATH, L"hold %d 0 \"%ls\"", way, u);
        c = start_child(args, FALSE);
        CHECK(c && came(c), "MPV-1 Mu %d", i);
        CHECK(MoveFileW(u, u2), "MoveFile u->u2");
        SetEvent(g_go);
        run_end(c, way);
        CHECK(!there(u) && !there(u2) && there(t), "MPV-1 Mu %d: u=%d u2=%d t=%d", i, there(u), there(u2), there(t));
        DeleteFileW(t);
    }

    /* MPY-4 (CreateHardLink): X opens a with DOC, Y inherits, X closes, CreateHardLink(user, a), Z opens user, Y closes, Z closes */
    in_dir(u, L"mpy4_a"); in_dir(t, L"mpy4_user");
    CHECK(put(u), "put mpy4_a");
    {
        HANDLE h = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, TRUE);
        swprintf(args, 3 * MAX_PATH, L"inh_close %lu", (unsigned long)(ULONG_PTR)h);
        HANDLE c = start_child(args, TRUE);
        CHECK(h != INVALID_HANDLE_VALUE && c && came(c), "MPY-4 setup");
        CloseHandle(h);
        CHECK(CreateHardLinkW(t, u, NULL), "MPY-4 CreateHardLink");
        HANDLE hz = open_f(t, 0, FALSE);
        CHECK(hz != INVALID_HANDLE_VALUE, "MPY-4 open user");
        SetEvent(g_go);
        CHECK(finish_proc(c) == 0, "MPY-4 child Y close");
        CHECK(!there(u) && there(t), "MPY-4 after Y close: a=%d user=%d", there(u), there(t));
        CloseHandle(hz);
        CHECK(!there(u) && there(t), "MPY-4 end: a=%d user=%d", there(u), there(t));
        DeleteFileW(t);
    }

    /* F2: 1-link plain open h2 BEFORE CreateHardLink(t, u): DOC/disp on u stays pending until h2 closes; DOC on t goes at once */
    for (int mode = 0; mode < 3; mode++) {
        /* 0: DOC on u, 1: FileDispositionInfo(TRUE) on u, 2: DOC on t */
        WCHAR n1[64], n2[64];
        swprintf(n1, 64, L"f2_%d_u", mode); in_dir(u, n1);
        swprintf(n2, 64, L"f2_%d_t", mode); in_dir(t, n2);
        CHECK(put(u), "F2 %d put", mode);
        HANDLE h2 = open_f(u, 0, FALSE);
        CHECK(h2 != INVALID_HANDLE_VALUE && CreateHardLinkW(t, u, NULL), "F2 %d open+link", mode);
        HANDLE h1 = open_f(mode == 2 ? t : u, mode == 1 ? 0 : FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE, "F2 %d open h1", mode);
        if (mode == 1) CHECK(set_disp(h1, TRUE), "F2 %d disp TRUE", mode);
        CloseHandle(h1);
        if (mode < 2) {
            CHECK(on_disk(u) && try_open(u) == ERROR_ACCESS_DENIED, "F2 %d: u unlinked prematurely under h2!", mode);
            CHECK(try_open(t) == 0, "F2 %d: t blocked by u!", mode);
            CloseHandle(h2);
            CHECK(!on_disk(u) && there(t), "F2 %d after h2: u=%d t=%d", mode, on_disk(u), there(t));
            DeleteFileW(t);
        } else {
            CHECK(!on_disk(t) && there(u), "F2 %d: t held up by u's plain handle! t=%d u=%d", mode, on_disk(t), there(u));
            CloseHandle(h2);
            CHECK(there(u), "F2 %d after h2: u gone!", mode);
            DeleteFileW(u);
        }
    }

    /* Finding 3: MoveFileExW(u, t, REPLACE) on 2 hard links of same inode drops u without touching t's DOC/pending state */
    make_pair(L"f3a", u, t);
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE, "F3a open u");
        CHECK(MoveFileExW(u, t, MOVEFILE_REPLACE_EXISTING), "F3a MoveFileEx(u,t,REPLACE)");
        CHECK(!on_disk(u) && there(t), "F3a after move: u=%d t=%d", on_disk(u), there(t));
        CloseHandle(h1);
        CHECK(there(t), "F3a: CloseHandle(u) deleted t!");
        DeleteFileW(t);
    }
    make_pair(L"f3b", u, t);
    {
        swprintf(args, 3 * MAX_PATH, L"hold %d 0 \"%ls\"", W_KILL, u);
        HANDLE c = start_child(args, FALSE);
        CHECK(c && came(c), "F3b child");
        CHECK(MoveFileExW(u, t, MOVEFILE_REPLACE_EXISTING), "F3b MoveFileEx(u,t,REPLACE)");
        SetEvent(g_go);
        run_end(c, W_KILL);
        CHECK(!on_disk(u) && there(t), "F3b: TerminateProcess(u) deleted t!");
        DeleteFileW(t);
    }
    make_pair(L"f3c", u, t);
    {
        HANDLE ht = open_f(t, 0, FALSE);
        CHECK(ht != INVALID_HANDLE_VALUE && set_disp(ht, TRUE), "F3c set_disp t");
        CHECK(MoveFileExW(u, t, MOVEFILE_REPLACE_EXISTING), "F3c MoveFileEx(u,t,REPLACE)");
        CHECK(!on_disk(u) && on_disk(t) && try_open(t) == ERROR_ACCESS_DENIED, "F3c: t lost delete-pending!");
        CloseHandle(ht);
        CHECK(!on_disk(t), "F3c: t stayed after ht close!");
    }

    /* F4: 1=uD 5=u c1 k (promoted DOC->pending while child holds u, then TerminateProcess(child) deletes u, keeps t) + 1-link */
    make_pair(L"f4_2", u, t);
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        swprintf(args, 3 * MAX_PATH, L"open_kill \"%ls\"", u);
        HANDLE c = start_child(args, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE && c && came(c), "F4 2-link setup");
        CloseHandle(h1);
        CHECK(on_disk(u) && try_open(u) == ERROR_ACCESS_DENIED && try_open(t) == 0, "F4 2-link pending");
        run_end(c, W_KILL);
        CHECK(!on_disk(u) && there(t), "F4 2-link after kill: u=%d t=%d", on_disk(u), there(t));
        DeleteFileW(t);
    }
    in_dir(u, L"f4_1");
    CHECK(put(u), "F4 1-link put");
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        swprintf(args, 3 * MAX_PATH, L"open_kill \"%ls\"", u);
        HANDLE c = start_child(args, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE && c && came(c), "F4 1-link setup");
        CloseHandle(h1);
        CHECK(on_disk(u) && try_open(u) == ERROR_ACCESS_DENIED, "F4 1-link pending");
        run_end(c, W_KILL);
        CHECK(!on_disk(u), "F4 1-link stayed after kill!");
    }

    /* F6: GetFileAttributesW/ExW, NtQueryAttributesFile, NtDeleteFile, DeleteFileW on 2-link delete-pending u vs t */
    make_pair(L"f6", u, t);
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        HANDLE h2 = open_f(u, 0, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "F6 open");
        CloseHandle(h1);
        CHECK(GetFileAttributesW(u) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_ACCESS_DENIED, "F6 GetFileAttributesW(u)");
        CHECK(GetFileAttributesW(t) != INVALID_FILE_ATTRIBUTES, "F6 GetFileAttributesW(t)");
        WIN32_FILE_ATTRIBUTE_DATA fad;
        CHECK(!GetFileAttributesExW(u, GetFileExInfoStandard, &fad) && GetLastError() == ERROR_ACCESS_DENIED, "F6 GetFileAttributesExW(u)");
        CHECK(GetFileAttributesExW(t, GetFileExInfoStandard, &fad), "F6 GetFileAttributesExW(t)");
        CHECK(nt_path_call(u, 0) == (LONG)0xC0000056, "F6 NtQueryAttributesFile(u)=%#lx", (unsigned long)nt_path_call(u, 0));
        CHECK(nt_path_call(t, 0) == 0, "F6 NtQueryAttributesFile(t)");
        CHECK(nt_path_call(u, 1) == (LONG)0xC0000056, "F6 NtDeleteFile(u)=%#lx", (unsigned long)nt_path_call(u, 1));
        CHECK(!DeleteFileW(u) && GetLastError() == ERROR_ACCESS_DENIED, "F6 DeleteFileW(u)");
        CloseHandle(h2);
        CHECK(!on_disk(u) && there(t), "F6 end: u=%d t=%d", on_disk(u), there(t));
        DeleteFileW(t);
    }

    /* BUG2 (#86): 1-link plain h2 on u, CreateHardLink(t, u), DeleteFile(u), DOC close on t -> t MUST go immediately (and h3 on t holds t!) */
    for (int with_h3 = 0; with_h3 < 2; with_h3++) {
        WCHAR n1[64], n2[64];
        swprintf(n1, 64, L"b2_%d_u", with_h3); in_dir(u, n1);
        swprintf(n2, 64, L"b2_%d_t", with_h3); in_dir(t, n2);
        CHECK(put(u), "B2 %d put", with_h3);
        HANDLE h2 = open_f(u, 0, FALSE);
        CHECK(h2 != INVALID_HANDLE_VALUE && CreateHardLinkW(t, u, NULL) && DeleteFileW(u), "B2 %d setup", with_h3);
        HANDLE h3 = with_h3 ? open_f(t, 0, FALSE) : INVALID_HANDLE_VALUE;
        if (with_h3) CHECK(h3 != INVALID_HANDLE_VALUE, "B2 h3 open");
        HANDLE h1 = open_f(t, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE, "B2 %d open t DOC", with_h3);
        CloseHandle(h1);
        if (!with_h3) {
            CHECK(!on_disk(t), "B2: t held up by deleted u's B_PLAIN1 handle!");
            CloseHandle(h2);
        } else {
            CHECK(on_disk(t) && try_open(t) == ERROR_ACCESS_DENIED, "B2+h3: t prematurely unlinked under h3!");
            CloseHandle(h2);
            CHECK(on_disk(t) && try_open(t) == ERROR_ACCESS_DENIED, "B2+h3: closing h2 deleted t under h3!");
            CloseHandle(h3);
            CHECK(!on_disk(t), "B2+h3: t stayed after h3 close!");
        }
    }

    /* BUG4 (#86): stale lr.changed after TRUE->FALSE + write before DOC->pending promotion + TerminateProcess(child) */
    make_pair(L"b4", u, t);
    {
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        swprintf(args, 3 * MAX_PATH, L"open_kill \"%ls\"", u);
        HANDLE c = start_child(args, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE && c && came(c), "B4 setup");
        CHECK(set_disp(h1, TRUE) && set_disp(h1, FALSE), "B4 TRUE->FALSE");
        DWORD w = 0;
        CHECK(WriteFile(h1, "updated!", 8, &w, NULL) && w == 8, "B4 write");
        CloseHandle(h1);
        CHECK(on_disk(u) && try_open(u) == ERROR_ACCESS_DENIED && try_open(t) == 0, "B4 pending");
        run_end(c, W_KILL);
        CHECK(!on_disk(u) && there(t), "B4 after kill: u=%d t=%d", on_disk(u), there(t));
        DeleteFileW(t);
    }

    /* #102.1 (3-link CreateHardLink): plain h2 on u, CreateHardLink(t, u), (optional DeleteFile(u)), CreateHardLink(w, t), DOC close on t -> t goes! */
    for (int del_u = 0; del_u < 2; del_u++) {
        WCHAR n1[64], n2[64], n3[64], w[MAX_PATH];
        swprintf(n1, 64, L"p102_%d_u", del_u); in_dir(u, n1);
        swprintf(n2, 64, L"p102_%d_t", del_u); in_dir(t, n2);
        swprintf(n3, 64, L"p102_%d_w", del_u); in_dir(w, n3);
        CHECK(put(u), "102.1 %d put", del_u);
        HANDLE h2 = open_f(u, 0, FALSE);
        CHECK(h2 != INVALID_HANDLE_VALUE && CreateHardLinkW(t, u, NULL), "102.1 %d link t", del_u);
        if (del_u) CHECK(DeleteFileW(u), "102.1 %d del u", del_u);
        CHECK(CreateHardLinkW(w, t, NULL), "102.1 %d link w", del_u);
        HANDLE h1 = open_f(t, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE, "102.1 %d open t DOC", del_u);
        CloseHandle(h1);
        CHECK(!on_disk(t) && there(w), "102.1 %d: t stayed after DOC close! t=%d w=%d", del_u, on_disk(t), there(w));
        CloseHandle(h2);
        DeleteFileW(u); DeleteFileW(w);
    }

    /* #102.2 (POSIX delete + recreate link): h2 (B_PLAIN1 or LNK_DEV) on u (u+t), POSIX Ex(3)+close unlinks u, CreateHardLink(u, t), DOC close on new u -> u goes! */
    for (int lnk_dev = 0; lnk_dev < 2; lnk_dev++) {
        WCHAR n1[64], n2[64];
        swprintf(n1, 64, L"p102p_%d_u", lnk_dev); in_dir(u, n1);
        swprintf(n2, 64, L"p102p_%d_t", lnk_dev); in_dir(t, n2);
        CHECK(put(u), "102.2 %d put", lnk_dev);
        if (lnk_dev) CHECK(CreateHardLinkW(t, u, NULL), "102.2 %d link before open", lnk_dev);
        HANDLE h2 = open_f(u, 0, FALSE);
        if (!lnk_dev) CHECK(CreateHardLinkW(t, u, NULL), "102.2 %d link after open", lnk_dev);
        HANDLE hp = open_f(u, 0, FALSE);
        CHECK(h2 != INVALID_HANDLE_VALUE && hp != INVALID_HANDLE_VALUE && set_disp_ex(hp, 3), "102.2 %d Ex(3)", lnk_dev);
        CloseHandle(hp);
        CHECK(!on_disk(u) && there(t), "102.2 %d after POSIX unlink", lnk_dev);
        CHECK(CreateHardLinkW(u, t, NULL), "102.2 %d recreate u", lnk_dev);
        HANDLE h1 = open_f(u, FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        CHECK(h1 != INVALID_HANDLE_VALUE, "102.2 %d open new u DOC", lnk_dev);
        CloseHandle(h1);
        CHECK(!on_disk(u) && there(t), "102.2 %d: recreated u stayed after DOC close! u=%d t=%d", lnk_dev, on_disk(u), there(t));
        CloseHandle(h2);
        DeleteFileW(t);
    }

    /* #125: child holds DOC on u (u+t), parent POSIX-deletes u, recreates u via CreateHardLink(u, t), child exits without closing -> recreated u MUST stay! */
    make_pair(L"p125", u, t);
    {
        swprintf(args, 3 * MAX_PATH, L"hold %d 0 \"%ls\"", W_EXIT, u);
        HANDLE c = start_child(args, FALSE);
        CHECK(c && came(c), "125 child");
        HANDLE hp = open_f(u, 0, FALSE);
        CHECK(hp != INVALID_HANDLE_VALUE && set_disp_ex(hp, 3), "125 Ex(3)");
        CloseHandle(hp);
        CHECK(!on_disk(u) && there(t), "125 after POSIX unlink");
        CHECK(CreateHardLinkW(u, t, NULL) && there(u), "125 relink u");
        SetEvent(g_go);
        run_end(c, W_EXIT);
        CHECK(there(u) && there(t), "125: stale doc_rec deleted recreated u! u=%d t=%d", there(u), there(t));
        DeleteFileW(u); DeleteFileW(t);
    }
}

/* ---- Child modes ---- */
static int run_child(int argc, WCHAR **argv)
{
    if (argc < 4) return 2;
    events(wcstoul(argv[2], NULL, 10));
    if (!g_up || !g_go) return 50;
    const WCHAR *op = argv[3];

    if (!wcscmp(op, L"hold")) {
        int way = _wtoi(argv[4]), kind = _wtoi(argv[5]);
        DWORD fl = FILE_FLAG_DELETE_ON_CLOSE | (kind == 1 ? FILE_FLAG_BACKUP_SEMANTICS : 0);
        HANDLE h = open_f(argv[6], fl, FALSE);
        if (h == INVALID_HANDLE_VALUE) return 60;
        if (kind == 2) {
            DWORD w = 0;
            if (!WriteFile(h, "written!", 8, &w, NULL) || w != 8) return 61;
        }
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        return (int)end_way(way);
    }
    if (!wcscmp(op, L"inh_end")) {
        int way = _wtoi(argv[4]);
        HANDLE h = (HANDLE)(ULONG_PTR)wcstoul(argv[5], NULL, 10);
        int do_wr = argc > 6 ? _wtoi(argv[6]) : 0;
        char b[8]; DWORD n = 0;
        if (!ReadFile(h, b, 4, &n, NULL) || n != 4) return 62;
        if (do_wr && (!WriteFile(h, "more", 4, &n, NULL) || n != 4)) return 62;
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        return (int)end_way(way);
    }
    if (!wcscmp(op, L"open_kill")) {
        HANDLE h = open_f(argv[4], 0, FALSE);
        if (h == INVALID_HANDLE_VALUE) return 78;
        SetEvent(g_up);
        Sleep(20000);
        CloseHandle(h);
        return 0;
    }
    if (!wcscmp(op, L"inh_close")) {
        HANDLE h = (HANDLE)(ULONG_PTR)wcstoul(argv[4], NULL, 10);
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        return CloseHandle(h) ? 0 : 63;
    }
    if (!wcscmp(op, L"delr3")) {
        int mode = _wtoi(argv[4]), ord = _wtoi(argv[5]);
        HANDLE h = (HANDLE)(ULONG_PTR)wcstoul(argv[6], NULL, 10);
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        if (ord == 2) {
            if (mode < 2 ? !set_disp_ex(h, 8) : !set_disp(h, FALSE)) return 64;
        }
        if (!CloseHandle(h)) return 65;
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        return 0;
    }
    if (!wcscmp(op, L"dup_peer")) {
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        /* find dup_h_1_* file in temp dir */
        WCHAR t[MAX_PATH], pat[MAX_PATH], f[MAX_PATH];
        GetTempPathW(MAX_PATH, t);
        swprintf(pat, MAX_PATH, L"%lstt_pc1_%ls\\dup_h_*", t, argv[2]);
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(pat, &fd);
        if (hf == INVALID_HANDLE_VALUE) return 66;
        swprintf(f, MAX_PATH, L"%lstt_pc1_%ls\\%ls", t, argv[2], fd.cFileName);
        FindClose(hf);
        HANDLE mf = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
        char buf[64] = { 0 }; DWORD n = 0;
        ReadFile(mf, buf, sizeof buf - 1, &n, NULL);
        CloseHandle(mf); DeleteFileW(f);
        unsigned long hv = 0; int ord = 0;
        sscanf(buf, "%lu %d", &hv, &ord);
        HANDLE h = (HANDLE)(ULONG_PTR)hv;
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        if (ord == 2 && !set_disp_ex(h, 8)) return 67;
        if (!CloseHandle(h)) return 68;
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        return 0;
    }
    if (!wcscmp(op, L"open_wait")) {
        int doc = _wtoi(argv[4]);
        HANDLE h = open_f(argv[5], doc ? FILE_FLAG_DELETE_ON_CLOSE : 0, FALSE);
        if (h == INVALID_HANDLE_VALUE) return 69;
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        return CloseHandle(h) ? 0 : 70;
    }
    if (!wcscmp(op, L"open_false")) {
        HANDLE h = open_f(argv[4], 0, FALSE);
        if (h == INVALID_HANDLE_VALUE) return 71;
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        if (!set_disp(h, FALSE)) return 72;
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        return CloseHandle(h) ? 0 : 73;
    }
    if (!wcscmp(op, L"mpw4")) {
        HANDLE h1 = (HANDLE)(ULONG_PTR)wcstoul(argv[4], NULL, 10);
        SetEvent(g_up);
        WaitForSingleObject(g_go, 15000);
        if (!set_disp_ex(h1, 8)) return 74;
        if (!CloseHandle(h1)) return 75;
        HANDLE h6 = open_f(argv[5], FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        if (h6 == INVALID_HANDLE_VALUE) return 76;
        return CloseHandle(h6) ? 0 : 77;
    }
    return 99;
}

/* ---- Linux-script helper modes (pc1_doc_linux.sh) ---- */
static void wait_flag(const WCHAR *flag)
{
    for (int i = 0; i < 1500 && !there(flag); i++) Sleep(10);
}
static void touch_flag(const WCHAR *flag) { put_text(flag, "1"); }

static int run_linux(int argc, WCHAR **argv)
{
    if (argc < 3) return 2;
    const WCHAR *cmd = argv[2];
    if (!wcscmp(cmd, L"none")) return 0;
    if (!wcscmp(cmd, L"hold")) {
        for (int i = 3; i < argc; i++) {
            HANDLE h = open_f(argv[i], FILE_FLAG_DELETE_ON_CLOSE, FALSE);
            if (h == INVALID_HANDLE_VALUE) return 80 + i;
        }
        printf("ready %lu\n", (unsigned long)linux_id(GetCurrentProcessId())); fflush(stdout);
        Sleep(60000);
        return 0;
    }
    if (!wcscmp(cmd, L"doc_close")) {
        HANDLE h = open_f(argv[3], FILE_FLAG_DELETE_ON_CLOSE, FALSE);
        if (h == INVALID_HANDLE_VALUE) return 80;
        CloseHandle(h);
        return 0;
    }
    if (!wcscmp(cmd, L"f1_driver")) {
        /* f1_driver FILE READY1 GO1 [EX9]: spawns P1 (f1_p1), waits READY1, waits GO1 (script edited FILE), TerminateProcess(P1) */
        int ex9 = argc > 6 ? _wtoi(argv[6]) : 0;
        WCHAR cmdl[3 * MAX_PATH];
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        swprintf(cmdl, 3 * MAX_PATH, L"\"%ls\" linux f1_p1 \"%ls\" \"%ls\" %d", g_self, argv[3], argv[4], ex9);
        if (!CreateProcessW(g_self, cmdl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 92;
        CloseHandle(pi.hThread);
        wait_flag(argv[4]);
        wait_flag(argv[5]);
        TerminateProcess(pi.hProcess, 7);
        WaitForSingleObject(pi.hProcess, 15000);
        CloseHandle(pi.hProcess);
        return 0;
    }
    if (!wcscmp(cmd, L"f1_p1")) {
        /* ex9=0: opens DOC inheritable, spawns P2, waits P2, closes h; ex9=1 (BUG1): opens plain inheritable, spawns P2, waits P2, calls Ex(9) */
        int ex9 = argc > 5 ? _wtoi(argv[5]) : 0;
        HANDLE h = open_f(argv[3], ex9 ? 0 : FILE_FLAG_DELETE_ON_CLOSE, TRUE);
        if (h == INVALID_HANDLE_VALUE) return 93;
        WCHAR cmdl[3 * MAX_PATH], p2r[MAX_PATH];
        swprintf(p2r, MAX_PATH, L"%ls.p2", argv[4]);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        swprintf(cmdl, 3 * MAX_PATH, L"\"%ls\" linux inh_hold_sig %lu \"%ls\"", g_self, (unsigned long)(ULONG_PTR)h, p2r);
        if (!CreateProcessW(g_self, cmdl, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return 94;
        CloseHandle(pi.hThread);
        wait_flag(p2r);
        if (ex9) { if (!set_disp_ex(h, 9)) return 95; }
        else CloseHandle(h);
        touch_flag(argv[4]);
        Sleep(60000);
        CloseHandle(pi.hProcess);
        return 0;
    }
    if (!wcscmp(cmd, L"inh_hold_sig")) {
        if (argc > 4 && argv[4][0]) touch_flag(argv[4]);
        Sleep(60000);
        return 0;
    }
    if (!wcscmp(cmd, L"move")) return MoveFileW(argv[3], argv[4]) ? 0 : 81;
    if (!wcscmp(cmd, L"del")) return DeleteFileW(argv[3]) ? 0 : 82;
    if (!wcscmp(cmd, L"link_del")) return (CreateHardLinkW(argv[4], argv[3], NULL) && DeleteFileW(argv[3])) ? 0 : 82;
    if (!wcscmp(cmd, L"rename_handle")) {
        HANDLE h = open_f(argv[3], 0, FALSE);
        if (h == INVALID_HANDLE_VALUE) return 83;
        struct { FILE_RENAME_INFO i; WCHAR more[MAX_PATH]; } ri = { 0 };
        ri.i.ReplaceIfExists = FALSE;
        ri.i.FileNameLength = (DWORD)wcslen(argv[4]) * 2;
        memcpy(ri.i.FileName, argv[4], ri.i.FileNameLength);
        BOOL ok = SetFileInformationByHandle(h, FileRenameInfo, &ri, sizeof ri);
        CloseHandle(h);
        return ok ? 0 : 84;
    }
    if (!wcscmp(cmd, L"plain_hold")) {
        /* plain_hold FILE READY GO: opens FILE plain, touches READY, waits GO, closes */
        HANDLE h = open_f(argv[3], 0, FALSE);
        if (h == INVALID_HANDLE_VALUE) return 85;
        touch_flag(argv[4]);
        wait_flag(argv[5]);
        CloseHandle(h);
        return 0;
    }
    if (!wcscmp(cmd, L"mpy3")) {
        /* mpy3 FILE READY1 GO1 READY2: opens FILE with DOC, spawns inh_hold child, touches READY1, waits GO1, closes own, touches READY2, waits child */
        HANDLE h = open_f(argv[3], FILE_FLAG_DELETE_ON_CLOSE, TRUE);
        if (h == INVALID_HANDLE_VALUE) return 86;
        WCHAR cmdl[3 * MAX_PATH];
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        swprintf(cmdl, 3 * MAX_PATH, L"\"%ls\" linux inh_hold %lu \"%ls\"", g_self, (unsigned long)(ULONG_PTR)h, argv[6]);
        if (!CreateProcessW(g_self, cmdl, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return 87;
        CloseHandle(pi.hThread);
        touch_flag(argv[4]);
        wait_flag(argv[5]);
        CloseHandle(h);
        touch_flag(argv[6]);
        WaitForSingleObject(pi.hProcess, 15000);
        CloseHandle(pi.hProcess);
        return 0;
    }
    if (!wcscmp(cmd, L"inh_hold")) {
        /* stays alive until killed by script */
        Sleep(60000);
        return 0;
    }
    if (!wcscmp(cmd, L"mpy4")) {
        /* mpy4 FILE USER READY1 GO1 READY2 GO2: X opens FILE DOC, spawns child inh_wait, X closes, touches READY1, waits GO1 (script does ln), opens USER, signals child to close, touches READY2, waits GO2, closes USER */
        HANDLE h = open_f(argv[3], FILE_FLAG_DELETE_ON_CLOSE, TRUE);
        if (h == INVALID_HANDLE_VALUE) return 88;
        WCHAR cmdl[3 * MAX_PATH], go_c[MAX_PATH];
        swprintf(go_c, MAX_PATH, L"%ls.cgo", argv[5]);
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        swprintf(cmdl, 3 * MAX_PATH, L"\"%ls\" linux inh_wait %lu \"%ls\"", g_self, (unsigned long)(ULONG_PTR)h, go_c);
        if (!CreateProcessW(g_self, cmdl, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return 89;
        CloseHandle(pi.hThread);
        CloseHandle(h);
        touch_flag(argv[5]);
        wait_flag(argv[6]);
        HANDLE hz = open_f(argv[4], 0, FALSE);
        if (hz == INVALID_HANDLE_VALUE) return 90;
        touch_flag(go_c);
        WaitForSingleObject(pi.hProcess, 15000);
        CloseHandle(pi.hProcess);
        CloseHandle(hz);
        return 0;
    }
    if (!wcscmp(cmd, L"inh_wait")) {
        HANDLE h = (HANDLE)(ULONG_PTR)wcstoul(argv[3], NULL, 10);
        wait_flag(argv[4]);
        CloseHandle(h);
        return 0;
    }
    if (!wcscmp(cmd, L"mpy5")) {
        /* mpy5 FILE READY: spawns child hold FILE, waits ready, prints child winpid/ready, waits child to exit and returns */
        WCHAR cmdl[3 * MAX_PATH];
        STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        swprintf(cmdl, 3 * MAX_PATH, L"\"%ls\" linux hold \"%ls\"", g_self, argv[3]);
        if (!CreateProcessW(g_self, cmdl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 91;
        CloseHandle(pi.hThread);
        /* child prints ready on stdout; wait for child to die */
        WaitForSingleObject(pi.hProcess, 30000);
        CloseHandle(pi.hProcess);
        return 0;
    }
    return 98;
}

int wmain(int argc, WCHAR **argv)
{
    WCHAR t[MAX_PATH], p[MAX_PATH];
    GetModuleFileNameW(NULL, g_self, MAX_PATH);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    g_nt_qattr = (pNtQueryAttributesFile)GetProcAddress(nt, "NtQueryAttributesFile");
    g_nt_del = (pNtDeleteFile)GetProcAddress(nt, "NtDeleteFile");
    if (argc > 1 && !wcscmp(argv[1], L"child")) return run_child(argc, argv);
    if (argc > 1 && !wcscmp(argv[1], L"linux")) return run_linux(argc, argv);
    GetTempPathW(MAX_PATH, t);
    swprintf(g_dir, MAX_PATH, L"%lstt_pc1_%lu", t, GetCurrentProcessId());
    if (!CreateDirectoryW(g_dir, NULL)) return 2;
    events(GetCurrentProcessId());
    int ran = 0;
    if (argc > 1 && !wcscmp(argv[1], L"ends")) { part_ends(); ran = 1; }
    else if (argc > 1 && !wcscmp(argv[1], L"names")) { part_names(); ran = 1; }
    WIN32_FIND_DATAW f;
    HANDLE d = FindFirstFileW(in_dir(p, L"*"), &f);
    if (d != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(f.cFileName, L".") || !wcscmp(f.cFileName, L"..")) continue;
            in_dir(p, f.cFileName);
            if (f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(p);
            else DeleteFileW(p);
        } while (FindNextFileW(d, &f));
        FindClose(d);
    }
    RemoveDirectoryW(g_dir);
    if (ran && !g_fail) printf("PC1 DOC %ls OK\n", argv[1]);
    return ran && !g_fail ? 0 : 1;
}
