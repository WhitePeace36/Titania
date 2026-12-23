/*
 * sweep119_oracle.c - suite "q1440sys": open questions of wave 1440, part 9. Frame and output: see q1440.h.
 * sweep120_oracle.c includes this file with PART 2 (one program has 85 s).
 *
 *   part 1
 *   sys_env    the machine
 *   dwburst    ReadDirectoryChangesW: 60 files at once with small requests, requests smaller than the kept data
 *   dwrename   one rename (plain, replacing, to another folder) while a small request waits
 *   envdup     a name that is twice in the environment block
 *   envprot    environment calls with a read-only or unreadable process block
 *   devfile    device names when real files of these names exist, also through the C runtime
 *   concount   console calls without a count pointer
 *   times      creation and exit times of threads and processes that end at once
 *   apcarg     the arguments of a QueueUserAPC routine (x64)
 *   cid        NtOpenProcess with upper bits in the ids (x64)
 *   part 2
 *   lastclose  LockFileEx and ReadDirectoryChangesW that wait when the last handle is closed; reads and writes in progress
 *   conread    ReadFile and ReadConsole of the rest of a line after the console mode was changed
 *   pool       a thread pool whose idle worker is suspended
 *   reset      MEM_RESET on pages that are written again
 */
#ifndef PART
#define PART 1
#endif
#include "q1440.h"
#include <direct.h>
#include <errno.h>
#include <io.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

/* a remark that is not a case: numbers that differ from run to run */
static void NOTE(const char *what, const char *fmt, ...)
{
    char k[240], d[700];
    va_list ap;
    snprintf(k, sizeof k, "%s.%s", g_pre, what);
    va_start(ap, fmt);
    vsnprintf(d, sizeof d, fmt, ap);
    va_end(ap);
    line(k, "INFO", "-", "-", d);
}

#if PART == 1
/* ==== ReadDirectoryChangesW ==== */
typedef struct { HANDLE h, ev; OVERLAPPED ov; char log[1200]; int n, names; } DW;
static BYTE *g_db;
static WCHAR g_root[MAX_PATH];
static WCHAR *sub(int i, const WCHAR *name)
{
    static WCHAR p[4][MAX_PATH];
    _snwprintf(p[i], MAX_PATH, L"%ls\\%ls", g_root, name);
    p[i][MAX_PATH - 1] = 0;
    return p[i];
}
static void mk(const WCHAR *name)
{
    HANDLE h = CreateFileW(sub(3, name), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
}
static int dw_open(DW *w)
{
    memset(w, 0, sizeof *w);
    if (!g_db) g_db = VirtualAlloc(NULL, 0x20000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    w->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    w->ov.hEvent = w->ev;
    w->h = CreateFileW(g_root, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    return w->h != INVALID_HANDLE_VALUE;
}
static int dw_ask(DW *w, DWORD size)
{
    ResetEvent(w->ev);
    return ReadDirectoryChangesW(w->h, g_db, size, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &w->ov, NULL);
}
/* waits for the answer; the log gets "<bytes>/<error>:<action>=<name>,...<records>r;" (names only when asked for); 0: it does not come */
static int dw_get(DW *w, DWORD ms)
{
    DWORD bytes = 0x5555, off = 0;
    size_t u = strlen(w->log);
    int n = 0;
    BOOL ok;
    if (WaitForSingleObject(w->ev, ms) != WAIT_OBJECT_0) { if (u < sizeof w->log - 60) strcat(w->log, "waits;"); return 0; }
    ok = GetOverlappedResult(w->h, &w->ov, &bytes, FALSE);
    if (u < sizeof w->log - 60) u += (size_t)sprintf(w->log + u, "%lu/%lu:", bytes, ok ? 0 : GetLastError());
    if (ok && bytes) for (;;) {
        FILE_NOTIFY_INFORMATION *f = (FILE_NOTIFY_INFORMATION *)(g_db + off);
        n++;
        if (w->names && u < sizeof w->log - 150) u += (size_t)sprintf(w->log + u, "%lu=%.*ls,", f->Action, (int)(f->FileNameLength / 2 > 60 ? 60 : f->FileNameLength / 2), f->FileName);
        if (f->Action == FILE_ACTION_ADDED) w->n++;
        if (!f->NextEntryOffset) break;
        off += f->NextEntryOffset;
    }
    if (u < sizeof w->log - 60) sprintf(w->log + u, "%dr;", n);
    return 1;
}
static void dw_end(DW *w) { CancelIo(w->h); CloseHandle(w->h); CloseHandle(w->ev); rmtree(g_root); }

static void grp_dwburst(int arg)
{
    /* the size of the first request and of all later ones; 60 names of 12 characters are 60 records of 36 bytes */
    static const struct { const char *n; DWORD first, later; int files, wait; } c[] = {
        { "wave_1392.first_128.later_128", 128, 128, 60, 0 }, { "wave_1392.first_4096.later_128", 4096, 128, 60, 0 },
        { "first_4096.later_4096", 4096, 4096, 60, 0 }, { "first_128.later_4096", 128, 4096, 60, 0 }, { "first_65536.later_128", 65536, 128, 60, 0 },
        { "wave_1392.first_128.later_128.wait_100ms", 128, 128, 60, 100 }, { "wave_1392.first_4096.later_128.wait_100ms", 4096, 128, 60, 100 },
        { "4_files.first_128.later_128", 128, 128, 4, 50 }, { "5_files.first_128.later_128", 128, 128, 5, 50 }, { "6_files.first_4096.later_128", 4096, 128, 6, 50 },
        /* one file completes the first request, five records (180 bytes) are kept: how much must the second request hold? */
        { "kept_180.second_16", 4096, 16, 6, 50 }, { "kept_180.second_36", 4096, 36, 6, 50 }, { "kept_180.second_64", 4096, 64, 6, 50 }, { "kept_180.second_176", 4096, 176, 6, 50 },
        { "kept_180.second_180", 4096, 180, 6, 50 }, { "kept_180.second_4096", 4096, 4096, 6, 50 } };
    int i, k, r, rep;
    (void)arg;
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (rep = 0; rep < (i < 2 ? 3 : 1); rep++) {
        DW w;
        WCHAR f[32];
        if (i < 2 ? !CASE("%s.round%d", c[i].n, rep) : !CASE("%s", c[i].n)) continue;
        _snwprintf(g_root, MAX_PATH, L"%ls\\db%d_%d", g_dir, i, rep);
        CreateDirectoryW(g_root, NULL);
        if (!dw_open(&w)) { SKIPROW("no_watch"); continue; }
        w.names = c[i].files < 10;
        CALL(dw_ask(&w, c[i].first));
        for (k = 0; k < c[i].files; k++) { _snwprintf(f, 32, L"item_%03d.txt", k); mk(f); }
        Sleep((DWORD)c[i].wait);
        /* the loop of tests/wave_1392_h3e_core_scale.c:535-553 */
        for (r = 0; r < 80 && w.n < c[i].files; r++) {
            if (r > 0 && !dw_ask(&w, c[i].later)) break;
            if (!dw_get(&w, i < 2 ? 1500 : 300)) break;
        }
        k = w.n;
        CancelIo(w.h);
        Sleep(20);
        strcat(w.log, " then_4096_and_new_file:");      /* is anything still there, and does the watch go on? */
        dw_ask(&w, 4096);
        mk(L"after");
        w.names = 0;
        dw_get(&w, 500);
        ROW("added=%d of %d requests=%d log=%s", k, c[i].files, r + (r < 80 && k < c[i].files), w.log);
        dw_end(&w);
    }
}

static void grp_dwrename(int arg)
{
    static const int sizes[] = { 16, 36, 52, 64, 71, 72, 104, 128, 256, 4096 };
    static const char *const on[] = { "rename", "replace", "rename_20_characters", "to_other_folder", "delete_and_create" };
    int o, s, big, i;
    (void)arg;
    for (big = 0; big < 2; big++) for (o = 0; o < 5; o++) for (s = 0; s < 10; s++) {
        DW w;
        const WCHAR *a = o == 2 ? L"old_name_20_char.txt" : L"item_000.txt", *b = o == 2 ? L"new_name_20_char.txt" : o == 3 ? L"dir\\item_000.txt" : L"item_001.txt";
        if (big && s != 1 && s != 3 && s != 7) continue;    /* big: a request of 4096 bytes was answered before */
        if (!CASE("%s.%s.%d", big ? "after_4096" : "first_request", on[o], sizes[s])) continue;
        _snwprintf(g_root, MAX_PATH, L"%ls\\dr%d_%d_%d", g_dir, big, o, s);
        CreateDirectoryW(g_root, NULL);
        CreateDirectoryW(sub(0, L"dir"), NULL);
        mk(a);
        if (o == 1) mk(b);
        if (!dw_open(&w)) { SKIPROW("no_watch"); continue; }
        w.names = 1;
        if (big) { dw_ask(&w, 4096); mk(L"z"); dw_get(&w, 1000); strcat(w.log, " | "); }
        dw_ask(&w, (DWORD)sizes[s]);
        Sleep(20);
        if (o == 4) { DeleteFileW(sub(0, a)); mk(b); g_ret = 1; g_err = SEED; }
        else CALL(MoveFileExW(sub(0, a), sub(1, b), o == 1 ? MOVEFILE_REPLACE_EXISTING : 0));
        Sleep(30);
        for (i = 0; i < 4; i++) { if (!dw_get(&w, 200)) break; dw_ask(&w, (DWORD)sizes[s]); }
        if (g_ret) g_err = SEED;
        ROW("%s", w.log);
        dw_end(&w);
    }
}

/* ==== the environment block of the process ==== */
#ifdef _WIN64
enum { PP = 0x20, PP_ENV = 0x80, PP_ENVSIZE = 0x3F0 };
#else
enum { PP = 0x10, PP_ENV = 0x48, PP_ENVSIZE = 0x290 };
#endif
static BYTE *g_pp;
#define ENVP (*(WCHAR *volatile *)(g_pp + PP_ENV))
#define ENVSIZE (*(volatile SIZE_T *)(g_pp + PP_ENVSIZE))
static void env_init(void)
{
    PF(void *, (WINAPI *peb))(void) = GET(g_nt, "RtlGetCurrentPeb");
    g_pp = *(BYTE **)((BYTE *)peb() + PP);
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
}
/* the entries that start with TT and "+others" when there are more (the machine's own variables are never printed); an
 * unreadable page ends the list */
static void env_dump(const WCHAR *e, char *out, size_t size)
{
    size_t u = 0;
    int i, others = 0;
    const char *end = "";
    out[0] = 0;
    if (!e) { strcpy(out, "null"); return; }
    for (i = 0; i < 400; i++) {
        MEMORY_BASIC_INFORMATION m;
        size_t n;
        if (!VirtualQuery(e, &m, sizeof m) || m.State != MEM_COMMIT || (m.Protect & PAGE_NOACCESS)) { end = "<unreadable>"; break; }
        if (!*e) break;
        n = wcslen(e);
        if (wcsncmp(e, L"TT", 2)) others = 1;
        else if (u + n + 30 < size) u += (size_t)sprintf(out + u, "%ls|", e);
        e += n + 1;
    }
    sprintf(out + u, "%s%s", others ? "+others" : "", end);
}
static void ustr(UStr *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(2 * wcslen(s)); u->MaximumLength = (USHORT)(u->Length + 2); }

static void grp_envdup(int arg)
{
    static const char *const bn[] = { "inplace", "own_heap", "own_heap_apart" }, *const on[] = { "query", "set", "set_longer", "delete", "delete_twice", "delete_three_times", "RtlSet_delete", "set_new" };
    static const WCHAR near_[] = L"TTA=1\0TTD=4\0TTD=5\0TTE=6\0", apart[] = L"TTA=1\0TTD=4\0TTB=2\0ttd=5\0TTE=6\0";
    int b, o;
    (void)arg;
    env_init();
    for (b = 0; b < 3; b++) for (o = 0; o < 8; o++) {
        WCHAR v[32] = L"", *p;
        char before[200], after[200];
        UStr n;
        DWORD q;
        PF(NTS, (WINAPI *set))(void *, UStr *, UStr *) = GET(g_nt, "RtlSetEnvironmentVariable");
        if (!CASE("%s.%s", bn[b], on[o])) continue;
        if (b == 0) {       /* neighbours of the same length, then one letter is changed in the live block */
            SetEnvironmentVariableW(L"TTA", L"1"); SetEnvironmentVariableW(L"TTD", L"4"); SetEnvironmentVariableW(L"TTE", L"5"); SetEnvironmentVariableW(L"TTF", L"6");
            for (p = ENVP; *p; p += wcslen(p) + 1) if (!wcsncmp(p, L"TTE=", 4)) p[2] = 'D';
        } else {
            const WCHAR *src = b == 1 ? near_ : apart;
            size_t z = b == 1 ? sizeof near_ : sizeof apart;
            p = HeapAlloc(GetProcessHeap(), 0, z);
            memcpy(p, src, z);
            ENVP = p;
            ENVSIZE = z;
        }
        env_dump(ENVP, before, sizeof before);
        switch (o) {
        case 0: CALL(GetEnvironmentVariableW(L"TTD", v, 32)); break;
        case 1: CALL(SetEnvironmentVariableW(L"TTD", L"9")); break;
        case 2: CALL(SetEnvironmentVariableW(L"TTD", L"longer")); break;
        case 5: SetEnvironmentVariableW(L"TTD", NULL); SetEnvironmentVariableW(L"TTD", NULL); CALL(SetEnvironmentVariableW(L"TTD", NULL)); break;
        case 4: SetEnvironmentVariableW(L"TTD", NULL); CALL(SetEnvironmentVariableW(L"TTD", NULL)); break;
        case 3: CALL(SetEnvironmentVariableW(L"TTD", NULL)); break;
        case 6: ustr(&n, L"TTD"); CALL(set(NULL, &n, NULL)); break;
        case 7: CALL(SetEnvironmentVariableW(L"TTC", L"7")); break;
        }
        env_dump(ENVP, after, sizeof after);
        v[0] = 0;
        q = GetEnvironmentVariableW(L"TTD", v, 32);
        ROW("before=%s after=%s then_TTD=%lu:%ls", before, after, q, v);
        NEXT_PROCESS();
    }
}

static void grp_envprot(int arg)
{
    static const char *const kn[] = { "readwrite", "readonly", "noaccess", "freed", "second_page_noaccess" };
    static const char *const on[] = { "Set.same_length", "Set.longer", "Set.new", "Set.delete", "Set.delete_missing", "RtlSetEnvironmentVariable.new", "Get.existing", "Get.missing", "GetEnvironmentStringsW", "RtlQueryEnvironmentVariable_U",
        "RtlQueryEnvironmentVariable_U.missing", "RtlQueryEnvironmentVariable", "ExpandEnvironmentStringsW", "CreateProcessW", "RtlQueryEnvironmentVariable_U.explicit_block", "RtlCreateEnvironment.clone" };
    static const WCHAR blk[] = L"TTA=1\0TTB=2\0TTC=3\0";
    static const DWORD pr[] = { PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS };
    int k, o;
    (void)arg;
    env_init();
    for (k = 0; k < 5; k++) for (o = 0; o < 16; o++) {
        PF(NTS, (WINAPI *set))(void *, UStr *, UStr *) = GET(g_nt, "RtlSetEnvironmentVariable");
        PF(NTS, (WINAPI *qu))(void *, UStr *, UStr *) = GET(g_nt, "RtlQueryEnvironmentVariable_U");
        PF(NTS, (WINAPI *qv))(void *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *) = GET(g_nt, "RtlQueryEnvironmentVariable");
        PF(NTS, (WINAPI *mkenv))(BOOLEAN, void **) = GET(g_nt, "RtlCreateEnvironment");
        BYTE *m;
        WCHAR *p, *old, out[64] = L"";
        char dump[200], extra[80] = "-";
        SIZE_T olds, z = sizeof blk, len = 0;
        UStr n, v;
        DWORD o1;
        int st = 0, same;
        if (!CASE("%s.%s", kn[k], on[o])) continue;
        m = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        /* kind 4: the block is not terminated, the unreadable page follows its last character */
        p = k == 4 ? (WCHAR *)(m + 0x2000) - (z / 2 - 2) : (WCHAR *)(m + 0x100);
        memcpy(p, blk, k == 4 ? z - 4 : z);
        old = ENVP; olds = ENVSIZE;
        ENVP = p; ENVSIZE = z;
        if (k == 3) VirtualFree(m, 0, MEM_RELEASE);
        else if (k == 4) VirtualProtect(m + 0x2000, 0x1000, PAGE_NOACCESS, &o1);
        else VirtualProtect(m, 0x3000, pr[k], &o1);
        ustr(&n, o == 10 ? L"TTQ" : L"TTB");
        memset(&v, 0, sizeof v); v.Buffer = out; v.MaximumLength = sizeof out;
        switch (o) {
        case 0: CALL(SetEnvironmentVariableW(L"TTB", L"9")); break;
        case 1: CALL(SetEnvironmentVariableW(L"TTB", L"a longer value")); break;
        case 2: CALL(SetEnvironmentVariableW(L"TTD", L"new")); break;
        case 3: CALL(SetEnvironmentVariableW(L"TTB", NULL)); break;
        case 4: CALL(SetEnvironmentVariableW(L"TTQ", NULL)); break;
        case 5: ustr(&n, L"TTD"); ustr(&v, L"new"); CALL(set(NULL, &n, &v)); st = 1; break;
        case 6: CALL(GetEnvironmentVariableW(L"TTB", out, 64)); break;
        case 7: CALL(GetEnvironmentVariableW(L"TTQ", out, 64)); break;
        case 8: { WCHAR *volatile s = NULL; CALL((s = GetEnvironmentStringsW()) != NULL); if (s && !g_exc) env_dump(s, extra, sizeof extra); break; }
        case 9: case 10: CALL(qu(NULL, &n, &v)); st = 1; break;
        case 11: if (!qv) { SKIPROW("no_export"); NEXT_PROCESS(); } CALL(qv(NULL, L"TTB", 3, out, 64, &len)); v.Length = (USHORT)len; st = 1; break;
        case 12: CALL(ExpandEnvironmentStringsW(L"<%TTB%>", out, 64)); break;
        case 13: { STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si;
            CALL(CreateProcessW(g_exe[0], NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi));
            if (g_ret && !g_exc) TerminateProcess(pi.hProcess, 0);
            break; }
        case 14: CALL(qu(p, &n, &v)); st = 1; break;
        case 15: { void *volatile c = NULL; CALL(mkenv(TRUE, (void **)&c)); if (c && !g_exc) env_dump(c, extra, sizeof extra); st = 1; break; }
        }
        same = ENVP == p;
        if (k != 3) VirtualProtect(m, 0x3000, PAGE_READWRITE, &o1);
        if (k == 4 && same) env_dump(p, dump, sizeof dump);
        else if (k == 3 && same) strcpy(dump, "<freed>");
        else env_dump(ENVP, dump, sizeof dump);
        ENVP = old; ENVSIZE = olds;
        if (st) ROWST("value=%ls length=%u block_moved=%d block=%s copy=%s", o == 5 ? L"" : out, o == 5 ? 0 : v.Length, !same, dump, extra);
        else ROW("value=%ls block_moved=%d block=%s copy=%s", out, !same, dump, extra);
        NEXT_PROCESS();
    }
}
#endif

/* ==== the console ==== */
static HANDLE g_in, g_out;
static void con_open(void)
{
    HANDLE std = GetStdHandle(STD_OUTPUT_HANDLE);
    FreeConsole();
    AllocConsole();             /* a console of our own: nobody else reads from it */
    SetStdHandle(STD_OUTPUT_HANDLE, std);
    g_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
    g_out = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
}

#if PART == 1
static void grp_concount(int arg)
{
    static const char *const fn[] = { "FillConsoleOutputCharacterW", "FillConsoleOutputCharacterA", "FillConsoleOutputAttribute", "WriteConsoleOutputCharacterW", "WriteConsoleOutputCharacterA", "WriteConsoleOutputAttribute",
        "ReadConsoleOutputCharacterW", "ReadConsoleOutputCharacterA", "ReadConsoleOutputAttribute", "WriteConsoleW", "WriteConsoleA", "WriteConsoleInputW", "PeekConsoleInputW", "ReadConsoleInputW", "GetNumberOfConsoleInputEvents",
        "GetNumberOfConsoleMouseButtons", "WriteFile", "GetConsoleMode" };
    BYTE *na = NULL;
    int f, b;
    (void)arg;
    con_open();
    INFO("setup", "input=%d output=%d; null and unreadable count pointers, one element", g_in != INVALID_HANDLE_VALUE, g_out != INVALID_HANDLE_VALUE);
    guarded(4096, 4096, &na);
    for (f = 0; f < 18; f++) for (b = 0; b < 2; b++) {
        DWORD *n = b ? (DWORD *)na : NULL, m = 0, t = 0;
        COORD at = { 0, 0 };
        WCHAR w[2] = L"a", seen = 0;
        WORD attr = 7;
        char a[2] = "a";
        INPUT_RECORD q;
        if (!CASE("%s.%s", fn[f], b ? "noaccess" : "null")) continue;
        memset(&q, 0, sizeof q); q.EventType = MENU_EVENT;
        FillConsoleOutputCharacterW(g_out, L' ', 4, at, &t);
        FlushConsoleInputBuffer(g_in);
        if (f == 12 || f == 13) WriteConsoleInputW(g_in, &q, 1, &t);
        switch (f) {
        case 0: CALL(FillConsoleOutputCharacterW(g_out, L'a', 1, at, n)); break;
        case 1: CALL(FillConsoleOutputCharacterA(g_out, 'a', 1, at, n)); break;
        case 2: CALL(FillConsoleOutputAttribute(g_out, 7, 1, at, n)); break;
        case 3: CALL(WriteConsoleOutputCharacterW(g_out, w, 1, at, n)); break;
        case 4: CALL(WriteConsoleOutputCharacterA(g_out, a, 1, at, n)); break;
        case 5: CALL(WriteConsoleOutputAttribute(g_out, &attr, 1, at, n)); break;
        case 6: CALL(ReadConsoleOutputCharacterW(g_out, w, 1, at, n)); break;
        case 7: CALL(ReadConsoleOutputCharacterA(g_out, a, 1, at, n)); break;
        case 8: CALL(ReadConsoleOutputAttribute(g_out, &attr, 1, at, n)); break;
        case 9: CALL(WriteConsoleW(g_out, w, 1, n, NULL)); break;
        case 10: CALL(WriteConsoleA(g_out, a, 1, n, NULL)); break;
        case 11: CALL(WriteConsoleInputW(g_in, &q, 1, n)); break;
        case 12: CALL(PeekConsoleInputW(g_in, &q, 1, n)); break;
        case 13: CALL(ReadConsoleInputW(g_in, &q, 1, n)); break;
        case 14: CALL(GetNumberOfConsoleInputEvents(g_in, n)); break;
        case 15: CALL(GetNumberOfConsoleMouseButtons(n)); break;
        case 16: CALL(WriteFile(g_out, a, 1, n, NULL)); break;
        case 17: CALL(GetConsoleMode(g_in, n)); break;
        }
        ReadConsoleOutputCharacterW(g_out, &seen, 1, at, &t);
        GetNumberOfConsoleInputEvents(g_in, &m);
        ROW("cell_after=%04X events_left=%lu", seen, m);
        { COORD home = { 0, 0 }; SetConsoleCursorPosition(g_out, home); }
    }
}

/* ==== creation and exit times ==== */
static DWORD WINAPI at_once(void *p) { (void)p; return 0; }
static LONGLONG ft(FILETIME f) { return (LONGLONG)(((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime); }
static void grp_times(int arg)
{
    static const char *const kn[] = { "thread", "thread.precise_clock", "process" };
    int k, i;
    (void)arg;
    GetModuleFileNameW(NULL, g_exe[0], MAX_PATH);
    INFO("start", "times against GetSystemTimeAsFileTime read directly before the start and directly after the wait, in 100 ns");
    for (k = 0; k < 3; k++) {
        int rounds = k == 2 ? 10 : 400, c_early = 0, c_late = 0, e_late = 0, e_before_c = 0, same = 0, moved = 0, e_early = 0;
        LONGLONG m_early = 0, m_late = 0, m_cr = 0;
        if (!CASE("%s", kn[k])) continue;
        for (i = 0; i < rounds; i++) {
            FILETIME a, b, c, e, x, y, c2, e2;
            HANDLE h;
            if (k == 1) GetSystemTimePreciseAsFileTime(&a); else GetSystemTimeAsFileTime(&a);
            if (k == 2) {
                STARTUPINFOW si;
                PROCESS_INFORMATION pi;
                WCHAR cmd[] = L"x child -1 0 0 x";
                memset(&si, 0, sizeof si); si.cb = sizeof si;
                if (!CreateProcessW(g_exe[0], cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) break;
                CloseHandle(pi.hThread);
                h = pi.hProcess;
            } else h = CreateThread(NULL, 0, at_once, NULL, 0, NULL);
            WaitForSingleObject(h, 5000);
            if (k == 1) GetSystemTimePreciseAsFileTime(&b); else GetSystemTimeAsFileTime(&b);
            if (k == 2) GetProcessTimes(h, &c, &e, &x, &y); else GetThreadTimes(h, &c, &e, &x, &y);
            if (i % 50 == 0) { Sleep(20); if (k == 2) GetProcessTimes(h, &c2, &e2, &x, &y); else GetThreadTimes(h, &c2, &e2, &x, &y); moved += ft(c2) != ft(c) || ft(e2) != ft(e); }
            CloseHandle(h);
            if (ft(c) < ft(a)) { c_early++; if (ft(a) - ft(c) > m_early) m_early = ft(a) - ft(c); }
            if (ft(c) > ft(b)) { c_late++; if (ft(c) - ft(b) > m_cr) m_cr = ft(c) - ft(b); }
            if (ft(e) > ft(b)) { e_late++; if (ft(e) - ft(b) > m_late) m_late = ft(e) - ft(b); }
            e_early += ft(e) < ft(a);
            e_before_c += ft(e) < ft(c);
            same += ft(e) == ft(c);
        }
        NOTE("numbers", "%s: rounds=%d creation_before=%d (max %lld) creation_after_the_end=%d (max %lld) exit_after_the_end=%d (max %lld) exit_before_the_start=%d exit_equals_creation=%d", kn[k], i, c_early, m_early, c_late, m_cr, e_late, m_late, e_early, same);
        g_ret = 1; g_err = SEED;
        ROW("creation_ever_after_end=%d exit_ever_after_end=%d exit_ever_before_creation=%d times_change_later=%d", c_late > 0, e_late > 0, e_before_c > 0, moved > 0);
    }
}

/* ==== device names when real files have these names (tests/ntdll.c, test_device_names_everywhere; the number is its line) ==== */
static void grp_devfile(int arg)
{
    static const char *const cn[] = { "1429.DeleteFileW.folder_nul", "1430.DeleteFileA.nul", "1431.MoveFileW.nul_to_moved", "1432.MoveFileExW.other_to_nul.replace", "1433.MoveFileExW.nul_to_null", "1434.CopyFileW.other_to_nul",
        "1435.CreateDirectoryW.folder_nul", "1436.RemoveDirectoryW.folder_nul", "1437.SetFileAttributesW.folder_nul.hidden", "1438.GetFileAttributesW.folder_nul", "1441.GetFileAttributesExW.folder_nul", "1443.FindFirstFileW.folder_nul",
        "1449.DeleteFileW.no_such_dir_nul", "1456.DeleteFileW.con", "1457._wremove.con", "1458._wunlink.folder_nul", "1459._wrename.nul_to_moved", "1460._wrename.other_to_nul", "1461._waccess.nul", "1462._wmkdir.folder_nul", "1463._wrmdir.nul",
        "MoveFileExW.other_to_nul.no_flag", "MoveFileExW.other_to_con.replace", "MoveFileW.con_to_moved", "MoveFileW.empty_folder_to_nul", "DeleteFileW.folder_con", "_wunlink.con", "_wrename.con_to_moved", "RemoveDirectoryW.con", "_wmkdir.con" };
    int i, k;
    (void)arg;
    for (i = 0; i < 30; i++) {
        static WCHAR dir[MAX_PATH], nul[MAX_PATH], con[MAX_PATH], vnul[MAX_PATH], vcon[MAX_PATH], other[MAX_PATH], moved[MAX_PATH];
        WCHAR old[MAX_PATH];
        const WCHAR *f[4];
        DWORD sz[4], n;
        int made = 0, crt = 0, er;
        unsigned long dos = 0;
        WIN32_FILE_ATTRIBUTE_DATA ad;
        WIN32_FIND_DATAW fd;
        if (!CASE("%s", cn[i])) continue;
        _snwprintf(dir, MAX_PATH, L"%ls\\dev%d", g_dir, i);
        CreateDirectoryW(dir, NULL);
        _snwprintf(nul, MAX_PATH, L"%ls\\nul", dir); _snwprintf(con, MAX_PATH, L"%ls\\con", dir);
        _snwprintf(vnul, MAX_PATH, L"\\\\?\\%ls\\nul", dir); _snwprintf(vcon, MAX_PATH, L"\\\\?\\%ls\\con", dir);
        _snwprintf(other, MAX_PATH, L"%ls\\other", dir); _snwprintf(moved, MAX_PATH, L"%ls\\moved", dir);
        f[0] = vnul; f[1] = vcon; f[2] = other; f[3] = moved;
        for (k = 0; k < 3; k++) {
            HANDLE h = CreateFileW(f[k], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            if (h != INVALID_HANDLE_VALUE) { WriteFile(h, "keep", 4, &n, NULL); made += n == 4; CloseHandle(h); }
        }
        GetCurrentDirectoryW(MAX_PATH, old);
        SetCurrentDirectoryW(dir);
        errno = 0;
        _set_doserrno(0);
        switch (i) {
        case 0: CALL(DeleteFileW(nul)); break;
        case 1: CALL(DeleteFileA("nul")); break;
        case 2: CALL(MoveFileW(nul, moved)); break;
        case 3: CALL(MoveFileExW(other, nul, MOVEFILE_REPLACE_EXISTING)); break;
        case 4: CALL(MoveFileExW(nul, NULL, 0)); break;
        case 5: CALL(CopyFileW(other, nul, FALSE)); break;
        case 6: CALL(CreateDirectoryW(nul, NULL)); break;
        case 7: CALL(RemoveDirectoryW(nul)); break;
        case 8: CALL(SetFileAttributesW(nul, FILE_ATTRIBUTE_HIDDEN)); break;
        case 9: CALL(GetFileAttributesW(nul)); break;
        case 10: CALL(GetFileAttributesExW(nul, GetFileExInfoStandard, &ad)); break;
        case 11: { HANDLE h = INVALID_HANDLE_VALUE; CALL((h = FindFirstFileW(nul, &fd)) != INVALID_HANDLE_VALUE); if (h != INVALID_HANDLE_VALUE) FindClose(h); break; }
        case 12: CALL(DeleteFileW(L"C:\\no such dir\\nul")); break;
        case 13: CALL(DeleteFileW(L"con")); break;
        case 14: crt = 1; CALL(_wremove(L"con")); break;
        case 15: crt = 1; CALL(_wunlink(nul)); break;
        case 16: crt = 1; CALL(_wrename(L"nul", L"moved")); break;
        case 17: crt = 1; CALL(_wrename(L"other", L"nul")); break;
        case 18: crt = 1; CALL(_waccess(L"nul", 0)); break;
        case 19: crt = 1; CALL(_wmkdir(nul)); break;
        case 20: crt = 1; CALL(_wrmdir(L"nul")); break;
        case 21: CALL(MoveFileExW(other, nul, 0)); break;
        case 22: CALL(MoveFileExW(other, L"con", MOVEFILE_REPLACE_EXISTING)); break;
        case 23: CALL(MoveFileW(L"con", moved)); break;
        case 24: CreateDirectoryW(L"empty", NULL); CALL(MoveFileW(L"empty", nul)); break;
        case 25: CALL(DeleteFileW(con)); break;
        case 26: crt = 1; CALL(_wunlink(L"con")); break;
        case 27: crt = 1; CALL(_wrename(L"con", L"moved")); break;
        case 28: CALL(RemoveDirectoryW(L"con")); break;
        case 29: crt = 1; CALL(_wmkdir(L"con")); break;
        }
        er = errno;
        _get_doserrno(&dos);
        SetCurrentDirectoryW(old);
        for (k = 0; k < 4; k++) sz[k] = !GetFileAttributesExW(f[k], GetFileExInfoStandard, &ad) ? 0 : ad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ? 9999 : ad.nFileSizeLow;
        if (crt) { g_err = SEED; ROW("errno=%d doserrno=%lu files_made=%d afterwards: nul=%lu con=%lu other=%lu moved=%lu", er, dos, made, sz[0], sz[1], sz[2], sz[3]); }
        else ROW("files_made=%d afterwards: nul=%lu con=%lu other=%lu moved=%lu", made, sz[0], sz[1], sz[2], sz[3]);
        DeleteFileW(vnul); DeleteFileW(vcon); RemoveDirectoryW(vnul); RemoveDirectoryW(vcon);
        rmtree(dir);
    }
}

/* ==== the arguments of an APC routine (tests/wave_834.c:121) ==== */
static volatile LONG g_apc[4];
static void WINAPI apc_fn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, void *ctx)
{
    MEMORY_BASIC_INFORMATION m;
    (void)a2; (void)a3;
    g_apc[0] = a1 == 0x834;
    g_apc[1] = ctx && VirtualQuery(ctx, &m, sizeof m) && m.State == MEM_COMMIT && !(m.Protect & (PAGE_NOACCESS | PAGE_GUARD));
#ifdef _WIN64
    if (g_apc[1]) { DWORD64 v = 0; SIZE_T n; ReadProcessMemory(GetCurrentProcess(), &((CONTEXT *)ctx)->P4Home, &v, sizeof v, &n); g_apc[2] = v == (DWORD64)(ULONG_PTR)apc_fn; }
#endif
}
static void grp_apcarg(int arg)
{
    PF(NTS, (WINAPI *q))(HANDLE, void *, void *, void *, void *) = GET(g_nt, "NtQueueApcThread");
    int k;
    (void)arg;
    if (sizeof(void *) != 8) { INFO("setup", "x64 only"); return; }
    for (k = 0; k < 2; k++) {
        if (!CASE(k ? "NtQueueApcThread" : "QueueUserAPC")) continue;
        memset((void *)g_apc, 0, sizeof g_apc);
        if (k) CALL(q(GetCurrentThread(), (void *)apc_fn, (void *)0x834, NULL, NULL));
        else CALL(QueueUserAPC((PAPCFUNC)(void *)apc_fn, GetCurrentThread(), 0x834));
        CALL(SleepEx(0, TRUE));
        ROW("argument_right=%ld fourth_argument_is_the_dispatchers_context=%ld apc_ok_of_the_test=%d", g_apc[0], g_apc[2], g_apc[0] && g_apc[2] ? 1 : 2);
    }
}

static void grp_cid(int arg)
{
    PF(NTS, (WINAPI *op))(HANDLE *, DWORD, OAttr *, HANDLE *) = GET(g_nt, "NtOpenProcess");
    PF(NTS, (WINAPI *ot))(HANDLE *, DWORD, OAttr *, HANDLE *) = GET(g_nt, "NtOpenThread");
    static const char *const cn[] = { "process_id_upper_bits", "own_thread_id_upper_bits", "wrong_thread_id", "good", "NtOpenThread.thread_id_upper_bits", "NtOpenThread.process_id_upper_bits" };
    int i;
    (void)arg;
    for (i = 0; i < 6; i++) {
        OAttr oa;
        HANDLE h = SENT, cid[2];
        ULONGLONG up = sizeof(void *) == 8 ? 1ull << 32 : 0;
        if (!CASE("%s", cn[i])) continue;
        if (!up && i != 2 && i != 3) { SKIPROW("x64_only"); continue; }
        memset(&oa, 0, sizeof oa); oa.Length = sizeof oa;
        cid[0] = (HANDLE)(ULONG_PTR)(GetCurrentProcessId() | (i == 0 || i == 5 ? up : 0));
        cid[1] = (HANDLE)(ULONG_PTR)(i == 0 ? 0 : i == 2 ? 0x7FFFFFFC : (GetCurrentThreadId() | (i == 1 || i == 4 ? up : 0)));
        CALL((i >= 4 ? ot : op)(&h, i >= 4 ? THREAD_QUERY_LIMITED_INFORMATION : PROCESS_QUERY_LIMITED_INFORMATION, &oa, cid));
        ROWST("handle=%s", h == SENT ? "untouched" : h ? "set" : "zero");
    }
}
#endif

#if PART == 2
static void con_type(const WCHAR *s)
{
    INPUT_RECORD r[2];
    DWORD n;
    for (; *s; s++) {
        memset(r, 0, sizeof r);
        r[0].EventType = r[1].EventType = KEY_EVENT;
        r[0].Event.KeyEvent.bKeyDown = TRUE;
        r[0].Event.KeyEvent.wRepeatCount = r[1].Event.KeyEvent.wRepeatCount = 1;
        r[0].Event.KeyEvent.uChar.UnicodeChar = r[1].Event.KeyEvent.uChar.UnicodeChar = *s;
        r[0].Event.KeyEvent.wVirtualKeyCode = r[1].Event.KeyEvent.wVirtualKeyCode = *s == '\r' ? VK_RETURN : 0;
        WriteConsoleInputW(g_in, r, 2, &n);
    }
}
typedef struct { int wide; DWORD want, n, err; BOOL ret; volatile LONG done; BYTE b[128]; } Rd;
static DWORD WINAPI con_reader(void *q)
{
    Rd *r = q;
    SetLastError(SEED);
    r->ret = r->wide ? ReadConsoleW(g_in, r->b, r->want, &r->n, NULL) : ReadFile(g_in, r->b, r->want, &r->n, NULL);
    r->err = r->ret ? 0 : GetLastError();
    InterlockedExchange(&r->done, 1);
    return 0;
}
static void rd_text(const Rd *r, char *out)
{
    DWORD i, n = r->wide ? r->n * 2 : r->n;
    if (!r->ret) { sprintf(out, "error%lu ", r->err); return; }
    out += sprintf(out, "%lu:", r->n);
    for (i = 0; i < n && i < 40; i += r->wide ? 2 : 1) out += r->wide ? sprintf(out, "%04X", *(const WORD *)(r->b + i)) : sprintf(out, "%02X", r->b[i]);
    strcpy(out, " ");
}
static void grp_conread(int arg)
{
    enum { L = ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT, E = L | ENABLE_ECHO_INPUT, VT = 0x200 };
    static const struct { const char *n; UINT cp; int wide; const WCHAR *text; struct { DWORD mode, size; } r[5]; } c[] = {
        /* the two sequences of the review, in UTF-8 */
        { "utf8.2_letters.line3.raw3.line16", 65001, 0, L"\x00E9\x00E9\r", { { L, 3 }, { 0, 3 }, { L, 16 } } },
        { "utf8.3_letters.line2.raw4.line16", 65001, 0, L"\x00E9\x00E9\x00E9\r", { { L, 2 }, { 0, 4 }, { L, 16 } } },
        { "utf8.3_letters.line2.raw4.raw16", 65001, 0, L"\x00E9\x00E9\x00E9\r", { { L, 2 }, { 0, 4 }, { 0, 16 } } },
        /* the lines that tests/wave_1039_libuv_v1.c has now */
        { "utf8.1_letter.line3.raw3", 65001, 0, L"\x00E9\r", { { L, 3 }, { 0, 3 } } },
        { "utf8.1_letter.line3.line3", 65001, 0, L"\x00E9\r", { { L, 3 }, { L, 3 } } },
        { "utf8.2_letters.line2.raw2.raw3", 65001, 0, L"\x00E9\x00E9\r", { { L, 2 }, { 0, 2 }, { 0, 3 } } },
        /* the same with plain letters */
        { "ascii.line2.raw2.line16", 437, 0, L"abcd\r", { { L, 2 }, { 0, 2 }, { L, 16 } } },
        { "ascii.line2.raw4.line16", 437, 0, L"abcd\r", { { L, 2 }, { 0, 4 }, { L, 16 } } },
        { "ascii.line2.raw16.raw16", 437, 0, L"abcd\r", { { L, 2 }, { 0, 16 }, { 0, 16 } } },
        { "ascii.line2.raw2.raw2.raw2", 437, 0, L"abcd\r", { { L, 2 }, { 0, 2 }, { 0, 2 }, { 0, 2 } } },
        { "ascii.line2.line2.line16", 437, 0, L"abcd\r", { { L, 2 }, { L, 2 }, { L, 16 } } },
        { "ascii.echo2.raw2.echo16", 437, 0, L"abcd\r", { { E, 2 }, { 0, 2 }, { E, 16 } } },
        { "ascii.line2.vt2.line16", 437, 0, L"abcd\r", { { L, 2 }, { VT, 2 }, { L, 16 } } },
        { "ascii.raw2.line16", 437, 0, L"abcd\r", { { 0, 2 }, { L, 16 } } },
        { "wide.line2.raw2.line16", 437, 1, L"abcd\r", { { L, 2 }, { 0, 2 }, { L, 16 } } },
        { "wide.line2.raw4.line16", 437, 1, L"abcd\r", { { L, 2 }, { 0, 4 }, { L, 16 } } },
        { "wide.line2.raw16.line16", 437, 1, L"abcd\r", { { L, 2 }, { 0, 16 }, { L, 16 } } } };
    int i, k;
    (void)arg;
    INFO("start", "each read: count:bytes; 'waits' means that only a line 'z' typed after 500 ms ended it");
    con_open();
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        char log[600] = "";
        DWORD ev = 0;
        if (!CASE("%s", c[i].n)) continue;
        if (g_in == INVALID_HANDLE_VALUE) { SKIPROW("no_console"); continue; }
        FlushConsoleInputBuffer(g_in);
        CALL(SetConsoleCP(c[i].cp));
        SetConsoleMode(g_in, c[i].r[0].mode);
        con_type(c[i].text);
        for (k = 0; k < 5 && c[i].r[k].size; k++) {
            Rd *r = calloc(1, sizeof *r);
            HANDLE t;
            r->wide = c[i].wide; r->want = c[i].r[k].size;
            if (!SetConsoleMode(g_in, c[i].r[k].mode)) strcat(log, "mode_failed ");
            t = CreateThread(NULL, 0, con_reader, r, 0, NULL);
            if (WaitForSingleObject(t, 500)) { strcat(log, "waits,then_"); con_type(L"z\r"); if (WaitForSingleObject(t, 500)) { strcat(log, "nothing "); break; } }
            CloseHandle(t);
            rd_text(r, log + strlen(log));
        }
        GetNumberOfConsoleInputEvents(g_in, &ev);
        ROW("reads=%sevents_left=%lu", log, ev);
        NEXT_PROCESS();
    }
}

/* ==== the thread pool with a suspended idle worker ==== */
static HANDLE g_worker, g_ran;
static volatile DWORD g_tid[2];
static volatile LONG g_step;
static void pool_body(void)
{
    LONG s = InterlockedIncrement(&g_step);
    if (s == 1) DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &g_worker, 0, FALSE, DUPLICATE_SAME_ACCESS);
    if (s <= 2) g_tid[s - 1] = GetCurrentThreadId();
    SetEvent(g_ran);
}
static VOID CALLBACK pool_simple(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; pool_body(); }
static VOID CALLBACK pool_work(PTP_CALLBACK_INSTANCE i, void *c, PTP_WORK w) { (void)i; (void)c; (void)w; pool_body(); }
static DWORD WINAPI pool_item(void *c) { (void)c; pool_body(); return 0; }
static void submit(int p, PTP_CALLBACK_ENVIRON env, PTP_WORK w)
{
    if (p == 1) SubmitThreadpoolWork(w);
    else if (p == 2) QueueUserWorkItem(pool_item, NULL, WT_EXECUTEDEFAULT);
    else TrySubmitThreadpoolCallback(pool_simple, NULL, p >= 3 ? env : NULL);
}
static void grp_pool(int arg)
{
    static const char *const pn[] = { "TrySubmitThreadpoolCallback", "SubmitThreadpoolWork", "QueueUserWorkItem", "private_pool.min_1", "private_pool.min_0", "private_pool.max_1", "private_pool.min_1.two_submits" };
    int p;
    (void)arg;
    for (p = 0; p < 7; p++) {
        TP_CALLBACK_ENVIRON env;
        PTP_POOL pool = NULL;
        PTP_WORK w = NULL;
        DWORD wait1, wait2, t0, ms, prev;
        if (!CASE("%s", pn[p])) continue;
        g_ran = CreateEventW(NULL, FALSE, FALSE, NULL);
        InitializeThreadpoolEnvironment(&env);
        if (p >= 3) {
            pool = CreateThreadpool(NULL);
            if (p == 5) SetThreadpoolThreadMaximum(pool, 1);
            if (p != 4) SetThreadpoolThreadMinimum(pool, 1);
            SetThreadpoolCallbackPool(&env, pool);
        }
        if (p == 1) w = CreateThreadpoolWork(pool_work, NULL, NULL);
        submit(p, &env, w);
        WaitForSingleObject(g_ran, 3000);
        Sleep(200);                 /* now the worker waits for work */
        prev = SuspendThread(g_worker);
        submit(p, &env, w);
        if (p == 6) submit(p, &env, w);
        t0 = GetTickCount();
        wait1 = WaitForSingleObject(g_ran, 3000);
        ms = GetTickCount() - t0;
        ResumeThread(g_worker);
        wait2 = wait1 ? WaitForSingleObject(g_ran, 1000) : 0;
        NOTE("time", "%s: the second callback came after %lu ms", pn[p], ms);
        g_ret = !wait1; g_err = SEED;
        ROW("previous_suspend_count=%lu ran_while_suspended=%d same_thread=%d ran_after_resume=%d", prev, !wait1, g_tid[1] == g_tid[0], !wait2);
        NEXT_PROCESS();
    }
}

/* ==== MEM_RESET ==== */
static NTS g_purge[2];
static PF(NTS, (WINAPI *g_setsys))(int, void *, ULONG);
/* pushes the pages of this process out of memory: its working set, then the modified list and the standby list */
static void purge(void)
{
    int i;
    SetProcessWorkingSetSize(GetCurrentProcess(), (SIZE_T)-1, (SIZE_T)-1);
    for (i = 0; i < 2; i++) { int c = 3 + i; g_purge[i] = g_setsys(80 /* SystemMemoryListInformation: 3 flush modified, 4 purge standby */, &c, sizeof c); }
}
enum { RP = 256 };
static void count_pages(const BYTE *p, char *out)      /* byte 0 and byte 100 of each page: A1 the old value, B2 the new one */
{
    int i, k, n[2][4];
    memset(n, 0, sizeof n);
    for (i = 0; i < RP; i++) for (k = 0; k < 2; k++) { BYTE v = p[i * 4096 + k * 100]; n[k][v == 0xA1 ? 0 : v == 0xB2 ? 1 : v == 0 ? 2 : 3]++; }
    sprintf(out, "byte0[old=%d new=%d zero=%d other=%d] byte100[old=%d new=%d zero=%d other=%d]", n[0][0], n[0][1], n[0][2], n[0][3], n[1][0], n[1][1], n[1][2], n[1][3]);
}
static BYTE *volatile g_rp;
static volatile LONG g_rstop, g_rcount;
static DWORD WINAPI racer(void *q) { (void)q; while (!g_rstop) { BYTE *p = g_rp; if (p) { VirtualAlloc(p, RP * 4096, MEM_RESET, PAGE_READWRITE); InterlockedIncrement(&g_rcount); } } return 0; }
static DWORD WINAPI trimmer(void *q) { (void)q; while (!g_rstop) purge(); return 0; }
static void grp_reset(int arg)
{
    static const char *const cn[] = { "read_back", "purge.read", "write_byte0.read", "write_byte0.purge.read", "write_all.purge.read", "undo.read", "purge.undo.read", "write_byte0.undo.read", "purge.write_byte0.purge.read", "no_reset.purge.read" };
    static const char *const an[] = { "protect_noaccess", "reserved_only", "readonly_page", "misaligned_part", "with_commit", "mapped_pagefile" };
    static const char *const rn[] = { "race.reset_only", "race.reset_and_purge", "race.stopped_before_the_write.purge" };
    BYTE *p;
    BOOLEAN was;
    PF(NTS, (WINAPI *adj))(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = GET(g_nt, "RtlAdjustPrivilege");
    NTS priv;
    char s[260];
    int c, i;
    DWORD old;
    (void)arg;
    g_setsys = GET(g_nt, "NtSetSystemInformation");
    INFO("start", "pages=%d", RP);
    (void)ROWST;
    priv = adj(13 /* SeProfileSingleProcessPrivilege */, TRUE, FALSE, &was);
    adj(5 /* SeIncreaseQuotaPrivilege */, TRUE, FALSE, &was);
    purge();
    INFO("purge", "privilege=%08lX flush_modified=%08lX purge_standby=%08lX", priv, g_purge[0], g_purge[1]);
    for (c = 0; c < 10; c++) {
        if (!CASE("%s", cn[c])) continue;
        p = VirtualAlloc(NULL, RP * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        memset(p, 0xA1, RP * 4096);
        if (c != 9) CALL(VirtualAlloc(p, RP * 4096, MEM_RESET, PAGE_READWRITE) == p);
        else { g_ret = 1; g_err = SEED; }
        if (c == 1 || c == 6 || c == 8 || c == 9) purge();
        if (c == 2 || c == 3 || c == 7 || c == 8) for (i = 0; i < RP; i++) p[i * 4096] = 0xB2;
        if (c == 4) memset(p, 0xB2, RP * 4096);
        if (c == 3 || c == 4 || c == 8) purge();
        s[0] = 0;
        if (c >= 5 && c <= 7) { sprintf(s, "reset=%d ", (int)g_ret); CALL(VirtualAlloc(p, RP * 4096, 0x1000000 /* MEM_RESET_UNDO */, PAGE_READWRITE) == p); }
        count_pages(p, s + strlen(s));
        ROW("%s", s);
        VirtualFree(p, 0, MEM_RELEASE);
    }
    for (c = 0; c < 6; c++) {
        if (!CASE("result.%s", an[c])) continue;
        p = c == 5 ? MapViewOfFile(CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x4000, NULL), FILE_MAP_WRITE, 0, 0, 0) : VirtualAlloc(NULL, 0x4000, c == 1 ? MEM_RESERVE : MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (c == 2) VirtualProtect(p, 0x4000, PAGE_READONLY, &old);
        PCALL(VirtualAlloc(c == 3 ? p + 100 : p, 0x4000 - (c == 3 ? 200 : 0), c == 4 ? MEM_RESET | MEM_COMMIT : MEM_RESET, c == 0 ? PAGE_NOACCESS : PAGE_READWRITE));
        if (g_ret) g_ret = (BYTE *)(ULONG_PTR)g_ret == p ? 1 : 2;
        ROW("(1: the page's base address)");
    }
    for (c = 0; c < 3; c++) {       /* tests/wave_1391_h3b_core_locks.c:391: pages are written while another thread resets them */
        HANDLE t[2] = { NULL, NULL };
        int lost = 0, rounds = 0;
        DWORD t0 = GetTickCount();
        if (!CASE("%s", rn[c])) continue;
        p = VirtualAlloc(NULL, RP * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        g_rstop = 0; g_rcount = 0; g_rp = p;
        t[0] = CreateThread(NULL, 0, racer, NULL, 0, NULL);
        if (c) t[1] = CreateThread(NULL, 0, trimmer, NULL, 0, NULL);
        while (GetTickCount() - t0 < 1000) {
            BYTE v = (BYTE)(rounds % 250 + 1);
            if (c == 2) { g_rp = NULL; Sleep(15); }      /* longer than one MEM_RESET takes */
            for (i = 0; i < RP; i++) p[i * 4096] = v;
            if (c == 2) purge();
            for (i = 0; i < RP; i++) lost += p[i * 4096] != v;
            g_rp = p;
            rounds++;
        }
        g_rstop = 1;
        WaitForSingleObject(t[0], 3000);
        if (t[1]) WaitForSingleObject(t[1], 3000);
        NOTE("race_numbers", "%s: rounds=%d resets=%ld lost_bytes=%d", rn[c], rounds, g_rcount, lost);
        g_ret = lost != 0; g_err = SEED;
        ROW("(1: at least one written byte was lost)");
    }
}

/* ==== requests that run when the last handle is closed ==== */
static void grp_lastclose(int arg)
{
    static const char *const kn[] = { "LockFileEx", "ReadDirectoryChangesW" }, *const wn[] = { "event", "iocp", "event.other_handle_left", "no_event" };
    static const char *const fn[] = { "ReadFile.unbuffered", "WriteFile.unbuffered", "ReadFile.cached", "WriteFile.cached" };
    enum { MB = 32, ROUNDS = 12 };
    int k, w, f;
    WCHAR p[MAX_PATH];
    LARGE_INTEGER t0, t1, t2, fr;
    (void)arg;
    QueryPerformanceFrequency(&fr);
    INFO("start", "status 0x103: still waiting");
    for (k = 0; k < 2; k++) for (w = 0; w < 4; w++) {
        HANDLE h1 = NULL, h2, dup = NULL, port = NULL, ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        static OVERLAPPED o1, o2;
        static BYTE buf[1024];
        OVERLAPPED *got = NULL;
        DWORD wait = 0xFFFF, n = 0x5555, e2, gr = 0, ge = 0;
        ULONG_PTR key = 0, before, at;
        BOOL r;
        if (!CASE("%s.%s", kn[k], wn[w])) continue;
        path_in(p, L"lk.bin");
        memset(&o1, 0, sizeof o1); memset(&o2, 0, sizeof o2);
        if (w == 0 || w == 2) o2.hEvent = ev;
        if (k == 0) {
            h1 = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
            LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &o1);
            h2 = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        } else h2 = CreateFileW(g_dir, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
        if (w == 1) port = CreateIoCompletionPort(h2, NULL, 77, 0);
        if (w == 2) DuplicateHandle(GetCurrentProcess(), h2, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        SetLastError(SEED);
        r = k ? ReadDirectoryChangesW(h2, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &o2, NULL) : LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &o2);
        e2 = r ? 0 : GetLastError();
        Sleep(50);
        before = o2.Internal;
        QueryPerformanceCounter(&t0);
        CALL(CloseHandle(h2));
        QueryPerformanceCounter(&t1);
        at = o2.Internal;
        if (w == 1) { gr = GetQueuedCompletionStatus(port, &n, &key, &got, 700); ge = gr ? 0 : GetLastError(); }
        else if (w == 3) Sleep(200);
        else {
            wait = WaitForSingleObject(ev, 700);
            if (!wait) { gr = GetOverlappedResult(h1 ? h1 : GetCurrentProcess(), &o2, &n, FALSE); ge = gr ? 0 : GetLastError(); }
        }
        ROW("started=%d/%lu internal_before=%lX internal_when_close_returns=%lX close_took_over_100ms=%d event_wait=%lu result=%lu/%lu packet=%d key=%lu bytes=%lX internal=%lX high=%lX", r, e2, (DWORD)before, (DWORD)at,
            t1.QuadPart - t0.QuadPart > fr.QuadPart / 10, wait, gr, ge, got == &o2, (DWORD)key, n, (DWORD)o2.Internal, (DWORD)o2.InternalHigh);
        if (dup) CloseHandle(dup);
        if (h1) CloseHandle(h1);
        if (port) CloseHandle(port);
        Sleep(20);
        CloseHandle(ev);
    }
    for (f = 0; f < 4; f++) {       /* a long transfer runs when its only handle is closed */
        BYTE *b;
        HANDLE h, ev;
        DWORD wr, last = 0, start_error = 0;
        int i, pend = 0, running = 0, sync = 0, full = 0, timeouts = 0, changed = 0;
        LONGLONG maxclose = 0, maxrest = 0;
        if (!CASE("transfer.%s", fn[f])) continue;
        path_in(p, L"big.bin");
        b = VirtualAlloc(NULL, MB << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        memset(b, 0x5A, MB << 20);
        h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_NO_BUFFERING, NULL);
        WriteFile(h, b, MB << 20, &wr, NULL);
        CloseHandle(h);
        ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (i = 0; i < ROUNDS; i++) {
            static OVERLAPPED o;
            ULONG_PTR at;
            BOOL r;
            DWORD e;
            memset(&o, 0, sizeof o);
            o.hEvent = ev;
            ResetEvent(ev);
            h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | (f < 2 ? FILE_FLAG_NO_BUFFERING : 0), NULL);
            r = f & 1 ? WriteFile(h, b, MB << 20, NULL, &o) : ReadFile(h, b, MB << 20, NULL, &o);
            e = GetLastError();
            if (r) sync++; else if (e == ERROR_IO_PENDING) pend++; else start_error = e;
            QueryPerformanceCounter(&t0);
            CloseHandle(h);
            at = o.Internal;
            QueryPerformanceCounter(&t1);
            if (!r && e != ERROR_IO_PENDING) continue;
            if (at == 0x103) running++;
            if (WaitForSingleObject(ev, 5000)) timeouts++;
            QueryPerformanceCounter(&t2);
            if ((DWORD)o.Internal != last) { last = (DWORD)o.Internal; changed++; }
            if (o.InternalHigh == MB << 20) full++;
            if (t1.QuadPart - t0.QuadPart > maxclose) maxclose = t1.QuadPart - t0.QuadPart;
            if (t2.QuadPart - t1.QuadPart > maxrest) maxrest = t2.QuadPart - t1.QuadPart;
        }
        NOTE("transfer_numbers", "%s: rounds=%d returned_true=%d pending=%d still_running_when_close_returned=%d max_close_us=%d max_time_after_close_us=%d", fn[f], ROUNDS, sync, pend, running, (int)(maxclose * 1000000 / fr.QuadPart), (int)(maxrest * 1000000 / fr.QuadPart));
        g_ret = running > 0; g_err = SEED;
        ROW("(1: CloseHandle returned while the transfer ran) last_status=%lX status_changes=%d all_full_length=%d start_error=%lu timeouts=%d", last, changed, full == ROUNDS, start_error, timeouts);
        CloseHandle(ev);
        VirtualFree(b, 0, MEM_RELEASE);
        DeleteFileW(p);
    }
}
#endif

#if PART == 3
#include <tlhelp32.h>
/* ==== tests/console.c:131 and tests/wave_969: console calls with buffers that cannot be used ==== */
static void grp_conbuf(int arg)
{
    static const char *const fn[] = { "WriteConsoleOutputW", "WriteConsoleOutputA", "ReadConsoleOutputW", "ReadConsoleOutputA", "ReadConsoleOutputCharacterW", "ReadConsoleOutputCharacterA", "ReadConsoleOutputAttribute",
        "WriteConsoleW", "WriteConsoleA", "WriteConsoleOutputCharacterW", "WriteConsoleOutputCharacterA", "WriteConsoleOutputAttribute" };
    static const char *const one[] = { "GetConsoleScreenBufferInfo", "GetConsoleScreenBufferInfoEx", "SetConsoleScreenBufferInfoEx", "GetConsoleCursorInfo", "SetConsoleCursorInfo", "ScrollConsoleScreenBufferW.scroll_rect", "ScrollConsoleScreenBufferW.clip_rect",
        "ScrollConsoleScreenBufferW.fill", "WriteConsoleOutputW.rect", "ReadConsoleOutputW.rect", "SetConsoleWindowInfo", "GetCurrentConsoleFont", "SetConsoleTitleW", "GetConsoleTitleW" };
    static const char *const pn[] = { "null", "noaccess", "readonly" };
    static const COORD size[] = { { 3, 2 }, { 2, 2 }, { 1, 1 } };
    static const int len[] = { 1, 4, 0 };
    BYTE *na = NULL, *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    HANDLE b;
    DWORD old;
    int f, p, k;
    (void)arg;
    con_open();
    guarded(4096, 4096, &na);
    for (k = 0; k < 40; k++) ro[k] = (BYTE)(k & 1 ? 0 : 'x');
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);
    b = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    INFO("setup", "buffer=%d", b != INVALID_HANDLE_VALUE);
    for (f = 0; f < 12; f++) for (p = 0; p < 3; p++) for (k = 0; k < 3; k++) {
        void *q = p == 0 ? NULL : p == 1 ? na : ro;
        COORD at = { 0, 0 };
        SMALL_RECT r = { 10, 14, 12, 15 };      /* as in tests/console.c */
        DWORD n = 0x5555;
        if (k) { r.Left = r.Top = 0; r.Right = (SHORT)(size[k].X - 1); r.Bottom = (SHORT)(size[k].Y - 1); }
        if (f < 4 ? !CASE("%s.%s.%dx%d", fn[f], pn[p], size[k].X, size[k].Y) : !CASE("%s.%s.%d", fn[f], pn[p], len[k])) continue;
        switch (f) {
        case 0: CALL(WriteConsoleOutputW(b, q, size[k], at, &r)); break;
        case 1: CALL(WriteConsoleOutputA(b, q, size[k], at, &r)); break;
        case 2: CALL(ReadConsoleOutputW(b, q, size[k], at, &r)); break;
        case 3: CALL(ReadConsoleOutputA(b, q, size[k], at, &r)); break;
        case 4: CALL(ReadConsoleOutputCharacterW(b, q, (DWORD)len[k], at, &n)); break;
        case 5: CALL(ReadConsoleOutputCharacterA(b, q, (DWORD)len[k], at, &n)); break;
        case 6: CALL(ReadConsoleOutputAttribute(b, q, (DWORD)len[k], at, &n)); break;
        case 7: CALL(WriteConsoleW(b, q, (DWORD)len[k], &n, NULL)); break;
        case 8: CALL(WriteConsoleA(b, q, (DWORD)len[k], &n, NULL)); break;
        case 9: CALL(WriteConsoleOutputCharacterW(b, q, (DWORD)len[k], at, &n)); break;
        case 10: CALL(WriteConsoleOutputCharacterA(b, q, (DWORD)len[k], at, &n)); break;
        case 11: CALL(WriteConsoleOutputAttribute(b, q, (DWORD)len[k], at, &n)); break;
        }
        if (f < 4) ROW("rect=%d,%d,%d,%d", r.Left, r.Top, r.Right, r.Bottom); else ROW("count=%lX", n);
    }
    for (f = 0; f < 14; f++) for (p = 0; p < 2; p++) {
        void *q = p ? na : NULL;
        COORD at = { 0, 1 }, sz = { 2, 2 }, zero = { 0, 0 };
        SMALL_RECT r = { 0, 0, 1, 1 };
        CHAR_INFO ci[4];
        memset(ci, 0, sizeof ci); ci[0].Char.UnicodeChar = L' '; ci[0].Attributes = 7;
        if (!CASE("%s.%s", one[f], pn[p])) continue;
        switch (f) {
        case 0: CALL(GetConsoleScreenBufferInfo(b, q)); break;
        case 1: CALL(GetConsoleScreenBufferInfoEx(b, q)); break;
        case 2: CALL(SetConsoleScreenBufferInfoEx(b, q)); break;
        case 3: CALL(GetConsoleCursorInfo(b, q)); break;
        case 4: CALL(SetConsoleCursorInfo(b, q)); break;
        case 5: CALL(ScrollConsoleScreenBufferW(b, q, NULL, at, ci)); break;
        case 6: CALL(ScrollConsoleScreenBufferW(b, &r, q, at, ci)); break;
        case 7: CALL(ScrollConsoleScreenBufferW(b, &r, NULL, at, q)); break;
        case 8: CALL(WriteConsoleOutputW(b, ci, sz, zero, q)); break;
        case 9: CALL(ReadConsoleOutputW(b, ci, sz, zero, q)); break;
        case 10: CALL(SetConsoleWindowInfo(b, TRUE, q)); break;
        case 11: CALL(GetCurrentConsoleFont(b, FALSE, q)); break;
        case 12: CALL(SetConsoleTitleW(q)); break;
        case 13: CALL(GetConsoleTitleW(q, 40)); break;
        }
        ROW(NULL);
    }
}

/* ==== tests/procscope_581.c lines 664 to 671 and 747 to 751 in their exact form: what is in the handle afterwards ==== */
static const char *hstate(HANDLE h, HANDLE before) { return !h ? "zero" : h == before ? "unchanged" : "new"; }
static void grp_cidexact(int arg)
{
    PF(NTS, (WINAPI *op))(HANDLE *, DWORD, OAttr *, HANDLE *) = GET(g_nt, "NtOpenProcess");
    PF(NTS, (WINAPI *ot))(HANDLE *, DWORD, OAttr *, HANDLE *) = GET(g_nt, "NtOpenThread");
    DWORD self = GetCurrentProcessId();
    WCHAR me[MAX_PATH], cmd[MAX_PATH + 40];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE nh = NULL, old, cid[2];
    OAttr oa;
    int i;
    (void)arg;
    memset(&oa, 0, sizeof oa); oa.Length = sizeof oa;
    if (CASE("664.own_process_and_thread")) {
        cid[0] = (HANDLE)(ULONG_PTR)self; cid[1] = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
        CALL(op(&nh, PROCESS_QUERY_LIMITED_INFORMATION, &oa, cid));
        ROWST("handle=%s same_process=%d", hstate(nh, NULL), GetProcessId(nh) == self);
        if (nh) CloseHandle(nh);
    } else nh = SENT;
    old = nh;
    if (CASE("667.thread_id_7FFFFFFC")) {
        cid[0] = (HANDLE)(ULONG_PTR)self; cid[1] = (HANDLE)(ULONG_PTR)0x7FFFFFFC;
        CALL(op(&nh, PROCESS_QUERY_LIMITED_INFORMATION, &oa, cid));
        ROWST("handle=%s", hstate(nh, old));
    }
    if (sizeof(void *) == 8) {
        if (CASE("670.process_id_upper_bit")) {
            cid[1] = NULL; cid[0] = (HANDLE)(ULONG_PTR)(self | 1ull << 32);
            CALL(op(&nh, PROCESS_QUERY_LIMITED_INFORMATION, &oa, cid));
            ROWST("handle=%s", hstate(nh, old));
        }
        if (CASE("672.thread_id_upper_bit")) {
            cid[1] = (HANDLE)(ULONG_PTR)(GetCurrentThreadId() | 1ull << 32); cid[0] = (HANDLE)(ULONG_PTR)self;
            CALL(op(&nh, PROCESS_QUERY_LIMITED_INFORMATION, &oa, cid));
            ROWST("handle=%s", hstate(nh, old));
        }
    }
    GetModuleFileNameW(NULL, me, MAX_PATH);
    _snwprintf(cmd, MAX_PATH + 40, L"\"%ls\" wait", me);
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    if (!CreateProcessW(me, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) return;
    for (i = 0; i < 4; i++) {
        static const char *const n[] = { "747.child_with_its_thread", "751.own_process_with_childs_thread", "752.NtOpenThread.own_process_with_childs_thread", "NtOpenThread.child_with_its_thread" };
        if (!CASE("%s", n[i])) continue;
        old = nh;
        cid[1] = (HANDLE)(ULONG_PTR)pi.dwThreadId;
        cid[0] = (HANDLE)(ULONG_PTR)(i == 0 || i == 3 ? pi.dwProcessId : self);
        CALL((i < 2 ? op : ot)(&nh, i < 2 ? PROCESS_QUERY_LIMITED_INFORMATION : THREAD_QUERY_LIMITED_INFORMATION, &oa, cid));
        ROWST("handle=%s", hstate(nh, old));
        if (!g_ret && nh && !g_exc) CloseHandle(nh);
    }
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}

/* ==== are all process and thread ids multiples of 4 ==== */
static DWORD WINAPI id_thread(void *p) { (void)p; return 0; }
static void grp_ids(int arg)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPTHREAD, 0);
    PROCESSENTRY32W pe;
    THREADENTRY32 te;
    char log[700] = "";
    int n = 0, odd = 0, i;
    (void)arg;
    pe.dwSize = sizeof pe; te.dwSize = sizeof te;
    if (Process32FirstW(s, &pe)) do { if (n++ < 50) sprintf(log + strlen(log), "%lu ", pe.th32ProcessID); odd += (pe.th32ProcessID & 3) != 0; } while (Process32NextW(s, &pe));
    NOTE("processes", "count=%d: %s", n, log);
    if (CASE("processes")) { g_ret = odd == 0; g_err = SEED; g_exc = 0; ROW("(1: all are multiples of 4) others=%d", odd); }
    n = odd = 0; log[0] = 0;
    if (Thread32First(s, &te)) do { if (n++ < 50) sprintf(log + strlen(log), "%lu ", te.th32ThreadID); odd += (te.th32ThreadID & 3) != 0; } while (Thread32Next(s, &te));
    NOTE("threads", "count=%d: %s", n, log);
    if (CASE("threads")) { g_ret = odd == 0; g_err = SEED; g_exc = 0; ROW("(1: all are multiples of 4) others=%d", odd); }
    odd = 0; log[0] = 0;
    for (i = 0; i < 200; i++) {
        DWORD id = 1;
        CloseHandle(CreateThread(NULL, 0, id_thread, NULL, 0, &id));
        if (i < 50) sprintf(log + strlen(log), "%lu ", id);
        odd += (id & 3) != 0;
    }
    NOTE("new_threads", "%s", log);
    if (CASE("new_threads")) { g_ret = odd == 0; g_err = SEED; g_exc = 0; ROW("(1: all are multiples of 4) others=%d", odd); }
    for (i = 1; i < 4; i++) {
        HANDLE h;
        if (!CASE("OpenProcess.own_id_plus_%d", i)) continue;
        CALL(h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId() + (DWORD)i)); g_ret = g_ret != 0;
        ROW("same_process=%d", h && GetProcessId(h) == GetCurrentProcessId());
    }
    for (i = 1; i < 4; i++) {
        HANDLE h;
        if (!CASE("OpenThread.own_id_plus_%d", i)) continue;
        CALL(h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId() + (DWORD)i)); g_ret = g_ret != 0;
        ROW("same_thread=%d", h && GetThreadId(h) == GetCurrentThreadId());
    }
}

/* ==== FSCTL_ENUM_USN_DATA on handles that are no volume ==== */
static void grp_usn(int arg)
{
    static const char *const hn[] = { "file.read", "file.read_write", "file.attributes_only", "folder.read", "root_folder.read", "volume.read", "volume.attributes_only" };
    static const DWORD ac[] = { GENERIC_READ, GENERIC_READ | GENERIC_WRITE, FILE_READ_ATTRIBUTES, GENERIC_READ, GENERIC_READ, GENERIC_READ, FILE_READ_ATTRIBUTES };
    static LONGLONG out[8192];
    WCHAR p[MAX_PATH];
    int i, ov;
    (void)arg;
    for (i = 0; i < 7; i++) for (ov = 0; ov < 2; ov++) {
        struct { DWORDLONG ref; LONGLONG lo, hi; } m = { 0, 0, 0x7FFFFFFFFFFFFFFFLL };
        const WCHAR *n = i < 3 ? path_in(p, L"usn.txt") : i == 3 ? path_in(p, L".") : i == 4 ? L"C:\\" : L"\\\\.\\C:";
        OVERLAPPED o;
        DWORD got = 0x5555;
        HANDLE h;
        if (!CASE("%s.%s", hn[i], ov ? "overlapped" : "plain")) continue;
        if (i < 3) CloseHandle(CreateFileW(n, GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL));
        h = CreateFileW(n, ac[i], 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | (ov ? FILE_FLAG_OVERLAPPED : 0), NULL);
        if (h == INVALID_HANDLE_VALUE) { char s[40]; snprintf(s, sizeof s, "open_%lu", GetLastError()); SKIPROW(s); continue; }
        memset(&o, 0, sizeof o); o.Internal = 0x7777; o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CALL(DeviceIoControl(h, FSCTL_ENUM_USN_DATA, &m, sizeof m, out, sizeof out, &got, ov ? &o : NULL));
        if (g_ret) got = 1;
        ROW("bytes=%lX internal=%lX event=%d", got, (DWORD)o.Internal, WaitForSingleObject(o.hEvent, 0) == 0);
        CloseHandle(o.hEvent); CloseHandle(h);
    }
}
#endif

static const Group groups[] = {
    { "sys_env", grp_env, 0, 0, 5000 },
#if PART == 1
    { "dwburst", grp_dwburst, 0, 0, 40000 },
    { "dwrename", grp_dwrename, 0, 0, 40000 },
    { "envdup", grp_envdup, 0, 0, 10000 },
    { "envprot", grp_envprot, 0, 0, 25000 },
    { "devfile", grp_devfile, 0, 0, 10000 },
    { "concount", grp_concount, 0, 0, 5000 },
    { "times", grp_times, 0, 0, 10000 },
    { "apcarg", grp_apcarg, 0, 0, 5000 },
    { "cid", grp_cid, 0, 0, 5000 },
#elif PART == 3
    { "conbuf", grp_conbuf, 0, 0, 10000 },
    { "cidexact", grp_cidexact, 0, 0, 5000 },
    { "ids", grp_ids, 0, 0, 5000 },
    { "usn", grp_usn, 0, 0, 8000 },
#else
    { "conread", grp_conread, 0, 0, 25000 },
    { "lastclose", grp_lastclose, 0, 0, 30000 },
    { "pool", grp_pool, 0, 0, 30000 },
    { "reset", grp_reset, 0, 0, 25000 },
#endif
};

int main(int argc, char **argv) { return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), PART == 1 ? "q1440sys" : PART == 2 ? "q1440sys2" : "q1440sys3"); }
