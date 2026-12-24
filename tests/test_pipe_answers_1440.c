/*
 * Named pipes answer as recorded on Windows 11 26100 (wave 1440, topic PIPE-ANSWERS). The helpers are those of test_pipe_whole_1440.c.
 *
 *  pieces   PCP-8, ASV-3: small writes that nobody reads fill the quota by their bytes (run 25 HO 2; bug: 43 of 16 bytes into 4096, the next one
 *           waited, and a program that writes first and reads later hung), in one process and between two, bytes and messages. All of it
 *           arrives in order, and a large write waits all the same, also when another process has the same end (PAO-1; bug: done at once).
 *  rights   PIPE-CPI-1: what a client is asked for (run 20 DM 3; bug: GENERIC_WRITE refused where the descriptor leaves out the right 4).
 *  create   PCP-7: NamedPipeType 2 and 3, instance limits above 255 (run 25 HO 1; bug: C000000D).
 */
#define main whole_main
#include "test_pipe_whole_1440.c"
#undef main
#include <winternl.h>
#include <sddl.h>

typedef NTSTATUS (NTAPI *cnpf_t)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *);
typedef NTSTATUS (NTAPI *open_t)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *qfile_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
typedef NTSTATUS (NTAPI *qobj_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *qdir_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, int, BOOLEAN, UNICODE_STRING *, BOOLEAN);
static void ustr(UNICODE_STRING *u, WCHAR *s) { u->Buffer = s; u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = (USHORT)(u->Length + 2); }
#define NT(t, n) ((t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), n))

/* ---- pieces */
static BYTE at(DWORD i) { return (BYTE)(i * 7 + (i >> 8) * 31 + (i >> 16) * 13); }
static BOOL host_allows(DWORD pieces)   /* one that the host lets a socket hold (net.core.wmem_max) */
{
    char l[40] = "212992";   /* (an older kernel does not show it here) */ FILE *f = fopen("Z:\\proc\\sys\\net\\core\\wmem_max", "r");
    if (f) { fgets(l, sizeof l, f); fclose(f); }
    return strtoul(l, NULL, 10) / 512 >= pieces;
}
static ULONG waiting(HANDLE h)   /* ReadDataAvailable */
{
    ULONG b[10] = { 0 }; IO_STATUS_BLOCK io; NTSTATUS st = NT(qfile_t, "NtQueryInformationFile")(h, &io, b, sizeof b, 24);
    CHECK(!st, "class 24: %lx", (long)st);
    return b[5];
}
/* writes pieces of `size` bytes until one is pending: how many were done at once */
static DWORD fill_with(HANDLE h, DWORD size, DWORD most, OVERLAPPED *o)
{
    DWORD k = 0;
    for (; k < most; k++) {
        static BYTE b[64]; DWORD n = 0;   /* (the pending one keeps it) */
        for (DWORD i = 0; i < size; i++) b[i] = at(k * size + i);
        ResetEvent(o->hEvent);
        if (WriteFile(h, b, size, &n, o)) continue;
        CHECK(GetLastError() == ERROR_IO_PENDING, "write %lu: %lu", k, GetLastError());
        break;
    }
    return k;
}
static void take_all(const char *t, HANDLE h, DWORD size, DWORD total, BOOL messages)
{
    DWORD got = 0, bad = 0, n = 0;
    while (got < total && ReadFile(h, in, messages ? 64 : 4096, &n, NULL)) {
        if (messages) bad += n != size;
        for (DWORD i = 0; i < n; i++) bad += in[i] != at(got + i);
        got += n;
        if (!n) break;
    }
    CHECK(got == total && !bad, "%s: read %lu of %lu, %lu wrong, error %lu", t, got, total, bad, GetLastError());
}
static const struct { BOOL messages; DWORD quota, size; } piece[] = { { FALSE, 4096, 16 }, { TRUE, 4096, 16 }, { FALSE, 4096, 2 }, { TRUE, 4096, 2 }, { FALSE, 65536, 50 }, { FALSE, 65536, 1 } };
static void one_process(void)
{
    for (int i = 0; i < 6; i++) for (int from_client = 0; from_client < 2; from_client++) {
        const DWORD size = piece[i].size, want = piece[i].quota / size; char t[100]; DWORD n; OVERLAPPED o = { 0 };
        if (!host_allows(want)) { printf("no verdict: the host holds less than %lu pieces: left out\n", want); continue; }
        if (i == 5 && from_client) continue;
        sprintf(t, "%s, %lu into %lu, the %s writes", piece[i].messages ? "messages" : "bytes", size, piece[i].quota, from_client ? "client" : "server");
        HANDLE s = server("fill", FILE_FLAG_OVERLAPPED * !from_client, piece[i].messages, piece[i].quota, FALSE), c = client("fill", from_client ? FILE_FLAG_OVERLAPPED : 0, piece[i].messages, FALSE);
        HANDLE w = from_client ? c : s, r = from_client ? s : c;
        o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        const DWORD k = fill_with(w, size, want + 1, &o);
        CHECK(k == want, "%s: %lu done at once, not %lu", t, k, want);
        if (k <= want) {
            CHECK(waiting(r) == (k + 1) * size, "%s: ReadDataAvailable %lu, not %lu", t, waiting(r), (k + 1) * size);
            take_all(t, r, size, (k + 1) * size, piece[i].messages);
            CHECK(GetOverlappedResultEx(w, &o, &n, SOON, FALSE) && n == size, "%s: the waiting one: %lu, %lu bytes", t, GetLastError(), n);
        }
        CloseHandle(o.hEvent); CloseHandle(c); CloseHandle(s);
    }
    /* the program that hung: writes first, reads later, in one thread */
    call a; DWORD n;
    for (int m = 0; m < 2; m++) {
        HANDLE s = server("later", 0, m, 4096, FALSE), c = client("later", 0, m, FALSE);
        for (int k = 0; k < 256; k++) {
            for (int i = 0; i < 16; i++) big[i] = at(k * 16 + i);
            if (k < 40) { CHECK(WriteFile(c, big, 16, &n, NULL), "%lu", GetLastError()); continue; }
            memset(&a, 0, sizeof a); a.h = c; a.what = WRITE; a.data = big; a.size = 16; a.thread = CreateThread(NULL, 0, call_thread, &a, 0, &a.tid);
            const BOOL ok = over(&a, SOON);
            CHECK(ok && a.ok, "a blocking write %d of 16 bytes into 4096 %s", k + 1, ok ? "fails" : "waits");
            if (!ok) { CancelSynchronousIo(a.thread); over(&a, SOON); CloseHandle(c); CloseHandle(s); return; }
            CloseHandle(a.thread);
        }
        take_all("written first, read later", s, 16, 4096, m);
        CloseHandle(c); CloseHandle(s);
    }
}
static int child_pieces(int i)
{
    const DWORD size = piece[i].size, want = piece[i].quota / size; DWORD n = 0; OVERLAPPED o = { 0 }; call a;
    HANDLE h = client("two", FILE_FLAG_OVERLAPPED, piece[i].messages, FALSE);
    o.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    const DWORD k = fill_with(h, size, want + 1, &o);
    /* (a socket takes 342 messages before anybody looks at the quota: one more than recorded between two processes, as before) */
    CHECK(k == want || (i == 1 && k == want + 1), "two processes, %lu into %lu%s: %lu done at once, not %lu", size, piece[i].quota, piece[i].messages ? ", messages" : "", k, want);
    SetEvent(event("filled"));
    CHECK(GetOverlappedResultEx(h, &o, &n, 5000, FALSE) && n == size, "the waiting one: %lu, %lu bytes", GetLastError(), n);
    CloseHandle(h);
    /* a handle that is not overlapped; then a large write waits, however many pieces went before */
    h = client("two_sync", 0, piece[i].messages, FALSE);
    for (DWORD j = 0; j < want; j++) {
        for (DWORD b = 0; b < size; b++) big[b] = at(j * size + b);
        if (j < 40) { CHECK(WriteFile(h, big, size, &n, NULL), "%lu", GetLastError()); continue; }
        if (j == want - 1 || j == 200) { start(&a, h, WRITE, big, size); if (!over(&a, SOON)) { CHECK(0, "a blocking write %lu of %lu bytes waits", j + 1, size); return fails; } CloseHandle(a.thread); continue; }
        CHECK(WriteFile(h, big, size, &n, NULL), "%lu", GetLastError());
    }
    if (!piece[i].messages) {
        for (DWORD b = 0; b < 600000; b++) big[b] = at(piece[i].quota / size * size + b);
        start(&a, h, WRITE, big, 600000);
        CHECK(!over(&a, 0), "600000 bytes into a full pipe do not wait");
    }
    SetEvent(event("filled"));
    if (!piece[i].messages) CHECK(over(&a, 5000) && a.ok && a.n == 600000, "the large write: %d, %lu, %lu", a.ok, a.err, a.n);
    await("read");
    return fails;
}
static void two_processes(int i)
{
    const DWORD size = piece[i].size, want = piece[i].quota / size; char args[40]; HANDLE filled = event("filled");
    if (!host_allows(want)) { printf("no verdict: the host holds less than %lu pieces: left out\n", want); return; }
    HANDLE s = server("two", 0, piece[i].messages, piece[i].quota, FALSE), s2 = server("two_sync", 0, piece[i].messages, piece[i].quota, FALSE), event_or_end[2];
    sprintf(args, "child_pieces %d", i);
    event_or_end[0] = filled; event_or_end[1] = run(args, NULL);
    connected(s);
    CHECK(WaitForMultipleObjects(2, event_or_end, FALSE, 5000) == 0, "the child has not filled the pipe");
    if (!fails) take_all("two processes", s, size, (want + 1) * size, piece[i].messages);
    CloseHandle(s);
    connected(s2);
    CHECK(WaitForMultipleObjects(2, event_or_end, FALSE, 5000) == 0, "the child has not filled the pipe of blocking writes");
    take_all("two processes, blocking", s2, size, want * size + (piece[i].messages ? 0 : 600000), piece[i].messages);
    tell("read");
    ended(event_or_end[1], "pieces");
    CloseHandle(s2); CloseHandle(filled);
}
/* one client end in two processes, as a standard output that is passed on: the first writes small pieces and ends */
static int child_small(HANDLE h)
{
    DWORD n;
    for (int k = 0; k < 100; k++) {
        for (int i = 0; i < 16; i++) big[i] = at(k * 16 + i);
        CHECK(WriteFile(h, big, 16, &n, NULL), "small write %d: %lu", k, GetLastError());
    }
    return fails;
}
static int child_large(HANDLE h)
{
    call a;
    for (DWORD i = 0; i < 600000; i++) big[i] = at(1600 + i);
    start(&a, h, WRITE, big, 600000);
    CHECK(!over(&a, 0), "600000 bytes after the small pieces of another process do not wait");
    tell("filled");
    CHECK(over(&a, 5000) && a.ok && a.n == 600000, "the large write: %d, %lu, %lu", a.ok, a.err, a.n);
    return fails;
}
static void one_end(void)
{
    char args[60]; HANDLE large;
    HANDLE s = server("one_end", 0, FALSE, 4096, FALSE), c = client("one_end", 0, FALSE, TRUE);
    connected(s);
    sprintf(args, "child_small %llu", (unsigned long long)(ULONG_PTR)c); ended(run(args, NULL), "small pieces");
    sprintf(args, "child_large %llu", (unsigned long long)(ULONG_PTR)c); large = run(args, NULL);
    CloseHandle(c);
    await("filled");
    take_all("one end, two processes", s, 16, 1600 + 600000, FALSE);
    ended(large, "a large write");
    CloseHandle(s);
}

/* ---- rights: run 20, p34_sweep309 pipe.descriptor_*, x64 and x86 alike */
#define NO5 5u                       /* CreateFile fails with it */
#define DENIED 0xC0000022u
static const DWORD wants[] = { GENERIC_READ, GENERIC_WRITE, GENERIC_READ | GENERIC_WRITE, FILE_WRITE_DATA, FILE_READ_DATA, FILE_GENERIC_WRITE, 4, FILE_WRITE_ATTRIBUTES, 0, READ_CONTROL };
static const struct { const char *sd; DWORD win[10], nt[10]; } rights[] = {
    { "D:(A;;0x12019b;;;WD)", { 0x120089, 0x120196, 0x12019F, 0x100082, 0x100081, 0x120196, 0x100084, 0x100180, 0x100080, 0x120080 },
                              { 0x120089, 0x120116, 0x12019F, 2, 1, 0x120116, DENIED, 0x100, DENIED, 0x20000 } },
    { "D:(A;;0x12019f;;;WD)", { 0x120089, 0x120196, 0x12019F, 0x100082, 0x100081, 0x120196, 0x100084, 0x100180, 0x100080, 0x120080 },
                              { 0x120089, 0x120116, 0x12019F, 2, 1, 0x120116, DENIED, 0x100, DENIED, 0x20000 } },
    { "D:(A;;0x120089;;;WD)", { 0x120089, NO5, NO5, NO5, 0x100081, NO5, 0x100084, NO5, 0x100080, 0x120080 },
                              { 0x120089, DENIED, DENIED, DENIED, 1, DENIED, DENIED, DENIED, DENIED, 0x20000 } },
    { "D:(A;;0x100002;;;WD)", { NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5 },
                              { DENIED, DENIED, DENIED, 2, DENIED, DENIED, DENIED, DENIED, DENIED, 0x20000 } },
    { "D:", { NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5 },
            { DENIED, DENIED, DENIED, DENIED, DENIED, DENIED, DENIED, DENIED, DENIED, 0x20000 } },
    { "D:(A;;0x120116;;;WD)", { NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5, NO5 },
                              { DENIED, 0x120116, DENIED, 2, DENIED, 0x120116, DENIED, 0x100, DENIED, 0x20000 } } };
static DWORD granted(HANDLE h)
{
    ULONG b[14] = { 0 }; NTSTATUS st = NT(qobj_t, "NtQueryObject")(h, 0, b, sizeof b, NULL);
    CHECK(!st, "NtQueryObject: %lx", (long)st);
    return b[1];
}
static void test_rights(void)
{
    WCHAR nt[100], name[100]; UNICODE_STRING u; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io;
    swprintf(name, 100, L"\\\\.\\pipe\\tt_answers_%lu", GetCurrentProcessId()); swprintf(nt, 100, L"\\??\\pipe\\tt_answers_%lu", GetCurrentProcessId());
    ustr(&u, nt); InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE, NULL, NULL);
    for (int d = 0; d < 6; d++) for (int w = 0; w < 10; w++) for (int by_nt = 0; by_nt < 2; by_nt++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; HANDLE c = NULL; DWORD got; const DWORD want = by_nt ? rights[d].nt[w] : rights[d].win[w];
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(rights[d].sd, SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL), "%s: %lu", rights[d].sd, GetLastError());
        HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, 0, 1, 4096, 4096, 0, &sa);
        CHECK(s != INVALID_HANDLE_VALUE, "CreateNamedPipe %s: %lu", rights[d].sd, GetLastError());
        if (by_nt) { got = (DWORD)NT(open_t, "NtOpenFile")(&c, wants[w], &oa, &io, 0, 0); if (!got) got = granted(c); else c = NULL; }
        else { c = CreateFileW(name, wants[w], 0, NULL, OPEN_EXISTING, 0, NULL); if (c == INVALID_HANDLE_VALUE) { got = GetLastError(); c = NULL; } else got = granted(c); }
        CHECK(got == want, "%s, %s for %lx: %lx, not %lx", rights[d].sd, by_nt ? "NtOpenFile" : "CreateFile", wants[w], got, want);
        if (c) CloseHandle(c);
        CloseHandle(s); LocalFree(sa.lpSecurityDescriptor);
    }
}

/* ---- create */
static NTSTATUS create(HANDLE *h, ULONG disp, ULONG type, ULONG rmode, ULONG max)
{
    WCHAR nt[100]; UNICODE_STRING u; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; LARGE_INTEGER t; t.QuadPart = -500000;
    swprintf(nt, 100, L"\\??\\pipe\\tt_answers_%lu", GetCurrentProcessId());
    ustr(&u, nt); InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE, NULL, NULL);
    *h = NULL;
    return NT(cnpf_t, "NtCreateNamedPipeFile")(h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, 3, disp, 0, type, rmode, 0, max, 4096, 4096, &t);
}
static LONGLONG listed(void)   /* AllocationSize of its line in the list of pipes */
{
    HANDLE d = CreateFileW(L"\\\\.\\pipe\\", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL); IO_STATUS_BLOCK io; WCHAR name[60]; UNICODE_STRING u; ULONGLONG b[80] = { 0 };
    CHECK(d != INVALID_HANDLE_VALUE, "\\\\.\\pipe\\: %lu", GetLastError());
    swprintf(name, 60, L"tt_answers_%lu", GetCurrentProcessId()); ustr(&u, name);
    NTSTATUS st = NT(qdir_t, "NtQueryDirectoryFile")(d, NULL, NULL, NULL, &io, b, sizeof b, 1, TRUE, &u, TRUE);
    CHECK(!st, "NtQueryDirectoryFile: %lx", (long)st);
    CloseHandle(d);
    return (LONGLONG)b[6];
}
static void looks_like(const char *t, HANDLE h, ULONG type, ULONG max, DWORD flags)
{
    ULONG b[10] = { 0 }; IO_STATUS_BLOCK io; DWORD f = 99, m = 99; LONGLONG l;
    NTSTATUS st = NT(qfile_t, "NtQueryInformationFile")(h, &io, b, sizeof b, 24);
    CHECK(!st && b[0] == type && b[2] == max, "%s: class 24: %lx, type %lu, max %lx, not %lu, %lx", t, (long)st, b[0], b[2], type, max);
    CHECK(GetNamedPipeInfo(h, &f, NULL, NULL, &m) && f == flags && m == min(max, 255), "%s: GetNamedPipeInfo: flags %lx, max %lu", t, f, m);
    CHECK((l = listed()) == (LONGLONG)max, "%s: listed with AllocationSize %lld", t, l);
}
static void test_create(void)
{
    static const struct { ULONG type, rmode, max; ULONG status, flags; } row[] = {
        { 0, 0, 1, 0, 1 }, { 1, 0, 1, 0, 5 }, { 1, 1, 1, 0, 5 }, { 0, 1, 1, 0xC000000D, 0 }, { 2, 0, 1, 0, 9 }, { 3, 0, 1, 0, 0xD }, { 3, 1, 1, 0, 0xD }, { 2, 1, 1, 0xC000000D, 0 },
        { 4, 0, 1, 0xC000000D, 0 }, { 5, 0, 1, 0xC000000D, 0 }, { 0x80000000, 0, 1, 0xC000000D, 0 }, { 0, 2, 1, 0xC000000D, 0 }, { 0, 0, 0, 0xC000000D, 0 },
        { 0, 0, 254, 0, 1 }, { 0, 0, 255, 0, 1 }, { 0, 0, 256, 0, 1 }, { 0, 0, 1000, 0, 1 }, { 0, 0, 0x7FFFFFFF, 0, 1 }, { 0, 0, 0xFFFFFFFF, 0, 1 } };
    static const struct { DWORD max, stored; } w32[] = { { 255, 0xFFFFFFFF }, { 254, 254 }, { 1, 1 }, { 256, 0 }, { 0, 0 }, { 2147483647, 0 } };
    HANDLE h, h2; char t[100]; DWORD n; WCHAR name[100];
    for (int i = 0; i < (int)(sizeof row / sizeof *row); i++) {
        sprintf(t, "type %lx, read mode %lu, max %lx", row[i].type, row[i].rmode, row[i].max);
        NTSTATUS st = create(&h, 2, row[i].type, row[i].rmode, row[i].max);
        CHECK((ULONG)st == row[i].status, "%s: %lx", t, (long)st);
        if (st) continue;
        looks_like(t, h, row[i].type, row[i].max, row[i].flags);
        st = create(&h2, 3, row[i].type, row[i].rmode, row[i].max);
        CHECK((ULONG)st == (row[i].max == 1 ? 0xC00000AB : 0), "%s: a second one: %lx", t, (long)st);
        if (!st) CloseHandle(h2);
        CloseHandle(h);
    }
    swprintf(name, 100, L"\\\\.\\pipe\\tt_answers_%lu", GetCurrentProcessId());
    for (int i = 0; i < 6; i++) {
        sprintf(t, "CreateNamedPipe, max %lu", w32[i].max);
        h = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_REJECT_REMOTE_CLIENTS, w32[i].max, 4096, 4096, 0, NULL);
        CHECK(w32[i].stored ? h != INVALID_HANDLE_VALUE : h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "%s: %lu", t, GetLastError());
        if (h == INVALID_HANDLE_VALUE) continue;
        looks_like(t, h, 2, w32[i].stored, 9);
        CloseHandle(h);
    }
    /* type 3 is a message pipe that works */
    if (!create(&h, 2, 3, 1, 1000)) {
        h2 = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(h2 != INVALID_HANDLE_VALUE, "the client of a pipe of type 3: %lu", GetLastError());
        CHECK(WriteFile(h2, "ab", 2, &n, NULL) && WriteFile(h2, "cde", 3, &n, NULL), "WriteFile: %lu", GetLastError());
        OVERLAPPED o = { 0 }; n = 0;
        BOOL ok = ReadFile(h, in, 100, NULL, &o) || GetLastError() == ERROR_IO_PENDING;
        CHECK(ok && GetOverlappedResultEx(h, &o, &n, SOON, FALSE) && n == 2, "the first message: %lu, %lu bytes", GetLastError(), n);
        CloseHandle(h2); CloseHandle(h);
    }
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : ""; const BOOL child = !strncmp(what, "child_", 6);
    parent = child ? strtoul(argv[argc - 1], NULL, 10) : GetCurrentProcessId();
    big = calloc(1, LONG_MSG + 64); in = calloc(1, 4 * LONG_MSG);
    setvbuf(stdout, NULL, _IONBF, 0);
    CreateThread(NULL, 0, too_long, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    if (!strcmp(what, "pieces")) { one_process(); for (int i = 0; i < 5; i++) two_processes(i); one_end(); }
    else if (!strcmp(what, "rights")) test_rights();
    else if (!strcmp(what, "create")) test_create();
    else if (!strcmp(what, "child_pieces")) child_pieces(atoi(argv[2]));
    else if (!strcmp(what, "child_small")) child_small((HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 10));
    else if (!strcmp(what, "child_large")) child_large((HANDLE)(ULONG_PTR)_strtoui64(argv[2], NULL, 10));
    else fails = printf("which test?\n");
    if (!child) printf("%s: %lu ms\n", what, GetTickCount() - t0);
    if (!child) printf(fails ? "PIPE ANSWERS FAIL (%d)\n" : "PIPE ANSWERS OK\n", fails);
    TerminateProcess(GetCurrentProcess(), fails != 0);
}
