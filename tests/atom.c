/* Atom tables: local and global atoms (kernel32), Rtl atom tables and Nt*Atom (ntdll), the user atom
 * table behind RegisterWindowMessage/RegisterClipboardFormat (user32). The global and user tables
 * belong to the session: every process gets the same values, references survive the process that
 * made them, a process killed while holding the table's lock does not block the others. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <winternl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef USHORT RTL_ATOM;
typedef void *RTL_ATOM_TABLE;
static NTSTATUS (WINAPI *pRtlCreateAtomTable)(ULONG, RTL_ATOM_TABLE *);
static NTSTATUS (WINAPI *pRtlDestroyAtomTable)(RTL_ATOM_TABLE);
static NTSTATUS (WINAPI *pRtlEmptyAtomTable)(RTL_ATOM_TABLE, BOOLEAN);
static NTSTATUS (WINAPI *pRtlAddAtomToAtomTable)(RTL_ATOM_TABLE, const WCHAR *, RTL_ATOM *);
static NTSTATUS (WINAPI *pRtlLookupAtomInAtomTable)(RTL_ATOM_TABLE, const WCHAR *, RTL_ATOM *);
static NTSTATUS (WINAPI *pRtlDeleteAtomFromAtomTable)(RTL_ATOM_TABLE, RTL_ATOM);
static NTSTATUS (WINAPI *pRtlQueryAtomInAtomTable)(RTL_ATOM_TABLE, RTL_ATOM, ULONG *, ULONG *, WCHAR *, ULONG *);
static NTSTATUS (WINAPI *pRtlPinAtomInAtomTable)(RTL_ATOM_TABLE, RTL_ATOM);
static NTSTATUS (WINAPI *pNtAddAtom)(const WCHAR *, ULONG, RTL_ATOM *);
static NTSTATUS (WINAPI *pNtFindAtom)(const WCHAR *, ULONG, RTL_ATOM *);
static NTSTATUS (WINAPI *pNtDeleteAtom)(RTL_ATOM);
static NTSTATUS (WINAPI *pNtQueryInformationAtom)(RTL_ATOM, int, void *, ULONG, ULONG *);
#define ST_WAS_LOCKED ((NTSTATUS)0x40000019)
#define ST_INVALID_HANDLE ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define ST_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023)
#define ST_NAME_INVALID ((NTSTATUS)0xC0000033)
#define ST_NAME_NOT_FOUND ((NTSTATUS)0xC0000034)

static void init_ntdll(void)
{
    HMODULE n = GetModuleHandleA("ntdll.dll");
#define LOAD(f) p##f = (void *)GetProcAddress(n, #f); if (!p##f) { printf("FAIL: no %s\n", #f); fails++; }
    LOAD(RtlCreateAtomTable) LOAD(RtlDestroyAtomTable) LOAD(RtlEmptyAtomTable) LOAD(RtlAddAtomToAtomTable)
    LOAD(RtlLookupAtomInAtomTable) LOAD(RtlDeleteAtomFromAtomTable) LOAD(RtlQueryAtomInAtomTable) LOAD(RtlPinAtomInAtomTable)
    LOAD(NtAddAtom) LOAD(NtFindAtom) LOAD(NtDeleteAtom) LOAD(NtQueryInformationAtom)
#undef LOAD
}

static void fill(char *s, int n) { for (int i = 0; i < n; i++) s[i] = "abcdefghij"[i % 10]; s[n] = 0; }
static void fillw(WCHAR *s, int n) { for (int i = 0; i < n; i++) s[i] = "abcdefghij"[i % 10]; s[n] = 0; }

/* ---- GlobalAddAtom / GlobalFindAtom / GlobalDeleteAtom / GlobalGetAtomName ---- */
static void test_global(void)
{
    char name[64], buf[300]; WCHAR wname[64], wbuf[300];
    snprintf(name, sizeof name, "TitaniaAtom.%lu", GetCurrentProcessId());
    MultiByteToWideChar(CP_ACP, 0, name, -1, wname, 64);
    SetLastError(0xdeadbeef);
    ATOM a = GlobalAddAtomA(name);
    CHECK(a >= 0xC000 && GetLastError() == 0xdeadbeef);
    CHECK(GlobalAddAtomW(wname) == a);                               /* A and W: one atom */
    CharUpperA(name); CHECK(GlobalFindAtomA(name) == a);             /* case-insensitive */
    CharLowerW(wname); CHECK(GlobalFindAtomW(wname) == a);
    SetLastError(0xdeadbeef);
    CHECK(GlobalFindAtomA("TitaniaAtom.not-there") == 0 && GetLastError() == ERROR_FILE_NOT_FOUND);
    /* the name as first given */
    memset(buf, '.', sizeof buf);
    UINT n = GlobalGetAtomNameA(a, buf, 64);
    snprintf(name, sizeof name, "TitaniaAtom.%lu", GetCurrentProcessId());
    CHECK(n == strlen(name) && !strcmp(buf, name));
    /* too small: A truncates with a NUL and fails with ERROR_MORE_DATA */
    memset(buf, '.', sizeof buf); SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameA(a, buf, 6) == 0 && GetLastError() == ERROR_MORE_DATA && !memcmp(buf, name, 5) && buf[5] == 0 && buf[6] == '.');
    /* W fills the whole buffer without a terminator and returns its size */
    for (int i = 0; i < 20; i++) wbuf[i] = '.';
    SetLastError(0xdeadbeef);   /* and sets no error (Windows 10.0.26100) */
    CHECK(GlobalGetAtomNameW(a, wbuf, 6) == 6 && wbuf[0] == 'T' && wbuf[5] == 'i' && wbuf[6] == '.' && GetLastError() == 0xdeadbeef);
    /* exact fit without room for the terminator: the whole name, no NUL, no error */
    size_t len = strlen(name);
    for (int i = 0; i < 64; i++) wbuf[i] = '.';
    SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameW(a, wbuf, (int)len) == len && GetLastError() == 0xdeadbeef && wbuf[len] == '.');
    /* zero-sized buffers are not touched */
    memset(buf, '.', 10); SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameA(a, buf, 0) == 0 && buf[0] == '.' && GetLastError() == ERROR_MORE_DATA);
    wbuf[0] = '.'; CHECK(GlobalGetAtomNameW(a, wbuf, 0) == 0 && wbuf[0] == '.');
    /* reference counted: two adds above + this one */
    CHECK(GlobalAddAtomA(name) == a);
    CHECK(GlobalDeleteAtom(a) == 0 && GlobalFindAtomA(name) == a);
    CHECK(GlobalDeleteAtom(a) == 0 && GlobalFindAtomA(name) == a);
    CHECK(GlobalDeleteAtom(a) == 0 && GlobalFindAtomA(name) == 0);
    SetLastError(0xdeadbeef);
    CHECK(GlobalDeleteAtom(a) == 0 && GetLastError() == ERROR_INVALID_HANDLE);   /* no references left: 0 all the same (Windows 10.0.26100) */
    SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameA(a, buf, 64) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
    /* integer atoms: their own value below 0xC000; "#n" strings too */
    SetLastError(0xdeadbeef);
    CHECK(GlobalAddAtomA(NULL) == 0 && GetLastError() == 0xdeadbeef);
    CHECK(GlobalAddAtomW((LPCWSTR)MAKEINTATOM(1)) == 1 && GlobalAddAtomA(MAKEINTATOM(0xBFFF)) == 0xBFFF);
    SetLastError(0xdeadbeef);
    CHECK(GlobalAddAtomA(MAKEINTATOM(0xC000)) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GlobalFindAtomW((LPCWSTR)MAKEINTATOM(0xFFFF)) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GlobalAddAtomA("#1234") == 1234 && GlobalFindAtomA("#77") == 77 && GlobalDeleteAtom(1234) == 0);
    SetLastError(0xdeadbeef);
    CHECK(GlobalAddAtomA("#0") == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GlobalAddAtomA("#49152") == 0 && GetLastError() == ERROR_INVALID_PARAMETER);   /* 0xC000 */
    ATOM s = GlobalAddAtomA("#12x");   /* not all digits: a string atom */
    CHECK(s >= 0xC000 && GlobalGetAtomNameA(s, buf, 64) == 4 && !strcmp(buf, "#12x"));
    GlobalDeleteAtom(s);
    CHECK(GlobalGetAtomNameA(123, buf, 10) == 4 && !strcmp(buf, "#123"));
    SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameA(123, buf, 2) == 0 && GetLastError() == ERROR_MORE_DATA);
    wbuf[1] = '.';
    CHECK(GlobalGetAtomNameW(123, wbuf, 1) == 1 && wbuf[0] == '#' && wbuf[1] == '.');
    SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameW(0, wbuf, 10) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* regression (#24): NULL buffer with positive count must fail with ERROR_INVALID_PARAMETER, not crash */
    SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameW(123, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameA(123, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* 255 characters at most */
    fill(buf, 255);
    a = GlobalAddAtomA(buf);
    char out[300];
    CHECK(a >= 0xC000 && GlobalGetAtomNameA(a, out, sizeof out) == 255 && !strcmp(out, buf));
    memset(out, '.', sizeof out); SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameA(a, out, 10) == 0 && GetLastError() == ERROR_MORE_DATA && out[9] == 0 && out[10] == '.');
    GlobalDeleteAtom(a);
    fill(buf, 256); SetLastError(0xdeadbeef);
    CHECK(GlobalAddAtomA(buf) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(GlobalFindAtomA(buf) == 0);
    fillw(wbuf, 256); SetLastError(0xdeadbeef);
    CHECK(GlobalAddAtomW(wbuf) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GlobalAddAtomA("") == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GlobalAddAtomW(L"") == 0 && GetLastError() == ERROR_INVALID_NAME);
    /* Unicode case folding, not just ASCII */
    a = GlobalAddAtomW(L"TitaniaÄtöm\x0436");
    CHECK(a >= 0xC000 && GlobalFindAtomW(L"TITANIAÄTÖM\x0416") == a);
    GlobalDeleteAtom(a);
}

/* ---- AddAtom / FindAtom / DeleteAtom / GetAtomName (the process's own table) ---- */
static void test_local(void)
{
    char buf[300], out[300]; WCHAR wbuf[300];
    CHECK(InitAtomTable(37));
    CHECK(InitAtomTable(0) && InitAtomTable(1000));   /* the table exists: nothing changes */
    SetLastError(0xdeadbeef);
    ATOM a = AddAtomA("foobar");
    CHECK(a >= 0xC000 && GetLastError() == 0xdeadbeef && AddAtomW(L"FOOBAR") == a && FindAtomA("FooBar") == a);
    SetLastError(0xdeadbeef);
    CHECK(FindAtomA("_foobar") == 0 && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(GlobalFindAtomA("foobar") == 0);   /* a separate table */
    memset(buf, '.', sizeof buf);
    CHECK(GetAtomNameA(a, buf, 6) == 5 && !memcmp(buf, "fooba\0....", 10));   /* local: truncated, returns the length */
    for (int i = 0; i < 10; i++) wbuf[i] = '.';
    CHECK(GetAtomNameW(a, wbuf, 6) == 5 && wbuf[5] == 0 && wbuf[6] == '.');
    CHECK(GetAtomNameA(a, buf, 0) == 0);
    CHECK(GetAtomNameA(a, buf, -1) == 6 && !strcmp(buf, "foobar"));
    CHECK(GetAtomNameW(a, wbuf, -1) == 6 && !wcscmp(wbuf, L"foobar"));
    SetLastError(0xdeadbeef);
    CHECK(GetAtomNameA(123, buf, 1) == 0 && (GetLastError() == ERROR_MORE_DATA || GetLastError() == ERROR_INSUFFICIENT_BUFFER));
    SetLastError(0xdeadbeef);
    CHECK(GetAtomNameW(123, wbuf, 1) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(GetAtomNameA(123, buf, 10) == 4 && !strcmp(buf, "#123"));
    SetLastError(0xdeadbeef);
    CHECK(GetAtomNameW(123, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GetAtomNameA(123, NULL, 16) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(AddAtomA("#123") == 123 && AddAtomA(MAKEINTATOM(77)) == 77 && DeleteAtom(77) == 0);
    SetLastError(0xdeadbeef);
    CHECK(AddAtomA(MAKEINTATOM(0xC001)) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    fill(buf, 255);
    ATOM b = AddAtomA(buf);
    CHECK(b && GetAtomNameA(b, out, sizeof out) == 255 && GetAtomNameA(b, out, 10) == 9 && out[9] == 0);
    fill(buf, 256); SetLastError(0xdeadbeef);
    CHECK(AddAtomA(buf) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(DeleteAtom(b) == 0 && DeleteAtom(a) == 0 && DeleteAtom(a) == 0 && FindAtomA("foobar") == 0);
    SetLastError(0xdeadbeef);
    CHECK(DeleteAtom(a) == 0 && GetLastError() == ERROR_INVALID_HANDLE);   /* gone: 0 and the error (Windows 10.0.26100) */
    SetLastError(0xdeadbeef);
    CHECK(GetAtomNameA(a, buf, 10) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
}

/* ---- Rtl atom tables and Nt*Atom ---- */
static void test_ntdll(void)
{
    RTL_ATOM_TABLE t = NULL; RTL_ATOM a = 0, b = 0;
    if (!pRtlCreateAtomTable) return;
    CHECK(pRtlCreateAtomTable(0, &t) == 0 && t);
    RTL_ATOM_TABLE t2 = t;
    CHECK(pRtlCreateAtomTable(0, &t2) == 0 && t2 == t);                       /* an existing table is kept */
    CHECK(pRtlCreateAtomTable(37, &t2) == ST_INVALID_PARAMETER);
    CHECK(pRtlAddAtomToAtomTable(t, L"Alpha", &a) == 0 && a >= 0xC000);
    CHECK(pRtlAddAtomToAtomTable(t, L"ALPHA", &b) == 0 && b == a);
    CHECK(pRtlLookupAtomInAtomTable(t, L"alpha", &b) == 0 && b == a);
    CHECK(pRtlLookupAtomInAtomTable(t, L"beta", &b) == ST_NAME_NOT_FOUND);
    CHECK(pRtlAddAtomToAtomTable(t, L"#99", &b) == 0 && b == 99);
    CHECK(pRtlAddAtomToAtomTable(t, L"", &b) == ST_NAME_INVALID);
    /* 0xC000 and up is no integer atom: read as a string pointer, an access violation on Windows (Wine's ntdll atom.c
     * row {(PWSTR)49152, STATUS_ACCESS_VIOLATION}; 68c55239) */
    CHECK(pRtlAddAtomToAtomTable(t, (LPCWSTR)MAKEINTATOM(0xC123), &b) == (NTSTATUS)0xC0000005);
    ULONG ref = 0, pin = 9, len; WCHAR name[32];
    len = sizeof name;
    CHECK(pRtlQueryAtomInAtomTable(t, a, &ref, &pin, name, &len) == 0 && ref == 2 && pin == 0 && len == 10 && !wcscmp(name, L"Alpha"));
    len = 6;   /* two characters and the terminator */
    CHECK(pRtlQueryAtomInAtomTable(t, a, NULL, NULL, name, &len) == 0 && len == 4 && !wcscmp(name, L"Al"));
    len = 0;
    CHECK(pRtlQueryAtomInAtomTable(t, a, NULL, NULL, name, &len) == ST_BUFFER_TOO_SMALL && len == 10);
    /* regression: *len < sizeof(WCHAR) must not underflow (*len - 2) or write caller memory; *len == 3 writes only 2-byte NUL */
    {
        unsigned char guard[16];
        memset(guard, 0xA5, sizeof guard);
        len = 1;
        CHECK(pRtlQueryAtomInAtomTable(t, a, NULL, NULL, (WCHAR *)guard, &len) == ST_BUFFER_TOO_SMALL && len == 10);
        int intact = 1;
        for (size_t i = 0; i < sizeof guard; i++) if (guard[i] != 0xA5) intact = 0;
        CHECK(intact);
        len = 3;
        CHECK(pRtlQueryAtomInAtomTable(t, a, NULL, NULL, (WCHAR *)guard, &len) == 0 && len == 0 && guard[0] == 0 && guard[1] == 0);
        intact = 1;
        for (size_t i = 2; i < sizeof guard; i++) if (guard[i] != 0xA5) intact = 0;
        CHECK(intact);
    }
    /* Win11 26100 reads *NameLength before anything else, for every atom (Wine's ntdll atom.c 369-392 fail there) */
    CHECK(pRtlQueryAtomInAtomTable(t, 0, NULL, NULL, NULL, NULL) == (NTSTATUS)0xC0000005);
    CHECK(pRtlQueryAtomInAtomTable(t, 0xC999, NULL, NULL, NULL, NULL) == (NTSTATUS)0xC0000005);
    len = 0;
    CHECK(pRtlQueryAtomInAtomTable(t, 0, NULL, NULL, NULL, &len) == ST_INVALID_PARAMETER);
    CHECK(pRtlQueryAtomInAtomTable(t, 0xC999, NULL, NULL, NULL, &len) == ST_INVALID_HANDLE);
    ref = 0; pin = 0;
    CHECK(pRtlQueryAtomInAtomTable(t, 1, &ref, &pin, NULL, NULL) == (NTSTATUS)0xC0000005 && ref == 0 && pin == 0);
    ref = 0; pin = 0;
    CHECK(pRtlQueryAtomInAtomTable(t, 0xBFFF, &ref, &pin, NULL, NULL) == (NTSTATUS)0xC0000005 && ref == 0 && pin == 0);
    ref = 0; pin = 0;
    CHECK(pRtlQueryAtomInAtomTable(t, 1, &ref, &pin, NULL, &len) == 0 && ref == 1 && pin == 1);
    ref = 0; pin = 0;
    CHECK(pRtlQueryAtomInAtomTable(t, 0xC000, &ref, &pin, NULL, NULL) == (NTSTATUS)0xC0000005 && ref == 0 && pin == 0);
    ref = 0;
    CHECK(pRtlQueryAtomInAtomTable(t, 99, &ref, NULL, name, NULL) == (NTSTATUS)0xC0000005 && ref == 0);
    /* pinned atoms are not deleted, and survive emptying the table unless asked */
    CHECK(pRtlPinAtomInAtomTable(t, a) == 0);
    ref = 0; pin = 0;
    CHECK(pRtlQueryAtomInAtomTable(t, a, &ref, &pin, NULL, NULL) == (NTSTATUS)0xC0000005 && ref == 0 && pin == 0);
    len = sizeof name;
    CHECK(pRtlQueryAtomInAtomTable(t, a, &ref, &pin, name, &len) == 0 && pin == 1);
    CHECK(pRtlDeleteAtomFromAtomTable(t, a) == ST_WAS_LOCKED);
    CHECK(pRtlAddAtomToAtomTable(t, L"Gamma", &b) == 0);
    CHECK(pRtlEmptyAtomTable(t, FALSE) == 0);
    CHECK(pRtlLookupAtomInAtomTable(t, L"Gamma", &b) == ST_NAME_NOT_FOUND && pRtlLookupAtomInAtomTable(t, L"Alpha", &b) == 0);
    CHECK(pRtlEmptyAtomTable(t, TRUE) == 0 && pRtlLookupAtomInAtomTable(t, L"Alpha", &b) == ST_NAME_NOT_FOUND);
    CHECK(pRtlAddAtomToAtomTable(t, L"Delta", &a) == 0 && pRtlDeleteAtomFromAtomTable(t, a) == 0);
    CHECK(pRtlDeleteAtomFromAtomTable(t, a) == ST_INVALID_HANDLE && pRtlDeleteAtomFromAtomTable(t, 0) == ST_INVALID_HANDLE);
    CHECK(pRtlDeleteAtomFromAtomTable(t, 5) == 0);
    CHECK(pRtlDestroyAtomTable(t) == 0);
    CHECK(pRtlDestroyAtomTable(NULL) == ST_INVALID_PARAMETER);
    CHECK(pRtlAddAtomToAtomTable(NULL, L"x", &a) == ST_INVALID_PARAMETER);

    /* Nt*: the global table, names counted in bytes */
    WCHAR n[64]; swprintf(n, 64, L"TitaniaNtAtom.%lu", GetCurrentProcessId());
    ULONG bytes = (ULONG)wcslen(n) * 2;
    CHECK(pNtAddAtom(n, bytes, &a) == 0 && a >= 0xC000 && GlobalFindAtomW(n) == a);
    CHECK(pNtFindAtom(n, bytes - 2, &b) == ST_NAME_NOT_FOUND);   /* the length counts, not the NUL */
    CHECK(pNtFindAtom(n, bytes, &b) == 0 && b == a);
    struct { USHORT refs, pinned, len; WCHAR name[64]; } info;
    ULONG ret = 0;
    CHECK(pNtQueryInformationAtom(a, 0, &info, sizeof info, &ret) == 0 && info.refs == 1 && info.pinned == 0 && info.len == bytes && !memcmp(info.name, n, bytes));
    CHECK(pNtQueryInformationAtom(a, 0, &info, 4, &ret) == ST_INVALID_PARAMETER);
    CHECK(pNtQueryInformationAtom(0, 0, &info, sizeof info, &ret) == ST_INVALID_PARAMETER);
    CHECK(pNtQueryInformationAtom(42, 0, &info, sizeof info, &ret) == 0 && info.len == 6 && !memcmp(info.name, L"#42", 6) && info.pinned == 1);
    struct { ULONG count; RTL_ATOM atoms[0x4000]; } *all = malloc(sizeof *all);
    CHECK(pNtQueryInformationAtom(0, 1, all, sizeof *all, &ret) == 0 && all->count >= 1);
    BOOL listed = FALSE; for (ULONG i = 0; i < all->count; i++) listed |= all->atoms[i] == a;
    CHECK(listed);
    free(all);
    CHECK(pNtDeleteAtom(a) == 0 && pNtDeleteAtom(a) == ST_INVALID_HANDLE && pNtDeleteAtom(0) == ST_INVALID_HANDLE && pNtDeleteAtom(7) == 0);
    CHECK(pNtAddAtom(n, 0, &a) == ST_NAME_INVALID);
    CHECK(pNtAddAtom(L"#200", 8, &a) == 0 && a == 200);

    /* Topic 371 A22 & A21: zero-syscall probes for NtAddAtom/NtFindAtom/NtQueryInformationAtom & NtQueryWnfStateData */
    {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        void *bad = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        DWORD oldp = 0;
        CHECK(ro && guard && bad);
        if (ro && guard && bad) {
            CHECK(pNtAddAtom(n, bytes, (RTL_ATOM *)ro) == (NTSTATUS)0xC0000005);
            CHECK(pNtAddAtom(n, bytes, (RTL_ATOM *)guard) == (NTSTATUS)0x80000001);
            VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            CHECK(pNtAddAtom((const WCHAR *)bad, 8, &a) == (NTSTATUS)0xC0000005);
            CHECK(pNtFindAtom((const WCHAR *)bad, 8, &a) == (NTSTATUS)0xC0000005);
            CHECK(pNtFindAtom(n, bytes, (RTL_ATOM *)ro) == (NTSTATUS)0xC0000005);
            CHECK(pNtAddAtom(L"#201", 8, NULL) == 0);
            CHECK(pNtFindAtom(L"#201", 8, NULL) == 0);
            CHECK(pNtQueryInformationAtom(42, 0, ro, sizeof info, &ret) == (NTSTATUS)0xC0000005);
            CHECK(pNtQueryInformationAtom(42, 0, guard, sizeof info, &ret) == (NTSTATUS)0x80000001);
            VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            CHECK(pNtQueryInformationAtom(42, 0, &info, sizeof info, (ULONG *)ro) == (NTSTATUS)0xC0000005);

            NTSTATUS (WINAPI *pNtQueryWnf)(const ULONGLONG *, const void *, const void *, ULONG *, void *, ULONG *) =
                (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryWnfStateData");
            if (pNtQueryWnf) {
                ULONGLONG wnf_other = 0x1122334455667788ULL;
                ULONG stamp = 0, sz = 4;
                BYTE wbuf[8] = { 0 };
                CHECK(pNtQueryWnf((const ULONGLONG *)bad, NULL, NULL, &stamp, wbuf, &sz) == (NTSTATUS)0xC0000005);
                CHECK(pNtQueryWnf(&wnf_other, NULL, NULL, (ULONG *)ro, wbuf, &sz) == (NTSTATUS)0xC0000005);
                CHECK(pNtQueryWnf(&wnf_other, NULL, NULL, &stamp, wbuf, (ULONG *)ro) == (NTSTATUS)0xC0000005);
                CHECK(pNtQueryWnf(&wnf_other, NULL, NULL, &stamp, ro, &sz) == (NTSTATUS)0xC0000005);
                CHECK(pNtQueryWnf(&wnf_other, NULL, NULL, &stamp, guard, &sz) == (NTSTATUS)0x80000001);
                VirtualProtect(guard, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
            }
            VirtualFree(ro, 0, MEM_RELEASE);
            VirtualFree(guard, 0, MEM_RELEASE);
            VirtualFree(bad, 0, MEM_RELEASE);
        } else {
            if (ro) VirtualFree(ro, 0, MEM_RELEASE);
            if (guard) VirtualFree(guard, 0, MEM_RELEASE);
            if (bad) VirtualFree(bad, 0, MEM_RELEASE);
        }
    }
}

/* ---- RegisterWindowMessage / RegisterClipboardFormat: the user atom table ---- */
static void test_user(void)
{
    char name[64], buf[64];
    snprintf(name, sizeof name, "TitaniaUserAtom.%lu", GetCurrentProcessId());
    UINT m = RegisterWindowMessageA(name);
    CHECK(m >= 0xC000 && m <= 0xFFFF);
    CHECK(RegisterClipboardFormatA(name) == m);   /* one table for both */
    CharUpperA(name);
    CHECK(RegisterWindowMessageA(name) == m);
    snprintf(name, sizeof name, "TitaniaUserAtom.%lu", GetCurrentProcessId());
    CHECK(GetClipboardFormatNameA(m, buf, sizeof buf) == (int)strlen(name) && !strcmp(buf, name));   /* the first spelling */
    SetLastError(0xdeadbeef);
    CHECK(GlobalFindAtomA(name) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND);   /* not a global atom */
    SetLastError(0xdeadbeef);
    CHECK(GlobalGetAtomNameA((ATOM)m, buf, sizeof buf) == 0 || strcmp(buf, name));
    CHECK(RegisterClipboardFormatA("#1234") == 1234);
    SetLastError(0xdeadbeef);
    CHECK(RegisterWindowMessageA("") == 0 && GetLastError() == 0xdeadbeef);   /* Windows 26100 */
    SetLastError(0xdeadbeef);
    CHECK(GetClipboardFormatNameA(0xC000 + 0x3FFF, buf, sizeof buf) == 0);
    CHECK(GetClipboardFormatNameA(CF_TEXT, buf, sizeof buf) == 0);
    /* shlwapi's wrappers (ordinals 489, 132, 133) */
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    ATOM (WINAPI *add)(LPCWSTR) = (void *)GetProcAddress(sh, (LPCSTR)489);
    UINT (WINAPI *fmt)(LPCWSTR) = (void *)GetProcAddress(sh, (LPCSTR)132), (WINAPI *msg)(LPCWSTR) = (void *)GetProcAddress(sh, (LPCSTR)133);
    WCHAR wn[64]; MultiByteToWideChar(CP_ACP, 0, name, -1, wn, 64);
    CHECK(add && fmt && msg && fmt(wn) == m && msg(wn) == m);
    ATOM ga = add ? add(wn) : 0;
    CHECK(ga >= 0xC000 && GlobalFindAtomW(wn) == ga && GlobalDeleteAtom(ga) == 0);
    SetLastError(0xdeadbeef);
    CHECK(msg && msg(L"") == 0 && GetLastError() == 0xdeadbeef);   /* Windows 26100: shlwapi #133 forwards to user32.RegisterWindowMessageW */
}

/* ---- several processes ---- */
static DWORD run_child(const char *args, DWORD *pid)
{
    char self[MAX_PATH], cmd[MAX_PATH + 512];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0xFFFFFFFF;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return 0xFFFFFFFE;
    WaitForSingleObject(pi.hProcess, 30000);
    GetExitCodeProcess(pi.hProcess, &code);
    if (pid) *pid = pi.dwProcessId;
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    return code;
}
static int child(int argc, char **argv)
{
    char buf[300];
    if (!strcmp(argv[1], "add") && argc > 2) return GlobalAddAtomA(argv[2]);              /* keeps its reference after exiting */
    if (!strcmp(argv[1], "find") && argc > 2) return GlobalFindAtomA(argv[2]);
    if (!strcmp(argv[1], "name") && argc > 3) return GlobalGetAtomNameA((ATOM)atoi(argv[2]), buf, sizeof buf) && !strcmp(buf, argv[3]);
    if (!strcmp(argv[1], "delete") && argc > 2) return GlobalDeleteAtom((ATOM)atoi(argv[2])) == 0;   /* the DDE receiver's part */
    if (!strcmp(argv[1], "message") && argc > 2) return RegisterWindowMessageA(argv[2]);
    if (!strcmp(argv[1], "format") && argc > 2) return RegisterClipboardFormatA(argv[2]);
    if (!strcmp(argv[1], "formatname") && argc > 3) return GetClipboardFormatNameA((UINT)atoi(argv[2]), buf, sizeof buf) && !strcmp(buf, argv[3]);
    if (!strcmp(argv[1], "local") && argc > 2) return FindAtomA(argv[2]);
    if (!strcmp(argv[1], "churn")) { for (;;) { ATOM a = GlobalAddAtomA("TitaniaChurn"); GlobalDeleteAtom(a); } }
    if (!strcmp(argv[1], "exit")) return 0;
    return 0xFFFF0000;
}
/* the session table, mapped through Z: (the lock word is at offset 8): this PID namespace's, the one holding mine
 * (an atom of ours, UTF-16); other namespaces' tables may be in /dev/shm too (parallel tests, sandboxes) */
static volatile LONG *map_lock(HANDLE *file, HANDLE *map, const char *mine)
{
    WIN32_FIND_DATAA fd; char path[MAX_PATH]; WCHAR w[64];
    int wn = MultiByteToWideChar(CP_ACP, 0, mine, -1, w, 64) - 1;
    HANDLE f = wn > 0 ? FindFirstFileA("Z:\\dev\\shm\\titania-*-atoms", &fd) : INVALID_HANDLE_VALUE;
    if (f == INVALID_HANDLE_VALUE) return NULL;
    void *v = NULL;
    do {
        snprintf(path, sizeof path, "Z:\\dev\\shm\\%s", fd.cFileName);
        *file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (*file == INVALID_HANDLE_VALUE) continue;
        DWORD size = GetFileSize(*file, NULL);
        *map = size != INVALID_FILE_SIZE ? CreateFileMappingA(*file, NULL, PAGE_READWRITE, 0, 0, NULL) : NULL;
        v = *map ? MapViewOfFile(*map, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        for (DWORD i = 0; v && i + wn * 2 <= size; i += 2)
            if (!memcmp((char *)v + i, w, wn * 2)) { FindClose(f); return (volatile LONG *)((char *)v + 8); }
        if (v) UnmapViewOfFile(v);
        if (*map) CloseHandle(*map);
        CloseHandle(*file); v = NULL;
    } while (FindNextFileA(f, &fd));
    FindClose(f);
    return NULL;
}
static void test_processes(void)
{
    char name[64], args[128]; DWORD pid = GetCurrentProcessId();
    /* bug: global atoms were per process, so another process got a different value (or none) for a name */
    snprintf(name, sizeof name, "TitaniaShared.%lu", pid);
    ATOM a = GlobalAddAtomA(name);
    snprintf(args, sizeof args, "find %s", name);
    CHECK(a >= 0xC000 && run_child(args, NULL) == a);
    snprintf(args, sizeof args, "name %u %s", a, name);
    CHECK(run_child(args, NULL) == 1);
    /* an atom another process added (and exited) is there for this one, with that reference */
    snprintf(name, sizeof name, "TitaniaFromChild.%lu", pid);
    snprintf(args, sizeof args, "add %s", name);
    ATOM c = (ATOM)run_child(args, NULL);
    CHECK(c >= 0xC000 && GlobalFindAtomA(name) == c && GlobalAddAtomA(name) == c);
    CHECK(GlobalDeleteAtom(c) == 0 && GlobalFindAtomA(name) == c);   /* the child's reference remains */
    CHECK(GlobalDeleteAtom(c) == 0 && GlobalFindAtomA(name) == 0);
    /* DDE: the sender adds, the receiver deletes */
    snprintf(args, sizeof args, "delete %u", a);
    CHECK(run_child(args, NULL) == 1);
    snprintf(name, sizeof name, "TitaniaShared.%lu", pid);
    CHECK(GlobalFindAtomA(name) == 0);
    /* window messages and clipboard formats */
    snprintf(name, sizeof name, "TitaniaMsg.%lu", pid);
    UINT m = RegisterWindowMessageA(name);
    snprintf(args, sizeof args, "message %s", name); CHECK(run_child(args, NULL) == m);
    snprintf(args, sizeof args, "format %s", name); CHECK(run_child(args, NULL) == m);
    snprintf(name, sizeof name, "TitaniaFmtFromChild.%lu", pid);
    snprintf(args, sizeof args, "format %s", name);
    UINT f = run_child(args, NULL);
    char buf[64];
    CHECK(f >= 0xC000 && GetClipboardFormatNameA(f, buf, sizeof buf) && !strcmp(buf, name) && RegisterClipboardFormatA(name) == f);
    snprintf(args, sizeof args, "formatname %u %s", f, name); CHECK(run_child(args, NULL) == 1);
    /* local atoms stay in the process */
    snprintf(name, sizeof name, "TitaniaLocal.%lu", pid);
    CHECK(AddAtomA(name) >= 0xC000);
    snprintf(args, sizeof args, "local %s", name); CHECK(run_child(args, NULL) == 0);
    /* a process that died holding the table's lock does not block the others: a dead pid in the
     * lock word is taken over */
    DWORD dead = 0;
    CHECK(run_child("exit", &dead) == 0 && dead);
    HANDLE file = INVALID_HANDLE_VALUE, map = NULL;
    LARGE_INTEGER qpc; QueryPerformanceCounter(&qpc);   /* pids repeat across namespaces */
    snprintf(name, sizeof name, "TitaniaProbe.%lu.%llx", pid, (unsigned long long)qpc.QuadPart);
    ATOM probe = GlobalAddAtomA(name);
    CHECK(probe != 0);   /* map_lock looks for this name */
    volatile LONG *lock = probe ? map_lock(&file, &map, name) : NULL;
    if (probe) GlobalDeleteAtom(probe);
    CHECK(lock != NULL);
    if (lock) {
        LONG prev = InterlockedCompareExchange(lock, (LONG)dead, 0);
        for (int i = 0; prev && i < 100; i++) { Sleep(10); prev = InterlockedCompareExchange(lock, (LONG)dead, 0); }
        CHECK(prev == 0 && *lock == (LONG)dead);
        DWORD t0 = GetTickCount();
        snprintf(name, sizeof name, "TitaniaAfterCrash.%lu", pid);
        a = GlobalAddAtomA(name);
        CHECK(a >= 0xC000 && GetTickCount() - t0 < 2000 && *lock == 0);
        GlobalDeleteAtom(a);
        UnmapViewOfFile((void *)((char *)lock - 8)); CloseHandle(map); CloseHandle(file);
    }
    /* processes killed while they work on the table */
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" churn", self);
    for (int i = 0; i < 4; i++) {
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0); break; }
        Sleep(150 + 37 * i);
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        DWORD t0 = GetTickCount();
        a = GlobalAddAtomA(name);
        CHECK(a >= 0xC000 && GetTickCount() - t0 < 2000 && GlobalDeleteAtom(a) == 0);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1) return child(argc, argv);
    init_ntdll();
    test_global();
    test_local();
    test_ntdll();
    test_user();
    test_processes();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("ATOM OK\n");
    return 0;
}
