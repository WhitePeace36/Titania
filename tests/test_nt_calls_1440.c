/*
 * Nt calls and what is under them, as recorded on Windows 11 26100. Run by tests/step_count.py, which counts instructions.
 *   unlock  VirtualUnlock does not read a list of all the process's memory at every call (R4); locks are not counted
 *   names   a new object in a directory whose DACL is empty: C0000022 (W19-51); a symbolic link over the name of a directory:
 *           C0000024 (W19-54). Rows q1440.out.* of sweep264, x64 and x86
 *   pair    NtCreateEventPair makes nothing: C0000002 (SD-208). Rows q1440.ntmore.NtCreateEventPair.* of sweep190
 *   prof    EnableThreadProfiling raises for a bad place for the handle (TP-5). Row q1440.proflines.Enable.output_1234h
 */
#include <windows.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef struct { USHORT n, m; WCHAR *b; } Str;
typedef struct { ULONG len; HANDLE root; Str *name; ULONG at; void *sd, *qos; } Oa;
static HMODULE nt;
#define NT(name, ...) ((LONG (WINAPI *)(__VA_ARGS__))(void *)GetProcAddress(nt, name))
#define DEAD ((HANDLE)(ULONG_PTR)0xDEADBEEF)
#define X64 (sizeof(void *) == 8)

/* the instructions of a VirtualUnlock, counted by tests/step_count.py */
static BOOL unlock_counted(void *p, SIZE_T n, int *steps)
{
    int locked = 0; BOOL ok;
    __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    ok = VirtualUnlock(p, n);
    __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(*steps), "=d"(locked) :: "memory");
    (void)locked;
    return ok;
}
static void unlock(void)
{
    BYTE *p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), *v;
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x2000, NULL);
    int n = 0, n2 = 0;
    p[0] = 1; p[0x1000] = 2;
    CHECK(VirtualLock(p, 1) && VirtualUnlock(p, 1), "gle %lu", GetLastError());
    /* a second lock is not counted: one unlock ends both */
    CHECK(VirtualLock(p, 0x2000) && VirtualLock(p, 0x2000), "gle %lu", GetLastError());
    CHECK(unlock_counted(p, 0x2000, &n), "gle %lu", GetLastError());
    SetLastError(0);
    CHECK(!unlock_counted(p, 0x2000, &n2) && GetLastError() == ERROR_NOT_LOCKED, "gle %lu", GetLastError());
    printf("unlock: %d instructions, not locked %d\n", n, n2);
    CHECK(n > 0 && n < 5000 && n2 > 0 && n2 < 5000, "%d and %d instructions", n, n2);
    CHECK(p[0] == 1 && p[0x1000] == 2, "contents");
    /* a locked page is found whatever its protection (NOACCESS and GUARD: not recorded on Windows) */
    {
        static const DWORD prot[] = { PAGE_READONLY, PAGE_NOACCESS, PAGE_READWRITE | PAGE_GUARD };
        for (int i = 0; i < 3; i++) {
            DWORD old;
            CHECK(VirtualLock(p, 0x1000) && VirtualProtect(p, 0x1000, prot[i], &old) && VirtualUnlock(p, 0x1000), "%lX: gle %lu", prot[i], GetLastError());
            CHECK(VirtualProtect(p, 0x1000, PAGE_READWRITE, &old) && old == prot[i], "%lX: %lX", prot[i], old);
        }
    }
    v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
    v[0] = 7;
    CHECK(!VirtualUnlock(v, 0x1000) && GetLastError() == ERROR_NOT_LOCKED, "gle %lu", GetLastError());
    CHECK(VirtualLock(v, 0x1000) && VirtualUnlock(v, 0x1000) && v[0] == 7, "gle %lu", GetLastError());
    UnmapViewOfFile(v); CloseHandle(m);
    VirtualFree(p, 0, MEM_RELEASE);
    CHECK(!VirtualUnlock(p, 0x1000) && GetLastError() == ERROR_NOT_LOCKED, "freed: gle %lu", GetLastError());
}

static const char *const kind[] = { "NtCreateEvent", "NtCreateMutant", "NtCreateSemaphore", "NtCreateTimer", "NtCreateKeyedEvent", "NtCreateSection", "NtCreateDirectoryObject", "NtCreateSymbolicLinkObject" };
enum { EVENT, MUTANT, SEMA, TIMER, KEYED, SECTION, DIROBJ, LINK, KINDS };
static LONG make_as(int k, HANDLE *h, Oa *oa, DWORD access)
{
    LARGE_INTEGER z = { .QuadPart = 0x1000 };
    Str to = { 26, 26, (WCHAR *)L"\\q264_nowhere" };
    switch (k) {
    case SECTION: return NT(kind[k], HANDLE *, DWORD, Oa *, LARGE_INTEGER *, ULONG, ULONG, HANDLE)(h, access, oa, &z, PAGE_READONLY, SEC_COMMIT, NULL);
    case EVENT: case SEMA: return NT(kind[k], HANDLE *, DWORD, Oa *, LONG, LONG)(h, access, oa, 0, 1);
    case LINK: return NT(kind[k], HANDLE *, DWORD, Oa *, Str *)(h, access, oa, &to);
    case DIROBJ: return NT(kind[k], HANDLE *, DWORD, Oa *)(h, access, oa);
    default: return NT(kind[k], HANDLE *, DWORD, Oa *, ULONG)(h, access, oa, 0);
    }
}
static LONG make(int k, HANDLE *h, Oa *oa) { return make_as(k, h, oa, GENERIC_ALL); }
static Oa *named(Oa *oa, Str *s, const WCHAR *n)
{
    s->b = (WCHAR *)n; s->n = s->m = (USHORT)(lstrlenW(n) * 2);
    *oa = (Oa){ sizeof *oa, NULL, s, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    return oa;
}
/* what a failed call leaves of 0xDEADBEEF */
#define OUT_OK(k, h) ((h) == (X64 && (k) != KEYED && (k) != DIROBJ ? DEAD : NULL))
static void names(void)
{
    WCHAR base[80], dir[120], open[120], in[140];
    DWORD sid = 0; int k; Oa oa; Str s; HANDLE d = NULL, d2 = NULL, e = NULL, h; LONG st;
    SECURITY_DESCRIPTOR sd; ACL acl;
    ProcessIdToSessionId(GetCurrentProcessId(), &sid);
    if (sid) wsprintfW(base, L"\\Sessions\\%lu\\BaseNamedObjects", sid); else lstrcpyW(base, L"\\BaseNamedObjects");
    wsprintfW(dir, L"%s\\ntc_shut_%lu", base, GetCurrentProcessId());
    wsprintfW(open, L"%s\\ntc_open_%lu", base, GetCurrentProcessId());
    CHECK(InitializeSecurityDescriptor(&sd, 1) && InitializeAcl(&acl, sizeof acl, 2) && SetSecurityDescriptorDacl(&sd, TRUE, &acl, FALSE), "gle %lu", GetLastError());
    named(&oa, &s, dir)->sd = &sd;
    CHECK(make(DIROBJ, &d, &oa) == 0, "directory");
    CHECK(make(DIROBJ, &d2, named(&oa, &s, open)) == 0, "directory");
    for (k = 0; k < KINDS; k++) {
        wsprintfW(in, L"%s\\x", dir);
        h = DEAD; st = make(k, &h, named(&oa, &s, in));
        CHECK(st == (LONG)0xC0000022 && OUT_OK(k, h), "%s in a directory with an empty DACL: %08lX %p", kind[k], st, h);
        if (st >= 0) CloseHandle(h);
        wsprintfW(in, L"%s\\x", open);   /* no descriptor: as before */
        h = DEAD; st = make(k, &h, named(&oa, &s, in));
        CHECK(st == 0 && h && h != DEAD, "%s in a directory without a descriptor: %08lX", kind[k], st);
        if (st >= 0) CloseHandle(h);
        h = DEAD; st = make(k, &h, named(&oa, &s, dir));   /* the directory itself */
        CHECK(st == (k == DIROBJ ? (LONG)0xC0000035 : (LONG)0xC0000024) && OUT_OK(k, h), "%s over a directory: %08lX %p", kind[k], st, h);
        h = DEAD; st = make(k, &h, named(&oa, &s, base));
        CHECK(st == (k == DIROBJ ? (LONG)0xC0000035 : (LONG)0xC0000024) && OUT_OK(k, h), "%s over BaseNamedObjects: %08lX %p", kind[k], st, h);
    }
    /* the directory is asked last: what is wrong with the call itself comes first, as before (for a descriptor recorded over a
     * name that is there: q1440.exists.NtCreateEvent.OPENIF.descriptor_*, exists.NtCreateSection.OPENIF.descriptor_*) */
    for (k = EVENT; k <= SECTION; k += SECTION - EVENT) {
        SECURITY_DESCRIPTOR bad;
        InitializeSecurityDescriptor(&bad, 1); bad.Revision = 2;
        wsprintfW(in, L"%s\\x", dir);
        h = NULL; named(&oa, &s, in)->sd = (void *)0x1234;
        CHECK((st = make(k, &h, &oa)) == (LONG)0xC0000005 && !h, "%s, descriptor unreadable: %08lX", kind[k], st);
        named(&oa, &s, in)->sd = &bad;
        CHECK((st = make(k, &h, &oa)) == (LONG)0xC0000058 && !h, "%s, descriptor of revision 2: %08lX", kind[k], st);
        named(&oa, &s, in)->at |= 0x10 /* OBJ_PERMANENT */;
        /* (NtCreateSection does not ask for the privilege in any directory; Windows is not recorded there) */
        if (k == EVENT) CHECK((st = make(k, &h, &oa)) == (LONG)0xC0000061 && !h, "%s, OBJ_PERMANENT: %08lX", kind[k], st);
        CHECK((st = make_as(k, &h, named(&oa, &s, in), 0x01000000 /* ACCESS_SYSTEM_SECURITY */)) == (LONG)0xC0000061 && !h, "%s, ACCESS_SYSTEM_SECURITY: %08lX", kind[k], st);
    }
    /* what is there already is found without the directory's consent (it got there through the handle), as before */
    for (k = 0; k < KINDS; k++) {
        e = NULL; named(&oa, &s, L"x")->root = d;
        CHECK((st = make(k, &e, &oa)) == 0, "%s through the handle: %08lX", kind[k], st);
        wsprintfW(in, L"%s\\x", dir);
        h = NULL; st = make(k, &h, named(&oa, &s, in));
        CHECK(st == (LONG)0xC0000035, "%s, name there: %08lX", kind[k], st);
        named(&oa, &s, in)->at |= 0x80 /* OBJ_OPENIF */;
        h = NULL; st = make(k, &h, &oa);
        /* a link answers 0 (q1440.out.NtCreateSymbolicLinkObject.name_exists.OPENIF, x64 and x86) */
        CHECK(st == (k == LINK ? 0 : 0x40000000), "%s, name there, OPENIF: %08lX", kind[k], st);
        if (h) CloseHandle(h);
        CloseHandle(e);
    }
    CloseHandle(d); CloseHandle(d2);
}

static void pair(void)
{
    WCHAR n[100]; Oa oa; Str s; HANDLE h = NULL; SECURITY_DESCRIPTOR sd; LONG st;
    LONG (WINAPI *create)(HANDLE *, DWORD, Oa *) = NT("NtCreateEventPair", HANDLE *, DWORD, Oa *);
    CHECK((st = create(&h, 0x1F0000, NULL)) == (LONG)0xC0000002 && !h, "%08lX", st);
    wsprintfW(n, L"\\BaseNamedObjects\\ntc_pair_%lu", GetCurrentProcessId());
    CHECK((st = create(&h, 0x1F0000, named(&oa, &s, n))) == (LONG)0xC0000002 && !h, "%08lX", st);
    CHECK((st = create(&h, 0x1100000 /* ACCESS_SYSTEM_SECURITY */, &oa)) == (LONG)0xC0000002 && !h, "%08lX", st);
    InitializeSecurityDescriptor(&sd, 1); sd.Revision = 2; oa.sd = &sd;
    CHECK((st = create(&h, 0x1F0000, &oa)) == (LONG)0xC0000002 && !h, "%08lX", st);
    oa.sd = (void *)0x1234;   /* WoW64 converts the descriptor before the call */
    CHECK((st = create(&h, 0x1F0000, &oa)) == (X64 ? (LONG)0xC0000002 : (LONG)0xC0000005) && !h, "%08lX", st);
}

static void *jb[5];
static LONG CALLBACK on_av(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) __builtin_longjmp(jb, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI enable_bad(void *arg)
{
    DWORD (WINAPI *enable)(HANDLE, DWORD, DWORD64, HANDLE *) = (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "EnableThreadProfiling");
    void *veh = AddVectoredExceptionHandler(1, on_av);
    volatile DWORD r = 0; (void)arg;
    if (!__builtin_setjmp(jb)) { r = enable(GetCurrentThread(), 0, 0, (HANDLE *)0x1234); CHECK(0, "returned %lu", r); }
    /* the thread is profiled now: own-tests kernel32_win10_txf_543.c:454 */
    if (!__builtin_setjmp(jb)) { r = enable(GetCurrentThread(), 0, 0, (HANDLE *)0x1234); CHECK(r == 4206, "%lu", r); } else CHECK(0, "raised");
    RemoveVectoredExceptionHandler(veh);
    return 0;
}

int main(void)
{
    HANDLE t;
    nt = GetModuleHandleW(L"ntdll.dll");
    unlock();
    names();
    pair();
    t = CreateThread(NULL, 0, enable_bad, NULL, 0, NULL); WaitForSingleObject(t, 20000); CloseHandle(t);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("TEST_NT_CALLS_1440 OK\n");
    return 0;
}
