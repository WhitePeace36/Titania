/* Wave 1440: regression tests for the environment lookup, BCryptGenRandom and thread pool wake-up changes (x64 + i386):
 *   1. GetEnvironmentVariableW/A and RtlQueryEnvironmentVariable_U scan the live PEB block in place: every length and
 *      alignment, sizes, case, names with '=', a block the program wrote or installed itself, a block that ends at an
 *      unreadable page, readers against writers, a program that changes the '=' during a lookup, protected blocks.
 *   2. BCryptGenRandom: nothing outside the buffer written, no block handed out twice within or across threads, also
 *      when a call faults and the program's handler asks for random bytes.
 *   3. Thread pool: every submit still gets its own worker (callbacks that wait for each other), also when the workers
 *      signalled first are suspended; cancel, close with queued callbacks, cleanup groups, several waiters.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", \
                __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)
#define WAIT_MS 20000

static void run_threads(int n, LPTHREAD_START_ROUTINE fn, void *arg)
{
    HANDLE t[16];
    for (int i = 0; i < n; i++) {
        t[i] = CreateThread(NULL, 0, fn, arg, 0, NULL);
        CHECK(t[i] != NULL, "CreateThread");
    }
    CHECK(WaitForMultipleObjects((DWORD)n, t, TRUE, 60000) == WAIT_OBJECT_0, "threads end");
    for (int i = 0; i < n; i++) CloseHandle(t[i]);
}

/* ---- 1. environment ---- */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef LONG (NTAPI *pRtlQueryEnvironmentVariable_U_t)(const WCHAR *, const USTR *, USTR *);
static pRtlQueryEnvironmentVariable_U_t pRtlQueryEnvU;

static WCHAR *volatile *peb_env_slot(void)
{
#ifdef _WIN64
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    return (WCHAR *volatile *)(*(BYTE **)(peb + 0x20) + 0x80);
#else
    BYTE *peb = (BYTE *)__readfsdword(0x30);
    return (WCHAR *volatile *)(*(BYTE **)(peb + 0x10) + 0x48);
#endif
}

/* W, A and ntdll agree that name is value (NULL: not there) */
static void expect_env(int line, const WCHAR *name, const WCHAR *value)
{
    WCHAR w[600], u[600];
    char na[128], a[600], va[600];
    DWORD len = value ? (DWORD)wcslen(value) : 0;
    USTR nu = { (USHORT)(wcslen(name) * 2), (USHORT)(wcslen(name) * 2), (WCHAR *)name }, vu = { 0, sizeof u, u };

    SetLastError(0);
    DWORD n = GetEnvironmentVariableW(name, w, 600);
    DWORD e = GetLastError();
    LONG st = pRtlQueryEnvU(NULL, &nu, &vu);
    WideCharToMultiByte(CP_ACP, 0, name, -1, na, sizeof na, NULL, NULL);
    SetLastError(0);
    DWORD m = GetEnvironmentVariableA(na, a, 600);
    DWORD ea = GetLastError();
    if (!value) {
        CHECK(n == 0 && e == ERROR_ENVVAR_NOT_FOUND, "line %d: W n=%lu e=%lu", line, n, e);
        CHECK(m == 0 && ea == ERROR_ENVVAR_NOT_FOUND, "line %d: A n=%lu e=%lu", line, m, ea);
        CHECK(st == (LONG)0xC0000100, "line %d: Rtl %08lx", line, st);
        return;
    }
    WideCharToMultiByte(CP_ACP, 0, value, -1, va, sizeof va, NULL, NULL);
    CHECK(n == len && !wcscmp(w, value), "line %d: W n=%lu want %lu", line, n, len);
    CHECK(m == strlen(va) && !strcmp(a, va), "line %d: A n=%lu want %lu", line, m, (DWORD)strlen(va));
    CHECK(st == 0 && vu.Length == len * 2 && !memcmp(u, value, len * 2), "line %d: Rtl %08lx len=%u", line, st, vu.Length);
}
#define EXPECT(name, value) expect_env(__LINE__, name, value)

static void test_env_basic(void)
{
    WCHAR w[64], v[64];
    char a[64];

    CHECK(SetEnvironmentVariableW(L"TT_ENV_Hit", L"value-1440"), "set");
    EXPECT(L"TT_ENV_Hit", L"value-1440");
    EXPECT(L"tt_env_hIT", L"value-1440");
    EXPECT(L"TT_ENV_Hi", NULL);      /* a prefix, a longer name */
    EXPECT(L"TT_ENV_Hitt", NULL);
    EXPECT(L"TT_ENV_Hit=", NULL);    /* a name ends at '=' */
    EXPECT(L"TT_ENV_Hit=value", NULL);

    /* sizes: with the NUL when too small, an empty string left in the W buffer; without it when it fits */
    w[0] = w[10] = 'x'; w[11] = 'y';
    CHECK(GetEnvironmentVariableW(L"TT_ENV_Hit", w, 10) == 11 && w[0] == 0, "W too small: w[0]=%x", w[0]);
    CHECK(GetEnvironmentVariableW(L"TT_ENV_Hit", w, 11) == 10 && !wcscmp(w, L"value-1440") && w[11] == 'y', "W exact fit");
    CHECK(GetEnvironmentVariableW(L"TT_ENV_Hit", NULL, 0) == 11, "W size query");
    CHECK(GetEnvironmentVariableA("TT_ENV_Hit", a, 10) == 11, "A too small");
    CHECK(GetEnvironmentVariableA("TT_ENV_Hit", a, 11) == 10 && !strcmp(a, "value-1440"), "A exact fit");
    CHECK(GetEnvironmentVariableA("TT_ENV_Hit", NULL, 0) == 11, "A size query");
    SetLastError(0);
    CHECK(GetEnvironmentVariableW(L"", w, 64) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "empty name");

    /* a value may contain '='; other letters than ASCII compare without case too */
    CHECK(SetEnvironmentVariableW(L"TT_ENV_EQ", L"a=b=c"), "set =");
    EXPECT(L"TT_ENV_EQ", L"a=b=c");
    CHECK(SetEnvironmentVariableW(L"TT_ENV_\u00C9T\u00C9", L"summer"), "set non-ASCII");
    CHECK(GetEnvironmentVariableW(L"tt_env_\u00E9t\u00E9", w, 64) == 6 && !wcscmp(w, L"summer"), "non-ASCII case");
    CHECK(GetEnvironmentVariableW(L"tt_env_ete", w, 64) == 0, "no accent folding");
    CHECK(SetEnvironmentVariableW(L"TT_ENV_\u00C9T\u00C9", NULL), "delete non-ASCII");

    /* every value length around the eight-byte steps, with a neighbour behind it */
    for (int n = 0; n < 40; n++) {
        for (int i = 0; i < n; i++) v[i] = (WCHAR)(i % 3 == 1 ? 0x8001 + i : i % 3 ? 0x100 * (1 + i) : 'a' + i % 26);   /* zero bytes, high bits */
        v[n] = 0;
        CHECK(SetEnvironmentVariableW(L"TT_ENV_LEN", v) && SetEnvironmentVariableW(L"TT_ENV_NEXT", L"next"), "set len %d", n);
        CHECK(GetEnvironmentVariableW(L"TT_ENV_LEN", w, 64) == (DWORD)n && !wcscmp(w, v), "value length %d", n);
        CHECK(GetEnvironmentVariableW(L"TT_ENV_NEXT", w, 64) == 4 && !wcscmp(w, L"next"), "neighbour at length %d", n);
        CHECK(SetEnvironmentVariableW(L"TT_ENV_NEXT", NULL), "delete neighbour");
    }

    CHECK(SetEnvironmentVariableW(L"TT_ENV_HIT", L"new"), "replace");
    EXPECT(L"TT_ENV_Hit", L"new");
    CHECK(SetEnvironmentVariableW(L"tt_env_hit", NULL), "delete");
    EXPECT(L"TT_ENV_Hit", NULL);
}

static void test_env_peb(void)
{
    WCHAR *volatile *slot = peb_env_slot(), *old;

    /* the program writes into the live block */
    CHECK(SetEnvironmentVariableW(L"TT_ENV_PEB", L"before"), "set");
    WCHAR *p = *slot;
    while (*p && wcsncmp(p, L"TT_ENV_PEB=", 11)) p += wcslen(p) + 1;
    CHECK(*p != 0, "the variable is in the PEB's block");
    if (*p) {
        memcpy(p + 11, L"after!", 6 * sizeof(WCHAR));
        EXPECT(L"TT_ENV_PEB", L"after!");
        /* and a change of another variable keeps it (bug: the block was rebuilt from a copy made before) */
        CHECK(SetEnvironmentVariableW(L"TT_ENV_PEB2", L"x") && SetEnvironmentVariableW(L"TT_ENV_PEB2", NULL), "set another");
        EXPECT(L"TT_ENV_PEB", L"after!");
        p = *slot;
        while (*p && wcsncmp(p, L"TT_ENV_PEB=", 11)) p += wcslen(p) + 1;
    }
    CHECK(*p != 0, "the variable is still in the PEB's block");
    if (*p) {
        p[9] = 'X';                                    /* TT_ENV_PEX */
        EXPECT(L"TT_ENV_PEX", L"after!");
        EXPECT(L"TT_ENV_PEB", NULL);
        p[9] = 'B';
        memcpy(p + 11, L"before", 6 * sizeof(WCHAR));
    }

    /* the program installs a block of its own, then sets a variable */
    static const WCHAR own[] = L"TT_OWN_A=1\0TT_OWN_D=4\0TT_OWN_B=2\0tt_own_d=5\0";
    WCHAR *h = HeapAlloc(GetProcessHeap(), 0, sizeof own);
    if (h) {
        memcpy(h, own, sizeof own);
        old = *slot;
        *slot = h;
        CHECK(SetEnvironmentVariableW(L"tt_own_b", L"changed") && SetEnvironmentVariableW(L"TT_OWN_C", L"3"), "set in an own block");
        EXPECT(L"TT_OWN_A", L"1");
        EXPECT(L"TT_OWN_B", L"changed");
        EXPECT(L"TT_OWN_C", L"3");
        EXPECT(L"TT_OWN_D", L"4");                     /* twice in the block: the first counts, a delete takes only that one (Win11 26100: run6 sweep119 envdup) */
        CHECK(SetEnvironmentVariableW(L"TT_OWN_D", NULL), "delete a name that is there twice");
        EXPECT(L"TT_OWN_D", L"5");
        CHECK(SetEnvironmentVariableW(L"TT_OWN_D", NULL), "delete the second");
        EXPECT(L"TT_OWN_D", NULL);
        EXPECT(L"TT_ENV_PEB", NULL);
        *slot = old;
    }
    EXPECT(L"TT_ENV_PEB", L"before");
    EXPECT(L"TT_OWN_A", NULL);

    /* the program installs a block of its own, which ends right before an unreadable page, at every alignment
     * (the last at an odd address) */
    BYTE *m = VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD prot;
    CHECK(m && VirtualProtect(m + 0x2000, 0x1000, PAGE_NOACCESS, &prot), "guarded block");
    if (!m) return;
    old = *slot;
    for (int pad = 0; pad < 9; pad++) {
        static const WCHAR head[] = L"=C:=C:\\dir\0novalue\0TT_OWN_A=1\0TT_OWN_B=";   /* an entry without '=' is skipped */
        WCHAR val[16];
        for (int i = 0; i < pad; i++) val[i] = (WCHAR)('0' + i);
        val[pad] = 0;
        size_t hn = sizeof head / sizeof *head - 1, total = hn + (size_t)pad + 2;
        WCHAR *b = (WCHAR *)(m + 0x2000 - (pad == 8)) - total;
        memcpy(b, head, hn * sizeof(WCHAR));
        memcpy(b + hn, val, ((size_t)pad + 1) * sizeof(WCHAR));
        b[total - 1] = 0;
        *slot = b;
        EXPECT(L"tt_own_a", L"1");
        EXPECT(L"TT_OWN_B", val);
        EXPECT(L"=C:", L"C:\\dir");
        EXPECT(L"novalue", NULL);
        EXPECT(L"TT_OWN_C", NULL);
        EXPECT(L"TT_ENV_PEB", NULL);
        /* not terminated: what is before the unreadable page is found; a miss does not fault, nor find the variable the
         * block above had (Win11 26100, x86: run6 sweep119 envprot.second_page_noaccess; its x64 does not look into a
         * block installed through the pointer at all, and x86's error of the miss is 998: not checked here) */
        WCHAR w[32];
        b[total - 1] = 'Z';
        CHECK(GetEnvironmentVariableW(L"TT_OWN_A", w, 32) == 1 && w[0] == '1', "unterminated block, hit");
        CHECK(GetEnvironmentVariableW(L"TT_OWN_C", w, 32) == 0, "unterminated block, miss");
        *slot = old;
    }
    VirtualFree(m, 0, MEM_RELEASE);
    EXPECT(L"TT_ENV_PEB", L"before");
    CHECK(SetEnvironmentVariableW(L"TT_ENV_PEB", NULL), "delete");
}

/* A process block the program made unwritable or unreadable, then a set (bug: the copy into it faulted under the environment
 * lock, which ended the process). Win11 26100, run6 sweep119 envprot: C0000005 in the program and the block as it was, except
 * for the delete of a variable that is not there in a read-only block. */
static WCHAR g_wide[5001];
static void *g_set_jb[5];
static DWORD g_set_tid;
static LONG CALLBACK set_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || GetCurrentThreadId() != g_set_tid) return EXCEPTION_CONTINUE_SEARCH;
    __builtin_longjmp(g_set_jb, 1);
}
static __attribute__((noinline)) int set_raises(const WCHAR *name, const WCHAR *value)
{
    volatile int r;
    g_set_tid = GetCurrentThreadId();
    if (__builtin_setjmp(g_set_jb) == 0) r = SetEnvironmentVariableW(name, value) ? 0 : 2;
    else r = 1;
    g_set_tid = 0;
    return r;
}
static void test_env_protected(void)
{
    static const DWORD prots[] = { PAGE_READONLY, PAGE_NOACCESS };
    WCHAR *volatile *slot = peb_env_slot(), name[32];
    WCHAR *w = HeapAlloc(GetProcessHeap(), 0, 0x8000 * sizeof(WCHAR));
    DWORD prot;
    CHECK(w != NULL, "HeapAlloc");
    if (!w) return;
    PVOID veh = AddVectoredExceptionHandler(1, set_veh);
    for (int k = 0; k < 4; k++) {
        const BOOL inside = k < 2, ro = !(k & 1);   /* only a page that is all the block's, or the one it starts on */
        for (int i = 0; i < 5000; i++) g_wide[i] = (WCHAR)('a' + i % 26);
        CHECK(SetEnvironmentVariableW(L"TT_PROT_BIG", g_wide) && SetEnvironmentVariableW(L"TT_PROT_DEL", L"there"), "set the big one");
        BYTE *b = (BYTE *)*slot, *lo = (BYTE *)((ULONG_PTR)b & ~(ULONG_PTR)0xFFF);
        if (inside) lo += 0x1000;
        CHECK(VirtualProtect(lo, inside ? 0x1000 : 1, prots[k & 1], &prot), "protect %d", k);
        g_wide[0] = 'Z';                                    /* a change of the same size */
        CHECK(set_raises(L"TT_PROT_BIG", g_wide) == 1, "same size, %d", k);
        CHECK(set_raises(L"TT_PROT_DEL", NULL) == 1, "delete, %d", k);
        CHECK(set_raises(L"TT_PROT_MISSING", NULL) == !ro, "delete a missing one, %d", k);
        if (!ro) CHECK(set_raises(L"TT_PROT_NEW", L"new") == 1, "a new one, %d", k);
        CHECK((BYTE *)*slot == b, "still the same block, %d", k);
        CHECK(VirtualProtect(lo, inside ? 0x1000 : 1, prot, &prot), "unprotect %d", k);
        g_wide[0] = 'a';
        CHECK(GetEnvironmentVariableW(L"TT_PROT_BIG", w, 0x8000) == 5000 && !wcscmp(w, g_wide), "the value before, %d", k);
        EXPECT(L"TT_PROT_DEL", L"there");
        EXPECT(L"TT_PROT_NEW", NULL);
        if (ro) {   /* what needs a longer block gets one (inferred: Windows' probe had no heap block), also over more
                     * changes than old blocks are kept */
            CHECK(VirtualProtect(lo, inside ? 0x1000 : 1, PAGE_READONLY, &prot), "protect again %d", k);
            for (int i = 0; i < 20; i++) {
                wsprintfW(name, L"TT_PROT_%d_%d", k, i);
                CHECK(set_raises(name, g_wide) == 0, "a longer block, %d.%d", k, i);
            }
            CHECK((BYTE *)*slot != b && GetEnvironmentVariableW(name, w, 0x8000) == 5000 && !wcscmp(w, g_wide), "in a new block, %d", k);
            CHECK(VirtualProtect(lo, inside ? 0x1000 : 1, prot, &prot), "unprotect again %d", k);
        }
    }
    for (int i = 0; i < 40; i++) {   /* (not above: the block keeps its size, and the next longer one would fit) */
        wsprintfW(name, L"TT_PROT_%d_%d", i / 20 * 2, i % 20);
        CHECK(SetEnvironmentVariableW(name, NULL), "delete %d", i);
        EXPECT(name, NULL);
    }
    CHECK(SetEnvironmentVariableW(L"TT_PROT_DEL", NULL), "delete");
    CHECK(SetEnvironmentVariableW(L"TT_PROT_BIG", NULL), "delete");
    CHECK(HeapValidate(GetProcessHeap(), 0, NULL), "the heap");
    HeapFree(GetProcessHeap(), 0, w);

    /* the process parameters themselves: nothing to publish to, but nobody dies of it */
    BYTE **pp = (BYTE **)((BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock + (sizeof(void *) == 8 ? 0x20 : 0x10));
    BYTE *old = *pp, *m = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(m != NULL, "VirtualAlloc");
    if (!m) { RemoveVectoredExceptionHandler(veh); return; }
    CHECK(SetEnvironmentVariableW(L"TT_PROT_PP", L"before"), "set");
    memcpy(m, old, 0x440);
    for (int k = 0; k < 2; k++) {
        VirtualProtect(m, 0x2000, prots[k], &prot);
        *pp = m;
        set_raises(L"TT_PROT_PP", L"a longer value than the one there was before");
        FreeEnvironmentStringsW(GetEnvironmentStringsW());
        *pp = old;
    }
    CHECK(SetEnvironmentVariableW(L"TT_PROT_PP", L"after"), "set again");
    EXPECT(L"TT_PROT_PP", L"after");
    CHECK(SetEnvironmentVariableW(L"TT_PROT_PP", NULL), "delete");
    VirtualFree(m, 0, MEM_RELEASE);
    RemoveVectoredExceptionHandler(veh);
}

/* the program changes the name's '=' while others look the name up: found or not, never a copy past the entry's end
 * (bug: the end was looked for from the '=' on; that gone, the value was -1 characters long) */
static WCHAR *volatile g_eq;
static volatile LONG g_flip_eq;
static DWORD WINAPI eq_reader(LPVOID arg)
{
    WCHAR w[32];
    int bad = 0;
    (void)arg;
    for (int i = 0; i < 100000 && !bad; i++) {
        DWORD n = GetEnvironmentVariableW(L"TT_EQ_VAR", w, 32);
        bad = n != 0 && !(n == 5 && !wcscmp(w, L"value"));
    }
    CHECK(!bad, "a value that was never there");
    InterlockedDecrement(&g_flip_eq);
    return 0;
}
static void test_env_flip_eq(void)
{
    static WCHAR block[] = L"TT_EQ_VAR=value\0TT_EQ_NEXT=next\0";
    WCHAR *volatile *slot = peb_env_slot(), *old = *slot;
    HANDLE t[3];
    g_eq = block + 9;
    *slot = block;
    g_flip_eq = 3;
    for (int i = 0; i < 3; i++) t[i] = CreateThread(NULL, 0, eq_reader, NULL, 0, NULL);
    while (g_flip_eq > 0)
        for (int i = 0; i < 1000; i++) { *g_eq = 0; YieldProcessor(); *g_eq = '='; YieldProcessor(); }
    CHECK(WaitForMultipleObjects(3, t, TRUE, WAIT_MS) == WAIT_OBJECT_0, "readers end");
    for (int i = 0; i < 3; i++) CloseHandle(t[i]);
    EXPECT(L"TT_EQ_VAR", L"value");
    EXPECT(L"TT_EQ_NEXT", L"next");
    *slot = old;
}

static volatile LONG g_env_stop;
static WCHAR g_long[301];
static DWORD WINAPI env_reader(LPVOID arg)
{
    (void)arg;
    WCHAR w[400];
    int bad = 0;
    for (int i = 0; i < 20000 && !bad; i++) {
        DWORD n = GetEnvironmentVariableW(L"TT_RW_VAR", w, 400);
        bad |= !((n == 5 && !wcscmp(w, L"short")) || (n == 300 && !wcscmp(w, g_long)));
        n = GetEnvironmentVariableW(L"TT_RW_FIXED", w, 400);
        bad |= n != 5 || wcscmp(w, L"fixed");
    }
    CHECK(!bad, "a reader saw a torn or missing value");
    return 0;
}
static DWORD WINAPI env_writer(LPVOID arg)
{
    (void)arg;
    for (int i = 0; !g_env_stop; i++) {
        if (!SetEnvironmentVariableW(L"TT_RW_VAR", i & 1 ? g_long : L"short")) CHECK(0, "writer set");
        SetEnvironmentVariableW(L"TT_RW_OTHER", i & 2 ? L"x" : NULL);
    }
    return 0;
}
static void test_env_concurrent(void)
{
    for (int i = 0; i < 300; i++) g_long[i] = (WCHAR)('A' + i % 26);
    SetEnvironmentVariableW(L"TT_RW_VAR", L"short");
    SetEnvironmentVariableW(L"TT_RW_FIXED", L"fixed");
    HANDLE w = CreateThread(NULL, 0, env_writer, NULL, 0, NULL);
    run_threads(4, env_reader, NULL);
    g_env_stop = 1;
    CHECK(WaitForSingleObject(w, WAIT_MS) == WAIT_OBJECT_0, "writer ends");
    CloseHandle(w);
    SetEnvironmentVariableW(L"TT_RW_VAR", NULL);
    SetEnvironmentVariableW(L"TT_RW_FIXED", NULL);
    SetEnvironmentVariableW(L"TT_RW_OTHER", NULL);
}

/* ---- 2. BCryptGenRandom ---- */
#define RNG_THREADS 8
#define RNG_BLOCKS 6000   /* per thread, 16 bytes each */
static UCHAR g_rng[RNG_THREADS * RNG_BLOCKS][16];
static volatile LONG g_rng_slot;
static int cmp16(const void *a, const void *b) { return memcmp(a, b, 16); }
static DWORD WINAPI rng_thread(LPVOID arg)
{
    UCHAR(*out)[16] = g_rng + (InterlockedIncrement(&g_rng_slot) - 1) * RNG_BLOCKS;
    (void)arg;
    for (int i = 0; i < RNG_BLOCKS; i += 2) {   /* 16 and 32 bytes in turn with odd sizes between them */
        UCHAR odd[7];
        NTSTATUS st = BCryptGenRandom(NULL, out[i], i & 2 ? 32 : 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!(i & 2)) st |= BCryptGenRandom(NULL, out[i + 1], 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        st |= BCryptGenRandom(NULL, odd, 1 + (ULONG)i % 7, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st) { CHECK(0, "BCryptGenRandom %08lx", (unsigned long)st); break; }
    }
    return 0;
}
static void test_rng(void)
{
    static UCHAR buf[4096 + 32];
    static const ULONG sizes[] = { 16, 31, 32, 33, 63, 64, 65, 127, 128, 1000, 1024, 1025, 4096 };
    BCRYPT_ALG_HANDLE alg = NULL;

    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_RNG_ALGORITHM, NULL, 0) == 0, "RNG provider");
    for (int r = 0; r < 2; r++)
        for (size_t k = 0; k < sizeof sizes / sizeof *sizes; k++) {
            ULONG n = sizes[k], zero = 0;
            memset(buf, 0, sizeof buf);
            NTSTATUS st = r ? BCryptGenRandom(alg, buf + 16, n, 0) : BCryptGenRandom(NULL, buf + 16, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            for (ULONG i = 0; i < n; i++) zero += !buf[16 + i];
            CHECK(st == 0 && zero < n / 4 + 1, "size %lu: %08lx, %lu zero bytes", n, (unsigned long)st, zero);
            for (int i = 0; i < 16; i++)
                if (buf[i] || buf[16 + n + i]) { CHECK(0, "size %lu: written outside the buffer", n); break; }
        }
    CHECK(BCryptGenRandom(alg, NULL, 16, 0) == (NTSTATUS)0xC000000D, "NULL buffer");
    BCryptCloseAlgorithmProvider(alg, 0);

    run_threads(RNG_THREADS, rng_thread, NULL);
    size_t total = RNG_THREADS * RNG_BLOCKS;
    ULONGLONG ones = 0, bits = (ULONGLONG)total * 128;
    for (size_t i = 0; i < total; i++)
        for (int j = 0; j < 16; j++) ones += (ULONGLONG)__builtin_popcount(g_rng[i][j]);
    CHECK(ones > bits / 200 * 99 && ones < bits / 200 * 101, "%I64u of %I64u bits set", ones, bits);   /* 0.5 % is 12 sigma */
    qsort(g_rng, total, 16, cmp16);
    size_t dup = 0;
    for (size_t i = 1; i < total; i++) dup += !memcmp(g_rng[i - 1], g_rng[i], 16);
    CHECK(dup == 0, "%lu blocks handed out twice", (unsigned long)dup);
}

/* a page that keeps getting unreadable while the calls read a name from it and write random bytes to it: a fault there
 * is the program's (its handler repairs the page and goes on), never one inside the runtime's locks; and a handler that
 * asks for random bytes itself does not disturb the interrupted call */
static WCHAR *g_flip;
static volatile LONG g_flip_stop, g_flip_faults, g_flip_bad;
static BOOL zero16(const UCHAR *b) { for (int i = 0; i < 16; i++) if (b[i]) return FALSE; return TRUE; }
static LONG CALLBACK flip_veh(EXCEPTION_POINTERS *ep)
{
    ULONG_PTR a = ep->ExceptionRecord->NumberParameters > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    UCHAR r[64];
    DWORD prot;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || a - (ULONG_PTR)g_flip >= 0x1000) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_flip_faults);
    for (int i = 0; i < 24; i++)
        if (BCryptGenRandom(NULL, r, sizeof r, BCRYPT_USE_SYSTEM_PREFERRED_RNG) || zero16(r) || zero16(r + 48)) InterlockedIncrement(&g_flip_bad);
    VirtualProtect(g_flip, 0x1000, PAGE_READWRITE, &prot);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI flip_thread(LPVOID arg)
{
    DWORD prot;
    (void)arg;
    while (!g_flip_stop) {
        VirtualProtect(g_flip, 0x1000, PAGE_NOACCESS, &prot);
        for (int i = 0; i < 200; i++) YieldProcessor();
        VirtualProtect(g_flip, 0x1000, PAGE_READWRITE, &prot);
        for (int i = 0; i < 200; i++) YieldProcessor();
    }
    return 0;
}
static void test_faulting_page(void)
{
    WCHAR w[8];
    UCHAR r[64];
    g_flip = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_flip != NULL, "VirtualAlloc");
    if (!g_flip) return;
    wcscpy(g_flip, L"TT_FLIP_NAME_THAT_IS_NOT_SET");
    PVOID veh = AddVectoredExceptionHandler(1, flip_veh);
    HANDLE t = CreateThread(NULL, 0, flip_thread, NULL, 0, NULL);
    for (int i = 0; i < 20000; i++) {
        if (GetEnvironmentVariableW(g_flip, w, 8)) InterlockedIncrement(&g_flip_bad);
        BCryptGenRandom(NULL, (UCHAR *)g_flip + 0x800, 64, BCRYPT_USE_SYSTEM_PREFERRED_RNG);   /* (or it finds the page unwritable) */
        for (int k = 0; k < 4; k++)
            if (BCryptGenRandom(NULL, r, sizeof r, BCRYPT_USE_SYSTEM_PREFERRED_RNG) || zero16(r) || zero16(r + 48)) InterlockedIncrement(&g_flip_bad);
    }
    g_flip_stop = 1;
    CHECK(WaitForSingleObject(t, WAIT_MS) == WAIT_OBJECT_0, "the flipping thread ends");
    CloseHandle(t);
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_flip_faults > 0, "the page never faulted");
    CHECK(g_flip_bad == 0, "%ld bad results", g_flip_bad);
    VirtualFree(g_flip, 0, MEM_RELEASE);
}

/* ---- 3. thread pool ---- */
static VOID CALLBACK count_work(PTP_CALLBACK_INSTANCE inst, PVOID p, PTP_WORK w) { (void)inst; (void)w; InterlockedIncrement((LONG *)p); }
static VOID CALLBACK count_simple(PTP_CALLBACK_INSTANCE inst, PVOID p) { (void)inst; InterlockedIncrement((LONG *)p); }
static BOOL wait_count(volatile LONG *c, LONG want)
{
    for (int i = 0; i < WAIT_MS && InterlockedCompareExchange(c, 0, 0) != want; i++) Sleep(1);
    return InterlockedCompareExchange(c, 0, 0) == want;
}

static DWORD WINAPI tp_stress(LPVOID arg)
{
    PTP_CALLBACK_ENVIRON env = (PTP_CALLBACK_ENVIRON)arg;
    volatile LONG done = 0;
    static volatile LONG simple[8];   /* outlives this frame: its callbacks are not waited for on failure */
    static volatile LONG next;
    volatile LONG *mine = &simple[(InterlockedIncrement(&next) - 1) & 7];
    LONG base = *mine;
    PTP_WORK w = CreateThreadpoolWork(count_work, (PVOID)&done, env);
    CHECK(w != NULL, "CreateThreadpoolWork");
    for (LONG i = 1; w && i <= 100; i++) {
        LONG n = i % 64 + 1, before = done;
        for (LONG k = 0; k < n; k++) SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        if (done != before + n) { CHECK(0, "round %ld: %ld of %ld callbacks before the wait returned", i, done - before, n); break; }
    }
    if (w) CloseThreadpoolWork(w);
    for (int i = 0; i < 500; i++) CHECK(TrySubmitThreadpoolCallback(count_simple, (PVOID)mine, env), "TrySubmitThreadpoolCallback");
    CHECK(wait_count(mine, base + 500), "simple callbacks: %ld of 500", *mine - base);
    return 0;
}

/* n callbacks that each wait until all n run: every one needs a worker of its own */
#define MEET 12   /* more than the pool signals at a time (src/threadpool.cpp WAKES) */
typedef struct { volatile LONG in, late; LONG n; HANDLE all; DWORD tid[MEET]; } Meet;
static VOID CALLBACK meet_cb(PTP_CALLBACK_INSTANCE inst, PVOID p, PTP_WORK w)
{
    Meet *m = (Meet *)p;
    (void)inst; (void)w;
    LONG i = InterlockedIncrement(&m->in);
    m->tid[i - 1] = GetCurrentThreadId();
    if (i == m->n) SetEvent(m->all);
    if (WaitForSingleObject(m->all, WAIT_MS) != WAIT_OBJECT_0) InterlockedIncrement(&m->late);
}
static void meet(Meet *m, PTP_CALLBACK_ENVIRON env, LONG n, int rounds)
{
    m->all = CreateEventW(NULL, TRUE, FALSE, NULL);
    m->n = n;
    m->late = 0;
    PTP_WORK w = CreateThreadpoolWork(meet_cb, m, env);
    CHECK(w != NULL, "CreateThreadpoolWork");
    for (int r = 0; w && r < rounds && !m->late; r++) {
        m->in = 0;
        ResetEvent(m->all);
        for (LONG i = 0; i < n; i++) SubmitThreadpoolWork(w);
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CHECK(m->in == n && !m->late, "round %d: %ld of %ld callbacks met, %ld gave up", r, m->in, n, m->late);
        if (r % 8 == 7) Sleep(2);   /* the workers fall asleep: the next round has to wake each */
    }
    if (w) CloseThreadpoolWork(w);
    CloseHandle(m->all);
}

static void test_tp_suspended_workers(PTP_CALLBACK_ENVIRON env)
{
    /* All idle workers but one stopped: that one gets woken although the first ones signalled never come. */
    Meet m;
    HANDLE t[MEET];
    volatile LONG done = 0;
    meet(&m, env, MEET, 4);
    Sleep(50);
    for (int keep = 0; keep < MEET; keep++) {   /* (each one in turn: whichever is signalled last is among them) */
        for (int i = 0; i < MEET; i++) {
            t[i] = OpenThread(THREAD_SUSPEND_RESUME, FALSE, m.tid[i]);
            CHECK(t[i] != NULL, "OpenThread(%lu)", m.tid[i]);
            if (i != keep) CHECK(SuspendThread(t[i]) != (DWORD)-1, "SuspendThread");
        }
        PTP_WORK w = CreateThreadpoolWork(count_work, (PVOID)&done, env);
        done = 0;
        for (int i = 0; i < MEET; i++) SubmitThreadpoolWork(w);
        CHECK(wait_count(&done, MEET), "one worker left: %ld of %d callbacks ran", done, MEET);
        /* That worker is idle again, the stopped ones stay signalled: they do not count as the next callback's worker
         * (bug: a submit took its claim back for them and told nobody, the callback waited for a ResumeThread). */
        Sleep(5);
        SubmitThreadpoolWork(w);
        BOOL late = !wait_count(&done, MEET + 1);
        CHECK(!late, "one worker left, keep=%d: a later callback did not run", keep);
        for (int i = 0; i < MEET; i++) {
            if (i != keep) ResumeThread(t[i]);
            CloseHandle(t[i]);
        }
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
        meet(&m, env, MEET, 4);   /* and the pool's accounts are right again */
        if (late) break;
        Sleep(20);
    }
}

/* a thread stopped anywhere in SubmitThreadpoolWork holds up nobody else's callback: in a pool of one worker, the one
 * it was about to wake is the one the next submit counts on */
static volatile LONG g_submit_round;   /* -1: end */
static DWORD WINAPI round_submitter(LPVOID arg)
{
    for (LONG seen = 0, r; (r = g_submit_round) >= 0;) {
        if (r == seen) { YieldProcessor(); continue; }
        seen = r;
        for (int k = 0; k < r * 7 % 400; k++) YieldProcessor();   /* so that the stop hits every part of the submit */
        SubmitThreadpoolWork((PTP_WORK)arg);
    }
    return 0;
}
static void test_tp_suspended_submitter(void)
{
    TP_CALLBACK_ENVIRON env;
    volatile LONG a = 0, b = 0;
    BOOL ok = TRUE;
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    SetThreadpoolThreadMaximum(pool, 1);
    CHECK(SetThreadpoolThreadMinimum(pool, 1), "minimum");
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    PTP_WORK wa = CreateThreadpoolWork(count_work, (PVOID)&a, &env), wb = CreateThreadpoolWork(count_work, (PVOID)&b, &env);
    HANDLE t = CreateThread(NULL, 0, round_submitter, wa, 0, NULL);
    for (int i = 1; ok && i <= 600; i++) {
        for (int k = 0; k < 3000; k++) YieldProcessor();   /* the worker falls asleep */
        g_submit_round = i;
        CHECK(SuspendThread(t) != (DWORD)-1, "SuspendThread");
        SubmitThreadpoolWork(wb);
        for (int k = 0; k < 2000 && b != i; k++) YieldProcessor();
        ok = b == i || wait_count(&b, i);
        CHECK(ok, "round %d: a callback waited for the stopped thread", i);
        ResumeThread(t);
    }
    g_submit_round = -1;
    CHECK(WaitForSingleObject(t, WAIT_MS) == WAIT_OBJECT_0, "the submitting thread ends");
    CloseHandle(t);
    CloseThreadpoolWork(wa);
    CloseThreadpoolWork(wb);
    CloseThreadpool(pool);
}

typedef struct { HANDLE running, gate; } Gate;
static VOID CALLBACK gate_cb(PTP_CALLBACK_INSTANCE inst, PVOID p, PTP_WORK w)
{
    Gate *g = (Gate *)p;
    (void)inst; (void)w;
    SetEvent(g->running);
    WaitForSingleObject(g->gate, WAIT_MS);
}
static void test_tp_cancel_close(void)
{
    /* a pool of one worker, held by a callback: everything submitted stays queued */
    TP_CALLBACK_ENVIRON env;
    volatile LONG a = 0, b = 0, c = 0;
    Gate g = { CreateEventW(NULL, FALSE, FALSE, NULL), CreateEventW(NULL, FALSE, FALSE, NULL) };
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    SetThreadpoolThreadMaximum(pool, 1);
    CHECK(SetThreadpoolThreadMinimum(pool, 1), "minimum");
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    PTP_WORK hold = CreateThreadpoolWork(gate_cb, &g, &env);
    for (int r = 0; r < 20; r++) {
        PTP_WORK wa = CreateThreadpoolWork(count_work, (PVOID)&a, &env), wb = CreateThreadpoolWork(count_work, (PVOID)&b, &env);
        TP_CALLBACK_ENVIRON genv = env;
        SetThreadpoolCallbackCleanupGroup(&genv, cg, NULL);
        a = b = c = 0;
        SubmitThreadpoolWork(hold);
        CHECK(WaitForSingleObject(g.running, WAIT_MS) == WAIT_OBJECT_0, "holder runs");
        for (int i = 0; i < 50; i++) {
            SubmitThreadpoolWork(wa);
            SubmitThreadpoolWork(wb);
            CHECK(TrySubmitThreadpoolCallback(count_simple, (PVOID)&c, &genv), "group callback");
        }
        WaitForThreadpoolWorkCallbacks(wa, TRUE);              /* drops the queued ones, waits for nobody else's */
        CHECK(a == 0, "%ld cancelled callbacks ran", a);
        CloseThreadpoolWork(wb);                               /* queued callbacks still run */
        CloseThreadpoolCleanupGroupMembers(cg, TRUE, NULL);
        CHECK(b == 0 && c == 0, "ran beside the holder: %ld, %ld", b, c);
        SetEvent(g.gate);
        CHECK(wait_count(&b, 50), "closed with 50 queued: %ld ran", b);
        SubmitThreadpoolWork(wa);                              /* a cancelled object works on */
        WaitForThreadpoolWorkCallbacks(wa, FALSE);
        CHECK(a == 1 && c == 0, "after the cancel: %ld, cancelled group: %ld", a, c);
        CloseThreadpoolWork(wa);
    }
    SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);
    c = 0;
    for (int i = 0; i < 200; i++) CHECK(TrySubmitThreadpoolCallback(count_simple, (PVOID)&c, &env), "group callback");
    CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
    CHECK(c == 200, "the group waited for %ld of 200", c);
    CloseThreadpoolCleanupGroup(cg);
    CloseThreadpoolWork(hold);
    CloseThreadpool(pool);
    CloseHandle(g.running);
    CloseHandle(g.gate);
}

/* several threads wait for one object while others submit to it: nobody misses the last completion */
static PTP_WORK g_shared_work;
static volatile LONG g_shared_done, g_shared_sent;
static DWORD WINAPI shared_waiter(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 400; i++) {
        InterlockedIncrement(&g_shared_sent);
        SubmitThreadpoolWork(g_shared_work);
        WaitForThreadpoolWorkCallbacks(g_shared_work, FALSE);
    }
    return 0;
}

static void test_toolhelp_threads(void)
{
    DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
    THREADENTRY32 te = { .dwSize = sizeof te };
    int me = 0, own = 0;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    CHECK(s != INVALID_HANDLE_VALUE, "thread snapshot");
    for (BOOL ok = Thread32First(s, &te); ok; ok = Thread32Next(s, &te)) {
        own += te.th32OwnerProcessID == pid;
        me += te.th32ThreadID == tid && te.th32OwnerProcessID == pid;
    }
    CHECK(me == 1 && own > MEET, "this thread listed %d times, %d threads of this process", me, own);
    CloseHandle(s);
}

int main(void)
{
    pRtlQueryEnvU = (pRtlQueryEnvironmentVariable_U_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlQueryEnvironmentVariable_U");
    CHECK(pRtlQueryEnvU != NULL, "resolve RtlQueryEnvironmentVariable_U");
    if (!pRtlQueryEnvU) return 1;

    test_env_basic();
    test_env_peb();
    test_env_concurrent();
    test_env_protected();
    test_env_flip_eq();
    test_rng();
    test_faulting_page();

    Meet m;
    run_threads(8, tp_stress, NULL);
    meet(&m, NULL, 4, 200);
    meet(&m, NULL, MEET, 40);

    TP_CALLBACK_ENVIRON env;
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    SetThreadpoolThreadMaximum(pool, MEET);
    CHECK(SetThreadpoolThreadMinimum(pool, MEET), "minimum");
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);
    run_threads(8, tp_stress, &env);
    meet(&m, &env, MEET, 100);
    test_tp_suspended_workers(&env);
    test_toolhelp_threads();   /* (the pool's workers are there) */
    CloseThreadpool(pool);
    test_tp_suspended_submitter();
    test_tp_cancel_close();

    g_shared_work = CreateThreadpoolWork(count_work, (PVOID)&g_shared_done, NULL);
    run_threads(6, shared_waiter, NULL);
    CHECK(g_shared_done == g_shared_sent, "%ld of %ld shared callbacks", g_shared_done, g_shared_sent);
    CloseThreadpoolWork(g_shared_work);

    if (g_fail) {
        printf("TEST_OPT_ENV_BCRYPT_TP_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_OPT_ENV_BCRYPT_TP_1440 OK\n");
    return 0;
}
