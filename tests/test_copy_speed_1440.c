/*
 * Block and string copies of ucrtbase.dll and msvcrt.dll (MEMCPY-1, CRTN-2), each compared with a plain loop in this file:
 *   blocks   memcpy, memmove, memcpy_s, memmove_s, wmemcpy, wmemmove, memset of every size to 300, at every pair of alignments,
 *            against unreadable pages before and behind, and with every overlap in both directions
 *   compare  memcmp and memchr of every size to 300 with a difference at every place
 *   strings  strcpy, strncpy, strcat, strncat, strstr and the wide ones, against an unreadable page and overlapping
 *   faults   the exception of a bad pointer names an address of the bad page; what cannot be read in full changes nothing
 *   changing the source gets longer while it is copied, by a fault at the target, by one between two looks at the source and by a
 *            second thread: the copy ends all the same
 *   cost     the stack one call of a short block writes to: glibc's function behind it would save xmm6-15 there (not the time,
 *            which a loaded PC changes), and the registers and the direction flag it must keep
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c) && fails++ < 40) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
static HMODULE dll[2];
static const char *const dll_name[2] = { "ucrtbase", "msvcrt" };
#define SYM(d, name) ((void *)GetProcAddress(dll[d], name))
enum { TOP = 300, PAGE = 4096, AREA = 3 * PAGE, EDGE = 16 };
typedef void *(__cdecl *move_t)(void *, const void *, size_t);
typedef void *(__cdecl *set_t)(void *, int, size_t);
typedef int (__cdecl *move_s_t)(void *, size_t, const void *, size_t);
typedef int (__cdecl *cmp_t)(const void *, const void *, size_t);
typedef char *(__cdecl *str_t)(char *, const char *);
typedef char *(__cdecl *nstr_t)(char *, const char *, size_t);

static BYTE *guarded(void)                      /* three pages that can be used, between unreadable ones */
{
    BYTE *p = VirtualAlloc(NULL, 5 * PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!p || !VirtualProtect(p, PAGE, PAGE_NOACCESS, &old) || !VirtualProtect(p + 4 * PAGE, PAGE, PAGE_NOACCESS, &old)) { printf("FAIL: no pages\n"); ExitProcess(1); }
    return p + PAGE;
}
static BYTE *S, *D, noise[AREA + 256], was[2 * TOP + 4096], want[2 * TOP + 4096];
static void *volatile sink;
/* the tests' own loops must not become calls of memcpy */
static __attribute__((optimize("O1", "no-tree-loop-distribute-patterns"))) void plain_copy(BYTE *d, const BYTE *s, size_t n) { while (n--) *d++ = *s++; }

/* ================================================================== blocks */

static const struct { const char *name; int wide, s; } moves[] = { { "memcpy", 0, 0 }, { "memmove", 0, 0 }, { "wmemcpy", 1, 0 }, { "wmemmove", 1, 0 }, { "memcpy_s", 0, 1 }, { "memmove_s", 0, 1 } };
static void *move_fn[2][6];
static void move(int d, int k, BYTE *to, const BYTE *from, size_t n)
{
    void *f = move_fn[d][k];
    if (moves[k].s) CHECK(((move_s_t)f)(to, n, from, n) == 0, "%s!%s of %u", dll_name[d], moves[k].name, (unsigned)n);
    else CHECK(((move_t)f)(to, from, n >> moves[k].wide) == to, "%s!%s of %u: result", dll_name[d], moves[k].name, (unsigned)n);
}
/* n bytes at s to d, no overlap: d holds them, and what lies around d (as far as it can be used) is what it was */
static void check_move(int l, int k, BYTE *d, const BYTE *s, size_t n)
{
    size_t before = (size_t)(d - D) < EDGE ? (size_t)(d - D) : EDGE, behind = (size_t)(D + AREA - d) - n < EDGE ? (size_t)(D + AREA - d) - n : EDGE;
    memset(d - before, 0xEE, before + n + behind);
    move(l, k, d, s, n);
    int ok = !memcmp(d, s, n);
    for (size_t i = 0; i < before; i++) ok &= d[-1 - (int)i] == 0xEE;
    for (size_t i = 0; i < behind; i++) ok &= d[n + i] == 0xEE;
    CHECK(ok, "%s!%s of %u from %x to %x", dll_name[l], moves[k].name, (unsigned)n, (unsigned)(ULONG_PTR)s & 4095, (unsigned)(ULONG_PTR)d & 4095);
}
static void test_blocks(void)
{
    plain_copy(S, noise, AREA);
    for (int l = 0; l < 2; l++) for (int k = 0; k < 6; k++) { move_fn[l][k] = SYM(l, moves[k].name); CHECK(move_fn[l][k] || k == 2 || k == 3, "%s!%s", dll_name[l], moves[k].name); }
    for (int l = 0; l < 2; l++) for (int k = 0; k < 6; k++) {
        if (!move_fn[l][k]) continue;
        int wide = moves[k].wide;
        for (int n = 0; n <= TOP; n += 1 + wide) {
            for (int a = 0; a < 16; a++) for (int b = 0; b < 16; b++)
                if (k < 2 || (a + b + n / 2) % 8 == 0) check_move(l, k, D + PAGE - 40 + b, S + PAGE - 60 + a, (size_t)n);     /* (over the end of a page) */
            for (int at = 0; at < 4; at++) check_move(l, k, at & 1 ? D : D + AREA - n, at & 2 ? S : S + AREA - n, (size_t)n);
            /* overlaps: d from n behind s to n before it */
            for (int by = -n; by <= n; by++) {
                if (k != 1 && k != 3 && (by + n) % 7) continue;
                BYTE *s = S + PAGE + (n + by) % 16, *d = s + by, *low = S + PAGE - TOP - EDGE;
                size_t all = 3 * TOP + 2 * EDGE + 16;
                plain_copy(was, low, all); plain_copy(want, was, all); plain_copy(want + (d - low), was + (s - low), (size_t)n);
                move(l, k, d, s, (size_t)n);
                CHECK(!memcmp(low, want, all), "%s!%s of %u by %d", dll_name[l], moves[k].name, n, by);
            }
        }
        /* around the end of the short blocks, and long ones */
        static const int more[] = { 510, 512, 514, 1022, 1024, 2048, 4094, 4096, 8190 };
        for (int i = 0; i < 9; i++) for (int by = -40; by <= 40; by += 8) {
            int n = more[i]; BYTE *s = S + 64, *d = s + by;
            plain_copy(D, S, AREA); plain_copy(D + 64 + by, S + 64, (size_t)n);
            move(l, k, d, s, (size_t)n);
            CHECK(!memcmp(S, D, AREA), "%s!%s of %u by %d", dll_name[l], moves[k].name, n, by);
        }
    }
    for (int l = 0; l < 2; l++) {
        set_t set = SYM(l, "memset");
        for (int n = 0; n <= TOP; n++) for (int a = 0; a < 18; a++) {
            BYTE *d = a < 16 ? D + PAGE - 40 + a : a == 16 ? D : D + AREA - n;
            size_t before = a == 16 ? 0 : EDGE, behind = a == 17 ? 0 : EDGE;
            int c = 0x5500 | (n * 7 + a), ok;                           /* only the low byte counts */
            memset(d - before, ~c, before + (size_t)n + behind);
            ok = set(d, c, (size_t)n) == d;
            for (int i = 0; i < n; i++) ok &= d[i] == (BYTE)c;
            for (size_t i = 0; i < before; i++) ok &= d[-1 - (int)i] == (BYTE)~c;
            for (size_t i = 0; i < behind; i++) ok &= d[n + (int)i] == (BYTE)~c;
            CHECK(ok, "%s!memset of %d at %d", dll_name[l], n, a);
        }
        CHECK(set(D, 0x33, AREA) == D && D[0] == 0x33 && !memcmp(D, D + 1, AREA - 1), "%s!memset of three pages", dll_name[l]);
    }
}

static void test_compare(void)
{
    for (int l = 0; l < 2; l++) {
        cmp_t cmp = SYM(l, "memcmp"); void *(__cdecl *chr)(const void *, int, size_t) = SYM(l, "memchr");
        for (int n = 0; n <= TOP; n++) for (int p = 0; p <= n; p++) {
            if (n > 80 && (n + p) % 2 != l) continue;
            BYTE *a = (n + p) % 3 ? S + PAGE - 30 + p % 16 : S + AREA - n, *b = p % 3 ? D + PAGE - 50 + n % 16 : D + AREA - n;
            plain_copy(a, noise, (size_t)n); plain_copy(b, noise, (size_t)n);
            for (int i = 0; i < n; i++) if (a[i] == 0xA5) a[i] = b[i] = 0xA4;
            if (p < n) b[p] = 0xA5;
            if (p + 1 < n) b[p + 1] ^= 0xFF;                            /* only the first difference counts */
            int r = cmp(a, b, (size_t)n), w = p < n ? (int)a[p] - 0xA5 : 0;
            CHECK((r > 0) - (r < 0) == (w > 0) - (w < 0) && (n > 64 || r == w), "%s!memcmp of %d, difference at %d: %d", dll_name[l], n, p, r);
            r = cmp(b, a, (size_t)n);
            CHECK((r > 0) - (r < 0) == (w < 0) - (w > 0), "%s!memcmp of %d, difference at %d, turned round: %d", dll_name[l], n, p, r);
            CHECK(chr(b, 0x55A5, (size_t)n) == (p < n ? b + p : NULL), "%s!memchr of %d at %d", dll_name[l], n, p);
        }
    }
}

/* ================================================================== strings */

/* what the CRT's character loops leave behind, byte for byte; kind: 0 strcpy, 1 strncpy, 2 strcat, 3 strncat */
#define PLAIN(C, name) \
static __attribute__((optimize("O1", "no-tree-loop-distribute-patterns"))) void name(C *d, const C *s, size_t n, int kind) \
{ \
    size_t i = 0; \
    if (kind >= 2) while (*d) d++; \
    for (; (!(kind & 1) || i < n) && s[i]; i++) d[i] = s[i]; \
    if (kind == 1) for (; i < n; i++) d[i] = 0; else d[i] = 0; \
}
PLAIN(char, plain_a)
PLAIN(WCHAR, plain_w)
static const char *const copy_name[2][4] = { { "strcpy", "strncpy", "strcat", "strncat" }, { "wcscpy", "wcsncpy", "wcscat", "wcsncat" } };
static void check_copy(int l, int wide, int kind, int len, size_t n, BYTE *d, BYTE *s, BYTE *low, size_t all)
{
    BYTE *copy = want + 64 + ((ULONG_PTR)low & 15);
    void *f = SYM(l, copy_name[wide][kind]), *r;
    copy -= (ULONG_PTR)copy & 15; copy += (ULONG_PTR)low & 15;
    plain_copy(copy, low, all);
    if (wide) plain_w((WCHAR *)(copy + (d - low)), (WCHAR *)(copy + (s - low)), n, kind); else plain_a((char *)copy + (d - low), (char *)copy + (s - low), n, kind);
    r = kind & 1 ? ((nstr_t)f)((char *)d, (char *)s, n) : ((str_t)f)((char *)d, (char *)s);
    CHECK(r == d && !memcmp(low, copy, all), "%s!%s of %d characters, count %d, from %x to %x", dll_name[l], copy_name[wide][kind], len, (int)n, (unsigned)(ULONG_PTR)s & 4095, (unsigned)(ULONG_PTR)d & 4095);
}
static void test_strings(void)
{
    for (int l = 0; l < 2; l++) for (int wide = 0; wide < 2; wide++) for (int kind = 0; kind < 4; kind++) {
        for (int len = 0; len <= TOP / 2; len++) for (int v = 0; v < 6; v++) {
            int size = (len + 1) << wide, had = kind >= 2 ? len % 21 : 0;
            size_t n = v == 0 ? 0 : v == 1 ? (size_t)len : v == 2 ? (size_t)len / 2 : v == 3 ? (size_t)len + 1 : (size_t)len + 30;
            /* the string ends at the unreadable page, its copy too, or both stand over the end of a page (every fifth wide one at an odd address) */
            BYTE *s = v & 1 ? S + AREA - size : S + PAGE - 40 + v * 3 + len % 16, *d;
            int room = ((kind == 1 ? (int)n : kind == 3 && n < (size_t)len ? (int)n + 1 : len + 1) + had) << wide;
            if (wide && !(v & 1) && len % 5) s = (BYTE *)((ULONG_PTR)s & ~(ULONG_PTR)1);
            d = v >= 2 ? D + AREA - room : D + PAGE - 50 + (len * 5 % 16 & ~wide);
            for (int i = 0; i < len; i++) if (wide) { WCHAR c = (WCHAR)(0x100 * (i % 3) + 'a' + i % 26); memcpy(s + 2 * i, &c, 2); } else s[i] = (BYTE)(0x80 * (i % 2) + 'a' + i % 26);
            memset(s + (len << wide), 0, (size_t)1 << wide);
            memset(d, 0x7A, (size_t)room); if (kind >= 2) memset(d + (had << wide), 0, (size_t)1 << wide);
            /* (source and copy lie in two areas: the plain loop reads the source where it is) */
            plain_copy(want, d, (size_t)room);
            if (!((ULONG_PTR)s & 1) || !wide) {
                if (wide) plain_w((WCHAR *)want, (WCHAR *)s, n, kind); else plain_a((char *)want, (char *)s, n, kind);
                void *f = SYM(l, copy_name[wide][kind]), *r = kind & 1 ? ((nstr_t)f)((char *)d, (char *)s, n) : ((str_t)f)((char *)d, (char *)s);
                CHECK(r == d && !memcmp(d, want, (size_t)room), "%s!%s of %d characters, count %d", dll_name[l], copy_name[wide][kind], len, (int)n);
            } else if (!(kind & 1)) {
                void *f = SYM(l, copy_name[wide][kind]);
                ((str_t)f)((char *)d, (char *)s);
                CHECK(!memcmp(d + (had << wide), s, (size_t)size), "%s!%s of %d characters from an odd address", dll_name[l], copy_name[wide][kind], len);
            }
        }
        /* overlaps the plain loop comes back from: d before s, and with a count d inside s too */
        for (int len = 0; len <= 70; len++) for (int by = -len - 2; by <= (kind & 1 ? len + 2 : 0); by++) {
            BYTE *low = S + PAGE + 16, *s = low + 256 + (len + by + 72) % 16 * 2, *d = s + (by << wide);
            size_t n = (size_t)(kind & 1 ? (len + by + 72) % 3 ? len + 5 : len / 2 : 0);
            if (kind >= 2 && by >= 0) continue;                         /* (d's end is s's own: below) */
            plain_copy(low, noise, 1024);
            for (int i = 0; i < len; i++) if (wide) ((WCHAR *)s)[i] = (WCHAR)('a' + i % 26); else s[i] = (BYTE)('a' + i % 26);
            memset(s + (len << wide), 0, (size_t)2 << wide);
            if (kind >= 2) memset(d, 0, (size_t)1 << wide);
            check_copy(l, wide, kind, len, n, d, s, low, 1024);
        }
        if (kind == 3) for (int len = 1; len < 40; len++) {             /* strncat(s, s, n): the end it looks for is written over */
            BYTE *low = S + PAGE + 16, *s = low + 256;
            memset(low, 'x', 1024); memset(s + (len << wide), 0, (size_t)1 << wide);
            check_copy(l, wide, 3, len, (size_t)len + 7, s, s, low, 1024);
        }
    }
    /* searches: first characters that come often, a match at the unreadable page, none at all */
    static const char *const hay[] = { "", "a", "ab", "aab", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab", "abababababababababababababababababababababababababababababababababababababababac",
        "the quick brown fox jumps over the lazy dog and runs through the whole wide wood to the end", "needl need nee needle", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxy" };
    static const char *const pin[] = { "", "a", "b", "ab", "aab", "ac", "aaac", "the end", "whole", "needle", "xy", "y", "zz", "end.", "abababababababababababababababababababababac" };
    for (int l = 0; l < 2; l++) for (int h = 0; h < 9; h++) for (int p = 0; p < 15; p++) for (int gap = 0; gap < 17; gap++) {
        char *(__cdecl *find)(const char *, const char *) = SYM(l, "strstr"); WCHAR *(__cdecl *wfind)(const WCHAR *, const WCHAR *) = SYM(l, "wcsstr");
        size_t hn = strlen(hay[h]) + 1, pn = strlen(pin[p]) + 1, at;
        char *s = (char *)S + AREA - gap - hn, *n = (char *)D + AREA - pn;
        memset(s, '!', hn + (size_t)gap);
        plain_copy((BYTE *)s, (const BYTE *)hay[h], hn); plain_copy((BYTE *)n, (const BYTE *)pin[p], pn);
        for (at = 0; at + pn <= hn && memcmp(s + at, n, pn - 1); at++) {}
        CHECK(find(s, n) == (at + pn <= hn ? s + at : NULL), "%s!strstr(%s, %s)", dll_name[l], hay[h], pin[p]);
        WCHAR *ws = (WCHAR *)(S + AREA) - gap - hn, *wn = (WCHAR *)(D + AREA) - pn;
        for (size_t i = 0; i < hn; i++) ws[i] = (BYTE)hay[h][i];
        for (size_t i = 0; i < pn; i++) wn[i] = (BYTE)pin[p][i];
        CHECK(wfind(ws, wn) == (at + pn <= hn ? ws + at : NULL), "%s!wcsstr(%s, %s)", dll_name[l], hay[h], pin[p]);
    }
}

/* ================================================================== faults */

static BYTE *volatile bad_address; static void *jump[5];
static LONG CALLBACK on_fault(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    bad_address = (BYTE *)e->ExceptionRecord->ExceptionInformation[1];
    __builtin_longjmp(jump, 1);
}
static __attribute__((noinline)) BYTE *fault_of(move_t f, void *d, const void *s, size_t n)
{
    bad_address = NULL;
    if (!__builtin_setjmp(jump)) sink = f(d, s, n);
    return bad_address;
}
static void test_faults(void)
{
    static const int size[] = { 1, 2, 3, 5, 8, 9, 16, 17, 24, 32, 33, 48, 64, 65, 95, 96, 100, 128, 129, 200, 255, 256 };
    void *h = AddVectoredExceptionHandler(1, on_fault);
    for (int l = 0; l < 2; l++) for (int i = 0; i < 22; i++) for (int part = 0; part < 3; part++) {
        size_t n = (size_t)size[i], in = part == 0 ? 0 : part == 1 ? n / 2 : n - 1;      /* so many bytes before the bad page */
        for (int k = 0; k < 2; k++) {
            move_t f = move_fn[l][k];
            BYTE *end = S + AREA, *at;
            memset(D, 0xEE, 1024);
            at = fault_of(f, D + 64, end - in, n);
            int whole = 1; for (int j = 0; j < 1024; j++) whole &= D[j] == 0xEE;
            CHECK(at >= end && at < end - in + n && whole, "%s!%s of %u, %u bytes before the end: address %p, page %p, %s", dll_name[l], moves[k].name, (unsigned)n, (unsigned)in, at, end, whole ? "" : "written before it was read");
            at = fault_of(f, S - 1 - in, D, n);
            CHECK(at == S - 1 - in || (n > 64 && at >= S - 1 - in && at < S), "%s!%s of %u to a bad pointer: address %p, expected %p", dll_name[l], moves[k].name, (unsigned)n, at, S - 1 - in);
            at = fault_of(f, end - in, D, n);
            CHECK(at >= end && at < end - in + n && (n > 64 || at == end), "%s!%s of %u over the end: address %p, page %p", dll_name[l], moves[k].name, (unsigned)n, at, end);
        }
        move_t set = SYM(l, "memset");
        BYTE *at = fault_of(set, S + AREA - in, NULL, n);
        CHECK(at >= S + AREA && at < S + AREA - in + n && (n > 64 || at == S + AREA), "%s!memset of %u over the end: address %p", dll_name[l], (unsigned)n, at);
    }
    RemoveVectoredExceptionHandler(h);
}

/* ================================================================== changing */

/* the source's end goes and one farther on takes its place: a copy with either end is good, one without any is not */
static BYTE *volatile end_at; static volatile LONG stop; static int end_size;
static void set_end(int c) { if (end_size == 1) *(volatile BYTE *)end_at = (BYTE)c; else *(volatile WCHAR *)end_at = (WCHAR)c; }
static LONG CALLBACK on_write(EXCEPTION_POINTERS *e)
{
    DWORD old;
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !end_at) return EXCEPTION_CONTINUE_SEARCH;
    set_end('x');
    return VirtualProtect(D + PAGE, 2 * PAGE, PAGE_READWRITE, &old) ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}
/* the source lies over the end of a page and its end in the second one, which cannot be read: the first look there opens it and
 * closes the first page, the next look at that one opens it too and moves the end. What a single read copies has an end at once,
 * what is measured first and then copied must bring its own */
static volatile int looked;
static BYTE *volatile arming;                  /* a page whose first look closes the source's second one: not before that */
static LONG CALLBACK on_look(EXCEPTION_POINTERS *e)
{
    DWORD old;
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !end_at || looked > 1) return EXCEPTION_CONTINUE_SEARCH;
    if (arming) { VirtualProtect(arming, PAGE, PAGE_READWRITE, &old); arming = NULL; VirtualProtect(S + PAGE, PAGE, PAGE_NOACCESS, &old); return EXCEPTION_CONTINUE_EXECUTION; }
    VirtualProtect(S + PAGE, PAGE, PAGE_READWRITE, &old);
    if (!looked++) VirtualProtect(S, PAGE, PAGE_NOACCESS, &old);
    else { VirtualProtect(S, PAGE, PAGE_READWRITE, &old); set_end('x'); }
    return EXCEPTION_CONTINUE_EXECUTION;
}
static BYTE *look_begin(int wide, int len)      /* len characters, and 40 more if the end goes */
{
    DWORD old; BYTE *s = S + PAGE - ((len - 1) << wide);
    for (int j = 0; j < len + 40; j++) if (wide) ((WCHAR *)s)[j] = 'a'; else s[j] = 'a';
    memset(s + ((len + 40) << wide), 0, 2);
    end_size = 1 << wide; end_at = s + (len << wide); set_end(0);
    looked = 0; VirtualProtect(S + PAGE, PAGE, PAGE_NOACCESS, &old);
    return s;
}
static int look_end(void) { DWORD old; end_at = NULL; VirtualProtect(S, 2 * PAGE, PAGE_READWRITE, &old); return looked == 2; }
static int ends(const BYTE *d, int wide, int max) { for (int i = 0; i < max; i++) if (wide ? !((const WCHAR *)d)[i] : !d[i]) return 1; return 0; }
/* the other functions that measure a text and copy it: 1 the copy has an end and stays in its room, 0 not, -1 no such function */
static const char *const more_name[] = { "_mbsdup", "_strdup_dbg", "_wcsdup_dbg", "strxfrm", "wcsxfrm", "_putenv_s", "_makepath", "_wmakepath", "_mbsnbcat_s", "exception" };
static int more_wide(int k) { return k == 2 || k == 4 || k == 7; }
#ifdef _WIN64
#define EXCEPTION_CTOR "??0exception@@QEAA@AEBQEBD@Z"
typedef void *(__cdecl *ctor_t)(void *, const char *const *);
#else
#define EXCEPTION_CTOR "??0exception@@QAE@ABQBD@Z"
typedef void *(__attribute__((thiscall)) *ctor_t)(void *, const char *const *);
#endif
static int one_more(int l, int k, char *s, int len)
{
    void *f = SYM(l, k == 9 ? EXCEPTION_CTOR : more_name[k]), *d = NULL; int r = -1;
    size_t (__cdecl *msize)(void *, int) = SYM(l, k == 1 || k == 2 ? "_msize_dbg" : "_msize"); void (__cdecl *release)(void *, int) = SYM(l, k == 1 || k == 2 ? "_free_dbg" : "free");
    if (!f) return -1;
    if (k == 0) d = ((void *(__cdecl *)(void *))f)(s);
    if (k == 1 || k == 2) d = ((void *(__cdecl *)(void *, int, const char *, int))f)(s, 1, NULL, 0);
    if (k == 3 || k == 4) { ((size_t (__cdecl *)(void *, void *, size_t))f)(D, s, 1000); r = ends(D, k == 4, len + 41); }
    if (k == 5) {
        const char *v; size_t n;
        ((int (__cdecl *)(const char *, const char *))f)("TT_LOOK", s);
        v = ((const char *(__cdecl *)(const char *))SYM(l, "getenv"))("TT_LOOK"); n = v ? strlen(v) : 0;
        r = n == (size_t)len || n == (size_t)len + 40;
    }
    if (k == 6 || k == 7) { ((void (__cdecl *)(void *, void *, void *, void *, void *))f)(D, NULL, NULL, NULL, s); r = ends(D, k == 7, len + 42); }
    if (k == 8) { D[0] = 0; ((int (__cdecl *)(void *, size_t, void *, size_t))f)(D, (size_t)len + 1, s, 400); r = ends(D, 0, len + 1); for (int i = len + 1; i < 600; i++) r &= D[i] == 0x7A; }
    if (k == 9) { void *object[8] = { 0 }; const char *name = s; ((ctor_t)f)(object, &name); d = object[1]; }
    if (k <= 2 || k == 9) { r = d && ends(d, more_wide(k), (int)(msize(d, 1) >> more_wide(k))); release(d, 1); }
    return r;
}
static void check_more(void)
{
    static const int size[] = { 5, 8, 17, 40, 100, 299 };
    for (int l = 0; l < 2; l++) for (int k = 0; k < 10; k++) {
        int moved = 0, bad = 0, r = 0;
        if (k == 5) ((char *(__cdecl *)(int, const char *))SYM(l, "setlocale"))(0, ".utf8");      /* (elsewhere the text is converted first) */
        for (int i = 0; i < 6 && r >= 0; i++) {
            memset(D, 0x7A, PAGE);
            BYTE *s = look_begin(more_wide(k), size[i]);
            r = one_more(l, k, (char *)s, size[i]);
            moved += look_end(); bad += !r;
        }
        if (k == 5) ((char *(__cdecl *)(int, const char *))SYM(l, "setlocale"))(0, "C");
        if (r < 0) continue;
        printf("%s!%s: read twice in %d of 6\n", dll_name[l], more_name[k], moved);
        CHECK(!bad, "%s!%s: longer between two looks at it, %d of 6 copies have no end or too much", dll_name[l], more_name[k], bad);
    }
    /* _wsearchenv looks for the file in the current directory first: the name is watched from when the variable's is read */
    WCHAR dir[MAX_PATH], file[2 * MAX_PATH], found[MAX_PATH + 300]; DWORD old;
    GetTempPathW(MAX_PATH, dir); wcscat(dir, L"tt_look"); CreateDirectoryW(dir, NULL);
    for (int l = 0; l < 2; l++) for (int i = 0; i < 5; i++) {
        WCHAR *var = (WCHAR *)(D + PAGE);
        BYTE *s = look_begin(1, size[i]);
        VirtualProtect(S + PAGE, PAGE, PAGE_READWRITE, &old);
        wcscpy(file, dir); wcscat(file, L"\\"); wcscat(file, (WCHAR *)s);
        HANDLE h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "no file"); CloseHandle(h);
        ((int (__cdecl *)(const WCHAR *, const WCHAR *))SYM(l, "_wputenv_s"))(L"TT_LOOK", dir);
        wcscpy(var, L"TT_LOOK"); memset(found, 0, sizeof found);
        VirtualProtect(var, PAGE, PAGE_NOACCESS, &old); arming = (BYTE *)var;
        ((void (__cdecl *)(const WCHAR *, const WCHAR *, WCHAR *))SYM(l, "_wsearchenv"))((WCHAR *)s, var, found);
        CHECK(!arming, "%s!_wsearchenv did not read the variable's name", dll_name[l]);
        if (arming) { arming = NULL; VirtualProtect(var, PAGE, PAGE_READWRITE, &old); }
        int moved = look_end();
        CHECK(!wcscmp(found, file), "%s!_wsearchenv: longer between two looks at it (%d), a file name of %d characters is not found", dll_name[l], moved, size[i]);
        DeleteFileW(file);
    }
    RemoveDirectoryW(dir);
}
static DWORD WINAPI changer(void *arg) { (void)arg; while (!stop) { set_end('x'); set_end(0); } return 0; }
static void test_changing(void)
{
    static const char *const name[] = { "strcpy", "strcat", "_strdup", "wcscpy", "wcscat", "_wcsdup" };
    static const int size[] = { 5, 7, 12, 20, 36, 60, 100, 200, 300, 600, 3000 };
    DWORD old; int bad[2][6] = { { 0 } }, faulted = 0;
    void *h = AddVectoredExceptionHandler(1, on_write);
    /* the first write behind the four characters copied one by one faults */
    for (int l = 0; l < 2; l++) for (int k = 0; k < 6; k++) for (int i = 0; k % 3 < 2 && i < 11; i++) {
        int wide = k >= 3, len = size[i]; BYTE *s = S, *d = D + PAGE - (4 << wide);
        end_size = 1 << wide;
        memset(D, 0x7A, AREA); if (k % 3) memset(d, 0, 2);
        for (int j = 0; j < len + 40; j++) if (wide) ((WCHAR *)s)[j] = 'a'; else s[j] = 'a';
        memset(s + ((len + 40) << wide), 0, 2);
        end_at = s + (len << wide); set_end(0);
        VirtualProtect(D + PAGE, 2 * PAGE, PAGE_NOACCESS, &old);
        ((str_t)SYM(l, name[k]))((char *)d, (char *)s);
        faulted += wide ? *(WCHAR *)end_at != 0 : *end_at != 0;
        CHECK(ends(d, wide, len + 41), "%s!%s of %d characters: longer while it is copied, the copy has no end", dll_name[l], name[k], len);
        end_at = NULL;
    }
    RemoveVectoredExceptionHandler(h);
    CHECK(faulted == 88, "%d of 88 copies faulted", faulted);
    /* the source changes between two looks at it, at every length */
    h = AddVectoredExceptionHandler(1, on_look);
    for (int l = 0; l < 2; l++) for (int k = 0; k < 6; k++) {
        int wide = k >= 3, moved = 0, none = 0, first = 0;
        for (int len = 5; len <= 300; len++) {
            memset(D, 0x7A, PAGE); if (k % 3) memset(D, 0, 2);
            BYTE *s = look_begin(wide, len), *d = D;
            if (k % 3 < 2) ((str_t)SYM(l, name[k]))((char *)D, (char *)s); else d = ((void *(__cdecl *)(const void *))SYM(l, name[k]))(s);
            moved += look_end();
            if (!d || !ends(d, wide, k % 3 < 2 ? len + 41 : (int)(((size_t (__cdecl *)(void *))SYM(l, "_msize"))(d) >> wide))) if (!none++) first = len;
            if (k % 3 == 2) ((void (__cdecl *)(void *))SYM(l, "free"))(d);
        }
        printf("%s!%s: read twice in %d of 296\n", dll_name[l], name[k], moved);
        CHECK(!none, "%s!%s: longer between two looks at it, %d of 296 copies have no end (first: %d characters)", dll_name[l], name[k], none, first);
    }
    check_more();
    RemoveVectoredExceptionHandler(h);
    /* a second thread, for 0.2 s in all */
    for (int wide = 0; wide < 2; wide++) {
        enum { LEN = 40, LONGER = 60 };
        for (int j = 0; j < LONGER; j++) if (wide) ((WCHAR *)S)[j] = 'a'; else S[j] = 'a';
        memset(S + (LONGER << wide), 0, 2);
        end_size = 1 << wide; end_at = S + (LEN << wide); stop = 0;
        HANDLE t = CreateThread(NULL, 0, changer, NULL, 0, NULL);
        CHECK(t != NULL, "no thread");
        if (!t) return;
        for (DWORD start = GetTickCount(); GetTickCount() - start < 100;) for (int n = 0; n < 64; n++) for (int l = 0; l < 2; l++) for (int k = 3 * wide; k < 3 * wide + 3; k++) {
            if (k % 3 == 2) {
                void *d = ((void *(__cdecl *)(const void *))SYM(l, name[k]))(S);
                bad[l][k] += !d || !ends(d, wide, (int)(((size_t (__cdecl *)(void *))SYM(l, "_msize"))(d) >> wide));
                ((void (__cdecl *)(void *))SYM(l, "free"))(d);
                continue;
            }
            memset(D, 0x7A, (LONGER + 1) << wide); if (k % 3) memset(D, 0, 2);
            ((str_t)SYM(l, name[k]))((char *)D, (char *)S);
            bad[l][k] += !ends(D, wide, LONGER + 1);
        }
        stop = 1; WaitForSingleObject(t, INFINITE); CloseHandle(t);
    }
    end_at = NULL;
    for (int l = 0; l < 2; l++) for (int k = 0; k < 6; k++) CHECK(!bad[l][k], "%s!%s: %d copies without an end while another thread changes the source", dll_name[l], name[k], bad[l][k]);
}

/* ================================================================== cost */

/* calls f(a, b, c); kept: what the registers were before and after, below: the BELOW words under the stack pointer, 0 before */
enum { BELOW = 128 };
extern void called(void *f, void *a, const void *b, size_t c);
uint64_t kept[2][40] __attribute__((aligned(16))), number, flags_after; uintptr_t below[BELOW];
#ifdef _WIN64
__asm__(".text\n.globl called\ncalled:\n push %rbx\n push %rbp\n push %rsi\n push %rdi\n push %r12\n push %r13\n push %r14\n push %r15\n sub $0xC8, %rsp\n"
    " movups %xmm6, 0x20(%rsp)\n movups %xmm7, 0x30(%rsp)\n movups %xmm8, 0x40(%rsp)\n movups %xmm9, 0x50(%rsp)\n movups %xmm10, 0x60(%rsp)\n"
    " movups %xmm11, 0x70(%rsp)\n movups %xmm12, 0x80(%rsp)\n movups %xmm13, 0x90(%rsp)\n movups %xmm14, 0xA0(%rsp)\n movups %xmm15, 0xB0(%rsp)\n"
    " lea kept(%rip), %rax\n movups (%rax), %xmm6\n movups 16(%rax), %xmm7\n movups 32(%rax), %xmm8\n movups 48(%rax), %xmm9\n movups 64(%rax), %xmm10\n"
    " movups 80(%rax), %xmm11\n movups 96(%rax), %xmm12\n movups 112(%rax), %xmm13\n movups 128(%rax), %xmm14\n movups 144(%rax), %xmm15\n"
    " movsd number(%rip), %xmm0\n mov $-128, %r11\n1: movq $0, (%rsp,%r11,8)\n inc %r11\n jne 1b\n mov %rcx, %r10\n mov %rdx, %rcx\n mov %r8, %rdx\n mov %r9, %r8\n"
    " mov 160(%rax), %rbx\n mov 168(%rax), %rbp\n mov 176(%rax), %rsi\n mov 184(%rax), %rdi\n mov 192(%rax), %r12\n mov 200(%rax), %r13\n mov 208(%rax), %r14\n mov 216(%rax), %r15\n"
    " call *%r10\n lea below+1024(%rip), %rdx\n mov $-128, %r11\n1: mov (%rsp,%r11,8), %rcx\n mov %rcx, (%rdx,%r11,8)\n inc %r11\n jne 1b\n pushfq\n pop %rcx\n mov %rcx, flags_after(%rip)\n"
    " lea kept+320(%rip), %rax\n movups %xmm6, (%rax)\n movups %xmm7, 16(%rax)\n movups %xmm8, 32(%rax)\n movups %xmm9, 48(%rax)\n movups %xmm10, 64(%rax)\n"
    " movups %xmm11, 80(%rax)\n movups %xmm12, 96(%rax)\n movups %xmm13, 112(%rax)\n movups %xmm14, 128(%rax)\n movups %xmm15, 144(%rax)\n"
    " mov %rbx, 160(%rax)\n mov %rbp, 168(%rax)\n mov %rsi, 176(%rax)\n mov %rdi, 184(%rax)\n mov %r12, 192(%rax)\n mov %r13, 200(%rax)\n mov %r14, 208(%rax)\n mov %r15, 216(%rax)\n"
    " movups 0x20(%rsp), %xmm6\n movups 0x30(%rsp), %xmm7\n movups 0x40(%rsp), %xmm8\n movups 0x50(%rsp), %xmm9\n movups 0x60(%rsp), %xmm10\n"
    " movups 0x70(%rsp), %xmm11\n movups 0x80(%rsp), %xmm12\n movups 0x90(%rsp), %xmm13\n movups 0xA0(%rsp), %xmm14\n movups 0xB0(%rsp), %xmm15\n"
    " add $0xC8, %rsp\n pop %r15\n pop %r14\n pop %r13\n pop %r12\n pop %rdi\n pop %rsi\n pop %rbp\n pop %rbx\n ret\n");
#else
__asm__(".text\n.globl _called\n_called:\n push %ebx\n push %ebp\n push %esi\n push %edi\n mov 20(%esp), %eax\n pushl 32(%esp)\n pushl 32(%esp)\n pushl 32(%esp)\n"
    " mov _kept+160, %ebx\n mov _kept+168, %ebp\n mov _kept+176, %esi\n mov _kept+184, %edi\n"
    " mov $-128, %ecx\n1: movl $0, (%esp,%ecx,4)\n inc %ecx\n jne 1b\n call *%eax\n"
    " mov $-128, %ecx\n1: mov (%esp,%ecx,4), %edx\n mov %edx, _below+512(,%ecx,4)\n inc %ecx\n jne 1b\n pushfl\n pop %ecx\n mov %ecx, _flags_after\n"
    " mov %ebx, _kept+480\n mov %ebp, _kept+488\n mov %esi, _kept+496\n mov %edi, _kept+504\n add $12, %esp\n pop %edi\n pop %esi\n pop %ebp\n pop %ebx\n ret\n");
#endif
static int depth(void) { for (int i = 0; i < BELOW; i++) if (below[i]) return BELOW - i; return 0; }
static void test_cost(void)
{
    static const struct { const char *name; int set; } f[] = { { "memcpy", 0 }, { "memmove", 0 }, { "memset", 1 } };
    for (int i = 0; i < 28; i++) kept[0][i] = 0x1122334455667788ull * (unsigned)(i + 3);
    for (int l = 0; l < 2; l++) for (int k = 0; k < 3; k++) {
        void *fn = SYM(l, f[k].name);
        int most = 0, at = 0;
        for (int n = 0; n <= 600; n++) for (int up = 0; up < 2; up++) {   /* the copy downwards and upwards */
            memset(kept[1], 0, sizeof kept[1]);
            called(fn, D + PAGE + n % 5, f[k].set ? (void *)3 : up ? D + PAGE - 3 : S + PAGE + n % 7, (size_t)n);
            int same = 1, deep = depth();
            for (int i = sizeof(void *) == 8 ? 0 : 20; i < (sizeof(void *) == 8 ? 28 : 24); i++) same &= sizeof(void *) == 8 ? kept[1][i] == kept[0][i] : (uint32_t)kept[1][i] == (uint32_t)kept[0][i];
            CHECK(same && !(flags_after & 0x400), "%s!%s of %d: a register is lost, flags %x", dll_name[l], f[k].name, n, (unsigned)flags_after);
            if (n <= 256 && deep > most) { most = deep; at = n; }
        }
        /* two return addresses (its own and the one inside the export's thunk); 32-bit code keeps its four registers there, and one more word */
        printf("%s!%s: %d words of stack\n", dll_name[l], f[k].name, most);
        CHECK(most <= (sizeof(void *) == 8 ? 2 : 8), "%s!%s of %d writes to %d words of stack", dll_name[l], f[k].name, at, most);
    }
#ifdef _WIN64
    /* the same for short strings and for numbers (in xmm0; modf stores to the second argument): no vector register saved */
    static const char *const leaf[] = { "strlen", "strcmp", "strncmp", "strchr", "strcpy", "strncpy", "strcat", "strncat", "strstr", "wcslen", "wcscmp", "wcscpy", "wcsncpy", "wcscat", "wcsncat", "wcsstr",
        "modf", "modff", "lrint", "lrintf", "llrint", "llrintf", "_copysign" };
    for (int l = 0; l < 2; l++) for (int k = 0; k < 23; k++) {
        void *fn = SYM(l, leaf[k]);
        if (!fn) continue;
        memset(D, 0, 256); memset(S, 0, 256); memcpy(D, L"plain text", 20); memcpy(S, L"plain text", 20);
        float f7 = 7.5f; double d7 = 7.5; number = 0;
        if (leaf[k][strlen(leaf[k]) - 1] == 'f' && strcmp(leaf[k], "modf")) memcpy(&number, &f7, 4); else memcpy(&number, &d7, 8);
        called(fn, D, S, 12);
        CHECK(depth() <= (k < 16 ? 6 : 2), "%s!%s writes to %d words of stack", dll_name[l], leaf[k], depth());   /* (a string function may keep integers there) */
    }
#endif
}

int main(void)
{
    dll[0] = LoadLibraryA("ucrtbase.dll"); dll[1] = LoadLibraryA("msvcrt.dll");
    if (!dll[0] || !dll[1]) { printf("FAIL: no C runtime\n"); return 1; }
    S = guarded(); D = guarded();
    unsigned r = 1; for (size_t i = 0; i < sizeof noise; i++) { r = r * 1103515245 + 12345; noise[i] = (BYTE)(r >> 16); }
    test_blocks();
    test_compare();
    test_strings();
    test_faults();
    test_changing();
    test_cost();
    if (fails) printf("%d checks failed\n", fails); else printf("TEST_COPY_SPEED_1440 OK\n");
    return fails != 0;
}
