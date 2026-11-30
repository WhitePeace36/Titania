/* ntdll runtime-library helpers and small kernel32 conversions (src/rtl.cpp): every function with
 * an error case and a success case. Expected values are Windows' (CRC32 check value, RtlUniform's
 * documented generator, the IPv4 forms Windows accepts, en-US number formats). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
#define ST_OK 0
#define ST_INVALID ((NTSTATUS)0xC000000D)
#define ST_OVERFLOW ((NTSTATUS)0x80000005)
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ASTR;
typedef struct { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; } TFIELDS;
typedef struct { ULONG SizeOfBitMap; ULONG *Buffer; } BITMAP_;

static HMODULE nt;
static void *get(const char *dll, const char *n)
{
    void *p = (void *)GetProcAddress(GetModuleHandleA(dll), n);
    if (!p) { printf("FAIL missing %s!%s\n", dll, n); fails++; }
    return p;
}
#define NTFN(ret, name, ...) typedef ret (WINAPI *name##_t)(__VA_ARGS__); name##_t p##name = (name##_t)get("ntdll.dll", #name)
#define K32FN(ret, name, ...) typedef ret (WINAPI *name##_t)(__VA_ARGS__); name##_t p##name = (name##_t)get("kernel32.dll", #name)

static void us(USTR *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = u->Length + 2; }

/* ---- counted string helpers (src/rtl_ext.cpp) ---- */
static void as(ASTR *a, char *s, USHORT max) { a->Buffer = s; a->Length = (USHORT)strlen(s); a->MaximumLength = max ? max : a->Length + 1; }
static void test_strings_ext(void)
{
    NTFN(char, RtlUpperChar, char);
    NTFN(LONG, RtlCompareString, const ASTR *, const ASTR *, BOOLEAN);
    NTFN(BOOLEAN, RtlEqualString, const ASTR *, const ASTR *, BOOLEAN);
    NTFN(BOOLEAN, RtlPrefixString, const ASTR *, const ASTR *, BOOLEAN);
    NTFN(void, RtlCopyString, ASTR *, const ASTR *);
    NTFN(void, RtlUpperString, ASTR *, const ASTR *);
    NTFN(NTSTATUS, RtlAppendStringToString, ASTR *, const ASTR *);
    NTFN(NTSTATUS, RtlAppendAsciizToString, ASTR *, const char *);
    NTFN(NTSTATUS, RtlInitAnsiStringEx, ASTR *, const char *);
    NTFN(NTSTATUS, RtlCharToInteger, const char *, ULONG, ULONG *);
    NTFN(NTSTATUS, RtlUnicodeStringToInteger, const USTR *, ULONG, ULONG *);
    NTFN(NTSTATUS, RtlIntegerToChar, ULONG, ULONG, ULONG, char *);
    NTFN(NTSTATUS, RtlLargeIntegerToChar, const ULONGLONG *, ULONG, ULONG, char *);
    NTFN(NTSTATUS, RtlIntegerToUnicodeString, ULONG, ULONG, USTR *);
    NTFN(NTSTATUS, RtlInt64ToUnicodeString, ULONGLONG, ULONG, USTR *);
    NTFN(WCHAR, RtlUpcaseUnicodeChar, WCHAR);
    NTFN(WCHAR, RtlDowncaseUnicodeChar, WCHAR);
    NTFN(NTSTATUS, RtlDowncaseUnicodeString, USTR *, const USTR *, BOOLEAN);
    NTFN(LONG, RtlCompareUnicodeStrings, const WCHAR *, SIZE_T, const WCHAR *, SIZE_T, BOOLEAN);
    NTFN(BOOLEAN, RtlPrefixUnicodeString, const USTR *, const USTR *, BOOLEAN);
    NTFN(NTSTATUS, RtlInitUnicodeStringEx, USTR *, const WCHAR *);
    NTFN(NTSTATUS, RtlDuplicateUnicodeString, ULONG, const USTR *, USTR *);
    NTFN(void, RtlEraseUnicodeString, USTR *);
    NTFN(NTSTATUS, RtlFindCharInUnicodeString, ULONG, const USTR *, const USTR *, USHORT *);
    NTFN(BOOLEAN, RtlEqualComputerName, const USTR *, const USTR *);
    NTFN(BOOLEAN, RtlEqualDomainName, const USTR *, const USTR *);
    NTFN(SIZE_T, RtlCompareMemoryUlong, const void *, SIZE_T, ULONG);
    NTFN(void, RtlFillMemoryUlong, void *, SIZE_T, ULONG);
    NTFN(void, RtlFreeUnicodeString, USTR *);
    if (fails) return;

    /* RtlUpperChar: only ASCII a-z, in every code page */
    for (int c = 0; c < 256; c++) {
        char e = (char)(c >= 'a' && c <= 'z' ? c - 32 : c);
        if (pRtlUpperChar((char)c) != e) { CHECK(!"RtlUpperChar"); break; }
    }
    {
        char b1[16] = "abc", b2[16] = "ABD", b3[16] = "ab", b4[8] = "\xe4";
        ASTR a, b, c, d;
        as(&a, b1, 0); as(&b, b2, 0); as(&c, b3, 0); as(&d, b4, 0);
        CHECK(pRtlCompareString(&a, &b, FALSE) > 0);        /* 'a' > 'A' */
        CHECK(pRtlCompareString(&a, &b, TRUE) < 0);         /* "ABC" < "ABD" */
        CHECK(pRtlCompareString(&c, &a, FALSE) < 0 && pRtlCompareString(&a, &c, FALSE) > 0);   /* shorter first */
        CHECK(pRtlCompareString(&d, &a, FALSE) > 0);        /* bytes compare unsigned */
        CHECK(!pRtlEqualString(&a, &b, TRUE) && !pRtlEqualString(&a, &c, FALSE));
        b2[2] = 'C'; CHECK(pRtlEqualString(&a, &b, TRUE) && !pRtlEqualString(&a, &b, FALSE));
        CHECK(pRtlPrefixString(&c, &a, FALSE) && !pRtlPrefixString(&a, &c, FALSE));
        CHECK(pRtlPrefixString(&c, &b, TRUE) && !pRtlPrefixString(&c, &b, FALSE));
        /* empty strings: equal, and a prefix of everything */
        ASTR e = { 0, 0, NULL };
        CHECK(pRtlEqualString(&e, &e, FALSE) && pRtlPrefixString(&e, &a, FALSE) && pRtlCompareString(&e, &a, FALSE) < 0);

        char out[4] = "zzz"; ASTR o = { 0, 2, out };
        pRtlCopyString(&o, &a);                             /* truncated, no terminator */
        CHECK(o.Length == 2 && !memcmp(out, "abz", 3));
        pRtlCopyString(&o, NULL); CHECK(o.Length == 0);
        pRtlUpperString(&o, &a); CHECK(o.Length == 2 && !memcmp(out, "ABz", 3));

        char ap[8] = "ab"; ASTR t = { 2, 5, ap };
        CHECK(pRtlAppendStringToString(&t, &c) == ST_OK && t.Length == 4 && !memcmp(ap, "abab", 4));
        CHECK(pRtlAppendStringToString(&t, &c) == (NTSTATUS)0xC0000023 && t.Length == 4);   /* STATUS_BUFFER_TOO_SMALL, unchanged */
        CHECK(pRtlAppendStringToString(&t, &e) == ST_OK && t.Length == 4);                  /* empty source: nothing to do */
        CHECK(pRtlAppendAsciizToString(&t, "x") == ST_OK && t.Length == 5 && ap[4] == 'x');
        CHECK(pRtlAppendAsciizToString(&t, "y") == (NTSTATUS)0xC0000023 && t.Length == 5);
        CHECK(pRtlAppendAsciizToString(&t, NULL) == ST_OK && t.Length == 5);

        ASTR in = { 9, 9, (char *)1 };
        CHECK(pRtlInitAnsiStringEx(&in, "hello") == ST_OK && in.Length == 5 && in.MaximumLength == 6);
        CHECK(pRtlInitAnsiStringEx(&in, NULL) == ST_OK && in.Length == 0 && in.MaximumLength == 0 && !in.Buffer);
        char *big = malloc(0x10000); memset(big, 'a', 0xFFFF); big[0xFFFF] = 0;
        CHECK(pRtlInitAnsiStringEx(&in, big) == (NTSTATUS)0xC0000106);                     /* STATUS_NAME_TOO_LONG */
        big[0xFFFE] = 0; CHECK(pRtlInitAnsiStringEx(&in, big) == ST_OK && in.Length == 0xFFFE && in.MaximumLength == 0xFFFF);
        free(big);
    }
    /* RtlCharToInteger / RtlUnicodeStringToInteger */
    {
        ULONG v = 7;
        CHECK(pRtlCharToInteger("  -123xyz", 0, &v) == ST_OK && v == (ULONG)-123);
        CHECK(pRtlCharToInteger("0x1F", 0, &v) == ST_OK && v == 31);
        CHECK(pRtlCharToInteger("0b101", 0, &v) == ST_OK && v == 5);
        CHECK(pRtlCharToInteger("0o17", 0, &v) == ST_OK && v == 15);
        CHECK(pRtlCharToInteger("1F", 16, &v) == ST_OK && v == 31);
        CHECK(pRtlCharToInteger("0x1F", 16, &v) == ST_OK && v == 0);       /* no prefix with an explicit base: stops at 'x' */
        CHECK(pRtlCharToInteger("129", 8, &v) == ST_OK && v == 10);         /* stops at the first digit too big */
        CHECK(pRtlCharToInteger("", 10, &v) == ST_OK && v == 0);
        CHECK(pRtlCharToInteger("4294967297", 10, &v) == ST_OK && v == 1);  /* wraps */
        v = 7; CHECK(pRtlCharToInteger("12", 7, &v) == ST_INVALID && v == 7);
        CHECK(pRtlCharToInteger("12", 10, NULL) == (NTSTATUS)0xC0000005);   /* STATUS_ACCESS_VIOLATION */
        CHECK(pRtlCharToInteger("12", 3, NULL) == ST_INVALID);              /* the base is checked first */
        USTR u; WCHAR w[] = L" +42 9"; us(&u, w);
        CHECK(pRtlUnicodeStringToInteger(&u, 0, &v) == ST_OK && v == 42);
        u.Length = 4;                                                        /* " +": counted, no digits */
        CHECK(pRtlUnicodeStringToInteger(&u, 10, &v) == ST_OK && v == 0);
        WCHAR w2[] = L"1234"; us(&u, w2); u.Length = 4;                       /* only "12" counts */
        CHECK(pRtlUnicodeStringToInteger(&u, 10, &v) == ST_OK && v == 12);
        CHECK(pRtlUnicodeStringToInteger(&u, 5, &v) == ST_INVALID);
        CHECK(pRtlUnicodeStringToInteger(&u, 10, NULL) == (NTSTATUS)0xC0000005);
    }
    /* RtlIntegerToChar / RtlLargeIntegerToChar / RtlIntegerToUnicodeString / RtlInt64ToUnicodeString */
    {
        char b[20]; ULONGLONG big = 0x123456789ABCull;
        memset(b, 'x', sizeof b);
        CHECK(pRtlIntegerToChar(255, 16, 16, b) == ST_OK && !strcmp(b, "FF"));
        CHECK(pRtlIntegerToChar((ULONG)-1, 0, 16, b) == ST_OK && !strcmp(b, "4294967295"));   /* base 0 is 10, unsigned */
        memset(b, 'x', sizeof b);
        CHECK(pRtlIntegerToChar(5, 2, 3, b) == ST_OK && !memcmp(b, "101x", 4));               /* exactly fits: no NUL */
        CHECK(pRtlIntegerToChar(5, 2, 2, b) == ST_OVERFLOW);
        CHECK(pRtlIntegerToChar(5, 3, 16, b) == ST_INVALID);
        CHECK(pRtlIntegerToChar(5, 10, 16, NULL) == (NTSTATUS)0xC0000005);
        CHECK(pRtlLargeIntegerToChar(&big, 16, 20, b) == ST_OK && !strcmp(b, "123456789ABC"));
        CHECK(pRtlLargeIntegerToChar(&big, 8, 20, b) == ST_OK && !strcmp(b, "443212636115274"));
        CHECK(pRtlLargeIntegerToChar(&big, 10, 4, b) == ST_OVERFLOW);
        WCHAR wb[8]; USTR u = { 0, sizeof wb, wb };
        CHECK(pRtlIntegerToUnicodeString(1234, 10, &u) == ST_OK && u.Length == 8 && !wcscmp(wb, L"1234"));
        CHECK(pRtlIntegerToUnicodeString(0, 2, &u) == ST_OK && u.Length == 2 && !wcscmp(wb, L"0"));
        u.MaximumLength = 8;                                                  /* 4 characters, no room for the NUL */
        CHECK(pRtlIntegerToUnicodeString(1234, 10, &u) == ST_OVERFLOW && u.Length == 8);
        CHECK(pRtlIntegerToUnicodeString(1, 9, &u) == ST_INVALID);
        u.MaximumLength = sizeof wb;
        CHECK(pRtlInt64ToUnicodeString(0xFFFFFFFFFull, 16, &u) == ST_OVERFLOW && u.Length == 18);
        CHECK(pRtlInt64ToUnicodeString(0xABCDEFull, 16, &u) == ST_OK && !wcscmp(wb, L"ABCDEF"));
    }
    /* case mapping, comparisons, prefixes */
    {
        CHECK(pRtlUpcaseUnicodeChar(L'a') == L'A' && pRtlUpcaseUnicodeChar(0xE4) == 0xC4 && pRtlUpcaseUnicodeChar(0x3B1) == 0x391);
        CHECK(pRtlUpcaseUnicodeChar(L'1') == L'1' && pRtlUpcaseUnicodeChar(0xD800) == 0xD800);
        CHECK(pRtlDowncaseUnicodeChar(L'Z') == L'z' && pRtlDowncaseUnicodeChar(0x416) == 0x436 && pRtlDowncaseUnicodeChar(L'z') == L'z');
        USTR s, d = { 0 }; WCHAR small[2]; us(&s, L"HeLLo \x0416");
        d.Buffer = small; d.MaximumLength = sizeof small;
        CHECK(pRtlDowncaseUnicodeString(&d, &s, FALSE) == ST_OVERFLOW);
        CHECK(pRtlDowncaseUnicodeString(&d, &s, TRUE) == ST_OK && d.Length == s.Length && !wcsncmp(d.Buffer, L"hello \x0436", 7));
        pRtlFreeUnicodeString(&d);
        CHECK(pRtlDowncaseUnicodeString(NULL, &s, TRUE) == ST_INVALID);
        CHECK(pRtlCompareUnicodeStrings(L"abc", 3, L"ABC", 3, TRUE) == 0);
        CHECK(pRtlCompareUnicodeStrings(L"abc", 3, L"ABC", 3, FALSE) == 'a' - 'A');
        CHECK(pRtlCompareUnicodeStrings(L"ab", 2, L"abcd", 4, FALSE) == -2);    /* length difference */
        CHECK(pRtlCompareUnicodeStrings(L"abX", 2, L"abY", 2, FALSE) == 0);     /* counted: X/Y not looked at */
        USTR p, q; us(&p, L"FOO"); us(&q, L"foobar");
        CHECK(pRtlPrefixUnicodeString(&p, &q, TRUE) && !pRtlPrefixUnicodeString(&p, &q, FALSE) && !pRtlPrefixUnicodeString(&q, &p, TRUE));
        USTR u = { 1, 1, (WCHAR *)1 };
        CHECK(pRtlInitUnicodeStringEx(&u, L"abc") == ST_OK && u.Length == 6 && u.MaximumLength == 8);
        CHECK(pRtlInitUnicodeStringEx(&u, NULL) == ST_OK && !u.Length && !u.MaximumLength && !u.Buffer);
        WCHAR *big = malloc(0x10004); for (int i = 0; i < 0x7FFF; i++) big[i] = 'a'; big[0x7FFE] = 0;
        CHECK(pRtlInitUnicodeStringEx(&u, big) == ST_OK && u.Length == 0xFFFC);
        big[0x7FFE] = 'a'; big[0x7FFF] = 0;
        CHECK(pRtlInitUnicodeStringEx(&u, big) == (NTSTATUS)0xC0000106);
        free(big);
        USTR c1, c2; us(&c1, L"MyPc"); us(&c2, L"MYPC");
        CHECK(pRtlEqualComputerName(&c1, &c2) && pRtlEqualDomainName(&c1, &c2));
        us(&c2, L"MYPC2"); CHECK(!pRtlEqualComputerName(&c1, &c2));
    }
    /* RtlDuplicateUnicodeString */
    {
        USTR s, d; us(&s, L"dup");
        CHECK(pRtlDuplicateUnicodeString(0, &s, &d) == ST_OK && d.Length == 6 && d.MaximumLength == 6 && !memcmp(d.Buffer, L"dup", 6));
        pRtlFreeUnicodeString(&d);
        CHECK(pRtlDuplicateUnicodeString(1, &s, &d) == ST_OK && d.Length == 6 && d.MaximumLength == 8 && !wcscmp(d.Buffer, L"dup"));
        pRtlFreeUnicodeString(&d);
        CHECK(pRtlDuplicateUnicodeString(2, &s, &d) == ST_INVALID);       /* ALLOCATE_NULL_STRING without NULL_TERMINATE */
        CHECK(pRtlDuplicateUnicodeString(4, &s, &d) == ST_INVALID);
        CHECK(pRtlDuplicateUnicodeString(0, NULL, &d) == ST_INVALID && pRtlDuplicateUnicodeString(0, &s, NULL) == ST_INVALID);
        USTR bad = { 8, 4, L"x" };                                          /* Length > MaximumLength */
        CHECK(pRtlDuplicateUnicodeString(0, &bad, &d) == ST_INVALID);
        USTR e = { 0, 0, NULL };
        d.Buffer = (WCHAR *)1;
        CHECK(pRtlDuplicateUnicodeString(1, &e, &d) == ST_OK && !d.Buffer && !d.Length && !d.MaximumLength);   /* empty: no buffer */
        CHECK(pRtlDuplicateUnicodeString(3, &e, &d) == ST_OK && d.Buffer && !d.Length && d.MaximumLength == 2 && !d.Buffer[0]);
        pRtlFreeUnicodeString(&d);
        WCHAR er[] = L"secret"; USTR es; us(&es, er);
        pRtlEraseUnicodeString(&es);
        CHECK(es.Length == 0 && es.MaximumLength == 14 && !er[0] && !er[5] && !er[6]);
        pRtlEraseUnicodeString(NULL);                                      /* tolerated */
    }
    /* RtlFindCharInUnicodeString */
    {
        USTR m, set; USHORT pos = 99; us(&m, L"a\\b\\c"); us(&set, L"\\/");
        CHECK(pRtlFindCharInUnicodeString(0, &m, &set, &pos) == ST_OK && pos == 4);    /* just past the first '\' */
        CHECK(pRtlFindCharInUnicodeString(1, &m, &set, &pos) == ST_OK && pos == 6);    /* at the last '\' */
        CHECK(pRtlFindCharInUnicodeString(2, &m, &set, &pos) == ST_OK && pos == 2);    /* past 'a' */
        CHECK(pRtlFindCharInUnicodeString(3, &m, &set, &pos) == ST_OK && pos == 8);    /* at 'c' */
        us(&set, L"z");
        CHECK(pRtlFindCharInUnicodeString(0, &m, &set, &pos) == (NTSTATUS)0xC0000225 && pos == 0);   /* STATUS_NOT_FOUND */
        CHECK(pRtlFindCharInUnicodeString(4, &m, &set, &pos) == ST_INVALID);
    }
    /* RtlCompareMemoryUlong / RtlFillMemoryUlong */
    {
        ULONG buf[4] = { 0 };
        pRtlFillMemoryUlong(buf, 11, 0xDEADBEEF);                        /* whole ULONGs only: 2 */
        CHECK(buf[0] == 0xDEADBEEF && buf[1] == 0xDEADBEEF && buf[2] == 0);
        CHECK(pRtlCompareMemoryUlong(buf, 16, 0xDEADBEEF) == 8);
        CHECK(pRtlCompareMemoryUlong(buf, 7, 0xDEADBEEF) == 4);           /* a partial ULONG at the end is not compared */
        CHECK(pRtlCompareMemoryUlong(buf, 16, 1) == 0);
        CHECK(pRtlCompareMemoryUlong(buf, 0, 0xDEADBEEF) == 0);
    }
}

/* ---- bitmap runs (src/rtl_ext.cpp) ---- */
typedef struct { ULONG StartingIndex, NumberOfBits; } BMRUN;
static void test_bitmap_runs(void)
{
    NTFN(void, RtlInitializeBitMap, BITMAP_ *, ULONG *, ULONG);
    NTFN(void, RtlSetBits, BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindSetRuns, const BITMAP_ *, BMRUN *, ULONG, BOOLEAN);
    NTFN(ULONG, RtlFindClearRuns, const BITMAP_ *, BMRUN *, ULONG, BOOLEAN);
    NTFN(ULONG, RtlFindNextForwardRunSet, const BITMAP_ *, ULONG, ULONG *);
    NTFN(ULONG, RtlFindNextForwardRunClear, const BITMAP_ *, ULONG, ULONG *);
    NTFN(ULONG, RtlFindLastBackwardRunSet, const BITMAP_ *, ULONG, ULONG *);
    NTFN(ULONG, RtlFindLastBackwardRunClear, const BITMAP_ *, ULONG, ULONG *);
    NTFN(ULONG, RtlFindLongestRunSet, const BITMAP_ *, ULONG *);
    NTFN(ULONG, RtlFindLongestRunClear, const BITMAP_ *, ULONG *);
    if (fails) return;

    /* 100 bits, set: [3,5) [10,40) [64,68) [98,100); the bits past 100 are garbage and must be ignored */
    ULONG buf[4] = { 0, 0, 0, 0xFFFFFFF0 }; BITMAP_ bm; BMRUN r[8]; ULONG start = 77;
    pRtlInitializeBitMap(&bm, buf, 100);
    pRtlSetBits(&bm, 3, 2); pRtlSetBits(&bm, 10, 30); pRtlSetBits(&bm, 64, 4); pRtlSetBits(&bm, 98, 2);
    memset(r, 0xcc, sizeof r);
    CHECK(pRtlFindSetRuns(&bm, r, 8, FALSE) == 4);
    CHECK(r[0].StartingIndex == 3 && r[0].NumberOfBits == 2 && r[1].StartingIndex == 10 && r[1].NumberOfBits == 30 &&
          r[2].StartingIndex == 64 && r[2].NumberOfBits == 4 && r[3].StartingIndex == 98 && r[3].NumberOfBits == 2);
    CHECK(pRtlFindSetRuns(&bm, r, 2, FALSE) == 2 && r[1].StartingIndex == 10);               /* the first two */
    CHECK(pRtlFindSetRuns(&bm, r, 2, TRUE) == 2 && r[0].StartingIndex == 10 && r[0].NumberOfBits == 30 &&
          r[1].StartingIndex == 64 && r[1].NumberOfBits == 4);                               /* the two longest, longest first */
    CHECK(pRtlFindClearRuns(&bm, r, 8, FALSE) == 4 && r[0].StartingIndex == 0 && r[0].NumberOfBits == 3 &&
          r[3].StartingIndex == 68 && r[3].NumberOfBits == 30);
    CHECK(pRtlFindClearRuns(&bm, r, 1, TRUE) == 1 && r[0].StartingIndex == 68 && r[0].NumberOfBits == 30);
    CHECK(pRtlFindSetRuns(&bm, r, 0, FALSE) == 0 && pRtlFindSetRuns(&bm, NULL, 4, FALSE) == 0);

    CHECK(pRtlFindNextForwardRunSet(&bm, 5, &start) == 30 && start == 10);
    CHECK(pRtlFindNextForwardRunSet(&bm, 20, &start) == 20 && start == 20);                  /* from inside a run */
    CHECK(pRtlFindNextForwardRunClear(&bm, 10, &start) == 24 && start == 40);
    start = 77; CHECK(pRtlFindNextForwardRunClear(&bm, 98, &start) == 0 && start == ~0u);    /* none: ~0 */
    start = 77; CHECK(pRtlFindNextForwardRunSet(&bm, 100, &start) == 0 && start == 77);      /* out of range: untouched */
    CHECK(pRtlFindLastBackwardRunSet(&bm, 50, &start) == 30 && start == 10);
    CHECK(pRtlFindLastBackwardRunSet(&bm, 20, &start) == 11 && start == 10);                 /* the run ends at the start bit */
    CHECK(pRtlFindLastBackwardRunClear(&bm, 9, &start) == 5 && start == 5);
    start = 77; CHECK(pRtlFindLastBackwardRunSet(&bm, 2, &start) == 0 && start == 77);
    CHECK(pRtlFindLastBackwardRunSet(&bm, 100, &start) == 0);
    CHECK(pRtlFindLongestRunSet(&bm, &start) == 30 && start == 10);
    CHECK(pRtlFindLongestRunClear(&bm, &start) == 30 && start == 68);
    /* an empty and a full bitmap */
    ULONG zero = 0, full = ~0u; BITMAP_ z, f;
    pRtlInitializeBitMap(&z, &zero, 32); pRtlInitializeBitMap(&f, &full, 32);
    start = 77; CHECK(pRtlFindLongestRunSet(&z, &start) == 0 && start == 77);
    CHECK(pRtlFindLongestRunClear(&z, &start) == 32 && start == 0);
    CHECK(pRtlFindClearRuns(&f, r, 4, TRUE) == 0 && pRtlFindSetRuns(&f, r, 4, TRUE) == 1 && r[0].NumberOfBits == 32);
    pRtlInitializeBitMap(&z, &zero, 0);
    CHECK(pRtlFindClearRuns(&z, r, 4, FALSE) == 0 && pRtlFindLongestRunClear(&z, &start) == 0);
}

int main(void)
{
    nt = GetModuleHandleA("ntdll.dll");
    LoadLibraryA("advapi32.dll");
    NTFN(NTSTATUS, LdrGetDllHandle, const WCHAR *, ULONG *, const USTR *, HMODULE *);
    NTFN(NTSTATUS, LdrGetDllHandleEx, ULONG, const WCHAR *, ULONG *, const USTR *, HMODULE *);
    NTFN(NTSTATUS, LdrLoadDll, const WCHAR *, ULONG *, const USTR *, HMODULE *);
    NTFN(NTSTATUS, LdrGetProcedureAddress, HMODULE, const ASTR *, ULONG, void **);
    NTFN(void *, RtlFindExportedRoutineByName, HMODULE, const char *);
    NTFN(BOOLEAN, RtlCreateUnicodeStringFromAsciiz, USTR *, const char *);
    NTFN(void, RtlFreeUnicodeString, USTR *);
    NTFN(NTSTATUS, RtlUpcaseUnicodeString, USTR *, const USTR *, BOOLEAN);
    NTFN(NTSTATUS, RtlHashUnicodeString, const USTR *, BOOLEAN, ULONG, ULONG *);
    NTFN(NTSTATUS, RtlUnicodeToMultiByteN, char *, ULONG, ULONG *, const WCHAR *, ULONG);
    NTFN(NTSTATUS, RtlMultiByteToUnicodeN, WCHAR *, ULONG, ULONG *, const char *, ULONG);
    NTFN(DWORD, RtlComputeCrc32, DWORD, const BYTE *, LONG);
    NTFN(NTSTATUS, RtlGUIDFromString, const USTR *, GUID *);
    NTFN(NTSTATUS, RtlStringFromGUID, const GUID *, USTR *);
    NTFN(BOOLEAN, RtlTimeToSecondsSince1970, const LARGE_INTEGER *, ULONG *);
    NTFN(BOOLEAN, RtlTimeToSecondsSince1980, const LARGE_INTEGER *, ULONG *);
    NTFN(void, RtlSecondsSince1970ToTime, ULONG, LARGE_INTEGER *);
    NTFN(void, RtlSecondsSince1980ToTime, ULONG, LARGE_INTEGER *);
    NTFN(void, RtlTimeToTimeFields, const LARGE_INTEGER *, TFIELDS *);
    NTFN(BOOLEAN, RtlTimeFieldsToTime, const TFIELDS *, LARGE_INTEGER *);
    NTFN(void *, RtlImageDirectoryEntryToData, HMODULE, BOOLEAN, USHORT, ULONG *);
    NTFN(void *, RtlImageNtHeader, HMODULE);
    NTFN(void *, RtlImageRvaToSection, const void *, HMODULE, ULONG);
    NTFN(void *, RtlImageRvaToVa, const void *, HMODULE, ULONG, void **);
    NTFN(void, RtlInitializeBitMap, BITMAP_ *, ULONG *, ULONG);
    NTFN(void, RtlSetAllBits, BITMAP_ *);
    NTFN(void, RtlClearAllBits, BITMAP_ *);
    NTFN(void, RtlSetBits, BITMAP_ *, ULONG, ULONG);
    NTFN(void, RtlClearBits, BITMAP_ *, ULONG, ULONG);
    NTFN(BOOLEAN, RtlAreBitsSet, const BITMAP_ *, ULONG, ULONG);
    NTFN(BOOLEAN, RtlAreBitsClear, const BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindSetBits, const BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindClearBits, const BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindSetBitsAndClear, BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlFindClearBitsAndSet, BITMAP_ *, ULONG, ULONG);
    NTFN(ULONG, RtlNumberOfSetBits, const BITMAP_ *);
    NTFN(ULONG, RtlNumberOfClearBits, const BITMAP_ *);
    NTFN(signed char, RtlFindLeastSignificantBit, ULONGLONG);
    NTFN(signed char, RtlFindMostSignificantBit, ULONGLONG);
    NTFN(ULONG, RtlUniform, ULONG *);
    NTFN(ULONG, RtlRandom, ULONG *);
    NTFN(ULONG, RtlRandomEx, ULONG *);
    NTFN(NTSTATUS, RtlIpv4StringToAddressA, const char *, BOOLEAN, const char **, BYTE *);
    NTFN(NTSTATUS, RtlIpv4StringToAddressW, const WCHAR *, BOOLEAN, const WCHAR **, BYTE *);
    NTFN(NTSTATUS, RtlIpv4StringToAddressExA, const char *, BOOLEAN, BYTE *, USHORT *);
    NTFN(NTSTATUS, RtlIpv4StringToAddressExW, const WCHAR *, BOOLEAN, BYTE *, USHORT *);
    NTFN(char *, RtlIpv4AddressToStringA, const BYTE *, char *);
    NTFN(WCHAR *, RtlIpv4AddressToStringW, const BYTE *, WCHAR *);
    NTFN(NTSTATUS, RtlIpv4AddressToStringExA, const BYTE *, USHORT, char *, ULONG *);
    NTFN(NTSTATUS, RtlIpv4AddressToStringExW, const BYTE *, USHORT, WCHAR *, ULONG *);
    NTFN(BOOLEAN, RtlIsTextUnicode, const void *, INT, INT *);
    typedef BOOL (WINAPI *IsTextUnicode_t)(const void *, INT, INT *); IsTextUnicode_t pIsTextUnicode = (IsTextUnicode_t)get("advapi32.dll", "IsTextUnicode");
    K32FN(BOOL, FileTimeToDosDateTime, const FILETIME *, WORD *, WORD *);
    K32FN(BOOL, DosDateTimeToFileTime, WORD, WORD, FILETIME *);
    K32FN(BOOL, LocalFileTimeToFileTime, const FILETIME *, FILETIME *);
    K32FN(BOOL, HeapWalk, HANDLE, PROCESS_HEAP_ENTRY *);
    K32FN(BOOL, GetComputerNameExA, COMPUTER_NAME_FORMAT, char *, DWORD *);
    K32FN(BOOL, GetCPInfoExW, UINT, DWORD, CPINFOEXW *);
    K32FN(BOOL, GetCPInfoExA, UINT, DWORD, CPINFOEXA *);
    K32FN(BOOL, GetProcessWorkingSetSize, HANDLE, SIZE_T *, SIZE_T *);
    K32FN(BOOL, GetProcessWorkingSetSizeEx, HANDLE, SIZE_T *, SIZE_T *, DWORD *);
    K32FN(int, GetNumberFormatW, LCID, DWORD, const WCHAR *, const NUMBERFMTW *, WCHAR *, int);
    K32FN(int, GetNumberFormatEx, const WCHAR *, DWORD, const WCHAR *, const NUMBERFMTW *, WCHAR *, int);
    K32FN(int, GetCurrencyFormatW, LCID, DWORD, const WCHAR *, const CURRENCYFMTW *, WCHAR *, int);
    K32FN(int, GetCurrencyFormatEx, const WCHAR *, DWORD, const WCHAR *, const CURRENCYFMTW *, WCHAR *, int);
    if (fails) { printf("RTL FAIL\n"); return 1; }

    /* ---- Ldr ---- */
    {
        USTR n; HMODULE m = (HMODULE)1; void *proc = (void *)1; ASTR an;
        us(&n, L"no_such_module.dll");
        CHECK(pLdrGetDllHandle(NULL, NULL, &n, &m) == (NTSTATUS)0xC0000135 && m == NULL);
        CHECK(pLdrGetDllHandle(NULL, NULL, NULL, &m) == ST_INVALID);
        us(&n, L"kernel32.dll");
        CHECK(pLdrGetDllHandle(NULL, NULL, &n, &m) == ST_OK && m == GetModuleHandleW(L"kernel32.dll"));
        CHECK(pLdrGetDllHandleEx(0x80, NULL, NULL, &n, &m) == ST_INVALID);
        CHECK(pLdrGetDllHandleEx(1, NULL, NULL, &n, &m) == ST_OK && m == GetModuleHandleW(L"kernel32.dll"));
        us(&n, L"no_such_module.dll");
        CHECK(pLdrLoadDll(NULL, NULL, &n, &m) == (NTSTATUS)0xC0000135);
        us(&n, L"version.dll");
        CHECK(pLdrLoadDll(NULL, NULL, &n, &m) == ST_OK && m && m == GetModuleHandleW(L"version.dll"));
        an.Buffer = "NoSuchFunction"; an.Length = (USHORT)strlen(an.Buffer); an.MaximumLength = an.Length + 1;
        CHECK(pLdrGetProcedureAddress(GetModuleHandleW(L"kernel32.dll"), &an, 0, &proc) == (NTSTATUS)0xC000007A && proc == NULL);
        CHECK(pLdrGetProcedureAddress(GetModuleHandleW(L"kernel32.dll"), &an, 0, NULL) == ST_INVALID);
        an.Buffer = "GetTickCount"; an.Length = (USHORT)strlen(an.Buffer); an.MaximumLength = an.Length + 1;
        CHECK(pLdrGetProcedureAddress(GetModuleHandleW(L"kernel32.dll"), &an, 0, &proc) == ST_OK && proc == (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTickCount"));
        CHECK(pRtlFindExportedRoutineByName(GetModuleHandleW(L"kernel32.dll"), "NoSuchFunction") == NULL);
        CHECK(pRtlFindExportedRoutineByName(NULL, "GetTickCount") == NULL);
        CHECK(pRtlFindExportedRoutineByName(GetModuleHandleW(L"kernel32.dll"), "GetTickCount") == (void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTickCount"));
    }

    /* ---- strings ---- */
    {
        USTR s = { 0 }, d = { 0 }; WCHAR small[2]; ULONG h1 = 0, h2 = 0, w = 0; char mb[16]; WCHAR wc[16];
        CHECK(!pRtlCreateUnicodeStringFromAsciiz(&s, NULL));
        CHECK(pRtlCreateUnicodeStringFromAsciiz(&s, "Hello") && s.Length == 10 && s.MaximumLength == 12 && !wcscmp(s.Buffer, L"Hello"));
        d.Buffer = small; d.MaximumLength = sizeof small;
        CHECK(pRtlUpcaseUnicodeString(&d, &s, FALSE) == ST_OVERFLOW);
        CHECK(pRtlUpcaseUnicodeString(&d, &s, TRUE) == ST_OK && d.Length == 10 && !wcsncmp(d.Buffer, L"HELLO", 5));
        CHECK(pRtlHashUnicodeString(&s, FALSE, 7, &h1) == ST_INVALID);
        CHECK(pRtlHashUnicodeString(&s, TRUE, 0, &h1) == ST_OK && pRtlHashUnicodeString(&d, FALSE, 0, &h2) == ST_OK && h1 == h2);
        { USTR a; us(&a, L"A"); CHECK(pRtlHashUnicodeString(&a, FALSE, 1, &h1) == ST_OK && h1 == 'A'); }
        pRtlFreeUnicodeString(&d);
        CHECK(pRtlUnicodeToMultiByteN(mb, 3, &w, L"Hello", 10) == ST_OVERFLOW && w == 3 && !memcmp(mb, "Hel", 3));
        CHECK(pRtlUnicodeToMultiByteN(mb, sizeof mb, &w, L"Hello", 10) == ST_OK && w == 5 && !memcmp(mb, "Hello", 5));
        CHECK(pRtlMultiByteToUnicodeN(wc, 4, &w, "Hello", 5) == ST_OVERFLOW && w == 4 && wc[0] == 'H' && wc[1] == 'e');
        CHECK(pRtlMultiByteToUnicodeN(wc, sizeof wc, &w, "Hello", 5) == ST_OK && w == 10 && !wcsncmp(wc, L"Hello", 5));
        pRtlFreeUnicodeString(&s);
        CHECK(s.Buffer == NULL);
    }

    /* ---- CRC32 and GUIDs ---- */
    {
        CHECK(pRtlComputeCrc32(0, (const BYTE *)"123456789", 0) == 0);
        CHECK(pRtlComputeCrc32(0, (const BYTE *)"123456789", 9) == 0xCBF43926);                    /* the CRC-32 check value */
        CHECK(pRtlComputeCrc32(pRtlComputeCrc32(0, (const BYTE *)"1234", 4), (const BYTE *)"56789", 5) == 0xCBF43926);   /* chained */
        USTR s; GUID g; memset(&g, 0x55, sizeof g);
        us(&s, L"{12345678-9abc-DEF0-1234-56789ABCDEF}");                                       /* one digit short */
        CHECK(pRtlGUIDFromString(&s, &g) == ST_INVALID);
        us(&s, L"12345678-9abc-DEF0-1234-56789ABCDEF0");                                        /* no braces */
        CHECK(pRtlGUIDFromString(&s, &g) == ST_INVALID);
        us(&s, L"{12345678-9abc-DEF0-1234-56789ABCDEFG}");
        CHECK(pRtlGUIDFromString(&s, &g) == ST_INVALID);
        us(&s, L"{12345678-9abc-DEF0-1234-56789ABCDEF0}");
        CHECK(pRtlGUIDFromString(&s, &g) == ST_OK && g.Data1 == 0x12345678 && g.Data2 == 0x9ABC && g.Data3 == 0xDEF0 && g.Data4[0] == 0x12 && g.Data4[7] == 0xF0);
        USTR o = { 0 };
        CHECK(pRtlStringFromGUID(NULL, &o) == ST_INVALID);
        CHECK(pRtlStringFromGUID(&g, &o) == ST_OK && o.Length == 76 && !wcscmp(o.Buffer, L"{12345678-9ABC-DEF0-1234-56789ABCDEF0}"));
        pRtlFreeUnicodeString(&o);
    }

    /* ---- NT time ---- */
    {
        LARGE_INTEGER t; ULONG s = 7; TFIELDS f;
        t.QuadPart = 116444736000000000LL - 1;                                                 /* just before 1970 */
        CHECK(!pRtlTimeToSecondsSince1970(&t, &s));
        t.QuadPart = 116444736000000000LL + 10 * 10000000LL;
        CHECK(pRtlTimeToSecondsSince1970(&t, &s) && s == 10);
        t.QuadPart = 0;
        CHECK(!pRtlTimeToSecondsSince1980(&t, &s));
        pRtlSecondsSince1980ToTime(1, &t);
        CHECK(t.QuadPart == 119600064000000000LL + 10000000LL && pRtlTimeToSecondsSince1980(&t, &s) && s == 1);
        pRtlSecondsSince1970ToTime(86400, &t);
        CHECK(t.QuadPart == 116444736000000000LL + 864000000000LL);
        pRtlTimeToTimeFields(&t, &f);
        CHECK(f.Year == 1970 && f.Month == 1 && f.Day == 2 && f.Hour == 0 && f.Weekday == 5);    /* a Friday */
        TFIELDS bad = { 2023, 2, 29, 0, 0, 0, 0, 0 };                                           /* not a leap year */
        CHECK(!pRtlTimeFieldsToTime(&bad, &t));
        TFIELDS good = { 2024, 2, 29, 13, 14, 15, 16, 0 };
        CHECK(pRtlTimeFieldsToTime(&good, &t));
        pRtlTimeToTimeFields(&t, &f);
        CHECK(f.Year == 2024 && f.Month == 2 && f.Day == 29 && f.Hour == 13 && f.Minute == 14 && f.Second == 15 && f.Milliseconds == 16 && f.Weekday == 4);
    }

    /* ---- PE image helpers (on this executable) ---- */
    {
        HMODULE self = GetModuleHandleW(NULL); ULONG size = 0xdead; void *sec = NULL;
        CHECK(pRtlImageDirectoryEntryToData(self, TRUE, 200, &size) == NULL && size == 0);
        IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)pRtlImageNtHeader(self);
        DWORD irva = nh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        CHECK(pRtlImageDirectoryEntryToData(self, TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &size) == (BYTE *)self + irva && size);
        CHECK(pRtlImageDirectoryEntryToData((HMODULE)"not an image", TRUE, IMAGE_DIRECTORY_ENTRY_IMPORT, &size) == NULL);
        CHECK(pRtlImageRvaToSection(nh, self, 0x7FFFFFF0) == NULL);
        IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER *)pRtlImageRvaToSection(nh, self, irva);
        CHECK(s && irva >= s->VirtualAddress && irva < s->VirtualAddress + s->Misc.VirtualSize);
        CHECK(pRtlImageRvaToVa(nh, self, 0x7FFFFFF0, &sec) == NULL);
        CHECK(pRtlImageRvaToVa(nh, self, irva, &sec) == (BYTE *)self + irva - s->VirtualAddress + s->PointerToRawData && sec == s);
    }

    /* ---- bitmaps ---- */
    {
        ULONG buf[3] = { 0, 0, 0xFFFFFFFF }; BITMAP_ b;
        pRtlInitializeBitMap(&b, buf, 70);
        CHECK(b.SizeOfBitMap == 70 && b.Buffer == buf);
        pRtlSetAllBits(&b);
        CHECK(buf[0] == 0xFFFFFFFF && buf[1] == 0xFFFFFFFF && pRtlNumberOfSetBits(&b) == 70 && pRtlNumberOfClearBits(&b) == 0);
        pRtlClearAllBits(&b);
        CHECK(buf[0] == 0 && buf[1] == 0 && pRtlNumberOfSetBits(&b) == 0 && pRtlNumberOfClearBits(&b) == 70);
        pRtlSetBits(&b, 60, 20);                                   /* past the end: ignored */
        CHECK(pRtlNumberOfSetBits(&b) == 0);
        CHECK(!pRtlAreBitsSet(&b, 0, 0) && !pRtlAreBitsClear(&b, 65, 10));    /* empty or out-of-range ranges are false */
        pRtlSetBits(&b, 30, 5);
        CHECK(buf[0] == 0xC0000000 && buf[1] == 0x7 && pRtlNumberOfSetBits(&b) == 5);
        CHECK(pRtlAreBitsSet(&b, 30, 5) && !pRtlAreBitsSet(&b, 29, 5) && pRtlAreBitsClear(&b, 35, 35) && !pRtlAreBitsClear(&b, 34, 2));
        CHECK(pRtlFindSetBits(&b, 6, 0) == 0xFFFFFFFF && pRtlFindSetBits(&b, 100, 0) == 0xFFFFFFFF);
        CHECK(pRtlFindSetBits(&b, 5, 0) == 30 && pRtlFindSetBits(&b, 2, 40) == 30);              /* the search wraps */
        CHECK(pRtlFindClearBits(&b, 31, 0) == 35 && pRtlFindClearBits(&b, 30, 0) == 0 && pRtlFindClearBits(&b, 36, 0) == 0xFFFFFFFF);
        CHECK(pRtlFindClearBitsAndSet(&b, 36, 0) == 0xFFFFFFFF && pRtlNumberOfSetBits(&b) == 5);
        CHECK(pRtlFindClearBitsAndSet(&b, 4, 0) == 0 && pRtlAreBitsSet(&b, 0, 4));
        CHECK(pRtlFindSetBitsAndClear(&b, 9, 0) == 0xFFFFFFFF);
        CHECK(pRtlFindSetBitsAndClear(&b, 5, 0) == 30 && pRtlNumberOfSetBits(&b) == 4);
        pRtlClearBits(&b, 0, 4);
        CHECK(pRtlNumberOfSetBits(&b) == 0);
        CHECK(pRtlFindLeastSignificantBit(0) == -1 && pRtlFindMostSignificantBit(0) == -1);
        CHECK(pRtlFindLeastSignificantBit(0x10100) == 8 && pRtlFindMostSignificantBit(0x8000000000000001ull) == 63);
    }

    /* ---- random numbers ---- */
    {
        ULONG seed = 0;
        CHECK(pRtlUniform(&seed) == 0x7fffffc3 && seed == 0x7fffffc3);                          /* Windows' value */
        seed = 1;
        CHECK(pRtlUniform(&seed) == (ULONG)((0x7fffffedULL + 0x7fffffc3ULL) % 0x7fffffff));
        ULONG r[32]; int dup = 0; seed = 0;
        for (int i = 0; i < 32; i++) { r[i] = pRtlRandom(&seed); for (int j = 0; j < i; j++) dup += r[i] == r[j]; CHECK(r[i] <= 0x7fffffff); }
        CHECK(dup == 0);
        seed = 0;
        CHECK(pRtlRandomEx(&seed) <= 0x7fffffff && seed != 0);
    }

    /* ---- IPv4 text ---- */
    {
        BYTE a[4]; const char *t; const WCHAR *tw; USHORT port;
        static const struct { const char *s; BOOLEAN strict; NTSTATUS st; int term; BYTE a[4]; } cases[] = {
            { "", 0, ST_INVALID, 0 }, { "a", 0, ST_INVALID, 0 }, { "-1", 0, ST_INVALID, 0 },
            { "1.1.1.1", 0, ST_OK, 7, { 1, 1, 1, 1 } }, { "255.255.255.255:123", 0, ST_OK, 15, { 255, 255, 255, 255 } },
            { "255.255.255.256", 0, ST_INVALID, 15 }, { "255.255.255.4294967296", 0, ST_INVALID, 21 },
            { "1.1.1.0xaA", 0, ST_OK, 10, { 1, 1, 1, 170 } }, { "1.1.1.0xaA", 1, ST_INVALID, 8 },
            { "1.1.1.0x", 0, ST_INVALID, 8 }, { "1.1.1.010", 0, ST_OK, 9, { 1, 1, 1, 8 } }, { "1.1.1.010", 1, ST_INVALID, 7 },
            { "1.1.1.08", 0, ST_INVALID, 7 }, { "1.1.1.008", 0, ST_OK, 8, { 1, 1, 1, 0 } }, { "1.1.1.0a", 0, ST_OK, 7, { 1, 1, 1, 0 } },
            { "1", 0, ST_OK, 1, { 0, 0, 0, 1 } }, { "1", 1, ST_INVALID, 1 }, { "1.2", 0, ST_OK, 3, { 1, 0, 0, 2 } },
            { "1.2.", 0, ST_INVALID, 4 }, { "1..2", 0, ST_INVALID, 3 }, { "1000.2000", 0, ST_INVALID, 9 },
            { "203569230", 0, ST_OK, 9, { 12, 34, 56, 78 } }, { "1.223756", 0, ST_OK, 8, { 1, 3, 106, 12 } }, { "3.4.756", 0, ST_OK, 7, { 3, 4, 2, 244 } },
            { "3.4.65536", 0, ST_INVALID, 9 },
        };
        for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            memset(a, 0xEE, 4); t = NULL;
            NTSTATUS st = pRtlIpv4StringToAddressA(cases[i].s, cases[i].strict, &t, a);
            if (st != cases[i].st || t != cases[i].s + cases[i].term || (st == ST_OK && memcmp(a, cases[i].a, 4))) {
                printf("FAIL ipv4 case %u \"%s\" strict=%d: st %lx term %d\n", i, cases[i].s, cases[i].strict, (unsigned long)st, t ? (int)(t - cases[i].s) : -1);
                fails++;
            }
        }
        CHECK(pRtlIpv4StringToAddressW(L"1.2.3.4x", TRUE, NULL, a) == ST_INVALID);
        CHECK(pRtlIpv4StringToAddressW(L"1.2.3.4x", TRUE, &tw, a) == ST_OK && *tw == 'x' && a[0] == 1 && a[3] == 4);
        CHECK(pRtlIpv4StringToAddressExA("1.2.3.4:65536", FALSE, a, &port) == ST_INVALID);
        CHECK(pRtlIpv4StringToAddressExA("1.1.1.0a", FALSE, a, &port) == ST_INVALID);                 /* trailing text */
        CHECK(pRtlIpv4StringToAddressExA("1.2.3.4:0xffff", FALSE, a, &port) == ST_OK && port == 0xFFFF);
        CHECK(pRtlIpv4StringToAddressExA("1.2.3.4:011064", FALSE, a, &port) == ST_OK && port == 0x3412);   /* network order */
        CHECK(pRtlIpv4StringToAddressExW(L"1.2.3.4: 1", FALSE, a, &port) == ST_INVALID);
        CHECK(pRtlIpv4StringToAddressExW(L"10.0.0.1", TRUE, a, &port) == ST_OK && port == 0 && a[0] == 10 && a[3] == 1);
        BYTE ip[4] = { 192, 168, 0, 1 }; char out[32]; WCHAR wout[32]; ULONG len;
        CHECK(pRtlIpv4AddressToStringA(NULL, out) == NULL);
        CHECK(pRtlIpv4AddressToStringA(ip, out) == out + 11 && !strcmp(out, "192.168.0.1"));
        CHECK(pRtlIpv4AddressToStringW(ip, wout) == wout + 11 && !wcscmp(wout, L"192.168.0.1"));
        len = 5;
        CHECK(pRtlIpv4AddressToStringExA(ip, 0x5000 /* 80 */, out, &len) == ST_INVALID && len == 15);
        CHECK(pRtlIpv4AddressToStringExA(ip, 0x5000, out, &len) == ST_OK && len == 15 && !strcmp(out, "192.168.0.1:80"));
        len = 32;
        CHECK(pRtlIpv4AddressToStringExW(ip, 0, wout, &len) == ST_OK && len == 12 && !wcscmp(wout, L"192.168.0.1"));
        CHECK(pRtlIpv4AddressToStringExW(NULL, 0, wout, &len) == ST_INVALID);
    }

    /* ---- IsTextUnicode ---- */
    {
        INT f;
        f = IS_TEXT_UNICODE_UNICODE_MASK;
        CHECK(!pIsTextUnicode("a", 1, &f) && f == 0);                                       /* too short */
        f = IS_TEXT_UNICODE_UNICODE_MASK;
        CHECK(!pIsTextUnicode("abcdefgh", 8, &f) && !(f & IS_TEXT_UNICODE_ASCII16));       /* 8-bit text */
        f = IS_TEXT_UNICODE_UNICODE_MASK;
        CHECK(pIsTextUnicode(L"Hello world", 22, &f) && (f & IS_TEXT_UNICODE_ASCII16) && (f & IS_TEXT_UNICODE_STATISTICS));
        f = IS_TEXT_UNICODE_SIGNATURE;
        CHECK(pRtlIsTextUnicode(L"\xFEFFtext", 10, &f) && f == IS_TEXT_UNICODE_SIGNATURE);
        f = IS_TEXT_UNICODE_REVERSE_SIGNATURE;
        CHECK(!pRtlIsTextUnicode(L"\xFFFEtext", 10, &f) && f == IS_TEXT_UNICODE_REVERSE_SIGNATURE);
        CHECK(pIsTextUnicode(L"plain", 10, NULL));
    }

    /* ---- DOS date/time ---- */
    {
        FILETIME ft, back; WORD d = 0, t = 0; SYSTEMTIME st = { 2021, 7, 0, 15, 13, 45, 31, 0 };
        SystemTimeToFileTime(&st, &ft);
        CHECK(!pFileTimeToDosDateTime(&ft, NULL, &t) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(pFileTimeToDosDateTime(&ft, &d, &t) && d == ((41 << 9) | (7 << 5) | 15) && t == ((13 << 11) | (45 << 5) | 15));
        SYSTEMTIME old = { 1979, 12, 0, 31, 0, 0, 0, 0 }; FILETIME oft; SystemTimeToFileTime(&old, &oft);
        SetLastError(0);
        CHECK(!pFileTimeToDosDateTime(&oft, &d, &t) && GetLastError() == ERROR_INVALID_PARAMETER);    /* before 1980 */
        SetLastError(0);
        CHECK(!pDosDateTimeToFileTime((41 << 9) | (13 << 5) | 1, 0, &back) && GetLastError() == ERROR_INVALID_PARAMETER);   /* month 13 */
        CHECK(pDosDateTimeToFileTime((41 << 9) | (7 << 5) | 15, (13 << 11) | (45 << 5) | 15, &back));
        SystemTimeToFileTime(&(SYSTEMTIME){ 2021, 7, 0, 15, 13, 45, 30, 0 }, &ft);
        CHECK(CompareFileTime(&back, &ft) == 0);                                                    /* 2-second resolution */
        FILETIME loc, utc;
        CHECK(!pLocalFileTimeToFileTime(NULL, &utc) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(FileTimeToLocalFileTime(&ft, &loc) && pLocalFileTimeToFileTime(&loc, &utc) && CompareFileTime(&utc, &ft) == 0);
    }

    /* ---- HeapWalk, GetComputerNameExA, GetCPInfoEx, working set ---- */
    {
        PROCESS_HEAP_ENTRY e; memset(&e, 0, sizeof e);
        SetLastError(0);
        CHECK(!pHeapWalk(GetProcessHeap(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pHeapWalk(GetProcessHeap(), &e) && GetLastError() == ERROR_NO_MORE_ITEMS);          /* the walk ends cleanly */

        char name[256]; DWORD n = 1, n2;
        SetLastError(0);
        CHECK(!pGetComputerNameExA(ComputerNameNetBIOS, name, &n) && GetLastError() == ERROR_MORE_DATA && n > 1);
        n2 = sizeof name;
        CHECK(pGetComputerNameExA(ComputerNameNetBIOS, name, &n2) && n2 == n - 1 && strlen(name) == n2);

        CPINFOEXW ci; CPINFOEXA ca;
        SetLastError(0);
        CHECK(!pGetCPInfoExW(12345, 0, &ci) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(!pGetCPInfoExW(65001, 1, &ci) && GetLastError() == ERROR_INVALID_PARAMETER);         /* reserved flags */
        CHECK(pGetCPInfoExW(65001, 0, &ci) && ci.CodePage == 65001 && ci.MaxCharSize == 4 && !wcscmp(ci.CodePageName, L"65001 (UTF-8)"));
        CHECK(pGetCPInfoExA(1252, 0, &ca) && ca.CodePage == 1252 && ca.MaxCharSize == 1 && ca.DefaultChar[0] == '?');
        CHECK(pGetCPInfoExA(CP_ACP, 0, &ca) && ca.CodePage == GetACP());
        CHECK(!pGetCPInfoExA(1, 1, &ca));

        SIZE_T mn = 0, mx = 0; DWORD fl = 0;
        SetLastError(0);
        CHECK(!pGetProcessWorkingSetSize((HANDLE)(ULONG_PTR)0xdead0, &mn, &mx) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(pGetProcessWorkingSetSize(GetCurrentProcess(), &mn, &mx) && mn == 200 * 1024 && mx == 1380 * 1024);
        CHECK(!pGetProcessWorkingSetSizeEx(GetCurrentProcess(), &mn, &mx, NULL));
        CHECK(pGetProcessWorkingSetSizeEx(GetCurrentProcess(), &mn, &mx, &fl) && fl == (QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE));
    }

    /* ---- GetNumberFormat / GetCurrencyFormat (en-US) ---- */
    {
        WCHAR b[64]; LCID us_ = MAKELCID(MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), SORT_DEFAULT);
        int r;
#define EXPECT_ERR(call, err) do { SetLastError(0); r = (call); CHECK(r == 0 && GetLastError() == (err)); } while (0)
#define EXPECT_STR(call, s) do { r = (call); CHECK(r == (int)wcslen(s) + 1 && !wcscmp(b, s)); if (wcscmp(b, s)) printf("    got \"%ls\"\n", b); } while (0)
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"23", NULL, NULL, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"23,53", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"--", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"0-", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L" 0.1", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"1234", NULL, b, 2), ERROR_INSUFFICIENT_BUFFER);
        EXPECT_ERR(pGetNumberFormatW(0x1000 /* LOCALE_CUSTOM_UNSPECIFIED: no locale */, 0, L"1", NULL, b, 64), ERROR_INVALID_PARAMETER);
        /* the locale's own separators and grouping (de-DE had no data before) */
        EXPECT_STR(pGetNumberFormatW(0x0407, 0, L"1234567.891", NULL, b, 64), L"1.234.567,89");
        EXPECT_STR(pGetNumberFormatEx(L"de-CH", 0, L"-1234.5", NULL, b, 64), L"-1'234.50");
        EXPECT_STR(pGetNumberFormatEx(L"hi-IN", 0, L"12345678", NULL, b, 64), L"1,23,45,678.00");   /* 3, then groups of 2 */
        CHECK(pGetNumberFormatW(us_, 0, L"1234567.891", NULL, NULL, 0) == 13);
        EXPECT_STR(pGetNumberFormatW(us_, LOCALE_NOUSEROVERRIDE, L"1234567.891", NULL, b, 64), L"1,234,567.89");
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"-2353.119", NULL, b, 64), L"-2,353.12");
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"9.999", NULL, b, 64), L"10.00");
        EXPECT_STR(pGetNumberFormatEx(L"en-US", 0, L".5", NULL, b, 64), L"0.50");
        EXPECT_ERR(pGetNumberFormatEx(L"xx-YY", 0, L"1", NULL, b, 64), ERROR_INVALID_PARAMETER);
        NUMBERFMTW nf = { 0 };
        EXPECT_ERR(pGetNumberFormatW(us_, LOCALE_NOUSEROVERRIDE, L"1", &nf, b, 64), ERROR_INVALID_FLAGS);
        EXPECT_ERR(pGetNumberFormatW(us_, 0, L"1", &nf, b, 64), ERROR_INVALID_PARAMETER);          /* no separators */
        nf.NumDigits = 1; nf.LeadingZero = 0; nf.Grouping = 32; nf.lpDecimalSep = L","; nf.lpThousandSep = L"."; nf.NegativeOrder = 3;
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"-12345678.25", &nf, b, 64), L"1.23.45.678,3-");     /* 3, then groups of 2 */
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"0.25", &nf, b, 64), L",3");                        /* no leading zero */
        nf.Grouping = 320; nf.NegativeOrder = 0;
        EXPECT_STR(pGetNumberFormatW(us_, 0, L"-12345678", &nf, b, 64), L"(123.45.678,0)");       /* 3, 2, then none */
        /* bug: a 0 between sizes stopped the grouping; it is an empty group (Wine's locale test, Windows-verified) */
        nf.lpThousandSep = L","; nf.lpDecimalSep = L".";
        nf.Grouping = 203; EXPECT_STR(pGetNumberFormatW(us_, 0, L"123456789", &nf, b, 64), L"1,234,567,,89.0");
        nf.Grouping = 2003; EXPECT_STR(pGetNumberFormatW(us_, 0, L"123456789", &nf, b, 64), L"1,234,567,,,89.0");
        nf.Grouping = 1200; EXPECT_STR(pGetNumberFormatW(us_, 0, L"123456789", &nf, b, 64), L"123456,,78,9.0");

        EXPECT_ERR(pGetCurrencyFormatW(us_, 0, L"0..", NULL, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_STR(pGetCurrencyFormatW(us_, LOCALE_NOUSEROVERRIDE, L"2353", NULL, b, 64), L"$2,353.00");
        EXPECT_STR(pGetCurrencyFormatW(us_, LOCALE_NOUSEROVERRIDE, L"-2353", NULL, b, 64), L"($2,353.00)");
        EXPECT_STR(pGetCurrencyFormatW(us_, LOCALE_NOUSEROVERRIDE, L"2353.119", NULL, b, 64), L"$2,353.12");
        CURRENCYFMTW cf = { 0 };
        EXPECT_ERR(pGetCurrencyFormatW(us_, LOCALE_NOUSEROVERRIDE, L"2353", &cf, b, 64), ERROR_INVALID_FLAGS);
        EXPECT_ERR(pGetCurrencyFormatW(us_, 0, L"2353", &cf, b, 64), ERROR_INVALID_PARAMETER);
        cf.NumDigits = 1; cf.Grouping = 2; cf.lpDecimalSep = L"."; cf.lpThousandSep = L","; cf.lpCurrencySymbol = L"$";
        EXPECT_STR(pGetCurrencyFormatW(us_, 0, L"2353", &cf, b, 64), L"$23,53.0");
        static const WCHAR *const neg[16] = { L"($1.0)", L"-$1.0", L"$-1.0", L"$1.0-", L"(1.0$)", L"-1.0$", L"1.0-$", L"1.0$-",
            L"-1.0 $", L"-$ 1.0", L"1.0 $-", L"$ 1.0-", L"$ -1.0", L"1.0- $", L"($ 1.0)", L"(1.0 $)" };
        for (UINT o = 0; o < 16; o++) { cf.NegativeOrder = o; EXPECT_STR(pGetCurrencyFormatW(us_, 0, L"-1", &cf, b, 64), neg[o]); }
        cf.NegativeOrder = 16;
        EXPECT_ERR(pGetCurrencyFormatW(us_, 0, L"-1", &cf, b, 64), ERROR_INVALID_PARAMETER);
        cf.NegativeOrder = 0; cf.PositiveOrder = 3;
        EXPECT_STR(pGetCurrencyFormatEx(L"en-US", 0, L"1", &cf, b, 64), L"1.0 $");
        EXPECT_ERR(pGetCurrencyFormatEx(L"xx-YY", 0, L"1", &cf, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_STR(pGetCurrencyFormatEx(L"de-DE", 0, L"1234.5", NULL, b, 64), L"1.234,50 \x20ac");     /* ICURRENCY 3 */
        EXPECT_STR(pGetCurrencyFormatEx(L"de-DE", 0, L"-1234.5", NULL, b, 64), L"-1.234,50 \x20ac");   /* INEGCURR 8 */
        EXPECT_STR(pGetCurrencyFormatEx(L"ja-JP", 0, L"-1234.5", NULL, b, 64), L"-\xffe5" L"1,235");        /* no fraction digits */
    }

    test_strings_ext();
    test_bitmap_runs();

    if (!fails) printf("RTL OK\n");
    return fails;
}
