/* ntdll runtime-library helpers and small kernel32 conversions (src/rtl.cpp): every function with
 * an error case and a success case. Expected values are Windows' (CRC32 check value, RtlUniform's
 * documented generator, the IPv4 forms Windows accepts, en-US number formats). */
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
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
        CHECK(pRtlIntegerToUnicodeString(1234, 10, &u) == ST_OVERFLOW && u.Length == 2);   /* Length unchanged (Win11) */
        CHECK(pRtlIntegerToUnicodeString(1, 9, &u) == ST_INVALID);
        u.MaximumLength = sizeof wb;
        CHECK(pRtlInt64ToUnicodeString(0xFFFFFFFFFull, 16, &u) == ST_OVERFLOW && u.Length == 2);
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
        /* Win11 26100 (S141-OPEN-8): NULL src succeeds with empty dst; NULL dst -> STATUS_INVALID_PARAMETER */
        d.Buffer = (WCHAR *)1; d.Length = 4; d.MaximumLength = 4;
        CHECK(pRtlDuplicateUnicodeString(0, NULL, &d) == ST_OK && !d.Buffer && !d.Length && !d.MaximumLength &&
              pRtlDuplicateUnicodeString(0, &s, NULL) == ST_INVALID);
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

/* ---- splay links, generic tables, AVL tables, red-black trees (src/rtl_tree.cpp) ---- */
typedef struct SPL { struct SPL *Parent, *Left, *Right; } SPL;
typedef struct GTAB {
    SPL *TableRoot; LIST_ENTRY InsertOrderList; LIST_ENTRY *OrderedPointer; ULONG WhichOrderedElement, NumberGenericTableElements;
    void *CompareRoutine, *AllocateRoutine, *FreeRoutine, *TableContext;
} GTAB;
typedef struct BLK { struct BLK *Parent, *Left, *Right; signed char Balance; UCHAR Reserved[3]; } BLK;
typedef struct ATAB {
    BLK BalancedRoot; void *OrderedPointer; ULONG WhichOrderedElement, NumberGenericTableElements, DepthOfTree;
    BLK *RestartKey; ULONG DeleteCount; void *CompareRoutine, *AllocateRoutine, *FreeRoutine, *TableContext;
} ATAB;
typedef struct BND { struct BND *Children[2]; ULONG_PTR ParentValue; } BND;
typedef struct { BND *Root, *Min; } RBT;
static int tree_allocs, tree_compares;
static ULONG last_alloc_size;
static int WINAPI int_compare(void *table, void *a, void *b)
{
    (void)table; tree_compares++;
    int x = *(int *)a, y = *(int *)b;
    return x < y ? 0 /* GenericLessThan */ : x > y ? 1 /* GenericGreaterThan */ : 2 /* GenericEqual */;
}
/* compares only the low byte: several elements match a key (LookupFirstMatching) */
static int WINAPI byte_compare(void *table, void *a, void *b) { int x = *(int *)a & 0xff, y = *(int *)b & 0xff; (void)table; return x < y ? 0 : x > y ? 1 : 2; }
static int fail_next_alloc;
static void *WINAPI tree_alloc(void *table, ULONG n) { (void)table; if (fail_next_alloc) { fail_next_alloc = 0; return NULL; } tree_allocs++; last_alloc_size = n; return malloc(n); }
static void WINAPI tree_free(void *table, void *p) { (void)table; tree_allocs--; free(p); }
/* AVL invariants: order, parents, balance = height(right) - height(left); returns the height */
static int avl_check(ATAB *t, BLK *n, BLK *parent, int *ok, int *count, int lo, int hi)
{
    if (!n) return 0;
    int v = *(int *)((char *)n + sizeof(BLK)); (*count)++;
    if (n->Parent != parent || v < lo || v > hi) *ok = 0;
    int l = avl_check(t, n->Left, n, ok, count, lo, v - 1), r = avl_check(t, n->Right, n, ok, count, v + 1, hi);
    if (n->Balance != r - l || r - l > 1 || l - r > 1) *ok = 0;
    return 1 + (l > r ? l : r);
}
static BND *rb_par(BND *n) { return (BND *)(n->ParentValue & ~(ULONG_PTR)3); }
static int rb_check(BND *n, BND *parent, int *ok, int *count)   /* black height */
{
    if (!n) return 1;
    (*count)++;
    if (rb_par(n) != parent) *ok = 0;
    if ((n->ParentValue & 1) && ((n->Children[0] && (n->Children[0]->ParentValue & 1)) || (n->Children[1] && (n->Children[1]->ParentValue & 1)))) *ok = 0;
    if (n->Children[0] && *(int *)(n->Children[0] + 1) >= *(int *)(n + 1)) *ok = 0;
    if (n->Children[1] && *(int *)(n->Children[1] + 1) <= *(int *)(n + 1)) *ok = 0;
    int l = rb_check(n->Children[0], n, ok, count), r = rb_check(n->Children[1], n, ok, count);
    if (l != r) *ok = 0;
    return l + !(n->ParentValue & 1);
}
static void test_trees(void)
{
    NTFN(SPL *, RtlSplay, SPL *);
    NTFN(SPL *, RtlDelete, SPL *);
    NTFN(void, RtlDeleteNoSplay, SPL *, SPL **);
    NTFN(SPL *, RtlSubtreeSuccessor, SPL *);
    NTFN(SPL *, RtlSubtreePredecessor, SPL *);
    NTFN(SPL *, RtlRealSuccessor, SPL *);
    NTFN(SPL *, RtlRealPredecessor, SPL *);
    NTFN(void, RtlInitializeGenericTable, GTAB *, void *, void *, void *, void *);
    NTFN(BOOLEAN, RtlIsGenericTableEmpty, GTAB *);
    NTFN(ULONG, RtlNumberGenericTableElements, GTAB *);
    NTFN(void *, RtlInsertElementGenericTable, GTAB *, void *, ULONG, BOOLEAN *);
    NTFN(void *, RtlLookupElementGenericTable, GTAB *, void *);
    NTFN(BOOLEAN, RtlDeleteElementGenericTable, GTAB *, void *);
    NTFN(void *, RtlEnumerateGenericTable, GTAB *, BOOLEAN);
    NTFN(void *, RtlEnumerateGenericTableWithoutSplaying, GTAB *, void **);
    NTFN(void *, RtlGetElementGenericTable, GTAB *, ULONG);
    NTFN(void *, RtlLookupElementGenericTableFull, GTAB *, void *, void **, int *);
    NTFN(void *, RtlInsertElementGenericTableFull, GTAB *, void *, ULONG, BOOLEAN *, void *, int);
    NTFN(void, RtlInitializeGenericTableAvl, ATAB *, void *, void *, void *, void *);
    NTFN(BOOLEAN, RtlIsGenericTableEmptyAvl, ATAB *);
    NTFN(ULONG, RtlNumberGenericTableElementsAvl, ATAB *);
    NTFN(void *, RtlInsertElementGenericTableAvl, ATAB *, void *, ULONG, BOOLEAN *);
    NTFN(void *, RtlInsertElementGenericTableFullAvl, ATAB *, void *, ULONG, BOOLEAN *, void *, int);
    NTFN(void *, RtlLookupElementGenericTableAvl, ATAB *, void *);
    NTFN(void *, RtlLookupElementGenericTableFullAvl, ATAB *, void *, void **, int *);
    NTFN(void *, RtlLookupFirstMatchingElementGenericTableAvl, ATAB *, void *, void **);
    NTFN(BOOLEAN, RtlDeleteElementGenericTableAvl, ATAB *, void *);
    NTFN(void, RtlDeleteElementGenericTableAvlEx, ATAB *, void *);
    NTFN(void *, RtlEnumerateGenericTableAvl, ATAB *, BOOLEAN);
    NTFN(void *, RtlEnumerateGenericTableWithoutSplayingAvl, ATAB *, void **);
    NTFN(void *, RtlGetElementGenericTableAvl, ATAB *, ULONG);
    NTFN(void, RtlRbInsertNodeEx, RBT *, BND *, BOOLEAN, BND *);
    NTFN(void, RtlRbRemoveNode, RBT *, BND *);
    if (fails) return;

    /* splay links:      b
     *                 a   d
     *                    c  e      (a root's Parent is itself) */
    {
        SPL n[5]; SPL *a = &n[0], *b = &n[1], *c = &n[2], *d = &n[3], *e = &n[4];
        memset(n, 0, sizeof n);
        b->Parent = b; b->Left = a; b->Right = d; a->Parent = b; d->Parent = b; d->Left = c; d->Right = e; c->Parent = d; e->Parent = d;
        CHECK(pRtlSubtreeSuccessor(b) == c && pRtlSubtreePredecessor(b) == a && pRtlSubtreeSuccessor(a) == NULL && pRtlSubtreePredecessor(c) == NULL);
        CHECK(pRtlRealSuccessor(a) == b && pRtlRealSuccessor(c) == d && pRtlRealSuccessor(e) == NULL);
        CHECK(pRtlRealPredecessor(c) == b && pRtlRealPredecessor(e) == d && pRtlRealPredecessor(a) == NULL);
        /* splaying c (zig-zag) makes it the root with b on its left and d on its right */
        CHECK(pRtlSplay(c) == c && c->Parent == c && c->Left == b && c->Right == d && b->Parent == c && d->Parent == c);
        CHECK(b->Left == a && b->Right == NULL && d->Left == NULL && d->Right == e && a->Parent == b && e->Parent == d);
        CHECK(pRtlSplay(c) == c);                                         /* the root splays to itself */
        /* delete the root (two children): the predecessor b takes its place */
        SPL *root = pRtlDelete(c);
        CHECK(root == b && b->Parent == b && b->Left == a && b->Right == d && d->Parent == b);
        /* delete a leaf without splaying: the root stays */
        root = b; pRtlDeleteNoSplay(e, &root);
        CHECK(root == b && d->Right == NULL);
        root = b; pRtlDeleteNoSplay(b, &root);                           /* root with two children */
        CHECK(root == a && a->Parent == a && a->Right == d && d->Parent == a);
        CHECK(pRtlDelete(d) == a && a->Right == NULL);                   /* the parent is splayed: a */
        CHECK(pRtlDelete(a) == NULL);                                    /* the last node */
    }

    /* generic (splay) tables */
    {
        GTAB t; BOOLEAN isnew = 7; int k, *p;
        pRtlInitializeGenericTable(&t, int_compare, tree_alloc, tree_free, (void *)0x1234);
        CHECK(t.TableRoot == NULL && t.InsertOrderList.Flink == &t.InsertOrderList && t.OrderedPointer == &t.InsertOrderList &&
              t.NumberGenericTableElements == 0 && t.TableContext == (void *)0x1234);
        CHECK(pRtlIsGenericTableEmpty(&t) && pRtlEnumerateGenericTable(&t, TRUE) == NULL && pRtlGetElementGenericTable(&t, 0) == NULL);
        int order[] = { 50, 20, 80, 10, 30, 70, 90 };
        for (int i = 0; i < 7; i++) {
            p = pRtlInsertElementGenericTable(&t, &order[i], sizeof(int), &isnew);
            CHECK(p && *p == order[i] && isnew == TRUE && (char *)t.TableRoot + (sizeof(void *) == 8 ? 40 : 24) == (char *)p);   /* the new element is the root */
        }
        CHECK(last_alloc_size == (sizeof(void *) == 8 ? 44 : 28));        /* header + the caller's size */
        k = 30; isnew = 7;
        int *dup = pRtlInsertElementGenericTable(&t, &k, sizeof(int), &isnew);
        CHECK(dup && *dup == 30 && isnew == FALSE && pRtlNumberGenericTableElements(&t) == 7 && tree_allocs == 7);
        k = 31; CHECK(pRtlLookupElementGenericTable(&t, &k) == NULL);
        k = 70; p = pRtlLookupElementGenericTable(&t, &k); CHECK(p && *p == 70);
        /* insertion order by index; out of range: NULL */
        for (int i = 0; i < 7; i++) { p = pRtlGetElementGenericTable(&t, i); CHECK(p && *p == order[i]); }
        p = pRtlGetElementGenericTable(&t, 2); CHECK(p && *p == 80 && t.WhichOrderedElement == 3);
        p = pRtlGetElementGenericTable(&t, 5); CHECK(p && *p == 70);
        CHECK(pRtlGetElementGenericTable(&t, 7) == NULL && pRtlGetElementGenericTable(&t, ~0u) == NULL);
        /* sorted enumeration both ways */
        int prev = -1, n = 0;
        for (p = pRtlEnumerateGenericTable(&t, TRUE); p; p = pRtlEnumerateGenericTable(&t, FALSE)) { CHECK(*p > prev); prev = *p; n++; }
        CHECK(n == 7);
        void *key = NULL; prev = -1; n = 0;
        while ((p = pRtlEnumerateGenericTableWithoutSplaying(&t, &key))) { CHECK(*p > prev); prev = *p; n++; }
        CHECK(n == 7);
        /* Full variants: where a missing key would go */
        void *where = NULL; int res = -1;
        k = 85; CHECK(pRtlLookupElementGenericTableFull(&t, &k, &where, &res) == NULL && where && (res == 2 || res == 3));
        p = pRtlInsertElementGenericTableFull(&t, &k, sizeof(int), &isnew, where, res);
        CHECK(p && *p == 85 && isnew == TRUE && pRtlNumberGenericTableElements(&t) == 8);
        k = 85; CHECK(pRtlLookupElementGenericTableFull(&t, &k, &where, &res) == p && res == 1 /* TableFoundNode */);
        /* deletes */
        k = 31; CHECK(!pRtlDeleteElementGenericTable(&t, &k) && pRtlNumberGenericTableElements(&t) == 8);
        k = 50; CHECK(pRtlDeleteElementGenericTable(&t, &k) && pRtlNumberGenericTableElements(&t) == 7 && t.WhichOrderedElement == 0);
        p = pRtlGetElementGenericTable(&t, 0); CHECK(p && *p == 20);    /* the insertion list lost 50 */
        p = pRtlGetElementGenericTable(&t, 6); CHECK(p && *p == 85);
        k = 50; CHECK(pRtlLookupElementGenericTable(&t, &k) == NULL);
        /* an allocation failure inserts nothing */
        fail_next_alloc = 1; k = 1; isnew = 7;
        CHECK(pRtlInsertElementGenericTable(&t, &k, sizeof(int), &isnew) == NULL && isnew == FALSE && pRtlNumberGenericTableElements(&t) == 7);
        int all[] = { 20, 80, 10, 30, 70, 90, 85 };
        for (int i = 0; i < 7; i++) CHECK(pRtlDeleteElementGenericTable(&t, &all[i]));
        CHECK(pRtlIsGenericTableEmpty(&t) && tree_allocs == 0 && t.InsertOrderList.Flink == &t.InsertOrderList);
    }

    /* AVL tables: random inserts and deletes keep the invariants */
    {
        ATAB t; BOOLEAN isnew; int k, *p, ok = 1, count;
        pRtlInitializeGenericTableAvl(&t, int_compare, tree_alloc, tree_free, (void *)0x55);
        CHECK(t.BalancedRoot.Parent == &t.BalancedRoot && !t.BalancedRoot.Right && !t.NumberGenericTableElements && t.TableContext == (void *)0x55);
        CHECK(pRtlIsGenericTableEmptyAvl(&t) && pRtlEnumerateGenericTableAvl(&t, TRUE) == NULL && pRtlGetElementGenericTableAvl(&t, 0) == NULL);
        k = 5; CHECK(pRtlLookupElementGenericTableAvl(&t, &k) == NULL && !pRtlDeleteElementGenericTableAvl(&t, &k));
        char present[512] = { 0 }; int npresent = 0; unsigned seed = 12345;
        for (int i = 0; i < 3000; i++) {
            seed = seed * 1103515245 + 12345; k = (seed >> 8) % 512;
            if ((seed >> 20) & 1) {
                p = pRtlInsertElementGenericTableAvl(&t, &k, sizeof(int), &isnew);
                if (!p || *p != k || isnew != !present[k]) { ok = 0; break; }
                if (isnew) { present[k] = 1; npresent++; }
            } else {
                BOOLEAN r = pRtlDeleteElementGenericTableAvl(&t, &k);
                if (r != present[k]) { ok = 0; break; }
                if (r) { present[k] = 0; npresent--; }
            }
            if (i % 50 == 0) { count = 0; avl_check(&t, t.BalancedRoot.Right, &t.BalancedRoot, &ok, &count, -1, 1000); if (count != npresent) ok = 0; }
        }
        count = 0; int h = avl_check(&t, t.BalancedRoot.Right, &t.BalancedRoot, &ok, &count, -1, 1000);
        CHECK(ok && count == npresent && pRtlNumberGenericTableElementsAvl(&t) == (ULONG)npresent && tree_allocs == npresent);
        CHECK(t.DepthOfTree == (ULONG)h && t.DeleteCount > 0);
        CHECK(last_alloc_size == (sizeof(void *) == 8 ? 36 : 20));
        /* sorted order: enumeration and indexes agree */
        int prev = -1, n = 0;
        for (p = pRtlEnumerateGenericTableAvl(&t, TRUE); p; p = pRtlEnumerateGenericTableAvl(&t, FALSE), n++) {
            CHECK(*p > prev && present[*p]); prev = *p;
            int *q = pRtlGetElementGenericTableAvl(&t, n); CHECK(q == p);
        }
        CHECK(n == npresent && pRtlGetElementGenericTableAvl(&t, n) == NULL);
        int *mid = pRtlGetElementGenericTableAvl(&t, n / 2), *mid1 = pRtlGetElementGenericTableAvl(&t, n / 2 - 1);
        CHECK(mid && mid1 && *mid1 < *mid);                                /* backwards from the cached position */
        void *rk = NULL; n = 0;
        while ((p = pRtlEnumerateGenericTableWithoutSplayingAvl(&t, &rk))) n++;
        CHECK(n == npresent);
        /* deleting the element an enumeration stands on: it goes on with the next one */
        int *first = pRtlEnumerateGenericTableAvl(&t, TRUE), *second = pRtlEnumerateGenericTableAvl(&t, FALSE);
        int sv = *second, after;
        p = pRtlEnumerateGenericTableAvl(&t, TRUE); p = pRtlEnumerateGenericTableAvl(&t, FALSE);   /* stands on second */
        CHECK(pRtlDeleteElementGenericTableAvl(&t, &sv));
        p = pRtlEnumerateGenericTableAvl(&t, FALSE);
        CHECK(p && *p > sv && *p != *first); after = p ? *p : -1; (void)after;
        present[sv] = 0; npresent--;
        /* Full variants */
        void *where; int res;
        k = 1000; CHECK(pRtlLookupElementGenericTableFullAvl(&t, &k, &where, &res) == NULL && res == 3 /* TableInsertAsRight */);
        p = pRtlInsertElementGenericTableFullAvl(&t, &k, sizeof(int), &isnew, where, res);
        CHECK(p && *p == 1000 && isnew && pRtlLookupElementGenericTableFullAvl(&t, &k, &where, &res) == p && res == 1);
        pRtlDeleteElementGenericTableAvlEx(&t, (char *)p - (sizeof(void *) == 8 ? 32 : 16));
        CHECK(pRtlLookupElementGenericTableAvl(&t, &k) == NULL && pRtlNumberGenericTableElementsAvl(&t) == (ULONG)npresent);
        fail_next_alloc = 1; k = 999; isnew = 7;
        CHECK(pRtlInsertElementGenericTableAvl(&t, &k, sizeof(int), &isnew) == NULL && isnew == FALSE);
        /* empty it */
        for (k = 0; k < 512; k++) if (present[k]) CHECK(pRtlDeleteElementGenericTableAvl(&t, &k));
        CHECK(pRtlIsGenericTableEmptyAvl(&t) && tree_allocs == 0 && t.DepthOfTree == 0);
        /* empty tree: the first insert reports TableEmptyTree */
        k = 3; CHECK(pRtlLookupElementGenericTableFullAvl(&t, &k, &where, &res) == NULL && res == 0 && where == NULL);
        /* LookupFirstMatching: the first of several equal elements in sort order */
        pRtlInitializeGenericTableAvl(&t, byte_compare, tree_alloc, tree_free, NULL);
        int vals[] = { 0x105, 0x007, 0x203 };
        for (int i = 0; i < 3; i++) pRtlInsertElementGenericTableAvl(&t, &vals[i], sizeof(int), &isnew);
        k = 0x305; rk = NULL;
        p = pRtlLookupFirstMatchingElementGenericTableAvl(&t, &k, &rk);
        CHECK(p && *p == 0x105 && rk);
        k = 0x404; CHECK(pRtlLookupFirstMatchingElementGenericTableAvl(&t, &k, &rk) == NULL);
        for (int i = 0; i < 3; i++) pRtlDeleteElementGenericTableAvl(&t, &vals[i]);
        CHECK(tree_allocs == 0);
    }

    /* red-black trees: nodes are the caller's, the key follows the node */
    {
        typedef struct { BND node; int key; } RBN;
        RBN *nodes = calloc(400, sizeof(RBN)); RBT t = { NULL, NULL }; int ok = 1, count; char in[400] = { 0 }; int nin = 0;
        unsigned seed = 777;
        for (int i = 0; i < 4000; i++) {
            seed = seed * 1103515245 + 12345; int k = (seed >> 8) % 400;
            RBN *n = &nodes[k];
            if (!in[k]) {
                /* find the parent slot like a caller would */
                BND *parent = NULL, *cur = t.Root; BOOLEAN right = FALSE;
                while (cur) { parent = cur; right = k > *(int *)(cur + 1); cur = cur->Children[right]; }
                n->key = k;
                pRtlRbInsertNodeEx(&t, parent, right, &n->node);
                in[k] = 1; nin++;
            } else { pRtlRbRemoveNode(&t, &n->node); in[k] = 0; nin--; }
            if (i % 40 == 0 || i == 3999) {
                count = 0;
                if (t.Root && (t.Root->ParentValue & 1)) ok = 0;    /* a black root */
                rb_check(t.Root, NULL, &ok, &count);
                int mn = -1; for (int j = 0; j < 400; j++) if (in[j]) { mn = j; break; }
                if (count != nin || (mn < 0 ? t.Min != NULL : t.Min != &nodes[mn].node)) ok = 0;
            }
        }
        CHECK(ok);
        for (int k = 0; k < 400; k++) if (in[k]) pRtlRbRemoveNode(&t, &nodes[k].node);
        CHECK(t.Root == NULL && t.Min == NULL);
        free(nodes);
    }
}

/* ---- Ldr calls (src/ntdll_ldr.cpp, src/loader.cpp) ---- */
typedef struct { ULONG_PTR Type, Name; ULONG Language; } LDR_RES_INFO;
typedef struct { DWORD OffsetToData, Size, CodePage, Reserved; } RES_DATA_;
typedef struct { LIST_ENTRY InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks; void *DllBase, *EntryPoint; ULONG SizeOfImage;
                 USTR FullDllName, BaseDllName; } LDR_ENTRY_;
typedef struct { ULONG Flags; const USTR *FullDllName, *BaseDllName; void *DllBase; ULONG SizeOfImage; } DLL_NOTIF_DATA;
static int notif_load, notif_unload; static void *notif_base; static WCHAR notif_name[64]; static void *notif_ctx;
static ULONG_PTR notif_lock_cookie; static NTSTATUS notif_lock_status = -1;
static void WINAPI notif_cb(ULONG reason, const DLL_NOTIF_DATA *d, void *ctx)
{
    if (reason == 1) notif_load++; else if (reason == 2) notif_unload++;
    notif_base = d->DllBase; notif_ctx = ctx;
    size_t n = d->BaseDllName->Length / 2; if (n > 63) n = 63;
    memcpy(notif_name, d->BaseDllName->Buffer, n * 2); notif_name[n] = 0;
    /* the loader lock is held: a try-lock from this thread succeeds (recursive) */
    NTSTATUS (WINAPI *lk)(ULONG, ULONG *, ULONG_PTR *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrLockLoaderLock");
    NTSTATUS (WINAPI *ul)(ULONG, ULONG_PTR) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrUnlockLoaderLock");
    ULONG disp = 0;
    notif_lock_status = lk(2, &disp, &notif_lock_cookie);
    if (!notif_lock_status && disp == 1) ul(0, notif_lock_cookie);
}
static int enum_count; static BOOL enum_saw_self;
static void WINAPI enum_cb(LDR_ENTRY_ *e, void *ctx, BOOLEAN *stop)
{
    enum_count++;
    if (e->DllBase == GetModuleHandleA(NULL)) enum_saw_self = TRUE;
    if (ctx && enum_count == 2) *stop = TRUE;
}
static volatile LONG lock_try_disp;
static HANDLE lock_go;
static DWORD WINAPI lock_try_thread(void *p)
{
    NTSTATUS (WINAPI *lk)(ULONG, ULONG *, ULONG_PTR *) = p;
    ULONG disp = 0; ULONG_PTR c = 0;
    WaitForSingleObject(lock_go, INFINITE);   /* started before the lock was taken: its thread attach needs it */
    lk(2, &disp, &c);
    lock_try_disp = (LONG)disp;
    return 0;
}
/* PEB.Ldr's initialisation order starts ntdll, KERNELBASE, KERNEL32, as on Windows (shellcode-style walkers and
 * injectors index it). Bug: builtins were never on it, the first entries were the program's native DLLs. */
static void test_init_order(void)
{
    typedef struct { ULONG Length; BOOLEAN Initialized; void *SsHandle; LIST_ENTRY InLoad, InMemory, InInit; } LDR_DATA_;
#ifdef _WIN64
    LDR_DATA_ *ld = *(LDR_DATA_ **)(__readgsqword(0x60) + 0x18);
#else
    LDR_DATA_ *ld = *(LDR_DATA_ **)(__readfsdword(0x30) + 0x0C);
#endif
    static const WCHAR *const want[3] = { L"ntdll.dll", L"kernelbase.dll", L"kernel32.dll" };
    LIST_ENTRY *e = ld->InInit.Flink;
    for (int i = 0; i < 3; i++, e = e->Flink) {
        CHECK(e != &ld->InInit);
        if (e == &ld->InInit) return;
        LDR_ENTRY_ *le = (LDR_ENTRY_ *)((BYTE *)e - offsetof(LDR_ENTRY_, InInitializationOrderLinks));
        WCHAR name[64] = { 0 };
        size_t n = le->BaseDllName.Length / 2; if (n > 63) n = 63;
        memcpy(name, le->BaseDllName.Buffer, n * 2);
        CHECK(!_wcsicmp(name, want[i]));
        if (_wcsicmp(name, want[i])) printf("init order %d: %ls\n", i, name);
        CHECK(le->DllBase == GetModuleHandleW(want[i]));
    }
    int count = 0;   /* each once; a library loaded later joins it */
    for (e = ld->InInit.Flink; e != &ld->InInit && count < 1000; e = e->Flink) count++;
    HMODULE h = LoadLibraryA("version.dll");
    int after = 0; BOOL seen = FALSE;
    for (e = ld->InInit.Flink; e != &ld->InInit && after < 1000; e = e->Flink) {
        after++;
        if (((LDR_ENTRY_ *)((BYTE *)e - offsetof(LDR_ENTRY_, InInitializationOrderLinks)))->DllBase == (void *)h) seen = TRUE;
    }
    CHECK(h && seen && after >= count);
}
static void test_ldr(void)
{
    NTFN(NTSTATUS, LdrFindResource_U, HMODULE, const LDR_RES_INFO *, ULONG, void **);
    NTFN(NTSTATUS, LdrFindResourceDirectory_U, HMODULE, const LDR_RES_INFO *, ULONG, void **);
    NTFN(NTSTATUS, LdrAccessResource, HMODULE, const RES_DATA_ *, void **, ULONG *);
    NTFN(NTSTATUS, LdrLockLoaderLock, ULONG, ULONG *, ULONG_PTR *);
    NTFN(NTSTATUS, LdrUnlockLoaderLock, ULONG, ULONG_PTR);
    NTFN(NTSTATUS, LdrRegisterDllNotification, ULONG, void *, void *, void **);
    NTFN(NTSTATUS, LdrUnregisterDllNotification, void *);
    NTFN(NTSTATUS, LdrAddRefDll, ULONG, HMODULE);
    NTFN(NTSTATUS, LdrFindEntryForAddress, const void *, LDR_ENTRY_ **);
    NTFN(NTSTATUS, LdrEnumerateLoadedModules, void *, void *, void *);
    NTFN(NTSTATUS, LdrQueryProcessModuleInformation, void *, ULONG, ULONG *);
    NTFN(NTSTATUS, LdrAddDllDirectory, const USTR *, void **);
    NTFN(NTSTATUS, LdrRemoveDllDirectory, void *);
    NTFN(NTSTATUS, LdrSetDefaultDllDirectories, ULONG);
    NTFN(NTSTATUS, LdrSetDllDirectory, const USTR *);
    NTFN(NTSTATUS, LdrGetDllDirectory, USTR *);
    NTFN(USHORT *, LdrProcessRelocationBlock, void *, UINT, USHORT *, INT_PTR);
    NTFN(NTSTATUS, LdrQueryImageFileExecutionOptions, const USTR *, const WCHAR *, ULONG, void *, ULONG, ULONG *);
    NTFN(void *, LdrResolveDelayLoadedAPI, void *, const void *, void *, void *, void *, ULONG);
    if (fails) return;
    HMODULE self = GetModuleHandleA(NULL);

    /* resources: levels 0-3, languages, names, misuse */
    LDR_RES_INFO ri = { (ULONG_PTR)RT_RCDATA, 100, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN) };
    void *p = NULL; RES_DATA_ *de = NULL, *en = NULL; void *ptr = NULL; ULONG size = 0;
    CHECK(pLdrFindResource_U(self, &ri, 3, (void **)&de) == 0 && de);
    CHECK(pLdrAccessResource(self, de, &ptr, &size) == 0 && size == 11 && !strcmp((char *)ptr, "de-de data"));
    CHECK((void *)de == (void *)FindResourceExW(self, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(100), MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN)));
    ri.Language = MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US);
    CHECK(pLdrFindResource_U(self, &ri, 3, (void **)&en) == 0 && en != de && pLdrAccessResource(self, en, &ptr, NULL) == 0 && !strcmp((char *)ptr, "en-us data"));
    ri.Language = MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN_SWISS);    /* the primary language is not enough: Windows 11 26100, run 23 q1440.sets.0407,0411.*: ex0807=error_1815 */
    CHECK(pLdrFindResource_U(self, &ri, 3, (void **)&p) == (NTSTATUS)0xC0000204);
    ri.Language = MAKELANGID(LANG_FRENCH, SUBLANG_FRENCH);
    CHECK(pLdrFindResource_U(self, &ri, 3, &p) == (NTSTATUS)0xC0000204);                    /* STATUS_RESOURCE_LANG_NOT_FOUND */
    ri.Name = 101;
    CHECK(pLdrFindResource_U(self, &ri, 3, &p) == (NTSTATUS)0xC000008B);                    /* NAME_NOT_FOUND */
    ri.Type = (ULONG_PTR)RT_BITMAP;
    CHECK(pLdrFindResource_U(self, &ri, 3, &p) == (NTSTATUS)0xC000008A);                    /* TYPE_NOT_FOUND */
    ri.Type = (ULONG_PTR)RT_RCDATA; ri.Name = (ULONG_PTR)L"namedres"; ri.Language = 0;        /* names are compared ignoring case */
    CHECK(pLdrFindResource_U(self, &ri, 3, (void **)&p) == 0 && pLdrAccessResource(self, p, &ptr, &size) == 0 && !strcmp((char *)ptr, "named"));
    void *root = NULL, *tdir = NULL, *ndir = NULL;
    CHECK(pLdrFindResourceDirectory_U(self, &ri, 0, &root) == 0 && root);
    CHECK(pLdrFindResourceDirectory_U(self, &ri, 1, &tdir) == 0 && tdir && tdir != root);
    CHECK(pLdrFindResourceDirectory_U(self, &ri, 2, &ndir) == 0 && ndir && ndir != tdir);
    CHECK(((IMAGE_RESOURCE_DIRECTORY *)ndir)->NumberOfIdEntries == 1);                         /* one language */
    CHECK(pLdrFindResourceDirectory_U(self, &ri, 3, &p) == ST_INVALID);                       /* a data entry is no directory */
    CHECK(pLdrFindResource_U(self, &ri, 4, &p) == ST_INVALID);
    CHECK(pLdrFindResource_U(NULL, &ri, 3, &p) == (NTSTATUS)0xC0000089);                    /* STATUS_RESOURCE_DATA_NOT_FOUND */
    CHECK(pLdrFindResource_U(GetModuleHandleA("kernel32.dll"), &ri, 3, &p) == (NTSTATUS)0xC000008A);   /* kernel32 has .rsrc (RT_VERSION/RT_MESSAGETABLE), not RT_RCDATA */
    {
        HMODULE ver_mod = LoadLibraryA("version.dll");
        CHECK(ver_mod != NULL && pLdrFindResource_U(ver_mod, &ri, 3, &p) == (NTSTATUS)0xC000008A);   /* builtin has .rsrc (RT_VERSION), not RT_RCDATA */
        if (ver_mod) FreeLibrary(ver_mod);
    }
    /* Topic 340: base builtins (ntdll, kernelbase, kernel32, win32u, user32) carry real PE .rsrc sections */
    {
        static const char *const base_dlls[] = { "ntdll.dll", "kernelbase.dll", "kernel32.dll", "user32.dll", "win32u.dll" };
        for (unsigned i = 0; i < sizeof base_dlls / sizeof base_dlls[0]; i++) {
            HMODULE bm = GetModuleHandleA(base_dlls[i]);
            if (!bm) bm = LoadLibraryA(base_dlls[i]);
            CHECK(bm != NULL);
            if (!bm) continue;
            LDR_RES_INFO vri = { (ULONG_PTR)RT_VERSION, 1, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US) };
            void *vent = NULL, *vptr = NULL; ULONG vsz = 0;
            CHECK(pLdrFindResource_U(bm, &vri, 3, &vent) == 0 && vent != NULL);
            CHECK(pLdrAccessResource(bm, (const RES_DATA_ *)vent, &vptr, &vsz) == 0 && vptr && vsz >= 64);
            /* VS_FIXEDFILEINFO signature 0xFEEF04BD present inside version block */
            int saw_ffi = 0;
            for (ULONG off = 0; vptr && off + 4 <= vsz; off += 4) {
                DWORD sig = 0; memcpy(&sig, (const BYTE *)vptr + off, 4);
                if (sig == 0xFEEF04BDu) { saw_ffi = 1; break; }
            }
            CHECK(saw_ffi);
            HRSRC vr = FindResourceW(bm, MAKEINTRESOURCEW(1), (LPCWSTR)RT_VERSION);
            CHECK(vr != NULL && SizeofResource(bm, vr) == vsz && LockResource(LoadResource(bm, vr)) == vptr);
            /* ntdll, kernelbase, kernel32 also carry RT_MESSAGETABLE */
            if (i < 3) {
                LDR_RES_INFO mri = { (ULONG_PTR)RT_MESSAGETABLE, 1, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US) };
                void *ment = NULL, *mptr = NULL; ULONG msz = 0;
                CHECK(pLdrFindResource_U(bm, &mri, 3, &ment) == 0 && ment != NULL);
                CHECK(pLdrAccessResource(bm, (const RES_DATA_ *)ment, &mptr, &msz) == 0 && mptr && msz >= 16);
                DWORD nblk = 0; if (mptr) memcpy(&nblk, mptr, 4);
                CHECK(nblk > 0);
                HRSRC mr = FindResourceW(bm, MAKEINTRESOURCEW(1), (LPCWSTR)RT_MESSAGETABLE);
                CHECK(mr != NULL && SizeofResource(bm, mr) == msz && LockResource(LoadResource(bm, mr)) == mptr);
            }
        }
        /* STATUS_RESOURCE_* messages via RtlFindMessage on ntdll */
        typedef struct { WORD Length, Flags; WCHAR Text[1]; } MRE_;
        NTFN(NTSTATUS, RtlFindMessage, HMODULE, ULONG, ULONG, ULONG, const MRE_ **);
        CHECK(pRtlFindMessage != NULL);
        if (pRtlFindMessage) {
            static const DWORD res_codes[] = { 0xC0000089u, 0xC000008Au, 0xC000008Bu, 0xC000008Cu, 0xC0000109u, 0xC0000204u };
            HMODULE nt = GetModuleHandleA("ntdll.dll");
            const BYTE *nt_base = (const BYTE *)nt;
            DWORD nt_img_sz = ((const IMAGE_NT_HEADERS *)(nt_base + ((const IMAGE_DOS_HEADER *)nt_base)->e_lfanew))->OptionalHeader.SizeOfImage;
            for (unsigned i = 0; i < sizeof res_codes / sizeof res_codes[0]; i++) {
                const MRE_ *mre = NULL;
                CHECK(pRtlFindMessage(nt, 11, 0x0409, res_codes[i], &mre) == 0 && mre && mre->Length > 4 && (mre->Flags & 1) && mre->Text[0] != 0);
                /* N2: returned MESSAGE_RESOURCE_ENTRY lies inside ntdll's in-image .rsrc section */
                CHECK((const BYTE *)mre >= nt_base && (const BYTE *)mre < nt_base + nt_img_sz);
            }
        }
        /* ntdll!RtlWow64GetProcessMachines parity (x64 & i386) */
        NTFN(NTSTATUS, RtlWow64GetProcessMachines, HANDLE, USHORT *, USHORT *);
        CHECK(pRtlWow64GetProcessMachines != NULL);
        if (pRtlWow64GetProcessMachines) {
            USHORT cur = 0xDEAD, nat = 0xBEEF;
            USHORT exp_cur = sizeof(void *) == 8 ? 0 : 0x014C;
            CHECK(pRtlWow64GetProcessMachines(GetCurrentProcess(), &cur, &nat) == 0 && cur == exp_cur && nat == 0x8664);
            cur = 0xDEAD; nat = 0xBEEF;
            CHECK(pRtlWow64GetProcessMachines(NULL, &cur, &nat) == 0 && cur == 0 && nat == 0x8664);   /* NULL: no process, no current machine */
            nat = 0xBEEF;
            CHECK(pRtlWow64GetProcessMachines(GetCurrentProcess(), NULL, &nat) == 0 && nat == 0x8664);
            cur = 0xDEAD;
            CHECK(pRtlWow64GetProcessMachines(GetCurrentProcess(), &cur, NULL) == 0 && cur == exp_cur);
            CHECK(pRtlWow64GetProcessMachines(GetCurrentProcess(), NULL, NULL) == 0);
            CHECK(pRtlWow64GetProcessMachines((HANDLE)(ULONG_PTR)0x1234, &cur, &nat) == (NTSTATUS)0xC0000008);
            CHECK(pRtlWow64GetProcessMachines(GetCurrentProcess(), (USHORT *)(ULONG_PTR)0x100, &nat) == (NTSTATUS)0xC0000005);
            CHECK(pRtlWow64GetProcessMachines(GetCurrentProcess(), &cur, (USHORT *)(ULONG_PTR)0x100) == (NTSTATUS)0xC0000005);
        }
    }
    CHECK(pLdrFindResource_U(self, NULL, 3, &p) == (NTSTATUS)0xC0000005);
    CHECK(pLdrFindResource_U(self, &ri, 3, NULL) == (NTSTATUS)0xC0000005);
    CHECK(pLdrAccessResource(self, NULL, &ptr, &size) == (NTSTATUS)0xC0000005);
    CHECK(pLdrAccessResource(NULL, de, &ptr, &size) == (NTSTATUS)0xC0000089);
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceExW(self, (LPCWSTR)RT_RCDATA, MAKEINTRESOURCEW(100), MAKELANGID(LANG_FRENCH, SUBLANG_FRENCH)) && GetLastError() == ERROR_RESOURCE_LANG_NOT_FOUND);
    /* FindResourceExA: integer ID + language, string name, and error paths */
    CHECK((void *)de == (void *)FindResourceExA(self, (LPCSTR)RT_RCDATA, MAKEINTRESOURCEA(100), MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN)));
    CHECK((void *)en == (void *)FindResourceExA(self, (LPCSTR)RT_RCDATA, MAKEINTRESOURCEA(100), MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US)));
    HRSRC named_a = FindResourceExA(self, (LPCSTR)RT_RCDATA, "namedres", 0);
    CHECK(named_a != NULL && SizeofResource(self, named_a) == 6 && !strcmp((char *)LockResource(LoadResource(self, named_a)), "named"));
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceExA(self, (LPCSTR)RT_RCDATA, MAKEINTRESOURCEA(100), MAKELANGID(LANG_FRENCH, SUBLANG_FRENCH)) && GetLastError() == ERROR_RESOURCE_LANG_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceExA(self, (LPCSTR)RT_RCDATA, MAKEINTRESOURCEA(101), 0) && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceExA(self, (LPCSTR)RT_BITMAP, MAKEINTRESOURCEA(100), 0) && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND);

    /* the loader lock: cookie, try-only from another thread while held, misuse */
    ULONG disp = 9; ULONG_PTR cookie = 0;
    lock_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, lock_try_thread, pLdrLockLoaderLock, 0, NULL);
    Sleep(50);
    CHECK(pLdrLockLoaderLock(0, &disp, &cookie) == 0 && disp == 1 && cookie != 0);
    SetEvent(lock_go);
    while (!lock_try_disp) Sleep(1);
    CHECK(lock_try_disp == 2);                                                                /* busy */
    CHECK(pLdrUnlockLoaderLock(0, cookie + 1) == (NTSTATUS)0xC00000F0);                     /* not the owner's cookie */
    CHECK(pLdrUnlockLoaderLock(2, cookie) == (NTSTATUS)0xC00000EF);
    CHECK(pLdrUnlockLoaderLock(0, cookie) == 0);
    WaitForSingleObject(th, 5000); CloseHandle(th); CloseHandle(lock_go);                     /* its detach needs the lock too */
    CHECK(pLdrUnlockLoaderLock(0, cookie) == (NTSTATUS)0xC00000F0);                         /* not held any more */
    CHECK(pLdrUnlockLoaderLock(0, 0) == 0);                                                   /* nothing to release */
    CHECK(pLdrLockLoaderLock(4, &disp, &cookie) == (NTSTATUS)0xC00000EF && cookie == 0 && disp == 0);
    CHECK(pLdrLockLoaderLock(2, NULL, &cookie) == (NTSTATUS)0xC00000F0);
    CHECK(pLdrLockLoaderLock(0, &disp, NULL) == (NTSTATUS)0xC00000F1);
    CHECK(pLdrLockLoaderLock(2, &disp, &cookie) == 0 && disp == 1 && pLdrUnlockLoaderLock(0, cookie) == 0);

    /* DLL notifications: load and unload of unload_dep.dll, misuse */
    void *nc = NULL, *nc2 = NULL;
    CHECK(pLdrRegisterDllNotification(0, notif_cb, (void *)0x1234, &nc) == 0 && nc);
    HMODULE dep = LoadLibraryA("unload_dep.dll");
    CHECK(dep && notif_load == 1 && notif_base == dep && notif_ctx == (void *)0x1234 && !_wcsicmp(notif_name, L"unload_dep.dll"));
    CHECK(notif_lock_status == 0);
    CHECK(LoadLibraryA("unload_dep.dll") == dep && notif_load == 1);                         /* already loaded: no notification */
    FreeLibrary(dep);
    CHECK(notif_unload == 0);
    FreeLibrary(dep);
    CHECK(notif_unload == 1 && notif_base == dep);
    CHECK(pLdrUnregisterDllNotification(nc) == 0);
    CHECK(pLdrUnregisterDllNotification(nc) == (NTSTATUS)0xC0000135);                       /* STATUS_DLL_NOT_FOUND */
    dep = LoadLibraryA("unload_dep.dll"); FreeLibrary(dep);
    CHECK(notif_load == 1 && notif_unload == 1);                                              /* unregistered */
    CHECK(pLdrRegisterDllNotification(1, notif_cb, NULL, &nc2) == ST_INVALID);
    CHECK(pLdrRegisterDllNotification(0, NULL, NULL, &nc2) == ST_INVALID);
    CHECK(pLdrRegisterDllNotification(0, notif_cb, NULL, NULL) == ST_INVALID);

    /* modules: entry for an address, enumeration, module information, add-ref */
    LDR_ENTRY_ *e = NULL;
    CHECK(pLdrFindEntryForAddress((char *)self + 0x1000, &e) == 0 && e && e->DllBase == self);
    CHECK(pLdrFindEntryForAddress((void *)0x10, &e) == (NTSTATUS)0xC0000135);   /* DLL_NOT_FOUND: golden p7.ldr.find_entry.invalid_addr */
    CHECK(pLdrEnumerateLoadedModules(NULL, enum_cb, NULL) == 0 && enum_count >= 3 && enum_saw_self);
    enum_count = 0;
    CHECK(pLdrEnumerateLoadedModules(NULL, enum_cb, (void *)1) == 0 && enum_count == 2);      /* stop */
    CHECK(pLdrEnumerateLoadedModules((void *)1, enum_cb, NULL) == ST_INVALID && pLdrEnumerateLoadedModules(NULL, NULL, NULL) == ST_INVALID);
    ULONG need = 0;
    CHECK(pLdrQueryProcessModuleInformation(NULL, 0, &need) == (NTSTATUS)0xC0000004 && need > sizeof(void *));
    BYTE *mi = malloc(need);
    CHECK(pLdrQueryProcessModuleInformation(mi, need, &need) == 0 && *(ULONG *)mi >= 3);
    {
        BYTE *m0 = mi + sizeof(void *);   /* RTL_PROCESS_MODULE_INFORMATION: ImageBase at 2 pointers, NameOffset at 3 pointers + 14, FullPathName at + 16 */
        const char *name = (const char *)(m0 + 3 * sizeof(void *) + 16);
        USHORT off = *(USHORT *)(m0 + 3 * sizeof(void *) + 14);
        CHECK(*(void **)(m0 + 2 * sizeof(void *)) == self && strstr(name, "rtl.exe") && !_stricmp(name + off, "rtl.exe"));
    }
    free(mi);
    dep = LoadLibraryA("unload_dep.dll");
    CHECK(pLdrAddRefDll(0, dep) == 0);
    FreeLibrary(dep);
    CHECK(GetModuleHandleA("unload_dep.dll") == dep);                                         /* the extra reference keeps it */
    CHECK(pLdrAddRefDll(1, dep) == 0);                                                        /* pinned */
    FreeLibrary(dep); FreeLibrary(dep);
    CHECK(GetModuleHandleA("unload_dep.dll") == dep);
    CHECK(pLdrAddRefDll(2, dep) == ST_INVALID);
    CHECK(pLdrAddRefDll(0, (HMODULE)((char *)dep + 0x10)) == (NTSTATUS)0xC0000135);         /* not a module base */

    /* DLL directories */
    USTR d; void *dc = NULL;
    us(&d, L"C:\\windows\\temp");
    CHECK(pLdrAddDllDirectory(&d, &dc) == 0 && dc && pLdrRemoveDllDirectory(dc) == 0);
    CHECK(pLdrRemoveDllDirectory(dc) == ST_INVALID);                                          /* removed already */
    us(&d, L"relative\\dir");
    CHECK(pLdrAddDllDirectory(&d, &dc) == ST_INVALID);
    CHECK(pLdrAddDllDirectory(NULL, &dc) == ST_INVALID);
    CHECK(pLdrSetDefaultDllDirectories(0x1000) == 0 && pLdrSetDefaultDllDirectories(0) == ST_INVALID && pLdrSetDefaultDllDirectories(0x100) == ST_INVALID);
    SetLastError(0xdeadbeef);
    CHECK(!SetDefaultDllDirectories(0) && GetLastError() == ERROR_INVALID_PARAMETER);         /* bug: any value was accepted */
    CHECK(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR) && SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS));
    us(&d, L"C:\\windows\\temp");
    CHECK(pLdrSetDllDirectory(&d) == 0);
    WCHAR gb[64]; USTR g = { 0, sizeof gb, gb };
    CHECK(pLdrGetDllDirectory(&g) == 0 && g.Length == wcslen(L"C:\\windows\\temp") * 2 && !wcscmp(gb, L"C:\\windows\\temp"));
    WCHAR tiny[4] = L"xyz"; USTR t = { 0, sizeof tiny, tiny };
    CHECK(pLdrGetDllDirectory(&t) == (NTSTATUS)0xC0000023 && t.Length == (wcslen(L"C:\\windows\\temp") + 1) * 2 && tiny[0] == 0);
    WCHAR kb[64]; CHECK(GetDllDirectoryW(64, kb) && !wcscmp(kb, L"C:\\windows\\temp"));
    CHECK(pLdrSetDllDirectory(NULL) == 0 && pLdrGetDllDirectory(&g) == 0 && g.Length == 0 && gb[0] == 0);

    /* relocation blocks */
    BYTE page[64]; memset(page, 0, sizeof page);
    *(DWORD *)(page + 4) = 0x10000000; *(ULONGLONG *)(page + 16) = 0x140000000ULL; *(USHORT *)(page + 32) = 0x1234; *(USHORT *)(page + 40) = 0x1000;
    USHORT rel[] = { 0x0000, 0x3004, 0xA010, 0x2020, 0x1028, 0x0000 };
    *(USHORT *)(page + 32) = 0x1234;
    CHECK(pLdrProcessRelocationBlock(page, 5, rel, 0x00030005) == rel + 5);
    CHECK(*(DWORD *)(page + 4) == 0x10030005 && *(ULONGLONG *)(page + 16) == 0x140030005ULL && *(USHORT *)(page + 32) == 0x1239 && *(USHORT *)(page + 40) == 0x1003);
    USHORT adj[] = { 0x4030, 0x8000 };   /* HIGHADJ: high half at 0x30, low half 0x8000 in the next entry */
    *(USHORT *)(page + 48) = 0x0001;
    CHECK(pLdrProcessRelocationBlock(page, 2, adj, 0x00010000) == adj + 2 && *(USHORT *)(page + 48) == 0x0002);   /* 0x8000 + 0x10000, rounded */
    USHORT badrel[] = { 0x3000, 0x7004 };
    CHECK(pLdrProcessRelocationBlock(page, 2, badrel, 1) == NULL);                           /* unknown type */
    CHECK(pLdrProcessRelocationBlock(page, 1, adj, 0) == NULL);                              /* HIGHADJ without its second half */
    CHECK(pLdrProcessRelocationBlock(page, 0, rel, 5) == rel);

    /* image file execution options */
    HKEY k;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\ttifeo.exe", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0);
    DWORD dv = 0x77; RegSetValueExW(k, L"GlobalFlag", 0, REG_DWORD, (BYTE *)&dv, 4);
    RegSetValueExW(k, L"HexString", 0, REG_SZ, (BYTE *)L"1f", 6);
    RegSetValueExW(k, L"Debugger", 0, REG_SZ, (BYTE *)L"dbg.exe", 16);
    RegCloseKey(k);
    USTR img; us(&img, L"C:\\games\\ttifeo.exe");
    ULONG v = 0, got = 0;
    CHECK(pLdrQueryImageFileExecutionOptions(&img, L"GlobalFlag", REG_DWORD, &v, 4, &got) == 0 && v == 0x77 && got == 4);
    CHECK(pLdrQueryImageFileExecutionOptions(&img, L"HexString", REG_DWORD, &v, 4, NULL) == 0 && v == 0x1f);
    CHECK(pLdrQueryImageFileExecutionOptions(&img, L"GlobalFlag", REG_DWORD, &v, 2, &got) == ST_OVERFLOW && got == 4);
    WCHAR dbg[32]; got = 0;
    CHECK(pLdrQueryImageFileExecutionOptions(&img, L"Debugger", REG_SZ, dbg, sizeof dbg, &got) == 0 && got == 16 && !wcscmp(dbg, L"dbg.exe"));
    CHECK(pLdrQueryImageFileExecutionOptions(&img, L"Debugger", REG_SZ, dbg, 4, &got) == ST_OVERFLOW && got == 16);
    CHECK(pLdrQueryImageFileExecutionOptions(&img, L"Missing", REG_DWORD, &v, 4, NULL) == (NTSTATUS)0xC0000034);
    us(&img, L"nosuch-ttifeo.exe");
    CHECK(pLdrQueryImageFileExecutionOptions(&img, L"GlobalFlag", REG_DWORD, &v, 4, NULL) == (NTSTATUS)0xC0000034);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\ttifeo.exe");
}

/* ---- environment blocks (src/rtl_env.cpp) ---- */
/* ---- malformed images (review R1): the loader followed RVAs from the file unchecked. A small DLL is
 * built here (PE32 or PE32+ as the test), each case breaks one thing; LoadLibrary must fail with
 * ERROR_BAD_EXE_FORMAT, resource and export lookups must fail with their errors, never crash. ---- */
#define BI_SIZE 0x3000
enum { BI_IMP = 0x1000, BI_ILT = 0x1100, BI_IAT = 0x1180, BI_DLLNAME = 0x1200, BI_HINT = 0x1220, BI_EXP = 0x1400,
       BI_FUNCS = 0x1440, BI_NAMES = 0x1450, BI_ORDS = 0x1460, BI_EXPNAME = 0x1500, BI_SYMNAME = 0x1510, BI_RELOC = 0x1600,
       BI_RES = 0x1700, BI_RESDATA = 0x1780, BI_TLS = 0x1900, BI_DATA = 0x2000 };
#ifdef _WIN64
#define BI_PTR_FIXUP 10   /* DIR64 */
#else
#define BI_PTR_FIXUP 3    /* HIGHLOW */
#endif
static BYTE bi[BI_SIZE];   /* file layout == image layout (FileAlignment 0x1000) */
static IMAGE_NT_HEADERS *bi_nt(void) { return (IMAGE_NT_HEADERS *)(bi + 0x40); }
static WORD *bi_relocs(void) { return (WORD *)(bi + BI_RELOC + 8); }
static void bi_build(void)
{
    memset(bi, 0, sizeof bi);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)bi;
    dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x40;
    IMAGE_NT_HEADERS *nt = bi_nt();
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE | (sizeof(void *) == 4 ? IMAGE_FILE_32BIT_MACHINE : 0);
    IMAGE_OPTIONAL_HEADER *oh = &nt->OptionalHeader;
    oh->Magic = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    oh->ImageBase = (ULONG_PTR)GetModuleHandleA(NULL);   /* taken: the loader must relocate */
    oh->SectionAlignment = oh->FileAlignment = 0x1000;
    oh->MajorOperatingSystemVersion = oh->MajorSubsystemVersion = 6;
    oh->SizeOfImage = BI_SIZE; oh->SizeOfHeaders = 0x1000; oh->Subsystem = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    oh->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = (IMAGE_DATA_DIRECTORY){ BI_EXP, 0x200 };
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = (IMAGE_DATA_DIRECTORY){ BI_IMP, 2 * sizeof(IMAGE_IMPORT_DESCRIPTOR) };
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = (IMAGE_DATA_DIRECTORY){ BI_RES, 0x100 };
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = (IMAGE_DATA_DIRECTORY){ BI_RELOC, 8 + 6 * 2 };
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    memcpy(s->Name, ".data", 5);
    s->Misc.VirtualSize = s->SizeOfRawData = 0x2000; s->VirtualAddress = s->PointerToRawData = 0x1000;
    s->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    /* imports: kernel32!GetTickCount */
    IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(bi + BI_IMP);
    d->OriginalFirstThunk = BI_ILT; d->Name = BI_DLLNAME; d->FirstThunk = BI_IAT;
    *(ULONG_PTR *)(bi + BI_ILT) = *(ULONG_PTR *)(bi + BI_IAT) = BI_HINT;
    strcpy((char *)bi + BI_DLLNAME, "kernel32.dll");
    strcpy((char *)bi + BI_HINT + 2, "GetTickCount");
    /* exports: TestSym = BI_DATA + 0x40, ordinal 1 */
    IMAGE_EXPORT_DIRECTORY *e = (IMAGE_EXPORT_DIRECTORY *)(bi + BI_EXP);
    e->Name = BI_EXPNAME; e->Base = 1; e->NumberOfFunctions = e->NumberOfNames = 1;
    e->AddressOfFunctions = BI_FUNCS; e->AddressOfNames = BI_NAMES; e->AddressOfNameOrdinals = BI_ORDS;
    *(DWORD *)(bi + BI_FUNCS) = BI_DATA + 0x40; *(DWORD *)(bi + BI_NAMES) = BI_SYMNAME; *(WORD *)(bi + BI_ORDS) = 0;
    strcpy((char *)bi + BI_EXPNAME, "badimg.dll");
    strcpy((char *)bi + BI_SYMNAME, "TestSym");
    /* relocations on BI_DATA: a pointer at 0, HIGHADJ at 0x10 (low half 0x3008), HIGHLOW at 0x20, two ABSOLUTE */
    *(DWORD *)(bi + BI_RELOC) = BI_DATA; *(DWORD *)(bi + BI_RELOC + 4) = 8 + 6 * 2;
    WORD *r = bi_relocs();
    r[0] = BI_PTR_FIXUP << 12 | 0x000; r[1] = 4 << 12 | 0x010; r[2] = 0x3008; r[3] = 3 << 12 | 0x020; r[4] = r[5] = 0;
    *(ULONG_PTR *)(bi + BI_DATA) = oh->ImageBase + BI_DATA + 0x100;
    *(DWORD *)(bi + BI_DATA + 8) = 0x11111111;     /* where 0x3008 points when read as a HIGHLOW fixup */
    *(WORD *)(bi + BI_DATA + 0x10) = 0x1234;
    *(DWORD *)(bi + BI_DATA + 0x20) = 0x10000000;
    /* resources: RT_RCDATA / 1 / 0x409 -> "abcd" */
    DWORD *res = (DWORD *)(bi + BI_RES);
    res[3] = 1 << 16;                 /* root: one id entry */
    res[4] = 10; res[5] = 0x80000018;
    res[9] = 1 << 16;                 /* the type's directory at 0x18 */
    res[10] = 1; res[11] = 0x80000030;
    res[15] = 1 << 16;                /* the name's directory at 0x30 */
    res[16] = 0x409; res[17] = 0x48;
    res[18] = BI_RESDATA; res[19] = 4; /* the data entry at 0x48 */
    memcpy(bi + BI_RESDATA, "abcd", 4);
}
static int bi_count;
/* writes the image under a new DLL name */
static void bi_write(char *path, size_t n)
{
    char dir[MAX_PATH];
    GetTempPathA(sizeof dir, dir);
    snprintf(path, n, "%sttbadimg%lu_%d.dll", dir, GetCurrentProcessId(), bi_count++);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    BOOL ok = f != INVALID_HANDLE_VALUE && WriteFile(f, bi, sizeof bi, &w, NULL) && w == sizeof bi;
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    CHECK(ok);
}
/* writes the image and loads it; *err: GetLastError() after a failure */
static HMODULE bi_load(DWORD *err)
{
    char path[MAX_PATH];
    bi_write(path, sizeof path);
    SetLastError(0xdeadbeef);
    HMODULE h = LoadLibraryA(path);
    *err = GetLastError();
    if (!h) DeleteFileA(path);
    return h;
}
static void bi_unload(HMODULE h)
{
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(h, path, sizeof path);
    FreeLibrary(h);
    if (n && n < sizeof path) DeleteFileA(path);
}
/* the image must not load: ERROR_BAD_EXE_FORMAT */
static void bi_expect_bad(int line)
{
    DWORD err;
    HMODULE h = bi_load(&err);
    if (h || err != ERROR_BAD_EXE_FORMAT) { printf("FAIL line %d: malformed image loaded=%p err=%lu\n", line, (void *)h, err); fails++; }
    if (h) bi_unload(h);
}
static BOOL CALLBACK bi_count_types(HMODULE h, LPSTR t, LONG_PTR p) { (void)h; (void)t; ++*(int *)p; return TRUE; }
static int bi_tls_calls;
static void NTAPI bi_tls_cb(PVOID h, DWORD reason, PVOID r) { (void)h; (void)r; if (reason == DLL_PROCESS_ATTACH) bi_tls_calls++; }
static void test_malformed_images(void)
{
    DWORD err;
    /* the well-formed image: relocated, imports bound, exports and resources found */
    bi_build();
    HMODULE h = bi_load(&err);
    CHECK(h != NULL);
    if (h) {
        BYTE *b = (BYTE *)h;
        ULONG_PTR delta = (ULONG_PTR)b - bi_nt()->OptionalHeader.ImageBase;
        CHECK(delta != 0);
        CHECK(*(ULONG_PTR *)(b + BI_DATA) == (ULONG_PTR)b + BI_DATA + 0x100);
        CHECK(*(DWORD *)(b + BI_DATA + 0x20) == 0x10000000 + (DWORD)delta);
        /* bug: the loader's own loop skipped HIGHADJ and read its low half (0x3008) as a HIGHLOW fixup at +8 */
        CHECK(*(DWORD *)(b + BI_DATA + 8) == 0x11111111);
        CHECK(*(WORD *)(b + BI_DATA + 0x10) == (WORD)((((ULONG)0x1234 << 16) + (ULONG)(LONG)(SHORT)0x3008 + (ULONG)delta + 0x8000) >> 16));
        CHECK(*(ULONG_PTR *)(b + BI_IAT) == (ULONG_PTR)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetTickCount"));
        CHECK((BYTE *)GetProcAddress(h, "TestSym") == b + BI_DATA + 0x40);
        CHECK((BYTE *)GetProcAddress(h, (LPCSTR)1) == b + BI_DATA + 0x40);
        HRSRC rs = FindResourceA(h, MAKEINTRESOURCEA(1), (LPCSTR)RT_RCDATA);
        CHECK(rs != NULL);
        if (rs) {
            CHECK(SizeofResource(h, rs) == 4);
            const void *data = LockResource(LoadResource(h, rs));
            CHECK(data && !memcmp(data, "abcd", 4));
        }
        int n = 0;
        CHECK(EnumResourceTypesA(h, bi_count_types, (LONG_PTR)&n) && n == 1);
        bi_unload(h);
    }

    /* relocations: a block longer than the directory, a page past SizeOfImage, a fixup that ends past the
     * image, the directory past the image, an unknown type */
    bi_build(); *(DWORD *)(bi + BI_RELOC + 4) = 0x1000; bi_expect_bad(__LINE__);
    bi_build(); *(DWORD *)(bi + BI_RELOC) = 0x7FFFF000; bi_expect_bad(__LINE__);
    bi_build(); *(DWORD *)(bi + BI_RELOC) = 0x2000; bi_relocs()[0] = BI_PTR_FIXUP << 12 | 0xFFE; bi_expect_bad(__LINE__);
    bi_build(); bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = (IMAGE_DATA_DIRECTORY){ 0x2F00, 0x200 }; bi_expect_bad(__LINE__);
    bi_build(); bi_relocs()[3] = 7 << 12 | 0x020; bi_expect_bad(__LINE__);
    /* a fixup on the last page that ends exactly at the image end is fine */
    bi_build(); *(DWORD *)(bi + BI_RELOC) = 0x2000; bi_relocs()[0] = BI_PTR_FIXUP << 12 | (0x1000 - sizeof(void *));
    h = bi_load(&err); CHECK(h != NULL); if (h) bi_unload(h);

    /* imports: the DLL name, a hint/name entry, the lookup table and the descriptors outside the image, a DLL
     * name that runs to the image end without its NUL */
    bi_build(); ((IMAGE_IMPORT_DESCRIPTOR *)(bi + BI_IMP))->Name = 0x7FFFFFF0; bi_expect_bad(__LINE__);
    bi_build(); *(ULONG_PTR *)(bi + BI_ILT) = 0x7FFFFF00; bi_expect_bad(__LINE__);
    bi_build(); ((IMAGE_IMPORT_DESCRIPTOR *)(bi + BI_IMP))->OriginalFirstThunk = BI_SIZE - 4; *(DWORD *)(bi + BI_SIZE - 4) = BI_HINT; bi_expect_bad(__LINE__);
    bi_build(); bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = BI_SIZE - 0x10; bi_expect_bad(__LINE__);
    bi_build(); ((IMAGE_IMPORT_DESCRIPTOR *)(bi + BI_IMP))->Name = BI_SIZE - 8; memset(bi + BI_SIZE - 8, 'a', 8); bi_expect_bad(__LINE__);
    /* a descriptor without an IAT ends the list, as on Windows: the next one (garbage) is not read */
    bi_build(); memset(bi + BI_IMP, 0, 2 * sizeof(IMAGE_IMPORT_DESCRIPTOR)); ((IMAGE_IMPORT_DESCRIPTOR *)(bi + BI_IMP))->Name = BI_DLLNAME;
    ((IMAGE_IMPORT_DESCRIPTOR *)(bi + BI_IMP))[1].Name = 0x7FFFFFF0; ((IMAGE_IMPORT_DESCRIPTOR *)(bi + BI_IMP))[1].FirstThunk = 0x7FFFFFF0;
    h = bi_load(&err); CHECK(h != NULL); if (h) bi_unload(h);

    /* TLS: raw data outside the image */
    bi_build();
    bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS] = (IMAGE_DATA_DIRECTORY){ BI_TLS, sizeof(IMAGE_TLS_DIRECTORY) };
    ((IMAGE_TLS_DIRECTORY *)(bi + BI_TLS))->StartAddressOfRawData = 0x10;
    ((IMAGE_TLS_DIRECTORY *)(bi + BI_TLS))->EndAddressOfRawData = 0x10010;
    bi_expect_bad(__LINE__);
    /* review 116 F5: a program loaded as a library never registers its TLS (nor does Windows look at it): a bad
     * directory there does not fail the load */
    bi_build();
    bi_nt()->FileHeader.Characteristics &= ~IMAGE_FILE_DLL;
    bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS] = (IMAGE_DATA_DIRECTORY){ BI_TLS, sizeof(IMAGE_TLS_DIRECTORY) };
    ((IMAGE_TLS_DIRECTORY *)(bi + BI_TLS))->StartAddressOfRawData = 0x10;
    ((IMAGE_TLS_DIRECTORY *)(bi + BI_TLS))->EndAddressOfRawData = 0x10010;
    h = bi_load(&err); CHECK(h != NULL); if (h) bi_unload(h);
    /* review 116 F4: a callback array in the image's last slot, not terminated inside the image: the one callback
     * runs, and the walk stops at the image end instead of reading (and calling) what lies past it */
    bi_build();
    {
        IMAGE_TLS_DIRECTORY *t = (IMAGE_TLS_DIRECTORY *)(bi + BI_DATA + 0x80);
        bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS] = (IMAGE_DATA_DIRECTORY){ BI_DATA + 0x80, sizeof *t };
        t->AddressOfCallBacks = bi_nt()->OptionalHeader.ImageBase + BI_SIZE - sizeof(void *);
        bi_relocs()[4] = BI_PTR_FIXUP << 12 | (0x80 + 3 * sizeof(void *));   /* the AddressOfCallBacks field */
        *(ULONG_PTR *)(bi + BI_SIZE - sizeof(void *)) = (ULONG_PTR)bi_tls_cb;   /* absolute: the test's own code */
        bi_tls_calls = 0;
        h = bi_load(&err);
        CHECK(h != NULL && bi_tls_calls == 1);
        if (h) bi_unload(h);
    }
    bi_build();   /* the callback array outside the image */
    bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS] = (IMAGE_DATA_DIRECTORY){ BI_TLS, sizeof(IMAGE_TLS_DIRECTORY) };
    ((IMAGE_TLS_DIRECTORY *)(bi + BI_TLS))->AddressOfCallBacks = 0x10;
    bi_expect_bad(__LINE__);

    /* exports: the name table outside the image (nothing is exported), a name RVA outside it (that name is
     * not found, the ordinal still is) */
    bi_build(); ((IMAGE_EXPORT_DIRECTORY *)(bi + BI_EXP))->AddressOfNames = 0x7FFFFFF0;
    if ((h = bi_load(&err))) {
        SetLastError(0xdeadbeef); CHECK(!GetProcAddress(h, "TestSym") && GetLastError() == ERROR_PROC_NOT_FOUND);
        SetLastError(0xdeadbeef); CHECK(!GetProcAddress(h, (LPCSTR)1) && GetLastError() == ERROR_INVALID_ORDINAL);
        bi_unload(h);
    } else CHECK(h != NULL);
    bi_build(); *(DWORD *)(bi + BI_NAMES) = 0x7FFFFFF0;
    if ((h = bi_load(&err))) {
        SetLastError(0xdeadbeef); CHECK(!GetProcAddress(h, "TestSym") && GetLastError() == ERROR_PROC_NOT_FOUND);
        CHECK((BYTE *)GetProcAddress(h, (LPCSTR)1) == (BYTE *)h + BI_DATA + 0x40);
        bi_unload(h);
    } else CHECK(h != NULL);

    /* review 116 F6: a directory with VirtualAddress 0, or one at an index past NumberOfRvaAndSizes, is absent
     * (RtlImageDirectoryEntryToData). Bug: the loader read every directory whatever NumberOfRvaAndSizes said, and
     * followed one with a Size but VA 0 into the DOS header. The DOS header carries a valid-looking directory here
     * (its bytes 2-0x3B are free), so reading it there would find what Windows does not see. */
    {
        /* exports at VA 0: an export directory in the DOS header naming TestSym */
        bi_build();
        DWORD *dosd = (DWORD *)bi;
        dosd[4] = 1; dosd[5] = 1; dosd[6] = 1;                         /* Base, NumberOfFunctions, NumberOfNames */
        dosd[7] = BI_FUNCS; dosd[8] = BI_NAMES; dosd[9] = BI_ORDS;     /* AddressOfFunctions, Names, NameOrdinals */
        bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = (IMAGE_DATA_DIRECTORY){ 0, 0x200 };
        if ((h = bi_load(&err))) {
            SetLastError(0xdeadbeef); CHECK(!GetProcAddress(h, "TestSym") && GetLastError() == ERROR_PROC_NOT_FOUND);
            SetLastError(0xdeadbeef); CHECK(!GetProcAddress(h, (LPCSTR)1) && GetLastError() == ERROR_INVALID_ORDINAL);
            bi_unload(h);
        } else CHECK(h != NULL);
        /* imports at VA 0: the DOS header as a descriptor (OriginalFirstThunk "MZ" is outside the image): nothing is
         * imported, the IAT keeps its file contents */
        bi_build();
        dosd = (DWORD *)bi;
        dosd[3] = BI_DLLNAME; dosd[4] = BI_IAT;                         /* Name, FirstThunk */
        bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = (IMAGE_DATA_DIRECTORY){ 0, 2 * sizeof(IMAGE_IMPORT_DESCRIPTOR) };
        if ((h = bi_load(&err))) { CHECK(*(ULONG_PTR *)((BYTE *)h + BI_IAT) == BI_HINT); bi_unload(h); }
        else { printf("FAIL line %d: import directory at VA 0: load err %lu\n", __LINE__, err); fails++; }
        /* resources at VA 0: none, as without a resource directory */
        DWORD want_err = 0;
        bi_build();
        bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = (IMAGE_DATA_DIRECTORY){ 0, 0 };
        if ((h = bi_load(&err))) {
            SetLastError(0xdeadbeef); CHECK(!FindResourceA(h, MAKEINTRESOURCEA(1), (LPCSTR)RT_RCDATA)); want_err = GetLastError();
            bi_unload(h);
        } else CHECK(h != NULL);
        bi_build();
        bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0;
        if ((h = bi_load(&err))) {
            SetLastError(0xdeadbeef); CHECK(!FindResourceA(h, MAKEINTRESOURCEA(1), (LPCSTR)RT_RCDATA) && GetLastError() == want_err);
            bi_unload(h);
        } else CHECK(h != NULL);
        /* NumberOfRvaAndSizes 1: only the export directory; the import directory (index 1) is not read */
        bi_build();
        bi_nt()->OptionalHeader.NumberOfRvaAndSizes = 1;
        if ((h = bi_load(&err))) {
            CHECK(*(ULONG_PTR *)((BYTE *)h + BI_IAT) == BI_HINT);
            CHECK((BYTE *)GetProcAddress(h, "TestSym") == (BYTE *)h + BI_DATA + 0x40);
            SetLastError(0xdeadbeef); CHECK(!FindResourceA(h, MAKEINTRESOURCEA(1), (LPCSTR)RT_RCDATA) && GetLastError() == want_err);
            bi_unload(h);
        } else { printf("FAIL line %d: NumberOfRvaAndSizes 1: load err %lu\n", __LINE__, err); fails++; }
        /* NumberOfRvaAndSizes 0: no exports either */
        bi_build();
        bi_nt()->OptionalHeader.NumberOfRvaAndSizes = 0;
        if ((h = bi_load(&err))) {
            SetLastError(0xdeadbeef); CHECK(!GetProcAddress(h, "TestSym") && GetLastError() == ERROR_PROC_NOT_FOUND);
            bi_unload(h);
        } else { printf("FAIL line %d: NumberOfRvaAndSizes 0: load err %lu\n", __LINE__, err); fails++; }
    }

    /* resources: the image loads, the broken part is not found */
    struct { int what; DWORD err; } rc[] = {
        { 0, ERROR_RESOURCE_DATA_NOT_FOUND },   /* the root's entries run past the image */
        { 1, ERROR_RESOURCE_TYPE_NOT_FOUND },   /* the type's directory outside the image */
        { 2, ERROR_RESOURCE_DATA_NOT_FOUND },   /* the data entry outside the image */
        { 3, ERROR_RESOURCE_DATA_NOT_FOUND },   /* the data outside the image */
        { 4, ERROR_RESOURCE_DATA_NOT_FOUND },   /* the data's size runs past the image */
        { 5, ERROR_RESOURCE_NAME_NOT_FOUND },   /* the name's directory runs past the image */
        { 6, ERROR_RESOURCE_TYPE_NOT_FOUND },   /* a string type whose string lies outside the image */
        { 7, ERROR_RESOURCE_DATA_NOT_FOUND },   /* type and name directories point back at the root */
    };
    for (int i = 0; i < (int)(sizeof rc / sizeof *rc); i++) {
        bi_build();
        DWORD *res = (DWORD *)(bi + BI_RES);
        switch (rc[i].what) {
        case 0: res[3] = 0xFFFF << 16; break;
        case 1: res[5] = 0x80000000 | 0x7FFFFF00; break;
        case 2: res[17] = 0x7FFFFF00; break;
        case 3: res[18] = 0x7FFFFFF0; break;
        case 4: res[19] = 0xFFFFFFF0; break;
        case 5: res[11] = 0x80000000 | (BI_SIZE - BI_RES - 0x10); *(DWORD *)(bi + BI_SIZE - 4) = 0x10; break;
        case 6: res[4] = 0x80000000 | 0x7FFFFF00; break;
        case 7: res[5] = 0x80000000; res[10] = 10; res[11] = 0x80000000; break;
        }
        if (!(h = bi_load(&err))) { printf("FAIL resource case %d: load err %lu\n", i, err); fails++; continue; }
        LPCSTR name = rc[i].what == 7 ? MAKEINTRESOURCEA(10) : MAKEINTRESOURCEA(1);
        LPCSTR type = rc[i].what == 6 ? "FOO" : (LPCSTR)RT_RCDATA;
        SetLastError(0xdeadbeef);
        HRSRC rs = FindResourceA(h, name, type);
        if (rs || GetLastError() != rc[i].err) { printf("FAIL resource case %d: %p err %lu\n", i, (void *)rs, GetLastError()); fails++; }
        int n = 0;
        SetLastError(0xdeadbeef);
        BOOL ok = EnumResourceTypesA(h, bi_count_types, (LONG_PTR)&n);
        if (rc[i].what == 0) CHECK(!ok && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND);
        else if (rc[i].what == 6) CHECK(ok && n == 0);   /* the entry with the broken name is skipped */
        else CHECK(ok && n == 1);
        bi_unload(h);
    }

    /* review 116 F1: a datafile whose section lies at VA 0 and carries a forged header (SizeOfImage 2 GiB, the
     * resource directory far past the image). Bug: the sections were copied over the headers, the resource lookup
     * read the forged ones back and took that size and directory: it read past the mapping */
    bi_build();
    memcpy(bi + 0x1000, bi, 0x400);
    {
        IMAGE_NT_HEADERS *fake = (IMAGE_NT_HEADERS *)(bi + 0x1040);
        fake->OptionalHeader.SizeOfImage = 0x7FFFF000;
        fake->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = (IMAGE_DATA_DIRECTORY){ 0x7FFF0000, 0x100 };
        IMAGE_FIRST_SECTION(bi_nt())->VirtualAddress = 0;
        char path[MAX_PATH];
        bi_write(path, sizeof path);
        HMODULE df = LoadLibraryExA(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
        CHECK(df != NULL);
        if (df) {
            SetLastError(0xdeadbeef);
            /* the real header: the resource directory at 0x1700, which the section at VA 0 left as zeros */
            CHECK(!FindResourceA(df, MAKEINTRESOURCEA(1), (LPCSTR)RT_RCDATA) && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND);
            int n = 0;
            CHECK(EnumResourceTypesA(df, bi_count_types, (LONG_PTR)&n) && n == 0);
            FreeLibrary(df);
        }
        DeleteFileA(path);
    }

#ifdef _WIN64
    /* unwind data outside the image is ignored */
    bi_build();
    bi_nt()->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION] = (IMAGE_DATA_DIRECTORY){ 0x7FFFF000, 0x30 };
    if ((h = bi_load(&err))) {
        DWORD64 img = 0;
        CHECK(!RtlLookupFunctionEntry((DWORD64)h + BI_DATA, &img, NULL));
        bi_unload(h);
    } else CHECK(h != NULL);
#endif
}

/* Concurrent LoadLibrary/FreeLibrary + module-query stress test (Wave C #1: safe tt::with_module_by_*).
 * Exercises GetModuleHandleEx(FROM_ADDRESS), RtlPcToFileHeader, GetModuleFileNameW, LdrGetDllFullName,
 * LdrFindEntryForAddress, LdrDisableThreadCalloutsForDll, LdrGetProcedureAddress, GetProcAddress,
 * VirtualQuery, NtAreMappedFilesTheSame, FindResourceA (on pinned ref), and x64 RtlLookupFunctionEntry/Table
 * while loader threads continuously load and unload the same native PE DLL. */
static volatile LONG mod_race_stop;
static void *volatile mod_race_cur;
static char mod_race_path[MAX_PATH];
static char mod_race_name[MAX_PATH];
static HMODULE mod_race_self;

typedef struct { void *lpBaseOfDll; DWORD SizeOfImage; void *EntryPoint; } race_modinfo_t;
typedef PVOID (WINAPI *race_pc_hdr_t)(PVOID, PVOID *);
typedef NTSTATUS (WINAPI *race_ldr_full_t)(HMODULE, USTR *);
typedef NTSTATUS (WINAPI *race_ldr_entry_t)(const void *, void **);
typedef NTSTATUS (WINAPI *race_ldr_dtc_t)(HMODULE);
typedef NTSTATUS (WINAPI *race_ldr_gpa_t)(HMODULE, const ASTR *, ULONG, void **);
typedef NTSTATUS (WINAPI *race_same_t)(const void *, const void *);
typedef DWORD (WINAPI *race_k32_base_t)(HANDLE, HMODULE, WCHAR *, DWORD);
typedef BOOL (WINAPI *race_k32_info_t)(HANDLE, HMODULE, race_modinfo_t *, DWORD);
typedef NTSTATUS (WINAPI *race_rtl_msg_t)(HMODULE, ULONG, ULONG, ULONG, const void **);
static race_pc_hdr_t race_pc_hdr;
static race_ldr_full_t race_ldr_full;
static race_ldr_entry_t race_ldr_entry;
static race_ldr_dtc_t race_ldr_dtc;
static race_ldr_gpa_t race_ldr_gpa;
static race_same_t race_same;
static race_k32_base_t race_k32_base;
static race_k32_info_t race_k32_info;
static race_rtl_msg_t race_rtl_msg;

static DWORD WINAPI mod_race_loader(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&mod_race_stop, 0, 0)) {
        HMODULE h = LoadLibraryA(mod_race_path);
        if (!h) { InterlockedExchange(&mod_race_stop, 2); return 1; }
        InterlockedExchangePointer(&mod_race_cur, (void *)h);
        SwitchToThread();
        FreeLibrary(h);
    }
    return 0;
}

static DWORD WINAPI mod_race_reader(void *arg)
{
    (void)arg;
    WCHAR wbuf[MAX_PATH];
    ASTR wine_name = { 19, 20, (char *)"__wine_get_unix_env" };
    while (!InterlockedCompareExchange(&mod_race_stop, 0, 0)) {
        HMODULE h = (HMODULE)InterlockedCompareExchangePointer(&mod_race_cur, NULL, NULL);
        HMODULE out = NULL;
        PVOID base = NULL;
        void *ldr_ent = NULL;
        void *proc = NULL;
        MEMORY_BASIC_INFORMATION mbi;
        /* Missing lookups force full list traversals while modules link/unlink. */
        if (GetModuleHandleA("tt_nonexistent_race_mod.dll")) return 1;
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCWSTR)(ULONG_PTR)0x20, &out)) return 2;
        if (GetModuleFileNameW(mod_race_self, wbuf, MAX_PATH) == 0) return 3;
        if (h) {
            const void *probe = (const BYTE *)h + BI_DATA;
            if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                   (LPCWSTR)probe, &out) && !out) return 4;
            if (race_pc_hdr) {
                PVOID r = race_pc_hdr((PVOID)probe, &base);
                if (r != base) return 5;
            }
            GetModuleFileNameW(h, wbuf, MAX_PATH);
            if (race_k32_base) race_k32_base(GetCurrentProcess(), h, wbuf, MAX_PATH);
            if (race_k32_info) {
                race_modinfo_t mi = { 0 };
                if (race_k32_info(GetCurrentProcess(), h, &mi, sizeof mi) && (!mi.lpBaseOfDll || !mi.SizeOfImage))
                    return 9;
            }
            if (race_ldr_full) {
                USTR u = { 0, sizeof wbuf, wbuf };
                NTSTATUS st = race_ldr_full(h, &u);
                if (st == 0 && u.Length == 0) return 6;
            }
            if (race_ldr_entry) race_ldr_entry(probe, &ldr_ent);
            if (race_ldr_dtc) race_ldr_dtc(h);
            GetProcAddress(h, "TestSym");
            if (race_ldr_gpa) race_ldr_gpa(h, &wine_name, 0, &proc);
            VirtualQuery(probe, &mbi, sizeof mbi);
            if (race_same) race_same(probe, mod_race_self);
#ifdef _WIN64
            {
                DWORD64 img = 0;
                RtlLookupFunctionEntry((DWORD64)(ULONG_PTR)probe, &img, NULL);
            }
#endif
            /* Pin a reference via GetModuleHandleEx(FROM_ADDRESS) before inspecting PE resources/messages, then release. */
            if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCWSTR)probe, &out)) {
                if (!out) return 7;
                HRSRC rs = FindResourceA(out, MAKEINTRESOURCEA(1), (LPCSTR)RT_RCDATA);
                if (!rs || SizeofResource(out, rs) != 4) { FreeLibrary(out); return 8; }
                FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, out, 1, 0, wbuf, MAX_PATH, NULL);
                if (race_rtl_msg) {
                    const void *ent = NULL;
                    race_rtl_msg(out, 11, 0, 1, &ent);
                }
                FreeLibrary(out);
            }
        }
    }
    return 0;
}

static void test_module_lookup_race(void)
{
    bi_build();
    bi_write(mod_race_path, sizeof mod_race_path);
    const char *bs = strrchr(mod_race_path, '\\');
    snprintf(mod_race_name, sizeof mod_race_name, "%s", bs ? bs + 1 : mod_race_path);
    mod_race_self = GetModuleHandleA(NULL);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntd = GetModuleHandleA("ntdll.dll");
    race_pc_hdr = (race_pc_hdr_t)(void *)GetProcAddress(k32, "RtlPcToFileHeader");
    race_ldr_full = (race_ldr_full_t)(void *)GetProcAddress(ntd, "LdrGetDllFullName");
    race_ldr_entry = (race_ldr_entry_t)(void *)GetProcAddress(ntd, "LdrFindEntryForAddress");
    race_ldr_dtc = (race_ldr_dtc_t)(void *)GetProcAddress(ntd, "LdrDisableThreadCalloutsForDll");
    race_ldr_gpa = (race_ldr_gpa_t)(void *)GetProcAddress(ntd, "LdrGetProcedureAddress");
    race_same = (race_same_t)(void *)GetProcAddress(ntd, "NtAreMappedFilesTheSame");
    race_k32_base = (race_k32_base_t)(void *)GetProcAddress(k32, "K32GetModuleBaseNameW");
    race_k32_info = (race_k32_info_t)(void *)GetProcAddress(k32, "K32GetModuleInformation");
    race_rtl_msg = (race_rtl_msg_t)(void *)GetProcAddress(ntd, "RtlFindMessage");
    CHECK(race_pc_hdr && race_ldr_full && race_ldr_entry && race_ldr_dtc && race_ldr_gpa && race_same &&
          race_k32_base && race_k32_info && race_rtl_msg);

    mod_race_stop = 0;
    mod_race_cur = NULL;
    HANDLE th[6];
    for (int i = 0; i < 6; i++)
        th[i] = CreateThread(NULL, 0, i < 2 ? mod_race_loader : mod_race_reader, NULL, 0, NULL);
    Sleep(500);
    InterlockedCompareExchange(&mod_race_stop, 1, 0);
    for (int i = 0; i < 6; i++) {
        DWORD code = 99;
        CHECK(th[i] != NULL && WaitForSingleObject(th[i], 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th[i], &code) && code == 0);
        if (th[i]) CloseHandle(th[i]);
    }
    CHECK(mod_race_stop == 1);
    CHECK(GetModuleHandleA(mod_race_name) == NULL);
    DeleteFileA(mod_race_path);
}

static void test_env(void)
{
    NTFN(NTSTATUS, RtlCreateEnvironment, BOOLEAN, WCHAR **);
    NTFN(NTSTATUS, RtlDestroyEnvironment, WCHAR *);
    NTFN(NTSTATUS, RtlSetCurrentEnvironment, WCHAR *, WCHAR **);
    NTFN(NTSTATUS, RtlQueryEnvironmentVariable_U, WCHAR *, const USTR *, USTR *);
    NTFN(NTSTATUS, RtlQueryEnvironmentVariable, WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *);
    NTFN(NTSTATUS, RtlSetEnvironmentVariable, WCHAR **, const USTR *, const USTR *);
    NTFN(NTSTATUS, RtlExpandEnvironmentStrings, WCHAR *, const WCHAR *, SIZE_T, WCHAR *, SIZE_T, SIZE_T *);
    NTFN(NTSTATUS, RtlExpandEnvironmentStrings_U, WCHAR *, const USTR *, USTR *, ULONG *);
    if (fails) return;
    const NTSTATUS NOT_FOUND = (NTSTATUS)0xC0000100, TOO_SMALL = (NTSTATUS)0xC0000023;
    WCHAR *env = NULL, buf[64]; USTR n, v, out = { 0, sizeof buf, buf };

    /* an empty block, variables set, replaced, removed; the block moves on every change */
    CHECK(pRtlCreateEnvironment(FALSE, &env) == 0 && env && env[0] == 0 && env[1] == 0);
    us(&n, L"Alpha"); us(&v, L"one");
    WCHAR *before = env;
    CHECK(pRtlSetEnvironmentVariable(&env, &n, &v) == 0 && env != before && !wcscmp(env, L"Alpha=one"));
    us(&n, L"=C:"); us(&v, L"C:\\dir");                                                       /* a name may start with '=' */
    CHECK(pRtlSetEnvironmentVariable(&env, &n, &v) == 0);
    us(&n, L"ALPHA"); us(&v, L"two");                                                         /* names ignore case; the old spelling stays */
    CHECK(pRtlSetEnvironmentVariable(&env, &n, &v) == 0 && !wcscmp(env, L"Alpha=two"));
    CHECK(pRtlQueryEnvironmentVariable_U(env, &n, &out) == 0 && out.Length == 6 && !wcscmp(buf, L"two"));
    us(&n, L"=c:");
    CHECK(pRtlQueryEnvironmentVariable_U(env, &n, &out) == 0 && !wcscmp(buf, L"C:\\dir"));
    WCHAR tiny[2]; USTR ts = { 0, sizeof tiny, tiny };
    CHECK(pRtlQueryEnvironmentVariable_U(env, &n, &ts) == TOO_SMALL && ts.Length == 12);
    us(&n, L"Missing");
    CHECK(pRtlQueryEnvironmentVariable_U(env, &n, &out) == NOT_FOUND);
    CHECK(pRtlSetEnvironmentVariable(&env, &n, NULL) == 0);                                   /* removing a missing one */
    us(&n, L"Al=pha");
    CHECK(pRtlSetEnvironmentVariable(&env, &n, &v) == ST_INVALID);
    us(&n, L"");
    CHECK(pRtlSetEnvironmentVariable(&env, &n, &v) == ST_INVALID && pRtlSetEnvironmentVariable(&env, NULL, &v) == ST_INVALID);
    SIZE_T rl = 0;
    CHECK(pRtlQueryEnvironmentVariable(env, L"alpha", 5, buf, 64, &rl) == 0 && rl == 3 && !wcscmp(buf, L"two"));
    CHECK(pRtlQueryEnvironmentVariable(env, L"alpha", 5, buf, 3, &rl) == TOO_SMALL && rl == 4);   /* no room for the NUL */
    CHECK(pRtlQueryEnvironmentVariable(env, L"alp", 3, buf, 64, &rl) == NOT_FOUND);           /* a prefix is not the name */
    CHECK(pRtlQueryEnvironmentVariable(env, L"alpha", 0, buf, 64, &rl) == NOT_FOUND);
    us(&n, L"Alpha");
    CHECK(pRtlSetEnvironmentVariable(&env, &n, NULL) == 0 && env[0] == '=');                  /* removed: "=C:" is left */

    /* expansion against the block */
    us(&n, L"Beta"); us(&v, L"bee");
    CHECK(pRtlSetEnvironmentVariable(&env, &n, &v) == 0);
    const WCHAR *src = L"x%BETA%y%nope%z%%%beta";
    SIZE_T need = 0; WCHAR eb[64];
    CHECK(pRtlExpandEnvironmentStrings(env, src, wcslen(src), eb, 64, &need) == 0 && !wcscmp(eb, L"xbeey%nope%z%%%beta") && need == wcslen(eb) + 1);
    CHECK(pRtlExpandEnvironmentStrings(env, src, wcslen(src), eb, 4, &need) == TOO_SMALL && need == 20 && wcslen(eb) < 4);
    CHECK(pRtlExpandEnvironmentStrings(env, src, wcslen(src), NULL, 0, &need) == TOO_SMALL && need == 20);
    USTR s2, d2 = { 0, sizeof eb, eb }; ULONG bl = 0;
    us(&s2, L"[%Beta%]");
    CHECK(pRtlExpandEnvironmentStrings_U(env, &s2, &d2, &bl) == 0 && d2.Length == 10 && bl == 12 && !wcscmp(eb, L"[bee]"));
    USTR d3 = { 0, 6, eb };
    CHECK(pRtlExpandEnvironmentStrings_U(env, &s2, &d3, &bl) == TOO_SMALL && bl == 12);
    CHECK(pRtlDestroyEnvironment(env) == 0);

    /* the process environment: NULL blocks, a copy of it, replacing it */
    SetEnvironmentVariableW(L"TT_ENV_PROC", L"proc");
    us(&n, L"tt_env_proc");
    CHECK(pRtlQueryEnvironmentVariable_U(NULL, &n, &out) == 0 && !wcscmp(buf, L"proc"));
    us(&s2, L"%TT_ENV_PROC%!"); d2.MaximumLength = sizeof eb;
    CHECK(pRtlExpandEnvironmentStrings_U(NULL, &s2, &d2, NULL) == 0 && !wcscmp(eb, L"proc!"));
    WCHAR *copy = NULL, *old = NULL;
    CHECK(pRtlCreateEnvironment(TRUE, &copy) == 0 && pRtlQueryEnvironmentVariable_U(copy, &n, &out) == 0 && !wcscmp(buf, L"proc"));
    us(&n, L"TT_ENV_NEW"); us(&v, L"new");
    CHECK(pRtlSetEnvironmentVariable(&copy, &n, &v) == 0);
    us(&n, L"TT_ENV_PROC");
    CHECK(pRtlSetEnvironmentVariable(&copy, &n, NULL) == 0);
    CHECK(pRtlSetCurrentEnvironment(copy, &old) == 0 && old);
    WCHAR gv[16];
    CHECK(GetEnvironmentVariableW(L"TT_ENV_NEW", gv, 16) == 3 && !GetEnvironmentVariableW(L"TT_ENV_PROC", gv, 16));
    CHECK(pRtlSetCurrentEnvironment(old, NULL) == 0);                                         /* back */
    CHECK(GetEnvironmentVariableW(L"TT_ENV_PROC", gv, 16) == 4 && !GetEnvironmentVariableW(L"TT_ENV_NEW", gv, 16));
    CHECK(GetEnvironmentVariableW(L"PATH", NULL, 0) > 0);
    CHECK(pRtlSetCurrentEnvironment(NULL, NULL) == ST_INVALID);
    CHECK(pRtlCreateEnvironment(FALSE, NULL) == (NTSTATUS)0xC0000005);
    CHECK(pRtlDestroyEnvironment((WCHAR *)((char *)GetModuleHandleA(NULL) + 0x1001)) == 0);   /* no block of its own: a heap free that frees nothing, no crash, and STATUS_SUCCESS as for any pointer (583: blocks are heap blocks) */
    SetEnvironmentVariableW(L"TT_ENV_PROC", NULL);
}

/* A system DLL's export directory, read from its image as programs do that look names up themselves. Bug: the
 * builtin images had headers only, so Microsoft's Layer for Unicode (unicows.lib; the VC++ 2008 redistributable's
 * install.exe) did not find LdrUnloadDll in ntdll, took the system for Windows 9x and failed every W function.
 * ntdll, kernel32 and kernelbase have one. In a 32-bit process an RVA leads to the function GetProcAddress returns; a
 * 64-bit image cannot reach the functions with an RVA, so there it leads to a thunk inside the image that jumps to it. */
static void *export_target(void *p)
{
    if (!p) return NULL;
    if (!memcmp(p, "\x66\x90\xCC\xC3\xCC\xCC\xCC\xCC\xCC\xCC", 10)) return p;   /* kernelbase!DebugBreak: the bytes from +2 on as recorded (p29_sweep282 q1440.patched.*.nothing_changed) */
#ifdef _WIN64
    /* On x86-64 every base-DLL export resolves to in-image code (syscall stub, k32/nt body,
     * 24-byte hook-safe prologue + E8 rel32 / FF 25 disp32 thunk, or CC C3 Dbg*BreakPoint): GetProcAddress
     * and the PE EAT return the exact same in-image address. */
    static const BYTE stub[4] = { 0x4C, 0x8B, 0xD1, 0xB8 };   /* mov r10, rcx; mov eax, n */
    if (!memcmp(p, stub, 4) || ((BYTE *)p)[0] == 0xB8) return p;   /* syscall stub */
    if (!memcmp(p, "\x4C\x8B\x04\x24", 4)) return p;               /* kernel32!GetProcAddress body */
    if (!memcmp(p, "\x48\x83\xEC\x28\x48\x89\x4C\x24\x08", 9)) return p; /* kernel32!BaseThreadInitThunk body */
    if (!memcmp(p, "\xCC\xC3", 2)) return p;                       /* ntdll!DbgBreakPoint / DbgUserBreakPoint */
    if (!memcmp(p, "\xFC\x48\x8B\x05", 4) && ((BYTE *)p)[0x29] == 0xE8) return p; /* ntdll!KiUserExceptionDispatcher */
    /* Straight-line Win64 ntdll in-image bodies (Bodycam Pass 17-22) */
    if (!memcmp(p, "\x48\x83\xEC\x48\x48\x89\x4C\x24\x20", 9) &&
        ((BYTE *)p)[24] == 0xFF && ((BYTE *)p)[25] == 0x25) return p;               /* ntdll!RtlUserThreadStart */
    if (!memcmp(p, "\x48\x8B\x0C\x24\x48\x8B\x54\x24\x08", 9) &&
        ((BYTE *)p)[22] == 0xFC && ((BYTE *)p)[24] == 0xFF && ((BYTE *)p)[25] == 0x25) return p; /* ntdll!KiUserApcDispatcher */
    if (!memcmp(p, "\x48\x83\xEC\x28\x48\x89\x4C\x24\x08\x48\x89\x54\x24\x10", 14) &&
        ((BYTE *)p)[22] == 0xFC && ((BYTE *)p)[24] == 0xFF && ((BYTE *)p)[25] == 0x25) return p; /* ntdll!LdrInitializeThunk */
    if (!memcmp(p, "\x48\x89\x4C\x24\x08\x48\x89\x54\x24\x10\x4C\x89\x44\x24\x18", 15) &&
        ((BYTE *)p)[23] == 0xFC && ((BYTE *)p)[24] == 0xFF && ((BYTE *)p)[25] == 0x25) return p; /* ntdll!KiUserCallbackDispatcher */
    if (!memcmp(p, "\x48\xFF\x25", 3)) return p;                                    /* ntdll!__wine_unix_call */
    if (!memcmp(p, "\x55\x48\x89\xE5\x48\x83\xEC\x40", 8) &&
        ((BYTE *)p)[0x32] == 0xFF && ((BYTE *)p)[0x33] == 0x15) return p;           /* ntdll!wine_nt_to_unix_file_name */
    if (!memcmp(p, "\xBA\x03\x00\x00\x00\x49\x89\xC8\x48\x8B\x0D", 11) &&
        ((BYTE *)p)[15] == 0x48 && ((BYTE *)p)[16] == 0xFF && ((BYTE *)p)[17] == 0x25) return p; /* ntdll!wine_server_call */
    if (!memcmp(p, "\x48\x8D\x05", 3) && ((BYTE *)p)[7] == 0xC3) return p; /* ntdll!wine_get_version / wine_get_build_id */
    if ((!memcmp(p, "\x48\x8B\xC9\x48\x8B\xD2\x48\x8B\xC0\x48\x8B\xDB\x48\x8B\xF6\x48\x8B\xFF\x90\x90\x90\x90\x90\x90", 24) ||
         !memcmp(p, "\x48\x89\x4C\x24\x08\x48\x89\x54\x24\x10\x4C\x89\x44\x24\x18\x4C\x89\x4C\x24\x20\x48\x8B\x04\x24", 24)) &&
        (((BYTE *)p)[24] == 0xE8 || (((BYTE *)p)[24] == 0xFF && ((BYTE *)p)[25] == 0x25))) return p;
    /* In-image .data export (ntdll LdrSystemDllInitBlock, _fltused; user32 gSharedInfo, gapfnScSendMessage): a
     * .data section is PAGE_READWRITE (tests/game_blockers_535.c) */
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE && (mbi.Protect == PAGE_READONLY || mbi.Protect == PAGE_READWRITE)) return p;
    return NULL;
#else
    /* On i386 every base-DLL code export resolves to in-image code (14-byte Win32 hotpatch/hook-safe
     * prologue + FF 25 abs32 thunk, CC C3 Dbg*BreakPoint, or C3 KiFastSystemCallRet), and
     * Wow64Transition / LdrSystemDllInitBlock / _fltused live in .data. */
    if (!memcmp(p, "\xCC\xC3", 2) || ((BYTE *)p)[0] == 0xC3) return p;
    if (((BYTE *)p)[0] == 0xB8 && ((BYTE *)p)[5] == 0xC3) return p; /* ntdll!wine_get_version / wine_get_build_id */
    if (((BYTE *)p)[0] == 0xB8 && ((BYTE *)p)[5] == 0xBA && ((BYTE *)p)[10] == 0xFF && ((BYTE *)p)[11] == 0xD2 &&
        (((BYTE *)p)[12] == 0xC2 || ((BYTE *)p)[12] == 0xC3)) return p;
    /* NtQueryInformationProcess (RUN21 q1440.stub.bytes): mov eax, 19h; call +0; pop edx; cmp byte [edx + 14h], 4Bh; jne; call fs:[0C0h]; ret 14h */
    if (!memcmp(p, "\xB8\x19\0\0\0\xE8\0\0\0\0\x5A\x80\x7A\x14\x4B\x75\x0E\x64\xFF\x15\xC0\0\0\0\xC2\x14\0", 27)) return p;
    if ((!memcmp(p, "\x8B\xFF\x8B\xC0\x8B\xC9", 6) || ((BYTE *)p)[0] == 0xB8) && ((BYTE *)p)[14] == 0xFF && ((BYTE *)p)[15] == 0x25) return p;
    /* In-image .data export (e.g. Wow64Transition, LdrSystemDllInitBlock, _fltused, generic DATA slots) */
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.Type == MEM_IMAGE && (mbi.Protect == PAGE_READONLY || mbi.Protect == PAGE_READWRITE)) return p;
    return NULL;
#endif
}
static DWORD WINAPI hook_target(void) { return 0x216; }
static void *export_by_walk(HMODULE m, const char *name, DWORD *in_dir)
{
    BYTE *b = (BYTE *)m;
    IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (h->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT || !dd->VirtualAddress || !dd->Size) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    long lo = 0, hi = (long)ed->NumberOfNames - 1;   /* the names are sorted: a binary search, as loaders do */
    while (lo <= hi) {
        long mid = (lo + hi) / 2;
        int c = strcmp((const char *)b + names[mid], name);
        if (!c) {
            if (ords[mid] >= ed->NumberOfFunctions) return NULL;
            DWORD rva = funcs[ords[mid]];
            *in_dir = rva >= dd->VirtualAddress && rva < dd->VirtualAddress + dd->Size;   /* a forwarder string */
            return b + rva;
        }
        if (c < 0) lo = mid + 1; else hi = mid - 1;
    }
    return NULL;
}
/* review 73b L1: every name in the directory is one GetProcAddress resolves, to the same address */
static void export_dir_matches_getprocaddress_min(HMODULE m, DWORD min_names)
{
    BYTE *b = (BYTE *)m;
    IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames), *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    WORD *ords = (WORD *)(b + ed->AddressOfNameOrdinals);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(h);
    DWORD d_lo = 0, d_hi = 0;
    for (WORD si = 0; si < h->FileHeader.NumberOfSections; si++)
        if (!memcmp(sec[si].Name, ".data", 6)) { d_lo = sec[si].VirtualAddress; d_hi = d_lo + sec[si].Misc.VirtualSize; }
    DWORD bad = 0;
    const char *first = NULL;
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *n = (const char *)b + names[i];
        DWORD rva = funcs[ords[i]];
        void *got = (void *)GetProcAddress(m, n);
        void *want = NULL;
        if (rva >= dd->VirtualAddress && rva < dd->VirtualAddress + dd->Size) {
            /* PE forwarder string (e.g. kernel32 -> NTDLL.Tp*, shlwapi -> shcore.#162) */
            const char *fwd = (const char *)(b + rva);
            const char *dot = strchr(fwd, '.');
            if (dot && dot - fwd < 64) {
                char dll[72];
                snprintf(dll, sizeof dll, "%.*s.dll", (int)(dot - fwd), fwd);
                HMODULE tm = GetModuleHandleA(dll);
                if (tm) {
                    const char *sym = dot + 1;
                    want = (sym[0] == '#') ? (void *)GetProcAddress(tm, MAKEINTRESOURCEA(atoi(sym + 1)))
                                           : (void *)GetProcAddress(tm, sym);
                }
            }
        } else if (d_lo && rva >= d_lo && rva + sizeof(void *) <= d_hi) {
            /* Direct in-image .data export or Wave 861 generic .data table slot holding the host pointer */
            void *slot_ptr = NULL;
            memcpy(&slot_ptr, b + rva, sizeof slot_ptr);
            if (got == (void *)(b + rva)) want = (void *)(b + rva);
            else if (slot_ptr && got == slot_ptr) want = slot_ptr;
        } else {
            want = export_target(b + rva);
        }
        if (!got || got != want) { bad++; if (!first) first = n; }
    }
    CHECK(ed->NumberOfNames >= min_names && !bad);
    if (bad) printf("  %lu names of the directory differ from GetProcAddress, first %s\n", bad, first);
}
static void export_dir_matches_getprocaddress(HMODULE m) { export_dir_matches_getprocaddress_min(m, 501); }
#ifdef _WIN64
/* kernel32!GetProcAddress is code inside kernel32's image, and this program's import, GetProcAddress and the export
 * directory all give it, as on Windows and in Wine: a hook patched over its first bytes runs for every caller. EOS Easy
 * Anti-Cheat's module writes a 14-byte jump at its start (Proton: the only change it makes to any image) and answers the
 * EOS SDK's client-interface lookup, which comes through the SDK's import; bug: imports bound to the function outside the
 * image, the module found no hook site and BattleBit logged "EOS: Unable to get client interface". The hook here copies
 * the instructions it overwrites into a trampoline (they must be plain, position-independent ones), as such hooks do. */
static FARPROC (WINAPI *gpa_tramp)(HMODULE, LPCSTR);
static DWORD gpa_hook_calls;
static FARPROC WINAPI gpa_hook(HMODULE h, LPCSTR name)
{
    gpa_hook_calls++;
    if ((ULONG_PTR)name >> 16 && !strcmp(name, "TitaniaHookProbe")) return (FARPROC)(ULONG_PTR)0x257;
    return gpa_tramp(h, name);
}
static void **own_iat_slot(const char *dll, const char *name)
{
    BYTE *b = (BYTE *)GetModuleHandleA(NULL);
    IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(b + h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
    for (; d->Name; d++) {
        if (_stricmp((char *)b + d->Name, dll)) continue;
        IMAGE_THUNK_DATA *o = (IMAGE_THUNK_DATA *)(b + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        void **iat = (void **)(b + d->FirstThunk);
        for (DWORD i = 0; o[i].u1.AddressOfData; i++)
            if (!IMAGE_SNAP_BY_ORDINAL(o[i].u1.Ordinal) && !strcmp((char *)((IMAGE_IMPORT_BY_NAME *)(b + o[i].u1.AddressOfData))->Name, name)) return &iat[i];
    }
    return NULL;
}
static void test_gpa_in_image(void)
{
    HMODULE k = GetModuleHandleA("kernel32.dll");
    BYTE *kb = (BYTE *)k, *gpa = (BYTE *)GetProcAddress(k, "GetProcAddress");
    IMAGE_NT_HEADERS *kh = (IMAGE_NT_HEADERS *)(kb + ((IMAGE_DOS_HEADER *)kb)->e_lfanew);
    DWORD in_dir = 1;
    CHECK(gpa > kb && gpa + 16 <= kb + kh->OptionalHeader.SizeOfImage);          /* in the image */
    CHECK((BYTE *)export_by_walk(k, "GetProcAddress", &in_dir) == gpa && !in_dir);  /* the directory agrees */
    void **slot = own_iat_slot("kernel32.dll", "GetProcAddress");
    CHECK(slot && *slot == gpa);                                                   /* this program's import agrees */
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(kh), *in = NULL;
    for (WORD i = 0; i < kh->FileHeader.NumberOfSections; i++)
        if ((DWORD)(gpa - kb) >= sec[i].VirtualAddress && (DWORD)(gpa - kb) < sec[i].VirtualAddress + sec[i].Misc.VirtualSize) in = &sec[i];
    CHECK(in && !memcmp(in->Name, ".text", 6) && (in->Characteristics & IMAGE_SCN_MEM_EXECUTE));
    MEMORY_BASIC_INFORMATION mi;
    CHECK(VirtualQuery(gpa, &mi, sizeof mi) == sizeof mi && mi.Type == MEM_IMAGE && mi.AllocationBase == k && mi.Protect == PAGE_EXECUTE_READ);
    /* through it, as through the function: names, ordinals' failure, a bad module, the last error */
    FARPROC (WINAPI *viaptr)(HMODULE, LPCSTR) = (FARPROC (WINAPI *)(HMODULE, LPCSTR))gpa;
    CHECK(viaptr(k, "GetCurrentProcessId") == GetProcAddress(k, "GetCurrentProcessId") && viaptr(k, "GetCurrentProcessId"));
    SetLastError(0);
    CHECK(!viaptr(k, "NoSuchExportAnywhere") && GetLastError() == ERROR_PROC_NOT_FOUND);
    SetLastError(0);
    CHECK(!viaptr((HMODULE)(ULONG_PTR)0x10, "GetCurrentProcessId") && GetLastError() != 0);
    CHECK(!viaptr(k, NULL) && !viaptr(k, (LPCSTR)(ULONG_PTR)0xFFFF));
    /* the caller GetProcAddress sees is still this program (it tail-jumps): gated wglWine* stays hidden from it */
    HMODULE ogl_p = LoadLibraryA("opengl32.dll");
    CHECK(ogl_p && !viaptr(ogl_p, "wglWineExportDmaBufWINE") && GetLastError() == ERROR_PROC_NOT_FOUND);
    if (ogl_p) FreeLibrary(ogl_p);
    /* frameless Win64 prologue: >=14 plain position-independent bytes before the indirect tail jump (so a 14-byte
     * verbatim-copy hook such as EOS EAC's push/mov/ret detour chains cleanly without relocating a RIP-relative jump
     * or hitting int3), [rsp] is the return address at every instruction (leaf unwind rule), no .pdata */
    DWORD64 ib = 0;
    static const BYTE gpa_head[24] = {
        0x4C, 0x8B, 0x04, 0x24,         /* mov r8, [rsp] */
        0x48, 0x89, 0x4C, 0x24, 0x08,   /* mov [rsp+0x08], rcx */
        0x48, 0x89, 0x54, 0x24, 0x10,   /* mov [rsp+0x10], rdx */
        0x48, 0x8B, 0x4C, 0x24, 0x08,   /* mov rcx, [rsp+0x08] */
        0x48, 0x8B, 0x54, 0x24, 0x10,   /* mov rdx, [rsp+0x10] */
    };
    CHECK(!memcmp(gpa, gpa_head, sizeof gpa_head) && gpa[24] == 0xE8 && gpa[29] == 0xCC &&
          RtlLookupFunctionEntry((DWORD64)gpa, &ib, NULL) != NULL && ib == (DWORD64)k);
    /* a verbatim-copy 14-byte detour (like EOS EAC's push/mov/ret hook): copy the first 14 bytes unchanged into a
     * trampoline followed by a 14-byte jump back to gpa + 14, and patch gpa[0..13] with push lo32; mov [rsp+4], hi32; ret */
    BYTE *tr = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE), saved[14];
    CHECK(tr != NULL);
    if (!tr) return;
    memcpy(tr, gpa, 14);
    BYTE *resume = gpa + 14;
    tr[14] = 0xFF; tr[15] = 0x25; memset(tr + 16, 0, 4);
    memcpy(tr + 20, &resume, 8);
    gpa_tramp = (FARPROC (WINAPI *)(HMODULE, LPCSTR))tr;
    DWORD old = 0, tmp = 0;
    CHECK(VirtualProtect(gpa, 14, PAGE_EXECUTE_READWRITE, &old) && old == PAGE_EXECUTE_READ);
    memcpy(saved, gpa, 14);
    ULONG_PTR to = (ULONG_PTR)gpa_hook;
    DWORD lo = (DWORD)to, hi = (DWORD)(to >> 32);
    BYTE hook[14] = { 0x68, 0, 0, 0, 0, 0xC7, 0x44, 0x24, 0x04, 0, 0, 0, 0, 0xC3 };
    memcpy(hook + 1, &lo, 4);
    memcpy(hook + 9, &hi, 4);
    memcpy(gpa, hook, 14);
    FlushInstructionCache(GetCurrentProcess(), gpa, 14);
    gpa_hook_calls = 0;
    CHECK((ULONG_PTR)GetProcAddress(k, "TitaniaHookProbe") == 0x257);              /* the import runs the hook */
    CHECK((ULONG_PTR)viaptr(k, "TitaniaHookProbe") == 0x257);                      /* so does a looked-up pointer */
    CHECK(GetProcAddress(k, "GetCurrentProcessId") == (FARPROC)export_target(export_by_walk(k, "GetCurrentProcessId", &in_dir)));   /* the rest goes on */
    CHECK(gpa_hook_calls == 3);
    SetLastError(0);
    CHECK(!GetProcAddress(k, "NoSuchExportAnywhere") && GetLastError() == ERROR_PROC_NOT_FOUND && gpa_hook_calls == 4);
    memcpy(gpa, saved, 14);
    CHECK(VirtualProtect(gpa, 14, old, &tmp) && tmp == PAGE_EXECUTE_READWRITE);
    CHECK(!GetProcAddress(k, "TitaniaHookProbe") && gpa_hook_calls == 4);          /* unhooked */
    VirtualFree(tr, 0, MEM_RELEASE);
}
#endif
/* a GetProcAddress hook (Steam's overlay, ReShade, RTSS) is the caller of every lookup it forwards: a wine name
 * resolves when a frame above the hook is an allowed module's, and stays hidden when only the program's code and the
 * hook are on the stack (bug: DXVK's lookups behind an overlay's hook got NULL). gpahook.dll stands for the hook, its
 * copy in a Wine-layout directory (<arch>-windows) for an allowed layer. */
typedef FARPROC (WINAPI *gpa_fn)(HMODULE, const char *);
typedef FARPROC (WINAPI *via_fn)(gpa_fn, HMODULE, const char *);
static void test_wine_name_hooks(void)
{
    char tmp[MAX_PATH], top[MAX_PATH], dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(top, sizeof top, "%stt_gpahook_%lu", tmp, GetCurrentProcessId());
    snprintf(dir, sizeof dir, "%s\\%s", top, sizeof(void *) == 8 ? "x86_64-windows" : "i386-windows");
    snprintf(path, sizeof path, "%s\\gpalayer.dll", dir);
    CreateDirectoryA(top, NULL); CreateDirectoryA(dir, NULL);
    CHECK(CopyFileA("gpahook.dll", path, FALSE));
    HMODULE hook = LoadLibraryA("gpahook.dll"), layer = LoadLibraryA(path);
    CHECK(hook && layer && hook != layer);
    if (hook && layer) {
        gpa_fn hook_gpa = (gpa_fn)GetProcAddress(hook, "hook_gpa"), layer_gpa = (gpa_fn)GetProcAddress(layer, "hook_gpa");
        via_fn hook_via = (via_fn)GetProcAddress(hook, "via"), layer_via = (via_fn)GetProcAddress(layer, "via");
        HMODULE k32 = GetModuleHandleA("kernel32.dll"), ogl = LoadLibraryA("opengl32.dll");
        const char *nm = "wglWineExportDmaBufWINE";
        CHECK(ogl != NULL);
        CHECK(layer_gpa(ogl, nm) != NULL);                     /* the layer's own lookup */
        CHECK(layer_via(hook_gpa, ogl, nm) != NULL);           /* layer -> hook -> GetProcAddress */
        SetLastError(0xdeadbeef);
        CHECK(!hook_gpa(ogl, nm) && GetLastError() == ERROR_PROC_NOT_FOUND);   /* program -> hook */
        CHECK(!hook_via(hook_gpa, ogl, nm));                   /* program -> hook -> hook */
        CHECK(hook_gpa(k32, "GetCurrentProcessId") == GetProcAddress(k32, "GetCurrentProcessId"));
        if (ogl) FreeLibrary(ogl);
    }
    if (layer) FreeLibrary(layer);
    if (hook) FreeLibrary(hook);
    DeleteFileA(path); RemoveDirectoryA(dir); RemoveDirectoryA(top);
}
static void test_builtin_export_dir(void)
{
    /* review 73b M1: the directory is built on first access. Before any read it must not look unreadable to
     * VirtualQuery or IsBadReadPtr (both build it first) */
    {
        BYTE *b = (BYTE *)LoadLibraryA("kernelbase.dll");
        IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
        DWORD va = h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        MEMORY_BASIC_INFORMATION mbi;
        CHECK(va && VirtualQuery(b + va, &mbi, sizeof mbi) == sizeof mbi && mbi.State == MEM_COMMIT && mbi.Protect == PAGE_READONLY);
        BYTE *n = (BYTE *)GetModuleHandleA("ntdll.dll");
        h = (IMAGE_NT_HEADERS *)(n + ((IMAGE_DOS_HEADER *)n)->e_lfanew);
        va = h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        CHECK(va && !IsBadReadPtr(n + va, sizeof(IMAGE_EXPORT_DIRECTORY)));
    }
    static const struct { const char *dll, *name; } want[] = { { "ntdll.dll", "LdrUnloadDll" }, { "ntdll.dll", "RtlInitUnicodeString" },
        { "ntdll.dll", "NtClose" }, { "kernel32.dll", "GetEnvironmentStringsW" }, { "kernel32.dll", "CreateFileW" }, { "kernel32.dll", "LoadLibraryA" },
        { "kernel32.dll", "GetProcAddress" }, { "kernelbase.dll", "CreateFileW" } };
    for (unsigned i = 0; i < sizeof want / sizeof want[0]; i++) {
        HMODULE m = LoadLibraryA(want[i].dll);
        DWORD in_dir = 1;
        void *p = m ? export_by_walk(m, want[i].name, &in_dir) : NULL;
        CHECK(p && !in_dir && export_target(p) == (void *)GetProcAddress(m, want[i].name));
        /* the thunk is code of the image: inside it, executable, outside the export data directory */
        IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)((BYTE *)m + ((IMAGE_DOS_HEADER *)m)->e_lfanew);
        MEMORY_BASIC_INFORMATION ti;
        CHECK(p && (BYTE *)p > (BYTE *)m && (BYTE *)p + 16 <= (BYTE *)m + nh->OptionalHeader.SizeOfImage);
        CHECK(p && VirtualQuery(p, &ti, sizeof ti) == sizeof ti && ti.State == MEM_COMMIT && ti.Protect == PAGE_EXECUTE_READ);
        /* review 88 M2: the entry is image memory of its module and lies in an executable .text section */
        MEMORY_BASIC_INFORMATION mi;
        CHECK(p && VirtualQuery(p, &mi, sizeof mi) == sizeof mi && mi.Type == MEM_IMAGE && mi.AllocationBase == (void *)m);
        HMODULE owner = NULL;
        CHECK(p && GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (const char *)p, &owner) && owner == m);
        IMAGE_NT_HEADERS *sh = (IMAGE_NT_HEADERS *)((BYTE *)m + ((IMAGE_DOS_HEADER *)m)->e_lfanew);
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(sh), *in = NULL;
        DWORD rva = p ? (DWORD)((BYTE *)p - (BYTE *)m) : 0;
        for (WORD si = 0; si < sh->FileHeader.NumberOfSections; si++)
            if (rva >= sec[si].VirtualAddress && rva < sec[si].VirtualAddress + sec[si].Misc.VirtualSize) in = &sec[si];
        CHECK(sh->OptionalHeader.SectionAlignment == 0x1000 && sh->OptionalHeader.SizeOfHeaders == 0x1000);
        CHECK(in && (in->Characteristics & IMAGE_SCN_MEM_EXECUTE) && !memcmp(in->Name, ".text", 6));
        CHECK(sh->OptionalHeader.BaseOfCode == in->VirtualAddress && sh->OptionalHeader.SizeOfCode == in->Misc.VirtualSize);
    }
    {   /* M2: the directory, the header and an untouched builtin's header are image memory of the module too */
        BYTE *kb = (BYTE *)GetModuleHandleA("kernel32.dll");
        IMAGE_NT_HEADERS *kh = (IMAGE_NT_HEADERS *)(kb + ((IMAGE_DOS_HEADER *)kb)->e_lfanew);
        MEMORY_BASIC_INFORMATION mi;
        DWORD va = kh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        CHECK(VirtualQuery(kb + va, &mi, sizeof mi) == sizeof mi && mi.Type == MEM_IMAGE && mi.AllocationBase == kb && mi.Protect == PAGE_READONLY);
        CHECK(VirtualQuery(kb, &mi, sizeof mi) == sizeof mi && mi.Type == MEM_IMAGE && mi.AllocationBase == kb && mi.BaseAddress == kb);
        IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(kh);
        CHECK(kh->FileHeader.NumberOfSections >= 2 && !memcmp(sec[0].Name, ".text", 6) && sec[0].VirtualAddress == 0x1000 &&
              (sec[0].Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
              !memcmp(sec[1].Name, ".rdata", 7) && va >= sec[1].VirtualAddress && va < sec[1].VirtualAddress + sec[1].Misc.VirtualSize
              && !(sec[1].Characteristics & IMAGE_SCN_MEM_EXECUTE));
        HMODULE u = GetModuleHandleA("user32.dll") ? GetModuleHandleA("user32.dll") : LoadLibraryA("user32.dll");
        CHECK(u && VirtualQuery(u, &mi, sizeof mi) == sizeof mi && mi.Type == MEM_IMAGE && mi.AllocationBase == (void *)u);
    }
    {   /* a function called through its directory entry, as a program that resolved it by hand calls it */
        DWORD d = 1;
        DWORD (WINAPI *pid)(void) = (DWORD (WINAPI *)(void))export_by_walk(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId", &d);
        HMODULE (WINAPI *gmh)(const char *) = (HMODULE (WINAPI *)(const char *))export_by_walk(GetModuleHandleA("kernel32.dll"), "GetModuleHandleA", &d);
        CHECK(pid && pid() == GetCurrentProcessId());
        CHECK(gmh && gmh("ntdll.dll") == GetModuleHandleA("ntdll.dll") && !gmh("nosuchmodule.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
        /* review 216 M1 + Topic 345: a hook patched over the export before GetCurrentProcessId stays inside that
         * export's 32-byte slot: GetCurrentProcessId still works and the hook runs on both x64 and i386 */
        BYTE *kb = (BYTE *)GetModuleHandleA("kernel32.dll");
        IMAGE_NT_HEADERS *kh2 = (IMAGE_NT_HEADERS *)(kb + ((IMAGE_DOS_HEADER *)kb)->e_lfanew);
        IMAGE_EXPORT_DIRECTORY *ked = (IMAGE_EXPORT_DIRECTORY *)(kb + kh2->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        DWORD *kn = (DWORD *)(kb + ked->AddressOfNames), *kf = (DWORD *)(kb + ked->AddressOfFunctions);
        WORD *ko = (WORD *)(kb + ked->AddressOfNameOrdinals);
        DWORD at = 0;
        while (at < ked->NumberOfNames && strcmp((char *)kb + kn[at], "GetCurrentProcessId")) at++;
        CHECK(at > 0 && at < ked->NumberOfNames);
        if (at > 0 && at < ked->NumberOfNames) {
            BYTE *prev = kb + kf[ko[at - 1]], *next = kb + kf[ko[at]], saved[16], keep_next[16];
            CHECK(next - prev >= 16);   /* the entries do not overlap: room for 16 bytes */
            memcpy(saved, prev, 16); memcpy(keep_next, next, 16);
            DWORD old = 0;
            CHECK(VirtualProtect(prev, 14, PAGE_EXECUTE_READWRITE, &old));
#ifdef _WIN64
            BYTE hook[14] = { 0xFF, 0x25, 0, 0, 0, 0 };
            void *to = (void *)hook_target;
            memcpy(hook + 6, &to, 8);
            memcpy(prev, hook, 14);
#else
            BYTE hook[6] = { 0x68, 0, 0, 0, 0, 0xC3 };   /* push imm32; ret */
            DWORD to = (DWORD)(ULONG_PTR)hook_target;
            memcpy(hook + 1, &to, 4);
            memcpy(prev, hook, 6);
#endif
            FlushInstructionCache(GetCurrentProcess(), prev, 16);
            CHECK(!memcmp(next, keep_next, 16));
            CHECK(pid && pid() == GetCurrentProcessId());
            CHECK(((DWORD (WINAPI *)(void))prev)() == 0x216);   /* the hook itself runs */
            memcpy(prev, saved, 16);
            FlushInstructionCache(GetCurrentProcess(), prev, 16);
            DWORD tmp;
            CHECK(VirtualProtect(prev, 14, old, &tmp) && tmp == PAGE_EXECUTE_READWRITE);
            CHECK(export_target(prev) == (void *)GetProcAddress((HMODULE)kb, (char *)kb + kn[at - 1]));
        }
        /* Internal __wine_* / wglWine* plumbing stays omitted from export directories and gated to allowed
         * callers; cross-DLL wine_* leaks stay absent; public Wine APIs are in ntdll/kernel32 EATs and resolve. */
        HMODULE ogl_w = LoadLibraryA("opengl32.dll");
        static const struct { const char *dll, *name; } hidden[] = {
            { "opengl32.dll", "wglWineExportDmaBufWINE" }, { "opengl32.dll", "wglWineDmaBufExportSupportedWINE" },
            { "kernel32.dll", "wine_get_version" }, { "kernel32.dll", "__wine_unix_call" },
            { "kernelbase.dll", "wine_get_unix_file_name" }, { "kernelbase.dll", "wine_get_dos_file_name" },
            { "kernelbase.dll", "wglWineExportDmaBufWINE" } };
        typedef struct { USHORT Length, MaximumLength; char *Buffer; } ansi_str;
        NTSTATUS (WINAPI *ldr_gpa)(HMODULE, const ansi_str *, ULONG, void **) =
            (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "LdrGetProcedureAddress");
        for (unsigned i = 0; i < sizeof hidden / sizeof hidden[0]; i++) {
            HMODULE m = GetModuleHandleA(hidden[i].dll);
            CHECK(!export_by_walk(m, hidden[i].name, &d));
            /* the wglWine names too (topic 255, bug: GetProcAddress resolved them for every program) */
            SetLastError(0xdeadbeef);
            CHECK(GetProcAddress(m, hidden[i].name) == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
            ansi_str as = { (USHORT)strlen(hidden[i].name), (USHORT)strlen(hidden[i].name) + 1, (char *)hidden[i].name };
            void *out = (void *)1;
            CHECK(ldr_gpa && ldr_gpa(m, &as, 0, &out) == (NTSTATUS)0xC0000139 /* STATUS_ENTRYPOINT_NOT_FOUND */ && !out);
        }
        if (ogl_w) FreeLibrary(ogl_w);
        static const struct { const char *dll, *name; } pub_wine[] = {
            { "ntdll.dll", "wine_get_version" }, { "ntdll.dll", "wine_get_build_id" },
            { "ntdll.dll", "wine_get_host_version" }, { "ntdll.dll", "wine_nt_to_unix_file_name" },
            { "ntdll.dll", "wine_unix_to_nt_file_name" },
            { "ntdll.dll", "__wine_unix_call" }, { "ntdll.dll", "__wine_unix_call_dispatcher" },
            { "ntdll.dll", "__wine_dbg_output" }, { "ntdll.dll", "__wine_dbg_write" },
            { "ntdll.dll", "__wine_get_unix_env" }, { "ntdll.dll", "__wine_set_unix_env" },
            { "kernel32.dll", "wine_get_unix_file_name" }, { "kernel32.dll", "wine_get_dos_file_name" } };
        for (unsigned i = 0; i < sizeof pub_wine / sizeof pub_wine[0]; i++) {
            HMODULE m = GetModuleHandleA(pub_wine[i].dll);
            void *ew = export_by_walk(m, pub_wine[i].name, &d);
            void *gp = (void *)GetProcAddress(m, pub_wine[i].name);
            ansi_str as = { (USHORT)strlen(pub_wine[i].name), (USHORT)strlen(pub_wine[i].name) + 1, (char *)pub_wine[i].name };
            void *lo = NULL;
            CHECK(ew && !d && gp && export_target(ew) == gp);
            CHECK(ldr_gpa && ldr_gpa(m, &as, 0, &lo) == 0 && lo == gp);
        }
        /* a name that only starts like one is no Wine name (a CRT function through ntdll: unaffected) */
        CHECK(GetProcAddress(GetModuleHandleA("ntdll.dll"), "wcslen") != NULL);
        /* _fltused: real in-image .data export on both x64 and i386 (value == 1), matching GetProcAddress */
        void *data = export_by_walk(GetModuleHandleA("ntdll.dll"), "_fltused", &d);
        CHECK(data && data == (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "_fltused") && *(const int *)data == 1);
    }
    HMODULE k = GetModuleHandleA("kernel32.dll");
    DWORD in_dir = 0;
    CHECK(!export_by_walk(k, "NoSuchExportAtAll", &in_dir));
    CHECK(!export_by_walk(k, "", &in_dir));
    /* the directory is self-consistent: its name, counts and sorted names inside the image */
    BYTE *b = (BYTE *)k;
    IMAGE_NT_HEADERS *h = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
    CHECK(dd->VirtualAddress + dd->Size <= h->OptionalHeader.SizeOfImage && !_stricmp((const char *)b + ed->Name, "kernel32.dll"));
    CHECK(ed->Base == 1 && ed->NumberOfNames > 500 && ed->NumberOfFunctions >= ed->NumberOfNames);
    DWORD *names = (DWORD *)(b + ed->AddressOfNames);
    int sorted = 1;
    for (DWORD i = 1; i < ed->NumberOfNames; i++) if (strcmp((const char *)b + names[i - 1], (const char *)b + names[i]) >= 0) sorted = 0;
    CHECK(sorted);
    /* review 73b L1: kernel32's directory lacked nothing GetProcAddress refuses (kernelbase-only names), ntdll's
     * lacked the C-runtime subset and kernelbase's the shlwapi names that GetProcAddress resolves */
    CHECK(!GetProcAddress(k, "AccessCheck") && !export_by_walk(k, "AccessCheck", &in_dir));
    static const struct { const char *dll, *name; } extra[] = { { "ntdll.dll", "memcpy" }, { "ntdll.dll", "_vsnprintf" },
        { "ntdll.dll", "strlen" }, { "ntdll.dll", "_wcsicmp" }, { "kernelbase.dll", "PathFileExistsW" }, { "kernelbase.dll", "StrCmpIW" } };
    for (unsigned i = 0; i < sizeof extra / sizeof extra[0]; i++) {
        HMODULE m = GetModuleHandleA(extra[i].dll);
        void *p = m ? export_by_walk(m, extra[i].name, &in_dir) : NULL;
        CHECK(p && export_target(p) == (void *)GetProcAddress(m, extra[i].name));
    }
    export_dir_matches_getprocaddress(GetModuleHandleA("ntdll.dll"));
    export_dir_matches_getprocaddress(k);
    export_dir_matches_getprocaddress(GetModuleHandleA("kernelbase.dll"));
    /* universal Zw* -> Nt* parity in ntdll (both x64 and i386): every Nt[A-Z]* export except the
     * pure user-mode helpers NtCurrentTeb and NtGetTickCount has a matching Zw* in both GetProcAddress
     * and the PE export directory, resolving to the exact same target as Nt* */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        BYTE *nb = (BYTE *)nt;
        IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)(nb + ((IMAGE_DOS_HEADER *)nb)->e_lfanew);
        IMAGE_EXPORT_DIRECTORY *ned = (IMAGE_EXPORT_DIRECTORY *)(nb + nh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        DWORD *nnames = (DWORD *)(nb + ned->AddressOfNames);
        DWORD zw_checked = 0, zw_bad = 0;
        char zw_first[128] = "";
        for (DWORD i = 0; i < ned->NumberOfNames; i++) {
            const char *nm = (const char *)nb + nnames[i];
            if (nm[0] != 'N' || nm[1] != 't' || nm[2] < 'A' || nm[2] > 'Z') continue;
            if (!strcmp(nm, "NtCurrentTeb") || !strcmp(nm, "NtGetTickCount")) continue;
            char zw[128];
            size_t nl = strlen(nm);
            if (nl >= sizeof zw) continue;
            zw[0] = 'Z'; zw[1] = 'w';
            memcpy(zw + 2, nm + 2, nl - 1);
            void *p_nt = (void *)GetProcAddress(nt, nm);
            void *p_zw = (void *)GetProcAddress(nt, zw);
            void *w_zw = export_by_walk(nt, zw, &in_dir);
            if (!p_nt || p_zw != p_nt || !w_zw || in_dir || export_target(w_zw) != p_zw) {
                zw_bad++;
                if (!zw_first[0]) strcpy(zw_first, zw);
            }
            zw_checked++;
        }
        CHECK(zw_checked > 100 && !zw_bad);
        if (zw_bad) printf("  %lu ntdll Nt*/Zw* mismatches, first %s\n", zw_bad, zw_first);

        /* specific Nt* exports without explicit Zw* table entries resolve via GetProcAddress,
         * LdrGetProcedureAddress, and PE export directory walk on both x64 and i386 */
        typedef struct { USHORT Length, MaximumLength; char *Buffer; } zw_ansi_str;
        NTSTATUS (WINAPI *ldr_gpa)(HMODULE, const zw_ansi_str *, ULONG, void **) =
            (void *)GetProcAddress(nt, "LdrGetProcedureAddress");
        static const char *const synthesized[] = {
            "ZwReadFile", "ZwWriteFile", "ZwDeviceIoControlFile", "ZwFsControlFile",
            "ZwFlushBuffersFile", "ZwDuplicateObject", "ZwWaitForMultipleObjects",
            "ZwDelayExecution", "ZwQuerySystemTime", "ZwQueryPerformanceCounter",
            "ZwFlushProcessWriteBuffers", "ZwYieldExecution", "ZwDeleteKey",
            "ZwCreateIoCompletion", "ZwSetInformationProcess",
        };
        for (unsigned i = 0; i < sizeof synthesized / sizeof synthesized[0]; i++) {
            const char *zn = synthesized[i];
            char nn[64];
            nn[0] = 'N'; nn[1] = 't'; strcpy(nn + 2, zn + 2);
            void *gp = (void *)GetProcAddress(nt, zn);
            void *np = (void *)GetProcAddress(nt, nn);
            void *wp = export_by_walk(nt, zn, &in_dir);
            zw_ansi_str as = { (USHORT)strlen(zn), (USHORT)strlen(zn) + 1, (char *)zn };
            void *lp = NULL;
            CHECK(gp && gp == np && wp && !in_dir && export_target(wp) == gp);
            CHECK(ldr_gpa && ldr_gpa(nt, &as, 0, &lp) == 0 && lp == gp);
        }
        /* execute synthesized Zw* calls (success + invalid-handle misuse) */
        NTSTATUS (WINAPI *pZwQST)(LARGE_INTEGER *) = (void *)GetProcAddress(nt, "ZwQuerySystemTime");
        NTSTATUS (WINAPI *pZwQPC)(LARGE_INTEGER *, LARGE_INTEGER *) = (void *)GetProcAddress(nt, "ZwQueryPerformanceCounter");
        NTSTATUS (WINAPI *pZwYield)(void) = (void *)GetProcAddress(nt, "ZwYieldExecution");
        void (WINAPI *pZwFlushWB)(void) = (void *)GetProcAddress(nt, "ZwFlushProcessWriteBuffers");
        NTSTATUS (WINAPI *pZwRead)(HANDLE, HANDLE, void *, void *, void *, void *, ULONG, LARGE_INTEGER *, ULONG *) =
            (void *)GetProcAddress(nt, "ZwReadFile");
        LARGE_INTEGER now = { 0 }, ctr = { 0 }, freq = { 0 };
        CHECK(pZwQST && pZwQST(&now) == 0 && now.QuadPart > 0x01D0000000000000ll);
        CHECK(pZwQPC && pZwQPC(&ctr, &freq) == 0 && freq.QuadPart > 0);
        if (pZwYield) { NTSTATUS yst = pZwYield(); CHECK(yst == 0 || yst == (NTSTATUS)0x40000024); }
        if (pZwFlushWB) pZwFlushWB();
        struct { ULONG_PTR status; ULONG_PTR info; } iosb = { 0, 0 };
        char rbuf[4];
        CHECK(pZwRead && pZwRead((HANDLE)(ULONG_PTR)0x7FFFFFF0, NULL, NULL, NULL, &iosb, rbuf, sizeof rbuf, NULL, NULL) == (NTSTATUS)0xC0000008);

        /* non-Zw Nt* exports (NtCurrentTeb, NtGetTickCount), malformed names, and kernel32 must NOT resolve */
        static const char *const no_zw[] = { "ZwCurrentTeb", "ZwGetTickCount", "Zw", "Zwclose", "ZwNoSuchSyscallAnywhere" };
        for (unsigned i = 0; i < sizeof no_zw / sizeof no_zw[0]; i++) {
            SetLastError(0xdeadbeef);
            CHECK(!GetProcAddress(nt, no_zw[i]) && GetLastError() == ERROR_PROC_NOT_FOUND);
            CHECK(!export_by_walk(nt, no_zw[i], &in_dir));
        }
        SetLastError(0xdeadbeef);
        CHECK(!GetProcAddress(k, "ZwReadFile") && GetLastError() == ERROR_PROC_NOT_FOUND);
        CHECK(!export_by_walk(k, "ZwReadFile", &in_dir));
    }
#ifdef _WIN64
    test_gpa_in_image();
#endif
    /* Topic 340: user32.dll now carries a full PE export directory (with in-image MEM_IMAGE PAGE_EXECUTE_READ
     * thunks on x64); non-base builtins (e.g. advapi32.dll) remain header-only and must not crash a walker. */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL);
    if (u32) {
        export_dir_matches_getprocaddress(u32);
        void *mbw = export_by_walk(u32, "MessageBoxW", &in_dir);
        CHECK(mbw != NULL && !in_dir && export_target(mbw) == (void *)GetProcAddress(u32, "MessageBoxW"));
        /* Verify all 5 base DLLs return MEM_IMAGE PAGE_EXECUTE_READ in-image addresses from GetProcAddress,
         * and EVERY exported RVA lies strictly inside [0, SizeOfImage) and inside .text / .rdata / .data */
        static const struct { const char *dll, *sym; } base_syms[] = {
            { "ntdll.dll", "RtlNtStatusToDosError" },
            { "kernel32.dll", "GetTickCount" },
            { "kernelbase.dll", "PathFileExistsW" },
            { "user32.dll", "GetSystemMetrics" },
            { "win32u.dll", "NtUserGetKeyState" },
        };
        for (unsigned i = 0; i < sizeof base_syms / sizeof base_syms[0]; i++) {
            HMODULE bm = GetModuleHandleA(base_syms[i].dll);
            if (!bm) bm = LoadLibraryA(base_syms[i].dll);
#ifndef _WIN64
            /* Topic 345 M1: even BEFORE any GetProcAddress/EAT fault on bm, DataDirectory[BASERELOC].Size
             * and .reloc VirtualSize must hold exact reloc_bytes (never 128 KiB LAZY_RELOC) with zero
             * SizeOfBlock == 0 blocks inside [0, DataDirectory[BASERELOC].Size). */
            if (bm) {
                BYTE *mb = (BYTE *)bm;
                IMAGE_NT_HEADERS *bh = (IMAGE_NT_HEADERS *)(mb + ((IMAGE_DOS_HEADER *)mb)->e_lfanew);
                IMAGE_DATA_DIRECTORY *rd = &bh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                IMAGE_SECTION_HEADER *esec = IMAGE_FIRST_SECTION(bh);
                DWORD rsec_vsz = 0, rsec_raw = 0;
                for (WORD si = 0; si < bh->FileHeader.NumberOfSections; si++)
                    if (!memcmp(esec[si].Name, ".reloc", 7)) { rsec_vsz = esec[si].Misc.VirtualSize; rsec_raw = esec[si].SizeOfRawData; }
                CHECK(rd->VirtualAddress != 0 && rd->Size >= 8 && rd->Size < 0x20000);
                CHECK(rsec_vsz == rd->Size && rsec_vsz <= rsec_raw);
                DWORD at = 0, blks = 0, bad_rel = 0;
                while (at < rd->Size) {
                    if (rd->Size - at < 8) { bad_rel++; break; }
                    DWORD pg = 0, bsz = 0;
                    memcpy(&pg, mb + rd->VirtualAddress + at, 4);
                    memcpy(&bsz, mb + rd->VirtualAddress + at + 4, 4);
                    if (!pg || bsz < 8 || (bsz & 3) || bsz > rd->Size - at) { bad_rel++; break; }
                    for (DWORD k = 8; k + 2 <= bsz; k += 2) {
                        WORD e = 0; memcpy(&e, mb + rd->VirtualAddress + at + k, 2);
                        WORD ty = (WORD)(e >> 12);
                        if (ty != 0 && ty != 3) bad_rel++;
                    }
                    blks++;
                    at += bsz;
                }
                CHECK(!bad_rel && blks > 0 && at == rd->Size);
            }
#endif
            void *fn = bm ? (void *)GetProcAddress(bm, base_syms[i].sym) : NULL;
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(bm && fn && VirtualQuery(fn, &mbi, sizeof mbi) == sizeof mbi);
            if (bm && fn) {
                BYTE *mb = (BYTE *)bm;
                IMAGE_NT_HEADERS *bh = (IMAGE_NT_HEADERS *)(mb + ((IMAGE_DOS_HEADER *)mb)->e_lfanew);
                CHECK((BYTE *)fn >= mb && (BYTE *)fn < mb + bh->OptionalHeader.SizeOfImage);
                CHECK(mbi.Type == MEM_IMAGE && mbi.AllocationBase == bm && mbi.Protect == PAGE_EXECUTE_READ);
                IMAGE_DATA_DIRECTORY *edd = &bh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                IMAGE_EXPORT_DIRECTORY *eed = (IMAGE_EXPORT_DIRECTORY *)(mb + edd->VirtualAddress);
                IMAGE_SECTION_HEADER *esec = IMAGE_FIRST_SECTION(bh);
                DWORD t_lo = 0, t_hi = 0, d_lo = 0, d_hi = 0;
                for (WORD si = 0; si < bh->FileHeader.NumberOfSections; si++) {
                    if (!memcmp(esec[si].Name, ".text", 6)) { t_lo = esec[si].VirtualAddress; t_hi = t_lo + esec[si].Misc.VirtualSize; }
                    if (!memcmp(esec[si].Name, ".data", 6)) { d_lo = esec[si].VirtualAddress; d_hi = d_lo + esec[si].Misc.VirtualSize; }
                }
                CHECK(t_lo && t_hi > t_lo && eed->NumberOfNames > 0 && eed->NumberOfFunctions >= eed->NumberOfNames);
                const DWORD *ef = (const DWORD *)(mb + eed->AddressOfFunctions);
                const DWORD *en = (const DWORD *)(mb + eed->AddressOfNames);
                const WORD *eo = (const WORD *)(mb + eed->AddressOfNameOrdinals);
                DWORD bad_rva = 0, moved = 0;
                for (DWORD k = 0; k < eed->NumberOfNames; k++) {
                    DWORD r = ef[eo[k]];
                    int in_text = r >= t_lo && r < t_hi;
                    int in_fwd = r >= edd->VirtualAddress && r < edd->VirtualAddress + edd->Size;
                    int in_data = d_lo && r >= d_lo && r + sizeof(int) <= d_hi;
                    if (!r || r >= bh->OptionalHeader.SizeOfImage || (!in_text && !in_fwd && !in_data)) {
                        /* x86: these four names of the loaded user32 hold ntdll's address, not a forwarder (26100: question 219;
                         * the plain check has 5 there, own-tests rtl.c:2066) */
                        static const char *const fwd[][2] = {
                            { "DefDlgProcA", "NtdllDialogWndProc_A" }, { "DefDlgProcW", "NtdllDialogWndProc_W" },
                            { "DefWindowProcA", "NtdllDefWindowProc_A" }, { "DefWindowProcW", "NtdllDefWindowProc_W" } };
                        int ok = 0;
                        for (int f = 0; sizeof(void *) == 4 && !strcmp(base_syms[i].dll, "user32.dll") && f < 4; f++)
                            ok |= !strcmp((char *)mb + en[k], fwd[f][0]) && mb + r == (BYTE *)GetProcAddress(GetModuleHandleA("ntdll.dll"), fwd[f][1]);
                        if (ok) moved++; else bad_rva++;
                    }
                }
                CHECK(bad_rva == 0);
                CHECK(moved == (sizeof(void *) == 4 && !strcmp(base_syms[i].dll, "user32.dll") ? 4 : 0));
            }
        }
        /* API-set forwarding must resolve to the host base DLL's in-image .text thunk on both x64 and i386 */
        static const struct { const char *apiset, *host, *sym; } apiset_cases[] = {
            { "api-ms-win-security-base-l1-2-0.dll", "kernelbase.dll", "CheckTokenMembershipEx" },
            { "api-ms-win-core-synch-l1-2-0.dll",    "kernelbase.dll", "WaitOnAddress" },
            { "api-ms-win-core-synch-l1-2-0.dll",    "ntdll.dll",      "InitializeCriticalSection" },   /* 26100: kernelbase forwards it to NTDLL.RtlInitializeCriticalSection */
            { "ext-ms-win-ntuser-window-l1-1-0.dll", "user32.dll",     "GetWindowLongPtrW" },
            { "ext-ms-win-ntuser-window-l1-1-0.dll", "ntdll.dll",      "DefWindowProcW" },
        };
        for (unsigned i = 0; i < sizeof apiset_cases / sizeof apiset_cases[0]; i++) {
            HMODULE am = LoadLibraryA(apiset_cases[i].apiset);
            HMODULE hm = GetModuleHandleA(apiset_cases[i].host);
            const char *hsym = !strcmp(apiset_cases[i].sym, "DefWindowProcW") ? "NtdllDefWindowProc_W" :
                               !strcmp(apiset_cases[i].sym, "InitializeCriticalSection") ? "RtlInitializeCriticalSection" : apiset_cases[i].sym;
            void *afn = am ? (void *)GetProcAddress(am, apiset_cases[i].sym) : NULL;
            void *hfn = hm ? (void *)GetProcAddress(hm, hsym) : NULL;
            MEMORY_BASIC_INFORMATION mbi;
            if (!am || !hm || !afn || afn != hfn) printf("%s %s: module %p host %p, address %p host's %p\n",
                apiset_cases[i].apiset, apiset_cases[i].sym, am, hm, afn, hfn);
            CHECK(am && hm && afn && afn == hfn);
            CHECK(afn && VirtualQuery(afn, &mbi, sizeof mbi) == sizeof mbi &&
                  mbi.Type == MEM_IMAGE && mbi.AllocationBase == hm && mbi.Protect == PAGE_EXECUTE_READ);
            if (am) FreeLibrary(am);
        }
    }
    /* Topic 358: ALL non-base builtin DLLs now expose compact, walkable PE export directories
     * (own-table-only without group pollution, tight per-DLL spans, sorted AddressOfNames,
     * MEM_IMAGE PAGE_EXECUTE_READ thunks, and exact i386 .reloc bounds). */
    {
        static const struct {
            const char *dll, *has_sym, *lacks_sym;
            DWORD min_names, max_img_size;
        } nonbase[] = {
            { "rpcrt4.dll",   "RpcStringBindingComposeW", "MessageBoxW",            50,  0x20000 },
            { "advapi32.dll", "RegCloseKey",              "CreateFileW",           200,  0x40000 },
            { "ws2_32.dll",   "WSAStartup",               "MessageBoxW",            50,  0x20000 },
            { "crypt32.dll",  "CertOpenStore",            "CreateFileW",            50,  0x20000 },
            { "bcrypt.dll",   "BCryptGenRandom",          "CreateFileW",            20,  0x20000 },
            { "shlwapi.dll",  "PathFileExistsW",          "MessageBoxW",           100,  0x30000 },
            { "dbghelp.dll",  "SymInitialize",            "MessageBoxW",            50,  0x20000 },
        };
        for (unsigned i = 0; i < sizeof nonbase / sizeof nonbase[0]; i++) {
            HMODULE nm = GetModuleHandleA(nonbase[i].dll);
            if (!nm) nm = LoadLibraryA(nonbase[i].dll);
            CHECK(nm != NULL);
            if (!nm) continue;
            BYTE *mb = (BYTE *)nm;
            IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)(mb + ((IMAGE_DOS_HEADER *)mb)->e_lfanew);
            CHECK(nh->OptionalHeader.SizeOfImage > 0x1000 && nh->OptionalHeader.SizeOfImage <= nonbase[i].max_img_size);
#ifndef _WIN64
            /* Strict i386 .reloc check BEFORE touching .rdata/.text */
            {
                IMAGE_DATA_DIRECTORY *rd = &nh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                IMAGE_SECTION_HEADER *esec = IMAGE_FIRST_SECTION(nh);
                DWORD rsec_vsz = 0, rsec_raw = 0;
                for (WORD si = 0; si < nh->FileHeader.NumberOfSections; si++)
                    if (!memcmp(esec[si].Name, ".reloc", 7)) { rsec_vsz = esec[si].Misc.VirtualSize; rsec_raw = esec[si].SizeOfRawData; }
                CHECK(rd->VirtualAddress != 0 && rd->Size >= 8 && rd->Size <= rsec_raw && rsec_vsz == rd->Size);
                DWORD at = 0, blks = 0, bad_rel = 0;
                while (at < rd->Size) {
                    if (rd->Size - at < 8) { bad_rel++; break; }
                    DWORD pg = 0, bsz = 0;
                    memcpy(&pg, mb + rd->VirtualAddress + at, 4);
                    memcpy(&bsz, mb + rd->VirtualAddress + at + 4, 4);
                    if (!pg || bsz < 8 || (bsz & 3) || bsz > rd->Size - at) { bad_rel++; break; }
                    for (DWORD k = 8; k + 2 <= bsz; k += 2) {
                        WORD e = 0; memcpy(&e, mb + rd->VirtualAddress + at + k, 2);
                        WORD ty = (WORD)(e >> 12);
                        if (ty != 0 && ty != 3) bad_rel++;
                    }
                    blks++;
                    at += bsz;
                }
                CHECK(!bad_rel && blks > 0 && at == rd->Size);
            }
#endif
            IMAGE_DATA_DIRECTORY *edd = &nh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            CHECK(edd->VirtualAddress > 0x1000 && edd->Size > 0 && edd->VirtualAddress + edd->Size <= nh->OptionalHeader.SizeOfImage);
            IMAGE_EXPORT_DIRECTORY *eed = (IMAGE_EXPORT_DIRECTORY *)(mb + edd->VirtualAddress);
            CHECK(eed->Base == 1 && eed->NumberOfNames >= nonbase[i].min_names && eed->NumberOfFunctions >= eed->NumberOfNames);
            CHECK(!_stricmp((const char *)(mb + eed->Name), nonbase[i].dll));
            /* AddressOfNames must be strictly sorted alphabetically for binary search */
            const DWORD *en = (const DWORD *)(mb + eed->AddressOfNames);
            int is_sorted = 1;
            for (DWORD k = 1; k < eed->NumberOfNames; k++)
                if (strcmp((const char *)(mb + en[k - 1]), (const char *)(mb + en[k])) >= 0) is_sorted = 0;
            CHECK(is_sorted);
            /* Own export found & matches GetProcAddress; unrelated group member absent */
            DWORD f_in_dir = 1;
            void *p = export_by_walk(nm, nonbase[i].has_sym, &f_in_dir);
            CHECK(p != NULL && !f_in_dir && export_target(p) == (void *)GetProcAddress(nm, nonbase[i].has_sym));
            CHECK(!export_by_walk(nm, nonbase[i].lacks_sym, &f_in_dir));
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(p && VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi &&
                  mbi.Type == MEM_IMAGE && mbi.AllocationBase == nm && mbi.Protect == PAGE_EXECUTE_READ);
            export_dir_matches_getprocaddress_min(nm, nonbase[i].min_names);
        }
        /* advapi32 must not list kernelbase-only CheckTokenMembershipEx in its PE EAT */
        HMODULE adv = GetModuleHandleA("advapi32.dll");
        CHECK(adv && !export_by_walk(adv, "CheckTokenMembershipEx", &in_dir));
        /* PE forwarders in non-base builtins: shlwapi -> kernel32, imagehlp -> dbghelp */
        HMODULE shl = GetModuleHandleA("shlwapi.dll");
        void *dlfh = shl ? export_by_walk(shl, "DelayLoadFailureHook", &in_dir) : NULL;
        CHECK(dlfh && in_dir && !strcmp((const char *)dlfh, "KERNEL32.DelayLoadFailureHook"));
        CHECK(GetProcAddress(shl, "DelayLoadFailureHook") == GetProcAddress(k, "DelayLoadFailureHook"));
        HMODULE ih = LoadLibraryA("imagehlp.dll");
        void *ih_sym = ih ? export_by_walk(ih, "SymInitialize", &in_dir) : NULL;
        CHECK(ih && ih_sym && in_dir && !strcmp((const char *)ih_sym, "DBGHELP.SymInitialize"));
        CHECK(GetProcAddress(ih, "SymInitialize") == GetProcAddress(GetModuleHandleA("dbghelp.dll"), "SymInitialize"));
        /* Long WinRT builtin DLL name (> 24 chars) fits without truncation */
        HMODULE wnc = LoadLibraryA("windows.networking.connectivity.dll");
        CHECK(wnc != NULL);
        if (wnc) {
            BYTE *wb = (BYTE *)wnc;
            IMAGE_NT_HEADERS *wh = (IMAGE_NT_HEADERS *)(wb + ((IMAGE_DOS_HEADER *)wb)->e_lfanew);
            IMAGE_DATA_DIRECTORY *wdd = &wh->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            CHECK(wdd->VirtualAddress > 0x1000 && wdd->Size > 0);
            IMAGE_EXPORT_DIRECTORY *wed = (IMAGE_EXPORT_DIRECTORY *)(wb + wdd->VirtualAddress);
            CHECK(wed->NumberOfNames > 0 && !_stricmp((const char *)(wb + wed->Name), "windows.networking.connectivity.dll"));
            export_dir_matches_getprocaddress_min(wnc, 1);
            FreeLibrary(wnc);
        }
        /* Review 358 H1: ucrtbase nullptr tombstones (crt_nls_ucrt) must NOT leak from msvcrt into
         * ucrtbase's PE EAT, GetProcAddress, _o_* aliases, or api-ms-win-crt-* sets (while msvcrt keeps them). */
        {
            static const char *const blocked[] = {
                "__crtCompareStringA", "__crtCompareStringW",
                "__crtLCMapStringA", "__crtLCMapStringW", "__crtGetLocaleInfoW",
            };
            HMODULE ms = LoadLibraryA("msvcrt.dll");
            HMODULE uc = LoadLibraryA("ucrtbase.dll");
            HMODULE cl = LoadLibraryA("api-ms-win-crt-locale-l1-1-0.dll");
            CHECK(ms && uc && cl);
            if (ms && uc && cl) {
                for (unsigned bi = 0; bi < sizeof blocked / sizeof blocked[0]; bi++) {
                    const char *sym = blocked[bi];
                    char osym[48];
                    snprintf(osym, sizeof osym, "_o_%s", sym);
                    CHECK(export_by_walk(ms, sym, &in_dir) != NULL && GetProcAddress(ms, sym) != NULL);
                    CHECK(!export_by_walk(uc, sym, &in_dir));
                    CHECK(GetProcAddress(uc, sym) == NULL);
                    CHECK(GetProcAddress(uc, osym) == NULL);
                    CHECK(GetProcAddress(cl, sym) == NULL);
                }
                CHECK(export_by_walk(uc, "malloc", &in_dir) != NULL && GetProcAddress(uc, "malloc") != NULL);
                FreeLibrary(cl);
                FreeLibrary(uc);
                FreeLibrary(ms);
            }
        }
        /* Review 358 M2: kernel32-hosted non-base builtins expose their own compact PE EATs
         * (Win11 26100: netapi32!NetApiBufferFree -> netutils, lz32!LZOpenFileW -> kernel32 are PE forwarders). */
        {
            static const struct { const char *dll, *sym, *lacks; int expect_fwd; } k32_hosted[] = {
                { "netapi32.dll",         "NetApiBufferFree", "CreateFileW", 1 },
                { "bcryptprimitives.dll", "ProcessPrng",      "CreateFileW", 0 },
                { "lz32.dll",             "LZOpenFileW",      "CreateFileW", 1 },
            };
            for (unsigned ki = 0; ki < sizeof k32_hosted / sizeof k32_hosted[0]; ki++) {
                HMODULE hm = LoadLibraryA(k32_hosted[ki].dll);
                CHECK(hm != NULL);
                if (!hm) continue;
                void *wp = export_by_walk(hm, k32_hosted[ki].sym, &in_dir);
                if (k32_hosted[ki].expect_fwd) {
                    CHECK(wp != NULL && in_dir && GetProcAddress(hm, k32_hosted[ki].sym) != NULL);
                } else {
                    CHECK(wp != NULL && !in_dir && export_target(wp) == (void *)GetProcAddress(hm, k32_hosted[ki].sym));
                }
                CHECK(!export_by_walk(hm, k32_hosted[ki].lacks, &in_dir));
                export_dir_matches_getprocaddress_min(hm, 1);
                FreeLibrary(hm);
            }
        }
    }
}

/* ---- RtlIpv6AddressToString(Ex)A/W (src/rtl.cpp): Windows' forms, from Wine's ntdll tests ---- */
static void test_ipv6_text(void)
{
    NTFN(char *, RtlIpv6AddressToStringA, const BYTE *, char *);
    NTFN(WCHAR *, RtlIpv6AddressToStringW, const BYTE *, WCHAR *);
    NTFN(NTSTATUS, RtlIpv6AddressToStringExA, const BYTE *, ULONG, USHORT, char *, ULONG *);
    NTFN(NTSTATUS, RtlIpv6AddressToStringExW, const BYTE *, ULONG, USHORT, WCHAR *, ULONG *);
    if (!pRtlIpv6AddressToStringA || !pRtlIpv6AddressToStringW || !pRtlIpv6AddressToStringExA || !pRtlIpv6AddressToStringExW) return;
    static const struct { WORD w[8]; const char *s; } t[] = {
        { { 0, 0, 0, 0, 0, 0, 0, 0 }, "::" },
        { { 0, 0, 0, 0, 0, 0, 0, 1 }, "::1" },
        { { 0x1111, 0, 0, 0, 0, 0, 0, 0 }, "1111::" },
        { { 0, 0, 1, 0, 0, 0, 0, 0 }, "0:0:1::" },                         /* the longest run, not the first */
        { { 0x1111, 0, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888 }, "1111:0:3333:4444:5555:6666:7777:8888" },   /* one zero stays */
        { { 1, 0, 0, 2, 0, 0, 3, 4 }, "1::2:0:0:3:4" },                    /* equal runs: the first */
        { { 0xabcd, 0xEF01, 0x23, 0x4567, 0x89, 0xab, 0xcd, 0xef }, "abcd:ef01:23:4567:89:ab:cd:ef" },
        { { 0, 0, 0, 0, 0, 0, 0x0d01, 0x4403 }, "::13.1.68.3" },          /* IPv4-compatible */
        { { 0, 0, 0, 0, 0, 0, 0, 0xffff }, "::ffff" },                     /* the 7th group 0: not IPv4 */
        { { 0, 0, 0, 0, 0, 1, 0x0d01, 0x4403 }, "::1:d01:4403" },
        { { 0, 0, 0, 0, 0, 0xffff, 0x0d01, 0x4403 }, "::ffff:13.1.68.3" },  /* IPv4-mapped */
        /* bug: a zero 7th group still got the dotted tail (Wine's tests, verified on Windows: hex groups) */
        { { 0, 0, 0, 0, 0, 0xffff, 0, 0 }, "::ffff:0:0" },
        { { 0, 0, 0, 0, 0, 0xffff, 0, 0x0403 }, "::ffff:0:403" },
        { { 0, 0, 0, 0, 0, 0xffff, 0, 0xffff }, "::ffff:0:ffff" },
        { { 0, 0, 0, 0, 0, 0xffff, 1, 0 }, "::ffff:0.1.0.0" },
        { { 0, 0, 0, 0, 0xffff, 0, 1, 0 }, "::ffff:0:0.1.0.0" },
        { { 0, 0, 0, 0, 0xffff, 0, 0, 0x0102 }, "::ffff:0:0:102" },
        { { 0, 0, 0, 0, 0, 0x5efe, 0, 0 }, "::5efe:0.0.0.0" },
        { { 0, 0, 0, 0, 0x300, 0x5efe, 0x8190, 0x3426 }, "::300:5efe:8190:3426" },
        { { 0, 0, 0, 0, 0xffff, 0, 0x0d01, 0x4403 }, "::ffff:0:13.1.68.3" }, /* IPv4-translated */
        { { 0, 0, 0, 0, 0, 0x5efe, 0x0d01, 0x4403 }, "::5efe:13.1.68.3" },   /* ISATAP */
        { { 0x1111, 0x2222, 0x3333, 0x4444, 0, 0x5efe, 0x0d01, 0x4403 }, "1111:2222:3333:4444:0:5efe:13.1.68.3" },
        { { 0xfe80, 0, 0, 0, 0x200, 0x5efe, 0x0d01, 0x4403 }, "fe80::200:5efe:13.1.68.3" },
        { { 0xfe80, 0, 0, 0, 0x100, 0x5efe, 0x0d01, 0x4403 }, "fe80::100:5efe:d01:4403" },        /* not ISATAP */
    };
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
        BYTE a[16]; char b[64]; WCHAR w[64], ws[64];
        for (int k = 0; k < 8; k++) { a[2 * k] = (BYTE)(t[i].w[k] >> 8); a[2 * k + 1] = (BYTE)t[i].w[k]; }
        memset(b, 'x', sizeof b);
        char *e = pRtlIpv6AddressToStringA(a, b);
        if (strcmp(b, t[i].s) || e != b + strlen(t[i].s)) { printf("FAIL ipv6 %u: \"%s\" want \"%s\"\n", (unsigned)i, b, t[i].s); fails++; }
        for (int k = 0; t[i].s[k] || !k; k++) ws[k] = (WCHAR)t[i].s[k], ws[k + 1] = 0;
        WCHAR *we = pRtlIpv6AddressToStringW(a, w);
        CHECK(!wcscmp(w, ws) && we == w + wcslen(ws));
    }
    BYTE a[16] = { 0 }; a[12] = 13; a[13] = 1; a[14] = 68; a[15] = 3;
    char b[80]; WCHAR w[80]; ULONG len;
    CHECK(pRtlIpv6AddressToStringA(NULL, b) == NULL);
    CHECK(pRtlIpv6AddressToStringA(a, NULL) == (char *)~(ULONG_PTR)0);   /* Windows (Wine's tests): buffer - 1 */
    len = sizeof b;
    CHECK(pRtlIpv6AddressToStringExA(a, 0, 0, b, &len) == ST_OK && !strcmp(b, "::13.1.68.3") && len == 12);
    len = sizeof b;
    CHECK(pRtlIpv6AddressToStringExA(a, 1, 0, b, &len) == ST_OK && !strcmp(b, "::13.1.68.3%1") && len == 14);   /* scope: no brackets */
    len = sizeof b;
    CHECK(pRtlIpv6AddressToStringExA(a, 0xffffbbbb, 0xeeff, b, &len) == ST_OK && !strcmp(b, "[::13.1.68.3%4294949819]:65518") && len == 31);
    len = sizeof b;
    CHECK(pRtlIpv6AddressToStringExA(a, 0, 1, b, &len) == ST_OK && !strcmp(b, "[::13.1.68.3]:256") && len == 18);   /* port in network order */
    len = sizeof w / sizeof w[0];
    CHECK(pRtlIpv6AddressToStringExW(a, 0, 1, w, &len) == ST_OK && !wcscmp(w, L"[::13.1.68.3]:256") && len == 18);
    /* too small: the size needed, nothing written */
    len = 17; strcpy(b, "keep");
    CHECK(pRtlIpv6AddressToStringExA(a, 0, 1, b, &len) == ST_INVALID && len == 18 && !strcmp(b, "keep"));
    len = 0;
    CHECK(pRtlIpv6AddressToStringExA(a, 0, 0, NULL, &len) == ST_INVALID && len == 12);
    len = 18;
    CHECK(pRtlIpv6AddressToStringExA(a, 0, 1, b, &len) == ST_OK && len == 18);   /* exactly enough */
    CHECK(pRtlIpv6AddressToStringExA(NULL, 0, 0, b, &len) == ST_INVALID);
    CHECK(pRtlIpv6AddressToStringExA(a, 0, 0, b, NULL) == ST_INVALID);
    CHECK(pRtlIpv6AddressToStringExW(NULL, 0, 0, w, &len) == ST_INVALID);
}

/* ---- RtlAcquirePrivilege / RtlReleasePrivilege (src/security.cpp) ---- */
static BOOL token_priv_on(HANDLE tok, DWORD luid)
{
    BYTE buf[1024]; DWORD n;
    if (!GetTokenInformation(tok, TokenPrivileges, buf, sizeof buf, &n)) return FALSE;
    TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)buf;
    for (DWORD i = 0; i < tp->PrivilegeCount; i++)
        if (tp->Privileges[i].Luid.LowPart == luid) return (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0;
    return FALSE;
}
static BOOL token_priv_held(HANDLE tok, DWORD luid)
{
    BYTE buf[1024]; DWORD n;
    if (!GetTokenInformation(tok, TokenPrivileges, buf, sizeof buf, &n)) return FALSE;
    TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)buf;
    for (DWORD i = 0; i < tp->PrivilegeCount; i++) if (tp->Privileges[i].Luid.LowPart == luid) return TRUE;
    return FALSE;
}
/* a thread that acquires a privilege (impersonating) and hands the state over */
static NTSTATUS (WINAPI *acq_fn)(const ULONG *, ULONG, ULONG, void **);
static ULONG acq_priv;
static void *acq_state;
static HANDLE acq_go;
static DWORD WINAPI acq_thread(void *stay)
{
    acq_fn(&acq_priv, 1, 0, &acq_state);
    if (stay) WaitForSingleObject(acq_go, 10000);
    return 0;
}
static void test_acquire_privilege(void)
{
    NTFN(NTSTATUS, RtlAcquirePrivilege, const ULONG *, ULONG, ULONG, void **);
    NTFN(void, RtlReleasePrivilege, void *);
    if (!pRtlAcquirePrivilege || !pRtlReleasePrivilege) return;
    HANDLE proc, thr;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &proc));
    /* a privilege the token holds disabled: SeShutdownPrivilege (19) or, elevated, another held one */
    ULONG priv = 19;
    if (!token_priv_held(proc, priv) || token_priv_on(proc, priv)) priv = 25;   /* SeUndockPrivilege */
    CHECK(token_priv_held(proc, priv) && !token_priv_on(proc, priv));
    void *st = (void *)1;
    /* thread mode without a thread token: the thread impersonates a copy with the privilege on */
    CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr) && GetLastError() == ERROR_NO_TOKEN);
    CHECK(pRtlAcquirePrivilege(&priv, 1, 0, &st) == ST_OK && st && st != (void *)1);
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr));
    CHECK(token_priv_on(thr, priv));
    CHECK(!token_priv_on(proc, priv));                         /* the process token is left alone */
    CloseHandle(thr);
    pRtlReleasePrivilege(st);
    CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr) && GetLastError() == ERROR_NO_TOKEN);
    /* process mode: the process token itself, put back on release */
    CHECK(pRtlAcquirePrivilege(&priv, 1, 2, &st) == ST_OK);
    CHECK(token_priv_on(proc, priv));
    CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr));
    pRtlReleasePrivilege(st);
    CHECK(!token_priv_on(proc, priv));
    /* with a thread token: adjusted in place and restored; REVERT impersonates a fresh copy instead */
    CHECK(ImpersonateSelf(SecurityImpersonation));
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr));
    CHECK(pRtlAcquirePrivilege(&priv, 1, 0, &st) == ST_OK);
    CHECK(token_priv_on(thr, priv));
    pRtlReleasePrivilege(st);
    CHECK(!token_priv_on(thr, priv));
    CHECK(pRtlAcquirePrivilege(&priv, 1, 1, &st) == ST_OK);
    CHECK(!token_priv_on(thr, priv));                          /* the old token is untouched */
    HANDLE thr2;
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr2) && token_priv_on(thr2, priv));
    CloseHandle(thr2);
    pRtlReleasePrivilege(st);
    CHECK(OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr2) && !token_priv_on(thr2, priv));   /* the old one is back */
    CloseHandle(thr2);
    CloseHandle(thr);
    RevertToSelf();
    /* a privilege not held: STATUS_PRIVILEGE_NOT_HELD, nothing changed, no state */
    ULONG two[2] = { priv, 2 /* SeCreateTokenPrivilege */ };
    st = (void *)1;
    CHECK(pRtlAcquirePrivilege(two, 2, 2, &st) == (NTSTATUS)0xC0000061 && st == (void *)1);
    CHECK(!token_priv_on(proc, priv));                         /* the held one was put back */
    CHECK(pRtlAcquirePrivilege(two + 1, 1, 0, &st) == (NTSTATUS)0xC0000061);
    CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr) && GetLastError() == ERROR_NO_TOKEN);
    /* unknown flags */
    CHECK(pRtlAcquirePrivilege(&priv, 1, 4, &st) == ST_INVALID);
    /* released on another thread: Windows restores the old token on the calling thread; the acquiring one keeps
     * its impersonation (bug: the state kept the acquiring thread's pointer and changed that thread) */
    acq_fn = pRtlAcquirePrivilege; acq_priv = priv; acq_state = NULL;
    acq_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, acq_thread, (void *)1, 0, NULL);
    for (int i = 0; i < 500 && !acq_state; i++) Sleep(10);
    CHECK(acq_state != NULL);
    CHECK(ImpersonateSelf(SecurityImpersonation));             /* this thread impersonates too */
    if (acq_state) pRtlReleasePrivilege(acq_state);
    CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr) && GetLastError() == ERROR_NO_TOKEN);   /* ours: the old (none) */
    CHECK(OpenThreadToken(t, TOKEN_QUERY, TRUE, &thr) && token_priv_on(thr, priv));                            /* its own: untouched */
    CloseHandle(thr);
    SetEvent(acq_go);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    RevertToSelf();
    /* bug: releasing after the acquiring thread ended wrote to its freed thread structure */
    acq_state = NULL;
    t = CreateThread(NULL, 0, acq_thread, NULL, 0, NULL);
    WaitForSingleObject(t, 10000); CloseHandle(t);
    Sleep(50);
    CHECK(acq_state != NULL);
    if (acq_state) pRtlReleasePrivilege(acq_state);
    CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &thr) && GetLastError() == ERROR_NO_TOKEN);
    CloseHandle(acq_go);
    CloseHandle(proc);
}

#ifndef _WIN64
/* ---- ntdll's x86 64-bit integer helpers (src/msvcrt_math32.cpp) ---- */
static long long call_shift(void *fn, long long v, unsigned char n)
{
    unsigned lo = (unsigned)v, hi = (unsigned)((unsigned long long)v >> 32);
    __asm__ volatile("call *%2" : "+a"(lo), "+d"(hi) : "r"(fn), "c"((unsigned)n) : "memory", "cc");
    return (long long)((unsigned long long)hi << 32 | lo);
}
static long long call_dvrm(void *fn, long long a, long long b, long long *rem)
{
    unsigned args[4] = { (unsigned)a, (unsigned)((unsigned long long)a >> 32), (unsigned)b, (unsigned)((unsigned long long)b >> 32) };
    unsigned lo, hi, rlo, rhi;
    __asm__ volatile("pushl %%ebx\n\tpushl 12(%%esi)\n\tpushl 8(%%esi)\n\tpushl 4(%%esi)\n\tpushl (%%esi)\n\tcall *%%edi\n\tmovl %%ebx, %%esi\n\tpopl %%ebx"
                     : "=a"(lo), "=d"(hi), "=c"(rlo), "=S"(rhi)
                     : "S"(args), "D"(fn)
                     : "memory", "cc");
    *rem = (long long)((unsigned long long)rhi << 32 | rlo);
    return (long long)((unsigned long long)hi << 32 | lo);
}
static jmp_buf div0_jb;
static volatile DWORD div0_code;
static LONG WINAPI div0_veh(EXCEPTION_POINTERS *ep) { div0_code = ep->ExceptionRecord->ExceptionCode; longjmp(div0_jb, 1); }
static void test_int64_helpers(void)
{
    typedef long long (WINAPI *bin_t)(long long, long long);
    bin_t mul = (bin_t)get("ntdll.dll", "_allmul"), div = (bin_t)get("ntdll.dll", "_alldiv"), rem = (bin_t)get("ntdll.dll", "_allrem");
    bin_t udiv = (bin_t)get("ntdll.dll", "_aulldiv"), urem = (bin_t)get("ntdll.dll", "_aullrem");
    void *shl = get("ntdll.dll", "_allshl"), *shr = get("ntdll.dll", "_allshr"), *ushr = get("ntdll.dll", "_aullshr");
    void *dvrm = get("ntdll.dll", "_alldvrm"), *udvrm = get("ntdll.dll", "_aulldvrm");
    if (!mul || !div || !rem || !udiv || !urem || !shl || !shr || !ushr || !dvrm || !udvrm) return;
    CHECK(mul(0x100000001LL, 0x100000001LL) == 0x200000001LL);
    CHECK(mul(-3, 0x123456789LL) == -0x369d0369bLL);
    CHECK(div(-7, 2) == -3 && rem(-7, 2) == -1);               /* truncation, the remainder has the dividend's sign */
    CHECK(div(7, -2) == -3 && rem(7, -2) == 1);
    CHECK(div(0x7fffffffffffffffLL, 0x100000000LL) == 0x7fffffff);
    CHECK(div((long long)0x8000000000000000ULL, -1) == (long long)0x8000000000000000ULL && rem((long long)0x8000000000000000ULL, -1) == 0);   /* no overflow fault */
    CHECK((unsigned long long)udiv(-1LL, 3) == 0x5555555555555555ULL && urem(-1LL, 10) == 5);
    long long r;
    CHECK(call_dvrm(dvrm, -100000000007LL, 10, &r) == -10000000000LL && r == -7);
    CHECK(call_dvrm(udvrm, -1LL, 0x100000000LL, &r) == 0xffffffffLL && r == 0xffffffffLL);
    CHECK(call_shift(shl, 1, 0) == 1 && call_shift(shl, 1, 31) == 0x80000000LL && call_shift(shl, 1, 32) == 0x100000000LL);
    CHECK(call_shift(shl, 0x123456789LL, 36) == 0x3456789000000000LL);
    CHECK(call_shift(shl, 1, 63) == (long long)0x8000000000000000ULL && call_shift(shl, 1, 64) == 0 && call_shift(shl, 1, 200) == 0);   /* not modulo 64 */
    CHECK(call_shift(shr, -256, 4) == -16 && call_shift(shr, (long long)0x8000000000000000ULL, 40) == -0x800000LL);
    CHECK(call_shift(shr, -1, 64) == -1 && call_shift(shr, 5, 64) == 0 && call_shift(shr, 0x7fffffffffffffffLL, 62) == 1);
    CHECK(call_shift(ushr, -1, 4) == 0x0fffffffffffffffLL && call_shift(ushr, -1, 40) == 0xffffffLL && call_shift(ushr, -1, 64) == 0);
    /* division by zero raises EXCEPTION_INT_DIVIDE_BY_ZERO */
    void *h = AddVectoredExceptionHandler(1, div0_veh);
    div0_code = 0;
    if (!setjmp(div0_jb)) { volatile long long z = 0; div(1, z); CHECK(0); }
    RemoveVectoredExceptionHandler(h);
    CHECK(div0_code == EXCEPTION_INT_DIVIDE_BY_ZERO);
}
#endif

/* review 88 L1: the directory is built in the fault handler of the first reader. 16 threads read kernelbase's
 * untouched directory at once while the main thread suspends and resumes them: every thread must get the right
 * function and finish (the builder cannot be left suspended halfway with the others spinning on it) */
static HANDLE race_go;
static volatile LONG race_ok;
static DWORD WINAPI race_reader(void *p)
{
    (void)p;
    WaitForSingleObject(race_go, INFINITE);
    DWORD d = 1;
    ULONGLONG (WINAPI *tick)(void) = (ULONGLONG (WINAPI *)(void))export_by_walk(GetModuleHandleA("kernelbase.dll"), "GetTickCount64", &d);
    if (tick && !d && export_target((void *)tick) == (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "GetTickCount64")
        && tick() - GetTickCount64() + 1000 <= 2000) InterlockedIncrement(&race_ok);
    return 0;
}
static int export_dir_race(void)
{
    HANDLE th[16];
    race_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    LoadLibraryA("kernelbase.dll");
    for (int i = 0; i < 16; i++) th[i] = CreateThread(NULL, 0, race_reader, NULL, 0, NULL);
    SetEvent(race_go);
    for (int r = 0; r < 200; r++) {
        HANDLE t = th[r % 16];
        if (SuspendThread(t) != (DWORD)-1) ResumeThread(t);
    }
    CHECK(WaitForMultipleObjects(16, th, TRUE, 20000) == WAIT_OBJECT_0);
    CHECK(race_ok == 16);
    if (!fails) printf("RTL RACE OK\n");
    return fails != 0;
}

/* Topic 368 P0-A: native DLL A importing builtin api-ms-win-crt-heap-l1-1-0.dll (which forwards to
 * native ucrtbase.dll B) must run DllMain(B, PROCESS_ATTACH) before DllMain(A, PROCESS_ATTACH),
 * DllMain(A, PROCESS_DETACH) before DllMain(B, PROCESS_DETACH) at ExitProcess, and GetModuleHandleA
 * ("ucrtbase.dll") must NOT auto-load native ucrtbase.dll from disk. Uses a tiny CRT-free PE runner
 * so ucrtbase.dll is not preloaded by mingw CRT startup. */
typedef struct { BYTE *buf; DWORD rva, pos; } code_emit;
static void ce_u8(code_emit *e, BYTE v) { e->buf[e->pos++] = v; }
static void ce_u32(code_emit *e, DWORD v) { memcpy(e->buf + e->pos, &v, 4); e->pos += 4; }
static void ce_i32(code_emit *e, INT32 v) { memcpy(e->buf + e->pos, &v, 4); e->pos += 4; }
#ifdef _WIN64
static void ce_lea_rip(code_emit *e, BYTE rex, BYTE modrm, DWORD target_rva)
{
    ce_u8(e, rex); ce_u8(e, 0x8D); ce_u8(e, modrm);
    INT32 disp = (INT32)(target_rva - (e->rva + e->pos + 4));
    ce_i32(e, disp);
}
static void ce_call_iat(code_emit *e, DWORD iat_rva)
{
    ce_u8(e, 0xFF); ce_u8(e, 0x15);
    INT32 disp = (INT32)(iat_rva - (e->rva + e->pos + 4));
    ce_i32(e, disp);
}
#else
static void ce_push_pic_addr(code_emit *e, DWORD pic_rva, DWORD target_rva)
{
    ce_u8(e, 0x8D); ce_u8(e, 0x83); ce_i32(e, (INT32)(target_rva - pic_rva)); /* lea eax, [ebx + disp] */
    ce_u8(e, 0x50);                                                            /* push eax */
}
static void ce_call_pic_iat(code_emit *e, DWORD pic_rva, DWORD iat_rva)
{
    ce_u8(e, 0xFF); ce_u8(e, 0x93); ce_i32(e, (INT32)(iat_rva - pic_rva)); /* call dword ptr [ebx + disp] */
}
#endif
static BOOL fwd_write_raw_pe(const char *path, BOOL is_dll,
                             const char *exp_dll, const char *exp_sym,
                             const char *imp1_dll, const char *const *imp1_syms, int n_imp1,
                             const char *imp2_dll, const char *imp2_sym,
                             const char *str0, const char *str1, const char *str2,
                             void (*emit_fn)(code_emit *e))
{
    const DWORD PSZ = (DWORD)sizeof(ULONG_PTR);
    const DWORD R_IAT1 = BI_DATA + 0x00, R_IAT2 = BI_DATA + 0x20;
    const DWORD R_EXP_FN = BI_DATA + 0x40, R_CODE = BI_DATA + 0x80;
    const DWORD R_STR0 = BI_DATA + 0x100, R_STR1 = BI_DATA + 0x140, R_STR2 = BI_DATA + 0x180;
    const DWORD R_ILT1 = BI_DATA + 0x300, R_ILT2 = BI_DATA + 0x340;
    const DWORD R_DLL1 = BI_DATA + 0x400, R_DLL2 = BI_DATA + 0x440;
    const DWORD R_HINT0 = BI_DATA + 0x480;
    bi_build();
    IMAGE_NT_HEADERS *nt = bi_nt();
    IMAGE_OPTIONAL_HEADER *oh = &nt->OptionalHeader;
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    if (!is_dll) nt->FileHeader.Characteristics &= ~IMAGE_FILE_DLL;
    s->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA |
                         IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC] = (IMAGE_DATA_DIRECTORY){ 0, 0 };
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE] = (IMAGE_DATA_DIRECTORY){ 0, 0 };
    oh->AddressOfEntryPoint = R_CODE;
    memset(bi + BI_DATA, 0, 0x1000);
    if (exp_dll && exp_sym) {
        strcpy((char *)bi + BI_EXPNAME, exp_dll);
        strcpy((char *)bi + BI_SYMNAME, exp_sym);
        bi[R_EXP_FN] = 0xC3;
    } else {
        oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT] = (IMAGE_DATA_DIRECTORY){ 0, 0 };
    }
    memset(bi + BI_IMP, 0, 3 * sizeof(IMAGE_IMPORT_DESCRIPTOR));
    IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(bi + BI_IMP);
    int nd = 0;
    if (imp1_dll && n_imp1 > 0) {
        d[nd].OriginalFirstThunk = R_ILT1; d[nd].Name = R_DLL1; d[nd].FirstThunk = R_IAT1;
        strcpy((char *)bi + R_DLL1, imp1_dll);
        for (int i = 0; i < n_imp1; i++) {
            DWORD hr = R_HINT0 + (DWORD)i * 0x40u;
            strcpy((char *)bi + hr + 2, imp1_syms[i]);
            *(ULONG_PTR *)(bi + R_ILT1 + i * PSZ) = hr;
            *(ULONG_PTR *)(bi + R_IAT1 + i * PSZ) = hr;
        }
        nd++;
    }
    if (imp2_dll && imp2_sym) {
        d[nd].OriginalFirstThunk = R_ILT2; d[nd].Name = R_DLL2; d[nd].FirstThunk = R_IAT2;
        strcpy((char *)bi + R_DLL2, imp2_dll);
        DWORD hr = R_HINT0 + 0x100u;
        strcpy((char *)bi + hr + 2, imp2_sym);
        *(ULONG_PTR *)(bi + R_ILT2) = hr;
        *(ULONG_PTR *)(bi + R_IAT2) = hr;
        nd++;
    }
    oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT] = nd
        ? (IMAGE_DATA_DIRECTORY){ BI_IMP, (DWORD)((nd + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR)) }
        : (IMAGE_DATA_DIRECTORY){ 0, 0 };
    if (str0) strcpy((char *)bi + R_STR0, str0);
    if (str1) strcpy((char *)bi + R_STR1, str1);
    if (str2) strcpy((char *)bi + R_STR2, str2);
    code_emit ce = { bi + R_CODE, R_CODE, 0 };
    emit_fn(&ce);
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    DWORD w = 0;
    BOOL ok = WriteFile(f, bi, sizeof bi, &w, NULL) && w == sizeof bi;
    CloseHandle(f);
    return ok;
}
static void emit_ucrt_dllmain(code_emit *e)
{
    const DWORD R_IAT_SETENV = BI_DATA + 0x00, R_STR_VAR = BI_DATA + 0x100, R_STR_ONE = BI_DATA + 0x140;
#ifdef _WIN64
    ce_u8(e, 0x48); ce_u8(e, 0x83); ce_u8(e, 0xEC); ce_u8(e, 0x28); /* sub rsp, 0x28 */
    ce_u8(e, 0x83); ce_u8(e, 0xFA); ce_u8(e, 0x01);                 /* cmp edx, 1 */
    ce_u8(e, 0x75); DWORD j1 = e->pos; ce_u8(e, 0);                 /* jne check_detach */
    ce_lea_rip(e, 0x48, 0x0D, R_STR_VAR);                           /* lea rcx, "TT_B" */
    ce_lea_rip(e, 0x48, 0x15, R_STR_ONE);                           /* lea rdx, "1" */
    ce_call_iat(e, R_IAT_SETENV);
    ce_u8(e, 0xEB); DWORD j2 = e->pos; ce_u8(e, 0);                 /* jmp ret1 */
    e->buf[j1] = (BYTE)(e->pos - (j1 + 1));
    ce_u8(e, 0x85); ce_u8(e, 0xD2);                                 /* test edx, edx */
    ce_u8(e, 0x75); DWORD j3 = e->pos; ce_u8(e, 0);                 /* jne ret1 */
    ce_lea_rip(e, 0x48, 0x0D, R_STR_VAR);                           /* lea rcx, "TT_B" */
    ce_u8(e, 0x31); ce_u8(e, 0xD2);                                 /* xor edx, edx */
    ce_call_iat(e, R_IAT_SETENV);
    e->buf[j2] = (BYTE)(e->pos - (j2 + 1));
    e->buf[j3] = (BYTE)(e->pos - (j3 + 1));
    ce_u8(e, 0xB8); ce_u32(e, 1);                                   /* mov eax, 1 */
    ce_u8(e, 0x48); ce_u8(e, 0x83); ce_u8(e, 0xC4); ce_u8(e, 0x28); /* add rsp, 0x28 */
    ce_u8(e, 0xC3);                                                 /* ret */
#else
    ce_u8(e, 0x53);                                                 /* push ebx */
    ce_u8(e, 0xE8); ce_u32(e, 0);                                   /* call $+5 */
    DWORD pic = e->rva + e->pos;
    ce_u8(e, 0x5B);                                                 /* pop ebx */
    ce_u8(e, 0x8B); ce_u8(e, 0x44); ce_u8(e, 0x24); ce_u8(e, 0x0C); /* mov eax, [esp+12] (reason) */
    ce_u8(e, 0x83); ce_u8(e, 0xF8); ce_u8(e, 0x01);                 /* cmp eax, 1 */
    ce_u8(e, 0x75); DWORD j1 = e->pos; ce_u8(e, 0);
    ce_push_pic_addr(e, pic, R_STR_ONE);
    ce_push_pic_addr(e, pic, R_STR_VAR);
    ce_call_pic_iat(e, pic, R_IAT_SETENV);
    ce_u8(e, 0xEB); DWORD j2 = e->pos; ce_u8(e, 0);
    e->buf[j1] = (BYTE)(e->pos - (j1 + 1));
    ce_u8(e, 0x85); ce_u8(e, 0xC0);                                 /* test eax, eax */
    ce_u8(e, 0x75); DWORD j3 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0x6A); ce_u8(e, 0x00);                                 /* push 0 */
    ce_push_pic_addr(e, pic, R_STR_VAR);
    ce_call_pic_iat(e, pic, R_IAT_SETENV);
    e->buf[j2] = (BYTE)(e->pos - (j2 + 1));
    e->buf[j3] = (BYTE)(e->pos - (j3 + 1));
    ce_u8(e, 0xB8); ce_u32(e, 1);                                   /* mov eax, 1 */
    ce_u8(e, 0x5B);                                                 /* pop ebx */
    ce_u8(e, 0xC2); ce_u8(e, 0x0C); ce_u8(e, 0x00);                 /* ret 12 */
#endif
}
static void emit_client_dllmain(code_emit *e)
{
    const DWORD PSZ = (DWORD)sizeof(ULONG_PTR);
    const DWORD R_IAT_GETENV = BI_DATA + 0x00, R_IAT_MKDIR = BI_DATA + PSZ;
    const DWORD R_STR_VAR = BI_DATA + 0x100, R_STR_DIR = BI_DATA + 0x180;
#ifdef _WIN64
    ce_u8(e, 0x48); ce_u8(e, 0x83); ce_u8(e, 0xEC); ce_u8(e, 0x28); /* sub rsp, 0x28 */
    ce_u8(e, 0x83); ce_u8(e, 0xFA); ce_u8(e, 0x01);                 /* cmp edx, 1 */
    ce_u8(e, 0x75); DWORD j1 = e->pos; ce_u8(e, 0);                 /* jne check_detach */
    ce_lea_rip(e, 0x48, 0x0D, R_STR_VAR);                           /* lea rcx, "TT_B" */
    ce_u8(e, 0x31); ce_u8(e, 0xD2);                                 /* xor edx, edx */
    ce_u8(e, 0x45); ce_u8(e, 0x31); ce_u8(e, 0xC0);                 /* xor r8d, r8d */
    ce_call_iat(e, R_IAT_GETENV);
    ce_u8(e, 0x85); ce_u8(e, 0xC0);                                 /* test eax, eax */
    ce_u8(e, 0x0F); ce_u8(e, 0x95); ce_u8(e, 0xC0);                 /* setne al */
    ce_u8(e, 0x0F); ce_u8(e, 0xB6); ce_u8(e, 0xC0);                 /* movzx eax, al */
    ce_u8(e, 0x48); ce_u8(e, 0x83); ce_u8(e, 0xC4); ce_u8(e, 0x28); /* add rsp, 0x28 */
    ce_u8(e, 0xC3);                                                 /* ret */
    e->buf[j1] = (BYTE)(e->pos - (j1 + 1));
    ce_u8(e, 0x85); ce_u8(e, 0xD2);                                 /* test edx, edx */
    ce_u8(e, 0x75); DWORD j2 = e->pos; ce_u8(e, 0);                 /* jne ret1 */
    ce_lea_rip(e, 0x48, 0x0D, R_STR_VAR);
    ce_u8(e, 0x31); ce_u8(e, 0xD2);
    ce_u8(e, 0x45); ce_u8(e, 0x31); ce_u8(e, 0xC0);
    ce_call_iat(e, R_IAT_GETENV);
    ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x74); DWORD j3 = e->pos; ce_u8(e, 0);                 /* je ret1 (B already detached!) */
    ce_lea_rip(e, 0x48, 0x0D, R_STR_DIR);                           /* lea rcx, detach_ok_dir */
    ce_u8(e, 0x31); ce_u8(e, 0xD2);                                 /* xor edx, edx */
    ce_call_iat(e, R_IAT_MKDIR);
    e->buf[j2] = (BYTE)(e->pos - (j2 + 1));
    e->buf[j3] = (BYTE)(e->pos - (j3 + 1));
    ce_u8(e, 0xB8); ce_u32(e, 1);
    ce_u8(e, 0x48); ce_u8(e, 0x83); ce_u8(e, 0xC4); ce_u8(e, 0x28);
    ce_u8(e, 0xC3);
#else
    ce_u8(e, 0x53);
    ce_u8(e, 0xE8); ce_u32(e, 0);
    DWORD pic = e->rva + e->pos;
    ce_u8(e, 0x5B);
    ce_u8(e, 0x8B); ce_u8(e, 0x44); ce_u8(e, 0x24); ce_u8(e, 0x0C); /* mov eax, [esp+12] */
    ce_u8(e, 0x83); ce_u8(e, 0xF8); ce_u8(e, 0x01);                 /* cmp eax, 1 */
    ce_u8(e, 0x75); DWORD j1 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0x6A); ce_u8(e, 0x00);                                 /* push 0 */
    ce_u8(e, 0x6A); ce_u8(e, 0x00);                                 /* push 0 */
    ce_push_pic_addr(e, pic, R_STR_VAR);
    ce_call_pic_iat(e, pic, R_IAT_GETENV);
    ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x0F); ce_u8(e, 0x95); ce_u8(e, 0xC0);
    ce_u8(e, 0x0F); ce_u8(e, 0xB6); ce_u8(e, 0xC0);
    ce_u8(e, 0x5B);
    ce_u8(e, 0xC2); ce_u8(e, 0x0C); ce_u8(e, 0x00);
    e->buf[j1] = (BYTE)(e->pos - (j1 + 1));
    ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x75); DWORD j2 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0x6A); ce_u8(e, 0x00);
    ce_u8(e, 0x6A); ce_u8(e, 0x00);
    ce_push_pic_addr(e, pic, R_STR_VAR);
    ce_call_pic_iat(e, pic, R_IAT_GETENV);
    ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x74); DWORD j3 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0x6A); ce_u8(e, 0x00);
    ce_push_pic_addr(e, pic, R_STR_DIR);
    ce_call_pic_iat(e, pic, R_IAT_MKDIR);
    e->buf[j2] = (BYTE)(e->pos - (j2 + 1));
    e->buf[j3] = (BYTE)(e->pos - (j3 + 1));
    ce_u8(e, 0xB8); ce_u32(e, 1);
    ce_u8(e, 0x5B);
    ce_u8(e, 0xC2); ce_u8(e, 0x0C); ce_u8(e, 0x00);
#endif
}
static void emit_fwd_runner(code_emit *e)
{
    const DWORD PSZ = (DWORD)sizeof(ULONG_PTR);
    const DWORD R_IAT_GMH = BI_DATA + 0x00, R_IAT_LL = BI_DATA + PSZ, R_IAT_EXIT = BI_DATA + 2 * PSZ;
    const DWORD R_STR_UCRT = BI_DATA + 0x100, R_STR_CLI = BI_DATA + 0x140;
#ifdef _WIN64
    ce_u8(e, 0x48); ce_u8(e, 0x83); ce_u8(e, 0xEC); ce_u8(e, 0x28);
    /* 1. GetModuleHandleA("ucrtbase.dll") must be NULL (never auto-load native DLL from disk) */
    ce_lea_rip(e, 0x48, 0x0D, R_STR_UCRT);
    ce_call_iat(e, R_IAT_GMH);
    ce_u8(e, 0x48); ce_u8(e, 0x85); ce_u8(e, 0xC0);                 /* test rax, rax */
    ce_u8(e, 0x74); DWORD j1 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0xB9); ce_u32(e, 13);                                  /* mov ecx, 13 */
    ce_call_iat(e, R_IAT_EXIT);
    e->buf[j1] = (BYTE)(e->pos - (j1 + 1));
    /* 2. LoadLibraryA("fwd_client.dll"): must run ucrtbase.dll DllMain before fwd_client.dll DllMain */
    ce_lea_rip(e, 0x48, 0x0D, R_STR_CLI);
    ce_call_iat(e, R_IAT_LL);
    ce_u8(e, 0x48); ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x75); DWORD j2 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0xB9); ce_u32(e, 14);
    ce_call_iat(e, R_IAT_EXIT);
    e->buf[j2] = (BYTE)(e->pos - (j2 + 1));
    /* 3. GetModuleHandleA("ucrtbase.dll") must now be non-NULL */
    ce_lea_rip(e, 0x48, 0x0D, R_STR_UCRT);
    ce_call_iat(e, R_IAT_GMH);
    ce_u8(e, 0x48); ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x75); DWORD j3 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0xB9); ce_u32(e, 15);
    ce_call_iat(e, R_IAT_EXIT);
    e->buf[j3] = (BYTE)(e->pos - (j3 + 1));
    /* 4. ExitProcess(0): reverse-init-order detach runs fwd_client before ucrtbase */
    ce_u8(e, 0x31); ce_u8(e, 0xC9);                                 /* xor ecx, ecx */
    ce_call_iat(e, R_IAT_EXIT);
#else
    ce_u8(e, 0xE8); ce_u32(e, 0);
    DWORD pic = e->rva + e->pos;
    ce_u8(e, 0x5B);
    ce_push_pic_addr(e, pic, R_STR_UCRT);
    ce_call_pic_iat(e, pic, R_IAT_GMH);
    ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x74); DWORD j1 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0x6A); ce_u8(e, 13);
    ce_call_pic_iat(e, pic, R_IAT_EXIT);
    e->buf[j1] = (BYTE)(e->pos - (j1 + 1));
    ce_push_pic_addr(e, pic, R_STR_CLI);
    ce_call_pic_iat(e, pic, R_IAT_LL);
    ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x75); DWORD j2 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0x6A); ce_u8(e, 14);
    ce_call_pic_iat(e, pic, R_IAT_EXIT);
    e->buf[j2] = (BYTE)(e->pos - (j2 + 1));
    ce_push_pic_addr(e, pic, R_STR_UCRT);
    ce_call_pic_iat(e, pic, R_IAT_GMH);
    ce_u8(e, 0x85); ce_u8(e, 0xC0);
    ce_u8(e, 0x75); DWORD j3 = e->pos; ce_u8(e, 0);
    ce_u8(e, 0x6A); ce_u8(e, 15);
    ce_call_pic_iat(e, pic, R_IAT_EXIT);
    e->buf[j3] = (BYTE)(e->pos - (j3 + 1));
    ce_u8(e, 0x6A); ce_u8(e, 0);
    ce_call_pic_iat(e, pic, R_IAT_EXIT);
#endif
}
/* A program's private DLL with `name` beside it, which its fwd_client.dll imports malloc from as `via`, and whose DllMain
 * must have run (TT_B=1) before fwd_client's, which else refuses to load: ec 14. */
static void test_fwd_dep(const char *name, const char *via, DWORD want)
{
    char tmp[MAX_PATH], dir[MAX_PATH], ucrt_p[MAX_PATH], cli_p[MAX_PATH], exe_p[MAX_PATH], det_dir[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    CHECK(GetTempPathA(sizeof tmp, tmp) > 0);
    snprintf(dir, sizeof dir, "%stt_fwdinit_%lu", tmp, (unsigned long)pid);
    snprintf(ucrt_p, sizeof ucrt_p, "%s\\%s", dir, name);
    snprintf(cli_p, sizeof cli_p, "%s\\fwd_client.dll", dir);
    snprintf(exe_p, sizeof exe_p, "%s\\fwd_runner.exe", dir);
    snprintf(det_dir, sizeof det_dir, "%s\\detach_ok", dir);
    CreateDirectoryA(dir, NULL);
    RemoveDirectoryA(det_dir);
    static const char *const ucrt_imps[] = { "SetEnvironmentVariableA" };
    static const char *const cli_imps[] = { "GetEnvironmentVariableA", "CreateDirectoryA" };
    static const char *const exe_imps[] = { "GetModuleHandleA", "LoadLibraryA", "ExitProcess" };
    CHECK(fwd_write_raw_pe(ucrt_p, TRUE, name, "malloc",
                           "kernel32.dll", ucrt_imps, 1, NULL, NULL,
                           "TT_B", "1", NULL, emit_ucrt_dllmain));
    CHECK(fwd_write_raw_pe(cli_p, TRUE, NULL, NULL,
                           "kernel32.dll", cli_imps, 2, via, "malloc",
                           "TT_B", NULL, det_dir, emit_client_dllmain));
    CHECK(fwd_write_raw_pe(exe_p, FALSE, NULL, NULL,
                           "kernel32.dll", exe_imps, 3, NULL, NULL,
                           name, "fwd_client.dll", NULL, emit_fwd_runner));
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(exe_p, NULL, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi));
    if (pi.hProcess) {
        DWORD ec = 999;
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == want);
        if (ec != want) printf("fwd_runner with %s: exit=%lu, want %lu\n", name, (unsigned long)ec, (unsigned long)want);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    DWORD attr = GetFileAttributesA(det_dir);
    CHECK(want ? attr == INVALID_FILE_ATTRIBUTES : attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY));   /* made by its detach */
    RemoveDirectoryA(det_dir);
    DeleteFileA(exe_p);
    DeleteFileA(cli_p);
    DeleteFileA(ucrt_p);
    RemoveDirectoryA(dir);
}
static void test_builtin_fwd_dep_init(void)
{
    /* ucrtbase.dll is a known DLL: the system's is loaded, never one beside the program (Windows 10.0.26100: this test's
     * old lines 2822 and 2827, x86: exit code 14, no directory; sweep156 q1440.dll.LoadLibraryW.copy_beside_the_program.
     * ucrtbase.dll, both architectures) */
    test_fwd_dep("ucrtbase.dll", "api-ms-win-crt-heap-l1-1-0.dll", 14);
    test_fwd_dep("tt_fwdb.dll", "tt_fwdb.dll", 0);
}

/* Topic 368 P0-B: real src/ordinals.inc Windows ordinals and sparse holes in builtin PE EATs. */
static void *eat_by_ordinal(HMODULE h, WORD ord, DWORD *is_fwd)
{
    if (is_fwd) *is_fwd = 0;
    BYTE *b = (BYTE *)h;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)b;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd.VirtualAddress || !dd.Size) return NULL;
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(b + dd.VirtualAddress);
    if (ord < ed->Base || (DWORD)(ord - ed->Base) >= ed->NumberOfFunctions) return NULL;
    DWORD *funcs = (DWORD *)(b + ed->AddressOfFunctions);
    DWORD rva = funcs[ord - ed->Base];
    if (!rva) return NULL;
    if (rva >= dd.VirtualAddress && rva < dd.VirtualAddress + dd.Size) {
        if (is_fwd) *is_fwd = 1;
        return b + rva;
    }
    return b + rva;
}
static void test_builtin_eat_ordinals(void)
{
    static const struct { const char *dll; WORD ord; const char *name; } cases[] = {
        { "ws2_32.dll",   1,   "accept" },
        { "ws2_32.dll",   10,  "ioctlsocket" },
        { "ws2_32.dll",   11,  "inet_addr" },
        { "ws2_32.dll",   12,  "inet_ntoa" },
        { "ws2_32.dll",   18,  "select" },
        { "ws2_32.dll",   23,  "socket" },
        { "ws2_32.dll",   111, "WSAGetLastError" },
        { "ws2_32.dll",   115, "WSAStartup" },
        { "ws2_32.dll",   116, "WSACleanup" },
        { "ws2_32.dll",   151, "__WSAFDIsSet" },
        { "ws2_32.dll",   500, "WEP" },
        { "wsock32.dll",  10,  "inet_addr" },
        { "wsock32.dll",  11,  "inet_ntoa" },
        { "wsock32.dll",  12,  "ioctlsocket" },
        { "oleaut32.dll", 2,   "SysAllocString" },
        { "oleaut32.dll", 4,   "SysAllocStringLen" },
        { "oleaut32.dll", 6,   "SysFreeString" },
        { "oleaut32.dll", 8,   "VariantInit" },
        { "oleaut32.dll", 150, "SysAllocStringByteLen" },
        { "comctl32.dll", 5,   "DrawStatusTextA" },
        { "comctl32.dll", 17,  "InitCommonControls" },
        { "comctl32.dll", 410, "SetWindowSubclass" },
        { "shell32.dll",  165, "SHCreateDirectory" },
        { "shell32.dll",  680, "IsUserAnAdmin" },
        { "winmm.dll",    2,   "PlaySoundA" },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        HMODULE h = LoadLibraryA(cases[i].dll);
        CHECK(h != NULL);
        if (!h) continue;
        DWORD is_fwd = 0;
        void *eat = eat_by_ordinal(h, cases[i].ord, &is_fwd);
        void *byo = (void *)GetProcAddress(h, MAKEINTRESOURCEA(cases[i].ord));
        void *byn = (void *)GetProcAddress(h, cases[i].name);
        /* Win11 26100: wsock32 #10/#11/#12 are PE forwarders to ws2_32.{inet_addr,inet_ntoa,ioctlsocket}. */
        int expect_fwd = !_stricmp(cases[i].dll, "wsock32.dll") && cases[i].ord >= 10 && cases[i].ord <= 12;
        if (expect_fwd) {
            CHECK(eat != NULL && is_fwd && byo != NULL && byo == byn);
        } else {
            CHECK(eat != NULL && !is_fwd && eat == byo && eat == byn);
        }
        if (!eat || (int)(is_fwd != 0) != expect_fwd || (!expect_fwd && eat != byo) || byo != byn)
            printf("EAT ord %s #%u (%s): eat=%p fwd=%lu byo=%p byn=%p\n",
                   cases[i].dll, cases[i].ord, cases[i].name, eat, (unsigned long)is_fwd, byo, byn);
    }
    /* comctl32 v6 #345 TaskDialogIndirect: exported on v6 under ActCtx, absent on v5 (Win11 26100) */
    {
        static const char xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "<assemblyIdentity type=\"win32\" name=\"Titania.Rtl.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
            "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
            "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
            "</dependentAssembly></dependency></assembly>\n";
        char td[MAX_PATH], mp[MAX_PATH + 32];
        GetTempPathA(MAX_PATH, td);
        snprintf(mp, sizeof mp, "%srtl_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(mp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(hf, xml, (DWORD)(sizeof xml - 1), &wr, NULL); CloseHandle(hf); }
        ACTCTXA act = { sizeof act }; act.lpSource = mp;
        HANDLE hctx = CreateActCtxA(&act);
        ULONG_PTR cookie = 0;
        CHECK(hctx != INVALID_HANDLE_VALUE && ActivateActCtx(hctx, &cookie));
        HMODULE h6 = LoadLibraryA("comctl32.dll");
        DWORD is_fwd = 0;
        void *eat = h6 ? eat_by_ordinal(h6, 345, &is_fwd) : NULL;
        void *byo = h6 ? (void *)GetProcAddress(h6, MAKEINTRESOURCEA(345)) : NULL;
        void *byn = h6 ? (void *)GetProcAddress(h6, "TaskDialogIndirect") : NULL;
        CHECK(eat != NULL && !is_fwd && eat == byo && eat == byn);
        if (h6) FreeLibrary(h6);
        if (hctx != INVALID_HANDLE_VALUE) { DeactivateActCtx(0, cookie); ReleaseActCtx(hctx); }
        DeleteFileA(mp);
    }
    /* Verify sparse 0-RVA holes in PE EATs match Windows (never overwritten by unpinned exports) */
    static const struct { const char *dll; WORD hole; } holes[] = {
        { "ws2_32.dll",   24 },
        { "ws2_32.dll",   150 },
        { "wsock32.dll",  1099 },
        { "oleaut32.dll", 1 },
    };
    for (size_t i = 0; i < sizeof holes / sizeof holes[0]; i++) {
        HMODULE h = LoadLibraryA(holes[i].dll);
        CHECK(h != NULL);
        if (!h) continue;
        DWORD is_fwd = 0;
        void *eat = eat_by_ordinal(h, holes[i].hole, &is_fwd);
        void *byo = (void *)GetProcAddress(h, MAKEINTRESOURCEA(holes[i].hole));
        CHECK(eat == NULL && byo == NULL);
        if (eat || byo) printf("EAT hole %s #%u: eat=%p byo=%p\n", holes[i].dll, holes[i].hole, eat, byo);
    }
    /* Same-DLL alias + ordinal identity: winmm!PlaySound == winmm!PlaySoundA == winmm!#2 */
    HMODULE wm = LoadLibraryA("winmm.dll");
    if (wm) {
        CHECK(GetProcAddress(wm, "PlaySound") == GetProcAddress(wm, "PlaySoundA"));
        CHECK(GetProcAddress(wm, "PlaySound") == eat_by_ordinal(wm, 2, NULL));
    }
}

/* Topic 384: RtlDosPathNameToRelativeNtPathName_U + RtlReleaseRelativeName */
static void test_rtl_relative_name(void)
{
    NTFN(BOOLEAN, RtlDosPathNameToRelativeNtPathName_U, const WCHAR *, USTR *, WCHAR **, void *);
    NTFN(NTSTATUS, RtlDosPathNameToRelativeNtPathName_U_WithStatus, const WCHAR *, USTR *, WCHAR **, void *);
    NTFN(void, RtlReleaseRelativeName, void *);
    NTFN(void, RtlFreeUnicodeString, USTR *);
    if (!pRtlDosPathNameToRelativeNtPathName_U || !pRtlDosPathNameToRelativeNtPathName_U_WithStatus ||
        !pRtlReleaseRelativeName || !pRtlFreeUnicodeString) return;

    pRtlReleaseRelativeName(NULL); /* NULL-safe */

    struct { USTR name; HANDLE dir; void *ref; } rel;
    USTR ntn = { 0, 0, NULL };
    memset(&rel, 0xCC, sizeof rel);
    CHECK(pRtlDosPathNameToRelativeNtPathName_U(L"rel_probe.tmp", &ntn, NULL, &rel) && ntn.Buffer != NULL);
    pRtlReleaseRelativeName(&rel);
    CHECK(rel.dir == NULL && rel.ref == NULL);
    pRtlFreeUnicodeString(&ntn);

    memset(&rel, 0xCC, sizeof rel);
    CHECK(pRtlDosPathNameToRelativeNtPathName_U_WithStatus(L"rel_probe2.tmp", &ntn, NULL, &rel) == ST_OK && ntn.Buffer != NULL);
    pRtlReleaseRelativeName(&rel);
    CHECK(rel.dir == NULL && rel.ref == NULL);
    pRtlFreeUnicodeString(&ntn);

    /* synthetic RTLP_CURDIR_REF with RefCount=2: first release decrements without closing, second closes & frees */
    struct curdir_ref_ { LONG RefCount; HANDLE Handle; };
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct curdir_ref_ *cref = (struct curdir_ref_ *)HeapAlloc(GetProcessHeap(), 0, sizeof *cref);
    CHECK(ev != NULL && cref != NULL);
    if (ev && cref) {
        DWORD hflags = 0;
        cref->RefCount = 2;
        cref->Handle = ev;
        struct { USTR name; HANDLE dir; void *ref; } r1 = { { 0, 0, NULL }, ev, cref };
        struct { USTR name; HANDLE dir; void *ref; } r2 = { { 0, 0, NULL }, ev, cref };
        pRtlReleaseRelativeName(&r1);
        CHECK(r1.dir == NULL && r1.ref == NULL && cref->RefCount == 1);
        CHECK(GetHandleInformation(ev, &hflags)); /* handle still alive while 1 ref remains */
        pRtlReleaseRelativeName(&r1); /* idempotent on already-cleared struct */
        CHECK(cref->RefCount == 1);
        pRtlReleaseRelativeName(&r2);
        CHECK(r2.dir == NULL && r2.ref == NULL);
        CHECK(!GetHandleInformation(ev, &hflags)); /* handle closed when last ref dropped */
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "race")) return export_dir_race();
    test_builtin_export_dir();
    test_builtin_eat_ordinals();
    test_builtin_fwd_dep_init();
    test_wine_name_hooks();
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
    NTFN(NTSTATUS, RtlIpv6StringToAddressA, const char *, const char **, BYTE *);
    NTFN(NTSTATUS, RtlIpv6StringToAddressW, const WCHAR *, const WCHAR **, BYTE *);
    NTFN(NTSTATUS, RtlIpv6StringToAddressExA, const char *, BYTE *, ULONG *, USHORT *);
    NTFN(NTSTATUS, RtlIpv6StringToAddressExW, const WCHAR *, BYTE *, ULONG *, USHORT *);
    NTFN(char *, RtlIpv6AddressToStringA, const BYTE *, char *);
    NTFN(WCHAR *, RtlIpv6AddressToStringW, const BYTE *, WCHAR *);
    NTFN(NTSTATUS, RtlIpv6AddressToStringExA, const BYTE *, ULONG, USHORT, char *, ULONG *);
    NTFN(NTSTATUS, RtlIpv6AddressToStringExW, const BYTE *, ULONG, USHORT, WCHAR *, ULONG *);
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
        CHECK(pLdrGetProcedureAddress(GetModuleHandleW(L"kernel32.dll"), &an, 0, &proc) == (NTSTATUS)0xC0000139 && proc == NULL);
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
        CHECK(pRtlStringFromGUID(&g, &o) == ST_OK && o.Length == 76 && !wcscmp(o.Buffer, L"{12345678-9abc-def0-1234-56789abcdef0}"));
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
        CHECK(pRtlImageDirectoryEntryToData(self, TRUE, 200, &size) == NULL && size == 0xdead);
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
            /* bugs (Wine's Windows-verified ntdll tests): a fifth part fails at its dot; a 32-bit part wraps
               silently like Windows' parser does ("0x123456789" is 0x23456789) */
            { "3.4.5.6.7", 0, ST_INVALID, 7 }, { "0.1.2.3.", 0, ST_INVALID, 7 }, { "0x123456789", 0, ST_OK, 11, { 0x23, 0x45, 0x67, 0x89 } },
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
    {
        /* bugs: Ex wrote nothing when trailing text or the port failed; Windows writes the address first */
        BYTE a[4]; USHORT port;
        memset(a, 0xAB, 4); port = 0xdead;
        CHECK(pRtlIpv4StringToAddressExA("1.1.1.008", FALSE, a, &port) == ST_INVALID && a[0] == 1 && a[3] == 0 && port == 0xdead);
        memset(a, 0xAB, 4);
        CHECK(pRtlIpv4StringToAddressExA("0.0.0.0:0", FALSE, a, &port) == ST_INVALID && a[0] == 0 && port == 0xdead);   /* port 0 */
        CHECK(pRtlIpv4StringToAddressExA("1.1.1.1:", FALSE, a, &port) == ST_INVALID && port == 0xdead);
        CHECK(pRtlIpv4StringToAddressExA("1.1.1.1", FALSE, a, NULL) == ST_INVALID);
        CHECK(pRtlIpv4StringToAddressExA(NULL, FALSE, a, &port) == ST_INVALID);
        char out[20]; WCHAR wout[20];
        CHECK(pRtlIpv4AddressToStringA(a, NULL) == (char *)~(ULONG_PTR)0);   /* Windows: buffer - 1 */
        (void)wout; (void)out;
    }

    /* ---- IPv6 text (bug: none of these existed) ---- */
    {
        BYTE a[16]; const char *t; const WCHAR *tw; ULONG scope; USHORT port;
        static const struct { const char *s; NTSTATUS st; int term; USHORT w[8]; } cases[] = {   /* w: host-order groups, 0xabab untouched */
            { "::", ST_OK, 2, { 0 } },
            { "1111:2222:3333:4444:5555:6666:7777:8888", ST_OK, 39, { 0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888 } },
            { "1::1.2.3.4", ST_OK, 10, { 1, 0, 0, 0, 0, 0, 0x0102, 0x0304 } },
            { "2001:db8:85a3::8a2e:370:7334", ST_OK, 28, { 0x2001, 0xdb8, 0x85a3, 0, 0, 0x8a2e, 0x370, 0x7334 } },
            { "1111:2222:3333:4444:5555::0x88", ST_OK, 27, { 0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0, 0, 0x88 } },   /* the "x" is the terminator */
            { "::0x80000000", ST_OK, 3, { 0, 0, 0, 0, 0, 0, 0, 0xffff } },
            { "1111:2222:", ST_INVALID, 10, { 0x1111, 0x2222, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab } },   /* written as parsed */
            { "2001::FFD3::57ab", ST_OK, 10, { 0x2001, 0, 0, 0, 0, 0, 0, 0xffd3 } },
            { "1::1.2.3.256", ST_INVALID, 12, { 1, 0x0102, 0x03ab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab } },
            { "1.2.3.4", ST_INVALID, 7, { 0x0102, 0x03ab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab } },
            { "[::1]", ST_INVALID, 0, { 0xabab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab } },
            { "::1%16", ST_OK, 3, { 0, 0, 0, 0, 0, 0, 0, 1 } },
            { ":1", ST_INVALID, 0, { 0xabab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab, 0xabab } },
        };
        for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            memset(a, 0xAB, 16); t = NULL;
            NTSTATUS st = pRtlIpv6StringToAddressA(cases[i].s, &t, a);
            int bad = st != cases[i].st || t != cases[i].s + cases[i].term;
            for (int k = 0; k < 8; k++) bad |= (a[2 * k] << 8 | a[2 * k + 1]) != cases[i].w[k];
            if (bad) { printf("FAIL ipv6 case %u \"%s\": st %lx term %d\n", i, cases[i].s, (unsigned long)st, t ? (int)(t - cases[i].s) : -1); fails++; }
        }
        CHECK(pRtlIpv6StringToAddressW(L"::1x", &tw, a) == ST_OK && *tw == 'x' && a[15] == 1);
        CHECK(pRtlIpv6StringToAddressA(NULL, &t, a) == ST_INVALID);
        /* Ex: brackets, port (never 0), scope; the whole string */
        scope = port = 0xdead;
        CHECK(pRtlIpv6StringToAddressExA("[::1]:65535", a, &scope, &port) == ST_OK && a[15] == 1 && port == 0xffff && scope == 0);
        CHECK(pRtlIpv6StringToAddressExA("[fe80::1%4]:0x50", a, &scope, &port) == ST_OK && a[0] == 0xfe && scope == 4 && port == 0x5000);
        CHECK(pRtlIpv6StringToAddressExW(L"fe80::2%7", a, &scope, &port) == ST_OK && a[15] == 2 && scope == 7 && port == 0);
        scope = port = 0xdead;
        CHECK(pRtlIpv6StringToAddressExA("[::1]:0", a, &scope, &port) == ST_OK && scope == 0 && port == 0);   /* port 0 too (Win11 26100) */
        CHECK(pRtlIpv6StringToAddressExA("::1]:80", a, &scope, &port) == ST_INVALID);
        CHECK(pRtlIpv6StringToAddressExA("::1x", a, &scope, &port) == ST_INVALID);
        CHECK(pRtlIpv6StringToAddressExA("::0x88", a, &scope, &port) == ST_INVALID);
        CHECK(pRtlIpv6StringToAddressExA("::1", a, NULL, &port) == ST_INVALID);
        CHECK(pRtlIpv6StringToAddressExA("::1", a, &scope, NULL) == ST_INVALID);

        /* to text: Windows' forms (bug: glibc differs on ISATAP and IPv4-compatible addresses) */
        static const struct { USHORT w[8]; const char *s; } out[] = {
            { { 0 }, "::" }, { { 0, 0, 0, 0, 0, 0, 0, 1 }, "::1" },
            { { 0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304 }, "::ffff:1.2.3.4" },
            { { 0, 0, 0, 0, 0, 0, 0x0102, 0x0304 }, "::1.2.3.4" },
            { { 0, 0, 0, 0, 0, 0, 0, 0x0102 }, "::102" },
            { { 0xfe80, 0, 0, 0, 0, 0x5efe, 0x0a00, 0x0001 }, "fe80::5efe:10.0.0.1" },   /* ISATAP */
            { { 0xfe80, 0, 0, 0, 0x0200, 0x5efe, 0x0a00, 0x0001 }, "fe80::200:5efe:10.0.0.1" },
            { { 0, 0, 0, 0, 0, 0x5efe, 0x0102, 0x0304 }, "::5efe:1.2.3.4" },
            { { 1, 0, 0, 2, 0, 0, 3, 4 }, "1::2:0:0:3:4" },   /* equal runs: the first */
            { { 1, 0, 0, 2, 0, 0, 0, 3 }, "1:0:0:2::3" },
            { { 1, 0, 2, 3, 4, 5, 6, 7 }, "1:0:2:3:4:5:6:7" },   /* one zero group stays */
            { { 0xABCD, 0, 0, 0, 0, 0, 0, 0 }, "abcd::" },
            { { 0, 0, 0, 0, 0xffff, 0, 0x0102, 0x0304 }, "::ffff:0:1.2.3.4" },   /* SIIT */
            { { 0, 0, 0, 0xffff, 0, 0, 0x0102, 0x0304 }, "::ffff:0:0:102:304" },
        };
        for (unsigned i = 0; i < sizeof out / sizeof out[0]; i++) {
            char buf[64]; WCHAR wbuf[64]; char want[64];
            for (int k = 0; k < 8; k++) { a[2 * k] = (BYTE)(out[i].w[k] >> 8); a[2 * k + 1] = (BYTE)out[i].w[k]; }
            char *e = pRtlIpv6AddressToStringA(a, buf);
            WCHAR *we = pRtlIpv6AddressToStringW(a, wbuf);
            size_t n = strlen(out[i].s);
            int bad = strcmp(buf, out[i].s) || e != buf + n || we != wbuf + n;
            for (size_t k = 0; k <= n && !bad; k++) bad |= wbuf[k] != (WCHAR)out[i].s[k];
            if (bad) { printf("FAIL ipv6 text %u: \"%s\", want \"%s\"\n", i, buf, out[i].s); fails++; }
            snprintf(want, sizeof want, "[%s%%3]:80", out[i].s);
            ULONG len = sizeof buf;
            CHECK(pRtlIpv6AddressToStringExA(a, 3, 0x5000, buf, &len) == ST_OK && !strcmp(buf, want) && len == strlen(want) + 1);
        }
        ULONG len = 4; char buf[64]; WCHAR wbuf[64];
        memset(a, 0, 16); a[15] = 1;
        CHECK(pRtlIpv6AddressToStringExA(a, 0, 0, buf, &len) == ST_OK && len == 4 && !strcmp(buf, "::1"));
        len = 3;
        CHECK(pRtlIpv6AddressToStringExA(a, 0, 0, buf, &len) == ST_INVALID && len == 4);   /* too small: the size needed */
        len = 64;
        CHECK(pRtlIpv6AddressToStringExW(a, 9, 0, wbuf, &len) == ST_OK && len == 6 && !wcscmp(wbuf, L"::1%9"));
        CHECK(pRtlIpv6AddressToStringExA(NULL, 0, 0, buf, &len) == ST_INVALID);
        CHECK(pRtlIpv6AddressToStringExA(a, 0, 0, NULL, &len) == ST_INVALID);
        CHECK(pRtlIpv6AddressToStringExA(a, 0, 0, buf, NULL) == ST_INVALID);
        CHECK(pRtlIpv6AddressToStringA(NULL, buf) == NULL);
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
        /* Win11 10.0.26100 rounds odd seconds UP to the next even second (31s -> 32s = 16). */
        CHECK(pFileTimeToDosDateTime(&ft, &d, &t) && d == ((41 << 9) | (7 << 5) | 15) && t == ((13 << 11) | (45 << 5) | 16));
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
        int walk_steps = 0;
        while (walk_steps < 200000 && pHeapWalk(GetProcessHeap(), &e)) walk_steps++;
        CHECK(walk_steps > 0 && GetLastError() == ERROR_NO_MORE_ITEMS);                            /* the walk ends cleanly */

        char name[256]; DWORD n = 1, n2;
        SetLastError(0);
        CHECK(!pGetComputerNameExA(ComputerNameNetBIOS, name, &n) && GetLastError() == ERROR_MORE_DATA && n > 1);
        n2 = sizeof name;
        CHECK(pGetComputerNameExA(ComputerNameNetBIOS, name, &n2) && n2 == n - 1 && strlen(name) == n2);

        CPINFOEXW ci; CPINFOEXA ca;
        SetLastError(0);
        CHECK(!pGetCPInfoExW(12345, 0, &ci) && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(pGetCPInfoExW(65001, 1, &ci) && ci.CodePage == 65001);                               /* Win11 26100: UTF-8 ignores dwFlags */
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
        EXPECT_STR(pGetNumberFormatEx(L"xx-YY", 0, L"1", NULL, b, 64), L"1.00");
        EXPECT_ERR(pGetNumberFormatEx(L"zz-INVALID-999", 0, L"1", NULL, b, 64), ERROR_INVALID_PARAMETER);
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
        EXPECT_STR(pGetCurrencyFormatEx(L"xx-YY", 0, L"1", &cf, b, 64), L"1.0 $");
        EXPECT_ERR(pGetCurrencyFormatEx(L"zz-INVALID-999", 0, L"1", &cf, b, 64), ERROR_INVALID_PARAMETER);
        EXPECT_STR(pGetCurrencyFormatEx(L"de-DE", 0, L"1234.5", NULL, b, 64), L"1.234,50 \x20ac");     /* ICURRENCY 3 */
        EXPECT_STR(pGetCurrencyFormatEx(L"de-DE", 0, L"-1234.5", NULL, b, 64), L"-1.234,50 \x20ac");   /* INEGCURR 8 */
        EXPECT_STR(pGetCurrencyFormatEx(L"ja-JP", 0, L"-1234.5", NULL, b, 64), L"-\xffe5" L"1,235");        /* no fraction digits */
    }

    test_strings_ext();
    test_bitmap_runs();
    test_trees();
    test_ldr();
    test_init_order();
    test_malformed_images();
    test_module_lookup_race();
    test_env();
    test_ipv6_text();
    test_acquire_privilege();
    test_rtl_relative_name();
#ifndef _WIN64
    test_int64_helpers();
#endif

    if (!fails) printf("RTL OK\n");
    return fails;
}
