/* icu.dll (src/icu.cpp): the ICU C API of Windows 10+, which .NET 5+ uses for globalization. Its functions are
 * __cdecl (U_EXPORT2): on 32-bit the caller pops the arguments (bug: the 32-bit thunks were stdcall and popped them
 * too, so .NET's x86 runtime crashed in TimeZoneInfo.Local, review N3). Checks the convention, then casing, collation,
 * the default time zone and a failing call of each. Prints ICU OK. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef int UErrorCode;
#define U_BUFFER_OVERFLOW_ERROR 15
#define U_ILLEGAL_ARGUMENT_ERROR 1
typedef int (__cdecl *to_upper_t)(WCHAR *, int, const WCHAR *, int, const char *, UErrorCode *);
typedef void *(__cdecl *col_open_t)(const char *, UErrorCode *);
typedef int (__cdecl *col_strcoll_t)(void *, const WCHAR *, int, const WCHAR *, int);
typedef void (__cdecl *col_close_t)(void *);
typedef int (__cdecl *def_tz_t)(WCHAR *, int, UErrorCode *);
typedef int (__cdecl *tolower_t)(int);

#ifdef __i386__
/* the bytes of arguments still on the stack after the call: n * 4 for a __cdecl function, 0 if the callee popped them */
static int left_on_stack(void *fn, int nargs, const int *args)
{
    int left;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        "movl %2, %%ecx\n"
        "1:\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "pushl -4(%3,%%ecx,4)\n\t"
        "decl %%ecx\n\t"
        "jmp 1b\n"
        "2:\n\t"
        "call *%1\n\t"
        "movl %%esi, %%eax\n\t"
        "subl %%esp, %%eax\n\t"
        "movl %%esi, %%esp\n\t"
        : "=a"(left)
        : "r"(fn), "r"(nargs), "r"(args)
        : "ecx", "edx", "esi", "memory", "cc");
    return left;
}
#endif

int main(void)
{
    HMODULE h = LoadLibraryA("icu.dll");
    CHECK(h != NULL);
    if (!h) { printf("%d failures\n", fails); return 1; }
    to_upper_t to_upper = (to_upper_t)GetProcAddress(h, "u_strToUpper");
    col_open_t col_open = (col_open_t)GetProcAddress(h, "ucol_open");
    col_strcoll_t col_strcoll = (col_strcoll_t)GetProcAddress(h, "ucol_strcoll");
    col_close_t col_close = (col_close_t)GetProcAddress(h, "ucol_close");
    def_tz_t def_tz = (def_tz_t)GetProcAddress(h, "ucal_getDefaultTimeZone");
    tolower_t lower = (tolower_t)GetProcAddress(h, "u_tolower");
    CHECK(to_upper && col_open && col_strcoll && col_close && def_tz && lower);
    if (fails) { printf("%d failures\n", fails); return 1; }
#ifdef __i386__
    int a1[1] = { 'Q' };
    CHECK(left_on_stack((void *)lower, 1, a1) == 4);
    UErrorCode e0 = 0;
    WCHAR tzb[8];
    int a3[3] = { (int)(INT_PTR)tzb, 8, (int)(INT_PTR)&e0 };
    CHECK(left_on_stack((void *)def_tz, 3, a3) == 12);
#endif
    CHECK(lower('Q') == 'q' && lower(0x130) == 'i');

    /* u_strToUpper: German sharp s grows; a short buffer reports the length needed */
    WCHAR out[16];
    UErrorCode err = 0;
    int n = to_upper(out, 16, L"stra\x00df" L"e", -1, "de", &err);
    CHECK(err <= 0 && n == 7 && !wcscmp(out, L"STRASSE"));
    err = 0;
    n = to_upper(out, 3, L"stra\x00df" L"e", -1, "de", &err);
    CHECK(err == U_BUFFER_OVERFLOW_ERROR && n == 7);
    err = 0;
    n = to_upper(out, -1, L"abc", -1, "", &err);   /* negative capacity */
    CHECK(err == U_ILLEGAL_ARGUMENT_ERROR);

    /* ucol: "a" < "B" < "b" in the root collation (case-insensitive first, lowercase first) */
    err = 0;
    void *col = col_open("", &err);
    CHECK(col && err <= 0);
    if (col) {
        CHECK(col_strcoll(col, L"a", -1, L"B", -1) < 0);
        CHECK(col_strcoll(col, L"b", -1, L"B", -1) < 0);
        CHECK(col_strcoll(col, L"abc", 3, L"abc", -1) == 0);
        col_close(col);
    }
    err = U_ILLEGAL_ARGUMENT_ERROR;   /* a failure going in: nothing done */
    CHECK(col_open("", &err) == NULL && err == U_ILLEGAL_ARGUMENT_ERROR);

    /* ucal_getDefaultTimeZone: an Olson id */
    WCHAR tz[64];
    err = 0;
    n = def_tz(tz, 64, &err);
    CHECK(err <= 0 && n > 0 && n < 64 && tz[n] == 0);
    err = 0;
    n = def_tz(tz, 0, &err);
    CHECK(err == U_BUFFER_OVERFLOW_ERROR && n > 0);

    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("ICU OK\n");
    return 0;
}
