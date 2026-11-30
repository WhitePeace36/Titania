/* FormatMessageA/W (src/formatmsg.cpp): string, system, ntdll and module message tables, inserts,
 * printf formats, escapes, line breaks and wrapping, IGNORE_INSERTS, ARGUMENT_ARRAY, ALLOCATE_BUFFER,
 * languages, and the error paths. Expected results follow Windows (Wine's format_msg tests as the
 * reference); FindResourceExW's language matching is checked on the test's own message table. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static DWORD fmt(DWORD flags, const void *src, DWORD id, DWORD lang, char *out, DWORD size, ...)
{
    va_list ap; va_start(ap, size);
    DWORD r = FormatMessageA(flags, src, id, lang, out, size, &ap);
    va_end(ap);
    return r;
}
static DWORD fmtw(DWORD flags, const void *src, DWORD id, DWORD lang, WCHAR *out, DWORD size, ...)
{
    va_list ap; va_start(ap, size);
    DWORD r = FormatMessageW(flags, src, id, lang, out, size, &ap);
    va_end(ap);
    return r;
}
#define S FORMAT_MESSAGE_FROM_STRING
#define IS(s) (!strcmp(out, s))

static void test_strings(void)
{
    char out[256];
    CHECK(fmt(S, "test", 0, 0, out, sizeof out) == 4 && IS("test"));
    CHECK(fmt(S, "%1", 0, 0, out, sizeof out, "test") == 4 && IS("test"));               /* default !s! */
    CHECK(fmt(S, "%1!s!%2", 0, 0, out, sizeof out, "te", "st") == 4 && IS("test"));
    CHECK(fmt(S, "%1%3%2%1", 0, 0, out, sizeof out, "t", "s", "e") == 4 && IS("test"));
    CHECK(fmt(S, "%1!ls!%2!S!%3!ws!", 0, 0, out, sizeof out, L"a", L"b", L"c") == 3 && IS("abc"));
    CHECK(fmt(S, "%1!c!%2!lc!%3!C!", 0, 0, out, sizeof out, 'x', L'y', L'z') == 3 && IS("xyz"));
    CHECK(fmt(S, "%1!d!%2!d!%3!d!", 0, 0, out, sizeof out, 1, 2, 3) == 3 && IS("123"));
    CHECK(fmt(S, "%1!4d!|%1!-4d!|", 0, 0, out, sizeof out, 1) == 10 && IS("   1|1   |"));
    CHECK(fmt(S, "%1!4x!|%1!4X!|%2!-4X!", 0, 0, out, sizeof out, 11, 0x1ab) == 14 && IS("   b|   B|1AB "));
    CHECK(fmt(S, "%1!I64u!", 0, 0, out, sizeof out, 12345678901234ull) == 14 && IS("12345678901234"));
    CHECK(fmt(S, "%1!d!", 0, 0, out, sizeof out, -5) == 2 && IS("-5"));
    /* 64-bit inserts (bug: i386 printed only the low DWORD); on x86 the value takes two slots */
    CHECK(fmt(S, "%1!I64d!", 0, 0, out, sizeof out, -12345678901234ll) == 15 && IS("-12345678901234"));
    CHECK(fmt(S, "%1!I64x!", 0, 0, out, sizeof out, 0x123456789abcull) == 12 && IS("123456789abc"));
    CHECK(fmt(S, "%1!I64X!", 0, 0, out, sizeof out, 0xffffffff00000001ull) == 16 && IS("FFFFFFFF00000001"));
    CHECK(fmt(S, "%1!20I64u!|", 0, 0, out, sizeof out, 12345678901234ull) == 21 && IS("      12345678901234|"));
#ifdef _WIN64
    CHECK(fmt(S, "%1!I64u! %2!d!", 0, 0, out, sizeof out, 12345678901234ull, 7) == 16 && IS("12345678901234 7"));
    { ULONG_PTR a64[] = { 12345678901234ull, 7 };
      CHECK(FormatMessageA(S | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%1!I64u! %2!d!", 0, 0, out, sizeof out, (va_list *)a64) == 16 && IS("12345678901234 7")); }
#else
    CHECK(fmt(S, "%1!I64u! %3!d!", 0, 0, out, sizeof out, 12345678901234ull, 7) == 16 && IS("12345678901234 7"));
    { ULONG_PTR a32[] = { 0x73ce2ff2, 0xb3a, 7 };   /* 12345678901234 = 0xb3a'73ce2ff2 */
      CHECK(FormatMessageA(S | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%1!I64u! %3!d!", 0, 0, out, sizeof out, (va_list *)a32) == 16 && IS("12345678901234 7"));
      CHECK(FormatMessageA(S | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%2!d! %1!I64u!", 0, 0, out, sizeof out, (va_list *)a32) == 19 && IS("2874 12345678901234")); }
#endif
    CHECK(fmt(S, "%1!3s!|%1!.2s!|", 0, 0, out, sizeof out, "tst") == 7 && IS("tst|ts|"));
    CHECK(fmt(S, "%1!*s!", 0, 0, out, sizeof out, 4, "t") == 4 && IS("   t"));
    CHECK(fmt(S, "%1!4.2u!", 0, 0, out, sizeof out, 3) == 4 && IS("  03"));
    CHECK(fmt(S, "%1!*.*u!", 0, 0, out, sizeof out, 5, 3, 1) == 5 && IS("  001"));
    CHECK(fmt(S, "%1", 0, 0, out, sizeof out, NULL) == 6 && IS("(null)"));
    /* escapes */
    CHECK(fmt(S, " %%%% ", 0, 0, out, sizeof out) == 4 && IS(" %% "));
    CHECK(fmt(S, " %.%. %1!d!", 0, 0, out, sizeof out, 0x1ab) == 7 && IS(" .. 427"));
    CHECK(fmt(S, "test%0test", 0, 0, out, sizeof out) == 4 && IS("test"));
    CHECK(fmt(S, "yah%!%0   ", 0, 0, out, sizeof out) == 4 && IS("yah!"));
    CHECK(fmt(S, "% %   ", 0, 0, out, sizeof out) == 4 && IS("    "));
    CHECK(fmt(S, "%n%r%t", 0, 0, out, sizeof out) == 4 && IS("\r\n\r\t"));
    /* line breaks become CRLF */
    CHECK(fmt(S, "hi\n", 0, 0, out, sizeof out) == 4 && IS("hi\r\n"));
    CHECK(fmt(S, "hi\r\n", 0, 0, out, sizeof out) == 4 && IS("hi\r\n"));
    CHECK(fmt(S, "\r", 0, 0, out, sizeof out) == 2 && IS("\r\n"));
    CHECK(fmt(S, "\r\r\n", 0, 0, out, sizeof out) == 4 && IS("\r\n\r\n"));
    /* ... or spaces with a width */
    CHECK(fmt(S | FORMAT_MESSAGE_MAX_WIDTH_MASK, "hi\r\n", 0, 0, out, sizeof out) == 3 && IS("hi "));
    CHECK(fmt(S | FORMAT_MESSAGE_MAX_WIDTH_MASK, "\r\r\n", 0, 0, out, sizeof out) == 2 && IS("  "));
    /* argument arrays: '*' arguments counted from the furthest one used */
    ULONG_PTR args[] = { 6, 4, 2, 5, 3, 1 };
    CHECK(FormatMessageA(S | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%1!*.*u!,%1!*.*u!", 0, 0, out, sizeof out, (va_list *)args) == 13 && IS("  0002, 00003"));
    CHECK(FormatMessageA(S | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%1!*.*u!,%4!*.*u!", 0, 0, out, sizeof out, (va_list *)args) == 12 && IS("  0002,  001"));
    ULONG_PTR sargs[] = { (ULONG_PTR)"one", (ULONG_PTR)"two" };
    CHECK(FormatMessageA(S | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%2 %1", 0, 0, out, sizeof out, (va_list *)sargs) == 7 && IS("two one"));

    /* errors: the buffer stays untouched */
    memset(out, 'x', 8);
    SetLastError(0xdeadbeef); CHECK(fmt(S, "", 0, 0, out, sizeof out) == 0 && GetLastError() == ERROR_NO_WORK_DONE && out[0] == 'x');
    SetLastError(0xdeadbeef); CHECK(fmt(S, "%", 0, 0, out, sizeof out) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && out[0] == 'x');
    SetLastError(0xdeadbeef); CHECK(fmt(S, "test%", 0, 0, out, sizeof out) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && out[0] == 'x');
    SetLastError(0xdeadbeef); CHECK(FormatMessageA(S, "%1", 0, 0, out, sizeof out, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && out[0] == 'x');
    SetLastError(0xdeadbeef); CHECK(fmt(S, "test", 0, 0, out, 4) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && out[0] == 'x');
    SetLastError(0xdeadbeef); CHECK(fmt(S, "test", 0, 0, out, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && out[0] == 'x');
    SetLastError(0xdeadbeef); CHECK(fmt(0, "test", 0, 0, out, sizeof out) == 0 && GetLastError() == ERROR_INVALID_PARAMETER && out[0] == 'x');
    SetLastError(0xdeadbeef); CHECK(fmt(FORMAT_MESSAGE_IGNORE_INSERTS, "test", 0, 0, out, sizeof out) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(fmt(S | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_FROM_HMODULE, "test", 0, 0, out, sizeof out) == 4 && IS("test"));   /* the string wins */
}

static void test_ignore_inserts_and_wrap(void)
{
    char out[256];
    DWORD I = FORMAT_MESSAGE_IGNORE_INSERTS;
    CHECK(fmt(S | I, "test%0test", 0, 0, out, sizeof out) == 4 && IS("test"));
    CHECK(fmt(S | I, "test%1%2!*.*s!%99", 0, 0, out, sizeof out) == 17 && IS("test%1%2!*.*s!%99"));
    CHECK(fmt(S | I, "%%% %.%!", 0, 0, out, sizeof out) == 8 && IS("%%% %.%!"));
    CHECK(fmt(S | I, "%n%r%t", 0, 0, out, sizeof out) == 4 && IS("\r\n\r\t"));
    SetLastError(0xdeadbeef); CHECK(fmt(S | I, "%0test", 0, 0, out, sizeof out) == 0 && GetLastError() == ERROR_NO_WORK_DONE);
    /* wrapping */
    CHECK(fmt(S | 20, "short long line", 0, 0, out, sizeof out) == 15 && IS("short long line"));
    CHECK(fmt(S | 11, "short long line", 0, 0, out, sizeof out) == 16 && IS("short long\r\nline"));
    CHECK(fmt(S | 20, "short long long line", 0, 0, out, sizeof out) == 21 && IS("short long long\r\nline"));
    CHECK(fmt(S | 10, "short long line", 0, 0, out, sizeof out) == 16 && IS("short\r\nlong line"));
    CHECK(fmt(S | 16, "short long    line", 0, 0, out, sizeof out) == 16 && IS("short long\r\nline"));
    CHECK(fmt(S | 16, "short long    wordlongerthanaline", 0, 0, out, sizeof out) == 33 && IS("short long\r\nwordlongerthanal\r\nine"));
    CHECK(fmt(S | 12, "short long    line", 0, 0, out, sizeof out) == 18 && IS("short long\r\n  line"));
    CHECK(fmt(S | 12, "short long    wordlongerthanaline", 0, 0, out, sizeof out) == 35 && IS("short long\r\n\r\nwordlongerth\r\nanaline"));
    CHECK(fmt(S | 15, "   short line", 0, 0, out, sizeof out) == 13 && IS("   short line"));
    CHECK(fmt(S | 11, "   shortlong line", 0, 0, out, sizeof out) == 17 && IS("\r\nshortlong\r\nline"));
    CHECK(fmt(S | 11, "l1%n   shortlong line", 0, 0, out, sizeof out) == 21 && IS("l1\r\n\r\nshortlong\r\nline"));
    CHECK(fmt(S | 5, "                ", 0, 0, out, sizeof out) == 7 && IS("\r\n\r\n\r\n "));
    CHECK(fmt(S | 5, "l1               ", 0, 0, out, sizeof out) == 10 && IS("l1\r\n\r\n\r\n  "));
    CHECK(fmt(S | 8, "shortlon", 0, 0, out, sizeof out) == 10 && IS("shortlon\r\n"));
    CHECK(fmt(S | 8, "shortlongline", 0, 0, out, sizeof out) == 15 && IS("shortlon\r\ngline"));
    CHECK(fmt(S | 7, "short long line", 0, 0, out, sizeof out) == 17 && IS("short\r\nlong\r\nline"));
    CHECK(fmt(S | 11, "short\nlong line", 0, 0, out, sizeof out) == 16 && IS("short long\r\nline"));
    CHECK(fmt(S | 8, "shortlon%n", 0, 0, out, sizeof out) == 12 && IS("shortlon\r\n\r\n"));
    CHECK(fmt(S | 8, "short%rlong line", 0, 0, out, sizeof out) == 16 && IS("short\rlong\r\nline"));
    CHECK(fmt(S | I | 8, "short%nlong line%1", 0, 0, out, sizeof out) == 19 && IS("short\r\nlong\r\nline%1"));
    CHECK(fmt(S | 11, "short long\tline", 0, 0, out, sizeof out) == 16 && IS("short\r\nlong\tline"));
}

static void test_wide_and_allocate(void)
{
    WCHAR out[64];
    CHECK(fmtw(S, L"%1!s!-%2!S!-%3!d!", 0, 0, out, 64, L"wide", "narrow", 7) == 13 && !wcscmp(out, L"wide-narrow-7"));
    SetLastError(0xdeadbeef); CHECK(fmtw(S, L"test", 0, 0, out, 4) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    char *p = (char *)0xdeadbeef;
    CHECK(FormatMessageA(S | FORMAT_MESSAGE_ALLOCATE_BUFFER, "test", 0, 0, (char *)&p, 0, NULL) == 4 && p && !strcmp(p, "test"));
    CHECK(LocalFree(p) == NULL);   /* LocalAlloc memory */
    p = (char *)0xdeadbeef;
    SetLastError(0xdeadbeef);
    CHECK(FormatMessageA(S | FORMAT_MESSAGE_ALLOCATE_BUFFER, "", 0, 0, (char *)&p, 0, NULL) == 0 && p == NULL && GetLastError() == ERROR_NO_WORK_DONE);
    SetLastError(0xdeadbeef);
    CHECK(FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER, NULL, 0, 0, NULL, 0, NULL) == 0 && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    WCHAR *wp = NULL;
    CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER, NULL, ERROR_ACCESS_DENIED, 0, (WCHAR *)&wp, 1024, NULL) == 19 &&
          wp && !wcscmp(wp, L"Access is denied.\r\n"));
    LocalFree(wp);
}

static void test_system(void)
{
    char out[512];
    DWORD SYS = FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    CHECK(fmt(SYS, NULL, ERROR_FILE_NOT_FOUND, 0, out, sizeof out) == 44 && IS("The system cannot find the file specified.\r\n"));
    CHECK(fmt(SYS, NULL, ERROR_SUCCESS, 0, out, sizeof out) && IS("The operation completed successfully.\r\n"));
    CHECK(fmt(SYS, NULL, ERROR_INVALID_PARAMETER, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), out, sizeof out) && IS("The parameter is incorrect.\r\n"));
    CHECK(fmt(SYS, NULL, ERROR_ALREADY_EXISTS, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), out, sizeof out) && IS("Cannot create a file when that file already exists.\r\n"));
    CHECK(fmt(SYS, NULL, E_NOTIMPL, LANG_USER_DEFAULT, out, sizeof out) && IS("Not implemented\r\n"));
    CHECK(fmt(SYS, NULL, E_FAIL, 0, out, sizeof out) && IS("Unspecified error\r\n"));
    CHECK(fmt(SYS, NULL, 0x80070005 /* HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) */, 0, out, sizeof out) && IS("Access is denied.\r\n"));
    CHECK(fmt(SYS, NULL, CRYPT_E_NO_MATCH, 0, out, sizeof out) && out[0]);
    CHECK(fmt(SYS, NULL, ERROR_BAD_EXE_FORMAT, 0, out, sizeof out) && IS("%1 is not a valid Win32 application.\r\n"));
    /* inserts from an argument array */
    ULONG_PTR a[] = { (ULONG_PTR)"game.exe" };
    CHECK(FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ARGUMENT_ARRAY, NULL, ERROR_BAD_EXE_FORMAT, 0, out, sizeof out, (va_list *)a) &&
          IS("game.exe is not a valid Win32 application.\r\n"));
    /* an insert without arguments fails */
    SetLastError(0xdeadbeef);
    CHECK(FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM, NULL, ERROR_BAD_EXE_FORMAT, 0, out, sizeof out, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* unknown messages and languages */
    SetLastError(0xdeadbeef); CHECK(fmt(SYS, NULL, 3044, 0, out, sizeof out) == 0 && GetLastError() == ERROR_MR_MID_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(fmt(SYS, NULL, 0x12345678, 0, out, sizeof out) == 0 && GetLastError() == ERROR_MR_MID_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(fmt(SYS, NULL, ERROR_FILE_NOT_FOUND, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), out, sizeof out) == 0 && GetLastError() == ERROR_RESOURCE_LANG_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(fmt(SYS, NULL, ERROR_FILE_NOT_FOUND, 0, NULL, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    /* kernel32 and ntdll as modules */
    HMODULE k32 = GetModuleHandleA("kernel32.dll"), nt = GetModuleHandleA("ntdll.dll");
    CHECK(fmt(SYS | FORMAT_MESSAGE_FROM_HMODULE, k32, ERROR_ARENA_TRASHED, 0, out, sizeof out) && IS("The storage control blocks were destroyed.\r\n"));
    CHECK(fmt(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, nt, 0xC0000008 /* STATUS_INVALID_HANDLE */, 0, out, sizeof out) && IS("An invalid HANDLE was specified.\r\n"));
    CHECK(fmt(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, nt, 0xC0000135, 0, out, sizeof out) && strstr(out, "%hs was not found"));
    SetLastError(0xdeadbeef); CHECK(fmt(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, nt, 0xC0FFEE00, 0, out, sizeof out) == 0 && GetLastError() == ERROR_MR_MID_NOT_FOUND);
    /* a builtin without a message table */
    SetLastError(0xdeadbeef); CHECK(fmt(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, LoadLibraryA("user32.dll"), 1, 0, out, sizeof out) == 0 && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND);
    /* ... with FROM_SYSTEM as the fallback */
    CHECK(fmt(SYS | FORMAT_MESSAGE_FROM_HMODULE, LoadLibraryA("user32.dll"), ERROR_FILE_NOT_FOUND, 0, out, sizeof out) && IS("The system cannot find the file specified.\r\n"));
}

static void test_module_table(void)
{
    char out[256];
    WCHAR wout[256];
    HMODULE self = GetModuleHandleA(NULL);
    DWORD M = FORMAT_MESSAGE_FROM_HMODULE;
    CHECK(fmt(M, NULL, 1, 0, out, sizeof out, "Ann", 3) && IS("Hello Ann, you have 3 messages.\r\n"));     /* NULL: this program */
    CHECK(fmt(M, self, 1, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), out, sizeof out, "Ann", 3) && IS("Hallo Ann, du hast 3 Nachrichten.\r\n"));
    CHECK(fmt(M, self, 2, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN_SWISS), out, sizeof out) && IS("Nur Text.\r\n"));   /* by primary language */
    CHECK(fmt(M, self, 2, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), out, sizeof out) && IS("Plain text.\r\n"));
    CHECK(fmtw(M, self, 0x100, 0, wout, 256) && !wcscmp(wout, L"A message in a second block.\r\n"));
    SetLastError(0xdeadbeef); CHECK(fmt(M, self, 3, 0, out, sizeof out) == 0 && GetLastError() == ERROR_MR_MID_NOT_FOUND);
    SetLastError(0xdeadbeef); CHECK(fmt(M, self, 1, MAKELANGID(LANG_FRENCH, SUBLANG_FRENCH), out, sizeof out, "x", 1) == 0 && GetLastError() == ERROR_RESOURCE_LANG_NOT_FOUND);
    /* FindResourceExW: the same rules, with errors */
    CHECK(FindResourceExW(self, (LPCWSTR)RT_MESSAGETABLE, MAKEINTRESOURCEW(1), MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN)) != NULL);
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceExW(self, (LPCWSTR)RT_MESSAGETABLE, MAKEINTRESOURCEW(1), MAKELANGID(LANG_FRENCH, SUBLANG_FRENCH)) && GetLastError() == ERROR_RESOURCE_LANG_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceExW(self, (LPCWSTR)RT_MESSAGETABLE, MAKEINTRESOURCEW(7), 0) && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!FindResourceExW(self, (LPCWSTR)RT_DIALOG, MAKEINTRESOURCEW(1), 0) && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND);
    CHECK(FindResourceW(self, MAKEINTRESOURCEW(1), (LPCWSTR)RT_MESSAGETABLE) != NULL);
}

int main(void)
{
    test_strings();
    test_ignore_inserts_and_wrap();
    test_wide_and_allocate();
    test_system();
    test_module_table();
    printf("%s\n", fails ? "FORMATMSG FAIL" : "FORMATMSG OK");
    return fails != 0;
}
