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
    SetLastError(0xdeadbeef); CHECK(fmt(SYS, NULL, ERROR_FILE_NOT_FOUND, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), out, sizeof out) == 0 && GetLastError() == 15100 /* ERROR_MUI_FILE_NOT_LOADED, Windows 26100 */);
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
    CHECK(fmt(M, self, 2, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), out, sizeof out) && IS("Nur Text.\r\n"));
    /* not by primary language: Windows 11 26100 (own-tests/classified.tsv, this line; run 23 q1440.sets.0407,0411.*: ex0807=error_1815) */
    SetLastError(0xdeadbeef); CHECK(fmt(M, self, 2, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN_SWISS), out, sizeof out) == 0 && GetLastError() == ERROR_RESOURCE_LANG_NOT_FOUND);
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

typedef struct {
    WORD Length;
    WORD Flags;
    BYTE Text[1];
} TEST_MRE;

static int mre_contains(const TEST_MRE *e, const char *needle)
{
    if (!e || e->Length < 4) return 0;
    size_t n = e->Length - 4;
    if (e->Flags & 1) {
        WCHAR wneedle[128];
        size_t i = 0;
        for (; needle[i] && i < 127; i++) wneedle[i] = (unsigned char)needle[i];
        wneedle[i] = 0;
        WCHAR wbuf[256];
        size_t wn = n / 2 < 255 ? n / 2 : 255;
        memcpy(wbuf, e->Text, wn * 2);
        wbuf[wn] = 0;
        return wcsstr(wbuf, wneedle) != NULL;
    }
    char abuf[256];
    size_t an = n < 255 ? n : 255;
    memcpy(abuf, e->Text, an);
    abuf[an] = 0;
    return strstr(abuf, needle) != NULL;
}

/* Build a minimal 4096-byte PE datafile containing 4 corrupt/truncated RT_MESSAGETABLE
 * languages so RtlFindMessage's bounds/overflow/zero-length checks are exercised end-to-end. */
static HMODULE load_corrupt_msg_datafile(WCHAR *path_out)
{
    BYTE img[4096];
    memset(img, 0, sizeof img);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x1000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x400;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x400;
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec->Name, ".rsrc", 5);
    sec->Misc.VirtualSize = 0x400;
    sec->VirtualAddress = 0x400;
    sec->SizeOfRawData = 0x400;
    sec->PointerToRawData = 0x400;

    /* Resource tree at RVA 0x400: root (1 named type "CUSTOM" + 1 ID type 11) -> name 1 -> 5 lang entries */
    BYTE *r = img + 0x400;
    IMAGE_RESOURCE_DIRECTORY *d0 = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x00);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e0 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d0 + 1);
    d0->NumberOfNamedEntries = 1;
    d0->NumberOfIdEntries = 1;
    e0[0].Name = 0x80000000u | 0xE0u; e0[0].OffsetToData = 0x80000000u | 0xD0u;
    e0[1].Id = 11; e0[1].OffsetToData = 0x80000000u | 0x20u;
    static const WORD custom_name[] = { 6, 'C', 'U', 'S', 'T', 'O', 'M' };
    memcpy(r + 0xE0, custom_name, sizeof custom_name);

    IMAGE_RESOURCE_DIRECTORY *d1 = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x20);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e1 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d1 + 1);
    d1->NumberOfIdEntries = 1;
    e1[0].Id = 1; e1[0].OffsetToData = 0x80000000u | 0x40u;

    IMAGE_RESOURCE_DIRECTORY *d2 = (IMAGE_RESOURCE_DIRECTORY *)(r + 0x40);
    IMAGE_RESOURCE_DIRECTORY_ENTRY *e2 = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(d2 + 1);
    d2->NumberOfIdEntries = 5;
    for (int i = 0; i < 5; i++) {
        e2[i].Id = (WORD)(0x0401 + i);
        e2[i].OffsetToData = (DWORD)(0x80 + i * 0x10);
    }

    /* Lang 0x0401: nblocks = 0x7FFFFFFF (integer-overflow attempt) */
    IMAGE_RESOURCE_DATA_ENTRY *de = (IMAGE_RESOURCE_DATA_ENTRY *)(r + 0x80);
    de[0].OffsetToData = 0x500; de[0].Size = 16;
    *(DWORD *)(img + 0x500) = 0x7FFFFFFFu;

    /* Lang 0x0402: valid block [1..2], entry 1 has Length = 0 (infinite-loop attempt) */
    de[1].OffsetToData = 0x520; de[1].Size = 24;
    *(DWORD *)(img + 0x520) = 1;  /* nblocks */
    *(DWORD *)(img + 0x524) = 1;  /* LowId */
    *(DWORD *)(img + 0x528) = 2;  /* HighId */
    *(DWORD *)(img + 0x52C) = 16; /* OffsetToEntries */
    *(WORD  *)(img + 0x530) = 0;  /* Length == 0! */

    /* Lang 0x0403: OffsetToEntries past end of resource */
    de[2].OffsetToData = 0x540; de[2].Size = 16;
    *(DWORD *)(img + 0x540) = 1;
    *(DWORD *)(img + 0x544) = 1;
    *(DWORD *)(img + 0x548) = 1;
    *(DWORD *)(img + 0x54C) = 0x1000;

    /* Lang 0x0404: truncated < 4 bytes */
    de[3].OffsetToData = 0x560; de[3].Size = 2;

    /* Lang 0x0405: valid entry (proves the synthetic datafile tree resolves properly) */
    de[4].OffsetToData = 0x580; de[4].Size = 28;
    *(DWORD *)(img + 0x580) = 1;  /* nblocks */
    *(DWORD *)(img + 0x584) = 7;  /* LowId */
    *(DWORD *)(img + 0x588) = 7;  /* HighId */
    *(DWORD *)(img + 0x58C) = 16; /* OffsetToEntries */
    *(WORD  *)(img + 0x590) = 12; /* Length */
    *(WORD  *)(img + 0x592) = 0;  /* Flags: ANSI */
    memcpy(img + 0x594, "DATAOK\0", 7);

    GetTempPathW(MAX_PATH, path_out);
    wcscat(path_out, L"tt_corrupt_msg.dll");
    HANDLE f = CreateFileW(path_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    DWORD wr = 0;
    WriteFile(f, img, sizeof img, &wr, NULL);
    CloseHandle(f);
    return LoadLibraryExW(path_out, NULL, LOAD_LIBRARY_AS_DATAFILE);
}

static void test_rtl_find_message(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE self = GetModuleHandleA(NULL);
    typedef LONG (WINAPI *find_msg_t)(HMODULE, ULONG, ULONG, ULONG, const TEST_MRE **);
    find_msg_t pFind = (find_msg_t)GetProcAddress(nt, "RtlFindMessage");
    CHECK(pFind != NULL);
    if (!pFind) return;

    const TEST_MRE *ent = NULL;
    /* PE module message table (multi-block, multi-language) */
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, 1, &ent) == 0 && mre_contains(ent, "Hello %1"));
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), 1, &ent) == 0 && mre_contains(ent, "Hallo %1"));
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), 2, &ent) == 0 && mre_contains(ent, "Nur Text."));
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN_SWISS), 2, &ent) == (LONG)0xC0000204);   /* recorded on Windows 11 26100 (own-tests/classified.tsv, this line) */
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, 0x100, &ent) == 0 && mre_contains(ent, "second block"));

    /* Not found / wrong lang / wrong type; out pointer untouched on failure */
    const TEST_MRE *sentinel = (const TEST_MRE *)(uintptr_t)0x5a5a;
    ent = sentinel;
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, 3, &ent) == (LONG)0xC0000109 && ent == sentinel);
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_FRENCH, SUBLANG_FRENCH), 1, &ent) == (LONG)0xC0000204 && ent == sentinel);
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_DIALOG, 0, 1, &ent) == (LONG)0xC000008A && ent == sentinel);

    /* Builtin ntdll / kernel32 / user32 (+ L4 UNICODE flag + M3 English sublanguages & upper-bits lang) */
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, 0xC0000008u, &ent) == 0 && (ent->Flags & 1) && mre_contains(ent, "invalid HANDLE"));
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_UK), 0xC0000008u, &ent) == 0 && mre_contains(ent, "invalid HANDLE"));
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_AUS), 0xC0000008u, &ent) == 0 && mre_contains(ent, "invalid HANDLE"));
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_CAN), 0xC0000008u, &ent) == 0 && mre_contains(ent, "invalid HANDLE"));
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0x12340409u, 0xC0000008u, &ent) == 0 && mre_contains(ent, "invalid HANDLE"));
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0x56780809u, 0xC0000008u, &ent) == 0 && mre_contains(ent, "invalid HANDLE"));
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), 0xC0000008u, &ent) == (LONG)0xC0000204);
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, 0xC0FFEE00u, &ent) == (LONG)0xC0000109);
    CHECK(pFind(nt, (ULONG)(uintptr_t)RT_DIALOG, 0, 0xC0000008u, &ent) == (LONG)0xC000008A);
    CHECK(pFind(k32, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, ERROR_FILE_NOT_FOUND, &ent) == 0 && (ent->Flags & 1) && mre_contains(ent, "cannot find the file"));
    CHECK(pFind(k32, (ULONG)(uintptr_t)RT_MESSAGETABLE, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_UK), ERROR_FILE_NOT_FOUND, &ent) == 0 && mre_contains(ent, "cannot find the file"));
    CHECK(pFind(LoadLibraryA("user32.dll"), (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, 1, &ent) == (LONG)0xC000008A);

    /* M3 sibling: FormatMessageW with non-US English sublanguage (en-GB 0x0809) and upper-bits lang */
    {
        WCHAR wbuf[256];
        CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, nt, 0xC0000008u, 0x0809u, wbuf, 256, NULL) > 0);
        CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, nt, 0xC0000008u, 0x12340809u, wbuf, 256, NULL) > 0);
        CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, ERROR_FILE_NOT_FOUND, 0x0809u, wbuf, 256, NULL) > 0);
        CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, ERROR_FILE_NOT_FOUND, 0x56780C09u, wbuf, 256, NULL) > 0);
    }

    /* NULL / invalid args */
    CHECK(pFind(self, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, 1, NULL) == (LONG)0xC000000D);
    CHECK(pFind(NULL, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0, 1, &ent) == (LONG)0xC0000089);

    /* Corrupt / truncated RT_MESSAGETABLE + H2 bogus type >= 0x10000 / bad pointers on named-resource PE */
    WCHAR tmp[MAX_PATH + 32];
    HMODULE bad = load_corrupt_msg_datafile(tmp);
    CHECK(bad != NULL);
    if (bad) {
        CHECK(pFind(bad, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0x0405, 7, &ent) == 0 && mre_contains(ent, "DATAOK"));
        CHECK(pFind(bad, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0x0401, 1, &ent) == (LONG)0xC0000109);
        CHECK(pFind(bad, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0x0402, 2, &ent) == (LONG)0xC0000109);
        CHECK(pFind(bad, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0x0403, 1, &ent) == (LONG)0xC0000109);
        CHECK(pFind(bad, (ULONG)(uintptr_t)RT_MESSAGETABLE, 0x0404, 1, &ent) == (LONG)0xC0000109);
        /* L4 sibling: FormatMessageW on LOAD_LIBRARY_AS_DATAFILE handle */
        WCHAR dfbuf[64] = {0};
        CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS, bad, 7, 0x0405, dfbuf, 64, NULL) > 0 && wcsstr(dfbuf, L"DATAOK") != NULL);
        /* H2: RtlFindMessage with type >= 0x10000 on PE containing named resource type "CUSTOM" must not SIGSEGV */
        CHECK(pFind(bad, 0x10000u, 0, 1, &ent) == (LONG)0xC000008A);
        CHECK(pFind(bad, 0xDEADBEEFu, 0, 1, &ent) == (LONG)0xC000008A);
        /* H2 sibling: LdrFindResource_U / LdrFindResourceDirectory_U / FindResourceExW / FindResourceA with bogus pointers */
        typedef struct { ULONG_PTR Type, Name; ULONG Language; } TEST_LDR_RES_INFO;
        typedef LONG (WINAPI *ldr_find_t)(HMODULE, const TEST_LDR_RES_INFO *, ULONG, void **);
        ldr_find_t pLdrFind = (ldr_find_t)GetProcAddress(nt, "LdrFindResource_U");
        ldr_find_t pLdrFindDir = (ldr_find_t)GetProcAddress(nt, "LdrFindResourceDirectory_U");
        CHECK(pLdrFind != NULL && pLdrFindDir != NULL);
        void *bad_res = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        CHECK(bad_res != NULL && (uintptr_t)bad_res > 0xFFFF);
        if (pLdrFind && pLdrFindDir && bad_res) {
            void *out_r = NULL;
            TEST_LDR_RES_INFO bad_type = { (ULONG_PTR)bad_res, 1, 0 };
            TEST_LDR_RES_INFO bad_name = { 11, (ULONG_PTR)bad_res, 0 };
            CHECK(pLdrFind(bad, &bad_type, 3, &out_r) == (LONG)0xC0000005);
            CHECK(pLdrFind(bad, &bad_name, 3, &out_r) == (LONG)0xC0000005);
            CHECK(pLdrFind(bad, (const TEST_LDR_RES_INFO *)bad_res, 3, &out_r) == (LONG)0xC0000005);
            CHECK(pLdrFindDir(bad, &bad_type, 1, &out_r) == (LONG)0xC0000005);
            /* Valid named resource lookup still succeeds */
            TEST_LDR_RES_INFO good_named = { (ULONG_PTR)L"CUSTOM", 0, 0 };
            CHECK(pLdrFindDir(bad, &good_named, 1, &out_r) == 0 && out_r != NULL);
        }
        if (bad_res) {
            SetLastError(0);
            CHECK(FindResourceExW(bad, (LPCWSTR)bad_res, MAKEINTRESOURCEW(1), 0) == NULL && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(FindResourceA(bad, MAKEINTRESOURCEA(1), (LPCSTR)bad_res) == NULL && GetLastError() == ERROR_NOACCESS);
            VirtualFree(bad_res, 0, MEM_RELEASE);
        }
        FreeLibrary(bad);
        DeleteFileW(tmp);
    }
}

static void test_audit_regressions(void)
{
    char out[256];
    WCHAR wout[256];
    /* floating-point formats: on i386 a double occupies two 32-bit slots */
    CHECK(fmt(S, "%1!.2f!", 0, 0, out, sizeof out, 3.14159) == 4 && IS("3.14"));
    CHECK(fmt(S, "%1!.3g!", 0, 0, out, sizeof out, 12.5) == 4 && IS("12.5"));
    CHECK(fmtw(S, L"%1!.2f!", 0, 0, wout, 256, 2.5) == 4 && !wcscmp(wout, L"2.50"));
    {
        double d = 6.25;
#ifdef _WIN64
        ULONG_PTR a[2];
        memcpy(&a[0], &d, sizeof d);
        a[1] = 42;
        CHECK(FormatMessageA(S | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%1!.2f! %2!d!", 0, 0, out, sizeof out, (va_list *)a) == 7 && IS("6.25 42"));
#else
        ULONG_PTR a[3];
        memcpy(&a[0], &d, sizeof d);
        a[2] = 42;
        CHECK(FormatMessageA(S | FORMAT_MESSAGE_ARGUMENT_ARRAY, "%1!.2f! %3!d!", 0, 0, out, sizeof out, (va_list *)a) == 7 && IS("6.25 42"));
#endif
    }
    /* va != NULL with *va == NULL must not crash when an insert is referenced */
    {
        va_list null_ap;
        memset(&null_ap, 0, sizeof null_ap);
        SetLastError(0xdeadbeef);
        CHECK(FormatMessageA(S, "%1", 0, 0, out, sizeof out, &null_ap) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    /* NULL output buffer with non-zero size (without ALLOCATE_BUFFER) must fail cleanly */
    SetLastError(0xdeadbeef);
    CHECK(FormatMessageA(S | FORMAT_MESSAGE_IGNORE_INSERTS, "hello", 0, 0, NULL, 64, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(FormatMessageW(S | FORMAT_MESSAGE_IGNORE_INSERTS, L"hello", 0, 0, NULL, 64, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* excessive flag repetition must not overflow the internal printf format buffer */
    SetLastError(0xdeadbeef);
    CHECK(fmt(S, "%1!--------------------d!", 0, 0, out, sizeof out, 7) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* repeated valid flags within cap are deduplicated and still format properly */
    CHECK(fmt(S, "%1!---4d!", 0, 0, out, sizeof out, 7) == 4 && IS("7   "));
}

int main(void)
{
    test_strings();
    test_ignore_inserts_and_wrap();
    test_wide_and_allocate();
    test_system();
    test_module_table();
    test_rtl_find_message();
    test_audit_regressions();
    printf("%s\n", fails ? "FORMATMSG FAIL" : "FORMATMSG OK");
    return fails != 0;
}
