/*
 * Topic 553 regression test: Codepage pseudo-CP resolution (CP_ACP/CP_OEMCP/CP_MACCP/CP_THREAD_ACP),
 * CP_SYMBOL size-query validation, IsValidCodePage(0..3) preservation, NTDLL/RTL ACP-vs-UTF-8
 * conversion parity, RichEdit pseudo-CP & Wingdings separation, and MAPI32 OpenStreamOnFile paths.
 * Runs headless.
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <richedit.h>
#include <objidl.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: " __VA_ARGS__, __LINE__); printf(" [%s]\n", #c); fails++; } } while (0)

typedef LONG NTSTATUS;
#define STATUS_SUCCESS          ((NTSTATUS)0x00000000L)
#define STATUS_BUFFER_OVERFLOW  ((NTSTATUS)0x80000005L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char  *Buffer;
} ANSI_STR;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNI_STR;

static void test_rtl_ntdll_acp(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (!nt) return;

    NTSTATUS (WINAPI *pA2U)(UNI_STR *, const ANSI_STR *, BOOLEAN) = (void *)GetProcAddress(nt, "RtlAnsiStringToUnicodeString");
    NTSTATUS (WINAPI *pU2A)(ANSI_STR *, const UNI_STR *, BOOLEAN) = (void *)GetProcAddress(nt, "RtlUnicodeStringToAnsiString");
    DWORD    (WINAPI *pA2USz)(const ANSI_STR *)                   = (void *)GetProcAddress(nt, "RtlAnsiStringToUnicodeSize");
    DWORD    (WINAPI *pU2ASz)(const UNI_STR *)                    = (void *)GetProcAddress(nt, "RtlUnicodeStringToAnsiSize");
    void     (WINAPI *pFreeU)(UNI_STR *)                          = (void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    void     (WINAPI *pFreeA)(ANSI_STR *)                         = (void *)GetProcAddress(nt, "RtlFreeAnsiString");
    BOOLEAN  (WINAPI *pCreateFromAz)(UNI_STR *, const char *)     = (void *)GetProcAddress(nt, "RtlCreateUnicodeStringFromAsciiz");
    NTSTATUS (WINAPI *pU2MBN)(char *, ULONG, ULONG *, const WCHAR *, ULONG) = (void *)GetProcAddress(nt, "RtlUnicodeToMultiByteN");
    NTSTATUS (WINAPI *pMB2UN)(WCHAR *, ULONG, ULONG *, const char *, ULONG) = (void *)GetProcAddress(nt, "RtlMultiByteToUnicodeN");
    NTSTATUS (WINAPI *pMB2USz)(DWORD *, const char *, ULONG)      = (void *)GetProcAddress(nt, "RtlMultiByteToUnicodeSize");
    NTSTATUS (WINAPI *pU2MBSz)(ULONG *, const WCHAR *, ULONG)     = (void *)GetProcAddress(nt, "RtlUnicodeToMultiByteSize");

    CHECK(pA2U && pU2A && pA2USz && pU2ASz && pFreeU && pFreeA && pCreateFromAz && pU2MBN && pMB2UN && pMB2USz && pU2MBSz,
          "all ntdll ANSI/MB exports resolved");
    if (!pA2U || !pU2A || !pA2USz || !pU2ASz || !pFreeU || !pFreeA || !pCreateFromAz || !pU2MBN || !pMB2UN || !pMB2USz || !pU2MBSz)
        return;

    UINT acp = GetACP();
    const char *mb_in = NULL;
    ULONG mb_len = 0;
    const WCHAR *wc_exp = NULL;
    ULONG wc_chars = 0;

    static const char cp1252_s[] = "\xE9\x80\xE4";               /* é € ä */
    static const WCHAR cp1252_w[] = { 0x00E9, 0x20AC, 0x00E4, 0 };
    static const char cp932_s[]  = "\x82\xA0" "A";               /* あ A */
    static const WCHAR cp932_w[]  = { 0x3042, 0x0041, 0 };
    static const char cp1251_s[] = "\xCF\xF0\xE8";               /* П р и */
    static const WCHAR cp1251_w[] = { 0x041F, 0x0440, 0x0438, 0 };

    if (acp == 1252) {
        mb_in = cp1252_s; mb_len = 3; wc_exp = cp1252_w; wc_chars = 3;
    } else if (acp == 932) {
        mb_in = cp932_s; mb_len = 3; wc_exp = cp932_w; wc_chars = 2;
    } else if (acp == 1251) {
        mb_in = cp1251_s; mb_len = 3; wc_exp = cp1251_w; wc_chars = 3;
    } else {
        /* Fallback for UTF-8 or other ACPs: verify ASCII + size consistency */
        static const char ascii_s[] = "Hi!";
        static const WCHAR ascii_w[] = { 'H', 'i', '!', 0 };
        mb_in = ascii_s; mb_len = 3; wc_exp = ascii_w; wc_chars = 3;
    }

    ANSI_STR as = { (USHORT)mb_len, (USHORT)(mb_len + 1), (char *)mb_in };
    DWORD usz = pA2USz(&as);
    CHECK(usz == (wc_chars + 1) * 2, "RtlAnsiStringToUnicodeSize=%lu expected %lu (acp=%u)",
          (unsigned long)usz, (unsigned long)((wc_chars + 1) * 2), acp);

    UNI_STR us = { 0, 0, NULL };
    NTSTATUS st = pA2U(&us, &as, TRUE);
    CHECK(st == STATUS_SUCCESS, "RtlAnsiStringToUnicodeString(alloc) st=0x%08lx", (unsigned long)st);
    CHECK(us.Length == wc_chars * 2 && us.MaximumLength == usz && us.Buffer != NULL,
          "RtlAnsiStringToUnicodeString len=%u max=%u", us.Length, us.MaximumLength);
    if (us.Buffer) {
        CHECK(memcmp(us.Buffer, wc_exp, (wc_chars + 1) * 2) == 0,
              "RtlAnsiStringToUnicodeString content mismatch (got 0x%04x, exp 0x%04x)",
              us.Buffer[0], wc_exp[0]);
    }

    /* Non-allocating path: too small for NUL must overflow, exact size must succeed */
    WCHAR ubuf[16];
    UNI_STR us_small = { 0, (USHORT)(wc_chars * 2), ubuf };
    CHECK(pA2U(&us_small, &as, FALSE) == STATUS_BUFFER_OVERFLOW,
          "RtlAnsiStringToUnicodeString(!alloc) rejects missing NUL room");
    UNI_STR us_fit = { 0, (USHORT)((wc_chars + 1) * 2), ubuf };
    memset(ubuf, 0xCC, sizeof ubuf);
    CHECK(pA2U(&us_fit, &as, FALSE) == STATUS_SUCCESS && us_fit.Length == wc_chars * 2 &&
          memcmp(ubuf, wc_exp, (wc_chars + 1) * 2) == 0,
          "RtlAnsiStringToUnicodeString(!alloc) exact fit");

    /* Reverse: RtlUnicodeStringToAnsiSize / RtlUnicodeStringToAnsiString */
    DWORD asz = pU2ASz(&us);
    CHECK(asz == mb_len + 1, "RtlUnicodeStringToAnsiSize=%lu expected %lu (acp=%u)",
          (unsigned long)asz, (unsigned long)(mb_len + 1), acp);

    ANSI_STR as_out = { 0, 0, NULL };
    st = pU2A(&as_out, &us, TRUE);
    CHECK(st == STATUS_SUCCESS, "RtlUnicodeStringToAnsiString(alloc) st=0x%08lx", (unsigned long)st);
    CHECK(as_out.Length == mb_len && as_out.MaximumLength == asz && as_out.Buffer != NULL,
          "RtlUnicodeStringToAnsiString len=%u max=%u", as_out.Length, as_out.MaximumLength);
    if (as_out.Buffer) {
        CHECK(memcmp(as_out.Buffer, mb_in, mb_len) == 0 && as_out.Buffer[mb_len] == 0,
              "RtlUnicodeStringToAnsiString content mismatch (got 0x%02x, exp 0x%02x)",
              (unsigned char)as_out.Buffer[0], (unsigned char)mb_in[0]);
    }

    char abuf[16];
    ANSI_STR as_small = { 0, (USHORT)mb_len, abuf };
    CHECK(pU2A(&as_small, &us, FALSE) == STATUS_BUFFER_OVERFLOW,
          "RtlUnicodeStringToAnsiString(!alloc) rejects missing NUL room");
    ANSI_STR as_fit = { 0, (USHORT)(mb_len + 1), abuf };
    memset(abuf, 0xCC, sizeof abuf);
    CHECK(pU2A(&as_fit, &us, FALSE) == STATUS_SUCCESS && as_fit.Length == mb_len &&
          memcmp(abuf, mb_in, mb_len) == 0 && abuf[mb_len] == 0,
          "RtlUnicodeStringToAnsiString(!alloc) exact fit");

    /* RtlCreateUnicodeStringFromAsciiz */
    UNI_STR us_az = { 0, 0, NULL };
    CHECK(pCreateFromAz(&us_az, mb_in) && us_az.Length == wc_chars * 2 && us_az.Buffer != NULL &&
          memcmp(us_az.Buffer, wc_exp, (wc_chars + 1) * 2) == 0,
          "RtlCreateUnicodeStringFromAsciiz decodes in ACP");
    pFreeU(&us_az);
    pFreeU(&us);
    pFreeA(&as_out);

    /* RtlMultiByteToUnicodeSize / RtlMultiByteToUnicodeN / RtlUnicodeToMultiByteSize / RtlUnicodeToMultiByteN */
    DWORD mb2u_sz = 0;
    CHECK(pMB2USz(&mb2u_sz, mb_in, mb_len) == STATUS_SUCCESS && mb2u_sz == wc_chars * 2,
          "RtlMultiByteToUnicodeSize=%lu expected %lu", (unsigned long)mb2u_sz, (unsigned long)(wc_chars * 2));

    ULONG written = 0;
    memset(ubuf, 0, sizeof ubuf);
    st = pMB2UN(ubuf, sizeof ubuf, &written, mb_in, mb_len);
    CHECK(st == STATUS_SUCCESS && written == mb2u_sz && memcmp(ubuf, wc_exp, wc_chars * 2) == 0,
          "RtlMultiByteToUnicodeN st=0x%08lx wr=%lu exp=%lu", (unsigned long)st, (unsigned long)written, (unsigned long)mb2u_sz);

    /* Overflow check for RtlMultiByteToUnicodeN */
    written = 0;
    st = pMB2UN(ubuf, 2, &written, mb_in, mb_len);
    CHECK(st == STATUS_BUFFER_OVERFLOW && written == 2 && ubuf[0] == wc_exp[0],
          "RtlMultiByteToUnicodeN overflow st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)written);

    ULONG u2mb_sz = 0;
    CHECK(pU2MBSz(&u2mb_sz, wc_exp, wc_chars * 2) == STATUS_SUCCESS && u2mb_sz == mb_len,
          "RtlUnicodeToMultiByteSize=%lu expected %lu", (unsigned long)u2mb_sz, (unsigned long)mb_len);

    written = 0;
    memset(abuf, 0, sizeof abuf);
    st = pU2MBN(abuf, sizeof abuf, &written, wc_exp, wc_chars * 2);
    CHECK(st == STATUS_SUCCESS && written == u2mb_sz && memcmp(abuf, mb_in, mb_len) == 0,
          "RtlUnicodeToMultiByteN st=0x%08lx wr=%lu exp=%lu", (unsigned long)st, (unsigned long)written, (unsigned long)u2mb_sz);

    written = 0;
    st = pU2MBN(abuf, 1, &written, wc_exp, wc_chars * 2);
    CHECK(st == STATUS_BUFFER_OVERFLOW && written == 1 && (unsigned char)abuf[0] == (unsigned char)mb_in[0],
          "RtlUnicodeToMultiByteN overflow st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)written);
}

static void test_thread_acp(void)
{
    UINT acp = GetACP();
    CPINFOEXW ci;
    WCHAR w[8];
    char a[8];

    /* Default thread locale -> CP_THREAD_ACP == GetACP() */
    CHECK(GetCPInfoExW(CP_THREAD_ACP, 0, &ci) && ci.CodePage == acp,
          "default CP_THREAD_ACP=%u expected %u", ci.CodePage, acp);

    /* Japanese (0x0411) -> CP 932 */
    CHECK(SetThreadLocale(0x0411), "SetThreadLocale(0x0411)");
    memset(&ci, 0, sizeof ci);
    CHECK(GetCPInfoExW(CP_THREAD_ACP, 0, &ci) && ci.CodePage == 932,
          "ja-JP CP_THREAD_ACP=%u expected 932", ci.CodePage);
    CHECK(MultiByteToWideChar(CP_THREAD_ACP, 0, "\x82\xA0", 2, w, 8) == 1 && w[0] == 0x3042,
          "CP_THREAD_ACP ja-JP decode 0x82 0xA0 -> U+3042 (got 0x%04x)", w[0]);
    CHECK(WideCharToMultiByte(CP_THREAD_ACP, 0, L"\x3042", 1, a, 8, NULL, NULL) == 2 &&
          (BYTE)a[0] == 0x82 && (BYTE)a[1] == 0xA0,
          "CP_THREAD_ACP ja-JP encode U+3042 -> 0x82 0xA0");
    CHECK(IsDBCSLeadByteEx(CP_THREAD_ACP, 0x82) && !IsDBCSLeadByteEx(CP_THREAD_ACP, 0x41),
          "IsDBCSLeadByteEx(CP_THREAD_ACP) reflects CP 932");

    /* Russian (0x0419) -> CP 1251 */
    CHECK(SetThreadLocale(0x0419), "SetThreadLocale(0x0419)");
    memset(&ci, 0, sizeof ci);
    CHECK(GetCPInfoExW(CP_THREAD_ACP, 0, &ci) && ci.CodePage == 1251,
          "ru-RU CP_THREAD_ACP=%u expected 1251", ci.CodePage);
    CHECK(MultiByteToWideChar(CP_THREAD_ACP, 0, "\xCF", 1, w, 8) == 1 && w[0] == 0x041F,
          "CP_THREAD_ACP ru-RU decode 0xCF -> U+041F (got 0x%04x)", w[0]);
    CHECK(!IsDBCSLeadByteEx(CP_THREAD_ACP, 0x82), "ru-RU not DBCS");

    /* German (0x0407) -> CP 1252 (or ACP if de-DE is system locale) */
    CHECK(SetThreadLocale(0x0407), "SetThreadLocale(0x0407)");
    memset(&ci, 0, sizeof ci);
    UINT exp_de = (GetUserDefaultLCID() == 0x0407) ? acp : 1252;
    CHECK(GetCPInfoExW(CP_THREAD_ACP, 0, &ci) && ci.CodePage == exp_de,
          "de-DE CP_THREAD_ACP=%u expected %u", ci.CodePage, exp_de);
    if (exp_de == 1252) {
        CHECK(MultiByteToWideChar(CP_THREAD_ACP, 0, "\x80", 1, w, 8) == 1 && w[0] == 0x20AC,
              "CP_THREAD_ACP de-DE decode 0x80 -> U+20AC");
    }

    /* Hindi (0x0439, Unicode-only) -> falls back to GetACP() */
    CHECK(SetThreadLocale(0x0439), "SetThreadLocale(0x0439)");
    memset(&ci, 0, sizeof ci);
    CHECK(GetCPInfoExW(CP_THREAD_ACP, 0, &ci) && ci.CodePage == acp,
          "hi-IN (Unicode-only) CP_THREAD_ACP=%u expected %u", ci.CodePage, acp);

    /* Restore default thread locale */
    CHECK(SetThreadLocale(LOCALE_USER_DEFAULT), "restore LOCALE_USER_DEFAULT");
    memset(&ci, 0, sizeof ci);
    CHECK(GetCPInfoExW(CP_THREAD_ACP, 0, &ci) && ci.CodePage == acp,
          "restored CP_THREAD_ACP=%u expected %u", ci.CodePage, acp);
}

static void test_symbol_and_valid_cp(void)
{
    WCHAR w[8];
    char a[8];

    /* CP_SYMBOL (42) !outlen size-query must reject unmappable code units */
    SetLastError(0xdeadbeef);
    CHECK(WideCharToMultiByte(CP_SYMBOL, 0, L"A", 1, NULL, 0, NULL, NULL) == 0 &&
          GetLastError() == ERROR_NO_UNICODE_TRANSLATION,
          "CP_SYMBOL !outlen rejects L'A' with ERROR_NO_UNICODE_TRANSLATION (gle=%lu)", (unsigned long)GetLastError());

    SetLastError(0xdeadbeef);
    static const WCHAR mixed_bad[] = { 0xF041, 'A', 0 };
    CHECK(WideCharToMultiByte(CP_SYMBOL, 0, mixed_bad, 2, NULL, 0, NULL, NULL) == 0 &&
          GetLastError() == ERROR_NO_UNICODE_TRANSLATION,
          "CP_SYMBOL !outlen rejects mixed valid+invalid (gle=%lu)", (unsigned long)GetLastError());

    /* Valid CP_SYMBOL range: < 0x20 and 0xF020..0xF0FF */
    static const WCHAR sym_ok[] = { 0x0000, 0x001F, 0xF020, 0xF041, 0xF0FF };
    CHECK(WideCharToMultiByte(CP_SYMBOL, 0, sym_ok, 5, NULL, 0, NULL, NULL) == 5,
          "CP_SYMBOL !outlen accepts 0x00..0x1F and 0xF020..0xF0FF");
    CHECK(WideCharToMultiByte(CP_SYMBOL, 0, sym_ok, 5, a, 8, NULL, NULL) == 5 &&
          (BYTE)a[0] == 0x00 && (BYTE)a[1] == 0x1F && (BYTE)a[2] == 0x20 &&
          (BYTE)a[3] == 0x41 && (BYTE)a[4] == 0xFF,
          "CP_SYMBOL encode valid");
    CHECK(MultiByteToWideChar(CP_SYMBOL, 0, a, 5, w, 8) == 5 && memcmp(w, sym_ok, 5 * sizeof(WCHAR)) == 0,
          "CP_SYMBOL round-trip decode");

    /* IsValidCodePage(0..3) must remain FALSE; SetConsoleCP(0..3) must remain rejected */
    for (UINT cp = 0; cp <= 3; cp++) {
        CHECK(!IsValidCodePage(cp), "IsValidCodePage(%u) == FALSE", cp);
    }
    UINT orig_in = GetConsoleCP(), orig_out = GetConsoleOutputCP();
    SetLastError(0xdeadbeef);
    CHECK(!SetConsoleCP(0) && GetLastError() == ERROR_INVALID_PARAMETER && GetConsoleCP() == orig_in,
          "SetConsoleCP(0) fails with ERROR_INVALID_PARAMETER");
    SetLastError(0xdeadbeef);
    CHECK(!SetConsoleOutputCP(0) && GetLastError() == ERROR_INVALID_PARAMETER && GetConsoleOutputCP() == orig_out,
          "SetConsoleOutputCP(0) fails with ERROR_INVALID_PARAMETER");
}

static void test_richedit_pseudo_cp(void)
{
    HMODULE mod = LoadLibraryA("riched20.dll");
    CHECK(mod != NULL, "riched20.dll loaded");
    if (!mod) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"CP553RichParent";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"CP553RichParent", L"", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
    HWND re = CreateWindowExW(0, L"RichEdit20W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 200, 100, parent, (HMENU)1, wc.hInstance, NULL);
    CHECK(re != NULL, "RichEdit20W created");
    if (!re) {
        if (parent) DestroyWindow(parent);
        return;
    }

    /* 1) CP_OEMCP (1): byte 0x82 in CP437/CP850 is U+00E9 ('é'), whereas CP1252 0x82 is U+201A;
     *    byte 0xA0 in CP866 is U+0430 ('а'), whereas CP1252 0xA0 is U+00A0. */
    UINT oem = GetOEMCP();
    if (oem == 850 || oem == 437 || oem == 866) {
        const char *oem_in = (oem == 866) ? "\xA0" : "\x82";
        WCHAR oem_exp = (oem == 866) ? 0x0430 : 0x00E9;
        SETTEXTEX st = { ST_DEFAULT, CP_OEMCP };
        CHECK(SendMessageA(re, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)oem_in) != 0, "EM_SETTEXTEX(CP_OEMCP)");
        WCHAR wout[8] = { 0 };
        GETTEXTEX gtw = { sizeof wout, GT_DEFAULT, 1200, NULL, NULL };
        LRESULT n = SendMessageW(re, EM_GETTEXTEX, (WPARAM)&gtw, (LPARAM)wout);
        CHECK(n == 1 && wout[0] == oem_exp, "RichEdit CP_OEMCP decode: n=%ld got=0x%04x exp=0x%04x (oem=%u)",
              (long)n, wout[0], oem_exp, oem);

        char aout[8] = { 0 };
        GETTEXTEX gta = { sizeof aout, GT_DEFAULT, CP_OEMCP, NULL, NULL };
        n = SendMessageA(re, EM_GETTEXTEX, (WPARAM)&gta, (LPARAM)aout);
        CHECK(n == 1 && (BYTE)aout[0] == (BYTE)oem_in[0],
              "RichEdit CP_OEMCP encode: n=%ld got=0x%02x exp=0x%02x",
              (long)n, (BYTE)aout[0], (BYTE)oem_in[0]);

        GETTEXTLENGTHEX gtl = { GTL_NUMBYTES, CP_OEMCP };
        CHECK(SendMessageA(re, EM_GETTEXTLENGTHEX, (WPARAM)&gtl, 0) == 1, "RichEdit EM_GETTEXTLENGTHEX(CP_OEMCP)");
    }

    /* 2) CP_MACCP (2): Mac Roman 0x8E is U+00E9 ('é'), NOT Wingdings! */
    {
        SETTEXTEX st = { ST_DEFAULT, CP_MACCP };
        CHECK(SendMessageA(re, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)"\x8E") != 0, "EM_SETTEXTEX(CP_MACCP)");
        WCHAR wout[8] = { 0 };
        GETTEXTEX gtw = { sizeof wout, GT_DEFAULT, 1200, NULL, NULL };
        LRESULT n = SendMessageW(re, EM_GETTEXTEX, (WPARAM)&gtw, (LPARAM)wout);
        CHECK(n == 1 && wout[0] == 0x00E9, "RichEdit CP_MACCP decode 0x8E -> U+00E9 (got 0x%04x)", wout[0]);

        char aout[8] = { 0 };
        GETTEXTEX gta = { sizeof aout, GT_DEFAULT, CP_MACCP, NULL, NULL };
        n = SendMessageA(re, EM_GETTEXTEX, (WPARAM)&gta, (LPARAM)aout);
        CHECK(n == 1 && (BYTE)aout[0] == 0x8E, "RichEdit CP_MACCP encode U+00E9 -> 0x8E (got 0x%02x)", (BYTE)aout[0]);
    }

    /* 3) CP_THREAD_ACP (3): SetThreadLocale(0x0419) -> CP1251 byte 0xCF is U+041F ('П') */
    {
        CHECK(SetThreadLocale(0x0419), "SetThreadLocale(0x0419) for RichEdit");
        SETTEXTEX st = { ST_DEFAULT, CP_THREAD_ACP };
        CHECK(SendMessageA(re, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)"\xCF") != 0, "EM_SETTEXTEX(CP_THREAD_ACP)");
        WCHAR wout[8] = { 0 };
        GETTEXTEX gtw = { sizeof wout, GT_DEFAULT, 1200, NULL, NULL };
        LRESULT n = SendMessageW(re, EM_GETTEXTEX, (WPARAM)&gtw, (LPARAM)wout);
        CHECK(n == 1 && wout[0] == 0x041F, "RichEdit CP_THREAD_ACP decode 0xCF -> U+041F (got 0x%04x)", wout[0]);

        char aout[8] = { 0 };
        GETTEXTEX gta = { sizeof aout, GT_DEFAULT, CP_THREAD_ACP, NULL, NULL };
        n = SendMessageA(re, EM_GETTEXTEX, (WPARAM)&gta, (LPARAM)aout);
        CHECK(n == 1 && (BYTE)aout[0] == 0xCF, "RichEdit CP_THREAD_ACP encode U+041F -> 0xCF (got 0x%02x)", (BYTE)aout[0]);
        SetThreadLocale(LOCALE_USER_DEFAULT);
    }

    /* 4) RTF Wingdings still maps 0xFC -> U+2714 (checkmark) without colliding with CP_MACCP */
    {
        const char *rtf = "{\\rtf1{\\fonttbl{\\f0 Wingdings;}}\\f0\\'fc}";
        SETTEXTEX st = { ST_DEFAULT, CP_ACP };
        CHECK(SendMessageA(re, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)rtf) != 0, "EM_SETTEXTEX Wingdings RTF");
        WCHAR wout[8] = { 0 };
        GETTEXTEX gtw = { sizeof wout, GT_DEFAULT, 1200, NULL, NULL };
        LRESULT n = SendMessageW(re, EM_GETTEXTEX, (WPARAM)&gtw, (LPARAM)wout);
        CHECK(n == 1 && wout[0] == 0x2714, "RichEdit RTF Wingdings 0xFC -> U+2714 (got 0x%04x)", wout[0]);
    }

    DestroyWindow(re);
    DestroyWindow(parent);
}

static void test_mapi32_open_stream(void)
{
    if (GetACP() != 1252) return;

    HMODULE mapi = LoadLibraryA("mapi32.dll");
    CHECK(mapi != NULL, "mapi32.dll loaded");
    if (!mapi) return;

    typedef HRESULT (WINAPI *open_stream_fn)(void *, void *, ULONG, LPCSTR, LPCSTR, IStream **);
    open_stream_fn pOpenStreamOnFile = (open_stream_fn)GetProcAddress(mapi, "OpenStreamOnFile");
    CHECK(pOpenStreamOnFile != NULL, "OpenStreamOnFile resolved");
    if (!pOpenStreamOnFile) return;

    WCHAR tdir[MAX_PATH];
    DWORD tlen = GetTempPathW(MAX_PATH, tdir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 32, "GetTempPathW");
    if (!tlen) return;

    WCHAR wpath[MAX_PATH];
    wsprintfW(wpath, L"%stt_cp553_caf\x00E9_%lu.tmp", tdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(wpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW non-ASCII temp file");
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    WriteFile(hf, "mapi553", 7, &wr, NULL);
    CloseHandle(hf);

    /* MAPI_UNICODE (0x80000000): must convert UTF-16 -> UTF-8 (not ACP) before tt_win_to_unix */
    IStream *stm = NULL;
    HRESULT hr = pOpenStreamOnFile(NULL, NULL, 0x80000000u, (LPCSTR)wpath, NULL, &stm);
    CHECK(hr == S_OK && stm != NULL, "OpenStreamOnFile(MAPI_UNICODE) hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        char buf[16] = { 0 };
        ULONG got = 0;
        hr = IStream_Read(stm, buf, 7, &got);
        CHECK(hr == S_OK && got == 7 && memcmp(buf, "mapi553", 7) == 0,
              "OpenStreamOnFile(MAPI_UNICODE) read content (got=%lu)", (unsigned long)got);
        IStream_Release(stm);
    }

    /* ANSI branch: CP1252 path with 0xE9 ('é') must convert ACP -> UTF-8 before tt_win_to_unix */
    char apath[MAX_PATH * 2];
    int alen = WideCharToMultiByte(CP_ACP, 0, wpath, -1, apath, sizeof apath, NULL, NULL);
    CHECK(alen > 0, "WideCharToMultiByte path");
    stm = NULL;
    hr = pOpenStreamOnFile(NULL, NULL, 0, apath, NULL, &stm);
    CHECK(hr == S_OK && stm != NULL, "OpenStreamOnFile(ANSI) hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        char buf[16] = { 0 };
        ULONG got = 0;
        hr = IStream_Read(stm, buf, 7, &got);
        CHECK(hr == S_OK && got == 7 && memcmp(buf, "mapi553", 7) == 0,
              "OpenStreamOnFile(ANSI) read content (got=%lu)", (unsigned long)got);
        IStream_Release(stm);
    }

    DeleteFileW(wpath);
}

int main(void)
{
    test_rtl_ntdll_acp();
    test_thread_acp();
    test_symbol_and_valid_cp();
    test_richedit_pseudo_cp();
    test_mapi32_open_stream();

    if (fails) {
        printf("CODEPAGE_SIBLINGS_553 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("CODEPAGE_SIBLINGS_553 OK\n");
    return 0;
}
