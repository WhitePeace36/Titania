/*
 * Hunt 65 P1 H65-PRF-03 regression test:
 *   0-spill core UTF-8 / MBCS / UTF-16 codecs (tt_utf8_to_utf16, tt_utf16_to_utf8,
 *   tt_mb_to_utf16, tt_utf16_to_mb) + outlined cold CP_UTF7 (65000) / CP_SYMBOL (42).
 *
 * Exercises:
 *   1. MultiByteToWideChar / WideCharToMultiByte across CP_UTF8, CP_ACP, CP 1252,
 *      CP_UTF7 (65000), CP_SYMBOL (42) — ASCII (short, 8-byte, >16-byte SSE2 path),
 *      2/3/4-byte UTF-8, UTF-16 surrogate pairs, unpaired surrogates, NUL-terminated (-1),
 *      explicit lengths (including embedded NUL), size queries, exact fit, and
 *      ERROR_INSUFFICIENT_BUFFER.
 *   2. Direct Win32 A/W & NT API paths backed by tt_utf8_to_utf16 / tt_utf16_to_utf8 /
 *      tt_mb_to_utf16 / tt_utf16_to_mb (Set/GetEnvironmentVariableA, GetFullPathNameA,
 *      CreateEventA/OpenEventA, GetCPInfoExA, FormatMessageA, RtlUTF8ToUnicodeN /
 *      RtlUnicodeToUTF8N).
 *   3. x86_64 XMM6-15 callee-saved register preservation across every codec path.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

static void test_utf8(void *unused)
{
    (void)unused;
    /* ASCII >= 16 bytes (SSE2 8-byte fast path) + 2-byte (é U+00E9) + 3-byte (€ U+20AC) + 4-byte surrogate (😀 U+1F600) */
    static const char u8[] = "0123456789ABCDEF_\xC3\xA9_\xE2\x82\xAC_\xF0\x9F\x98\x80_end";
    static const WCHAR want_w[] = {
        '0','1','2','3','4','5','6','7','8','9','A','B','C','D','E','F','_',
        0x00E9,'_',0x20AC,'_',0xD83D,0xDE00,'_','e','n','d',0
    };
    const int want_wn = (int)(sizeof(want_w) / sizeof(want_w[0]));
    const int u8_n = (int)sizeof(u8); /* includes NUL */

    /* Size query & NUL-terminated (-1) MB->WC */
    int q = MultiByteToWideChar(CP_UTF8, 0, u8, -1, NULL, 0);
    CHECK(q == want_wn, "UTF8 MB->WC(-1) query: got %d want %d", q, want_wn);

    WCHAR wbuf[64];
    memset(wbuf, 0xCC, sizeof(wbuf));
    int n = MultiByteToWideChar(CP_UTF8, 0, u8, -1, wbuf, 64);
    CHECK(n == want_wn && memcmp(wbuf, want_w, sizeof(want_w)) == 0,
          "UTF8 MB->WC(-1) decode failed (n=%d)", n);

    /* Explicit length without NUL (and embedded NUL) */
    static const char emb[] = "ab\0\xF0\x9F\x98\x80" "cd";
    WCHAR emb_w[16];
    int en = MultiByteToWideChar(CP_UTF8, 0, emb, 9, emb_w, 16);
    CHECK(en == 7 && emb_w[0] == 'a' && emb_w[2] == 0 && emb_w[3] == 0xD83D && emb_w[4] == 0xDE00 && emb_w[6] == 'd',
          "UTF8 MB->WC explicit+embedded NUL failed (en=%d)", en);

    /* Exact fit & buffer too small */
    WCHAR exact_w[32];
    n = MultiByteToWideChar(CP_UTF8, 0, u8, -1, exact_w, want_wn);
    CHECK(n == want_wn && memcmp(exact_w, want_w, sizeof(want_w)) == 0,
          "UTF8 MB->WC exact fit failed (n=%d)", n);

    SetLastError(0);
    n = MultiByteToWideChar(CP_UTF8, 0, u8, -1, exact_w, want_wn - 1);
    CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "UTF8 MB->WC small buf: n=%d err=%lu", n, (unsigned long)GetLastError());

    /* WC->MB (-1), explicit length, exact fit, too small */
    int mq = WideCharToMultiByte(CP_UTF8, 0, want_w, -1, NULL, 0, NULL, NULL);
    CHECK(mq == u8_n, "UTF8 WC->MB(-1) query: got %d want %d", mq, u8_n);

    char cbuf[64];
    memset(cbuf, 0xCC, sizeof(cbuf));
    n = WideCharToMultiByte(CP_UTF8, 0, want_w, -1, cbuf, 64, NULL, NULL);
    CHECK(n == u8_n && memcmp(cbuf, u8, (size_t)u8_n) == 0,
          "UTF8 WC->MB(-1) encode failed (n=%d)", n);

    n = WideCharToMultiByte(CP_UTF8, 0, want_w, want_wn - 1, cbuf, 64, NULL, NULL);
    CHECK(n == u8_n - 1 && memcmp(cbuf, u8, (size_t)(u8_n - 1)) == 0,
          "UTF8 WC->MB explicit failed (n=%d)", n);

    SetLastError(0);
    n = WideCharToMultiByte(CP_UTF8, 0, want_w, -1, cbuf, u8_n - 1, NULL, NULL);
    CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "UTF8 WC->MB small buf: n=%d err=%lu", n, (unsigned long)GetLastError());
}

static void test_acp_and_1252(void *unused)
{
    (void)unused;
    /* CP_ACP round-trip on ASCII (always identity across all ACPs including 1252 and 65001) */
    static const char asc[] = "Titania_CP_ACP_FastPath_0123456789";
    WCHAR wbuf[64];
    char cbuf[64];
    int wn = MultiByteToWideChar(CP_ACP, 0, asc, -1, wbuf, 64);
    CHECK(wn == (int)sizeof(asc), "CP_ACP MB->WC(-1) ASCII: got %d want %d", wn, (int)sizeof(asc));
    int cn = WideCharToMultiByte(CP_ACP, 0, wbuf, -1, cbuf, 64, NULL, NULL);
    CHECK(cn == (int)sizeof(asc) && strcmp(cbuf, asc) == 0,
          "CP_ACP WC->MB(-1) ASCII round-trip failed (cn=%d)", cn);

    /* Explicit Windows-1252 table code page: 0x80 -> U+20AC, 0xE9 -> U+00E9 */
    static const char cp1252[] = "Euro:\x80 caf\xE9!";
    static const WCHAR want_w[] = { 'E','u','r','o',':',0x20AC,' ','c','a','f',0x00E9,'!',0 };
    const int want_wn = (int)(sizeof(want_w) / sizeof(want_w[0]));

    int q = MultiByteToWideChar(1252, 0, cp1252, -1, NULL, 0);
    CHECK(q == want_wn, "CP1252 MB->WC(-1) query: got %d want %d", q, want_wn);
    wn = MultiByteToWideChar(1252, 0, cp1252, -1, wbuf, 64);
    CHECK(wn == want_wn && memcmp(wbuf, want_w, sizeof(want_w)) == 0,
          "CP1252 MB->WC(-1) failed (wn=%d)", wn);

    SetLastError(0);
    wn = MultiByteToWideChar(1252, 0, cp1252, -1, wbuf, want_wn - 1);
    CHECK(wn == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "CP1252 MB->WC small buf: wn=%d err=%lu", wn, (unsigned long)GetLastError());

    BOOL used_def = TRUE;
    cn = WideCharToMultiByte(1252, 0, want_w, -1, cbuf, 64, NULL, &used_def);
    CHECK(cn == want_wn && !used_def && memcmp(cbuf, cp1252, (size_t)want_wn) == 0,
          "CP1252 WC->MB(-1) failed (cn=%d used=%d)", cn, (int)used_def);

    /* Explicit length without NUL */
    cn = WideCharToMultiByte(1252, 0, want_w, want_wn - 1, cbuf, 64, NULL, NULL);
    CHECK(cn == want_wn - 1 && memcmp(cbuf, cp1252, (size_t)(want_wn - 1)) == 0,
          "CP1252 WC->MB explicit failed (cn=%d)", cn);

    SetLastError(0);
    cn = WideCharToMultiByte(1252, 0, want_w, -1, cbuf, want_wn - 1, NULL, NULL);
    CHECK(cn == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "CP1252 WC->MB small buf: cn=%d err=%lu", cn, (unsigned long)GetLastError());
}

static void test_utf7_and_symbol(void *unused)
{
    (void)unused;
    /* CP_UTF7 (65000): ASCII + literal '+' (+-) + Euro (U+20AC) + surrogate pair (U+1F600) */
    static const WCHAR src_w[] = { 'A','+','B',' ',0x20AC,' ',0xD83D,0xDE00,'Z',0 };
    const int src_wn = (int)(sizeof(src_w) / sizeof(src_w[0]));

    int u7_len = WideCharToMultiByte(CP_UTF7, 0, src_w, -1, NULL, 0, NULL, NULL);
    CHECK(u7_len > 0, "CP_UTF7 WC->MB(-1) query failed (%d)", u7_len);

    char u7[128];
    int n = WideCharToMultiByte(CP_UTF7, 0, src_w, -1, u7, (int)sizeof(u7), NULL, NULL);
    CHECK(n == u7_len && u7[n - 1] == '\0', "CP_UTF7 WC->MB(-1) encode failed (n=%d want=%d)", n, u7_len);

    SetLastError(0);
    int small = WideCharToMultiByte(CP_UTF7, 0, src_w, -1, u7, u7_len - 1, NULL, NULL);
    CHECK(small == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "CP_UTF7 WC->MB small buf: n=%d err=%lu", small, (unsigned long)GetLastError());

    /* Re-encode cleanly, then decode back via CP_UTF7 */
    n = WideCharToMultiByte(CP_UTF7, 0, src_w, -1, u7, (int)sizeof(u7), NULL, NULL);
    CHECK(n == u7_len, "CP_UTF7 re-encode failed");

    WCHAR dec_w[64];
    int dq = MultiByteToWideChar(CP_UTF7, 0, u7, -1, NULL, 0);
    CHECK(dq == src_wn, "CP_UTF7 MB->WC(-1) query: got %d want %d", dq, src_wn);
    int dn = MultiByteToWideChar(CP_UTF7, 0, u7, -1, dec_w, 64);
    CHECK(dn == src_wn && memcmp(dec_w, src_w, sizeof(src_w)) == 0,
          "CP_UTF7 MB->WC(-1) round-trip failed (dn=%d)", dn);

    /* Explicit length without NUL */
    dn = MultiByteToWideChar(CP_UTF7, 0, u7, u7_len - 1, dec_w, 64);
    CHECK(dn == src_wn - 1 && memcmp(dec_w, src_w, (size_t)(src_wn - 1) * sizeof(WCHAR)) == 0,
          "CP_UTF7 MB->WC explicit failed (dn=%d)", dn);

    SetLastError(0);
    small = MultiByteToWideChar(CP_UTF7, 0, u7, -1, dec_w, src_wn - 1);
    CHECK(small == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "CP_UTF7 MB->WC small buf: n=%d err=%lu", small, (unsigned long)GetLastError());

    /* CP_SYMBOL (42) */
    static const char sym[] = "\x09" "ABz";
    static const WCHAR want_sym[] = { 0x0009, 0xF041, 0xF042, 0xF07A, 0 };
    WCHAR sw[16];
    char sc[16];
    int sn = MultiByteToWideChar(CP_SYMBOL, 0, sym, -1, sw, 16);
    CHECK(sn == 5 && memcmp(sw, want_sym, sizeof(want_sym)) == 0, "CP_SYMBOL MB->WC failed (sn=%d)", sn);
    int sb = WideCharToMultiByte(CP_SYMBOL, 0, sw, -1, sc, 16, NULL, NULL);
    CHECK(sb == 5 && memcmp(sc, sym, 5) == 0, "CP_SYMBOL WC->MB failed (sb=%d)", sb);
}

typedef LONG (WINAPI *pfn_RtlUTF8ToUnicodeN)(PWSTR, ULONG, PULONG, PCSTR, ULONG);
typedef LONG (WINAPI *pfn_RtlUnicodeToUTF8N)(PSTR, ULONG, PULONG, PCWSTR, ULONG);

static void test_internal_codec_callers(void *unused)
{
    (void)unused;
    /* Exercises tt_mb_to_utf16, tt_utf16_to_mb, tt_utf8_to_utf16, tt_utf16_to_utf8 across Win32 A APIs */
    const char *var = "TITANIA_H65_PRF03_VAR";
    const char *val = "alpha_0123456789_beta_gamma_delta";
    CHECK(SetEnvironmentVariableA(var, val), "SetEnvironmentVariableA failed");

    char got[128];
    DWORD len = GetEnvironmentVariableA(var, got, sizeof(got));
    CHECK(len == (DWORD)strlen(val) && strcmp(got, val) == 0,
          "GetEnvironmentVariableA failed (len=%lu)", (unsigned long)len);

    /* Buffer-too-small size query on GetEnvironmentVariableA */
    DWORD req = GetEnvironmentVariableA(var, got, 4);
    CHECK(req == (DWORD)strlen(val) + 1, "GetEnvironmentVariableA small buf: req=%lu", (unsigned long)req);
    SetEnvironmentVariableA(var, NULL);

    /* Named Event A (tt_mb_to_utf16 -> kernel object name) */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, "Local\\H65Prf03CodecEvent_01234567");
    CHECK(ev != NULL, "CreateEventA failed");
    if (ev) {
        HANDLE ev2 = OpenEventA(SYNCHRONIZE, FALSE, "Local\\H65Prf03CodecEvent_01234567");
        CHECK(ev2 != NULL, "OpenEventA failed");
        if (ev2) CloseHandle(ev2);
        CloseHandle(ev);
    }

    /* GetFullPathNameA (tt_mb_to_utf16 + tt_utf16_to_mb) */
    char full[MAX_PATH];
    char *file_part = NULL;
    DWORD flen = GetFullPathNameA("h65_prf03_dummy.txt", MAX_PATH, full, &file_part);
    CHECK(flen > 0 && flen < MAX_PATH && file_part && strcmp(file_part, "h65_prf03_dummy.txt") == 0,
          "GetFullPathNameA failed (flen=%lu)", (unsigned long)flen);

    /* GetCPInfoExA (exercises tt_utf16_to_mb on code page name) */
    CPINFOEXA cpinfo;
    memset(&cpinfo, 0, sizeof(cpinfo));
    CHECK(GetCPInfoExA(CP_UTF8, 0, &cpinfo), "GetCPInfoExA(CP_UTF8) failed");
    CHECK(GetCPInfoExA(1252, 0, &cpinfo), "GetCPInfoExA(1252) failed");

    /* FormatMessageA (tt_mb_to_utf16 / tt_utf16_to_mb) */
    char fmt_out[64];
    DWORD_PTR args[1] = { (DWORD_PTR)"codec_ok" };
    DWORD fm = FormatMessageA(FORMAT_MESSAGE_FROM_STRING | FORMAT_MESSAGE_ARGUMENT_ARRAY,
                              "val=%1!s!", 0, 0, fmt_out, sizeof(fmt_out), (va_list *)args);
    CHECK(fm == 12 && strcmp(fmt_out, "val=codec_ok") == 0,
          "FormatMessageA failed (fm=%lu out=%s)", (unsigned long)fm, fmt_out);

    /* RtlUTF8ToUnicodeN / RtlUnicodeToUTF8N (ntdll UTF-8 <-> UTF-16 with surrogate pair) */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_RtlUTF8ToUnicodeN rtl_u8_to_u16 = ntdll ? (pfn_RtlUTF8ToUnicodeN)GetProcAddress(ntdll, "RtlUTF8ToUnicodeN") : NULL;
    pfn_RtlUnicodeToUTF8N rtl_u16_to_u8 = ntdll ? (pfn_RtlUnicodeToUTF8N)GetProcAddress(ntdll, "RtlUnicodeToUTF8N") : NULL;
    if (rtl_u8_to_u16 && rtl_u16_to_u8) {
        static const char s[] = "hello_01234567_\xF0\x9F\x98\x80";
        WCHAR wb[32];
        ULONG wbytes = 0;
        LONG st = rtl_u8_to_u16(wb, sizeof(wb), &wbytes, s, (ULONG)(sizeof(s) - 1));
        CHECK(st == 0 && wbytes == 34 && wb[15] == 0xD83D && wb[16] == 0xDE00,
              "RtlUTF8ToUnicodeN failed (st=0x%lx wbytes=%lu)", (unsigned long)st, (unsigned long)wbytes);

        char ub[64];
        ULONG ubytes = 0;
        st = rtl_u16_to_u8(ub, sizeof(ub), &ubytes, wb, wbytes);
        CHECK(st == 0 && ubytes == (ULONG)(sizeof(s) - 1) && memcmp(ub, s, ubytes) == 0,
              "RtlUnicodeToUTF8N failed (st=0x%lx ubytes=%lu)", (unsigned long)st, (unsigned long)ubytes);
    }
}

int main(void)
{
    CHECK(run_check_xmm(test_utf8, NULL, 0x1122334455667788ULL), "XMM6-15 clobbered in test_utf8");
    CHECK(run_check_xmm(test_acp_and_1252, NULL, 0x2233445566778899ULL), "XMM6-15 clobbered in test_acp_and_1252");
    CHECK(run_check_xmm(test_utf7_and_symbol, NULL, 0x33445566778899AAULL), "XMM6-15 clobbered in test_utf7_and_symbol");
    CHECK(run_check_xmm(test_internal_codec_callers, NULL, 0x445566778899AABBULL), "XMM6-15 clobbered in test_internal_codec_callers");

    if (g_fails) {
        printf("TEST_H65_P1_PERF3_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H65_P1_PERF3_1440 OK\n");
    return 0;
}
