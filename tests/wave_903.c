/* Wave 903: Combined Wine conformance regression test for msvcrt + ucrtbase (Win11 10.0.26100 parity). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <locale.h>
#include <errno.h>
#include <float.h>

static int fails;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s (line %d)\n", msg, __LINE__); fails++; } } while (0)

typedef struct { unsigned char ld[10]; } ms_ldouble_t;

static void test_ucrt_file_layout(void)
{
    HMODULE hu = GetModuleHandleA("ucrtbase.dll");
    if (!hu) hu = LoadLibraryA("ucrtbase.dll");
    CHECK(hu != NULL, "load ucrtbase");
    if (!hu) return;

    FILE *(__cdecl *ufopen)(const char *, const char *) = (void *)GetProcAddress(hu, "fopen");
    int (__cdecl *ufclose)(FILE *) = (void *)GetProcAddress(hu, "fclose");
    size_t (__cdecl *ufwrite)(const void *, size_t, size_t, FILE *) = (void *)GetProcAddress(hu, "fwrite");
    int (__cdecl *usetvbuf)(FILE *, char *, int, size_t) = (void *)GetProcAddress(hu, "setvbuf");
    int (__cdecl *ugetbuf)(FILE *, char ***, char ***, int **) = (void *)GetProcAddress(hu, "_get_stream_buffer_pointers");
    CHECK(ufopen && ufclose && ufwrite && usetvbuf && ugetbuf, "ucrtbase stdio exports");
    if (!ufopen || !ufclose || !ufwrite || !usetvbuf || !ugetbuf) return;

    struct ucrt_iobuf {
        char *_ptr;
        char *_base;
        int   _cnt;
        int   _flag;
        int   _file;
        int   _charbuf;
        int   _bufsiz;
        char *_tmpfname;
        CRITICAL_SECTION _crit;
    };

    char tmp[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    strcat(tmp, "wave903_ucrt_file.tmp");

    FILE *f = ufopen(tmp, "wb");
    CHECK(f != NULL, "ucrt fopen");
    if (!f) return;
    struct ucrt_iobuf *u = (struct ucrt_iobuf *)f;
    CHECK(!(u->_flag & 0x440), "fresh ucrt FILE flag has no 0x440");

    CHECK(ufwrite("init", 1, 4, f) == 4, "ucrt fwrite 4");
    CHECK((u->_flag & 0x40) != 0, "ucrt FILE _IOBUFFER_CRT (0x40) set");
    CHECK(u->_cnt + 4 == u->_bufsiz, "ucrt FILE _cnt + 4 == _bufsiz");

    char *ptr0 = u->_ptr;
    int cnt0 = u->_cnt;
    CHECK(ufwrite("hello", 1, 5, f) == 5, "ucrt fwrite 5");
    CHECK(u->_ptr == ptr0 + 5, "ucrt FILE _ptr advanced by 5");
    CHECK(u->_cnt == cnt0 - 5, "ucrt FILE _cnt decremented by 5");
    CHECK(u->_ptr + u->_cnt == u->_base + u->_bufsiz, "ucrt FILE _ptr + _cnt == _base + _bufsiz");

    char **pbase = NULL, **pptr = NULL;
    int *pcnt = NULL;
    CHECK(ugetbuf(f, &pbase, &pptr, &pcnt) == 0, "_get_stream_buffer_pointers ok");
    CHECK(pbase == &u->_base && pptr == &u->_ptr && pcnt == &u->_cnt, "_get_stream_buffer_pointers exact offsets");

    CHECK(usetvbuf(f, NULL, _IONBF, 0) == 0, "ucrt setvbuf _IONBF");
    CHECK((u->_flag & 0x400) != 0, "ucrt FILE _IOBUFFER_NONE (0x400) set");

    CHECK(TryEnterCriticalSection(&u->_crit) != 0, "ucrt FILE inline CRITICAL_SECTION valid");
    LeaveCriticalSection(&u->_crit);

    ufclose(f);
    DeleteFileA(tmp);
}

#ifndef _WIN64
static void test_i386_control87_ambiguous(void)
{
    HMODULE hu = GetModuleHandleA("ucrtbase.dll");
    if (!hu) hu = LoadLibraryA("ucrtbase.dll");
    unsigned (__cdecl *p_control87)(unsigned, unsigned) = (void *)GetProcAddress(hu, "_control87");
    int (__cdecl *p__control87_2)(unsigned, unsigned, unsigned *, unsigned *) = (void *)GetProcAddress(hu, "__control87_2");
    CHECK(p_control87 && p__control87_2, "i386 control87 exports");
    if (!p_control87 || !p__control87_2) return;

    unsigned x0 = 0, s0 = 0, x1 = 0, s1 = 0;
    CHECK(p__control87_2(0, 0, &x0, &s0) == 1, "__control87_2 init");
    CHECK(p__control87_2(0, _EM_INVALID, &x1, NULL) == 1, "__control87_2 clear x87 _EM_INVALID");
    CHECK(p__control87_2(0, 0, &x1, &s1) == 1, "__control87_2 query");
    unsigned r = p_control87(0, 0);
    CHECK(r == (x1 | s1 | _EM_AMBIGUOUS), "i386 _control87 returns x86_cw | sse2_cw | _EM_AMBIGUOUS");
    p_control87(x0, ~0u);
}
#endif

static void test_msvcrt_locale_and_string(void)
{
    HMODULE hm = LoadLibraryA("msvcrt.dll");
    HMODULE hu = GetModuleHandleA("ucrtbase.dll");
    if (!hu) hu = LoadLibraryA("ucrtbase.dll");
    CHECK(hm != NULL && hu != NULL, "load msvcrt + ucrtbase");
    if (!hm || !hu) return;

    char *(__cdecl *m_setlocale)(int, const char *) = (void *)GetProcAddress(hm, "setlocale");
    char *(__cdecl *u_setlocale)(int, const char *) = (void *)GetProcAddress(hu, "setlocale");
    void *(__cdecl *m_create_locale)(int, const char *) = (void *)GetProcAddress(hm, "_create_locale");
    void (__cdecl *m_free_locale)(void *) = (void *)GetProcAddress(hm, "_free_locale");
    int (__cdecl *m_wcsicmp_l)(const wchar_t *, const wchar_t *, void *) = (void *)GetProcAddress(hm, "_wcsicmp_l");
    void *(__cdecl *m_memcpy)(void *, const void *, size_t) = (void *)GetProcAddress(hm, "memcpy");
    size_t (__cdecl *m_mbrlen)(const char *, size_t, int *) = (void *)GetProcAddress(hm, "mbrlen");
    size_t (__cdecl *m_mbrtowc)(wchar_t *, const char *, size_t, int *) = (void *)GetProcAddress(hm, "mbrtowc");
    size_t (__cdecl *m_mbsrtowcs)(wchar_t *, const char **, size_t, int *) = (void *)GetProcAddress(hm, "mbsrtowcs");
    size_t (__cdecl *u_mbsrtowcs)(wchar_t *, const char **, size_t, int *) = (void *)GetProcAddress(hu, "mbsrtowcs");
    int (__cdecl *m_mbsrtowcs_s)(size_t *, wchar_t *, size_t, const char **, size_t, int *) = (void *)GetProcAddress(hm, "mbsrtowcs_s");
    size_t (__cdecl *m_wcsrtombs)(char *, const wchar_t **, size_t, int *) = (void *)GetProcAddress(hm, "wcsrtombs");
    int (__cdecl *m_mbstowcs_s)(size_t *, wchar_t *, size_t, const char *, size_t) = (void *)GetProcAddress(hm, "mbstowcs_s");
    int (__cdecl *m_wcstombs_s_l)(size_t *, char *, size_t, const wchar_t *, size_t, void *) = (void *)GetProcAddress(hm, "_wcstombs_s_l");
    int (__cdecl *m_wctob)(wchar_t) = (void *)GetProcAddress(hm, "wctob");
    int (__cdecl *u_wctob)(wchar_t) = (void *)GetProcAddress(hu, "wctob");
    unsigned short (__cdecl *m_btowc)(int) = (void *)GetProcAddress(hm, "btowc");
    size_t (__cdecl *m_wcrtomb)(char *, wchar_t, int *) = (void *)GetProcAddress(hm, "wcrtomb");
    int (__cdecl *m_wcrtomb_s)(size_t *, char *, size_t, wchar_t, int *) = (void *)GetProcAddress(hm, "wcrtomb_s");
    char *(__cdecl *m_gcvt)(double, int, char *) = (void *)GetProcAddress(hm, "_gcvt");
    int (__cdecl *m_gcvt_s)(char *, size_t, double, int) = (void *)GetProcAddress(hm, "_gcvt_s");
    int (__cdecl *m_setmbcp)(int) = (void *)GetProcAddress(hm, "_setmbcp");
    int (__cdecl *m_getmbcp)(void) = (void *)GetProcAddress(hm, "_getmbcp");
    int (__cdecl *m_mbsnbcat_s)(unsigned char *, size_t, const unsigned char *, size_t) = (void *)GetProcAddress(hm, "_mbsnbcat_s");
    int (__cdecl *m_mbsupr_s)(unsigned char *, size_t) = (void *)GetProcAddress(hm, "_mbsupr_s");
    int (__cdecl *m_mbslwr_s)(unsigned char *, size_t) = (void *)GetProcAddress(hm, "_mbslwr_s");
    size_t (__cdecl *m_strxfrm)(char *, const char *, size_t) = (void *)GetProcAddress(hm, "strxfrm");
    int (__cdecl *m_stringtold)(ms_ldouble_t *, char **, const char *, int) = (void *)GetProcAddress(hm, "__STRINGTOLD");
    int (__cdecl *m_tolower)(int) = (void *)GetProcAddress(hm, "tolower");
    int *(__cdecl *m_errno)(void) = (void *)GetProcAddress(hm, "_errno");

    /* 1. msvcrt locale aliases, canonical names, rejections vs ucrtbase */
    const char *r;
    r = m_setlocale(LC_ALL, "american-english");
    CHECK(r && !strcmp(r, "English_United States.1252"), "american-english");
    r = m_setlocale(LC_ALL, "australian");
    CHECK(r && !strcmp(r, "English_Australia.1252"), "australian");
    r = m_setlocale(LC_ALL, "belgian");
    CHECK(r && !strcmp(r, "Dutch_Belgium.1252"), "belgian");
    r = m_setlocale(LC_ALL, "uk");
    CHECK(r && !strcmp(r, "English_United Kingdom.1252"), "uk -> en-GB");
    r = m_setlocale(LC_ALL, "chinese-simplified");
    CHECK(r && !strcmp(r, "Chinese (Simplified)_China.936"), "chinese-simplified");
    r = m_setlocale(LC_ALL, "chinese-traditional");
    CHECK(r && !strcmp(r, "Chinese (Traditional)_Taiwan.950"), "chinese-traditional");
    r = m_setlocale(LC_ALL, "korean");
    CHECK(r && !strcmp(r, "Korean_Korea.949"), "korean -> Korean_Korea.949");
    r = m_setlocale(LC_ALL, "Korean_Korea.949");
    CHECK(r && !strcmp(r, "Korean_Korea.949"), "Korean_Korea.949 round-trip");
    r = m_setlocale(LC_ALL, "norwegian-bokmal");
    CHECK(r && !strcmp(r, "Norwegian Bokm\xe5l_Norway.1252"), "norwegian-bokmal ANSI 1252");
    r = m_setlocale(LC_ALL, "norwegian-nynorsk");
    CHECK(r && !strcmp(r, "Norwegian-Nynorsk_Norway.1252"), "norwegian-nynorsk");
    r = m_setlocale(LC_ALL, "turkish");
    CHECK(r && (!strcmp(r, "Turkish_T\xfcrkiye.1254") || !strcmp(r, "Turkish_Turkey.1254")), "turkish ANSI 1254");
    CHECK(m_setlocale(LC_ALL, "English_United States.UTF8") == NULL, "msvcrt rejects .UTF8");
    CHECK(m_setlocale(LC_ALL, "en-US") == NULL, "msvcrt rejects BCP-47 en-US");
    CHECK(u_setlocale(LC_ALL, "en-US") != NULL, "ucrtbase accepts en-US");
    CHECK(u_setlocale(LC_ALL, ".utf8") != NULL, "ucrtbase accepts .utf8");
    CHECK(m_create_locale(LC_ALL, "Japanese_Japan.3000") == NULL, "invalid codepage 3000 rejected");
    m_setlocale(LC_ALL, "C");
    /* Win11 26100 (run22 p42_sweep344 q1440.state.{msvcrt,ucrtbase}.setlocale, commit 4dba6f498 CRTR-1):
     * msvcrt and ucrtbase maintain independent locale state */
    r = u_setlocale(LC_ALL, NULL);
    CHECK(r && strcmp(r, "C") != 0, "ucrtbase locale unaffected by msvcrt setlocale(C)");
    CHECK(u_setlocale(LC_ALL, "C") != NULL, "ucrtbase reset to C");

    /* 2. _wcsicmp_l exact character difference */
    CHECK(m_wcsicmp_l(L"i", L"a", NULL) == 8 && m_wcsicmp_l(L"a", L"i", NULL) == -8, "_wcsicmp_l returns diff");

    /* 3. Overlapping msvcrt memcpy */
    char mem[64];
    strcpy(mem, "c:/xil/overlap/test/string");
    size_t slen = strlen(mem);
    m_memcpy(mem + 5, mem, slen + 1);
    CHECK(!memcmp(mem + 5, "c:/xil/overlap/test/string", slen + 1), "msvcrt memcpy overlap-safe");

    /* 4. mbrlen / mbrtowc in CP936 */
    CHECK(m_setlocale(LC_ALL, ".936") != NULL, "setlocale .936");
    const unsigned char mb936[] = { 0xb0, 0xb1, 0xb2, 0x20, 0 };
    int st = 0; wchar_t dst = 0x20;
    CHECK(m_mbrlen((const char *)mb936, 1, NULL) == (size_t)-2, "mbrlen NULL state -2");
    CHECK(m_mbrtowc(&dst, (const char *)mb936, 2, NULL) == 2 && dst == 0x6c28, "mbrtowc NULL state isolated");
    CHECK(m_mbrtowc(&dst, (const char *)mb936 + 2, 2, NULL) == 2 && dst == 0x3f, "mbrtowc invalid trail -> '?'");
    dst = 0x20;
    CHECK(m_mbrtowc(&dst, (const char *)mb936, 1, &st) == (size_t)-2 && dst == 0 && st == 0xb0, "mbrtowc lead byte state");
    CHECK(m_mbrtowc(&dst, (const char *)mb936 + 1, 1, &st) == 2 && dst == 0x6c28 && st == 0, "mbrtowc split complete returns 2");

    /* 5. mbsrtowcs / mbsrtowcs_s / wcsrtombs / mbstowcs_s / wcstombs_s_l / wcrtomb in CP932 */
    CHECK(m_setlocale(LC_ALL, "Japanese_Japan.932") != NULL, "setlocale .932");
    const char hiragana[] = { (char)0x82, (char)0xa0, (char)0x82, (char)0xa1, 0 };
    wchar_t wout[8];
    st = hiragana[0]; /* sign-extended char */
    const char *p = hiragana + 1;
    CHECK(m_mbsrtowcs(wout, &p, 6, &st) == 2 && wout[0] == 0x3042 && wout[1] == 0xff61 && wout[2] == 0 && p == NULL, "mbsrtowcs signed state");
    /* Split DBCS completing right before NUL must not advance past NUL */
    const char trail_nul[3] = { (char)0xa0, 0, 'X' };
    st = (char)0x82; p = trail_nul;
    CHECK(m_mbsrtowcs(wout, &p, 6, &st) == 1 && wout[0] == 0x3042 && wout[1] == 0 && p == NULL, "msvcrt mbsrtowcs split-at-NUL no OOB");
    /* UCRT mbsrtowcs advances by 1 on split DBCS completion (CRTR-1: set ucrtbase locale explicitly) */
    r = u_setlocale(LC_ALL, NULL);
    CHECK(r && !strcmp(r, "C"), "ucrtbase locale stays C after msvcrt setlocale(.932)");
    CHECK(u_setlocale(LC_ALL, "Japanese_Japan.932") != NULL, "ucrtbase setlocale .932");
    st = (char)0x82; p = hiragana + 1;
    CHECK(u_mbsrtowcs && u_mbsrtowcs(wout, &p, 6, &st) == 2 && wout[0] == 0x3042 && wout[1] == 0x3043 && wout[2] == 0 && p == NULL, "ucrt mbsrtowcs split DBCS");

    size_t ret = 0;
    p = hiragana; *m_errno() = 0;
    CHECK(m_mbsrtowcs_s(&ret, wout, 1, &p, 6, NULL) == 0 && ret == 2 && wout[0] == 0 && p == hiragana + 2 && *m_errno() == 0, "msvcrt mbsrtowcs_s fill without NUL");

    CHECK(m_mbstowcs_s(&ret, NULL, 0, hiragana, 1) == 0 && ret == 3, "mbstowcs_s NULL dst ignores count");
    CHECK(m_wcrtomb(NULL, 0x3042, NULL) == 2, "msvcrt wcrtomb(NULL, 0x3042) == 2");
    char mbout[8]; st = 1;
    CHECK(m_wcrtomb(mbout, 0x3042, &st) == 2 && st == 0, "wcrtomb clears state");
    mbout[0] = 0x20;
    CHECK(m_wcrtomb(mbout, 0xffff, NULL) == (size_t)-1 && mbout[0] == '?', "wcrtomb EILSEQ writes '?'");
    mbout[0] = 0x20;
    CHECK(m_wcrtomb_s(&ret, mbout, sizeof(mbout), 0xffff, NULL) == 42 && mbout[0] == '?', "wcrtomb_s EILSEQ writes '?'");

    const wchar_t *wp = L"text"; st = -3;
    CHECK(m_wcsrtombs(mbout, &wp, 4, &st) == 4 && st == 0, "wcsrtombs clears state");

    m_setlocale(LC_ALL, "C");
    CHECK(u_setlocale(LC_ALL, "C") != NULL, "ucrtbase setlocale C for wctob");
    ret = (size_t)-1;
    CHECK(m_wcstombs_s_l(&ret, NULL, 0, L"\xfffd", 1, NULL) == 0 && ret == 2, "wcstombs_s_l C-locale size query");
    ret = (size_t)-1;
    CHECK(m_wcstombs_s_l(&ret, mbout, sizeof(mbout), L"\xfffd", 1, NULL) == 42 && ret == 0, "wcstombs_s_l error sets ret=0");

    /* 6. wctob / btowc */
    CHECK(m_wctob(0x81) == (signed char)0x81 && u_wctob(0x81) == 0x81, "msvcrt vs ucrtbase wctob");
    CHECK(m_btowc(0x100) == 0 && m_btowc(0x1e0) == 0xe0, "btowc masks to low byte");

    /* 7. _gcvt / _gcvt_s */
    char gbuf[32];
    *m_errno() = 0;
    CHECK(m_gcvt(1.2, -1, gbuf) == NULL && *m_errno() == ERANGE, "_gcvt negative digits -> ERANGE");
    CHECK(m_gcvt_s(gbuf, 5, 1.2, 10) == ERANGE && gbuf[0] == '\0', "_gcvt_s digits >= size -> ERANGE");

    /* 8. _mbsnbcat_s & CP936 _mbsupr_s/_mbslwr_s */
    CHECK(m_mbsnbcat_s(NULL, 0, NULL, 0) == 0, "_mbsnbcat_s(NULL,0,NULL,0)==0");
    unsigned char catbuf[16];
    memcpy(catbuf, "dinosaur", 9);
    CHECK(m_mbsnbcat_s(catbuf, 9, (const unsigned char *)"duck", 5) == ERANGE && !memcmp(catbuf, "\0inosaurd", 9), "_mbsnbcat_s ERANGE partial copy");
    int oldcp = m_getmbcp();
    m_setmbcp(936);
    unsigned char c936[16];
    memcpy(c936, "\xa2\xa1\xa2\xa2q", 6);
    CHECK(m_mbsupr_s(c936, sizeof(c936)) == 0 && !memcmp(c936, "\xa2\xf1\xa2\xf2Q", 6), "CP936 _mbsupr_s");
    CHECK(m_mbslwr_s(c936, sizeof(c936)) == 0 && !memcmp(c936, "\xa2\xa1\xa2\xa2q", 6), "CP936 _mbslwr_s");
    m_setmbcp(oldcp);

    /* 9. strxfrm C-locale & non-C overflow */
    char xbuf[16] = "abcdef";
    *m_errno() = 0x1234;
    CHECK(m_strxfrm(xbuf, "src", 1) == 3 && xbuf[0] == 's' && xbuf[1] == 'b' && *m_errno() == 0x1234, "strxfrm C-locale");
    CHECK(m_setlocale(LC_ALL, "polish") != NULL, "setlocale polish");
    xbuf[0] = 'a';
    CHECK(m_strxfrm(xbuf, "src", 5) > 5 && xbuf[0] == 0, "strxfrm Polish overflow clears dest[0]");
    m_setlocale(LC_ALL, "C");

    /* 10. __STRINGTOLD subnormal + errno preservation */
    ms_ldouble_t ldv; char *ep = NULL;
    *m_errno() = 0x1234;
    CHECK(m_stringtold(&ldv, &ep, "3.65e-4951", 0) == 0 && *m_errno() == 0x1234, "__STRINGTOLD subnormal");
    CHECK(m_stringtold(&ldv, &ep, "1.82e-4951", 0) == 0 && *m_errno() == 0x1234, "__STRINGTOLD 1.82e-4951");
    CHECK(m_stringtold(&ldv, &ep, "1e-99999", 0) == 1 && *m_errno() == 0x1234, "__STRINGTOLD underflow");

    /* 11. msvcrt tolower negative signed char in C locale after locale changed */
    *m_errno() = 0x1234;
    int lt = m_tolower((signed char)0xd0);
    CHECK(*m_errno() == 42, "tolower negative signed char post-locale sets EILSEQ");
    (void)lt;
    if (m_free_locale) {
        void *loc = m_create_locale(LC_ALL, "German_Germany.1252");
        CHECK(loc != NULL, "_create_locale valid");
        if (loc) m_free_locale(loc);
    }
}

int main(void)
{
    test_ucrt_file_layout();
#ifndef _WIN64
    test_i386_control87_ambiguous();
#endif
    test_msvcrt_locale_and_string();
    if (fails) { printf("WAVE_903 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_903 OK\n");
    return 0;
}
