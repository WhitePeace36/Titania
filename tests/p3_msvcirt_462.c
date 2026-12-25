/*
 * Topic 462 (P3-6 CRT Part 2B): dual-arch (x86_64 + i386) verification for
 * msvcirt.dll (classic MSVC iostreams), msvcrt40.dll, and msvcrt20.dll.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <limits.h>
#include <math.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } \
} while (0)

#ifdef _WIN64
#define IRT_CALL
#define M(x64, x32) x64
#else
#define IRT_CALL __attribute__((thiscall))
#define M(x64, x32) x32
#endif

#define IOSTATE_goodbit 0x00
#define IOSTATE_eofbit  0x01
#define IOSTATE_failbit 0x02
#define IOSTATE_badbit  0x04

#define OPENMODE_in     0x01
#define OPENMODE_out    0x02
#define OPENMODE_ate    0x04
#define OPENMODE_app    0x08
#define OPENMODE_trunc  0x10
#define OPENMODE_binary 0x80

#define SEEKDIR_beg 0
#define SEEKDIR_cur 1
#define SEEKDIR_end 2

#define FLAGS_skipws     0x0001L
#define FLAGS_left       0x0002L
#define FLAGS_right      0x0004L
#define FLAGS_dec        0x0010L
#define FLAGS_oct        0x0020L
#define FLAGS_hex        0x0040L
#define FLAGS_showbase   0x0080L
#define FLAGS_uppercase  0x0200L
#define FLAGS_showpos    0x0400L
#define FLAGS_fixed      0x1000L
#define FLAGS_unitbuf    0x2000L

static void *gp(HMODULE h, const char *name)
{
    void *p = (void *)GetProcAddress(h, name);
    if (!p) {
        printf("FAIL missing export: %s\n", name);
        fails++;
    }
    return p;
}

static int custom_alloc_calls = 0;
static int custom_free_calls = 0;
static void *__cdecl custom_alloc(LONG n)
{
    custom_alloc_calls++;
    return malloc(n > 0 ? (size_t)n : 1);
}
static void __cdecl custom_free(void *p)
{
    custom_free_calls++;
    free(p);
}

static void *stream_get_ios(void *stream_obj)
{
    const int *vb = *(const int **)stream_obj;
    return (char *)stream_obj + vb[1];
}

static void test_msvcirt_strstreambuf(HMODULE h)
{
    typedef void *(IRT_CALL *ctor_t)(void *);
    typedef void *(IRT_CALL *ctor_buf_t)(void *, char *, int, char *);
    typedef void *(IRT_CALL *ctor_fn_t)(void *, void *(__cdecl *)(LONG), void (__cdecl *)(void *));
    typedef void (IRT_CALL *dtor_t)(void *);
    typedef int (IRT_CALL *sputc_t)(void *, int);
    typedef int (IRT_CALL *sputn_t)(void *, const char *, int);
    typedef int (IRT_CALL *sgetc_t)(void *);
    typedef int (IRT_CALL *sbumpc_t)(void *);
    typedef int (IRT_CALL *sgetn_t)(void *, char *, int);
    typedef int (IRT_CALL *sputbackc_t)(void *, char);
    typedef int (IRT_CALL *in_avail_t)(const void *);
    typedef int (IRT_CALL *out_waiting_t)(const void *);
    typedef LONG (IRT_CALL *seekoff_t)(void *, LONG, int, int);
    typedef LONG (IRT_CALL *seekpos_t)(void *, LONG, int);
    typedef void (IRT_CALL *freeze_t)(void *, int);
    typedef char *(IRT_CALL *str_t)(void *);

    ctor_t p_ctor = (ctor_t)gp(h, M("??0strstreambuf@@QEAA@XZ", "??0strstreambuf@@QAE@XZ"));
    ctor_buf_t p_bctor = (ctor_buf_t)gp(h, M("??0strstreambuf@@QEAA@PEADH0@Z", "??0strstreambuf@@QAE@PADH0@Z"));
    ctor_fn_t p_fctor = (ctor_fn_t)gp(h, M("??0strstreambuf@@QEAA@P6APEAXJ@ZP6AXPEAX@Z@Z", "??0strstreambuf@@QAE@P6APAXJ@ZP6AXPAX@Z@Z"));
    dtor_t p_dtor = (dtor_t)gp(h, M("??1strstreambuf@@UEAA@XZ", "??1strstreambuf@@UAE@XZ"));
    sputc_t p_sputc = (sputc_t)gp(h, M("?sputc@streambuf@@QEAAHH@Z", "?sputc@streambuf@@QAEHH@Z"));
    sputn_t p_sputn = (sputn_t)gp(h, M("?sputn@streambuf@@QEAAHPEBDH@Z", "?sputn@streambuf@@QAEHPBDH@Z"));
    sgetc_t p_sgetc = (sgetc_t)gp(h, M("?sgetc@streambuf@@QEAAHXZ", "?sgetc@streambuf@@QAEHXZ"));
    sbumpc_t p_sbumpc = (sbumpc_t)gp(h, M("?sbumpc@streambuf@@QEAAHXZ", "?sbumpc@streambuf@@QAEHXZ"));
    sgetn_t p_sgetn = (sgetn_t)gp(h, M("?sgetn@streambuf@@QEAAHPEADH@Z", "?sgetn@streambuf@@QAEHPADH@Z"));
    sputbackc_t p_sputbackc = (sputbackc_t)gp(h, M("?sputbackc@streambuf@@QEAAHD@Z", "?sputbackc@streambuf@@QAEHD@Z"));
    in_avail_t p_in_avail = (in_avail_t)gp(h, M("?in_avail@streambuf@@QEBAHXZ", "?in_avail@streambuf@@QBEHXZ"));
    out_waiting_t p_out_wait = (out_waiting_t)gp(h, M("?out_waiting@streambuf@@QEBAHXZ", "?out_waiting@streambuf@@QBEHXZ"));
    seekoff_t p_seekoff = (seekoff_t)gp(h, M("?seekoff@strstreambuf@@UEAAJJW4seek_dir@ios@@H@Z", "?seekoff@strstreambuf@@UAEJJW4seek_dir@ios@@H@Z"));
    seekpos_t p_seekpos = (seekpos_t)gp(h, M("?seekpos@streambuf@@UEAAJJH@Z", "?seekpos@streambuf@@UAEJJH@Z"));
    freeze_t p_freeze = (freeze_t)gp(h, M("?freeze@strstreambuf@@QEAAXH@Z", "?freeze@strstreambuf@@QAEXH@Z"));
    str_t p_str = (str_t)gp(h, M("?str@strstreambuf@@QEAAPEADXZ", "?str@strstreambuf@@QAEPADXZ"));
    if (!p_ctor || !p_bctor || !p_fctor || !p_dtor || !p_sputc || !p_sputn || !p_sgetc || !p_sbumpc ||
        !p_sgetn || !p_sputbackc || !p_in_avail || !p_out_wait || !p_seekoff || !p_seekpos || !p_freeze || !p_str)
        return;

    /* Dynamic strstreambuf */
    char sb[256];
    memset(sb, 0xCC, sizeof sb);
    p_ctor(sb);
    CHECK(p_sputn(sb, "Hello", 5) == 5);
    CHECK(p_sputc(sb, ' ') == 1); /* hits strstreambuf::overflow which returns 1 in MSVC msvcirt */
    CHECK(p_sputn(sb, "World!", 6) == 6);
    CHECK(p_out_wait(sb) == 12);
    CHECK(p_sgetc(sb) == 'H');
    CHECK(p_in_avail(sb) == 12);
    CHECK(p_sbumpc(sb) == 'H');
    CHECK(p_sputbackc(sb, 'h') == 'h');
    char out[16] = { 0 };
    CHECK(p_sgetn(sb, out, 5) == 5);
    CHECK(memcmp(out, "hello", 5) == 0);
    CHECK(p_seekpos(sb, 6, OPENMODE_in) == 6);
    CHECK(p_sgetn(sb, out, 6) == 6);
    CHECK(memcmp(out, "World!", 6) == 0);
    /* Grow past initial capacity via sputn, then seek within allocated buffer and overwrite at offset 40.
     * (Win11 26100 msvcirt::strstreambuf::seekoff past capacity does not rebase pptr after doallocate().) */
    char pad[32];
    memset(pad, '.', sizeof pad);
    CHECK(p_sputn(sb, pad, 32) == 32);
    CHECK(p_seekoff(sb, 40, SEEKDIR_beg, OPENMODE_out) == 40);
    CHECK(p_sputc(sb, 'Z') == 'Z');
    CHECK(p_seekoff(sb, -5, SEEKDIR_beg, OPENMODE_in) == -1);
    char *s = p_str(sb);
    CHECK(s != NULL && s[0] == 'h' && s[40] == 'Z');
    p_freeze(sb, 0); /* unfreeze so dtor frees buffer */
    p_dtor(sb);

    /* Seek past current write capacity returns target offset (Win11 26100 conformance) */
    memset(sb, 0xCC, sizeof sb);
    p_ctor(sb);
    CHECK(p_sputn(sb, "grow", 4) == 4);
    CHECK(p_seekoff(sb, 40, SEEKDIR_beg, OPENMODE_out) == 40);
    p_dtor(sb);

    /* Fixed buffer strstreambuf */
    char fixed[16] = "ABCDEFGHIJ";
    p_bctor(sb, fixed, 10, NULL);
    CHECK(p_in_avail(sb) == 10);
    CHECK(p_sgetc(sb) == 'A');
    CHECK(p_seekoff(sb, 3, SEEKDIR_beg, OPENMODE_in) == 3);
    CHECK(p_sbumpc(sb) == 'D');
    p_dtor(sb);

    /* Custom allocator strstreambuf */
    custom_alloc_calls = 0;
    custom_free_calls = 0;
    p_fctor(sb, custom_alloc, custom_free);
    CHECK(p_sputn(sb, "custom", 6) == 6);
    CHECK(custom_alloc_calls >= 1);
    p_dtor(sb);
    CHECK(custom_free_calls >= 1);

    /* NULL safety */
    CHECK(p_sgetc(NULL) == -1);
    CHECK(p_sbumpc(NULL) == -1);
    CHECK(p_sputc(NULL, 'a') == -1);
    CHECK(p_seekoff(NULL, 0, SEEKDIR_beg, OPENMODE_in) == -1);
}

static void test_msvcirt_strstreams(HMODULE h)
{
    typedef void *(IRT_CALL *os_ctor_t)(void *, int);
    typedef void *(IRT_CALL *is_bctor_t)(void *, char *, int, int);
    typedef void (IRT_CALL *vdtor_t)(void *);
    typedef void *(IRT_CALL *put_str_t)(void *, const char *);
    typedef void *(IRT_CALL *put_int_t)(void *, int);
    typedef void *(IRT_CALL *put_uint_t)(void *, unsigned int);
    typedef void *(IRT_CALL *put_dbl_t)(void *, double);
    typedef void *(IRT_CALL *put_flt_t)(void *, float);
    typedef void *(IRT_CALL *put_ptr_t)(void *, const void *);
    typedef void *(IRT_CALL *put_manip_t)(void *, void *(__cdecl *)(void *));
    typedef int (IRT_CALL *pcount_t)(const void *);
    typedef char *(IRT_CALL *str_t)(void *);
    typedef void (IRT_CALL *freeze_t)(void *, int);
    typedef void *(IRT_CALL *rdbuf_t)(const void *);
    typedef LONG (IRT_CALL *setf_t)(void *, LONG);
    typedef int (IRT_CALL *width_set_t)(void *, int);
    typedef char (IRT_CALL *fill_set_t)(void *, char);
    typedef int (IRT_CALL *prec_set_t)(void *, int);

    typedef void *(IRT_CALL *get_str_t)(void *, char *);
    typedef void *(IRT_CALL *get_int_t)(void *, int *);
    typedef void *(IRT_CALL *get_uint_t)(void *, unsigned int *);
    typedef void *(IRT_CALL *get_dbl_t)(void *, double *);
    typedef void *(IRT_CALL *getline_t)(void *, char *, int, char);
    typedef int (IRT_CALL *gcount_t)(const void *);
    typedef int (IRT_CALL *peek_t)(void *);
    typedef int (IRT_CALL *ios_state_t)(const void *);

    os_ctor_t p_os_ctor = (os_ctor_t)gp(h, M("??0ostrstream@@QEAA@XZ", "??0ostrstream@@QAE@XZ"));
    vdtor_t p_os_dtor = (vdtor_t)gp(h, M("??_Dostrstream@@QEAAXXZ", "??_Dostrstream@@QAEXXZ"));
    put_str_t p_os_str = (put_str_t)gp(h, M("??6ostream@@QEAAAEAV0@PEBD@Z", "??6ostream@@QAEAAV0@PBD@Z"));
    put_int_t p_os_int = (put_int_t)gp(h, M("??6ostream@@QEAAAEAV0@H@Z", "??6ostream@@QAEAAV0@H@Z"));
    put_uint_t p_os_uint = (put_uint_t)gp(h, M("??6ostream@@QEAAAEAV0@I@Z", "??6ostream@@QAEAAV0@I@Z"));
    put_dbl_t p_os_dbl = (put_dbl_t)gp(h, M("??6ostream@@QEAAAEAV0@N@Z", "??6ostream@@QAEAAV0@N@Z"));
    put_flt_t p_os_flt = (put_flt_t)gp(h, M("??6ostream@@QEAAAEAV0@M@Z", "??6ostream@@QAEAAV0@M@Z"));
    put_ptr_t p_os_ptr = (put_ptr_t)gp(h, M("??6ostream@@QEAAAEAV0@PEBX@Z", "??6ostream@@QAEAAV0@PBX@Z"));
    put_manip_t p_os_manip = (put_manip_t)gp(h, M("??6ostream@@QEAAAEAV0@P6AAEAV0@AEAV0@@Z@Z", "??6ostream@@QAEAAV0@P6AAAV0@AAV0@@Z@Z"));
    put_manip_t p_os_iosm = (put_manip_t)gp(h, M("??6ostream@@QEAAAEAV0@P6AAEAVios@@AEAV1@@Z@Z", "??6ostream@@QAEAAV0@P6AAAVios@@AAV1@@Z@Z"));
    void *(__cdecl *p_endl)(void *) = (void *(__cdecl *)(void *))gp(h, M("?endl@@YAAEAVostream@@AEAV1@@Z", "?endl@@YAAAVostream@@AAV1@@Z"));
    void *(__cdecl *p_ends)(void *) = (void *(__cdecl *)(void *))gp(h, M("?ends@@YAAEAVostream@@AEAV1@@Z", "?ends@@YAAAVostream@@AAV1@@Z"));
    void *(__cdecl *p_hex)(void *) = (void *(__cdecl *)(void *))gp(h, M("?hex@@YAAEAVios@@AEAV1@@Z", "?hex@@YAAAVios@@AAV1@@Z"));
    void *(__cdecl *p_dec)(void *) = (void *(__cdecl *)(void *))gp(h, M("?dec@@YAAEAVios@@AEAV1@@Z", "?dec@@YAAAVios@@AAV1@@Z"));
    pcount_t p_pcount = (pcount_t)gp(h, M("?pcount@ostrstream@@QEBAHXZ", "?pcount@ostrstream@@QBEHXZ"));
    str_t p_str = (str_t)gp(h, M("?str@ostrstream@@QEAAPEADXZ", "?str@ostrstream@@QAEPADXZ"));
    rdbuf_t p_rdbuf = (rdbuf_t)gp(h, M("?rdbuf@ostrstream@@QEBAPEAVstrstreambuf@@XZ", "?rdbuf@ostrstream@@QBEPAVstrstreambuf@@XZ"));
    freeze_t p_freeze = (freeze_t)gp(h, M("?freeze@strstreambuf@@QEAAXH@Z", "?freeze@strstreambuf@@QAEXH@Z"));
    setf_t p_setf = (setf_t)gp(h, M("?setf@ios@@QEAAJJ@Z", "?setf@ios@@QAEJJ@Z"));
    width_set_t p_width = (width_set_t)gp(h, M("?width@ios@@QEAAHH@Z", "?width@ios@@QAEHH@Z"));
    fill_set_t p_fill = (fill_set_t)gp(h, M("?fill@ios@@QEAADD@Z", "?fill@ios@@QAEDD@Z"));
    prec_set_t p_prec = (prec_set_t)gp(h, M("?precision@ios@@QEAAHH@Z", "?precision@ios@@QAEHH@Z"));

    is_bctor_t p_is_ctor = (is_bctor_t)gp(h, M("??0istrstream@@QEAA@PEADH@Z", "??0istrstream@@QAE@PADH@Z"));
    vdtor_t p_is_dtor = (vdtor_t)gp(h, M("??_Distrstream@@QEAAXXZ", "??_Distrstream@@QAEXXZ"));
    get_str_t p_is_str = (get_str_t)gp(h, M("??5istream@@QEAAAEAV0@PEAD@Z", "??5istream@@QAEAAV0@PAD@Z"));
    get_int_t p_is_int = (get_int_t)gp(h, M("??5istream@@QEAAAEAV0@AEAH@Z", "??5istream@@QAEAAV0@AAH@Z"));
    get_uint_t p_is_uint = (get_uint_t)gp(h, M("??5istream@@QEAAAEAV0@AEAI@Z", "??5istream@@QAEAAV0@AAI@Z"));
    get_dbl_t p_is_dbl = (get_dbl_t)gp(h, M("??5istream@@QEAAAEAV0@AEAN@Z", "??5istream@@QAEAAV0@AAN@Z"));
    getline_t p_getline = (getline_t)gp(h, M("?getline@istream@@QEAAAEAV1@PEADHD@Z", "?getline@istream@@QAEAAV1@PADHD@Z"));
    gcount_t p_gcount = (gcount_t)gp(h, M("?gcount@istream@@QEBAHXZ", "?gcount@istream@@QBEHXZ"));
    peek_t p_peek = (peek_t)gp(h, M("?peek@istream@@QEAAHXZ", "?peek@istream@@QAEHXZ"));
    ios_state_t p_good = (ios_state_t)gp(h, M("?good@ios@@QEBAHXZ", "?good@ios@@QBEHXZ"));
    ios_state_t p_eof = (ios_state_t)gp(h, M("?eof@ios@@QEBAHXZ", "?eof@ios@@QBEHXZ"));
    if (!p_os_ctor || !p_os_dtor || !p_os_str || !p_os_int || !p_os_uint || !p_os_dbl || !p_os_flt ||
        !p_os_ptr || !p_os_manip || !p_os_iosm || !p_endl || !p_ends || !p_hex || !p_dec || !p_pcount ||
        !p_str || !p_rdbuf || !p_freeze || !p_setf || !p_width || !p_fill || !p_prec ||
        !p_is_ctor || !p_is_dtor || !p_is_str || !p_is_int || !p_is_uint || !p_is_dbl || !p_getline ||
        !p_gcount || !p_peek || !p_good || !p_eof)
        return;

    /* ostrstream formatting */
    char os[256];
    memset(os, 0, sizeof os);
    p_os_ctor(os, 1);
    void *os_ios = stream_get_ios(os);
    p_os_str(os, "num=");
    p_os_int(os, -42);
    p_os_str(os, " hex=");
    p_os_iosm(os, p_hex);
    p_setf(os_ios, FLAGS_showbase | FLAGS_uppercase);
    p_os_uint(os, 0x2aU);
    p_os_iosm(os, p_dec);
    p_os_str(os, " pad=");
    p_fill(os_ios, '0');
    p_width(os_ios, 5);
    p_os_int(os, 7);
    p_os_str(os, " flt=");
    p_setf(os_ios, FLAGS_fixed);
    p_prec(os_ios, 2);
    p_os_flt(os, 3.25f);
    p_os_str(os, " dbl=");
    p_os_dbl(os, 1.5);
    p_os_str(os, " ptr=");
    p_os_ptr(os, (void *)(uintptr_t)0x1234);
    p_os_manip(os, p_endl);
    p_os_manip(os, p_ends);

    int len = p_pcount(os);
    char *s = p_str(os);
    CHECK(s != NULL && len > 20);
    if (s) {
        CHECK(strstr(s, "num=-42") != NULL);
        CHECK(strstr(s, "hex=0X2A") != NULL);
        CHECK(strstr(s, "pad=00007") != NULL);
        CHECK(strstr(s, "flt=3.25") != NULL);
        CHECK(strstr(s, "dbl=1.50") != NULL);
        CHECK(strstr(s, "ptr=0X") != NULL && strstr(s, "1234") != NULL);
    }
    p_freeze(p_rdbuf(os), 0);
    p_os_dtor(os);

    /* istrstream parsing */
    char input[] = "  hello  -123 0x1F 3.5\nsecond line here";
    char is[256];
    memset(is, 0, sizeof is);
    p_is_ctor(is, input, (int)strlen(input), 1);
    void *is_ios = stream_get_ios(is);
    char word[32] = { 0 };
    int vi = 0;
    unsigned int vu = 0;
    double vd = 0.0;
    p_is_str(is, word);
    p_is_int(is, &vi);
    p_is_uint(is, &vu);
    p_is_dbl(is, &vd);
    CHECK(strcmp(word, "hello") == 0);
    CHECK(vi == -123);
    CHECK(vu == 0x1FU);
    CHECK(fabs(vd - 3.5) < 1e-6);
    CHECK(p_good(is_ios) != 0);
    CHECK(p_peek(is) == '\n');
    char line[64] = { 0 };
    p_getline(is, line, sizeof line, '\n'); /* consumes '\n' */
    p_getline(is, line, sizeof line, '\n');
    CHECK(strcmp(line, "second line here") == 0);
    CHECK(p_gcount(is) == 16);
    CHECK(p_eof(is_ios) != 0);
    p_is_dtor(is);
}

static void test_msvcirt_file_streams(HMODULE h)
{
    typedef void *(IRT_CALL *of_open_ctor_t)(void *, const char *, int, int, int);
    typedef void *(IRT_CALL *if_open_ctor_t)(void *, const char *, int, int, int);
    typedef void (IRT_CALL *vdtor_t)(void *);
    typedef void (IRT_CALL *close_t)(void *);
    typedef int (IRT_CALL *is_open_t)(const void *);
    typedef int (IRT_CALL *fd_t)(void *);
    typedef void *(IRT_CALL *put_str_t)(void *, const char *);
    typedef void *(IRT_CALL *put_int_t)(void *, int);
    typedef void *(IRT_CALL *flush_t)(void *);
    typedef void *(IRT_CALL *getline_t)(void *, char *, int, char);
    typedef void *(IRT_CALL *seekg_t)(void *, LONG, int);
    typedef LONG (IRT_CALL *tellg_t)(void *);
    typedef int (IRT_CALL *ios_state_t)(const void *);

    of_open_ctor_t p_of_ctor = (of_open_ctor_t)gp(h, M("??0ofstream@@QEAA@PEBDHH@Z", "??0ofstream@@QAE@PBDHH@Z"));
    vdtor_t p_of_dtor = (vdtor_t)gp(h, M("??_Dofstream@@QEAAXXZ", "??_Dofstream@@QAEXXZ"));
    close_t p_of_close = (close_t)gp(h, M("?close@ofstream@@QEAAXXZ", "?close@ofstream@@QAEXXZ"));
    is_open_t p_of_isopen = (is_open_t)gp(h, M("?is_open@ofstream@@QEBAHXZ", "?is_open@ofstream@@QBEHXZ"));
    fd_t p_of_fd = (fd_t)gp(h, M("?fd@ofstream@@QEBAHXZ", "?fd@ofstream@@QBEHXZ"));
    put_str_t p_os_str = (put_str_t)gp(h, M("??6ostream@@QEAAAEAV0@PEBD@Z", "??6ostream@@QAEAAV0@PBD@Z"));
    put_int_t p_os_int = (put_int_t)gp(h, M("??6ostream@@QEAAAEAV0@H@Z", "??6ostream@@QAEAAV0@H@Z"));
    flush_t p_flush = (flush_t)gp(h, M("?flush@ostream@@QEAAAEAV1@XZ", "?flush@ostream@@QAEAAV1@XZ"));

    if_open_ctor_t p_if_ctor = (if_open_ctor_t)gp(h, M("??0ifstream@@QEAA@PEBDHH@Z", "??0ifstream@@QAE@PBDHH@Z"));
    vdtor_t p_if_dtor = (vdtor_t)gp(h, M("??_Difstream@@QEAAXXZ", "??_Difstream@@QAEXXZ"));
    close_t p_if_close = (close_t)gp(h, M("?close@ifstream@@QEAAXXZ", "?close@ifstream@@QAEXXZ"));
    is_open_t p_if_isopen = (is_open_t)gp(h, M("?is_open@ifstream@@QEBAHXZ", "?is_open@ifstream@@QBEHXZ"));
    getline_t p_getline = (getline_t)gp(h, M("?getline@istream@@QEAAAEAV1@PEADHD@Z", "?getline@istream@@QAEAAV1@PADHD@Z"));
    seekg_t p_seekg = (seekg_t)gp(h, M("?seekg@istream@@QEAAAEAV1@JW4seek_dir@ios@@@Z", "?seekg@istream@@QAEAAV1@JW4seek_dir@ios@@@Z"));
    tellg_t p_tellg = (tellg_t)gp(h, M("?tellg@istream@@QEAAJXZ", "?tellg@istream@@QAEJXZ"));
    ios_state_t p_fail = (ios_state_t)gp(h, M("?fail@ios@@QEBAHXZ", "?fail@ios@@QBEHXZ"));
    if (!p_of_ctor || !p_of_dtor || !p_of_close || !p_of_isopen || !p_of_fd || !p_os_str ||
        !p_os_int || !p_flush || !p_if_ctor || !p_if_dtor || !p_if_close || !p_if_isopen ||
        !p_getline || !p_seekg || !p_tellg || !p_fail)
        return;

    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(n > 0 && n < sizeof tmpdir);
    snprintf(path, sizeof path, "%sp462_test_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());

    char ofs[256];
    memset(ofs, 0, sizeof ofs);
    p_of_ctor(ofs, path, OPENMODE_out | OPENMODE_trunc | OPENMODE_binary, 420, 1);
    CHECK(p_of_isopen(ofs) != 0);
    CHECK(p_of_fd(ofs) >= 0);
    p_os_str(ofs, "line1:");
    p_os_int(ofs, 462);
    p_os_str(ofs, "\nline2:ok\n");
    p_flush(ofs);
    p_of_close(ofs);
    CHECK(p_of_isopen(ofs) == 0);
    p_of_dtor(ofs);

    char ifs[256];
    memset(ifs, 0, sizeof ifs);
    p_if_ctor(ifs, path, OPENMODE_in | OPENMODE_binary, 420, 1);
    CHECK(p_if_isopen(ifs) != 0);
    char l1[64] = { 0 }, l2[64] = { 0 };
    p_getline(ifs, l1, sizeof l1, '\n');
    p_getline(ifs, l2, sizeof l2, '\n');
    CHECK(strcmp(l1, "line1:462") == 0);
    CHECK(strcmp(l2, "line2:ok") == 0);
    p_seekg(ifs, 0, SEEKDIR_beg);
    CHECK(p_tellg(ifs) == 0);
    p_if_close(ifs);
    p_if_dtor(ifs);

    DeleteFileA(path);

    /* Non-existent file with nocreate sets failbit and doesn't crash */
    memset(ifs, 0, sizeof ifs);
    p_if_ctor(ifs, "C:\\nonexistent_dir_462\\nope.txt", OPENMODE_in | 0x20 /* nocreate */, 420, 1);
    CHECK(p_if_isopen(ifs) == 0);
    CHECK(p_fail(stream_get_ios(ifs)) != 0);
    p_if_dtor(ifs);
}

static void test_msvcirt_globals_and_exceptions(HMODULE h)
{
    void *p_cin  = gp(h, "?cin@@3Vistream_withassign@@A");
    void *p_cout = gp(h, "?cout@@3Vostream_withassign@@A");
    void *p_cerr = gp(h, "?cerr@@3Vostream_withassign@@A");
    void *p_clog = gp(h, "?clog@@3Vostream_withassign@@A");
    void *p_vb_o = gp(h, "??_8ostream@@7B@");
    void *p_vb_i = gp(h, "??_8istream@@7B@");
    void *p_vt_s = gp(h, "??_7streambuf@@6B@");
    const LONG *p_base = (const LONG *)gp(h, "?basefield@ios@@2JB");
    const int *p_bin = (const int *)gp(h, "?binary@filebuf@@2HB");
    CHECK(p_cin && p_cout && p_cerr && p_clog && p_vb_o && p_vb_i && p_vt_s);
    CHECK(p_base && *p_base == (FLAGS_dec | FLAGS_oct | FLAGS_hex));
    CHECK(p_bin && *p_bin == 0x8000);

    typedef void *(IRT_CALL *rdbuf_t)(const void *);
    typedef void *(IRT_CALL *tie_get_t)(const void *);
    typedef LONG (IRT_CALL *flags_get_t)(const void *);
    typedef int (IRT_CALL *fb_fd_t)(const void *);
    rdbuf_t p_ios_rdbuf = (rdbuf_t)gp(h, M("?rdbuf@ios@@QEBAPEAVstreambuf@@XZ", "?rdbuf@ios@@QBEPAVstreambuf@@XZ"));
    tie_get_t p_tie_get = (tie_get_t)gp(h, M("?tie@ios@@QEBAPEAVostream@@XZ", "?tie@ios@@QBEPAVostream@@XZ"));
    flags_get_t p_flags_get = (flags_get_t)gp(h, M("?flags@ios@@QEBAJXZ", "?flags@ios@@QBEJXZ"));
    fb_fd_t p_fb_fd = (fb_fd_t)gp(h, M("?fd@filebuf@@QEBAHXZ", "?fd@filebuf@@QBEHXZ"));
    if (p_cin && p_cout && p_cerr && p_clog && p_ios_rdbuf && p_tie_get && p_flags_get && p_fb_fd) {
        void *cin_ios = stream_get_ios(p_cin);
        void *cout_ios = stream_get_ios(p_cout);
        void *cerr_ios = stream_get_ios(p_cerr);
        void *clog_ios = stream_get_ios(p_clog);
        CHECK(p_ios_rdbuf(cin_ios) != NULL && p_fb_fd(p_ios_rdbuf(cin_ios)) == 0);
        CHECK(p_ios_rdbuf(cout_ios) != NULL && p_fb_fd(p_ios_rdbuf(cout_ios)) == 1);
        CHECK(p_ios_rdbuf(cerr_ios) != NULL && p_fb_fd(p_ios_rdbuf(cerr_ios)) == 2);
        CHECK(p_ios_rdbuf(clog_ios) != NULL && p_fb_fd(p_ios_rdbuf(clog_ios)) == 2);
        CHECK(p_tie_get(cin_ios) == p_cout);
        CHECK(p_tie_get(cout_ios) == NULL);
        CHECK((p_flags_get(cerr_ios) & FLAGS_unitbuf) != 0);
    }

    /* xalloc / iword / pword / bitalloc / lockc / unlockc */
    int (__cdecl *p_xalloc)(void) = (int (__cdecl *)(void))gp(h, "?xalloc@ios@@SAHXZ");
    LONG (__cdecl *p_bitalloc)(void) = (LONG (__cdecl *)(void))gp(h, "?bitalloc@ios@@SAJXZ");
    void (__cdecl *p_lockc)(void) = (void (__cdecl *)(void))gp(h, "?lockc@ios@@KAXXZ");
    void (__cdecl *p_unlockc)(void) = (void (__cdecl *)(void))gp(h, "?unlockc@ios@@KAXXZ");
    typedef LONG *(IRT_CALL *iword_t)(const void *, int);
    typedef void **(IRT_CALL *pword_t)(const void *, int);
    iword_t p_iword = (iword_t)gp(h, M("?iword@ios@@QEBAAEAJH@Z", "?iword@ios@@QBEAAJH@Z"));
    pword_t p_pword = (pword_t)gp(h, M("?pword@ios@@QEBAAEAPEAXH@Z", "?pword@ios@@QBEAAPAXH@Z"));
    if (p_xalloc && p_bitalloc && p_lockc && p_unlockc && p_iword && p_pword && p_cout) {
        p_lockc();
        p_unlockc();
        int idx = p_xalloc();
        CHECK(idx >= 0 && idx < 8);
        void *cout_ios = stream_get_ios(p_cout);
        *p_iword(cout_ios, idx) = 0x12345;
        CHECK(*p_iword(cout_ios, idx) == 0x12345);
        *p_pword(cout_ios, idx) = (void *)(uintptr_t)0xCAFEBABE;
        CHECK(*p_pword(cout_ios, idx) == (void *)(uintptr_t)0xCAFEBABE);
        /* Out-of-range index must not crash */
        CHECK(p_iword(cout_ios, 999) != NULL);
        CHECK(p_pword(cout_ios, -5) != NULL);
        CHECK(p_bitalloc() == 0x10000L);
    }

    /* exception & logic_error */
    typedef void *(IRT_CALL *exc_ctor_t)(void *, const char *const *);
    typedef void *(IRT_CALL *exc_cctor_t)(void *, const void *);
    typedef void (IRT_CALL *exc_dtor_t)(void *);
    typedef const char *(IRT_CALL *exc_what_t)(const void *);
    exc_ctor_t p_le_ctor = (exc_ctor_t)gp(h, M("??0logic_error@@QEAA@AEBQEBD@Z", "??0logic_error@@QAE@ABQBD@Z"));
    exc_cctor_t p_le_copy = (exc_cctor_t)gp(h, M("??0logic_error@@QEAA@AEBV0@@Z", "??0logic_error@@QAE@ABV0@@Z"));
    exc_dtor_t p_le_dtor = (exc_dtor_t)gp(h, M("??1logic_error@@UEAA@XZ", "??1logic_error@@UAE@XZ"));
    exc_what_t p_what = (exc_what_t)gp(h, M("?what@exception@@UEBAPEBDXZ", "?what@exception@@UBEPBDXZ"));
    if (p_le_ctor && p_le_copy && p_le_dtor && p_what) {
        char e1[64], e2[64];
        const char *msg = "bad logic 462";
        p_le_ctor(e1, &msg);
        CHECK(strcmp(p_what(e1), "bad logic 462") == 0);
        p_le_copy(e2, e1);
        CHECK(strcmp(p_what(e2), "bad logic 462") == 0);
        p_le_dtor(e2);
        p_le_dtor(e1);
    }
}

static void test_msvcrt40(void)
{
    HMODULE h = LoadLibraryA("msvcrt40.dll");
    CHECK(h != NULL);
    if (!h) return;

#ifndef _WIN64
    HMODULE hms = LoadLibraryA("msvcrt.dll");
    unsigned int *(__cdecl *p_ms_amblksiz)(void) = hms ? (unsigned int *(__cdecl *)(void))gp(hms, "__p__amblksiz") : NULL;
#endif
    unsigned int *(__cdecl *p_amblksiz)(void) = (unsigned int *(__cdecl *)(void))gp(h, "__p__amblksiz");
    CHECK(p_amblksiz != NULL);
    if (p_amblksiz) {
        unsigned int *p = p_amblksiz();
        /* Win11 26100 (run13/q1440_exports_x86.tsv:24236, own-tests/table.tsv:9497):
         * msvcrt40!__p__amblksiz forwards to msvcrt.__p__amblksiz (default 16). */
        CHECK(p != NULL && *p == 16);
#ifndef _WIN64
        CHECK(p_ms_amblksiz != NULL && p == p_ms_amblksiz());
#endif
        *p = 4096;
        CHECK(*p_amblksiz() == 4096);
        *p = 16;
    }
#ifndef _WIN64
    if (hms) FreeLibrary(hms);
#endif

    void *p_longjmpex = gp(h, "_longjmpex");
    CHECK(p_longjmpex != NULL);

#ifndef _WIN64
    /* Verify msvcrt40 forwarded classic iostreams & logic_error on i386 */
    CHECK(gp(h, "?cout@@3Vostream_withassign@@A") != NULL);
    CHECK(gp(h, "??0ostrstream@@QAE@XZ") != NULL);
    CHECK(gp(h, "??0logic_error@@QAE@ABQBD@Z") != NULL);

    /* Test i386 x87 Pentium FDIV workaround functions */
    void *p_m16i = gp(h, "_adj_fdiv_m16i");
    void *p_m32  = gp(h, "_adj_fdiv_m32");
    void *p_m32i = gp(h, "_adj_fdiv_m32i");
    void *p_m64  = gp(h, "_adj_fdiv_m64");
    void *p_r    = gp(h, "_adj_fdiv_r");
    void *p_rm16 = gp(h, "_adj_fdivr_m16i");
    void *p_rm32 = gp(h, "_adj_fdivr_m32");
    void *p_rm32i = gp(h, "_adj_fdivr_m32i");
    void *p_rm64 = gp(h, "_adj_fdivr_m64");
    void *p_sfdiv = gp(h, "_safe_fdiv");
    void *p_sfdivr = gp(h, "_safe_fdivr");
    void *p_fprem = gp(h, "_adj_fprem");
    void *p_fprem1 = gp(h, "_adj_fprem1");
    void *p_fpatan = gp(h, "_adj_fpatan");
    void *p_fptan = gp(h, "_adj_fptan");
    CHECK(gp(h, "_safe_fprem") != NULL && gp(h, "_safe_fprem1") != NULL);

    if (p_m32i && p_m64 && p_rm32i && p_sfdiv && p_sfdivr && p_fprem && p_fpatan && p_fptan && p_r && p_m16i && p_m32 && p_rm16 && p_rm32 && p_rm64 && p_fprem1) {
        double res = 0.0, num = 42.0, den64 = 6.0;
        int den32 = 7;
        __asm__ __volatile__(
            "fldl %1\n\t"
            "pushl %2\n\t"
            "call *%3\n\t"
            "fstpl %0\n\t"
            : "=m"(res)
            : "m"(num), "r"(den32), "r"(p_m32i)
            : "st", "memory");
        CHECK(fabs(res - 6.0) < 1e-9);

        __asm__ __volatile__(
            "fldl %1\n\t"
            "pushl 4+%2\n\t"
            "pushl %2\n\t"
            "call *%3\n\t"
            "fstpl %0\n\t"
            : "=m"(res)
            : "m"(num), "m"(den64), "r"(p_m64)
            : "st", "memory");
        CHECK(fabs(res - 7.0) < 1e-9);

        /* _safe_fdiv: st(1) / st(0) -> 42.0 / 6.0 = 7.0 */
        __asm__ __volatile__(
            "fldl %1\n\t"
            "fldl %2\n\t"
            "call *%3\n\t"
            "fstpl %0\n\t"
            : "=m"(res)
            : "m"(num), "m"(den64), "r"(p_sfdiv)
            : "st", "st(1)", "memory");
        CHECK(fabs(res - 7.0) < 1e-9);

        /* _safe_fdivr: st(0) / st(1) -> 6.0 / 42.0 = 1/7 */
        __asm__ __volatile__(
            "fldl %1\n\t"
            "fldl %2\n\t"
            "call *%3\n\t"
            "fstpl %0\n\t"
            : "=m"(res)
            : "m"(num), "m"(den64), "r"(p_sfdivr)
            : "st", "st(1)", "memory");
        CHECK(fabs(res - (6.0 / 42.0)) < 1e-9);

        /* _adj_fprem: 10.0 % 3.0 = 1.0 */
        double a = 10.0, b = 3.0;
        __asm__ __volatile__(
            "fldl %2\n\t"
            "fldl %1\n\t"
            "call *%3\n\t"
            "fstpl %0\n\t"
            "fstp %%st(0)\n\t"
            : "=m"(res)
            : "m"(a), "m"(b), "r"(p_fprem)
            : "st", "st(1)", "memory");
        CHECK(fabs(res - 1.0) < 1e-9);
    }
#endif
    FreeLibrary(h);
}

static void test_msvcrt20(void)
{
    HMODULE h = LoadLibraryA("msvcrt20.dll");
    CHECK(h != NULL);
    if (!h) return;

    struct { int type; char *name; double a1, a2, rv; } ex = { 1, (char *)"sqrt", -1.0, 0.0, 0.0 };
    int (__cdecl *p_matherr)(void *) = (int (__cdecl *)(void *))gp(h, "_matherr");
    CHECK(p_matherr && p_matherr(&ex) == 0 && p_matherr(NULL) == 0);

    /* VC 2.0 __getmainargs / __wgetmainargs take new_mode as int by value */
    void (__cdecl *p_gma)(int *, char ***, char ***, int, int) =
        (void (__cdecl *)(int *, char ***, char ***, int, int))gp(h, "__getmainargs");
    void (__cdecl *p_wgma)(int *, WCHAR ***, WCHAR ***, int, int) =
        (void (__cdecl *)(int *, WCHAR ***, WCHAR ***, int, int))gp(h, "__wgetmainargs");
    if (p_gma && p_wgma) {
        int argc = 0, wargc = 0;
        char **argv = NULL, **envp = NULL;
        WCHAR **wargv = NULL, **wenvp = NULL;
        p_gma(&argc, &argv, &envp, 0, 0);
        CHECK(argc >= 1 && argv != NULL && argv[0] != NULL);
        p_wgma(&wargc, &wargv, &wenvp, 0, 0);
        CHECK(wargc >= 1 && wargv != NULL && wargv[0] != NULL);
    }

    /* _tcs* MBCS aliases */
    size_t (__cdecl *p_tcsclen)(const unsigned char *) = (size_t (__cdecl *)(const unsigned char *))gp(h, "_tcsclen");
    int (__cdecl *p_tcscmp)(const unsigned char *, const unsigned char *) = (int (__cdecl *)(const unsigned char *, const unsigned char *))gp(h, "_tcscmp");
    int (__cdecl *p_tcsicmp)(const unsigned char *, const unsigned char *) = (int (__cdecl *)(const unsigned char *, const unsigned char *))gp(h, "_tcsicmp");
    unsigned char *(__cdecl *p_tcschr)(const unsigned char *, unsigned) = (unsigned char *(__cdecl *)(const unsigned char *, unsigned))gp(h, "_tcschr");
    unsigned char *(__cdecl *p_tcsupr)(unsigned char *) = (unsigned char *(__cdecl *)(unsigned char *))gp(h, "_tcsupr");
    unsigned char *(__cdecl *p_tcslwr)(unsigned char *) = (unsigned char *(__cdecl *)(unsigned char *))gp(h, "_tcslwr");
    unsigned char *(__cdecl *p_tcsrev)(unsigned char *) = (unsigned char *(__cdecl *)(unsigned char *))gp(h, "_tcsrev");
    unsigned char *(__cdecl *p_tcsstr)(const unsigned char *, const unsigned char *) = (unsigned char *(__cdecl *)(const unsigned char *, const unsigned char *))gp(h, "_tcsstr");
    if (p_tcsclen && p_tcscmp && p_tcsicmp && p_tcschr && p_tcsupr && p_tcslwr && p_tcsrev && p_tcsstr) {
        CHECK(p_tcsclen((const unsigned char *)"hello") == 5);
        CHECK(p_tcscmp((const unsigned char *)"abc", (const unsigned char *)"abc") == 0);
        CHECK(p_tcsicmp((const unsigned char *)"AbC", (const unsigned char *)"aBc") == 0);
        const unsigned char *s = (const unsigned char *)"hello world";
        CHECK(p_tcschr(s, 'w') == s + 6);
        CHECK(p_tcsstr(s, (const unsigned char *)"wor") == s + 6);
        unsigned char buf[16] = "AbCd";
        p_tcsupr(buf);
        CHECK(strcmp((char *)buf, "ABCD") == 0);
        p_tcslwr(buf);
        CHECK(strcmp((char *)buf, "abcd") == 0);
        p_tcsrev(buf);
        CHECK(strcmp((char *)buf, "dcba") == 0);
    }

#ifndef _WIN64
    CHECK(gp(h, "__seh_longjmp_unwind@4") != NULL);
    CHECK(gp(h, "?x_statebuf@ios@@0QAJA") != NULL);
    CHECK(gp(h, "??0ostrstream@@QAE@XZ") != NULL);
#endif
    FreeLibrary(h);
}

static void test_msvcirt_round2_regressions(HMODULE h)
{
    /* Exact MSVC classic iostreams layouts for vector_dtor / vtable checks */
    struct ios_l {
        const void *const *vtable;
        void *sb;
        int state;
        int special[4];
        int delbuf;
        void *tie;
        LONG flags;
        int precision;
        char fill;
        int width;
        int do_lock;
        CRITICAL_SECTION lock;
    };
    struct ostream_l { const int *vbtable; int unknown; };
    struct istream_l { const int *vbtable; int extract_delim; int count; };
    struct iostream_l { struct istream_l base1; struct ostream_l base2; };
    struct ostream_full_l { struct ostream_l o; struct ios_l vbase; };
    struct istream_full_l { struct istream_l i; struct ios_l vbase; };
    struct iostream_full_l { struct iostream_l io; struct ios_l vbase; };

    typedef void *(IRT_CALL *ctor0_t)(void *);
    typedef void *(IRT_CALL *ctor_v0_t)(void *, int);
    typedef void *(IRT_CALL *ctor_sb_v_t)(void *, void *, int);
    typedef void *(IRT_CALL *ctor_buf_t)(void *, char *, int, char *);
    typedef void *(IRT_CALL *ctor_fn_t)(void *, void *(__cdecl *)(LONG), void (__cdecl *)(void *));
    typedef void *(IRT_CALL *ostr_buf_t)(void *, char *, int, int, int);
    typedef void (IRT_CALL *dtor0_t)(void *);
    typedef void *(IRT_CALL *vdtor_flags_t)(void *, unsigned);
    typedef int (IRT_CALL *sputn_t)(void *, const char *, int);
    typedef int (IRT_CALL *sgetn_t)(void *, char *, int);
    typedef int (IRT_CALL *in_avail_t)(const void *);
    typedef int (IRT_CALL *out_wait_t)(const void *);
    typedef int (IRT_CALL *delbuf_set_t)(void *, int);
    typedef int (IRT_CALL *width_set_t)(void *, int);
    typedef int (IRT_CALL *width_get_t)(const void *);
    typedef int (IRT_CALL *prec_set_t)(void *, int);
    typedef int (IRT_CALL *prec_get_t)(const void *);
    typedef void *(IRT_CALL *ios_assign_t)(void *, const void *);
    typedef int (IRT_CALL *ios_state_t)(const void *);
    typedef void *(IRT_CALL *get_str_t)(void *, char *);
    typedef void *(IRT_CALL *get_uint_t)(void *, unsigned int *);
    typedef void *(IRT_CALL *if_open_ctor_t)(void *, const char *, int, int, int);
    typedef void (IRT_CALL *fs_open_t)(void *, const char *, int, int);
    typedef int (IRT_CALL *is_open_t)(const void *);
    typedef void (IRT_CALL *close_t)(void *);
    typedef int (IRT_CALL *setrwbuf_t)(void *, int, int);
    typedef void *(IRT_CALL *tie_get_t)(const void *);

    /* --- C1: iostream_dtor must NOT corrupt base2.vbtable --- */
    ctor_v0_t p_strstream_ctor = (ctor_v0_t)gp(h, M("??0strstream@@QEAA@XZ", "??0strstream@@QAE@XZ"));
    dtor0_t p_iostream_dtor = (dtor0_t)gp(h, M("??1iostream@@UEAA@XZ", "??1iostream@@UAE@XZ"));
    dtor0_t p_ios_dtor = (dtor0_t)gp(h, M("??1ios@@UEAA@XZ", "??1ios@@UAE@XZ"));
    if (p_strstream_ctor && p_iostream_dtor && p_ios_dtor) {
        struct iostream_full_l ss;
        memset(&ss, 0, sizeof ss);
        p_strstream_ctor(&ss, 1);
        const int *orig_vb2 = ss.io.base2.vbtable;
        CHECK(orig_vb2 != NULL);
        p_iostream_dtor(&ss.vbase);
        CHECK(ss.io.base2.vbtable == orig_vb2);
        p_ios_dtor(&ss.vbase);
    }

    /* --- C2: vector_dtor array stride + return ptr on ostream/istream/iostream --- */
    ctor_sb_v_t p_os_sb = (ctor_sb_v_t)gp(h, M("??0ostream@@QEAA@PEAVstreambuf@@@Z", "??0ostream@@QAE@PAVstreambuf@@@Z"));
    ctor_sb_v_t p_is_sb = (ctor_sb_v_t)gp(h, M("??0istream@@QEAA@PEAVstreambuf@@@Z", "??0istream@@QAE@PAVstreambuf@@@Z"));
    ctor_sb_v_t p_io_sb = (ctor_sb_v_t)gp(h, M("??0iostream@@QEAA@PEAVstreambuf@@@Z", "??0iostream@@QAE@PAVstreambuf@@@Z"));
    ctor_fn_t p_ssb_fctor = (ctor_fn_t)gp(h, M("??0strstreambuf@@QEAA@P6APEAXJ@ZP6AXPEAX@Z@Z", "??0strstreambuf@@QAE@P6APAXJ@ZP6AXPAX@Z@Z"));
    sputn_t p_sputn = (sputn_t)gp(h, M("?sputn@streambuf@@QEAAHPEBDH@Z", "?sputn@streambuf@@QAEHPBDH@Z"));
    delbuf_set_t p_delbuf = (delbuf_set_t)gp(h, M("?delbuf@ios@@QEAAXH@Z", "?delbuf@ios@@QAEXH@Z"));
    HMODULE hcrt = GetModuleHandleA("msvcrt.dll");
    void *(__cdecl *p_new)(size_t) = hcrt ? (void *(__cdecl *)(size_t))GetProcAddress(hcrt, M("??2@YAPEAX_K@Z", "??2@YAPAXI@Z")) : NULL;

    if (p_os_sb && p_is_sb && p_io_sb && p_ssb_fctor && p_sputn && p_delbuf && p_new) {
        /* Test ostream array delete[] (flags=3) via ios vtable slot 0 */
        custom_alloc_calls = custom_free_calls = 0;
        char *raw = (char *)p_new(sizeof(INT_PTR) + 2 * sizeof(struct ostream_full_l));
        CHECK(raw != NULL);
        if (raw) {
            *(INT_PTR *)raw = 2;
            struct ostream_full_l *arr = (struct ostream_full_l *)(raw + sizeof(INT_PTR));
            for (int k = 0; k < 2; k++) {
                void *sb = p_new(256);
                p_ssb_fctor(sb, custom_alloc, custom_free);
                p_sputn(sb, "ab", 2);
                p_os_sb(&arr[k], sb, 1);
                p_delbuf(&arr[k].vbase, 1);
            }
            int before_free = custom_free_calls;
            vdtor_flags_t vd = (vdtor_flags_t)arr[0].vbase.vtable[0];
            void *ret = vd(&arr[0].vbase, 3);
            CHECK(ret == raw);
            CHECK(custom_free_calls == before_free + 2 && custom_free_calls == custom_alloc_calls);
        }

        /* Test istream array delete[] (flags=3) via ios vtable slot 0 */
        custom_alloc_calls = custom_free_calls = 0;
        raw = (char *)p_new(sizeof(INT_PTR) + 2 * sizeof(struct istream_full_l));
        CHECK(raw != NULL);
        if (raw) {
            *(INT_PTR *)raw = 2;
            struct istream_full_l *arr = (struct istream_full_l *)(raw + sizeof(INT_PTR));
            for (int k = 0; k < 2; k++) {
                void *sb = p_new(256);
                p_ssb_fctor(sb, custom_alloc, custom_free);
                p_sputn(sb, "cd", 2);
                p_is_sb(&arr[k], sb, 1);
                p_delbuf(&arr[k].vbase, 1);
            }
            int before_free = custom_free_calls;
            vdtor_flags_t vd = (vdtor_flags_t)arr[0].vbase.vtable[0];
            void *ret = vd(&arr[0].vbase, 3);
            CHECK(ret == raw);
            CHECK(custom_free_calls == before_free + 2 && custom_free_calls == custom_alloc_calls);
        }

        /* Test iostream array delete[] (flags=3) via ios vtable slot 0 */
        custom_alloc_calls = custom_free_calls = 0;
        raw = (char *)p_new(sizeof(INT_PTR) + 2 * sizeof(struct iostream_full_l));
        CHECK(raw != NULL);
        if (raw) {
            *(INT_PTR *)raw = 2;
            struct iostream_full_l *arr = (struct iostream_full_l *)(raw + sizeof(INT_PTR));
            for (int k = 0; k < 2; k++) {
                void *sb = p_new(256);
                p_ssb_fctor(sb, custom_alloc, custom_free);
                p_sputn(sb, "ef", 2);
                p_io_sb(&arr[k], sb, 1);
                p_delbuf(&arr[k].vbase, 1);
            }
            int before_free = custom_free_calls;
            vdtor_flags_t vd = (vdtor_flags_t)arr[0].vbase.vtable[0];
            void *ret = vd(&arr[0].vbase, 3);
            CHECK(ret == raw);
            CHECK(custom_free_calls == before_free + 2 && custom_free_calls == custom_alloc_calls);
        }
    }

    /* --- C3: OPENMODE_nocreate prevents creation; OPENMODE_in without nocreate creates on Windows/msvcirt --- */
    if_open_ctor_t p_if_ctor = (if_open_ctor_t)gp(h, M("??0ifstream@@QEAA@PEBDHH@Z", "??0ifstream@@QAE@PBDHH@Z"));
    is_open_t p_if_isopen = (is_open_t)gp(h, M("?is_open@ifstream@@QEBAHXZ", "?is_open@ifstream@@QBEHXZ"));
    dtor0_t p_if_vdtor = (dtor0_t)gp(h, M("??_Difstream@@QEAAXXZ", "??_Difstream@@QAEXXZ"));
    ios_state_t p_fail = (ios_state_t)gp(h, M("?fail@ios@@QEBAHXZ", "?fail@ios@@QBEHXZ"));
    ctor_v0_t p_fs_ctor = (ctor_v0_t)gp(h, M("??0fstream@@QEAA@XZ", "??0fstream@@QAE@XZ"));
    fs_open_t p_fs_open = (fs_open_t)gp(h, M("?open@fstream@@QEAAXPEBDHH@Z", "?open@fstream@@QAEXPBDHH@Z"));
    is_open_t p_fs_isopen = (is_open_t)gp(h, M("?is_open@fstream@@QEBAHXZ", "?is_open@fstream@@QBEHXZ"));
    close_t p_fs_close = (close_t)gp(h, M("?close@fstream@@QEAAXXZ", "?close@fstream@@QAEXXZ"));
    dtor0_t p_fs_vdtor = (dtor0_t)gp(h, M("??_Dfstream@@QEAAXXZ", "??_Dfstream@@QAEXXZ"));
    if (p_if_ctor && p_if_isopen && p_if_vdtor && p_fail && p_fs_ctor && p_fs_open && p_fs_isopen && p_fs_close && p_fs_vdtor) {
        char tmpdir[MAX_PATH], missing_path[MAX_PATH];
        GetTempPathA(sizeof tmpdir, tmpdir);
        snprintf(missing_path, sizeof missing_path, "%sp462_openmode_in_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
        DeleteFileA(missing_path);

        /* With OPENMODE_nocreate (0x20), neither ifstream nor fstream creates missing_path */
        char ifs[256];
        memset(ifs, 0, sizeof ifs);
        p_if_ctor(ifs, missing_path, OPENMODE_in | 0x20 /* nocreate */, 420, 1);
        CHECK(p_if_isopen(ifs) == 0);
        CHECK(p_fail(stream_get_ios(ifs)) != 0);
        CHECK(GetFileAttributesA(missing_path) == INVALID_FILE_ATTRIBUTES);
        p_if_vdtor(ifs);

        char fs[256];
        memset(fs, 0, sizeof fs);
        p_fs_ctor(fs, 1);
        p_fs_open(fs, missing_path, OPENMODE_in | 0x20 /* nocreate */, 420);
        CHECK(p_fs_isopen(fs) == 0);
        CHECK(GetFileAttributesA(missing_path) == INVALID_FILE_ATTRIBUTES);
        p_fs_vdtor(fs);

        /* Without OPENMODE_nocreate, Windows msvcirt creates missing_path even for OPENMODE_in */
        memset(ifs, 0, sizeof ifs);
        p_if_ctor(ifs, missing_path, OPENMODE_in, 420, 1);
        CHECK(p_if_isopen(ifs) != 0);
        CHECK(GetFileAttributesA(missing_path) != INVALID_FILE_ATTRIBUTES);
        p_if_vdtor(ifs);
        DeleteFileA(missing_path);

        memset(fs, 0, sizeof fs);
        p_fs_ctor(fs, 1);
        p_fs_open(fs, missing_path, OPENMODE_in, 420);
        CHECK(p_fs_isopen(fs) != 0);
        CHECK(GetFileAttributesA(missing_path) != INVALID_FILE_ATTRIBUTES);
        p_fs_close(fs);
        p_fs_vdtor(fs);
        DeleteFileA(missing_path);
    }

    /* --- C4: strstreambuf(buf, -1, ...) unbounded buffer sgetn / sputn / in_avail --- */
    ctor_buf_t p_ssb_bctor = (ctor_buf_t)gp(h, M("??0strstreambuf@@QEAA@PEADH0@Z", "??0strstreambuf@@QAE@PADH0@Z"));
    dtor0_t p_ssb_dtor = (dtor0_t)gp(h, M("??1strstreambuf@@UEAA@XZ", "??1strstreambuf@@UAE@XZ"));
    sgetn_t p_sgetn = (sgetn_t)gp(h, M("?sgetn@streambuf@@QEAAHPEADH@Z", "?sgetn@streambuf@@QAEHPADH@Z"));
    in_avail_t p_in_avail = (in_avail_t)gp(h, M("?in_avail@streambuf@@QEBAHXZ", "?in_avail@streambuf@@QBEHXZ"));
    out_wait_t p_out_wait = (out_wait_t)gp(h, M("?out_waiting@streambuf@@QEBAHXZ", "?out_waiting@streambuf@@QBEHXZ"));
    if (p_ssb_bctor && p_ssb_dtor && p_sgetn && p_sputn && p_in_avail && p_out_wait) {
        char sb[256];
        char rbuf[32] = "UnboundedReadTest1234";
        char out[16] = { 0 };
        p_ssb_bctor(sb, rbuf, -1, NULL);
        CHECK(p_in_avail(sb) == INT_MAX);
        CHECK(p_sgetn(sb, out, 9) == 9);
        CHECK(memcmp(out, "Unbounded", 9) == 0);
        p_ssb_dtor(sb);

        char wbuf[32] = { 0 };
        p_ssb_bctor(sb, wbuf, -1, wbuf);
        CHECK(p_sputn(sb, "WriteUnb", 8) == 8);
        CHECK(p_out_wait(sb) == 8);
        CHECK(memcmp(wbuf, "WriteUnb", 8) == 0);
        p_ssb_dtor(sb);
    }

    /* --- H5: dynamic strstreambuf default inc=1 growth (>1024 bytes, balanced frees) --- */
    if (p_ssb_fctor && p_ssb_dtor && p_sputn && p_sgetn && p_out_wait) {
        char sb[256];
        custom_alloc_calls = custom_free_calls = 0;
        p_ssb_fctor(sb, custom_alloc, custom_free);
        char block[128];
        memset(block, 'A', sizeof block);
        for (int k = 0; k < 16; k++)
            CHECK(p_sputn(sb, block, (int)sizeof block) == (int)sizeof block);
        CHECK(p_out_wait(sb) == 2048);
        CHECK(custom_alloc_calls == 2048); /* MSVC msvcirt default increase=0 grows by 1 byte per overflow */
        p_ssb_dtor(sb);
        CHECK(custom_free_calls == custom_alloc_calls);
    }

    /* --- H7: ostrstream_buffer_ctor with non-NUL-terminated buffer + OPENMODE_app --- */
    ostr_buf_t p_ostr_buf = (ostr_buf_t)gp(h, M("??0ostrstream@@QEAA@PEADHH@Z", "??0ostrstream@@QAE@PADHH@Z"));
    dtor0_t p_ostr_vdtor = (dtor0_t)gp(h, M("??_Dostrstream@@QEAAXXZ", "??_Dostrstream@@QAEXXZ"));
    int (IRT_CALL *p_pcount)(const void *) = (int (IRT_CALL *)(const void *))gp(h, M("?pcount@ostrstream@@QEBAHXZ", "?pcount@ostrstream@@QBEHXZ"));
    if (p_ostr_buf && p_ostr_vdtor && p_pcount) {
        char nonul[8] = { 'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X' };
        char os[256];
        memset(os, 0, sizeof os);
        p_ostr_buf(os, nonul, 4, OPENMODE_out | OPENMODE_app, 1);
        CHECK(p_pcount(os) == 4);
        p_ostr_vdtor(os);
    }

    /* --- H2: ??_7istream_withassign@@6B@ matches cin's ios::vtable --- */
    void *p_cin = gp(h, "?cin@@3Vistream_withassign@@A");
    void *p_vt_iwa = gp(h, "??_7istream_withassign@@6B@");
    if (p_cin && p_vt_iwa) {
        struct ios_l *cin_ios = (struct ios_l *)stream_get_ios(p_cin);
        CHECK(cin_ios->vtable == (const void *const *)p_vt_iwa);
    }

    /* --- H1 (i386): ??_Gfstream@@UAEPAXI@Z scalar_dtor works cleanly --- */
#ifndef _WIN64
    vdtor_flags_t p_gfstream = (vdtor_flags_t)gp(h, "??_Gfstream@@UAEPAXI@Z");
    if (p_gfstream && p_fs_ctor) {
        struct iostream_full_l fs;
        memset(&fs, 0, sizeof fs);
        p_fs_ctor(&fs, 1);
        void *ret = p_gfstream(&fs.vbase, 0);
        CHECK(ret == &fs);
    }
#endif

    /* --- H4: msvcrt group isolation (msvcrt.dll must NOT leak msvcrt20/msvcirt exports) --- */
    if (hcrt) {
        CHECK(GetProcAddress(hcrt, "_tcsclen") == NULL);
        CHECK(GetProcAddress(hcrt, M("??0ostrstream@@QEAA@XZ", "??0ostrstream@@QAE@XZ")) == NULL);
    }

    /* --- M1, M2, M5: Win11 msvcirt parity (unsigned neg overflow -> 1u no failbit, ios::operator= char trunc, width(1) untouched) --- */
    ctor0_t p_ios_ctor = (ctor0_t)gp(h, M("??0ios@@IEAA@XZ", "??0ios@@IAE@XZ"));
    width_set_t p_wset = (width_set_t)gp(h, M("?width@ios@@QEAAHH@Z", "?width@ios@@QAEHH@Z"));
    width_get_t p_wget = (width_get_t)gp(h, M("?width@ios@@QEBAHXZ", "?width@ios@@QBEHXZ"));
    prec_set_t p_pset = (prec_set_t)gp(h, M("?precision@ios@@QEAAHH@Z", "?precision@ios@@QAEHH@Z"));
    prec_get_t p_pget = (prec_get_t)gp(h, M("?precision@ios@@QEBAHXZ", "?precision@ios@@QBEHXZ"));
    ios_assign_t p_ios_assign = (ios_assign_t)gp(h, M("??4ios@@IEAAAEAV0@AEBV0@@Z", "??4ios@@IAEAAV0@ABV0@@Z"));
    if (p_ios_ctor && p_ios_dtor && p_wset && p_wget && p_pset && p_pget && p_ios_assign) {
        struct ios_l a, b;
        memset(&a, 0, sizeof a);
        memset(&b, 0, sizeof b);
        p_ios_ctor(&a);
        p_ios_ctor(&b);
        p_wset(&a, 200);
        p_pset(&a, 150);
        p_ios_assign(&b, &a);
        CHECK(p_wget(&b) == (signed char)200);
        CHECK(p_pget(&b) == (signed char)150);
        p_ios_dtor(&b);
        p_ios_dtor(&a);
    }

    void *(IRT_CALL *p_istr_ctor)(void *, char *, int, int) =
        (void *(IRT_CALL *)(void *, char *, int, int))gp(h, M("??0istrstream@@QEAA@PEADH@Z", "??0istrstream@@QAE@PADH@Z"));
    dtor0_t p_istr_vdtor = (dtor0_t)gp(h, M("??_Distrstream@@QEAAXXZ", "??_Distrstream@@QAEXXZ"));
    get_uint_t p_is_uint = (get_uint_t)gp(h, M("??5istream@@QEAAAEAV0@AEAI@Z", "??5istream@@QAEAAV0@AAI@Z"));
    get_str_t p_is_str = (get_str_t)gp(h, M("??5istream@@QEAAAEAV0@PEAD@Z", "??5istream@@QAEAAV0@PAD@Z"));
    if (p_istr_ctor && p_istr_vdtor && p_is_uint && p_is_str && p_wset && p_fail) {
        char neg_in[] = "-99999999999999";
        char is[256];
        memset(is, 0, sizeof is);
        p_istr_ctor(is, neg_in, (int)strlen(neg_in), 1);
        unsigned int u = 0;
        p_is_uint(is, &u);
        CHECK(u == 1u && p_fail(stream_get_ios(is)) == 0);
        p_istr_vdtor(is);

        char word_in[] = "hello";
        memset(is, 0, sizeof is);
        p_istr_ctor(is, word_in, (int)strlen(word_in), 1);
        p_wset(stream_get_ios(is), 1);
        char buf[8] = "ZZZZZZZ";
        p_is_str(is, buf);
        CHECK(buf[0] == 'Z');
        CHECK(p_fail(stream_get_ios(is)) != 0);
        p_istr_vdtor(is);
    }

    /* --- H6: stdiobuf setrwbuf overflow & zero-size safety --- */
    void *(IRT_CALL *p_stb_ctor)(void *, void *) =
        (void *(IRT_CALL *)(void *, void *))gp(h, M("??0stdiobuf@@QEAA@PEAU_iobuf@@@Z", "??0stdiobuf@@QAE@PAU_iobuf@@@Z"));
    dtor0_t p_stb_dtor = (dtor0_t)gp(h, M("??1stdiobuf@@UEAA@XZ", "??1stdiobuf@@UAE@XZ"));
    setrwbuf_t p_setrwbuf = (setrwbuf_t)gp(h, M("?setrwbuf@stdiobuf@@QEAAHHH@Z", "?setrwbuf@stdiobuf@@QAEHHH@Z"));
    if (p_stb_ctor && p_stb_dtor && p_setrwbuf) {
        char stb[256];
        memset(stb, 0, sizeof stb);
        p_stb_ctor(stb, NULL);
        CHECK(p_setrwbuf(stb, INT_MAX, 1) == 0);
        CHECK(p_setrwbuf(stb, 0, 80) == 1);
        CHECK(p_setrwbuf(stb, 0, 0) == 0);
        p_stb_dtor(stb);
    }

    /* --- L1: Win11 ios::sync_with_stdio resets cin/cerr/clog ties to NULL --- */
    void (__cdecl *p_sync_stdio)(void) = (void (__cdecl *)(void))gp(h, "?sync_with_stdio@ios@@SAXXZ");
    tie_get_t p_tie_get = (tie_get_t)gp(h, M("?tie@ios@@QEBAPEAVostream@@XZ", "?tie@ios@@QBEPAVostream@@XZ"));
    void *p_cout = gp(h, "?cout@@3Vostream_withassign@@A");
    void *p_cerr = gp(h, "?cerr@@3Vostream_withassign@@A");
    void *p_clog = gp(h, "?clog@@3Vostream_withassign@@A");
    if (p_sync_stdio && p_tie_get && p_cin && p_cout && p_cerr && p_clog) {
        p_sync_stdio();
        CHECK(p_tie_get(stream_get_ios(p_cin)) == NULL);
        CHECK(p_tie_get(stream_get_ios(p_cerr)) == NULL);
        CHECK(p_tie_get(stream_get_ios(p_clog)) == NULL);
    }
}

int main(void)
{
    HMODULE irt = LoadLibraryA("msvcirt.dll");
    CHECK(irt != NULL);
    if (irt) {
        test_msvcirt_strstreambuf(irt);
        test_msvcirt_strstreams(irt);
        test_msvcirt_file_streams(irt);
        test_msvcirt_globals_and_exceptions(irt);
        test_msvcirt_round2_regressions(irt);
        FreeLibrary(irt);
    }
    test_msvcrt40();
    test_msvcrt20();
    if (fails) {
        printf("P3_MSVCIRT_462 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("P3_MSVCIRT_462 OK\n");
    return 0;
}
