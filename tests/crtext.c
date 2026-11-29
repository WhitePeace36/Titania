/* C runtime additions (src/msvcrt_scanf.cpp, src/msvcrt_extra.cpp): the scanf family with MSVC's rules
 * (UCRT entry points through the mingw headers, and msvcrt.dll's legacy exports), and the file, path,
 * time, string and conversion functions. At least one successful and one failing case each. */
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/timeb.h>
#include <sys/locking.h>
#include <share.h>
#include <sys/utime.h>
#include <time.h>
#include <wchar.h>
#include <windows.h>

#ifdef _WIN64
typedef struct _stat64 STATI64;      /* msvcrt.dll's _stati64 on x64 */
#else
typedef struct _stat32i64 STATI64;   /* on x86: 32-bit times */
#endif
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static void *crt(const char *n)
{
    void *p = (void *)GetProcAddress(GetModuleHandleA("msvcrt.dll") ? GetModuleHandleA("msvcrt.dll") : LoadLibraryA("msvcrt.dll"), n);
    if (!p) { printf("FAIL missing msvcrt!%s\n", n); fails++; }
    return p;
}
static int cmp_int(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static volatile int segv_seen;
static void on_segv(int s) { segv_seen = s; }

int main(void)
{
    /* ---- sscanf / swscanf / fscanf (UCRT __stdio_common_*) ---- */
    {
        int a = 0, b = 0, c = 0, n = -1; double d = 0; char s[16] = "", set[16] = "", ch[4] = "";
        long long big = 0; short sh = 0; unsigned char uc = 0; void *p = NULL;
        CHECK(sscanf("42 0x1f -0x7 3.5 hello", "%d %x %i %lf %15s", &a, &b, &c, &d, s) == 5);
        CHECK(a == 42 && b == 31 && c == -7 && d == 3.5 && !strcmp(s, "hello"));
        CHECK(sscanf("9000000000 -3 300", "%I64d %hd %hhu", &big, &sh, &uc) == 3 && big == 9000000000LL && sh == -3 && uc == 44);
        CHECK(sscanf("12345", "%3d%d", &a, &b) == 2 && a == 123 && b == 45);              /* widths */
        CHECK(sscanf("1 2", "%*d %d%n", &a, &n) == 1 && a == 2 && n == 3);                 /* suppression, %n */
        CHECK(sscanf("abc,def", "%[a-z],%[^,]", s, set) == 2 && !strcmp(s, "abc") && !strcmp(set, "def"));
        CHECK(sscanf("xyz", "%3c", ch) == 1 && !memcmp(ch, "xyz", 3));
        CHECK(sscanf("100%", "%d%%", &a) == 1 && a == 100);
        CHECK(sscanf("0x1234", "%p", &p) == 1 && p == (void *)0x1234);
        CHECK(sscanf("", "%d", &a) == EOF);                                             /* input ends before a conversion */
        CHECK(sscanf("abc", "%d", &a) == 0);                                            /* matching failure */
        CHECK(sscanf("12 x", "%d %d", &a, &b) == 1);
        wchar_t ws[16] = L""; char ns[16] = "";
        CHECK(swscanf(L"7 wide", L"%d %ls", &a, ws) == 2 && a == 7 && !wcscmp(ws, L"wide"));
        CHECK(swscanf(L"\x20ac", L"%ls", ws) == 1 && ws[0] == 0x20AC);
        CHECK(swscanf(L"", L"%d", &a) == EOF);
        CHECK(swscanf(L"narrow", L"%hs", ns) == 1 && !strcmp(ns, "narrow"));             /* %hs stores narrow */
        FILE *f = fopen("scan.txt", "w"); fputs("5 6.25 word", f); fclose(f);
        f = fopen("scan.txt", "r"); float fl = 0;
        CHECK(fscanf(f, "%d %f %15s", &a, &fl, s) == 3 && a == 5 && fl == 6.25f && !strcmp(s, "word"));
        CHECK(fscanf(f, "%d", &a) == EOF);
        fclose(f); remove("scan.txt");
    }
    /* ---- msvcrt.dll's legacy exports: sscanf_s sizes, %S in narrow, swscanf's %s is wide ---- */
    {
        int (*ms_sscanf)(const char *, const char *, ...) = crt("sscanf");
        int (*ms_sscanf_s)(const char *, const char *, ...) = crt("sscanf_s");
        int (*ms_swscanf)(const wchar_t *, const wchar_t *, ...) = crt("swscanf");
        char buf[8] = "?"; wchar_t w[8] = L"?"; int i = 0;
        if (ms_sscanf && ms_sscanf_s && ms_swscanf) {
            CHECK(ms_sscanf_s("abcdef", "%s", buf, 3) == 0 && buf[0] == 0);              /* too small: empty, scan ends */
            CHECK(ms_sscanf_s("abc 5", "%s %d", buf, (unsigned)sizeof buf, &i) == 2 && !strcmp(buf, "abc") && i == 5);
            CHECK(ms_sscanf("wide", "%S", w) == 1 && !wcscmp(w, L"wide"));
            CHECK(ms_swscanf(L"str", L"%s", w) == 1 && !wcscmp(w, L"str"));
            CHECK(ms_sscanf("q", "%d", &i) == 0);
        }
    }

    /* ---- files: _sopen_s, _tell, _eof, _stat/_stati64, _locking, _wutime64 ---- */
    {
        int (*sopen_s)(int *, const char *, int, int, int) = crt("_sopen_s");
        int (*stati64)(const char *, STATI64 *) = crt("_stati64");
        int (*locking)(int, int, long) = crt("_locking");
        long (*tell)(int) = crt("_tell");
        int (*eof_)(int) = crt("_eof");
        int (*wutime64)(const wchar_t *, struct __utimbuf64 *) = crt("_wutime64");
        int fh = 99;
        if (sopen_s && stati64 && locking && tell && eof_ && wutime64) {
            CHECK(sopen_s(&fh, "no_such_dir\\x.bin", _O_RDONLY, _SH_DENYNO, 0) == ENOENT && fh == -1);
            CHECK(sopen_s(&fh, "crtext.bin", _O_CREAT | _O_TRUNC | _O_RDWR | _O_BINARY, _SH_DENYNO, _S_IREAD | _S_IWRITE) == 0 && fh >= 0);
            CHECK(_write(fh, "0123456789", 10) == 10 && tell(fh) == 10 && eof_(fh) == 1);
            CHECK(_lseek(fh, 2, SEEK_SET) == 2 && eof_(fh) == 0);
            errno = 0;
            CHECK(locking(9999, _LK_NBLCK, 4) == -1 && errno == EBADF);
            CHECK(locking(fh, _LK_NBLCK, 4) == 0);                                        /* bytes 2..5 */
            int fh2 = _open("crtext.bin", _O_RDWR | _O_BINARY);
            _lseek(fh2, 3, SEEK_SET);
            errno = 0;
            CHECK(fh2 >= 0 && locking(fh2, _LK_NBLCK, 1) == -1 && errno == EACCES);         /* held by the other descriptor */
            CHECK(locking(fh, _LK_UNLCK, 4) == 0 && locking(fh2, _LK_NBLCK, 1) == 0 && locking(fh2, _LK_UNLCK, 1) == 0);
            _close(fh2); _close(fh);
            STATI64 st;
            errno = 0;
            CHECK(stati64("no_such_file.bin", &st) == -1 && errno == ENOENT);
            CHECK(stati64("crtext.bin", &st) == 0 && st.st_size == 10 && (st.st_mode & _S_IFREG));
            struct __utimbuf64 ut = { 1000000000, 1000000000 };
            errno = 0;
            CHECK(wutime64(L"no_such_file.bin", &ut) == -1 && errno == ENOENT);
            CHECK(wutime64(L"crtext.bin", &ut) == 0 && stati64("crtext.bin", &st) == 0 && st.st_mtime == 1000000000);
            remove("crtext.bin");
        }
    }

    /* ---- paths and temporary names ---- */
    {
        int (*wsplit_s)(const wchar_t *, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t) = crt("_wsplitpath_s");
        int (*wmake_s)(wchar_t *, size_t, const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *) = crt("_wmakepath_s");
        char *(*tempnam_)(const char *, const char *) = crt("_tempnam");
        wchar_t d[3], dir[64], fn[64], ext[16], out[128];
        if (wsplit_s && wmake_s && tempnam_) {
            CHECK(wsplit_s(L"C:\\dir\\sub\\file.tar.gz", d, 3, dir, 64, fn, 64, ext, 16) == 0);
            CHECK(!wcscmp(d, L"C:") && !wcscmp(dir, L"\\dir\\sub\\") && !wcscmp(fn, L"file.tar") && !wcscmp(ext, L".gz"));
            CHECK(wsplit_s(L"C:\\dir\\averyveryverylongname.txt", d, 3, dir, 64, fn, 4, ext, 16) == ERANGE && fn[0] == 0);
            CHECK(wmake_s(out, 128, L"D", L"\\x", L"name", L"txt") == 0 && !wcscmp(out, L"D:\\x\\name.txt"));
            CHECK(wmake_s(out, 4, L"D", L"\\x", L"name", L"txt") == ERANGE && out[0] == 0);
            char *t1 = tempnam_(NULL, "tt"), *t2 = tempnam_(NULL, "tt");
            CHECK(t1 && t2 && strcmp(t1, t2) && strstr(t1, "tt"));
            free(t1); free(t2);
        }
    }

    /* ---- time ---- */
    {
        int (*ftime64_s)(struct __timeb64 *) = crt("_ftime64_s");
        int (*localtime64_s)(struct tm *, const __time64_t *) = crt("_localtime64_s");
        int (*strdate_s)(char *, size_t) = crt("_strdate_s");
        double (*difftime64)(__time64_t, __time64_t) = crt("_difftime64");
        struct __timeb64 tb; struct tm tmv; char ds[16];
        if (ftime64_s && localtime64_s && strdate_s && difftime64) {
            CHECK(ftime64_s(NULL) == EINVAL);
            CHECK(ftime64_s(&tb) == 0 && tb.time > 1600000000 && tb.millitm < 1000);
            __time64_t t = 86400 * 365, neg = -1;
            CHECK(localtime64_s(&tmv, &neg) == EINVAL);
            CHECK(localtime64_s(&tmv, &t) == 0 && (tmv.tm_year == 70 || tmv.tm_year == 71));
            CHECK(strdate_s(ds, 8) == ERANGE && ds[0] == 0);
            CHECK(strdate_s(ds, sizeof ds) == 0 && strlen(ds) == 8 && ds[2] == '/');
            CHECK(difftime64(100, 40) == 60.0);
        }
    }

    /* ---- numbers, strings, conversions ---- */
    {
        int (*itow_s)(int, wchar_t *, size_t, int) = crt("_itow_s");
        wchar_t *(*ui64tow)(unsigned long long, wchar_t *, int) = crt("_ui64tow");
        wchar_t *(*wcsrev)(wchar_t *) = crt("_wcsrev");
        int (*mbstowcs_s_)(size_t *, wchar_t *, size_t, const char *, size_t) = crt("mbstowcs_s");
        int (*wcrtomb_s_)(size_t *, char *, size_t, wchar_t, mbstate_t *) = crt("wcrtomb_s");
        size_t (*mbstrlen)(const char *) = crt("_mbstrlen");
        void (*swab_)(char *, char *, int) = crt("_swab");
        void *(*lfind)(const void *, const void *, unsigned *, unsigned, int (*)(const void *, const void *)) = crt("_lfind");
        void *(*lsearch)(const void *, void *, unsigned *, unsigned, int (*)(const void *, const void *)) = crt("_lsearch");
        wchar_t w[40]; char a[8]; size_t r = 0;
        if (itow_s && ui64tow && wcsrev && mbstowcs_s_ && wcrtomb_s_ && mbstrlen && swab_ && lfind && lsearch) {
            CHECK(itow_s(10, w, 40, 1) == EINVAL);
            CHECK(itow_s(-255, w, 40, 10) == 0 && !wcscmp(w, L"-255"));
            CHECK(itow_s(255, w, 3, 16) == 0 && !wcscmp(w, L"ff") && itow_s(12345, w, 3, 10) == ERANGE);
            CHECK(!wcscmp(ui64tow(18446744073709551615ULL, w, 16), L"ffffffffffffffff"));
            wcscpy(w, L"abc"); CHECK(!wcscmp(wcsrev(w), L"cba"));
            CHECK(mbstowcs_s_(&r, w, 3, "hello", 5) == ERANGE && w[0] == 0);
            CHECK(mbstowcs_s_(&r, w, 40, "h\xC3\xA9", 3) == 0 && r == 3 && w[1] == 0xE9);
            CHECK(mbstowcs_s_(&r, w, 3, "hello", _TRUNCATE) == STRUNCATE && !wcscmp(w, L"he"));
            CHECK(wcrtomb_s_(&r, a, 2, 0x20AC, NULL) == ERANGE);
            CHECK(wcrtomb_s_(&r, a, sizeof a, 0x20AC, NULL) == 0 && r == 3 && !memcmp(a, "\xE2\x82\xAC", 3));
            errno = 0;
            CHECK(mbstrlen("a\xFFz") == (size_t)-1 && errno == EILSEQ);
            CHECK(mbstrlen("h\xC3\xA9llo") == 5);
            char s1[4] = "abcd", s2[4];
            swab_(s1, s2, 4); CHECK(!memcmp(s2, "badc", 4));
            int arr[8] = { 5, 3, 9 }; unsigned n = 3; int k = 9, k2 = 4;
            CHECK(lfind(&k, arr, &n, sizeof(int), cmp_int) == &arr[2]);
            CHECK(lfind(&k2, arr, &n, sizeof(int), cmp_int) == NULL);
            CHECK(lsearch(&k2, arr, &n, sizeof(int), cmp_int) == &arr[3] && n == 4 && arr[3] == 4);
        }
    }

    /* ---- locale variants, _XcptFilter ---- */
    {
        int (*isctype_l)(int, int, _locale_t) = crt("_isctype_l");
        wint_t (*towupper_l)(wint_t, _locale_t) = crt("_towupper_l");
        int (*xcpt)(unsigned long, EXCEPTION_POINTERS *) = crt("_XcptFilter");
        void (*(*ms_signal)(int, void (*)(int)))(int) = crt("signal");
        if (isctype_l && towupper_l && xcpt && ms_signal) {
            CHECK(isctype_l('a', _ALPHA, NULL) && !isctype_l('1', _ALPHA, NULL));
            CHECK(towupper_l(L'a', NULL) == L'A' && towupper_l(L'\x00e9', NULL) == 0x00E9);   /* the "C" locale maps ASCII only */
            EXCEPTION_RECORD rec = { 0xC0000005 }; CONTEXT ctx; EXCEPTION_POINTERS ep = { &rec, &ctx };
            ms_signal(SIGSEGV, SIG_DFL);
            CHECK(xcpt(0xC0000005, &ep) == EXCEPTION_CONTINUE_SEARCH);                   /* no handler */
            ms_signal(SIGSEGV, on_segv);
            CHECK(xcpt(0xC0000005, &ep) == EXCEPTION_CONTINUE_EXECUTION && segv_seen == SIGSEGV);
            ms_signal(SIGSEGV, SIG_DFL);
        }
    }

    /* ---- vcruntime140 (src/vcruntime.cpp): type_info, __unDName, std::exception data, RTTI null cases ---- */
    {
        HMODULE vc = LoadLibraryA("vcruntime140.dll");
        CHECK(vc != NULL);
        struct ti { const void *vt; char *und; char name[64]; };
        struct exc { const char *what; char do_free; };
        const char *(__cdecl *ti_name)(void *, void *) = (void *)GetProcAddress(vc, "__std_type_info_name");
        void (__cdecl *ti_destroy)(void *) = (void *)GetProcAddress(vc, "__std_type_info_destroy_list");
        int (__cdecl *ti_cmp)(const void *, const void *) = (void *)GetProcAddress(vc, "__std_type_info_compare");
        size_t (__cdecl *ti_hash)(const void *) = (void *)GetProcAddress(vc, "__std_type_info_hash");
        char *(__cdecl *undname)(char *, const char *, int, void *(__cdecl *)(size_t), void (__cdecl *)(void *), unsigned short) = (void *)GetProcAddress(vc, "__unDName");
        void (__cdecl *exc_copy)(const struct exc *, struct exc *) = (void *)GetProcAddress(vc, "__std_exception_copy");
        void (__cdecl *exc_destroy)(struct exc *) = (void *)GetProcAddress(vc, "__std_exception_destroy");
        void *(__cdecl *cast_void)(void *) = (void *)GetProcAddress(vc, "__RTCastToVoid");
        void *(__cdecl *dyn_cast)(void *, long, void *, void *, int) = (void *)GetProcAddress(vc, "__RTDynamicCast");
        void (__cdecl *(__cdecl *set_unexp)(void (__cdecl *)(void)))(void) = (void *)GetProcAddress(vc, "set_unexpected");
        HMODULE (__cdecl *vcrt_gmh)(const WCHAR *) = (void *)GetProcAddress(vc, "__vcrt_GetModuleHandleW");
        CHECK(GetProcAddress(vc, "??_7type_info@@6B@") != NULL && GetProcAddress(vc, "__CxxFrameHandler3") != NULL);
        CHECK(GetProcAddress(vc, "__no_such_vcruntime_export") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
        if (ti_name && ti_destroy && ti_cmp && ti_hash && undname && exc_copy && exc_destroy && cast_void && dyn_cast && set_unexp && vcrt_gmh) {
            struct ti a = { 0, 0, ".?AVFoo@ns@@" }, b = { 0, 0, ".?AUBar@@" }, t = { 0, 0, ".?AV?$vector@HV?$allocator@H@std@@@std@@" };
            struct ti bad = { 0, 0, ".?AVbroken" }, a2 = { 0, 0, ".?AVFoo@ns@@" }, p = { 0, 0, ".?APEBD" }, i = { 0, 0, ".H" };
            int list;
            const char *n = ti_name(&a.und, &list);
            CHECK(n && !strcmp(n, "class ns::Foo") && a.und == n && ti_name(&a.und, &list) == n);      /* cached */
            CHECK(!strcmp(ti_name(&b.und, &list), "struct Bar"));
            CHECK(!strcmp(ti_name(&t.und, &list), "class std::vector<int,class std::allocator<int> >"));
            CHECK(!strcmp(ti_name(&p.und, &list), "char const *"));
            CHECK(!strcmp(ti_name(&bad.und, &list), ".?AVbroken"));                          /* malformed: the decorated name */
            CHECK(!strcmp(ti_name(&i.und, &list), ".H"));                                    /* not a type descriptor name */
            CHECK(ti_name(NULL, &list) == NULL);
            ti_destroy(&list);
            CHECK(a.und == NULL && b.und == NULL && t.und == NULL);                           /* the names are gone */
            CHECK(ti_cmp(&a.und, &a2.und) == 0 && ti_cmp(&a.und, &a.und) == 0 && ti_cmp(&a.und, &b.und) != 0);
#ifdef _WIN64
            unsigned long long h = 0xcbf29ce484222325ull; for (const char *c = a.name + 1; *c; c++) { h ^= (unsigned char)*c; h *= 0x100000001b3ull; }
#else
            unsigned h = 0x811c9dc5u; for (const char *c = a.name + 1; *c; c++) { h ^= (unsigned char)*c; h *= 0x01000193u; }
#endif
            CHECK(ti_hash(&a.und) == (size_t)h && ti_hash(&a.und) == ti_hash(&a2.und) && ti_hash(&a.und) != ti_hash(&b.und));
            char ub[64], tiny[6];
            CHECK(undname(ub, ".?AVFoo@ns@@", sizeof ub, NULL, NULL, 0) == ub && !strcmp(ub, "class ns::Foo"));
            CHECK(undname(tiny, ".?AVFoo@ns@@", sizeof tiny, NULL, NULL, 0) == tiny && !strcmp(tiny, "class"));  /* truncated */
            char *m = undname(NULL, ".?AUBar@@", 0, (void *(__cdecl *)(size_t))crt("malloc"), (void (__cdecl *)(void *))crt("free"), 0);
            CHECK(m && !strcmp(m, "struct Bar")); ((void (__cdecl *)(void *))crt("free"))(m);
            CHECK(undname(ub, NULL, sizeof ub, NULL, NULL, 0) == NULL);
            CHECK(undname(NULL, ".?AUBar@@", 0, NULL, NULL, 0) == NULL);                      /* no buffer, no allocator */
            struct exc src = { "message", 1 }, dst = { 0, 0 }, lit = { "literal", 0 }, dst2 = { 0, 0 };
            exc_copy(&src, &dst);
            CHECK(dst.what && dst.what != src.what && !strcmp(dst.what, "message") && dst.do_free);   /* owned copy */
            exc_copy(&lit, &dst2);
            CHECK(dst2.what == lit.what && !dst2.do_free);                                    /* literal: shared */
            exc_destroy(&dst); exc_destroy(&dst2);
            CHECK(dst.what == NULL && !dst.do_free && dst2.what == NULL);
            exc_destroy(NULL); exc_copy(NULL, &dst);                                          /* null: no crash, nothing done */
            CHECK(dst.what == NULL);
            CHECK(cast_void(NULL) == NULL && dyn_cast(NULL, 0, &a, &b, 1) == NULL);             /* null pointers cast to null */
            CHECK(set_unexp(NULL) == NULL && set_unexp((void (__cdecl *)(void))0x1234) == NULL && set_unexp(NULL) == (void (__cdecl *)(void))0x1234);
            CHECK(vcrt_gmh(L"kernel32.dll") == GetModuleHandleA("kernel32.dll"));
            SetLastError(0);
            CHECK(vcrt_gmh(L"no-such-module.dll") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND);
        } else { printf("FAIL missing vcruntime140 exports\n"); fails++; }
    }

    if (!fails) printf("CRTEXT OK\n");
    return fails;
}
