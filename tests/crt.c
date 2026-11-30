/* CRT details that native DLLs built against the UCRT depend on (DXVK, VKD3D-Proton):
 * setjmp/longjmp (mingw-UCRT emits __intrinsic_setjmp), Unicode wide ctype, wctype().
 * Run with TITANIA_STRICT=1 so any unimplemented import aborts. */
#include <stdio.h>
#include <setjmp.h>
#include <wctype.h>
#include <wchar.h>
#include <windows.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static jmp_buf jb;
static volatile int depth;
__attribute__((noinline)) static void jump_back(int v) { depth++; longjmp(jb, v); }

__attribute__((noinline)) static double xmm_work(double x) {
    /* keep values live in callee-saved xmm registers across setjmp/longjmp */
    register double a = x * 1.5, b = x * 2.5, c = x * 3.5;
    volatile int round = 0;
    if (setjmp(jb) == 0) { jump_back(0); }
    round++;
    return a + b + c + round;
}

#ifndef _WIN64
/* _libm_sse2_*: operands in XMM0/XMM1, result in XMM0 */
__attribute__((target("sse2"), noinline)) static double sse_call2(void *fn, double a, double b)
{
    double r;
    __asm__ volatile("movsd %1, %%xmm0\n\tmovsd %2, %%xmm1\n\tcall *%3\n\tmovsd %%xmm0, %0" : "=m"(r) : "m"(a), "m"(b), "r"(fn)
                     : "eax", "ecx", "edx", "xmm0", "xmm1", "memory");
    return r;
}
#endif
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "fastfail")) {           /* __fastfail(FAST_FAIL_FATAL_APP_EXIT) */
        __asm__ volatile("int $0x29" :: "c"(7));
        printf("FASTFAIL RETURNED\n");
        return 1;
    }
    /* setjmp returns 0, longjmp(…, 0) makes it return 1, locals declared volatile survive */
    volatile int counter = 0;
    int r = setjmp(jb);
    if (r == 0) { counter = 41; jump_back(0); }
    CHECK(r == 1); CHECK(counter == 41); CHECK(depth == 1);
    r = setjmp(jb);
    if (r == 0) jump_back(7);
    CHECK(r == 7);
    CHECK(xmm_work(2.0) == 3.0 + 5.0 + 7.0 + 1.0);

    /* wide ctype is Unicode, independent of the narrow C locale */
    CHECK(iswalpha(0xE9)); CHECK(iswlower(0xE9)); CHECK(!iswupper(0xE9));
    CHECK(iswupper(0xC9)); CHECK(iswalpha(0x3B1));          /* é É α */
    CHECK(iswspace(0x3000)); CHECK(iswpunct(0x2014));        /* ideographic space, em dash */
    CHECK(iswdigit(L'5')); CHECK(!iswalpha(L'5')); CHECK(iswxdigit(L'f')); CHECK(!iswxdigit(L'g'));
    CHECK(iswalnum(0xE9)); CHECK(iswprint(L' ')); CHECK(!iswprint(L'\n')); CHECK(iswcntrl(L'\n'));
    CHECK(iswblank(L'\t')); CHECK(iswgraph(L'x')); CHECK(!iswgraph(L' '));
    /* case mapping, unlike classification, follows the CRT locale: "C" maps only ASCII */
    CHECK(towupper(L'a') == L'A'); CHECK(towlower(L'Z') == L'z'); CHECK(towupper(0xE9) == 0xE9);
    wctype_t alpha = wctype("alpha"), upper = wctype("upper"), space = wctype("space");
    CHECK(alpha && upper && space); CHECK(wctype("nonsense") == 0);
    CHECK(iswctype(0xE9, alpha)); CHECK(!iswctype(0xE9, upper)); CHECK(iswctype(L'Q', upper));
    CHECK(iswctype(0x3000, space)); CHECK(!iswctype(L'1', alpha));
    CHECK(iswascii(L'A') && !iswascii(0xE9));

    /* old msvcrt putc/getc macros call _flsbuf/_filbuf (VLC's plugins use them) */
    {
        HMODULE ms = LoadLibraryA("msvcrt.dll");
        int (__cdecl *flsbuf)(int, FILE *) = (int (__cdecl *)(int, FILE *))GetProcAddress(ms, "_flsbuf");
        int (__cdecl *filbuf)(FILE *) = (int (__cdecl *)(FILE *))GetProcAddress(ms, "_filbuf");
        FILE *(__cdecl *ms_fopen)(const char *, const char *) = (FILE *(__cdecl *)(const char *, const char *))GetProcAddress(ms, "fopen");
        int (__cdecl *ms_fclose)(FILE *) = (int (__cdecl *)(FILE *))GetProcAddress(ms, "fclose");
        void (__cdecl *ms_rewind)(FILE *) = (void (__cdecl *)(FILE *))GetProcAddress(ms, "rewind");
        int (__cdecl *ms_fgetc)(FILE *) = (int (__cdecl *)(FILE *))GetProcAddress(ms, "fgetc");
        CHECK(flsbuf && filbuf && ms_fopen && ms_fclose && ms_rewind && ms_fgetc);
        FILE *f = ms_fopen ? ms_fopen("flsbuf.tmp", "w+b") : NULL;
        CHECK(f != NULL);
        if (f) {
            CHECK(flsbuf('Q', f) == 'Q' && flsbuf(0x1A5, f) == 0xA5);   /* the character is stored as unsigned char */
            ms_rewind(f);
            /* _filbuf fills the buffer and returns its first byte; the rest is buffered (fgetc), and a
             * _filbuf at the end of the file reads nothing */
            CHECK(filbuf(f) == 'Q' && ms_fgetc(f) == 0xA5 && filbuf(f) == EOF);
            ms_fclose(f);
        }
        DeleteFileA("flsbuf.tmp");
    }

    /* secure bounded printf: _TRUNCATE cuts and returns -1; a count limits; overflow empties */
    {
        wchar_t wb[8]; char nb[8];
        CHECK(_snwprintf_s(wb, 8, _TRUNCATE, L"%ls %ls", L"ab", L"cd") == 5 && !wcscmp(wb, L"ab cd"));
        CHECK(_snwprintf_s(wb, 8, _TRUNCATE, L"%ls", L"0123456789") == -1 && !wcscmp(wb, L"0123456"));
        CHECK(_snwprintf_s(wb, 8, 3, L"%d", 12345) == -1 && !wcscmp(wb, L"123"));
        CHECK(_snprintf_s(nb, 8, _TRUNCATE, "%s-%d", "x", 7) == 3 && !strcmp(nb, "x-7"));
        CHECK(_scwprintf(L"%d:%ls", 42, L"abc") == 6);
    }
    /* regression: %a without a precision gave glibc's shortest form ("0x1p+0"); Windows prints every hex digit */
    {
        char hb[96];
        CHECK(_snprintf(hb, sizeof hb, "%a|%A|%.2a", 1.0, -0.5, 1.0) > 0 && !strcmp(hb, "0x1.0000000000000p+0|-0X1.0000000000000P-1|0x1.00p+0"));
        CHECK(_snprintf(hb, sizeof hb, "%a", 0.0) > 0 && !strcmp(hb, "0x0.0000000000000p+0"));
    }

    /* wide number parsing: end pointers count characters */
    {
        wchar_t *end;
        CHECK(_wcstoui64(L"  0x1Fz", &end, 16) == 0x1F && *end == L'z');
        CHECK(_wcstoui64(L"18446744073709551615", NULL, 10) == 18446744073709551615ull);
        CHECK(wcstoll(L"-42é", &end, 10) == -42 && *end == 0xE9);
        CHECK(_wtoi64(L"9000000000") == 9000000000ll);
        CHECK(wcstoul(L"777", &end, 8) == 511 && *end == 0);
        CHECK(wcstof(L"2.5e1x", &end) == 25.0f && *end == L'x');
    }

#ifndef _WIN64
    /* x86 math helpers with private conventions: x87 stack (_CI*) and XMM0/XMM1 (_libm_sse2_*) */
    {
        HMODULE crt = GetModuleHandleA("msvcrt.dll");
        void *cipow = GetProcAddress(crt, "_CIpow"), *cisin = GetProcAddress(crt, "_CIsin");
        void *ssepow = GetProcAddress(crt, "_libm_sse2_pow_precise"), *ssesqrt = GetProcAddress(crt, "_libm_sse2_sqrt_precise");
        CHECK(cipow && cisin && ssepow && ssesqrt);
        if (cipow && cisin && ssepow && ssesqrt) {
            double x = 2.0, y = 10.0, r = 0, z = 0.0;
            __asm__ volatile("fldl %1\n\tfldl %2\n\tcall *%3\n\tfstpl %0" : "=m"(r) : "m"(x), "m"(y), "r"(cipow) : "eax", "ecx", "edx", "memory");
            CHECK(r == 1024.0);
            __asm__ volatile("fldl %1\n\tcall *%2\n\tfstpl %0" : "=m"(r) : "m"(z), "r"(cisin) : "eax", "ecx", "edx", "memory");
            CHECK(r == 0.0);
            CHECK(sse_call2(ssepow, x, y) == 1024.0);
            CHECK(sse_call2(ssesqrt, 16.0, 0.0) == 4.0);
        }
    }
#endif
    /* C++ runtime entry points of msvcrt.dll: operator new/delete, handlers */
    {
        HMODULE crt = GetModuleHandleA("msvcrt.dll");
        if (!crt) crt = LoadLibraryA("msvcrt.dll");
#ifdef _WIN64
        const char *nn = "??2@YAPEAX_K@Z", *dd = "??3@YAXPEAX@Z";
#else
        const char *nn = "??2@YAPAXI@Z", *dd = "??3@YAXPAX@Z";
#endif
        void *(__cdecl *op_new)(size_t) = (void *(__cdecl *)(size_t))GetProcAddress(crt, nn);
        void (__cdecl *op_delete)(void *) = (void (__cdecl *)(void *))GetProcAddress(crt, dd);
        typedef void (__cdecl *ph_t)(void);
        ph_t (__cdecl *set_ph)(ph_t) = (ph_t (__cdecl *)(ph_t))GetProcAddress(crt, "_set_purecall_handler");
        ph_t (__cdecl *get_ph)(void) = (ph_t (__cdecl *)(void))GetProcAddress(crt, "_get_purecall_handler");
        CHECK(op_new && op_delete && set_ph && get_ph && GetProcAddress(crt, "_purecall") && GetProcAddress(crt, "?terminate@@YAXXZ"));
        if (op_new && op_delete && set_ph && get_ph) {
            CHECK(op_new((size_t)-1 / 2) == NULL);                              /* error: no memory, no new handler -> NULL */
            int *p = (int *)op_new(64);
            CHECK(p != NULL);                                                   /* success */
            if (p) { p[15] = 7; CHECK(p[15] == 7); }
            op_delete(p);
            op_delete(NULL);                                                    /* deleting NULL is allowed */
            CHECK(get_ph() == NULL);
            CHECK(set_ph((ph_t)abort) == NULL && get_ph() == (ph_t)abort && set_ph(NULL) == (ph_t)abort);
        }
    }
#ifndef _WIN64
    /* 32-bit kernel32 exports the Interlocked functions */
    {
        HMODULE k = GetModuleHandleA("kernel32.dll");
        LONG (WINAPI *inc)(volatile LONG *) = (LONG (WINAPI *)(volatile LONG *))GetProcAddress(k, "InterlockedIncrement");
        LONG (WINAPI *dec)(volatile LONG *) = (LONG (WINAPI *)(volatile LONG *))GetProcAddress(k, "InterlockedDecrement");
        LONG (WINAPI *cmpx)(volatile LONG *, LONG, LONG) = (LONG (WINAPI *)(volatile LONG *, LONG, LONG))GetProcAddress(k, "InterlockedCompareExchange");
        LONG (WINAPI *xchg)(volatile LONG *, LONG) = (LONG (WINAPI *)(volatile LONG *, LONG))GetProcAddress(k, "InterlockedExchange");
        LONGLONG (WINAPI *cmpx64)(volatile LONGLONG *, LONGLONG, LONGLONG) = (LONGLONG (WINAPI *)(volatile LONGLONG *, LONGLONG, LONGLONG))GetProcAddress(k, "InterlockedCompareExchange64");
        CHECK(inc && dec && cmpx && xchg && cmpx64);
        if (inc && dec && cmpx && xchg && cmpx64) {
            volatile LONG v = 5; volatile LONGLONG w = 0x100000000LL;
            CHECK(inc(&v) == 6 && dec(&v) == 5);
            CHECK(cmpx(&v, 9, 4) == 5 && v == 5);                               /* error: comparand differs, nothing stored */
            CHECK(cmpx(&v, 9, 5) == 5 && v == 9);                               /* success */
            CHECK(xchg(&v, 1) == 9 && v == 1);
            CHECK(cmpx64(&w, 7, 1) == 0x100000000LL && w == 0x100000000LL);
            CHECK(cmpx64(&w, 7, 0x100000000LL) == 0x100000000LL && w == 7);
        }
    }
#endif
    /* UCRT floating-point classification. Bug: _ldclass was missing, and Microsoft's msvcp140 divided
     * by zero after the unimplemented-import stub returned 0 (MSVC's long double is a double) */
    {
        HMODULE u = LoadLibraryA("ucrtbase.dll");
        short (__cdecl *dclass)(double) = (void *)GetProcAddress(u, "_dclass");
        short (__cdecl *ldclass)(double) = (void *)GetProcAddress(u, "_ldclass");
        short (__cdecl *fdclass)(float) = (void *)GetProcAddress(u, "_fdclass");
        short (__cdecl *dtest)(const double *) = (void *)GetProcAddress(u, "_dtest");
        short (__cdecl *ldtest)(const double *) = (void *)GetProcAddress(u, "_ldtest");
        short (__cdecl *fdtest)(const float *) = (void *)GetProcAddress(u, "_fdtest");
        int (__cdecl *dpcomp)(double, double) = (void *)GetProcAddress(u, "_dpcomp");
        int (__cdecl *ldpcomp)(double, double) = (void *)GetProcAddress(u, "_ldpcomp");
        int (__cdecl *fdpcomp)(float, float) = (void *)GetProcAddress(u, "_fdpcomp");
        int (__cdecl *ldsign)(double) = (void *)GetProcAddress(u, "_ldsign");
        CHECK(dclass && ldclass && fdclass && dtest && ldtest && fdtest && dpcomp && ldpcomp && fdpcomp && ldsign);
        if (ldclass && dtest && ldtest && fdtest && dpcomp && ldpcomp && fdpcomp && ldsign) {
            volatile double zero = 0.0, nan = zero / zero, inf = 1.0 / zero, one = 1.0, tiny = 1e-310;
            double v[5] = { one, zero, inf, nan, tiny };
            short want[5] = { -1 /* FP_NORMAL */, 0 /* FP_ZERO */, 1 /* FP_INFINITE */, 2 /* FP_NAN */, -2 /* FP_SUBNORMAL */ };
            for (int i = 0; i < 5; i++) CHECK(ldclass(v[i]) == want[i] && dtest(&v[i]) == want[i] && ldtest(&v[i]) == want[i]);
            float ff = 1e-40f, fn = (float)nan;
            CHECK(fdtest(&ff) == -2 && fdtest(&fn) == 2 && fdclass(3.0f) == -1);
            CHECK(dpcomp(1, 2) == 1 && dpcomp(2, 2) == 2 && dpcomp(3, 2) == 4 && ldpcomp(-inf, inf) == 1);
            CHECK(dpcomp(nan, 1) == 0 && ldpcomp(1, nan) == 0 && fdpcomp(1.0f, 0.5f) == 4);   /* unordered */
            CHECK(ldsign(-one) == 0x8000 && ldsign(one) == 0);
        }
    }
    /* fopen "x": exclusive create. Bug: the mode letter was dropped, so "wx" replaced an existing file
     * (msvcp140's _Fiopen with ios_base::_Noreplace relies on it) */
    {
        HMODULE u = LoadLibraryA("ucrtbase.dll");
        FILE *(__cdecl *uf)(const char *, const char *) = (void *)GetProcAddress(u, "fopen");
        FILE *(__cdecl *uwf)(const wchar_t *, const wchar_t *, int) = (void *)GetProcAddress(u, "_wfsopen");
        int (__cdecl *ufc)(FILE *) = (void *)GetProcAddress(u, "fclose");
        int *(__cdecl *uerr)(void) = (void *)GetProcAddress(u, "_errno");
        DeleteFileA("crt_excl.tmp");
        FILE *f = uf("crt_excl.tmp", "wx");
        CHECK(f != NULL);                                   /* new file: created */
        if (f) ufc(f);
        *uerr() = 0;
        CHECK(uf("crt_excl.tmp", "wx") == NULL && *uerr() == 17 /* EEXIST */);
        CHECK(uwf(L"crt_excl.tmp", L"w+xb", 0x40) == NULL);
        f = uf("crt_excl.tmp", "w");                        /* without x: truncated as before */
        CHECK(f != NULL);
        if (f) ufc(f);
        DeleteFileA("crt_excl.tmp");
    }
    /* remove/_wremove/_unlink follow DeleteFile: read-only files and directories are EACCES. Bug: Linux's
     * remove() deleted a read-only file (Microsoft's msvcp140 _Unlink then reported success) */
    {
        HMODULE u = LoadLibraryA("ucrtbase.dll");
        int (__cdecl *urem)(const char *) = (void *)GetProcAddress(u, "remove");
        int (__cdecl *uwrem)(const wchar_t *) = (void *)GetProcAddress(u, "_wremove");
        int (__cdecl *uwunl)(const wchar_t *) = (void *)GetProcAddress(u, "_wunlink");
        int *(__cdecl *uerr)(void) = (void *)GetProcAddress(u, "_errno");
        CloseHandle(CreateFileA("crt_ro.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
        SetFileAttributesA("crt_ro.tmp", FILE_ATTRIBUTE_READONLY);
        *uerr() = 0;
        CHECK(uwrem(L"crt_ro.tmp") == -1 && *uerr() == 13 /* EACCES */ && GetFileAttributesA("crt_ro.tmp") != INVALID_FILE_ATTRIBUTES);
        *uerr() = 0;
        CHECK(uwunl(L"crt_ro.tmp") == -1 && *uerr() == 13);
        SetFileAttributesA("crt_ro.tmp", FILE_ATTRIBUTE_NORMAL);
        CHECK(urem("crt_ro.tmp") == 0 && GetFileAttributesA("crt_ro.tmp") == INVALID_FILE_ATTRIBUTES);
        *uerr() = 0;
        CHECK(urem("crt_ro.tmp") == -1 && *uerr() == 2 /* ENOENT */);
        CreateDirectoryA("crt_rmdir.tmp", NULL);
        *uerr() = 0;
        CHECK(urem("crt_rmdir.tmp") == -1 && *uerr() == 13 && GetFileAttributesA("crt_rmdir.tmp") != INVALID_FILE_ATTRIBUTES);
        RemoveDirectoryA("crt_rmdir.tmp");
    }
    if (!fails) printf("CRT OK\n");
    return fails;
}
