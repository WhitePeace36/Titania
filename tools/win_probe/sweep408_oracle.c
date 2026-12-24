/*
 * sweep408_oracle.c - suite "q1440num2": mathematics with floating-point exceptions open, both C runtimes and oleaut32; memory, heap walk, locale names, positions after fseek, %NAME% (run 26, questions 3, 5, 7, 9, 11, CFB-3, SVR-8).
 * math: a vectored handler writes down every exception, masks all in the context and goes on; "masked" is the control run. Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <xmmintrin.h>
#include <malloc.h>
#include <math.h>
#include <oleauto.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ole32.lib")
#endif
static void sv_work(int m) { (void)m; }
static HMODULE L; static const char *const dn[] = { "msvcrt", "ucrtbase" };
static void lib(int d) { L = LoadLibraryA(d ? "ucrtbase.dll" : "msvcrt.dll"); }
/* ==== math ==== */
static WORD x_sw; static DWORD x_mx;
#ifdef _WIN64
static void fp_in(WORD c, DWORD mx) { (void)c; _mm_setcsr(mx); } static void fp_out(void) { x_mx = _mm_getcsr() & 0x3F; x_sw = 0; _mm_setcsr(0x1F80); }
#elif defined _MSC_VER
static void fp_in(WORD c, DWORD mx) { __asm { fninit
    fldcw c } _mm_setcsr(mx); } static void fp_out(void) { WORD s; __asm { fnstsw s
    fninit } x_sw = s & 0x3F; x_mx = _mm_getcsr() & 0x3F; _mm_setcsr(0x1F80); }
#else
static void __attribute__((target("sse"))) fp_in(WORD c, DWORD mx) { __asm__ volatile("fninit; fldcw %0" : : "m"(c)); _mm_setcsr(mx); } static void __attribute__((target("sse"))) fp_out(void) { WORD s; __asm__ volatile("fnstsw %0; fninit" : "=m"(s)); x_sw = s & 0x3F; x_mx = _mm_getcsr() & 0x3F; _mm_setcsr(0x1F80); }
#endif
typedef struct { DWORD code, n, flags; ULONG_PTR p0; void *at; } Ex; static Ex ex[6]; static volatile int nex, armed;
static LONG CALLBACK fpv(EXCEPTION_POINTERS *e)
{
    CONTEXT *c = e->ContextRecord; EXCEPTION_RECORD *r = e->ExceptionRecord; if (!armed || (r->ExceptionCode >> 28) != 0xC || nex > 40) return EXCEPTION_CONTINUE_SEARCH; if (r->ExceptionCode == 0xC0000005) return EXCEPTION_CONTINUE_SEARCH;
    if (nex < 6) { ex[nex].code = r->ExceptionCode; ex[nex].n = r->NumberParameters; ex[nex].flags = r->ExceptionFlags; ex[nex].p0 = r->NumberParameters ? r->ExceptionInformation[0] : 0; ex[nex].at = r->ExceptionAddress; } nex++;
#ifdef _WIN64
    c->MxCsr = 0x1F80; c->FltSave.MxCsr = 0x1F80; c->FltSave.ControlWord |= 0x3F; c->FltSave.StatusWord = 0;
#else
    c->FloatSave.ControlWord |= 0x3F; c->FloatSave.StatusWord &= ~0x80FFu; { DWORD m = 0x1F80; memcpy(c->ExtendedRegisters + 24, &m, 4); { WORD q; memcpy(&q, c->ExtendedRegisters, 2); q |= 0x3F; memcpy(c->ExtendedRegisters, &q, 2); memcpy(&q, c->ExtendedRegisters + 2, 2); q &= (WORD)~0x80FF; memcpy(c->ExtendedRegisters + 2, &q, 2); } }
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void exceptions(void) { int i; if (!nex) { SAY(" no exception"); return; } for (i = 0; i < nex && i < 6; i++) { HMODULE m = NULL; char f[MAX_PATH] = "?", *b; GetModuleHandleExA(6, (const char *)ex[i].at, &m); if (m) GetModuleFileNameA(m, f, MAX_PATH); b = strrchr(f, '\\'); b = b ? b + 1 : f; if (strstr(b, "oracle") || strstr(b, "sweep")) b = "the program"; _strlwr(b == f || !strchr(b, ' ') ? b : b); SAY(" EXC:%08lX(parameters=%lu", (unsigned long)ex[i].code, ex[i].n); if (ex[i].n) SAY(" first=%s", !ex[i].p0 ? "0" : ex[i].p0 < 65536 ? "small" : "pointer"); SAY(" flags=%lX in %s)", ex[i].flags, b); } if (nex > 6) SAY(" and %d more", nex - 6); }
struct Me { int type; char *name; double a1, a2, r; }; static volatile int me_n, me_t; static char me_name[20]; static int __cdecl umath(struct Me *m) { me_n++; me_t = m->type; strncpy(me_name, m->name ? m->name : "NULL", 19); return 0; }
static const struct { const char *fn; int kind; double a, b; } mt[] = { { "sqrt", 1, -1, 0 }, { "log", 1, 0, 0 }, { "log", 1, -1, 0 }, { "log10", 1, 0, 0 }, { "exp", 1, 1000, 0 }, { "exp", 1, -1000, 0 }, { "acos", 1, 2, 0 }, { "asin", 1, 2, 0 }, { "sinh", 1, 1000, 0 }, { "cosh", 1, 1000, 0 }, { "sin", 1, HUGE_VAL, 0 }, { "tan", 1, HUGE_VAL, 0 }, { "pow", 2, 0, -1 }, { "pow", 2, 10, 400 }, { "pow", 2, -1, 0.5 }, { "pow", 2, 10, -400 }, { "fmod", 2, 1, 0 }, { "atan2", 2, 0, 0 }, { "ldexp", 3, 1, 5000 }, { "_scalb", 3, 1, 5000 }, { "_hypot", 2, 1e308, 1e308 }, { "lround", 4, 9999, 0 }, { "lround", 4, 1e300, 0 }, { "llround", 5, 9999, 0 }, { "lrint", 4, 9999, 0 }, { "lrint", 4, 1e300, 0 }, { "floor", 1, 9999, 0 }, { "sqrt", 1, 9999, 0 }, { "exp2", 1, 5000, 0 }, { "tgamma", 1, 0, 0 }, { "log1p", 1, -1, 0 }, { "atanh", 1, 1, 0 }, { "cbrt", 1, 2, 0 }, { "sqrt", 1, 2, 0 }, { "exp", 1, 1, 0 } };
static double val(double v) { ULONGLONG q = 0x7FF8000000000000ull; if (v != 9999) return v; memcpy(&v, &q, 8); return v; }
static void grp_math(int arg)
{
    int d = arg, i, m, um; lib(d); AddVectoredExceptionHandler(1, fpv);
    for (i = 0; i < 35; i++) for (um = 0; um < 2; um++) { void *f = GET(L, mt[i].fn); int *(__cdecl *en)(void) = GET(L, "_errno"); void (__cdecl *su)(void *) = GET(L, "__setusermatherr"); double a = val(mt[i].a), b = mt[i].b;
        if (um && (i % 2 || i > 24)) continue; if (!CASE("%s.%s(%s,%g)%s", dn[d], mt[i].fn, mt[i].a == 9999 ? "NaN" : mt[i].a == HUGE_VAL ? "inf" : mt[i].a == 1000 ? "1000" : mt[i].a == -1000 ? "-1000" : mt[i].a == -1 ? "-1" : mt[i].a == 0 ? "0" : mt[i].a == 1e300 ? "1e300" : mt[i].a == 1e308 ? "1e308" : mt[i].a == 5000 ? "5000" : mt[i].a == 10 ? "10" : mt[i].a == 2 ? "2" : "1", mt[i].b, um ? ".__setusermatherr" : "")) continue;
        if (!f) { SKIPROW("not exported"); continue; } o_[0] = 0; if (um) su((void *)(ULONG_PTR)umath);
        for (m = 0; m < 2; m++) { volatile double r = 0; volatile __int64 n = 0; ULONGLONG bits; int e; nex = 0; me_n = 0; *en() = 77; armed = 1; fp_in((WORD)(m ? 0x1332 : 0x37F), m ? 0x1900 : 0x1F80);
            switch (mt[i].kind) { case 1: r = ((double (__cdecl *)(double))f)(a); break; case 2: r = ((double (__cdecl *)(double, double))f)(a, b); break; case 3: if (mt[i].fn[0] == '_') r = ((double (__cdecl *)(double, long))f)(a, (long)b); else r = ((double (__cdecl *)(double, int))f)(a, (int)b); break; case 4: n = ((long (__cdecl *)(double))f)(a); break; default: n = ((__int64 (__cdecl *)(double))f)(a); break; }
            fp_out(); armed = 0; e = *en(); memcpy(&bits, (void *)&r, 8); SAY("%s%s:", m ? " | " : "", m ? "IE_ZE_OE_open" : "masked"); exceptions(); if (mt[i].kind < 4) SAY(" result=%016llX", bits); else SAY(" result=%lld", (long long)n); SAY(" errno=%d", e); if (um) SAY(" matherr=%d", me_n); if (um && me_n) SAY("(type %d, %s)", me_t, me_name); if (m) { if (sizeof(void *) == 4) SAY(" x87=%02X", x_sw); SAY(" sse=%02lX", (unsigned long)x_mx); } }
        put_row(); }
}
static void grp_ole(int arg)
{
    static const char *const n[] = { "VarR8Pow(10,400)", "VarR8FromStr(1e400)", "VarR8FromStr(1e-400)", "VarR4FromR8(1e60)", "VarR4FromStr(1e60)", "VarMul(1e300,1e300)", "VarPow(10,400)", "VarI4FromR8(1e300)", "VarI4FromR8(NaN)", "VarDecFromR8(1e300)", "VarR8Pow(0,-1)", "VarDiv(1,0)", "VarR8FromStr(0.1)", "VarBstrFromR8(inf)", "VarAdd(1.7e308,1.7e308)", "VarR8Pow(-1,0.5)" }; int i, m; (void)arg; AddVectoredExceptionHandler(1, fpv); VarR8FromStr(L"1", 0x409, 0, &(double){ 0 });
    for (i = 0; i < 16; i++) if (CASE("%s", n[i])) { o_[0] = 0; for (m = 0; m < 2; m++) { volatile double r = 0; double q = 0; float s = 0; LONG l = 0; DECIMAL dc; VARIANT a, b, c; HRESULT h = 0; ULONGLONG bits; BSTR str = NULL; int kind = 0; VariantInit(&a); VariantInit(&b); VariantInit(&c); a.vt = b.vt = VT_R8; a.dblVal = i == 5 ? 1e300 : i == 6 ? 10 : i == 14 ? 1.7e308 : 1; b.dblVal = i == 5 ? 1e300 : i == 6 ? 400 : i == 14 ? 1.7e308 : 0; nex = 0; armed = 1; fp_in((WORD)(m ? 0x1332 : 0x37F), m ? 0x1900 : 0x1F80);
            switch (i) { case 0: h = VarR8Pow(10, 400, &q); break; case 1: h = VarR8FromStr(L"1e400", 0x409, 0, &q); break; case 2: h = VarR8FromStr(L"1e-400", 0x409, 0, &q); break; case 3: h = VarR4FromR8(1e60, &s); kind = 1; break; case 4: h = VarR4FromStr(L"1e60", 0x409, 0, &s); kind = 1; break; case 5: h = VarMul(&a, &b, &c); kind = 2; break; case 6: h = VarPow(&a, &b, &c); kind = 2; break; case 7: h = VarI4FromR8(1e300, &l); kind = 3; break; case 8: h = VarI4FromR8(val(9999), &l); kind = 3; break; case 9: h = VarDecFromR8(1e300, &dc); kind = 4; break; case 10: h = VarR8Pow(0, -1, &q); break; case 11: h = VarDiv(&a, &b, &c); kind = 2; break; case 12: h = VarR8FromStr(L"0.1", 0x409, 0, &q); break; case 13: h = VarBstrFromR8(HUGE_VAL, 0x409, 0, &str); kind = 5; break; case 14: h = VarAdd(&a, &b, &c); kind = 2; break; default: h = VarR8Pow(-1, 0.5, &q); break; }
            fp_out(); armed = 0; r = kind == 2 && c.vt == VT_R8 ? c.dblVal : q; memcpy(&bits, (void *)&r, 8); SAY("%s%s: %08lX", m ? " | " : "", m ? "IE_ZE_OE_open" : "masked", (unsigned long)h); exceptions(); if (kind == 0) SAY(" result=%016llX", bits); if (kind == 1) { DWORD z; memcpy(&z, &s, 4); SAY(" result=%08lX", z); } if (kind == 2) { SAY(" vt=%d", c.vt); if (c.vt == VT_R8) SAY(" result=%016llX", bits); } if (kind == 3) SAY(" result=%ld", l); if (kind == 5) SAY(" text=%ls", str ? str : L"NULL"); SAY(" flags=%02lX", (unsigned long)x_mx); if (sizeof(void *) == 4) SAY("/%02X", x_sw); }
        put_row(); }
}
/* ==== mem ==== */
static void __cdecl quiet_iph(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned d, uintptr_t e) { (void)a; (void)b; (void)c; (void)d; (void)e; me_n++; }
static void grp_mem(int arg)
{
    static const struct { size_t from, to; } s[] = { { 100, 50 }, { 100, 120 }, { 100, 100 }, { 100, 104 }, { 100, 112 }, { 100, 113 }, { 100, 1 }, { 100, 0 }, { 100, 100000 }, { 5000, 100 }, { 5000, 6000 }, { 20000, 100 }, { 1000000, 10 }, { 1000000, 2000000 }, { 100, (size_t)-1 }, { 100, (size_t)-200 } }; int d, i; (void)arg;
    for (d = 0; d < 2; d++) for (i = 0; i < 18; i++) if (i < 16 ? CASE("%s._expand(malloc(%lu),%llX)", dn[d], (unsigned long)s[i].from, (unsigned long long)s[i].to) : CASE("%s.%s", dn[d], i == 16 ? "_expand(NULL,10)" : "_msize(NULL)")) { void *(__cdecl *ma)(size_t), *(__cdecl *xp)(void *, size_t); size_t (__cdecl *ms)(void *); int *(__cdecl *en)(void); void (__cdecl *si)(void *); void *p, *q; lib(d); *(void **)&ma = GET(L, "malloc"); *(void **)&xp = GET(L, "_expand"); *(void **)&ms = GET(L, "_msize"); *(void **)&en = GET(L, "_errno"); *(void **)&si = GET(L, "_set_invalid_parameter_handler"); o_[0] = 0; me_n = 0; if (si) si((void *)(ULONG_PTR)quiet_iph); *en() = 77;
        if (i < 16) { memset(p = ma(s[i].from), 'x', s[i].from); q = xp(p, s[i].to); SAY("%s errno=%d", !q ? "NULL" : q == p ? "the same pointer" : "another pointer", *en()); SAY(" _msize=%lu", (unsigned long)ms(p)); } else if (i == 16) { q = xp(NULL, 10); SAY("%s errno=%d", q ? "a pointer" : "NULL", *en()); } else { size_t z = ms(NULL); SAY("%lld errno=%d", (long long)(SSIZE_T)z, *en()); } SAY(" handler=%d", me_n); put_row(); }
}
/* ==== walk ==== */
static volatile LONG stop_; static volatile LONG allocs; static void *(__cdecl *w_ma)(size_t); static void (__cdecl *w_fr)(void *);
static DWORD WINAPI worker(void *x) { void *p[64] = { 0 }; unsigned r = (unsigned)(ULONG_PTR)x * 7919 + 1; while (!stop_) { r = r * 1103515245u + 12345u; w_fr(p[r >> 8 & 63]); p[r >> 8 & 63] = w_ma((r >> 16) % 3000 + 1); allocs++; } return 0; }
typedef struct { int *entry; size_t size; int used; } Hi;
static void grp_walk(int arg)
{
    int d, k; (void)arg;
    for (d = 0; d < 2; d++) for (k = 0; k < 3; k++) if (CASE("%s._heapwalk.%s", dn[d], k == 0 ? "alone" : k == 1 ? "beside_two_threads" : "beside_two_threads_64_blocks_first")) { int (__cdecl *hw)(Hi *), (__cdecl *hc)(void); int c[8] = { 0 }, walks = 0, r, chk = 0, i; DWORD t0; long steps = 0; HANDLE t[2] = { 0 }; lib(d); *(void **)&hw = GET(L, "_heapwalk"); *(void **)&hc = GET(L, "_heapchk"); *(void **)&w_ma = GET(L, "malloc"); *(void **)&w_fr = GET(L, "free"); o_[0] = 0; if (!hw) { SKIPROW("not exported"); continue; } stop_ = 0; if (k == 2) for (i = 0; i < 64; i++) w_ma((size_t)i * 50 + 1); if (k) for (i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, worker, (void *)(ULONG_PTR)(i + 1), 0, NULL);
        for (t0 = GetTickCount(); GetTickCount() - t0 < (k ? 2000u : 200u); walks++) { Hi h; long n = 0; memset(&h, 0, sizeof h); while ((r = hw(&h)) == -2 && ++n < 200000) { } if (r == -2) r = 0; c[-r & 7]++; steps += n; if (hc() != -2) chk++; } stop_ = 1; if (k) WaitForMultipleObjects(2, t, TRUE, 2000);
        SAY("ends with _HEAPEND: %s; _HEAPBADNODE: %s; _HEAPBADPTR: %s; _HEAPBADBEGIN: %s; _HEAPEMPTY: %s; no end after 200000 blocks: %s; _heapchk not _HEAPOK: %s", c[5] == walks ? "always" : c[5] ? "sometimes" : "never", c[4] ? "seen" : "never", c[6] ? "seen" : "never", c[3] ? "seen" : "never", c[1] ? "seen" : "never", c[0] ? "seen" : "never", chk ? "seen" : "never"); put_row(); { char q[80]; snprintf(q, 80, "numbers.%s.%d", dn[d], k); INFO(q, "walks=%d end=%d badnode=%d badptr=%d badbegin=%d blocks per walk=%ld", walks, c[5], c[4], c[6], c[3], walks ? steps / walks : 0); } NEXT_PROCESS(); }
}
/* ==== locale ==== */
static void grp_locale(int arg)
{
    static const char *const s[] = { "tr-TR.1254", "tr-TR.1252", "tr-TR.857", "tr-TR", "tr-TR.utf8", "tr-TR.UTF-8", "tr-TR.65001", "tr-TR.ACP", "tr-TR.OCP", "tr_TR.1254", "tr.1254", "Turkish_Turkey.1254", "Turkish.1254", "turkish", "de-DE.1252", "de-DE.850", "de-DE.1254", "ja-JP.932", "ja-JP.1252", "zh-Hans-CN.936", "sr-Latn-RS.1250", "hi-IN.0", "hi-IN", ".1254", "tr-TR.99999", "tr-TR.", "TR-tr.1254" }; int d, i; (void)arg;
    for (d = 0; d < 2; d++) for (i = 0; i < 27; i++) if (CASE("%s.setlocale(LC_ALL,%s)", dn[d], s[i])) { char *(__cdecl *sl)(int, const char *), *r; int *(__cdecl *en)(void), (__cdecl *mb)(void); unsigned (__cdecl *cp)(void); lib(d); *(void **)&sl = GET(L, "setlocale"); *(void **)&en = GET(L, "_errno"); *(void **)&cp = GET(L, "___lc_codepage_func"); *(void **)&mb = GET(L, "___mb_cur_max_func"); o_[0] = 0; sl(0, "C"); *en() = 77; r = sl(0, s[i]); SAY("%s errno=%d", r ? r : "NULL", *en()); r = sl(0, NULL); SAY(" then=%s", r ? r : "NULL"); if (cp) SAY(" code page=%u", cp()); if (mb) SAY(" MB_CUR_MAX=%d", mb()); r = sl(2, s[i]); SAY(" LC_CTYPE=%s", r ? r : "NULL"); sl(0, "C"); put_row(); }
}
/* ==== seek ==== */
typedef struct { void *f; } S; static void *(__cdecl *q_open)(const char *, const char *); static size_t (__cdecl *q_read)(void *, size_t, size_t, void *); static int (__cdecl *q_seek)(void *, long, int), (__cdecl *q_getc)(void *), (__cdecl *q_unget)(int, void *), (__cdecl *q_close)(void *), (__cdecl *q_no)(void *), (__cdecl *q_buf)(void *, char *, int, size_t); static long (__cdecl *q_tell)(int), (__cdecl *q_ftell)(void *);
static void at(const char *w, void *f) { SAY(" %s: _tell=%ld ftell=%ld;", w, q_tell(q_no(f)), q_ftell(f)); }
static void low(const char *w, void *f) { SAY(" %s: _tell=%ld;", w, q_tell(q_no(f))); }
static void grp_seek(int arg)
{
    static const int nn[] = { 1, 511, 512, 513, 1000, 2048, 4095, 4096, 4097, 8192, 10000 }; static const char *const md[] = { "rb", "r+b", "r" }; static const int bs[] = { 0, 100, 512, 4096, 8192, -1 }; int d, i, m, k; char p[MAX_PATH], *big = malloc(20000); FILE *o; (void)arg; snprintf(p, MAX_PATH, "%ls\\seek.bin", g_dir); memset(big, 'z', 20000); o = fopen(p, "wb"); if (o) { fwrite(big, 1, 20000, o); fclose(o); }
    for (d = 0; d < 2; d++) { lib(d); *(void **)&q_open = GET(L, "fopen"); *(void **)&q_read = GET(L, "fread"); *(void **)&q_seek = GET(L, "fseek"); *(void **)&q_getc = GET(L, "fgetc"); *(void **)&q_unget = GET(L, "ungetc"); *(void **)&q_close = GET(L, "fclose"); *(void **)&q_no = GET(L, "_fileno"); *(void **)&q_buf = GET(L, "setvbuf"); *(void **)&q_tell = GET(L, "_tell"); *(void **)&q_ftell = GET(L, "ftell");
        for (m = 0; m < 3; m++) for (k = 0; k < 6; k++) for (i = 0; i < 11; i++) { if ((m && k) || (m == 2 && i % 3)) continue; if (CASE("%s.%s.%s%d.fseek_9000_then_fread_%d", dn[d], md[m], bs[k] < 0 ? "no_buffer" : bs[k] ? "setvbuf_" : "own_buffer_", bs[k] < 0 ? 0 : bs[k], nn[i])) { void *f = q_open(p, md[m]); o_[0] = 0; if (bs[k] < 0) q_buf(f, NULL, 4, 0); else if (bs[k]) q_buf(f, NULL, 0, (size_t)bs[k]); q_read(big, 1, 8, f); low("read 8", f); q_seek(f, 9000, 0); low("fseek 9000", f); SAY(" got %d;", (int)q_read(big, 1, (size_t)nn[i], f)); low("fread", f); q_read(big, 1, 1, f); low("one more", f); q_seek(f, -3, 1); low("fseek -3 CUR", f); q_read(big, 1, (size_t)nn[i], f); at("fread again", f); q_close(f); put_row(); } }
        for (m = 0; m < 2; m++) for (i = 0; i < 8; i++) { static const char *const c[] = { "whole_buffer_read.fseek_-1_CUR", "whole_buffer_read.fseek_0_SET", "whole_buffer_read.fseek_4096_SET", "only_ungetc.fseek_0_CUR", "only_ungetc.fseek_-1_CUR", "ungetc_after_fread_8.fseek_0_CUR", "fread_8.fseek_4096_SET", "fread_8.fseek_0_END" }; if (CASE("%s.%s.%s", dn[d], md[m], c[i])) { void *f = q_open(p, md[m]); int r; o_[0] = 0; if (i < 3) q_read(big, 1, 4096, f); else if (i < 5) { q_seek(f, 100, 0); r = q_unget('u', f); SAY(" ungetc=%d;", r); } else q_read(big, 1, 8, f); if (i == 5) q_unget('u', f); at("before", f); r = q_seek(f, i == 0 || i == 4 ? -1 : i == 2 || i == 6 ? 4096 : 0, i == 0 || i == 3 || i == 4 || i == 5 ? 1 : i == 7 ? 2 : 0); SAY(" fseek=%d;", r); low("fseek", f); r = q_getc(f); SAY(" fgetc=%d;", r); at("fgetc", f); r = (int)q_read(big, 1, 600, f); SAY(" fread 600=%d;", r); at("fread", f); q_close(f); put_row(); } } }
    free(big);
}
static void grp_env2(int arg)
{
    static const WCHAR *const s[] = { L"100%a %SystemRoot%", L"%none% %SystemRoot%", L"%none%SystemRoot%", L"%%SystemRoot%", L"%%SystemRoot%%", L"%SystemRoot", L"SystemRoot%", L"100% of %SystemRoot%", L"%a%b%SystemRoot%c%", L"%", L"%%", L"%%%", L"%=C:%", L"% SystemRoot%", L"%SystemRoot %", L"%systemroot%", L"%Q1440E%", L"%Q1440P%", L"x%Q1440E%y" }; int i, k; WCHAR o[300]; (void)arg; SetEnvironmentVariableW(L"SystemRoot", L"[SR]"); SetEnvironmentVariableW(L"Q1440E", L""); SetEnvironmentVariableW(L"Q1440P", L"%SystemRoot%");
    for (i = 0; i < 19; i++) if (CASE("%ls", s[i])) { o_[0] = 0; wcscpy(o, L"?"); CALL(ExpandEnvironmentStringsW(s[i], o, 300)); SAY("ExpandEnvironmentStringsW=%lld \"%ls\"", (long long)g_ret, o); for (k = 0; k < 1; k++) { UStr a, b; ULONG n = 0; LONG st; ustr(&a, s[i]); wcscpy(o, L"?"); b.Buffer = o; b.Length = 0; b.MaximumLength = 598; st = NT(LONG, "RtlExpandEnvironmentStrings_U", void *, UStr *, UStr *, ULONG *)(NULL, &a, &b, &n); o[b.Length / 2 < 299 ? b.Length / 2 : 299] = 0; SAY(" RtlExpandEnvironmentStrings_U=%08lX length=%d needed=%lu \"%ls\"", (unsigned long)st, b.Length, n, o); } { char q[300]; char an[100]; snprintf(an, 100, "%ls", s[i]); strcpy(q, "?"); CALL(ExpandEnvironmentStringsA(an, q, 300)); SAY(" A=%lld \"%s\"", (long long)g_ret, q); } put_row(); }
}
static const Group groups[] = { { "math", grp_math, 0, 0, 10000 }, { "math2", grp_math, 1, 0, 10000 }, { "ole", grp_ole, 0, 0, 8000 }, { "mem", grp_mem, 0, 0, 8000 }, { "walk", grp_walk, 0, 0, 20000 }, { "locale", grp_locale, 0, 0, 6000 }, { "seek", grp_seek, 0, 0, 10000 }, { "expand", grp_env2, 0, 0, 5000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; return frame_main(argc, argv, groups, 8, "q1440num2"); }
