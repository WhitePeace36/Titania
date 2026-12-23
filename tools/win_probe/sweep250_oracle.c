/*
 * sweep250_oracle.c - suite "q1440round": question 300, addition: does the rounding mode count when a number is read or written?
 *   round  both runtimes; the mode set with their own _controlfp, in the x87 word alone (fldcw) and in MXCSR alone (ldmxcsr)
 * One row for each function, runtime and mode: the bits for 0.1, 0.3, -0.1 and 0.1 with a 1 far behind. Helpers: sweep241_oracle.c.
 * Frame and output: see q1440.h.
 */
#define Q241_PART
#include "sweep241_oracle.c"
static void (__cdecl *m_x87)(const void *), (__cdecl *m_sse)(const void *), (__cdecl *m_get)(void *);
static void m_code(void)       /* fldcw, ldmxcsr, and both read back: the compiler for x64 has no inline assembler */
{
#ifdef _WIN64
    static const BYTE c[] = { 0xD9, 0x29, 0xC3, 0x90, 0x0F, 0xAE, 0x11, 0xC3, 0xD9, 0x39, 0x0F, 0xAE, 0x59, 0x04, 0xC3 }; static const int at[3] = { 0, 4, 8 };
#else
    static const BYTE c[] = { 0x8B, 0x44, 0x24, 4, 0xD9, 0x28, 0xC3, 0x90, 0x8B, 0x44, 0x24, 4, 0x0F, 0xAE, 0x10, 0xC3, 0x8B, 0x44, 0x24, 4, 0xD9, 0x38, 0x0F, 0xAE, 0x58, 0x04, 0xC3 }; static const int at[3] = { 0, 8, 16 };
#endif
    BYTE *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); memcpy(p, c, sizeof c); *(void **)&m_x87 = p + at[0]; *(void **)&m_sse = p + at[1]; *(void **)&m_get = p + at[2];
}
static const char *const m_n[] = { "NEAR", "DOWN", "UP", "CHOP" };       /* bits 10, 11 of the x87 word; 13, 14 of MXCSR */
static void m_words(unsigned x87, unsigned sse) { m_x87(&x87); m_sse(&sse); }
typedef double (__cdecl *sd_t)(const char *, char **); typedef double (__cdecl *wd_t)(const WCHAR *, WCHAR **); typedef double (__cdecl *ad_t)(const char *); typedef double (__cdecl *aw_t)(const WCHAR *); typedef float (__cdecl *sf_t)(const char *, char **); typedef float (__cdecl *wf_t)(const WCHAR *, WCHAR **); typedef char *(__cdecl *cvt_t)(double, int, int *, int *); typedef char *(__cdecl *gc_t)(double, int, char *);
typedef int (__cdecl *vsp_t)(unsigned __int64, char *, size_t, const char *, void *, va_list); typedef int (__cdecl *spr_t)(char *, const char *, ...);
static int m_print(char *b, const char *f, ...) { va_list a; int r; va_start(a, f); if (l_dll) { double d = va_arg(a, double); r = ((spr_t)GET(lib[1], "sprintf"))(b, f, d); } else r = ((vsp_t)GET(lib[0], "__stdio_common_vsprintf"))(0, b, 60, f, NULL, a); va_end(a); return r; }
static void grp_round(int arg)
{
    static const char *const fn[] = { "strtod", "wcstod", "atof", "_wtof", "sscanf_lf", "swscanf_lf", "sscanf_f", "swscanf_f", "strtof", "wcstof", "printf_%.1f", "printf_%.2e", "_gcvt", "_ecvt", "_fcvt" }; static const char *const t[] = { "0.1", "0.3", "-0.1", "0.1000000000000000000000000000001", "1e-310" }; static const WCHAR *const w[] = { L"0.1", L"0.3", L"-0.1", L"0.1000000000000000000000000000001", L"1e-310" }; static const double v[] = { 0.25, 0.35, 0.125, -0.25, 2.5 }; int how, mode, f, i; (void)arg; libs(); m_code();
    for (l_dll = 0; l_dll < 2; l_dll++) for (how = 0; how < 3; how++) for (mode = !!how; mode < 4; mode++) for (f = 0; f < 15; f++) if (CASE("%s.%s.%s.%s", ln[l_dll], how == 0 ? "_controlfp" : how == 1 ? "x87_word_alone" : "MXCSR_alone", m_n[mode], fn[f])) {
        void *p = GET(lib[l_dll], fn[f]); unsigned set[2] = { 0, 0 }, now[2] = { 0, 0 }; double d[5]; float g[5]; char tx[5][64]; if (!p && f < 4) { SKIPROW("no_export"); continue; } if (!p && f > 7 && f != 10 && f != 11) { SKIPROW("no_export"); continue; } memset(tx, 0, sizeof tx); memset(d, 0, sizeof d); memset(g, 0, sizeof g);
        m_words(0x27F, 0x1F80); if (how == 0) ((unsigned (__cdecl *)(unsigned, unsigned))GET(lib[l_dll], "_controlfp"))((unsigned)mode << 8, 0x300); else if (how == 1) m_words(0x27F | (unsigned)mode << 10, 0x1F80); else m_words(0x27F, 0x1F80 | (unsigned)mode << 13); m_get(set);
        for (i = 0; i < 5; i++) switch (f) {
            case 0: d[i] = ((sd_t)p)(t[i], NULL); break; case 1: d[i] = ((wd_t)p)(w[i], NULL); break; case 2: d[i] = ((ad_t)p)(t[i]); break; case 3: d[i] = ((aw_t)p)(w[i]); break;
            case 4: l_ss(0, t[i], "%lf", &d[i], NULL, NULL, NULL); break; case 5: l_sw(0, w[i], L"%lf", &d[i], NULL, NULL, NULL); break; case 6: l_ss(0, t[i], "%f", &g[i], NULL, NULL, NULL); break; case 7: l_sw(0, w[i], L"%f", &g[i], NULL, NULL, NULL); break;
            case 8: g[i] = ((sf_t)p)(t[i], NULL); break; case 9: g[i] = ((wf_t)p)(w[i], NULL); break; case 10: m_print(tx[i], "%.1f", v[i]); break; case 11: m_print(tx[i], "%.2e", v[i] * 1.001953125); break; case 12: ((gc_t)p)(v[i], i == 2 ? 2 : 1, tx[i]); break;
            default: { int dec = 99, sg = 99; char *r = ((cvt_t)p)(v[i], i == 2 ? 2 : 1, &dec, &sg); snprintf(tx[i], 64, "%s(%d,%d)", r ? r : "NULL", dec, sg); } }
        m_get(now); m_words(0x27F, 0x1F80); c_o[0] = 0; for (i = 0; i < 5; i++) if (f < 6) { ULONGLONG u; memcpy(&u, &d[i], 8); c_say(" %016llX", (unsigned long long)u); } else if (f < 10) { DWORD u; memcpy(&u, &g[i], 4); c_say(" %08lX", u); } else c_say(" %s", tx[i]);
        g_ret = 0; g_exc = 0; g_err = SEED; ROW("mode_x87=%u mode_MXCSR=%u%s:%s", (set[0] >> 10) & 3, (set[1] >> 13) & 3, (now[0] & 0xF3F) == (set[0] & 0xF3F) && !((now[1] ^ set[1]) & 0x6000) ? "" : " CHANGED_BY_THE_CALL", c_o);
    }
}
static const Group groups[] = { { "round", grp_round, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)grp_loc; (void)grp_conv; (void)grp_errno; (void)grp_digits; (void)grp_names; (void)grp_gcvt; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440round"); }
