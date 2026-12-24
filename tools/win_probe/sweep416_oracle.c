/*
 * sweep416_oracle.c - suite "q1440eh27": C++ exceptions with the real vcruntime140.dll and msvcrt.dll (EMR-2, 3, 8, d).
 *   eh   each program of folder x27_64 or x27_32 beside this one (run27/eh27.cpp: made by clang, and by cl and clang-cl on the runner), each case in a process of its own
 *   Case: a letter for the function, a digit for what stands around it, h: with a terminate handler that prints.
 */
#include "q20.h"
#include "run27/one.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
#ifndef EH_CASES
#define EH_CASES "a0", "a1", "a2", "a1h", "a2h", "b1", "b2", "b1h", "c0", "c0h", "c1", "c1h", "c2h", "c3", "c3h", "d0h", "d1h", "d2h", "d3", "d3h", "e0", "f0", "g1", "g2", "h4", "i4"
#define EH_SUITE "q1440eh27"
#endif
static const char *const cs[] = { EH_CASES };
static const char *const fn[] = { "copy_raises_E0001239", "copy_faults", "copy_throws_5", "destructor_of_the_caught_object_throws_5", "longjmp_to_a_setjmp_in_the_catch_block.by_reference", "longjmp_to_a_setjmp_in_the_catch_block.by_value", "raise_out_of_an_inner_catch_block", "longjmp_out_of_an_inner_catch_block", "longjmp_out_of_a_catch_block", "", "a_destructor_raises_while_unwinding", "a_destructor_raises_at_the_end_of_its_block", "copy_raises.catch_all_in_the_same_function", "copy_raises.except_between_the_throw_and_the_catch", "longjmp_from_an_inner_catch_block_to_a_setjmp_in_the_outer.by_reference", "longjmp_from_an_inner_catch_block_to_a_setjmp_in_the_outer.by_value" };
static const char *const wn[] = { "alone", "except_around", "catch_all_around", "catch_int_around", "setjmp_around" };
static void grp_eh(int part)
{
    WCHAR dir[MAX_PATH], pat[MAX_PATH], prog[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE f; static char name[40][60]; int n = 0, i, j; WCHAR *s;
    GetModuleFileNameW(NULL, dir, MAX_PATH); s = wcsrchr(dir, L'\\'); wcscpy(s + 1, sizeof(void *) == 8 ? L"x27_64" : L"x27_32"); _snwprintf(pat, MAX_PATH, L"%ls\\*.exe", dir);
    f = FindFirstFileW(pat, &fd); if (f != INVALID_HANDLE_VALUE) do { if (fd.cFileName[0] == L'c' && fd.cFileName[1] == L'l') snprintf(name[n++], 60, "%ls", fd.cFileName); } while (n < 40 && FindNextFileW(f, &fd));
    for (i = 0; i < n; i++) for (j = i + 1; j < n; j++) if (strcmp(name[i], name[j]) > 0) { char t[60]; strcpy(t, name[i]); strcpy(name[i], name[j]); strcpy(name[j], t); }
    if (!part && CASE("programs")) { o_[0] = 0; for (i = 0; i < n; i++) SAY(" %s", name[i]); put_row(); }
    for (i = 0; i < n; i++) for (j = 0; j < (int)(sizeof cs / sizeof *cs); j++) {
        const char *c = cs[j];
        if (i % 3 != part) continue;
        if (!CASE("%.*s.%s.%s%s", (int)strlen(name[i]) - 4, name[i], fn[c[0] - 'a'], wn[c[1] - '0'], c[2] ? ".terminate_handler" : "")) continue;
        o_[0] = 0; _snwprintf(prog, MAX_PATH, L"%ls\\%hs", dir, name[i]); one(prog, c, 1000 * i + j, 5000, 900); put_row();
    }
}
static const Group groups[] = { { "eh", grp_eh, 0, 0, 28000 }, { "eh2", grp_eh, 1, 0, 28000 }, { "eh3", grp_eh, 2, 0, 28000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; return frame_main(argc, argv, groups, 3, EH_SUITE); }
