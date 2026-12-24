/*
 * sweep417_oracle.c - suite "q1440bks27", x86 only: handler records of an image without a table of handlers (BKS-5, BKR-2). The program is run27/bks27.c.
 */
#include "q20.h"
#include "run27/one.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static void grp_chain(int dep)
{
    static const char hk[] = "abcrdxnfz9", *const hn[] = { "data_page_of_the_image", "code_page_NOACCESS", "code_page_NOACCESS_again", "code_page_READONLY", "VirtualAlloc_READWRITE", "VirtualAlloc_EXECUTE_READWRITE", "VirtualAlloc_NOACCESS", "a_function", "NULL", "address_9000" };
    WCHAR f[MAX_PATH]; char a[20]; int h, e, p, v; if (sizeof(void *) == 8) { INFO("x64", "nothing to ask"); return; } beside(f, dep ? L"bks27n.exe" : L"bks27.exe");
    for (h = 0; h < 10; h++) if (hk[h] != 'c') for (e = 0; e < 3; e++) for (p = 1; p < 3; p++) for (v = 0; v < 3; v++) {
        if (hk[h] == 'f' && v == 2) continue; if (p == 2 && e) continue; if (dep && (p == 2 || e == 2)) continue;
        if (!CASE("%s.%s.%s.%s", hn[h], e == 0 ? "E0001440" : e == 1 ? "access_violation" : "int3", p == 1 ? "first_record" : "second_record", v == 0 ? "no_vectored_handler" : v == 1 ? "vectored_handler" : "vectored_handler_makes_it_executable")) continue;
        o_[0] = 0; snprintf(a, 20, "%c%c%d%c%c", hk[h], e == 0 ? 'E' : e == 1 ? 'A' : '3', p, v == 0 ? '-' : v == 1 ? 'v' : 'x', dep ? 'f' : 'n'); one(f, a, h * 1000 + e * 100 + p * 10 + v, 4000, 900); put_row();
    }
}
static void grp_end(int arg) { WCHAR f[MAX_PATH]; (void)arg; if (sizeof(void *) == 8) return; beside(f, L"bks27.exe"); if (CASE("the_chain_ends_at_the_programs_record.a_function")) { o_[0] = 0; one(f, "fE1vne", 9001, 4000, 900); put_row(); } if (CASE("the_chain_goes_on.a_function")) { o_[0] = 0; one(f, "fE1vnn", 9002, 4000, 900); put_row(); } }
static const Group groups[] = { { "chain", grp_chain, 0, 0, 40000 }, { "chain_without_DEP", grp_chain, 1, 0, 30000 }, { "end", grp_end, 0, 0, 9000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; return frame_main(argc, argv, groups, 3, "q1440bks27"); }
