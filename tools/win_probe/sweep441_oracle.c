/*
 * sweep441_oracle.c - suite "q1440gpg28": questions GPG (a), (b), (c), (e), (f).
 *   table, no_table, no_dep   x86: which handler records are asked: run28/gpg28.c with a table of handlers, without one, and without NXCOMPAT      fiber   PAGE_GUARD on a committed page of the stack of a fiber or a thread
 */
#include "run28/dog.h"
#include "run27/one.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
static void grp_rec(int which)
{
    static const char hk[] = "abrumswidcvx", *const hn[] = { "in_the_table", "in_the_table.page_NOACCESS", "in_the_table.page_READONLY", "of_the_image_not_in_the_table", "record_misaligned", "section_view_EXECUTE", "section_view_READWRITE", "SEC_IMAGE_view", "of_a_DLL_without_a_table", "of_a_DLL.page_NOACCESS", "VirtualAlloc_READWRITE", "VirtualAlloc_EXECUTE_READWRITE" }; static const char *const en[] = { "E0001440", "access_violation", "int3" };
    WCHAR f[MAX_PATH], d[MAX_PATH]; char a[20]; int h, e, p, v, id = which * 1000; static const BYTE dc[] = { 0xB8, 1, 0, 0, 0, 0xC2, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x8b, 0x44, 0x24, 0x08, 0xff, 0x40, 0x08, 0xb8, 1, 0, 0, 0, 0xc3 }; if (sizeof(void *) == 8) { INFO("x64", "nothing to ask"); return; }
    GetModuleFileNameW(NULL, f, MAX_PATH); _snwprintf(wcsrchr(f, L'\\') + 1, 60, L"x28_32\\gpg28%hs.exe", which == 0 ? "t" : which == 1 ? "" : "n"); path_in(d, L"gpgd.dll"); mkpe(d, 0, 1, 0x20000000, dc, sizeof dc, NULL, NULL, 0, "gpgd.dll", "f", 0x1010); SetEnvironmentVariableW(L"GPG_DLL", d);
    for (h = 0; h < 12; h++) for (e = 0; e < 3; e++) for (p = 1; p < 3; p++) for (v = 0; v < 3; v++) { int shut = hk[h] == 'b' || hk[h] == 'r' || hk[h] == 'w' || hk[h] == 'c' || hk[h] == 'v'; id++; if (which == 1 && (hk[h] == 'a' || hk[h] == 'b' || hk[h] == 'r')) continue; if (v == 2 && !shut) continue; if (which == 2 && e == 2) continue; if (!CASE("%s.%s.%s.%s", hn[h], en[e], p == 1 ? "first_record" : "second_record", v == 0 ? "no_vectored_handler" : v == 1 ? "vectored_handler" : "vectored_handler_opens_the_page")) continue;
        o_[0] = 0; snprintf(a, 20, "%c%c%d%c%c", hk[h], e == 0 ? 'E' : e == 1 ? 'A' : '3', p, v == 0 ? '-' : v == 1 ? 'v' : 'x', which == 2 ? 'p' : 'n'); one(f, a, id, 4000, 900); put_row(); }
}
/* ==== fiber ==== */
static volatile LONG fx; static DWORD fc; static ULONG_PTR fa; static LONG CALLBACK fveh(EXCEPTION_POINTERS *p) { if (p->ExceptionRecord->ExceptionCode == 0x80000001) { fx++; fc = p->ExceptionRecord->ExceptionCode; fa = p->ExceptionRecord->ExceptionInformation[1]; return EXCEPTION_CONTINUE_EXECUTION; } return EXCEPTION_CONTINUE_SEARCH; }
#ifdef _MSC_VER
#define NOIN __declspec(noinline)
#else
#define NOIN __attribute__((noinline))
#endif
static NOIN void deepen(int n) { volatile char b[4096]; b[0] = 1; b[4095] = 2; if (n) deepen(n - 1); b[1] = b[0]; }
static void prot(const char *n, char *p) { MEMORY_BASIC_INFORMATION b; memset(&b, 0, sizeof b); VirtualQuery(p, &b, sizeof b); SAY(" %s=%lX/%lX", n, b.State, b.State == MEM_COMMIT ? b.Protect : 0); }
static int fop; static void *home_; static int fdist;
static void fwork(void)
{
    NT_TIB *t = (NT_TIB *)NtCurrentTeb(); char here; char *lim0, *pg; DWORD old = 0, n = 0; BOOL r = 0; HANDLE h = NULL; WCHAR f[MAX_PATH]; if (fop != 5) deepen(12); lim0 = (char *)t->StackLimit; pg = (char *)((ULONG_PTR)&here & ~(ULONG_PTR)0xFFF) - 0x1000 * fdist; SAY("committed_below_the_page=%ld_pages", (long)((pg - lim0) / 4096)); prot("page_before", pg);
    if (fop == 2) { DWORD w; path_in(f, L"fib.bin"); h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 3, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "abcdefgh", 8, &w, NULL); SetFilePointer(h, 0, NULL, FILE_BEGIN); } fx = 0; if (fop != 5) { SAY(" VirtualProtect=%d", VirtualProtect(pg, 1, PAGE_READWRITE | PAGE_GUARD, &old)); } else pg = lim0 - 0x2000;
    if (fop == 0) (void)*(volatile char *)(pg + 100); if (fop == 1) *(volatile char *)(pg + 100) = 7; if (fop == 2) { SetLastError(0); r = ReadFile(h, pg + 100, 8, &n, NULL); SAY(" ReadFile=%d/%lu n=%lu", r, r ? 0 : GetLastError(), n); } if (fop == 3) deepen(fdist + 3); if (fop == 4) { (void)*(volatile char *)(pg + 100); (void)*(volatile char *)(pg + 200); } if (fop == 5) (void)*(volatile char *)(pg + 100);
    SAY(" exceptions=%ld", fx); if (fx) SAY("(%lX)", fc); { long d = (long)(((char *)t->StackLimit - pg) / 4096); SAY(" StackLimit_moved=%s StackLimit-page=%ld", (char *)t->StackLimit == lim0 ? "no" : "yes", d); } prot("page", pg); prot("page-1", pg - 0x1000); prot("page-2", pg - 0x2000); prot("page-3", pg - 0x3000); prot("page-4", pg - 0x4000); prot("page+1", pg + 0x1000);
    fx = 0; (void)*(volatile char *)(pg + 100); SAY(" again: exceptions=%ld", fx);
}
static VOID CALLBACK fmain(void *x) { (void)x; fwork(); SwitchToFiber(home_); } static DWORD WINAPI tmain(void *x) { (void)x; fwork(); return 0; }
static void grp_fiber(int arg)
{
    static const char *const wn[] = { "CreateFiber_40000", "CreateFiberEx_commit_20000_reserve_100000", "CreateFiber_0", "thread_turned_into_a_fiber", "a_thread" }, *const qn[] = { "read", "write", "ReadFile_into_it", "grow_through_it", "read_twice", "read_StackLimit-2000" }; int w, q, d; (void)arg;
    for (w = 0; w < 5; w++) for (q = 0; q < 6; q++) for (d = 3; d < 10; d += 5) { if (q == 5 && d != 3) continue; if (CASE("%s.%s.%d_pages_below", wn[w], qn[q], d)) { void *f; BEGIN(3000); fop = q; fdist = d; AddVectoredExceptionHandler(1, fveh); if (w == 4) { HANDLE t = CreateThread(NULL, 0, tmain, NULL, 0, NULL); WaitForSingleObject(t, 2500); } else { home_ = ConvertThreadToFiber(NULL); if (w == 3) fwork(); else { f = w == 0 ? CreateFiber(0x40000, fmain, NULL) : w == 1 ? CreateFiberEx(0x20000, 0x100000, 0, fmain, NULL) : CreateFiber(0, fmain, NULL); if (!f) SAY("CreateFiber/%lu", GetLastError()); else SwitchToFiber(f); } } END_ROW(); NEXT_PROCESS(); } }
}
static const Group groups[] = { { "fiber", grp_fiber, 0, 0, 15000 }, { "table", grp_rec, 0, 0, 30000 }, { "no_table", grp_rec, 1, 0, 30000 }, { "no_dep", grp_rec, 2, 0, 20000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)restart_rows; (void)beside; return frame_main(argc, argv, groups, 4, "q1440gpg28"); }
