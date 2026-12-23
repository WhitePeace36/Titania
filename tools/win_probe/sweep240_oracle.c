/*
 * sweep240_oracle.c - suite "q1440proc": a handler record without a handler, mitigation policies, heap calls that end the process.
 *   chain    x86: an exception while the first record at FS:[0] has handler 0 (or another useless one) and a good next record
 *   chain2   the same, and the good handler takes the exception: does the unwinding go past that record
 *   policy   SetProcessMitigationPolicy, every policy with several flags, in a normal program; what GetProcessMitigationPolicy says then
 *   child    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, one bit at a time: does the child start, what does it see
 *   heap     a second HeapFree and its like: return value or C0000374 (the row is then CRASH:C0000374)
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

/* ==== handler records ==== */
#if defined(_MSC_VER) ? defined(_M_IX86) : defined(__i386__)
static const char *const hn[] = { "handler_0", "handler_FFFFFFFF", "handler_on_the_stack", "handler_in_unmapped_memory", "handler_in_a_data_page", "handler_is_no_registered_function", "record_not_aligned" };
static const char *const en[] = { "RaiseException", "access_violation", "breakpoint" };
static int h_unwind;
static int WINAPI h_ours(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; ROWST("the_useless_handler_was_called"); NEXT_PROCESS(); return 1; }
static int h_filter(EXCEPTION_POINTERS *p) { g_ret = 0; if (h_unwind) return EXCEPTION_EXECUTE_HANDLER; ROWST("the_next_handler_is_called code=%08lX flags=%lX", p->ExceptionRecord->ExceptionCode, p->ExceptionRecord->ExceptionFlags); NEXT_PROCESS(); return 0; }
static LONG WINAPI h_top(EXCEPTION_POINTERS *p) { g_ret = 0; ROWST("only_the_filter_for_unhandled_exceptions_is_called code=%08lX flags=%lX", p->ExceptionRecord->ExceptionCode, p->ExceptionRecord->ExceptionFlags); NEXT_PROCESS(); return 1; }
static void h_raise(int e) { if (e == 0) RaiseException(0xE0001440, 0, 0, NULL); else if (e == 1) *(volatile int *)(ULONG_PTR)4 = 1; else DebugBreak(); }
#ifndef _MSC_VER
static int __cdecl h_next(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { EXCEPTION_POINTERS p; (void)f; (void)d; if (r->ExceptionFlags & 6) return 1; p.ExceptionRecord = r; p.ContextRecord = c; h_unwind = 0; h_filter(&p); return 1; }
#endif
static __declspec(noinline) void h_case(int h, int e)
{
    static DWORD data[4]; volatile DWORD room[8]; DWORD on_stack[4], old = 0, *rec, bad;
    memset(on_stack, 0xCC, sizeof on_stack); bad = h == 0 ? 0 : h == 1 ? 0xFFFFFFFF : h == 2 ? (DWORD)on_stack : h == 3 ? 0x10000 : h == 4 ? (DWORD)data : (DWORD)h_ours; if (h == 6) bad = 0; rec = (DWORD *)((BYTE *)room + (h == 6 ? 2 : 0));
#ifdef _MSC_VER
#pragma warning(disable: 4733)
    __try {
        __asm { mov eax, fs:[0] }
        __asm { mov old, eax }
        rec[0] = old; rec[1] = bad;
        __asm { mov eax, rec }
        __asm { mov fs:[0], eax }
        h_raise(e);
        __asm { mov eax, old }
        __asm { mov fs:[0], eax }
        g_ret = 1; ROWST("the_program_goes_on");
    } __except (h_filter(GetExceptionInformation())) { __asm { mov eax, fs:[0] } __asm { mov bad, eax } g_ret = 0; ROWST("the_next_handler_took_it FS_0_afterwards=%s", bad == old ? "as_before" : bad == (DWORD)rec ? "the_useless_record" : "another"); }
#else
    { volatile DWORD good[2]; __asm__ volatile("movl %%fs:0, %0" : "=r"(old)); good[0] = old; good[1] = (DWORD)h_next; rec[0] = (DWORD)good; rec[1] = bad; __asm__ volatile("movl %0, %%fs:0" :: "r"(rec) : "memory"); h_raise(e); __asm__ volatile("movl %0, %%fs:0" :: "r"(old) : "memory"); g_ret = 1; ROWST("the_program_goes_on"); }
#endif
}
static void grp_chain(int arg) { int h, e; h_unwind = arg; SetUnhandledExceptionFilter(h_top); for (h = 0; h < 7; h++) for (e = 0; e < 3; e++) if (CASE("%s.%s", hn[h], en[e])) { h_case(h, e); NEXT_PROCESS(); } }
#else
static void grp_chain(int arg) { (void)arg; if (CASE("all")) SKIPROW("x86_only"); }
#endif

/* ==== mitigation policies ==== */
typedef BOOL (WINAPI *setpol_t)(int, void *, SIZE_T); typedef BOOL (WINAPI *getpol_t)(HANDLE, int, void *, SIZE_T);
static setpol_t p_set; static getpol_t p_get;
static const char *const pn[] = { "DEP", "ASLR", "DynamicCode", "StrictHandleCheck", "SystemCallDisable", "OptionsMask", "ExtensionPointDisable", "ControlFlowGuard", "Signature", "FontDisable", "ImageLoad", "SystemCallFilter", "PayloadRestriction", "ChildProcess", "SideChannelIsolation", "UserShadowStack", "RedirectionTrust", "UserPointerAuth", "SEHOP", "ActivationContextTrust", "number_20", "number_99" };
static int p_id(int i) { return i == 21 ? 99 : i; }
static SIZE_T p_size(int i) { return i == 0 ? 8 : i == 5 ? 16 : 4; }
static void p_text(char *o, int i) { DWORD v[4]; DWORD e; memset(v, 0x55, sizeof v); SetLastError(0); if (p_get(GetCurrentProcess(), p_id(i), v, p_size(i))) { sprintf(o, "%lX", v[0]); if (i == 0) sprintf(o + strlen(o), "/%lX", v[1] & 0xFF); if (i == 5) sprintf(o + strlen(o), ",%lX,%lX,%lX", v[1], v[2], v[3]); } else { e = GetLastError(); sprintf(o, "error_%lu", e); } }
static void p_init(void) { p_set = (setpol_t)GET(g_k32, "SetProcessMitigationPolicy"); p_get = (getpol_t)GET(g_k32, "GetProcessMitigationPolicy"); }
static void grp_policy(int arg)
{
    static const DWORD fl[] = { 0, 1, 2, 4, 8, 0x10, 0x3, 0x80000000 }; int i, f, z; (void)arg; p_init();
    for (i = 0; i < 22; i++) if (CASE("get.%s", pn[i])) { char a[80]; p_text(a, i); g_ret = 0; g_err = SEED; ROW("%s", a); }
    for (i = 0; i < 20; i++) for (f = 0; f < 8; f++) { DWORD v[4] = { 0 }; char a[80], b[80]; if (i == 11 || i == 5) continue; if (!CASE("set.%s.flags_%lX", pn[i], fl[f])) continue; p_text(a, i); v[0] = fl[f]; CALL(p_set(p_id(i), v, p_size(i))); { LONGLONG r = g_ret; DWORD e = g_err; p_text(b, i); g_ret = r; g_err = e; } ROW("before=%s after=%s", a, b); NEXT_PROCESS(); }
    for (i = 0; i < 3; i++) for (z = 0; z < 3; z++) { static const int pi_[] = { 2, 3, 0 }; static const SIZE_T zs[] = { 0, 3, 12 }; DWORD v[4] = { 1 }; if (CASE("set.%s.length_%d", pn[pi_[i]], (int)zs[z])) { CALL(p_set(pi_[i], v, zs[z])); ROW("-"); NEXT_PROCESS(); } }
}
static int p_child(void) { char o[1600] = "", a[80]; DWORD n; int i; p_init(); for (i = 0; i < 20; i++) { p_text(a, i); if (strcmp(a, "0")) sprintf(o + strlen(o), " %s=%s", pn[i], a); } WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), o, (DWORD)strlen(o), &n, NULL); return 0; }
static void grp_child(int arg)
{
    static const struct { const char *n; int bit; } m[] = { { "nothing", -1 }, { "DEP_ENABLE", 0 }, { "DEP_ATL_THUNK", 1 }, { "SEHOP", 2 }, { "FORCE_RELOCATE_ALWAYS_ON", 8 }, { "FORCE_RELOCATE_OFF", 9 }, { "HEAP_TERMINATE_ON", 12 }, { "HEAP_TERMINATE_OFF", 13 }, { "BOTTOM_UP_ASLR_ON", 16 }, { "BOTTOM_UP_ASLR_OFF", 17 }, { "HIGH_ENTROPY_ON", 20 }, { "HIGH_ENTROPY_OFF", 21 }, { "STRICT_HANDLE_CHECKS", 24 }, { "WIN32K_DISABLE", 28 }, { "EXTENSION_POINT_DISABLE", 32 }, { "PROHIBIT_DYNAMIC_CODE", 36 }, { "CONTROL_FLOW_GUARD", 40 }, { "BLOCK_NON_MICROSOFT_BINARIES", 44 }, { "FONT_DISABLE", 48 }, { "IMAGE_LOAD_NO_REMOTE", 52 }, { "IMAGE_LOAD_NO_LOW_LABEL", 56 }, { "IMAGE_LOAD_PREFER_SYSTEM32", 60 }, { "undefined_bit_3", 3 }, { "undefined_bit_63", 63 } };
    typedef BOOL (WINAPI *init_t)(void *, DWORD, DWORD, SIZE_T *); typedef BOOL (WINAPI *upd_t)(void *, DWORD, DWORD_PTR, void *, SIZE_T, void *, SIZE_T *); init_t in_ = (init_t)GET(g_k32, "InitializeProcThreadAttributeList"); upd_t up = (upd_t)GET(g_k32, "UpdateProcThreadAttribute"); int k; (void)arg;
    for (k = 0; k < 24; k++) { BYTE room[400]; SIZE_T n = sizeof room; DWORD64 v = m[k].bit < 0 ? 0 : 1ull << m[k].bit; struct { STARTUPINFOW s; void *l; } si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE r, w; WCHAR cmd[MAX_PATH + 40]; char o[1700] = ""; DWORD code = 0, got = 0; BOOL u; DWORD ue; if (!CASE("%s", m[k].n)) continue;
        memset(&si, 0, sizeof si); si.s.cb = sizeof si; si.l = room; in_(room, 1, 0, &n); SetLastError(0); u = up(room, 0, 0x20007, &v, sizeof v, NULL, NULL); ue = GetLastError(); CreatePipe(&r, &w, &sa, 4096); SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0); si.s.dwFlags = STARTF_USESTDHANDLES; si.s.hStdOutput = w; _snwprintf(cmd, MAX_PATH + 40, L"\"%ls\" policies", g_exe[0]); if (!g_exe[0][0]) { GetModuleFileNameW(NULL, g_exe[0], MAX_PATH); _snwprintf(cmd, MAX_PATH + 40, L"\"%ls\" policies", g_exe[0]); }
        CALL(CreateProcessW(g_exe[0], cmd, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.s, &pi)); CloseHandle(w); if (g_ret == 1) { if (WaitForSingleObject(pi.hProcess, 5000)) TerminateProcess(pi.hProcess, 0xDEAD); GetExitCodeProcess(pi.hProcess, &code); ReadFile(r, o, sizeof o - 1, &got, NULL); o[got] = 0; CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } CloseHandle(r); ROW("UpdateProcThreadAttribute=%d/%lu exit_code=%lX the_child_sees%s", u, ue, code, got ? o : "_nothing"); }
}

/* ==== the heap ==== */
static void grp_heap(int arg)
{
    static const char *const cn[] = { "HeapFree_twice", "HeapFree_twice.another_block_between", "HeapFree_of_block+8", "HeapFree_of_block+16", "HeapFree_of_a_stack_address", "HeapFree_of_1000", "HeapSize_of_a_freed_block", "HeapReAlloc_of_a_freed_block", "HeapValidate_of_a_freed_block", "HeapFree_in_another_heap", "HeapFree.8_bytes_before_the_block_overwritten", "HeapFree.16_bytes_behind_the_block_overwritten", "HeapValidate.8_bytes_before_the_block_overwritten", "HeapDestroy_twice", "HeapAlloc_from_a_destroyed_heap", "HeapFree_with_a_bad_heap_handle", "LocalFree_twice", "GlobalFree_twice", "free_twice", "HeapFree_flags_FFFFFFFF_twice", "HeapReAlloc_of_block+16", "HeapSize_of_block+16" };
    static const char *const hs[] = { "process_heap", "own_heap", "own_heap.HeapEnableTerminationOnCorruption" }; static const SIZE_T sz[] = { 100, 0x100000 }; int h, z, k; (void)arg;
    for (h = 0; h < 3; h++) for (z = 0; z < 2; z++) for (k = 0; k < 22; k++) {
        HANDLE hp; BYTE *p, *q; volatile BYTE here[64]; if ((k >= 13 && k <= 15 && !h) || (k >= 16 && k <= 18 && h)) continue; if (!CASE("%s.%s.%s", hs[h], z ? "1_MB" : "100_bytes", cn[k])) continue;
        if (h == 2) HeapSetInformation(NULL, HeapEnableTerminationOnCorruption, NULL, 0); hp = h ? HeapCreate(0, 0, 0) : GetProcessHeap(); p = HeapAlloc(hp, 0, sz[z]); q = HeapAlloc(hp, 0, sz[z]); memset((void *)here, 0, sizeof here);
        switch (k) {
        case 0: case 19: HeapFree(hp, 0, p); CALL(HeapFree(hp, k == 19 ? 0xFFFFFFFF : 0, p)); break; case 1: HeapFree(hp, 0, p); HeapFree(hp, 0, q); CALL(HeapFree(hp, 0, p)); break; case 2: CALL(HeapFree(hp, 0, p + 8)); break; case 3: CALL(HeapFree(hp, 0, p + 16)); break;
        case 4: CALL(HeapFree(hp, 0, (void *)(((ULONG_PTR)here + 15) & ~(ULONG_PTR)15))); break; case 5: CALL(HeapFree(hp, 0, (void *)(ULONG_PTR)0x1000)); break; case 6: HeapFree(hp, 0, p); CALL(HeapSize(hp, 0, p)); break; case 7: HeapFree(hp, 0, p); PCALL(HeapReAlloc(hp, 0, p, 200)); if (g_ret) g_ret = 1; break; case 8: HeapFree(hp, 0, p); CALL(HeapValidate(hp, 0, p)); break;
        case 9: { HANDLE o = HeapCreate(0, 0, 0); CALL(HeapFree(o, 0, p)); break; } case 10: memset(p - 8, 0x41, 8); CALL(HeapFree(hp, 0, p)); break; case 11: memset(p + (z ? 0xFFFF0 : 100), 0x41, z ? 16 : 16 + 12); CALL(HeapFree(hp, 0, p)); break; case 12: memset(p - 8, 0x41, 8); CALL(HeapValidate(hp, 0, p)); break;
        case 13: HeapDestroy(hp); CALL(HeapDestroy(hp)); break; case 14: HeapDestroy(hp); PCALL(HeapAlloc(hp, 0, 16)); if (g_ret) g_ret = 1; break; case 15: CALL(HeapFree((HANDLE)(ULONG_PTR)0x1230000, 0, p)); break;
        case 16: { HLOCAL l = LocalAlloc(0, sz[z]); LocalFree(l); PCALL(LocalFree(l)); if (g_ret) g_ret = 1; break; } case 17: { HGLOBAL l = GlobalAlloc(0, sz[z]); GlobalFree(l); PCALL(GlobalFree(l)); if (g_ret) g_ret = 1; break; } case 18: { void *l = malloc(sz[z]); free(l); g_ret = 0; CALL((free(l), 1)); break; }
        case 20: PCALL(HeapReAlloc(hp, 0, p + 16, 200)); if (g_ret) g_ret = 1; break; case 21: CALL(HeapSize(hp, 0, p + 16)); break; }
        ROW("the_program_goes_on"); NEXT_PROCESS();
    }
}
static const Group groups[] = { { "chain", grp_chain, 0, 0, 12000 }, { "chain2", grp_chain, 1, 0, 12000 }, { "policy", grp_policy, 0, 0, 25000 }, { "child", grp_child, 0, 0, 12000 }, { "heap", grp_heap, 0, 0, 25000 } };
int main(int argc, char **argv) { g_k32 = GetModuleHandleW(L"kernel32.dll"); if (argc == 2 && !strcmp(argv[1], "policies")) return p_child(); (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440proc"); }
