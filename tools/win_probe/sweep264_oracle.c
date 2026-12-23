/*
 * sweep264_oracle.c - suite "q1440core4": questions 309, 311 and 312.
 *   teb    VirtualQuery and VirtualProtect of the pages around the TEB, offsets relative to NtCurrentTeb()
 *   out    the output handle (0xDEADBEEF before each call) of creates that fail: names taken, of another type, in a directory that is not
 *          there, access denied (an object, or the directory, whose DACL is empty), bad OBJECT_ATTRIBUTES
 *   phys   NtAllocateVirtualMemoryEx with MEM_PHYSICAL over a placeholder, a process for each case
 *   raise  NtRaiseException with a vectored handler that goes on: does the call come back, and which ContextFlags does the handler see (40h = XSTATE)?
 *          The context given to it has its instruction pointer in landing(), which writes the row
 * Question 310 (unload order) is answered by the group "unload" of sweep111_oracle.c. Frame and output: see q1440.h.
 */
#include "q1440.h"
static char o_[3000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
#define NOINL __declspec(noinline)
#define DEAD ((HANDLE)(ULONG_PTR)0xDEADBEEF)
typedef struct { USHORT n, m; WCHAR *b; } Str; typedef struct { ULONG len; HANDLE root; Str *name; ULONG at; void *sd, *q; } Oa;

/* ---- 309 ---- */
static volatile LONG r_n; static volatile DWORD r_flags; static CONTEXT *r_ctx; static volatile int r_same;
static LONG CALLBACK r_veh(EXCEPTION_POINTERS *e) { DWORD c = e->ExceptionRecord->ExceptionCode; if (c != 0xE0001440 && c != 0xC0000005) return EXCEPTION_CONTINUE_SEARCH; if (!r_n++) { r_flags = e->ContextRecord->ContextFlags; r_same = e->ContextRecord == r_ctx; } return c == 0xC0000005 ? EXCEPTION_CONTINUE_SEARCH : EXCEPTION_CONTINUE_EXECUTION; }
static void r_end(void) { SAY(" handler_calls=%ld ContextFlags_in_the_handler=%lX%s the_handler_got_the_same_CONTEXT=%d", r_n, r_flags, r_flags & 0x40 ? "(40h_set)" : "", r_same); put_row(); NEXT_PROCESS(); }
static NOINL void WINAPI landing(void) { SAY("went_on_where_the_context_says"); r_end(); }
#if defined _MSC_VER && defined _M_IX86
#pragma optimize("y", off)     /* RtlCaptureContext reads the caller's frame through ebp */
#endif
static NOINL void r_go(int how)
{
    static BYTE raw[16384 + 64]; BYTE other[65536] /* on the real stack: the code that writes the row probes against StackLimit */; BYTE *buf = (BYTE *)(((ULONG_PTR)raw + 63) & ~(ULONG_PTR)63); EXCEPTION_RECORD rec; LONG st; DWORD want, n = 16384; BYTE *top = (BYTE *)(((ULONG_PTR)other + sizeof other - 4096) & ~(ULONG_PTR)63); CONTEXT *c = (CONTEXT *)buf;
    PF(LONG, (WINAPI *raise))(EXCEPTION_RECORD *, CONTEXT *, BOOLEAN) = GET(g_nt, "NtRaiseException"); PF(void, (WINAPI *cap))(CONTEXT *) = GET(g_nt, "RtlCaptureContext"); PF(BOOL, (WINAPI *init))(void *, DWORD, CONTEXT **, DWORD *) = GET(g_k32, "InitializeContext"); memset(buf, how == 1 ? 0xCC : 0, 16384);
#ifdef _WIN64
    want = 0x100040;
#else
    want = 0x10040;
#endif
    if (how == 3) { BOOL ok = init(buf, CONTEXT_ALL | want, &c, &n); SAY("InitializeContext=%d ", ok); if (!ok) c = (CONTEXT *)buf; }
    r_ctx = c; cap(c); SAY("captured_flags=%lX ", c->ContextFlags); if (how) c->ContextFlags |= want; SAY("flags_given=%lX | ", c->ContextFlags);
#ifdef _WIN64
    c->Rip = (ULONG_PTR)landing; c->Rsp = (ULONG_PTR)top - 8;
#else
    c->Eip = (ULONG_PTR)landing; c->Esp = (ULONG_PTR)top - 4; c->Ebp = (ULONG_PTR)top;
#endif
    memset(&rec, 0, sizeof rec); rec.ExceptionCode = 0xE0001440; st = raise(&rec, c, TRUE); SAY("the_call_came_back_with=%08lX", st); r_end();
}
#if defined _MSC_VER && defined _M_IX86
#pragma optimize("", on)
#endif
static void grp_raise(int arg)
{
    static const char *const nm[] = { "NtRaiseException.flags_as_captured", "NtRaiseException.with_40h.CC_behind_the_CONTEXT", "NtRaiseException.with_40h.zeros_behind_the_CONTEXT", "NtRaiseException.with_40h.made_by_InitializeContext", "RaiseException", "access_violation" }; int i; (void)arg; AddVectoredExceptionHandler(1, r_veh);
    for (i = 0; i < 6; i++) if (CASE("%s", nm[i])) { o_[0] = 0; r_n = 0; if (i < 4) r_go(i); if (i == 4) { RaiseException(0xE0001440, 0, 0, NULL); SAY("the_call_came_back"); } else { TRY *(volatile int *)(ULONG_PTR)0x1440 = 1; CATCH } r_end(); }
}

/* ---- 311 ---- */
static void t_row(BYTE *t, const char *who)
{
    static const int at[] = { 0, 1, 2, 3, 16, -1, -2 }; int i;      /* pages below the TEB */
    for (i = 0; i < 7; i++) if (CASE("%s.VirtualQuery.teb%c%Xh", who, at[i] < 0 ? '+' : '-', abs(at[i]) * 0x1000)) { MEMORY_BASIC_INFORMATION m; SIZE_T n; memset(&m, 0, sizeof m); o_[0] = 0; n = VirtualQuery(t - at[i] * 0x1000, &m, sizeof m); SAY("result=%d BaseAddress=teb%+lld AllocationBase=", n != 0, (long long)((LONG_PTR)m.BaseAddress - (LONG_PTR)t)); if (m.AllocationBase) SAY("teb%+lld", (long long)((LONG_PTR)m.AllocationBase - (LONG_PTR)t)); else SAY("none"); SAY(" RegionSize=%llX State=%lX Protect=%lX AllocationProtect=%lX Type=%lX", (unsigned long long)m.RegionSize, m.State, m.Protect, m.AllocationProtect, m.Type); put_row(); }
    for (i = 0; i < 4; i++) if (CASE("%s.VirtualProtect(READWRITE).teb-%Xh", who, at[i] * 0x1000)) { DWORD old = 0x1440, e; BOOL ok; o_[0] = 0; SetLastError(0); ok = VirtualProtect(t - at[i] * 0x1000, 0x1000, PAGE_READWRITE, &old); e = GetLastError(); SAY("result=%d error=%lu old=%lX", ok, e, old); put_row(); }
}
static DWORD WINAPI t_thread(void *p) { (void)p; t_row((BYTE *)NtCurrentTeb(), "thread"); return 0; }
static void grp_teb(int arg) { HANDLE h; (void)arg; t_row((BYTE *)NtCurrentTeb(), "main_thread"); h = CreateThread(NULL, 0, t_thread, NULL, 0, NULL); WaitForSingleObject(h, 8000); }

/* ---- 312 ---- */
enum { EVENT, MUTANT, SEMA, TIMER, DIROBJ, LINK, SEC_P, SEC_F, KEYED, IOC, JOB, DBG, WCP, KINDS };
static const char *const kn[] = { "NtCreateEvent", "NtCreateMutant", "NtCreateSemaphore", "NtCreateTimer", "NtCreateDirectoryObject", "NtCreateSymbolicLinkObject", "NtCreateSection", "NtCreateSection(file)", "NtCreateKeyedEvent", "NtCreateIoCompletion", "NtCreateJobObject", "NtCreateDebugObject", "NtCreateWaitCompletionPacket" };
static HANDLE o_file;
static LONG make(int k, HANDLE *h, Oa *oa)
{
    void *f = GET(g_nt, k == SEC_F ? "NtCreateSection" : kn[k]); LARGE_INTEGER z; Str to; z.QuadPart = 0x1000; to.b = (WCHAR *)L"\\q264_nowhere"; to.n = to.m = 26; if (!f) return (LONG)0xDEADDEAD;
    switch (k) {
    case SEC_F: case SEC_P: return ((LONG(WINAPI *)(HANDLE *, DWORD, Oa *, LARGE_INTEGER *, ULONG, ULONG, HANDLE))f)(h, GENERIC_ALL, oa, k == SEC_F ? NULL : &z, PAGE_READONLY, SEC_COMMIT, k == SEC_F ? o_file : NULL);
    case EVENT: case SEMA: return ((LONG(WINAPI *)(HANDLE *, DWORD, Oa *, LONG, LONG))f)(h, GENERIC_ALL, oa, 0, 1);
    case MUTANT: case TIMER: case KEYED: case IOC: case DBG: return ((LONG(WINAPI *)(HANDLE *, DWORD, Oa *, ULONG))f)(h, GENERIC_ALL, oa, 0);
    case LINK: return ((LONG(WINAPI *)(HANDLE *, DWORD, Oa *, Str *))f)(h, GENERIC_ALL, oa, &to);
    default: return ((LONG(WINAPI *)(HANDLE *, DWORD, Oa *))f)(h, GENERIC_ALL, oa);
    }
}
static void grp_out(int arg)
{
    static const char *const cn[] = { "free_name", "name_exists", "name_exists.OPENIF", "name_of_another_type", "name_of_another_type.OPENIF", "directory_not_there", "denied.name_exists_with_an_empty_DACL", "denied.name_exists_with_an_empty_DACL.OPENIF", "denied.in_a_directory_with_an_empty_DACL", "no_backslash_in_front", "Length_0", "Length_too_long", "empty_name", "Attributes_80000000", "name_is_a_directory" };
    WCHAR f[MAX_PATH], base[80], nm[2][120]; DWORD sid = 0, w; int k, i; SECURITY_DESCRIPTOR sd; ACL acl; HMODULE kb = GetModuleHandleW(L"kernelbase.dll"); (void)arg; ProcessIdToSessionId(GetCurrentProcessId(), &sid); if (sid) _snwprintf(base, 80, L"\\Sessions\\%lu\\BaseNamedObjects", sid); else wcscpy(base, L"\\BaseNamedObjects");
    ((BOOL(WINAPI *)(void *, DWORD))GET(kb, "InitializeSecurityDescriptor"))(&sd, 1); ((BOOL(WINAPI *)(ACL *, DWORD, DWORD))GET(kb, "InitializeAcl"))(&acl, sizeof acl, 2); ((BOOL(WINAPI *)(void *, BOOL, ACL *, BOOL))GET(kb, "SetSecurityDescriptorDacl"))(&sd, TRUE, &acl, FALSE);
    o_file = CreateFileW(path_in(f, L"sec.bin"), GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE, 7, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(o_file, "0123456789", 10, &w, NULL);
    for (k = 0; k < KINDS; k++) for (i = 0; i < 15; i++) if (CASE("%s.%s", kn[k], cn[i])) {
        HANDLE h = DEAD, h1 = NULL; LONG st; Str s; Oa oa = { sizeof oa, NULL, NULL, 0x40, NULL, NULL }; WCHAR *n = nm[0]; const char *v; oa.name = &s; o_[0] = 0; _snwprintf(nm[0], 120, L"%ls\\q264_a_%d_%d", base, k, i); s.b = n; s.n = s.m = (USHORT)(wcslen(n) * 2);
        if (i == 6 || i == 7 || i == 8) oa.sd = &sd; if (i == 1 || i == 2 || i == 6 || i == 7) { st = make(k, &h1, &oa); SAY("the_first=%08lX ", st); } if (i == 3 || i == 4) { st = make(k == EVENT ? MUTANT : EVENT, &h1, &oa); SAY("the_other_object=%08lX ", st); } if (i == 8) { st = make(DIROBJ, &h1, &oa); SAY("the_directory=%08lX ", st); } oa.sd = NULL;
        if (i == 2 || i == 4 || i == 7) oa.at |= 0x80; if (i == 5 || i == 8) { _snwprintf(nm[1], 120, L"%ls\\x", nm[0]); n = nm[1]; } if (i == 9) n = L"q264_name"; if (i == 10) oa.len = 0; if (i == 11) oa.len += 8; if (i == 12) n = L""; if (i == 13) oa.at |= 0x80000000; if (i == 14) n = base; s.b = n; s.n = s.m = (USHORT)(wcslen(n) * 2);
        st = make(k, &h, &oa); v = h == DEAD ? "kept" : !h ? "zero" : st < 0 ? "something_else" : "a_handle"; SAY("status=%08lX handle=%s", st, v); if (st < 0 && h && h != DEAD) SAY("(%llX)", (unsigned long long)(ULONG_PTR)h); g_ret = st; g_exc = 0; ROWST("%s", o_); if (st >= 0 && h && h != DEAD) CloseHandle(h); if (h1) CloseHandle(h1);
    }
}
static void grp_phys(int arg)
{
    static const struct { const char *n; DWORD type; int over; } c[] = { { "RESERVE_REPLACE_PLACEHOLDER_PHYSICAL.over_a_placeholder", 0x2000 | 0x4000 | 0x400000, 1 }, { "RESERVE_REPLACE_PLACEHOLDER.over_a_placeholder", 0x2000 | 0x4000, 1 }, { "RESERVE_COMMIT_REPLACE_PLACEHOLDER_PHYSICAL.over_a_placeholder", 0x3000 | 0x4000 | 0x400000, 1 }, { "RESERVE_REPLACE_PLACEHOLDER_PHYSICAL.no_placeholder", 0x2000 | 0x4000 | 0x400000, 0 }, { "RESERVE_PHYSICAL.free_memory", 0x2000 | 0x400000, 0 }, { "RESERVE_RESERVE_PLACEHOLDER_PHYSICAL.free_memory", 0x2000 | 0x40000 | 0x400000, 0 } }; int i;
    typedef LONG(WINAPI *ax_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG, void *, ULONG); ax_t f = (ax_t)GET(g_nt, "NtAllocateVirtualMemoryEx"); (void)arg;
    for (i = 0; i < 6; i++) if (CASE("NtAllocateVirtualMemoryEx.%s", c[i].n)) { void *p = NULL, *q; SIZE_T z = 0x20000; LONG st; MEMORY_BASIC_INFORMATION m; o_[0] = 0; memset(&m, 0, sizeof m); if (c[i].over) { st = f(GetCurrentProcess(), &p, &z, 0x2000 | 0x40000, PAGE_NOACCESS, NULL, 0); SAY("placeholder=%08lX ", st); } q = p; z = 0x20000; st = f(GetCurrentProcess(), &q, &z, c[i].type, PAGE_READWRITE, NULL, 0); SAY("status=%08lX address=%s size=%llX", st, q == p ? "kept" : q ? "set" : "zero", (unsigned long long)z); if (q) { VirtualQuery(q, &m, sizeof m); SAY(" | VirtualQuery: State=%lX Protect=%lX AllocationProtect=%lX Type=%lX RegionSize=%llX", m.State, m.Protect, m.AllocationProtect, m.Type, (unsigned long long)m.RegionSize); } g_ret = st; g_exc = 0; ROWST("%s", o_); NEXT_PROCESS(); }
}
#ifndef Q264_PART     /* sweep272_oracle.c takes make() and the group raise */
static const Group groups[] = { { "teb", grp_teb, 0, 0, 10000 }, { "out", grp_out, 0, 0, 25000 }, { "phys", grp_phys, 0, 0, 10000 }, { "raise", grp_raise, 0, 0, 15000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440core4"); }
#endif
