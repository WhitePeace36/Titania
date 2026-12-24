/* Program memory and callbacks of a program, second part (the first: test_locked_reads_1440.c).
 *
 * locked  a buffer goes away between the runtime's check and its use, which was made under a lock: that ended the process.
 *         No second thread and no luck: a data breakpoint reports the n-th access to the buffer, and its handler takes the page
 *         away there; n goes from the first access to the last. Each call answers with an error or raises the access
 *         violation in the program, and the same function works afterwards (no lock is left behind). Where the check is made under
 *         the lock too, no breakpoint is reported between the two: there a second thread takes the page away and gives it back.
 * ended   a callback that ends its own thread: what waits for the callback returns, the other callbacks still come.
 * exit    ExitProcess while another thread is in a callback: what the exit handlers call does not wait for that thread.
 * net     (sh tests/net_changes.sh) the address monitor goes on after a callback ended its thread; the connectivity hint is
 *         that of the network that is there.
 * successor  the thread that goes on for one that a callback ended can be suspended, terminated and stopped by ExitProcess.
 * answers null pointers of rtworkq, NtTraceControl's queries (Windows 11 26100: win-26100-q1440), origins of the loopback's
 *         address, GetFlVirtualInterfaceTable's arguments.
 *
 *   test_locked_reads_2_1440.exe locked|ended|exit|successor|answers [case]     net DIRECTORY */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#define __WINESRC__   /* rtworkq.h in C */
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <evntrace.h>
#include <evntprov.h>
#include <evntcons.h>
#include <rtworkq.h>
#include <shlobj.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); g_fails++; if (g_fails <= 40) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", e_); fflush(stdout); } } } while (0)
#define LIMIT 3000   /* ms: far more than any of these calls takes, less than the runtime's own limit for ExitProcess */
static void *fn(const char *dll, const char *name)
{
    void *p = (void *)GetProcAddress(LoadLibraryA(dll), name);
    CHECK(p, "%s!%s", dll, name);
    return p;
}

/* ================================================================== locked */
static struct { BYTE *at; int left, hits; } w;
static jmp_buf back; static volatile LONG armed; static DWORD main_thread;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    DWORD c = e->ExceptionRecord->ExceptionCode, old;
    if (GetCurrentThreadId() != main_thread) return EXCEPTION_CONTINUE_SEARCH;
    if (c == EXCEPTION_SINGLE_STEP && w.at) {
        w.hits++;
        if (!w.left--) VirtualProtect(w.at, 1, PAGE_NOACCESS, &old);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (c == EXCEPTION_ACCESS_VIOLATION && armed) { armed = 0; longjmp(back, 1); }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void breakpoint(BYTE *at, int n)   /* at NULL: none */
{
    CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    w.at = at; w.left = n; w.hits = 0;
    c.Dr0 = (ULONG_PTR)at;
    if (at) c.Dr7 = 1 | 3 << 16 | 3 << 18;   /* 4 bytes, reads and writes */
    CHECK(SetThreadContext(GetCurrentThread(), &c), "SetThreadContext");
}

static int turn;   /* grows with every call */
static const WCHAR *turn_name(const WCHAR *what)
{
    static WCHAR s[64];
    wsprintfW(s, L"%s%lu_%d", what, GetCurrentProcessId(), turn);
    return s;
}
static const GUID guid_a = { 0x1a2b3c4d, 0x1440, 0x4001, { 1, 2, 3, 4, 5, 6, 7, 8 } };

/* --- advapi32 */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US;
typedef struct { US Name, Flat; void *Sid; ULONG Direction, Type, Attributes; } TDX;
typedef struct { US Name; void *Sid; } TDB;
static HANDLE policy; static const WCHAR *td_name = L"locked1440.example"; static BYTE td_sid[24];
static US us(const WCHAR *s) { US u = { (USHORT)(2 * wcslen(s)), (USHORT)(2 * wcslen(s) + 2), (WCHAR *)s }; return u; }
static BYTE *domain_sid(DWORD n)
{
    static BYTE s[24];
    const DWORD v[4] = { 21, 1440, 7, n };
    memset(s, 0, sizeof s); s[0] = 1; s[1] = 4; s[7] = 5; memcpy(s + 8, v, sizeof v);
    return s;
}
static LONG td_make(const WCHAR *name, DWORD n, HANDLE *out)
{
    LONG (WINAPI *make)(HANDLE, TDX *, void *, DWORD, HANDLE *) = fn("advapi32.dll", "LsaCreateTrustedDomainEx");
    TDX x = { us(name), us(name), domain_sid(n), 1, 2, 0 };
    BYTE auth[64] = { 0 };
    return make(policy, &x, auth, 0xF007F, out);
}
static void lsa(void)
{
    if (policy) return;
    BYTE attr[48] = { 0 }; HANDLE h = NULL;
    LONG (WINAPI *open)(void *, void *, DWORD, HANDLE *) = fn("advapi32.dll", "LsaOpenPolicy");
    CHECK(!open(NULL, attr, 0xF0FFF, &policy), "LsaOpenPolicy");
    memcpy(td_sid, domain_sid(1), 24);
    CHECK(!td_make(td_name, 1, &h), "LsaCreateTrustedDomainEx");
}
static LONG td_set(int cls, void *b)
{
    LONG (WINAPI *set)(HANDLE, void *, int, void *) = fn("advapi32.dll", "LsaSetTrustedDomainInformation");
    return set(policy, td_sid, cls, b);
}
static LONG c_td3(void *b) { return td_set(3, b); }
static LONG c_td13(void *b) { return td_set(13, b); }
static void f_td6(void *b) { TDX x = { us(td_name), us(td_name), td_sid, 1, 2, 0 }; memcpy(b, &x, sizeof x); }
static LONG c_td6(void *b)
{
    LONG (WINAPI *set)(HANDLE, US *, int, void *) = fn("advapi32.dll", "LsaSetTrustedDomainInfoByName");
    US n = us(td_name);
    return set(policy, &n, 6, b);
}
static LONG c_td_create(void *b) { return td_make(turn_name(L"td"), 100 + turn, (HANDLE *)b); }
static LONG c_td_create1(void *b)
{
    LONG (WINAPI *make)(HANDLE, TDB *, DWORD, HANDLE *) = fn("advapi32.dll", "LsaCreateTrustedDomain");
    TDB x = { us(turn_name(L"tb")), domain_sid(1000 + turn) };
    return make(policy, &x, 0xF007F, (HANDLE *)b);
}
static LONG c_td_open(void *b)
{
    LONG (WINAPI *open)(HANDLE, void *, DWORD, HANDLE *) = fn("advapi32.dll", "LsaOpenTrustedDomain");
    return open(policy, td_sid, 1, (HANDLE *)b);
}
static LONG c_td_open_name(void *b)
{
    LONG (WINAPI *open)(HANDLE, US *, DWORD, HANDLE *) = fn("advapi32.dll", "LsaOpenTrustedDomainByName");
    US n = us(td_name);
    return open(policy, &n, 1, (HANDLE *)b);
}
static const GUID audit_sub = { 0x0CCE9215, 0x69AE, 0x11D9, { 0xBE, 0xD3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30 } };   /* Logon */
static LONG c_audit_in(void *b)
{
    BOOLEAN (WINAPI *q)(const GUID *, ULONG, void **) = fn("advapi32.dll", "AuditQuerySystemPolicy");
    void *out = NULL;
    return q(b, 1, &out) ? 0 : (LONG)GetLastError();
}
static LONG c_audit_out(void *b)
{
    BOOLEAN (WINAPI *q)(const GUID *, ULONG, void **) = fn("advapi32.dll", "AuditQuerySystemPolicy");
    return q(&audit_sub, 1, b) ? 0 : (LONG)GetLastError();
}
static LONG c_safer(void *b)
{
    BOOL (WINAPI *make)(DWORD, DWORD, DWORD, void **, void *) = fn("advapi32.dll", "SaferCreateLevel");
    return make(2, 0x40000, 1, b, NULL) ? 0 : (LONG)GetLastError();
}
static LONG safer_info(void *buf, DWORD n, DWORD *need)
{
    static void *level;
    BOOL (WINAPI *make)(DWORD, DWORD, DWORD, void **, void *) = fn("advapi32.dll", "SaferCreateLevel");
    BOOL (WINAPI *get)(void *, DWORD, void *, DWORD, DWORD *) = fn("advapi32.dll", "SaferGetLevelInformation");
    if (!level) CHECK(make(2, 0x40000, 1, &level, NULL), "SaferCreateLevel");
    return get(level, 1, buf, n, need) ? 0 : (LONG)GetLastError();
}
static LONG c_safer_info(void *b) { DWORD need; return safer_info(b, 4, &need); }
static LONG c_safer_need(void *b) { DWORD v; return safer_info(&v, 4, b); }

/* --- event tracing */
typedef struct { EVENT_TRACE_PROPERTIES p; WCHAR name[128]; } PROPS;
static TRACEHANDLE session; static WCHAR session_name[64];
static void f_props(void *b)
{
    PROPS *p = b;
    memset(p, 0, sizeof *p);
    p->p.Wnode.BufferSize = sizeof *p; p->p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE; p->p.LoggerNameOffset = offsetof(PROPS, name);
}
static void etw(void)
{
    static PROPS p;
    if (session) return;
    wsprintfW(session_name, L"Locked1440_%lu", GetCurrentProcessId());
    f_props(&p);
    CHECK(!StartTraceW(&session, session_name, &p.p), "StartTraceW");
}
static LONG c_start(void *b)
{
    static PROPS p; TRACEHANDLE h = 0;
    LONG r = StartTraceW(&h, turn_name(L"S1440_"), b);
    if (h) { f_props(&p); ControlTraceW(h, NULL, &p.p, EVENT_TRACE_CONTROL_STOP); }
    return r;
}
static LONG c_query(void *b) { return ControlTraceW(session, NULL, b, EVENT_TRACE_CONTROL_QUERY); }
static LONG c_all_one(void *b) { EVENT_TRACE_PROPERTIES *l[1] = { b }; ULONG n; return QueryAllTracesW(l, 1, &n) == ERROR_MORE_DATA ? 0 : 1; }
static PROPS all_room; 
static void f_all(void *b) { f_props(&all_room); *(void **)b = &all_room; }
static LONG c_all_list(void *b) { ULONG n; return QueryAllTracesW(b, 1, &n) == ERROR_MORE_DATA ? 0 : 1; }
static LONG c_all_count(void *b) { EVENT_TRACE_PROPERTIES *l[1] = { &all_room.p }; f_props(&all_room); return QueryAllTracesW(l, 1, b) == ERROR_MORE_DATA ? 0 : 1; }
static LONG c_register(void *b) { LONG r = EventRegister(&guid_a, NULL, NULL, b); return r; }
static void f_open(void *b)
{
    EVENT_TRACE_LOGFILEW *l = b;
    memset(l, 0, sizeof *l);
    l->LoggerName = session_name; l->ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
}
static LONG c_open(void *b)
{
    TRACEHANDLE h = OpenTraceW(b);
    if (h == INVALID_PROCESSTRACE_HANDLE) return 1;
    CloseTrace(h);
    return 0;
}
static REGHANDLE reg_a;
static void listed(void) { if (!reg_a) CHECK(!EventRegister(&guid_a, NULL, NULL, &reg_a), "EventRegister"); }
static LONG c_guids_out(void *b) { ULONG n; return EnumerateTraceGuidsEx(TraceGuidQueryList, NULL, 0, b, 3000, &n); }
static LONG c_guids_need(void *b) { static BYTE out[60000]; return EnumerateTraceGuidsEx(TraceGuidQueryList, NULL, 0, out, sizeof out, b); }
static void f_guid(void *b) { memcpy(b, &guid_a, 16); }
static LONG c_guid_in(void *b) { static BYTE out[4096]; ULONG n; return EnumerateTraceGuidsEx(TraceGuidQueryInfo, b, 16, out, sizeof out, &n); }
static LONG c_guid_out(void *b) { GUID g = guid_a; ULONG n; return EnumerateTraceGuidsEx(TraceGuidQueryInfo, &g, 16, b, 2048, &n); }
static LONG trace_info(int cls, void *b, ULONG n, ULONG *need)
{
    ULONG (WINAPI *q)(TRACEHANDLE, int, void *, ULONG, ULONG *) = fn("advapi32.dll", "TraceQueryInformation");
    return q(session, cls, b, n, need);
}
static LONG c_flags(void *b) { ULONG n; return trace_info(4, b, 32, &n); }
static LONG c_version(void *b) { ULONG n; return trace_info(23, b, 4, &n); }
static LONG (WINAPI *trace_control)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
static LONG nt_query(void *out, ULONG *n)
{
    static PROPS in;
    if (!trace_control) trace_control = fn("ntdll.dll", "NtTraceControl");
    f_props(&in); in.p.Wnode.HistoricalContext = session;
    return trace_control(3, &in, sizeof in, out, sizeof(PROPS), n);
}
static LONG c_nt_out(void *b) { ULONG n; return nt_query(b, &n); }
static LONG c_nt_need(void *b) { static PROPS out; f_props(&out); return nt_query(&out, b); }

/* --- iphlpapi */
static LONG c_teredo(void *b)
{
    DWORD (WINAPI *set)(USHORT) = fn("iphlpapi.dll", "InternalSetTeredoPort");
    DWORD (WINAPI *get)(void *) = fn("iphlpapi.dll", "GetTeredoPort");
    set(3544);
    return get(b);
}
static USHORT port_of(int n) { return htons((USHORT)(40000 + 4 * n)); }
static LONG c_port(void *b)
{
    ULONG (WINAPI *make)(USHORT, USHORT, void *) = fn("iphlpapi.dll", "CreatePersistentTcpPortReservation");
    return make(port_of(turn), 2, b);
}
static LONG c_port_find(void *b)
{
    static ULONG64 t;
    ULONG (WINAPI *make)(USHORT, USHORT, void *) = fn("iphlpapi.dll", "CreatePersistentTcpPortReservation");
    ULONG (WINAPI *find)(USHORT, USHORT, void *) = fn("iphlpapi.dll", "LookupPersistentTcpPortReservation");
    if (!t) CHECK(!make(htons(39000), 2, &t), "CreatePersistentTcpPortReservation");
    return find(htons(39000), 2, b);
}
static LONG c_pf_log(void *b)
{
    static BYTE log[64];
    DWORD (WINAPI *set)(void *, DWORD, DWORD, DWORD, void *, void *, void *) = fn("iphlpapi.dll", sizeof(void *) == 8 ? "PfSetLogBuffer" : "_PfSetLogBuffer@28");
    return set(log, sizeof log, 0, 0, b, NULL, NULL);
}
static LONG c_comp_id(void *b) { DWORD id; DWORD (WINAPI *f)(void *, DWORD *) = fn("iphlpapi.dll", "ConvertCompartmentGuidToId"); return f(b, &id); }
static void compartment(void)   /* one more than the primary one: the list is searched */
{
    static BYTE row[64]; static BOOL made;
    DWORD (WINAPI *make)(void *) = fn("iphlpapi.dll", "CreateCompartment");
    if (made) return;
    memcpy(row, &audit_sub, 16);
    made = !make(row);
    CHECK(made, "CreateCompartment");
}
static LONG c_stamp(void *b)
{
    DWORD (WINAPI *f)(void *, void *, void *) = fn("iphlpapi.dll", "RegisterInterfaceTimestampConfigChange");
    return f((void *)c_stamp, NULL, b);
}
static LONG c_comp_note(void *b)
{
    DWORD (WINAPI *f)(void *, void *, BOOLEAN, void *) = fn("iphlpapi.dll", "NotifyCompartmentChange");
    return f((void *)c_comp_note, NULL, FALSE, b);
}
static LONG c_dns(void *b) { DWORD (WINAPI *set)(void *) = fn("iphlpapi.dll", "SetDnsSettings"); return set((BYTE *)b + 64); }
static void f_dns(void *b) { ((WCHAR *)b)[0] = 'x'; memcpy((BYTE *)b + 64 + 16 + 2 * sizeof(void *), &b, sizeof b); }   /* the settings lie behind their search list, which is read last */
static void f_vif(void *b) { memset(b, 0, 64); *(ULONG64 *)b = 1440; }
static LONG c_vif(void *b)
{
    static BYTE row[64];
    DWORD (WINAPI *make)(void *) = fn("iphlpapi.dll", "CreateFlVirtualInterface"), (WINAPI *get)(void *) = fn("iphlpapi.dll", "GetFlVirtualInterface");
    f_vif(row); CHECK(!make(row), "CreateFlVirtualInterface");
    return get(b);
}

static IShellLinkDataList *lnk;
static DWORD lnk_block[4] = { sizeof lnk_block, 0xA0001440, 1, 2 };
static void f_link(void *b) { memcpy(b, lnk_block, sizeof lnk_block); }
static void link_list(void)
{
    if (lnk) return;
    CoInitialize(NULL);
    CHECK(!CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkDataList, (void **)&lnk) && !IShellLinkDataList_AddDataBlock(lnk, lnk_block), "IShellLinkDataList");
}
static LONG c_link_add(void *b) { return IShellLinkDataList_AddDataBlock(lnk, b); }
static LONG c_link_copy(void *b) { return IShellLinkDataList_CopyDataBlock(lnk, 0xA0001440, b); }
static LONG c_link_flags(void *b) { return IShellLinkDataList_GetFlags(lnk, b); }
static void none(void) {}
static const struct { const char *name; void (*before)(void); void (*fill)(void *); LONG (*call)(void *); } locked[] = {
    { "LsaSetTrustedDomainInformation, posix offset", lsa, NULL, c_td3 }, { "LsaSetTrustedDomainInformation, encryption types", lsa, NULL, c_td13 },
    { "LsaSetTrustedDomainInfoByName", lsa, f_td6, c_td6 }, { "LsaCreateTrustedDomainEx, handle", lsa, NULL, c_td_create },
    { "LsaCreateTrustedDomain, handle", lsa, NULL, c_td_create1 }, { "LsaOpenTrustedDomain, handle", lsa, NULL, c_td_open },
    { "LsaOpenTrustedDomainByName, handle", lsa, NULL, c_td_open_name }, { "AuditQuerySystemPolicy, GUIDs", none, f_guid, c_audit_in },
    { "AuditQuerySystemPolicy, result", none, NULL, c_audit_out }, { "SaferCreateLevel, handle", none, NULL, c_safer },
    { "SaferGetLevelInformation, buffer", none, NULL, c_safer_info }, { "SaferGetLevelInformation, size", none, NULL, c_safer_need },
    { "StartTrace, properties", etw, f_props, c_start }, { "ControlTrace, properties", etw, f_props, c_query },
    { "QueryAllTraces, properties", etw, f_props, c_all_one }, { "QueryAllTraces, list", etw, f_all, c_all_list },
    { "QueryAllTraces, count", etw, NULL, c_all_count }, { "EventRegister, handle", none, NULL, c_register },
    { "OpenTrace, log file", etw, f_open, c_open }, { "EnumerateTraceGuidsEx, list", listed, NULL, c_guids_out },
    { "EnumerateTraceGuidsEx, size", listed, NULL, c_guids_need }, { "EnumerateTraceGuidsEx, GUID", listed, f_guid, c_guid_in },
    { "EnumerateTraceGuidsEx, one provider", listed, NULL, c_guid_out }, { "TraceQueryInformation, flags", etw, NULL, c_flags },
    { "TraceQueryInformation, version", etw, NULL, c_version }, { "NtTraceControl, output", etw, f_props, c_nt_out },
    { "NtTraceControl, size", etw, NULL, c_nt_need },
    { "GetTeredoPort", none, NULL, c_teredo },
    { "CreatePersistentTcpPortReservation", none, NULL, c_port }, { "LookupPersistentTcpPortReservation", none, NULL, c_port_find },
    { "PfSetLogBuffer", none, NULL, c_pf_log }, { "ConvertCompartmentGuidToId", compartment, f_guid, c_comp_id },
    { "RegisterInterfaceTimestampConfigChange", none, NULL, c_stamp }, { "NotifyCompartmentChange", none, NULL, c_comp_note },
    { "GetFlVirtualInterface", none, f_vif, c_vif }, { "SetDnsSettings", none, f_dns, c_dns },
    { "IShellLinkDataList::AddDataBlock", link_list, f_link, c_link_add }, { "IShellLinkDataList::CopyDataBlock", link_list, NULL, c_link_copy },
    { "IShellLinkDataList::GetFlags", link_list, NULL, c_link_flags },
};
static volatile LONG racing, flips;
static DWORD WINAPI racer(void *page)
{
    DWORD old;
    while (racing) { VirtualProtect(page, 0x1000, PAGE_NOACCESS, &old); VirtualProtect(page, 0x1000, PAGE_READWRITE, &old); flips++; }
    return 0;
}
static void part_locked(const char *one)
{
    BYTE *page = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (int i = 0; i < (int)(sizeof locked / sizeof *locked); i++) {
        if (one && atoi(one) != i) continue;
        locked[i].before();
        volatile int n = -1, hits = 1, lost = 0; DWORD old;   /* n -1: nothing happens to the page; the accesses are counted */
        for (; n < hits && n < 64; n++, turn++) {
            memset(page, 0, 0x1000);
            if (locked[i].fill) locked[i].fill(page);
            breakpoint(page, n);
            LONG r = 1;
            if (!setjmp(back)) { armed = 1; r = locked[i].call(page); }
            armed = 0;
            if (n < 0) hits = w.hits;
            breakpoint(NULL, 0);
            if (n < 0) CHECK(!r, "%s: %08lx", locked[i].name, r);
            else if (r) lost++;
            VirtualProtect(page, 0x1000, PAGE_READWRITE, &old);
        }
        if (!hits || locked[i].call == c_start || locked[i].call == c_query || locked[i].call == c_comp_id) {
            racing = 1; flips = 0;
            HANDLE t = CreateThread(NULL, 0, racer, page, 0, NULL);
            while (!flips) Sleep(0);   /* 20000 short calls were over before the thread ran */
            for (volatile int k = 0; k < 20000; k++)
                if (!setjmp(back)) { armed = 1; if (locked[i].call(page)) lost++; }
            armed = racing = 0;
            WaitForSingleObject(t, INFINITE); CloseHandle(t);
        }
        CHECK(lost, "%s: accessed %d times, failed %d times", locked[i].name, hits, lost);
        memset(page, 0, 0x1000);
        if (locked[i].fill) locked[i].fill(page);
        LONG r = locked[i].call(page);
        turn++;
        CHECK(!r, "%s afterwards: %08lx", locked[i].name, r);
    }
}

/* ================================================================== ended, exit */
static HANDLE came, sleeping; static volatile LONG calls; static int stay;   /* stay: the first callback sleeps, it does not end its thread */
static void callback(void)
{
    if (InterlockedIncrement(&calls) != 1) { SetEvent(came); return; }
    SetEvent(sleeping);
    if (stay) Sleep(INFINITE);
    ExitThread(1440);
}
static void in_time(const char *what, LPTHREAD_START_ROUTINE f, void *arg)
{
    HANDLE t = CreateThread(NULL, 0, f, arg, 0, NULL);
    if (WaitForSingleObject(t, LIMIT) == WAIT_OBJECT_0) { CloseHandle(t); return; }
    printf("FAIL: %s waits for ever\n", what); fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 1);
}
static void second(const char *what) { CHECK(WaitForSingleObject(came, LIMIT) == WAIT_OBJECT_0, "%s: no callback after the one that ended its thread", what); }

/* --- event tracing: the enable callback */
static REGHANDLE reg_e; static const GUID guid_e = { 0x1a2b3c4d, 0x1440, 0x4002, { 1, 2, 3, 4, 5, 6, 7, 8 } };
static void NTAPI enabled(LPCGUID s, ULONG control, UCHAR level, ULONGLONG any, ULONGLONG all, PEVENT_FILTER_DESCRIPTOR f, PVOID ctx)
{ (void)s; (void)control; (void)level; (void)any; (void)all; (void)f; (void)ctx; callback(); }
static DWORD WINAPI etw_enable(void *p) { (void)p; EnableTraceEx2(session, &guid_e, EVENT_CONTROL_CODE_ENABLE_PROVIDER, 4, 0, 0, 0, NULL); return 0; }
static DWORD WINAPI etw_begin(void *p) { (void)p; etw(); CHECK(!EventRegister(&guid_e, enabled, NULL, &reg_e), "EventRegister"); CloseHandle(CreateThread(NULL, 0, etw_enable, NULL, 0, NULL)); return 0; }
static DWORD WINAPI etw_end(void *p) { (void)p; EventUnregister(reg_e); return 0; }

/* --- rtworkq */
static HRESULT (WINAPI *q_startup)(void), (WINAPI *q_shutdown)(void), (WINAPI *q_make)(int, DWORD *), (WINAPI *q_serial)(DWORD, DWORD *),
    (WINAPI *q_put)(DWORD, LONG, IRtwqAsyncResult *), (WINAPI *q_result)(IUnknown *, IRtwqAsyncCallback *, IUnknown *, IRtwqAsyncResult **),
    (WINAPI *q_periodic)(void *, IUnknown *, DWORD *);
static HRESULT WINAPI cb_qi(IRtwqAsyncCallback *t, REFIID iid, void **out) { (void)iid; *out = t; return S_OK; }
static ULONG WINAPI cb_ref(IRtwqAsyncCallback *t) { (void)t; return 2; }
static HRESULT WINAPI cb_params(IRtwqAsyncCallback *t, DWORD *f, DWORD *q) { (void)t; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI cb_invoke(IRtwqAsyncCallback *t, IRtwqAsyncResult *r) { (void)t; (void)r; callback(); return S_OK; }
static IRtwqAsyncCallbackVtbl cb_vtbl = { cb_qi, cb_ref, cb_ref, cb_params, cb_invoke };
static IRtwqAsyncCallback queue_cb = { &cb_vtbl };
static void rtwq(void)
{
    q_startup = fn("rtworkq.dll", "RtwqStartup"); q_shutdown = fn("rtworkq.dll", "RtwqShutdown"); q_make = fn("rtworkq.dll", "RtwqAllocateWorkQueue");
    q_serial = fn("rtworkq.dll", "RtwqAllocateSerialWorkQueue"); q_put = fn("rtworkq.dll", "RtwqPutWorkItem");
    q_result = fn("rtworkq.dll", "RtwqCreateAsyncResult"); q_periodic = fn("rtworkq.dll", "RtwqAddPeriodicCallback");
    CHECK(q_startup() == S_OK, "RtwqStartup");
}
static DWORD WINAPI queue_begin(void *type)   /* 0 standard, 1 window, 2 multithreaded, 3 serial on a system queue, 4 serial on a standard queue */
{
    DWORD t = (DWORD)(ULONG_PTR)type, q = 0;
    rtwq();
    if (t < 3) CHECK(q_make((int)t, &q) == S_OK, "RtwqAllocateWorkQueue");
    else {
        DWORD to = 1;
        if (t == 4) CHECK(q_make(0, &to) == S_OK, "RtwqAllocateWorkQueue");
        CHECK(q_serial(to, &q) == S_OK, "RtwqAllocateSerialWorkQueue");
    }
    for (int i = 0; i < 2; i++) {
        IRtwqAsyncResult *r = NULL;
        CHECK(q_result(NULL, &queue_cb, NULL, &r) == S_OK && q_put(q, 0, r) == S_OK, "RtwqPutWorkItem");
        if (r) IRtwqAsyncResult_Release(r);
    }
    return 0;
}
static void CALLBACK periodic(IUnknown *ctx) { (void)ctx; callback(); }
static DWORD WINAPI periodic_begin(void *p) { DWORD k; (void)p; rtwq(); CHECK(q_periodic((void *)periodic, NULL, &k) == S_OK, "RtwqAddPeriodicCallback"); return 0; }
static DWORD WINAPI queue_end(void *p) { (void)p; q_shutdown(); return 0; }

/* --- the foreground state of ntdll's notifications: a subscription that knows an old change is called at once */
static LONG (WINAPI *wnf_sub)(void **, ULONG64, ULONG, void *, void *, const void *, ULONG, ULONG), (WINAPI *wnf_unsub)(void *);
static void *subscription;
static LONG WINAPI wnf_cb(ULONG64 state, ULONG stamp, const void *type, void *ctx, const void *b, ULONG n) { (void)state; (void)stamp; (void)type; (void)ctx; (void)b; (void)n; callback(); return 0; }
static LONG wnf_add(void **s) { return wnf_sub(s, 0x0D83063EA3BC7875ull, 12345, (void *)wnf_cb, NULL, NULL, 0, 0); }
static DWORD WINAPI wnf_begin(void *p)
{
    (void)p;
    wnf_sub = fn("ntdll.dll", "RtlSubscribeWnfStateChangeNotification"); wnf_unsub = fn("ntdll.dll", "RtlUnsubscribeWnfNotificationWaitForCompletion");
    CHECK(!wnf_add(&subscription), "RtlSubscribeWnfStateChangeNotification");
    return 0;
}
static DWORD WINAPI wnf_more(void *p) { static void *s; (void)p; CHECK(!wnf_add(&s), "a second subscription"); return 0; }
static DWORD WINAPI wnf_end(void *p) { (void)p; wnf_unsub(subscription); return 0; }

/* --- iphlpapi: the initial notification comes on the thread that subscribes */
static HANDLE note;
static void WINAPI addr_cb(void *ctx, MIB_UNICASTIPADDRESS_ROW *r, MIB_NOTIFICATION_TYPE t) { (void)ctx; (void)r; (void)t; callback(); }
static DWORD WINAPI ip_subscribe(void *p) { (void)p; NotifyUnicastIpAddressChange(AF_UNSPEC, addr_cb, NULL, TRUE, &note); return 0; }
static DWORD WINAPI ip_begin(void *p) { (void)p; CloseHandle(CreateThread(NULL, 0, ip_subscribe, NULL, 0, NULL)); return 0; }
static DWORD WINAPI ip_end(void *p) { (void)p; CancelMibChangeNotify2(note); return 0; }

static const struct { const char *name; LPTHREAD_START_ROUTINE begin; void *arg; LPTHREAD_START_ROUTINE more, end; BOOL goes_on; } users[] = {
    { "EventUnregister", etw_begin, NULL, NULL, etw_end, FALSE },
    { "RtwqShutdown, standard queue", queue_begin, (void *)0, NULL, queue_end, TRUE }, { "RtwqShutdown, window queue", queue_begin, (void *)1, NULL, queue_end, TRUE },
    { "RtwqShutdown, multithreaded queue", queue_begin, (void *)2, NULL, queue_end, TRUE }, { "RtwqShutdown, serial queue", queue_begin, (void *)3, NULL, queue_end, TRUE },
    { "RtwqShutdown, serial on standard queue", queue_begin, (void *)4, NULL, queue_end, TRUE }, { "RtwqShutdown, periodic callback", periodic_begin, NULL, NULL, queue_end, FALSE },
    { "RtlUnsubscribeWnfNotificationWaitForCompletion", wnf_begin, NULL, wnf_more, wnf_end, TRUE }, { "CancelMibChangeNotify2", ip_begin, NULL, NULL, ip_end, FALSE },
};
#define USERS (int)(sizeof users / sizeof *users)
static void callback_in_progress(int i)
{
    calls = 0; ResetEvent(came); ResetEvent(sleeping);
    in_time(users[i].name, users[i].begin, users[i].arg);
    CHECK(WaitForSingleObject(sleeping, LIMIT) == WAIT_OBJECT_0, "%s: no callback", users[i].name);
}
static void part_ended(const char *one)
{
    for (int i = 0; i < USERS; i++) {
        if (one && atoi(one) != i) continue;
        callback_in_progress(i);
        if (users[i].more) in_time(users[i].name, users[i].more, NULL);
        if (users[i].goes_on) second(users[i].name);
        in_time(users[i].name, users[i].end, NULL);
    }
}
static int exiting;
static void WINAPI at_exit(void *p) { (void)p; users[exiting].end(NULL); }
static void exit_child(const char *i)   /* ExitProcess stops the other threads, then come the FLS callbacks */
{
    stay = 1; exiting = atoi(i);
    DWORD f = FlsAlloc(at_exit);
    FlsSetValue(f, (void *)1);
    callback_in_progress(exiting);
    ExitProcess(g_fails ? 1 : 44);
}
static void part_exit(const char *one)
{
    for (int i = 0; i < USERS; i++) {
        if (one && atoi(one) != i) continue;
        char me[MAX_PATH], line[MAX_PATH + 32];
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0;
        GetModuleFileNameA(NULL, me, sizeof me);
        sprintf(line, "\"%s\" exiting %d", me, i);
        if (!CreateProcessA(me, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess"); return; }
        BOOL over = WaitForSingleObject(pi.hProcess, LIMIT) == WAIT_OBJECT_0;
        CHECK(over, "ExitProcess waits for the callback of another thread: %s", users[i].name);
        if (!over) TerminateProcess(pi.hProcess, 2);
        else { GetExitCodeProcess(pi.hProcess, &code); CHECK(code == 44, "%s: exit code %lu", users[i].name, code); }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

/* ================================================================== successor */
static DWORD suspended; static volatile LONG runner;   /* runner: the id of the thread that ran the last callback */
static LONG WINAPI wnf_who(ULONG64 state, ULONG stamp, const void *type, void *ctx, const void *b, ULONG n)
{
    (void)state; (void)stamp; (void)type; (void)b; (void)n;
    if (!ctx) { SetEvent(sleeping); ExitThread(1440); }
    InterlockedExchange(&runner, (LONG)GetCurrentThreadId());
    SetEvent(came);
    return 0;
}
static DWORD WINAPI suspend_it(void *t)
{
    suspended = SuspendThread(t);
    if (suspended == 0) ResumeThread(t);
    return 0;
}
static DWORD WINAPI terminate_it(void *t) { TerminateThread(t, 1441); return 0; }
static void successor_child(void)   /* leaves a successor behind and exits */
{
    void *s;
    wnf_sub = fn("ntdll.dll", "RtlSubscribeWnfStateChangeNotification");
    CHECK(!wnf_sub(&s, 0x0D83063EA3BC7875ull, 12345, (void *)wnf_who, NULL, NULL, 0, 0), "the first subscription");
    CHECK(WaitForSingleObject(sleeping, LIMIT) == WAIT_OBJECT_0, "no callback");
    CHECK(!wnf_sub(&s, 0x0D83063EA3BC7875ull, 12345, (void *)wnf_who, (void *)1, NULL, 0, 0), "the second subscription");
    second("the successor");
}
static void part_successor(void)
{
    char me[MAX_PATH], line[MAX_PATH + 32];
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0;
    GetModuleFileNameA(NULL, me, sizeof me);
    sprintf(line, "\"%s\" successors", me);
    if (CreateProcessA(me, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        BOOL over = WaitForSingleObject(pi.hProcess, LIMIT) == WAIT_OBJECT_0;
        CHECK(over, "ExitProcess waits for the successor of a thread");
        if (!over) TerminateProcess(pi.hProcess, 2);
        else { GetExitCodeProcess(pi.hProcess, &code); CHECK(code == 0, "exit code %lu", code); }
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    } else CHECK(0, "CreateProcess");

    successor_child();
    HANDLE t = OpenThread(THREAD_ALL_ACCESS, FALSE, (DWORD)runner);
    CHECK(t, "OpenThread");
    suspended = 77;
    in_time("SuspendThread of the successor", suspend_it, t);
    CHECK(suspended == 0, "SuspendThread: %lu", suspended);
    in_time("TerminateThread of the successor", terminate_it, t);
    CHECK(WaitForSingleObject(t, LIMIT) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code) && code == 1441, "the terminated successor: %lu", code);
    CloseHandle(t);
}

/* ================================================================== net: net_changes.sh changes the network when a file appears */
typedef struct { DWORD level, cost; BYTE flags[4]; } HINT;
static HINT last_hint; static volatile LONG hints; static HANDLE hinted;
static void WINAPI hint_cb(void *ctx, HINT h) { (void)ctx; last_hint = h; InterlockedIncrement(&hints); SetEvent(hinted); }
static void ready(const char *dir, int n)
{
    char p[MAX_PATH];
    sprintf(p, "%s\\ready%d", dir, n);
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%s", p);
    CloseHandle(h);
}
static void part_net(const char *dir)
{
    HANDLE h; HINT now, one;
    DWORD (WINAPI *get)(HINT *) = fn("iphlpapi.dll", "GetNetworkConnectivityHint"), (WINAPI *get1)(DWORD, HINT *) = fn("iphlpapi.dll", "GetNetworkConnectivityHintForInterface");
    DWORD (WINAPI *tell)(void *, void *, BOOLEAN, HANDLE *) = fn("iphlpapi.dll", "NotifyNetworkConnectivityHintChange");
    hinted = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(!get(&now) && now.level == 1, "no network: level %lu", now.level);
    CHECK(!tell((void *)hint_cb, NULL, TRUE, &h) && hints == 1 && last_hint.level == 1, "the first hint: %ld, level %lu", hints, last_hint.level);
    CHECK(!NotifyUnicastIpAddressChange(AF_UNSPEC, addr_cb, NULL, FALSE, &note), "NotifyUnicastIpAddressChange");
    ResetEvent(hinted);
    ready(dir, 1);   /* an address: the callback ends the monitor's thread */
    CHECK(WaitForSingleObject(sleeping, LIMIT) == WAIT_OBJECT_0, "no notification of the first address");
    ready(dir, 2);   /* another one */
    second("the address monitor");
    CHECK(WaitForSingleObject(hinted, LIMIT) == WAIT_OBJECT_0 && last_hint.level == 2, "a network without the internet: level %lu", last_hint.level);
    CHECK(!get(&now) && now.level == 2, "a network without the internet: level %lu", now.level);
    ready(dir, 3);   /* the default route goes through br-lan, a bridge: no adapter of the list, but the internet is there */
    CHECK(WaitForSingleObject(hinted, LIMIT) == WAIT_OBJECT_0 && last_hint.level == 3, "the internet through a bridge: level %lu", last_hint.level);
    CHECK(!get(&now) && now.level == 3, "the internet through a bridge: level %lu", now.level);
    ready(dir, 4);   /* the bridge goes */
    CHECK(WaitForSingleObject(hinted, LIMIT) == WAIT_OBJECT_0 && last_hint.level == 2, "without the bridge: level %lu", last_hint.level);
    ready(dir, 5);   /* the default route goes through the adapter */
    CHECK(WaitForSingleObject(hinted, LIMIT) == WAIT_OBJECT_0 && last_hint.level == 3, "the internet: level %lu", last_hint.level);
    CHECK(!get(&now) && now.level == 3, "the internet: level %lu", now.level);
    CHECK(!CancelMibChangeNotify2(h), "CancelMibChangeNotify2");
    CHECK(!get1(987654, &one) && one.level == 3, "an unknown interface: level %lu", one.level);   /* (Windows was not asked) */

    static BYTE buf[32768]; ULONG n = sizeof buf;
    CHECK(!GetAdaptersAddresses(AF_UNSPEC, 0, NULL, (IP_ADAPTER_ADDRESSES *)buf, &n), "GetAdaptersAddresses");
    int seen = 0;
    for (IP_ADAPTER_ADDRESSES *a = (IP_ADAPTER_ADDRESSES *)buf; a; a = a->Next) {
        CHECK(!get1(a->IfIndex, &one) && one.level == (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK ? 1u : 3u), "%ls: level %lu", a->FriendlyName, one.level);
        seen++;
    }
    CHECK(seen, "no adapter");
}

/* ================================================================== answers */
static void part_answers(void)
{
    /* rtworkq.c:337, :422, :537 of the version that ran on Windows 11 26100 (own-tests/classified.tsv, x64 = x86) */
    rtwq();
    HRESULT (WINAPI *unreg)(void *) = fn("rtworkq.dll", "RtwqUnregisterPlatformEvents"), (WINAPI *sched)(void *, INT64, ULONG64 *) = fn("rtworkq.dll", "RtwqScheduleWorkItem");
    ULONG64 key; HRESULT hr;
    hr = unreg(NULL); CHECK(hr == E_POINTER, "RtwqUnregisterPlatformEvents(NULL): %08lx", hr);
    hr = q_serial(1, NULL); CHECK(hr == E_POINTER, "RtwqAllocateSerialWorkQueue(NULL): %08lx", hr);
    hr = sched(NULL, -10, &key); CHECK(hr == E_POINTER, "RtwqScheduleWorkItem(NULL): %08lx", hr);
    q_shutdown();

    /* sweep261 q1440.nt.NtTraceControl.query.* */
    static const struct { ULONG64 logger; ULONG size, want; } q[] = {
#ifdef _WIN64
        { 63, 0xB0, 0xC0000296 }, { 63, 0x1B0, 0xC0000296 }, { 64, 0xB0, 0xC0000296 }, { 0xFFFF, 0x1B0, 0xC0000296 }, { 0xFFF0, 0xB0, 0xC0000008 }, { 0xFFF0, 0x1B0, 0xC0000008 },
#else
        { 63, 0x98, 0xC0000206 }, { 63, 0x198, 0xC0000296 }, { 64, 0x98, 0xC0000206 }, { 0xFFFF, 0x198, 0xC0000296 }, { 0xFFF0, 0x98, 0xC0000206 }, { 0xFFF0, 0x198, 0xC0000008 },
#endif
        { 63, 0x28, 0xC0000206 },
    };
    trace_control = fn("ntdll.dll", "NtTraceControl");
    for (int i = 0; i < (int)(sizeof q / sizeof *q); i++) {
        ULONG64 b[0x40] = { 0 }; ULONG n = 0;
        *(ULONG *)b = q[i].size; b[1] = q[i].logger;
        LONG st = trace_control(3, b, q[i].size, b, q[i].size, &n);
        CHECK((ULONG)st == q[i].want, "NtTraceControl(query), logger %lx, %lx bytes: %08lx", (ULONG)q[i].logger, q[i].size, st);
    }

    /* nldef.h: IpPrefixOriginWellKnown 2, IpSuffixOriginWellKnown 2 (1 is Manual) */
    MIB_UNICASTIPADDRESS_TABLE *t = NULL; int lo = 0;
    CHECK(!GetUnicastIpAddressTable(AF_INET, &t), "GetUnicastIpAddressTable");
    for (ULONG i = 0; t && i < t->NumEntries; i++)
        if (t->Table[i].Address.Ipv4.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
            lo++; CHECK(t->Table[i].PrefixOrigin == 2 && t->Table[i].SuffixOrigin == 2, "127.0.0.1 in the table: %d, %d", t->Table[i].PrefixOrigin, t->Table[i].SuffixOrigin);
        }
    static BYTE buf[32768]; ULONG n = sizeof buf;
    CHECK(!GetAdaptersAddresses(AF_INET, 0, NULL, (IP_ADAPTER_ADDRESSES *)buf, &n), "GetAdaptersAddresses");
    for (IP_ADAPTER_ADDRESSES *a = (IP_ADAPTER_ADDRESSES *)buf; a; a = a->Next)
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->IfType == IF_TYPE_SOFTWARE_LOOPBACK ? a->FirstUnicastAddress : NULL; u; u = u->Next) {
            lo++; CHECK(u->PrefixOrigin == 2 && u->SuffixOrigin == 2, "the loopback adapter: %d, %d", u->PrefixOrigin, u->SuffixOrigin);
        }
    CHECK(lo >= 2, "the loopback address: %d times", lo);

    /* netioapi.h: DWORD NETIOAPI_API_ GetFlVirtualInterfaceTable(ADDRESS_FAMILY Family, PMIB_FL_VIRTUAL_INTERFACE_TABLE *Table) */
    DWORD (WINAPI *vifs)(USHORT, void **) = fn("iphlpapi.dll", "GetFlVirtualInterfaceTable");
    void *table = NULL; DWORD r;
#ifdef _WIN64
    r = vifs(AF_UNSPEC, &table);
#else
    DWORD off; void **out = &table;
    __asm__ volatile("movl %%esp, %%esi\n\tpushl %3\n\tpushl $0\n\tcall *%2\n\tmovl %%esi, %1\n\tsubl %%esp, %1\n\tmovl %%esi, %%esp"
                     : "=a"(r), "=&b"(off) : "D"(vifs), "d"(out) : "ecx", "esi", "memory", "cc");
    CHECK(!off, "GetFlVirtualInterfaceTable takes %ld bytes too few off the stack", off);
#endif
    CHECK(!r && table, "GetFlVirtualInterfaceTable: %lu", r);
    CHECK(vifs(77, &table) == ERROR_INVALID_PARAMETER, "GetFlVirtualInterfaceTable, no address family");
}

int main(int argc, char **argv)
{
    const char *part = argc > 1 ? argv[1] : "", *one = argc > 2 ? argv[2] : NULL;
    main_thread = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, veh);
    came = CreateEventA(NULL, TRUE, FALSE, NULL); sleeping = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!strcmp(part, "locked")) part_locked(one);
    else if (!strcmp(part, "ended")) part_ended(one);
    else if (!strcmp(part, "exit")) part_exit(one);
    else if (!strcmp(part, "exiting") && one) exit_child(one);
    else if (!strcmp(part, "net") && one) part_net(one);
    else if (!strcmp(part, "successor")) part_successor();
    else if (!strcmp(part, "successors")) successor_child();
    else if (!strcmp(part, "answers")) part_answers();
    else { printf("which part?\n"); return 2; }
    if (g_fails) { printf("%s: %d failures\n", part, g_fails); return 1; }
    printf("TEST_LOCKED_READS_2_1440 OK\n");
    return 0;
}
