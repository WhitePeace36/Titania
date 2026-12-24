/*
 * sweep449_oracle.c - suite "q1440alpc29": question 35 j (IOJ-13, 15, PTR2-5): NtAlpcSetInformation, classes 1 and 2, sizes 8, 16, 24, on an unconnected connection port and on communication ports.
 *   conn   status, and what a connection request brings to the completion port      comm   the same on the client's and the server's communication port, one process each
 */
#include "run29/member.h"
typedef struct { ULONG Flags; SECURITY_QUALITY_OF_SERVICE Qos; SIZE_T MaxMessageLength, MemoryBandwidth, MaxPoolUsage, MaxSectionSize, MaxViewSize, MaxTotalSectionSize; ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} APA;
typedef struct { USHORT DataLength, TotalLength; USHORT Type, DataInfoOffset; HANDLE Pid, Tid; ULONG MessageId; SIZE_T ClientViewSize; } PORTM;
typedef struct { PORTM h; BYTE d[200]; } MSGB;
#define ACREATE NT(LONG, "NtAlpcCreatePort", HANDLE *, OAttr *, APA *)
#define ASET NT(LONG, "NtAlpcSetInformation", HANDLE, ULONG, void *, ULONG)
#define ACONN NT(LONG, "NtAlpcConnectPort", HANDLE *, UStr *, OAttr *, APA *, ULONG, void *, MSGB *, SIZE_T *, void *, void *, LARGE_INTEGER *)
#define ASWR NT(LONG, "NtAlpcSendWaitReceivePort", HANDLE, ULONG, void *, void *, MSGB *, SIZE_T *, void *, LARGE_INTEGER *)
#define AACC NT(LONG, "NtAlpcAcceptConnectPort", HANDLE *, HANDLE, ULONG, OAttr *, APA *, void *, MSGB *, void *, BOOLEAN)
static HANDLE lport, cport, sport; static WCHAR pn[80]; static LONG c_st = 0x103;
static void attr(APA *a) { memset(a, 0, sizeof *a); a->Qos.Length = sizeof a->Qos; a->Qos.ImpersonationLevel = SecurityImpersonation; a->MaxMessageLength = 400; a->Flags = 0x10000; }
static LONG listen_(int i) { UStr u; OAttr o; APA a; _snwprintf(pn, 80, L"\\RPC Control\\q29alpc%lu_%d", GetCurrentProcessId(), i); attr(&a); return ACREATE(&lport, oattr(&o, &u, pn, NULL, 0x40, NULL), &a); }
static DWORD WINAPI client(void *x) { UStr u; APA a; MSGB m; SIZE_T n = sizeof m; LARGE_INTEGER t; (void)x; t.QuadPart = -30000000; memset(&m, 0, sizeof m); m.h.DataLength = 4; m.h.TotalLength = sizeof(PORTM) + 4; ustr(&u, pn); attr(&a); c_st = ACONN(&cport, &u, NULL, &a, 0x20000, NULL, &m, &n, NULL, NULL, &t); return 0; }
static LONG get(HANDLE p, MSGB *m, int ms) { LARGE_INTEGER t; SIZE_T n = sizeof *m; t.QuadPart = -10000LL * ms; memset(m, 0, sizeof *m); return ASWR(p, 0, NULL, NULL, m, &n, NULL, &t); }
static LONG send_(HANDLE p) { MSGB m; memset(&m, 0, sizeof m); m.h.DataLength = 4; m.h.TotalLength = sizeof(PORTM) + 4; return ASWR(p, 0x10000, &m, NULL, NULL, NULL, NULL, NULL); }
static void packets(HANDLE io, int ms) { DWORD b; ULONG_PTR k; OVERLAPPED *o; int n = 0; while (n < 8) { SetLastError(0); o = (OVERLAPPED *)0x99; k = 0x99; b = 0x99; if (!GetQueuedCompletionStatus(io, &b, &k, &o, ms) && (!o || o == (OVERLAPPED *)0x99)) break; SAY(" [key=%lX count=%lX overlapped=%s]", (unsigned long)k, (unsigned long)b, o == NULL ? "0" : (ULONG_PTR)o < 0x10000 ? "small" : "a pointer"); n++; } if (!n) SAY(" no packet"); }
/* buffer: key, port, then rubbish */
static LONG assoc(HANDLE p, int cls, int size, HANDLE io) { ULONG_PTR b[8]; memset(b, 0, sizeof b); b[0] = 0x1440; b[1] = (ULONG_PTR)io; return ASET(p, cls, b, size); }
static void grp_conn(int arg)
{
    static const int sz[] = { 0, 4, 8, 12, 16, 20, 24, 32 }; int c, i; HANDLE io, t; MSGB m; LONG s; (void)arg;
    for (c = 0; c < 12; c++) if (CASE("status.class%d", c)) { BEGIN(); io = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); for (i = 0; i < 8; i++) { s = listen_(100 + c * 10 + i); if (s) { SAY(" create=%lX", (unsigned long)s); break; } SAY(" %d:%lX", sz[i], (unsigned long)assoc(lport, c, sz[i], io)); CloseHandle(lport); } CloseHandle(io); put_row(); }
    if (CASE("no_completion_port.class2")) { BEGIN(); listen_(50); SAY(" NULL=%lX", (unsigned long)assoc(lport, 2, 2 * sizeof(void *), NULL)); SAY(" bad_handle=%lX", (unsigned long)assoc(lport, 2, 2 * sizeof(void *), (HANDLE)0x1234)); SAY(" an_event=%lX", (unsigned long)assoc(lport, 2, 2 * sizeof(void *), CreateEventA(NULL, 0, 0, NULL))); put_row(); }
    if (CASE("twice.class2")) { BEGIN(); listen_(51); io = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); s = assoc(lport, 2, 2 * sizeof(void *), io); SAY(" first=%lX", (unsigned long)s); s = assoc(lport, 2, 2 * sizeof(void *), io); SAY(" again=%lX", (unsigned long)s); s = assoc(lport, 2, 2 * sizeof(void *), CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1)); SAY(" another_port=%lX", (unsigned long)s); put_row(); }
    for (c = 1; c < 3; c++) if (CASE("a_client_connects.class%d", c)) { BEGIN(); SAY(" create=%lX", (unsigned long)listen_(c)); io = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); SAY(" set=%lX", (unsigned long)assoc(lport, c, 2 * sizeof(void *), io)); t = CreateThread(NULL, 0, client, NULL, 0, NULL); packets(io, 300); SAY(" | receive=%lX type=%X", (unsigned long)get(lport, &m, 500), m.h.Type); { APA a; HANDLE sp = NULL; attr(&a); SAY(" accept=%lX", (unsigned long)AACC(&sp, lport, 0, NULL, &a, (void *)0x77, &m, NULL, TRUE)); sport = sp; } WaitForSingleObject(t, 4000); SAY(" client=%lX", (unsigned long)c_st); packets(io, 150); SAY(" | the client sends:"); SAY(" %lX", (unsigned long)send_(cport)); packets(io, 300); SAY(" | receive=%lX type=%X", (unsigned long)get(lport, &m, 300), m.h.Type); SAY(" | two more, nobody receives:"); send_(cport); send_(cport); packets(io, 300); put_row(); NEXT_PROCESS(); }
}
/* one child process each: the call may stand still */
static void grp_comm(int arg)
{
    static const int sz[] = { 8, 16, 24 }; int w, c, i; (void)arg;
    for (c = 1; c < 3; c++) for (w = 0; w < 2; w++) for (i = 0; i < 3; i++) if (CASE("%s.class%d.size%d", w ? "server_side" : "client_side", c, sz[i])) { WCHAR f[MAX_PATH]; HANDLE h, m; char a[60], *t; BEGIN(); h = outfile(f, 20 + i); snprintf(a, 60, "comm %d %d %d", w, c, sz[i]); m = member(a, NULL, NULL, h, 0, NULL, NULL); if (m) { SAY("%s", WaitForSingleObject(m, 3000) ? "STANDS STILL after:" : ""); over(m); } t = slurp(h); SAY("%s", t); free(t); put_row(); }
}
static void flush_(void) { fputs(o_, stdout); fflush(stdout); o_[0] = 0; }
static int mode(char **v)
{
    int w = atoi(v[3]), c = atoi(v[4]), size = atoi(v[5]); HANDLE io, t; MSGB m; APA a; LONG s; g_nt = GetModuleHandleW(L"ntdll.dll"); g_k32 = GetModuleHandleW(L"kernel32.dll"); o_[0] = 0; if ((s = listen_(1)) != 0) SAY(" create=%lX", (unsigned long)s); t = CreateThread(NULL, 0, client, NULL, 0, NULL);
    s = get(lport, &m, 1500); if (s) SAY(" receive=%lX", (unsigned long)s); attr(&a); s = AACC(&sport, lport, 0, NULL, &a, (void *)0x77, &m, NULL, TRUE); if (s) SAY(" accept=%lX", (unsigned long)s); WaitForSingleObject(t, 3500); SAY(" client=%lX", (unsigned long)c_st); flush_();
    io = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); s = assoc(w ? sport : cport, c, size, io); SAY(" set=%lX", (unsigned long)s); flush_(); s = send_(w ? cport : sport); SAY(" the other side sends=%lX:", (unsigned long)s); flush_(); packets(io, 250); flush_(); s = get(w ? sport : cport, &m, 200); SAY(" | receive on this port=%lX type=%X", (unsigned long)s, m.h.Type); flush_(); if (w) { s = get(lport, &m, 200); SAY(" | on the connection port=%lX type=%X", (unsigned long)s, m.h.Type); } SAY(" | end"); flush_(); return 0;
}
#ifndef Q449_PART
static const Group groups[] = { { "conn", grp_conn, 0, 0, 30000 }, { "comm", grp_comm, 0, 0, 45000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; (void)start; (void)evt; if (argc == 6 && !strcmp(argv[1], "m")) return mode(argv); return frame_main(argc, argv, groups, 2, "q1440alpc29"); }
#endif
