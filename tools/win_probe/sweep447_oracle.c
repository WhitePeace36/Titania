/*
 * sweep447_oracle.c - suite "q1440cnt29": whose handles and objects NtQueryObject counts (question 38 a, SY-2).
 * Question 42 is asked by sweep447_build.cmd (out\sweep447_pops_*.tsv).
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
typedef LONG (NTAPI *QOB)(HANDLE, ULONG, void *, ULONG, ULONG *);
static BYTE *buf;
/* the counters of the type of h: class 2, or the entry of that name in class 3 */
static LONG counts(int cls, HANDLE h, const WCHAR *type, ULONG *obj, ULONG *hnd)
{
    QOB q = (QOB)GET(g_nt, "NtQueryObject"); ULONG n = 0, i, k; LONG s = q(cls == 2 ? h : NULL, cls, buf, 1 << 16, &n); BYTE *p = buf;
    *obj = *hnd = 0; if (s) return s; if (cls == 2) { ULONG *u = (ULONG *)(p + sizeof(UStr)); *obj = u[0]; *hnd = u[1]; return 0; }
    k = *(ULONG *)p; p += sizeof(void *);
    for (i = 0; i < k; i++) { UStr *t = (UStr *)p; ULONG *u = (ULONG *)(p + sizeof(UStr)); if (t->Length == 2 * wcslen(type) && !memcmp(t->Buffer, type, t->Length)) { *obj = u[0]; *hnd = u[1]; return 0; } p = (BYTE *)(((ULONG_PTR)t->Buffer + t->MaximumLength + sizeof(void *) - 1) & ~(ULONG_PTR)(sizeof(void *) - 1)); }
    return 1;
}
static void grp_count(int arg)
{
    static const WCHAR *const tn[] = { L"Event", L"Mutant", L"Semaphore" }; int c, t, i; (void)arg; buf = malloc(1 << 16);
    for (c = 2; c < 4; c++) for (t = 0; t < 3; t++) {
        STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR me[MAX_PATH], a[500]; HANDLE rdy, go, h = NULL, own[300]; ULONG o0, h0, o1, h1, o2, h2, o3, h3; LONG s; char n[60];
        if (!CASE("class%d.%ls", c, tn[t])) continue;
        o_[0] = 0; snprintf(n, 60, "q29r%lu_%d%d", GetCurrentProcessId(), c, t); rdy = CreateEventA(NULL, 1, 0, n); n[3] = 'g'; go = CreateEventA(NULL, 1, 0, n); GetModuleFileNameW(NULL, me, MAX_PATH);
        h = t == 0 ? CreateEventA(NULL, 1, 0, NULL) : t == 1 ? CreateMutexA(NULL, 0, NULL) : CreateSemaphoreA(NULL, 0, 1, NULL);
        s = counts(c, h, tn[t], &o0, &h0); for (i = 0; i < 300; i++) own[i] = t == 0 ? CreateEventA(NULL, 1, 0, NULL) : t == 1 ? CreateMutexA(NULL, 0, NULL) : CreateSemaphoreA(NULL, 0, 1, NULL);
        counts(c, h, tn[t], &o1, &h1); for (i = 0; i < 300; i++) CloseHandle(own[i]);
        memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(a, 500, L"\"%ls\" make %lu %d%d", me, GetCurrentProcessId(), c, t);
        if (!CreateProcessW(me, a, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { SAY("start/%lu", GetLastError()); put_row(); continue; }
        if (WaitForSingleObject(rdy, 8000)) SAY("the child is not ready "); counts(c, h, tn[t], &o2, &h2); SetEvent(go); WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); Sleep(50); counts(c, h, tn[t], &o3, &h3);
#define NR(a, b) ((LONG)((a) - (b)) > 0 ? ((a) - (b) + 100) / 300 * 300 : 0)
        SAY("status=%lX more_than_my_own=%s | 300 of my own: objects+%lu handles+%lu | 900 of another process: objects+%lu handles+%lu | after its end: objects+%lu handles+%lu", (unsigned long)s, h0 > 50 ? "yes" : "no", (unsigned long)NR(o1, o0), (unsigned long)NR(h1, h0), (unsigned long)NR(o2, o0), (unsigned long)NR(h2, h0), (unsigned long)NR(o3, o0), (unsigned long)NR(h3, h0)); put_row();
    }
}
static const Group groups[] = { { "count", grp_count, 0, 0, 40000 } };
int main(int argc, char **argv)
{
    (void)grp_env; (void)sv_run; (void)sv_rows;
    if (argc == 4 && !strcmp(argv[1], "make")) { char n[60]; HANDLE a, b; int i, t = argv[3][1] - '0'; snprintf(n, 60, "q29r%s_%s", argv[2], argv[3]); a = OpenEventA(EVENT_ALL_ACCESS, 0, n); n[3] = 'g'; b = OpenEventA(EVENT_ALL_ACCESS, 0, n); for (i = 0; i < 900; i++) { if (t == 0) CreateEventA(NULL, 1, 0, NULL); else if (t == 1) CreateMutexA(NULL, 0, NULL); else CreateSemaphoreA(NULL, 0, 1, NULL); } SetEvent(a); WaitForSingleObject(b, 8000); return 0; }
    return frame_main(argc, argv, groups, 1, "q1440cnt29");
}
