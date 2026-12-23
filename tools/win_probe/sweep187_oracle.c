/*
 * sweep187_oracle.c - suite "q1440mmio" (question 199).
 *   mmio    a call on a file whose MMIOPROC another thread is in (300 ms), was ended in (TerminateThread, ExitThread), or left by a jump
 *           (longjmp of Microsoft's static C runtime, an exception); a fiber that goes on in another thread closes inside its own READ
 *   mark    GdiIsPlayMetafileDC and the level SaveDC gives, before, during and after PlayMetaFile and EnumMetaFile
 * Every case is a process of its own; a call that is not back in 1.5 s (0.8 s for the later ones) is a result ("not_back"). order: < enters, > leaves the procedure.
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <mmsystem.h>
#include <setjmp.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "winmm.lib")

enum { H_SLOW, H_TERMINATE, H_EXIT, H_LONGJMP, H_RAISE };
enum { O_CLOSE, O_READ, O_SEEK, O_INFO, O_SEND, O_FLUSH };
static HMMIO m_h; static volatile LONG m_how, m_msg, m_armed, m_in, m_left; static HANDLE m_ev; static jmp_buf m_jb; static char m_log[300]; static volatile LONG m_lk; static LONG m_pos;
static DWORD m_first;      /* the thread that opened */
static void note(const char *s, DWORD who) { while (InterlockedExchange(&m_lk, 1)) Sleep(0); if (strlen(m_log) < sizeof m_log - 40) sprintf(m_log + strlen(m_log), " %s%s", s, who == m_first ? "" : "'"); InterlockedExchange(&m_lk, 0); }
static const char *mname(UINT m) { return m == MMIOM_OPEN ? "open" : m == MMIOM_CLOSE ? "close" : m == MMIOM_READ ? "read" : m == MMIOM_WRITE ? "write" : m == MMIOM_WRITEFLUSH ? "writeflush" : m == MMIOM_SEEK ? "seek" : m == MMIOM_USER ? "user" : "other"; }
static void (*m_inside)(void);
static LRESULT CALLBACK m_proc(LPSTR info, UINT m, LPARAM a, LPARAM b)
{
    char s[30]; LRESULT r = 0; (void)info; sprintf(s, "<%s", mname(m)); note(s, GetCurrentThreadId());
    if ((LONG)m == m_msg && InterlockedExchange(&m_armed, 0)) {
        m_in = 1; SetEvent(m_ev);
        if (m_inside) m_inside();
        else if (m_how == H_SLOW) Sleep(300);
        else if (m_how == H_TERMINATE) Sleep(INFINITE);
        else if (m_how == H_EXIT) { m_left = 1; ExitThread(7); }
        else if (m_how == H_LONGJMP) longjmp(m_jb, 1);
        else RaiseException(0xE0001234, 0, 0, NULL);
        m_left = 1;
    }
    switch (m) {
    case MMIOM_READ: memset((void *)a, 'r', (size_t)b); m_pos += (LONG)b; r = b; break;
    case MMIOM_WRITE: case MMIOM_WRITEFLUSH: m_pos += (LONG)b; r = b; break;
    case MMIOM_SEEK: m_pos = b == SEEK_SET ? (LONG)a : b == SEEK_CUR ? m_pos + (LONG)a : 1000 + (LONG)a; r = m_pos; break;
    }
    sprintf(s, "%s>", mname(m)); note(s, GetCurrentThreadId()); return r;
}
static BOOL m_open(void)
{
    MMIOINFO i; static WCHAR nm[] = L"q.xyz"; memset(&i, 0, sizeof i); i.pIOProc = m_proc; m_first = GetCurrentThreadId(); m_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    m_h = mmioOpenW(nm, &i, MMIO_READWRITE); m_log[0] = 0; m_armed = 1; return m_h != NULL;
}
static LONG go(void) { static char b[16]; return m_msg == MMIOM_READ ? mmioRead(m_h, b, 16) : m_msg == MMIOM_WRITE ? mmioWrite(m_h, b, 16) : mmioSeek(m_h, 5, SEEK_SET); }
/* the thread that is inside */
static volatile LONG t_ret = -99; static volatile DWORD t_exc;
#pragma warning(push)
#pragma warning(disable : 4611)
static __declspec(noinline) void go_jump(void) { if (!setjmp(m_jb)) t_ret = go(); else t_ret = -77; }      /* no __try here: x86 must not see fs:0 change */
#pragma warning(pop)
static __declspec(noinline) void go_raise(void) { CALL(go()); t_exc = g_exc; t_ret = g_exc ? -77 : (LONG)g_ret; }
static DWORD WINAPI t_in(void *p) { (void)p; if (m_how == H_LONGJMP) go_jump(); else if (m_how == H_RAISE) go_raise(); else t_ret = go(); m_left = 1; return 5; }
/* one call with a limit */
typedef struct { int op; volatile LONG done, ret; volatile DWORD ms, exc; HANDLE t; } Op_;
static DWORD WINAPI op_run(void *p)
{
    Op_ *o = p; MMIOINFO i; static char b[8]; DWORD t = GetTickCount();
#ifdef _MSC_VER
    __try {
#endif
        switch (o->op) { case O_CLOSE: o->ret = (LONG)mmioClose(m_h, 0); break; case O_READ: o->ret = mmioRead(m_h, b, 8); break; case O_SEEK: o->ret = mmioSeek(m_h, 1, SEEK_SET); break; case O_INFO: o->ret = (LONG)mmioGetInfo(m_h, &i, 0); break; case O_SEND: o->ret = (LONG)mmioSendMessage(m_h, MMIOM_USER, 0, 0); break; case O_FLUSH: o->ret = (LONG)mmioFlush(m_h, 0); break; }
#ifdef _MSC_VER
    } __except (EXCEPTION_EXECUTE_HANDLER) { o->exc = GetExceptionCode(); }
#endif
    o->ms = GetTickCount() - t; InterlockedExchange(&o->done, 1); return 0;
}
static void op_text(Op_ *o, char *s) { if (!o->done) strcpy(s, "not_back"); else if (o->exc) sprintf(s, "raises_%08lX", o->exc); else sprintf(s, "%ld%s", (long)o->ret, o->ms >= 150 ? "(waited)" : ""); }
static void op_go(int op, char *s, DWORD limit) { Op_ *o = calloc(1, sizeof *o); o->op = op; o->t = CreateThread(NULL, 0, op_run, o, 0, NULL); WaitForSingleObject(o->t, limit); op_text(o, s); }

static HANDLE f_go, f_back; static void *f_main, *f_work; static volatile LONG f_close = -99, f_after = -99, f_same;
static void f_inside(void) { DWORD t = GetCurrentThreadId(); if (f_go) SwitchToFiber(f_main); f_same = t == GetCurrentThreadId(); f_close = -88; f_close = (LONG)mmioClose(m_h, 0); }
static void CALLBACK f_fiber(void *p) { (void)p; f_after = go(); if (f_back) SetEvent(f_back); Sleep(INFINITE); }
static DWORD WINAPI f_a(void *p) { (void)p; f_main = ConvertThreadToFiber(NULL); f_work = CreateFiber(0, f_fiber, NULL); SwitchToFiber(f_work); SetEvent(f_go); Sleep(INFINITE); return 0; }     /* the fiber is inside READ now */
static DWORD WINAPI f_b(void *p) { (void)p; ConvertThreadToFiber(NULL); SwitchToFiber(f_work); return 0; }
static DWORD WINAPI f_own(void *p) { (void)p; f_after = go(); return 0; }

static void grp_mmio(int arg)
{
    static const char *const hn[] = { "slow_300_ms", "TerminateThread", "ExitThread", "longjmp", "exception" }, *const mn[] = { "READ", "WRITE", "SEEK" }, *const on[] = { "mmioClose", "mmioRead", "mmioSeek", "mmioGetInfo", "mmioSendMessage", "mmioFlush" };
    static const LONG ms[] = { MMIOM_READ, MMIOM_WRITE, MMIOM_SEEK };
    int h, m, o, same; (void)arg;
    for (h = 0; h < 5; h++) for (m = 0; m < 3; m++) for (o = 0; o < 6; o++) {
        HANDLE t; char a[60], b[60], l[300], c2[60]; if ((m && o) || (h && o > 1)) continue;        /* the other calls for READ only */
        if (!CASE("another_thread.%s.in_%s.%s", hn[h], mn[m], on[o])) continue;
        m_how = h; m_msg = ms[m]; if (!m_open()) { g_ret = 0; g_err = SEED; ROW("could not open"); NEXT_PROCESS(); }
        t = CreateThread(NULL, 0, t_in, NULL, 0, NULL); WaitForSingleObject(m_ev, 3000); if (h == H_TERMINATE) { TerminateThread(t, 9); WaitForSingleObject(t, 1000); } else if (h != H_SLOW) WaitForSingleObject(t, 2000);
        op_go(o, a, 1500); strcpy(l, m_log); if (h != H_TERMINATE) WaitForSingleObject(t, 500);
        strcpy(b, "-"); if (o != O_CLOSE) op_go(O_CLOSE, b, 800); if (o == O_CLOSE) op_go(O_CLOSE, c2, 800); else strcpy(c2, "-");
        g_ret = m_in; g_exc = 0; g_err = SEED; ROW("%s=%s order_until_then=%s; the other thread's call=%ld%s; then mmioClose=%s; closed again=%s; whole order=%s", on[o], a, l, (long)t_ret, h == H_LONGJMP && t_ret == -77 ? "(jumped)" : "", b, c2, m_log); NEXT_PROCESS();
    }
    for (same = 0; same < 2; same++) for (h = H_LONGJMP; h <= H_RAISE; h++) {
        char a[60]; Op_ x; if (!CASE("own_thread.%s.in_READ.mmioClose_from_%s", hn[h], same ? "the_same_thread" : "another_thread")) continue;
        m_how = h; m_msg = MMIOM_READ; m_open(); t_in(NULL); memset(&x, 0, sizeof x); if (same) { op_run(&x); op_text(&x, a); } else op_go(O_CLOSE, a, 1500);
        g_ret = m_in; g_exc = 0; g_err = SEED; ROW("the read=%ld mmioClose=%s order=%s", (long)t_ret, a, m_log); NEXT_PROCESS();
    }
    for (h = 0; h < 2; h++) {
        HANDLE t; char a[60]; if (!CASE("mmioClose_inside_the_own_READ.%s", h ? "of_a_fiber_moved_to_another_thread" : "of_the_same_thread")) continue;
        m_msg = MMIOM_READ; m_open(); m_inside = f_inside; f_back = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (h) { f_go = CreateEventW(NULL, FALSE, FALSE, NULL); CreateThread(NULL, 0, f_a, NULL, 0, NULL); WaitForSingleObject(f_go, 2000); t = CreateThread(NULL, 0, f_b, NULL, 0, NULL); WaitForSingleObject(f_back, 3000); (void)t; } else { t = CreateThread(NULL, 0, f_own, NULL, 0, NULL); WaitForSingleObject(t, 3000); }
        if (f_after == -99) strcpy(a, "not_tried"); else op_go(O_CLOSE, a, 2000);
        g_ret = m_in; g_err = SEED; ROW("same_thread=%ld mmioClose=%ld%s the read=%ld%s; closed again=%s order=%s", (long)f_same, (long)f_close, f_close == -88 ? "(not_back)" : "", (long)f_after, f_after == -99 ? "(not_back)" : "", a, m_log); NEXT_PROCESS();
    }
}

/* ==== the mark of a DC that plays a metafile ==== */
typedef int(WINAPI *mark_t)(HDC); static mark_t g_mark; static int k_during, k_n;
static int CALLBACK k_enum(HDC dc, HANDLETABLE *t, METARECORD *r, int n, LPARAM p) { if (!k_n++) k_during = g_mark(dc); PlayMetaFileRecord(dc, t, r, (UINT)n); return !p; }
static void grp_mark(int arg)
{
    static const char *const w[] = { "simple", "SaveDC_left_open", "RestoreDC_without_SaveDC", "empty", "stopped_by_the_callback" }, *const dn[] = { "memory_DC", "window_DC", "metafile_DC", "enhanced_metafile_DC" };
    int e, i, d; (void)arg; g_mark = (mark_t)(void *)GetProcAddress(LoadLibraryW(L"gdi32.dll"), "GdiIsPlayMetafileDC"); INFO("export", "GdiIsPlayMetafileDC=%d", g_mark != NULL);
    for (e = 0; e < 2; e++) for (d = 0; d < 4; d++) for (i = 0; i < 5; i++) {
        HDC m, dc; HMETAFILE mf; HWND h = NULL; int b0, a1, a2, s0, s1, s2; if (i == 4 && !e) continue;
        if (!CASE("%s.%s.%s", e ? "EnumMetaFile" : "PlayMetaFile", dn[d], w[i])) continue;
        if (!g_mark) { SKIPROW("not_exported"); continue; }
        m = CreateMetaFileW(NULL); if (i != 3) SetTextColor(m, 0xFF); if (i == 1) SaveDC(m); if (i == 2) RestoreDC(m, -1); if (i != 3) Rectangle(m, 1, 1, 5, 5); mf = CloseMetaFile(m);
        if (d == 1) h = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL); dc = d == 0 ? CreateCompatibleDC(NULL) : d == 1 ? GetDC(h) : d == 2 ? CreateMetaFileW(NULL) : CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        k_during = -1; k_n = 0; b0 = g_mark(dc); s0 = SaveDC(dc); RestoreDC(dc, s0); if (e) CALL(EnumMetaFile(dc, mf, k_enum, i == 4)); else CALL(PlayMetaFile(dc, mf));
        a1 = g_mark(dc); s1 = SaveDC(dc); { LONGLONG r = g_ret; DWORD er = g_err, x = g_exc; PlayMetaFile(dc, mf); g_ret = r; g_err = er; g_exc = x; } a2 = g_mark(dc); s2 = SaveDC(dc);
        ROW("mark: before=%d during=%d after=%d after a second PlayMetaFile=%d; SaveDC: before=%d after=%d, once more=%d", b0, k_during, a1, a2, s0, s1, s2); if (d == 1) { ReleaseDC(h, dc); DestroyWindow(h); }
    }
}
static const Group groups[] = { { "mmio", grp_mmio, 0, 0, 70000 }, { "mark", grp_mark, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440mmio"); }
