/*
 * sweep90_oracle.c - Sweep Pack 90: NT-Job-IOCP-KeyedEvent-Timer/Fiber-FLS-TLS-SRW-InitOnce-Threadpool/User32-MDI-Dialog-Menu/
 *                    GDI-Region-Path-Transform-FontMetrics/UCRT-MSVCRT-Format-Parse-Math Fuzzer #56
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless and with hidden windows only:
 *   1. fuzz.nt_job_io       (200 steps): CreateJobObjectW + Set/QueryInformationJobObject (basic/extended/UI limits, accounting,
 *                                        process list, completion-port association, wrong lengths/classes; jobs stay empty),
 *                                        CreateIoCompletionPort/PostQueuedCompletionStatus/GetQueuedCompletionStatus(Ex) with
 *                                        zero timeouts and batch pops, NtCreateKeyedEvent/NtWaitForKeyedEvent/NtReleaseKeyedEvent
 *                                        (1 ms timeouts and a paired helper thread), CreateWaitableTimerExW/SetWaitableTimer/
 *                                        CancelWaitableTimer and NtQueryTimer (remaining time bucketed)
 *   2. fuzz.k32_fiber_tls   (200 steps): ConvertThreadToFiberEx/ConvertFiberToThread/CreateFiberEx/SwitchToFiber/DeleteFiber,
 *                                        FlsAlloc/SetValue/GetValue/Free with callback counts (also from fibers), Tls*, SRW locks
 *                                        (shared/exclusive/try, cross-thread probes), SleepConditionVariableSRW/CS with 0-1 ms
 *                                        timeouts and a woken waiter, InitOnceExecuteOnce/BeginInitialize/Complete (sync, async,
 *                                        check-only, failure), CreateThreadpoolWork/Submit/WaitForThreadpoolWorkCallbacks and
 *                                        cleanup groups
 *   3. fuzz.u32_mdi_dlg     (200 steps): hidden MDI frame + MDICLIENT with DefFrameProcW/DefMDIChildProcW, WM_MDICREATE/
 *                                        CreateMDIWindowW, WM_MDIACTIVATE/GETACTIVE/NEXT/MAXIMIZE/RESTORE/DESTROY/SETMENU/
 *                                        REFRESHMENU/CASCADE/TILE, CreateDialogIndirectParamW from an in-memory DLGTEMPLATE,
 *                                        Get/SetDlgItemInt/TextW, CheckDlgButton/CheckRadioButton/IsDlgButtonChecked,
 *                                        SendDlgItemMessageW, MapDialogRect, GetNextDlgTab/GroupItem, CreateMenu/CreatePopupMenu/
 *                                        InsertMenuItemW/GetMenuItemInfoW/CheckMenuRadioItem/SetMenu on frame, child and dialog
 *   4. fuzz.gdi_font_rgn    (200 steps): Create{Rect,Elliptic,RoundRect,Polygon}Rgn, CombineRgn (all modes), OffsetRgn/EqualRgn/
 *                                        PtInRegion/RectInRegion/GetRgnBox/GetRegionData/ExtCreateRegion (transformed and
 *                                        malformed), paths (Begin/Move/Line/PolyBezierTo/Close/End/Flatten/Widen/GetPath/
 *                                        PathToRegion), GM_ADVANCED world transforms, CombineTransform, map modes with DPtoLP/
 *                                        LPtoDP, GetTextMetricsW/GetOutlineTextMetricsW/GetGlyphOutlineW on stock and named fonts
 *   5. fuzz.crt_ucrt_math   (200 steps): ucrtbase.dll vs msvcrt.dll: _snprintf_s/_snwprintf_s/swprintf family format edge cases,
 *                                        strtod/wcstod (hex floats, overflow, subnormals), strtoll/strtoull (bases 0-37),
 *                                        strftime/wcsftime on fixed struct tm, qsort_s/bsearch_s, _mbstowcs_l/_wcstombs_l in the
 *                                        "C" locale, rounding modes with nearbyint/rint/lrint, fma/remquo/nextafter/copysign/fmod,
 *                                        classification and ldexp/frexp/modf/logb on +-0, subnormals, +-Inf and NaN
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, indexes, thread IDs, times or ticks.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <locale.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wchar.h>

static uint64_t g_rng = 1;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

/* COM calls go through the vtable slot; every slot is pinned against the SDK headers in the pack's checker. */
typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }

/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F && s[i] != '\t') ? (char)s[i] : '?';
    o[i] = 0;
}

static void hex64(const void *p, char *o, size_t on)
{
    uint64_t x;
    memcpy(&x, p, 8);
    snprintf(o, on, "%08lX%08lX", H(x >> 32), H(x & 0xFFFFFFFFu));
}

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

/* The pack's only setjmp/__try loop. Step functions are reached through a pointer, so no domain setup is inlined
 * into the frame longjmp returns to. */
static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[360];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        /* volatile: live across setjmp */
        volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        fn(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 1: job objects, I/O completion ports, keyed events and waitable timers (200 steps)
 * ========================================================================= */
/* Jobs stay empty (no process is ever assigned). Every wait is bounded: keyed-event waits/releases use 1 ms unless a
 * helper thread is guaranteed to pair them; timers are either due at once (then waited for, <= 2 s) or an hour away.
 * Remaining timer time is logged only as a bucket. */
typedef LONG SW_NTSTATUS;
static HANDLE (WINAPI *p_CreateJobObjectW)(SECURITY_ATTRIBUTES *, const WCHAR *);
static BOOL (WINAPI *p_SetInformationJobObject)(HANDLE, JOBOBJECTINFOCLASS, void *, DWORD);
static BOOL (WINAPI *p_QueryInformationJobObject)(HANDLE, JOBOBJECTINFOCLASS, void *, DWORD, DWORD *);
static HANDLE (WINAPI *p_CreateIoCompletionPort)(HANDLE, HANDLE, ULONG_PTR, DWORD);
static BOOL (WINAPI *p_PostQueuedCompletionStatus)(HANDLE, DWORD, ULONG_PTR, OVERLAPPED *);
static BOOL (WINAPI *p_GetQueuedCompletionStatus)(HANDLE, DWORD *, ULONG_PTR *, OVERLAPPED **, DWORD);
static BOOL (WINAPI *p_GetQueuedCompletionStatusEx)(HANDLE, OVERLAPPED_ENTRY *, ULONG, ULONG *, DWORD, BOOL);
static HANDLE (WINAPI *p_CreateWaitableTimerExW)(SECURITY_ATTRIBUTES *, const WCHAR *, DWORD, DWORD);
static BOOL (WINAPI *p_SetWaitableTimer)(HANDLE, const LARGE_INTEGER *, LONG, PTIMERAPCROUTINE, void *, BOOL);
static BOOL (WINAPI *p_CancelWaitableTimer)(HANDLE);
static SW_NTSTATUS (WINAPI *p_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, void *, ULONG);
static SW_NTSTATUS (WINAPI *p_NtReleaseKeyedEvent)(HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
static SW_NTSTATUS (WINAPI *p_NtWaitForKeyedEvent)(HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
static SW_NTSTATUS (WINAPI *p_NtQueryTimer)(HANDLE, int, void *, ULONG, ULONG *);

static struct {
    HANDLE job[2], port[2], ke[2], tmr[2], ev;
    HANDLE pair_ke;
    void *pair_key;
    SW_NTSTATUS pair_st;
} J1;

static const DWORD kJobInfoLen[10] = { 0, sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION), sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION),
                                       sizeof(JOBOBJECT_BASIC_PROCESS_ID_LIST), sizeof(JOBOBJECT_BASIC_UI_RESTRICTIONS), 0, 0,
                                       sizeof(JOBOBJECT_ASSOCIATE_COMPLETION_PORT), sizeof(JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION),
                                       sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) };

/* An empty slot gets a fresh job: a NULL job handle would query the job the probe process runs in (CI-dependent). */
static HANDLE job_pick(uint32_t s)
{
    HANDLE *ph = &J1.job[s & 1];
    if ((s % 4) == 3) return J1.ev;
    if (!*ph) *ph = p_CreateJobObjectW(NULL, NULL);
    return *ph ? *ph : J1.ev;
}

static void job_query(HANDLE h, int cls, DWORD len, char *o, size_t on)
{
    union {
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acc;
        JOBOBJECT_BASIC_LIMIT_INFORMATION bl;
        JOBOBJECT_BASIC_PROCESS_ID_LIST pl;
        JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
        JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION io;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION el;
        BYTE b[512];
    } u;
    DWORD ret = 0xCDCDu;
    memset(&u, 0, sizeof(u));
    SetLastError(0);
    BOOL r = p_QueryInformationJobObject(h, (JOBOBJECTINFOCLASS)cls, &u, len, (len & 1) ? NULL : &ret);
    DWORD e = r ? 0 : GetLastError();
    char t[160] = "-";
    if (r && cls == 1)
        snprintf(t, sizeof(t), "u%lu,k%lu,p%lu,a%lu,t%lu", H(u.acc.TotalUserTime.LowPart), H(u.acc.TotalKernelTime.LowPart),
                 H(u.acc.TotalProcesses), H(u.acc.ActiveProcesses), H(u.acc.TotalTerminatedProcesses));
    else if (r && cls == 2)
        snprintf(t, sizeof(t), "f%lX,ap%lu,pc%lX,sc%lu,pt%lu,jt%lu", H(u.bl.LimitFlags), H(u.bl.ActiveProcessLimit), H(u.bl.PriorityClass),
                 H(u.bl.SchedulingClass), H(u.bl.PerProcessUserTimeLimit.LowPart), H(u.bl.PerJobUserTimeLimit.LowPart));
    else if (r && cls == 3)
        snprintf(t, sizeof(t), "n%lu,l%lu", H(u.pl.NumberOfAssignedProcesses), H(u.pl.NumberOfProcessIdsInList));
    else if (r && cls == 4)
        snprintf(t, sizeof(t), "ui%lX", H(u.ui.UIRestrictionsClass));
    else if (r && cls == 8)
        snprintf(t, sizeof(t), "p%lu,rd%lu,wr%lu", H(u.io.BasicInfo.TotalProcesses), H((DWORD)u.io.IoInfo.ReadOperationCount),
                 H((DWORD)u.io.IoInfo.WriteOperationCount));
    else if (r && cls == 9)
        snprintf(t, sizeof(t), "f%lX,pm%lu,jm%lu,ppk%lu,jpk%lu", H(u.el.BasicLimitInformation.LimitFlags), H((DWORD)(u.el.ProcessMemoryLimit >> 16)),
                 H((DWORD)(u.el.JobMemoryLimit >> 16)), H((DWORD)u.el.PeakProcessMemoryUsed), H((DWORD)u.el.PeakJobMemoryUsed));
    snprintf(o, on, "%d,e%lu,r%lu:%s", r, H(e), H((len & 1) ? 0 : (r ? ret : 0)), t);
}

static DWORD WINAPI ke_pair_waiter(LPVOID unused)
{
    LARGE_INTEGER to;
    (void)unused;
    to.QuadPart = -50000000LL; /* 5 s */
    J1.pair_st = p_NtWaitForKeyedEvent(J1.pair_ke, J1.pair_key, FALSE, &to);
    return 0;
}

static const char *rem_bucket(LONGLONG r)
{
    if (r <= 0) return "le0";
    if (r < 6000000000LL) return "lt10m";
    return "ge10m";
}

static void nt_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[120];
    BOOL r = 7;
    DWORD e = 0;
    int sl = (int)(b & 1);
    if (op == 0) {
        if (J1.job[sl]) CloseHandle(J1.job[sl]);
        SetLastError(0);
        J1.job[sl] = p_CreateJobObjectW(NULL, NULL);
        e = J1.job[sl] ? 0 : GetLastError();
        job_query(J1.job[sl] ? J1.job[sl] : J1.ev, 2, sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION), s1, sizeof(s1));
        snprintf(v, vn, "jobnew:j%d:%d,e%lu:%s", sl, J1.job[sl] != NULL, H(e), s1);
    } else if (op == 1) {
        static const DWORD kFl[8] = { 0, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_JOB_TIME,
                                      JOB_OBJECT_LIMIT_PRIORITY_CLASS, JOB_OBJECT_LIMIT_SCHEDULING_CLASS, JOB_OBJECT_LIMIT_PRESERVE_JOB_TIME,
                                      JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0x80000000u };
        static const DWORD kPc[4] = { NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, 0x12345 };
        JOBOBJECT_BASIC_LIMIT_INFORMATION bl;
        HANDLE h = job_pick(a);
        memset(&bl, 0, sizeof(bl));
        bl.LimitFlags = kFl[c % 8] | ((c & 8) ? JOB_OBJECT_LIMIT_ACTIVE_PROCESS : 0);
        bl.ActiveProcessLimit = 1 + d % 5;
        bl.PriorityClass = kPc[(d >> 3) % 4];
        bl.SchedulingClass = (d >> 5) % 7; /* 6 is above the unprivileged maximum of 5 */
        bl.PerProcessUserTimeLimit.QuadPart = 10000000LL * (1 + (d >> 8) % 4);
        bl.PerJobUserTimeLimit.QuadPart = 20000000LL * (1 + (d >> 10) % 4);
        DWORD len = (c & 0x30) == 0x30 ? sizeof(bl) - 4 : sizeof(bl);
        SetLastError(0);
        r = p_SetInformationJobObject(h, JobObjectBasicLimitInformation, &bl, len);
        e = r ? 0 : GetLastError();
        job_query(h, 2, sizeof(bl), s1, sizeof(s1));
        snprintf(v, vn, "jobbasic:j%lu,%lX,%lX,%lu,l%d:%d,e%lu:%s", H(a % 4), H(bl.LimitFlags), H(bl.PriorityClass), H(bl.SchedulingClass),
                 len == sizeof(bl), r, H(e), s1);
    } else if (op == 2) {
        static const DWORD kFl[7] = { JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
                                      JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_JOB_MEMORY,
                                      JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE };
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION el;
        HANDLE h = job_pick(a);
        memset(&el, 0, sizeof(el));
        el.BasicLimitInformation.LimitFlags = kFl[c % 7] | ((c & 8) ? JOB_OBJECT_LIMIT_ACTIVE_PROCESS : 0);
        el.BasicLimitInformation.ActiveProcessLimit = 4;
        el.ProcessMemoryLimit = (SIZE_T)(16u + d % 64) << 20;
        el.JobMemoryLimit = (SIZE_T)(32u + (d >> 6) % 64) << 20;
        SetLastError(0);
        r = p_SetInformationJobObject(h, JobObjectExtendedLimitInformation, &el, (c & 0x30) == 0x30 ? sizeof(el) - 8 : sizeof(el));
        e = r ? 0 : GetLastError();
        job_query(h, 9, sizeof(el), s1, sizeof(s1));
        snprintf(v, vn, "jobext:j%lu,%lX,%lu:%d,e%lu:%s", H(a % 4), H(el.BasicLimitInformation.LimitFlags), H((c & 0x30) == 0x30), r, H(e), s1);
    } else if (op == 3) {
        JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
        HANDLE h = job_pick(a);
        static const DWORD kUi[5] = { 0, JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_ALL,
                                      JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS, 0x100 };
        ui.UIRestrictionsClass = kUi[c % 5];
        SetLastError(0);
        r = p_SetInformationJobObject(h, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
        e = r ? 0 : GetLastError();
        job_query(h, 4, sizeof(ui), s1, sizeof(s1));
        snprintf(v, vn, "jobui:j%lu,%lX:%d,e%lu:%s", H(a % 4), H(ui.UIRestrictionsClass), r, H(e), s1);
    } else if (op == 4) {
        static const int kCls[8] = { 1, 2, 3, 4, 8, 9, 0, 99 };
        int cls = kCls[c % 8];
        DWORD len = cls > 0 && cls < 10 ? kJobInfoLen[cls] : 64;
        if ((d & 3) == 3) len = len ? len - 2 : 2; /* short buffer */
        else if ((d & 3) == 2) len |= 1;          /* odd length and NULL ReturnLength */
        job_query(job_pick(a), cls, len, s1, sizeof(s1));
        snprintf(v, vn, "jobq:j%lu,c%d,l%lu:%s", H(a % 4), cls, H(d & 3), s1);
    } else if (op == 5) {
        JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp;
        HANDLE h = job_pick(a);
        acp.CompletionKey = (void *)(ULONG_PTR)(0x100 + (c & 0xFF));
        acp.CompletionPort = (d & 3) == 3 ? NULL : J1.port[d & 1];
        SetLastError(0);
        r = p_SetInformationJobObject(h, JobObjectAssociateCompletionPortInformation, &acp, sizeof(acp));
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "jobport:j%lu,p%lu,%d:%d,e%lu", H(a % 4), H(d & 1), acp.CompletionPort != NULL, r, H(e));
    } else if (op == 6) {
        static const DWORD kThr[4] = { 0, 1, 4, 0xFFFFFFFFu };
        if (J1.port[sl]) CloseHandle(J1.port[sl]);
        SetLastError(0);
        J1.port[sl] = p_CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, (ULONG_PTR)a, kThr[c % 4]);
        e = J1.port[sl] ? 0 : GetLastError();
        snprintf(v, vn, "portnew:p%d,%lX:%d,e%lu", sl, H(kThr[c % 4]), J1.port[sl] != NULL, H(e));
    } else if (op == 7) {
        int n = 1 + (int)(c % 4), okn = 0;
        HANDLE h = (d & 7) == 7 ? J1.ev : J1.port[sl];
        e = 0;
        for (int i = 0; i < n; i++) {
            SetLastError(0);
            if (p_PostQueuedCompletionStatus(h, a + (DWORD)i, (ULONG_PTR)(d + (DWORD)i), (OVERLAPPED *)(ULONG_PTR)((c & 0x10) ? 0 : 16u * (uint32_t)(i + 1))))
                okn++;
            else e = GetLastError();
        }
        snprintf(v, vn, "post:p%d,%d,ev%d:%d,e%lu", sl, n, (d & 7) == 7, okn, H(e));
    } else if (op == 8) {
        DWORD bytes = 0xCDCDu;
        ULONG_PTR key = 0xCDCD;
        OVERLAPPED *ov = (OVERLAPPED *)(ULONG_PTR)0x77;
        HANDLE h = (d & 7) == 7 ? J1.ev : J1.port[sl];
        SetLastError(0);
        r = p_GetQueuedCompletionStatus(h, &bytes, &key, &ov, 0);
        e = r ? 0 : GetLastError();
        snprintf(v, vn, "gqcs:p%d,ev%d:%d,e%lu:%lu,%lX,%lX", sl, (d & 7) == 7, r, H(e), H(ov || r ? bytes : 0), H(ov || r ? key : 0),
                 H((ULONG_PTR)ov));
    } else if (op == 9) {
        OVERLAPPED_ENTRY ent[6];
        ULONG n = (c % 7) == 6 ? 0 : 1 + c % 6, got = 0xCDCDu;
        uint32_t h = 2166136261u;
        memset(ent, 0, sizeof(ent));
        SetLastError(0);
        r = p_GetQueuedCompletionStatusEx(J1.port[sl], ent, n, &got, 0, (d >> 3) & 1);
        e = r ? 0 : GetLastError();
        for (ULONG i = 0; r && i < got && i < 6; i++) {
            DWORD x[3] = { (DWORD)ent[i].lpCompletionKey, (DWORD)(ULONG_PTR)ent[i].lpOverlapped, ent[i].dwNumberOfBytesTransferred };
            h = fnv_acc(h, x, sizeof(x));
        }
        snprintf(v, vn, "gqcsex:p%d,n%lu,a%lu:%d,e%lu:%lu#%08X", sl, H(n), H((d >> 3) & 1), r, H(e), H(r ? got : 0), (unsigned)h);
    } else if (op == 10) {
        int k = (int)(c % 3);
        HANDLE f = INVALID_HANDLE_VALUE, res;
        if (k == 0) f = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        SetLastError(0);
        res = p_CreateIoCompletionPort(k == 0 ? f : k == 1 ? J1.ev : NULL, J1.port[sl], 7, 0);
        e = res ? 0 : GetLastError();
        DWORD e2 = 0;
        int second = -1;
        if (k == 0 && res) { /* a handle belongs to at most one port */
            SetLastError(0);
            HANDLE r2 = p_CreateIoCompletionPort(f, J1.port[sl ^ 1], 8, 0);
            second = r2 != NULL;
            e2 = r2 ? 0 : GetLastError();
            if (r2 && r2 != J1.port[sl ^ 1]) CloseHandle(r2);
        }
        if (res && res != J1.port[sl]) CloseHandle(res); /* a NULL port makes CreateIoCompletionPort create a new one */
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        snprintf(v, vn, "assoc:p%d,k%d,%d:%d,%d,e%lu:%d,e%lu", sl, k, J1.port[sl] != NULL, res != NULL, res == J1.port[sl] && res, H(e),
                 second, H(e2));
    } else if (op == 11) {
        static const ACCESS_MASK kAcc[3] = { 0xF0003 /* KEYEDEVENT_ALL_ACCESS */, 0x1 /* WAIT */, 0x2 /* WAKE */ };
        HANDLE h = NULL;
        ULONG fl = (c & 7) == 7 ? 1 : 0;
        SW_NTSTATUS st = p_NtCreateKeyedEvent(&h, kAcc[(c >> 3) % 3], NULL, fl);
        if (st >= 0) { if (J1.ke[sl]) CloseHandle(J1.ke[sl]); J1.ke[sl] = h; }
        snprintf(v, vn, "kenew:k%d,%lX,f%lu:%08lX", sl, H(kAcc[(c >> 3) % 3]), H(fl), H(st));
    } else if (op == 12) {
        static const ULONG_PTR kKey[5] = { 0x1000, 0x1001, 0x10, 0, 0x7FFFFFF0 };
        LARGE_INTEGER to;
        HANDLE h = (d & 7) == 7 ? NULL : (d & 7) == 6 ? J1.ev : J1.ke[sl];
        void *key = (void *)kKey[c % 5];
        to.QuadPart = -10000; /* 1 ms */
        SW_NTSTATUS st = (a & 1) ? p_NtReleaseKeyedEvent(h, key, FALSE, &to) : p_NtWaitForKeyedEvent(h, key, FALSE, &to);
        snprintf(v, vn, "%s:k%d,h%lu,key%lu:%08lX", (a & 1) ? "kerel" : "kewait", sl, H(d & 7), H(c % 5), H(st));
    } else if (op == 13) {
        LARGE_INTEGER to;
        HANDLE th;
        HANDLE ke = NULL;
        /* a private full-access keyed event, so a slot opened without WAKE access cannot strand the helper */
        SW_NTSTATUS cs = p_NtCreateKeyedEvent(&ke, 0xF0003, NULL, 0);
        if (cs < 0 || !ke) { snprintf(v, vn, "kepair:create:%08lX", H(cs)); return; }
        J1.pair_ke = ke;
        J1.pair_key = (void *)(ULONG_PTR)(0x2000 + 16u * (c & 0xF));
        J1.pair_st = 0x7777;
        th = CreateThread(NULL, 0, ke_pair_waiter, NULL, 0, NULL);
        to.QuadPart = -20000000LL; /* 2 s: the release returns as soon as the helper waits */
        SW_NTSTATUS st = th ? p_NtReleaseKeyedEvent(J1.pair_ke, J1.pair_key, FALSE, &to) : -1;
        DWORD w = th ? WaitForSingleObject(th, 10000) : WAIT_FAILED;
        if (th) CloseHandle(th);
        CloseHandle(ke);
        snprintf(v, vn, "kepair:%lu:%08lX:%08lX:%lu", H(c & 0xF), H(st), H(J1.pair_st), H(w));
    } else if (op == 14) {
        static const DWORD kFl[4] = { 0, CREATE_WAITABLE_TIMER_MANUAL_RESET, 2 /* HIGH_RESOLUTION */, 4 };
        static const DWORD kAcc[3] = { TIMER_ALL_ACCESS, SYNCHRONIZE | TIMER_MODIFY_STATE, SYNCHRONIZE | TIMER_QUERY_STATE };
        if (J1.tmr[sl]) CloseHandle(J1.tmr[sl]);
        SetLastError(0);
        J1.tmr[sl] = p_CreateWaitableTimerExW(NULL, NULL, kFl[c % 4], kAcc[(c >> 2) % 3]);
        e = J1.tmr[sl] ? 0 : GetLastError();
        snprintf(v, vn, "tmrnew:t%d,%lX,%lX:%d,e%lu", sl, H(kFl[c % 4]), H(kAcc[(c >> 2) % 3]), J1.tmr[sl] != NULL, H(e));
    } else if (op == 15) {
        LARGE_INTEGER due;
        int k = (int)(c % 4);
        LONG period = (c & 4) ? 3600000 : 0;
        HANDLE h = (d & 7) == 7 ? J1.ev : J1.tmr[sl];
        due.QuadPart = k == 0 ? -1 : k == 1 ? -36000000000LL : k == 2 ? 0 : -1;
        if (k == 3) period = -5; /* negative period */
        SetLastError(0);
        r = p_SetWaitableTimer(h, &due, period, NULL, NULL, FALSE);
        e = r ? 0 : GetLastError();
        /* a timer due now is waited for so the state below is settled; an hour-away one is only polled */
        DWORD w1 = h ? WaitForSingleObject(h, (r && k != 1) ? 2000 : 0) : WAIT_FAILED;
        DWORD w2 = h ? WaitForSingleObject(h, 0) : WAIT_FAILED;
        snprintf(v, vn, "tmrset:t%d,k%d,p%ld,ev%d:%d,e%lu:%lu,%lu", sl, k, (long)period, (d & 7) == 7, r, H(e), H(w1), H(w2));
    } else if (op == 16) {
        HANDLE h = (d & 7) == 7 ? J1.ev : J1.tmr[sl];
        SetLastError(0);
        r = p_CancelWaitableTimer(h);
        e = r ? 0 : GetLastError();
        DWORD w = h ? WaitForSingleObject(h, 0) : WAIT_FAILED;
        snprintf(v, vn, "tmrcancel:t%d,ev%d:%d,e%lu:%lu", sl, (d & 7) == 7, r, H(e), H(w));
    } else if (op == 17) {
        struct { LARGE_INTEGER rem; BOOLEAN state; BYTE pad[15]; } ti;
        int cls = (c % 5) == 4 ? 1 : 0;
        ULONG len = (c % 5) == 3 ? 4 : sizeof(LARGE_INTEGER) + 8, ret = 0xCDCD;
        HANDLE h = (d & 7) == 7 ? J1.ev : J1.tmr[sl];
        memset(&ti, 0, sizeof(ti));
        SW_NTSTATUS st = p_NtQueryTimer(h, cls, &ti, len, (d & 8) ? NULL : &ret);
        snprintf(s2, sizeof(s2), "%s,%d", st >= 0 ? rem_bucket(ti.rem.QuadPart) : "-", st >= 0 ? ti.state : -1);
        snprintf(v, vn, "ntqtimer:t%d,c%d,l%lu,ev%d:%08lX:%s:r%lu", sl, cls, H(len), (d & 7) == 7, H(st), s2, H((d & 8) || st < 0 ? 0 : ret));
    } else {
        /* close a job, port, keyed event or timer slot */
        int k = (int)(c % 4);
        HANDLE *ph = k == 0 ? &J1.job[sl] : k == 1 ? &J1.port[sl] : k == 2 ? &J1.ke[sl] : &J1.tmr[sl];
        int had = *ph != NULL;
        if (*ph) CloseHandle(*ph);
        *ph = NULL;
        snprintf(v, vn, "close:%d,%d:%d", k, sl, had);
    }
}

static void fuzz_nt_job_io(void)
{
    const uint64_t seed = 0x9001A0B10C000001ULL;
    HMODULE mk = GetModuleHandleW(L"kernel32.dll"), mn = GetModuleHandleW(L"ntdll.dll");
    int ok;
    LOAD(mk, CreateJobObjectW); LOAD(mk, SetInformationJobObject); LOAD(mk, QueryInformationJobObject); LOAD(mk, CreateIoCompletionPort);
    LOAD(mk, PostQueuedCompletionStatus); LOAD(mk, GetQueuedCompletionStatus); LOAD(mk, GetQueuedCompletionStatusEx);
    LOAD(mk, CreateWaitableTimerExW); LOAD(mk, SetWaitableTimer); LOAD(mk, CancelWaitableTimer); LOAD(mn, NtCreateKeyedEvent);
    LOAD(mn, NtReleaseKeyedEvent); LOAD(mn, NtWaitForKeyedEvent); LOAD(mn, NtQueryTimer);
    ok = p_CreateJobObjectW && p_SetInformationJobObject && p_QueryInformationJobObject && p_CreateIoCompletionPort &&
         p_PostQueuedCompletionStatus && p_GetQueuedCompletionStatus && p_GetQueuedCompletionStatusEx && p_CreateWaitableTimerExW &&
         p_SetWaitableTimer && p_CancelWaitableTimer && p_NtCreateKeyedEvent && p_NtReleaseKeyedEvent && p_NtWaitForKeyedEvent && p_NtQueryTimer;
    memset(&J1, 0, sizeof(J1));
    J1.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    run_domain("nt_job_io", seed, 19, ok, "noapi", nt_step);
    for (int i = 0; i < 2; i++) {
        if (J1.job[i]) CloseHandle(J1.job[i]);
        if (J1.port[i]) CloseHandle(J1.port[i]);
        if (J1.ke[i]) CloseHandle(J1.ke[i]);
        if (J1.tmr[i]) CloseHandle(J1.tmr[i]);
    }
    if (J1.ev) CloseHandle(J1.ev);
}

/* =========================================================================
 * DOMAIN 2: fibers, FLS/TLS, SRW locks, condition variables, InitOnce and the thread pool (200 steps)
 * ========================================================================= */
/* Index values, fiber addresses and thread IDs are never logged. Blocking calls are only made when the model says they
 * cannot block (SRW acquire on a free lock); InitOnce calls that would wait run on a helper thread with a 2 s cap, so a
 * runtime that blocks wrongly logs "blocked" instead of hanging the pack (the INIT_ONCE is then retired). */
static void *(WINAPI *p_ConvertThreadToFiberEx)(void *, DWORD);
static BOOL (WINAPI *p_ConvertFiberToThread)(void);
static void *(WINAPI *p_CreateFiberEx)(SIZE_T, SIZE_T, DWORD, LPFIBER_START_ROUTINE, void *);
static void (WINAPI *p_SwitchToFiber)(void *);
static void (WINAPI *p_DeleteFiber)(void *);
static BOOL (WINAPI *p_IsThreadAFiber)(void);
static DWORD (WINAPI *p_FlsAlloc)(PFLS_CALLBACK_FUNCTION);
static BOOL (WINAPI *p_FlsSetValue)(DWORD, void *);
static void *(WINAPI *p_FlsGetValue)(DWORD);
static BOOL (WINAPI *p_FlsFree)(DWORD);
static DWORD (WINAPI *p_TlsAlloc)(void);
static BOOL (WINAPI *p_TlsSetValue)(DWORD, void *);
static void *(WINAPI *p_TlsGetValue)(DWORD);
static BOOL (WINAPI *p_TlsFree)(DWORD);
static void (WINAPI *p_InitializeSRWLock)(SRWLOCK *);
static void (WINAPI *p_AcquireSRWLockShared)(SRWLOCK *);
static void (WINAPI *p_AcquireSRWLockExclusive)(SRWLOCK *);
static BOOLEAN (WINAPI *p_TryAcquireSRWLockShared)(SRWLOCK *);
static BOOLEAN (WINAPI *p_TryAcquireSRWLockExclusive)(SRWLOCK *);
static void (WINAPI *p_ReleaseSRWLockShared)(SRWLOCK *);
static void (WINAPI *p_ReleaseSRWLockExclusive)(SRWLOCK *);
static void (WINAPI *p_InitializeConditionVariable)(CONDITION_VARIABLE *);
static BOOL (WINAPI *p_SleepConditionVariableSRW)(CONDITION_VARIABLE *, SRWLOCK *, DWORD, ULONG);
static BOOL (WINAPI *p_SleepConditionVariableCS)(CONDITION_VARIABLE *, CRITICAL_SECTION *, DWORD);
static void (WINAPI *p_WakeConditionVariable)(CONDITION_VARIABLE *);
static void (WINAPI *p_WakeAllConditionVariable)(CONDITION_VARIABLE *);
static void (WINAPI *p_InitOnceInitialize)(INIT_ONCE *);
static BOOL (WINAPI *p_InitOnceExecuteOnce)(INIT_ONCE *, PINIT_ONCE_FN, void *, void **);
static BOOL (WINAPI *p_InitOnceBeginInitialize)(INIT_ONCE *, DWORD, BOOL *, void **);
static BOOL (WINAPI *p_InitOnceComplete)(INIT_ONCE *, DWORD, void *);
static PTP_WORK (WINAPI *p_CreateThreadpoolWork)(PTP_WORK_CALLBACK, void *, PTP_CALLBACK_ENVIRON);
static void (WINAPI *p_SubmitThreadpoolWork)(PTP_WORK);
static void (WINAPI *p_WaitForThreadpoolWorkCallbacks)(PTP_WORK, BOOL);
static void (WINAPI *p_CloseThreadpoolWork)(PTP_WORK);
static PTP_CLEANUP_GROUP (WINAPI *p_CreateThreadpoolCleanupGroup)(void);
static void (WINAPI *p_CloseThreadpoolCleanupGroupMembers)(PTP_CLEANUP_GROUP, BOOL, void *);
static void (WINAPI *p_CloseThreadpoolCleanupGroup)(PTP_CLEANUP_GROUP);

static struct {
    int is_fiber;
    void *main_fiber;
    void *fib[3];
    int fib_runs[3];
    int fib_cmd, fib_arg;            /* what the next switched-to fiber does: 0 nothing, 1 FlsSetValue, 2 FlsGetValue */
    char fib_res[48];
    DWORD fls[3];
    int fls_ok[3];
    DWORD tls[3];
    int tls_ok[3];
    volatile LONG fls_cb;            /* FLS callback invocations */
    uint32_t fls_cb_sum;
    SRWLOCK srw;
    int sh, ex;                      /* shared holds / exclusive hold of srw by this thread */
    CONDITION_VARIABLE cv;
    CRITICAL_SECTION cs;
    INIT_ONCE io[2];
    int io_sync[2], io_dead[2];      /* synchronous init pending (owned by us) / retired after a block */
    volatile LONG io_cb;
    int io_cb_ret;
    PTP_WORK work;
    volatile LONG tp_cnt;
    /* helper-thread request */
    int h_op, h_k;
    DWORD h_flags;
    BOOL h_r, h_pending;
    DWORD h_err;
    void *h_ctx;
    volatile LONG cv_ready, cv_pred;
} F2;

static void WINAPI fls_cb(void *p)
{
    InterlockedIncrement(&F2.fls_cb);
    F2.fls_cb_sum = F2.fls_cb_sum * 31u + (uint32_t)(ULONG_PTR)p;
}

static void WINAPI fib_proc(void *param)
{
    int i = (int)(ULONG_PTR)param;
    for (;;) {
        F2.fib_runs[i]++;
        if (F2.fib_cmd == 1) {
            SetLastError(0);
            BOOL r = p_FlsSetValue(F2.fls[F2.fib_arg], (void *)(ULONG_PTR)(0x5000 + 16 * i));
            snprintf(F2.fib_res, sizeof(F2.fib_res), "set%d,e%lu", r, H(r ? 0 : GetLastError()));
        } else if (F2.fib_cmd == 2) {
            SetLastError(0);
            void *x = p_FlsGetValue(F2.fls[F2.fib_arg]);
            snprintf(F2.fib_res, sizeof(F2.fib_res), "get%lX,e%lu", H((ULONG_PTR)x), H(GetLastError()));
        } else {
            snprintf(F2.fib_res, sizeof(F2.fib_res), "data%d", GetFiberData() == param);
        }
        p_SwitchToFiber(F2.main_fiber);
    }
}

static BOOL WINAPI io_fn(INIT_ONCE *io, void *param, void **ctx)
{
    (void)io;
    InterlockedIncrement(&F2.io_cb);
    if (ctx) *ctx = (void *)(ULONG_PTR)(0x100 + 4 * (ULONG_PTR)param);
    return F2.io_cb_ret;
}

static DWORD WINAPI io_helper(LPVOID unused)
{
    (void)unused;
    F2.h_ctx = (void *)(ULONG_PTR)0x77;
    F2.h_pending = 7;
    SetLastError(0);
    if (F2.h_op == 0) F2.h_r = p_InitOnceExecuteOnce(&F2.io[F2.h_k], io_fn, (void *)(ULONG_PTR)F2.h_flags, &F2.h_ctx);
    else F2.h_r = p_InitOnceBeginInitialize(&F2.io[F2.h_k], F2.h_flags, &F2.h_pending, &F2.h_ctx);
    F2.h_err = F2.h_r ? 0 : GetLastError();
    return 0;
}

/* Runs one InitOnce call on a helper thread; 0 if it did not return within 2 s. */
static int io_call(int op, int k, DWORD flags)
{
    F2.h_op = op;
    F2.h_k = k;
    F2.h_flags = flags;
    HANDLE th = CreateThread(NULL, 0, io_helper, NULL, 0, NULL);
    if (!th) return 0;
    DWORD w = WaitForSingleObject(th, 2000);
    CloseHandle(th);
    return w == WAIT_OBJECT_0;
}

static DWORD WINAPI srw_probe(LPVOID p)
{
    int excl = (int)(ULONG_PTR)p;
    BOOLEAN r = excl ? p_TryAcquireSRWLockExclusive(&F2.srw) : p_TryAcquireSRWLockShared(&F2.srw);
    if (r) { if (excl) p_ReleaseSRWLockExclusive(&F2.srw); else p_ReleaseSRWLockShared(&F2.srw); }
    return r ? 1 : 0;
}

static DWORD WINAPI cv_waiter(LPVOID unused)
{
    BOOL r = TRUE;
    (void)unused;
    EnterCriticalSection(&F2.cs);
    F2.cv_ready = 1;
    while (!F2.cv_pred && r) r = p_SleepConditionVariableCS(&F2.cv, &F2.cs, 5000);
    LeaveCriticalSection(&F2.cs);
    return r ? 1 : 2;
}

static void CALLBACK tp_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK w)
{
    (void)inst;
    (void)w;
    InterlockedExchangeAdd(&F2.tp_cnt, (LONG)(ULONG_PTR)ctx);
}

static void srw_state(char *o, size_t on) { snprintf(o, on, "sh%d,ex%d", F2.sh, F2.ex); }

static void fib_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[96];
    BOOL r = 7;
    DWORD e = 0;
    int sl = (int)(b % 3);
    (void)a;
    LONG cb0 = F2.fls_cb;
    if (op == 0) {
        static const DWORD kFl[3] = { 0, FIBER_FLAG_FLOAT_SWITCH, 2 };
        void *param = (void *)(ULONG_PTR)(0x40 + (c & 0xF0));
        BOOL before = p_IsThreadAFiber();
        SetLastError(0);
        void *f = p_ConvertThreadToFiberEx(param, kFl[c % 3]);
        e = f ? 0 : GetLastError();
        if (f) { F2.is_fiber = 1; F2.main_fiber = f; }
        snprintf(v, vn, "tofiber:%lX:%d:%d,e%lu:%d:%d", H(kFl[c % 3]), before, f != NULL, H(e), p_IsThreadAFiber(),
                 f ? GetFiberData() == param : -1);
    } else if (op == 1) {
        SetLastError(0);
        r = p_ConvertFiberToThread();
        e = r ? 0 : GetLastError();
        if (r) { F2.is_fiber = 0; F2.main_fiber = NULL; }
        snprintf(v, vn, "tothread:%d,e%lu:%d", r, H(e), p_IsThreadAFiber());
    } else if (op == 2) {
        static const SIZE_T kCommit[3] = { 0, 0x10000, 0x1000 };
        static const SIZE_T kReserve[3] = { 0, 0x40000, 0x100000 };
        static const DWORD kFl[3] = { 0, FIBER_FLAG_FLOAT_SWITCH, 2 };
        if (F2.fib[sl]) p_DeleteFiber(F2.fib[sl]);
        F2.fib_runs[sl] = 0;
        SetLastError(0);
        F2.fib[sl] = p_CreateFiberEx(kCommit[c % 3], kReserve[(c >> 2) % 3], kFl[d % 3], fib_proc, (void *)(ULONG_PTR)sl);
        e = F2.fib[sl] ? 0 : GetLastError();
        snprintf(v, vn, "mkfiber:f%d,%lu,%lu,%lX:%d,e%lu:cb%ld", sl, H(c % 3), H((c >> 2) % 3), H(kFl[d % 3]), F2.fib[sl] != NULL, H(e),
                 (long)(F2.fls_cb - cb0));
    } else if (op == 3) {
        if (!F2.is_fiber || !F2.fib[sl]) { snprintf(v, vn, "switch:f%d:skip%d%d", sl, F2.is_fiber, F2.fib[sl] != NULL); return; }
        F2.fib_cmd = (int)(c % 3);
        F2.fib_arg = (int)(d % 3);
        if (F2.fib_cmd && !F2.fls_ok[F2.fib_arg]) F2.fib_cmd = 0;
        F2.fib_res[0] = 0;
        p_SwitchToFiber(F2.fib[sl]);
        snprintf(v, vn, "switch:f%d,c%d:runs%d:%s:main%d", sl, F2.fib_cmd, F2.fib_runs[sl], F2.fib_res, GetFiberData() != NULL);
    } else if (op == 4) {
        if (!F2.fib[sl]) { snprintf(v, vn, "delfiber:f%d:none", sl); return; }
        p_DeleteFiber(F2.fib[sl]);
        F2.fib[sl] = NULL;
        snprintf(v, vn, "delfiber:f%d:cb%ld", sl, (long)(F2.fls_cb - cb0));
    } else if (op == 5) {
        if (F2.fls_ok[sl]) p_FlsFree(F2.fls[sl]);
        LONG cb1 = F2.fls_cb;
        SetLastError(0);
        F2.fls[sl] = p_FlsAlloc((c & 1) ? fls_cb : NULL);
        e = F2.fls[sl] == FLS_OUT_OF_INDEXES ? GetLastError() : 0;
        F2.fls_ok[sl] = F2.fls[sl] != FLS_OUT_OF_INDEXES;
        SetLastError(0);
        void *x = F2.fls_ok[sl] ? p_FlsGetValue(F2.fls[sl]) : NULL;
        snprintf(v, vn, "flsalloc:x%d,cb%lu:%d,e%lu:fr%ld:%lX,e%lu", sl, H(c & 1), F2.fls_ok[sl], H(e), (long)(cb1 - cb0), H((ULONG_PTR)x),
                 H(GetLastError()));
    } else if (op == 6) {
        static const DWORD kBadIdx[2] = { 0x7FF, FLS_OUT_OF_INDEXES };
        int bad = (d & 7) == 7;
        DWORD idx = bad ? kBadIdx[c & 1] : F2.fls[sl];
        void *val = (c & 2) ? NULL : (void *)(ULONG_PTR)(0x3000 + 16 * (c >> 4 & 0xF));
        if (!bad && !F2.fls_ok[sl]) { snprintf(v, vn, "flsset:x%d:none", sl); return; }
        SetLastError(0);
        r = p_FlsSetValue(idx, val);
        e = r ? 0 : GetLastError();
        SetLastError(0);
        void *x = p_FlsGetValue(idx);
        snprintf(v, vn, "flsset:x%d,b%d,%lX:%d,e%lu:%lX,e%lu:cb%ld", sl, bad, H((ULONG_PTR)val), r, H(e), H((ULONG_PTR)x), H(GetLastError()),
                 (long)(F2.fls_cb - cb0));
    } else if (op == 7) {
        int was = F2.fls_ok[sl];
        if (!was && !(d & 1)) { snprintf(v, vn, "flsfree:x%d:none", sl); return; }
        SetLastError(0);
        r = p_FlsFree(F2.fls[sl]); /* when !was: double free of the last index this slot held */
        e = r ? 0 : GetLastError();
        F2.fls_ok[sl] = 0;
        snprintf(v, vn, "flsfree:x%d,w%d:%d,e%lu:cb%ld,%08X", sl, was, r, H(e), (long)(F2.fls_cb - cb0), (unsigned)F2.fls_cb_sum);
    } else if (op == 8) {
        int k = (int)(c % 5);
        if (k == 0) {
            if (F2.tls_ok[sl]) p_TlsFree(F2.tls[sl]);
            SetLastError(0);
            F2.tls[sl] = p_TlsAlloc();
            F2.tls_ok[sl] = F2.tls[sl] != TLS_OUT_OF_INDEXES;
            e = F2.tls_ok[sl] ? 0 : GetLastError();
            SetLastError(0xDEAD);
            void *x = F2.tls_ok[sl] ? p_TlsGetValue(F2.tls[sl]) : NULL;
            snprintf(v, vn, "tlsalloc:t%d:%d,e%lu:%lX,e%lu", sl, F2.tls_ok[sl], H(e), H((ULONG_PTR)x), H(GetLastError()));
        } else if (k == 1 || k == 2) {
            static const DWORD kBad[3] = { 1088, 0xFFFFFFFFu, 64 + 1024 };
            int bad = !F2.tls_ok[sl] || (d & 7) == 7;
            DWORD idx = bad ? kBad[d % 3] : F2.tls[sl];
            SetLastError(0);
            if (k == 1) r = p_TlsSetValue(idx, (void *)(ULONG_PTR)(0x6000 + (d & 0xFF0)));
            e = r == TRUE ? 0 : GetLastError();
            SetLastError(0xDEAD);
            void *x = p_TlsGetValue(idx);
            snprintf(v, vn, "tls%s:t%d,b%d:%d,e%lu:%lX,e%lu", k == 1 ? "set" : "get", sl, bad, r, H(k == 1 ? e : 0), H((ULONG_PTR)x),
                     H(GetLastError()));
        } else {
            int was = F2.tls_ok[sl];
            DWORD idx = was ? F2.tls[sl] : (k == 3 ? 1088 : 0xFFFFFFFFu);
            SetLastError(0);
            r = p_TlsFree(idx);
            e = r ? 0 : GetLastError();
            F2.tls_ok[sl] = 0;
            snprintf(v, vn, "tlsfree:t%d,w%d:%d,e%lu", sl, was, r, H(e));
        }
    } else if (op == 9) {
        int k = (int)(c % 6);
        char t[32];
        BOOLEAN br = 7;
        switch (k) {
        case 0: if (!F2.ex) { p_AcquireSRWLockShared(&F2.srw); F2.sh++; br = 1; } break;
        case 1: if (!F2.ex && !F2.sh) { p_AcquireSRWLockExclusive(&F2.srw); F2.ex = 1; br = 1; } break;
        case 2: br = p_TryAcquireSRWLockShared(&F2.srw); if (br) F2.sh++; break;
        case 3: br = p_TryAcquireSRWLockExclusive(&F2.srw); if (br) F2.ex = 1; break;
        case 4: if (F2.sh) { p_ReleaseSRWLockShared(&F2.srw); F2.sh--; br = 1; } break;
        default: if (F2.ex) { p_ReleaseSRWLockExclusive(&F2.srw); F2.ex = 0; br = 1; } break;
        }
        srw_state(t, sizeof(t));
        snprintf(v, vn, "srw:%d:%d:%s", k, br, t);
    } else if (op == 10) {
        int excl = (int)(c & 1);
        DWORD res = 7;
        HANDLE th = CreateThread(NULL, 0, srw_probe, (void *)(ULONG_PTR)excl, 0, NULL);
        DWORD w = th ? WaitForSingleObject(th, 5000) : WAIT_FAILED;
        if (th) { GetExitCodeThread(th, &res); CloseHandle(th); }
        srw_state(s1, sizeof(s1));
        snprintf(v, vn, "srwprobe:%d:%s:%lu:%lu", excl, s1, H(w), H(res));
    } else if (op == 11) {
        int k = (int)(c % 4);
        char t[32];
        if (k == 0 || k == 1) {
            int took = 0;
            ULONG fl = 0;
            if (F2.ex) fl = 0;
            else if (F2.sh) fl = CONDITION_VARIABLE_LOCKMODE_SHARED;
            else { p_AcquireSRWLockExclusive(&F2.srw); took = 1; }
            SetLastError(0);
            r = p_SleepConditionVariableSRW(&F2.cv, &F2.srw, (DWORD)k, fl); /* nobody wakes it: 0 or 1 ms timeout */
            e = r ? 0 : GetLastError();
            if (took) p_ReleaseSRWLockExclusive(&F2.srw);
            srw_state(t, sizeof(t));
            snprintf(v, vn, "cvsrw:%d,%lX,t%d:%d,e%lu:%s", k, H(fl), took, r, H(e), t);
        } else if (k == 2) {
            EnterCriticalSection(&F2.cs);
            SetLastError(0);
            r = p_SleepConditionVariableCS(&F2.cv, &F2.cs, (d & 1) ? 1 : 0);
            e = r ? 0 : GetLastError();
            LeaveCriticalSection(&F2.cs);
            snprintf(v, vn, "cvcs:%lu:%d,e%lu", H(d & 1), r, H(e));
        } else {
            if (d & 1) p_WakeAllConditionVariable(&F2.cv);
            else p_WakeConditionVariable(&F2.cv);
            snprintf(v, vn, "cvwake:%lu", H(d & 1));
        }
    } else if (op == 12) {
        DWORD res = 7, w;
        F2.cv_ready = 0;
        F2.cv_pred = 0;
        HANDLE th = CreateThread(NULL, 0, cv_waiter, NULL, 0, NULL);
        int spins = 0;
        for (; th && spins < 2000; spins++) { /* the waiter sleeps on the CV once it set cv_ready and released the CS */
            EnterCriticalSection(&F2.cs);
            if (F2.cv_ready) {
                F2.cv_pred = 1;
                if (c & 1) p_WakeAllConditionVariable(&F2.cv); else p_WakeConditionVariable(&F2.cv);
                LeaveCriticalSection(&F2.cs);
                break;
            }
            LeaveCriticalSection(&F2.cs);
            Sleep(1);
        }
        w = th ? WaitForSingleObject(th, 10000) : WAIT_FAILED;
        if (th) { GetExitCodeThread(th, &res); CloseHandle(th); }
        snprintf(v, vn, "cvpair:%lu:%d:%lu:%lu", H(c & 1), spins < 2000, H(w), H(res));
    } else if (op >= 13 && op <= 15) {
        int k = (int)(b & 1);
        LONG cbs = F2.io_cb;
        if (F2.io_dead[k]) { snprintf(v, vn, "initonce:%lu,i%d:dead", H(op), k); return; }
        if ((d & 31) == 31) { /* reset (nobody else uses it) */
            p_InitOnceInitialize(&F2.io[k]);
            F2.io_sync[k] = 0;
            snprintf(v, vn, "ioreset:i%d", k);
            return;
        }
        if (op == 13) {
            F2.io_cb_ret = (c & 3) != 3;
            if (F2.io_sync[k]) { snprintf(v, vn, "ioexec:i%d:skip-pending", k); return; }
            if (!io_call(0, k, c & 0xF)) { F2.io_dead[k] = 1; snprintf(v, vn, "ioexec:i%d:blocked", k); return; }
            snprintf(v, vn, "ioexec:i%d,ret%d:%d,e%lu:%lX:cb%ld", k, F2.io_cb_ret, F2.h_r, H(F2.h_err), H((ULONG_PTR)F2.h_ctx), (long)(F2.io_cb - cbs));
        } else if (op == 14) {
            static const DWORD kFl[5] = { 0, INIT_ONCE_ASYNC, INIT_ONCE_CHECK_ONLY, INIT_ONCE_ASYNC | INIT_ONCE_CHECK_ONLY, 8 };
            DWORD fl = kFl[c % 5];
            if (fl == 0 && F2.io_sync[k]) { snprintf(v, vn, "iobegin:i%d:skip-pending", k); return; }
            if (!io_call(1, k, fl)) { F2.io_dead[k] = 1; snprintf(v, vn, "iobegin:i%d,%lX:blocked", k, H(fl)); return; }
            if (fl == 0 && F2.h_r && F2.h_pending == TRUE) F2.io_sync[k] = 1;
            snprintf(v, vn, "iobegin:i%d,%lX:%d,e%lu:p%d:%lX", k, H(fl), F2.h_r, H(F2.h_err), F2.h_r ? F2.h_pending : -1,
                     H(F2.h_r && !F2.h_pending ? (ULONG_PTR)F2.h_ctx : 0));
        } else {
            static const DWORD kFl[5] = { 0, INIT_ONCE_ASYNC, INIT_ONCE_INIT_FAILED, INIT_ONCE_ASYNC | INIT_ONCE_INIT_FAILED, 8 };
            static const ULONG_PTR kCtx[3] = { 0x40, 0x13, 0 };
            DWORD fl = kFl[c % 5];
            SetLastError(0);
            r = p_InitOnceComplete(&F2.io[k], fl, (void *)kCtx[(c >> 3) % 3]);
            e = r ? 0 : GetLastError();
            if (r && !(fl & INIT_ONCE_ASYNC)) F2.io_sync[k] = 0;
            snprintf(v, vn, "iocomplete:i%d,%lX,%lX:%d,e%lu", k, H(fl), H(kCtx[(c >> 3) % 3]), r, H(e));
        }
    } else if (op == 16) {
        int k = (int)(c % 3);
        if (k == 0) {
            if (F2.work) p_CloseThreadpoolWork(F2.work);
            SetLastError(0);
            F2.work = p_CreateThreadpoolWork(tp_cb, (void *)(ULONG_PTR)(1 + (d & 3)), NULL);
            e = F2.work ? 0 : GetLastError();
            snprintf(v, vn, "tpnew:%lu:%d,e%lu", H(1 + (d & 3)), F2.work != NULL, H(e));
        } else if (!F2.work) {
            snprintf(v, vn, "tp:%d:nowork", k);
        } else if (k == 1) {
            int n = 1 + (int)(d % 5);
            LONG before = F2.tp_cnt;
            for (int i = 0; i < n; i++) p_SubmitThreadpoolWork(F2.work);
            p_WaitForThreadpoolWorkCallbacks(F2.work, FALSE);
            LONG mid = F2.tp_cnt;
            p_WaitForThreadpoolWorkCallbacks(F2.work, TRUE); /* nothing pending any more: cancelling is a no-op */
            snprintf(v, vn, "tpsubmit:%d:%ld:%ld", n, (long)(mid - before), (long)(F2.tp_cnt - mid));
        } else {
            p_CloseThreadpoolWork(F2.work);
            F2.work = NULL;
            snprintf(v, vn, "tpclose");
        }
    } else if (op == 17) {
        TP_CALLBACK_ENVIRON env;
        PTP_CLEANUP_GROUP cg;
        PTP_WORK w[2] = { NULL, NULL };
        int nw = 1 + (int)(c & 1), sub = (int)(d % 4);
        LONG before = F2.tp_cnt;
        SetLastError(0);
        cg = p_CreateThreadpoolCleanupGroup();
        e = cg ? 0 : GetLastError();
        if (!cg) { snprintf(v, vn, "tpcg:create:e%lu", H(e)); return; }
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);
        for (int i = 0; i < nw; i++) {
            w[i] = p_CreateThreadpoolWork(tp_cb, (void *)(ULONG_PTR)(10 * (i + 1)), &env);
            for (int j = 0; w[i] && j < sub; j++) p_SubmitThreadpoolWork(w[i]);
        }
        /* cancel only when nothing was submitted: otherwise how many callbacks ran first would be a race */
        p_CloseThreadpoolCleanupGroupMembers(cg, sub == 0 && (d & 4), NULL);
        p_CloseThreadpoolCleanupGroup(cg);
        DestroyThreadpoolEnvironment(&env);
        snprintf(v, vn, "tpcg:%d,%d:%d%d:%ld", nw, sub, w[0] != NULL, w[1] != NULL, (long)(F2.tp_cnt - before));
    } else {
        int k = (int)(c % 3);
        if (k == 0) snprintf(v, vn, "isfiber:%d:%d", p_IsThreadAFiber(), F2.is_fiber);
        else if (k == 1) {
            SetLastError(0);
            void *x = p_FlsGetValue(0x7FFF);
            snprintf(v, vn, "flsbad:%lX,e%lu", H((ULONG_PTR)x), H(GetLastError()));
        } else {
            SetLastError(0);
            r = p_FlsFree(0x7FFF);
            snprintf(v, vn, "flsfreebad:%d,e%lu", r, H(r ? 0 : GetLastError()));
        }
    }
}

static void fuzz_k32_fiber_tls(void)
{
    const uint64_t seed = 0x9002F1BE77150002ULL;
    HMODULE mk = GetModuleHandleW(L"kernel32.dll");
    int ok;
    LOAD(mk, ConvertThreadToFiberEx); LOAD(mk, ConvertFiberToThread); LOAD(mk, CreateFiberEx); LOAD(mk, SwitchToFiber); LOAD(mk, DeleteFiber);
    LOAD(mk, IsThreadAFiber); LOAD(mk, FlsAlloc); LOAD(mk, FlsSetValue); LOAD(mk, FlsGetValue); LOAD(mk, FlsFree); LOAD(mk, TlsAlloc);
    LOAD(mk, TlsSetValue); LOAD(mk, TlsGetValue); LOAD(mk, TlsFree); LOAD(mk, InitializeSRWLock); LOAD(mk, AcquireSRWLockShared);
    LOAD(mk, AcquireSRWLockExclusive); LOAD(mk, TryAcquireSRWLockShared); LOAD(mk, TryAcquireSRWLockExclusive); LOAD(mk, ReleaseSRWLockShared);
    LOAD(mk, ReleaseSRWLockExclusive); LOAD(mk, InitializeConditionVariable); LOAD(mk, SleepConditionVariableSRW);
    LOAD(mk, SleepConditionVariableCS); LOAD(mk, WakeConditionVariable); LOAD(mk, WakeAllConditionVariable); LOAD(mk, InitOnceInitialize);
    LOAD(mk, InitOnceExecuteOnce); LOAD(mk, InitOnceBeginInitialize); LOAD(mk, InitOnceComplete); LOAD(mk, CreateThreadpoolWork);
    LOAD(mk, SubmitThreadpoolWork); LOAD(mk, WaitForThreadpoolWorkCallbacks); LOAD(mk, CloseThreadpoolWork);
    LOAD(mk, CreateThreadpoolCleanupGroup); LOAD(mk, CloseThreadpoolCleanupGroupMembers); LOAD(mk, CloseThreadpoolCleanupGroup);
    ok = p_ConvertThreadToFiberEx && p_ConvertFiberToThread && p_CreateFiberEx && p_SwitchToFiber && p_DeleteFiber && p_IsThreadAFiber &&
         p_FlsAlloc && p_FlsSetValue && p_FlsGetValue && p_FlsFree && p_TlsAlloc && p_TlsSetValue && p_TlsGetValue && p_TlsFree &&
         p_InitializeSRWLock && p_AcquireSRWLockShared && p_AcquireSRWLockExclusive && p_TryAcquireSRWLockShared &&
         p_TryAcquireSRWLockExclusive && p_ReleaseSRWLockShared && p_ReleaseSRWLockExclusive && p_InitializeConditionVariable &&
         p_SleepConditionVariableSRW && p_SleepConditionVariableCS && p_WakeConditionVariable && p_WakeAllConditionVariable &&
         p_InitOnceInitialize && p_InitOnceExecuteOnce && p_InitOnceBeginInitialize && p_InitOnceComplete && p_CreateThreadpoolWork &&
         p_SubmitThreadpoolWork && p_WaitForThreadpoolWorkCallbacks && p_CloseThreadpoolWork && p_CreateThreadpoolCleanupGroup &&
         p_CloseThreadpoolCleanupGroupMembers && p_CloseThreadpoolCleanupGroup;
    memset(&F2, 0, sizeof(F2));
    InitializeCriticalSection(&F2.cs);
    if (ok) {
        p_InitializeSRWLock(&F2.srw);
        p_InitializeConditionVariable(&F2.cv);
        p_InitOnceInitialize(&F2.io[0]);
        p_InitOnceInitialize(&F2.io[1]);
    }
    run_domain("k32_fiber_tls", seed, 19, ok, "noapi", fib_step);
    if (!ok) { DeleteCriticalSection(&F2.cs); return; }
    while (F2.sh) { p_ReleaseSRWLockShared(&F2.srw); F2.sh--; }
    if (F2.ex) p_ReleaseSRWLockExclusive(&F2.srw);
    for (int i = 0; i < 3; i++) {
        if (F2.fib[i]) p_DeleteFiber(F2.fib[i]);
        if (F2.fls_ok[i]) p_FlsFree(F2.fls[i]);
        if (F2.tls_ok[i]) p_TlsFree(F2.tls[i]);
    }
    if (F2.work) p_CloseThreadpoolWork(F2.work);
    if (F2.is_fiber) p_ConvertFiberToThread();
    DeleteCriticalSection(&F2.cs);
}

/* =========================================================================
 * DOMAIN 3: user32 MDI frame/client/children, in-memory dialogs and menus (200 steps)
 * ========================================================================= */
/* Every window stays hidden (no WS_VISIBLE on the frame or dialogs, WM_INITDIALOG returns FALSE), so nothing is activated
 * or focused. Windows and menus are logged by role (F frame, C client, m0-m3 children, D dialog, dN control, FM/FM2/WM/WM2
 * frame and window menus, M0-M2 menu slots), never by handle. Posted messages are drained after every step. */
static ATOM (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static BOOL (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefFrameProcW)(HWND, HWND, UINT, WPARAM, LPARAM);
static LRESULT (WINAPI *p_DefMDIChildProcW)(HWND, UINT, WPARAM, LPARAM);
static HWND (WINAPI *p_CreateMDIWindowW)(LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HINSTANCE, LPARAM);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_PeekMessageW)(MSG *, HWND, UINT, UINT, UINT);
static LRESULT (WINAPI *p_DispatchMessageW)(const MSG *);
static BOOL (WINAPI *p_IsWindow)(HWND);
static BOOL (WINAPI *p_IsZoomed)(HWND);
static BOOL (WINAPI *p_IsIconic)(HWND);
static int (WINAPI *p_GetWindowTextW)(HWND, LPWSTR, int);
static HWND (WINAPI *p_CreateDialogIndirectParamW)(HINSTANCE, const void *, HWND, DLGPROC, LPARAM);
static HWND (WINAPI *p_GetDlgItem)(HWND, int);
static UINT (WINAPI *p_GetDlgItemInt)(HWND, int, BOOL *, BOOL);
static BOOL (WINAPI *p_SetDlgItemInt)(HWND, int, UINT, BOOL);
static UINT (WINAPI *p_GetDlgItemTextW)(HWND, int, LPWSTR, int);
static BOOL (WINAPI *p_SetDlgItemTextW)(HWND, int, LPCWSTR);
static BOOL (WINAPI *p_CheckDlgButton)(HWND, int, UINT);
static UINT (WINAPI *p_IsDlgButtonChecked)(HWND, int);
static BOOL (WINAPI *p_CheckRadioButton)(HWND, int, int, int);
static LRESULT (WINAPI *p_SendDlgItemMessageW)(HWND, int, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_MapDialogRect)(HWND, RECT *);
static HWND (WINAPI *p_GetNextDlgTabItem)(HWND, HWND, BOOL);
static HWND (WINAPI *p_GetNextDlgGroupItem)(HWND, HWND, BOOL);
static int (WINAPI *p_GetDlgCtrlID)(HWND);
static HWND (WINAPI *p_GetParent)(HWND);
static HMENU (WINAPI *p_CreateMenu)(void);
static HMENU (WINAPI *p_CreatePopupMenu)(void);
static BOOL (WINAPI *p_InsertMenuItemW)(HMENU, UINT, BOOL, const MENUITEMINFOW *);
static BOOL (WINAPI *p_GetMenuItemInfoW)(HMENU, UINT, BOOL, MENUITEMINFOW *);
static int (WINAPI *p_GetMenuItemCount)(HMENU);
static BOOL (WINAPI *p_CheckMenuRadioItem)(HMENU, UINT, UINT, UINT, UINT);
static UINT (WINAPI *p_GetMenuState)(HMENU, UINT, UINT);
static BOOL (WINAPI *p_SetMenu)(HWND, HMENU);
static HMENU (WINAPI *p_GetMenu)(HWND);
static BOOL (WINAPI *p_DestroyMenu)(HMENU);
static BOOL (WINAPI *p_DeleteMenu)(HMENU, UINT, UINT);
static BOOL (WINAPI *p_RemoveMenu)(HMENU, UINT, UINT);
static int (WINAPI *p_GetMenuStringW)(HMENU, UINT, LPWSTR, int, UINT);
static BOOL (WINAPI *p_AppendMenuW)(HMENU, UINT, UINT_PTR, LPCWSTR);
static BOOL (WINAPI *p_IsMenu)(HMENU);

static struct {
    HWND frame, client, m[4], dlg;
    HMENU fm, fm2, wm, wm2, ms[3];
    int initdlg;
    LPARAM init_lp;
} U3;

static LRESULT CALLBACK u3_frame_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return p_DefFrameProcW(h, U3.client, m, w, l);
}

static LRESULT CALLBACK u3_child_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return p_DefMDIChildProcW(h, m, w, l);
}

static INT_PTR CALLBACK u3_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h;
    (void)w;
    if (m == WM_INITDIALOG) { U3.initdlg++; U3.init_lp = l; }
    return FALSE; /* never take the focus */
}

static void u3_drain(void)
{
    MSG msg;
    for (int i = 0; i < 200 && p_PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE); i++) p_DispatchMessageW(&msg);
}

static const char *u3_who(HWND h, char *buf, size_t bn)
{
    if (!h) return "0";
    if (h == U3.frame) return "F";
    if (h == U3.client) return "C";
    if (h == U3.dlg && h) return "D";
    for (int i = 0; i < 4; i++) if (h == U3.m[i]) { snprintf(buf, bn, "m%d", i); return buf; }
    if (U3.dlg && p_GetParent(h) == U3.dlg) { snprintf(buf, bn, "d%d", p_GetDlgCtrlID(h)); return buf; }
    return "?";
}

static const char *u3_menu(HMENU m, char *buf, size_t bn)
{
    if (!m) return "0";
    if (m == U3.fm) return "FM";
    if (m == U3.fm2) return "FM2";
    if (m == U3.wm) return "WM";
    if (m == U3.wm2) return "WM2";
    for (int i = 0; i < 3; i++) if (m == U3.ms[i]) { snprintf(buf, bn, "M%d", i); return buf; }
    return "?";
}

/* frame menu item count, window-list count + last entry, frame title */
static void u3_frame_state(char *o, size_t on)
{
    WCHAR t[96], ws[64];
    char a[96], b[64], mb[8];
    HMENU cur = p_GetMenu(U3.frame);
    HMENU wl = cur == U3.fm2 ? U3.wm2 : U3.wm;
    int nf = cur ? p_GetMenuItemCount(cur) : -1, nw = p_GetMenuItemCount(wl);
    t[0] = ws[0] = 0;
    p_GetWindowTextW(U3.frame, t, 96);
    if (nw > 0) p_GetMenuStringW(wl, (UINT)(nw - 1), ws, 64, MF_BYPOSITION);
    w2a(t, 90, a, sizeof(a));
    w2a(ws, 60, b, sizeof(b));
    snprintf(o, on, "%s,nf%d,nw%d,%s|%s", u3_menu(cur, mb, sizeof(mb)), nf, nw, b, a);
}

static void u3_active(char *o, size_t on)
{
    BOOL mx = 7;
    char wb[8];
    HWND a = (HWND)p_SendMessageW(U3.client, WM_MDIGETACTIVE, 0, (LPARAM)&mx);
    snprintf(o, on, "act=%s,mx%d", u3_who(a, wb, sizeof(wb)), mx);
}

/* In-memory DLGTEMPLATE: up to 8 controls (edit, checkbox, 2 radios, 3-state, static, sorted listbox, OK). */
static int u3_template(WORD *t, int font, int child, int nctl)
{
    static const struct { WORD id, cls; DWORD style; const WCHAR *text; } kCtl[8] = {
        { 100, 0x81, ES_AUTOHSCROLL | WS_TABSTOP | WS_BORDER, L"12" },
        { 101, 0x80, BS_AUTOCHECKBOX | WS_TABSTOP, L"Check" },
        { 102, 0x80, BS_AUTORADIOBUTTON | WS_GROUP | WS_TABSTOP, L"R1" },
        { 103, 0x80, BS_AUTORADIOBUTTON, L"R2" },
        { 104, 0x80, BS_AUTO3STATE | WS_GROUP | WS_TABSTOP, L"Tri" },
        { 105, 0x82, SS_LEFT | WS_GROUP, L"Label:" },
        { 106, 0x83, LBS_SORT | LBS_NOTIFY | WS_VSCROLL | WS_TABSTOP | WS_BORDER, L"" },
        { IDOK, 0x80, BS_DEFPUSHBUTTON | WS_TABSTOP, L"OK" },
    };
    int n = 0;
    DWORD style = (child ? (DS_CONTROL | WS_CHILD) : (WS_POPUP | WS_CAPTION | WS_SYSMENU)) | (font ? DS_SETFONT : 0);
    memcpy(t + n, &style, 4); n += 2;
    t[n++] = 0; t[n++] = 0;                       /* dwExtendedStyle */
    t[n++] = (WORD)nctl;
    t[n++] = 10; t[n++] = 10; t[n++] = 200; t[n++] = 120;
    t[n++] = 0; t[n++] = 0;                       /* no menu, default class */
    for (const WCHAR *s = L"sw90 dialog"; ; s++) { t[n++] = *s; if (!*s) break; }
    if (font) { t[n++] = 8; for (const WCHAR *s = L"MS Shell Dlg"; ; s++) { t[n++] = *s; if (!*s) break; } }
    for (int i = 0; i < nctl; i++) {
        if (n & 1) t[n++] = 0;                    /* DWORD alignment */
        DWORD cs = kCtl[i].style | WS_CHILD | WS_VISIBLE;
        memcpy(t + n, &cs, 4); n += 2;
        t[n++] = 0; t[n++] = 0;
        t[n++] = 5; t[n++] = (WORD)(5 + 14 * i); t[n++] = 80; t[n++] = (WORD)(kCtl[i].cls == 0x83 ? 40 : 12);
        t[n++] = kCtl[i].id;
        t[n++] = 0xFFFF; t[n++] = kCtl[i].cls;
        for (const WCHAR *s = kCtl[i].text; ; s++) { t[n++] = *s; if (!*s) break; }
        t[n++] = 0;                               /* no creation data */
    }
    return n;
}

static void u3_destroy_menu_slot(int i)
{
    if (!U3.ms[i]) return;
    if (p_GetMenu(U3.frame) == U3.ms[i]) p_SetMenu(U3.frame, U3.fm);
    if (U3.dlg && p_GetMenu(U3.dlg) == U3.ms[i]) p_SetMenu(U3.dlg, NULL);
    p_DestroyMenu(U3.ms[i]);
    U3.ms[i] = NULL;
}

static void mdi_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[96], wb[8], wb2[8];
    LRESULT lr;
    int sl = (int)(b % 4);
    HINSTANCE hi = GetModuleHandleW(NULL);
    if (op == 0 || op == 1) {
        static const DWORD kSt[5] = { 0, WS_MAXIMIZE, WS_MINIMIZE, WS_VSCROLL | WS_HSCROLL, WS_DISABLED };
        WCHAR title[8] = L"Child 0";
        DWORD st = kSt[c % 5];
        HWND h;
        if (U3.m[sl]) { p_SendMessageW(U3.client, WM_MDIDESTROY, (WPARAM)U3.m[sl], 0); U3.m[sl] = NULL; }
        title[6] = (WCHAR)('0' + sl);
        if (op == 0) {
            MDICREATESTRUCTW mc;
            memset(&mc, 0, sizeof(mc));
            mc.szClass = L"SW90Child";
            mc.szTitle = title;
            mc.hOwner = hi;
            mc.x = mc.y = mc.cx = mc.cy = (int)CW_USEDEFAULT;
            mc.style = st;
            mc.lParam = (LPARAM)a;
            h = (HWND)p_SendMessageW(U3.client, WM_MDICREATE, 0, (LPARAM)&mc);
        } else {
            h = p_CreateMDIWindowW((d & 7) == 7 ? L"SW90NoSuchClass" : L"SW90Child", title, st, (int)CW_USEDEFAULT, (int)CW_USEDEFAULT,
                                   (int)CW_USEDEFAULT, (int)CW_USEDEFAULT, U3.client, hi, (LPARAM)a);
        }
        U3.m[sl] = h;
        u3_drain();
        u3_active(s2, sizeof(s2));
        u3_frame_state(s1, sizeof(s1));
        snprintf(v, vn, "%s:m%d,%lX:%d:z%d,i%d,id%d:%s:%s", op ? "mdiwin" : "mdicreate", sl, H(st), h != NULL, h ? p_IsZoomed(h) : -1,
                 h ? p_IsIconic(h) : -1, h ? p_GetDlgCtrlID(h) - 0xFF00 : -1, s2, s1);
    } else if (op >= 2 && op <= 7) {
        HWND h = (d & 15) == 15 ? NULL : U3.m[sl];
        if (op == 2) lr = p_SendMessageW(U3.client, WM_MDIACTIVATE, (WPARAM)h, 0);
        else if (op == 3) lr = 0;
        else if (op == 4) lr = p_SendMessageW(U3.client, WM_MDINEXT, (WPARAM)h, (LPARAM)(c & 1));
        else if (op == 5) lr = p_SendMessageW(U3.client, WM_MDIMAXIMIZE, (WPARAM)h, 0);
        else if (op == 6) lr = p_SendMessageW(U3.client, WM_MDIRESTORE, (WPARAM)h, 0);
        else {
            lr = p_SendMessageW(U3.client, WM_MDIDESTROY, (WPARAM)h, 0);
            if (h) for (int i = 0; i < 4; i++) if (U3.m[i] == h) U3.m[i] = NULL;
        }
        u3_drain();
        u3_active(s2, sizeof(s2));
        u3_frame_state(s1, sizeof(s1));
        snprintf(v, vn, "mdimsg:%lu,m%d,%d:%ld:z%d:%s:%s", H(op), sl, h != NULL, (long)lr, h && p_IsWindow(h) ? p_IsZoomed(h) : -1, s2, s1);
    } else if (op == 8) {
        static const int kPick[4] = { 0, 1, 2, 3 }; /* frame menu: FM, FM2, NULL, keep; window menu: WM, WM2, NULL */
        int fk = kPick[c % 4], wk = (int)((c >> 2) % 3);
        HMENU fm = fk == 0 ? U3.fm : fk == 1 ? U3.fm2 : NULL, wm = wk == 0 ? U3.wm : wk == 1 ? U3.wm2 : NULL;
        if (fk == 3) {
            lr = p_SendMessageW(U3.client, WM_MDIREFRESHMENU, 0, 0);
        } else {
            lr = p_SendMessageW(U3.client, WM_MDISETMENU, (WPARAM)fm, (LPARAM)wm);
            if (d & 1) p_SendMessageW(U3.client, WM_MDIREFRESHMENU, 0, 0);
        }
        u3_drain();
        u3_frame_state(s1, sizeof(s1));
        snprintf(v, vn, "mdisetmenu:f%d,w%d,r%lu:%s:%s", fk, wk, H(d & 1), u3_menu((HMENU)lr, wb, sizeof(wb)), s1);
    } else if (op == 9) {
        static const UINT kMsg[4] = { WM_MDICASCADE, WM_MDITILE, WM_MDIICONARRANGE, WM_MDITILE };
        static const WPARAM kW[4] = { 0, MDITILE_VERTICAL, 0, MDITILE_HORIZONTAL | MDITILE_SKIPDISABLED };
        lr = p_SendMessageW(U3.client, kMsg[c % 4], kW[c % 4], 0);
        u3_drain();
        u3_active(s2, sizeof(s2));
        snprintf(v, vn, "mdiarrange:%lu:%ld:%s", H(c % 4), (long)lr, s2);
    } else if (op == 10) {
        WORD tmpl[512];
        int font = (int)(c & 1), child = (int)((c >> 1) & 1), nctl = (c & 0x1C) ? 8 : (int)(d % 8);
        HWND owner = child ? U3.frame : ((c >> 5) & 1) ? U3.frame : NULL;
        if (U3.dlg) p_DestroyWindow(U3.dlg);
        U3.dlg = NULL;
        u3_template(tmpl, font, child, nctl);
        U3.initdlg = 0;
        U3.init_lp = 0;
        SetLastError(0);
        U3.dlg = p_CreateDialogIndirectParamW(hi, tmpl, owner, u3_dlg_proc, (LPARAM)(0x1234 + a));
        DWORD e = U3.dlg ? 0 : GetLastError();
        int nfound = 0;
        static const int kIds[8] = { 100, 101, 102, 103, 104, 105, 106, IDOK };
        for (int i = 0; U3.dlg && i < 8; i++) nfound += p_GetDlgItem(U3.dlg, kIds[i]) != NULL;
        u3_drain();
        snprintf(v, vn, "dlgnew:f%d,c%d,n%d,o%d:%d,e%lu:init%d,lp%d:items%d", font, child, nctl, owner != NULL, U3.dlg != NULL, H(e), U3.initdlg,
                 U3.init_lp == (LPARAM)(0x1234 + a), nfound);
    } else if (op >= 16) {
        int ms = (int)(a % 3);
        if (op == 16) {
            u3_destroy_menu_slot(ms);
            U3.ms[ms] = (c & 1) ? p_CreatePopupMenu() : p_CreateMenu();
            int ins = 0;
            for (int i = 0; U3.ms[ms] && i < (int)(d % 6); i++) {
                MENUITEMINFOW mi;
                WCHAR txt[8] = L"&Item 0";
                memset(&mi, 0, sizeof(mi));
                mi.cbSize = (i == 4 && (c & 2)) ? 0 : sizeof(mi);
                mi.fMask = MIIM_ID | MIIM_STRING | MIIM_FTYPE | MIIM_STATE;
                mi.fType = (i == 2) ? MFT_RADIOCHECK : (i == 3 && (c & 4)) ? MFT_SEPARATOR : MFT_STRING;
                mi.fState = (i == 1) ? MFS_GRAYED : 0;
                mi.wID = 300u + (UINT)i;
                txt[6] = (WCHAR)('0' + i);
                mi.dwTypeData = txt;
                if (i == 5) { mi.fMask |= MIIM_SUBMENU; mi.hSubMenu = p_CreatePopupMenu(); p_AppendMenuW(mi.hSubMenu, MF_STRING, 399, L"Sub"); }
                ins += p_InsertMenuItemW(U3.ms[ms], (c & 8) ? 0 : 0xFFFFu, TRUE, &mi) ? 1 : 0;
            }
            snprintf(v, vn, "menunew:M%d,%lu,%lu:%d:ins%d:n%d", ms, H(c & 1), H(d % 6), U3.ms[ms] != NULL, ins,
                     U3.ms[ms] ? p_GetMenuItemCount(U3.ms[ms]) : -2);
        } else if (op == 17) {
            static const UINT kMask[4] = { MIIM_ID | MIIM_STRING | MIIM_FTYPE | MIIM_STATE, MIIM_STRING, MIIM_TYPE, MIIM_SUBMENU | MIIM_ID };
            HMENU m = (d & 7) == 7 ? U3.fm : (d & 7) == 6 ? (HMENU)(ULONG_PTR)0x4321 : U3.ms[ms];
            MENUITEMINFOW mi;
            WCHAR txt[32];
            int bypos = (int)(c & 1);
            UINT item = bypos ? (c >> 1) % 7 : 300u + (c >> 1) % 7;
            int cchk = (int)((c >> 4) % 3); /* 0: NULL buffer (length query), 1: 32, 2: 3 */
            memset(&mi, 0, sizeof(mi));
            mi.cbSize = (c & 0x80) ? (UINT)offsetof(MENUITEMINFOW, hbmpItem) : sizeof(mi);
            if ((c & 0x300) == 0x300) mi.cbSize = 4;
            mi.fMask = kMask[(c >> 10) % 4];
            for (int i = 0; i < 32; i++) txt[i] = 0x2A;
            mi.dwTypeData = cchk ? txt : NULL;
            mi.cch = cchk == 1 ? 32 : cchk == 2 ? 3 : 0;
            SetLastError(0);
            BOOL r = p_GetMenuItemInfoW(m, item, bypos, &mi);
            DWORD e = r ? 0 : GetLastError();
            w2a(cchk && r ? txt : NULL, 30, s2, sizeof(s2));
            snprintf(v, vn, "menuinfo:%s,%u,p%d,c%d,sz%u,m%X:%d,e%lu:id%u,t%X,s%X,cch%u,sub%d:%s", u3_menu(m, wb, sizeof(wb)), item, bypos, cchk,
                     mi.cbSize, mi.fMask, r, H(e), r ? mi.wID : 0, r ? mi.fType : 0, r ? mi.fState : 0, r ? mi.cch : 0, r ? mi.hSubMenu != NULL : -1, s2);
        } else if (op == 18) {
            HMENU m = (d & 7) == 7 ? (HMENU)(ULONG_PTR)0x4321 : U3.ms[ms];
            UINT bypos = (c & 1) ? MF_BYPOSITION : MF_BYCOMMAND;
            UINT f = bypos ? (c >> 1) % 4 : 300u + (c >> 1) % 4, l = bypos ? (c >> 3) % 6 : 300u + (c >> 3) % 6;
            UINT chk = bypos ? (c >> 6) % 6 : 300u + (c >> 6) % 6;
            SetLastError(0);
            BOOL r = p_CheckMenuRadioItem(m, f, l, chk, bypos);
            DWORD e = r ? 0 : GetLastError();
            char t[64] = "";
            for (UINT i = 0; i < 6; i++) {
                UINT st = p_GetMenuState(m, i, MF_BYPOSITION);
                char x[12];
                snprintf(x, sizeof(x), "%X,", st);
                strcat(t, x);
            }
            snprintf(v, vn, "menuradio:%s,%u,%u,%u,%u:%d,e%lu:%s", u3_menu(m, wb, sizeof(wb)), f, l, chk, bypos ? 1u : 0u, r, H(e), t);
        } else {
            int k = (int)(c % 5);
            HWND target = (d % 4) == 0 ? U3.frame : (d % 4) == 1 ? U3.m[0] : (d % 4) == 2 ? U3.dlg : U3.client;
            HMENU m = (c & 8) ? NULL : (c & 16) ? U3.fm : U3.ms[ms];
            SetLastError(0);
            BOOL r = 7;
            DWORD e;
            if (k <= 1) {
                if (target && target == U3.frame && !m) m = U3.fm; /* keep the MDI frame menu so WM_MDISETMENU stays meaningful */
                r = target ? p_SetMenu(target, m) : 7;
                e = r == TRUE ? 0 : GetLastError();
                snprintf(s2, sizeof(s2), "set:%s>%s", u3_menu(m, wb, sizeof(wb)), u3_who(target, wb2, sizeof(wb2)));
            } else if (k == 2) {
                r = p_DeleteMenu(U3.ms[ms], (c >> 5) % 6, (c & 0x400) ? MF_BYPOSITION : MF_BYCOMMAND);
                e = r ? 0 : GetLastError();
                snprintf(s2, sizeof(s2), "del:M%d,%lu,%d", ms, H((c >> 5) % 6), (c & 0x400) != 0);
            } else if (k == 3) {
                r = p_RemoveMenu(U3.ms[ms], 300u + (c >> 5) % 6, MF_BYCOMMAND);
                e = r ? 0 : GetLastError();
                snprintf(s2, sizeof(s2), "rm:M%d,%lu", ms, H((c >> 5) % 6));
            } else {
                int had = U3.ms[ms] != NULL;
                u3_destroy_menu_slot(ms);
                e = 0;
                snprintf(s2, sizeof(s2), "destroy:M%d,%d", ms, had);
            }
            HMENU g = target ? p_GetMenu(target) : NULL;
            snprintf(v, vn, "menuop:%s:%d,e%lu:get%s=%s:n%d:%d", s2, r, H(e), u3_who(target, wb2, sizeof(wb2)), u3_menu(g, wb, sizeof(wb)),
                     U3.ms[ms] ? p_GetMenuItemCount(U3.ms[ms]) : -2, p_IsMenu(U3.ms[ms]));
        }
    } else if (!U3.dlg) {
        snprintf(v, vn, "dlg:%lu:none", H(op));
    } else if (op == 11) {
        static const UINT kVal[6] = { 0, 42, 0xFFFFFFFFu, 0x80000000u, 2147483647u, 65536 };
        static const int kId[4] = { 100, 105, 101, 999 };
        int id = kId[c % 4], sgn = (int)((c >> 2) & 1), gs = (int)((c >> 3) & 1);
        BOOL tr = 7;
        SetLastError(0);
        BOOL r = p_SetDlgItemInt(U3.dlg, id, kVal[d % 6], sgn);
        DWORD e = r ? 0 : GetLastError();
        UINT got = p_GetDlgItemInt(U3.dlg, id, &tr, gs);
        WCHAR t[32];
        t[0] = 0;
        p_GetDlgItemTextW(U3.dlg, id, t, 32);
        w2a(t, 30, s2, sizeof(s2));
        snprintf(v, vn, "dlgint:%d,%lX,s%d,g%d:%d,e%lu:%lX,t%d:%s", id, H(kVal[d % 6]), sgn, gs, r, H(e), H(got), tr, s2);
    } else if (op == 12) {
        static const WCHAR *const kTxt[8] = { L"123", L"-45", L" 7", L"abc", L"4294967296", L"99999999999", L"", L"+12x" };
        static const int kCch[5] = { 64, 0, 1, 4, 2 };
        static const int kId[3] = { 100, 105, 101 };
        int id = kId[c % 3], cch = kCch[(c >> 2) % 5];
        WCHAR t[80];
        BOOL tr = 7;
        BOOL r = p_SetDlgItemTextW(U3.dlg, id, kTxt[d % 8]);
        for (int i = 0; i < 80; i++) t[i] = 0x2A;
        UINT n = p_GetDlgItemTextW(U3.dlg, id, t, cch);
        UINT si = p_GetDlgItemInt(U3.dlg, id, &tr, TRUE);
        BOOL tr2 = 7;
        UINT ui = p_GetDlgItemInt(U3.dlg, id, &tr2, FALSE);
        w2a(t, 70, s2, sizeof(s2));
        snprintf(v, vn, "dlgtext:%d,%lu,c%d:%d:%u:%s:%ld,%d:%lu,%d", id, H(d % 8), cch, r, n, cch ? s2 : (t[0] == 0x2A ? "untouched" : "touched"),
                 (long)(int)si, tr, H(ui), tr2);
    } else if (op == 13) {
        static const UINT kChk[4] = { BST_CHECKED, BST_UNCHECKED, BST_INDETERMINATE, 7 };
        static const int kId[5] = { 101, 104, 102, 105, 100 };
        int k = (int)(d % 3);
        int id = kId[c % 5];
        BOOL r;
        if (k < 2) r = p_CheckDlgButton(U3.dlg, id, kChk[(c >> 3) % 4]);
        else r = p_CheckRadioButton(U3.dlg, 102, 103, (c & 0x40) ? 103 : 102);
        snprintf(v, vn, "dlgcheck:%d,%d,%lX:%d:%u,%u,%u,%u,%u", k, id, H(kChk[(c >> 3) % 4]), r, p_IsDlgButtonChecked(U3.dlg, 101),
                 p_IsDlgButtonChecked(U3.dlg, 102), p_IsDlgButtonChecked(U3.dlg, 103), p_IsDlgButtonChecked(U3.dlg, 104),
                 p_IsDlgButtonChecked(U3.dlg, 105));
    } else if (op == 14) {
        static const WCHAR *const kItem[5] = { L"delta", L"Alpha", L"charlie", L"bravo", L"alpha" };
        int k = (int)(c % 6);
        if (k == 0) lr = p_SendDlgItemMessageW(U3.dlg, 106, LB_ADDSTRING, 0, (LPARAM)kItem[d % 5]);
        else if (k == 1) lr = p_SendDlgItemMessageW(U3.dlg, 106, LB_FINDSTRING, (WPARAM)-1, (LPARAM)kItem[d % 5]);
        else if (k == 2) lr = p_SendDlgItemMessageW(U3.dlg, 106, LB_DELETESTRING, d % 4, 0);
        else if (k == 3) lr = p_SendDlgItemMessageW(U3.dlg, 100, EM_LIMITTEXT, d % 8, 0);
        else if (k == 4) lr = p_SendDlgItemMessageW(U3.dlg, 100, EM_GETLIMITTEXT, 0, 0);
        else lr = p_SendDlgItemMessageW(U3.dlg, (d & 1) ? 999 : 100, WM_GETTEXTLENGTH, 0, 0);
        LRESULT cnt = p_SendDlgItemMessageW(U3.dlg, 106, LB_GETCOUNT, 0, 0);
        WCHAR t[32];
        t[0] = 0;
        if (cnt > 0) p_SendDlgItemMessageW(U3.dlg, 106, LB_GETTEXT, 0, (LPARAM)t);
        w2a(t, 30, s2, sizeof(s2));
        snprintf(v, vn, "dlgsend:%d,%lu:%ld:n%ld,%s", k, H(d % 8), (long)lr, (long)cnt, s2);
    } else if (op == 15) {
        RECT rc = { 0, 0, (LONG)(4 * (1 + c % 50)), (LONG)(8 * (1 + d % 30)) };
        BOOL r = p_MapDialogRect(U3.dlg, &rc);
        static const int kFrom[4] = { 100, 102, 106, 0 };
        HWND from = kFrom[a % 4] ? p_GetDlgItem(U3.dlg, kFrom[a % 4]) : NULL;
        HWND t1 = p_GetNextDlgTabItem(U3.dlg, from, (BOOL)(b & 1));
        HWND t2 = from ? p_GetNextDlgGroupItem(U3.dlg, from, (BOOL)((b >> 1) & 1)) : NULL;
        snprintf(v, vn, "dlgmap:%d:%ld,%ld:tab%d,%lu>%s:grp%lu>%s", r, (long)rc.right, (long)rc.bottom, kFrom[a % 4], H(b & 1),
                 u3_who(t1, wb, sizeof(wb)), H((b >> 1) & 1), u3_who(t2, wb2, sizeof(wb2)));
    }
    u3_drain();
}

static void fuzz_u32_mdi_dlg(void)
{
    const uint64_t seed = 0x9003AD1D1A100003ULL;
    HMODULE mu = LoadLibraryA("user32.dll");
    HINSTANCE hi = GetModuleHandleW(NULL);
    int ok, cf = 0, cc = 0;
    char stage[48] = "noapi";
    LOAD(mu, RegisterClassExW); LOAD(mu, UnregisterClassW); LOAD(mu, CreateWindowExW); LOAD(mu, DestroyWindow); LOAD(mu, DefFrameProcW);
    LOAD(mu, DefMDIChildProcW); LOAD(mu, CreateMDIWindowW); LOAD(mu, SendMessageW); LOAD(mu, PeekMessageW); LOAD(mu, DispatchMessageW);
    LOAD(mu, IsWindow); LOAD(mu, IsZoomed); LOAD(mu, IsIconic); LOAD(mu, GetWindowTextW); LOAD(mu, CreateDialogIndirectParamW);
    LOAD(mu, GetDlgItem); LOAD(mu, GetDlgItemInt); LOAD(mu, SetDlgItemInt); LOAD(mu, GetDlgItemTextW); LOAD(mu, SetDlgItemTextW);
    LOAD(mu, CheckDlgButton); LOAD(mu, IsDlgButtonChecked); LOAD(mu, CheckRadioButton); LOAD(mu, SendDlgItemMessageW); LOAD(mu, MapDialogRect);
    LOAD(mu, GetNextDlgTabItem); LOAD(mu, GetNextDlgGroupItem); LOAD(mu, GetDlgCtrlID); LOAD(mu, GetParent); LOAD(mu, CreateMenu);
    LOAD(mu, CreatePopupMenu); LOAD(mu, InsertMenuItemW); LOAD(mu, GetMenuItemInfoW); LOAD(mu, GetMenuItemCount); LOAD(mu, CheckMenuRadioItem);
    LOAD(mu, GetMenuState); LOAD(mu, SetMenu); LOAD(mu, GetMenu); LOAD(mu, DestroyMenu); LOAD(mu, DeleteMenu); LOAD(mu, RemoveMenu);
    LOAD(mu, GetMenuStringW); LOAD(mu, AppendMenuW); LOAD(mu, IsMenu);
    ok = p_RegisterClassExW && p_UnregisterClassW && p_CreateWindowExW && p_DestroyWindow && p_DefFrameProcW && p_DefMDIChildProcW &&
         p_CreateMDIWindowW && p_SendMessageW && p_PeekMessageW && p_DispatchMessageW && p_IsWindow && p_IsZoomed && p_IsIconic &&
         p_GetWindowTextW && p_CreateDialogIndirectParamW && p_GetDlgItem && p_GetDlgItemInt && p_SetDlgItemInt && p_GetDlgItemTextW &&
         p_SetDlgItemTextW && p_CheckDlgButton && p_IsDlgButtonChecked && p_CheckRadioButton && p_SendDlgItemMessageW && p_MapDialogRect &&
         p_GetNextDlgTabItem && p_GetNextDlgGroupItem && p_GetDlgCtrlID && p_GetParent && p_CreateMenu && p_CreatePopupMenu &&
         p_InsertMenuItemW && p_GetMenuItemInfoW && p_GetMenuItemCount && p_CheckMenuRadioItem && p_GetMenuState && p_SetMenu && p_GetMenu &&
         p_DestroyMenu && p_DeleteMenu && p_RemoveMenu && p_GetMenuStringW && p_AppendMenuW && p_IsMenu;
    memset(&U3, 0, sizeof(U3));
    if (ok) {
        WNDCLASSEXW wc;
        CLIENTCREATESTRUCT ccs;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = u3_frame_proc;
        wc.hInstance = hi;
        wc.lpszClassName = L"SW90Frame";
        cf = p_RegisterClassExW(&wc) != 0;
        wc.lpfnWndProc = u3_child_proc;
        wc.lpszClassName = L"SW90Child";
        cc = p_RegisterClassExW(&wc) != 0;
        U3.fm = p_CreateMenu();
        U3.fm2 = p_CreateMenu();
        U3.wm = p_CreatePopupMenu();
        U3.wm2 = p_CreatePopupMenu();
        p_AppendMenuW(U3.fm, MF_STRING, 200, L"&File");
        p_AppendMenuW(U3.fm, MF_POPUP, (UINT_PTR)U3.wm, L"&Window");
        p_AppendMenuW(U3.fm2, MF_POPUP, (UINT_PTR)U3.wm2, L"&Windows2");
        p_AppendMenuW(U3.wm, MF_STRING, 210, L"&Cascade");
        U3.frame = cf && cc ? p_CreateWindowExW(0, L"SW90Frame", L"sw90", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, 0, 0, 640, 480, NULL, U3.fm, hi, NULL) : NULL;
        memset(&ccs, 0, sizeof(ccs));
        ccs.hWindowMenu = U3.wm;
        ccs.idFirstChild = 0xFF00;
        U3.client = U3.frame ? p_CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_CLIPCHILDREN | WS_VISIBLE, 0, 0, 600, 400, U3.frame,
                                                 (HMENU)(ULONG_PTR)1, hi, &ccs) : NULL;
        if (!U3.client) { ok = 0; snprintf(stage, sizeof(stage), "nowin:%d%d%d", cf, cc, U3.frame != NULL); }
        u3_drain();
    }
    run_domain("u32_mdi_dlg", seed, 20, ok, stage, mdi_step);
    if (U3.dlg) p_DestroyWindow(U3.dlg);
    for (int i = 0; i < 3; i++) if (U3.ms[i]) u3_destroy_menu_slot(i);
    if (U3.frame) p_DestroyWindow(U3.frame); /* destroys the client, the children and the attached frame menu */
    if (p_IsMenu && U3.fm && p_IsMenu(U3.fm)) p_DestroyMenu(U3.fm);
    if (p_IsMenu && U3.fm2 && p_IsMenu(U3.fm2)) p_DestroyMenu(U3.fm2);
    if (ok) u3_drain();
    if (cf) p_UnregisterClassW(L"SW90Frame", hi);
    if (cc) p_UnregisterClassW(L"SW90Child", hi);
}

/* =========================================================================
 * DOMAIN 4: GDI regions, paths, world transforms, mapping and font metrics on a memory DC (200 steps)
 * ========================================================================= */
/* Regions are logged by type, box, rectangle count and a hash of the RGNDATA rectangles; transforms by the exact
 * float bit patterns; fonts by their metrics and face names (these depend on the installed fonts, which are fixed per
 * runner image). */
static HRGN (WINAPI *p_CreateRectRgn)(int, int, int, int);
static HRGN (WINAPI *p_CreateEllipticRgn)(int, int, int, int);
static HRGN (WINAPI *p_CreateRoundRectRgn)(int, int, int, int, int, int);
static HRGN (WINAPI *p_CreatePolygonRgn)(const POINT *, int, int);
static int (WINAPI *p_CombineRgn)(HRGN, HRGN, HRGN, int);
static int (WINAPI *p_OffsetRgn)(HRGN, int, int);
static BOOL (WINAPI *p_EqualRgn)(HRGN, HRGN);
static BOOL (WINAPI *p_PtInRegion)(HRGN, int, int);
static BOOL (WINAPI *p_RectInRegion)(HRGN, const RECT *);
static int (WINAPI *p_GetRgnBox)(HRGN, RECT *);
static DWORD (WINAPI *p_GetRegionData)(HRGN, DWORD, RGNDATA *);
static HRGN (WINAPI *p_ExtCreateRegion)(const XFORM *, DWORD, const RGNDATA *);
static BOOL (WINAPI *p_SetRectRgn)(HRGN, int, int, int, int);
static BOOL (WINAPI *p_DeleteObject)(HGDIOBJ);
static HDC (WINAPI *p_CreateCompatibleDC)(HDC);
static BOOL (WINAPI *p_DeleteDC)(HDC);
static BOOL (WINAPI *p_BeginPath)(HDC);
static BOOL (WINAPI *p_EndPath)(HDC);
static BOOL (WINAPI *p_AbortPath)(HDC);
static BOOL (WINAPI *p_MoveToEx)(HDC, int, int, POINT *);
static BOOL (WINAPI *p_LineTo)(HDC, int, int);
static BOOL (WINAPI *p_PolyBezierTo)(HDC, const POINT *, DWORD);
static BOOL (WINAPI *p_CloseFigure)(HDC);
static BOOL (WINAPI *p_FlattenPath)(HDC);
static BOOL (WINAPI *p_WidenPath)(HDC);
static int (WINAPI *p_GetPath)(HDC, POINT *, BYTE *, int);
static HRGN (WINAPI *p_PathToRegion)(HDC);
static int (WINAPI *p_SetGraphicsMode)(HDC, int);
static BOOL (WINAPI *p_SetWorldTransform)(HDC, const XFORM *);
static BOOL (WINAPI *p_GetWorldTransform)(HDC, XFORM *);
static BOOL (WINAPI *p_ModifyWorldTransform)(HDC, const XFORM *, DWORD);
static BOOL (WINAPI *p_CombineTransform)(XFORM *, const XFORM *, const XFORM *);
static BOOL (WINAPI *p_DPtoLP)(HDC, POINT *, int);
static BOOL (WINAPI *p_LPtoDP)(HDC, POINT *, int);
static int (WINAPI *p_SetMapMode)(HDC, int);
static BOOL (WINAPI *p_SetWindowExtEx)(HDC, int, int, SIZE *);
static BOOL (WINAPI *p_SetViewportExtEx)(HDC, int, int, SIZE *);
static BOOL (WINAPI *p_SetViewportOrgEx)(HDC, int, int, POINT *);
static BOOL (WINAPI *p_GetTextMetricsW)(HDC, TEXTMETRICW *);
static UINT (WINAPI *p_GetOutlineTextMetricsW)(HDC, UINT, OUTLINETEXTMETRICW *);
static DWORD (WINAPI *p_GetGlyphOutlineW)(HDC, UINT, UINT, GLYPHMETRICS *, DWORD, void *, const MAT2 *);
static HFONT (WINAPI *p_CreateFontIndirectW)(const LOGFONTW *);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static HGDIOBJ (WINAPI *p_GetStockObject)(int);
static HPEN (WINAPI *p_ExtCreatePen)(DWORD, DWORD, const LOGBRUSH *, DWORD, const DWORD *);
static int (WINAPI *p_GetTextFaceW)(HDC, int, LPWSTR);

static struct {
    HDC dc;
    HRGN r[4];
    HFONT font;
    HPEN pen;
    HGDIOBJ old_pen, old_font;
} G4;

static uint32_t fbits(float f)
{
    uint32_t u;
    memcpy(&u, &f, 4);
    return u;
}

static void rgn_desc(HRGN h, char *o, size_t on)
{
    union { RGNDATA rd; BYTE b[8192]; } u;
    RECT bx = { 0, 0, 0, 0 };
    if (!h) { snprintf(o, on, "null"); return; }
    int t = p_GetRgnBox(h, &bx);
    DWORD need = p_GetRegionData(h, 0, NULL);
    DWORD got = need && need <= sizeof(u) ? p_GetRegionData(h, need, &u.rd) : 0;
    uint32_t hh = got ? afnv(u.rd.Buffer, u.rd.rdh.nCount * sizeof(RECT)) : 0;
    snprintf(o, on, "t%d,%ld,%ld,%ld,%ld,n%lu,sz%lu#%08X", t, (long)bx.left, (long)bx.top, (long)bx.right, (long)bx.bottom,
             H(got ? u.rd.rdh.nCount : 0), H(need), (unsigned)hh);
}

static void rgn_set(int i, HRGN h)
{
    if (G4.r[i]) p_DeleteObject(G4.r[i]);
    G4.r[i] = h;
}

static void path_desc(char *o, size_t on)
{
    POINT pt[256];
    BYTE ty[256];
    int n = p_GetPath(G4.dc, NULL, NULL, 0);
    DWORD e = n < 0 ? GetLastError() : 0;
    int got = n > 0 && n <= 256 ? p_GetPath(G4.dc, pt, ty, n) : -9;
    uint32_t h = got > 0 ? fnv_acc(afnv(pt, (size_t)got * sizeof(POINT)), ty, (size_t)got) : 0;
    snprintf(o, on, "path%d,e%lu,%d#%08X", n, H(e), got, (unsigned)h);
}

static void xf_desc(const XFORM *x, char *o, size_t on)
{
    snprintf(o, on, "%08lX,%08lX,%08lX,%08lX,%08lX,%08lX", H(fbits(x->eM11)), H(fbits(x->eM12)), H(fbits(x->eM21)), H(fbits(x->eM22)),
             H(fbits(x->eDx)), H(fbits(x->eDy)));
}

static const XFORM kXf[7] = {
    { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f }, { 2.0f, 0.0f, 0.0f, 0.5f, 10.0f, -5.0f }, { 0.0f, 1.0f, -1.0f, 0.0f, 0.0f, 0.0f },
    { 1.0f, 0.5f, 0.25f, 1.0f, 3.5f, 2.25f }, { 1.0f, 2.0f, 2.0f, 4.0f, 0.0f, 0.0f } /* singular */, { 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f },
    { 1e-7f, 0.0f, 0.0f, 1e7f, 1e9f, -1e9f },
};

static void gdi_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200], s2[120];
    int sl = (int)(b % 4);
    BOOL r = 7;
    DWORD e = 0;
    HDC dc = G4.dc;
    if (op == 0) {
        int k = (int)(c % 7);
        int x0 = (int)(a % 40) - 5, y0 = (int)((a >> 6) % 40) - 5, w = (int)(d % 60) - 4, h = (int)((d >> 6) % 50) - 4;
        HRGN rg = NULL;
        SetLastError(0);
        if (k == 0) rg = p_CreateRectRgn(x0, y0, x0 + w, y0 + h);
        else if (k == 1) rg = p_CreateEllipticRgn(x0, y0, x0 + w, y0 + h);
        else if (k == 2) rg = p_CreateRoundRectRgn(x0, y0, x0 + w, y0 + h, (int)(c >> 3) % 20, (int)(c >> 8) % 20);
        else if (k == 3 || k == 4) {
            POINT pt[6];
            int n = (int)((c >> 3) % 7);
            for (int i = 0; i < 6; i++) { pt[i].x = (LONG)((d >> (i * 2)) % 37); pt[i].y = (LONG)((a >> (i * 2)) % 31); }
            rg = p_CreatePolygonRgn(pt, n, k == 3 ? ALTERNATE : WINDING);
        } else if (k == 5) rg = p_CreateRectRgn(x0 + w, y0 + h, x0, y0); /* inverted: normalised */
        else rg = p_CreateRectRgn(x0, y0, x0, y0 + h);                     /* empty */
        e = rg ? 0 : GetLastError();
        rgn_set(sl, rg);
        rgn_desc(rg, s1, sizeof(s1));
        snprintf(v, vn, "rgnnew:r%d,k%d,%d,%d,%d,%d:e%lu:%s", sl, k, x0, y0, w, h, H(e), s1);
    } else if (op == 1) {
        static const int kMode[7] = { RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY, 0, 6 };
        int dst = (int)(d % 4), m = kMode[c % 7];
        HRGN s2r = G4.r[(b >> 2) % 4];
        if (!G4.r[dst]) G4.r[dst] = p_CreateRectRgn(0, 0, 0, 0);
        SetLastError(0);
        int t = p_CombineRgn(G4.r[dst], G4.r[sl], m == RGN_COPY && (c & 8) ? NULL : s2r, m);
        e = t == ERROR ? GetLastError() : 0;
        rgn_desc(G4.r[dst], s1, sizeof(s1));
        snprintf(v, vn, "combine:r%d=r%d,r%lu,m%d:%d,e%lu:%s", dst, sl, H((b >> 2) % 4), m, t, H(e), s1);
    } else if (op == 2) {
        static const int kOff[6] = { 0, 5, -7, 100, 0x7FFFFFF, -0x8000000 };
        int dx = kOff[c % 6], dy = kOff[(c >> 3) % 6];
        if (!G4.r[sl]) { snprintf(v, vn, "offset:r%d:none", sl); return; }
        int t = p_OffsetRgn(G4.r[sl], dx, dy);
        rgn_desc(G4.r[sl], s1, sizeof(s1));
        snprintf(v, vn, "offset:r%d,%d,%d:%d:%s", sl, dx, dy, t, s1);
    } else if (op == 3) {
        HRGN x = G4.r[sl], y = G4.r[(b >> 2) % 4];
        RECT rc;
        rc.left = (LONG)(c % 30) - 3;
        rc.top = (LONG)((c >> 5) % 30) - 3;
        rc.right = rc.left + (LONG)(d % 20) - 2;
        rc.bottom = rc.top + (LONG)((d >> 5) % 20) - 2;
        if (!x || !y) { snprintf(v, vn, "rgnq:none"); return; }
        snprintf(v, vn, "rgnq:r%d,r%lu:eq%d:pt%d,%d:rc%d", sl, H((b >> 2) % 4), p_EqualRgn(x, y), p_PtInRegion(x, (int)(a % 40) - 3, (int)((a >> 6) % 40) - 3),
                 p_PtInRegion(x, (int)rc.left, (int)rc.top), p_RectInRegion(x, &rc));
    } else if (op == 4) {
        union { RGNDATA rd; BYTE b[8192]; } u;
        if (!G4.r[sl]) { snprintf(v, vn, "rgndata:r%d:none", sl); return; }
        DWORD need = p_GetRegionData(G4.r[sl], 0, NULL);
        DWORD sz = (c & 3) == 3 && need > 8 ? need - 8 : need;
        SetLastError(0);
        DWORD got = sz <= sizeof(u) ? p_GetRegionData(G4.r[sl], sz, &u.rd) : 0;
        e = got ? 0 : GetLastError();
        int dst = (int)(d % 4);
        int xk = (int)((c >> 2) % 4); /* 0: NULL xform, 1: identity, 2: scale/offset, 3: shear */
        const XFORM *xf = xk == 0 ? NULL : xk == 1 ? &kXf[0] : xk == 2 ? &kXf[1] : &kXf[3];
        HRGN nr = NULL;
        if (got) {
            SetLastError(0);
            nr = p_ExtCreateRegion(xf, got, &u.rd);
            snprintf(s2, sizeof(s2), "ext%d,e%lu", nr != NULL, H(nr ? 0 : GetLastError()));
        } else snprintf(s2, sizeof(s2), "-");
        int eq = nr && G4.r[sl] ? p_EqualRgn(nr, G4.r[sl]) : -1;
        if (nr) rgn_set(dst, nr);
        rgn_desc(nr, s1, sizeof(s1));
        snprintf(v, vn, "rgndata:r%d>r%d,x%d,s%lu:%lu,%lu,e%lu:%s:eq%d:%s", sl, dst, xk, H((c & 3) == 3), H(need), H(got), H(e), s2, eq, s1);
    } else if (op == 5) {
        union { RGNDATA rd; BYTE b[256]; } u;
        int k = (int)(c % 6);
        RECT rcs[3] = { { 0, 0, 10, 10 }, { 20, 0, 30, 5 }, { 0, 20, 5, 25 } };
        memset(&u, 0, sizeof(u));
        u.rd.rdh.dwSize = sizeof(RGNDATAHEADER);
        u.rd.rdh.iType = RDH_RECTANGLES;
        u.rd.rdh.nCount = 3;
        u.rd.rdh.nRgnSize = sizeof(rcs);
        memcpy(u.rd.Buffer, rcs, sizeof(rcs));
        DWORD total = sizeof(RGNDATAHEADER) + sizeof(rcs);
        if (k == 1) u.rd.rdh.iType = 0;
        else if (k == 2) u.rd.rdh.nCount = 50;                  /* more rectangles than the buffer holds */
        else if (k == 3) u.rd.rdh.dwSize = 8;
        else if (k == 4) total = sizeof(RGNDATAHEADER) - 4;      /* count too small for the header */
        else if (k == 5) { rcs[0].right = -5; memcpy(u.rd.Buffer, rcs, sizeof(rcs)); } /* inverted rectangle */
        SetLastError(0);
        HRGN nr = p_ExtCreateRegion(NULL, total, &u.rd);
        e = nr ? 0 : GetLastError();
        rgn_desc(nr, s1, sizeof(s1));
        if (nr) rgn_set(sl, nr);
        snprintf(v, vn, "extbad:%d>r%d:%d,e%lu:%s", k, sl, nr != NULL, H(e), s1);
    } else if (op == 6) {
        if (!G4.r[sl]) G4.r[sl] = p_CreateRectRgn(0, 0, 1, 1);
        int x0 = (int)(c % 50) - 10, y0 = (int)((c >> 6) % 50) - 10;
        r = p_SetRectRgn(G4.r[sl], x0, y0, x0 + (int)(d % 30) - 5, y0 + (int)((d >> 5) % 30) - 5);
        rgn_desc(G4.r[sl], s1, sizeof(s1));
        snprintf(v, vn, "setrect:r%d:%d:%s", sl, r, s1);
    } else if (op == 7) {
        /* build a path: [Begin] MoveTo, 0-3 LineTo, Bezier (3 or 2 points), [Close], [End] */
        POINT bz[3] = { { (LONG)(a % 40), (LONG)(b % 40) }, { (LONG)(c % 40), 3 }, { 30, (LONG)(d % 40) } };
        BOOL rb = 7, rm, rl = TRUE, rz, rc = 7, re = 7;
        int begin = (c & 0x100) != 0 || (d & 3) != 3;
        if (begin) rb = p_BeginPath(dc);
        rm = p_MoveToEx(dc, (int)(a % 20), (int)(d % 20), NULL);
        for (int i = 0; i < (int)(c % 4); i++) rl &= p_LineTo(dc, (int)((a >> i) % 50), (int)((d >> i) % 50));
        SetLastError(0);
        rz = p_PolyBezierTo(dc, bz, (c & 0x10) ? 2 : 3);
        DWORD ez = rz ? 0 : GetLastError();
        if (c & 0x20) rc = p_CloseFigure(dc);
        if (c & 0x40) re = p_EndPath(dc);
        path_desc(s1, sizeof(s1));
        snprintf(v, vn, "pathbuild:b%d,l%lu,z%d:%d,%d,%d,%d,e%lu,%d,%d:%s", begin, H(c % 4), (c & 0x10) ? 2 : 3, rb, rm, rl, rz, H(ez), rc, re, s1);
    } else if (op == 8) {
        int k = (int)(c % 5);
        SetLastError(0);
        if (k == 0) r = p_FlattenPath(dc);
        else if (k == 1) r = p_WidenPath(dc);
        else if (k == 2) r = p_AbortPath(dc);
        else if (k == 3) r = p_EndPath(dc);
        else {
            HRGN rg = p_PathToRegion(dc);
            e = rg ? 0 : GetLastError();
            rgn_desc(rg, s1, sizeof(s1));
            if (rg) rgn_set(sl, rg);
            snprintf(v, vn, "pathrgn:r%d:%d,e%lu:%s", sl, rg != NULL, H(e), s1);
            return;
        }
        e = r ? 0 : GetLastError();
        path_desc(s1, sizeof(s1));
        snprintf(v, vn, "pathop:%d:%d,e%lu:%s", k, r, H(e), s1);
    } else if (op == 9) {
        static const int kGm[4] = { GM_ADVANCED, GM_COMPATIBLE, 3, 0 };
        static const DWORD kMwt[5] = { MWT_IDENTITY, MWT_LEFTMULTIPLY, MWT_RIGHTMULTIPLY, 4, 0 };
        int k = (int)(c % 3);
        XFORM out;
        int prev = 7;
        memset(&out, 0, sizeof(out));
        SetLastError(0);
        if (k == 0) prev = p_SetGraphicsMode(dc, kGm[d % 4]);
        else if (k == 1) r = p_SetWorldTransform(dc, &kXf[d % 7]);
        else r = p_ModifyWorldTransform(dc, (d & 0x100) ? NULL : &kXf[d % 7], kMwt[(d >> 3) % 5]);
        e = GetLastError();
        BOOL rg = p_GetWorldTransform(dc, &out);
        xf_desc(&out, s1, sizeof(s1));
        snprintf(v, vn, "xform:%d,%lu,%lu:%d,%d,e%lu:%d:%s", k, H(d % 7), H(k == 0 ? (uint32_t)kGm[d % 4] : (d >> 3) % 5), prev, r,
                 H(k == 0 ? 0 : e), rg, s1);
    } else if (op == 10) {
        XFORM out;
        memset(&out, 0xCC, sizeof(out));
        SetLastError(0);
        r = p_CombineTransform(&out, &kXf[c % 7], &kXf[d % 7]);
        xf_desc(&out, s1, sizeof(s1));
        snprintf(v, vn, "combinexf:%lu,%lu:%d:%s", H(c % 7), H(d % 7), r, r ? s1 : "-");
    } else if (op == 11) {
        static const int kMm[6] = { MM_TEXT, MM_LOMETRIC, MM_HIENGLISH, MM_TWIPS, MM_ISOTROPIC, MM_ANISOTROPIC };
        POINT pt[3] = { { (LONG)(a % 1000), (LONG)(b % 1000) }, { -(LONG)(c % 500), 7 }, { 0, 0 } };
        int k = (int)(d % 6);
        int prev = p_SetMapMode(dc, kMm[k]);
        if (k >= 4) {
            p_SetWindowExtEx(dc, 1 + (int)(c % 300), 1 + (int)((c >> 4) % 200), NULL);
            p_SetViewportExtEx(dc, (d & 64) ? -100 : 100, 1 + (int)((d >> 7) % 150), NULL);
        }
        p_SetViewportOrgEx(dc, (int)(a % 7), (int)(b % 5), NULL);
        int dir = (int)((c >> 9) & 1);
        r = dir ? p_DPtoLP(dc, pt, 3) : p_LPtoDP(dc, pt, 3);
        snprintf(v, vn, "map:%d,%d:%d,%d:%ld,%ld,%ld,%ld,%ld,%ld", kMm[k], dir, prev, r, (long)pt[0].x, (long)pt[0].y, (long)pt[1].x, (long)pt[1].y,
                 (long)pt[2].x, (long)pt[2].y);
        p_SetMapMode(dc, MM_TEXT);
        p_SetViewportOrgEx(dc, 0, 0, NULL);
    } else if (op == 12) {
        static const WCHAR *const kFace[6] = { L"Arial", L"Courier New", L"Times New Roman", L"Tahoma", L"NoSuchFontSw90", L"Segoe UI" };
        static const int kStock[3] = { SYSTEM_FONT, DEFAULT_GUI_FONT, ANSI_FIXED_FONT };
        int k = (int)(c % 9);
        TEXTMETRICW tm;
        WCHAR face[40];
        char fa[48];
        p_SelectObject(dc, G4.old_font);
        if (G4.font) { p_DeleteObject(G4.font); G4.font = NULL; }
        if (k < 3) p_SelectObject(dc, p_GetStockObject(kStock[k]));
        else {
            LOGFONTW lf;
            memset(&lf, 0, sizeof(lf));
            lf.lfHeight = (d & 1) ? -(LONG)(8 + d % 24) : (LONG)(8 + d % 24);
            lf.lfWeight = (d & 2) ? FW_BOLD : FW_NORMAL;
            lf.lfItalic = (BYTE)((d >> 2) & 1);
            lf.lfCharSet = DEFAULT_CHARSET;
            lf.lfQuality = NONANTIALIASED_QUALITY;
            wcscpy(lf.lfFaceName, kFace[k - 3]);
            G4.font = p_CreateFontIndirectW(&lf);
            if (G4.font) p_SelectObject(dc, G4.font);
        }
        memset(&tm, 0, sizeof(tm));
        r = p_GetTextMetricsW(dc, &tm);
        face[0] = 0;
        p_GetTextFaceW(dc, 40, face);
        w2a(face, 40, fa, sizeof(fa));
        snprintf(v, vn, "font:%d,%lu:%d:h%ld,a%ld,d%ld,il%ld,el%ld,ac%ld,mc%ld,w%ld,pf%X,cs%u,fc%u,lc%u,dc%u,bc%u:%s", k, H(d & 0x1F), r, (long)tm.tmHeight,
                 (long)tm.tmAscent, (long)tm.tmDescent, (long)tm.tmInternalLeading, (long)tm.tmExternalLeading, (long)tm.tmAveCharWidth,
                 (long)tm.tmMaxCharWidth, (long)tm.tmWeight, tm.tmPitchAndFamily, tm.tmCharSet, tm.tmFirstChar, tm.tmLastChar, tm.tmDefaultChar,
                 tm.tmBreakChar, fa);
    } else if (op == 13) {
        union { OUTLINETEXTMETRICW o; BYTE b[2048]; } u;
        int k = (int)(c % 3);
        SetLastError(0);
        UINT need = p_GetOutlineTextMetricsW(dc, 0, NULL);
        e = need ? 0 : GetLastError();
        UINT sz = k == 0 ? need : k == 1 ? (UINT)sizeof(OUTLINETEXTMETRICW) : 16;
        memset(&u, 0, sizeof(u));
        UINT got = sz && sz <= sizeof(u) ? p_GetOutlineTextMetricsW(dc, sz, &u.o) : 0;
        char fam[48] = "-";
        if (got && k == 0 && (ULONG_PTR)u.o.otmpFamilyName < sizeof(u) - 2)
            w2a((const WCHAR *)(u.b + (ULONG_PTR)u.o.otmpFamilyName), 40, fam, sizeof(fam));
        snprintf(v, vn, "otm:%d:need%u,e%lu:%u:em%u,a%d,d%d,lg%u,cap%u,x%u,sel%X,ty%X,it%d:%s", k, need, H(e), got, got ? u.o.otmEMSquare : 0,
                 got ? u.o.otmAscent : 0, got ? u.o.otmDescent : 0, got ? u.o.otmLineGap : 0, got ? u.o.otmsCapEmHeight : 0,
                 got ? u.o.otmsXHeight : 0, got ? u.o.otmfsSelection : 0, got ? u.o.otmfsType : 0, got ? u.o.otmItalicAngle : 0, fam);
    } else if (op == 14) {
        static const UINT kFmt[6] = { GGO_METRICS, GGO_NATIVE, GGO_BEZIER, GGO_GRAY8_BITMAP, GGO_BITMAP, 99 };
        static const UINT kCh[5] = { 'A', 'g', ' ', 0x00E9, 0x4E2D };
        MAT2 m;
        GLYPHMETRICS gm;
        static BYTE buf[32768];
        int mk = (int)((c >> 3) % 3); /* 0: identity, 1: 2x scale + shear, 2: NULL (invalid) */
        memset(&m, 0, sizeof(m));
        m.eM11.value = mk == 1 ? 2 : 1;
        m.eM22.value = 1;
        if (mk == 1) m.eM21.fract = 0x4000;
        UINT fmt = kFmt[c % 6] | ((d & 8) ? GGO_GLYPH_INDEX : 0);
        UINT ch = (d & 8) ? (UINT)(d % 40) : kCh[d % 5];
        memset(&gm, 0, sizeof(gm));
        SetLastError(0);
        DWORD need = p_GetGlyphOutlineW(dc, ch, fmt, &gm, 0, NULL, mk == 2 ? NULL : &m);
        e = need == GDI_ERROR ? GetLastError() : 0;
        DWORD got = GDI_ERROR;
        uint32_t h = 0;
        if (need != GDI_ERROR && need && need <= sizeof(buf) && (fmt & 0xFF) != GGO_METRICS) {
            memset(buf, 0, need);
            got = p_GetGlyphOutlineW(dc, ch, fmt, &gm, (d & 16) && need > 4 ? need - 4 : need, buf, &m);
            h = afnv(buf, need);
        }
        snprintf(v, vn, "glyph:%lX,%lX,m%d:%lX,e%lu:%lX#%08X:bb%u,%u,o%ld,%ld,inc%d,%d", H(ch), H(fmt), mk, H(need), H(e), H(got), (unsigned)h,
                 gm.gmBlackBoxX, gm.gmBlackBoxY, (long)gm.gmptGlyphOrigin.x, (long)gm.gmptGlyphOrigin.y, gm.gmCellIncX, gm.gmCellIncY);
    } else {
        int had = G4.r[sl] != NULL;
        SetLastError(0);
        r = p_DeleteObject((d & 7) == 7 ? (HGDIOBJ)(ULONG_PTR)0x12340 : G4.r[sl]);
        e = r ? 0 : GetLastError();
        if ((d & 7) != 7) G4.r[sl] = NULL;
        snprintf(v, vn, "rgndel:r%d,%d,b%d:%d", sl, had, (d & 7) == 7, r);
    }
}

static void fuzz_gdi_font_rgn(void)
{
    const uint64_t seed = 0x9004C0DE6D190004ULL;
    HMODULE mg = LoadLibraryA("gdi32.dll");
    int ok;
    char stage[24] = "noapi";
    LOAD(mg, CreateRectRgn); LOAD(mg, CreateEllipticRgn); LOAD(mg, CreateRoundRectRgn); LOAD(mg, CreatePolygonRgn); LOAD(mg, CombineRgn);
    LOAD(mg, OffsetRgn); LOAD(mg, EqualRgn); LOAD(mg, PtInRegion); LOAD(mg, RectInRegion); LOAD(mg, GetRgnBox); LOAD(mg, GetRegionData);
    LOAD(mg, ExtCreateRegion); LOAD(mg, SetRectRgn); LOAD(mg, DeleteObject); LOAD(mg, CreateCompatibleDC); LOAD(mg, DeleteDC); LOAD(mg, BeginPath);
    LOAD(mg, EndPath); LOAD(mg, AbortPath); LOAD(mg, MoveToEx); LOAD(mg, LineTo); LOAD(mg, PolyBezierTo); LOAD(mg, CloseFigure); LOAD(mg, FlattenPath);
    LOAD(mg, WidenPath); LOAD(mg, GetPath); LOAD(mg, PathToRegion); LOAD(mg, SetGraphicsMode); LOAD(mg, SetWorldTransform); LOAD(mg, GetWorldTransform);
    LOAD(mg, ModifyWorldTransform); LOAD(mg, CombineTransform); LOAD(mg, DPtoLP); LOAD(mg, LPtoDP); LOAD(mg, SetMapMode); LOAD(mg, SetWindowExtEx);
    LOAD(mg, SetViewportExtEx); LOAD(mg, SetViewportOrgEx); LOAD(mg, GetTextMetricsW); LOAD(mg, GetOutlineTextMetricsW); LOAD(mg, GetGlyphOutlineW);
    LOAD(mg, CreateFontIndirectW); LOAD(mg, SelectObject); LOAD(mg, GetStockObject); LOAD(mg, ExtCreatePen); LOAD(mg, GetTextFaceW);
    ok = p_CreateRectRgn && p_CreateEllipticRgn && p_CreateRoundRectRgn && p_CreatePolygonRgn && p_CombineRgn && p_OffsetRgn && p_EqualRgn &&
         p_PtInRegion && p_RectInRegion && p_GetRgnBox && p_GetRegionData && p_ExtCreateRegion && p_SetRectRgn && p_DeleteObject &&
         p_CreateCompatibleDC && p_DeleteDC && p_BeginPath && p_EndPath && p_AbortPath && p_MoveToEx && p_LineTo && p_PolyBezierTo &&
         p_CloseFigure && p_FlattenPath && p_WidenPath && p_GetPath && p_PathToRegion && p_SetGraphicsMode && p_SetWorldTransform &&
         p_GetWorldTransform && p_ModifyWorldTransform && p_CombineTransform && p_DPtoLP && p_LPtoDP && p_SetMapMode && p_SetWindowExtEx &&
         p_SetViewportExtEx && p_SetViewportOrgEx && p_GetTextMetricsW && p_GetOutlineTextMetricsW && p_GetGlyphOutlineW &&
         p_CreateFontIndirectW && p_SelectObject && p_GetStockObject && p_ExtCreatePen && p_GetTextFaceW;
    memset(&G4, 0, sizeof(G4));
    if (ok) {
        LOGBRUSH lb = { BS_SOLID, 0, 0 };
        G4.dc = p_CreateCompatibleDC(NULL);
        G4.pen = p_ExtCreatePen(PS_GEOMETRIC | PS_SOLID | PS_ENDCAP_FLAT | PS_JOIN_MITER, 4, &lb, 0, NULL);
        if (!G4.dc) { ok = 0; snprintf(stage, sizeof(stage), "nodc"); }
        else {
            G4.old_pen = p_SelectObject(G4.dc, G4.pen); /* WidenPath needs a geometric pen */
            G4.old_font = p_SelectObject(G4.dc, p_GetStockObject(SYSTEM_FONT));
        }
    }
    run_domain("gdi_font_rgn", seed, 16, ok, stage, gdi_step);
    for (int i = 0; i < 4; i++) if (G4.r[i]) p_DeleteObject(G4.r[i]);
    if (G4.dc) {
        p_SelectObject(G4.dc, G4.old_font);
        p_SelectObject(G4.dc, G4.old_pen);
        p_DeleteDC(G4.dc);
    }
    if (G4.font) p_DeleteObject(G4.font);
    if (G4.pen) p_DeleteObject(G4.pen);
}

/* =========================================================================
 * DOMAIN 5: ucrtbase.dll vs msvcrt.dll C runtime parity (200 steps)
 * ========================================================================= */
/* Each step picks one of the two runtimes (d & 1: 0 ucrtbase, 1 msvcrt) and calls only that DLL's exports (the pack's own
 * CRT is never measured). A no-op invalid-parameter handler is installed in both so misuse returns EINVAL instead of
 * terminating. Doubles are logged as bit patterns; the rounding mode is always restored to nearest. Both runtimes start in
 * the "C" locale (nothing calls setlocale). */
typedef void (__cdecl *SW_IPH)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
typedef double (__cdecl *SW_D1)(double);
typedef double (__cdecl *SW_D2)(double, double);
typedef int (__cdecl *SW_CMPS)(void *, const void *, const void *);

static struct SW_CRT {
    HMODULE m;
    const char *tag;
    int *(__cdecl *errno_)(void);
    SW_IPH (__cdecl *set_iph)(SW_IPH);
    /* ucrtbase */
    int (__cdecl *vsnprintf_s)(unsigned long long, char *, size_t, size_t, const char *, void *, va_list);
    int (__cdecl *vsnwprintf_s)(unsigned long long, wchar_t *, size_t, size_t, const wchar_t *, void *, va_list);
    int (__cdecl *vswprintf)(unsigned long long, wchar_t *, size_t, const wchar_t *, void *, va_list);
    /* msvcrt */
    int (__cdecl *snprintf_s)(char *, size_t, size_t, const char *, ...);
    int (__cdecl *snwprintf_s)(wchar_t *, size_t, size_t, const wchar_t *, ...);
    int (__cdecl *snwprintf)(wchar_t *, size_t, const wchar_t *, ...);
    double (__cdecl *strtod)(const char *, char **);
    double (__cdecl *wcstod)(const wchar_t *, wchar_t **);
    long long (__cdecl *strtoll)(const char *, char **, int);
    unsigned long long (__cdecl *strtoull)(const char *, char **, int);
    size_t (__cdecl *strftime)(char *, size_t, const char *, const struct tm *);
    size_t (__cdecl *wcsftime)(wchar_t *, size_t, const wchar_t *, const struct tm *);
    void (__cdecl *qsort_s)(void *, size_t, size_t, SW_CMPS, void *);
    void *(__cdecl *bsearch_s)(const void *, const void *, size_t, size_t, SW_CMPS, void *);
    void *(__cdecl *create_locale)(int, const char *);
    void (__cdecl *free_locale)(void *);
    size_t (__cdecl *mbstowcs_l)(wchar_t *, const char *, size_t, void *);
    size_t (__cdecl *wcstombs_l)(char *, const wchar_t *, size_t, void *);
    int (__cdecl *fesetround)(int);
    int (__cdecl *fegetround)(void);
    unsigned int (__cdecl *controlfp)(unsigned int, unsigned int);
    SW_D1 nearbyint, rint, logb;
    long (__cdecl *lrint)(double);
    double (__cdecl *fma)(double, double, double);
    double (__cdecl *remquo)(double, double, int *);
    SW_D2 nextafter, copysign, fmod;
    int (__cdecl *isnan)(double);
    int (__cdecl *finite)(double);
    int (__cdecl *fpclass)(double);
    short (__cdecl *dclass)(double);
    double (__cdecl *ldexp)(double, int);
    double (__cdecl *frexp)(double, int *);
    double (__cdecl *modf)(double, double *);
    int (__cdecl *ilogb)(double);
    void *c_locale;
    SW_IPH old_iph;
} C5[2];

static void __cdecl crt_iph(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned int line, uintptr_t r)
{
    (void)e; (void)f; (void)file; (void)line; (void)r;
}

/* Variadic shims that turn a call into the va_list the ucrtbase __stdio_common_* entry points take. */
static int u_snprintf_s(struct SW_CRT *k, unsigned long long o, char *b, size_t n, size_t c, const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    int r = k->vsnprintf_s(o, b, n, c, f, NULL, ap);
    va_end(ap);
    return r;
}

static int u_snwprintf_s(struct SW_CRT *k, unsigned long long o, wchar_t *b, size_t n, size_t c, const wchar_t *f, ...)
{
    va_list ap;
    va_start(ap, f);
    int r = k->vsnwprintf_s(o, b, n, c, f, NULL, ap);
    va_end(ap);
    return r;
}

static int u_swprintf(struct SW_CRT *k, unsigned long long o, wchar_t *b, size_t n, const wchar_t *f, ...)
{
    va_list ap;
    va_start(ap, f);
    int r = k->vswprintf(o, b, n, f, NULL, ap);
    va_end(ap);
    return r;
}

static double dbits(uint64_t u)
{
    double d;
    memcpy(&d, &u, 8);
    return d;
}

/* edge values: +-0, +-1, subnormals, DBL_MIN/MAX, +-Inf, quiet NaN (both signs), 2.5, -2.5, 0.5, 2^52 + 0.5 */
static const uint64_t kDv[16] = { 0x0000000000000000ULL, 0x8000000000000000ULL, 0x3FF0000000000000ULL, 0xBFF0000000000000ULL,
                                  0x0000000000000001ULL, 0x000FFFFFFFFFFFFFULL, 0x0010000000000000ULL, 0x7FEFFFFFFFFFFFFFULL,
                                  0x7FF0000000000000ULL, 0xFFF0000000000000ULL, 0x7FF8000000000000ULL, 0xFFF8000000000000ULL,
                                  0x4004000000000000ULL, 0xC004000000000000ULL, 0x3FE0000000000000ULL, 0x4330000000000001ULL };

static void dhex(double x, char *o, size_t on) { hex64(&x, o, on); }

static int crt_errno(struct SW_CRT *k) { return k->errno_ ? *k->errno_() : -1; }
static void crt_errno0(struct SW_CRT *k) { if (k->errno_) *k->errno_() = 0; }

/* Prints a buffer of n chars: NUL as '~', untouched filler '#' kept, others ASCII or '?'. */
static void buf_desc(const void *p, size_t n, int wide, char *o, size_t on)
{
    size_t i = 0;
    for (; i < n && i + 1 < on; i++) {
        unsigned ch = wide ? ((const wchar_t *)p)[i] : ((const unsigned char *)p)[i];
        o[i] = ch == 0 ? '~' : (ch >= 0x20 && ch < 0x7F && ch != '\t') ? (char)ch : '?';
    }
    o[i] = 0;
}

static const struct { const char *f; char kind; long long i; uint64_t d; } kFmt[30] = {
    { "%5.2f", 'd', 0, 0x4005666666666666ULL }, { "%.0f", 'd', 0, 0x3FE0000000000000ULL }, { "%.0f", 'd', 0, 0x3FF8000000000000ULL },
    { "%.0f", 'd', 0, 0x4004000000000000ULL }, { "%e", 'd', 0, 0x7E37E43C8800759CULL }, { "%g", 'd', 0, 0x3F1A36E2EB1C432DULL },
    { "%g", 'd', 0, 0x3EE4F8B588E368F1ULL }, { "%a", 'd', 0, 0x3FF0000000000000ULL }, { "%.3a", 'd', 0, 0x3FB999999999999AULL },
    { "%f", 'd', 0, 0x7FF0000000000000ULL }, { "%f", 'd', 0, 0xFFF8000000000000ULL }, { "%e", 'd', 0, 0x7FF8000000000000ULL },
    { "%#x", 'i', 255, 0 }, { "%+d", 'i', 7, 0 }, { "% d", 'i', 7, 0 }, { "%-8d|", 'i', -3, 0 }, { "%08.3d", 'i', 5, 0 },
    { "%lld", 'l', -1, 0 }, { "%I64x", 'l', 0x123456789LL, 0 }, { "%zu", 'z', 5, 0 }, { "%hhd", 'i', 300, 0 }, { "%hd", 'i', 70000, 0 },
    { "%.3s", 's', 0, 0 }, { "%10.2s|", 's', 0, 0 }, { "%ls", 'w', 0, 0 }, { "%c", 'i', 'x', 0 }, { "%5%|", 'i', 0, 0 }, { "%n", 'n', 0, 0 },
    { "%5.1e", 'd', 0, 0x8000000000000000ULL }, { "%.17g", 'd', 0, 0x3FB999999999999AULL },
};
/* both a terminated wide string and (read as bytes) the terminated narrow string "A" */
static const wchar_t kWideArg[3] = { 0x41, 0x62, 0 };

static void crt_printf(struct SW_CRT *k, int ucrt, uint32_t a, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const unsigned long long kOpt[5] = { 0, 1 /* LEGACY_VSPRINTF_NULL_TERMINATION */, 2 /* STANDARD_SNPRINTF_BEHAVIOR */,
                                                8 /* LEGACY_MSVCRT_COMPATIBILITY */, 16 /* LEGACY_THREE_DIGIT_EXPONENTS */ };
    static const size_t kBuf[4] = { 64, 8, 4, 1 };
    int fi = (int)(a % 30), kind = (int)(c % 3); /* 0 narrow _s, 1 wide _s, 2 wide counted */
    size_t bs = kBuf[(c >> 2) % 4];
    size_t cnt = (c & 0x30) == 0 ? (size_t)-1 /* _TRUNCATE */ : (c & 0x30) == 0x10 ? bs - 1 : (c & 0x30) == 0x20 ? bs : bs + 4;
    unsigned long long opt = kOpt[(d >> 1) % 5] | (unsigned long long)(kind ? 4 /* LEGACY_WIDE_SPECIFIERS */ : 0);
    char nb[72];
    wchar_t wb[72], wf[16];
    int r = -77, cntn = -5;
    char out[96];
    const char *f = kFmt[fi].f;
    size_t fl = strlen(f);
    for (size_t i = 0; i <= fl; i++) wf[i] = (wchar_t)(unsigned char)f[i];
    memset(nb, '#', sizeof(nb));
    for (size_t i = 0; i < 72; i++) wb[i] = '#';
    crt_errno0(k);
    double dv = dbits(kFmt[fi].d);
    long long lv = kFmt[fi].i;
    int iv = (int)kFmt[fi].i;
    size_t zv = (size_t)kFmt[fi].i;
#define SW_CALLFMT(CALL) do { switch (kFmt[fi].kind) { \
    case 'd': r = CALL(dv); break; case 'l': r = CALL(lv); break; case 'z': r = CALL(zv); break; \
    case 's': r = CALL("abcdef"); break; case 'w': r = CALL(kWideArg); break; case 'n': r = CALL(&cntn); break; \
    default: r = CALL(iv); break; } } while (0)
    if (kind == 0) {
        if (ucrt && k->vsnprintf_s) {
#define SW_U0(x) u_snprintf_s(k, opt, nb, bs, cnt, f, x)
            SW_CALLFMT(SW_U0);
        } else if (!ucrt && k->snprintf_s) {
#define SW_M0(x) k->snprintf_s(nb, bs, cnt, f, x)
            SW_CALLFMT(SW_M0);
        } else { snprintf(v, vn, "%s.printf:noexp", k->tag); return; }
        buf_desc(nb, bs, 0, out, sizeof(out));
    } else if (kind == 1) {
        if (ucrt && k->vsnwprintf_s) {
#define SW_U1(x) u_snwprintf_s(k, opt, wb, bs, cnt, wf, x)
            SW_CALLFMT(SW_U1);
        } else if (!ucrt && k->snwprintf_s) {
#define SW_M1(x) k->snwprintf_s(wb, bs, cnt, wf, x)
            SW_CALLFMT(SW_M1);
        } else { snprintf(v, vn, "%s.wprintf:noexp", k->tag); return; }
        buf_desc(wb, bs, 1, out, sizeof(out));
    } else {
        if (ucrt && k->vswprintf) {
#define SW_U2(x) u_swprintf(k, opt | 2, wb, bs, wf, x)
            SW_CALLFMT(SW_U2);
        } else if (!ucrt && k->snwprintf) {
#define SW_M2(x) k->snwprintf(wb, bs, wf, x)
            SW_CALLFMT(SW_M2);
        } else { snprintf(v, vn, "%s.swprintf:noexp", k->tag); return; }
        buf_desc(wb, bs, 1, out, sizeof(out));
    }
    snprintf(v, vn, "%s.printf:%d,k%d,b%lu,c%ld,o%lu:%d,errno%d,n%d:%s", k->tag, fi, kind, H(bs), cnt == (size_t)-1 ? -1L : (long)cnt,
             H((unsigned long)opt), r, crt_errno(k), cntn, out);
}

static int __cdecl crt_cmp(void *ctx, const void *x, const void *y)
{
    int p = *(const int *)x, q = *(const int *)y;
    (void)ctx;
    return (p > q) - (p < q);
}

static void crt_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int ucrt = !(d & 1);
    struct SW_CRT *k = &C5[ucrt ? 0 : 1];
    char s1[64], s2[64], s3[64];
    (void)b;
    if (!k->m) { snprintf(v, vn, "%s:nodll", ucrt ? "ucrt" : "msvcrt"); return; }
    if (op == 0 || op == 1) {
        crt_printf(k, ucrt, a, c, d, v, vn);
    } else if (op == 2) {
        static const char *const kS[18] = { "0x1.8p1", "0X1P-1074", "1e309", "-1e309", "1e-400", "4.9e-324", "2.2250738585072011e-308",
                                            "  +12.5e+2xyz", "inf", "-INFINITY", "nan", "nan(123)", "0x", ".e1", "1.7976931348623158e308",
                                            "", "0x1.fffffffffffff8p1023", "1e-320" };
        int i = (int)(a % 18), wide = (int)(c & 1);
        double x = -7.0;
        ptrdiff_t off = -1;
        crt_errno0(k);
        if (!wide) {
            char *end = NULL;
            if (!k->strtod) { snprintf(v, vn, "%s.strtod:noexp", k->tag); return; }
            x = k->strtod(kS[i], &end);
            off = end ? end - kS[i] : -1;
        } else {
            wchar_t ws[48], *end = NULL;
            size_t n = strlen(kS[i]);
            if (!k->wcstod) { snprintf(v, vn, "%s.wcstod:noexp", k->tag); return; }
            for (size_t j = 0; j <= n; j++) ws[j] = (wchar_t)(unsigned char)kS[i][j];
            x = k->wcstod(ws, &end);
            off = end ? end - ws : -1;
        }
        dhex(x, s1, sizeof(s1));
        snprintf(v, vn, "%s.%s:%d:%s:end%ld:errno%d", k->tag, wide ? "wcstod" : "strtod", i, s1, (long)off, crt_errno(k));
    } else if (op == 3) {
        static const char *const kS[12] = { "0x7fffffffffffffff", "9223372036854775808", "-9223372036854775809", "18446744073709551615",
                                            "18446744073709551616", "-1", "0b101", "z", "  -0x", "0777", "zz", "+0X1g" };
        static const int kBase[8] = { 0, 2, 8, 10, 16, 36, 1, 37 };
        int i = (int)(a % 12), base = kBase[c % 8], uns = (int)((c >> 3) & 1);
        char *end = NULL;
        unsigned long long r;
        if (uns ? !k->strtoull : !k->strtoll) { snprintf(v, vn, "%s.strtoll:noexp", k->tag); return; }
        crt_errno0(k);
        r = uns ? k->strtoull(kS[i], &end, base) : (unsigned long long)k->strtoll(kS[i], &end, base);
        hex64(&r, s1, sizeof(s1));
        snprintf(v, vn, "%s.%s:%d,b%d:%s:end%ld:errno%d", k->tag, uns ? "strtoull" : "strtoll", i, base, s1, end ? (long)(end - kS[i]) : -1L,
                 crt_errno(k));
    } else if (op == 4) {
        static const char *const kF[8] = { "%Y-%m-%d %H:%M:%S", "%a %A %b %B", "%c|%x|%X", "%j %U %W %w %y %p %I", "%G %V %g %u %e",
                                           "%D %F %T %R %C %h %r", "%#c|%#x|%#d", "%Q%%%" };
        static const int kTm[4][9] = { { 5, 4, 3, 2, 0, 124, 0, 1, 0 }, { 59, 59, 23, 31, 11, 99, 5, 364, 0 },
                                       { 0, 0, 12, 29, 1, 100, 4, 59, 1 }, { 61, 60, 24, 32, 12, 70, 7, 366, -1 } };
        struct tm t;
        int fi = (int)(a % 8), ti = (int)(c % 4), wide = (int)((c >> 2) & 1);
        size_t bs = (c & 0x18) == 0x18 ? 6 : 96;
        char nb[100];
        wchar_t wb[100], wf[40];
        size_t r;
        memset(&t, 0, sizeof(t));
        t.tm_sec = kTm[ti][0]; t.tm_min = kTm[ti][1]; t.tm_hour = kTm[ti][2]; t.tm_mday = kTm[ti][3]; t.tm_mon = kTm[ti][4];
        t.tm_year = kTm[ti][5]; t.tm_wday = kTm[ti][6]; t.tm_yday = kTm[ti][7]; t.tm_isdst = kTm[ti][8];
        memset(nb, '#', sizeof(nb));
        for (int i = 0; i < 100; i++) wb[i] = '#';
        crt_errno0(k);
        if (!wide) {
            if (!k->strftime) { snprintf(v, vn, "%s.strftime:noexp", k->tag); return; }
            r = k->strftime(nb, bs, kF[fi], &t);
            buf_desc(nb, r ? r : 0, 0, s1, sizeof(s1));
        } else {
            size_t n = strlen(kF[fi]);
            if (!k->wcsftime) { snprintf(v, vn, "%s.wcsftime:noexp", k->tag); return; }
            for (size_t j = 0; j <= n; j++) wf[j] = (wchar_t)(unsigned char)kF[fi][j];
            r = k->wcsftime(wb, bs, wf, &t);
            buf_desc(wb, r ? r : 0, 1, s1, sizeof(s1));
        }
        snprintf(v, vn, "%s.%s:%d,t%d,b%lu:%lu,errno%d:%s", k->tag, wide ? "wcsftime" : "strftime", fi, ti, H(bs), H(r), crt_errno(k), s1);
    } else if (op == 5) {
        if (!k->qsort_s || !k->bsearch_s) { snprintf(v, vn, "%s.qsort_s:noexp", k->tag); return; }
        int arr[16], n = (int)(c % 17), mis = (int)((c >> 5) % 6);
        for (int i = 0; i < 16; i++) arr[i] = i * 7 - 40;
        for (int i = 15; i > 0; i--) { int j = (int)((a + (uint32_t)i * 2654435761u) % (uint32_t)(i + 1)), t = arr[i]; arr[i] = arr[j]; arr[j] = t; }
        crt_errno0(k);
        if (mis == 4) k->qsort_s(NULL, 5, sizeof(int), crt_cmp, NULL);
        else if (mis == 5) k->qsort_s(arr, 5, 0, crt_cmp, NULL);
        else k->qsort_s(arr, (size_t)n, sizeof(int), crt_cmp, NULL);
        int e1 = crt_errno(k), sorted = 1;
        for (int i = 1; i < n && mis < 4; i++) sorted &= arr[i - 1] < arr[i];
        int key = (int)(d % 32) * 7 - 40 - ((d & 32) ? 3 : 0); /* d&32: never present */
        crt_errno0(k);
        int *hit = mis == 3 ? (int *)k->bsearch_s(&key, NULL, 0, sizeof(int), crt_cmp, NULL)
                            : (int *)k->bsearch_s(&key, arr, (size_t)(mis < 4 ? n : 0), sizeof(int), crt_cmp, NULL);
        snprintf(v, vn, "%s.qsort_s:n%d,m%d:errno%d,sorted%d,#%08X:key%d:%ld,errno%d", k->tag, n, mis, e1, sorted,
                 (unsigned)afnv(arr, (size_t)(mis < 4 ? n : 16) * sizeof(int)), key, hit ? (long)(hit - arr) : -1L, crt_errno(k));
    } else if (op == 6) {
        static const char *const kMb[5] = { "abc", "\xe9t\xe9", "", "long string for counting", "x\x80y" };
        static const wchar_t *const kWc[5] = { L"abc", L"\x00e9t\x00e9", L"", L"\x4e2d", L"a\x00ff\x0100" };
        int wide = (int)(c & 1), i = (int)(a % 5);
        size_t cnt = (c & 6) == 6 ? 2 : 32, r, r0;
        if (!k->mbstowcs_l || !k->wcstombs_l || !k->c_locale) { snprintf(v, vn, "%s.mbs_l:noexp", k->tag); return; }
        crt_errno0(k);
        if (!wide) {
            wchar_t wb[40];
            for (int j = 0; j < 40; j++) wb[j] = '#';
            r0 = k->mbstowcs_l(NULL, kMb[i], 0, k->c_locale);
            r = k->mbstowcs_l(wb, kMb[i], cnt, k->c_locale);
            snprintf(s1, sizeof(s1), "%04X,%04X,%04X", wb[0], wb[1], wb[2]);
        } else {
            char nb[40];
            memset(nb, '#', sizeof(nb));
            r0 = k->wcstombs_l(NULL, kWc[i], 0, k->c_locale);
            r = k->wcstombs_l(nb, kWc[i], cnt, k->c_locale);
            snprintf(s1, sizeof(s1), "%02X,%02X,%02X", (unsigned char)nb[0], (unsigned char)nb[1], (unsigned char)nb[2]);
        }
        snprintf(v, vn, "%s.%s:%d,c%lu:%ld,%ld,errno%d:%s", k->tag, wide ? "wcstombs_l" : "mbstowcs_l", i, H(cnt), (long)(ptrdiff_t)r0,
                 (long)(ptrdiff_t)r, crt_errno(k), s1);
    } else if (op == 7) {
        static const int kFe[5] = { 0 /* FE_TONEAREST */, 0x100 /* FE_DOWNWARD */, 0x200 /* FE_UPWARD */, 0x300 /* FE_TOWARDZERO */, 0x7 };
        int mode = kFe[c % 5], set = -9, got = -9;
        double x = dbits(kDv[a % 16]);
        if (!(ucrt ? (k->fesetround && k->fegetround) : (k->controlfp != NULL))) { snprintf(v, vn, "%s.round:noexp", k->tag); return; }
        if (ucrt) { set = k->fesetround(mode); got = k->fegetround(); }
        else if (mode != 7) { set = 0; k->controlfp((unsigned)mode, 0x300 /* _MCW_RC */); got = (int)(k->controlfp(0, 0) & 0x300); }
        double n1 = k->nearbyint ? k->nearbyint(x) : -9.0, n2 = k->rint ? k->rint(x) : -9.0;
        long l1 = k->lrint ? k->lrint(x) : -9;
        if (ucrt) k->fesetround(0);
        else k->controlfp(0, 0x300);
        dhex(n1, s1, sizeof(s1));
        dhex(n2, s2, sizeof(s2));
        snprintf(v, vn, "%s.round:m%X,x%lu:%d,%X:nb%s:%s,ri%s:%s,lr%ld", k->tag, mode, H(a % 16), set, got, k->nearbyint ? "" : "-", s1,
                 k->rint ? "" : "-", s2, (long)l1);
    } else if (op == 8) {
        double x = dbits(kDv[a % 16]), y = dbits(kDv[(a >> 4) % 16]), z = dbits(kDv[(a >> 8) % 16]);
        int fk = (int)(c % 5), q = 0x7777;
        double r;
        if (fk == 0) { if (!k->fma) goto noexp; r = k->fma(x, y, z); }
        else if (fk == 1) { if (!k->remquo) goto noexp; r = k->remquo(x, y, &q); }
        else if (fk == 2) { if (!k->nextafter) goto noexp; r = k->nextafter(x, y); }
        else if (fk == 3) { if (!k->copysign) goto noexp; r = k->copysign(x, y); }
        else { if (!k->fmod) goto noexp; r = k->fmod(x, y); }
        dhex(r, s1, sizeof(s1));
        snprintf(v, vn, "%s.math2:%d,%lu,%lu,%lu:%s:q%d", k->tag, fk, H(a % 16), H((a >> 4) % 16), H((a >> 8) % 16), s1,
                 fk == 1 ? (q == 0x7777 ? -99 : (q < 0 ? -1 : 1) * ((q < 0 ? -q : q) & 7)) : 0);
        return;
    noexp:
        snprintf(v, vn, "%s.math2:%d:noexp", k->tag, fk);
    } else if (op == 9) {
        double x = dbits(kDv[a % 16]);
        snprintf(v, vn, "%s.class:%lu:nan%d,fin%d,fpc%X,dc%d,ilogb%d", k->tag, H(a % 16), k->isnan ? k->isnan(x) != 0 : -1,
                 k->finite ? k->finite(x) != 0 : -1, k->fpclass ? k->fpclass(x) : 0xFFFF, k->dclass ? k->dclass(x) : -99,
                 k->ilogb ? k->ilogb(x) : -99);
    } else {
        double x = dbits(kDv[a % 16]), ip = -5.0, r1 = -9, r2 = -9, r3 = -9, r4 = -9;
        int ex = -7777, sc = (int)(c % 9) * 300 - 1200;
        if (k->ldexp) { crt_errno0(k); r1 = k->ldexp(x, sc); }
        int e1 = crt_errno(k);
        if (k->frexp) r2 = k->frexp(x, &ex);
        if (k->modf) r3 = k->modf(x, &ip);
        if (k->logb) { crt_errno0(k); r4 = k->logb(x); }
        dhex(r1, s1, sizeof(s1));
        dhex(r2, s2, sizeof(s2));
        dhex(r3, s3, sizeof(s3));
        char s4[24], s5[24];
        dhex(ip, s4, sizeof(s4));
        dhex(r4, s5, sizeof(s5));
        snprintf(v, vn, "%s.misc:%lu,%d:ldexp%s,e%d:frexp%s,%d:modf%s,%s:logb%s,e%d", k->tag, H(a % 16), sc, s1, e1, s2, ex, s3, s4, s5,
                 crt_errno(k));
    }
}

static void crt_load(struct SW_CRT *k, const char *dll, int ucrt)
{
    FARPROC fp;
#define CLOAD(field, name) do { fp = k->m ? GetProcAddress(k->m, name) : NULL; memcpy(&k->field, &fp, sizeof(fp)); } while (0)
    memset(k, 0, sizeof(*k));
    k->tag = ucrt ? "ucrt" : "msvcrt";
    k->m = LoadLibraryA(dll);
    CLOAD(errno_, "_errno"); CLOAD(set_iph, "_set_invalid_parameter_handler");
    if (ucrt) {
        CLOAD(vsnprintf_s, "__stdio_common_vsnprintf_s"); CLOAD(vsnwprintf_s, "__stdio_common_vsnwprintf_s"); CLOAD(vswprintf, "__stdio_common_vswprintf");
        CLOAD(strtoll, "strtoll"); CLOAD(strtoull, "strtoull"); CLOAD(fesetround, "fesetround"); CLOAD(fegetround, "fegetround");
        CLOAD(nextafter, "nextafter"); CLOAD(copysign, "copysign"); CLOAD(dclass, "_dclass"); CLOAD(ilogb, "ilogb"); CLOAD(logb, "logb");
    } else {
        CLOAD(snprintf_s, "_snprintf_s"); CLOAD(snwprintf_s, "_snwprintf_s"); CLOAD(snwprintf, "_snwprintf");
        CLOAD(strtoll, "_strtoi64"); CLOAD(strtoull, "_strtoui64"); CLOAD(nextafter, "_nextafter"); CLOAD(copysign, "_copysign");
        CLOAD(logb, "_logb");
    }
    CLOAD(controlfp, "_controlfp"); CLOAD(strtod, "strtod"); CLOAD(wcstod, "wcstod"); CLOAD(strftime, "strftime"); CLOAD(wcsftime, "wcsftime");
    CLOAD(qsort_s, "qsort_s"); CLOAD(bsearch_s, "bsearch_s"); CLOAD(create_locale, "_create_locale"); CLOAD(free_locale, "_free_locale");
    CLOAD(mbstowcs_l, "_mbstowcs_l"); CLOAD(wcstombs_l, "_wcstombs_l"); CLOAD(nearbyint, "nearbyint"); CLOAD(rint, "rint"); CLOAD(lrint, "lrint");
    CLOAD(fma, "fma"); CLOAD(remquo, "remquo"); CLOAD(fmod, "fmod"); CLOAD(isnan, "_isnan"); CLOAD(finite, "_finite"); CLOAD(fpclass, "_fpclass");
    CLOAD(ldexp, "ldexp"); CLOAD(frexp, "frexp"); CLOAD(modf, "modf");
#undef CLOAD
    if (k->set_iph) k->old_iph = k->set_iph(crt_iph);
    if (k->create_locale) k->c_locale = k->create_locale(LC_ALL, "C");
}

static void fuzz_crt_ucrt_math(void)
{
    const uint64_t seed = 0x9005C27C0DE50005ULL;
    crt_load(&C5[0], "ucrtbase.dll", 1);
    crt_load(&C5[1], "msvcrt.dll", 0);
    run_domain("crt_ucrt_math", seed, 11, C5[0].m || C5[1].m, "nodll", crt_step);
    for (int i = 0; i < 2; i++) {
        if (C5[i].c_locale && C5[i].free_locale) C5[i].free_locale(C5[i].c_locale);
        if (C5[i].set_iph) C5[i].set_iph(C5[i].old_iph);
    }
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep90_oracle: 5 stateful NT-Job-IOCP-KeyedEvent-Timer/Fiber-FLS-TLS-SRW-InitOnce-Threadpool/User32-MDI-Dialog-Menu/"
           "GDI-Region-Path-Font/UCRT-MSVCRT fuzzers x 200 steps = 1000 transitions\n");
    fuzz_nt_job_io();
    fuzz_k32_fiber_tls();
    fuzz_u32_mdi_dlg();
    fuzz_gdi_font_rgn();
    fuzz_crt_ucrt_math();
    (void)com_clear; /* shared prelude helper; this pack has no COM objects */
    fflush(stdout);
    return 0;
}
