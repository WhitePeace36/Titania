/* Wave 825 regression test: the Windows 11 win32u calls wired into the win32k system call table (stubs, numbers,
 * a direct system call), the foreground / keyboard-thread / touchpad calls that faked results, i386 ntdll's
 * LARGE_INTEGER helpers and byte swaps, the NtQuery/NtSetInformationThread classes kernel32 keeps the state of
 * (dropped or unanswered before), the new NtQueryInformationProcess classes (protection, subsystem, groups, cycle
 * time, device map, command line) and kernel32's Query{Thread,Process}CycleTime / GetProcessGroupAffinity. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define CHECKX(e, want) do { ULONG_PTR v_ = (ULONG_PTR)(e), w_ = (ULONG_PTR)(want); if (v_ != w_) { fprintf(stderr, "FAIL line %d: %s = %#llx, want %#llx\n", __LINE__, #e, (unsigned long long)v_, (unsigned long long)w_); fails++; } } while (0)

typedef LONG NTSTATUS_;
#define ST_OK 0
#define ST_INVALID_INFO_CLASS ((NTSTATUS_)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS_)0xC0000004)
#define ST_INVALID_HANDLE ((NTSTATUS_)0xC0000008)
#define ST_INVALID_PARAMETER ((NTSTATUS_)0xC000000D)
#define ST_ACCESS_DENIED ((NTSTATUS_)0xC0000022)
#define ST_BUFFER_TOO_SMALL ((NTSTATUS_)0xC0000023)
typedef NTSTATUS_ (WINAPI *qi_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *si_t)(HANDLE, ULONG, void *, ULONG);
static qi_t qit, qip;
static si_t sit;

/* ---- win32u ---- */
static const char *const w32_new[] = {
    "NtDCompositionCreateBufferCollection", "NtDCompositionSendDwmLpcMessage", "NtUserCanCurrentThreadChangeForeground",
    "NtUserConvertToInterceptWindow", "NtUserCreateWindowStationEx", "NtUserEnterMoveSizeLoop",
    "NtUserForceMaxTouchpadSensitivityForCurrentProcess", "NtUserGetKeyboardInputThreadId", "NtUserGetLatestInputMessageData",
    "NtUserGetPointerIdForPromotion", "NtUserGrantJobUIRestrictionException", "NtUserInjectTouchpadAction",
    "NtUserIsInterceptWindow", "NtUserPromotePrimaryPointerToDrag", "NtUserRegisterCoreMessagingEndPoint",
    "NtUserRegisterTouchpadCapableWindow", "NtUserSetAdditionalPowerThrottlingProcess", "NtUserSetJobUILimits",
    "NtUserSetMaxTouchpadSensitivity", "NtUserSetProcessWin32Capabilities", "NtUserSetShellSpecialWindow",
};
#ifdef _WIN64
/* mov r10, rcx; mov eax, n; syscall; ret: a program's own stub */
static void *raw_stub(DWORD n)
{
    static unsigned char *code;
    if (!code) code = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!code) return NULL;
    unsigned char b[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(b + 4, &n, 4);
    memcpy(code, b, sizeof b);
    FlushInstructionCache(GetCurrentProcess(), code, sizeof b);
    return code;
}
#endif
static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static void test_win32u(void)
{
    HMODULE w = LoadLibraryA("win32u.dll");
    CHECK(w != NULL);
    if (!w) return;
    CHECK(GetProcAddress(w, "gDispatchTableValues") != NULL);   /* the data export stays one */
    DWORD num[sizeof w32_new / sizeof w32_new[0]] = { 0 };
    for (size_t i = 0; i < sizeof w32_new / sizeof w32_new[0]; i++) {
        unsigned char *p = (unsigned char *)GetProcAddress(w, w32_new[i]);
        if (!p) { fprintf(stderr, "FAIL: win32u!%s missing\n", w32_new[i]); fails++; continue; }
#ifdef _WIN64
        static const unsigned char head[] = { 0x4C, 0x8B, 0xD1, 0xB8 };
        if (memcmp(p, head, 4)) { fprintf(stderr, "FAIL: %s: no system call stub\n", w32_new[i]); fails++; continue; }
        memcpy(&num[i], p + 4, 4);
        if ((num[i] & ~0xFFFu) != 0x1000) { fprintf(stderr, "FAIL: %s: number %#lx\n", w32_new[i], (unsigned long)num[i]); fails++; }
        for (size_t j = 0; j < i; j++) if (num[j] && num[j] == num[i]) { fprintf(stderr, "FAIL: %s: number taken\n", w32_new[i]); fails++; }
#endif
    }
    (void)num;
    typedef BOOL (WINAPI *b0_t)(void);
    typedef DWORD (WINAPI *d0_t)(void);
    typedef BOOL (WINAPI *inj_t)(const void *, ULONG);
#ifdef _WIN64
    typedef BOOL (WINAPI *cvt_t)(HWND, BOOL);
#define CVT(h) cvt(h, TRUE)
#else   /* x86: 4 bytes (tests/conformance/windows-26100-i386-pops.tsv) */
    typedef BOOL (WINAPI *cvt_t)(HWND);
#define CVT(h) cvt(h)
#endif
    typedef BOOL (WINAPI *isi_t)(HWND, BOOL *);
    b0_t can = (b0_t)GetProcAddress(w, "NtUserCanCurrentThreadChangeForeground");
    d0_t kit = (d0_t)GetProcAddress(w, "NtUserGetKeyboardInputThreadId");
    inj_t inj = (inj_t)GetProcAddress(w, "NtUserInjectTouchpadAction");
    cvt_t cvt = (cvt_t)GetProcAddress(w, "NtUserConvertToInterceptWindow");
    isi_t isi = (isi_t)GetProcAddress(w, "NtUserIsInterceptWindow");
    if (!can || !kit || !inj || !cvt || !isi) { fails++; return; }

    /* the foreground permission is AllowSetForegroundWindow's */
    BOOL may = can();
    CHECK(may == TRUE || may == FALSE);
    SetLastError(0xdeadbeef);
    CHECKX(AllowSetForegroundWindow(ASFW_ANY), may);
    /* keyboard input goes to the foreground window's thread */
    HWND fg = GetForegroundWindow();
    CHECKX(kit(), fg ? GetWindowThreadProcessId(fg, NULL) : 0);
    /* a touchpad action cannot be injected: an honest failure, not a success */
    DWORD action = 1;
    SetLastError(0xdeadbeef);
    CHECK(!inj(&action, 1) && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0xdeadbeef);
    CHECK(!inj(NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!inj(&action, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* intercept windows through the export and through a direct system call of its number */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wp; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"wave825";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, L"wave825", L"w", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL);
    if (h) {
        BOOL is = TRUE;
        CHECK(isi(h, &is) && !is);
        CHECK(CVT(h));
        CHECK(isi(h, &is) && is);
#ifdef _WIN64
        cvt_t raw = (cvt_t)raw_stub(num[3]);   /* NtUserConvertToInterceptWindow */
        CHECK(raw && raw(h, FALSE));
        CHECK(isi(h, &is) && !is);
        d0_t rawk = (d0_t)raw_stub(num[7]);    /* NtUserGetKeyboardInputThreadId, no arguments */
        CHECKX(rawk(), fg ? GetWindowThreadProcessId(fg, NULL) : 0);
#endif
        SetLastError(0xdeadbeef);
        CHECK(!CVT((HWND)(ULONG_PTR)0xDEAD0) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);
        DestroyWindow(h);
    }
}

/* ---- i386 ntdll LARGE_INTEGER helpers ---- */
#ifndef _WIN64
static volatile LONG div_faults;
static volatile DWORD div_code;
static LONG CALLBACK div_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != EXCEPTION_INT_DIVIDE_BY_ZERO && c != EXCEPTION_INT_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    div_code = c;
    InterlockedIncrement(&div_faults);
    return EXCEPTION_CONTINUE_EXECUTION;   /* continuable, as the hardware fault: the call returns 0 */
}
#endif
static void test_largeint(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
#ifdef _WIN64
    /* 64-bit ntdll has none of them (Windows) */
    CHECK(!GetProcAddress(nt, "RtlLargeIntegerAdd") && !GetProcAddress(nt, "RtlUlongByteSwap"));
#else
    typedef LONGLONG (WINAPI *l1_t)(LONG);
    typedef ULONGLONG (WINAPI *u1_t)(ULONG);
    typedef LONGLONG (WINAPI *l2_t)(LONG, LONG);
    typedef ULONGLONG (WINAPI *u2_t)(ULONG, ULONG);
    typedef ULONG (WINAPI *eud_t)(ULONGLONG, ULONG, ULONG *);
    typedef LONGLONG (WINAPI *eim_t)(LONGLONG, LONG);
    typedef LONGLONG (WINAPI *eld_t)(LONGLONG, ULONG, ULONG *);
    typedef LONGLONG (WINAPI *emd_t)(LONGLONG, LONGLONG, CCHAR);
    typedef LONGLONG (WINAPI *ll_t)(LONGLONG, LONGLONG);
    typedef LONGLONG (WINAPI *sh_t)(LONGLONG, CCHAR);
    typedef LONGLONG (WINAPI *lld_t)(LONGLONG, LONGLONG, LONGLONG *);
    typedef LONGLONG (WINAPI *neg_t)(LONGLONG);
    typedef USHORT (__fastcall *bs16_t)(USHORT);
    typedef ULONG (__fastcall *bs32_t)(ULONG);
    typedef ULONGLONG (__fastcall *bs64_t)(ULONGLONG);
#define P(t, n) t n = (t)GetProcAddress(nt, "Rtl" #n); CHECK(n != NULL)
    P(l1_t, ConvertLongToLargeInteger); P(u1_t, ConvertUlongToLargeInteger); P(l2_t, EnlargedIntegerMultiply);
    P(u2_t, EnlargedUnsignedMultiply); P(eud_t, EnlargedUnsignedDivide); P(eim_t, ExtendedIntegerMultiply);
    P(eld_t, ExtendedLargeIntegerDivide); P(emd_t, ExtendedMagicDivide); P(ll_t, LargeIntegerAdd);
    P(sh_t, LargeIntegerArithmeticShift); P(lld_t, LargeIntegerDivide); P(neg_t, LargeIntegerNegate);
    P(sh_t, LargeIntegerShiftLeft); P(sh_t, LargeIntegerShiftRight); P(ll_t, LargeIntegerSubtract);
    P(bs16_t, UshortByteSwap); P(bs32_t, UlongByteSwap); P(bs64_t, UlonglongByteSwap);
#undef P
    if (fails) return;
    CHECK(ConvertLongToLargeInteger(-5) == -5LL);
    CHECK(ConvertUlongToLargeInteger(0xFFFFFFFFu) == 0xFFFFFFFFULL);
    CHECK(EnlargedIntegerMultiply(-70000, 70000) == -4900000000LL);
    CHECK(EnlargedUnsignedMultiply(0xFFFFFFFFu, 0xFFFFFFFFu) == 0xFFFFFFFE00000001ULL);
    ULONG r = 0;
    CHECK(EnlargedUnsignedDivide(10000000001ULL, 100000u, &r) == 100000u && r == 1);
    CHECK(EnlargedUnsignedDivide(7, 2, NULL) == 3);
    CHECK(ExtendedIntegerMultiply(0x100000000LL, -3) == -0x300000000LL);
    CHECK(ExtendedLargeIntegerDivide(-10, 3, &r) == -3 && (LONG)r == -1);
    CHECK(ExtendedLargeIntegerDivide(0x500000000LL, 0x80000000u, &r) == 10 && r == 0);   /* the divisor is unsigned */
    LONGLONG rem = 0;
    CHECK(LargeIntegerDivide(-100, 7, &rem) == -14 && rem == -2);
    /* (2^64 / 10 rounded up) >> 3: dividing by 10 with a magic number, as Windows' callers do */
    CHECK(ExtendedMagicDivide(1234567, (LONGLONG)0xCCCCCCCCCCCCCCCDULL, 3) == 123456);
    CHECK(ExtendedMagicDivide(-1234567, (LONGLONG)0xCCCCCCCCCCCCCCCDULL, 3) == -123456);
    CHECK(LargeIntegerAdd(0x7FFFFFFFFFFFFFFFLL, 1) == (LONGLONG)0x8000000000000000ULL);   /* wraps */
    CHECK(LargeIntegerSubtract(5, 7) == -2);
    CHECK(LargeIntegerNegate(42) == -42);
    CHECK(LargeIntegerShiftLeft(1, 40) == 0x10000000000LL);
    CHECK(LargeIntegerShiftRight(-1, 60) == 0xF);
    CHECK(LargeIntegerArithmeticShift(-256, 4) == -16);
    CHECK(UshortByteSwap(0x1234) == 0x3412);
    CHECK(UlongByteSwap(0x12345678u) == 0x78563412u);
    CHECK(UlonglongByteSwap(0x0102030405060708ULL) == 0x0807060504030201ULL);
    /* the divide error: continuable, a handler that continues gets 0 */
    PVOID v = AddVectoredExceptionHandler(1, div_veh);
    div_faults = 0;
    CHECK(EnlargedUnsignedDivide(5, 0, &r) == 0 && div_faults == 1 && div_code == EXCEPTION_INT_DIVIDE_BY_ZERO);
    CHECK(EnlargedUnsignedDivide(0x500000000ULL, 2, &r) == 0 && div_faults == 2 && div_code == EXCEPTION_INT_OVERFLOW);
    CHECK(LargeIntegerDivide(5, 0, NULL) == 0 && div_faults == 3 && div_code == EXCEPTION_INT_DIVIDE_BY_ZERO);
    /* Windows' _alldiv divides in software: INT64_MIN / -1 wraps, remainder 0, no fault */
    LONGLONG rem2 = 7;
    CHECK(LargeIntegerDivide((LONGLONG)0x8000000000000000ULL, -1, &rem2) == (LONGLONG)0x8000000000000000ULL && rem2 == 0 && div_faults == 3);
    CHECK(LargeIntegerDivide(-5, -1, &rem2) == 5 && rem2 == 0 && div_faults == 3);
    CHECK(ExtendedLargeIntegerDivide(5, 0, NULL) == 0 && div_faults == 4);
    RemoveVectoredExceptionHandler(v);
#endif
}

/* ---- NtQuery/NtSetInformationThread ---- */
typedef struct { LONG ExitStatus; void *Teb; ULONG_PTR Pid, Tid; ULONG_PTR Affinity; LONG Priority, BasePriority; } TBI_;
typedef struct { ULONG_PTR Mask; WORD Group, Reserved[3]; } GA_;
static DWORD WINAPI idle_thread(void *p) { (void)p; return 0; }
static volatile LONG spin_stop;
static DWORD WINAPI spin_thread(void *p) { (void)p; while (!spin_stop) {} return 0; }

static void test_thread_classes(void)
{
    HANDLE cur = GetCurrentThread();
    ULONG ret = 0, v = 0;
    /* ThreadBasicInformation's priorities follow SetThreadPriority */
    TBI_ tbi;
    CHECK(SetThreadPriority(cur, THREAD_PRIORITY_ABOVE_NORMAL));
    CHECK(qit(cur, 0, &tbi, sizeof tbi, &ret) == ST_OK && tbi.BasePriority == 1 && tbi.Priority == 9);
    CHECK(SetThreadPriority(cur, THREAD_PRIORITY_TIME_CRITICAL));
    CHECK(qit(cur, 0, &tbi, sizeof tbi, &ret) == ST_OK && tbi.BasePriority == 16 && tbi.Priority == 15);
    /* ThreadBasePriority (3): -2..2 and +-16 */
    LONG bp = -1;
    CHECK(sit(cur, 3, &bp, 4) == ST_OK && GetThreadPriority(cur) == -1);
    bp = -16;
    CHECK(sit(cur, 3, &bp, 4) == ST_OK && GetThreadPriority(cur) == THREAD_PRIORITY_IDLE);
    bp = 5;
    CHECK(sit(cur, 3, &bp, 4) == ST_INVALID_PARAMETER && GetThreadPriority(cur) == THREAD_PRIORITY_IDLE);
    CHECK(sit(cur, 3, &bp, 2) == ST_INFO_LENGTH_MISMATCH);
    CHECK(SetThreadPriority(cur, THREAD_PRIORITY_NORMAL));

    /* ThreadIdealProcessor (13): the status is the previous one; ThreadIdealProcessorEx (33) reads it back */
    ULONG ideal = 0;
    CHECK(sit(cur, 13, &ideal, 4) >= 0);
    CHECK(qit(cur, 33, &v, 4, &ret) == ST_OK && ret == 4 && v == 0);
    ULONG bad = 1000;
    CHECK(sit(cur, 13, &bad, 4) == ST_INVALID_PARAMETER);
    PROCESSOR_NUMBER pn = { 0, 0, 0 };
    CHECK(sit(cur, 33, &pn, sizeof pn) == ST_OK && pn.Group == 0 && pn.Number == 0);   /* the previous one back */
    pn.Group = 1;
    CHECK(sit(cur, 33, &pn, sizeof pn) == ST_INVALID_PARAMETER);

    /* ThreadPagePriority (24) = SetThreadInformation(ThreadMemoryPriority) */
    v = 2;
    CHECK(sit(cur, 24, &v, 4) == ST_OK);
    MEMORY_PRIORITY_INFORMATION mpi = { 0 };
    CHECK(GetThreadInformation(cur, ThreadMemoryPriority, &mpi, sizeof mpi) && mpi.MemoryPriority == 2);
    v = 0;
    CHECK(qit(cur, 24, &v, 4, &ret) == ST_OK && v == 2);
    v = 9;
    CHECK(sit(cur, 24, &v, 4) == ST_INVALID_PARAMETER);
    v = 5;
    CHECK(sit(cur, 24, &v, 4) == ST_OK);

    /* ThreadGroupInformation (30) / ThreadActualGroupAffinity (41) */
    GA_ ga = { 0 };
    CHECK(qit(cur, 30, &ga, sizeof ga, &ret) == ST_OK && ret == sizeof ga && ga.Mask && ga.Group == 0);
    ULONG_PTR all = ga.Mask;
    GA_ one = { 1, 0, { 0, 0, 0 } };
    CHECK(sit(cur, 30, &one, sizeof one) == ST_OK);
#ifdef _WIN64
    CHECK(qit(cur, 41, &ga, sizeof ga, &ret) == ST_OK && ga.Mask == 1);
#else
    CHECK(qit(cur, 41, &ga, sizeof ga, &ret) == ST_INVALID_INFO_CLASS);
#endif
    CHECK(SetThreadAffinityMask(cur, all) == 1);
    one.Group = 1;
    CHECK(sit(cur, 30, &one, sizeof one) == ST_INVALID_PARAMETER);
    CHECK(qit(cur, 30, &ga, sizeof ga - 1, &ret) == ST_INFO_LENGTH_MISMATCH);

    /* ThreadIsIoPending (16), ThreadDynamicCodePolicyInfo (42) */
    v = 7;
    CHECK(qit(cur, 16, &v, 4, &ret) == ST_OK && v == 0);
    v = 7;
    CHECK(qit(cur, 42, &v, 4, &ret) == ST_OK && v == 0);

    /* ThreadPowerThrottlingState (49): v1 EXECUTION_SPEED; WOW64 does not pass the query on */
    ULONG pts[3] = { 1, 1, 1 };
    CHECK(sit(cur, 49, pts, sizeof pts) == ST_OK);
#ifdef _WIN64
    memset(pts, 0, sizeof pts);
    CHECK(qit(cur, 49, pts, sizeof pts, &ret) == ST_OK && pts[0] == 1 && pts[1] == 1 && pts[2] == 1);
#else
    CHECK(qit(cur, 49, pts, sizeof pts, &ret) == ST_INVALID_INFO_CLASS);
#endif
    ULONG bad_pts[3] = { 2, 1, 1 };
    CHECK(sit(cur, 49, bad_pts, sizeof bad_pts) == ST_INVALID_PARAMETER);
    pts[0] = 1; pts[1] = 0; pts[2] = 0;
    CHECK(sit(cur, 49, pts, sizeof pts) == ST_OK);

    /* ThreadSuspendCount (35) */
    HANDLE t = CreateThread(NULL, 0, idle_thread, NULL, CREATE_SUSPENDED, NULL);
    CHECK(t != NULL);
    if (t) {
        CHECK(qit(t, 35, &v, 4, &ret) == ST_OK && v == 1);
        CHECK(SuspendThread(t) == 1);
        CHECK(qit(t, 35, &v, 4, &ret) == ST_OK && v == 2);
        CHECK(ResumeThread(t) == 2 && ResumeThread(t) == 1);
        CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
        CHECK(qit(t, 35, &v, 4, &ret) == ST_OK && v == 0);
        CloseHandle(t);
    }
    /* rights: a limited handle reads the group affinity, not the page priority */
    HANDLE lim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
    CHECK(lim != NULL);
    if (lim) {
        CHECK(qit(lim, 30, &ga, sizeof ga, &ret) == ST_OK);
        CHECK(qit(lim, 24, &v, 4, &ret) == ST_ACCESS_DENIED);
        CloseHandle(lim);
    }
    CHECK(qit((HANDLE)(ULONG_PTR)0xBAD0, 35, &v, 4, &ret) == ST_INVALID_HANDLE);
    CHECK(qit(cur, 35, &v, 3, &ret) == ST_INFO_LENGTH_MISMATCH);

    /* QueryThreadCycleTime: another thread's own CPU time, not the TSC */
    spin_stop = 0;
    HANDLE s = CreateThread(NULL, 0, spin_thread, NULL, 0, NULL);
    CHECK(s != NULL);
    if (s) {
        Sleep(100);
        ULONG64 c1 = 0, c2 = 0, mine = 0;
        CHECK(QueryThreadCycleTime(s, &c1) && c1 > 0);
        Sleep(50);
        CHECK(QueryThreadCycleTime(s, &c2) && c2 >= c1);
        CHECK(QueryThreadCycleTime(GetCurrentThread(), &mine) && mine > 0);
        spin_stop = 1;
        WaitForSingleObject(s, 5000);
        CloseHandle(s);
    }
    ULONG64 c = 0;
    SetLastError(0xdeadbeef);
    CHECK(!QueryThreadCycleTime((HANDLE)(ULONG_PTR)0xBAD0, &c) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!QueryThreadCycleTime(cur, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
}

/* ---- NtQueryInformationProcess ---- */
static void test_process_classes(void)
{
    HANDLE me = GetCurrentProcess();
    ULONG ret = 0, v = 7;
    BYTE prot = 0xCC;
    CHECK(qip(me, 61, &prot, 1, &ret) == ST_OK && prot == 0 && ret == 1);   /* ProcessProtectionInformation */
    CHECK(qip(me, 61, &v, 0, &ret) == ST_INFO_LENGTH_MISMATCH);
    CHECK(qip(me, 61, &v, 4, &ret) == ST_OK && ret == 1);                   /* Win11 26100 accepts >= 1 byte */
#ifdef _WIN64
    CHECK(qip(me, 75, &v, 4, &ret) == ST_OK && v == 0);                     /* ProcessSubsystemInformation: Win32 */
#else
    CHECK(qip(me, 75, &v, 4, &ret) == ST_INVALID_INFO_CLASS);               /* WoW64 rejects cls=75 */
#endif
    /* ProcessGroupInformation (47) and GetProcessGroupAffinity */
    USHORT g[2] = { 9, 9 };
    CHECK(qip(me, 47, g, 0, &ret) == ST_BUFFER_TOO_SMALL && ret == 2);
    CHECK(qip(me, 47, g, sizeof g, &ret) == ST_OK && ret == 2 && g[0] == 0);
    USHORT n = 0;
    SetLastError(0xdeadbeef);
    CHECK(!GetProcessGroupAffinity(me, &n, g) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == 1);
    n = 2;
    CHECK(GetProcessGroupAffinity(me, &n, g) && n == 1 && g[0] == 0);
    SetLastError(0xdeadbeef);
    CHECK(!GetProcessGroupAffinity((HANDLE)(ULONG_PTR)0xBAD0, &n, g) && GetLastError() == ERROR_INVALID_HANDLE);
    /* ProcessCycleTime (38) and QueryProcessCycleTime */
    ULONG64 ct[2] = { 0, 0 }, c = 0;
    volatile ULONG64 x = 0;
    for (int i = 0; i < 2000000; i++) x += (ULONG64)i;
    CHECK(qip(me, 38, ct, sizeof ct, &ret) == ST_OK && ret == 16 && ct[0] > 0);
    CHECK(qip(me, 38, ct, 8, &ret) == ST_INFO_LENGTH_MISMATCH);
    CHECK(QueryProcessCycleTime(me, &c) && c >= ct[0]);
    SetLastError(0xdeadbeef);
    CHECK(!QueryProcessCycleTime((HANDLE)(ULONG_PTR)0xBAD0, &c) && GetLastError() == ERROR_INVALID_HANDLE);
    /* ProcessDeviceMap (23): the drives and their types; _EX Flags checked */
    struct { ULONG map; UCHAR type[32]; ULONG_PTR pad; ULONG flags; } dm;
    const ULONG dm_sz = sizeof(void *) == 8 ? 40 : 36, dm_ex_sz = sizeof(void *) == 8 ? 48 : 40;
    memset(&dm, 0xCC, sizeof dm);
    CHECK(qip(me, 23, &dm, dm_sz, &ret) == ST_OK && dm.map == GetLogicalDrives());
    if (dm.map & 4) CHECK(dm.type[2] == GetDriveTypeW(L"C:\\"));
    CHECK(dm.type[25] == ((dm.map >> 25) & 1 ? GetDriveTypeW(L"Z:\\") : 0));
    memset(&dm, 0, sizeof dm);
    memcpy((BYTE *)&dm + dm_sz, &(ULONG){ 2 }, 4);
    CHECK(qip(me, 23, &dm, dm_ex_sz, &ret) == ST_INVALID_PARAMETER);
    memcpy((BYTE *)&dm + dm_sz, &(ULONG){ 1 }, 4);
    CHECK(qip(me, 23, &dm, dm_ex_sz, &ret) == ST_OK && dm.map == GetLogicalDrives());
    CHECK(qip(me, 23, &dm, dm_sz + 1, &ret) == ST_INFO_LENGTH_MISMATCH);
    /* ProcessCommandLineInformation (60): ours, and a child's (Win11 26100 NFP-14 includes trailing NUL in MaximumLength & ReturnLength) */
    BYTE buf[4096];
    UNICODE_STRING *us = (UNICODE_STRING *)buf;
    const WCHAR *cl = GetCommandLineW();
    ULONG want = (ULONG)(sizeof(UNICODE_STRING) + (wcslen(cl) + 1) * 2);
    CHECK(qip(me, 60, buf, 4, &ret) == ST_INFO_LENGTH_MISMATCH && ret == want);
    CHECK(qip(me, 60, buf, sizeof buf, &ret) == ST_OK && ret == want);
    CHECK(us->Length == wcslen(cl) * 2 && us->MaximumLength == (wcslen(cl) + 1) * 2 &&
          !memcmp(us->Buffer, cl, us->Length) && us->Buffer[wcslen(cl)] == 0 && us->Buffer == (WCHAR *)(buf + sizeof *us));
    WCHAR exe[MAX_PATH], line[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(line, MAX_PATH + 64, L"\"%ls\" wave825-child arg2", exe);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    CHECK(CreateProcessW(exe, line, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
    if (pi.hProcess) {
        CHECK(qip(pi.hProcess, 60, buf, sizeof buf, &ret) == ST_OK && us->Length == wcslen(line) * 2 && !memcmp(us->Buffer, line, us->Length));
        HANDLE lim;
        CHECK(DuplicateHandle(me, pi.hProcess, me, &lim, SYNCHRONIZE, FALSE, 0));
        CHECK(qip(lim, 60, buf, sizeof buf, &ret) == ST_ACCESS_DENIED);
        CloseHandle(lim);
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CHECK(qip((HANDLE)(ULONG_PTR)0xBAD0, 60, buf, sizeof buf, &ret) == ST_INVALID_HANDLE);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "wave825-child")) return 0;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    qit = (qi_t)GetProcAddress(nt, "NtQueryInformationThread");
    qip = (qi_t)GetProcAddress(nt, "NtQueryInformationProcess");
    sit = (si_t)GetProcAddress(nt, "NtSetInformationThread");
    CHECK(qit && qip && sit);
    if (!qit || !qip || !sit) return 1;
    test_win32u();
    test_largeint();
    test_thread_classes();
    test_process_classes();
    if (fails) { printf("wave_825: %d failure(s)\n", fails); return 1; }
    printf("WAVE_825 OK\n");
    return 0;
}
