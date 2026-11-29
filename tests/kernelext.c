/* kernel32 additions found by scanning real software: heap/CRT interop, toolhelp, psapi, thread
 * pool, date/time formatting, time zones, links, process memory, CRT directory enumeration. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <malloc.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <objbase.h>
#include <mmsystem.h>
#include <shellapi.h>
#include <pdh.h>
#include <pdhmsg.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static volatile LONG work_count, timer_count, wait_fired, legacy_count, timerq_count;
static void CALLBACK work_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WORK w) { (void)i; (void)w; InterlockedIncrement((LONG *)ctx); }
static void CALLBACK timer_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_TIMER t) { (void)i; (void)ctx; (void)t; InterlockedIncrement(&timer_count); }
static void CALLBACK wait_cb(PTP_CALLBACK_INSTANCE i, void *ctx, PTP_WAIT w, TP_WAIT_RESULT r) { (void)i; (void)w; if (r == WAIT_OBJECT_0) InterlockedExchange(&wait_fired, 1); SetEventWhenCallbackReturns(i, (HANDLE)ctx); }
static DWORD WINAPI legacy_cb(void *ctx) { InterlockedIncrement(&legacy_count); SetEvent((HANDLE)ctx); return 0; }
static void CALLBACK timerq_cb(void *ctx, BOOLEAN fired) { (void)ctx; if (fired) InterlockedIncrement(&timerq_count); }

int main(int argc, char **argv)
{
    (void)argc; (void)argv;
    /* one process heap: CRT, HeapAlloc, LocalAlloc and CoTaskMemAlloc memory can be mixed */
    void *p = HeapAlloc(GetProcessHeap(), 0, 100); free(p);
    p = malloc(77); CHECK(HeapSize(GetProcessHeap(), 0, p) == 77 && _msize(p) == 77); CHECK(HeapFree(GetProcessHeap(), 0, p));
    p = CoTaskMemAlloc(10); free(p);
    p = LocalAlloc(LMEM_ZEROINIT, 32); CHECK(p && ((char *)p)[31] == 0); HeapFree(GetProcessHeap(), 0, p);
    p = realloc(HeapAlloc(GetProcessHeap(), 0, 8), 4096); CHECK(p && _msize(p) == 4096); free(p);

    CHECK(MulDiv(5, 3, 2) == 8 && MulDiv(-5, 3, 2) == -8 && MulDiv(1, 1, 0) == -1 && MulDiv(100, 200, 50) == 400);
    CHECK(AreFileApisANSI());

    /* toolhelp: this process, its modules and threads */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPMODULE | TH32CS_SNAPTHREAD, 0);
    CHECK(snap != INVALID_HANDLE_VALUE);
    PROCESSENTRY32W pe = { sizeof pe }; int found_self = 0;
    if (Process32FirstW(snap, &pe)) do { if (pe.th32ProcessID == GetCurrentProcessId() && !_wcsicmp(pe.szExeFile, L"kernelext.exe")) found_self = 1; } while (Process32NextW(snap, &pe));
    CHECK(found_self);
    MODULEENTRY32W me = { sizeof me }; int found_k32 = 0, found_exe = 0;
    if (Module32FirstW(snap, &me)) do { if (!_wcsicmp(me.szModule, L"kernel32.dll")) found_k32 = 1; if (!_wcsicmp(me.szModule, L"kernelext.exe") && me.modBaseSize) found_exe = 1; } while (Module32NextW(snap, &me));
    CHECK(found_k32 && found_exe);
    THREADENTRY32 te = { sizeof te }; int found_thread = 0;
    if (Thread32First(snap, &te)) do { if (te.th32ThreadID == GetCurrentThreadId()) found_thread = 1; } while (Thread32Next(snap, &te));
    CHECK(found_thread);
    CloseHandle(snap);
    HANDLE th = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId()); CHECK(th != NULL); CloseHandle(th);

    /* psapi */
    WCHAR wn[MAX_PATH]; MODULEINFO mi; PROCESS_MEMORY_COUNTERS pmc = { sizeof pmc }; HMODULE mods[64]; DWORD need;
    CHECK(GetModuleBaseNameW(GetCurrentProcess(), NULL, wn, MAX_PATH) && !_wcsicmp(wn, L"kernelext.exe"));
    CHECK(GetModuleInformation(GetCurrentProcess(), GetModuleHandleW(NULL), &mi, sizeof mi) && mi.lpBaseOfDll == GetModuleHandleW(NULL) && mi.SizeOfImage > 0);
    CHECK(GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc) && pmc.WorkingSetSize > 0);
    CHECK(EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &need) && need >= 2 * sizeof(HMODULE));

    /* date and time formatting (en-US) */
    SYSTEMTIME st = { 2003, 1, 0, 2, 13, 5, 9, 0 }; WCHAR buf[128];
    CHECK(GetDateFormatW(LOCALE_USER_DEFAULT, DATE_SHORTDATE, &st, NULL, buf, 128) && !wcscmp(buf, L"1/2/2003"));
    CHECK(GetDateFormatW(LOCALE_USER_DEFAULT, 0, &st, L"dddd', 'MMMM dd yyyy", buf, 128) && !wcscmp(buf, L"Thursday, January 02 2003"));
    CHECK(GetDateFormatW(LOCALE_USER_DEFAULT, DATE_LONGDATE, &st, NULL, NULL, 0) == (int)wcslen(L"Thursday, January 2, 2003") + 1);
    CHECK(GetTimeFormatW(LOCALE_USER_DEFAULT, 0, &st, NULL, buf, 128) && !wcscmp(buf, L"1:05:09 PM"));
    CHECK(GetTimeFormatW(LOCALE_USER_DEFAULT, TIME_FORCE24HOURFORMAT | TIME_NOSECONDS, &st, NULL, buf, 128) && !wcscmp(buf, L"13:05"));
    char abuf[64];
    CHECK(GetDateFormatA(LOCALE_USER_DEFAULT, 0, &st, "yy-MM-dd", abuf, 64) && !strcmp(abuf, "03-01-02"));

    /* time zones with an explicit rule: CET/CEST (last Sunday of March 2:00 .. last Sunday of October 3:00) */
    TIME_ZONE_INFORMATION cet = { 0 };
    cet.Bias = -60; cet.DaylightBias = -60;
    cet.StandardDate = (SYSTEMTIME){ 0, 10, 0, 5, 3, 0, 0, 0 };
    cet.DaylightDate = (SYSTEMTIME){ 0, 3, 0, 5, 2, 0, 0, 0 };
    SYSTEMTIME utc = { 2024, 7, 0, 1, 12, 0, 0, 0 }, loc, back;
    CHECK(SystemTimeToTzSpecificLocalTime(&cet, &utc, &loc) && loc.wHour == 14 && loc.wDay == 1);
    CHECK(TzSpecificLocalTimeToSystemTime(&cet, &loc, &back) && back.wHour == 12);
    utc = (SYSTEMTIME){ 2024, 1, 0, 1, 12, 0, 0, 0 };
    CHECK(SystemTimeToTzSpecificLocalTime(&cet, &utc, &loc) && loc.wHour == 13);

    /* thread pool: work, timers, waits, completion actions, cleanup groups, legacy APIs */
    LONG wc = 0;
    PTP_WORK w = CreateThreadpoolWork(work_cb, &wc, NULL);
    for (int i = 0; i < 10; i++) SubmitThreadpoolWork(w);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CHECK(wc == 10);
    CloseThreadpoolWork(w);
    PTP_TIMER t = CreateThreadpoolTimer(timer_cb, NULL, NULL);
    ULARGE_INTEGER due; due.QuadPart = (ULONGLONG)-(10 * 10000); FILETIME fdue = { due.LowPart, due.HighPart };
    SetThreadpoolTimer(t, &fdue, 20, 0);
    CHECK(IsThreadpoolTimerSet(t));
    Sleep(150);
    SetThreadpoolTimer(t, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(t, TRUE);
    CHECK(timer_count >= 3 && !IsThreadpoolTimerSet(t));
    CloseThreadpoolTimer(t);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), done = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WAIT pw = CreateThreadpoolWait(wait_cb, done, NULL);
    SetThreadpoolWait(pw, ev, NULL);
    SetEvent(ev);
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && wait_fired);
    CloseThreadpoolWait(pw);
    TP_CALLBACK_ENVIRON env; InitializeThreadpoolEnvironment(&env);
    PTP_CLEANUP_GROUP g = CreateThreadpoolCleanupGroup(); SetThreadpoolCallbackCleanupGroup(&env, g, NULL);
    LONG gc = 0; PTP_WORK gw = CreateThreadpoolWork(work_cb, &gc, &env); SubmitThreadpoolWork(gw);
    CloseThreadpoolCleanupGroupMembers(g, FALSE, NULL); CloseThreadpoolCleanupGroup(g);
    CHECK(gc == 1);
    HANDLE qe = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(QueueUserWorkItem(legacy_cb, qe, 0) && WaitForSingleObject(qe, 2000) == WAIT_OBJECT_0 && legacy_count == 1);
    HANDLE qt;
    CHECK(CreateTimerQueueTimer(&qt, NULL, timerq_cb, NULL, 5, 0, 0));
    Sleep(100);
    CHECK(DeleteTimerQueueTimer(NULL, qt, INVALID_HANDLE_VALUE) && timerq_count == 1);

    /* CRT directory enumeration, links */
    CreateDirectoryA("ke_dir", NULL);
    CloseHandle(CreateFileA("ke_dir\\a.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    CloseHandle(CreateFileA("ke_dir\\b.dat", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    struct _finddata_t fd; int nfound = 0;
    intptr_t fh = _findfirst("ke_dir\\*.*", &fd);
    CHECK(fh != -1);
    if (fh != -1) { do { if (!strcmp(fd.name, "a.txt") || !strcmp(fd.name, "b.dat")) nfound++; } while (_findnext(fh, &fd) == 0); _findclose(fh); }
    CHECK(nfound == 2);
    struct _wfinddata64_t wfd; fh = _wfindfirst64(L"ke_dir\\a.*", &wfd);
    CHECK(fh != -1 && !wcscmp(wfd.name, L"a.txt") && !(wfd.attrib & _A_SUBDIR)); _findclose(fh);
    CHECK(CreateHardLinkW(L"ke_dir\\hard.txt", L"ke_dir\\a.txt", NULL));
    CHECK(GetFileAttributesW(L"ke_dir\\hard.txt") != INVALID_FILE_ATTRIBUTES);
    CHECK(CreateSymbolicLinkW(L"ke_dir\\sym.txt", L"b.dat", 0));
    CHECK(GetFileAttributesW(L"ke_dir\\sym.txt") != INVALID_FILE_ATTRIBUTES);
    DeleteFileA("ke_dir\\a.txt"); DeleteFileA("ke_dir\\b.dat"); DeleteFileA("ke_dir\\hard.txt"); DeleteFileA("ke_dir\\sym.txt"); RemoveDirectoryA("ke_dir");

    /* process memory: own buffers, faults reported, writes into read-only pages allowed */
    char src[16] = "titania", dst[16] = { 0 }; SIZE_T n;
    CHECK(ReadProcessMemory(GetCurrentProcess(), src, dst, 8, &n) && n == 8 && !strcmp(dst, "titania"));
    CHECK(!ReadProcessMemory(GetCurrentProcess(), (void *)16, dst, 8, &n) && GetLastError() == ERROR_PARTIAL_COPY);
    char *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); DWORD oldp;
    strcpy(ro, "old"); VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
    CHECK(WriteProcessMemory(GetCurrentProcess(), ro, "new", 4, &n) && n == 4 && !strcmp(ro, "new"));
    VirtualFree(ro, 0, MEM_RELEASE);

    /* misc */
    WCHAR drives[64];
    CHECK(GetLogicalDriveStringsW(64, drives) > 0 && !wcscmp(drives, L"C:\\"));
    WCHAR found[MAX_PATH], *part;
    CHECK(SearchPathW(NULL, L"kernelext", L".exe", MAX_PATH, found, &part) && !_wcsicmp(part, L"kernelext.exe"));
    SIZE_T asz = 0;
    CHECK(!InitializeProcThreadAttributeList(NULL, 2, 0, &asz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && asz > 0);
    GROUP_AFFINITY ga; CHECK(GetThreadGroupAffinity(GetCurrentThread(), &ga) && ga.Mask != 0 && ga.Group == 0);
    ULONG_PTR lo, hi; GetCurrentThreadStackLimits(&lo, &hi); CHECK(lo < (ULONG_PTR)&lo && (ULONG_PTR)&lo < hi);

    /* FindStringOrdinal (.NET's ordinal string search) */
    CHECK(FindStringOrdinal(FIND_FROMSTART, L"abcabc", -1, L"bc", -1, FALSE) == 1);
    CHECK(FindStringOrdinal(FIND_FROMEND, L"abcabc", -1, L"bc", -1, FALSE) == 4);
    CHECK(FindStringOrdinal(FIND_STARTSWITH, L"Hello", -1, L"HE", -1, TRUE) == 0);
    CHECK(FindStringOrdinal(FIND_STARTSWITH, L"Hello", -1, L"HE", -1, FALSE) == -1 && GetLastError() == ERROR_SUCCESS);
    CHECK(FindStringOrdinal(FIND_ENDSWITH, L"file.TXT", -1, L".txt", -1, TRUE) == 4);
    CHECK(FindStringOrdinal(FIND_FROMSTART, L"straße Été", -1, L"éTÉ", -1, TRUE) == 7);   /* Unicode upper case, not the C locale */
    CHECK(FindStringOrdinal(FIND_FROMSTART, L"abc", 3, L"abcd", 4, FALSE) == -1);
    CHECK(FindStringOrdinal(FIND_FROMSTART | FIND_FROMEND, L"abc", -1, L"a", -1, FALSE) == -1 && GetLastError() == ERROR_INVALID_FLAGS);

    /* an image's data section is read/write (V8 makes its flags page read-only and checks that) */
    {
        static char data_page[8192] = { 1 };
        MEMORY_BASIC_INFORMATION mi; DWORD old = 0;
        char *pg = (char *)(((ULONG_PTR)data_page + 4095) & ~(ULONG_PTR)4095);
        CHECK(VirtualQuery(pg, &mi, sizeof mi) && mi.Protect == PAGE_READWRITE && mi.Type == MEM_IMAGE);
        CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &old) && old == PAGE_READWRITE);
        CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE, &old) && old == PAGE_READONLY);
        pg[0] = 2;
    }
    /* V8's pattern: reserve, commit overlapping pieces, then protect across them */
    {
        char *r = (char *)VirtualAlloc(NULL, 16 * 4096, MEM_RESERVE, PAGE_NOACCESS);
        DWORD old = 0; MEMORY_BASIC_INFORMATION mi;
        CHECK(r && VirtualAlloc(r + 2 * 4096, 4 * 4096, MEM_COMMIT, PAGE_READWRITE) == r + 2 * 4096);
        CHECK(VirtualAlloc(r + 4 * 4096, 5 * 4096, MEM_COMMIT, PAGE_READWRITE) == r + 4 * 4096);   /* spans the split */
        CHECK(VirtualProtect(r + 3 * 4096, 5 * 4096, PAGE_EXECUTE_READ, &old) && old == PAGE_READWRITE);
        CHECK(VirtualQuery(r + 6 * 4096, &mi, sizeof mi) && mi.Protect == PAGE_EXECUTE_READ && mi.State == MEM_COMMIT);
        CHECK(VirtualQuery(r + 8 * 4096, &mi, sizeof mi) && mi.Protect == PAGE_READWRITE);
        CHECK(VirtualProtect(r + 3 * 4096, 5 * 4096, PAGE_READWRITE, &old) && old == PAGE_EXECUTE_READ);
        CHECK(VirtualFree(r + 4 * 4096, 2 * 4096, MEM_DECOMMIT));
        CHECK(VirtualQuery(r + 5 * 4096, &mi, sizeof mi) && mi.State == MEM_RESERVE);
        CHECK(VirtualQuery(r + 6 * 4096, &mi, sizeof mi) && mi.State == MEM_COMMIT && mi.Protect == PAGE_READWRITE);
        r[6 * 4096] = 1;
        CHECK(VirtualFree(r, 0, MEM_RELEASE));
    }

    /* section handles keep their access: a read-only duplicate cannot gain write access (Chromium's
     * read-only shared memory relies on this) */
    {
        HANDLE rw = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL), ro = NULL, w2 = NULL, same = NULL;
        CHECK(rw && DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &ro, FILE_MAP_READ | SECTION_QUERY, FALSE, 0));
        CHECK(!DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &w2, FILE_MAP_WRITE, FALSE, 0) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(DuplicateHandle(GetCurrentProcess(), ro, GetCurrentProcess(), &same, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(!DuplicateHandle(GetCurrentProcess(), same, GetCurrentProcess(), &w2, FILE_MAP_WRITE, FALSE, 0));
        CHECK(!MapViewOfFile(ro, FILE_MAP_WRITE, 0, 0, 0) && GetLastError() == ERROR_ACCESS_DENIED);
        char *rv = (char *)MapViewOfFile(ro, FILE_MAP_READ, 0, 0, 0), *wv = (char *)MapViewOfFile(rw, FILE_MAP_WRITE, 0, 0, 0);
        CHECK(rv && wv && !((ULONG_PTR)rv & 0xFFFF) && !((ULONG_PTR)wv & 0xFFFF));   /* 64 KiB allocation granularity */
        if (rv && wv) { wv[10] = 42; CHECK(rv[10] == 42); UnmapViewOfFile(rv); UnmapViewOfFile(wv); }
        CHECK(DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &w2, FILE_MAP_WRITE, FALSE, 0));   /* the original has all rights */
        CloseHandle(w2); CloseHandle(same); CloseHandle(ro); CloseHandle(rw);
    }

    /* pdh: processor time needs two samples; memory is immediate; unknown counters fail */
    {
        PDH_HQUERY q; PDH_HCOUNTER cpu, mem, bad;
        CHECK(PdhOpenQueryW(NULL, 0, &q) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterW(q, L"\\Processor(_Total)\\% Processor Time", 0, &cpu) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterW(q, L"\\Memory\\Available MBytes", 0, &mem) == ERROR_SUCCESS);
        CHECK(PdhAddEnglishCounterW(q, L"\\Nonsense\\Nothing", 0, &bad) == PDH_CSTATUS_NO_COUNTER);
        PDH_FMT_COUNTERVALUE v;
        CHECK(PdhCollectQueryData(q) == ERROR_SUCCESS);
        CHECK(PdhGetFormattedCounterValue(cpu, PDH_FMT_DOUBLE, NULL, &v) == PDH_INVALID_DATA);
        CHECK(PdhGetFormattedCounterValue(mem, PDH_FMT_LARGE, NULL, &v) == ERROR_SUCCESS && v.CStatus == 0 && v.largeValue > 0);
        volatile double spin = 0; for (int i = 0; i < 20000000; i++) spin += i;
        Sleep(50);
        CHECK(PdhCollectQueryData(q) == ERROR_SUCCESS);
        CHECK(PdhGetFormattedCounterValue(cpu, PDH_FMT_DOUBLE, NULL, &v) == ERROR_SUCCESS && v.doubleValue >= 0 && v.doubleValue <= 100);
        CHECK(PdhRemoveCounter(cpu) == ERROR_SUCCESS && PdhCloseQuery(q) == ERROR_SUCCESS);
        CHECK(RegisterApplicationRestart(L"--restarted", 0) == S_OK);
    }

    /* KUSER_SHARED_DATA: code reads 0x7FFE0000 directly */
    {
        const volatile BYTE *k = (const volatile BYTE *)0x7FFE0000;
        #define KU32(o) (*(const volatile ULONG *)(k + (o)))
        CHECK(KU32(0x26C) == 10 && KU32(0x270) == 0 && KU32(0x260) >= 19041);   /* NtMajor/MinorVersion, NtBuildNumber */
        CHECK(!memcmp((const void *)(k + 0x30), L"C:\\Windows", 22));          /* NtSystemRoot */
        CHECK(k[0x274 + PF_XMMI64_INSTRUCTIONS_AVAILABLE] == (BYTE)IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE));
        CHECK(k[0x274 + PF_AVX_INSTRUCTIONS_AVAILABLE] == (BYTE)IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE));
        CHECK(IsProcessorFeaturePresent(PF_XSAVE_ENABLED) || !IsProcessorFeaturePresent(PF_AVX_INSTRUCTIONS_AVAILABLE));
        ULONGLONG tq = *(const volatile ULONGLONG *)(k + 0x320) * KU32(0x4) >> 24, tc = GetTickCount64();
        CHECK(tq <= tc + 1 && tc - tq < 40);                                     /* TickCountQuad, in ms */
        ULONG hi1, lo, hi2;
        do { hi1 = KU32(0x18); lo = KU32(0x14); hi2 = KU32(0x1C); } while (hi1 != hi2);   /* SystemTime */
        FILETIME ft; GetSystemTimeAsFileTime(&ft);
        ULONGLONG st = ((ULONGLONG)hi1 << 32) | lo, now = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        CHECK(st <= now && now - st < 400000);                                   /* within 40 ms */
        CHECK(*(const volatile LONGLONG *)(k + 0x300) == 10000000);              /* QpcFrequency */
        /* timeBeginPeriod(1): the interrupt time advances in ~1 ms steps */
        CHECK(timeBeginPeriod(1) == TIMERR_NOERROR);
        Sleep(30);
        ULONGLONG it0 = *(const volatile ULONGLONG *)(k + 0x8), it1 = it0;
        DWORD t0 = GetTickCount();
        while (it1 == it0 && GetTickCount() - t0 < 100) it1 = *(const volatile ULONGLONG *)(k + 0x8);
        Sleep(3);
        ULONGLONG it2 = *(const volatile ULONGLONG *)(k + 0x8);
        CHECK(it2 > it1 && it2 - it1 < 80000);                                    /* refreshed within 8 ms */
        CHECK(timeEndPeriod(1) == TIMERR_NOERROR && timeEndPeriod(1) == TIMERR_NOCANDO);
    }

    /* tick count and interrupt time come from KUSER_SHARED_DATA, as on Windows: the page's value,
     * monotonic, at most one timer period (15.625 ms, 1 ms under timeBeginPeriod(1)) behind */
    {
        const volatile BYTE *k = (const volatile BYTE *)0x7FFE0000;
        HMODULE kb = GetModuleHandleA("kernelbase.dll"); if (!kb) kb = GetModuleHandleA("kernel32.dll");
        void (WINAPI *QueryInterruptTime)(ULONGLONG *) = (void *)GetProcAddress(kb, "QueryInterruptTime");
        void (WINAPI *QueryInterruptTimePrecise)(ULONGLONG *) = (void *)GetProcAddress(kb, "QueryInterruptTimePrecise");
        CHECK(QueryInterruptTime && QueryInterruptTimePrecise);
        LARGE_INTEGER f, c0, c1; QueryPerformanceFrequency(&f);
        ULONGLONG tc = GetTickCount64(), tq = *(const volatile ULONGLONG *)(k + 0x320);
        CHECK(tc == tq || tc == tq - 1 || tc == tq + 1);                         /* the page itself */
        CHECK((DWORD)tc == GetTickCount() || (DWORD)tc + 1 == GetTickCount() || (DWORD)tc + 16 >= GetTickCount());
        int mono = 1; ULONGLONG prev = GetTickCount64(), it_prev = 0;
        for (int i = 0; i < 200000; i++) {
            ULONGLONG t = GetTickCount64(), it; QueryInterruptTime(&it);
            if (t < prev || it < it_prev) mono = 0;
            prev = t; it_prev = it;
        }
        CHECK(mono);
        /* behind the precise clock by at most a period (plus scheduling slack) */
        ULONGLONG itp; QueryInterruptTimePrecise(&itp);
        ULONGLONG it; QueryInterruptTime(&it);
        CHECK(it <= itp + 10000 && itp - it < 200000 + 160000);
        ULONGLONG ub = 0;
        CHECK(QueryUnbiasedInterruptTime(&ub) && ub >= it && ub - it < 400000);
        SetLastError(0xdeadbeef);
        CHECK(!QueryUnbiasedInterruptTime(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* a 100 ms sleep moves the tick count by 100 ms give or take one period */
        QueryPerformanceCounter(&c0); ULONGLONG a = GetTickCount64();
        Sleep(100);
        QueryPerformanceCounter(&c1); ULONGLONG b = GetTickCount64();
        LONGLONG qms = (c1.QuadPart - c0.QuadPart) * 1000 / f.QuadPart;
        CHECK((LONGLONG)(b - a) > qms - 20 && (LONGLONG)(b - a) < qms + 20);
        /* timeBeginPeriod(1): 1 ms steps for GetTickCount and timeGetTime, both close to QPC */
        CHECK(timeBeginPeriod(1) == TIMERR_NOERROR);
        Sleep(5);
        int steps_ok = 1, close_ok = 1;
        for (int i = 0; i < 20; i++) {
            ULONGLONG t0 = GetTickCount64(), t1;
            while ((t1 = GetTickCount64()) == t0) {}
            if (t1 - t0 > 3) steps_ok = 0;
            LARGE_INTEGER q; QueryPerformanceCounter(&q);
            LONGLONG qms2 = q.QuadPart * 1000 / f.QuadPart;   /* QPC and the tick count share a time base */
            DWORD tg = timeGetTime();
            if (qms2 - (LONGLONG)t1 > 3 || (LONGLONG)t1 - qms2 > 1 || (LONG)((DWORD)qms2 - tg) > 3 || (LONG)(tg - (DWORD)qms2) > 1) close_ok = 0;
        }
        CHECK(steps_ok && close_ok);
        CHECK(timeEndPeriod(1) == TIMERR_NOERROR);
        /* without it timeGetTime stays precise (1 ms) */
        DWORD g0 = timeGetTime(), g1;
        while ((g1 = timeGetTime()) == g0) {}
        CHECK(g1 - g0 <= 2);
    }

    /* invalid frees fail instead of killing the process (Unity frees CommandLineToArgvW's argv + 1) */
    {
        int ac = 0; LPWSTR *av = CommandLineToArgvW(L"a.exe b c", &ac);
        CHECK(av && ac == 3);
        CHECK(LocalFree(av + 1) == (HLOCAL)(av + 1) && GetLastError() == ERROR_INVALID_HANDLE);
        CHECK(LocalFree(av) == NULL);
        void *b = HeapAlloc(GetProcessHeap(), 0, 64);
        CHECK(HeapFree(GetProcessHeap(), 0, b));
        CHECK(!HeapFree(GetProcessHeap(), 0, b));   /* double free: refused */
        HANDLE wt = CreateWaitableTimerA(NULL, TRUE, NULL);
        LARGE_INTEGER due; due.QuadPart = -100000;   /* 10 ms */
        CHECK(wt && SetWaitableTimer(wt, &due, 0, NULL, NULL, FALSE) && WaitForSingleObject(wt, 1000) == WAIT_OBJECT_0);
        CloseHandle(wt);
    }


    /* VerSetConditionMask / VerifyVersionInfo against Windows 10.0.19045 */
    {
        OSVERSIONINFOEXW v = { sizeof v };
        ULONGLONG m = 0;
        CHECK(VerSetConditionMask(0, 0, VER_EQUAL) == 0);
        m = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
        CHECK(m == ((ULONGLONG)VER_GREATER_EQUAL << 3));
        m = VerSetConditionMask(m, VER_MINORVERSION, VER_GREATER_EQUAL);
        SetLastError(0);
        CHECK(!VerifyVersionInfoW(&v, 0, m) && GetLastError() == ERROR_BAD_ARGUMENTS);
        v.dwMajorVersion = 6; v.dwMinorVersion = 3;                                      /* "Windows 8.1 or later" */
        CHECK(VerifyVersionInfoW(&v, VER_MAJORVERSION | VER_MINORVERSION, m));
        v.dwMajorVersion = 10; v.dwMinorVersion = 0;
        CHECK(VerifyVersionInfoW(&v, VER_MAJORVERSION | VER_MINORVERSION, m));
        v.dwMajorVersion = 10; v.dwMinorVersion = 1;                                     /* the minor part matters once major is equal */
        SetLastError(0);
        CHECK(!VerifyVersionInfoW(&v, VER_MAJORVERSION | VER_MINORVERSION, m) && GetLastError() == ERROR_OLD_WIN_VERSION);
        v.dwMajorVersion = 11;
        SetLastError(0);
        CHECK(!VerifyVersionInfoW(&v, VER_MAJORVERSION, VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL)) && GetLastError() == ERROR_OLD_WIN_VERSION);
        v.dwBuildNumber = 22000;                                                          /* "Windows 11 build" */
        CHECK(!VerifyVersionInfoW(&v, VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_GREATER_EQUAL)));
        v.dwBuildNumber = 19041;
        CHECK(VerifyVersionInfoW(&v, VER_BUILDNUMBER, VerSetConditionMask(0, VER_BUILDNUMBER, VER_GREATER_EQUAL)));
        v.wProductType = VER_NT_WORKSTATION;
        CHECK(VerifyVersionInfoW(&v, VER_PRODUCT_TYPE, VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL)));
        v.wProductType = VER_NT_SERVER;
        CHECK(!VerifyVersionInfoW(&v, VER_PRODUCT_TYPE, VerSetConditionMask(0, VER_PRODUCT_TYPE, VER_EQUAL)));
    }

    /* RtlCaptureStackBackTrace: this program's frames */
    {
        void *frames[16] = { 0 }; ULONG hash = 0;
        USHORT n = RtlCaptureStackBackTrace(0, 16, frames, &hash);
        HMODULE self = GetModuleHandleW(NULL);
        IMAGE_NT_HEADERS *nh = (IMAGE_NT_HEADERS *)((BYTE *)self + ((IMAGE_DOS_HEADER *)self)->e_lfanew);
        BYTE *lo = (BYTE *)self, *hi = lo + nh->OptionalHeader.SizeOfImage;
        CHECK(n >= 1 && (BYTE *)frames[0] >= lo && (BYTE *)frames[0] < hi);              /* the first frame is main itself */
        ULONG sum = 0; for (USHORT i = 0; i < n; i++) sum += (ULONG)(ULONG_PTR)frames[i];
        CHECK(hash == sum);
        void *f2[16];
        CHECK(n < 2 || (RtlCaptureStackBackTrace(1, 16, f2, NULL) == n - 1));             /* skipping */
        CHECK(RtlCaptureStackBackTrace(0, 0, frames, NULL) == 0);                         /* nothing asked for */
        CHECK(RtlCaptureStackBackTrace(500, 4, frames, NULL) == 0);                       /* skipping more than there is */
    }
    /* ---- volumes, DOS devices, 16-bit file calls, FoldString, thread processes, system time ---- */
    {
        WCHAR vol[64], vol2[64], paths[16]; DWORD ret = 0;
        HANDLE fv = FindFirstVolumeW(vol, 64);
        CHECK(fv != INVALID_HANDLE_VALUE && !wcsncmp(vol, L"\\\\?\\Volume{", 11));
        CHECK(FindNextVolumeW(fv, vol2, 64) && wcscmp(vol, vol2));
        SetLastError(0xdeadbeef);
        CHECK(!FindNextVolumeW(fv, vol2, 64) && GetLastError() == ERROR_NO_MORE_FILES);
        CHECK(FindVolumeClose(fv));
        SetLastError(0xdeadbeef);
        CHECK(!FindVolumeClose(fv) && GetLastError() == ERROR_INVALID_HANDLE);
        SetLastError(0xdeadbeef);
        CHECK(FindFirstVolumeW(vol2, 4) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILENAME_EXCED_RANGE);
        WCHAR cvol[64];
        CHECK(GetVolumeNameForVolumeMountPointW(L"C:\\", cvol, 64) && !wcscmp(cvol, vol));   /* the same names */
        CHECK(GetVolumePathNamesForVolumeNameW(vol, paths, 16, &ret) && !wcscmp(paths, L"C:\\") && paths[4] == 0 && ret == 5);
        SetLastError(0xdeadbeef);
        CHECK(!GetVolumePathNamesForVolumeNameW(vol, paths, 2, &ret) && GetLastError() == ERROR_MORE_DATA && ret == 5);
        CHECK(!GetVolumePathNamesForVolumeNameW(L"\\\\?\\Volume{nothing}\\", paths, 16, &ret));
        WCHAR dev[256];
        CHECK(QueryDosDeviceW(L"C:", dev, 256) && !wcscmp(dev, L"\\Device\\HarddiskVolume1"));
        DWORD all = QueryDosDeviceW(NULL, dev, 256);
        CHECK(all > 6 && !wcscmp(dev, L"C:"));
        SetLastError(0xdeadbeef);
        CHECK(!QueryDosDeviceW(L"Q:", dev, 256) && GetLastError() == ERROR_FILE_NOT_FOUND);
        SetLastError(0xdeadbeef);
        CHECK(!QueryDosDeviceW(L"C:", dev, 3) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);

        char tmp[MAX_PATH]; GetTempPathA(sizeof tmp, tmp); strcat(tmp, "titania-lfile.txt");
        HFILE hf = _lcreat(tmp, 0);
        CHECK(hf != HFILE_ERROR);
        CHECK(_lwrite(hf, "hello world", 11) == 11 && _llseek(hf, 5, 0) == 5 && _lwrite(hf, "", 0) == 0);   /* 0 bytes truncates */
        CHECK(_lclose(hf) == 0);
        hf = _lopen(tmp, OF_READ);
        char rb[16] = "";
        CHECK(hf != HFILE_ERROR && _lread(hf, rb, sizeof rb) == 5 && !memcmp(rb, "hello", 5));
        CHECK(_llseek(hf, 0, 2) == 5);
        void (WINAPI *lzclose)(INT) = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LZClose");   /* lz32's import lib is not linked */
        CHECK(lzclose != NULL);
        if (lzclose) lzclose(hf);
        CHECK(_lopen("C:\\no\\such\\file.txt", OF_READ) == HFILE_ERROR);
        DeleteFileA(tmp);

        WCHAR fo[16];
        CHECK(FoldStringW(MAP_FOLDDIGITS, L"\x0663\x0664x\xFF15", -1, fo, 16) == 5 && !wcscmp(fo, L"34x5"));
        CHECK(FoldStringW(MAP_FOLDCZONE, L"\xFF21\xFF42", 2, fo, 16) == 2 && fo[0] == 'A' && fo[1] == 'b');   /* fullwidth forms */
        CHECK(FoldStringW(MAP_EXPAND_LIGATURES, L"\xFB01x\x00C6", -1, fo, 16) == 6 && !wcscmp(fo, L"fixAE"));
        CHECK(FoldStringW(MAP_COMPOSITE, L"\x00E9", 1, fo, 16) == 2 && fo[0] == 'e' && fo[1] == 0x0301);
        CHECK(FoldStringW(MAP_PRECOMPOSED, L"e\x0301", 2, fo, 16) == 1 && fo[0] == 0x00E9);
        CHECK(FoldStringW(MAP_FOLDDIGITS, L"\x0663", -1, NULL, 0) == 2);           /* size query */
        SetLastError(0xdeadbeef);
        CHECK(!FoldStringW(MAP_PRECOMPOSED | MAP_COMPOSITE, L"x", 1, fo, 16) && GetLastError() == ERROR_INVALID_FLAGS);
        SetLastError(0xdeadbeef);
        CHECK(!FoldStringW(0, L"x", 1, fo, 16) && GetLastError() == ERROR_INVALID_FLAGS);
        SetLastError(0xdeadbeef);
        CHECK(!FoldStringW(MAP_FOLDDIGITS, L"12345", 5, fo, 2) && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        SetLastError(0xdeadbeef);
        CHECK(!FoldStringW(MAP_FOLDDIGITS, NULL, 5, fo, 16) && GetLastError() == ERROR_INVALID_PARAMETER);
        char fa[8];
        CHECK(FoldStringA(MAP_FOLDDIGITS, "12", -1, fa, 8) == 3 && !strcmp(fa, "12"));

        CHECK(GetProcessIdOfThread(GetCurrentThread()) == GetCurrentProcessId());
        SetLastError(0xdeadbeef);
        CHECK(GetProcessIdOfThread((HANDLE)0x7654) == 0 && GetLastError() == ERROR_INVALID_HANDLE);
        SYSTEMTIME st; GetSystemTime(&st);
        SetLastError(0xdeadbeef);
        CHECK(!SetSystemTime(&st) && GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
        SetLastError(0xdeadbeef);
        CHECK(!SetSystemTime(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
#ifdef _WIN64
        UINT (WINAPI *wow2)(LPWSTR, UINT, WORD) = (void *)GetProcAddress(LoadLibraryA("kernelbase.dll"), "GetSystemWow64Directory2W");   /* kernelbase-only on Windows */
        WCHAR wd[MAX_PATH];
        CHECK(wow2 && wow2(wd, MAX_PATH, IMAGE_FILE_MACHINE_I386) > 0 && wcsstr(wd, L"SysWOW64"));
        SetLastError(0xdeadbeef);
        CHECK(wow2 && wow2(wd, MAX_PATH, IMAGE_FILE_MACHINE_ARMNT) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
#endif
    }

    /* regression: CompareString(A/W/Ex/Ordinal) and LCMapStringW crashed on a NULL string; Windows fails with ERROR_INVALID_PARAMETER */
    {
        WCHAR out[8];
        SetLastError(0xdeadbeef);
        CHECK(CompareStringW(LOCALE_USER_DEFAULT, 0, NULL, 3, L"abc", 3) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(CompareStringEx(L"en-US", 0, L"abc", 3, NULL, 3, NULL, NULL, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(CompareStringA(LOCALE_USER_DEFAULT, 0, "abc", 3, NULL, 3) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(CompareStringOrdinal(NULL, -1, L"a", -1, FALSE) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, NULL, 3, out, 8) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0xdeadbeef);
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, L"abc", 3, NULL, 8) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(CompareStringW(LOCALE_USER_DEFAULT, 0, L"abc", 3, L"abd", 3) == CSTR_LESS_THAN);
        CHECK(CompareStringA(LOCALE_USER_DEFAULT, NORM_IGNORECASE, "ABC", -1, "abc", -1) == CSTR_EQUAL);
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, L"abc", 3, out, 8) == 3 && out[0] == 'A' && out[2] == 'C');
        /* regression: case mapping was ASCII-only (the host's "C" locale) */
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_UPPERCASE, L"\x00e9\x0444", 2, out, 8) == 2 && out[0] == 0x00c9 && out[1] == 0x0424);
        CHECK(LCMapStringW(LOCALE_USER_DEFAULT, LCMAP_LOWERCASE, L"\x00c9", 1, out, 8) == 1 && out[0] == 0x00e9);
        CHECK(CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, L"\x00e9t\x00e9", -1, L"\x00c9T\x00c9", -1) == CSTR_EQUAL);
        CHECK(CompareStringW(LOCALE_USER_DEFAULT, 0, L"\x00e9", -1, L"\x00c9", -1) != CSTR_EQUAL);
        WCHAR up[] = L"stra\x00df" L"e \x00fc";
        CHECK(CharUpperW(up) == up && up[0] == 'S' && up[7] == 0x00dc && up[4] == 0x00df);   /* sharp s has no one-letter uppercase */
        CHECK((WCHAR)(ULONG_PTR)CharLowerW((WCHAR *)(ULONG_PTR)0x00c4) == 0x00e4);
    }

    /* regression: DeleteFile removed read-only files (Windows: ERROR_ACCESS_DENIED); the file
     * information calls reported a short buffer as ERROR_NOT_SUPPORTED or ignored it */
    {
        char tmp[MAX_PATH], path[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp);
        snprintf(path, sizeof path, "%stt_ro_file", tmp);
        HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(f != INVALID_HANDLE_VALUE);
        FILE_STANDARD_INFO si;
        SetLastError(0xdeadbeef);
        CHECK(!GetFileInformationByHandleEx(f, FileStandardInfo, &si, 4) && GetLastError() == ERROR_BAD_LENGTH);
        FILE_BASIC_INFO bi;
        SetLastError(0xdeadbeef);
        CHECK(!GetFileInformationByHandleEx(f, FileBasicInfo, &bi, sizeof bi - 1) && GetLastError() == ERROR_BAD_LENGTH);
        CHECK(GetFileInformationByHandleEx(f, FileStandardInfo, &si, sizeof si) && si.EndOfFile.QuadPart == 0 && !si.Directory);
        FILE_END_OF_FILE_INFO eof;
        eof.EndOfFile.QuadPart = 9;
        SetLastError(0xdeadbeef);
        CHECK(!SetFileInformationByHandle(f, FileEndOfFileInfo, &eof, 4) && GetLastError() == ERROR_BAD_LENGTH);
        CHECK(SetFileInformationByHandle(f, FileEndOfFileInfo, &eof, sizeof eof));
        CHECK(GetFileInformationByHandleEx(f, FileStandardInfo, &si, sizeof si) && si.EndOfFile.QuadPart == 9);
        SetLastError(0xdeadbeef);
        CHECK(!SetFileInformationByHandle(INVALID_HANDLE_VALUE, FileEndOfFileInfo, &eof, sizeof eof) && GetLastError() == ERROR_INVALID_HANDLE);
        CloseHandle(f);
        CHECK(SetFileAttributesA(path, FILE_ATTRIBUTE_READONLY));
        SetLastError(0xdeadbeef);
        CHECK(!DeleteFileA(path) && GetLastError() == ERROR_ACCESS_DENIED && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES);
        CHECK(SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL) && DeleteFileA(path));
        SetLastError(0xdeadbeef);
        CHECK(!DeleteFileA(path) && GetLastError() == ERROR_FILE_NOT_FOUND);
        SetLastError(0xdeadbeef);
        CHECK(!DeleteFileA(tmp) && GetLastError() == ERROR_ACCESS_DENIED);   /* a directory */
    }

    /* restart registration (Notepad++ asks GetApplicationRestartSettings at start-up) */
    {
        WCHAR cmd[64]; DWORD size = 64, flags = 99;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, &flags) == S_OK && !wcscmp(cmd, L"--restarted") && flags == 0);   /* registered above */
        CHECK(UnregisterApplicationRestart() == S_OK);
        size = 64;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, &flags) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
        CHECK(RegisterApplicationRestart(L"/restart now", RESTART_NO_PATCH) == S_OK);
        size = 0;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), NULL, &size, &flags) == S_OK && size == 13 && flags == RESTART_NO_PATCH);
        size = 4;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, NULL) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && size == 13);
        size = 64;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, &flags) == S_OK && size == 13 && !wcscmp(cmd, L"/restart now"));
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, NULL, &flags) == E_INVALIDARG);
        CHECK(RegisterApplicationRestart(L"x", 0x100) == E_INVALIDARG);
        WCHAR longcmd[1100];
        for (int i = 0; i < 1099; i++) longcmd[i] = 'a';
        longcmd[1099] = 0;
        CHECK(RegisterApplicationRestart(longcmd, 0) == E_INVALIDARG);
        CHECK(UnregisterApplicationRestart() == S_OK);
        size = 64;
        CHECK(GetApplicationRestartSettings(GetCurrentProcess(), cmd, &size, &flags) == HRESULT_FROM_WIN32(ERROR_NOT_FOUND));
    }
    /* NeedCurrentDirectoryForExePath (Unity Hub / Node child_process) */
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
    CHECK(NeedCurrentDirectoryForExePathW(L"cmd.exe") && NeedCurrentDirectoryForExePathA("cmd.exe"));
    CHECK(SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", L""));
    CHECK(!NeedCurrentDirectoryForExePathW(L"cmd.exe") && !NeedCurrentDirectoryForExePathA("cmd.exe"));   /* the variable exists (even empty) */
    CHECK(NeedCurrentDirectoryForExePathW(L".\\cmd.exe") && NeedCurrentDirectoryForExePathA("sub\\cmd.exe"));   /* a path: always */
    SetEnvironmentVariableW(L"NoDefaultCurrentDirectoryInExePath", NULL);
    /* SetHandleCount: Win32 has no limit (Unigine Heaven calls it) */
    CHECK(SetHandleCount(20) == 20 && SetHandleCount(255) == 255);
    if (!fails) printf("KERNELEXT OK\n");
    return fails;
}
