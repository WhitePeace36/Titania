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

    if (!fails) printf("KERNELEXT OK\n");
    return fails;
}
