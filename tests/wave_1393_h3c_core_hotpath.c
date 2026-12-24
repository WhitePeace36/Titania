/*
 * Wave 1393: Hunt-3C Hot-Path Performance, 0-XMM & Syscall Latency + Hunt-3B msvcrt crt_locks
 * Dual-arch (x86_64 + i386) correctness & edge-case regression tests.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char  *Buffer;
} MY_ANSI_STRING;

typedef LONG (WINAPI *fn_LdrGetProcedureAddress)(HMODULE, const MY_ANSI_STRING *, ULONG, void **);
typedef LONG (WINAPI *fn_LdrGetProcedureAddressEx)(HMODULE, const MY_ANSI_STRING *, ULONG, void **, ULONG);
typedef LONG (WINAPI *fn_LdrGetProcedureAddressForCaller)(HMODULE, const MY_ANSI_STRING *, ULONG, void **, ULONG, void *);
typedef LONG (WINAPI *fn_RtlGetLastNtStatus)(void);
typedef void (WINAPI *fn_RtlGetCurrentProcessorNumberEx)(PROCESSOR_NUMBER *);

/* ---- 1. src/file.cpp: GetFileTime, GetFileInformationByHandle(Ex), read_dosattrib ---- */
static void test_file_hotpaths(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    DWORD dl = GetTempPathA(sizeof(dir), dir);
    CHECK(dl > 0 && dl < sizeof(dir), "GetTempPathA");
    snprintf(path, sizeof(path), "%sw1393_file_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());

    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileA test file");
    if (h == INVALID_HANDLE_VALUE) return;

    const char payload[] = "wave-1393-file-hotpath";
    DWORD wr = 0;
    CHECK(WriteFile(h, payload, (DWORD)(sizeof(payload) - 1), &wr, NULL) && wr == sizeof(payload) - 1, "WriteFile");

    BY_HANDLE_FILE_INFORMATION fi;
    memset(&fi, 0, sizeof(fi));
    CHECK(GetFileInformationByHandle(h, &fi), "GetFileInformationByHandle");
    CHECK((fi.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) ==
          (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM), "fgetxattr DOSATTRIB parity");
    CHECK(fi.nFileSizeLow == sizeof(payload) - 1 && fi.nFileSizeHigh == 0, "file size");

    /* GetFileTime direct statx path: exact match with GetFileInformationByHandle */
    FILETIME ct = {0}, at = {0}, wt = {0}, wt2 = {0};
    CHECK(GetFileTime(h, &ct, &at, &wt), "GetFileTime all 3");
    CHECK(CompareFileTime(&ct, &fi.ftCreationTime) == 0, "GetFileTime creation matches");
    CHECK(CompareFileTime(&at, &fi.ftLastAccessTime) == 0, "GetFileTime access matches");
    CHECK(CompareFileTime(&wt, &fi.ftLastWriteTime) == 0, "GetFileTime write matches");
    CHECK(GetFileTime(h, NULL, NULL, &wt2) && CompareFileTime(&wt, &wt2) == 0, "GetFileTime write-only");
    CHECK(GetFileTime(h, NULL, NULL, NULL), "GetFileTime all-NULL");

    /* Invalid handle & unwritable out-ptr */
    SetLastError(0);
    CHECK(!GetFileTime(INVALID_HANDLE_VALUE, &ct, &at, &wt) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetFileTime INVALID_HANDLE_VALUE");
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc RO for file test");
    if (ro) {
        SetLastError(0);
        CHECK(!GetFileTime(h, (FILETIME *)ro, NULL, NULL) && GetLastError() == ERROR_NOACCESS,
              "GetFileTime RO pointer -> ERROR_NOACCESS");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* GetFileInformationByHandleEx deferred fp classes */
    typedef BOOL (WINAPI *fn_GFIBHE)(HANDLE, int, void *, DWORD);
    fn_GFIBHE pEx = (fn_GFIBHE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetFileInformationByHandleEx");
    CHECK(pEx != NULL, "GetFileInformationByHandleEx export");
    if (pEx) {
        BYTE buf[512];
        /* FileBasicInfo (0) */
        memset(buf, 0, sizeof(buf));
        CHECK(pEx(h, 0, buf, 40), "FileBasicInfo");
        DWORD basic_attrs = 0;
        memcpy(&basic_attrs, buf + 32, 4);
        CHECK((basic_attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) ==
              (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM), "FileBasicInfo DOSATTRIB");

        /* FileStandardInfo (1) */
        memset(buf, 0, sizeof(buf));
        CHECK(pEx(h, 1, buf, 24), "FileStandardInfo");
        LONGLONG eof = 0;
        memcpy(&eof, buf + 8, 8);
        CHECK(eof == (LONGLONG)(sizeof(payload) - 1) && buf[21] == 0, "FileStandardInfo eof & !dir");

        /* FileNameInfo (2) */
        memset(buf, 0, sizeof(buf));
        CHECK(pEx(h, 2, buf, sizeof(buf)), "FileNameInfo");
        DWORD nlen = 0;
        memcpy(&nlen, buf, 4);
        CHECK(nlen > 0 && (nlen & 1) == 0, "FileNameInfo non-empty");

        /* FileStreamInfo (7) */
        memset(buf, 0, sizeof(buf));
        CHECK(pEx(h, 7, buf, sizeof(buf)), "FileStreamInfo");
        LONGLONG ssz = 0;
        memcpy(&ssz, buf + 8, 8);
        CHECK(ssz == (LONGLONG)(sizeof(payload) - 1), "FileStreamInfo size");

        /* FileAttributeTagInfo (9) */
        memset(buf, 0, sizeof(buf));
        CHECK(pEx(h, 9, buf, 8), "FileAttributeTagInfo");
        DWORD tag_attrs = 0;
        memcpy(&tag_attrs, buf, 4);
        CHECK((tag_attrs & FILE_ATTRIBUTE_HIDDEN) != 0, "FileAttributeTagInfo DOSATTRIB");

        /* FileStorageInfo (16), FileAlignmentInfo (17), FileIdInfo (18), FileCaseSensitiveInfo (23) */
        CHECK(pEx(h, 16, buf, 28), "FileStorageInfo");
        CHECK(pEx(h, 17, buf, 4), "FileAlignmentInfo");
        CHECK(pEx(h, 18, buf, 24), "FileIdInfo");
        CHECK(pEx(h, 23, buf, 4), "FileCaseSensitiveInfo");
    }

    /* Attributes-only open (0 desired access -> O_PATH fallback in read_dosattrib) */
    HANDLE h_attr = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h_attr != INVALID_HANDLE_VALUE, "CreateFileA attributes-only");
    if (h_attr != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION fi2;
        memset(&fi2, 0, sizeof(fi2));
        CHECK(GetFileInformationByHandle(h_attr, &fi2), "GetFileInformationByHandle on attrs-only handle");
        CHECK((fi2.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) ==
              (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM), "O_PATH fallback preserves DOSATTRIB");
        CloseHandle(h_attr);
    }

    /* Path-based GetFileAttributesA (no redundant lstat on regular file) */
    DWORD pa = GetFileAttributesA(path);
    CHECK(pa != INVALID_FILE_ATTRIBUTES &&
          (pa & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) == (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM),
          "GetFileAttributesA DOSATTRIB");

    CloseHandle(h);
    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
    DeleteFileA(path);
}

/* ---- 2. src/winmm_timer.cpp: VM-gen cached cb_executable + mid-timer VirtualProtect invalidation ---- */
static volatile LONG g_timer_ticks = 0;
static HANDLE g_fifth;
static LONGLONG g_freq, g_at[5];   /* when the last five ticks came */
static void CALLBACK periodic_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    LARGE_INTEGER q;
    LONG n = InterlockedIncrement(&g_timer_ticks);
    QueryPerformanceCounter(&q);
    g_at[n % 5] = q.QuadPart;
    if (n >= 5 && (q.QuadPart - g_at[(n + 1) % 5]) * 1000 <= 25 * g_freq) SetEvent(g_fifth);   /* five ticks within 25 ms */
}

static void test_winmm_timer_cache(void)
{
    LARGE_INTEGER f, t0, t1;
    g_timer_ticks = 0;
    g_fifth = CreateEventW(NULL, FALSE, FALSE, NULL);
    QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
    g_freq = f.QuadPart;
    UINT id = timeSetEvent(1, 1, periodic_cb, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    CHECK(id != 0, "timeSetEvent periodic");
    if (id) {
        CHECK(WaitForSingleObject(g_fifth, 5000) == WAIT_OBJECT_0, "five ticks of a periodic timer within 25 ms");   /* (bug of the test: it had to come within Sleep(25), also on a loaded PC) */
        CHECK(timeKillEvent(id) == TIMERR_NOERROR, "timeKillEvent periodic");
        CHECK(g_timer_ticks >= 5, "periodic timer fired >= 5 ticks on cached fast path");
        QueryPerformanceCounter(&t1);
        CHECK(g_timer_ticks <= (t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart, "no more than one tick a ms");
    }

    /* Dynamic executable callback page: start timer, let it fire, then remove execute permission mid-timer!
     * VM generation counter must invalidate the cached cb_executable entry so the timer thread stops safely
     * instead of jumping into a non-executable page. */
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc RWX timer stub");
    if (page) {
#if defined(_M_X64) || defined(__x86_64__)
        /* mov eax, 1; lock xadd [r8], eax; ret   (user = r8 = &counter) */
        /* Simpler: just ret (0xC3) — we verify timer fires then survives VirtualProtect(PAGE_READONLY) */
        page[0] = 0xC3; /* ret */
#else
        /* stdcall 5 DWORD args (20 bytes): ret 20 */
        page[0] = 0xC2; page[1] = 0x14; page[2] = 0x00;
#endif
        UINT id2 = timeSetEvent(1, 1, (LPTIMECALLBACK)page, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
        CHECK(id2 != 0, "timeSetEvent dynamic RWX stub");
        if (id2) {
            Sleep(10);
            DWORD oldp = 0;
            CHECK(VirtualProtect(page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RWX -> RO mid-timer");
            Sleep(15);
            /* Timer auto-cancelled on non-executable detection; killing either returns TIMERR_NOCANDO or NOERROR */
            timeKillEvent(id2);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

/* (LIFE-1), run with TITANIA_TEST_TIMER_CALL_MS=100: timeKillEvent of a TIME_KILL_SYNCHRONOUS timer that signals an event returns
 * after the signal. Bug: it came later, also to another event that had got the handle's value by then */
static void test_kill_event_timer(void)
{
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    UINT id = timeSetEvent(1, 1, (LPTIMECALLBACK)ev, 0, TIME_PERIODIC | TIME_CALLBACK_EVENT_SET | TIME_KILL_SYNCHRONOUS);
    CHECK(id != 0, "timeSetEvent, periodic event");
    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "the first signal");
    Sleep(10);   /* the second one is due: on its way, held before the signal */
    CHECK(timeKillEvent(id) == TIMERR_NOERROR, "timeKillEvent, periodic event");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "the kill waits for the signal on its way");
    CHECK(WaitForSingleObject(ev, 150) == WAIT_TIMEOUT, "no signal after the kill");
    CloseHandle(ev);
}

/* "gone" (WM5-6), run with TITANIA_TEST_TIMER_CALL_MS=100: the callback's page loses its execute right after the timer thread
 * has checked it and before the call. Bug: the process ended with C0000005. Any other fault is still the program's. */
static BYTE *g_page, *g_other;
static volatile LONG g_jumps;
static LONG CALLBACK gone_veh(EXCEPTION_POINTERS *ep)
{
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    if (r->ExceptionCode == STATUS_ACCESS_VIOLATION && r->ExceptionInformation[0] == 8 && r->ExceptionInformation[1] == (ULONG_PTR)g_page) InterlockedIncrement(&g_jumps);
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG WINAPI gone_filter(EXCEPTION_POINTERS *ep)
{
    const EXCEPTION_RECORD *r = ep->ExceptionRecord;
    CHECK(g_other && r->ExceptionCode == STATUS_ACCESS_VIOLATION && r->ExceptionInformation[0] == 8 && r->ExceptionInformation[1] == (ULONG_PTR)g_other,
          "an unhandled exception that is not the callback's own");
    if (!g_fail) printf("WAVE_1393_H3C_CORE_HOTPATH gone OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), g_fail ? 1 : 0);
    return EXCEPTION_EXECUTE_HANDLER;
}
static void CALLBACK jumps_elsewhere(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    ((void (*)(void))(void *)g_other)();
}
static int test_callback_gone(void)
{
#ifdef _WIN64
    static const BYTE count[] = { 0xF0, 0x41, 0xFF, 0x00, 0xC3 };                                     /* lock inc dword [r8]; ret */
#else
    static const BYTE count[] = { 0x8B, 0x44, 0x24, 0x0C, 0xF0, 0xFF, 0x00, 0xC2, 0x14, 0x00 };       /* mov eax, [esp+12]; lock inc dword [eax]; ret 20 */
#endif
    volatile LONG ticks = 0;
    DWORD old;
    HANDLE next = CreateEventW(NULL, FALSE, FALSE, NULL);
    AddVectoredExceptionHandler(1, gone_veh);
    SetUnhandledExceptionFilter(gone_filter);
    g_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(g_page, count, sizeof count);
    UINT id = timeSetEvent(1, 1, (LPTIMECALLBACK)(void *)g_page, (DWORD_PTR)&ticks, TIME_PERIODIC);
    CHECK(id != 0, "timeSetEvent");
    for (int i = 0; i < 5000 && !ticks; i++) Sleep(1);
    CHECK(ticks == 1, "the first tick");
    Sleep(10);   /* the second one is due: checked, held before the call */
    CHECK(VirtualProtect(g_page, 4096, PAGE_READONLY, &old), "VirtualProtect");
    CHECK(timeSetEvent(1, 1, (LPTIMECALLBACK)next, 0, TIME_ONESHOT | TIME_CALLBACK_EVENT_SET) != 0, "timeSetEvent, event");
    CHECK(WaitForSingleObject(next, 5000) == WAIT_OBJECT_0, "the timer thread goes on");
    CHECK(g_jumps == 1, "the call met the closed page");
    CHECK(ticks == 1, "no tick after it");
    CHECK(timeKillEvent(id) == TIMERR_NOCANDO, "the timer without a callback is gone");
    g_other = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(timeSetEvent(1, 1, jumps_elsewhere, 0, TIME_ONESHOT) != 0, "timeSetEvent, a callback that faults");
    Sleep(5000);   /* (gone_filter ends the process) */
    CHECK(0, "the fault of a callback did not reach the program");
    return 1;
}

/* ---- 3 & 4. kernel32_heap GetProcessHeap + kernel32_ext GetCurrentProcessorNumberEx ---- */
static jmp_buf g_cpuex_jmp;
static volatile DWORD g_cpuex_exc_code = 0;
static LONG CALLBACK cpuex_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION) {
        g_cpuex_exc_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_cpuex_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_heap_and_cpuex(void)
{
    HANDLE ph = GetProcessHeap();
    CHECK(ph != NULL, "GetProcessHeap non-NULL");
    void *p = HeapAlloc(ph, HEAP_ZERO_MEMORY, 96);
    CHECK(p != NULL, "HeapAlloc on process heap");
    if (p) {
        CHECK(HeapSize(ph, 0, p) == 96, "HeapSize == 96");
        CHECK(HeapFree(ph, 0, p), "HeapFree");
    }

    PROCESSOR_NUMBER pn;
    memset(&pn, 0xCC, sizeof(pn));
    GetCurrentProcessorNumberEx(&pn);
    DWORD ncpus = GetActiveProcessorCount(0);
    CHECK(pn.Group == 0 && pn.Reserved == 0 && pn.Number < ncpus, "GetCurrentProcessorNumberEx valid");

    fn_RtlGetCurrentProcessorNumberEx pRtl = (fn_RtlGetCurrentProcessorNumberEx)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetCurrentProcessorNumberEx");
    CHECK(pRtl != NULL, "RtlGetCurrentProcessorNumberEx export");
    if (pRtl) {
        memset(&pn, 0xAA, sizeof(pn));
        pRtl(&pn);
        CHECK(pn.Group == 0 && pn.Reserved == 0 && pn.Number < ncpus, "RtlGetCurrentProcessorNumberEx valid");
        /* NULL and read-only pointer raise STATUS_ACCESS_VIOLATION on Win11 26100 */
        void *veh = AddVectoredExceptionHandler(1, cpuex_av_veh);
        g_cpuex_exc_code = 0;
        if (setjmp(g_cpuex_jmp) == 0) pRtl(NULL);
        /* (x86: no exception, q1440.procnum.RtlGetCurrentProcessorNumberEx.null) */
        CHECK(g_cpuex_exc_code == (sizeof(void *) == 8 ? STATUS_ACCESS_VIOLATION : 0), "RtlGetCurrentProcessorNumberEx(NULL) -> STATUS_ACCESS_VIOLATION");
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            g_cpuex_exc_code = 0;
            if (setjmp(g_cpuex_jmp) == 0) pRtl((PROCESSOR_NUMBER *)ro);
            CHECK(g_cpuex_exc_code == STATUS_ACCESS_VIOLATION, "RtlGetCurrentProcessorNumberEx(RO) -> STATUS_ACCESS_VIOLATION");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
    }
}

/* ---- 5. kernel32 GetSystemTime & GetLocalTime ---- */
static uint64_t st_to_ft64(const SYSTEMTIME *st)
{
    FILETIME ft = {0, 0};
    if (!SystemTimeToFileTime(st, &ft)) return 0;
    return ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static void test_system_and_local_time(void)
{
    SYSTEMTIME st, lt, st_from_ft, lt_from_ft;
    FILETIME ft_utc, ft_loc;
    GetSystemTimeAsFileTime(&ft_utc);
    GetSystemTime(&st);
    GetLocalTime(&lt);

    CHECK(st.wYear >= 2020 && st.wMonth >= 1 && st.wMonth <= 12 && st.wDay >= 1 && st.wDay <= 31, "GetSystemTime valid date");
    CHECK(st.wHour <= 23 && st.wMinute <= 59 && st.wSecond <= 59 && st.wMilliseconds <= 999, "GetSystemTime valid time");
    CHECK(lt.wYear >= 2020 && lt.wMonth >= 1 && lt.wMonth <= 12 && lt.wDay >= 1 && lt.wDay <= 31, "GetLocalTime valid date");
    CHECK(lt.wHour <= 23 && lt.wMinute <= 59 && lt.wSecond <= 59 && lt.wMilliseconds <= 999, "GetLocalTime valid time");

    CHECK(FileTimeToSystemTime(&ft_utc, &st_from_ft), "FileTimeToSystemTime");
    uint64_t u1 = st_to_ft64(&st), u2 = st_to_ft64(&st_from_ft);
    int64_t du = (int64_t)(u1 - u2);
    if (du < 0) du = -du;
    CHECK(du < 20000000LL /* 2 s */, "GetSystemTime matches GetSystemTimeAsFileTime");

    CHECK(FileTimeToLocalFileTime(&ft_utc, &ft_loc), "FileTimeToLocalFileTime");
    CHECK(FileTimeToSystemTime(&ft_loc, &lt_from_ft), "FileTimeToSystemTime local");
    uint64_t l1 = st_to_ft64(&lt), l2 = st_to_ft64(&lt_from_ft);
    int64_t dl = (int64_t)(l1 - l2);
    if (dl < 0) dl = -dl;
    CHECK(dl < 20000000LL /* 2 s */, "GetLocalTime matches FileTimeToLocalFileTime");

    /* Repeated calls hit cached local UTC offset */
    SYSTEMTIME lt2;
    for (int i = 0; i < 64; i++) GetLocalTime(&lt2);
    int64_t dl2 = (int64_t)(st_to_ft64(&lt2) - l1);
    CHECK(dl2 >= 0 && dl2 < 50000000LL, "Repeated GetLocalTime monotonic & consistent");

    /* NULL safety */
    GetSystemTime(NULL);
    GetLocalTime(NULL);
}

/* ---- 6. dinput & xinput hot paths ---- */
typedef struct {
    DWORD dwOfs, dwData, dwTimeStamp, dwSequence;
    UINT_PTR uAppData;
} MY_DIDEVICEOBJECTDATA;

typedef struct {
    DWORD dwSize, dwHeaderSize, dwObj, dwHow;
} MY_DIPROPHEADER;

typedef struct {
    MY_DIPROPHEADER diph;
    DWORD dwData;
} MY_DIPROPDWORD;

typedef struct {
    const GUID *pguid;
    DWORD dwOfs, dwType, dwFlags;
} MY_DIOBJECTDATAFORMAT;

typedef struct {
    DWORD dwSize, dwObjSize, dwFlags, dwDataSize, dwNumObjs;
    MY_DIOBJECTDATAFORMAT *rgodf;
} MY_DIDATAFORMAT;

typedef struct IDI8W IDI8W;
typedef struct IDIDev8W IDIDev8W;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDI8W *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDI8W *);
    ULONG   (WINAPI *Release)(IDI8W *);
    HRESULT (WINAPI *CreateDevice)(IDI8W *, const GUID *, IDIDev8W **, void *);
} IDI8WVtbl;
struct IDI8W { IDI8WVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDIDev8W *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IDIDev8W *);
    ULONG   (WINAPI *Release)(IDIDev8W *);
    HRESULT (WINAPI *GetCapabilities)(IDIDev8W *, void *);
    HRESULT (WINAPI *EnumObjects)(IDIDev8W *, void *, void *, DWORD);
    HRESULT (WINAPI *GetProperty)(IDIDev8W *, const GUID *, MY_DIPROPHEADER *);
    HRESULT (WINAPI *SetProperty)(IDIDev8W *, const GUID *, const MY_DIPROPHEADER *);
    HRESULT (WINAPI *Acquire)(IDIDev8W *);
    HRESULT (WINAPI *Unacquire)(IDIDev8W *);
    HRESULT (WINAPI *GetDeviceState)(IDIDev8W *, DWORD, void *);
    HRESULT (WINAPI *GetDeviceData)(IDIDev8W *, DWORD, MY_DIDEVICEOBJECTDATA *, DWORD *, DWORD);
    HRESULT (WINAPI *SetDataFormat)(IDIDev8W *, const MY_DIDATAFORMAT *);
    HRESULT (WINAPI *SetEventNotification)(IDIDev8W *, HANDLE);
    HRESULT (WINAPI *SetCooperativeLevel)(IDIDev8W *, HWND, DWORD);
} IDIDev8WVtbl;
struct IDIDev8W { IDIDev8WVtbl *lpVtbl; };

static void test_dinput_and_xinput(void)
{
    HMODULE di = LoadLibraryA("dinput8.dll");
    CHECK(di != NULL, "LoadLibrary dinput8.dll");
    if (di) {
        typedef HRESULT (WINAPI *fn_DI8Create)(HINSTANCE, DWORD, const GUID *, void **, void *);
        fn_DI8Create pCreate = (fn_DI8Create)GetProcAddress(di, "DirectInput8Create");
        CHECK(pCreate != NULL, "DirectInput8Create export");
        if (pCreate) {
            static const GUID IID_IDirectInput8W_ = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
            static const GUID GUID_SysKeyboard_   = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
            IDI8W *pdi = NULL;
            HRESULT hr = pCreate(GetModuleHandleA(NULL), 0x0800, &IID_IDirectInput8W_, (void **)&pdi, NULL);
            CHECK(hr == S_OK && pdi != NULL, "DirectInput8Create");
            if (pdi) {
                IDIDev8W *dev = NULL;
                hr = pdi->lpVtbl->CreateDevice(pdi, &GUID_SysKeyboard_, &dev, NULL);
                CHECK(hr == S_OK && dev != NULL, "CreateDevice SysKeyboard");
                if (dev) {
                    MY_DIOBJECTDATAFORMAT odfs[256];
                    for (DWORD i = 0; i < 256; i++) {
                        odfs[i].pguid = NULL;
                        odfs[i].dwOfs = i;
                        odfs[i].dwType = 0x0000000Cu /* DIDFT_BUTTON */ | 0x80000000u /* DIDFT_OPTIONAL */ | (i << 8);
                        odfs[i].dwFlags = 0;
                    }
                    MY_DIDATAFORMAT df = { sizeof(df), sizeof(MY_DIOBJECTDATAFORMAT), 0x2 /* DIDF_RELAXIS */, 256, 256, odfs };
                    CHECK(dev->lpVtbl->SetDataFormat(dev, &df) == S_OK, "SetDataFormat keyboard");
                    MY_DIPROPDWORD prop = { { sizeof(prop), sizeof(prop.diph), 0, 0 /* DIPH_DEVICE */ }, 64 };
                    CHECK(dev->lpVtbl->SetProperty(dev, (const GUID *)(ULONG_PTR)1 /* DIPROP_BUFFERSIZE */, &prop.diph) == S_OK,
                          "SetProperty DIPROP_BUFFERSIZE");
                    CHECK(dev->lpVtbl->SetCooperativeLevel(dev, NULL, 0x8 /* DISCL_BACKGROUND */ | 0x2 /* DISCL_NONEXCLUSIVE */) == S_OK,
                          "SetCooperativeLevel");
                    CHECK(dev->lpVtbl->Acquire(dev) == S_OK, "Acquire keyboard");

                    BYTE kstate[256];
                    memset(kstate, 0x5A, sizeof(kstate));
                    /* Seqlock 0-XMM fast path */
                    for (int i = 0; i < 16; i++)
                        CHECK(dev->lpVtbl->GetDeviceState(dev, sizeof(kstate), kstate) == S_OK, "GetDeviceState fast path");
                    CHECK(kstate[0] == 0 && kstate[255] == 0, "GetDeviceState wrote neutral state");
                    CHECK(dev->lpVtbl->GetDeviceState(dev, 256, NULL) == E_POINTER, "GetDeviceState NULL -> E_POINTER");
                    CHECK(dev->lpVtbl->GetDeviceState(dev, 16, kstate) == E_INVALIDARG, "GetDeviceState wrong size");

                    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                    if (ro) {
                        CHECK(dev->lpVtbl->GetDeviceState(dev, 256, ro) == E_POINTER, "GetDeviceState RO -> E_POINTER");
                        VirtualFree(ro, 0, MEM_RELEASE);
                    }

                    /* GetDeviceData SBO path (small <= 32 and large > 32 requests) */
                    MY_DIDEVICEOBJECTDATA evs[40];
                    DWORD cnt = 16;
                    CHECK(dev->lpVtbl->GetDeviceData(dev, sizeof(MY_DIDEVICEOBJECTDATA), evs, &cnt, 1 /* DIGDD_PEEK */) == S_OK && cnt == 0,
                          "GetDeviceData SBO peek");
                    cnt = 40;
                    CHECK(dev->lpVtbl->GetDeviceData(dev, sizeof(MY_DIDEVICEOBJECTDATA), evs, &cnt, 0) == S_OK && cnt == 0,
                          "GetDeviceData >32 cap");
                    cnt = 0xFFFFFFFFu;
                    CHECK(dev->lpVtbl->GetDeviceData(dev, sizeof(MY_DIDEVICEOBJECTDATA), NULL, &cnt, 0) == S_OK && cnt == 0,
                          "GetDeviceData flush NULL out");

                    dev->lpVtbl->Unacquire(dev);
                    dev->lpVtbl->Release(dev);
                }
                pdi->lpVtbl->Release(pdi);
            }
        }
        FreeLibrary(di);
    }

    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "LoadLibrary xinput1_4.dll");
    if (xi) {
        typedef struct { WORD wLeftMotorSpeed, wRightMotorSpeed; } MY_XINPUT_VIB;
        typedef DWORD (WINAPI *fn_XInputSetState)(DWORD, MY_XINPUT_VIB *);
        fn_XInputSetState pSet = (fn_XInputSetState)GetProcAddress(xi, "XInputSetState");
        CHECK(pSet != NULL, "XInputSetState export");
        if (pSet) {
            MY_XINPUT_VIB v = { 1000, 2000 };
            CHECK(pSet(4, &v) == ERROR_BAD_ARGUMENTS, "XInputSetState user=4 -> ERROR_BAD_ARGUMENTS");
            CHECK(pSet(0, NULL) == ERROR_BAD_ARGUMENTS, "XInputSetState NULL -> ERROR_BAD_ARGUMENTS");
            DWORD r = pSet(0, &v);
            CHECK(r == ERROR_SUCCESS || r == ERROR_DEVICE_NOT_CONNECTED, "XInputSetState slot 0 valid result");
        }
        FreeLibrary(xi);
    }
}

/* ---- 8. msvcrt & msvcrt_str: _errno, _msize, crt_locks, strnlen, wmemcpy, wmemmove ---- */
typedef int *(__cdecl *fn__errno)(void);
typedef size_t (__cdecl *fn__msize)(void *);
typedef void (__cdecl *fn__lock)(int);
typedef void (__cdecl *fn__unlock)(int);
typedef size_t (__cdecl *fn_strnlen)(const char *, size_t);
typedef WCHAR *(__cdecl *fn_wmemcpy)(WCHAR *, const WCHAR *, size_t);
typedef WCHAR *(__cdecl *fn_wmemmove)(WCHAR *, const WCHAR *, size_t);

struct lock_worker_arg {
    fn__errno p_errno;
    fn__lock p_lock;
    fn__unlock p_unlock;
    int slot;
    int *errno_ptr;
};
static DWORD WINAPI crt_lock_thread(void *arg)
{
    struct lock_worker_arg *a = (struct lock_worker_arg *)arg;
    a->errno_ptr = a->p_errno();
    *a->errno_ptr = 100 + a->slot;
    for (int i = 0; i < 2000; i++) {
        a->p_lock(a->slot);
        a->p_lock(a->slot); /* recursive */
        a->p_unlock(a->slot);
        a->p_unlock(a->slot);
    }
    return (*a->p_errno() == 100 + a->slot) ? 0 : 1;
}

static void test_msvcrt_hotpaths(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibrary msvcrt.dll");
    if (!crt) return;

    fn__errno p_errno = (fn__errno)GetProcAddress(crt, "_errno");
    fn__msize p_msize = (fn__msize)GetProcAddress(crt, "_msize");
    fn__lock p_lock = (fn__lock)GetProcAddress(crt, "_lock");
    fn__unlock p_unlock = (fn__unlock)GetProcAddress(crt, "_unlock");
    fn_strnlen p_strnlen = (fn_strnlen)GetProcAddress(crt, "strnlen");
    fn_wmemcpy p_wmemcpy = (fn_wmemcpy)GetProcAddress(crt, "wmemcpy");
    fn_wmemmove p_wmemmove = (fn_wmemmove)GetProcAddress(crt, "wmemmove");
    void *(__cdecl *p_malloc)(size_t) = (void *(__cdecl *)(size_t))GetProcAddress(crt, "malloc");
    void (__cdecl *p_free)(void *) = (void (__cdecl *)(void *))GetProcAddress(crt, "free");

    CHECK(p_errno && p_msize && p_lock && p_unlock && p_strnlen && p_wmemcpy && p_wmemmove && p_malloc && p_free,
          "msvcrt exports");
    if (!p_errno || !p_msize || !p_lock || !p_unlock || !p_strnlen || !p_wmemcpy || !p_wmemmove || !p_malloc || !p_free)
        return;

    /* _errno TLS cache */
    int *e0 = p_errno();
    int *e1 = p_errno();
    CHECK(e0 != NULL && e0 == e1, "_errno stable per thread");
    *e0 = 22;
    CHECK(*p_errno() == 22, "_errno read/write");
    *e0 = 0;

    /* Multi-thread _errno isolation + alignas(64) crt_locks recursion */
    struct lock_worker_arg args[4];
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        args[i].p_errno = p_errno;
        args[i].p_lock = p_lock;
        args[i].p_unlock = p_unlock;
        args[i].slot = i;
        args[i].errno_ptr = NULL;
        ths[i] = CreateThread(NULL, 0, crt_lock_thread, &args[i], 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread crt_lock_thread");
    }
    for (int i = 0; i < 4; i++) {
        if (ths[i]) {
            WaitForSingleObject(ths[i], 5000);
            DWORD ec = 99;
            GetExitCodeThread(ths[i], &ec);
            CHECK(ec == 0 && args[i].errno_ptr != NULL && args[i].errno_ptr != e0, "thread _errno & _lock");
            CloseHandle(ths[i]);
        }
    }

    /* _msize: LFH small, xheap large, NULL, bad pointer */
    static const size_t sizes[] = { 1, 16, 48, 256, 4096, 65536, 262144 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        void *b = p_malloc(sizes[i]);
        CHECK(b != NULL, "msvcrt malloc");
        if (b) {
            CHECK(p_msize(b) == sizes[i], "_msize exact size");
            p_free(b);
        }
    }
    CHECK(p_msize(NULL) == (size_t)-1, "_msize(NULL) == -1");   /* (sweep324 p3._msize NULL, both DLLs) */
    CHECK(p_msize((void *)(uintptr_t)0x1234) == (size_t)-1, "_msize(bad) == -1");

    /* strnlen: unaligned offsets, exact bounds, NULL with n=0, long strings */
    CHECK(p_strnlen(NULL, 0) == 0, "strnlen(NULL, 0) == 0");
    CHECK(p_strnlen("", 10) == 0, "strnlen empty");
    char sbuf[128];
    memset(sbuf, 'A', sizeof(sbuf));
    for (int off = 0; off < 8; off++) {
        for (int len = 0; len <= 40; len++) {
            sbuf[off + len] = '\0';
            CHECK(p_strnlen(sbuf + off, (size_t)len + 16) == (size_t)len, "strnlen full");
            CHECK(p_strnlen(sbuf + off, (size_t)len) == (size_t)len, "strnlen exact");
            if (len > 0) CHECK(p_strnlen(sbuf + off, (size_t)(len - 1)) == (size_t)(len - 1), "strnlen clamped");
            sbuf[off + len] = 'A';
        }
    }

    /* wmemcpy & wmemmove: n=0, small <=32 WCHARs (<=64B), large >32 WCHARs, overlapping */
    WCHAR wsrc[96], wdst[96];
    for (int i = 0; i < 96; i++) wsrc[i] = (WCHAR)(0x1000 + i);
    CHECK(p_wmemcpy(wdst, wsrc, 0) == wdst, "wmemcpy n=0");
    CHECK(p_wmemmove(wdst, wsrc, 0) == wdst, "wmemmove n=0");
    static const size_t wlens[] = { 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 33, 64, 96 };
    for (size_t i = 0; i < sizeof(wlens) / sizeof(wlens[0]); i++) {
        size_t n = wlens[i];
        memset(wdst, 0, sizeof(wdst));
        CHECK(p_wmemcpy(wdst, wsrc, n) == wdst && memcmp(wdst, wsrc, n * 2) == 0, "wmemcpy exact");
    }
    /* Overlapping forward & backward wmemmove (both small <=32 and large >32) */
    memcpy(wdst, wsrc, sizeof(wdst));
    CHECK(p_wmemmove(wdst + 3, wdst, 20) == wdst + 3 && memcmp(wdst + 3, wsrc, 40) == 0, "wmemmove small overlap fwd");
    memcpy(wdst, wsrc, sizeof(wdst));
    CHECK(p_wmemmove(wdst, wdst + 3, 20) == wdst && memcmp(wdst, wsrc + 3, 40) == 0, "wmemmove small overlap bwd");
    memcpy(wdst, wsrc, sizeof(wdst));
    CHECK(p_wmemmove(wdst + 5, wdst, 64) == wdst + 5 && memcmp(wdst + 5, wsrc, 128) == 0, "wmemmove large overlap fwd");
    memcpy(wdst, wsrc, sizeof(wdst));
    CHECK(p_wmemmove(wdst, wdst + 5, 64) == wdst && memcmp(wdst, wsrc + 5, 128) == 0, "wmemmove large overlap bwd");
}

/* ---- 9. rtl LdrGetProcedureAddress* & loader_api GetModuleHandleExW/A ---- */
static void test_ldr_and_gmhex(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE self = GetModuleHandleW(NULL);
    CHECK(nt && k32 && self, "core module handles");
    if (!nt || !k32 || !self) return;

    fn_LdrGetProcedureAddress pLdr = (fn_LdrGetProcedureAddress)GetProcAddress(nt, "LdrGetProcedureAddress");
    fn_LdrGetProcedureAddressEx pLdrEx = (fn_LdrGetProcedureAddressEx)GetProcAddress(nt, "LdrGetProcedureAddressEx");
    fn_LdrGetProcedureAddressForCaller pLdrFC = (fn_LdrGetProcedureAddressForCaller)GetProcAddress(nt, "LdrGetProcedureAddressForCaller");
    fn_RtlGetLastNtStatus pLsv = (fn_RtlGetLastNtStatus)GetProcAddress(nt, "RtlGetLastNtStatus");
    CHECK(pLdr && pLdrEx && pLdrFC, "LdrGetProcedureAddress* exports");

    if (pLdr && pLdrEx && pLdrFC) {
        FARPROC exp_gtc = GetProcAddress(k32, "GetTickCount");
        CHECK(exp_gtc != NULL, "GetProcAddress GetTickCount");

        /* Non-NUL-terminated ANSI_STRING (garbage right after Length) */
        char non_nul[32];
        memset(non_nul, 'X', sizeof(non_nul));
        memcpy(non_nul, "GetTickCount", 12);
        MY_ANSI_STRING as = { 12, 12, non_nul };

        /* Preserve LastError & LastStatusValue across both cold and hot cache-hit calls */
        SetLastError(0x13579BDFu);
        LONG lsv_before = pLsv ? pLsv() : 0;
        void *out = NULL;
        CHECK(pLdr(k32, &as, 0, &out) == 0 && out == (void *)exp_gtc, "LdrGetProcedureAddress 1st");
        CHECK(GetLastError() == 0x13579BDFu, "LdrGetProcedureAddress preserves LastError");
        if (pLsv) CHECK(pLsv() == lsv_before, "LdrGetProcedureAddress preserves LastStatusValue");

        out = NULL;
        CHECK(pLdr(k32, &as, 0, &out) == 0 && out == (void *)exp_gtc, "LdrGetProcedureAddress hot hit");
        CHECK(GetLastError() == 0x13579BDFu, "LdrGetProcedureAddress hot hit preserves LastError");
        out = NULL;
        CHECK(pLdrEx(k32, &as, 0, &out, 0) == 0 && out == (void *)exp_gtc, "LdrGetProcedureAddressEx hot hit");
        out = NULL;
        CHECK(pLdrFC(k32, &as, 0, &out, 0, NULL) == 0 && out == (void *)exp_gtc, "LdrGetProcedureAddressForCaller hot hit");

        /* 1-byte "w" ANSI_STRING must not read uninitialized nbuf[1] */
        char one_w[2] = { 'w', 'g' };
        MY_ANSI_STRING as_w = { 1, 1, one_w };
        out = (void *)0x1;
        CHECK(pLdr(k32, &as_w, 0, &out) == (LONG)0xC0000139 && out == NULL, "1-byte \"w\" -> STATUS_PROCEDURE_NOT_FOUND");
        out = (void *)0x1;
        CHECK(pLdrEx(k32, &as_w, 0, &out, 0) == (LONG)0xC0000139 && out == NULL, "Ex 1-byte \"w\" -> STATUS_PROCEDURE_NOT_FOUND");
        out = (void *)0x1;
        CHECK(pLdrFC(k32, &as_w, 0, &out, 0, NULL) == (LONG)0xC0000139 && out == NULL, "ForCaller 1-byte \"w\" -> STATUS_PROCEDURE_NOT_FOUND");

        /* Embedded NUL rejected with STATUS_PROCEDURE_NOT_FOUND */
        char nul_in[16] = "Get\0TickCount";
        MY_ANSI_STRING as_nul = { 12, 12, nul_in };
        out = (void *)0x1;
        CHECK(pLdr(k32, &as_nul, 0, &out) == (LONG)0xC0000139 && out == NULL, "embedded NUL -> STATUS_PROCEDURE_NOT_FOUND");

        /* NULL out, RO out, PAGE_GUARD out */
        CHECK(pLdr(k32, &as, 0, NULL) == (LONG)0xC000000D, "NULL out -> STATUS_INVALID_PARAMETER");
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            CHECK(pLdr(k32, &as, 0, (void **)ro) == (LONG)0xC0000005, "RO out -> STATUS_ACCESS_VIOLATION");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        if (gp) {
            CHECK(pLdr(k32, &as, 0, (void **)gp) == (LONG)0x80000001, "PAGE_GUARD out -> STATUS_GUARD_PAGE_VIOLATION");
            VirtualFree(gp, 0, MEM_RELEASE);
        }

        /* Invalid module & ordinal 0 */
        out = (void *)0x1;
        CHECK(pLdr((HMODULE)(uintptr_t)0x1000, &as, 0, &out) == (LONG)0xC0000135 && out == NULL, "bad module -> STATUS_DLL_NOT_FOUND");
        out = (void *)0x1;
        CHECK(pLdr(k32, NULL, 0, &out) == (LONG)0xC0000138 && out == NULL, "ord 0 -> STATUS_ORDINAL_NOT_FOUND");
    }

    /* GetModuleHandleExW / A hot paths and edge cases */
    HMODULE hm = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &hm) && hm == self,
          "GetModuleHandleExW(UNCHANGED, NULL)");
    hm = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, &hm) && hm == self,
          "GetModuleHandleExA(UNCHANGED, NULL)");
    hm = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCWSTR)(void *)test_ldr_and_gmhex, &hm) && hm == self,
          "GetModuleHandleExW(FROM_ADDRESS|UNCHANGED, main exe fn)");
    hm = NULL;
    CHECK(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCSTR)(void *)test_ldr_and_gmhex, &hm) && hm == self,
          "GetModuleHandleExA(FROM_ADDRESS|UNCHANGED, main exe fn)");
    hm = NULL;
    CHECK(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                             (LPCWSTR)(void *)GetProcAddress(k32, "GetTickCount"), &hm) && hm == k32,
          "GetModuleHandleExW(FROM_ADDRESS|UNCHANGED, kernel32 fn)");

    /* Named refcount + FreeLibrary */
    hm = NULL;
    CHECK(GetModuleHandleExW(0, L"kernel32.dll", &hm) && hm == k32, "GetModuleHandleExW refcounted");
    if (hm) FreeLibrary(hm);

    /* Invalid out / RO out / PAGE_GUARD out */
    SetLastError(0);
    CHECK(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetModuleHandleExW NULL out");
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        SetLastError(0);
        CHECK(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, (HMODULE *)ro) &&
              GetLastError() == ERROR_NOACCESS, "GetModuleHandleExW RO out -> ERROR_NOACCESS");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
    if (gp) {
        SetLastError(0);
        CHECK(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, NULL, (HMODULE *)gp) &&
              GetLastError() == ERROR_NOACCESS, "GetModuleHandleExW PAGE_GUARD out -> ERROR_NOACCESS");
        VirtualFree(gp, 0, MEM_RELEASE);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "gone")) { test_kill_event_timer(); return test_callback_gone(); }
    test_file_hotpaths();
    test_winmm_timer_cache();
    test_heap_and_cpuex();
    test_system_and_local_time();
    test_dinput_and_xinput();
    test_msvcrt_hotpaths();
    test_ldr_and_gmhex();
    if (g_fail) {
        fprintf(stderr, "WAVE_1393_H3C_CORE_HOTPATH FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1393_H3C_CORE_HOTPATH OK\n");
    return 0;
}
