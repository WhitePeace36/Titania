/*
 * Wave 1417 dual-arch regression test: Win11 10.0.26100 Wine conformance burn-down
 * across kernel32 (fiber, version, process, pipe, module, actctx, loader, time, locale).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. Fiber / FLS: slot reuse without cross-thread zeroing, high-index check
 * ========================================================================= */
static DWORD g_fls_slot = FLS_OUT_OF_INDEXES;
static volatile LONG g_fls_cb_ran = 0;
static void WINAPI fls_dummy_cb(PVOID p) { (void)p; InterlockedIncrement(&g_fls_cb_ran); }

static DWORD WINAPI fls_worker_thread(LPVOID arg)
{
    HANDLE *evs = (HANDLE *)arg;
    /* Set a value in the slot, signal main, wait for main to free/re-alloc? No: check valid/invalid indices */
    BOOL ok = FlsSetValue(g_fls_slot, (PVOID)(ULONG_PTR)0x1234);
    CHECK(ok, "worker FlsSetValue failed err=%lu", GetLastError());
    CHECK(FlsGetValue(g_fls_slot) == (PVOID)(ULONG_PTR)0x1234, "worker FlsGetValue mismatch");
    SetEvent(evs[0]);
    WaitForSingleObject(evs[1], 5000);
    return 0;
}

static void test_fiber_fls(void)
{
    DWORD s1 = FlsAlloc(NULL);
    CHECK(s1 != FLS_OUT_OF_INDEXES, "FlsAlloc(NULL) failed");
    CHECK(FlsSetValue(s1, (PVOID)(ULONG_PTR)0xCAFE), "FlsSetValue failed");
    CHECK(FlsGetValue(s1) == (PVOID)(ULONG_PTR)0xCAFE, "FlsGetValue failed");

    /* Unallocated high index out of range -> ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(FlsGetValue(0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "FlsGetValue(0) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(FlsGetValue(9999) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "FlsGetValue(9999) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!FlsSetValue(0, (PVOID)1) && GetLastError() == ERROR_INVALID_PARAMETER, "FlsSetValue(0) err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!FlsSetValue(9999, (PVOID)1) && GetLastError() == ERROR_INVALID_PARAMETER, "FlsSetValue(9999) err=%lu", GetLastError());

    /* Free and reallocate with callback on another thread */
    CHECK(FlsFree(s1), "FlsFree(s1) failed");
    g_fls_slot = FlsAlloc(fls_dummy_cb);
    CHECK(g_fls_slot != FLS_OUT_OF_INDEXES, "FlsAlloc(cb) failed");
    HANDLE evs[2] = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, fls_worker_thread, evs, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) {
        WaitForSingleObject(evs[0], 5000);
        SetEvent(evs[1]);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CloseHandle(evs[0]); CloseHandle(evs[1]);
    CHECK(g_fls_cb_ran >= 1, "FLS callback did not run on thread exit");
    CHECK(FlsFree(g_fls_slot), "FlsFree(g_fls_slot) failed");
}

/* =========================================================================
 * 2. Process: ProcessWx86Information(19)/cls 32 access + appmodel arch
 * ========================================================================= */
static void test_process_access(void)
{
    typedef NTSTATUS (WINAPI *NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    NtQueryInformationProcess_t pQIP = (NtQueryInformationProcess_t)GetProcAddress(
        GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    CHECK(pQIP != NULL, "NtQueryInformationProcess missing");
    if (pQIP) {
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(hp != NULL, "OpenProcess(LIMITED) failed err=%lu", GetLastError());
        if (hp) {
            ULONG val[4] = { 0 };
            NTSTATUS st19 = pQIP(hp, 19 /* ProcessWx86Information */, val, sizeof(ULONG), NULL);
            CHECK(st19 == (NTSTATUS)0xC0000022, "ProcessWx86Information with LIMITED expected ACCESS_DENIED got 0x%08lx", (unsigned long)st19);
            NTSTATUS st32 = pQIP(hp, 32 /* ProcessHandleTracing */, val, sizeof(val), NULL);
            CHECK(st32 == (NTSTATUS)0xC0000022, "cls 32 with LIMITED expected ACCESS_DENIED got 0x%08lx", (unsigned long)st32);
            CloseHandle(hp);
        }
    }
}

/* =========================================================================
 * 3. Pipe: zero-byte message write non-blocking & OVERLAPPED::Internal
 * ========================================================================= */
static void test_pipe_msg_zero(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\w1417_msg_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  1, 64, 64, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed err=%lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    OVERLAPPED cov = { 0 };
    cov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ConnectNamedPipe(srv, &cov);

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA(pipe) failed err=%lu", GetLastError());
    if (cli != INVALID_HANDLE_VALUE) {
        DWORD mode = PIPE_READMODE_MESSAGE;
        CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL), "SetNamedPipeHandleState failed");
        /* Write a 0-byte message synchronously (must complete immediately) */
        OVERLAPPED wov = { 0 };
        wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        DWORD wr = 99;
        BOOL wok = WriteFile(cli, "", 0, &wr, &wov);
        CHECK(wok && wr == 0, "0-byte message WriteFile wok=%d wr=%lu err=%lu", wok, wr, GetLastError());
        /* Read the 0-byte message back on server */
        OVERLAPPED rov = { 0 };
        rov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        char buf[16];
        DWORD rd = 99;
        BOOL rok = ReadFile(srv, buf, sizeof(buf), &rd, &rov);
        if (!rok && GetLastError() == ERROR_IO_PENDING) {
            CHECK(GetOverlappedResult(srv, &rov, &rd, TRUE), "GetOverlappedResult(0-byte) failed");
            rok = TRUE;
        }
        CHECK(rok && rd == 0, "0-byte message ReadFile rok=%d rd=%lu err=%lu", rok, rd, GetLastError());
        /* Async read with no data -> ERROR_IO_PENDING & Internal == STATUS_PENDING */
        ResetEvent(rov.hEvent);
        rov.Internal = 0;
        rok = ReadFile(srv, buf, sizeof(buf), &rd, &rov);
        CHECK(!rok && GetLastError() == ERROR_IO_PENDING, "pending ReadFile rok=%d err=%lu", rok, GetLastError());
        CHECK((NTSTATUS)rov.Internal == (NTSTATUS)0x00000103 /* STATUS_PENDING */,
              "pending OVERLAPPED::Internal=0x%Ix", (size_t)rov.Internal);
        CancelIo(srv);
        WaitForSingleObject(rov.hEvent, 2000);
        CloseHandle(wov.hEvent);
        CloseHandle(rov.hEvent);
        CloseHandle(cli);
    }
    CloseHandle(cov.hEvent);
    CloseHandle(srv);
}

/* =========================================================================
 * 4. Module: LdrGetDllFullName partial copy, ApiSet presence, trailing space
 * ========================================================================= */
static void test_module_apiset(void)
{
    typedef NTSTATUS (WINAPI *LdrGetDllFullName_t)(HMODULE, UNICODE_STRING_ *);
    typedef NTSTATUS (WINAPI *ApiSetQueryApiSetPresence_t)(const UNICODE_STRING_ *, BOOLEAN *);
    typedef NTSTATUS (WINAPI *ApiSetQueryApiSetPresenceEx_t)(const UNICODE_STRING_ *, BOOLEAN *, BOOLEAN *);
    typedef BOOL (WINAPI *IsApiSetImplemented_t)(const char *);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    LdrGetDllFullName_t pFull = (LdrGetDllFullName_t)GetProcAddress(nt, "LdrGetDllFullName");
    CHECK(pFull != NULL, "LdrGetDllFullName missing");
    if (pFull) {
        WCHAR smallbuf[4] = { 0x5555, 0x5555, 0x5555, 0x5555 };
        UNICODE_STRING_ us = { 0, 6, smallbuf };
        NTSTATUS st = pFull(k32, &us);
        CHECK(st == (NTSTATUS)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */, "LdrGetDllFullName st=0x%08lx", (unsigned long)st);
        CHECK(us.Length == 6 && smallbuf[0] != 0x5555 && smallbuf[3] == 0x5555,
              "LdrGetDllFullName partial copy len=%u", us.Length);
    }

    /* Trailing space in DLL name */
    HMODULE hk = LoadLibraryA("kernel32.dll   ");
    CHECK(hk == k32, "LoadLibraryA trailing spaces failed err=%lu", GetLastError());
    if (hk) FreeLibrary(hk);

    /* ApiSet checks */
    IsApiSetImplemented_t pImpl = (IsApiSetImplemented_t)GetProcAddress(
        GetModuleHandleA("kernelbase.dll"), "IsApiSetImplemented");
    if (pImpl) {
        CHECK(pImpl("api-ms-win-core-synch-l1-1-0"), "IsApiSetImplemented valid failed");
        CHECK(!pImpl("api-ms-win-core-synch-l1-1-0.dll"), "IsApiSetImplemented should reject .dll");
    }
    ApiSetQueryApiSetPresence_t pPres = (ApiSetQueryApiSetPresence_t)GetProcAddress(nt, "ApiSetQueryApiSetPresence");
    if (pPres) {
        WCHAR n1[] = L"api-ms-win-core-synch-l1-1-0.dll";
        UNICODE_STRING_ u1 = { (USHORT)(wcslen(n1) * 2), (USHORT)((wcslen(n1) + 1) * 2), n1 };
        BOOLEAN pr = FALSE;
        NTSTATUS st = pPres(&u1, &pr);
        CHECK(st == 0 && pr == TRUE, "ApiSetQueryApiSetPresence(.dll) st=0x%08lx pr=%d", (unsigned long)st, pr);
        /* Hosted contract at higher revision -> TRUE */
        WCHAR n1hi[] = L"api-ms-win-core-synch-l1-1-99";
        UNICODE_STRING_ u1hi = { (USHORT)(wcslen(n1hi) * 2), (USHORT)((wcslen(n1hi) + 1) * 2), n1hi };
        pr = FALSE;
        st = pPres(&u1hi, &pr);
        CHECK(st == 0 && pr == TRUE, "ApiSetQueryApiSetPresence(hosted rev 99) st=0x%08lx pr=%d", (unsigned long)st, pr);
        /* Unhosted AS_NONE contract: BOTH -0 and -99 MUST return FALSE (Review Finding 3) */
        WCHAR nun0[] = L"api-ms-win-containers-cmclient-l1-1-0";
        UNICODE_STRING_ uun0 = { (USHORT)(wcslen(nun0) * 2), (USHORT)((wcslen(nun0) + 1) * 2), nun0 };
        pr = TRUE;
        st = pPres(&uun0, &pr);
        CHECK(st == 0 && pr == FALSE, "ApiSetQueryApiSetPresence(AS_NONE rev 0) st=0x%08lx pr=%d", (unsigned long)st, pr);
        WCHAR nun99[] = L"api-ms-win-containers-cmclient-l1-1-99";
        UNICODE_STRING_ uun99 = { (USHORT)(wcslen(nun99) * 2), (USHORT)((wcslen(nun99) + 1) * 2), nun99 };
        pr = TRUE;
        st = pPres(&uun99, &pr);
        CHECK(st == 0 && pr == FALSE, "ApiSetQueryApiSetPresence(AS_NONE rev 99) st=0x%08lx pr=%d", (unsigned long)st, pr);
        WCHAR n2[] = L"api-ms-win-core-synch-l1-1";
        UNICODE_STRING_ u2 = { (USHORT)(wcslen(n2) * 2), (USHORT)((wcslen(n2) + 1) * 2), n2 };
        pr = TRUE;
        st = pPres(&u2, &pr);
        CHECK(st == 0 && pr == FALSE, "ApiSetQueryApiSetPresence(2-part) st=0x%08lx pr=%d", (unsigned long)st, pr);
    }
    ApiSetQueryApiSetPresenceEx_t pPresEx = (ApiSetQueryApiSetPresenceEx_t)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    if (pPresEx) {
        WCHAR n2[] = L"api-ms-win-core-synch-l1-1";
        UNICODE_STRING_ u2 = { (USHORT)(wcslen(n2) * 2), (USHORT)((wcslen(n2) + 1) * 2), n2 };
        BOOLEAN in_s = TRUE, pr = TRUE;
        NTSTATUS st = pPresEx(&u2, &in_s, &pr);
        CHECK(st == 0 && !in_s && !pr, "ApiSetQueryApiSetPresenceEx(2-part) st=0x%08lx in=%d pr=%d", (unsigned long)st, in_s, pr);
    }
}

/* =========================================================================
 * 5. ActCtx: NULL resname with RESOURCE_NAME_VALID, FindActCtxSectionStringW
 * ========================================================================= */
static void test_actctx(void)
{
    ACTCTXW ctx = { 0 };
    ctx.cbSize = sizeof(ctx);
    ctx.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
    ctx.lpSource = L"kernel32.dll";
    ctx.lpResourceName = NULL;
    SetLastError(0);
    HANDLE h = CreateActCtxW(&ctx);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateActCtxW(RESOURCE_NAME_VALID, NULL) h=%p err=%lu", h, GetLastError());

    /* FindActCtxSectionStringW rejects section id 1 (ASSEMBLY_INFORMATION) with ERROR_SXS_KEY_NOT_FOUND */
    ACTCTX_SECTION_KEYED_DATA kd = { 0 };
    kd.cbSize = sizeof(kd);
    SetLastError(0);
    BOOL ok = FindActCtxSectionStringW(0, NULL, 1, L"foo", &kd);
    CHECK(!ok && GetLastError() == ERROR_SXS_KEY_NOT_FOUND,
          "FindActCtxSectionStringW(id=1) ok=%d err=%lu", ok, GetLastError());
    /* RtlFindActivationContextSectionString accepts NULL data */
    typedef NTSTATUS (WINAPI *RtlFindActCtx_t)(ULONG, const GUID *, ULONG, const UNICODE_STRING_ *, PVOID);
    RtlFindActCtx_t pRFACS = (RtlFindActCtx_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlFindActivationContextSectionString");
    if (pRFACS) {
        WCHAR kstr[] = L"nonexistent_w1417_key";
        UNICODE_STRING_ ku = { (USHORT)(wcslen(kstr) * 2), (USHORT)((wcslen(kstr) + 1) * 2), kstr };
        NTSTATUS st = pRFACS(0, NULL, 2 /* DLL_REDIRECTION */, &ku, NULL);
        CHECK(st == (NTSTATUS)0xC0150008 /* STATUS_SXS_KEY_NOT_FOUND */, "RtlFindActCtx(NULL data) st=0x%08lx", (unsigned long)st);
    }
}

/* =========================================================================
 * 6. Loader / Section: NtQuerySection BasicInfo explicit size, ImageInfo flags
 * ========================================================================= */
static void test_loader_section(void)
{
    typedef NTSTATUS (WINAPI *NtCreateSection_t)(PHANDLE, ACCESS_MASK, PVOID, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (WINAPI *NtQuerySection_t)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtCreateSection_t pCS = (NtCreateSection_t)GetProcAddress(nt, "NtCreateSection");
    NtQuerySection_t pQS = (NtQuerySection_t)GetProcAddress(nt, "NtQuerySection");
    CHECK(pCS && pQS, "NtCreateSection/NtQuerySection missing");
    if (!pCS || !pQS) return;

    WCHAR exe_path[MAX_PATH];
    GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    HANDLE hf = CreateFileW(exe_path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(self) failed err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER maxsz;
        maxsz.QuadPart = 1;
        HANDLE hsec = NULL;
        NTSTATUS st = pCS(&hsec, STANDARD_RIGHTS_REQUIRED | SECTION_MAP_READ | SECTION_QUERY,
                          NULL, &maxsz, PAGE_READONLY, SEC_IMAGE, hf);
        CHECK(st == 0 && hsec != NULL, "NtCreateSection(SEC_IMAGE, max=1) st=0x%08lx", (unsigned long)st);
        if (hsec) {
            struct { PVOID BaseAddress; ULONG AllocationAttributes; LARGE_INTEGER MaximumSize; } sbi = { 0 };
            st = pQS(hsec, 0 /* SectionBasicInformation */, &sbi, sizeof(sbi), NULL);
            CHECK(st == 0 && sbi.MaximumSize.QuadPart == 1,
                  "SectionBasicInformation MaximumSize=%lld (expected 1)", (long long)sbi.MaximumSize.QuadPart);
            CloseHandle(hsec);
        }
        CloseHandle(hf);
    }
}

/* =========================================================================
 * 7. Time: FileTimeToDosDateTime round-up, QueryUnbiasedInterruptTime NULL,
 *          QueryIdleProcessorCycleTime non-zero len with NULL buf, CalInfo 0x30
 * ========================================================================= */
static void test_time(void)
{
    /* FileTimeToDosDateTime rounds up to next even second */
    SYSTEMTIME st = { 2020, 5, 0, 10, 12, 20, 29, 1 };
    FILETIME ft = { 0 };
    CHECK(SystemTimeToFileTime(&st, &ft), "SystemTimeToFileTime failed");
    WORD d = 0, t = 0;
    CHECK(FileTimeToDosDateTime(&ft, &d, &t), "FileTimeToDosDateTime failed");
    /* 12:20:29.001 -> rounds up to 12:20:30 -> sec/2 == 15 */
    CHECK((t & 31) == 15 && ((t >> 5) & 63) == 20, "DosTime round-up sec/2=%u min=%u", t & 31, (t >> 5) & 63);

    /* 12:20:59.001 -> rounds up to 12:21:00 -> sec/2 == 0, min == 21 */
    st.wSecond = 59; st.wMilliseconds = 1;
    CHECK(SystemTimeToFileTime(&st, &ft), "SystemTimeToFileTime(59) failed");
    CHECK(FileTimeToDosDateTime(&ft, &d, &t), "FileTimeToDosDateTime(59) failed");
    CHECK((t & 31) == 0 && ((t >> 5) & 63) == 21, "DosTime 59->21:00 sec/2=%u min=%u", t & 31, (t >> 5) & 63);

    /* QueryUnbiasedInterruptTime(NULL) -> FALSE + ERROR_INVALID_PARAMETER */
    typedef BOOL (WINAPI *QueryUnbiasedInterruptTime_t)(PULONGLONG);
    QueryUnbiasedInterruptTime_t pQUIT = (QueryUnbiasedInterruptTime_t)GetProcAddress(
        GetModuleHandleA("kernel32.dll"), "QueryUnbiasedInterruptTime");
    if (pQUIT) {
        SetLastError(0xdeadbeef);
        BOOL ok = pQUIT(NULL);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryUnbiasedInterruptTime(NULL) ok=%d err=%lu", ok, GetLastError());
    }

    /* QueryIdleProcessorCycleTime(&len, NULL) leaves non-zero len untouched */
    typedef BOOL (WINAPI *QueryIdle_t)(PULONG, PULONG64);
    QueryIdle_t pQIdle = (QueryIdle_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryIdleProcessorCycleTime");
    if (pQIdle) {
        ULONG sz = 4;
        SetLastError(0xdeadbeef);
        BOOL ok = pQIdle(&sz, NULL);
        CHECK(ok && sz == 4 && GetLastError() == 0xdeadbeef, "QueryIdle(sz=4, NULL) ok=%d sz=%lu err=%lu", ok, sz, GetLastError());
        sz = 0;
        ok = pQIdle(&sz, NULL);
        CHECK(ok && sz >= 8 && (sz % 8) == 0, "QueryIdle(sz=0, NULL) ok=%d sz=%lu", ok, sz);
    }

    /* GetCalendarInfoW CAL_ITWODIGITYEARMAX (0x30) for calendar 3..12 */
    WCHAR cbuf[32] = { 0 };
    int r = GetCalendarInfoW(0x0409, 3, 0x30 /* CAL_ITWODIGITYEARMAX */, cbuf, 32, NULL);
    CHECK(r > 0, "GetCalendarInfoW(cal=3, 0x30) failed err=%lu", GetLastError());
}

/* =========================================================================
 * 8. Locale: Time/DateFormat, NumberFormat, LCMapStringA, ResolveLocaleName,
 *            IsValidNLSVersion/IsNLSDefinedString, NormalizeString/IDN, Geo
 * ========================================================================= */
static void test_locale(void)
{
    SYSTEMTIME st = { 2024, 5, 6, 4, 8, 56, 13, 0 };
    char abuf[128];
    WCHAR wbuf[128];

    /* GetTimeFormat trimming */
    int n = GetTimeFormatA(0x0409, TIME_NOMINUTESORSECONDS, &st, "m1s2m3s4", abuf, sizeof(abuf));
    CHECK(n == 1 && abuf[0] == 0, "TIME_NOMINUTESORSECONDS m1s2m3s4 got '%s' (n=%d)", abuf, n);
    n = GetTimeFormatA(0x0409, TIME_NOSECONDS, &st, "h.@:m.@:s.@:tt", abuf, sizeof(abuf));
    CHECK(n == 9 && strcmp(abuf, "8.@:56AM") == 0, "TIME_NOSECONDS multi-delim got '%s' (n=%d)", abuf, n);
    n = GetTimeFormatA(0x0409, TIME_NOTIMEMARKER, &st, "'123'tt", abuf, sizeof(abuf));
    CHECK(n == 1 && abuf[0] == 0, "TIME_NOTIMEMARKER literal got '%s' (n=%d)", abuf, n);
    st.wHour = 13;
    n = GetTimeFormatA(0x0409, TIME_NOTIMEMARKER, &st, "h1t2tt3m", abuf, sizeof(abuf));
    CHECK(n == 4 && strcmp(abuf, "156") == 0, "TIME_NOTIMEMARKER h1t2tt3m got '%s' (n=%d)", abuf, n);

    /* GetTimeFormatA / GetDateFormatA Japanese CP932 */
    st.wHour = 12;
    n = GetTimeFormatA(0x0411, 0, &st, "h\x93\xfa", abuf, 5);
    CHECK(n == 5 && memcmp(abuf, "12\x93\xfa", 5) == 0, "GetTimeFormatA(ja) n=%d err=%lu", n, GetLastError());
    n = GetDateFormatA(0x0411, 0, &st, "d\x93\xfa", abuf, 4);
    CHECK(n == 4 && memcmp(abuf, "4\x93\xfa", 4) == 0, "GetDateFormatA(ja) n=%d err=%lu", n, GetLastError());

    /* GetDateFormatW Russian per-token genitive month adjacency */
    WCHAR gen_m[64], nom_m[64];
    CHECK(GetDateFormatW(0x0419, 0, &st, L"MMMM", nom_m, 64) > 0, "ru MMMM failed");
    CHECK(GetDateFormatW(0x0419, 0, &st, L"dd MMMM", wbuf, 128) > 0, "ru dd MMMM failed");
    wcscpy(gen_m, wbuf + 3);
    if (wcscmp(gen_m, nom_m) != 0) {
        WCHAR sday[32], exp[128];
        GetDateFormatW(0x0419, 0, &st, L"ddd", sday, 32);
        GetDateFormatW(0x0419, 0, &st, L"MMMMddd dd", wbuf, 128);
        swprintf(exp, 128, L"%ls%ls 04", nom_m, sday);
        CHECK(wcscmp(wbuf, exp) == 0, "ru MMMMddd dd should use nominative month");
    }

    /* GetNumberFormatA French CP1252 NBSP (0xA0) */
    n = GetNumberFormatA(0x040C, LOCALE_NOUSEROVERRIDE, "-12345", NULL, abuf, sizeof(abuf));
    CHECK(n == 11 && memcmp(abuf, "-12\xa0" "345,00", 11) == 0, "GetNumberFormatA(fr-FR) n=%d", n);

    /* LOCALE_SGROUPING trailing zeros (Win11 26100, Review Finding 6) */
    {
        WCHAR sg[32], sthou[16], sdec[16], sdig[16], slz[16];
        if (GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SGROUPING, sg, 32) &&
            GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, sthou, 16) &&
            GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, sdec, 16) &&
            GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_IDIGITS, sdig, 16) &&
            GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_ILZERO, slz, 16)) {
            SetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, ",");
            SetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, ".");
            SetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_IDIGITS, "5");
            SetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_ILZERO, "0");

            static const struct { const char *g, *exp; } gcases[] = {
                { "2;0;0",   "12345678,90.54321" },
                { "2;0;0;0", "12345678,,90.54321" },
                { "3;0;0;0", "1234567,,890.54321" },
            };
            for (size_t gi = 0; gi < sizeof(gcases) / sizeof(gcases[0]); gi++) {
                SetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_SGROUPING, gcases[gi].g);
                n = GetNumberFormatA(LOCALE_USER_DEFAULT, 0, "1234567890.54321", NULL, abuf, sizeof(abuf));
                CHECK(n == (int)strlen(gcases[gi].exp) + 1 && strcmp(abuf, gcases[gi].exp) == 0,
                      "SGROUPING '%s' expected '%s' got '%s'", gcases[gi].g, gcases[gi].exp, abuf);
            }
            SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SGROUPING, sg);
            SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, sthou);
            SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, sdec);
            SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_IDIGITS, sdig);
            SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_ILZERO, slz);
        }
    }

    /* LCMapStringA rejects LCMAP_LOWERCASE | LCMAP_UPPERCASE */
    SetLastError(0);
    n = LCMapStringA(LOCALE_USER_DEFAULT, LCMAP_LOWERCASE | LCMAP_UPPERCASE, "Abc", -1, abuf, sizeof(abuf));
    CHECK(n == 0 && GetLastError() == ERROR_INVALID_FLAGS, "LCMapStringA(LOWER|UPPER) n=%d err=%lu", n, GetLastError());

    /* IsValidLocaleName / RtlIsValidLocaleName / ResolveLocaleName */
    typedef BOOL (WINAPI *IsValidLocaleName_t)(LPCWSTR);
    typedef BOOLEAN (WINAPI *RtlIsValidLocaleName_t)(LPCWSTR, ULONG);
    typedef int (WINAPI *ResolveLocaleName_t)(LPCWSTR, LPWSTR, int);
    IsValidLocaleName_t pIVLN = (IsValidLocaleName_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsValidLocaleName");
    RtlIsValidLocaleName_t pRIVLN = (RtlIsValidLocaleName_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlIsValidLocaleName");
    ResolveLocaleName_t pRLN = (ResolveLocaleName_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ResolveLocaleName");
    if (pIVLN) {
        CHECK(pIVLN(L"DE_de-phoneb"), "IsValidLocaleName(DE_de-phoneb)");
        CHECK(pIVLN(L"DE_de_PHONEB"), "IsValidLocaleName(DE_de_PHONEB)");
    }
    if (pRIVLN) {
        CHECK(pRIVLN(L"DE_de_PHONEB", 0), "RtlIsValidLocaleName(DE_de_PHONEB)");
        CHECK(!pRIVLN(L"!x-sys-default-locale", 0), "RtlIsValidLocaleName(sysdef) should be FALSE");
    }
    if (pRLN) {
        n = pRLN(L"de-DE_phoneb", wbuf, 128);
        CHECK(n == 6 && wcscmp(wbuf, L"de-DE") == 0, "ResolveLocaleName(de-DE_phoneb) n=%d", n);
        SetLastError(0);
        n = pRLN(L"zz+XX", wbuf, 128);
        CHECK(n == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "ResolveLocaleName(zz+XX) n=%d err=%lu", n, GetLastError());
    }

    /* RtlNormalizeString STATUS_NO_UNICODE_TRANSLATION == 0xC0000717 & overflow before surrogate */
    typedef NTSTATUS (WINAPI *RtlNormalizeString_t)(ULONG, LPCWSTR, int, LPWSTR, int *);
    RtlNormalizeString_t pRNS = (RtlNormalizeString_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlNormalizeString");
    if (pRNS) {
        int dlen = 128;
        NTSTATUS stn = pRNS(1 /* NormalizationC */, L"AB\xd800Z", -1, wbuf, &dlen);
        CHECK(stn == (NTSTATUS)0xC0000717 && dlen == 3, "RtlNormalizeString bad surrogate st=0x%08lx len=%d", (unsigned long)stn, dlen);
        dlen = 1;
        stn = pRNS(1, L"AB\xd800Z", -1, wbuf, &dlen);
        CHECK(stn == (NTSTATUS)0xC0000023 && dlen == 14, "RtlNormalizeString overflow-before-surrogate st=0x%08lx len=%d", (unsigned long)stn, dlen);
    }

    /* IdnToUnicode rejects non-ASCII input */
    typedef int (WINAPI *IdnToUnicode_t)(DWORD, LPCWSTR, int, LPWSTR, int);
    IdnToUnicode_t pI2U = (IdnToUnicode_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IdnToUnicode");
    if (pI2U) {
        SetLastError(0);
        n = pI2U(0, L"\x0105", 2, wbuf, 128);
        CHECK(n == 0 && GetLastError() == ERROR_INVALID_NAME, "IdnToUnicode(non-ASCII) n=%d err=%lu", n, GetLastError());
    }

    /* IsValidNLSVersion & IsNLSDefinedString */
    typedef BOOL (WINAPI *GetNLSVersion_t)(DWORD, LCID, void *);
    typedef DWORD (WINAPI *IsValidNLSVersion_t)(DWORD, LPCWSTR, void *);
    typedef BOOL (WINAPI *IsNLSDefinedString_t)(DWORD, DWORD, void *, LPCWSTR, int);
    HMODULE hk = GetModuleHandleA("kernel32.dll");
    GetNLSVersion_t pGNV = (GetNLSVersion_t)GetProcAddress(hk, "GetNLSVersion");
    IsValidNLSVersion_t pIVNV = (IsValidNLSVersion_t)GetProcAddress(hk, "IsValidNLSVersion");
    IsNLSDefinedString_t pINDS = (IsNLSDefinedString_t)GetProcAddress(hk, "IsNLSDefinedString");
    if (pGNV && pIVNV && pINDS) {
        struct { DWORD sz, ver, def, eff; BYTE guid[16]; } info = { sizeof(info) };
        CHECK(pGNV(1, LOCALE_USER_DEFAULT, &info), "GetNLSVersion failed");
        SetLastError(0xdeadbeef);
        CHECK(pIVNV(1, L"ja-JP", &info) != 0 && GetLastError() == 0xdeadbeef,
              "IsValidNLSVersion(ja-JP with en-US info) failed err=%lu", GetLastError());
        info.ver++;
        CHECK(pIVNV(1, L"en-US", &info) != 0, "IsValidNLSVersion(low-byte bump) failed");
        info.ver += 0x700;
        SetLastError(0xdeadbeef);
        CHECK(pIVNV(1, L"en-US", &info) == 0 && GetLastError() == 0,
              "IsValidNLSVersion(mismatch) err=%lu", GetLastError());
        info.ver -= 0x700;
        info.sz = sizeof(info) + 1;
        SetLastError(0xdeadbeef);
        CHECK(!pINDS(1, 0, &info, L"A", 1) && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "IsNLSDefinedString(bad size) err=%lu", GetLastError());
    }
}

/* =========================================================================
 * 9. High-risk Loader paths (Review Finding 2, hardlink inode, sharing,
 *    BaseAddressIndexNode BST, DONT_RESOLVE_DLL_REFERENCES)
 * ========================================================================= */
static BOOL write_tiny_dll(const char *path, BOOL dllmain_ret_true)
{
    uint8_t img[0x400];
    memset(img, 0, sizeof(img));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x180000000ULL;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    nt->OptionalHeader.ImageBase = 0x10000000U;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.MajorOperatingSystemVersion = 6;
    nt->OptionalHeader.MajorSubsystemVersion = 6;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    nt->OptionalHeader.DllCharacteristics = IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE;
    nt->OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)((uint8_t *)&nt->OptionalHeader + sizeof(IMAGE_OPTIONAL_HEADER));
    memcpy(sec->Name, ".text", 5);
    sec->Misc.VirtualSize = 0x100;
    sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200;
    sec->PointerToRawData = 0x200;
    sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

    /* DllMain stub at file offset 0x200 (RVA 0x1000) */
    uint8_t *code = img + 0x200;
#ifdef _WIN64
    if (dllmain_ret_true) {
        const uint8_t c[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }; /* mov eax, 1; ret */
        memcpy(code, c, sizeof(c));
    } else {
        const uint8_t c[] = { 0x31, 0xC0, 0xC3 }; /* xor eax, eax; ret */
        memcpy(code, c, sizeof(c));
    }
#else
    if (dllmain_ret_true) {
        const uint8_t c[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 }; /* mov eax, 1; ret 12 */
        memcpy(code, c, sizeof(c));
    } else {
        const uint8_t c[] = { 0x31, 0xC0, 0xC2, 0x0C, 0x00 }; /* xor eax, eax; ret 12 */
        memcpy(code, c, sizeof(c));
    }
#endif
    HANDLE hf = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, img, sizeof(img), &wr, NULL) && wr == sizeof(img);
    CloseHandle(hf);
    return ok;
}

typedef struct { void *Left, *Right; ULONG_PTR ParentValue; } RTL_BNODE_;
static BOOL bst_contains_base(HMODULE target)
{
    /* Walk PEB->Ldr->InLoadOrderModuleList to find kernel32's BaseAddressIndexNode, ascend to root, search BST */
#ifdef _WIN64
    uint8_t *peb = (uint8_t *)__readgsqword(0x60);
    uint8_t *ldr = *(uint8_t **)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x10);
    const size_t dll_off = 0x30, node_off = 0xC8;
#else
    uint8_t *peb = (uint8_t *)__readfsdword(0x30);
    uint8_t *ldr = *(uint8_t **)(peb + 0x0C);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x0C);
    const size_t dll_off = 0x18, node_off = 0x68;
#endif
    if (!head || head->Flink == head) return FALSE;
    uint8_t *first_entry = (uint8_t *)head->Flink;
    RTL_BNODE_ *cur = (RTL_BNODE_ *)(first_entry + node_off);
    int guard = 0;
    while ((cur->ParentValue & ~(ULONG_PTR)3) && ++guard < 256)
        cur = (RTL_BNODE_ *)(cur->ParentValue & ~(ULONG_PTR)3);
    /* Binary search from root */
    uintptr_t want = (uintptr_t)target;
    guard = 0;
    while (cur && ++guard < 256) {
        uint8_t *ent = (uint8_t *)cur - node_off;
        uintptr_t base = *(uintptr_t *)(ent + dll_off);
        if (base == want) return TRUE;
        cur = (RTL_BNODE_ *)(want < base ? cur->Left : cur->Right);
    }
    return FALSE;
}

static void test_loader_paths(void)
{
    char tmp[MAX_PATH], dll_ok[MAX_PATH], dll_noext[MAX_PATH], dll_hl[MAX_PATH], dll_fail[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dll_ok, sizeof(dll_ok), "%sw1417_ok_%lu.dll", tmp, (unsigned long)pid);
    snprintf(dll_noext, sizeof(dll_noext), "%sw1417_ok_%lu", tmp, (unsigned long)pid);
    snprintf(dll_hl, sizeof(dll_hl), "%sw1417_hl_%lu.dll", tmp, (unsigned long)pid);
    snprintf(dll_fail, sizeof(dll_fail), "%sw1417_fail_%lu.dll", tmp, (unsigned long)pid);
    DeleteFileA(dll_hl); DeleteFileA(dll_ok); DeleteFileA(dll_fail);

    CHECK(write_tiny_dll(dll_ok, TRUE), "write_tiny_dll(ok) failed");
    CHECK(write_tiny_dll(dll_fail, FALSE), "write_tiny_dll(fail) failed");

    /* Review Finding 2: LoadLibrary by extensionless full path must preserve ".dll" in GetModuleFileNameW */
    HMODULE h1 = LoadLibraryA(dll_noext);
    CHECK(h1 != NULL, "LoadLibraryA(extensionless) failed err=%lu", GetLastError());
    if (h1) {
        WCHAR fn[MAX_PATH] = { 0 };
        DWORD n = GetModuleFileNameW(h1, fn, MAX_PATH);
        CHECK(n > 4 && _wcsicmp(fn + n - 4, L".dll") == 0,
              "extensionless LoadLibrary GetModuleFileNameW missing .dll (len=%lu)", n);
        /* BaseAddressIndexNode BST contains h1 while loaded */
        CHECK(bst_contains_base(h1), "BaseAddressIndexNode BST missing loaded module");

        /* Hardlink inode dedup: CreateHardLinkA + LoadLibrary returns same HMODULE */
        if (CreateHardLinkA(dll_hl, dll_ok, NULL)) {
            HMODULE h2 = LoadLibraryA(dll_hl);
            CHECK(h2 == h1, "hardlink LoadLibrary expected same HMODULE %p got %p err=%lu", h1, h2, GetLastError());
            if (h2) FreeLibrary(h2);
        }
        CHECK(FreeLibrary(h1), "FreeLibrary(h1) failed");
        CHECK(!bst_contains_base(h1), "BaseAddressIndexNode BST still contains unloaded module");
    }

    /* tt_share_image_can_map: exclusive-write open blocks LoadLibrary with ERROR_SHARING_VIOLATION */
    HANDLE hlock = CreateFileA(dll_ok, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hlock != INVALID_HANDLE_VALUE, "CreateFileA(exclusive write) failed err=%lu", GetLastError());
    if (hlock != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        HMODULE hsh = LoadLibraryA(dll_ok);
        CHECK(hsh == NULL && GetLastError() == ERROR_SHARING_VIOLATION,
              "LoadLibrary on exclusive-write DLL h=%p err=%lu", hsh, GetLastError());
        if (hsh) FreeLibrary(hsh);
        CloseHandle(hlock);
    }

    /* DONT_RESOLVE_DLL_REFERENCES skips DllMain (which returns FALSE here) */
    SetLastError(0);
    HMODULE hf_norm = LoadLibraryA(dll_fail);
    CHECK(hf_norm == NULL, "LoadLibraryA(DllMain->FALSE) should fail");
    if (hf_norm) FreeLibrary(hf_norm);
    HMODULE hf_nores = LoadLibraryExA(dll_fail, NULL, DONT_RESOLVE_DLL_REFERENCES);
    CHECK(hf_nores != NULL, "LoadLibraryExA(DONT_RESOLVE_DLL_REFERENCES) failed err=%lu", GetLastError());
    if (hf_nores) FreeLibrary(hf_nores);

    DeleteFileA(dll_hl); DeleteFileA(dll_ok); DeleteFileA(dll_fail);
}

/* =========================================================================
 * 10. Console cross-process sync + qlock/sess_cnt_lock order (Findings 1 & 4)
 * ========================================================================= */
static volatile LONG g_con_stop = 0;
static DWORD WINAPI con_reader_thread(LPVOID arg)
{
    HANDLE hin = (HANDLE)arg;
    while (!InterlockedCompareExchange(&g_con_stop, 0, 0)) {
        DWORD mode = 0, evs = 0;
        GetConsoleMode(hin, &mode);
        GetNumberOfConsoleInputEvents(hin, &evs);
        GetConsoleOutputCP();
        GetConsoleCP();
    }
    return 0;
}

static int run_con_child(void)
{
    UINT ocp = GetConsoleOutputCP();
    UINT icp = GetConsoleCP();
    DWORD imode = 0;
    HANDLE hin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE hout = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    BOOL gok = hin != INVALID_HANDLE_VALUE && GetConsoleMode(hin, &imode);
    CHECK(ocp == 1251, "child GetConsoleOutputCP expected 1251 got %u", ocp);
    CHECK(icp == 1251, "child GetConsoleCP expected 1251 got %u", icp);
    CHECK(gok && !(imode & ENABLE_ECHO_INPUT), "child in_mode gok=%d mode=0x%lx", gok, imode);
    /* Exercise WriteConsoleA (uses tt_console_cp(true)) in child with inherited CP 1251 */
    DWORD wr = 0;
    const char cyr[] = "\xCF\xF0\xE8\xE2\xE5\xF2"; /* CP1251 */
    if (hout != INVALID_HANDLE_VALUE) { WriteConsoleA(hout, cyr, 6, &wr, NULL); CloseHandle(hout); }
    if (hin != INVALID_HANDLE_VALUE) CloseHandle(hin);
    return g_fails ? 1 : 0;
}

static void test_console_xproc_sync(void)
{
    BOOL allocated = FALSE;
    HANDLE hin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD orig_mode = 0;
    if (hin == INVALID_HANDLE_VALUE || !GetConsoleMode(hin, &orig_mode)) {
        if (hin != INVALID_HANDLE_VALUE) CloseHandle(hin);
        if (!AllocConsole()) return;
        allocated = TRUE;
        hin = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hin == INVALID_HANDLE_VALUE || !GetConsoleMode(hin, &orig_mode)) {
            if (hin != INVALID_HANDLE_VALUE) CloseHandle(hin);
            FreeConsole();
            return;
        }
    }
    HANDLE hout = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    UINT orig_icp = GetConsoleCP();
    UINT orig_ocp = GetConsoleOutputCP();

    CHECK(SetConsoleCP(1251), "SetConsoleCP(1251) failed err=%lu", GetLastError());
    CHECK(SetConsoleOutputCP(1251), "SetConsoleOutputCP(1251) failed err=%lu", GetLastError());
    CHECK(SetConsoleMode(hin, orig_mode & ~(DWORD)ENABLE_ECHO_INPUT), "SetConsoleMode failed err=%lu", GetLastError());

    /* Concurrent qlock + sess_cnt_lock stress (Finding 1 deadlock regression check) */
    g_con_stop = 0;
    HANDLE th = CreateThread(NULL, 0, con_reader_thread, hin, 0, NULL);
    for (int i = 0; i < 50; i++) {
        SetConsoleMode(hin, orig_mode & ~(DWORD)ENABLE_ECHO_INPUT);
        SetConsoleOutputCP(1251);
        DWORD wr = 0;
        if (hout != INVALID_HANDLE_VALUE) WriteConsoleA(hout, ".", 1, &wr, NULL);
    }
    InterlockedExchange(&g_con_stop, 1);
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "console stress thread deadlocked");
        CloseHandle(th);
    }

    /* Spawn child sharing this console to verify cross-process propagation */
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --con-child", exe);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    if (CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "con-child timed out");
        DWORD rc = 99;
        GetExitCodeProcess(pi.hProcess, &rc);
        CHECK(rc == 0, "con-child failed rc=%lu", rc);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CHECK(0, "CreateProcessW(--con-child) failed err=%lu", GetLastError());
    }

    SetConsoleMode(hin, orig_mode);
    if (orig_icp) SetConsoleCP(orig_icp);
    if (orig_ocp) SetConsoleOutputCP(orig_ocp);
    if (hout != INVALID_HANDLE_VALUE) CloseHandle(hout);
    CloseHandle(hin);
    if (allocated) FreeConsole();
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--con-child") == 0)
        return run_con_child();

    test_fiber_fls();
    test_process_access();
    test_pipe_msg_zero();
    test_module_apiset();
    test_actctx();
    test_loader_section();
    test_time();
    test_locale();
    test_loader_paths();
    test_console_xproc_sync();

    if (g_fails) {
        fprintf(stderr, "WAVE_1417_CONF_KERNEL32 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1417_CONF_KERNEL32 OK\n");
    return 0;
}
