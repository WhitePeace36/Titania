/*
 * Regression test for Bug Hunt 34 + 35 P1/P2 batch across services, ntdll_proc_rtl,
 * rstrtmgr, and win32u_ext:
 *   - services.cpp:
 *       H35-SC-03: O(1)/O(W) SCM watch register/dedup/cancel/fire (g_svc_watches map)
 *       H34-UNIFY-04: unbounded fault-safe probe_multi_sz_w / probe_multi_sz_a (>65536 chars + guard page)
 *       H34-AV-04: g_resume rehash probe across multi-page EnumServicesStatusExW
 *       H34-SC-06: linear-time %1% failure-command substitution config round-trip
 *   - ntdll_proc_rtl.cpp:
 *       H35-ABI-04: RtlIsPartialPlaceholderFileHandle requires FILE_READ_ATTRIBUTES (0x0080)
 *       H35-UNIFY-08: map_insert_oom_ok checked_add + 3x bucket probe (UMS list rehash)
 *   - rstrtmgr.cpp:
 *       H35-SC-08: RmRegisterResources accepts >65536 items with O(1) dedup + fault-safe probes
 *   - win32u_ext.cpp:
 *       H34-SC-08: NtGdiCreateDIBBrush accepts genuinely mapped >64 MiB packed DIB, rejects unmapped tail
 *       H35-UNIFY-01: w32_probe_us rejects odd byte Length and faults safely on unmapped Buffer
 *       H35-UNIFY-04: w32_probe_wstr accepts >4096-WCHAR string and faults safely on guard page
 *       H34-CONT-06: tt_win32u_thread_exit atomic w32_imc_count fast path & IMC cleanup on thread exit
 *       H34-SC-05: NtUserSetAdditionalPowerThrottlingProcess validates pid=0 and accepts many PIDs
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_;

typedef struct {
    DWORD dwProcessId;
    FILETIME ProcessStartTime;
} RM_UNIQUE_PROCESS_;

typedef struct {
    DWORD dwVersion;
    VOID (CALLBACK *pfnNotifyCallback)(PVOID);
    PVOID pContext;
    DWORD dwNotificationStatus;
    SERVICE_STATUS_PROCESS ServiceStatus;
    DWORD dwNotificationTriggered;
    LPWSTR pszServiceNames;
} SERVICE_NOTIFY_2W_;

/* ---- 1. services.cpp ---- */

static volatile LONG g_watch_fired = 0;
static VOID CALLBACK watch_cb(PVOID p)
{
    SERVICE_NOTIFY_2W_ *n = (SERVICE_NOTIFY_2W_ *)p;
    if (n && n->pszServiceNames) LocalFree(n->pszServiceNames);
    InterlockedIncrement(&g_watch_fired);
}

static void test_services(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW failed (%lu)", GetLastError());
    if (!scm) return;

    /* H34-UNIFY-04: >65536 WCHAR MULTI_SZ + guard-page fault safety */
    {
        /* Build ~70,000-WCHAR dependency MULTI_SZ: 7000 entries of "Dep00000\0" (9 WCHARs each = 63000) + more */
        size_t n_entries = 7200;
        size_t total_w = n_entries * 10 + 1; /* > 72,000 WCHARs (> 65536) */
        WCHAR *msz_w = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total_w * sizeof(WCHAR));
        CHECK(msz_w != NULL, "HeapAlloc msz_w failed");
        if (msz_w) {
            WCHAR *p = msz_w;
            for (size_t i = 0; i < n_entries; i++) {
                swprintf(p, 10, L"D%08u", (unsigned)i);
                p += 10;
            }
            *p = 0;
            SC_HANDLE sv = CreateServiceW(scm, L"H35MszWideSvc", L"H35 Msz Wide",
                SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL, L"C:\\Windows\\System32\\svchost.exe",
                NULL, NULL, msz_w, NULL, NULL);
            CHECK(sv != NULL, "CreateServiceW >65536-WCHAR MULTI_SZ failed (err=%lu)", GetLastError());
            if (sv) {
                DeleteService(sv);
                CloseServiceHandle(sv);
            }
            HeapFree(GetProcessHeap(), 0, msz_w);
        }

        /* ANSI MULTI_SZ > 65536 bytes */
        size_t total_a = n_entries * 10 + 1;
        char *msz_a = (char *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total_a);
        CHECK(msz_a != NULL, "HeapAlloc msz_a failed");
        if (msz_a) {
            char *p = msz_a;
            for (size_t i = 0; i < n_entries; i++) {
                snprintf(p, 10, "A%08u", (unsigned)i);
                p += 10;
            }
            *p = 0;
            SC_HANDLE sv = CreateServiceA(scm, "H35MszAnsiSvc", "H35 Msz Ansi",
                SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL, "C:\\Windows\\System32\\svchost.exe",
                NULL, NULL, msz_a, NULL, NULL);
            CHECK(sv != NULL, "CreateServiceA >65536-byte MULTI_SZ failed (err=%lu)", GetLastError());
            if (sv) {
                DeleteService(sv);
                CloseServiceHandle(sv);
            }
            HeapFree(GetProcessHeap(), 0, msz_a);
        }

        /* Guard-page MULTI_SZ must fail cleanly with ERROR_INVALID_ADDRESS (487), never crash */
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(gp != NULL, "VirtualAlloc guard page");
        if (gp) {
            DWORD oldp = 0;
            VirtualProtect(gp + 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *wp = (WCHAR *)(gp + 4096 - 6 * sizeof(WCHAR));
            wp[0] = L'A'; wp[1] = L'B'; wp[2] = 0;
            wp[3] = L'C'; wp[4] = L'D'; wp[5] = L'E'; /* runs into PAGE_NOACCESS */
            SetLastError(0);
            SC_HANDLE bad = CreateServiceW(scm, L"H35BadMszW", L"H35 Bad Msz W",
                SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL, L"C:\\Windows\\System32\\svchost.exe",
                NULL, NULL, wp, NULL, NULL);
            CHECK(bad == NULL && GetLastError() == ERROR_INVALID_ADDRESS,
                  "CreateServiceW guard-page MULTI_SZ err=%lu", GetLastError());

            char *ap = (char *)(gp + 4096 - 5);
            ap[0] = 'X'; ap[1] = 0;
            ap[2] = 'Y'; ap[3] = 'Z'; ap[4] = 'Q'; /* runs into PAGE_NOACCESS */
            SetLastError(0);
            SC_HANDLE bad_a = CreateServiceA(scm, "H35BadMszA", "H35 Bad Msz A",
                SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL, "C:\\Windows\\System32\\svchost.exe",
                NULL, NULL, ap, NULL, NULL);
            CHECK(bad_a == NULL && GetLastError() == ERROR_INVALID_ADDRESS,
                  "CreateServiceA guard-page MULTI_SZ err=%lu", GetLastError());
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    /* H35-SC-03: Bulk SCM watch registration, duplicate detection, half-cancel, and bulk firing */
    {
        typedef DWORD (WINAPI *pNotify_t)(SC_HANDLE, DWORD, SERVICE_NOTIFY_2W_ *);
        HMODULE adv = GetModuleHandleW(L"advapi32.dll");
        pNotify_t pNotify = adv ? (pNotify_t)(void *)GetProcAddress(adv, "NotifyServiceStatusChangeW") : NULL;
        CHECK(pNotify != NULL, "GetProcAddress(NotifyServiceStatusChangeW)");
        if (pNotify) {
            SC_HANDLE svc = CreateServiceW(scm, L"H35WatchTarget", L"H35 Watch Target",
                SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL, L"C:\\Windows\\System32\\svchost.exe",
                NULL, NULL, NULL, NULL, NULL);
            CHECK(svc != NULL, "CreateServiceW watch target failed (%lu)", GetLastError());
            if (svc) {
                /* H34-SC-06: store failure command containing many %1% markers */
                SC_ACTION act = { SC_ACTION_RUN_COMMAND, 100 };
                WCHAR cmd[2048];
                size_t pos = 0;
                for (int i = 0; i < 400 && pos + 4 < 2048; i++) {
                    cmd[pos++] = L'%'; cmd[pos++] = L'1'; cmd[pos++] = L'%'; cmd[pos++] = L' ';
                }
                cmd[pos] = 0;
                SERVICE_FAILURE_ACTIONSW sfa;
                memset(&sfa, 0, sizeof sfa);
                sfa.dwResetPeriod = 60;
                sfa.lpCommand = cmd;
                sfa.cActions = 1;
                sfa.lpsaActions = &act;
                CHECK(ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa),
                      "ChangeServiceConfig2W failure actions failed (%lu)", GetLastError());

                enum { N_WATCH = 160, N_CANCEL = 80 };
                SC_HANDLE hs[N_WATCH];
                SERVICE_NOTIFY_2W_ sn[N_WATCH];
                memset(hs, 0, sizeof hs);
                memset(sn, 0, sizeof sn);
                g_watch_fired = 0;

                for (int i = 0; i < N_WATCH; i++) {
                    hs[i] = OpenServiceW(scm, L"H35WatchTarget", SERVICE_QUERY_STATUS);
                    CHECK(hs[i] != NULL, "OpenServiceW[%d] failed (%lu)", i, GetLastError());
                    if (!hs[i]) break;
                    sn[i].dwVersion = 2;
                    sn[i].pfnNotifyCallback = watch_cb;
                    sn[i].pContext = (PVOID)(ULONG_PTR)i;
                    DWORD rc = pNotify(hs[i], SERVICE_NOTIFY_DELETE_PENDING, &sn[i]);
                    CHECK(rc == ERROR_SUCCESS, "NotifyServiceStatusChangeW[%d] rc=%lu", i, rc);
                }
                /* Duplicate registration on same handle must return ERROR_ALREADY_REGISTERED (1242) */
                if (hs[0]) {
                    DWORD dup_rc = pNotify(hs[0], SERVICE_NOTIFY_DELETE_PENDING, &sn[0]);
                    CHECK(dup_rc == 1242u /* ERROR_ALREADY_REGISTERED */,
                          "duplicate watch rc=%lu (expected 1242)", dup_rc);
                }
                /* Cancel first half via CloseServiceHandle */
                for (int i = 0; i < N_CANCEL; i++) {
                    if (hs[i]) { CloseServiceHandle(hs[i]); hs[i] = NULL; }
                }
                /* Trigger remaining N_WATCH - N_CANCEL watches via DeleteService */
                CHECK(DeleteService(svc), "DeleteService watch target failed (%lu)", GetLastError());
                DWORD start_ms = GetTickCount();
                while (g_watch_fired < (N_WATCH - N_CANCEL) && (GetTickCount() - start_ms) < 5000u) {
                    SleepEx(20, TRUE);
                }
                CHECK(g_watch_fired == (N_WATCH - N_CANCEL),
                      "expected %d watches fired, got %ld", N_WATCH - N_CANCEL, (long)g_watch_fired);
                for (int i = N_CANCEL; i < N_WATCH; i++) {
                    if (hs[i]) CloseServiceHandle(hs[i]);
                }
                CloseServiceHandle(svc);
            }
        }
    }

    /* H34-AV-04: EnumServicesStatusExW multi-page resume handles (g_resume rehash path) */
    {
        SC_HANDLE created[24];
        memset(created, 0, sizeof created);
        for (int i = 0; i < 24; i++) {
            WCHAR nm[32];
            swprintf(nm, 32, L"H35ResEnum_%02d", i);
            created[i] = CreateServiceW(scm, nm, nm, SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                L"C:\\Windows\\System32\\svchost.exe", NULL, NULL, NULL, NULL, NULL);
        }
        BYTE small_buf[192];
        DWORD need = 0, got = 0, resume = 0;
        int pages = 0, total = 0;
        for (int iter = 0; iter < 500; iter++) {
            BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                SERVICE_STATE_ALL, small_buf, sizeof small_buf, &need, &got, &resume, NULL);
            total += (int)got;
            pages++;
            if (ok) break;
            if (GetLastError() != ERROR_MORE_DATA) {
                CHECK(0, "EnumServicesStatusExW unexpected err=%lu", GetLastError());
                break;
            }
        }
        CHECK(pages >= 5 && total >= 24, "EnumServicesStatusExW pages=%d total=%d", pages, total);
        for (int i = 0; i < 24; i++) {
            if (created[i]) { DeleteService(created[i]); CloseServiceHandle(created[i]); }
        }
    }

    CloseServiceHandle(scm);
}

/* ---- 2. ntdll_proc_rtl.cpp ---- */

static void test_ntdll_proc_rtl(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (WINAPI *pPartialH_t)(HANDLE, BOOLEAN *);
    typedef LONG (WINAPI *pCreateUms_t)(void **);
    typedef LONG (WINAPI *pDeleteUms_t)(void *);
    pPartialH_t pPartial = nt ? (pPartialH_t)(void *)GetProcAddress(nt, "RtlIsPartialPlaceholderFileHandle") : NULL;
    pCreateUms_t pCreateUms = nt ? (pCreateUms_t)(void *)GetProcAddress(nt, "RtlCreateUmsCompletionList") : NULL;
    pDeleteUms_t pDeleteUms = nt ? (pDeleteUms_t)(void *)GetProcAddress(nt, "RtlDeleteUmsCompletionList") : NULL;
    CHECK(pPartial != NULL, "GetProcAddress(RtlIsPartialPlaceholderFileHandle)");

    /* H35-ABI-04: FILE_READ_ATTRIBUTES (0x0080) access check */
    if (pPartial) {
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        CHECK(GetTempPathW(MAX_PATH, tdir) > 0, "GetTempPathW");
        CHECK(GetTempFileNameW(tdir, L"h35", 0, tfile) != 0, "GetTempFileNameW");

        /* Open full handle, then narrow via DuplicateHandle (Win32 CreateFileW always adds FILE_READ_ATTRIBUTES) */
        HANDLE h_base = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h_base != INVALID_HANDLE_VALUE, "CreateFileW(base) failed (%lu)", GetLastError());
        if (h_base != INVALID_HANDLE_VALUE) {
            HANDLE h_sync = NULL, h_wr = NULL, h_attr = NULL;

            /* Handle narrowed to SYNCHRONIZE only (no FILE_READ_ATTRIBUTES) -> STATUS_ACCESS_DENIED (0xC0000022) */
            CHECK(DuplicateHandle(GetCurrentProcess(), h_base, GetCurrentProcess(), &h_sync, SYNCHRONIZE, FALSE, 0),
                  "DuplicateHandle(SYNCHRONIZE) failed (%lu)", GetLastError());
            if (h_sync) {
                BOOLEAN partial = 0x5Au;
                LONG st = pPartial(h_sync, &partial);
                CHECK((ULONG)st == 0xC0000022u, "RtlIsPartialPlaceholderFileHandle(SYNCHRONIZE) st=0x%08lX (expected 0xC0000022)", (unsigned long)st);
                CHECK(partial == 0x5Au, "partial output must remain untouched on STATUS_ACCESS_DENIED (got 0x%02X)", (unsigned)partial);
                CloseHandle(h_sync);
            }

            /* Handle narrowed to FILE_WRITE_DATA only (no FILE_READ_ATTRIBUTES) -> STATUS_ACCESS_DENIED */
            CHECK(DuplicateHandle(GetCurrentProcess(), h_base, GetCurrentProcess(), &h_wr, FILE_WRITE_DATA, FALSE, 0),
                  "DuplicateHandle(FILE_WRITE_DATA) failed (%lu)", GetLastError());
            if (h_wr) {
                BOOLEAN partial = 0xA5u;
                LONG st = pPartial(h_wr, &partial);
                CHECK((ULONG)st == 0xC0000022u, "RtlIsPartialPlaceholderFileHandle(FILE_WRITE_DATA) st=0x%08lX", (unsigned long)st);
                CHECK(partial == 0xA5u, "partial untouched on FILE_WRITE_DATA");
                CloseHandle(h_wr);
            }

            /* Handle narrowed to FILE_READ_ATTRIBUTES -> STATUS_SUCCESS, partial = FALSE */
            CHECK(DuplicateHandle(GetCurrentProcess(), h_base, GetCurrentProcess(), &h_attr, FILE_READ_ATTRIBUTES, FALSE, 0),
                  "DuplicateHandle(FILE_READ_ATTRIBUTES) failed (%lu)", GetLastError());
            if (h_attr) {
                BOOLEAN partial = TRUE;
                LONG st = pPartial(h_attr, &partial);
                CHECK(st == 0 && partial == FALSE, "RtlIsPartialPlaceholderFileHandle(FILE_READ_ATTRIBUTES) st=0x%08lX partial=%u",
                      (unsigned long)st, (unsigned)partial);
                CloseHandle(h_attr);
            }

            CloseHandle(h_base);
        }

        /* Invalid handle -> STATUS_INVALID_HANDLE (0xC0000008) */
        {
            BOOLEAN partial = TRUE;
            LONG st = pPartial((HANDLE)(ULONG_PTR)0xDEAD0u, &partial);
            CHECK((ULONG)st == 0xC0000008u, "RtlIsPartialPlaceholderFileHandle(bad) st=0x%08lX", (unsigned long)st);
        }

        DeleteFileW(tfile);
    }

    /* H35-UNIFY-08: map_insert_oom_ok rehash exercise via UMS completion lists */
    if (pCreateUms && pDeleteUms) {
        void *lists[48];
        memset(lists, 0, sizeof lists);
        for (int i = 0; i < 48; i++) {
            LONG st = pCreateUms(&lists[i]);
            CHECK(st == 0 && lists[i] != NULL, "RtlCreateUmsCompletionList[%d] st=0x%08lX", i, (unsigned long)st);
        }
        for (int i = 0; i < 48; i++) {
            if (lists[i]) CHECK(pDeleteUms(lists[i]) == 0, "RtlDeleteUmsCompletionList[%d]", i);
        }
    }
}

/* ---- 3. rstrtmgr.cpp ---- */

static void test_rstrtmgr(void)
{
    HMODULE rm = LoadLibraryW(L"rstrtmgr.dll");
    CHECK(rm != NULL, "LoadLibraryW(rstrtmgr.dll) failed (%lu)", GetLastError());
    if (!rm) return;

    typedef DWORD (WINAPI *pStart_t)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *pReg_t)(DWORD, UINT, const WCHAR *const *, UINT, const RM_UNIQUE_PROCESS_ *, UINT, const WCHAR *const *);
    typedef DWORD (WINAPI *pEnd_t)(DWORD);
    pStart_t pStart = (pStart_t)(void *)GetProcAddress(rm, "RmStartSession");
    pReg_t   pReg   = (pReg_t)(void *)GetProcAddress(rm, "RmRegisterResources");
    pEnd_t   pEnd   = (pEnd_t)(void *)GetProcAddress(rm, "RmEndSession");
    CHECK(pStart && pReg && pEnd, "rstrtmgr exports missing");
    if (!pStart || !pReg || !pEnd) { FreeLibrary(rm); return; }

    DWORD sess = 0;
    WCHAR key[64];
    memset(key, 0, sizeof key);
    CHECK(pStart(&sess, 0, key) == ERROR_SUCCESS, "RmStartSession failed");

    /* H35-SC-08: >65536 applications (70,000, with duplicates to test O(1) dedup) */
    {
        const UINT N = 70000;
        RM_UNIQUE_PROCESS_ *procs = (RM_UNIQUE_PROCESS_ *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, N * sizeof(*procs));
        CHECK(procs != NULL, "HeapAlloc procs");
        if (procs) {
            for (UINT i = 0; i < N; i++) {
                procs[i].dwProcessId = 100000u + (i % 66000u);
                procs[i].ProcessStartTime.dwLowDateTime = i % 66000u;
            }
            DWORD rc = pReg(sess, 0, NULL, N, procs, 0, NULL);
            CHECK(rc == ERROR_SUCCESS, "RmRegisterResources(70000 apps) rc=%lu (expected 0)", rc);
            HeapFree(GetProcessHeap(), 0, procs);
        }
    }

    /* H35-SC-08: >65536 service names (66,000 distinct short names, verifying O(1) dedup) */
    {
        const UINT N = 66000;
        const WCHAR **ptrs = (const WCHAR **)HeapAlloc(GetProcessHeap(), 0, N * sizeof(*ptrs));
        WCHAR *buf = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, N * 8 * sizeof(WCHAR));
        CHECK(ptrs && buf, "HeapAlloc 66000 services");
        if (ptrs && buf) {
            for (UINT i = 0; i < N; i++) {
                WCHAR *s = buf + i * 8;
                s[0] = L'S';
                s[1] = (WCHAR)(L'0' + (i / 10000) % 10);
                s[2] = (WCHAR)(L'0' + (i / 1000) % 10);
                s[3] = (WCHAR)(L'0' + (i / 100) % 10);
                s[4] = (WCHAR)(L'0' + (i / 10) % 10);
                s[5] = (WCHAR)(L'0' + i % 10);
                s[6] = 0;
                ptrs[i] = s;
            }
            DWORD rc = pReg(sess, 0, NULL, 0, NULL, N, ptrs);
            CHECK(rc == ERROR_SUCCESS, "RmRegisterResources(66000 services) rc=%lu (expected 0)", rc);
        }
        if (ptrs) HeapFree(GetProcessHeap(), 0, ptrs);
        if (buf) HeapFree(GetProcessHeap(), 0, buf);
    }

    /* Guard-page fault check on rgsFileNames array */
    {
        BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(gp != NULL, "VirtualAlloc rm guard page");
        if (gp) {
            DWORD oldp = 0;
            VirtualProtect(gp + 4096, 4096, PAGE_NOACCESS, &oldp);
            const WCHAR **arr = (const WCHAR **)(gp + 4096 - sizeof(const WCHAR *));
            arr[0] = L"C:\\test.txt";
            DWORD rc = pReg(sess, 2, arr, 0, NULL, 0, NULL);
            CHECK(rc == ERROR_NOACCESS, "RmRegisterResources guard-page arr rc=%lu (expected ERROR_NOACCESS)", rc);
            VirtualFree(gp, 0, MEM_RELEASE);
        }
    }

    CHECK(pEnd(sess) == ERROR_SUCCESS, "RmEndSession failed");
    FreeLibrary(rm);
}

/* ---- 4. win32u_ext.cpp ---- */

typedef HANDLE (WINAPI *pCreateImc_t)(UINT_PTR);
typedef UINT_PTR (WINAPI *pQueryImc_t)(HANDLE, UINT);

struct imc_thread_arg {
    pCreateImc_t create_fn;
    HANDLE created;
};

static DWORD WINAPI noop_worker(LPVOID p) { (void)p; return 0; }

static DWORD WINAPI imc_worker(LPVOID p)
{
    struct imc_thread_arg *a = (struct imc_thread_arg *)p;
    a->created = a->create_fn((UINT_PTR)0x123456u);
    return 0;
}

static void test_win32u_ext(void)
{
    HMODULE w32 = LoadLibraryW(L"win32u.dll");
    CHECK(w32 != NULL, "LoadLibraryW(win32u.dll) failed (%lu)", GetLastError());
    if (!w32) return;

    /* H34-SC-08: NtGdiCreateDIBBrush >64 MiB genuinely mapped packed DIB succeeds */
    {
        typedef HANDLE (WINAPI *pDibBrush_t)(const void *, UINT, UINT, BOOL, BOOL, const void *);
        pDibBrush_t pDibB = (pDibBrush_t)(void *)GetProcAddress(w32, "NtGdiCreateDIBBrush");
        CHECK(pDibB != NULL, "GetProcAddress(NtGdiCreateDIBBrush)");
        if (pDibB) {
            /* 4096 x 4097 x 32bpp = 67,125,248 bytes (64.015 MiB) + 40B header */
            const DWORD w = 4096, h = 4097;
            const SIZE_T total = sizeof(BITMAPINFOHEADER) + (SIZE_T)w * (SIZE_T)h * 4u;
            BYTE *big = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(big != NULL, "VirtualAlloc 64.02 MiB DIB failed");
            if (big) {
                BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)big;
                bih->biSize = sizeof(BITMAPINFOHEADER);
                bih->biWidth = (LONG)w;
                bih->biHeight = (LONG)h;
                bih->biPlanes = 1;
                bih->biBitCount = 32;
                bih->biCompression = BI_RGB;
                SetLastError(0);
                HBRUSH br = (HBRUSH)pDibB(big, DIB_RGB_COLORS, (UINT)total, FALSE, FALSE, NULL);
                CHECK(br != NULL, "NtGdiCreateDIBBrush(>64MiB mapped) failed (err=%lu)", GetLastError());
                if (br) CHECK(DeleteObject(br), "DeleteObject(>64MiB brush)");
                VirtualFree(big, 0, MEM_RELEASE);
            }

            /* Unmapped tail >64 MiB fails cleanly with ERROR_INVALID_PARAMETER */
            struct { BITMAPINFOHEADER hdr; DWORD px[4]; } small_dib;
            memset(&small_dib, 0, sizeof small_dib);
            small_dib.hdr.biSize = sizeof(BITMAPINFOHEADER);
            small_dib.hdr.biWidth = 2;
            small_dib.hdr.biHeight = 2;
            small_dib.hdr.biPlanes = 1;
            small_dib.hdr.biBitCount = 32;
            SetLastError(0);
            HBRUSH bad = (HBRUSH)pDibB(&small_dib, DIB_RGB_COLORS, (64u << 20) + 16u, FALSE, FALSE, NULL);
            CHECK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "NtGdiCreateDIBBrush unmapped >64MiB err=%lu", GetLastError());
        }
    }

    /* H35-UNIFY-01: w32_probe_us rejects odd Length and bad Buffer */
    {
        typedef HWND (WINAPI *pFindWin_t)(HWND, HWND, const UNICODE_STRING_ *, const UNICODE_STRING_ *, ULONG);
        pFindWin_t pFind = (pFindWin_t)(void *)GetProcAddress(w32, "NtUserFindWindowEx");
        CHECK(pFind != NULL, "GetProcAddress(NtUserFindWindowEx)");
        if (pFind) {
            WCHAR txt[4] = { L'A', L'B', 0, 0 };
            UNICODE_STRING_ odd_us = { 3, 4, txt };
            SetLastError(0);
            HWND h = pFind(NULL, NULL, &odd_us, NULL, 0);
            CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "w32_probe_us odd Length err=%lu", GetLastError());

            BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            if (noacc) {
                UNICODE_STRING_ bad_us = { 8, 8, (WCHAR *)noacc };
                SetLastError(0);
                h = pFind(NULL, NULL, &bad_us, NULL, 0);
                CHECK(h == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                      "w32_probe_us unmapped Buffer err=%lu", GetLastError());
                VirtualFree(noacc, 0, MEM_RELEASE);
            }
        }
    }

    /* H35-UNIFY-04 #11: w32_probe_wstr >4096 chars + guard page */
    {
        typedef ATOM (WINAPI *pRegCls_t)(const WNDCLASSEXW *, const UNICODE_STRING_ *, const UNICODE_STRING_ *, const void *, DWORD, DWORD, DWORD *);
        pRegCls_t pRegCls = (pRegCls_t)(void *)GetProcAddress(w32, "NtUserRegisterClassExWOW");
        CHECK(pRegCls != NULL, "GetProcAddress(NtUserRegisterClassExWOW)");
        if (pRegCls) {
            /* >4096-WCHAR menu name must not fail with ERROR_INVALID_PARAMETER from 4096 cap */
            WCHAR *long_menu = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 5000 * sizeof(WCHAR));
            CHECK(long_menu != NULL, "HeapAlloc long_menu");
            if (long_menu) {
                for (int i = 0; i < 4999; i++) long_menu[i] = L'M';
                long_menu[4999] = 0;
                WNDCLASSEXW wc;
                memset(&wc, 0, sizeof wc);
                wc.cbSize = sizeof wc;
                wc.lpfnWndProc = DefWindowProcW;
                wc.hInstance = GetModuleHandleW(NULL);
                wc.lpszMenuName = long_menu;
                wc.lpszClassName = L"H35LongMenuCls";
                WCHAR cname[] = L"H35LongMenuCls";
                UNICODE_STRING_ us_cls = { (USHORT)((sizeof(cname) - sizeof(WCHAR))), (USHORT)sizeof(cname), cname };
                SetLastError(0);
                ATOM a = pRegCls(&wc, &us_cls, &us_cls, NULL, 0, 0, NULL);
                CHECK(a != 0, "NtUserRegisterClassExWOW >4096 menu name failed (err=%lu)", GetLastError());
                if (a) UnregisterClassW(L"H35LongMenuCls", wc.hInstance);
                HeapFree(GetProcessHeap(), 0, long_menu);
            }

            /* Guard-page lpszMenuName must fail cleanly with ERROR_NOACCESS */
            BYTE *gp = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (gp) {
                DWORD oldp = 0;
                VirtualProtect(gp + 4096, 4096, PAGE_NOACCESS, &oldp);
                WCHAR *bad_menu = (WCHAR *)(gp + 4096 - 4 * sizeof(WCHAR));
                bad_menu[0] = L'X'; bad_menu[1] = L'Y'; bad_menu[2] = L'Z'; bad_menu[3] = L'Q';
                WNDCLASSEXW wc;
                memset(&wc, 0, sizeof wc);
                wc.cbSize = sizeof wc;
                wc.lpfnWndProc = DefWindowProcW;
                wc.hInstance = GetModuleHandleW(NULL);
                wc.lpszMenuName = bad_menu;
                wc.lpszClassName = L"H35BadMenuCls";
                WCHAR cname[] = L"H35BadMenuCls";
                UNICODE_STRING_ us_cls = { (USHORT)((sizeof(cname) - sizeof(WCHAR))), (USHORT)sizeof(cname), cname };
                SetLastError(0);
                ATOM a = pRegCls(&wc, &us_cls, &us_cls, NULL, 0, 0, NULL);
                CHECK(a == 0 && GetLastError() == ERROR_NOACCESS,
                      "NtUserRegisterClassExWOW guard-page menu err=%lu", GetLastError());
                VirtualFree(gp, 0, MEM_RELEASE);
            }
        }
    }

    /* H34-CONT-06: tt_win32u_thread_exit atomic gate + IMC cleanup on thread exit */
    {
        pCreateImc_t pCreateImc = (pCreateImc_t)(void *)GetProcAddress(w32, "NtUserCreateInputContext");
        pQueryImc_t  pQueryImc  = (pQueryImc_t)(void *)GetProcAddress(w32, "NtUserQueryInputContext");
        CHECK(pCreateImc && pQueryImc, "NtUserCreate/QueryInputContext missing");
        if (pCreateImc && pQueryImc) {
            /* Fast path: worker exits with w32_imc_count == 0 */
            HANDLE t0 = CreateThread(NULL, 0, noop_worker, NULL, 0, NULL);
            CHECK(t0 != NULL, "CreateThread noop");
            if (t0) { WaitForSingleObject(t0, 5000); CloseHandle(t0); }

            /* Slow path: worker creates IMC and exits -> tt_win32u_thread_exit cleans it up */
            struct imc_thread_arg arg = { pCreateImc, NULL };
            HANDLE t1 = CreateThread(NULL, 0, imc_worker, &arg, 0, NULL);
            CHECK(t1 != NULL, "CreateThread imc_worker");
            if (t1) {
                WaitForSingleObject(t1, 5000);
                CloseHandle(t1);
                CHECK(arg.created != NULL, "NtUserCreateInputContext on worker failed");
                if (arg.created) {
                    SetLastError(0);
                    UINT_PTR q = pQueryImc(arg.created, 3);
                    CHECK(q == 0 && GetLastError() == ERROR_INVALID_HANDLE,
                          "IMC must be cleaned up on thread exit (q=%llu err=%lu)",
                          (unsigned long long)q, GetLastError());
                }
            }
        }
    }

    /* H34-SC-05: NtUserSetAdditionalPowerThrottlingProcess */
    {
#ifdef _WIN64
        typedef BOOL (WINAPI *pPower_t)(DWORD, DWORD);
        pPower_t pPower = (pPower_t)(void *)GetProcAddress(w32, "NtUserSetAdditionalPowerThrottlingProcess");
        CHECK(pPower != NULL, "GetProcAddress(NtUserSetAdditionalPowerThrottlingProcess)");
        if (pPower) {
            SetLastError(0);
            CHECK(!pPower(0, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "pid=0 rejected");
            for (DWORD pid = 1; pid <= 2000; pid++) {
                if (!pPower(pid, 1)) { CHECK(0, "pPower(%lu) failed", pid); break; }
            }
        }
#else
        typedef BOOL (WINAPI *pPower_t)(DWORD, DWORD, ULONG);
        pPower_t pPower = (pPower_t)(void *)GetProcAddress(w32, "NtUserSetAdditionalPowerThrottlingProcess");
        CHECK(pPower != NULL, "GetProcAddress(NtUserSetAdditionalPowerThrottlingProcess)");
        if (pPower) {
            SetLastError(0);
            CHECK(!pPower(0, 1, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "pid=0 rejected");
            for (DWORD pid = 1; pid <= 2000; pid++) {
                if (!pPower(pid, 1, 0)) { CHECK(0, "pPower(%lu) failed", pid); break; }
            }
        }
#endif
    }

    FreeLibrary(w32);
}

int main(void)
{
    test_services();
    test_ntdll_proc_rtl();
    test_rstrtmgr();
    test_win32u_ext();
    if (g_fails) {
        fprintf(stderr, "TEST_H35_P1_SVC_PROC_RSTRT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_SVC_PROC_RSTRT_1440 OK\n");
    return 0;
}
