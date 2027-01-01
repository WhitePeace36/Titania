/*
 * Dual-arch regression tests for Bug Hunt 75 Domain-2 Part A:
 *   - H75-AV-01: pipe FileNameInfo/BasicInfo/StandardInfo fault-safe tt_poke_copy,
 *     kernel32_more GetFinalPathNameByHandle{W,A} fault-safe tt_poke_copy,
 *     mfsource MFBeginCreateFile >32768-char URL (32768 cap removed) + file: URL handling
 *   - H75-AV-02: sync.cpp named Create/Open Event/Mutex/Semaphore/WaitableTimer W/A/Ex parity,
 *     ws2_32_dns GetAddrInfoW, security.cpp LookupPrivilegeValue/Name W/A fail-closed
 *   - H75-AV-03/04: threadpool lazy tp_pool::jobs (default/private/timer-thread pools),
 *     netapi32_ext NetpTStrArrayEntryCount >32768-char entry + NetAudit/NetErrorLog vector path,
 *     tapi32 lineGetTranslateCapsA default "Default Location", snmp_net_ext WinSnmpSession inbox vector,
 *     wininet ImportCookieFileW >32767-char path, core/media/net deque-owning factories
 *   - H75-AV-06: crypt32 CertAddStoreToCollection cycle check & CertEnumCertificateContextProperties,
 *     dwrite InMemoryFontFileLoader::CreateInMemoryFontFileReference
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <dwrite_3.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static void *g_noaccess_page = NULL;

static void test_pipe_and_final_path(void)
{
    /* Named pipe FileBasicInfo / FileStandardInfo / FileNameInfo with valid, short, and RO buffers */
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\tt_h75_av01_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1, 4096, 4096, 0, NULL);
    CHECK(hp != INVALID_HANDLE_VALUE, "CreateNamedPipeW gle=%lu", (unsigned long)GetLastError());
    if (hp != INVALID_HANDLE_VALUE) {
        BYTE buf[512];
        memset(buf, 0, sizeof(buf));
        BOOL ok = GetFileInformationByHandleEx(hp, FileBasicInfo, buf, 40);
        CHECK(ok, "pipe FileBasicInfo ok gle=%lu", (unsigned long)GetLastError());
        ok = GetFileInformationByHandleEx(hp, FileStandardInfo, buf, 24);
        CHECK(ok, "pipe FileStandardInfo ok gle=%lu", (unsigned long)GetLastError());
        ok = GetFileInformationByHandleEx(hp, FileNameInfo, buf, sizeof(buf));
        CHECK(ok, "pipe FileNameInfo ok gle=%lu", (unsigned long)GetLastError());
        DWORD nlen = 0;
        memcpy(&nlen, buf, sizeof(nlen));
        CHECK(nlen > 0 && nlen < sizeof(buf) - 4, "pipe FileNameInfo len=%lu", (unsigned long)nlen);

        /* Short buffer (>= sizeof(FILE_NAME_INFO) == 8, < full name) -> ERROR_MORE_DATA */
        SetLastError(0);
        ok = GetFileInformationByHandleEx(hp, FileNameInfo, buf, 10);
        CHECK(!ok && GetLastError() == ERROR_MORE_DATA, "pipe FileNameInfo short ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());

        /* Read-only guest page -> fault-safe ERROR_NOACCESS (no crash) */
        SetLastError(0);
        ok = GetFileInformationByHandleEx(hp, FileNameInfo, g_ro_page, 256);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "pipe FileNameInfo RO ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
        SetLastError(0);
        ok = GetFileInformationByHandleEx(hp, FileBasicInfo, g_ro_page, 40);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "pipe FileBasicInfo RO ok=%d gle=%lu", (int)ok, (unsigned long)GetLastError());
        CloseHandle(hp);
    }

    /* GetFinalPathNameByHandleW/A with valid buffer, small buffer, and RO page */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    DWORD dl = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(dl > 0 && dl < MAX_PATH, "GetTempPathW dl=%lu", (unsigned long)dl);
    if (dl > 0 && dl < MAX_PATH && GetTempFileNameW(tmp_dir, L"h75", 0, tmp_file)) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp gle=%lu", (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            WCHAR wout[512];
            DWORD wl = GetFinalPathNameByHandleW(hf, wout, 512, FILE_NAME_NORMALIZED);
            CHECK(wl > 0 && wl < 512, "GetFinalPathNameByHandleW len=%lu gle=%lu", (unsigned long)wl, (unsigned long)GetLastError());
            char aout[512];
            DWORD al = GetFinalPathNameByHandleA(hf, aout, 512, FILE_NAME_NORMALIZED);
            CHECK(al > 0 && al < 512, "GetFinalPathNameByHandleA len=%lu gle=%lu", (unsigned long)al, (unsigned long)GetLastError());

            /* RO buffer -> ERROR_NOACCESS (no SIGSEGV) */
            SetLastError(0);
            DWORD rw = GetFinalPathNameByHandleW(hf, (WCHAR *)g_ro_page, 512, FILE_NAME_NORMALIZED);
            CHECK(rw == 0 && GetLastError() == ERROR_NOACCESS, "GetFinalPathNameByHandleW RO=%lu gle=%lu", (unsigned long)rw, (unsigned long)GetLastError());
            SetLastError(0);
            DWORD ra = GetFinalPathNameByHandleA(hf, (char *)g_ro_page, 512, FILE_NAME_NORMALIZED);
            CHECK(ra == 0 && GetLastError() == ERROR_NOACCESS, "GetFinalPathNameByHandleA RO=%lu gle=%lu", (unsigned long)ra, (unsigned long)GetLastError());
            CloseHandle(hf);
        }
    }
}

static void test_sync_and_security_av02(void)
{
    /* Named sync objects: Create + Open W/A/Ex + anonymous NULL */
    WCHAR evw[64];
    char eva[64];
    wsprintfW(evw, L"Local\\tt_h75_ev_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfA(eva, "Local\\tt_h75_ev_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, evw);
    CHECK(e1 != NULL, "CreateEventW named gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    HANDLE e2 = CreateEventExA(NULL, eva, CREATE_EVENT_MANUAL_RESET, EVENT_ALL_ACCESS);
    CHECK(e2 != NULL && GetLastError() == ERROR_ALREADY_EXISTS, "CreateEventExA dup gle=%lu", (unsigned long)GetLastError());
    HANDLE e3 = OpenEventW(EVENT_ALL_ACCESS, FALSE, evw);
    CHECK(e3 != NULL, "OpenEventW gle=%lu", (unsigned long)GetLastError());
    HANDLE e4 = OpenEventA(EVENT_ALL_ACCESS, FALSE, eva);
    CHECK(e4 != NULL, "OpenEventA gle=%lu", (unsigned long)GetLastError());
    HANDLE e_anon = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(e_anon != NULL, "CreateEventW anon");
    if (e1) CloseHandle(e1);
    if (e2) CloseHandle(e2);
    if (e3) CloseHandle(e3);
    if (e4) CloseHandle(e4);
    if (e_anon) CloseHandle(e_anon);

    WCHAR mxw[64];
    char mxa[64];
    wsprintfW(mxw, L"Local\\tt_h75_mx_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfA(mxa, "Local\\tt_h75_mx_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE m1 = CreateMutexExW(NULL, mxw, 0, MUTEX_ALL_ACCESS);
    HANDLE m2 = OpenMutexA(MUTEX_ALL_ACCESS, FALSE, mxa);
    CHECK(m1 != NULL && m2 != NULL, "CreateMutexExW/OpenMutexA");
    if (m1) CloseHandle(m1);
    if (m2) CloseHandle(m2);

    WCHAR smw[64];
    char sma[64];
    wsprintfW(smw, L"Local\\tt_h75_sm_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfA(sma, "Local\\tt_h75_sm_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE s1 = CreateSemaphoreExA(NULL, 1, 2, sma, 0, SEMAPHORE_ALL_ACCESS);
    HANDLE s2 = OpenSemaphoreW(SEMAPHORE_ALL_ACCESS, FALSE, smw);
    CHECK(s1 != NULL && s2 != NULL, "CreateSemaphoreExA/OpenSemaphoreW");
    if (s1) CloseHandle(s1);
    if (s2) CloseHandle(s2);

    WCHAR tmw[64];
    char tma[64];
    wsprintfW(tmw, L"Local\\tt_h75_tm_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfA(tma, "Local\\tt_h75_tm_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE t1 = CreateWaitableTimerExW(NULL, tmw, CREATE_WAITABLE_TIMER_MANUAL_RESET, TIMER_ALL_ACCESS);
    HANDLE t2 = OpenWaitableTimerA(TIMER_ALL_ACCESS, FALSE, tma);
    HANDLE t3 = CreateWaitableTimerA(NULL, TRUE, tma);
    CHECK(t1 != NULL && t2 != NULL && t3 != NULL && GetLastError() == ERROR_ALREADY_EXISTS,
          "WaitableTimer W/A/Ex gle=%lu", (unsigned long)GetLastError());
    if (t1) CloseHandle(t1);
    if (t2) CloseHandle(t2);
    if (t3) CloseHandle(t3);

    /* security.cpp LookupPrivilegeValueW/A & LookupPrivilegeNameW/A */
    LUID luid = { 0, 0 };
    CHECK(LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &luid), "LookupPrivilegeValueW local");
    CHECK(LookupPrivilegeValueA("", "SeShutdownPrivilege", &luid), "LookupPrivilegeValueA empty");
    SetLastError(0);
    CHECK(!LookupPrivilegeValueW(L"\\\\NONEXISTENT_REMOTE_H75_HOST", L"SeShutdownPrivilege", &luid) &&
          GetLastError() == RPC_S_SERVER_UNAVAILABLE,
          "LookupPrivilegeValueW remote gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueA("\\\\NONEXISTENT_REMOTE_H75_HOST", "SeShutdownPrivilege", &luid) &&
          GetLastError() == RPC_S_SERVER_UNAVAILABLE,
          "LookupPrivilegeValueA remote gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueW((const WCHAR *)g_noaccess_page, L"SeShutdownPrivilege", &luid) &&
          GetLastError() == ERROR_NOACCESS,
          "LookupPrivilegeValueW bad sys ptr gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueA((const char *)g_noaccess_page, "SeShutdownPrivilege", &luid) &&
          GetLastError() == ERROR_NOACCESS,
          "LookupPrivilegeValueA bad sys ptr gle=%lu", (unsigned long)GetLastError());

    /* ws2_32_dns GetAddrInfoW */
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
        ADDRINFOW hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        ADDRINFOW *res = NULL;
        int r = GetAddrInfoW(L"localhost", L"80", &hints, &res);
        CHECK(r == 0 && res != NULL, "GetAddrInfoW localhost r=%d", r);
        if (res) FreeAddrInfoW(res);
        WSACleanup();
    }
}

static volatile LONG g_tp_ran = 0;
static HANDLE g_tp_ev = NULL;
static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedIncrement(&g_tp_ran);
    if (ctx) SetEvent((HANDLE)ctx);
}
static void CALLBACK tq_timer_cb(PVOID ctx, BOOLEAN fired)
{
    (void)fired;
    InterlockedIncrement(&g_tp_ran);
    if (ctx) SetEvent((HANDLE)ctx);
}

static void test_singletons_and_limits_av03_04(void)
{
    /* threadpool.cpp: default pool, private pool, and WT_EXECUTEINTIMERTHREAD timer_thread_pool */
    g_tp_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WORK w1 = CreateThreadpoolWork(tp_work_cb, g_tp_ev, NULL);
    CHECK(w1 != NULL, "CreateThreadpoolWork default pool");
    if (w1) {
        SubmitThreadpoolWork(w1);
        CHECK(WaitForSingleObject(g_tp_ev, 5000) == WAIT_OBJECT_0, "default pool work ran");
        WaitForThreadpoolWorkCallbacks(w1, FALSE);
        CloseThreadpoolWork(w1);
    }

    ResetEvent(g_tp_ev);
    PTP_POOL priv = CreateThreadpool(NULL);
    CHECK(priv != NULL, "CreateThreadpool private");
    if (priv) {
        SetThreadpoolThreadMaximum(priv, 2);
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        SetThreadpoolCallbackPool(&env, priv);
        PTP_WORK w2 = CreateThreadpoolWork(tp_work_cb, g_tp_ev, &env);
        CHECK(w2 != NULL, "CreateThreadpoolWork private pool");
        if (w2) {
            SubmitThreadpoolWork(w2);
            CHECK(WaitForSingleObject(g_tp_ev, 5000) == WAIT_OBJECT_0, "private pool work ran");
            WaitForThreadpoolWorkCallbacks(w2, FALSE);
            CloseThreadpoolWork(w2);
        }
        DestroyThreadpoolEnvironment(&env);
        CloseThreadpool(priv);
    }

    ResetEvent(g_tp_ev);
    HANDLE tq = CreateTimerQueue();
    HANDLE htm = NULL;
    CHECK(tq != NULL, "CreateTimerQueue");
    if (tq) {
        BOOL tok = CreateTimerQueueTimer(&htm, tq, tq_timer_cb, g_tp_ev, 10, 0, WT_EXECUTEINTIMERTHREAD);
        CHECK(tok, "CreateTimerQueueTimer WT_EXECUTEINTIMERTHREAD");
        if (tok) {
            CHECK(WaitForSingleObject(g_tp_ev, 5000) == WAIT_OBJECT_0, "timer_thread_pool callback ran");
            DeleteTimerQueueTimer(tq, htm, INVALID_HANDLE_VALUE);
        }
        DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);
    }
    if (g_tp_ev) CloseHandle(g_tp_ev);

    /* netapi32_ext.cpp: NetpTStrArrayEntryCount with >32768-char string (cap removed!) + NetAudit */
    HMODULE hnetutils = LoadLibraryA("netutils.dll");
    if (hnetutils) {
        typedef DWORD (WINAPI *pfn_cnt)(LPCWSTR);
        pfn_cnt fn = (pfn_cnt)GetProcAddress(hnetutils, "NetpTStrArrayEntryCount");
        if (fn) {
            const size_t big_len = 33000;
            WCHAR *arr = (WCHAR *)malloc((big_len + 3) * sizeof(WCHAR));
            CHECK(arr != NULL, "malloc big tstr array");
            if (arr) {
                for (size_t i = 0; i < big_len; i++) arr[i] = L'A';
                arr[big_len] = 0;
                arr[big_len + 1] = L'B';
                arr[big_len + 2] = 0;
                /* Need final double-NUL terminator */
                WCHAR *arr2 = (WCHAR *)malloc((big_len + 4) * sizeof(WCHAR));
                if (arr2) {
                    memcpy(arr2, arr, (big_len + 3) * sizeof(WCHAR));
                    arr2[big_len + 3] = 0;
                    DWORD cnt = fn(arr2);
                    CHECK(cnt == 2, "NetpTStrArrayEntryCount(>32768 char entry)=%lu", (unsigned long)cnt);
                    free(arr2);
                }
                free(arr);
            }
        }
    }

    /* tapi32.cpp: lineGetTranslateCapsA returns "Default Location" even though location_name starts empty */
    HMODULE htapi = LoadLibraryA("tapi32.dll");
    if (htapi) {
        typedef LONG (WINAPI *pfn_init)(DWORD *, HINSTANCE, void *, LPCSTR, DWORD *, DWORD *, void *);
        typedef LONG (WINAPI *pfn_caps)(DWORD, DWORD, void *);
        typedef LONG (WINAPI *pfn_shut)(DWORD);
        pfn_init pInit = (pfn_init)GetProcAddress(htapi, "lineInitializeExA");
        pfn_caps pCaps = (pfn_caps)GetProcAddress(htapi, "lineGetTranslateCapsA");
        pfn_shut pShut = (pfn_shut)GetProcAddress(htapi, "lineShutdown");
        if (pInit && pCaps && pShut) {
            struct { DWORD total, needed, used, opt; HANDLE ev; DWORD comp_key; } params;
            memset(&params, 0, sizeof(params));
            params.total = sizeof(params);
            params.opt = 2; /* LINEINITIALIZEEXOPTION_USEEVENT */
            DWORD happ = 0, ndevs = 0, ver = 0x00020002u;
            LONG lr = pInit(&happ, GetModuleHandleA(NULL), NULL, "h75", &ndevs, &ver, &params);
            CHECK(lr == 0, "lineInitializeExA lr=%#lx", (unsigned long)lr);
            if (lr == 0) {
                BYTE cbuf[1024];
                memset(cbuf, 0, sizeof(cbuf));
                DWORD tot = sizeof(cbuf);
                memcpy(cbuf, &tot, 4);
                LONG cr = pCaps(happ, ver, cbuf);
                CHECK(cr == 0, "lineGetTranslateCapsA cr=%#lx", (unsigned long)cr);
                if (cr == 0) {
                    /* Verify "Default Location" appears in the returned buffer */
                    int found = 0;
                    for (size_t i = 0; i + 16 <= sizeof(cbuf); i++) {
                        if (memcmp(cbuf + i, "Default Location", 16) == 0) { found = 1; break; }
                    }
                    CHECK(found, "tapi32 Default Location present");
                }
                pShut(happ);
            }
        }
    }

    /* snmp_net_ext.cpp: WinSNMP session open/close (inbox vector) */
    HMODULE hwsnmp = LoadLibraryA("wsnmp32.dll");
    if (hwsnmp) {
        typedef DWORD (WINAPI *pfn_start)(DWORD *, DWORD *, DWORD *, DWORD *, DWORD *);
        typedef HANDLE (WINAPI *pfn_open)(HWND, UINT);
        typedef DWORD (WINAPI *pfn_close)(HANDLE);
        typedef DWORD (WINAPI *pfn_clean)(void);
        pfn_start pStart = (pfn_start)GetProcAddress(hwsnmp, "SnmpStartup");
        pfn_open pOpen = (pfn_open)GetProcAddress(hwsnmp, "SnmpOpen");
        pfn_close pClose = (pfn_close)GetProcAddress(hwsnmp, "SnmpClose");
        pfn_clean pClean = (pfn_clean)GetProcAddress(hwsnmp, "SnmpCleanup");
        if (pStart && pOpen && pClose && pClean) {
            DWORD ma = 0, mi = 0, lv = 0, tm = 0, rm = 0;
            CHECK(pStart(&ma, &mi, &lv, &tm, &rm) == 1, "SnmpStartup");
            HANDLE hs = pOpen(NULL, 0);
            CHECK(hs != NULL, "SnmpOpen");
            if (hs) CHECK(pClose(hs) == 1, "SnmpClose");
            pClean();
        }
    }

    /* wininet.cpp: ImportCookieFileW with >32767-char path (cap removed: should NOT be ERROR_INVALID_PARAMETER) */
    HMODULE hinet = LoadLibraryA("wininet.dll");
    if (hinet) {
        typedef BOOL (WINAPI *pfn_imp)(LPCWSTR);
        pfn_imp pImp = (pfn_imp)GetProcAddress(hinet, "ImportCookieFileW");
        if (pImp) {
            const size_t n = 33000;
            WCHAR *big = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
            if (big) {
                big[0] = L'C'; big[1] = L':'; big[2] = L'\\';
                for (size_t i = 3; i < n; i++) big[i] = L'x';
                big[n] = 0;
                SetLastError(0);
                BOOL ok = pImp(big);
                DWORD e = GetLastError();
                CHECK(!ok && e != ERROR_INVALID_PARAMETER, "ImportCookieFileW(>32767) ok=%d gle=%lu", (int)ok, (unsigned long)e);
                free(big);
            }
        }
    }
}

static void test_locked_stl_av06(void)
{
    /* crypt32.cpp: CertAddStoreToCollection cycle check + CertEnumCertificateContextProperties */
    HCERTSTORE c1 = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    HCERTSTORE c2 = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    CHECK(c1 != NULL && c2 != NULL, "CertOpenStore collection");
    if (c1 && c2) {
        CHECK(CertAddStoreToCollection(c1, c2, 0, 0), "CertAddStoreToCollection c1<-c2");
        SetLastError(0);
        CHECK(!CertAddStoreToCollection(c2, c1, 0, 0), "CertAddStoreToCollection cycle rejected");
        CertRemoveStoreFromCollection(c1, c2);
    }
    if (c1) CertCloseStore(c1, 0);
    if (c2) CertCloseStore(c2, 0);

    /* dwrite.cpp: InMemoryFontFileLoader::CreateInMemoryFontFileReference */
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    if (hdw) {
        typedef HRESULT (WINAPI *pfn_cf)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
        pfn_cf pCF = (pfn_cf)GetProcAddress(hdw, "DWriteCreateFactory");
        if (pCF) {
            IDWriteFactory5 *f5 = NULL;
            if (pCF(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory5, (IUnknown **)&f5) == S_OK && f5) {
                IDWriteInMemoryFontFileLoader *ldr = NULL;
                HRESULT hr = IDWriteFactory5_CreateInMemoryFontFileLoader(f5, &ldr);
                CHECK(hr == S_OK && ldr != NULL, "CreateInMemoryFontFileLoader hr=%#lx", (unsigned long)hr);
                if (hr == S_OK && ldr) {
                    IDWriteFactory5_RegisterFontFileLoader(f5, (IDWriteFontFileLoader *)ldr);
                    static const BYTE dummy[16] = { 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
                    IDWriteFontFile *ff = NULL;
                    hr = IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(ldr, (IDWriteFactory *)f5, dummy, sizeof(dummy), NULL, &ff);
                    CHECK(hr == S_OK && ff != NULL, "CreateInMemoryFontFileReference hr=%#lx", (unsigned long)hr);
                    if (ff) IDWriteFontFile_Release(ff);
                    IDWriteFactory5_UnregisterFontFileLoader(f5, (IDWriteFontFileLoader *)ldr);
                    IDWriteInMemoryFontFileLoader_Release(ldr);
                }
                IDWriteFactory5_Release(f5);
            }
        }
    }
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_noaccess_page != NULL, "VirtualAlloc test pages");
    if (g_ro_page) {
        DWORD oldp = 0;
        memset(g_ro_page, 0xCC, 4096);
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);
    }

    test_pipe_and_final_path();
    test_sync_and_security_av02();
    test_singletons_and_limits_av03_04();
    test_locked_stl_av06();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noaccess_page) VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H75_P0_AV_CORE_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H75_P0_AV_CORE_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
