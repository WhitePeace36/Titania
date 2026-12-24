/* Wave 1326 Track 1: Pass-3 P0/P1/P2 audit fixes + 3x 0-BUG conformance closures
 * (ntdll:om, user32:winstation, user32:cursoricon). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <setupapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

/* ---- P3-L1 / P3-L2: threadpool CancelThreadpoolIo after Close + DisassociateCurrentThreadFromCallback ---- */
static volatile LONG g_disassoc_done = 0;
static HANDLE g_disassoc_entered = NULL;
static HANDLE g_disassoc_release = NULL;
static PTP_CLEANUP_GROUP g_cg2 = NULL;
static volatile LONG g_cg2_peer_done = 0;
static HANDLE g_cg2_both_in[2] = { NULL, NULL };
static HANDLE g_cg2_closer_done = NULL;

static VOID CALLBACK disassoc_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)ctx; (void)work;
    DisassociateCurrentThreadFromCallback(inst);
    SetEvent(g_disassoc_entered);
    WaitForSingleObject(g_disassoc_release, 5000);
    Sleep(20);
    InterlockedExchange(&g_disassoc_done, 1);
}

/* Two concurrent disassociated callbacks: cb0 calls CloseThreadpoolCleanupGroupMembers while cb1 is still running */
static VOID CALLBACK disassoc_two_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    int which = (int)(INT_PTR)ctx;
    (void)work;
    DisassociateCurrentThreadFromCallback(inst);
    SetEvent(g_cg2_both_in[which]);
    if (which == 0) {
        WaitForSingleObject(g_cg2_both_in[1], 5000);
        CloseThreadpoolCleanupGroupMembers(g_cg2, FALSE, NULL);
        CHECK(InterlockedCompareExchange(&g_cg2_peer_done, 0, 0) == 1,
              "CloseThreadpoolCleanupGroupMembers from disassociated cb returned before peer finished");
        SetEvent(g_cg2_closer_done);
    } else {
        WaitForSingleObject(g_cg2_both_in[0], 5000);
        Sleep(40);
        InterlockedExchange(&g_cg2_peer_done, 1);
    }
}

static VOID CALLBACK dummy_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov, ULONG res, ULONG_PTR n, PTP_IO io)
{
    (void)inst; (void)ctx; (void)ov; (void)res; (void)n; (void)io;
}

static void test_threadpool(void)
{
    /* P3-L1: StartThreadpoolIo + CloseThreadpoolIo + CancelThreadpoolIo */
    HANDLE hPipe = CreateNamedPipeA("\\\\.\\pipe\\tt_w1326_tpio",
                                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                    PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
    CHECK(hPipe != INVALID_HANDLE_VALUE, "CreateNamedPipe failed (%lu)", GetLastError());
    if (hPipe != INVALID_HANDLE_VALUE) {
        PTP_IO io = CreateThreadpoolIo(hPipe, dummy_io_cb, NULL, NULL);
        CHECK(io != NULL, "CreateThreadpoolIo failed (%lu)", GetLastError());
        if (io) {
            StartThreadpoolIo(io);
            CloseThreadpoolIo(io);
            CancelThreadpoolIo(io);
        }
        CloseHandle(hPipe);
    }

    /* P3-L2: CloseThreadpoolCleanupGroupMembers waits for disassociated callback */
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    CHECK(cg != NULL, "CreateThreadpoolCleanupGroup failed");
    if (cg) {
        SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);
        g_disassoc_done = 0;
        g_disassoc_entered = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_disassoc_release = CreateEventA(NULL, TRUE, FALSE, NULL);
        PTP_WORK w = CreateThreadpoolWork(disassoc_work_cb, NULL, &env);
        CHECK(w != NULL, "CreateThreadpoolWork failed");
        if (w) {
            SubmitThreadpoolWork(w);
            CHECK(WaitForSingleObject(g_disassoc_entered, 5000) == WAIT_OBJECT_0, "disassoc cb did not start");
            SetEvent(g_disassoc_release);
            CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
            CHECK(InterlockedCompareExchange(&g_disassoc_done, 0, 0) == 1,
                  "CloseThreadpoolCleanupGroupMembers returned before disassociated callback finished");
        }
        CloseThreadpoolCleanupGroup(cg);
        CloseHandle(g_disassoc_entered);
        CloseHandle(g_disassoc_release);
    }
    /* P3-L2 review #2: two concurrent disassociated callbacks, one calls CloseThreadpoolCleanupGroupMembers */
    g_cg2 = CreateThreadpoolCleanupGroup();
    CHECK(g_cg2 != NULL, "CreateThreadpoolCleanupGroup #2 failed");
    if (g_cg2) {
        SetThreadpoolCallbackCleanupGroup(&env, g_cg2, NULL);
        g_cg2_peer_done = 0;
        g_cg2_both_in[0] = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_cg2_both_in[1] = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_cg2_closer_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        PTP_WORK w0 = CreateThreadpoolWork(disassoc_two_cb, (PVOID)0, &env);
        PTP_WORK w1 = CreateThreadpoolWork(disassoc_two_cb, (PVOID)1, &env);
        CHECK(w0 && w1, "CreateThreadpoolWork #2 failed");
        if (w0 && w1) {
            SubmitThreadpoolWork(w0);
            SubmitThreadpoolWork(w1);
            CHECK(WaitForSingleObject(g_cg2_closer_done, 5000) == WAIT_OBJECT_0,
                  "two-disassoc CloseThreadpoolCleanupGroupMembers deadlocked");
        }
        CloseThreadpoolCleanupGroup(g_cg2);
        CloseHandle(g_cg2_both_in[0]);
        CloseHandle(g_cg2_both_in[1]);
        CloseHandle(g_cg2_closer_done);
        g_cg2 = NULL;
    }
    DestroyThreadpoolEnvironment(&env);
}

/* ---- P3-L3: registry non-recursive lock + RegFlushKey + watched key close (no self-deadlock) ---- */
static void test_registry(void)
{
    HKEY hk = NULL;
    LONG r = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaW1326Test", 0, NULL, 0,
                             KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExA failed (%ld)", r);
    if (hk) {
        DWORD v = 0x1326u, out = 0, sz = sizeof(out), ty = 0;
        CHECK(RegSetValueExA(hk, "Val", 0, REG_DWORD, (const BYTE *)&v, sizeof(v)) == ERROR_SUCCESS,
              "RegSetValueExA failed");
        CHECK(RegFlushKey(hk) == ERROR_SUCCESS, "RegFlushKey failed");
        CHECK(RegQueryValueExA(hk, "Val", NULL, &ty, (BYTE *)&out, &sz) == ERROR_SUCCESS && out == v,
              "RegQueryValueExA mismatch: %#lx", (unsigned long)out);
        /* Pin review #1: watched key closed cleanly under non-recursive reg.lock */
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEvent failed");
        if (ev) {
            CHECK(RegNotifyChangeKeyValue(hk, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS,
                  "RegNotifyChangeKeyValue failed");
            RegCloseKey(hk);
            hk = NULL;
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "watched key close did not signal event");
            CloseHandle(ev);
        } else {
            RegCloseKey(hk);
            hk = NULL;
        }
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaW1326Test");
    }
}

/* ---- P3-P4 / P3-P6: msvcrt TLS + 0-XMM hot-path sanity ---- */
static void test_crt_hot(void)
{
    void *p = malloc(64);
    CHECK(p != NULL, "malloc(64) failed");
    if (p) {
        memset(p, 'A', 63);
        ((char *)p)[63] = 0;
        CHECK(strlen((const char *)p) == 63, "strlen mismatch");
        CHECK(strchr((const char *)p, 'A') == p, "strchr mismatch");
        CHECK(strchr((const char *)p, 'Z') == NULL, "strchr miss failed");
        p = realloc(p, 256);
        CHECK(p != NULL, "realloc(256) failed");
        free(p);
    }
    void *z = calloc(16, 8);
    CHECK(z != NULL && ((unsigned char *)z)[0] == 0 && ((unsigned char *)z)[127] == 0, "calloc failed");
    free(z);
    int dec = 0, sign = 0;
    char *ec = _ecvt(123.45, 5, &dec, &sign);
    CHECK(ec != NULL && dec == 3 && sign == 0, "_ecvt failed");
    char *es = _strerror("w1326");
    CHECK(es != NULL && strstr(es, "w1326") != NULL, "_strerror failed");
}

/* ---- P3-S3 / P3-S5: dbghelp + GetLogicalProcessorInformation bad ptr & unaligned ---- */
typedef BOOL (WINAPI *pSymInitialize)(HANDLE, PCSTR, BOOL);
typedef BOOL (WINAPI *pSymCleanup)(HANDLE);
typedef BOOL (WINAPI *pSymGetSearchPath)(HANDLE, PSTR, DWORD);
typedef BOOL (WINAPI *pSymGetSearchPathW)(HANDLE, PWSTR, DWORD);
typedef BOOL (WINAPI *pSymGetSymFromAddr64)(HANDLE, DWORD64, PDWORD64, PIMAGEHLP_SYMBOL64);
typedef BOOL (WINAPI *pSymGetSymNext32)(HANDLE, PVOID);
typedef BOOL (WINAPI *pSymGetSymPrev32)(HANDLE, PVOID);

static void test_probes_and_unaligned(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "LoadLibrary(dbghelp.dll) failed");
    if (dh) {
        pSymInitialize pInit = (pSymInitialize)GetProcAddress(dh, "SymInitialize");
        pSymCleanup pClean = (pSymCleanup)GetProcAddress(dh, "SymCleanup");
        pSymGetSearchPath pGetA = (pSymGetSearchPath)GetProcAddress(dh, "SymGetSearchPath");
        pSymGetSearchPathW pGetW = (pSymGetSearchPathW)GetProcAddress(dh, "SymGetSearchPathW");
        pSymGetSymFromAddr64 pSym64 = (pSymGetSymFromAddr64)GetProcAddress(dh, "SymGetSymFromAddr64");
        pSymGetSymNext32 pNext32 = (pSymGetSymNext32)GetProcAddress(dh, "SymGetSymNext");
        pSymGetSymPrev32 pPrev32 = (pSymGetSymPrev32)GetProcAddress(dh, "SymGetSymPrev");
        if (pInit && pClean && pGetA && pGetW && pSym64) {
            HANDLE me = GetCurrentProcess();
            CHECK(pInit(me, NULL, FALSE), "SymInitialize failed");
            /* Unmapped output buffers must return FALSE cleanly, never SIGSEGV */
            CHECK(!pGetA(me, (PSTR)(ULONG_PTR)0x1000, 64), "SymGetSearchPath bad ptr succeeded");
            CHECK(!pGetW(me, (PWSTR)(ULONG_PTR)0x1000, 64), "SymGetSearchPathW bad ptr succeeded");
            CHECK(!pSym64(me, (DWORD64)(ULONG_PTR)&test_probes_and_unaligned,
                          (PDWORD64)(ULONG_PTR)0x1000, (PIMAGEHLP_SYMBOL64)(ULONG_PTR)0x2000),
                  "SymGetSymFromAddr64 bad ptr succeeded");
            if (pNext32) CHECK(!pNext32(me, (PVOID)(ULONG_PTR)0x1000), "SymGetSymNext bad ptr succeeded");
            if (pPrev32) CHECK(!pPrev32(me, (PVOID)(ULONG_PTR)0x1000), "SymGetSymPrev bad ptr succeeded");
            pClean(me);
        }
        FreeLibrary(dh);
    }

    /* GetLogicalProcessorInformation: bad pointers + unaligned valid buffer */
    DWORD need = 0;
    CHECK(!GetLogicalProcessorInformation(NULL, (PDWORD)(ULONG_PTR)0x1000),
          "GLPI bad len ptr succeeded");
    CHECK(!GetLogicalProcessorInformation(NULL, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need > 0,
          "GLPI size query failed (need=%lu, err=%lu)", (unsigned long)need, GetLastError());
    CHECK(!GetLogicalProcessorInformation((PSYSTEM_LOGICAL_PROCESSOR_INFORMATION)(ULONG_PTR)0x1000, &need),
          "GLPI bad buf ptr succeeded");
    unsigned char *raw = (unsigned char *)malloc(need + 16);
    CHECK(raw != NULL, "malloc GLPI buf failed");
    if (raw) {
        DWORD got = need;
        CHECK(GetLogicalProcessorInformation((PSYSTEM_LOGICAL_PROCESSOR_INFORMATION)(raw + 1), &got) && got == need,
              "GLPI unaligned buf failed (%lu)", GetLastError());
        free(raw);
    }
}

/* ---- P3-AC2 / P3-AC8: KUSER_SHARED_DATA + TEB.GdiClientPID/TID ---- */
static void test_kuser_teb_ac(void)
{
    const unsigned char *kuser = (const unsigned char *)(ULONG_PTR)0x7FFE0000;
    DWORD tz_stamp = 0, sd_flags = 0;
    memcpy(&tz_stamp, kuser + 0x25C, 4);
    memcpy(&sd_flags, kuser + 0x2F0, 4);
    CHECK(tz_stamp >= 1u, "KUSER TimeZoneBiasStamp=%lu (want >= 1)", (unsigned long)tz_stamp);
    CHECK((sd_flags & 0x6Fu) == 0x6Fu, "KUSER SharedDataFlags=%#lx missing 0x6F", (unsigned long)sd_flags);

    const unsigned char *teb = (const unsigned char *)NtCurrentTeb();
    DWORD gdi_pid = 0, gdi_tid = 0;
#ifdef _WIN64
    memcpy(&gdi_pid, teb + 0x7F0, 4);
    memcpy(&gdi_tid, teb + 0x7F4, 4);
#else
    memcpy(&gdi_pid, teb + 0x6C0, 4);
    memcpy(&gdi_tid, teb + 0x6C4, 4);
#endif
    CHECK(gdi_pid == GetCurrentProcessId(), "TEB.GdiClientPID=%lu != %lu", (unsigned long)gdi_pid, GetCurrentProcessId());
    CHECK(gdi_tid == GetCurrentThreadId(), "TEB.GdiClientTID=%lu != %lu", (unsigned long)gdi_tid, GetCurrentThreadId());
}

/* ---- P3-AC3 / P3-AC7 (i386): in-image Wow64Transition + WOW64 syscall stubs + NtWow64QueryInformationProcess64 ---- */
#ifndef _WIN64
typedef LONG (NTAPI *pNtWow64QIP64)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static void test_wow64_i386(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll) failed");
    void *tr = ((void **)NtCurrentTeb())[0xC0 / 4];
    void **pw = (void **)GetProcAddress(nt, "Wow64Transition");
    CHECK(tr != NULL && pw != NULL && *pw == tr, "Wow64Transition mismatch: teb=%p export=%p", tr, pw ? *pw : NULL);

    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(tr, &mbi, sizeof(mbi)) == sizeof(mbi), "VirtualQuery(WOW32Reserved) failed");
    CHECK(mbi.Type == MEM_IMAGE, "WOW32Reserved Type=%#lx (want MEM_IMAGE)", (unsigned long)mbi.Type);
    CHECK((mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0,
          "WOW32Reserved Protect=%#lx (want RX)", (unsigned long)mbi.Protect);

    /* Verify Win11 WOW64 syscall stub bytes on NtClose: B8 <ssn> BA <in-image> FF D2 C2 04 00 */
    const unsigned char *pClose = (const unsigned char *)GetProcAddress(nt, "NtClose");
    CHECK(pClose != NULL, "GetProcAddress(NtClose) failed");
    if (pClose) {
        DWORD ssn = 0, sc_va = 0;
        WORD pop = 0;
        memcpy(&ssn, pClose + 1, 4);
        memcpy(&sc_va, pClose + 6, 4);
        memcpy(&pop, pClose + 13, 2);
        CHECK(pClose[0] == 0xB8 && ssn == 0x0003000Fu /* recorded: RUN21 q1440.stub.bytes.NtClose */ && pClose[5] == 0xBA &&
              pClose[10] == 0xFF && pClose[11] == 0xD2 && pClose[12] == 0xC2 && pop == 4,
              "NtClose stub bytes unexpected: %02x %02x %02x %02x %02x ssn=%#lx pop=%u",
              pClose[0], pClose[5], pClose[10], pClose[11], pClose[12], (unsigned long)ssn, (unsigned)pop);
        memset(&mbi, 0, sizeof(mbi));
        CHECK(VirtualQuery((LPCVOID)(ULONG_PTR)sc_va, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.Type == MEM_IMAGE,
              "Wow64SystemServiceCall %#lx not MEM_IMAGE", (unsigned long)sc_va);
    }

    /* P3-AC7: NtWow64QueryInformationProcess64 classes 27, 43, 60 */
    pNtWow64QIP64 qip64 = (pNtWow64QIP64)GetProcAddress(nt, "NtWow64QueryInformationProcess64");
    CHECK(qip64 != NULL, "NtWow64QueryInformationProcess64 missing");
    if (qip64) {
        ULONG classes[3] = { 27, 43, 60 };
        for (int i = 0; i < 3; i++) {
            ULONG need = 0;
            LONG st = qip64(GetCurrentProcess(), classes[i], NULL, 0, &need);
            CHECK(st == (LONG)0xC0000004L && need >= 16,
                  "QIP64 cls %lu size query st=%#lx need=%lu", (unsigned long)classes[i], (unsigned long)st, (unsigned long)need);
            unsigned char *buf = (unsigned char *)calloc(1, need + 32);
            CHECK(buf != NULL, "calloc failed");
            if (buf) {
                ULONG got = 0;
                st = qip64(GetCurrentProcess(), classes[i], buf, need + 32, &got);
                CHECK(st == 0, "QIP64 cls %lu failed st=%#lx", (unsigned long)classes[i], (unsigned long)st);
                struct { WORD Length, MaximumLength; DWORD Pad; ULONGLONG Buffer; } us64;
                memcpy(&us64, buf, sizeof(us64));
                CHECK(us64.Length > 0 && us64.MaximumLength >= us64.Length &&
                      us64.Buffer == (ULONGLONG)(ULONG_PTR)(buf + 16),
                      "QIP64 cls %lu bad UNICODE_STRING64 len=%u max=%u buf=%#llx",
                      (unsigned long)classes[i], (unsigned)us64.Length, (unsigned)us64.MaximumLength,
                      (unsigned long long)us64.Buffer);
                free(buf);
            }
        }
    }
}
#endif

/* ---- P3-AC4 / P3-AC5: SetupDi display adapter SPDRP_SERVICE & SPDRP_LEGACYBUSTYPE ---- */
typedef HDEVINFO (WINAPI *pSetupDiGetClassDevsA)(const GUID *, PCSTR, HWND, DWORD);
typedef BOOL (WINAPI *pSetupDiEnumDeviceInfo)(HDEVINFO, DWORD, PSP_DEVINFO_DATA);
typedef BOOL (WINAPI *pSetupDiGetDeviceRegistryPropertyA)(HDEVINFO, PSP_DEVINFO_DATA, DWORD, PDWORD, PBYTE, DWORD, PDWORD);
typedef BOOL (WINAPI *pSetupDiDestroyDeviceInfoList)(HDEVINFO);

static void test_setupapi_pci(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibrary(setupapi.dll) failed");
    if (!sa) return;
    pSetupDiGetClassDevsA pDevs = (pSetupDiGetClassDevsA)GetProcAddress(sa, "SetupDiGetClassDevsA");
    pSetupDiEnumDeviceInfo pEnum = (pSetupDiEnumDeviceInfo)GetProcAddress(sa, "SetupDiEnumDeviceInfo");
    pSetupDiGetDeviceRegistryPropertyA pProp = (pSetupDiGetDeviceRegistryPropertyA)GetProcAddress(sa, "SetupDiGetDeviceRegistryPropertyA");
    pSetupDiDestroyDeviceInfoList pDestroy = (pSetupDiDestroyDeviceInfoList)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
    CHECK(pDevs && pEnum && pProp && pDestroy, "setupapi exports missing");
    if (!pDevs || !pEnum || !pProp || !pDestroy) { FreeLibrary(sa); return; }
    static const GUID disp_cls = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    HDEVINFO hdi = pDevs(&disp_cls, NULL, NULL, DIGCF_PRESENT);
    CHECK(hdi != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsA(Display) failed (%lu)", GetLastError());
    if (hdi != INVALID_HANDLE_VALUE) {
        SP_DEVINFO_DATA did;
        memset(&did, 0, sizeof(did));
        did.cbSize = sizeof(did);
        if (pEnum(hdi, 0, &did)) {
            char svc[128] = { 0 };
            DWORD ty = 0, need = 0;
            CHECK(pProp(hdi, &did, SPDRP_SERVICE, &ty, (PBYTE)svc, sizeof(svc), &need) && svc[0] != 0,
                  "Display SPDRP_SERVICE empty/failed (%lu)", GetLastError());
            DWORD bus_type = 0;
            CHECK(pProp(hdi, &did, SPDRP_LEGACYBUSTYPE, &ty, (PBYTE)&bus_type, sizeof(bus_type), &need) &&
                  bus_type == 5u,
                  "Display SPDRP_LEGACYBUSTYPE=%lu (want 5=PCIBus)", (unsigned long)bus_type);
        } else {
            CHECK(0, "No Display device node enumerated");
        }
        pDestroy(hdi);
    }
    FreeLibrary(sa);
}

/* ---- user32:winstation handle APIs + user32:cursoricon RT_GROUP_ICON ---- */
static BOOL CALLBACK find_group_icon_cb(HMODULE mod, LPCSTR type, LPSTR name, LONG_PTR lparam)
{
    (void)mod; (void)type;
    *(LPCSTR *)lparam = name;
    return FALSE;
}

static void test_winstation_and_cursoricon(void)
{
    HWINSTA w1 = GetProcessWindowStation();
    CHECK(w1 != NULL, "GetProcessWindowStation NULL");
    DWORD flags = 0xDEADBEEFu;
    CHECK(GetHandleInformation(w1, &flags) && !(flags & HANDLE_FLAG_PROTECT_FROM_CLOSE),
          "GetHandleInformation(w1) failed");
    SetLastError(0xdeadbeef);
    CHECK(!CloseHandle(w1) && GetLastError() == ERROR_INVALID_HANDLE,
          "CloseHandle(w1) should fail with ERROR_INVALID_HANDLE, got err=%lu", GetLastError());
    HWINSTA w2 = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), w1, GetCurrentProcess(), (PHANDLE)&w2, 0, TRUE, DUPLICATE_SAME_ACCESS) && w2 != NULL,
          "DuplicateHandle(w1) failed (%lu)", GetLastError());
    CHECK(CloseWindowStation(w2), "CloseWindowStation(dup) failed");
    w2 = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), w1, GetCurrentProcess(), (PHANDLE)&w2, 0, TRUE, DUPLICATE_SAME_ACCESS) && w2 != NULL,
          "DuplicateHandle(w1) #2 failed");
    CHECK(CloseHandle(w2), "CloseHandle(dup w1) failed (%lu)", GetLastError());

    HDESK d1 = GetThreadDesktop(GetCurrentThreadId());
    CHECK(d1 != NULL, "GetThreadDesktop NULL");
    flags = 0xDEADBEEFu;
    CHECK(GetHandleInformation(d1, &flags) && !(flags & HANDLE_FLAG_PROTECT_FROM_CLOSE),
          "GetHandleInformation(d1) failed");
    SetLastError(0xdeadbeef);
    CHECK(!CloseHandle(d1) && GetLastError() == ERROR_INVALID_HANDLE,
          "CloseHandle(d1) should fail with ERROR_INVALID_HANDLE, got err=%lu", GetLastError());
    HDESK d2 = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), d1, GetCurrentProcess(), (PHANDLE)&d2, 0, TRUE, DUPLICATE_SAME_ACCESS) && d2 != NULL,
          "DuplicateHandle(d1) failed (%lu)", GetLastError());
    CHECK(CloseDesktop(d2), "CloseDesktop(dup) failed");
    d2 = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), d1, GetCurrentProcess(), (PHANDLE)&d2, 0, TRUE, DUPLICATE_SAME_ACCESS) && d2 != NULL,
          "DuplicateHandle(d1) #2 failed");
    CHECK(CloseHandle(d2), "CloseHandle(dup d1) failed (%lu)", GetLastError());

    /* Review #4: fInherit sync with UOI_FLAGS, slot reuse clears PROTECT_FROM_CLOSE, dup desktop across non-current winsta */
    HWINSTA wi = OpenWindowStationA("WinSta0", TRUE, WINSTA_ALL_ACCESS);
    CHECK(wi != NULL, "OpenWindowStationA(fInherit=TRUE) failed (%lu)", GetLastError());
    if (wi) {
        DWORD fl = 0;
        USEROBJECTFLAGS uof;
        memset(&uof, 0, sizeof(uof));
        CHECK(GetHandleInformation(wi, &fl) && (fl & HANDLE_FLAG_INHERIT),
              "GetHandleInformation(wi) missing HANDLE_FLAG_INHERIT: %#lx", (unsigned long)fl);
        CHECK(GetUserObjectInformationA(wi, UOI_FLAGS, &uof, sizeof(uof), NULL) && uof.fInherit,
              "UOI_FLAGS missing fInherit");
        CHECK(SetHandleInformation(wi, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE),
              "SetHandleInformation(PROTECT_FROM_CLOSE) failed");
        memset(&uof, 0, sizeof(uof));
        CHECK(GetUserObjectInformationA(wi, UOI_FLAGS, &uof, sizeof(uof), NULL) && !uof.fInherit,
              "UOI_FLAGS did not reflect cleared HANDLE_FLAG_INHERIT");
        CHECK(!CloseHandle(wi), "CloseHandle succeeded on PROTECT_FROM_CLOSE user handle");
        CHECK(SetHandleInformation(wi, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0), "clear PROTECT_FROM_CLOSE failed");
        CHECK(CloseHandle(wi), "CloseHandle after clearing PROTECT_FROM_CLOSE failed");
        /* Reopen same slot and verify PROTECT_FROM_CLOSE did not leak */
        HWINSTA wi2 = OpenWindowStationA("WinSta0", FALSE, WINSTA_ALL_ACCESS);
        CHECK(wi2 != NULL, "reopen WinSta0 failed");
        if (wi2) {
            fl = 0xFFu;
            CHECK(GetHandleInformation(wi2, &fl) && fl == 0u, "slot reuse leaked flags=%#lx", (unsigned long)fl);
            CHECK(CloseHandle(wi2), "CloseHandle(wi2) failed");
        }
    }
    HWINSTA alt = CreateWindowStationA("W1326AltWs", 0, WINSTA_ALL_ACCESS, NULL);
    CHECK(alt != NULL, "CreateWindowStationA(W1326AltWs) failed");
    if (alt) {
        CHECK(SetProcessWindowStation(alt), "SetProcessWindowStation(alt) failed");
        HDESK d3 = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), d1, GetCurrentProcess(), (PHANDLE)&d3, 0, FALSE, DUPLICATE_SAME_ACCESS) && d3 != NULL,
              "DuplicateHandle(d1) from non-current winsta failed (%lu)", GetLastError());
        if (d3) CHECK(CloseHandle(d3), "CloseHandle(d3) failed");
        CHECK(SetProcessWindowStation(w1), "restore SetProcessWindowStation(w1) failed");
        CHECK(CloseWindowStation(alt), "CloseWindowStation(alt) failed");
    }

    /* user32.dll RT_GROUP_ICON + RT_ICON */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandle(user32.dll) failed");
    LPCSTR res_name = NULL;
    EnumResourceNamesA(u32, (LPCSTR)RT_GROUP_ICON, find_group_icon_cb, (LONG_PTR)&res_name);
    HRSRC rsrc = FindResourceA(u32, res_name, (LPCSTR)RT_GROUP_ICON);
    CHECK(rsrc != NULL, "FindResourceA(user32, RT_GROUP_ICON) failed (%lu)", GetLastError());
    HGLOBAL res = rsrc ? LoadResource(u32, rsrc) : NULL;
    BYTE *bits = res ? (BYTE *)LockResource(res) : NULL;
    CHECK(bits != NULL, "LockResource(RT_GROUP_ICON) failed");
    if (bits) {
        int id = LookupIconIdFromDirectory(bits, TRUE);
        HRSRC irsrc = FindResourceA(u32, MAKEINTRESOURCEA(id), (LPCSTR)RT_ICON);
        DWORD isz = irsrc ? SizeofResource(u32, irsrc) : 0;
        HGLOBAL ires = irsrc ? LoadResource(u32, irsrc) : NULL;
        BYTE *ibits = ires ? (BYTE *)LockResource(ires) : NULL;
        CHECK(irsrc != NULL && isz > 0 && ibits != NULL, "user32 RT_ICON lookup failed (id=%d)", id);
        if (ibits && isz) {
            HICON ico = CreateIconFromResourceEx(ibits, isz, TRUE, 0x00030000, 0, 0, LR_DEFAULTSIZE | LR_SHARED);
            CHECK(ico != NULL, "CreateIconFromResourceEx failed (%lu)", GetLastError());
            if (ico) {
                ICONINFO ii;
                memset(&ii, 0, sizeof(ii));
                CHECK(DestroyIcon(ico), "DestroyIcon failed");
                CHECK(GetIconInfo(ico, &ii), "GetIconInfo on shared icon failed");
                if (ii.hbmColor) DeleteObject(ii.hbmColor);
                if (ii.hbmMask) DeleteObject(ii.hbmMask);
            }
        }
    }
}

int main(void)
{
    test_threadpool();
    test_registry();
    test_crt_hot();
    test_probes_and_unaligned();
    test_kuser_teb_ac();
#ifndef _WIN64
    test_wow64_i386();
#endif
    test_setupapi_pci();
    test_winstation_and_cursoricon();
    if (fails) {
        printf("WAVE_1326_TRACK1_PASS3_AUDIT FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1326_TRACK1_PASS3_AUDIT OK\n");
    return 0;
}
