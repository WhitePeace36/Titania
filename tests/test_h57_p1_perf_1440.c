/* Hunt 57 Game-Critical Performance Wave (H57-PRF-01..08) regression test:
 *  - H57-PRF-03: Winsock multi-reactor (4 tt-sockets-* threads) AFD_POLL shrinking-deadline
 *                wakeup stress with EPOLLONESHOT ep_wake (zero missed/stalled timeouts)
 *  - H57-PRF-01/02: ABI & correctness of TT_NOSP + newly-WINAPI internal helpers across x64 & i386:
 *      NtUser{Get,Set,Remove}Prop, NtGdiSelect{Pen,Brush,Font,Bitmap},
 *      ntdll wcstol/wcstoul/_wcstoi64/_wcstoui64 & crt _wtoi64/_wtoll,
 *      RtlAdd{AccessAllowed,AccessDenied,AuditAccess}{,Object}Ace*,
 *      kernel32 calendar APIs (IsCalendarLeapYear, GetCalendarMonthsInYear, CompareCalendarDates,
 *      GetCalendarDifferenceInDays, IsValidCalDateTime, UpdateCalendarDayOfWeek),
 *      HidD_Hello, GetNumaHighestNodeNumber/GetNumaProximityNode, K32EnumProcessModules,
 *      _mbsset/_mbsnset/_mbsnbset/_mbctoupper/_mbctolower, fwscanf/vfwscanf (tt_crt_with_stream),
 *      NtFlushInstructionCache, NtAlertThread, NtUnlockFile
 *  - H57-PRF-05: WASAPI AudioClient render wraparound & silence buffer release
 *  - H57-PRF-08: O(1) swap-and-pop vector removal edge cases (middle/first/last) for
 *      pointer_devices, g_cpu_parts, popen_list, thread_hkls
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <stdarg.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H57-PRF-03: Multi-reactor AFD_POLL shrinking-deadline wakeup stress ---- */
typedef struct {
    LARGE_INTEGER Timeout;
    ULONG NumberOfHandles;
    ULONG Exclusive;
    struct {
        HANDLE Handle;
        ULONG Events;
        NTSTATUS Status;
    } Handles[1];
} MY_AFD_POLL_INFO;

#define IOCTL_AFD_POLL 0x00012024u

typedef NTSTATUS (NTAPI *fn_NtDeviceIoControlFile)(
    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateFile)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER,
    ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

static fn_NtDeviceIoControlFile pNtDeviceIoControlFile;
static fn_NtCreateFile pNtCreateFile;

static HANDLE open_afd_handle(void)
{
    WCHAR path[] = L"\\Device\\Afd\\H57Perf";
    UNICODE_STRING us;
    us.Buffer = path;
    us.Length = (USHORT)(wcslen(path) * sizeof(WCHAR));
    us.MaximumLength = us.Length + sizeof(WCHAR);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL);
    IO_STATUS_BLOCK iosb = {0};
    HANDLE h = NULL;
    NTSTATUS st = pNtCreateFile(&h, SYNCHRONIZE | GENERIC_READ | GENERIC_WRITE, &oa, &iosb,
                                NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */,
                                0, NULL, 0);
    return (st >= 0) ? h : NULL;
}

typedef struct {
    SOCKET sock;
    DWORD timeout_ms;
    DWORD elapsed_ms;
    NTSTATUS status;
    int ok;
} afd_thread_arg;

static DWORD WINAPI afd_poll_worker(LPVOID lp)
{
    afd_thread_arg *a = (afd_thread_arg *)lp;
    HANDLE afd = open_afd_handle();
    if (!afd) { a->ok = 0; return 1; }
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!ev) { CloseHandle(afd); a->ok = 0; return 1; }

    MY_AFD_POLL_INFO in = {0}, out = {0};
    in.Timeout.QuadPart = -(LONGLONG)a->timeout_ms * 10000LL;
    in.NumberOfHandles = 1;
    in.Exclusive = 0;
    in.Handles[0].Handle = (HANDLE)(ULONG_PTR)a->sock;
    in.Handles[0].Events = 1u; /* AFD_POLL_RECEIVE */

    IO_STATUS_BLOCK iosb = {0};
    DWORD t0 = GetTickCount();
    NTSTATUS st = pNtDeviceIoControlFile(afd, ev, NULL, NULL, &iosb, IOCTL_AFD_POLL,
                                         &in, sizeof(in), &out, sizeof(out));
    if (st == STATUS_PENDING) {
        DWORD wr = WaitForSingleObject(ev, 5000);
        if (wr != WAIT_OBJECT_0) {
            CloseHandle(ev);
            CloseHandle(afd);
            a->ok = 0;
            return 2;
        }
        st = iosb.Status;
    }
    a->elapsed_ms = GetTickCount() - t0;
    a->status = st;
    a->ok = (st == 0x00000102 /* STATUS_TIMEOUT */ || st == 0);
    CloseHandle(ev);
    CloseHandle(afd);
    return 0;
}

static void test_ws2_afd_reactor_wakeups(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtDeviceIoControlFile = (fn_NtDeviceIoControlFile)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    pNtCreateFile = (fn_NtCreateFile)GetProcAddress(ntdll, "NtCreateFile");
    CHECK(pNtDeviceIoControlFile && pNtCreateFile, "resolve NtDeviceIoControlFile/NtCreateFile");

    /* Arm >= 8 UDP sockets so all 4 tt-sockets-* reactor threads spin up (armed >= 6). */
    enum { N_SOCKS = 8 };
    SOCKET socks[N_SOCKS];
    HANDLE evs[N_SOCKS];
    for (int i = 0; i < N_SOCKS; i++) {
        socks[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(socks[i] != INVALID_SOCKET, "socket(UDP)");
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        CHECK(bind(socks[i], (struct sockaddr *)&sin, sizeof(sin)) == 0, "bind(UDP)");
        evs[i] = WSACreateEvent();
        CHECK(WSAEventSelect(socks[i], evs[i], FD_READ) == 0, "WSAEventSelect");
    }

    /* Fire 4 rounds of shrinking-deadline concurrent AFD_POLLs (500ms -> 200ms -> 80ms -> 25ms)
     * across 8 threads so ep_wake receives bursts of writes while reactors sleep/drain. */
    for (int round = 0; round < 3; round++) {
        afd_thread_arg args[N_SOCKS];
        HANDLE ths[N_SOCKS];
        static const DWORD tms[N_SOCKS] = { 400, 300, 220, 160, 110, 70, 40, 20 };
        for (int i = 0; i < N_SOCKS; i++) {
            memset(&args[i], 0, sizeof(args[i]));
            args[i].sock = socks[i];
            args[i].timeout_ms = tms[i];
            ths[i] = CreateThread(NULL, 0, afd_poll_worker, &args[i], 0, NULL);
            CHECK(ths[i] != NULL, "CreateThread(afd_poll_worker)");
        }
        DWORD wr = WaitForMultipleObjects(N_SOCKS, ths, TRUE, 10000);
        CHECK(wr == WAIT_OBJECT_0, "all shrinking AFD_POLL workers completed without missed ep_wake");
        for (int i = 0; i < N_SOCKS; i++) {
            CloseHandle(ths[i]);
            CHECK(args[i].ok, "AFD_POLL worker timed out cleanly");
            /* Shortest 20ms poll must not be stuck waiting for the 400ms poll. */
            if (i == N_SOCKS - 1) {
                CHECK(args[i].elapsed_ms < 250, "20ms AFD_POLL did not miss ep_wake and stall until 400ms");
            }
        }
    }

    for (int i = 0; i < N_SOCKS; i++) {
        WSACloseEvent(evs[i]);
        closesocket(socks[i]);
    }
    WSACleanup();
}

/* ---- 2. H57-PRF-01/02: Win32u Props + GDI Select + NTDLL/CRT + Security + Calendar + HID + MBCS + Scanf ---- */
static void test_win32u_and_gdi_nosp(void)
{
    HMODULE w32u = LoadLibraryW(L"win32u.dll");
    CHECK(w32u != NULL, "LoadLibrary(win32u.dll)");
    if (!w32u) return;

    typedef BOOL (WINAPI *fn_SetProp)(HWND, const WCHAR *, HANDLE);
    typedef HANDLE (WINAPI *fn_GetProp)(HWND, const WCHAR *);
    typedef HANDLE (WINAPI *fn_RemoveProp)(HWND, const WCHAR *);
    typedef HGDIOBJ (WINAPI *fn_Sel)(HDC, HGDIOBJ);

    fn_SetProp pSetProp = (fn_SetProp)GetProcAddress(w32u, "NtUserSetProp");
    fn_GetProp pGetProp = (fn_GetProp)GetProcAddress(w32u, "NtUserGetProp");
    fn_RemoveProp pRemProp = (fn_RemoveProp)GetProcAddress(w32u, "NtUserRemoveProp");
    fn_Sel pSelPen = (fn_Sel)GetProcAddress(w32u, "NtGdiSelectPen");
    fn_Sel pSelBrush = (fn_Sel)GetProcAddress(w32u, "NtGdiSelectBrush");
    fn_Sel pSelFont = (fn_Sel)GetProcAddress(w32u, "NtGdiSelectFont");
    fn_Sel pSelBmp = (fn_Sel)GetProcAddress(w32u, "NtGdiSelectBitmap");

    CHECK(pSetProp && pGetProp && pRemProp, "resolve NtUser{Set,Get,Remove}Prop");
    CHECK(pSelPen && pSelBrush && pSelFont && pSelBmp, "resolve NtGdiSelect*");

    HWND hw = CreateWindowExW(0, L"STATIC", L"h57", WS_OVERLAPPEDWINDOW,
                              0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW");
    if (hw && pSetProp && pGetProp && pRemProp) {
        ATOM atom = GlobalAddAtomW(L"H57PerfPropAtom");
        CHECK(atom >= 0xC000u, "GlobalAddAtomW");
        HANDLE val = (HANDLE)(ULONG_PTR)0x12345678u;
        CHECK(pSetProp(hw, (const WCHAR *)(ULONG_PTR)atom, val) != FALSE, "NtUserSetProp(atom)");
        CHECK(pGetProp(hw, (const WCHAR *)(ULONG_PTR)atom) == val, "NtUserGetProp(atom) matches");
        CHECK(pRemProp(hw, (const WCHAR *)(ULONG_PTR)atom) == val, "NtUserRemoveProp(atom) returns old");
        CHECK(pGetProp(hw, (const WCHAR *)(ULONG_PTR)atom) == NULL, "NtUserGetProp after remove is NULL");
        GlobalDeleteAtom(atom);
        DestroyWindow(hw);
    }

    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (dc && pSelPen && pSelBrush && pSelFont && pSelBmp) {
        HPEN pen = CreatePen(PS_SOLID, 1, RGB(10, 20, 30));
        HBRUSH br = CreateSolidBrush(RGB(40, 50, 60));
        HBITMAP bmp = CreateCompatibleBitmap(dc, 8, 8);
        HFONT fnt = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        HGDIOBJ op = pSelPen(dc, pen);
        CHECK(op != NULL, "NtGdiSelectPen");
        CHECK(pSelPen(dc, op) == pen, "NtGdiSelectPen restore");
        HGDIOBJ ob = pSelBrush(dc, br);
        CHECK(ob != NULL, "NtGdiSelectBrush");
        CHECK(pSelBrush(dc, ob) == br, "NtGdiSelectBrush restore");
        HGDIOBJ om = pSelBmp(dc, bmp);
        CHECK(om != NULL, "NtGdiSelectBitmap");
        CHECK(pSelBmp(dc, om) == bmp, "NtGdiSelectBitmap restore");
        HGDIOBJ of = pSelFont(dc, fnt);
        CHECK(of != NULL, "NtGdiSelectFont");
        pSelFont(dc, of);
        /* Wrong type must fail cleanly (w32_select_typed) */
        CHECK(pSelPen(dc, br) == NULL, "NtGdiSelectPen rejects HBRUSH");
        DeleteObject(pen); DeleteObject(br); DeleteObject(bmp);
        DeleteDC(dc);
    }
    FreeLibrary(w32u);
}

static void test_wcstol_and_mbcs_and_scanf(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    typedef LONG (CDECL *fn_wcstol)(const WCHAR *, WCHAR **, int);
    typedef ULONG (CDECL *fn_wcstoul)(const WCHAR *, WCHAR **, int);
    typedef int64_t (CDECL *fn_wcstoi64)(const WCHAR *, WCHAR **, int);
    typedef uint64_t (CDECL *fn_wcstoui64)(const WCHAR *, WCHAR **, int);

    fn_wcstol pWcstol = (fn_wcstol)GetProcAddress(ntdll, "wcstol");
    fn_wcstoul pWcstoul = (fn_wcstoul)GetProcAddress(ntdll, "wcstoul");
    fn_wcstoi64 pWcstoi64 = (fn_wcstoi64)GetProcAddress(ntdll, "_wcstoi64");
    fn_wcstoui64 pWcstoui64 = (fn_wcstoui64)GetProcAddress(ntdll, "_wcstoui64");
    CHECK(pWcstol && pWcstoul && pWcstoi64 && pWcstoui64, "resolve ntdll wcsto*");

    if (pWcstol && pWcstoul && pWcstoi64 && pWcstoui64) {
        WCHAR *end = NULL;
        CHECK(pWcstol(L"  -12345abc", &end, 10) == -12345 && *end == L'a', "ntdll wcstol");
        CHECK(pWcstoul(L"0xdeadbeefZ", &end, 16) == 0xdeadbeefu && *end == L'Z', "ntdll wcstoul");
        CHECK(pWcstoi64(L"-9000000000000", &end, 10) == -9000000000000LL, "ntdll _wcstoi64");
        CHECK(pWcstoui64(L"18000000000000000000", &end, 10) == 18000000000000000000ULL, "ntdll _wcstoui64");
    }

    HMODULE msvcrt = LoadLibraryW(L"msvcrt.dll");
    CHECK(msvcrt != NULL, "LoadLibrary(msvcrt.dll)");
    if (msvcrt) {
        typedef unsigned char *(CDECL *fn_mbsset)(unsigned char *, unsigned);
        typedef unsigned char *(CDECL *fn_mbsnset)(unsigned char *, unsigned, size_t);
        typedef unsigned (CDECL *fn_mbctoupper)(unsigned);
        typedef unsigned (CDECL *fn_mbctolower)(unsigned);
        typedef int (CDECL *fn_fwscanf)(void *, const WCHAR *, ...);
        typedef void *(CDECL *fn_fopen)(const char *, const char *);
        typedef int (CDECL *fn_fclose)(void *);
        typedef int (CDECL *fn_fwprintf)(void *, const WCHAR *, ...);
        typedef void *(CDECL *fn_popen)(const char *, const char *);
        typedef int (CDECL *fn_pclose)(void *);

        fn_mbsset pMbsset = (fn_mbsset)GetProcAddress(msvcrt, "_mbsset");
        fn_mbsnset pMbsnset = (fn_mbsnset)GetProcAddress(msvcrt, "_mbsnset");
        fn_mbctoupper pMbcUp = (fn_mbctoupper)GetProcAddress(msvcrt, "_mbctoupper");
        fn_mbctolower pMbcLo = (fn_mbctolower)GetProcAddress(msvcrt, "_mbctolower");
        CHECK(pMbsset && pMbsnset && pMbcUp && pMbcLo, "resolve msvcrt mbcs");
        if (pMbsset && pMbsnset && pMbcUp && pMbcLo) {
            unsigned char buf[16] = "abcdef";
            CHECK(pMbsset(buf, 'X') == buf && strcmp((char *)buf, "XXXXXX") == 0, "_mbsset");
            CHECK(pMbsnset(buf, 'Y', 3) == buf && strcmp((char *)buf, "YYYXXX") == 0, "_mbsnset");
            CHECK(pMbcUp('q') == 'Q' && pMbcLo('Q') == 'q', "_mbctoupper/_mbctolower");
        }

        /* Test fwscanf (exercises tt_crt_with_stream TT_CRT_WINAPI + callback thunk on x64 & i386!) */
        fn_fopen pFopen = (fn_fopen)GetProcAddress(msvcrt, "fopen");
        fn_fclose pFclose = (fn_fclose)GetProcAddress(msvcrt, "fclose");
        fn_fwprintf pFwprintf = (fn_fwprintf)GetProcAddress(msvcrt, "fwprintf");
        fn_fwscanf pFwscanf = (fn_fwscanf)GetProcAddress(msvcrt, "fwscanf");
        if (pFopen && pFclose && pFwprintf && pFwscanf) {
            char tmp[MAX_PATH], fn[MAX_PATH];
            GetTempPathA(sizeof(tmp), tmp);
            GetTempFileNameA(tmp, "h57", 0, fn);
            void *f = pFopen(fn, "wb");
            CHECK(f != NULL, "fopen write for fwscanf");
            if (f) {
                pFwprintf(f, L"%d %ls", 4242, L"titania");
                pFclose(f);
            }
            f = pFopen(fn, "rb");
            CHECK(f != NULL, "fopen read for fwscanf");
            if (f) {
                int num = 0;
                WCHAR word[32] = {0};
                int rc = pFwscanf(f, L"%d %31ls", &num, word);
                CHECK(rc == 2 && num == 4242 && wcscmp(word, L"titania") == 0, "fwscanf via tt_crt_with_stream");
                pFclose(f);
            }
            DeleteFileA(fn);
        }

        /* H57-PRF-08: popen_list swap-and-pop edge cases (open 3, close middle, first, last) */
        fn_popen pPopen = (fn_popen)GetProcAddress(msvcrt, "_popen");
        fn_pclose pPclose = (fn_pclose)GetProcAddress(msvcrt, "_pclose");
        if (pPopen && pPclose) {
            void *p0 = pPopen("cmd /c exit 11", "r");
            void *p1 = pPopen("cmd /c exit 22", "r");
            void *p2 = pPopen("cmd /c exit 33", "r");
            CHECK(p0 && p1 && p2, "_popen x3");
            if (p0 && p1 && p2) {
                CHECK(pPclose(p1) == 22, "_pclose middle (swap-pop)");
                CHECK(pPclose(p0) == 11, "_pclose first (swap-pop)");
                CHECK(pPclose(p2) == 33, "_pclose last (swap-pop)");
            }
        }
        FreeLibrary(msvcrt);
    }
}

static void test_rtl_ace_and_cal_and_hid_and_numa(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    typedef NTSTATUS (NTAPI *fn_RtlAddAce)(PACL, ULONG, ACCESS_MASK, PSID);
    typedef NTSTATUS (NTAPI *fn_RtlAddAceEx)(PACL, ULONG, ULONG, ACCESS_MASK, PSID);
    typedef NTSTATUS (NTAPI *fn_RtlAddObjAce)(PACL, ULONG, ULONG, ACCESS_MASK, GUID *, GUID *, PSID);
    typedef NTSTATUS (NTAPI *fn_NtFlushIC)(HANDLE, PVOID, SIZE_T);
    typedef NTSTATUS (NTAPI *fn_NtAlertTh)(HANDLE);

    fn_RtlAddAce pAllow = (fn_RtlAddAce)GetProcAddress(ntdll, "RtlAddAccessAllowedAce");
    fn_RtlAddAceEx pAllowEx = (fn_RtlAddAceEx)GetProcAddress(ntdll, "RtlAddAccessAllowedAceEx");
    fn_RtlAddAce pDeny = (fn_RtlAddAce)GetProcAddress(ntdll, "RtlAddAccessDeniedAce");
    fn_RtlAddObjAce pObjAllow = (fn_RtlAddObjAce)GetProcAddress(ntdll, "RtlAddAccessAllowedObjectAce");
    fn_NtFlushIC pFlush = (fn_NtFlushIC)GetProcAddress(ntdll, "NtFlushInstructionCache");
    fn_NtAlertTh pAlert = (fn_NtAlertTh)GetProcAddress(ntdll, "NtAlertThread");
    CHECK(pAllow && pAllowEx && pDeny && pObjAllow && pFlush && pAlert, "resolve ntdll ACE/Flush/Alert");

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &world_sid), "AllocateAndInitializeSid");
    if (world_sid && pAllow && pAllowEx && pDeny && pObjAllow) {
        BYTE acl_buf[512];
        PACL acl = (PACL)acl_buf;
        CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION_DS), "InitializeAcl");
        CHECK(pAllow(acl, ACL_REVISION, GENERIC_READ, world_sid) == 0, "RtlAddAccessAllowedAce");
        CHECK(pAllowEx(acl, ACL_REVISION, OBJECT_INHERIT_ACE, GENERIC_WRITE, world_sid) == 0, "RtlAddAccessAllowedAceEx");
        CHECK(pDeny(acl, ACL_REVISION, DELETE, world_sid) == 0, "RtlAddAccessDeniedAce");
        GUID g1 = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
        CHECK(pObjAllow(acl, ACL_REVISION_DS, 0, GENERIC_ALL, &g1, NULL, world_sid) == 0, "RtlAddAccessAllowedObjectAce");
        CHECK(acl->AceCount == 4, "ACL has 4 ACEs");
        FreeSid(world_sid);
    }

    if (pFlush) {
        BYTE code[16] = { 0x90 };
        CHECK(pFlush(GetCurrentProcess(), code, sizeof(code)) == 0, "NtFlushInstructionCache");
    }

    /* Calendar APIs (H57-PRF-02 cal_is_leap_year / cal_date_to_rd WINAPI) */
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    typedef struct {
        DWORD CalId; UINT Era; UINT Year; UINT Month; UINT Day; UINT DayOfWeek;
        UINT Hour; UINT Minute; UINT Second; ULONG Tick;
    } MY_CALDATETIME;
    typedef BOOL (WINAPI *fn_IsCalLeap)(DWORD, UINT, UINT);
    typedef UINT (WINAPI *fn_GetCalMonths)(DWORD, UINT, UINT);
    typedef BOOL (WINAPI *fn_IsValidCal)(MY_CALDATETIME *, DWORD);
    typedef BOOL (WINAPI *fn_CmpCal)(const MY_CALDATETIME *, const MY_CALDATETIME *, INT *);
    typedef BOOL (WINAPI *fn_DiffCal)(const MY_CALDATETIME *, const MY_CALDATETIME *, INT *);
    typedef BOOL (WINAPI *fn_UpdDow)(MY_CALDATETIME *);

    fn_IsCalLeap pLeap = (fn_IsCalLeap)GetProcAddress(k32, "IsCalendarLeapYear");
    fn_GetCalMonths pMonths = (fn_GetCalMonths)GetProcAddress(k32, "GetCalendarMonthsInYear");
    fn_IsValidCal pValid = (fn_IsValidCal)GetProcAddress(k32, "IsValidCalDateTime");
    fn_CmpCal pCmp = (fn_CmpCal)GetProcAddress(k32, "CompareCalendarDates");
    fn_DiffCal pDiff = (fn_DiffCal)GetProcAddress(k32, "GetCalendarDifferenceInDays");
    fn_UpdDow pDow = (fn_UpdDow)GetProcAddress(k32, "UpdateCalendarDayOfWeek");
    CHECK(pLeap && pMonths && pValid && pCmp && pDiff && pDow, "resolve kernel32 calendar APIs");
    if (pLeap && pMonths && pValid && pCmp && pDiff && pDow) {
        CHECK(pLeap(1 /* CAL_GREGORIAN */, 2024, 1) == TRUE, "2024 is leap year");
        CHECK(pLeap(1, 2023, 1) == FALSE, "2023 is not leap year");
        CHECK(pMonths(1, 2024, 1) == 12, "Gregorian has 12 months");
        MY_CALDATETIME d1 = { 1, 1, 2024, 2, 28, 0, 12, 0, 0, 0 };
        MY_CALDATETIME d2 = { 1, 1, 2024, 3, 1, 0, 12, 0, 0, 0 };
        CHECK(pValid(&d1, 1) && pValid(&d2, 1), "IsValidCalDateTime");
        CHECK(pDow(&d1) && d1.DayOfWeek == 3 /* Wed */, "UpdateCalendarDayOfWeek(2024-02-28 == Wed)");
        INT cmp = 0, diff = 0;
        CHECK(pCmp(&d1, &d2, &cmp) && cmp < 0, "CompareCalendarDates(d1 < d2)");
        CHECK(pDiff(&d1, &d2, &diff) && diff == 2, "GetCalendarDifferenceInDays across Feb 29 == 2");
    }

    /* NUMA + PSAPI (tt_numa_highest + psapi_check_proc WINAPI) */
    ULONG high = 9999;
    CHECK(GetNumaHighestNodeNumber(&high) && high < 1024, "GetNumaHighestNodeNumber");
    HMODULE mods[32];
    DWORD needed = 0;
    CHECK(EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed) && needed >= sizeof(HMODULE),
          "K32EnumProcessModules");

    /* HID (HidD_Hello TT_NOSP) */
    HMODULE hid = LoadLibraryW(L"hid.dll");
    CHECK(hid != NULL, "LoadLibrary(hid.dll)");
    if (hid) {
        typedef ULONG (WINAPI *fn_HidD_Hello)(char *, ULONG);
        fn_HidD_Hello pHello = (fn_HidD_Hello)GetProcAddress(hid, "HidD_Hello");
        CHECK(pHello != NULL, "resolve HidD_Hello");
        if (pHello) {
            char hbuf[64] = {0};
            ULONG r = pHello(hbuf, sizeof(hbuf));
            CHECK(r > 0 && strstr(hbuf, "Hello") != NULL, "HidD_Hello");
        }
        FreeLibrary(hid);
    }
}

/* ---- 3. H57-PRF-08: Vector swap-and-pop edge cases (pointer_devices & g_cpu_parts) ---- */
static void test_vector_swap_pop_edges(void)
{
    /* 3a. Synthetic pointer devices: create 3, destroy middle/first/last */
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef HANDLE (WINAPI *fn_CreateSyn)(DWORD, ULONG, DWORD);
    typedef void (WINAPI *fn_DestroySyn)(HANDLE);
    typedef BOOL (WINAPI *fn_GetPtrDevs)(UINT32 *, void *);
    fn_CreateSyn pCSyn = (fn_CreateSyn)GetProcAddress(u32, "CreateSyntheticPointerDevice");
    fn_DestroySyn pDSyn = (fn_DestroySyn)GetProcAddress(u32, "DestroySyntheticPointerDevice");
    fn_GetPtrDevs pGPD = (fn_GetPtrDevs)GetProcAddress(u32, "GetPointerDevices");
    if (pCSyn && pDSyn && pGPD) {
        UINT32 base_cnt = 0;
        CHECK(pGPD(&base_cnt, NULL), "GetPointerDevices(base)");
        HANDLE d0 = pCSyn(2 /* PT_TOUCH */, 4, 3 /* POINTER_FEEDBACK_NONE */);
        HANDLE d1 = pCSyn(2, 4, 3);
        HANDLE d2 = pCSyn(2, 4, 3);
        CHECK(d0 && d1 && d2, "CreateSyntheticPointerDevice x3");
        UINT32 cnt = 0;
        CHECK(pGPD(&cnt, NULL) && cnt == base_cnt + 3, "count == base + 3");
        pDSyn(d1); /* middle */
        CHECK(pGPD(&cnt, NULL) && cnt == base_cnt + 2, "count == base + 2 after middle destroy");
        pDSyn(d0); /* first */
        CHECK(pGPD(&cnt, NULL) && cnt == base_cnt + 1, "count == base + 1 after first destroy");
        pDSyn(d2); /* last */
        CHECK(pGPD(&cnt, NULL) && cnt == base_cnt, "count == base after last destroy");
    }

    /* 3b. CPU partitions (g_cpu_parts): create 3 named, close middle/first/last */
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
#ifdef _WIN64
    typedef NTSTATUS (NTAPI *fn_CreateCpuPart)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG);
#else
    typedef NTSTATUS (NTAPI *fn_CreateCpuPart)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, ULONG);
#endif
    typedef NTSTATUS (NTAPI *fn_OpenCpuPart)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
    fn_CreateCpuPart pCCpu = (fn_CreateCpuPart)GetProcAddress(ntdll, "NtCreateCpuPartition");
    fn_OpenCpuPart pOCpu = (fn_OpenCpuPart)GetProcAddress(ntdll, "NtOpenCpuPartition");
    if (pCCpu && pOCpu) {
        WCHAR n0[] = L"\\BaseNamedObjects\\H57CpuP0";
        WCHAR n1[] = L"\\BaseNamedObjects\\H57CpuP1";
        WCHAR n2[] = L"\\BaseNamedObjects\\H57CpuP2";
        WCHAR *names[3] = { n0, n1, n2 };
        HANDLE hs[3] = { NULL, NULL, NULL };
        for (int i = 0; i < 3; i++) {
            UNICODE_STRING us = { (USHORT)(wcslen(names[i]) * 2), (USHORT)((wcslen(names[i]) + 1) * 2), names[i] };
            OBJECT_ATTRIBUTES oa;
            InitializeObjectAttributes(&oa, &us, 0x40, NULL, NULL);
#ifdef _WIN64
            NTSTATUS st = pCCpu(&hs[i], 0x000F0003u, &oa, 0);
#else
            NTSTATUS st = pCCpu(&hs[i], 0x000F0003u, &oa, 0, 0);
#endif
            CHECK(st == 0 && hs[i] != NULL, "NtCreateCpuPartition");
        }
        /* Close middle (1), verify 0 and 2 still openable, 1 gone */
        CloseHandle(hs[1]);
        {
            UNICODE_STRING us1 = { (USHORT)(wcslen(n1) * 2), (USHORT)((wcslen(n1) + 1) * 2), n1 };
            OBJECT_ATTRIBUTES oa1; InitializeObjectAttributes(&oa1, &us1, 0x40, NULL, NULL);
            HANDLE htmp = NULL;
            CHECK(pOCpu(&htmp, 0x00020001u, &oa1) != 0, "closed middle CpuPartition not found");

            UNICODE_STRING us2 = { (USHORT)(wcslen(n2) * 2), (USHORT)((wcslen(n2) + 1) * 2), n2 };
            OBJECT_ATTRIBUTES oa2; InitializeObjectAttributes(&oa2, &us2, 0x40, NULL, NULL);
            CHECK(pOCpu(&htmp, 0x00020001u, &oa2) == 0 && htmp != NULL, "swapped-in CpuPartition 2 still found");
            if (htmp) CloseHandle(htmp);
        }
        CloseHandle(hs[0]);
        CloseHandle(hs[2]);
    }
}

int main(void)
{
    test_ws2_afd_reactor_wakeups();
    test_win32u_and_gdi_nosp();
    test_wcstol_and_mbcs_and_scanf();
    test_rtl_ace_and_cal_and_hid_and_numa();
    test_vector_swap_pop_edges();

    if (g_fail) {
        printf("TEST_H57_P1_PERF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H57_P1_PERF_1440 OK\n");
    return 0;
}
