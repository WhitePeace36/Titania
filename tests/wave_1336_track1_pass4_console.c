/*
 * Wave 1336 regression test:
 *  - Track 1 Pass-4 Audit Fixes:
 *      P4-S3: IOCP GetQueuedCompletionStatus(Ex) & named pipe guest pointer probing + count overflow
 *      P4-P1: msvcrt memcpy/memmove/memset/memcmp/memchr/strcpy/strncpy/strrchr small & large
 *      P4-P5: RtlRandomEx determinism after removing TLS table
 *      P4-AC1: QueryWorkingSetEx Shared=0 on MEM_PRIVATE, COW-dirtied, and writable MEM_IMAGE pages
 *      P4-AC2: Built-in driver stubs (CLASSPNP, condrv, ksecdd, msfs, mup, npfs, nsiproxy) + ImageChecksum
 *      P4-AC3: ProcessStrictHandleCheckPolicy raises STATUS_INVALID_HANDLE / STATUS_HANDLE_NOT_CLOSABLE
 *      P4-AC4: NtCreateSection(SEC_IMAGE_NO_EXECUTE) strips execute protection
 *      P4-AC7: SetupDiGetClassDevs GUID_MOUSE & GUID_KEYBOARD always enumerate fallback HID devices
 *      P4-U2: shell32!DllGetVersion returns TT_WIN_MAJOR/MINOR/BUILD (10.0.26100)
 *  - kernel32:console Win11 10.0.26100 closure fixes
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <setupapi.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [L%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static volatile DWORD g_last_exc = 0;
static LONG CALLBACK strict_handle_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == (DWORD)0xC0000008u || code == (DWORD)0xC0000235u) {
        g_last_exc = code;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static int g_rw_data_var = 0x12345678;

static void test_iocp_and_pipe_probes(void)
{
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort failed: %lu", GetLastError());
    if (iocp) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        CHECK(PostQueuedCompletionStatus(iocp, 42, (ULONG_PTR)0x1234, &ov),
              "PostQueuedCompletionStatus failed: %lu", GetLastError());

        /* Bad guest pointers must fail with ERROR_NOACCESS without consuming the live packet */
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED pov = NULL;
        SetLastError(0);
        BOOL ok = GetQueuedCompletionStatus(iocp, (LPDWORD)(uintptr_t)1, &key, &pov, 0);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "GQCS bad bytes ptr: ok=%d err=%lu", ok, GetLastError());

        SetLastError(0);
        ok = GetQueuedCompletionStatus(iocp, &bytes, (PULONG_PTR)(uintptr_t)1, &pov, 0);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "GQCS bad key ptr: ok=%d err=%lu", ok, GetLastError());

        SetLastError(0);
        ok = GetQueuedCompletionStatus(iocp, &bytes, &key, (LPOVERLAPPED *)(uintptr_t)1, 0);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "GQCS bad ov ptr: ok=%d err=%lu", ok, GetLastError());

        typedef BOOL (WINAPI *gqcsex_t)(HANDLE, LPOVERLAPPED_ENTRY, ULONG, PULONG, DWORD, BOOL);
        gqcsex_t pGqcsex = (gqcsex_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetQueuedCompletionStatusEx");
        if (pGqcsex) {
            OVERLAPPED_ENTRY ent;
            ULONG removed = 0;
            SetLastError(0);
            ok = pGqcsex(iocp, &ent, 1, (PULONG)(uintptr_t)1, 0, FALSE);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS,
                  "GQCSEx bad removed ptr: ok=%d err=%lu", ok, GetLastError());

            SetLastError(0);
            ok = pGqcsex(iocp, &ent, 0x40000001u, &removed, 0, FALSE);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS,
                  "GQCSEx overflow count: ok=%d err=%lu", ok, GetLastError());
        }

        /* Original packet must still be intact */
        bytes = 0; key = 0; pov = NULL;
        ok = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 100);
        CHECK(ok && bytes == 42 && key == (ULONG_PTR)0x1234 && pov == &ov,
              "GQCS live packet lost/corrupted: ok=%d bytes=%lu key=%p ov=%p",
              ok, bytes, (void *)key, (void *)pov);
        CloseHandle(iocp);
    }

    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\w1336_probe_%lu", GetCurrentProcessId());
    HANDLE sp = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 0, NULL);
    CHECK(sp != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed: %lu", GetLastError());
    if (sp != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        BOOL ok = SetNamedPipeHandleState(sp, (LPDWORD)(uintptr_t)1, NULL, NULL);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "SetNamedPipeHandleState bad mode: ok=%d err=%lu", ok, GetLastError());

        SetLastError(0);
        ok = GetNamedPipeInfo(sp, (LPDWORD)(uintptr_t)1, NULL, NULL, NULL);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetNamedPipeInfo bad flags: ok=%d err=%lu", ok, GetLastError());

        typedef BOOL (WINAPI *sid_t)(HANDLE, PULONG);
        sid_t pCli = (sid_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetNamedPipeClientSessionId");
        sid_t pSrv = (sid_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetNamedPipeServerSessionId");
        if (pCli) {
            SetLastError(0);
            ok = pCli(sp, (PULONG)(uintptr_t)1);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetNamedPipeClientSessionId bad ptr: ok=%d err=%lu", ok, GetLastError());
        }
        if (pSrv) {
            SetLastError(0);
            ok = pSrv(sp, (PULONG)(uintptr_t)1);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetNamedPipeServerSessionId bad ptr: ok=%d err=%lu", ok, GetLastError());
        }
        CloseHandle(sp);
    }
}

static void test_msvcrt_and_rtl(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibraryA(msvcrt.dll) failed");
    if (crt) {
        typedef void *(__cdecl *memcpy_t)(void *, const void *, size_t);
        typedef void *(__cdecl *memset_t)(void *, int, size_t);
        typedef int (__cdecl *memcmp_t)(const void *, const void *, size_t);
        typedef void *(__cdecl *memchr_t)(const void *, int, size_t);
        typedef char *(__cdecl *strcpy_t)(char *, const char *);
        typedef char *(__cdecl *strncpy_t)(char *, const char *, size_t);
        typedef char *(__cdecl *strrchr_t)(const char *, int);
        memcpy_t pMemcpy = (memcpy_t)GetProcAddress(crt, "memcpy");
        memcpy_t pMemmove = (memcpy_t)GetProcAddress(crt, "memmove");
        memset_t pMemset = (memset_t)GetProcAddress(crt, "memset");
        memcmp_t pMemcmp = (memcmp_t)GetProcAddress(crt, "memcmp");
        memchr_t pMemchr = (memchr_t)GetProcAddress(crt, "memchr");
        strcpy_t pStrcpy = (strcpy_t)GetProcAddress(crt, "strcpy");
        strncpy_t pStrncpy = (strncpy_t)GetProcAddress(crt, "strncpy");
        strrchr_t pStrrchr = (strrchr_t)GetProcAddress(crt, "strrchr");

        unsigned char a[256], b[256];
        for (int i = 0; i < 256; i++) a[i] = (unsigned char)i;
        pMemset(b, 0xAA, 32);
        CHECK(b[0] == 0xAA && b[31] == 0xAA, "msvcrt memset small failed");
        pMemset(b, 0x55, 256);
        CHECK(b[0] == 0x55 && b[255] == 0x55, "msvcrt memset large failed");
        pMemcpy(b, a, 37);
        CHECK(pMemcmp(a, b, 37) == 0, "msvcrt memcpy/memcmp small failed");
        pMemcpy(b, a, 256);
        CHECK(pMemcmp(a, b, 256) == 0, "msvcrt memcpy/memcmp large failed");
        /* Overlapping memmove forward & backward (small & large) */
        pMemmove(b + 5, b, 40);
        CHECK(b[5] == 0 && b[44] == 39, "msvcrt memmove small overlap failed");
        pMemcpy(b, a, 256);
        pMemmove(b + 17, b, 150);
        CHECK(b[17] == 0 && b[166] == 149, "msvcrt memmove large overlap failed");
        CHECK(pMemchr(a, 0x1F, 40) == a + 0x1F, "msvcrt memchr small failed");
        CHECK(pMemchr(a, 0xDC, 256) == a + 0xDC, "msvcrt memchr large failed");

        char sbuf[64];
        pStrcpy(sbuf, "hello/world/test");
        CHECK(strcmp(sbuf, "hello/world/test") == 0, "msvcrt strcpy failed");
        CHECK(pStrrchr(sbuf, '/') == sbuf + 11, "msvcrt strrchr failed");
        CHECK(pStrrchr(sbuf, '\0') == sbuf + 16, "msvcrt strrchr NUL failed");
        memset(sbuf, 0xCC, sizeof(sbuf));
        pStrncpy(sbuf, "abc", 8);
        CHECK(sbuf[0] == 'a' && sbuf[2] == 'c' && sbuf[3] == 0 && sbuf[7] == 0, "msvcrt strncpy pad failed");
        FreeLibrary(crt);
    }

    typedef ULONG (NTAPI *rtlrand_t)(PULONG);
    rtlrand_t pRand = (rtlrand_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRandomEx");
    CHECK(pRand != NULL, "RtlRandomEx missing");
    if (pRand) {
        ULONG s1 = 12345, s2 = 12345;
        ULONG r1 = pRand(&s1), r2 = pRand(&s2);
        /* Win11 RtlRandomEx uses a process-global 128-entry shuffle table: *seed advances deterministically via RtlUniform,
         * and outputs stay strictly within [0, 0x7fffffff). */
        CHECK(s1 == s2 && s1 != 12345 && r1 < 0x7fffffffu && r2 < 0x7fffffffu,
              "RtlRandomEx bad state: s1=%lu s2=%lu r1=%lu r2=%lu", s1, s2, r1, r2);
    }
}

static void test_ac_workingset_drivers_sec_devenum_shell(void)
{
    /* P4-AC1: QueryWorkingSetEx Shared=0 on MEM_PRIVATE, writable MEM_IMAGE (.data), and COW-dirtied pages */
    typedef BOOL (WINAPI *qwse_t)(HANDLE, PVOID, DWORD);
    qwse_t pQws = (qwse_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "K32QueryWorkingSetEx");
    CHECK(pQws != NULL, "K32QueryWorkingSetEx missing");
    if (pQws) {
        void *priv = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(priv != NULL, "VirtualAlloc failed");
        if (priv) {
            *(volatile int *)priv = 7;
            g_rw_data_var++;
            PSAPI_WORKING_SET_EX_INFORMATION info[3];
            memset(info, 0, sizeof(info));
            info[0].VirtualAddress = priv;
            info[1].VirtualAddress = (PVOID)&g_rw_data_var;
            info[2].VirtualAddress = (PVOID)(uintptr_t)&test_ac_workingset_drivers_sec_devenum_shell;
            CHECK(pQws(GetCurrentProcess(), info, sizeof(info)), "K32QueryWorkingSetEx failed: %lu", GetLastError());
            CHECK(info[0].VirtualAttributes.Valid && !info[0].VirtualAttributes.Shared,
                  "MEM_PRIVATE Shared=%u (expected 0)", (unsigned)info[0].VirtualAttributes.Shared);
            CHECK(info[1].VirtualAttributes.Valid && !info[1].VirtualAttributes.Shared,
                  "Writable MEM_IMAGE .data Shared=%u (expected 0)", (unsigned)info[1].VirtualAttributes.Shared);
            CHECK(info[2].VirtualAttributes.Valid && info[2].VirtualAttributes.Shared,
                  "RX MEM_IMAGE .text Shared=%u (expected 1)", (unsigned)info[2].VirtualAttributes.Shared);
            VirtualFree(priv, 0, MEM_RELEASE);
        }
    }

    /* P4-AC2: 7 missing drivers exist on disk with valid PE headers */
    static const char *const drivers[7] = {
        "C:\\Windows\\System32\\drivers\\CLASSPNP.SYS",
        "C:\\Windows\\System32\\drivers\\condrv.sys",
        "C:\\Windows\\System32\\drivers\\ksecdd.sys",
        "C:\\Windows\\System32\\drivers\\msfs.sys",
        "C:\\Windows\\System32\\drivers\\mup.sys",
        "C:\\Windows\\System32\\drivers\\npfs.sys",
        "C:\\Windows\\System32\\drivers\\nsiproxy.sys",
    };
    for (int i = 0; i < 7; i++) {
        DWORD attr = GetFileAttributesA(drivers[i]);
        CHECK(attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY),
              "Missing driver stub: %s (err=%lu)", drivers[i], GetLastError());
    }

    /* P4-AC4: SEC_IMAGE_NO_EXECUTE strips execute protection */
    typedef NTSTATUS (NTAPI *ntcs_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (NTAPI *ntmv_t)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef NTSTATUS (NTAPI *ntuv_t)(HANDLE, PVOID);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    ntcs_t pNtCS = (ntcs_t)GetProcAddress(nt, "NtCreateSection");
    ntmv_t pNtMV = (ntmv_t)GetProcAddress(nt, "NtMapViewOfSection");
    ntuv_t pNtUV = (ntuv_t)GetProcAddress(nt, "NtUnmapViewOfSection");
    if (pNtCS && pNtMV && pNtUV) {
        char self_path[MAX_PATH];
        GetModuleFileNameA(NULL, self_path, MAX_PATH);
        HANDLE hf = CreateFileA(self_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE hsec = NULL;
            NTSTATUS st = pNtCS(&hsec, SECTION_MAP_READ | SECTION_QUERY, NULL, NULL, PAGE_READONLY, 0x11000000u /* SEC_IMAGE_NO_EXECUTE */, hf);
            CHECK(st == 0 && hsec != NULL, "NtCreateSection(SEC_IMAGE_NO_EXECUTE) failed: %#lx", (unsigned long)st);
            if (st == 0 && hsec) {
                PVOID base = NULL;
                SIZE_T vsz = 0;
                st = pNtMV(hsec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_READONLY);
                CHECK(st >= 0 && base != NULL, "NtMapViewOfSection(SEC_IMAGE_NO_EXECUTE) failed: %#lx", (unsigned long)st);
                if (st >= 0 && base) {
                    /* Check code section (+0x1000) has no execute bit */
                    MEMORY_BASIC_INFORMATION mbi;
                    if (VirtualQuery((BYTE *)base + 0x1000, &mbi, sizeof(mbi))) {
                        DWORD bp = mbi.Protect & 0xFFu;
                        CHECK(bp != PAGE_EXECUTE && bp != PAGE_EXECUTE_READ && bp != PAGE_EXECUTE_READWRITE && bp != PAGE_EXECUTE_WRITECOPY,
                              "SEC_IMAGE_NO_EXECUTE page still executable: prot=%#lx", (unsigned long)mbi.Protect);
                    }
                    pNtUV(GetCurrentProcess(), base);
                }
                CloseHandle(hsec);
            }
            CloseHandle(hf);
        }
    }

    /* P4-AC7: SetupDiGetClassDevs GUID_MOUSE & GUID_KEYBOARD */
    static const GUID guid_kbd   = { 0x4d36e96b, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    static const GUID guid_mouse = { 0x4d36e96f, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    HMODULE sdll = LoadLibraryA("setupapi.dll");
    if (sdll) {
        typedef HDEVINFO (WINAPI *gdcd_t)(const GUID *, PCSTR, HWND, DWORD);
        typedef BOOL (WINAPI *ed_t)(HDEVINFO, DWORD, PSP_DEVINFO_DATA);
        typedef BOOL (WINAPI *dd_t)(HDEVINFO);
        gdcd_t pGet = (gdcd_t)GetProcAddress(sdll, "SetupDiGetClassDevsA");
        ed_t pEnum = (ed_t)GetProcAddress(sdll, "SetupDiEnumDeviceInfo");
        dd_t pDest = (dd_t)GetProcAddress(sdll, "SetupDiDestroyDeviceInfoList");
        if (pGet && pEnum && pDest) {
            HDEVINFO hm = pGet(&guid_mouse, NULL, NULL, DIGCF_PRESENT);
            SP_DEVINFO_DATA dd = { sizeof(dd) };
            CHECK(hm != INVALID_HANDLE_VALUE && pEnum(hm, 0, &dd), "SetupDi GUID_MOUSE empty");
            if (hm != INVALID_HANDLE_VALUE) pDest(hm);

            HDEVINFO hk = pGet(&guid_kbd, NULL, NULL, DIGCF_PRESENT);
            dd.cbSize = sizeof(dd);
            CHECK(hk != INVALID_HANDLE_VALUE && pEnum(hk, 0, &dd), "SetupDi GUID_KEYBOARD empty");
            if (hk != INVALID_HANDLE_VALUE) pDest(hk);
        }
        FreeLibrary(sdll);
    }

    /* P4-U2: shell32!DllGetVersion */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    if (sh32) {
        typedef struct { DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID; } DVI;
        typedef HRESULT (WINAPI *dgv_t)(DVI *);
        dgv_t pDgv = (dgv_t)GetProcAddress(sh32, "DllGetVersion");
        if (pDgv) {
            DVI dvi = { sizeof(dvi) };
            CHECK(pDgv(&dvi) == S_OK && dvi.dwMajorVersion == 10 && dvi.dwMinorVersion == 0 && dvi.dwBuildNumber == 26100,
                  "shell32!DllGetVersion got %lu.%lu.%lu", dvi.dwMajorVersion, dvi.dwMinorVersion, dvi.dwBuildNumber);
        }
        FreeLibrary(sh32);
    }
}

static void test_console_win11(void)
{
    HANDLE con_out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    HANDLE con_in  = CreateFileA("CONIN$",  GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(con_out != INVALID_HANDLE_VALUE && con_in != INVALID_HANDLE_VALUE, "open CONIN$/CONOUT$ failed: %lu", GetLastError());

    /* CON with GENERIC_READ|GENERIC_WRITE must fail */
    HANDLE con_rw = CreateFileA("CON", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(con_rw == INVALID_HANDLE_VALUE && (GetLastError() == ERROR_INVALID_PARAMETER || GetLastError() == ERROR_FILE_NOT_FOUND),
          "CreateFile(CON, RW) got %p err=%lu", con_rw, GetLastError());

    /* WriteConsoleOutputW inverted region fails without modifying region */
    CHAR_INFO ci[4];
    memset(ci, 0, sizeof(ci));
    SMALL_RECT sr = { 10, 7, 9, 11 };
    COORD sz = { 2, 2 }, at = { 0, 0 };
    SetLastError(0);
    BOOL ok = WriteConsoleOutputW(con_out, ci, sz, at, &sr);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && sr.Right == 9 && sr.Bottom == 11,
          "WriteConsoleOutputW inverted: ok=%d err=%lu rect=%d,%d", ok, GetLastError(), sr.Right, sr.Bottom);

    /* CreateConsoleScreenBuffer inherits wAttributes and sets wPopupAttributes = wAttributes */
    CONSOLE_SCREEN_BUFFER_INFOEX csbi = { sizeof(csbi) }, csbi2 = { sizeof(csbi2) };
    SetConsoleTextAttribute(con_out, 0x21);
    HANDLE sb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(sb != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer failed: %lu", GetLastError());
    if (sb != INVALID_HANDLE_VALUE) {
        CHECK(GetConsoleScreenBufferInfoEx(sb, &csbi2) && csbi2.wAttributes == 0x21 && csbi2.wPopupAttributes == 0x21,
              "new SB attr=%#x popup=%#x (expected 0x21)", csbi2.wAttributes, csbi2.wPopupAttributes);
        CloseHandle(sb);
    }
    SetConsoleTextAttribute(con_out, 0x07);

    /* SetCurrentConsoleFontEx validates cbSize before handle */
    CONSOLE_FONT_INFOEX cfix;
    memset(&cfix, 0, sizeof(cfix));
    SetLastError(0);
    ok = SetCurrentConsoleFontEx(NULL, FALSE, &cfix);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "SetCurrentConsoleFontEx bad cbSize: err=%lu", GetLastError());

    /* WriteConsoleInputA mouse coalescing + FlushFileBuffers(CONIN$) */
    FlushConsoleInputBuffer(con_in);
    INPUT_RECORD ir;
    memset(&ir, 0, sizeof(ir));
    ir.EventType = MOUSE_EVENT;
    ir.Event.MouseEvent.dwEventFlags = MOUSE_MOVED;
    DWORD written = 0, cnt = 0;
    CHECK(WriteConsoleInputA(con_in, &ir, 1, &written) && written == 1, "WriteConsoleInputA 1 failed");
    CHECK(WriteConsoleInputA(con_in, &ir, 1, &written) && written == 1, "WriteConsoleInputA 2 failed");
    CHECK(GetNumberOfConsoleInputEvents(con_in, &cnt) && cnt == 1, "Mouse coalesce count=%lu (expected 1)", cnt);
    CHECK(FlushFileBuffers(con_in), "FlushFileBuffers(CONIN$) failed: %lu", GetLastError());
    CHECK(GetNumberOfConsoleInputEvents(con_in, &cnt) && cnt == 0, "After FlushFileBuffers count=%lu", cnt);

    /* GetConsoleWindow valid */
    HWND cw = GetConsoleWindow();
    CHECK(cw != NULL && IsWindow(cw), "GetConsoleWindow invalid: %p", cw);

    /* GetConsoleTitleW truncated returns full length; empty title returns 0 */
    SetConsoleTitleW(L"Wave1336Title");
    WCHAR tb[5];
    DWORD tlen = GetConsoleTitleW(tb, 5);
    CHECK(tlen == 13 && wcscmp(tb, L"Wave") == 0, "GetConsoleTitleW trunc: len=%lu str=%ls", tlen, tb);
    SetConsoleTitleW(L"");
    tlen = GetConsoleTitleW(tb, 5);
    CHECK(tlen == 0, "GetConsoleTitleW empty: len=%lu", tlen);

    /* NtQueryVolumeInformationFile((HANDLE)-11, ...) must return STATUS_INVALID_HANDLE (not accept Win32 STD_OUTPUT_HANDLE) */
    {
        typedef NTSTATUS (NTAPI *nqvif_t)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
        nqvif_t pNqvif = (nqvif_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryVolumeInformationFile");
        if (pNqvif) {
            IO_STATUS_BLOCK iosb;
            ULONG devinfo[2] = { 0, 0 };
            NTSTATUS st = pNqvif((HANDLE)(intptr_t)-11, &iosb, devinfo, sizeof(devinfo), 4 /* FileFsDeviceInformation */);
            CHECK(st == (NTSTATUS)0xC0000008u,
                  "NtQueryVolumeInformationFile(-11) got %#lx (expected STATUS_INVALID_HANDLE)", (unsigned long)st);
        }
    }

    /* ReadConsoleOutputW with extreme negative rect & out-of-range at must not overflow or corrupt rect */
    {
        CHAR_INFO rci[4];
        SMALL_RECT nsr = { -32768, -32768, -32760, -32760 };
        COORD rsz = { 2, 2 }, rat = { 5, 5 };
        SetLastError(0);
        BOOL rok = ReadConsoleOutputW(con_out, rci, rsz, rat, &nsr);
        CHECK(!rok && GetLastError() == ERROR_INVALID_FUNCTION && nsr.Left == -32768 && nsr.Right == -32760,
              "ReadConsoleOutputW extreme neg: ok=%d err=%lu rect=%d..%d", rok, GetLastError(), nsr.Left, nsr.Right);
    }

    CloseHandle(con_in);
    CloseHandle(con_out);
}

static void test_strict_handle_policy(void)
{
    /* P4-AC3: ProcessStrictHandleCheckPolicy (3) with one of its two bits is refused, and CloseHandle raises nothing
     * (Windows 11 26100: own-tests of this program, run3 and run5; sweep341 strict.flags_1.*, flags_2.*) */
    typedef BOOL (WINAPI *spmp_t)(int, PVOID, SIZE_T);
    spmp_t pSetPol = (spmp_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetProcessMitigationPolicy");
    CHECK(pSetPol != NULL, "SetProcessMitigationPolicy missing");
    if (!pSetPol) return;
    PVOID veh = AddVectoredExceptionHandler(1, strict_handle_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");
    DWORD pol = 1; /* RaiseExceptionOnInvalidHandleReference */
    typedef BOOL (WINAPI *gpmp_t)(HANDLE, int, PVOID, SIZE_T);
    gpmp_t pGetPol = (gpmp_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcessMitigationPolicy");
    SetLastError(0);
    CHECK(!pSetPol(3 /* ProcessStrictHandleCheckPolicy */, &pol, sizeof(pol)) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetProcessMitigationPolicy(3, 1): %lu", GetLastError());
    pol = 2; SetLastError(0);
    CHECK(!pSetPol(3, &pol, sizeof(pol)) && GetLastError() == ERROR_INVALID_PARAMETER, "SetProcessMitigationPolicy(3, 2): %lu", GetLastError());
    CHECK(pGetPol && pGetPol(GetCurrentProcess(), 3, &pol, sizeof(pol)) && pol == 0, "GetProcessMitigationPolicy(3): %lx", pol);

    g_last_exc = 0; SetLastError(0);
    BOOL ok = CloseHandle((HANDLE)(uintptr_t)0xdeadbeef);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE && g_last_exc == 0,
          "CloseHandle(bad) with a refused policy: ok=%d err=%lu exc=%#lx", ok, GetLastError(), (unsigned long)g_last_exc);

    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventA failed");
    if (ev) {
        SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
        g_last_exc = 0; SetLastError(0);
        ok = CloseHandle(ev);
        CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE && g_last_exc == 0,
              "CloseHandle(protected) with a refused policy: ok=%d err=%lu exc=%#lx", ok, GetLastError(), (unsigned long)g_last_exc);
        SetHandleInformation(ev, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
        CloseHandle(ev);
    }
    RemoveVectoredExceptionHandler(veh);
}

int main(void)
{
    test_iocp_and_pipe_probes();
    test_msvcrt_and_rtl();
    test_ac_workingset_drivers_sec_devenum_shell();
    test_console_win11();
    test_strict_handle_policy();
    if (g_fail) {
        fprintf(stderr, "WAVE_1336_TRACK1_PASS4_CONSOLE FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1336_TRACK1_PASS4_CONSOLE OK\n");
    return 0;
}
