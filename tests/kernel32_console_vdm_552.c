/*
 * Topic 552 (Wave K32-3) regression test: final 71 kernel32-only exports
 * (Console Internals 24, VDM/WOW16/SessionPath 12, Base* / AppCompat /
 * Elevation / WER / LS-SL Callbacks 35).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "abi32.h"

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: " #c " ", __LINE__); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

#define LAST_ERR_SENTINEL 0x13572468u

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((LONG)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION   ((LONG)0xC0000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER  ((LONG)0xC000000DL)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED      ((LONG)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((LONG)0xC0000034L)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND          ((LONG)0xC0000225L)
#endif

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TEST_UNICODE_STRING;

typedef struct {
    UINT  cbSize;
    UINT  HistoryBufferSize;
    UINT  NumberOfHistoryBuffers;
    DWORD dwFlags;
} TEST_CONSOLE_HISTORY_INFO;

static int in_module_image(HMODULE mod, FARPROC p)
{
    if (!mod || !p) return 0;
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    uintptr_t lo = (uintptr_t)b;
    uintptr_t hi = lo + nt->OptionalHeader.SizeOfImage;
    uintptr_t a = (uintptr_t)p;
    return a >= lo && a < hi;
}

static void *bad_ptr(void)
{
    return (void *)(uintptr_t)0x1000u;
}

/* All 71 exact K32-3 exports */
static const char *const kAll71Exports[] = {
    /* Console Internals (24) */
    "ConsoleMenuControl",
    "ConsoleSubst",
    "GetConsoleCharType",
    "GetConsoleCursorMode",
    "GetConsoleHardwareState",
    "GetConsoleHistoryInfo",
    "InvalidateConsoleDIBits",
    "RegisterConsoleIME",
    "RegisterConsoleOS2",
    "RegisterConsoleVDM",
    "SetConsoleCommandHistoryMode",
    "SetConsoleCursor",
    "SetConsoleCursorMode",
    "SetConsoleHardwareState",
    "SetConsoleHistoryInfo",
    "SetConsoleLocalEUDC",
    "SetConsoleMaximumWindowSize",
    "SetConsoleMenuClose",
    "SetConsoleNumberOfCommandsA",
    "SetConsoleNumberOfCommandsW",
    "SetConsoleOS2OemFormat",
    "SetConsolePalette",
    "ShowConsoleCursor",
    "UnregisterConsoleIME",
    /* VDM / WOW16 / Session Path (12) */
    "DosPathToSessionPathA",
    "DosPathToSessionPathW",
    "ExitVDM",
    "GetNextVDMCommand",
    "GetVDMCurrentDirectories",
    "RegisterWowBaseHandlers",
    "RegisterWowExec",
    "SetVDMCurrentDirectories",
    "VDMConsoleOperation",
    "VDMOperationStarted",
    "WriteConsoleInputVDMA",
    "WriteConsoleInputVDMW",
    /* Base* / Basep* / AppCompat / Elevation / WER / LS-SL Callbacks (35) */
    "AllocLSCallback",
    "BaseAttachCompleteThunk",
    "BaseCheckRunApp",
    "BaseCleanupAppcompatCache",
    "BaseFormatTimeOut",
    "BaseGenerateAppCompatData",
    "BaseInitAppcompatCache",
    "BaseProcessInitPostImport",
    "BaseQueryModuleData",
    "BaseSetLastNTError",
    "BaseVerifyUnicodeString",
    "Basep8BitStringToDynamicUnicodeString",
    "BasepAllocateActivationContextActivationBlock",
    "BasepAnsiStringToDynamicUnicodeString",
    "BasepCheckAppCompat",
    "BasepCheckBadapp",
    "BasepCheckWinSaferRestrictions",
    "BasepFreeActivationContextActivationBlock",
    "BasepFreeAppCompatData",
    "BasepMapModuleHandle",
    "CheckElevation",
    "CheckElevationEnabled",
    "CheckForReadOnlyResource",
    "FreeLSCallback",
    "GetLSCallbackTarget",
    "GetLSCallbackTemplate",
    "GetSLCallbackTarget",
    "GetSLCallbackTemplate",
    "IsLSCallback",
    "IsSLCallback",
    "RegisterSysMsgHandler",
    "WerpCleanupMessageMapping",
    "WerpInitiateRemoteRecovery",
    "WerpNotifyLoadStringResourceEx",
    "WerpStringLookup",
};

/* Function pointer typedefs */
typedef HANDLE   (WINAPI *PFN_ConsoleMenuControl)(HANDLE, DWORD, DWORD);
typedef BOOL     (WINAPI *PFN_ConsoleSubst)(DWORD, DWORD, DWORD);
typedef BOOL     (WINAPI *PFN_GetConsoleCharType)(HANDLE, COORD, DWORD *);
typedef BOOL     (WINAPI *PFN_GetConsoleCursorMode)(HANDLE, BOOL *, BOOL *);
typedef BOOL     (WINAPI *PFN_GetConsoleHardwareState)(HANDLE, DWORD *, DWORD *);
typedef BOOL     (WINAPI *PFN_GetConsoleHistoryInfo)(TEST_CONSOLE_HISTORY_INFO *);
typedef BOOL     (WINAPI *PFN_InvalidateConsoleDIBits)(HANDLE, const SMALL_RECT *);
typedef BOOL     (WINAPI *PFN_RegisterConsoleIME)(HWND, DWORD *);
typedef BOOL     (WINAPI *PFN_RegisterConsoleOS2)(BOOL);
typedef BOOL     (WINAPI *PFN_RegisterConsoleVDM)(DWORD, HANDLE, HANDLE, HANDLE, DWORD, DWORD *, void **, void *, DWORD, COORD, void **);
typedef BOOL     (WINAPI *PFN_SetConsoleCommandHistoryMode)(DWORD);
typedef BOOL     (WINAPI *PFN_SetConsoleCursor)(HANDLE, HANDLE);
typedef BOOL     (WINAPI *PFN_SetConsoleCursorMode)(HANDLE, BOOL, BOOL);
typedef BOOL     (WINAPI *PFN_SetConsoleHardwareState)(HANDLE, DWORD, DWORD);
typedef BOOL     (WINAPI *PFN_SetConsoleHistoryInfo)(const TEST_CONSOLE_HISTORY_INFO *);
typedef BOOL     (WINAPI *PFN_SetConsoleLocalEUDC)(HANDLE, WORD, COORD, const char *);
typedef BOOL     (WINAPI *PFN_SetConsoleMaximumWindowSize)(HANDLE, COORD);
typedef BOOL     (WINAPI *PFN_SetConsoleMenuClose)(BOOL);
typedef BOOL     (WINAPI *PFN_SetConsoleNumberOfCommandsA)(DWORD, LPCSTR);
typedef BOOL     (WINAPI *PFN_SetConsoleNumberOfCommandsW)(DWORD, LPCWSTR);
typedef BOOL     (WINAPI *PFN_SetConsoleOS2OemFormat)(BOOL);
typedef BOOL     (WINAPI *PFN_SetConsolePalette)(HANDLE, HANDLE, UINT);
typedef int      (WINAPI *PFN_ShowConsoleCursor)(HANDLE, BOOL);
typedef BOOL     (WINAPI *PFN_UnregisterConsoleIME)(void);

typedef BOOL     (WINAPI *PFN_DosPathToSessionPathA)(DWORD, LPCSTR, LPSTR *);
typedef BOOL     (WINAPI *PFN_DosPathToSessionPathW)(DWORD, LPCWSTR, LPWSTR *);
typedef BOOL     (WINAPI *PFN_ExitVDM)(BOOL, ULONG);
typedef BOOL     (WINAPI *PFN_GetNextVDMCommand)(void *);
typedef DWORD    (WINAPI *PFN_GetVDMCurrentDirectories)(DWORD, LPSTR);
typedef void     (WINAPI *PFN_RegisterWowBaseHandlers)(void *);
typedef BOOL     (WINAPI *PFN_RegisterWowExec)(HANDLE);
typedef BOOL     (WINAPI *PFN_SetVDMCurrentDirectories)(DWORD, LPCSTR);
typedef BOOL     (WINAPI *PFN_VDMConsoleOperation)(DWORD, void *);
typedef BOOL     (WINAPI *PFN_VDMOperationStarted)(BOOL);
typedef BOOL     (WINAPI *PFN_WriteConsoleInputVDMA)(HANDLE, const void *, DWORD, DWORD *);
typedef BOOL     (WINAPI *PFN_WriteConsoleInputVDMW)(HANDLE, const void *, DWORD, DWORD *);

typedef void *   (WINAPI *PFN_AllocLSCallback)(void *, void *);
typedef void     (WINAPI *PFN_BaseAttachCompleteThunk)(void);
typedef BOOL     (WINAPI *PFN_BaseCheckRunApp)(HANDLE, LPCWSTR, void *, USHORT, ULONG *, void **, ULONG *, void **, ULONG *, ULONG *, ULONG *, ULONG *, ULONG *);
typedef LONG     (WINAPI *PFN_BaseCleanupAppcompatCache)(void);
typedef LARGE_INTEGER *(WINAPI *PFN_BaseFormatTimeOut)(LARGE_INTEGER *, DWORD);
typedef BOOL     (WINAPI *PFN_BaseGenerateAppCompatData)(LPCWSTR, LPCWSTR, void *, ULONG *, void *, ULONG *);
typedef BOOL     (WINAPI *PFN_BaseInitAppcompatCache)(void);
typedef LONG     (WINAPI *PFN_BaseProcessInitPostImport)(void);
typedef LONG     (WINAPI *PFN_BaseQueryModuleData)(LPCSTR, LPCSTR, void *, void *, ULONG *, void *, void *);
typedef DWORD    (WINAPI *PFN_BaseSetLastNTError)(LONG);
typedef BOOL     (WINAPI *PFN_BaseVerifyUnicodeString)(const TEST_UNICODE_STRING *);
typedef BOOL     (WINAPI *PFN_Basep8BitToDynU)(TEST_UNICODE_STRING *, LPCSTR);
typedef LONG     (WINAPI *PFN_BasepAllocActCtxBlk)(DWORD, void *, void *, void **);
typedef BOOL     (WINAPI *PFN_BasepAnsiToDynU)(TEST_UNICODE_STRING *, LPCSTR);
typedef LONG     (WINAPI *PFN_BasepCheckAppCompat)(HANDLE, LPCWSTR, void *, void **);
typedef LONG     (WINAPI *PFN_BasepCheckBadapp)(HANDLE, LPCWSTR, void *, USHORT, void **, ULONG *, void **, ULONG *, ULONG *, ULONG *, ULONG *, ULONG *, ULONG *, ULONG *);
typedef LONG     (WINAPI *PFN_BasepCheckWinSafer)(HANDLE, LPCWSTR, HANDLE, void *, void *, void *, void *);
typedef void     (WINAPI *PFN_BasepFreeActCtxBlk)(void *);
typedef BOOL     (WINAPI *PFN_BasepFreeAppCompatData)(void *, void *, void *);
typedef HMODULE  (WINAPI *PFN_BasepMapModuleHandle)(HMODULE, BOOL);
typedef DWORD    (WINAPI *PFN_CheckElevation)(LPCWSTR, DWORD *, HANDLE, DWORD *, DWORD *);
typedef DWORD    (WINAPI *PFN_CheckElevationEnabled)(BOOL *);
typedef LONG     (WINAPI *PFN_CheckForReadOnlyResource)(void *, void *);
typedef void     (WINAPI *PFN_FreeLSCallback)(void *);
typedef void *   (WINAPI *PFN_GetLSCallbackTarget)(void *);
typedef void *   (WINAPI *PFN_GetLSCallbackTemplate)(void *);
typedef void *   (WINAPI *PFN_GetSLCallbackTarget)(DWORD);
typedef void *   (WINAPI *PFN_GetSLCallbackTemplate)(DWORD);
typedef BOOL     (WINAPI *PFN_IsLSCallback)(void *);
typedef BOOL     (WINAPI *PFN_IsSLCallback)(DWORD);
typedef BOOL     (WINAPI *PFN_RegisterSysMsgHandler)(DWORD, void *);
typedef void     (WINAPI *PFN_WerpCleanupMessageMapping)(void);
typedef HRESULT  (WINAPI *PFN_WerpInitiateRemoteRecovery)(HANDLE);
typedef HRESULT  (WINAPI *PFN_WerpNotifyLoadStringResourceEx)(HMODULE, LPCWSTR, HANDLE, DWORD, void *);
typedef HRESULT  (WINAPI *PFN_WerpStringLookup)(void *, void *);

typedef DWORD    (WINAPI *PFN_AllocSLCallback)(void *, void *);
typedef void     (WINAPI *PFN_FreeSLCallback)(DWORD);
typedef void     (WINAPI *PFN_RtlFreeUnicodeString)(TEST_UNICODE_STRING *);

static int in_pe_eat(HMODULE mod, const char *name)
{
    if (!mod || !name) return 0;
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(b + rva);
    const DWORD *names = (const DWORD *)(b + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *s = (const char *)(b + names[i]);
        if (strcmp(s, name) == 0) return 1;
    }
    return 0;
}

static void test_resolution(HMODULE k32)
{
    size_t count = sizeof(kAll71Exports) / sizeof(kAll71Exports[0]);
    CHECK(count == 71, "count=%u", (unsigned)count);
    for (size_t i = 0; i < count; i++) {
        FARPROC p = GetProcAddress(k32, kAll71Exports[i]);
        CHECK(p != NULL, "missing on kernel32: %s", kAll71Exports[i]);
        CHECK(in_module_image(k32, p), "not in kernel32 image: %s", kAll71Exports[i]);
        CHECK(in_pe_eat(k32, kAll71Exports[i]), "not in kernel32 EAT: %s", kAll71Exports[i]);
    }
}

static void test_console_internals(HMODULE k32)
{
    PFN_ConsoleMenuControl          pMenuCtrl   = (PFN_ConsoleMenuControl)GetProcAddress(k32, "ConsoleMenuControl");
    PFN_ConsoleSubst                pSubst      = (PFN_ConsoleSubst)GetProcAddress(k32, "ConsoleSubst");
    PFN_GetConsoleCharType          pCharType   = (PFN_GetConsoleCharType)GetProcAddress(k32, "GetConsoleCharType");
    PFN_GetConsoleCursorMode        pGetCurMode = (PFN_GetConsoleCursorMode)GetProcAddress(k32, "GetConsoleCursorMode");
    PFN_SetConsoleCursorMode        pSetCurMode = (PFN_SetConsoleCursorMode)GetProcAddress(k32, "SetConsoleCursorMode");
    PFN_GetConsoleHardwareState     pGetHw      = (PFN_GetConsoleHardwareState)GetProcAddress(k32, "GetConsoleHardwareState");
    PFN_SetConsoleHardwareState     pSetHw      = (PFN_SetConsoleHardwareState)GetProcAddress(k32, "SetConsoleHardwareState");
    PFN_GetConsoleHistoryInfo       pGetHist    = (PFN_GetConsoleHistoryInfo)GetProcAddress(k32, "GetConsoleHistoryInfo");
    PFN_SetConsoleHistoryInfo       pSetHist    = (PFN_SetConsoleHistoryInfo)GetProcAddress(k32, "SetConsoleHistoryInfo");
    PFN_InvalidateConsoleDIBits     pInvDI      = (PFN_InvalidateConsoleDIBits)GetProcAddress(k32, "InvalidateConsoleDIBits");
    PFN_RegisterConsoleIME          pRegIME     = (PFN_RegisterConsoleIME)GetProcAddress(k32, "RegisterConsoleIME");
    PFN_UnregisterConsoleIME        pUnregIME   = (PFN_UnregisterConsoleIME)GetProcAddress(k32, "UnregisterConsoleIME");
    PFN_RegisterConsoleOS2          pRegOS2     = (PFN_RegisterConsoleOS2)GetProcAddress(k32, "RegisterConsoleOS2");
    PFN_RegisterConsoleVDM          pRegVDM     = (PFN_RegisterConsoleVDM)GetProcAddress(k32, "RegisterConsoleVDM");
    PFN_SetConsoleCommandHistoryMode pSetHistMode = (PFN_SetConsoleCommandHistoryMode)GetProcAddress(k32, "SetConsoleCommandHistoryMode");
    PFN_SetConsoleCursor            pSetCursor  = (PFN_SetConsoleCursor)GetProcAddress(k32, "SetConsoleCursor");
    PFN_SetConsoleLocalEUDC         pSetEUDC    = (PFN_SetConsoleLocalEUDC)GetProcAddress(k32, "SetConsoleLocalEUDC");
    PFN_SetConsoleMaximumWindowSize pSetMaxWin  = (PFN_SetConsoleMaximumWindowSize)GetProcAddress(k32, "SetConsoleMaximumWindowSize");
    PFN_SetConsoleMenuClose         pSetMenuCls = (PFN_SetConsoleMenuClose)GetProcAddress(k32, "SetConsoleMenuClose");
    PFN_SetConsoleNumberOfCommandsA pSetNumA    = (PFN_SetConsoleNumberOfCommandsA)GetProcAddress(k32, "SetConsoleNumberOfCommandsA");
    PFN_SetConsoleNumberOfCommandsW pSetNumW    = (PFN_SetConsoleNumberOfCommandsW)GetProcAddress(k32, "SetConsoleNumberOfCommandsW");
    PFN_SetConsoleOS2OemFormat      pSetOS2Oem  = (PFN_SetConsoleOS2OemFormat)GetProcAddress(k32, "SetConsoleOS2OemFormat");
    PFN_SetConsolePalette           pSetPal     = (PFN_SetConsolePalette)GetProcAddress(k32, "SetConsolePalette");
    PFN_ShowConsoleCursor           pShowCur    = (PFN_ShowConsoleCursor)GetProcAddress(k32, "ShowConsoleCursor");

    HANDLE badH = (HANDLE)(uintptr_t)0xdead0u;
    HANDLE hBuf = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(hBuf != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer failed err=%lu", (unsigned long)GetLastError());

    /* ConsoleMenuControl */
    SetLastError(0);
    CHECK(pMenuCtrl(badH, 100, 200) == NULL && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(pMenuCtrl(hBuf, 200, 100) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pMenuCtrl(hBuf, 100, 200) != NULL);

    /* ConsoleSubst */
    SetLastError(0);
    CHECK(!pSubst(0, 0, 0) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED);

    /* GetConsoleCharType */
    DWORD nwritten = 0;
    COORD c0 = { 0, 0 }, c1 = { 1, 0 }, cneg = { -1, 0 };
    WCHAR sample[2] = { L'A', 0x4E2D };
    CHECK(WriteConsoleOutputCharacterW(hBuf, sample, 2, c0, &nwritten) && nwritten == 2);
    DWORD ctype = 99;
    CHECK(pCharType(hBuf, c0, &ctype) && ctype == 0);
    CHECK(pCharType(hBuf, c1, &ctype) && ctype == 2);
    SetLastError(0);
    CHECK(!pCharType(badH, c0, &ctype) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pCharType(hBuf, cneg, &ctype) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pCharType(hBuf, c0, (DWORD *)bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    /* Get/SetConsoleCursorMode */
    BOOL blink = FALSE, db = TRUE;
    CHECK(pGetCurMode(hBuf, &blink, &db) && blink == TRUE && db == FALSE);
    CHECK(pSetCurMode(hBuf, FALSE, TRUE));
    CHECK(pGetCurMode(hBuf, &blink, &db) && blink == FALSE && db == TRUE);
    SetLastError(0);
    CHECK(!pGetCurMode(badH, &blink, &db) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pGetCurMode(hBuf, NULL, &db) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pGetCurMode(hBuf, (BOOL *)bad_ptr(), &db) && GetLastError() == ERROR_NOACCESS);

    /* Get/SetConsoleHardwareState */
    DWORD res = 99, font = 99;
    CHECK(pGetHw(hBuf, &res, &font) && res == 0 && font == 0);
    CHECK(pSetHw(hBuf, 0x00190050u, 3u));
    CHECK(pGetHw(hBuf, &res, &font) && res == 0x00190050u && font == 3u);
    SetLastError(0);
    CHECK(!pSetHw(badH, 1, 1) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pGetHw(hBuf, &res, (DWORD *)bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    /* Get/SetConsoleHistoryInfo */
    TEST_CONSOLE_HISTORY_INFO hi = { sizeof(hi), 0, 0, 0 };
    CHECK(pGetHist(&hi) && hi.HistoryBufferSize == 50 && hi.NumberOfHistoryBuffers == 4 && hi.dwFlags == 0);
    hi.HistoryBufferSize = 128;
    hi.NumberOfHistoryBuffers = 8;
    hi.dwFlags = 1;
    CHECK(pSetHist(&hi));
    memset(&hi, 0, sizeof(hi));
    hi.cbSize = sizeof(hi);
    CHECK(pGetHist(&hi) && hi.HistoryBufferSize == 128 && hi.NumberOfHistoryBuffers == 8 && hi.dwFlags == 1);
    hi.cbSize = 8;
    SetLastError(0);
    CHECK(!pGetHist(&hi) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pSetHist(&hi) && GetLastError() == ERROR_INVALID_PARAMETER);
    hi.cbSize = sizeof(hi);
    hi.dwFlags = 0x2u;
    SetLastError(0);
    CHECK(!pSetHist(&hi) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pGetHist((TEST_CONSOLE_HISTORY_INFO *)bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    /* InvalidateConsoleDIBits */
    SMALL_RECT sr = { 0, 0, 10, 5 };
    SMALL_RECT sr_bad = { 10, 0, 5, 5 };
    CHECK(pInvDI(hBuf, &sr));
    SetLastError(0);
    CHECK(!pInvDI(hBuf, &sr_bad) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pInvDI(badH, &sr) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pInvDI(hBuf, (const SMALL_RECT *)bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    /* RegisterConsoleIME / UnregisterConsoleIME */
    DWORD ime_tid = 0;
    SetLastError(0);
    CHECK(!pUnregIME() && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    CHECK(!pRegIME(NULL, &ime_tid) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pRegIME((HWND)(uintptr_t)0x1234u, &ime_tid) && ime_tid == GetCurrentThreadId());
    SetLastError(0);
    CHECK(!pRegIME((HWND)(uintptr_t)0x5678u, &ime_tid) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(pUnregIME());
    CHECK(pRegIME((HWND)(uintptr_t)0x5678u, NULL));
    CHECK(pUnregIME());

    /* RegisterConsoleOS2 / SetConsoleOS2OemFormat / SetConsoleMenuClose / SetConsoleCommandHistoryMode */
    CHECK(pRegOS2(TRUE) && pRegOS2(FALSE));
    CHECK(pSetOS2Oem(TRUE) && pSetOS2Oem(FALSE));
    CHECK(pSetMenuCls(FALSE) && pSetMenuCls(TRUE));
    CHECK(pSetHistMode(1) && pSetHistMode(0));
    SetLastError(0);
    CHECK(!pSetHistMode(2) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* RegisterConsoleVDM */
    DWORD vlen = 77;
    void *vstate = (void *)(uintptr_t)1;
    void *vbuf = (void *)(uintptr_t)2;
    COORD csz = { 80, 25 };
    CHECK(pRegVDM(0, NULL, NULL, NULL, 0, &vlen, &vstate, NULL, 0, csz, &vbuf));
    CHECK(vlen == 0 && vstate == NULL && vbuf == NULL);
    SetLastError(0);
    CHECK(!pRegVDM(1, NULL, NULL, NULL, 0, &vlen, &vstate, NULL, 0, csz, &vbuf) && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0);
    CHECK(!pRegVDM(0, NULL, NULL, NULL, 0, (DWORD *)bad_ptr(), NULL, NULL, 0, csz, NULL) && GetLastError() == ERROR_NOACCESS);

    /* SetConsoleCursor / SetConsoleLocalEUDC / SetConsoleMaximumWindowSize / SetConsolePalette */
    CHECK(pSetCursor(hBuf, (HANDLE)(uintptr_t)0x1111u));
    SetLastError(0);
    CHECK(!pSetCursor(badH, NULL) && GetLastError() == ERROR_INVALID_HANDLE);

    char glyph[16];
    memset(glyph, 0x55, sizeof(glyph));
    COORD fsz = { 8, 16 };
    CHECK(pSetEUDC(hBuf, 0xE000, fsz, glyph));
    SetLastError(0);
    CHECK(!pSetEUDC(hBuf, 0xE000, fsz, (const char *)bad_ptr()) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(!pSetEUDC(badH, 0xE000, fsz, glyph) && GetLastError() == ERROR_INVALID_HANDLE);

    COORD maxw = { 120, 40 }, badw = { 0, 25 };
    CHECK(pSetMaxWin(hBuf, maxw));
    SetLastError(0);
    CHECK(!pSetMaxWin(hBuf, badw) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pSetMaxWin(badH, maxw) && GetLastError() == ERROR_INVALID_HANDLE);

    CHECK(pSetNumW(64, L"cmd.exe"));
    CHECK(pSetNumA(32, "powershell.exe"));
    SetLastError(0);
    CHECK(!pSetNumW(10, L"") && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pSetNumA(10, (LPCSTR)bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    CHECK(pSetPal(hBuf, (HANDLE)(uintptr_t)0x2222u, 1));
    SetLastError(0);
    CHECK(!pSetPal(hBuf, NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pSetPal(hBuf, (HANDLE)(uintptr_t)0x2222u, 9) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pSetPal(badH, (HANDLE)(uintptr_t)0x2222u, 1) && GetLastError() == ERROR_INVALID_HANDLE);

    /* ShowConsoleCursor */
    int c_a = pShowCur(hBuf, TRUE);
    int c_b = pShowCur(hBuf, TRUE);
    int c_c = pShowCur(hBuf, FALSE);
    int c_d = pShowCur(hBuf, FALSE);
    CHECK(c_b == c_a + 1 && c_c == c_a && c_d == c_a - 1);
    SetLastError(0);
    CHECK(pShowCur(badH, TRUE) == -1 && GetLastError() == ERROR_INVALID_HANDLE);

    CloseHandle(hBuf);
}

static void test_vdm_and_session_path(HMODULE k32)
{
    PFN_DosPathToSessionPathW    pDosW      = (PFN_DosPathToSessionPathW)GetProcAddress(k32, "DosPathToSessionPathW");
    PFN_DosPathToSessionPathA    pDosA      = (PFN_DosPathToSessionPathA)GetProcAddress(k32, "DosPathToSessionPathA");
    PFN_ExitVDM                  pExitVDM   = (PFN_ExitVDM)GetProcAddress(k32, "ExitVDM");
    PFN_GetNextVDMCommand        pNextVDM   = (PFN_GetNextVDMCommand)GetProcAddress(k32, "GetNextVDMCommand");
    PFN_GetVDMCurrentDirectories pGetVdmDir = (PFN_GetVDMCurrentDirectories)GetProcAddress(k32, "GetVDMCurrentDirectories");
    PFN_SetVDMCurrentDirectories pSetVdmDir = (PFN_SetVDMCurrentDirectories)GetProcAddress(k32, "SetVDMCurrentDirectories");
    PFN_RegisterWowBaseHandlers  pRegWowH   = (PFN_RegisterWowBaseHandlers)GetProcAddress(k32, "RegisterWowBaseHandlers");
    PFN_RegisterWowExec          pRegWowE   = (PFN_RegisterWowExec)GetProcAddress(k32, "RegisterWowExec");
    PFN_VDMConsoleOperation      pVdmConOp  = (PFN_VDMConsoleOperation)GetProcAddress(k32, "VDMConsoleOperation");
    PFN_VDMOperationStarted      pVdmStart  = (PFN_VDMOperationStarted)GetProcAddress(k32, "VDMOperationStarted");
    PFN_WriteConsoleInputVDMA    pWciA      = (PFN_WriteConsoleInputVDMA)GetProcAddress(k32, "WriteConsoleInputVDMA");
    PFN_WriteConsoleInputVDMW    pWciW      = (PFN_WriteConsoleInputVDMW)GetProcAddress(k32, "WriteConsoleInputVDMW");

    /* DosPathToSessionPathW / A */
    LPWSTR outW = NULL;
    CHECK(pDosW(3, L"C:\\Temp\\file.txt", &outW) && outW != NULL);
    if (outW) {
        CHECK(wcscmp(outW, L"\\Sessions\\3\\DosDevices\\C:\\Temp\\file.txt") == 0);
        CHECK(LocalFree((HLOCAL)outW) == NULL);
    }
    outW = NULL;
    CHECK(pDosW(1, L"\\\\?\\D:\\Data", &outW) && outW != NULL);
    if (outW) {
        CHECK(wcscmp(outW, L"\\Sessions\\1\\DosDevices\\D:\\Data") == 0);
        CHECK(LocalFree((HLOCAL)outW) == NULL);
    }
    SetLastError(0);
    CHECK(!pDosW(1, NULL, &outW) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pDosW(1, L"C:\\x", (LPWSTR *)bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    LPSTR outA = NULL;
    CHECK(pDosA(2, "C:\\Work\\test.bin", &outA) && outA != NULL);
    if (outA) {
        CHECK(strcmp(outA, "\\Sessions\\2\\DosDevices\\C:\\Work\\test.bin") == 0);
        CHECK(LocalFree((HLOCAL)outA) == NULL);
    }
    SetLastError(0);
    CHECK(!pDosA(2, "", &outA) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pDosA(2, (LPCSTR)bad_ptr(), &outA) && GetLastError() == ERROR_NOACCESS);

    /* Set/GetVDMCurrentDirectories */
    const char vdirs[] = "C=C:\\Windows\0D=D:\\Data\0";
    CHECK(pSetVdmDir((DWORD)sizeof(vdirs), vdirs));
    DWORD need = pGetVdmDir(0, NULL);
    CHECK(need == (DWORD)sizeof(vdirs));
    char got_vdirs[64];
    memset(got_vdirs, 0xCC, sizeof(got_vdirs));
    DWORD copied = pGetVdmDir((DWORD)sizeof(got_vdirs), got_vdirs);
    CHECK(copied == (DWORD)sizeof(vdirs) && memcmp(got_vdirs, vdirs, sizeof(vdirs)) == 0);
    SetLastError(0);
    CHECK(!pSetVdmDir(10, (LPCSTR)bad_ptr()) && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(pGetVdmDir(10, (LPSTR)bad_ptr()) == 0 && GetLastError() == ERROR_NOACCESS);

    /* RegisterWowBaseHandlers preserves LastError */
    SetLastError(LAST_ERR_SENTINEL);
    pRegWowH((void *)(uintptr_t)0x12345u);
    CHECK(GetLastError() == LAST_ERR_SENTINEL);

    CHECK(pRegWowE(NULL));
    SetLastError(0);
    CHECK(!pRegWowE(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE);

    CHECK(pVdmStart(TRUE));
    CHECK(pExitVDM(TRUE, 1));

    DWORD vinfo[4] = { 0 };
    SetLastError(0);
    CHECK(!pNextVDM(vinfo) && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0);
    CHECK(!pNextVDM(NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pNextVDM(bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    BOOL iconic = TRUE;
    CHECK(pVdmConOp(2, &iconic) && iconic == FALSE);
    SetLastError(0);
    CHECK(!pVdmConOp(0, &iconic) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pVdmConOp(2, bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    /* WriteConsoleInputVDMA / W reject non-input handles */
    HANDLE hBuf = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    DWORD written = 0;
    INPUT_RECORD ir;
    memset(&ir, 0, sizeof(ir));
    SetLastError(0);
    CHECK(!pWciA(hBuf, &ir, 1, &written) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pWciW((HANDLE)(uintptr_t)0xdead0u, &ir, 1, &written) && GetLastError() == ERROR_INVALID_HANDLE);
    CloseHandle(hBuf);
}

static void test_base_appcompat_wer_callbacks(HMODULE k32, HMODULE ntdll)
{
    PFN_AllocLSCallback          pAllocLS   = (PFN_AllocLSCallback)GetProcAddress(k32, "AllocLSCallback");
    PFN_FreeLSCallback           pFreeLS    = (PFN_FreeLSCallback)GetProcAddress(k32, "FreeLSCallback");
    PFN_IsLSCallback             pIsLS      = (PFN_IsLSCallback)GetProcAddress(k32, "IsLSCallback");
    PFN_GetLSCallbackTarget      pGetLSTgt  = (PFN_GetLSCallbackTarget)GetProcAddress(k32, "GetLSCallbackTarget");
    PFN_GetLSCallbackTemplate    pGetLSTmpl = (PFN_GetLSCallbackTemplate)GetProcAddress(k32, "GetLSCallbackTemplate");
    PFN_IsSLCallback             pIsSL      = (PFN_IsSLCallback)GetProcAddress(k32, "IsSLCallback");
    PFN_GetSLCallbackTarget      pGetSLTgt  = (PFN_GetSLCallbackTarget)GetProcAddress(k32, "GetSLCallbackTarget");
    PFN_GetSLCallbackTemplate    pGetSLTmpl = (PFN_GetSLCallbackTemplate)GetProcAddress(k32, "GetSLCallbackTemplate");
    PFN_AllocSLCallback          pAllocSL   = (PFN_AllocSLCallback)GetProcAddress(k32, "AllocSLCallback");
    PFN_FreeSLCallback           pFreeSL    = (PFN_FreeSLCallback)GetProcAddress(k32, "FreeSLCallback");

    PFN_BaseAttachCompleteThunk  pAttachThk = (PFN_BaseAttachCompleteThunk)GetProcAddress(k32, "BaseAttachCompleteThunk");
    PFN_BaseCheckRunApp          pChkRunApp = (PFN_BaseCheckRunApp)GetProcAddress(k32, "BaseCheckRunApp");
    PFN_BaseCleanupAppcompatCache pClnAc    = (PFN_BaseCleanupAppcompatCache)GetProcAddress(k32, "BaseCleanupAppcompatCache");
    PFN_BaseInitAppcompatCache   pInitAc    = (PFN_BaseInitAppcompatCache)GetProcAddress(k32, "BaseInitAppcompatCache");
    PFN_BaseFormatTimeOut        pFmtTo     = (PFN_BaseFormatTimeOut)GetProcAddress(k32, "BaseFormatTimeOut");
    PFN_BaseGenerateAppCompatData pGenAc    = (PFN_BaseGenerateAppCompatData)GetProcAddress(k32, "BaseGenerateAppCompatData");
    PFN_BaseProcessInitPostImport pPostImp  = (PFN_BaseProcessInitPostImport)GetProcAddress(k32, "BaseProcessInitPostImport");
    PFN_BaseQueryModuleData      pQryMod    = (PFN_BaseQueryModuleData)GetProcAddress(k32, "BaseQueryModuleData");
    PFN_BaseSetLastNTError       pSetLastNt = (PFN_BaseSetLastNTError)GetProcAddress(k32, "BaseSetLastNTError");
    PFN_BaseVerifyUnicodeString  pVerifyU   = (PFN_BaseVerifyUnicodeString)GetProcAddress(k32, "BaseVerifyUnicodeString");
    PFN_Basep8BitToDynU          p8BitToU   = (PFN_Basep8BitToDynU)GetProcAddress(k32, "Basep8BitStringToDynamicUnicodeString");
    PFN_BasepAnsiToDynU          pAnsiToU   = (PFN_BasepAnsiToDynU)GetProcAddress(k32, "BasepAnsiStringToDynamicUnicodeString");
    PFN_BasepAllocActCtxBlk      pAllocAct  = (PFN_BasepAllocActCtxBlk)GetProcAddress(k32, "BasepAllocateActivationContextActivationBlock");
    PFN_BasepFreeActCtxBlk       pFreeAct   = (PFN_BasepFreeActCtxBlk)GetProcAddress(k32, "BasepFreeActivationContextActivationBlock");
    PFN_BasepCheckAppCompat      pChkAc     = (PFN_BasepCheckAppCompat)GetProcAddress(k32, "BasepCheckAppCompat");
    PFN_BasepCheckBadapp         pChkBad    = (PFN_BasepCheckBadapp)GetProcAddress(k32, "BasepCheckBadapp");
    PFN_BasepCheckWinSafer       pChkSafer  = (PFN_BasepCheckWinSafer)GetProcAddress(k32, "BasepCheckWinSaferRestrictions");
    PFN_BasepFreeAppCompatData   pFreeAc    = (PFN_BasepFreeAppCompatData)GetProcAddress(k32, "BasepFreeAppCompatData");
    PFN_BasepMapModuleHandle     pMapMod    = (PFN_BasepMapModuleHandle)GetProcAddress(k32, "BasepMapModuleHandle");
    PFN_CheckElevation           pChkElev   = (PFN_CheckElevation)GetProcAddress(k32, "CheckElevation");
    PFN_CheckElevationEnabled    pChkElevEn = (PFN_CheckElevationEnabled)GetProcAddress(k32, "CheckElevationEnabled");
    PFN_CheckForReadOnlyResource pChkRoRes  = (PFN_CheckForReadOnlyResource)GetProcAddress(k32, "CheckForReadOnlyResource");
    PFN_RegisterSysMsgHandler    pRegSysMsg = (PFN_RegisterSysMsgHandler)GetProcAddress(k32, "RegisterSysMsgHandler");
    PFN_WerpCleanupMessageMapping pWerCln   = (PFN_WerpCleanupMessageMapping)GetProcAddress(k32, "WerpCleanupMessageMapping");
    PFN_WerpInitiateRemoteRecovery pWerRec  = (PFN_WerpInitiateRemoteRecovery)GetProcAddress(k32, "WerpInitiateRemoteRecovery");
    PFN_WerpNotifyLoadStringResourceEx pWerNtf = (PFN_WerpNotifyLoadStringResourceEx)GetProcAddress(k32, "WerpNotifyLoadStringResourceEx");
    PFN_WerpStringLookup         pWerLkp    = (PFN_WerpStringLookup)GetProcAddress(k32, "WerpStringLookup");
    PFN_RtlFreeUnicodeString     pRtlFreeU  = (PFN_RtlFreeUnicodeString)GetProcAddress(ntdll, "RtlFreeUnicodeString");

    /* BaseFormatTimeOut */
    LARGE_INTEGER li;
    li.QuadPart = 12345;
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pFmtTo(&li, INFINITE) == NULL && li.QuadPart == 12345 && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pFmtTo(NULL, INFINITE) == NULL && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pFmtTo(&li, 0) == &li && li.QuadPart == 0 && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pFmtTo(&li, 250) == &li && li.QuadPart == -2500000LL);
    SetLastError(0);
    CHECK(pFmtTo(NULL, 10) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pFmtTo((LARGE_INTEGER *)bad_ptr(), 10) == NULL && GetLastError() == ERROR_NOACCESS);

    /* BaseSetLastNTError */
    CHECK(pSetLastNt(STATUS_ACCESS_DENIED) == ERROR_ACCESS_DENIED && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(pSetLastNt(STATUS_OBJECT_NAME_NOT_FOUND) == ERROR_FILE_NOT_FOUND && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(pSetLastNt(STATUS_SUCCESS) == 0 && GetLastError() == 0);

    /* BaseVerifyUnicodeString */
    WCHAR ubuf[] = L"hello";
    TEST_UNICODE_STRING us = { 10, 12, ubuf };
    CHECK(pVerifyU(&us));
    TEST_UNICODE_STRING us_empty = { 0, 0, NULL };
    CHECK(pVerifyU(&us_empty));
    TEST_UNICODE_STRING us_odd = { 5, 6, ubuf };
    SetLastError(0);
    CHECK(!pVerifyU(&us_odd) && GetLastError() == ERROR_INVALID_PARAMETER);
    TEST_UNICODE_STRING us_big = { 14, 12, ubuf };
    SetLastError(0);
    CHECK(!pVerifyU(&us_big) && GetLastError() == ERROR_INVALID_PARAMETER);
    TEST_UNICODE_STRING us_badbuf = { 4, 4, (PWSTR)bad_ptr() };
    SetLastError(0);
    CHECK(!pVerifyU(&us_badbuf) && GetLastError() == ERROR_NOACCESS);

    /* BasepAnsiStringToDynamicUnicodeString & Basep8BitStringToDynamicUnicodeString + RtlFreeUnicodeString */
    TEST_UNICODE_STRING dyn = { 0, 0, NULL };
    CHECK(pAnsiToU(&dyn, "TitaniaK32"));
    CHECK(dyn.Length == 20 && dyn.MaximumLength == 22 && dyn.Buffer != NULL && wcscmp(dyn.Buffer, L"TitaniaK32") == 0);
    pRtlFreeU(&dyn);
    CHECK(dyn.Buffer == NULL && dyn.Length == 0);

    CHECK(p8BitToU(&dyn, "Wave552"));
    CHECK(dyn.Length == 14 && dyn.MaximumLength == 16 && dyn.Buffer != NULL && wcscmp(dyn.Buffer, L"Wave552") == 0);
    pRtlFreeU(&dyn);

    CHECK(p8BitToU(&dyn, ""));
    CHECK(dyn.Length == 0 && dyn.MaximumLength == 2 && dyn.Buffer != NULL && dyn.Buffer[0] == 0);
    pRtlFreeU(&dyn);

    /* M1 regression: CP1252 high-byte decoding (tt_cp_resolve -> tt_acp / tt_oemcp, NOT silent UTF-8) */
    if (GetACP() == 1252) {
        const char cp1252_s[] = { 'c', 'a', 'f', (char)0xE9, '\0' }; /* "café" in CP1252 */
        CHECK(pAnsiToU(&dyn, cp1252_s));
        CHECK(dyn.Length == 8 && dyn.Buffer != NULL &&
              dyn.Buffer[0] == L'c' && dyn.Buffer[1] == L'a' &&
              dyn.Buffer[2] == L'f' && dyn.Buffer[3] == (WCHAR)0x00E9u);
        pRtlFreeU(&dyn);

        PFN_DosPathToSessionPathA pDosA_m1 = (PFN_DosPathToSessionPathA)GetProcAddress(k32, "DosPathToSessionPathA");
        const char cp1252_path[] = { 'C', ':', '\\', 'c', 'a', 'f', (char)0xE9, '\0' };
        LPSTR outA_m1 = NULL;
        CHECK(pDosA_m1(5, cp1252_path, &outA_m1) && outA_m1 != NULL);
        if (outA_m1) {
            const char want[] = { '\\', 'S', 'e', 's', 's', 'i', 'o', 'n', 's', '\\', '5', '\\',
                                  'D', 'o', 's', 'D', 'e', 'v', 'i', 'c', 'e', 's', '\\',
                                  'C', ':', '\\', 'c', 'a', 'f', (char)0xE9, '\0' };
            CHECK(strcmp(outA_m1, want) == 0);
            CHECK(LocalFree((HLOCAL)outA_m1) == NULL);
        }

        if (GetOEMCP() == 437) {
            const char oem437_e[] = { (char)0x82, '\0' }; /* 0x82 = U+00E9 in CP437, U+201A in CP1252 */
            SetFileApisToOEM();
            CHECK(p8BitToU(&dyn, oem437_e));
            CHECK(dyn.Length == 2 && dyn.Buffer != NULL && dyn.Buffer[0] == (WCHAR)0x00E9u);
            pRtlFreeU(&dyn);
            SetFileApisToANSI();
            CHECK(p8BitToU(&dyn, oem437_e));
            CHECK(dyn.Length == 2 && dyn.Buffer != NULL && dyn.Buffer[0] == (WCHAR)0x201Au);
            pRtlFreeU(&dyn);
        }
    }

    SetLastError(0);
    CHECK(!pAnsiToU(NULL, "abc") && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pAnsiToU(&dyn, (LPCSTR)bad_ptr()) && GetLastError() == ERROR_NOACCESS);

    /* BasepAllocateActivationContextActivationBlock / Free + M2 tampered guest block regression */
    void *act_blk = NULL;
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pAllocAct(0, (void *)(uintptr_t)0x1010u, (void *)(uintptr_t)0x2020u, &act_blk) == STATUS_SUCCESS);
    CHECK(act_blk != NULL && GetLastError() == LAST_ERR_SENTINEL);
    /* Tamper with guest-visible block bytes (including h_actctx slot) before Free: must use host-side handle */
    memset(act_blk, 0xDF, 2 * sizeof(DWORD) + 3 * sizeof(void *));
    pFreeAct(act_blk);
    CHECK(GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pAllocAct(0xFFu, NULL, NULL, &act_blk) == STATUS_INVALID_PARAMETER && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pAllocAct(0, NULL, NULL, (void **)bad_ptr()) == STATUS_ACCESS_VIOLATION && GetLastError() == LAST_ERR_SENTINEL);

    /* BasepMapModuleHandle */
    HMODULE exe_mod = GetModuleHandleW(NULL);
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pMapMod(NULL, FALSE) == exe_mod && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pMapMod(k32, FALSE) == k32 && GetLastError() == LAST_ERR_SENTINEL);
    HMODULE datafile_mod = (HMODULE)((uintptr_t)k32 | 1u);
    CHECK(pMapMod(datafile_mod, TRUE) == datafile_mod && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pMapMod(datafile_mod, FALSE) == NULL && GetLastError() == LAST_ERR_SENTINEL);

    /* AppCompat / Base* / LastError preservation */
    SetLastError(LAST_ERR_SENTINEL);
    pAttachThk();
    CHECK(GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pInitAc());
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pClnAc() == STATUS_SUCCESS && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pPostImp() == STATUS_SUCCESS && GetLastError() == LAST_ERR_SENTINEL);

    ULONG reason = 7, sdb_sz = 7, sxs_sz = 7, fusion = 7, f1 = 7, f2 = 7, f3 = 7, f4 = 7, f5 = 7;
    void *sdb_ptr = (void *)(uintptr_t)1, *sxs_ptr = (void *)(uintptr_t)2;
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pChkRunApp(NULL, L"C:\\app.exe", NULL, 0, &reason, &sdb_ptr, &sdb_sz, &sxs_ptr, &sxs_sz, &fusion, &f1, &f2, &f3) == TRUE);
    CHECK(reason == 0 && sdb_ptr == NULL && sdb_sz == 0 && sxs_ptr == NULL && sxs_sz == 0 && fusion == 0 && f1 == 0 && f2 == 0 && f3 == 0);
    CHECK(GetLastError() == LAST_ERR_SENTINEL);
    SetLastError(0);
    CHECK(!pChkRunApp(NULL, (LPCWSTR)bad_ptr(), NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_NOACCESS);

    /* M3 regression: BaseGenerateAppCompatData clears pAppCompatData & pSxsData to NULL */
    void *gen_ac = (void *)(uintptr_t)0x1234u, *gen_sxs = (void *)(uintptr_t)0x5678u;
    ULONG ac_sz = 9, sx_sz = 9;
    CHECK(pGenAc(L"C:\\app.exe", NULL, &gen_ac, &ac_sz, &gen_sxs, &sx_sz));
    CHECK(gen_ac == NULL && ac_sz == 0 && gen_sxs == NULL && sx_sz == 0);
    SetLastError(0);
    CHECK(!pGenAc(NULL, NULL, &gen_ac, &ac_sz, &gen_sxs, &sx_sz) && GetLastError() == ERROR_INVALID_PARAMETER);

    ULONG qsz = 16;
    BYTE qbuf[16];
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pQryMod("app.exe", "1.0", NULL, qbuf, &qsz, NULL, NULL) == STATUS_NOT_FOUND && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pQryMod(NULL, NULL, NULL, NULL, NULL, NULL, NULL) == STATUS_INVALID_PARAMETER && GetLastError() == LAST_ERR_SENTINEL);

    void *ac_data = (void *)(uintptr_t)1;
    CHECK(pChkAc(NULL, L"C:\\app.exe", NULL, &ac_data) == STATUS_SUCCESS && ac_data == NULL && GetLastError() == LAST_ERR_SENTINEL);

    /* M3 + m1 regression: BasepCheckBadapp returns NTSTATUS, preserves LastError, clears ptr outputs */
    void *bad_sdb = (void *)(uintptr_t)0xAAAAu, *bad_sxs = (void *)(uintptr_t)0xBBBBu;
    sdb_sz = 11; sxs_sz = 22; fusion = 33; f1 = 1; f2 = 2; f3 = 3; f4 = 4; f5 = 5;
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pChkBad(NULL, L"C:\\app.exe", NULL, 0, &bad_sdb, &sdb_sz, &bad_sxs, &sxs_sz, &fusion, &f1, &f2, &f3, &f4, &f5) == STATUS_SUCCESS);
    CHECK(bad_sdb == NULL && sdb_sz == 0 && bad_sxs == NULL && sxs_sz == 0 && fusion == 0 && f1 == 0 && f2 == 0 && f3 == 0 && f4 == 0 && f5 == 0);
    CHECK(GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pChkBad(NULL, L"C:\\app.exe", NULL, 0, (void **)bad_ptr(), NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == STATUS_ACCESS_VIOLATION && GetLastError() == LAST_ERR_SENTINEL);
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pChkSafer(NULL, L"C:\\app.exe", NULL, NULL, NULL, NULL, NULL) == STATUS_SUCCESS && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pFreeAc(NULL, NULL, NULL));

    /* CheckElevation / CheckElevationEnabled / CheckForReadOnlyResource */
    DWORD flags = 0, run_level = 99, elev_reason = 99;
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pChkElev(L"C:\\app.exe", &flags, NULL, &run_level, &elev_reason) == ERROR_SUCCESS);
    CHECK(run_level == 0 && elev_reason == 0 && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pChkElev(NULL, &flags, NULL, &run_level, &elev_reason) == ERROR_INVALID_PARAMETER && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pChkElev(L"C:\\app.exe", (DWORD *)bad_ptr(), NULL, NULL, NULL) == ERROR_NOACCESS && GetLastError() == LAST_ERR_SENTINEL);

    BOOL elev_en = TRUE;
    CHECK(pChkElevEn(&elev_en) == ERROR_SUCCESS && elev_en == FALSE && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pChkElevEn(NULL) == ERROR_INVALID_PARAMETER && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pChkElevEn((BOOL *)bad_ptr()) == ERROR_NOACCESS && GetLastError() == LAST_ERR_SENTINEL);

    CHECK(pChkRoRes(bad_ptr(), NULL) == 0 && GetLastError() == LAST_ERR_SENTINEL);

    /* LS / SL Callbacks */
    void *dummy_tgt  = (void *)(uintptr_t)0x00401000u;
    void *dummy_tmpl = (void *)(uintptr_t)0x00402000u;
    void *lscb = pAllocLS(dummy_tgt, dummy_tmpl);
    CHECK(lscb != NULL);
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pIsLS(lscb) == TRUE && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pGetLSTgt(lscb) == dummy_tgt);
    CHECK(pGetLSTmpl(lscb) == dummy_tmpl);
    SetLastError(LAST_ERR_SENTINEL);
    pFreeLS(lscb);
    CHECK(GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pIsLS(lscb) == FALSE);
    SetLastError(0);
    CHECK(pGetLSTgt(lscb) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);

    if (pAllocSL && pFreeSL) {
        DWORD slcb = pAllocSL(dummy_tgt, dummy_tmpl);
        CHECK(slcb != 0);
        SetLastError(LAST_ERR_SENTINEL);
        CHECK(pIsSL(slcb) == TRUE && GetLastError() == LAST_ERR_SENTINEL);
        CHECK(pGetSLTgt(slcb) == dummy_tgt);
        CHECK(pGetSLTmpl(slcb) == NULL);
        pFreeSL(slcb);
        CHECK(pIsSL(slcb) == FALSE);
    }

    /* RegisterSysMsgHandler */
    CHECK(pRegSysMsg(0, (void *)(uintptr_t)0x1234u));
    SetLastError(0);
    CHECK(!pRegSysMsg(1, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* WER internal string mapping & remote recovery */
    static const WCHAR wer_str[] = L"TestWerResourceString";
    HMODULE found_mod = NULL;
    SetLastError(LAST_ERR_SENTINEL);
    CHECK(pWerNtf(k32, wer_str, GetCurrentProcess(), 0, NULL) == S_OK && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pWerLkp((void *)wer_str, &found_mod) == S_OK && found_mod == k32 && GetLastError() == LAST_ERR_SENTINEL);
    pWerCln();
    CHECK(GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pWerLkp((void *)wer_str, &found_mod) == (HRESULT)0x80070490u && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pWerLkp(NULL, &found_mod) == E_INVALIDARG && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pWerRec(GetCurrentProcess()) == (HRESULT)0x80070490u && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pWerRec(NULL) == E_INVALIDARG && GetLastError() == LAST_ERR_SENTINEL);
    CHECK(pWerRec((HANDLE)(uintptr_t)0xdead0u) == (HRESULT)0x80070006u && GetLastError() == LAST_ERR_SENTINEL);
}

#ifdef __i386__
static void test_i386_stdcall_arities(HMODULE k32)
{
    unsigned eax = 0;
    unsigned a14[14] = { 0 };
    HANDLE hBuf = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 0, NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(hBuf != INVALID_HANDLE_VALUE);

    /* 0-arg */
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "BaseAttachCompleteThunk"), a14, 0, 0, &eax) == 0);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "WerpCleanupMessageMapping"), a14, 0, 0, &eax) == 0);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "UnregisterConsoleIME"), a14, 0, 0, &eax) == 0);

    /* COORD by value (4 bytes) & SMALL_RECT* (4 bytes) */
    DWORD ctype = 0;
    a14[0] = (unsigned)(uintptr_t)hBuf;
    a14[1] = 0u; /* COORD {0,0} */
    a14[2] = (unsigned)(uintptr_t)&ctype;
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "GetConsoleCharType"), a14, 3, 0, &eax) == 0 && eax == 1);

    SMALL_RECT sr = { 0, 0, 1, 1 };
    a14[0] = (unsigned)(uintptr_t)hBuf;
    a14[1] = (unsigned)(uintptr_t)&sr;
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "InvalidateConsoleDIBits"), a14, 2, 0, &eax) == 0 && eax == 1);

    a14[0] = (unsigned)(uintptr_t)hBuf;
    a14[1] = (80u) | (25u << 16); /* COORD {80,25} */
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "SetConsoleMaximumWindowSize"), a14, 2, 0, &eax) == 0 && eax == 1);

    /* Large arity: RegisterConsoleVDM (11), BaseCheckRunApp (13), BasepCheckBadapp (14) */
    memset(a14, 0, sizeof(a14));
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "RegisterConsoleVDM"), a14, 11, 0, &eax) == 0 && eax == 1);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "BaseCheckRunApp"), a14, 13, 0, &eax) == 0 && eax == 1);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "BasepCheckBadapp"), a14, 14, 0, &eax) == 0 && eax == 0);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "BaseQueryModuleData"), a14, 7, 0, &eax) == 0);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "BasepCheckWinSaferRestrictions"), a14, 7, 0, &eax) == 0 && eax == 0);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "CheckElevation"), a14, 5, 0, &eax) == 0);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "WerpNotifyLoadStringResourceEx"), a14, 5, 0, &eax) == 0);
    CHECK(abi32_esp_drift((const void *)GetProcAddress(k32, "BaseGenerateAppCompatData"), a14, 6, 0, &eax) == 0);

    CloseHandle(hBuf);
}
#endif

int main(void)
{
    HMODULE k32   = GetModuleHandleA("kernel32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(k32 != NULL && ntdll != NULL);

    test_resolution(k32);
    test_console_internals(k32);
    test_vdm_and_session_path(k32);
    test_base_appcompat_wer_callbacks(k32, ntdll);
#ifdef __i386__
    test_i386_stdcall_arities(k32);
#endif

    if (fails) {
        printf("KERNEL32_CONSOLE_VDM_552 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("KERNEL32_CONSOLE_VDM_552 OK\n");
    return 0;
}
