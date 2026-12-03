/* rasapi32: the RAS client of a machine without dial-up/VPN connections (src/rasapi32.cpp). Loaded with LoadLibrary as
 * .NET's P/Invoke does: the .NET Framework's proxy detection (WebRequest.DefaultWebProxy, GetSystemWebProxy) calls
 * RasEnumConnectionsW with its own RASCONN (ras.h of WINVER 0x400) and RasConnectionNotificationW on
 * INVALID_HANDLE_VALUE; without the DLL every .NET HTTP request failed with "Error creating the Web Proxy specified in
 * the 'system.net/defaultProxy' configuration section" (Plutonium's launcher, topic 214).
 * The dial, phonebook, error string and Autodial functions are imported statically (librasapi32), as old dialers and
 * MFC/Delphi "connect" code do: before review 214 M1 they were loader stubs that returned 0 (ERROR_SUCCESS with
 * unwritten outputs) and on i386 did not pop their stdcall arguments. */
#include <windows.h>
#include <ras.h>
#include <raserror.h>
#include <stddef.h>
#include <stdio.h>

#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* .NET's System.Net.UnsafeNclNativeMethods.RasHelper.RASCONN: Pack = 4, CharSet.Auto, the WINVER 0x400 fields */
#pragma pack(push, 4)
typedef struct { DWORD dwSize; HANDLE hrasconn; WCHAR szEntryName[RAS_MaxEntryName + 1], szDeviceType[RAS_MaxDeviceType + 1],
    szDeviceName[RAS_MaxDeviceName + 1]; } NETRASCONN;
#pragma pack(pop)
#define UP4(n) (((n) + 3) & ~(size_t)3)

typedef DWORD (WINAPI *enumconnw)(RASCONNW *, DWORD *, DWORD *);
typedef DWORD (WINAPI *enumconna)(RASCONNA *, DWORD *, DWORD *);
typedef DWORD (WINAPI *enumentw)(const WCHAR *, const WCHAR *, RASENTRYNAMEW *, DWORD *, DWORD *);
typedef DWORD (WINAPI *enumenta)(const char *, const char *, RASENTRYNAMEA *, DWORD *, DWORD *);
typedef DWORD (WINAPI *statusw)(HRASCONN, RASCONNSTATUSW *);
typedef DWORD (WINAPI *hangup)(HRASCONN);
typedef DWORD (WINAPI *notify)(HRASCONN, HANDLE, DWORD);

/* the remaining functions, statically imported (TITANIA_STRICT: an unimplemented import aborts) */
static void test_static(void)
{
    DWORD r, cb, n;
    HRASCONN bogus = (HRASCONN)(ULONG_PTR)0x1234;
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    const WCHAR *nobook = L"C:\\no-such-dir\\rasphone.pbk";

    /* RasEnumEntries: a phonebook path that is not a file cannot be opened (review 214 L1: was 0 entries); a file is
     * opened and holds no entry */
    static RASENTRYNAMEW ew[2];
    ew[0].dwSize = sizeof(RASENTRYNAMEW); cb = sizeof ew; n = 7;
    CHECK((r = RasEnumEntriesW(NULL, nobook, ew, &cb, &n)) == ERROR_CANNOT_OPEN_PHONEBOOK && n == 7, "entries, missing book: %lu", r);
    CHECK((r = RasEnumEntriesW(NULL, L"C:\\windows", ew, &cb, &n)) == ERROR_CANNOT_OPEN_PHONEBOOK, "entries, a directory: %lu", r);
    CHECK((r = RasEnumEntriesW(NULL, exe, ew, &cb, &n)) == 0 && n == 0 && cb == 0, "entries, existing file: %lu n %lu", r, n);
    static RASENTRYNAMEA ea[2];
    ea[0].dwSize = sizeof(RASENTRYNAMEA); cb = sizeof ea; n = 7;
    CHECK((r = RasEnumEntriesA(NULL, "C:\\no-such-dir\\x.pbk", ea, &cb, &n)) == ERROR_CANNOT_OPEN_PHONEBOOK, "entries A, missing book: %lu", r);

    /* RasEnumDevices: no device; RASDEVINFO has one size (Wine's rasapi tests) */
    static RASDEVINFOW dw[2];
    cb = 99; n = 7;
    CHECK((r = RasEnumDevicesW(NULL, &cb, &n)) == 0 && cb == 0 && n == 0, "devices, size query: %lu cb %lu n %lu", r, cb, n);
    dw[0].dwSize = sizeof(RASDEVINFOW); cb = sizeof dw; n = 7;
    CHECK((r = RasEnumDevicesW(dw, &cb, &n)) == 0 && cb == 0 && n == 0, "devices W: %lu cb %lu n %lu", r, cb, n);
    CHECK(sizeof(RASDEVINFOW) == 296 && sizeof(RASDEVINFOA) == 152, "RASDEVINFO sizes %u %u", (unsigned)sizeof(RASDEVINFOW), (unsigned)sizeof(RASDEVINFOA));
    DWORD bad[] = { 0, sizeof(RASDEVINFOW) - 1, sizeof(RASDEVINFOW) + 1, sizeof(RASDEVINFOA) };
    for (int i = 0; i < 4; i++) {
        dw[0].dwSize = bad[i]; cb = sizeof dw; n = 7;
        CHECK((r = RasEnumDevicesW(dw, &cb, &n)) == ERROR_INVALID_SIZE && n == 7, "devices, size %lu: %lu n %lu", bad[i], r, n);
    }
    dw[0].dwSize = sizeof(RASDEVINFOW); cb = 0; n = 7;
    CHECK((r = RasEnumDevicesW(dw, &cb, &n)) == ERROR_INVALID_SIZE && n == 7, "devices, cb 0: %lu", r);
    CHECK((r = RasEnumDevicesW(dw, NULL, &n)) == ERROR_INVALID_PARAMETER && n == 7, "devices, NULL lpcb: %lu", r);
    cb = sizeof dw;
    CHECK((r = RasEnumDevicesW(dw, &cb, NULL)) == ERROR_INVALID_PARAMETER, "devices, NULL count: %lu", r);
    CHECK((r = RasEnumDevicesW(NULL, NULL, &n)) == ERROR_INVALID_PARAMETER && n == 7, "devices, NULL both: %lu", r);
    static RASDEVINFOA da[2];
    da[0].dwSize = sizeof(RASDEVINFOA); cb = sizeof da; n = 7;
    CHECK((r = RasEnumDevicesA(da, &cb, &n)) == 0 && n == 0, "devices A: %lu", r);
    da[0].dwSize = sizeof(RASDEVINFOW); cb = sizeof da; n = 7;
    CHECK((r = RasEnumDevicesA(da, &cb, &n)) == ERROR_INVALID_SIZE, "devices A with the W size: %lu", r);

    /* RasDial: no entry, no device; *lphRasConn is NULL after a failure (nothing to hang up) */
    static RASDIALPARAMSW dp;
    memset(&dp, 0, sizeof dp);
    dp.dwSize = sizeof dp;
    lstrcpyW(dp.szEntryName, L"My ISP");
    HRASCONN h = bogus;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && h == NULL, "dial an entry: %lu, h %p", r, h);
    h = bogus;
    CHECK((r = RasDialW(NULL, NULL, &dp, 1, (void *)1, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && h == NULL, "dial async: %lu", r);
    dp.szEntryName[0] = 0; lstrcpyW(dp.szPhoneNumber, L"5551234"); h = bogus;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_PORT_NOT_AVAILABLE && h == NULL, "dial a number without a device: %lu", r);
    lstrcpyW(dp.szEntryName, L"My ISP"); h = bogus;
    CHECK((r = RasDialW(NULL, nobook, &dp, 0, NULL, &h)) == ERROR_CANNOT_OPEN_PHONEBOOK && h == NULL, "dial, missing book: %lu", r);
    dp.dwSize = UP4(offsetof(RASDIALPARAMSW, dwSubEntry)); h = bogus;   /* WINVER 0x400 */
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && h == NULL, "dial, 0x400 size: %lu", r);
    dp.dwSize = offsetof(RASDIALPARAMSW, dwIfIndex); h = bogus;          /* 0x401 */
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "dial, 0x401 size: %lu", r);
    dp.dwSize = 12; h = bogus;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, &h)) == ERROR_INVALID_SIZE && h == bogus, "dial, bad size: %lu h %p", r, h);
    dp.dwSize = sizeof dp;
    CHECK((r = RasDialW(NULL, NULL, &dp, 0, NULL, NULL)) == ERROR_INVALID_PARAMETER, "dial, NULL lphRasConn: %lu", r);
    h = bogus;
    CHECK((r = RasDialW(NULL, NULL, NULL, 0, NULL, &h)) == ERROR_INVALID_PARAMETER, "dial, NULL params: %lu", r);
    static RASDIALPARAMSA dpa;
    memset(&dpa, 0, sizeof dpa);
    dpa.dwSize = sizeof dpa; lstrcpyA(dpa.szEntryName, "My ISP"); h = bogus;
    CHECK((r = RasDialA(NULL, NULL, &dpa, 0, NULL, &h)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && h == NULL, "dial A: %lu", r);
    dpa.dwSize = sizeof dp; h = bogus;
    CHECK((r = RasDialA(NULL, NULL, &dpa, 0, NULL, &h)) == ERROR_INVALID_SIZE, "dial A with the W size: %lu", r);

    /* RasGetEntryDialParams / RasSetEntryDialParams: the entry is missing */
    BOOL pw = 7;
    dp.dwSize = sizeof dp;
    CHECK((r = RasGetEntryDialParamsW(NULL, &dp, &pw)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && pw == 7, "get dial params: %lu", r);
    CHECK((r = RasGetEntryDialParamsW(NULL, &dp, NULL)) == ERROR_INVALID_PARAMETER, "get dial params, NULL lpfPassword: %lu", r);
    CHECK((r = RasGetEntryDialParamsW(NULL, NULL, &pw)) == ERROR_INVALID_PARAMETER, "get dial params, NULL params: %lu", r);
    CHECK((r = RasGetEntryDialParamsW(nobook, &dp, &pw)) == ERROR_CANNOT_OPEN_PHONEBOOK, "get dial params, missing book: %lu", r);
    dp.dwSize = 3;
    CHECK((r = RasGetEntryDialParamsW(NULL, &dp, &pw)) == ERROR_INVALID_SIZE, "get dial params, bad size: %lu", r);
    CHECK((r = RasGetEntryDialParamsA(NULL, &dpa, &pw)) == ERROR_INVALID_SIZE, "get dial params A, the W size: %lu", r);
    dpa.dwSize = sizeof dpa;
    CHECK((r = RasGetEntryDialParamsA(NULL, &dpa, &pw)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "get dial params A: %lu", r);
    dp.dwSize = sizeof dp;
    CHECK((r = RasSetEntryDialParamsW(NULL, &dp, FALSE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set dial params: %lu", r);
    CHECK((r = RasSetEntryDialParamsA(NULL, &dpa, TRUE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set dial params A: %lu", r);
    CHECK((r = RasSetEntryDialParamsW(NULL, NULL, FALSE)) == ERROR_INVALID_PARAMETER, "set dial params, NULL: %lu", r);

    /* RasGetCredentials / RasSetCredentials */
    RASCREDENTIALSW cr; memset(&cr, 0x55, sizeof cr); cr.dwSize = sizeof cr; cr.dwMask = RASCM_UserName;
    CHECK((r = RasGetCredentialsW(NULL, L"My ISP", &cr)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && cr.szUserName[0] == 0x5555, "get credentials: %lu", r);
    CHECK((r = RasGetCredentialsW(NULL, L"My ISP", NULL)) == ERROR_INVALID_PARAMETER, "get credentials, NULL: %lu", r);
    CHECK((r = RasGetCredentialsW(NULL, NULL, &cr)) == ERROR_INVALID_PARAMETER, "get credentials, NULL entry: %lu", r);
    cr.dwSize = sizeof cr - 4;
    CHECK((r = RasGetCredentialsW(NULL, L"My ISP", &cr)) == ERROR_INVALID_SIZE, "get credentials, bad size: %lu", r);
    cr.dwSize = sizeof cr;
    CHECK((r = RasSetCredentialsW(NULL, L"My ISP", &cr, FALSE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set credentials: %lu", r);
    CHECK((r = RasSetCredentialsW(nobook, L"My ISP", &cr, FALSE)) == ERROR_CANNOT_OPEN_PHONEBOOK, "set credentials, missing book: %lu", r);
    RASCREDENTIALSA cra; memset(&cra, 0, sizeof cra); cra.dwSize = sizeof cra;
    CHECK((r = RasGetCredentialsA(NULL, "My ISP", &cra)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "get credentials A: %lu", r);
    CHECK((r = RasSetCredentialsA(NULL, "My ISP", &cra, TRUE)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "set credentials A: %lu", r);
    cra.dwSize = sizeof cr;
    CHECK((r = RasGetCredentialsA(NULL, "My ISP", &cra)) == ERROR_INVALID_SIZE, "get credentials A, W size: %lu", r);

    /* RasGetEntryProperties: a named entry is missing; the default entry (NULL, "") gives a new entry's settings */
    static RASENTRYW re[2];
    DWORD dev = 77;
    cb = sizeof re;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"My ISP", re, &cb, NULL, &dev)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY && cb == sizeof re,
          "entry properties of a missing entry: %lu", r);
    cb = 0;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"My ISP", NULL, &cb, NULL, NULL)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "missing entry, size query: %lu", r);
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", re, NULL, NULL, NULL)) == ERROR_INVALID_PARAMETER, "entry properties, NULL lpdwEntryInfoSize: %lu", r);
    cb = 0;
    CHECK((r = RasGetEntryPropertiesW(nobook, L"", NULL, &cb, NULL, NULL)) == ERROR_CANNOT_OPEN_PHONEBOOK, "entry properties, missing book: %lu", r);
    cb = 0; dev = 77;
    r = RasGetEntryPropertiesW(NULL, NULL, NULL, &cb, NULL, &dev);
    CHECK(r == ERROR_BUFFER_TOO_SMALL && cb >= sizeof(RASENTRYW) && dev == 0, "default entry, size query: %lu cb %lu dev %lu", r, cb, dev);
    DWORD need = cb;
    RASENTRYW *big = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need);
    big->dwSize = need; cb = need;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", big, &cb, NULL, NULL)) == 0 && cb == need && big->dwSize == need, "default entry, newest size %lu: %lu", need, r);
    HeapFree(GetProcessHeap(), 0, big);
    memset(re, 0xCC, sizeof re);
    re[0].dwSize = sizeof(RASENTRYW); cb = sizeof re; dev = 77;
    r = RasGetEntryPropertiesW(NULL, L"", re, &cb, NULL, &dev);
    CHECK(r == 0 && cb == sizeof(RASENTRYW) && dev == 0, "default entry: %lu cb %lu", r, cb);
    CHECK(re[0].dwSize == sizeof(RASENTRYW) && re[0].dwFramingProtocol == RASFP_Ppp && (re[0].dwfNetProtocols & RASNP_Ip) &&
          re[0].dwType == RASET_Phone && re[0].dwEncryptionType == ET_Optional && re[0].szLocalPhoneNumber[0] == 0 &&
          re[0].szDeviceName[0] == 0 && re[0].dwAlternateOffset == 0 && (re[0].dwfOptions & RASEO_RemoteDefaultGateway),
          "default entry values: proto %lu net %lx type %lu opts %lx", re[0].dwFramingProtocol, re[0].dwfNetProtocols, re[0].dwType, re[0].dwfOptions);
    CHECK(((BYTE *)re)[sizeof(RASENTRYW)] == 0xCC, "nothing written past dwSize");
    memset(re, 0xCC, sizeof re);
    re[0].dwSize = UP4(offsetof(RASENTRYW, dwSubEntries)); cb = sizeof re;   /* WINVER 0x400 */
    r = RasGetEntryPropertiesW(NULL, NULL, re, &cb, NULL, NULL);
    CHECK(r == 0 && cb == re[0].dwSize && re[0].dwFramingProtocol == RASFP_Ppp && ((BYTE *)re)[re[0].dwSize] == 0xCC,
          "default entry, 0x400 size: %lu cb %lu", r, cb);
    re[0].dwSize = sizeof(RASENTRYW); cb = sizeof(RASENTRYW) - 4;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", re, &cb, NULL, NULL)) == ERROR_BUFFER_TOO_SMALL && cb == sizeof(RASENTRYW), "default entry, small buffer: %lu cb %lu", r, cb);
    re[0].dwSize = 100; cb = sizeof re;
    CHECK((r = RasGetEntryPropertiesW(NULL, L"", re, &cb, NULL, NULL)) == ERROR_INVALID_SIZE, "default entry, bad size: %lu", r);
    static RASENTRYA rea;
    rea.dwSize = sizeof rea; cb = sizeof rea;
    CHECK((r = RasGetEntryPropertiesA(NULL, "", &rea, &cb, NULL, NULL)) == 0 && rea.dwFramingProtocol == RASFP_Ppp, "default entry A: %lu", r);
    rea.dwSize = sizeof rea; cb = sizeof rea;
    CHECK((r = RasGetEntryPropertiesA(NULL, "My ISP", &rea, &cb, NULL, NULL)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "entry A: %lu", r);
    re[0].dwSize = sizeof(RASENTRYW); cb = sizeof re;   /* the W size is not an A size */
    CHECK((r = RasGetEntryPropertiesA(NULL, "", (RASENTRYA *)re, &cb, NULL, NULL)) == ERROR_INVALID_SIZE, "default entry A, W size: %lu", r);

    /* RasSetEntryProperties: checked, then the phonebook cannot be written */
    re[0].dwSize = sizeof(RASENTRYW); cb = sizeof re;
    RasGetEntryPropertiesW(NULL, L"", re, &cb, NULL, NULL);
    lstrcpyW(re[0].szLocalPhoneNumber, L"5551234");
    CHECK((r = RasSetEntryPropertiesW(NULL, L"New entry", re, sizeof(RASENTRYW), NULL, 0)) == ERROR_CANNOT_WRITE_PHONEBOOK, "set properties: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(NULL, L".hidden", re, sizeof(RASENTRYW), NULL, 0)) == ERROR_INVALID_NAME, "set properties, bad name: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(NULL, L"New entry", re, 8, NULL, 0)) == ERROR_BUFFER_TOO_SMALL, "set properties, short cb: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(NULL, L"New entry", NULL, 0, NULL, 0)) == ERROR_INVALID_PARAMETER, "set properties, NULL: %lu", r);
    CHECK((r = RasSetEntryPropertiesW(nobook, L"New entry", re, sizeof(RASENTRYW), NULL, 0)) == ERROR_CANNOT_OPEN_PHONEBOOK, "set properties, missing book: %lu", r);
    re[0].dwSize = 8;
    CHECK((r = RasSetEntryPropertiesW(NULL, L"New entry", re, sizeof(RASENTRYW), NULL, 0)) == ERROR_INVALID_SIZE, "set properties, bad size: %lu", r);
    rea.dwSize = sizeof rea;
    CHECK((r = RasSetEntryPropertiesA(NULL, "New entry", &rea, sizeof rea, NULL, 0)) == ERROR_CANNOT_WRITE_PHONEBOOK, "set properties A: %lu", r);

    /* RasDeleteEntry, RasRenameEntry, subentries, custom auth data, the edit dialog: the entry is missing */
    CHECK((r = RasDeleteEntryW(NULL, L"My ISP")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "delete: %lu", r);
    CHECK((r = RasDeleteEntryA(NULL, "My ISP")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "delete A: %lu", r);
    CHECK((r = RasDeleteEntryW(NULL, NULL)) == ERROR_INVALID_PARAMETER, "delete NULL: %lu", r);
    CHECK((r = RasDeleteEntryW(nobook, L"My ISP")) == ERROR_CANNOT_OPEN_PHONEBOOK, "delete, missing book: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, L"My ISP", L"Other")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "rename: %lu", r);
    CHECK((r = RasRenameEntryA(NULL, "My ISP", "Other")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "rename A: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, L"My ISP", L"")) == ERROR_INVALID_NAME, "rename to an empty name: %lu", r);
    CHECK((r = RasRenameEntryW(NULL, NULL, L"Other")) == ERROR_INVALID_PARAMETER, "rename NULL: %lu", r);
    /* (not in mingw's i386 import library) */
    DWORD (WINAPI *DeleteSub)(const WCHAR *, const WCHAR *, DWORD) = (void *)GetProcAddress(GetModuleHandleW(L"rasapi32.dll"), "RasDeleteSubEntryW");
    CHECK(DeleteSub && (r = DeleteSub(NULL, L"My ISP", 1)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "delete subentry: %lu", r);
    BYTE auth[4] = { 1, 2, 3, 4 };
    CHECK((r = RasSetCustomAuthDataW(NULL, L"My ISP", auth, sizeof auth)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "custom auth data: %lu", r);
    CHECK((r = RasEditPhonebookEntryW(NULL, NULL, L"My ISP")) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "edit dialog: %lu", r);
    CHECK((r = RasCreatePhonebookEntryW(NULL, NULL)) == ERROR_CANNOT_WRITE_PHONEBOOK, "create dialog: %lu", r);

    /* RasValidateEntryName */
    CHECK((r = RasValidateEntryNameW(NULL, L"My VPN")) == 0, "validate a free name: %lu", r);
    CHECK((r = RasValidateEntryNameA(NULL, "My VPN")) == 0, "validate A: %lu", r);
    const WCHAR *badnames[] = { L"", L".dot", L"   ", L"tab\there" };
    for (int i = 0; i < 4; i++) CHECK((r = RasValidateEntryNameW(NULL, badnames[i])) == ERROR_INVALID_NAME, "validate bad name %d: %lu", i, r);
    CHECK((r = RasValidateEntryNameW(NULL, NULL)) == ERROR_INVALID_NAME, "validate NULL: %lu", r);
    CHECK((r = RasValidateEntryNameA(NULL, "")) == ERROR_INVALID_NAME, "validate A empty: %lu", r);
    static WCHAR longname[RAS_MaxEntryName + 2];
    for (int i = 0; i < RAS_MaxEntryName; i++) longname[i] = 'a';
    CHECK((r = RasValidateEntryNameW(NULL, longname)) == 0, "validate the longest name: %lu", r);
    longname[RAS_MaxEntryName] = 'a';
    CHECK((r = RasValidateEntryNameW(NULL, longname)) == ERROR_INVALID_NAME, "validate a name one too long: %lu", r);
    CHECK((r = RasValidateEntryNameW(nobook, L"My VPN")) == ERROR_CANNOT_OPEN_PHONEBOOK, "validate, missing book: %lu", r);

    /* RasGetErrorString: RAS errors and the system errors RAS functions return */
    WCHAR ws[512]; char as[512];
    CHECK((r = RasGetErrorStringW(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, ws, 512)) == 0 &&
          !lstrcmpW(ws, L"The system could not find the phone book entry for this connection."), "error string 623: %lu", r);
    CHECK((r = RasGetErrorStringA(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, as, sizeof as)) == 0 &&
          !strcmp(as, "The system could not find the phone book entry for this connection."), "error string A 623: %lu %s", r, as);
    UINT codes[] = { PENDING, ERROR_BUFFER_TOO_SMALL, ERROR_CANNOT_OPEN_PHONEBOOK, ERROR_INVALID_SIZE, ERROR_PORT_NOT_AVAILABLE,
                     ERROR_NO_DIALTONE, ERROR_AUTHENTICATION_FAILURE, ERROR_VPN_TIMEOUT, ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE };
    for (int i = 0; i < 10; i++) {
        ws[0] = 0;
        CHECK((r = RasGetErrorStringW(codes[i], ws, 512)) == 0 && ws[0] && ws[lstrlenW(ws) - 1] != '\n', "error string %u: %lu", codes[i], r);
    }
    CHECK((r = RasGetErrorStringW(0x7FFFFFFF, ws, 512)) == ERROR_INVALID_PARAMETER, "error string of an unknown code: %lu", r);
    CHECK((r = RasGetErrorStringW(ERROR_INVALID_SIZE, NULL, 512)) == ERROR_INVALID_PARAMETER, "error string, NULL buffer: %lu", r);
    lstrcpyW(ws, L"keep");
    CHECK((r = RasGetErrorStringW(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, ws, 10)) == ERROR_INSUFFICIENT_BUFFER && !lstrcmpW(ws, L"keep"), "error string, small buffer: %lu", r);
    int len = lstrlenW(L"The system could not find the phone book entry for this connection.");
    CHECK((r = RasGetErrorStringW(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, ws, len)) == ERROR_INSUFFICIENT_BUFFER, "error string, no room for the NUL: %lu", r);
    CHECK((r = RasGetErrorStringW(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, ws, len + 1)) == 0 && lstrlenW(ws) == len, "error string, exact size: %lu", r);
    CHECK((r = RasGetErrorStringA(ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, as, len)) == ERROR_INSUFFICIENT_BUFFER, "error string A, small: %lu", r);
    CHECK((r = RasGetErrorStringA(0x7FFFFFFF, as, sizeof as)) == ERROR_INVALID_PARAMETER, "error string A, unknown: %lu", r);

    /* statistics, projection, subentry handles: no handle names a connection */
    RAS_STATS stats = { sizeof stats };
    CHECK((r = RasGetConnectionStatistics(bogus, &stats)) == ERROR_INVALID_HANDLE, "statistics: %lu", r);
    CHECK((r = RasGetLinkStatistics(bogus, 1, &stats)) == ERROR_INVALID_HANDLE, "link statistics: %lu", r);
    CHECK((r = RasGetConnectionStatistics(bogus, NULL)) == ERROR_INVALID_PARAMETER, "statistics, NULL: %lu", r);
    stats.dwSize = 8;
    CHECK((r = RasGetConnectionStatistics(bogus, &stats)) == ERROR_INVALID_SIZE, "statistics, bad size: %lu", r);
    RASPPPIPW ip = { sizeof ip }; cb = sizeof ip;
    CHECK((r = RasGetProjectionInfoW(bogus, RASP_PppIp, &ip, &cb)) == ERROR_INVALID_HANDLE, "projection: %lu", r);
    CHECK((r = RasGetProjectionInfoA(bogus, RASP_PppIp, &ip, &cb)) == ERROR_INVALID_HANDLE, "projection A: %lu", r);
    CHECK((r = RasGetProjectionInfoW(bogus, RASP_PppIp, &ip, NULL)) == ERROR_INVALID_PARAMETER, "projection, NULL lpcb: %lu", r);
    HRASCONN sub = bogus;
    CHECK((r = RasGetSubEntryHandleW(bogus, 1, &sub)) == ERROR_INVALID_HANDLE && sub == bogus, "subentry handle: %lu", r);
    CHECK((r = RasGetSubEntryHandleA(bogus, 1, NULL)) == ERROR_INVALID_PARAMETER, "subentry handle, NULL: %lu", r);

    /* Autodial: settings persist (HKCU), no address maps to an entry */
    BOOL en = 7;
    CHECK((r = RasGetAutodialEnableW(4242, &en)) == 0 && en == FALSE, "autodial enable default: %lu en %d", r, en);
    CHECK((r = RasSetAutodialEnableW(4242, TRUE)) == 0, "autodial enable set: %lu", r);
    CHECK((r = RasGetAutodialEnableA(4242, &en)) == 0 && en == TRUE, "autodial enable read back: %lu en %d", r, en);
    CHECK((r = RasGetAutodialEnableW(4243, &en)) == 0 && en == FALSE, "autodial, another location: %lu en %d", r, en);
    CHECK((r = RasSetAutodialEnableA(4242, FALSE)) == 0 && RasGetAutodialEnableW(4242, &en) == 0 && en == FALSE, "autodial disable: %lu", r);
    CHECK((r = RasGetAutodialEnableW(0, NULL)) == ERROR_INVALID_PARAMETER, "autodial enable, NULL: %lu", r);
    DWORD v = 99, vcb = sizeof v;
    CHECK((r = RasGetAutodialParamW(RASADP_SavedAddressesLimit, &v, &vcb)) == 0 && vcb == 4 && v == 100, "param limit: %lu v %lu", r, v);
    v = 99; vcb = sizeof v;
    CHECK((r = RasGetAutodialParamA(RASADP_ConnectionQueryTimeout, &v, &vcb)) == 0 && v == 60, "param query timeout: %lu v %lu", r, v);
    v = 1;
    CHECK((r = RasSetAutodialParamW(RASADP_FailedConnectionTimeout, &v, sizeof v)) == 0, "set param: %lu", r);
    v = 99; vcb = sizeof v;
    CHECK(RasGetAutodialParamW(RASADP_FailedConnectionTimeout, &v, &vcb) == 0 && v == 1, "param read back: %lu", v);
    v = 5;
    RasSetAutodialParamA(RASADP_FailedConnectionTimeout, &v, sizeof v);
    vcb = 2;
    CHECK((r = RasGetAutodialParamW(RASADP_LoginSessionDisable, &v, &vcb)) == ERROR_BUFFER_TOO_SMALL && vcb == 4, "param, small buffer: %lu cb %lu", r, vcb);
    vcb = 4;
    CHECK((r = RasGetAutodialParamW(99, &v, &vcb)) == ERROR_INVALID_PARAMETER, "param, unknown key: %lu", r);
    CHECK((r = RasGetAutodialParamW(RASADP_LoginSessionDisable, NULL, &vcb)) == ERROR_INVALID_PARAMETER, "param, NULL value: %lu", r);
    CHECK((r = RasSetAutodialParamW(RASADP_LoginSessionDisable, &v, 2)) == ERROR_INVALID_SIZE, "set param, bad size: %lu", r);
    CHECK((r = RasSetAutodialParamW(99, &v, 4)) == ERROR_INVALID_PARAMETER, "set param, unknown key: %lu", r);
    RASAUTODIALENTRYW ade = { sizeof ade };
    cb = sizeof ade; n = 7;
    CHECK((r = RasGetAutodialAddressW(L"www.example.com", NULL, &ade, &cb, &n)) == ERROR_FILE_NOT_FOUND, "autodial address: %lu", r);
    CHECK((r = RasGetAutodialAddressA("www.example.com", NULL, NULL, &cb, &n)) == ERROR_FILE_NOT_FOUND, "autodial address A: %lu", r);
    DWORD resv = 0;
    CHECK((r = RasGetAutodialAddressW(L"www.example.com", &resv, &ade, &cb, &n)) == ERROR_INVALID_PARAMETER, "autodial address, reserved: %lu", r);
    CHECK((r = RasGetAutodialAddressW(NULL, NULL, &ade, &cb, &n)) == ERROR_INVALID_PARAMETER, "autodial address, NULL: %lu", r);
    ade.dwSize = 4;
    CHECK((r = RasGetAutodialAddressW(L"www.example.com", NULL, &ade, &cb, &n)) == ERROR_INVALID_SIZE, "autodial address, bad size: %lu", r);
    ade.dwSize = sizeof ade; lstrcpyW(ade.szEntry, L"My ISP");
    CHECK((r = RasSetAutodialAddressW(L"www.example.com", 0, &ade, sizeof ade, 1)) == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY, "map an address: %lu", r);
    CHECK((r = RasSetAutodialAddressW(L"www.example.com", 0, NULL, 0, 0)) == 0, "remove an address: %lu", r);
    CHECK((r = RasSetAutodialAddressA("www.example.com", 1, NULL, 0, 0)) == ERROR_INVALID_PARAMETER, "set address, reserved: %lu", r);
    ade.dwSize = 3;
    CHECK((r = RasSetAutodialAddressW(L"www.example.com", 0, &ade, sizeof ade, 1)) == ERROR_INVALID_SIZE, "set address, bad size: %lu", r);
    cb = 99; n = 7;
    CHECK((r = RasEnumAutodialAddressesW(NULL, &cb, &n)) == 0 && cb == 0 && n == 0, "enum addresses: %lu", r);
    cb = 99; n = 7;
    CHECK((r = RasEnumAutodialAddressesA(NULL, &cb, &n)) == 0 && cb == 0 && n == 0, "enum addresses A: %lu", r);
    CHECK((r = RasEnumAutodialAddressesW(NULL, NULL, &n)) == ERROR_INVALID_PARAMETER, "enum addresses, NULL: %lu", r);

    /* RasConnectionNotification flags (review 214 L2) */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK((r = RasConnectionNotificationW(INVALID_HANDLE_VALUE, ev, 0)) == ERROR_INVALID_PARAMETER, "notification, no flag: %lu", r);
    CHECK((r = RasConnectionNotificationW(INVALID_HANDLE_VALUE, ev, RASCN_BandwidthAdded)) == ERROR_INVALID_PARAMETER, "notification, bandwidth on every connection: %lu", r);
    CHECK((r = RasConnectionNotificationW(INVALID_HANDLE_VALUE, ev, 0x10000)) == ERROR_INVALID_PARAMETER, "notification, unknown flag: %lu", r);
    CHECK((r = RasConnectionNotificationW(bogus, ev, RASCN_BandwidthRemoved)) == ERROR_INVALID_HANDLE, "notification, bandwidth of a bogus connection: %lu", r);
    CloseHandle(ev);
}

int main(void)
{
    HMODULE m = LoadLibraryW(L"rasapi32.dll");
    CHECK(m, "LoadLibrary(rasapi32.dll): error %lu", GetLastError());
    if (!m) return 1;
    enumconnw EnumConnW = (enumconnw)GetProcAddress(m, "RasEnumConnectionsW");
    enumconna EnumConnA = (enumconna)GetProcAddress(m, "RasEnumConnectionsA");
    enumentw EnumEntW = (enumentw)GetProcAddress(m, "RasEnumEntriesW");
    enumenta EnumEntA = (enumenta)GetProcAddress(m, "RasEnumEntriesA");
    statusw StatusW = (statusw)GetProcAddress(m, "RasGetConnectStatusW");
    hangup HangUpW = (hangup)GetProcAddress(m, "RasHangUpW"), HangUpA = (hangup)GetProcAddress(m, "RasHangUpA");
    notify NotifyW = (notify)GetProcAddress(m, "RasConnectionNotificationW"), NotifyA = (notify)GetProcAddress(m, "RasConnectionNotificationA");
    CHECK(EnumConnW && EnumConnA && EnumEntW && EnumEntA && StatusW && HangUpW && HangUpA && NotifyW && NotifyA, "exports");
    if (fails) return 1;
    HRASCONN bogus = (HRASCONN)(ULONG_PTR)0x1234;

    /* RasEnumConnections: .NET's call (4 of its structs, the first dwSize set) and every ras.h version's size */
    static NETRASCONN net[4];
    DWORD cb = sizeof net, n = 4, r;
    net[0].dwSize = sizeof(NETRASCONN);
    r = EnumConnW((RASCONNW *)net, &cb, &n);
    CHECK(r == 0 && n == 0 && cb == 0, ".NET RASCONN (%u bytes): %lu, n %lu, cb %lu", (unsigned)sizeof(NETRASCONN), r, n, cb);
    CHECK(sizeof(NETRASCONN) == (sizeof(void *) == 8 ? 820 : 816), ".NET RASCONN size %u", (unsigned)sizeof(NETRASCONN));
    static RASCONNW cw[2];
    DWORD wsz[] = { sizeof(NETRASCONN), UP4(offsetof(RASCONNW, dwSubEntry) + 4), offsetof(RASCONNW, dwFlags), sizeof(RASCONNW),
        sizeof(RASCONNW) + 16 /* 0x601: guidCorrelationId */ };
    for (int i = 0; i < 5; i++) {
        cw[0].dwSize = wsz[i]; cb = sizeof cw; n = 7;
        r = EnumConnW(cw, &cb, &n);
        CHECK(r == 0 && n == 0 && cb == 0, "W size %lu: %lu, n %lu, cb %lu", wsz[i], r, n, cb);
    }
    cb = 0; n = 7;
    r = EnumConnW(NULL, &cb, &n);
    CHECK(r == 0 && n == 0 && cb == 0, "NULL buffer (size query): %lu, n %lu, cb %lu", r, n, cb);
    DWORD badsz[] = { 0, 4, sizeof(NETRASCONN) - 4, sizeof(RASCONNW) + 4, 0xFFFFFFFF };
    for (int i = 0; i < 5; i++) {
        cw[0].dwSize = badsz[i]; cb = sizeof cw; n = 7;
        r = EnumConnW(cw, &cb, &n);
        CHECK(r == ERROR_INVALID_SIZE && n == 7 && cb == sizeof cw, "bad size %lu: %lu (want 632), n %lu, cb %lu", badsz[i], r, n, cb);
    }
    cw[0].dwSize = sizeof(RASCONNW); n = 7;
    CHECK((r = EnumConnW(cw, NULL, &n)) == ERROR_INVALID_PARAMETER && n == 7, "NULL lpcb: %lu", r);
    cb = sizeof cw;
    CHECK((r = EnumConnW(cw, &cb, NULL)) == ERROR_INVALID_PARAMETER && cb == sizeof cw, "NULL lpcConnections: %lu", r);
    static RASCONNA ca[2];
    ca[0].dwSize = sizeof(RASCONNA); cb = sizeof ca; n = 7;
    r = EnumConnA(ca, &cb, &n);
    CHECK(r == 0 && n == 0 && cb == 0, "A: %lu, n %lu, cb %lu", r, n, cb);
    ca[0].dwSize = UP4(offsetof(RASCONNA, szPhonebook)); cb = sizeof ca; n = 7;   /* 0x400 */
    CHECK((r = EnumConnA(ca, &cb, &n)) == 0 && n == 0, "A 0x400 size: %lu", r);
    ca[0].dwSize = sizeof(RASCONNW); cb = sizeof ca; n = 7;   /* the W size is not an A size */
    CHECK((r = EnumConnA(ca, &cb, &n)) == ERROR_INVALID_SIZE && n == 7, "A with the W size: %lu", r);

    /* RasEnumEntries: no phonebook entries */
    static RASENTRYNAMEW ew[2];
    ew[0].dwSize = sizeof(RASENTRYNAMEW); cb = sizeof ew; n = 7;
    CHECK((r = EnumEntW(NULL, NULL, ew, &cb, &n)) == 0 && n == 0 && cb == 0, "entries W: %lu, n %lu, cb %lu", r, n, cb);
    ew[0].dwSize = UP4(offsetof(RASENTRYNAMEW, dwFlags)); cb = sizeof ew; n = 7;   /* 0x401 */
    CHECK((r = EnumEntW(NULL, NULL, ew, &cb, &n)) == 0 && n == 0, "entries W 0x401 size: %lu", r);
    ew[0].dwSize = 3; cb = sizeof ew; n = 7;
    CHECK((r = EnumEntW(NULL, NULL, ew, &cb, &n)) == ERROR_INVALID_SIZE && n == 7, "entries W bad size: %lu", r);
    CHECK((r = EnumEntW(NULL, NULL, ew, NULL, &n)) == ERROR_INVALID_PARAMETER, "entries W NULL lpcb: %lu", r);
    static RASENTRYNAMEA ea[2];
    ea[0].dwSize = sizeof(RASENTRYNAMEA); cb = sizeof ea; n = 7;
    CHECK((r = EnumEntA(NULL, NULL, ea, &cb, &n)) == 0 && n == 0 && cb == 0, "entries A: %lu, n %lu, cb %lu", r, n, cb);

    /* RasGetConnectStatus, RasHangUp: no handle names a connection */
    RASCONNSTATUSW st = { sizeof st };
    CHECK((r = StatusW(bogus, &st)) == ERROR_INVALID_HANDLE, "status of a bogus handle: %lu", r);
    st.dwSize = sizeof st + 44;   /* 0x601: two RASTUNNELENDPOINTs (20 bytes) and the substate */
    CHECK((r = StatusW(bogus, &st)) == ERROR_INVALID_HANDLE, "status, 0x601 size: %lu", r);
    st.dwSize = 5;
    CHECK((r = StatusW(bogus, &st)) == ERROR_INVALID_SIZE, "status, bad size: %lu", r);
    CHECK((r = HangUpW(bogus)) == ERROR_INVALID_HANDLE && (r = HangUpA(bogus)) == ERROR_INVALID_HANDLE, "hang up a bogus handle: %lu", r);

    /* RasConnectionNotification: every connection (INVALID_HANDLE_VALUE, .NET's call) registers; none ever changes */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK((r = NotifyW(INVALID_HANDLE_VALUE, ev, RASCN_Connection | RASCN_Disconnection)) == 0, "notification W: %lu", r);
    CHECK((r = NotifyA(INVALID_HANDLE_VALUE, ev, RASCN_Connection)) == 0, "notification A: %lu", r);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "the event stays unsignalled");
    CHECK((r = NotifyW(bogus, ev, RASCN_Disconnection)) == ERROR_INVALID_HANDLE, "notification on a bogus connection: %lu", r);
    CHECK((r = NotifyW(INVALID_HANDLE_VALUE, NULL, RASCN_Connection)) == ERROR_INVALID_PARAMETER, "notification without an event: %lu", r);
    CloseHandle(ev);

    test_static();
    if (!fails) printf("RASAPI32 OK\n");
    return fails != 0;
}
