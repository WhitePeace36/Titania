/* Steam bridge setup (src/steam.cpp), driven by tests/steambridge.sh: what a game's steam_api(64).dll reads.
 *   steambridge.exe set PID   HKCU\Software\Valve\Steam\ActiveProcess as Proton's prefix + steam.exe have it,
 *                             "pid" == PID; PID != 0: OpenProcess/GetExitCodeProcess say STILL_ACTIVE and the
 *                             client DLL named by SteamClientDll(64) loads (redirected to lsteamclient)
 *   steambridge.exe none      no key, no C:\Program Files (x86)\Steam\steamclient*.dll
 * Prints STEAMBRIDGE OK. */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf("%s ", #c); printf("" __VA_ARGS__); printf("\n"); } } while (0)

static int get_sz(HKEY k, const wchar_t *name, wchar_t *out, DWORD bytes)
{
    DWORD t = 0;
    LONG r = RegQueryValueExW(k, name, NULL, &t, (BYTE *)out, &bytes);
    return !r && t == REG_SZ;
}

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    const wchar_t *dir = L"C:\\Program Files (x86)\\Steam";
    HKEY k;
    if (!strcmp(argv[1], "none")) {
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k);
        CHECK(r == ERROR_FILE_NOT_FOUND, "ActiveProcess exists (%ld)", r);
        SetLastError(0xdeadbeef);
        DWORD a = GetFileAttributesW(L"C:\\Program Files (x86)\\Steam\\steamclient64.dll");
        CHECK(a == INVALID_FILE_ATTRIBUTES && (GetLastError() == ERROR_PATH_NOT_FOUND || GetLastError() == ERROR_FILE_NOT_FOUND),
              "steamclient64.dll is there (%lx, %lu)", a, GetLastError());
    } else if (!strcmp(argv[1], "set") && argc > 2) {
        DWORD want = (DWORD)strtoul(argv[2], NULL, 10);
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k);
        CHECK(!r, "no ActiveProcess key (%ld)", r);
        if (!r) {
            DWORD pid = 0xdeadbeef, t = 0, n = sizeof pid;
            r = RegQueryValueExW(k, L"pid", NULL, &t, (BYTE *)&pid, &n);
            CHECK(!r && t == REG_DWORD && n == 4 && pid == want, "pid %lu type %lu (r %ld), want %lu", pid, t, r, want);
            wchar_t v[MAX_PATH], exp[MAX_PATH];
            CHECK(get_sz(k, L"SteamPath", v, sizeof v) && !wcscmp(v, dir), "ActiveProcess SteamPath");
            CHECK(get_sz(k, L"SteamClientDll", v, sizeof v) && !wcscmp(v, L"C:\\Program Files (x86)\\Steam\\steamclient.dll"), "SteamClientDll %ls", v);
            CHECK(get_sz(k, L"SteamClientDll64", v, sizeof v) && !wcscmp(v, L"C:\\Program Files (x86)\\Steam\\steamclient64.dll"), "SteamClientDll64 %ls", v);
            /* what steam_api(64).dll does: the client of its own bitness */
            CHECK(get_sz(k, sizeof(void *) == 8 ? L"SteamClientDll64" : L"SteamClientDll", exp, sizeof exp), "client value");
            RegCloseKey(k);
            if (pid && pid != 0xdeadbeef) {
                HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
                DWORD code = 0;
                CHECK(p && GetExitCodeProcess(p, &code) && code == STILL_ACTIVE, "Steam's pid %lu: handle %p, exit code %lu", pid, p, code);
                if (p) CloseHandle(p);
                HMODULE m = LoadLibraryExW(exp, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
                CHECK(m != NULL, "LoadLibraryEx(%ls) failed (%lu)", exp, GetLastError());
                CHECK(m && GetProcAddress(m, "CreateInterface"), "no CreateInterface");
            } else {
                /* Steam not running: what steam_api sees for pid 0 */
                SetLastError(0xdeadbeef);
                CHECK(!OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "OpenProcess(0) %lu", GetLastError());
            }
        }
        r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, KEY_READ, &k);
        CHECK(!r, "no Steam key");
        if (!r) {
            wchar_t v[MAX_PATH];
            CHECK(get_sz(k, L"SteamPath", v, sizeof v) && !wcscmp(v, dir), "SteamPath");
            CHECK(get_sz(k, L"SteamExe", v, sizeof v) && !wcscmp(v, L"C:\\Program Files (x86)\\Steam\\steam.exe"), "SteamExe");
            RegCloseKey(k);
        }
    } else if (!strcmp(argv[1], "preset") && argc > 2) {
        /* re-check N2: a Windows Steam client's own values (written without a Steam game running) */
        HKEY a;
        CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
        CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &a, NULL));
        wchar_t exe[MAX_PATH]; DWORD pid = 1234;
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, exe, MAX_PATH);
        CHECK(!RegSetValueExW(k, L"SteamExe", 0, REG_SZ, (BYTE *)exe, (DWORD)(wcslen(exe) + 1) * 2));
        CHECK(!RegSetValueExW(a, L"pid", 0, REG_DWORD, (BYTE *)&pid, 4));
        CHECK(!RegSetValueExW(a, L"SteamClientDll64", 0, REG_SZ, (BYTE *)L"C:\\Steam2\\steamclient64.dll", 29 * 2));
        RegCloseKey(k); RegCloseKey(a);
    } else if (!strcmp(argv[1], "kept")) {
        CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k));
        DWORD pid = 0, t, n = 4; wchar_t v[MAX_PATH];
        CHECK(!RegQueryValueExW(k, L"pid", NULL, &t, (BYTE *)&pid, &n) && pid == 1234);
        CHECK(get_sz(k, L"SteamClientDll64", v, sizeof v) && !wcscmp(v, L"C:\\Steam2\\steamclient64.dll"));
        RegCloseKey(k);
    } else if (!strcmp(argv[1], "load-fails") && argc > 2) {
        /* re-check N3: a Windows Steam client that could not be redirected (no lsteamclient) keeps failing on an import
         * DLL Titania lacks instead of running its real code on stubs */
        SetLastError(0xdeadbeef);
        HMODULE m = LoadLibraryA(argv[2]);
        CHECK(!m && GetLastError() != 0xdeadbeef);
    } else return 2;
    if (!fails) printf("STEAMBRIDGE OK\n");
    return fails != 0;
}
