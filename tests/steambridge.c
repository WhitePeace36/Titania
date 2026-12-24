/* Steam bridge setup (src/steam.cpp), driven by tests/steambridge.sh: what a game's steam_api(64).dll reads.
 *   steambridge.exe set PID   HKCU\Software\Valve\Steam\ActiveProcess as Proton's prefix + steam.exe have it,
 *                             "pid" == PID; PID != 0: OpenProcess/GetExitCodeProcess say STILL_ACTIVE and the
 *                             client DLL named by SteamClientDll(64) loads (redirected to lsteamclient)
 *   steambridge.exe none      no key, no C:\Program Files (x86)\Steam\steamclient*.dll
 * Prints STEAMBRIDGE OK. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "linux_id.h"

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
        for (int vi = 0; vi < 2; vi++) {
            DWORD view = vi ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
            r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Valve\\Steam", 0, KEY_READ | view, &k);
            CHECK(r == ERROR_FILE_NOT_FOUND, "HKLM Steam exists in view %d (%ld)", vi, r);
            if (!r) RegCloseKey(k);
        }
        SetLastError(0xdeadbeef);
        DWORD a = GetFileAttributesW(L"C:\\Program Files (x86)\\Steam\\steamclient64.dll");
        CHECK(a == INVALID_FILE_ATTRIBUTES && (GetLastError() == ERROR_PATH_NOT_FOUND || GetLastError() == ERROR_FILE_NOT_FOUND),
              "steamclient64.dll is there (%lx, %lu)", a, GetLastError());
        SetLastError(0xdeadbeef);
        a = GetFileAttributesW(L"C:\\Program Files (x86)\\Steam\\steam.exe");
        CHECK(a == INVALID_FILE_ATTRIBUTES && (GetLastError() == ERROR_PATH_NOT_FOUND || GetLastError() == ERROR_FILE_NOT_FOUND),
              "steam.exe is there (%lx, %lu)", a, GetLastError());
    } else if (!strcmp(argv[1], "set") && argc > 2) {
        DWORD want = windows_id(strtoul(argv[2], NULL, 10));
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
        /* HKLM\Software\Valve\Steam\InstallPath in both 64-bit and 32-bit (WOW6432Node) views */
        for (int vi = 0; vi < 2; vi++) {
            DWORD view = vi ? KEY_WOW64_32KEY : KEY_WOW64_64KEY;
            r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Valve\\Steam", 0, KEY_READ | view, &k);
            CHECK(!r, "no HKLM Steam key in view %d (%ld)", vi, r);
            if (!r) {
                wchar_t v[MAX_PATH];
                CHECK(get_sz(k, L"InstallPath", v, sizeof v) && !wcscmp(v, dir), "HKLM InstallPath view %d: %ls", vi, v);
                RegCloseKey(k);
            }
        }
        r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\WOW6432Node\\Valve\\Steam", 0, KEY_READ | KEY_WOW64_64KEY, &k);
        CHECK(!r, "no HKLM WOW6432Node Steam key (%ld)", r);
        if (!r) {
            wchar_t v[MAX_PATH];
            CHECK(get_sz(k, L"InstallPath", v, sizeof v) && !wcscmp(v, dir), "HKLM WOW6432Node InstallPath");
            RegCloseKey(k);
        }
        if (argc > 3 && !strcmp(argv[3], "exe")) {
            DWORD a = GetFileAttributesW(L"C:\\Program Files (x86)\\Steam\\steam.exe");
            CHECK(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY), "steam.exe missing (%lx)", a);
        }
    } else if (!strcmp(argv[1], "preset") && argc > 2) {
        /* re-check N2: a Windows Steam client's own values (written without a Steam game running) */
        HKEY a, m;
        CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL));
        CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &a, NULL));
        CHECK(!RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Valve\\Steam", 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &m, NULL));
        wchar_t exe[MAX_PATH]; DWORD pid = 1234;
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, exe, MAX_PATH);
        CHECK(!RegSetValueExW(k, L"SteamExe", 0, REG_SZ, (BYTE *)exe, (DWORD)(wcslen(exe) + 1) * 2));
        CHECK(!RegSetValueExW(a, L"pid", 0, REG_DWORD, (BYTE *)&pid, 4));
        CHECK(!RegSetValueExW(a, L"SteamClientDll64", 0, REG_SZ, (BYTE *)L"C:\\Steam2\\steamclient64.dll", 29 * 2));
        CHECK(!RegSetValueExW(m, L"InstallPath", 0, REG_SZ, (BYTE *)L"C:\\Steam2", 10 * 2));
        RegCloseKey(k); RegCloseKey(a); RegCloseKey(m);
    } else if (!strcmp(argv[1], "kept") && argc > 3) {
        /* M3: SteamExe and HKLM InstallPath stay; ActiveProcess still follows the Linux Steam client (lsteamclient) */
        wchar_t v[MAX_PATH], want[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, want, MAX_PATH);
        CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, KEY_READ, &k));
        CHECK(get_sz(k, L"SteamExe", v, sizeof v) && !wcscmp(v, want));
        RegCloseKey(k);
        CHECK(!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k));
        DWORD pid = 0, t, n = 4;
        CHECK(!RegQueryValueExW(k, L"pid", NULL, &t, (BYTE *)&pid, &n) && pid == windows_id(strtoul(argv[2], NULL, 10)), "pid %lu", pid);
        CHECK(get_sz(k, L"SteamClientDll64", v, sizeof v) && !wcscmp(v, L"C:\\Program Files (x86)\\Steam\\steamclient64.dll"));
        RegCloseKey(k);
        CHECK(!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Valve\\Steam", 0, KEY_READ | KEY_WOW64_32KEY, &k));
        CHECK(get_sz(k, L"InstallPath", v, sizeof v) && !wcscmp(v, L"C:\\Steam2"));
        RegCloseKey(k);
    } else if (!strcmp(argv[1], "parent")) {
        /* Topic 438 (P0-2): launched via `titania --builtin steam -- steambridge.exe parent [exitcode]`:
         * verify InheritedFromUniqueProcessId is a Windows steam.exe parent with ActiveProcess\pid == ppid. */
        typedef LONG (WINAPI *ntqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
        typedef BOOL (WINAPI *qfpn_t)(HANDLE, DWORD, LPWSTR, DWORD *);
        ntqip_t pNtQIP = (ntqip_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
        qfpn_t pQFPN = (qfpn_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "QueryFullProcessImageNameW");
        CHECK(pNtQIP && pQFPN, "missing NtQueryInformationProcess or QueryFullProcessImageNameW");
        struct { ULONG_PTR ExitStatus; void *Peb; ULONG_PTR Aff; LONG Prio; ULONG_PTR Pid; ULONG_PTR Ppid; } pbi = { 0 };
        ULONG rlen = 0;
        CHECK(pNtQIP && pNtQIP(GetCurrentProcess(), 0 /* ProcessBasicInformation */, &pbi, sizeof pbi, &rlen) == 0 && pbi.Ppid > 1, "pbi ppid=%lu", (unsigned long)pbi.Ppid);
        DWORD ppid = (DWORD)pbi.Ppid;
        HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, ppid);
        if (!hp) hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ppid);
        CHECK(hp != NULL, "OpenProcess(ppid=%lu) failed (%lu)", ppid, GetLastError());
        if (hp) {
            wchar_t win_img[MAX_PATH] = { 0 };
            DWORD wlen = MAX_PATH;
            CHECK(pQFPN(hp, 0, win_img, &wlen) && !_wcsicmp(win_img, L"C:\\Program Files (x86)\\Steam\\steam.exe"),
                  "QueryFullProcessImageNameW=%ls", win_img);
            BYTE ntbuf[1024] = { 0 };
            ULONG ntlen = 0;
            CHECK(pNtQIP(hp, 27 /* ProcessImageFileName */, ntbuf, sizeof ntbuf, &ntlen) == 0, "NtQIP(27) failed");
            struct { USHORT Len, Max; wchar_t *Buf; } *us = (void *)ntbuf;
            const wchar_t *suffix = L"\\Program Files (x86)\\Steam\\steam.exe";
            size_t slen = wcslen(suffix), ulen = us->Len / 2;
            CHECK(us->Buf && ulen >= slen && !wcsncmp(us->Buf, L"\\Device\\HarddiskVolume", 22) &&
                  !_wcsicmp(us->Buf + ulen - slen, suffix),
                  "ProcessImageFileName=%ls", us->Buf ? us->Buf : L"(null)");
            /* C1 regression: verify parent's PEB->Ldr first InLoadOrderModuleList entry has live,
             * updated FullDllName/BaseDllName (steam.exe) on same-arch launches. */
            struct { ULONG_PTR ExitStatus; void *Peb; ULONG_PTR Aff; LONG Prio; ULONG_PTR Pid; ULONG_PTR Ppid; } ppbi = { 0 };
            if (pNtQIP(hp, 0, &ppbi, sizeof ppbi, &rlen) == 0 && ppbi.Peb) {
                void *ldr_ptr = NULL;
                SIZE_T got = 0;
                const SIZE_T peb_ldr_off = sizeof(void *) == 8 ? 0x18 : 0x0C;
                const SIZE_T ldr_list_off = sizeof(void *) == 8 ? 0x10 : 0x0C;
                const SIZE_T full_off = sizeof(void *) == 8 ? 0x48 : 0x24;
                const SIZE_T base_off = sizeof(void *) == 8 ? 0x58 : 0x2C;
                if (ReadProcessMemory(hp, (BYTE *)ppbi.Peb + peb_ldr_off, &ldr_ptr, sizeof ldr_ptr, &got) && ldr_ptr) {
                    void *first = NULL;
                    if (ReadProcessMemory(hp, (BYTE *)ldr_ptr + ldr_list_off, &first, sizeof first, &got) && first) {
                        struct { USHORT Len, Max; void *Buf; } fn = { 0 }, bn = { 0 };
                        wchar_t fbuf[MAX_PATH] = { 0 }, bbuf[MAX_PATH] = { 0 };
                        CHECK(ReadProcessMemory(hp, (BYTE *)first + full_off, &fn, sizeof fn, &got) && fn.Buf && fn.Len > 0 && fn.Len < sizeof fbuf, "read FullDllName");
                        CHECK(ReadProcessMemory(hp, (BYTE *)first + base_off, &bn, sizeof bn, &got) && bn.Buf && bn.Len > 0 && bn.Len < sizeof bbuf, "read BaseDllName");
                        if (fn.Buf && fn.Len < sizeof fbuf) {
                            CHECK(ReadProcessMemory(hp, fn.Buf, fbuf, fn.Len, &got) && !_wcsicmp(fbuf, L"C:\\Program Files (x86)\\Steam\\steam.exe"),
                                  "PEB->Ldr FullDllName=%ls", fbuf);
                        }
                        if (bn.Buf && bn.Len < sizeof bbuf) {
                            CHECK(ReadProcessMemory(hp, bn.Buf, bbuf, bn.Len, &got) && !_wcsicmp(bbuf, L"steam.exe"),
                                  "PEB->Ldr BaseDllName=%ls", bbuf);
                        }
                    }
                }
            }
            CloseHandle(hp);
        }
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k);
        CHECK(!r, "ActiveProcess missing (%ld)", r);
        if (!r) {
            DWORD pid = 0, t = 0, n = sizeof pid;
            CHECK(!RegQueryValueExW(k, L"pid", NULL, &t, (BYTE *)&pid, &n) && t == REG_DWORD && pid == ppid,
                  "ActiveProcess pid=%lu, want ppid=%lu", pid, ppid);
            RegCloseKey(k);
        }
        if (argc > 3) CHECK(!strcmp(argv[3], "arg with spaces"), "arg3=%s", argv[3]);
        if (!fails) printf("STEAMBRIDGE OK\n");
        if (fails) return 1;
        return argc > 2 ? atoi(argv[2]) : 0;
    } else if (!strcmp(argv[1], "load-fails") && argc > 2) {
        /* re-check N3 + Topic 523: a Windows Steam client that could not be redirected (no lsteamclient) keeps
         * failing cleanly on its missing import (tier0_s64.dll) with ERROR_MOD_NOT_FOUND instead of rewriting
         * tier0_s64.dll to ntdll.dll stubs or running DllMain. */
        SetEnvironmentVariableA("TT_STEAMCLIENT_DLLMAIN", NULL);
        SetLastError(0xdeadbeef);
        HMODULE m = LoadLibraryA(argv[2]);
        DWORD err = GetLastError();
        char dm[16] = "";
        CHECK(!m && err == ERROR_MOD_NOT_FOUND, "m=%p err=%lu", (void *)m, err);
        CHECK(GetEnvironmentVariableA("TT_STEAMCLIENT_DLLMAIN", dm, sizeof dm) == 0, "DllMain ran: %s", dm);
    } else if (!strcmp(argv[1], "load-dll-dir") && argc > 2) {
        /* Topic 523: LoadLibraryExA with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR (0x100) on a full path must still
         * find Proton's lsteamclient.dll when redirecting steamclient(64).dll. */
        char full[MAX_PATH] = "";
        DWORD n = GetFullPathNameA(argv[2], sizeof full, full, NULL);
        CHECK(n > 0 && n < sizeof full, "GetFullPathNameA(%s) failed", argv[2]);
        SetEnvironmentVariableA("TT_STEAMCLIENT_DLLMAIN", NULL);
        HMODULE m = LoadLibraryExA(full, NULL, 0x00000100 /* LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR */);
        CHECK(m != NULL, "LoadLibraryExA(%s, 0x100) failed (%lu)", full, GetLastError());
        if (m) {
            int (*ci)(void) = (int (*)(void))GetProcAddress(m, "CreateInterface");
            char dm[16] = "";
            CHECK(ci && ci() == 2, "CreateInterface not redirected (ci=%p)", (void *)ci);
            CHECK(GetEnvironmentVariableA("TT_STEAMCLIENT_DLLMAIN", dm, sizeof dm) == 0, "DllMain ran: %s", dm);
            FreeLibrary(m);
        }
    } else if (!strcmp(argv[1], "spawn-grandchild") && argc > 3) {
        /* Wave 643: bootstrapper launched by --builtin steam spawns a detached grandchild that
         * outlives the bootstrapper, then exits with argv[2]. */
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        typedef LONG (WINAPI *ntqip_t)(HANDLE, DWORD, void *, ULONG, ULONG *);
        ntqip_t pNtQIP = (ntqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
        struct { ULONG_PTR ExitStatus; void *Peb; ULONG_PTR Aff; LONG Prio; ULONG_PTR Pid; ULONG_PTR Ppid; } pbi = { 0 };
        ULONG rlen = 0;
        CHECK(pNtQIP && pNtQIP(GetCurrentProcess(), 0, &pbi, sizeof pbi, &rlen) == 0 && pbi.Ppid > 1, "NtQIP(0) failed");
        char exe[MAX_PATH] = "";
        DWORD n = GetModuleFileNameA(NULL, exe, sizeof exe);
        CHECK(n > 0 && n < sizeof exe, "GetModuleFileNameA failed");
        char cmd[1024];
        snprintf(cmd, sizeof cmd, "\"%s\" grandchild %lu \"%s\"", exe, (unsigned long)pbi.Ppid, argv[3]);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi),
              "CreateProcessA grandchild failed (%lu)", GetLastError());
        if (pi.hThread) CloseHandle(pi.hThread);
        if (pi.hProcess) CloseHandle(pi.hProcess);
        if (!fails) printf("STEAMBRIDGE OK\n");
        if (fails) return 1;
        return atoi(argv[2]);
    } else if (!strcmp(argv[1], "grandchild") && argc > 3) {
        /* Wave 643: detached grandchild verifies --builtin steam stayed alive & kept ActiveProcess\pid
         * set after the bootstrapper exited, then writes a marker file and exits. */
        DWORD steam_pid = (DWORD)strtoul(argv[2], NULL, 10);
        Sleep(350);
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, steam_pid);
        CHECK(hp != NULL, "OpenProcess(steam_pid=%lu) failed (%lu)", (unsigned long)steam_pid, GetLastError());
        if (hp) {
            DWORD ec = 0;
            CHECK(GetExitCodeProcess(hp, &ec) && ec == STILL_ACTIVE, "steam_pid exit code=%lu", (unsigned long)ec);
            CloseHandle(hp);
        }
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k);
        CHECK(!r, "ActiveProcess missing (%ld)", r);
        if (!r) {
            DWORD pid = 0, t = 0, sz = sizeof pid;
            CHECK(!RegQueryValueExW(k, L"pid", NULL, &t, (BYTE *)&pid, &sz) && t == REG_DWORD && pid == steam_pid,
                  "ActiveProcess pid=%lu, want steam_pid=%lu", (unsigned long)pid, (unsigned long)steam_pid);
            RegCloseKey(k);
        }
        HANDLE f = CreateFileA(argv[3], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            const char *msg = fails ? "GRANDCHILD FAIL\n" : "GRANDCHILD OK\n";
            DWORD wr = 0;
            WriteFile(f, msg, (DWORD)strlen(msg), &wr, NULL);
            CloseHandle(f);
        }
        return fails != 0;
    } else if (!strcmp(argv[1], "check-pid") && argc > 2) {
        /* Wave 643: verify HKCU\Software\Valve\Steam\ActiveProcess\pid equals expected value. */
        DWORD want = windows_id(strtoul(argv[2], NULL, 10));
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k);
        CHECK(!r, "ActiveProcess missing (%ld)", r);
        if (!r) {
            DWORD pid = 0xdeadbeefu, t = 0, sz = sizeof pid;
            CHECK(!RegQueryValueExW(k, L"pid", NULL, &t, (BYTE *)&pid, &sz) && t == REG_DWORD && pid == want,
                  "ActiveProcess pid=%lu, want %lu", (unsigned long)pid, (unsigned long)want);
            RegCloseKey(k);
        }
    } else if (!strcmp(argv[1], "xproc-open") && argc > 3) {
        /* Wave 643: non-Steam-env process in a prefix where ActiveProcess\pid was published can
         * OpenProcess(ActiveProcess\pid) via lazy tt_steam_presented_pid, while arbitrary host PIDs fail. */
        DWORD steam_pid = windows_id(strtoul(argv[2], NULL, 10));
        DWORD bogus_pid = windows_id(strtoul(argv[3], NULL, 10));
        LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam\\ActiveProcess", 0, KEY_READ, &k);
        CHECK(!r, "ActiveProcess missing (%ld)", r);
        if (!r) {
            DWORD pid = 0, t = 0, sz = sizeof pid;
            CHECK(!RegQueryValueExW(k, L"pid", NULL, &t, (BYTE *)&pid, &sz) && t == REG_DWORD && pid == steam_pid,
                  "ActiveProcess pid=%lu, want %lu", (unsigned long)pid, (unsigned long)steam_pid);
            RegCloseKey(k);
        }
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, steam_pid);
        CHECK(hp != NULL, "xproc OpenProcess(steam_pid=%lu) failed (%lu)", (unsigned long)steam_pid, GetLastError());
        if (hp) {
            DWORD ec = 0;
            CHECK(GetExitCodeProcess(hp, &ec) && ec == STILL_ACTIVE, "xproc steam_pid exit code=%lu", (unsigned long)ec);
            CloseHandle(hp);
        }
        HANDLE hb = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, bogus_pid);
        CHECK(hb == NULL, "xproc OpenProcess(bogus_pid=%lu) unexpectedly succeeded", (unsigned long)bogus_pid);
        if (hb) CloseHandle(hb);
        HANDLE h1 = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, windows_id(1));
        CHECK(h1 == NULL, "xproc OpenProcess(Linux' pid 1) unexpectedly succeeded");
        if (h1) CloseHandle(h1);
    } else return 2;
    if (!fails) printf("STEAMBRIDGE OK\n");
    return fails != 0;
}
