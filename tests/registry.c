/* Registry: create/set/query/enumerate/delete, A/W interop, persistence across processes. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)
/* RegNotifyChangeKeyValue: one-shot, filters, subtrees, deletion, synchronous waits */
static HKEY sync_key;
static DWORD WINAPI later_set(void *arg) { (void)arg; Sleep(150); DWORD v = 7; RegSetValueExW(sync_key, L"Late", 0, REG_DWORD, (BYTE *)&v, 4); return 0; }
static void test_notify(void)
{
    HKEY root, child;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaNotify");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNotify", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &root, NULL) == 0, "notify root");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    DWORD v = 1;
    CHECK(RegNotifyChangeKeyValue(root, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS, "notify async");
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "notify: no change yet");
    RegSetValueExW(root, L"A", 0, REG_DWORD, (BYTE *)&v, 4);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "notify: value set signals");
    RegSetValueExW(root, L"A", 0, REG_DWORD, (BYTE *)&v, 4);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "notify is one-shot");
    /* filters: a name watch ignores values, sees new subkeys */
    /* the first watch of a handle fixes the filter and the subtree of its later ones */
    RegCloseKey(root); RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNotify", 0, KEY_ALL_ACCESS, &root);
    CHECK(RegNotifyChangeKeyValue(root, FALSE, REG_NOTIFY_CHANGE_NAME, ev, TRUE) == ERROR_SUCCESS, "notify name");
    RegSetValueExW(root, L"B", 0, REG_DWORD, (BYTE *)&v, 4);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "name watch ignores values");
    RegCreateKeyExW(root, L"Child", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &child, NULL);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "name watch sees a new subkey");
    /* subtrees */
    RegCloseKey(root); RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNotify", 0, KEY_ALL_ACCESS, &root);
    CHECK(RegNotifyChangeKeyValue(root, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS, "notify no subtree");
    RegSetValueExW(child, L"C", 0, REG_DWORD, (BYTE *)&v, 4);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "without bWatchSubtree a child change is ignored");
    RegDeleteValueW(root, L"B");
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "deleting a value signals");
    RegCloseKey(root); RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNotify", 0, KEY_ALL_ACCESS, &root);
    CHECK(RegNotifyChangeKeyValue(root, TRUE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS, "notify subtree");
    RegSetValueExW(child, L"C", 0, REG_DWORD, (BYTE *)&v, 4);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "subtree watch sees a child change");
    /* deleting the watched key completes its notification */
    CHECK(RegNotifyChangeKeyValue(child, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS, "notify child");
    RegDeleteKeyW(root, L"Child");
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "deleting the key signals");
    RegCloseKey(child);
    /* synchronous */
    sync_key = root;
    HANDLE t = CreateThread(NULL, 0, later_set, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    CHECK(RegNotifyChangeKeyValue(root, FALSE, REG_NOTIFY_CHANGE_LAST_SET, NULL, FALSE) == ERROR_SUCCESS, "notify sync");
    CHECK(GetTickCount() - t0 >= 100, "sync notify waited for the change");
    WaitForSingleObject(t, INFINITE); CloseHandle(t);
    /* errors */
    CHECK(RegNotifyChangeKeyValue((HKEY)0x1234, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_INVALID_HANDLE, "notify bad key");
    CHECK(RegNotifyChangeKeyValue(root, FALSE, 0, ev, TRUE) == ERROR_SUCCESS, "notify no filter (Windows 11 accepts it)");
    CHECK(RegNotifyChangeKeyValue(root, FALSE, 0x100, ev, TRUE) == ERROR_INVALID_PARAMETER, "notify bad filter");
    CHECK(RegNotifyChangeKeyValue(root, FALSE, REG_NOTIFY_CHANGE_LAST_SET, NULL, TRUE) == ERROR_INVALID_PARAMETER, "notify async without event");
    CHECK(RegNotifyChangeKeyValue(root, FALSE, REG_NOTIFY_CHANGE_LAST_SET, (HANDLE)0x5678, TRUE) == ERROR_INVALID_HANDLE, "notify bad event");
    RegCloseKey(root);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaNotify");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaNotify");
    CloseHandle(ev);
}
/* ---- several processes on one registry ---- */
#define SHARED L"Software\\TitaniaShared"
static DWORD get_dword(HKEY k, const char *sub, const char *name);
static HANDLE spawn_self(const char *args)
{
    WCHAR self[MAX_PATH], cmd[MAX_PATH + 2048];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    swprintf(cmd, MAX_PATH + 2048, L"\"%ls\" %hs", self, args);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static DWORD run_self(const char *args)
{
    HANDLE p = spawn_self(args); DWORD code = 99;
    if (!p) return 98;
    WaitForSingleObject(p, 60000); GetExitCodeProcess(p, &code); CloseHandle(p);
    return code;
}
static void set_shared(const WCHAR *name, DWORD v)
{
    HKEY k;
    if (!RegCreateKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL)) { RegSetValueExW(k, name, 0, REG_DWORD, (BYTE *)&v, 4); RegCloseKey(k); }
}
static BOOL has_shared(const WCHAR *name)
{
    HKEY k; DWORD v, l = 4; BOOL ok = FALSE;
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, KEY_READ, &k)) { ok = !RegQueryValueExW(k, name, NULL, NULL, (BYTE *)&v, &l); RegCloseKey(k); }
    return ok;
}
static const WCHAR zeroed_str[] = L"This\0Breaks\0\0A\0Lot\0\0";   /* test_embedded_nul */
static int child_mode(int argc, char **argv)
{
    WCHAR name[64];
    if (!strcmp(argv[1], "child-nul")) {   /* the zeroed string as the parent stored it */
        WCHAR buf[64]; DWORD len = sizeof buf, type = 0;
        LONG r = RegGetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaNul", L"Zeroed", RRF_RT_ANY, &type, buf, &len);
        if (r || type != REG_SZ || len != sizeof zeroed_str || memcmp(buf, zeroed_str, len)) { printf("child-nul: r=%ld len=%lu\n", r, len); return 1; }
        return 0;
    }
    if (!strcmp(argv[1], "child-nop")) { HKEY k; RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ, &k); RegCloseKey(k); return 0; }   /* loads (and seeds) the registry */
    if (!strcmp(argv[1], "child-write")) { swprintf(name, 64, L"%hs", argv[2]); set_shared(name, 1); return 0; }   /* saved at exit */
    if (!strcmp(argv[1], "child-hold")) {   /* loads the registry, waits for the go file, then changes something else */
        swprintf(name, 64, L"%hs", argv[2]);
        HKEY k; RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ, &k); RegCloseKey(k);
        set_shared(name, 1);
        for (int i = 0; i < 600 && GetFileAttributesW(L"registry_go.flag") == INVALID_FILE_ATTRIBUTES; i++) Sleep(50);
        return 0;
    }
    if (!strcmp(argv[1], "child-many")) {   /* concurrent writers, each flushing every change */
        for (int i = 0; i < 20; i++) {
            swprintf(name, 64, L"w%hs_%d", argv[2], i);
            set_shared(name, (DWORD)i);
            HKEY k; if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, KEY_READ, &k)) { RegFlushKey(k); RegCloseKey(k); }
        }
        return 0;
    }
    if (!strcmp(argv[1], "child-wait")) {   /* a running process sees another one's change, without either exiting */
        swprintf(name, 64, L"%hs", argv[2]);
        for (int i = 0; i < 200; i++) { if (has_shared(name)) return 0; Sleep(50); }
        printf("child-wait: %s never appeared\n", argv[2]);
        return 1;
    }
    if (!strcmp(argv[1], "child-live")) {   /* writes, then keeps running until the go file appears */
        swprintf(name, 64, L"%hs", argv[2]); set_shared(name, 1);
        for (int i = 0; i < 600 && GetFileAttributesW(L"registry_go2.flag") == INVALID_FILE_ATTRIBUTES; i++) Sleep(50);
        return 0;
    }
    if (!strcmp(argv[1], "child-vol")) {   /* the volatile key: there (1) or not (0) */
        HKEY k; LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, SHARED L"\\Vol", 0, KEY_READ, &k);
        if (!r) RegCloseKey(k);
        return (r == 0) == (argv[2][0] == '1') ? 0 : 1;
    }
    if (!strcmp(argv[1], "child-restore")) {   /* restores SHARED from argv[3] for argv[2] ms (test_lookup_race) */
        DWORD end = GetTickCount() + (DWORD)atoi(argv[2]);
        HKEY k;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, KEY_ALL_ACCESS, &k)) return 1;
        while ((int)(end - GetTickCount()) > 0) RegRestoreKeyA(k, argv[3], 0);
        RegCloseKey(k);
        return 0;
    }
    if (!strcmp(argv[1], "child-delkey")) { swprintf(name, 64, SHARED L"\\%hs", argv[2]); return RegDeleteKeyW(HKEY_LOCAL_MACHINE, name) ? 1 : 0; }
    if (!strcmp(argv[1], "child-loaded")) {   /* a loaded hive is part of every process's registry */
        DWORD d = 0, l = 4;
        return RegGetValueW(HKEY_LOCAL_MACHINE, L"TitaniaLoaded\\Sub", L"Inner", RRF_RT_REG_DWORD, NULL, &d, &l) || d != 7;
    }
    if (!strcmp(argv[1], "child-renamed")) return get_dword(HKEY_CURRENT_USER, "Software\\TitaniaTrees\\dst2\\Renamed", "value") != 4;
    if (!strcmp(argv[1], "child-check")) {   /* every name given must be there, in a fresh process */
        for (int i = 2; i < argc; i++) { swprintf(name, 64, L"%hs", argv[i]); if (!has_shared(name)) { printf("child-check: %s missing\n", argv[i]); return 1; } }
        return 0;
    }
    return 2;
}
static void test_shared(void)
{
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
    HKEY k; if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ, &k)) { RegFlushKey(k); RegCloseKey(k); }
    DeleteFileW(L"registry_go.flag");
    /* lost update: a process that loaded the registry before another one wrote a key, and exits after
     * it, kept rewriting the whole hive from its snapshot (the 4Classic installer's HKLM keys vanished
     * when a child it had started earlier exited) */
    HANDLE hold = spawn_self("child-hold H");
    CHECK(hold != NULL, "spawn child-hold");
    Sleep(1000);   /* it has loaded the registry */
    CHECK(run_self("child-write B") == 0, "child-write B");
    CloseHandle(CreateFileW(L"registry_go.flag", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    if (hold) { WaitForSingleObject(hold, 60000); CloseHandle(hold); }
    DeleteFileW(L"registry_go.flag");
    CHECK(run_self("child-check H B") == 0, "both processes' keys survive (lost update)");
    /* this process: its own change, then another process's change shows up when a key is opened */
    set_shared(L"A", 1);
    CHECK(run_self("child-write C") == 0, "child-write C");
    CHECK(has_shared(L"C") && has_shared(L"A") && has_shared(L"B"), "reader sees the other process's change and keeps its own");
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, KEY_READ, &k)) { RegFlushKey(k); RegCloseKey(k); }
    CHECK(run_self("child-check A B C H") == 0, "flushed: all four in the file");
    /* a delete in one process reaches the others, and is not undone by a later save of ours */
    HANDLE d;
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, KEY_ALL_ACCESS, (HKEY *)&d)) { RegDeleteValueW((HKEY)d, L"H"); RegFlushKey((HKEY)d); RegCloseKey((HKEY)d); }
    CHECK(run_self("child-check H") == 1 && run_self("child-check A B C") == 0, "deleted value gone for other processes");
    /* concurrent writers */
    HANDLE w[4]; char a[32];
    for (int i = 0; i < 4; i++) { snprintf(a, sizeof a, "child-many %d", i); w[i] = spawn_self(a); }
    for (int i = 0; i < 4; i++) if (w[i]) { WaitForSingleObject(w[i], 60000); CloseHandle(w[i]); }
    char check[2048] = "child-check";
    for (int i = 0; i < 4; i++) for (int j = 0; j < 20; j++) { size_t n = strlen(check); snprintf(check + n, sizeof check - n, " w%d_%d", i, j); }
    CHECK(run_self(check) == 0, "four concurrent writers: all 80 values stored");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
}

/* Two processes changing the registry: a child sees what its parent wrote before CreateProcess, the
 * parent sees the child's changes after it exited, and neither one's exit overwrites the other's
 * changes (bug: each process wrote back the whole hive it had loaded at start, so an msiexec child's
 * uninstall was undone by its parent, and keys of other programs vanished). */
static DWORD dword_of(const char *name)
{
    DWORD d = 0, len = sizeof d;
    return RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare", name, RRF_RT_REG_DWORD, NULL, &d, &len) ? 0xFFFFFFFF : d;
}
static DWORD set_dword(const char *name, DWORD v) { return RegSetKeyValueA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare", name, REG_DWORD, &v, 4); }
static int share_tests(int argc, char **argv)
{
    if (!strcmp(argv[1], "share-child")) {
        CHECK(dword_of("Parent") == 1, "child does not see the parent's value");
        CHECK(set_dword("Child", 2) == 0, "child write");
        CHECK(RegDeleteKeyValueA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare", "Gone") == 0, "child delete");
        /* L4: reorder values in a subkey (delete First, re-add it after Second) */
        HKEY ok2;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare\\Ord", 0, KEY_ALL_ACCESS, &ok2)) {
            DWORD v = 1;
            RegDeleteValueA(ok2, "First");
            RegSetValueExA(ok2, "First", 0, REG_DWORD, (const BYTE *)&v, 4);
            RegCloseKey(ok2);
        }
        return ok ? 0 : 1;
    }
    if (!strcmp(argv[1], "share")) {
        RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare");
        RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare");
        set_dword("Parent", 1);
        set_dword("Gone", 9);
        {
            HKEY ok2; DWORD v1 = 1, v2 = 2;
            if (!RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare\\Ord", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &ok2, NULL)) {
                RegSetValueExA(ok2, "First", 0, REG_DWORD, (const BYTE *)&v1, 4);
                RegSetValueExA(ok2, "Second", 0, REG_DWORD, (const BYTE *)&v2, 4);
                RegCloseKey(ok2);
            }
        }
        char cmd[MAX_PATH + 32], self[MAX_PATH];
        GetModuleFileNameA(NULL, self, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" share-child", self);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD ec = 99;
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %lu", GetLastError());
        WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        CHECK(ec == 0, "child failed (%lu)", ec);
        CHECK(dword_of("Child") == 2, "parent does not see the child's value");
        CHECK(dword_of("Gone") == 0xFFFFFFFF, "parent still sees the value the child deleted");
        {
            HKEY ok2; char nm[32]; DWORD n = sizeof nm;
            if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare\\Ord", 0, KEY_READ, &ok2)) {
                CHECK(!RegEnumValueA(ok2, 0, nm, &n, NULL, NULL, NULL, NULL) && !strcmp(nm, "Second"), "parent reload order 0: %s", nm);
                n = sizeof nm;
                CHECK(!RegEnumValueA(ok2, 1, nm, &n, NULL, NULL, NULL, NULL) && !strcmp(nm, "First"), "parent reload order 1: %s", nm);
                RegCloseKey(ok2);
            } else CHECK(0, "parent open Ord");
        }
        set_dword("Parent2", 3);
        printf("%s\n", ok ? "REGISTRY SHARE OK" : "REGISTRY SHARE FAIL");
        return !ok;
    }
    /* share-verify: a third process, after both exited */
    CHECK(dword_of("Parent") == 1 && dword_of("Child") == 2 && dword_of("Parent2") == 3, "lost a value: %lu %lu %lu", dword_of("Parent"), dword_of("Child"), dword_of("Parent2"));
    CHECK(dword_of("Gone") == 0xFFFFFFFF, "the deleted value came back");
    {
        HKEY ok2; char nm[32]; DWORD n = sizeof nm;
        if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare\\Ord", 0, KEY_READ, &ok2)) {
            CHECK(!RegEnumValueA(ok2, 0, nm, &n, NULL, NULL, NULL, NULL) && !strcmp(nm, "Second"), "verify order 0: %s", nm);
            n = sizeof nm;
            CHECK(!RegEnumValueA(ok2, 1, nm, &n, NULL, NULL, NULL, NULL) && !strcmp(nm, "First"), "verify order 1: %s", nm);
            RegCloseKey(ok2);
        } else CHECK(0, "verify open Ord");
    }
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare");
    RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare");
    printf("%s\n", ok ? "REGISTRY SHARE VERIFY OK" : "REGISTRY SHARE VERIFY FAIL");
    return !ok;
}

/* REG_SZ data with embedded NULs keeps all its bytes when the hive is saved and read back (bug: the
 * stored text was cut at the first NUL, so RegFlushKey or any other process's save shortened it) */
static void test_embedded_nul(void)
{
    HKEY k; DWORD type, len; LONG r;
    const WCHAR *str = zeroed_str;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNul", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "nul key");
    CHECK(RegSetValueExW(k, L"Zeroed", 0, REG_SZ, (const BYTE *)str, sizeof zeroed_str) == 0, "set zeroed");
    CHECK(RegFlushKey(k) == 0, "flush");
    WCHAR buf[64]; len = sizeof buf;
    r = RegQueryValueExW(k, L"Zeroed", NULL, &type, (BYTE *)buf, &len);
    CHECK(r == 0 && type == REG_SZ && len == sizeof zeroed_str && !memcmp(buf, str, sizeof zeroed_str), "zeroed string: r=%ld len=%lu", r, len);
    CHECK(run_self("child-nul x") == 0, "zeroed string read back from the saved hive by another process");
    /* failing case: a buffer too small for all of it */
    len = 10;
    r = RegQueryValueExW(k, L"Zeroed", NULL, &type, (BYTE *)buf, &len);
    CHECK(r == ERROR_MORE_DATA && len == sizeof zeroed_str, "zeroed string size r=%ld len=%lu", r, len);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaNul");
}

/* RegGetValue expands REG_EXPAND_SZ data longer than 4096 characters (bug: the expansion went
 * through a 4096-character stack buffer and the rest was copied from past its end) */
static void test_getvalue_long_expand(void)
{
    enum { N = 5000 };
    static WCHAR src[N + 16], out[N + 64];
    HKEY k; DWORD type = 0, len; LONG r;
    wcscpy(src, L"%TITANIA_REG_X%");
    for (int i = 15; i < N; i++) src[i] = (WCHAR)('a' + i % 26);
    src[N] = 0;
    SetEnvironmentVariableW(L"TITANIA_REG_X", L"XY");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaLongExpand", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "long expand key");
    CHECK(RegSetValueExW(k, L"Long", 0, REG_EXPAND_SZ, (const BYTE *)src, (N + 1) * sizeof(WCHAR)) == 0, "set long expand");
    len = sizeof out;
    r = RegGetValueW(k, NULL, L"Long", RRF_RT_REG_SZ, &type, out, &len);
    BOOL same = r == 0 && out[0] == 'X' && out[1] == 'Y' && !wcscmp(out + 2, src + 15);
    CHECK(same && type == REG_SZ && len == (N + 1) * sizeof(WCHAR), "long expansion r=%ld len=%lu", r, len);
    /* failing case: a buffer too small for the expansion */
    len = 100 * sizeof(WCHAR);
    r = RegGetValueW(k, NULL, L"Long", RRF_RT_REG_SZ, &type, out, &len);
    CHECK(r == ERROR_MORE_DATA && len >= (N - 15 + 2 + 1) * sizeof(WCHAR), "long expansion, small buffer r=%ld len=%lu", r, len);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaLongExpand");
}

/* RegEnumValue with a too-small name or data buffer: ERROR_MORE_DATA, the name and its length are
 * left alone, the type and the data size are reported (Wine's test_enum_value; bug: the name length
 * was changed and on a data overflow the name was written) */
static void test_enum_value_overflow(void)
{
    HKEY k; LONG r; char value[20], data[30]; WCHAR valueW[20]; DWORD vc, dc, type;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaEnumOvf");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaEnumOvf", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "enum overflow key");
    CHECK(RegSetValueExA(k, "Test", 0, REG_SZ, (const BYTE *)"foobar", 7) == 0, "set Test");
    /* name too small */
    vc = 3; dc = 16; type = 1234; strcpy(value, "xxxxxxxxxx"); strcpy(data, "xxxxxxxxxx");
    r = RegEnumValueA(k, 0, value, &vc, NULL, &type, (BYTE *)data, &dc);
    CHECK(r == ERROR_MORE_DATA && vc == 3 && type == REG_SZ && dc == 7 && !strcmp(value, "xxxxxxxxxx"), "name overflow A: r=%ld vc=%lu dc=%lu type=%lu '%s'", r, vc, dc, type, value);
    vc = 0; dc = 16; type = 1234;
    r = RegEnumValueA(k, 0, value, &vc, NULL, &type, (BYTE *)data, &dc);
    CHECK(r == ERROR_MORE_DATA && vc == 0 && type == REG_SZ && dc == 7, "empty name buffer A: r=%ld vc=%lu dc=%lu", r, vc, dc);
    /* data too small */
    vc = 20; dc = 2; type = 1234; strcpy(value, "xxxxxxxxxx"); strcpy(data, "xxxxxxxxxx");
    r = RegEnumValueA(k, 0, value, &vc, NULL, &type, (BYTE *)data, &dc);
    CHECK(r == ERROR_MORE_DATA && vc == 20 && type == REG_SZ && dc == 7 && !strcmp(value, "xxxxxxxxxx") && !strcmp(data, "xxxxxxxxxx"),
          "data overflow A: r=%ld vc=%lu dc=%lu '%s'", r, vc, dc, value);
    /* W: name too small */
    vc = 2; dc = 40; type = 1234; wcscpy(valueW, L"xxxx");
    r = RegEnumValueW(k, 0, valueW, &vc, NULL, &type, (BYTE *)data, &dc);
    CHECK(r == ERROR_MORE_DATA && vc == 2 && type == REG_SZ && dc == 14 && !wcscmp(valueW, L"xxxx"), "name overflow W: r=%ld vc=%lu dc=%lu", r, vc, dc);
    /* no overflow */
    vc = 20; dc = 20; type = 1234;
    r = RegEnumValueA(k, 0, value, &vc, NULL, &type, (BYTE *)data, &dc);
    CHECK(r == 0 && vc == 4 && dc == 7 && type == REG_SZ && !strcmp(value, "Test") && !strcmp(data, "foobar"), "enum A: r=%ld vc=%lu dc=%lu", r, vc, dc);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaEnumOvf");
}

/* RegSetValueEx stores REG_SZ data as given, without adding a terminator (Wine's test_set_value: a
 * zero-byte string reads back as zero bytes; bug: two NUL bytes were appended); RegGetValue still
 * hands out a terminated string */
static void test_sz_stored_as_given(void)
{
    HKEY k; DWORD type, len; LONG r; WCHAR buf[8];
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaSzAsGiven", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "sz key");
    CHECK(RegSetValueExW(k, L"Empty", 0, REG_SZ, (const BYTE *)L"", 0) == 0, "set empty");
    len = sizeof buf;
    r = RegQueryValueExW(k, L"Empty", NULL, &type, (BYTE *)buf, &len);
    CHECK(r == 0 && type == REG_SZ && len == 0, "zero-byte REG_SZ: r=%ld len=%lu", r, len);
    CHECK(RegSetValueExA(k, "EmptyA", 0, REG_SZ, (const BYTE *)"", 0) == 0, "set empty A");
    len = sizeof buf;
    r = RegQueryValueExA(k, "EmptyA", NULL, &type, (BYTE *)buf, &len);
    CHECK(r == 0 && len == 0, "zero-byte REG_SZ via A: r=%ld len=%lu", r, len);
    CHECK(RegSetValueExW(k, L"NoTerm", 0, REG_SZ, (const BYTE *)L"abcX", 6) == 0, "set unterminated");
    memset(buf, 'x', sizeof buf); len = sizeof buf;
    r = RegQueryValueExW(k, L"NoTerm", NULL, &type, (BYTE *)buf, &len);
    CHECK(r == 0 && len == 6 && !memcmp(buf, L"abc", 6) && buf[3] == 0, "unterminated REG_SZ: r=%ld len=%lu", r, len);   /* terminated when there is room */
    /* RegGetValue: the terminator counts; failing case: no room for it */
    len = 6;
    r = RegGetValueW(k, NULL, L"NoTerm", RRF_RT_REG_SZ, &type, buf, &len);
    CHECK(r == ERROR_MORE_DATA && len == 8, "RegGetValue unterminated, small buffer: r=%ld len=%lu", r, len);
    memset(buf, 'x', sizeof buf); len = 8;
    r = RegGetValueW(k, NULL, L"NoTerm", RRF_RT_REG_SZ, &type, buf, &len);
    CHECK(r == 0 && len == 8 && !wcscmp(buf, L"abc"), "RegGetValue unterminated: r=%ld len=%lu", r, len);
    len = 0;
    CHECK(RegGetValueW(k, NULL, L"NoTerm", RRF_RT_REG_SZ, &type, NULL, &len) == 0 && len == 8, "RegGetValue size of unterminated: len=%lu", len);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaSzAsGiven");
}

/* Processes see each other's changes while they run, and RegNotifyChangeKeyValue reports changes of
 * other processes (bug: a process wrote its changes only at RegFlushKey, CreateProcess or exit, so a
 * launcher never saw what a running child wrote, and notifications came only from the own process) */
static BOOL child_running(HANDLE p) { DWORD c = 0; return GetExitCodeProcess(p, &c) && c == STILL_ACTIVE; }
static void test_live(void)
{
    HKEY k;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
    DeleteFileW(L"registry_go2.flag");
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "live key");
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(RegNotifyChangeKeyValue(k, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == 0, "notify for another process's change");
    HANDLE w = spawn_self("child-live L1");
    CHECK(w != NULL, "spawn child-live");
    CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "a running process's change signals a watcher in this one");
    BOOL seen = FALSE;
    for (int i = 0; i < 100 && !(seen = has_shared(L"L1")); i++) Sleep(50);
    CHECK(seen, "a running process's change is seen at once");
    CHECK(w && child_running(w), "(the writer is still running)");
    /* and the other way round: a running reader sees this process's change */
    HANDLE r = spawn_self("child-wait L2");
    Sleep(300);
    set_shared(L"L2", 2);
    DWORD code = 99;
    if (r) { WaitForSingleObject(r, 30000); GetExitCodeProcess(r, &code); CloseHandle(r); }
    CHECK(code == 0, "a running reader sees this process's change (%lu)", code);
    /* a subtree watch on a parent */
    CHECK(RegNotifyChangeKeyValue(HKEY_LOCAL_MACHINE, TRUE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == 0, "notify subtree of HKLM");
    CHECK(run_self("child-write L3") == 0, "child-write L3");
    CHECK(WaitForSingleObject(ev, 10000) == WAIT_OBJECT_0, "subtree watch sees another process's change");
    CloseHandle(CreateFileW(L"registry_go2.flag", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    if (w) { WaitForSingleObject(w, 30000); CloseHandle(w); }
    DeleteFileW(L"registry_go2.flag");
    CloseHandle(ev);
    RegCloseKey(k);
    /* a key another process deletes is gone for this process's handle too */
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, SHARED L"\\Doomed", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "doomed key");
    CHECK(run_self("child-delkey Doomed") == 0, "child-delkey");
    DWORD v = 1;
    LONG e = RegSetValueExW(k, L"x", 0, REG_DWORD, (BYTE *)&v, 4);
    CHECK(e == ERROR_KEY_DELETED || e == ERROR_INVALID_HANDLE, "write to a key another process deleted: %ld", e);
    /* the rest of what a deleted key answers ERROR_KEY_DELETED (Wine test_deleted_key; was ERROR_INVALID_HANDLE) */
    HKEY k2;
    CHECK(RegOpenKeyExW(k, L"x", 0, KEY_READ, &k2) == ERROR_KEY_DELETED, "open below a deleted key");
    CHECK(RegCreateKeyExW(k, L"x", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k2, NULL) == ERROR_KEY_DELETED, "create below a deleted key");
    CHECK(RegFlushKey(k) == ERROR_KEY_DELETED, "flush a deleted key");
    CHECK(RegDeleteKeyW(k, L"x") == ERROR_KEY_DELETED, "delete below a deleted key");
    CHECK(RegRenameKey(k, L"x", L"y") == ERROR_KEY_DELETED, "rename below a deleted key");
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
}

/* delete and rename look their key up under the hive lock (review 152 R1: the lookup ran before the
 * lock, so a key another process deleted while it held the lock was renamed as a dead node:
 * ERROR_KEY_DELETED from RegRenameKey on a live parent, which Windows never answers). The other
 * process holds the lock for long: RegRestoreKey of a few thousand keys, which also deletes X. */
static void test_lookup_race(void)
{
    HKEY k, src, s2; char file[MAX_PATH], tmp[MAX_PATH], arg[MAX_PATH + 32];
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\TitaniaRaceSrc"); RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaRaceSrc");
    CHECK(RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaRaceSrc", &src) == 0, "race: source key");
    for (int i = 0; i < 50; i++) { snprintf(arg, sizeof arg, "a%d", i); if (!RegCreateKeyA(src, arg, &s2)) RegCloseKey(s2); }
    CHECK(RegCreateKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaRaceTmp", &s2) == 0 && RegCopyTreeA(src, NULL, s2) == 0, "race: copy");
    for (int i = 0; i < 40; i++) { snprintf(arg, sizeof arg, "c%d", i); HKEY d; if (!RegCreateKeyA(src, arg, &d)) { RegCopyTreeA(s2, NULL, d); RegCloseKey(d); } }
    RegCloseKey(s2); RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\TitaniaRaceTmp"); RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaRaceTmp");
    GetTempPathA(MAX_PATH, tmp);
    snprintf(file, sizeof file, "%stitania_race.dat", tmp);
    DeleteFileA(file);
    CHECK(RegSaveKeyA(src, file, NULL) == 0, "race: save the source tree");
    RegCloseKey(src);
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "race: parent key");
    snprintf(arg, sizeof arg, "child-restore 1500 %s", file);
    HANDLE c = spawn_self(arg);
    CHECK(c != NULL, "race: spawn child-restore");
    int bad = 0, ok_n = 0, nf = 0;
    while (c && WaitForSingleObject(c, 0) == WAIT_TIMEOUT) {
        HKEY x;
        if (!RegCreateKeyW(k, L"X", &x)) RegCloseKey(x);
        RegDeleteKeyW(k, L"Y");
        LONG r = RegRenameKey(k, L"X", L"Y");
        if (r == 0) ok_n++; else if (r == ERROR_FILE_NOT_FOUND) nf++; else bad++;
        if (!RegCreateKeyW(k, L"X", &x)) RegCloseKey(x);
        r = RegDeleteKeyW(k, L"X");
        if (r && r != ERROR_FILE_NOT_FOUND) bad++;
    }
    if (c) CloseHandle(c);
    CHECK(!bad, "race: rename/delete while another process restores the parent: %d bad, %d ok, %d not found", bad, ok_n, nf);
    RegCloseKey(k);
    DeleteFileA(file);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\TitaniaRaceSrc"); RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaRaceSrc");
}

/* the prefix's files, through Z: */
static BOOL prefix_file(const char *name, char *out, size_t n)
{
    char p[MAX_PATH];
    if (!GetEnvironmentVariableA("TITANIA_PREFIX", p, sizeof p)) return FALSE;
    snprintf(out, n, "Z:%s/%s", p, name);
    for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
    return TRUE;
}
static LONGLONG file_size(const char *path)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    return GetFileAttributesExA(path, GetFileExInfoStandard, &a) ? ((LONGLONG)a.nFileSizeHigh << 32 | a.nFileSizeLow) : -1;
}
static BOOL file_has(const char *path, const char *text)
{
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    static char buf[4 << 20]; DWORD got = 0;
    ReadFile(f, buf, sizeof buf - 1, &got, NULL); CloseHandle(f);
    buf[got] = 0;
    return strstr(buf, text) != NULL;
}

/* REG_OPTION_VOLATILE: shared with other processes, never in the hive file, gone after a reboot;
 * only volatile keys below a volatile one (bug: the option was ignored and volatile keys were saved) */
static void test_volatile(void)
{
    HKEY k, v, c; DWORD disp;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, SHARED, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "vol parent");
    CHECK(RegCreateKeyExW(k, L"Vol", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &v, &disp) == 0 && disp == REG_CREATED_NEW_KEY, "volatile key");
    CHECK(RegSetValueExW(v, L"TitaniaVolatileValue", 0, REG_SZ, (const BYTE *)L"v", 4) == 0, "volatile value");
    CHECK(RegCreateKeyExW(v, L"Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, NULL) == ERROR_CHILD_MUST_BE_VOLATILE, "non-volatile below volatile");
    CHECK(RegCreateKeyExW(v, L"Sub\\Deeper", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, NULL) == ERROR_CHILD_MUST_BE_VOLATILE, "non-volatile path below volatile");
    CHECK(RegCreateKeyExW(v, L"Sub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &c, NULL) == 0, "volatile below volatile");
    RegCloseKey(c);
    CHECK(RegCreateKeyExW(v, L"Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, &disp) == 0 && disp == REG_OPENED_EXISTING_KEY, "existing volatile key opens without the option");
    RegCloseKey(c);
    CHECK(RegCreateKeyExW(k, L"Vol", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &c, &disp) == 0 && disp == REG_OPENED_EXISTING_KEY, "reopen volatile key");
    RegCloseKey(c);
    DWORD one = 1; RegSetValueExW(k, L"TitaniaStableValue", 0, REG_DWORD, (BYTE *)&one, 4);
    CHECK(run_self("child-vol 1") == 0, "another process sees the volatile key");
    /* compaction writes the hive file: the volatile key stays out of it, and stays */
    char hive[MAX_PATH], log[MAX_PATH];
    if (prefix_file("system.reg", hive, sizeof hive) && prefix_file("system.reg.log", log, sizeof log)) {
        static BYTE big[300 << 10];
        for (int i = 0; i < 4; i++) { big[0] = (BYTE)i; RegSetValueExW(k, L"Big", 0, REG_BINARY, big, sizeof big); }   /* the log passes 1 MiB */
        RegDeleteValueW(k, L"Big");
        for (int w = 0; w < 500 && file_size(log) >= (512 << 10); w++) Sleep(10);   /* wait for async bg compaction */
        CHECK(file_size(log) >= 0 && file_size(log) < (512 << 10), "the log was compacted (%lld bytes)", file_size(log));
        CHECK(file_has(hive, "TitaniaStableValue") && !file_has(hive, "TitaniaVolatileValue"), "volatile key not in the hive file");
        CHECK(run_self("child-vol 1") == 0, "volatile key survives compaction");
        /* a reboot: the log's boot id no longer matches */
        HANDLE f = CreateFileA(log, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        char head[128] = ""; DWORD got = 0;
        CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, head, sizeof head - 1, &got, NULL) && !strncmp(head, "TITANIA REGLOG 1 ", 17), "log header");
        char *boot = strchr(head + 17, ' ');
        if (f != INVALID_HANDLE_VALUE && boot) {
            boot++;
            for (char *b = boot; *b && *b != '\n'; b++) if (*b != '-') *b = '0';
            SetFilePointer(f, 0, NULL, FILE_BEGIN); DWORD put; WriteFile(f, head, got, &put, NULL);
        }
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        CHECK(run_self("child-vol 0") == 0, "volatile key gone after a reboot");
        CHECK(run_self("child-check TitaniaStableValue") == 0, "the rest of that log is kept");
    } else CHECK(0, "TITANIA_PREFIX not set");
    RegCloseKey(v);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
}

/* A writer that died while appending to the log: a record cut short is ended before the next one,
 * and complete records it wrote without telling the others (the counter) are not skipped (bug: the
 * next record was glued to the cut one and lost) */
static void append_log(const char *log, const char *text)
{
    HANDLE f = CreateFileA(log, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD put = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &put, NULL), "append to the log");
    CloseHandle(f);
}
static void test_crashed_writer(void)
{
    char log[MAX_PATH];
    if (!prefix_file("system.reg.log", log, sizeof log)) { CHECK(0, "TITANIA_PREFIX not set"); return; }
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
    set_shared(L"Before", 1);
    /* the stored path: a 32-bit process's HKLM\Software\TitaniaShared is Software\Wow6432Node\TitaniaShared */
    const char *phys = sizeof(void *) == 4 ? "Software\\\\Wow6432Node\\\\TitaniaShared" : "Software\\\\TitaniaShared";
    char rec[160];
    snprintf(rec, sizeof rec, "S 1 \"%s\" \"Ghost\"=dword:00000007\n", phys); append_log(log, rec);   /* complete, no counter bump */
    snprintf(rec, sizeof rec, "S 1 \"%s\" \"Cut\"=dwo", phys); append_log(log, rec);                  /* cut short */
    set_shared(L"After", 1);
    CHECK(run_self("child-check Before After Ghost") == 0, "records around a dead writer's are kept");
    CHECK(has_shared(L"Ghost"), "this process took the dead writer's complete record");
    CHECK(run_self("child-check Cut") == 1, "the cut record is dropped");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
}

/* Windows' rules for paths and buffer sizes (Wine's registry tests) */
static void test_rules(void)
{
    HKEY k, h; char name[32]; WCHAR wname[32]; DWORD nl;
    /* a subkey with a leading backslash: ERROR_BAD_PATHNAME, except below HKCR (bug: it was ignored) */
    h = (HKEY)0x1234;
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"\\Software", 0, KEY_READ, &h) == ERROR_BAD_PATHNAME && h == NULL, "open with leading backslash");
    CHECK(RegOpenKeyA(HKEY_CURRENT_USER, "\\Software", &h) == ERROR_BAD_PATHNAME, "RegOpenKey with leading backslash");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaRules", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0, "rules key");
    CHECK(RegCreateKeyExW(k, L"\\Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &h, NULL) == ERROR_BAD_PATHNAME, "create with leading backslash");
    CHECK(RegCreateKeyExW(k, L"Trailing\\\\", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &h, NULL) == 0, "trailing backslashes are fine");
    RegCloseKey(h);
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "\\", 0, KEY_READ, &h) == 0 && h != HKEY_CLASSES_ROOT, "HKCR skips a leading backslash");
    RegCloseKey(h);
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "", 0, KEY_READ, &h) == 0 && h == HKEY_CLASSES_ROOT, "predefined key without subkey: itself");
    CHECK(RegOpenKeyA(k, NULL, &h) == 0 && h == k, "RegOpenKey without subkey: the key passed");
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, NULL) == ERROR_INVALID_PARAMETER, "no result pointer");
    /* RegEnumKeyEx overflow: ERROR_MORE_DATA, the length stays as passed (bug: it was set to the needed size) */
    nl = 3;
    CHECK(RegEnumKeyExA(k, 0, name, &nl, NULL, NULL, NULL, NULL) == ERROR_MORE_DATA && nl == 3, "enum key overflow A: nl=%lu", nl);
    nl = 8;   /* "Trailing" needs 9 */
    CHECK(RegEnumKeyExW(k, 0, wname, &nl, NULL, NULL, NULL, NULL) == ERROR_MORE_DATA && nl == 8, "enum key overflow W: nl=%lu", nl);
    CHECK(RegEnumKeyW(k, 0, wname, 2) == ERROR_MORE_DATA, "RegEnumKey overflow");
    nl = 9; FILETIME ft = { 0, 0 };
    CHECK(RegEnumKeyExW(k, 0, wname, &nl, NULL, NULL, NULL, &ft) == 0 && nl == 8 && !wcscmp(wname, L"Trailing") && ft.dwHighDateTime, "enum key: nl=%lu", nl);
    CHECK(RegEnumKeyExW(k, 1, wname, &nl, NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS, "enum key end");
    /* RegGetValueA expands REG_EXPAND_SZ like the W version (bug: it returned the raw string) */
    SetEnvironmentVariableA("TITANIA_REG_A", "ansi");
    CHECK(RegSetValueExA(k, "Exp", 0, REG_EXPAND_SZ, (const BYTE *)"x%TITANIA_REG_A%y", 18) == 0, "set expand A");
    char buf[64]; DWORD type = 0, len = sizeof buf;
    LONG r = RegGetValueA(k, NULL, "Exp", RRF_RT_REG_SZ, &type, buf, &len);
    CHECK(r == 0 && type == REG_SZ && !strcmp(buf, "xansiy") && len == 18, "RegGetValueA expands: r=%ld '%s' len=%lu", r, buf, len);
    len = sizeof buf;
    r = RegGetValueA(k, NULL, "Exp", RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, &type, buf, &len);
    CHECK(r == 0 && type == REG_EXPAND_SZ && !strcmp(buf, "x%TITANIA_REG_A%y"), "RegGetValueA RRF_NOEXPAND: r=%ld '%s'", r, buf);
    len = 3;
    CHECK(RegGetValueA(k, NULL, "Exp", RRF_RT_REG_SZ, &type, buf, &len) == ERROR_MORE_DATA && len >= 7, "RegGetValueA expansion, small buffer: len=%lu", len);
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaRules");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaRules");
}

static DWORD get_dword(HKEY k, const char *sub, const char *name)
{
    DWORD d = 0, l = 4;
    return RegGetValueA(k, sub, name, RRF_RT_REG_DWORD, NULL, &d, &l) ? 0xFFFFFFFF : d;
}
static void put_dword(HKEY k, const char *sub, const char *name, DWORD v) { RegSetKeyValueA(k, sub, name, REG_DWORD, &v, 4); }

/* RegCopyTree, RegRenameKey, RegSaveKey(Ex)/RegRestoreKey, RegLoadKey/RegUnLoadKey, RegLoadAppKey,
 * RegReplaceKey, RegQueryMultipleValues, RegLoadMUIString, RegConnectRegistry, RegOpenUserClassesRoot,
 * the reflection calls, RegSetValueA (all missing before) */
static void test_trees(void)
{
    HKEY root, src, dst, k, h; LONG r; char buf[64]; DWORD size, type;
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaTrees"); RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTrees");
    CHECK(RegCreateKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTrees", &root) == 0, "trees root");
    RegCreateKeyA(root, "src", &src); RegCreateKeyA(root, "dst", &dst);
    /* RegSetValueA: the default value of a subkey */
    CHECK(RegSetValueA(src, NULL, REG_SZ, "data", 4) == 0, "RegSetValueA");
    CHECK(RegSetValueA(src, "subkey2", REG_SZ, "data3", 5) == 0, "RegSetValueA subkey");
    CHECK(RegSetValueA(src, NULL, REG_DWORD, "data", 4) == ERROR_INVALID_PARAMETER, "RegSetValueA wants REG_SZ");
    size = sizeof buf;
    CHECK(RegQueryValueA(src, "subkey2", buf, (LONG *)&size) == 0 && !strcmp(buf, "data3"), "RegSetValueA wrote '%s'", buf);
    RegSetValueExA(src, "value", 0, REG_SZ, (const BYTE *)"data2", 6);
    put_dword(src, "subkey2", "value", 4);
    RegCreateKeyA(src, "subkey3", &k); RegCloseKey(k);
    /* RegCopyTree */
    CHECK(RegCopyTreeA(src, "nonexistent", dst) == ERROR_FILE_NOT_FOUND, "RegCopyTree missing subkey");
    CHECK(RegCopyTreeA((HKEY)0x1234, NULL, dst) == ERROR_INVALID_HANDLE, "RegCopyTree bad source");
    CHECK(RegCopyTreeA(src, "subkey2", dst) == 0, "RegCopyTree subkey");
    size = sizeof buf;
    CHECK(RegQueryValueA(dst, NULL, buf, (LONG *)&size) == 0 && !strcmp(buf, "data3") && get_dword(dst, NULL, "value") == 4, "copied subkey '%s'", buf);
    CHECK(RegCopyTreeW(src, NULL, dst) == 0, "RegCopyTree all");
    size = sizeof buf;
    CHECK(RegQueryValueA(dst, NULL, buf, (LONG *)&size) == 0 && !strcmp(buf, "data") && get_dword(dst, "subkey2", "value") == 4, "copied tree");
    CHECK(RegOpenKeyA(dst, "subkey3", &k) == 0, "copied empty subkey"); RegCloseKey(k);
    CHECK(RegCopyTreeA(src, NULL, src) == 0, "copy into itself");
    /* RegRenameKey */
    CHECK(RegRenameKey(NULL, NULL, NULL) == ERROR_INVALID_PARAMETER && RegRenameKey(NULL, L"a", L"b") == ERROR_INVALID_HANDLE, "RegRenameKey arguments");
    CHECK(RegRenameKey(dst, L"unknown", L"x") == ERROR_FILE_NOT_FOUND, "RegRenameKey missing");
    CHECK(RegRenameKey(dst, NULL, NULL) == ERROR_INVALID_PARAMETER, "RegRenameKey no name");
    CHECK(RegRenameKey(dst, L"subkey2", L"subkey3") == ERROR_ACCESS_DENIED, "RegRenameKey onto an existing key");
    CHECK(RegRenameKey(dst, L"subkey2", L"Renamed") == 0 && get_dword(dst, "Renamed", "value") == 4 && get_dword(dst, "subkey2", "value") == 0xFFFFFFFF, "RegRenameKey subkey");
    CHECK(RegRenameKey(dst, NULL, L"dst2") == 0 && get_dword(root, "dst2\\Renamed", "value") == 4, "RegRenameKey itself");
    put_dword(dst, NULL, "AfterRename", 5);   /* the handle follows the key */
    CHECK(get_dword(root, "dst2", "AfterRename") == 5, "handle after rename");
    CHECK(run_self("child-renamed x") == 0, "another process sees the rename");
    /* RegQueryMultipleValues */
    VALENTA v[2] = { { (char *)"value" }, { (char *)"" } };
    char mbuf[64]; DWORD total = sizeof mbuf;
    r = RegQueryMultipleValuesA(src, v, 2, mbuf, &total);
    CHECK(r == 0 && total == 13 && v[0].ve_valuelen == 6 && v[0].ve_type == REG_SZ && !strcmp((char *)v[0].ve_valueptr, "data2") &&
          v[0].ve_valueptr == (DWORD_PTR)mbuf && v[1].ve_valueptr == (DWORD_PTR)(mbuf + 8) &&
          v[1].ve_valuelen == 5 && !strcmp((char *)v[1].ve_valueptr, "data"), "RegQueryMultipleValuesA r=%ld total=%lu", r, total);
    total = 4;
    CHECK(RegQueryMultipleValuesA(src, v, 2, mbuf, &total) == ERROR_MORE_DATA && total == 13, "RegQueryMultipleValues small buffer total=%lu", total);
    VALENTW vw[1] = { { (WCHAR *)L"missing" } };
    WCHAR wbuf[32]; total = sizeof wbuf;
    CHECK(RegQueryMultipleValuesW(src, vw, 1, wbuf, &total) == ERROR_FILE_NOT_FOUND, "RegQueryMultipleValues missing value");
    vw[0].ve_valuename = (WCHAR *)L"value"; total = sizeof wbuf;
    CHECK(RegQueryMultipleValuesW(src, vw, 1, wbuf, &total) == 0 && total == 12 && !wcscmp((WCHAR *)vw[0].ve_valueptr, L"data2"), "RegQueryMultipleValuesW");
    /* RegSaveKey / RegRestoreKey */
    char file[MAX_PATH], tmp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(file, sizeof file, "%stitania_hive.dat", tmp);
    DeleteFileA(file);
    CHECK(RegSaveKeyA(src, file, NULL) == 0, "RegSaveKey");
    CHECK(RegSaveKeyA(src, file, NULL) == ERROR_ALREADY_EXISTS, "RegSaveKey onto an existing file");
    CHECK(RegSaveKeyExA(src, file, NULL, 3) == ERROR_INVALID_PARAMETER, "RegSaveKeyEx flags");
    CHECK(RegSaveKeyA((HKEY)0x1234, "x.dat", NULL) == ERROR_INVALID_HANDLE, "RegSaveKey bad key");
    RegCreateKeyA(root, "restored", &k);
    put_dword(k, NULL, "Old", 1);
    RegCreateKeyA(k, "OldSub", &h); RegCloseKey(h);
    CHECK(RegRestoreKeyA(k, file, 0) == 0, "RegRestoreKey");
    size = sizeof buf;
    CHECK(get_dword(k, NULL, "Old") == 0xFFFFFFFF && RegOpenKeyA(k, "OldSub", &h) == ERROR_FILE_NOT_FOUND && get_dword(k, "subkey2", "value") == 4 &&
          RegQueryValueA(k, NULL, buf, (LONG *)&size) == 0 && !strcmp(buf, "data"), "restored contents replace the key's");
    CHECK(RegRestoreKeyA(k, "Z:\\nonexistent\\hive.dat", 0) == ERROR_FILE_NOT_FOUND, "RegRestoreKey missing file");
    RegCloseKey(k);
    /* RegLoadKey / RegUnLoadKey: a hive file below HKLM, changes written back */
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "TitaniaLoaded"); RegDeleteKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded");
    CHECK(RegLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded", "") == ERROR_INVALID_PARAMETER, "RegLoadKey without file");
    CHECK(RegLoadKeyA(root, "TitaniaLoaded", file) == ERROR_ACCESS_DENIED, "RegLoadKey below another key");   /* Win11 26100, q1440.hives.load.root_is_a_subkey */
    CHECK(RegLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded", file) == 0, "RegLoadKey");
    CHECK(RegLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded", file) == 0, "RegLoadKey twice");   /* Win11 26100, q1440.hive.HKLM_same_name_twice */
    CHECK(get_dword(HKEY_LOCAL_MACHINE, "TitaniaLoaded\\subkey2", "value") == 4, "loaded hive contents");
    CHECK(RegCreateKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded\\Sub", &k) == 0, "non-volatile key in a loaded hive");
    put_dword(k, NULL, "Inner", 7);
    RegCloseKey(k);
    CHECK(run_self("child-loaded x") == 0, "other processes see the loaded hive");
    CHECK(RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded") == 0, "RegUnLoadKey");
    CHECK(RegOpenKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded", &k) == ERROR_FILE_NOT_FOUND, "unloaded");
    CHECK(RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded") == ERROR_FILE_NOT_FOUND, "unload twice");
    CHECK(RegUnLoadKeyA(HKEY_USERS, ".Default") == ERROR_ACCESS_DENIED, "unload a system hive");
    CHECK(RegLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded", file) == 0 && get_dword(HKEY_LOCAL_MACHINE, "TitaniaLoaded\\Sub", "Inner") == 7, "changes were saved to the file");
    RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded");
    /* RegReplaceKey: a loaded hive's file is swapped */
    char newf[MAX_PATH], oldf[MAX_PATH];
    snprintf(newf, sizeof newf, "%stitania_hive_new.dat", tmp); snprintf(oldf, sizeof oldf, "%stitania_hive_old.dat", tmp);
    DeleteFileA(newf); DeleteFileA(oldf);
    CHECK(RegSaveKeyA(root, newf, NULL) == 0, "save for replace");
    CHECK(RegLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded", file) == 0, "load for replace");
    CHECK(RegReplaceKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded", newf, oldf) == 0, "RegReplaceKey");
    CHECK(RegReplaceKeyA(root, NULL, newf, oldf) == ERROR_INVALID_PARAMETER || RegReplaceKeyA(root, NULL, newf, oldf) == ERROR_FILE_NOT_FOUND, "RegReplaceKey on a key without its own file");
    RegUnLoadKeyA(HKEY_LOCAL_MACHINE, "TitaniaLoaded");
    CHECK(GetFileAttributesA(oldf) != INVALID_FILE_ATTRIBUTES, "the old file was kept");
    /* RegLoadAppKey: a private hive; a new file is created */
    char app[MAX_PATH];
    snprintf(app, sizeof app, "%stitania_app.dat", tmp);
    DeleteFileA(app);
    CHECK(RegLoadAppKeyA(app, &k, KEY_ALL_ACCESS, 0, 0) == 0, "RegLoadAppKey new file");
    CHECK(RegSetValueExA(k, "testkey", 0, REG_BINARY, (const BYTE *)"Hello", 6) == 0, "app key write");
    CHECK(RegCreateKeyA(k, "AppSub", &h) == 0, "app key subkey"); RegCloseKey(h);
    RegCloseKey(k);
    CHECK(RegLoadAppKeyA(app, &k, KEY_READ, 0, 0) == 0, "RegLoadAppKey again");
    size = sizeof buf;
    CHECK(RegGetValueA(k, NULL, "testkey", RRF_RT_REG_BINARY, NULL, buf, &size) == 0 && size == 6 && !strcmp(buf, "Hello"), "app key value kept");
    RegCloseKey(k);
    CHECK(RegLoadAppKeyA(app, &k, KEY_READ, 0, 1) == ERROR_INVALID_PARAMETER, "RegLoadAppKey reserved");
    CHECK(RegLoadAppKeyA(app, NULL, KEY_READ, 0, 0) == ERROR_INVALID_PARAMETER, "RegLoadAppKey no result");
    CHECK(RegOpenKeyA(HKEY_LOCAL_MACHINE, "AppKey", &h) == ERROR_FILE_NOT_FOUND, "an app key is not in the registry");
    /* RegLoadMUIString: "@file,-id" strings from user32ext.exe's string table (tests/user32ext.rc) */
    WCHAR dir[MAX_PATH], text[64]; GetCurrentDirectoryW(MAX_PATH, dir);
    RegSetValueExW(root, L"Mui", 0, REG_SZ, (const BYTE *)L"@user32ext.exe,-2", sizeof L"@user32ext.exe,-2");
    size = 0xdeadbeef;
    CHECK(RegLoadMUIStringW(root, L"Mui", NULL, 0, &size, 0, dir) == ERROR_MORE_DATA && size == 26, "RegLoadMUIString size %lu", size);
    size = 0;
    CHECK(RegLoadMUIStringW(root, L"Mui", text, sizeof text, &size, 0, dir) == 0 && size == 26 && !wcscmp(text, L"World string"), "RegLoadMUIString");
    CHECK(RegLoadMUIStringW(root, L"Mui", text, 4, &size, 0, dir) == ERROR_MORE_DATA, "RegLoadMUIString small buffer");
    CHECK(RegLoadMUIStringW(root, L"Mui", text, 8, NULL, 1 /* REG_MUI_STRING_TRUNCATE */, dir) == 0 && !wcscmp(text, L"Wor"), "RegLoadMUIString truncated");
    CHECK(RegLoadMUIStringW(root, L"Mui", text, 3, &size, 0, dir) == ERROR_INVALID_PARAMETER, "RegLoadMUIString odd size");
    CHECK(RegLoadMUIStringW(root, L"Mui", text, 8, &size, 1, dir) == ERROR_INVALID_PARAMETER, "RegLoadMUIString truncate with size");
    CHECK(RegLoadMUIStringA(root, "Mui", buf, sizeof buf, &size, 0, NULL) == ERROR_CALL_NOT_IMPLEMENTED, "RegLoadMUIStringA");
    RegSetValueExW(root, L"Mui", 0, REG_SZ, (const BYTE *)L"not a MUI string", sizeof L"not a MUI string");
    CHECK(RegLoadMUIStringW(root, L"Mui", text, sizeof text, &size, 0, dir) == ERROR_INVALID_DATA, "RegLoadMUIString plain string");
    RegSetValueExW(root, L"Mui", 0, REG_SZ, (const BYTE *)L"@nothere.dll,-2", sizeof L"@nothere.dll,-2");
    CHECK(RegLoadMUIStringW(root, L"Mui", text, sizeof text, &size, 0, dir) == ERROR_FILE_NOT_FOUND, "RegLoadMUIString missing file");
    RegSetValueExW(root, L"Mui", 0, REG_SZ, (const BYTE *)L"@user32ext.exe,-99", sizeof L"@user32ext.exe,-99");
    CHECK(RegLoadMUIStringW(root, L"Mui", text, sizeof text, &size, 0, dir) == ERROR_RESOURCE_NAME_NOT_FOUND, "RegLoadMUIString missing string");
    CHECK(RegLoadMUIStringW(root, L"NoValue", text, sizeof text, &size, 0, dir) == ERROR_FILE_NOT_FOUND, "RegLoadMUIString missing value");
    /* RegConnectRegistry: the local machine only */
    char comp[64]; DWORD cl = sizeof comp; GetComputerNameA(comp, &cl);
    char unc[80]; snprintf(unc, sizeof unc, "\\\\%s", comp);
    CHECK(RegConnectRegistryA(NULL, HKEY_LOCAL_MACHINE, &h) == 0 && h == HKEY_LOCAL_MACHINE, "RegConnectRegistry local");
    CHECK(RegConnectRegistryA(comp, HKEY_LOCAL_MACHINE, &h) == 0 && RegConnectRegistryA(unc, HKEY_USERS, &h) == 0, "RegConnectRegistry by name");
    CHECK(RegConnectRegistryA("\\\\no-such-machine", HKEY_LOCAL_MACHINE, &h) == ERROR_BAD_NETPATH, "RegConnectRegistry remote");
    /* RegOpenUserClassesRoot: HKCU\Software\Classes (Win11 26100 requires a valid token; NULL -> 87) */
    HANDLE ucr_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ucr_tok) && ucr_tok, "OpenProcessToken for RegOpenUserClassesRoot");
    CHECK(RegOpenUserClassesRoot(NULL, 0, KEY_READ | KEY_WRITE, &h) == ERROR_INVALID_PARAMETER, "RegOpenUserClassesRoot NULL token");
    CHECK(RegOpenUserClassesRoot(ucr_tok, 0, KEY_READ | KEY_WRITE, &h) == 0, "RegOpenUserClassesRoot");   /* (its rights: the handle is checked once a descriptor is stored) */
    put_dword(h, NULL, "TitaniaUcr", 3);
    CHECK(get_dword(HKEY_CURRENT_USER, "Software\\Classes", "TitaniaUcr") == 3, "user classes root is HKCU\\Software\\Classes");
    RegDeleteValueA(h, "TitaniaUcr"); RegCloseKey(h);
    CHECK(RegOpenUserClassesRoot(ucr_tok, 1, KEY_READ, &h) == ERROR_INVALID_PARAMETER, "RegOpenUserClassesRoot options");
    CloseHandle(ucr_tok);
    /* reflection: none (Win11 26100 unconditionally returns 0 and sets TRUE) */
    BOOL dis = FALSE;
    CHECK(RegDisableReflectionKey(root) == 0 && RegEnableReflectionKey(root) == 0 && RegQueryReflectionKey(root, &dis) == 0 && dis, "reflection calls");
    dis = FALSE;
    CHECK(RegQueryReflectionKey((HKEY)0x1234, &dis) == 0 && dis, "reflection bad key");
    DeleteFileA(file); DeleteFileA(newf); DeleteFileA(oldf); DeleteFileA(app);
    RegCloseKey(src); RegCloseKey(dst); RegCloseKey(root);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaTrees"); RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTrees");
}

/* RegOverridePredefKey redirects a predefined key of this process (it was a stub that did nothing) */
static void test_override(void)
{
    HKEY k, h; DWORD v = 5;
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaOverride"); RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaOverride");
    CHECK(RegCreateKeyA(HKEY_CURRENT_USER, "Software\\TitaniaOverride", &k) == 0, "override target");
    CHECK(RegOverridePredefKey(HKEY_LOCAL_MACHINE, k) == 0, "RegOverridePredefKey");
    CHECK(RegSetKeyValueA(HKEY_LOCAL_MACHINE, "Software\\Captured", "V", REG_DWORD, &v, 4) == 0, "write through the override");
    CHECK(RegOverridePredefKey(HKEY_LOCAL_MACHINE, NULL) == 0, "restore");
    CHECK(get_dword(k, "Software\\Captured", "V") == 5, "the write landed below the override key");
    CHECK(RegOpenKeyA(HKEY_LOCAL_MACHINE, "Software\\Captured", &h) == ERROR_FILE_NOT_FOUND, "not in the real HKLM");
    CHECK(RegOpenKeyA(HKEY_LOCAL_MACHINE, "Software\\Microsoft", &h) == 0, "HKLM is back"); RegCloseKey(h);
    CHECK(RegOverridePredefKey((HKEY)0x1234, k) == ERROR_INVALID_HANDLE, "override a non-predefined key");
    CHECK(RegOverridePredefKey(HKEY_CURRENT_USER, (HKEY)0x1234) == ERROR_INVALID_HANDLE, "override with a bad key");
    RegCloseKey(k);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaOverride"); RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaOverride");
}

/* ---- WOW64 registry views (Windows 7+): HKLM\Software is Software\Wow6432Node for 32-bit programs,
 * apart from the shared keys; Classes is shared apart from CLSID, Interface, DirectShow, Media Type and
 * MediaFoundation. Before, both architectures shared one view: a 32-bit program read the 64-bit
 * keys (and .NET's 64-bit InstallRoot), and installers registered in the wrong place. ---- */
#define PTR (int)(sizeof(void *) * 8)
static DWORD view_value(HKEY root, const char *name, DWORD flags)
{
    HKEY k; DWORD v = 0, l = 4;
    if (RegOpenKeyExA(root, name, 0, flags | KEY_READ, &k)) return 0;
    if (RegQueryValueExA(k, "value", NULL, NULL, (BYTE *)&v, &l)) v = 0;
    RegCloseKey(k);
    return v;
}
#define CHECK_VIEW(root, name, flags, want) do { DWORD got_ = view_value(root, name, flags); \
    CHECK(got_ == (DWORD)(want), "view %s flags %#lx: %lu, want %lu", name, (unsigned long)(flags), got_, (unsigned long)(want)); } while (0)
static BOOL enum_has(HKEY root, const char *sub, DWORD flags, const char *want)
{
    HKEY k; char n[256]; BOOL found = FALSE;
    if (RegOpenKeyExA(root, sub, 0, flags | KEY_READ, &k)) return FALSE;
    for (DWORD i = 0; !RegEnumKeyA(k, i, n, sizeof n); i++) if (!lstrcmpiA(n, want)) found = TRUE;
    RegCloseKey(k);
    return found;
}
static void put_view(HKEY root, const char *sub, DWORD flags, DWORD v)
{
    HKEY k;
    CHECK(!RegCreateKeyExA(root, sub, 0, NULL, 0, KEY_ALL_ACCESS | flags, NULL, &k, NULL), "create %s flags %#lx", sub, (unsigned long)flags);
    RegSetValueExA(k, "value", 0, REG_DWORD, (BYTE *)&v, 4);
    RegCloseKey(k);
}
static void test_wow64(void)
{
    HKEY k, k32, k64; LONG r; DWORD n;
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow"); RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow", KEY_WOW64_64KEY, 0);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWow"); RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWow", KEY_WOW64_64KEY, 0);
    /* the two views of one path are two keys (Wine's test_redirection) */
    put_view(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_64KEY, 64);
    put_view(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_32KEY, 32);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", 0, PTR);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_64KEY, 64);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_32KEY, 32);
    /* an explicit Wow6432Node is the 32-bit key in every view, never redirected twice */
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWow\\Test", 0, 32);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWow\\Test", KEY_WOW64_64KEY, 32);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432NODE\\TitaniaWow\\Test", KEY_WOW64_32KEY, 32);
    /* relative opens: the full path is redirected, also below a 64-bit handle */
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ, &k), "open Software");
    CHECK_VIEW(k, "TitaniaWow\\Test", 0, PTR);
    CHECK_VIEW(k, "TitaniaWow\\Test", KEY_WOW64_32KEY, 32);
    CHECK_VIEW(k, "Wow6432Node\\TitaniaWow\\Test", 0, PTR == 32 ? 0 : 32);   /* 32-bit: k is Wow6432Node already */
    RegCloseKey(k);
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ | KEY_WOW64_64KEY, &k64), "open Software 64");
    CHECK_VIEW(k64, "TitaniaWow\\Test", 0, 64);   /* a handle's view is inherited (Windows 8+) */
    CHECK_VIEW(k64, "TitaniaWow\\Test", KEY_WOW64_32KEY, 32);
    CHECK_VIEW(k64, "Wow6432Node\\TitaniaWow\\Test", 0, 32);
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow", 0, KEY_READ | KEY_WOW64_64KEY, &k), "open 64 subkey");
    CHECK_VIEW(k, "Test", KEY_WOW64_32KEY, 32);   /* below a 64-bit key that is not Software itself */
    CHECK_VIEW(k, "Test", 0, 64);
    RegCloseKey(k);
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ | KEY_WOW64_32KEY, &k32), "open Software 32");
    CHECK_VIEW(k32, "TitaniaWow\\Test", 0, 32);
    CHECK_VIEW(k32, "TitaniaWow\\Test", KEY_WOW64_64KEY, 32);   /* k32 is Wow6432Node: nothing to undo */
    CHECK_VIEW(k32, "Wow6432Node\\TitaniaWow\\Test", 0, 0);
    /* RegEnumKey of HKLM\Software: Wow6432Node in the 64-bit view only */
    CHECK(enum_has(HKEY_LOCAL_MACHINE, "Software", KEY_WOW64_64KEY, "Wow6432Node"), "64-bit view lists Wow6432Node");
    CHECK(!enum_has(HKEY_LOCAL_MACHINE, "Software", KEY_WOW64_32KEY, "Wow6432Node"), "32-bit view does not list Wow6432Node");
    CHECK(enum_has(HKEY_LOCAL_MACHINE, "Software", 0, "Wow6432Node") == (PTR == 64), "native view of Software");
    CHECK(enum_has(k32, NULL, 0, "TitaniaWow") && enum_has(k64, NULL, 0, "TitaniaWow"), "both views list their own key");
    n = 0; CHECK(!RegQueryInfoKeyA(k32, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL) && n >= 1, "32-bit Software subkeys %lu", n);
    RegCloseKey(k32); RegCloseKey(k64);
    /* RegGetValue: RRF_SUBKEY_WOW6432KEY / WOW6464KEY pick the view; both are invalid (Windows 10) */
    n = 4; DWORD v = 0;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", "value", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6432KEY, NULL, &v, &n) && v == 32, "RegGetValue 32: %lu", v);
    n = 4; v = 0;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", "value", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, NULL, &v, &n) && v == 64, "RegGetValue 64: %lu", v);
    n = 4; v = 7;
    CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", "value", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6432KEY | RRF_SUBKEY_WOW6464KEY, NULL, &v, &n) == ERROR_INVALID_PARAMETER && v == 7, "RegGetValue both views");
    CHECK(RegGetValueA(HKEY_LOCAL_MACHINE, NULL, "value", RRF_RT_ANY | RRF_SUBKEY_WOW6432KEY | RRF_SUBKEY_WOW6464KEY, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "RegGetValue both views, no subkey");
    /* failures stay failures in either view */
    k = (HKEY)0x1234;
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Missing", 0, KEY_READ | KEY_WOW64_32KEY, &k) == ERROR_FILE_NOT_FOUND && !k, "missing 32-bit key");
    CHECK(RegOpenKeyExA((HKEY)(ULONG_PTR)0xDEAD0, "Software", 0, KEY_READ | KEY_WOW64_32KEY, &k) == ERROR_INVALID_HANDLE, "bad handle, 32-bit view");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ | KEY_WOW64_64KEY, NULL) == ERROR_INVALID_PARAMETER, "no result pointer, 64-bit view");
    /* RegDeleteKeyEx deletes the key of its view only */
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_32KEY, 0) == 0, "delete 32-bit key");
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_32KEY, 0);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_64KEY, 64);
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_32KEY, 0) == ERROR_FILE_NOT_FOUND, "delete 32-bit key again");
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow", KEY_WOW64_64KEY, 0) == ERROR_ACCESS_DENIED, "delete 64-bit key with a subkey");
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow\\Test", KEY_WOW64_64KEY, 0) == 0, "delete 64-bit key");
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow", KEY_WOW64_64KEY, 0) == 0 &&
          RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow", KEY_WOW64_32KEY, 0) == 0, "delete both roots");
    /* a key created through a 32-bit handle without flags stays in its view (RegDeleteKey on the handle) */
    CHECK(!RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow2", 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &k, NULL), "create 32");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaWow2", 0, KEY_READ | KEY_WOW64_64KEY, &k64) == ERROR_FILE_NOT_FOUND, "not in the 64-bit view");
    CHECK(RegDeleteKeyA(k, "") == 0, "RegDeleteKey(handle, \"\")");
    RegCloseKey(k);
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWow2", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "deleted from Wow6432Node");

    /* shared keys: one key in both views, also through an explicit Wow6432Node in the 32-bit view */
    put_view(HKEY_LOCAL_MACHINE, "Software\\Policies\\TitaniaWow", KEY_WOW64_32KEY, 5);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Policies\\TitaniaWow", KEY_WOW64_64KEY, 5);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Policies\\TitaniaWow", KEY_WOW64_32KEY, 5);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Policies\\TitaniaWow", KEY_WOW64_64KEY, 0);   /* literal there */
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Policies\\TitaniaWow", KEY_WOW64_32KEY, 0);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Policies\\TitaniaWow", KEY_WOW64_64KEY, 0);
    put_view(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts\\TitaniaWow", KEY_WOW64_64KEY, 6);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts\\TitaniaWow", KEY_WOW64_32KEY, 6);
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ | KEY_WOW64_32KEY, &k), "NT CurrentVersion 32");
    CHECK_VIEW(k, "Fonts\\TitaniaWow", 0, 6);   /* relative below the 32-bit CurrentVersion: back to the shared key */
    RegCloseKey(k);
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Fonts\\TitaniaWow", KEY_WOW64_64KEY, 0);
    /* not shared: a sibling whose name only starts like a shared key */
    put_view(HKEY_LOCAL_MACHINE, "Software\\PoliciesX\\TitaniaWow", KEY_WOW64_32KEY, 8);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\PoliciesX\\TitaniaWow", KEY_WOW64_64KEY, 8);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\PoliciesX"); RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\PoliciesX", KEY_WOW64_64KEY, 0);

    /* Classes: shared, except the redirected keys (Wine's test_redirection, Classes part) */
    put_view(HKEY_LOCAL_MACHINE, "Software\\Classes\\TitaniaWow", KEY_WOW64_64KEY, 64);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Classes\\TitaniaWow", KEY_WOW64_32KEY, 64);
    CHECK_VIEW(HKEY_CLASSES_ROOT, "TitaniaWow", KEY_WOW64_32KEY, 64);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Classes\\Wow6432Node\\TitaniaWow", KEY_WOW64_32KEY, 64);   /* the shared key */
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Classes\\Wow6432Node\\TitaniaWow", KEY_WOW64_64KEY, 0);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Classes\\TitaniaWow", KEY_WOW64_32KEY, 64);
    /* bug: the 32-bit view opened Software\Wow6432Node\Classes itself as Classes\Wow6432Node (only the
     * redirected subkeys); Windows gives the shared Classes (Wine's test_redirection, Windows 8+) */
    CHECK(enum_has(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Classes", KEY_WOW64_32KEY, ".txt"), "32-bit Wow6432Node\\Classes is the shared Classes");
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node", 0, KEY_READ | KEY_WOW64_32KEY, &k32), "open Wow6432Node 32");
    CHECK(enum_has(k32, "Classes", 0, ".txt") && enum_has(k32, "Classes", 0, "TitaniaWow"), "stepwise 32-bit Wow6432Node\\Classes");
    RegCloseKey(k32);
    /* bug: in the 64-bit view Software\Wow6432Node\Classes was a key of its own, so a 64-bit installer's
     * explicit Software\Wow6432Node\Classes\CLSID\{x} never reached 32-bit COM; on Windows it is the link
     * to Classes\Wow6432Node (Wine's test_redirection) */
    CHECK(enum_has(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Classes", KEY_WOW64_64KEY, "CLSID") &&
          !enum_has(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Classes", KEY_WOW64_64KEY, ".txt"), "64-bit Wow6432Node\\Classes is Classes\\Wow6432Node");
    put_view(HKEY_LOCAL_MACHINE, "software\\WOW6432NODE\\classes\\CLSID\\TitaniaWowF1", KEY_WOW64_64KEY, 11);
    CHECK_VIEW(HKEY_CLASSES_ROOT, "CLSID\\TitaniaWowF1", KEY_WOW64_32KEY, 11);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Classes\\Wow6432Node\\CLSID\\TitaniaWowF1", KEY_WOW64_64KEY, 11);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Classes\\CLSID\\TitaniaWowF1", KEY_WOW64_64KEY, 0);
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node", 0, KEY_READ | KEY_WOW64_64KEY, &k64), "open Wow6432Node 64");
    CHECK_VIEW(k64, "Classes\\CLSID\\TitaniaWowF1", 0, 11);   /* stepwise */
    CHECK(!RegOpenKeyExA(k64, "Classes", 0, KEY_READ, &k), "open Wow6432Node\\Classes below a handle");
    CHECK_VIEW(k, "CLSID\\TitaniaWowF1", 0, 11);
    RegCloseKey(k); RegCloseKey(k64);
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Classes\\CLSID\\TitaniaWowF1", KEY_WOW64_64KEY, 0) == 0, "delete through the link");
    CHECK_VIEW(HKEY_CLASSES_ROOT, "CLSID\\TitaniaWowF1", KEY_WOW64_32KEY, 0);
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Classes\\Missing", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_FILE_NOT_FOUND, "missing key below the link");
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Classes\\TitaniaWow", KEY_WOW64_64KEY, 0);
    static const char *const redirected[] = { "CLSID", "Interface", "DirectShow", "Media Type", "MediaFoundation" };
    for (int i = 0; i < 5; i++) {
        char p32[128], p64[128], lit[128];
        snprintf(p64, sizeof p64, "%s\\TitaniaWow", redirected[i]);
        snprintf(lit, sizeof lit, "Wow6432Node\\%s\\TitaniaWow", redirected[i]);
        snprintf(p32, sizeof p32, "Software\\Wow6432Node\\Classes\\%s\\TitaniaWow", redirected[i]);
        put_view(HKEY_CLASSES_ROOT, p64, KEY_WOW64_64KEY, 64);
        put_view(HKEY_CLASSES_ROOT, p64, KEY_WOW64_32KEY, 32);
        CHECK_VIEW(HKEY_CLASSES_ROOT, p64, 0, PTR);
        CHECK_VIEW(HKEY_CLASSES_ROOT, lit, KEY_WOW64_64KEY, 32);
        CHECK_VIEW(HKEY_LOCAL_MACHINE, p32, KEY_WOW64_32KEY, 32);   /* Software\Wow6432Node\Classes is Classes\Wow6432Node */
        CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, redirected[i], 0, KEY_READ | KEY_WOW64_32KEY, &k) == 0, "HKCR\\%s exists in the 32-bit view", redirected[i]);
        CHECK_VIEW(k, "TitaniaWow", KEY_WOW64_64KEY, 32);
        RegCloseKey(k);
        CHECK(RegDeleteKeyExA(HKEY_CLASSES_ROOT, p64, KEY_WOW64_32KEY, 0) == 0 && RegDeleteKeyExA(HKEY_CLASSES_ROOT, p64, KEY_WOW64_64KEY, 0) == 0, "delete %s", p64);
    }
    /* HKCU: Software is shared, Software\Classes\CLSID is redirected */
    put_view(HKEY_CURRENT_USER, "Software\\TitaniaWow", KEY_WOW64_32KEY, 9);
    CHECK_VIEW(HKEY_CURRENT_USER, "Software\\TitaniaWow", KEY_WOW64_64KEY, 9);
    RegDeleteKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaWow", KEY_WOW64_64KEY, 0);
    put_view(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\TitaniaWow", KEY_WOW64_32KEY, 32);
    CHECK_VIEW(HKEY_CURRENT_USER, "Software\\Classes\\Wow6432Node\\CLSID\\TitaniaWow", KEY_WOW64_64KEY, 32);
    CHECK_VIEW(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\TitaniaWow", KEY_WOW64_64KEY, 0);
    RegDeleteKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\TitaniaWow", KEY_WOW64_32KEY, 0);

    /* NtCreateKey/NtOpenKey: the kernel redirects for WOW64 (here 32-bit) processes only; a native
     * 64-bit process's KEY_WOW64_32KEY is kernelbase's and ignored at the Nt level (Windows' ntdll tests).
     * Bug: a 64-bit NtCreateKey with KEY_WOW64_32KEY created the key in Wow6432Node. */
    {
        typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US;
        typedef struct { ULONG Length; HANDLE RootDirectory; US *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA;
        LONG (WINAPI *pNtCreateKey)(HANDLE *, ACCESS_MASK, OA *, ULONG, US *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateKey");
        LONG (WINAPI *pNtOpenKey)(HANDLE *, ACCESS_MASK, OA *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenKey");
        LONG (WINAPI *pNtDeleteKey)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeleteKey");
        static WCHAR path[] = L"\\Registry\\Machine\\Software\\TitaniaWowNt";
        US us = { sizeof path - 2, sizeof path, path };
        OA oa = { sizeof oa, NULL, &us, 0x40, NULL, NULL };
        HANDLE h = NULL, h2 = NULL; ULONG disp = 0;
        CHECK(pNtCreateKey && pNtOpenKey && pNtDeleteKey, "Nt key functions");
        if (pNtCreateKey && pNtOpenKey && pNtDeleteKey) {
            CHECK(pNtCreateKey(&h, KEY_ALL_ACCESS | KEY_WOW64_32KEY, &oa, 0, NULL, 0, &disp) == 0 && disp == REG_CREATED_NEW_KEY, "NtCreateKey 32");
            r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWowNt", 0, KEY_READ | KEY_WOW64_64KEY, &k);
            CHECK(PTR == 32 ? r == 0 : r == ERROR_FILE_NOT_FOUND, "NtCreateKey 32 in Wow6432Node: %ld", r);
            if (!r) RegCloseKey(k);
            r = pNtOpenKey(&h2, KEY_READ | KEY_WOW64_64KEY, &oa);
            CHECK(PTR == 32 ? r == (LONG)0xC0000034 /* STATUS_OBJECT_NAME_NOT_FOUND */ : r == 0, "NtOpenKey 64: %#lx", r);
            if (!r) CloseHandle(h2);
            h2 = NULL;
            CHECK(pNtOpenKey(&h2, KEY_READ | KEY_WOW64_32KEY, &oa) == 0, "NtOpenKey 32");
            CloseHandle(h2);
            if (PTR == 32) { HANDLE h3 = NULL; CHECK(pNtOpenKey(&h3, KEY_READ, &oa) == 0, "NtOpenKey native in a 32-bit process"); CloseHandle(h3); }
            CHECK(pNtDeleteKey(h) == 0, "NtDeleteKey");
            CloseHandle(h);
            /* Classes\Wow6432Node\<shared>: 32-bit is the shared Classes key, 64-bit the literal one */
            static WCHAR cpath[] = L"\\Registry\\Machine\\Software\\Classes\\Wow6432Node\\TitaniaWowNt";
            US cus = { sizeof cpath - 2, sizeof cpath, cpath };
            OA coa = { sizeof coa, NULL, &cus, 0x40, NULL, NULL };
            h = NULL;
            CHECK(pNtCreateKey(&h, KEY_ALL_ACCESS | KEY_WOW64_32KEY, &coa, 0, NULL, 0, &disp) == 0, "NtCreateKey Classes\\Wow6432Node 32");
            r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Classes\\TitaniaWowNt", 0, KEY_READ | KEY_WOW64_64KEY, &k);
            CHECK(PTR == 32 ? r == 0 : r == ERROR_FILE_NOT_FOUND, "NtCreateKey Classes\\Wow6432Node 32: shared key %ld", r);
            if (!r) RegCloseKey(k);
            CHECK(pNtDeleteKey(h) == 0, "NtDeleteKey Classes");
            CloseHandle(h);
            /* a handle of the 32-bit view (RegOpenKeyEx) names Wow6432Node: a relative Nt open is not redirected again */
            CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ | KEY_WOW64_32KEY, &k32), "open Software 32");
            put_view(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWowNt", KEY_WOW64_64KEY, 32);
            static WCHAR rel[] = L"TitaniaWowNt";
            US rus = { sizeof rel - 2, sizeof rel, rel };
            OA roa = { sizeof roa, k32, &rus, 0x40, NULL, NULL };
            h2 = NULL;
            CHECK(pNtOpenKey(&h2, KEY_READ, &roa) == 0, "relative NtOpenKey below a 32-bit handle");
            CloseHandle(h2);
            RegCloseKey(k32);
            RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWowNt", KEY_WOW64_64KEY, 0);
        }
    }

    /* bug: the parents of shared keys were missing in the 32-bit view, so opening Microsoft\Cryptography
     * and then Calais below it failed with ERROR_FILE_NOT_FOUND; Windows has them in both views */
    {
        static const char *const parents[] = { "Microsoft\\Cryptography", "Microsoft\\Cryptography\\Calais", "Microsoft\\CTF",
            "Microsoft\\Notepad", "Microsoft\\Shared Tools", "Microsoft\\Windows\\CurrentVersion\\Telephony",
            "Microsoft\\Windows\\CurrentVersion\\Control Panel\\Cursors", "Microsoft\\Windows\\CurrentVersion\\Explorer" };
        for (size_t i = 0; i < sizeof parents / sizeof *parents; i++) {
            char p[MAX_PATH];
            snprintf(p, sizeof p, "Software\\Wow6432Node\\%s", parents[i]);
            CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, p, 0, KEY_READ | KEY_WOW64_64KEY, &k) == 0, "%s exists", p);
            RegCloseKey(k);
        }
        put_view(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Notepad\\DefaultFonts\\TitaniaWowF4", KEY_WOW64_64KEY, 16);
        CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Notepad", 0, KEY_READ | KEY_WOW64_32KEY, &k), "32-bit Notepad");
        CHECK_VIEW(k, "DefaultFonts\\TitaniaWowF4", 0, 16);   /* stepwise: the shared key below the 32-bit parent */
        RegCloseKey(k);
        RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Notepad\\DefaultFonts\\TitaniaWowF4", KEY_WOW64_64KEY, 0);
    }

    /* default content: what each view reports, as on Windows */
    char buf[MAX_PATH];
    n = sizeof buf;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", "ProgramFilesDir", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL, buf, &n) &&
          !strcmp(buf, "C:\\Program Files (x86)"), "32-bit ProgramFilesDir '%s'", buf);
    n = sizeof buf;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", "ProgramFilesDir", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, buf, &n) &&
          !strcmp(buf, "C:\\Program Files"), "64-bit ProgramFilesDir '%s'", buf);
    n = sizeof buf;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", "CommonFilesDir", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL, buf, &n) &&
          !strcmp(buf, "C:\\Program Files (x86)\\Common Files"), "32-bit CommonFilesDir '%s'", buf);
    n = sizeof buf;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", "ProgramW6432Dir", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL, buf, &n) &&
          !strcmp(buf, "C:\\Program Files"), "32-bit ProgramW6432Dir '%s'", buf);
    n = sizeof buf;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL, buf, &n) &&
          !strcmp(buf, "26100"), "32-bit CurrentBuildNumber '%s'", buf);
    n = sizeof buf;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\DirectX", "Version", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL, buf, &n), "32-bit DirectX version");
    n = sizeof buf;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders", "Common AppData", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL, buf, &n) &&
          !strcmp(buf, "C:\\ProgramData"), "32-bit Common AppData '%s'", buf);
    n = 4; v = 0;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile", "SystemResponsiveness", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6432KEY, NULL, &v, &n), "32-bit MMCSS profile");
    /* the font substitutes are shared: GDI's table is the same for both */
    n = sizeof buf;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes", "MS Shell Dlg 2", RRF_RT_REG_SZ | RRF_SUBKEY_WOW6432KEY, NULL, buf, &n) &&
          !strcmp(buf, "Tahoma"), "32-bit font substitutes '%s'", buf);
}

/* An existing prefix (one view before) is migrated once: its HKLM\Software keys are copied into the
 * 32-bit view where it lacks them; nothing is deleted, nothing it has is overwritten. */
static void test_wow64_migration(void)
{
    HKEY k; DWORD v, n;
    put_view(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld\\Sub", KEY_WOW64_64KEY, 1);
    put_view(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld2", KEY_WOW64_64KEY, 64);
    put_view(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld2", KEY_WOW64_32KEY, 32);
    put_view(HKEY_LOCAL_MACHINE, "Software\\Classes\\CLSID\\{7174A001-0000-0000-0000-000000000092}", KEY_WOW64_64KEY, 3);
    put_view(HKEY_LOCAL_MACHINE, "Software\\Policies\\TitaniaWowShared", KEY_WOW64_64KEY, 4);
    put_view(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\TitaniaWowInst", KEY_WOW64_64KEY, 5);
    put_view(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\TitaniaWowCv", KEY_WOW64_64KEY, 6);
    /* a Software\Wow6432Node\Classes stored as a key of its own (before it became the link): its keys are
     * merged into Classes\Wow6432Node. The API cannot name it any more: rename a key into place. */
    HKEY cls = NULL;
    put_view(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWowCls\\CLSID\\{7174A001-0000-0000-0000-000000000093}", KEY_WOW64_64KEY, 13);
    put_view(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWowCls\\CLSID\\{7174A001-0000-0000-0000-000000000094}", KEY_WOW64_64KEY, 14);
    put_view(HKEY_LOCAL_MACHINE, "Software\\Classes\\Wow6432Node\\CLSID\\{7174A001-0000-0000-0000-000000000094}", KEY_WOW64_64KEY, 15);
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\TitaniaWowCls", 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &cls), "open TitaniaWowCls");
    CHECK(RegRenameKey(cls, NULL, L"Classes") == 0, "rename into Wow6432Node\\Classes");
    /* Titania's own data (HKLM\SECURITY\Runtime: the runner's TITANIA_TEST_HOOKS=1 opens it for this test) */
    CHECK(!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime", 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k), "Titania's private key");
    n = 4; v = 0;
    CHECK(!RegQueryValueExA(k, "Wow64Views", NULL, NULL, (BYTE *)&v, &n) && v == 1, "migration marker set: %lu", v);
    RegDeleteValueA(k, "Wow64Views");   /* as a prefix from before the views */
    RegCloseKey(k);
    /* a prefix from before kept that data in HKLM\Software\Titania: moved into the private key, the old key deleted
     * (bug: any program could read it there) */
    put_view(HKEY_LOCAL_MACHINE, "Software\\Titania", KEY_WOW64_64KEY, 7);
    /* ... where the private key's own values win (an older Titania started after the move made the old key again) */
    put_view(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime\\Keep", KEY_WOW64_64KEY, 8);
    put_view(HKEY_LOCAL_MACHINE, "Software\\Titania\\Keep", KEY_WOW64_64KEY, 9);
    CHECK(run_self("child-nop x") == 0, "child (migrates)");
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld\\Sub", KEY_WOW64_32KEY, 1);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld\\Sub", KEY_WOW64_64KEY, 1);    /* never deleted */
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld2", KEY_WOW64_32KEY, 32);       /* never overwritten */
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\TitaniaWowCv", KEY_WOW64_32KEY, 6);
    CHECK_VIEW(HKEY_CLASSES_ROOT, "CLSID\\{7174A001-0000-0000-0000-000000000092}", KEY_WOW64_32KEY, 3);
    CHECK_VIEW(HKEY_CLASSES_ROOT, "CLSID\\{7174A001-0000-0000-0000-000000000093}", KEY_WOW64_32KEY, 13);
    CHECK_VIEW(HKEY_CLASSES_ROOT, "CLSID\\{7174A001-0000-0000-0000-000000000094}", KEY_WOW64_32KEY, 15);   /* never overwritten */
    CHECK(RegDeleteTreeA(cls, NULL) == 0 && RegDeleteKeyA(cls, "") == 0, "delete the stored Wow6432Node\\Classes");
    RegCloseKey(cls);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Policies\\TitaniaWowShared", KEY_WOW64_64KEY, 0);   /* shared: not copied */
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Installer\\TitaniaWowInst", KEY_WOW64_64KEY, 0);
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Wow6432Node", KEY_WOW64_64KEY, 0);
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Wow6432Node", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "Wow6432Node not copied into itself");
    n = sizeof v;
    CHECK(!RegGetValueA(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime", "Wow64Views", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, NULL, &v, &n) && v == 1, "marker set again");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Titania", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_FILE_NOT_FOUND, "the old key is gone");
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime", KEY_WOW64_64KEY, 7);   /* its values moved */
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime\\Keep", KEY_WOW64_64KEY, 8);   /* not overwritten (review 170 L8) */
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime\\Keep", KEY_WOW64_64KEY, 0);
    if (!RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SECURITY\\Runtime", 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &k)) { RegDeleteValueA(k, "value"); RegCloseKey(k); }
    /* once only: what a 32-bit program deletes later stays deleted */
    CHECK(RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld\\Sub", KEY_WOW64_32KEY, 0) == 0, "delete copied key");
    CHECK(run_self("child-nop x") == 0, "child (nothing to do)");
    CHECK_VIEW(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld\\Sub", KEY_WOW64_32KEY, 0);
    for (int i = 0; i < 2; i++) {
        DWORD f = i ? KEY_WOW64_64KEY : KEY_WOW64_32KEY;
        RegDeleteTreeA(HKEY_LOCAL_MACHINE, i ? "Software\\TtTestWowOld" : "Software\\Wow6432Node\\TtTestWowOld");
        RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld", f, 0);
        RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\TtTestWowOld2", f, 0);
        RegDeleteKeyExA(HKEY_CLASSES_ROOT, "CLSID\\{7174A001-0000-0000-0000-000000000092}", f, 0);
        RegDeleteKeyExA(HKEY_CLASSES_ROOT, "CLSID\\{7174A001-0000-0000-0000-000000000093}", KEY_WOW64_32KEY, 0);
        RegDeleteKeyExA(HKEY_CLASSES_ROOT, "CLSID\\{7174A001-0000-0000-0000-000000000094}", KEY_WOW64_32KEY, 0);
        RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\TitaniaWowCv", f, 0);
    }
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Policies\\TitaniaWowShared", KEY_WOW64_64KEY, 0);
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Installer\\TitaniaWowInst", KEY_WOW64_64KEY, 0);
}

/* registry.exe bench: ns per RegOpenKeyEx+RegCloseKey (HKLM path, and relative below an open key) and
 * per RegQueryValueEx (best of 5 rounds) */
/* ---- HKEY_CLASSES_ROOT as Windows merges it: HKCU\Software\Classes over HKLM\Software\Classes (review
 * K2.6: HKCR was HKLM\Software\Classes alone, so per-user file associations and COM servers, what
 * unelevated installers write, were invisible through HKCR) ---- */
#define UCLS "Software\\Classes\\TitaniaCls"
static char *sz(HKEY k, const char *sub, const char *name, char *buf, DWORD size)
{
    buf[0] = 0;
    if (RegGetValueA(k, sub, name, RRF_RT_REG_SZ, NULL, buf, &size)) strcpy(buf, "<none>");
    return buf;
}
static void put_sz(HKEY k, const char *sub, const char *name, const char *v) { RegSetKeyValueA(k, sub, name, REG_SZ, v, (DWORD)strlen(v) + 1); }
static void hkcr_clean(void)
{
    RegDeleteTreeA(HKEY_CURRENT_USER, UCLS); RegDeleteTreeA(HKEY_LOCAL_MACHINE, UCLS);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes\\Wow6432Node\\CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}");
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\Classes\\Wow6432Node\\CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}");
    RegDeleteKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}", KEY_WOW64_64KEY, 0);
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, "Software\\Classes\\CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}", KEY_WOW64_64KEY, 0);
}
/* an HKCR handle's halves (review 152 R2): the half it was opened on decides ERROR_KEY_DELETED, the
 * other one is looked for again when it is missing or deleted */
static void test_hkcr_halves(void)
{
    HKEY cr, k; char b[64]; DWORD n;
    hkcr_clean();
    /* HKCU\Software\Classes is there in every process, as on Windows (R3: it was not seeded, so HKCR
     * re-walked it on every call); a process that starts without it makes it */
    CHECK(RegRenameKey(HKEY_CURRENT_USER, L"Software\\Classes", L"TitaniaClassesSaved") == 0, "halves: set the user classes aside");
    CHECK(run_self("child-nop x") == 0, "halves: child-nop");
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes", 0, KEY_READ, &k) == 0, "halves: a new process seeds HKCU\\Software\\Classes");
    RegCloseKey(k);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\Classes"); RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes");
    CHECK(RegRenameKey(HKEY_CURRENT_USER, L"Software\\TitaniaClassesSaved", L"Classes") == 0, "halves: user classes back");

    /* both halves; the machine's is re-registered (deleted, then created again) under the open handle */
    put_sz(HKEY_CURRENT_USER, UCLS, "u", "1");
    put_sz(HKEY_LOCAL_MACHINE, UCLS, "m", "1");
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls", 0, KEY_READ, &cr) == 0, "halves: open both");
    CHECK(!strcmp(sz(cr, NULL, "m", b, sizeof b), "1"), "halves: machine value '%s'", b);
    RegDeleteTreeA(HKEY_LOCAL_MACHINE, UCLS); RegDeleteKeyA(HKEY_LOCAL_MACHINE, UCLS);
    CHECK(!strcmp(sz(cr, NULL, "m", b, sizeof b), "<none>"), "halves: machine half deleted '%s'", b);
    put_sz(HKEY_LOCAL_MACHINE, UCLS, "m", "2");
    CHECK(!strcmp(sz(cr, NULL, "m", b, sizeof b), "2"), "halves: the re-registered machine half is seen '%s'", b);
    CHECK(!strcmp(sz(cr, NULL, "u", b, sizeof b), "1"), "halves: user value kept '%s'", b);
    RegCloseKey(cr);
    hkcr_clean();

    /* opened on the machine half; a user half made later, then deleted: the handle still has the
     * machine key (it returned ERROR_KEY_DELETED) */
    put_sz(HKEY_LOCAL_MACHINE, UCLS, "m", "1");
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls", 0, KEY_READ, &cr) == 0, "halves: open machine only");
    put_sz(HKEY_CURRENT_USER, UCLS, "u", "1");
    CHECK(!strcmp(sz(cr, NULL, "u", b, sizeof b), "1"), "halves: later user half seen '%s'", b);
    RegDeleteTreeA(HKEY_CURRENT_USER, UCLS); RegDeleteKeyA(HKEY_CURRENT_USER, UCLS);
    CHECK(!strcmp(sz(cr, NULL, "m", b, sizeof b), "1"), "halves: machine value after the user half went '%s'", b);
    n = sizeof b;
    CHECK(RegEnumValueA(cr, 0, b, &n, NULL, NULL, NULL, NULL) == 0 && !strcmp(b, "m"), "halves: enum after the user half went");
    /* ... and the key it was opened on deleted: ERROR_KEY_DELETED */
    RegDeleteKeyA(HKEY_LOCAL_MACHINE, UCLS);
    n = sizeof b;
    CHECK(RegEnumValueA(cr, 0, b, &n, NULL, NULL, NULL, NULL) == ERROR_KEY_DELETED, "halves: machine half deleted");
    RegCloseKey(cr);
    hkcr_clean();
}
static void test_hkcr(void)
{
    HKEY cr, sub, k; char b[64]; LONG r; DWORD disp, n, nsub, nval, maxsub;
    hkcr_clean();
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "hkcr: missing key");

    /* a per-user class only: HKCR shows it, writes through HKCR land in HKCU */
    put_sz(HKEY_CURRENT_USER, UCLS, "v1", "user");
    r = RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls", 0, KEY_READ | KEY_WRITE, &cr);
    CHECK(r == 0, "hkcr: a per-user class opens through HKCR: %ld", r);
    if (r) { hkcr_clean(); return; }
    CHECK(!strcmp(sz(cr, NULL, "v1", b, sizeof b), "user"), "hkcr: user value '%s'", b);
    CHECK(!strcmp(sz(HKEY_CLASSES_ROOT, "TitaniaCls", "v1", b, sizeof b), "user"), "hkcr: RegGetValue through HKCR '%s'", b);
    CHECK(RegSetValueExA(cr, "v0", 0, REG_SZ, (const BYTE *)"cr", 3) == 0, "hkcr: set value");
    CHECK(!strcmp(sz(HKEY_CURRENT_USER, UCLS, "v0", b, sizeof b), "cr"), "hkcr: the value went to HKCU '%s'", b);
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, UCLS, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "hkcr: nothing in HKLM");

    /* the machine half appears later (the handle finds it): values and subkeys are the union, the user's win */
    put_sz(HKEY_LOCAL_MACHINE, UCLS, "v1", "machine");
    put_sz(HKEY_LOCAL_MACHINE, UCLS, "v2", "machine2");
    CHECK(!strcmp(sz(cr, NULL, "v1", b, sizeof b), "user"), "hkcr: the user's value hides the machine's: '%s'", b);
    CHECK(!strcmp(sz(cr, NULL, "v2", b, sizeof b), "machine2"), "hkcr: a value only the machine half has: '%s'", b);
    CHECK(!strcmp(sz(HKEY_CLASSES_ROOT, "TitaniaCls", "v2", b, sizeof b), "machine2"), "hkcr: ... through HKCR '%s'", b);
    CHECK(!strcmp(sz(cr, NULL, "nope", b, sizeof b), "<none>"), "hkcr: a value neither half has");
    RegCreateKeyA(HKEY_CURRENT_USER, UCLS "\\A", &k); RegCloseKey(k);
    RegCreateKeyA(HKEY_CURRENT_USER, UCLS "\\B", &k); RegCloseKey(k);
    RegCreateKeyA(HKEY_LOCAL_MACHINE, UCLS "\\A", &k); RegCloseKey(k);
    RegCreateKeyA(HKEY_LOCAL_MACHINE, UCLS "\\Cee", &k); RegCloseKey(k);
    {
        const char *want_keys[] = { "A", "B", "Cee" }, *want_vals[] = { "v1", "v0", "v2" };
        for (DWORD i = 0; i < 3; i++) {
            CHECK(!RegEnumKeyA(cr, i, b, sizeof b) && !strcmp(b, want_keys[i]), "hkcr: subkey %lu '%s'", i, b);
            n = sizeof b;
            CHECK(!RegEnumValueA(cr, i, b, &n, NULL, NULL, NULL, NULL) && !strcmp(b, want_vals[i]) && n == 2, "hkcr: value %lu '%s'", i, b);
        }
        CHECK(RegEnumKeyA(cr, 3, b, sizeof b) == ERROR_NO_MORE_ITEMS, "hkcr: no 4th subkey (A only once)");
        n = sizeof b;
        CHECK(RegEnumValueA(cr, 3, b, &n, NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS, "hkcr: no 4th value (v1 only once)");
        /* the value the union reports for v1 is the user's */
        DWORD type, dl = sizeof b; char nm[8]; n = sizeof nm;
        CHECK(!RegEnumValueA(cr, 0, nm, &n, NULL, &type, (BYTE *)b, &dl) && !strcmp(b, "user"), "hkcr: enumerated v1 is the user's '%s'", b);
        nsub = nval = maxsub = 0;
        CHECK(!RegQueryInfoKeyA(cr, NULL, NULL, NULL, &nsub, &maxsub, NULL, &nval, NULL, NULL, NULL, NULL) && nsub == 3 && nval == 3 && maxsub == 3,
              "hkcr: RegQueryInfoKey counts the union: %lu subkeys (max %lu), %lu values", nsub, maxsub, nval);
    }

    /* writes: an existing value goes to the user's key; a new key where its parent is (HKLM on a tie) */
    CHECK(RegSetValueExA(cr, "v2", 0, REG_SZ, (const BYTE *)"cr", 3) == 0, "hkcr: overwrite v2");
    CHECK(!strcmp(sz(HKEY_CURRENT_USER, UCLS, "v2", b, sizeof b), "cr"), "hkcr: v2 written to HKCU '%s'", b);
    CHECK(!strcmp(sz(HKEY_LOCAL_MACHINE, UCLS, "v2", b, sizeof b), "machine2"), "hkcr: HKLM's v2 kept '%s'", b);
    r = RegCreateKeyExA(cr, "New", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, &disp);
    CHECK(r == 0 && disp == REG_CREATED_NEW_KEY, "hkcr: create below a key both halves have: %ld disp %lu", r, disp);
    if (!r) { RegSetValueExA(sub, "x", 0, REG_SZ, (const BYTE *)"new", 4); RegCloseKey(sub); }
    CHECK(!strcmp(sz(HKEY_LOCAL_MACHINE, UCLS "\\New", "x", b, sizeof b), "new"), "hkcr: the new key is in HKLM '%s'", b);
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, UCLS "\\New", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "hkcr: ... not in HKCU");
    r = RegCreateKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls\\B\\Deep\\er", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, &disp);
    CHECK(r == 0 && disp == REG_CREATED_NEW_KEY, "hkcr: create below a user-only key: %ld", r);
    if (!r) RegCloseKey(sub);
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, UCLS "\\B\\Deep\\er", 0, KEY_READ, &k) == 0, "hkcr: it is in HKCU (its parent is only there)");
    RegCloseKey(k);
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, UCLS "\\B", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "hkcr: ... and HKLM got no B");
    r = RegCreateKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls\\A", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, &disp);
    CHECK(r == 0 && disp == REG_OPENED_EXISTING_KEY, "hkcr: create of an existing key opens it: %ld disp %lu", r, disp);
    if (!r) RegCloseKey(sub);

    /* a key opened from the machine half alone finds the user half created later */
    CHECK(RegOpenKeyExA(cr, "Cee", 0, KEY_READ | KEY_WRITE, &sub) == 0, "hkcr: open machine-only Cee");
    put_sz(HKEY_LOCAL_MACHINE, UCLS "\\Cee", "who", "machine");
    CHECK(!strcmp(sz(sub, NULL, "who", b, sizeof b), "machine"), "hkcr: Cee machine value '%s'", b);
    put_sz(HKEY_CURRENT_USER, UCLS "\\Cee", "who", "user");
    CHECK(!strcmp(sz(sub, NULL, "who", b, sizeof b), "user"), "hkcr: the later user half wins '%s'", b);
    CHECK(RegSetValueExA(sub, "w", 0, REG_SZ, (const BYTE *)"1", 2) == 0, "hkcr: set through Cee");
    CHECK(!strcmp(sz(HKEY_CURRENT_USER, UCLS "\\Cee", "w", b, sizeof b), "1"), "hkcr: ... went to the user half '%s'", b);
    RegCloseKey(sub);

    /* RegDeleteKey through HKCR: the user's key first, then the machine's */
    CHECK(RegDeleteKeyA(cr, "A") == 0, "hkcr: delete A (user)");
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, UCLS "\\A", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "hkcr: HKCU A gone");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, UCLS "\\A", 0, KEY_READ, &k) == 0, "hkcr: HKLM A kept"); RegCloseKey(k);
    CHECK(RegOpenKeyExA(cr, "A", 0, KEY_READ, &k) == 0, "hkcr: A still visible (machine)"); RegCloseKey(k);
    CHECK(RegDeleteKeyA(cr, "A") == 0, "hkcr: delete A again (machine)");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, UCLS "\\A", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "hkcr: HKLM A gone");
    CHECK(RegDeleteKeyA(cr, "A") == ERROR_FILE_NOT_FOUND, "hkcr: a third delete finds nothing");
    CHECK(RegDeleteKeyA(cr, "B") == ERROR_ACCESS_DENIED, "hkcr: RegDeleteKey of a key with subkeys");

    /* change notifications on an HKCR key see both halves */
    {
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(RegNotifyChangeKeyValue(cr, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == 0, "hkcr: notify");
        put_sz(HKEY_LOCAL_MACHINE, UCLS, "v9", "m");
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "hkcr: a machine half change signals");
        CloseHandle(ev);
    }

    /* the key a handle stood for was deleted: ERROR_KEY_DELETED; a new open sees the machine's key */
    RegDeleteTreeA(HKEY_CURRENT_USER, UCLS);
    CHECK(RegEnumKeyA(cr, 0, b, sizeof b) == ERROR_KEY_DELETED, "hkcr: enum on a deleted user half");
    n = sizeof b;
    CHECK(RegEnumValueA(cr, 0, b, &n, NULL, NULL, NULL, NULL) == ERROR_KEY_DELETED, "hkcr: enum values on a deleted user half");
    RegCloseKey(cr);
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls", 0, KEY_READ, &cr) == 0, "hkcr: reopen");
    CHECK(!strcmp(sz(cr, NULL, "v1", b, sizeof b), "machine"), "hkcr: machine v1 now '%s'", b);
    CHECK(!RegEnumKeyA(cr, 0, b, sizeof b) && !strcmp(b, "Cee") && RegEnumKeyA(cr, 1, b, sizeof b) == 0 && !strcmp(b, "New") &&
          RegEnumKeyA(cr, 2, b, sizeof b) == ERROR_NO_MORE_ITEMS, "hkcr: machine subkeys only");
    RegCloseKey(cr);

    /* RegOverridePredefKey(HKCR): a plain key until restored */
    CHECK(RegCreateKeyA(HKEY_CURRENT_USER, "Software\\TitaniaCrOverride", &k) == 0, "hkcr: override target");
    CHECK(RegOverridePredefKey(HKEY_CLASSES_ROOT, k) == 0, "hkcr: override");
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls", 0, KEY_READ, &sub) == ERROR_FILE_NOT_FOUND, "hkcr: overridden HKCR is the override key");
    put_sz(HKEY_CLASSES_ROOT, "Captured", "v", "1");
    CHECK(RegOverridePredefKey(HKEY_CLASSES_ROOT, NULL) == 0, "hkcr: restore");
    CHECK(!strcmp(sz(k, "Captured", "v", b, sizeof b), "1"), "hkcr: the write went below the override");
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls", 0, KEY_READ, &sub) == 0, "hkcr: merged again"); RegCloseKey(sub);
    RegCloseKey(k);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaCrOverride"); RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaCrOverride");

    /* RegOpenUserClassesRoot: the user's half alone */
    put_sz(HKEY_CURRENT_USER, UCLS, "u", "1");
    HANDLE ucr_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &ucr_tok) && ucr_tok, "hkcr: OpenProcessToken");
    CHECK(RegOpenUserClassesRoot(NULL, 0, KEY_READ, &k) == ERROR_INVALID_PARAMETER, "hkcr: RegOpenUserClassesRoot NULL token");
    CHECK(RegOpenUserClassesRoot(ucr_tok, 0, KEY_READ, &k) == 0, "hkcr: RegOpenUserClassesRoot");
    CHECK(!strcmp(sz(k, "TitaniaCls", "u", b, sizeof b), "1"), "hkcr: user classes root has the user's value");
    CHECK(!strcmp(sz(k, "TitaniaCls", "v1", b, sizeof b), "<none>"), "hkcr: ... but not the machine's");
    RegCloseKey(k);
    CHECK(RegOpenUserClassesRoot(ucr_tok, 1, KEY_READ, &k) == ERROR_INVALID_PARAMETER, "hkcr: RegOpenUserClassesRoot options");
    CloseHandle(ucr_tok);

    /* WOW64: both halves redirect CLSID to Classes\Wow6432Node in the 32-bit view */
    {
        const char *g = "CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}";
        put_sz(HKEY_CURRENT_USER, "Software\\Classes\\Wow6432Node\\CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}", "who", "user32");
        put_sz(HKEY_LOCAL_MACHINE, "Software\\Classes\\Wow6432Node\\CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}", "m", "machine32");
        RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}", 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, NULL, &k, NULL);
        RegSetValueExA(k, "who", 0, REG_SZ, (const BYTE *)"user64", 7); RegCloseKey(k);
        CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, g, 0, KEY_READ | KEY_WOW64_32KEY, &k) == 0, "hkcr: 32-bit CLSID");
        CHECK(!strcmp(sz(k, NULL, "who", b, sizeof b), "user32"), "hkcr: 32-bit view user half '%s'", b);
        CHECK(!strcmp(sz(k, NULL, "m", b, sizeof b), "machine32"), "hkcr: 32-bit view machine half '%s'", b);
        RegCloseKey(k);
        CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, g, 0, KEY_READ | KEY_WOW64_64KEY, &k) == 0, "hkcr: 64-bit CLSID");
        CHECK(!strcmp(sz(k, NULL, "who", b, sizeof b), "user64"), "hkcr: 64-bit view user half '%s'", b);
        CHECK(!strcmp(sz(k, NULL, "m", b, sizeof b), "<none>"), "hkcr: the 64-bit view lacks the 32-bit machine value");
        RegCloseKey(k);
        /* a new 32-bit class key below HKCR goes to HKLM's Wow6432Node */
        CHECK(RegCreateKeyExA(HKEY_CLASSES_ROOT, "CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}\\InprocServer32", 0, NULL, 0, KEY_ALL_ACCESS | KEY_WOW64_32KEY, NULL, &k, &disp) == 0 &&
              disp == REG_CREATED_NEW_KEY, "hkcr: create 32-bit InprocServer32");
        RegCloseKey(k);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Classes\\Wow6432Node\\CLSID\\{0C7B1D7E-2A9F-4E8B-8C21-5B3A6D9E1F47}\\InprocServer32", 0, KEY_READ, &k) == 0,
              "hkcr: ... in HKLM's Wow6432Node (its parent exists in both: HKLM)");
        RegCloseKey(k);
    }

    /* failing cases */
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls\\NoSuch", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "hkcr: missing subkey");
    CHECK(RegDeleteKeyA(HKEY_CLASSES_ROOT, "TitaniaCls\\NoSuch") == ERROR_FILE_NOT_FOUND, "hkcr: delete a missing subkey");
    CHECK(RegQueryValueExA(HKEY_CLASSES_ROOT, "no such value", NULL, NULL, NULL, NULL) == ERROR_FILE_NOT_FOUND, "hkcr: missing value at the root");
    hkcr_clean();
}
/* tests/wine_hive.reg as the prefix's system.reg: all of it is there, when Wine wrote the file (first run) and when Titania
 * has written it again (second run). Bug: long binary data was cut at the first line, non-ASCII names were mangled, for good */
static int wine_hive(void)
{
    HKEY k, k2; DWORD n, type; BYTE d[128], want[60]; WCHAR w[64]; FILETIME ft; LONG r;
#define V(name, t, data, len) do { n = sizeof d; r = RegQueryValueExW(k, name, NULL, &type, d, &n); \
        CHECK(r == 0 && type == (t) && n == (len) && !memcmp(d, data, len), "wine hive: %ls: %ld type %lx, %lu bytes", (const WCHAR *)(name), r, type, n); } while (0)
    for (int i = 0; i < 60; i++) want[i] = (BYTE)(i * 4);
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\WineHive", 0, KEY_READ | KEY_WOW64_64KEY, &k);
    CHECK(r == 0, "wine hive: open %ld", r);
    if (r) return 1;
    CHECK(!RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, &n, NULL, NULL, NULL, &ft) && n == 9, "wine hive: %lu values", n);
    CHECK(ft.dwHighDateTime == 0x1da17a2 && ft.dwLowDateTime == 0xb3c4d5e6, "wine hive: time %lx %lx", ft.dwHighDateTime, ft.dwLowDateTime);
    V(L"", REG_SZ, L"default", 16);
    V(L"long", REG_BINARY, want, 60);
    V(L"quad", REG_QWORD, want, 8);
    V(L"none", REG_NONE, want, 0);
    V(L"own type", 0xFFFF0012, want, 24);
    V(L"dw", REG_DWORD, "\xef\xbe\xad\xde", 4);
    V(L"multi", REG_MULTI_SZ, L"a\0b\0", 10);
    V(L"exp", REG_EXPAND_SZ, L"%PATH%", 14);
    V(L"q\"b\\\xe4\x4e2d" L"a\xd83c\xdf0e", REG_SZ, L"x\\y\"z\n\t\x1b\x01\xe4\x4e2d", 24);
    r = RegOpenKeyExW(k, L"\xd6l[x]\x4e2d" L"a", 0, KEY_READ | KEY_WOW64_64KEY, &k2); CHECK(r == 0, "wine hive: key name %ld", r); if (!r) RegCloseKey(k2);
    n = 64; CHECK(!RegEnumKeyExW(k, 0, w, &n, NULL, NULL, NULL, NULL) && !wcscmp(w, L"Link"), "wine hive: first key %ls", w);
    n = 64; CHECK(RegEnumKeyExW(k, 2, w, &n, NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS, "wine hive: two keys");
    RegCloseKey(k);
    /* Wine's links are keys like others here: what they and the keys below them hold is found */
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\WineHive\\Link", 0, KEY_READ | KEY_WOW64_64KEY, &k); CHECK(r == 0, "wine hive: link %ld", r);
    if (!r) { V(L"SymbolicLinkValue", REG_LINK, L"\\Registry\\Machine\\Software\\WineTarget", 74); V(L"own", REG_DWORD, "\5\0\0", 4); RegCloseKey(k); }
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\WineHive\\Link\\Below", 0, KEY_READ | KEY_WOW64_64KEY, &k); CHECK(r == 0, "wine hive: below the link %ld", r);
    if (!r) { V(L"v", REG_DWORD, "\7\0\0", 4); RegCloseKey(k); }
    r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control", 0, KEY_READ, &k); CHECK(r == 0, "wine hive: CurrentControlSet %ld", r); if (!r) RegCloseKey(k);
#undef V
    /* (a change, so that the file is written again at the end) */
    n = GetTickCount(); CHECK(!RegSetKeyValueW(HKEY_LOCAL_MACHINE, L"Software\\WineHiveRuns", L"last", REG_DWORD, &n, 4), "wine hive: write");
    printf("%s\n", ok ? "REGISTRY WINE OK" : "REGISTRY WINE FAIL");
    return !ok;
}


static int bench(void)
{
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    const int N = 100000;
    double best_open = 1e30, best_rel = 1e30, best_query = 1e30;
    HKEY sw, nt;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software", 0, KEY_READ, &sw) ||
        RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &nt)) { printf("bench: open failed\n"); return 1; }
    for (int round = 0; round < 5; round++) {
        HKEY k;
        QueryPerformanceCounter(&a);
        for (int i = 0; i < N; i++) { if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &k)) RegCloseKey(k); }
        QueryPerformanceCounter(&b);
        double t = (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / N; if (t < best_open) best_open = t;
        QueryPerformanceCounter(&a);
        for (int i = 0; i < N; i++) { if (!RegOpenKeyExW(sw, L"Microsoft", 0, KEY_READ, &k)) RegCloseKey(k); }
        QueryPerformanceCounter(&b);
        t = (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / N; if (t < best_rel) best_rel = t;
        QueryPerformanceCounter(&a);
        for (int i = 0; i < N; i++) { WCHAR v[64]; DWORD n = sizeof v, type; RegQueryValueExW(nt, L"ProductName", NULL, &type, (BYTE *)v, &n); }
        QueryPerformanceCounter(&b);
        t = (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / N; if (t < best_query) best_query = t;
    }
    printf("BENCH %d-bit: RegOpenKeyEx(HKLM\\...\\CurrentVersion)+Close %.0f ns, relative open+Close %.0f ns, RegQueryValueEx %.0f ns\n",
           (int)(sizeof(void *) * 8), best_open, best_rel, best_query);
    /* COM activation's lookups: HKCR\CLSID\{clsid}\InprocServer32 (a machine registration) */
    {
        const WCHAR *path = L"CLSID\\{7D1A0C3E-5B2F-4C6A-9E8D-0A1B2C3D4E5F}\\InprocServer32";
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\{7D1A0C3E-5B2F-4C6A-9E8D-0A1B2C3D4E5F}\\InprocServer32", NULL, REG_SZ, L"bench.dll", 20);
        double best_cr = 1e30, best_crget = 1e30;
        for (int round = 0; round < 5; round++) {
            HKEY k;
            QueryPerformanceCounter(&a);
            for (int i = 0; i < N; i++) {
                if (!RegOpenKeyExW(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &k)) { WCHAR v[64]; DWORD n = sizeof v; RegQueryValueExW(k, NULL, NULL, NULL, (BYTE *)v, &n); RegCloseKey(k); }
            }
            QueryPerformanceCounter(&b);
            double t = (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / N; if (t < best_cr) best_cr = t;
            QueryPerformanceCounter(&a);
            for (int i = 0; i < N; i++) { WCHAR v[64]; DWORD n = sizeof v; RegGetValueW(HKEY_CLASSES_ROOT, path, NULL, RRF_RT_REG_SZ, NULL, v, &n); }
            QueryPerformanceCounter(&b);
            t = (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / N; if (t < best_crget) best_crget = t;
        }
        printf("BENCH %d-bit: HKCR CLSID open+query+Close %.0f ns, RegGetValue(HKCR CLSID) %.0f ns\n", (int)(sizeof(void *) * 8), best_cr, best_crget);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Classes\\CLSID\\{7D1A0C3E-5B2F-4C6A-9E8D-0A1B2C3D4E5F}");
    }
    RegCloseKey(sw); RegCloseKey(nt);
    return 0;
}


/* ---- access checks (Windows' key security): per-handle granted rights, the descriptors stored with the keys,
 * key handles across processes, HKCR's handle tag, RegNotifyChangeKeyValue on an HKCR half made later, the Low label
 * of HKCU\Software\AppDataLow, mandatory integrity at OpenProcess, the broker's recorded child level */
#include <sddl.h>
#define ACL_KEY "Software\\TitaniaAcl"
static HANDLE spawn_as(const char *args, HANDLE token, BOOL inherit)
{
    char self[MAX_PATH], cmd[MAX_PATH + 128];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi;
    WCHAR wself[MAX_PATH], wcmd[MAX_PATH + 128];
    MultiByteToWideChar(CP_ACP, 0, self, -1, wself, MAX_PATH); MultiByteToWideChar(CP_ACP, 0, cmd, -1, wcmd, MAX_PATH + 128);
    STARTUPINFOW wsi = { sizeof wsi };
    BOOL ok2 = token ? CreateProcessAsUserW(token, wself, wcmd, NULL, NULL, inherit, 0, NULL, NULL, &wsi, &pi)
                     : CreateProcessA(self, cmd, NULL, NULL, inherit, 0, NULL, NULL, &si, &pi);
    if (!ok2) return NULL;
    CloseHandle(pi.hThread);
    return pi.hProcess;
}
static DWORD wait_code(HANDLE p)
{
    DWORD code = 0xdead;
    if (!p) return 0xdead;
    if (WaitForSingleObject(p, 30000) != WAIT_OBJECT_0 || !GetExitCodeProcess(p, &code)) code = 0xdead;
    CloseHandle(p);
    return code;
}
static HANDLE low_token(void)
{
    HANDLE t = NULL, nt = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t)) return NULL;
    DuplicateTokenEx(t, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &nt);
    CloseHandle(t);
    PSID low = NULL; ConvertStringSidToSidA("S-1-16-4096", &low);
    TOKEN_MANDATORY_LABEL tml = { { low, SE_GROUP_INTEGRITY } };
    if (!nt || !SetTokenInformation(nt, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(low))) { if (nt) CloseHandle(nt); nt = NULL; }
    LocalFree(low);
    return nt;
}
/* a child: bit i set = check i failed */
static int access_child(int argc, char **argv)
{
    int bad = 0, bit = 0;
#define T(c) do { if (!(c)) { bad |= 1 << bit; printf("access child %s: check %d failed\n", argv[1], bit); } bit++; } while (0)
    HKEY k = NULL;
    if (!strcmp(argv[1], "child-xproc-sd")) {
        /* M1 regression: start while prefix has no custom SD (tt_reg_checks == false), wait for parent to
         * create Software\TitaniaM1 with a read-only SD, then verify RegCreateKeyExW(..., KEY_WRITE) is denied */
        HKEY sw = NULL;
        T(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &sw) == 0);
        if (sw) RegCloseKey(sw);
        HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, "Local\\TitaniaM1Ready");
        HANDLE ev_done = OpenEventA(SYNCHRONIZE, FALSE, "Local\\TitaniaM1Done");
        T(ev_ready != NULL && ev_done != NULL);
        if (ev_ready) SetEvent(ev_ready);
        if (ev_done) T(WaitForSingleObject(ev_done, 15000) == WAIT_OBJECT_0);
        DWORD disp = 0;
        T(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaM1", 0, NULL, 0, KEY_WRITE, NULL, &k, &disp) == ERROR_ACCESS_DENIED);
        T(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaM1", 0, NULL, 0, KEY_READ, NULL, &k, &disp) == 0 && disp == REG_OPENED_EXISTING_KEY);
        DWORD v = 1;
        T(RegSetValueExW(k, L"Deny", 0, REG_DWORD, (const BYTE *)&v, sizeof v) == ERROR_ACCESS_DENIED);
        if (k) RegCloseKey(k);
        if (ev_ready) CloseHandle(ev_ready);
        if (ev_done) CloseHandle(ev_done);
        return bad;
    }
    if (!strcmp(argv[1], "child-acl")) {   /* the descriptor the parent stored is the key's here too */
        T(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, KEY_SET_VALUE, &k) == ERROR_ACCESS_DENIED);
        T(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, KEY_QUERY_VALUE, &k) == 0); RegCloseKey(k);
        return bad;
    }
    if (!strcmp(argv[1], "child-inherit") && argc > 2) {   /* an inherited key handle: argv[2] its value; KEY_QUERY_VALUE only */
        HKEY h = (HKEY)(ULONG_PTR)strtoul(argv[2], NULL, 16);
        DWORD v = 0, n = 4;
        T(RegQueryValueExA(h, "v", NULL, NULL, (BYTE *)&v, &n) == 0 && v == 42);
        T(RegSetValueExA(h, "w", 0, REG_DWORD, (BYTE *)&v, 4) == ERROR_ACCESS_DENIED);   /* its granted rights came along */
        char nm[16]; T(RegEnumKeyA(h, 0, nm, sizeof nm) == ERROR_ACCESS_DENIED);
        T(RegCloseKey(h) == 0);
        return bad;
    }
    if (!strcmp(argv[1], "child-pull") && argc > 3) {   /* DuplicateHandle out of the parent (pid argv[2], HKCR key argv[3]) */
        HANDLE par = OpenProcess(PROCESS_DUP_HANDLE, FALSE, strtoul(argv[2], NULL, 10)), h = NULL;
        T(par != NULL);
        T(DuplicateHandle(par, (HANDLE)(ULONG_PTR)strtoul(argv[3], NULL, 16), GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS));
        char b[16] = ""; DWORD n = sizeof b;
        T(RegQueryValueExA((HKEY)h, "v1", NULL, NULL, (BYTE *)b, &n) == 0 && !strcmp(b, "user"));   /* the user's half */
        n = sizeof b;
        T(RegQueryValueExA((HKEY)h, "v2", NULL, NULL, (BYTE *)b, &n) == 0 && !strcmp(b, "machine2"));   /* ... and the machine's */
        CloseHandle(h); CloseHandle(par);
        return bad;
    }
    if (!strcmp(argv[1], "child-low") && argc > 2) {   /* a Low integrity process (argv[2]: the parent's pid) */
        DWORD disp, v = 1;
        T(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaLowTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) == ERROR_ACCESS_DENIED);
        T(RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_WRITE, &k) == ERROR_ACCESS_DENIED);
        T(RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_READ, &k) == 0); RegCloseKey(k);
        T(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft", 0, KEY_READ, &k) == 0); RegCloseKey(k);
        T(RegSetKeyValueA(HKEY_CURRENT_USER, "Software\\TitaniaLowTest", "v", REG_DWORD, &v, 4) == ERROR_ACCESS_DENIED);
        /* below AppDataLow (labelled Low): the user's keys of low integrity processes */
        T(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\AppDataLow\\TitaniaLowTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) == 0);
        T(RegSetValueExA(k, "v", 0, REG_DWORD, (BYTE *)&v, 4) == 0);
        RegCloseKey(k);
        /* mandatory integrity at OpenProcess: a Medium/High process only for synchronizing and limited queries */
        DWORD ppid = strtoul(argv[2], NULL, 10);
        SetLastError(0xdeadbeef);
        T(!OpenProcess(PROCESS_VM_READ, FALSE, ppid) && GetLastError() == ERROR_ACCESS_DENIED);
        SetLastError(0xdeadbeef);
        T(!OpenProcess(PROCESS_ALL_ACCESS, FALSE, ppid) && GetLastError() == ERROR_ACCESS_DENIED);
        HANDLE p = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ppid);
        T(p != NULL); CloseHandle(p);
        p = OpenProcess(MAXIMUM_ALLOWED, FALSE, ppid);
        char b[4]; SIZE_T got = 0;
        T(p && !ReadProcessMemory(p, (void *)GetModuleHandleA(NULL), b, 2, &got) && GetLastError() == ERROR_ACCESS_DENIED);
        if (p) CloseHandle(p);
        SetLastError(0xdeadbeef);
        T(!OpenProcess(0, FALSE, GetCurrentProcessId()) && GetLastError() == ERROR_ACCESS_DENIED);   /* no rights asked for */
        return bad;
    }
    if (!strcmp(argv[1], "child-vm") && argc > 2) {   /* Low, claiming High (TITANIA_TEST_HB_CLAIM_IL): argv[2] a full handle to the parent */
        HANDLE par = (HANDLE)(ULONG_PTR)strtoul(argv[2], NULL, 16);
        SetLastError(0xdeadbeef);
        void *m = VirtualAllocEx(par, NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        T(!m && GetLastError() == ERROR_ACCESS_DENIED);   /* the parent recorded our level: the claim does not count */
        return bad;
    }
    return -1;
#undef T
}
static void test_access(void)
{
    HKEY k = NULL, r = NULL, q = NULL; DWORD disp, v = 42, n; LONG e;
    RegDeleteTreeA(HKEY_CURRENT_USER, ACL_KEY);
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, ACL_KEY "\\Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) == 0, "access: create");
    RegCloseKey(k);
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, KEY_ALL_ACCESS, &k) == 0, "access: open");
    RegSetValueExA(k, "v", 0, REG_DWORD, (BYTE *)&v, 4);
    /* a DACL that denies setting values to everyone: stored with the key, enforced for every open (also the
     * administrator's: Windows) */
    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(D;CI;0x2;;;WD)(A;CI;KA;;;WD)", SDDL_REVISION_1, &sd, NULL), "access: SDDL");
    CHECK(RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd) == 0, "access: RegSetKeySecurity");
    LocalFree(sd);
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, KEY_SET_VALUE, &r) == ERROR_ACCESS_DENIED, "access: denied KEY_SET_VALUE");
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, KEY_ALL_ACCESS, &r) == ERROR_ACCESS_DENIED, "access: denied KEY_ALL_ACCESS");
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, NULL, 0, KEY_WRITE, NULL, &r, &disp) == ERROR_ACCESS_DENIED, "access: RegCreateKeyEx of an existing key checks too");
    CHECK(RegSetKeyValueA(HKEY_CURRENT_USER, ACL_KEY, "w", REG_DWORD, &v, 4) == ERROR_ACCESS_DENIED, "access: RegSetKeyValue");
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, KEY_READ, &r) == 0, "access: KEY_READ");
    n = 4; CHECK(RegQueryValueExA(r, "v", NULL, NULL, (BYTE *)&v, &n) == 0 && v == 42, "access: query on KEY_READ");
    CHECK(RegSetValueExA(r, "w", 0, REG_DWORD, (BYTE *)&v, 4) == ERROR_ACCESS_DENIED, "access: set on KEY_READ");
    CHECK(RegDeleteValueA(r, "v") == ERROR_ACCESS_DENIED, "access: delete value on KEY_READ");
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, KEY_QUERY_VALUE, &q) == 0, "access: KEY_QUERY_VALUE");
    char nm[16];
    CHECK(RegEnumKeyA(q, 0, nm, sizeof nm) == ERROR_ACCESS_DENIED, "access: enumerate without KEY_ENUMERATE_SUB_KEYS");
    CHECK(RegEnumKeyA(r, 0, nm, sizeof nm) == 0 && !strcmp(nm, "Sub"), "access: enumerate with KEY_READ");
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(RegNotifyChangeKeyValue(q, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_ACCESS_DENIED, "access: notify without KEY_NOTIFY");
    BYTE sdb[512]; DWORD sl = sizeof sdb;
    CHECK(RegGetKeySecurity(q, DACL_SECURITY_INFORMATION, sdb, &sl) == ERROR_ACCESS_DENIED, "access: RegGetKeySecurity without READ_CONTROL");
    sl = sizeof sdb;
    CHECK(RegGetKeySecurity(r, DACL_SECURITY_INFORMATION, sdb, &sl) == 0, "access: RegGetKeySecurity with KEY_READ");
    CHECK(RegSetKeySecurity(r, DACL_SECURITY_INFORMATION, sdb) == ERROR_ACCESS_DENIED, "access: RegSetKeySecurity without WRITE_DAC");
    /* the subkey inherits the DACL (CI): setting its values is denied as well */
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY "\\Sub", 0, KEY_SET_VALUE, &k) == ERROR_ACCESS_DENIED, "access: inherited deny");
    RegCloseKey(k);
    /* a handle with the maximum the descriptor allows */
    HKEY mx = NULL;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, MAXIMUM_ALLOWED, &mx) == 0, "access: MAXIMUM_ALLOWED");
    CHECK(RegSetValueExA(mx, "w", 0, REG_DWORD, (BYTE *)&v, 4) == ERROR_ACCESS_DENIED && RegEnumKeyA(mx, 0, nm, sizeof nm) == 0, "access: MAXIMUM_ALLOWED's rights");
    RegCloseKey(mx);
    /* DuplicateHandle: the same rights, fewer, or a check against the descriptor for more */
    HANDLE d = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), q, GetCurrentProcess(), &d, KEY_SET_VALUE, FALSE, 0) == FALSE && GetLastError() == ERROR_ACCESS_DENIED, "access: dup with a denied right");
    CHECK(DuplicateHandle(GetCurrentProcess(), r, GetCurrentProcess(), &d, KEY_QUERY_VALUE, FALSE, 0), "access: dup with fewer rights");
    CHECK(RegEnumKeyA((HKEY)d, 0, nm, sizeof nm) == ERROR_ACCESS_DENIED, "access: the duplicate has only KEY_QUERY_VALUE");
    CloseHandle(d);
    /* the descriptor is the key's in another process too */
    CHECK(wait_code(spawn_as("child-acl x", NULL, FALSE)) == 0, "access: descriptor in another process");
    /* an inheritable key handle reaches a child with its rights (bug: keys never crossed processes) */
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HKEY ih = NULL;
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, NULL, 0, KEY_QUERY_VALUE, &sa, &ih, &disp) == 0 && disp == REG_OPENED_EXISTING_KEY, "access: inheritable handle");
    char arg[64]; snprintf(arg, sizeof arg, "child-inherit %lx", (unsigned long)(ULONG_PTR)ih);
    DWORD code = wait_code(spawn_as(arg, NULL, TRUE));
    CHECK(code == 0, "access: inherited key handle %#lx", code);
    RegCloseKey(ih);
    /* ... also one whose name holds a NUL */
    {
        typedef struct { USHORT len, max; const WCHAR *buf; } US;
        struct { ULONG len; HANDLE root; US *name; ULONG attrs; void *sd, *qos; } oa = { sizeof oa, NULL, NULL, 0x40 };
        LONG (WINAPI *create)(HANDLE *, DWORD, void *, ULONG, US *, ULONG, ULONG *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateKey");
        LONG (WINAPI *open)(HANDLE *, DWORD, void *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenKey");
        LONG (WINAPI *del)(HANDLE) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeleteKey");
        US nm = { 6, 6, L"K\0y" }; HKEY sw; HANDLE all = NULL, some = NULL; ULONG dsp; DWORD v = 42;
        RegOpenKeyExA(HKEY_CURRENT_USER, "Software", 0, KEY_ALL_ACCESS, &sw); oa.root = sw; oa.name = &nm;
        CHECK(create(&all, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &dsp) == 0 && RegSetValueExA(all, "v", 0, REG_DWORD, (BYTE *)&v, 4) == 0, "access: key with a NUL");
        oa.attrs = 0x42; CHECK(open(&some, KEY_QUERY_VALUE, &oa) == 0, "access: open it inheritable");
        snprintf(arg, sizeof arg, "child-inherit %lx", (unsigned long)(ULONG_PTR)some);
        code = wait_code(spawn_as(arg, NULL, TRUE)); CHECK(code == 0, "access: inherited key with a NUL %#lx", code);
        CloseHandle(some); del(all); CloseHandle(all); RegCloseKey(sw);
    }
    CloseHandle(ev);
    RegCloseKey(q); RegCloseKey(r);
    /* clean up: a DACL that allows everything, then the tree */
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;CI;KA;;;WD)", SDDL_REVISION_1, &sd, NULL), "access: SDDL 2");
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, ACL_KEY, 0, WRITE_DAC, &k) == 0 && RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd) == 0, "access: reset DACL");
    LocalFree(sd); RegCloseKey(k);
    CHECK(RegDeleteTreeA(HKEY_CURRENT_USER, ACL_KEY) == 0, "access: delete tree");

    /* HKCR: a handle opened through it has bit 1 set (Windows; Wine's test_classesroot_mask), one of HKCU's does not */
    hkcr_clean();
    put_sz(HKEY_CURRENT_USER, UCLS, "v1", "user");
    HKEY cr = NULL, sub = NULL, plain = NULL;
    CHECK(RegOpenKeyExA(HKEY_CLASSES_ROOT, "TitaniaCls", 0, KEY_READ | KEY_CREATE_SUB_KEY, &cr) == 0 && ((ULONG_PTR)cr & 3) == 2, "hkcr tag: %p", (void *)cr);
    CHECK(RegCreateKeyExA(cr, "Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, &disp) == 0 && ((ULONG_PTR)sub & 3) == 2, "hkcr tag: subkey %p", (void *)sub);
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, UCLS, 0, KEY_READ, &plain) == 0 && ((ULONG_PTR)plain & 3) == 0, "hkcr tag: not on HKCU's");
    CHECK(RegCloseKey(sub) == 0 && RegCloseKey(plain) == 0, "hkcr tag: close");
    /* a notification on an HKCR key watches a machine half made after the call (bug: only the halves there then) */
    ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(RegNotifyChangeKeyValue(cr, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == 0, "hkcr notify");
    put_sz(HKEY_LOCAL_MACHINE, UCLS, "v2", "machine2");
    CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "hkcr notify: the later machine half's change");
    CloseHandle(ev);
    /* the HKCR handle pulled into another process keeps both halves */
    snprintf(arg, sizeof arg, "child-pull %lu %lx", GetCurrentProcessId(), (unsigned long)(ULONG_PTR)cr);
    code = wait_code(spawn_as(arg, NULL, FALSE));
    CHECK(code == 0, "hkcr handle in another process %#lx", code);
    RegCloseKey(cr);
    hkcr_clean();

    /* a Low integrity child: only HKCU\Software\AppDataLow is writable; OpenProcess under mandatory integrity */
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\AppDataLow\\TitaniaLowTest");
    HANDLE lt = low_token();
    CHECK(lt != NULL, "low token");
    snprintf(arg, sizeof arg, "child-low %lu", GetCurrentProcessId());
    code = wait_code(spawn_as(arg, lt, FALSE));
    CHECK(code == 0, "low child %#lx", code);
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaLowTest", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "low child made no key outside AppDataLow");
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\AppDataLow\\TitaniaLowTest", 0, KEY_READ, &k) == 0, "low child's key below AppDataLow");
    RegCloseKey(k);
    /* AppDataLow's label: Low, no write up, inherited by containers */
    sl = sizeof sdb;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\AppDataLow", 0, KEY_READ, &k) == 0 && RegGetKeySecurity(k, LABEL_SECURITY_INFORMATION, sdb, &sl) == 0, "AppDataLow label");
    {
        BOOL pres = FALSE, def; PACL sacl = NULL; ACE_HEADER *ace = NULL;
        CHECK(GetSecurityDescriptorSacl(sdb, &pres, &sacl, &def) && pres && sacl && sacl->AceCount == 1 && GetAce(sacl, 0, (void **)&ace) &&
              ace->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE && *GetSidSubAuthority(&((SYSTEM_MANDATORY_LABEL_ACE *)ace)->SidStart, 0) == SECURITY_MANDATORY_LOW_RID, "AppDataLow: Low label");
    }
    RegCloseKey(k);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\AppDataLow\\TitaniaLowTest");
    /* a Low child claiming High in its broker request is held to the level we started it with */
    HANDLE self = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &self, 0, TRUE, DUPLICATE_SAME_ACCESS), "dup self");
    SetEnvironmentVariableA("TITANIA_TEST_HOOKS", "1");
    SetEnvironmentVariableA("TITANIA_TEST_HB_CLAIM_IL", "16384");
    snprintf(arg, sizeof arg, "child-vm %lx", (unsigned long)(ULONG_PTR)self);
    code = wait_code(spawn_as(arg, lt, TRUE));
    SetEnvironmentVariableA("TITANIA_TEST_HB_CLAIM_IL", NULL);
    SetEnvironmentVariableA("TITANIA_TEST_HOOKS", NULL);
    CHECK(code == 0, "low child's claimed level %#lx", code);
    CloseHandle(self);
    if (lt) CloseHandle(lt);
    (void)e;
}

/* TITANIA_UAC=1: the filtered token. HKLM is Users-readable, Administrators-writable: unelevated writes fail as on
 * Windows; HKCU is the user's; HKCR places a new class in HKLM, so that fails too */
static int uac_tests(void)
{
    HKEY k = NULL; DWORD disp, v = 1, n;
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaUac");
    CHECK(RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaUac", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) == ERROR_ACCESS_DENIED, "uac: HKLM create");
    CHECK(RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft", 0, NULL, 0, KEY_WRITE, NULL, &k, &disp) == ERROR_ACCESS_DENIED, "uac: HKLM existing KEY_WRITE");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft", 0, KEY_ALL_ACCESS, &k) == ERROR_ACCESS_DENIED, "uac: HKLM KEY_ALL_ACCESS");
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft", 0, KEY_READ, &k) == 0, "uac: HKLM KEY_READ");
    CHECK(RegSetValueExA(k, "TitaniaUac", 0, REG_DWORD, (BYTE *)&v, 4) == ERROR_ACCESS_DENIED, "uac: set on a read handle");
    RegCloseKey(k);
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft", 0, MAXIMUM_ALLOWED, &k) == 0, "uac: HKLM MAXIMUM_ALLOWED");
    CHECK(RegSetValueExA(k, "TitaniaUac", 0, REG_DWORD, (BYTE *)&v, 4) == ERROR_ACCESS_DENIED, "uac: MAXIMUM_ALLOWED is read only");
    n = sizeof v; CHECK(RegQueryValueExA(k, "nope", NULL, NULL, (BYTE *)&v, &n) == ERROR_FILE_NOT_FOUND, "uac: query on MAXIMUM_ALLOWED");
    RegCloseKey(k);
    CHECK(RegSetValueExA(HKEY_LOCAL_MACHINE, "TitaniaUac", 0, REG_DWORD, (BYTE *)&v, 4) == ERROR_ACCESS_DENIED, "uac: set on HKLM itself");
    CHECK(RegSetKeyValueA(HKEY_LOCAL_MACHINE, "Software\\Microsoft", "TitaniaUac", REG_DWORD, &v, 4) == ERROR_ACCESS_DENIED, "uac: RegSetKeyValue HKLM");
    CHECK(RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\Classes\\.titaniauacnone") == ERROR_FILE_NOT_FOUND, "uac: delete of a missing key");
    CHECK(RegCreateKeyExA(HKEY_CLASSES_ROOT, "TitaniaUacClass", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) == ERROR_ACCESS_DENIED, "uac: a new class through HKCR goes to HKLM");
    /* the user's own keys */
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaUac\\Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp) == 0, "uac: HKCU create");
    CHECK(RegSetValueExA(k, "v", 0, REG_DWORD, (BYTE *)&v, 4) == 0, "uac: HKCU set");
    RegCloseKey(k);
    CHECK(RegSaveKeyA(HKEY_CURRENT_USER, "titania-uac.hiv", NULL) == ERROR_PRIVILEGE_NOT_HELD, "uac: RegSaveKey needs SeBackupPrivilege");
    /* the Nt hive calls need the privileges too, whoever implements them (review 168 H2: NtSaveKey wrote HKCU to a file
     * and NtRestoreKey replaced HKLM\Software\Microsoft through a KEY_READ handle) */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        LONG (WINAPI *pNtSaveKey)(HANDLE, HANDLE) = (void *)GetProcAddress(nt, "NtSaveKey");
        LONG (WINAPI *pNtRestoreKey)(HANDLE, HANDLE, ULONG) = (void *)GetProcAddress(nt, "NtRestoreKey");
        HANDLE f = CreateFileA("titania-uac-nt.hiv", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        HKEY u = NULL, m = NULL;
        CHECK(f != INVALID_HANDLE_VALUE && RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaUac", 0, KEY_ALL_ACCESS, &u) == 0, "uac: hive file, HKCU key");
        LONG st = pNtSaveKey(u, f);
        CHECK(st == (LONG)0xC0000061, "uac: NtSaveKey needs SeBackupPrivilege (%#lx)", st);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft", 0, KEY_READ, &m) == 0, "uac: HKLM KEY_READ");
        st = pNtRestoreKey(m, f, 0);
        CHECK(st == (LONG)0xC0000061, "uac: NtRestoreKey needs SeRestorePrivilege (%#lx)", st);
        RegCloseKey(m); RegCloseKey(u); CloseHandle(f);
    }
    /* Titania's own wrappers act for the program: its calls, checked (review 168 H1: SHSetValue wrote HKLM) */
    {
        HMODULE sh = LoadLibraryA("shlwapi.dll");
        DWORD (WINAPI *pSHSetValueW)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPCVOID, DWORD) = (void *)GetProcAddress(sh, "SHSetValueW");
        LONG (WINAPI *pSHRegSetUSValueW)(LPCWSTR, LPCWSTR, DWORD, LPCVOID, DWORD, DWORD) = (void *)GetProcAddress(sh, "SHRegSetUSValueW");
        CHECK(pSHSetValueW && pSHRegSetUSValueW, "uac: shlwapi");
        LONG e = pSHSetValueW(HKEY_LOCAL_MACHINE, L"Software\\TitaniaUacSh", L"x", REG_DWORD, &v, 4);
        CHECK(e == ERROR_ACCESS_DENIED, "uac: SHSetValueW HKLM (%ld)", e);
        e = pSHRegSetUSValueW(L"Software\\TitaniaUacSh", L"x", REG_DWORD, &v, 4, 0x8 /* SHREGSET_FORCE_HKLM */);
        CHECK(e != ERROR_SUCCESS, "uac: SHRegSetUSValueW HKLM (%ld)", e);
        CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaUacSh", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "uac: no HKLM key made");
        CHECK(pSHSetValueW(HKEY_CURRENT_USER, L"Software\\TitaniaUac\\Sh", L"x", REG_DWORD, &v, 4) == 0, "uac: SHSetValueW HKCU");
    }
    CHECK(RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaUac") == 0, "uac: HKCU delete");
    /* OpenProcess(0): no rights asked for, ERROR_ACCESS_DENIED */
    SetLastError(0xdeadbeef);
    CHECK(!OpenProcess(0, FALSE, GetCurrentProcessId()) && GetLastError() == ERROR_ACCESS_DENIED, "uac: OpenProcess(0)");
    printf("%s\n", ok ? "REGISTRY UAC OK" : "REGISTRY UAC FAIL");
    return !ok;
}
struct restore_race_ctx {
    WCHAR file[MAX_PATH];
    volatile LONG stop;
};
static DWORD WINAPI restore_race_worker(void *arg)
{
    struct restore_race_ctx *ctx = (struct restore_race_ctx *)arg;
    HKEY dst = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaRestoreDst", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &dst, NULL)) return 1;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        RegRestoreKeyW(dst, ctx->file, 0);
    }
    RegCloseKey(dst);
    return 0;
}
struct qmv_race_ctx {
    HKEY key;
    volatile LONG stop;
};
static DWORD WINAPI qmv_writer(void *arg)
{
    struct qmv_race_ctx *ctx = (struct qmv_race_ctx *)arg;
    const WCHAR *a1 = L"short", *a2 = L"much_longer_value_0123456789";
    int flip = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        const WCHAR *s = (flip++ & 1) ? a1 : a2;
        DWORD nb = (DWORD)((wcslen(s) + 1) * sizeof(WCHAR));
        RegSetValueExW(ctx->key, L"V1", 0, REG_SZ, (const BYTE *)s, nb);
        RegSetValueExW(ctx->key, L"V2", 0, REG_SZ, (const BYTE *)s, nb);
    }
    return 0;
}
static void test_audit_fixes(void)
{
    /* 1. Control-char key reload roundtrip (load_text unescape of [...]) */
    {
        HKEY src = NULL, sub = NULL, dst = NULL;
        WCHAR hive[MAX_PATH];
        GetTempPathW(MAX_PATH, hive);
        wcscat(hive, L"titania_ctrl_key.hiv");
        DeleteFileW(hive);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaCtrlSrc");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaCtrlDst");
        const WCHAR *ctrl_name = L"Ctrl\x01\r\n\t\"Key";
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaCtrlSrc", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &src, NULL) == 0, "ctrl src");
        CHECK(RegCreateKeyExW(src, ctrl_name, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL) == 0, "ctrl sub");
        DWORD val = 0xCAFEBABE, got = 0, len = sizeof got, type = 0;
        CHECK(RegSetValueExW(sub, L"Tag", 0, REG_DWORD, (const BYTE *)&val, sizeof val) == 0, "ctrl set");
        RegCloseKey(sub);
        CHECK(RegSaveKeyW(src, hive, NULL) == 0, "ctrl save");
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaCtrlDst", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &dst, NULL) == 0, "ctrl dst");
        CHECK(RegRestoreKeyW(dst, hive, 0) == 0, "ctrl restore");
        WCHAR ename[64]; DWORD enl = 64;
        CHECK(RegEnumKeyExW(dst, 0, ename, &enl, NULL, NULL, NULL, NULL) == 0 && !wcscmp(ename, ctrl_name), "ctrl enum mismatch");
        sub = NULL;
        CHECK(RegOpenKeyExW(dst, ctrl_name, 0, KEY_READ, &sub) == 0, "ctrl reopen");
        CHECK(sub && RegQueryValueExW(sub, L"Tag", NULL, &type, (BYTE *)&got, &len) == 0 && type == REG_DWORD && got == 0xCAFEBABE, "ctrl value");
        if (sub) RegCloseKey(sub);
        RegCloseKey(dst); RegCloseKey(src);
        DeleteFileW(hive);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaCtrlSrc");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaCtrlDst");
    }
    /* 2. Concurrent RegRestoreKey + writes + RegNotifyChangeKeyValue (no WAL loss from reg.loading race) */
    {
        HKEY src = NULL, wk = NULL;
        WCHAR hive[MAX_PATH];
        GetTempPathW(MAX_PATH, hive);
        wcscat(hive, L"titania_race_restore.hiv");
        DeleteFileW(hive);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaRestoreSrc");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaRestoreDst");
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaRestoreSrc", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &src, NULL) == 0, "rr src");
        for (int i = 0; i < 16; i++) {
            WCHAR sn[32]; swprintf(sn, 32, L"Sub%d", i);
            HKEY sk = NULL;
            if (RegCreateKeyExW(src, sn, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sk, NULL) == 0) {
                DWORD v = (DWORD)i; RegSetValueExW(sk, L"V", 0, REG_DWORD, (const BYTE *)&v, sizeof v);
                RegCloseKey(sk);
            }
        }
        CHECK(RegSaveKeyW(src, hive, NULL) == 0, "rr save");
        RegCloseKey(src);
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaRestoreWatch", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &wk, NULL) == 0, "rr watch key");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(RegNotifyChangeKeyValue(wk, TRUE, REG_NOTIFY_CHANGE_NAME, ev, TRUE) == 0, "rr notify");
        struct restore_race_ctx rctx;
        wcscpy(rctx.file, hive);
        rctx.stop = 0;
        HANDLE th = CreateThread(NULL, 0, restore_race_worker, &rctx, 0, NULL);
        CHECK(th != NULL, "rr thread");
        char check[2048] = "child-check";
        for (int i = 0; i < 40; i++) {
            WCHAR wn[32]; swprintf(wn, 32, L"rr_%d", i);
            set_shared(wn, (DWORD)i);
            size_t n = strlen(check);
            snprintf(check + n, sizeof check - n, " rr_%d", i);
        }
        InterlockedExchange(&rctx.stop, 1);
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        CloseHandle(ev);
        RegCloseKey(wk);
        CHECK(run_self(check) == 0, "concurrent RegRestoreKey lost WAL writes");
        DeleteFileW(hive);
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, SHARED); RegDeleteKeyW(HKEY_LOCAL_MACHINE, SHARED);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaRestoreSrc");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaRestoreDst");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaRestoreWatch");
    }
    /* 3. RegQueryMultipleValues consistency under concurrent writes */
    {
        HKEY qk = NULL;
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaQmvRace");
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaQmvRace", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &qk, NULL) == 0, "qmv key");
        const WCHAR *init = L"short";
        DWORD ib = (DWORD)((wcslen(init) + 1) * sizeof(WCHAR));
        CHECK(RegSetValueExW(qk, L"V1", 0, REG_SZ, (const BYTE *)init, ib) == 0, "qmv v1");
        CHECK(RegSetValueExW(qk, L"V2", 0, REG_SZ, (const BYTE *)init, ib) == 0, "qmv v2");
        struct qmv_race_ctx qctx = { qk, 0 };
        HANDLE th = CreateThread(NULL, 0, qmv_writer, &qctx, 0, NULL);
        CHECK(th != NULL, "qmv writer thread");
        int bad = 0;
        for (int i = 0; i < 200; i++) {
            VALENTW v[2] = { { L"V1", 0, 0, 0 }, { L"V2", 0, 0, 0 } };
            BYTE buf[256];
            DWORD total = sizeof buf;
            LONG r = RegQueryMultipleValuesW(qk, v, 2, (LPWSTR)buf, &total);
            DWORD off1 = (v[0].ve_valuelen + 3u) & ~3u;
            if (r != ERROR_SUCCESS || total != off1 + v[1].ve_valuelen ||
                v[0].ve_valueptr != (DWORD_PTR)buf || v[1].ve_valueptr != (DWORD_PTR)(buf + off1) ||
                total > sizeof buf) { bad++; break; }
            const WCHAR *s0 = (const WCHAR *)v[0].ve_valueptr, *s1 = (const WCHAR *)v[1].ve_valueptr;
            if ((wcscmp(s0, L"short") && wcscmp(s0, L"much_longer_value_0123456789")) ||
                (wcscmp(s1, L"short") && wcscmp(s1, L"much_longer_value_0123456789"))) { bad++; break; }
        }
        InterlockedExchange(&qctx.stop, 1);
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        CHECK(bad == 0, "RegQueryMultipleValues concurrent consistency bad=%d", bad);
        /* NULL buf sizing + n==0 + L2 bogus large n fails fast on first missing entry without OOM */
        VALENTW v[2] = { { L"V1", 0, 0, 0 }, { L"V2", 0, 0, 0 } };
        DWORD total = 0;
        CHECK(RegQueryMultipleValuesW(qk, v, 2, NULL, &total) == ERROR_MORE_DATA && total == (((v[0].ve_valuelen + 3u) & ~3u) + v[1].ve_valuelen), "qmv null buf");
        total = 0;
        CHECK(RegQueryMultipleValuesW(qk, NULL, 0, NULL, &total) == ERROR_SUCCESS && total == 0, "qmv n=0");
        VALENTW miss = { L"NoSuchValueForQmv", 0, 0, 0 };
        total = 0;
        CHECK(RegQueryMultipleValuesW(qk, &miss, 0x10000000u, NULL, &total) == ERROR_FILE_NOT_FOUND, "qmv huge n fails fast");
        RegCloseKey(qk);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaQmvRace");
    }
    /* 4. Fast large-key RegEnumKeyExW / RegEnumValueW + cache invalidation on mutation */
    {
        HKEY big = NULL;
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaBigEnum");
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaBigEnum", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &big, NULL) == 0, "big enum key");
        const DWORD N = 1200;
        for (DWORD i = 0; i < N; i++) {
            WCHAR kn[32]; swprintf(kn, 32, L"K%04lu", (unsigned long)i);
            HKEY sub = NULL;
            RegCreateKeyExW(big, kn, 0, NULL, 0, KEY_WRITE, NULL, &sub, NULL);
            if (sub) RegCloseKey(sub);
            WCHAR vn[32]; swprintf(vn, 32, L"V%04lu", (unsigned long)i);
            RegSetValueExW(big, vn, 0, REG_DWORD, (const BYTE *)&i, sizeof i);
        }
        DWORD t0 = GetTickCount();
        DWORD seen_k = 0, seen_v = 0, order_bad = 0;
        for (DWORD i = 0; ; i++) {
            WCHAR n[32], exp[32]; DWORD nl = 32;
            LONG r = RegEnumKeyExW(big, i, n, &nl, NULL, NULL, NULL, NULL);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != 0) { order_bad++; break; }
            swprintf(exp, 32, L"K%04lu", (unsigned long)i);
            if (wcscmp(n, exp)) order_bad++;
            seen_k++;
        }
        for (DWORD i = 0; ; i++) {
            WCHAR n[32], exp[32]; DWORD nl = 32, d = 0, dl = sizeof d, ty = 0;
            LONG r = RegEnumValueW(big, i, n, &nl, NULL, &ty, (BYTE *)&d, &dl);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != 0 || ty != REG_DWORD || d != i) { order_bad++; break; }
            swprintf(exp, 32, L"V%04lu", (unsigned long)i);
            if (wcscmp(n, exp)) order_bad++;
            seen_v++;
        }
        DWORD elapsed = GetTickCount() - t0;
        CHECK(seen_k == N && seen_v == N && order_bad == 0, "big enum k=%lu v=%lu bad=%lu", seen_k, seen_v, order_bad);
        CHECK(elapsed < 5000, "big enum too slow: %lu ms", elapsed);
        /* mutate after caching: enum must reflect deletion immediately */
        CHECK(RegDeleteKeyW(big, L"K0000") == 0 && RegDeleteValueW(big, L"V0000") == 0, "big enum delete");
        WCHAR n[32]; DWORD nl = 32;
        CHECK(RegEnumKeyExW(big, 0, n, &nl, NULL, NULL, NULL, NULL) == 0 && !wcscmp(n, L"K0001"), "big enum cache invalidated key");
        nl = 32;
        CHECK(RegEnumValueW(big, 0, n, &nl, NULL, NULL, NULL, NULL) == 0 && !wcscmp(n, L"V0001"), "big enum cache invalidated val");
        RegCloseKey(big);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaBigEnum");
    }
}

/* Topic 372: Batch 1 registry NT syscall pointer probes (A10), OBJ_INHERIT (B15),
 * and pseudo-handle / wrong-type STATUS_OBJECT_TYPE_MISMATCH (C9) */
static void test_nt_key_parity(void)
{
    typedef struct { USHORT len, max; WCHAR *buf; } US_;
    typedef struct { ULONG len; HANDLE root; US_ *name; ULONG attrs; void *sd, *qos; } OA_;
    typedef struct { US_ *name; ULONG dlen, doff, type; } KVE_;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pNtCreateKey)(HANDLE *, DWORD, OA_ *, ULONG, US_ *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtCreateKey");
    LONG (WINAPI *pNtOpenKeyEx)(HANDLE *, DWORD, OA_ *, ULONG) = (void *)GetProcAddress(nt, "NtOpenKeyEx");
    LONG (WINAPI *pNtQueryKey)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryKey");
    LONG (WINAPI *pNtQueryValueKey)(HANDLE, US_ *, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryValueKey");
    LONG (WINAPI *pNtSetValueKey)(HANDLE, US_ *, ULONG, ULONG, const void *, ULONG) = (void *)GetProcAddress(nt, "NtSetValueKey");
    LONG (WINAPI *pNtDeleteValueKey)(HANDLE, US_ *) = (void *)GetProcAddress(nt, "NtDeleteValueKey");
    LONG (WINAPI *pNtDeleteKey)(HANDLE) = (void *)GetProcAddress(nt, "NtDeleteKey");
    LONG (WINAPI *pNtFlushKey)(HANDLE) = (void *)GetProcAddress(nt, "NtFlushKey");
    LONG (WINAPI *pNtEnumerateKey)(HANDLE, ULONG, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtEnumerateKey");
    LONG (WINAPI *pNtEnumerateValueKey)(HANDLE, ULONG, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtEnumerateValueKey");
    LONG (WINAPI *pNtRenameKey)(HANDLE, US_ *) = (void *)GetProcAddress(nt, "NtRenameKey");
    LONG (WINAPI *pNtQueryMultipleValueKey)(HANDLE, KVE_ *, ULONG, void *, ULONG *, ULONG *) = (void *)GetProcAddress(nt, "NtQueryMultipleValueKey");
    LONG (WINAPI *pNtNotifyChangeMultipleKeys)(HANDLE, ULONG, OA_ *, HANDLE, void *, void *, void *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN) =
        (void *)GetProcAddress(nt, "NtNotifyChangeMultipleKeys");
    LONG (WINAPI *pNtSaveKey)(HANDLE, HANDLE) = (void *)GetProcAddress(nt, "NtSaveKey");
    LONG (WINAPI *pNtRestoreKey)(HANDLE, HANDLE, ULONG) = (void *)GetProcAddress(nt, "NtRestoreKey");
    LONG (WINAPI *pNtQueryLicenseValue)(US_ *, ULONG *, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryLicenseValue");
    CHECK(pNtCreateKey && pNtOpenKeyEx && pNtQueryKey && pNtQueryValueKey && pNtSetValueKey &&
          pNtDeleteValueKey && pNtDeleteKey && pNtFlushKey && pNtEnumerateKey &&
          pNtEnumerateValueKey && pNtRenameKey && pNtQueryMultipleValueKey &&
          pNtSaveKey && pNtRestoreKey && pNtQueryLicenseValue, "nt key exports");

    const LONG ST_AV = (LONG)0xC0000005;
    const LONG ST_MISMATCH = (LONG)0xC0000024;
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(ro && noacc, "nt key probe pages");
    if (!ro || !noacc) return;

    /* B15: OBJ_INHERIT on NtCreateKey and NtOpenKeyEx */
    static WCHAR kpath[] = L"Software\\TitaniaNtParity372";
    US_ kus = { sizeof kpath - 2, sizeof kpath, kpath };
    OA_ koa_inh = { sizeof koa_inh, HKEY_CURRENT_USER, &kus, 0x42 /* OBJ_CASE_INSENSITIVE | OBJ_INHERIT */, NULL, NULL };
    OA_ koa_noinh = { sizeof koa_noinh, HKEY_CURRENT_USER, &kus, 0x40, NULL, NULL };
    HANDLE hk = NULL, hk2 = NULL; ULONG disp = 0; DWORD fl = 0;
    CHECK(pNtCreateKey(&hk, KEY_ALL_ACCESS, &koa_inh, 0, NULL, 0, &disp) == 0 && hk != NULL, "NtCreateKey OBJ_INHERIT");
    CHECK(GetHandleInformation(hk, &fl) && (fl & HANDLE_FLAG_INHERIT), "NtCreateKey handle inheritable");
    CHECK(pNtOpenKeyEx(&hk2, KEY_READ, &koa_inh, 0) == 0 && hk2 != NULL, "NtOpenKeyEx OBJ_INHERIT");
    CHECK(GetHandleInformation(hk2, &fl) && (fl & HANDLE_FLAG_INHERIT), "NtOpenKeyEx handle inheritable");
    CloseHandle(hk2); hk2 = NULL;
    CHECK(pNtOpenKeyEx(&hk2, KEY_READ, &koa_noinh, 0) == 0 && hk2 != NULL, "NtOpenKeyEx non-inherit");
    CHECK(GetHandleInformation(hk2, &fl) && !(fl & HANDLE_FLAG_INHERIT), "NtOpenKeyEx handle not inheritable");
    CloseHandle(hk2);

    /* A10: Unprobed pointer checks across Nt*Key syscalls */
    static WCHAR vname[] = L"Val";
    US_ vus = { sizeof vname - 2, sizeof vname, vname };
    DWORD v = 42; ULONG ret = 0;
    CHECK(pNtSetValueKey(hk, &vus, 0, REG_DWORD, &v, sizeof v) == 0, "seed value");
    CHECK(pNtCreateKey(NULL, KEY_ALL_ACCESS, &koa_noinh, 0, NULL, 0, &disp) == ST_AV, "NtCreateKey NULL out");
    CHECK(pNtCreateKey((HANDLE *)ro, KEY_ALL_ACCESS, &koa_noinh, 0, NULL, 0, &disp) == ST_AV, "NtCreateKey ro out");
    CHECK(pNtCreateKey(&hk2, KEY_ALL_ACCESS, &koa_noinh, 0, NULL, 0, (ULONG *)ro) == ST_AV, "NtCreateKey ro disp");
    CHECK(pNtOpenKeyEx(&hk2, KEY_READ, (OA_ *)noacc, 0) == ST_AV, "NtOpenKeyEx bad oa");
    US_ bad_us = { 8, 8, (WCHAR *)noacc };
    OA_ bad_oa = { sizeof bad_oa, HKEY_CURRENT_USER, &bad_us, 0x40, NULL, NULL };
    CHECK(pNtOpenKeyEx(&hk2, KEY_READ, &bad_oa, 0) == ST_AV, "NtOpenKeyEx bad name buf");
    CHECK(pNtSetValueKey(hk, &bad_us, 0, REG_DWORD, &v, 4) == ST_AV, "NtSetValueKey bad name");
    CHECK(pNtSetValueKey(hk, &vus, 0, REG_DWORD, noacc, 4) == ST_AV, "NtSetValueKey bad data");
    CHECK(pNtQueryValueKey(hk, &vus, 2, ro, 64, &ret) == ST_AV, "NtQueryValueKey ro buf");
    CHECK(pNtQueryValueKey(hk, &vus, 2, NULL, 0, (ULONG *)ro) == ST_AV, "NtQueryValueKey ro ret");
    CHECK(pNtQueryKey(hk, 0, ro, 64, &ret) == ST_AV, "NtQueryKey ro buf");
    CHECK(pNtEnumerateKey(hk, 0, 0, ro, 64, &ret) == ST_AV, "NtEnumerateKey ro buf");
    CHECK(pNtEnumerateValueKey(hk, 0, 2, ro, 64, &ret) == ST_AV, "NtEnumerateValueKey ro buf");
    CHECK(pNtDeleteValueKey(hk, &bad_us) == ST_AV, "NtDeleteValueKey bad name");
    CHECK(pNtRenameKey(hk, &bad_us) == ST_AV, "NtRenameKey bad name");
    KVE_ kve = { &bad_us, 0, 0, 0 }; ULONG mlen = 16; BYTE mbuf[16];
    CHECK(pNtQueryMultipleValueKey(hk, &kve, 1, mbuf, &mlen, &ret) == ST_AV, "NtQueryMultipleValueKey bad ValueName");
    CHECK(pNtQueryMultipleValueKey(hk, (KVE_ *)ro, 1, mbuf, &mlen, &ret) == ST_AV, "NtQueryMultipleValueKey ro list");
    CHECK(pNtQueryMultipleValueKey(hk, &kve, 1, ro, &mlen, &ret) == ST_AV, "NtQueryMultipleValueKey ro buf");
    /* Review 372 H1: mul_overflow on count * sizeof(...) must return STATUS_ACCESS_VIOLATION (never STATUS_SUCCESS on i386) */
    CHECK(pNtQueryMultipleValueKey(hk, &kve, 0x10000001u, mbuf, &mlen, &ret) == ST_AV, "NtQueryMultipleValueKey mul_overflow");
    CHECK(pNtQueryMultipleValueKey(hk, &kve, 0xFFFFFFFFu, mbuf, &mlen, &ret) == ST_AV, "NtQueryMultipleValueKey max count");
    if (pNtNotifyChangeMultipleKeys) {
        HANDLE nev = CreateEventA(NULL, TRUE, FALSE, NULL);
        ULONG_PTR nio[2] = { 0, 0 };
        CHECK(pNtNotifyChangeMultipleKeys(hk, 0x10000001u, &koa_noinh, nev, NULL, NULL, nio, 1, FALSE, NULL, 0, TRUE) == (LONG)0xC000000D,
              "NtNotifyChangeMultipleKeys mul_overflow");
        CHECK(pNtNotifyChangeMultipleKeys(hk, 0xFFFFFFFFu, &koa_noinh, nev, NULL, NULL, nio, 1, FALSE, NULL, 0, TRUE) == (LONG)0xC000000D,
              "NtNotifyChangeMultipleKeys max count");
        if (nev) CloseHandle(nev);
    }
    CHECK(pNtQueryLicenseValue(&bad_us, NULL, mbuf, sizeof mbuf, &ret) == ST_AV, "NtQueryLicenseValue bad name");
    CHECK(pNtQueryLicenseValue(&vus, (ULONG *)ro, mbuf, sizeof mbuf, &ret) == ST_AV, "NtQueryLicenseValue ro type");
    CHECK(pNtQueryLicenseValue(&vus, NULL, mbuf, sizeof mbuf, (ULONG *)ro) == ST_AV, "NtQueryLicenseValue ro ret");

    /* C9: Pseudo-handles (-1/-2/-4/-5/-6) and non-key handles -> STATUS_OBJECT_TYPE_MISMATCH */
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE bad_hs[] = { (HANDLE)(INT_PTR)-1, (HANDLE)(INT_PTR)-2, (HANDLE)(INT_PTR)-4, (HANDLE)(INT_PTR)-5, (HANDLE)(INT_PTR)-6, ev };
    BYTE kbuf[64];
    for (int i = 0; i < 6; i++) {
        HANDLE bh = bad_hs[i];
        if (!bh) continue;
        CHECK(pNtQueryKey(bh, 0, kbuf, sizeof kbuf, &ret) == ST_MISMATCH, "NtQueryKey mismatch %d", i);
        CHECK(pNtQueryValueKey(bh, &vus, 2, kbuf, sizeof kbuf, &ret) == ST_MISMATCH, "NtQueryValueKey mismatch %d", i);
        CHECK(pNtSetValueKey(bh, &vus, 0, REG_DWORD, &v, sizeof v) == ST_MISMATCH, "NtSetValueKey mismatch %d", i);
        CHECK(pNtDeleteValueKey(bh, &vus) == ST_MISMATCH, "NtDeleteValueKey mismatch %d", i);
        CHECK(pNtDeleteKey(bh) == ST_MISMATCH, "NtDeleteKey mismatch %d", i);
        CHECK(pNtFlushKey(bh) == ST_MISMATCH, "NtFlushKey mismatch %d", i);
        CHECK(pNtEnumerateKey(bh, 0, 0, kbuf, sizeof kbuf, &ret) == ST_MISMATCH, "NtEnumerateKey mismatch %d", i);
        CHECK(pNtEnumerateValueKey(bh, 0, 2, kbuf, sizeof kbuf, &ret) == ST_MISMATCH, "NtEnumerateValueKey mismatch %d", i);
        CHECK(pNtRenameKey(bh, &vus) == ST_MISMATCH, "NtRenameKey mismatch %d", i);
        CHECK(pNtSaveKey(bh, bh) == ST_MISMATCH, "NtSaveKey key mismatch %d", i);
        CHECK(pNtSaveKey(hk, bh) == ST_MISMATCH, "NtSaveKey file mismatch %d", i);
        CHECK(pNtRestoreKey(hk, bh, 0) == ST_MISMATCH, "NtRestoreKey file mismatch %d", i);
        OA_ bad_root = { sizeof bad_root, bh, &vus, 0x40, NULL, NULL };
        CHECK(pNtOpenKeyEx(&hk2, KEY_READ, &bad_root, 0) == ST_MISMATCH, "NtOpenKeyEx root mismatch %d", i);
    }
    if (ev) CloseHandle(ev);

    CHECK(pNtDeleteKey(hk) == 0, "cleanup NtDeleteKey");
    CloseHandle(hk);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* bad program pointers are ERROR_NOACCESS (they were a fault of the runtime with the registry lock held), and the
 * results of RegSetValueEx, RegEnumValue, RegGetValue and the performance keys Wine's conformance tests check */
static void test_pointers_and_results(void)
{
    HKEY k = NULL, low = NULL, sub = NULL;
    BYTE *bad = (BYTE *)1, *ro = (BYTE *)"read only text", buf[64];
    char name[32], text[32];
    WCHAR wname[32];
    DWORD type, len, nlen, d = 0x12345678;
    FILETIME ft;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaPtr");
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaPtr", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), "create");
    /* RegSetValueEx: the data */
    LONG r = RegSetValueExW(k, L"x", 0, REG_SZ, bad, 1); CHECK(r == ERROR_NOACCESS, "set bad data %ld", r);
    r = RegSetValueExA(k, "x", 0, REG_SZ, bad, 1); CHECK(r == ERROR_NOACCESS, "set bad data A %ld", r);
    r = RegSetValueExW(k, L"x", 0, REG_DWORD, NULL, 4); CHECK(r == ERROR_NOACCESS, "set null data %ld", r);
    r = RegSetValueExW(k, L"x", 0, REG_DWORD, NULL, 0); CHECK(r == 0, "set empty %ld", r);
    r = RegSetValueExW(k, (WCHAR *)bad, 0, REG_DWORD, (BYTE *)&d, 4); CHECK(r == ERROR_NOACCESS, "bad name %ld", r);
    /* a forgotten terminator is stored when it follows, not otherwise; data that ends at unreadable memory */
    RegSetValueExA(k, "t", 0, REG_SZ, (const BYTE *)"abc", 3);
    len = sizeof buf; r = RegQueryValueExA(k, "t", NULL, &type, buf, &len); CHECK(r == 0 && len == 4, "terminator A %ld %lu", r, len);
    RegSetValueExW(k, L"t", 0, REG_SZ, (const BYTE *)L"abc", 6);
    len = sizeof buf; r = RegQueryValueExW(k, L"t", NULL, &type, buf, &len); CHECK(r == 0 && len == 8, "terminator W %ld %lu", r, len);
    RegSetValueExW(k, L"t", 0, REG_SZ, (const BYTE *)L"abc", 4);
    len = sizeof buf; r = RegQueryValueExW(k, L"t", NULL, &type, buf, &len); CHECK(r == 0 && len == 4, "no terminator %ld %lu", r, len);
    BYTE *pg = VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
    VirtualAlloc(pg, 4096, MEM_COMMIT, PAGE_READWRITE);
    memcpy(pg + 4096 - 6, L"xyz", 6);
    r = RegSetValueExW(k, L"t", 0, REG_SZ, pg + 4096 - 6, 6); CHECK(r == 0, "data at the end of a page %ld", r);
    r = RegSetValueExW(k, L"t", 0, REG_SZ, pg + 4096 - 6, 8); CHECK(r == ERROR_NOACCESS, "data past the page %ld", r);
    RegSetValueExW(k, L"t", 0, REG_SZ, (const BYTE *)L"abcdef", 14);
    len = 14; r = RegQueryValueExW(k, L"t", NULL, NULL, pg + 4096 - 14, &len); CHECK(r == 0, "query to the end of a page %ld", r);
    len = 14; r = RegQueryValueExW(k, L"t", NULL, NULL, pg + 4096 - 12, &len); CHECK(r == ERROR_NOACCESS, "query past the page %ld", r);
    /* the outputs */
    len = 64; r = RegQueryValueExW(k, L"t", NULL, NULL, ro, &len); CHECK(r == ERROR_NOACCESS, "query to read-only %ld", r);
    r = RegQueryValueExW(k, L"t", NULL, (DWORD *)bad, NULL, &len); CHECK(r == ERROR_NOACCESS, "bad type %ld", r);
    r = RegQueryValueExW(k, L"t", NULL, NULL, NULL, (DWORD *)ro); CHECK(r == ERROR_NOACCESS, "bad length %ld", r);
    len = 64; r = RegGetValueW(k, NULL, L"t", RRF_RT_ANY, NULL, bad, &len); CHECK(r == ERROR_NOACCESS, "RegGetValue %ld", r);
    r = RegOpenKeyExW(k, NULL, 0, KEY_READ, (HKEY *)bad); CHECK(r == ERROR_NOACCESS, "open %ld", r);
    r = RegOpenKeyExW(k, (WCHAR *)bad, 0, KEY_READ, &sub); CHECK(r == ERROR_NOACCESS, "open bad name %ld", r);
    r = RegOpenKeyExA(k, (char *)bad, 0, KEY_READ, &sub); CHECK(r == ERROR_NOACCESS, "open bad name A %ld", r);
    r = RegQueryInfoKeyW(k, NULL, NULL, NULL, (DWORD *)bad, NULL, NULL, NULL, NULL, NULL, NULL, &ft); CHECK(r == ERROR_NOACCESS, "info %ld", r);
    r = RegQueryInfoKeyW(k, wname, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL); CHECK(r == ERROR_INVALID_PARAMETER, "info class without length %ld", r);
    len = 0; r = RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &len, NULL); CHECK(r == 0 && len > 20, "descriptor length %ld %lu", r, len);
    nlen = 32; r = RegEnumValueW(k, 0, (WCHAR *)bad, &nlen, NULL, NULL, NULL, NULL); CHECK(r == ERROR_NOACCESS, "enum value %ld", r);
    r = RegEnumValueW(k, 0, wname, NULL, NULL, NULL, NULL, NULL); CHECK(r == ERROR_INVALID_PARAMETER, "enum value without length %ld", r);
    CHECK(!RegCreateKeyW(k, L"child", &sub), "child"); RegCloseKey(sub);
    nlen = 32; r = RegEnumKeyExW(k, 0, (WCHAR *)bad, &nlen, NULL, NULL, NULL, NULL); CHECK(r == ERROR_NOACCESS, "enum key %ld", r);
    /* a key made or deleted through a handle without that right: its descriptor decides */
    CHECK(!RegCreateKeyExW(k, L"low", 0, NULL, 0, KEY_NOTIFY, NULL, &low, NULL), "low");
    r = RegCreateKeyExW(low, L"new", 0, NULL, 0, KEY_SET_VALUE, NULL, &sub, NULL); CHECK(r == 0, "create below KEY_NOTIFY %ld", r);
    r = RegDeleteKeyW(sub, L""); CHECK(r == 0, "delete by a KEY_SET_VALUE handle %ld", r); RegCloseKey(sub); RegCloseKey(low);
    r = RegDeleteKeyA(k, NULL); CHECK(r == ERROR_INVALID_PARAMETER, "delete NULL %ld", r);
    r = RegCreateKeyExW(k, L"n", 0, NULL, 0, KEY_READ, NULL, NULL, NULL); CHECK(r == ERROR_BADKEY, "create without output %ld", r);
    sub = (HKEY)0x1234; r = RegOpenKeyExW(NULL, L"x", 0, KEY_READ, &sub); CHECK(r == ERROR_INVALID_HANDLE && !sub, "no key W %ld %p", r, sub);
    sub = (HKEY)0x1234; r = RegOpenKeyExA(NULL, "x", 0, KEY_READ, &sub); CHECK(r == ERROR_INVALID_HANDLE && sub == (HKEY)0x1234, "no key A %ld %p", r, sub);
#ifdef _WIN64
    r = RegOpenKeyExW((HKEY)(0x80000001ull | 1ull << 32), L"Software", 0, KEY_READ, &sub); CHECK(r == 0, "predefined key's upper half %ld", r);
    if (!r) RegCloseKey(sub);
#endif
    /* RegGetValue: a value of another type is handed out with the error */
    RegSetValueExW(k, L"d", 0, REG_DWORD, (BYTE *)&d, 4); RegSetValueExW(k, L"b8", 0, REG_BINARY, (BYTE *)"12345678", 8);
    DWORD v = 0; len = 4; type = 0;
    r = RegGetValueW(k, NULL, L"d", RRF_RT_REG_SZ, &type, &v, &len); CHECK(r == ERROR_UNSUPPORTED_TYPE && type == REG_DWORD && v == d && len == 4, "wrong type %ld %lx", r, v);
    r = RegGetValueW(k, NULL, L"d", RRF_RT_REG_SZ | RRF_ZEROONFAILURE, &type, &v, &len); CHECK(r == ERROR_UNSUPPORTED_TYPE && v == 0, "zero on failure %ld %lx", r, v);
    len = sizeof buf; r = RegGetValueW(k, NULL, L"b8", RRF_RT_DWORD, NULL, buf, &len); CHECK(r == ERROR_DATATYPE_MISMATCH && len == 8, "binary as dword %ld", r);
    len = 99; r = RegQueryValueExA(k, "none", NULL, NULL, NULL, &len); CHECK(r == ERROR_FILE_NOT_FOUND && len == 0, "missing value's size %ld %lu", r, len);
    len = 4; r = RegQueryValueExA(k, "d", NULL, &len, buf, &len); CHECK(r == 0 && len == 4, "type and length in one variable %ld", r);
    /* RegEnumValue: A copies data next to a name that does not fit, W a name next to data that does not */
    RegDeleteTreeW(k, NULL);
    RegSetValueExA(k, "Test", 0, REG_SZ, (const BYTE *)"foobar", 7);
    nlen = 3; len = sizeof text; strcpy(name, "xxxx"); strcpy(text, "yyyy");
    r = RegEnumValueA(k, 0, name, &nlen, NULL, &type, (BYTE *)text, &len); CHECK(r == ERROR_MORE_DATA && !strcmp(text, "foobar") && len == 7 && !strcmp(name, "xxxx"), "enum A %ld %s", r, text);
    nlen = 32; len = 2; wname[0] = 0;
    r = RegEnumValueW(k, 0, wname, &nlen, NULL, &type, buf, &len); CHECK(r == ERROR_MORE_DATA && !wcscmp(wname, L"Test") && len == 14, "enum W %ld %lu", r, len);
    /* RegQueryMultipleValues: the list, its names and the buffer */
    VALENTW ve = { L"Test" };
    len = 14; r = RegQueryMultipleValuesW(k, &ve, 1, (WCHAR *)ro, &len); CHECK(r == ERROR_NOACCESS, "multiple %ld", r);
    ve.ve_valuename = (WCHAR *)bad; len = 14; r = RegQueryMultipleValuesW(k, &ve, 1, (WCHAR *)buf, &len); CHECK(r == ERROR_NOACCESS, "multiple bad name %ld", r);
    /* the performance keys */
    char *big = malloc(65536);
    len = 65536; r = RegQueryValueExA(HKEY_PERFORMANCE_DATA, "Counter 009", NULL, &type, (BYTE *)big, &len);
    CHECK(r == 0 && type == REG_MULTI_SZ && !memcmp(big, "1\0001847\0002\0System\0", 14) && !big[len - 1] && !big[len - 2], "counter names %ld", r);
    len = 10; r = RegQueryValueExA(HKEY_PERFORMANCE_DATA, "Global", NULL, &type, (BYTE *)big, &len); CHECK(r == ERROR_MORE_DATA && len == 10, "small block %ld %lu", r, len);
    len = 65536; r = RegQueryValueExW(HKEY_PERFORMANCE_DATA, L"2", NULL, &type, (BYTE *)big, &len);
    PERF_DATA_BLOCK *pd = (PERF_DATA_BLOCK *)big;
    CHECK(r == 0 && type == REG_BINARY && !memcmp(pd->Signature, L"PERF", 8) && pd->TotalByteLength == len && pd->SystemNameOffset == sizeof *pd, "data block %ld %lu", r, len);
    CHECK(RegCloseKey((HKEY)(LONG_PTR)(LONG)0x80000050) == 0, "close HKEY_PERFORMANCE_TEXT");
    free(big); VirtualFree(pg, 0, MEM_RELEASE);
    RegDeleteTreeW(k, NULL); RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaPtr");
}
/* ---- class names, deletion, terminators, change notifications, what Nt*Key report ---- */
typedef struct { USHORT len, max; const WCHAR *buf; } US588;
typedef struct { ULONG len; HANDLE root; US588 *name; ULONG attrs; void *sd, *qos; } OA588;
static LONG (WINAPI *nt_notify)(HANDLE, HANDLE, void *, void *, void *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
static int apc588;
static void WINAPI notify_apc(void *ctx, void *io, ULONG r) { (void)io; (void)r; apc588 = (int)(INT_PTR)ctx; }
static struct { HKEY k; HANDLE ev; DWORD flags; LONG r; } w588;
static DWORD WINAPI notify_thread(void *p)
{
    (void)p;
    w588.r = RegNotifyChangeKeyValue(w588.k, TRUE, REG_NOTIFY_CHANGE_NAME | w588.flags, w588.ev, TRUE);
    return 0;
}
/* another thread unmaps the buffers of registry calls: none may keep the registry locked */
static char *race_page; static volatile LONG race_stop;
static DWORD WINAPI race_thread(void *p)
{
    DWORD old;
    (void)p;
    while (!race_stop) { VirtualProtect(race_page, 4096, PAGE_NOACCESS, &old); VirtualProtect(race_page, 4096, PAGE_READWRITE, &old); }
    return 0;
}
static DWORD WINAPI race_probe(void *p) { HKEY k = p; return RegSetValueExW(k, L"after", 0, REG_SZ, (BYTE *)L"x", 4); }
static void test_keys_588(void)
{
    HKEY k, sub, k2; LONG r; DWORD n, type, d; char a[64]; WCHAR w[64];
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *create)(HANDLE *, DWORD, OA588 *, ULONG, US588 *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtCreateKey");
    LONG (WINAPI *open)(HANDLE *, DWORD, OA588 *) = (void *)GetProcAddress(nt, "NtOpenKey");
    LONG (WINAPI *del)(HANDLE) = (void *)GetProcAddress(nt, "NtDeleteKey");
    LONG (WINAPI *query)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryKey");
    LONG (WINAPI *enumk)(HANDLE, ULONG, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtEnumerateKey");
    LONG (WINAPI *qval)(HANDLE, US588 *, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryValueKey");
    LONG (WINAPI *sval)(HANDLE, US588 *, ULONG, ULONG, const void *, ULONG) = (void *)GetProcAddress(nt, "NtSetValueKey");
    LONG (WINAPI *dval)(HANDLE, US588 *) = (void *)GetProcAddress(nt, "NtDeleteValueKey");
    nt_notify = (void *)GetProcAddress(nt, "NtNotifyChangeKey");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Titania588");
    CHECK(!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Titania588", 0, (WCHAR *)L"my class", 0, KEY_ALL_ACCESS, NULL, &k, NULL), "create");

    /* names at every length and alignment, up to the end of readable memory */
    {
        char *pg = VirtualAlloc(NULL, 8192, MEM_COMMIT, PAGE_READWRITE); DWORD old; int bad = 0;
        VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &old);
        for (int n2 = 1; n2 <= 300; n2 += n2 < 20 ? 1 : n2 < 255 || n2 > 264 ? 7 : 1)
            for (int odd = 0; odd < 2; odd++) {
                WCHAR *s = (WCHAR *)(pg + 4096 - odd) - (n2 + 1);   /* (odd: not aligned; its last byte is the page's last but one) */
                for (int i = 0; i < n2; i++) memcpy(s + i, &(WCHAR){ (WCHAR)('a' + i % 26) }, 2);
                memcpy(s + n2, &(WCHAR){ 0 }, 2);
                DWORD x = n2, y = 0, l2 = 4;
                if (RegSetValueExW(k, s, 0, REG_DWORD, (BYTE *)&x, 4) || RegQueryValueExW(k, s, NULL, NULL, (BYTE *)&y, &l2) || y != x) bad++;
                y = 0; l2 = 301;
                WCHAR nm[301]; if (RegEnumValueW(k, 0, nm, &l2, NULL, NULL, NULL, NULL) || l2 != (DWORD)n2 || memcmp(nm, s, n2 * 2)) bad++;
                if (RegDeleteValueW(k, s)) bad++;
                memset(s + n2, 1, 2 + odd); if (RegSetValueExW(k, s, 0, REG_DWORD, (BYTE *)&x, 4) != ERROR_NOACCESS) bad++;   /* no end */
            }
        CHECK(!bad, "names up to a page's end: %d", bad);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    /* an output that is not there */
    n = 4; r = RegEnumKeyExW(HKEY_CURRENT_USER, 0, NULL, &(DWORD){ 256 }, NULL, NULL, NULL, NULL); CHECK(r == ERROR_NOACCESS, "enum key without buffer %ld", r);
    r = RegQueryValueExW(k, NULL, NULL, (DWORD *)1, NULL, &n); CHECK(r == ERROR_NOACCESS || r == ERROR_FILE_NOT_FOUND, "bad type pointer %ld", r);

    /* class names */
    n = 64; r = RegQueryInfoKeyW(k, w, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL); CHECK(r == 0 && n == 8 && !wcscmp(w, L"my class"), "class W %ld %lu", r, n);
    n = 4; w[0] = 'x'; r = RegQueryInfoKeyW(k, w, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL); CHECK(r == ERROR_MORE_DATA && n == 8 && w[0] == 'x', "class short W %ld %lu", r, n);   /* Win11 26100 */
    n = 8; w[0] = 'x'; r = RegQueryInfoKeyW(k, w, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL); CHECK(r == ERROR_INSUFFICIENT_BUFFER && n == 7 && w[0] == 'x', "class no room for NUL W %ld %lu", r, n);   /* Win11 26100 */
    n = 4; r = RegQueryInfoKeyA(k, a, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL); CHECK(r == ERROR_MORE_DATA && n == 3 && !strcmp(a, "my "), "class short A %ld %lu", r, n);
    n = 0; a[0] = 'x'; r = RegQueryInfoKeyA(k, a, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL); CHECK(r == 0 && n == 0 && a[0] == 'x', "class no room %ld %lu", r, n);
    CHECK(RegQueryInfoKeyW(k, w, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "class without length");
    CHECK(!RegCreateKeyExA(k, "sub", 0, "c2", 0, KEY_ALL_ACCESS, NULL, &sub, NULL), "sub");
    n = 64; r = RegQueryInfoKeyW(k, NULL, NULL, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL, NULL); CHECK(r == 0 && n == 2, "longest class %ld %lu", r, n);
    n = 64; d = 64; r = RegEnumKeyExW(k, 0, w, &n, NULL, (WCHAR *)a, &d, NULL); CHECK(r == 0 && d == 2 && !wcscmp((WCHAR *)a, L"c2"), "enum class %ld %lu", r, d);
    n = 64; d = 2; r = RegEnumKeyExA(k, 0, a, &n, NULL, a + 32, &d, NULL); CHECK(r == ERROR_MORE_DATA && n == 64 && d == 2, "enum class short %ld %lu", r, d);

    k2 = HKEY_CURRENT_USER; r = RegOpenCurrentUser(KEY_READ, &k2); CHECK(r == 0 && k2 != HKEY_CURRENT_USER && !RegCloseKey(k2), "RegOpenCurrentUser %ld", r);
    CHECK(RegOpenCurrentUser(KEY_READ, NULL) == ERROR_INVALID_PARAMETER, "RegOpenCurrentUser(NULL)");

    /* what the kernel's calls report */
    union { ULONG u[64]; BYTE b[256]; WCHAR w[128]; } q; ULONG len;
    r = query(sub, 3, &q, sizeof q, &len);
    CHECK(r == 0 && q.u[0] + 4 == len && !_wcsnicmp(q.w + 2, L"\\REGISTRY\\USER\\S-1-5-", 21) && !_wcsnicmp((WCHAR *)(q.b + len) - 24, L"\\Software\\Titania588\\sub", 24), "key name %lx %lu", r, len);
    r = query(sub, 0, &q, sizeof q, &len); CHECK(r == 0 && q.u[3] == 6 && len == 22 && !memcmp(q.b + 16, L"sub", 6), "basic %lx %lu", r, len);
    r = query(sub, 1, &q, sizeof q, &len); CHECK(r == 0 && q.u[4] == 4 && q.u[5] == 6 && q.u[3] == 32 && len == 36 && !memcmp(q.b + 32, L"c2", 4), "node %lx %lu", r, len);
    r = query(sub, 0, &q, 18, &len); CHECK(r == (LONG)0x80000005 && len == 22 && q.w[8] == 's', "cut name %lx", r);
    r = query(sub, 4, &q, sizeof q, &len); CHECK(r == 0 && q.u[8] == 6, "cached %lx %lu", r, q.u[8]);
    RegSetValueExW(sub, L"v", 0, REG_SZ, (BYTE *)L"abcd", 10);
    r = enumk(k, 0, 2, &q, sizeof q, &len); CHECK(r == 0 && len == 48 && q.u[4] == 4 && q.u[5] == 0 && q.u[8] == 1 && q.u[9] == 2 && q.u[10] == 10, "enumerate full %lx %lu %lu", r, len, q.u[8]);
    US588 v = { 2, 2, L"v" };
    r = qval(sub, &v, 2, &q, 16, &len); CHECK(r == (LONG)0x80000005 && len == 22 && !memcmp(q.b + 12, L"ab", 4), "cut data %lx %lu", r, len);

    /* names with a NUL: their own keys and values */
    HANDLE h = NULL; ULONG disp = 0;
    static const WCHAR hidden[] = L"sub\0x"; US588 hn = { 10, 10, hidden }; OA588 oa = { sizeof oa, k, &hn, 0x40 };
    r = create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp); CHECK(r == 0 && disp == 1, "key with a NUL %lx %lu", r, disp);
    r = query(h, 0, &q, sizeof q, &len); CHECK(r == 0 && q.u[3] == 10 && !memcmp(q.b + 16, hidden, 10), "its name %lx %lu", r, q.u[3]);
    n = 0; RegQueryInfoKeyW(k, NULL, NULL, NULL, &n, NULL, NULL, NULL, NULL, NULL, NULL, NULL); CHECK(n == 2, "two keys %lu", n);
    r = sval(h, &hn, 0, REG_DWORD, &d, 4); CHECK(r == 0, "value with a NUL %lx", r);
    r = qval(h, &hn, 2, &q, sizeof q, &len); CHECK(r == 0 && len == 16, "read back %lx", r);
    n = 0; r = RegQueryValueExW((HKEY)h, L"sub", NULL, &type, NULL, &n); CHECK(r == ERROR_FILE_NOT_FOUND, "not its first half %ld", r);
    r = dval(h, &hn); CHECK(r == 0, "deleted %lx", r);
    r = del(h); CHECK(r == 0, "delete %lx", r);
    r = del(h); CHECK(r == 0, "delete again %lx", r);
    RegCloseKey((HKEY)h);
    static const WCHAR foo[] = L"\\Registry\\MachineSoftware"; US588 fn = { sizeof foo - 2, sizeof foo, foo }; OA588 fo = { sizeof fo, NULL, &fn, 0x40 };
    r = open(&h, KEY_READ, &fo); CHECK(r < 0, "no boundary %lx", r);

    /* deletion */
    r = del(k); CHECK(r == (LONG)0xC0000121, "NtDeleteKey with subkeys %lx", r);
    CHECK(RegDeleteKeyExW(sub, NULL, 0, 0) == ERROR_INVALID_PARAMETER && RegDeleteKeyExA(sub, NULL, 0, 0) == ERROR_INVALID_PARAMETER, "RegDeleteKeyEx(NULL)");
    CHECK(!RegOpenKeyW(k, L"sub", &k2), "still there"); RegCloseKey(k2);

    /* the A functions' terminator is one byte */
    RegSetValueExA(k, "s", 0, REG_SZ, (BYTE *)"abc", 3);
    static const BYTE raw[6] = { 'a', 0, 'b', 0, 'c', 0 }; US588 sn = { 2, 2, L"s" }; sval(k, &sn, 0, REG_SZ, raw, 6);
    memset(a, 0x55, sizeof a); n = 4; r = RegQueryValueExA(k, "s", NULL, NULL, (BYTE *)a, &n); CHECK(r == 0 && n == 3 && !memcmp(a, "abc\0\x55", 5), "terminator %ld %lu", r, n);
    memset(a, 0x55, sizeof a); n = 5; r = RegQueryValueExA(k, "s", NULL, NULL, (BYTE *)a, &n); CHECK(r == 0 && n == 3 && !memcmp(a, "abc\0\x55", 5), "one byte of it %ld %lu", r, n);
    memset(w, 0x55, sizeof w); n = 7; r = RegQueryValueExW(k, L"s", NULL, NULL, (BYTE *)w, &n); CHECK(r == 0 && n == 6 && w[3] == 0x5555, "no room W %ld", r);
    /* RegGetValue */
    RegSetValueExW(k, L"e", 0, REG_EXPAND_SZ, (BYTE *)L"x", 4); n = 64;
    r = RegGetValueW(k, NULL, L"e", RRF_RT_REG_EXPAND_SZ, NULL, w, &n); CHECK(r == ERROR_UNSUPPORTED_TYPE, "RRF_RT_REG_EXPAND_SZ alone %ld", r);
    n = 0; r = RegGetValueA(k, NULL, "e", RRF_RT_REG_SZ, NULL, NULL, &n); CHECK(r == 0 && n == 3, "expanded size A %ld %lu", r, n);
    n = 64; r = RegGetValueA(k, NULL, "e", RRF_RT_REG_SZ, NULL, a, &n); CHECK(r == 0 && n == 2, "expanded A %ld %lu", r, n);
    /* the performance text keys */
    HKEY pt = (HKEY)(LONG_PTR)(LONG)0x80000050;
    CHECK(RegSetValueExA(pt, "x", 0, REG_SZ, (BYTE *)"x", 2) == ERROR_BADKEY && RegSetValueExA(HKEY_PERFORMANCE_DATA, "x", 0, REG_SZ, (BYTE *)"x", 2) == ERROR_INVALID_HANDLE, "set");
    CHECK(RegEnumKeyA(pt, 0, a, 64) == ERROR_NO_MORE_ITEMS && RegOpenKeyA(pt, NULL, &k2) == ERROR_INVALID_HANDLE, "enum, open");
    n = 9; d = 9; r = RegQueryInfoKeyA(pt, NULL, NULL, NULL, &n, NULL, NULL, &d, NULL, NULL, NULL, NULL); CHECK(r == 0 && n == 0 && d == 2, "info %ld", r);
    n = 64; r = RegEnumValueA(pt, 0, a, &n, NULL, NULL, NULL, NULL); CHECK(r == ERROR_MORE_DATA && n == 64, "enum value %ld", r);

    /* notifications: the event is reset, ends with the thread and with the key's handle, completes IO_STATUS_BLOCK and APC */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    r = RegNotifyChangeKeyValue(k, TRUE, REG_NOTIFY_CHANGE_NAME, ev, TRUE); CHECK(r == 0 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "event reset %ld", r);
    CHECK(!RegCreateKeyW(k, L"n1", &k2) && WaitForSingleObject(ev, 1000) == 0, "signalled"); RegCloseKey(k2);
    for (int i = 0; i < 2; i++) {
        w588.k = k; w588.ev = ev; w588.flags = i ? REG_NOTIFY_THREAD_AGNOSTIC : 0;
        HANDLE t = CreateThread(NULL, 0, notify_thread, NULL, 0, NULL);
        WaitForSingleObject(t, INFINITE); CloseHandle(t);
        CHECK(!w588.r && WaitForSingleObject(ev, 0) == (DWORD)(i ? WAIT_TIMEOUT : 0), "thread ended %d", i);
    }
    CHECK(!RegOpenKeyW(k, L"sub", &k2), "open");
    struct { LONG_PTR st; ULONG_PTR info; } io = { 1, 1 };
    CHECK(nt_notify(k2, NULL, notify_apc, (void *)(INT_PTR)588, &io, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE) == 0x103 && (LONG)io.st == 0x103, "pending");
    RegSetValueExW(k2, L"x", 0, REG_SZ, (BYTE *)L"", 2);
    SleepEx(0, TRUE); CHECK(apc588 == 588 && (LONG)io.st == 0x10C && io.info == 0, "APC %d %lx", apc588, (LONG)io.st);
    r = nt_notify(k2, ev, NULL, NULL, &io, 0, FALSE, NULL, 0, TRUE); CHECK(r == 0x103, "filter 0 %lx", r);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "not yet"); RegCloseKey(k2);
    CHECK(WaitForSingleObject(ev, 0) == 0 && (LONG)io.st == 0x10B, "closed %lx", (LONG)io.st);
    CHECK(nt_notify(k, ev, NULL, NULL, &io, 0x80, FALSE, NULL, 0, TRUE) == (LONG)0xC000000D, "bad filter");
    CloseHandle(ev); RegCloseKey(sub);

    /* a buffer protected in the middle of a call (copy protections do that to theirs) */
    race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE);
    static BYTE big[4096]; memset(big, 'x', sizeof big);
    RegSetValueExW(k, L"big", 0, REG_BINARY, big, sizeof big);
    HANDLE t = CreateThread(NULL, 0, race_thread, NULL, 0, NULL);
    for (int i = 0; i < 3000; i++) {
        n = 4096; r = RegQueryValueExW(k, L"big", NULL, NULL, (BYTE *)race_page, &n);
        if (r && r != ERROR_NOACCESS) { CHECK(0, "race %ld", r); break; }
    }
    race_stop = 1; WaitForSingleObject(t, INFINITE); CloseHandle(t); VirtualFree(race_page, 0, MEM_RELEASE);
    t = CreateThread(NULL, 0, race_probe, k, 0, NULL); CHECK(WaitForSingleObject(t, 5000) == 0, "the registry is locked"); CloseHandle(t);

    RegDeleteTreeW(k, NULL); RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Titania588");
}

/* ---- names without case, value order, what the kernel's calls report, links, the performance key through other calls ---- */
static struct { HANDLE k, ev; LONG r; void *io; BOOLEAN async; DWORD flags; BOOL apc; BOOL exit_now; BOOL stack_io; } w588b;
static DWORD WINAPI notify_thread_b(void *p)
{
    (void)p;
    LONG_PTR sio[2] = { 0x55, 0 };
    void *io = w588b.stack_io ? (void *)sio : w588b.io;
    w588b.r = nt_notify(w588b.k, w588b.ev, w588b.apc ? (void *)notify_apc : NULL, (void *)(INT_PTR)77, io, REG_NOTIFY_CHANGE_NAME | w588b.flags, FALSE, NULL, 0, w588b.async);
    if (w588b.apc && !w588b.exit_now) SleepEx(3000, TRUE);
    return 0;
}
static void test_keys_588b(void)
{
    HKEY k, k2, link; LONG r; DWORD n, type, d = 7; WCHAR w[300]; ULONG len, disp;
    union { ULONG u[64]; BYTE b[256]; WCHAR w[128]; ULONGLONG q[32]; } q;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *create)(HANDLE *, DWORD, OA588 *, ULONG, US588 *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtCreateKey");
    LONG (WINAPI *open)(HANDLE *, DWORD, OA588 *) = (void *)GetProcAddress(nt, "NtOpenKey");
    LONG (WINAPI *del)(HANDLE) = (void *)GetProcAddress(nt, "NtDeleteKey");
    LONG (WINAPI *ren)(HANDLE, US588 *) = (void *)GetProcAddress(nt, "NtRenameKey");
    LONG (WINAPI *query)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryKey");
    LONG (WINAPI *enumk)(HANDLE, ULONG, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtEnumerateKey");
    LONG (WINAPI *qval)(HANDLE, US588 *, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryValueKey");
    LONG (WINAPI *enumv)(HANDLE, ULONG, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtEnumerateValueKey");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Titania588b");
    CHECK(!RegCreateKeyW(HKEY_CURRENT_USER, L"Software\\Titania588b", &k), "create");

    /* HKEY_PERFORMANCE_DATA tells no size: these never came back */
    char *big = malloc(1 << 20);
    n = 1 << 20; r = RegGetValueA(HKEY_PERFORMANCE_DATA, NULL, "Global", RRF_RT_ANY, &type, big, &n); CHECK(r == 0 && n && type == REG_BINARY, "RegGetValueA %ld %lu", r, n);
    n = 0; r = RegGetValueW(HKEY_PERFORMANCE_DATA, NULL, L"Global", RRF_RT_ANY, &type, NULL, &n); CHECK(r == 0 || r == ERROR_MORE_DATA, "RegGetValueW %ld", r);
    LONG sn = 1 << 20; r = RegQueryValueA(HKEY_PERFORMANCE_DATA, NULL, big, &sn); CHECK(r, "RegQueryValueA %ld", r);
    sn = 1 << 20; r = RegQueryValueW(HKEY_PERFORMANCE_DATA, NULL, (WCHAR *)big, &sn); CHECK(r, "RegQueryValueW %ld", r);
    free(big);

    /* names are without case beyond ASCII too, and keep the case they were made with */
    CHECK(!RegCreateKeyW(k, L"\xd6\xf1\x444", &k2), "create"); RegCloseKey(k2);
    r = RegOpenKeyW(k, L"\xf6\xd1\x424", &k2); CHECK(r == 0, "another case %ld", r); if (!r) RegCloseKey(k2);
    n = 300; CHECK(!RegEnumKeyExW(k, 0, w, &n, NULL, NULL, NULL, NULL) && !wcscmp(w, L"\xd6\xf1\x444"), "its name");
    r = RegOpenKeyW(k, L"\xf6n\x424", &k2); CHECK(r == ERROR_FILE_NOT_FOUND, "another letter %ld", r);
    CHECK(!RegSetValueExW(k, L"\xe4", 0, REG_DWORD, (BYTE *)&d, 4) && !RegDeleteValueW(k, L"\xc4"), "value");
    CHECK(!RegDeleteKeyW(k, L"\xf6\xf1\x424"), "delete");

    /* values come in the order they were made in */
    static const WCHAR *const order[] = { L"zeta", L"Alpha", L"", L"mid" };
    for (int i = 0; i < 4; i++) RegSetValueExW(k, order[i], 0, REG_DWORD, (BYTE *)&d, 4);
    RegSetValueExW(k, L"ZETA", 0, REG_DWORD, (BYTE *)&n, 4);   /* (changed: stays where it is) */
    for (int i = 0; i < 5; i++) {
        n = 300; r = RegEnumValueW(k, i, w, &n, NULL, NULL, NULL, NULL);
        CHECK(i == 4 ? r == ERROR_NO_MORE_ITEMS : r == 0 && !wcscmp(w, order[i]), "value %d: %ld %ls", i, r, w);
    }
    RegDeleteValueW(k, L"Alpha"); RegSetValueExW(k, L"Alpha", 0, REG_DWORD, (BYTE *)&d, 4);
    n = 300; CHECK(!RegEnumValueW(k, 3, w, &n, NULL, NULL, NULL, NULL) && !wcscmp(w, L"Alpha"), "made again: last");

    /* names of values */
    WCHAR *ln = malloc(16385 * 2); for (int i = 0; i < 16384; i++) ln[i] = 'n';
    ln[16384] = 0; r = RegSetValueExW(k, ln, 0, REG_DWORD, (BYTE *)&d, 4); CHECK(r == ERROR_INVALID_PARAMETER, "16384 characters %ld", r);
    ln[16383] = 0; r = RegSetValueExW(k, ln, 0, REG_DWORD, (BYTE *)&d, 4); CHECK(r == 0 && !RegDeleteValueW(k, ln), "16383 characters %ld", r);
    free(ln);

    /* data of every size, up to a page's end and beyond it */
    {
        char *pg = VirtualAlloc(NULL, 8192, MEM_COMMIT, PAGE_READWRITE); DWORD old; int bad = 0; BYTE src[80];
        for (int i = 0; i < 80; i++) src[i] = (BYTE)(i * 7 + 1);
        VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &old);
        for (DWORD s = 1; s <= 80; s++) {
            RegSetValueExW(k, L"d", 0, REG_BINARY, src, s);
            BYTE *at = (BYTE *)pg + 4096 - s; at[-1] = 0xEE; n = s;
            if (RegQueryValueExW(k, L"d", NULL, NULL, at, &n) || n != s || memcmp(at, src, s) || at[-1] != 0xEE) bad++;
            n = s; if (RegQueryValueExW(k, L"d", NULL, NULL, at + 1, &n) != ERROR_NOACCESS) bad++;
        }
        CHECK(!bad, "data sizes: %d", bad);
        VirtualFree(pg, 0, MEM_RELEASE); RegDeleteValueW(k, L"d");
    }

    /* NtQueryValueKey: the 64-bit aligned classes; no length pointer */
    RegSetValueExW(k, L"v", 0, REG_SZ, (BYTE *)L"abcd", 10);
    US588 v = { 2, 2, L"v" };
    r = qval(k, &v, 3, &q, sizeof q, &len); CHECK(r == 0 && len == 34 && q.u[1] == REG_SZ && q.u[2] == 24 && q.u[3] == 10 && q.u[4] == 2 && !memcmp(q.b + 24, L"abcd", 10), "FullAlign64 %lx %lu", r, len);
    r = qval(k, &v, 4, &q, sizeof q, &len); CHECK(r == 0 && len == 18 && q.u[0] == REG_SZ && q.u[1] == 10 && !memcmp(q.b + 8, L"abcd", 10), "PartialAlign64 %lx %lu", r, len);
    r = qval(k, &v, 5, &q, sizeof q, &len); CHECK(r == (LONG)0xC000000D, "class 5 %lx", r);
    CHECK(qval(k, &v, 2, &q, sizeof q, NULL) == (LONG)0xC0000005 && enumv(k, 0, 2, &q, sizeof q, NULL) == (LONG)0xC0000005 &&
          query(k, 0, &q, sizeof q, NULL) == (LONG)0xC0000005 && enumk(k, 0, 0, &q, sizeof q, NULL) == (LONG)0xC0000005, "no length pointer");

    /* NtCreateKey, NtOpenKey */
    HANDLE h; US588 nm; OA588 oa = { sizeof oa, k, &nm, 0x40 };
#define NAME(s) (nm.buf = L"" s, nm.len = sizeof(L"" s) - 2, nm.max = nm.len, h = (HANDLE)1)
    NAME("p\\q"); r = create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp); CHECK(r == (LONG)0xC0000034 && !h, "without its parent %lx", r);
    CHECK(RegOpenKeyW(k, L"p", &k2) == ERROR_FILE_NOT_FOUND, "the parent was not made");
    NAME("p\\\\"); r = create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp); CHECK(r == 0 && disp == 1, "a backslash behind %lx", r); if (!r) CloseHandle(h);
    NAME("p\\q"); r = create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp); CHECK(r == 0 && disp == 1, "with it %lx", r); if (!r) { del(h); CloseHandle(h); }
    NAME("p"); r = create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0x20, &disp); CHECK(r == (LONG)0xC000000D, "options %lx", r);
    CHECK(RegCreateKeyExW(k, L"p", 0, NULL, 0x40, KEY_READ, NULL, &k2, NULL) == ERROR_INVALID_PARAMETER, "options");
    r = RegCreateKeyExW(k, L"p", 0, NULL, REG_OPTION_BACKUP_RESTORE, KEY_QUERY_VALUE, NULL, &k2, NULL); CHECK(r == 0 && !RegSetValueExW(k2, L"x", 0, REG_DWORD, (BYTE *)&d, 4), "REG_OPTION_BACKUP_RESTORE %ld", r); RegCloseKey(k2);
    r = open(&h, KEY_READ, NULL); CHECK(r == (LONG)0xC0000005, "no attributes %lx", r);
    NAME("p"); r = open(&h, 0, &oa); CHECK(r == (LONG)0xC0000022 && !h, "no access asked for %lx", r);
    NAME("gone"); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC0000034 && !h, "not there %lx", r);
    oa.root = NULL;
    NAME(""); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC000003B, "empty %lx", r);
    NAME("Machine\\Software"); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC000003B, "relative %lx", r);
    NAME("\\"); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC0000024, "\\ %lx", r);
    NAME("\\\\\\"); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC0000033, "\\\\\\ %lx", r);
    NAME("\\Foobar"); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC0000034, "\\Foobar %lx", r);
    NAME("\\Foobar\\Machine"); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC000003A, "\\Foobar\\Machine %lx", r);
    NAME("\\Device\\Null"); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC0000024, "\\Device\\Null %lx", r);
    NAME("\\Registry\\Foo"); r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC0000034, "\\Registry\\Foo %lx", r);

    /* \Registry itself: listed and opened from, never changed; what lies behind it keeps its locks */
    NAME("\\Registry\\\\"); r = open(&h, KEY_READ, &oa); CHECK(r == 0, "\\Registry %lx", r);
    if (!r) {
        HANDLE top = h;
        r = enumk(top, 0, 0, &q, sizeof q, &len); CHECK(r == 0 && q.u[3] == 14 && !_wcsnicmp(q.w + 8, L"MACHINE", 7), "its first key %lx", r);
        r = query(top, 3, &q, sizeof q, &len); CHECK(r == 0 && q.u[0] == 18 && !_wcsnicmp(q.w + 2, L"\\REGISTRY", 9), "its name %lx", r);
        OA588 o2 = { sizeof o2, top, &nm, 0x40 };
        NAME("Machine\\Software"); r = open(&h, KEY_READ, &o2); CHECK(r == 0, "from it %lx", r); if (!r) CloseHandle(h);
        NAME("New"); r = create(&h, KEY_ALL_ACCESS, &o2, 0, NULL, 0, &disp); CHECK(r < 0, "a key in it %lx", r);
        CHECK(RegSetValueExW(top, L"x", 0, REG_DWORD, (BYTE *)&d, 4) == ERROR_ACCESS_DENIED && RegDeleteTreeW(top, NULL) == ERROR_ACCESS_DENIED &&
              RegCopyTreeW(top, NULL, k) != 0 && del(top) < 0, "changes to it");
        CloseHandle(top);
    }
    /* HKEY_USERS\<the user's SID> is HKEY_CURRENT_USER */
    r = query(k, 3, &q, sizeof q, &len); q.b[len < 250 ? len : 250] = q.b[len < 250 ? len + 1 : 251] = 0;
    r = RegOpenKeyW(HKEY_USERS, q.w + 2 + 15 /* \REGISTRY\USER\ */, &k2); CHECK(r == 0, "by SID %ld %ls", r, q.w + 2 + 15); if (!r) RegCloseKey(k2);

    /* NtRenameKey */
    RegCreateKeyExW(k, L"p", 0, NULL, 0, KEY_WRITE | DELETE, NULL, &k2, NULL);
    CHECK(ren(NULL, NULL) == (LONG)0xC0000005 && ren(k2, NULL) == (LONG)0xC0000005, "no name");
    NAME("p"); r = ren(k2, &nm); CHECK(r == (LONG)0xC0000121, "its own name %lx", r);
    CHECK(RegRenameKey(k2, NULL, L"P") == ERROR_ACCESS_DENIED, "RegRenameKey to its own name");
    NAME("p2"); r = ren(k2, &nm); CHECK(r == 0, "rename %lx", r); RegCloseKey(k2);
    RegOpenKeyExW(k, L"p2", 0, KEY_READ | DELETE, &k2); NAME("p3"); r = ren(k2, &nm); CHECK(r == (LONG)0xC0000022, "a handle that cannot write %lx", r); RegCloseKey(k2);
    RegDeleteKeyW(k, L"p2");

    /* links */
    oa.root = k; r = query(k, 3, &q, sizeof q, &len);
    WCHAR target[300]; memcpy(target, q.w + 2, q.u[0]); target[q.u[0] / 2] = 0; size_t base = wcslen(target); wcscat(target, L"\\target");
    r = RegCreateKeyExW(k, L"link", 0, NULL, REG_OPTION_CREATE_LINK, KEY_ALL_ACCESS, NULL, &link, NULL); CHECK(r == 0, "create a link %ld", r);
    CHECK(RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_SZ, (BYTE *)L"x", 4) == ERROR_ACCESS_DENIED && RegSetValueExW(link, L"other", 0, REG_LINK, (BYTE *)L"x", 4) == ERROR_ACCESS_DENIED, "what it holds");
    CHECK(RegOpenKeyW(k, L"link", &k2) == ERROR_FILE_NOT_FOUND, "leads nowhere yet");
    CHECK(!RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_LINK, (BYTE *)target, (DWORD)wcslen(target) * 2), "set it");
    CHECK(RegOpenKeyW(k, L"link", &k2) == ERROR_FILE_NOT_FOUND, "no target");
    r = RegCreateKeyExW(k, L"link\\sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k2, NULL); CHECK(r == 0, "through it %ld", r); RegCloseKey(k2);
    CHECK(!RegOpenKeyW(k, L"target\\SUB", &k2), "made in its target"); RegCloseKey(k2);
    r = RegOpenKeyExW(k, L"link", REG_OPTION_OPEN_LINK, KEY_READ, &k2); n = 0;
    CHECK(r == 0 && !RegQueryValueExW(k2, L"SymbolicLinkValue", NULL, &type, NULL, &n) && type == REG_LINK && n == wcslen(target) * 2, "the link itself %ld", r); RegCloseKey(k2);
    r = RegOpenKeyExW(k, L"link", 0, KEY_READ, &k2); CHECK(r == 0 && RegQueryValueExW(k2, L"SymbolicLinkValue", NULL, NULL, NULL, &n) == ERROR_FILE_NOT_FOUND, "its target %ld", r); RegCloseKey(k2);
    NAME("link"); oa.attrs = 0x140 /* OBJ_OPENLINK */; r = open(&h, KEY_READ, &oa); CHECK(r == 0 && !query(h, 0, &q, sizeof q, &len) && q.u[3] == 8 && !RegQueryValueExW(h, L"SymbolicLinkValue", NULL, NULL, NULL, &n), "OBJ_OPENLINK %lx", r); if (!r) CloseHandle(h);
    CHECK(RegCreateKeyExW(k, L"link", 0, NULL, REG_OPTION_CREATE_LINK, KEY_READ, NULL, &k2, NULL) == ERROR_ALREADY_EXISTS, "there already");
    oa.attrs = 0x40; r = create(&h, KEY_READ, &oa, 0, NULL, REG_OPTION_CREATE_LINK, NULL); CHECK(r == (LONG)0xC0000035 && !h, "there already %lx", r);
    RegCreateKeyW(k, L"\xc4\x434", &k2); RegCloseKey(k2);
    /* kept in a hive file */
    { LONG (WINAPI *priv)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(nt, "RtlAdjustPrivilege"); BOOLEAN was; priv(17, TRUE, FALSE, &was); priv(18, TRUE, FALSE, &was); }
    WCHAR tmp[MAX_PATH], file[MAX_PATH]; GetTempPathW(MAX_PATH, tmp); swprintf(file, MAX_PATH, L"%lslink588.hiv", tmp); DeleteFileW(file);
    r = RegSaveKeyW(k, file, NULL); CHECK(r == 0, "save %ld", r);
    CHECK(!RegDeleteTreeW(k, NULL) && RegRestoreKeyW(k, file, 8 /* REG_FORCE_RESTORE */) == 0, "restore"); DeleteFileW(file);
    RegCloseKey(link);
    CHECK(!RegOpenKeyW(k, L"link\\sub", &k2), "still a link"); RegCloseKey(k2);
    r = RegOpenKeyW(k, L"\xe4\x414", &k2); CHECK(r == 0, "a name of a hive file, another case %ld", r); if (!r) RegCloseKey(k2);
    n = 300; CHECK(!RegEnumValueW(k, 0, w, &n, NULL, NULL, NULL, NULL) && !wcscmp(w, L"zeta"), "values in their order: %ls", w);
    RegOpenKeyExW(k, L"link", REG_OPTION_OPEN_LINK, KEY_ALL_ACCESS, &link);
    /* in a circle, not from \Registry, and \Registry\ (empty rest, L2) */
    wcscpy(target + base, L"\\link\\x"); RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_LINK, (BYTE *)target, (DWORD)wcslen(target) * 2);
    r = RegOpenKeyW(k, L"link", &k2); CHECK(r == ERROR_INVALID_PARAMETER, "in a circle %ld", r);
    RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_LINK, (BYTE *)L"target", 12); r = RegOpenKeyW(k, L"link", &k2); CHECK(r == ERROR_FILE_NOT_FOUND, "relative %ld", r);
    {
        HKEY cpdst = NULL;
        RegCreateKeyW(k, L"cpdst", &cpdst);
        static const WCHAR top1[] = L"\\Registry\\", top2[] = L"\\Registry\\\\";
        RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_LINK, (BYTE *)top1, sizeof top1 - 2);
        CHECK(RegOpenKeyW(k, L"link", &k2) == ERROR_FILE_NOT_FOUND, "link to \\Registry\\");
        CHECK(RegCopyTreeW(k, L"link", cpdst) == ERROR_FILE_NOT_FOUND, "copy link to \\Registry\\");
        RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_LINK, (BYTE *)top2, sizeof top2 - 2);
        CHECK(RegOpenKeyW(k, L"link", &k2) == ERROR_FILE_NOT_FOUND, "link to \\Registry\\\\");
        CHECK(RegCopyTreeW(k, L"link", cpdst) == ERROR_FILE_NOT_FOUND, "copy link to \\Registry\\\\");
        if (cpdst) RegCloseKey(cpdst);
        RegDeleteKeyW(k, L"cpdst");
    }
    /* L3: live HKCU root cannot be deleted via HKEY_USERS\<sid> or a link to it */
    {
        ULONG hlen = 0;
        if (!query(HKEY_CURRENT_USER, 3, &q, sizeof q, &hlen) && q.u[0] > 0 && q.u[0] < sizeof q.w - 6) {
            WCHAR hkcu_path[128]; memcpy(hkcu_path, q.w + 2, q.u[0]); hkcu_path[q.u[0] / 2] = 0;
            const WCHAR *sid = wcsrchr(hkcu_path, L'\\');
            if (sid && sid[1]) {
                sid++;
                CHECK(RegDeleteTreeW(HKEY_USERS, sid) == ERROR_ACCESS_DENIED, "delete HKCU via HKEY_USERS\\<sid> tree");
                CHECK(RegDeleteKeyW(HKEY_USERS, sid) == ERROR_ACCESS_DENIED, "delete HKCU via HKEY_USERS\\<sid>");
                RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_LINK, (BYTE *)hkcu_path, (DWORD)wcslen(hkcu_path) * 2);
                CHECK(RegDeleteTreeW(k, L"link") == ERROR_ACCESS_DENIED, "delete HKCU via link");
                CHECK(!RegOpenKeyW(HKEY_CURRENT_USER, L"Software", &k2), "HKCU still alive");
                if (k2) { RegCloseKey(k2); k2 = NULL; }
            }
        }
    }
    CHECK(!del(link), "delete it"); RegCloseKey(link);
    CHECK(!RegOpenKeyW(k, L"target", &k2), "the target stays"); RegCloseKey(k2);

    /* L6: caller-supplied 0x10000 (internal OPT_NO_PARENTS) rejected by RegCreateKeyExW/A, RegOpenKeyExW/A, NtOpenKeyEx */
    CHECK(RegCreateKeyExW(k, L"optbad", 0, NULL, 0x10000, KEY_ALL_ACCESS, NULL, &k2, NULL) == ERROR_INVALID_PARAMETER, "RegCreateKeyExW opt 0x10000");
    CHECK(RegCreateKeyExA(k, "optbad", 0, NULL, 0x10000, KEY_ALL_ACCESS, NULL, &k2, NULL) == ERROR_INVALID_PARAMETER, "RegCreateKeyExA opt 0x10000");
    k2 = (HKEY)(ULONG_PTR)0x1234;
    CHECK(RegOpenKeyExW(k, L"target", 0x10000, KEY_READ, &k2) == ERROR_INVALID_PARAMETER && k2 == NULL, "RegOpenKeyExW opt 0x10000 clears out");
    k2 = (HKEY)(ULONG_PTR)0x1234;
    CHECK(RegOpenKeyExA(k, "target", 0x10000, KEY_READ, &k2) == ERROR_INVALID_PARAMETER && k2 == NULL, "RegOpenKeyExA opt 0x10000 clears out");
    {
        LONG (WINAPI *open_ex)(HANDLE *, DWORD, OA588 *, ULONG) = (void *)GetProcAddress(nt, "NtOpenKeyEx");
        if (open_ex) {
            oa.root = k; oa.attrs = 0x40;
            NAME("target");
            h = NULL; r = open_ex(&h, KEY_READ, &oa, 0x10000);
            CHECK(r == (LONG)0xC00000F2 && !h, "NtOpenKeyEx opt 0x10000 %lx", r);
        }
    }

    /* L5: OPT_NO_PARENTS allows auto-inserted Wow6432Node under HKCU\Software\Classes in 32-bit view,
     * still rejects missing Wow6432Node in 64-bit view and any other missing parents */
    {
        HKEY cls = NULL;
        if (!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Classes", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &cls, NULL)) {
            HKEY w64 = NULL;
            if (RegOpenKeyExW(cls, L"Wow6432Node", 0, KEY_READ | KEY_WOW64_64KEY, &w64) == ERROR_FILE_NOT_FOUND) {
                oa.root = cls; oa.attrs = 0x40;
                NAME("Wow6432Node\\NoParent601");
                h = NULL; r = create(&h, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &oa, 0, NULL, 0, NULL);
                CHECK(r == (LONG)0xC0000034 && !h, "NtCreateKey 64-bit missing HKCU\\Software\\Classes\\Wow6432Node %lx", r);
            } else if (w64) {
                RegCloseKey(w64);
            }
            oa.root = cls; oa.attrs = 0x40;
            NAME("CLSID");
            r = create(&h, KEY_ALL_ACCESS | KEY_WOW64_32KEY, &oa, 0, NULL, 0, NULL);
            CHECK(r == 0, "NtCreateKey 32-bit HKCU\\Software\\Classes\\CLSID %lx", r);
            if (!r) CloseHandle(h);
            NAME("CLSID\\NoParent588\\Leaf");
            r = create(&h, KEY_ALL_ACCESS | KEY_WOW64_32KEY, &oa, 0, NULL, 0, NULL);
            CHECK(r == (LONG)0xC0000034, "NtCreateKey 32-bit missing real parent %lx", r);
            RegCloseKey(cls);
        }
        oa.root = k; oa.attrs = 0x40;
        NAME("Wow6432Node\\Leaf601");
        h = NULL; r = create(&h, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &oa, 0, NULL, 0, NULL);
        CHECK(r == (LONG)0xC0000034 && !h, "NtCreateKey 64-bit missing intermediate Wow6432Node %lx", r);
        CHECK(RegOpenKeyExW(k, L"Wow6432Node", 0, KEY_READ | KEY_WOW64_64KEY, &k2) == ERROR_FILE_NOT_FOUND, "64-bit did not create Wow6432Node");
        NAME("NoParent588\\Wow6432Node");
        r = create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, 0, NULL);
        CHECK(r == (LONG)0xC0000034, "NtCreateKey missing parent before leaf Wow6432Node %lx", r);
    }

    /* rev-588 follow-up: NtQueryValueKey KeyValueBasicInformation / KeyValueFullInformation preserves stored name case */
    {
        LONG (WINAPI *qvk)(HANDLE, US588 *, ULONG, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryValueKey");
        if (qvk) {
            DWORD val601 = 0x12345678u;
            CHECK(!RegSetValueExW(k, L"MixedCase601", 0, REG_DWORD, (const BYTE *)&val601, sizeof val601), "set MixedCase601");
            US588 qn = { 24, 24, L"mixedcase601" };
            struct { ULONG title, type, nlen; WCHAR name[32]; } basic;
            ULONG got = 0;
            memset(&basic, 0, sizeof basic);
            r = qvk(k, &qn, 0 /* KeyValueBasicInformation */, &basic, sizeof basic, &got);
            CHECK(r == 0 && basic.type == REG_DWORD && basic.nlen == 24 && !memcmp(basic.name, L"MixedCase601", 24),
                  "KeyValueBasicInformation stored case r=%lx nlen=%lu", r, basic.nlen);
            struct { ULONG title, type, doff, dlen, nlen; WCHAR name[32]; } full;
            memset(&full, 0, sizeof full);
            r = qvk(k, &qn, 1 /* KeyValueFullInformation */, &full, sizeof full, &got);
            CHECK(r == 0 && full.type == REG_DWORD && full.dlen == 4 && full.nlen == 24 && !memcmp(full.name, L"MixedCase601", 24),
                  "KeyValueFullInformation stored case r=%lx nlen=%lu", r, full.nlen);
            RegDeleteValueW(k, L"MixedCase601");
        }
    }

    /* L7: RtlpNtCreateKey and RtlCreateRegistryKey require existing parent keys */
    {
        LONG (WINAPI *rtlp_create)(HANDLE *, DWORD, OA588 *, ULONG, US588 *, ULONG *) = (void *)GetProcAddress(nt, "RtlpNtCreateKey");
        LONG (WINAPI *rtl_create)(ULONG, WCHAR *) = (void *)GetProcAddress(nt, "RtlCreateRegistryKey");
        if (rtlp_create) {
            oa.root = k; oa.attrs = 0x40;
            NAME("noparent7\\leaf");
            h = NULL; r = rtlp_create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, NULL);
            CHECK(r == (LONG)0xC0000034 && !h, "RtlpNtCreateKey missing parent %lx", r);
            CHECK(RegOpenKeyW(k, L"noparent7", &k2) == ERROR_FILE_NOT_FOUND, "RtlpNtCreateKey did not create parent");
            NAME("rtlleaf7");
            h = NULL; r = rtlp_create(&h, KEY_ALL_ACCESS, &oa, 0, NULL, NULL);
            CHECK(r == 0 && h, "RtlpNtCreateKey existing parent %lx", r);
            if (h) CloseHandle(h);
            RegDeleteKeyW(k, L"rtlleaf7");
        }
        if (rtl_create) {
            WCHAR missing_p[] = L"Software\\Titania588b\\noparent7\\leaf";
            r = rtl_create(5 /* RTL_REGISTRY_USER */, missing_p);
            CHECK(r == (LONG)0xC0000034, "RtlCreateRegistryKey missing parent %lx", r);
            CHECK(RegOpenKeyW(k, L"noparent7", &k2) == ERROR_FILE_NOT_FOUND, "RtlCreateRegistryKey did not create parent");
            WCHAR ok_p[] = L"Software\\Titania588b\\rtlreg7";
            r = rtl_create(5, ok_p);
            CHECK(r == 0, "RtlCreateRegistryKey existing parent %lx", r);
            RegDeleteKeyW(k, L"rtlreg7");
            WCHAR lead_p[] = L"\\Software\\Titania588b\\rtlreg7b";
            r = rtl_create(5, lead_p);
            CHECK(r == 0, "RtlCreateRegistryKey leading backslash %lx", r);
            RegDeleteKeyW(k, L"rtlreg7b");
        }
    }

    /* notifications: an ended thread's IO_STATUS_BLOCK gets 10Bh (recorded: q1440.notify.event); a synchronous call's event is set; an agnostic one takes no APC */
    static LONG_PTR io[2]; HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL), t;
    w588b.k = k; w588b.ev = ev; w588b.io = io; w588b.async = TRUE; w588b.flags = 0; w588b.apc = FALSE; w588b.exit_now = FALSE; w588b.stack_io = FALSE; io[0] = 0x55;
    t = CreateThread(NULL, 0, notify_thread_b, NULL, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(w588b.r == 0x103 && (LONG)io[0] == 0x10B && WaitForSingleObject(ev, 0) == 0, "thread ended %lx %lx", w588b.r, (LONG)io[0]);
    io[0] = 0x55; w588b.async = FALSE;
    t = CreateThread(NULL, 0, notify_thread_b, NULL, 0, NULL); CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "waits");
    RegCreateKeyW(k, L"n1", &k2); RegCloseKey(k2);
    CHECK(WaitForSingleObject(t, 5000) == 0 && WaitForSingleObject(ev, 1000) == 0 && (LONG)io[0] == 0x10C, "event of a synchronous call %lx", (LONG)io[0]); CloseHandle(t);
    /* agnostic with an event and an APC: refused, nothing is written, in the thread itself and once it has ended (Win11 26100,
     * q1440.notify.NtNotifyChangeKey.thread_agnostic.event_and_APC.same_thread, .the_thread_ends) */
    w588b.async = TRUE; w588b.flags = REG_NOTIFY_THREAD_AGNOSTIC; w588b.apc = TRUE; w588b.exit_now = TRUE; apc588 = 0; io[0] = 0x55; ResetEvent(ev);
    notify_thread_b(NULL); RegCreateKeyW(k, L"n2", &k2); RegCloseKey(k2); SleepEx(0, TRUE);
    CHECK(w588b.r == (LONG)0xC000000D && !apc588 && io[0] == 0x55 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "agnostic, with an APC %lx %d %lx", w588b.r, apc588, (LONG)io[0]);
    w588b.r = 0; t = CreateThread(NULL, 0, notify_thread_b, NULL, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    RegCreateKeyW(k, L"n3", &k2); RegCloseKey(k2);
    CHECK(w588b.r == (LONG)0xC000000D && !apc588 && io[0] == 0x55 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "agnostic, with an APC, exited %lx %d %lx", w588b.r, apc588, (LONG)io[0]);
    /* L11: with the event alone it stays armed when its thread has ended; the block is never written (.thread_agnostic.event.the_thread_ends) */
    w588b.apc = FALSE;
    t = CreateThread(NULL, 0, notify_thread_b, NULL, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(w588b.r == 0x103 && io[0] == 0x55 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "agnostic exited armed %lx %lx", w588b.r, (LONG)io[0]);
    RegCreateKeyW(k, L"n3b", &k2); RegCloseKey(k2);
    CHECK(WaitForSingleObject(ev, 5000) == 0 && io[0] == 0x55, "agnostic exited off-stack iosb %lx", (LONG)io[0]);
    w588b.stack_io = TRUE;
    t = CreateThread(NULL, 0, notify_thread_b, NULL, 0, NULL); WaitForSingleObject(t, INFINITE); CloseHandle(t);
    CHECK(w588b.r == 0x103 && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "agnostic exited stack iosb armed %lx", w588b.r);
    RegCreateKeyW(k, L"n4", &k2); RegCloseKey(k2);
    CHECK(WaitForSingleObject(ev, 5000) == 0, "agnostic exited stack iosb fires safely");
    w588b.exit_now = FALSE; w588b.stack_io = FALSE;
    io[0] = 0x55; CHECK(nt_notify(NULL, ev, NULL, NULL, io, 1, FALSE, NULL, 0, TRUE) < 0 && io[0] == 0x55, "a failed call leaves it");
    CloseHandle(ev);
#undef NAME
    RegDeleteTreeW(k, NULL); RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Titania588b");
}

/* SECURITY stays closed, whichever way leads there (no TITANIA_TEST_HOOKS here) */
static void test_closed_588(void)
{
    HKEY k, k2, link; LONG r; HANDLE h, top;
    LONG (WINAPI *open)(HANDLE *, DWORD, OA588 *) = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtOpenKey");
    US588 nm = { 18, 18, L"\\Registry" }; OA588 oa = { sizeof oa, NULL, &nm, 0x40 };
    r = open(&top, KEY_READ, &oa); CHECK(r == 0, "\\Registry %lx", r);
    oa.root = top; nm = (US588){ 32, 32, L"Machine\\SECURITY" };
    r = open(&h, KEY_READ, &oa); CHECK(r == (LONG)0xC0000022, "SECURITY through \\Registry %lx", r); CloseHandle(top);
    CHECK(!RegCreateKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaClosed", &k), "create");
    RegDeleteTreeW(k, NULL);
    CHECK(!RegCreateKeyExW(k, L"link", 0, NULL, REG_OPTION_CREATE_LINK, KEY_ALL_ACCESS, NULL, &link, NULL), "link");
    static const WCHAR sec[] = L"\\Registry\\Machine\\SECURITY"; RegSetValueExW(link, L"SymbolicLinkValue", 0, REG_LINK, (BYTE *)sec, sizeof sec - 2);
    r = RegOpenKeyW(k, L"link", &k2); CHECK(r == ERROR_ACCESS_DENIED, "link to SECURITY %ld", r);
    r = RegCreateKeyW(k, L"link\\x", &k2); CHECK(r == ERROR_ACCESS_DENIED, "link into SECURITY %ld", r);
    r = RegDeleteKeyW(k, L"link\\Runtime"); CHECK(r != 0, "delete through the link %ld", r);
    RegDeleteTreeW(k, NULL); RegCloseKey(link); RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaClosed");
}

/* Windows caps a registry tree at 512 levels ("Registry Element Size Limits"). Bug: no cap, and the
 * hive compaction (write_key) and RegDeleteTree recursed once per level: a 20000-deep chain overflowed the
 * stack and every later process of the prefix crashed on its next write. A create past the limit fails
 * (ERROR_FILENAME_EXCED_RANGE, STATUS_NAME_TOO_LONG) and leaves nothing behind. */
static void test_depth_limit(void)
{
    HKEY base, k, n;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaDepth"); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaDepth");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaDepth", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &base, NULL) == 0, "depth: base");
    HKEY parent = NULL;   /* the level above k */
    RegOpenKeyExW(base, NULL, 0, KEY_ALL_ACCESS, &k);
    int made = 0; LONG r = 0;
    for (; made < 2000; made++) {
        r = RegCreateKeyExW(k, L"a", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &n, NULL);
        if (r) break;
        if (parent) RegCloseKey(parent);
        parent = k; k = n;
    }
    CHECK(r == ERROR_FILENAME_EXCED_RANGE && made > 400 && made <= 512, "depth: chain stopped after %d levels, r=%ld", made, r);
    /* the deepest key is a normal key: values work, opening it again works */
    DWORD v = 7;
    CHECK(RegSetValueExW(k, L"v", 0, REG_DWORD, (BYTE *)&v, 4) == 0, "depth: value at the deepest key");
    CHECK(RegCreateKeyExW(k, L"a", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &n, NULL) == ERROR_FILENAME_EXCED_RANGE, "depth: again refused");
    HKEY up = NULL;
    CHECK(RegOpenKeyExW(k, NULL, 0, KEY_ALL_ACCESS, &up) == 0, "depth: reopen");
    if (up) RegCloseKey(up);
    {   /* a multi-level create that would cross the limit makes none of its levels: one level up, "b\\c"
         * needs two levels and only one is left */
        CHECK(parent != NULL, "depth: no level above");
        if (parent) {
            CHECK(RegCreateKeyExW(parent, L"b\\c", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &n, NULL) == ERROR_FILENAME_EXCED_RANGE, "depth: b\\c refused");
            CHECK(RegOpenKeyExW(parent, L"b", 0, KEY_READ, &n) == ERROR_FILE_NOT_FOUND, "depth: b left behind");
            LONG rb = RegCreateKeyExW(parent, L"b", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &n, NULL);
            CHECK(rb == 0, "depth: b alone fits (%ld)", rb);
            if (!rb) RegCloseKey(n);
        }
    }
    /* RegCopyTree into the deepest key: its subkeys do not fit */
    HKEY src;
    if (!RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaDepthSrc\\x\\y", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &src, NULL)) RegCloseKey(src);
    if (!RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaDepthSrc", 0, KEY_ALL_ACCESS, &src)) {
        CHECK(RegCopyTreeW(src, NULL, k) == ERROR_FILENAME_EXCED_RANGE, "depth: RegCopyTree past the limit");
        /* RegRestoreKey of a tree that does not fit: refused before the key is cleared (bug: its value was
         * deleted, then the restore failed halfway) */
        WCHAR tmp[MAX_PATH], file[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(file, MAX_PATH, L"%lstitania_depth.hiv", tmp);
        DeleteFileW(file);
        CHECK(RegSaveKeyW(src, file, NULL) == 0, "depth: save the source tree");
        LONG rr = RegRestoreKeyW(k, file, 0);
        CHECK(rr == ERROR_FILENAME_EXCED_RANGE, "depth: RegRestoreKey past the limit (%ld)", rr);
        DWORD got = 0, gl = sizeof got;
        CHECK(RegQueryValueExW(k, L"v", NULL, NULL, (BYTE *)&got, &gl) == 0 && got == 7, "depth: refused restore kept the key's value");
        DeleteFileW(file);
        RegCloseKey(src);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaDepthSrc"); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaDepthSrc");
    if (parent) RegCloseKey(parent);
    RegCloseKey(k);
    /* the whole chain goes (recursion bounded by the cap) and the hive still takes writes */
    CHECK(RegDeleteTreeW(base, NULL) == 0, "depth: RegDeleteTree");
    RegCloseKey(base);
    CHECK(RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaDepth") == 0, "depth: delete base");
    CHECK(RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\TitaniaDepth2", L"v", REG_DWORD, &v, 4) == 0, "depth: later write");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaDepth2");
}
int main(int argc, char **argv) {
    HKEY k; DWORD disp, type, len; LONG r;
    if (argc > 1 && !strncmp(argv[1], "share", 5)) return share_tests(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "bench")) return bench();
    if (argc > 2 && !strncmp(argv[1], "child-", 6)) { int a = access_child(argc, argv); if (a >= 0) return a; return child_mode(argc, argv); }
    if (argc > 1 && !strcmp(argv[1], "uac")) return uac_tests();
    if (argc > 1 && !strcmp(argv[1], "wine-hive")) return wine_hive();
    if (argc > 1 && !strcmp(argv[1], "verify")) {   /* second process: values written by the first must persist */
        r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest", 0, KEY_READ, &k);
        CHECK(r == 0, "reopen persisted key: %ld", r);
        DWORD d = 0; len = sizeof d; r = RegQueryValueExW(k, L"Counter", NULL, &type, (BYTE *)&d, &len);
        CHECK(r == 0 && type == REG_DWORD && d == 1234, "persisted dword r=%ld d=%lu", r, d);
        char s[64]; len = sizeof s; r = RegGetValueA(HKEY_CURRENT_USER, "Software\\TitaniaTest", "Greeting", RRF_RT_REG_SZ, &type, s, &len);
        CHECK(r == 0 && !strcmp(s, "Gr\xfc\xdf" "e aus Titania"), "persisted string via A: r=%ld '%s'", r, s);   /* the ANSI code page: 1252 */
        RegCloseKey(k);
        /* the default font substitutes come back when one is missing, but a changed one is kept
         * (bug: when one default was missing, re-seeding overwrote every other one) */
        { WCHAR v[64]; DWORD n = sizeof v;
          r = RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes", L"MS Shell Dlg", RRF_RT_REG_SZ, NULL, v, &n);
          CHECK(r == 0 && !wcscmp(v, L"Microsoft Sans Serif"), "re-seeded MS Shell Dlg r=%ld", r);
          n = sizeof v; r = RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes", L"Helv", RRF_RT_REG_SZ, NULL, v, &n);
          CHECK(r == 0 && !wcscmp(v, L"Titania Changed"), "changed Helv kept r=%ld '%ls'", r, v);
          RegSetKeyValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes", L"Helv", REG_SZ, L"MS Sans Serif", 28); }
        test_closed_588();
        r = RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest");
        CHECK(r == 0, "RegDeleteTree %ld", r);
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "deleted tree still present");
        printf("%s\n", ok ? "REGISTRY PERSIST OK" : "REGISTRY PERSIST FAIL");
        return !ok;
    }
    /* M1 regression (must run before any custom SD exists in prefix):
     * (a) creator handle from RegCreateKeyExW(..., KEY_READ, &sa) must be tracked and deny writes;
     * (b) another already-started process (tt_reg_checks == false) must see the new SD on RegCreateKeyExW */
    {
        HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, "Local\\TitaniaM1Ready");
        HANDLE ev_done = CreateEventA(NULL, TRUE, FALSE, "Local\\TitaniaM1Done");
        CHECK(ev_ready != NULL && ev_done != NULL, "m1 events");
        char me[MAX_PATH], cmd[MAX_PATH + 32];
        GetModuleFileNameA(NULL, me, sizeof me);
        snprintf(cmd, sizeof cmd, "\"%s\" child-xproc-sd x", me);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "m1 spawn child");
        CHECK(WaitForSingleObject(ev_ready, 15000) == WAIT_OBJECT_0, "m1 child ready");
        PSECURITY_DESCRIPTOR sd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;KRSD;;;WD)", SDDL_REVISION_1, &sd, NULL) && sd, "m1 sddl");
        SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE };
        HKEY m1k = NULL; DWORD m1d = 0, v = 1;
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaM1", 0, NULL, 0, KEY_READ, &sa, &m1k, &m1d) == 0 &&
              m1d == REG_CREATED_NEW_KEY, "m1 create with sd");
        CHECK(RegSetValueExW(m1k, L"DenyCreator", 0, REG_DWORD, (const BYTE *)&v, sizeof v) == ERROR_ACCESS_DENIED,
              "m1 creator KEY_READ handle must be tracked");
        if (m1k) RegCloseKey(m1k);
        LocalFree(sd);
        SetEvent(ev_done);
        DWORD ec = 99;
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "m1 child wait");
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        }
        CHECK(ec == 0, "m1 cross-process sd child failed: %lu", ec);
        CHECK(RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaM1") == 0, "m1 cleanup");
        CloseHandle(ev_ready); CloseHandle(ev_done);
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest");
    /* for verify: one default substitute changed, one deleted */
    CHECK(RegSetKeyValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes", L"Helv", REG_SZ, L"Titania Changed", 32) == 0, "change Helv");
    CHECK(RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes", L"MS Shell Dlg") == 0, "delete MS Shell Dlg");
    r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest\\Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp);
    CHECK(r == 0 && disp == REG_CREATED_NEW_KEY, "create %ld disp %lu", r, disp);
    RegCloseKey(k);
    r = RegCreateKeyExA(HKEY_CURRENT_USER, "software\\TITANIATEST", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp);
    CHECK(r == 0 && disp == REG_OPENED_EXISTING_KEY, "case-insensitive open %ld disp %lu", r, disp);
    /* RegSetKeyValueA / RegDeleteKeyValueA */
    {
        const char *v = "kv";
        char got[8]; DWORD gl = sizeof got;
        CHECK(RegSetKeyValueA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\KV", "Name", REG_SZ, v, 3) == 0, "RegSetKeyValueA");
        CHECK(RegGetValueA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\KV", "Name", RRF_RT_REG_SZ, NULL, got, &gl) == 0 && !strcmp(got, "kv"), "RegSetKeyValueA value");
        CHECK(RegSetKeyValueA((HKEY)(ULONG_PTR)0xDEAD0, NULL, "Name", REG_SZ, v, 3) == ERROR_INVALID_HANDLE, "RegSetKeyValueA bad handle");
        CHECK(RegDeleteKeyValueA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\KV", "Name") == 0, "RegDeleteKeyValueA");
        CHECK(RegDeleteKeyValueA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\KV", "Name") == ERROR_FILE_NOT_FOUND, "RegDeleteKeyValueA again");
        CHECK(RegDeleteKeyValueA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\NoKey", "Name") == ERROR_FILE_NOT_FOUND, "RegDeleteKeyValueA no key");
        RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaTest\\KV");
    }
    DWORD d = 1234; RegSetValueExW(k, L"Counter", 0, REG_DWORD, (BYTE *)&d, 4);
    const char *g = "Gr\xfc\xdf" "e aus Titania"; RegSetValueExA(k, "Greeting", 0, REG_SZ, (const BYTE *)g, (DWORD)strlen(g) + 1);   /* 1252, the runner's ANSI code page */
    ULONGLONG q = 0x1122334455667788ull; RegSetValueExW(k, L"Big", 0, REG_QWORD, (BYTE *)&q, 8);
    BYTE bin[3] = { 1, 2, 3 }; RegSetValueExW(k, L"Blob", 0, REG_BINARY, bin, 3);
    const WCHAR multi[] = L"one\0two\0"; RegSetValueExW(k, L"List", 0, REG_MULTI_SZ, (const BYTE *)multi, sizeof multi);
    WCHAR ws[64]; len = sizeof ws; r = RegQueryValueExW(k, L"greeting", NULL, &type, (BYTE *)ws, &len);
    CHECK(r == 0 && type == REG_SZ && !wcscmp(ws, L"Grüße aus Titania"), "A->W string %ld", r);
    len = 2; r = RegQueryValueExW(k, L"Greeting", NULL, NULL, (BYTE *)ws, &len);
    CHECK(r == ERROR_MORE_DATA && len == sizeof(L"Grüße aus Titania"), "ERROR_MORE_DATA sizing r=%ld len=%lu", r, len);
    ULONGLONG q2 = 0; len = 8; r = RegGetValueW(k, NULL, L"Big", RRF_RT_QWORD, &type, &q2, &len);
    CHECK(r == 0 && q2 == q, "qword via RegGetValue");
    len = 8; r = RegGetValueW(k, NULL, L"Big", RRF_RT_REG_DWORD, &type, &q2, &len);
    CHECK(r == ERROR_UNSUPPORTED_TYPE, "RRF type filter %ld", r);
    DWORD nsub = 0, nval = 0; RegQueryInfoKeyW(k, NULL, NULL, NULL, &nsub, NULL, NULL, &nval, NULL, NULL, NULL, NULL);
    CHECK(nsub == 1 && nval == 5, "query info subkeys=%lu values=%lu", nsub, nval);
    /* RegGetKeySecurity / RegSetKeySecurity: delay-loaded by MicrosoftEdgeUpdate.exe (0xC06D007F while missing) */
    {
        BYTE sdb[256]; DWORD sl = 4;
        r = RegGetKeySecurity(k, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sdb, &sl);
        CHECK(r == ERROR_INSUFFICIENT_BUFFER && sl > 20, "RegGetKeySecurity size query r=%ld len=%lu", r, sl);
        DWORD need = sl;
        r = RegGetKeySecurity(k, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sdb, &sl);
        CHECK(r == 0 && sl == need && IsValidSecurityDescriptor(sdb) && GetSecurityDescriptorLength(sdb) == need, "RegGetKeySecurity r=%ld", r);
        PSID owner = NULL, group = NULL; BOOL def, present = FALSE; PACL dacl = (PACL)1;
        CHECK(GetSecurityDescriptorOwner(sdb, &owner, &def) && owner && IsWellKnownSid(owner, WinBuiltinAdministratorsSid), "key owner");
        CHECK(GetSecurityDescriptorGroup(sdb, &group, &def) && group && IsWellKnownSid(group, WinLocalSystemSid), "key group");
        CHECK(GetSecurityDescriptorDacl(sdb, &present, &dacl, &def) && present && dacl && dacl->AceCount == 4, "key DACL: the user, SYSTEM, Administrators, RESTRICTED (HKCU)");
        sl = sizeof sdb;
        r = RegGetKeySecurity(k, OWNER_SECURITY_INFORMATION, sdb, &sl);
        CHECK(r == 0 && GetSecurityDescriptorGroup(sdb, &group, &def) && !group && GetSecurityDescriptorOwner(sdb, &owner, &def) && owner, "owner only");
        r = RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sdb);
        CHECK(r == 0, "RegSetKeySecurity %ld", r);
        sl = sizeof sdb;
        CHECK(RegGetKeySecurity((HKEY)(ULONG_PTR)0x1234, OWNER_SECURITY_INFORMATION, sdb, &sl) == ERROR_INVALID_HANDLE, "RegGetKeySecurity bad key");
        CHECK(RegSetKeySecurity((HKEY)(ULONG_PTR)0x1234, DACL_SECURITY_INFORMATION, sdb) == ERROR_INVALID_HANDLE, "RegSetKeySecurity bad key");
        CHECK(RegSetKeySecurity(k, 0, sdb) == ERROR_INVALID_PARAMETER, "RegSetKeySecurity no information");
    }
    /* NtRestoreKey needs a handle that may write (review 168 H2); the descriptor just stored makes handles tracked */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        LONG (WINAPI *pNtSaveKey)(HANDLE, HANDLE) = (void *)GetProcAddress(nt, "NtSaveKey");
        LONG (WINAPI *pNtRestoreKey)(HANDLE, HANDLE, ULONG) = (void *)GetProcAddress(nt, "NtRestoreKey");
        HANDLE f = CreateFileA("titania-nt.hiv", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        HKEY ro = NULL;
        CHECK(pNtSaveKey(k, f) == 0, "NtSaveKey");
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest", 0, KEY_READ, &ro) == 0, "open KEY_READ");
        r = pNtRestoreKey(ro, f, 0);
        CHECK(r == (LONG)0xC0000022, "NtRestoreKey through KEY_READ: %#lx", r);
        RegCloseKey(ro); CloseHandle(f);
    }
    int seen = 0; WCHAR name[64]; DWORD nl;
    for (DWORD i = 0; nl = 64, RegEnumValueW(k, i, name, &nl, NULL, NULL, NULL, NULL) == 0; i++) seen++;
    CHECK(seen == 5, "enum values %d", seen);
    nl = 64; CHECK(RegEnumKeyExW(k, 0, name, &nl, NULL, NULL, NULL, NULL) == 0 && !wcscmp(name, L"Sub"), "enum key");
    CHECK(RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest") == ERROR_ACCESS_DENIED, "RegDeleteKey with subkeys must fail");
    CHECK(RegDeleteValueW(k, L"Blob") == 0 && RegDeleteValueW(k, L"Blob") == ERROR_FILE_NOT_FOUND, "delete value");
    RegCloseKey(k);
    char prod[128]; len = sizeof prod;
    r = RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductName", RRF_RT_REG_SZ, NULL, prod, &len);
    CHECK(r == 0, "ProductName %ld", r);
    char cpu[128]; len = sizeof cpu;
    r = RegGetValueA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "ProcessorNameString", RRF_RT_REG_SZ, NULL, cpu, &len);
    CHECK(r == 0, "CPU name %ld", r);
    printf("ProductName=%s, CPU=%s\n", prod, cpu);
    test_notify();
    test_shared();
    test_embedded_nul();
    test_getvalue_long_expand();
    test_enum_value_overflow();
    test_sz_stored_as_given();
    test_live();
    test_volatile();
    test_crashed_writer();
    test_rules();
    test_trees();
    test_override();
    test_wow64();
    test_wow64_migration();
    test_hkcr();
    test_hkcr_halves();
    test_lookup_race();
    test_audit_fixes();
    test_access();
    test_nt_key_parity();
    {
        /* Topic 382: NtSetInformationKey / ZwSetInformationKey */
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        LONG (WINAPI *pNtSetInfoKey)(HANDLE, ULONG, const void *, ULONG) =
            (void *)GetProcAddress(nt, "NtSetInformationKey");
        LONG (WINAPI *pZwSetInfoKey)(HANDLE, ULONG, const void *, ULONG) =
            (void *)GetProcAddress(nt, "ZwSetInformationKey");
        CHECK(pNtSetInfoKey && pZwSetInfoKey, "NtSetInformationKey/ZwSetInformationKey exported");
        if (pNtSetInfoKey && pZwSetInfoKey) {
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaSetInfoKey");
            HKEY kw = NULL, kr = NULL;
            CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaSetInfoKey", 0, NULL, 0,
                                  KEY_READ | KEY_WRITE, NULL, &kw, NULL) == 0 && kw, "create SetInfoKey");
            CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaSetInfoKey", 0,
                                KEY_READ, &kr) == 0 && kr, "open SetInfoKey KEY_READ");
            /* KeyWriteTimeInformation (0, 8 bytes) */
            LARGE_INTEGER wt;
            wt.QuadPart = 0x01D8123456789AB0LL;
            CHECK(pNtSetInfoKey(kw, 0, &wt, sizeof wt) == 0, "NtSetInformationKey write time");
            FILETIME ft = { 0, 0 };
            CHECK(RegQueryInfoKeyW(kw, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &ft) == 0, "query info after set write time");
            ULONGLONG got_ft = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
            CHECK(got_ft == (ULONGLONG)wt.QuadPart, "LastWriteTime updated (%llx != %llx)",
                  (unsigned long long)got_ft, (unsigned long long)wt.QuadPart);
            /* ZwSetInformationKey updates write time too */
            wt.QuadPart = 0x01D9000011223344LL;
            CHECK(pZwSetInfoKey(kw, 0, &wt, sizeof wt) == 0, "ZwSetInformationKey write time");
            CHECK(RegQueryInfoKeyW(kw, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &ft) == 0, "query info after Zw");
            got_ft = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
            CHECK(got_ft == (ULONGLONG)wt.QuadPart, "Zw LastWriteTime updated");
            /* KeyWow64FlagsInformation (1, 4 bytes) & KeySetHandleTagsInformation (5, 4 bytes) */
            ULONG uf = 0x3, tags = 0x1;
            CHECK(pNtSetInfoKey(kw, 1, &uf, sizeof uf) == 0, "NtSetInformationKey Wow64Flags");
            CHECK(pZwSetInfoKey(kw, 5, &tags, sizeof tags) == 0, "ZwSetInformationKey HandleTags");
            CHECK(pNtSetInfoKey(kr, 5, &tags, sizeof tags) == 0, "NtSetInformationKey HandleTags on KEY_READ");
            /* Access rights enforcement: KEY_READ denied for classes 0 and 1 */
            CHECK(pNtSetInfoKey(kr, 0, &wt, sizeof wt) == (LONG)0xC0000022, "SetInfoKey write time denied on KEY_READ");
            CHECK(pNtSetInfoKey(kr, 1, &uf, sizeof uf) == (LONG)0xC0000022, "SetInfoKey Wow64Flags denied on KEY_READ");
            /* M1 regressions: unmapped SAM bits must not bypass KEY_SET; DuplicateHandle updates untracked key rights */
            {
                HKEY kzero = NULL;
                if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaSetInfoKey", 0, 0x04000000, &kzero) == 0 && kzero) {
                    CHECK(pNtSetInfoKey(kzero, 0, &wt, sizeof wt) == (LONG)0xC0000022, "SetInfoKey denied on unmapped SAM bits");
                    RegCloseKey(kzero);
                }
                HANDLE dup_ro = NULL, dup_rw = NULL;
                CHECK(DuplicateHandle(GetCurrentProcess(), kw, GetCurrentProcess(), &dup_ro, KEY_READ, FALSE, 0) && dup_ro, "dup key narrow to KEY_READ");
                if (dup_ro) {
                    CHECK(pNtSetInfoKey(dup_ro, 0, &wt, sizeof wt) == (LONG)0xC0000022, "SetInfoKey denied on narrowed KEY_READ dup");
                    CloseHandle(dup_ro);
                }
                CHECK(DuplicateHandle(GetCurrentProcess(), kr, GetCurrentProcess(), &dup_rw, KEY_SET_VALUE, FALSE, 0) && dup_rw, "dup key widen to KEY_SET_VALUE");
                if (dup_rw) {
                    CHECK(pNtSetInfoKey(dup_rw, 0, &wt, sizeof wt) == 0, "SetInfoKey succeeds on widened KEY_SET_VALUE dup");
                    CloseHandle(dup_rw);
                }
            }
            /* Invalid class & wrong length */
            CHECK(pNtSetInfoKey(kw, 99, &uf, sizeof uf) == (LONG)0xC0000003, "SetInfoKey invalid info class");
            CHECK(pNtSetInfoKey(kw, 0, &wt, 4) == (LONG)0xC0000004, "SetInfoKey cls 0 bad len");
            CHECK(pNtSetInfoKey(kw, 1, &wt, 8) == (LONG)0xC0000004, "SetInfoKey cls 1 bad len");
            CHECK(pNtSetInfoKey(kw, 5, &tags, 2) == (LONG)0xC0000004, "SetInfoKey cls 5 bad len");
            /* Bad & guard pointer probes */
            void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            void *guard = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
            CHECK(pNtSetInfoKey(kw, 0, NULL, 8) == (LONG)0xC0000005, "SetInfoKey NULL buf -> AV");
            if (noacc) CHECK(pNtSetInfoKey(kw, 0, noacc, 8) == (LONG)0xC0000005, "SetInfoKey PAGE_NOACCESS -> AV");
            if (guard) CHECK(pNtSetInfoKey(kw, 0, guard, 8) == (LONG)0x80000001, "SetInfoKey PAGE_GUARD -> GUARD_PAGE");
            if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
            if (guard) VirtualFree(guard, 0, MEM_RELEASE);
            /* Handle validation & pseudo-handle OBJECT_TYPE_MISMATCH */
            HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
            CHECK(pNtSetInfoKey(NULL, 0, &wt, 8) == (LONG)0xC0000008, "SetInfoKey NULL handle");
            CHECK(pNtSetInfoKey((HANDLE)(ULONG_PTR)0xDEAD0, 0, &wt, 8) == (LONG)0xC0000008, "SetInfoKey bad handle");
            CHECK(pNtSetInfoKey((HANDLE)(INT_PTR)-1, 0, &wt, 8) == (LONG)0xC0000024, "SetInfoKey -1 mismatch");
            CHECK(pNtSetInfoKey((HANDLE)(INT_PTR)-2, 0, &wt, 8) == (LONG)0xC0000024, "SetInfoKey -2 mismatch");
            CHECK(pNtSetInfoKey((HANDLE)(INT_PTR)-4, 0, &wt, 8) == (LONG)0xC0000024, "SetInfoKey -4 mismatch");
            CHECK(pNtSetInfoKey((HANDLE)(INT_PTR)-5, 0, &wt, 8) == (LONG)0xC0000024, "SetInfoKey -5 mismatch");
            CHECK(pNtSetInfoKey((HANDLE)(INT_PTR)-6, 0, &wt, 8) == (LONG)0xC0000024, "SetInfoKey -6 mismatch");
            if (ev) {
                CHECK(pNtSetInfoKey(ev, 0, &wt, 8) == (LONG)0xC0000024, "SetInfoKey event handle mismatch");
                CloseHandle(ev);
            }
            RegCloseKey(kr);
            RegCloseKey(kw);
            RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaSetInfoKey");
        }
    }
    test_pointers_and_results();
    test_keys_588();
    test_keys_588b();
    test_depth_limit();
    printf("%s\n", ok ? "REGISTRY OK" : "REGISTRY FAIL");
    return !ok;
}
