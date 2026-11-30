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
    CHECK(RegNotifyChangeKeyValue(root, FALSE, REG_NOTIFY_CHANGE_NAME, ev, TRUE) == ERROR_SUCCESS, "notify name");
    RegSetValueExW(root, L"B", 0, REG_DWORD, (BYTE *)&v, 4);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "name watch ignores values");
    RegCreateKeyExW(root, L"Child", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &child, NULL);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "name watch sees a new subkey");
    /* subtrees */
    CHECK(RegNotifyChangeKeyValue(root, FALSE, REG_NOTIFY_CHANGE_LAST_SET, ev, TRUE) == ERROR_SUCCESS, "notify no subtree");
    RegSetValueExW(child, L"C", 0, REG_DWORD, (BYTE *)&v, 4);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "without bWatchSubtree a child change is ignored");
    RegDeleteValueW(root, L"B");
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "deleting a value signals");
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
    CHECK(RegNotifyChangeKeyValue(root, FALSE, 0, ev, TRUE) == ERROR_INVALID_PARAMETER, "notify no filter");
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
        return ok ? 0 : 1;
    }
    if (!strcmp(argv[1], "share")) {
        RegDeleteTreeA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare");
        RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaShare");
        set_dword("Parent", 1);
        set_dword("Gone", 9);
        char cmd[MAX_PATH + 32], self[MAX_PATH];
        GetModuleFileNameA(NULL, self, MAX_PATH);
        snprintf(cmd, sizeof cmd, "\"%s\" share-child", self);
        STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD ec = 99;
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess %lu", GetLastError());
        WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &ec); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        CHECK(ec == 0, "child failed (%lu)", ec);
        CHECK(dword_of("Child") == 2, "parent does not see the child's value");
        CHECK(dword_of("Gone") == 0xFFFFFFFF, "parent still sees the value the child deleted");
        set_dword("Parent2", 3);
        printf("%s\n", ok ? "REGISTRY SHARE OK" : "REGISTRY SHARE FAIL");
        return !ok;
    }
    /* share-verify: a third process, after both exited */
    CHECK(dword_of("Parent") == 1 && dword_of("Child") == 2 && dword_of("Parent2") == 3, "lost a value: %lu %lu %lu", dword_of("Parent"), dword_of("Child"), dword_of("Parent2"));
    CHECK(dword_of("Gone") == 0xFFFFFFFF, "the deleted value came back");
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
    CHECK(same && type == REG_SZ && len == (N - 15 + 2 + 1) * sizeof(WCHAR), "long expansion r=%ld len=%lu", r, len);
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
    vc = 20; dc = 2; type = 1234; strcpy(value, "xxxxxxxxxx");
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
    CHECK(RegSetValueExW(k, L"NoTerm", 0, REG_SZ, (const BYTE *)L"abc", 6) == 0, "set unterminated");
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

int main(int argc, char **argv) {
    HKEY k; DWORD disp, type, len; LONG r;
    if (argc > 1 && !strncmp(argv[1], "share", 5)) return share_tests(argc, argv);
    if (argc > 2 && !strncmp(argv[1], "child-", 6)) return child_mode(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "verify")) {   /* second process: values written by the first must persist */
        r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest", 0, KEY_READ, &k);
        CHECK(r == 0, "reopen persisted key: %ld", r);
        DWORD d = 0; len = sizeof d; r = RegQueryValueExW(k, L"Counter", NULL, &type, (BYTE *)&d, &len);
        CHECK(r == 0 && type == REG_DWORD && d == 1234, "persisted dword r=%ld d=%lu", r, d);
        char s[64]; len = sizeof s; r = RegGetValueA(HKEY_CURRENT_USER, "Software\\TitaniaTest", "Greeting", RRF_RT_REG_SZ, &type, s, &len);
        CHECK(r == 0 && !strcmp(s, "Grüße aus Titania"), "persisted string via A: r=%ld '%s'", r, s);
        RegCloseKey(k);
        r = RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest");
        CHECK(r == 0, "RegDeleteTree %ld", r);
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND, "deleted tree still present");
        printf("%s\n", ok ? "REGISTRY PERSIST OK" : "REGISTRY PERSIST FAIL");
        return !ok;
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest");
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
    const char *g = "Grüße aus Titania"; RegSetValueExA(k, "Greeting", 0, REG_SZ, (const BYTE *)g, (DWORD)strlen(g) + 1);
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
        CHECK(GetSecurityDescriptorDacl(sdb, &present, &dacl, &def) && present && dacl && dacl->AceCount == 3, "key DACL: SYSTEM, Administrators, Users");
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
    printf("%s\n", ok ? "REGISTRY OK" : "REGISTRY FAIL");
    return !ok;
}
