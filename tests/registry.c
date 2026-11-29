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
int main(int argc, char **argv) {
    HKEY k; DWORD disp, type, len; LONG r;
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
    printf("%s\n", ok ? "REGISTRY OK" : "REGISTRY FAIL");
    return !ok;
}
