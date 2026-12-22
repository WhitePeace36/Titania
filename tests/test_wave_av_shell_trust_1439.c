/*
 * Wave AV (1439) regression test:
 * 1. shell32.dll synthetic IMAGE_DIRECTORY_ENTRY_IMPORT + DIR_IAT for user32.dll!WaitForInputIdle
 *    and ShellExecuteExA DDE dispatching WaitForInputIdle through shell32.dll's IAT slot.
 * 2. wintrust!CryptCATOpen(CRYPTCAT_OPEN_EXISTING) Win11 26100 parity: accepts <13-byte files
 *    (e.g. 9-byte "test text") with GLE=0 while rejecting >=13-byte non-catalog files with
 *    ERROR_INVALID_DATA (13).
 * 3. Builtin msinfo32.exe loads shell32.dll before showing its window (visible in
 *    CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)) while batch
 *    flags (msinfo32.exe /?) still exit cleanly with code 0.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <ddeml.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. DDE child & shell32 IAT WaitForInputIdle hook ---- */
static DWORD g_dde_inst;
static int g_dde_got_exec;
static char g_dde_cmd[256];

static HDDEDATA CALLBACK child_dde_cb(UINT type, UINT fmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                      HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)fmt; (void)hconv; (void)hsz1; (void)hsz2; (void)d1; (void)d2;
    if (type == XTYP_CONNECT) return (HDDEDATA)TRUE;
    if (type == XTYP_EXECUTE && hdata) {
        DWORD sz = DdeGetData(hdata, (LPBYTE)g_dde_cmd, sizeof(g_dde_cmd) - 1, 0);
        if (sz < sizeof(g_dde_cmd)) g_dde_cmd[sz] = '\0';
        g_dde_got_exec = 1;
        PostQuitMessage(0);
        return (HDDEDATA)DDE_FACK;
    }
    return NULL;
}

static int run_dde_child(const char *ev_name, const char *done_name)
{
    if (DdeInitializeA(&g_dde_inst, child_dde_cb, APPCLASS_STANDARD, 0) != DMLERR_NO_ERROR)
        return 2;
    HSZ svc = DdeCreateStringHandleA(g_dde_inst, "wavav_dde", CP_WINANSI);
    if (!svc || !DdeNameService(g_dde_inst, svc, NULL, DNS_REGISTER)) {
        DdeUninitialize(g_dde_inst);
        return 3;
    }
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ready) { SetEvent(ready); CloseHandle(ready); }

    DWORD deadline = GetTickCount() + 5000;
    MSG msg;
    while (!g_dde_got_exec && (int)(deadline - GetTickCount()) > 0) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) break;
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
        if (g_dde_got_exec) break;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 25, QS_ALLINPUT);
    }

    DdeNameService(g_dde_inst, svc, NULL, DNS_UNREGISTER);
    DdeFreeStringHandle(g_dde_inst, svc);
    DdeUninitialize(g_dde_inst);
    if (g_dde_got_exec && strstr(g_dde_cmd, "[open(") != NULL) {
        HANDLE done = OpenEventA(EVENT_MODIFY_STATE, FALSE, done_name);
        if (done) { SetEvent(done); CloseHandle(done); }
        return 0;
    }
    return 4;
}

static int g_wfii_calls;
static HANDLE g_dde_ready_ev;

static DWORD WINAPI hooked_wfii(HANDLE proc, DWORD timeout)
{
    (void)proc;
    g_wfii_calls++;
    if (g_dde_ready_ev) {
        DWORD t = timeout < 5000 ? timeout : 5000;
        return WaitForSingleObject(g_dde_ready_ev, t);
    }
    return 0;
}

static int patch_shell32_wfii_iat(void *new_fn, void **old_fn_out)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    if (!hsh) return 0;
    char *base = (char *)hsh;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD iat_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress;
    if (!imp_rva || !iat_rva) return 0;

    PIMAGE_IMPORT_DESCRIPTOR desc = (PIMAGE_IMPORT_DESCRIPTOR)(base + imp_rva);
    while (desc->OriginalFirstThunk != 0) {
        const char *dll = base + desc->Name;
        if (!lstrcmpiA(dll, "user32.dll") || !lstrcmpiA(dll, "user32")) {
            PIMAGE_THUNK_DATA ilt = (PIMAGE_THUNK_DATA)(base + desc->OriginalFirstThunk);
            PIMAGE_THUNK_DATA iat = (PIMAGE_THUNK_DATA)(base + desc->FirstThunk);
            while (ilt->u1.Ordinal != 0) {
                if (!IMAGE_SNAP_BY_ORDINAL(ilt->u1.Ordinal)) {
                    PIMAGE_IMPORT_BY_NAME ibn = (PIMAGE_IMPORT_BY_NAME)(base + ilt->u1.AddressOfData);
                    if (!lstrcmpA((const char *)ibn->Name, "WaitForInputIdle")) {
                        if (old_fn_out) *old_fn_out = (void *)(uintptr_t)iat->u1.Function;
                        DWORD old_prot = 0;
                        if (!VirtualProtect(&iat->u1.Function, sizeof(ULONG_PTR), PAGE_READWRITE, &old_prot))
                            return 0;
                        iat->u1.Function = (ULONG_PTR)new_fn;
                        VirtualProtect(&iat->u1.Function, sizeof(ULONG_PTR), old_prot, &old_prot);
                        return 1;
                    }
                }
                ilt++;
                iat++;
            }
            break;
        }
        desc++;
    }
    return 0;
}

static void reg_set_default(HKEY root, const char *subkey, const char *val)
{
    HKEY hk = NULL;
    if (RegCreateKeyExA(root, subkey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(hk, NULL, 0, REG_SZ, (const BYTE *)val, (DWORD)(strlen(val) + 1));
        RegCloseKey(hk);
    }
}

static void test_shell32_iat_dde_wfii(void)
{
    /* Walk and patch shell32.dll's IAT immediately after LoadLibraryA("shell32.dll"), before any GetProcAddress. */
    void *orig_wfii = NULL;
    int patched = patch_shell32_wfii_iat((void *)hooked_wfii, &orig_wfii);
    CHECK(patched == 1, "patch shell32.dll user32!WaitForInputIdle IAT");
    CHECK(orig_wfii != NULL, "initial shell32 WaitForInputIdle IAT non-null");
    if (!patched) return;

    /* Initial IAT entry must be user32.dll's in-image thunk (GetProcAddress & FROM_ADDRESS identity). */
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    CHECK(hu32 != NULL, "user32.dll loaded alongside shell32.dll");
    if (hu32 && orig_wfii) {
        void *gpa_wfii = (void *)GetProcAddress(hu32, "WaitForInputIdle");
        CHECK(orig_wfii == gpa_wfii, "shell32 IAT orig_wfii (%p) == GetProcAddress(user32, WaitForInputIdle) (%p)",
              orig_wfii, gpa_wfii);
        HMODULE howner = NULL;
        BOOL gmhe = GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                       (LPCSTR)orig_wfii, &howner);
        CHECK(gmhe && howner == hu32, "GetModuleHandleExA(FROM_ADDRESS, orig_wfii) ok=%d owner=%p want=%p",
              gmhe, (void *)howner, (void *)hu32);
    }

    char self[MAX_PATH] = {0}, tmpdir[MAX_PATH] = {0}, doc[MAX_PATH + 32] = {0};
    char ev_name[64], done_name[64], cmd[MAX_PATH + 160];
    GetModuleFileNameA(NULL, self, MAX_PATH);
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(doc, sizeof(doc), "%swavav_%lu.wavavdde", tmpdir, (unsigned long)GetCurrentProcessId());
    snprintf(ev_name, sizeof(ev_name), "wavav_dde_ready_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(done_name, sizeof(done_name), "wavav_dde_done_%lu", (unsigned long)GetCurrentProcessId());

    HANDLE hf = CreateFileA(doc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "x", 1, &wr, NULL);
        CloseHandle(hf);
    }

    reg_set_default(HKEY_CLASSES_ROOT, ".wavavdde", "wavav.dde");
    snprintf(cmd, sizeof(cmd), "\"%s\" --dde-child %s %s", self, ev_name, done_name);
    reg_set_default(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open\\command", cmd);
    reg_set_default(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open\\ddeexec", "[open(\"%1\")]");
    reg_set_default(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open\\ddeexec\\application", "wavav_dde");
    reg_set_default(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open\\ddeexec\\topic", "system");

    g_wfii_calls = 0;
    g_dde_ready_ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, done_name);

    SHELLEXECUTEINFOA sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_FLAG_DDEWAIT | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOCLOSEPROCESS;
    sei.lpFile = doc;
    sei.nShow = SW_SHOWNORMAL;
    BOOL ok = ShellExecuteExA(&sei);
    CHECK(ok && (INT_PTR)sei.hInstApp > 32, "ShellExecuteExA DDE ok=%d inst=%Id err=%lu",
          ok, (INT_PTR)sei.hInstApp, (unsigned long)GetLastError());
    CHECK(g_wfii_calls == 1, "hooked WaitForInputIdle called %d times (want 1)", g_wfii_calls);
    if (done_ev) {
        CHECK(WaitForSingleObject(done_ev, 3000) == WAIT_OBJECT_0, "DDE child received [open(...)]");
        CloseHandle(done_ev);
    }
    if (sei.hProcess) {
        WaitForSingleObject(sei.hProcess, 3000);
        CloseHandle(sei.hProcess);
    }
    if (g_dde_ready_ev) { CloseHandle(g_dde_ready_ev); g_dde_ready_ev = NULL; }

    /* Restore IAT slot and verify restoration works cleanly */
    void *hook_back = NULL;
    CHECK(patch_shell32_wfii_iat(orig_wfii, &hook_back) == 1 && hook_back == (void *)hooked_wfii,
          "restore shell32 WaitForInputIdle IAT");

    RegDeleteKeyA(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open\\ddeexec\\topic");
    RegDeleteKeyA(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open\\ddeexec\\application");
    RegDeleteKeyA(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open\\ddeexec");
    RegDeleteKeyA(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open\\command");
    RegDeleteKeyA(HKEY_CLASSES_ROOT, "wavav.dde\\shell\\open");
    RegDeleteKeyA(HKEY_CLASSES_ROOT, "wavav.dde\\shell");
    RegDeleteKeyA(HKEY_CLASSES_ROOT, "wavav.dde");
    RegDeleteKeyA(HKEY_CLASSES_ROOT, ".wavavdde");
    DeleteFileA(doc);
}

/* ---- 2. wintrust!CryptCATOpen Win11 size/flag parity ---- */
static void test_wintrust_cryptcatopen(void)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "LoadLibrary(wintrust.dll)");
    if (!wt) return;
    typedef HANDLE (WINAPI *CatOpen_t)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD);
    typedef BOOL (WINAPI *CatClose_t)(HANDLE);
    CatOpen_t pOpen = (CatOpen_t)(void *)GetProcAddress(wt, "CryptCATOpen");
    CatClose_t pClose = (CatClose_t)(void *)GetProcAddress(wt, "CryptCATClose");
    CHECK(pOpen && pClose, "CryptCATOpen/Close exports");
    if (!pOpen || !pClose) { FreeLibrary(wt); return; }

    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%lswavav_cat_%lu.tmp", tmp, (unsigned long)GetCurrentProcessId());

    /* All 8 flag combinations (0..7) on 9-byte "test text" succeed with GLE=0 */
    for (DWORD flags = 0; flags < 8; flags++) {
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        WriteFile(hf, "test text", 9, &wr, NULL);
        CloseHandle(hf);

        SetLastError(0xdeadbeef);
        HANDLE cat = pOpen(path, flags, 0, 0, 0);
        CHECK(cat != INVALID_HANDLE_VALUE, "CryptCATOpen(9B, flags=%lu) failed gle=%lu",
              (unsigned long)flags, (unsigned long)GetLastError());
        CHECK(GetLastError() == 0, "CryptCATOpen(9B, flags=%lu) gle=%lu",
              (unsigned long)flags, (unsigned long)GetLastError());
        if (cat != INVALID_HANDLE_VALUE)
            CHECK(pClose(cat), "CryptCATClose(9B, flags=%lu)", (unsigned long)flags);

        hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        char buf[16] = {0};
        DWORD rd = 0;
        if (hf != INVALID_HANDLE_VALUE) { ReadFile(hf, buf, sizeof(buf), &rd, NULL); CloseHandle(hf); }
        if (flags & 1u /* CRYPTCAT_OPEN_CREATENEW */)
            CHECK(rd == 0, "flags=%lu expected truncated, got %lu", (unsigned long)flags, (unsigned long)rd);
        else
            CHECK(rd == 9 && !memcmp(buf, "test text", 9), "flags=%lu expected 9B 'test text', got %lu",
                  (unsigned long)flags, (unsigned long)rd);
        DeleteFileW(path);
    }

    /* Boundary: 12-byte (<13) succeeds; 13-byte ("not a catalog") and 64-byte binary fail with ERROR_INVALID_DATA (13) */
    {
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        WriteFile(hf, "twelve_bytes", 12, &wr, NULL);
        CloseHandle(hf);
        SetLastError(0xdeadbeef);
        HANDLE cat = pOpen(path, 4 /* CRYPTCAT_OPEN_EXISTING */, 0, 0, 0);
        CHECK(cat != INVALID_HANDLE_VALUE && GetLastError() == 0, "12B OPEN_EXISTING gle=%lu", (unsigned long)GetLastError());
        if (cat != INVALID_HANDLE_VALUE) pClose(cat);
        DeleteFileW(path);
    }
    {
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD wr = 0;
        WriteFile(hf, "not a catalog", 13, &wr, NULL);
        CloseHandle(hf);
        SetLastError(0);
        HANDLE cat = pOpen(path, 4 /* CRYPTCAT_OPEN_EXISTING */, 0, 0, 0);
        CHECK(cat == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_DATA,
              "13B OPEN_EXISTING h=%p gle=%lu", cat, (unsigned long)GetLastError());
        if (cat != INVALID_HANDLE_VALUE) pClose(cat);
        DeleteFileW(path);
    }
    {
        HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        BYTE junk[64];
        for (int i = 0; i < 64; i++) junk[i] = (BYTE)(i * 37 + 13);
        DWORD wr = 0;
        WriteFile(hf, junk, sizeof(junk), &wr, NULL);
        CloseHandle(hf);
        SetLastError(0);
        HANDLE cat = pOpen(path, 4 /* CRYPTCAT_OPEN_EXISTING */, 0, 0, 0);
        CHECK(cat == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_DATA,
              "64B OPEN_EXISTING h=%p gle=%lu", cat, (unsigned long)GetLastError());
        if (cat != INVALID_HANDLE_VALUE) pClose(cat);
        DeleteFileW(path);
    }
    /* Missing file with CRYPTCAT_OPEN_EXISTING -> ERROR_FILE_NOT_FOUND */
    SetLastError(0);
    HANDLE missing = pOpen(path, 4 /* CRYPTCAT_OPEN_EXISTING */, 0, 0, 0);
    CHECK(missing == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND,
          "missing OPEN_EXISTING gle=%lu", (unsigned long)GetLastError());

    FreeLibrary(wt);
}

/* ---- 3. msinfo32.exe loads shell32.dll (kernel32:toolhelp parity) ---- */
typedef struct { DWORD pid; HWND hwnd; } FindWndCtx;
static BOOL CALLBACK find_vis_cb(HWND hwnd, LPARAM lp)
{
    FindWndCtx *c = (FindWndCtx *)lp;
    DWORD pid = 0;
    if (GetWindowThreadProcessId(hwnd, &pid) && pid == c->pid && IsWindowVisible(hwnd)) {
        c->hwnd = hwnd;
        return FALSE;
    }
    return TRUE;
}

static void check_msinfo32_path(const char *exe_path, DWORD snap_flags, const char *label)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    char cmd[MAX_PATH + 16];
    snprintf(cmd, sizeof(cmd), "%s", exe_path);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "%s CreateProcess(%s) err=%lu", label, cmd, (unsigned long)GetLastError());
    if (!ok) return;

    WaitForInputIdle(pi.hProcess, 5000);
    FindWndCtx ctx = { pi.dwProcessId, NULL };
    DWORD deadline = GetTickCount() + 5000;
    while (!ctx.hwnd && (int)(deadline - GetTickCount()) > 0) {
        EnumWindows(find_vis_cb, (LPARAM)&ctx);
        if (!ctx.hwnd) Sleep(25);
    }
    CHECK(ctx.hwnd != NULL, "%s visible window", label);

    HANDLE snap = INVALID_HANDLE_VALUE;
    for (int r = 0; r < 10; r++) {
        snap = CreateToolhelp32Snapshot(snap_flags, pi.dwProcessId);
        if (snap != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(20);
    }
    CHECK(snap != INVALID_HANDLE_VALUE, "%s CreateToolhelp32Snapshot err=%lu", label, (unsigned long)GetLastError());
    int found_shell32 = 0, found_msinfo = 0;
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32 me;
        me.dwSize = sizeof(me);
        if (Module32First(snap, &me)) {
            do {
                if (!_stricmp(me.szModule, "shell32.dll")) found_shell32++;
                if (!_stricmp(me.szModule, "msinfo32.exe")) found_msinfo++;
            } while (Module32Next(snap, &me));
        }
        CloseHandle(snap);
    }
    CHECK(found_msinfo >= 1, "%s msinfo32.exe listed (%d)", label, found_msinfo);
    CHECK(found_shell32 == 1, "%s shell32.dll listed once (got %d)", label, found_shell32);

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_msinfo32_modules(void)
{
    char sysdir[MAX_PATH] = {0}, exe[MAX_PATH + 32] = {0};
    GetSystemDirectoryA(sysdir, MAX_PATH);
    snprintf(exe, sizeof(exe), "%s\\msinfo32.exe", sysdir);
    check_msinfo32_path(exe, TH32CS_SNAPMODULE, "system32");

#ifdef _WIN64
    char wowdir[MAX_PATH] = {0};
    if (GetSystemWow64DirectoryA(wowdir, MAX_PATH) > 0) {
        snprintf(exe, sizeof(exe), "%s\\msinfo32.exe", wowdir);
        check_msinfo32_path(exe, TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, "syswow64");
    }
#endif

    /* Batch flag /? still exits immediately with code 0 */
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    char batch_cmd[MAX_PATH + 32];
    snprintf(batch_cmd, sizeof(batch_cmd), "%s\\msinfo32.exe /?", sysdir);
    if (CreateProcessA(NULL, batch_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        DWORD w = WaitForSingleObject(pi.hProcess, 3000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "msinfo32 /? wait=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        CHECK(0, "msinfo32 /? CreateProcess failed");
    }
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--dde-child"))
        return run_dde_child(argv[2], argv[3]);

    test_shell32_iat_dde_wfii();
    test_wintrust_cryptcatopen();
    test_msinfo32_modules();

    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_AV_SHELL_TRUST_1439 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_AV_SHELL_TRUST_1439 OK\n");
    return 0;
}
