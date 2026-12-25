/* Regression test for Pre-Hunt-9 P2 Batch 6:
 * - CD-1 + SR-1: direct internal registry reads (survive RegOverridePredefKey,
 *   restricted ACLs, and copied/trampolined Reg* stubs).
 * - LOGIC-4-PLAN: lazy in-memory builtin COM class & ProgID layer under
 *   HKCR / HKLM\Software\Classes (64-bit & 32-bit views), hive overrides win whole,
 *   deletions persist via HKLM\SECURITY\Runtime\ClassesDeleted across processes,
 *   and unmodified builtin keys never bloat system.reg. */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef HANDLE (WINAPI *AvSetMmThreadCharacteristicsW_t)(LPCWSTR, LPDWORD);
typedef BOOL (WINAPI *AvRevertMmThreadCharacteristics_t)(HANDLE);
typedef BOOL (WINAPI *AvQuerySystemResponsiveness_t)(HANDLE, PULONG);
typedef LONG (WINAPI *RegOpenKeyExW_t)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);

static const WCHAR kClsidDom60[]    = L"{88D96A05-F192-11D4-A65F-0040963251E5}";
static const WCHAR kClsidDom30[]    = L"{F5078F32-C551-11D3-89B9-0000F81FE221}";
static const WCHAR kClsidHttp30[]   = L"{F5078F35-C551-11D3-89B9-0000F81FE221}";
static const WCHAR kClsidDomUntch[] = L"{F6D90F11-9C73-11D3-B32E-00C04F990BB4}";
static const WCHAR kClsidXslLive[]  = L"{2933BF94-7B36-11D2-B20E-00C04F983E60}";
static const WCHAR kClsidMatDel[]   = L"{373984C9-B845-449B-91E7-45AC83036ADE}";
static const WCHAR kClsidReplay[]   = L"{F5078F21-C551-11D3-89B9-0000F81FE221}";
static const WCHAR kClsidWmp[]      = L"{6BF52A52-394A-11D3-B153-00C04F79FAA6}";
static const WCHAR kClsidMsiSrv[]   = L"{000C101C-0000-0000-C000-000000000046}";

static BOOL read_sz(HKEY root, const WCHAR *sub, const WCHAR *val, DWORD flags, WCHAR *buf, DWORD cch)
{
    DWORD cb = cch * sizeof(WCHAR);
    buf[0] = 0;
    return RegGetValueW(root, sub, val, RRF_RT_REG_SZ | flags, NULL, buf, &cb) == ERROR_SUCCESS;
}

static BOOL ends_with_i(const WCHAR *s, const WCHAR *suf)
{
    size_t ls = wcslen(s), lf = wcslen(suf);
    if (ls < lf) return FALSE;
    return _wcsicmp(s + ls - lf, suf) == 0;
}

static BOOL contains_i(const WCHAR *s, const WCHAR *needle)
{
    size_t ln = wcslen(needle);
    if (!ln) return TRUE;
    for (const WCHAR *p = s; *p; p++) {
        if (_wcsnicmp(p, needle, ln) == 0) return TRUE;
    }
    return FALSE;
}

/* Build a tiny JIT trampoline in guest RWX memory that jumps to fn so its
 * caller / return address is outside Titania. */
static void *make_trampoline(void *fn)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p) return NULL;
#if defined(_M_X64) || defined(__x86_64__)
    /* mov rax, imm64; jmp rax */
    p[0] = 0x48; p[1] = 0xB8;
    memcpy(p + 2, &fn, 8);
    p[10] = 0xFF; p[11] = 0xE0;
#else
    /* mov eax, imm32; jmp eax */
    p[0] = 0xB8;
    memcpy(p + 1, &fn, 4);
    p[5] = 0xFF; p[6] = 0xE0;
#endif
    return p;
}

static void test_cd1_sr1(void)
{
    HMODULE avrt = LoadLibraryW(L"avrt.dll");
    CHECK(avrt != NULL, "LoadLibrary(avrt.dll) failed");
    AvSetMmThreadCharacteristicsW_t pAvSet = avrt ? (AvSetMmThreadCharacteristicsW_t)GetProcAddress(avrt, "AvSetMmThreadCharacteristicsW") : NULL;
    AvRevertMmThreadCharacteristics_t pAvRev = avrt ? (AvRevertMmThreadCharacteristics_t)GetProcAddress(avrt, "AvRevertMmThreadCharacteristics") : NULL;
    AvQuerySystemResponsiveness_t pAvResp = avrt ? (AvQuerySystemResponsiveness_t)GetProcAddress(avrt, "AvQuerySystemResponsiveness") : NULL;
    CHECK(pAvSet && pAvRev && pAvResp, "avrt exports missing");

    /* Create an empty temp key under HKCU and override HKLM to point to it. */
    HKEY fake = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaP2B6Override");
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaP2B6Override", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &fake, NULL);
    CHECK(rc == ERROR_SUCCESS && fake != NULL, "create fake key rc=%ld", rc);

    rc = RegOverridePredefKey(HKEY_LOCAL_MACHINE, fake);
    CHECK(rc == ERROR_SUCCESS, "RegOverridePredefKey(HKLM) rc=%ld", rc);

    /* Confirm HKLM is actually overridden for public Reg* calls. */
    HKEY probe = NULL;
    LONG pr = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games",
                            0, KEY_READ | KEY_WOW64_64KEY, &probe);
    CHECK(pr == ERROR_FILE_NOT_FOUND, "overridden HKLM should hide Multimedia key, got %ld", pr);
    if (probe) RegCloseKey(probe);

    /* SR-1: Internal runtime lookups must ignore RegOverridePredefKey(HKLM). */
    if (pAvSet && pAvRev && pAvResp) {
        DWORD task_idx = 0;
        HANDLE h = pAvSet(L"Games", &task_idx);
        CHECK(h != NULL, "AvSetMmThreadCharacteristicsW(Games) failed under RegOverridePredefKey(HKLM): gle=%lu", GetLastError());
        if (h) {
            ULONG resp = 0;
            BOOL ok = pAvResp(h, &resp);
            CHECK(ok && resp >= 10 && resp <= 100, "AvQuerySystemResponsiveness under HKLM override ok=%d resp=%lu", ok, resp);
            pAvRev(h);
        }
    }

    /* EventLog internal lookup under HKLM override. */
    HANDLE el = OpenEventLogW(NULL, L"Application");
    CHECK(el != NULL, "OpenEventLogW failed under RegOverridePredefKey(HKLM): gle=%lu", GetLastError());
    if (el) CloseEventLog(el);

    /* Restore HKLM override. */
    CHECK(RegOverridePredefKey(HKEY_LOCAL_MACHINE, NULL) == ERROR_SUCCESS, "restore HKLM override");
    RegCloseKey(fake);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaP2B6Override");

    /* SR-1 + CD-1: Deny read access via an explicit empty DACL on the Games task key;
     * public RegOpenKeyExW (both direct and via guest trampoline) must get ERROR_ACCESS_DENIED,
     * while internal avrt lookup still succeeds. */
    HKEY games_k = NULL;
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                       L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games",
                       0, READ_CONTROL | WRITE_DAC | KEY_WOW64_64KEY, &games_k);
    CHECK(rc == ERROR_SUCCESS && games_k, "open Games key for DACL test rc=%ld", rc);
    if (games_k) {
        BYTE old_sd[4096];
        DWORD sd_len = sizeof(old_sd);
        rc = RegGetKeySecurity(games_k, DACL_SECURITY_INFORMATION, old_sd, &sd_len);
        CHECK(rc == ERROR_SUCCESS, "RegGetKeySecurity rc=%ld", rc);

        ACL empty_acl;
        SECURITY_DESCRIPTOR deny_sd;
        InitializeAcl(&empty_acl, sizeof(empty_acl), ACL_REVISION);
        InitializeSecurityDescriptor(&deny_sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&deny_sd, TRUE, &empty_acl, FALSE);
        rc = RegSetKeySecurity(games_k, DACL_SECURITY_INFORMATION, &deny_sd);
        CHECK(rc == ERROR_SUCCESS, "RegSetKeySecurity(empty DACL) rc=%ld", rc);

        /* Public direct call must be denied. */
        HKEY tmp = NULL;
        rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                           L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games",
                           0, KEY_READ | KEY_WOW64_64KEY, &tmp);
        CHECK(rc == ERROR_ACCESS_DENIED, "direct RegOpenKeyExW on denied key got %ld", rc);
        if (tmp) RegCloseKey(tmp);

        /* CD-1: Call through a copied/trampolined stub outside Titania -> same ERROR_ACCESS_DENIED. */
        HMODULE adv = GetModuleHandleW(L"advapi32.dll");
        void *orig = adv ? (void *)GetProcAddress(adv, "RegOpenKeyExW") : NULL;
        void *tramp = orig ? make_trampoline(orig) : NULL;
        CHECK(tramp != NULL, "make_trampoline failed");
        if (tramp) {
            RegOpenKeyExW_t call_tramp = (RegOpenKeyExW_t)tramp;
            tmp = NULL;
            rc = call_tramp(HKEY_LOCAL_MACHINE,
                            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile\\Tasks\\Games",
                            0, KEY_READ | KEY_WOW64_64KEY, &tmp);
            CHECK(rc == ERROR_ACCESS_DENIED, "trampoline RegOpenKeyExW on denied key got %ld", rc);
            if (tmp) RegCloseKey(tmp);
            VirtualFree(tramp, 0, MEM_RELEASE);
        }

        /* Internal avrt read must STILL succeed despite empty DACL! */
        if (pAvSet && pAvRev) {
            DWORD idx = 0;
            HANDLE h = pAvSet(L"Games", &idx);
            CHECK(h != NULL, "AvSetMmThreadCharacteristicsW failed on denied key: gle=%lu", GetLastError());
            if (h) pAvRev(h);
        }

        /* Restore original DACL. */
        CHECK(RegSetKeySecurity(games_k, DACL_SECURITY_INFORMATION, old_sd) == ERROR_SUCCESS, "restore Games DACL");
        RegCloseKey(games_k);
    }

    /* HKCR override must not break internal COM CLSIDFromProgID/CoCreateInstance. */
    HKEY fake_cr = NULL;
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaP2B6OverrideCR");
    rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaP2B6OverrideCR", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &fake_cr, NULL);
    CHECK(rc == ERROR_SUCCESS && fake_cr, "create fake_cr rc=%ld", rc);
    CHECK(RegOverridePredefKey(HKEY_CLASSES_ROOT, fake_cr) == ERROR_SUCCESS, "override HKCR");
    CLSID clsid = { 0 };
    HRESULT hr = CLSIDFromProgID(L"Msxml2.DOMDocument.6.0", &clsid);
    CHECK(SUCCEEDED(hr) && clsid.Data1 == 0x88d96a05u, "CLSIDFromProgID under HKCR override hr=%08lx", (unsigned long)hr);
    CHECK(RegOverridePredefKey(HKEY_CLASSES_ROOT, NULL) == ERROR_SUCCESS, "restore HKCR override");
    RegCloseKey(fake_cr);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaP2B6OverrideCR");
}

static int cmp_wstr_ci(const void *a, const void *b)
{
    const WCHAR *sa = *(const WCHAR *const *)a;
    const WCHAR *sb = *(const WCHAR *const *)b;
    return _wcsicmp(sa, sb);
}

static void test_logic4_builtin_classes(void)
{
    WCHAR val[512];
    WCHAR path[256];

    /* 1. Built-in CLSID present in HKCR, HKLM 64-bit view, and HKLM 32-bit view. */
    swprintf(path, 256, L"CLSID\\%ls\\InprocServer32", kClsidDom60);
    CHECK(read_sz(HKEY_CLASSES_ROOT, path, NULL, 0, val, 512) && ends_with_i(val, L"msxml6.dll"),
          "HKCR Dom60 InprocServer32='%ls'", val);
    CHECK(read_sz(HKEY_CLASSES_ROOT, path, L"ThreadingModel", 0, val, 512) && _wcsicmp(val, L"Both") == 0,
          "HKCR Dom60 ThreadingModel='%ls'", val);

    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls\\InprocServer32", kClsidDom60);
    CHECK(read_sz(HKEY_LOCAL_MACHINE, path, NULL, RRF_SUBKEY_WOW6464KEY, val, 512) &&
          contains_i(val, L"system32\\") && ends_with_i(val, L"msxml6.dll"),
          "HKLM64 Dom60 InprocServer32='%ls'", val);
    CHECK(read_sz(HKEY_LOCAL_MACHINE, path, NULL, RRF_SUBKEY_WOW6432KEY, val, 512) &&
          contains_i(val, L"SysWOW64\\") && ends_with_i(val, L"msxml6.dll"),
          "HKLM32 Dom60 InprocServer32='%ls'", val);

    /* ProgID subkey on CLSID. */
    swprintf(path, 256, L"CLSID\\%ls\\ProgID", kClsidDom60);
    CHECK(read_sz(HKEY_CLASSES_ROOT, path, NULL, 0, val, 512) && _wcsicmp(val, L"Msxml2.DOMDocument.6.0") == 0,
          "HKCR Dom60 ProgID='%ls'", val);

    /* 2. STA-only class (WindowsMediaPlayer) + WMPlayer.OCX ProgID & CurVer. */
    swprintf(path, 256, L"CLSID\\%ls\\InprocServer32", kClsidWmp);
    CHECK(read_sz(HKEY_CLASSES_ROOT, path, L"ThreadingModel", 0, val, 512) && _wcsicmp(val, L"Apartment") == 0,
          "HKCR WMP ThreadingModel='%ls'", val);
    CHECK(read_sz(HKEY_CLASSES_ROOT, L"WMPlayer.OCX\\CLSID", NULL, 0, val, 512) && _wcsicmp(val, kClsidWmp) == 0,
          "HKCR WMPlayer.OCX\\CLSID='%ls'", val);
    CHECK(read_sz(HKEY_CLASSES_ROOT, L"WMPlayer.OCX\\CurVer", NULL, 0, val, 512) && _wcsicmp(val, L"WMPlayer.OCX.7") == 0,
          "HKCR WMPlayer.OCX\\CurVer='%ls'", val);
    CHECK(read_sz(HKEY_CLASSES_ROOT, L"WMPlayer.OCX.7\\CLSID", NULL, 0, val, 512) && _wcsicmp(val, kClsidWmp) == 0,
          "HKCR WMPlayer.OCX.7\\CLSID='%ls'", val);

    /* 3. LocalServer32-only class (MsiServer). */
    swprintf(path, 256, L"CLSID\\%ls\\LocalServer32", kClsidMsiSrv);
    CHECK(read_sz(HKEY_CLASSES_ROOT, path, NULL, 0, val, 512) && contains_i(val, L"msiexec.exe"),
          "HKCR MsiServer LocalServer32='%ls'", val);
    swprintf(path, 256, L"CLSID\\%ls\\InprocServer32", kClsidMsiSrv);
    CHECK(!read_sz(HKEY_CLASSES_ROOT, path, NULL, 0, val, 512), "MsiServer should not have InprocServer32");

    /* 4. Version-independent ProgID CurVer (WinHttp.WinHttpRequest -> .5.1). */
    CHECK(read_sz(HKEY_CLASSES_ROOT, L"WinHttp.WinHttpRequest\\CurVer", NULL, 0, val, 512) &&
          _wcsicmp(val, L"WinHttp.WinHttpRequest.5.1") == 0,
          "HKCR WinHttp.WinHttpRequest\\CurVer='%ls'", val);
    CHECK(read_sz(HKEY_CLASSES_ROOT, L"Msxml2.DOMDocument.6.0\\CLSID", NULL, 0, val, 512) &&
          _wcsicmp(val, kClsidDom60) == 0,
          "HKCR Msxml2.DOMDocument.6.0\\CLSID='%ls'", val);

    /* 5. Enumeration count >= 500 and ZERO duplicates in HKCR\CLSID. */
    HKEY clsid_k = NULL;
    LONG rc = RegOpenKeyExW(HKEY_CLASSES_ROOT, L"CLSID", 0, KEY_READ, &clsid_k);
    CHECK(rc == ERROR_SUCCESS && clsid_k, "open HKCR\\CLSID rc=%ld", rc);
    if (clsid_k) {
        DWORD nsub = 0;
        rc = RegQueryInfoKeyW(clsid_k, NULL, NULL, NULL, &nsub, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        CHECK(rc == ERROR_SUCCESS && nsub >= 500, "HKCR\\CLSID nsub=%lu (expected >= 500)", nsub);
        WCHAR **names = (WCHAR **)calloc(nsub + 16, sizeof(WCHAR *));
        DWORD got = 0;
        for (DWORD i = 0; i < nsub + 16; i++) {
            WCHAR nbuf[128];
            DWORD nlen = 128;
            rc = RegEnumKeyExW(clsid_k, i, nbuf, &nlen, NULL, NULL, NULL, NULL);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            CHECK(rc == ERROR_SUCCESS, "RegEnumKeyExW(%lu) rc=%ld", i, rc);
            if (rc != ERROR_SUCCESS) break;
            names[got++] = _wcsdup(nbuf);
        }
        CHECK(got == nsub, "RegEnumKeyExW got=%lu != nsub=%lu", got, nsub);
        qsort(names, got, sizeof(WCHAR *), cmp_wstr_ci);
        int dups = 0;
        for (DWORD i = 1; i < got; i++) {
            if (_wcsicmp(names[i - 1], names[i]) == 0) dups++;
        }
        CHECK(dups == 0, "HKCR\\CLSID had %d duplicate subkeys", dups);
        for (DWORD i = 0; i < got; i++) free(names[i]);
        free(names);
        RegCloseKey(clsid_k);
    }

    /* 6. Hive override on a builtin key materializes it and wins whole. */
    HKEY ov_k = NULL;
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls\\InprocServer32", kClsidDom60);
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_WRITE | KEY_READ | KEY_WOW64_64KEY, &ov_k);
    CHECK(rc == ERROR_SUCCESS && ov_k, "open builtin Dom60 InprocServer32 for write rc=%ld", rc);
    if (ov_k) {
        const WCHAR custom_dll[] = L"C:\\custom\\msxml6_override.dll";
        DWORD flag = 42;
        CHECK(RegSetValueExW(ov_k, NULL, 0, REG_SZ, (const BYTE *)custom_dll, sizeof(custom_dll)) == ERROR_SUCCESS,
              "override InprocServer32 default");
        CHECK(RegSetValueExW(ov_k, L"CustomOverride", 0, REG_DWORD, (const BYTE *)&flag, sizeof(flag)) == ERROR_SUCCESS,
              "set CustomOverride");
        RegCloseKey(ov_k);
    }
    CHECK(read_sz(HKEY_LOCAL_MACHINE, path, NULL, RRF_SUBKEY_WOW6464KEY, val, 512) &&
          _wcsicmp(val, L"C:\\custom\\msxml6_override.dll") == 0,
          "overridden InprocServer32='%ls'", val);

    /* 7. Deleting a non-empty builtin key with RegDeleteKeyW must fail with ERROR_ACCESS_DENIED. */
    swprintf(path, 256, L"CLSID\\%ls", kClsidDom30);
    rc = RegDeleteKeyW(HKEY_CLASSES_ROOT, path);
    CHECK(rc == ERROR_ACCESS_DENIED, "RegDeleteKeyW on non-empty builtin CLSID got %ld (want 5)", rc);

    /* Deleting a single leaf subkey removes only that subkey. */
    swprintf(path, 256, L"CLSID\\%ls\\InprocServer32", kClsidDom30);
    rc = RegDeleteKeyW(HKEY_CLASSES_ROOT, path);
    CHECK(rc == ERROR_SUCCESS, "RegDeleteKeyW on builtin InprocServer32 got %ld", rc);
    HKEY check_k = NULL;
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &check_k) == ERROR_FILE_NOT_FOUND,
          "deleted builtin InprocServer32 still opens");
    if (check_k) RegCloseKey(check_k);
    swprintf(path, 256, L"CLSID\\%ls", kClsidDom30);
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &check_k) == ERROR_SUCCESS,
          "parent builtin CLSID should still exist");
    if (check_k) RegCloseKey(check_k);

    /* RegDeleteTreeW on a builtin CLSID and a builtin ProgID. */
    swprintf(path, 256, L"CLSID\\%ls", kClsidHttp30);
    rc = RegDeleteTreeW(HKEY_CLASSES_ROOT, path);
    CHECK(rc == ERROR_SUCCESS, "RegDeleteTreeW on builtin Http30 CLSID got %ld", rc);
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &check_k) == ERROR_FILE_NOT_FOUND,
          "deleted builtin Http30 CLSID still opens");
    if (check_k) RegCloseKey(check_k);

    rc = RegDeleteTreeW(HKEY_CLASSES_ROOT, L"Msxml2.XMLHTTP.3.0");
    CHECK(rc == ERROR_SUCCESS, "RegDeleteTreeW on builtin ProgID got %ld", rc);
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, L"Msxml2.XMLHTTP.3.0", 0, KEY_READ, &check_k) == ERROR_FILE_NOT_FOUND,
          "deleted builtin ProgID still opens");
    if (check_k) RegCloseKey(check_k);

    /* Flush HKLM so child process sees everything cleanly. */
    RegFlushKey(HKEY_LOCAL_MACHINE);
}

static void run_child_arg(const WCHAR *arg)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" %ls", exe, arg);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW %ls failed gle=%lu", arg, GetLastError());
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child %ls exited with %lu", arg, code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static void child_hklm_delete_main(void)
{
    /* Never touch HKCR in this process: verify deleting a builtin CLSID purely via
     * HKLM\Software\Classes works and propagates OP_DELKEY + ClassesDeleted. */
    WCHAR path[256];
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls", kClsidXslLive);
    HKEY k = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) == ERROR_SUCCESS && k,
          "hklm_del: open builtin XslLive via HKLM failed");
    if (k) RegCloseKey(k);
    LONG rc = RegDeleteTreeW(HKEY_LOCAL_MACHINE, path);
    CHECK(rc == ERROR_SUCCESS, "hklm_del: RegDeleteTreeW via HKLM rc=%ld", rc);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "hklm_del: XslLive still exists after delete");
    if (k) RegCloseKey(k);

    /* Review #1 pin: delete a previously materialized/overridden builtin CLSID (kClsidMatDel)
     * and verify it stays deleted (never resurrects as builtin) in subsequent processes. */
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls", kClsidMatDel);
    rc = RegDeleteTreeW(HKEY_LOCAL_MACHINE, path);
    CHECK(rc == ERROR_SUCCESS, "hklm_del: delete materialized kClsidMatDel rc=%ld", rc);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "hklm_del: kClsidMatDel still exists after delete");
    if (k) RegCloseKey(k);

    /* Review #2 pin: replace a builtin CLSID in child with a minimal real key (no ThreadingModel,
     * no ProgID) and verify already-running parent's log replay does not keep stale builtin state. */
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls", kClsidReplay);
    CHECK(RegDeleteTreeW(HKEY_LOCAL_MACHINE, path) == ERROR_SUCCESS, "hklm_del: delete kClsidReplay");
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls\\InprocServer32", kClsidReplay);
    HKEY rk = NULL;
    CHECK(RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, NULL, 0, KEY_WRITE, NULL, &rk, NULL) == ERROR_SUCCESS && rk,
          "hklm_del: recreate minimal kClsidReplay");
    if (rk) {
        const WCHAR min_dll[] = L"C:\\custom\\xsl26_minimal.dll";
        CHECK(RegSetValueExW(rk, NULL, 0, REG_SZ, (const BYTE *)min_dll, sizeof(min_dll)) == ERROR_SUCCESS,
              "hklm_del: set minimal default");
        RegCloseKey(rk);
    }

    RegFlushKey(HKEY_LOCAL_MACHINE);
}

static DWORD WINAPI upgrade_stress_thread(LPVOID param)
{
    int id = (int)(INT_PTR)param;
    WCHAR val[256];
    for (int i = 0; i < 40; i++) {
        CLSID c = { 0 };
        CLSIDFromProgID(L"Msxml2.DOMDocument.6.0", &c);
        read_sz(HKEY_CLASSES_ROOT, L"CLSID\\{F6D90F11-9C73-11D3-B32E-00C04F990BB4}\\InprocServer32", NULL, 0, val, 256);
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_CURRENT_CONFIG, NULL, 0, KEY_READ, &hk) == ERROR_SUCCESS && hk) RegCloseKey(hk);
        if ((i + id) % 7 == 0) {
            HANDLE el = OpenEventLogW(NULL, L"Application");
            if (el) CloseEventLog(el);
        }
    }
    return 0;
}

static void check_system_reg_no_builtin_bloat(void)
{
    WCHAR pfx[MAX_PATH] = { 0 };
    if (!GetEnvironmentVariableW(L"TITANIA_PREFIX", pfx, MAX_PATH) || !pfx[0]) return;
    WCHAR regpath[MAX_PATH + 32];
    swprintf(regpath, MAX_PATH + 32, L"Z:%ls\\system.reg", pfx);
    for (WCHAR *p = regpath; *p; p++) if (*p == L'/') *p = L'\\';
    HANDLE hf = CreateFileW(regpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hf == INVALID_HANDLE_VALUE) return;
    DWORD sz = GetFileSize(hf, NULL);
    char *buf = (char *)calloc(1, sz + 1);
    if (buf) {
        DWORD rd = 0;
        ReadFile(hf, buf, sz, &rd, NULL);
        CHECK(strstr(buf, "F6D90F11-9C73-11D3-B32E-00C04F990BB4") == NULL &&
              strstr(buf, "f6d90f11-9c73-11d3-b32e-00c04f990bb4") == NULL,
              "unmodified builtin CLSID leaked into system.reg!");
        free(buf);
    }
    CloseHandle(hf);
}

static void child_verify_main(void)
{
    WCHAR val[512], path[256];
    HKEY k = NULL;

    /* 1. Overridden builtin CLSID survived across process boundary with sibling values/subkeys intact. */
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls\\InprocServer32", kClsidDom60);
    CHECK(read_sz(HKEY_LOCAL_MACHINE, path, NULL, RRF_SUBKEY_WOW6464KEY, val, 512) &&
          _wcsicmp(val, L"C:\\custom\\msxml6_override.dll") == 0,
          "child Dom60 InprocServer32='%ls'", val);
    CHECK(read_sz(HKEY_LOCAL_MACHINE, path, L"ThreadingModel", RRF_SUBKEY_WOW6464KEY, val, 512) &&
          _wcsicmp(val, L"Both") == 0,
          "child Dom60 ThreadingModel='%ls'", val);
    DWORD flag = 0, cb = sizeof(flag);
    CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, path, L"CustomOverride", RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, NULL, &flag, &cb) == ERROR_SUCCESS && flag == 42,
          "child Dom60 CustomOverride=%lu", flag);
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls\\ProgID", kClsidDom60);
    CHECK(read_sz(HKEY_LOCAL_MACHINE, path, NULL, RRF_SUBKEY_WOW6464KEY, val, 512) &&
          _wcsicmp(val, L"Msxml2.DOMDocument.6.0") == 0,
          "child Dom60 sibling ProgID='%ls'", val);

    /* 2. Deleted subkey stayed deleted while parent stayed alive. */
    swprintf(path, 256, L"CLSID\\%ls\\InprocServer32", kClsidDom30);
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "child: deleted InprocServer32 came back!");
    if (k) { RegCloseKey(k); k = NULL; }
    swprintf(path, 256, L"CLSID\\%ls", kClsidDom30);
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &k) == ERROR_SUCCESS,
          "child: Dom30 parent should still exist");
    if (k) { RegCloseKey(k); k = NULL; }

    /* 3. Deleted CLSID & ProgID stayed deleted via ClassesDeleted. */
    swprintf(path, 256, L"CLSID\\%ls", kClsidHttp30);
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, path, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "child: deleted Http30 CLSID came back!");
    if (k) { RegCloseKey(k); k = NULL; }
    CHECK(RegOpenKeyExW(HKEY_CLASSES_ROOT, L"Msxml2.XMLHTTP.3.0", 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "child: deleted ProgID came back!");
    if (k) { RegCloseKey(k); k = NULL; }

    /* 3b. Cross-process HKLM-only deletes (builtin & previously materialized) stayed deleted. */
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls", kClsidXslLive);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "child: HKLM-deleted XslLive came back!");
    if (k) { RegCloseKey(k); k = NULL; }
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls", kClsidMatDel);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "child: deleted materialized kClsidMatDel resurrected as builtin!");
    if (k) { RegCloseKey(k); k = NULL; }

    /* 3c. Review #2: minimal override has no stale ThreadingModel or ProgID in fresh child either. */
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls\\InprocServer32", kClsidReplay);
    CHECK(read_sz(HKEY_LOCAL_MACHINE, path, NULL, 0, val, 512) && _wcsicmp(val, L"C:\\custom\\xsl26_minimal.dll") == 0,
          "child: kClsidReplay minimal default='%ls'", val);
    CHECK(!read_sz(HKEY_LOCAL_MACHINE, path, L"ThreadingModel", 0, val, 512),
          "child: kClsidReplay stale ThreadingModel='%ls'", val);
    swprintf(path, 256, L"Software\\Classes\\CLSID\\%ls\\ProgID", kClsidReplay);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) == ERROR_FILE_NOT_FOUND,
          "child: kClsidReplay stale ProgID present");
    if (k) { RegCloseKey(k); k = NULL; }

    /* 4. Unmodified builtin CLSID is still synthesized cleanly. */
    swprintf(path, 256, L"CLSID\\%ls\\InprocServer32", kClsidDomUntch);
    CHECK(read_sz(HKEY_CLASSES_ROOT, path, NULL, 0, val, 512) && val[0] != 0,
          "child: unmodified builtin DomUntch missing");

    /* 5. reg.exe export of a builtin CLSID has no duplicate sections. */
    WCHAR tmpdir[MAX_PATH], expfile[MAX_PATH], cmd[MAX_PATH + 128];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(expfile, MAX_PATH, L"%lsp2b6_export.reg", tmpdir);
    DeleteFileW(expfile);
    swprintf(cmd, MAX_PATH + 128, L"reg.exe export HKCR\\CLSID\\%ls \"%ls\" /y", kClsidDomUntch, expfile);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "reg.exe export spawn failed gle=%lu", GetLastError());
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "reg.exe export exited with %lu", code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        HANDLE hf = CreateFileW(expfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open exported .reg failed");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD sz = GetFileSize(hf, NULL);
            BYTE *buf = (BYTE *)calloc(1, sz + 4);
            DWORD rd = 0;
            ReadFile(hf, buf, sz, &rd, NULL);
            CloseHandle(hf);
            /* Count occurrences of "[HKEY_CLASSES_ROOT\CLSID\{F6D90F11" in UTF-16LE export */
            int hits = 0;
            const WCHAR *w = (const WCHAR *)(rd >= 2 && buf[0] == 0xFF && buf[1] == 0xFE ? buf + 2 : buf);
            size_t wlen = (rd >= 2 && buf[0] == 0xFF && buf[1] == 0xFE ? rd - 2 : rd) / 2;
            WCHAR needle[96];
            swprintf(needle, 96, L"[HKEY_CLASSES_ROOT\\CLSID\\%ls]", kClsidDomUntch);
            size_t nlen = wcslen(needle);
            for (size_t i = 0; i + nlen <= wlen; i++) {
                if (_wcsnicmp(w + i, needle, nlen) == 0) hits++;
            }
            CHECK(hits == 1, "reg.exe export had %d copies of builtin CLSID (want 1)", hits);
            free(buf);
        }
        DeleteFileW(expfile);
    }
}

int main(int argc, char **argv)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        child_verify_main();
        CoUninitialize();
        return fails ? 1 : 0;
    }
    if (argc > 1 && strcmp(argv[1], "hklm_del") == 0) {
        child_hklm_delete_main();
        CoUninitialize();
        return fails ? 1 : 0;
    }

    test_cd1_sr1();
    test_logic4_builtin_classes();

    /* Materialize kClsidMatDel before child deletes it (Review #1), and confirm kClsidReplay
     * currently has synthesized ThreadingModel + ProgID in parent (Review #2). */
    WCHAR mat_path[256], rep_path[256], rep_val[256];
    swprintf(mat_path, 256, L"Software\\Classes\\CLSID\\%ls\\InprocServer32", kClsidMatDel);
    HKEY mk = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, mat_path, 0, KEY_WRITE, &mk) == ERROR_SUCCESS && mk,
          "parent: open kClsidMatDel for materialize");
    if (mk) {
        const WCHAR ov[] = L"C:\\custom\\mat_del.dll";
        CHECK(RegSetValueExW(mk, NULL, 0, REG_SZ, (const BYTE *)ov, sizeof(ov)) == ERROR_SUCCESS,
              "parent: materialize kClsidMatDel");
        RegCloseKey(mk);
    }
    swprintf(rep_path, 256, L"Software\\Classes\\CLSID\\%ls\\InprocServer32", kClsidReplay);
    CHECK(read_sz(HKEY_LOCAL_MACHINE, rep_path, L"ThreadingModel", 0, rep_val, 256) && _wcsicmp(rep_val, L"Both") == 0,
          "parent: kClsidReplay initial ThreadingModel='%ls'", rep_val);

    /* Verify cross-process live OP_DELKEY removes builtin key in already-running parent! */
    WCHAR xsl_path[256];
    swprintf(xsl_path, 256, L"Software\\Classes\\CLSID\\%ls", kClsidXslLive);
    HKEY xk = NULL;
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, xsl_path, 0, KEY_READ, &xk) == ERROR_SUCCESS && xk,
          "parent: XslLive should exist before child hklm_del");
    if (xk) { RegCloseKey(xk); xk = NULL; }
    run_child_arg(L"hklm_del");
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, xsl_path, 0, KEY_READ, &xk) == ERROR_FILE_NOT_FOUND,
          "parent: XslLive still present after child OP_DELKEY!");
    if (xk) { RegCloseKey(xk); xk = NULL; }

    /* Review #2: parent sees child's minimal kClsidReplay override with ZERO stale ThreadingModel/ProgID. */
    CHECK(read_sz(HKEY_LOCAL_MACHINE, rep_path, NULL, 0, rep_val, 256) && _wcsicmp(rep_val, L"C:\\custom\\xsl26_minimal.dll") == 0,
          "parent: kClsidReplay minimal default='%ls'", rep_val);
    CHECK(!read_sz(HKEY_LOCAL_MACHINE, rep_path, L"ThreadingModel", 0, rep_val, 256),
          "parent: kClsidReplay stale ThreadingModel='%ls' after replay", rep_val);
    swprintf(rep_path, 256, L"Software\\Classes\\CLSID\\%ls\\ProgID", kClsidReplay);
    CHECK(RegOpenKeyExW(HKEY_LOCAL_MACHINE, rep_path, 0, KEY_READ, &xk) == ERROR_FILE_NOT_FOUND,
          "parent: kClsidReplay stale ProgID after replay");
    if (xk) { RegCloseKey(xk); xk = NULL; }

    /* Review #3: concurrent multi-thread internal + app registry reads across rwlock upgrades. */
    HANDLE ths[4] = { 0 };
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, upgrade_stress_thread, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 10000);
    for (int i = 0; i < 4; i++) if (ths[i]) CloseHandle(ths[i]);

    run_child_arg(L"child");
    check_system_reg_no_builtin_bloat();

    CoUninitialize();
    if (fails) {
        printf("TEST_P2_BATCH6_REG_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_P2_BATCH6_REG_1440 OK\n");
    return 0;
}
