/* Regression tests for NTR-1/NTR-9/NTS-2/NTS-5 (LUA_TOKEN) and NTS-7/TKB-2/DELR3-3 (LowBox / AppContainer).
 * Raw Win11 26100 recordings: run28 sweep434 (JQ 7-9), run23 sweep351 (FV 6), run30 sweep478 (KZ 1-6). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); putchar('\n'); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *NtFilterToken_t)(HANDLE, ULONG, const void *, const void *, const void *, HANDLE *);
typedef NTSTATUS (WINAPI *NtCreateLowBoxToken_t)(HANDLE *, HANDLE, ACCESS_MASK, const void *, const void *, ULONG, const void *, ULONG, const HANDLE *);
typedef NTSTATUS (WINAPI *NtCompareTokens_t)(HANDLE, HANDLE, BOOLEAN *);
typedef NTSTATUS (WINAPI *NtQueryInformationToken_t)(HANDLE, DWORD, void *, ULONG, ULONG *);
typedef BOOL (WINAPI *CreateAppContainerToken_t)(HANDLE, void *, HANDLE *);
typedef BOOL (WINAPI *GetAppContainerNamedObjectPath_t)(HANDLE, PSID, ULONG, LPWSTR, PULONG);
typedef BOOL (WINAPI *CheckTokenCapability_t)(HANDLE, PSID, PBOOL);
typedef BOOL (WINAPI *CheckTokenMembershipEx_t)(HANDLE, PSID, DWORD, PBOOL);
typedef BOOL (WINAPI *IsUserAnAdmin_t)(void);
typedef BOOL (WINAPI *IsNTAdmin_t)(DWORD, DWORD *);
typedef BOOL (WINAPI *SHTestTokenMembership_t)(HANDLE, ULONG);

typedef struct {
    PSID AppContainerSid;
    PSID_AND_ATTRIBUTES Capabilities;
    DWORD CapabilityCount;
    DWORD Reserved;
} SEC_CAPS_;

static char g_self[MAX_PATH];
static WCHAR g_selfw[MAX_PATH];

static DWORD tok_dw(HANDLE t, TOKEN_INFORMATION_CLASS cls)
{
    DWORD v = 0xDEADBEEFu, n = 0;
    if (!GetTokenInformation(t, cls, &v, sizeof v, &n)) return 0xBAD00000u | GetLastError();
    return v;
}

static DWORD tok_il(HANDLE t)
{
    BYTE buf[128]; DWORD n = 0;
    if (!GetTokenInformation(t, TokenIntegrityLevel, buf, sizeof buf, &n)) return 0xFFFFFFFFu;
    PSID s = ((TOKEN_MANDATORY_LABEL *)buf)->Label.Sid;
    return *GetSidSubAuthority(s, *GetSidSubAuthorityCount(s) - 1);
}

static DWORD tok_priv_count(HANDLE t)
{
    BYTE buf[1024]; DWORD n = 0;
    if (!GetTokenInformation(t, TokenPrivileges, buf, sizeof buf, &n)) return 0xFFFFFFFFu;
    return ((TOKEN_PRIVILEGES *)buf)->PrivilegeCount;
}

static DWORD tok_group_attrs(HANDLE t, PSID want)
{
    BYTE buf[2048]; DWORD n = 0;
    if (!GetTokenInformation(t, TokenGroups, buf, sizeof buf, &n)) return 0xFFFFFFFFu;
    TOKEN_GROUPS *g = (TOKEN_GROUPS *)buf;
    for (DWORD i = 0; i < g->GroupCount; i++)
        if (EqualSid(g->Groups[i].Sid, want)) return g->Groups[i].Attributes;
    return 0xFFFFFFFEu;
}

static BYTE tok_has_restrictions(HANDLE t)
{
    BYTE b = 0xFF; DWORD n = 0;
    if (!GetTokenInformation(t, TokenHasRestrictions, &b, sizeof b, &n)) return 0xFE;
    return b;
}

static int admin_mask(void)
{
    BYTE sid[SECURITY_MAX_SID_SIZE]; DWORD n = sizeof sid;
    BOOL in = FALSE; HKEY k = NULL; SC_HANDLE m = NULL;
    HMODULE sh = LoadLibraryA("shell32.dll"), ap = LoadLibraryA("advpack.dll");
    IsUserAnAdmin_t pIsAdmin = sh ? (IsUserAnAdmin_t)(void *)GetProcAddress(sh, "IsUserAnAdmin") : NULL;
    SHTestTokenMembership_t pShMem = sh ? (SHTestTokenMembership_t)(void *)GetProcAddress(sh, "SHTestTokenMembership") : NULL;
    IsNTAdmin_t pNtAdmin = ap ? (IsNTAdmin_t)(void *)GetProcAddress(ap, "IsNTAdmin") : NULL;
    CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &n);
    CheckTokenMembership(NULL, sid, &in);
    int r = (in ? 1 : 0)
          | ((pIsAdmin && pIsAdmin()) ? 2 : 0)
          | ((pNtAdmin && pNtAdmin(0, NULL)) ? 4 : 0)
          | ((pShMem && pShMem(NULL, 544)) ? 8 : 0);
    if (!RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\TitaniaTokensLua1440", 0, NULL, REG_OPTION_VOLATILE, KEY_WRITE, NULL, &k, NULL)) {
        r |= 0x10;
        RegCloseKey(k);
        RegDeleteKeyA(HKEY_LOCAL_MACHINE, "Software\\TitaniaTokensLua1440");
    }
    if ((m = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS))) {
        r |= 0x20;
        CloseServiceHandle(m);
    }
    return r;
}

static DWORD run_child_as(HANDLE tok, const char *arg)
{
    char cmd[MAX_PATH + 64];
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" %s", g_self, arg);
    BOOL ok = tok ? CreateProcessAsUserA(tok, NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)
                  : CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn %s failed: %lu", arg, GetLastError());
    if (!ok) return 0xBAD00001u;
    DWORD code = 0xBAD00002u;
    CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code), "wait %s", arg);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static DWORD run_shell_verb(const char *verb, const char *arg)
{
    SHELLEXECUTEINFOA e = { 0 };
    e.cbSize = sizeof e;
    e.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI;
    e.lpVerb = verb;
    e.lpFile = g_self;
    e.lpParameters = arg;
    BOOL (WINAPI *pShellEx)(SHELLEXECUTEINFOA *) = (void *)GetProcAddress(LoadLibraryA("shell32.dll"), "ShellExecuteExA");
    CHECK(pShellEx && pShellEx(&e) && e.hProcess, "ShellExecuteEx(%s %s) failed: %lu", verb, arg, GetLastError());
    if (!e.hProcess) return 0xBAD00003u;
    DWORD code = 0xBAD00004u;
    CHECK(WaitForSingleObject(e.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(e.hProcess, &code), "wait shell %s", verb);
    CloseHandle(e.hProcess);
    return code;
}

static int child_state(void)
{
    HANDLE t = NULL;
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t);
    int m = admin_mask();
    DWORD privs = t ? tok_priv_count(t) : 0;
    DWORD elev = t ? tok_dw(t, TokenElevation) : 0;
    if (t) CloseHandle(t);
    return (m & 0x3F) | ((elev ? 1 : 0) << 6) | (((int)privs & 0xFF) << 8);
}

static int child_lua_probe(int kind)
{
    /* kind 0: pure LUA_TOKEN (High); 1: LUA_TOKEN lowered to Medium; 2: LUA_TOKEN+Admins disabled;
     * 3: LUA_TOKEN|DISABLE_MAX_PRIVILEGE; 4: LUA_TOKEN re-applied on DISABLE_MAX_PRIVILEGE;
     * 5: pure LUA_TOKEN with 1 privilege removed via AdjustTokenPrivileges */
    HANDLE t = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t), "child OpenProcessToken");
    if (t) {
        DWORD exp_il = (kind == 1) ? SECURITY_MANDATORY_MEDIUM_RID : SECURITY_MANDATORY_HIGH_RID;
        DWORD exp_privs = (kind == 3 || kind == 4) ? 1u : (kind == 5) ? 4u : 5u;
        CHECK(tok_dw(t, TokenElevation) == 0, "kind %d child TokenElevation=%lu", kind, tok_dw(t, TokenElevation));
        CHECK(tok_dw(t, TokenElevationType) == TokenElevationTypeLimited, "kind %d child ElevationType=%lu", kind, tok_dw(t, TokenElevationType));
        CHECK(tok_il(t) == exp_il, "kind %d child IL=%#lx want %#lx", kind, tok_il(t), exp_il);
        CHECK(tok_priv_count(t) == exp_privs, "kind %d child privs=%lu want %lu", kind, tok_priv_count(t), exp_privs);
        CHECK(tok_has_restrictions(t) == 1, "kind %d child HasRestrictions=%u", kind, tok_has_restrictions(t));
        CloseHandle(t);
    }
    int am = admin_mask();
    CHECK(am == 0, "kind %d child admin_mask=%#x", kind, am);
    DWORD sub = run_child_as(NULL, "state");
    DWORD exp_p = (kind == 3 || kind == 4) ? 1u : (kind == 5) ? 4u : 5u;
    CHECK((sub & 0x7F) == 0 && (sub >> 8) == exp_p, "kind %d grandchild state=%#lx", kind, sub);
    DWORD runas = run_shell_verb("runas", "state");
    CHECK((runas & 0x7F) == 0x7F, "kind %d runas state=%#lx", kind, runas);

    SetEnvironmentVariableA("__COMPAT_LAYER", "RunAsAdmin");
    DWORD ra = run_shell_verb("open", "state");
    SetEnvironmentVariableA("__COMPAT_LAYER", NULL);
    if (kind == 0) {
        CHECK((ra & 0x7F) == 0x7F, "kind 0 RunAsAdmin state=%#lx", ra);
    } else {
        CHECK((ra & 0x7F) == 0, "kind %d RunAsAdmin leaked admin: state=%#lx", kind, ra);
        if (kind == 3 || kind == 4 || kind == 5) CHECK((ra >> 8) == exp_p, "kind %d RunAsAdmin leaked privs: %lu", kind, ra >> 8);
    }
    return fails ? 1 : 0;
}

static void test_lua(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtFilterToken_t pNtFilter = (NtFilterToken_t)(void *)GetProcAddress(nt, "NtFilterToken");
    HANDLE tok = NULL, lua = NULL, ntlua = NULL, maxlua = NULL, imp = NULL;
    BYTE admins[SECURITY_MAX_SID_SIZE], world[SECURITY_MAX_SID_SIZE];
    DWORD asz = sizeof admins, wsz = sizeof world;
    CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &asz), "admins sid");
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, world, &wsz), "world sid");
    CHECK(admin_mask() == 0x3F, "parent not elevated admin: %#x", admin_mask());
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok), "OpenProcessToken %lu", GetLastError());

    /* 1. CreateRestrictedToken(LUA_TOKEN) & NtFilterToken(LUA_TOKEN): RUN28 sweep434 JQ #7 */
    CHECK(CreateRestrictedToken(tok, 4 /* LUA_TOKEN */, 0, NULL, 0, NULL, 0, NULL, &lua), "CreateRestrictedToken(LUA) %lu", GetLastError());
    CHECK(pNtFilter && pNtFilter(tok, 4 /* LUA_TOKEN */, NULL, NULL, NULL, &ntlua) == 0 && ntlua, "NtFilterToken(LUA)");
    HANDLE pair[2] = { lua, ntlua };
    for (int i = 0; i < 2; i++) {
        HANDLE h = pair[i];
        if (!h) continue;
        CHECK(tok_dw(h, TokenElevation) == 0, "lua[%d] TokenElevation=%lu", i, tok_dw(h, TokenElevation));
        CHECK(tok_dw(h, TokenElevationType) == TokenElevationTypeLimited, "lua[%d] ElevationType=%lu", i, tok_dw(h, TokenElevationType));
        CHECK(tok_il(h) == SECURITY_MANDATORY_HIGH_RID, "lua[%d] IL=%#lx want 0x3000", i, tok_il(h));
        CHECK(tok_group_attrs(h, admins) == SE_GROUP_USE_FOR_DENY_ONLY, "lua[%d] Admins attrs=%#lx", i, tok_group_attrs(h, admins));
        CHECK(tok_priv_count(h) == 5u, "lua[%d] privs=%lu want 5", i, tok_priv_count(h));
        CHECK(tok_has_restrictions(h) == 1, "lua[%d] HasRestrictions=%u", i, tok_has_restrictions(h));
        BOOL mem = TRUE;
        CHECK(DuplicateTokenEx(h, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp), "dup imp");
        CHECK(CheckTokenMembership(imp, admins, &mem) && !mem, "lua[%d] CheckTokenMembership=%d", i, mem);
        CloseHandle(imp);
    }

    /* 2. LUA_TOKEN | DISABLE_MAX_PRIVILEGE: 1 privilege */
    CHECK(CreateRestrictedToken(tok, 5 /* LUA_TOKEN | DISABLE_MAX_PRIVILEGE */, 0, NULL, 0, NULL, 0, NULL, &maxlua), "CreateRestrictedToken(LUA|MAX)");
    if (maxlua) {
        CHECK(tok_dw(maxlua, TokenElevation) == 0 && tok_il(maxlua) == SECURITY_MANDATORY_HIGH_RID && tok_priv_count(maxlua) == 1u,
              "maxlua elev=%lu il=%#lx privs=%lu", tok_dw(maxlua, TokenElevation), tok_il(maxlua), tok_priv_count(maxlua));
    }

    /* 3. Child processes for kind 0 (pure LUA), kind 1 (LUA+Medium), kind 2 (LUA+Admins disabled), kind 3 (LUA|MAX) */
    CHECK(run_child_as(lua, "lua_child 0") == 0, "lua_child 0 failed");

    HANDLE med = NULL;
    BYTE med_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0 };
    TOKEN_MANDATORY_LABEL ml = { { med_sid, SE_GROUP_INTEGRITY } };
    CHECK(DuplicateTokenEx(lua, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &med) &&
          SetTokenInformation(med, TokenIntegrityLevel, &ml, sizeof ml + sizeof med_sid), "set medium");
    CHECK(run_child_as(med, "lua_child 1") == 0, "lua_child 1 failed");
    CloseHandle(med);

    HANDLE dis_lua = NULL;
    SID_AND_ATTRIBUTES adm_sa = { admins, 0 };
    CHECK(CreateRestrictedToken(tok, 4, 1, &adm_sa, 0, NULL, 0, NULL, &dis_lua), "LUA+Admins");
    CHECK(run_child_as(dis_lua, "lua_child 2") == 0, "lua_child 2 failed");
    CloseHandle(dis_lua);

    CHECK(run_child_as(maxlua, "lua_child 3") == 0, "lua_child 3 failed");

    /* Review #1 regression: re-applying LUA_TOKEN to a privilege-stripped token must NOT re-arm lua elevation */
    HANDLE re_lua = NULL;
    CHECK(CreateRestrictedToken(maxlua, 4 /* LUA_TOKEN */, 0, NULL, 0, NULL, 0, NULL, &re_lua) && re_lua, "re-LUA on maxlua");
    CHECK(run_child_as(re_lua, "lua_child 4") == 0, "lua_child 4 failed");
    CloseHandle(re_lua);

    /* Review #1 regression: removing a privilege via AdjustTokenPrivileges from pure LUA_TOKEN disables lua elevation */
    HANDLE stripped = NULL;
    CHECK(DuplicateTokenEx(lua, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &stripped), "dup lua for strip");
    if (stripped) {
        TOKEN_PRIVILEGES tp = { 1, { { { 19 /* SeShutdownPrivilege */, 0 }, SE_PRIVILEGE_REMOVED } } };
        CHECK(AdjustTokenPrivileges(stripped, FALSE, &tp, 0, NULL, NULL) && tok_priv_count(stripped) == 4u, "strip 1 priv");
        CHECK(run_child_as(stripped, "lua_child 5") == 0, "lua_child 5 failed");
        CloseHandle(stripped);
    }

    /* 4. NTS-5: IsUserAnAdmin on a token with restricting SID Everyone (not Admins) == 0 */
    HANDLE rtok = NULL, rimp = NULL;
    SID_AND_ATTRIBUTES wr = { world, 0 };
    CHECK(CreateRestrictedToken(tok, 0, 0, NULL, 0, NULL, 1, &wr, &rtok), "CreateRestrictedToken(world)");
    CHECK(DuplicateTokenEx(rtok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &rimp) && SetThreadToken(NULL, rimp), "impersonate restricted");
    HMODULE sh = LoadLibraryA("shell32.dll");
    IsUserAnAdmin_t pIsAdmin = sh ? (IsUserAnAdmin_t)(void *)GetProcAddress(sh, "IsUserAnAdmin") : NULL;
    BOOL mem = TRUE;
    CHECK(CheckTokenMembership(NULL, admins, &mem) && !mem, "NTS-5 CheckTokenMembership=%d", mem);
    CHECK(pIsAdmin && !pIsAdmin(), "NTS-5 IsUserAnAdmin=%d", pIsAdmin ? pIsAdmin() : -1);
    RevertToSelf();
    CloseHandle(rimp); CloseHandle(rtok);

    CloseHandle(maxlua); CloseHandle(ntlua); CloseHandle(lua); CloseHandle(tok);
}

static int child_ac_probe(void)
{
    HANDLE t = NULL;
    PSID pkg = NULL, cap = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-1440-1-2-3-4-5-6", &pkg), "child pkg sid");
    CHECK(ConvertStringSidToSidW(L"S-1-15-3-1", &cap), "child cap sid");
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t), "child OpenProcessToken");
    if (t) {
        CHECK(tok_dw(t, TokenIsAppContainer) == 1u, "ac child IsAppContainer=%lu", tok_dw(t, TokenIsAppContainer));
        CHECK(tok_il(t) == SECURITY_MANDATORY_LOW_RID, "ac child IL=%#lx", tok_il(t));
        CHECK(tok_dw(t, TokenElevation) == 0u, "ac child Elevation=%lu", tok_dw(t, TokenElevation));
        CHECK(tok_priv_count(t) == 0u, "ac child privs=%lu", tok_priv_count(t));
        BYTE buf[256]; DWORD n = 0;
        CHECK(GetTokenInformation(t, TokenAppContainerSid, buf, sizeof buf, &n) &&
              ((TOKEN_APPCONTAINER_INFORMATION *)buf)->TokenAppContainer &&
              EqualSid(((TOKEN_APPCONTAINER_INFORMATION *)buf)->TokenAppContainer, pkg), "ac child AppContainerSid");
        CHECK(GetTokenInformation(t, TokenCapabilities, buf, sizeof buf, &n) &&
              ((TOKEN_GROUPS *)buf)->GroupCount == 1 &&
              EqualSid(((TOKEN_GROUPS *)buf)->Groups[0].Sid, cap), "ac child Capabilities");
        CloseHandle(t);
    }
    CHECK(admin_mask() == 0, "ac child admin_mask=%#x", admin_mask());
    /* RUN30 KV #2: HKCU\Software opens for read, creating a new key there is denied (5) */
    HKEY k = NULL;
    LONG rc = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k);
    CHECK(rc == ERROR_SUCCESS, "ac child HKCU\\Software KEY_READ=%ld", rc);
    if (k) RegCloseKey(k);
    rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaAcBlocked1440", 0, NULL, REG_OPTION_VOLATILE, KEY_WRITE, NULL, &k, NULL);
    CHECK(rc == ERROR_ACCESS_DENIED, "ac child HKCU\\Software create=%ld want 5", rc);
    if (k) { RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaAcBlocked1440"); }

    GetAppContainerNamedObjectPath_t pPath = (GetAppContainerNamedObjectPath_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "GetAppContainerNamedObjectPath");
    WCHAR pbuf[256] = { 0 }; ULONG rlen = 0;
    CHECK(pPath && pPath(NULL, NULL, 256, pbuf, &rlen) &&
          !wcscmp(pbuf, L"AppContainerNamedObjects\\S-1-15-2-1440-1-2-3-4-5-6"), "ac child NamedObjectPath=%ls err=%lu", pbuf, GetLastError());

    /* Review #5 regression: CheckTokenCapability(NULL, ...) inside an AppContainer process checks held vs unheld cap */
    CheckTokenCapability_t pCheckCap = (CheckTokenCapability_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "CheckTokenCapability");
    PSID unheld = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-15-3-2", &unheld), "child unheld cap");
    BOOL has = FALSE;
    CHECK(pCheckCap && pCheckCap(NULL, cap, &has) && has == TRUE, "ac child CheckTokenCapability(NULL, held)=%d err=%lu", has, GetLastError());
    has = TRUE;
    CHECK(pCheckCap && pCheckCap(NULL, unheld, &has) && has == FALSE, "ac child CheckTokenCapability(NULL, unheld)=%d err=%lu", has, GetLastError());
    LocalFree(unheld);

    LocalFree(pkg); LocalFree(cap);
    return fails ? 1 : 0;
}

static BOOL check_sd_access(HANDLE imp, LPCWSTR sddl, DWORD desired, const GENERIC_MAPPING *gm)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) return -1;
    PRIVILEGE_SET ps; DWORD pslen = sizeof ps, granted = 0; BOOL ok = FALSE;
    DWORD d = desired;
    MapGenericMask(&d, (PGENERIC_MAPPING)gm);
    BOOL call = AccessCheck(sd, imp, d, (PGENERIC_MAPPING)gm, &ps, &pslen, &granted, &ok);
    LocalFree(sd);
    return call && ok;
}

static void test_lowbox(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    NtCreateLowBoxToken_t pLowBox = (NtCreateLowBoxToken_t)(void *)GetProcAddress(nt, "NtCreateLowBoxToken");
    NtCompareTokens_t pCmp = (NtCompareTokens_t)(void *)GetProcAddress(nt, "NtCompareTokens");
    NtQueryInformationToken_t pNtQIT = (NtQueryInformationToken_t)(void *)GetProcAddress(nt, "NtQueryInformationToken");
    CreateAppContainerToken_t pCreateAC = (CreateAppContainerToken_t)(void *)GetProcAddress(kb, "CreateAppContainerToken");
    GetAppContainerNamedObjectPath_t pPath = (GetAppContainerNamedObjectPath_t)(void *)GetProcAddress(kb, "GetAppContainerNamedObjectPath");
    CheckTokenCapability_t pCheckCap = (CheckTokenCapability_t)(void *)GetProcAddress(kb, "CheckTokenCapability");
    CheckTokenMembershipEx_t pCheckMemEx = (CheckTokenMembershipEx_t)(void *)GetProcAddress(kb, "CheckTokenMembershipEx");
    CHECK(pLowBox && pCmp && pNtQIT && pCreateAC && pPath && pCheckCap && pCheckMemEx, "missing exports");
    if (!pLowBox || !pCmp || !pNtQIT || !pCreateAC || !pPath || !pCheckCap || !pCheckMemEx) return;

    PSID pkg = NULL, pkg2 = NULL, cap = NULL, cap2 = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-1440-1-2-3-4-5-6", &pkg), "pkg");
    CHECK(ConvertStringSidToSidW(L"S-1-15-2-9999-1-2-3-4-5-6", &pkg2), "pkg2");
    CHECK(ConvertStringSidToSidW(L"S-1-15-3-1", &cap), "cap");
    CHECK(ConvertStringSidToSidW(L"S-1-15-3-2", &cap2), "cap2");

    HANDLE tok = NULL, lb = NULL, lb2 = NULL, ac = NULL, imp = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok), "OpenProcessToken");

    /* 1. TKB-2: NtCreateLowBoxToken preserves pkg_sid & capabilities in classes 29, 30, 31 */
    SID_AND_ATTRIBUTES cap_sa = { cap, SE_GROUP_ENABLED };
    NTSTATUS st = pLowBox(&lb, tok, TOKEN_ALL_ACCESS, NULL, pkg, 1, &cap_sa, 0, NULL);
    CHECK(st == 0 && lb, "NtCreateLowBoxToken st=%#lx", (unsigned long)st);
    CHECK(tok_dw(lb, TokenIsAppContainer) == 1u, "lb IsAppContainer=%lu", tok_dw(lb, TokenIsAppContainer));
    CHECK(tok_il(lb) == SECURITY_MANDATORY_LOW_RID && tok_dw(lb, TokenElevation) == 0u, "lb il=%#lx elev=%lu", tok_il(lb), tok_dw(lb, TokenElevation));
    BYTE buf[512]; DWORD n = 0;
    CHECK(GetTokenInformation(lb, TokenAppContainerSid, buf, sizeof buf, &n) &&
          ((TOKEN_APPCONTAINER_INFORMATION *)buf)->TokenAppContainer &&
          EqualSid(((TOKEN_APPCONTAINER_INFORMATION *)buf)->TokenAppContainer, pkg), "lb TokenAppContainerSid");
    CHECK(GetTokenInformation(lb, TokenCapabilities, buf, sizeof buf, &n) &&
          ((TOKEN_GROUPS *)buf)->GroupCount == 1 &&
          EqualSid(((TOKEN_GROUPS *)buf)->Groups[0].Sid, cap), "lb TokenCapabilities");
    WCHAR pbuf[256] = { 0 }; ULONG rlen = 0;
    CHECK(pPath(lb, NULL, 256, pbuf, &rlen) && !wcscmp(pbuf, L"AppContainerNamedObjects\\S-1-15-2-1440-1-2-3-4-5-6"),
          "GetAppContainerNamedObjectPath(lb)=%ls err=%lu", pbuf, GetLastError());

    /* NtCompareTokens distinguishes different AppContainer packages */
    CHECK(pLowBox(&lb2, tok, TOKEN_ALL_ACCESS, NULL, pkg2, 1, &cap_sa, 0, NULL) == 0 && lb2, "lb2");
    BOOLEAN eq = TRUE;
    CHECK(pCmp(lb, lb2, &eq) == 0 && !eq, "NtCompareTokens different pkg should be FALSE");
    CloseHandle(lb2);

    /* 2. NTS-7: CreateAppContainerToken produces a real LowBox AppContainer token (not a plain copy) */
    SEC_CAPS_ sc = { pkg, &cap_sa, 1, 0 };
    CHECK(pCreateAC(NULL, &sc, &ac) && ac, "CreateAppContainerToken err=%lu", GetLastError());
    CHECK(tok_dw(ac, TokenIsAppContainer) == 1u, "ac IsAppContainer=%lu", tok_dw(ac, TokenIsAppContainer));
    CHECK(tok_il(ac) == SECURITY_MANDATORY_LOW_RID, "ac IL=%#lx", tok_il(ac));
    CHECK(tok_dw(ac, TokenElevation) == 0u, "ac Elevation=%lu", tok_dw(ac, TokenElevation));
    CHECK(tok_priv_count(ac) == 0u, "ac privs=%lu", tok_priv_count(ac));
    CHECK(GetTokenInformation(ac, TokenAppContainerSid, buf, sizeof buf, &n) &&
          ((TOKEN_APPCONTAINER_INFORMATION *)buf)->TokenAppContainer &&
          EqualSid(((TOKEN_APPCONTAINER_INFORMATION *)buf)->TokenAppContainer, pkg), "ac TokenAppContainerSid");
    CHECK(GetTokenInformation(ac, TokenCapabilities, buf, sizeof buf, &n) &&
          ((TOKEN_GROUPS *)buf)->GroupCount == 1 &&
          EqualSid(((TOKEN_GROUPS *)buf)->Groups[0].Sid, cap), "ac TokenCapabilities");
    CHECK(pCmp(lb, ac, &eq) == 0 && eq, "NtCompareTokens(lb, ac) should be TRUE");

    /* Review #2 regression: NtQueryInformationToken(TokenCapabilities = 30) returns actual capabilities */
    {
        BYTE ntbuf[512]; ULONG ntrl = 0;
        NTSTATUS qst = pNtQIT(ac, 30 /* TokenCapabilities */, ntbuf, sizeof ntbuf, &ntrl);
        CHECK(qst == 0 && ((TOKEN_GROUPS *)ntbuf)->GroupCount == 1 &&
              EqualSid(((TOKEN_GROUPS *)ntbuf)->Groups[0].Sid, cap), "NtQueryInformationToken(30) st=%#lx cnt=%lu",
              (unsigned long)qst, qst == 0 ? ((TOKEN_GROUPS *)ntbuf)->GroupCount : 0u);
    }

    /* Review #3 regression: too-small non-NULL buffer for classes 30 & 31 must NOT be clobbered */
    {
        BYTE guard31[sizeof(void *)];
        BYTE guard30[sizeof(void *) + 8];
        memset(guard31, 0xA5, sizeof guard31);
        memset(guard30, 0xA5, sizeof guard30);
        DWORD rl = 0;
        SetLastError(0);
        CHECK(!GetTokenInformation(ac, TokenAppContainerSid, guard31, sizeof guard31, &rl) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && rl > sizeof guard31, "small buf class 31");
        int clobber31 = 0;
        for (size_t i = 0; i < sizeof guard31; i++) if (guard31[i] != 0xA5) clobber31 = 1;
        CHECK(!clobber31, "class 31 clobbered too-small buffer");

        rl = 0; SetLastError(0);
        CHECK(!GetTokenInformation(ac, TokenCapabilities, guard30, sizeof guard30, &rl) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && rl > sizeof guard30, "small buf class 30");
        int clobber30 = 0;
        for (size_t i = 0; i < sizeof guard30; i++) if (guard30[i] != 0xA5) clobber30 = 1;
        CHECK(!clobber30, "class 30 clobbered too-small buffer");
    }

    /* Child started with CreateAppContainerToken inherits full AppContainer identity & restrictions */
    CHECK(run_child_as(ac, "ac_child") == 0, "ac_child failed");

    /* 3. DELR3-3 + RUN30 KZ #3-6: AccessCheck & real objects with AppContainer token (no Low label!) */
    CHECK(DuplicateTokenEx(ac, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &imp), "dup ac imp");

    /* Review #5 regression: CheckTokenCapability & CheckTokenMembershipEx(CTMF_INCLUDE_APPCONTAINER) */
    {
        BOOL has = FALSE;
        CHECK(pCheckCap(imp, cap, &has) && has == TRUE, "CheckTokenCapability(imp, held)=%d err=%lu", has, GetLastError());
        has = TRUE;
        CHECK(pCheckCap(imp, cap2, &has) && has == FALSE, "CheckTokenCapability(imp, unheld)=%d err=%lu", has, GetLastError());
        has = FALSE;
        CHECK(pCheckMemEx(imp, cap, 1 /* CTMF_INCLUDE_APPCONTAINER */, &has) && has == TRUE, "CheckTokenMembershipEx(CTMF_INCLUDE_APPCONTAINER, held)=%d", has);
        has = TRUE;
        CHECK(pCheckMemEx(imp, cap, 0, &has) && has == FALSE, "CheckTokenMembershipEx(0, held)=%d", has);
        has = FALSE;
        CHECK(pCheckMemEx(imp, pkg, 1 /* CTMF_INCLUDE_APPCONTAINER */, &has) && has == TRUE, "CheckTokenMembershipEx(CTMF_INCLUDE_APPCONTAINER, pkg)=%d", has);
    }

    /* Review #4 regression: unlabeled Job object (GenericAll=0x1F003F) denies write bits to AppContainer (RUN30 KZ #6) */
    {
        static const GENERIC_MAPPING job_map = { 0x00020004, 0x0002000B, 0x00120000, 0x001F003F };
        PSECURITY_DESCRIPTOR jsd = NULL;
        CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                  L"O:WDG:WDD:P(A;;0x1f003f;;;WD)(A;;0x1f003f;;;S-1-15-2-1440-1-2-3-4-5-6)", SDDL_REVISION_1, &jsd, NULL), "job sd");
        PRIVILEGE_SET ps; DWORD pslen = sizeof ps, granted = 0; BOOL ok = TRUE;
        CHECK(AccessCheck(jsd, imp, 0x0002u /* JOB_OBJECT_SET_ATTRIBUTES */, (PGENERIC_MAPPING)&job_map, &ps, &pslen, &granted, &ok) && !ok,
              "unlabeled Job SET_ATTRIBUTES must be denied");
        ok = TRUE; pslen = sizeof ps;
        CHECK(AccessCheck(jsd, imp, 0x0001u /* JOB_OBJECT_ASSIGN_PROCESS */, (PGENERIC_MAPPING)&job_map, &ps, &pslen, &granted, &ok) && !ok,
              "unlabeled Job ASSIGN_PROCESS must be denied");
        ok = FALSE; pslen = sizeof ps;
        CHECK(AccessCheck(jsd, imp, 0x0004u /* JOB_OBJECT_QUERY */, (PGENERIC_MAPPING)&job_map, &ps, &pslen, &granted, &ok) && ok,
              "unlabeled Job QUERY must be allowed");
        ok = FALSE; pslen = sizeof ps; granted = 0;
        CHECK(AccessCheck(jsd, imp, MAXIMUM_ALLOWED, (PGENERIC_MAPPING)&job_map, &ps, &pslen, &granted, &ok) &&
              ok && (granted & 0x000Bu) == 0 && (granted & 0x00120004u) == 0x00120004u,
              "unlabeled Job MAXIMUM_ALLOWED granted=%#lx", granted);
        LocalFree(jsd);
    }
    static const GENERIC_MAPPING ev_map = { 0x00020001, 0x00020002, 0x00120000, 0x001F0003 };
    CHECK(!check_sd_access(imp, L"O:WDG:WDD:P(A;;0x1f0003;;;WD)", EVENT_ALL_ACCESS, &ev_map), "Everyone-only must be denied");
    CHECK(check_sd_access(imp, L"O:WDG:WDD:P(A;;0x1f0003;;;WD)(A;;0x1f0003;;;S-1-15-2-1440-1-2-3-4-5-6)", EVENT_ALL_ACCESS, &ev_map), "Everyone+pkg must be allowed without Low label");
    CHECK(check_sd_access(imp, L"O:WDG:WDD:P(A;;0x1f0003;;;WD)(A;;0x1f0003;;;AC)", EVENT_ALL_ACCESS, &ev_map), "Everyone+AC must be allowed without Low label");
    CHECK(check_sd_access(imp, L"O:WDG:WDD:P(A;;0x1f0003;;;WD)(A;;0x1f0003;;;S-1-15-3-1)", EVENT_ALL_ACCESS, &ev_map), "Everyone+cap must be allowed without Low label");
    CHECK(!check_sd_access(imp, L"O:WDG:WDD:P(A;;0x1f0003;;;WD)(A;;0x1f0003;;;S-1-15-2-9999-1-2-3-4-5-6)", EVENT_ALL_ACCESS, &ev_map), "Everyone+other_pkg must be denied");
    CHECK(!check_sd_access(imp, L"O:WDG:WDD:P(A;;0x1f0003;;;S-1-15-2-1440-1-2-3-4-5-6)", EVENT_MODIFY_STATE, &ev_map), "pkg-only without Everyone must be denied");
    CHECK(check_sd_access(imp, L"O:WDG:WDD:P(D;;0x1f0003;;;S-1-15-2-1440-1-2-3-4-5-6)(A;;0x1f0003;;;WD)(A;;0x1f0003;;;AC)", EVENT_ALL_ACCESS, &ev_map), "KZ #5 deny-pkg + allow-AC must be allowed");
    CHECK(!check_sd_access(imp, L"O:WDG:WDD:P(A;;0x1f0003;;;WD)(A;;0x1f0003;;;S-1-15-2-1440-1-2-3-4-5-6)S:(ML;;NRNWNX;;;HI)", EVENT_ALL_ACCESS, &ev_map), "KZ #6 High label must deny");
    CHECK(check_sd_access(imp, L"O:WDG:WDD:P(A;;0x1f0003;;;WD)(A;;0x1f0003;;;S-1-15-2-1440-1-2-3-4-5-6)S:(ML;;NW;;;ME)", EVENT_ALL_ACCESS, &ev_map), "KZ #6 Medium label must allow");
    /* NULL DACL must be denied for AppContainer (KZ #3) */
    {
        SECURITY_DESCRIPTOR sd_null;
        InitializeSecurityDescriptor(&sd_null, SECURITY_DESCRIPTOR_REVISION);
        BYTE world[SECURITY_MAX_SID_SIZE]; DWORD wsz = sizeof world;
        CreateWellKnownSid(WinWorldSid, NULL, world, &wsz);
        SetSecurityDescriptorOwner(&sd_null, world, FALSE);
        SetSecurityDescriptorGroup(&sd_null, world, FALSE);
        SetSecurityDescriptorDacl(&sd_null, TRUE, NULL, FALSE);
        PRIVILEGE_SET ps; DWORD pslen = sizeof ps, granted = 0; BOOL ok = TRUE;
        CHECK(AccessCheck(&sd_null, imp, EVENT_MODIFY_STATE, (PGENERIC_MAPPING)&ev_map, &ps, &pslen, &granted, &ok) && !ok, "KZ #3 NULL DACL must deny AppContainer");
    }

    /* Real named events & registry keys under impersonation (no Low label!) */
    WCHAR ev_ok_name[64], ev_no_name[64];
    swprintf(ev_ok_name, 64, L"Local\\TitaniaAcOk_%lu", (unsigned long)GetCurrentProcessId());
    swprintf(ev_no_name, 64, L"Local\\TitaniaAcNo_%lu", (unsigned long)GetCurrentProcessId());
    PSECURITY_DESCRIPTOR sd_ok = NULL, sd_no = NULL, sd_k_ok = NULL, sd_k_no = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;WD)(A;;GA;;;S-1-15-2-1440-1-2-3-4-5-6)", SDDL_REVISION_1, &sd_ok, NULL), "sd_ok");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;WD)", SDDL_REVISION_1, &sd_no, NULL), "sd_no");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;CI;KA;;;WD)(A;CI;KA;;;S-1-15-2-1440-1-2-3-4-5-6)", SDDL_REVISION_1, &sd_k_ok, NULL), "sd_k_ok");
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;CI;KA;;;WD)", SDDL_REVISION_1, &sd_k_no, NULL), "sd_k_no");
    SECURITY_ATTRIBUTES sa_ok = { sizeof sa_ok, sd_ok, FALSE };
    SECURITY_ATTRIBUTES sa_no = { sizeof sa_no, sd_no, FALSE };
    SECURITY_ATTRIBUTES sa_k_ok = { sizeof sa_k_ok, sd_k_ok, FALSE };
    SECURITY_ATTRIBUTES sa_k_no = { sizeof sa_k_no, sd_k_no, FALSE };
    HANDLE e1 = CreateEventW(&sa_ok, FALSE, FALSE, ev_ok_name);
    HANDLE e2 = CreateEventW(&sa_no, FALSE, FALSE, ev_no_name);
    HKEY k1 = NULL, k2 = NULL;
    CHECK(e1 && e2, "CreateEvent");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaAcKeyOk_1440", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, &sa_k_ok, &k1, NULL) == 0, "create k1");
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaAcKeyNo_1440", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, &sa_k_no, &k2, NULL) == 0, "create k2");

    CHECK(SetThreadToken(NULL, imp), "SetThreadToken imp");
    HANDLE eo1 = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_ok_name);
    CHECK(eo1 != NULL, "DELR3-3/TKR-2 OpenEvent(pkg) failed: %lu", GetLastError());
    if (eo1) CloseHandle(eo1);
    SetLastError(0);
    HANDLE eo2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_no_name);
    CHECK(!eo2 && GetLastError() == ERROR_ACCESS_DENIED, "OpenEvent(Everyone-only) h=%p err=%lu", eo2, GetLastError());
    if (eo2) CloseHandle(eo2);

    HKEY ks1 = NULL, ks2 = NULL;
    LONG r1 = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaAcKeyOk_1440\\sub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &ks1, NULL);
    CHECK(r1 == ERROR_SUCCESS, "DELR3-3/TKR-2 RegCreateKey(pkg) failed: %ld", r1);
    if (ks1) RegCloseKey(ks1);
    LONG r2 = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaAcKeyNo_1440\\sub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &ks2, NULL);
    CHECK(r2 == ERROR_ACCESS_DENIED, "RegCreateKey(Everyone-only) rc=%ld want 5", r2);
    if (ks2) RegCloseKey(ks2);
    RevertToSelf();

    if (k1) { RegDeleteKeyW(k1, L"sub"); RegCloseKey(k1); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaAcKeyOk_1440"); }
    if (k2) { RegDeleteKeyW(k2, L"sub"); RegCloseKey(k2); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaAcKeyNo_1440"); }
    if (e1) CloseHandle(e1);
    if (e2) CloseHandle(e2);
    LocalFree(sd_ok); LocalFree(sd_no); LocalFree(sd_k_ok); LocalFree(sd_k_no);
    CloseHandle(imp); CloseHandle(ac); CloseHandle(lb); CloseHandle(tok);
    LocalFree(pkg); LocalFree(pkg2); LocalFree(cap); LocalFree(cap2);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameA(NULL, g_self, MAX_PATH);
    GetModuleFileNameW(NULL, g_selfw, MAX_PATH);
    if (argc > 1 && !strcmp(argv[1], "state")) return child_state();
    if (argc > 2 && !strcmp(argv[1], "lua_child")) return child_lua_probe(atoi(argv[2]));
    if (argc > 1 && !strcmp(argv[1], "ac_child")) return child_ac_probe();

    if (argc < 2 || !strcmp(argv[1], "lua")) test_lua();
    if (argc < 2 || !strcmp(argv[1], "lowbox")) test_lowbox();

    if (fails) { printf("TEST_TOKENS_LUA_1440 FAILED (%d)\n", fails); return 1; }
    puts("TEST_TOKENS_LUA_1440 OK");
    return 0;
}
