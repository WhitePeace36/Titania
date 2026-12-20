/* Wave 893: advapi32 Wine conformance (Win11 10.0.26100) + Matrix OK->EXC zero-kill regressions */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL line %d: " #cond " -- ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_INFO_;

typedef LONG (WINAPI *nt_query_obj_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
static nt_query_obj_t pNtQueryObject;

static DWORD obj_access(HANDLE h)
{
    OBJ_BASIC_INFO_ bi;
    memset(&bi, 0, sizeof(bi));
    if (!pNtQueryObject || pNtQueryObject(h, 0, &bi, sizeof(bi), NULL) != 0) return 0xdeadbeefu;
    return bi.GrantedAccess;
}

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    return m ? (void *)GetProcAddress(m, fn) : NULL;
}

static void test_reg_query_value_size(void)
{
    HKEY hk = NULL;
    LONG r = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaWave893Test", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(r == ERROR_SUCCESS && hk, "RegCreateKeyExA=%ld", r);
    if (!hk) return;

    r = RegSetValueA(hk, NULL, REG_SZ, "data", 4);
    CHECK(r == ERROR_SUCCESS, "RegSetValueA=%ld", r);

    char bufA[16] = { 0 };
    LONG sz = 1;
    r = RegQueryValueA(hk, NULL, bufA, &sz);
    CHECK(r == ERROR_MORE_DATA && sz == 5 && bufA[0] == 0, "RegQueryValueA small r=%ld sz=%ld", r, sz);

    WCHAR bufW[16] = { 0 };
    sz = 0;
    r = RegQueryValueW(hk, NULL, bufW, &sz);
    CHECK(r == ERROR_MORE_DATA && sz == 10, "RegQueryValueW zero r=%ld sz=%ld", r, sz);

    sz = 8;
    r = RegQueryValueW(hk, NULL, bufW, &sz);
    CHECK(r == ERROR_MORE_DATA && sz == 10, "RegQueryValueW small r=%ld sz=%ld", r, sz);

    sz = sizeof(bufW);
    r = RegQueryValueW(hk, NULL, bufW, &sz);
    CHECK(r == ERROR_SUCCESS && sz == 10 && lstrcmpW(bufW, L"data") == 0, "RegQueryValueW ok r=%ld sz=%ld", r, sz);

    RegCloseKey(hk);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\TitaniaWave893Test");
}

static void test_security_conformance(void)
{
    /* 1. MakeSelfRelativeSD preserves caller *len on success */
    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    DWORD need = 0;
    CHECK(!MakeSelfRelativeSD(&abs_sd, NULL, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && need >= 20, "MakeRel probe need=%lu", need);
    DWORD oversized = need + 16;
    BYTE rel_buf[128];
    CHECK(MakeSelfRelativeSD(&abs_sd, rel_buf, &oversized) && oversized == need + 16, "MakeRel oversized got=%lu want=%lu", oversized, need + 16);

    /* 2. SetEntriesInAclW REVOKE_ACCESS preserves kept explicit ACE order */
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY w_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID users_sid = NULL, world_sid = NULL, admin_sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0,0,0,0,0,0, &users_sid), "users sid");
    CHECK(AllocateAndInitializeSid(&w_auth, 1, SECURITY_WORLD_RID, 0,0,0,0,0,0,0, &world_sid), "world sid");
    CHECK(AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0,0,0,0,0,0, &admin_sid), "admin sid");
    BYTE acl_buf[256];
    PACL old_acl = (PACL)acl_buf;
    CHECK(InitializeAcl(old_acl, sizeof(acl_buf), ACL_REVISION), "InitAcl");
    CHECK(AddAccessAllowedAce(old_acl, ACL_REVISION, KEY_READ, users_sid), "add allow users");
    CHECK(AddAccessAllowedAce(old_acl, ACL_REVISION, KEY_READ, world_sid), "add allow world");
    CHECK(AddAccessDeniedAce(old_acl, ACL_REVISION, KEY_WRITE, world_sid), "add deny world");
    EXPLICIT_ACCESS_W ea;
    memset(&ea, 0, sizeof(ea));
    ea.grfAccessMode = REVOKE_ACCESS;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.ptstrName = (LPWCH)world_sid;
    PACL new_acl = NULL;
    DWORD err = SetEntriesInAclW(1, &ea, old_acl, &new_acl);
    CHECK(err == ERROR_SUCCESS && new_acl, "SetEntriesInAclW revoke=%lu", err);
    if (new_acl) {
        ULONG cnt = 0;
        PEXPLICIT_ACCESS_W entries = NULL;
        err = GetExplicitEntriesFromAclW(new_acl, &cnt, &entries);
        CHECK(err == ERROR_SUCCESS && cnt == 2, "GetExplicitEntries cnt=%lu err=%lu", cnt, err);
        if (cnt == 2 && entries) {
            CHECK(entries[0].grfAccessMode == GRANT_ACCESS && EqualSid(entries[0].Trustee.ptstrName, users_sid), "entry[0] grant users");
            CHECK(entries[1].grfAccessMode == DENY_ACCESS && EqualSid(entries[1].Trustee.ptstrName, world_sid), "entry[1] deny world");
        }
        LocalFree(entries);
        LocalFree(new_acl);
    }

    /* 3. LookupAccountNameA rejects bogus domain prefixes */
    BYTE sid_out[68]; char dom_out[64]; SID_NAME_USE use = 0;
    DWORD sl = sizeof(sid_out), dl = sizeof(dom_out);
    CHECK(LookupAccountNameA(NULL, "NT AUTHORITY\\Network Service", sid_out, &sl, dom_out, &dl, &use), "valid NT AUTHORITY\\Network Service");
    sl = sizeof(sid_out); dl = sizeof(dom_out);
    CHECK(!LookupAccountNameA(NULL, "Dummy\\Network Service", sid_out, &sl, dom_out, &dl, &use) && GetLastError() == ERROR_NONE_MAPPED, "reject Dummy\\Network Service");
    sl = sizeof(sid_out); dl = sizeof(dom_out);
    CHECK(!LookupAccountNameA(NULL, "ntauthority\\Network Service", sid_out, &sl, dom_out, &dl, &use) && GetLastError() == ERROR_NONE_MAPPED, "reject ntauthority\\Network Service");

    /* 4. MACHINE\Software group SID is NT AUTHORITY\SYSTEM (S-1-5-18) on Win11 10.0.26100 */
    PSECURITY_DESCRIPTOR reg_sd = NULL;
    err = GetNamedSecurityInfoA("MACHINE\\Software", SE_REGISTRY_KEY, GROUP_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &reg_sd);
    CHECK(err == ERROR_SUCCESS && reg_sd, "GetNamedSecurityInfo MACHINE\\Software=%lu", err);
    if (reg_sd) {
        PSID grp = NULL; BOOL def = FALSE;
        CHECK(GetSecurityDescriptorGroup(reg_sd, &grp, &def) && grp && IsWellKnownSid(grp, WinLocalSystemSid), "MACHINE\\Software group == SYSTEM");
        LocalFree(reg_sd);
    }

    /* 5. OpenEvent/OpenMutex with desiredAccess==0 fail with ERROR_ACCESS_DENIED on existing objects */
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, "TitaniaW893Ev");
    CHECK(ev != NULL, "CreateEventA");
    SetLastError(0xdeadbeef);
    HANDLE ev0 = OpenEventA(0, FALSE, "TitaniaW893Ev");
    CHECK(!ev0 && GetLastError() == ERROR_ACCESS_DENIED, "OpenEvent(0) gle=%lu", GetLastError());
    CloseHandle(ev);

    HANDLE mx = CreateMutexA(NULL, FALSE, "TitaniaW893Mx");
    CHECK(mx != NULL, "CreateMutexA");
    SetLastError(0xdeadbeef);
    HANDLE mx0 = OpenMutexA(0, FALSE, "TitaniaW893Mx");
    CHECK(!mx0 && GetLastError() == ERROR_ACCESS_DENIED, "OpenMutex(0) gle=%lu", GetLastError());
    CloseHandle(mx);

    /* 6. CreateEventExA MAXIMUM_ALLOWED|0x4 clips invalid specific bits to EVENT_ALL_ACCESS */
    HANDLE evx = CreateEventExA(NULL, NULL, 0, MAXIMUM_ALLOWED | 0x4);
    CHECK(evx != NULL && obj_access(evx) == EVENT_ALL_ACCESS, "CreateEventExA access=%#lx", obj_access(evx));
    if (evx) CloseHandle(evx);

    /* 6b. DuplicateHandle(MAXIMUM_ALLOWED) on restricted sync SD + ACCESS_SYSTEM_SECURITY open without privilege */
    {
        BYTE racl_buf[128];
        PACL racl = (PACL)racl_buf;
        SECURITY_DESCRIPTOR rsd;
        SECURITY_ATTRIBUTES rsa = { sizeof(rsa), &rsd, FALSE };
        CHECK(InitializeAcl(racl, sizeof(racl_buf), ACL_REVISION) &&
              AddAccessAllowedAce(racl, ACL_REVISION, SYNCHRONIZE, world_sid) &&
              InitializeSecurityDescriptor(&rsd, SECURITY_DESCRIPTOR_REVISION) &&
              SetSecurityDescriptorDacl(&rsd, TRUE, racl, FALSE), "build restricted event SD");
        HANDLE rev = CreateEventA(&rsa, TRUE, FALSE, "TitaniaW893RestrEv");
        CHECK(rev != NULL, "CreateEventA restricted");
        if (rev) {
            HANDLE ev_sync = OpenEventA(SYNCHRONIZE, FALSE, "TitaniaW893RestrEv");
            CHECK(ev_sync != NULL, "OpenEventA SYNCHRONIZE");
            if (ev_sync) {
                HANDLE ev_max = NULL;
                CHECK(DuplicateHandle(GetCurrentProcess(), ev_sync, GetCurrentProcess(), &ev_max, MAXIMUM_ALLOWED, FALSE, 0) &&
                      ev_max && obj_access(ev_max) == (SYNCHRONIZE | READ_CONTROL | WRITE_DAC),
                      "Dup(MAXIMUM_ALLOWED) restricted event acc=%#lx", ev_max ? obj_access(ev_max) : 0);
                if (ev_max) CloseHandle(ev_max);
                CloseHandle(ev_sync);
            }
            SetLastError(0xdeadbeef);
            HANDLE ev_sacl = OpenEventA(ACCESS_SYSTEM_SECURITY, FALSE, "TitaniaW893RestrEv");
            CHECK(!ev_sacl && GetLastError() == ERROR_PRIVILEGE_NOT_HELD, "OpenEvent(ACCESS_SYSTEM_SECURITY) gle=%lu", GetLastError());
            if (ev_sacl) CloseHandle(ev_sacl);
            CloseHandle(rev);
        }
    }

    /* 7. Named pipe WRITE_DAC/WRITE_OWNER, client DuplicateHandle mapping, and NPFS root \\.\pipe\ */
    HANDLE p1 = CreateNamedPipeA("\\\\.\\pipe\\TitaniaW893Pipe", PIPE_ACCESS_INBOUND | WRITE_DAC,
                                 PIPE_TYPE_BYTE | PIPE_NOWAIT, 1, 0, 0, 0, NULL);
    CHECK(p1 != INVALID_HANDLE_VALUE && obj_access(p1) == (FILE_GENERIC_READ | WRITE_DAC), "pipe WRITE_DAC acc=%#lx", obj_access(p1));
    if (p1 != INVALID_HANDLE_VALUE) CloseHandle(p1);

    HANDLE p2 = CreateNamedPipeA("\\\\.\\pipe\\TitaniaW893Pipe2", PIPE_ACCESS_DUPLEX,
                                 PIPE_TYPE_BYTE | PIPE_NOWAIT, 1, 0, 0, 0, NULL);
    HANDLE pc = CreateFileA("\\\\.\\pipe\\TitaniaW893Pipe2", FILE_ALL_ACCESS, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(pc != INVALID_HANDLE_VALUE, "pipe client open");
    if (pc != INVALID_HANDLE_VALUE) {
        HANDLE dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), pc, GetCurrentProcess(), &dup, GENERIC_READ, FALSE, 0) &&
              obj_access(dup) == FILE_GENERIC_READ, "pipe client dup GENERIC_READ acc=%#lx", dup ? obj_access(dup) : 0);
        if (dup) CloseHandle(dup);
        CloseHandle(pc);
    }
    if (p2 != INVALID_HANDLE_VALUE) CloseHandle(p2);

    HANDLE proot = CreateFileA("\\\\.\\pipe\\", FILE_ALL_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(proot != INVALID_HANDLE_VALUE && obj_access(proot) == FILE_ALL_ACCESS, "NPFS root open acc=%#lx", proot != INVALID_HANDLE_VALUE ? obj_access(proot) : 0);
    if (proot != INVALID_HANDLE_VALUE) CloseHandle(proot);

    /* 8. Section protection-specific granted access + DuplicateHandle GENERIC_ALL */
    HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL);
    CHECK(fm != NULL && obj_access(fm) == (STANDARD_RIGHTS_REQUIRED | SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_MAP_EXECUTE),
          "CreateFileMappingW ERW acc=%#lx", fm ? obj_access(fm) : 0);
    if (fm) {
        HANDLE fdup = NULL, fro = NULL, fesc = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), fm, GetCurrentProcess(), &fdup, GENERIC_ALL, FALSE, 0) &&
              obj_access(fdup) == SECTION_ALL_ACCESS, "section dup GENERIC_ALL acc=%#lx", fdup ? obj_access(fdup) : 0);
        if (fdup) CloseHandle(fdup);
        CHECK(DuplicateHandle(GetCurrentProcess(), fm, GetCurrentProcess(), &fro, SECTION_MAP_READ, FALSE, 0) && fro, "section dup RO");
        if (fro) {
            /* Win11 26100: unnamed section with default SD allows escalating to SECTION_EXTEND_SIZE via SD check */
            CHECK(DuplicateHandle(GetCurrentProcess(), fro, GetCurrentProcess(), &fesc, SECTION_EXTEND_SIZE, FALSE, 0) &&
                  fesc && obj_access(fesc) == SECTION_EXTEND_SIZE, "default-SD RO section dup SECTION_EXTEND_SIZE gle=%lu", GetLastError());
            if (fesc) CloseHandle(fesc);
            CloseHandle(fro);
        }
        CloseHandle(fm);
    }

    /* 9. Token label SetKernelObjectSecurity clears SE_SACL_AUTO_INHERITED */
    HANDLE tok = NULL, tok2 = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok), "OpenProcessToken");
    if (tok) {
        CHECK(DuplicateTokenEx(tok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &tok2), "DupTokenEx");
        if (tok2) {
            DWORD sz = 0;
            GetKernelObjectSecurity(tok2, LABEL_SECURITY_INFORMATION, NULL, 0, &sz);
            PSECURITY_DESCRIPTOR lsd = (PSECURITY_DESCRIPTOR)malloc(sz ? sz : 64);
            CHECK(GetKernelObjectSecurity(tok2, LABEL_SECURITY_INFORMATION, lsd, sz, &sz), "GetKOS label");
            CHECK(SetKernelObjectSecurity(tok2, LABEL_SECURITY_INFORMATION, lsd), "SetKOS label");
            CHECK(GetKernelObjectSecurity(tok2, LABEL_SECURITY_INFORMATION, lsd, sz, &sz), "GetKOS label after set");
            SECURITY_DESCRIPTOR_CONTROL ctl = 0; DWORD rev = 0;
            CHECK(GetSecurityDescriptorControl(lsd, &ctl, &rev) && ctl == (SE_SELF_RELATIVE | SE_SACL_PRESENT),
                  "token label ctl after SetKOS=%#x", ctl);
            free(lsd);
            CloseHandle(tok2);
        }
        CloseHandle(tok);
    }

    /* 10. CreateProcessA("winver.exe", CREATE_SUSPENDED) + PROCESS_VM_OPERATION|PROCESS_VM_WRITE implies QUERY_LIMITED */
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    char cmd[] = "winver.exe";
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi), "CreateProcess winver gle=%lu", GetLastError());
    if (pi.hProcess) {
        HANDLE pdup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &pdup, PROCESS_VM_OPERATION | PROCESS_VM_WRITE, FALSE, 0) &&
              obj_access(pdup) == (PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_LIMITED_INFORMATION),
              "proc dup VM_OP|VM_WR acc=%#lx", pdup ? obj_access(pdup) : 0);
        if (pdup) CloseHandle(pdup);
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* 11. CREATE_ALWAYS with FILE_ATTRIBUTE_READONLY on existing file sets READONLY */
    char tmpdir[MAX_PATH], tmpf[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "w89", 0, tmpf);
    HANDLE fh = CreateFileA(tmpf, FILE_READ_DATA, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_READONLY, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE, "CreateFileA CREATE_ALWAYS RO");
    if (fh != INVALID_HANDLE_VALUE) CloseHandle(fh);
    DWORD attr = GetFileAttributesA(tmpf);
    CHECK((attr & FILE_ATTRIBUTE_READONLY) != 0, "attr=%#lx missing READONLY", attr);
    SetFileAttributesA(tmpf, FILE_ATTRIBUTE_NORMAL);
    DeleteFileA(tmpf);

    FreeSid(users_sid);
    FreeSid(world_sid);
    FreeSid(admin_sid);
}

static void test_matrix_no_exc(void)
{
    /* Reserve and free a page to get a guaranteed unmapped pointer */
    void *unmapped = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(unmapped != NULL, "VirtualAlloc unmapped");
    if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);
    void *bad = unmapped ? unmapped : (void *)(uintptr_t)0x00dead00u;

    /* 1-2. AddAce / DeleteAce */
    CHECK(!AddAce((PACL)bad, ACL_REVISION, 0, bad, 16) && GetLastError() == ERROR_INVALID_PARAMETER, "AddAce unmapped");
    CHECK(!DeleteAce((PACL)bad, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "DeleteAce unmapped");

    /* 3-4. ConvertSidToStringSidA/W */
    LPSTR sa = NULL; LPWSTR sw = NULL;
    CHECK(!ConvertSidToStringSidA((PSID)bad, &sa) && GetLastError() == ERROR_INVALID_SID, "ConvertSidToStringSidA unmapped");
    CHECK(!ConvertSidToStringSidW((PSID)bad, &sw) && GetLastError() == ERROR_INVALID_SID, "ConvertSidToStringSidW unmapped");

    /* 5. ConvertStringSecurityDescriptorToSecurityDescriptorW */
    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW((LPCWSTR)bad, 99, &sd, NULL) && GetLastError() == ERROR_UNKNOWN_REVISION, "CSSD rev first");
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorW((LPCWSTR)bad, SDDL_REVISION_1, &sd, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CSSD unmapped");

    /* 6-8. CreatePrivateObjectSecurity* */
    GENERIC_MAPPING gm = { 1, 2, 4, 7 };
    CHECK(!CreatePrivateObjectSecurity((PSECURITY_DESCRIPTOR)bad, (PSECURITY_DESCRIPTOR)bad, (PSECURITY_DESCRIPTOR *)bad, FALSE, (HANDLE)bad, &gm), "CreatePOS unmapped");
    CHECK(!CreatePrivateObjectSecurityEx((PSECURITY_DESCRIPTOR)bad, (PSECURITY_DESCRIPTOR)bad, (PSECURITY_DESCRIPTOR *)bad, NULL, FALSE, 0, (HANDLE)bad, &gm), "CreatePOSEx unmapped");
    CHECK(!CreatePrivateObjectSecurityWithMultipleInheritance((PSECURITY_DESCRIPTOR)bad, (PSECURITY_DESCRIPTOR)bad, (PSECURITY_DESCRIPTOR *)bad, NULL, 0, FALSE, 0, (HANDLE)bad, &gm), "CreatePOSMI unmapped");

    /* 9. CredGetSessionTypes */
    typedef BOOL (WINAPI *cred_st_t)(DWORD, DWORD *);
    cred_st_t pCredSt = (cred_st_t)gpa("advapi32.dll", "CredGetSessionTypes");
    if (pCredSt) {
        DWORD tmp[8];
        CHECK(!pCredSt(0xFFFFFFFFu, tmp) && GetLastError() == 1783u, "CredGetSessionTypes bad_flags gle=%lu", GetLastError());
        CHECK(!pCredSt(7, (DWORD *)bad), "CredGetSessionTypes unmapped");
    }

    /* 10-11. EnumServicesStatusExA/W */
    DWORD need = 0, cnt = 0;
    CHECK(!EnumServicesStatusExA((SC_HANDLE)bad, 99, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &cnt, NULL, (LPCSTR)bad) && GetLastError() == ERROR_INVALID_LEVEL, "EnumSvcExA bad level");
    CHECK(!EnumServicesStatusExW((SC_HANDLE)bad, 99, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &cnt, NULL, (LPCWSTR)bad) && GetLastError() == ERROR_INVALID_LEVEL, "EnumSvcExW bad level");

    /* 12. EventEnabled */
    typedef BOOLEAN (WINAPI *ev_en_t)(ULONGLONG, const void *);
    ev_en_t pEvEn = (ev_en_t)gpa("advapi32.dll", "EventEnabled");
    if (pEvEn) {
        CHECK(!pEvEn(1, bad), "EventEnabled unmapped");
    }

    /* 13-14. GetCurrentHwProfileA/W */
    CHECK(!GetCurrentHwProfileA((LPHW_PROFILE_INFOA)bad) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrentHwProfileA unmapped");
    CHECK(!GetCurrentHwProfileW((LPHW_PROFILE_INFOW)bad) && GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrentHwProfileW unmapped");

    /* 15. GetPrivateObjectSecurity */
    CHECK(!GetPrivateObjectSecurity((PSECURITY_DESCRIPTOR)bad, DACL_SECURITY_INFORMATION, (PSECURITY_DESCRIPTOR)bad, 64, (PDWORD)bad), "GetPOS unmapped");

    /* 16. GetWindowsAccountDomainSid */
    DWORD dsz = 64; BYTE dbuf[64];
    CHECK(!GetWindowsAccountDomainSid((PSID)bad, dbuf, &dsz) && GetLastError() == ERROR_INVALID_SID, "GetWindowsAccountDomainSid unmapped");

    /* 17. IsTextUnicode */
    char small_buf[16] = "hello";
    INT tu_flags = 0xFFFF;
    CHECK(!IsTextUnicode(small_buf, 0x7FFFFFFF, &tu_flags), "IsTextUnicode huge len");
    CHECK(!IsTextUnicode(bad, 16, &tu_flags), "IsTextUnicode unmapped buf");

    /* 18-20. IsValidSecurityDescriptor / IsValidSid / IsWellKnownSid */
    CHECK(!IsValidSecurityDescriptor((PSECURITY_DESCRIPTOR)bad) && GetLastError() == ERROR_INVALID_SECURITY_DESCR, "IsValidSD unmapped");
    CHECK(!IsValidSid((PSID)bad) && GetLastError() == ERROR_INVALID_SID, "IsValidSid unmapped");
    CHECK(!IsWellKnownSid((PSID)bad, WinWorldSid), "IsWellKnownSid unmapped");

    /* 21. OpenThreadToken */
    CHECK(!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, (PHANDLE)bad) && GetLastError() == ERROR_NOACCESS, "OpenThreadToken unmapped out");

    /* 22-23. RegisterServiceCtrlHandler(Ex)W */
    CHECK(!RegisterServiceCtrlHandlerW((LPCWSTR)bad, NULL), "RegisterServiceCtrlHandlerW unmapped");
    CHECK(!RegisterServiceCtrlHandlerExW((LPCWSTR)bad, NULL, NULL), "RegisterServiceCtrlHandlerExW unmapped");

    /* 24. SetNamedSecurityInfoW */
    CHECK(SetNamedSecurityInfoW((LPWSTR)bad, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, (PACL)bad, NULL) == ERROR_INVALID_PARAMETER, "SetNamedSecurityInfoW unmapped");

    /* 25-27. WmiMofEnumerateResourcesA/W, WmiOpenBlock */
    typedef ULONG (WINAPI *wmi_mof_t)(HANDLE, ULONG *, void **);
    typedef ULONG (WINAPI *wmi_open_t)(GUID *, ULONG, HANDLE *);
    wmi_mof_t pMofA = (wmi_mof_t)gpa("advapi32.dll", "WmiMofEnumerateResourcesA");
    wmi_mof_t pMofW = (wmi_mof_t)gpa("advapi32.dll", "WmiMofEnumerateResourcesW");
    wmi_open_t pWmiOpen = (wmi_open_t)gpa("advapi32.dll", "WmiOpenBlock");
    if (pMofA) CHECK(pMofA(NULL, (ULONG *)bad, (void **)bad) == ERROR_INVALID_PARAMETER, "WmiMofA unmapped");
    if (pMofW) CHECK(pMofW(NULL, (ULONG *)bad, (void **)bad) == ERROR_INVALID_PARAMETER, "WmiMofW unmapped");
    if (pWmiOpen) CHECK(pWmiOpen((GUID *)bad, 0, (HANDLE *)bad) == ERROR_INVALID_PARAMETER, "WmiOpenBlock unmapped");
}

int main(void)
{
    pNtQueryObject = (nt_query_obj_t)gpa("ntdll.dll", "NtQueryObject");
    test_reg_query_value_size();
    test_security_conformance();
    test_matrix_no_exc();
    printf("wave_893: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_893 OK\n");
    return g_fail ? 1 : 0;
}
