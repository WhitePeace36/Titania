/*
 * Hunt-11 Wave 1A regression test:
 *   H11S-1: tt_sa_check / tt_sa_copy::check unprobed SECURITY_ATTRIBUTES & double-read TOCTOU
 *   H11S-2: DuplicateTokenEx / SetThreadToken / LookupPrivilege* probes & *out TOCTOU
 *   H11S-3: Token SD and OBJ_INHERIT attached BEFORE handle publication
 *   H11S-5: AddConditionalAce (writable + AclRevision=4 + cnd/rlen probes),
 *           RtlNewSecurityObjectEx / DestroyPrivateObjectSecurity / RtlDeleteSecurityObject,
 *           GetSecurityInfo/GetNamedSecurityInfo return_sd & path probes,
 *           Set/GetFileSecurity, DecryptFile, FileEncryptionStatus probes
 *   H11S-9: Off-lock guest writes in NtCompareTokens and GetTokenInformation
 *   H11S-12: SetPrivateObjectSecurityEx enforces LABEL_SECURITY_INFORMATION (0x10)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

typedef struct {
    DWORD Length;
    SECURITY_IMPERSONATION_LEVEL ImpersonationLevel;
    SECURITY_CONTEXT_TRACKING_MODE ContextTrackingMode;
    BOOLEAN EffectiveOnly;
} TT_SQOS;

typedef BOOL (WINAPI *pAddConditionalAce)(PACL, DWORD, DWORD, UCHAR, DWORD, PSID, LPWSTR, PDWORD);
typedef NTSTATUS (WINAPI *pNtDuplicateToken)(HANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, BOOLEAN, TOKEN_TYPE, PHANDLE);
typedef NTSTATUS (WINAPI *pNtCreateLowBoxToken)(PHANDLE, HANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *, PSID, ULONG, PSID_AND_ATTRIBUTES, ULONG, PHANDLE);
typedef NTSTATUS (WINAPI *pNtCompareTokens)(HANDLE, HANDLE, PBOOLEAN);
typedef NTSTATUS (WINAPI *pRtlNewSecurityObjectEx)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, GUID *, BOOLEAN, ULONG, HANDLE, PGENERIC_MAPPING);
typedef NTSTATUS (WINAPI *pRtlDeleteSecurityObject)(PSECURITY_DESCRIPTOR *);
typedef BOOL (WINAPI *pDecryptFileW)(LPCWSTR, DWORD);
typedef BOOL (WINAPI *pDecryptFileA)(LPCSTR, DWORD);
typedef BOOL (WINAPI *pFileEncryptionStatusW)(LPCWSTR, LPDWORD);
typedef BOOL (WINAPI *pFileEncryptionStatusA)(LPCSTR, LPDWORD);

static BYTE *g_na = NULL; /* 2-page region: [0..4095] RW, [4096..8191] PAGE_NOACCESS */
static BYTE *g_ro = NULL; /* 1-page PAGE_READONLY */

static void setup_guard_pages(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL, "VirtualAlloc g_na");
    DWORD old = 0;
    CHECK(VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old), "VirtualProtect NOACCESS");
    g_na = p + 4096;

    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_ro != NULL, "VirtualAlloc g_ro");
    memset(g_ro, 0, 4096);
    CHECK(VirtualProtect(g_ro, 4096, PAGE_READONLY, &old), "VirtualProtect READONLY");
}

/* ---- H11S-12: SetPrivateObjectSecurityEx LABEL_SECURITY_INFORMATION ---- */
static void test_h11s12(void)
{
    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken %lu", GetLastError());
    GENERIC_MAPPING gm = { 0x1, 0x2, 0x4, 0xF };
    PSECURITY_DESCRIPTOR priv_sd = NULL;
    CHECK(CreatePrivateObjectSecurity(NULL, NULL, &priv_sd, FALSE, ptok, &gm),
          "CreatePrivateObjectSecurity %lu", GetLastError());

    PSECURITY_DESCRIPTOR mod_sys = NULL, mod_med = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("S:(ML;;NW;;;SI)", SDDL_REVISION_1, &mod_sys, NULL),
          "SDDL SI %lu", GetLastError());
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("S:(ML;;NW;;;ME)", SDDL_REVISION_1, &mod_med, NULL),
          "SDDL ME %lu", GetLastError());

    /* Setting SYSTEM mandatory label via LABEL_SECURITY_INFORMATION without SeRelabelPrivilege must fail */
    SetLastError(0);
    BOOL r = SetPrivateObjectSecurityEx(LABEL_SECURITY_INFORMATION, mod_sys, &priv_sd, 0, &gm, ptok);
    CHECK(!r && GetLastError() == ERROR_PRIVILEGE_NOT_HELD,
          "H11S-12 SetPrivateObjectSecurityEx(LABEL, SI) expected fail 1314, got r=%d err=%lu", r, GetLastError());

    /* Setting Medium mandatory label must still succeed */
    r = SetPrivateObjectSecurityEx(LABEL_SECURITY_INFORMATION, mod_med, &priv_sd, 0, &gm, ptok);
    CHECK(r, "H11S-12 SetPrivateObjectSecurityEx(LABEL, ME) failed err=%lu", GetLastError());

    LocalFree(mod_sys);
    LocalFree(mod_med);
    DestroyPrivateObjectSecurity(&priv_sd);
    CloseHandle(ptok);
}

/* ---- H11S-5 (non-crashing AclRevision=4 part) + probing ---- */
static void test_h11s5(HMODULE adv, HMODULE nt)
{
    pAddConditionalAce fn_cond = (pAddConditionalAce)GetProcAddress(adv, "AddConditionalAce");
    pRtlNewSecurityObjectEx fn_rtl_new = (pRtlNewSecurityObjectEx)GetProcAddress(nt, "RtlNewSecurityObjectEx");
    pRtlDeleteSecurityObject fn_rtl_del = (pRtlDeleteSecurityObject)GetProcAddress(nt, "RtlDeleteSecurityObject");
    pDecryptFileW fn_dec_w = (pDecryptFileW)GetProcAddress(adv, "DecryptFileW");
    pDecryptFileA fn_dec_a = (pDecryptFileA)GetProcAddress(adv, "DecryptFileA");
    pFileEncryptionStatusW fn_fes_w = (pFileEncryptionStatusW)GetProcAddress(adv, "FileEncryptionStatusW");
    pFileEncryptionStatusA fn_fes_a = (pFileEncryptionStatusA)GetProcAddress(adv, "FileEncryptionStatusA");
    CHECK(fn_cond && fn_rtl_new && fn_rtl_del && fn_dec_w && fn_dec_a && fn_fes_w && fn_fes_a, "resolve H11S-5 exports");

    BYTE wd[SECURITY_MAX_SID_SIZE];
    DWORD sl = sizeof(wd);
    CHECK(CreateWellKnownSid(WinWorldSid, NULL, wd, &sl), "CreateWellKnownSid");

    /* 1. AddConditionalAce bumps AclRevision from ACL_REVISION(2) -> ACL_REVISION_DS(4) */
    BYTE acl_buf[256];
    PACL acl = (PACL)acl_buf;
    DWORD rlen = 0;
    CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");
    CHECK(fn_cond(acl, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, FILE_ALL_ACCESS, wd, (WCHAR *)L"(Member_of {SID(BA)})", &rlen),
          "AddConditionalAce valid err=%lu", GetLastError());
    CHECK(acl->AclRevision == ACL_REVISION_DS,
          "H11S-5 AddConditionalAce AclRevision=%u expected %u", (unsigned)acl->AclRevision, (unsigned)ACL_REVISION_DS);

    /* 2. AddConditionalAce unprobed cnd */
    SetLastError(0);
    CHECK(!fn_cond(acl, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, FILE_ALL_ACCESS, wd, (WCHAR *)g_na, &rlen) &&
          GetLastError() == ERROR_NOACCESS,
          "H11S-5 AddConditionalAce bad cnd err=%lu", GetLastError());

    /* 3. AddConditionalAce read-only ACL */
    BYTE *ro_acl = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro_acl != NULL, "VirtualAlloc ro_acl");
    CHECK(InitializeAcl((PACL)ro_acl, 256, ACL_REVISION), "InitializeAcl ro");
    DWORD old = 0;
    CHECK(VirtualProtect(ro_acl, 4096, PAGE_READONLY, &old), "VirtualProtect ro_acl");
    SetLastError(0);
    CHECK(!fn_cond((PACL)ro_acl, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, FILE_ALL_ACCESS, wd, (WCHAR *)L"(Member_of {SID(BA)})", &rlen) &&
          GetLastError() == ERROR_NOACCESS,
          "H11S-5 AddConditionalAce read-only ACL err=%lu", GetLastError());
    VirtualFree(ro_acl, 0, MEM_RELEASE);

    /* 4. AddConditionalAce unwritable rlen on insufficient buffer */
    BYTE tiny[16];
    CHECK(InitializeAcl((PACL)tiny, sizeof(tiny), ACL_REVISION), "InitializeAcl tiny");
    SetLastError(0);
    CHECK(!fn_cond((PACL)tiny, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, FILE_ALL_ACCESS, wd, (WCHAR *)L"(Member_of {SID(BA)})", (DWORD *)g_ro) &&
          GetLastError() == ERROR_NOACCESS,
          "H11S-5 AddConditionalAce bad rlen err=%lu", GetLastError());

    /* 5. RtlNewSecurityObjectEx / DestroyPrivateObjectSecurity / RtlDeleteSecurityObject unwritable out */
    GENERIC_MAPPING gm = { 1, 2, 4, 0xF };
    NTSTATUS st = fn_rtl_new(NULL, NULL, (PSECURITY_DESCRIPTOR *)g_ro, NULL, FALSE, 0, NULL, &gm);
    CHECK(st == (NTSTATUS)0xC0000005, "H11S-5 RtlNewSecurityObjectEx bad out st=0x%08lx", (unsigned long)st);

    SetLastError(0);
    CHECK(!DestroyPrivateObjectSecurity((PSECURITY_DESCRIPTOR *)g_ro) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 DestroyPrivateObjectSecurity bad ptr err=%lu", GetLastError());
    st = fn_rtl_del((PSECURITY_DESCRIPTOR *)g_ro);
    CHECK(st == (NTSTATUS)0xC0000005, "H11S-5 RtlDeleteSecurityObject bad ptr st=0x%08lx", (unsigned long)st);

    /* 6. GetSecurityInfo / return_sd unwritable out pointers */
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    DWORD err = GetSecurityInfo(ev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, (PACL *)g_ro, NULL, NULL);
    CHECK(err == ERROR_NOACCESS, "H11S-5 GetSecurityInfo bad dacl out err=%lu", err);
    err = GetSecurityInfo(ev, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, (PSECURITY_DESCRIPTOR *)g_ro);
    CHECK(err == ERROR_NOACCESS, "H11S-5 GetSecurityInfo bad sd out err=%lu", err);
    CloseHandle(ev);

    /* 7. GetNamedSecurityInfoW/A unprobed name */
    PSECURITY_DESCRIPTOR sd_out = NULL;
    err = GetNamedSecurityInfoW((LPWSTR)g_na, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd_out);
    CHECK(err == ERROR_NOACCESS, "H11S-5 GetNamedSecurityInfoW bad name err=%lu", err);
    err = GetNamedSecurityInfoA((LPSTR)g_na, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &sd_out);
    CHECK(err == ERROR_NOACCESS, "H11S-5 GetNamedSecurityInfoA bad name err=%lu", err);

    /* 8. SetFileSecurityW/A, GetFileSecurityW/A, DecryptFileW/A, FileEncryptionStatusW/A probes */
    SECURITY_DESCRIPTOR abs_sd;
    InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION);
    DWORD need = 0;
    SetLastError(0);
    CHECK(!SetFileSecurityW((LPCWSTR)g_na, DACL_SECURITY_INFORMATION, &abs_sd) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 SetFileSecurityW bad path err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!SetFileSecurityA((LPCSTR)g_na, DACL_SECURITY_INFORMATION, &abs_sd) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 SetFileSecurityA bad path err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetFileSecurityW((LPCWSTR)g_na, DACL_SECURITY_INFORMATION, NULL, 0, &need) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 GetFileSecurityW bad path err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!GetFileSecurityA((LPCSTR)g_na, DACL_SECURITY_INFORMATION, NULL, 0, &need) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 GetFileSecurityA bad path err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!fn_dec_w((LPCWSTR)g_na, 0) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 DecryptFileW bad path err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!fn_dec_a((LPCSTR)g_na, 0) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 DecryptFileA bad path err=%lu", GetLastError());

    DWORD estatus = 0;
    WCHAR self_w[MAX_PATH];
    char self_a[MAX_PATH];
    GetModuleFileNameW(NULL, self_w, MAX_PATH);
    GetModuleFileNameA(NULL, self_a, MAX_PATH);
    SetLastError(0);
    CHECK(!fn_fes_w((LPCWSTR)g_na, &estatus) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 FileEncryptionStatusW bad path err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!fn_fes_a((LPCSTR)g_na, &estatus) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 FileEncryptionStatusA bad path err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!fn_fes_w(self_w, (DWORD *)g_ro) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 FileEncryptionStatusW bad status err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!fn_fes_a(self_a, (DWORD *)g_ro) && GetLastError() == ERROR_NOACCESS,
          "H11S-5 FileEncryptionStatusA bad status err=%lu", GetLastError());
}

/* ---- H11S-1: tt_sa_check / tt_sa_copy::check guest_read (0xC0000005 on unreadable SA*, 998 on unreadable SD*, single snapshot) ---- */
static jmp_buf g_h1_jmp;
static volatile LONG g_h1_armed = 0;
static BYTE *g_h1_recover_page = NULL;
static volatile LONG g_h1_recovered = 0;

static LONG CALLBACK h1_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        if (g_h1_recover_page) {
            ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
            ULONG_PTR base = (ULONG_PTR)g_h1_recover_page;
            if (addr >= base && addr < base + 4096) {
                DWORD old = 0;
                VirtualProtect(g_h1_recover_page, 4096, PAGE_READWRITE, &old);
                InterlockedIncrement(&g_h1_recovered);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        if (InterlockedExchange(&g_h1_armed, 0))
            longjmp(g_h1_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_h11s1(void)
{
    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken");
    PVOID vh = AddVectoredExceptionHandler(1, h1_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler h1");

    /* 1. Unreadable SECURITY_ATTRIBUTES* raises 0xC0000005 cleanly (Win11 RUN30 sweep474) */
    int av = 0;
    if (!setjmp(g_h1_jmp)) {
        InterlockedExchange(&g_h1_armed, 1);
        HANDLE h = CreateEventW((LPSECURITY_ATTRIBUTES)g_na, FALSE, FALSE, NULL);
        InterlockedExchange(&g_h1_armed, 0);
        if (h) CloseHandle(h);
    } else {
        av = 1;
    }
    CHECK(av == 1, "H11S-1 CreateEventW(unreadable SA*) must raise 0xC0000005");

    /* Half-readable SECURITY_ATTRIBUTES straddling page boundary raises 0xC0000005 cleanly */
    memset(g_na - sizeof(SECURITY_ATTRIBUTES), 0, sizeof(SECURITY_ATTRIBUTES));
    av = 0;
    if (!setjmp(g_h1_jmp)) {
        InterlockedExchange(&g_h1_armed, 1);
        HANDLE h = CreateEventW((LPSECURITY_ATTRIBUTES)(g_na - 4), FALSE, FALSE, NULL);
        InterlockedExchange(&g_h1_armed, 0);
        if (h) CloseHandle(h);
    } else {
        av = 1;
    }
    CHECK(av == 1, "H11S-1 CreateEventW(half-bad SA*) must raise 0xC0000005");

    av = 0;
    if (!setjmp(g_h1_jmp)) {
        HANDLE dup = NULL;
        InterlockedExchange(&g_h1_armed, 1);
        BOOL r = DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, (LPSECURITY_ATTRIBUTES)g_na, SecurityImpersonation, TokenImpersonation, &dup);
        InterlockedExchange(&g_h1_armed, 0);
        if (r && dup) CloseHandle(dup);
    } else {
        av = 1;
    }
    CHECK(av == 1, "H11S-1 DuplicateTokenEx(unreadable SA*) must raise 0xC0000005");

    /* 2. Readable SA with unreadable lpSecurityDescriptor returns ERROR_NOACCESS (998) */
    SECURITY_ATTRIBUTES bad_sd_sa = { sizeof(bad_sd_sa), (LPVOID)g_na, FALSE };
    SetLastError(0);
    HANDLE h = CreateEventW(&bad_sd_sa, FALSE, FALSE, NULL);
    CHECK(!h && GetLastError() == ERROR_NOACCESS, "H11S-1 CreateEventW(bad SD*) err=%lu", GetLastError());
    HANDLE dup = NULL;
    SetLastError(0);
    CHECK(!DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, &bad_sd_sa, SecurityImpersonation, TokenImpersonation, &dup) &&
          GetLastError() == ERROR_NOACCESS,
          "H11S-1 DuplicateTokenEx(bad SD*) err=%lu", GetLastError());

    /* 3. tt_guest_read VEH recovery: restoring SA page in VEH lets DuplicateTokenEx & CreateEventW retry and succeed */
    g_h1_recover_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_h1_recover_page != NULL, "VirtualAlloc h1_recover");
    SECURITY_ATTRIBUTES *rec_sa = (SECURITY_ATTRIBUTES *)g_h1_recover_page;
    rec_sa->nLength = sizeof(SECURITY_ATTRIBUTES);
    rec_sa->lpSecurityDescriptor = NULL;
    rec_sa->bInheritHandle = TRUE;
    DWORD old = 0;
    g_h1_recovered = 0;
    CHECK(VirtualProtect(g_h1_recover_page, 4096, PAGE_NOACCESS, &old), "protect NOACCESS rec_sa");
    HANDLE rec_tok = NULL;
    CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, rec_sa, SecurityImpersonation, TokenImpersonation, &rec_tok) && rec_tok,
          "H11S-1 VEH-recovered DuplicateTokenEx err=%lu", GetLastError());
    DWORD flags = 0;
    CHECK(g_h1_recovered == 1 && GetHandleInformation(rec_tok, &flags) && (flags & HANDLE_FLAG_INHERIT),
          "H11S-1 VEH recovery count=%ld inherit=0x%lx", (long)g_h1_recovered, flags);
    if (rec_tok) CloseHandle(rec_tok);

    RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_h1_recover_page, 0, MEM_RELEASE);
    g_h1_recover_page = NULL;
    CloseHandle(ptok);
}

/* ---- H11S-2: SetThreadToken, DuplicateTokenEx, LookupPrivilegeValue/Name probes & *out TOCTOU ---- */
static volatile LONG g_toctou_stop = 0;
static HANDLE g_toctou_target = NULL;
static HANDLE volatile g_toctou_out = NULL;

static DWORD WINAPI toctou_overwrite_thread(LPVOID param)
{
    (void)param;
    while (!InterlockedCompareExchange(&g_toctou_stop, 0, 0)) {
        g_toctou_out = g_toctou_target;
    }
    return 0;
}

static void test_h11s2(void)
{
    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken");

    /* SetThreadToken unprobed th */
    SetLastError(0);
    CHECK(!SetThreadToken((PHANDLE)g_na, NULL) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 SetThreadToken bad th err=%lu", GetLastError());

    /* DuplicateTokenEx unwritable out */
    SetLastError(0);
    CHECK(!DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, (PHANDLE)g_ro) &&
          GetLastError() == ERROR_NOACCESS,
          "H11S-2 DuplicateTokenEx ro out err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, (PHANDLE)g_na) &&
          GetLastError() == ERROR_NOACCESS,
          "H11S-2 DuplicateTokenEx na out err=%lu", GetLastError());

    /* LookupPrivilegeValueW/A probes + valid parity */
    LUID luid = { 0, 0 };
    SetLastError(0);
    CHECK(!LookupPrivilegeValueW((LPCWSTR)g_na, L"SeShutdownPrivilege", &luid) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeValueW bad sys err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueW(NULL, (LPCWSTR)g_na, &luid) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeValueW bad name err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", (PLUID)g_ro) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeValueW ro luid err=%lu", GetLastError());

    SetLastError(0);
    CHECK(!LookupPrivilegeValueA((LPCSTR)g_na, "SeShutdownPrivilege", &luid) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeValueA bad sys err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueA(NULL, (LPCSTR)g_na, &luid) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeValueA bad name err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeValueA(NULL, "SeShutdownPrivilege", (PLUID)g_ro) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeValueA ro luid err=%lu", GetLastError());

    CHECK(LookupPrivilegeValueA(NULL, "SeShutdownPrivilege", &luid) && luid.LowPart == 19 && luid.HighPart == 0,
          "H11S-2 LookupPrivilegeValueA valid");

    /* LookupPrivilegeNameW/A probes + valid parity */
    WCHAR wbuf[64];
    char abuf[64];
    DWORD cch = 64;
    SetLastError(0);
    CHECK(!LookupPrivilegeNameW((LPCWSTR)g_na, &luid, wbuf, &cch) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeNameW bad sys err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeNameW(NULL, (PLUID)g_na, wbuf, &cch) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeNameW bad luid err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeNameW(NULL, &luid, wbuf, (PDWORD)g_ro) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeNameW ro len err=%lu", GetLastError());
    cch = 64;
    SetLastError(0);
    CHECK(!LookupPrivilegeNameW(NULL, &luid, (LPWSTR)g_ro, &cch) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeNameW ro name err=%lu", GetLastError());

    cch = 64;
    SetLastError(0);
    CHECK(!LookupPrivilegeNameA((LPCSTR)g_na, &luid, abuf, &cch) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeNameA bad sys err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeNameA(NULL, (PLUID)g_na, abuf, &cch) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeNameA bad luid err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!LookupPrivilegeNameA(NULL, &luid, abuf, (PDWORD)g_ro) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeNameA ro len err=%lu", GetLastError());
    cch = 64;
    SetLastError(0);
    CHECK(!LookupPrivilegeNameA(NULL, &luid, (LPSTR)g_ro, &cch) && GetLastError() == ERROR_NOACCESS,
          "H11S-2 LookupPrivilegeNameA ro name err=%lu", GetLastError());

    cch = 64;
    CHECK(LookupPrivilegeNameW(NULL, &luid, wbuf, &cch) && wcscmp(wbuf, L"SeShutdownPrivilege") == 0,
          "H11S-2 LookupPrivilegeNameW valid");
    cch = 64;
    CHECK(LookupPrivilegeNameA(NULL, &luid, abuf, &cch) && strcmp(abuf, "SeShutdownPrivilege") == 0,
          "H11S-2 LookupPrivilegeNameA valid");

    /* DuplicateTokenEx *out TOCTOU: concurrent overwrite must NOT taint unrelated handle's inherit flag or SD */
    g_toctou_target = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(g_toctou_target != NULL, "CreateEventW toctou_target");
    PSECURITY_DESCRIPTOR cust_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0x12345;;;WD)", SDDL_REVISION_1, &cust_sd, NULL), "SDDL cust");
    SECURITY_ATTRIBUTES sa = { sizeof(sa), cust_sd, TRUE };

    g_toctou_stop = 0;
    HANDLE thr = CreateThread(NULL, 0, toctou_overwrite_thread, NULL, 0, NULL);
    CHECK(thr != NULL, "CreateThread toctou");
    for (int i = 0; i < 64; i++) {
        g_toctou_out = NULL;
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, &sa, SecurityImpersonation, TokenImpersonation, (PHANDLE)&g_toctou_out),
              "DuplicateTokenEx toctou iter %d", i);
        HANDLE got = g_toctou_out;
        if (got && got != g_toctou_target) CloseHandle(got);
        DWORD flags = 0;
        CHECK(GetHandleInformation(g_toctou_target, &flags) && (flags & HANDLE_FLAG_INHERIT) == 0,
              "H11S-2 *out TOCTOU tainted unrelated handle inherit flag=0x%lx", flags);
    }
    InterlockedExchange(&g_toctou_stop, 1);
    WaitForSingleObject(thr, 5000);
    CloseHandle(thr);
    CloseHandle(g_toctou_target);
    LocalFree(cust_sd);
    CloseHandle(ptok);
}

/* ---- H11S-3: Token SD and OBJ_INHERIT attached BEFORE handle publication ---- */
static BOOL sd_has_only_mask(HANDLE h, DWORD expected_mask)
{
    BYTE buf[512];
    DWORD need = 0;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof(buf), &need))
        return FALSE;
    BOOL present = FALSE, def = FALSE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl(buf, &present, &dacl, &def) || !present || !dacl || dacl->AceCount != 1)
        return FALSE;
    ACCESS_ALLOWED_ACE *ace = NULL;
    if (!GetAce(dacl, 0, (void **)&ace)) return FALSE;
    return ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Mask == expected_mask;
}

static volatile LONG g_pub_stop = 0;
static volatile LONG g_pub_bad_inherit = 0;
static volatile LONG g_pub_bad_sd = 0;
#define PUB_BATCH 64
static HANDLE g_pub_slots[PUB_BATCH];

static DWORD WINAPI pub_sniffer_thread(LPVOID param)
{
    (void)param;
    while (!InterlockedCompareExchange(&g_pub_stop, 0, 0)) {
        for (int i = 0; i < PUB_BATCH; i++) {
            HANDLE h = g_pub_slots[i];
            if (!h) continue;
            DWORD flags = 0;
            if (GetHandleInformation(h, &flags)) {
                if ((flags & HANDLE_FLAG_INHERIT) == 0)
                    InterlockedIncrement(&g_pub_bad_inherit);
                BYTE buf[512];
                DWORD need = 0;
                if (GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof(buf), &need)) {
                    BOOL present = FALSE, def = FALSE;
                    PACL dacl = NULL;
                    if (!GetSecurityDescriptorDacl(buf, &present, &dacl, &def) || !present || !dacl || dacl->AceCount != 1) {
                        InterlockedIncrement(&g_pub_bad_sd);
                    } else {
                        ACCESS_ALLOWED_ACE *ace = NULL;
                        if (!GetAce(dacl, 0, (void **)&ace) || ace->Mask != 0x00020008u)
                            InterlockedIncrement(&g_pub_bad_sd);
                    }
                }
            }
        }
    }
    return 0;
}

static void test_h11s3(HMODULE nt)
{
    pNtDuplicateToken fn_nt_dup = (pNtDuplicateToken)GetProcAddress(nt, "NtDuplicateToken");
    pNtCreateLowBoxToken fn_nt_lb = (pNtCreateLowBoxToken)GetProcAddress(nt, "NtCreateLowBoxToken");
    CHECK(fn_nt_dup && fn_nt_lb, "resolve H11S-3 exports");

    HANDLE ptok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken");

    PSECURITY_DESCRIPTOR cust_sd = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:(A;;0x00020008;;;WD)", SDDL_REVISION_1, &cust_sd, NULL),
          "SDDL H11S-3");

    /* Functional verification for DuplicateTokenEx, NtDuplicateToken, NtCreateLowBoxToken */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), cust_sd, TRUE };
    HANDLE h1 = NULL, h2 = NULL, h3 = NULL;
    DWORD flags = 0;
    CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, &sa, SecurityImpersonation, TokenImpersonation, &h1), "DuplicateTokenEx H11S-3");
    CHECK(GetHandleInformation(h1, &flags) && (flags & HANDLE_FLAG_INHERIT), "H11S-3 DuplicateTokenEx inherit");
    CHECK(sd_has_only_mask(h1, 0x00020008u), "H11S-3 DuplicateTokenEx custom SD");
    CloseHandle(h1);

    TT_SQOS sqos = { sizeof(sqos), SecurityImpersonation, SECURITY_STATIC_TRACKING, FALSE };
    TT_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, NULL, 2 /* OBJ_INHERIT */, cust_sd, &sqos };
    NTSTATUS st = fn_nt_dup(ptok, TOKEN_ALL_ACCESS, &oa, FALSE, TokenImpersonation, &h2);
    CHECK(st == 0 && h2 != NULL, "NtDuplicateToken H11S-3 st=0x%08lx", (unsigned long)st);
    flags = 0;
    CHECK(GetHandleInformation(h2, &flags) && (flags & HANDLE_FLAG_INHERIT), "H11S-3 NtDuplicateToken inherit");
    CHECK(sd_has_only_mask(h2, 0x00020008u), "H11S-3 NtDuplicateToken custom SD");
    CloseHandle(h2);

    PSID pkg_sid = NULL;
    CHECK(ConvertStringSidToSidA("S-1-15-2-1-2-3-4-5-6-7", &pkg_sid), "pkg_sid");
    TT_OBJECT_ATTRIBUTES oa_lb = { sizeof(oa_lb), NULL, NULL, 2 /* OBJ_INHERIT */, cust_sd, NULL };
    st = fn_nt_lb(&h3, ptok, TOKEN_ALL_ACCESS, &oa_lb, pkg_sid, 0, NULL, 0, NULL);
    CHECK(st == 0 && h3 != NULL, "NtCreateLowBoxToken H11S-3 st=0x%08lx", (unsigned long)st);
    flags = 0;
    CHECK(GetHandleInformation(h3, &flags) && (flags & HANDLE_FLAG_INHERIT), "H11S-3 NtCreateLowBoxToken inherit");
    CHECK(sd_has_only_mask(h3, 0x00020008u), "H11S-3 NtCreateLowBoxToken custom SD");
    CloseHandle(h3);
    LocalFree(pkg_sid);

    /* Concurrent publication sniffer: pre-allocate & close PUB_BATCH slots so no CloseHandle runs while sniffing */
    for (int i = 0; i < PUB_BATCH; i++) {
        g_pub_slots[i] = NULL;
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, &sa, SecurityImpersonation, TokenImpersonation, &g_pub_slots[i]),
              "seed %d", i);
    }
    for (int i = 0; i < PUB_BATCH; i++) {
        if (g_pub_slots[i]) CloseHandle(g_pub_slots[i]);
    }
    HANDLE created[PUB_BATCH];
    memset(created, 0, sizeof(created));
    g_pub_stop = 0;
    g_pub_bad_inherit = 0;
    g_pub_bad_sd = 0;
    HANDLE sniffer = CreateThread(NULL, 0, pub_sniffer_thread, NULL, 0, NULL);
    CHECK(sniffer != NULL, "CreateThread sniffer");
    for (int i = 0; i < PUB_BATCH; i++) {
        if (i & 1) {
            CHECK(fn_nt_dup(ptok, TOKEN_ALL_ACCESS, &oa, FALSE, TokenImpersonation, &created[i]) == 0 && created[i],
                  "pub NtDup %d", i);
        } else {
            CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, &sa, SecurityImpersonation, TokenImpersonation, &created[i]),
                  "pub DupEx %d", i);
        }
    }
    InterlockedExchange(&g_pub_stop, 1);
    WaitForSingleObject(sniffer, 5000);
    CloseHandle(sniffer);
    for (int i = 0; i < PUB_BATCH; i++) {
        if (created[i]) CloseHandle(created[i]);
    }
    CHECK(g_pub_bad_inherit == 0 && g_pub_bad_sd == 0,
          "H11S-3 sniffer observed pre-init token: bad_inherit=%ld bad_sd=%ld",
          (long)g_pub_bad_inherit, (long)g_pub_bad_sd);

    LocalFree(cust_sd);
    CloseHandle(ptok);
}

/* ---- H11S-9: Off-lock writes in NtCompareTokens and GetTokenInformation ---- */
static BYTE *g_flip_page = NULL;
static volatile LONG g_flip_stop = 0;
static volatile LONG g_veh_caught = 0;

static LONG CALLBACK flip_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && g_flip_page) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR base = (ULONG_PTR)g_flip_page;
        if (addr >= base && addr < base + 4096) {
            DWORD old = 0;
            VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
            InterlockedIncrement(&g_veh_caught);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI page_flipper_thread(LPVOID param)
{
    (void)param;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&g_flip_stop, 0, 0)) {
        VirtualProtect(g_flip_page, 4096, PAGE_READONLY, &old);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

static void test_h11s9(HMODULE nt)
{
    pNtCompareTokens fn_cmp = (pNtCompareTokens)GetProcAddress(nt, "NtCompareTokens");
    CHECK(fn_cmp != NULL, "resolve NtCompareTokens");

    HANDLE ptok = NULL, dup1 = NULL, dup2 = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken");
    CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &dup1), "dup1");
    CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &dup2), "dup2");

    /* Functional baseline check */
    BOOLEAN eq = 0;
    CHECK(fn_cmp(dup1, dup2, &eq) == 0 && eq == 1, "H11S-9 NtCompareTokens baseline");

    g_flip_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_flip_page != NULL, "VirtualAlloc g_flip_page");
    PVOID vh = AddVectoredExceptionHandler(1, flip_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    g_flip_stop = 0;
    HANDLE flipper = CreateThread(NULL, 0, page_flipper_thread, NULL, 0, NULL);
    CHECK(flipper != NULL, "CreateThread flipper");

    /* If any of these wrote to g_flip_page while holding a host lock, Titania hits tt_host_fault_fatal */
    static const int classes[] = { 3 /* TokenPrivileges */, 10 /* TokenStatistics */, 21 /* TokenHasRestrictions */,
                                   29 /* TokenIsAppContainer */, 32 /* TokenAppContainerNumber */ };
    for (int i = 0; i < 250; i++) {
        NTSTATUS st = fn_cmp(dup1, dup2, (BOOLEAN *)g_flip_page);
        CHECK(st == 0 || st == (NTSTATUS)0xC0000005, "H11S-9 NtCompareTokens race st=0x%08lx", (unsigned long)st);
        DWORD ret = 0;
        for (int c = 0; c < (int)(sizeof(classes) / sizeof(classes[0])); c++) {
            SetLastError(0);
            BOOL ok = GetTokenInformation(dup1, (TOKEN_INFORMATION_CLASS)classes[c], g_flip_page, 4096, &ret);
            CHECK(ok || GetLastError() == ERROR_NOACCESS,
                  "H11S-9 GetTokenInformation(cls=%d) race ok=%d err=%lu", classes[c], ok, GetLastError());
        }
#ifdef _WIN64
        SetLastError(0);
        BOOL ok40 = GetTokenInformation(dup1, (TOKEN_INFORMATION_CLASS)40 /* TokenIsRestricted */, g_flip_page, 4096, &ret);
        CHECK(ok40 || GetLastError() == ERROR_NOACCESS,
              "H11S-9 GetTokenInformation(cls=40) race ok=%d err=%lu", ok40, GetLastError());
#endif
    }

    InterlockedExchange(&g_flip_stop, 1);
    WaitForSingleObject(flipper, 5000);
    CloseHandle(flipper);
    RemoveVectoredExceptionHandler(vh);
    VirtualFree(g_flip_page, 0, MEM_RELEASE);
    g_flip_page = NULL;

    /* Clean functional check on TokenPrivileges / TokenStatistics / TokenHasRestrictions / TokenIsAppContainer / TokenIsRestricted */
    BYTE out[4096];
    DWORD ret = 0;
    CHECK(GetTokenInformation(dup1, TokenPrivileges, out, sizeof(out), &ret) && ret >= 4, "H11S-9 TokenPrivileges");
    CHECK(GetTokenInformation(dup1, TokenStatistics, out, sizeof(out), &ret) && ret == 56, "H11S-9 TokenStatistics");
    BYTE has_res = 0xAA;
    CHECK(GetTokenInformation(dup1, (TOKEN_INFORMATION_CLASS)21, &has_res, sizeof(has_res), &ret) && ret == 1 && has_res == 0,
          "H11S-9 TokenHasRestrictions");
    DWORD is_ac = 0xAA;
    CHECK(GetTokenInformation(dup1, (TOKEN_INFORMATION_CLASS)29, &is_ac, sizeof(is_ac), &ret) && ret == 4 && is_ac == 0,
          "H11S-9 TokenIsAppContainer");
#ifdef _WIN64
    DWORD is_res = 0xAA;
    CHECK(GetTokenInformation(dup1, (TOKEN_INFORMATION_CLASS)40, &is_res, sizeof(is_res), &ret) && ret == 4 && is_res == 0,
          "H11S-9 TokenIsRestricted");
#endif

    CloseHandle(dup1);
    CloseHandle(dup2);
    CloseHandle(ptok);
}

int main(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(adv && nt, "load advapi32/ntdll");

    setup_guard_pages();
    test_h11s12();
    test_h11s5(adv, nt);
    test_h11s1();
    test_h11s2();
    test_h11s3(nt);
    test_h11s9(nt);

    if (g_fail) {
        fprintf(stderr, "TEST_H11_W1A_SEC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H11_W1A_SEC_1440 OK\n");
    return 0;
}
