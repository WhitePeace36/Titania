/*
 * test_h7_unify_drift_1440.c — Regression tests for H7-B11B-UNIFY-DRIFT:
 *   1. UNF-1: Unified SD & OA probing (ntdll_vm truncated abs SD with rev!=1,
 *             SQOS probe, MaximumLength check; spawn NtCreateJobObject 0xFFFE
 *             length, malformed off<20 without SE_DACL_PRESENT; ktm PAGE_GUARD SD)
 *   2. UNF-3: Unified acl_to_alist preserving ACTRL_ACCESS_PROTECTED in
 *             GetSecurityInfoExW/A and bounds-checked ACE walking in
 *             ConvertSecurityDescriptorToAccessW/A
 *   3. UNF-4: WinRT StorageFolder DeleteAsync & CreateFolderAsync(ReplaceExisting)
 *             must NOT traverse root FILE_ATTRIBUTE_REPARSE_POINT symlinks/junctions
 *   4. UNF-6: Unified TOCTOU-safe SID probing in AppContainerRegisterSid,
 *             OpenStateExplicitForUserSid, and CheckTokenCapability
 *   5. DLS-11: nt_thread_prio & thread_boost_map keyed by monotonic serial and
 *              checking !t->finished under lock (no zombie inserts after exit)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                ((NTSTATUS)0x00000000L)
#define ST_GUARD_PAGE_VIOLATION   ((NTSTATUS)0x80000001L)
#define ST_DATATYPE_MISALIGNMENT  ((NTSTATUS)0x80000002L)
#define ST_ACCESS_VIOLATION       ((NTSTATUS)0xC0000005L)
#define ST_OBJECT_NAME_INVALID    ((NTSTATUS)0xC0000033L)
#define ST_INVALID_SECURITY_DESCR ((NTSTATUS)0xC0000079L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} TT_UNICODE_STRING;

typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    TT_UNICODE_STRING *ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} TT_OBJECT_ATTRIBUTES;

typedef struct {
    NTSTATUS  ExitStatus;
    PVOID     TebBaseAddress;
    PVOID     UniqueProcess;
    PVOID     UniqueThread;
    ULONG_PTR AffinityMask;
    LONG      Priority;
    LONG      BasePriority;
} TT_THREAD_BASIC_INFO;

/* =========================================================================
 * 1. UNF-1: SD & OA probing parity across ntdll_vm, spawn, ktm, security
 * ========================================================================= */
static void test_unf1_sd_oa_probe(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll loaded");
    if (!ntdll) return;

    typedef NTSTATUS (WINAPI *fn_NtCreateSection)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *,
                                                  LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    typedef NTSTATUS (WINAPI *fn_NtOpenSection)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (WINAPI *fn_NtCreateJobObject)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (WINAPI *fn_NtOpenJobObject)(HANDLE *, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);

    fn_NtCreateSection pNtCreateSection = (fn_NtCreateSection)GetProcAddress(ntdll, "NtCreateSection");
    fn_NtOpenSection pNtOpenSection = (fn_NtOpenSection)GetProcAddress(ntdll, "NtOpenSection");
    fn_NtCreateJobObject pNtCreateJobObject = (fn_NtCreateJobObject)GetProcAddress(ntdll, "NtCreateJobObject");
    fn_NtOpenJobObject pNtOpenJobObject = (fn_NtOpenJobObject)GetProcAddress(ntdll, "NtOpenJobObject");
    CHECK(pNtCreateSection && pNtOpenSection && pNtCreateJobObject && pNtOpenJobObject, "ntdll procs");
    if (!pNtCreateSection || !pNtOpenSection || !pNtCreateJobObject || !pNtOpenJobObject) return;

    /* 1a. NtCreateSection must probe SecurityQualityOfService (previously omitted in ntdll_vm) */
    {
        HANDLE h = NULL;
        LARGE_INTEGER max_sz;
        max_sz.QuadPart = 4096;
        TT_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.SecurityQualityOfService = (PVOID)(uintptr_t)0x1234;
        NTSTATUS st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &oa, &max_sz, PAGE_READWRITE, SEC_COMMIT, NULL);
        CHECK(st == ST_ACCESS_VIOLATION, "1a NtCreateSection bad SQOS st=0x%08lx (want AV)", (unsigned long)st);
        if (h) CloseHandle(h);
    }

    /* 1b. NtOpenSection must reject ObjectName Length > MaximumLength (previously omitted in ntdll_vm) */
    {
        HANDLE h = NULL;
        WCHAR name[] = L"\\BaseNamedObjects\\unf1_no_such_sec_1440";
        TT_UNICODE_STRING us;
        us.Buffer = name;
        us.Length = (USHORT)(wcslen(name) * sizeof(WCHAR));
        us.MaximumLength = 4; /* Length > MaximumLength */
        TT_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        NTSTATUS st = pNtOpenSection(&h, SECTION_QUERY, &oa);
        CHECK(st == ST_OBJECT_NAME_INVALID, "1b NtOpenSection Length>MaxLen st=0x%08lx (want 0xC0000033)", (unsigned long)st);
        if (h) CloseHandle(h);
    }

    /* 1c. Truncated absolute SD (20B readable, bytes 20..39 NOACCESS on x64) with rev!=1 -> must AV */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc 2 pages");
        if (pages) {
            DWORD old = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old), "PAGE_NOACCESS page 2");
            BYTE *trunc_sd = pages + 4096 - 20;
            memset(trunc_sd, 0, 20);
            trunc_sd[0] = 2; /* rev != 1 */
            /* ctrl = 0 -> absolute SD (40 bytes on x64, 20 bytes on i386) */
            HANDLE h = NULL;
            LARGE_INTEGER max_sz;
            max_sz.QuadPart = 4096;
            TT_OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            oa.SecurityDescriptor = trunc_sd;
            NTSTATUS st = pNtCreateSection(&h, SECTION_ALL_ACCESS, &oa, &max_sz, PAGE_READWRITE, 0 /* bad attrs */, NULL);
#ifdef _WIN64
            CHECK(st == ST_ACCESS_VIOLATION, "1c x64 NtCreateSection trunc abs SD rev=2 st=0x%08lx (want AV)", (unsigned long)st);
#else
            CHECK(st != ST_SUCCESS, "1c i386 NtCreateSection bad rev SD rejected st=0x%08lx", (unsigned long)st);
#endif
            if (h) CloseHandle(h);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* 1d. NtCreateJobObject must check us.Length >= 0xFFFE before probing us.Buffer */
    {
        HANDLE h = NULL;
        TT_UNICODE_STRING us;
        us.Length = 0xFFFE;
        us.MaximumLength = 0xFFFE;
        us.Buffer = NULL;
        TT_OBJECT_ATTRIBUTES oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        oa.ObjectName = &us;
        NTSTATUS st = pNtCreateJobObject(&h, JOB_OBJECT_ALL_ACCESS, &oa);
        CHECK(st == ST_OBJECT_NAME_INVALID, "1d NtCreateJobObject us.Length=0xFFFE st=0x%08lx (want 0xC0000033)", (unsigned long)st);
        if (h) CloseHandle(h);
    }

    /* 1e. NtCreateJobObject self-relative SD with !SE_DACL_PRESENT, off[3]=4 (<20), unmapped off[0]:
     *     must detect invalid offset (<20) BEFORE probing off[0], so NOT AV */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (pages) {
            DWORD old = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &old);
            BYTE *sd = pages;
            memset(sd, 0, 20);
            sd[0] = 1; /* Revision = 1 */
            WORD ctrl = 0x8000; /* SE_SELF_RELATIVE, NO SE_DACL_PRESENT */
            memcpy(sd + 2, &ctrl, 2);
            DWORD off_owner = 4096; /* points into PAGE_NOACCESS */
            DWORD off_dacl = 4;     /* malformed < 20 */
            memcpy(sd + 4, &off_owner, 4);
            memcpy(sd + 16, &off_dacl, 4);
            HANDLE h = NULL;
            TT_OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            oa.SecurityDescriptor = sd;
            NTSTATUS st = pNtCreateJobObject(&h, JOB_OBJECT_ALL_ACCESS, &oa);
            CHECK(st == ST_INVALID_SECURITY_DESCR,
                  "1e NtCreateJobObject malformed off[3]<20 st=0x%08lx (want 0xC0000079, not AV)", (unsigned long)st);
            if (h) CloseHandle(h);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* 1f. ktmw32 CreateTransaction: malformed off[0]<20 must stop before probing off[1] (PAGE_GUARD) */
    {
        HMODULE ktm = LoadLibraryA("ktmw32.dll");
        if (ktm) {
            typedef HANDLE (WINAPI *fn_CreateTransaction)(SECURITY_ATTRIBUTES *, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
            fn_CreateTransaction pCreateTx = (fn_CreateTransaction)GetProcAddress(ktm, "CreateTransaction");
            if (pCreateTx) {
                BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (pages) {
                    BYTE *sd = pages;
                    memset(sd, 0, 20);
                    sd[0] = 1;
                    WORD ctrl = 0x8000; /* SE_SELF_RELATIVE */
                    memcpy(sd + 2, &ctrl, 2);
                    DWORD off0 = 4;    /* malformed < 20 */
                    DWORD off1 = 4096; /* points to armed PAGE_GUARD page */
                    memcpy(sd + 4, &off0, 4);
                    memcpy(sd + 8, &off1, 4);
                    DWORD old = 0;
                    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &old), "arm PAGE_GUARD");
                    SECURITY_ATTRIBUTES sa;
                    sa.nLength = sizeof(sa);
                    sa.lpSecurityDescriptor = sd;
                    sa.bInheritHandle = FALSE;
                    HANDLE tx = pCreateTx(&sa, NULL, 0, 0, 0, 0, NULL);
                    CHECK(tx == INVALID_HANDLE_VALUE, "1f CreateTransaction malformed SD must fail");
                    if (tx != INVALID_HANDLE_VALUE) CloseHandle(tx);
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof(mbi));
                    VirtualQuery(pages + 4096, &mbi, sizeof(mbi));
                    CHECK((mbi.Protect & PAGE_GUARD) != 0,
                          "1f ktm.cpp continued past malformed off[0]<20 and tripped PAGE_GUARD on off[1]! Protect=0x%lx",
                          (unsigned long)mbi.Protect);
                    VirtualFree(pages, 0, MEM_RELEASE);
                }
            }
        }
    }
}

/* =========================================================================
 * 2. UNF-3: GetSecurityInfoExW/A & ConvertSecurityDescriptorToAccessW/A
 *           must preserve ACTRL_ACCESS_PROTECTED and bounds-check ACE walk
 * ========================================================================= */
typedef struct TT_TRUSTEE_W {
    struct TT_TRUSTEE_W *pMultipleTrustee;
    int MultipleTrusteeOperation;
    int TrusteeForm;
    int TrusteeType;
    WCHAR *ptstrName;
} TT_TRUSTEE_W;

typedef struct TT_TRUSTEE_A {
    struct TT_TRUSTEE_A *pMultipleTrustee;
    int MultipleTrusteeOperation;
    int TrusteeForm;
    int TrusteeType;
    char *ptstrName;
} TT_TRUSTEE_A;

typedef struct {
    TT_TRUSTEE_W Trustee;
    ULONG fAccessFlags;
    DWORD Access;
    DWORD ProvSpecificAccess;
    DWORD Inheritance;
    WCHAR *lpInheritProperty;
} TT_ACTRL_ENTRY_W;

typedef struct {
    ULONG cEntries;
    TT_ACTRL_ENTRY_W *pAccessList;
} TT_ACTRL_ELIST_W;

typedef struct {
    WCHAR *lpProperty;
    TT_ACTRL_ELIST_W *pAccessEntryList;
    ULONG fListFlags;
} TT_ACTRL_PENTRY_W;

typedef struct {
    ULONG cEntries;
    TT_ACTRL_PENTRY_W *pPropertyAccessList;
} TT_ACTRL_ALIST_W;

typedef struct {
    TT_TRUSTEE_A Trustee;
    ULONG fAccessFlags;
    DWORD Access;
    DWORD ProvSpecificAccess;
    DWORD Inheritance;
    char *lpInheritProperty;
} TT_ACTRL_ENTRY_A;

typedef struct {
    ULONG cEntries;
    TT_ACTRL_ENTRY_A *pAccessList;
} TT_ACTRL_ELIST_A;

typedef struct {
    char *lpProperty;
    TT_ACTRL_ELIST_A *pAccessEntryList;
    ULONG fListFlags;
} TT_ACTRL_PENTRY_A;

typedef struct {
    ULONG cEntries;
    TT_ACTRL_PENTRY_A *pPropertyAccessList;
} TT_ACTRL_ALIST_A;

static void test_unf3_actrl_protected(void)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "advapi32 loaded");
    if (!adv) return;

    typedef DWORD (WINAPI *fn_SetSecurityInfo)(HANDLE, int, DWORD, PSID, PSID, PACL, PACL);
    typedef DWORD (WINAPI *fn_GetSecurityInfoExW)(HANDLE, int, DWORD, const WCHAR *, const WCHAR *,
                                                  TT_ACTRL_ALIST_W **, TT_ACTRL_ALIST_W **, WCHAR **, WCHAR **);
    typedef DWORD (WINAPI *fn_GetSecurityInfoExA)(HANDLE, int, DWORD, const char *, const char *,
                                                  TT_ACTRL_ALIST_A **, TT_ACTRL_ALIST_A **, char **, char **);
    typedef DWORD (WINAPI *fn_ConvertSDToAccessW)(HANDLE, int, PSECURITY_DESCRIPTOR,
                                                  TT_ACTRL_ALIST_W **, TT_ACTRL_ALIST_W **, WCHAR **, WCHAR **);

    fn_SetSecurityInfo pSetSec = (fn_SetSecurityInfo)GetProcAddress(adv, "SetSecurityInfo");
    fn_GetSecurityInfoExW pGetExW = (fn_GetSecurityInfoExW)GetProcAddress(adv, "GetSecurityInfoExW");
    fn_GetSecurityInfoExA pGetExA = (fn_GetSecurityInfoExA)GetProcAddress(adv, "GetSecurityInfoExA");
    fn_ConvertSDToAccessW pConvW = (fn_ConvertSDToAccessW)GetProcAddress(adv, "ConvertSecurityDescriptorToAccessW");
    CHECK(pSetSec && pGetExW && pGetExA && pConvW, "advapi32 ACTRL procs");
    if (!pSetSec || !pGetExW || !pGetExA || !pConvW) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"Local\\tt_h7_unify_ev");
    CHECK(ev != NULL, "CreateEventW");
    if (!ev) return;

    /* Build a valid 1-ACE DACL granting Everyone GENERIC_ALL / EVENT_ALL_ACCESS */
    BYTE sid_world[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; /* S-1-1-0 */
    BYTE acl_buf[64];
    memset(acl_buf, 0, sizeof(acl_buf));
    PACL dacl = (PACL)acl_buf;
    CHECK(InitializeAcl(dacl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");
    CHECK(AddAccessAllowedAce(dacl, ACL_REVISION, EVENT_ALL_ACCESS, sid_world), "AddAccessAllowedAce");

    /* Set PROTECTED DACL on the event */
    DWORD err = pSetSec(ev, 6 /* SE_KERNEL_OBJECT */,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        NULL, NULL, dacl, NULL);
    CHECK(err == ERROR_SUCCESS, "SetSecurityInfo PROTECTED_DACL err=%lu", (unsigned long)err);

    /* GetSecurityInfoExW MUST preserve ACTRL_ACCESS_PROTECTED (1) in fListFlags */
    TT_ACTRL_ALIST_W *accW = NULL;
    err = pGetExW(ev, 6, DACL_SECURITY_INFORMATION, NULL, NULL, &accW, NULL, NULL, NULL);
    CHECK(err == ERROR_SUCCESS && accW != NULL, "GetSecurityInfoExW err=%lu", (unsigned long)err);
    if (accW) {
        CHECK(accW->cEntries == 1 && accW->pPropertyAccessList != NULL, "accW cEntries");
        if (accW->cEntries >= 1 && accW->pPropertyAccessList) {
            CHECK((accW->pPropertyAccessList[0].fListFlags & 1u /* ACTRL_ACCESS_PROTECTED */) != 0,
                  "UNF-3 GetSecurityInfoExW fListFlags=0x%lx (want ACTRL_ACCESS_PROTECTED=1)",
                  (unsigned long)accW->pPropertyAccessList[0].fListFlags);
            CHECK(accW->pPropertyAccessList[0].pAccessEntryList &&
                  accW->pPropertyAccessList[0].pAccessEntryList->cEntries == 1,
                  "accW 1 ACE entry");
        }
        LocalFree(accW);
    }

    /* GetSecurityInfoExA MUST also preserve ACTRL_ACCESS_PROTECTED */
    TT_ACTRL_ALIST_A *accA = NULL;
    err = pGetExA(ev, 6, DACL_SECURITY_INFORMATION, NULL, NULL, &accA, NULL, NULL, NULL);
    CHECK(err == ERROR_SUCCESS && accA != NULL, "GetSecurityInfoExA err=%lu", (unsigned long)err);
    if (accA) {
        CHECK(accA->cEntries == 1 && accA->pPropertyAccessList &&
              (accA->pPropertyAccessList[0].fListFlags & 1u) != 0,
              "UNF-3 GetSecurityInfoExA fListFlags=0x%lx (want 1)",
              accA->pPropertyAccessList ? (unsigned long)accA->pPropertyAccessList[0].fListFlags : 0ul);
        LocalFree(accA);
    }

    /* Unprotected DACL -> fListFlags must be 0 */
    err = pSetSec(ev, 6, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                  NULL, NULL, dacl, NULL);
    CHECK(err == ERROR_SUCCESS, "SetSecurityInfo UNPROTECTED_DACL err=%lu", (unsigned long)err);
    accW = NULL;
    err = pGetExW(ev, 6, DACL_SECURITY_INFORMATION, NULL, NULL, &accW, NULL, NULL, NULL);
    CHECK(err == ERROR_SUCCESS && accW != NULL, "GetSecurityInfoExW unprotected err=%lu", (unsigned long)err);
    if (accW) {
        CHECK(accW->pPropertyAccessList && accW->pPropertyAccessList[0].fListFlags == 0,
              "GetSecurityInfoExW unprotected fListFlags=0x%lx (want 0)",
              accW->pPropertyAccessList ? (unsigned long)accW->pPropertyAccessList[0].fListFlags : 0xFFul);
        LocalFree(accW);
    }

    /* ConvertSecurityDescriptorToAccessW parity check (protected SD) */
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE);
    SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
    accW = NULL;
    err = pConvW(NULL, 1, &sd, &accW, NULL, NULL, NULL);
    CHECK(err == ERROR_SUCCESS && accW != NULL, "ConvertSecurityDescriptorToAccessW err=%lu", (unsigned long)err);
    if (accW) {
        CHECK(accW->pPropertyAccessList && (accW->pPropertyAccessList[0].fListFlags & 1u) != 0,
              "ConvertSDToAccessW fListFlags=0x%lx (want 1)",
              accW->pPropertyAccessList ? (unsigned long)accW->pPropertyAccessList[0].fListFlags : 0ul);
        LocalFree(accW);
    }

    CloseHandle(ev);
}

/* =========================================================================
 * 3. UNF-4: WinRT StorageFolder DeleteAsync & CreateFolderAsync(ReplaceExisting)
 *           must NOT traverse root FILE_ATTRIBUTE_REPARSE_POINT symlinks
 * ========================================================================= */
typedef void *HSTRING_C;

typedef struct IUnkVtblC {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtblC;

typedef struct IInspVtblC {
    IUnkVtblC unk;
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_C *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspVtblC;

typedef struct IStorageFolderStaticsVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *GetFolderFromPathAsync)(void *, HSTRING_C, void **);
} IStorageFolderStaticsVtblC;
typedef struct { const IStorageFolderStaticsVtblC *v; } IStorageFolderStaticsC;

typedef struct IAsyncOpPtrVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} IAsyncOpPtrVtblC;
typedef struct { const IAsyncOpPtrVtblC *v; } IAsyncOpPtrC;

typedef struct IAsyncActionVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *);
} IAsyncActionVtblC;
typedef struct { const IAsyncActionVtblC *v; } IAsyncActionC;

typedef struct IStorageFolderVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *CreateFileAsyncOverloadDefaultOptions)(void *, HSTRING_C, void **);
    HRESULT (WINAPI *CreateFileAsync)(void *, HSTRING_C, int32_t, void **);
    HRESULT (WINAPI *CreateFolderAsyncOverloadDefaultOptions)(void *, HSTRING_C, void **);
    HRESULT (WINAPI *CreateFolderAsync)(void *, HSTRING_C, int32_t, void **);
    HRESULT (WINAPI *GetFileAsync)(void *, HSTRING_C, void **);
    HRESULT (WINAPI *GetFolderAsync)(void *, HSTRING_C, void **);
    HRESULT (WINAPI *GetItemAsync)(void *, HSTRING_C, void **);
    HRESULT (WINAPI *GetFilesAsync)(void *, void **);
    HRESULT (WINAPI *GetFoldersAsync)(void *, void **);
    HRESULT (WINAPI *GetItemsAsync)(void *, void **);
} IStorageFolderVtblC;
typedef struct { const IStorageFolderVtblC *v; } IStorageFolderC;

typedef struct IStorageItemVtblC {
    IInspVtblC base;
    HRESULT (WINAPI *RenameAsyncOverloadDefaultOptions)(void *, HSTRING_C, void **);
    HRESULT (WINAPI *RenameAsync)(void *, HSTRING_C, int32_t, void **);
    HRESULT (WINAPI *DeleteAsyncOverloadDefaultOptions)(void *, void **);
    HRESULT (WINAPI *DeleteAsync)(void *, int32_t, void **);
    HRESULT (WINAPI *GetBasicPropertiesAsync)(void *, void **);
    HRESULT (WINAPI *get_Name)(void *, HSTRING_C *);
    HRESULT (WINAPI *get_Path)(void *, HSTRING_C *);
    HRESULT (WINAPI *get_Attributes)(void *, uint32_t *);
    HRESULT (WINAPI *get_DateCreated)(void *, int64_t *);
    HRESULT (WINAPI *IsOfType)(void *, uint32_t, uint8_t *);
} IStorageItemVtblC;
typedef struct { const IStorageItemVtblC *v; } IStorageItemC;

static const GUID kIID_IStorageFolderStatics = { 0x08f327ff, 0x85d5, 0x48b9, { 0xae, 0xe9, 0x28, 0x51, 0x1e, 0x33, 0x9f, 0x9f } };
static const GUID kIID_IStorageItem          = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd, 0xe8, 0x8b, 0x10, 0x45, 0x7a, 0x7f, 0x30 } };
static const GUID kIID_IStorageFolder        = { 0x72d1cb78, 0xb3ef, 0x4f75, { 0xa8, 0x0b, 0x6f, 0xd9, 0xda, 0xe2, 0x94, 0x4b } };

static void write_canary(const WCHAR *path)
{
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create canary");
    if (f != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(f, "SAFE", 4, &nw, NULL);
        CloseHandle(f);
    }
}

static void test_unf4_winrt_reparse_delete(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "combase loaded");
    if (!combase) return;

    typedef HRESULT (WINAPI *fn_RoInitialize)(int);
    typedef void    (WINAPI *fn_RoUninitialize)(void);
    typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(HSTRING_C, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_WindowsCreateString)(const WCHAR *, UINT32, HSTRING_C *);
    typedef HRESULT (WINAPI *fn_WindowsDeleteString)(HSTRING_C);

    fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(combase, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)GetProcAddress(combase, "RoUninitialize");
    fn_RoGetActivationFactory pRoGetAct = (fn_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
    fn_WindowsCreateString pCreateStr = (fn_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
    fn_WindowsDeleteString pDeleteStr = (fn_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoGetAct && pCreateStr && pDeleteStr, "combase WinRT procs");
    if (!pRoInit || !pRoUninit || !pRoGetAct || !pCreateStr || !pDeleteStr) return;

    HRESULT init_hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);

    WCHAR tmp[MAX_PATH], base[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(base, MAX_PATH, L"%sunf4_reparse_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);

    WCHAR target1[MAX_PATH], canary1[MAX_PATH], link1[MAX_PATH];
    WCHAR target2[MAX_PATH], canary2[MAX_PATH], link2[MAX_PATH];
    WCHAR realdir[MAX_PATH], realsub[MAX_PATH], realfile[MAX_PATH];
    _snwprintf(target1, MAX_PATH, L"%s\\target1", base);
    _snwprintf(canary1, MAX_PATH, L"%s\\target1\\keep1.txt", base);
    _snwprintf(link1,   MAX_PATH, L"%s\\link1", base);
    _snwprintf(target2, MAX_PATH, L"%s\\target2", base);
    _snwprintf(canary2, MAX_PATH, L"%s\\target2\\keep2.txt", base);
    _snwprintf(link2,   MAX_PATH, L"%s\\link2", base);
    _snwprintf(realdir, MAX_PATH, L"%s\\realdir", base);
    _snwprintf(realsub, MAX_PATH, L"%s\\realdir\\sub", base);
    _snwprintf(realfile,MAX_PATH, L"%s\\realdir\\sub\\f.txt", base);

    CreateDirectoryW(target1, NULL);
    write_canary(canary1);
    CHECK(CreateSymbolicLinkW(link1, target1, 0x3 /* DIRECTORY | ALLOW_UNPRIVILEGED */),
          "CreateSymbolicLinkW link1 err=%lu", (unsigned long)GetLastError());

    CreateDirectoryW(target2, NULL);
    write_canary(canary2);
    CHECK(CreateSymbolicLinkW(link2, target2, 0x3),
          "CreateSymbolicLinkW link2 err=%lu", (unsigned long)GetLastError());

    CreateDirectoryW(realdir, NULL);
    CreateDirectoryW(realsub, NULL);
    write_canary(realfile);

    HSTRING_C cls = NULL;
    pCreateStr(L"Windows.Storage.StorageFolder", 29, &cls);
    IStorageFolderStaticsC *sfs = NULL;
    HRESULT hr = pRoGetAct(cls, &kIID_IStorageFolderStatics, (void **)&sfs);
    pDeleteStr(cls);
    CHECK(SUCCEEDED(hr) && sfs != NULL, "RoGetActivationFactory StorageFolder hr=0x%08lx", (unsigned long)hr);

    if (sfs) {
        /* 3a. DeleteAsync on a StorageFolder opened on a directory symlink MUST NOT delete target contents */
        HSTRING_C hp1 = NULL;
        pCreateStr(link1, (UINT32)wcslen(link1), &hp1);
        void *op_raw = NULL;
        hr = sfs->v->GetFolderFromPathAsync(sfs, hp1, &op_raw);
        pDeleteStr(hp1);
        CHECK(SUCCEEDED(hr) && op_raw != NULL, "GetFolderFromPathAsync(link1) hr=0x%08lx", (unsigned long)hr);
        if (op_raw) {
            IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_raw;
            void *fld_raw = NULL;
            hr = op->v->GetResults(op, &fld_raw);
            op->v->base.unk.Release(op);
            CHECK(SUCCEEDED(hr) && fld_raw != NULL, "GetResults(link1) hr=0x%08lx", (unsigned long)hr);
            if (fld_raw) {
                IStorageItemC *item = NULL;
                IStorageFolderC *fld = (IStorageFolderC *)fld_raw;
                hr = fld->v->base.unk.QueryInterface(fld, &kIID_IStorageItem, (void **)&item);
                fld->v->base.unk.Release(fld);
                CHECK(SUCCEEDED(hr) && item != NULL, "QI IStorageItem hr=0x%08lx", (unsigned long)hr);
                if (item) {
                    void *act_raw = NULL;
                    hr = item->v->DeleteAsyncOverloadDefaultOptions(item, &act_raw);
                    item->v->base.unk.Release(item);
                    CHECK(SUCCEEDED(hr) && act_raw != NULL, "DeleteAsync(link1) hr=0x%08lx", (unsigned long)hr);
                    if (act_raw) {
                        IAsyncActionC *act = (IAsyncActionC *)act_raw;
                        hr = act->v->GetResults(act);
                        act->v->base.unk.Release(act);
                        CHECK(SUCCEEDED(hr), "DeleteAsync(link1) GetResults hr=0x%08lx", (unsigned long)hr);
                    }
                }
            }
        }
        CHECK(GetFileAttributesW(link1) == INVALID_FILE_ATTRIBUTES, "3a link1 itself removed");
        CHECK(GetFileAttributesW(canary1) != INVALID_FILE_ATTRIBUTES,
              "UNF-4 3a DeleteAsync on directory symlink WIPED target canary1!");

        /* 3b. CreateFolderAsync(L"link2", ReplaceExisting=1) on parent MUST NOT wipe link2's target */
        HSTRING_C hp_base = NULL;
        pCreateStr(base, (UINT32)wcslen(base), &hp_base);
        op_raw = NULL;
        hr = sfs->v->GetFolderFromPathAsync(sfs, hp_base, &op_raw);
        pDeleteStr(hp_base);
        if (SUCCEEDED(hr) && op_raw) {
            IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_raw;
            void *base_fld_raw = NULL;
            hr = op->v->GetResults(op, &base_fld_raw);
            op->v->base.unk.Release(op);
            if (SUCCEEDED(hr) && base_fld_raw) {
                IStorageFolderC *bfld = NULL;
                IStorageItemC *tmp_i = (IStorageItemC *)base_fld_raw;
                hr = tmp_i->v->base.unk.QueryInterface(tmp_i, &kIID_IStorageFolder, (void **)&bfld);
                tmp_i->v->base.unk.Release(tmp_i);
                if (SUCCEEDED(hr) && bfld) {
                    HSTRING_C hname = NULL;
                    pCreateStr(L"link2", 5, &hname);
                    void *cop_raw = NULL;
                    hr = bfld->v->CreateFolderAsync(bfld, hname, 1 /* ReplaceExisting */, &cop_raw);
                    pDeleteStr(hname);
                    bfld->v->base.unk.Release(bfld);
                    CHECK(SUCCEEDED(hr) && cop_raw != NULL, "CreateFolderAsync ReplaceExisting hr=0x%08lx", (unsigned long)hr);
                    if (cop_raw) {
                        IAsyncOpPtrC *cop = (IAsyncOpPtrC *)cop_raw;
                        void *nf = NULL;
                        cop->v->GetResults(cop, &nf);
                        if (nf) ((IStorageFolderC *)nf)->v->base.unk.Release(nf);
                        cop->v->base.unk.Release(cop);
                    }
                }
            }
        }
        CHECK(GetFileAttributesW(canary2) != INVALID_FILE_ATTRIBUTES,
              "UNF-4 3b CreateFolderAsync(ReplaceExisting) over symlink WIPED target canary2!");

        /* 3c. Normal real nested folder DeleteAsync still deletes tree completely */
        HSTRING_C hp_real = NULL;
        pCreateStr(realdir, (UINT32)wcslen(realdir), &hp_real);
        op_raw = NULL;
        hr = sfs->v->GetFolderFromPathAsync(sfs, hp_real, &op_raw);
        pDeleteStr(hp_real);
        if (SUCCEEDED(hr) && op_raw) {
            IAsyncOpPtrC *op = (IAsyncOpPtrC *)op_raw;
            void *rf_raw = NULL;
            hr = op->v->GetResults(op, &rf_raw);
            op->v->base.unk.Release(op);
            if (SUCCEEDED(hr) && rf_raw) {
                IStorageItemC *item = NULL;
                IStorageFolderC *rf = (IStorageFolderC *)rf_raw;
                hr = rf->v->base.unk.QueryInterface(rf, &kIID_IStorageItem, (void **)&item);
                rf->v->base.unk.Release(rf);
                if (SUCCEEDED(hr) && item) {
                    void *act_raw = NULL;
                    hr = item->v->DeleteAsyncOverloadDefaultOptions(item, &act_raw);
                    item->v->base.unk.Release(item);
                    if (SUCCEEDED(hr) && act_raw) {
                        IAsyncActionC *act = (IAsyncActionC *)act_raw;
                        CHECK(SUCCEEDED(act->v->GetResults(act)), "3c realdir DeleteAsync succeeded");
                        act->v->base.unk.Release(act);
                    }
                }
            }
        }
        CHECK(GetFileAttributesW(realdir) == INVALID_FILE_ATTRIBUTES, "3c realdir fully removed");
        sfs->v->base.unk.Release(sfs);
    }

    /* Cleanup */
    DeleteFileW(canary1); RemoveDirectoryW(target1); RemoveDirectoryW(link1);
    DeleteFileW(canary2); RemoveDirectoryW(target2); RemoveDirectoryW(link2);
    DeleteFileW(realfile); RemoveDirectoryW(realsub); RemoveDirectoryW(realdir);
    RemoveDirectoryW(base);

    if (SUCCEEDED(init_hr)) pRoUninit();
}

/* =========================================================================
 * 4. UNF-6: TOCTOU-safe SID probing in kernelbase_appmodel_ext,
 *           kernelbase_win10_sec, kernelbase_state_ext
 * ========================================================================= */
static volatile BYTE g_race_sid[68];
static volatile LONG g_race_stop = 0;

static DWORD WINAPI sid_mutator_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0)) {
        g_race_sid[1] = 2;
        g_race_sid[1] = 20; /* invalid SubAuthorityCount > 15 */
    }
    return 0;
}

static void test_unf6_sid_toctou(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase loaded");
    if (!kb) return;

    typedef HRESULT (WINAPI *fn_AppContainerRegisterSid)(PSID, PCWSTR, PCWSTR);
    typedef HRESULT (WINAPI *fn_AppContainerUnregisterSid)(PSID);
    typedef BOOL    (WINAPI *fn_CheckTokenCapability)(HANDLE, PSID, BOOL *);
    typedef HANDLE  (WINAPI *fn_OpenStateExplicitForUserSid)(PSID, PCWSTR);
    typedef BOOL    (WINAPI *fn_CloseState)(HANDLE);

    fn_AppContainerRegisterSid pReg = (fn_AppContainerRegisterSid)GetProcAddress(kb, "AppContainerRegisterSid");
    fn_AppContainerUnregisterSid pUnreg = (fn_AppContainerUnregisterSid)GetProcAddress(kb, "AppContainerUnregisterSid");
    fn_CheckTokenCapability pCap = (fn_CheckTokenCapability)GetProcAddress(kb, "CheckTokenCapability");
    fn_OpenStateExplicitForUserSid pOpenState = (fn_OpenStateExplicitForUserSid)GetProcAddress(kb, "OpenStateExplicitForUserSid");
    fn_CloseState pCloseState = (fn_CloseState)GetProcAddress(kb, "CloseState");
    CHECK(pReg && pUnreg && pCap && pOpenState, "kernelbase SID procs");
    if (!pReg || !pUnreg || !pCap || !pOpenState) return;

    /* Valid AppContainer SID: S-1-15-2-991440 */
    BYTE clean_sid[16] = { 1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 0xF0, 0x20, 0x0F, 0x00 };
    memset((void *)g_race_sid, 0, sizeof(g_race_sid));
    memcpy((void *)g_race_sid, clean_sid, sizeof(clean_sid));

    /* Sanity: CheckTokenCapability error parity */
    BOOL has_cap = TRUE;
    SetLastError(0);
    CHECK(!pCap(NULL, NULL, &has_cap) && GetLastError() == ERROR_INVALID_PARAMETER, "CheckTokenCapability NULL SID");
    SetLastError(0);
    CHECK(!pCap(NULL, (PSID)(uintptr_t)0x1234, &has_cap) && GetLastError() == ERROR_NOACCESS, "CheckTokenCapability bad ptr");
    BYTE bad_rev[12] = { 2, 1, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0 };
    SetLastError(0);
    CHECK(!pCap(NULL, bad_rev, &has_cap) && GetLastError() == ERROR_INVALID_SID, "CheckTokenCapability rev=2");

    /* Race test: mutator flips g_race_sid[1] between 2 (valid 16B) and 20 (invalid >15).
     * 4a. AppContainerRegisterSid must NEVER register a torn SID (where out[1]==20).
     * 4b. OpenStateExplicitForUserSid must NEVER fail with GetLastError()==0 on torn SID. */
    g_race_stop = 0;
    HANDLE mut = CreateThread(NULL, 0, sid_mutator_thread, NULL, 0, NULL);
    CHECK(mut != NULL, "CreateThread mutator");
    if (mut) {
        int torn_reg = 0;
        int state_bad_err = 0;
        DWORD t0 = GetTickCount();
        for (int i = 0; i < 60000 && (GetTickCount() - t0) < 250; i++) {
            HRESULT hr = pReg((PSID)g_race_sid, L"unf6_mon", L"unf6_disp");
            if (SUCCEEDED(hr)) {
                HRESULT uhr = pUnreg(clean_sid);
                if (FAILED(uhr)) {
                    torn_reg++;
                    break;
                }
            }
        }
        t0 = GetTickCount();
        for (int i = 0; i < 40000 && (GetTickCount() - t0) < 250; i++) {
            SetLastError(0);
            HANDLE sh = pOpenState((PSID)g_race_sid, L""); /* empty PFN fails fast after probe_sid_to_u16 */
            if (sh) {
                if (pCloseState) pCloseState(sh);
            } else {
                DWORD le = GetLastError();
                if (le != ERROR_INVALID_SID && le != ERROR_INVALID_PARAMETER) {
                    state_bad_err++;
                    break;
                }
            }
        }
        InterlockedExchange(&g_race_stop, 1);
        WaitForSingleObject(mut, 5000);
        CloseHandle(mut);
        CHECK(torn_reg == 0, "UNF-6 4a AppContainerRegisterSid registered a torn SID (%d)!", torn_reg);
        CHECK(state_bad_err == 0, "UNF-6 4b OpenStateExplicitForUserSid failed with bogus err=0 (%d)!", state_bad_err);
    }
}

/* =========================================================================
 * 5. DLS-11: nt_thread_prio & thread_boost_map must check !t->finished and
 *            key by monotonic serial (no zombie entries after thread exit)
 * ========================================================================= */
static DWORD WINAPI noop_worker(void *ev)
{
    if (ev) WaitForSingleObject((HANDLE)ev, 5000);
    return 0;
}

static void test_dls11_thread_prio_finished(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll loaded");
    if (!ntdll) return;

    typedef NTSTATUS (WINAPI *fn_NtSetInformationThread)(HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS (WINAPI *fn_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    fn_NtSetInformationThread pNtSet = (fn_NtSetInformationThread)GetProcAddress(ntdll, "NtSetInformationThread");
    fn_NtQueryInformationThread pNtQuery = (fn_NtQueryInformationThread)GetProcAddress(ntdll, "NtQueryInformationThread");
    CHECK(pNtSet && pNtQuery, "NtSet/QueryInformationThread");
    if (!pNtSet || !pNtQuery) return;

    /* 5a. Live thread: NtSetInformationThread(ThreadPriority) & SetThreadPriorityBoost work */
    HANDLE gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE h_live = CreateThread(NULL, 0, noop_worker, gate, 0, NULL);
    CHECK(gate && h_live, "live worker created");
    if (gate && h_live) {
        LONG p14 = 14;
        NTSTATUS st = pNtSet(h_live, 2 /* ThreadPriority */, &p14, sizeof(p14));
        CHECK(st == ST_SUCCESS, "5a live NtSetInformationThread(ThreadPriority=14) st=0x%08lx", (unsigned long)st);
        TT_THREAD_BASIC_INFO tbi;
        memset(&tbi, 0, sizeof(tbi));
        st = pNtQuery(h_live, 0 /* ThreadBasicInformation */, &tbi, sizeof(tbi), NULL);
        CHECK(st == ST_SUCCESS && tbi.Priority == 14, "5a live query prio=%ld (want 14)", (long)tbi.Priority);

        BOOL boost = FALSE;
        CHECK(SetThreadPriorityBoost(h_live, TRUE), "5a live SetThreadPriorityBoost(TRUE)");
        CHECK(GetThreadPriorityBoost(h_live, &boost) && boost == TRUE, "5a live boost=%d (want 1)", (int)boost);

        /* Release thread and wait for exit */
        SetEvent(gate);
        CHECK(WaitForSingleObject(h_live, 5000) == WAIT_OBJECT_0, "5a worker exited");

        /* After exit, nt_thread_prio was cleared on drop_live -> back to base prio (8) */
        memset(&tbi, 0, sizeof(tbi));
        st = pNtQuery(h_live, 0, &tbi, sizeof(tbi), NULL);
        CHECK(st == ST_SUCCESS && tbi.Priority == 8, "5a post-exit prio=%ld (want 8)", (long)tbi.Priority);
        CloseHandle(h_live);
        CloseHandle(gate);
    }

    /* 5b. Exited thread: NtSetInformationThread(ThreadPriority) and SetThreadPriorityBoost
     *     MUST NOT insert zombie entries into nt_thread_prio or thread_boost_map! */
    HANDLE h_dead = CreateThread(NULL, 0, noop_worker, NULL, 0, NULL);
    CHECK(h_dead != NULL, "5b dead worker created");
    if (h_dead) {
        CHECK(WaitForSingleObject(h_dead, 5000) == WAIT_OBJECT_0, "5b dead worker exited");

        TT_THREAD_BASIC_INFO tbi0, tbi1;
        memset(&tbi0, 0, sizeof(tbi0));
        memset(&tbi1, 0, sizeof(tbi1));
        CHECK(pNtQuery(h_dead, 0, &tbi0, sizeof(tbi0), NULL) == ST_SUCCESS, "5b pre-set query");

        LONG p14 = 14;
        NTSTATUS st = pNtSet(h_dead, 2 /* ThreadPriority */, &p14, sizeof(p14));
        CHECK(st == ST_SUCCESS, "5b dead NtSetInformationThread st=0x%08lx", (unsigned long)st);
        CHECK(pNtQuery(h_dead, 0, &tbi1, sizeof(tbi1), NULL) == ST_SUCCESS, "5b post-set query");
        CHECK(tbi1.Priority == tbi0.Priority,
              "DLS-11 5b zombie nt_thread_prio inserted on exited thread! prio=%ld (want %ld)",
              (long)tbi1.Priority, (long)tbi0.Priority);

        BOOL boost = TRUE;
        CHECK(SetThreadPriorityBoost(h_dead, TRUE), "5b dead SetThreadPriorityBoost");
        CHECK(GetThreadPriorityBoost(h_dead, &boost) && boost == FALSE,
              "DLS-11 5b zombie thread_boost_map inserted on exited thread! boost=%d (want 0)", (int)boost);

        CloseHandle(h_dead);
    }
}

int main(void)
{
    test_unf1_sd_oa_probe();
    test_unf3_actrl_protected();
    test_unf4_winrt_reparse_delete();
    test_unf6_sid_toctou();
    test_dls11_thread_prio_finished();

    if (g_fails) {
        fprintf(stderr, "TEST_H7_UNIFY_DRIFT_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H7_UNIFY_DRIFT_1440 all OK\n");
    return 0;
}
