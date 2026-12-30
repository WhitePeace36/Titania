/*
 * Regression test for H47-P1 security_objects ValidAccessMask & GenericAll parity:
 *   1. KeyedEvent (TT_CK_KEYED_EVENT): GenericAll=0x000F0003 (no SYNCHRONIZE),
 *      ValidAccessMask=0x001F0003 (explicit SYNCHRONIZE allowed; bit 0x4 denied).
 *   2. WaitCompletionPacket (TT_WCP_KIND): GenericAll=0x000F0001 (no SYNCHRONIZE),
 *      ValidAccessMask=0x001F0001 (explicit SYNCHRONIZE allowed; bit 0x2 denied).
 *   3. KTM TmTm (0x000F003F) and TmEn (0x000F001F): SYNCHRONIZE rejected on open,
 *      Win11 ALL_ACCESS accepted.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS_;
#define ST_SUCCESS           ((NTSTATUS_)0x00000000)
#define ST_OBJ_NAME_EXISTS   ((NTSTATUS_)0x40000000)
#define ST_ACCESS_DENIED     ((NTSTATUS_)0xC0000022)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} US_;

typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    US_   *ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} OA_;

typedef struct {
    ULONG Attributes;
    ULONG GrantedAccess;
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

typedef NTSTATUS_ (WINAPI *fn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_NtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateKeyedEvent)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtOpenKeyedEvent)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateTM)(HANDLE *, ACCESS_MASK, OA_ *, US_ *, ULONG, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtOpenTM)(HANDLE *, ACCESS_MASK, OA_ *, US_ *, GUID *, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtCreateRM)(HANDLE *, ACCESS_MASK, HANDLE, GUID *, OA_ *, ULONG, US_ *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateTx)(HANDLE *, ACCESS_MASK, OA_ *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, US_ *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateEn)(HANDLE *, ACCESS_MASK, HANDLE, HANDLE, OA_ *, ULONG, ULONG, PVOID);
typedef NTSTATUS_ (WINAPI *fn_NtOpenEn)(HANDLE *, ACCESS_MASK, HANDLE, GUID *, OA_ *);

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

static fn_NtQueryObject pNtQueryObject;
static fn_NtWaitForSingleObject pNtWaitForSingleObject;

static ULONG query_granted(HANDLE h)
{
    OBJ_BASIC_INFO_ bi;
    ULONG ret = 0;
    memset(&bi, 0, sizeof bi);
    if (pNtQueryObject(h, 0 /* ObjectBasicInformation */, &bi, sizeof bi, &ret) != ST_SUCCESS)
        return 0xFFFFFFFFu;
    return bi.GrantedAccess;
}

static PSECURITY_DESCRIPTOR make_sd(DWORD mask)
{
    static const SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world = NULL;
    if (!AllocateAndInitializeSid((PSID_IDENTIFIER_AUTHORITY)&world_auth, 1, SECURITY_WORLD_RID,
                                  0, 0, 0, 0, 0, 0, 0, &world))
        return NULL;
    DWORD acl_sz = sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + GetLengthSid(world);
    PACL acl = (PACL)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, acl_sz);
    PSECURITY_DESCRIPTOR sd = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, SECURITY_DESCRIPTOR_MIN_LENGTH + acl_sz);
    if (!acl || !sd ||
        !InitializeAcl(acl, acl_sz, ACL_REVISION) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, mask, world) ||
        !InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE)) {
        if (acl) HeapFree(GetProcessHeap(), 0, acl);
        if (sd) HeapFree(GetProcessHeap(), 0, sd);
        FreeSid(world);
        return NULL;
    }
    /* Convert to self-relative so single HeapFree frees everything */
    DWORD rel_sz = 0;
    MakeSelfRelativeSD(sd, NULL, &rel_sz);
    PSECURITY_DESCRIPTOR rel = rel_sz ? HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, rel_sz) : NULL;
    if (!rel || !MakeSelfRelativeSD(sd, rel, &rel_sz)) {
        if (rel) HeapFree(GetProcessHeap(), 0, rel);
        rel = NULL;
    }
    HeapFree(GetProcessHeap(), 0, acl);
    HeapFree(GetProcessHeap(), 0, sd);
    FreeSid(world);
    return rel;
}

static void init_oa(OA_ *oa, US_ *us, WCHAR *name, ULONG attrs, PSECURITY_DESCRIPTOR sd)
{
    us->Length = (USHORT)(wcslen(name) * sizeof(WCHAR));
    us->MaximumLength = (USHORT)(us->Length + sizeof(WCHAR));
    us->Buffer = name;
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = us;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = sd;
}

static void test_keyed_event(HMODULE nt)
{
    fn_NtCreateKeyedEvent pCreate = (fn_NtCreateKeyedEvent)(void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    fn_NtOpenKeyedEvent pOpen = (fn_NtOpenKeyedEvent)(void *)GetProcAddress(nt, "NtOpenKeyedEvent");
    CHECK(pCreate && pOpen, "resolve KeyedEvent exports");
    if (!pCreate || !pOpen) return;

    WCHAR nm[96];
    swprintf(nm, 96, L"\\BaseNamedObjects\\H47SecObjKE_%lu", GetCurrentProcessId());
    US_ us; OA_ oa;
    init_oa(&oa, &us, nm, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL);

    HANDLE h1 = NULL, h2 = NULL;
    NTSTATUS_ st = pCreate(&h1, 0x000F0003u, &oa, 0);
    CHECK(st == ST_SUCCESS && h1, "create named KeyedEvent st=0x%08lx", (unsigned long)st);

    /* Explicit SYNCHRONIZE is in Win11 ValidAccessMask (0x001F0003) */
    st = pOpen(&h2, SYNCHRONIZE, &oa);
    CHECK(st == ST_SUCCESS && h2, "open KeyedEvent(SYNCHRONIZE) st=0x%08lx", (unsigned long)st);
    if (h2) {
        CHECK(query_granted(h2) == SYNCHRONIZE, "KeyedEvent(SYNCHRONIZE) granted=0x%lx", (unsigned long)query_granted(h2));
        CHECK(WaitForSingleObject(h2, 0) == WAIT_OBJECT_0, "wait KeyedEvent(SYNCHRONIZE)");
        CloseHandle(h2); h2 = NULL;
    }

    st = pOpen(&h2, 0x001F0003u, &oa);
    CHECK(st == ST_SUCCESS && h2, "open KeyedEvent(0x1F0003) st=0x%08lx", (unsigned long)st);
    if (h2) {
        CHECK(query_granted(h2) == 0x001F0003u, "KeyedEvent(0x1F0003) granted=0x%lx", (unsigned long)query_granted(h2));
        CloseHandle(h2); h2 = NULL;
    }

    /* MAXIMUM_ALLOWED and GENERIC_ALL map to 0x000F0003 (NO SYNCHRONIZE) */
    st = pOpen(&h2, MAXIMUM_ALLOWED, &oa);
    CHECK(st == ST_SUCCESS && h2, "open KeyedEvent(MAXIMUM_ALLOWED) st=0x%08lx", (unsigned long)st);
    if (h2) {
        ULONG g = query_granted(h2);
        CHECK(g == 0x000F0003u, "KeyedEvent(MAXIMUM_ALLOWED) granted=0x%lx want 0xF0003", (unsigned long)g);
        LARGE_INTEGER z = { 0 };
        CHECK(pNtWaitForSingleObject(h2, FALSE, &z) == ST_ACCESS_DENIED, "wait KeyedEvent(MAXIMUM_ALLOWED) denied");
        CloseHandle(h2); h2 = NULL;
    }

    st = pOpen(&h2, GENERIC_ALL, &oa);
    CHECK(st == ST_SUCCESS && h2, "open KeyedEvent(GENERIC_ALL) st=0x%08lx", (unsigned long)st);
    if (h2) {
        ULONG g = query_granted(h2);
        CHECK(g == 0x000F0003u, "KeyedEvent(GENERIC_ALL) granted=0x%lx want 0xF0003", (unsigned long)g);
        CloseHandle(h2); h2 = NULL;
    }

    /* Invalid specific bit 0x4 outside 0x001F0003 must be denied */
    st = pOpen(&h2, 0x00000004u, &oa);
    CHECK(st == ST_ACCESS_DENIED && !h2, "open KeyedEvent(0x4) st=0x%08lx", (unsigned long)st);

    /* OBJ_OPENIF mirrors open access check */
    oa.Attributes = 0x40 | 0x80 /* OBJ_OPENIF */;
    st = pCreate(&h2, SYNCHRONIZE, &oa, 0);
    CHECK(st == ST_OBJ_NAME_EXISTS && h2, "OBJ_OPENIF KeyedEvent(SYNCHRONIZE) st=0x%08lx", (unsigned long)st);
    if (h2) { CloseHandle(h2); h2 = NULL; }
    st = pCreate(&h2, 0x00000004u, &oa, 0);
    CHECK(st == ST_ACCESS_DENIED && !h2, "OBJ_OPENIF KeyedEvent(0x4) st=0x%08lx", (unsigned long)st);
    if (h1) CloseHandle(h1);

    /* Explicit SD with GENERIC_ALL maps to 0x000F0003 (excludes SYNCHRONIZE); explicit 0x001F0003 allows SYNCHRONIZE */
    PSECURITY_DESCRIPTOR sd_ga = make_sd(GENERIC_ALL);
    PSECURITY_DESCRIPTOR sd_sync = make_sd(0x001F0003u);
    CHECK(sd_ga && sd_sync, "build KeyedEvent SDs");
    if (sd_ga) {
        swprintf(nm, 96, L"\\BaseNamedObjects\\H47SecObjKE_GA_%lu", GetCurrentProcessId());
        init_oa(&oa, &us, nm, 0x40, sd_ga);
        h1 = NULL;
        CHECK(pCreate(&h1, 0x000F0003u, &oa, 0) == ST_SUCCESS && h1, "create KeyedEvent(SD GENERIC_ALL)");
        oa.SecurityDescriptor = NULL;
        st = pOpen(&h2, 0x000F0003u, &oa);
        CHECK(st == ST_SUCCESS && h2, "open KeyedEvent(SD GENERIC_ALL, 0xF0003) st=0x%08lx", (unsigned long)st);
        if (h2) { CloseHandle(h2); h2 = NULL; }
        st = pOpen(&h2, SYNCHRONIZE, &oa);
        CHECK(st == ST_ACCESS_DENIED && !h2, "open KeyedEvent(SD GENERIC_ALL, SYNCHRONIZE) denied st=0x%08lx", (unsigned long)st);
        if (h1) CloseHandle(h1);
        HeapFree(GetProcessHeap(), 0, sd_ga);
    }
    if (sd_sync) {
        swprintf(nm, 96, L"\\BaseNamedObjects\\H47SecObjKE_SY_%lu", GetCurrentProcessId());
        init_oa(&oa, &us, nm, 0x40, sd_sync);
        h1 = NULL;
        CHECK(pCreate(&h1, 0x000F0003u, &oa, 0) == ST_SUCCESS && h1, "create KeyedEvent(SD 0x1F0003)");
        oa.SecurityDescriptor = NULL;
        st = pOpen(&h2, SYNCHRONIZE, &oa);
        CHECK(st == ST_SUCCESS && h2, "open KeyedEvent(SD 0x1F0003, SYNCHRONIZE) st=0x%08lx", (unsigned long)st);
        if (h2) { CloseHandle(h2); h2 = NULL; }
        st = pOpen(&h2, 0x00000004u, &oa);
        CHECK(st == ST_ACCESS_DENIED && !h2, "open KeyedEvent(SD 0x1F0003, 0x4) denied st=0x%08lx", (unsigned long)st);
        if (h1) CloseHandle(h1);
        HeapFree(GetProcessHeap(), 0, sd_sync);
    }
}

static void test_wcp(HMODULE nt)
{
    fn_NtCreateWaitCompletionPacket pCreate =
        (fn_NtCreateWaitCompletionPacket)(void *)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    CHECK(pCreate != NULL, "resolve NtCreateWaitCompletionPacket");
    if (!pCreate) return;

    WCHAR nm[96];
    swprintf(nm, 96, L"\\BaseNamedObjects\\H47SecObjWcp_%lu", GetCurrentProcessId());
    US_ us; OA_ oa;
    init_oa(&oa, &us, nm, 0x40, NULL);

    HANDLE w1 = NULL, w2 = NULL;
    NTSTATUS_ st = pCreate(&w1, 0x000F0001u, &oa);
    CHECK(st == ST_SUCCESS && w1, "create named WCP st=0x%08lx", (unsigned long)st);

    oa.Attributes = 0x40 | 0x80 /* OBJ_OPENIF */;

    /* Invalid bit 0x2 (outside Win11 ValidAccessMask 0x001F0001) must be denied */
    st = pCreate(&w2, 0x00000002u, &oa);
    CHECK(st == ST_ACCESS_DENIED && !w2, "OBJ_OPENIF WCP(0x2) denied st=0x%08lx", (unsigned long)st);
    st = pCreate(&w2, 0x001F0003u, &oa);
    CHECK(st == ST_ACCESS_DENIED && !w2, "OBJ_OPENIF WCP(0x1F0003) denied st=0x%08lx", (unsigned long)st);

    /* Explicit SYNCHRONIZE & 0x001F0001 allowed */
    st = pCreate(&w2, SYNCHRONIZE, &oa);
    CHECK(st == ST_OBJ_NAME_EXISTS && w2, "OBJ_OPENIF WCP(SYNCHRONIZE) st=0x%08lx", (unsigned long)st);
    if (w2) {
        CHECK(query_granted(w2) == SYNCHRONIZE, "WCP(SYNCHRONIZE) granted=0x%lx", (unsigned long)query_granted(w2));
        CHECK(WaitForSingleObject(w2, 0) == WAIT_OBJECT_0, "wait WCP(SYNCHRONIZE)");
        CloseHandle(w2); w2 = NULL;
    }

    st = pCreate(&w2, 0x001F0001u, &oa);
    CHECK(st == ST_OBJ_NAME_EXISTS && w2, "OBJ_OPENIF WCP(0x1F0001) st=0x%08lx", (unsigned long)st);
    if (w2) {
        CHECK(query_granted(w2) == 0x001F0001u, "WCP(0x1F0001) granted=0x%lx", (unsigned long)query_granted(w2));
        CloseHandle(w2); w2 = NULL;
    }

    /* MAXIMUM_ALLOWED and GENERIC_ALL grant 0x000F0001 (no bit 0x2, no SYNCHRONIZE) */
    st = pCreate(&w2, MAXIMUM_ALLOWED, &oa);
    CHECK(st == ST_OBJ_NAME_EXISTS && w2, "OBJ_OPENIF WCP(MAXIMUM_ALLOWED) st=0x%08lx", (unsigned long)st);
    if (w2) {
        ULONG g = query_granted(w2);
        CHECK(g == 0x000F0001u, "WCP(MAXIMUM_ALLOWED) granted=0x%lx want 0xF0001", (unsigned long)g);
        CloseHandle(w2); w2 = NULL;
    }

    st = pCreate(&w2, GENERIC_ALL, &oa);
    CHECK(st == ST_OBJ_NAME_EXISTS && w2, "OBJ_OPENIF WCP(GENERIC_ALL) st=0x%08lx", (unsigned long)st);
    if (w2) {
        ULONG g = query_granted(w2);
        CHECK(g == 0x000F0001u, "WCP(GENERIC_ALL) granted=0x%lx want 0xF0001", (unsigned long)g);
        CloseHandle(w2); w2 = NULL;
    }
    if (w1) CloseHandle(w1);

    /* Explicit SD with GENERIC_ALL maps to 0x000F0001; explicit 0x001F0001 allows SYNCHRONIZE but denies 0x2 */
    PSECURITY_DESCRIPTOR sd_ga = make_sd(GENERIC_ALL);
    PSECURITY_DESCRIPTOR sd_sync = make_sd(0x001F0001u);
    CHECK(sd_ga && sd_sync, "build WCP SDs");
    if (sd_ga) {
        swprintf(nm, 96, L"\\BaseNamedObjects\\H47SecObjWcp_GA_%lu", GetCurrentProcessId());
        init_oa(&oa, &us, nm, 0x40, sd_ga);
        w1 = NULL;
        CHECK(pCreate(&w1, 0x000F0001u, &oa) == ST_SUCCESS && w1, "create WCP(SD GENERIC_ALL)");
        oa.Attributes = 0x40 | 0x80;
        oa.SecurityDescriptor = NULL;
        st = pCreate(&w2, 0x000F0001u, &oa);
        CHECK(st == ST_OBJ_NAME_EXISTS && w2, "OBJ_OPENIF WCP(SD GENERIC_ALL, 0xF0001) st=0x%08lx", (unsigned long)st);
        if (w2) { CloseHandle(w2); w2 = NULL; }
        st = pCreate(&w2, SYNCHRONIZE, &oa);
        CHECK(st == ST_ACCESS_DENIED && !w2, "OBJ_OPENIF WCP(SD GENERIC_ALL, SYNCHRONIZE) denied st=0x%08lx", (unsigned long)st);
        st = pCreate(&w2, 0x00000002u, &oa);
        CHECK(st == ST_ACCESS_DENIED && !w2, "OBJ_OPENIF WCP(SD GENERIC_ALL, 0x2) denied st=0x%08lx", (unsigned long)st);
        if (w1) CloseHandle(w1);
        HeapFree(GetProcessHeap(), 0, sd_ga);
    }
    if (sd_sync) {
        swprintf(nm, 96, L"\\BaseNamedObjects\\H47SecObjWcp_SY_%lu", GetCurrentProcessId());
        init_oa(&oa, &us, nm, 0x40, sd_sync);
        w1 = NULL;
        CHECK(pCreate(&w1, 0x000F0001u, &oa) == ST_SUCCESS && w1, "create WCP(SD 0x1F0001)");
        oa.Attributes = 0x40 | 0x80;
        oa.SecurityDescriptor = NULL;
        st = pCreate(&w2, SYNCHRONIZE, &oa);
        CHECK(st == ST_OBJ_NAME_EXISTS && w2, "OBJ_OPENIF WCP(SD 0x1F0001, SYNCHRONIZE) st=0x%08lx", (unsigned long)st);
        if (w2) { CloseHandle(w2); w2 = NULL; }
        st = pCreate(&w2, 0x00000002u, &oa);
        CHECK(st == ST_ACCESS_DENIED && !w2, "OBJ_OPENIF WCP(SD 0x1F0001, 0x2) denied st=0x%08lx", (unsigned long)st);
        if (w1) CloseHandle(w1);
        HeapFree(GetProcessHeap(), 0, sd_sync);
    }
}

static void test_ktm_masks(HMODULE nt)
{
    fn_NtCreateTM pCrTM = (fn_NtCreateTM)(void *)GetProcAddress(nt, "NtCreateTransactionManager");
    fn_NtOpenTM   pOpTM = (fn_NtOpenTM)(void *)GetProcAddress(nt, "NtOpenTransactionManager");
    fn_NtCreateRM pCrRM = (fn_NtCreateRM)(void *)GetProcAddress(nt, "NtCreateResourceManager");
    fn_NtCreateTx pCrTx = (fn_NtCreateTx)(void *)GetProcAddress(nt, "NtCreateTransaction");
    fn_NtCreateEn pCrEn = (fn_NtCreateEn)(void *)GetProcAddress(nt, "NtCreateEnlistment");
    fn_NtOpenEn   pOpEn = (fn_NtOpenEn)(void *)GetProcAddress(nt, "NtOpenEnlistment");
    CHECK(pCrTM && pOpTM && pCrRM && pCrTx && pCrEn && pOpEn, "resolve KTM exports");
    if (!pCrTM || !pOpTM || !pCrRM || !pCrTx || !pCrEn || !pOpEn) return;

    WCHAR nm[96];
    swprintf(nm, 96, L"\\BaseNamedObjects\\H47SecObjTm_%lu", GetCurrentProcessId());
    US_ us; OA_ oa;
    init_oa(&oa, &us, nm, 0x40, NULL);

    HANDLE hTM = NULL, hTM2 = NULL;
    CHECK(pCrTM(&hTM, 0x000F003Fu, &oa, NULL, 1 /* VOLATILE */, 0) == ST_SUCCESS && hTM, "create TM");
    CHECK(pOpTM(&hTM2, 0x001F003Fu, &oa, NULL, NULL, 0) == ST_ACCESS_DENIED && !hTM2, "open TM with SYNCHRONIZE denied");
    CHECK(pOpTM(&hTM2, 0x000F003Fu, &oa, NULL, NULL, 0) == ST_SUCCESS && hTM2, "open TM with 0x000F003F succeeds");
    if (hTM2) CloseHandle(hTM2);

    GUID rm_id = { 0x47470001u, 0x1440, 0x4000, { 0x80, 1, 2, 3, 4, 5, 6, 7 } };
    GUID tx_id = { 0x47470002u, 0x1440, 0x4000, { 0x80, 1, 2, 3, 4, 5, 6, 8 } };
    GUID en_id = { 0x47470003u, 0x1440, 0x4000, { 0x80, 1, 2, 3, 4, 5, 6, 9 } };
    HANDLE hRM = NULL, hTx = NULL, hEn = NULL, hEn2 = NULL;
    CHECK(pCrRM(&hRM, 0x001F007Fu, hTM, &rm_id, NULL, 1 /* VOLATILE */, NULL) == ST_SUCCESS && hRM, "create RM");
    CHECK(pCrTx(&hTx, 0x001F003Fu, NULL, &tx_id, NULL, 0, 0, 0, NULL, NULL) == ST_SUCCESS && hTx, "create Tx");
    CHECK(pCrEn(&hEn, 0x000F001Fu, hRM, hTx, NULL, 0, 0xFFFF, (void *)(uintptr_t)0x123) == ST_SUCCESS && hEn, "create En");
    (void)en_id;
    /* GetEnlistmentId via ktmw32 */
    HMODULE ktm = LoadLibraryA("ktmw32.dll");
    typedef BOOL (WINAPI *fn_GetEnId)(HANDLE, GUID *);
    fn_GetEnId pGetEnId = ktm ? (fn_GetEnId)(void *)GetProcAddress(ktm, "GetEnlistmentId") : NULL;
    if (pGetEnId && pGetEnId(hEn, &en_id)) {
        CHECK(pOpEn(&hEn2, 0x001F001Fu, hRM, &en_id, NULL) == ST_ACCESS_DENIED && !hEn2, "open En with SYNCHRONIZE denied");
        CHECK(pOpEn(&hEn2, 0x000F001Fu, hRM, &en_id, NULL) == ST_SUCCESS && hEn2, "open En with 0x000F001F succeeds");
        if (hEn2) CloseHandle(hEn2);
    }
    if (ktm) FreeLibrary(ktm);
    if (hEn) CloseHandle(hEn);
    if (hTx) CloseHandle(hTx);
    if (hRM) CloseHandle(hRM);
    if (hTM) CloseHandle(hTM);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryObject = (fn_NtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    pNtWaitForSingleObject = (fn_NtWaitForSingleObject)(void *)GetProcAddress(nt, "NtWaitForSingleObject");
    CHECK(pNtQueryObject && pNtWaitForSingleObject, "resolve NtQueryObject/NtWaitForSingleObject");
    if (pNtQueryObject && pNtWaitForSingleObject) {
        test_keyed_event(nt);
        test_wcp(nt);
        test_ktm_masks(nt);
    }
    if (!g_fails) printf("TEST_H47_P1_SECOBJ_TESTS_1440 OK\n");
    return g_fails ? 1 : 0;
}
