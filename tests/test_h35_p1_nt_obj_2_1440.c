/*
 * Bug Hunt 35 P1 Batch (ntdll_obj + ntdll_syscalls_ext) regression test:
 *  1. H35-ABI-01:
 *     - Reopening anonymous Directory/SymbolicLink via RootDirectory=h1, ObjectName=L""
 *       enforces creation-time and NtSetSecurityObject-updated DACLs and shares the live
 *       tt_object (NtCompareObjects == STATUS_SUCCESS, shared SD & NtSetInformationSymbolicLink).
 *     - NtCompareObjects returns STATUS_SUCCESS across handles to the same static, dynamic named,
 *       and anonymous Directories and SymbolicLinks (and STATUS_NOT_SAME_OBJECT for distinct ones).
 *  2. H35-SC-05:
 *     - O(1) hash-indexed dyn_ns_by_id/dyn_ns_by_parent + single-pass dyn_dir_path scaling
 *       with hundreds of sibling dynamic directories and a 64-deep nested directory chain.
 *  3. H35-DLK-02:
 *     - PortChannel::queue broadcasts PortChannel::cv so a sleeping NtListenPort waiter on
 *       a server port cannot steal the wakeup from a sleeping NtReplyWaitReceivePort waiter
 *       when a non-connect message arrives.
 *  4. SIB-SIGFENCE-7:
 *     - Keyed event fast-path nosuspend leave paths stay race-free under concurrent Suspend/Resume.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_OBJECT_NAME_EXISTS
#define STATUS_OBJECT_NAME_EXISTS ((NTSTATUS)0x40000000L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#ifndef STATUS_NOT_SAME_OBJECT
#define STATUS_NOT_SAME_OBJECT ((NTSTATUS)0xC00001ACL)
#endif

#define DIRECTORY_QUERY               0x0001u
#define DIRECTORY_TRAVERSE            0x0002u
#define DIRECTORY_CREATE_OBJECT       0x0004u
#define DIRECTORY_CREATE_SUBDIRECTORY 0x0008u
#define DIRECTORY_ALL_ACCESS          0x000F000Fu

#define SYMBOLIC_LINK_QUERY           0x0001u
#define SYMBOLIC_LINK_SET             0x0002u
#define SYMBOLIC_LINK_ALL_ACCESS      0x000F0003u

#define KEYEDEVENT_WAIT               0x0001u
#define KEYEDEVENT_WAKE               0x0002u
#define KEYEDEVENT_ALL_ACCESS         0x000F0003u

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef NTSTATUS (WINAPI *pNtCreateDirectoryObject_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *pNtOpenDirectoryObject_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *pNtCreateSymbolicLinkObject_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, UNICODE_STRING *);
typedef NTSTATUS (WINAPI *pNtOpenSymbolicLinkObject_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *pNtQuerySymbolicLinkObject_t)(HANDLE, UNICODE_STRING *, ULONG *);
typedef NTSTATUS (WINAPI *pNtSetInformationSymbolicLink_t)(HANDLE, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtCompareObjects_t)(HANDLE, HANDLE);
typedef NTSTATUS (WINAPI *pNtSetSecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef NTSTATUS (WINAPI *pNtQuerySecurityObject_t)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtCreateEvent_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, ULONG, BOOLEAN);
typedef NTSTATUS (WINAPI *pNtOpenEvent_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
typedef NTSTATUS (WINAPI *pNtCreateKeyedEvent_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, ULONG);
typedef NTSTATUS (WINAPI *pNtWaitForKeyedEvent_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *pNtReleaseKeyedEvent_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);

typedef struct {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    };
} H35_PORT_MSG;

typedef struct {
    H35_PORT_MSG hdr;
    BYTE body[64];
} H35_PORT_BUF;

typedef NTSTATUS (WINAPI *pNtCreatePort_t)(HANDLE *, OBJECT_ATTRIBUTES *, ULONG, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtConnectPort_t)(HANDLE *, UNICODE_STRING *, void *, void *, void *, ULONG *, void *, ULONG *);
typedef NTSTATUS (WINAPI *pNtListenPort_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtAcceptConnectPort_t)(HANDLE *, ULONG_PTR, void *, BOOLEAN, void *, void *);
typedef NTSTATUS (WINAPI *pNtCompleteConnectPort_t)(HANDLE);
typedef NTSTATUS (WINAPI *pNtRequestPort_t)(HANDLE, void *);
typedef NTSTATUS (WINAPI *pNtReplyWaitReceivePortEx_t)(HANDLE, ULONG_PTR *, void *, void *, LARGE_INTEGER *);

static pNtCreateDirectoryObject_t pNtCreateDirectoryObject;
static pNtOpenDirectoryObject_t pNtOpenDirectoryObject;
static pNtCreateSymbolicLinkObject_t pNtCreateSymbolicLinkObject;
static pNtOpenSymbolicLinkObject_t pNtOpenSymbolicLinkObject;
static pNtQuerySymbolicLinkObject_t pNtQuerySymbolicLinkObject;
static pNtSetInformationSymbolicLink_t pNtSetInformationSymbolicLink;
static pNtCompareObjects_t pNtCompareObjects;
static pNtSetSecurityObject_t pNtSetSecurityObject;
static pNtQuerySecurityObject_t pNtQuerySecurityObject;
static pNtCreateEvent_t pNtCreateEvent;
static pNtOpenEvent_t pNtOpenEvent;
static pNtCreateKeyedEvent_t pNtCreateKeyedEvent;
static pNtWaitForKeyedEvent_t pNtWaitForKeyedEvent;
static pNtReleaseKeyedEvent_t pNtReleaseKeyedEvent;
static pNtCreatePort_t pNtCreatePort;
static pNtConnectPort_t pNtConnectPort;
static pNtListenPort_t pNtListenPort;
static pNtAcceptConnectPort_t pNtAcceptConnectPort;
static pNtCompleteConnectPort_t pNtCompleteConnectPort;
static pNtRequestPort_t pNtRequestPort;
static pNtReplyWaitReceivePortEx_t pNtReplyWaitReceivePortEx;

static void init_us(UNICODE_STRING *us, const WCHAR *s)
{
    size_t n = wcslen(s);
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = (PWSTR)s;
}

static void init_oa(OBJECT_ATTRIBUTES *oa, HANDLE root, UNICODE_STRING *name, ULONG attrs, void *sd)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
    oa->SecurityDescriptor = sd;
}

static BOOL build_deny_all_sd(SECURITY_DESCRIPTOR *sd, ACL *acl, DWORD acl_sz)
{
    if (!InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION)) return FALSE;
    if (!InitializeAcl(acl, acl_sz, ACL_REVISION)) return FALSE;
    return SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE);
}

static BOOL build_allow_mask_sd(SECURITY_DESCRIPTOR *sd, ACL *acl, DWORD acl_sz, DWORD mask)
{
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    BOOL ok = FALSE;
    if (!AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid))
        return FALSE;
    if (InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION) &&
        InitializeAcl(acl, acl_sz, ACL_REVISION) &&
        AddAccessAllowedAce(acl, ACL_REVISION, mask, world_sid) &&
        SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE)) {
        ok = TRUE;
    }
    FreeSid(world_sid);
    return ok;
}

/* ================================================================== 1. H35-ABI-01 */
static void test_h35_abi_01(void)
{
    SECURITY_DESCRIPTOR sd_deny, sd_ro;
    BYTE acl_deny_buf[64], acl_ro_buf[128];
    CHECK(build_deny_all_sd(&sd_deny, (ACL *)acl_deny_buf, sizeof acl_deny_buf), "build deny-all SD");
    CHECK(build_allow_mask_sd(&sd_ro, (ACL *)acl_ro_buf, sizeof acl_ro_buf, DIRECTORY_QUERY | READ_CONTROL), "build read-only SD");

    UNICODE_STRING empty_us;
    init_us(&empty_us, L"");

    /* 1a. Anonymous Directory: creation-time deny-all SD must be enforced on RootDirectory+L"" reopen */
    {
        OBJECT_ATTRIBUTES oa;
        HANDLE h1 = NULL, h2 = (HANDLE)(ULONG_PTR)0x1234;
        init_oa(&oa, NULL, NULL, 0, &sd_deny);
        NTSTATUS st = pNtCreateDirectoryObject(&h1, DIRECTORY_ALL_ACCESS, &oa);
        CHECK(st == STATUS_SUCCESS && h1 != NULL, "anon dir create with deny-all SD st=0x%08lx", (unsigned long)st);

        init_oa(&oa, h1, &empty_us, 0, NULL);
        st = pNtOpenDirectoryObject(&h2, DIRECTORY_ALL_ACCESS, &oa);
        CHECK(st == STATUS_ACCESS_DENIED && h2 == NULL, "anon dir reopen deny-all st=0x%08lx h2=%p", (unsigned long)st, h2);

        st = pNtOpenDirectoryObject(&h2, DIRECTORY_QUERY, &oa);
        CHECK(st == STATUS_ACCESS_DENIED && h2 == NULL, "anon dir reopen query deny-all st=0x%08lx", (unsigned long)st);
        if (h1) CloseHandle(h1);
    }

    /* 1b. Anonymous Directory: reopen shares tt_object, NtCompareObjects == 0, live NtSetSecurityObject enforced */
    {
        OBJECT_ATTRIBUTES oa;
        HANDLE h1 = NULL, h2 = NULL, h3 = NULL;
        init_oa(&oa, NULL, NULL, 0, NULL);
        NTSTATUS st = pNtCreateDirectoryObject(&h1, DIRECTORY_ALL_ACCESS, &oa);
        CHECK(st == STATUS_SUCCESS && h1 != NULL, "anon dir create default SD st=0x%08lx", (unsigned long)st);

        init_oa(&oa, h1, &empty_us, 0, NULL);
        st = pNtOpenDirectoryObject(&h2, DIRECTORY_QUERY | READ_CONTROL, &oa);
        CHECK(st == STATUS_SUCCESS && h2 != NULL, "anon dir reopen default SD st=0x%08lx", (unsigned long)st);
        CHECK(pNtCompareObjects(h1, h2) == STATUS_SUCCESS, "NtCompareObjects(anon dir h1, h2) should match");

        /* Restrict DACL live via h1 -> must apply to h2's QuerySecurityObject AND block new opens */
        st = pNtSetSecurityObject(h1, DACL_SECURITY_INFORMATION, &sd_deny);
        CHECK(st == STATUS_SUCCESS, "NtSetSecurityObject(anon dir, deny-all) st=0x%08lx", (unsigned long)st);

        st = pNtOpenDirectoryObject(&h3, DIRECTORY_QUERY, &oa);
        CHECK(st == STATUS_ACCESS_DENIED && h3 == NULL, "anon dir reopen after NtSetSecurityObject st=0x%08lx", (unsigned long)st);

        BYTE qbuf[256];
        ULONG qlen = 0;
        st = pNtQuerySecurityObject(h2, DACL_SECURITY_INFORMATION, qbuf, sizeof qbuf, &qlen);
        CHECK(st == STATUS_SUCCESS && qlen >= 20, "NtQuerySecurityObject on reopened h2 st=0x%08lx len=%lu", (unsigned long)st, (unsigned long)qlen);
        BOOL dacl_present = FALSE, dacl_defaulted = FALSE;
        PACL qdacl = NULL;
        CHECK(GetSecurityDescriptorDacl((PSECURITY_DESCRIPTOR)qbuf, &dacl_present, &qdacl, &dacl_defaulted) &&
              dacl_present && qdacl && qdacl->AceCount == 0,
              "h2 must observe updated empty DACL set on h1 (present=%d aces=%u)",
              (int)dacl_present, qdacl ? (unsigned)qdacl->AceCount : 99u);

        /* Reopen with MAXIMUM_ALLOWED against read-only DACL grants only QUERY|READ_CONTROL */
        HANDLE hro = NULL, hro_max = NULL, hro_wr = NULL;
        init_oa(&oa, NULL, NULL, 0, &sd_ro);
        st = pNtCreateDirectoryObject(&hro, DIRECTORY_ALL_ACCESS, &oa);
        CHECK(st == STATUS_SUCCESS && hro != NULL, "anon dir create ro SD st=0x%08lx", (unsigned long)st);
        init_oa(&oa, hro, &empty_us, 0, NULL);
        st = pNtOpenDirectoryObject(&hro_max, MAXIMUM_ALLOWED, &oa);
        CHECK(st == STATUS_SUCCESS && hro_max != NULL, "anon dir reopen MAXIMUM_ALLOWED st=0x%08lx", (unsigned long)st);
        CHECK(pNtCompareObjects(hro, hro_max) == STATUS_SUCCESS, "NtCompareObjects(anon dir hro, hro_max)");
        st = pNtOpenDirectoryObject(&hro_wr, DIRECTORY_CREATE_OBJECT, &oa);
        CHECK(st == STATUS_ACCESS_DENIED && hro_wr == NULL, "anon dir reopen CREATE_OBJECT denied st=0x%08lx", (unsigned long)st);

        if (hro_max) CloseHandle(hro_max);
        if (hro) CloseHandle(hro);
        if (h2) CloseHandle(h2);
        if (h1) CloseHandle(h1);
    }

    /* 1c. Anonymous SymbolicLink: creation-time & live DACL enforced on reopen + NtCompareObjects */
    {
        UNICODE_STRING target;
        init_us(&target, L"\\BaseNamedObjects");
        OBJECT_ATTRIBUTES oa;
        HANDLE s1 = NULL, s2 = NULL;

        init_oa(&oa, NULL, NULL, 0, &sd_deny);
        NTSTATUS st = pNtCreateSymbolicLinkObject(&s1, SYMBOLIC_LINK_ALL_ACCESS, &oa, &target);
        CHECK(st == STATUS_SUCCESS && s1 != NULL, "anon symlink create deny-all st=0x%08lx", (unsigned long)st);

        init_oa(&oa, s1, &empty_us, 0, NULL);
        st = pNtOpenSymbolicLinkObject(&s2, SYMBOLIC_LINK_ALL_ACCESS, &oa);
        CHECK(st == STATUS_ACCESS_DENIED && s2 == NULL, "anon symlink reopen deny-all st=0x%08lx", (unsigned long)st);
        if (s1) CloseHandle(s1);

        HANDLE s3 = NULL, s4 = NULL, s5 = NULL;
        init_oa(&oa, NULL, NULL, 0, NULL);
        st = pNtCreateSymbolicLinkObject(&s3, SYMBOLIC_LINK_ALL_ACCESS, &oa, &target);
        CHECK(st == STATUS_SUCCESS && s3 != NULL, "anon symlink create default SD st=0x%08lx", (unsigned long)st);

        init_oa(&oa, s3, &empty_us, 0, NULL);
        st = pNtOpenSymbolicLinkObject(&s4, SYMBOLIC_LINK_ALL_ACCESS, &oa);
        CHECK(st == STATUS_SUCCESS && s4 != NULL, "anon symlink reopen default SD st=0x%08lx", (unsigned long)st);
        CHECK(pNtCompareObjects(s3, s4) == STATUS_SUCCESS, "NtCompareObjects(anon symlink s3, s4)");

        ULONG ginfo = 1;
        st = pNtSetInformationSymbolicLink(s3, 1, &ginfo, sizeof ginfo);
        CHECK(st == STATUS_SUCCESS, "NtSetInformationSymbolicLink(s3) st=0x%08lx", (unsigned long)st);

        st = pNtSetSecurityObject(s3, DACL_SECURITY_INFORMATION, &sd_deny);
        CHECK(st == STATUS_SUCCESS, "NtSetSecurityObject(anon symlink, deny-all) st=0x%08lx", (unsigned long)st);

        st = pNtOpenSymbolicLinkObject(&s5, SYMBOLIC_LINK_QUERY, &oa);
        CHECK(st == STATUS_ACCESS_DENIED && s5 == NULL, "anon symlink reopen after NtSetSecurityObject st=0x%08lx", (unsigned long)st);

        if (s4) CloseHandle(s4);
        if (s3) CloseHandle(s3);
    }

    /* 1d. NtCompareObjects across dynamic named, static Directories and SymbolicLinks */
    {
        DWORD pid = GetCurrentProcessId();
        WCHAR dname1[128], dname2[128], lname[128];
        swprintf(dname1, 128, L"\\BaseNamedObjects\\H35AbiDirA_%lu", (unsigned long)pid);
        swprintf(dname2, 128, L"\\BaseNamedObjects\\H35AbiDirB_%lu", (unsigned long)pid);
        swprintf(lname, 128, L"\\BaseNamedObjects\\H35AbiLnk_%lu", (unsigned long)pid);
        UNICODE_STRING u_d1, u_d2, u_ln, u_tgt;
        init_us(&u_d1, dname1);
        init_us(&u_d2, dname2);
        init_us(&u_ln, lname);
        init_us(&u_tgt, L"\\BaseNamedObjects");

        OBJECT_ATTRIBUTES oa;
        HANDLE d1 = NULL, d2 = NULL, d3 = NULL, d4 = NULL, db = NULL;
        init_oa(&oa, NULL, &u_d1, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtCreateDirectoryObject(&d1, DIRECTORY_ALL_ACCESS, &oa) == STATUS_SUCCESS, "create named dir A");
        CHECK(pNtOpenDirectoryObject(&d2, DIRECTORY_QUERY, &oa) == STATUS_SUCCESS, "open named dir A");
        init_oa(&oa, NULL, &u_d1, OBJ_CASE_INSENSITIVE | OBJ_OPENIF, NULL);
        CHECK(pNtCreateDirectoryObject(&d3, DIRECTORY_QUERY, &oa) == STATUS_OBJECT_NAME_EXISTS, "openif named dir A");
        init_oa(&oa, d1, &empty_us, 0, NULL);
        CHECK(pNtOpenDirectoryObject(&d4, DIRECTORY_QUERY, &oa) == STATUS_SUCCESS, "reopen named dir A via root");
        init_oa(&oa, NULL, &u_d2, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtCreateDirectoryObject(&db, DIRECTORY_ALL_ACCESS, &oa) == STATUS_SUCCESS, "create named dir B");

        CHECK(pNtCompareObjects(d1, d2) == STATUS_SUCCESS, "NtCompareObjects(named dir create, open)");
        CHECK(pNtCompareObjects(d1, d3) == STATUS_SUCCESS, "NtCompareObjects(named dir create, openif)");
        CHECK(pNtCompareObjects(d1, d4) == STATUS_SUCCESS, "NtCompareObjects(named dir create, reopen-root)");
        CHECK(pNtCompareObjects(d1, db) == STATUS_NOT_SAME_OBJECT, "NtCompareObjects(named dir A, B) must differ");

        /* Dynamic named symlink */
        HANDLE l1 = NULL, l2 = NULL, l3 = NULL, l4 = NULL;
        init_oa(&oa, NULL, &u_ln, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtCreateSymbolicLinkObject(&l1, SYMBOLIC_LINK_ALL_ACCESS, &oa, &u_tgt) == STATUS_SUCCESS, "create named symlink");
        CHECK(pNtOpenSymbolicLinkObject(&l2, SYMBOLIC_LINK_QUERY, &oa) == STATUS_SUCCESS, "open named symlink");
        init_oa(&oa, NULL, &u_ln, OBJ_CASE_INSENSITIVE | OBJ_OPENIF, NULL);
        CHECK(pNtCreateSymbolicLinkObject(&l3, SYMBOLIC_LINK_QUERY, &oa, &u_tgt) == STATUS_SUCCESS, "openif named symlink");
        init_oa(&oa, l1, &empty_us, 0, NULL);
        CHECK(pNtOpenSymbolicLinkObject(&l4, SYMBOLIC_LINK_QUERY, &oa) == STATUS_SUCCESS, "reopen named symlink via root");
        CHECK(pNtCompareObjects(l1, l2) == STATUS_SUCCESS, "NtCompareObjects(named link create, open)");
        CHECK(pNtCompareObjects(l1, l3) == STATUS_SUCCESS, "NtCompareObjects(named link create, openif)");
        CHECK(pNtCompareObjects(l1, l4) == STATUS_SUCCESS, "NtCompareObjects(named link create, reopen-root)");
        CHECK(pNtCompareObjects(l1, d1) == STATUS_NOT_SAME_OBJECT, "NtCompareObjects(link, dir) must differ");

        WCHAR qbuf[64];
        UNICODE_STRING qus = { 0, sizeof qbuf, qbuf };
        ULONG qret = 0;
        CHECK(pNtQuerySymbolicLinkObject(l2, &qus, &qret) == STATUS_SUCCESS &&
              qus.Length == u_tgt.Length && memcmp(qbuf, u_tgt.Buffer, u_tgt.Length) == 0,
              "NtQuerySymbolicLinkObject on opened handle");

        if (l4) CloseHandle(l4);
        if (l3) CloseHandle(l3);
        if (l2) CloseHandle(l2);
        if (l1) CloseHandle(l1);
        if (db) CloseHandle(db);
        if (d4) CloseHandle(d4);
        if (d3) CloseHandle(d3);
        if (d2) CloseHandle(d2);
        if (d1) CloseHandle(d1);

        /* Verify cleanup after all handles closed */
        HANDLE gone = NULL;
        init_oa(&oa, NULL, &u_d1, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtOpenDirectoryObject(&gone, DIRECTORY_QUERY, &oa) == STATUS_OBJECT_NAME_NOT_FOUND, "closed dynamic dir removed");
        init_oa(&oa, NULL, &u_ln, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtOpenSymbolicLinkObject(&gone, SYMBOLIC_LINK_QUERY, &oa) == STATUS_OBJECT_NAME_NOT_FOUND, "closed dynamic link removed");

        /* Static directories & static symlinks */
        UNICODE_STRING u_bno, u_root, u_dos, u_c1, u_c2;
        init_us(&u_bno, L"\\BaseNamedObjects");
        init_us(&u_root, L"\\");
        init_us(&u_dos, L"\\DosDevices");
        init_us(&u_c1, L"\\??\\C:");
        init_us(&u_c2, L"\\GLOBAL??\\C:");

        HANDLE sb1 = NULL, sb2 = NULL, sr1 = NULL, sr2 = NULL;
        init_oa(&oa, NULL, &u_bno, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtOpenDirectoryObject(&sb1, DIRECTORY_QUERY, &oa) == STATUS_SUCCESS, "open static BNO 1");
        CHECK(pNtOpenDirectoryObject(&sb2, DIRECTORY_QUERY, &oa) == STATUS_SUCCESS, "open static BNO 2");
        CHECK(pNtCompareObjects(sb1, sb2) == STATUS_SUCCESS, "NtCompareObjects(static BNO 1, 2)");

        init_oa(&oa, NULL, &u_root, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtOpenDirectoryObject(&sr1, DIRECTORY_QUERY, &oa) == STATUS_SUCCESS, "open static root 1");
        init_oa(&oa, NULL, &u_root, OBJ_CASE_INSENSITIVE | OBJ_OPENIF, NULL);
        CHECK(pNtCreateDirectoryObject(&sr2, DIRECTORY_QUERY, &oa) == STATUS_OBJECT_NAME_EXISTS, "openif static root 2");
        CHECK(pNtCompareObjects(sr1, sr2) == STATUS_SUCCESS, "NtCompareObjects(static root 1, 2)");
        CHECK(pNtCompareObjects(sb1, sr1) == STATUS_NOT_SAME_OBJECT, "NtCompareObjects(BNO, root) must differ");

        HANDLE sl1 = NULL, sl2 = NULL, sc1 = NULL, sc2 = NULL;
        init_oa(&oa, NULL, &u_dos, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtOpenSymbolicLinkObject(&sl1, SYMBOLIC_LINK_QUERY, &oa) == STATUS_SUCCESS, "open static DosDevices 1");
        CHECK(pNtOpenSymbolicLinkObject(&sl2, SYMBOLIC_LINK_QUERY, &oa) == STATUS_SUCCESS, "open static DosDevices 2");
        CHECK(pNtCompareObjects(sl1, sl2) == STATUS_SUCCESS, "NtCompareObjects(static DosDevices 1, 2)");

        init_oa(&oa, NULL, &u_c1, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtOpenSymbolicLinkObject(&sc1, SYMBOLIC_LINK_QUERY, &oa) == STATUS_SUCCESS, "open static \\??\\C:");
        init_oa(&oa, NULL, &u_c2, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtOpenSymbolicLinkObject(&sc2, SYMBOLIC_LINK_QUERY, &oa) == STATUS_SUCCESS, "open static \\GLOBAL??\\C:");
        CHECK(pNtCompareObjects(sc1, sc2) == STATUS_SUCCESS, "NtCompareObjects(\\??\\C:, \\GLOBAL??\\C:)");
        CHECK(pNtCompareObjects(sl1, sc1) == STATUS_NOT_SAME_OBJECT, "NtCompareObjects(DosDevices, C:) must differ");

        if (sc2) CloseHandle(sc2);
        if (sc1) CloseHandle(sc1);
        if (sl2) CloseHandle(sl2);
        if (sl1) CloseHandle(sl1);
        if (sr2) CloseHandle(sr2);
        if (sr1) CloseHandle(sr1);
        if (sb2) CloseHandle(sb2);
        if (sb1) CloseHandle(sb1);
    }
}

/* ================================================================== 2. H35-SC-05 */
static void test_h35_sc_05(void)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR root_name[128];
    swprintf(root_name, 128, L"\\BaseNamedObjects\\H35Scale_%lu", (unsigned long)pid);
    UNICODE_STRING u_root;
    init_us(&u_root, root_name);
    OBJECT_ATTRIBUTES oa;
    HANDLE hroot = NULL;
    init_oa(&oa, NULL, &u_root, OBJ_CASE_INSENSITIVE, NULL);
    CHECK(pNtCreateDirectoryObject(&hroot, DIRECTORY_ALL_ACCESS, &oa) == STATUS_SUCCESS, "create scale root dir");
    if (!hroot) return;

    /* Create 400 sibling dirs to populate dyn_ns_by_id/dyn_ns_by_parent */
    enum { N_SIB = 400, N_DEEP = 64 };
    HANDLE sibs[N_SIB];
    memset(sibs, 0, sizeof sibs);
    for (int i = 0; i < N_SIB; i++) {
        WCHAR nm[32];
        UNICODE_STRING u;
        swprintf(nm, 32, L"S%d", i);
        init_us(&u, nm);
        init_oa(&oa, hroot, &u, OBJ_CASE_INSENSITIVE, NULL);
        NTSTATUS st = pNtCreateDirectoryObject(&sibs[i], DIRECTORY_ALL_ACCESS, &oa);
        if (st != STATUS_SUCCESS) {
            CHECK(0, "create sibling dir %d failed st=0x%08lx", i, (unsigned long)st);
            break;
        }
    }

    /* Create a 64-deep nested directory chain and resolve events inside the leaf */
    HANDLE chain[N_DEEP];
    memset(chain, 0, sizeof chain);
    HANDLE parent = hroot;
    for (int i = 0; i < N_DEEP; i++) {
        WCHAR nm[32];
        UNICODE_STRING u;
        swprintf(nm, 32, L"D%d", i);
        init_us(&u, nm);
        init_oa(&oa, parent, &u, OBJ_CASE_INSENSITIVE, NULL);
        NTSTATUS st = pNtCreateDirectoryObject(&chain[i], DIRECTORY_ALL_ACCESS, &oa);
        if (st != STATUS_SUCCESS) {
            CHECK(0, "create deep dir %d failed st=0x%08lx", i, (unsigned long)st);
            break;
        }
        parent = chain[i];
    }

    if (chain[N_DEEP - 1]) {
        UNICODE_STRING ev_us;
        init_us(&ev_us, L"LeafEv");
        HANDLE ev1 = NULL, ev2 = NULL;
        init_oa(&oa, chain[N_DEEP - 1], &ev_us, OBJ_CASE_INSENSITIVE, NULL);
        CHECK(pNtCreateEvent(&ev1, EVENT_ALL_ACCESS, &oa, 1, FALSE) == STATUS_SUCCESS, "create event in 64-deep dir");
        for (int k = 0; k < 50; k++) {
            ev2 = NULL;
            NTSTATUS st = pNtOpenEvent(&ev2, EVENT_ALL_ACCESS, &oa);
            if (st != STATUS_SUCCESS || !ev2) {
                CHECK(0, "open deep event iter %d st=0x%08lx", k, (unsigned long)st);
                break;
            }
            if (k == 0) CHECK(pNtCompareObjects(ev1, ev2) == STATUS_SUCCESS, "deep event NtCompareObjects");
            CloseHandle(ev2);
        }
        if (ev1) CloseHandle(ev1);
    }

    for (int i = N_DEEP - 1; i >= 0; i--) if (chain[i]) CloseHandle(chain[i]);
    for (int i = 0; i < N_SIB; i++) if (sibs[i]) CloseHandle(sibs[i]);
    CloseHandle(hroot);

    HANDLE chk = NULL;
    init_oa(&oa, NULL, &u_root, OBJ_CASE_INSENSITIVE, NULL);
    CHECK(pNtOpenDirectoryObject(&chk, DIRECTORY_QUERY, &oa) == STATUS_OBJECT_NAME_NOT_FOUND, "scale root cleaned up");
}

/* ================================================================== 3. H35-DLK-02 */
typedef struct {
    HANDLE port;
    HANDLE ready;
    volatile LONG stop;
    volatile LONG received;
    int expected;
} LpcDlkArg;

static DWORD WINAPI lpc_listen_thr(void *p)
{
    LpcDlkArg *a = (LpcDlkArg *)p;
    H35_PORT_BUF buf;
    SetEvent(a->ready);
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        memset(&buf, 0, sizeof buf);
        NTSTATUS st = pNtListenPort(a->port, &buf.hdr);
        if (st != STATUS_SUCCESS) break;
    }
    return 0;
}

static DWORD WINAPI lpc_recv_thr(void *p)
{
    LpcDlkArg *a = (LpcDlkArg *)p;
    H35_PORT_BUF buf;
    ULONG_PTR ctx = 0;
    SetEvent(a->ready);
    while (InterlockedCompareExchange(&a->received, 0, 0) < a->expected) {
        memset(&buf, 0, sizeof buf);
        LARGE_INTEGER to;
        to.QuadPart = -50000000LL; /* 5s safety timeout */
        NTSTATUS st = pNtReplyWaitReceivePortEx(a->port, &ctx, NULL, &buf.hdr, &to);
        if (st != STATUS_SUCCESS) break;
        if (buf.hdr.u1.s1.DataLength == 4 && memcmp(buf.body, "MSG!", 4) == 0)
            InterlockedIncrement(&a->received);
    }
    return 0;
}

typedef struct {
    UNICODE_STRING *name;
    HANDLE client_port;
    NTSTATUS st;
} LpcConnArg;

static DWORD WINAPI lpc_conn_thr(void *p)
{
    LpcConnArg *a = (LpcConnArg *)p;
    ULONG max_msg = 0;
    SECURITY_QUALITY_OF_SERVICE sqos = { sizeof sqos, SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE };
    a->st = pNtConnectPort(&a->client_port, a->name, &sqos, NULL, NULL, &max_msg, NULL, NULL);
    return 0;
}

static void test_h35_dlk_02(void)
{
    DWORD pid = GetCurrentProcessId();
    WCHAR pname[128];
    swprintf(pname, 128, L"\\BaseNamedObjects\\H35LpcPort_%lu", (unsigned long)pid);
    UNICODE_STRING u_port;
    init_us(&u_port, pname);
    OBJECT_ATTRIBUTES oa;
    init_oa(&oa, NULL, &u_port, OBJ_CASE_INSENSITIVE, NULL);

    HANDLE srv_port = NULL;
    NTSTATUS st = pNtCreatePort(&srv_port, &oa, 0, sizeof(H35_PORT_BUF), NULL);
    CHECK(st == STATUS_SUCCESS && srv_port != NULL, "NtCreatePort st=0x%08lx", (unsigned long)st);
    if (!srv_port) return;

    /* Connect a client so we have a comm port to send non-connect messages to srv_port's inbox */
    LpcConnArg ca = { &u_port, NULL, -1 };
    HANDLE hconn = CreateThread(NULL, 0, lpc_conn_thr, &ca, 0, NULL);
    H35_PORT_BUF req;
    memset(&req, 0, sizeof req);
    st = pNtListenPort(srv_port, &req.hdr);
    CHECK(st == STATUS_SUCCESS, "initial NtListenPort st=0x%08lx", (unsigned long)st);
    HANDLE srv_comm = NULL;
    st = pNtAcceptConnectPort(&srv_comm, 0x77, &req.hdr, TRUE, NULL, NULL);
    CHECK(st == STATUS_SUCCESS && srv_comm != NULL, "NtAcceptConnectPort st=0x%08lx", (unsigned long)st);
    if (srv_comm) CHECK(pNtCompleteConnectPort(srv_comm) == STATUS_SUCCESS, "NtCompleteConnectPort");
    WaitForSingleObject(hconn, 5000);
    CloseHandle(hconn);
    CHECK(ca.st == STATUS_SUCCESS && ca.client_port != NULL, "client NtConnectPort st=0x%08lx", (unsigned long)ca.st);
    if (!ca.client_port) {
        if (srv_comm) CloseHandle(srv_comm);
        CloseHandle(srv_port);
        return;
    }

    /* Park 3 NtListenPort sleepers (which ONLY consume LPC_CONNECTION_REQUEST) + 1 NtReplyWaitReceivePortEx
     * waiter on srv_port->cv, then send 24 datagram messages via NtRequestPort.
     * With pthread_cond_signal, listeners steal the wake and re-sleep -> receiver hangs until timeout. */
    enum { N_LISTENERS = 3, N_MSGS = 24 };
    LpcDlkArg la;
    memset(&la, 0, sizeof la);
    la.port = srv_port;
    la.expected = N_MSGS;

    HANDLE l_thrs[N_LISTENERS];
    for (int i = 0; i < N_LISTENERS; i++) {
        la.ready = CreateEventW(NULL, FALSE, FALSE, NULL);
        l_thrs[i] = CreateThread(NULL, 0, lpc_listen_thr, &la, 0, NULL);
        WaitForSingleObject(la.ready, 5000);
        CloseHandle(la.ready);
    }
    la.ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE r_thr = CreateThread(NULL, 0, lpc_recv_thr, &la, 0, NULL);
    WaitForSingleObject(la.ready, 5000);
    CloseHandle(la.ready);
    Sleep(30); /* ensure all waiters are parked on srv_port->cv */

    for (int i = 0; i < N_MSGS; i++) {
        H35_PORT_BUF m;
        memset(&m, 0, sizeof m);
        m.hdr.u1.s1.DataLength = 4;
        m.hdr.u1.s1.TotalLength = (USHORT)(sizeof(H35_PORT_MSG) + 4);
        memcpy(m.body, "MSG!", 4);
        st = pNtRequestPort(ca.client_port, &m.hdr);
        CHECK(st == STATUS_SUCCESS, "NtRequestPort %d st=0x%08lx", i, (unsigned long)st);
        Sleep(2); /* let receiver re-park between sends to maximize wake-steal exposure */
    }

    DWORD wr = WaitForSingleObject(r_thr, 8000);
    CHECK(wr == WAIT_OBJECT_0 && la.received == N_MSGS,
          "H35-DLK-02: receiver got %ld/%d msgs (wait=%lu)", (long)la.received, N_MSGS, (unsigned long)wr);

    InterlockedExchange(&la.stop, 1);
    CloseHandle(ca.client_port);
    if (srv_comm) CloseHandle(srv_comm);
    CloseHandle(srv_port); /* disconnects & broadcasts cv to wake listener threads */

    for (int i = 0; i < N_LISTENERS; i++) {
        CHECK(WaitForSingleObject(l_thrs[i], 5000) == WAIT_OBJECT_0, "listener %d exited cleanly", i);
        CloseHandle(l_thrs[i]);
    }
    CloseHandle(r_thr);
}

/* ================================================================== 4. SIB-SIGFENCE-7 */
typedef struct {
    HANDLE ke;
    void *key;
    int iters;
} KeyedArg;

static DWORD WINAPI keyed_releaser_thr(void *p)
{
    KeyedArg *a = (KeyedArg *)p;
    for (int i = 0; i < a->iters; i++)
        pNtReleaseKeyedEvent(a->ke, a->key, FALSE, NULL);
    return 0;
}

static void test_sib_sigfence_7(void)
{
    HANDLE ke = NULL;
    CHECK(pNtCreateKeyedEvent(&ke, KEYEDEVENT_ALL_ACCESS, NULL, 0) == STATUS_SUCCESS && ke != NULL, "NtCreateKeyedEvent");
    if (!ke) return;
    int dummy = 0;
    KeyedArg ka = { ke, (void *)(((ULONG_PTR)&dummy) & ~(ULONG_PTR)1), 200 };
    HANDLE t = CreateThread(NULL, 0, keyed_releaser_thr, &ka, 0, NULL);
    for (int i = 0; i < ka.iters; i++) {
        if ((i & 15) == 0) { SuspendThread(t); ResumeThread(t); }
        NTSTATUS st = pNtWaitForKeyedEvent(ke, ka.key, FALSE, NULL);
        if (st != STATUS_SUCCESS) {
            CHECK(0, "NtWaitForKeyedEvent iter %d st=0x%08lx", i, (unsigned long)st);
            break;
        }
    }
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "keyed releaser exited cleanly");
    CloseHandle(t);
    CloseHandle(ke);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateDirectoryObject = (pNtCreateDirectoryObject_t)(void *)GetProcAddress(nt, "NtCreateDirectoryObject");
    pNtOpenDirectoryObject = (pNtOpenDirectoryObject_t)(void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    pNtCreateSymbolicLinkObject = (pNtCreateSymbolicLinkObject_t)(void *)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pNtOpenSymbolicLinkObject = (pNtOpenSymbolicLinkObject_t)(void *)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    pNtQuerySymbolicLinkObject = (pNtQuerySymbolicLinkObject_t)(void *)GetProcAddress(nt, "NtQuerySymbolicLinkObject");
    pNtSetInformationSymbolicLink = (pNtSetInformationSymbolicLink_t)(void *)GetProcAddress(nt, "NtSetInformationSymbolicLink");
    pNtCompareObjects = (pNtCompareObjects_t)(void *)GetProcAddress(nt, "NtCompareObjects");
    pNtSetSecurityObject = (pNtSetSecurityObject_t)(void *)GetProcAddress(nt, "NtSetSecurityObject");
    pNtQuerySecurityObject = (pNtQuerySecurityObject_t)(void *)GetProcAddress(nt, "NtQuerySecurityObject");
    pNtCreateEvent = (pNtCreateEvent_t)(void *)GetProcAddress(nt, "NtCreateEvent");
    pNtOpenEvent = (pNtOpenEvent_t)(void *)GetProcAddress(nt, "NtOpenEvent");
    pNtCreateKeyedEvent = (pNtCreateKeyedEvent_t)(void *)GetProcAddress(nt, "NtCreateKeyedEvent");
    pNtWaitForKeyedEvent = (pNtWaitForKeyedEvent_t)(void *)GetProcAddress(nt, "NtWaitForKeyedEvent");
    pNtReleaseKeyedEvent = (pNtReleaseKeyedEvent_t)(void *)GetProcAddress(nt, "NtReleaseKeyedEvent");
    pNtCreatePort = (pNtCreatePort_t)(void *)GetProcAddress(nt, "NtCreatePort");
    pNtConnectPort = (pNtConnectPort_t)(void *)GetProcAddress(nt, "NtConnectPort");
    pNtListenPort = (pNtListenPort_t)(void *)GetProcAddress(nt, "NtListenPort");
    pNtAcceptConnectPort = (pNtAcceptConnectPort_t)(void *)GetProcAddress(nt, "NtAcceptConnectPort");
    pNtCompleteConnectPort = (pNtCompleteConnectPort_t)(void *)GetProcAddress(nt, "NtCompleteConnectPort");
    pNtRequestPort = (pNtRequestPort_t)(void *)GetProcAddress(nt, "NtRequestPort");
    pNtReplyWaitReceivePortEx = (pNtReplyWaitReceivePortEx_t)(void *)GetProcAddress(nt, "NtReplyWaitReceivePortEx");

    test_h35_abi_01();
    test_h35_sc_05();
    test_h35_dlk_02();
    test_sib_sigfence_7();

    if (g_fail) {
        fprintf(stderr, "TEST_H35_P1_NT_OBJ_2_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H35_P1_NT_OBJ_2_1440 OK\n");
    return 0;
}
