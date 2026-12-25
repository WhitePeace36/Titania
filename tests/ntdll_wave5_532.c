/*
 * ntdll_wave5_532.c: Comprehensive test for ntdll.dll Wave 5 (Topic 532) — 56 non-syscall Rtl* exports:
 *   1. Security / SD / ACL (15 exports)
 *   2. Path / String / NLS / BootStatus / Misc Rtl (25 exports)
 *   3. RangeList (12 exports)
 *   4. PfxPrefixTable (4 exports)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#ifndef NT_SUCCESS
#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#endif

#define ST_SUCCESS                ((NTSTATUS)0x00000000)
#define ST_UNSUCCESSFUL           ((NTSTATUS)0xC0000001)
#define ST_INVALID_INFO_CLASS     ((NTSTATUS)0xC0000003)
#define ST_ACCESS_VIOLATION       ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#define ST_NO_SUCH_FILE           ((NTSTATUS)0xC000000F)
#define ST_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023)
#define ST_REVISION_MISMATCH      ((NTSTATUS)0xC0000059)
#define ST_INVALID_SID            ((NTSTATUS)0xC0000078)
#define ST_ALLOTTED_SPACE_EXCEED  ((NTSTATUS)0xC0000099)
#define ST_BAD_DESCRIPTOR_FORMAT  ((NTSTATUS)0xC00000E7)
#define ST_BUFFER_OVERFLOW        ((NTSTATUS)0x80000005)
#define ST_NO_MORE_ENTRIES        ((NTSTATUS)0x8000001A)
#define ST_RANGE_LIST_CONFLICT    ((NTSTATUS)0xC0000282)
#define ST_RANGE_NOT_FOUND        ((NTSTATUS)0xC000028C)
#define ST_INVALID_COMPUTER_NAME  ((NTSTATUS)0xC0000122)

typedef struct _USTRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USTRING;

typedef struct _ASTRING {
    USHORT Length;
    USHORT MaximumLength;
    PCHAR Buffer;
} ASTRING;

typedef struct _RTL_ACE_DATA_T {
    UCHAR AceType;
    UCHAR InheritFlags;
    UCHAR AceFlags;
    UCHAR Pad;
    ACCESS_MASK Mask;
    PSID *Sid;
} RTL_ACE_DATA_T;

typedef struct _RTL_BUFFER_T {
    PUCHAR Buffer;
    PUCHAR StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    PVOID ReservedForIMalloc;
} RTL_BUFFER_T;

typedef struct _RTL_UNICODE_STRING_BUFFER_T {
    USTRING String;
    RTL_BUFFER_T ByteBuffer;
    WCHAR MinimumStaticBufferForTerminalNul;
} RTL_UNICODE_STRING_BUFFER_T;

typedef struct _GENERATE_NAME_CONTEXT_T {
    USHORT Checksum;
    BOOLEAN CheckSumInserted;
    UCHAR NameLength;
    WCHAR NameBuffer[8];
    ULONG ExtensionLength;
    WCHAR ExtensionBuffer[4];
    ULONG LastIndexValue;
} GENERATE_NAME_CONTEXT_T;

typedef struct _TIME_FIELDS_T {
    SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday;
} TIME_FIELDS_T;

typedef struct _RTL_RANGE_T {
    ULONGLONG Start;
    ULONGLONG End;
    PVOID UserData;
    PVOID Owner;
    UCHAR Attributes;
    UCHAR Flags;
} RTL_RANGE_T;

typedef struct _RTL_RANGE_LIST_T {
    LIST_ENTRY ListHead;
    ULONG Flags;
    ULONG Count;
    ULONG Stamp;
} RTL_RANGE_LIST_T;

typedef struct _RTL_RANGE_LIST_ITERATOR_T {
    PLIST_ENTRY RangeListHead;
    PLIST_ENTRY MergedHead;
    PVOID Current;
    ULONG Stamp;
} RTL_RANGE_LIST_ITERATOR_T;

typedef struct _SPLAY_T {
    struct _SPLAY_T *Parent;
    struct _SPLAY_T *LeftChild;
    struct _SPLAY_T *RightChild;
} SPLAY_T;

typedef struct _PREFIX_TABLE_ENTRY_T {
    SHORT NodeTypeCode;
    SHORT NameLength;
    struct _PREFIX_TABLE_ENTRY_T *NextPrefixTree;
    SPLAY_T Links;
    ASTRING *Prefix;
} PREFIX_TABLE_ENTRY_T;

typedef struct _PREFIX_TABLE_T {
    SHORT NodeTypeCode;
    SHORT NameLength;
    PREFIX_TABLE_ENTRY_T *NextPrefixTree;
} PREFIX_TABLE_T;

typedef struct _BALANCED_LINKS_T {
    struct _BALANCED_LINKS_T *Parent;
    struct _BALANCED_LINKS_T *LeftChild;
    struct _BALANCED_LINKS_T *RightChild;
    CHAR Balance;
    UCHAR Reserved[3];
} BALANCED_LINKS_T;

typedef struct _AVL_TABLE_T {
    BALANCED_LINKS_T BalancedRoot;
    PVOID OrderedPointer;
    ULONG WhichOrderedElement;
    ULONG NumberGenericTableElements;
    ULONG DepthOfTree;
    BALANCED_LINKS_T *RestartKey;
    ULONG DeleteCount;
    PVOID CompareRoutine;
    PVOID AllocateRoutine;
    PVOID FreeRoutine;
    PVOID TableContext;
} AVL_TABLE_T;

static HMODULE g_ntdll;
#define RESOLVE(name, ret, args) \
    ret (WINAPI *p_##name) args = (ret (WINAPI *) args)(void *)GetProcAddress(g_ntdll, #name); \
    CHECK(p_##name != NULL, "GetProcAddress(" #name ")")

/* Helper for AVL directory test */
static int WINAPI avl_cmp_u32(void *t, void *a, void *b)
{
    (void)t;
    ULONG va = *(ULONG *)a, vb = *(ULONG *)b;
    if (va < vb) return 0; /* GenericLessThan */
    if (va > vb) return 1; /* GenericGreaterThan */
    return 2; /* GenericEqual */
}
static void *WINAPI avl_alloc(void *t, ULONG sz) { (void)t; return malloc(sz); }
static void WINAPI avl_free(void *t, void *p) { (void)t; free(p); }
static NTSTATUS WINAPI avl_match_even(void *t, void *data, void *ctx)
{
    (void)t; (void)ctx;
    ULONG v = *(ULONG *)data;
    return (v % 2 == 0) ? ST_SUCCESS : ST_UNSUCCESSFUL;
}

static BOOLEAN WINAPI range_conflict_allow_ctx(void *ctx, RTL_RANGE_T *r)
{
    return (r->UserData == ctx) ? TRUE : FALSE;
}

/* ================================================================== Family 1: Security / SD / ACL (15) */
static void test_security(void)
{
    RESOLVE(RtlAddCompoundAce, NTSTATUS, (PACL, ULONG, UCHAR, ACCESS_MASK, PSID, PSID));
    RESOLVE(RtlCopySidAndAttributesArray, NTSTATUS, (ULONG, PSID_AND_ATTRIBUTES, ULONG, PSID_AND_ATTRIBUTES, PSID, PSID *, PULONG));
    RESOLVE(RtlCreateAndSetSD, NTSTATUS, (const RTL_ACE_DATA_T *, ULONG, PSID, PSID, PSECURITY_DESCRIPTOR *));
    RESOLVE(RtlCreateUserSecurityObject, NTSTATUS, (const RTL_ACE_DATA_T *, ULONG, PSID, PSID, BOOLEAN, PGENERIC_MAPPING, PSECURITY_DESCRIPTOR *));
    RESOLVE(RtlGetSecurityDescriptorRMControl, BOOLEAN, (PSECURITY_DESCRIPTOR, PUCHAR));
    RESOLVE(RtlSetSecurityDescriptorRMControl, VOID, (PSECURITY_DESCRIPTOR, PUCHAR));
    RESOLVE(RtlMapSecurityErrorToNtStatus, NTSTATUS, (LONG));
    RESOLVE(RtlNewInstanceSecurityObject, NTSTATUS, (BOOLEAN, BOOLEAN, PLUID, PLUID, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, BOOLEAN, HANDLE, PGENERIC_MAPPING));
    RESOLVE(RtlNewSecurityGrantedAccess, NTSTATUS, (ACCESS_MASK, PPRIVILEGE_SET, PULONG, HANDLE, PGENERIC_MAPPING, PACCESS_MASK));
    RESOLVE(RtlQuerySecurityObject, NTSTATUS, (PSECURITY_DESCRIPTOR, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG));
    RESOLVE(RtlSelfRelativeToAbsoluteSD2, NTSTATUS, (PSECURITY_DESCRIPTOR, PULONG));
    RESOLVE(RtlSetAttributesSecurityDescriptor, NTSTATUS, (PSECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR_CONTROL, PULONG));
    RESOLVE(RtlSetInformationAcl, NTSTATUS, (PACL, PVOID, ULONG, ULONG));
    RESOLVE(RtlSetSecurityObject, NTSTATUS, (SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, PGENERIC_MAPPING, HANDLE));
    RESOLVE(RtlSetSecurityObjectEx, NTSTATUS, (SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *, ULONG, PGENERIC_MAPPING, HANDLE));

    RESOLVE(RtlCreateAcl, NTSTATUS, (PACL, ULONG, ULONG));
    RESOLVE(RtlValidAcl, BOOLEAN, (PACL));
    RESOLVE(RtlQueryInformationAcl, NTSTATUS, (PACL, PVOID, ULONG, ULONG));
    RESOLVE(RtlGetAce, NTSTATUS, (PACL, ULONG, PVOID *));
    RESOLVE(RtlCreateSecurityDescriptor, NTSTATUS, (PSECURITY_DESCRIPTOR, ULONG));
    RESOLVE(RtlMakeSelfRelativeSD, NTSTATUS, (PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, PULONG));
    RESOLVE(RtlValidSecurityDescriptor, BOOLEAN, (PSECURITY_DESCRIPTOR));
    RESOLVE(RtlDeleteSecurityObject, NTSTATUS, (PSECURITY_DESCRIPTOR *));
    RESOLVE(RtlFreeHeap, BOOLEAN, (PVOID, ULONG, PVOID));

    /* Build two valid SIDs: Everyone (S-1-1-0) and SYSTEM (S-1-5-18) */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid_world = NULL, sid_sys = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, 0, 0, 0, 0, 0, 0, 0, 0, &sid_world), "alloc world sid");
    CHECK(AllocateAndInitializeSid(&nt_auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, &sid_sys), "alloc sys sid");

    /* 1. RtlAddCompoundAce + RtlSetInformationAcl */
    BYTE acl_buf[256];
    PACL acl = (PACL)acl_buf;
    CHECK(p_RtlCreateAcl(acl, sizeof(acl_buf), ACL_REVISION) == ST_SUCCESS, "CreateAcl");
    CHECK(p_RtlAddCompoundAce(acl, 2, 1, GENERIC_READ, sid_sys, sid_world) == ST_REVISION_MISMATCH, "CompoundAce rev 2 rejected");
    CHECK(p_RtlAddCompoundAce(acl, 3, 99, GENERIC_READ, sid_sys, sid_world) == ST_INVALID_PARAMETER, "CompoundAce bad type");
    CHECK(p_RtlAddCompoundAce(acl, 3, 1, 0x001F01FF, sid_sys, sid_world) == ST_SUCCESS, "CompoundAce rev 3 ok");
    CHECK(p_RtlValidAcl(acl), "ValidAcl after CompoundAce");
    PVOID ace0 = NULL;
    CHECK(p_RtlGetAce(acl, 0, &ace0) == ST_SUCCESS && ace0 && ((BYTE *)ace0)[0] == 4, "CompoundAce type == 4");

    ULONG new_rev = 2;
    CHECK(p_RtlSetInformationAcl(acl, &new_rev, sizeof(new_rev), 1) == ST_REVISION_MISMATCH, "SetInfoAcl downgrade rejected");
    new_rev = 4;
    CHECK(p_RtlSetInformationAcl(acl, &new_rev, sizeof(new_rev), 1) == ST_SUCCESS, "SetInfoAcl upgrade to 4");
    CHECK(p_RtlSetInformationAcl(acl, &new_rev, sizeof(new_rev), 2) == ST_INVALID_INFO_CLASS, "SetInfoAcl invalid class");
    ULONG cur_rev = 0;
    CHECK(p_RtlQueryInformationAcl(acl, &cur_rev, sizeof(cur_rev), 1) == ST_SUCCESS && cur_rev == 4, "QueryInfoAcl rev == 4");

    /* 2. RtlCopySidAndAttributesArray */
    SID_AND_ATTRIBUTES src_sids[2] = { { sid_world, 0x11 }, { sid_sys, 0x22 } };
    SID_AND_ATTRIBUTES dst_sids[2] = { 0 };
    BYTE sid_area[64];
    PSID rem_ptr = NULL;
    ULONG rem_sz = 0;
    CHECK(p_RtlCopySidAndAttributesArray(2, src_sids, 4, dst_sids, sid_area, &rem_ptr, &rem_sz) == ST_BUFFER_TOO_SMALL, "CopySidAttr too small");
    CHECK(p_RtlCopySidAndAttributesArray(2, src_sids, sizeof(sid_area), dst_sids, sid_area, &rem_ptr, &rem_sz) == ST_SUCCESS, "CopySidAttr ok");
    CHECK(EqualSid(dst_sids[0].Sid, sid_world) && dst_sids[0].Attributes == 0x11, "CopySidAttr[0]");
    CHECK(EqualSid(dst_sids[1].Sid, sid_sys) && dst_sids[1].Attributes == 0x22, "CopySidAttr[1]");
    CHECK(rem_sz == sizeof(sid_area) - GetLengthSid(sid_world) - GetLengthSid(sid_sys), "CopySidAttr rem_sz");

    /* 3. RtlCreateAndSetSD + RtlCreateUserSecurityObject */
    RTL_ACE_DATA_T aces[2] = {
        { ACCESS_ALLOWED_ACE_TYPE, OBJECT_INHERIT_ACE, 0, 0, GENERIC_READ, &sid_world },
        { ACCESS_ALLOWED_ACE_TYPE, 0, 0, 0, GENERIC_ALL, &sid_sys }
    };
    PSECURITY_DESCRIPTOR sd_built = NULL;
    CHECK(p_RtlCreateAndSetSD(aces, 2, sid_sys, sid_world, &sd_built) == ST_SUCCESS && sd_built != NULL, "RtlCreateAndSetSD ok");
    CHECK(p_RtlValidSecurityDescriptor(sd_built), "RtlCreateAndSetSD valid");
    p_RtlFreeHeap(GetProcessHeap(), 0, sd_built);

    GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    PSECURITY_DESCRIPTOR user_sd = NULL;
    CHECK(p_RtlCreateUserSecurityObject(aces, 2, sid_sys, sid_world, TRUE, &gm, &user_sd) == ST_SUCCESS && user_sd != NULL, "RtlCreateUserSecurityObject ok");
    CHECK(p_RtlValidSecurityDescriptor(user_sd), "UserSD valid");

    /* 4. RMControl + SetAttributesSecurityDescriptor */
    SECURITY_DESCRIPTOR abs_sd;
    CHECK(p_RtlCreateSecurityDescriptor(&abs_sd, 1) == ST_SUCCESS, "CreateSD");
    UCHAR rm = 0;
    CHECK(!p_RtlGetSecurityDescriptorRMControl(&abs_sd, &rm), "RMControl initially unset");
    UCHAR rm_in = 0x5A;
    p_RtlSetSecurityDescriptorRMControl(&abs_sd, &rm_in);
    CHECK(p_RtlGetSecurityDescriptorRMControl(&abs_sd, &rm) && rm == 0x5A, "RMControl set to 0x5A");
    p_RtlSetSecurityDescriptorRMControl(&abs_sd, NULL);
    CHECK(!p_RtlGetSecurityDescriptorRMControl(&abs_sd, &rm), "RMControl cleared");

    ULONG sd_rev = 0;
    CHECK(p_RtlSetAttributesSecurityDescriptor(&abs_sd, SE_DACL_PROTECTED | SE_OWNER_DEFAULTED, &sd_rev) == ST_SUCCESS && sd_rev == 1, "SetAttributesSD ok");
    CHECK((abs_sd.Control & (SE_DACL_PROTECTED | SE_OWNER_DEFAULTED)) == (SE_DACL_PROTECTED | SE_OWNER_DEFAULTED), "SetAttributesSD bits");

    /* 5. RtlSelfRelativeToAbsoluteSD2 */
    BYTE sr_buf[512];
    ULONG sr_sz = sizeof(sr_buf);
    CHECK(p_RtlQuerySecurityObject(user_sd, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sr_buf, sr_sz, &sr_sz) == ST_SUCCESS, "RtlQuerySecurityObject ok");
    ULONG query_need = 0;
    CHECK(p_RtlQuerySecurityObject(user_sd, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, sr_buf, 4, &query_need) == ST_BUFFER_TOO_SMALL && query_need >= 20, "RtlQuerySecurityObject small");

    ULONG abs2_sz = 16;
    NTSTATUS st_abs2 = p_RtlSelfRelativeToAbsoluteSD2(sr_buf, &abs2_sz);
    CHECK(st_abs2 == ST_BUFFER_TOO_SMALL && abs2_sz >= sizeof(SECURITY_DESCRIPTOR), "SelfRelToAbs2 size query");
    abs2_sz = sizeof(sr_buf);
    CHECK(p_RtlSelfRelativeToAbsoluteSD2(sr_buf, &abs2_sz) == ST_SUCCESS, "SelfRelToAbs2 ok");
    SECURITY_DESCRIPTOR *conv = (SECURITY_DESCRIPTOR *)sr_buf;
    CHECK(!(conv->Control & SE_SELF_RELATIVE), "SelfRelToAbs2 cleared SE_SELF_RELATIVE");
    CHECK(conv->Owner && EqualSid(conv->Owner, sid_sys), "SelfRelToAbs2 owner preserved");
    CHECK(p_RtlSelfRelativeToAbsoluteSD2(sr_buf, &abs2_sz) == ST_BAD_DESCRIPTOR_FORMAT, "SelfRelToAbs2 rejects already-absolute");

    /* 6. RtlSetSecurityObject & RtlSetSecurityObjectEx */
    SECURITY_DESCRIPTOR mod_sd;
    CHECK(p_RtlCreateSecurityDescriptor(&mod_sd, 1) == ST_SUCCESS, "mod_sd");
    SetSecurityDescriptorGroup(&mod_sd, sid_sys, FALSE);
    CHECK(p_RtlSetSecurityObject(GROUP_SECURITY_INFORMATION, &mod_sd, &user_sd, &gm, NULL) == ST_SUCCESS, "RtlSetSecurityObject ok");
    CHECK(p_RtlSetSecurityObjectEx(DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, &mod_sd, &user_sd, 0, &gm, NULL) == ST_SUCCESS, "RtlSetSecurityObjectEx ok");
    CHECK(p_RtlDeleteSecurityObject(&user_sd) == ST_SUCCESS && user_sd == NULL, "DeleteSecurityObject");

    /* 7. RtlNewInstanceSecurityObject (NewClientTokenModifiedId is OUT PLUID) */
    LUID bad_old = { 0xDEADBEEFu, 0x1234 }, cur_mod = { 0, 0 }, cur_mod2 = { 0, 0 };
    PSECURITY_DESCRIPTOR inst_sd = NULL;
    CHECK(p_RtlNewInstanceSecurityObject(FALSE, FALSE, &bad_old, &cur_mod, NULL, NULL, &inst_sd, FALSE, NULL, &gm) == ST_SUCCESS && inst_sd != NULL, "NewInstance old!=token -> new SD");
    if (inst_sd) p_RtlDeleteSecurityObject(&inst_sd);
    inst_sd = (PVOID)(uintptr_t)0x1234;
    CHECK(p_RtlNewInstanceSecurityObject(FALSE, FALSE, &cur_mod, &cur_mod2, NULL, NULL, &inst_sd, FALSE, NULL, &gm) == ST_SUCCESS && inst_sd == NULL, "NewInstance unchanged -> NULL");
    CHECK(cur_mod2.LowPart == cur_mod.LowPart && cur_mod2.HighPart == cur_mod.HighPart, "NewInstance wrote OUT new_mod");
    CHECK(p_RtlNewInstanceSecurityObject(TRUE, FALSE, &cur_mod, &cur_mod2, (PSECURITY_DESCRIPTOR)(uintptr_t)0x1000, NULL, &inst_sd, FALSE, NULL, &gm) == ST_ACCESS_VIOLATION, "NewInstance bad parent -> AV");

    /* 7b. RtlQuerySecurityObject with LABEL_SECURITY_INFORMATION (0x10) */
    {
        SID_IDENTIFIER_AUTHORITY ml_auth = { { 0, 0, 0, 0, 0, 16 } };
        PSID sid_med = NULL;
        CHECK(AllocateAndInitializeSid(&ml_auth, 1, 0x2000, 0, 0, 0, 0, 0, 0, 0, &sid_med), "alloc ml sid");
        RTL_ACE_DATA_T ml_ace = { 0x11 /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */, 0, 0, 0, 1, &sid_med };
        PSECURITY_DESCRIPTOR ml_sd = NULL;
        CHECK(p_RtlCreateAndSetSD(&ml_ace, 1, sid_sys, sid_world, &ml_sd) == ST_SUCCESS && ml_sd != NULL, "CreateAndSetSD ML");
        BYTE ml_out[256];
        ULONG ml_sz = sizeof(ml_out);
        CHECK(p_RtlQuerySecurityObject(ml_sd, 0x10 /* LABEL_SECURITY_INFORMATION */, ml_out, ml_sz, &ml_sz) == ST_SUCCESS, "QuerySecObj LABEL");
        SECURITY_DESCRIPTOR_RELATIVE *ml_rel = (SECURITY_DESCRIPTOR_RELATIVE *)ml_out;
        CHECK((ml_rel->Control & SE_SACL_PRESENT) && ml_rel->Sacl != 0, "QuerySecObj LABEL includes SACL");
        p_RtlFreeHeap(GetProcessHeap(), 0, ml_sd);
        FreeSid(sid_med);
    }

    /* 7c. RtlSelfRelativeToAbsoluteSD2 bad/absent offsets */
    {
        BYTE *bad_sr = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(bad_sr != NULL && VirtualAlloc(bad_sr, 4096, MEM_COMMIT, PAGE_READWRITE) == bad_sr, "SelfRelToAbs2 alloc 2-page guard");
        if (bad_sr) {
            SECURITY_DESCRIPTOR_RELATIVE *r = (SECURITY_DESCRIPTOR_RELATIVE *)bad_sr;
            r->Revision = 1;
            r->Control = SE_SELF_RELATIVE;
            r->Owner = 4; /* < 20 */
            ULONG sz = 128;
            CHECK(p_RtlSelfRelativeToAbsoluteSD2(bad_sr, &sz) == (NTSTATUS)0xC0000079, "SelfRelToAbs2 off<20 -> INVALID_SD");
            r->Owner = 21; /* misaligned */
            CHECK(p_RtlSelfRelativeToAbsoluteSD2(bad_sr, &sz) == (NTSTATUS)0xC0000079, "SelfRelToAbs2 misaligned -> INVALID_SD");
            r->Owner = 4096u; /* guaranteed unmapped/reserved page right after bad_sr */
            CHECK(p_RtlSelfRelativeToAbsoluteSD2(bad_sr, &sz) == ST_ACCESS_VIOLATION, "SelfRelToAbs2 unmapped -> AV");
            /* Absent SACL (SE_SACL_PRESENT clear) with unmapped offset must not fault and must produce Sacl==NULL */
            r->Owner = 0;
            r->Sacl = 4096u;
            sz = 128;
            CHECK(p_RtlSelfRelativeToAbsoluteSD2(bad_sr, &sz) == ST_SUCCESS, "SelfRelToAbs2 absent SACL ignored");
            CHECK(((SECURITY_DESCRIPTOR *)bad_sr)->Sacl == NULL, "SelfRelToAbs2 absent SACL -> NULL");
            VirtualFree(bad_sr, 0, MEM_RELEASE);
        }
    }

    /* 8. RtlNewSecurityGrantedAccess */
    ACCESS_MASK granted = 0;
    ULONG plen = 0;
    CHECK(p_RtlNewSecurityGrantedAccess(GENERIC_READ | DELETE, NULL, &plen, NULL, &gm, &granted) == ST_SUCCESS, "NewSecGrantedAccess ok");
    CHECK((granted & (FILE_GENERIC_READ | DELETE)) == (FILE_GENERIC_READ | DELETE) && plen == 0, "NewSecGrantedAccess mask=0x%lx", (unsigned long)granted);

    /* 9. RtlMapSecurityErrorToNtStatus */
    CHECK(p_RtlMapSecurityErrorToNtStatus(0) == ST_SUCCESS, "MapSecErr OK");
    CHECK(p_RtlMapSecurityErrorToNtStatus((LONG)0x8009030Cu) == (NTSTATUS)0xC000006Du, "MapSecErr LOGON_DENIED");
    CHECK(p_RtlMapSecurityErrorToNtStatus((LONG)0x80090321u) == (NTSTATUS)0x80090321u, "MapSecErr BUFFER_TOO_SMALL");   /* CONST-59: own-tests, this line; sweep261 */
    CHECK(p_RtlMapSecurityErrorToNtStatus((LONG)0x80090301u) == ST_INVALID_HANDLE, "MapSecErr INVALID_HANDLE");

    /* 10. Pointer-probe safety */
    void *bad_ptr = (void *)(uintptr_t)0x1000;
    CHECK(p_RtlSelfRelativeToAbsoluteSD2(bad_ptr, &abs2_sz) == ST_ACCESS_VIOLATION, "SelfRelToAbs2 bad ptr -> AV");
    CHECK(p_RtlQuerySecurityObject(bad_ptr, OWNER_SECURITY_INFORMATION, sr_buf, sizeof(sr_buf), &sr_sz) == ST_ACCESS_VIOLATION, "QuerySecObj bad ptr -> AV");
    CHECK(p_RtlCopySidAndAttributesArray(0, NULL, 16, NULL, sid_area, &rem_ptr, &rem_sz) == ST_SUCCESS && rem_sz == 16, "CopySidAttr count=0");

    FreeSid(sid_world);
    FreeSid(sid_sys);
}

/* ================================================================== Family 2: Path / String / NLS / BootStatus (25) */
static void test_path_string_nls_bsd(void)
{
    RESOLVE(RtlpEnsureBufferSize, NTSTATUS, (ULONG, RTL_BUFFER_T *, SIZE_T));
    RESOLVE(RtlMultiAppendUnicodeStringBuffer, NTSTATUS, (RTL_UNICODE_STRING_BUFFER_T *, ULONG, const USTRING *));
    RESOLVE(RtlAppendPathElement, NTSTATUS, (ULONG, RTL_UNICODE_STRING_BUFFER_T *, const USTRING *));
    RESOLVE(RtlGetLengthWithoutTrailingPathSeperators, NTSTATUS, (ULONG, const USTRING *, PULONG));
    RESOLVE(RtlGetLengthWithoutLastFullDosOrNtPathElement, NTSTATUS, (ULONG, const USTRING *, PULONG));
    RESOLVE(RtlpApplyLengthFunction, NTSTATUS, (ULONG, ULONG, PVOID, PVOID));
    RESOLVE(RtlNtPathNameToDosPathName, NTSTATUS, (ULONG, RTL_UNICODE_STRING_BUFFER_T *, PULONG, PWSTR *));
    RESOLVE(RtlDosSearchPath_Ustr, NTSTATUS, (ULONG, const USTRING *, const USTRING *, const USTRING *, USTRING *, USTRING *, const USTRING **, SIZE_T *, SIZE_T *));
    RESOLVE(RtlValidateUnicodeString, NTSTATUS, (ULONG, const USTRING *));
    RESOLVE(RtlRunEncodeUnicodeString, VOID, (PUCHAR, USTRING *));
    RESOLVE(RtlRunDecodeUnicodeString, VOID, (UCHAR, USTRING *));
    RESOLVE(RtlConsoleMultiByteToUnicodeN, NTSTATUS, (PWCH, ULONG, PULONG, PCCH, ULONG, PULONG));
    RESOLVE(RtlConvertUiListToApiList, NTSTATUS, (const USTRING *, USTRING *, BOOLEAN));
    RESOLVE(RtlCutoverTimeToSystemTime, BOOLEAN, (const TIME_FIELDS_T *, PLARGE_INTEGER, const LARGE_INTEGER *, BOOLEAN));
    RESOLVE(RtlDnsHostNameToComputerName, NTSTATUS, (USTRING *, const USTRING *, BOOLEAN));
    RESOLVE(RtlGenerate8dot3Name, NTSTATUS, (const USTRING *, BOOLEAN, GENERATE_NAME_CONTEXT_T *, USTRING *));
    RESOLVE(RtlCreateBootStatusDataFile, NTSTATUS, (const USTRING *));
    RESOLVE(RtlLockBootStatusData, NTSTATUS, (PHANDLE));
    RESOLVE(RtlGetSetBootStatusData, NTSTATUS, (HANDLE, BOOLEAN, ULONG, PVOID, ULONG, PULONG));
    RESOLVE(RtlUnlockBootStatusData, NTSTATUS, (HANDLE));
    RESOLVE(RtlCreateSystemVolumeInformationFolder, NTSTATUS, (const USTRING *));
    RESOLVE(RtlInitializeAtomPackage, NTSTATUS, (ULONG));
    RESOLVE(RtlSetUnicodeCallouts, VOID, (PVOID));
    RESOLVE(RtlUnicodeStringToCountedOemString, NTSTATUS, (ASTRING *, const USTRING *, BOOLEAN));
    RESOLVE(RtlEnumerateGenericTableLikeADirectory, PVOID, (AVL_TABLE_T *, PVOID, PVOID, ULONG, PVOID *, PULONG, PVOID));

    RESOLVE(RtlInitializeGenericTableAvl, VOID, (AVL_TABLE_T *, PVOID, PVOID, PVOID, PVOID));
    RESOLVE(RtlInsertElementGenericTableAvl, PVOID, (AVL_TABLE_T *, PVOID, ULONG, PBOOLEAN));
    RESOLVE(RtlDeleteElementGenericTableAvl, BOOLEAN, (AVL_TABLE_T *, PVOID));
    RESOLVE(RtlTimeFieldsToTime, BOOLEAN, (const TIME_FIELDS_T *, PLARGE_INTEGER));
    RESOLVE(RtlTimeToTimeFields, VOID, (const LARGE_INTEGER *, TIME_FIELDS_T *));
    RESOLVE(RtlFreeHeap, BOOLEAN, (PVOID, ULONG, PVOID));

    /* Struct size checks */
    CHECK(sizeof(RTL_BUFFER_T) == (sizeof(void *) == 8 ? 48 : 24), "RTL_BUFFER size");
    CHECK(sizeof(RTL_UNICODE_STRING_BUFFER_T) == (sizeof(void *) == 8 ? 72 : 36), "RTL_UNICODE_STRING_BUFFER size");
    CHECK(sizeof(GENERATE_NAME_CONTEXT_T) == 36, "GENERATE_NAME_CONTEXT size");

    /* 1-3. RtlpEnsureBufferSize, RtlMultiAppendUnicodeStringBuffer, RtlAppendPathElement */
    WCHAR sbuf[8] = { 0 };
    RTL_UNICODE_STRING_BUFFER_T ubuf;
    memset(&ubuf, 0, sizeof(ubuf));
    ubuf.String.Buffer = sbuf;
    ubuf.String.MaximumLength = sizeof(sbuf);
    ubuf.ByteBuffer.Buffer = (PUCHAR)sbuf;
    ubuf.ByteBuffer.StaticBuffer = (PUCHAR)sbuf;
    ubuf.ByteBuffer.Size = sizeof(sbuf);
    ubuf.ByteBuffer.StaticSize = sizeof(sbuf);

    WCHAR p1[] = L"C:\\Windows";
    WCHAR p2[] = L"System32";
    WCHAR p3[] = L"\\ntdll.dll";
    USTRING u1 = { (USHORT)(wcslen(p1) * 2), (USHORT)(sizeof(p1)), p1 };
    USTRING u2 = { (USHORT)(wcslen(p2) * 2), (USHORT)(sizeof(p2)), p2 };
    USTRING u3 = { (USHORT)(wcslen(p3) * 2), (USHORT)(sizeof(p3)), p3 };

    CHECK(p_RtlpEnsureBufferSize(0, &ubuf.ByteBuffer, 32) == ST_SUCCESS && ubuf.ByteBuffer.Size >= 32, "EnsureBufferSize grow");
    /* Fast-path probe checks: NULL Buffer and PAGE_READONLY Buffer */
    {
        RTL_BUFFER_T null_b;
        memset(&null_b, 0, sizeof(null_b));
        null_b.Size = 64;
        CHECK(p_RtlpEnsureBufferSize(0, &null_b, 16) == ST_INVALID_PARAMETER, "EnsureBufferSize fast-path NULL buf");

        PVOID ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro_page != NULL, "VirtualAlloc RO page");
        if (ro_page) {
            RTL_BUFFER_T ro_b;
            memset(&ro_b, 0, sizeof(ro_b));
            ro_b.Buffer = (PUCHAR)ro_page;
            ro_b.StaticBuffer = (PUCHAR)ro_page;
            ro_b.Size = 64;
            ro_b.StaticSize = 128;
            CHECK(p_RtlpEnsureBufferSize(0, &ro_b, 16) == ST_ACCESS_VIOLATION, "EnsureBufferSize fast-path RO -> AV");
            CHECK(p_RtlpEnsureBufferSize(0, &ro_b, 96) == ST_ACCESS_VIOLATION, "EnsureBufferSize static-path RO -> AV");
            VirtualFree(ro_page, 0, MEM_RELEASE);
        }

        RTL_UNICODE_STRING_BUFFER_T bad_dst;
        memset(&bad_dst, 0, sizeof(bad_dst));
        bad_dst.String.Length = 10;
        bad_dst.String.MaximumLength = 4;
        CHECK(p_RtlMultiAppendUnicodeStringBuffer(&bad_dst, 1, &u1) == ST_INVALID_PARAMETER, "MultiAppend Length>MaxLength");
    }
    CHECK(p_RtlAppendPathElement(0, &ubuf, &u1) == ST_SUCCESS, "AppendPathElement 1");
    CHECK(p_RtlAppendPathElement(0, &ubuf, &u2) == ST_SUCCESS, "AppendPathElement 2");
    CHECK(p_RtlAppendPathElement(0, &ubuf, &u3) == ST_SUCCESS, "AppendPathElement 3");
    CHECK(wcscmp(ubuf.String.Buffer, L"C:\\Windows\\System32\\ntdll.dll") == 0, "AppendPath result=%ls", ubuf.String.Buffer);

    /* 4-6. RtlGetLengthWithoutTrailingPathSeperators / LastFullDosOrNtPathElement / RtlpApplyLengthFunction */
    WCHAR trail[] = L"C:\\Dir\\Sub\\\\";
    USTRING ut = { (USHORT)(wcslen(trail) * 2), (USHORT)sizeof(trail), trail };
    ULONG chars = 0;
    CHECK(p_RtlGetLengthWithoutTrailingPathSeperators(0, &ut, &chars) == ST_SUCCESS && chars == 10, "WithoutTrailingSeps=%lu", (unsigned long)chars);
    CHECK(p_RtlGetLengthWithoutLastFullDosOrNtPathElement(0, &ut, &chars) == ST_SUCCESS && chars == 7, "WithoutLastElem=%lu", (unsigned long)chars);
    CHECK(p_RtlpApplyLengthFunction(0, sizeof(USTRING), &ut, (PVOID)p_RtlGetLengthWithoutLastFullDosOrNtPathElement) == ST_SUCCESS, "ApplyLengthFunction");
    CHECK(ut.Length == 14 && wcscmp(ut.Buffer, L"C:\\Dir\\") == 0, "ApplyLength result=%ls", ut.Buffer);

    /* 7. RtlNtPathNameToDosPathName */
    WCHAR ntpath[] = L"\\??\\C:\\Windows\\System32\\kernel32.dll";
    ubuf.String.Length = 0;
    USTRING unt = { (USHORT)(wcslen(ntpath) * 2), (USHORT)sizeof(ntpath), ntpath };
    CHECK(p_RtlMultiAppendUnicodeStringBuffer(&ubuf, 1, &unt) == ST_SUCCESS, "MultiAppend");
    ULONG disp = 0;
    PWSTR fpart = NULL;
    CHECK(p_RtlNtPathNameToDosPathName(0, &ubuf, &disp, &fpart) == ST_SUCCESS, "NtPathToDosPath drive");
    CHECK(disp == 3 && wcscmp(ubuf.String.Buffer, L"C:\\Windows\\System32\\kernel32.dll") == 0, "NtPathToDosPath=%ls disp=%lu", ubuf.String.Buffer, (unsigned long)disp);
    CHECK(fpart && wcscmp(fpart, L"kernel32.dll") == 0, "NtPathToDosPath filepart");

    WCHAR unc_nt[] = L"\\??\\UNC\\server\\share\\file.txt";
    ubuf.String.Length = 0;
    USTRING uunc = { (USHORT)(wcslen(unc_nt) * 2), (USHORT)sizeof(unc_nt), unc_nt };
    CHECK(p_RtlMultiAppendUnicodeStringBuffer(&ubuf, 1, &uunc) == ST_SUCCESS, "MultiAppend UNC");
    CHECK(p_RtlNtPathNameToDosPathName(0, &ubuf, &disp, &fpart) == ST_SUCCESS && disp == 2, "NtPathToDosPath UNC");
    CHECK(wcscmp(ubuf.String.Buffer, L"\\\\server\\share\\file.txt") == 0, "NtPathToDosPath UNC=%ls", ubuf.String.Buffer);
    if (ubuf.ByteBuffer.Buffer && ubuf.ByteBuffer.Buffer != ubuf.ByteBuffer.StaticBuffer)
        p_RtlFreeHeap(GetProcessHeap(), 0, ubuf.ByteBuffer.Buffer);

    /* 8. RtlDosSearchPath_Ustr */
    WCHAR curdir[MAX_PATH];
    GetTempPathW(MAX_PATH, curdir);
    WCHAR tfile[MAX_PATH];
    wsprintfW(tfile, L"%ls\\w5_search_532.tmp", curdir);
    HANDLE hf = CreateFileW(tfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp search file");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    USTRING upath = { (USHORT)(wcslen(curdir) * 2), (USHORT)(wcslen(curdir) * 2 + 2), curdir };
    WCHAR fname[] = L"w5_search_532";
    WCHAR fext[] = L".tmp";
    USTRING ufn = { (USHORT)(wcslen(fname) * 2), (USHORT)sizeof(fname), fname };
    USTRING uex = { (USHORT)(wcslen(fext) * 2), (USHORT)sizeof(fext), fext };
    WCHAR found_buf[MAX_PATH];
    USTRING ucaller = { 0, sizeof(found_buf), found_buf };
    const USTRING *full_out = NULL;
    SIZE_T fp_cch = 0, need_sz = 0;
    CHECK(p_RtlDosSearchPath_Ustr(0, &upath, &ufn, &uex, &ucaller, NULL, &full_out, &fp_cch, &need_sz) == ST_SUCCESS, "DosSearchPath_Ustr ok");
    CHECK(full_out == &ucaller && fp_cch > 0 && wcsstr(ucaller.Buffer, L"w5_search_532.tmp") != NULL, "DosSearchPath_Ustr match");
    WCHAR missing_fn[] = L"nonexistent_w5_file_xyz";
    USTRING umiss = { (USHORT)(wcslen(missing_fn) * 2), (USHORT)sizeof(missing_fn), missing_fn };
    CHECK(p_RtlDosSearchPath_Ustr(0, &upath, &umiss, NULL, &ucaller, NULL, NULL, NULL, NULL) == ST_NO_SUCH_FILE, "DosSearchPath_Ustr missing");
    DeleteFileW(tfile);

    /* 9. RtlValidateUnicodeString */
    CHECK(p_RtlValidateUnicodeString(0, NULL) == ST_SUCCESS, "ValidateUnicode NULL -> SUCCESS");
    CHECK(p_RtlValidateUnicodeString(1, &u1) == ST_INVALID_PARAMETER, "ValidateUnicode bad flags");
    CHECK(p_RtlValidateUnicodeString(0, &u1) == ST_SUCCESS, "ValidateUnicode valid");
    USTRING bad_u = { 3, 4, p1 };
    CHECK(p_RtlValidateUnicodeString(0, &bad_u) == ST_INVALID_PARAMETER, "ValidateUnicode odd len");
    USTRING bad_u2 = { 0, 4, NULL };
    CHECK(p_RtlValidateUnicodeString(0, &bad_u2) == ST_INVALID_PARAMETER, "ValidateUnicode NULL buf nonzero max");

    /* 10-11. RtlRunEncodeUnicodeString / RtlRunDecodeUnicodeString */
    WCHAR secret[] = L"TopSecretPassword123!";
    USTRING usec = { (USHORT)(wcslen(secret) * 2), (USHORT)sizeof(secret), secret };
    UCHAR seed = 0;
    p_RtlRunEncodeUnicodeString(&seed, &usec);
    CHECK(seed != 0, "RunEncode picked non-zero seed");
    CHECK(memcmp(secret, L"TopSecretPassword123!", usec.Length) != 0, "RunEncode obfuscated buffer");
    p_RtlRunDecodeUnicodeString(seed, &usec);
    CHECK(wcscmp(secret, L"TopSecretPassword123!") == 0, "RunDecode restored exact string");

    /* 12. RtlConsoleMultiByteToUnicodeN */
    WCHAR con_w[32] = { 0 };
    ULONG con_bytes = 0, con_spec = 99;
    CHECK(p_RtlConsoleMultiByteToUnicodeN(con_w, sizeof(con_w), &con_bytes, "Hello", 5, &con_spec) == ST_SUCCESS, "ConsoleMBToU plain");
    CHECK(con_bytes == 10 && con_spec == 0 && wcsncmp(con_w, L"Hello", 5) == 0, "ConsoleMBToU plain result");
    CHECK(p_RtlConsoleMultiByteToUnicodeN(con_w, sizeof(con_w), &con_bytes, "A\x07" "B", 3, &con_spec) == ST_SUCCESS && con_spec == 2, "ConsoleMBToU special=%lu", (unsigned long)con_spec);
    /* Truncation must report actual written bytes and still scan special_char */
    con_bytes = 0; con_spec = 0;
    CHECK(p_RtlConsoleMultiByteToUnicodeN(con_w, 4, &con_bytes, "A\x07" "BCDE", 6, &con_spec) == ST_SUCCESS, "ConsoleMBToU truncated");
    CHECK(con_bytes == 4 && con_spec == 2, "ConsoleMBToU truncated bytes=%lu spec=%lu", (unsigned long)con_bytes, (unsigned long)con_spec);

    /* 13. RtlConvertUiListToApiList */
    WCHAR ui_raw[] = L"alpha, beta ; gamma";
    USTRING u_ui = { (USHORT)(wcslen(ui_raw) * 2), (USHORT)sizeof(ui_raw), ui_raw };
    USTRING u_api = { 0 };
    CHECK(p_RtlConvertUiListToApiList(&u_ui, &u_api, FALSE) == ST_SUCCESS && u_api.Buffer != NULL, "ConvertUiList ok");
    CHECK(wcscmp(u_api.Buffer, L"alpha") == 0 && wcscmp(u_api.Buffer + 6, L"beta") == 0 &&
          wcscmp(u_api.Buffer + 11, L"gamma") == 0 && u_api.Buffer[17] == 0, "ConvertUiList multi-sz");
    p_RtlFreeHeap(GetProcessHeap(), 0, u_api.Buffer);

    /* 14. RtlCutoverTimeToSystemTime */
    TIME_FIELDS_T base_tf = { 2026, 1, 15, 12, 0, 0, 0, 0 };
    LARGE_INTEGER base_t = { 0 }, cut_t = { 0 };
    CHECK(p_RtlTimeFieldsToTime(&base_tf, &base_t), "TimeFieldsToTime base");
    /* 2nd Sunday of March (Year=0, Month=3, Day=2, Weekday=0, Hour=2) -> 2026-03-08 */
    TIME_FIELDS_T dst_tf = { 0, 3, 2, 2, 0, 0, 0, 0 };
    CHECK(p_RtlCutoverTimeToSystemTime(&dst_tf, &cut_t, &base_t, TRUE), "CutoverTime relative ok");
    TIME_FIELDS_T res_tf = { 0 };
    p_RtlTimeToTimeFields(&cut_t, &res_tf);
    CHECK(res_tf.Year == 2026 && res_tf.Month == 3 && res_tf.Day == 8 && res_tf.Hour == 2,
          "CutoverTime 2nd Sun Mar 2026 -> %d-%02d-%02d", res_tf.Year, res_tf.Month, res_tf.Day);

    /* 15. RtlDnsHostNameToComputerName */
    WCHAR dns_raw[] = L"my-workstation-0123456.corp.example.com";
    USTRING u_dns = { (USHORT)(wcslen(dns_raw) * 2), (USHORT)sizeof(dns_raw), dns_raw };
    USTRING u_comp = { 0 };
    CHECK(p_RtlDnsHostNameToComputerName(&u_comp, &u_dns, TRUE) == ST_SUCCESS, "DnsToCompName ok");
    CHECK(u_comp.Length == 30 && wcscmp(u_comp.Buffer, L"MY-WORKSTATION-") == 0, "DnsToCompName=%ls", u_comp.Buffer);
    p_RtlFreeHeap(GetProcessHeap(), 0, u_comp.Buffer);
    WCHAR bad_dns[] = L".leadingdot";
    USTRING u_bdns = { (USHORT)(wcslen(bad_dns) * 2), (USHORT)sizeof(bad_dns), bad_dns };
    CHECK(p_RtlDnsHostNameToComputerName(&u_comp, &u_bdns, TRUE) == ST_INVALID_COMPUTER_NAME, "DnsToCompName bad");

    /* 16. RtlGenerate8dot3Name */
    WCHAR long_fn[] = L"My Very Long Document Name.html";
    USTRING u_lfn = { (USHORT)(wcslen(long_fn) * 2), (USHORT)sizeof(long_fn), long_fn };
    GENERATE_NAME_CONTEXT_T gctx;
    memset(&gctx, 0, sizeof(gctx));
    WCHAR s83_1[16] = { 0 }, s83_2[16] = { 0 };
    USTRING u83 = { 0, sizeof(s83_1), s83_1 };
    CHECK(p_RtlGenerate8dot3Name(&u_lfn, FALSE, &gctx, &u83) == ST_SUCCESS, "Gen8dot3 #1");
    CHECK(wcsncmp(s83_1, L"MYVERY~1.HTM", 12) == 0, "Gen8dot3 #1=%ls", s83_1);
    u83.Buffer = s83_2; u83.MaximumLength = sizeof(s83_2);
    CHECK(p_RtlGenerate8dot3Name(&u_lfn, FALSE, &gctx, &u83) == ST_SUCCESS, "Gen8dot3 #2");
    CHECK(wcsncmp(s83_2, L"MYVERY~2.HTM", 12) == 0, "Gen8dot3 #2=%ls", s83_2);
    /* Regression: LastIndexValue >= 1000 must not underflow base_keep or overrun stack */
    gctx.CheckSumInserted = TRUE;
    gctx.LastIndexValue = 999;
    WCHAR s83_big[16] = { 0 };
    u83.Buffer = s83_big; u83.MaximumLength = sizeof(s83_big);
    CHECK(p_RtlGenerate8dot3Name(&u_lfn, FALSE, &gctx, &u83) == ST_SUCCESS && u83.Length <= 24, "Gen8dot3 idx=1000 len=%u", u83.Length);

    /* 17-20. BootStatusData (4 exports) */
    CHECK(p_RtlCreateBootStatusDataFile(NULL) == ST_SUCCESS, "CreateBootStatusDataFile");
    HANDLE hbsd = NULL;
    CHECK(p_RtlLockBootStatusData(&hbsd) == ST_SUCCESS && hbsd != NULL, "LockBootStatusData");
    UCHAR boot_good = 0;
    ULONG bsd_ret = 0;
    CHECK(p_RtlGetSetBootStatusData(hbsd, TRUE, 4 /* BootGood */, &boot_good, sizeof(boot_good), &bsd_ret) == ST_SUCCESS && bsd_ret == 1, "GetBSD BootGood");
    UCHAR new_timeout = 17;
    CHECK(p_RtlGetSetBootStatusData(hbsd, FALSE, 3 /* AabTimeout */, &new_timeout, 1, &bsd_ret) == ST_SUCCESS, "SetBSD AabTimeout");
    CHECK(p_RtlUnlockBootStatusData(hbsd) == ST_SUCCESS, "UnlockBootStatusData");
    CHECK(p_RtlGetSetBootStatusData(hbsd, TRUE, 3, &boot_good, 1, NULL) == ST_INVALID_HANDLE, "GetBSD closed handle -> INVALID_HANDLE");
    HANDLE hbsd2 = NULL;
    CHECK(p_RtlLockBootStatusData(&hbsd2) == ST_SUCCESS, "Relock BSD");
    UCHAR read_timeout = 0;
    CHECK(p_RtlGetSetBootStatusData(hbsd2, TRUE, 3, &read_timeout, 1, &bsd_ret) == ST_SUCCESS && read_timeout == 17, "BSD persisted timeout=%u", read_timeout);
    CHECK(p_RtlUnlockBootStatusData(hbsd2) == ST_SUCCESS, "Unlock BSD 2");

    /* 21. RtlCreateSystemVolumeInformationFolder */
    WCHAR svi_root[MAX_PATH];
    wsprintfW(svi_root, L"%ls\\w5_svi_532", curdir);
    CreateDirectoryW(svi_root, NULL);
    USTRING u_svi = { (USHORT)(wcslen(svi_root) * 2), (USHORT)(wcslen(svi_root) * 2 + 2), svi_root };
    CHECK(p_RtlCreateSystemVolumeInformationFolder(&u_svi) == ST_SUCCESS, "CreateSVI ok");
    WCHAR svi_check[MAX_PATH];
    wsprintfW(svi_check, L"%ls\\System Volume Information", svi_root);
    DWORD attr = GetFileAttributesW(svi_check);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY), "SVI dir exists");
    RemoveDirectoryW(svi_check);
    RemoveDirectoryW(svi_root);

    /* 22-23. RtlInitializeAtomPackage, RtlSetUnicodeCallouts */
    CHECK(p_RtlInitializeAtomPackage(0x41746F6Du) == ST_SUCCESS, "InitializeAtomPackage");
    p_RtlSetUnicodeCallouts(NULL);

    /* 24. RtlUnicodeStringToCountedOemString */
    WCHAR oem_src[] = L"CountedOEM";
    USTRING u_oem_src = { (USHORT)(wcslen(oem_src) * 2), (USHORT)sizeof(oem_src), oem_src };
    ASTRING oem_dst = { 0 };
    CHECK(p_RtlUnicodeStringToCountedOemString(&oem_dst, &u_oem_src, TRUE) == ST_SUCCESS, "UnicodeToCountedOem alloc");
    CHECK(oem_dst.Length == 10 && memcmp(oem_dst.Buffer, "CountedOEM", 10) == 0, "UnicodeToCountedOem content");
    p_RtlFreeHeap(GetProcessHeap(), 0, oem_dst.Buffer);

    /* 25. RtlEnumerateGenericTableLikeADirectory */
    AVL_TABLE_T avl;
    p_RtlInitializeGenericTableAvl(&avl, (PVOID)avl_cmp_u32, (PVOID)avl_alloc, (PVOID)avl_free, NULL);
    for (ULONG v = 1; v <= 6; v++) {
        BOOLEAN ins = FALSE;
        p_RtlInsertElementGenericTableAvl(&avl, &v, sizeof(v), &ins);
        CHECK(ins, "avl insert %lu", (unsigned long)v);
    }
    PVOID rkey = NULL;
    ULONG dcnt = 0;
    ULONG last_key = 0;
    ULONG *el = (ULONG *)p_RtlEnumerateGenericTableLikeADirectory(&avl, (PVOID)avl_match_even, NULL, 0, &rkey, &dcnt, NULL);
    CHECK(el && *el == 2, "AvlDir first even == 2");
    if (el) last_key = *el;
    /* Delete element 2 mid-enumeration to test DeleteCount resync via Buffer! */
    CHECK(p_RtlDeleteElementGenericTableAvl(&avl, &last_key), "AvlDir delete 2");
    el = (ULONG *)p_RtlEnumerateGenericTableLikeADirectory(&avl, (PVOID)avl_match_even, NULL, 1, &rkey, &dcnt, &last_key);
    CHECK(el && *el == 4, "AvlDir after delete resync == 4 (got %lu)", el ? (unsigned long)*el : 0);
    if (el) last_key = *el;
    el = (ULONG *)p_RtlEnumerateGenericTableLikeADirectory(&avl, (PVOID)avl_match_even, NULL, 1, &rkey, &dcnt, &last_key);
    CHECK(el && *el == 6, "AvlDir next even == 6");
    el = (ULONG *)p_RtlEnumerateGenericTableLikeADirectory(&avl, (PVOID)avl_match_even, NULL, 1, &rkey, &dcnt, &last_key);
    CHECK(el == NULL, "AvlDir end == NULL");
    for (ULONG v = 1; v <= 6; v++) p_RtlDeleteElementGenericTableAvl(&avl, &v);
}

/* ================================================================== Family 3: RangeList (12) */
static void test_rangelist(void)
{
    RESOLVE(RtlInitializeRangeList, VOID, (RTL_RANGE_LIST_T *));
    RESOLVE(RtlFreeRangeList, VOID, (RTL_RANGE_LIST_T *));
    RESOLVE(RtlCopyRangeList, NTSTATUS, (RTL_RANGE_LIST_T *, RTL_RANGE_LIST_T *));
    RESOLVE(RtlAddRange, NTSTATUS, (RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, UCHAR, ULONG, PVOID, PVOID));
    RESOLVE(RtlDeleteRange, NTSTATUS, (RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, PVOID));
    RESOLVE(RtlDeleteOwnersRanges, NTSTATUS, (RTL_RANGE_LIST_T *, PVOID));
    RESOLVE(RtlFindRange, NTSTATUS, (RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, ULONG, ULONG, ULONG, UCHAR, PVOID, PVOID, PULONGLONG));
    RESOLVE(RtlGetFirstRange, NTSTATUS, (RTL_RANGE_LIST_T *, RTL_RANGE_LIST_ITERATOR_T *, RTL_RANGE_T **));
    RESOLVE(RtlGetNextRange, NTSTATUS, (RTL_RANGE_LIST_ITERATOR_T *, RTL_RANGE_T **, BOOLEAN));
    RESOLVE(RtlIsRangeAvailable, NTSTATUS, (RTL_RANGE_LIST_T *, ULONGLONG, ULONGLONG, ULONG, UCHAR, PVOID, PVOID, PBOOLEAN));
    RESOLVE(RtlMergeRangeLists, NTSTATUS, (RTL_RANGE_LIST_T *, RTL_RANGE_LIST_T *, RTL_RANGE_LIST_T *, ULONG));
    RESOLVE(RtlInvertRangeList, NTSTATUS, (RTL_RANGE_LIST_T *, RTL_RANGE_LIST_T *));

    CHECK(sizeof(RTL_RANGE_T) == (sizeof(void *) == 8 ? 40 : 32), "RTL_RANGE size=%u", (unsigned)sizeof(RTL_RANGE_T));
    CHECK(sizeof(RTL_RANGE_LIST_T) == (sizeof(void *) == 8 ? 32 : 20), "RTL_RANGE_LIST size=%u", (unsigned)sizeof(RTL_RANGE_LIST_T));
    CHECK(sizeof(RTL_RANGE_LIST_ITERATOR_T) == (sizeof(void *) == 8 ? 32 : 16), "RTL_RANGE_LIST_ITERATOR size=%u", (unsigned)sizeof(RTL_RANGE_LIST_ITERATOR_T));

    RTL_RANGE_LIST_T rl;
    p_RtlInitializeRangeList(&rl);
    void *ownA = (void *)(uintptr_t)0xA000;
    void *ownB = (void *)(uintptr_t)0xB000;
    void *ud1  = (void *)(uintptr_t)0x1111;

    CHECK(p_RtlAddRange(&rl, 0x1000, 0x1FFF, 0x01, 0, ud1, ownA) == ST_SUCCESS, "AddRange 1");
    CHECK(p_RtlAddRange(&rl, 0x3000, 0x3FFF, 0x02, 0, NULL, ownB) == ST_SUCCESS, "AddRange 2");
    CHECK(p_RtlAddRange(&rl, 0x1800, 0x2500, 0, 0, NULL, ownB) == ST_RANGE_LIST_CONFLICT, "AddRange conflict rejected");
    CHECK(p_RtlAddRange(&rl, 0x2000, 0x1000, 0, 0, NULL, ownA) == ST_INVALID_PARAMETER, "AddRange start>end rejected");
    CHECK(rl.Count == 2, "rl.Count == 2");

    /* Availability + callback + FindRange */
    BOOLEAN avail = FALSE;
    CHECK(p_RtlIsRangeAvailable(&rl, 0x2000, 0x2FFF, 0, 0, NULL, NULL, &avail) == ST_SUCCESS && avail, "IsRangeAvailable gap");
    CHECK(p_RtlIsRangeAvailable(&rl, 0x1500, 0x2500, 0, 0, NULL, NULL, &avail) == ST_SUCCESS && !avail, "IsRangeAvailable conflict");
    CHECK(p_RtlIsRangeAvailable(&rl, 0x1500, 0x2500, 0, 0x01, NULL, NULL, &avail) == ST_SUCCESS && avail, "IsRangeAvailable attr mask");
    CHECK(p_RtlIsRangeAvailable(&rl, 0x1500, 0x2500, 0, 0, ud1, (PVOID)range_conflict_allow_ctx, &avail) == ST_SUCCESS && avail, "IsRangeAvailable callback");

    ULONGLONG found = 0;
    CHECK(p_RtlFindRange(&rl, 0x1000, 0x5000, 0x1000, 0x1000, 0, 0, NULL, NULL, &found) == ST_SUCCESS && found == 0x2000, "FindRange gap=0x%llx", (unsigned long long)found);
    CHECK(p_RtlFindRange(&rl, 0x1000, 0x3FFF, 0x2000, 0x1000, 0, 0, NULL, NULL, &found) == ST_UNSUCCESSFUL, "FindRange no space");

    /* Iteration forward & backward */
    RTL_RANGE_LIST_ITERATOR_T it;
    RTL_RANGE_T *r = NULL;
    CHECK(p_RtlGetFirstRange(&rl, &it, &r) == ST_SUCCESS && r && r->Start == 0x1000, "GetFirstRange");
    CHECK(p_RtlGetNextRange(&it, &r, TRUE) == ST_SUCCESS && r && r->Start == 0x3000, "GetNextRange fwd");
    CHECK(p_RtlGetNextRange(&it, &r, FALSE) == ST_SUCCESS && r && r->Start == 0x1000, "GetNextRange back");
    CHECK(p_RtlGetNextRange(&it, &r, TRUE) == ST_SUCCESS && p_RtlGetNextRange(&it, &r, TRUE) == ST_NO_MORE_ENTRIES, "GetNextRange end");

    /* Copy & Merge & Invert */
    RTL_RANGE_LIST_T rl2, merged, inv;
    p_RtlInitializeRangeList(&rl2);
    p_RtlInitializeRangeList(&merged);
    p_RtlInitializeRangeList(&inv);
    CHECK(p_RtlCopyRangeList(&rl2, &rl) == ST_SUCCESS && rl2.Count == 2, "CopyRangeList");

    RTL_RANGE_LIST_T extra;
    p_RtlInitializeRangeList(&extra);
    CHECK(p_RtlAddRange(&extra, 0x5000, 0x5FFF, 0, 0, NULL, ownA) == ST_SUCCESS, "AddRange extra");
    CHECK(p_RtlMergeRangeLists(&merged, &rl, &extra, 0) == ST_SUCCESS && merged.Count == 3, "MergeRangeLists");
    CHECK(p_RtlMergeRangeLists(&rl, &rl, &extra, 0) == ST_INVALID_PARAMETER, "MergeRangeLists alias list1");
    CHECK(p_RtlMergeRangeLists(&extra, &rl, &extra, 0) == ST_INVALID_PARAMETER, "MergeRangeLists alias list2");
    CHECK(p_RtlInvertRangeList(&inv, &rl) == ST_SUCCESS && inv.Count == 3, "InvertRangeList count=%lu", (unsigned long)inv.Count);
    CHECK(p_RtlGetFirstRange(&inv, &it, &r) == ST_SUCCESS && r->Start == 0 && r->End == 0xFFF, "Invert[0]");
    CHECK(p_RtlGetNextRange(&it, &r, TRUE) == ST_SUCCESS && r->Start == 0x2000 && r->End == 0x2FFF, "Invert[1]");
    CHECK(p_RtlGetNextRange(&it, &r, TRUE) == ST_SUCCESS && r->Start == 0x4000 && r->End == UINT64_MAX, "Invert[2]");

    /* DeleteRange split & DeleteOwnersRanges */
    CHECK(p_RtlDeleteRange(&rl, 0x1400, 0x17FF, ownA) == ST_SUCCESS && rl.Count == 3, "DeleteRange split");
    CHECK(p_RtlDeleteRange(&rl, 0x9000, 0x9FFF, ownA) == ST_RANGE_NOT_FOUND, "DeleteRange missing");
    CHECK(p_RtlDeleteOwnersRanges(&rl, ownA) == ST_SUCCESS && rl.Count == 1, "DeleteOwnersRanges ownA");

    /* Shared ranges & ADD_IF_CONFLICT */
    RTL_RANGE_LIST_T rsh;
    p_RtlInitializeRangeList(&rsh);
    CHECK(p_RtlAddRange(&rsh, 0x100, 0x1FF, 0, 2 /* ADD_SHARED */, NULL, ownA) == ST_SUCCESS, "AddRange shared 1");
    CHECK(p_RtlAddRange(&rsh, 0x150, 0x250, 0, 2 /* ADD_SHARED */, NULL, ownB) == ST_SUCCESS, "AddRange shared 2 overlap ok");
    CHECK(p_RtlAddRange(&rsh, 0x180, 0x190, 0, 1 /* ADD_IF_CONFLICT */, NULL, ownA) == ST_SUCCESS && rsh.Count == 3, "AddRange if_conflict ok");
    CHECK(p_RtlAddRange(&rsh, UINT64_MAX - 0xFF, UINT64_MAX, 0, 0, NULL, ownB) == ST_SUCCESS, "AddRange up to UINT64_MAX");
    p_RtlFreeRangeList(&rsh);

    p_RtlFreeRangeList(&rl);
    p_RtlFreeRangeList(&rl2);
    p_RtlFreeRangeList(&extra);
    p_RtlFreeRangeList(&merged);
    p_RtlFreeRangeList(&inv);
    CHECK(rl.Count == 0, "FreeRangeList count==0");
}

/* ================================================================== Family 4: PfxPrefixTable (4) */
static void test_pfx(void)
{
    RESOLVE(PfxInitialize, VOID, (PREFIX_TABLE_T *));
    RESOLVE(PfxInsertPrefix, BOOLEAN, (PREFIX_TABLE_T *, ASTRING *, PREFIX_TABLE_ENTRY_T *));
    RESOLVE(PfxRemovePrefix, VOID, (PREFIX_TABLE_T *, PREFIX_TABLE_ENTRY_T *));
    RESOLVE(PfxFindPrefix, PREFIX_TABLE_ENTRY_T *, (PREFIX_TABLE_T *, ASTRING *));

    CHECK(sizeof(PREFIX_TABLE_T) == (sizeof(void *) == 8 ? 16 : 8), "PREFIX_TABLE size");
    CHECK(sizeof(PREFIX_TABLE_ENTRY_T) == (sizeof(void *) == 8 ? 48 : 24), "PREFIX_TABLE_ENTRY size");

    PREFIX_TABLE_T tbl;
    p_PfxInitialize(&tbl);
    CHECK(tbl.NodeTypeCode == 0x0200 && tbl.NextPrefixTree == NULL, "PfxInitialize");

    char s_root[] = "\\";
    char s_a[]    = "\\a";
    char s_ad[]   = "\\a-dash";
    char s_ab[]   = "\\a\\b";
    char s_AB[]   = "\\A\\B";
    ASTRING a_root = { 1, 2, s_root };
    ASTRING a_a    = { 2, 3, s_a };
    ASTRING a_ad   = { 7, 8, s_ad };
    ASTRING a_ab   = { 4, 5, s_ab };
    ASTRING a_AB   = { 4, 5, s_AB };
    PREFIX_TABLE_ENTRY_T e_root, e_a, e_ad, e_ab, e_AB, e_dup;
    memset(&e_root, 0, sizeof(e_root)); memset(&e_a, 0, sizeof(e_a));
    memset(&e_ad, 0, sizeof(e_ad)); memset(&e_ab, 0, sizeof(e_ab));
    memset(&e_AB, 0, sizeof(e_AB)); memset(&e_dup, 0, sizeof(e_dup));

    CHECK(p_PfxInsertPrefix(&tbl, &a_root, &e_root), "PfxInsert \\");
    CHECK(p_PfxInsertPrefix(&tbl, &a_a, &e_a), "PfxInsert \\a");
    CHECK(p_PfxInsertPrefix(&tbl, &a_ad, &e_ad), "PfxInsert \\a-dash");
    CHECK(p_PfxInsertPrefix(&tbl, &a_ab, &e_ab), "PfxInsert \\a\\b");
    CHECK(p_PfxInsertPrefix(&tbl, &a_AB, &e_AB), "PfxInsert \\A\\B");
    CHECK(!p_PfxInsertPrefix(&tbl, &a_a, &e_dup), "PfxInsert duplicate rejected");
    /* Re-inserting an already-linked entry must return FALSE without corrupting the live table */
    CHECK(!p_PfxInsertPrefix(&tbl, &a_a, &e_a), "PfxInsert already-linked entry rejected");

    char q1[] = "\\a\\b\\file.txt";
    char q2[] = "\\a\\other";
    char q3[] = "\\ab\\other";
    char q4[] = "\\A\\B\\x";
    char q5[] = "relative\\path";
    ASTRING aq1 = { (USHORT)strlen(q1), (USHORT)sizeof(q1), q1 };
    ASTRING aq2 = { (USHORT)strlen(q2), (USHORT)sizeof(q2), q2 };
    ASTRING aq3 = { (USHORT)strlen(q3), (USHORT)sizeof(q3), q3 };
    ASTRING aq4 = { (USHORT)strlen(q4), (USHORT)sizeof(q4), q4 };
    ASTRING aq5 = { (USHORT)strlen(q5), (USHORT)sizeof(q5), q5 };

    CHECK(p_PfxFindPrefix(&tbl, &aq1) == &e_ab, "PfxFind \\a\\b\\file.txt -> \\a\\b");
    CHECK(p_PfxFindPrefix(&tbl, &aq2) == &e_a,  "PfxFind \\a\\other -> \\a (even with \\a-dash in same bucket!)");
    CHECK(p_PfxFindPrefix(&tbl, &aq3) == &e_root, "PfxFind \\ab\\other -> \\ (not \\a)");
    CHECK(p_PfxFindPrefix(&tbl, &aq4) == &e_AB, "PfxFind case-sensitive \\A\\B");
    CHECK(p_PfxFindPrefix(&tbl, &aq5) == NULL,  "PfxFind no match");

    p_PfxRemovePrefix(&tbl, &e_ab);
    CHECK(p_PfxFindPrefix(&tbl, &aq1) == &e_a, "PfxFind after removing \\a\\b -> \\a");
    p_PfxRemovePrefix(&tbl, &e_a);
    p_PfxRemovePrefix(&tbl, &e_ad);
    p_PfxRemovePrefix(&tbl, &e_AB);
    p_PfxRemovePrefix(&tbl, &e_root);
    CHECK(tbl.NextPrefixTree == NULL, "Pfx empty after removing all");
}

int main(void)
{
    g_ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(g_ntdll != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!g_ntdll) return 1;

    test_security();
    test_path_string_nls_bsd();
    test_rangelist();
    test_pfx();

    if (g_fail) {
        fprintf(stderr, "NTDLL_WAVE5_532 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("NTDLL_WAVE5_532 OK\n");
    return 0;
}
