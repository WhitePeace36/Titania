/*
 * Regression test for Whole-Codebase P1 Unimplemented Stubs Wave 1:
 *   1. kernelbase: CreateDirectory2/DeleteFile2/RemoveDirectory2 DISALLOW_PATH_REDIRECTS flags
 *   2. ntdll sec: RtlAddResourceAttributeAce, RtlOwnerAcesPresent, RtlReplaceSidInSd,
 *                 RtlRemovePrivileges, RtlNormalizeSecurityDescriptor, RtlCheckSandboxedToken,
 *                 RtlpConvert{AbsoluteToRelative,RelativeToAbsolute}SecurityAttribute,
 *                 RtlpMergeSecurityAttributeInformation
 *   3. ntdll nls: RtlReplaceSystemDirectoryInPath (System32 <-> SysWOW64)
 *   4. ntdll wow64 (i386): NtWow64QueryInformationProcess64 extended info classes
 *   5. dcomp: IDCompositionDevice/DesktopDevice::CreateSurfaceFromHwnd &
 *             IDCompositionVisual2::SetTransformParent
 *   6. wic: Tiled TIFF & 1/2/4-bpp TIFF decoding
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
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct _UNICODE_STRING_T {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_T;

/* ---------------- 1. CreateDirectory2 / DeleteFile2 / RemoveDirectory2 ---------------- */
#ifndef DIRECTORY_FLAGS_NONE
#define DIRECTORY_FLAGS_NONE 0x0u
#endif
#ifndef DIRECTORY_FLAGS_DISALLOW_PATH_REDIRECTS
#define DIRECTORY_FLAGS_DISALLOW_PATH_REDIRECTS 0x1u
#endif
#ifndef CREATE_DIRECTORY2_DISALLOW_PATH_REDIRECTS
#define CREATE_DIRECTORY2_DISALLOW_PATH_REDIRECTS 0x2u /* Win11 26100 CreateDirectory2: 0x1 -> GLE=87, 0x2 -> valid */
#endif
#ifndef FILE_FLAG_DISALLOW_PATH_REDIRECTS
#define FILE_FLAG_DISALLOW_PATH_REDIRECTS 0x00010000u
#endif

static void test_file2_apis(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "load kernelbase.dll");
    if (!kb) return;

    typedef HANDLE (WINAPI *pCreateDirectory2W)(LPCWSTR, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
    typedef HANDLE (WINAPI *pCreateDirectory2A)(LPCSTR, DWORD, DWORD, DWORD, LPSECURITY_ATTRIBUTES);
    typedef BOOL   (WINAPI *pDeleteFile2W)(LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *pDeleteFile2A)(LPCSTR, DWORD);
    typedef BOOL   (WINAPI *pRemoveDirectory2W)(LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *pRemoveDirectory2A)(LPCSTR, DWORD);

    pCreateDirectory2W fnCD2W = (pCreateDirectory2W)GetProcAddress(kb, "CreateDirectory2W");
    pCreateDirectory2A fnCD2A = (pCreateDirectory2A)GetProcAddress(kb, "CreateDirectory2A");
    pDeleteFile2W      fnDF2W = (pDeleteFile2W)GetProcAddress(kb, "DeleteFile2W");
    pDeleteFile2A      fnDF2A = (pDeleteFile2A)GetProcAddress(kb, "DeleteFile2A");
    pRemoveDirectory2W fnRD2W = (pRemoveDirectory2W)GetProcAddress(kb, "RemoveDirectory2W");
    pRemoveDirectory2A fnRD2A = (pRemoveDirectory2A)GetProcAddress(kb, "RemoveDirectory2A");
    CHECK(fnCD2W && fnCD2A && fnDF2W && fnDF2A && fnRD2W && fnRD2A, "File2 exports present");
    if (!fnCD2W || !fnCD2A || !fnDF2W || !fnDF2A || !fnRD2W || !fnRD2A) return;

    WCHAR tmp[MAX_PATH], base[MAX_PATH], realdir[MAX_PATH], linkdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(base, MAX_PATH, L"%lsstub_p1_w1_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(base, NULL);

    /* Win11 26100 CreateDirectory2W rejects 0x1 with ERROR_INVALID_PARAMETER (0x2 is valid) */
    swprintf(path, MAX_PATH, L"%ls\\badflag_dir", base);
    SetLastError(0);
    HANDLE hBad = fnCD2W(path, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, 0x1u, NULL);
    CHECK(hBad == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER,
          "CreateDirectory2W invalid flag 0x1: h=%p err=%lu", hBad, (unsigned long)GetLastError());

    /* Win11 26100 S137-RP-02: read-only file fails ERROR_ACCESS_DENIED even with flag 0x2 */
    swprintf(path, MAX_PATH, L"%ls\\ro.txt", base);
    HANDLE hro = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_READONLY, NULL);
    if (hro != INVALID_HANDLE_VALUE) CloseHandle(hro);
    SetLastError(0);
    CHECK(!fnDF2W(path, 0x2u) && GetLastError() == ERROR_ACCESS_DENIED,
          "DeleteFile2W RO flag 0x2 err=%lu", (unsigned long)GetLastError());
    SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(path);

    /* Direct CreateDirectory2W/DeleteFile2W/RemoveDirectory2W with DISALLOW_PATH_REDIRECTS succeed */
    swprintf(realdir, MAX_PATH, L"%ls\\real", base);
    HANDLE hd = fnCD2W(realdir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       CREATE_DIRECTORY2_DISALLOW_PATH_REDIRECTS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "CreateDirectory2W direct DISALLOW_PATH_REDIRECTS err=%lu",
          (unsigned long)GetLastError());
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);

    /* Direct file create + DeleteFile2W with FILE_FLAG_DISALLOW_PATH_REDIRECTS (clears LastError=0 on Win11 26100) */
    swprintf(path, MAX_PATH, L"%ls\\direct.txt", realdir);
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create direct.txt");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    SetLastError(0x12345);
    CHECK(fnDF2W(path, FILE_FLAG_DISALLOW_PATH_REDIRECTS) && GetLastError() == 0,
          "DeleteFile2W direct DISALLOW_PATH_REDIRECTS err=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "direct.txt deleted");

    /* Win11 26100 S137-RP-02: DeleteFile2W also accepts flag 0x1 (POSIX semantics), preserving LastError */
    hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create direct2.txt");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    SetLastError(0x12345);
    CHECK(fnDF2W(path, 0x1u) && GetLastError() == 0x12345,
          "DeleteFile2W flag 0x1 err=%lu", (unsigned long)GetLastError());
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "direct2.txt deleted");

    /* Create target file + subdir inside realdir, plus a directory symlink linkdir -> realdir */
    WCHAR tgtfile[MAX_PATH], tgtsub[MAX_PATH], viafile[MAX_PATH], viasub[MAX_PATH], vianew[MAX_PATH];
    swprintf(tgtfile, MAX_PATH, L"%ls\\keep.txt", realdir);
    swprintf(tgtsub, MAX_PATH, L"%ls\\keepsub", realdir);
    hf = CreateFileW(tgtfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    CreateDirectoryW(tgtsub, NULL);

    swprintf(linkdir, MAX_PATH, L"%ls\\linkdir", base);
    BOOL sym_ok = CreateSymbolicLinkW(linkdir, realdir, SYMBOLIC_LINK_FLAG_DIRECTORY);
    CHECK(sym_ok, "CreateSymbolicLinkW dir link err=%lu", (unsigned long)GetLastError());
    if (sym_ok) {
        swprintf(vianew, MAX_PATH, L"%ls\\sub_via_link", linkdir);
        SetLastError(0);
        HANDLE hRedir = fnCD2W(vianew, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               CREATE_DIRECTORY2_DISALLOW_PATH_REDIRECTS, NULL);
        CHECK(hRedir == INVALID_HANDLE_VALUE && GetLastError() != ERROR_SUCCESS,
              "CreateDirectory2W blocks symlink redirect: h=%p err=%lu", hRedir, (unsigned long)GetLastError());
        if (hRedir != INVALID_HANDLE_VALUE) CloseHandle(hRedir);
        CHECK(GetFileAttributesW(vianew) == INVALID_FILE_ATTRIBUTES, "sub_via_link not created");

        swprintf(viafile, MAX_PATH, L"%ls\\keep.txt", linkdir);
        SetLastError(0);
        CHECK(!fnDF2W(viafile, FILE_FLAG_DISALLOW_PATH_REDIRECTS),
              "DeleteFile2W blocks symlink redirect");
        CHECK(GetFileAttributesW(tgtfile) != INVALID_FILE_ATTRIBUTES, "keep.txt preserved");

        swprintf(viasub, MAX_PATH, L"%ls\\keepsub", linkdir);
        SetLastError(0);
        CHECK(!fnRD2W(viasub, DIRECTORY_FLAGS_DISALLOW_PATH_REDIRECTS),
              "RemoveDirectory2W blocks symlink redirect");
        CHECK(GetFileAttributesW(tgtsub) != INVALID_FILE_ATTRIBUTES, "keepsub preserved");

        /* Remove the symlink itself via RemoveDirectory2W with DISALLOW_PATH_REDIRECTS */
        CHECK(fnRD2W(linkdir, DIRECTORY_FLAGS_DISALLOW_PATH_REDIRECTS),
              "RemoveDirectory2W removes symlink itself err=%lu", (unsigned long)GetLastError());
    }

    /* ANSI variants smoke */
    char baseA[MAX_PATH], dirA[MAX_PATH], fileA[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, base, -1, baseA, MAX_PATH, NULL, NULL);
    snprintf(dirA, sizeof(dirA), "%s\\ansi_dir", baseA);
    snprintf(fileA, sizeof(fileA), "%s\\ansi_dir\\f.txt", baseA);
    HANDLE hdA = fnCD2A(dirA, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        CREATE_DIRECTORY2_DISALLOW_PATH_REDIRECTS, NULL);
    CHECK(hdA != INVALID_HANDLE_VALUE, "CreateDirectory2A err=%lu", (unsigned long)GetLastError());
    if (hdA != INVALID_HANDLE_VALUE) CloseHandle(hdA);
    hf = CreateFileA(fileA, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    CHECK(fnDF2A(fileA, FILE_FLAG_DISALLOW_PATH_REDIRECTS), "DeleteFile2A err=%lu", (unsigned long)GetLastError());
    CHECK(fnRD2A(dirA, DIRECTORY_FLAGS_DISALLOW_PATH_REDIRECTS), "RemoveDirectory2A err=%lu", (unsigned long)GetLastError());

    DeleteFileW(tgtfile);
    RemoveDirectoryW(tgtsub);
    RemoveDirectoryW(realdir);
    RemoveDirectoryW(base);
}

/* ---------------- 2. ntdll_sec_syscalls ---------------- */
typedef struct _CLAIM_ATTR_V1_T {
    PWSTR  Name;
    WORD   ValueType;
    WORD   Reserved;
    DWORD  Flags;
    DWORD  ValueCount;
    union {
        int64_t  *pInt64;
        uint64_t *pUint64;
        PWSTR    *ppString;
        void     *pRaw;
    } Values;
} CLAIM_ATTR_V1_T;

typedef struct _CLAIM_ATTRS_INFO_T {
    WORD  Version;
    WORD  Reserved;
    DWORD AttributeCount;
    CLAIM_ATTR_V1_T *pAttributeV1;
} CLAIM_ATTRS_INFO_T;

typedef struct _CLAIM_ATTR_REL_V1_T {
    DWORD Name;
    WORD  ValueType;
    WORD  Reserved;
    DWORD Flags;
    DWORD ValueCount;
    DWORD Values[1];
} CLAIM_ATTR_REL_V1_T;

typedef struct _TOK_SEC_ATTR_V1_T {
    UNICODE_STRING_T Name;
    WORD  ValueType;
    WORD  Reserved;
    DWORD Flags;
    DWORD ValueCount;
    void *Values;
} TOK_SEC_ATTR_V1_T;

typedef struct _TOK_SEC_ATTRS_INFO_T {
    WORD  Version;
    WORD  Reserved;
    DWORD AttributeCount;
    TOK_SEC_ATTR_V1_T *pAttributeV1;
} TOK_SEC_ATTRS_INFO_T;

static void test_ntdll_sec(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;

    typedef NTSTATUS (WINAPI *pRtlAddResourceAttributeAce)(PACL, ULONG, ULONG, DWORD, PSID, const void *, ULONG *);
    typedef void *   (WINAPI *pRtlFindAceByType)(const ACL *, BYTE, ULONG *);
    typedef BOOLEAN  (WINAPI *pRtlOwnerAcesPresent)(PSECURITY_DESCRIPTOR);
    typedef NTSTATUS (WINAPI *pRtlReplaceSidInSd)(PSECURITY_DESCRIPTOR, PSID, PSID, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlRemovePrivileges)(HANDLE, const ULONG *, ULONG);
    typedef BOOLEAN  (WINAPI *pRtlNormalizeSecurityDescriptor)(PSECURITY_DESCRIPTOR *, ULONG, PSECURITY_DESCRIPTOR *, ULONG *, BOOLEAN);
    typedef NTSTATUS (WINAPI *pRtlCheckSandboxedToken)(HANDLE, BOOLEAN *);
    typedef NTSTATUS (WINAPI *pRtlpAbsToRel)(const void *, void *, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlpRelToAbs)(const void *, void *, ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *pRtlpMerge)(const void *, const void *, void *, ULONG *);

    pRtlAddResourceAttributeAce fnAddResAce = (pRtlAddResourceAttributeAce)GetProcAddress(nt, "RtlAddResourceAttributeAce");
    pRtlFindAceByType           fnFindAce   = (pRtlFindAceByType)GetProcAddress(nt, "RtlFindAceByType");
    pRtlOwnerAcesPresent        fnOwnerPres = (pRtlOwnerAcesPresent)GetProcAddress(nt, "RtlOwnerAcesPresent");
    pRtlReplaceSidInSd          fnReplSid   = (pRtlReplaceSidInSd)GetProcAddress(nt, "RtlReplaceSidInSd");
    pRtlRemovePrivileges        fnRemPrivs  = (pRtlRemovePrivileges)GetProcAddress(nt, "RtlRemovePrivileges");
    pRtlNormalizeSecurityDescriptor fnNormSd = (pRtlNormalizeSecurityDescriptor)GetProcAddress(nt, "RtlNormalizeSecurityDescriptor");
    pRtlCheckSandboxedToken     fnSandbox   = (pRtlCheckSandboxedToken)GetProcAddress(nt, "RtlCheckSandboxedToken");
    pRtlpAbsToRel               fnAbsToRel  = (pRtlpAbsToRel)GetProcAddress(nt, "RtlpConvertAbsoluteToRelativeSecurityAttribute");
    pRtlpRelToAbs               fnRelToAbs  = (pRtlpRelToAbs)GetProcAddress(nt, "RtlpConvertRelativeToAbsoluteSecurityAttribute");
    pRtlpMerge                  fnMerge     = (pRtlpMerge)GetProcAddress(nt, "RtlpMergeSecurityAttributeInformation");

    CHECK(fnAddResAce && fnFindAce && fnOwnerPres && fnReplSid && fnRemPrivs && fnNormSd && fnSandbox,
          "ntdll sec exports present");
    if (!fnAddResAce || !fnFindAce || !fnOwnerPres || !fnReplSid || !fnRemPrivs || !fnNormSd || !fnSandbox) return;

    /* Helper SIDs */
    SID_IDENTIFIER_AUTHORITY authWorld = SECURITY_WORLD_SID_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY authCreator = SECURITY_CREATOR_SID_AUTHORITY;
    SID_IDENTIFIER_AUTHORITY authNt = SECURITY_NT_AUTHORITY;
    PSID sidWorld = NULL, sidOwnerRights = NULL, sidUsers = NULL, sidAdmins = NULL;
    AllocateAndInitializeSid(&authWorld, 1, 0, 0, 0, 0, 0, 0, 0, 0, &sidWorld);
    AllocateAndInitializeSid(&authCreator, 1, 4 /* OWNER_RIGHTS S-1-3-4 */, 0, 0, 0, 0, 0, 0, 0, &sidOwnerRights);
    AllocateAndInitializeSid(&authNt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0, 0, &sidUsers);
    AllocateAndInitializeSid(&authNt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sidAdmins);
    CHECK(sidWorld && sidOwnerRights && sidUsers && sidAdmins, "SIDs allocated");

    /* 2a. RtlAddResourceAttributeAce */
    {
        BYTE aclBuf[512];
        memset(aclBuf, 0, sizeof(aclBuf));
        CHECK(InitializeAcl((PACL)aclBuf, sizeof(aclBuf), ACL_REVISION), "init resource acl");
        WCHAR attrName[] = L"Dept";
        WCHAR attrVal[] = L"Eng";
        PWSTR vals[1] = { attrVal };
        CLAIM_ATTR_V1_T attr = { 0 };
        attr.Name = attrName;
        attr.ValueType = 3; /* CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING */
        attr.Flags = 1;
        attr.ValueCount = 1;
        attr.Values.ppString = vals;
        CLAIM_ATTRS_INFO_T info = { 1, 0, 1, &attr };

        /* Tiny ACL -> STATUS_ALLOTTED_SPACE_EXCEEDED (0xC0000099) + required ret_len (Win11 26100) */
        BYTE tinyAcl[16];
        InitializeAcl((PACL)tinyAcl, sizeof(tinyAcl), ACL_REVISION);
        ULONG need = 0;
        NTSTATUS st = fnAddResAce((PACL)tinyAcl, ACL_REVISION, 0, 0, sidWorld, &info, &need);
        CHECK(st == (NTSTATUS)0xC0000099 && need > sizeof(tinyAcl),
              "RtlAddResourceAttributeAce tiny buf st=0x%lx need=%lu", (unsigned long)st, (unsigned long)need);

        ULONG retLen = 0;
        st = fnAddResAce((PACL)aclBuf, ACL_REVISION, 0, 0, sidWorld, &info, &retLen);
        CHECK(st == 0 && retLen > 8 + GetLengthSid(sidWorld),
              "RtlAddResourceAttributeAce st=0x%lx retLen=%lu", (unsigned long)st, (unsigned long)retLen);
        ULONG idx = 0;
        BYTE *ace = (BYTE *)fnFindAce((PACL)aclBuf, 0x12 /* SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE */, &idx);
        CHECK(ace != NULL, "found SYSTEM_RESOURCE_ATTRIBUTE_ACE");
        if (ace) {
            WORD aceSz = *(WORD *)(ace + 2);
            DWORD sidLen = GetLengthSid(sidWorld);
            CHECK(aceSz > 8 + sidLen + sizeof(CLAIM_ATTR_REL_V1_T),
                  "resource ACE has serialized payload: aceSz=%u", (unsigned)aceSz);
            const CLAIM_ATTR_REL_V1_T *rel = (const CLAIM_ATTR_REL_V1_T *)(ace + 8 + sidLen);
            CHECK(rel->ValueType == 3 && rel->ValueCount == 1 && rel->Flags == 1,
                  "rel header vt=%u vc=%lu fl=%lu", rel->ValueType, (unsigned long)rel->ValueCount, (unsigned long)rel->Flags);
            if (rel->Name < aceSz - (8 + sidLen)) {
                const WCHAR *rn = (const WCHAR *)((const BYTE *)rel + rel->Name);
                CHECK(wcscmp(rn, L"Dept") == 0, "rel name mismatch");
            }
            if (rel->Values[0] < aceSz - (8 + sidLen)) {
                const WCHAR *rv = (const WCHAR *)((const BYTE *)rel + rel->Values[0]);
                CHECK(wcscmp(rv, L"Eng") == 0, "rel value mismatch");
            }
        }
    }

    /* 2b. RtlOwnerAcesPresent (Win11 26100: takes PACL, returns FALSE for non-ACL / SECURITY_DESCRIPTOR) */
    {
        SECURITY_DESCRIPTOR sd;
        BYTE daclBuf[256];
        InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
        InitializeAcl((PACL)daclBuf, sizeof(daclBuf), ACL_REVISION);
        AddAccessAllowedAce((PACL)daclBuf, ACL_REVISION, GENERIC_READ, sidWorld);
        SetSecurityDescriptorDacl(&sd, TRUE, (PACL)daclBuf, FALSE);
        CHECK(!fnOwnerPres((PACL)daclBuf), "RtlOwnerAcesPresent FALSE on ACL without S-1-3-4");

        AddAccessAllowedAce((PACL)daclBuf, ACL_REVISION, READ_CONTROL, sidOwnerRights);
        CHECK(fnOwnerPres((PACL)daclBuf), "RtlOwnerAcesPresent TRUE on ACL with S-1-3-4");

        /* Passing a SECURITY_DESCRIPTOR instead of PACL returns FALSE on Win11 26100 */
        BYTE srBuf[512];
        DWORD srLen = sizeof(srBuf);
        CHECK(MakeSelfRelativeSD(&sd, srBuf, &srLen), "MakeSelfRelativeSD");
        CHECK(!fnOwnerPres(srBuf), "RtlOwnerAcesPresent FALSE on self-relative SD");
    }

    /* 2c. RtlReplaceSidInSd (self-relative & absolute) */
    {
        SECURITY_DESCRIPTOR absSd;
        BYTE daclBuf[256];
        InitializeSecurityDescriptor(&absSd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorOwner(&absSd, sidUsers, FALSE);
        SetSecurityDescriptorGroup(&absSd, sidWorld, FALSE);
        InitializeAcl((PACL)daclBuf, sizeof(daclBuf), ACL_REVISION);
        AddAccessAllowedAce((PACL)daclBuf, ACL_REVISION, GENERIC_READ, sidUsers);
        AddAccessAllowedAce((PACL)daclBuf, ACL_REVISION, GENERIC_EXECUTE, sidWorld);
        SetSecurityDescriptorDacl(&absSd, TRUE, (PACL)daclBuf, FALSE);

        BYTE srBuf[512];
        DWORD srLen = sizeof(srBuf);
        CHECK(MakeSelfRelativeSD(&absSd, srBuf, &srLen), "MakeSelfRelativeSD for replace");

        ULONG replaced = 0;
        NTSTATUS st = fnReplSid(srBuf, sidUsers, sidAdmins, &replaced);
        CHECK(st == 0 && replaced == 2, "RtlReplaceSidInSd SR st=0x%lx replaced=%lu",
              (unsigned long)st, (unsigned long)replaced);

        PSID curOwner = NULL;
        BOOL def = FALSE;
        CHECK(GetSecurityDescriptorOwner(srBuf, &curOwner, &def) && curOwner && EqualSid(curOwner, sidAdmins),
              "SR owner replaced with Admins");
        PACL curDacl = NULL;
        BOOL present = FALSE;
        CHECK(GetSecurityDescriptorDacl(srBuf, &present, &curDacl, &def) && present && curDacl, "SR dacl");
        if (curDacl) {
            ACCESS_ALLOWED_ACE *a0 = NULL;
            CHECK(GetAce(curDacl, 0, (void **)&a0) && a0 && EqualSid(&a0->SidStart, sidAdmins),
                  "SR DACL ACE 0 replaced with Admins");
        }

        /* Absolute SD replacement */
        BYTE ownerCopy[64];
        CopySid(sizeof(ownerCopy), ownerCopy, sidUsers);
        SetSecurityDescriptorOwner(&absSd, ownerCopy, FALSE);
        replaced = 0;
        st = fnReplSid(&absSd, sidUsers, sidAdmins, &replaced);
        CHECK(st == 0 && replaced == 2, "RtlReplaceSidInSd ABS st=0x%lx replaced=%lu",
              (unsigned long)st, (unsigned long)replaced);
        CHECK(EqualSid(ownerCopy, sidAdmins), "ABS owner replaced");
    }

    /* 2d. RtlNormalizeSecurityDescriptor */
    {
        SECURITY_DESCRIPTOR absSd;
        BYTE daclBuf[256], saclBuf[64];
        InitializeSecurityDescriptor(&absSd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorOwner(&absSd, sidAdmins, FALSE);
        SetSecurityDescriptorGroup(&absSd, sidUsers, FALSE);
        InitializeAcl((PACL)daclBuf, sizeof(daclBuf), ACL_REVISION);
        /* Deliberately add duplicate ALLOW ACE */
        AddAccessAllowedAce((PACL)daclBuf, ACL_REVISION, GENERIC_READ, sidWorld);
        AddAccessAllowedAce((PACL)daclBuf, ACL_REVISION, GENERIC_READ, sidWorld);
        SetSecurityDescriptorDacl(&absSd, TRUE, (PACL)daclBuf, FALSE);
        /* Empty SACL should be stripped by normalization */
        InitializeAcl((PACL)saclBuf, sizeof(saclBuf), ACL_REVISION);
        SetSecurityDescriptorSacl(&absSd, TRUE, (PACL)saclBuf, FALSE);

        BYTE srBuf[512];
        DWORD srLen = sizeof(srBuf);
        CHECK(MakeSelfRelativeSD(&absSd, srBuf, &srLen), "MakeSelfRelativeSD for normalize");

        PSECURITY_DESCRIPTOR pIn = srBuf;
        PSECURITY_DESCRIPTOR pOut = NULL;
        ULONG outLen = 0;
        CHECK(fnNormSd(&pIn, srLen, NULL, &outLen, TRUE), "RtlNormalizeSecurityDescriptor CheckOnly=TRUE");
        CHECK(outLen == 0, "CheckOnly=TRUE leaves NewSdLen untouched: %lu", (unsigned long)outLen);

        pOut = NULL;
        outLen = 0;
        CHECK(fnNormSd(&pIn, srLen, &pOut, &outLen, FALSE) && pOut != NULL && pOut != srBuf,
              "RtlNormalizeSecurityDescriptor allocated canonical SD");
        if (pOut && pOut != srBuf) {
            CHECK(IsValidSecurityDescriptor(pOut), "normalized SD valid");
            PACL nd = NULL;
            BOOL pres = FALSE, def = FALSE;
            CHECK(GetSecurityDescriptorDacl(pOut, &pres, &nd, &def) && pres && nd && nd->AceCount == 1,
                  "duplicate ALLOW ACE removed (AceCount=%u)", nd ? nd->AceCount : 0);
            PACL ns = NULL;
            CHECK(GetSecurityDescriptorSacl(pOut, &pres, &ns, &def) && !pres,
                  "empty SACL stripped");
            /* Already normalized -> CheckOnly returns FALSE */
            PSECURITY_DESCRIPTOR pNorm = pOut;
            CHECK(!fnNormSd(&pNorm, outLen, NULL, NULL, TRUE),
                  "already-normalized SD returns FALSE");
            HeapFree(GetProcessHeap(), 0, pOut);
        }
    }

    /* 2e. RtlRemovePrivileges */
    {
        HANDLE hProcTok = NULL, hDup = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &hProcTok), "OpenProcessToken");
        if (hProcTok) {
            CHECK(DuplicateTokenEx(hProcTok, TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, NULL,
                                   SecurityImpersonation, TokenImpersonation, &hDup), "DuplicateTokenEx");
            CloseHandle(hProcTok);
        }
        if (hDup) {
            ULONG keep[1] = { 23 /* SeChangeNotifyPrivilege */ };
            NTSTATUS st = fnRemPrivs(hDup, keep, 1);
            CHECK(st == 0, "RtlRemovePrivileges(keep 23) st=0x%lx", (unsigned long)st);
            BYTE tbuf[1024];
            DWORD tlen = 0;
            CHECK(GetTokenInformation(hDup, TokenPrivileges, tbuf, sizeof(tbuf), &tlen), "GetTokenInformation privs");
            TOKEN_PRIVILEGES *tp = (TOKEN_PRIVILEGES *)tbuf;
            CHECK(tp->PrivilegeCount == 1 && tp->Privileges[0].Luid.LowPart == 23,
                  "only LUID 23 kept: count=%lu luid0=%lu",
                  (unsigned long)tp->PrivilegeCount,
                  tp->PrivilegeCount ? (unsigned long)tp->Privileges[0].Luid.LowPart : 0ul);

            st = fnRemPrivs(hDup, NULL, 0);
            CHECK(st == 0, "RtlRemovePrivileges(keep none) st=0x%lx", (unsigned long)st);
            CHECK(GetTokenInformation(hDup, TokenPrivileges, tbuf, sizeof(tbuf), &tlen), "GetTokenInformation privs 0");
            CHECK(tp->PrivilegeCount == 0, "all privileges removed: count=%lu", (unsigned long)tp->PrivilegeCount);
            CloseHandle(hDup);
        }
    }

    /* 2f. RtlCheckSandboxedToken */
    {
        BOOLEAN sb = TRUE;
        NTSTATUS st = fnSandbox(NULL, &sb);
        CHECK(st == 0 && !sb, "normal process token not sandboxed: st=0x%lx sb=%u", (unsigned long)st, (unsigned)sb);

        HANDLE hProcTok = NULL, hRestr = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &hProcTok)) {
            SID_AND_ATTRIBUTES rs = { sidWorld, 0 };
            if (CreateRestrictedToken(hProcTok, 0, 0, NULL, 0, NULL, 1, &rs, &hRestr) && hRestr) {
                sb = FALSE;
                st = fnSandbox(hRestr, &sb);
                CHECK(st == 0 && sb == TRUE, "restricted token IS sandboxed: st=0x%lx sb=%u",
                      (unsigned long)st, (unsigned)sb);
                CloseHandle(hRestr);
            } else {
                CHECK(0, "CreateRestrictedToken failed err=%lu", (unsigned long)GetLastError());
            }
            CloseHandle(hProcTok);
        }
    }

    /* 2g. RtlpConvertAbsoluteToRelative/RelativeToAbsolute/MergeSecurityAttributeInformation */
    if (fnAbsToRel && fnRelToAbs && fnMerge) {
        WCHAR n1[] = L"Alpha", n2[] = L"Beta";
        int64_t v1 = 42, v2 = 99;
        TOK_SEC_ATTR_V1_T a1 = { { sizeof(n1) - 2, sizeof(n1), n1 }, 1, 0, 0, 1, &v1 };
        TOK_SEC_ATTR_V1_T a2 = { { sizeof(n2) - 2, sizeof(n2), n2 }, 1, 0, 0, 1, &v2 };
        TOK_SEC_ATTRS_INFO_T info1 = { 1, 0, 1, &a1 };
        TOK_SEC_ATTRS_INFO_T info2 = { 1, 0, 1, &a2 };

        BYTE relBuf[512], absBuf[512], mergeBuf[512];
        ULONG rlen = sizeof(relBuf), alen = sizeof(absBuf), mlen = sizeof(mergeBuf);
        NTSTATUS st = fnAbsToRel(&info1, relBuf, &rlen);
        CHECK(st == 0 && rlen > 16, "AbsToRel st=0x%lx rlen=%lu", (unsigned long)st, (unsigned long)rlen);
        st = fnRelToAbs(relBuf, absBuf, &alen, 0);
        CHECK(st == 0, "RelToAbs st=0x%lx alen=%lu", (unsigned long)st, (unsigned long)alen);
        const TOK_SEC_ATTRS_INFO_T *outAbs = (const TOK_SEC_ATTRS_INFO_T *)absBuf;
        CHECK(outAbs->Version == 1 && outAbs->AttributeCount == 1 && outAbs->pAttributeV1 != NULL,
              "RelToAbs count=%lu", (unsigned long)outAbs->AttributeCount);
        if (outAbs->AttributeCount == 1 && outAbs->pAttributeV1 && outAbs->pAttributeV1[0].Values) {
            CHECK(outAbs->pAttributeV1[0].ValueType == 1 &&
                  *(const int64_t *)outAbs->pAttributeV1[0].Values == 42,
                  "RelToAbs value roundtrip");
        }
        st = fnMerge(&info1, &info2, mergeBuf, &mlen);
        CHECK(st == 0 && mlen > rlen, "Merge st=0x%lx mlen=%lu vs rlen=%lu",
              (unsigned long)st, (unsigned long)mlen, (unsigned long)rlen);
        alen = sizeof(absBuf);
        st = fnRelToAbs(mergeBuf, absBuf, &alen, 0);
        CHECK(st == 0 && outAbs->AttributeCount == 2,
              "Merged count=%lu (expected 2)", (unsigned long)outAbs->AttributeCount);

        /* Review #7: case-insensitive merge deduplicates L"Alpha" vs L"alpha" */
        WCHAR n1Low[] = L"alpha";
        int64_t v1New = 99;
        TOK_SEC_ATTR_V1_T a1Low = { { sizeof(n1Low) - 2, sizeof(n1Low), n1Low }, 1, 0, 0, 1, &v1New };
        TOK_SEC_ATTRS_INFO_T info1Low = { 1, 0, 1, &a1Low };
        mlen = sizeof(mergeBuf);
        st = fnMerge(&info1, &info1Low, mergeBuf, &mlen);
        alen = sizeof(absBuf);
        CHECK(st == 0 && fnRelToAbs(mergeBuf, absBuf, &alen, 0) == 0 && outAbs->AttributeCount == 1,
              "Case-insensitive merge count=%lu", (unsigned long)outAbs->AttributeCount);
        if (outAbs->AttributeCount == 1 && outAbs->pAttributeV1 && outAbs->pAttributeV1[0].Values)
            CHECK(*(const int64_t *)outAbs->pAttributeV1[0].Values == 99, "Case-insensitive merge override=99");

        /* Review #2: multi-element FQBN array (8-byte aligned on i386) + #3 >64 KiB octet round-trip */
        typedef struct { uint64_t Version; UNICODE_STRING_T Name; } __attribute__((aligned(8))) TOK_FQBN_T;
        WCHAR fnm1[] = L"PkgA", fnm2[] = L"PkgB", fAttrNm[] = L"FqbnAttr";
        TOK_FQBN_T fqbns[2] = {
            { 0x100020003ULL, { 8, 10, fnm1 } },
            { 0x400050006ULL, { 8, 10, fnm2 } },
        };
        TOK_SEC_ATTR_V1_T aFqbn = { { 16, 18, fAttrNm }, 4 /* FQBN */, 0, 0, 2, fqbns };
        TOK_SEC_ATTRS_INFO_T infoFqbn = { 1, 0, 1, &aFqbn };
        rlen = sizeof(relBuf);
        alen = sizeof(absBuf);
        st = fnAbsToRel(&infoFqbn, relBuf, &rlen);
        CHECK(st == 0 && fnRelToAbs(relBuf, absBuf, &alen, 0) == 0,
              "FQBN 2-elem AbsToRel/RelToAbs st=0x%lx", (unsigned long)st);
        if (outAbs->AttributeCount == 1 && outAbs->pAttributeV1 && outAbs->pAttributeV1[0].ValueCount == 2) {
            const TOK_FQBN_T *ofq = (const TOK_FQBN_T *)outAbs->pAttributeV1[0].Values;
            CHECK(ofq[0].Version == 0x100020003ULL && ofq[1].Version == 0x400050006ULL &&
                  ofq[1].Name.Buffer && wcscmp(ofq[1].Name.Buffer, L"PkgB") == 0,
                  "FQBN elem 1 version/name");
        }

        /* Review #3: >64 KiB octet payload succeeds in container (no artificial 64 KiB cap) */
        typedef struct { const void *pValue; ULONG ValueLength; } OCTET_V1_T;
        BYTE *bigOct = (BYTE *)calloc(1, 70000);
        if (bigOct) {
            bigOct[0] = 0xAB; bigOct[69999] = 0xCD;
            OCTET_V1_T ov = { bigOct, 70000 };
            WCHAR bigNm[] = L"BigOct";
            TOK_SEC_ATTR_V1_T aBig = { { 12, 14, bigNm }, 0x10 /* OCTET_STRING */, 0, 0, 1, &ov };
            TOK_SEC_ATTRS_INFO_T infoBig = { 1, 0, 1, &aBig };
            ULONG bigRlen = 0;
            st = fnAbsToRel(&infoBig, NULL, &bigRlen);
            CHECK(st == (NTSTATUS)0xC0000023 && bigRlen > 70000,
                  "BigOct size query st=0x%lx len=%lu", (unsigned long)st, (unsigned long)bigRlen);
            BYTE *bigRel = (BYTE *)calloc(1, bigRlen + 16);
            if (bigRel) {
                ULONG cap = bigRlen + 16;
                st = fnAbsToRel(&infoBig, bigRel, &cap);
                CHECK(st == 0 && cap == bigRlen, "BigOct AbsToRel st=0x%lx", (unsigned long)st);
                free(bigRel);
            }
            free(bigOct);
        }

        /* Review #3: crafted wraparound voff = 0xFFFFFFFC (i386 wrap -> 0xC000000D, x64 unmapped -> 0xC0000005)
         * and voff < hdr_sz (0xC000000D both arches) rejected safely */
        BYTE badRel[64];
        memset(badRel, 0, sizeof(badRel));
        *(WORD *)(badRel + 0) = 1;
        *(DWORD *)(badRel + 4) = 1;
        *(DWORD *)(badRel + 8) = 16;   /* attr offset */
        *(DWORD *)(badRel + 16) = 24;  /* name_off */
        *(WORD *)(badRel + 20) = 0x10; /* OCTET_STRING */
        *(DWORD *)(badRel + 28) = 1;   /* vcount */
        *(DWORD *)(badRel + 32) = 0xFFFFFFFCu; /* wraparound voff */
        *(WCHAR *)(badRel + 40) = L'A';
        alen = sizeof(absBuf);
        st = fnRelToAbs(badRel, absBuf, &alen, 0);
        CHECK(st == (NTSTATUS)0xC000000D || st == (NTSTATUS)0xC0000005,
              "RelToAbs wraparound voff rejected safely st=0x%lx", (unsigned long)st);
        *(DWORD *)(badRel + 32) = 4u; /* voff < hdr_sz (20) */
        alen = sizeof(absBuf);
        st = fnRelToAbs(badRel, absBuf, &alen, 0);
        CHECK(st == (NTSTATUS)0xC000000D, "RelToAbs voff < hdr_sz -> INVALID_PARAMETER st=0x%lx", (unsigned long)st);

        /* Review #1: RtlNormalizeSecurityDescriptor with SE_DACL_PRESENT cleared + stale non-zero Dacl offset
         * and read-only sd pointer does not crash or leak */
        BYTE staleSd[64];
        memset(staleSd, 0, sizeof(staleSd));
        staleSd[0] = 1;
        *(WORD *)(staleSd + 2) = 0x8000; /* SE_SELF_RELATIVE only, SE_DACL_PRESENT cleared! */
        *(DWORD *)(staleSd + 16) = 20;   /* stale non-zero Dacl offset inside len */
        void *pStale = staleSd;
        ULONG staleOutLen = 0;
        BOOLEAN staleRes = fnNormSd(&pStale, 40, NULL, &staleOutLen, TRUE);
        CHECK(staleRes == TRUE || staleRes == FALSE, "NormalizeSD stale non-zero Dacl offset no crash");

        void **roSdPtr = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (roSdPtr) {
            BYTE *roSd = (BYTE *)roSdPtr + 64;
            memcpy(roSd, staleSd, 40);
            *roSdPtr = roSd;
            DWORD oldP = 0;
            VirtualProtect(roSdPtr, 4096, PAGE_READONLY, &oldP);
            CHECK(!fnNormSd(roSdPtr, 40, NULL, &staleOutLen, FALSE),
                  "NormalizeSD read-only sd pointer returns FALSE safely");
            VirtualFree(roSdPtr, 0, MEM_RELEASE);
        }
    }

    FreeSid(sidWorld);
    FreeSid(sidOwnerRights);
    FreeSid(sidUsers);
    FreeSid(sidAdmins);
}

/* ---------------- 3. RtlReplaceSystemDirectoryInPath ---------------- */
static void test_replace_sysdir(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pRtlReplaceSysDir)(UNICODE_STRING_T *, USHORT, USHORT, ULONG);
    pRtlReplaceSysDir fn = (pRtlReplaceSysDir)GetProcAddress(nt, "RtlReplaceSystemDirectoryInPath");
    CHECK(fn != NULL, "RtlReplaceSystemDirectoryInPath export");
    if (!fn) return;

    CHECK(fn(NULL, 0x014c, 0x8664, 0) == (NTSTATUS)0xC000000D, "NULL path -> INVALID_PARAMETER");

    /* Win11 26100: (Machine=0x8664, TargetMachine=0x014c) maps System32 -> SysWOW64 */
    WCHAR buf[128];
    wcscpy(buf, L"C:\\Windows\\System32\\kernel32.dll");
    UNICODE_STRING_T us = { (USHORT)(wcslen(buf) * 2), sizeof(buf), buf };
    NTSTATUS st = fn(&us, 0x8664 /* AMD64 */, 0x014c /* I386 */, 0);
    CHECK(st == 0, "System32->SysWOW64 st=0x%lx", (unsigned long)st);
    CHECK(_wcsicmp(buf, L"C:\\Windows\\SysWOW64\\kernel32.dll") == 0,
          "expected SysWOW64, got %ls", buf);

    /* Win11 26100: (Machine=0x014c, TargetMachine=0x8664) maps SysWOW64 -> System32 */
    st = fn(&us, 0x014c, 0x8664, 0);
    CHECK(st == 0 && _wcsicmp(buf, L"C:\\Windows\\System32\\kernel32.dll") == 0,
          "SysWOW64->System32 got %ls", buf);

    /* NT prefix \??\C:\Windows\System32\ntdll.dll */
    wcscpy(buf, L"\\??\\C:\\Windows\\System32\\ntdll.dll");
    us.Length = (USHORT)(wcslen(buf) * 2);
    st = fn(&us, 0x8664, 0x014c, 0);
    CHECK(st == 0 && _wcsicmp(buf, L"\\??\\C:\\Windows\\SysWOW64\\ntdll.dll") == 0,
          "NT prefix got %ls", buf);

    /* Non-matching prefix left untouched */
    wcscpy(buf, L"C:\\Windows\\System32Extra\\foo.dll");
    us.Length = (USHORT)(wcslen(buf) * 2);
    st = fn(&us, 0x8664, 0x014c, 0);
    CHECK(st == 0 && _wcsicmp(buf, L"C:\\Windows\\System32Extra\\foo.dll") == 0,
          "System32Extra untouched got %ls", buf);

    /* Review #6: read-only buffer on no-op call (System32 -> System32) must not AV */
    WCHAR *roBuf = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (roBuf) {
        wcscpy(roBuf, L"C:\\Windows\\System32\\kernel32.dll");
        DWORD oldP = 0;
        VirtualProtect(roBuf, 4096, PAGE_READONLY, &oldP);
        UNICODE_STRING_T roUs = { (USHORT)(wcslen(roBuf) * 2), (USHORT)((wcslen(roBuf) + 1) * 2), roBuf };
        st = fn(&roUs, 0x8664, 0x8664, 0);
        CHECK(st == 0, "No-op on PAGE_READONLY buffer st=0x%lx", (unsigned long)st);
        st = fn(&roUs, 0x014c, 0x8664, 0);
        CHECK(st == 0, "Non-matching Machine on PAGE_READONLY buffer st=0x%lx", (unsigned long)st);
        VirtualFree(roBuf, 0, MEM_RELEASE);
    }
}

/* ---------------- 4. NtWow64QueryInformationProcess64 (i386) ---------------- */
static void test_wow64_qip64(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *pNtWow64QIP64)(HANDLE, ULONG, void *, ULONG, ULONG *);
    pNtWow64QIP64 fn = (pNtWow64QIP64)GetProcAddress(nt, "NtWow64QueryInformationProcess64");
    if (!fn) return; /* x64 ntdll does not export NtWow64* */

    HANDLE self = (HANDLE)(LONG_PTR)-1;
    ULONG rl = 0;
    NTSTATUS st;

    /* ProcessTimes (4) */
    uint64_t times[4] = { 0 };
    st = fn(self, 4, times, sizeof(times), &rl);
    CHECK(st == 0 && rl == 32 && times[0] != 0, "Wow64 QIP64 ProcessTimes st=0x%lx rl=%lu",
          (unsigned long)st, (unsigned long)rl);

    /* ProcessVmCounters (3): 64-bit VM_COUNTERS = 88 bytes */
    BYTE vmc[88] = { 0 };
    rl = 0;
    st = fn(self, 3, vmc, sizeof(vmc), &rl);
    CHECK(st == 0 && rl == 88, "Wow64 QIP64 ProcessVmCounters st=0x%lx rl=%lu",
          (unsigned long)st, (unsigned long)rl);

    /* ProcessDebugPort (7): ULONG64 = 8 bytes */
    uint64_t dbgPort = 0x123456789abcdef0ULL;
    rl = 0;
    st = fn(self, 7, &dbgPort, sizeof(dbgPort), &rl);
    CHECK(st == 0 && rl == 8 && dbgPort == 0, "Wow64 QIP64 ProcessDebugPort st=0x%lx rl=%lu",
          (unsigned long)st, (unsigned long)rl);

    /* ProcessHandleCount (20): 4 bytes */
    ULONG hcnt = 0;
    rl = 0;
    st = fn(self, 20, &hcnt, sizeof(hcnt), &rl);
    CHECK(st == 0 && rl == 4, "Wow64 QIP64 ProcessHandleCount st=0x%lx rl=%lu cnt=%lu",
          (unsigned long)st, (unsigned long)rl, (unsigned long)hcnt);

    /* ProcessSessionInformation (24): 4 bytes */
    ULONG sess = 0xdeadbeef;
    rl = 0;
    st = fn(self, 24, &sess, sizeof(sess), &rl);
    CHECK(st == 0 && rl == 4 && sess != 0xdeadbeef, "Wow64 QIP64 SessionInfo st=0x%lx rl=%lu",
          (unsigned long)st, (unsigned long)rl);

    /* ProcessWow64Information (26): ULONG64 = 8 bytes */
    uint64_t wow = 0;
    rl = 0;
    st = fn(self, 26, &wow, sizeof(wow), &rl);
    CHECK(st == 0 && rl == 8 && wow != 0, "Wow64 QIP64 Wow64Info st=0x%lx rl=%lu wow=0x%llx",
          (unsigned long)st, (unsigned long)rl, (unsigned long long)wow);

    /* ProcessBreakOnTermination (29): 4 bytes */
    ULONG bot = 99;
    rl = 0;
    st = fn(self, 29, &bot, sizeof(bot), &rl);
    CHECK(st == 0 && rl == 4 && bot == 0, "Wow64 QIP64 BreakOnTerm st=0x%lx", (unsigned long)st);

    /* ProcessDebugFlags (31): 4 bytes */
    ULONG dflags = 0;
    rl = 0;
    st = fn(self, 31, &dflags, sizeof(dflags), &rl);
    CHECK(st == 0 && rl == 4, "Wow64 QIP64 DebugFlags st=0x%lx", (unsigned long)st);

    /* ProcessSubsystemInformation (75): 4 bytes */
    ULONG subsys = 99;
    rl = 0;
    st = fn(self, 75, &subsys, sizeof(subsys), &rl);
    CHECK(st == 0 && rl == 4 && subsys == 0, "Wow64 QIP64 Subsystem st=0x%lx subsys=%lu",
          (unsigned long)st, (unsigned long)subsys);

    /* Review #4: ProcessAffinityMask (21) and ProcessConsoleHostProcess (49) succeed on i386 */
    uint64_t aff = 0;
    rl = 0;
    st = fn(self, 21, &aff, sizeof(aff), &rl);
    CHECK(st == 0 && rl == 8 && aff != 0, "Wow64 QIP64 ProcessAffinityMask st=0x%lx rl=%lu aff=0x%llx",
          (unsigned long)st, (unsigned long)rl, (unsigned long long)aff);

    uint64_t conhost = 0xdeadbeefULL;
    rl = 0;
    st = fn(self, 49, &conhost, sizeof(conhost), &rl);
    CHECK(st == 0 && rl == 8 && conhost == 0, "Wow64 QIP64 ConsoleHostProcess st=0x%lx rl=%lu",
          (unsigned long)st, (unsigned long)rl);

    /* Review #4: ProcessBasicInformation (0) BasePriority is deterministic (no stack garbage) */
    BYTE pbiA[48], pbiB[48];
    memset(pbiA, 0xAA, sizeof(pbiA));
    memset(pbiB, 0x55, sizeof(pbiB));
    st = fn(self, 0, pbiA, sizeof(pbiA), &rl);
    CHECK(st == 0 && fn(self, 0, pbiB, sizeof(pbiB), &rl) == 0 &&
          memcmp(pbiA + 24, pbiB + 24, 4) == 0,
          "Wow64 QIP64 PBI BasePriority deterministic");

    /* Wrong size -> STATUS_INFO_LENGTH_MISMATCH */
    st = fn(self, 7, &dbgPort, 4, &rl);
    CHECK(st == (NTSTATUS)0xC0000004, "Wow64 QIP64 wrong size st=0x%lx", (unsigned long)st);
}

/* ---------------- 5. dcomp: CreateSurfaceFromHwnd & SetTransformParent ---------------- */
static const GUID IID_IDCompDevice_T        = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID IID_IDCompDesktopDevice_T = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c, 0x75, 0xce, 0x24, 0x33, 0x3f, 0x56, 0x02 } };

#define VT(p) (*(void ***)(p))
static void test_dcomp(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "load dcomp.dll");
    if (!dc) return;
    typedef HRESULT (WINAPI *pDCompCreateDev)(void *, const GUID *, void **);
    pDCompCreateDev fnCreate = (pDCompCreateDev)GetProcAddress(dc, "DCompositionCreateDevice");
    CHECK(fnCreate != NULL, "DCompositionCreateDevice export");
    if (!fnCreate) return;

    void *dev1 = NULL, *desk = NULL, *devOther = NULL;
    HRESULT hr = fnCreate(NULL, &IID_IDCompDevice_T, &dev1);
    CHECK(hr == S_OK && dev1 != NULL, "DCompositionCreateDevice(v1) hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !dev1) return;

    /* QI IDCompositionDesktopDevice */
    hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))VT(dev1)[0])(dev1, &IID_IDCompDesktopDevice_T, &desk);
    CHECK(hr == S_OK && desk != NULL, "QI DesktopDevice hr=0x%lx", (unsigned long)hr);

    hr = fnCreate(NULL, &IID_IDCompDevice_T, &devOther);
    CHECK(hr == S_OK && devOther != NULL, "second dcomp device hr=0x%lx", (unsigned long)hr);

    /* Create a real HWND */
    HWND hwnd = CreateWindowExA(0, "STATIC", "dcomp_test", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA for dcomp");

    /* IDCompositionDevice vtable:
     * 0:QI 1:AddRef 2:Release 3:Commit 4:WaitForCommit 5:GetFrameStats
     * 6:CreateTargetForHwnd 7:CreateVisual 8:CreateSurface 9:CreateVirtualSurface
     * 10:CreateSurfaceFromHandle 11:CreateSurfaceFromHwnd */
    void *surf1 = NULL, *surf2 = NULL;
    hr = ((HRESULT (WINAPI *)(void *, HWND, void **))VT(dev1)[11])(dev1, NULL, &surf1);
    CHECK(hr == E_INVALIDARG && surf1 == NULL, "CreateSurfaceFromHwnd(NULL) -> E_INVALIDARG, got 0x%lx", (unsigned long)hr);

    if (hwnd) {
        hr = ((HRESULT (WINAPI *)(void *, HWND, void **))VT(dev1)[11])(dev1, hwnd, &surf1);
        CHECK(hr == S_OK && surf1 != NULL, "DeviceV1::CreateSurfaceFromHwnd hr=0x%lx", (unsigned long)hr);

        /* IDCompositionDesktopDevice vtable:
         * 0..2:IUnknown 3..21:IDCompositionDevice2 (CreateVisual=6, ...)
         * Actually check exact slot: DesktopDevice inherits Device2 (22 methods: 0..21? Let's use dev1 CreateVisual + DesktopDevice slot) */
        void *v1 = NULL, *v2 = NULL, *v3 = NULL, *vOther = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void **))VT(dev1)[7])(dev1, &v1);
        CHECK(hr == S_OK && v1 != NULL, "CreateVisual v1");
        hr = ((HRESULT (WINAPI *)(void *, void **))VT(dev1)[7])(dev1, &v2);
        CHECK(hr == S_OK && v2 != NULL, "CreateVisual v2");
        hr = ((HRESULT (WINAPI *)(void *, void **))VT(dev1)[7])(dev1, &v3);
        CHECK(hr == S_OK && v3 != NULL, "CreateVisual v3");
        if (devOther) ((HRESULT (WINAPI *)(void *, void **))VT(devOther)[7])(devOther, &vOther);

        /* IDCompositionVisual vtable:
         * 0:QI 1:AddRef 2:Release 3:SetOffsetX(A) 4:SetOffsetX(f) 5:SetOffsetY(A) 6:SetOffsetY(f)
         * 7:SetTransform(O) 8:SetTransform(M) 9:SetTransformParent 10:SetEffect
         * 11:SetBitmapInterpolation 12:SetBorderMode 13:SetClip(O) 14:SetClip(R) 15:SetContent
         * 16:AddVisual 17:RemoveVisual 18:RemoveAllVisuals */
        if (v1 && surf1) {
            hr = ((HRESULT (WINAPI *)(void *, void *))VT(v1)[15])(v1, surf1);
            CHECK(hr == S_OK, "Visual::SetContent(hwndSurf) hr=0x%lx", (unsigned long)hr);
            if (vOther) {
                hr = ((HRESULT (WINAPI *)(void *, void *))VT(vOther)[15])(vOther, surf1);
                CHECK(hr == E_INVALIDARG, "cross-device SetContent(hwndSurf) -> E_INVALIDARG, got 0x%lx", (unsigned long)hr);
            }
        }

        /* SetTransformParent validation & cycle rejection */
        if (v1 && v2 && v3) {
            typedef HRESULT (WINAPI *pSetTP)(void *, void *);
            pSetTP setTP = (pSetTP)VT(v1)[9];
            /* Self-cycle must fail */
            hr = setTP(v1, v1);
            CHECK(hr == E_INVALIDARG, "SetTransformParent(self) -> E_INVALIDARG, got 0x%lx", (unsigned long)hr);
            /* Cross-device visual must fail */
            if (vOther) {
                hr = setTP(v1, vOther);
                CHECK(hr == E_INVALIDARG, "SetTransformParent(other dev) -> E_INVALIDARG, got 0x%lx", (unsigned long)hr);
            }
            /* Valid chain v3 -> v2 -> v1 */
            CHECK(setTP(v2, v1) == S_OK, "v2->SetTransformParent(v1)");
            CHECK(setTP(v3, v2) == S_OK, "v3->SetTransformParent(v2)");
            /* Indirect cycle v1 -> v3 must fail */
            hr = setTP(v1, v3);
            CHECK(hr == E_INVALIDARG, "SetTransformParent indirect cycle -> E_INVALIDARG, got 0x%lx", (unsigned long)hr);
            /* Clear transform parent */
            CHECK(setTP(v3, NULL) == S_OK, "v3->SetTransformParent(NULL)");
            /* Now v1 -> v3 is valid (no cycle) */
            CHECK(setTP(v1, v3) == S_OK, "v1->SetTransformParent(v3) after clear");
            CHECK(setTP(v1, NULL) == S_OK && setTP(v2, NULL) == S_OK, "clear transform parents");
        }

        /* Commit succeeds */
        hr = ((HRESULT (WINAPI *)(void *))VT(dev1)[3])(dev1);
        CHECK(hr == S_OK, "dcomp Commit hr=0x%lx", (unsigned long)hr);

        if (vOther) ((ULONG (WINAPI *)(void *))VT(vOther)[2])(vOther);
        if (v3) ((ULONG (WINAPI *)(void *))VT(v3)[2])(v3);
        if (v2) ((ULONG (WINAPI *)(void *))VT(v2)[2])(v2);
        if (v1) ((ULONG (WINAPI *)(void *))VT(v1)[2])(v1);
        if (surf2) ((ULONG (WINAPI *)(void *))VT(surf2)[2])(surf2);
        if (surf1) ((ULONG (WINAPI *)(void *))VT(surf1)[2])(surf1);
        DestroyWindow(hwnd);
    }

    if (devOther) ((ULONG (WINAPI *)(void *))VT(devOther)[2])(devOther);
    if (desk) ((ULONG (WINAPI *)(void *))VT(desk)[2])(desk);
    ((ULONG (WINAPI *)(void *))VT(dev1)[2])(dev1);
}

/* ---------------- 6. WIC tiled TIFF & 1/2/4-bpp TIFF ---------------- */
static const GUID CLSID_WICImagingFactory_T = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICImagingFactory_T  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID GUID_WICPixelFormatBlackWhite_T  = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x05 } };
static const GUID GUID_WICPixelFormat2bppGray_T    = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x06 } };
static const GUID GUID_WICPixelFormat4bppIndexed_T = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x03 } };
static const GUID GUID_WICPixelFormat24bppBGR_T    = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0c } };

static void wr16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }
static void wr_tag(BYTE *e, uint16_t tag, uint16_t type, uint32_t cnt, uint32_t val)
{
    wr16(e, tag); wr16(e + 2, type); wr32(e + 4, cnt); wr32(e + 8, val);
}

static HRESULT decode_tiff_mem(void *factory, const BYTE *tiff, size_t len,
                               GUID *outFmt, UINT *outW, UINT *outH,
                               BYTE *dst, UINT stride, UINT dstSize)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
    pCreateStreamOnHGlobal fnCS = (pCreateStreamOnHGlobal)GetProcAddress(ole, "CreateStreamOnHGlobal");
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hg) return E_OUTOFMEMORY;
    void *ptr = GlobalLock(hg);
    memcpy(ptr, tiff, len);
    GlobalUnlock(hg);
    void *stm = NULL;
    HRESULT hr = fnCS(hg, TRUE, &stm);
    if (FAILED(hr)) { GlobalFree(hg); return hr; }

    /* IWICImagingFactory::CreateDecoderFromStream = vtable slot 4 */
    void *dec = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, const GUID *, DWORD, void **))VT(factory)[4])(
        factory, stm, NULL, 0, &dec);
    ((ULONG (WINAPI *)(void *))VT(stm)[2])(stm);
    if (FAILED(hr) || !dec) return hr;

    /* IWICBitmapDecoder::GetFrame = vtable slot 13 */
    void *frame = NULL;
    hr = ((HRESULT (WINAPI *)(void *, UINT, void **))VT(dec)[13])(dec, 0, &frame);
    ((ULONG (WINAPI *)(void *))VT(dec)[2])(dec);
    if (FAILED(hr) || !frame) return hr;

    /* IWICBitmapSource: 3:GetSize 4:GetPixelFormat 7:CopyPixels */
    hr = ((HRESULT (WINAPI *)(void *, UINT *, UINT *))VT(frame)[3])(frame, outW, outH);
    if (SUCCEEDED(hr)) hr = ((HRESULT (WINAPI *)(void *, GUID *))VT(frame)[4])(frame, outFmt);
    if (SUCCEEDED(hr)) hr = ((HRESULT (WINAPI *)(void *, const void *, UINT, UINT, BYTE *))VT(frame)[7])(frame, NULL, stride, dstSize, dst);
    ((ULONG (WINAPI *)(void *))VT(frame)[2])(frame);
    return hr;
}

static void test_wic_tiff(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *pCoInitEx)(void *, DWORD);
    typedef HRESULT (WINAPI *pCoCreateInst)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void    (WINAPI *pCoUninit)(void);
    pCoInitEx fnInit = (pCoInitEx)GetProcAddress(ole, "CoInitializeEx");
    pCoCreateInst fnCI = (pCoCreateInst)GetProcAddress(ole, "CoCreateInstance");
    pCoUninit fnUninit = (pCoUninit)GetProcAddress(ole, "CoUninitialize");
    if (!fnInit || !fnCI || !fnUninit) return;
    fnInit(NULL, 0);

    void *factory = NULL;
    HRESULT hr = fnCI(&CLSID_WICImagingFactory_T, NULL, 1, &IID_IWICImagingFactory_T, &factory);
    CHECK(hr == S_OK && factory != NULL, "CoCreateInstance WIC factory hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !factory) { fnUninit(); return; }

    /* 6a. 1-bpp TILED grayscale TIFF: 24x20, 16x16 tiles (2x2 = 4 tiles) */
    {
        BYTE buf[2048];
        memset(buf, 0, sizeof(buf));
        buf[0] = 'I'; buf[1] = 'I'; wr16(buf + 2, 42); wr32(buf + 4, 8);
        /* 9 IFD tags at offset 8: 2 + 9*12 + 4 = 114 bytes -> ends at 122, align to 128 */
        wr16(buf + 8, 9);
        BYTE *e = buf + 10;
        uint32_t offs_pos = 128;
        uint32_t cnts_pos = 144;
        uint32_t tile_base = 160;
        uint32_t tile_sz = 2 * 16; /* 16px * 1bpp = 2 bytes/row * 16 rows = 32 bytes */
        wr_tag(e + 0*12, 256, 4, 1, 24);        /* ImageWidth */
        wr_tag(e + 1*12, 257, 4, 1, 20);        /* ImageLength */
        wr_tag(e + 2*12, 258, 3, 1, 1);         /* BitsPerSample = 1 */
        wr_tag(e + 3*12, 259, 3, 1, 1);         /* Compression = None */
        wr_tag(e + 4*12, 262, 3, 1, 1);         /* Photometric = BlackIsZero */
        wr_tag(e + 5*12, 322, 4, 1, 16);        /* TileWidth */
        wr_tag(e + 6*12, 323, 4, 1, 16);        /* TileLength */
        wr_tag(e + 7*12, 324, 4, 4, offs_pos);  /* TileOffsets */
        wr_tag(e + 8*12, 325, 4, 4, cnts_pos);  /* TileByteCounts */
        /* 4 tiles: (0,0)=0xAA, (1,0)=0x55, (0,1)=0xF0, (1,1)=0x0F */
        static const BYTE fills[4] = { 0xAA, 0x55, 0xF0, 0x0F };
        for (int t = 0; t < 4; t++) {
            wr32(buf + offs_pos + 4 * t, tile_base + (uint32_t)t * tile_sz);
            wr32(buf + cnts_pos + 4 * t, tile_sz);
            memset(buf + tile_base + (uint32_t)t * tile_sz, fills[t], tile_sz);
        }
        GUID fmt = { 0 };
        UINT w = 0, h = 0;
        BYTE px[20 * 4];
        memset(px, 0, sizeof(px));
        hr = decode_tiff_mem(factory, buf, tile_base + 4 * tile_sz, &fmt, &w, &h, px, 4, sizeof(px));
        CHECK(hr == S_OK && w == 24 && h == 20 && memcmp(&fmt, &GUID_WICPixelFormatBlackWhite_T, 16) == 0,
              "1bpp tiled TIFF decode hr=0x%lx %ux%u", (unsigned long)hr, w, h);
        if (hr == S_OK) {
            /* Row 0: cols 0..15 from tile 0 (0xAA, 0xAA), cols 16..23 from tile 1 (0x55) */
            CHECK(px[0] == 0xAA && px[1] == 0xAA && px[2] == 0x55,
                  "1bpp tiled row 0: %02x %02x %02x", px[0], px[1], px[2]);
            /* Row 16: cols 0..15 from tile 2 (0xF0, 0xF0), cols 16..23 from tile 3 (0x0F) */
            CHECK(px[16 * 4 + 0] == 0xF0 && px[16 * 4 + 1] == 0xF0 && px[16 * 4 + 2] == 0x0F,
                  "1bpp tiled row 16: %02x %02x %02x", px[16 * 4], px[16 * 4 + 1], px[16 * 4 + 2]);
        }
    }

    /* 6b. 2-bpp grayscale stripped TIFF: 4x2 */
    {
        BYTE buf[512];
        memset(buf, 0, sizeof(buf));
        buf[0] = 'I'; buf[1] = 'I'; wr16(buf + 2, 42); wr32(buf + 4, 8);
        wr16(buf + 8, 7);
        BYTE *e = buf + 10;
        wr_tag(e + 0*12, 256, 4, 1, 4);    /* Width */
        wr_tag(e + 1*12, 257, 4, 1, 2);    /* Height */
        wr_tag(e + 2*12, 258, 3, 1, 2);    /* BitsPerSample = 2 */
        wr_tag(e + 3*12, 259, 3, 1, 1);    /* Compression = None */
        wr_tag(e + 4*12, 262, 3, 1, 1);    /* Photometric = BlackIsZero */
        wr_tag(e + 5*12, 273, 4, 1, 128);  /* StripOffsets */
        wr_tag(e + 6*12, 279, 4, 1, 2);    /* StripByteCounts */
        buf[128] = 0x1B; /* 00 01 10 11 */
        buf[129] = 0xE4; /* 11 10 01 00 */
        GUID fmt = { 0 };
        UINT w = 0, h = 0;
        BYTE px[8] = { 0 };
        hr = decode_tiff_mem(factory, buf, 160, &fmt, &w, &h, px, 4, sizeof(px));
        CHECK(hr == S_OK && w == 4 && h == 2 && memcmp(&fmt, &GUID_WICPixelFormat2bppGray_T, 16) == 0,
              "2bpp gray TIFF decode hr=0x%lx %ux%u", (unsigned long)hr, w, h);
        if (hr == S_OK) {
            CHECK(px[0] == 0x1B && px[4] == 0xE4, "2bpp gray pixels %02x %02x", px[0], px[4]);
        }
    }

    /* 6c. 4-bpp TILED indexed TIFF: 12x10 with 8x8 tiles (2x2 tiles) */
    {
        BYTE buf[2048];
        memset(buf, 0, sizeof(buf));
        buf[0] = 'I'; buf[1] = 'I'; wr16(buf + 2, 42); wr32(buf + 4, 8);
        wr16(buf + 8, 9);
        BYTE *e = buf + 10;
        uint32_t offs_pos = 128, cnts_pos = 144, tile_base = 160;
        uint32_t tile_sz = 4 * 8; /* 8px * 4bpp = 4 bytes/row * 8 rows = 32 bytes */
        wr_tag(e + 0*12, 256, 4, 1, 12);
        wr_tag(e + 1*12, 257, 4, 1, 10);
        wr_tag(e + 2*12, 258, 3, 1, 4);
        wr_tag(e + 3*12, 259, 3, 1, 1);
        wr_tag(e + 4*12, 262, 3, 1, 3); /* Palette */
        wr_tag(e + 5*12, 322, 4, 1, 8);
        wr_tag(e + 6*12, 323, 4, 1, 8);
        wr_tag(e + 7*12, 324, 4, 4, offs_pos);
        wr_tag(e + 8*12, 325, 4, 4, cnts_pos);
        static const BYTE fills[4] = { 0x12, 0x34, 0x56, 0x78 };
        for (int t = 0; t < 4; t++) {
            wr32(buf + offs_pos + 4 * t, tile_base + (uint32_t)t * tile_sz);
            wr32(buf + cnts_pos + 4 * t, tile_sz);
            memset(buf + tile_base + (uint32_t)t * tile_sz, fills[t], tile_sz);
        }
        GUID fmt = { 0 };
        UINT w = 0, h = 0;
        BYTE px[10 * 8];
        memset(px, 0, sizeof(px));
        hr = decode_tiff_mem(factory, buf, tile_base + 4 * tile_sz, &fmt, &w, &h, px, 8, sizeof(px));
        CHECK(hr == S_OK && w == 12 && h == 10 && memcmp(&fmt, &GUID_WICPixelFormat4bppIndexed_T, 16) == 0,
              "4bpp tiled indexed TIFF decode hr=0x%lx %ux%u", (unsigned long)hr, w, h);
        if (hr == S_OK) {
            CHECK(px[0] == 0x12 && px[3] == 0x12 && px[4] == 0x34 && px[5] == 0x34,
                  "4bpp tiled row 0: %02x %02x %02x %02x", px[0], px[3], px[4], px[5]);
            CHECK(px[8 * 8 + 0] == 0x56 && px[8 * 8 + 4] == 0x78,
                  "4bpp tiled row 8: %02x %02x", px[8 * 8], px[8 * 8 + 4]);
        }
    }

    /* 6d. 8-bpp RGB TILED TIFF: 20x18 with 16x16 tiles */
    {
        BYTE buf[4096];
        memset(buf, 0, sizeof(buf));
        buf[0] = 'I'; buf[1] = 'I'; wr16(buf + 2, 42); wr32(buf + 4, 8);
        wr16(buf + 8, 10);
        BYTE *e = buf + 10;
        uint32_t offs_pos = 144, cnts_pos = 160, bps_pos = 176, tile_base = 192;
        uint32_t tile_sz = 16 * 16 * 3; /* 768 bytes */
        wr_tag(e + 0*12, 256, 4, 1, 20);
        wr_tag(e + 1*12, 257, 4, 1, 18);
        wr_tag(e + 2*12, 258, 3, 3, bps_pos);
        wr_tag(e + 3*12, 259, 3, 1, 1);
        wr_tag(e + 4*12, 262, 3, 1, 2); /* RGB */
        wr_tag(e + 5*12, 277, 3, 1, 3); /* SamplesPerPixel = 3 */
        wr_tag(e + 6*12, 322, 4, 1, 16);
        wr_tag(e + 7*12, 323, 4, 1, 16);
        wr_tag(e + 8*12, 324, 4, 4, offs_pos);
        wr_tag(e + 9*12, 325, 4, 4, cnts_pos);
        wr16(buf + bps_pos, 8); wr16(buf + bps_pos + 2, 8); wr16(buf + bps_pos + 4, 8);
        static const BYTE rgb[4][3] = { { 0x10, 0x20, 0x30 }, { 0x40, 0x50, 0x60 },
                                        { 0x70, 0x80, 0x90 }, { 0xA0, 0xB0, 0xC0 } };
        for (int t = 0; t < 4; t++) {
            wr32(buf + offs_pos + 4 * t, tile_base + (uint32_t)t * tile_sz);
            wr32(buf + cnts_pos + 4 * t, tile_sz);
            BYTE *tp = buf + tile_base + (uint32_t)t * tile_sz;
            for (UINT k = 0; k < 16 * 16; k++) { tp[3*k] = rgb[t][0]; tp[3*k+1] = rgb[t][1]; tp[3*k+2] = rgb[t][2]; }
        }
        GUID fmt = { 0 };
        UINT w = 0, h = 0;
        BYTE px[18 * 64];
        memset(px, 0, sizeof(px));
        hr = decode_tiff_mem(factory, buf, tile_base + 4 * tile_sz, &fmt, &w, &h, px, 64, sizeof(px));
        CHECK(hr == S_OK && w == 20 && h == 18 && memcmp(&fmt, &GUID_WICPixelFormat24bppBGR_T, 16) == 0,
              "8bpp RGB tiled TIFF hr=0x%lx %ux%u", (unsigned long)hr, w, h);
        if (hr == S_OK) {
            /* BGR order! tile 0 at (0,0) -> 30,20,10; tile 1 at (16,0) -> 60,50,40; tile 3 at (16,16) -> C0,B0,A0 */
            CHECK(px[0] == 0x30 && px[1] == 0x20 && px[2] == 0x10, "RGB tile 0");
            CHECK(px[16*3] == 0x60 && px[16*3+1] == 0x50 && px[16*3+2] == 0x40, "RGB tile 1");
            CHECK(px[16*64 + 16*3] == 0xC0 && px[16*64 + 16*3 + 1] == 0xB0 && px[16*64 + 16*3 + 2] == 0xA0, "RGB tile 3");
        }
    }

    /* 6e. Review #5: Crafted tiled TIFF with huge tile count (1024x1024, 1x1 tiles, 1 TileOffset)
     * must not hang, and 0 TileOffsets must return WINCODEC_ERR_BADIMAGE */
    {
        BYTE buf[256];
        memset(buf, 0, sizeof(buf));
        buf[0] = 'I'; buf[1] = 'I'; wr16(buf + 2, 42); wr32(buf + 4, 8);
        wr16(buf + 8, 9);
        BYTE *e = buf + 10;
        wr_tag(e + 0*12, 256, 4, 1, 1024); /* Width */
        wr_tag(e + 1*12, 257, 4, 1, 1024); /* Height */
        wr_tag(e + 2*12, 258, 3, 1, 1);    /* 1-bpp */
        wr_tag(e + 3*12, 259, 3, 1, 1);    /* uncompressed */
        wr_tag(e + 4*12, 262, 3, 1, 1);    /* BlackIsZero */
        wr_tag(e + 5*12, 322, 4, 1, 1);    /* TileWidth = 1 */
        wr_tag(e + 6*12, 323, 4, 1, 1);    /* TileLength = 1 */
        wr_tag(e + 7*12, 324, 4, 1, 180);  /* 1 TileOffset only (vs 1,048,576 declared tiles!) */
        wr_tag(e + 8*12, 325, 4, 1, 1);    /* 1 TileByteCount */
        buf[180] = 0x80;
        GUID fmt = { 0 };
        UINT w = 0, h = 0;
        BYTE *px = (BYTE *)calloc(1, 1024 * 128);
        if (px) {
            DWORD t0 = GetTickCount();
            hr = decode_tiff_mem(factory, buf, 200, &fmt, &w, &h, px, 128, 1024 * 128);
            DWORD dt = GetTickCount() - t0;
            CHECK(hr == S_OK && dt < 1000 && px[0] == 0x80 && px[1] == 0,
                  "Crafted 1M-tile TIFF with 1 offset fast hr=0x%lx dt=%lums", (unsigned long)hr, (unsigned long)dt);
            free(px);
        }
        /* Empty TileOffsets (count=0) -> BADIMAGE */
        wr_tag(e + 7*12, 324, 4, 0, 0);
        BYTE tinyPx[128] = { 0 };
        hr = decode_tiff_mem(factory, buf, 200, &fmt, &w, &h, tinyPx, 128, sizeof(tinyPx));
        CHECK(FAILED(hr), "Crafted 0-TileOffsets TIFF rejected hr=0x%lx", (unsigned long)hr);
    }

    ((ULONG (WINAPI *)(void *))VT(factory)[2])(factory);
    fnUninit();
}

int main(void)
{
    test_file2_apis();
    test_ntdll_sec();
    test_replace_sysdir();
    test_wow64_qip64();
    test_dcomp();
    test_wic_tiff();

    if (g_fail) {
        fprintf(stderr, "TEST_STUBS_P1_W1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_STUBS_P1_W1_1440 OK\n");
    return 0;
}
