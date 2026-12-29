#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
#define ST_SUCCESS           ((NTSTATUS)0x00000000)
#define ST_ACCESS_VIOLATION  ((NTSTATUS)0xC0000005)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#define ST_NO_MEMORY         ((NTSTATUS)0xC0000017)
#define ST_BUFFER_TOO_SMALL  ((NTSTATUS)0xC0000023)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

typedef struct _RTL_HANDLE_ {
    struct _RTL_HANDLE_ *Next;
} RTL_HANDLE_;

typedef struct _RTL_HANDLE_TABLE_ {
    ULONG MaxHandleCount;
    ULONG HandleSize;
    ULONG Unused[2];
    void *NextFree;
    void *FirstHandle;
    void *ReservedMemory;
    void *MaxHandle;
} RTL_HANDLE_TABLE_;

typedef struct _RTL_BUFFER_ {
    BYTE  *Buffer;
    BYTE  *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void  *ReservedForIMalloc;
} RTL_BUFFER_;

typedef struct _SID_ATTR_ {
    void *Sid;
    DWORD Attributes;
} SID_ATTR_;

typedef struct _SID_HASH_ {
    ULONG SidCount;
    const SID_ATTR_ *SidAttr;
    ULONG_PTR Hash[32];
} SID_HASH_;

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

typedef void     (WINAPI *pfn_RtlInitializeHandleTable)(ULONG, ULONG, RTL_HANDLE_TABLE_ *);
typedef NTSTATUS (WINAPI *pfn_RtlDestroyHandleTable)(RTL_HANDLE_TABLE_ *);
typedef RTL_HANDLE_ *(WINAPI *pfn_RtlAllocateHandle)(RTL_HANDLE_TABLE_ *, ULONG *);
typedef BOOLEAN  (WINAPI *pfn_RtlFreeHandle)(RTL_HANDLE_TABLE_ *, RTL_HANDLE_ *);
typedef BOOLEAN  (WINAPI *pfn_RtlIsValidHandle)(const RTL_HANDLE_TABLE_ *, const RTL_HANDLE_ *);
typedef BOOLEAN  (WINAPI *pfn_RtlIsValidIndexHandle)(const RTL_HANDLE_TABLE_ *, ULONG, RTL_HANDLE_ **);
typedef NTSTATUS (WINAPI *pfn_RtlpEnsureBufferSize)(ULONG, RTL_BUFFER_ *, SIZE_T);
typedef DWORD    (WINAPI *pfn_RtlConvertDeviceFamilyInfoToString)(DWORD *, DWORD *, WCHAR *, WCHAR *);
typedef void    *(WINAPI *pfn_RtlAddressInSectionTable)(const void *, void *, DWORD);
typedef NTSTATUS (WINAPI *pfn_RtlInitializeSid)(void *, const BYTE *, BYTE);
typedef NTSTATUS (__cdecl *pfn_RtlInitializeSidEx)(void *, const BYTE *, BYTE, ...);
typedef NTSTATUS (WINAPI *pfn_RtlAllocateAndInitializeSid)(const BYTE *, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, void **);
typedef NTSTATUS (WINAPI *pfn_RtlAllocateAndInitializeSidEx)(const BYTE *, BYTE, const DWORD *, void **);
typedef void    *(WINAPI *pfn_RtlFreeSid)(void *);
typedef NTSTATUS (WINAPI *pfn_RtlCopySid)(DWORD, void *, const void *);
typedef NTSTATUS (WINAPI *pfn_RtlCreateVirtualAccountSid)(const UNICODE_STRING_ *, const void *, void *, ULONG *);
typedef NTSTATUS (WINAPI *pfn_RtlSidHashInitialize)(const SID_ATTR_ *, ULONG, SID_HASH_ *);
typedef const SID_ATTR_ *(WINAPI *pfn_RtlSidHashLookup)(const SID_HASH_ *, const void *);
typedef NTSTATUS (WINAPI *pfn_RtlAddAccessFilterAce)(void *, ULONG, ULONG, const void *, BYTE, DWORD, const void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_RtlGetAppContainerParent)(const void *, void **);
typedef NTSTATUS (WINAPI *pfn_RtlCreateAcl)(void *, DWORD, DWORD);
typedef NTSTATUS (WINAPI *pfn_RtlQueryInformationAcl)(void *, void *, DWORD, DWORD);
typedef NTSTATUS (WINAPI *pfn_RtlAddAccessAllowedAce)(void *, DWORD, DWORD, const void *);
typedef NTSTATUS (WINAPI *pfn_RtlDeleteAce)(void *, DWORD);
typedef void     (WINAPI *pfn_RtlCopyLuidAndAttributesArray)(ULONG, const void *, void *);
typedef NTSTATUS (WINAPI *pfn_RtlCreateSecurityDescriptor)(void *, DWORD);
typedef NTSTATUS (WINAPI *pfn_RtlCopySecurityDescriptor)(const void *, void *);
typedef NTSTATUS (WINAPI *pfn_RtlAbsoluteToSelfRelativeSD)(const void *, void *, ULONG *);
typedef NTSTATUS (WINAPI *pfn_RtlSelfRelativeToAbsoluteSD)(const void *, void *, DWORD *, void *, DWORD *, void *, DWORD *, void *, DWORD *, void *, DWORD *);
typedef NTSTATUS (WINAPI *pfn_RtlSelfRelativeToAbsoluteSD2)(void *, ULONG *);
typedef NTSTATUS (WINAPI *pfn_RtlQuerySecurityObject)(const void *, DWORD, void *, ULONG, ULONG *);
typedef BOOLEAN  (WINAPI *pfn_RtlNormalizeSecurityDescriptor)(void **, ULONG, void **, ULONG *, BOOLEAN);
typedef NTSTATUS (WINAPI *pfn_RtlReplaceSidInSd)(void *, const void *, const void *, ULONG *);

static void test_handle_tables(HMODULE nt, void *ro_page, void *na_page)
{
    pfn_RtlInitializeHandleTable init_ht = (pfn_RtlInitializeHandleTable)GetProcAddress(nt, "RtlInitializeHandleTable");
    pfn_RtlDestroyHandleTable    dest_ht = (pfn_RtlDestroyHandleTable)GetProcAddress(nt, "RtlDestroyHandleTable");
    pfn_RtlAllocateHandle        alloc_h = (pfn_RtlAllocateHandle)GetProcAddress(nt, "RtlAllocateHandle");
    pfn_RtlFreeHandle            free_h  = (pfn_RtlFreeHandle)GetProcAddress(nt, "RtlFreeHandle");
    pfn_RtlIsValidHandle         valid_h = (pfn_RtlIsValidHandle)GetProcAddress(nt, "RtlIsValidHandle");
    pfn_RtlIsValidIndexHandle    valid_i = (pfn_RtlIsValidIndexHandle)GetProcAddress(nt, "RtlIsValidIndexHandle");
    CHECK(init_ht && dest_ht && alloc_h && free_h && valid_h && valid_i, "handle table exports exist");
    if (!init_ht || !dest_ht || !alloc_h || !free_h || !valid_h || !valid_i) return;

    /* 1. Valid lifecycle */
    RTL_HANDLE_TABLE_ tab;
    memset(&tab, 0xCC, sizeof(tab));
    init_ht(16, 32, &tab);
    CHECK(tab.MaxHandleCount == 16 && tab.HandleSize == 32 && tab.FirstHandle == NULL, "init_ht fields");

    ULONG idx0 = 99, idx1 = 99;
    RTL_HANDLE_ *h0 = alloc_h(&tab, &idx0);
    RTL_HANDLE_ *h1 = alloc_h(&tab, &idx1);
    CHECK(h0 != NULL && h1 != NULL && h0 != h1, "alloc two handles");
    CHECK(idx0 == 0 && idx1 == 1, "handle indices 0 and 1");
    CHECK(!valid_h(&tab, h0), "newly allocated handle invalid until bit 0 set");
    h0->Next = (RTL_HANDLE_ *)(uintptr_t)1; /* RTL_HANDLE_ALLOCATED */
    h1->Next = (RTL_HANDLE_ *)(uintptr_t)1;
    CHECK(valid_h(&tab, h0) && valid_h(&tab, h1), "allocated handles valid");

    RTL_HANDLE_ *out_h = NULL;
    CHECK(valid_i(&tab, 1, &out_h) && out_h == h1, "RtlIsValidIndexHandle(1)");
    CHECK(!valid_i(&tab, 2, &out_h), "RtlIsValidIndexHandle(2) false for free slot");
    CHECK(!valid_i(&tab, 1, (RTL_HANDLE_ **)ro_page), "RtlIsValidIndexHandle RO out fails cleanly");
    CHECK(!valid_i(&tab, 1, (RTL_HANDLE_ **)na_page), "RtlIsValidIndexHandle NOACCESS out fails cleanly");

    CHECK(free_h(&tab, h0), "free h0");
    CHECK(!valid_h(&tab, h0), "freed h0 invalid");
    CHECK(!free_h(&tab, h0), "double-free h0 returns FALSE");

    ULONG idx2 = 99;
    RTL_HANDLE_ *h2 = alloc_h(&tab, &idx2);
    CHECK(h2 == h0 && idx2 == 0, "reallocates freed slot 0");
    h2->Next = (RTL_HANDLE_ *)(uintptr_t)1;

    /* 2. Corrupted NextFree: unmapped, RO, out-of-bounds, unaligned */
    void *saved_nf = tab.NextFree;
    tab.NextFree = na_page;
    CHECK(alloc_h(&tab, &idx0) == NULL, "corrupted NextFree=NOACCESS returns NULL");
    tab.NextFree = ro_page;
    CHECK(alloc_h(&tab, &idx0) == NULL, "corrupted NextFree=RO returns NULL");
    tab.NextFree = (BYTE *)tab.FirstHandle - 32;
    CHECK(alloc_h(&tab, &idx0) == NULL, "corrupted NextFree<FirstHandle returns NULL");
    tab.NextFree = tab.ReservedMemory;
    CHECK(alloc_h(&tab, &idx0) == NULL, "corrupted NextFree==ReservedMemory returns NULL");
    tab.NextFree = (BYTE *)tab.FirstHandle + 1;
    CHECK(alloc_h(&tab, &idx0) == NULL, "corrupted unaligned NextFree returns NULL");
    tab.NextFree = saved_nf;

    /* 3. HandleSize == 0 / < sizeof(void*) (no SIGFPE!) */
    ULONG saved_hsz = tab.HandleSize;
    tab.HandleSize = 0;
    CHECK(alloc_h(&tab, &idx0) == NULL, "HandleSize==0 alloc returns NULL");
    CHECK(!free_h(&tab, h1), "HandleSize==0 free returns FALSE");
    CHECK(!valid_h(&tab, h1), "HandleSize==0 isValid returns FALSE");
    CHECK(!valid_i(&tab, 1, &out_h), "HandleSize==0 isValidIndex returns FALSE");
    tab.HandleSize = 1;
    CHECK(alloc_h(&tab, &idx0) == NULL, "HandleSize==1 alloc returns NULL");
    CHECK(!free_h(&tab, h1), "HandleSize==1 free returns FALSE");
    CHECK(!valid_h(&tab, h1), "HandleSize==1 isValid returns FALSE");
    CHECK(!valid_i(&tab, 1, &out_h), "HandleSize==1 isValidIndex returns FALSE");
    tab.HandleSize = saved_hsz;

    /* 4. RO / NOACCESS table & handle pointers */
    init_ht(8, 32, (RTL_HANDLE_TABLE_ *)ro_page);
    init_ht(8, 32, (RTL_HANDLE_TABLE_ *)na_page);
    CHECK(dest_ht((RTL_HANDLE_TABLE_ *)ro_page) == ST_ACCESS_VIOLATION, "destroy RO table");
    CHECK(dest_ht((RTL_HANDLE_TABLE_ *)na_page) == ST_ACCESS_VIOLATION, "destroy NOACCESS table");
    CHECK(alloc_h((RTL_HANDLE_TABLE_ *)ro_page, &idx0) == NULL, "alloc RO table");
    CHECK(alloc_h((RTL_HANDLE_TABLE_ *)na_page, &idx0) == NULL, "alloc NOACCESS table");
    CHECK(!free_h((RTL_HANDLE_TABLE_ *)ro_page, h1), "free RO table");
    CHECK(!free_h((RTL_HANDLE_TABLE_ *)na_page, h1), "free NOACCESS table");
    CHECK(!free_h(&tab, (RTL_HANDLE_ *)ro_page), "free RO handle");
    CHECK(!free_h(&tab, (RTL_HANDLE_ *)na_page), "free NOACCESS handle");
    CHECK(!valid_h((const RTL_HANDLE_TABLE_ *)na_page, h1), "isValid NOACCESS table");
    CHECK(!valid_h(&tab, (const RTL_HANDLE_ *)na_page), "isValid NOACCESS handle");
    CHECK(!valid_i((const RTL_HANDLE_TABLE_ *)na_page, 0, &out_h), "isValidIndex NOACCESS table");

    /* Allocate with RO/NOACCESS index pointer must not crash */
    RTL_HANDLE_ *h3 = alloc_h(&tab, (ULONG *)ro_page);
    CHECK(h3 != NULL, "alloc with RO index succeeds without crash");
    if (h3) {
        h3->Next = (RTL_HANDLE_ *)(uintptr_t)1;
        CHECK(free_h(&tab, h3), "free h3");
    }

    CHECK(dest_ht(&tab) == ST_SUCCESS, "destroy valid table");
    CHECK(tab.FirstHandle == NULL && tab.NextFree == NULL, "destroyed table cleared");

    /* 5. Other ntdll_rtl_ext RO/NOACCESS checks */
    pfn_RtlConvertDeviceFamilyInfoToString dev_fam =
        (pfn_RtlConvertDeviceFamilyInfoToString)GetProcAddress(nt, "RtlConvertDeviceFamilyInfoToString");
    if (dev_fam) {
        DWORD fsz = 128, dsz = 128;
        WCHAR buf[64];
        CHECK(dev_fam(&fsz, &dsz, (WCHAR *)ro_page, buf) == (DWORD)ST_ACCESS_VIOLATION, "DevFamily RO family");
        CHECK(dev_fam(&fsz, &dsz, buf, (WCHAR *)na_page) == (DWORD)ST_ACCESS_VIOLATION, "DevFamily NOACCESS form");
        CHECK(dev_fam((DWORD *)ro_page, &dsz, buf, buf) == (DWORD)ST_ACCESS_VIOLATION, "DevFamily RO fsz");
        CHECK(dev_fam(&fsz, &dsz, buf, buf) == (DWORD)ST_SUCCESS, "DevFamily valid");
    }
    pfn_RtlAddressInSectionTable addr_sec =
        (pfn_RtlAddressInSectionTable)GetProcAddress(nt, "RtlAddressInSectionTable");
    if (addr_sec) {
        CHECK(addr_sec(na_page, (void *)0x10000, 0x1000) == NULL, "AddressInSectionTable NOACCESS");
    }
}

static void test_ensure_buffer_size(HMODULE nt, void *ro_page, void *na_page)
{
    pfn_RtlpEnsureBufferSize ensure = (pfn_RtlpEnsureBufferSize)GetProcAddress(nt, "RtlpEnsureBufferSize");
    CHECK(ensure != NULL, "RtlpEnsureBufferSize export exists");
    if (!ensure) return;

    BYTE stat_buf[64];
    memcpy(stat_buf, "hello-world", 12);
    RTL_BUFFER_ b;
    memset(&b, 0, sizeof(b));
    b.Buffer = stat_buf;
    b.StaticBuffer = stat_buf;
    b.Size = 12;
    b.StaticSize = sizeof(stat_buf);

    /* Grow within static buffer */
    CHECK(ensure(0, &b, 48) == ST_SUCCESS, "grow within StaticSize");
    CHECK(b.Buffer == stat_buf && b.Size == 48, "stays in StaticBuffer");

    /* Grow past static buffer into dynamic heap with copy */
    CHECK(ensure(0, &b, 256) == ST_SUCCESS, "grow to dynamic 256B");
    CHECK(b.Buffer != stat_buf && b.Buffer != NULL && b.Size == 256, "allocated dynamic buffer");
    CHECK(memcmp(b.Buffer, "hello-world", 12) == 0, "preserved data on grow");
    HeapFree(GetProcessHeap(), 0, b.Buffer);

    /* Reset and test overflow / RO / NOACCESS */
    b.Buffer = stat_buf;
    b.Size = 16;
    CHECK(ensure(0, (RTL_BUFFER_ *)ro_page, 32) == ST_ACCESS_VIOLATION, "EnsureBufferSize RO buf");
    CHECK(ensure(0, (RTL_BUFFER_ *)na_page, 32) == ST_ACCESS_VIOLATION, "EnsureBufferSize NOACCESS buf");
    CHECK(ensure(1, &b, (SIZE_T)-1) == ST_NO_MEMORY, "EnsureBufferSize SIZE_MAX returns NO_MEMORY");

#if defined(_WIN64) || defined(__x86_64__)
    /* H46-UNI-07: artificial 1 GiB (0x40000000) cap removed on 64-bit */
    b.Buffer = stat_buf;
    b.Size = 16;
    SIZE_T over_1gib = (SIZE_T)0x40001000u; /* 1 GiB + 4 KiB */
    NTSTATUS st = ensure(1 /* RTL_ENSURE_BUFFER_SIZE_NO_COPY */, &b, over_1gib);
    CHECK(st == ST_SUCCESS, "64-bit RtlpEnsureBufferSize > 1 GiB succeeds (no 1 GiB cap)");
    if (st == ST_SUCCESS && b.Buffer && b.Buffer != stat_buf) {
        b.Buffer[0] = 0x5A;
        b.Buffer[over_1gib - 1] = 0xA5;
        CHECK(b.Buffer[0] == 0x5A && b.Buffer[over_1gib - 1] == 0xA5, "> 1 GiB buffer writable at both ends");
        HeapFree(GetProcessHeap(), 0, b.Buffer);
    }
#endif
}

static void test_sec_exports(HMODULE nt, void *ro_page, void *na_page)
{
    pfn_RtlInitializeSid           init_sid     = (pfn_RtlInitializeSid)GetProcAddress(nt, "RtlInitializeSid");
    pfn_RtlInitializeSidEx         init_sid_ex  = (pfn_RtlInitializeSidEx)GetProcAddress(nt, "RtlInitializeSidEx");
    pfn_RtlAllocateAndInitializeSid alloc_sid   = (pfn_RtlAllocateAndInitializeSid)GetProcAddress(nt, "RtlAllocateAndInitializeSid");
    pfn_RtlAllocateAndInitializeSidEx alloc_sid_ex = (pfn_RtlAllocateAndInitializeSidEx)GetProcAddress(nt, "RtlAllocateAndInitializeSidEx");
    pfn_RtlFreeSid                 free_sid     = (pfn_RtlFreeSid)GetProcAddress(nt, "RtlFreeSid");
    pfn_RtlCopySid                 copy_sid     = (pfn_RtlCopySid)GetProcAddress(nt, "RtlCopySid");
    pfn_RtlCreateVirtualAccountSid virt_sid     = (pfn_RtlCreateVirtualAccountSid)GetProcAddress(nt, "RtlCreateVirtualAccountSid");
    pfn_RtlSidHashInitialize       hash_init    = (pfn_RtlSidHashInitialize)GetProcAddress(nt, "RtlSidHashInitialize");
    pfn_RtlSidHashLookup           hash_lkp     = (pfn_RtlSidHashLookup)GetProcAddress(nt, "RtlSidHashLookup");
    pfn_RtlAddAccessFilterAce      add_filt     = (pfn_RtlAddAccessFilterAce)GetProcAddress(nt, "RtlAddAccessFilterAce");
    pfn_RtlGetAppContainerParent   ac_parent    = (pfn_RtlGetAppContainerParent)GetProcAddress(nt, "RtlGetAppContainerParent");
    pfn_RtlCreateAcl               create_acl   = (pfn_RtlCreateAcl)GetProcAddress(nt, "RtlCreateAcl");
    pfn_RtlQueryInformationAcl     query_acl    = (pfn_RtlQueryInformationAcl)GetProcAddress(nt, "RtlQueryInformationAcl");
    pfn_RtlAddAccessAllowedAce     add_ace      = (pfn_RtlAddAccessAllowedAce)GetProcAddress(nt, "RtlAddAccessAllowedAce");
    pfn_RtlDeleteAce               del_ace      = (pfn_RtlDeleteAce)GetProcAddress(nt, "RtlDeleteAce");
    pfn_RtlCopyLuidAndAttributesArray copy_luid = (pfn_RtlCopyLuidAndAttributesArray)GetProcAddress(nt, "RtlCopyLuidAndAttributesArray");
    pfn_RtlCreateSecurityDescriptor create_sd   = (pfn_RtlCreateSecurityDescriptor)GetProcAddress(nt, "RtlCreateSecurityDescriptor");
    pfn_RtlCopySecurityDescriptor  copy_sd      = (pfn_RtlCopySecurityDescriptor)GetProcAddress(nt, "RtlCopySecurityDescriptor");
    pfn_RtlAbsoluteToSelfRelativeSD abs_to_rel  = (pfn_RtlAbsoluteToSelfRelativeSD)GetProcAddress(nt, "RtlAbsoluteToSelfRelativeSD");
    pfn_RtlSelfRelativeToAbsoluteSD rel_to_abs  = (pfn_RtlSelfRelativeToAbsoluteSD)GetProcAddress(nt, "RtlSelfRelativeToAbsoluteSD");
    pfn_RtlSelfRelativeToAbsoluteSD2 rel_to_abs2 = (pfn_RtlSelfRelativeToAbsoluteSD2)GetProcAddress(nt, "RtlSelfRelativeToAbsoluteSD2");
    pfn_RtlQuerySecurityObject     query_so     = (pfn_RtlQuerySecurityObject)GetProcAddress(nt, "RtlQuerySecurityObject");
    pfn_RtlNormalizeSecurityDescriptor norm_sd  = (pfn_RtlNormalizeSecurityDescriptor)GetProcAddress(nt, "RtlNormalizeSecurityDescriptor");
    pfn_RtlReplaceSidInSd          repl_sid     = (pfn_RtlReplaceSidInSd)GetProcAddress(nt, "RtlReplaceSidInSd");

    BYTE auth[6] = { 0, 0, 0, 0, 0, 5 };
    BYTE sid1[68], sid2[68];
    CHECK(init_sid && init_sid(sid1, auth, 1) == ST_SUCCESS, "RtlInitializeSid valid");
    CHECK(init_sid(ro_page, auth, 1) == ST_ACCESS_VIOLATION, "RtlInitializeSid RO dst");
    CHECK(init_sid(sid1, (const BYTE *)na_page, 1) == ST_ACCESS_VIOLATION, "RtlInitializeSid NOACCESS auth");

    if (init_sid_ex) {
        CHECK(init_sid_ex(sid1, auth, 2, (DWORD)32, (DWORD)544) == ST_SUCCESS, "RtlInitializeSidEx valid");
        CHECK(init_sid_ex(ro_page, auth, 1, (DWORD)18) == ST_ACCESS_VIOLATION, "RtlInitializeSidEx RO dst");
        CHECK(init_sid_ex(sid1, (const BYTE *)na_page, 1, (DWORD)18) == ST_ACCESS_VIOLATION, "RtlInitializeSidEx NOACCESS auth");
    }
    if (alloc_sid && free_sid) {
        void *s = NULL;
        CHECK(alloc_sid(auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, &s) == ST_SUCCESS && s != NULL, "RtlAllocateAndInitializeSid valid");
        if (s) free_sid(s);
        CHECK(alloc_sid(auth, 1, 18, 0, 0, 0, 0, 0, 0, 0, (void **)ro_page) == ST_ACCESS_VIOLATION, "AllocInitSid RO out");
        CHECK(alloc_sid((const BYTE *)na_page, 1, 18, 0, 0, 0, 0, 0, 0, 0, &s) == ST_ACCESS_VIOLATION, "AllocInitSid NOACCESS auth");
    }
    if (alloc_sid_ex && free_sid) {
        DWORD subs[2] = { 32, 544 };
        void *s = NULL;
        CHECK(alloc_sid_ex(auth, 2, subs, &s) == ST_SUCCESS && s != NULL, "RtlAllocateAndInitializeSidEx valid");
        if (s) free_sid(s);
        CHECK(alloc_sid_ex(auth, 2, subs, (void **)ro_page) == ST_ACCESS_VIOLATION, "AllocInitSidEx RO out");
        CHECK(alloc_sid_ex(auth, 2, (const DWORD *)na_page, &s) == ST_ACCESS_VIOLATION, "AllocInitSidEx NOACCESS subs");
    }
    if (copy_sid) {
        CHECK(copy_sid(sizeof(sid2), sid2, sid1) == ST_SUCCESS, "RtlCopySid valid");
        CHECK(copy_sid(sizeof(sid2), ro_page, sid1) == ST_ACCESS_VIOLATION, "RtlCopySid RO dst");
        CHECK(copy_sid(sizeof(sid2), sid2, na_page) == ST_ACCESS_VIOLATION, "RtlCopySid NOACCESS src");
    }
    if (virt_sid) {
        WCHAR nm[] = L"TestSvc";
        UNICODE_STRING_ us = { (USHORT)(7 * 2), (USHORT)(8 * 2), nm };
        ULONG slen = sizeof(sid2);
        CHECK(virt_sid(&us, NULL, sid2, &slen) == ST_SUCCESS, "RtlCreateVirtualAccountSid valid");
        slen = sizeof(sid2);
        CHECK(virt_sid(&us, NULL, ro_page, &slen) == ST_ACCESS_VIOLATION, "CreateVirtualAccountSid RO dst");
        CHECK(virt_sid(&us, NULL, sid2, (ULONG *)ro_page) == ST_ACCESS_VIOLATION, "CreateVirtualAccountSid RO len");
    }
    if (hash_init && hash_lkp) {
        SID_ATTR_ sa = { sid1, 0 };
        SID_HASH_ sh;
        CHECK(hash_init(&sa, 1, &sh) == ST_SUCCESS, "RtlSidHashInitialize valid");
        CHECK(hash_lkp(&sh, sid1) == &sa, "RtlSidHashLookup finds sid1");
        CHECK(hash_init(&sa, 1, (SID_HASH_ *)ro_page) == ST_ACCESS_VIOLATION, "SidHashInit RO hash");
        CHECK(hash_init((const SID_ATTR_ *)na_page, 1, &sh) == ST_ACCESS_VIOLATION, "SidHashInit NOACCESS attr");
        CHECK(hash_lkp((const SID_HASH_ *)na_page, sid1) == NULL, "SidHashLookup NOACCESS hash");
    }
    if (ac_parent) {
        void *out_p = NULL;
        CHECK(ac_parent(sid1, (void **)ro_page) == ST_ACCESS_VIOLATION, "GetAppContainerParent RO out");
        CHECK(ac_parent(na_page, &out_p) == ST_ACCESS_VIOLATION, "GetAppContainerParent NOACCESS sid");
    }

    /* ACLs */
    BYTE acl_buf[256];
    CHECK(create_acl && create_acl(acl_buf, sizeof(acl_buf), 2) == ST_SUCCESS, "RtlCreateAcl valid");
    CHECK(create_acl(ro_page, 64, 2) == ST_ACCESS_VIOLATION, "RtlCreateAcl RO");
    CHECK(create_acl(na_page, 64, 2) == ST_ACCESS_VIOLATION, "RtlCreateAcl NOACCESS");
    if (add_ace && del_ace && query_acl) {
        CHECK(add_ace(acl_buf, 2, 0x10000000u, sid1) == ST_SUCCESS, "RtlAddAccessAllowedAce valid");
        CHECK(add_ace(ro_page, 2, 0x10000000u, sid1) == ST_ACCESS_VIOLATION, "RtlAddAccessAllowedAce RO acl");
        DWORD info[3] = { 0, 0, 0 };
        CHECK(query_acl(acl_buf, info, sizeof(info), 2) == ST_SUCCESS && info[0] == 1, "RtlQueryInformationAcl valid");
        CHECK(query_acl(acl_buf, ro_page, sizeof(info), 2) == ST_ACCESS_VIOLATION, "QueryInfoAcl RO info");
        CHECK(query_acl(na_page, info, sizeof(info), 2) == ST_ACCESS_VIOLATION, "QueryInfoAcl NOACCESS acl");
        CHECK(del_ace(ro_page, 0) == ST_ACCESS_VIOLATION, "RtlDeleteAce RO acl");
        CHECK(del_ace(acl_buf, 0) == ST_SUCCESS, "RtlDeleteAce valid");
    }
    if (add_filt) {
        BYTE cond[8] = { 'a', 'r', 't', 'x', 0x01, 0, 0, 0 };
        CHECK(add_filt(acl_buf, 2, 0, sid1, 0x15, 1, cond, sizeof(cond)) == ST_SUCCESS, "RtlAddAccessFilterAce valid");
        CHECK(add_filt(acl_buf, 2, 0, sid1, 0x15, 1, na_page, 8) == ST_ACCESS_VIOLATION, "AddAccessFilterAce NOACCESS cond");
        /* Valid ACL on a read-only page must fail with STATUS_ACCESS_VIOLATION */
        void *ro_acl = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_acl != NULL, "alloc ro_acl page");
        if (ro_acl) {
            DWORD op = 0;
            CHECK(create_acl(ro_acl, 256, 2) == ST_SUCCESS, "init ro_acl");
            CHECK(VirtualProtect(ro_acl, 4096, PAGE_READONLY, &op), "protect ro_acl RO");
            CHECK(add_filt(ro_acl, 2, 0, sid1, 0x15, 1, cond, sizeof(cond)) == ST_ACCESS_VIOLATION, "AddAccessFilterAce RO valid acl");
            CHECK(add_ace(ro_acl, 2, 0x10000000u, sid1) == ST_ACCESS_VIOLATION, "AddAccessAllowedAce RO valid acl");
            CHECK(del_ace(ro_acl, 0) == ST_ACCESS_VIOLATION, "DeleteAce RO valid acl");
            VirtualFree(ro_acl, 0, MEM_RELEASE);
        }
        CHECK(add_filt(ro_page, 2, 0, sid1, 0x15, 1, cond, sizeof(cond)) != ST_SUCCESS, "AddAccessFilterAce RO invalid acl");
    }
    if (copy_luid) {
        DWORD arr[12];
        for (int i = 0; i < 12; i++) arr[i] = (DWORD)(i + 1);
        /* Overlapping forward/backward copy must work cleanly */
        copy_luid(3, arr, arr + 3);
        CHECK(arr[3] == 1 && arr[4] == 2 && arr[5] == 3, "RtlCopyLuidAndAttributesArray overlap");
        copy_luid(1, arr, ro_page);
        copy_luid(1, na_page, arr);
    }

    /* Security Descriptors */
    BYTE abs_sd[64], rel_sd[512];
    CHECK(create_sd && create_sd(abs_sd, 1) == ST_SUCCESS, "RtlCreateSecurityDescriptor valid");
    CHECK(create_sd(ro_page, 1) == ST_ACCESS_VIOLATION, "RtlCreateSecurityDescriptor RO");
    if (abs_to_rel && copy_sd && rel_to_abs && rel_to_abs2 && query_so) {
        ULONG rlen = sizeof(rel_sd);
        CHECK(abs_to_rel(abs_sd, rel_sd, &rlen) == ST_SUCCESS, "RtlAbsoluteToSelfRelativeSD valid");
        CHECK(abs_to_rel(abs_sd, ro_page, &rlen) == ST_ACCESS_VIOLATION, "AbsToRel RO dst");
        CHECK(copy_sd(rel_sd, ro_page) == ST_ACCESS_VIOLATION, "RtlCopySecurityDescriptor RO dst");
        BYTE rel_copy[512];
        CHECK(copy_sd(rel_sd, rel_copy) == ST_SUCCESS, "RtlCopySecurityDescriptor valid");

        ULONG qlen = 0;
        BYTE qbuf[512];
        CHECK(query_so(rel_sd, 0xF, qbuf, sizeof(qbuf), &qlen) == ST_SUCCESS, "RtlQuerySecurityObject valid");
        CHECK(query_so(rel_sd, 0xF, ro_page, sizeof(qbuf), &qlen) == ST_ACCESS_VIOLATION, "QuerySecObj RO dst");
        CHECK(query_so(rel_sd, 0xF, qbuf, sizeof(qbuf), (ULONG *)ro_page) == ST_ACCESS_VIOLATION, "QuerySecObj RO ret_len");

        DWORD al = 64, dl = 64, sl = 64, ol = 64, gl = 64;
        BYTE a_b[64], d_b[64], s_b[64], o_b[64], g_b[64];
        CHECK(rel_to_abs(rel_sd, ro_page, &al, d_b, &dl, s_b, &sl, o_b, &ol, g_b, &gl) == ST_ACCESS_VIOLATION, "RelToAbs RO abs");
        CHECK(rel_to_abs(rel_sd, a_b, &al, d_b, &dl, s_b, &sl, o_b, &ol, g_b, &gl) == ST_SUCCESS, "RelToAbs valid");

        ULONG sz2 = sizeof(rel_copy);
        CHECK(rel_to_abs2(rel_copy, &sz2) == ST_SUCCESS, "RtlSelfRelativeToAbsoluteSD2 valid");
        CHECK(rel_to_abs2(ro_page, &sz2) != ST_SUCCESS, "RelToAbs2 RO fails cleanly");
    }
    if (norm_sd) {
        void *p = rel_sd;
        ULONG nl = 0;
        CHECK(!norm_sd((void **)na_page, 20, NULL, &nl, FALSE), "NormalizeSD NOACCESS sd");
        CHECK(!norm_sd(&p, 20, (void **)ro_page, &nl, FALSE), "NormalizeSD RO new_sd");
    }
    if (repl_sid) {
        ULONG cnt = 0;
        CHECK(repl_sid(rel_sd, sid1, sid2, (ULONG *)ro_page) == ST_ACCESS_VIOLATION, "ReplaceSidInSd RO replaced");
        CHECK(repl_sid(na_page, sid1, sid2, &cnt) == ST_ACCESS_VIOLATION, "ReplaceSidInSd NOACCESS sd");
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (!nt) return 1;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "allocated test guard pages");
    if (!ro_page || !na_page) return 1;
    memset(ro_page, 0x11, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    test_handle_tables(nt, ro_page, na_page);
    test_ensure_buffer_size(nt, ro_page, na_page);
    test_sec_exports(nt, ro_page, na_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H46_P0_RTL_SEC_AV_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P0_RTL_SEC_AV_1440 OK\n");
    return 0;
}
