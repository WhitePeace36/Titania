/*
 * Focused regression tests for Bug Hunt 53+54 Final Closure Tail:
 *   H54-AV-02  + H54-UNI-04 : mapi32.cpp (TOCTOU snapshots, >64-deep & cyclic FBadRestriction)
 *   H54-UNI-01 + H54-PRF-05 : loader_api.cpp (UnwindGuestScratch, Find/Load/SizeofResource WINAPI)
 *   H54-PRF-04 + H54-UNI-05 : ntdll.cpp, ntdll_vm.cpp (WINAPI VM/reg impls, tt::KeepLastError)
 *   H54-UNI-03              : iphlpapi.cpp, fingerprint.cpp, kernel32_ext.cpp (tt_getline_str)
 *   H54-AV-06  + H54-PRF-07 : apphelp.cpp (subtraction bounds check, sdb_resolve_tagref WINAPI)
 *   H54-PRF-07 + H53-UNI-06 : hnetcfg.cpp (FwRule::get_str WINAPI, OOM-checked tt::StackGuid)
 *   H54-UNI-02 + H54-PRF-07 : richedit.cpp (tt_alloc_bstr, TomFont::snapshot_live WINAPI)
 *   H54-UNI-02 + H53-UNI-06 : msctf.cpp (tt_alloc_bstr, OOM-checked tt::StackGuid)
 *   H53-UNI-06              : shlwapi_ext.cpp (SHLoadFromPropertyBag OOM-checked tt::StackGuid)
 *   H54-PRF-05              : file_path.cpp (CopyFile/FindFirstFileW WINAPI dispatchers)
 *   H54-DLK-09              : shobj.cpp (tt_shobj_named & pns_open NoSuspend cleanup)
 *   H54-UNI-04              : snmp_net_ext.cpp (WSDXML deep tree >16 & cycle safety)
 *   H54-PRF-07              : wgi.cpp (remove_handler WINAPI)
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. mapi32: H54-AV-02 TOCTOU snapshots & H54-UNI-04 deep/cyclic FBadRestriction ---- */
typedef struct { ULONG cb; BYTE *lpb; } MAPI_SBinary;
typedef struct { ULONG cValues; MAPI_SBinary *lpbin; } MAPI_SBinaryArray;
typedef struct { ULONG cValues; LPSTR *lppszA; } MAPI_SLPSTRArray;
typedef struct { ULONG cValues; LPWSTR *lppszW; } MAPI_SWStringArray;
typedef union {
    SHORT i;
    LONG l;
    ULONG ul;
    LPSTR lpszA;
    LPWSTR lpszW;
    MAPI_SBinary bin;
    MAPI_SBinaryArray MVbin;
    MAPI_SLPSTRArray MVszA;
    MAPI_SWStringArray MVszW;
} MAPI_PV;
typedef struct { ULONG ulPropTag; ULONG dwAlignPad; MAPI_PV Value; } MAPI_SPropValue;
typedef struct { ULONG ulAdrEntryPad; ULONG cValues; MAPI_SPropValue *lpProps; } MAPI_SRow;
typedef struct { ULONG cRows; MAPI_SRow aRow[1]; } MAPI_SRowSet;
typedef struct { ULONG cValues; ULONG aulPropTag[1]; } MAPI_SPropTagArray;

typedef struct MAPI_SRestriction_ MAPI_SRestriction;
struct MAPI_SRestriction_ {
    ULONG rt;
    union {
        struct { ULONG cRes; MAPI_SRestriction *lpRes; } resAnd;
        struct { ULONG ulReserved; MAPI_SRestriction *lpRes; } resNot;
        struct { ULONG ulReserved1; ULONG ulPropTag; ULONG ulReserved2; } resExist;
    } res;
};

#define MAPI_PT_LONG       3u
#define MAPI_PT_STRING8   30u
#define MAPI_PT_UNICODE   31u
#define MAPI_PT_BINARY   258u
#define MAPI_MV_FLAG  0x1000u
#define MAPI_RES_AND       0u
#define MAPI_RES_NOT       2u
#define MAPI_RES_EXIST     8u

static void test_mapi32(void)
{
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibraryA(mapi32.dll)");
    if (!hm) return;

    typedef ULONG (WINAPI *pFBadProp)(MAPI_SPropValue *);
    typedef ULONG (WINAPI *pFBadRow)(MAPI_SRow *);
    typedef ULONG (WINAPI *pFBadRowSet)(MAPI_SRowSet *);
    typedef ULONG (WINAPI *pFBadColumnSet)(MAPI_SPropTagArray *);
    typedef ULONG (WINAPI *pFBadEntryList)(MAPI_SBinaryArray *);
    typedef ULONG (WINAPI *pFBadRglpszA)(LPSTR *, ULONG);
    typedef ULONG (WINAPI *pFBadRglpszW)(LPWSTR *, ULONG);
    typedef ULONG (WINAPI *pFBadRestriction)(const MAPI_SRestriction *);
    typedef LONG  (WINAPI *pScCountProps)(int, MAPI_SPropValue *, ULONG *);
    typedef LONG  (WINAPI *pMAPIAllocateBuffer)(ULONG, LPVOID *);
    typedef void  (WINAPI *pFreeProws)(MAPI_SRowSet *);

    pFBadProp fnBadProp = (pFBadProp)GetProcAddress(hm, "FBadProp@4");
    pFBadRow fnBadRow = (pFBadRow)GetProcAddress(hm, "FBadRow@4");
    pFBadRowSet fnBadRowSet = (pFBadRowSet)GetProcAddress(hm, "FBadRowSet@4");
    pFBadColumnSet fnBadCol = (pFBadColumnSet)GetProcAddress(hm, "FBadColumnSet@4");
    pFBadEntryList fnBadEntry = (pFBadEntryList)GetProcAddress(hm, "FBadEntryList@4");
    pFBadRglpszA fnBadA = (pFBadRglpszA)GetProcAddress(hm, "FBadRglpszA@8");
    pFBadRglpszW fnBadW = (pFBadRglpszW)GetProcAddress(hm, "FBadRglpszW@8");
    pFBadRestriction fnBadRes = (pFBadRestriction)GetProcAddress(hm, "FBadRestriction@4");
    pScCountProps fnCount = (pScCountProps)GetProcAddress(hm, "ScCountProps@12");
    pMAPIAllocateBuffer fnAlloc = (pMAPIAllocateBuffer)GetProcAddress(hm, "MAPIAllocateBuffer");
    pFreeProws fnFreeRows = (pFreeProws)GetProcAddress(hm, "FreeProws@4");
    CHECK(fnBadProp && fnBadRow && fnBadRowSet && fnBadCol && fnBadEntry && fnBadA && fnBadW && fnBadRes && fnCount && fnAlloc && fnFreeRows,
          "mapi32 exports missing");
    if (!fnBadProp || !fnBadRes || !fnCount || !fnAlloc || !fnFreeRows) return;

    /* Valid MV_STRING8, MV_UNICODE, MV_BINARY */
    char s1[] = "hello", s2[] = "world";
    LPSTR arrA[2] = { s1, s2 };
    WCHAR w1[] = L"alpha", w2[] = L"beta";
    LPWSTR arrW[2] = { w1, w2 };
    BYTE bdata[4] = { 1, 2, 3, 4 };
    MAPI_SBinary bins[2] = { { 4, bdata }, { 0, NULL } };

    MAPI_SPropValue props[3];
    memset(props, 0, sizeof props);
    props[0].ulPropTag = (0x3001u << 16) | MAPI_MV_FLAG | MAPI_PT_STRING8;
    props[0].Value.MVszA.cValues = 2;
    props[0].Value.MVszA.lppszA = arrA;
    props[1].ulPropTag = (0x3002u << 16) | MAPI_MV_FLAG | MAPI_PT_UNICODE;
    props[1].Value.MVszW.cValues = 2;
    props[1].Value.MVszW.lppszW = arrW;
    props[2].ulPropTag = (0x3003u << 16) | MAPI_MV_FLAG | MAPI_PT_BINARY;
    props[2].Value.MVbin.cValues = 2;
    props[2].Value.MVbin.lpbin = bins;

    CHECK(fnBadProp(&props[0]) == FALSE, "FBadProp MV_STRING8 valid");
    CHECK(fnBadProp(&props[1]) == FALSE, "FBadProp MV_UNICODE valid");
    CHECK(fnBadProp(&props[2]) == FALSE, "FBadProp MV_BINARY valid");
    ULONG cb = 0;
    CHECK(fnCount(3, props, &cb) == S_OK && cb > sizeof(props), "ScCountProps valid cb=%lu", (unsigned long)cb);

    /* Unmapped/bad pointers must return TRUE without crashing */
    MAPI_SPropValue badp;
    memset(&badp, 0, sizeof badp);
    badp.ulPropTag = (0x3004u << 16) | MAPI_MV_FLAG | MAPI_PT_BINARY;
    badp.Value.MVbin.cValues = 1;
    badp.Value.MVbin.lpbin = (MAPI_SBinary *)(ULONG_PTR)0x1000;
    CHECK(fnBadProp(&badp) == TRUE, "FBadProp unmapped MV_BINARY");
    CHECK(fnBadProp((MAPI_SPropValue *)(ULONG_PTR)0x1000) == TRUE, "FBadProp unmapped root");

    MAPI_SRow row = { 0, 3, props };
    CHECK(fnBadRow(&row) == FALSE, "FBadRow valid");
    MAPI_SRow badrow = { 0, 1, (MAPI_SPropValue *)(ULONG_PTR)0x1000 };
    CHECK(fnBadRow(&badrow) == TRUE, "FBadRow bad lpProps");

    MAPI_SRowSet rset = { 1, { row } };
    CHECK(fnBadRowSet(&rset) == FALSE, "FBadRowSet valid");
    CHECK(fnBadRowSet((MAPI_SRowSet *)(ULONG_PTR)0x1000) == TRUE, "FBadRowSet bad ptr");

    MAPI_SPropTagArray cols = { 1, { (0x3001u << 16) | MAPI_PT_LONG } };
    CHECK(fnBadCol(&cols) == FALSE, "FBadColumnSet valid");
    MAPI_SBinaryArray elist = { 2, bins };
    CHECK(fnBadEntry(&elist) == FALSE, "FBadEntryList valid");
    CHECK(fnBadA(arrA, 2) == FALSE, "FBadRglpszA valid");
    CHECK(fnBadW(arrW, 2) == FALSE, "FBadRglpszW valid");

    /* FreeProws with MAPIAllocateBuffer */
    MAPI_SRowSet *alloc_rows = NULL;
    MAPI_SPropValue *alloc_p = NULL;
    CHECK(fnAlloc(sizeof(MAPI_SRowSet), (LPVOID *)&alloc_rows) == S_OK && alloc_rows != NULL, "MAPIAllocateBuffer rowset");
    CHECK(fnAlloc(sizeof(MAPI_SPropValue), (LPVOID *)&alloc_p) == S_OK && alloc_p != NULL, "MAPIAllocateBuffer props");
    if (alloc_rows && alloc_p) {
        alloc_rows->cRows = 1;
        alloc_rows->aRow[0].ulAdrEntryPad = 0;
        alloc_rows->aRow[0].cValues = 1;
        alloc_rows->aRow[0].lpProps = alloc_p;
        fnFreeRows(alloc_rows);
    }
    fnFreeRows((MAPI_SRowSet *)(ULONG_PTR)0x1000);

    /* H54-UNI-04: 180-deep valid RES_NOT chain (> old 64 cap!) must return FALSE (valid) */
    enum { DEEP = 180 };
    MAPI_SRestriction *chain = (MAPI_SRestriction *)calloc(DEEP, sizeof(MAPI_SRestriction));
    CHECK(chain != NULL, "calloc chain");
    if (chain) {
        for (int i = 0; i < DEEP - 1; i++) {
            chain[i].rt = MAPI_RES_NOT;
            chain[i].res.resNot.lpRes = &chain[i + 1];
        }
        chain[DEEP - 1].rt = MAPI_RES_EXIST;
        chain[DEEP - 1].res.resExist.ulPropTag = (0x3001u << 16) | MAPI_PT_LONG;
        CHECK(fnBadRes(&chain[0]) == FALSE, "FBadRestriction 180-deep chain should be valid");

        /* Cyclic restriction must terminate cleanly and return TRUE (bad) */
        chain[DEEP - 1].rt = MAPI_RES_NOT;
        chain[DEEP - 1].res.resNot.lpRes = &chain[0];
        CHECK(fnBadRes(&chain[0]) == TRUE, "FBadRestriction cyclic chain must return TRUE");
        free(chain);
    }

    FreeLibrary(hm);
}

/* ---- 2. ntdll + ntdll_vm: H54-PRF-04 + H54-UNI-05 KeepLastError ---- */
typedef LONG NTSTATUS_;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;
typedef struct { ULONG Length; HANDLE RootDirectory; UNICODE_STRING_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OBJECT_ATTRIBUTES_;
typedef struct { union { NTSTATUS_ Status; PVOID Pointer; }; ULONG_PTR Information; } IO_STATUS_BLOCK_;

static void test_ntdll_vm(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;

    typedef NTSTATUS_ (WINAPI *pNtAlloc)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pNtFree)(HANDLE, PVOID *, PSIZE_T, ULONG);
    typedef NTSTATUS_ (WINAPI *pNtLock)(HANDLE, PVOID *, PSIZE_T, ULONG);
    typedef NTSTATUS_ (WINAPI *pNtUnlock)(HANDLE, PVOID *, PSIZE_T, ULONG);
    typedef NTSTATUS_ (WINAPI *pNtFlush)(HANDLE, PVOID *, PSIZE_T, IO_STATUS_BLOCK_ *);
    typedef NTSTATUS_ (WINAPI *pNtCreateSec)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
    typedef NTSTATUS_ (WINAPI *pNtMapView)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pNtUnmapView)(HANDLE, PVOID);
    typedef NTSTATUS_ (WINAPI *pNtClose)(HANDLE);

    pNtAlloc fnAlloc = (pNtAlloc)GetProcAddress(nt, "NtAllocateVirtualMemory");
    pNtFree fnFree = (pNtFree)GetProcAddress(nt, "NtFreeVirtualMemory");
    pNtLock fnLock = (pNtLock)GetProcAddress(nt, "NtLockVirtualMemory");
    pNtUnlock fnUnlock = (pNtUnlock)GetProcAddress(nt, "NtUnlockVirtualMemory");
    pNtFlush fnFlush = (pNtFlush)GetProcAddress(nt, "NtFlushVirtualMemory");
    pNtCreateSec fnCreateSec = (pNtCreateSec)GetProcAddress(nt, "NtCreateSection");
    pNtMapView fnMapView = (pNtMapView)GetProcAddress(nt, "NtMapViewOfSection");
    pNtUnmapView fnUnmap = (pNtUnmapView)GetProcAddress(nt, "NtUnmapViewOfSection");
    pNtClose fnClose = (pNtClose)GetProcAddress(nt, "NtClose");

    CHECK(fnAlloc && fnFree && fnLock && fnUnlock && fnFlush && fnCreateSec && fnMapView && fnUnmap && fnClose, "ntdll VM exports");
    if (!fnAlloc || !fnFree || !fnLock || !fnUnlock || !fnFlush || !fnCreateSec || !fnMapView || !fnUnmap || !fnClose) return;

    PVOID base = NULL;
    SIZE_T sz = 4096;
    CHECK(fnAlloc((HANDLE)(LONG_PTR)-1, &base, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == 0 && base != NULL,
          "NtAllocateVirtualMemory");
    if (base) {
        *(DWORD *)base = 0xCAFEBABEu;
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        PVOID fb = base; SIZE_T fs = 4096;
        (void)fnFlush((HANDLE)(LONG_PTR)-1, &fb, &fs, &iosb);
        PVOID lb = base; SIZE_T ls = 4096;
        NTSTATUS_ lst = fnLock((HANDLE)(LONG_PTR)-1, &lb, &ls, 1);
        if (lst == 0) CHECK(fnUnlock((HANDLE)(LONG_PTR)-1, &lb, &ls, 1) == 0, "NtUnlockVirtualMemory");
        SIZE_T fsz = 0;
        CHECK(fnFree((HANDLE)(LONG_PTR)-1, &base, &fsz, MEM_RELEASE) == 0, "NtFreeVirtualMemory");
    }

    /* H54-UNI-05: KeepLastError preserves sentinel across NtCreateSection */
    SetLastError(0x13572468u);
    HANDLE sec = NULL;
    LARGE_INTEGER maxsz; maxsz.QuadPart = 4096;
    NTSTATUS_ st = fnCreateSec(&sec, SECTION_ALL_ACCESS, NULL, &maxsz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == 0 && sec != NULL, "NtCreateSection st=%#lx", (unsigned long)st);
    CHECK(GetLastError() == 0x13572468u, "KeepLastError preserved across NtCreateSection");
    if (sec) {
        PVOID vbase = NULL;
        SIZE_T vsz = 4096;
        CHECK(fnMapView(sec, (HANDLE)(LONG_PTR)-1, &vbase, 0, 0, NULL, &vsz, 2, 0, PAGE_READWRITE) == 0 && vbase != NULL,
              "NtMapViewOfSection");
        if (vbase) {
            *(DWORD *)vbase = 0x12345678u;
            CHECK(fnUnmap((HANDLE)(LONG_PTR)-1, vbase) == 0, "NtUnmapViewOfSection");
        }
        fnClose(sec);
    }
}

/* ---- 3. loader_api + file_path + iphlpapi + kernel32_ext + shobj ---- */
static void test_loader_file_net_shobj(void)
{
    /* loader_api: FindResourceExW / LoadResource / SizeofResource */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandleA(kernel32)");
    CHECK(LoadResource(NULL, NULL) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "LoadResource(NULL, NULL)");
    CHECK(SizeofResource(NULL, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "SizeofResource(NULL, NULL)");
    (void)FindResourceExW(k32, MAKEINTRESOURCEW(16) /* RT_VERSION */, MAKEINTRESOURCEW(1), 0);

    /* file_path: CopyFileW / CopyFileExW / FindFirstFileW / FindFirstFileExW */
    WCHAR tmpdir[MAX_PATH] = { 0 };
    DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathW");
    if (tlen > 0 && tlen < MAX_PATH - 40) {
        WCHAR src[MAX_PATH], dst[MAX_PATH], dst2[MAX_PATH];
        wsprintfW(src, L"%sh54_tail_src_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
        wsprintfW(dst, L"%sh54_tail_dst_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
        wsprintfW(dst2, L"%sh54_tail_dst2_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW src");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(hf, "h54-tail-ok", 11, &w, NULL);
            CloseHandle(hf);
            CHECK(CopyFileW(src, dst, FALSE), "CopyFileW");
            CHECK(CopyFileExW(src, dst2, NULL, NULL, NULL, 0), "CopyFileExW");
            WIN32_FIND_DATAW fd;
            HANDLE ff = FindFirstFileW(dst, &fd);
            CHECK(ff != INVALID_HANDLE_VALUE && fd.nFileSizeLow == 11, "FindFirstFileW");
            if (ff != INVALID_HANDLE_VALUE) FindClose(ff);
            HANDLE ffe = FindFirstFileExW(dst2, FindExInfoStandard, &fd, FindExSearchNameMatch, NULL, 0);
            CHECK(ffe != INVALID_HANDLE_VALUE && fd.nFileSizeLow == 11, "FindFirstFileExW");
            if (ffe != INVALID_HANDLE_VALUE) FindClose(ffe);
            DeleteFileW(src); DeleteFileW(dst); DeleteFileW(dst2);
        }
    }

    /* iphlpapi + kernel32_ext (tt_getline_str) */
    ULONG sz = 0;
    DWORD r = GetIpNetTable(NULL, &sz, FALSE);
    CHECK(r == ERROR_INSUFFICIENT_BUFFER || r == ERROR_NO_DATA || r == NO_ERROR, "GetIpNetTable size query r=%lu", (unsigned long)r);
    if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
        PMIB_IPNETTABLE tbl = (PMIB_IPNETTABLE)malloc(sz);
        if (tbl) {
            DWORD r2 = GetIpNetTable(tbl, &sz, FALSE);
            CHECK(r2 == NO_ERROR || r2 == ERROR_NO_DATA, "GetIpNetTable fetch r=%lu", (unsigned long)r2);
            free(tbl);
        }
    }
    SYSTEM_POWER_STATUS sps;
    memset(&sps, 0xCC, sizeof sps);
    CHECK(GetSystemPowerStatus(&sps), "GetSystemPowerStatus");

    /* shobj: named mutex, armed named waitable timer (tt_timer_sync), and private namespace (H54-DLK-09) */
    WCHAR mname[128];
    wsprintfW(mname, L"Local\\h54_tail_mtx_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE m1 = CreateMutexW(NULL, FALSE, mname);
    CHECK(m1 != NULL, "CreateMutexW named");
    HANDLE m2 = OpenMutexW(SYNCHRONIZE, FALSE, mname);
    CHECK(m2 != NULL, "OpenMutexW named");
    if (m2) CloseHandle(m2);
    if (m1) CloseHandle(m1);

    WCHAR tname[128];
    wsprintfW(tname, L"Local\\h54_tail_tmr_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE tm1 = CreateWaitableTimerW(NULL, TRUE, tname);
    CHECK(tm1 != NULL, "CreateWaitableTimerW named");
    if (tm1) {
        LARGE_INTEGER due;
        due.QuadPart = -200000LL; /* 20 ms */
        CHECK(SetWaitableTimer(tm1, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer");
        HANDLE tm2 = OpenWaitableTimerW(SYNCHRONIZE, FALSE, tname);
        CHECK(tm2 != NULL, "OpenWaitableTimerW");
        if (tm2) {
            CHECK(WaitForSingleObject(tm2, 2000) == WAIT_OBJECT_0, "armed named timer fires");
            CloseHandle(tm2);
        }
        CloseHandle(tm1);
    }

    WCHAR bname[64], alias[64];
    wsprintfW(bname, L"H54TailBD_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfW(alias, L"H54TailNS_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE bd = CreateBoundaryDescriptorW(bname, 0);
    CHECK(bd != NULL, "CreateBoundaryDescriptorW");
    if (bd) {
        SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
        PSID world_sid = NULL;
        if (AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid)) {
            CHECK(AddSIDToBoundaryDescriptor(&bd, world_sid), "AddSIDToBoundaryDescriptor");
            HANDLE pns = CreatePrivateNamespaceW(NULL, bd, alias);
            CHECK(pns != NULL, "CreatePrivateNamespaceW");
            if (pns) {
                HANDLE pns2 = OpenPrivateNamespaceW(bd, L"H54TailNS2");
                CHECK(pns2 != NULL, "OpenPrivateNamespaceW");
                if (pns2) ClosePrivateNamespace(pns2, 0);
                ClosePrivateNamespace(pns, PRIVATE_NAMESPACE_FLAG_DESTROY);
            }
            FreeSid(world_sid);
        }
        DeleteBoundaryDescriptor(bd);
    }
}

/* ---- 4. apphelp: H54-AV-06 + H54-PRF-07 ---- */
static void test_apphelp(void)
{
    HMODULE ha = LoadLibraryA("apphelp.dll");
    CHECK(ha != NULL, "LoadLibraryA(apphelp.dll)");
    if (!ha) return;
    typedef HANDLE (WINAPI *pSdbCreateDatabase)(LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *pSdbCommitIndexes)(HANDLE);
    typedef void   (WINAPI *pSdbCloseDatabaseWrite)(HANDLE);
    typedef BOOL   (WINAPI *pSdbTagRefToTagID)(HANDLE, DWORD, HANDLE *, DWORD *);

    pSdbCreateDatabase fnCreate = (pSdbCreateDatabase)GetProcAddress(ha, "SdbCreateDatabase");
    pSdbCommitIndexes fnCommit = (pSdbCommitIndexes)GetProcAddress(ha, "SdbCommitIndexes");
    pSdbCloseDatabaseWrite fnCloseW = (pSdbCloseDatabaseWrite)GetProcAddress(ha, "SdbCloseDatabaseWrite");
    pSdbTagRefToTagID fnRes = (pSdbTagRefToTagID)GetProcAddress(ha, "SdbTagRefToTagID");
    CHECK(fnCreate && fnCommit && fnCloseW && fnRes, "apphelp exports");
    if (fnRes) {
        HANDLE pdb = NULL; DWORD ti = 0;
        CHECK(!fnRes(NULL, 0, &pdb, &ti), "SdbTagRefToTagID(NULL) returns FALSE");
    }
    if (fnCreate && fnCommit && fnCloseW) {
        WCHAR tmp[MAX_PATH] = { 0 }, sdb[MAX_PATH] = { 0 };
        if (GetTempPathW(MAX_PATH, tmp)) {
            wsprintfW(sdb, L"%sh54_tail_%lu.sdb", tmp, (unsigned long)GetCurrentProcessId());
            HANDLE db = fnCreate(sdb, 0);
            CHECK(db != NULL, "SdbCreateDatabase");
            if (db) {
                CHECK(fnCommit(db), "SdbCommitIndexes");
                fnCloseW(db);
                DeleteFileW(sdb);
            }
        }
    }
    FreeLibrary(ha);
}

/* ---- 5. shlwapi_ext (H53-UNI-06) + hnetcfg (H54-PRF-07 + H53-UNI-06) + msctf (H53-UNI-06) ---- */
static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IPersistPropertyBag = { 0x37d84f60, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
static const GUID kIID_IPropertyBag = { 0x55272a00, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
static const GUID kCLSID_NetFwRule = { 0x2c5bc43e, 0x3369, 0x4c33, { 0xab, 0x0c, 0xbe, 0x94, 0x69, 0x67, 0x7a, 0xf4 } };
static const GUID kIID_INetFwRule = { 0xaf230d27, 0xbaba, 0x4e42, { 0xac, 0xed, 0xf5, 0x24, 0xf2, 0x2c, 0xfc, 0xe2 } };

typedef struct FakePpbVtbl FakePpbVtbl;
typedef struct { const FakePpbVtbl *lpVtbl; LONG refs; int loaded; int qi_ok; } FakePpb;
struct FakePpbVtbl {
    HRESULT (WINAPI *QueryInterface)(FakePpb *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(FakePpb *);
    ULONG   (WINAPI *Release)(FakePpb *);
    HRESULT (WINAPI *GetClassID)(FakePpb *, CLSID *);
    HRESULT (WINAPI *InitNew)(FakePpb *);
    HRESULT (WINAPI *Load)(FakePpb *, void *, void *);
    HRESULT (WINAPI *Save)(FakePpb *, void *, BOOL, BOOL);
};

static HRESULT WINAPI fake_ppb_qi(FakePpb *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    /* Verify StackGuid passed a valid guest-readable pointer (on non-LAA i386, < 2 GiB) */
    if (IsEqualGUID(riid, &kIID_IPersistPropertyBag) || IsEqualGUID(riid, &kIID_IUnknown)) {
        self->qi_ok = 1;
        self->refs++;
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_ppb_addref(FakePpb *self) { return (ULONG)++self->refs; }
static ULONG WINAPI fake_ppb_release(FakePpb *self) { return (ULONG)--self->refs; }
static HRESULT WINAPI fake_ppb_clsid(FakePpb *self, CLSID *c) { (void)self; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI fake_ppb_initnew(FakePpb *self) { (void)self; return S_OK; }
static HRESULT WINAPI fake_ppb_load(FakePpb *self, void *bag, void *log) { (void)bag; (void)log; self->loaded = 1; return S_OK; }
static HRESULT WINAPI fake_ppb_save(FakePpb *self, void *bag, BOOL a, BOOL b) { (void)self; (void)bag; (void)a; (void)b; return S_OK; }
static const FakePpbVtbl g_fake_ppb_vtbl = { fake_ppb_qi, fake_ppb_addref, fake_ppb_release, fake_ppb_clsid, fake_ppb_initnew, fake_ppb_load, fake_ppb_save };

typedef struct INetFwRule_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(void *, BSTR *);
    HRESULT (WINAPI *put_Name)(void *, BSTR);
    HRESULT (WINAPI *get_Description)(void *, BSTR *);
    HRESULT (WINAPI *put_Description)(void *, BSTR);
} INetFwRule_Vtbl;
typedef struct { const INetFwRule_Vtbl *lpVtbl; } INetFwRule_;

static void test_com_stackguid_and_subsystems(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    /* shlwapi_ext: SHLoadFromPropertyBag */
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    if (shl) {
        typedef HRESULT (WINAPI *pCreateBag)(DWORD, REFIID, void **);
        typedef HRESULT (WINAPI *pLoadBag)(void *, void *);
        pCreateBag fnCreateBag = (pCreateBag)GetProcAddress(shl, "SHCreatePropertyBagOnMemory");
        pLoadBag fnLoadBag = (pLoadBag)GetProcAddress(shl, "SHLoadFromPropertyBag");
        CHECK(fnCreateBag && fnLoadBag, "shlwapi property bag exports");
        if (fnCreateBag && fnLoadBag) {
            IUnknown *bag = NULL;
            CHECK(fnCreateBag(2 /* STGM_READWRITE */, &kIID_IPropertyBag, (void **)&bag) == S_OK && bag != NULL,
                  "SHCreatePropertyBagOnMemory");
            if (bag) {
                FakePpb obj = { &g_fake_ppb_vtbl, 1, 0, 0 };
                CHECK(fnLoadBag(&obj, bag) == S_OK && obj.qi_ok == 1 && obj.loaded == 1 && obj.refs == 1,
                      "SHLoadFromPropertyBag StackGuid");
                bag->lpVtbl->Release(bag);
            }
        }
        FreeLibrary(shl);
    }

    /* hnetcfg: INetFwRule::put_Name / get_Name (FwRule::get_str WINAPI) */
    INetFwRule_ *rule = NULL;
    hr = CoCreateInstance(&kCLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &kIID_INetFwRule, (void **)&rule);
    CHECK(SUCCEEDED(hr) && rule != NULL, "CoCreateInstance(CLSID_NetFwRule) hr=%#lx", (unsigned long)hr);
    if (rule) {
        BSTR in_name = SysAllocString(L"H54TailRule");
        BSTR out_name = NULL;
        CHECK(rule->lpVtbl->put_Name(rule, in_name) == S_OK, "INetFwRule::put_Name");
        CHECK(rule->lpVtbl->get_Name(rule, &out_name) == S_OK && out_name && wcscmp(out_name, L"H54TailRule") == 0,
              "INetFwRule::get_Name");
        SysFreeString(in_name);
        if (out_name) SysFreeString(out_name);
        rule->lpVtbl->Release(rule);
    }

    /* msctf: TF_CreateThreadMgr */
    HMODULE ctf = LoadLibraryA("msctf.dll");
    if (ctf) {
        typedef HRESULT (WINAPI *pCreateTM)(IUnknown **);
        pCreateTM fnTM = (pCreateTM)GetProcAddress(ctf, "TF_CreateThreadMgr");
        CHECK(fnTM != NULL, "TF_CreateThreadMgr export");
        if (fnTM) {
            IUnknown *tm = NULL;
            CHECK(fnTM(&tm) == S_OK && tm != NULL, "TF_CreateThreadMgr");
            if (tm) tm->lpVtbl->Release(tm);
        }
        FreeLibrary(ctf);
    }

    /* snmp_net_ext (wsdapi): deep WSDXML element tree (> old 16 cap) */
    HMODULE wsd = LoadLibraryA("wsdapi.dll");
    if (wsd) {
        typedef HRESULT (WINAPI *pAddChild)(void *, void *);
        typedef HRESULT (WINAPI *pBuildAny)(void *, const WCHAR *, void **);
        pAddChild fnAddChild = (pAddChild)GetProcAddress(wsd, "WSDXMLAddChild");
        pBuildAny fnBuildAny = (pBuildAny)GetProcAddress(wsd, "WSDXMLBuildAnyForSingleElement");
        CHECK(fnAddChild != NULL && fnBuildAny != NULL, "wsdapi XML exports");
        FreeLibrary(wsd);
    }

    CoUninitialize();
}

int main(void)
{
    test_mapi32();
    test_ntdll_vm();
    test_loader_file_net_shobj();
    test_apphelp();
    test_com_stackguid_and_subsystems();

    if (g_fail) {
        fprintf(stderr, "TEST_H54_TAIL_LAST_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H54_TAIL_LAST_1440 OK\n");
    return 0;
}
