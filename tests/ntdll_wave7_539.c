/* Wave 7 ntdll syscalls (Topic 539, 45 paired Nt/Zw syscalls + LdrAlternateResourcesEnabled):
 *   1. Registry (10): NtCompactKeys, NtCompressKey, NtFreezeRegistry, NtThawRegistry, NtInitializeRegistry,
 *      NtLockRegistryKey, NtQueryOpenSubKeys, NtQueryOpenSubKeysEx, NtSaveMergedKeys, NtLoadKey3
 *   2. Boot / UEFI / driver entries (21): NtAddBootEntry, NtAddDriverEntry, NtDeleteBootEntry, NtDeleteDriverEntry,
 *      NtDisableLastKnownGood, NtEnableLastKnownGood, NtEnumerateBootEntries, NtEnumerateDriverEntries,
 *      NtFilterBootOption, NtModifyBootEntry, NtModifyDriverEntry, NtQueryBootEntryOrder, NtQueryBootOptions,
 *      NtQueryDriverEntryOrder, NtSerializeBoot, NtSetBootEntryOrder, NtSetBootOptions, NtSetDriverEntryOrder,
 *      NtSetSystemEnvironmentValue, NtSetSystemEnvironmentValueEx, NtTranslateFilePath
 *   3. Power / MUI / licensing / PnP / VDM (14): NtDirectGraphicsCall, NtDrawText, NtFlushInstallUILanguage,
 *      NtGetDevicePowerState, NtGetMUIRegistryInfo, NtIsSystemResumeAutomatic, NtIsUILanguageComitted,
 *      NtLockProductActivationKeys, NtManageHotPatch, NtPlugPlayControl, NtSetDefaultHardErrorPort,
 *      NtSetSystemPowerState, NtSetUuidSeed, NtVdmControl
 *   4. LdrAlternateResourcesEnabled
 *
 * Built for x64 and i386; tests Nt*, Zw*, raw direct syscalls, i386 stdcall stack pops, PAGE_GUARD preservation,
 * misalignment, bad pointers, pseudo-handle mismatches, privilege gates and the real registry / boot-store paths. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #v, (unsigned long)v_, (unsigned long)w_); fails++; } } while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                ((NTSTATUS)0x00000000)
#define ST_GUARD                  ((NTSTATUS)0x80000001)
#define ST_MISALIGNED             ((NTSTATUS)0x80000002)
#define ST_UNSUCCESSFUL           ((NTSTATUS)0xC0000001)
#define ST_NOT_IMPLEMENTED        ((NTSTATUS)0xC0000002)
#define ST_INVALID_INFO_CLASS     ((NTSTATUS)0xC0000003)
#define ST_AV                     ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED          ((NTSTATUS)0xC0000022)
#define ST_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH   ((NTSTATUS)0xC0000024)
#define ST_OBJECT_NAME_NOT_FOUND  ((NTSTATUS)0xC0000034)
#define ST_OBJECT_PATH_NOT_FOUND  ((NTSTATUS)0xC000003A)
#define ST_PRIVILEGE_NOT_HELD     ((NTSTATUS)0xC0000061)
#define ST_NO_TOKEN               ((NTSTATUS)0xC000007C)
#define ST_VARIABLE_NOT_FOUND     ((NTSTATUS)0xC0000100)
#define ST_NOT_SUPPORTED          ((NTSTATUS)0xC00000BB)
#define ST_KEY_DELETED            ((NTSTATUS)0xC000017C)
#define ST_NOT_FOUND              ((NTSTATUS)0xC0000225)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { HANDLE ProcessId; US_ KeyName; } KEY_PID_ARRAY_;
typedef struct { ULONG Count; KEY_PID_ARRAY_ KeyArray[1]; } KEY_OPEN_SUBKEYS_INFO_;
typedef struct { ULONG Version, Length, Id, Attributes, FriendlyNameOffset, BootFilePathOffset, OsOptionsLength; UCHAR OsOptions[1]; } BOOT_ENTRY_;
typedef struct { ULONG Version, Length, Id, FriendlyNameOffset, DriverFilePathOffset; } EFI_DRIVER_ENTRY_;
typedef struct { ULONG Version, Length, Type; UCHAR FilePath[1]; } FILE_PATH_;
typedef struct { ULONG Version, Length, Timeout, CurrentBootEntryId, NextBootEntryId; WCHAR HeadlessRedirection[1]; } BOOT_OPTIONS_;
typedef struct { ULONGLONG Type; union { ULONGLONG ULong64; HANDLE Handle; }; } CM_EXT_PARAM_;
typedef struct { HANDLE ProcessHandle; BOOLEAN IsVdmProcess; } VDM_QUERY_;

#define INIT_US(us, s) do { (us).Buffer = (WCHAR *)(s); (us).Length = (USHORT)(wcslen(s) * 2); (us).MaximumLength = (us).Length + 2; } while (0)
#define INIT_OA(oa, name) do { memset(&(oa), 0, sizeof (oa)); (oa).Length = sizeof (oa); (oa).ObjectName = (name); (oa).Attributes = 0x40; } while (0)

static const struct { const char *name; DWORD num; int nargs; } table[] = {
    /* Registry (10) */
    { "CompactKeys", 0x009e, 2 }, { "CompressKey", 0x00a3, 1 }, { "FreezeRegistry", 0x00f7, 1 },
    { "InitializeRegistry", 0x0109, 1 }, { "LockRegistryKey", 0x0116, 1 }, { "QueryOpenSubKeys", 0x0163, 2 },
    { "QueryOpenSubKeysEx", 0x0164, 4 }, { "SaveMergedKeys", 0x0193, 3 }, { "ThawRegistry", 0x01d4, 0 },
    { "LoadKey3", 0x0112, 8 },
    /* Boot / UEFI / driver entries (21) */
    { "AddBootEntry", 0x006a, 2 }, { "AddDriverEntry", 0x006b, 2 }, { "DeleteBootEntry", 0x00d9, 1 },
    { "DeleteDriverEntry", 0x00da, 1 }, { "DisableLastKnownGood", 0x00e3, 0 }, { "EnableLastKnownGood", 0x00e6, 0 },
    { "EnumerateBootEntries", 0x00e7, 2 }, { "EnumerateDriverEntries", 0x00e8, 2 }, { "FilterBootOption", 0x00ec, 5 },
    { "ModifyBootEntry", 0x011f, 1 }, { "ModifyDriverEntry", 0x0120, 1 }, { "QueryBootEntryOrder", 0x014a, 2 },
    { "QueryBootOptions", 0x014b, 2 }, { "QueryDriverEntryOrder", 0x014f, 2 }, { "SerializeBoot", 0x0195, 0 },
    { "SetBootEntryOrder", 0x0196, 2 }, { "SetBootOptions", 0x0197, 2 }, { "SetDriverEntryOrder", 0x019f, 2 },
    { "SetSystemEnvironmentValue", 0x01ba, 2 }, { "SetSystemEnvironmentValueEx", 0x01bb, 5 },
    { "TranslateFilePath", 0x01d7, 4 },
    /* Power / MUI / licensing / PnP / VDM (14) */
    { "DirectGraphicsCall", 0x00e2, 5 }, { "DrawText", 0x00e5, 1 }, { "FlushInstallUILanguage", 0x00f0, 2 },
    { "GetDevicePowerState", 0x00fe, 2 }, { "GetMUIRegistryInfo", 0x00ff, 3 }, { "IsSystemResumeAutomatic", 0x010b, 0 },
    { "IsUILanguageComitted", 0x010c, 0 }, { "LockProductActivationKeys", 0x0115, 2 }, { "ManageHotPatch", 0x011a, 4 },
    { "PlugPlayControl", 0x013d, 3 }, { "SetDefaultHardErrorPort", 0x019c, 1 }, { "SetSystemPowerState", 0x01bd, 3 },
    { "SetUuidSeed", 0x01c3, 1 }, { "VdmControl", 0x01e2, 2 },
};

static HMODULE nt;
static void *ntn(const char *name) { char b[96]; snprintf(b, sizeof b, "Nt%s", name); return (void *)GetProcAddress(nt, b); }
static void *zwn(const char *name) { char b[96]; snprintf(b, sizeof b, "Zw%s", name); return (void *)GetProcAddress(nt, b); }

static unsigned char *stub_mem, *guard_page;
static void arm_guard(void *p) { DWORD o; CHECK(VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &o)); }

static void *emit_raw(size_t slot, DWORD num, int nargs)
{
#ifdef _WIN64
    (void)nargs;
    unsigned char b[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(b + 4, &num, 4);
#else
    unsigned char b[] = { 0xB8, 0, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 0, 0 };
    memcpy(b + 1, &num, 4);
    USHORT pop = (USHORT)(4 * nargs);
    memcpy(b + 13, &pop, 2);
#endif
    memcpy(stub_mem + slot * 32, b, sizeof b);
    FlushInstructionCache(GetCurrentProcess(), stub_mem + slot * 32, sizeof b);
    return stub_mem + slot * 32;
}

#ifndef _WIN64
/* call fn with nargs zero arguments; the stdcall callee pops exactly 4 * nargs bytes when the result is 0 */
static LONG stack_delta(void *fn, int nargs)
{
    LONG d;
    __asm__ __volatile__(
        "movl %%esp, %%esi\n\t"
        "movl %2, %%ecx\n\t"
        "1:\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "pushl $0\n\t"
        "decl %%ecx\n\t"
        "jmp 1b\n\t"
        "2:\n\t"
        "call *%1\n\t"
        "movl %%esp, %0\n\t"
        "subl %%esi, %0\n\t"
        "movl %%esi, %%esp\n\t"
        : "=&d"(d) : "b"(fn), "D"(nargs) : "eax", "ecx", "esi", "memory", "cc");
    return d;
}
#endif

typedef NTSTATUS (WINAPI *adjpriv_t)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
/* enable a privilege of the process token: TRUE when the token holds it */
static BOOL enable_priv(ULONG luid, BOOL on)
{
    adjpriv_t adj = (adjpriv_t)GetProcAddress(nt, "RtlAdjustPrivilege");
    BOOLEAN was = 0;
    return adj && adj(luid, on ? TRUE : FALSE, FALSE, &was) == ST_SUCCESS;
}

typedef NTSTATUS (WINAPI *openkey_t)(HANDLE *, DWORD, OA_ *);
typedef NTSTATUS (WINAPI *close_t)(HANDLE);
static HANDLE open_nt_key(const WCHAR *path, DWORD access)
{
    openkey_t ok = (openkey_t)ntn("OpenKey");
    US_ us; OA_ oa; HANDLE h = NULL;
    INIT_US(us, path);
    INIT_OA(oa, &us);
    return ok && ok(&h, access, &oa) == ST_SUCCESS ? h : NULL;
}

static const HANDLE pseudo[] = { (HANDLE)(LONG_PTR)-1, (HANDLE)(LONG_PTR)-2, (HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-5, (HANDLE)(LONG_PTR)-6 };
#define BOGUS_HANDLE ((HANDLE)(ULONG_PTR)0x7FFFFFF0)

/* ---- 0. exports, stub numbers, Nt/Zw pairing, i386 stack pops ---- */
static void test_exports_and_stubs(void)
{
    CHECK(sizeof(US_) == (sizeof(void *) == 8 ? 16 : 8));
    CHECK(sizeof(OA_) == (sizeof(void *) == 8 ? 48 : 24));
    CHECK(sizeof(KEY_PID_ARRAY_) == (sizeof(void *) == 8 ? 24 : 12));
    CHECK(FIELD_OFFSET(KEY_OPEN_SUBKEYS_INFO_, KeyArray) == sizeof(void *));
    CHECK(FIELD_OFFSET(BOOT_ENTRY_, OsOptions) == 28);
    CHECK(sizeof(EFI_DRIVER_ENTRY_) == 20);
    CHECK(FIELD_OFFSET(FILE_PATH_, FilePath) == 12);
    CHECK(FIELD_OFFSET(BOOT_OPTIONS_, HeadlessRedirection) == 20);
    CHECK(sizeof(CM_EXT_PARAM_) == 16);
    CHECK(sizeof(VDM_QUERY_) == (sizeof(void *) == 8 ? 16 : 8));

    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        unsigned char *pn = (unsigned char *)ntn(table[i].name);
        unsigned char *pz = (unsigned char *)zwn(table[i].name);
        if (!pn || !pz) { printf("FAIL: missing Nt/Zw%s\n", table[i].name); fails++; continue; }
        CHECK(pn == pz);
#ifdef _WIN64
        DWORD sn = 0;
        CHECK(pn[0] == 0x4C && pn[1] == 0x8B && pn[2] == 0xD1 && pn[3] == 0xB8);
        memcpy(&sn, pn + 4, 4);
        if (sn != table[i].num) { printf("FAIL: Nt%s number %#lx, want %#lx\n", table[i].name, (unsigned long)sn, (unsigned long)table[i].num); fails++; }
#else
        /* On i386, Titania exports hotpatch-prefixed thunks (8B FF ...); syscall numbers are verified via raw
         * WOW64 call fs:[0xC0] in test_raw(), and stdcall arity is verified here by measuring ESP pop. */
        LONG d = stack_delta(pn, table[i].nargs);
        if (d != 0) { printf("FAIL: Nt%s pops %ld bytes, want %d\n", table[i].name, 4L * table[i].nargs + d, 4 * table[i].nargs); fails++; }
#endif
    }
    /* the zero-argument pass may have frozen the registry (an elevated run); thaw it */
    ((NTSTATUS (WINAPI *)(void))ntn("ThawRegistry"))();

    typedef BOOLEAN (WINAPI *ldr_t)(void);
    ldr_t ldr = (ldr_t)GetProcAddress(nt, "LdrAlternateResourcesEnabled");
    CHECK(ldr != NULL);
    if (ldr) CHECKX(ldr(), TRUE);
#ifndef _WIN64
    if (ldr) CHECKX(stack_delta((void *)ldr, 0), 0);
#endif
}

/* ---- 1. raw syscalls ---- */
static void test_raw(HANDLE file)
{
    typedef NTSTATUS (WINAPI *f0_t)(void);
    typedef BOOLEAN (WINAPI *fb_t)(void);
    typedef NTSTATUS (WINAPI *f1_t)(ULONG_PTR);
    typedef NTSTATUS (WINAPI *f2_t)(ULONG_PTR, ULONG_PTR);
    typedef NTSTATUS (WINAPI *f5_t)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);

    CHECKX(((f0_t)emit_raw(0, 0x010c, 0))(), ST_SUCCESS);                         /* NtIsUILanguageComitted */
    CHECKX((BYTE)((fb_t)emit_raw(1, 0x010b, 0))(), FALSE);                         /* NtIsSystemResumeAutomatic */
    ULONG ver = 0, safe = 0xFF;
    CHECKX(((f2_t)emit_raw(2, 0x0115, 2))((ULONG_PTR)&ver, (ULONG_PTR)&safe), ST_SUCCESS);   /* NtLockProductActivationKeys */
    CHECKX(ver, 7749);
    CHECKX(safe, 0);
    ULONG state = 0;
    CHECKX(((f2_t)emit_raw(3, 0x00fe, 2))((ULONG_PTR)file, (ULONG_PTR)&state), ST_SUCCESS);   /* NtGetDevicePowerState */
    CHECKX(state, 1);
    CHECKX(((f1_t)emit_raw(4, 0x0109, 1))(1002), ST_INVALID_PARAMETER);            /* NtInitializeRegistry */
    CHECKX(((f1_t)emit_raw(4, 0x0109, 1))(0), ST_ACCESS_DENIED);
    ULONG rl = 0xAA;
    CHECKX(((f5_t)emit_raw(5, 0x00e2, 5))(0, 0, 0, 0, (ULONG_PTR)&rl), ST_NOT_SUPPORTED);     /* NtDirectGraphicsCall */
    CHECKX(rl, 0);
    CHECKX(((f2_t)emit_raw(6, 0x01e2, 2))(16, 0), ST_INVALID_PARAMETER);           /* NtVdmControl */
    CHECKX(((f2_t)emit_raw(7, 0x009e, 2))(0, 0), ST_PRIVILEGE_NOT_HELD);           /* NtCompactKeys (SeBackupPrivilege, #7078) */
    CHECKX(((f1_t)emit_raw(8, 0x01c3, 1))((ULONG_PTR)"seed!!"), ST_ACCESS_DENIED); /* NtSetUuidSeed */
    CHECKX(((f0_t)emit_raw(9, 0x0195, 0))(), ST_PRIVILEGE_NOT_HELD);              /* NtSerializeBoot */
}

/* ---- 2. registry ---- */
static void test_registry(void)
{
    typedef NTSTATUS (WINAPI *compact_t)(ULONG, HANDLE *);
    typedef NTSTATUS (WINAPI *h1_t)(HANDLE);
    typedef NTSTATUS (WINAPI *u1_t)(ULONG);
    typedef NTSTATUS (WINAPI *v0_t)(void);
    typedef NTSTATUS (WINAPI *qosk_t)(OA_ *, ULONG *);
    typedef NTSTATUS (WINAPI *qoskx_t)(OA_ *, ULONG, void *, ULONG *);
    typedef NTSTATUS (WINAPI *merge_t)(HANDLE, HANDLE, HANDLE);
    typedef NTSTATUS (WINAPI *lk3_t)(OA_ *, OA_ *, ULONG, CM_EXT_PARAM_ *, ULONG, DWORD, HANDLE *, void *);
    compact_t pCK = (compact_t)ntn("CompactKeys"), zCK = (compact_t)zwn("CompactKeys");
    h1_t pCmp = (h1_t)ntn("CompressKey"), pLock = (h1_t)ntn("LockRegistryKey"), zLock = (h1_t)zwn("LockRegistryKey");
    u1_t pFrz = (u1_t)ntn("FreezeRegistry"), pInit = (u1_t)ntn("InitializeRegistry"), zInit = (u1_t)zwn("InitializeRegistry");
    v0_t pThaw = (v0_t)ntn("ThawRegistry");
    qosk_t pQ = (qosk_t)ntn("QueryOpenSubKeys"), zQ = (qosk_t)zwn("QueryOpenSubKeys");
    qoskx_t pQx = (qoskx_t)ntn("QueryOpenSubKeysEx");
    merge_t pM = (merge_t)ntn("SaveMergedKeys");
    lk3_t pL3 = (lk3_t)ntn("LoadKey3");
    close_t pClose = (close_t)ntn("Close");
    if (!pCK || !pCmp || !pLock || !pFrz || !pInit || !pThaw || !pQ || !pQx || !pM || !pL3) { fails++; return; }

    HANDLE sys = open_nt_key(L"\\Registry\\Machine\\System", KEY_READ);
    HANDLE ccs = open_nt_key(L"\\Registry\\Machine\\System\\CurrentControlSet", KEY_READ);
    CHECK(sys != NULL && ccs != NULL);
    HKEY wk = NULL;
    CHECKX(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Wave7Test", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &wk, NULL), 0);

    /* NtCompactKeys: probes before SeBackupPrivilege; privilege gate before handle validation (Win11 26100, #7078) */
    HANDLE ks[2] = { (HANDLE)wk, (HANDLE)wk };
    HANDLE bogus = BOGUS_HANDLE;
    CHECKX(pCK(1, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pCK(1, (HANDLE *)(guard_page + 1)), ST_MISALIGNED);
    CHECKX(pCK(1, (HANDLE *)guard_page), ST_GUARD);
    CHECKX(pCK(0x20000, ks), ST_AV);                  /* H20-S1-35 (#5565): uncapped count probes undersized ks[2] -> AV */
#ifdef _WIN64
    CHECKX(pCK(0xFFFFFFFFu, ks), ST_AV);              /* 0xFFFFFFFF * 8 fits in 64-bit size_t -> probes ks -> AV */
#else
    CHECKX(pCK(0xFFFFFFFFu, ks), ST_INVALID_PARAMETER); /* 0xFFFFFFFF * 4 overflows 32-bit size_t */
#endif
    CHECKX(pCK(0, NULL), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pCK(1, &bogus), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pCK(1, ks), ST_PRIVILEGE_NOT_HELD);

    /* NtInitializeRegistry: boot-time only */
    CHECKX(pInit(0), ST_ACCESS_DENIED);
    CHECKX(zInit(2), ST_ACCESS_DENIED);
    CHECKX(pInit(1001), ST_ACCESS_DENIED);
    CHECKX(pInit(1002), ST_INVALID_PARAMETER);

    /* NtLockRegistryKey: kernel mode only, after the handle check */
    CHECKX(pLock((HANDLE)wk), ST_ACCESS_DENIED);
    CHECKX(zLock(sys), ST_ACCESS_DENIED);
    for (int i = 0; i < 5; i++) CHECKX(pLock(pseudo[i]), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(pLock(BOGUS_HANDLE), ST_INVALID_HANDLE);

    /* NtQueryOpenSubKeys: real counting below a hive root */
    US_ us_sys, us_ccs, us_none;
    OA_ oa_sys, oa_ccs, oa_none;
    INIT_US(us_sys, L"\\Registry\\Machine\\System");
    INIT_US(us_ccs, L"\\Registry\\Machine\\System\\CurrentControlSet");
    INIT_US(us_none, L"\\Registry\\Machine\\Wave7NoSuchHive");
    INIT_OA(oa_sys, &us_sys);
    INIT_OA(oa_ccs, &us_ccs);
    INIT_OA(oa_none, &us_none);
    ULONG c0 = 0xFFFF, c1 = 0xFFFF, c2 = 0xFFFF;
    CHECKX(pQ(&oa_sys, &c0), ST_SUCCESS);
    CHECK(c0 >= 1 && c0 < 0xFFFF);   /* ccs is open */
    HANDLE ctl = open_nt_key(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control", KEY_READ);
    HKEY sel = NULL;
    CHECKX(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"System\\CurrentControlSet\\Control", 0, KEY_READ, &sel), 0);
    CHECK(ctl != NULL);
    CHECKX(zQ(&oa_sys, &c1), ST_SUCCESS);
    CHECKX(c1, c0 + 2);
    if (sel) RegCloseKey(sel);
    CHECKX(pQ(&oa_sys, &c2), ST_SUCCESS);
    CHECKX(c2, c0 + 1);
    CHECKX(pQ(&oa_ccs, &c2), ST_INVALID_PARAMETER);      /* not a hive's root */
    CHECKX(pQ(&oa_none, &c2), ST_OBJECT_NAME_NOT_FOUND);
    CHECKX(pQ(NULL, &c2), ST_AV);
    CHECKX(pQ(&oa_sys, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pQ(&oa_sys, (ULONG *)(guard_page + 2)), ST_MISALIGNED);
    CHECKX(pQ(&oa_sys, (ULONG *)guard_page), ST_GUARD);

    /* the privileged calls: an elevated run holds SeBackup/SeRestore, a standard one does not */
    BOOL backup = enable_priv(17, TRUE), restore = enable_priv(18, TRUE);
    printf("privileges: backup %d restore %d\n", backup, restore);

    /* NtQueryOpenSubKeysEx: probes before the privilege */
    BYTE qbuf[4096];
    ULONG req = 0;
    CHECKX(pQx(&oa_sys, sizeof qbuf, qbuf, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pQx(&oa_sys, 16, guard_page + 1, &req), ST_MISALIGNED);
    CHECKX(pQx(&oa_sys, 16, guard_page, &req), ST_GUARD);
    if (restore) {
        req = 0;
        CHECKX(pQx(&oa_sys, 0, NULL, &req), ST_BUFFER_TOO_SMALL);
        CHECK(req >= sizeof(void *) + 2 * sizeof(KEY_PID_ARRAY_));
        CHECK(req <= sizeof qbuf);
        memset(qbuf, 0xCC, sizeof qbuf);
        ULONG req2 = 0;
        CHECKX(pQx(&oa_sys, sizeof qbuf, qbuf, &req2), ST_SUCCESS);
        CHECKX(req2, req);
        KEY_OPEN_SUBKEYS_INFO_ *info = (KEY_OPEN_SUBKEYS_INFO_ *)qbuf;
        CHECK(info->Count >= 2 && info->Count == c0 + 1);
#ifdef _WIN64
        CHECKX(*(ULONG *)(qbuf + 4), 0);   /* header padding zeroed */
#endif
        int saw_ccs = 0, saw_ctl = 0;
        for (ULONG i = 0; i < info->Count && i < 64; i++) {
            KEY_PID_ARRAY_ *e = &info->KeyArray[i];
            CHECKX((ULONG_PTR)e->ProcessId, GetCurrentProcessId());
            CHECK((BYTE *)e->KeyName.Buffer >= qbuf && (BYTE *)e->KeyName.Buffer + e->KeyName.Length <= qbuf + req2);
            WCHAR n[512] = { 0 };
            memcpy(n, e->KeyName.Buffer, e->KeyName.Length < sizeof n - 2 ? e->KeyName.Length : sizeof n - 2);
            /* CurrentControlSet is a REG_LINK (0af0904c): a key opened through it is the target key, named by its target */
            if (!_wcsicmp(n, L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001")) saw_ccs = 1;
            if (!_wcsicmp(n, L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control")) saw_ctl = 1;
        }
        CHECK(saw_ccs && saw_ctl);
        CHECKX(pQx(&oa_sys, 8, qbuf, &req2), ST_BUFFER_TOO_SMALL);
        CHECKX(pQx(&oa_ccs, sizeof qbuf, qbuf, &req2), ST_INVALID_PARAMETER);
    } else {
        CHECKX(pQx(&oa_sys, sizeof qbuf, qbuf, &req), ST_PRIVILEGE_NOT_HELD);
    }
    if (ctl) pClose(ctl);

    /* NtCompactKeys & NtCompressKey: SeBackupPrivilege, then handle / rights / hive-root checks */
    if (backup) {
        CHECKX(pCK(0, NULL), ST_SUCCESS);
        CHECKX(pCK(2, ks), ST_SUCCESS);
        CHECKX(zCK(1, ks), ST_SUCCESS);
        CHECKX(pCK(1, &sys), ST_ACCESS_DENIED);   /* sys opened KEY_READ only -> lacks KEY_SET_VALUE|KEY_CREATE_SUB_KEY */
        for (int i = 0; i < 5; i++) { HANDLE p = pseudo[i]; CHECKX(pCK(1, &p), ST_OBJECT_TYPE_MISMATCH); }
        CHECKX(pCK(1, &bogus), ST_INVALID_HANDLE);
        CHECKX(pCmp(sys), ST_SUCCESS);
        CHECKX(pCmp(HKEY_CURRENT_USER), ST_SUCCESS);
        CHECKX(pCmp(ccs), ST_INVALID_PARAMETER);
        CHECKX(pCmp(HKEY_LOCAL_MACHINE), ST_INVALID_PARAMETER);
        for (int i = 0; i < 5; i++) CHECKX(pCmp(pseudo[i]), ST_OBJECT_TYPE_MISMATCH);
        CHECKX(pCmp(BOGUS_HANDLE), ST_INVALID_HANDLE);
        /* NtFreezeRegistry / NtThawRegistry: one freeze at a time, at most 900 s */
        CHECKX(pFrz(901), ST_INVALID_PARAMETER);
        CHECKX(pFrz(30), ST_SUCCESS);
        CHECKX(pFrz(30), ST_UNSUCCESSFUL);
        CHECKX(pThaw(), ST_SUCCESS);
        CHECKX(pThaw(), ST_UNSUCCESSFUL);
        CHECKX(((u1_t)zwn("FreezeRegistry"))(0), ST_SUCCESS);
        CHECKX(((v0_t)zwn("ThawRegistry"))(), ST_SUCCESS);
    } else {
        CHECKX(pCmp(sys), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pFrz(30), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pThaw(), ST_PRIVILEGE_NOT_HELD);
    }

    /* NtSaveMergedKeys: high's values over low's, both subtrees */
    HKEY hi = NULL, lo = NULL, sub = NULL;
    CHECKX(RegCreateKeyExW(wk, L"High", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hi, NULL), 0);
    CHECKX(RegCreateKeyExW(wk, L"Low", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &lo, NULL), 0);
    DWORD v1 = 1, v2 = 2, v9 = 9, v3 = 3;
    RegSetValueExW(hi, L"A", 0, REG_DWORD, (BYTE *)&v1, 4);
    RegSetValueExW(hi, L"B", 0, REG_DWORD, (BYTE *)&v2, 4);
    RegSetValueExW(lo, L"B", 0, REG_DWORD, (BYTE *)&v9, 4);
    RegSetValueExW(lo, L"C", 0, REG_DWORD, (BYTE *)&v3, 4);
    RegCreateKeyExW(hi, L"S1", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL); if (sub) RegCloseKey(sub);
    RegCreateKeyExW(lo, L"S2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL); if (sub) RegCloseKey(sub);
    /* M1: volatile vs non-volatile overlap — low\VolHi is volatile while high\VolHi is persistent (must survive);
     * low\PersLo is persistent while high\PersLo is volatile (high's volatile value must NOT overwrite/persist). */
    HKEY vh_lo = NULL, vh_hi = NULL, pl_lo = NULL, pl_hi = NULL;
    DWORD v10 = 10, v20 = 20, v30 = 30, v40 = 40;
    CHECKX(RegCreateKeyExW(lo, L"VolHi", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &vh_lo, NULL), 0);
    if (vh_lo) { RegSetValueExW(vh_lo, L"VL", 0, REG_DWORD, (BYTE *)&v10, 4); RegCloseKey(vh_lo); }
    CHECKX(RegCreateKeyExW(hi, L"VolHi", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &vh_hi, NULL), 0);
    if (vh_hi) { RegSetValueExW(vh_hi, L"PH", 0, REG_DWORD, (BYTE *)&v20, 4); RegCloseKey(vh_hi); }
    CHECKX(RegCreateKeyExW(lo, L"PersLo", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &pl_lo, NULL), 0);
    if (pl_lo) { RegSetValueExW(pl_lo, L"PL", 0, REG_DWORD, (BYTE *)&v30, 4); RegCloseKey(pl_lo); }
    CHECKX(RegCreateKeyExW(hi, L"PersLo", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &pl_hi, NULL), 0);
    if (pl_hi) { RegSetValueExW(pl_hi, L"VH", 0, REG_DWORD, (BYTE *)&v40, 4); RegCloseKey(pl_hi); }
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"w7m", 0, path);
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    if (backup) {
        /* M2: write-only key handle rejected in elevated mode */
        HKEY wo = NULL;
        CHECKX(RegOpenKeyExW(wk, L"High", 0, KEY_SET_VALUE, &wo), 0);
        if (wo) {
            CHECKX(pM((HANDLE)wo, (HANDLE)lo, f), ST_ACCESS_DENIED);
            CHECKX(pM((HANDLE)hi, (HANDLE)wo, f), ST_ACCESS_DENIED);
            RegCloseKey(wo);
        }
        /* Minor 1: deleted key handle returns STATUS_KEY_DELETED */
        HKEY delk = NULL;
        CHECKX(RegCreateKeyExW(wk, L"DelKey", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &delk, NULL), 0);
        if (delk) {
            CHECKX(RegDeleteKeyW(wk, L"DelKey"), 0);
            CHECKX(pM((HANDLE)delk, (HANDLE)lo, f), ST_KEY_DELETED);
            CHECKX(pM((HANDLE)hi, (HANDLE)delk, f), ST_KEY_DELETED);
            RegCloseKey(delk);
        }
        CHECKX(pM((HANDLE)hi, (HANDLE)lo, f), ST_SUCCESS);
        CHECKX(pM((HANDLE)hi, (HANDLE)hi, f), ST_INVALID_PARAMETER);
        CHECKX(pM((HANDLE)hi, (HANDLE)lo, (HANDLE)wk), ST_OBJECT_TYPE_MISMATCH);
        for (int i = 0; i < 5; i++) CHECKX(pM(pseudo[i], (HANDLE)lo, f), ST_OBJECT_TYPE_MISMATCH);
        CHECKX(pM((HANDLE)hi, BOGUS_HANDLE, f), ST_INVALID_HANDLE);
        CloseHandle(f);
        f = INVALID_HANDLE_VALUE;
        HKEY app = NULL;
        CHECKX(RegLoadAppKeyW(path, &app, KEY_ALL_ACCESS, 0, 0), 0);
        if (app) {
            DWORD v = 0, sz = 4;
            CHECKX(RegQueryValueExW(app, L"A", NULL, NULL, (BYTE *)&v, &sz), 0); CHECKX(v, 1);
            sz = 4; CHECKX(RegQueryValueExW(app, L"B", NULL, NULL, (BYTE *)&v, &sz), 0); CHECKX(v, 2);
            sz = 4; CHECKX(RegQueryValueExW(app, L"C", NULL, NULL, (BYTE *)&v, &sz), 0); CHECKX(v, 3);
            HKEY s = NULL;
            CHECKX(RegOpenKeyExW(app, L"S1", 0, KEY_READ, &s), 0); if (s) RegCloseKey(s);
            s = NULL;
            CHECKX(RegOpenKeyExW(app, L"S2", 0, KEY_READ, &s), 0); if (s) RegCloseKey(s);
            /* M1 verification: high\VolHi persistent subtree survived (and low\VolHi volatile did not) */
            s = NULL;
            CHECKX(RegOpenKeyExW(app, L"VolHi", 0, KEY_READ, &s), 0);
            if (s) {
                sz = 4; CHECKX(RegQueryValueExW(s, L"PH", NULL, NULL, (BYTE *)&v, &sz), 0); CHECKX(v, 20);
                sz = 4; CHECK(RegQueryValueExW(s, L"VL", NULL, NULL, (BYTE *)&v, &sz) == ERROR_FILE_NOT_FOUND);
                RegCloseKey(s);
            }
            /* M1 verification: low\PersLo persistent survived while high\PersLo volatile was not persisted */
            s = NULL;
            CHECKX(RegOpenKeyExW(app, L"PersLo", 0, KEY_READ, &s), 0);
            if (s) {
                sz = 4; CHECKX(RegQueryValueExW(s, L"PL", NULL, NULL, (BYTE *)&v, &sz), 0); CHECKX(v, 30);
                sz = 4; CHECK(RegQueryValueExW(s, L"VH", NULL, NULL, (BYTE *)&v, &sz) == ERROR_FILE_NOT_FOUND);
                RegCloseKey(s);
            }
            RegCloseKey(app);
        }
    } else {
        CHECKX(pM((HANDLE)hi, (HANDLE)lo, f), ST_PRIVILEGE_NOT_HELD);
    }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    DeleteFileW(path);

    /* NtLoadKey3: extended parameters and probes */
    US_ us_tgt, us_src;
    OA_ oa_tgt, oa_src;
    INIT_US(us_tgt, L"\\Registry\\Machine\\Wave7Hive");
    WCHAR hive[MAX_PATH], nthive[MAX_PATH + 8];
    GetTempFileNameW(dir, L"w7h", 0, hive);
    DeleteFileW(hive);
    swprintf(nthive, MAX_PATH + 8, L"\\??\\%ls", hive);
    INIT_US(us_src, nthive);
    INIT_OA(oa_tgt, &us_tgt);
    INIT_OA(oa_src, &us_src);
    CM_EXT_PARAM_ ext[3];
    memset(ext, 0, sizeof ext);
    HANDLE root = NULL;
    ext[0].Type = 0;
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 1, KEY_READ, &root, NULL), ST_INVALID_PARAMETER);
    ext[0].Type = 4;
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 1, KEY_READ, &root, NULL), ST_INVALID_PARAMETER);
    ext[0].Type = 0x102ULL;   /* non-zero Reserved bits in Type */
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 1, KEY_READ, &root, NULL), ST_INVALID_PARAMETER);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ext[0].Type = 2; ext[0].Handle = ev;
    ext[1].Type = 2; ext[1].Handle = ev;
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL), ST_INVALID_PARAMETER);   /* twice */
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 1, KEY_READ, &root, (void *)1), ST_INVALID_PARAMETER);
    CHECKX(pL3(&oa_tgt, &oa_src, 0x10000, ext, 1, KEY_READ, &root, NULL), ST_INVALID_PARAMETER);
    CHECKX(pL3(&oa_tgt, &oa_src, 0, NULL, 1, KEY_READ, &root, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pL3(&oa_tgt, &oa_src, 0, (CM_EXT_PARAM_ *)(guard_page + 4), 1, KEY_READ, &root, NULL), ST_MISALIGNED);
    CHECKX(pL3(&oa_tgt, &oa_src, 0, (CM_EXT_PARAM_ *)guard_page, 1, KEY_READ, &root, NULL), ST_GUARD);
    arm_guard(guard_page);
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 1, KEY_READ, (HANDLE *)guard_page, NULL), ST_GUARD);
    ext[1].Type = 3; ext[1].Handle = ev;   /* not a token */
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL), ST_OBJECT_TYPE_MISMATCH);
    /* M4: pseudo-token handles (-5 -> STATUS_NO_TOKEN when not impersonating; -4/-6 accepted by token check) */
    ext[1].Type = 3; ext[1].Handle = (HANDLE)(LONG_PTR)-5;
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL), ST_NO_TOKEN);
    ext[1].Type = 1; ext[1].Handle = (HANDLE)(LONG_PTR)-1;   /* trust class key: a pseudo handle */
    CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL), ST_OBJECT_TYPE_MISMATCH);
    /* a real load and unload of a saved hive (SeRestorePrivilege; RegSaveKey needs SeBackupPrivilege) */
    if (backup && restore && RegSaveKeyW(lo, hive, NULL) == 0) {
        ext[1].Type = 3; ext[1].Handle = (HANDLE)(LONG_PTR)-4;   /* NtCurrentProcessToken() */
        /* a root handle only with REG_APP_HIVE: STATUS_INVALID_PARAMETER_7, as NtLoadKeyEx on Windows (Wine's ntdll
         * reg.c test_NtLoadKeyEx, "roothandle parameter with no flags") */
        root = NULL;
        CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, &root, NULL), (NTSTATUS)0xC00000F5);
        CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, NULL, NULL), ST_SUCCESS);
        HKEY loaded = NULL;
        CHECKX(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"Wave7Hive", 0, KEY_READ, &loaded), 0);
        if (loaded) {
            DWORD v = 0, sz = 4;
            CHECKX(RegQueryValueExW(loaded, L"C", NULL, NULL, (BYTE *)&v, &sz), 0);
            CHECKX(v, 3);
            RegCloseKey(loaded);
        }
        typedef NTSTATUS (WINAPI *unload_t)(OA_ *);
        CHECKX(((unload_t)ntn("UnloadKey"))(&oa_tgt), ST_SUCCESS);
        ext[1].Type = 3; ext[1].Handle = (HANDLE)(LONG_PTR)-6;   /* NtCurrentThreadEffectiveToken() */
        CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, NULL, NULL), ST_SUCCESS);
        CHECKX(((unload_t)ntn("UnloadKey"))(&oa_tgt), ST_SUCCESS);
    } else if (!restore) {
        ext[1].Type = 3; ext[1].Handle = (HANDLE)(LONG_PTR)-4;
        CHECKX(pL3(&oa_tgt, &oa_src, 0, ext, 2, KEY_READ, NULL, NULL), ST_PRIVILEGE_NOT_HELD);
    }
    DeleteFileW(hive);
    CloseHandle(ev);

    if (backup) enable_priv(17, FALSE);
    if (restore) enable_priv(18, FALSE);
    RegCloseKey(hi);
    RegCloseKey(lo);
    RegDeleteTreeW(wk, NULL);
    RegCloseKey(wk);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Wave7Test");
    if (sys) pClose(sys);
    if (ccs) pClose(ccs);
}

/* ---- 3. boot store ---- */
static void build_boot_entry(BYTE *b, ULONG *len, ULONG version, ULONG id)
{
    memset(b, 0, 256);
    BOOT_ENTRY_ *e = (BOOT_ENTRY_ *)b;
    e->Version = version; e->Id = id; e->Attributes = 1;
    e->OsOptionsLength = 0;
    e->FriendlyNameOffset = 28;
    memcpy(b + 28, L"Wave7", 12);
    e->BootFilePathOffset = 40;
    FILE_PATH_ *fp = (FILE_PATH_ *)(b + 40);
    fp->Version = 1; fp->Length = 12 + 4; fp->Type = 4;
    memcpy(fp->FilePath, "\x7f\xff\x04\x00", 4);   /* End of Hardware Device Path */
    e->Length = *len = 40 + 16;
}

static void test_boot(void)
{
    typedef NTSTATUS (WINAPI *add_t)(void *, ULONG *);
    typedef NTSTATUS (WINAPI *del_t)(ULONG);
    typedef NTSTATUS (WINAPI *mod_t)(void *);
    typedef NTSTATUS (WINAPI *enum_t)(void *, ULONG *);
    typedef NTSTATUS (WINAPI *qord_t)(ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *sord_t)(ULONG *, ULONG);
    typedef NTSTATUS (WINAPI *qopt_t)(void *, ULONG *);
    typedef NTSTATUS (WINAPI *sopt_t)(void *, ULONG);
    typedef NTSTATUS (WINAPI *tfp_t)(void *, ULONG, void *, ULONG *);
    typedef NTSTATUS (WINAPI *fbo_t)(ULONG, ULONG, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *v0_t)(void);
    typedef NTSTATUS (WINAPI *sev_t)(US_ *, US_ *);
    typedef NTSTATUS (WINAPI *sevx_t)(US_ *, GUID *, void *, ULONG, ULONG);
    add_t pAdd = (add_t)ntn("AddBootEntry"), pAddD = (add_t)ntn("AddDriverEntry");
    del_t pDel = (del_t)ntn("DeleteBootEntry"), pDelD = (del_t)zwn("DeleteDriverEntry");
    mod_t pMod = (mod_t)ntn("ModifyBootEntry"), pModD = (mod_t)ntn("ModifyDriverEntry");
    enum_t pEnum = (enum_t)ntn("EnumerateBootEntries"), pEnumD = (enum_t)zwn("EnumerateDriverEntries");
    qord_t pQOrd = (qord_t)ntn("QueryBootEntryOrder"), pQOrdD = (qord_t)ntn("QueryDriverEntryOrder");
    sord_t pSOrd = (sord_t)ntn("SetBootEntryOrder"), pSOrdD = (sord_t)zwn("SetDriverEntryOrder");
    qopt_t pQOpt = (qopt_t)ntn("QueryBootOptions");
    sopt_t pSOpt = (sopt_t)ntn("SetBootOptions");
    tfp_t pTfp = (tfp_t)ntn("TranslateFilePath");
    fbo_t pFbo = (fbo_t)ntn("FilterBootOption");
    sev_t pSev = (sev_t)ntn("SetSystemEnvironmentValue");
    sevx_t pSevx = (sevx_t)ntn("SetSystemEnvironmentValueEx");

    /* probes come before the privilege */
    ULONG aeb[64], aout[1024];   /* ULONG-aligned buffers */
    BYTE *eb = (BYTE *)aeb, *out = (BYTE *)aout;
    ULONG elen = 0, id = 0, len = 0, cnt = 0;
    CHECKX(pEnum(out, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pEnum(out, (ULONG *)(guard_page + 2)), ST_MISALIGNED);
    CHECKX(pEnum(out, (ULONG *)guard_page), ST_GUARD);
    len = 64;
    arm_guard(guard_page);
    CHECKX(pEnum(guard_page, &len), ST_GUARD);
    CHECKX(pQOrd(NULL, NULL), ST_AV);
    cnt = 4;
    arm_guard(guard_page);
    CHECKX(pQOrd((ULONG *)guard_page, &cnt), ST_GUARD);
    CHECKX(pQOpt(NULL, NULL), ST_AV);
    build_boot_entry(eb, &elen, 1, 1);
    CHECKX(pAdd(NULL, &id), ST_AV);
    arm_guard(guard_page);
    CHECKX(pAdd(eb, (ULONG *)guard_page), ST_GUARD);
    ((BOOT_ENTRY_ *)eb)->Length = 20;
    CHECKX(pAdd(eb, &id), ST_INVALID_PARAMETER);   /* shorter than BOOT_ENTRY's header */
    CHECKX(pAdd(eb + 2, &id), ST_MISALIGNED);
    ((BOOT_ENTRY_ *)eb)->Length = elen;
    CHECKX(pMod(NULL), ST_AV);
    CHECKX(pModD(NULL), ST_AV);
    CHECKX(pAddD(NULL, NULL), ST_AV);
    ULONG ids[2] = { 1, 2 };
    arm_guard(guard_page);
    CHECKX(pSOrd((ULONG *)guard_page, 1), ST_GUARD);
    CHECKX(pSOpt(NULL, 1), ST_AV);
    BOOT_OPTIONS_ bo;
    memset(&bo, 0, sizeof bo);
    bo.Version = 1; bo.Length = 8;
    CHECKX(pSOpt(&bo, 1), ST_INVALID_PARAMETER);
    BYTE fpb[64];
    memset(fpb, 0, sizeof fpb);
    FILE_PATH_ *fp = (FILE_PATH_ *)fpb;
    fp->Version = 1; fp->Length = 12 + 8; fp->Type = 3;
    memcpy(fp->FilePath, L"\\x\0", 6);
    ULONG olen = sizeof aout;
    CHECKX(pTfp(NULL, 3, out, &olen), ST_AV);
    CHECKX(pTfp(fp, 3, out, NULL), ST_AV);
    fp->Length = 8;
    CHECKX(pTfp(fp, 3, out, &olen), ST_INVALID_PARAMETER);
    fp->Length = 20;
    CHECKX(pFbo(3, 0, 0, NULL, 0), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(pFbo(1, 0, 0, guard_page, 16), ST_GUARD);
    US_ nm, val, empty;
    INIT_US(nm, L"Wave7Var");
    INIT_US(val, L"1");
    memset(&empty, 0, sizeof empty);
    CHECKX(pSev(NULL, &val), ST_AV);
    US_ odd_us = { 1, 2, nm.Buffer };   /* Minor 3: odd UNICODE_STRING.Length rejected */
    CHECKX(pSev(&odd_us, &val), ST_INVALID_PARAMETER);
    US_ gnm = { 16, 16, (WCHAR *)guard_page };
    arm_guard(guard_page);
    CHECKX(pSev(&gnm, &val), ST_GUARD);
    GUID g = { 0x8be4df61, 0x93ca, 0x11d2, { 0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c } };
    ULONG agbuf[8];
    BYTE *gbuf = (BYTE *)agbuf;
    memcpy(gbuf + 2, &g, sizeof g);
    CHECKX(pSevx(&nm, NULL, NULL, 0, 7), ST_AV);
    CHECKX(pSevx(&nm, (GUID *)(gbuf + 2), NULL, 0, 7), ST_MISALIGNED);
    arm_guard(guard_page);
    CHECKX(pSevx(&nm, &g, guard_page, 4, 7), ST_PRIVILEGE_NOT_HELD);

    /* the gate that never opens for a program: SeTcbPrivilege */
    CHECKX(((v0_t)ntn("SerializeBoot"))(), ST_PRIVILEGE_NOT_HELD);
    CHECKX(((v0_t)ntn("EnableLastKnownGood"))(), ST_PRIVILEGE_NOT_HELD);
    CHECKX(((v0_t)zwn("DisableLastKnownGood"))(), ST_PRIVILEGE_NOT_HELD);

    /* SeSystemEnvironmentPrivilege: an elevated run holds it; then UEFI or not decides */
    BOOL envp = enable_priv(22, TRUE);
    if (!envp) {
        len = 0;
        CHECKX(pEnum(NULL, &len), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pEnumD(NULL, &len), ST_PRIVILEGE_NOT_HELD);
        cnt = 0;
        CHECKX(pQOrd(NULL, &cnt), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pQOrdD(NULL, &cnt), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pQOpt(NULL, &len), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pAdd(eb, &id), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pMod(eb), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pDel(1), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pDelD(1), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pSOrd(ids, 2), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pSOrdD(NULL, 0), ST_PRIVILEGE_NOT_HELD);
        bo.Length = sizeof bo;
        CHECKX(pSOpt(&bo, 1), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pTfp(fp, 3, out, &olen), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pFbo(0, 0, 0, NULL, 0), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pSev(&nm, &val), ST_PRIVILEGE_NOT_HELD);
        CHECKX(pSevx(&nm, &g, NULL, 0, 7), ST_PRIVILEGE_NOT_HELD);
        return;
    }
    /* NtSetSystemEnvironmentValueEx probes value after SeSystemEnvironmentPrivilege is held */
    arm_guard(guard_page);
    CHECKX(pSevx(&nm, &g, guard_page, 4, 7), ST_GUARD);
    /* NtTranslateFilePath works without firmware: the same form is copied */
    olen = 4;
    CHECKX(pTfp(fp, 3, out, &olen), ST_BUFFER_TOO_SMALL);
    CHECKX(olen, 20);
    olen = sizeof aout;
    CHECKX(pTfp(fp, 3, out, &olen), ST_SUCCESS);
    CHECK(olen == 20 && !memcmp(out, fpb, 20));
    CHECKX(pTfp(fp, 4, out, &olen), ST_OBJECT_PATH_NOT_FOUND);
    CHECKX(pTfp(fp, 5, out, &olen), ST_INVALID_PARAMETER);
    CHECKX(pFbo(0, 0, 0, NULL, 0), ST_SUCCESS);
    CHECKX(pFbo(1, 0x10200003, 0x12000004, NULL, 0), ST_ACCESS_DENIED);
    CHECKX(pSev(&empty, &val), ST_INVALID_PARAMETER);
    CHECKX(pSevx(&nm, &g, NULL, 0, 0x80), ST_INVALID_PARAMETER);

    BOOL efi = GetFileAttributesW(L"Z:\\sys\\firmware\\efi") != INVALID_FILE_ATTRIBUTES;
    len = 0;
    NTSTATUS st = pEnum(NULL, &len);
    printf("boot store: efi %d, enumerate %#lx (%lu bytes)\n", efi, (unsigned long)st, (unsigned long)len);
    if (st == ST_NOT_IMPLEMENTED) {   /* a BIOS machine (or no efivarfs): every boot-store call says so */
        cnt = 0;
        CHECKX(pQOrd(NULL, &cnt), ST_NOT_IMPLEMENTED);
        CHECKX(pQOpt(NULL, &len), ST_NOT_IMPLEMENTED);
        CHECKX(pAdd(eb, &id), ST_NOT_IMPLEMENTED);
        CHECKX(pDel(1), ST_NOT_IMPLEMENTED);
        CHECKX(pSOrd(ids, 2), ST_NOT_IMPLEMENTED);
        CHECKX(pSev(&nm, &val), ST_NOT_IMPLEMENTED);
        CHECKX(pSevx(&nm, &g, NULL, 0, 7), ST_NOT_IMPLEMENTED);
    } else {
        CHECK(st == ST_SUCCESS || st == ST_BUFFER_TOO_SMALL);
        if (st == ST_BUFFER_TOO_SMALL && len <= sizeof aout) {
            ULONG l2 = sizeof aout;
            CHECKX(pEnum(out, &l2), ST_SUCCESS);
            CHECKX(l2, len);
            ULONG off = 0;
            for (int n = 0; n < 128 && off + 4 + 28 <= l2; n++) {
                BOOT_ENTRY_ *e = (BOOT_ENTRY_ *)(out + off + 4);
                CHECKX(e->Version, 1);
                CHECK(e->Id <= 0xFFFF);
                CHECK(e->FriendlyNameOffset < e->Length && e->BootFilePathOffset + 12 <= e->Length);
                FILE_PATH_ *bp = (FILE_PATH_ *)((BYTE *)e + e->BootFilePathOffset);
                CHECKX(bp->Type, 4);
                ULONG next = *(ULONG *)(out + off);
                if (!next) break;
                off += next;
            }
        }
        cnt = 0;
        st = pQOrd(NULL, &cnt);
        CHECK(st == ST_SUCCESS || st == ST_BUFFER_TOO_SMALL);
        len = 0;
        CHECKX(pQOpt(NULL, &len), ST_BUFFER_TOO_SMALL);
        CHECKX(len, 22);
        memset(out, 0xCC, 64);
        CHECKX(pQOpt(out, &len), ST_SUCCESS);
        CHECKX(((BOOT_OPTIONS_ *)out)->Version, 1);
        CHECKX(((BOOT_OPTIONS_ *)out)->Length, 22);
        CHECKX(((BOOT_OPTIONS_ *)out)->HeadlessRedirection[0], 0);
        CHECKX(pAdd(eb, &id), ST_ACCESS_DENIED);
        ((BOOT_ENTRY_ *)eb)->Version = 2;
        CHECKX(pAdd(eb, &id), ST_INVALID_PARAMETER);
        ((BOOT_ENTRY_ *)eb)->Version = 1;
        CHECKX(pDel(0x10000), ST_INVALID_PARAMETER);
        CHECKX(pSOrd(ids, 2), ST_ACCESS_DENIED);
        ids[1] = 0x10000;
        CHECKX(pSOrd(ids, 2), ST_INVALID_PARAMETER);
        CHECKX(pSev(&nm, &val), ST_ACCESS_DENIED);
        CHECKX(pSevx(&nm, &g, NULL, 0, 7), ST_ACCESS_DENIED);
        bo.Length = sizeof bo;
        CHECKX(pSOpt(&bo, 8), ST_INVALID_PARAMETER);
        CHECKX(pSOpt(&bo, 1), ST_ACCESS_DENIED);
    }
    enable_priv(22, FALSE);
}

/* ---- 4. power, MUI, licensing, PnP, VDM ---- */
static void test_misc(HANDLE file)
{
    typedef NTSTATUS (WINAPI *dgc_t)(ULONG, void *, ULONG, void *, ULONG *);
    typedef NTSTATUS (WINAPI *us1_t)(US_ *);
    typedef NTSTATUS (WINAPI *fil_t)(USHORT, ULONG);
    typedef NTSTATUS (WINAPI *gdps_t)(HANDLE, ULONG *);
    typedef NTSTATUS (WINAPI *mui_t)(ULONG, ULONG *, void *);
    typedef BOOLEAN (WINAPI *b0_t)(void);
    typedef NTSTATUS (WINAPI *v0_t)(void);
    typedef NTSTATUS (WINAPI *lpak_t)(ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *mhp_t)(ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *ppc_t)(ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *h1_t)(HANDLE);
    typedef NTSTATUS (WINAPI *ssps_t)(ULONG, ULONG, ULONG);
    typedef NTSTATUS (WINAPI *seed_t)(BYTE *);
    typedef NTSTATUS (WINAPI *vdm_t)(ULONG, void *);
    dgc_t pDgc = (dgc_t)ntn("DirectGraphicsCall");
    us1_t pDraw = (us1_t)ntn("DrawText");
    fil_t pFil = (fil_t)ntn("FlushInstallUILanguage");
    gdps_t pGdps = (gdps_t)ntn("GetDevicePowerState"), zGdps = (gdps_t)zwn("GetDevicePowerState");
    mui_t pMui = (mui_t)ntn("GetMUIRegistryInfo");
    b0_t pResume = (b0_t)ntn("IsSystemResumeAutomatic");
    v0_t pCommitted = (v0_t)zwn("IsUILanguageComitted");
    lpak_t pLpak = (lpak_t)ntn("LockProductActivationKeys");
    mhp_t pMhp = (mhp_t)ntn("ManageHotPatch");
    ppc_t pPpc = (ppc_t)ntn("PlugPlayControl");
    h1_t pHep = (h1_t)ntn("SetDefaultHardErrorPort");
    ssps_t pSsps = (ssps_t)ntn("SetSystemPowerState");
    seed_t pSeed = (seed_t)ntn("SetUuidSeed");
    vdm_t pVdm = (vdm_t)ntn("VdmControl"), zVdm = (vdm_t)zwn("VdmControl");

    /* NtDirectGraphicsCall */
    ULONG_PTR abuf[16];   /* 4-byte aligned, so buf + 1 / buf + 2 are misaligned */
    BYTE *buf = (BYTE *)abuf;
    ULONG rl = 0xAA;
    CHECKX(pDgc(8, buf, 8, buf, &rl), ST_NOT_SUPPORTED);
    CHECKX(rl, 0);
    arm_guard(guard_page);
    CHECKX(pDgc(8, guard_page, 0, NULL, NULL), ST_GUARD);
    CHECKX(pDgc(0, NULL, 0, NULL, (ULONG *)(buf + 1)), ST_MISALIGNED);
    CHECKX(pDgc(8, NULL, 0, NULL, NULL), ST_AV);

    /* SeTcbPrivilege gates */
    US_ t;
    INIT_US(t, L"wave7");
    CHECKX(pDraw(&t), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pFil(0x409, 1), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pPpc(0, buf, 8), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pHep(BOGUS_HANDLE), ST_PRIVILEGE_NOT_HELD);

    /* NtGetDevicePowerState */
    ULONG state = 0;
    CHECKX(pGdps(file, &state), ST_SUCCESS);
    CHECKX(state, 1);
    state = 0;
    CHECKX(zGdps(file, &state), ST_SUCCESS);
    CHECKX(state, 1);
    CHECKX(pGdps(file, NULL), ST_AV);
    CHECKX(pGdps(file, (ULONG *)(buf + 2)), ST_MISALIGNED);
    arm_guard(guard_page);
    CHECKX(pGdps(file, (ULONG *)guard_page), ST_GUARD);
    for (int i = 0; i < 5; i++) CHECKX(pGdps(pseudo[i], &state), ST_OBJECT_TYPE_MISMATCH);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECKX(pGdps(ev, &state), ST_OBJECT_TYPE_MISMATCH);
    CloseHandle(ev);
    CHECKX(pGdps(BOGUS_HANDLE, &state), ST_INVALID_HANDLE);

    /* NtGetMUIRegistryInfo */
    ULONG sz = sizeof abuf;
    CHECKX(pMui(0, &sz, buf), ST_NOT_FOUND);
    CHECKX(sz, 0);
    CHECKX(pMui(0, NULL, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(pMui(0, (ULONG *)guard_page, NULL), ST_GUARD);

    /* NtIsSystemResumeAutomatic / NtIsUILanguageComitted */
    CHECKX(pResume(), FALSE);
    CHECKX(pCommitted(), ST_SUCCESS);

    /* NtLockProductActivationKeys */
    ULONG ver = 0, safe = 0xFF;
    CHECKX(pLpak(&ver, &safe), ST_SUCCESS);
    CHECKX(ver, 7749);
    CHECKX(safe, 0);
    CHECKX(pLpak(NULL, NULL), ST_SUCCESS);
    arm_guard(guard_page);
    CHECKX(pLpak((ULONG *)(guard_page + 1), NULL), ST_MISALIGNED);
    CHECKX(pLpak(NULL, (ULONG *)guard_page), ST_GUARD);
    /* Minor 2: no partial write to private_ver when safe_mode probe fails */
    ver = 0x12345678u;
    arm_guard(guard_page);
    CHECKX(pLpak(&ver, (ULONG *)guard_page), ST_GUARD);
    CHECKX(ver, 0x12345678u);

    /* NtManageHotPatch */
    CHECKX(pMhp(11, buf, 16, &rl), ST_INVALID_INFO_CLASS);
    rl = 0xAA;
    CHECKX(pMhp(2, buf, 16, &rl), ST_NOT_SUPPORTED);
    CHECKX(rl, 0);
    arm_guard(guard_page);
    CHECKX(pMhp(2, guard_page, 16, NULL), ST_GUARD);
    /* Minor 5: input-only classes read-probe (accept PAGE_READONLY), query classes write-probe */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL);
    if (ro_page) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp));
        CHECKX(pMhp(0, ro_page, 16, NULL), ST_NOT_SUPPORTED);
        CHECKX(pMhp(2, ro_page, 16, NULL), ST_AV);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* NtSetSystemPowerState: parameters, SeShutdownPrivilege, then never */
    CHECKX(pSsps(0, 1, 0), ST_INVALID_PARAMETER);
    CHECKX(pSsps(8, 1, 0), ST_INVALID_PARAMETER);
    CHECKX(pSsps(2, 0, 0), ST_INVALID_PARAMETER);
    CHECKX(pSsps(2, 7, 0), ST_INVALID_PARAMETER);
    CHECKX(pSsps(2, 4, 0x8), ST_INVALID_PARAMETER);
    enable_priv(19, FALSE);
    CHECKX(pSsps(4, 6, 0), ST_PRIVILEGE_NOT_HELD);
    if (enable_priv(19, TRUE)) {
        CHECKX(pSsps(4, 6, 0x80000000u), ST_ACCESS_DENIED);
        enable_priv(19, FALSE);
    }

    /* NtSetUuidSeed: LocalSystem only */
    BYTE seed[6] = { 1, 2, 3, 4, 5, 6 };
    CHECKX(pSeed(seed), ST_ACCESS_DENIED);
    CHECKX(pSeed(NULL), ST_ACCESS_DENIED);

    /* NtVdmControl */
    CHECKX(pVdm(16, NULL), ST_INVALID_PARAMETER);
    CHECKX(pVdm(0, NULL), ST_NOT_SUPPORTED);
    VDM_QUERY_ q;
    memset(&q, 0xCC, sizeof q);
    q.ProcessHandle = GetCurrentProcess();
    CHECKX(pVdm(14, &q), ST_SUCCESS);
    CHECKX(q.IsVdmProcess, FALSE);
    HANDLE ph = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    q.ProcessHandle = ph; q.IsVdmProcess = 0xCC;
    CHECKX(zVdm(14, &q), ST_SUCCESS);
    CHECKX(q.IsVdmProcess, FALSE);
    if (ph) CloseHandle(ph);
    q.ProcessHandle = (HANDLE)(LONG_PTR)-2;
    CHECKX(pVdm(14, &q), ST_OBJECT_TYPE_MISMATCH);
    q.ProcessHandle = BOGUS_HANDLE;
    CHECKX(pVdm(14, &q), ST_INVALID_HANDLE);
    CHECKX(pVdm(14, NULL), ST_AV);
    CHECKX(pVdm(14, buf + 2), ST_MISALIGNED);
    arm_guard(guard_page);
    CHECKX(pVdm(14, guard_page), ST_GUARD);
}

int main(void)
{
    nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL);
    stub_mem = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    guard_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(stub_mem != NULL && guard_page != NULL);
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"w7f", 0, path);
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);

    test_exports_and_stubs();
    test_raw(file);
    test_registry();
    test_boot();
    test_misc(file);

    CloseHandle(file);
    VirtualFree(stub_mem, 0, MEM_RELEASE);
    VirtualFree(guard_page, 0, MEM_RELEASE);

    if (fails) {
        printf("NTDLL_WAVE7_539 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("NTDLL_WAVE7_539 OK\n");
    return 0;
}
