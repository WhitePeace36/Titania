/* Topic 527: Anti-Cheat P1 — Zero-syscall tt_probe_*, PAGE_GUARD, and pseudo-token parity
 * in NtCallbackReturn, NtCreateUserProcess, NtPowerInformation, and NtRaiseException (x64 & i386). */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

typedef LONG NTSTATUS_;
static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#ifdef __i386__
/* i386 RtlCaptureContext reports the caller's caller (EBP chain, like Windows): the resume-after-capture tests
 * capture through this framed helper so a continue lands right after the call (noipa: callers assume a full clobber) */
__attribute__((noipa, optimize("no-omit-frame-pointer"))) static void capture_here(CONTEXT *c) { RtlCaptureContext(c); }
#define RtlCaptureContext capture_here
#endif

#define ST_SUCCESS               ((NTSTATUS_)0x00000000L)
#define ST_GUARD_PAGE_VIOLATION  ((NTSTATUS_)0x80000001L)
#define ST_ACCESS_VIOLATION      ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_HANDLE        ((NTSTATUS_)0xC0000008L)
#define ST_INVALID_PARAMETER     ((NTSTATUS_)0xC000000DL)
#define ST_ACCESS_DENIED         ((NTSTATUS_)0xC0000022L)
#define ST_BUFFER_TOO_SMALL      ((NTSTATUS_)0xC0000023L)
#define ST_OBJECT_TYPE_MISMATCH  ((NTSTATUS_)0xC0000024L)
#define ST_OBJECT_NAME_INVALID   ((NTSTATUS_)0xC0000033L)
#define ST_OBJECT_NAME_NOT_FOUND ((NTSTATUS_)0xC0000034L)
#define ST_NO_CALLBACK_ACTIVE    ((NTSTATUS_)0xC0000258L)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

typedef struct {
    SIZE_T Size;
    ULONG State;
    union {
        struct {
            ULONG InitFlags;
            ULONG AdditionalFileAccess;
        } InitState;
        struct {
            ULONG OutputFlags;
            HANDLE FileHandle;
            HANDLE SectionHandle;
            ULONGLONG UserProcessParametersNative;
            ULONG UserProcessParametersWow64;
            ULONG CurrentParameterFlags;
            ULONGLONG PebAddressNative;
            ULONG PebAddressWow64;
            ULONGLONG ManifestAddress;
            ULONG ManifestSize;
        } SuccessState;
    };
} PS_CI_;

typedef struct {
    ULONG_PTR Attribute;
    SIZE_T Size;
    union {
        ULONG_PTR Value;
        void *ValuePtr;
    };
    SIZE_T *ReturnLength;
} PS_ATTR_;

typedef struct {
    SIZE_T TotalLength;
    PS_ATTR_ Attributes[4];
} PS_AL4_;

typedef struct {
    ULONG Flags;
    ULONG StdHandleSubsystemType;
} PS_STD_INFO_;

typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CID_;

typedef struct {
    ULONG Number;
    ULONG MaxMhz;
    ULONG CurrentMhz;
    ULONG MhzLimit;
    ULONG MaxIdleState;
    ULONG CurrentIdleState;
} PROC_POWER_INFO_;

typedef NTSTATUS_ (WINAPI *pfn_NtCallbackReturn)(void *, ULONG, NTSTATUS_);
typedef NTSTATUS_ (WINAPI *pfn_NtPowerInformation)(int, void *, ULONG, void *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_NtRaiseException)(EXCEPTION_RECORD *, CONTEXT *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pfn_RtlCreateProcessParametersEx)(
    void **, USTR_ *, USTR_ *, USTR_ *, USTR_ *, void *, USTR_ *, USTR_ *, USTR_ *, USTR_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_RtlDestroyProcessParameters)(void *);
typedef NTSTATUS_ (WINAPI *pfn_NtCreateUserProcess)(
    HANDLE *, HANDLE *, DWORD, DWORD, const OA_ *, const OA_ *, ULONG, ULONG, const void *, PS_CI_ *, const PS_AL4_ *);

static void arm_guard(void *page)
{
    DWORD oldp = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp));
}

static void unguard_rw(void *page)
{
    DWORD oldp = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READWRITE, &oldp));
}

/* ---- 1. NtCallbackReturn (no-callback path; active callback paths tested in unixtest_pe.c) ---- */
static void test_callback_return(HMODULE nt)
{
    pfn_NtCallbackReturn pNtCB = (pfn_NtCallbackReturn)GetProcAddress(nt, "NtCallbackReturn");
    pfn_NtCallbackReturn pZwCB = (pfn_NtCallbackReturn)GetProcAddress(nt, "ZwCallbackReturn");
    CHECK(pNtCB && pZwCB);
    if (!pNtCB || !pZwCB) return;
    CHECK(pNtCB(NULL, 0, 0) == ST_NO_CALLBACK_ACTIVE);
    CHECK(pNtCB((void *)(ULONG_PTR)0x1000, 64, 0) == ST_NO_CALLBACK_ACTIVE);
    CHECK(pZwCB(NULL, 16, 0) == ST_NO_CALLBACK_ACTIVE);
}

/* ---- 2. NtPowerInformation / CallNtPowerInformation ---- */
static void test_power_information(HMODULE nt)
{
    pfn_NtPowerInformation pNtPI = (pfn_NtPowerInformation)GetProcAddress(nt, "NtPowerInformation");
    pfn_NtPowerInformation pZwPI = (pfn_NtPowerInformation)GetProcAddress(nt, "ZwPowerInformation");
    CHECK(pNtPI && pZwPI);
    if (!pNtPI || !pZwPI) return;

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(pg && ro);
    if (!pg || !ro) return;

    /* Valid calls on all supported levels (including unaligned output pointer) */
    CHECK(pNtPI(11, NULL, 0, pg + 1, 4096) == ST_SUCCESS);
    {
        PROC_POWER_INFO_ p0;
        memcpy(&p0, pg + 1, sizeof p0);
        CHECK(p0.Number == 0 && p0.MaxMhz > 0);
    }
    CHECK(pNtPI(14, NULL, 0, pg + 1, 8) == ST_SUCCESS);
    CHECK(pNtPI(15, NULL, 0, pg + 1, 8) == ST_SUCCESS);
    CHECK(pNtPI(16, NULL, 0, pg + 1, 4) == ST_SUCCESS);
    {
        ULONG st = 0;
        memcpy(&st, pg + 1, sizeof st);
        CHECK(st == 0x80000000u);
    }
    CHECK(pNtPI(4, NULL, 0, pg + 1, 128) == ST_SUCCESS);
    CHECK(pNtPI(5, NULL, 0, pg + 1, 32) == ST_SUCCESS);
    CHECK(pg[1] == 1);

    /* Buffer too small vs NULL output */
    CHECK(pNtPI(11, NULL, 0, pg, 4) == ST_BUFFER_TOO_SMALL);
    CHECK(pNtPI(11, NULL, 0, NULL, 0) == ST_BUFFER_TOO_SMALL);
    CHECK(pNtPI(14, NULL, 0, pg, 4) == ST_BUFFER_TOO_SMALL);
    CHECK(pNtPI(16, NULL, 0, pg, 2) == ST_BUFFER_TOO_SMALL);
    CHECK(pNtPI(4, NULL, 0, pg, 4) == ST_BUFFER_TOO_SMALL);
    CHECK(pNtPI(5, NULL, 0, NULL, 0) == ST_INVALID_PARAMETER);

    /* Bad output pointers: Win11 rejects NULL+nonzero on level 11 with STATUS_INVALID_PARAMETER; unmapped/ro -> STATUS_ACCESS_VIOLATION */
    CHECK(pNtPI(11, NULL, 0, NULL, 4096) == ST_INVALID_PARAMETER);
    CHECK(pNtPI(11, NULL, 0, (void *)(ULONG_PTR)0x1000, 4096) == ST_ACCESS_VIOLATION);
    CHECK(pNtPI(11, NULL, 0, ro, 4096) == ST_ACCESS_VIOLATION);
    CHECK(pNtPI(14, NULL, 0, ro, 8) == ST_ACCESS_VIOLATION);
    CHECK(pNtPI(16, NULL, 0, ro, 4) == ST_ACCESS_VIOLATION);
    CHECK(pNtPI(4, NULL, 0, ro, 128) == ST_ACCESS_VIOLATION);
    CHECK(pNtPI(5, NULL, 0, ro, 32) == ST_ACCESS_VIOLATION);

    /* Bad input pointers (NULL+nonzero, unmapped) -> STATUS_ACCESS_VIOLATION */
    CHECK(pNtPI(16, NULL, 4, pg, 4) == ST_ACCESS_VIOLATION);
    CHECK(pNtPI(16, (void *)(ULONG_PTR)0x1000, 4, pg, 4) == ST_ACCESS_VIOLATION);
    /* Valid input buffer with inl > 0 succeeds */
    CHECK(pNtPI(16, ro, 4, pg, 4) == ST_SUCCESS);

    /* PAGE_GUARD on input buffer -> STATUS_GUARD_PAGE_VIOLATION, guard consumed so 2nd call succeeds */
    arm_guard(pg + 4096);
    CHECK(pNtPI(16, pg + 4096, 8, pg, 4) == ST_GUARD_PAGE_VIOLATION);
    CHECK(pNtPI(16, pg + 4096, 8, pg, 4) == ST_SUCCESS);

    /* PAGE_GUARD on output buffer for every level -> STATUS_GUARD_PAGE_VIOLATION */
    int levels[] = { 11, 14, 15, 16, 4, 5 };
    ULONG lens[] = { 4096, 8, 8, 4, 128, 32 };
    for (size_t i = 0; i < sizeof(levels) / sizeof(levels[0]); i++) {
        arm_guard(pg + 4096);
        CHECK(pZwPI(levels[i], NULL, 0, pg + 4096, lens[i]) == ST_GUARD_PAGE_VIOLATION);
        /* Guard page was consumed; immediate retry succeeds */
        CHECK(pZwPI(levels[i], NULL, 0, pg + 4096, lens[i]) == ST_SUCCESS);
    }

    /* Cross-page straddle into PAGE_GUARD on output */
    arm_guard(pg + 4096);
    CHECK(pNtPI(14, NULL, 0, pg + 4092, 8) == ST_GUARD_PAGE_VIOLATION);
    CHECK(pNtPI(14, NULL, 0, pg + 4092, 8) == ST_SUCCESS);

    VirtualFree(pg, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- 3. NtRaiseException (PAGE_GUARD + unmapped + valid VEH) ---- */
static volatile int veh_caught;
static volatile DWORD veh_code;
static LONG CALLBACK raise_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0000527u) {
        veh_caught++;
        veh_code = ep->ExceptionRecord->ExceptionCode;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_raise_exception(HMODULE nt)
{
    pfn_NtRaiseException pNtRE = (pfn_NtRaiseException)GetProcAddress(nt, "NtRaiseException");
    pfn_NtRaiseException pZwRE = (pfn_NtRaiseException)GetProcAddress(nt, "ZwRaiseException");
    CHECK(pNtRE && pZwRE);
    if (!pNtRE || !pZwRE) return;

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pg != NULL);
    if (!pg) return;

    EXCEPTION_RECORD rec;
    memset(&rec, 0, sizeof rec);
    rec.ExceptionCode = 0xE0000527u;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    RtlCaptureContext(&ctx);

    /* NULL and unmapped -> STATUS_ACCESS_VIOLATION */
    CHECK(pNtRE(NULL, &ctx, TRUE) == ST_ACCESS_VIOLATION);
    CHECK(pNtRE(&rec, NULL, TRUE) == ST_ACCESS_VIOLATION);
    CHECK(pNtRE((EXCEPTION_RECORD *)(ULONG_PTR)0x1000, &ctx, TRUE) == ST_ACCESS_VIOLATION);
    CHECK(pNtRE(&rec, (CONTEXT *)(ULONG_PTR)0x1000, TRUE) == ST_ACCESS_VIOLATION);

    /* PAGE_GUARD on ExceptionRecord -> STATUS_GUARD_PAGE_VIOLATION */
    memcpy(pg + 4096, &rec, sizeof rec);
    arm_guard(pg + 4096);
    CHECK(pNtRE((EXCEPTION_RECORD *)(pg + 4096), &ctx, TRUE) == ST_GUARD_PAGE_VIOLATION);

    /* PAGE_GUARD on ContextRecord -> STATUS_GUARD_PAGE_VIOLATION */
    memcpy(pg + 4096, &ctx, sizeof ctx);
    arm_guard(pg + 4096);
    CHECK(pZwRE(&rec, (CONTEXT *)(pg + 4096), TRUE) == ST_GUARD_PAGE_VIOLATION);

    /* Straddle ExceptionRecord across RW page 0 -> PAGE_GUARD page 1 */
    memcpy(pg + 4096 - 16, &rec, sizeof rec);
    arm_guard(pg + 4096);
    CHECK(pNtRE((EXCEPTION_RECORD *)(pg + 4096 - 16), &ctx, TRUE) == ST_GUARD_PAGE_VIOLATION);

    /* Straddle ContextRecord across RW page 0 -> PAGE_GUARD page 1 */
    memcpy(pg + 4096 - 16, &ctx, sizeof ctx);
    arm_guard(pg + 4096);
    CHECK(pNtRE(&rec, (CONTEXT *)(pg + 4096 - 16), TRUE) == ST_GUARD_PAGE_VIOLATION);

    /* Invalid NumberParameters still returns STATUS_INVALID_PARAMETER */
    rec.NumberParameters = EXCEPTION_MAXIMUM_PARAMETERS + 1;
    CHECK(pNtRE(&rec, &ctx, TRUE) == ST_INVALID_PARAMETER);
    rec.NumberParameters = 0;

    /* Valid first-chance raise caught by VEH and resumed via NtContinue */
    void *vh = AddVectoredExceptionHandler(1, raise_veh);
    CHECK(vh != NULL);
    veh_caught = 0;
    veh_code = 0;
    {
        volatile int resumed = 0;
        RtlCaptureContext(&ctx);
        if (!resumed) {
            resumed = 1;
            pNtRE(&rec, &ctx, TRUE);
        }
    }
    CHECK(veh_caught == 1 && veh_code == 0xE0000527u);
    if (vh) RemoveVectoredExceptionHandler(vh);

    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ---- 4. NtCreateUserProcess (tt_probe_*, PAGE_GUARD, OA inner probes, pseudo-tokens) ---- */
static void test_create_user_process(HMODULE nt)
{
    pfn_RtlCreateProcessParametersEx pCreateParams =
        (pfn_RtlCreateProcessParametersEx)GetProcAddress(nt, "RtlCreateProcessParametersEx");
    pfn_RtlDestroyProcessParameters pDestroyParams =
        (pfn_RtlDestroyProcessParameters)GetProcAddress(nt, "RtlDestroyProcessParameters");
    pfn_NtCreateUserProcess pNtCUP =
        (pfn_NtCreateUserProcess)GetProcAddress(nt, "NtCreateUserProcess");
    CHECK(pCreateParams && pDestroyParams && pNtCUP);
    if (!pCreateParams || !pDestroyParams || !pNtCUP) return;

    WCHAR missing_img[] = L"\\??\\C:\\tt_nonexistent_ac_probes_527.exe";
    USTR_ u_img = { (USHORT)(wcslen(missing_img) * 2), (USHORT)((wcslen(missing_img) + 1) * 2), missing_img };
    void *params = NULL;
    CHECK(pCreateParams(&params, &u_img, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1) == ST_SUCCESS && params);
    if (!params) return;

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(pg && ro);
    if (!pg || !ro) { pDestroyParams(params); return; }

    PS_CI_ ci;
    memset(&ci, 0, sizeof ci);
    ci.Size = sizeof ci;

    PS_AL4_ al;
    memset(&al, 0, sizeof al);
    al.TotalLength = sizeof(SIZE_T) + sizeof(PS_ATTR_);
    al.Attributes[0].Attribute = 0x20005; /* PS_ATTRIBUTE_IMAGE_NAME */
    al.Attributes[0].Size = wcslen(missing_img) * sizeof(WCHAR);
    al.Attributes[0].ValuePtr = missing_img;

    HANDLE hp = NULL, ht = NULL;

    /* 4a. PAGE_GUARD on ProcessHandle, ThreadHandle, CreateInfo -> STATUS_GUARD_PAGE_VIOLATION */
    arm_guard(pg + 4096);
    CHECK(pNtCUP((HANDLE *)(pg + 4096), &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);
    arm_guard(pg + 4096);
    CHECK(pNtCUP(&hp, (HANDLE *)(pg + 4096), PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);
    memcpy(pg + 4096, &ci, sizeof ci);
    arm_guard(pg + 4096);
    CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, (PS_CI_ *)(pg + 4096), &al) == ST_GUARD_PAGE_VIOLATION);

    /* 4b. ProcessObjectAttributes & ThreadObjectAttributes: OA itself, ObjectName, ObjectName->Buffer,
     * SecurityDescriptor, SecurityQualityOfService, RootDirectory pseudo-token */
    {
        OA_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;

        /* OA itself on PAGE_GUARD */
        memcpy(pg + 4096, &oa, sizeof oa);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, (const OA_ *)(pg + 4096), NULL, 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);
        memcpy(pg + 4096, &oa, sizeof oa);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, (const OA_ *)(pg + 4096), 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);

        /* ObjectName unmapped & PAGE_GUARD */
        oa.ObjectName = (USTR_ *)(ULONG_PTR)0x1000;
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_ACCESS_VIOLATION);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, &oa, 0, 0, params, &ci, &al) == ST_ACCESS_VIOLATION);

        USTR_ name_us = { 4, 6, (WCHAR *)L"ab" };
        memcpy(pg + 4096, &name_us, sizeof name_us);
        oa.ObjectName = (USTR_ *)(pg + 4096);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);

        /* ObjectName->Buffer unmapped & PAGE_GUARD */
        name_us.Buffer = (WCHAR *)(ULONG_PTR)0x1000;
        oa.ObjectName = &name_us;
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_ACCESS_VIOLATION);

        memcpy(pg + 4096, L"ab", 6);
        name_us.Buffer = (WCHAR *)(pg + 4096);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, &oa, 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);

        /* ObjectName odd length -> STATUS_OBJECT_NAME_INVALID */
        name_us.Length = 3;
        name_us.Buffer = (WCHAR *)L"ab";
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_OBJECT_NAME_INVALID);
        oa.ObjectName = NULL;

        /* SecurityDescriptor unmapped & PAGE_GUARD */
        oa.SecurityDescriptor = (void *)(ULONG_PTR)0x1000;
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_ACCESS_VIOLATION);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, &oa, 0, 0, params, &ci, &al) == ST_ACCESS_VIOLATION);

        memset(pg + 4096, 0, 32);
        pg[4096] = 1; /* revision 1 */
        pg[4096 + 2] = 0x00; pg[4096 + 3] = 0x80; /* SE_SELF_RELATIVE */
        oa.SecurityDescriptor = pg + 4096;
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, &oa, 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);
        oa.SecurityDescriptor = NULL;

        /* SecurityQualityOfService unmapped & PAGE_GUARD */
        oa.SecurityQualityOfService = (void *)(ULONG_PTR)0x1000;
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_ACCESS_VIOLATION);
        arm_guard(pg + 4096);
        oa.SecurityQualityOfService = pg + 4096;
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_GUARD_PAGE_VIOLATION);
        oa.SecurityQualityOfService = NULL;

        /* RootDirectory pseudo-token -> STATUS_OBJECT_TYPE_MISMATCH */
        oa.RootDirectory = (HANDLE)(LONG_PTR)-4;
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &oa, NULL, 0, 0, params, &ci, &al) == ST_OBJECT_TYPE_MISMATCH);
        oa.RootDirectory = NULL;
    }

    /* 4c. ProcessParameters on PAGE_GUARD + straddling into PAGE_GUARD */
    {
        ULONG pp_len = 0;
        memcpy(&pp_len, (BYTE *)params + 4, 4);
        size_t copy_sz = pp_len > 0 && pp_len < 2048 ? pp_len : 1024;
        memcpy(pg + 4096, params, copy_sz);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, pg + 4096, &ci, &al) == ST_GUARD_PAGE_VIOLATION);

        /* Straddle: first 0x100 bytes on RW page 0, rest on PAGE_GUARD page 1 */
        unguard_rw(pg + 4096);
        memcpy(pg + 4096 - 0x100, params, copy_sz);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, pg + 4096 - 0x100, &ci, &al) == ST_GUARD_PAGE_VIOLATION);
    }

    /* 4d. AttributeList and attribute value pointers on PAGE_GUARD */
    {
        unguard_rw(pg + 4096);
        memcpy(pg + 4096, &al, sizeof al);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, (const PS_AL4_ *)(pg + 4096)) == ST_GUARD_PAGE_VIOLATION);

        /* UP_ATTR_IMAGE_NAME ValuePtr on PAGE_GUARD */
        PS_AL4_ al2 = al;
        unguard_rw(pg + 4096);
        memcpy(pg + 4096, missing_img, sizeof missing_img);
        al2.Attributes[0].ValuePtr = pg + 4096;
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_GUARD_PAGE_VIOLATION);

        /* UP_ATTR_CLIENT_ID ValuePtr and ReturnLength on PAGE_GUARD */
        al2 = al;
        al2.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_);
        al2.Attributes[1].Attribute = 0x10003; /* PS_ATTRIBUTE_CLIENT_ID */
        al2.Attributes[1].Size = sizeof(CID_);
        al2.Attributes[1].ValuePtr = pg + 4096;
        al2.Attributes[1].ReturnLength = NULL;
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_GUARD_PAGE_VIOLATION);

        CID_ cid = { NULL, NULL };
        al2.Attributes[1].ValuePtr = &cid;
        al2.Attributes[1].ReturnLength = (SIZE_T *)(pg + 4096);
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_GUARD_PAGE_VIOLATION);

        /* UP_ATTR_STD_HANDLE_INFO ValuePtr on PAGE_GUARD */
        al2 = al;
        al2.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_);
        al2.Attributes[1].Attribute = 0x2000A; /* PS_ATTRIBUTE_STD_HANDLE_INFO */
        al2.Attributes[1].Size = sizeof(PS_STD_INFO_);
        al2.Attributes[1].ValuePtr = pg + 4096;
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_GUARD_PAGE_VIOLATION);

        /* UP_ATTR_HANDLE_LIST ValuePtr on PAGE_GUARD */
        al2 = al;
        al2.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_);
        al2.Attributes[1].Attribute = 0x2000B; /* PS_ATTRIBUTE_HANDLE_LIST */
        al2.Attributes[1].Size = sizeof(HANDLE);
        al2.Attributes[1].ValuePtr = pg + 4096;
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_GUARD_PAGE_VIOLATION);

        /* UP_ATTR_JOB_LIST ValuePtr on PAGE_GUARD */
        al2 = al;
        al2.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_);
        al2.Attributes[1].Attribute = 0x20013; /* PS_ATTRIBUTE_JOB_LIST */
        al2.Attributes[1].Size = sizeof(HANDLE);
        al2.Attributes[1].ValuePtr = pg + 4096;
        arm_guard(pg + 4096);
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_GUARD_PAGE_VIOLATION);
    }

    /* 4e. UP_ATTR_PARENT_PROCESS pseudo-tokens (-4/-5/-6) & pseudo-thread (-2) -> STATUS_OBJECT_TYPE_MISMATCH,
     * plus PROCESS_CREATE_PROCESS access right enforcement and valid -1 pass-through */
    {
        PS_AL4_ al2 = al;
        al2.TotalLength = sizeof(SIZE_T) + 2 * sizeof(PS_ATTR_);
        al2.Attributes[1].Attribute = 0x60000; /* PS_ATTRIBUTE_PARENT_PROCESS */
        al2.Attributes[1].Size = sizeof(HANDLE);

        LONG_PTR bad_pseudos[] = { -2, -4, -5, -6 };
        for (size_t i = 0; i < sizeof(bad_pseudos) / sizeof(bad_pseudos[0]); i++) {
            al2.Attributes[1].Value = (ULONG_PTR)bad_pseudos[i];
            NTSTATUS_ st = pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2);
            CHECK(st == ST_OBJECT_TYPE_MISMATCH);
        }

        /* Non-process real handle (Event) -> STATUS_OBJECT_TYPE_MISMATCH */
        HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        CHECK(ev != NULL);
        if (ev) {
            al2.Attributes[1].ValuePtr = ev;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_OBJECT_TYPE_MISMATCH);
            CloseHandle(ev);
        }

        /* Invalid handle -> STATUS_INVALID_HANDLE */
        al2.Attributes[1].Value = (ULONG_PTR)0xdeadbeefu;
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_INVALID_HANDLE);

        /* Process handle without PROCESS_CREATE_PROCESS -> STATUS_ACCESS_DENIED */
        HANDLE hq = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        CHECK(hq != NULL);
        if (hq) {
            al2.Attributes[1].ValuePtr = hq;
            CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, NULL, NULL, 0, 0, params, &ci, &al2) == ST_ACCESS_DENIED);
            CloseHandle(hq);
        }

        /* Valid OA (with ObjectName + valid self-relative SD) + parent = (HANDLE)-1 -> passes all probes and reaches image open */
        unguard_rw(pg + 4096);
        memset(pg + 4096, 0, 32);
        pg[4096] = 1; pg[4096 + 3] = 0x80;
        USTR_ ok_name = { 4, 6, (WCHAR *)L"ok" };
        OA_ ok_oa;
        memset(&ok_oa, 0, sizeof ok_oa);
        ok_oa.Length = sizeof ok_oa;
        ok_oa.ObjectName = &ok_name;
        ok_oa.SecurityDescriptor = pg + 4096;
        al2.Attributes[1].Value = (ULONG_PTR)(LONG_PTR)-1;
        ci.State = 0;
        CHECK(pNtCUP(&hp, &ht, PROCESS_ALL_ACCESS, THREAD_ALL_ACCESS, &ok_oa, &ok_oa, 0, 0, params, &ci, &al2) == ST_OBJECT_NAME_NOT_FOUND);
    }

    VirtualFree(pg, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
    pDestroyParams(params);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    if (!nt) { printf("AC_PROBES_527 FAIL\n"); return 1; }

    test_callback_return(nt);
    test_power_information(nt);
    test_raise_exception(nt);
    test_create_user_process(nt);

    if (!fails) printf("AC_PROBES_527 OK\n");
    else printf("AC_PROBES_527 FAIL (%d failures)\n", fails);
    return fails ? 1 : 0;
}
