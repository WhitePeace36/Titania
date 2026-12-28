/*
 * Hunt-13 Wave 11A-1 regression test:
 *   - H13T-1  : Non-LAA i386 host-stack clamping in CreateEnclave, GetCachedSigningLevel,
 *               IsProcessCritical, Wow64SuspendThread, RtlFindMessage (+ ntdll_nls_ext siblings)
 *   - H13T-2  : 9 i386 __stdcall @N arity mismatches (kernelbase, ntdll, kernel32)
 *   - H13T-3  : 13 i386 __stdcall @N arity mismatches (ntmarta.dll)
 *   - H13T-7  : RtlCustomCPToUnicodeN / RtlUnicodeToCustomCPN / RtlUpcaseUnicodeToCustomCPN
 *               unprobed CPTABLEINFO sub-tables, >INT_MAX srclen, fallible buffers
 *   - H13T-8  : RtlUTF8StringToUnicodeString / RtlUnicodeStringToUTF8String .rodata OOB read
 *               on {Length>0, Buffer=NULL} and RtlIsNameInExpression NULL deref
 *   - H13T-15 : RtlTraceDatabaseAdd/Find SEH unwind leak across HashFunction AppCall and
 *               lock-held unprobed guest derefs in RtlTraceDatabaseEnumerate/Validate
 *   - H13T-16 : RtlCanonicalizeDomainName MaximumLength USHORT wrap and
 *               RtlGetFullPathName_UstrEx silent STATUS_SUCCESS on invalid path
 *   - H13T-19 : GetCachedSigningLevel Thumbprint==NULL size query returning ERROR_NOACCESS
 *   - H13T-26 : AlpcRegisterCompletionList port re-registration leaking old buffer entry
 *   - H13T-27 : Thread exit leaking active PackageVirtualizationContext stack entries/refs
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    char  *Buffer;
} STRING_;

typedef struct {
    USHORT  CodePage;
    USHORT  MaximumCharacterSize;
    USHORT  DefaultChar;
    USHORT  UniDefaultChar;
    USHORT  TransDefaultChar;
    USHORT  TransUniDefaultChar;
    USHORT  DBCSCodePage;
    BYTE    LeadByte[12];
    USHORT *MultiByteTable;
    void   *WideCharTable;
    USHORT *DBCSRanges;
    USHORT *DBCSOffsets;
} CPTABLEINFO_;

typedef struct RTL_TRACE_BLOCK_T {
    ULONG Magic;
    ULONG Count;
    ULONG Size;
    ULONG UserCount;
    ULONG UserSize;
    void *UserContext;
    struct RTL_TRACE_BLOCK_T *Next;
    void **Trace;
} RTL_TRACE_BLOCK_T;

typedef struct {
    void *Database;
    ULONG Index;
    RTL_TRACE_BLOCK_T *Block;
} RTL_TRACE_ENUMERATE_T;

typedef struct {
    USHORT Length;
    USHORT Flags;
    BYTE   Text[1];
} MESSAGE_RESOURCE_ENTRY_T;

/* ---- VEH helper for catching unexpected AVs / intentional SEH unwinds ---- */
static volatile int g_veh_armed = 0;
static volatile DWORD g_veh_expected_code = 0;
static volatile DWORD g_veh_caught_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (g_veh_expected_code == 0 || code == g_veh_expected_code || code == EXCEPTION_ACCESS_VIOLATION) {
            g_veh_caught_code = code;
            g_veh_armed = 0;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define TRY_SAFE(code_expect) \
    (g_veh_caught_code = 0, g_veh_expected_code = (code_expect), \
     (setjmp(g_veh_jmp) == 0 ? ((g_veh_armed = 1), 1) : 0))
#define END_SAFE() do { g_veh_armed = 0; } while (0)

#if defined(__i386__)
__attribute__((noinline))
static int measure_stdcall_pop(void *fn, const uint32_t args[9])
{
    int popped = -1;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        "pushl 32(%2)\n\t"
        "pushl 28(%2)\n\t"
        "pushl 24(%2)\n\t"
        "pushl 20(%2)\n\t"
        "pushl 16(%2)\n\t"
        "pushl 12(%2)\n\t"
        "pushl 8(%2)\n\t"
        "pushl 4(%2)\n\t"
        "pushl 0(%2)\n\t"
        "call *%1\n\t"
        "movl %%esp, %0\n\t"
        "movl %%esi, %%esp\n\t"
        "subl %%esi, %0\n\t"
        "addl $36, %0\n\t"
        : "=&a"(popped)
        : "r"(fn), "r"(args)
        : "ecx", "edx", "esi", "cc", "memory"
    );
    return popped;
}

static void check_pop(HMODULE mod, const char *dll, const char *name, int expect, const uint32_t args[9])
{
    void *fn = (void *)GetProcAddress(mod, name);
    CHECK(fn != NULL, "%s!%s missing", dll, name);
    if (!fn) return;
    int got = -1;
    if (TRY_SAFE(0)) {
        got = measure_stdcall_pop(fn, args);
        END_SAFE();
    } else {
        CHECK(0, "%s!%s raised 0x%08lx during i386 pop probe", dll, name, (unsigned long)g_veh_caught_code);
        return;
    }
    CHECK(got == expect, "%s!%s popped %d bytes, expected %d", dll, name, got, expect);
}
#endif

/* ============================================================================
 * 1. H13T-2 (9) & H13T-3 (13): 22 i386 __stdcall @N arity checks + x64 sanity
 * ============================================================================ */
static void test_h13t2_h13t3_stdcall_arity(void)
{
    HMODULE kb  = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    HMODULE mar = LoadLibraryA("ntmarta.dll");
    CHECK(kb && k32 && nt && mar, "loaded kernelbase/kernel32/ntdll/ntmarta");
    if (!kb || !k32 || !nt || !mar) return;

#if defined(__i386__)
    uint32_t z[9] = {0};
    ULONG sz1 = 0, sz2 = 0, spd1 = 0, spd2 = 0, rd = 0;
    USHORT lang = 0;
    uint64_t ticket = 0x123456789ABCDEF0ULL;
    void *ctx = NULL;

    /* H13T-2 (9) */
    check_pop(kb,  "kernelbase", "DelayLoadFailureHookLookup", 12, z);
    check_pop(kb,  "kernelbase", "CheckGroupPolicyEnabled", 8, z);
    {
        uint32_t a[9] = { 0, 0, (uint32_t)(uintptr_t)&sz1, (uint32_t)(uintptr_t)&sz2, 0, 0, 0, 0, 0 };
        check_pop(kb, "kernelbase", "GetMemoryNumaPerformanceInformation", 12, a);
    }
    check_pop(nt,  "ntdll", "RtlConvertHostPerfCounterToPerfCounter", 20, z);
    {
        uint32_t a[9] = { (uint32_t)(uintptr_t)&lang, 0, 0, 0, 0, 0, 0, 0, 0 };
        check_pop(nt, "ntdll", "RtlpGetSystemDefaultUILanguage", 8, a);
    }
    {
        uint32_t a[9] = { (uint32_t)(uintptr_t)&spd1, (uint32_t)(uintptr_t)&spd2, 0, 0, 0, 0, 0, 0, 0 };
        check_pop(nt, "ntdll", "EtwpGetCpuSpeed", 4, a);
    }
    {
        uint32_t a[9] = { (uint32_t)(uintptr_t)&ticket, (uint32_t)(uintptr_t)&ticket, 0, 0, 0, 0, 0, 0, 0 };
        check_pop(nt, "ntdll", "TpWorkOnBehalfSetTicket", 8, a);
    }
    {
        uint32_t a[9] = { 0, 0, 0, (uint32_t)(uintptr_t)&rd, 0, (uint32_t)(uintptr_t)&ctx, 0, 0, 0 };
        check_pop(k32, "kernel32", "BackupReadEx", 24, a);
        check_pop(k32, "kernel32", "BackupWriteEx", 24, a);
    }

    /* H13T-3 (13) */
    check_pop(mar, "ntmarta", "AccRewriteSetNamedRights", 20, z);
    check_pop(mar, "ntmarta", "AccConvertAccessMaskToActrlAccess", 16, z);
    check_pop(mar, "ntmarta", "AccConvertAccessToSD", 36, z);
    check_pop(mar, "ntmarta", "AccConvertAclToAccess", 12, z);
    check_pop(mar, "ntmarta", "AccGetAccessForTrustee", 24, z);
    check_pop(mar, "ntmarta", "AccGetExplicitEntries", 24, z);
    check_pop(mar, "ntmarta", "AccLookupAccountName", 20, z);
    check_pop(mar, "ntmarta", "AccLookupAccountSid", 16, z);
    check_pop(mar, "ntmarta", "AccSetEntriesInAList", 32, z);
    check_pop(mar, "ntmarta", "AccProvGetOperationResults", 12, z);
    check_pop(mar, "ntmarta", "AccProvGetAccessInfoPerObjectType", 32, z);
    check_pop(mar, "ntmarta", "AccProvHandleGetAccessInfoPerObjectType", 32, z);
    check_pop(mar, "ntmarta", "EventGuidToName", 12, z);
#endif

    /* Functional checks on both x64 & i386 using corrected Win11 signatures */
    {
        typedef NTSTATUS_ (WINAPI *etw_cpu_t)(ULONG *);
        etw_cpu_t pCpu = (etw_cpu_t)(void *)GetProcAddress(nt, "EtwpGetCpuSpeed");
        ULONG mhz = 0;
        CHECK(pCpu != NULL, "EtwpGetCpuSpeed resolved");
        if (pCpu) {
            NTSTATUS_ st = pCpu(&mhz);
            CHECK(st == 0 && mhz > 0, "EtwpGetCpuSpeed(1-arg) st=0x%lx mhz=%lu", (unsigned long)st, (unsigned long)mhz);
        }
    }
    {
        typedef NTSTATUS_ (WINAPI *sys_ui_t)(USHORT *, BOOLEAN);
        sys_ui_t pSysUi = (sys_ui_t)(void *)GetProcAddress(nt, "RtlpGetSystemDefaultUILanguage");
        USHORT lang = 0;
        if (pSysUi) {
            NTSTATUS_ st = pSysUi(&lang, TRUE);
            CHECK(st == 0 && lang != 0, "RtlpGetSystemDefaultUILanguage(2-arg) st=0x%lx lang=0x%x", (unsigned long)st, lang);
        }
    }
    {
        typedef BOOL (WINAPI *numa_perf_t)(ULONG, void *, ULONG *);
        numa_perf_t pNuma = (numa_perf_t)(void *)GetProcAddress(kb, "GetMemoryNumaPerformanceInformation");
        if (pNuma) {
            BYTE buf[64];
            ULONG sz = 0;
            SetLastError(0);
            CHECK(!pNuma(0, NULL, &sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == 32,
                  "GetMemoryNumaPerformanceInformation query sz=%lu err=%lu", (unsigned long)sz, (unsigned long)GetLastError());
            CHECK(pNuma(0, buf, &sz) && sz == 32, "GetMemoryNumaPerformanceInformation fill ok");
        }
    }
    {
        typedef NTSTATUS_ (WINAPI *tp_set_t)(void *, const uint64_t *);
        tp_set_t pTpSet = (tp_set_t)(void *)GetProcAddress(nt, "TpWorkOnBehalfSetTicket");
        if (pTpSet) {
            uint64_t t = 0x1122334455667788ULL;
            CHECK(pTpSet(NULL, &t) == 0, "TpWorkOnBehalfSetTicket(2-arg) ok");
        }
    }
    FreeLibrary(mar);
}

/* ============================================================================
 * 2. H13T-1 & H13T-19: Host-stack clamping + GetCachedSigningLevel NULL query
 * ============================================================================ */
static DWORD WINAPI suspend_target_thread(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    WaitForSingleObject(ev, 5000);
    return 0;
}

static void build_minimal_msg_pe(BYTE *pe, DWORD msg_id, const WCHAR *msg_text)
{
    /* Minimal in-memory PE with .rsrc directory at RVA 0x400 containing RT_MESSAGETABLE (11), id 1, lang 0x0409 */
    memset(pe, 0, 0x1000);
    pe[0] = 'M'; pe[1] = 'Z';
    *(DWORD *)(pe + 60) = 0x80;
    pe[0x80] = 'P'; pe[0x81] = 'E';
#if defined(__x86_64__)
    *(WORD *)(pe + 0x80 + 4)  = 0x8664; /* Machine */
    *(WORD *)(pe + 0x80 + 20) = 0xF0;   /* SizeOfOptionalHeader */
    *(WORD *)(pe + 0x80 + 24) = 0x020B; /* PE32+ */
    *(DWORD *)(pe + 0x80 + 24 + 56) = 0x1000; /* SizeOfImage */
    size_t dd = 0x80 + 24 + 112;
#else
    *(WORD *)(pe + 0x80 + 4)  = 0x014C; /* Machine */
    *(WORD *)(pe + 0x80 + 20) = 0xE0;   /* SizeOfOptionalHeader */
    *(WORD *)(pe + 0x80 + 24) = 0x010B; /* PE32 */
    *(DWORD *)(pe + 0x80 + 24 + 56) = 0x1000; /* SizeOfImage */
    size_t dd = 0x80 + 24 + 96;
#endif
    *(WORD *)(pe + 0x80 + 6) = 0; /* NumberOfSections */
    *(DWORD *)(pe + dd - 4) = 16; /* NumberOfRvaAndSizes */
    *(DWORD *)(pe + dd + 2 * 8) = 0x400;     /* Resource dir RVA */
    *(DWORD *)(pe + dd + 2 * 8 + 4) = 0x400; /* Resource dir Size */

    /* Level 1 (offset 0x00 from 0x400): Type 11 -> subdir at 0x20 */
    BYTE *r = pe + 0x400;
    *(WORD *)(r + 0x00 + 14) = 1; /* NumberOfIdEntries */
    *(DWORD *)(r + 0x10) = 11;    /* RT_MESSAGETABLE */
    *(DWORD *)(r + 0x14) = 0x80000000u | 0x20u;

    /* Level 2 (offset 0x20): Name 1 -> subdir at 0x40 */
    *(WORD *)(r + 0x20 + 14) = 1;
    *(DWORD *)(r + 0x30) = 1;
    *(DWORD *)(r + 0x34) = 0x80000000u | 0x40u;

    /* Level 3 (offset 0x40): Lang 0x0409 -> data entry at 0x60 */
    *(WORD *)(r + 0x40 + 14) = 1;
    *(DWORD *)(r + 0x50) = 0x0409;
    *(DWORD *)(r + 0x54) = 0x60u;

    /* IMAGE_RESOURCE_DATA_ENTRY at 0x60 -> data at RVA 0x500 */
    size_t chars = wcslen(msg_text) + 1;
    USHORT entry_len = (USHORT)((4 + chars * 2 + 3) & ~3u);
    DWORD tbl_size = 4 + 12 + entry_len;
    *(DWORD *)(r + 0x60) = 0x500;
    *(DWORD *)(r + 0x64) = tbl_size;

    /* MESSAGE_RESOURCE_DATA at RVA 0x500 */
    BYTE *m = pe + 0x500;
    *(DWORD *)(m + 0)  = 1;      /* NumberOfBlocks */
    *(DWORD *)(m + 4)  = msg_id; /* LowId */
    *(DWORD *)(m + 8)  = msg_id; /* HighId */
    *(DWORD *)(m + 12) = 16;     /* OffsetToEntries */
    *(USHORT *)(m + 16) = entry_len;
    *(USHORT *)(m + 18) = 1;     /* MESSAGE_RESOURCE_UNICODE */
    memcpy(m + 20, msg_text, chars * 2);
}

static void test_h13t1_and_h13t19_host_stack_and_signing(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(kb && nt, "handles for H13T-1/H13T-19");
    if (!kb || !nt) return;

    /* H13T-19: GetCachedSigningLevel with Thumbprint == NULL and *ThumbprintSize != 0 */
    typedef BOOL (WINAPI *gcsl_t)(HANDLE, ULONG *, ULONG *, BYTE *, ULONG *, ULONG *);
    gcsl_t pGCSL = (gcsl_t)(void *)GetProcAddress(kb, "GetCachedSigningLevel");
    CHECK(pGCSL != NULL, "GetCachedSigningLevel resolved");
    if (pGCSL) {
        WCHAR self_path[MAX_PATH];
        GetModuleFileNameW(NULL, self_path, MAX_PATH);
        HANDLE hf = CreateFileW(self_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open self for GetCachedSigningLevel");
        if (hf != INVALID_HANDLE_VALUE) {
            ULONG flags = 0, sl = 0, tsz = 64, alg = 0;
            SetLastError(0);
            BOOL ok = pGCSL(hf, &flags, &sl, NULL, &tsz, &alg);
            DWORD err = GetLastError();
            CHECK(!ok && err != ERROR_NOACCESS,
                  "H13T-19 GetCachedSigningLevel(Thumbprint=NULL, *tsz=64) got ok=%d err=%lu (must not be ERROR_NOACCESS=998)",
                  ok, (unsigned long)err);

            /* Bad non-NULL Thumbprint with nonzero tsz must still return ERROR_NOACCESS */
            tsz = 64;
            SetLastError(0);
            ok = pGCSL(hf, &flags, &sl, (BYTE *)(uintptr_t)0x1234, &tsz, &alg);
            err = GetLastError();
            CHECK(!ok && err == ERROR_NOACCESS,
                  "GetCachedSigningLevel(bad Thumbprint) got ok=%d err=%lu (want ERROR_NOACCESS)",
                  ok, (unsigned long)err);

            /* Non-NULL Thumbprint with NULL ThumbprintSize -> ERROR_INVALID_PARAMETER */
            BYTE tbuf[64];
            SetLastError(0);
            ok = pGCSL(hf, &flags, &sl, tbuf, NULL, &alg);
            err = GetLastError();
            CHECK(!ok && err == ERROR_INVALID_PARAMETER,
                  "GetCachedSigningLevel(Thumbprint, NULL size) err=%lu", (unsigned long)err);
            CloseHandle(hf);
        }
    }

    /* H13T-1: CreateEnclave, IsProcessCritical, Wow64SuspendThread, RtlFindMessage */
    {
        typedef void *(WINAPI *ce_t)(HANDLE, void *, SIZE_T, SIZE_T, DWORD, const void *, DWORD, DWORD *);
        ce_t pCE = (ce_t)(void *)GetProcAddress(kb, "CreateEnclave");
        if (pCE) {
            BYTE info[64] = {0};
            DWORD eerr = 0xDEAD;
            SetLastError(0);
            void *r = pCE(GetCurrentProcess(), NULL, 0x10000, 0x10000, 0x10u, info, sizeof(info), &eerr);
            DWORD err = GetLastError();
            CHECK(r == NULL && err == ERROR_NOT_SUPPORTED,
                  "H13T-1 CreateEnclave err=%lu (want ERROR_NOT_SUPPORTED, not ERROR_NOACCESS)", (unsigned long)err);
        }
    }
    {
        typedef BOOL (WINAPI *ipc_t)(HANDLE, BOOL *);
        ipc_t pIPC = (ipc_t)(void *)GetProcAddress(kb, "IsProcessCritical");
        if (pIPC) {
            BOOL crit = TRUE;
            SetLastError(0);
            BOOL ok = pIPC(GetCurrentProcess(), &crit);
            CHECK(ok && crit == FALSE, "H13T-1 IsProcessCritical ok=%d crit=%d err=%lu",
                  ok, crit, (unsigned long)GetLastError());
        }
    }
    {
        typedef DWORD (WINAPI *w64st_t)(HANDLE);
        w64st_t pW64ST = (w64st_t)(void *)GetProcAddress(kb, "Wow64SuspendThread");
        if (pW64ST) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE th = CreateThread(NULL, 0, suspend_target_thread, ev, 0, NULL);
            CHECK(ev && th, "spawn thread for Wow64SuspendThread");
            if (ev && th) {
                SetLastError(0);
                DWORD prev = pW64ST(th);
                CHECK(prev == 0, "H13T-1 Wow64SuspendThread prev=%lu err=%lu",
                      (unsigned long)prev, (unsigned long)GetLastError());
                ResumeThread(th);
                SetEvent(ev);
                WaitForSingleObject(th, 3000);
                CloseHandle(th);
            }
            if (ev) CloseHandle(ev);
        }
    }
    {
        typedef NTSTATUS_ (WINAPI *rfm_t)(HMODULE, ULONG, ULONG, ULONG, const MESSAGE_RESOURCE_ENTRY_T **);
        rfm_t pRFM = (rfm_t)(void *)GetProcAddress(nt, "RtlFindMessage");
        if (pRFM) {
            BYTE *pe = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(pe != NULL, "alloc synthetic PE for RtlFindMessage");
            if (pe) {
                build_minimal_msg_pe(pe, 42, L"Hello1440");
                const MESSAGE_RESOURCE_ENTRY_T *ent = NULL;
                NTSTATUS_ st = pRFM((HMODULE)pe, 11, 0x0409, 42, &ent);
                CHECK(st == 0 && ent != NULL && (ent->Flags & 1) && wcscmp((const WCHAR *)ent->Text, L"Hello1440") == 0,
                      "H13T-1 RtlFindMessage on synthetic PE st=0x%lx ent=%p", (unsigned long)st, (const void *)ent);
                VirtualFree(pe, 0, MEM_RELEASE);
            }
        }
    }
}

/* ============================================================================
 * 3. H13T-7: CPTABLEINFO sub-table probes, >INT_MAX srclen, fallible buffers
 * ============================================================================ */
typedef struct {
    volatile LONG stop;
    char mb[64];
    WCHAR wc[32];
} nls_race_ctx_t;

static DWORD WINAPI nls_race_writer(LPVOID p)
{
    nls_race_ctx_t *c = (nls_race_ctx_t *)p;
    static const char mb_u8[48] = {
        '\xE3','\x81','\x82','\xE3','\x81','\x82','\xE3','\x81','\x82','\xE3','\x81','\x82',
        '\xE3','\x81','\x82','\xE3','\x81','\x82','\xE3','\x81','\x82','\xE3','\x81','\x82',
        '\xE3','\x81','\x82','\xE3','\x81','\x82','\xE3','\x81','\x82','\xE3','\x81','\x82',
        '\xE3','\x81','\x82','\xE3','\x81','\x82','\xE3','\x81','\x82','\xE3','\x81','\x82'
    };
    int toggle = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        toggle ^= 1;
        if (toggle) {
            memcpy(c->mb, mb_u8, 48);
            for (int i = 0; i < 24; i++) c->wc[i] = 0x3042;
        } else {
            memset(c->mb, 'Z', 48);
            for (int i = 0; i < 24; i++) c->wc[i] = L'Z';
        }
    }
    return 0;
}

static void test_h13t7_cptable_and_srclen(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *cp2u_t)(CPTABLEINFO_ *, WCHAR *, DWORD, DWORD *, const char *, DWORD);
    typedef NTSTATUS_ (WINAPI *u2cp_t)(CPTABLEINFO_ *, char *, DWORD, DWORD *, const WCHAR *, DWORD);
    typedef NTSTATUS_ (WINAPI *mb2usz_t)(DWORD *, const char *, ULONG);

    cp2u_t pCP2U = (cp2u_t)(void *)GetProcAddress(nt, "RtlCustomCPToUnicodeN");
    u2cp_t pU2CP = (u2cp_t)(void *)GetProcAddress(nt, "RtlUnicodeToCustomCPN");
    u2cp_t pUpU2CP = (u2cp_t)(void *)GetProcAddress(nt, "RtlUpcaseUnicodeToCustomCPN");
    mb2usz_t pMB2USz = (mb2usz_t)(void *)GetProcAddress(nt, "RtlMultiByteToUnicodeSize");
    CHECK(pCP2U && pU2CP && pUpU2CP && pMB2USz, "resolve H13T-7 functions");
    if (!pCP2U || !pU2CP || !pUpU2CP || !pMB2USz) return;

    void *noacc = VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!noacc) return;

    /* 1) MultiByteTable -> PAGE_NOACCESS */
    CPTABLEINFO_ ci;
    memset(&ci, 0, sizeof(ci));
    ci.CodePage = 1252;
    ci.MaximumCharacterSize = 1;
    ci.MultiByteTable = (USHORT *)noacc;
    WCHAR outw[16] = {0};
    DWORD reslen = 0;
    NTSTATUS_ st = 0;
    if (TRY_SAFE(EXCEPTION_ACCESS_VIOLATION)) {
        st = pCP2U(&ci, outw, sizeof(outw), &reslen, "abc", 3);
        END_SAFE();
        CHECK(st == (NTSTATUS_)0xC0000005, "H13T-7 bad MultiByteTable st=0x%lx (want 0xC0000005)", (unsigned long)st);
    } else {
        CHECK(0, "H13T-7 bad MultiByteTable CRASHED with AV 0x%08lx", (unsigned long)g_veh_caught_code);
    }

    /* 2) WideCharTable -> PAGE_NOACCESS (both normal and upcase) */
    memset(&ci, 0, sizeof(ci));
    ci.CodePage = 1252;
    ci.MaximumCharacterSize = 1;
    ci.WideCharTable = noacc;
    char outa[16] = {0};
    if (TRY_SAFE(EXCEPTION_ACCESS_VIOLATION)) {
        st = pU2CP(&ci, outa, sizeof(outa), &reslen, L"abc", 6);
        END_SAFE();
        CHECK(st == (NTSTATUS_)0xC0000005, "H13T-7 bad WideCharTable st=0x%lx (want 0xC0000005)", (unsigned long)st);
    } else {
        CHECK(0, "H13T-7 bad WideCharTable CRASHED with AV 0x%08lx", (unsigned long)g_veh_caught_code);
    }
    if (TRY_SAFE(EXCEPTION_ACCESS_VIOLATION)) {
        st = pUpU2CP(&ci, outa, sizeof(outa), &reslen, L"abc", 6);
        END_SAFE();
        CHECK(st == (NTSTATUS_)0xC0000005, "H13T-7 bad WideCharTable (upcase) st=0x%lx (want 0xC0000005)", (unsigned long)st);
    } else {
        CHECK(0, "H13T-7 bad WideCharTable (upcase) CRASHED with AV 0x%08lx", (unsigned long)g_veh_caught_code);
    }

    /* 3) DBCSOffsets sub-table pointing into trailing PAGE_NOACCESS guard page */
    BYTE *guard_pair = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
    BYTE *guard_rw = guard_pair ? (BYTE *)VirtualAlloc(guard_pair, 0x1000, MEM_COMMIT, PAGE_READWRITE) : NULL;
    CHECK(guard_rw == guard_pair && guard_rw != NULL, "alloc DBCS guard pair");
    if (guard_rw) {
        USHORT mb[256];
        for (int i = 0; i < 256; i++) mb[i] = (USHORT)i;
        USHORT *dbcs_off = (USHORT *)(guard_rw + 0xE00); /* 256 USHORTs right before page boundary 0x1000 */
        memset(dbcs_off, 0, 512);
        dbcs_off[0x82] = 0x0200; /* points at guard_rw + 0x1200 (uncommitted/noaccess!) */
        memset(&ci, 0, sizeof(ci));
        ci.CodePage = 932;
        ci.MaximumCharacterSize = 2;
        ci.DBCSCodePage = 1;
        ci.MultiByteTable = mb;
        ci.DBCSOffsets = dbcs_off;
        const char lead_pair[2] = { (char)0x82, (char)0x40 };
        if (TRY_SAFE(EXCEPTION_ACCESS_VIOLATION)) {
            st = pCP2U(&ci, outw, sizeof(outw), &reslen, lead_pair, 2);
            END_SAFE();
            CHECK(st == (NTSTATUS_)0xC0000005, "H13T-7 bad DBCSOffsets[off+ch] st=0x%lx", (unsigned long)st);
        } else {
            CHECK(0, "H13T-7 bad DBCSOffsets[off+ch] CRASHED with AV");
        }
        VirtualFree(guard_pair, 0, MEM_RELEASE);
    }

    /* 4) srclen = 0x80000000u must fail cleanly without negative-int NUL scan */
    {
        const char small_src[4] = "abc";
        st = pMB2USz(&reslen, small_src, 0x80000000u);
        CHECK(st == (NTSTATUS_)0xC0000005 || st == (NTSTATUS_)0xC000000D,
              "H13T-7 RtlMultiByteToUnicodeSize(0x80000000) st=0x%lx", (unsigned long)st);
    }

    /* 5) Valid UTF-8 partial truncation via RtlCustomCPToUnicodeN (exercises fallible temp buffer) */
    {
        memset(&ci, 0, sizeof(ci));
        ci.CodePage = 65001;
        ci.MaximumCharacterSize = 4;
        WCHAR partial[2] = {0};
        reslen = 0;
        st = pCP2U(&ci, partial, sizeof(partial), &reslen, "ABCDEF", 6);
        CHECK(st == 0 && reslen == 4 && partial[0] == 'A' && partial[1] == 'B',
              "H13T-7 UTF-8 partial st=0x%lx res=%lu", (unsigned long)st, (unsigned long)reslen);
    }

    /* 6) R1 #2: Concurrent src mutation during partial UTF-8 conversion must never copy uninit bytes or OOB-trim */
    {
        nls_race_ctx_t rctx;
        memset(&rctx, 0, sizeof(rctx));
        memset(rctx.mb, 'A', sizeof(rctx.mb));
        for (int i = 0; i < 32; i++) rctx.wc[i] = L'A';
        HANDLE wt = CreateThread(NULL, 0, nls_race_writer, &rctx, 0, NULL);
        CHECK(wt != NULL, "R1 #2 spawn nls_race_writer");
        if (wt) {
            memset(&ci, 0, sizeof(ci));
            ci.CodePage = 65001;
            ci.MaximumCharacterSize = 4;
            int bad = 0;
            for (int iter = 0; iter < 500; iter++) {
                WCHAR wout[8];
                DWORD wres = 0xDEAD;
                st = pCP2U(&ci, wout, sizeof(wout), &wres, rctx.mb, 48);
                if (st != 0 || wres > sizeof(wout) || (wres & 1u)) { bad++; break; }

                char mout[10];
                DWORD mres = 0xDEAD;
                st = pU2CP(&ci, mout, sizeof(mout), &mres, rctx.wc, 24 * sizeof(WCHAR));
                if (st != 0 || mres > sizeof(mout)) { bad++; break; }
            }
            InterlockedExchange(&rctx.stop, 1);
            WaitForSingleObject(wt, 3000);
            CloseHandle(wt);
            CHECK(bad == 0, "R1 #2 concurrent src mutation during partial UTF-8 conversion bad=%d", bad);
        }
    }

    VirtualFree(noacc, 0, MEM_RELEASE);
}

/* ============================================================================
 * 4. H13T-8: RtlUTF8StringToUnicodeString / RtlUnicodeStringToUTF8String &
 *            RtlIsNameInExpression NULL-buffer guards
 * ============================================================================ */
static void test_h13t8_utf8_rodata_and_wildcards(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *u8_to_u16_t)(UNICODE_STRING_ *, const STRING_ *, BOOLEAN);
    typedef NTSTATUS_ (WINAPI *u16_to_u8_t)(STRING_ *, const UNICODE_STRING_ *, BOOLEAN);
    typedef void      (WINAPI *free_u8_t)(STRING_ *);
    typedef void      (WINAPI *free_u16_t)(UNICODE_STRING_ *);
    typedef BOOLEAN   (WINAPI *wild_t)(const UNICODE_STRING_ *, const UNICODE_STRING_ *, BOOLEAN, const WCHAR *);

    u8_to_u16_t pU8to16 = (u8_to_u16_t)(void *)GetProcAddress(nt, "RtlUTF8StringToUnicodeString");
    u16_to_u8_t pU16to8 = (u16_to_u8_t)(void *)GetProcAddress(nt, "RtlUnicodeStringToUTF8String");
    free_u8_t   pFreeU8 = (free_u8_t)(void *)GetProcAddress(nt, "RtlFreeUTF8String");
    free_u16_t  pFreeU16 = (free_u16_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    wild_t      pWild = (wild_t)(void *)GetProcAddress(nt, "RtlIsNameInExpression");
    CHECK(pU8to16 && pU16to8 && pFreeU8 && pFreeU16 && pWild, "resolve H13T-8 functions");
    if (!pU8to16 || !pU16to8 || !pFreeU8 || !pFreeU16 || !pWild) return;

    /* 1) {Length=16, Buffer=NULL} must fail cleanly, NOT read .rodata! */
    STRING_ bad_u8 = { 16, 16, NULL };
    UNICODE_STRING_ dst_u16 = { 0, 0, NULL };
    NTSTATUS_ st = pU8to16(&dst_u16, &bad_u8, TRUE);
    CHECK(st < 0 && dst_u16.Buffer == NULL,
          "H13T-8 RtlUTF8StringToUnicodeString(len=16, buf=NULL) st=0x%lx buf=%p",
          (unsigned long)st, (void *)dst_u16.Buffer);
    if (dst_u16.Buffer) pFreeU16(&dst_u16);

    UNICODE_STRING_ bad_u16 = { 16, 16, NULL };
    STRING_ dst_u8 = { 0, 0, NULL };
    st = pU16to8(&dst_u8, &bad_u16, TRUE);
    CHECK(st < 0 && dst_u8.Buffer == NULL,
          "H13T-8 RtlUnicodeStringToUTF8String(len=16, buf=NULL) st=0x%lx buf=%p",
          (unsigned long)st, (void *)dst_u8.Buffer);
    if (dst_u8.Buffer) pFreeU8(&dst_u8);

    /* 2) Empty {Length=0, Buffer=NULL} must still succeed */
    STRING_ emp_u8 = { 0, 0, NULL };
    memset(&dst_u16, 0, sizeof(dst_u16));
    st = pU8to16(&dst_u16, &emp_u8, TRUE);
    CHECK(st == 0 && dst_u16.Length == 0 && dst_u16.Buffer != NULL,
          "H13T-8 empty UTF8->U16 st=0x%lx len=%u", (unsigned long)st, dst_u16.Length);
    if (dst_u16.Buffer) pFreeU16(&dst_u16);

    UNICODE_STRING_ emp_u16 = { 0, 0, NULL };
    memset(&dst_u8, 0, sizeof(dst_u8));
    st = pU16to8(&dst_u8, &emp_u16, TRUE);
    CHECK(st == 0 && dst_u8.Length == 0 && dst_u8.Buffer != NULL,
          "H13T-8 empty U16->UTF8 st=0x%lx len=%u", (unsigned long)st, dst_u8.Length);
    if (dst_u8.Buffer) pFreeU8(&dst_u8);

    /* 3) Valid round-trip (also exercises GuestScratch on i386!) */
    STRING_ hi_u8 = { 5, 6, (char *)"Hello" };
    memset(&dst_u16, 0, sizeof(dst_u16));
    st = pU8to16(&dst_u16, &hi_u8, TRUE);
    CHECK(st == 0 && dst_u16.Length == 10 && dst_u16.Buffer && wcscmp(dst_u16.Buffer, L"Hello") == 0,
          "H13T-8 valid UTF8->U16 st=0x%lx", (unsigned long)st);
    if (dst_u16.Buffer) {
        memset(&dst_u8, 0, sizeof(dst_u8));
        st = pU16to8(&dst_u8, &dst_u16, TRUE);
        CHECK(st == 0 && dst_u8.Length == 5 && dst_u8.Buffer && strcmp(dst_u8.Buffer, "Hello") == 0,
              "H13T-8 valid U16->UTF8 st=0x%lx", (unsigned long)st);
        if (dst_u8.Buffer) pFreeU8(&dst_u8);
        pFreeU16(&dst_u16);
    }

    /* 4) RtlIsNameInExpression with {Length=16, Buffer=NULL} must NOT NULL-deref */
    UNICODE_STRING_ ok_name = { 6, 8, (WCHAR *)L"foo" };
    if (TRY_SAFE(EXCEPTION_ACCESS_VIOLATION)) {
        BOOLEAN r1 = pWild(&bad_u16, &ok_name, FALSE, NULL);
        BOOLEAN r2 = pWild(&ok_name, &bad_u16, FALSE, NULL);
        END_SAFE();
        CHECK(r1 == FALSE && r2 == FALSE, "H13T-8 RtlIsNameInExpression NULL buffer r1=%d r2=%d", r1, r2);
    } else {
        CHECK(0, "H13T-8 RtlIsNameInExpression CRASHED on NULL Buffer");
    }
}

/* ============================================================================
 * 5. H13T-16: RtlCanonicalizeDomainName USHORT wrap & RtlGetFullPathName_UstrEx
 * ============================================================================ */
static void test_h13t16_canon_domain_and_fullpath(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *cdn_t)(UNICODE_STRING_ *, const UNICODE_STRING_ *, ULONG);
    typedef NTSTATUS_ (WINAPI *gfp_t)(const UNICODE_STRING_ *, UNICODE_STRING_ *, UNICODE_STRING_ *,
                                      UNICODE_STRING_ **, SIZE_T *, BOOLEAN *, ULONG *, SIZE_T *);
    cdn_t pCDN = (cdn_t)(void *)GetProcAddress(nt, "RtlCanonicalizeDomainName");
    gfp_t pGFP = (gfp_t)(void *)GetProcAddress(nt, "RtlGetFullPathName_UstrEx");
    CHECK(pCDN && pGFP, "resolve H13T-16 functions");
    if (!pCDN || !pGFP) return;

    /* 1) 32767-WCHAR domain (Length=0xFFFE) must NOT wrap MaximumLength to 0 */
    WCHAR *big = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, 32767 * sizeof(WCHAR));
    CHECK(big != NULL, "alloc 32767-WCHAR domain");
    if (big) {
        for (int i = 0; i < 32767; i++) big[i] = L'A';
        UNICODE_STRING_ src = { 0xFFFEu, 0xFFFEu, big };
        UNICODE_STRING_ dst = { 0, 0, NULL };
        NTSTATUS_ st = pCDN(&dst, &src, 0);
        CHECK(st == (NTSTATUS_)0xC0000106 && dst.Buffer == NULL,
              "H13T-16 RtlCanonicalizeDomainName(32767) st=0x%lx max=%u", (unsigned long)st, dst.MaximumLength);
        if (dst.Buffer) HeapFree(GetProcessHeap(), 0, dst.Buffer);
        HeapFree(GetProcessHeap(), 0, big);
    }

    /* Valid canonicalization */
    {
        UNICODE_STRING_ src = { 24, 26, (WCHAR *)L"Example.COM." };
        UNICODE_STRING_ dst = { 0, 0, NULL };
        NTSTATUS_ st = pCDN(&dst, &src, 0);
        CHECK(st == 0 && dst.Length == 22 && dst.MaximumLength == 24 && dst.Buffer &&
              wcscmp(dst.Buffer, L"example.com") == 0,
              "H13T-16 valid RtlCanonicalizeDomainName st=0x%lx len=%u max=%u",
              (unsigned long)st, dst.Length, dst.MaximumLength);
        if (dst.Buffer) HeapFree(GetProcessHeap(), 0, dst.Buffer);
    }

    /* 2) RtlGetFullPathName_UstrEx on empty/invalid path must NOT return STATUS_SUCCESS */
    {
        WCHAR empty_w[2] = { 0, 0 };
        UNICODE_STRING_ fn = { 0, 2, empty_w };
        WCHAR outbuf[260] = {0};
        UNICODE_STRING_ st_str = { 0, sizeof(outbuf), outbuf };
        UNICODE_STRING_ *used = NULL;
        BOOLEAN invalid = FALSE;
        NTSTATUS_ st = pGFP(&fn, &st_str, NULL, &used, NULL, &invalid, NULL, NULL);
        CHECK(st < 0, "H13T-16 RtlGetFullPathName_UstrEx(empty) st=0x%lx (must fail)", (unsigned long)st);
    }

    /* Valid path still succeeds */
    {
        UNICODE_STRING_ fn = { 20, 22, (WCHAR *)L"C:\\Windows" };
        WCHAR outbuf[260] = {0};
        UNICODE_STRING_ st_str = { 0, sizeof(outbuf), outbuf };
        UNICODE_STRING_ *used = NULL;
        BOOLEAN invalid = TRUE;
        NTSTATUS_ st = pGFP(&fn, &st_str, NULL, &used, NULL, &invalid, NULL, NULL);
        CHECK(st == 0 && used == &st_str && st_str.Length > 0 && invalid == FALSE,
              "H13T-16 valid RtlGetFullPathName_UstrEx st=0x%lx len=%u", (unsigned long)st, st_str.Length);
    }
}

/* ============================================================================
 * 6. H13T-15: RtlTraceDatabaseAdd/Find SEH unwind & Validate/Enumerate peek
 * ============================================================================ */
static volatile int g_hash_should_throw = 0;

__attribute__((noinline))
static void clobber_stack_4k(void)
{
    volatile unsigned char buf[4096];
    for (size_t i = 0; i < sizeof(buf); i++) buf[i] = 0xA5;
}

static ULONG WINAPI throwing_trace_hash(ULONG count, void **trace)
{
    if (g_hash_should_throw)
        RaiseException(0xE0001440u, 0, 0, NULL);
    ULONG h = 2166136261u;
    for (ULONG i = 0; i < count; i++)
        h = (h ^ (ULONG)(uintptr_t)trace[i]) * 16777619u;
    return h;
}

static void test_h13t15_trace_db_unwind_and_validate(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef void *  (WINAPI *create_t)(ULONG, SIZE_T, ULONG, ULONG, ULONG (WINAPI *)(ULONG, void **));
    typedef BOOLEAN (WINAPI *destroy_t)(void *);
    typedef BOOLEAN (WINAPI *add_t)(void *, ULONG, void **, RTL_TRACE_BLOCK_T **);
    typedef BOOLEAN (WINAPI *find_t)(void *, ULONG, void **, RTL_TRACE_BLOCK_T **);
    typedef BOOLEAN (WINAPI *enum_t)(void *, RTL_TRACE_ENUMERATE_T *, RTL_TRACE_BLOCK_T **);
    typedef BOOLEAN (WINAPI *val_t)(void *);

    create_t  pCreate  = (create_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    destroy_t pDestroy = (destroy_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    add_t     pAdd     = (add_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    find_t    pFind    = (find_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseFind");
    enum_t    pEnum    = (enum_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseEnumerate");
    val_t     pVal     = (val_t)(void *)GetProcAddress(nt, "RtlTraceDatabaseValidate");
    CHECK(pCreate && pDestroy && pAdd && pFind && pEnum && pVal, "resolve H13T-15 functions");
    if (!pCreate || !pDestroy || !pAdd || !pFind || !pEnum || !pVal) return;

    void *db = pCreate(16, 0, 0, 0x1440u, throwing_trace_hash);
    CHECK(db != NULL, "RtlTraceDatabaseCreate");
    if (!db) return;

    void *frames[128]; /* > 64 stack fast-path to exercise heap allocation + UnwindUndo free */
    for (int i = 0; i < 128; i++) frames[i] = (void *)(uintptr_t)(0x10000 + i * 16);

    /* Unwind inside HashFunction during Add and Find; clobber 4 KiB stack after each longjmp (R1 #1) */
    g_hash_should_throw = 1;
    int caught = 0;
    for (int iter = 0; iter < 16; iter++) {
        RTL_TRACE_BLOCK_T *blk = NULL;
        if (TRY_SAFE(0xE0001440u)) {
            pAdd(db, 128, frames, &blk);
            END_SAFE();
        } else if (g_veh_caught_code == 0xE0001440u) {
            caught++;
            clobber_stack_4k();
        }
        if (TRY_SAFE(0xE0001440u)) {
            pFind(db, 128, frames, &blk);
            END_SAFE();
        } else if (g_veh_caught_code == 0xE0001440u) {
            caught++;
            clobber_stack_4k();
        }
    }
    CHECK(caught == 32, "H13T-15 SEH caught in Add/Find count=%d (want 32)", caught);

    /* Normal Add/Find/Enumerate/Validate still work after unwinds */
    g_hash_should_throw = 0;
    RTL_TRACE_BLOCK_T *b1 = NULL, *b2 = NULL;
    CHECK(pAdd(db, 128, frames, &b1) == TRUE && b1 != NULL, "H13T-15 Add post-unwind");
    CHECK(pFind(db, 128, frames, &b2) == TRUE && b2 == b1, "H13T-15 Find post-unwind");
    CHECK(pVal(db) == TRUE, "H13T-15 Validate post-unwind");

    /* Corrupted Next pointer -> Validate must return FALSE cleanly via tt_peek_copy (no host fatal fault) */
    void *noacc = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(noacc != NULL, "alloc PAGE_NOACCESS for H13T-15");
    if (noacc && b1) {
        RTL_TRACE_ENUMERATE_T en = { db, 0, (RTL_TRACE_BLOCK_T *)noacc };
        RTL_TRACE_BLOCK_T *eb = NULL;
        CHECK(pEnum(db, &en, &eb) == FALSE, "H13T-15 Enumerate bad Block -> FALSE");

        RTL_TRACE_BLOCK_T *saved_next = b1->Next;
        b1->Next = (RTL_TRACE_BLOCK_T *)noacc;
        CHECK(pVal(db) == FALSE, "H13T-15 Validate bad b->Next -> FALSE");
        b1->Next = saved_next;
        CHECK(pVal(db) == TRUE, "H13T-15 Validate restored -> TRUE");
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    CHECK(pDestroy(db) == TRUE, "RtlTraceDatabaseDestroy");
}

/* ============================================================================
 * 7. H13T-26: AlpcRegisterCompletionList port re-registration leak
 * ============================================================================ */
static void test_h13t26_alpc_reregister(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *create_port_t)(HANDLE *, void *, void *);
    typedef NTSTATUS_ (WINAPI *reg_t)(HANDLE, void *, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *unreg_t)(HANDLE);
    typedef ULONG     (WINAPI *getlast_t)(void *, ULONG *, ULONG *);

    create_port_t pCreate = (create_port_t)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    reg_t     pReg   = (reg_t)(void *)GetProcAddress(nt, "AlpcRegisterCompletionList");
    unreg_t   pUnreg = (unreg_t)(void *)GetProcAddress(nt, "AlpcUnregisterCompletionList");
    getlast_t pLast  = (getlast_t)(void *)GetProcAddress(nt, "AlpcGetCompletionListLastMessageInformation");
    CHECK(pCreate && pReg && pUnreg && pLast, "resolve H13T-26 functions");
    if (!pCreate || !pReg || !pUnreg || !pLast) return;

    BYTE buf1[256] = {0}, buf2[256] = {0};
    struct { ULONG Flags; ULONG SecurityQos[3]; SIZE_T MaxMsg; SIZE_T MemBw; SIZE_T MaxPool; SIZE_T MaxSec; SIZE_T MaxView; SIZE_T MaxTotal; ULONG DupObj; ULONG MaxMsg2; } pa = {0};
    pa.MaxMsg = 512;
    HANDLE port = NULL, probe_port = NULL;
    CHECK(pCreate(&port, NULL, &pa) == 0 && port != NULL, "NtAlpcCreatePort #1");
    CHECK(pCreate(&probe_port, NULL, &pa) == 0 && probe_port != NULL, "NtAlpcCreatePort #2");
    if (!port || !probe_port) { if (port) CloseHandle(port); if (probe_port) CloseHandle(probe_port); return; }
    ULONG lm = 0xAAu, lc = 0xBBu;

    CHECK(pReg(port, buf1, sizeof(buf1), 1, 0) == 0, "AlpcRegisterCompletionList #1");
    CHECK(pLast(buf1, &lm, &lc) == 0 && lm == 0 && lc == 0, "buf1 initial last message counter == 0");

    /* Win11 26100 (S149-OPEN-2): re-registering an already-registered port fails with STATUS_CONFLICTING_ADDRESSES (0xC0000018) */
    CHECK(pReg(port, buf2, sizeof(buf2), 1, 0) == (NTSTATUS_)0xC0000018u, "AlpcRegisterCompletionList #2 dup -> C0000018");
    /* Verify buf1 is still registered and buf2 was NOT leaked into the buffer table */
    CHECK(pReg(probe_port, buf1, sizeof(buf1), 1, 0) == (NTSTATUS_)0xC0000018u, "buf1 still registered after failed dup");
    CHECK(pReg(probe_port, buf2, sizeof(buf2), 1, 0) == 0, "buf2 not leaked after failed dup");
    CHECK(pUnreg(probe_port) == 0, "unregister probe_port for buf2");

    CHECK(pUnreg(port) == 0, "AlpcUnregisterCompletionList #1");
    CHECK(pReg(probe_port, buf1, sizeof(buf1), 1, 0) == 0, "buf1 removed after unregister");
    CHECK(pUnreg(probe_port) == 0, "unregister probe_port for buf1");

    /* After unregister, registering buf2 succeeds cleanly and unregister removes it */
    CHECK(pReg(port, buf2, sizeof(buf2), 1, 0) == 0, "AlpcRegisterCompletionList #2 after unreg");
    CHECK(pReg(probe_port, buf2, sizeof(buf2), 1, 0) == (NTSTATUS_)0xC0000018u, "new buf2 registered after unreg");
    CHECK(pUnreg(port) == 0, "AlpcUnregisterCompletionList #2");
    CHECK(pReg(probe_port, buf2, sizeof(buf2), 1, 0) == 0, "buf2 removed after unregister #2");
    CHECK(pUnreg(probe_port) == 0, "unregister probe_port cleanup");
    CloseHandle(probe_port);
    CloseHandle(port);
}

/* ============================================================================
 * 8. H13T-27: Thread exit leaking active PackageVirtualizationContext
 * ============================================================================ */
typedef HRESULT (WINAPI *pvc_create_t)(const WCHAR *, HANDLE *);
typedef HRESULT (WINAPI *pvc_dup_t)(HANDLE, HANDLE *);
typedef void    (WINAPI *pvc_rel_t)(HANDLE);
typedef HRESULT (WINAPI *pvc_act_t)(HANDLE, ULONG_PTR *);
typedef HANDLE  (WINAPI *pvc_cur_t)(void);

typedef struct {
    pvc_create_t pCreate;
    pvc_rel_t    pRel;
    pvc_act_t    pAct;
    pvc_cur_t    pCur;
    HANDLE       active_handle;
    HRESULT      hr_create;
    HRESULT      hr_act;
} pvc_thread_arg_t;

static DWORD WINAPI pvc_leak_worker(LPVOID param)
{
    pvc_thread_arg_t *a = (pvc_thread_arg_t *)param;
    HANDLE hCtx = NULL;
    ULONG_PTR cookie = 0;
    a->hr_create = a->pCreate(L"TestPkg.H13T27_1440", &hCtx);
    if (a->hr_create == 0 && hCtx) {
        a->hr_act = a->pAct(hCtx, &cookie);
        a->active_handle = a->pCur();
        a->pRel(hCtx);
        /* Intentionally exit WITHOUT calling DeactivatePackageVirtualizationContext! */
    }
    return 0;
}

static void test_h13t27_pvc_thread_exit_leak(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pvc_create_t pCreate = (pvc_create_t)(void *)GetProcAddress(k32, "CreatePackageVirtualizationContext");
    pvc_dup_t    pDup    = (pvc_dup_t)(void *)GetProcAddress(k32, "DuplicatePackageVirtualizationContext");
    pvc_rel_t    pRel    = (pvc_rel_t)(void *)GetProcAddress(k32, "ReleasePackageVirtualizationContext");
    pvc_act_t    pAct    = (pvc_act_t)(void *)GetProcAddress(k32, "ActivatePackageVirtualizationContext");
    pvc_cur_t    pCur    = (pvc_cur_t)(void *)GetProcAddress(k32, "GetCurrentPackageVirtualizationContext");
    CHECK(pCreate && pDup && pRel && pAct && pCur, "resolve H13T-27 functions");
    if (!pCreate || !pDup || !pRel || !pAct || !pCur) return;

    pvc_thread_arg_t arg = { pCreate, pRel, pAct, pCur, NULL, -1, -1 };
    HANDLE th = CreateThread(NULL, 0, pvc_leak_worker, &arg, 0, NULL);
    CHECK(th != NULL, "spawn pvc_leak_worker");
    if (!th) return;
    WaitForSingleObject(th, 5000);
    CloseHandle(th);

    CHECK(arg.hr_create == 0 && arg.hr_act == 0 && arg.active_handle != NULL,
          "worker activated PVC hr1=0x%lx hr2=0x%lx h=%p",
          (unsigned long)arg.hr_create, (unsigned long)arg.hr_act, arg.active_handle);
    if (arg.active_handle) {
        HANDLE dup = NULL;
        HRESULT hr = pDup(arg.active_handle, &dup);
        CHECK(hr == (HRESULT)0x80070006 && dup == NULL,
              "H13T-27 leaked active PVC handle still alive after thread exit (Duplicate hr=0x%lx)",
              (unsigned long)hr);
        if (dup) pRel(dup);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);

    test_h13t2_h13t3_stdcall_arity();
    test_h13t1_and_h13t19_host_stack_and_signing();
    test_h13t7_cptable_and_srclen();
    test_h13t8_utf8_rodata_and_wildcards();
    test_h13t16_canon_domain_and_fullpath();
    test_h13t15_trace_db_unwind_and_validate();
    test_h13t26_alpc_reregister();
    test_h13t27_pvc_thread_exit_leak();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        printf("TEST_H13_W11A1_ABI_SEC_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H13_W11A1_ABI_SEC_1440 OK\n");
    return 0;
}
