/* Topic 528: anti-cheat syscall hardening.
 *   Part 1: access checks (NtQuerySystemInformationEx 175/181, NtQuery/SetSecurityObject), SeDebugPrivilege first in
 *           NtSystemDebugControl, STATUS_GUARD_PAGE_VIOLATION kept (NtCreateLowBoxToken, NtCreateToken,
 *           NtSecureConnectPort, NtReadFileScatter, NtAlpcConnectPort's size, NtConvertBetweenAuxiliary...),
 *           OBJECT_ATTRIBUTES capture in NtCreateThreadEx / NtOpenThread.
 *   Part 2: NtQuerySecurityAttributesToken, NtQueryPortInformationProcess, NtQueryWnfStateNameInformation,
 *           NtUpdateWnfStateData, NtGet/SetCachedSigningLevel, NtCompareSigningLevels, NtQuerySecurityPolicy,
 *           NtQueryIntervalProfile, NtCreate/DeletePrivateNamespace, NtSetIRTimer, NtSetTimerEx (Nt and Zw).
 *   Part 3: syscall_table.inc arities: NtWaitForMultipleObjects32 (5), NtApphelpCacheControl (2),
 *           NtCreateProcessEx (9), NtTraceEvent (4) -- the i386 stubs pop exactly that, x64 stubs carry the numbers.
 * Built for x64 and i386; raw syscalls through the x64 "syscall" instruction / i386 Wow64Transition. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(v, want) do { ULONG_PTR v_ = (ULONG_PTR)(v), w_ = (ULONG_PTR)(want); if (v_ != w_) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #v, (unsigned long)v_, (unsigned long)w_); fails++; } } while (0)

typedef LONG NTSTATUS;
#define ST_SUCCESS                ((NTSTATUS)0x00000000)
#define ST_TIMEOUT                ((NTSTATUS)0x00000102)
#define ST_TIMER_RESUME_IGNORED   ((NTSTATUS)0x40000025)
#define ST_GUARD                  ((NTSTATUS)0x80000001)
#define ST_NOT_IMPLEMENTED        ((NTSTATUS)0xC0000002)
#define ST_INVALID_INFO_CLASS     ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH   ((NTSTATUS)0xC0000004)
#define ST_AV                     ((NTSTATUS)0xC0000005)
#define ST_INVALID_HANDLE         ((NTSTATUS)0xC0000008)
#define ST_INVALID_PARAMETER      ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED          ((NTSTATUS)0xC0000022)
#define ST_BUFFER_TOO_SMALL       ((NTSTATUS)0xC0000023)
#define ST_OBJECT_TYPE_MISMATCH   ((NTSTATUS)0xC0000024)
#define ST_INVALID_PARAMETER_MIX  ((NTSTATUS)0xC0000030)
#define ST_OBJECT_NAME_INVALID    ((NTSTATUS)0xC0000033)
#define ST_OBJECT_NAME_NOT_FOUND  ((NTSTATUS)0xC0000034)
#define ST_OBJECT_NAME_COLLISION  ((NTSTATUS)0xC0000035)
#define ST_UNKNOWN_REVISION       ((NTSTATUS)0xC0000058)
#define ST_PRIVILEGE_NOT_HELD     ((NTSTATUS)0xC0000061)
#define ST_NOT_SUPPORTED          ((NTSTATUS)0xC00000BB)
#define ST_INVALID_PARAMETER_1    ((NTSTATUS)0xC00000EF)
#define ST_INVALID_PARAMETER_3    ((NTSTATUS)0xC00000F1)
#define ST_NOT_FOUND              ((NTSTATUS)0xC0000225)
#define ST_DEBUGGER_INACTIVE      ((NTSTATUS)0xC0000354)
#define ST_INVALID_IMAGE_HASH     ((NTSTATUS)0xC0000428)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { USHORT Version, Reserved; ULONG AttributeCount; void *pAttributeV1; } TSAI_;
typedef struct { LONGLONG DueTime; void *Apc; void *Context; void *WakeContext; ULONG Period; ULONG TolerableDelay; BOOLEAN *PreviousState; } TSCTI_;
typedef struct { USHORT Size; UCHAR HeaderType, MarkerFlags; ULONG Version, ThreadId, ProcessId; LONGLONG TimeStamp; GUID Guid; ULONG64 ProcessorTime; } ETH_;

#define INIT_US(us, s) do { (us).Buffer = (WCHAR *)(s); (us).Length = (USHORT)(wcslen(s) * 2); (us).MaximumLength = (us).Length + 2; } while (0)
#define INIT_OA(oa) do { memset(&(oa), 0, sizeof (oa)); (oa).Length = sizeof (oa); } while (0)

/* syscall numbers (Windows 11 24H2 / 26100) */
enum {
    N_WFMO32 = 0x001a, N_APPHELP = 0x004c, N_CREATE_PROCESS_EX = 0x004d, N_TRACE_EVENT = 0x005e,
    N_COMPARE_SL = 0x00a0, N_CREATE_PNS = 0x00bf, N_DELETE_PNS = 0x00de, N_GET_CACHED_SL = 0x00f9,
    N_QUERY_INTERVAL = 0x015d, N_QUERY_PORT_INFO = 0x0165, N_QUERY_SEC_ATTR = 0x0167, N_QUERY_SEC_POLICY = 0x0169,
    N_QUERY_WNF_NAME = 0x0171, N_SET_CACHED_SL = 0x0198, N_SET_IRTIMER = 0x01a4, N_SET_TIMER_EX = 0x01c1,
    N_UPDATE_WNF = 0x01e1,
};
static const struct { const char *name; DWORD num; int nargs; int impl; } table[] = {
    { "WaitForMultipleObjects32", N_WFMO32, 5, 1 },         { "ApphelpCacheControl", N_APPHELP, 2, 1 },
    { "CreateProcessEx", N_CREATE_PROCESS_EX, 9, 1 },       { "TraceEvent", N_TRACE_EVENT, 4, 1 },
    { "CompareSigningLevels", N_COMPARE_SL, 2, 1 },         { "CreatePrivateNamespace", N_CREATE_PNS, 4, 1 },
    { "DeletePrivateNamespace", N_DELETE_PNS, 1, 1 },       { "GetCachedSigningLevel", N_GET_CACHED_SL, 6, 1 },
    { "QueryIntervalProfile", N_QUERY_INTERVAL, 2, 1 },     { "QueryPortInformationProcess", N_QUERY_PORT_INFO, 0, 1 },
    { "QuerySecurityAttributesToken", N_QUERY_SEC_ATTR, 6, 1 }, { "QuerySecurityPolicy", N_QUERY_SEC_POLICY, 6, 1 },
    { "QueryWnfStateNameInformation", N_QUERY_WNF_NAME, 5, 1 }, { "SetCachedSigningLevel", N_SET_CACHED_SL, 5, 1 },
    { "SetIRTimer", N_SET_IRTIMER, 2, 1 },                  { "SetTimerEx", N_SET_TIMER_EX, 4, 1 },
    { "UpdateWnfStateData", N_UPDATE_WNF, 7, 1 },
};

static HMODULE nt;
static void *ntp(const char *name) { return (void *)GetProcAddress(nt, name); }
static void *zwp(const char *name) { char b[96]; snprintf(b, sizeof b, "Zw%s", name); return ntp(b); }
static void *ntn(const char *name) { char b[96]; snprintf(b, sizeof b, "Nt%s", name); return ntp(b); }

static unsigned char *stub_mem, *ro_page, *guard_page, *rw_guard;   /* rw_guard: a RW page, then a guard page */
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
    b[13] = (unsigned char)(4 * nargs);
#endif
    memcpy(stub_mem + slot * 32, b, sizeof b);
    FlushInstructionCache(GetCurrentProcess(), stub_mem + slot * 32, sizeof b);
    return stub_mem + slot * 32;
}

#ifndef _WIN64
/* the bytes an stdcall function pops when called with nargs zero arguments */
static unsigned stdcall_popped(void *fn, unsigned nargs)
{
    unsigned left;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        "movl %2, %%ecx\n\t"
        "1: jecxz 2f\n\t"
        "pushl $0\n\t"
        "decl %%ecx\n\t"
        "jmp 1b\n\t"
        "2: call *%1\n\t"
        "movl %%esi, %%eax\n\t"
        "subl %%esp, %%eax\n\t"
        "movl %%esi, %%esp\n\t"
        : "=&a"(left) : "b"(fn), "D"(nargs) : "ecx", "edx", "esi", "memory", "cc");
    return nargs * 4 - left;
}
#endif

/* ================================================================== Part 3 + exports */
static void test_table(void)
{
    for (size_t i = 0; i < sizeof table / sizeof table[0]; i++) {
        unsigned char *pn = (unsigned char *)ntn(table[i].name), *pz = (unsigned char *)zwp(table[i].name);
#ifdef _WIN64
        if (!pn || !pz) { printf("FAIL: Nt/Zw%s missing\n", table[i].name); fails++; continue; }
        static const unsigned char head[] = { 0x4C, 0x8B, 0xD1, 0xB8 };
        DWORD n1 = 0, n2 = 0;
        CHECK(memcmp(pn, head, 4) == 0 && memcmp(pz, head, 4) == 0);
        memcpy(&n1, pn + 4, 4); memcpy(&n2, pz + 4, 4);
        if (n1 != table[i].num || n2 != table[i].num) { printf("FAIL: %s stub number %#lx/%#lx\n", table[i].name, n1, n2); fails++; }
#else
        if (!table[i].impl) continue;   /* i386 ntdll exports only implemented builtins; unimplemented go via Wow64Transition */
        if (!pn || !pz) { printf("FAIL: Nt/Zw%s missing\n", table[i].name); fails++; continue; }
        /* every one of these takes all-zero arguments without harm (NULL pointers, NULL handles, zero counts) */
        unsigned a = stdcall_popped(pn, (unsigned)table[i].nargs), b = stdcall_popped(pz, (unsigned)table[i].nargs);
        if (a != 4u * table[i].nargs || b != 4u * table[i].nargs) { printf("FAIL: %s pops %u/%u, want %d\n", table[i].name, a, b, 4 * table[i].nargs); fails++; }
#endif
    }
    /* NtApphelpCacheControl / NtCreateProcessEx: export, Zw pair and raw syscall behave the same */
    typedef NTSTATUS (WINAPI *ahc_t)(ULONG, void *);
    typedef NTSTATUS (WINAPI *cpe_t)(HANDLE *, ACCESS_MASK, void *, HANDLE, ULONG, HANDLE, HANDLE, HANDLE, ULONG);
    ahc_t ahc[3] = { (ahc_t)ntn("ApphelpCacheControl"), (ahc_t)ntp("ZwApphelpCacheControl"), (ahc_t)emit_raw(0, N_APPHELP, 2) };
    cpe_t cpe[3] = { (cpe_t)ntn("CreateProcessEx"), (cpe_t)ntp("ZwCreateProcessEx"), (cpe_t)emit_raw(16, N_CREATE_PROCESS_EX, 9) };
    HANDLE me = GetCurrentProcess(), limited = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL), sec_ro = NULL;
    CHECK(sec && DuplicateHandle(me, sec, me, &sec_ro, SECTION_MAP_READ, FALSE, 0));
    CHECK(limited != NULL && ev != NULL);
    for (int i = 0; i < 3; i++) {
        if (!ahc[i] || !cpe[i]) { CHECK(!"Nt/Zw export missing"); continue; }
        US_ image = { 0, 0, NULL };
        CHECKX(ahc[i](0, &image), ST_NOT_FOUND);              /* lookup: nothing cached (empty name: unverified on Windows 10) */
        CHECKX(ahc[i](0, NULL), ST_INVALID_PARAMETER);
        CHECKX(ahc[i](0, (void *)(ULONG_PTR)0x10), ST_AV);
        arm_guard(guard_page);
        CHECKX(ahc[i](0, guard_page), ST_GUARD);
        arm_guard(rw_guard + 4096);
        CHECKX(ahc[i](0, rw_guard + 4096 - sizeof(US_) + 1), ST_GUARD);   /* the last byte lies in the guard page */
        memset(rw_guard + 4096 - sizeof(US_), 0, sizeof(US_));
        CHECKX(ahc[i](0, rw_guard + 4096 - sizeof(US_)), ST_NOT_FOUND);   /* ends exactly at the page end */
        CHECKX(ahc[i](2, &image), ST_ACCESS_DENIED);          /* update: SeTcbPrivilege only */
        CHECKX(ahc[i](3, NULL), ST_ACCESS_DENIED);            /* flush */
        CHECKX(ahc[i](1, &image), ST_ACCESS_DENIED);          /* remove */
        CHECKX(ahc[i](4, &image), ST_ACCESS_DENIED);          /* snapshots, database refresh */
        CHECKX(ahc[i](5, &image), ST_ACCESS_DENIED);
        CHECKX(ahc[i](7, &image), ST_ACCESS_DENIED);
        for (ULONG c = 8; c <= 10; c++) CHECKX(ahc[i](c, &image), ST_NOT_SUPPORTED);   /* not privilege-gated */
        CHECKX(ahc[i](6, &image), ST_NOT_FOUND);
        CHECKX(ahc[i](11, &image), ST_NOT_FOUND);
        CHECKX(ahc[i](12, &image), ST_INVALID_PARAMETER);     /* past the last service class */
        CHECKX(ahc[i](0xFFFFFFFFu, &image), ST_INVALID_PARAMETER);

        HANDLE np = (HANDLE)(ULONG_PTR)0x1234;
        CHECKX(cpe[i](&np, PROCESS_ALL_ACCESS, NULL, me, 0, NULL, NULL, NULL, 0), ST_NOT_SUPPORTED);
        CHECKX(np, 0x1234);                                   /* no handle written on failure */
        CHECKX(cpe[i](NULL, 0, NULL, me, 0, NULL, NULL, NULL, 0), ST_AV);
        arm_guard(guard_page);
        CHECKX(cpe[i]((HANDLE *)guard_page, 0, NULL, me, 0, NULL, NULL, NULL, 0), ST_GUARD);
        CHECKX(cpe[i](&np, 0, NULL, NULL, 0, NULL, NULL, NULL, 0), ST_INVALID_PARAMETER);         /* no parent */
        CHECKX(cpe[i](&np, 0, NULL, me, 0x80000000u, NULL, NULL, NULL, 0), ST_INVALID_PARAMETER); /* unknown flag */
        CHECKX(cpe[i](&np, 0, NULL, me, 0x4, NULL, NULL, NULL, 0), ST_NOT_SUPPORTED);             /* INHERIT_HANDLES */
        CHECKX(cpe[i](&np, 0, NULL, me, 0x300, NULL, NULL, NULL, 0), ST_NOT_SUPPORTED);           /* INHERIT_FROM_PARENT | SUSPENDED */
        CHECKX(cpe[i](&np, 0, NULL, me, 0x20000, NULL, NULL, NULL, 0), ST_NOT_SUPPORTED);         /* highest named flag */
        CHECKX(cpe[i](&np, 0, NULL, me, 0x40000, NULL, NULL, NULL, 0), ST_INVALID_PARAMETER);     /* first unnamed bit */
        CHECKX(cpe[i](&np, 0, NULL, me, 0, NULL, NULL, NULL, 1), ST_INVALID_PARAMETER);           /* job level, no job set */
        void *bad_oa = (void *)(ULONG_PTR)0x10;               /* unreadable, but the parent is looked at first */
        CHECKX(cpe[i](&np, 0, bad_oa, (HANDLE)(ULONG_PTR)0xBAD0, 0, NULL, NULL, NULL, 0), ST_INVALID_HANDLE);
        CHECKX(cpe[i](&np, 0, bad_oa, me, 0, NULL, NULL, NULL, 0), ST_AV);
        CHECKX(cpe[i](&np, 0, bad_oa, me, 0, ev, NULL, NULL, 0), ST_AV);                          /* ... and before the section */
        CHECKX(cpe[i](&np, 0, NULL, me, 0, sec, NULL, NULL, 0), ST_NOT_SUPPORTED);
        CHECKX(cpe[i](&np, 0, NULL, me, 0, sec_ro, NULL, NULL, 0), ST_ACCESS_DENIED);             /* needs SECTION_MAP_EXECUTE */
        CHECKX(cpe[i](&np, 0, NULL, (HANDLE)(ULONG_PTR)0xBAD0, 0, NULL, NULL, NULL, 0), ST_INVALID_HANDLE);
        CHECKX(cpe[i](&np, 0, NULL, (HANDLE)(LONG_PTR)-2, 0, NULL, NULL, NULL, 0), ST_OBJECT_TYPE_MISMATCH);
        CHECKX(cpe[i](&np, 0, NULL, ev, 0, NULL, NULL, NULL, 0), ST_OBJECT_TYPE_MISMATCH);
        CHECKX(cpe[i](&np, 0, NULL, limited, 0, NULL, NULL, NULL, 0), ST_ACCESS_DENIED);          /* needs PROCESS_CREATE_PROCESS */
        CHECKX(cpe[i](&np, 0, NULL, me, 0, ev, NULL, NULL, 0), ST_OBJECT_TYPE_MISMATCH);          /* not a section */
        CHECKX(cpe[i](&np, 0, NULL, me, 0, NULL, ev, NULL, 0), ST_OBJECT_TYPE_MISMATCH);          /* not a debug object */
        CHECKX(cpe[i](&np, 0, NULL, me, 0, NULL, NULL, ev, 0), ST_OBJECT_TYPE_MISMATCH);          /* not a port */
    }
    /* NtCreateProcess is the same call: no parent is STATUS_INVALID_PARAMETER there too */
    typedef NTSTATUS (WINAPI *cp_t)(HANDLE *, ACCESS_MASK, void *, HANDLE, BOOLEAN, HANDLE, HANDLE, HANDLE);
    HANDLE np2 = NULL;
    CHECKX(((cp_t)ntn("CreateProcess"))(&np2, 0, NULL, NULL, FALSE, NULL, NULL, NULL), ST_INVALID_PARAMETER);
    CHECKX(((cp_t)ntn("CreateProcess"))(&np2, 0, NULL, me, TRUE, NULL, NULL, NULL), ST_NOT_SUPPORTED);
    CloseHandle(ev);
    CloseHandle(limited);
    CloseHandle(sec_ro);
    CloseHandle(sec);
}

static void test_wfmo32(void)
{
    typedef NTSTATUS (WINAPI *w_t)(ULONG, const LONG *, int, BOOLEAN, const LARGE_INTEGER *);
    w_t fn = (w_t)ntn("WaitForMultipleObjects32"), zw = (w_t)zwp("WaitForMultipleObjects32");
    w_t raw = (w_t)emit_raw(1, N_WFMO32, 5);
    HANDLE e1 = CreateEventW(NULL, TRUE, FALSE, NULL), e2 = CreateEventW(NULL, TRUE, TRUE, NULL);
    LONG hs[2] = { (LONG)(LONG_PTR)e1, (LONG)(LONG_PTR)e2 };
    LARGE_INTEGER zero = { .QuadPart = 0 };
    CHECKX(fn(2, hs, 1 /* WaitAny */, FALSE, &zero), 1);
    CHECKX(zw(2, hs, 0 /* WaitAll */, FALSE, &zero), ST_TIMEOUT);
    CHECKX(raw(2, hs, 1, FALSE, &zero), 1);
    SetEvent(e1);
    CHECKX(fn(2, hs, 0, FALSE, &zero), ST_SUCCESS);
    CHECKX(fn(0, hs, 1, FALSE, &zero), ST_INVALID_PARAMETER_1);
    CHECKX(fn(65, hs, 1, FALSE, &zero), ST_INVALID_PARAMETER_1);
    CHECKX(fn(2, hs, 2, FALSE, &zero), ST_INVALID_PARAMETER_3);
    CHECKX(fn(1, NULL, 1, FALSE, &zero), ST_AV);
    arm_guard(guard_page);
    CHECKX(fn(1, (const LONG *)guard_page, 1, FALSE, &zero), ST_GUARD);
    LONG bad[1] = { 0x7FF0 };
    CHECKX(fn(1, bad, 1, FALSE, &zero), ST_INVALID_HANDLE);
    CloseHandle(e1); CloseHandle(e2);
}

static void test_trace_event(void)
{
    typedef NTSTATUS (WINAPI *te_t)(HANDLE, ULONG, ULONG, const void *);
    te_t fn = (te_t)ntn("TraceEvent"), raw = (te_t)emit_raw(2, N_TRACE_EVENT, 4);
    ETH_ h; memset(&h, 0, sizeof h); h.Size = sizeof h;
    CHECK(sizeof(ETH_) == 48);
    CHECKX(fn(NULL, 0, 0, NULL), ST_SUCCESS);                         /* no fields, no session: dropped */
    CHECKX(fn(NULL, 0, 8, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(fn(NULL, 0, 8, guard_page), ST_GUARD);
    CHECKX(fn((HANDLE)(ULONG_PTR)0x12345, 1, 0, &h), ST_INVALID_HANDLE);   /* no such logger */
    CHECKX(raw((HANDLE)(ULONG_PTR)0x12345, 1, 0, &h), ST_INVALID_HANDLE);
    h.Size = 8;
    CHECKX(fn((HANDLE)(ULONG_PTR)0x12345, 1, 0, &h), ST_INVALID_PARAMETER);
    CHECKX(fn((HANDLE)(ULONG_PTR)0x12345, 1, 0, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(fn((HANDLE)(ULONG_PTR)0x12345, 1, 0, guard_page), ST_GUARD);
}

/* ================================================================== Part 1 */
static void test_sysinfo_ex_access(void)
{
    typedef NTSTATUS (WINAPI *q_t)(int, void *, ULONG, void *, ULONG, ULONG *);
    q_t q = (q_t)ntp("NtQuerySystemInformationEx");
    BYTE buf[4096]; ULONG ret = 0;
    HANDLE self = GetCurrentProcess();
    HANDLE vmread = OpenProcess(PROCESS_VM_READ, FALSE, GetCurrentProcessId());
    HANDLE lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(vmread && lim);
    for (int cls = 175; cls <= 181; cls += 6) {
        CHECKX(q(cls, &self, sizeof self, buf, sizeof buf, &ret), ST_SUCCESS);
        CHECKX(q(cls, &lim, sizeof lim, buf, sizeof buf, &ret), ST_SUCCESS);
        CHECKX(q(cls, &vmread, sizeof vmread, buf, sizeof buf, &ret), ST_ACCESS_DENIED);
        HANDLE tok = (HANDLE)(LONG_PTR)-4, bad = (HANDLE)(ULONG_PTR)0x7FF0;
        CHECKX(q(cls, &tok, sizeof tok, buf, sizeof buf, &ret), ST_OBJECT_TYPE_MISMATCH);
        CHECKX(q(cls, &bad, sizeof bad, buf, sizeof buf, &ret), ST_INVALID_HANDLE);
    }
    typedef BOOL (WINAPI *gsc_t)(void *, ULONG, ULONG *, HANDLE, ULONG);
    gsc_t gsc = (gsc_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetSystemCpuSetInformation");
    if (gsc) {
        SetLastError(0);
        CHECK(!gsc(buf, sizeof buf, &ret, vmread, 0) && GetLastError() == ERROR_ACCESS_DENIED);
        CHECK(gsc(buf, sizeof buf, &ret, lim, 0));
    }
    CloseHandle(vmread); CloseHandle(lim);
}

static void test_security_object_access(void)
{
    typedef NTSTATUS (WINAPI *qso_t)(HANDLE, DWORD, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *sso_t)(HANDLE, DWORD, void *);
    qso_t qso = (qso_t)ntp("NtQuerySecurityObject"), zqso = (qso_t)ntp("ZwQuerySecurityObject");
    sso_t sso = (sso_t)ntp("NtSetSecurityObject");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"ac528_secobj");
    HANDLE sync_only = OpenEventW(SYNCHRONIZE, FALSE, L"ac528_secobj");
    HANDLE rc = OpenEventW(READ_CONTROL, FALSE, L"ac528_secobj");
    HANDLE wdac = OpenEventW(WRITE_DAC | READ_CONTROL, FALSE, L"ac528_secobj");
    HANDLE wown = OpenEventW(WRITE_OWNER, FALSE, L"ac528_secobj");
    CHECK(ev && sync_only && rc && wdac && wown);
    BYTE sd[1024]; ULONG need = 0;
    CHECKX(qso(ev, DACL_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_SUCCESS);           /* untracked */
    CHECKX(qso(rc, DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_SUCCESS);
    CHECKX(qso(sync_only, DACL_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_ACCESS_DENIED);
    CHECKX(zqso(sync_only, OWNER_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_ACCESS_DENIED);
    CHECKX(qso(sync_only, 0, sd, sizeof sd, &need), ST_SUCCESS);                           /* nothing asked: no right needed */
    DWORD got = 0;
    SetLastError(0);
    CHECK(!GetKernelObjectSecurity(sync_only, DACL_SECURITY_INFORMATION, sd, sizeof sd, &got) && GetLastError() == ERROR_ACCESS_DENIED);
    CHECK(GetKernelObjectSecurity(rc, DACL_SECURITY_INFORMATION, sd, sizeof sd, &got));
    arm_guard(guard_page);
    CHECKX(qso(rc, DACL_SECURITY_INFORMATION, guard_page, 64, &need), ST_GUARD);

    SECURITY_DESCRIPTOR abs_sd;
    CHECK(InitializeSecurityDescriptor(&abs_sd, SECURITY_DESCRIPTOR_REVISION));
    CHECK(SetSecurityDescriptorDacl(&abs_sd, TRUE, NULL, FALSE));
    CHECKX(sso(rc, DACL_SECURITY_INFORMATION, &abs_sd), ST_ACCESS_DENIED);                  /* READ_CONTROL only */
    CHECKX(sso(wown, DACL_SECURITY_INFORMATION, &abs_sd), ST_ACCESS_DENIED);                /* WRITE_OWNER is not WRITE_DAC */
    CHECKX(sso(wdac, DACL_SECURITY_INFORMATION, &abs_sd), ST_SUCCESS);
    CHECKX(sso(sync_only, 0, &abs_sd), ST_SUCCESS);
    SetLastError(0);
    CHECK(!SetKernelObjectSecurity(sync_only, DACL_SECURITY_INFORMATION, &abs_sd) && GetLastError() == ERROR_ACCESS_DENIED);
    arm_guard(guard_page);
    CHECKX(sso(wdac, DACL_SECURITY_INFORMATION, guard_page), ST_GUARD);
    CloseHandle(wown); CloseHandle(wdac); CloseHandle(rc); CloseHandle(sync_only); CloseHandle(ev);

    /* tokens and processes: their own rights mappings */
    HANDLE tq = NULL, trc = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tq));
    CHECK(OpenProcessToken(GetCurrentProcess(), READ_CONTROL, &trc));
    CHECKX(qso(tq, DACL_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_ACCESS_DENIED);
    CHECKX(qso(trc, DACL_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_SUCCESS);
    CloseHandle(tq); CloseHandle(trc);
    HANDLE plim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    HANDLE prc = OpenProcess(READ_CONTROL, FALSE, GetCurrentProcessId());
    CHECKX(qso(plim, DACL_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_ACCESS_DENIED);
    CHECKX(qso(prc, DACL_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_SUCCESS);
    CHECKX(qso(GetCurrentProcess(), DACL_SECURITY_INFORMATION, sd, sizeof sd, &need), ST_SUCCESS);
    CloseHandle(plim); CloseHandle(prc);
}

static void test_debug_control(void)
{
    typedef NTSTATUS (WINAPI *sdc_t)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *adj_t)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
    sdc_t sdc = (sdc_t)ntp("NtSystemDebugControl"), zsdc = (sdc_t)ntp("ZwSystemDebugControl");
    adj_t adj = (adj_t)ntp("RtlAdjustPrivilege");
    BOOLEAN was = FALSE;
    NTSTATUS off = adj(20 /* SeDebugPrivilege */, FALSE, FALSE, &was);
    /* Win11 26100: x64 checks !KdDebuggerEnabled (cmd != 29/37) and SeDebugPrivilege (cmd 29/37) before probing;
     * WoW64 checks cmd 29 in_len == 28 in thunk, forwards cmds 6 and 21..36 -> DEBUGGER_INACTIVE, else NOT_IMPLEMENTED. */
#ifdef _WIN64
    CHECKX(sdc(0, NULL, 0, NULL, 0, NULL), ST_DEBUGGER_INACTIVE);
    CHECKX(sdc(0, (void *)(ULONG_PTR)0x10, 16, NULL, 0, NULL), ST_DEBUGGER_INACTIVE);
    CHECKX(sdc(0, NULL, 0, ro_page, 16, NULL), ST_DEBUGGER_INACTIVE);
    CHECKX(sdc(1, NULL, 0, NULL, 0, NULL), ST_DEBUGGER_INACTIVE);
    CHECKX(sdc(5, NULL, 0, NULL, 0, NULL), ST_DEBUGGER_INACTIVE);
    CHECKX(sdc(37, NULL, 0, NULL, 0, NULL), ST_ACCESS_DENIED);
    CHECKX(zsdc(29, NULL, 0, NULL, 0, NULL), ST_ACCESS_DENIED);
    if (adj(20 /* SeDebugPrivilege */, TRUE, FALSE, &was) == 0) {
        BYTE b48[48] = { 0 };
        CHECKX(zsdc(29, NULL, 0, NULL, 0, NULL), (NTSTATUS)0xC0000004);
        CHECKX(sdc(29, (void *)(ULONG_PTR)0x10, 48, NULL, 0, NULL), ST_AV);
        CHECKX(sdc(29, b48, 48, ro_page, 16, NULL), ST_AV);
        arm_guard(guard_page);
        CHECKX(sdc(29, guard_page, 48, NULL, 0, NULL), ST_GUARD);
        adj(20, FALSE, FALSE, &was);
    }
#else
    CHECKX(sdc(0, NULL, 0, NULL, 0, NULL), (NTSTATUS)0xC0000002);
    CHECKX(zsdc(29, NULL, 0, NULL, 0, NULL), (NTSTATUS)0xC0000004);
#endif
    (void)off;
}

static const BYTE lowbox_sid[] = { 1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0 };   /* S-1-15-2-1 */
static const BYTE world_sid[] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };                /* S-1-1-0 */
static void test_guard_tokens(void)
{
    typedef NTSTATUS (WINAPI *lb_t)(HANDLE *, HANDLE, DWORD, OA_ *, const void *, ULONG, const void *, ULONG, const HANDLE *);
    lb_t lb = (lb_t)ntp("NtCreateLowBoxToken");
    HANDLE out = NULL, tok = (HANDLE)(LONG_PTR)-4;
    arm_guard(guard_page);
    CHECKX(lb(&out, tok, 0, NULL, lowbox_sid, 1, guard_page, 0, NULL), ST_GUARD);
    CHECKX(lb(&out, tok, 0, NULL, lowbox_sid, 1, NULL, 0, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(lb(&out, tok, 0, NULL, lowbox_sid, 0, NULL, 1, (const HANDLE *)guard_page), ST_GUARD);
    CHECKX(lb(&out, tok, 0, NULL, lowbox_sid, 0, NULL, 1, NULL), ST_AV);
    CHECKX(lb(&out, tok, 0, NULL, lowbox_sid, 0, NULL, 0, NULL), ST_SUCCESS);
    if (out) CloseHandle(out);

    typedef NTSTATUS (WINAPI *ct_t)(HANDLE *, DWORD, OA_ *, int, const LUID *, const LARGE_INTEGER *, const void *,
                                    const void *, const void *, const void *, const void *, const void *, const void *);
    ct_t ct = (ct_t)ntp("NtCreateToken");
    struct { const void *sid; DWORD attrs; } user = { world_sid, 0 };
    const void *pg = world_sid;
    /* a TOKEN_GROUPS whose count is readable at the end of a RW page and whose array runs into the guard page */
    BYTE *edge = rw_guard + 4096 - 4;
    DWORD one = 1; memcpy(edge, &one, 4);
    arm_guard(rw_guard + 4096);
    CHECKX(ct(&out, TOKEN_ALL_ACCESS, NULL, 1, NULL, NULL, &user, edge, NULL, NULL, &pg, NULL, NULL), sizeof(void *) == 8 ? ST_PRIVILEGE_NOT_HELD : ST_GUARD);   /* no SeCreateTokenPrivilege; WOW64 reads the groups first (own-tests, Windows 11) */
    arm_guard(rw_guard + 4096);
    CHECKX(ct(&out, TOKEN_ALL_ACCESS, NULL, 1, NULL, NULL, &user, NULL, edge, NULL, &pg, NULL, NULL), ST_PRIVILEGE_NOT_HELD);   /* privileges */
    CHECKX(ct(&out, TOKEN_ALL_ACCESS, NULL, 1, NULL, NULL, &user, (const void *)(ULONG_PTR)0x1000, NULL, NULL, &pg, NULL, NULL), sizeof(void *) == 8 ? ST_PRIVILEGE_NOT_HELD : ST_AV);
}

static void test_guard_ports(void)
{
    typedef NTSTATUS (WINAPI *scp_t)(HANDLE *, US_ *, void *, void *, void *, void *, ULONG *, void *, ULONG *);
    typedef NTSTATUS (WINAPI *acp_t)(HANDLE *, US_ *, OA_ *, void *, DWORD, void *, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);
    scp_t scp = (scp_t)ntp("NtSecureConnectPort");
    acp_t acp = (acp_t)ntp("NtAlpcConnectPort");
    HANDLE h = NULL; US_ name; INIT_US(name, L"\\RPC Control\\ac528_none");
    ULONG clen = 16;
    arm_guard(guard_page);
    CHECKX(scp(&h, &name, NULL, NULL, NULL, NULL, NULL, guard_page, &clen), ST_GUARD);
    CHECKX(scp(&h, &name, NULL, NULL, NULL, NULL, NULL, NULL, &clen), ST_AV);
    clen = 0;
    CHECKX(scp(&h, &name, NULL, NULL, NULL, NULL, NULL, NULL, &clen), ST_OBJECT_NAME_NOT_FOUND);
    /* NtAlpcConnectPort probes the reply size before it looks for the port (and long before any wait) */
    arm_guard(guard_page);
    CHECKX(acp(&h, &name, NULL, NULL, 0, NULL, NULL, (SIZE_T *)guard_page, NULL, NULL, NULL), ST_GUARD);
    CHECKX(acp(&h, &name, NULL, NULL, 0, NULL, NULL, (SIZE_T *)ro_page, NULL, NULL, NULL), ST_AV);
    SIZE_T sz = 64;
    CHECKX(acp(&h, &name, NULL, NULL, 0, NULL, NULL, &sz, NULL, NULL, NULL), ST_OBJECT_NAME_NOT_FOUND);

    typedef NTSTATUS (WINAPI *aux_t)(ULONG, const ULONG64 *, ULONG64 *, ULONG64 *);
    aux_t aux = (aux_t)ntp("NtConvertBetweenAuxiliaryCounterAndPerformanceCounter");
    ULONG64 to = 0, from = 1;
    arm_guard(guard_page);
    CHECKX(aux(0, (const ULONG64 *)guard_page, &to, NULL), ST_GUARD);
    arm_guard(guard_page);
    CHECKX(aux(0, &from, (ULONG64 *)guard_page, NULL), ST_GUARD);
    CHECKX(aux(0, NULL, &to, NULL), ST_AV);
}

static void test_guard_scatter(void)
{
    typedef NTSTATUS (WINAPI *rfs_t)(HANDLE, HANDLE, void *, void *, IOSB_ *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
    rfs_t rfs = (rfs_t)ntp("NtReadFileScatter"), wfg = (rfs_t)ntp("NtWriteFileGather");
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"ac5", 0, path);
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (f == INVALID_HANDLE_VALUE) { printf("note: no unbuffered file: scatter/gather skipped\n"); DeleteFileW(path); return; }
    IOSB_ io; LARGE_INTEGER off = { .QuadPart = 0 };
    arm_guard(guard_page);
    CHECKX(rfs(f, NULL, NULL, NULL, &io, guard_page, 4096, &off, NULL), ST_GUARD);
    arm_guard(guard_page);
    CHECKX(wfg(f, NULL, NULL, NULL, &io, guard_page, 4096, &off, NULL), ST_GUARD);
    CHECKX(rfs(f, NULL, NULL, NULL, &io, NULL, 4096, &off, NULL), ST_AV);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, L"ac528_sg_ev");
    HANDLE ev_sync = OpenEventW(SYNCHRONIZE, FALSE, L"ac528_sg_ev");
    CHECK(ev && ev_sync);
    CHECKX(rfs(f, ev_sync, NULL, NULL, &io, NULL, 0, &off, NULL), ST_ACCESS_DENIED);
    CloseHandle(ev_sync); CloseHandle(ev);
    CloseHandle(f);
}

static DWORD WINAPI thread_fn(void *p) { (void)p; return 528; }
static void test_thread_oa(void)
{
    typedef NTSTATUS (WINAPI *cte_t)(HANDLE *, ACCESS_MASK, OA_ *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
    typedef NTSTATUS (WINAPI *ot_t)(HANDLE *, ACCESS_MASK, OA_ *, CID_ *);
    cte_t cte = (cte_t)ntp("NtCreateThreadEx");
    ot_t ot = (ot_t)ntp("NtOpenThread"), zot = (ot_t)ntp("ZwOpenThread");
    HANDLE h = NULL;
    OA_ oa; INIT_OA(oa);
    US_ name; INIT_US(name, L"\\BaseNamedObjects\\ac528_thread");

    CHECKX(cte(&h, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)thread_fn, NULL, 0, 0, 0, 0, NULL), ST_SUCCESS);
    if (h) { WaitForSingleObject(h, 5000); DWORD code = 0; GetExitCodeThread(h, &code); CHECKX(code, 528); CloseHandle(h); }
    oa.Length = 0;
    CHECKX(cte(&h, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)thread_fn, NULL, 0, 0, 0, 0, NULL), ST_INVALID_PARAMETER);
    INIT_OA(oa); oa.ObjectName = (US_ *)(ULONG_PTR)0x1000;
    CHECKX(cte(&h, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)thread_fn, NULL, 0, 0, 0, 0, NULL), ST_AV);
    US_ gname = { 2, 2, (WCHAR *)guard_page };
    INIT_OA(oa); oa.ObjectName = &gname;
    arm_guard(guard_page);
    CHECKX(cte(&h, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)thread_fn, NULL, 0, 0, 0, 0, NULL), ST_GUARD);
    INIT_OA(oa); oa.SecurityDescriptor = guard_page;
    arm_guard(guard_page);
    CHECKX(cte(&h, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)thread_fn, NULL, 0, 0, 0, 0, NULL), ST_GUARD);
    BYTE bad_sd[64] = { 2 /* revision */ };
    INIT_OA(oa); oa.SecurityDescriptor = bad_sd;
    CHECKX(cte(&h, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)thread_fn, NULL, 0, 0, 0, 0, NULL), ST_UNKNOWN_REVISION);
    INIT_OA(oa); oa.SecurityQualityOfService = guard_page;
    arm_guard(guard_page);
    CHECKX(cte(&h, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)thread_fn, NULL, 0, 0, 0, 0, NULL), ST_GUARD);
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
    INIT_OA(oa); oa.SecurityDescriptor = &sd;
    h = NULL;
    CHECKX(cte(&h, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)thread_fn, NULL, 0, 0, 0, 0, NULL), ST_SUCCESS);
    if (h) { WaitForSingleObject(h, 5000); CloseHandle(h); }

    CID_ cid = { NULL, (HANDLE)(ULONG_PTR)GetCurrentThreadId() };
    h = NULL;
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, NULL, &cid), ST_AV);   /* recorded on 10.0.26100: sweep111 q1440.openid.NtOpenThread.no_oa_own */
    INIT_OA(oa);
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, &oa, &cid), ST_SUCCESS);
    if (h) CloseHandle(h);
    INIT_OA(oa);
    CHECKX(zot(&h, THREAD_QUERY_INFORMATION, &oa, &cid), ST_SUCCESS);
    if (h) CloseHandle(h);
    oa.ObjectName = &name;
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, &oa, &cid), ST_INVALID_PARAMETER_MIX);   /* a name and a client id */
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, &oa, NULL), ST_OBJECT_NAME_NOT_FOUND);
    oa.Length = 0;
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, &oa, NULL), ST_INVALID_PARAMETER);
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, NULL, NULL), ST_AV);                  /* Win11 26100: NULL oa faults */
    INIT_OA(oa);
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, &oa, NULL), ST_INVALID_PARAMETER_MIX);
    INIT_OA(oa); oa.ObjectName = &gname;
    arm_guard(guard_page);
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, &oa, &cid), ST_GUARD);
    INIT_OA(oa); oa.ObjectName = (US_ *)(ULONG_PTR)0x1000;
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, &oa, &cid), ST_AV);
    arm_guard(guard_page);
    CHECKX(ot(&h, THREAD_QUERY_INFORMATION, NULL, (CID_ *)guard_page), ST_GUARD);
    CHECKX(ot((HANDLE *)ro_page, THREAD_QUERY_INFORMATION, NULL, &cid), ST_AV);
}

/* ================================================================== Part 2 */
static void test_security_attributes_token(void)
{
    typedef NTSTATUS (WINAPI *qsat_t)(HANDLE, const US_ *, ULONG, void *, ULONG, ULONG *);
    qsat_t q = (qsat_t)ntn("QuerySecurityAttributesToken"), zq = (qsat_t)zwp("QuerySecurityAttributesToken");
    qsat_t raw = (qsat_t)emit_raw(3, N_QUERY_SEC_ATTR, 6);
    HANDLE tq = NULL, tdup = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tq));
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &tdup));
    BYTE buf[64]; ULONG ret = 0;
    memset(buf, 0xCC, sizeof buf);
    CHECKX(q(tq, NULL, 0, buf, sizeof buf, &ret), ST_SUCCESS);
    TSAI_ *info = (TSAI_ *)buf;
    CHECKX(ret, sizeof(TSAI_));
    CHECKX(info->Version, 1);
    CHECKX(info->AttributeCount, 0);
    CHECK(info->pAttributeV1 == NULL);
    US_ names[2]; INIT_US(names[0], L"WIN://SYSAPPID"); INIT_US(names[1], L"TSA://ProcUnique");
    CHECKX(zq((HANDLE)(LONG_PTR)-4, names, 2, buf, sizeof buf, &ret), ST_SUCCESS);
    CHECKX(raw((HANDLE)(LONG_PTR)-6, NULL, 0, buf, sizeof buf, &ret), ST_SUCCESS);
    ret = 0;
    CHECKX(q(tq, NULL, 0, buf, 4, &ret), ST_BUFFER_TOO_SMALL);
    CHECKX(ret, sizeof(TSAI_));
    CHECKX(q(tdup, NULL, 0, buf, sizeof buf, &ret), ST_ACCESS_DENIED);
    CHECKX(q(GetCurrentProcess(), NULL, 0, buf, sizeof buf, &ret), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(q(GetCurrentThread(), NULL, 0, buf, sizeof buf, &ret), ST_OBJECT_TYPE_MISMATCH);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECKX(q(ev, NULL, 0, buf, sizeof buf, &ret), ST_OBJECT_TYPE_MISMATCH);
    CloseHandle(ev);
    CHECKX(q((HANDLE)(ULONG_PTR)0x7FF0, NULL, 0, buf, sizeof buf, &ret), ST_INVALID_HANDLE);
    CHECKX(q(tq, NULL, 0, buf, sizeof buf, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(q(tq, NULL, 0, buf, sizeof buf, (ULONG *)guard_page), ST_GUARD);
    CHECKX(q(tq, NULL, 0, ro_page, 64, &ret), ST_AV);
    CHECKX(q(tq, NULL, 1, buf, sizeof buf, &ret), ST_AV);
    US_ gn = { 2, 2, (WCHAR *)guard_page };
    arm_guard(guard_page);
    CHECKX(q(tq, &gn, 1, buf, sizeof buf, &ret), ST_GUARD);
    CloseHandle(tq); CloseHandle(tdup);
}

static void test_port_info(void)
{
    typedef ULONG (WINAPI *qpi_t)(void);
    qpi_t q = (qpi_t)ntn("QueryPortInformationProcess"), zq = (qpi_t)zwp("QueryPortInformationProcess");
    CHECKX(q(), 0);   /* no debug port */
    CHECKX(zq(), 0);
    CHECKX(((qpi_t)emit_raw(4, N_QUERY_PORT_INFO, 0))(), 0);
}

static void test_wnf(void)
{
    typedef NTSTATUS (WINAPI *qn_t)(const ULONG64 *, ULONG, const void *, void *, ULONG);
    typedef NTSTATUS (WINAPI *up_t)(const ULONG64 *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    qn_t qn = (qn_t)ntn("QueryWnfStateNameInformation"), zqn = (qn_t)zwp("QueryWnfStateNameInformation");
    up_t up = (up_t)ntn("UpdateWnfStateData"), zup = (up_t)zwp("UpdateWnfStateData");
    const ULONG64 fg = 0x0D83063EA3BC7875ull;                                 /* WNF_SHEL foreground process */
    const ULONG64 temp = (0x31ull | (0x528ull << 21)) ^ 0x41C64E6DA3BC0074ull; /* version 1, temporary lifetime */
    const ULONG64 wk = (0x01ull | (0x528ull << 21)) ^ 0x41C64E6DA3BC0074ull;   /* a well-known name Titania does not keep */
    ULONG v = 7;
    CHECKX(qn(&fg, 0 /* WnfInfoStateNameExist */, NULL, &v, sizeof v), ST_SUCCESS); CHECKX(v, 1);
    CHECKX(zqn(&fg, 2 /* WnfInfoIsQuiescent */, NULL, &v, sizeof v), ST_SUCCESS); CHECKX(v, 1);
    CHECKX(qn(&fg, 1 /* WnfInfoSubscribersPresent */, NULL, &v, sizeof v), ST_SUCCESS);
    CHECKX(((qn_t)emit_raw(5, N_QUERY_WNF_NAME, 5))(&temp, 0, NULL, &v, sizeof v), ST_SUCCESS); CHECKX(v, 0);
    CHECKX(qn(&temp, 1, NULL, &v, sizeof v), ST_OBJECT_NAME_NOT_FOUND);
    CHECKX(qn(&fg, 3, NULL, &v, sizeof v), ST_INVALID_INFO_CLASS);
    CHECKX(qn(&fg, 0, NULL, &v, 8), ST_INFO_LENGTH_MISMATCH);
    CHECKX(qn(NULL, 0, NULL, &v, sizeof v), ST_AV);
    arm_guard(guard_page);
    CHECKX(qn((const ULONG64 *)guard_page, 0, NULL, &v, sizeof v), ST_GUARD);
    CHECKX(qn(&fg, 0, NULL, ro_page, sizeof v), ST_AV);
    arm_guard(guard_page);
    CHECKX(qn(&fg, 0, NULL, guard_page, sizeof v), ST_GUARD);

    DWORD data = 42;
    GUID type = { 0 };
    CHECKX(up(&fg, &data, sizeof data, NULL, NULL, 0, FALSE), ST_ACCESS_DENIED);
    CHECKX(zup(&wk, &data, sizeof data, &type, NULL, 0, FALSE), ST_ACCESS_DENIED);
    CHECKX(((up_t)emit_raw(6, N_UPDATE_WNF, 7))(&temp, &data, sizeof data, NULL, NULL, 0, FALSE), ST_OBJECT_NAME_NOT_FOUND);
    CHECKX(up(&temp, &data, 5000, NULL, NULL, 0, FALSE), ST_INVALID_PARAMETER);
    CHECKX(up(NULL, &data, sizeof data, NULL, NULL, 0, FALSE), ST_AV);
    arm_guard(guard_page);
    CHECKX(up(&temp, guard_page, 4, NULL, NULL, 0, FALSE), ST_GUARD);
    arm_guard(guard_page);
    CHECKX(up(&temp, &data, sizeof data, guard_page, NULL, 0, FALSE), ST_GUARD);
}

static void test_signing(void)
{
    typedef NTSTATUS (WINAPI *gcl_t)(HANDLE, ULONG *, BYTE *, BYTE *, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *scl_t)(ULONG, BYTE, const HANDLE *, ULONG, HANDLE);
    typedef NTSTATUS (WINAPI *csl_t)(BYTE, BYTE);
    typedef NTSTATUS (WINAPI *qsp_t)(const US_ *, const US_ *, const US_ *, ULONG, void *, ULONG *);
    gcl_t gcl = (gcl_t)ntn("GetCachedSigningLevel"), zgcl = (gcl_t)zwp("GetCachedSigningLevel");
    scl_t scl = (scl_t)ntn("SetCachedSigningLevel"), zscl = (scl_t)zwp("SetCachedSigningLevel");
    csl_t csl = (csl_t)ntn("CompareSigningLevels"), zcsl = (csl_t)zwp("CompareSigningLevels");
    qsp_t qsp = (qsp_t)ntn("QuerySecurityPolicy"), zqsp = (qsp_t)zwp("QuerySecurityPolicy");
    WCHAR exe[MAX_PATH];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    HANDLE f = CreateFileW(exe, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    ULONG flags = 0, tsz = 64, alg = 0; BYTE level = 0, thumb[64];
    CHECKX(gcl(f, &flags, &level, NULL, NULL, NULL), ST_NOT_FOUND);
    CHECKX(zgcl(f, &flags, &level, thumb, &tsz, &alg), ST_NOT_FOUND);
    CHECKX(((gcl_t)emit_raw(7, N_GET_CACHED_SL, 6))(f, &flags, &level, NULL, NULL, NULL), ST_NOT_FOUND);
    CHECKX(gcl(f, NULL, &level, NULL, NULL, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(gcl(f, &flags, guard_page, NULL, NULL, NULL), ST_GUARD);
    CHECKX(gcl(f, &flags, &level, thumb, NULL, NULL), ST_INVALID_PARAMETER);
    ULONG zsz = 0;
    CHECKX(gcl(f, &flags, &level, NULL, &zsz, NULL), ST_NOT_FOUND);
    CHECKX(gcl(f, &flags, &level, NULL, &tsz, NULL), ST_NOT_FOUND);
    CHECKX(gcl(f, &flags, &level, (BYTE *)(ULONG_PTR)0x1234, &tsz, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(gcl(f, &flags, &level, guard_page, &tsz, NULL), ST_GUARD);
    CHECKX(gcl(GetCurrentProcess(), &flags, &level, NULL, NULL, NULL), ST_OBJECT_TYPE_MISMATCH);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECKX(gcl(ev, &flags, &level, NULL, NULL, NULL), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(gcl((HANDLE)(ULONG_PTR)0x7FF0, &flags, &level, NULL, NULL, NULL), ST_INVALID_HANDLE);

    CHECKX(scl(0, 4, &f, 1, f), ST_NOT_SUPPORTED);
    CHECKX(zscl(0, 4, NULL, 0, f), ST_NOT_SUPPORTED);
    CHECKX(((scl_t)emit_raw(8, N_SET_CACHED_SL, 5))(0, 4, &f, 1, f), ST_NOT_SUPPORTED);
    CHECKX(scl(0, 0x20, &f, 1, f), ST_INVALID_PARAMETER);
    CHECKX(scl(0, 4, NULL, 1, f), ST_INVALID_PARAMETER);
    arm_guard(guard_page);
    CHECKX(scl(0, 4, (const HANDLE *)guard_page, 1, f), ST_GUARD);
    CHECKX(scl(0, 4, &ev, 1, f), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(scl(0, 4, &f, 1, GetCurrentProcess()), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(scl(0, 4, &f, 1, NULL), ST_INVALID_HANDLE);
    CloseHandle(ev); CloseHandle(f);

    CHECKX(csl(12, 8), ST_SUCCESS);
    CHECKX(zcsl(8, 8), ST_SUCCESS);
    CHECKX(csl(1, 8), ST_INVALID_IMAGE_HASH);
    CHECKX(((csl_t)emit_raw(9, N_COMPARE_SL, 2))(14, 12), ST_SUCCESS);
    CHECKX(csl(0x10, 0), ST_INVALID_PARAMETER);

    US_ pol, key, val;
    INIT_US(pol, L"SiPolicy"); INIT_US(key, L"Settings"); INIT_US(val, L"AnyValue");
    ULONG v = 0, vsz = sizeof v;
    CHECKX(qsp(&pol, &key, &val, 1 /* Ulong */, &v, &vsz), ST_NOT_FOUND);
    CHECKX(vsz, 0);
    vsz = sizeof v;
    CHECKX(zqsp(&pol, &key, &val, 0, &v, &vsz), ST_NOT_FOUND);
    CHECKX(((qsp_t)emit_raw(10, N_QUERY_SEC_POLICY, 6))(&pol, &key, &val, 2, NULL, &vsz), ST_NOT_FOUND);
    CHECKX(qsp(&pol, &key, &val, 7, &v, &vsz), ST_INVALID_PARAMETER);
    CHECKX(qsp(&pol, &key, &val, 1, &v, NULL), ST_AV);
    arm_guard(guard_page);
    CHECKX(qsp(&pol, &key, &val, 1, &v, (ULONG *)guard_page), ST_GUARD);
    CHECKX(qsp(NULL, &key, &val, 1, &v, &vsz), ST_AV);
    vsz = 16;
    CHECKX(qsp(&pol, &key, &val, 1, NULL, &vsz), ST_AV);
    CHECKX(qsp(&pol, &key, &val, 1, ro_page, &vsz), ST_AV);
}

static void test_interval_profile(void)
{
    typedef NTSTATUS (WINAPI *qip_t)(ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *sip_t)(ULONG, ULONG);
    qip_t q = (qip_t)ntn("QueryIntervalProfile"), zq = (qip_t)zwp("QueryIntervalProfile");
    sip_t s = (sip_t)ntp("NtSetIntervalProfile");
    ULONG v = 0;
    CHECKX(q(0, &v), ST_SUCCESS); CHECKX(v, 39063);   /* ProfileTime's default */
    CHECKX(zq(5, &v), ST_SUCCESS); CHECKX(v, 0);      /* never set */
    CHECKX(s(20000, 0), ST_SUCCESS);
    CHECKX(((qip_t)emit_raw(11, N_QUERY_INTERVAL, 2))(0, &v), ST_SUCCESS); CHECKX(v, 20000);
    CHECKX(q(0, NULL), ST_AV);
    CHECKX(q(0, (ULONG *)ro_page), ST_AV);
    arm_guard(guard_page);
    CHECKX(q(0, (ULONG *)guard_page), ST_GUARD);
}

static void test_private_namespaces(void)
{
    typedef NTSTATUS (WINAPI *pns_t)(HANDLE *, ACCESS_MASK, OA_ *, void *);
    typedef NTSTATUS (WINAPI *dpns_t)(HANDLE);
    typedef NTSTATUS (WINAPI *cm_t)(HANDLE *, ACCESS_MASK, OA_ *, BOOLEAN);
    pns_t cp = (pns_t)ntn("CreatePrivateNamespace"), zcp = (pns_t)zwp("CreatePrivateNamespace");
    pns_t op = (pns_t)ntp("NtOpenPrivateNamespace"), zop = (pns_t)ntp("ZwOpenPrivateNamespace");
    dpns_t dp = (dpns_t)ntn("DeletePrivateNamespace"), zdp = (dpns_t)zwp("DeletePrivateNamespace");
    cm_t cm = (cm_t)ntp("NtCreateMutant");
    HANDLE bd = CreateBoundaryDescriptorW(L"ac528_boundary", 0);
    CHECK(bd != NULL);
    HANDLE ns = NULL, ns2 = NULL, ns_q = NULL, ns_del = NULL, m = NULL;
    CHECKX(cp(&ns, MAXIMUM_ALLOWED, NULL, bd), ST_SUCCESS);
    CHECKX(zcp(&ns2, MAXIMUM_ALLOWED, NULL, bd), ST_OBJECT_NAME_COLLISION);          /* one creator */
    CHECKX(op(&ns2, MAXIMUM_ALLOWED, NULL, bd), ST_SUCCESS);                         /* no alias needed */
    /* access tracking: DIRECTORY_QUERY cannot delete or query security descriptor; DELETE can delete */
    CHECKX(op(&ns_q, 0x1 /* DIRECTORY_QUERY */, NULL, bd), ST_SUCCESS);
    CHECKX(dp(ns_q), ST_ACCESS_DENIED);
    {
        typedef NTSTATUS (WINAPI *qso_t)(HANDLE, DWORD, void *, ULONG, ULONG *);
        qso_t qso = (qso_t)ntp("NtQuerySecurityObject");
        BYTE sdb[512]; ULONG need = 0;
        CHECKX(qso(ns_q, DACL_SECURITY_INFORMATION, sdb, sizeof sdb, &need), ST_ACCESS_DENIED);
        CHECKX(qso(ns, DACL_SECURITY_INFORMATION, sdb, sizeof sdb, &need), ST_SUCCESS);
    }
    CHECKX(op(&ns_del, DELETE, NULL, bd), ST_SUCCESS);
    OA_ oa; INIT_OA(oa); US_ mn; INIT_US(mn, L"ac528_mutex");
    oa.RootDirectory = ns; oa.ObjectName = &mn;
    CHECKX(cm(&m, MUTANT_ALL_ACCESS, &oa, FALSE), ST_SUCCESS);
    if (m) CloseHandle(m);
    CHECKX(dp(ns_del), ST_SUCCESS);
    CHECKX(op(&m, MAXIMUM_ALLOWED, NULL, bd), ST_OBJECT_NAME_NOT_FOUND);             /* deleted: nobody opens it */
    CHECK(CloseHandle(ns_q));
    CHECK(CloseHandle(ns_del));
    CHECK(CloseHandle(ns));                                            /* the handle stayed open */
    CHECK(CloseHandle(ns2));
    CHECKX(((pns_t)emit_raw(12, N_CREATE_PNS, 4))(&ns, MAXIMUM_ALLOWED, NULL, bd), ST_SUCCESS);   /* a new namespace, same boundary */
    CHECKX(((dpns_t)emit_raw(13, N_DELETE_PNS, 1))(ns), ST_SUCCESS);
    CHECKX(zop(&m, MAXIMUM_ALLOWED, NULL, bd), ST_OBJECT_NAME_NOT_FOUND);
    CloseHandle(ns);
    /* an alias from the attributes' name: kernel32-style "alias\object" names reach it */
    INIT_OA(oa); US_ alias; INIT_US(alias, L"ac528a"); oa.ObjectName = &alias;
    CHECKX(cp(&ns, MAXIMUM_ALLOWED, &oa, bd), ST_SUCCESS);
    HANDLE mu = CreateMutexW(NULL, FALSE, L"ac528a\\m2");
    CHECK(mu != NULL);
    if (mu) CloseHandle(mu);
    CHECKX(dp(ns), ST_SUCCESS);
    CloseHandle(ns);
    /* DesiredAccess == 0 grants no DELETE right */
    CHECKX(cp(&ns, 0, NULL, bd), ST_SUCCESS);
    CHECKX(dp(ns), ST_ACCESS_DENIED);
    CloseHandle(ns);
    US_ balias; INIT_US(balias, L"a\\b"); oa.ObjectName = &balias;
    CHECKX(cp(&ns, 0, &oa, bd), ST_OBJECT_NAME_INVALID);

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECKX(zdp(ev), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(dp(GetCurrentProcess()), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(dp((HANDLE)(ULONG_PTR)0x7FF0), ST_INVALID_HANDLE);
    CloseHandle(ev);
    CHECKX(cp(&ns, 0, NULL, NULL), ST_INVALID_PARAMETER);
    CHECKX(cp((HANDLE *)ro_page, 0, NULL, bd), ST_AV);
    arm_guard(guard_page);
    CHECKX(cp(&ns, 0, NULL, guard_page), ST_GUARD);
    BYTE junk[64]; memset(junk, 0, sizeof junk);
    CHECKX(cp(&ns, 0, NULL, junk), ST_INVALID_PARAMETER);              /* not a boundary descriptor */
    DWORD bad_bd[8] = { 0x444E4254u, 1, 24, 0, 1, 0xFFFFFFFFu };
    CHECKX(cp(&ns, 0, NULL, bad_bd), ST_INVALID_PARAMETER);            /* 32-bit padded-size wrap */
    INIT_OA(oa); oa.SecurityDescriptor = guard_page;
    arm_guard(guard_page);
    CHECKX(cp(&ns, 0, &oa, bd), ST_GUARD);
    DeleteBoundaryDescriptor(bd);
}

static void test_timers(void)
{
    typedef NTSTATUS (WINAPI *cir_t)(HANDLE *, void *, ACCESS_MASK);
    typedef NTSTATUS (WINAPI *sir_t)(HANDLE, const LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *ct_t)(HANDLE *, ACCESS_MASK, OA_ *, int);
    typedef NTSTATUS (WINAPI *ste_t)(HANDLE, ULONG, void *, ULONG);
    typedef NTSTATUS (WINAPI *wso_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
    cir_t cir = (cir_t)ntp("NtCreateIRTimer");
    sir_t sir = (sir_t)ntn("SetIRTimer"), zsir = (sir_t)zwp("SetIRTimer");
    ct_t ct = (ct_t)ntp("NtCreateTimer");
    ste_t ste = (ste_t)ntn("SetTimerEx"), zste = (ste_t)zwp("SetTimerEx");
    wso_t wso = (wso_t)ntp("NtWaitForSingleObject");
    HANDLE ir = NULL, t = NULL;
    ULONG ir_id = 0;
    CHECKX(cir(&ir, NULL, TIMER_ALL_ACCESS), ST_INVALID_PARAMETER);
    CHECKX(cir(&ir, &ir_id, TIMER_ALL_ACCESS), ST_SUCCESS);
    CHECKX(ct(&t, TIMER_ALL_ACCESS, NULL, 0 /* NotificationTimer */), ST_SUCCESS);
    LARGE_INTEGER soon = { .QuadPart = -100000 }, later = { .QuadPart = -100000000 }, wait2s = { .QuadPart = -20000000 },
                  wait50 = { .QuadPart = -500000 };
    CHECKX(sir(ir, &soon), ST_SUCCESS);
    CHECKX(wso(ir, FALSE, &wait2s), ST_SUCCESS);
    CHECKX(zsir(ir, &later), ST_SUCCESS);
    CHECKX(((sir_t)emit_raw(14, N_SET_IRTIMER, 2))(ir, NULL), ST_SUCCESS);   /* cancelled */
    CHECKX(wso(ir, FALSE, &wait50), ST_TIMEOUT);
    CHECKX(sir(t, &soon), ST_OBJECT_TYPE_MISMATCH);                        /* a legacy timer */
    CHECKX(sir(GetCurrentProcess(), &soon), ST_OBJECT_TYPE_MISMATCH);
    CHECKX(sir((HANDLE)(ULONG_PTR)0x7FF0, NULL), ST_INVALID_HANDLE);
    CHECKX(sir(ir, (const LARGE_INTEGER *)(ULONG_PTR)0x1000), ST_AV);
    arm_guard(guard_page);
    CHECKX(sir(ir, (const LARGE_INTEGER *)guard_page), ST_GUARD);
    HANDLE ir_q = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), ir, GetCurrentProcess(), &ir_q, TIMER_QUERY_STATE, FALSE, 0));
    CHECKX(sir(ir_q, &soon), ST_ACCESS_DENIED);
    CloseHandle(ir_q);

    BOOLEAN prev = 7;
    TSCTI_ ti; memset(&ti, 0, sizeof ti);
    CHECK(sizeof ti == (sizeof(void *) == 8 ? 48 : 32));
    ti.DueTime = -100000; ti.PreviousState = &prev; ti.TolerableDelay = 5;
    CHECKX(ste(t, 0, &ti, sizeof ti), ST_SUCCESS);
    CHECKX(prev, 0);
    CHECKX(wso(t, FALSE, &wait2s), ST_SUCCESS);
    ti.DueTime = -100000000; ti.PreviousState = NULL;
    CHECKX(zste(t, 0, &ti, sizeof ti), ST_SUCCESS);
    DWORD wake[8] = { 0 /* Version */, 1 /* POWER_REQUEST_CONTEXT_SIMPLE_STRING */ };
    ti.WakeContext = wake;
    CHECKX(((ste_t)emit_raw(15, N_SET_TIMER_EX, 4))(t, 0, &ti, sizeof ti), ST_TIMER_RESUME_IGNORED);
    ti.WakeContext = NULL;
    CHECKX(ste(t, 1, &ti, sizeof ti), ST_INVALID_INFO_CLASS);
    CHECKX(ste(t, 0, &ti, sizeof ti - 4), ST_INFO_LENGTH_MISMATCH);
    CHECKX(ste(t, 0, NULL, sizeof ti), ST_AV);
    arm_guard(guard_page);
    CHECKX(ste(t, 0, guard_page, sizeof ti), ST_GUARD);
    ti.PreviousState = (BOOLEAN *)ro_page;
    CHECKX(ste(t, 0, &ti, sizeof ti), ST_AV);
    ti.PreviousState = NULL; ti.WakeContext = (void *)(ULONG_PTR)0x1000;
    CHECKX(ste(t, 0, &ti, sizeof ti), ST_AV);
    ti.WakeContext = NULL; ti.Period = 0x80000000u;
    CHECKX(ste(t, 0, &ti, sizeof ti), ST_INVALID_PARAMETER);
    ti.Period = 0;
    CHECKX(ste(ir, 0, &ti, sizeof ti), ST_OBJECT_TYPE_MISMATCH);           /* an IRTimer */
    CHECKX(ste(GetCurrentProcess(), 0, &ti, sizeof ti), ST_OBJECT_TYPE_MISMATCH);
    CloseHandle(ir); CloseHandle(t);
}

int main(void)
{
    nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    stub_mem = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    guard_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    rw_guard = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(stub_mem && ro_page && guard_page && rw_guard);
    if (!stub_mem || !ro_page || !guard_page || !rw_guard) return 1;

    test_table();
    test_wfmo32();
    test_trace_event();
    test_sysinfo_ex_access();
    test_security_object_access();
    test_debug_control();
    test_guard_tokens();
    test_guard_ports();
    test_guard_scatter();
    test_thread_oa();
    test_security_attributes_token();
    test_port_info();
    test_wnf();
    test_signing();
    test_interval_profile();
    test_private_namespaces();
    test_timers();

    if (fails) { printf("FAILED: %d\n", fails); return 1; }
    printf("AC_SYSCALLS_528 OK\n");
    return 0;
}
