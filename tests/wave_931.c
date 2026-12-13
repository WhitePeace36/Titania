/* Wave 931 dual-arch regression test: Win11 10.0.26100 parity for
 *   1. NtSystemDebugControl (x64 & WoW64 cmd 0..64 x null0/buf48/unmapped48 + privileged cmd=29)
 *   2. NtSetSystemInformation (Win11 26100 cls 0..255 x64/WoW64 class/length/probe/priv buckets)
 *   3. UEFI / SystemEnv (NtEnumerateSystemEnvironmentValuesEx, NtQuerySystemEnvironmentValueEx,
 *      NtSetSystemEnvironmentValueEx privilege vs probe ordering + traversal security)
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKX(e, want) do { ULONG v_ = (ULONG)(e), w_ = (ULONG)(want); if (v_ != w_) { fprintf(stderr, "FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, v_, w_); fails++; } } while (0)

#define ST_OK                   ((NTSTATUS)0x00000000)
#define ST_UNSUCCESSFUL         ((NTSTATUS)0xC0000001)
#define ST_NOT_IMPLEMENTED      ((NTSTATUS)0xC0000002)
#define ST_INVALID_INFO_CLASS   ((NTSTATUS)0xC0000003)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_ACCESS_DENIED        ((NTSTATUS)0xC0000022)
#define ST_PRIVILEGE_NOT_HELD   ((NTSTATUS)0xC0000061)
#define ST_NOT_SUPPORTED        ((NTSTATUS)0xC00000BB)
#define ST_INVALID_BUFFER_SIZE  ((NTSTATUS)0xC0000206)
#define ST_DEBUGGER_INACTIVE    ((NTSTATUS)0xC0000354)

typedef NTSTATUS (WINAPI *adj_t)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
typedef NTSTATUS (WINAPI *sdc_t)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *ssi_t)(ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *esevx_t)(ULONG, void *, ULONG *);
typedef NTSTATUS (WINAPI *qsevx_t)(const UNICODE_STRING *, const GUID *, void *, ULONG *, ULONG *);
typedef NTSTATUS (WINAPI *ssevx_t)(const UNICODE_STRING *, const GUID *, const void *, ULONG, ULONG);

static HMODULE nt;
static adj_t pAdj;
static void *unmapped;

static BOOL set_priv(ULONG luid, BOOL on)
{
    BOOLEAN was = FALSE;
    return pAdj && pAdj(luid, on ? TRUE : FALSE, FALSE, &was) == ST_OK;
}

static void init_us(UNICODE_STRING *u, const WCHAR *s)
{
    USHORT n = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = n;
    u->MaximumLength = (USHORT)(n + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static void test_sysdbg(void)
{
    sdc_t pSDC = (sdc_t)(void *)GetProcAddress(nt, "NtSystemDebugControl");
    CHECK(pSDC != NULL);
    if (!pSDC) return;

    set_priv(20 /* SeDebugPrivilege */, FALSE);
    BYTE buf48[48] = { 0 };
    ULONG rl = 0xdeadbeefu;

    for (ULONG cmd = 0; cmd <= 64; cmd++) {
        NTSTATUS want;
#ifdef _WIN64
        want = (cmd == 29 || cmd == 37) ? ST_ACCESS_DENIED : ST_DEBUGGER_INACTIVE;
#else
        if (cmd == 29) want = ST_INFO_LENGTH_MISMATCH;
        else if (cmd == 6 || (cmd >= 21 && cmd <= 36)) want = ST_DEBUGGER_INACTIVE;
        else want = ST_NOT_IMPLEMENTED;
#endif
        CHECKX(pSDC(cmd, NULL, 0, NULL, 0, &rl), want);
        CHECKX(pSDC(cmd, buf48, 48, NULL, 0, &rl), want);
        CHECKX(pSDC(cmd, unmapped, 48, NULL, 0, &rl), want);
    }

#ifdef _WIN64
    if (set_priv(20, TRUE)) {
        CHECKX(pSDC(29, NULL, 0, NULL, 0, NULL), ST_INFO_LENGTH_MISMATCH);
        CHECKX(pSDC(29, unmapped, 48, NULL, 0, NULL), ST_ACCESS_VIOLATION);
        CHECKX(pSDC(29, buf48, 48, NULL, 0, NULL), ST_DEBUGGER_INACTIVE);
        set_priv(20, FALSE);
    }
#else
    CHECKX(pSDC(29, buf48, 28, NULL, 0, NULL), ST_ACCESS_DENIED);
    if (set_priv(20, TRUE)) {
        CHECKX(pSDC(29, unmapped, 28, NULL, 0, NULL), ST_ACCESS_VIOLATION);
        CHECKX(pSDC(29, buf48, 28, NULL, 0, NULL), ST_DEBUGGER_INACTIVE);
        set_priv(20, FALSE);
    }
#endif
}

static void check_ssi3(ssi_t pSSI, ULONG cls, NTSTATUS w0, NTSTATUS w1, NTSTATUS w4)
{
    CHECKX(pSSI(cls, NULL, 0), w0);
    CHECKX(pSSI(cls, unmapped, 1), w1);
    CHECKX(pSSI(cls, unmapped, 4), w4);
}

static void test_setsysinfo(void)
{
    ssi_t pSSI = (ssi_t)(void *)GetProcAddress(nt, "NtSetSystemInformation");
    CHECK(pSSI != NULL);
    if (!pSSI) return;

    static const ULONG dis[] = { 5, 7, 10, 12, 13 };
    for (size_t i = 0; i < sizeof dis / sizeof dis[0]; i++) set_priv(dis[i], FALSE);

    /* Common across x64 & x86 */
    check_ssi3(pSSI, 0,   ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 42,  ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 9,   ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_ACCESS_DENIED);
    check_ssi3(pSSI, 21,  ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH);
    check_ssi3(pSSI, 28,  ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH);
    check_ssi3(pSSI, 30,  ST_PRIVILEGE_NOT_HELD, ST_PRIVILEGE_NOT_HELD, ST_PRIVILEGE_NOT_HELD);
    check_ssi3(pSSI, 31,  ST_INVALID_PARAMETER, ST_INVALID_PARAMETER, ST_ACCESS_VIOLATION);
    check_ssi3(pSSI, 39,  ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_PRIVILEGE_NOT_HELD);
    check_ssi3(pSSI, 47,  ST_NOT_IMPLEMENTED, ST_NOT_IMPLEMENTED, ST_NOT_IMPLEMENTED);
    check_ssi3(pSSI, 51,  ST_ACCESS_DENIED, ST_ACCESS_DENIED, ST_ACCESS_DENIED);
    check_ssi3(pSSI, 72,  ST_INVALID_PARAMETER, ST_INVALID_PARAMETER, ST_INVALID_PARAMETER);
    check_ssi3(pSSI, 80,  ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_ACCESS_VIOLATION);
    check_ssi3(pSSI, 113, ST_UNSUCCESSFUL, ST_UNSUCCESSFUL, ST_UNSUCCESSFUL);
    check_ssi3(pSSI, 168, ST_ACCESS_DENIED, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH);
    check_ssi3(pSSI, 246, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_PRIVILEGE_NOT_HELD);

    /* Architecture-specific classes */
#ifdef _WIN64
    check_ssi3(pSSI, 26,  ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH);
    check_ssi3(pSSI, 46,  ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH);
    check_ssi3(pSSI, 69,  ST_NOT_SUPPORTED, ST_NOT_SUPPORTED, ST_NOT_SUPPORTED);
    check_ssi3(pSSI, 74,  ST_NOT_IMPLEMENTED, ST_NOT_IMPLEMENTED, ST_NOT_IMPLEMENTED);
    check_ssi3(pSSI, 79,  ST_ACCESS_DENIED, ST_ACCESS_DENIED, ST_ACCESS_DENIED);
    check_ssi3(pSSI, 84,  ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 109, ST_INVALID_BUFFER_SIZE, ST_INVALID_BUFFER_SIZE, ST_INVALID_BUFFER_SIZE);
    check_ssi3(pSSI, 111, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_ACCESS_DENIED);
    check_ssi3(pSSI, 126, ST_PRIVILEGE_NOT_HELD, ST_PRIVILEGE_NOT_HELD, ST_PRIVILEGE_NOT_HELD);
    check_ssi3(pSSI, 155, ST_OK, ST_OK, ST_OK);
    check_ssi3(pSSI, 177, ST_OK, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH);
    check_ssi3(pSSI, 190, ST_INFO_LENGTH_MISMATCH, ST_ACCESS_DENIED, ST_ACCESS_DENIED);
    check_ssi3(pSSI, 191, ST_PRIVILEGE_NOT_HELD, ST_INVALID_PARAMETER, ST_INVALID_PARAMETER);
    check_ssi3(pSSI, 224, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_ACCESS_VIOLATION);
    check_ssi3(pSSI, 245, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_PRIVILEGE_NOT_HELD);
#else
    check_ssi3(pSSI, 26,  ST_PRIVILEGE_NOT_HELD, ST_PRIVILEGE_NOT_HELD, ST_PRIVILEGE_NOT_HELD);
    check_ssi3(pSSI, 46,  ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_ACCESS_VIOLATION);
    check_ssi3(pSSI, 69,  ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 84,  ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH, ST_INFO_LENGTH_MISMATCH);
    check_ssi3(pSSI, 109, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 155, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 177, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 190, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 191, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
    check_ssi3(pSSI, 245, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS, ST_INVALID_INFO_CLASS);
#endif

    /* Functional privileged classes (cls 28 & 80) */
    BYTE b8[8] = { 0 };
    CHECKX(pSSI(28, b8, 8), ST_PRIVILEGE_NOT_HELD);
    if (set_priv(12, TRUE)) {
        CHECKX(pSSI(28, b8, 8), ST_OK);
        set_priv(12, FALSE);
    }
    CHECKX(pSSI(80, b8, 4), ST_PRIVILEGE_NOT_HELD);
    if (set_priv(13, TRUE)) {
        CHECKX(pSSI(80, b8, 4), ST_OK);
        set_priv(13, FALSE);
    }
}

static void test_uefi_env(void)
{
    esevx_t pESEVX = (esevx_t)(void *)GetProcAddress(nt, "NtEnumerateSystemEnvironmentValuesEx");
    qsevx_t pQSEVX = (qsevx_t)(void *)GetProcAddress(nt, "NtQuerySystemEnvironmentValueEx");
    ssevx_t pSSEVX = (ssevx_t)(void *)GetProcAddress(nt, "NtSetSystemEnvironmentValueEx");
    CHECK(pESEVX && pQSEVX && pSSEVX);
    if (!pESEVX || !pQSEVX || !pSSEVX) return;

    set_priv(22 /* SeSystemEnvironmentPrivilege */, FALSE);
    BYTE buf[64] = { 0 };
    ULONG len = 0;
    GUID g = { 0 };
    UNICODE_STRING nm, trav;
    init_us(&nm, L"Wave931Dummy");
    init_us(&trav, L"../etc/passwd");

    /* NtEnumerateSystemEnvironmentValuesEx: priv checked before info_class */
    len = 0;
    CHECKX(pESEVX(99, NULL, &len), ST_PRIVILEGE_NOT_HELD);
    len = sizeof buf;
    CHECKX(pESEVX(99, buf, &len), ST_PRIVILEGE_NOT_HELD);

    /* NtQuerySystemEnvironmentValueEx: priv checked before probing name/guid/buf */
    len = sizeof buf;
    CHECKX(pQSEVX(NULL, &g, buf, &len, NULL), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pQSEVX(&nm, NULL, buf, &len, NULL), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pQSEVX(&nm, &g, unmapped, &len, NULL), ST_PRIVILEGE_NOT_HELD);

    /* NtSetSystemEnvironmentValueEx: name/guid probed before priv, value probed after priv */
    CHECKX(pSSEVX(NULL, &g, NULL, 0, 0), ST_ACCESS_VIOLATION);
    CHECKX(pSSEVX(&nm, NULL, NULL, 0, 0), ST_ACCESS_VIOLATION);
    CHECKX(pSSEVX(&nm, &g, NULL, 0, 0), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pSSEVX(&nm, &g, unmapped, 4, 0), ST_PRIVILEGE_NOT_HELD);

    if (set_priv(22, TRUE)) {
        len = 0;
        CHECKX(pESEVX(99, NULL, &len), ST_INVALID_PARAMETER);
        len = sizeof buf;
        CHECKX(pQSEVX(NULL, &g, buf, &len, NULL), ST_ACCESS_VIOLATION);
        CHECKX(pQSEVX(&nm, NULL, buf, &len, NULL), ST_ACCESS_VIOLATION);
        CHECKX(pQSEVX(&nm, &g, unmapped, &len, NULL), ST_ACCESS_VIOLATION);
        CHECKX(pQSEVX(&trav, &g, buf, &len, NULL), ST_INVALID_PARAMETER);
        CHECKX(pSSEVX(&nm, &g, unmapped, 4, 0), ST_ACCESS_VIOLATION);
        set_priv(22, FALSE);
    }
}

int main(void)
{
    nt = GetModuleHandleA("ntdll.dll");
    pAdj = (adj_t)(void *)GetProcAddress(nt, "RtlAdjustPrivilege");
    unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(nt && pAdj && unmapped);
    if (!nt || !pAdj || !unmapped) return 1;

    test_sysdbg();
    test_setsysinfo();
    test_uefi_env();

    VirtualFree(unmapped, 0, MEM_RELEASE);
    if (fails) { printf("WAVE_931 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_931 OK\n");
    return 0;
}
