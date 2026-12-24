/* Wave 1280: Windows 11 24H2 (10.0.26100) ntdll.dll SSN table parity & fast default dispatch check.
 * Verifies:
 *  1. Authentic Win11 24H2 (26100) SSNs on both Nt* and Zw* exports below and above 0x0065
 *     (including Win11-added syscalls placed in their real alphabetical slots 0x0063..0x01e8).
 *  2. Full 489-entry contiguous Zw* RVA ordering (0x0000..0x01e8) and strict alphabetical order
 *     for 0x0063..0x01e8 on x64.
 *  3. Direct raw syscall dispatch (x64 `syscall` via SUD / i386 WOW64 `call fs:[0xC0]`) using the
 *     Win11 24H2 SSNs read from ntdll stubs, plus STATUS_INVALID_SYSTEM_SERVICE for 0x01e9.
 *  4. Default dispatch stays fast user-space (SystemCall == 1, table-page jump; NOT TITANIA_NATIVE_STUBS).
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS                ((NTSTATUS_)0x00000000L)
#define ST_ACCESS_VIOLATION       ((NTSTATUS_)0xC0000005L)
#define ST_INVALID_HANDLE         ((NTSTATUS_)0xC0000008L)
#define ST_INVALID_SYSTEM_SERVICE ((NTSTATUS_)0xC000001CL)

static DWORD read_stub_ssn(const unsigned char *p)
{
    DWORD ssn = 0xFFFFFFFFu;
    if (!p) return ssn;
#ifdef _WIN64
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)
        memcpy(&ssn, p + 4, 4);
#else
    if (p[0] == 0xB8)
        memcpy(&ssn, p + 1, 4);
#endif
    return ssn;
}

static void *emit_raw_stub(unsigned char *buf, size_t slot, DWORD ssn, int nargs)
{
    unsigned char *dst = buf + slot * 32;
#ifdef _WIN64
    (void)nargs;
    unsigned char b[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0x0F, 0x05, 0xC3 };
    memcpy(b + 4, &ssn, 4);
#else
    unsigned char b[] = { 0xB8, 0, 0, 0, 0, 0x64, 0xFF, 0x15, 0xC0, 0, 0, 0, 0xC2, 0, 0 };
    memcpy(b + 1, &ssn, 4);
    b[13] = (unsigned char)(4 * nargs);
#endif
    memcpy(dst, b, sizeof b);
    FlushInstructionCache(GetCurrentProcess(), dst, sizeof b);
    return dst;
}

#ifdef _WIN64
typedef struct { const char *name; DWORD rva; } zw_ent_t;
static int cmp_zw_rva(const void *a, const void *b)
{
    DWORD ra = ((const zw_ent_t *)a)->rva, rb = ((const zw_ent_t *)b)->rva;
    return ra < rb ? -1 : ra > rb ? 1 : 0;
}
#endif

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return 1;

    /* WOW64's stubs have wow64cpu's number in the high half (RUN21 q1440.stub.bytes: NtClose B8 0F 00 03 00) */
#ifdef _WIN64
#define WOW_HIGH(n) 0
#else
#define WOW_HIGH(n) ((DWORD)(n) << 16)
#endif
    static const struct { const char *base; DWORD ssn; } kWin26100[] = {
        /* Core syscalls <= 0x0065 */
        { "SetInformationThread",              0x000d },
        { "Close",                             WOW_HIGH(3) | 0x000f },
        { "AllocateVirtualMemory",             0x0018 },
        { "QueryInformationProcess",           0x0019 },
        { "QueryVirtualMemory",                0x0023 },
        { "TerminateProcess",                  WOW_HIGH(7) | 0x002c },
        { "OpenFile",                          0x0033 },
        { "DelayExecution",                    WOW_HIGH(6) | 0x0034 },
        { "QuerySystemInformation",            0x0036 },
        { "ProtectVirtualMemory",              0x0050 },
        { "CreateFile",                        0x0055 },
        /* Boundary & Win11 24H2 (26100) shifted syscalls >= 0x006d */
        { "AdjustTokenClaimsAndDeviceGroups",  0x006d },
        { "AlertMultipleThreadByThreadId",     0x006e },
        { "AlertResumeThread",                 0x006f },
        { "AlertThread",                       0x0070 },
        { "AlertThreadByThreadId",             0x0071 },
        { "AlertThreadByThreadIdEx",           0x0072 },
        { "AllocateLocallyUniqueId",           0x0073 },
        { "CreateIoRing",                      0x00b3 },
        { "CreateThreadEx",                    0x00c9 },
        { "CreateUserProcess",                 0x00d1 },
        { "GetContextThread",                  0x00fb },
        { "GetNextProcess",                    0x0100 },
        { "GetNextThread",                     0x0101 },
        { "LoadKey3",                          0x0112 },
        { "QueryIoRingCapabilities",           0x015f },
        { "RaiseException",                    0x0174 },
        { "ReadVirtualMemoryEx",               0x0177 },
        { "SetContextThread",                  0x019a },
        { "SetEventEx",                        0x01a1 },
        { "SubmitIoRing",                      0x01cc },
        { "SuspendThread",                     0x01cf },
        { "UpdateWnfStateData",                0x01e1 },
        { "WaitForKeyedEvent",                 0x01e5 },
        { "WaitLowEventPair",                  0x01e8 },
    };

    for (size_t i = 0; i < sizeof kWin26100 / sizeof kWin26100[0]; i++) {
        char ntname[64], zwname[64];
        snprintf(ntname, sizeof ntname, "Nt%s", kWin26100[i].base);
        snprintf(zwname, sizeof zwname, "Zw%s", kWin26100[i].base);
        const unsigned char *pn = (const unsigned char *)GetProcAddress(nt, ntname);
        const unsigned char *pz = (const unsigned char *)GetProcAddress(nt, zwname);
        CHECK(pn != NULL && pz != NULL, "exports %s/%s present", ntname, zwname);
        if (!pn || !pz) continue;
        DWORD sn = read_stub_ssn(pn);
        DWORD sz = read_stub_ssn(pz);
        CHECK(sn == kWin26100[i].ssn, "%s SSN = 0x%04lx, want 0x%04lx",
              ntname, (unsigned long)sn, (unsigned long)kWin26100[i].ssn);
        CHECK(sz == kWin26100[i].ssn, "%s SSN = 0x%04lx, want 0x%04lx",
              zwname, (unsigned long)sz, (unsigned long)kWin26100[i].ssn);
#ifdef _WIN64
        CHECK(pn == pz, "%s == %s stub address", ntname, zwname);
#endif
    }

#ifdef _WIN64
    /* 1. Verify default fast user-space dispatch (NOT TITANIA_NATIVE_STUBS=1) */
    {
        ULONG sc_mode = *(volatile ULONG *)0x7FFE0308;
        CHECK(sc_mode == 1, "KUSER_SHARED_DATA.SystemCall == 1 (fast user-space default), got %lu",
              (unsigned long)sc_mode);
        const unsigned char *pClose = (const unsigned char *)GetProcAddress(nt, "NtClose");
        CHECK(pClose != NULL && pClose[0x15] == 0xEB && pClose[0x16] == 0x01 &&
              pClose[0x18] == 0xFF && pClose[0x19] == 0x24 && pClose[0x1A] == 0x25,
              "NtClose stub uses fast user-space jump table (not native SUD int 2e trap)");
    }

    /* 2. Verify all 489 Zw* exports are contiguous SSNs 0..488 and alphabetical from 0x0063..0x01e8 */
    {
        const unsigned char *base = (const unsigned char *)nt;
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
        const IMAGE_NT_HEADERS *nth = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
        const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(
            base + nth->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
        const WORD  *ords  = (const WORD  *)(base + ed->AddressOfNameOrdinals);
        const DWORD *funcs = (const DWORD *)(base + ed->AddressOfFunctions);

        zw_ent_t *zws = (zw_ent_t *)calloc(ed->NumberOfNames, sizeof(zw_ent_t));
        size_t nz = 0;
        for (DWORD i = 0; i < ed->NumberOfNames; i++) {
            const char *nm = (const char *)(base + names[i]);
            if (nm[0] == 'Z' && nm[1] == 'w') {
                zws[nz].name = nm;
                zws[nz].rva = funcs[ords[i]];
                nz++;
            }
        }
        qsort(zws, nz, sizeof(zw_ent_t), cmp_zw_rva);
        CHECK(nz == 489, "ntdll Zw* count == 489, got %u", (unsigned)nz);
        int bad_ssn = 0, bad_alpha = 0;
        for (size_t i = 0; i < nz; i++) {
            const unsigned char *p = base + zws[i].rva;
            DWORD ssn = 0xFFFFFFFFu;
            if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)
                memcpy(&ssn, p + 4, 4);
            else if (p[0] == 0xB8 && !strcmp(zws[i].name, "ZwQuerySystemTime"))
                memcpy(&ssn, p + 1, 4);
            if (ssn != (DWORD)i) bad_ssn++;
            if (i >= 0x0064 && strcmp(zws[i - 1].name, zws[i].name) >= 0) bad_alpha++;
        }
        CHECK(bad_ssn == 0, "all 489 Zw* stubs match contiguous SSNs 0..488 (bad=%d)", bad_ssn);
        CHECK(bad_alpha == 0, "Zw* 0x0063..0x01e8 strictly alphabetical (bad=%d)", bad_alpha);
        free(zws);
    }
#endif

    /* 3. Direct raw syscall invocation using the SSNs read from ntdll stubs (both <=0x65 and >0x6e) */
    {
        unsigned char *rwx = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT,
                                                           PAGE_EXECUTE_READWRITE);
        CHECK(rwx != NULL, "VirtualAlloc RWX");
        if (rwx) {
            DWORD s_close = read_stub_ssn((const unsigned char *)GetProcAddress(nt, "NtClose"));
            DWORD s_luid  = read_stub_ssn((const unsigned char *)GetProcAddress(nt, "NtAllocateLocallyUniqueId"));
            DWORD s_gnp   = read_stub_ssn((const unsigned char *)GetProcAddress(nt, "NtGetNextProcess"));
            DWORD s_wke   = read_stub_ssn((const unsigned char *)GetProcAddress(nt, "NtWaitForKeyedEvent"));

            typedef NTSTATUS_ (WINAPI *fn_close_t)(HANDLE);
            typedef NTSTATUS_ (WINAPI *fn_luid_t)(LUID *);
            typedef NTSTATUS_ (WINAPI *fn_gnp_t)(HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE *);
            typedef NTSTATUS_ (WINAPI *fn_wke_t)(HANDLE, void *, BOOLEAN, LARGE_INTEGER *);
            typedef NTSTATUS_ (WINAPI *fn_zero_t)(void);

            fn_close_t raw_close = (fn_close_t)emit_raw_stub(rwx, 0, s_close, 1);
            fn_luid_t  raw_luid  = (fn_luid_t)emit_raw_stub(rwx, 1, s_luid, 1);
            fn_gnp_t   raw_gnp   = (fn_gnp_t)emit_raw_stub(rwx, 2, s_gnp, 5);
            fn_wke_t   raw_wke   = (fn_wke_t)emit_raw_stub(rwx, 3, s_wke, 4);
            fn_zero_t  raw_oor   = (fn_zero_t)emit_raw_stub(rwx, 4, sizeof(void *) == 8 ? 0x01e9 : 0x01fd, 0);

            CHECK(raw_close((HANDLE)(ULONG_PTR)0x7FFFFFF0) == ST_INVALID_HANDLE,
                  "raw NtClose(bad) -> STATUS_INVALID_HANDLE");
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(ev != NULL && raw_close(ev) == ST_SUCCESS, "raw NtClose(event) -> STATUS_SUCCESS");

            LUID luid = { 0, 0 };
            CHECK(raw_luid(&luid) == ST_SUCCESS && (luid.LowPart || luid.HighPart),
                  "raw NtAllocateLocallyUniqueId (0x0073) -> STATUS_SUCCESS");

            HANDLE ph = NULL;
            CHECK(raw_gnp(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 0, &ph) == ST_SUCCESS && ph != NULL,
                  "raw NtGetNextProcess (0x0100) -> STATUS_SUCCESS");
            if (ph) CHECK(raw_close(ph) == ST_SUCCESS, "raw NtClose(next proc) -> STATUS_SUCCESS");

            CHECK(raw_wke((HANDLE)(INT_PTR)-1, NULL, FALSE, (LARGE_INTEGER *)(ULONG_PTR)0x100) == ST_ACCESS_VIOLATION,
                  "raw NtWaitForKeyedEvent (0x01e5, bad timeout) -> STATUS_ACCESS_VIOLATION");

            /* 32-bit: 0x01e9..0x01fc are the NtWow64 calls; WOW64 answers STATUS_ACCESS_VIOLATION past them
             * (tests/win_oracle/q1440: "q1440.ssn.gate.1FD OK 0xC0000005") */
            CHECK(raw_oor() == (sizeof(void *) == 8 ? ST_INVALID_SYSTEM_SERVICE : ST_ACCESS_VIOLATION),
                  "raw SSN past the last one");

            VirtualFree(rwx, 0, MEM_RELEASE);
        }
    }

    if (!g_fail) {
        printf("WAVE_1280_SSN_26100 OK\n");
        return 0;
    }
    fprintf(stderr, "WAVE_1280_SSN_26100 FAILED (%d failures)\n", g_fail);
    return 1;
}
