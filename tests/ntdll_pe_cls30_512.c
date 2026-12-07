/*
 * Topic 512: Pure Windows 10 ntdll.dll parity:
 *   1. LdrGetProcedureAddressEx & LdrGetProcedureAddressForCaller
 *   2. RtlImageNtHeaderEx & fault-safe RtlImageNtHeader
 *   3. CsrGetProcessId
 *   4. Synthetic PE header parity in builtin_headers() (ntdll.dll, kernel32.dll)
 *   5. NtQueryInformationProcess(cls=30, ProcessDebugObjectHandle) *ReturnLength == 0 on
 *      STATUS_PORT_NOT_SET + sibling audit (cls=7, 31, 36, 52)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STRING_;

#define ST_SUCCESS              ((NTSTATUS)0x00000000)
#define ST_INFO_LEN_MISMATCH    ((NTSTATUS)0xC0000004)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000D)
#define ST_PROCEDURE_NOT_FOUND  ((NTSTATUS)0xC000007A)
#define ST_INVALID_IMAGE_FORMAT ((NTSTATUS)0xC000007B)
#define ST_DLL_NOT_FOUND        ((NTSTATUS)0xC0000135)
#define ST_ORDINAL_NOT_FOUND    ((NTSTATUS)0xC0000138)
#define ST_PORT_NOT_SET         ((NTSTATUS)0xC0000353)

typedef NTSTATUS (WINAPI *LdrGetProcedureAddress_t)(HMODULE, const ANSI_STRING_ *, ULONG, void **);
typedef NTSTATUS (WINAPI *LdrGetProcedureAddressEx_t)(HMODULE, const ANSI_STRING_ *, ULONG, void **, ULONG);
typedef NTSTATUS (WINAPI *LdrGetProcedureAddressForCaller_t)(HMODULE, const ANSI_STRING_ *, ULONG, void **, ULONG, void *);
typedef NTSTATUS (WINAPI *RtlImageNtHeaderEx_t)(ULONG, void *, ULONGLONG, IMAGE_NT_HEADERS **);
typedef IMAGE_NT_HEADERS *(WINAPI *RtlImageNtHeader_t)(void *);
typedef HANDLE (WINAPI *CsrGetProcessId_t)(void);
typedef NTSTATUS (WINAPI *NtQueryInformationProcess_t)(HANDLE, int, void *, ULONG, ULONG *);

static int g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static WORD find_export_ordinal(HMODULE mod, const char *target_name)
{
    const BYTE *base = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!rva) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(base + rva);
    const DWORD *names = (const DWORD *)(base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(base + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nm = (const char *)(base + names[i]);
        if (strcmp(nm, target_name) == 0)
            return (WORD)(ed->Base + ords[i]);
    }
    return 0;
}

static void test_ldr_get_proc_ex(HMODULE nt, HMODULE k32, void *ro_page, void *noacc_page)
{
    LdrGetProcedureAddress_t pLdrGpa = (LdrGetProcedureAddress_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    LdrGetProcedureAddressEx_t pLdrGpaEx = (LdrGetProcedureAddressEx_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddressEx");
    LdrGetProcedureAddressForCaller_t pLdrGpaCaller =
        (LdrGetProcedureAddressForCaller_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddressForCaller");

    CHECK(pLdrGpa != NULL, "missing LdrGetProcedureAddress");
    CHECK(pLdrGpaEx != NULL, "missing LdrGetProcedureAddressEx");
    CHECK(pLdrGpaCaller != NULL, "missing LdrGetProcedureAddressForCaller");
    CHECK(GetProcAddress(k32, "LdrGetProcedureAddressEx") == NULL, "kernel32 must not export LdrGetProcedureAddressEx");
    CHECK(GetProcAddress(k32, "LdrGetProcedureAddressForCaller") == NULL, "kernel32 must not export LdrGetProcedureAddressForCaller");
    if (!pLdrGpa || !pLdrGpaEx || !pLdrGpaCaller) return;

    void *want_gtc = (void *)GetProcAddress(k32, "GetTickCount");
    CHECK(want_gtc != NULL, "GetTickCount missing");

    /* By name with flags=0 and flags=1 (LDR_GET_PROCEDURE_ADDRESS_DONT_RECORD_FORWARDER) */
    char nm_buf[] = "GetTickCountXXX";
    ANSI_STRING_ as = { 12, sizeof(nm_buf), nm_buf }; /* non-NUL-terminated slice */
    void *fn = (void *)(uintptr_t)0x1;
    SetLastError(0x13579u);
    NTSTATUS st = pLdrGpaEx(k32, &as, 0, &fn, 0);
    CHECK(st == ST_SUCCESS && fn == want_gtc && GetLastError() == 0x13579u,
          "LdrGetProcedureAddressEx(flags=0) st=%#lx fn=%p want=%p gle=%lu",
          (unsigned long)st, fn, want_gtc, (unsigned long)GetLastError());

    fn = NULL;
    st = pLdrGpaEx(k32, &as, 0, &fn, 1 /* LDR_GET_PROCEDURE_ADDRESS_DONT_RECORD_FORWARDER */);
    CHECK(st == ST_SUCCESS && fn == want_gtc, "LdrGetProcedureAddressEx(flags=1) st=%#lx fn=%p", (unsigned long)st, fn);

    fn = NULL;
    st = pLdrGpaCaller(k32, &as, 0, &fn, 1, (void *)(uintptr_t)&test_ldr_get_proc_ex);
    CHECK(st == ST_SUCCESS && fn == want_gtc, "LdrGetProcedureAddressForCaller st=%#lx fn=%p", (unsigned long)st, fn);

    /* By ordinal (real Windows pinned ordinal: ws2_32.dll #8 = htonl) */
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    CHECK(ws2 != NULL, "LoadLibraryA(ws2_32.dll) failed");
    if (ws2) {
        void *want_htonl = (void *)GetProcAddress(ws2, "htonl");
        WORD ord = find_export_ordinal(ws2, "htonl");
        CHECK(want_htonl != NULL && ord == 8, "ws2_32!htonl ptr=%p ord=%u", want_htonl, (unsigned)ord);
        fn = NULL;
        st = pLdrGpaEx(ws2, NULL, ord, &fn, 0);
        CHECK(st == ST_SUCCESS && fn == want_htonl,
              "LdrGetProcedureAddressEx(ord=%u) st=%#lx fn=%p want=%p", (unsigned)ord, (unsigned long)st, fn, want_htonl);
        fn = NULL;
        st = pLdrGpaCaller(ws2, NULL, ord, &fn, 1, NULL);
        CHECK(st == ST_SUCCESS && fn == want_htonl,
              "LdrGetProcedureAddressForCaller(ord=%u) st=%#lx fn=%p", (unsigned)ord, (unsigned long)st, fn);
        fn = (void *)(uintptr_t)0xdeadbeef;
        st = pLdrGpaEx(ws2, NULL, 0x10000u + ord, &fn, 0);
        CHECK(st == ST_ORDINAL_NOT_FOUND && fn == NULL, "ws2 ord>0xFFFF st=%#lx fn=%p", (unsigned long)st, fn);
        FreeLibrary(ws2);
    }

    /* Missing procedure by name */
    char bad_nm[] = "DefinitelyDoesNotExist512";
    ANSI_STRING_ bad_as = { (USHORT)(sizeof(bad_nm) - 1), (USHORT)sizeof(bad_nm), bad_nm };
    fn = (void *)(uintptr_t)0xdeadbeef;
    st = pLdrGpaEx(k32, &bad_as, 0, &fn, 0);
    CHECK(st == ST_PROCEDURE_NOT_FOUND && fn == NULL, "missing name st=%#lx fn=%p", (unsigned long)st, fn);

    /* Invalid/missing ordinals (0, out-of-range, > 0xFFFF) */
    fn = (void *)(uintptr_t)0xdeadbeef;
    st = pLdrGpaEx(k32, NULL, 0, &fn, 0);
    CHECK(st == ST_ORDINAL_NOT_FOUND && fn == NULL, "ord=0 st=%#lx fn=%p", (unsigned long)st, fn);
    fn = (void *)(uintptr_t)0xdeadbeef;
    st = pLdrGpaEx(k32, NULL, 0xFFFFu, &fn, 0);
    CHECK(st == ST_ORDINAL_NOT_FOUND && fn == NULL, "ord=0xFFFF st=%#lx fn=%p", (unsigned long)st, fn);
    fn = (void *)(uintptr_t)0xdeadbeef;
    st = pLdrGpaEx(k32, NULL, 0x10001u, &fn, 0);
    CHECK(st == ST_ORDINAL_NOT_FOUND && fn == NULL, "ord>0xFFFF st=%#lx fn=%p", (unsigned long)st, fn);

    /* NULL module */
    fn = (void *)(uintptr_t)0xdeadbeef;
    st = pLdrGpaEx(NULL, &as, 0, &fn, 0);
    CHECK(st == ST_DLL_NOT_FOUND && fn == NULL, "NULL mod st=%#lx fn=%p", (unsigned long)st, fn);

    /* NULL / unwritable out pointer */
    st = pLdrGpaEx(k32, &as, 0, NULL, 0);
    CHECK(st == ST_INVALID_PARAMETER, "NULL out st=%#lx", (unsigned long)st);
    st = pLdrGpaEx(k32, &as, 0, (void **)ro_page, 0);
    CHECK(st == ST_ACCESS_VIOLATION, "RO out st=%#lx", (unsigned long)st);
    st = pLdrGpaEx(k32, &as, 0, (void **)(uintptr_t)0x10, 0);
    CHECK(st == ST_ACCESS_VIOLATION, "bad out st=%#lx", (unsigned long)st);
    st = pLdrGpa(k32, &as, 0, (void **)ro_page);
    CHECK(st == ST_ACCESS_VIOLATION, "LdrGetProcedureAddress RO out st=%#lx", (unsigned long)st);

    /* Unreadable name struct and unreadable name->Buffer */
    fn = (void *)(uintptr_t)0xdeadbeef;
    st = pLdrGpaEx(k32, (const ANSI_STRING_ *)noacc_page, 0, &fn, 0);
    CHECK(st == ST_ACCESS_VIOLATION && fn == NULL, "bad name ptr st=%#lx fn=%p", (unsigned long)st, fn);
    ANSI_STRING_ bad_buf_as = { 8, 8, (char *)noacc_page };
    fn = (void *)(uintptr_t)0xdeadbeef;
    st = pLdrGpaEx(k32, &bad_buf_as, 0, &fn, 0);
    CHECK(st == ST_ACCESS_VIOLATION && fn == NULL, "bad name->Buffer st=%#lx fn=%p", (unsigned long)st, fn);
}

static void test_rtl_image_nt_header_ex_and_pe_headers(HMODULE nt, HMODULE k32, void *ro_page, void *noacc_page)
{
    RtlImageNtHeaderEx_t pNtHdrEx = (RtlImageNtHeaderEx_t)(void *)GetProcAddress(nt, "RtlImageNtHeaderEx");
    RtlImageNtHeader_t pNtHdr = (RtlImageNtHeader_t)(void *)GetProcAddress(nt, "RtlImageNtHeader");

    CHECK(pNtHdrEx != NULL, "missing RtlImageNtHeaderEx");
    CHECK(pNtHdr != NULL, "missing RtlImageNtHeader");
    CHECK(GetProcAddress(k32, "RtlImageNtHeaderEx") == NULL, "kernel32 must not export RtlImageNtHeaderEx");
    CHECK(GetProcAddress(k32, "RtlImageNtHeader") == NULL, "kernel32 must not export RtlImageNtHeader");
    if (!pNtHdrEx || !pNtHdr) return;

    /* Check ntdll.dll and kernel32.dll PE header parity + RtlImageNtHeaderEx on both */
    HMODULE mods[2] = { nt, k32 };
    const char *mnames[2] = { "ntdll.dll", "kernel32.dll" };
    for (int i = 0; i < 2; i++) {
        IMAGE_NT_HEADERS *hdr = NULL, *hdr_rc = NULL;
        NTSTATUS st = pNtHdrEx(1 /* NO_RANGE_CHECK */, mods[i], 0, &hdr);
        CHECK(st == ST_SUCCESS && hdr != NULL, "%s RtlImageNtHeaderEx(flags=1) st=%#lx hdr=%p",
              mnames[i], (unsigned long)st, (void *)hdr);
        if (!hdr) continue;
        CHECK(pNtHdr(mods[i]) == hdr, "%s RtlImageNtHeader mismatch", mnames[i]);
        st = pNtHdrEx(0, mods[i], hdr->OptionalHeader.SizeOfImage, &hdr_rc);
        CHECK(st == ST_SUCCESS && hdr_rc == hdr, "%s RtlImageNtHeaderEx(flags=0) st=%#lx hdr=%p",
              mnames[i], (unsigned long)st, (void *)hdr_rc);

        CHECK(hdr->Signature == IMAGE_NT_SIGNATURE, "%s bad PE sig %#lx", mnames[i], (unsigned long)hdr->Signature);
        CHECK(hdr->FileHeader.TimeDateStamp != 0, "%s TimeDateStamp == 0", mnames[i]);
        CHECK(hdr->OptionalHeader.MajorLinkerVersion == 14 && hdr->OptionalHeader.MinorLinkerVersion == 20,
              "%s LinkerVersion=%u.%u", mnames[i],
              (unsigned)hdr->OptionalHeader.MajorLinkerVersion, (unsigned)hdr->OptionalHeader.MinorLinkerVersion);
        CHECK(hdr->OptionalHeader.MajorOperatingSystemVersion == 10,
              "%s MajorOperatingSystemVersion=%u", mnames[i], (unsigned)hdr->OptionalHeader.MajorOperatingSystemVersion);
        CHECK(hdr->OptionalHeader.MajorImageVersion == 10 && hdr->OptionalHeader.MinorImageVersion == 0,
              "%s ImageVersion=%u.%u", mnames[i],
              (unsigned)hdr->OptionalHeader.MajorImageVersion, (unsigned)hdr->OptionalHeader.MinorImageVersion);
        CHECK(hdr->OptionalHeader.MajorSubsystemVersion == 10 && hdr->OptionalHeader.MinorSubsystemVersion == 0,
              "%s SubsystemVersion=%u.%u", mnames[i],
              (unsigned)hdr->OptionalHeader.MajorSubsystemVersion, (unsigned)hdr->OptionalHeader.MinorSubsystemVersion);
        CHECK(hdr->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI,
              "%s Subsystem=%u want 3", mnames[i], (unsigned)hdr->OptionalHeader.Subsystem);
#ifdef _WIN64
        const WORD want_dc = 0x0160; /* HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT */
#else
        const WORD want_dc = 0x0140; /* DYNAMIC_BASE | NX_COMPAT */
#endif
        CHECK(hdr->OptionalHeader.DllCharacteristics == want_dc,
              "%s DllCharacteristics=%#x want %#x", mnames[i],
              (unsigned)hdr->OptionalHeader.DllCharacteristics, (unsigned)want_dc);
        CHECK((hdr->OptionalHeader.DllCharacteristics & 0x4000) == 0, "%s must not set GUARD_CF without LoadConfig", mnames[i]);
    }

    /* Crafted PE32 and PE64 boundary tests */
    BYTE buf[512];
    memset(buf, 0, sizeof buf);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x40;
    *(DWORD *)(buf + 0x40) = IMAGE_NT_SIGNATURE;
    *(WORD *)(buf + 0x40 + 4 + sizeof(IMAGE_FILE_HEADER)) = 0x10B; /* PE32 */

    IMAGE_NT_HEADERS *out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(0, buf, 63, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "size<64");
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(0, buf, 0x40 + 247, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "PE32 size=0x40+247");
    out = NULL;
    CHECK(pNtHdrEx(0, buf, 0x40 + 248, &out) == ST_SUCCESS && (BYTE *)out == buf + 0x40, "PE32 size=0x40+248");

    /* Switch to PE32+ (0x20B) */
    *(WORD *)(buf + 0x40 + 4 + sizeof(IMAGE_FILE_HEADER)) = 0x20B;
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(0, buf, 0x40 + 248, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "PE64 size=0x40+248");
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(0, buf, 0x40 + 263, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "PE64 size=0x40+263");
    out = NULL;
    CHECK(pNtHdrEx(0, buf, 0x40 + 264, &out) == ST_SUCCESS && (BYTE *)out == buf + 0x40, "PE64 size=0x40+264");
    out = NULL;
    CHECK(pNtHdrEx(1, buf, 0, &out) == ST_SUCCESS && (BYTE *)out == buf + 0x40, "PE64 NO_RANGE_CHECK size=0");

    /* Bad flags, bad base, bad out */
    CHECK(pNtHdrEx(0, buf, sizeof buf, NULL) == ST_INVALID_PARAMETER, "NULL out");
    CHECK(pNtHdrEx(0, buf, sizeof buf, (IMAGE_NT_HEADERS **)ro_page) == ST_ACCESS_VIOLATION, "RO out");
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(2, buf, sizeof buf, &out) == ST_INVALID_PARAMETER && out == NULL, "bad flags=2");
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(0xFFFFFFFFu, buf, sizeof buf, &out) == ST_INVALID_PARAMETER && out == NULL, "bad flags=-1");
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(1, NULL, 0, &out) == ST_INVALID_PARAMETER && out == NULL, "NULL base");
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(1, (void *)(INT_PTR)-1, 0, &out) == ST_INVALID_PARAMETER && out == NULL, "base=-1");

    /* Non-MZ and corrupted e_lfanew / PE signature */
    BYTE non_mz[512];
    memset(non_mz, 0x41, sizeof non_mz);
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(0, non_mz, sizeof non_mz, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "non-MZ range");
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(1, non_mz, 0, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "non-MZ no-range");
    CHECK(pNtHdr(non_mz) == NULL, "RtlImageNtHeader(non-MZ)");

    dos->e_lfanew = -16;
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(1, buf, 0, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "negative e_lfanew");
    dos->e_lfanew = 0x20000000;
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(1, buf, 0, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "huge e_lfanew");
    dos->e_lfanew = 0x40;
    *(DWORD *)(buf + 0x40) = 0x12345678u;
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    CHECK(pNtHdrEx(0, buf, sizeof buf, &out) == ST_INVALID_IMAGE_FORMAT && out == NULL, "bad PE sig");

    /* Unreadable / PAGE_NOACCESS memory: must NOT crash */
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    NTSTATUS st_na0 = pNtHdrEx(0, noacc_page, 4096, &out);
    CHECK(st_na0 == ST_ACCESS_VIOLATION && out == NULL, "noaccess flags=0 st=%#lx out=%p", (unsigned long)st_na0, (void *)out);
    out = (IMAGE_NT_HEADERS *)(uintptr_t)0xdeadbeef;
    NTSTATUS st_na1 = pNtHdrEx(1, noacc_page, 0, &out);
    CHECK(st_na1 == ST_ACCESS_VIOLATION && out == NULL, "noaccess flags=1 st=%#lx out=%p", (unsigned long)st_na1, (void *)out);
    CHECK(pNtHdr(noacc_page) == NULL, "RtlImageNtHeader(noaccess)");
    CHECK(pNtHdr((void *)(INT_PTR)-1) == NULL, "RtlImageNtHeader(-1)");
    CHECK(pNtHdr(NULL) == NULL, "RtlImageNtHeader(NULL)");
}

static void test_csr_get_process_id(HMODULE nt, HMODULE k32)
{
    CsrGetProcessId_t pCsr = (CsrGetProcessId_t)(void *)GetProcAddress(nt, "CsrGetProcessId");
    CHECK(pCsr != NULL, "missing CsrGetProcessId");
    CHECK(GetProcAddress(k32, "CsrGetProcessId") == NULL, "kernel32 must not export CsrGetProcessId");
    if (!pCsr) return;

    HANDLE p1 = pCsr();
    HANDLE p2 = pCsr();
    CHECK(p1 != NULL && p1 == p2, "CsrGetProcessId p1=%p p2=%p", (void *)p1, (void *)p2);
}

static void test_cls30_and_siblings(HMODULE nt)
{
    NtQueryInformationProcess_t pQip = (NtQueryInformationProcess_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECK(pQip != NULL, "missing NtQueryInformationProcess");
    if (!pQip) return;

    HANDLE self = (HANDLE)(LONG_PTR)-1;

    /* cls=30 ProcessDebugObjectHandle: length mismatch */
    HANDLE obj = (HANDLE)(uintptr_t)0x12345;
    ULONG ret = 0xdeadbeefu;
    NTSTATUS st = pQip(self, 30, &obj, sizeof(HANDLE) - 1, &ret);
    CHECK(st == ST_INFO_LEN_MISMATCH, "cls=30 len-1 st=%#lx", (unsigned long)st);
    st = pQip(self, 30, &obj, sizeof(HANDLE) + 1, &ret);
    CHECK(st == ST_INFO_LEN_MISMATCH, "cls=30 len+1 st=%#lx", (unsigned long)st);
    st = pQip(self, 30, NULL, 0, &ret);
    CHECK(st == ST_INFO_LEN_MISMATCH, "cls=30 len=0 st=%#lx", (unsigned long)st);

    /* cls=30 not debugged: *out == NULL, *ret == 0, STATUS_PORT_NOT_SET */
    obj = (HANDLE)(uintptr_t)0x12345;
    ret = 0xdeadbeefu;
    st = pQip(self, 30, &obj, sizeof(HANDLE), &ret);
    CHECK(st == ST_PORT_NOT_SET && obj == NULL && ret == 0,
          "cls=30 not-debugged st=%#lx obj=%p ret=%#lx (want 0)",
          (unsigned long)st, (void *)obj, (unsigned long)ret);

    obj = (HANDLE)(uintptr_t)0x54321;
    st = pQip(self, 30, &obj, sizeof(HANDLE), NULL);
    CHECK(st == ST_PORT_NOT_SET && obj == NULL,
          "cls=30 NULL ret st=%#lx obj=%p", (unsigned long)st, (void *)obj);

    /* Sibling cls=7 ProcessDebugPort: exact length parity */
    ULONG_PTR port[2] = { 0x1111, 0x2222 };
    ret = 0xdeadbeefu;
    st = pQip(self, 7, port, sizeof(ULONG_PTR), &ret);
    CHECK(st == ST_SUCCESS && port[0] == 0 && ret == sizeof(ULONG_PTR),
          "cls=7 exact st=%#lx port=%#Ix ret=%lu", (unsigned long)st, (size_t)port[0], (unsigned long)ret);
    ret = 0;
    st = pQip(self, 7, port, sizeof(ULONG_PTR) + 4, &ret);
    CHECK(st == ST_INFO_LEN_MISMATCH && ret == sizeof(ULONG_PTR),
          "cls=7 oversize st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    /* Sibling cls=31 ProcessDebugFlags: exact length parity */
    ULONG flags[2] = { 0, 0 };
    ret = 0xdeadbeefu;
    st = pQip(self, 31, flags, 4, &ret);
    CHECK(st == ST_SUCCESS && flags[0] == 1 && ret == 4,
          "cls=31 exact st=%#lx flags=%lu ret=%lu", (unsigned long)st, (unsigned long)flags[0], (unsigned long)ret);
    ret = 0;
    st = pQip(self, 31, flags, 8, &ret);
    CHECK(st == ST_INFO_LEN_MISMATCH && ret == 4,
          "cls=31 oversize st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    /* Sibling cls=36 ProcessCookie: exact length + consistency */
    ULONG cookie[2] = { 0, 0 };
    ret = 0xdeadbeefu;
    st = pQip(self, 36, cookie, 4, &ret);
    CHECK(st == ST_SUCCESS && cookie[0] != 0 && ret == 4,
          "cls=36 exact st=%#lx cookie=%#lx ret=%lu", (unsigned long)st, (unsigned long)cookie[0], (unsigned long)ret);
    ULONG cookie2 = 0;
    st = pQip(self, 36, &cookie2, 4, NULL);
    CHECK(st == ST_SUCCESS && cookie2 == cookie[0], "cls=36 stable %#lx vs %#lx",
          (unsigned long)cookie2, (unsigned long)cookie[0]);
    ret = 0;
    st = pQip(self, 36, cookie, 8, &ret);
    CHECK(st == ST_INFO_LEN_MISMATCH && ret == 4,
          "cls=36 oversize st=%#lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    /* Sibling cls=52 ProcessMitigationPolicy: invalid policy does not clobber *ret */
    ULONG mp[2] = { 99, 0 };
    ret = 0xdeadbeefu;
    st = pQip(self, 52, mp, 8, &ret);
    CHECK(st == ST_INVALID_PARAMETER && ret == 0xdeadbeefu,
          "cls=52 bad policy st=%#lx ret=%#lx", (unsigned long)st, (unsigned long)ret);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(nt != NULL && k32 != NULL, "missing ntdll/kernel32");
    if (!nt || !k32) return 1;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    DWORD oldp = 0;
    CHECK(ro_page != NULL && noacc_page != NULL, "VirtualAlloc failed");
    if (ro_page) VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

    test_ldr_get_proc_ex(nt, k32, ro_page, noacc_page);
    test_rtl_image_nt_header_ex_and_pe_headers(nt, k32, ro_page, noacc_page);
    test_csr_get_process_id(nt, k32);
    test_cls30_and_siblings(nt);

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (noacc_page) VirtualFree(noacc_page, 0, MEM_RELEASE);

    if (g_fail) {
        printf("NTDLL_PE_CLS30_512 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("NTDLL_PE_CLS30_512 OK\n");
    return 0;
}
