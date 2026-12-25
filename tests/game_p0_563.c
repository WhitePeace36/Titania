/*
 * Topic 563 regression test: Real-Game P0 Blockers & Systemic Siblings
 *   1. Call of Duty: Black Ops Cold War P0 (Arxan ThreadHideFromDebugger len=4 -> 0xC0000004)
 *      + exact-length enforcement across NtQueryInformationThread, NtQueryInformationProcess,
 *      NtQueryObject, NtQuerySystemInformation, and NtQueryInformationJobObject.
 *   2. ARC Raiders & THE FINALS (& BDO) P0: Manually-mapped VirtualAlloc PE image with an
 *      explicit PAGE_NOACCESS section gap inside [base, base + SizeOfImage) — verify
 *      LdrFindResource_U, LdrFindResourceEx_U, LdrEnumResources, LdrAccessResource,
 *      FindResourceExW/FindResourceW, LoadResource/LockResource/SizeofResource,
 *      EnumResourceTypesW, FormatMessageW(FROM_HMODULE), GetProcAddress, LdrGetProcedureAddress,
 *      and RtlImageDirectoryEntryToData all succeed without faulting.
 *   3. Malformed / truncated / PAGE_NOACCESS manually-mapped PEs fail cleanly without crashing.
 *   4. Embers of the Uncrowned P1: C:\Program Files\Common Files\SSL\cert.pem exists & readable.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef LONG NTSTATUS_;
#define ST_SUCCESS                  ((NTSTATUS_)0x00000000L)
#define ST_INFO_LENGTH_MISMATCH     ((NTSTATUS_)0xC0000004L)
#define ST_ACCESS_VIOLATION         ((NTSTATUS_)0xC0000005L)
#define ST_RESOURCE_DATA_NOT_FOUND  ((NTSTATUS_)0xC0000089L)
#define ST_RESOURCE_TYPE_NOT_FOUND  ((NTSTATUS_)0xC000008AL)

static int fails;
#define CHECK(c, msg) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (%s)\n", __LINE__, msg, #c); fails++; } } while (0)

typedef struct { USHORT Length, MaximumLength; char *Buffer; } ANSI_STR_;
typedef struct { ULONG_PTR Type, Name; ULONG Language; } LDR_RES_INFO_;
typedef struct { ULONG_PTR NameOrId; } LDR_RES_PATH_;
typedef struct { LDR_RES_PATH_ Path[3]; void *Data; SIZE_T Size; SIZE_T Reserved; } LDR_ENUM_RES_ENTRY_;

typedef NTSTATUS_ (WINAPI *NtQueryInformationThread_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtSetInformationThread_t)(HANDLE, int, void *, ULONG);
typedef NTSTATUS_ (WINAPI *NtQueryInformationProcess_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtQueryObject_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtQuerySystemInformation_t)(int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *NtQueryInformationJobObject_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *LdrFindResource_U_t)(HMODULE, const LDR_RES_INFO_ *, ULONG, void **);
typedef NTSTATUS_ (WINAPI *LdrFindResourceEx_U_t)(ULONG, HMODULE, const ULONG_PTR *, ULONG, void **);
typedef NTSTATUS_ (WINAPI *LdrEnumResources_t)(HMODULE, const ULONG_PTR *, ULONG, ULONG *, LDR_ENUM_RES_ENTRY_ *);
typedef NTSTATUS_ (WINAPI *LdrAccessResource_t)(HMODULE, const void *, void **, ULONG *);
typedef NTSTATUS_ (WINAPI *LdrGetProcedureAddress_t)(HMODULE, const ANSI_STR_ *, ULONG, void **);
typedef void *    (WINAPI *RtlImageDirectoryEntryToData_t)(HMODULE, BOOLEAN, USHORT, ULONG *);

/* ================================================================== Part 1 */

static NtQueryInformationThread_t pNtQIT;
static NtSetInformationThread_t pNtSIT;

static DWORD WINAPI hide_thread_worker(LPVOID unused)
{
    (void)unused;
    BYTE buf[64];
    ULONG ret = 0;

    /* Exact Arxan trap: len=4 for ThreadHideFromDebugger (17) MUST return STATUS_INFO_LENGTH_MISMATCH */
    memset(buf, 0xAA, sizeof buf);
    ret = 0xDEAD;
    CHECK(pNtQIT((HANDLE)(INT_PTR)-2, 17, buf, 4, &ret) == ST_INFO_LENGTH_MISMATCH, "QIT(17) len=4 -> MISMATCH");
    CHECK(ret == 0xDEAD, "QIT(17) len=4 leaves retlen");   /* golden p7.ntinfo.qit.c17.valid_wlen: rl=UNCHANGED */
    CHECK(buf[0] == 0xAA && buf[1] == 0xAA, "QIT(17) len=4 must not touch buf");

    ret = 0xDEAD;
    CHECK(pNtQIT((HANDLE)(INT_PTR)-2, 17, buf, 0, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 0xDEAD, "QIT(17) len=0 -> MISMATCH");
    ret = 0xDEAD;
    CHECK(pNtQIT((HANDLE)(INT_PTR)-2, 17, buf, 2, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 0xDEAD, "QIT(17) len=2 -> MISMATCH");

    /* Exact len=1 succeeds, initially 0 */
    buf[0] = 0x77;
    ret = 0;
    CHECK(pNtQIT((HANDLE)(INT_PTR)-2, 17, buf, 1, &ret) == ST_SUCCESS && ret == 1 && buf[0] == 0, "QIT(17) len=1 initial 0");

    /* Hide thread, re-verify len=4 still fails and len=1 reads 1 */
    CHECK(pNtSIT((HANDLE)(INT_PTR)-2, 17, buf, 1) == ST_INFO_LENGTH_MISMATCH, "SIT(17) len=1 -> MISMATCH");
    CHECK(pNtSIT((HANDLE)(INT_PTR)-2, 17, NULL, 0) == ST_SUCCESS, "SIT(17) len=0 -> SUCCESS");
    ret = 0;
    CHECK(pNtQIT((HANDLE)(INT_PTR)-2, 17, buf, 4, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 0, "QIT(17) hidden len=4 -> MISMATCH");
    buf[0] = 0;
    ret = 0;
    CHECK(pNtQIT((HANDLE)(INT_PTR)-2, 17, buf, 1, &ret) == ST_SUCCESS && ret == 1 && buf[0] == 1, "QIT(17) hidden len=1 -> 1");
    return 0;
}

static void test_exact_lengths(HMODULE nt)
{
    pNtQIT = (NtQueryInformationThread_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    pNtSIT = (NtSetInformationThread_t)(void *)GetProcAddress(nt, "NtSetInformationThread");
    NtQueryInformationProcess_t pNtQIP = (NtQueryInformationProcess_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    NtQueryObject_t pNtQO = (NtQueryObject_t)(void *)GetProcAddress(nt, "NtQueryObject");
    NtQuerySystemInformation_t pNtQSI = (NtQuerySystemInformation_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    NtQueryInformationJobObject_t pNtQIJO = (NtQueryInformationJobObject_t)(void *)GetProcAddress(nt, "NtQueryInformationJobObject");
    CHECK(pNtQIT && pNtSIT && pNtQIP && pNtQO && pNtQSI && pNtQIJO, "resolve NtQuery* APIs");
    if (!pNtQIT || !pNtSIT || !pNtQIP || !pNtQO || !pNtQSI || !pNtQIJO) return;

    /* Run ThreadHideFromDebugger tests on a worker thread */
    HANDLE th = CreateThread(NULL, 0, hide_thread_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread for ThreadHideFromDebugger");
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }

    BYTE buf[256];
    ULONG ret = 0;

    /* All fixed-size NtQueryInformationThread classes */
    const struct { int cls; ULONG sz; const char *name; } thr_cases[] = {
        { 0,  sizeof(void *) == 8 ? 48 : 28, "ThreadBasicInformation" },
        { 9,  (ULONG)sizeof(void *),         "ThreadQuerySetWin32StartAddress" },
        { 12, 4,                             "ThreadAmILastThread" },
        { 20, 4,                             "ThreadIsTerminated" },
    };
    for (size_t i = 0; i < sizeof(thr_cases) / sizeof(thr_cases[0]); i++) {
        ULONG sz = thr_cases[i].sz;
        /* a wrong length leaves ReturnLength alone on x64; WOW64 writes the 32-bit basic size, 0 - 4 for the start
         * address (golden p7.ntinfo.qit.c*.valid_wlen) */
        ULONG miss = sizeof(void *) == 8 ? 0 : thr_cases[i].cls == 0 ? sz : thr_cases[i].cls == 9 ? 0xFFFFFFFCu : 0;
        ret = 0;
        CHECK(pNtQIT((HANDLE)(INT_PTR)-2, thr_cases[i].cls, buf, sz - 1, &ret) == ST_INFO_LENGTH_MISMATCH && ret == miss, thr_cases[i].name);
        ret = 0;
        CHECK(pNtQIT((HANDLE)(INT_PTR)-2, thr_cases[i].cls, buf, sz + 4, &ret) == ST_INFO_LENGTH_MISMATCH && ret == miss, thr_cases[i].name);
        ret = 0;
        CHECK(pNtQIT((HANDLE)(INT_PTR)-2, thr_cases[i].cls, buf, sz, &ret) == ST_SUCCESS && ret == sz, thr_cases[i].name);
    }

    /* Fixed-size NtQueryInformationProcess classes */
    const struct { int cls; ULONG sz; const char *name; } proc_cases[] = {
        { 4,  32,                        "ProcessTimes" },
        { 12, 4,                         "ProcessDefaultHardErrorMode" },
        { 24, 4,                         "ProcessSessionInformation" },
        { 26, (ULONG)sizeof(ULONG_PTR),  "ProcessWow64Information" },
        { 29, 4,                         "ProcessBreakOnTermination" },
        { 34, 4,                         "ProcessExecuteFlags" },
        { 39, 4,                         "ProcessPagePriority" },
        { 77, 12,                        "ProcessPowerThrottlingState" },
        { 97, 8,                         "ProcessLeapSecondInformation" },
    };
    for (size_t i = 0; i < sizeof(proc_cases) / sizeof(proc_cases[0]); i++) {
        ULONG sz = proc_cases[i].sz;
        /* a wrong length leaves ReturnLength alone except ProcessLeapSecondInformation (97), which writes 8
         * (Win11 26100 own-tests/table.tsv:4189-4190; golden p7.ntinfo.qip.c26/c29.valid_wlen: rl=UNCHANGED) */
        ULONG miss = proc_cases[i].cls == 97 ? 8u : 0u;
        ret = 0;
        CHECK(pNtQIP((HANDLE)(INT_PTR)-1, proc_cases[i].cls, buf, sz - 1, &ret) == ST_INFO_LENGTH_MISMATCH && ret == miss, proc_cases[i].name);
        ret = 0;
        CHECK(pNtQIP((HANDLE)(INT_PTR)-1, proc_cases[i].cls, buf, sz + 4, &ret) == ST_INFO_LENGTH_MISMATCH && ret == miss, proc_cases[i].name);
        ret = 0;
        CHECK(pNtQIP((HANDLE)(INT_PTR)-1, proc_cases[i].cls, buf, sz, &ret) == ST_SUCCESS && ret == sz, proc_cases[i].name);
    }

    /* ProcessBasicInformation (0) remains compatible with exact and extended sizes */
    ULONG pbi_sz = sizeof(void *) == 8 ? 48 : 24;
    ULONG pebi_sz = sizeof(void *) == 8 ? 64 : 32;
    CHECK(pNtQIP((HANDLE)(INT_PTR)-1, 0, buf, pbi_sz, &ret) == ST_SUCCESS && ret == pbi_sz, "ProcessBasicInformation exact");
    /* PROCESS_EXTENDED_BASIC_INFORMATION: 64 bytes on x64, 32 on x86, ReturnLength == pebi_sz
     * (Win11 26100 own-tests/table.tsv:4191) */
    CHECK(pNtQIP((HANDLE)(INT_PTR)-1, 0, buf, pebi_sz, &ret) == ST_SUCCESS && ret == pebi_sz, "ProcessBasicInformation extended");

    /* NtQueryObject(ObjectBasicInformation=0): exact 56 */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (ev) {
        /* a wrong length: ReturnLength untouched (x64) or 0 (WOW64) (golden p7.ntinfo.qobj.c0.valid_wlen) */
        ret = 0;
        CHECK(pNtQO(ev, 0, buf, 52, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 0, "ObjectBasicInfo len=52");
        ret = 0;
        CHECK(pNtQO(ev, 0, buf, 60, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 0, "ObjectBasicInfo len=60");
        ret = 0;
        CHECK(pNtQO(ev, 0, buf, 56, &ret) == ST_SUCCESS && ret == 56, "ObjectBasicInfo len=56");
        CloseHandle(ev);
    }

    /* NtQuerySystemInformation fixed-size classes: 0, 50, 103 */
    const struct { int cls; ULONG sz; const char *name; } sys_cases[] = {
        { 0,   sizeof(void *) == 8 ? 64 : 44, "SystemBasicInformation" },
        { 50,  (ULONG)sizeof(ULONG_PTR),      "SystemRangeStartInformation" },
        { 103, 8,                             "SystemCodeIntegrityInformation" },
    };
    for (size_t i = 0; i < sizeof(sys_cases) / sizeof(sys_cases[0]); i++) {
        ULONG sz = sys_cases[i].sz;
        memset(buf, 0, sizeof buf);
        if (sys_cases[i].cls == 103) {
            /* Input Length != 8 must fail with STATUS_INFO_LENGTH_MISMATCH */
            ret = 0;
            CHECK(pNtQSI(103, buf, 8, &ret) == ST_INFO_LENGTH_MISMATCH && ret == 8, "SystemCodeIntegrityInfo Length==0 -> MISMATCH");
            *(ULONG *)buf = 8;
        }
        ret = 0;
        CHECK(pNtQSI(sys_cases[i].cls, buf, sz - 1, &ret) == ST_INFO_LENGTH_MISMATCH && ret == sz, sys_cases[i].name);
        ret = 0;
        CHECK(pNtQSI(sys_cases[i].cls, buf, sz + 4, &ret) == ST_INFO_LENGTH_MISMATCH && ret == sz, sys_cases[i].name);
        ret = 0;
        CHECK(pNtQSI(sys_cases[i].cls, buf, sz, &ret) == ST_SUCCESS && ret == sz, sys_cases[i].name);
    }

    /* NtQueryInformationJobObject fixed-size classes: 1, 2, 4, 8, 9 */
    HANDLE job = CreateJobObjectW(NULL, NULL);
    CHECK(job != NULL, "CreateJobObjectW");
    if (job) {
        const struct { ULONG cls; ULONG sz; const char *name; } job_cases[] = {
            { 1, 48,                             "JobBasicAccounting" },
            { 2, sizeof(void *) == 8 ? 64 : 48,  "JobBasicLimit" },
            { 4, 4,                              "JobBasicUIRestrictions" },
            { 8, 96,                             "JobBasicAndIoAccounting" },
            { 9, sizeof(void *) == 8 ? 144 : 112,"JobExtendedLimit" },
        };
        for (size_t i = 0; i < sizeof(job_cases) / sizeof(job_cases[0]); i++) {
            ULONG sz = job_cases[i].sz;
            CHECK(pNtQIJO(job, job_cases[i].cls, buf, sz - 1, &ret) == ST_INFO_LENGTH_MISMATCH, job_cases[i].name);
            CHECK(pNtQIJO(job, job_cases[i].cls, buf, sz + 4, &ret) == ST_INFO_LENGTH_MISMATCH, job_cases[i].name);
            ret = 0;
            CHECK(pNtQIJO(job, job_cases[i].cls, buf, sz, &ret) == ST_SUCCESS && ret == sz, job_cases[i].name);
        }
        CloseHandle(job);
    }
}

/* ================================================================== Part 2 & 3: Manually-mapped PE with PAGE_NOACCESS gap */

typedef struct {
    DWORD Characteristics, TimeDateStamp;
    WORD MajorVersion, MinorVersion, NumberOfNamedEntries, NumberOfIdEntries;
} RES_DIR_;

typedef struct {
    DWORD Name, OffsetToData;
} RES_ENT_;

typedef struct {
    DWORD OffsetToData, Size, CodePage, Reserved;
} RES_DATA_;

static int enum_saw_rcdata, enum_saw_msgtable;
static BOOL CALLBACK enum_types_cb(HMODULE h, LPWSTR type, LONG_PTR param)
{
    (void)h; (void)param;
    if ((uintptr_t)type == 10) enum_saw_rcdata++;
    if ((uintptr_t)type == 11) enum_saw_msgtable++;
    return TRUE;
}

static BYTE *build_manual_pe_with_gap(void)
{
    /* 5 pages (0x5000):
     *   +0x0000: PE headers (DOS + NT + Optional + 2 sections)
     *   +0x1000..+0x3000: PAGE_NOACCESS gap! (2 unaccessible pages inside SizeOfImage)
     *   +0x3000: .edata (Export directory: AlphaFunc, BetaFwd -> kernel32.GetCurrentProcessId, ZetaFunc)
     *   +0x4000: .rsrc (RT_RCDATA #10001 + RT_RCDATA "CUSTOM_RES" + RT_MESSAGETABLE #1)
     */
    BYTE *img = (BYTE *)VirtualAlloc(NULL, 0x5000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!img) return NULL;
    memset(img, 0, 0x5000);

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_magic = 0x5A4D;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt->Signature = 0x00004550;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_DLL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x5000;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x3000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x400;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x4000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size = 0x1000;

    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    memcpy(sec[0].Name, ".edata", 6);
    sec[0].Misc.VirtualSize = 0x1000;
    sec[0].VirtualAddress = 0x3000;
    sec[0].SizeOfRawData = 0x1000;
    sec[0].PointerToRawData = 0x3000;
    memcpy(sec[1].Name, ".rsrc", 5);
    sec[1].Misc.VirtualSize = 0x1000;
    sec[1].VirtualAddress = 0x4000;
    sec[1].SizeOfRawData = 0x1000;
    sec[1].PointerToRawData = 0x4000;

    /* ---- Page 3 (+0x3000): Export Directory ---- */
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(img + 0x3000);
    ed->Base = 10;
    ed->NumberOfFunctions = 3;
    ed->NumberOfNames = 3;
    ed->AddressOfFunctions = 0x3040;
    ed->AddressOfNames = 0x3060;
    ed->AddressOfNameOrdinals = 0x3080;

    DWORD *funcs = (DWORD *)(img + 0x3040);
    funcs[0] = 0x3800; /* AlphaFunc (ord 10) */
    funcs[1] = 0x3140; /* BetaFwd (ord 11, inside [0x3000, 0x3400) -> forwarder!) */
    funcs[2] = 0x3810; /* ZetaFunc (ord 12) */

    DWORD *names = (DWORD *)(img + 0x3060);
    names[0] = 0x3100;
    names[1] = 0x3110;
    names[2] = 0x3120;

    WORD *ords = (WORD *)(img + 0x3080);
    ords[0] = 0;
    ords[1] = 1;
    ords[2] = 2;

    strcpy((char *)(img + 0x3100), "AlphaFunc");
    strcpy((char *)(img + 0x3110), "BetaFwd");
    strcpy((char *)(img + 0x3120), "ZetaFunc");
    strcpy((char *)(img + 0x3140), "kernel32.GetCurrentProcessId");

    /* ---- Page 4 (+0x4000): Resource Tree ---- */
    BYTE *rsrc = img + 0x4000;

    /* Root dir at +0x000: 2 ID entries (type 10 = RT_RCDATA, type 11 = RT_MESSAGETABLE) */
    RES_DIR_ *root = (RES_DIR_ *)(rsrc + 0x000);
    root->NumberOfIdEntries = 2;
    RES_ENT_ *root_e = (RES_ENT_ *)(root + 1);
    root_e[0].Name = 10;
    root_e[0].OffsetToData = 0x80000000u | 0x040u;
    root_e[1].Name = 11;
    root_e[1].OffsetToData = 0x80000000u | 0x100u;

    /* Type 10 (RT_RCDATA) name dir at +0x040: 1 named ("CUSTOM_RES"), 1 ID (#10001) */
    RES_DIR_ *t10 = (RES_DIR_ *)(rsrc + 0x040);
    t10->NumberOfNamedEntries = 1;
    t10->NumberOfIdEntries = 1;
    RES_ENT_ *t10_e = (RES_ENT_ *)(t10 + 1);
    t10_e[0].Name = 0x80000000u | 0x180u; /* string "CUSTOM_RES" */
    t10_e[0].OffsetToData = 0x80000000u | 0x080u;
    t10_e[1].Name = 10001; /* 0x2711 */
    t10_e[1].OffsetToData = 0x80000000u | 0x0C0u;

    /* Lang dir for CUSTOM_RES at +0x080 */
    RES_DIR_ *l_named = (RES_DIR_ *)(rsrc + 0x080);
    l_named->NumberOfIdEntries = 1;
    RES_ENT_ *l_named_e = (RES_ENT_ *)(l_named + 1);
    l_named_e[0].Name = 0;
    l_named_e[0].OffsetToData = 0x1C0u; /* data entry */

    /* Lang dir for #10001 at +0x0C0 */
    RES_DIR_ *l_10001 = (RES_DIR_ *)(rsrc + 0x0C0);
    l_10001->NumberOfIdEntries = 1;
    RES_ENT_ *l_10001_e = (RES_ENT_ *)(l_10001 + 1);
    l_10001_e[0].Name = 0x0409;
    l_10001_e[0].OffsetToData = 0x1D0u; /* data entry */

    /* Type 11 (RT_MESSAGETABLE) name dir at +0x100: 1 ID (#1) */
    RES_DIR_ *t11 = (RES_DIR_ *)(rsrc + 0x100);
    t11->NumberOfIdEntries = 1;
    RES_ENT_ *t11_e = (RES_ENT_ *)(t11 + 1);
    t11_e[0].Name = 1;
    t11_e[0].OffsetToData = 0x80000000u | 0x140u;

    /* Lang dir for RT_MESSAGETABLE #1 at +0x140 */
    RES_DIR_ *l_msg = (RES_DIR_ *)(rsrc + 0x140);
    l_msg->NumberOfIdEntries = 1;
    RES_ENT_ *l_msg_e = (RES_ENT_ *)(l_msg + 1);
    l_msg_e[0].Name = 0x0409;
    l_msg_e[0].OffsetToData = 0x1E0u; /* data entry */

    /* Counted UTF-16 string "CUSTOM_RES" at +0x180 */
    static const WCHAR custom_name[] = L"CUSTOM_RES";
    WORD *ws = (WORD *)(rsrc + 0x180);
    ws[0] = 10;
    memcpy(ws + 1, custom_name, 10 * sizeof(WCHAR));

    /* Data entries at +0x1C0, +0x1D0, +0x1E0 */
    RES_DATA_ *d_named = (RES_DATA_ *)(rsrc + 0x1C0);
    d_named->OffsetToData = 0x4240;
    d_named->Size = 10;
    memcpy(img + 0x4240, "NAMED-DATA", 10);

    RES_DATA_ *d_10001 = (RES_DATA_ *)(rsrc + 0x1D0);
    d_10001->OffsetToData = 0x4200;
    d_10001->Size = 17;
    memcpy(img + 0x4200, "EMBARK-P0-PAYLOAD", 17);

    /* MESSAGE_RESOURCE_DATA at +0x4300 for ID 0x1234 -> "ManualPE Message" (Unicode) */
    BYTE *mt = img + 0x4300;
    *(DWORD *)(mt + 0) = 1;      /* NumberOfBlocks */
    *(DWORD *)(mt + 4) = 0x1234; /* LowId */
    *(DWORD *)(mt + 8) = 0x1234; /* HighId */
    *(DWORD *)(mt + 12) = 16;    /* OffsetToEntries */
    static const WCHAR msg_txt[] = L"ManualPE Message";
    WORD entry_bytes = (WORD)(4 + sizeof(msg_txt));
    entry_bytes = (WORD)((entry_bytes + 3u) & ~3u);
    *(WORD *)(mt + 16) = entry_bytes;
    *(WORD *)(mt + 18) = 1;      /* MESSAGE_RESOURCE_UNICODE */
    memcpy(mt + 20, msg_txt, sizeof(msg_txt));

    RES_DATA_ *d_msg = (RES_DATA_ *)(rsrc + 0x1E0);
    d_msg->OffsetToData = 0x4300;
    d_msg->Size = 16 + entry_bytes;

    /* Create explicit PAGE_NOACCESS section gap inside [base, base + SizeOfImage) */
    DWORD oldp = 0;
    if (!VirtualProtect(img + 0x1000, 0x2000, PAGE_NOACCESS, &oldp)) {
        VirtualFree(img, 0, MEM_RELEASE);
        return NULL;
    }
    return img;
}

static void test_manual_pe_with_gap(HMODULE nt)
{
    LdrFindResource_U_t pLdrFindRes = (LdrFindResource_U_t)(void *)GetProcAddress(nt, "LdrFindResource_U");
    LdrFindResourceEx_U_t pLdrFindResEx = (LdrFindResourceEx_U_t)(void *)GetProcAddress(nt, "LdrFindResourceEx_U");
    LdrEnumResources_t pLdrEnumRes = (LdrEnumResources_t)(void *)GetProcAddress(nt, "LdrEnumResources");
    LdrAccessResource_t pLdrAccessRes = (LdrAccessResource_t)(void *)GetProcAddress(nt, "LdrAccessResource");
    LdrGetProcedureAddress_t pLdrGPA = (LdrGetProcedureAddress_t)(void *)GetProcAddress(nt, "LdrGetProcedureAddress");
    RtlImageDirectoryEntryToData_t pRtlDir = (RtlImageDirectoryEntryToData_t)(void *)GetProcAddress(nt, "RtlImageDirectoryEntryToData");
    CHECK(pLdrFindRes && pLdrFindResEx && pLdrEnumRes && pLdrAccessRes && pLdrGPA && pRtlDir, "resolve Ldr*/Rtl* APIs");
    if (!pLdrFindRes || !pLdrFindResEx || !pLdrEnumRes || !pLdrAccessRes || !pLdrGPA || !pRtlDir) return;

    BYTE *img = build_manual_pe_with_gap();
    CHECK(img != NULL, "build_manual_pe_with_gap");
    if (!img) return;
    HMODULE hm = (HMODULE)img;

    /* 1. LdrFindResource_U + LdrAccessResource (exact Embark runtime.dll call!) */
    LDR_RES_INFO_ ri = { 10, 10001, 0 };
    void *entry = NULL;
    NTSTATUS_ st = pLdrFindRes(hm, &ri, 3, &entry);
    CHECK(st == ST_SUCCESS && entry != NULL, "LdrFindResource_U on manual PE with PAGE_NOACCESS gap");
    void *data_ptr = NULL;
    ULONG data_sz = 0;
    st = pLdrAccessRes(hm, entry, &data_ptr, &data_sz);
    CHECK(st == ST_SUCCESS && data_ptr == img + 0x4200 && data_sz == 17 && memcmp(data_ptr, "EMBARK-P0-PAYLOAD", 17) == 0,
          "LdrAccessResource payload matches");

    /* 2. LdrFindResourceEx_U (ntdll_ldr.cpp resolve_module_image gap fix) */
    ULONG_PTR path3[3] = { 10, 10001, 0 };
    void *entry2 = NULL;
    st = pLdrFindResEx(0, hm, path3, 3, &entry2);
    CHECK(st == ST_SUCCESS && entry2 == entry, "LdrFindResourceEx_U on manual PE with PAGE_NOACCESS gap");

    /* 3. LdrEnumResources on manual PE with gap */
    LDR_ENUM_RES_ENTRY_ enum_buf[8];
    ULONG ecnt = 8;
    st = pLdrEnumRes(hm, NULL, 0, &ecnt, enum_buf);
    CHECK(st == ST_SUCCESS && ecnt == 3, "LdrEnumResources finds all 3 resources despite gap");

    /* 4. Win32 FindResourceExW / FindResourceW / LoadResource / LockResource / SizeofResource */
    HRSRC hr = FindResourceExW(hm, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(10001), 0);
    CHECK(hr != NULL, "FindResourceExW(10, 10001)");
    if (hr) {
        HGLOBAL hg = LoadResource(hm, hr);
        void *lp = LockResource(hg);
        DWORD sz = SizeofResource(hm, hr);
        CHECK(hg != NULL && lp == img + 0x4200 && sz == 17, "Load/Lock/SizeofResource on manual PE");
    }
    HRSRC hr_named = FindResourceW(hm, L"CUSTOM_RES", MAKEINTRESOURCEW(10));
    CHECK(hr_named != NULL && SizeofResource(hm, hr_named) == 10, "FindResourceW named on manual PE");
    if (hr_named) {
        void *lp = LockResource(LoadResource(hm, hr_named));
        CHECK(lp == img + 0x4240 && memcmp(lp, "NAMED-DATA", 10) == 0, "named resource payload");
    }

    /* 5. EnumResourceTypesW */
    enum_saw_rcdata = 0;
    enum_saw_msgtable = 0;
    CHECK(EnumResourceTypesW(hm, enum_types_cb, 0) && enum_saw_rcdata == 1 && enum_saw_msgtable == 1,
          "EnumResourceTypesW on manual PE");

    /* 6. FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE) */
    WCHAR msgbuf[128] = {0};
    DWORD mn = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
                              hm, 0x1234, 0x0409, msgbuf, 128, NULL);
    CHECK(mn > 0 && wcscmp(msgbuf, L"ManualPE Message") == 0, "FormatMessageW FROM_HMODULE on manual PE");

    /* 7. GetProcAddress & LdrGetProcedureAddress on manual PE with gap */
    FARPROC p_alpha = GetProcAddress(hm, "AlphaFunc");
    FARPROC p_zeta  = GetProcAddress(hm, "ZetaFunc");
    FARPROC p_ord10 = GetProcAddress(hm, (LPCSTR)(uintptr_t)10);
    FARPROC p_fwd   = GetProcAddress(hm, "BetaFwd");
    FARPROC p_k32   = GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId");
    CHECK((void *)p_alpha == img + 0x3800, "GetProcAddress(AlphaFunc)");
    CHECK((void *)p_zeta  == img + 0x3810, "GetProcAddress(ZetaFunc)");
    CHECK((void *)p_ord10 == img + 0x3800, "GetProcAddress(#10)");
    CHECK(p_fwd != NULL && p_fwd == p_k32, "GetProcAddress forwarder BetaFwd -> kernel32.GetCurrentProcessId");

    SetLastError(0);
    CHECK(GetProcAddress(hm, "DoesNotExist") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND,
          "GetProcAddress missing symbol -> ERROR_PROC_NOT_FOUND");

    ANSI_STR_ as_alpha = { 9, 10, (char *)"AlphaFunc" };
    void *ldr_fn = NULL;
    CHECK(pLdrGPA(hm, &as_alpha, 0, &ldr_fn) == ST_SUCCESS && ldr_fn == img + 0x3800, "LdrGetProcedureAddress(AlphaFunc)");
    ldr_fn = NULL;
    CHECK(pLdrGPA(hm, NULL, 12, &ldr_fn) == ST_SUCCESS && ldr_fn == img + 0x3810, "LdrGetProcedureAddress(#12)");

    /* 8. RtlImageDirectoryEntryToData on manual PE with gap */
    ULONG dir_sz = 0;
    void *rdir = pRtlDir(hm, TRUE, IMAGE_DIRECTORY_ENTRY_RESOURCE, &dir_sz);
    CHECK(rdir == img + 0x4000 && dir_sz == 0x1000, "RtlImageDirectoryEntryToData on manual PE");

    /* ---- Part 3: Malformed / truncated / PAGE_NOACCESS fault-safety ---- */
    /* 3a. Non-PE buffer */
    BYTE *junk = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(junk != NULL, "alloc junk");
    if (junk) {
        memset(junk, 'X', 0x2000);
        entry = NULL;
        CHECK(pLdrFindRes((HMODULE)junk, &ri, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "non-PE LdrFindResource_U");
        CHECK(pLdrFindResEx(0, (HMODULE)junk, path3, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "non-PE LdrFindResourceEx_U");
        SetLastError(0);
        CHECK(GetProcAddress((HMODULE)junk, "AlphaFunc") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "non-PE GetProcAddress -> ERROR_MOD_NOT_FOUND (Windows 26100)");
        CHECK(pRtlDir((HMODULE)junk, TRUE, 2, &dir_sz) == NULL && dir_sz == 0, "non-PE RtlImageDirectoryEntryToData");

        /* 3b. PAGE_NOACCESS base */
        DWORD op = 0;
        VirtualProtect(junk, 0x2000, PAGE_NOACCESS, &op);
        CHECK(pLdrFindRes((HMODULE)junk, &ri, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "NOACCESS base LdrFindResource_U");
        CHECK(pLdrFindResEx(0, (HMODULE)junk, path3, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "NOACCESS base LdrFindResourceEx_U");
        SetLastError(0);
        CHECK(GetProcAddress((HMODULE)junk, "AlphaFunc") == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "NOACCESS base GetProcAddress");
        CHECK(pRtlDir((HMODULE)junk, TRUE, 2, &dir_sz) == NULL, "NOACCESS base RtlImageDirectoryEntryToData");
        VirtualFree(junk, 0, MEM_RELEASE);
    }

    /* 3c. OOB resource data RVA + M1: RT_MESSAGETABLE payload inside PAGE_NOACCESS gap */
    RES_DATA_ *d_msg = (RES_DATA_ *)(img + 0x41E0);
    DWORD saved_msg_rva = d_msg->OffsetToData;
    d_msg->OffsetToData = 0x1000u; /* inside PAGE_NOACCESS gap! */
    SetLastError(0);
    CHECK(FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
                         hm, 0x1234, 0x0409, msgbuf, 128, NULL) == 0,
          "M1: FormatMessageW with NOACCESS message table fails cleanly");
    NTSTATUS_ (WINAPI *pRtlFindMsg)(HMODULE, ULONG, ULONG, ULONG, const void **) =
        (NTSTATUS_ (WINAPI *)(HMODULE, ULONG, ULONG, ULONG, const void **))(void *)GetProcAddress(nt, "RtlFindMessage");
    if (pRtlFindMsg) {
        const void *ment = NULL;
        CHECK(pRtlFindMsg(hm, 11, 0x0409, 0x1234, &ment) != ST_SUCCESS,
              "M1: RtlFindMessage with NOACCESS message table fails cleanly");
    }
    d_msg->OffsetToData = saved_msg_rva;

    RES_DATA_ *d_10001 = (RES_DATA_ *)(img + 0x41D0);
    DWORD saved_rva = d_10001->OffsetToData;
    d_10001->OffsetToData = 0x7FFF0000u;
    CHECK(pLdrFindRes(hm, &ri, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "OOB resource data RVA fails cleanly");
    CHECK(pLdrFindResEx(0, hm, path3, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "OOB resource data RVA Ex fails cleanly");
    d_10001->OffsetToData = saved_rva;

    /* 3d. Resource directory and export directory pointing into PAGE_NOACCESS gap (+0x1000) */
    IMAGE_NT_HEADERS *nt_hdr = (IMAGE_NT_HEADERS *)(img + 0x80);
    nt_hdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress = 0x1000;
    nt_hdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1000;
    CHECK(pLdrFindRes(hm, &ri, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "NOACCESS .rsrc node fails cleanly");
    CHECK(pLdrFindResEx(0, hm, path3, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "NOACCESS .rsrc node Ex fails cleanly");
    CHECK(FindResourceExW(hm, MAKEINTRESOURCEW(10), MAKEINTRESOURCEW(10001), 0) == NULL, "NOACCESS .rsrc FindResourceExW fails cleanly");
    SetLastError(0);
    CHECK(GetProcAddress(hm, "AlphaFunc") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND, "NOACCESS .edata fails cleanly");

    /* 3e. Bad e_lfanew pointing into PAGE_NOACCESS gap or huge value */
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
    dos->e_lfanew = 0x1000;
    CHECK(pLdrFindRes(hm, &ri, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "NOACCESS e_lfanew fails cleanly");
    CHECK(pLdrFindResEx(0, hm, path3, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "NOACCESS e_lfanew Ex fails cleanly");
    CHECK(pRtlDir(hm, TRUE, 2, &dir_sz) == NULL, "NOACCESS e_lfanew RtlImageDirectoryEntryToData fails cleanly");
    dos->e_lfanew = 0x7FFFFFFF;
    CHECK(pLdrFindRes(hm, &ri, 3, &entry) == ST_RESOURCE_DATA_NOT_FOUND, "huge e_lfanew fails cleanly");
    CHECK(pRtlDir(hm, TRUE, 2, &dir_sz) == NULL, "huge e_lfanew RtlImageDirectoryEntryToData fails cleanly");

    VirtualFree(img, 0, MEM_RELEASE);
}

/* ================================================================== Part 4: OpenSSL CA bundle in prefix */

static void test_openssl_ca_bundle(void)
{
    /* Verify C:\Program Files\Common Files\SSL\cert.pem exists & is readable if a host CA bundle exists */
    HANDLE h = CreateFileW(L"C:\\Program Files\\Common Files\\SSL\\cert.pem",
                           GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "OpenSSL cert.pem exists in prefix");
    if (h != INVALID_HANDLE_VALUE) {
        char buf[4096];
        DWORD got = 0;
        BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &got, NULL);
        CloseHandle(h);
        buf[got] = '\0';
        CHECK(ok && got > 64 && strstr(buf, "-----BEGIN CERTIFICATE-----") != NULL,
              "cert.pem contains PEM certificate data");
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (nt) {
        test_exact_lengths(nt);
        test_manual_pe_with_gap(nt);
    }
    test_openssl_ca_bundle();
    if (fails) {
        fprintf(stderr, "GAME_P0_563 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("GAME_P0_563 OK\n");
    return 0;
}
