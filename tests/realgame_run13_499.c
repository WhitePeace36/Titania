/* Topic 499 regression tests (Run 13 pure-Windows-parity fixes):
 *  1. ARC Raiders / The Finals: NtWaitForKeyedEvent & NtReleaseKeyedEvent real Windows 10/11 precedence
 *     (odd key -> timeout probe -> handle/type/access), matching NtWaitForSingleObject probe-before-handle.
 *  2. AION 2: PF_INSTR (execute fault) at NULL / unmapped address with [RSP] == 0 on both a custom
 *     VirtualAlloc stack and the normal thread stack dispatches STATUS_ACCESS_VIOLATION ({8, addr}) to VEH.
 *  3. FragPunk: C:\windows\system32\ntoskrnl.exe & hal.dll materialized as valid PE32+ native images with
 *     valid CheckSum, SEC_IMAGE section mapping, Windows 10 version info, zero Titania/Linux/Wine strings,
 *     never executed as user-mode DLLs by LoadLibrary, and accessible as datafiles.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)
#define CHECK_EQ(a, b) do { \
    unsigned long long _a = (unsigned long long)(a), _b = (unsigned long long)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL line %d: %s == 0x%llx, want 0x%llx\n", __LINE__, #a, _a, _b); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_SUCCESS              ((NTSTATUS_)0x00000000)
#define ST_IMAGE_NOT_AT_BASE    ((NTSTATUS_)0x40000003)
#define ST_ACCESS_VIOLATION     ((NTSTATUS_)0xC0000005)
#define ST_INVALID_HANDLE       ((NTSTATUS_)0xC0000008)
#define ST_ACCESS_DENIED        ((NTSTATUS_)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH ((NTSTATUS_)0xC0000024)
#define ST_INVALID_PARAM_1      ((NTSTATUS_)0xC00000EF)

#define GETNT(name) ((name##_t)(void *)GetProcAddress(nt, #name))

/* ================================================================== 1. KeyedEvent precedence */
static void test_keyed_event_precedence(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    if (!nt) return;

    typedef NTSTATUS_ (WINAPI *NtWaitForSingleObject_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *NtCreateKeyedEvent_t)(HANDLE *, ACCESS_MASK, void *, ULONG);
    typedef NTSTATUS_ (WINAPI *NtWaitForKeyedEvent_t)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS_ (WINAPI *NtReleaseKeyedEvent_t)(HANDLE, void *, BOOLEAN, const LARGE_INTEGER *);

    NtWaitForSingleObject_t pWFSO = GETNT(NtWaitForSingleObject);
    NtCreateKeyedEvent_t    pCKE  = GETNT(NtCreateKeyedEvent);
    NtWaitForKeyedEvent_t   pWKE  = GETNT(NtWaitForKeyedEvent);
    NtReleaseKeyedEvent_t   pRKE  = GETNT(NtReleaseKeyedEvent);
    CHECK(pWFSO && pCKE && pWKE && pRKE, "missing ntdll keyed-event/wait exports");
    if (!pWFSO || !pCKE || !pWKE || !pRKE) return;

    const LARGE_INTEGER *bad_to = (const LARGE_INTEGER *)(INT_PTR)-10000;
    HANDLE selfp = (HANDLE)(INT_PTR)-1;
    HANDLE bad_h = (HANDLE)(uintptr_t)0xdead0;

    /* Real Windows 10/11 precedence (Topic 508): odd key -> ProbeForRead(Timeout) -> ObReferenceObjectByHandle */
    LARGE_INTEGER zero; zero.QuadPart = 0;
    CHECK_EQ(pWKE(selfp, (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRKE(selfp, (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWKE(selfp, (void *)0, FALSE, &zero),  ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pRKE(selfp, (void *)0, FALSE, &zero),  ST_OBJECT_TYPE_MISMATCH);
    CHECK_EQ(pWKE(bad_h, (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRKE(bad_h, (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWKE(bad_h, (void *)0, FALSE, NULL),   ST_INVALID_HANDLE);
    CHECK_EQ(pRKE(bad_h, (void *)0, FALSE, NULL),   ST_INVALID_HANDLE);
    CHECK_EQ(pWKE(NULL,  (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pRKE(NULL,  (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWKE(selfp, (void *)1, FALSE, bad_to), ST_INVALID_PARAM_1);
    CHECK_EQ(pRKE(selfp, (void *)1, FALSE, bad_to), ST_INVALID_PARAM_1);

    HANDLE ke = NULL;
    CHECK_EQ(pCKE(&ke, 0x001F0003 /* KEYEDEVENT_ALL_ACCESS */, NULL, 0), ST_SUCCESS);
    CHECK(ke != NULL, "NtCreateKeyedEvent returned NULL handle");
    if (ke) {
        CHECK_EQ(pWKE(ke, (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
        CHECK_EQ(pRKE(ke, (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
        HANDLE ke_wake_only = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), ke, GetCurrentProcess(), &ke_wake_only,
                              2 /* KEYEDEVENT_WAKE */, FALSE, 0), "DuplicateHandle wake-only failed");
        if (ke_wake_only) {
            CHECK_EQ(pWKE(ke_wake_only, (void *)0, FALSE, bad_to), ST_ACCESS_VIOLATION);
            CHECK_EQ(pWKE(ke_wake_only, (void *)0, FALSE, &zero),  ST_ACCESS_DENIED);
            CloseHandle(ke_wake_only);
        }
        CloseHandle(ke);
    }

    /* Group A preserved: NtWaitForSingleObject STILL probes Timeout before handle validation */
    CHECK_EQ(pWFSO(selfp, FALSE, bad_to), ST_ACCESS_VIOLATION);
    CHECK_EQ(pWFSO(bad_h, FALSE, bad_to), ST_ACCESS_VIOLATION);
}

/* ================================================================== 2. PF_INSTR guest VEH dispatch */
uintptr_t g_saved_sp = 0;
static volatile LONG      g_veh_hits   = 0;
static volatile DWORD     g_veh_code   = 0;
static volatile DWORD     g_veh_nparam = 0;
static volatile ULONG_PTR g_veh_info0  = 0;
static volatile ULONG_PTR g_veh_info1  = 0;
static volatile ULONG_PTR g_veh_ip     = 0;
static volatile ULONG_PTR g_veh_sp     = 0;
static volatile uintptr_t g_veh_resume = 0;

int custom_stack_jump(void *custom_sp, uintptr_t target);
void custom_stack_recover(void);
int normal_stack_push0_ret(void);
void normal_stack_recover(void);

#ifdef _WIN64
__asm__(
    ".text\n"
    ".globl custom_stack_jump\n"
    "custom_stack_jump:\n"
    "\tpushq %rbp\n"
    "\tmovq %rsp, %rbp\n"
    "\tmovq %rsp, g_saved_sp(%rip)\n"
    "\tmovq %rcx, %rsp\n"
    "\tjmp *%rdx\n"
    ".globl custom_stack_recover\n"
    "custom_stack_recover:\n"
    "\tmovq g_saved_sp(%rip), %rsp\n"
    "\tpopq %rbp\n"
    "\tmovl $1, %eax\n"
    "\tret\n"
    ".globl normal_stack_push0_ret\n"
    "normal_stack_push0_ret:\n"
    "\tpushq %rbp\n"
    "\tmovq %rsp, %rbp\n"
    "\tmovq %rsp, g_saved_sp(%rip)\n"
    "\tpushq $0\n"
    "\tpushq $0\n"
    "\tret\n"
    ".globl normal_stack_recover\n"
    "normal_stack_recover:\n"
    "\tmovq g_saved_sp(%rip), %rsp\n"
    "\tpopq %rbp\n"
    "\tmovl $1, %eax\n"
    "\tret\n"
);
#else
__asm__(
    ".text\n"
    ".globl _custom_stack_jump\n"
    "_custom_stack_jump:\n"
    "\tpushl %ebp\n"
    "\tmovl %esp, %ebp\n"
    "\tmovl 8(%ebp), %ecx\n"
    "\tmovl 12(%ebp), %edx\n"
    "\tmovl %esp, _g_saved_sp\n"
    "\tmovl %ecx, %esp\n"
    "\tjmp *%edx\n"
    ".globl _custom_stack_recover\n"
    "_custom_stack_recover:\n"
    "\tmovl _g_saved_sp, %esp\n"
    "\tpopl %ebp\n"
    "\tmovl $1, %eax\n"
    "\tret\n"
    ".globl _normal_stack_push0_ret\n"
    "_normal_stack_push0_ret:\n"
    "\tpushl %ebp\n"
    "\tmovl %esp, %ebp\n"
    "\tmovl %esp, _g_saved_sp\n"
    "\tpushl $0\n"
    "\tpushl $0\n"
    "\tret\n"
    ".globl _normal_stack_recover\n"
    "_normal_stack_recover:\n"
    "\tmovl _g_saved_sp, %esp\n"
    "\tpopl %ebp\n"
    "\tmovl $1, %eax\n"
    "\tret\n"
);
#endif

static LONG CALLBACK run13_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_resume) return EXCEPTION_CONTINUE_SEARCH;
    EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *ctx = ep->ContextRecord;
    g_veh_hits++;
    g_veh_code   = er->ExceptionCode;
    g_veh_nparam = er->NumberParameters;
    g_veh_info0  = er->NumberParameters >= 1 ? er->ExceptionInformation[0] : 0;
    g_veh_info1  = er->NumberParameters >= 2 ? er->ExceptionInformation[1] : 0;
#ifdef _WIN64
    g_veh_ip = (ULONG_PTR)ctx->Rip;
    g_veh_sp = (ULONG_PTR)ctx->Rsp;
    ctx->Rip = (DWORD64)g_veh_resume;
#else
    g_veh_ip = (ULONG_PTR)ctx->Eip;
    g_veh_sp = (ULONG_PTR)ctx->Esp;
    ctx->Eip = (DWORD)g_veh_resume;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_pf_instr_guest_veh(void)
{
    void *hveh = AddVectoredExceptionHandler(1, run13_veh);
    CHECK(hveh != NULL, "AddVectoredExceptionHandler failed");
    if (!hveh) return;

    BYTE *cstack = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(cstack != NULL, "VirtualAlloc 64 KiB custom stack failed");
    if (cstack) {
        BYTE *top = cstack + 65536 - 0x20;
        *(uintptr_t *)top = 0;

        /* 2a. Custom VirtualAlloc stack ([RSP] == 0), jmp 0x0 (exact AION 2 bb64.dll repro) */
        g_veh_hits = 0; g_veh_code = 0; g_veh_nparam = 0; g_veh_info0 = 0; g_veh_info1 = 0xDEAD;
        g_veh_ip = 0xDEAD; g_veh_sp = 0;
        g_veh_resume = (uintptr_t)&custom_stack_recover;
        int rc = custom_stack_jump(top, 0);
        g_veh_resume = 0;
        CHECK_EQ(rc, 1);
        CHECK_EQ(g_veh_hits, 1);
        CHECK_EQ(g_veh_code, EXCEPTION_ACCESS_VIOLATION);
        CHECK_EQ(g_veh_nparam, 2);
        CHECK_EQ(g_veh_info0, 8);
        CHECK_EQ(g_veh_info1, 0);
        CHECK_EQ(g_veh_ip, 0);
        CHECK_EQ(g_veh_sp, (ULONG_PTR)top);

        /* 2b. Custom VirtualAlloc stack ([RSP] == 0), jmp 0x1000 (non-zero unmapped) */
        g_veh_hits = 0; g_veh_code = 0; g_veh_nparam = 0; g_veh_info0 = 0; g_veh_info1 = 0xDEAD;
        g_veh_ip = 0xDEAD; g_veh_sp = 0;
        g_veh_resume = (uintptr_t)&custom_stack_recover;
        rc = custom_stack_jump(top, 0x1000);
        g_veh_resume = 0;
        CHECK_EQ(rc, 1);
        CHECK_EQ(g_veh_hits, 1);
        CHECK_EQ(g_veh_code, EXCEPTION_ACCESS_VIOLATION);
        CHECK_EQ(g_veh_nparam, 2);
        CHECK_EQ(g_veh_info0, 8);
        CHECK_EQ(g_veh_info1, 0x1000);
        CHECK_EQ(g_veh_ip, 0x1000);
        CHECK_EQ(g_veh_sp, (ULONG_PTR)top);

        VirtualFree(cstack, 0, MEM_RELEASE);
    }

    /* 2c. Normal thread stack: push 0; push 0; ret -> Rip == 0 and [Rsp] == 0 */
    g_veh_hits = 0; g_veh_code = 0; g_veh_nparam = 0; g_veh_info0 = 0; g_veh_info1 = 0xDEAD;
    g_veh_ip = 0xDEAD; g_veh_sp = 0;
    g_veh_resume = (uintptr_t)&normal_stack_recover;
    int rc = normal_stack_push0_ret();
    g_veh_resume = 0;
    CHECK_EQ(rc, 1);
    CHECK_EQ(g_veh_hits, 1);
    CHECK_EQ(g_veh_code, EXCEPTION_ACCESS_VIOLATION);
    CHECK_EQ(g_veh_nparam, 2);
    CHECK_EQ(g_veh_info0, 8);
    CHECK_EQ(g_veh_info1, 0);
    CHECK_EQ(g_veh_ip, 0);

    RemoveVectoredExceptionHandler(hveh);
}

/* ================================================================== 3. system32 ntoskrnl.exe & hal.dll */
static int mem_has_ci(const BYTE *buf, size_t len, const char *needle)
{
    size_t nlen = strlen(needle);
    if (nlen == 0 || len < nlen) return 0;
    for (size_t i = 0; i <= len - nlen; i++) {
        size_t j = 0;
        while (j < nlen && tolower((unsigned char)buf[i + j]) == tolower((unsigned char)needle[j])) j++;
        if (j == nlen) return 1;
    }
    /* Also check UTF-16LE encoding */
    if (len >= nlen * 2) {
        for (size_t i = 0; i <= len - nlen * 2; i++) {
            size_t j = 0;
            while (j < nlen && buf[i + j * 2 + 1] == 0 &&
                   tolower((unsigned char)buf[i + j * 2]) == tolower((unsigned char)needle[j])) j++;
            if (j == nlen) return 1;
        }
    }
    return 0;
}

static void check_kernel_stub(const WCHAR *path, const WCHAR *want_desc, int expect_dll)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS_ (WINAPI *NtCreateSection_t)(HANDLE *, ACCESS_MASK, void *, const LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    typedef NTSTATUS_ (WINAPI *NtMapViewOfSection_t)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, const LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *NtUnmapViewOfSection_t)(HANDLE, void *);
    NtCreateSection_t      pCreateSec = GETNT(NtCreateSection);
    NtMapViewOfSection_t   pMapView   = GETNT(NtMapViewOfSection);
    NtUnmapViewOfSection_t pUnmapView = GETNT(NtUnmapViewOfSection);
    CHECK(pCreateSec && pMapView && pUnmapView, "missing Nt*Section exports");

    /* CreateFileW */
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(%ls) failed err=%lu", path, GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    DWORD fsize = GetFileSize(hf, NULL);
    CHECK(fsize >= 0x600 && fsize != INVALID_FILE_SIZE, "%ls unexpected size %lu", path, fsize);
    BYTE *raw = (BYTE *)malloc(fsize);
    DWORD rd = 0;
    CHECK(raw != NULL && ReadFile(hf, raw, fsize, &rd, NULL) && rd == fsize, "ReadFile(%ls) failed", path);
    if (raw && rd == fsize) {
        /* Valid PE32+ native headers */
        CHECK(raw[0] == 'M' && raw[1] == 'Z', "%ls bad MZ", path);
        DWORD pe = *(const DWORD *)(raw + 0x3C);
        CHECK(pe >= 0x40 && pe + 0x108 <= fsize && memcmp(raw + pe, "PE\0\0", 4) == 0, "%ls bad PE sig", path);
        if (pe + 0x108 <= fsize) {
            const IMAGE_FILE_HEADER *fh = (const IMAGE_FILE_HEADER *)(raw + pe + 4);
            const BYTE *oh = raw + pe + 24;
            CHECK_EQ(fh->Machine, 0x8664);
            CHECK(fh->NumberOfSections >= 1, "%ls has 0 sections", path);
            if (expect_dll) CHECK((fh->Characteristics & IMAGE_FILE_DLL) != 0, "%ls missing DLL flag", path);
            else            CHECK((fh->Characteristics & IMAGE_FILE_DLL) == 0, "%ls has unexpected DLL flag", path);
            CHECK_EQ(*(const WORD *)oh, 0x20B); /* PE32+ */
            DWORD size_of_image = *(const DWORD *)(oh + 56);
            DWORD checksum      = *(const DWORD *)(oh + 64);
            WORD  subsys        = *(const WORD  *)(oh + 68);
            CHECK(size_of_image >= 0x2000, "%ls SizeOfImage too small: 0x%lx", path, size_of_image);
            CHECK_EQ(subsys, 1 /* IMAGE_SUBSYSTEM_NATIVE */);
            CHECK(checksum != 0, "%ls CheckSum is 0", path);

            /* Verify PE CheckSum matches imagehlp!MapFileAndCheckSumW */
            HMODULE dbg = LoadLibraryA("imagehlp.dll");
            if (dbg) {
                typedef DWORD (WINAPI *MapFileAndCheckSumW_t)(const WCHAR *, DWORD *, DWORD *);
                MapFileAndCheckSumW_t pMFCS = (MapFileAndCheckSumW_t)(void *)GetProcAddress(dbg, "MapFileAndCheckSumW");
                if (pMFCS) {
                    DWORD hsum = 0, csum = 0;
                    CHECK_EQ(pMFCS(path, &hsum, &csum), 0);
                    CHECK(hsum == checksum && csum == checksum, "%ls CheckSum mismatch hdr=%#lx calc=%#lx", path, hsum, csum);
                }
                FreeLibrary(dbg);
            }
        }
        /* Zero guest-visible fingerprint strings */
        CHECK(!mem_has_ci(raw, fsize, "titania"), "%ls leaked 'titania' string", path);
        CHECK(!mem_has_ci(raw, fsize, "linux"),   "%ls leaked 'linux' string", path);
        CHECK(!mem_has_ci(raw, fsize, "wine"),    "%ls leaked 'wine' string", path);
    }
    free(raw);

    /* NtCreateSection(SEC_IMAGE) + NtMapViewOfSection */
    if (pCreateSec && pMapView && pUnmapView) {
        HANDLE hsec = NULL;
        NTSTATUS_ st = pCreateSec(&hsec, SECTION_MAP_READ | SECTION_QUERY, NULL, NULL,
                                  PAGE_READONLY, 0x01000000 /* SEC_IMAGE */, hf);
        CHECK(st == ST_SUCCESS && hsec != NULL, "NtCreateSection(SEC_IMAGE, %ls) failed st=%#lx", path, (unsigned long)st);
        if (st == ST_SUCCESS && hsec) {
            void *base = NULL;
            SIZE_T vsz = 0;
            NTSTATUS_ mst = pMapView(hsec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz,
                                     2 /* ViewUnmap */, 0, PAGE_READONLY);
            CHECK((mst == ST_SUCCESS || mst == ST_IMAGE_NOT_AT_BASE) && base != NULL && vsz >= 0x2000,
                  "NtMapViewOfSection(%ls) failed st=%#lx base=%p vsz=%zu", path, (unsigned long)mst, base, (size_t)vsz);
            if (base) {
                const BYTE *img = (const BYTE *)base;
                DWORD pe = *(const DWORD *)(img + 0x3C);
                CHECK(img[0] == 'M' && img[1] == 'Z' && pe + 4 < vsz && memcmp(img + pe, "PE\0\0", 4) == 0,
                      "%ls mapped SEC_IMAGE view invalid PE headers", path);
                CHECK_EQ(pUnmapView(GetCurrentProcess(), base), ST_SUCCESS);
            }
            CloseHandle(hsec);
        }
    }
    CloseHandle(hf);

    /* GetFileVersionInfoW */
    HMODULE ver = LoadLibraryA("version.dll");
    CHECK(ver != NULL, "LoadLibraryA(version.dll) failed");
    if (ver) {
        typedef DWORD (WINAPI *GFVISW_t)(const WCHAR *, DWORD *);
        typedef BOOL  (WINAPI *GFVIW_t)(const WCHAR *, DWORD, DWORD, void *);
        typedef BOOL  (WINAPI *VQVW_t)(const void *, const WCHAR *, void **, UINT *);
        GFVISW_t pSize  = (GFVISW_t)(void *)GetProcAddress(ver, "GetFileVersionInfoSizeW");
        GFVIW_t  pInfo  = (GFVIW_t)(void *)GetProcAddress(ver, "GetFileVersionInfoW");
        VQVW_t   pQuery = (VQVW_t)(void *)GetProcAddress(ver, "VerQueryValueW");
        if (pSize && pInfo && pQuery) {
            DWORD hnd = 0, sz = pSize(path, &hnd);
            CHECK(sz > 0, "GetFileVersionInfoSizeW(%ls) == 0 err=%lu", path, GetLastError());
            if (sz > 0) {
                void *vbuf = malloc(sz);
                CHECK(vbuf && pInfo(path, 0, sz, vbuf), "GetFileVersionInfoW(%ls) failed", path);
                if (vbuf) {
                    WCHAR *val = NULL; UINT vlen = 0;
                    CHECK(pQuery(vbuf, L"\\StringFileInfo\\040904B0\\CompanyName", (void **)&val, &vlen) &&
                          val && wcscmp(val, L"Microsoft Corporation") == 0, "%ls CompanyName mismatch", path);
                    val = NULL; vlen = 0;
                    CHECK(pQuery(vbuf, L"\\StringFileInfo\\040904B0\\FileDescription", (void **)&val, &vlen) &&
                          val && wcscmp(val, want_desc) == 0, "%ls FileDescription mismatch", path);
                    free(vbuf);
                }
            }
        }
        FreeLibrary(ver);
    }

    /* Never executed/loaded as native user-mode DLL via LoadLibraryW; LOAD_LIBRARY_AS_DATAFILE succeeds */
    HMODULE bad_mod = LoadLibraryW(path);
    CHECK(bad_mod == NULL, "LoadLibraryW(%ls) unexpectedly succeeded (%p)", path, (void *)bad_mod);
    if (bad_mod) FreeLibrary(bad_mod);

    HMODULE df_mod = LoadLibraryExW(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(df_mod != NULL, "LoadLibraryExW(%ls, LOAD_LIBRARY_AS_DATAFILE) failed err=%lu", path, GetLastError());
    if (df_mod) CHECK(FreeLibrary(df_mod), "FreeLibrary(datafile %ls) failed", path);
}

static void test_kernel_os_stubs(void)
{
#ifdef _WIN64
    check_kernel_stub(L"C:\\windows\\system32\\ntoskrnl.exe", L"NT Kernel & System", 0);
    check_kernel_stub(L"C:\\windows\\system32\\hal.dll",      L"Hardware Abstraction Layer DLL", 1);
#else
    /* WOW64: native x64 kernel images live in System32 (Sysnative from 32-bit), NOT SysWOW64 */
    check_kernel_stub(L"C:\\windows\\Sysnative\\ntoskrnl.exe", L"NT Kernel & System", 0);
    check_kernel_stub(L"C:\\windows\\Sysnative\\hal.dll",      L"Hardware Abstraction Layer DLL", 1);
    CHECK(GetFileAttributesW(L"C:\\windows\\SysWOW64\\ntoskrnl.exe") == INVALID_FILE_ATTRIBUTES,
          "SysWOW64\\ntoskrnl.exe should not exist");
    CHECK(GetFileAttributesW(L"C:\\windows\\SysWOW64\\hal.dll") == INVALID_FILE_ATTRIBUTES,
          "SysWOW64\\hal.dll should not exist");
#endif
}

int main(void)
{
    test_keyed_event_precedence();
    test_pf_instr_guest_veh();
    test_kernel_os_stubs();

    if (g_fail) {
        fprintf(stderr, "REALGAME_RUN13_499 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("REALGAME_RUN13_499 OK\n");
    return 0;
}
