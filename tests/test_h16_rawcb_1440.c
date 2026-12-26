/*
 * Regression tests for Hunt-16 raw callback / hook-chain / IMallocSpy / COM / D2D1 ComBox fixes:
 *   - SIB-H16CB2-4 (ntdll_ldr.cpp):       LdrEnumerateLoadedModules & LdrVerifyImageMatchesChecksum(Ex) tt_code_callable + guest scratch + SEH unwind
 *   - sib-scan-hook-chain (ntdll_ldr.cpp): LdrAddRefDll & LdrQueryOptionalDelayLoadedAPI no upward kernel32 calls; LdrGetDllHandleByName hooks
 *   - SIB-H16CB2-1 (dinput.cpp):           All 6 DirectInput enumeration callbacks validate tt_code_callable
 *   - SIB-H16CB2-5 (ntdll_proc_rtl.cpp / kernel32_win10_txf.cpp): RtlEnumProcessHeaps & SecureMemoryCacheCallback tt_code_callable + UnwindUndo
 *   - SIB-H16CB2-8 (kernelbase_nls_ext.cpp): NlsDispatchAnsiEnumProc tt_code_callable
 *   - H16P-1 & H16P-2 (misc.cpp):          IMallocSpy AppCall + per-slot probes; CoGetCallContext probes/AppCall/tt_poke; CoRevokeInitializeSpy; tell_spies UnwindUndo
 *   - SIB-H16CB-4 & SIB-H16CB-30 (d2d1_target.cpp): RenderTarget::{Set,Get}TextRenderingParams ComPin + UnwindUndo + tt_poke; RT::draw_text_layout rp UnwindUndo
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <d2d1.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_DLL_NOT_FOUND
#define STATUS_DLL_NOT_FOUND ((NTSTATUS)0xC0000135L)
#endif
#ifndef STATUS_PROCEDURE_NOT_FOUND
#define STATUS_PROCEDURE_NOT_FOUND ((NTSTATUS)0xC000007AL)
#endif
#ifndef DIERR_INVALIDPARAM
#define DIERR_INVALIDPARAM ((HRESULT)0x80070057L)
#endif

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define TEST_SEH_CODE 0xE0144001u

/* ---- Dual-arch SEH harness ---- */
struct seh_node { volatile LONG asked; DWORD code; };
#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void *alloc_nx_page(void)
{
    unsigned char *p = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) p[0] = 0xC3; /* ret instruction in non-executable memory */
    return p;
}

/* =========================================================================
 * 1. SIB-H16CB2-4 & sib-scan-hook-chain (src/ntdll_ldr.cpp)
 * ========================================================================= */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USTR_L;

typedef struct {
    void (WINAPI *ImportCallbackRoutine)(void *, const char *);
    void *ImportCallbackParameter;
} LDR_IMPORT_CB_L;

typedef struct {
    HANDLE SectionHandle;
    DWORD DesiredAccess;
    void *ObjA;
    ULONG SectionPageProtection;
    ULONG AllocationAttributes;
} LDR_SECTION_INFO_L;

typedef struct {
    ULONG Size;
    ULONG Flags;
    LDR_IMPORT_CB_L CallbackInfo;
    LDR_SECTION_INFO_L SectionInfo;
    USHORT ImageCharacteristics;
} LDR_VERIFY_INFO_L;

static int g_ldr_enum_hits = 0;
static void WINAPI ldr_enum_valid_cb(void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry; (void)ctx;
    g_ldr_enum_hits++;
    *stop = TRUE;
}

static int g_imp_hits = 0;
static int g_imp_throw = 0;
static int g_imp_addr_ok = 1;
static void WINAPI pe_imp_cb(void *ctx, const char *dll_name)
{
    (void)ctx;
    g_imp_hits++;
#ifndef __x86_64__
    if ((uintptr_t)dll_name >= 0x7FFEFFFFu) g_imp_addr_ok = 0;
#else
    if (!dll_name || !dll_name[0]) g_imp_addr_ok = 0;
#endif
    if (g_imp_throw) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
}

static uint32_t pe_calc_checksum(const uint8_t *buf, size_t len, size_t csum_off)
{
    uint64_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        if (i == csum_off || i == csum_off + 2) continue;
        uint16_t w = (uint16_t)(buf[i] | ((uint16_t)buf[i + 1] << 8));
        sum += w;
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if (len & 1) {
        sum += buf[len - 1];
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint32_t)(sum + len);
}

static HANDLE make_minimal_pe_file(WCHAR *out_path)
{
    /* Minimal valid PE32/PE32+ with 1 section (.rdata) containing 1 import descriptor ("kernel32.dll") */
    uint8_t pe[0x400];
    memset(pe, 0, sizeof pe);
    pe[0] = 'M'; pe[1] = 'Z';
    *(uint32_t *)(pe + 0x3C) = 0x80;
    memcpy(pe + 0x80, "PE\0\0", 4);
#ifdef __x86_64__
    *(uint16_t *)(pe + 0x84) = 0x8664; /* Machine */
    *(uint16_t *)(pe + 0x86) = 1;      /* NumberOfSections */
    *(uint16_t *)(pe + 0x94) = 0xF0;   /* SizeOfOptionalHeader */
    *(uint16_t *)(pe + 0x96) = 0x2022; /* Characteristics */
    *(uint16_t *)(pe + 0x98) = 0x020B; /* PE32+ Magic */
    *(uint32_t *)(pe + 0xB8) = 0x1000; /* SectionAlignment */
    *(uint32_t *)(pe + 0xBC) = 0x200;  /* FileAlignment */
    *(uint32_t *)(pe + 0xD0) = 0x2000; /* SizeOfImage */
    *(uint32_t *)(pe + 0xD4) = 0x200;  /* SizeOfHeaders */
    *(uint32_t *)(pe + 0x104) = 16;    /* NumberOfRvaAndSizes */
    /* DataDirectory[1] = Import Directory at RVA 0x1000, size 40 */
    *(uint32_t *)(pe + 0x110) = 0x1000;
    *(uint32_t *)(pe + 0x114) = 40;
    size_t sec_off = 0x188;
#else
    *(uint16_t *)(pe + 0x84) = 0x014C; /* Machine */
    *(uint16_t *)(pe + 0x86) = 1;      /* NumberOfSections */
    *(uint16_t *)(pe + 0x94) = 0xE0;   /* SizeOfOptionalHeader */
    *(uint16_t *)(pe + 0x96) = 0x2102; /* Characteristics */
    *(uint16_t *)(pe + 0x98) = 0x010B; /* PE32 Magic */
    *(uint32_t *)(pe + 0xB8) = 0x1000; /* SectionAlignment */
    *(uint32_t *)(pe + 0xBC) = 0x200;  /* FileAlignment */
    *(uint32_t *)(pe + 0xD0) = 0x2000; /* SizeOfImage */
    *(uint32_t *)(pe + 0xD4) = 0x200;  /* SizeOfHeaders */
    *(uint32_t *)(pe + 0xF4) = 16;     /* NumberOfRvaAndSizes */
    *(uint32_t *)(pe + 0x100) = 0x1000;
    *(uint32_t *)(pe + 0x104) = 40;
    size_t sec_off = 0x178;
#endif
    memcpy(pe + sec_off, ".rdata\0\0", 8);
    *(uint32_t *)(pe + sec_off + 8) = 0x200;   /* VirtualSize */
    *(uint32_t *)(pe + sec_off + 12) = 0x1000; /* VirtualAddress */
    *(uint32_t *)(pe + sec_off + 16) = 0x200;  /* SizeOfRawData */
    *(uint32_t *)(pe + sec_off + 20) = 0x200;  /* PointerToRawData */
    *(uint32_t *)(pe + sec_off + 36) = 0x40000040;
    /* Import descriptor at file offset 0x200 (RVA 0x1000): Name RVA = 0x1040 */
    *(uint32_t *)(pe + 0x200 + 12) = 0x1040;
    memcpy(pe + 0x240, "kernel32.dll", 13);
    /* CheckSum at optional header + 0x40 = 0x98 + 0x40 = 0xD8 */
    *(uint32_t *)(pe + 0xD8) = pe_calc_checksum(pe, sizeof pe, 0xD8);

    WCHAR dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"h16", 0, out_path);
    HANDLE hf = CreateFileW(out_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, pe, sizeof pe, &wr, NULL);
        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
    }
    return hf;
}

typedef NTSTATUS (WINAPI *PFN_LdrEnum)(void *, void (WINAPI *)(void *, void *, BOOLEAN *), void *);
typedef NTSTATUS (WINAPI *PFN_LdrVerify)(HANDLE, void (WINAPI *)(void *, const char *), void *, USHORT *);
typedef NTSTATUS (WINAPI *PFN_LdrVerifyEx)(HANDLE, LDR_VERIFY_INFO_L *);
typedef NTSTATUS (WINAPI *PFN_LdrAddRefDll)(ULONG, HMODULE);
typedef NTSTATUS (WINAPI *PFN_LdrQueryOptDelay)(HMODULE, const char *, const char *, ULONG);
typedef NTSTATUS (WINAPI *PFN_LdrGetDllHandleByName)(const USTR_L *, const USTR_L *, HMODULE *);
typedef NTSTATUS (WINAPI *PFN_LdrGetDllHandleEx)(ULONG, const WCHAR *, ULONG *, const USTR_L *, HMODULE *);
typedef NTSTATUS (WINAPI *PFN_LdrLoadAltResEx)(HMODULE, USHORT, void **, SIZE_T *, ULONG);
typedef BOOLEAN (WINAPI *PFN_LdrUnloadAltRes)(HMODULE);

struct verify_seh_arg { PFN_LdrVerify fn; HANDLE hf; };
static void call_verify_seh(void *p)
{
    struct verify_seh_arg *a = (struct verify_seh_arg *)p;
    a->fn(a->hf, pe_imp_cb, NULL, NULL);
}

static volatile LONG g_ldhe_hook_hits = 0;
static BYTE g_ldhe_orig[16];
static void *g_ldhe_addr = NULL;
static NTSTATUS WINAPI hooked_LdrGetDllHandleEx(ULONG flags, const WCHAR *path, ULONG *chars, const USTR_L *name, HMODULE *out)
{
    (void)flags; (void)path; (void)chars; (void)name;
    InterlockedIncrement(&g_ldhe_hook_hits);
    if (out) *out = (HMODULE)(uintptr_t)0x12340000u;
    return STATUS_SUCCESS;
}

static void test_ntdll_ldr(void *nx)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    PFN_LdrEnum pEnum = (PFN_LdrEnum)(void *)GetProcAddress(nt, "LdrEnumerateLoadedModules");
    PFN_LdrVerify pVer = (PFN_LdrVerify)(void *)GetProcAddress(nt, "LdrVerifyImageMatchesChecksum");
    PFN_LdrVerifyEx pVerEx = (PFN_LdrVerifyEx)(void *)GetProcAddress(nt, "LdrVerifyImageMatchesChecksumEx");
    PFN_LdrAddRefDll pAddRef = (PFN_LdrAddRefDll)(void *)GetProcAddress(nt, "LdrAddRefDll");
    PFN_LdrQueryOptDelay pQOpt = (PFN_LdrQueryOptDelay)(void *)GetProcAddress(nt, "LdrQueryOptionalDelayLoadedAPI");
    PFN_LdrGetDllHandleByName pByName = (PFN_LdrGetDllHandleByName)(void *)GetProcAddress(nt, "LdrGetDllHandleByName");
    void *pLdhe = (void *)GetProcAddress(nt, "LdrGetDllHandleEx");
    CHECK(pEnum && pVer && pVerEx && pAddRef && pQOpt && pByName && pLdhe, "resolve ntdll ldr exports");
    if (!pEnum || !pVer || !pVerEx || !pAddRef || !pQOpt || !pByName || !pLdhe) return;

    /* SIB-H16CB2-4: LdrEnumerateLoadedModules with NX callback must return STATUS_ACCESS_VIOLATION */
    NTSTATUS st = pEnum(NULL, (void (WINAPI *)(void *, void *, BOOLEAN *))nx, NULL);
    CHECK(st == STATUS_ACCESS_VIOLATION, "LdrEnumerateLoadedModules(NX) st=0x%08lx", (unsigned long)st);
    st = pEnum(NULL, (void (WINAPI *)(void *, void *, BOOLEAN *))(uintptr_t)0x1234, NULL);
    CHECK(st == STATUS_ACCESS_VIOLATION, "LdrEnumerateLoadedModules(unmapped) st=0x%08lx", (unsigned long)st);
    g_ldr_enum_hits = 0;
    st = pEnum(NULL, ldr_enum_valid_cb, NULL);
    CHECK(st == STATUS_SUCCESS && g_ldr_enum_hits == 1, "LdrEnumerateLoadedModules(valid) st=0x%08lx hits=%d", (unsigned long)st, g_ldr_enum_hits);

    /* SIB-H16CB2-4: LdrVerifyImageMatchesChecksum(Ex) with NX callback + guest scratch + SEH */
    WCHAR pe_path[MAX_PATH] = { 0 };
    HANDLE hf = make_minimal_pe_file(pe_path);
    CHECK(hf != INVALID_HANDLE_VALUE, "create minimal PE file");
    if (hf != INVALID_HANDLE_VALUE) {
        USHORT ch = 0;
        st = pVer(hf, (void (WINAPI *)(void *, const char *))nx, NULL, &ch);
        CHECK(st == STATUS_ACCESS_VIOLATION, "LdrVerifyImageMatchesChecksum(NX) st=0x%08lx", (unsigned long)st);
        LDR_VERIFY_INFO_L vi;
        memset(&vi, 0, sizeof vi);
        vi.Size = sizeof vi;
        vi.CallbackInfo.ImportCallbackRoutine = (void (WINAPI *)(void *, const char *))nx;
        st = pVerEx(hf, &vi);
        CHECK(st == STATUS_ACCESS_VIOLATION, "LdrVerifyImageMatchesChecksumEx(NX) st=0x%08lx", (unsigned long)st);

        /* Valid callback receives guest-accessible string pointer and survives SEH */
        g_imp_hits = 0; g_imp_throw = 0; g_imp_addr_ok = 1;
        st = pVer(hf, pe_imp_cb, NULL, &ch);
        CHECK(st == STATUS_SUCCESS && g_imp_hits == 1 && g_imp_addr_ok == 1,
              "LdrVerify(valid) st=0x%08lx hits=%d addr_ok=%d", (unsigned long)st, g_imp_hits, g_imp_addr_ok);

        g_imp_hits = 0; g_imp_throw = 1;
        struct seh_node sn = { 0, 0 };
        struct verify_seh_arg vsa = { pVer, hf };
        int caught = seh_call(call_verify_seh, &vsa, &sn);
        g_imp_throw = 0;
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "LdrVerify SEH caught=%d code=0x%08lx", caught, (unsigned long)sn.code);

        CloseHandle(hf);
        DeleteFileW(pe_path);
    }

    /* sib-scan-hook-chain: LdrAddRefDll + LdrQueryOptionalDelayLoadedAPI */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    SetLastError(0x13579u);
    CHECK(pAddRef(0, k32) == STATUS_SUCCESS && GetLastError() == 0x13579u, "LdrAddRefDll(0, k32)");
    CHECK(pAddRef(1, k32) == STATUS_SUCCESS && GetLastError() == 0x13579u, "LdrAddRefDll(PIN, k32)");
    CHECK(pAddRef(2, k32) == STATUS_INVALID_PARAMETER, "LdrAddRefDll(bad flags)");
    CHECK(pAddRef(0, (HMODULE)((BYTE *)k32 + 0x10)) == STATUS_DLL_NOT_FOUND, "LdrAddRefDll(non-base)");
    CHECK(pAddRef(0, NULL) == STATUS_DLL_NOT_FOUND, "LdrAddRefDll(NULL)");

    SetLastError(0x24680u);
    CHECK(pQOpt(NULL, "kernel32.dll", "GetCurrentProcessId", 0) == STATUS_SUCCESS && GetLastError() == 0x24680u,
          "LdrQueryOptionalDelayLoadedAPI(k32, GetCurrentProcessId)");
    CHECK(pQOpt(NULL, "kernel32.dll", "NoSuchExportXYZ_1440", 0) == STATUS_PROCEDURE_NOT_FOUND,
          "LdrQueryOptionalDelayLoadedAPI(missing export)");
    CHECK(pQOpt(NULL, "no_such_dll_1440.dll", "Foo", 0) == STATUS_PROCEDURE_NOT_FOUND,
          "LdrQueryOptionalDelayLoadedAPI(missing dll)");
    CHECK(pQOpt(NULL, "kernel32.dll", (const char *)(uintptr_t)1, 0) == STATUS_SUCCESS ||
          pQOpt(NULL, "kernel32.dll", (const char *)(uintptr_t)1, 0) == STATUS_PROCEDURE_NOT_FOUND,
          "LdrQueryOptionalDelayLoadedAPI(ordinal)");

    /* sib-scan-hook-chain: LdrGetDllHandleByName must honor inline hook on ntdll!LdrGetDllHandleEx */
    g_ldhe_addr = pLdhe;
    DWORD oldp = 0;
    if (VirtualProtect(pLdhe, 16, PAGE_EXECUTE_READWRITE, &oldp)) {
        memcpy(g_ldhe_orig, pLdhe, 16);
        BYTE *code = (BYTE *)pLdhe;
#ifdef __x86_64__
        /* movabs rax, hooked_LdrGetDllHandleEx; jmp rax */
        code[0] = 0x48; code[1] = 0xB8;
        uintptr_t dst = (uintptr_t)hooked_LdrGetDllHandleEx;
        memcpy(code + 2, &dst, 8);
        code[10] = 0xFF; code[11] = 0xE0;
#else
        /* mov eax, hooked_LdrGetDllHandleEx; jmp eax */
        code[0] = 0xB8;
        uintptr_t dst = (uintptr_t)hooked_LdrGetDllHandleEx;
        memcpy(code + 1, &dst, 4);
        code[5] = 0xFF; code[6] = 0xE0;
#endif
        FlushInstructionCache(GetCurrentProcess(), pLdhe, 16);
        g_ldhe_hook_hits = 0;
        WCHAR nm[] = L"kernel32.dll";
        USTR_L us = { (USHORT)(sizeof(nm) - 2), (USHORT)sizeof(nm), nm };
        HMODULE out_m = NULL;
        st = pByName(&us, NULL, &out_m);
        memcpy(pLdhe, g_ldhe_orig, 16);
        FlushInstructionCache(GetCurrentProcess(), pLdhe, 16);
        VirtualProtect(pLdhe, 16, oldp, &oldp);
        CHECK(st == STATUS_SUCCESS && g_ldhe_hook_hits == 1 && out_m == (HMODULE)(uintptr_t)0x12340000u,
              "LdrGetDllHandleByName hooked LdrGetDllHandleEx st=0x%08lx hits=%ld out=%p",
              (unsigned long)st, (long)g_ldhe_hook_hits, (void *)out_m);
    }

    /* R1 #1: free_alt_mod must unmap datafile handle via FreeLibrary (not leak via tt_free_library) */
    PFN_LdrLoadAltResEx pLoadAlt = (PFN_LdrLoadAltResEx)(void *)GetProcAddress(nt, "LdrLoadAlternateResourceModuleEx");
    PFN_LdrUnloadAltRes pUnloadAlt = (PFN_LdrUnloadAltRes)(void *)GetProcAddress(nt, "LdrUnloadAlternateResourceModule");
    CHECK(pLoadAlt && pUnloadAlt, "resolve Ldr{Load,Unload}AlternateResourceModule");
    if (pLoadAlt && pUnloadAlt) {
        WCHAR dll_path[MAX_PATH] = { 0 };
        HANDLE hd = make_minimal_pe_file(dll_path);
        CHECK(hd != INVALID_HANDLE_VALUE, "create temp PE for alt-res test");
        if (hd != INVALID_HANDLE_VALUE) {
            CloseHandle(hd);
            WCHAR mun_path[MAX_PATH + 8] = { 0 };
            _snwprintf(mun_path, MAX_PATH + 7, L"%s.mun", dll_path);
            CHECK(CopyFileW(dll_path, mun_path, FALSE) != 0, "copy temp PE to .mun");
            HMODULE hdll = LoadLibraryExW(dll_path, NULL, DONT_RESOLVE_DLL_REFERENCES);
            CHECK(hdll != NULL, "LoadLibraryExW(temp PE, DONT_RESOLVE_DLL_REFERENCES)");
            if (hdll) {
                void *alt_base = NULL;
                SIZE_T alt_sz = 0;
                st = pLoadAlt(hdll, 0, &alt_base, &alt_sz, 0x01000000u /* LDR_LOAD_ALT_RESOURCE_MUN_MODE */);
                CHECK(st == STATUS_SUCCESS && alt_base != NULL && alt_sz > 0,
                      "LdrLoadAlternateResourceModuleEx(MUN) st=0x%08lx base=%p sz=%lu",
                      (unsigned long)st, alt_base, (unsigned long)alt_sz);
                if (st == STATUS_SUCCESS && alt_base) {
                    MEMORY_BASIC_INFORMATION mbi;
                    memset(&mbi, 0, sizeof mbi);
                    CHECK(VirtualQuery(alt_base, &mbi, sizeof mbi) && mbi.State == MEM_COMMIT,
                          "alt-res mapping committed before unload (state=0x%lx)", (unsigned long)mbi.State);
                    CHECK(pUnloadAlt(hdll) == TRUE, "LdrUnloadAlternateResourceModule");
                    memset(&mbi, 0, sizeof mbi);
                    CHECK(VirtualQuery(alt_base, &mbi, sizeof mbi) && mbi.State == MEM_FREE,
                          "R1 #1 free_alt_mod must unmap datafile (state=0x%lx, want MEM_FREE)", (unsigned long)mbi.State);
                }
                FreeLibrary(hdll);
            }
            DeleteFileW(mun_path);
            DeleteFileW(dll_path);
        }
    }
}

/* =========================================================================
 * 2. SIB-H16CB2-1: DirectInput 6 enumeration APIs (src/dinput.cpp)
 * ========================================================================= */
DEFINE_GUID(IID_IDirectInput8W_L, 0xBF798031, 0x483A, 0x4DA2, 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00);
DEFINE_GUID(IID_IDirectInputJoyConfig8_L, 0xEB0D7DFA, 0x1990, 0x4F27, 0xB4, 0xD6, 0xED, 0xF2, 0xEE, 0xC4, 0xA4, 0x4C);
DEFINE_GUID(GUID_SysKeyboard_L, 0x6F1D2B61, 0xD5A0, 0x11CF, 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);

typedef HRESULT (WINAPI *PFN_DI8Create)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);

typedef struct {
    DWORD dwSize;
    DWORD dwActionSize;
    DWORD dwDataSize;
    DWORD dwNumActions;
    void *rgoAction;
    GUID guidActionMap;
    DWORD dwGenre;
    DWORD dwBufferSize;
    LONG lAxisMin;
    LONG lAxisMax;
    HINSTANCE hInstString;
    FILETIME ftTimeStamp;
    DWORD dwCRC;
    WCHAR tszActionMap[260];
} DIACTIONFORMATW_L;

static void test_dinput(void *nx)
{
    HMODULE di_mod = LoadLibraryA("dinput8.dll");
    PFN_DI8Create pCreate = di_mod ? (PFN_DI8Create)(void *)GetProcAddress(di_mod, "DirectInput8Create") : NULL;
    CHECK(pCreate != NULL, "resolve DirectInput8Create");
    if (!pCreate) return;

    IUnknown *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleA(NULL), 0x0800, &IID_IDirectInput8W_L, (void **)&di, NULL);
    CHECK(hr == S_OK && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) return;

    void **vt = *(void ***)di;
    /* IDirectInput8W: slot 3=CreateDevice, 4=EnumDevices, 9=EnumDevicesBySemantics */
    typedef HRESULT (WINAPI *PFN_EnumDev)(void *, DWORD, void *, void *, DWORD);
    typedef HRESULT (WINAPI *PFN_CreateDev)(void *, const GUID *, void **, void *);
    typedef HRESULT (WINAPI *PFN_EnumSem)(void *, const WCHAR *, void *, void *, void *, DWORD);

    hr = ((PFN_EnumDev)vt[4])(di, 0, nx, NULL, 0);
    CHECK(hr == DIERR_INVALIDPARAM, "DI8::EnumDevices(NX) hr=0x%08lx", (unsigned long)hr);

    DIACTIONFORMATW_L af;
    memset(&af, 0, sizeof af);
    af.dwSize = sizeof af;
    af.dwActionSize = sizeof(void *) == 8 ? 32 : 20;
    af.guidActionMap = GUID_SysKeyboard_L;
    hr = ((PFN_EnumSem)vt[9])(di, NULL, &af, nx, NULL, 0);
    CHECK(hr == DIERR_INVALIDPARAM, "DI8::EnumDevicesBySemantics(NX) hr=0x%08lx", (unsigned long)hr);

    IUnknown *dev = NULL;
    hr = ((PFN_CreateDev)vt[3])(di, &GUID_SysKeyboard_L, (void **)&dev, NULL);
    CHECK(hr == S_OK && dev != NULL, "DI8::CreateDevice(Keyboard) hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        void **dvt = *(void ***)dev;
        /* IDirectInputDevice8W: slot 4=EnumObjects, 19=EnumEffects, 23=EnumCreatedEffectObjects */
        typedef HRESULT (WINAPI *PFN_EnumObj)(void *, void *, void *, DWORD);
        hr = ((PFN_EnumObj)dvt[4])(dev, nx, NULL, 0);
        CHECK(hr == DIERR_INVALIDPARAM, "DIDev::EnumObjects(NX) hr=0x%08lx", (unsigned long)hr);
        hr = ((PFN_EnumObj)dvt[19])(dev, nx, NULL, 0);
        CHECK(hr == DIERR_INVALIDPARAM, "DIDev::EnumEffects(NX) hr=0x%08lx", (unsigned long)hr);
        hr = ((PFN_EnumObj)dvt[23])(dev, nx, NULL, 0);
        CHECK(hr == DIERR_INVALIDPARAM, "DIDev::EnumCreatedEffectObjects(NX) hr=0x%08lx", (unsigned long)hr);
        IUnknown_Release(dev);
    }

    IUnknown *jc = NULL;
    hr = IUnknown_QueryInterface(di, &IID_IDirectInputJoyConfig8_L, (void **)&jc);
    CHECK(hr == S_OK && jc != NULL, "QI IDirectInputJoyConfig8 hr=0x%08lx", (unsigned long)hr);
    if (jc) {
        void **jvt = *(void ***)jc;
        /* IDirectInputJoyConfig8: slot 7=EnumTypes */
        typedef HRESULT (WINAPI *PFN_EnumTypes)(void *, void *, void *);
        hr = ((PFN_EnumTypes)jvt[7])(jc, nx, NULL);
        CHECK(hr == DIERR_INVALIDPARAM, "JoyConfig::EnumTypes(NX) hr=0x%08lx", (unsigned long)hr);
        IUnknown_Release(jc);
    }

    IUnknown_Release(di);
}

/* =========================================================================
 * 3. SIB-H16CB2-5: RtlEnumProcessHeaps & SecureMemoryCacheCallback
 * ========================================================================= */
typedef NTSTATUS (WINAPI *PFN_RtlEnumProcessHeaps)(NTSTATUS (WINAPI *)(HANDLE, void *), void *);
typedef NTSTATUS (WINAPI *PFN_RtlRegSecMem)(NTSTATUS (WINAPI *)(void *, SIZE_T));
typedef BOOLEAN (WINAPI *PFN_RtlFlushSecMem)(void *, SIZE_T);
typedef BOOL (WINAPI *PFN_AddSecMem)(BOOLEAN (WINAPI *)(void *, SIZE_T));
typedef BOOL (WINAPI *PFN_RemSecMem)(BOOLEAN (WINAPI *)(void *, SIZE_T));

static NTSTATUS WINAPI heap_throw_cb(HANDLE h, void *ctx)
{
    (void)h; (void)ctx;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return STATUS_SUCCESS;
}

static void call_enum_heaps_seh(void *p)
{
    ((PFN_RtlEnumProcessHeaps)p)(heap_throw_cb, NULL);
}

static BOOLEAN WINAPI secmem_throw_cb(void *a, SIZE_T len)
{
    (void)a; (void)len;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return TRUE;
}

static void call_flush_secmem_seh(void *p)
{
    ((PFN_RtlFlushSecMem)p)((void *)0x1000, 4096);
}

static void test_proc_rtl_secmem(void *nx)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_RtlEnumProcessHeaps pEnumH = (PFN_RtlEnumProcessHeaps)(void *)GetProcAddress(nt, "RtlEnumProcessHeaps");
    PFN_RtlRegSecMem pReg = (PFN_RtlRegSecMem)(void *)GetProcAddress(nt, "RtlRegisterSecureMemoryCacheCallback");
    PFN_RtlFlushSecMem pFlush = (PFN_RtlFlushSecMem)(void *)GetProcAddress(nt, "RtlFlushSecureMemoryCache");
    PFN_AddSecMem pAdd = (PFN_AddSecMem)(void *)GetProcAddress(k32, "AddSecureMemoryCacheCallback");
    PFN_RemSecMem pRem = (PFN_RemSecMem)(void *)GetProcAddress(k32, "RemoveSecureMemoryCacheCallback");
    CHECK(pEnumH && pReg && pFlush && pAdd && pRem, "resolve proc_rtl / secmem exports");
    if (!pEnumH || !pReg || !pFlush || !pAdd || !pRem) return;

    /* RtlEnumProcessHeaps with NX callback */
    NTSTATUS st = pEnumH((NTSTATUS (WINAPI *)(HANDLE, void *))nx, NULL);
    CHECK(st == STATUS_ACCESS_VIOLATION, "RtlEnumProcessHeaps(NX) st=0x%08lx", (unsigned long)st);

    /* RtlEnumProcessHeaps SEH unwind */
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_enum_heaps_seh, (void *)pEnumH, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "RtlEnumProcessHeaps SEH caught=%d", caught);

    /* RtlRegisterSecureMemoryCacheCallback & AddSecureMemoryCacheCallback with NX callback */
    st = pReg((NTSTATUS (WINAPI *)(void *, SIZE_T))nx);
    CHECK(st == STATUS_INVALID_PARAMETER, "RtlRegisterSecureMemoryCacheCallback(NX) st=0x%08lx", (unsigned long)st);

    SetLastError(0);
    BOOL ok = pAdd((BOOLEAN (WINAPI *)(void *, SIZE_T))nx);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "AddSecureMemoryCacheCallback(NX) ok=%d err=%lu", ok, (unsigned long)GetLastError());

    /* Callback made NX after registration must be skipped cleanly by RtlFlushSecureMemoryCache */
    unsigned char *dyn = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(dyn != NULL, "alloc RWX page for secmem cb");
    if (dyn) {
#ifdef __x86_64__
        /* mov eax, 1; ret */
        static const unsigned char stub[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
#else
        /* mov eax, 1; ret 8 (stdcall 2 args) */
        static const unsigned char stub[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x08, 0x00 };
#endif
        memcpy(dyn, stub, sizeof stub);
        FlushInstructionCache(GetCurrentProcess(), dyn, sizeof stub);
        ok = pAdd((BOOLEAN (WINAPI *)(void *, SIZE_T))(void *)dyn);
        CHECK(ok == TRUE, "AddSecureMemoryCacheCallback(RWX)");
        DWORD oldp = 0;
        VirtualProtect(dyn, 4096, PAGE_READWRITE, &oldp);
        BOOLEAN fl = pFlush((void *)0x1000, 4096);
        CHECK(fl == FALSE, "RtlFlushSecureMemoryCache skips demoted NX cb (fl=%d)", fl);
        pRem((BOOLEAN (WINAPI *)(void *, SIZE_T))(void *)dyn);
        VirtualFree(dyn, 0, MEM_RELEASE);
    }

    /* RtlFlushSecureMemoryCache SEH unwind */
    CHECK(pAdd(secmem_throw_cb) == TRUE, "AddSecureMemoryCacheCallback(secmem_throw_cb)");
    sn.asked = 0; sn.code = 0;
    caught = seh_call(call_flush_secmem_seh, (void *)pFlush, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "RtlFlushSecureMemoryCache SEH caught=%d", caught);
    CHECK(pRem(secmem_throw_cb) == TRUE, "RemoveSecureMemoryCacheCallback(secmem_throw_cb)");
}

/* =========================================================================
 * 4. SIB-H16CB2-8: NlsDispatchAnsiEnumProc (src/kernelbase_nls_ext.cpp)
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_NlsDispatch)(DWORD, void *, DWORD, const WCHAR *, const WCHAR *, DWORD, DWORD, LPARAM, DWORD);

static int g_nls_hits = 0;
static BOOL WINAPI nls_valid_cb(char *s)
{
    if (s && strcmp(s, "hello") == 0) g_nls_hits++;
    return TRUE;
}

static void test_nls_dispatch(void *nx)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    PFN_NlsDispatch pDisp = kb ? (PFN_NlsDispatch)(void *)GetProcAddress(kb, "NlsDispatchAnsiEnumProc") : NULL;
    CHECK(pDisp != NULL, "resolve NlsDispatchAnsiEnumProc");
    if (!pDisp) return;

    for (DWORD t = 0; t <= 3; t++) {
        SetLastError(0);
        BOOL r = pDisp(0x0409, nx, 0, L"hello", L"world", 1, 2, 0, t);
        CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER,
              "NlsDispatchAnsiEnumProc(NX, type=%lu) r=%d err=%lu", (unsigned long)t, r, (unsigned long)GetLastError());
    }
    g_nls_hits = 0;
    BOOL r = pDisp(0x0409, (void *)nls_valid_cb, 0, L"hello", NULL, 0, 0, 0, 0);
    CHECK(r == TRUE && g_nls_hits == 1, "NlsDispatchAnsiEnumProc(valid) r=%d hits=%d", r, g_nls_hits);
}

/* =========================================================================
 * 5. H16P-1 & H16P-2: IMallocSpy, CoGetCallContext, CoRevokeInitializeSpy, tell_spies (src/misc.cpp)
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
} MockMallocSpy;

static HRESULT WINAPI mspy_qi(MockMallocSpy *s, REFIID r, void **p)
{
    (void)r;
    *p = s;
    InterlockedIncrement(&s->refs);
    return S_OK;
}
static ULONG WINAPI mspy_addref(MockMallocSpy *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mspy_release(MockMallocSpy *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static SIZE_T WINAPI mspy_pre_alloc(MockMallocSpy *s, SIZE_T n) { (void)s; return n; }
static void *WINAPI mspy_post_alloc(MockMallocSpy *s, void *p) { (void)s; return p; }
static void *WINAPI mspy_pre_free(MockMallocSpy *s, void *p, BOOL f) { (void)s; (void)f; return p; }
static void WINAPI mspy_post_free(MockMallocSpy *s, BOOL f) { (void)s; (void)f; }

typedef struct {
    void **vtbl;
    LONG refs;
    int unmap_out;
    void *page_to_unmap;
} MockCallCtx;

static HRESULT WINAPI mctx_qi(MockCallCtx *c, REFIID r, void **out)
{
    (void)r;
    InterlockedIncrement(&c->refs);
    *out = c;
    if (c->unmap_out && c->page_to_unmap) {
        VirtualFree(c->page_to_unmap, 0, MEM_RELEASE);
        c->page_to_unmap = NULL;
    }
    return S_OK;
}
static ULONG WINAPI mctx_addref(MockCallCtx *c) { return (ULONG)InterlockedIncrement(&c->refs); }
static ULONG WINAPI mctx_release(MockCallCtx *c) { return (ULONG)InterlockedDecrement(&c->refs); }
static HRESULT WINAPI mctx_query_blanket(MockCallCtx *c, DWORD *authn, DWORD *authz, WCHAR **princ,
                                         DWORD *authn_lvl, DWORD *imp_lvl, void **privs, DWORD *caps)
{
    (void)c; (void)princ; (void)privs;
    if (authn) *authn = 10u;
    if (authz) *authz = 0u;
    if (authn_lvl) *authn_lvl = 6u;
    if (imp_lvl) *imp_lvl = 3u;
    if (caps) *caps = 0u;
    return S_OK;
}

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_pre_init;
} MockInitSpy;

static HRESULT WINAPI ispy_qi(MockInitSpy *s, REFIID r, void **out)
{
    (void)r;
    InterlockedIncrement(&s->refs);
    *out = s;
    return S_OK;
}
static ULONG WINAPI ispy_addref(MockInitSpy *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ispy_release(MockInitSpy *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ispy_pre_init(MockInitSpy *s, DWORD coinit, DWORD refs)
{
    (void)coinit; (void)refs;
    if (s->throw_pre_init) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ispy_post_init(MockInitSpy *s, HRESULT hr, DWORD coinit, DWORD refs)
{ (void)s; (void)coinit; (void)refs; return hr; }
static HRESULT WINAPI ispy_pre_uninit(MockInitSpy *s, DWORD refs) { (void)s; (void)refs; return S_OK; }
static HRESULT WINAPI ispy_post_uninit(MockInitSpy *s, DWORD refs) { (void)s; (void)refs; return S_OK; }

static void call_coinit_seh(void *p) { (void)p; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); }

static void test_misc_com(void *nx)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    /* H16P-1: IMallocSpy with NX slots 7..14 must not crash on CoTaskMem* */
    void *spy_vtbl[15];
    spy_vtbl[0] = (void *)mspy_qi;
    spy_vtbl[1] = (void *)mspy_addref;
    spy_vtbl[2] = (void *)mspy_release;
    spy_vtbl[3] = (void *)mspy_pre_alloc;
    spy_vtbl[4] = (void *)mspy_post_alloc;
    spy_vtbl[5] = (void *)mspy_pre_free;
    spy_vtbl[6] = (void *)mspy_post_free;
    for (int i = 7; i < 15; i++) spy_vtbl[i] = nx;

    MockMallocSpy mspy = { spy_vtbl, 1 };
    HRESULT hr = CoRegisterMallocSpy((LPMALLOCSPY)&mspy);
    CHECK(hr == S_OK, "CoRegisterMallocSpy hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        IMalloc *im = NULL;
        CHECK(CoGetMalloc(1, &im) == S_OK && im != NULL, "CoGetMalloc");
        void *blk = CoTaskMemAlloc(32);
        CHECK(blk != NULL, "CoTaskMemAlloc under spy");
        void *blk2 = CoTaskMemRealloc(blk, 64);
        CHECK(blk2 != NULL, "CoTaskMemRealloc with NX Pre/PostRealloc");
        if (im) {
            SIZE_T sz = IMalloc_GetSize(im, blk2);
            CHECK(sz >= 64 && sz != (SIZE_T)-1, "IMalloc::GetSize with NX Pre/PostGetSize sz=%lu", (unsigned long)sz);
            int da = IMalloc_DidAlloc(im, blk2);
            CHECK(da == 1, "IMalloc::DidAlloc with NX Pre/PostDidAlloc da=%d", da);
            IMalloc_HeapMinimize(im);
            IMalloc_Release(im);
        }
        CoTaskMemFree(blk2);
        /* Also test NX PreAlloc/PostAlloc/PreFree/PostFree */
        spy_vtbl[3] = nx; spy_vtbl[4] = nx; spy_vtbl[5] = nx; spy_vtbl[6] = nx;
        void *blk3 = CoTaskMemAlloc(16);
        CHECK(blk3 != NULL, "CoTaskMemAlloc with NX Pre/PostAlloc");
        CoTaskMemFree(blk3);
        hr = CoRevokeMallocSpy();
        CHECK(hr == S_OK, "CoRevokeMallocSpy hr=0x%08lx", (unsigned long)hr);
    }

    /* H16P-2a: CoGetCallContext bad iid / bad out / NX switched ctx / post-AppCall unmapped out */
    void *got = (void *)0xDEAD;
    hr = CoGetCallContext((const GUID *)(uintptr_t)0x1234, &got);
    CHECK(hr == E_POINTER, "CoGetCallContext(bad iid) hr=0x%08lx", (unsigned long)hr);
    hr = CoGetCallContext(&IID_IUnknown, (void **)(uintptr_t)0x1234);
    CHECK(hr == E_POINTER, "CoGetCallContext(bad out) hr=0x%08lx", (unsigned long)hr);

    void *nx_ctx_vtbl[3] = { nx, nx, nx };
    MockCallCtx nx_ctx = { nx_ctx_vtbl, 1, 0, NULL };
    IUnknown *old_ctx = NULL, *tmp_ctx = NULL;
    hr = CoSwitchCallContext((IUnknown *)&nx_ctx, &old_ctx);
    CHECK(hr == S_OK, "CoSwitchCallContext(nx_ctx) hr=0x%08lx", (unsigned long)hr);
    got = (void *)0xDEAD;
    hr = CoGetCallContext(&IID_IUnknown, &got);
    CHECK(hr == E_POINTER && got == NULL, "CoGetCallContext(nx_ctx) hr=0x%08lx got=%p", (unsigned long)hr, got);

    void *good_ctx_vtbl[4] = { (void *)mctx_qi, (void *)mctx_addref, (void *)mctx_release, (void *)mctx_query_blanket };
    /* R1 #2: CoQueryClientBlanket passes a host-stack out-pointer to CoGetCallContext */
    {
        MockCallCtx qcb_ctx = { good_ctx_vtbl, 1, 0, NULL };
        CoSwitchCallContext((IUnknown *)&qcb_ctx, &tmp_ctx);
        DWORD authn = 0, authz = 99, authn_lvl = 0, imp_lvl = 0, caps = 99;
        hr = CoQueryClientBlanket(&authn, &authz, NULL, &authn_lvl, &imp_lvl, NULL, &caps);
        CHECK(hr == S_OK && authn == 10u && authn_lvl == 6u && imp_lvl == 3u && qcb_ctx.refs == 1,
              "R1 #2 CoQueryClientBlanket hr=0x%08lx authn=%lu lvl=%lu refs=%ld",
              (unsigned long)hr, (unsigned long)authn, (unsigned long)authn_lvl, (long)qcb_ctx.refs);
    }
    void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    MockCallCtx good_ctx = { good_ctx_vtbl, 1, 1, out_page };
    CoSwitchCallContext((IUnknown *)&good_ctx, &tmp_ctx);
    hr = CoGetCallContext(&IID_IUnknown, out_page);
    CHECK(hr == E_POINTER && good_ctx.refs == 1,
          "CoGetCallContext(unmapped out) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)good_ctx.refs);
    CoSwitchCallContext(old_ctx, &tmp_ctx);

    /* H16P-2b: CoRevokeInitializeSpy with patched NX Release slot must not crash */
    HMODULE ole = GetModuleHandleA("ole32.dll");
    typedef HRESULT (WINAPI *PFN_RegISpy)(IUnknown *, ULARGE_INTEGER *);
    typedef HRESULT (WINAPI *PFN_RevISpy)(ULARGE_INTEGER);
    PFN_RegISpy pRegISpy = (PFN_RegISpy)(void *)GetProcAddress(ole, "CoRegisterInitializeSpy");
    PFN_RevISpy pRevISpy = (PFN_RevISpy)(void *)GetProcAddress(ole, "CoRevokeInitializeSpy");
    CHECK(pRegISpy && pRevISpy, "resolve CoRegister/RevokeInitializeSpy");
    if (pRegISpy && pRevISpy) {
        void *ispy_vtbl_a[7] = { (void *)ispy_qi, (void *)ispy_addref, (void *)ispy_release,
                                 (void *)ispy_pre_init, (void *)ispy_post_init,
                                 (void *)ispy_pre_uninit, (void *)ispy_post_uninit };
        MockInitSpy sa = { ispy_vtbl_a, 1, 0 };
        ULARGE_INTEGER ca = { { 0, 0 } };
        hr = pRegISpy((IUnknown *)&sa, &ca);
        CHECK(hr == S_OK && sa.refs == 2, "CoRegisterInitializeSpy(sa) hr=0x%08lx refs=%ld", (unsigned long)hr, (long)sa.refs);
        /* Patch Release slot to NX right before CoRevokeInitializeSpy */
        ispy_vtbl_a[2] = nx;
        hr = pRevISpy(ca);
        CHECK(hr == S_OK, "CoRevokeInitializeSpy(NX Release) hr=0x%08lx", (unsigned long)hr);
        ispy_vtbl_a[2] = (void *)ispy_release;

        /* H16P-2c: tell_spies SEH unwind must release snapshotted spy refs */
        void *ispy_vtbl_1[7] = { (void *)ispy_qi, (void *)ispy_addref, (void *)ispy_release,
                                 (void *)ispy_pre_init, (void *)ispy_post_init,
                                 (void *)ispy_pre_uninit, (void *)ispy_post_uninit };
        MockInitSpy s1 = { ispy_vtbl_1, 1, 0 };
        MockInitSpy s2 = { ispy_vtbl_1, 1, 1 };
        ULARGE_INTEGER c1 = { { 0, 0 } }, c2 = { { 0, 0 } };
        CHECK(pRegISpy((IUnknown *)&s1, &c1) == S_OK, "RegISpy s1");
        CHECK(pRegISpy((IUnknown *)&s2, &c2) == S_OK, "RegISpy s2 (newest, throws)");
        LONG s1_before = s1.refs, s2_before = s2.refs;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_coinit_seh, NULL, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "tell_spies SEH caught=%d", caught);
        CHECK(s1.refs == s1_before && s2.refs == s2_before,
              "tell_spies SEH unwind refs balanced s1=%ld/%ld s2=%ld/%ld",
              (long)s1.refs, (long)s1_before, (long)s2.refs, (long)s2_before);
        pRevISpy(c2);
        pRevISpy(c1);
        CHECK(s1.refs == 1 && s2.refs == 1, "InitSpy final refs s1=%ld s2=%ld", (long)s1.refs, (long)s2.refs);
    }

    CoUninitialize();
}

/* =========================================================================
 * 6. SIB-H16CB-4 & SIB-H16CB-30: D2D1 RenderTarget TextRenderingParams & draw_text_layout (src/d2d1_target.cpp)
 * ========================================================================= */
DEFINE_GUID(IID_ID2D1Factory_L, 0x06152247, 0x6f50, 0x465a, 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07);
typedef HRESULT (WINAPI *PFN_D2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);

typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *release_on_addref;
    int throw_on_addref;
    int unmap_on_addref;
    void *page_to_unmap;
    int throw_on_get_rm;
    ID2D1RenderTarget *clear_rt_on_get_rm;
    HANDLE ev_go;
    HANDLE ev_done;
    int check_flock_on_release;
    int flock_ok;
} MockParams;

static DWORD WINAPI flock_probe_thread(void *arg)
{
    MockParams *m = (MockParams *)arg;
    WaitForSingleObject(m->ev_go, 5000);
    if (m->clear_rt_on_get_rm) {
        D2D1_TAG t1 = 0, t2 = 0;
        ID2D1RenderTarget_GetTags(m->clear_rt_on_get_rm, &t1, &t2);
    }
    SetEvent(m->ev_done);
    return 0;
}

static HRESULT WINAPI mp_qi(MockParams *m, REFIID r, void **p) { (void)m; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mp_addref(MockParams *m)
{
    ULONG r = (ULONG)InterlockedIncrement(&m->refs);
    if (m->release_on_addref) {
        IUnknown *u = m->release_on_addref;
        m->release_on_addref = NULL;
        IUnknown_Release(u);
    }
    if (m->unmap_on_addref && m->page_to_unmap) {
        void *pg = m->page_to_unmap;
        m->page_to_unmap = NULL;
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    if (m->throw_on_addref) {
        m->throw_on_addref = 0;
        InterlockedDecrement(&m->refs); /* unwind caller never receives the ref */
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static ULONG WINAPI mp_release(MockParams *m)
{
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->check_flock_on_release && m->ev_go && m->ev_done) {
        m->check_flock_on_release = 0;
        SetEvent(m->ev_go);
        m->flock_ok = (WaitForSingleObject(m->ev_done, 2000) == WAIT_OBJECT_0);
    }
    return r;
}
static float WINAPI mp_f0(MockParams *m) { (void)m; return 1.0f; }
static int WINAPI mp_i0(MockParams *m) { (void)m; return 0; }
static int WINAPI mp_get_rm(MockParams *m)
{
    if (m->throw_on_get_rm) {
        m->throw_on_get_rm = 0;
        if (m->clear_rt_on_get_rm) {
            /* Drop rt's ref so RenderingParamsPin::drop_box drops the last ComBoxNode ref on SEH unwind */
            ID2D1RenderTarget_SetTextRenderingParams(m->clear_rt_on_get_rm, NULL);
        }
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return 0;
}

typedef struct { void **vtbl; LONG refs; } MockLayout;
static HRESULT WINAPI ml_qi(MockLayout *l, REFIID r, void **p) { (void)l; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ml_addref(MockLayout *l) { return (ULONG)InterlockedIncrement(&l->refs); }
static ULONG WINAPI ml_release(MockLayout *l) { return (ULONG)InterlockedDecrement(&l->refs); }
static HRESULT WINAPI ml_draw(MockLayout *l, void *ctx, void *rend, float x, float y)
{ (void)l; (void)ctx; (void)rend; (void)x; (void)y; return S_OK; }

struct get_rp_seh_arg { ID2D1RenderTarget *rt; void **out; };
static void call_get_rp_seh(void *p)
{
    struct get_rp_seh_arg *a = (struct get_rp_seh_arg *)p;
    ID2D1RenderTarget_GetTextRenderingParams(a->rt, (IDWriteRenderingParams **)a->out);
}

struct draw_tl_seh_arg { ID2D1RenderTarget *rt; void *layout; ID2D1Brush *brush; };
static void call_draw_tl_seh(void *p)
{
    struct draw_tl_seh_arg *a = (struct draw_tl_seh_arg *)p;
    D2D1_POINT_2F pt = { 0.0f, 0.0f };
    ID2D1RenderTarget_DrawTextLayout(a->rt, pt, (IDWriteTextLayout *)a->layout, a->brush, D2D1_DRAW_TEXT_OPTIONS_NONE);
}

static ID2D1DCRenderTarget *make_dc_rt(ID2D1Factory *fac, HDC *out_dc, HBITMAP *out_dib, HGDIOBJ *out_old)
{
    D2D1_RENDER_TARGET_PROPERTIES props;
    memset(&props, 0, sizeof props);
    props.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_IGNORE;
    ID2D1DCRenderTarget *dcrt = NULL;
    if (ID2D1Factory_CreateDCRenderTarget(fac, &props, &dcrt) != S_OK || !dcrt) return NULL;
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 32;
    bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    *out_dc = CreateCompatibleDC(NULL);
    *out_dib = CreateDIBSection(*out_dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    *out_old = SelectObject(*out_dc, *out_dib);
    RECT rc = { 0, 0, 32, 32 };
    ID2D1DCRenderTarget_BindDC(dcrt, *out_dc, &rc);
    return dcrt;
}

static void test_d2d1_target(void)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    PFN_D2D1CreateFactory pFac = d2d ? (PFN_D2D1CreateFactory)(void *)GetProcAddress(d2d, "D2D1CreateFactory") : NULL;
    CHECK(pFac != NULL, "resolve D2D1CreateFactory");
    if (!pFac) return;

    ID2D1Factory *fac = NULL;
    HRESULT hr = pFac(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory_L, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    void *mp_vtbl[8] = { (void *)mp_qi, (void *)mp_addref, (void *)mp_release,
                         (void *)mp_f0, (void *)mp_f0, (void *)mp_f0, (void *)mp_i0, (void *)mp_get_rm };

    /* SIB-H16CB-4a: SetTextRenderingParams missing SelfPin (AddRef drops last ref to rt -> UAF without ComPin) */
    {
        HDC dc = NULL; HBITMAP dib = NULL; HGDIOBJ old = NULL;
        ID2D1DCRenderTarget *dcrt = make_dc_rt(fac, &dc, &dib, &old);
        CHECK(dcrt != NULL, "CreateDCRenderTarget for SelfPin test");
        if (dcrt) {
            MockParams mp = { mp_vtbl, 1, (IUnknown *)dcrt, 0, 0, NULL, 0, NULL, NULL, NULL, 0, 0 };
            /* SetTextRenderingParams calls mp->AddRef(), which releases caller's last ref to dcrt */
            ID2D1RenderTarget_SetTextRenderingParams((ID2D1RenderTarget *)dcrt, (IDWriteRenderingParams *)&mp);
            /* Once SetTextRenderingParams returns, ComPin releases dcrt -> dcrt destroys r->params -> mp.refs returns to 1 */
            CHECK(mp.refs == 1, "SIB-H16CB-4a SetTextRenderingParams SelfPin mp.refs=%ld", (long)mp.refs);
            SelectObject(dc, old); DeleteObject(dib); DeleteDC(dc);
        }
    }

    /* SIB-H16CB-4b & SIB-H16CB-30: GetTextRenderingParams SEH leak + post-AppCall unmap + draw_text_layout SEH leak */
    {
        HDC dc = NULL; HBITMAP dib = NULL; HGDIOBJ old = NULL;
        ID2D1DCRenderTarget *dcrt = make_dc_rt(fac, &dc, &dib, &old);
        CHECK(dcrt != NULL, "CreateDCRenderTarget for GetTextRenderingParams/DrawTextLayout tests");
        if (dcrt) {
            ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dcrt;
            MockParams mp = { mp_vtbl, 1, NULL, 0, 0, NULL, 0, NULL, NULL, NULL, 0, 0 };
            ID2D1RenderTarget_SetTextRenderingParams(rt, (IDWriteRenderingParams *)&mp);
            CHECK(mp.refs == 2, "SetTextRenderingParams initial mp.refs=%ld", (long)mp.refs);

            /* GetTextRenderingParams SEH unwind inside AddRef must NOT leak ComBox cur */
            mp.throw_on_addref = 1;
            void *got_rp = NULL;
            struct seh_node sn = { 0, 0 };
            struct get_rp_seh_arg ga = { rt, &got_rp };
            int caught = seh_call(call_get_rp_seh, &ga, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "GetTextRenderingParams SEH caught=%d", caught);
            ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
            CHECK(mp.refs == 1, "SIB-H16CB-4b GetTextRenderingParams SEH unwind leaked ComBox (mp.refs=%ld, want 1)", (long)mp.refs);

            /* GetTextRenderingParams post-AppCall unmapped *p must not crash and must rollback Release() */
            ID2D1RenderTarget_SetTextRenderingParams(rt, (IDWriteRenderingParams *)&mp);
            void **out_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            mp.unmap_on_addref = 1;
            mp.page_to_unmap = out_page;
            ID2D1RenderTarget_GetTextRenderingParams(rt, (IDWriteRenderingParams **)out_page);
            CHECK(mp.refs == 2, "SIB-H16CB-4c GetTextRenderingParams unmapped *p rollback (mp.refs=%ld, want 2)", (long)mp.refs);

            /* SIB-H16CB-30: RT::draw_text_layout SEH unwind inside GetRenderingMode must NOT leak ComBox rp */
            void *ml_vtbl[60];
            memset(ml_vtbl, 0, sizeof ml_vtbl);
            ml_vtbl[0] = (void *)ml_qi;
            ml_vtbl[1] = (void *)ml_addref;
            ml_vtbl[2] = (void *)ml_release;
            ml_vtbl[58] = (void *)ml_draw;
            MockLayout ml = { ml_vtbl, 1 };

            D2D1_COLOR_F col = { 1.0f, 0.0f, 0.0f, 1.0f };
            ID2D1SolidColorBrush *br = NULL;
            hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &col, NULL, &br);
            CHECK(hr == S_OK && br != NULL, "CreateSolidColorBrush hr=0x%08lx", (unsigned long)hr);
            if (br) {
                /* R1 #3 + SIB-H16CB-30: drop_box on SEH unwind releases last ComBoxNode ref off-FLock */
                HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
                HANDLE ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
                mp.clear_rt_on_get_rm = rt;
                mp.ev_go = ev_go;
                mp.ev_done = ev_done;
                mp.check_flock_on_release = 1;
                mp.flock_ok = 0;
                HANDLE th = CreateThread(NULL, 0, flock_probe_thread, &mp, 0, NULL);
                mp.throw_on_get_rm = 1;
                ID2D1RenderTarget_BeginDraw(rt);
                sn.asked = 0; sn.code = 0;
                struct draw_tl_seh_arg da = { rt, &ml, (ID2D1Brush *)br };
                caught = seh_call(call_draw_tl_seh, &da, &sn);
                CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "DrawTextLayout SEH caught=%d", caught);
                ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
                ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                if (ev_go) CloseHandle(ev_go);
                if (ev_done) CloseHandle(ev_done);
                CHECK(mp.refs == 1 && mp.flock_ok == 1,
                      "SIB-H16CB-30 / R1 #3 DrawTextLayout SEH unwind ComBox rp & off-FLock Release (refs=%ld flock_ok=%d)",
                      (long)mp.refs, mp.flock_ok);
                ID2D1SolidColorBrush_Release(br);
            }

            ID2D1DCRenderTarget_Release(dcrt);
            SelectObject(dc, old); DeleteObject(dib); DeleteDC(dc);
        }
    }

    ID2D1Factory_Release(fac);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    void *nx = alloc_nx_page();
    CHECK(nx != NULL, "alloc NX test page");
    if (!nx) return 1;

    if (!only || strcmp(only, "ldr") == 0)      test_ntdll_ldr(nx);
    if (!only || strcmp(only, "dinput") == 0)   test_dinput(nx);
    if (!only || strcmp(only, "proc_rtl") == 0) test_proc_rtl_secmem(nx);
    if (!only || strcmp(only, "nls") == 0)      test_nls_dispatch(nx);
    if (!only || strcmp(only, "misc") == 0)     test_misc_com(nx);
    if (!only || strcmp(only, "d2d1") == 0)     test_d2d1_target();

    VirtualFree(nx, 0, MEM_RELEASE);
    printf("pass=%ld fail=%ld\n", (long)g_pass, (long)g_fail);
    if (g_fail != 0) return 1;
    printf("TEST_H16_RAWCB_1440 OK\n");
    return 0;
}
