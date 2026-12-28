/*
 * Regression tests for Bug Hunt 22 Slice 1 fixes + i386 test_stack_room_1440 reset:
 *   1. H22-S1-01: RtlpMergeSecurityAttributeInformation header TOCTOU & ACE bounds safety
 *   2. H22-S1-04: LdrQueryImageFileExecutionOptions / LdrQueryImageFileKeyOption (>1 MiB data, >1024-WCHAR name),
 *                 QueryDosDeviceA (>1M buffer), manual PE GetProcAddress (>512-byte export name)
 *   3. H22-S1-05: NtSecureConnectPort rollback & PssDuplicateSnapshot handle-slot ABA safety
 *   4. H22-S1-03: EINTR retry on open() in named pipes and CreateDirectoryExW under SuspendThread signals
 *   5. i386/x64 stack-room reset: VirtualProtect-rearmed PAGE_GUARD + mem_lock VirtualAlloc near lo+0x1000
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <malloc.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
#define STATUS_SUCCESS_            ((NTSTATUS)0x00000000L)
#define STATUS_BUFFER_OVERFLOW_    ((NTSTATUS)0x80000005L)
#define STATUS_ACCESS_VIOLATION_   ((NTSTATUS)0xC0000005L)
#define STATUS_INVALID_ACL_        ((NTSTATUS)0xC0000077L)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;

/* ---- 1. H22-S1-01: RtlpMergeSecurityAttributeInformation TOCTOU ---- */
typedef NTSTATUS (WINAPI *pRtlpMergeSecurityAttributeInformation)(const void *, const void *, void **, BOOLEAN);
typedef BOOLEAN (WINAPI *pRtlFreeHeap)(PVOID, ULONG, PVOID);

typedef struct {
    volatile ACL *acl;
    volatile LONG stop;
} toctou_ctx_t;

static DWORD WINAPI toctou_flipper(void *arg)
{
    toctou_ctx_t *ctx = (toctou_ctx_t *)arg;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        ctx->acl->AceCount = 0xFFFFu;
        ctx->acl->AceCount = 0u;
    }
    ctx->acl->AceCount = 0u;
    return 0;
}

static void test_h22_s1_01_acl_toctou(HMODULE ntdll)
{
    pRtlpMergeSecurityAttributeInformation fn =
        (pRtlpMergeSecurityAttributeInformation)GetProcAddress(ntdll, "RtlpMergeSecurityAttributeInformation");
    pRtlFreeHeap rtl_free = (pRtlFreeHeap)GetProcAddress(ntdll, "RtlFreeHeap");
    CHECK(fn != NULL && rtl_free != NULL, "missing ntdll exports");
    if (!fn || !rtl_free) return;

    /* Valid baseline merge */
    BYTE acl1[16];
    memset(acl1, 0, sizeof acl1);
    acl1[0] = 2; /* ACL_REVISION */
    *(WORD *)(acl1 + 2) = 16;
    *(WORD *)(acl1 + 4) = 1;
    acl1[8] = 0; /* ACCESS_ALLOWED_ACE_TYPE */
    acl1[9] = 0;
    *(WORD *)(acl1 + 10) = 8;
    *(DWORD *)(acl1 + 12) = 1;
    void *merged = NULL;
    NTSTATUS st = fn(acl1, NULL, &merged, FALSE);
    CHECK(st == STATUS_SUCCESS_ && merged != NULL, "baseline merge st=0x%lx", (unsigned long)st);
    if (merged) {
        ACL *ma = (ACL *)merged;
        CHECK(ma->AceCount == 1 && ma->AclSize == 16, "merged cnt=%u sz=%u", ma->AceCount, ma->AclSize);
        rtl_free(GetProcessHeap(), 0, merged);
    }

    /* Concurrent AceCount 0 <-> 0xFFFF TOCTOU stress */
    ACL race_acl;
    memset(&race_acl, 0, sizeof race_acl);
    race_acl.AclRevision = 2;
    race_acl.AclSize = sizeof(ACL);
    race_acl.AceCount = 0;

    toctou_ctx_t ctx = { &race_acl, 0 };
    HANDLE th = CreateThread(NULL, 0, toctou_flipper, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread toctou_flipper");
    int ok_cnt = 0, inv_cnt = 0;
    for (int i = 0; i < 15000; i++) {
        void *out = (void *)0x1;
        NTSTATUS rst = fn(&race_acl, NULL, &out, FALSE);
        if (rst == STATUS_SUCCESS_) {
            ok_cnt++;
            if (!out || ((ACL *)out)->AceCount != 0 || ((ACL *)out)->AclSize != 8) {
                CHECK(0, "corrupt merged ACL on TOCTOU iter=%d out=%p", i, out);
                if (out) rtl_free(GetProcessHeap(), 0, out);
                break;
            }
            rtl_free(GetProcessHeap(), 0, out);
        } else if (rst == STATUS_INVALID_ACL_) {
            inv_cnt++;
            if (out != NULL) {
                CHECK(0, "non-null out on STATUS_INVALID_ACL iter=%d", i);
                break;
            }
        } else {
            CHECK(0, "unexpected status 0x%lx on iter=%d", (unsigned long)rst, i);
            break;
        }
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(ok_cnt + inv_cnt == 15000, "toctou total=%d (ok=%d inv=%d)", ok_cnt + inv_cnt, ok_cnt, inv_cnt);
}

/* ---- 2. H22-S1-04: No artificial caps in IFEO, QueryDosDeviceA, manual PE GetProcAddress ---- */
typedef NTSTATUS (WINAPI *pLdrQueryImageFileExecutionOptions)(const UNICODE_STRING_ *, const WCHAR *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pLdrQueryImageFileKeyOption)(HANDLE, const WCHAR *, ULONG, void *, ULONG, ULONG *);

static void test_h22_s1_04_ifeo_and_dosdev(HMODULE ntdll)
{
    pLdrQueryImageFileExecutionOptions fn_opt =
        (pLdrQueryImageFileExecutionOptions)GetProcAddress(ntdll, "LdrQueryImageFileExecutionOptions");
    pLdrQueryImageFileKeyOption fn_key =
        (pLdrQueryImageFileKeyOption)GetProcAddress(ntdll, "LdrQueryImageFileKeyOption");
    CHECK(fn_opt != NULL && fn_key != NULL, "missing IFEO exports");
    if (!fn_opt || !fn_key) return;

    const WCHAR *sub = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\titania_h22_s1_test.exe";
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, REG_OPTION_VOLATILE,
                              KEY_READ | KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    /* > 1 MiB binary value */
    const DWORD big_sz = 1100u * 1024u;
    BYTE *src = (BYTE *)malloc(big_sz);
    BYTE *dst = (BYTE *)malloc(big_sz);
    CHECK(src && dst, "malloc 1.1 MiB");
    if (src && dst) {
        for (DWORD i = 0; i < big_sz; i++) src[i] = (BYTE)((i * 31u + 7u) & 0xFFu);
        rc = RegSetValueExW(hk, L"BigBin", 0, REG_BINARY, src, big_sz);
        CHECK(rc == ERROR_SUCCESS, "RegSetValueExW BigBin rc=%ld", rc);

        static const WCHAR img_name[] = L"C:\\fake\\titania_h22_s1_test.exe";
        UNICODE_STRING_ img_us = { (USHORT)(sizeof(img_name) - sizeof(WCHAR)), (USHORT)sizeof(img_name), (PWSTR)img_name };

        ULONG out_sz = 0;
        NTSTATUS st = fn_opt(&img_us, L"BigBin", REG_BINARY, NULL, 0, &out_sz);
        CHECK(st == STATUS_BUFFER_OVERFLOW_ && out_sz == big_sz,
              "LdrQueryIFEO size query st=0x%lx out=%lu", (unsigned long)st, (unsigned long)out_sz);

        memset(dst, 0, big_sz);
        out_sz = 0;
        st = fn_opt(&img_us, L"BigBin", REG_BINARY, dst, big_sz, &out_sz);
        CHECK(st == STATUS_SUCCESS_ && out_sz == big_sz && memcmp(src, dst, big_sz) == 0,
              "LdrQueryIFEO >1MiB st=0x%lx out=%lu", (unsigned long)st, (unsigned long)out_sz);

        out_sz = 0;
        st = fn_key(hk, L"BigBin", REG_BINARY, NULL, 0, &out_sz);
        CHECK(st == STATUS_BUFFER_OVERFLOW_ && out_sz == big_sz,
              "LdrQueryKeyOpt size query st=0x%lx out=%lu", (unsigned long)st, (unsigned long)out_sz);

        memset(dst, 0, big_sz);
        out_sz = 0;
        st = fn_key(hk, L"BigBin", REG_BINARY, dst, big_sz, &out_sz);
        CHECK(st == STATUS_SUCCESS_ && out_sz == big_sz && memcmp(src, dst, big_sz) == 0,
              "LdrQueryKeyOpt >1MiB st=0x%lx out=%lu", (unsigned long)st, (unsigned long)out_sz);

        /* REG_DWORD via hex REG_SZ */
        const WCHAR hex_str[] = L"1A2B";
        rc = RegSetValueExW(hk, L"HexVal", 0, REG_SZ, (const BYTE *)hex_str, sizeof hex_str);
        CHECK(rc == ERROR_SUCCESS, "RegSetValueExW HexVal rc=%ld", rc);
        ULONG dw = 0;
        out_sz = 0;
        st = fn_opt(&img_us, L"HexVal", REG_DWORD, &dw, sizeof dw, &out_sz);
        CHECK(st == STATUS_SUCCESS_ && dw == 0x1A2Bu && out_sz == 4u,
              "LdrQueryIFEO hex REG_DWORD st=0x%lx dw=0x%lx", (unsigned long)st, (unsigned long)dw);

        /* Type mismatch must take precedence over buffer size in LdrQueryImageFileKeyOption */
        const WCHAR dbg_str[] = L"debugger.exe";
        rc = RegSetValueExW(hk, L"DbgStr", 0, REG_SZ, (const BYTE *)dbg_str, sizeof dbg_str);
        CHECK(rc == ERROR_SUCCESS, "RegSetValueExW DbgStr rc=%ld", rc);
        out_sz = 0xDEADBEEFu;
        st = fn_key(hk, L"DbgStr", REG_DWORD, &dw, sizeof dw, &out_sz);
        CHECK(st == (NTSTATUS)0xC0000024L && out_sz == 0xDEADBEEFu,
              "LdrQueryKeyOpt type mismatch buf=4 st=0x%lx out=0x%lx", (unsigned long)st, (unsigned long)out_sz);
        out_sz = 0xDEADBEEFu;
        st = fn_key(hk, L"DbgStr", REG_DWORD, NULL, 0, &out_sz);
        CHECK(st == (NTSTATUS)0xC0000024L && out_sz == 0xDEADBEEFu,
              "LdrQueryKeyOpt type mismatch buf=0 st=0x%lx out=0x%lx", (unsigned long)st, (unsigned long)out_sz);
        out_sz = 0xDEADBEEFu;
        st = fn_key(hk, L"BigBin", REG_DWORD, &dw, sizeof dw, &out_sz);
        CHECK(st == (NTSTATUS)0xC0000024L && out_sz == 0xDEADBEEFu,
              "LdrQueryKeyOpt >1MiB type mismatch st=0x%lx out=0x%lx", (unsigned long)st, (unsigned long)out_sz);
    }
    free(src);
    free(dst);

    /* > 1024-WCHAR value name in LdrQueryImageFileKeyOption */
    WCHAR long_vname[1501];
    for (int i = 0; i < 1500; i++) long_vname[i] = (WCHAR)(L'A' + (i % 26));
    long_vname[1500] = 0;
    DWORD expect_dw = 0x12345678u;
    rc = RegSetValueExW(hk, long_vname, 0, REG_DWORD, (const BYTE *)&expect_dw, sizeof expect_dw);
    CHECK(rc == ERROR_SUCCESS, "RegSetValueExW 1500-wchar name rc=%ld", rc);
    DWORD got_dw = 0;
    ULONG ret_len = 0;
    NTSTATUS st = fn_key(hk, long_vname, REG_DWORD, &got_dw, sizeof got_dw, &ret_len);
    CHECK(st == STATUS_SUCCESS_ && got_dw == expect_dw && ret_len == 4u,
          "LdrQueryKeyOpt 1500-wchar st=0x%lx got=0x%lx len=%lu", (unsigned long)st, (unsigned long)got_dw, (unsigned long)ret_len);

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);

    /* QueryDosDeviceA with > 1M caller buffer and custom DOS device */
    const DWORD dos_cap = 1200u * 1024u;
    char *dos_buf = (char *)malloc(dos_cap);
    CHECK(dos_buf != NULL, "malloc dos_buf");
    if (dos_buf) {
        DWORD r = QueryDosDeviceA(NULL, dos_buf, dos_cap);
        CHECK(r > 2 && r < dos_cap, "QueryDosDeviceA(NULL, 1.2M) r=%lu err=%lu", (unsigned long)r, (unsigned long)GetLastError());
        SetLastError(0);
        DWORD r0 = QueryDosDeviceA("NUL", NULL, 0);
        CHECK(r0 == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "QueryDosDeviceA(NUL, NULL, 0) r=%lu err=%lu", (unsigned long)r0, (unsigned long)GetLastError());
        BOOL def_ok = DefineDosDeviceA(DDD_RAW_TARGET_PATH, "TitaniaH22S1Dev", "\\Device\\Null");
        CHECK(def_ok, "DefineDosDeviceA err=%lu", (unsigned long)GetLastError());
        if (def_ok) {
            DWORD rd = QueryDosDeviceA("TitaniaH22S1Dev", dos_buf, dos_cap);
            CHECK(rd > 0 && strcmp(dos_buf, "\\Device\\Null") == 0,
                  "QueryDosDeviceA custom rd=%lu got='%s'", (unsigned long)rd, rd ? dos_buf : "");
            DefineDosDeviceA(DDD_REMOVE_DEFINITION, "TitaniaH22S1Dev", NULL);
        }
        free(dos_buf);
    }
}

static void test_h22_s1_04_manual_pe_long_export(void)
{
    const SIZE_T img_sz = 0x4000;
    BYTE *base = (BYTE *)VirtualAlloc(NULL, img_sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(base != NULL, "VirtualAlloc manual PE");
    if (!base) return;
    memset(base, 0, img_sz);

    /* Build minimal valid PE32/PE32+ with a 600-byte export name */
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;

    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(nt->OptionalHeader);
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = (DWORD)img_sz;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = 0x800;

    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(base + 0x1000);
    ed->Base = 1;
    ed->NumberOfFunctions = 1;
    ed->NumberOfNames = 1;
    ed->AddressOfFunctions = 0x1040;
    ed->AddressOfNames = 0x1050;
    ed->AddressOfNameOrdinals = 0x1060;

    *(DWORD *)(base + 0x1040) = 0x2000;
    *(DWORD *)(base + 0x1050) = 0x1100;
    *(WORD *)(base + 0x1060) = 0;

    char long_name[601];
    for (int i = 0; i < 600; i++) long_name[i] = (char)('a' + (i % 26));
    long_name[600] = '\0';
    memcpy(base + 0x1100, long_name, sizeof long_name);

    FARPROC got = GetProcAddress((HMODULE)base, long_name);
    CHECK(got == (FARPROC)(base + 0x2000), "GetProcAddress 600-byte export got=%p expect=%p", (void *)got, (void *)(base + 0x2000));

    long_name[599] = 'Z';
    FARPROC miss = GetProcAddress((HMODULE)base, long_name);
    CHECK(miss == NULL, "GetProcAddress mismatched 600-byte export got=%p", (void *)miss);

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ---- 3. H22-S1-05: PSS duplicate + LPC connect rollback ---- */
typedef DWORD (WINAPI *pPssCaptureSnapshot)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *pPssDuplicateSnapshot)(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD);
typedef DWORD (WINAPI *pPssFreeSnapshot)(HANDLE, HANDLE);

static void test_h22_s1_05_pss_and_lpc(HMODULE ntdll)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pPssCaptureSnapshot p_cap = (pPssCaptureSnapshot)GetProcAddress(k32, "PssCaptureSnapshot");
    pPssDuplicateSnapshot p_dup = (pPssDuplicateSnapshot)GetProcAddress(k32, "PssDuplicateSnapshot");
    pPssFreeSnapshot p_free = (pPssFreeSnapshot)GetProcAddress(k32, "PssFreeSnapshot");
    CHECK(p_cap && p_dup && p_free, "missing PSS exports");
    if (p_cap && p_dup && p_free) {
        HANDLE snap = NULL, dup = NULL;
        DWORD err = p_cap(GetCurrentProcess(), 0x00000018u /* THREADS | THREAD_CONTEXT */, CONTEXT_FULL, &snap);
        CHECK(err == ERROR_SUCCESS && snap != NULL, "PssCaptureSnapshot err=%lu", (unsigned long)err);
        if (err == ERROR_SUCCESS && snap) {
            err = p_dup(GetCurrentProcess(), snap, GetCurrentProcess(), &dup, 0);
            CHECK(err == ERROR_SUCCESS && dup != NULL && dup != snap, "PssDuplicateSnapshot err=%lu", (unsigned long)err);
            if (dup) CHECK(p_free(GetCurrentProcess(), dup) == ERROR_SUCCESS, "PssFreeSnapshot dup");
            CHECK(p_free(GetCurrentProcess(), snap) == ERROR_SUCCESS, "PssFreeSnapshot snap");
        }
    }

    typedef NTSTATUS (WINAPI *pNtSecureConnectPort)(HANDLE *, const UNICODE_STRING_ *, void *, void *, void *, void *, ULONG *, void *, ULONG *);
    pNtSecureConnectPort fn_conn = (pNtSecureConnectPort)GetProcAddress(ntdll, "NtSecureConnectPort");
    CHECK(fn_conn != NULL, "missing NtSecureConnectPort");
    if (fn_conn) {
        HANDLE guard_ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        CHECK(guard_ev != NULL, "CreateEventW");
        /* Read-only output pointer must fail cleanly with STATUS_ACCESS_VIOLATION and never disturb unrelated handles */
        void *ro = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        static const WCHAR pname[] = L"\\TitaniaH22S1NoSuchPort";
        UNICODE_STRING_ pus = { (USHORT)(sizeof(pname) - sizeof(WCHAR)), (USHORT)sizeof(pname), (PWSTR)pname };
        if (ro) {
            NTSTATUS st = fn_conn((HANDLE *)ro, &pus, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
            CHECK(st == STATUS_ACCESS_VIOLATION_, "NtSecureConnectPort ro out st=0x%lx", (unsigned long)st);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        if (guard_ev) {
            CHECK(WaitForSingleObject(guard_ev, 0) == WAIT_OBJECT_0, "guard event intact");
            CloseHandle(guard_ev);
        }
    }
}

/* ---- 4. H22-S1-03: EINTR retry under SuspendThread signals ---- */
typedef struct {
    volatile LONG stop;
    volatile LONG ops;
    volatile LONG errs;
} eintr_ctx_t;

static DWORD WINAPI eintr_worker(void *arg)
{
    eintr_ctx_t *ctx = (eintr_ctx_t *)arg;
    WCHAR tmp_dir[MAX_PATH], tpl_dir[MAX_PATH], dst_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    DWORD pid = GetCurrentProcessId();
    swprintf(tpl_dir, MAX_PATH, L"%stit_h22_tpl_%lu", tmp_dir, (unsigned long)pid);
    CreateDirectoryW(tpl_dir, NULL);

    for (int i = 0; i < 40; i++) {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\tit_h22_s1_%lu_%d", (unsigned long)pid, i);
        HANDLE hp = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT,
                                     1, 4096, 4096, 0, NULL);
        if (hp == INVALID_HANDLE_VALUE) InterlockedIncrement(&ctx->errs);
        else CloseHandle(hp);

        swprintf(dst_dir, MAX_PATH, L"%stit_h22_dst_%lu_%d", tmp_dir, (unsigned long)pid, i);
        RemoveDirectoryW(dst_dir);
        if (!CreateDirectoryExW(tpl_dir, dst_dir, NULL)) InterlockedIncrement(&ctx->errs);
        else RemoveDirectoryW(dst_dir);

        InterlockedIncrement(&ctx->ops);
    }
    RemoveDirectoryW(tpl_dir);
    return 0;
}

static void test_h22_s1_03_open_eintr(void)
{
    eintr_ctx_t ctx = { 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, eintr_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread eintr_worker");
    if (!th) return;
    for (int i = 0; i < 80 && WaitForSingleObject(th, 0) == WAIT_TIMEOUT; i++) {
        if (SuspendThread(th) != (DWORD)-1) {
            Sleep(1);
            ResumeThread(th);
        }
    }
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "eintr_worker join");
    CloseHandle(th);
    CHECK(ctx.ops == 40 && ctx.errs == 0, "eintr ops=%ld errs=%ld", ctx.ops, ctx.errs);
}

/* ---- 5. Stack-room own_reset + mem_lock VirtualAlloc regression ---- */
#define STACK_LOW() (*(ULONG_PTR *)((BYTE *)NtCurrentTeb() + (sizeof(void *) == 8 ? 0x1478 : 0xE0C)))
static __thread jmp_buf g_so_jb;
static __thread int g_so_round, g_so_depth;
static volatile LONG g_so_count;
static volatile DWORD g_so_code;

static LONG CALLBACK so_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    g_so_code = ep->ExceptionRecord->ExceptionCode;
    InterlockedIncrement(&g_so_count);
    longjmp(g_so_jb, 1);
}

static int own_reset_guard(void)
{
    MEMORY_BASIC_INFORMATION mi;
    DWORD old;
    BYTE *at = (BYTE *)STACK_LOW();
    for (;; at = (BYTE *)mi.BaseAddress + mi.RegionSize) {
        if (!VirtualQuery(at, &mi, sizeof mi)) return 0;
        if (mi.State == MEM_COMMIT) break;
    }
    if (mi.Protect & PAGE_GUARD) return 1;
    const SIZE_T guard = sizeof(void *) == 8 ? 0x2000 : 0x1000;
    return VirtualAlloc(mi.BaseAddress, guard, MEM_COMMIT, PAGE_READWRITE) &&
           VirtualProtect(mi.BaseAddress, guard, PAGE_READWRITE | PAGE_GUARD, &old);
}

static BOOL CALLBACK so_deeper(LPWSTR name)
{
    (void)name;
    volatile char *frame = (volatile char *)alloca(16 + 112 * g_so_round);
    frame[0] = 1;
    g_so_depth++;
    if (g_so_round >= 3) {
        MEMORY_BASIC_INFORMATION mi;
        void *v = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (v) { VirtualQuery(v, &mi, sizeof mi); VirtualFree(v, 0, MEM_RELEASE); }
    }
    EnumSystemCodePagesW(so_deeper, CP_INSTALLED);
    return frame[0] != 1;
}

static DWORD WINAPI so_reset_thread(void *arg)
{
    (void)arg;
    for (g_so_round = 0; g_so_round < 8; g_so_round++) {
        LONG before = g_so_count;
        g_so_depth = 0;
        g_so_code = 0;
        if (!setjmp(g_so_jb)) {
            so_deeper(NULL);
            CHECK(0, "round %d did not overflow", g_so_round);
        }
        CHECK(g_so_count == before + 1 && g_so_code == EXCEPTION_STACK_OVERFLOW && g_so_depth > 20,
              "round %d count=%ld code=0x%lx depth=%d", g_so_round, g_so_count - before, (unsigned long)g_so_code, g_so_depth);
        CHECK(own_reset_guard(), "round %d own_reset_guard", g_so_round);
    }
    return 0;
}

static void test_stack_room_own_reset(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, so_veh);
    HANDLE th = CreateThread(NULL, 0x100000, so_reset_thread, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "so_reset_thread");
    if (th) CloseHandle(th);
    if (veh) RemoveVectoredExceptionHandler(veh);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll)");
    if (ntdll) {
        test_h22_s1_01_acl_toctou(ntdll);
        test_h22_s1_04_ifeo_and_dosdev(ntdll);
        test_h22_s1_04_manual_pe_long_export();
        test_h22_s1_05_pss_and_lpc(ntdll);
        test_h22_s1_03_open_eintr();
        test_stack_room_own_reset();
    }
    if (!g_fails) printf("TEST_H22_S1_1440 OK\n");
    return g_fails != 0;
}
