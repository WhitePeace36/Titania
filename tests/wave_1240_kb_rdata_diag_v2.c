/*
 * Wave 1240: kernelbase.dll .rdata IAT disk-vs-memory parity + general TITANIA_DEBUG v2 diagnostics:
 *  1. kernelbase.dll DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT] / DIR_IMPORT validity and
 *     non-IAT .rdata byte-for-byte disk-vs-memory parity (x64; PE checksum + layout dual-arch).
 *  2. PE-header (off < 0x1000) filtering even when page 0 is RX/RWX + consecutive dedup +
 *     10-frame FindFirstFileW stack chain.
 *  3. DIAG_SLOT_MAX = 128 (>64 threads: 70th worker's failure appears in flight-recorder).
 *  4. DIAG_OPEN_RING = 128 + NtCreateFile recorded in open ring + cross-thread open-ring dump
 *     on MessageBox when current thread has 0 opens.
 *  5. TITANIA_DEBUG=2: MapViewOfFile backing filename, NtReadFile >= 1 MiB trace,
 *     0xC0000096 (STATUS_PRIVILEGED_INSTRUCTION) VEH disposition & returned Rip/Eip,
 *     VirtualProtect RW->RWX first 0x200-byte heap buffer hex dump.
 *  6. x64 depth-4 bool-callee4 recursion + indirect `call [rax+0x360]` before `test al, al`.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } UNICODE_STRING_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES_;
typedef struct {
    union { NTSTATUS Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;

typedef NTSTATUS (NTAPI *NtCreateFile_t)(
    PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, IO_STATUS_BLOCK_ *,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *NtReadFile_t)(
    HANDLE, HANDLE, PVOID, PVOID, IO_STATUS_BLOCK_ *, PVOID, ULONG, PLARGE_INTEGER, PULONG);
typedef NTSTATUS (NTAPI *NtClose_t)(HANDLE);

static BYTE *read_sys_dll(const char *dll, DWORD *out_len)
{
    char path[MAX_PATH];
    UINT n = GetSystemDirectoryA(path, MAX_PATH);
    snprintf(path + n, sizeof path - n, "\\%s", dll);
    HANDLE fh = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (fh == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(fh, NULL);
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD got = 0;
    if (!buf || !ReadFile(fh, buf, sz, &got, NULL) || got != sz) {
        CloseHandle(fh);
        if (buf) VirtualFree(buf, 0, MEM_RELEASE);
        return NULL;
    }
    CloseHandle(fh);
    *out_len = sz;
    return buf;
}

static void test_kb_rdata_iat_parity(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase.dll load failed");
    if (!kb) return;

    const BYTE *b = (const BYTE *)kb;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);

    DWORD fsz = 0;
    BYTE *f = read_sys_dll("kernelbase.dll", &fsz);
    CHECK(f != NULL && fsz >= 0x1000, "kernelbase.dll disk read failed");
    if (!f) return;

    const IMAGE_NT_HEADERS *fnt = (const IMAGE_NT_HEADERS *)(f + ((const IMAGE_DOS_HEADER *)f)->e_lfanew);
    CHECK(fnt->OptionalHeader.CheckSum != 0 && fnt->OptionalHeader.CheckSum == nt->OptionalHeader.CheckSum,
          "kernelbase CheckSum mismatch disk=%#lx mem=%#lx",
          (unsigned long)fnt->OptionalHeader.CheckSum, (unsigned long)nt->OptionalHeader.CheckSum);

#ifdef _WIN64
    IMAGE_DATA_DIRECTORY iat = fnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    IMAGE_DATA_DIRECTORY miat = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    IMAGE_DATA_DIRECTORY imp = fnt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    CHECK(iat.VirtualAddress != 0 && iat.Size >= 16 && (iat.Size % 8) == 0,
          "kernelbase DIR_IAT invalid VA=%#lx sz=%#lx", (unsigned long)iat.VirtualAddress, (unsigned long)iat.Size);
    CHECK(iat.VirtualAddress == miat.VirtualAddress && iat.Size == miat.Size,
          "kernelbase DIR_IAT disk != mem");

    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    ULONG_PTR nt_lo = (ULONG_PTR)ntdll;
    ULONG_PTR nt_hi = nt_lo + ((const IMAGE_NT_HEADERS *)((const BYTE *)ntdll + ((const IMAGE_DOS_HEADER *)ntdll)->e_lfanew))->OptionalHeader.SizeOfImage;

    const IMAGE_SECTION_HEADER *fsec = IMAGE_FIRST_SECTION(fnt);
    int saw_rdata = 0;
    for (WORD s = 0; s < fnt->FileHeader.NumberOfSections; s++) {
        if (strncmp((const char *)fsec[s].Name, ".rdata", 8) != 0) continue;
        saw_rdata = 1;
        DWORD raw = fsec[s].SizeOfRawData;
        DWORD sec_lo = fsec[s].VirtualAddress, sec_hi = sec_lo + raw;
        CHECK(iat.VirtualAddress >= sec_lo && iat.VirtualAddress + iat.Size <= sec_hi,
              "DIR_IAT [%#lx..%#lx) outside .rdata [%#lx..%#lx)",
              (unsigned long)iat.VirtualAddress, (unsigned long)(iat.VirtualAddress + iat.Size),
              (unsigned long)sec_lo, (unsigned long)sec_hi);
        CHECK(imp.VirtualAddress >= sec_lo && imp.VirtualAddress + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= sec_hi,
              "DIR_IMPORT outside .rdata");
        const IMAGE_IMPORT_DESCRIPTOR *desc = (const IMAGE_IMPORT_DESCRIPTOR *)(b + imp.VirtualAddress);
        CHECK(desc->FirstThunk == iat.VirtualAddress, "DIR_IMPORT FirstThunk != DIR_IAT");

        DWORD pre = iat.VirtualAddress - sec_lo;
        DWORD post = iat.VirtualAddress + iat.Size - sec_lo;
        CHECK(!pre || memcmp(f + fsec[s].PointerToRawData, b + sec_lo, pre) == 0,
              "kernelbase .rdata bytes before DIR_IAT differ from disk");
        CHECK(post >= raw || memcmp(f + fsec[s].PointerToRawData + post, b + sec_lo + post, raw - post) == 0,
              "kernelbase .rdata bytes after DIR_IAT differ from disk");

        DWORD nslots = iat.Size / 8;
        for (DWORD k = 0; k < nslots; k++) {
            ULONG_PTR mv = 0, fv = 0;
            memcpy(&mv, b + iat.VirtualAddress + k * 8, 8);
            memcpy(&fv, f + fsec[s].PointerToRawData + pre + k * 8, 8);
            if (k + 1 == nslots)
                CHECK(mv == 0 && fv == 0, "IAT terminator non-zero");
            else
                CHECK(mv >= nt_lo && mv < nt_hi && fv >= sec_lo && fv < sec_hi,
                      "IAT[%lu] bad mem=%#llx disk=%#llx", (unsigned long)k,
                      (unsigned long long)mv, (unsigned long long)fv);
        }
    }
    CHECK(saw_rdata == 1, "kernelbase .rdata section not found");
#endif
    VirtualFree(f, 0, MEM_RELEASE);
}

/* ---- 0xC0000096 STATUS_PRIVILEGED_INSTRUCTION VEH test ---- */
static volatile LONG g_priv_hits;
static PVOID g_priv_pc;

static LONG WINAPI priv_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xC0000096u &&
        ep->ExceptionRecord->ExceptionAddress == g_priv_pc) {
        g_priv_hits++;
#ifdef _WIN64
        ep->ContextRecord->Rip += 1;
#else
        ep->ContextRecord->Eip += 1;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_priv_insn_veh(void)
{
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc for hlt stub failed");
    if (!pg) return;
    /* hlt (0xF4); ret (0xC3) */
    pg[0] = 0xF4;
    pg[1] = 0xC3;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pg, 4096, PAGE_EXECUTE_READ, &oldp), "VirtualProtect RX failed");
    g_priv_pc = pg;
    g_priv_hits = 0;
    PVOID vh = AddVectoredExceptionHandler(1, priv_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler failed");
    ((void (*)(void))pg)();
    RemoveVectoredExceptionHandler(vh);
    CHECK(g_priv_hits == 1, "priv_veh hits=%ld want 1", g_priv_hits);
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ---- Deep FindFirstFileW chain with spilled MZ base + duplicate code pointer ---- */
static volatile ULONG_PTR g_sink;

__attribute__((noinline)) static void fff_leaf(HMODULE mz)
{
    volatile HMODULE sp_mz0 = mz, sp_mz1 = (HMODULE)((BYTE *)mz + 0x40);
    void *volatile dup0 = (void *)fff_leaf;
    void *volatile dup1 = (void *)fff_leaf;
    g_sink ^= (ULONG_PTR)sp_mz0 ^ (ULONG_PTR)sp_mz1 ^ (ULONG_PTR)dup0 ^ (ULONG_PTR)dup1;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"wave1240_no_such_chain_*.dat", &fd);
    if (h != INVALID_HANDLE_VALUE) FindClose(h);
}
__attribute__((noinline)) static void fff_d6(HMODULE mz) { volatile int x = 6; fff_leaf(mz); g_sink += x; }
__attribute__((noinline)) static void fff_d5(HMODULE mz) { volatile int x = 5; fff_d6(mz); g_sink += x; }
__attribute__((noinline)) static void fff_d4(HMODULE mz) { volatile int x = 4; fff_d5(mz); g_sink += x; }
__attribute__((noinline)) static void fff_d3(HMODULE mz) { volatile int x = 3; fff_d4(mz); g_sink += x; }
__attribute__((noinline)) static void fff_d2(HMODULE mz) { volatile int x = 2; fff_d3(mz); g_sink += x; }
__attribute__((noinline)) static void fff_d1(HMODULE mz) { volatile int x = 1; fff_d2(mz); g_sink += x; }

/* ---- 70 worker threads for DIAG_SLOT_MAX=128 flight-recorder test ---- */
static DWORD WINAPI fail_worker(LPVOID arg)
{
    int idx = (int)(intptr_t)arg;
    char dll[64];
    snprintf(dll, sizeof dll, "w1240_t%d_missing.dll", idx);
    HMODULE m = LoadLibraryA(dll);
    if (m) FreeLibrary(m);
    return 0;
}

/* ---- Worker thread for NtCreateFile open ring + >=1 MiB NtReadFile + MapViewOfFile ---- */
static DWORD WINAPI io_worker(LPVOID arg)
{
    (void)arg;
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    NtCreateFile_t pNtCreateFile = (NtCreateFile_t)(void *)GetProcAddress(ntdll, "NtCreateFile");
    NtReadFile_t pNtReadFile = (NtReadFile_t)(void *)GetProcAddress(ntdll, "NtReadFile");
    NtClose_t pNtClose = (NtClose_t)(void *)GetProcAddress(ntdll, "NtClose");
    if (!pNtCreateFile || !pNtReadFile || !pNtClose) return 1;

    WCHAR tmpdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);

    /* 1. Create a 1 MiB + 4 KiB file for MapViewOfFile + NtReadFile (>=1 MiB) */
    WCHAR map_path[MAX_PATH];
    swprintf(map_path, MAX_PATH, L"%swave1240_backing_probe.bin", tmpdir);
    HANDLE fh = CreateFileW(map_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh != INVALID_HANDLE_VALUE) {
        const DWORD sz = (1u << 20) + 4096u;
        BYTE *wbuf = (BYTE *)VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (wbuf) {
            memset(wbuf, 0x5A, sz);
            DWORD wr = 0;
            WriteFile(fh, wbuf, sz, &wr, NULL);
            HANDLE hm = CreateFileMappingW(fh, NULL, PAGE_READONLY, 0, 0, NULL);
            if (hm) {
                void *v = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 4096);
                if (v) UnmapViewOfFile(v);
                CloseHandle(hm);
            }
            /* Open the same file via NtCreateFile with a distinct path marker and read 1 MiB via NtReadFile */
            WCHAR nt_path[MAX_PATH + 16];
            swprintf(nt_path, MAX_PATH + 16, L"\\??\\%swave1240_backing_probe.bin", tmpdir);
            UNICODE_STRING_ us;
            us.Length = (USHORT)(wcslen(nt_path) * sizeof(WCHAR));
            us.MaximumLength = us.Length + sizeof(WCHAR);
            us.Buffer = nt_path;
            OBJECT_ATTRIBUTES_ oa;
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            oa.ObjectName = &us;
            oa.Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
            IO_STATUS_BLOCK_ iosb;
            memset(&iosb, 0, sizeof iosb);
            HANDLE nh = NULL;
            NTSTATUS st = pNtCreateFile(&nh, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
                                        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                        1 /* FILE_OPEN */, 0x20 /* FILE_SYNCHRONOUS_IO_NONALERT */, NULL, 0);
            if (st >= 0 && nh) {
                LARGE_INTEGER off;
                off.QuadPart = 0;
                memset(&iosb, 0, sizeof iosb);
                pNtReadFile(nh, NULL, NULL, NULL, &iosb, wbuf, 1u << 20, &off, NULL);
                pNtClose(nh);
            }
            VirtualFree(wbuf, 0, MEM_RELEASE);
        }
        CloseHandle(fh);
    }

    /* 2. Open a second marker file purely via NtCreateFile (never CreateFileW!) to verify NtCreateFile recording */
    WCHAR nt_only[MAX_PATH + 16];
    swprintf(nt_only, MAX_PATH + 16, L"\\??\\%swave1240_ntcf_only.bin", tmpdir);
    UNICODE_STRING_ us2;
    us2.Length = (USHORT)(wcslen(nt_only) * sizeof(WCHAR));
    us2.MaximumLength = us2.Length + sizeof(WCHAR);
    us2.Buffer = nt_only;
    OBJECT_ATTRIBUTES_ oa2;
    memset(&oa2, 0, sizeof oa2);
    oa2.Length = sizeof oa2;
    oa2.ObjectName = &us2;
    oa2.Attributes = 0x40;
    IO_STATUS_BLOCK_ iosb2;
    memset(&iosb2, 0, sizeof iosb2);
    HANDLE nh2 = NULL;
    NTSTATUS st2 = pNtCreateFile(&nh2, GENERIC_WRITE | SYNCHRONIZE, &oa2, &iosb2, NULL,
                                 FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 5 /* FILE_OVERWRITE_IF */, 0x20, NULL, 0);
    if (st2 >= 0 && nh2) pNtClose(nh2);

    /* Clean up temporary files */
    DeleteFileW(map_path);
    WCHAR del2[MAX_PATH];
    swprintf(del2, MAX_PATH, L"%swave1240_ntcf_only.bin", tmpdir);
    DeleteFileW(del2);
    return 0;
}

#ifdef _WIN64
static void write_rel32_call(BYTE *at, const BYTE *target)
{
    int64_t rel = (int64_t)(target - (at + 5));
    int32_t r32 = (int32_t)rel;
    at[0] = 0xE8;
    memcpy(at + 1, &r32, 4);
}
#endif

typedef struct { HMODULE mz; void *fn; } mb_args_t;

__attribute__((noinline)) static void scrub_below_sp(void)
{
    volatile BYTE z[4096];
    for (size_t i = 0; i < sizeof z; i++) z[i] = 0;
}

__attribute__((noinline)) static void call_mb_with_spilled(HMODULE mz, void *fn)
{
    volatile HMODULE sp_mz = mz;
    void *volatile sp_fn = fn;
    g_sink ^= (ULONG_PTR)sp_mz ^ (ULONG_PTR)sp_fn;
    scrub_below_sp();
    MessageBoxA(NULL, "Wave 1240 diag", "wave1240_mb", MB_OK);
    (void)sp_mz;
    (void)sp_fn;
    __asm__ volatile("" ::: "memory");
}

/* Fresh thread with 0 opens of its own calls MessageBoxA to verify:
 * - cross-thread recent-CreateFileW dump (sees io_worker's NtCreateFile open!)
 * - MZ base (off < 0x1000) filtered from MessageBox caller stack even when RWX
 * - x64 depth-4 bool-callee4 + indirect call [rax+0x360] before test al, al */
__attribute__((noinline)) static DWORD WINAPI msgbox_worker(LPVOID arg)
{
    const mb_args_t *a = (const mb_args_t *)arg;
    call_mb_with_spilled(a->mz, a->fn);
    return 0;
}

static void run_diag_mode(void)
{
#ifdef _WIN64
    printf("X64_CHECK 1\n");
#endif
    HMODULE self = GetModuleHandleA(NULL);
    /* Temporarily mark PE header page 0 as RWX (simulating Arxan) to prove off < 0x1000 filtering */
    DWORD old_hdr = 0;
    BOOL hdr_changed = VirtualProtect(self, 0x1000, PAGE_EXECUTE_READWRITE, &old_hdr);

    /* 1. Deep FindFirstFileW chain with spilled MZ base + consecutive duplicate code ptrs */
    fff_d1(self);

    /* 1b. Failing RegOpenKeyExA recorded in flight recorder */
    HKEY hk = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Wave1240NoSuchKey", 0, KEY_READ, &hk) == ERROR_SUCCESS && hk)
        RegCloseKey(hk);
    /* 1c. Failing RegQueryValueExW/A too (bug: their caller was taken for Titania and nothing recorded) */
    DWORD vt, vn = 0;
    RegQueryValueExW(HKEY_CURRENT_USER, L"Wave1240NoValueW", NULL, &vt, NULL, &vn);
    RegQueryValueExA(HKEY_CURRENT_USER, "Wave1240NoValueA", NULL, &vt, NULL, &vn);

    /* 2. VirtualProtect RW -> RWX on heap/private buffer with recognizable 0x200-byte payload */
    BYTE *vbuf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (vbuf) {
        static const BYTE head_sig[8] = { 0xde, 0xad, 0xba, 0xbe, 0x12, 0x40, 0xaa, 0x55 };
        static const BYTE tail_sig[8] = { 0xca, 0xfe, 0x12, 0x40, 0x99, 0x88, 0x77, 0x66 };
        memset(vbuf, 0x90, 0x200);
        memcpy(vbuf, head_sig, sizeof head_sig);
        memcpy(vbuf + 0x1F0, tail_sig, sizeof tail_sig);
        volatile HMODULE sp_mz = self;
        g_sink ^= (ULONG_PTR)sp_mz;
        DWORD oldp = 0;
        VirtualProtect(vbuf, 4096, PAGE_EXECUTE_READWRITE, &oldp);
        VirtualFree(vbuf, 0, MEM_RELEASE);
    }

    /* 3. 70 worker threads -> thread #69 proves DIAG_SLOT_MAX=128 */
    for (int i = 0; i < 70; i++) {
        HANDLE th = CreateThread(NULL, 0, fail_worker, (LPVOID)(intptr_t)i, 0, NULL);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    }

    /* 4. I/O worker: MapViewOfFile filename + NtCreateFile ring + >=1 MiB NtReadFile */
    HANDLE ioth = CreateThread(NULL, 0, io_worker, NULL, 0, NULL);
    if (ioth) { WaitForSingleObject(ioth, 10000); CloseHandle(ioth); }

    /* 5. 0xC0000096 VEH disposition + returned Rip/Eip */
    test_priv_insn_veh();

    /* 6. MessageBox on a fresh thread (0 local opens) with x64 depth-4 bool-callee4 + indirect call [rax+0x360] */
    void *callee_arg = NULL;
    BYTE *code_pg = NULL;
#ifdef _WIN64
    code_pg = (BYTE *)VirtualAlloc(NULL, 5 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (code_pg) {
        memset(code_pg, 0xCC, 5 * 4096);
        BYTE *caller = code_pg + 0x0010;
        BYTE *c1     = code_pg + 0x1000;
        BYTE *c2     = code_pg + 0x2000;
        BYTE *c3     = code_pg + 0x3000;
        BYTE *c4     = code_pg + 0x4000;
        /* caller -> call c1; test al, al; jz +0; call [rax+0x360]; test al, al; jz +0;
         *           call [rip+disp32] (-> c2); test al, al; jz +0; ret */
        size_t o = 0;
        write_rel32_call(caller + o, c1); o += 5;
        caller[o++] = 0x84; caller[o++] = 0xC0; caller[o++] = 0x74; caller[o++] = 0x00;
        /* FF 90 60 03 00 00 = call qword ptr [rax + 0x360]; 84 C0 = test al, al; 74 00 = jz +0 */
        caller[o++] = 0xFF; caller[o++] = 0x90; caller[o++] = 0x60; caller[o++] = 0x03; caller[o++] = 0x00; caller[o++] = 0x00;
        caller[o++] = 0x84; caller[o++] = 0xC0; caller[o++] = 0x74; caller[o++] = 0x00;
        /* Place pointer to c2 at code_pg + 0x100 and emit FF 15 rel32; 84 C0; 74 00 */
        uint64_t slot_val = (uint64_t)(uintptr_t)c2;
        memcpy(code_pg + 0x100, &slot_val, 8);
        int32_t rip_disp = (int32_t)((code_pg + 0x100) - (caller + o + 6));
        caller[o++] = 0xFF; caller[o++] = 0x15;
        memcpy(caller + o, &rip_disp, 4); o += 4;
        caller[o++] = 0x84; caller[o++] = 0xC0; caller[o++] = 0x74; caller[o++] = 0x00;
        caller[o++] = 0xC3;

        write_rel32_call(c1, c2); c1[5] = 0x84; c1[6] = 0xC0; c1[7] = 0x74; c1[8] = 0x00; c1[9] = 0xC3;
        write_rel32_call(c2, c3); c2[5] = 0x84; c2[6] = 0xC0; c2[7] = 0x75; c2[8] = 0x00; c2[9] = 0xC3;
        write_rel32_call(c3, c4); c3[5] = 0x84; c3[6] = 0xC0; c3[7] = 0x74; c3[8] = 0x00; c3[9] = 0xC3;
        static const BYTE sig4[8] = { 0xc4, 0x12, 0x40, 0xde, 0xad, 0xbe, 0xef, 0x44 };
        memcpy(c4 + 0x20, sig4, sizeof sig4);
        FlushInstructionCache(GetCurrentProcess(), code_pg, 5 * 4096);
        callee_arg = caller;
    }
#endif
    mb_args_t mba = { self, callee_arg };
    HANDLE mbth = CreateThread(NULL, 0, msgbox_worker, &mba, 0, NULL);
    if (mbth) { WaitForSingleObject(mbth, 10000); CloseHandle(mbth); }
    if (code_pg) VirtualFree(code_pg, 0, MEM_RELEASE);
    if (hdr_changed) { DWORD tmp = 0; VirtualProtect(self, 0x1000, old_hdr, &tmp); }

    printf("WAVE_1240_DIAG RAN\n");
    fflush(stdout);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "diag") == 0) {
        run_diag_mode();
        return g_fail ? 1 : 0;
    }
    test_kb_rdata_iat_parity();
    test_priv_insn_veh();
    HANDLE ioth = CreateThread(NULL, 0, io_worker, NULL, 0, NULL);
    CHECK(ioth != NULL, "io_worker thread create failed");
    if (ioth) {
        DWORD wr = WaitForSingleObject(ioth, 10000);
        DWORD ec = 1;
        GetExitCodeThread(ioth, &ec);
        CloseHandle(ioth);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "io_worker failed wr=%lu ec=%lu", wr, ec);
    }
    if (g_fail) {
        printf("WAVE_1240 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1240 OK\n");
    return 0;
}
