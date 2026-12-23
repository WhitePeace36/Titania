/*
 * Phase 3.2 (Wave 3B) dual-arch regression test: User-Mode DRM, Packer & Integrity Hardening.
 *
 * Pins all 3 pillars on both x86_64 and i386:
 *   1. Memory & module introspection:
 *      - NtQueryVirtualMemory (Basic, MappedFilename, Region, WorkingSetEx, bad-pointer probing)
 *      - NtQuerySystemInformation (ModuleInfo, ProcessInfo, HandleInfo, ExtendedHandleInfo, CodeIntegrity)
 *      - WinVerifyTrust (NULL/bad action rejection, VERIFY/CLOSE lifecycle, double-close) & CryptCATAdmin* probing
 *   2. Process/thread & debug-state parity:
 *      - ProcessDebugPort / ProcessDebugObjectHandle / ProcessDebugFlags + access checks
 *      - CheckRemoteDebuggerPresent (access check + bad-pointer probe)
 *      - ThreadHideFromDebugger (query/set + length validation)
 *      - ProcessMitigationPolicy (cls=52 + Get/SetProcessMitigationPolicy, policy 17, DEP access check, bad-pointer probe)
 *      - Live PEB/TEB/LDR/KUSER_SHARED_DATA consistency + raw PEB.BeingDebugged canary
 *   3. Exception & timing fidelity:
 *      - VEH + PAGE_GUARD single-shot delivery + auto-clear
 *      - VEH + EFLAGS.TF (0x100) STATUS_SINGLE_STEP delivery + TF auto-clear
 *      - Hardware breakpoints (DR0-DR7) via SetThreadContext/GetThreadContext, including
 *        CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS on self (i386 DR wipe regression!)
 *      - NtContinue full register + XMM + EFlags restore
 *      - Monotonic QPC, RDTSC, KUSER_SHARED_DATA InterruptTime & TickCount
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;

#define ST_SUCCESS              ((NTSTATUS)0x00000000L)
#define ST_BUFFER_OVERFLOW      ((NTSTATUS)0x80000005L)
#define ST_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#define ST_ACCESS_VIOLATION     ((NTSTATUS)0xC0000005L)
#define ST_INVALID_PARAMETER    ((NTSTATUS)0xC000000DL)
#define ST_ACCESS_DENIED        ((NTSTATUS)0xC0000022L)
#define ST_FILE_INVALID         ((NTSTATUS)0xC0000098L)
#define ST_NOT_SUPPORTED        ((NTSTATUS)0xC00000BBL)
#define ST_INVALID_ADDRESS      ((NTSTATUS)0xC0000141L)
#define ST_PORT_NOT_SET         ((NTSTATUS)0xC0000353L)

typedef NTSTATUS (WINAPI *pNtQueryVirtualMemory_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation_t)(int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtQueryInformationProcess_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtSetInformationProcess_t)(HANDLE, int, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationThread_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pNtSetInformationThread_t)(HANDLE, int, const void *, ULONG);
typedef NTSTATUS (WINAPI *pNtContinue_t)(CONTEXT *, BOOLEAN);

static pNtQueryVirtualMemory_t pNtQVM;
static pNtQuerySystemInformation_t pNtQSI;
static pNtQueryInformationProcess_t pNtQIP;
static pNtSetInformationProcess_t pNtSIP;
static pNtQueryInformationThread_t pNtQIT;
static pNtSetInformationThread_t pNtSIT;
static pNtContinue_t pNtContinue;

/* ================================================================== Pillar 1 */
static int g_data_sentinel = 0x1440CAFE;

static void test_pillar1_vm(void)
{
    HMODULE self_mod = GetModuleHandleW(NULL);
    CHECK(self_mod != NULL, "GetModuleHandleW(NULL)");

    /* MemoryBasicInformation: EXE headers, code, and .data all share AllocationBase and MEM_IMAGE */
    MEMORY_BASIC_INFORMATION mbi_hdr = { 0 }, mbi_code = { 0 }, mbi_data = { 0 };
    SIZE_T ret = 0;
    NTSTATUS st = pNtQVM(GetCurrentProcess(), self_mod, 0, &mbi_hdr, sizeof mbi_hdr, &ret);
    CHECK(st == ST_SUCCESS && ret == sizeof mbi_hdr && mbi_hdr.AllocationBase == self_mod && mbi_hdr.Type == MEM_IMAGE,
          "MBI hdr st=%#lx ret=%zu ab=%p self=%p type=%#lx", (unsigned long)st, (size_t)ret,
          mbi_hdr.AllocationBase, (void *)self_mod, (unsigned long)mbi_hdr.Type);

    st = pNtQVM(GetCurrentProcess(), (const void *)&test_pillar1_vm, 0, &mbi_code, sizeof mbi_code, &ret);
    CHECK(st == ST_SUCCESS && mbi_code.AllocationBase == self_mod && mbi_code.Type == MEM_IMAGE,
          "MBI code st=%#lx ab=%p type=%#lx", (unsigned long)st, mbi_code.AllocationBase, (unsigned long)mbi_code.Type);

    st = pNtQVM(GetCurrentProcess(), &g_data_sentinel, 0, &mbi_data, sizeof mbi_data, &ret);
    CHECK(st == ST_SUCCESS && mbi_data.AllocationBase == self_mod && mbi_data.Type == MEM_IMAGE,
          "MBI data st=%#lx ab=%p type=%#lx", (unsigned long)st, mbi_data.AllocationBase, (unsigned long)mbi_data.Type);

    /* VirtualAlloc -> MEM_PRIVATE */
    BYTE *priv = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(priv != NULL, "VirtualAlloc priv");
    if (priv) {
        priv[0] = 0x5A;
        MEMORY_BASIC_INFORMATION mbi_p = { 0 };
        st = pNtQVM(GetCurrentProcess(), priv + 0x1000, 0, &mbi_p, sizeof mbi_p, &ret);
        CHECK(st == ST_SUCCESS && mbi_p.AllocationBase == priv && mbi_p.Type == MEM_PRIVATE,
              "MBI priv st=%#lx ab=%p type=%#lx", (unsigned long)st, mbi_p.AllocationBase, (unsigned long)mbi_p.Type);

        /* MemoryMappedFilenameInformation on MEM_PRIVATE -> STATUS_INVALID_ADDRESS */
        BYTE fn_buf[1024];
        st = pNtQVM(GetCurrentProcess(), priv, 2, fn_buf, sizeof fn_buf, &ret);
        CHECK(st == ST_INVALID_ADDRESS, "cls=2 priv st=%#lx", (unsigned long)st);

        /* MemoryRegionInformation (cls=3) on MEM_PRIVATE */
        struct { void *AllocationBase; ULONG AllocationProtect, RegionType; SIZE_T RegionSize, CommitSize; ULONG_PTR PartitionId, NodePreference; } mri;
        memset(&mri, 0, sizeof mri);
        st = pNtQVM(GetCurrentProcess(), priv + 0x1000, 3, &mri, sizeof mri, &ret);
        CHECK(st == ST_SUCCESS && mri.AllocationBase == priv && mri.RegionSize >= 0x2000 && mri.CommitSize >= 0x2000,
              "MRI priv st=%#lx ab=%p rsz=%#zx csz=%#zx", (unsigned long)st, mri.AllocationBase, (size_t)mri.RegionSize, (size_t)mri.CommitSize);

        /* MemoryWorkingSetExInformation (cls=4): touched page Valid=1, PAGE_NOACCESS page Valid=0 */
        DWORD oldp = 0;
        CHECK(VirtualProtect(priv + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
        struct { void *va; ULONG_PTR attrs; } wse[2] = { { priv, 0 }, { priv + 0x1000, 0 } };
        ret = 0;
        st = pNtQVM(GetCurrentProcess(), NULL, 4, wse, sizeof wse, &ret);
        CHECK(st == ST_SUCCESS && ret == sizeof wse && (wse[0].attrs & 1u) == 1u && (wse[1].attrs & 1u) == 0u,
              "WSE st=%#lx ret=%zu a0=%#zx a1=%#zx", (unsigned long)st, (size_t)ret, (size_t)wse[0].attrs, (size_t)wse[1].attrs);

        VirtualFree(priv, 0, MEM_RELEASE);
    }

    /* MemoryMappedFilenameInformation (cls=2) on EXE interior code: exact truncation & NT path */
    {
        BYTE fn_buf[2048];
        SIZE_T need = 0;
        st = pNtQVM(GetCurrentProcess(), (const void *)&test_pillar1_vm, 2, fn_buf, 0, &need);
        CHECK(st == ST_INFO_LENGTH_MISMATCH && need > sizeof(USTR) + 16,
              "cls=2 len=0 st=%#lx need=%zu", (unsigned long)st, (size_t)need);

        SIZE_T need2 = 0;
        st = pNtQVM(GetCurrentProcess(), (const void *)&test_pillar1_vm, 2, fn_buf, sizeof(USTR), &need2);
        CHECK(st == ST_BUFFER_OVERFLOW && need2 == need,
              "cls=2 len=USTR st=%#lx need2=%zu need=%zu", (unsigned long)st, (size_t)need2, (size_t)need);

        SIZE_T got = 0;
        memset(fn_buf, 0, sizeof fn_buf);
        st = pNtQVM(GetCurrentProcess(), (const void *)&test_pillar1_vm, 2, fn_buf, sizeof fn_buf, &got);
        CHECK(st == ST_SUCCESS && got == need, "cls=2 ok st=%#lx got=%zu need=%zu", (unsigned long)st, (size_t)got, (size_t)need);
        if (st == ST_SUCCESS) {
            const USTR *us = (const USTR *)fn_buf;
            CHECK(us->Length > 0 && us->MaximumLength == us->Length + 2 && us->Buffer != NULL,
                  "cls=2 USTR len=%u max=%u buf=%p", us->Length, us->MaximumLength, (void *)us->Buffer);
            CHECK(wcsncmp(us->Buffer, L"\\Device\\HarddiskVolume", 22) == 0,
                  "cls=2 NT path prefix wrong: %ls", us->Buffer ? us->Buffer : L"(null)");
        }
    }

    /* File-backed MEM_MAPPED vs pagefile-backed MEM_MAPPED */
    {
        HANDLE pf = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        CHECK(pf != NULL, "CreateFileMapping pagefile");
        if (pf) {
            void *pv = MapViewOfFile(pf, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
            CHECK(pv != NULL, "MapViewOfFile pagefile");
            if (pv) {
                MEMORY_BASIC_INFORMATION mbi_m = { 0 };
                st = pNtQVM(GetCurrentProcess(), pv, 0, &mbi_m, sizeof mbi_m, &ret);
                CHECK(st == ST_SUCCESS && mbi_m.Type == MEM_MAPPED && mbi_m.AllocationBase == pv,
                      "MBI pagefile st=%#lx type=%#lx", (unsigned long)st, (unsigned long)mbi_m.Type);
                BYTE fn_buf[512];
                st = pNtQVM(GetCurrentProcess(), pv, 2, fn_buf, sizeof fn_buf, &ret);
                CHECK(st == ST_FILE_INVALID, "cls=2 pagefile st=%#lx", (unsigned long)st);
                UnmapViewOfFile(pv);
            }
            CloseHandle(pf);
        }

        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0 && GetTempFileNameW(tmpdir, L"p3m", 0, tmpfile) > 0, "GetTempFileNameW");
        HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW mapped");
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE page[4096];
            memset(page, 0x42, sizeof page);
            DWORD wr = 0;
            CHECK(WriteFile(hf, page, sizeof page, &wr, NULL) && wr == sizeof page, "WriteFile mapped");
            HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 4096, NULL);
            CHECK(hm != NULL, "CreateFileMapping file");
            if (hm) {
                void *mv = MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 4096);
                CHECK(mv != NULL, "MapViewOfFile file");
                if (mv) {
                    MEMORY_BASIC_INFORMATION mbi_f = { 0 };
                    st = pNtQVM(GetCurrentProcess(), mv, 0, &mbi_f, sizeof mbi_f, &ret);
                    CHECK(st == ST_SUCCESS && mbi_f.Type == MEM_MAPPED && mbi_f.AllocationBase == mv,
                          "MBI file-mapped st=%#lx type=%#lx", (unsigned long)st, (unsigned long)mbi_f.Type);
                    BYTE fn_buf[2048];
                    memset(fn_buf, 0, sizeof fn_buf);
                    st = pNtQVM(GetCurrentProcess(), mv, 2, fn_buf, sizeof fn_buf, &ret);
                    CHECK(st == ST_SUCCESS && wcsncmp(((const USTR *)fn_buf)->Buffer, L"\\Device\\HarddiskVolume", 22) == 0,
                          "cls=2 file-mapped st=%#lx", (unsigned long)st);
                    UnmapViewOfFile(mv);
                }
                CloseHandle(hm);
            }
            CloseHandle(hf);
            DeleteFileW(tmpfile);
        }
    }

    /* Bad pointer probing */
    st = pNtQVM(GetCurrentProcess(), self_mod, 0, (void *)(uintptr_t)0xdeadbeefu, sizeof(MEMORY_BASIC_INFORMATION), &ret);
    CHECK(st == ST_ACCESS_VIOLATION, "NtQVM bad buf st=%#lx", (unsigned long)st);
    st = pNtQVM(GetCurrentProcess(), self_mod, 0, &mbi_hdr, sizeof mbi_hdr, (SIZE_T *)(uintptr_t)0xdeadbeefu);
    CHECK(st == ST_ACCESS_VIOLATION, "NtQVM bad ret st=%#lx", (unsigned long)st);
}

static void test_pillar1_sysinfo(void)
{
    /* SystemModuleInformation (class 11) */
    {
        struct RTL_MOD {
            void *Section, *MappedBase, *ImageBase;
            ULONG ImageSize, Flags;
            USHORT LoadOrderIndex, InitOrderIndex, LoadCount, OffsetToFileName;
            char FullPathName[256];
        };
        struct RTL_MODS { ULONG NumberOfModules; struct RTL_MOD Modules[1]; };
        ULONG need = 0;
        NTSTATUS st = pNtQSI(11, NULL, 0, &need);
        CHECK(st == ST_INFO_LENGTH_MISMATCH && need >= sizeof(struct RTL_MODS),
              "SysMod probe st=%#lx need=%lu", (unsigned long)st, (unsigned long)need);
        BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, need + 256);
        CHECK(buf != NULL, "HeapAlloc SysMod");
        if (buf) {
            ULONG got = 0;
            st = pNtQSI(11, buf, need, &got);
            CHECK(st == ST_SUCCESS && got == need, "SysMod query st=%#lx got=%lu need=%lu",
                  (unsigned long)st, (unsigned long)got, (unsigned long)need);
            struct RTL_MODS *ms = (struct RTL_MODS *)buf;
            CHECK(ms->NumberOfModules >= 5, "SysMod count=%lu", (unsigned long)ms->NumberOfModules);
            for (ULONG i = 0; i < ms->NumberOfModules && i < 16; i++) {
                const struct RTL_MOD *m = &ms->Modules[i];
                CHECK(m->LoadOrderIndex == i && m->ImageSize > 0 && m->OffsetToFileName > 0 &&
                      m->OffsetToFileName < 255 && strncmp(m->FullPathName, "\\SystemRoot\\", 12) == 0,
                      "SysMod[%lu] idx=%u sz=%#lx off=%u path=%s",
                      (unsigned long)i, m->LoadOrderIndex, (unsigned long)m->ImageSize, m->OffsetToFileName, m->FullPathName);
            }
            CHECK(_stricmp(ms->Modules[0].FullPathName + ms->Modules[0].OffsetToFileName, "ntoskrnl.exe") == 0,
                  "SysMod[0] name=%s", ms->Modules[0].FullPathName + ms->Modules[0].OffsetToFileName);
            HeapFree(GetProcessHeap(), 0, buf);
        }
    }

    /* SystemCodeIntegrityInformation (class 103) */
    {
        ULONG ci[3] = { 8, 0, 0 }, rl = 0;
        NTSTATUS st = pNtQSI(103, ci, 8, &rl);
        CHECK(st == ST_SUCCESS && rl == 8 && ci[0] == 8 && (ci[1] & 1u) == 1u,
              "SysCI ok st=%#lx rl=%lu len=%lu opt=%#lx", (unsigned long)st, (unsigned long)rl, (unsigned long)ci[0], (unsigned long)ci[1]);
        ci[0] = 4;
        st = pNtQSI(103, ci, 8, &rl);
        CHECK(st == ST_INFO_LENGTH_MISMATCH, "SysCI bad inner len st=%#lx", (unsigned long)st);
        ci[0] = 8;
        st = pNtQSI(103, ci, 4, &rl);
        CHECK(st == ST_INFO_LENGTH_MISMATCH, "SysCI short buf st=%#lx", (unsigned long)st);
        st = pNtQSI(103, ci, 12, &rl);
        CHECK(st == ST_INFO_LENGTH_MISMATCH, "SysCI over buf st=%#lx", (unsigned long)st);
    }

    /* SystemProcessInformation (class 5) */
    {
        ULONG sz = 65536, got = 0;
        BYTE *buf = NULL;
        NTSTATUS st = ST_INFO_LENGTH_MISMATCH;
        for (int tries = 0; tries < 6; tries++) {
            buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
            st = pNtQSI(5, buf, sz, &got);
            if (st == ST_SUCCESS) break;
            HeapFree(GetProcessHeap(), 0, buf);
            buf = NULL;
            sz = got > sz ? got + 16384 : sz * 2;
        }
        CHECK(st == ST_SUCCESS && buf != NULL, "SysProc st=%#lx", (unsigned long)st);
        if (buf) {
            DWORD self_pid = GetCurrentProcessId();
            BOOL found_self = FALSE;
            BYTE *p = buf;
            for (;;) {
                ULONG next_off = *(const ULONG *)p;
                ULONG nthreads = *(const ULONG *)(p + 4);
                HANDLE pid = *(const HANDLE *)(p + (sizeof(void *) == 8 ? 0x50 : 0x44));
                if ((DWORD)(ULONG_PTR)pid == self_pid) {
                    found_self = TRUE;
                    CHECK(nthreads >= 1, "SysProc self nthreads=%lu", (unsigned long)nthreads);
                    break;
                }
                if (!next_off) break;
                p += next_off;
            }
            CHECK(found_self, "SysProc found self pid=%lu", (unsigned long)self_pid);
            HeapFree(GetProcessHeap(), 0, buf);
        }
    }

    /* SystemHandleInformation (16) & SystemExtendedHandleInformation (64) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventW for handle enum");
        if (ev) {
            struct SHE { ULONG Pid; BYTE TypeIdx, Attrs; USHORT HandleVal; void *Obj; ULONG Access; };
            struct SHE_EX { void *Obj; ULONG_PTR Pid, HandleVal; ULONG Access; USHORT BackTrace, TypeIdx; ULONG Attrs, Reserved; };
            DWORD self_pid = GetCurrentProcessId();

            /* an Object only with SeDebugPrivilege (recorded: sweep238 handles2.Object.no_debug_privilege never in both classes,
             * .debug_privilege always; without it: tests/handle_list_1440.c, tests/ntdll.c) */
            LONG (WINAPI *pRtlAdjustPrivilege)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlAdjustPrivilege");
            BOOLEAN was = FALSE;
            CHECK(pRtlAdjustPrivilege(20 /* SeDebugPrivilege */, TRUE, FALSE, &was) == 0, "SeDebugPrivilege");
            for (int ext = 0; ext <= 1; ext++) {
                int cls = ext ? 64 : 16;
                ULONG sz = 65536, got = 0;
                BYTE *buf = NULL;
                NTSTATUS st = ST_INFO_LENGTH_MISMATCH;
                for (int tries = 0; tries < 6; tries++) {
                    buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
                    st = pNtQSI(cls, buf, sz, &got);
                    if (st == ST_SUCCESS) break;
                    HeapFree(GetProcessHeap(), 0, buf);
                    buf = NULL;
                    sz = got > sz ? got + 16384 : sz * 2;
                }
                CHECK(st == ST_SUCCESS && buf != NULL, "SysHandle cls=%d st=%#lx", cls, (unsigned long)st);
                if (buf) {
                    BOOL found = FALSE;
                    if (!ext) {
                        ULONG cnt = *(const ULONG *)buf;
                        const struct SHE *ents = (const struct SHE *)(buf + (sizeof(void *) == 8 ? 8 : 4));
                        for (ULONG i = 0; i < cnt; i++) {
                            if (ents[i].Pid == self_pid && ents[i].HandleVal == (USHORT)(ULONG_PTR)ev) {
                                found = TRUE;
                                uintptr_t obj = (uintptr_t)ents[i].Obj;
                                CHECK(obj >= (sizeof(void *) == 8 ? (uintptr_t)0xFFFF800000000000ULL : (uintptr_t)0x80000000u),
                                      "SysHandle(16) obj=%p not kernel-range", ents[i].Obj);
                                break;
                            }
                        }
                    } else {
                        ULONG_PTR cnt = *(const ULONG_PTR *)buf;
                        const struct SHE_EX *ents = (const struct SHE_EX *)(buf + 2 * sizeof(ULONG_PTR));
                        for (ULONG_PTR i = 0; i < cnt; i++) {
                            if (ents[i].Pid == (ULONG_PTR)self_pid && ents[i].HandleVal == (ULONG_PTR)ev) {
                                found = TRUE;
                                uintptr_t obj = (uintptr_t)ents[i].Obj;
                                CHECK(obj >= (sizeof(void *) == 8 ? (uintptr_t)0xFFFF800000000000ULL : (uintptr_t)0x80000000u),
                                      "SysHandle(64) obj=%p not kernel-range", ents[i].Obj);
                                break;
                            }
                        }
                    }
                    CHECK(found, "SysHandle cls=%d found event %p", cls, ev);
                    HeapFree(GetProcessHeap(), 0, buf);
                }
            }
            pRtlAdjustPrivilege(20, was, FALSE, &was);
            CloseHandle(ev);
        }
    }
}

static void test_pillar1_wintrust(void)
{
    HMODULE wt = LoadLibraryW(L"wintrust.dll");
    CHECK(wt != NULL, "LoadLibraryW(wintrust.dll)");
    if (!wt) return;

    typedef LONG (WINAPI *wvt_t)(HWND, GUID *, void *);
    typedef void *(WINAPI *prov_t)(HANDLE);
    typedef BOOL (WINAPI *acq_t)(HCATADMIN *, const GUID *, DWORD);
    typedef BOOL (WINAPI *acq2_t)(HCATADMIN *, const GUID *, const WCHAR *, const void *, DWORD);
    typedef BOOL (WINAPI *rel_t)(HCATADMIN, DWORD);
    typedef BOOL (WINAPI *hash1_t)(HANDLE, DWORD *, BYTE *, DWORD);
    typedef BOOL (WINAPI *hash2_t)(HCATADMIN, HANDLE, DWORD *, BYTE *, DWORD);
    typedef HCATINFO (WINAPI *addcat_t)(HCATADMIN, WCHAR *, WCHAR *, DWORD);
    typedef BOOL (WINAPI *rescat_t)(HCATADMIN, WCHAR *, CATALOG_INFO *, DWORD);
    typedef BOOL (WINAPI *iscat_t)(HANDLE, WCHAR *);

    wvt_t pWVT = (wvt_t)GetProcAddress(wt, "WinVerifyTrust");
    prov_t pProv = (prov_t)GetProcAddress(wt, "WTHelperProvDataFromStateData");
    acq_t pAcq = (acq_t)GetProcAddress(wt, "CryptCATAdminAcquireContext");
    acq2_t pAcq2 = (acq2_t)GetProcAddress(wt, "CryptCATAdminAcquireContext2");
    rel_t pRel = (rel_t)GetProcAddress(wt, "CryptCATAdminReleaseContext");
    hash1_t pHash1 = (hash1_t)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle");
    hash2_t pHash2 = (hash2_t)GetProcAddress(wt, "CryptCATAdminCalcHashFromFileHandle2");
    addcat_t pAdd = (addcat_t)GetProcAddress(wt, "CryptCATAdminAddCatalog");
    rescat_t pRes = (rescat_t)GetProcAddress(wt, "CryptCATAdminResolveCatalogPath");
    iscat_t pIsCat = (iscat_t)GetProcAddress(wt, "IsCatalogFile");
    CHECK(pWVT && pProv && pAcq && pAcq2 && pRel && pHash1 && pHash2 && pAdd && pRes && pIsCat, "wintrust exports");

    /* Unsigned temp file for WinVerifyTrust & CryptCATAdminCalcHashFromFileHandle */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0 && GetTempFileNameW(tmpdir, L"p3w", 0, tmpfile) > 0, "temp file");
    HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp file");
    if (hf != INVALID_HANDLE_VALUE) {
        const char msg[] = "Titania Phase 3.2 Authenticode test payload";
        DWORD wr = 0;
        WriteFile(hf, msg, sizeof msg, &wr, NULL);
        FlushFileBuffers(hf);

        /* Regression: WinVerifyTrust with NULL or unreadable pgActionID -> TRUST_E_PROVIDER_UNKNOWN */
        WINTRUST_FILE_INFO fi;
        memset(&fi, 0, sizeof fi);
        fi.cbStruct = sizeof fi;
        fi.pcwszFilePath = tmpfile;
        WINTRUST_DATA wd;
        memset(&wd, 0, sizeof wd);
        wd.cbStruct = sizeof wd;
        wd.dwUIChoice = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwUnionChoice = WTD_CHOICE_FILE;
        wd.pFile = &fi;
        wd.dwStateAction = WTD_STATEACTION_VERIFY;
        wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

        LONG r = pWVT((HWND)INVALID_HANDLE_VALUE, NULL, &wd);
        CHECK(r == (LONG)TRUST_E_PROVIDER_UNKNOWN, "WVT NULL action r=%#lx", (unsigned long)r);
        r = pWVT((HWND)INVALID_HANDLE_VALUE, (GUID *)(uintptr_t)0xdeadbeefu, &wd);
        CHECK(r == (LONG)TRUST_E_PROVIDER_UNKNOWN, "WVT bad action r=%#lx", (unsigned long)r);

        /* WTD_STATEACTION_VERIFY -> WTHelperProvDataFromStateData -> WTD_STATEACTION_CLOSE -> double close */
        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        r = pWVT((HWND)INVALID_HANDLE_VALUE, &action, &wd);
        CHECK(r == (LONG)TRUST_E_NOSIGNATURE || r == (LONG)TRUST_E_SUBJECT_FORM_UNKNOWN,
              "WVT unsigned file r=%#lx", (unsigned long)r);
        CHECK(wd.hWVTStateData != NULL, "WVT state data populated");
        HANDLE saved_state = wd.hWVTStateData;
        if (saved_state) CHECK(pProv(saved_state) != NULL, "WTHelperProvDataFromStateData live");

        wd.dwStateAction = WTD_STATEACTION_CLOSE;
        r = pWVT((HWND)INVALID_HANDLE_VALUE, &action, &wd);
        CHECK(r == 0 && wd.hWVTStateData == NULL, "WVT close r=%#lx h=%p", (unsigned long)r, wd.hWVTStateData);
        if (saved_state) CHECK(pProv(saved_state) == NULL, "WTHelperProvDataFromStateData after close");
        /* Double close is safe */
        r = pWVT((HWND)INVALID_HANDLE_VALUE, &action, &wd);
        CHECK(r == 0, "WVT double close r=%#lx", (unsigned long)r);

        /* CryptCATAdmin bad-pointer probing regressions */
        HCATADMIN hca = NULL;
        CHECK(!pAcq(&hca, (const GUID *)(uintptr_t)0xdeadbeefu, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "AcquireContext bad subsystem err=%lu", (unsigned long)GetLastError());
        CHECK(!pAcq2(&hca, NULL, (const WCHAR *)(uintptr_t)0xdeadbeefu, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "AcquireContext2 bad alg err=%lu", (unsigned long)GetLastError());
        CHECK(pAcq2(&hca, NULL, L"SHA256", NULL, 0) && hca != NULL, "AcquireContext2 SHA256");
        if (hca) {
            CHECK(pAdd(hca, (WCHAR *)(uintptr_t)0xdeadbeefu, NULL, 0) == NULL, "AddCatalog bad path");
            CHECK(pAdd(hca, tmpfile, (WCHAR *)(uintptr_t)0xdeadbeefu, 0) == NULL, "AddCatalog bad base");
            CATALOG_INFO ci;
            memset(&ci, 0, sizeof ci);
            ci.cbStruct = sizeof ci;
            CHECK(!pRes(hca, (WCHAR *)(uintptr_t)0xdeadbeefu, &ci, 0), "ResolveCatalogPath bad path");
            CHECK(!pIsCat(NULL, (WCHAR *)(uintptr_t)0xdeadbeefu), "IsCatalogFile bad path");

            DWORD hlen1 = 0, hlen2 = 0;
            BYTE hb1[64], hb2[64];
            CHECK(pHash1(hf, &hlen1, NULL, 0) && hlen1 == 20, "CalcHash1 size=%lu", (unsigned long)hlen1);
            CHECK(pHash1(hf, &hlen1, hb1, 0) && hlen1 == 20, "CalcHash1 fill=%lu", (unsigned long)hlen1);
            CHECK(pHash2(hca, hf, &hlen2, NULL, 0) && hlen2 == 32, "CalcHash2 size=%lu", (unsigned long)hlen2);
            CHECK(pHash2(hca, hf, &hlen2, hb2, 0) && hlen2 == 32, "CalcHash2 fill=%lu", (unsigned long)hlen2);
            CHECK(pRel(hca, 0), "ReleaseContext");
        }
        CloseHandle(hf);
        DeleteFileW(tmpfile);
    }
}

/* ================================================================== Pillar 2 */
static DWORD WINAPI hide_worker(void *ev)
{
    WaitForSingleObject((HANDLE)ev, 5000);
    return 0;
}

static void test_pillar2_debug_mitigation_peb(void)
{
    HANDLE self = GetCurrentProcess();

    /* ProcessDebugPort (7), ProcessDebugObjectHandle (30), ProcessDebugFlags (31) */
    ULONG_PTR port = 0x5555;
    ULONG rl = 0;
    NTSTATUS st = pNtQIP(self, 7, &port, sizeof port, &rl);
    CHECK(st == ST_SUCCESS && port == 0 && rl == sizeof port,
          "ProcessDebugPort st=%#lx port=%#zx rl=%lu", (unsigned long)st, (size_t)port, (unsigned long)rl);

    HANDLE dbg_obj = (HANDLE)(ULONG_PTR)0xdeadbeefu;
    rl = 0;
    st = pNtQIP(self, 30, &dbg_obj, sizeof dbg_obj, &rl);
#ifdef __i386__
    CHECK(st == ST_PORT_NOT_SET && rl == sizeof dbg_obj && dbg_obj == (HANDLE)(ULONG_PTR)0xdeadbeefu,
          "ProcessDebugObjectHandle(i386) st=%#lx obj=%p rl=%lu", (unsigned long)st, dbg_obj, (unsigned long)rl);
#else
    CHECK(st == ST_PORT_NOT_SET && rl == sizeof dbg_obj && dbg_obj == NULL,
          "ProcessDebugObjectHandle(x64) st=%#lx obj=%p rl=%lu", (unsigned long)st, dbg_obj, (unsigned long)rl);
#endif

    ULONG dflags = 0x99;
    rl = 0;
    st = pNtQIP(self, 31, &dflags, sizeof dflags, &rl);
    CHECK(st == ST_SUCCESS && dflags == 1 && rl == 4,
          "ProcessDebugFlags st=%#lx flags=%lu rl=%lu", (unsigned long)st, (unsigned long)dflags, (unsigned long)rl);

    /* Limited handle (PROCESS_QUERY_LIMITED_INFORMATION) denied on 7/30/31 and CheckRemoteDebuggerPresent */
    HANDLE h_lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    CHECK(h_lim != NULL, "OpenProcess limited");
    if (h_lim) {
        CHECK(pNtQIP(h_lim, 7, &port, sizeof port, NULL) == ST_ACCESS_DENIED, "cls=7 limited denied");
        CHECK(pNtQIP(h_lim, 30, &dbg_obj, sizeof dbg_obj, NULL) == ST_ACCESS_DENIED, "cls=30 limited denied");
        CHECK(pNtQIP(h_lim, 31, &dflags, sizeof dflags, NULL) == ST_ACCESS_DENIED, "cls=31 limited denied");
        BOOL rdbg = TRUE;
        SetLastError(0);
        CHECK(!CheckRemoteDebuggerPresent(h_lim, &rdbg) && GetLastError() == ERROR_ACCESS_DENIED,
              "CheckRemoteDebuggerPresent limited err=%lu", (unsigned long)GetLastError());
        CloseHandle(h_lim);
    }
    /* Regression: CheckRemoteDebuggerPresent bad pointer probe + SYNCHRONIZE-only handle */
    {
        BOOL rdbg = TRUE;
        CHECK(CheckRemoteDebuggerPresent(self, &rdbg) && !rdbg, "CheckRemoteDebuggerPresent self");
        SetLastError(0);
        CHECK(!CheckRemoteDebuggerPresent(self, (BOOL *)(uintptr_t)0xdeadbeefu) && GetLastError() == ERROR_NOACCESS,
              "CheckRemoteDebuggerPresent bad ptr err=%lu", (unsigned long)GetLastError());
        HANDLE h_sync = OpenProcess(SYNCHRONIZE, FALSE, GetCurrentProcessId());
        if (h_sync) {
            SetLastError(0);
            CHECK(!CheckRemoteDebuggerPresent(h_sync, &rdbg) && GetLastError() == ERROR_ACCESS_DENIED,
                  "CheckRemoteDebuggerPresent SYNCHRONIZE err=%lu", (unsigned long)GetLastError());
            PROCESS_MITIGATION_DEP_POLICY dep = { 0 };
            SetLastError(0);
            CHECK(!GetProcessMitigationPolicy(h_sync, ProcessDEPPolicy, &dep, sizeof dep) && GetLastError() == ERROR_ACCESS_DENIED,
                  "GetProcessMitigationPolicy(DEP, SYNCHRONIZE) err=%lu", (unsigned long)GetLastError());
            typedef BOOL (WINAPI *gpi_t)(HANDLE, int, void *, DWORD);
            gpi_t pGPI = (gpi_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetProcessInformation");
            if (pGPI) {
                BYTE inp = 0x55; DWORD prot = 0; ULONGLONG mach = 0;
                SetLastError(0);
                CHECK(!pGPI(h_sync, 3 /* ProcessInPrivateInfo */, &inp, sizeof inp) && GetLastError() == ERROR_ACCESS_DENIED,
                      "GetProcessInformation(cls=3, SYNCHRONIZE) err=%lu", (unsigned long)GetLastError());
                SetLastError(0);
                CHECK(!pGPI(h_sync, 7 /* ProcessProtectionLevelInfo */, &prot, sizeof prot) && GetLastError() == ERROR_ACCESS_DENIED,
                      "GetProcessInformation(cls=7, SYNCHRONIZE) err=%lu", (unsigned long)GetLastError());
                SetLastError(0);
                CHECK(!pGPI(h_sync, 9 /* ProcessMachineTypeInfo */, &mach, sizeof mach) && GetLastError() == ERROR_ACCESS_DENIED,
                      "GetProcessInformation(cls=9, SYNCHRONIZE) err=%lu", (unsigned long)GetLastError());
                CHECK(pGPI(self, 3, &inp, sizeof inp) && pGPI(self, 7, &prot, sizeof prot) && pGPI(self, 9, &mach, sizeof mach),
                      "GetProcessInformation(cls=3/7/9, self)");
            }
            CloseHandle(h_sync);
        }
    }

    /* ThreadHideFromDebugger (cls=17) */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE th = CreateThread(NULL, 0, hide_worker, ev, 0, NULL);
        CHECK(ev && th, "CreateThread for hide test");
        if (th) {
            BYTE hidden = 0x55;
            ULONG trl = 0;
            CHECK(pNtQIT(th, 17, &hidden, 1, &trl) == ST_SUCCESS && hidden == 0 && trl == 1,
                  "ThreadHide initial hidden=%u trl=%lu", hidden, (unsigned long)trl);
            BYTE dummy = 1;
            CHECK(pNtSIT(th, 17, &dummy, 1) == ST_INFO_LENGTH_MISMATCH, "ThreadHide len=1 rejected");
            CHECK(pNtSIT(th, 17, NULL, 0) == ST_SUCCESS, "ThreadHide set");
            CHECK(pNtQIT(th, 17, &hidden, 1, &trl) == ST_SUCCESS && hidden == 1 && trl == 1,
                  "ThreadHide after set hidden=%u", hidden);
            SetEvent(ev);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        if (ev) CloseHandle(ev);
    }

    /* ProcessMitigationPolicy (cls=52 + Get/SetProcessMitigationPolicy) */
    {
        ULONG mp[2] = { 17, 0 };
        CHECK(pNtQIP(self, 52, mp, 8, NULL) == ST_NOT_SUPPORTED, "NtQIP cls=52 pol=17 NOT_SUPPORTED");
        CHECK(pNtSIP(self, 52, mp, 8) == ST_NOT_SUPPORTED, "NtSIP cls=52 pol=17 NOT_SUPPORTED");

        /* Regression: SetProcessMitigationPolicy bad buf probe */
        SetLastError(0);
        CHECK(!SetProcessMitigationPolicy(ProcessImageLoadPolicy, (void *)(uintptr_t)0xdeadbeefu, 4) &&
              GetLastError() == ERROR_NOACCESS,
              "SetProcessMitigationPolicy bad ptr err=%lu", (unsigned long)GetLastError());

        PROCESS_MITIGATION_IMAGE_LOAD_POLICY ilp = { 0 };
        ilp.NoRemoteImages = 1;
        CHECK(SetProcessMitigationPolicy(ProcessImageLoadPolicy, &ilp, sizeof ilp), "SetProcessMitigationPolicy ImageLoad");
        ilp.Flags = 0;
        CHECK(GetProcessMitigationPolicy(self, ProcessImageLoadPolicy, &ilp, sizeof ilp) && ilp.NoRemoteImages == 1,
              "GetProcessMitigationPolicy ImageLoad flags=%#lx", (unsigned long)ilp.Flags);
        mp[0] = (ULONG)ProcessImageLoadPolicy; mp[1] = 0;
        CHECK(pNtQIP(self, 52, mp, 8, NULL) == ST_SUCCESS && (mp[1] & 1u) == 1u,
              "NtQIP cls=52 ImageLoad flags=%#lx", (unsigned long)mp[1]);
        ilp.Flags = 0;
        SetLastError(0);
        CHECK(!SetProcessMitigationPolicy(ProcessImageLoadPolicy, &ilp, sizeof ilp) && GetLastError() == ERROR_ACCESS_DENIED,
              "SetProcessMitigationPolicy clear denied err=%lu", (unsigned long)GetLastError());
    }

    /* Live PEB / TEB / LDR / KUSER_SHARED_DATA consistency */
    {
        struct PBI { LONG ExitStatus; void *PebBaseAddress; ULONG_PTR AffinityMask; LONG BasePriority; ULONG_PTR Pid, Ppid; } pbi;
        memset(&pbi, 0, sizeof pbi);
        CHECK(pNtQIP(self, 0, &pbi, sizeof pbi, NULL) == ST_SUCCESS && pbi.PebBaseAddress != NULL &&
              pbi.Pid == (ULONG_PTR)GetCurrentProcessId(),
              "PBI peb=%p pid=%zu", pbi.PebBaseAddress, (size_t)pbi.Pid);

        BYTE *teb = NULL;
        BYTE *peb_from_teb = NULL;
#ifdef __x86_64__
        __asm__("movq %%gs:0x30, %0" : "=r"(teb));
        __asm__("movq %%gs:0x60, %0" : "=r"(peb_from_teb));
#else
        __asm__("movl %%fs:0x18, %0" : "=r"(teb));
        __asm__("movl %%fs:0x30, %0" : "=r"(peb_from_teb));
#endif
        CHECK(teb != NULL && peb_from_teb == pbi.PebBaseAddress, "TEB.Peb == PBI.PebBaseAddress");
        if (teb) {
            ULONG_PTR teb_pid = *(const ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x40 : 0x20));
            ULONG_PTR teb_tid = *(const ULONG_PTR *)(teb + (sizeof(void *) == 8 ? 0x48 : 0x24));
            CHECK(teb_pid == (ULONG_PTR)GetCurrentProcessId() && teb_tid == (ULONG_PTR)GetCurrentThreadId(),
                  "TEB ClientId pid=%zu tid=%zu", (size_t)teb_pid, (size_t)teb_tid);
        }

        /* Live PEB.BeingDebugged raw-byte canary (Win11 zero-extends without booleanizing) */
        if (peb_from_teb) {
            volatile BYTE *bd = (volatile BYTE *)(peb_from_teb + 2);
            CHECK(*bd == 0 && IsDebuggerPresent() == 0, "initial BeingDebugged == 0");
            *bd = 0x2Au;
            BOOL got = IsDebuggerPresent();
            *bd = 0;
            CHECK(got == 0x2A, "live PEB.BeingDebugged canary got=%#x expected=0x2a", (unsigned)got);

            /* PEB->Ldr->InLoadOrderModuleList first entry == main EXE */
            BYTE *ldr = *(BYTE **)(peb_from_teb + (sizeof(void *) == 8 ? 0x18 : 0x0C));
            CHECK(ldr != NULL, "PEB.Ldr non-null");
            if (ldr) {
                BYTE *head = *(BYTE **)(ldr + (sizeof(void *) == 8 ? 0x10 : 0x0C));
                void *dll_base = *(void **)(head + (sizeof(void *) == 8 ? 0x30 : 0x18));
                CHECK(dll_base == GetModuleHandleW(NULL), "LDR first DllBase=%p self=%p",
                      dll_base, (void *)GetModuleHandleW(NULL));
            }
        }

        /* KUSER_SHARED_DATA @ 0x7FFE0000 */
        const BYTE *kuser = (const BYTE *)(uintptr_t)0x7FFE0000u;
        ULONG major = *(const volatile ULONG *)(kuser + 0x26C);
        ULONG minor = *(const volatile ULONG *)(kuser + 0x270);
        ULONG build = *(const volatile ULONG *)(kuser + 0x260);
        BYTE kd_en = *(const volatile BYTE *)(kuser + 0x2D4);
        CHECK(major == 10 && minor == 0 && build == 26100 && kd_en == 0,
              "KUSER ver=%lu.%lu.%lu kd=%u", (unsigned long)major, (unsigned long)minor, (unsigned long)build, kd_en);
    }
}

/* ================================================================== Pillar 3 */
static volatile LONG g_guard_hits;
static volatile LONG g_step_hits;
static volatile DWORD g_step_eflags;
static void *volatile g_guard_addr;

static LONG CALLBACK p3_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION &&
        ep->ExceptionRecord->NumberParameters >= 2 &&
        (void *)ep->ExceptionRecord->ExceptionInformation[1] == g_guard_addr) {
        InterlockedIncrement(&g_guard_hits);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == STATUS_SINGLE_STEP) {
        g_step_eflags = ep->ContextRecord->EFlags;
        InterlockedIncrement(&g_step_hits);
        ep->ContextRecord->EFlags &= ~0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static volatile DWORD g_dr_target_var;
static volatile int g_cont_landed;
static volatile ULONG_PTR g_cont_reg_val;
static volatile uint64_t g_cont_xmm_lo;

static void test_pillar3_exceptions_dr_continue_timing(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, p3_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    /* 1. PAGE_GUARD single-shot delivery + auto-clear */
    {
        volatile BYTE *gp = (volatile BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(gp != NULL, "VirtualAlloc guard page");
        if (gp) {
            *gp = 0x77;
            DWORD oldp = 0;
            g_guard_addr = (void *)gp;
            g_guard_hits = 0;
            CHECK(VirtualProtect((void *)gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "arm PAGE_GUARD");
            BYTE v1 = *gp;
            BYTE v2 = *gp;
            MEMORY_BASIC_INFORMATION mbi = { 0 };
            VirtualQuery((const void *)gp, &mbi, sizeof mbi);
            CHECK(v1 == 0x77 && v2 == 0x77 && g_guard_hits == 1 && (mbi.Protect & PAGE_GUARD) == 0,
                  "PAGE_GUARD v1=%#x v2=%#x hits=%ld prot=%#lx", v1, v2, (long)g_guard_hits, (unsigned long)mbi.Protect);
            VirtualFree((void *)gp, 0, MEM_RELEASE);
        }
    }

    /* 2. Trap Flag (TF = 0x100) single-step delivery + TF auto-clear */
    {
        g_step_hits = 0;
        g_step_eflags = 0xFFFFFFFFu;
#ifdef __x86_64__
        __asm__ volatile(
            "pushfq\n\t"
            "orq $0x100, (%%rsp)\n\t"
            "popfq\n\t"
            "nop\n\t"
            ::: "cc", "memory");
#else
        __asm__ volatile(
            "pushfl\n\t"
            "orl $0x100, (%%esp)\n\t"
            "popfl\n\t"
            "nop\n\t"
            ::: "cc", "memory");
#endif
        CHECK(g_step_hits == 1 && (g_step_eflags & 0x100u) == 0,
              "TF single-step hits=%ld eflags=%#lx", (long)g_step_hits, (unsigned long)g_step_eflags);
    }

    if (vh) RemoveVectoredExceptionHandler(vh);

    /* 3. DR0-DR7 via SetThreadContext/GetThreadContext + Regression for i386 CONTEXT_CONTROL|DEBUG_REGISTERS wipe */
    {
        CONTEXT cset;
        memset(&cset, 0, sizeof cset);
        cset.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        cset.Dr0 = (ULONG_PTR)&g_dr_target_var;
        cset.Dr7 = 0x00000001u; /* L0 local enable */
        CHECK(SetThreadContext(GetCurrentThread(), &cset), "SetThreadContext DR0");

        CONTEXT cget;
        memset(&cget, 0, sizeof cget);
        cget.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECK(GetThreadContext(GetCurrentThread(), &cget), "GetThreadContext DR0");
        CHECK(cget.Dr0 == (ULONG_PTR)&g_dr_target_var && (cget.Dr7 & 1u) == 1u,
              "DR0/DR7 roundtrip Dr0=%#zx Dr7=%#zx", (size_t)cget.Dr0, (size_t)cget.Dr7);

        /* Regression: SetThreadContext(self) with BOTH CONTEXT_CONTROL and CONTEXT_DEBUG_REGISTERS
         * must NOT wipe DR0..DR7 to zero (bug in i386 process_suspend.cpp:2527)! */
        CONTEXT full;
        memset(&full, 0, sizeof full);
        full.ContextFlags = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS;
        volatile int resumed = 0;
        RtlCaptureContext(&full);
        if (!resumed) {
            resumed = 1;
            full.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
            full.Dr0 = (ULONG_PTR)&g_dr_target_var;
            full.Dr1 = (ULONG_PTR)&g_data_sentinel;
            full.Dr7 = 0x00000005u; /* L0 | L1 */
            SetThreadContext(GetCurrentThread(), &full);
        }
        memset(&cget, 0, sizeof cget);
        cget.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECK(GetThreadContext(GetCurrentThread(), &cget), "GetThreadContext after full SetThreadContext");
        CHECK(cget.Dr0 == (ULONG_PTR)&g_dr_target_var && cget.Dr1 == (ULONG_PTR)&g_data_sentinel && (cget.Dr7 & 5u) == 5u,
              "DR0/DR1/DR7 preserved after CONTEXT_CONTROL|DEBUG_REGISTERS: Dr0=%#zx Dr1=%#zx Dr7=%#zx",
              (size_t)cget.Dr0, (size_t)cget.Dr1, (size_t)cget.Dr7);

#ifdef __i386__
        /* Direct regression for src/process_suspend.cpp:2528 via Wow64SetThreadContext(self)
         * which routes into tt_thread_context(self, set=true) with CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS! */
        {
            typedef BOOL (WINAPI *w64_stc_t)(HANDLE, const CONTEXT *);
            w64_stc_t pW64STC = (w64_stc_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "Wow64SetThreadContext");
            CHECK(pW64STC != NULL, "Wow64SetThreadContext lookup");
            if (pW64STC) {
                CONTEXT wfull;
                memset(&wfull, 0, sizeof wfull);
                wfull.ContextFlags = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS;
                volatile int wresumed = 0;
                RtlCaptureContext(&wfull);
                if (!wresumed) {
                    wresumed = 1;
                    wfull.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_DEBUG_REGISTERS;
                    wfull.Dr0 = (DWORD)(ULONG_PTR)&g_data_sentinel;
                    wfull.Dr1 = (DWORD)(ULONG_PTR)&g_dr_target_var;
                    wfull.Dr7 = 0x00000005u;
                    pW64STC(GetCurrentThread(), &wfull);
                }
                memset(&cget, 0, sizeof cget);
                cget.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                CHECK(GetThreadContext(GetCurrentThread(), &cget), "GetThreadContext after Wow64SetThreadContext");
                CHECK(cget.Dr0 == (DWORD)(ULONG_PTR)&g_data_sentinel &&
                      cget.Dr1 == (DWORD)(ULONG_PTR)&g_dr_target_var && (cget.Dr7 & 5u) == 5u,
                      "Wow64SetThreadContext(self) preserved DR0/DR1/DR7: Dr0=%#lx Dr1=%#lx Dr7=%#lx",
                      (unsigned long)cget.Dr0, (unsigned long)cget.Dr1, (unsigned long)cget.Dr7);
            }
        }
#endif

        /* Disarm DR0-DR7 cleanly */
        memset(&cset, 0, sizeof cset);
        cset.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECK(SetThreadContext(GetCurrentThread(), &cset), "SetThreadContext clear DR");
        memset(&cget, 0, sizeof cget);
        cget.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CHECK(GetThreadContext(GetCurrentThread(), &cget) && cget.Dr7 == 0,
              "DR7 cleared got=%#zx", (size_t)cget.Dr7);
    }

    /* 4. NtContinue full context restore (GP + XMM + EFlags) */
    {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_ALL;
        g_cont_landed = 0;
        g_cont_reg_val = 0;
        g_cont_xmm_lo = 0;
        RtlCaptureContext(&ctx);
        if (!g_cont_landed) {
            g_cont_landed = 1;
            uint64_t xmm_pat = 0x1122334455667788ULL;
#ifdef __x86_64__
            ctx.Rbx = 0xCAFEBABE12345678ULL;
            memcpy(&ctx.FltSave.XmmRegisters[0], &xmm_pat, sizeof xmm_pat);
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;
#else
            ctx.Ebx = 0x12345678u;
            /* ExtendedRegisters is FXSAVE: XMM0 is at offset 160 */
            memcpy(ctx.ExtendedRegisters + 160, &xmm_pat, sizeof xmm_pat);
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_EXTENDED_REGISTERS;
#endif
            pNtContinue(&ctx, FALSE);
            CHECK(0, "NtContinue must not return");
        } else {
            ULONG_PTR rbx_now = 0;
            uint64_t xmm0_now = 0;
#ifdef __x86_64__
            __asm__ volatile("movq %%rbx, %0\n\tmovq %%xmm0, %1" : "=r"(rbx_now), "=m"(xmm0_now));
            g_cont_reg_val = rbx_now;
            g_cont_xmm_lo = xmm0_now;
            CHECK(g_cont_reg_val == 0xCAFEBABE12345678ULL && g_cont_xmm_lo == 0x1122334455667788ULL,
                  "NtContinue x64 rbx=%#llx xmm0=%#llx",
                  (unsigned long long)g_cont_reg_val, (unsigned long long)g_cont_xmm_lo);
#else
            __asm__ volatile("movl %%ebx, %0\n\tmovq %%xmm0, %1" : "=r"(rbx_now), "=m"(xmm0_now));
            g_cont_reg_val = rbx_now;
            g_cont_xmm_lo = xmm0_now;
            CHECK(g_cont_reg_val == 0x12345678u && g_cont_xmm_lo == 0x1122334455667788ULL,
                  "NtContinue i386 ebx=%#lx xmm0=%#llx",
                  (unsigned long)g_cont_reg_val, (unsigned long long)g_cont_xmm_lo);
#endif
        }
    }

    /* 5. Monotonic QPC, RDTSC, KUSER_SHARED_DATA InterruptTime & TickCount */
    {
        LARGE_INTEGER freq = { 0 };
        CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart == 10000000LL,
              "QPF=%lld", (long long)freq.QuadPart);

        const volatile ULONG *k_it = (const volatile ULONG *)(uintptr_t)(0x7FFE0000u + 0x008u);
        const volatile ULONG *k_tc = (const volatile ULONG *)(uintptr_t)(0x7FFE0000u + 0x320u);
        uint64_t prev_qpc = 0, prev_tsc = 0, prev_it = 0, prev_tc = 0;
        int qpc_back = 0, tsc_back = 0, it_back = 0, tc_back = 0;
        for (int i = 0; i < 4000; i++) {
            LARGE_INTEGER q = { 0 };
            QueryPerformanceCounter(&q);
            uint32_t lo, hi;
            __asm__ volatile("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) : : "memory");
            uint64_t tsc = ((uint64_t)hi << 32) | lo;

            uint64_t it = 0, tc = 0;
            for (;;) {
                ULONG h1 = k_it[1], l = k_it[0], h2 = k_it[2];
                if (h1 == h2) { it = ((uint64_t)h1 << 32) | l; break; }
            }
            for (;;) {
                ULONG h1 = k_tc[1], l = k_tc[0], h2 = k_tc[2];
                if (h1 == h2) { tc = ((uint64_t)h1 << 32) | l; break; }
            }
            if (i > 0) {
                if ((uint64_t)q.QuadPart < prev_qpc) qpc_back++;
                if (tsc < prev_tsc) tsc_back++;
                if (it < prev_it) it_back++;
                if (tc < prev_tc) tc_back++;
            }
            prev_qpc = (uint64_t)q.QuadPart;
            prev_tsc = tsc;
            prev_it = it;
            prev_tc = tc;
        }
        CHECK(qpc_back == 0 && tsc_back == 0 && it_back == 0 && tc_back == 0 && prev_qpc > 0 && prev_it > 0,
              "monotonicity qpc_back=%d tsc_back=%d it_back=%d tc_back=%d",
              qpc_back, tsc_back, it_back, tc_back);

        /* QueryUnbiasedInterruptTime <= QueryInterruptTime */
        typedef void (WINAPI *qit_t)(ULONGLONG *);
        typedef BOOL (WINAPI *quit_t)(ULONGLONG *);
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        if (!kb) kb = GetModuleHandleW(L"kernel32.dll");
        qit_t pQit = (qit_t)GetProcAddress(kb, "QueryInterruptTime");
        quit_t pQuit = (quit_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "QueryUnbiasedInterruptTime");
        if (pQit && pQuit) {
            ULONGLONG it_now = 0, ub_now = 0;
            CHECK(pQuit(&ub_now), "QueryUnbiasedInterruptTime");
            pQit(&it_now);
            CHECK(ub_now <= it_now + 200000ULL, "unbiased=%llu vs intr=%llu",
                  (unsigned long long)ub_now, (unsigned long long)it_now);
        }
    }
}

int main(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW(ntdll.dll)");
    pNtQVM = (pNtQueryVirtualMemory_t)GetProcAddress(nt, "NtQueryVirtualMemory");
    pNtQSI = (pNtQuerySystemInformation_t)GetProcAddress(nt, "NtQuerySystemInformation");
    pNtQIP = (pNtQueryInformationProcess_t)GetProcAddress(nt, "NtQueryInformationProcess");
    pNtSIP = (pNtSetInformationProcess_t)GetProcAddress(nt, "NtSetInformationProcess");
    pNtQIT = (pNtQueryInformationThread_t)GetProcAddress(nt, "NtQueryInformationThread");
    pNtSIT = (pNtSetInformationThread_t)GetProcAddress(nt, "NtSetInformationThread");
    pNtContinue = (pNtContinue_t)GetProcAddress(nt, "NtContinue");
    CHECK(pNtQVM && pNtQSI && pNtQIP && pNtSIP && pNtQIT && pNtSIT && pNtContinue, "ntdll exports");

    test_pillar1_vm();
    test_pillar1_sysinfo();
    test_pillar1_wintrust();
    test_pillar2_debug_mitigation_peb();
    test_pillar3_exceptions_dr_continue_timing();

    if (!g_fails) printf("TEST_P3_DRM_INTEGRITY_1440 OK\n");
    return g_fails ? 1 : 0;
}
