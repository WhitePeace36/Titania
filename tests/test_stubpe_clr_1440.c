/* Wave 1440 regression & end-to-end contract test:
 *  1. On-disk PE32+ (system32/Sysnative) and PE32 (SysWOW64) synthetic builtin stubs
 *     (rundll32.exe, msiexec.exe, cmd.exe, services.exe, regsvr32.exe, ntoskrnl.exe,
 *     drivers\cng.sys, hal.dll, tzres.dll, cross-arch mscoree.dll/taskschd.dll):
 *     exact Win11 SizeOfStackReserve (0x100000 EXE/SYS, 0x40000 DLL), SizeOfStackCommit (0x1000),
 *     SizeOfHeapReserve (0x100000), SizeOfHeapCommit (0x1000), valid PE CheckSum, ImageNtHeader.
 *  2. Live rundll32.exe in-process contract (UE4PrereqSetup_x64.msi SfxCA / CLR path):
 *     GetModuleHandleW(NULL) exposes exact non-zero stack/heap reserve/commit in memory, and
 *     NtQueryInformationProcess(ProcessImageInformation) reports matching MaximumStackSize/CommittedStackSize.
 *  3. Legacy pre-fix zero-stack/heap stub recognition (stub_of) + negative non-stub rejection:
 *     copied rundll32.exe with zeroed stack/heap + recomputed checksum still dispatches to builtin
 *     rundll32; mutating stack reserve to a foreign non-zero value (0x234000) is NOT misidentified as stub.
 *  4. Sibling minimal_pe32_image() (\KnownDlls32\ntdll.dll on x64) + NtCreateSection(SEC_IMAGE) on
 *     rundll32.exe (both arches): non-zero stack/heap reserve/commit and valid PE CheckSum + SII.
 *  5. Sibling load_wow64_system32_datafile() (i386 WoW64 FS redirection disabled on unpopulated
 *     system32\xinput1_3.dll): PE32+ header exposes 0x40000 / 0x1000 / 0x100000 / 0x1000.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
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
    void  *TransferAddress;
    ULONG  ZeroBits;
    SIZE_T MaximumStackSize;
    SIZE_T CommittedStackSize;
    ULONG  SubSystemType;
    USHORT SubSystemMinorVersion;
    USHORT SubSystemMajorVersion;
    USHORT MajorOperatingSystemVersion;
    USHORT MinorOperatingSystemVersion;
    USHORT ImageCharacteristics;
    USHORT DllCharacteristics;
    USHORT Machine;
    BOOLEAN ImageContainsCode;
    BYTE   ImageFlags;
    ULONG  LoaderFlags;
    ULONG  ImageFileSize;
    ULONG  CheckSum;
} SECTION_IMAGE_INFORMATION_;
typedef char sii_size_check_[(sizeof(SECTION_IMAGE_INFORMATION_) == (sizeof(void *) == 8 ? 64 : 48)) ? 1 : -1];

typedef DWORD (WINAPI *MapFileAndCheckSumW_t)(const WCHAR *, DWORD *, DWORD *);
typedef IMAGE_NT_HEADERS * (WINAPI *ImageNtHeader_t)(void *);
typedef NTSTATUS_ (NTAPI *NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (NTAPI *NtOpenSection_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *);
typedef NTSTATUS_ (NTAPI *NtCreateSection_t)(PHANDLE, ACCESS_MASK, OBJECT_ATTRIBUTES_ *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS_ (NTAPI *NtQuerySection_t)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef BOOL (WINAPI *Wow64DisableWow64FsRedirection_t)(PVOID *);
typedef BOOL (WINAPI *Wow64RevertWow64FsRedirection_t)(PVOID);

static MapFileAndCheckSumW_t pMapFileAndCheckSumW;
static ImageNtHeader_t pImageNtHeader;
static NtQueryInformationProcess_t pNtQueryInformationProcess;
static NtOpenSection_t pNtOpenSection;
static NtCreateSection_t pNtCreateSection;
static NtQuerySection_t pNtQuerySection;

static uint32_t pe_checksum_calc(const uint8_t *buf, size_t len, size_t cks_off)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        if (i == cks_off || i == cks_off + 2) continue;
        uint16_t w = (uint16_t)buf[i] | ((uint16_t)buf[i + 1] << 8);
        sum += w;
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if (len & 1) {
        sum += buf[len - 1];
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return (sum & 0xFFFFu) + (uint32_t)len;
}

static BOOL write_all(const WCHAR *path, const void *buf, DWORD sz)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, sz, &wr, NULL) && wr == sz;
    CloseHandle(h);
    return ok;
}

/* Exported rundll32 entry point: inspects GetModuleHandleW(NULL) PE headers & ProcessImageInformation */
typedef struct {
    DWORD magic;
    WORD  opt_magic;
    WORD  pad;
    DWORD entry_rva;
    DWORD nrva;
    ULONGLONG stack_res;
    ULONGLONG stack_com;
    ULONGLONG heap_res;
    ULONGLONG heap_com;
    NTSTATUS_ qip_status;
    ULONGLONG sii_stack_res;
    ULONGLONG sii_stack_com;
} HOST_PE_REPORT;

__declspec(dllexport) void WINAPI CheckHostPeW(HWND hwnd, HINSTANCE hinst, LPCWSTR cmdline, int show)
{
    (void)hwnd; (void)hinst; (void)show;
    HOST_PE_REPORT r;
    memset(&r, 0, sizeof r);
    r.magic = 0x53545542u; /* 'STUB' */

    HMODULE hExe = GetModuleHandleW(NULL);
    if (hExe) {
        const BYTE *base = (const BYTE *)hExe;
        if (base[0] == 'M' && base[1] == 'Z') {
            DWORD lfa = 0;
            memcpy(&lfa, base + 0x3C, 4);
            if (lfa >= 0x40 && lfa < 0x1000 && memcmp(base + lfa, "PE\0\0", 4) == 0) {
                const BYTE *oh = base + lfa + 24;
                memcpy(&r.opt_magic, oh, 2);
                memcpy(&r.entry_rva, oh + 16, 4);
                if (r.opt_magic == 0x20Bu) {
                    memcpy(&r.stack_res, oh + 72, 8);
                    memcpy(&r.stack_com, oh + 80, 8);
                    memcpy(&r.heap_res,  oh + 88, 8);
                    memcpy(&r.heap_com,  oh + 96, 8);
                    memcpy(&r.nrva,      oh + 108, 4);
                } else if (r.opt_magic == 0x10Bu) {
                    DWORD sr = 0, sc = 0, hr = 0, hc = 0;
                    memcpy(&sr, oh + 72, 4);
                    memcpy(&sc, oh + 76, 4);
                    memcpy(&hr, oh + 80, 4);
                    memcpy(&hc, oh + 84, 4);
                    memcpy(&r.nrva, oh + 92, 4);
                    r.stack_res = sr; r.stack_com = sc; r.heap_res = hr; r.heap_com = hc;
                }
            }
        }
    }

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtQueryInformationProcess_t qip = nt ? (NtQueryInformationProcess_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess") : NULL;
    if (qip) {
        SECTION_IMAGE_INFORMATION_ sii;
        memset(&sii, 0, sizeof sii);
        ULONG ret = 0;
        r.qip_status = qip(GetCurrentProcess(), 37 /* ProcessImageInformation */, &sii, sizeof sii, &ret);
        r.sii_stack_res = (ULONGLONG)sii.MaximumStackSize;
        r.sii_stack_com = (ULONGLONG)sii.CommittedStackSize;
    } else {
        r.qip_status = -1;
    }

    if (cmdline && cmdline[0]) {
        while (*cmdline == L' ' || *cmdline == L'\t') cmdline++;
        WCHAR out[MAX_PATH];
        size_t i = 0;
        if (*cmdline == L'"') {
            cmdline++;
            while (*cmdline && *cmdline != L'"' && i + 1 < MAX_PATH) out[i++] = *cmdline++;
        } else {
            while (*cmdline && *cmdline != L' ' && *cmdline != L'\t' && i + 1 < MAX_PATH) out[i++] = *cmdline++;
        }
        out[i] = 0;
        if (out[0]) write_all(out, &r, (DWORD)sizeof r);
    }
}

static BOOL make_dll_from_self(const WCHAR *out_path)
{
    WCHAR self[MAX_PATH];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return FALSE;
    HANDLE hIn = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hIn == INVALID_HANDLE_VALUE) return FALSE;
    DWORD sz = GetFileSize(hIn, NULL);
    if (sz == INVALID_FILE_SIZE || sz < 4096 || sz > (16u << 20)) { CloseHandle(hIn); return FALSE; }
    BYTE *buf = (BYTE *)malloc(sz);
    if (!buf) { CloseHandle(hIn); return FALSE; }
    DWORD got = 0;
    BOOL ok = ReadFile(hIn, buf, sz, &got, NULL) && got == sz;
    CloseHandle(hIn);
    if (!ok) { free(buf); return FALSE; }
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(buf + dos->e_lfanew);
    nt->FileHeader.Characteristics |= IMAGE_FILE_DLL;
    nt->OptionalHeader.AddressOfEntryPoint = 0;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress = 0;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size = 0;
#ifndef _WIN64
    {
        DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        IMAGE_SECTION_HEADER *secs = IMAGE_FIRST_SECTION(nt);
        WORD nsec = nt->FileHeader.NumberOfSections;
        DWORD exp_off = 0;
        for (WORD s = 0; s < nsec; s++) {
            if (exp_rva >= secs[s].VirtualAddress && exp_rva < secs[s].VirtualAddress + secs[s].SizeOfRawData) {
                exp_off = secs[s].PointerToRawData + (exp_rva - secs[s].VirtualAddress);
                break;
            }
        }
        if (exp_off && exp_off + sizeof(IMAGE_EXPORT_DIRECTORY) <= sz) {
            IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(buf + exp_off);
            DWORD names_off = 0;
            for (WORD s = 0; s < nsec; s++) {
                if (ed->AddressOfNames >= secs[s].VirtualAddress && ed->AddressOfNames < secs[s].VirtualAddress + secs[s].SizeOfRawData) {
                    names_off = secs[s].PointerToRawData + (ed->AddressOfNames - secs[s].VirtualAddress);
                    break;
                }
            }
            if (names_off) {
                for (DWORD i = 0; i < ed->NumberOfNames; i++) {
                    DWORD nrva = 0;
                    memcpy(&nrva, buf + names_off + i * 4, 4);
                    for (WORD s = 0; s < nsec; s++) {
                        if (nrva >= secs[s].VirtualAddress && nrva < secs[s].VirtualAddress + secs[s].SizeOfRawData) {
                            char *nm = (char *)(buf + secs[s].PointerToRawData + (nrva - secs[s].VirtualAddress));
                            char *at = strchr(nm, '@');
                            if (at) *at = '\0';
                            break;
                        }
                    }
                }
            }
        }
    }
#endif
    ok = write_all(out_path, buf, sz);
    free(buf);
    return ok;
}

static DWORD run_child(const WCHAR *cmdline)
{
    WCHAR buf[1024];
    lstrcpynW(buf, cmdline, 1024);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessW(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return 0xDEADBEEFu;
    DWORD w = WaitForSingleObject(pi.hProcess, 10000);
    DWORD ec = 0xDEADBEEFu;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static void check_disk_stub(const WCHAR *path, int expect_pe64, ULONGLONG want_sres)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(%ls) failed err=%lu", path, (unsigned long)GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    DWORD fsize = GetFileSize(hf, NULL);
    CHECK(fsize != INVALID_FILE_SIZE && fsize >= 0x400, "%ls size=%lu", path, (unsigned long)fsize);
    BYTE *buf = (BYTE *)malloc(fsize);
    DWORD rd = 0;
    BOOL ok = buf && ReadFile(hf, buf, fsize, &rd, NULL) && rd == fsize;
    CloseHandle(hf);
    CHECK(ok, "ReadFile(%ls) failed", path);
    if (!ok) { free(buf); return; }

    CHECK(buf[0] == 'M' && buf[1] == 'Z', "%ls missing MZ", path);
    DWORD lfa = 0;
    memcpy(&lfa, buf + 0x3C, 4);
    CHECK(lfa >= 0x40 && lfa + 0x118 <= fsize && memcmp(buf + lfa, "PE\0\0", 4) == 0,
          "%ls bad PE header lfa=%#lx", path, (unsigned long)lfa);
    if (pImageNtHeader) {
        CHECK(pImageNtHeader(buf) == (void *)(buf + lfa), "%ls ImageNtHeader mismatch", path);
    }

    const BYTE *oh = buf + lfa + 24;
    WORD magic = 0;
    memcpy(&magic, oh, 2);
    CHECK(magic == (expect_pe64 ? 0x20Bu : 0x10Bu), "%ls magic=%#x want %#x", path, magic, expect_pe64 ? 0x20B : 0x10B);

    ULONGLONG sres = 0, scom = 0, hres = 0, hcom = 0;
    DWORD nrva = 0, csum = 0;
    memcpy(&csum, oh + 64, 4);
    if (expect_pe64) {
        memcpy(&sres, oh + 72, 8);
        memcpy(&scom, oh + 80, 8);
        memcpy(&hres, oh + 88, 8);
        memcpy(&hcom, oh + 96, 8);
        memcpy(&nrva, oh + 108, 4);
    } else {
        DWORD sr = 0, sc = 0, hr = 0, hc = 0;
        memcpy(&sr, oh + 72, 4);
        memcpy(&sc, oh + 76, 4);
        memcpy(&hr, oh + 80, 4);
        memcpy(&hc, oh + 84, 4);
        memcpy(&nrva, oh + 92, 4);
        sres = sr; scom = sc; hres = hr; hcom = hc;
    }

    CHECK(sres == want_sres, "%ls SizeOfStackReserve=%#llx want %#llx", path, (unsigned long long)sres, (unsigned long long)want_sres);
    CHECK(scom == 0x1000ull, "%ls SizeOfStackCommit=%#llx want 0x1000", path, (unsigned long long)scom);
    CHECK(hres == 0x100000ull, "%ls SizeOfHeapReserve=%#llx want 0x100000", path, (unsigned long long)hres);
    CHECK(hcom == 0x1000ull, "%ls SizeOfHeapCommit=%#llx want 0x1000", path, (unsigned long long)hcom);
    CHECK(nrva == 16u, "%ls NumberOfRvaAndSizes=%lu want 16", path, (unsigned long)nrva);
    CHECK(csum != 0 && csum == pe_checksum_calc(buf, fsize, lfa + 24 + 64),
          "%ls CheckSum=%#lx mismatch", path, (unsigned long)csum);

    if (pMapFileAndCheckSumW) {
        DWORD hsum = 0, calc = 0;
        CHECK(pMapFileAndCheckSumW(path, &hsum, &calc) == 0 && hsum == csum && calc == csum,
              "%ls MapFileAndCheckSumW hdr=%#lx calc=%#lx", path, (unsigned long)hsum, (unsigned long)calc);
    }
    free(buf);
}

static void test_on_disk_stubs(void)
{
    /* 64-bit System32 stubs (reached via Sysnative on i386) */
#ifdef _WIN64
    const WCHAR *sys64 = L"C:\\Windows\\System32";
#else
    const WCHAR *sys64 = L"C:\\Windows\\Sysnative";
#endif
    static const struct { const WCHAR *rel; ULONGLONG sres; } s64_cases[] = {
        { L"rundll32.exe",     0x100000ull },
        { L"msiexec.exe",      0x100000ull },
        { L"cmd.exe",          0x100000ull },
        { L"services.exe",     0x100000ull },
        { L"regsvr32.exe",     0x100000ull },
        { L"ntoskrnl.exe",     0x100000ull },
        { L"drivers\\cng.sys", 0x100000ull },
        { L"hal.dll",          0x40000ull  },
        { L"tzres.dll",        0x40000ull  },
#ifndef _WIN64
        { L"mscoree.dll",      0x40000ull  },
        { L"taskschd.dll",     0x40000ull  },
#endif
    };
    for (size_t i = 0; i < sizeof s64_cases / sizeof s64_cases[0]; i++) {
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"%ls\\%ls", sys64, s64_cases[i].rel);
        check_disk_stub(p, 1, s64_cases[i].sres);
    }

    /* 32-bit SysWOW64 stubs (PE32 on both arches) */
    static const struct { const WCHAR *rel; ULONGLONG sres; } s32_cases[] = {
        { L"rundll32.exe", 0x100000ull },
        { L"msiexec.exe",  0x100000ull },
        { L"cmd.exe",      0x100000ull },
        { L"tzres.dll",    0x40000ull  },
#ifdef _WIN64
        { L"mscoree.dll",  0x40000ull  },
        { L"taskschd.dll", 0x40000ull  },
#endif
    };
    for (size_t i = 0; i < sizeof s32_cases / sizeof s32_cases[0]; i++) {
        WCHAR p[MAX_PATH];
        swprintf(p, MAX_PATH, L"C:\\Windows\\SysWOW64\\%ls", s32_cases[i].rel);
        check_disk_stub(p, 0, s32_cases[i].sres);
    }
}

static void test_live_rundll32_and_legacy_stub(void)
{
    WCHAR tmp[MAX_PATH], dll_path[MAX_PATH], rep_path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();
    swprintf(dll_path, MAX_PATH, L"%lsstubpe1440_%lu.dll", tmp, (unsigned long)pid);
    swprintf(rep_path, MAX_PATH, L"%lsstubpe1440_%lu.bin", tmp, (unsigned long)pid);
    DeleteFileW(dll_path);
    DeleteFileW(rep_path);

    CHECK(make_dll_from_self(dll_path), "make_dll_from_self");

    /* 1. Live rundll32.exe (exact SfxCA / CLR GetModuleHandleW(NULL) contract) */
    WCHAR cmd[1024];
    swprintf(cmd, 1024, L"\"C:\\Windows\\System32\\rundll32.exe\" \"%ls\",CheckHostPe \"%ls\"", dll_path, rep_path);
    DWORD ec = run_child(cmd);
    CHECK(ec == 0, "live rundll32.exe exit=%#lx want 0", (unsigned long)ec);

    HANDLE hf = CreateFileW(rep_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "live rundll32 report missing err=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        HOST_PE_REPORT r;
        DWORD rd = 0;
        memset(&r, 0, sizeof r);
        BOOL ok = ReadFile(hf, &r, sizeof r, &rd, NULL) && rd == sizeof r;
        CloseHandle(hf);
        CHECK(ok && r.magic == 0x53545542u, "live rundll32 report corrupt rd=%lu", (unsigned long)rd);
#ifdef _WIN64
        CHECK(r.opt_magic == 0x20Bu, "live rundll32 opt_magic=%#x want 0x20B", r.opt_magic);
#else
        CHECK(r.opt_magic == 0x10Bu, "live rundll32 opt_magic=%#x want 0x10B", r.opt_magic);
#endif
        CHECK(r.entry_rva == 0x1000u, "live rundll32 entry_rva=%#lx want 0x1000", (unsigned long)r.entry_rva);
        CHECK(r.nrva == 16u, "live rundll32 NumberOfRvaAndSizes=%lu want 16", (unsigned long)r.nrva);
        CHECK(r.stack_res == 0x100000ull, "live rundll32 SizeOfStackReserve=%#llx want 0x100000", (unsigned long long)r.stack_res);
        CHECK(r.stack_com == 0x1000ull, "live rundll32 SizeOfStackCommit=%#llx want 0x1000", (unsigned long long)r.stack_com);
        CHECK(r.heap_res  == 0x100000ull, "live rundll32 SizeOfHeapReserve=%#llx want 0x100000", (unsigned long long)r.heap_res);
        CHECK(r.heap_com  == 0x1000ull, "live rundll32 SizeOfHeapCommit=%#llx want 0x1000", (unsigned long long)r.heap_com);
        CHECK(r.qip_status == 0, "live rundll32 ProcessImageInformation st=%#lx", (unsigned long)r.qip_status);
        CHECK(r.sii_stack_res == 0x100000ull && r.sii_stack_com == 0x1000ull,
              "live rundll32 SII stack=%#llx/%#llx want 0x100000/0x1000",
              (unsigned long long)r.sii_stack_res, (unsigned long long)r.sii_stack_com);
    }

    /* 2. Legacy pre-fix zero-stack/heap stub recognition (stub_of) via copied rundll32.exe + negative non-stub check */
    HANDLE hr = CreateFileW(L"C:\\Windows\\System32\\rundll32.exe", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hr != INVALID_HANDLE_VALUE, "open rundll32.exe for legacy copy");
    if (hr != INVALID_HANDLE_VALUE) {
        DWORD sz = GetFileSize(hr, NULL);
        BYTE *buf = (sz != INVALID_FILE_SIZE && sz >= 0x600) ? (BYTE *)malloc(sz) : NULL;
        DWORD rd = 0;
        BOOL ok = buf && ReadFile(hr, buf, sz, &rd, NULL) && rd == sz;
        CloseHandle(hr);
        CHECK(ok, "read rundll32.exe");
        if (ok) {
            DWORD lfa = 0;
            memcpy(&lfa, buf + 0x3C, 4);
            WORD magic = 0;
            memcpy(&magic, buf + lfa + 24, 2);
            size_t sh_len = (magic == 0x20Bu) ? 32u : 16u;
            memset(buf + lfa + 24 + 72, 0, sh_len);
            uint32_t cks = pe_checksum_calc(buf, sz, lfa + 24 + 64);
            memcpy(buf + lfa + 24 + 64, &cks, 4);

            WCHAR leg_exe[MAX_PATH], leg_rep[MAX_PATH], bad_exe[MAX_PATH], bad_rep[MAX_PATH];
            swprintf(leg_exe, MAX_PATH, L"%lslegacy_r32_%lu.exe", tmp, (unsigned long)pid);
            swprintf(leg_rep, MAX_PATH, L"%lslegacy_r32_%lu.bin", tmp, (unsigned long)pid);
            swprintf(bad_exe, MAX_PATH, L"%lsforeign_r32_%lu.exe", tmp, (unsigned long)pid);
            swprintf(bad_rep, MAX_PATH, L"%lsforeign_r32_%lu.bin", tmp, (unsigned long)pid);
            DeleteFileW(leg_exe); DeleteFileW(leg_rep); DeleteFileW(bad_exe); DeleteFileW(bad_rep);

            CHECK(write_all(leg_exe, buf, sz), "write legacy zero-stack stub");
            swprintf(cmd, 1024, L"\"%ls\" \"%ls\",CheckHostPe \"%ls\"", leg_exe, dll_path, leg_rep);
            ec = run_child(cmd);
            CHECK(ec == 0, "legacy zero-stack rundll32 copy exit=%#lx", (unsigned long)ec);
            HANDLE hl = CreateFileW(leg_rep, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hl != INVALID_HANDLE_VALUE, "stub_of failed to recognize legacy zero-stack rundll32 stub");
            if (hl != INVALID_HANDLE_VALUE) {
                HOST_PE_REPORT r;
                memset(&r, 0, sizeof r);
                CHECK(ReadFile(hl, &r, sizeof r, &rd, NULL) && rd == sizeof r && r.magic == 0x53545542u && r.stack_res == 0,
                      "legacy stub report unexpected (rd=%lu stack_res=%#llx)", (unsigned long)rd, (unsigned long long)r.stack_res);
                CloseHandle(hl);
            }

            /* Negative test: foreign non-zero stack reserve (0x234000) must NOT match stub_of -> runs .text xor eax,eax; ret */
            if (magic == 0x20Bu) {
                ULONGLONG v = 0x234000ull;
                memcpy(buf + lfa + 24 + 72, &v, 8);
            } else {
                DWORD v = 0x234000u;
                memcpy(buf + lfa + 24 + 72, &v, 4);
            }
            cks = pe_checksum_calc(buf, sz, lfa + 24 + 64);
            memcpy(buf + lfa + 24 + 64, &cks, 4);
            CHECK(write_all(bad_exe, buf, sz), "write foreign-stack non-stub");
            swprintf(cmd, 1024, L"\"%ls\" \"%ls\",CheckHostPe \"%ls\"", bad_exe, dll_path, bad_rep);
            ec = run_child(cmd);
            CHECK(ec == 0, "foreign-stack exe exit=%#lx want 0", (unsigned long)ec);
            CHECK(GetFileAttributesW(bad_rep) == INVALID_FILE_ATTRIBUTES,
                  "stub_of falsely matched non-stub binary with foreign SizeOfStackReserve=0x234000");

            DeleteFileW(leg_exe); DeleteFileW(leg_rep); DeleteFileW(bad_exe); DeleteFileW(bad_rep);
        }
        free(buf);
    }

    /* 3. General builtin EXE dispatch sanity: cmd.exe /c exit 0 */
    ec = run_child(L"C:\\Windows\\System32\\cmd.exe /c exit 0");
    CHECK(ec == 0, "cmd.exe /c exit 0 failed ec=%#lx", (unsigned long)ec);

    DeleteFileW(dll_path);
    DeleteFileW(rep_path);
}

static void test_sections_and_siblings(void)
{
    /* 1. NtCreateSection(SEC_IMAGE) + NtQuerySection(SectionImageInformation) on on-disk rundll32.exe */
    if (pNtCreateSection && pNtQuerySection) {
        HANDLE hf = CreateFileW(L"C:\\Windows\\System32\\rundll32.exe", GENERIC_READ | GENERIC_EXECUTE,
                                FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open rundll32.exe for SEC_IMAGE err=%lu", (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            HANDLE hSec = NULL;
            NTSTATUS_ st = pNtCreateSection(&hSec, SECTION_MAP_READ | SECTION_QUERY, NULL, NULL,
                                            PAGE_READONLY, 0x01000000 /* SEC_IMAGE */, hf);
            CloseHandle(hf);
            CHECK(st == 0 && hSec != NULL, "NtCreateSection(SEC_IMAGE, rundll32.exe) st=%#lx", (unsigned long)st);
            if (st == 0 && hSec) {
                SECTION_IMAGE_INFORMATION_ sii;
                SIZE_T ret = 0;
                memset(&sii, 0, sizeof sii);
                st = pNtQuerySection(hSec, 1 /* SectionImageInformation */, &sii, sizeof sii, &ret);
                CHECK(st == 0, "NtQuerySection(rundll32.exe) st=%#lx", (unsigned long)st);
                CHECK(sii.MaximumStackSize == 0x100000u && sii.CommittedStackSize == 0x1000u,
                      "SEC_IMAGE rundll32 SII stack=%#zx/%#zx want 0x100000/0x1000",
                      (size_t)sii.MaximumStackSize, (size_t)sii.CommittedStackSize);
                CloseHandle(hSec);
            }
        }
    }

    /* 2. Sibling minimal_pe32_image(): \KnownDlls32\ntdll.dll on x64 */
#ifdef _WIN64
    if (pNtOpenSection && pNtQuerySection) {
        WCHAR kname[] = L"\\KnownDlls32\\ntdll.dll";
        UNICODE_STRING_ us = { (USHORT)(wcslen(kname) * 2), (USHORT)((wcslen(kname) + 1) * 2), kname };
        OBJECT_ATTRIBUTES_ oa = { sizeof oa, NULL, &us, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        HANDLE hSec = NULL;
        NTSTATUS_ st = pNtOpenSection(&hSec, SECTION_MAP_READ | SECTION_QUERY, &oa);
        CHECK(st == 0 && hSec != NULL, "NtOpenSection(\\KnownDlls32\\ntdll.dll) st=%#lx", (unsigned long)st);
        if (st == 0 && hSec) {
            SECTION_IMAGE_INFORMATION_ sii;
            SIZE_T ret = 0;
            memset(&sii, 0, sizeof sii);
            st = pNtQuerySection(hSec, 1 /* SectionImageInformation */, &sii, sizeof sii, &ret);
            CHECK(st == 0, "NtQuerySection(\\KnownDlls32\\ntdll.dll) st=%#lx", (unsigned long)st);
            CHECK(sii.MaximumStackSize >= 0x40000u && sii.CommittedStackSize >= 0x1000u,
                  "KnownDlls32 SII stack=%#zx/%#zx", (size_t)sii.MaximumStackSize, (size_t)sii.CommittedStackSize);

            const BYTE *p = (const BYTE *)MapViewOfFile(hSec, FILE_MAP_READ, 0, 0, 0);
            CHECK(p != NULL, "MapViewOfFile(\\KnownDlls32\\ntdll.dll)");
            if (p) {
                CHECK(p[0] == 'M' && p[1] == 'Z', "KnownDlls32 MZ");
                DWORD lfa = 0;
                memcpy(&lfa, p + 0x3C, 4);
                CHECK(lfa >= 0x40 && lfa < 0x400 && memcmp(p + lfa, "PE\0\0", 4) == 0, "KnownDlls32 PE hdr");
                const BYTE *oh = p + lfa + 24;
                WORD magic = 0;
                DWORD img_sz = 0, csum = 0, sres = 0, scom = 0, hres = 0, hcom = 0;
                memcpy(&magic, oh, 2);
                memcpy(&img_sz, oh + 56, 4);
                memcpy(&csum, oh + 64, 4);
                memcpy(&sres, oh + 72, 4);
                memcpy(&scom, oh + 76, 4);
                memcpy(&hres, oh + 80, 4);
                memcpy(&hcom, oh + 84, 4);
                CHECK(magic == 0x010Bu, "KnownDlls32 magic=%#x want 0x10B", magic);
                if (img_sz == 0x1000u) {
                    /* Synthesized by minimal_pe32_image() */
                    CHECK(sres == 0x100000u && scom == 0x1000u && hres == 0x100000u && hcom == 0x1000u,
                          "minimal_pe32_image stack/heap=%#lx/%#lx/%#lx/%#lx want 0x100000/0x1000/0x100000/0x1000",
                          (unsigned long)sres, (unsigned long)scom, (unsigned long)hres, (unsigned long)hcom);
                    CHECK(sii.MaximumStackSize == 0x100000u && sii.CommittedStackSize == 0x1000u,
                          "minimal_pe32_image SII stack=%#zx/%#zx", (size_t)sii.MaximumStackSize, (size_t)sii.CommittedStackSize);
                    CHECK(csum == pe_checksum_calc(p, 0x1000u, lfa + 24 + 64), "minimal_pe32_image CheckSum mismatch");
                } else {
                    CHECK(sres >= 0x40000u && scom >= 0x1000u && hres >= 0x100000u && hcom >= 0x1000u,
                          "KnownDlls32 on-disk stack/heap=%#lx/%#lx/%#lx/%#lx",
                          (unsigned long)sres, (unsigned long)scom, (unsigned long)hres, (unsigned long)hcom);
                }
                UnmapViewOfFile(p);
            }
            CloseHandle(hSec);
        }
    }
#else
    /* 3. Sibling load_wow64_system32_datafile() on i386: unpopulated system32\xinput1_3.dll */
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    Wow64DisableWow64FsRedirection_t pDis = k32 ? (Wow64DisableWow64FsRedirection_t)(void *)GetProcAddress(k32, "Wow64DisableWow64FsRedirection") : NULL;
    Wow64RevertWow64FsRedirection_t  pRev = k32 ? (Wow64RevertWow64FsRedirection_t)(void *)GetProcAddress(k32, "Wow64RevertWow64FsRedirection") : NULL;
    if (pDis && pRev) {
        PVOID old_val = NULL;
        if (pDis(&old_val)) {
            HMODULE h = LoadLibraryExW(L"C:\\windows\\system32\\xinput1_3.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
            pRev(old_val);
            CHECK(h != NULL, "LoadLibraryExW(system32\\xinput1_3.dll, DATAFILE) failed err=%lu", (unsigned long)GetLastError());
            if (h) {
                const BYTE *base = (const BYTE *)((uintptr_t)h & ~(uintptr_t)3u);
                CHECK(base[0] == 'M' && base[1] == 'Z', "wow64 datafile MZ");
                DWORD lfa = 0;
                memcpy(&lfa, base + 0x3C, 4);
                CHECK(lfa >= 0x40 && lfa < 0x1000 && memcmp(base + lfa, "PE\0\0", 4) == 0, "wow64 datafile PE");
                const BYTE *oh = base + lfa + 24;
                WORD magic = 0;
                ULONGLONG sres = 0, scom = 0, hres = 0, hcom = 0;
                memcpy(&magic, oh, 2);
                memcpy(&sres, oh + 72, 8);
                memcpy(&scom, oh + 80, 8);
                memcpy(&hres, oh + 88, 8);
                memcpy(&hcom, oh + 96, 8);
                CHECK(magic == 0x20Bu, "wow64 datafile magic=%#x want 0x20B", magic);
                CHECK(sres == 0x40000ull && scom == 0x1000ull && hres == 0x100000ull && hcom == 0x1000ull,
                      "wow64 datafile stack/heap=%#llx/%#llx/%#llx/%#llx want 0x40000/0x1000/0x100000/0x1000",
                      (unsigned long long)sres, (unsigned long long)scom,
                      (unsigned long long)hres, (unsigned long long)hcom);
                FreeLibrary(h);
            }
        }
    }
#endif
}

int main(void)
{
    HMODULE img = LoadLibraryA("imagehlp.dll");
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    HMODULE nt  = GetModuleHandleW(L"ntdll.dll");
    if (img) pMapFileAndCheckSumW = (MapFileAndCheckSumW_t)(void *)GetProcAddress(img, "MapFileAndCheckSumW");
    if (dbg) pImageNtHeader = (ImageNtHeader_t)(void *)GetProcAddress(dbg, "ImageNtHeader");
    if (nt) {
        pNtQueryInformationProcess = (NtQueryInformationProcess_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
        pNtOpenSection = (NtOpenSection_t)(void *)GetProcAddress(nt, "NtOpenSection");
        pNtCreateSection = (NtCreateSection_t)(void *)GetProcAddress(nt, "NtCreateSection");
        pNtQuerySection = (NtQuerySection_t)(void *)GetProcAddress(nt, "NtQuerySection");
    }
    CHECK(pMapFileAndCheckSumW && pImageNtHeader && pNtQueryInformationProcess &&
          pNtOpenSection && pNtCreateSection && pNtQuerySection, "missing required PE/NT exports");

    test_on_disk_stubs();
    test_live_rundll32_and_legacy_stub();
    test_sections_and_siblings();

    if (dbg) FreeLibrary(dbg);
    if (img) FreeLibrary(img);

    if (g_fail) {
        fprintf(stderr, "TEST_STUBPE_CLR_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_STUBPE_CLR_1440 OK\n");
    return 0;
}
