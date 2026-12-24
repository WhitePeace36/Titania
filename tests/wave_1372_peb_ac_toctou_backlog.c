/*
 * Wave 1372: Final Wave-4 Live PEB/TEB reads, Hunt-2B Anti-Cheat Win11 Parity/Probes/TOCTOU,
 * and Pruned Audit Backlog (L6 registry flock, U11 PE checksum, U9 base64/filetime, U4 WMI).
 * Dual-arch (x86_64 + i386) exact-behavior regression suite.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } OA_;
typedef struct { union { NTSTATUS Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_;

typedef NTSTATUS (WINAPI *pNtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtCreateFile)(PHANDLE, ACCESS_MASK, OA_ *, IOSB_ *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (WINAPI *pNtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef DWORD    (WINAPI *pRtlGetThreadErrorMode)(void);
typedef NTSTATUS (WINAPI *pRtlSetThreadErrorMode)(DWORD, DWORD *);
typedef BOOLEAN  (WINAPI *pRtlAreLongPathsEnabled)(void);
typedef signed char (WINAPI *pRtlQueryProcessPlaceholderCompatibilityMode)(void);
typedef NTSTATUS (WINAPI *pRtlGetVersion)(OSVERSIONINFOEXW *);
typedef NTSTATUS (WINAPI *pRtlInitializeCorrelationVector)(void *, int, const void *);

static BYTE *get_teb(void)
{
    BYTE *teb = NULL;
#ifdef _WIN64
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(teb));
#else
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(teb));
#endif
    return teb;
}

static BYTE *get_peb(void)
{
    BYTE *teb = get_teb();
    return *(BYTE **)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30));
}

/* ================================================================== 1. Wave-4 Live PEB/TEB */
static void test_wave4_peb_teb(HMODULE ntdll)
{
    BYTE *teb = get_teb();
    BYTE *peb = get_peb();
    CHECK(teb && peb, "teb=%p peb=%p", teb, peb);
    if (!teb || !peb) return;

    /* #5: TEB->HardErrorMode (+0x16B0 x64 / +0x0F28 x86) single source of truth */
    {
        pRtlGetThreadErrorMode fnGet = (pRtlGetThreadErrorMode)GetProcAddress(ntdll, "RtlGetThreadErrorMode");
        pRtlSetThreadErrorMode fnSet = (pRtlSetThreadErrorMode)GetProcAddress(ntdll, "RtlSetThreadErrorMode");
        CHECK(fnGet && fnSet, "Rtl*ThreadErrorMode missing");
        if (fnGet && fnSet) {
            volatile DWORD *teb_hem = (volatile DWORD *)(teb + (sizeof(void *) == 8 ? 0x16B0 : 0x0F28));
            DWORD orig = *teb_hem;
            *teb_hem = 0x30u;
            CHECK(fnGet() == 0x30u, "RtlGetThreadErrorMode live TEB=%#lx", (unsigned long)fnGet());
            CHECK(GetThreadErrorMode() == 0x0003u, "GetThreadErrorMode live TEB=%#lx", (unsigned long)GetThreadErrorMode());

            DWORD old_w = 0xDEADBEEFu;
            CHECK(SetThreadErrorMode(SEM_NOOPENFILEERRORBOX, &old_w), "SetThreadErrorMode failed");
            CHECK(old_w == 0x0003u, "SetThreadErrorMode old=%#lx", (unsigned long)old_w);
            CHECK(*teb_hem == 0x40u, "TEB->HardErrorMode after SetThreadErrorMode=%#lx", (unsigned long)*teb_hem);
            CHECK(fnGet() == 0x40u, "RtlGetThreadErrorMode after SetThreadErrorMode=%#lx", (unsigned long)fnGet());

            DWORD old_r = 0xDEADBEEFu;
            NTSTATUS st = fnSet(0x50u, &old_r);
            CHECK(st == 0 && old_r == 0x40u, "RtlSetThreadErrorMode st=%#lx old=%#lx", (unsigned long)st, (unsigned long)old_r);
            CHECK(*teb_hem == 0x50u, "TEB->HardErrorMode=%#lx", (unsigned long)*teb_hem);
            CHECK(GetThreadErrorMode() == (SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX),
                  "GetThreadErrorMode=%#lx", (unsigned long)GetThreadErrorMode());

            *teb_hem = orig;
        }
    }

    /* #7: IsDebuggerPresent reads via TEB->ProcessEnvironmentBlock without booleanizing */
    {
        BYTE fake_peb[64];
        memset(fake_peb, 0, sizeof fake_peb);
        fake_peb[2] = 0x1Du;
        BYTE *volatile *teb_peb_slot = (BYTE *volatile *)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30));
        BYTE *orig_peb = *teb_peb_slot;
        *teb_peb_slot = fake_peb;
        BOOL dbg = IsDebuggerPresent();
        *teb_peb_slot = orig_peb;
        CHECK(dbg == 0x1D, "IsDebuggerPresent via TEB->Peb got=%#x want=0x1d", (unsigned)dbg);
    }

    /* #8: GetCommandLineW() == PEB->ProcessParameters->CommandLine.Buffer */
    {
        BYTE *pp = *(BYTE **)(peb + (sizeof(void *) == 8 ? 0x20 : 0x10));
        CHECK(pp != NULL, "PEB->ProcessParameters NULL");
        if (pp) {
            USTR *cmd = (USTR *)(pp + (sizeof(void *) == 8 ? 0x70 : 0x40));
            LPWSTR k32_cmd = GetCommandLineW();
            CHECK(k32_cmd == cmd->Buffer, "GetCommandLineW=%p != PEB CommandLine.Buffer=%p", k32_cmd, cmd->Buffer);
            if (k32_cmd && cmd->Buffer && cmd->Length >= 2) {
                WCHAR orig = cmd->Buffer[0];
                cmd->Buffer[0] = L'Z';
                CHECK(GetCommandLineW()[0] == L'Z', "in-place PEB CommandLine edit not visible");
                cmd->Buffer[0] = orig;
            }
        }
    }

    /* #9: RtlGetVersion reads the live PEB OS version fields; GetVersion & GetVersionExA/W tell a program without a manifest
     * 6.2.9200 and take only the service pack and the platform from the PEB (recorded for these lines on Windows 11 26100) */
    {
        volatile ULONG *maj = (volatile ULONG *)(peb + (sizeof(void *) == 8 ? 0x118 : 0x0A4));
        volatile ULONG *min = (volatile ULONG *)(peb + (sizeof(void *) == 8 ? 0x11C : 0x0A8));
        volatile USHORT *bld = (volatile USHORT *)(peb + (sizeof(void *) == 8 ? 0x120 : 0x0AC));
        volatile USHORT *csd = (volatile USHORT *)(peb + (sizeof(void *) == 8 ? 0x122 : 0x0AE));
        volatile ULONG *plat = (volatile ULONG *)(peb + (sizeof(void *) == 8 ? 0x124 : 0x0B0));
        ULONG o_maj = *maj, o_min = *min, o_plat = *plat;
        USHORT o_bld = *bld, o_csd = *csd;

        *maj = 6; *min = 3; *bld = 9600; *csd = 0x0201; *plat = 2;
        DWORD gv = GetVersion();
        OSVERSIONINFOEXW viw;
        memset(&viw, 0, sizeof viw);
        viw.dwOSVersionInfoSize = sizeof viw;
        BOOL okw = GetVersionExW((OSVERSIONINFOW *)&viw);
        OSVERSIONINFOEXA via;
        memset(&via, 0, sizeof via);
        via.dwOSVersionInfoSize = sizeof via;
        BOOL oka = GetVersionExA((OSVERSIONINFOA *)&via);
        pRtlGetVersion fnRtlVer = (pRtlGetVersion)GetProcAddress(ntdll, "RtlGetVersion");
        OSVERSIONINFOEXW rvi;
        memset(&rvi, 0, sizeof rvi);
        rvi.dwOSVersionInfoSize = sizeof rvi;
        NTSTATUS rst = fnRtlVer ? fnRtlVer(&rvi) : -1;

        *maj = o_maj; *min = o_min; *bld = o_bld; *csd = o_csd; *plat = o_plat;

        CHECK(gv == ((9200u << 16) | (2u << 8) | 6u), "GetVersion live PEB=%#lx", (unsigned long)gv);
        CHECK(okw && viw.dwMajorVersion == 6 && viw.dwMinorVersion == 2 && viw.dwBuildNumber == 9200 &&
              viw.dwPlatformId == 2 && viw.wServicePackMajor == 2 && viw.wServicePackMinor == 1,
              "GetVersionExW=%d %lu.%lu.%lu sp=%u.%u", okw,
              (unsigned long)viw.dwMajorVersion, (unsigned long)viw.dwMinorVersion, (unsigned long)viw.dwBuildNumber,
              viw.wServicePackMajor, viw.wServicePackMinor);
        CHECK(oka && via.dwMajorVersion == 6 && via.dwMinorVersion == 2 && via.dwBuildNumber == 9200 &&
              via.wServicePackMajor == 2 && via.wServicePackMinor == 1,
              "GetVersionExA=%d %lu.%lu.%lu", oka,
              (unsigned long)via.dwMajorVersion, (unsigned long)via.dwMinorVersion, (unsigned long)via.dwBuildNumber);
        CHECK(rst == 0 && rvi.dwMajorVersion == 6 && rvi.dwMinorVersion == 3 && rvi.dwBuildNumber == 9600,
              "RtlGetVersion st=%#lx %lu.%lu.%lu", (unsigned long)rst,
              (unsigned long)rvi.dwMajorVersion, (unsigned long)rvi.dwMinorVersion, (unsigned long)rvi.dwBuildNumber);
    }

    /* #12: RtlAreLongPathsEnabled reads (PEB->BitField >> 7) & 1 */
    {
        pRtlAreLongPathsEnabled fnLp = (pRtlAreLongPathsEnabled)GetProcAddress(ntdll, "RtlAreLongPathsEnabled");
        CHECK(fnLp != NULL, "RtlAreLongPathsEnabled missing");
        if (fnLp) {
            volatile BYTE *bf = (volatile BYTE *)(peb + 3);
            BYTE orig = *bf;
            CHECK((*bf & 0x80u) != 0 && fnLp() == 1, "initial PEB_BitField=%#x RtlAreLongPathsEnabled=%u", orig, fnLp());
            *bf = orig & ~0x80u;
            CHECK(fnLp() == 0, "RtlAreLongPathsEnabled after clear=%u", fnLp());
            *bf = orig | 0x80u;
            CHECK(fnLp() == 1, "RtlAreLongPathsEnabled after set=%u", fnLp());
            *bf = orig;
        }
    }

    /* #16: RtlQueryProcessPlaceholderCompatibilityMode reads PEB->PlaceholderCompatibilityMode */
    {
        pRtlQueryProcessPlaceholderCompatibilityMode fnPh =
            (pRtlQueryProcessPlaceholderCompatibilityMode)GetProcAddress(ntdll, "RtlQueryProcessPlaceholderCompatibilityMode");
        CHECK(fnPh != NULL, "RtlQueryProcessPlaceholderCompatibilityMode missing");
        if (fnPh) {
            volatile signed char *ph = (volatile signed char *)(peb + (sizeof(void *) == 8 ? 0x7B0 : 0x468));
            signed char orig = *ph;
            CHECK(fnPh() == orig, "initial placeholder=%d", (int)fnPh());
            *ph = 2;
            CHECK(fnPh() == 2, "placeholder canary=%d", (int)fnPh());
            *ph = orig;
        }
    }

    /* #4: adopt_console_std_handles syncs PEB->ProcessParameters->StandardInput/Output/Error */
    {
        BYTE *pp = *(BYTE **)(peb + (sizeof(void *) == 8 ? 0x20 : 0x10));
        if (pp) {
            HANDLE *pp_in  = (HANDLE *)(pp + (sizeof(void *) == 8 ? 0x20 : 0x18));
            HANDLE *pp_out = (HANDLE *)(pp + (sizeof(void *) == 8 ? 0x28 : 0x1C));
            HANDLE *pp_err = (HANDLE *)(pp + (sizeof(void *) == 8 ? 0x30 : 0x20));
            HANDLE orig_in = GetStdHandle(STD_INPUT_HANDLE);
            HANDLE orig_out = GetStdHandle(STD_OUTPUT_HANDLE);
            HANDLE orig_err = GetStdHandle(STD_ERROR_HANDLE);
            HANDLE orig_pp_in = *pp_in, orig_pp_out = *pp_out, orig_pp_err = *pp_err;
            DWORD *wflags = (DWORD *)(pp + (sizeof(void *) == 8 ? 0xAC : 0x6C));
            DWORD orig_wf = *wflags;
            *wflags &= ~0x100u; /* clear STARTF_USESTDHANDLES so AllocConsole adopts */
            FreeConsole();
            BOOL alloc_ok = AllocConsole();
            HANDLE new_in = GetStdHandle(STD_INPUT_HANDLE);
            HANDLE new_out = GetStdHandle(STD_OUTPUT_HANDLE);
            HANDLE new_err = GetStdHandle(STD_ERROR_HANDLE);
            HANDLE cur_pp_in = *pp_in, cur_pp_out = *pp_out, cur_pp_err = *pp_err;
            FreeConsole();
            *wflags = orig_wf;
            SetStdHandle(STD_INPUT_HANDLE, orig_in);
            SetStdHandle(STD_OUTPUT_HANDLE, orig_out);
            SetStdHandle(STD_ERROR_HANDLE, orig_err);
            *pp_in = orig_pp_in; *pp_out = orig_pp_out; *pp_err = orig_pp_err;
            CHECK(alloc_ok, "AllocConsole failed err=%lu", (unsigned long)GetLastError());
            if (alloc_ok) {
                CHECK(cur_pp_in == new_in && cur_pp_out == new_out && cur_pp_err == new_err,
                      "AllocConsole PEB std mismatch in=%p/%p out=%p/%p err=%p/%p",
                      cur_pp_in, new_in, cur_pp_out, new_out, cur_pp_err, new_err);
            }
        }
    }
}

/* ================================================================== 2. Hunt-2B NT Parity */
static void test_hunt2b_nt_parity(HMODULE ntdll)
{
    pNtQueryInformationProcess fnQip = (pNtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
    pNtQueryInformationThread  fnQit = (pNtQueryInformationThread)GetProcAddress(ntdll, "NtQueryInformationThread");
    pNtQuerySystemInformation  fnQsi = (pNtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    pNtQueryObject             fnQo  = (pNtQueryObject)GetProcAddress(ntdll, "NtQueryObject");
    pNtCreateFile              fnCf  = (pNtCreateFile)GetProcAddress(ntdll, "NtCreateFile");
    pNtDeviceIoControlFile     fnIoc = (pNtDeviceIoControlFile)GetProcAddress(ntdll, "NtDeviceIoControlFile");

    /* #4: ProcessExecuteFlags (34) == DISABLE (0x1) | [x64: DISABLE_THUNK_EMULATION (0x4)] | PERMANENT (0x8) */
    {
        ULONG ef = 0, rl = 0;
#ifdef _WIN64
        const ULONG want_ef = 0x1u | 0x4u | 0x8u;
#else
        const ULONG want_ef = 0x1u | 0x8u;
#endif
        NTSTATUS st = fnQip(GetCurrentProcess(), 34, &ef, sizeof ef, &rl);
        CHECK(st == 0 && ef == want_ef, "ProcessExecuteFlags st=%#lx ef=%#lx want=%#lx", (unsigned long)st, (unsigned long)ef, (unsigned long)want_ef);
    }

    /* #5: live_handles OBJ_INHERIT (2) / OBJ_PROTECT_CLOSE (1) & real HandleCount/PointerCount */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ev2 = NULL;
        CHECK(ev != NULL, "CreateEventW failed");
        if (ev) {
            CHECK(SetHandleInformation(ev, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_INHERIT), "SetHandleInfo inherit");
            CHECK(DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev2, 0, FALSE, DUPLICATE_SAME_ACCESS), "DupHandle");
            CHECK(SetHandleInformation(ev2, HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE), "SetHandleInfo protect");

            typedef struct { HANDLE HandleValue; ULONG_PTR HandleCount, PointerCount; ULONG GrantedAccess, ObjectTypeIndex, HandleAttributes, Reserved; } PHTE_;
            typedef struct { ULONG_PTR NumberOfHandles, Reserved; PHTE_ Handles[1]; } PHSI_;
            ULONG need = 0;
            fnQip(GetCurrentProcess(), 51, NULL, 0, &need);
            if (need < 4096) need = 65536;
            BYTE *buf = (BYTE *)malloc(need + 4096);
            NTSTATUS st = fnQip(GetCurrentProcess(), 51, buf, need + 4096, &need);
            CHECK(st == 0, "ProcessHandleInformation st=%#lx", (unsigned long)st);
            if (st == 0) {
                PHSI_ *ph = (PHSI_ *)buf;
                int found1 = 0, found2 = 0;
                for (ULONG_PTR i = 0; i < ph->NumberOfHandles; i++) {
                    if (ph->Handles[i].HandleValue == ev) {
                        found1 = 1;
                        CHECK(ph->Handles[i].HandleAttributes == 2u, "ev HandleAttributes=%#lx want=2 (OBJ_INHERIT)", (unsigned long)ph->Handles[i].HandleAttributes);
                        CHECK(ph->Handles[i].HandleCount == 2u && ph->Handles[i].PointerCount >= 2u,
                              "ev counts h=%lu p=%lu want >=2", (unsigned long)ph->Handles[i].HandleCount, (unsigned long)ph->Handles[i].PointerCount);
                    }
                    if (ph->Handles[i].HandleValue == ev2) {
                        found2 = 1;
                        CHECK(ph->Handles[i].HandleAttributes == 1u, "ev2 HandleAttributes=%#lx want=1 (OBJ_PROTECT_CLOSE)", (unsigned long)ph->Handles[i].HandleAttributes);
                        CHECK(ph->Handles[i].HandleCount == 2u && ph->Handles[i].PointerCount >= 2u,
                              "ev2 counts h=%lu p=%lu want >=2", (unsigned long)ph->Handles[i].HandleCount, (unsigned long)ph->Handles[i].PointerCount);
                    }
                }
                CHECK(found1 && found2, "ProcessHandleInformation missing ev(%d)/ev2(%d)", found1, found2);
            }
            free(buf);
            SetHandleInformation(ev2, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CloseHandle(ev2);
            CloseHandle(ev);
        }
    }

    /* #6: NtQueryObject supports (HANDLE)-2 (GetCurrentThread()) for cls 0/1/2 */
    {
        BYTE ob[56];
        ULONG rl = 0;
        NTSTATUS st0 = fnQo(GetCurrentThread(), 0, ob, sizeof ob, &rl);
        ULONG granted = 0;
        memcpy(&granted, ob + 4, 4);
        CHECK(st0 == 0 && granted == 0x1FFFFFu, "NtQueryObject(-2, 0) st=%#lx granted=%#lx", (unsigned long)st0, (unsigned long)granted);

        BYTE nb[64];
        NTSTATUS st1 = fnQo(GetCurrentThread(), 1, nb, sizeof nb, &rl);
        USTR *nu = (USTR *)nb;
        CHECK(st1 == 0 && nu->Length == 0, "NtQueryObject(-2, 1) st=%#lx len=%u", (unsigned long)st1, nu->Length);

        BYTE tb[256];
        NTSTATUS st2 = fnQo(GetCurrentThread(), 2, tb, sizeof tb, &rl);
        USTR *tu = (USTR *)tb;
        CHECK(st2 == 0 && tu->Buffer && wcscmp(tu->Buffer, L"Thread") == 0,
              "NtQueryObject(-2, 2) st=%#lx type=%ls", (unsigned long)st2, tu->Buffer ? tu->Buffer : L"(null)");
    }

    /* #7: NtQueryInformationThread(ThreadTebInformation = 26) allows PAGE_READONLY input buf */
    {
        typedef struct { void *TebInformation; ULONG TebOffset; ULONG BytesToRead; } TTI_;
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "VirtualAlloc failed");
        if (ro) {
            void *self_out = NULL;
            TTI_ *ti = (TTI_ *)ro;
            ti->TebInformation = &self_out;
            ti->TebOffset = sizeof(void *) == 8 ? 0x30u : 0x18u;
            ti->BytesToRead = sizeof(void *);
            DWORD oldp = 0;
            CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY failed");
            ULONG rl = 0;
            NTSTATUS st = fnQit(GetCurrentThread(), 26, ro, sizeof(TTI_), &rl);
            CHECK(st == 0 && rl == sizeof(void *) && self_out == get_teb(),
                  "ThreadTebInformation on PAGE_READONLY st=%#lx rl=%lu got=%p want=%p",
                  (unsigned long)st, (unsigned long)rl, self_out, get_teb());
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    /* #9: Disk & KsecDD IOCTL access checks use per-handle tt_handle_access(h) */
    {
        HANDLE vol = CreateFileW(L"\\\\.\\C:", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (vol != INVALID_HANDLE_VALUE) {
            HANDLE vol_ro = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), vol, GetCurrentProcess(), &vol_ro, FILE_READ_ATTRIBUTES, FALSE, 0), "DupHandle vol");
            if (vol_ro) {
                IOSB_ iosb = {};
                LONGLONG len_out = 0;
                /* IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C -> FILE_READ_ACCESS (bit 14 = 1) */
                NTSTATUS st_ok = fnIoc(vol, NULL, NULL, NULL, &iosb, 0x0007405Cu, NULL, 0, &len_out, sizeof len_out);
                NTSTATUS st_deny = fnIoc(vol_ro, NULL, NULL, NULL, &iosb, 0x0007405Cu, NULL, 0, &len_out, sizeof len_out);
                CHECK(st_ok == 0 && len_out > 0, "vol IOCTL_DISK_GET_LENGTH_INFO st=%#lx len=%lld", (unsigned long)st_ok, (long long)len_out);
                CHECK(st_deny == (NTSTATUS)0xC0000022, "restricted vol IOCTL st=%#lx want=0xC0000022", (unsigned long)st_deny);
                CloseHandle(vol_ro);
            }
            CloseHandle(vol);
        }
        /* KsecDD */
        WCHAR ksec_path[] = L"\\Device\\KsecDD";
        USTR ku = { (USHORT)(wcslen(ksec_path) * 2), (USHORT)((wcslen(ksec_path) + 1) * 2), ksec_path };
        OA_ oa = { sizeof(OA_), NULL, &ku, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
        IOSB_ iosb = {};
        HANDLE kh = NULL;
        if (fnCf && fnCf(&kh, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x20, NULL, 0) == 0 && kh) {
            HANDLE kh_lim = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), kh, GetCurrentProcess(), &kh_lim, FILE_READ_ATTRIBUTES, FALSE, 0), "DupHandle ksecdd");
            if (kh_lim) {
                /* 0x00394000 has FILE_READ_ACCESS = 1 */
                NTSTATUS st_full = fnIoc(kh, NULL, NULL, NULL, &iosb, 0x00394000u, NULL, 0, NULL, 0);
                NTSTATUS st_lim  = fnIoc(kh_lim, NULL, NULL, NULL, &iosb, 0x00394000u, NULL, 0, NULL, 0);
                CHECK(st_full == (NTSTATUS)0xC0000010, "ksecdd full st=%#lx want=0xC0000010", (unsigned long)st_full);
                CHECK(st_lim == (NTSTATUS)0xC0000022, "ksecdd restricted st=%#lx want=0xC0000022", (unsigned long)st_lim);
                CloseHandle(kh_lim);
            }
            CloseHandle(kh);
        }
    }

    /* #10: SystemExtendedProcessInformation (57) populates real StackBase / StackLimit */
    {
        typedef struct {
            LONGLONG KernelTime, UserTime, CreateTime;
            ULONG WaitTime;
            void *StartAddress;
            HANDLE UniqueProcess, UniqueThread;
            LONG Priority, BasePriority;
            ULONG ContextSwitches, ThreadState, WaitReason, Reserved;
        } STI_;
        typedef struct {
            STI_ ThreadInfo;
            void *StackBase, *StackLimit, *Win32StartAddress, *TebBase;
            ULONG_PTR Reserved2, Reserved3, Reserved4;
        } SETI_;
        ULONG cap = 256 * 1024, rl = 0;
        BYTE *buf = (BYTE *)malloc(cap);
        NTSTATUS st = fnQsi(57, buf, cap, &rl);
        if (st == (NTSTATUS)0xC0000004 && rl > cap) {
            cap = rl + 65536;
            buf = (BYTE *)realloc(buf, cap);
            st = fnQsi(57, buf, cap, &rl);
        }
        CHECK(st == 0, "SystemExtendedProcessInformation st=%#lx", (unsigned long)st);
        if (st == 0) {
            DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
            BYTE *teb = get_teb();
            void *want_sb = *(void **)(teb + (sizeof(void *) == 8 ? 0x08 : 0x04));
            void *want_sl = *(void **)(teb + (sizeof(void *) == 8 ? 0x10 : 0x08));
            int found = 0;
            for (BYTE *p = buf;;) {
                ULONG next = *(ULONG *)p;
                ULONG nthr = *(ULONG *)(p + 4);
                HANDLE upid = *(HANDLE *)(p + (sizeof(void *) == 8 ? 0x50 : 0x44));
                if ((DWORD)(ULONG_PTR)upid == pid) {
                    SETI_ *ts = (SETI_ *)(p + (sizeof(void *) == 8 ? 0x100 : 0xB8));
                    for (ULONG j = 0; j < nthr; j++) {
                        if ((DWORD)(ULONG_PTR)ts[j].ThreadInfo.UniqueThread == tid) {
                            found = 1;
                            CHECK(ts[j].StackBase == want_sb && ts[j].StackLimit == want_sl &&
                                  ts[j].StackBase > ts[j].StackLimit,
                                  "cls=57 stack base=%p/%p limit=%p/%p",
                                  ts[j].StackBase, want_sb, ts[j].StackLimit, want_sl);
                        }
                    }
                    break;
                }
                if (!next) break;
                p += next;
            }
            CHECK(found, "current thread not found in cls=57");
        }
        free(buf);
    }
}

/* ================================================================== 3. Hunt-2B Probes & TOCTOU */
static void test_hunt2b_probes(void)
{
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(unmapped && ro_page, "probe pages alloc failed");
    if (!unmapped || !ro_page) return;

    /* #3: CoGetPSClsid with read-only/unmapped clsid output */
    {
        HRESULT hr_init = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        static const GUID kTestIid = { 0x13720001, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
        static const GUID kTestCls = { 0x13720002, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xBB } };
        CHECK(CoRegisterPSClsid(&kTestIid, &kTestCls) == S_OK, "CoRegisterPSClsid failed");
        HRESULT hr_bad = CoGetPSClsid(&kTestIid, (CLSID *)ro_page);
        CHECK(hr_bad == E_INVALIDARG, "CoGetPSClsid(ro) hr=%#lx want=E_INVALIDARG", (unsigned long)hr_bad);
        GUID got = {};
        CHECK(CoGetPSClsid(&kTestIid, &got) == S_OK && memcmp(&got, &kTestCls, sizeof got) == 0, "CoGetPSClsid valid failed");
        if (SUCCEEDED(hr_init)) CoUninitialize();
    }

    /* #3: DrawDibGetBuffer / DrawDibChangePalette probes */
    {
        HMODULE msvfw = LoadLibraryA("msvfw32.dll");
        if (msvfw) {
            typedef HANDLE (WINAPI *pOpen)(void);
            typedef BOOL   (WINAPI *pClose)(HANDLE);
            typedef BOOL   (WINAPI *pChPal)(HANDLE, int, int, PALETTEENTRY *);
            pOpen  fnOpen  = (pOpen)GetProcAddress(msvfw, "DrawDibOpen");
            pClose fnClose = (pClose)GetProcAddress(msvfw, "DrawDibClose");
            pChPal fnChPal = (pChPal)GetProcAddress(msvfw, "DrawDibChangePalette");
            if (fnOpen && fnClose && fnChPal) {
                HANDLE hdd = fnOpen();
                CHECK(hdd != NULL, "DrawDibOpen failed");
                if (hdd) {
                    CHECK(!fnChPal(hdd, 0, 16, (PALETTEENTRY *)unmapped), "DrawDibChangePalette(unmapped) should fail");
                    fnClose(hdd);
                }
            }
        }
    }

    /* #8: ExtCreateRegion bad pointer probe */
    {
        SetLastError(0);
        HRGN r = ExtCreateRegion(NULL, sizeof(RGNDATAHEADER), (const RGNDATA *)unmapped);
        CHECK(r == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "ExtCreateRegion(unmapped) r=%p err=%lu", r, (unsigned long)GetLastError());
    }

    /* #8: CreateActCtxW / CreateActCtxA bad pointer probe */
    {
        SetLastError(0);
        HANDLE h1 = CreateActCtxW((const ACTCTXW *)unmapped);
        CHECK(h1 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateActCtxW(unmapped) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        HANDLE h2 = CreateActCtxA((const ACTCTXA *)unmapped);
        CHECK(h2 == INVALID_HANDLE_VALUE && GetLastError() == ERROR_NOACCESS, "CreateActCtxA(unmapped) err=%lu", (unsigned long)GetLastError());
    }

    /* #8: CertCreateCertificateChainEngine probes */
    {
        HCERTCHAINENGINE eng = (HCERTCHAINENGINE)(ULONG_PTR)0x1234;
        CERT_CHAIN_ENGINE_CONFIG cfg;
        memset(&cfg, 0, sizeof cfg);
        cfg.cbSize = sizeof cfg;
        CHECK(!CertCreateCertificateChainEngine((PCERT_CHAIN_ENGINE_CONFIG)unmapped, &eng) && eng == NULL,
              "CertCreateCertificateChainEngine(unmapped cfg)");
        CHECK(!CertCreateCertificateChainEngine(&cfg, (HCERTCHAINENGINE *)ro_page),
              "CertCreateCertificateChainEngine(ro out)");
    }

    /* #8: CryptMsgOpenToEncode probes (CMSG_SIGNED + CMSG_ENVELOPED bad CERT_INFO pointers) */
    {
        CMSG_SIGNED_ENCODE_INFO sei;
        memset(&sei, 0, sizeof sei);
        sei.cbSize = sizeof sei;
        sei.cSigners = 1;
        sei.rgSigners = (PCMSG_SIGNER_ENCODE_INFO)unmapped;
        HCRYPTMSG m = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_SIGNED, &sei, NULL, NULL);
        CHECK(m == NULL && GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode(bad rgSigners) err=%#lx", (unsigned long)GetLastError());

        CERT_INFO bad_ci;
        memset(&bad_ci, 0, sizeof bad_ci);
        bad_ci.SubjectPublicKeyInfo.Algorithm.pszObjId = (LPSTR)unmapped;
        PCERT_INFO recips[1] = { &bad_ci };
        CMSG_ENVELOPED_ENCODE_INFO eei;
        memset(&eei, 0, sizeof eei);
        eei.cbSize = sizeof eei;
        eei.ContentEncryptionAlgorithm.pszObjId = (LPSTR)"1.2.840.113549.3.7"; /* 3DES */
        eei.cRecipients = 1;
        eei.rgpRecipients = recips;
        HCRYPTMSG em1 = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_ENVELOPED, &eei, NULL, NULL);
        CHECK(em1 == NULL && GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode(env bad alg oid) err=%#lx", (unsigned long)GetLastError());

        memset(&bad_ci, 0, sizeof bad_ci);
        bad_ci.SubjectPublicKeyInfo.Algorithm.pszObjId = (LPSTR)"1.2.840.113549.1.1.1";
        bad_ci.SubjectPublicKeyInfo.PublicKey.cbData = 16;
        bad_ci.SubjectPublicKeyInfo.PublicKey.pbData = (BYTE *)unmapped;
        HCRYPTMSG em2 = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_ENVELOPED, &eei, NULL, NULL);
        CHECK(em2 == NULL && GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode(env bad pubkey) err=%#lx", (unsigned long)GetLastError());

        memset(&bad_ci, 0, sizeof bad_ci);
        bad_ci.SubjectPublicKeyInfo.Algorithm.pszObjId = (LPSTR)"1.2.840.113549.1.1.1";
        bad_ci.Issuer.cbData = 8;
        bad_ci.Issuer.pbData = (BYTE *)unmapped;
        HCRYPTMSG em3 = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CMSG_ENVELOPED, &eei, NULL, NULL);
        CHECK(em3 == NULL && GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode(env bad issuer) err=%#lx", (unsigned long)GetLastError());
    }

    /* #8: WinVerifyTrust probes */
    {
        GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        WINTRUST_DATA wtd;
        memset(&wtd, 0, sizeof wtd);
        wtd.cbStruct = sizeof wtd;
        wtd.dwUIChoice = WTD_UI_NONE;
        wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wtd.pCatalog = (WINTRUST_CATALOG_INFO *)unmapped;
        LONG r = WinVerifyTrust(NULL, &act, &wtd);
        CHECK(r == (LONG)0x80070057, "WinVerifyTrust(unmapped catalog) r=%#lx", (unsigned long)r);
    }

    /* #8: NsiEnumerateObjectsAllParametersEx bad buffer probe */
    {
        HMODULE nsi = LoadLibraryA("nsi.dll");
        if (nsi) {
            typedef struct {
                ULONG_PTR unk1, unk2;
                const void *module;
                ULONG_PTR table;
                DWORD first_arg, second_arg;
                void *key_data; ULONG_PTR key_size;
                void *rw_data; ULONG_PTR rw_size;
                void *dyn_data; ULONG_PTR dyn_size;
                void *stat_data; ULONG_PTR stat_size;
                ULONG_PTR count;
            } NSI_ENUM_EX_;
            typedef DWORD (WINAPI *pNsiEnumEx)(NSI_ENUM_EX_ *);
            pNsiEnumEx fn = (pNsiEnumEx)GetProcAddress(nsi, "NsiEnumerateObjectsAllParametersEx");
            if (fn) {
                static const struct { USHORT len; USHORT pad; ULONG type; GUID g; } ndis_mod = {
                    24, 0, 1, { 0xEB004A11u, 0x9B1Au, 0x11D4u, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC } }
                };
                NSI_ENUM_EX_ ex;
                memset(&ex, 0, sizeof ex);
                ex.module = &ndis_mod;
                ex.table = 0; /* NSI_NDIS_IFINFO_TABLE */
                ex.key_data = ro_page;
                ex.key_size = 8;
                ex.count = 4;
                DWORD err = fn(&ex);
                CHECK(err == ERROR_NOACCESS, "NsiEnumerate(ro key_data) err=%lu want=998", (unsigned long)err);
            }
        }
    }

    /* #8: GetAddrInfoExW & GetAddrInfoExA probes */
    {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
            PADDRINFOEXW res = NULL;
            int r1 = GetAddrInfoExW(L"localhost", NULL, NS_DNS, NULL, NULL, (PADDRINFOEXW *)ro_page, NULL, NULL, NULL, NULL);
            int r2 = GetAddrInfoExW((const WCHAR *)unmapped, NULL, NS_DNS, NULL, NULL, &res, NULL, NULL, NULL, NULL);
            int r3 = GetAddrInfoExW(L"localhost", NULL, NS_DNS, NULL, (const ADDRINFOEXW *)unmapped, &res, NULL, NULL, NULL, NULL);
            CHECK(r1 == WSAEFAULT, "GetAddrInfoExW(ro result)=%d", r1);
            CHECK(r2 == WSAEFAULT, "GetAddrInfoExW(unmapped name)=%d", r2);
            CHECK(r3 == WSAEFAULT, "GetAddrInfoExW(unmapped hints)=%d", r3);

            PADDRINFOEXA resa = NULL;
            int a1 = GetAddrInfoExA("localhost", NULL, NS_DNS, NULL, NULL, (PADDRINFOEXA *)ro_page, NULL, NULL, NULL, NULL);
            int a2 = GetAddrInfoExA((const char *)unmapped, NULL, NS_DNS, NULL, NULL, &resa, NULL, NULL, NULL, NULL);
            int a3 = GetAddrInfoExA("localhost", NULL, NS_DNS, NULL, (const ADDRINFOEXA *)unmapped, &resa, NULL, NULL, NULL, NULL);
            CHECK(a1 == WSAEFAULT, "GetAddrInfoExA(ro result)=%d", a1);
            CHECK(a2 == WSAEFAULT, "GetAddrInfoExA(unmapped name)=%d", a2);
            CHECK(a3 == WSAEFAULT, "GetAddrInfoExA(unmapped hints)=%d", a3);
            WSACleanup();
        }
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(unmapped, 0, MEM_RELEASE);
}

/* ================================================================== 4. Audit Backlog (U11, U9, L6) */
static volatile LONG reg_stress_stop = 0;
static DWORD WINAPI reg_reader_thread(void *arg)
{
    HKEY hk = (HKEY)arg;
    while (!InterlockedCompareExchange(&reg_stress_stop, 0, 0)) {
        DWORD v = 0, sz = sizeof v, ty = 0;
        RegQueryValueExW(hk, L"Counter", NULL, &ty, (BYTE *)&v, &sz);
    }
    return 0;
}

static void test_backlog_items(HMODULE ntdll)
{
    /* U11: CheckSumMappedFile (unified tt_pe_checksum) */
    {
        HMODULE img = LoadLibraryA("imagehlp.dll");
        typedef void *(WINAPI *pCs)(void *, DWORD, DWORD *, DWORD *);
        pCs fnCs = img ? (pCs)GetProcAddress(img, "CheckSumMappedFile") : NULL;
        CHECK(fnCs != NULL, "CheckSumMappedFile missing");
        if (fnCs) {
            /* Non-PE odd-length buffer: bytes {1, 2, 3} -> words 0x0201 + 0x0003 = 0x0204 + len(3) = 0x0207 */
            BYTE raw[3] = { 1, 2, 3 };
            DWORD hs = 0x1111, cs = 0;
            void *nt = fnCs(raw, sizeof raw, &hs, &cs);
            CHECK(nt == NULL && hs == 0 && cs == 0x0207u, "CheckSumMappedFile raw nt=%p hs=%#lx cs=%#lx", nt, (unsigned long)hs, (unsigned long)cs);

            /* Minimal PE with stored checksum: CheckSum result must be independent of stored CheckSum */
            BYTE pe[256];
            memset(pe, 0, sizeof pe);
            pe[0] = 'M'; pe[1] = 'Z';
            *(DWORD *)(pe + 0x3C) = 0x40;
            memcpy(pe + 0x40, "PE\0\0", 4);
            *(WORD *)(pe + 0x40 + 24) = 0x020B;
            *(DWORD *)(pe + 0x40 + 24 + 64) = 0x12345678u;
            DWORD hs1 = 0, cs1 = 0, hs2 = 0, cs2 = 0;
            void *nt1 = fnCs(pe, sizeof pe, &hs1, &cs1);
            *(DWORD *)(pe + 0x40 + 24 + 64) = 0;
            void *nt2 = fnCs(pe, sizeof pe, &hs2, &cs2);
            CHECK(nt1 == pe + 0x40 && hs1 == 0x12345678u && cs1 == cs2 && hs2 == 0,
                  "CheckSumMappedFile PE hs1=%#lx cs1=%#lx cs2=%#lx", (unsigned long)hs1, (unsigned long)cs1, (unsigned long)cs2);
        }
    }

    /* U9: Base64 unified table (CryptBinaryToString/CryptStringToBinary, UTF-7, RtlInitializeCorrelationVector) */
    {
        const BYTE src[] = "Wave1372-Base64!";
        char b64[64] = {};
        DWORD cch = sizeof b64;
        CHECK(CryptBinaryToStringA(src, sizeof src - 1, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64, &cch), "CryptBinaryToStringA failed");
        BYTE dec[64] = {};
        DWORD dlen = sizeof dec;
        CHECK(CryptStringToBinaryA(b64, 0, CRYPT_STRING_BASE64, dec, &dlen, NULL, NULL) &&
              dlen == sizeof src - 1 && memcmp(dec, src, dlen) == 0, "CryptStringToBinaryA round-trip failed");

        const WCHAR wsrc[] = L"Hi \x00E9!";
        char u7[64] = {};
        int n7 = WideCharToMultiByte(65000 /* CP_UTF7 */, 0, wsrc, -1, u7, sizeof u7, NULL, NULL);
        WCHAR wback[64] = {};
        int nb = MultiByteToWideChar(65000 /* CP_UTF7 */, 0, u7, n7, wback, 64);
        CHECK(n7 > 0 && nb > 0 && wcscmp(wback, wsrc) == 0, "CP_UTF7 round-trip failed");

        pRtlInitializeCorrelationVector fnCv = (pRtlInitializeCorrelationVector)GetProcAddress(ntdll, "RtlInitializeCorrelationVector");
        if (fnCv) {
            struct { char Version; char Vector[129]; } cv;
            memset(&cv, 0, sizeof cv);
            CHECK(fnCv(&cv, 2, NULL) == 0 && cv.Version == 2 && strstr(cv.Vector, ".0") != NULL, "RtlInitializeCorrelationVector failed");
        }
    }

    /* L6: Registry concurrent write + read stress (hive_lock outside reg.lock) */
    {
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_Wave1372", 0, NULL, REG_OPTION_VOLATILE,
                                  KEY_ALL_ACCESS, NULL, &hk, NULL);
        CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", (long)rc);
        if (rc == ERROR_SUCCESS && hk) {
            reg_stress_stop = 0;
            HANDLE th = CreateThread(NULL, 0, reg_reader_thread, hk, 0, NULL);
            for (DWORD i = 1; i <= 50; i++) {
                LONG sr = RegSetValueExW(hk, L"Counter", 0, REG_DWORD, (const BYTE *)&i, sizeof i);
                CHECK(sr == ERROR_SUCCESS, "RegSetValueExW i=%lu rc=%ld", (unsigned long)i, (long)sr);
            }
            InterlockedExchange(&reg_stress_stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            DWORD got = 0, sz = sizeof got, ty = 0;
            CHECK(RegQueryValueExW(hk, L"Counter", NULL, &ty, (BYTE *)&got, &sz) == ERROR_SUCCESS && got == 50,
                  "RegQueryValueExW final=%lu", (unsigned long)got);
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTest_Wave1372");
        }
    }
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "ntdll missing");
    if (ntdll) {
        test_wave4_peb_teb(ntdll);
        test_hunt2b_nt_parity(ntdll);
        test_hunt2b_probes();
        test_backlog_items(ntdll);
    }
    if (fails) {
        printf("WAVE_1372_PEB_AC_TOCTOU_BACKLOG FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1372_PEB_AC_TOCTOU_BACKLOG OK\n");
    return 0;
}
