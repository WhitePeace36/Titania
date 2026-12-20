/* Wave 930 regression test: Exhaustive Win11 10.0.26100 anti-cheat syscall sweep parity in src/ntdll.cpp:
 *   1. NtSetInformationProcess: class/length-before-probe/handle precedence (cls 0..120)
 *   2. NtQueryInformationProcess: class/length/handle/probe ordering, ReturnLength on error,
 *      ProcessCookie (cls=36) remote handle success, ProcessUptimeInformation (cls=88) partial read,
 *      ProcessProtectionInformation (cls=61) >= 1B
 *   3. NtQueryInformationThread & NtSetInformationThread: Win11 PsThreadInfoClass tables (cls 0..80),
 *      ThreadAmILastThread (cls=12) no-handle-ref, ThreadNameInformation (cls=38) handle-before-probe,
 *      ThreadTebInformation (cls=26) x86/x64 parity
 *   4. NtQuerySystemInformation: Win11 SystemInformationClass table (cls 0..255), cls=3/16/33/64 parity
 *   5. NtQueryVirtualMemory: cls 0..15 class/length-before-handle precedence, remote child cls 5/6/7/8,
 *      cls=1 ReturnLength unchanged on error
 *   6. NtQueryInformationFile & NtQueryVolumeInformationFile: Win11 IopQueryOperationLength /
 *      IopQueryFsOperationLength file vs dir vs pipe tables
 *   7. NtQueryObject: cls=2 8B-aligned ReturnLength, cls=4 ObjectHandleFlagInformation, x86 cls=1 WoW64 order
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define CHECKX(e, want) do { ULONG v_ = (ULONG)(ULONG_PTR)(e), w_ = (ULONG)(ULONG_PTR)(want); if (v_ != w_) { fprintf(stderr, "FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, v_, w_); fails++; } } while (0)

#define ST_OK                   0x00000000u
#define ST_NOT_IMPLEMENTED      0xC0000002u
#define ST_INVALID_INFO_CLASS   0xC0000003u
#define ST_INFO_LENGTH_MISMATCH 0xC0000004u
#define ST_ACCESS_VIOLATION     0xC0000005u
#define ST_INVALID_HANDLE       0xC0000008u
#define ST_INVALID_PARAMETER    0xC000000Du
#define ST_NO_SUCH_DEVICE       0xC000000Eu
#define ST_INVALID_DEV_REQ      0xC0000010u
#define ST_ACCESS_DENIED        0xC0000022u
#define ST_BUFFER_TOO_SMALL     0xC0000023u
#define ST_PRIVILEGE_NOT_HELD   0xC0000061u
#define ST_NOT_SUPPORTED        0xC00000BBu
#define ST_INVALID_ADDRESS      0xC0000141u
#define ST_BUFFER_OVERFLOW      0x80000005u

typedef NTSTATUS (WINAPI *sip_t)(HANDLE, int, void *, ULONG);
typedef NTSTATUS (WINAPI *qip_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *qit_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *sit_t)(HANDLE, int, void *, ULONG);
typedef NTSTATUS (WINAPI *qsi_t)(int, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *qvm_t)(HANDLE, const void *, int, void *, SIZE_T, SIZE_T *);
typedef NTSTATUS (WINAPI *qif_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
typedef NTSTATUS (WINAPI *qvif_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
typedef NTSTATUS (WINAPI *qobj_t)(HANDLE, int, void *, ULONG, ULONG *);

static DWORD WINAPI idle_worker(LPVOID arg)
{
    WaitForSingleObject((HANDLE)arg, 10000);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--sleep") == 0) {
        Sleep(10000);
        return 0;
    }

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL);
    sip_t  pSIP  = (sip_t)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    qip_t  pQIP  = (qip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    qit_t  pQIT  = (qit_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    sit_t  pSIT  = (sit_t)(void *)GetProcAddress(nt, "NtSetInformationThread");
    qsi_t  pQSI  = (qsi_t)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    qvm_t  pQVM  = (qvm_t)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
    qif_t  pQIF  = (qif_t)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    qvif_t pQVIF = (qvif_t)(void *)GetProcAddress(nt, "NtQueryVolumeInformationFile");
    qobj_t pQObj = (qobj_t)(void *)GetProcAddress(nt, "NtQueryObject");
    CHECK(pSIP && pQIP && pQIT && pSIT && pQSI && pQVM && pQIF && pQVIF && pQObj);
    if (fails) return 1;

    HANDLE self = GetCurrentProcess();
    HANDLE cur_t = GetCurrentThread();
    HANDLE bad = (HANDLE)(ULONG_PTR)0xDEAD0u;
    void *unmapped = (void *)(ULONG_PTR)0x1000u;

    /* Spawn sleeping child for remote-handle probes */
    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" --sleep", exe);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    HANDLE child = pi.hProcess;

    HANDLE stop_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE wthr = CreateThread(NULL, 0, idle_worker, stop_ev, 0, NULL);
    CHECK(stop_ev && wthr);

    BYTE buf[512];
    ULONG rl = 0;

    /* 1. NtSetInformationProcess: class/length precedence before probe/handle */
    CHECKX(pSIP(self, 0, NULL, 0), ST_INVALID_INFO_CLASS);
    CHECKX(pSIP(bad, 1, buf, 4), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSIP(self, 1, unmapped, 1), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSIP(self, 16, NULL, 0), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pSIP(bad, 29, buf, 4), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pSIP(self, 34, unmapped, 1), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSIP(bad, 6, buf, 4), ST_INVALID_HANDLE);
    CHECKX(pSIP(self, 10, NULL, 0), ST_NOT_IMPLEMENTED);
    CHECKX(pSIP(bad, 10, buf, 4), ST_INVALID_HANDLE);
    CHECKX(pSIP(self, 66, NULL, 0), ST_OK);
    CHECKX(pSIP(self, 120, NULL, 0), ST_INVALID_INFO_CLASS);
#ifdef _WIN64
    CHECKX(pSIP(self, 80, NULL, 0), ST_ACCESS_DENIED);
    CHECKX(pSIP(self, 83, NULL, 0), ST_NOT_SUPPORTED);
#else
    CHECKX(pSIP(self, 80, NULL, 0), ST_INVALID_INFO_CLASS);
    CHECKX(pSIP(self, 83, NULL, 0), ST_INVALID_INFO_CLASS);
#endif

    /* 2. NtQueryInformationProcess */
    rl = 0xDEADu;
    CHECKX(pQIP(self, 1, buf, 4, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(rl, 0xDEADu);
    rl = 0xDEADu;
    CHECKX(pQIP(self, 18, unmapped, 64, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(rl, 0xDEADu);
    rl = 0xDEADu;
    CHECKX(pQIP(self, 97, buf, 4, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(rl, 8u);
    /* ProcessCookie (cls=36) on self & remote child */
    ULONG c_self = 0, c_child = 0;
    CHECKX(pQIP(self, 36, &c_self, 4, &rl), ST_OK);
    CHECK(c_self != 0 && rl == 4);
    if (child) {
        CHECKX(pQIP(child, 36, &c_child, 4, &rl), ST_OK);
        CHECK(c_child != 0 && c_child != c_self && rl == 4);
    }
    /* ProcessProtectionInformation (cls=61): >= 1 byte accepted; bad handle precedes length */
    CHECKX(pQIP(bad, 61, NULL, 0, &rl), ST_INVALID_HANDLE);
    CHECKX(pQIP(self, 61, buf, 4, &rl), ST_OK);
    CHECKX(rl, 1u);
    /* ProcessUptimeInformation (cls=88): partial/zero lengths succeed */
    CHECKX(pQIP(self, 88, NULL, 0, &rl), ST_OK);
    CHECKX(rl, 0u);
    CHECKX(pQIP(self, 88, buf, 4, &rl), ST_OK);
    CHECKX(rl, 4u);
    CHECKX(pQIP(self, 88, buf, 64, &rl), ST_OK);
    CHECKX(rl, 56u);
    /* Unimplemented valid classes from Win11 table */
    CHECKX(pQIP(self, 19, buf, 4, &rl), ST_OK);
    CHECKX(rl, 4u);
    CHECKX(pQIP(bad, 28, buf, 4, &rl), ST_OK);
    CHECKX(pQIP(self, 10, NULL, 0, &rl), ST_NOT_IMPLEMENTED);
    CHECKX(pQIP(bad, 10, NULL, 0, &rl), ST_INVALID_HANDLE);
#ifdef _WIN64
    CHECKX(pQIP(self, 0, buf, 64, &rl), ST_OK);
    CHECKX(rl, 64u);
    CHECKX(pQIP(self, 75, buf, 4, &rl), ST_OK);
#else
    CHECKX(pQIP(self, 49, buf, 4, &rl), ST_INVALID_INFO_CLASS);
    CHECKX(pQIP(self, 75, buf, 4, &rl), ST_INVALID_INFO_CLASS);
#endif

    /* 3. NtQueryInformationThread & NtSetInformationThread */
    CHECKX(pQIT(bad, 12, buf, 4, &rl), ST_OK);
    CHECKX(rl, 4u);
    CHECKX(pQIT(bad, 38, unmapped, 64, &rl), ST_INVALID_HANDLE);
    CHECKX(pQIT(cur_t, 14, buf, 4, &rl), ST_OK);
    CHECKX(pQIT(cur_t, 34, buf, 4, &rl), ST_OK);
    CHECKX(rl, 1u);
    CHECKX(pQIT(cur_t, 39, NULL, 0, &rl), ST_OK);
    CHECKX(rl, 8u);
#ifdef _WIN64
    CHECKX(pQIT(cur_t, 6, NULL, 0, &rl), ST_NOT_IMPLEMENTED);
    CHECKX(pQIT(cur_t, 49, NULL, 0, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(rl, 12u);
#else
    CHECKX(pQIT(cur_t, 41, buf, 4, &rl), ST_INVALID_INFO_CLASS);
    CHECKX(pQIT(cur_t, 30, NULL, 0, &rl), ST_INVALID_PARAMETER);
    /* ThreadTebInformation (cls=26) WoW64: bad ptr -> AV, valid struct with wrong len -> INVALID_PARAMETER */
    CHECKX(pQIT(cur_t, 26, NULL, 0, &rl), ST_ACCESS_VIOLATION);
    {
        ULONG out_teb = 0;
        struct { void *p; ULONG off, n; } ti = { &out_teb, 0, 4 };
        CHECKX(pQIT(cur_t, 26, &ti, 8, &rl), ST_INVALID_PARAMETER);
    }
#endif
    CHECKX(pSIT(wthr, 17, NULL, 0), ST_OK);
    CHECKX(pSIT(wthr, 39, NULL, 0), ST_OK);
    CHECKX(pSIT(bad, 39, buf, 4), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pSIT(bad, 18, buf, 4), ST_PRIVILEGE_NOT_HELD);
    CHECKX(pSIT(wthr, 41, NULL, 0), ST_INVALID_INFO_CLASS);
    CHECKX(pSIT(wthr, 42, buf, 4), ST_INVALID_PARAMETER);
    CHECKX(pSIT(wthr, 50, NULL, 0), ST_ACCESS_DENIED);

    /* 4. NtQuerySystemInformation */
    rl = 0xDEADu;
    CHECKX(pQSI(3, buf, 64, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(rl, 48u);
    CHECKX(pQSI(33, buf, 64, &rl), ST_OK);
    CHECKX(rl, 16u);
    CHECKX(pQSI(36, buf, 64, &rl), ST_OK);
    CHECKX(rl, 48u);
    CHECKX(pQSI(10, NULL, 0, &rl), ST_NOT_IMPLEMENTED);
    CHECKX(pQSI(107, unmapped, 64, &rl), ST_INVALID_INFO_CLASS);
    memset(buf, 0xCC, 64);
    CHECKX(pQSI(16, buf, 64, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECK(rl > 64 && *(ULONG *)buf != 0xCCCCCCCCu);
#ifdef _WIN64
    CHECKX(pQSI(255, unmapped, 64, &rl), ST_ACCESS_VIOLATION);
    CHECKX(pQSI(173, NULL, 0, &rl), ST_ACCESS_DENIED);
    /* cls=165 (SystemIsolatedUserModeInformation: 16B, 8B aligned) & cls=202 (SystemDmaGuardPolicyInformation: 1B) */
    {
        unsigned long long ium[2] = { 0xAAAAAAAAAAAAAAAAull, 0xBBBBBBBBBBBBBBBBull };
        rl = 0; CHECKX(pQSI(165, ium, 16, &rl), ST_OK); CHECKX(rl, 16u);
        CHECK(ium[0] == 0 && ium[1] == 0);
        rl = 0; CHECKX(pQSI(165, ium, 8, &rl), ST_INFO_LENGTH_MISMATCH); CHECKX(rl, 16u);
        rl = 0xDEADu; CHECKX(pQSI(165, (char *)ium + 1, 16, &rl), (NTSTATUS)0x80000002u); CHECKX(rl, 0xDEADu);
        unsigned char dma = 0xAA;
        rl = 0; CHECKX(pQSI(202, &dma, 1, &rl), ST_OK); CHECKX(rl, 1u); CHECK(dma == 0);
        rl = 0; CHECKX(pQSI(202, ium, 4, &rl), ST_INFO_LENGTH_MISMATCH); CHECKX(rl, 1u);
        /* Base DLLs (ntdll, kernelbase, kernel32) are file-backed in /proc/self/maps on x64 without EAC_LAUNCHERDIR */
        FILE *mp = fopen("Z:\\proc\\self\\maps", "r");
        if (mp) {
            int got_nt = 0, got_kb = 0, got_k32 = 0;
            char ml[512];
            while (fgets(ml, sizeof ml, mp)) {
                if (strstr(ml, "r-xp") && strstr(ml, "ntdll.dll")) got_nt = 1;
                if (strstr(ml, "r-xp") && strstr(ml, "kernelbase.dll")) got_kb = 1;
                if (strstr(ml, "r-xp") && strstr(ml, "kernel32.dll")) got_k32 = 1;
            }
            fclose(mp);
            CHECK(got_nt && got_kb && got_k32);
        }
    }
#else
    CHECKX(pQSI(255, unmapped, 64, &rl), ST_INVALID_INFO_CLASS);
    CHECKX(pQSI(163, buf, 4, &rl), ST_INVALID_INFO_CLASS);
    CHECKX(pQSI(165, buf, 16, &rl), ST_INVALID_INFO_CLASS);
    CHECKX(pQSI(202, buf, 1, &rl), ST_INVALID_INFO_CLASS);
#endif
    /* cls=164 (SystemCodeIntegrityPolicyInformation: 32B) & cls=206 (SystemLeapSecondInformation: 8B) */
    {
        unsigned char cip[32], ls[8];
        memset(cip, 0xAA, sizeof cip); memset(ls, 0xBB, sizeof ls);
        rl = 0; CHECKX(pQSI(164, cip, 32, &rl), ST_OK); CHECKX(rl, 32u);
        CHECK(cip[0] == 0 && cip[31] == 0);
        rl = 0; CHECKX(pQSI(164, cip, 16, &rl), ST_INFO_LENGTH_MISMATCH); CHECKX(rl, 32u);
        rl = 0xDEADu;
#ifdef _WIN64
        CHECKX(pQSI(164, unmapped, 16, &rl), ST_ACCESS_VIOLATION); CHECKX(rl, 0xDEADu);
#else
        CHECKX(pQSI(164, unmapped, 16, &rl), ST_INFO_LENGTH_MISMATCH); CHECKX(rl, 32u);
#endif
        rl = 0xDEADu; CHECKX(pQSI(164, unmapped, 32, &rl), ST_ACCESS_VIOLATION); CHECKX(rl, 0xDEADu);
        rl = 0; CHECKX(pQSI(206, ls, 8, &rl), ST_OK); CHECKX(rl, 8u);
        CHECK(ls[0] == 1 && ls[7] == 0);
        rl = 0; CHECKX(pQSI(206, ls, 4, &rl), ST_INFO_LENGTH_MISMATCH); CHECKX(rl, 8u);
    }
    /* wscapi.dll builtin parity */
    {
        HMODULE wsc = LoadLibraryA("wscapi.dll");
        CHECK(wsc != NULL);
        if (wsc) {
            typedef HRESULT (WINAPI *health_t)(DWORD, DWORD *);
            typedef HRESULT (WINAPI *reg_t)(void *, HANDLE *, void *, void *);
            typedef HRESULT (WINAPI *unreg_t)(HANDLE);
            health_t pH = (health_t)(void *)GetProcAddress(wsc, "WscGetSecurityProviderHealth");
            reg_t pR = (reg_t)(void *)GetProcAddress(wsc, "WscRegisterForChanges");
            unreg_t pU = (unreg_t)(void *)GetProcAddress(wsc, "WscUnRegisterChanges");
            CHECK(pH && pR && pU);
            if (pH) {
                DWORD hval = 0xDEAD;
                CHECKX((NTSTATUS)pH(0x7F, &hval), (NTSTATUS)S_OK); CHECK(hval == 0);
                CHECKX((NTSTATUS)pH(0, &hval), (NTSTATUS)E_INVALIDARG);
                CHECKX((NTSTATUS)pH(0x7F, NULL), (NTSTATUS)E_POINTER);
            }
            if (pR && pU) {
                HANDLE rh = NULL;
                CHECKX((NTSTATUS)pR(NULL, &rh, (void *)pH, NULL), (NTSTATUS)S_OK); CHECK(rh != NULL);
                CHECKX((NTSTATUS)pU(rh), (NTSTATUS)S_OK);
                CHECKX((NTSTATUS)pU(NULL), (NTSTATUS)E_INVALIDARG);
            }
            FreeLibrary(wsc);
        }
    }

    /* 5. NtQueryVirtualMemory */
    SIZE_T vrl = 0;
    CHECKX(pQVM(bad, (void *)main, 0, NULL, 0, &vrl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(pQVM(bad, (void *)main, 9, buf, 512, &vrl), ST_INVALID_INFO_CLASS);
    CHECKX(pQVM(bad, (void *)main, 15, buf, 512, &vrl), ST_INVALID_INFO_CLASS);
    vrl = 0xDEADu;
    CHECKX(pQVM(self, (void *)main, 1, buf, 512, &vrl), ST_INFO_LENGTH_MISMATCH);
    CHECK(vrl > 512);
    CHECKX(pQVM(self, (void *)main, 7, buf, 512, &vrl), ST_OK);
    CHECKX(pQVM(self, (void *)main, 8, buf, 512, &vrl), ST_OK);
    if (child) {
        CHECKX(pQVM(child, (void *)main, 6, buf, 512, &vrl), ST_OK);
        CHECKX(vrl, sizeof(void *) == 8 ? 24u : 12u);
        CHECKX(pQVM(child, NULL, 6, buf, 512, &vrl), ST_INVALID_ADDRESS);
#ifdef _WIN64
        CHECKX(pQVM(child, NULL, 5, buf, 512, &vrl), ST_OK);
        CHECKX(vrl, 8u);
#endif
    }
#ifdef _WIN64
    CHECKX(pQVM(self, NULL, 5, buf, 512, &vrl), ST_OK);
    CHECKX(pQVM(self, NULL, 12, NULL, 0, &vrl), ST_OK);
    CHECKX(pQVM(self, (void *)main, 12, NULL, 0, &vrl), ST_INVALID_PARAMETER);
    CHECKX(pQVM(self, NULL, 13, NULL, 0, &vrl), ST_NOT_SUPPORTED);
#else
    CHECKX(pQVM(self, (void *)main, 5, buf, 512, &vrl), ST_INVALID_INFO_CLASS);
    CHECKX(pQVM(bad, (void *)main, 1, buf, 4, &vrl), ST_INVALID_HANDLE);
#endif

    /* 6. NtQueryInformationFile & NtQueryVolumeInformationFile */
    char tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathA(sizeof tdir, tdir);
    GetTempFileNameA(tdir, "w93", 0, tfile);
    HANDLE hf = CreateFileA(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE hd = CreateFileA(tdir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    HANDLE hp_r = NULL, hp_w = NULL;
    CHECK(hf != INVALID_HANDLE_VALUE && hd != INVALID_HANDLE_VALUE && CreatePipe(&hp_r, &hp_w, NULL, 0));
    IO_STATUS_BLOCK iosb;
    iosb.Information = 0x5555u;
    CHECKX(pQIF(hf, &iosb, buf, 4, 9), ST_INFO_LENGTH_MISMATCH);
    CHECKX(iosb.Information, 0x5555u);
    CHECKX(pQIF(hf, &iosb, buf, 256, 22), ST_OK);
    CHECK(iosb.Information >= 24);
    CHECKX(pQIF(hd, &iosb, buf, 256, 22), ST_OK);
    CHECKX(iosb.Information, 0u);
    iosb.Information = 0x5555u;
    CHECKX(pQIF(hp_r, &iosb, buf, 256, 53), ST_NO_SUCH_DEVICE);
    CHECKX(iosb.Information, 0x5555u);
    CHECKX(pQIF(hf, &iosb, buf, 256, 44), ST_INVALID_DEV_REQ);
    CHECKX(pQIF(hd, &iosb, buf, 256, 44), ST_INVALID_PARAMETER);
    CHECKX(pQIF(hf, &iosb, buf, 256, 68), ST_OK);
    CHECKX(iosb.Information, 72u);
    CHECKX(pQIF(hf, &iosb, buf, 4, 74), ST_OK);
    CHECKX(iosb.Information, 4u);
    CHECKX(pQIF(hf, &iosb, buf, 256, 74), ST_OK);
    CHECKX(iosb.Information, 16u);
    CHECKX(pQVIF(hf, &iosb, buf, 256, 6), ST_OK);
    CHECKX(iosb.Information, 48u);
    CHECKX(pQVIF(hf, &iosb, buf, 256, 11), ST_OK);
    CHECKX(iosb.Information, 28u);
    CHECKX(pQVIF(hf, &iosb, buf, 256, 14), ST_OK);
    CHECKX(iosb.Information, 96u);
    CHECK(*(ULONG *)(buf + 88) > 0 && *(ULONG *)(buf + 92) >= 512);
    /* Self-handle with only PROCESS_QUERY_LIMITED_INFORMATION must fail cls=36 with ACCESS_DENIED */
    HANDLE self_lim = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    if (self_lim) {
        ULONG c = 0;
        CHECKX(pQIP(self_lim, 36, &c, 4, &rl), ST_ACCESS_DENIED);
        CloseHandle(self_lim);
    }
#ifdef _WIN64
    /* QSI cls=169 must not write past len < 4 */
    CHECKX(pQSI(169, buf, 2, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(rl, 4u);
#endif
    iosb.Information = 0x7777u;
    CHECKX(pQVIF(hp_r, &iosb, buf, 256, 11), ST_NOT_SUPPORTED);
    CHECKX(iosb.Information, 0x7777u);

    /* 7. NtQueryObject: cls=2 alignment, cls=4 ObjectHandleFlagInformation, x86 cls=1 */
    CHECKX(pQObj(stop_ev, 2, buf, 256, &rl), ST_OK);
#ifdef _WIN64
    CHECKX(rl, 120u);
#else
    CHECKX(rl, 108u);
    CHECKX(pQObj(stop_ev, 2, NULL, 0, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(rl, 112u);
    CHECKX(pQObj(bad, 1, unmapped, 64, &rl), ST_INVALID_HANDLE);
    CHECKX(pQObj(hf, 1, unmapped, 64, &rl), ST_BUFFER_OVERFLOW);
#endif
    CHECKX(pQObj(stop_ev, 4, NULL, 0, &rl), ST_INFO_LENGTH_MISMATCH);
    CHECKX(rl, 2u);
    BYTE hflags[4] = { 0xCC, 0xCC, 0xCC, 0xCC };
    CHECKX(pQObj(stop_ev, 4, hflags, sizeof hflags, &rl), ST_OK);
    CHECK(rl == 2 && hflags[0] == 0 && hflags[1] == 0);
    SetHandleInformation(stop_ev, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    CHECKX(pQObj(stop_ev, 4, hflags, sizeof hflags, &rl), ST_OK);
    CHECK(rl == 2 && hflags[0] == 1 && hflags[1] == 0);

    CloseHandle(hf);
    CloseHandle(hd);
    CloseHandle(hp_r);
    CloseHandle(hp_w);
    DeleteFileA(tfile);
    SetEvent(stop_ev);
    WaitForSingleObject(wthr, 5000);
    CloseHandle(wthr);
    CloseHandle(stop_ev);
    if (child) {
        TerminateProcess(child, 0);
        WaitForSingleObject(child, 5000);
        CloseHandle(child);
        CloseHandle(pi.hThread);
    }

    if (fails) {
        fprintf(stderr, "WAVE_930 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_930 OK\n");
    return 0;
}
