/* Live Windows runtime behavior probe (compiled & run on windows-latest). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (NTAPI *fn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef void (NTAPI *fn_RtlGetNtVersionNumbers)(PULONG, PULONG, PULONG);

int main(void) {
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_RtlGetNtVersionNumbers pVer = (fn_RtlGetNtVersionNumbers)GetProcAddress(nt, "RtlGetNtVersionNumbers");
    fn_NtQuerySystemInformation pQSI = (fn_NtQuerySystemInformation)GetProcAddress(nt, "NtQuerySystemInformation");
    fn_NtQueryInformationProcess pQIP = (fn_NtQueryInformationProcess)GetProcAddress(nt, "NtQueryInformationProcess");
    fn_NtQueryInformationThread pQIT = (fn_NtQueryInformationThread)GetProcAddress(nt, "NtQueryInformationThread");
    fn_NtQueryObject pQO = (fn_NtQueryObject)GetProcAddress(nt, "NtQueryObject");
    fn_NtQueryVirtualMemory pQVM = (fn_NtQueryVirtualMemory)GetProcAddress(nt, "NtQueryVirtualMemory");

    ULONG maj = 0, min = 0, bld = 0;
    if (pVer) pVer(&maj, &min, &bld);
    printf("arch=%s ptr=%zu ntver=%lu.%lu.%lu\n",
           sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *), maj, min, bld & 0xffff);

    static unsigned char buf[65536];

    printf("\n[NtQuerySystemInformation 0..260]\n");
    for (ULONG cls = 0; cls <= 260; cls++) {
        ULONG ret0 = 0xdeadbeef, ret1 = 0xdeadbeef;
        NTSTATUS s0 = pQSI(cls, NULL, 0, &ret0);
        NTSTATUS s1 = pQSI(cls, buf, 4, &ret1);
        ULONG ret_ok = 0xdeadbeef;
        NTSTATUS sok = (s0 == (NTSTATUS)0xC0000004 || s1 == (NTSTATUS)0xC0000004) && ret0 > 0 && ret0 <= sizeof(buf)
            ? pQSI(cls, buf, ret0, &ret_ok)
            : pQSI(cls, buf, sizeof(buf), &ret_ok);
        if (s0 != (NTSTATUS)0xC0000003 || s1 != (NTSTATUS)0xC0000003 || sok != (NTSTATUS)0xC0000003) {
            printf("  cls=%3lu s0=0x%08lx(ret=0x%lx) s4=0x%08lx(ret=0x%lx) sbig=0x%08lx(ret=0x%lx)\n",
                   cls, (unsigned long)s0, (unsigned long)ret0,
                   (unsigned long)s1, (unsigned long)ret1,
                   (unsigned long)sok, (unsigned long)ret_ok);
        }
    }

    printf("\n[NtQueryInformationProcess 0..120]\n");
    for (ULONG cls = 0; cls <= 120; cls++) {
        ULONG ret0 = 0xdeadbeef, ret_big = 0xdeadbeef;
        NTSTATUS s0 = pQIP(GetCurrentProcess(), cls, NULL, 0, &ret0);
        NTSTATUS sbig = (ret0 > 0 && ret0 <= sizeof(buf))
            ? pQIP(GetCurrentProcess(), cls, buf, ret0, &ret_big)
            : pQIP(GetCurrentProcess(), cls, buf, 64, &ret_big);
        if (s0 != (NTSTATUS)0xC0000003 || sbig != (NTSTATUS)0xC0000003) {
            printf("  cls=%3lu s0=0x%08lx(ret=0x%lx) sbig=0x%08lx(ret=0x%lx)\n",
                   cls, (unsigned long)s0, (unsigned long)ret0,
                   (unsigned long)sbig, (unsigned long)ret_big);
        }
    }

    printf("\n[NtQueryInformationThread 0..70]\n");
    for (ULONG cls = 0; cls <= 70; cls++) {
        ULONG ret0 = 0xdeadbeef, ret_big = 0xdeadbeef;
        NTSTATUS s0 = pQIT(GetCurrentThread(), cls, NULL, 0, &ret0);
        NTSTATUS sbig = (ret0 > 0 && ret0 <= sizeof(buf))
            ? pQIT(GetCurrentThread(), cls, buf, ret0, &ret_big)
            : pQIT(GetCurrentThread(), cls, buf, 64, &ret_big);
        if (s0 != (NTSTATUS)0xC0000003 || sbig != (NTSTATUS)0xC0000003) {
            printf("  cls=%3lu s0=0x%08lx(ret=0x%lx) sbig=0x%08lx(ret=0x%lx)\n",
                   cls, (unsigned long)s0, (unsigned long)ret0,
                   (unsigned long)sbig, (unsigned long)ret_big);
        }
    }

    printf("\n[NtQueryObject on NamedPipe]\n");
    HANDLE hp = CreateNamedPipeW(L"\\\\.\\pipe\\tt_win_probe_pipe",
        PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    if (hp != INVALID_HANDLE_VALUE) {
        for (ULONG cls = 0; cls <= 5; cls++) {
            ULONG rl = 0;
            memset(buf, 0, 512);
            NTSTATUS st = pQO(hp, cls, buf, 512, &rl);
            printf("  pipe cls=%lu st=0x%08lx ret=%lu", cls, (unsigned long)st, (unsigned long)rl);
            if (cls == 1 && st == 0) {
                USHORT ulen = *(USHORT *)buf;
                WCHAR *wstr = *(WCHAR **)(buf + sizeof(void *));
                if (wstr) printf(" name='%.*ls'", ulen / 2, wstr);
            }
            printf("\n");
        }
        CloseHandle(hp);
    }

    printf("\n[NtQueryVirtualMemory 0..10]\n");
    for (ULONG cls = 0; cls <= 10; cls++) {
        SIZE_T rl = 0;
        NTSTATUS st = pQVM(GetCurrentProcess(), (PVOID)GetModuleHandleA(NULL), cls, buf, 1024, &rl);
        if (st != (NTSTATUS)0xC0000003) {
            printf("  cls=%2lu st=0x%08lx ret=%zu\n", cls, (unsigned long)st, rl);
        }
    }

    return 0;
}
