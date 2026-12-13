/*
 * oracle_pass21.h: Oracle Pass 21 — Dedicated Anti-Cheat Parity Surface
 *   p21.dbg.*  Anti-Debug & Process/Thread Integrity (QIP/QIT/SIT/Close/SysDbg/QSI)
 *   p21.mem.*  Memory Forensics (QVM/SEC_IMAGE/RVM/WVM), Timers & KUSER_SHARED_DATA
 *   p21.peb.*  PEB/Ldr 3-List, x64 Syscall Stubs, DR0-7, VEH HW-Exceptions, BT, TEB
 *   p21.ac.*   NT Object Namespace, Cheat/Dbg Devices, SCM, Windows, Authenticode, FP
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass21_all()
 */

#ifndef _MSC_VER
#include <x86intrin.h>
#endif

#define P21_MISSING 0xDEADFEEDu
#define P21_N(a)    (sizeof(a) / sizeof((a)[0]))

#ifdef _MSC_VER
#define P21_NOINLINE __declspec(noinline)
#else
#define P21_NOINLINE __attribute__((noinline))
#endif

#ifndef _WIN64
static void p21_skip(const char *id, const char *reason)
{
    printf("%s\tSKIP\t-\t-\t%s\n", id, reason ? reason : "");
    fflush(stdout);
}
#endif

static void p21_init_ustr(TT_UNICODE_STRING *us, const WCHAR *s)
{
    size_t n = wcslen(s);
    us->Length = (USHORT)(n * sizeof(WCHAR));
    us->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    us->Buffer = (PWSTR)s;
}

static WCHAR p21_wlow(WCHAR c)
{
    return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + 32) : c;
}

static int p21_wstr_ieq_n(const WCHAR *a, size_t an, const WCHAR *b)
{
    size_t bn = wcslen(b);
    if (an != bn) return 0;
    for (size_t i = 0; i < bn; i++)
        if (p21_wlow(a[i]) != p21_wlow(b[i])) return 0;
    return 1;
}

static int p21_wstr_iprefix(const WCHAR *s, size_t sn, const WCHAR *pfx)
{
    size_t pn = wcslen(pfx);
    if (sn < pn) return 0;
    for (size_t i = 0; i < pn; i++)
        if (p21_wlow(s[i]) != p21_wlow(pfx[i])) return 0;
    return 1;
}

static int p21_wstr_isuffix(const WCHAR *s, size_t sn, const WCHAR *sfx)
{
    size_t xn = wcslen(sfx);
    if (sn < xn) return 0;
    for (size_t i = 0; i < xn; i++)
        if (p21_wlow(s[sn - xn + i]) != p21_wlow(sfx[i])) return 0;
    return 1;
}

static int p21_wstr_icontains(const WCHAR *s, size_t sn, const WCHAR *sub)
{
    size_t xn = wcslen(sub);
    if (xn == 0) return 1;
    if (sn < xn) return 0;
    for (size_t i = 0; i + xn <= sn; i++) {
        size_t j = 0;
        for (; j < xn; j++)
            if (p21_wlow(s[i + j]) != p21_wlow(sub[j])) break;
        if (j == xn) return 1;
    }
    return 0;
}

static int p21_is_drive_prefix(const WCHAR *s, size_t sn)
{
    return sn >= 3 &&
           ((s[0] >= L'A' && s[0] <= L'Z') || (s[0] >= L'a' && s[0] <= L'z')) &&
           s[1] == L':' && s[2] == L'\\';
}

/* ================================================================== Shared ABI Types */

typedef struct {
    USHORT      Length;
    USHORT      MaximumLength;
    const char *Buffer;
} P21_ANSI_STRING;

typedef struct {
    PVOID     TransferAddress;
    ULONG     ZeroBits;
    SIZE_T    MaximumStackSize;
    SIZE_T    CommittedStackSize;
    ULONG     SubSystemType;
    USHORT    SubSystemMinorVersion;
    USHORT    SubSystemMajorVersion;
    USHORT    MajorOperatingSystemVersion;
    USHORT    MinorOperatingSystemVersion;
    USHORT    ImageCharacteristics;
    USHORT    DllCharacteristics;
    USHORT    Machine;
    BOOLEAN   ImageContainsCode;
    UCHAR     ImageFlags;
    ULONG     LoaderFlags;
    ULONG     ImageFileSize;
    ULONG     CheckSum;
} P21_SECTION_IMAGE_INFORMATION;

typedef struct {
    ULONG DriveMap;
    UCHAR DriveType[32];
} P21_PROCESS_DEVICEMAP_QUERY;

typedef struct {
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER ExitTime;
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
} P21_KERNEL_USER_TIMES;

typedef struct {
    PVOID TebInformation;
    ULONG TebOffset;
    ULONG BytesToRead;
} P21_THREAD_TEB_INFORMATION;

typedef struct {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} P21_PROCESS_BASIC_INFORMATION;

typedef struct {
    LIST_ENTRY        InLoadOrderLinks;
    LIST_ENTRY        InMemoryOrderLinks;
    LIST_ENTRY        InInitializationOrderLinks;
    PVOID             DllBase;
    PVOID             EntryPoint;
    ULONG             SizeOfImage;
    TT_UNICODE_STRING FullDllName;
    TT_UNICODE_STRING BaseDllName;
    ULONG             Flags;
    USHORT            ObsoleteLoadCount;
    USHORT            TlsIndex;
    LIST_ENTRY        HashLinks;
    ULONG             TimeDateStamp;
} P21_LDR_ENTRY;

typedef struct {
    TT_UNICODE_STRING Name;
    TT_UNICODE_STRING TypeName;
} P21_OBJECT_DIRECTORY_INFORMATION;

typedef struct {
    DWORD   cbStruct;
    LPCWSTR pcwszFilePath;
    HANDLE  hFile;
    GUID   *pgKnownSubject;
} P21_WINTRUST_FILE_INFO;

typedef struct {
    DWORD   cbStruct;
    LPVOID  pPolicyCallbackData;
    LPVOID  pSIPClientData;
    DWORD   dwUIChoice;
    DWORD   fdwRevocationChecks;
    DWORD   dwUnionChoice;
    union {
        P21_WINTRUST_FILE_INFO *pFile;
        LPVOID                  pCatalog;
        LPVOID                  pBlob;
        LPVOID                  pSgnr;
        LPVOID                  pCert;
    } u;
    DWORD   dwStateAction;
    HANDLE  hWVTStateData;
    WCHAR  *pwszURLReference;
    DWORD   dwProvFlags;
    DWORD   dwUIContext;
    LPVOID  pSignatureSettings;
} P21_WINTRUST_DATA;

typedef NTSTATUS (NTAPI *fn_p21_NtQueryInfoProc)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p21_NtQueryInfoThr)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p21_NtSetInfoThr)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_p21_NtQuerySysInfo)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p21_NtClose)(HANDLE);
typedef NTSTATUS (NTAPI *fn_p21_NtSystemDebugControl)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p21_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *fn_p21_NtReadVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *fn_p21_NtWriteVirtualMemory)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (NTAPI *fn_p21_NtCreateSection)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *,
                                                 PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (NTAPI *fn_p21_NtMapViewOfSection)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T,
                                                    PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_p21_NtUnmapViewOfSection)(HANDLE, PVOID);
typedef NTSTATUS (NTAPI *fn_p21_NtQuerySystemTime)(PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *fn_p21_NtQueryPerformanceCounter)(PLARGE_INTEGER, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *fn_p21_LdrGetDllHandle)(PWSTR, PULONG, TT_UNICODE_STRING *, PVOID *);
typedef NTSTATUS (NTAPI *fn_p21_LdrGetProcedureAddress)(PVOID, P21_ANSI_STRING *, ULONG, PVOID *);
typedef NTSTATUS (NTAPI *fn_p21_NtGetContextThread)(HANDLE, PCONTEXT);
typedef USHORT   (NTAPI *fn_p21_RtlCaptureStackBackTrace)(ULONG, ULONG, PVOID *, PULONG);
typedef NTSTATUS (NTAPI *fn_p21_NtOpenDirectoryObject)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *);
typedef NTSTATUS (NTAPI *fn_p21_NtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_p21_NtOpenFile)(PHANDLE, ACCESS_MASK, TT_OBJECT_ATTRIBUTES *,
                                            TT_IO_STATUS_BLOCK *, ULONG, ULONG);

/* ================================================================== 1. p21.dbg.* */

typedef struct {
    HANDLE ready_ev;
    HANDLE stop_ev;
    DWORD  tid;
    uintptr_t teb;
    uintptr_t cid_pid;
    uintptr_t cid_tid;
} P21_WORKER_CTX;

static DWORD WINAPI p21_worker_proc(LPVOID param)
{
    P21_WORKER_CTX *ctx = (P21_WORKER_CTX *)param;
    if (ctx) {
#ifdef _WIN64
        ctx->teb     = read_teb_ptr(0x30u);
        ctx->cid_pid = read_teb_ptr(0x40u);
        ctx->cid_tid = read_teb_ptr(0x48u);
#else
        ctx->teb     = read_teb_ptr(0x18u);
        ctx->cid_pid = read_teb_ptr(0x20u);
        ctx->cid_tid = read_teb_ptr(0x24u);
#endif
        ctx->tid = GetCurrentThreadId();
        if (ctx->ready_ev) SetEvent(ctx->ready_ev);
        if (ctx->stop_ev)  WaitForSingleObject(ctx->stop_ev, 2000);
    }
    return 0;
}

static P21_NOINLINE void p21_dbg_probes(void)
{
    fn_p21_NtQueryInfoProc      pQIP    = (fn_p21_NtQueryInfoProc)gpa("ntdll.dll", "NtQueryInformationProcess");
    fn_p21_NtQueryInfoThr       pQIT    = (fn_p21_NtQueryInfoThr)gpa("ntdll.dll", "NtQueryInformationThread");
    fn_p21_NtSetInfoThr         pSIT    = (fn_p21_NtSetInfoThr)gpa("ntdll.dll", "NtSetInformationThread");
    fn_p21_NtQuerySysInfo       pQSI    = (fn_p21_NtQuerySysInfo)gpa("ntdll.dll", "NtQuerySystemInformation");
    fn_p21_NtClose              pClose  = (fn_p21_NtClose)gpa("ntdll.dll", "NtClose");
    fn_p21_NtSystemDebugControl pSysDbg = (fn_p21_NtSystemDebugControl)gpa("ntdll.dll", "NtSystemDebugControl");

    /* --- 1A. NtQueryInformationProcess (21 probes) --- */
    PROBE_BEGIN("p21.dbg.qip.debug_port");
        ULONG_PTR port = (ULONG_PTR)0x55AAu; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 7 /* ProcessDebugPort */, &port, sizeof(port), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "z=%d rl=%lu", port == 0, (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.debug_port_small");
        USHORT s = 0; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 7, &s, sizeof(s), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.debug_obj");
        HANDLE h = (HANDLE)(uintptr_t)0x55AAu; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 30 /* ProcessDebugObjectHandle */, &h, sizeof(h), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.debug_obj_small");
        USHORT s = 0; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 30, &s, sizeof(s), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.debug_flags");
        ULONG f = 0xDEADu, rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 31 /* ProcessDebugFlags */, &f, sizeof(f), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "val=%lu rl=%lu", (unsigned long)f, (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.debug_flags_small");
        USHORT s = 0; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 31, &s, sizeof(s), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.protection");
        UCHAR prot = 0xFFu; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 61 /* ProcessProtectionInformation */, &prot, sizeof(prot), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "val=0x%x rl=%lu", (unsigned)prot, (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.protection_small");
        UCHAR prot = 0; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 61, &prot, 0, &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.image_info");
        P21_SECTION_IMAGE_INFORMATION sii; memset(&sii, 0, sizeof(sii));
        ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 37 /* ProcessImageInformation */, &sii, sizeof(sii), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu mach=0x%x sub=%lu code=%u",
                 (unsigned long)rl, (unsigned)sii.Machine, (unsigned long)sii.SubSystemType, (unsigned)sii.ImageContainsCode);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.image_info_small");
        ULONG dummy[2] = {0, 0}; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 37, dummy, sizeof(dummy), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.image_filename");
        static unsigned char buf[2048];
        memset(buf, 0, sizeof(buf));
        ULONG rl = 0;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 27 /* ProcessImageFileName */, buf, sizeof(buf), &rl) : P21_MISSING;
        const TT_UNICODE_STRING *us = (const TT_UNICODE_STRING *)buf;
        size_t nc = (us->Buffer && us->Length) ? (size_t)(us->Length / sizeof(WCHAR)) : 0;
        int is_dev = nc ? p21_wstr_iprefix(us->Buffer, nc, L"\\Device\\") : 0;
        int is_exe = nc ? p21_wstr_isuffix(us->Buffer, nc, L".exe") : 0;
        snprintf(_extra, sizeof(_extra), "dev=%d exe=%d nonemp=%d", is_dev, is_exe, nc > 0);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.image_filename_small");
        ULONG rl = 0;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 27, NULL, 0, &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl_gt=%d", rl > sizeof(TT_UNICODE_STRING));
    PROBE_END();

    {
        WCHAR mod_path[MAX_PATH];
        DWORD ml = GetModuleFileNameW(NULL, mod_path, MAX_PATH);
        PROBE_BEGIN("p21.dbg.qip.image_filename_win32");
            static unsigned char buf[2048];
            memset(buf, 0, sizeof(buf));
            ULONG rl = 0;
            _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 43 /* ProcessImageFileNameWin32 */, buf, sizeof(buf), &rl) : P21_MISSING;
            const TT_UNICODE_STRING *us = (const TT_UNICODE_STRING *)buf;
            size_t nc = (us->Buffer && us->Length) ? (size_t)(us->Length / sizeof(WCHAR)) : 0;
            int drv = nc ? p21_is_drive_prefix(us->Buffer, nc) : 0;
            int eq = (nc && ml > 0) ? p21_wstr_ieq_n(us->Buffer, nc, mod_path) : 0;
            snprintf(_extra, sizeof(_extra), "drv=%d eq=%d", drv, eq);
        PROBE_END();
    }

    PROBE_BEGIN("p21.dbg.qip.image_filename_win32_small");
        ULONG rl = 0;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 43, NULL, 0, &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl_gt=%d", rl > sizeof(TT_UNICODE_STRING));
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.wow64_ptr");
        ULONG_PTR w = (ULONG_PTR)0x55AAu; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 26 /* ProcessWow64Information */, &w, sizeof(w), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "nz=%d rl=%lu", w != 0, (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.wow64_len4");
        ULONG w4 = 0x55AAu; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 26, &w4, 4, &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.device_map");
        P21_PROCESS_DEVICEMAP_QUERY dm; memset(&dm, 0, sizeof(dm));
        ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 23 /* ProcessDeviceMap */, &dm, sizeof(dm), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "has_c=%d rl=%lu", (dm.DriveMap & (1u << 2)) != 0, (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.device_map_small");
        ULONG d4 = 0; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 23, &d4, sizeof(d4), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.handle_count");
        ULONG hc = 0, rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 20 /* ProcessHandleCount */, &hc, sizeof(hc), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "gt0=%d rl=%lu", hc > 0, (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.cookie");
        ULONG c1 = 0, c2 = 0, rl1 = 0xDEADu, rl2 = 0xDEADu;
        NTSTATUS s1 = pQIP ? pQIP(GetCurrentProcess(), 36 /* ProcessCookie */, &c1, sizeof(c1), &rl1) : (NTSTATUS)P21_MISSING;
        NTSTATUS s2 = pQIP ? pQIP(GetCurrentProcess(), 36, &c2, sizeof(c2), &rl2) : (NTSTATUS)P21_MISSING;
        _ret = (uint32_t)s1;
        snprintf(_extra, sizeof(_extra), "nz=%d stable=%d rl=%lu", c1 != 0, (s1 == 0 && s2 == 0 && c1 == c2), (unsigned long)rl1);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qip.cookie_small");
        USHORT s = 0; ULONG rl = 0xDEADu;
        _ret = pQIP ? (uint32_t)pQIP(GetCurrentProcess(), 36, &s, sizeof(s), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    /* --- 1B. ThreadHideFromDebugger & NtQueryInformationThread on worker (14 probes) --- */
    {
        P21_WORKER_CTX wctx; memset(&wctx, 0, sizeof(wctx));
        wctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        wctx.stop_ev  = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE hThr = CreateThread(NULL, 0, p21_worker_proc, &wctx, 0, NULL);
        if (hThr && wctx.ready_ev) WaitForSingleObject(wctx.ready_ev, 2000);

        PROBE_BEGIN("p21.dbg.qit.hide_before");
            BOOLEAN hid = 0xFFu; ULONG rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 17 /* ThreadHideFromDebugger */, &hid, sizeof(hid), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "val=%u rl=%lu", (unsigned)hid, (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.sit.hide_badlen");
            ULONG dummy = 1;
            _ret = (pSIT && hThr) ? (uint32_t)pSIT(hThr, 17, &dummy, sizeof(dummy)) : P21_MISSING;
        PROBE_END();

        PROBE_BEGIN("p21.dbg.sit.hide_badhandle");
            _ret = pSIT ? (uint32_t)pSIT(g_bogus_h, 17, NULL, 0) : P21_MISSING;
        PROBE_END();

        PROBE_BEGIN("p21.dbg.sit.hide_ok");
            _ret = (pSIT && hThr) ? (uint32_t)pSIT(hThr, 17, NULL, 0) : P21_MISSING;
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.hide_after");
            BOOLEAN hid = 0; ULONG rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 17, &hid, sizeof(hid), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "val=%u rl=%lu", (unsigned)hid, (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.hide_len0");
            BOOLEAN hid = 0; ULONG rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 17, &hid, 0, &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.win32_start");
            PVOID sa = NULL; ULONG rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 9 /* ThreadQuerySetWin32StartAddress */, &sa, sizeof(sa), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "match=%d rl=%lu", sa == (PVOID)(uintptr_t)p21_worker_proc, (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.win32_start_small");
            USHORT s = 0; ULONG rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 9, &s, sizeof(s), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.io_pending");
            ULONG iop = 0xDEADu, rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 16 /* ThreadIsIoPending */, &iop, sizeof(iop), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "val=%lu rl=%lu", (unsigned long)iop, (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.io_pending_small");
            USHORT s = 0; ULONG rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 16, &s, sizeof(s), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.times");
            P21_KERNEL_USER_TIMES t; memset(&t, 0, sizeof(t));
            ULONG rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 1 /* ThreadTimes */, &t, sizeof(t), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "c_gt0=%d ex0=%d rl=%lu",
                     t.CreateTime.QuadPart > 0, t.ExitTime.QuadPart == 0, (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.times_small");
            ULONG d[2] = {0, 0}; ULONG rl = 0xDEADu;
            _ret = (pQIT && hThr) ? (uint32_t)pQIT(hThr, 1, d, sizeof(d), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.teb_info");
            uintptr_t out_self = 0;
#ifdef _WIN64
            ULONG self_off = 0x30u;
#else
            ULONG self_off = 0x18u;
#endif
            uintptr_t my_teb = read_teb_ptr(self_off);
            P21_THREAD_TEB_INFORMATION ti;
            ti.TebInformation = &out_self;
            ti.TebOffset      = self_off;
            ti.BytesToRead    = sizeof(out_self);
            ULONG rl = 0xDEADu;
            _ret = pQIT ? (uint32_t)pQIT(GetCurrentThread(), 26 /* ThreadTebInformation */, &ti, sizeof(ti), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "match=%d rl=%lu", out_self == my_teb, (unsigned long)rl);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qit.teb_info_small");
            ULONG d = 0, rl = 0xDEADu;
            _ret = pQIT ? (uint32_t)pQIT(GetCurrentThread(), 26, &d, sizeof(d), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
        PROBE_END();

        if (wctx.stop_ev) SetEvent(wctx.stop_ev);
        if (hThr) { WaitForSingleObject(hThr, 2000); CloseHandle(hThr); }
        if (wctx.ready_ev) CloseHandle(wctx.ready_ev);
        if (wctx.stop_ev)  CloseHandle(wctx.stop_ev);
    }

    /* --- 1C. NtClose / Protected Handle / NtSystemDebugControl / Basic Anti-Debug (13 probes) --- */
    PROBE_BEGIN("p21.dbg.close.invalid_no_exc");
        _ret = pClose ? (uint32_t)pClose((HANDLE)(ULONG_PTR)0xDEADBEEFu) : P21_MISSING;
    PROBE_END();

    {
        HANDLE hProt = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (hProt) SetHandleInformation(hProt, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
        PROBE_BEGIN("p21.dbg.close.protected_nt");
            _ret = (pClose && hProt) ? (uint32_t)pClose(hProt) : P21_MISSING;
        PROBE_END();
        PROBE_BEGIN("p21.dbg.close.protected_win32");
            _ret = hProt ? (uint32_t)(CloseHandle(hProt) ? 1u : 0u) : P21_MISSING;
        PROBE_END();
        if (hProt) {
            SetHandleInformation(hProt, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            CloseHandle(hProt);
        }
    }

    PROBE_BEGIN("p21.dbg.sysdbg.cmd0");
        _ret = pSysDbg ? (uint32_t)pSysDbg(0, NULL, 0, NULL, 0, NULL) : P21_MISSING;
    PROBE_END();

    PROBE_BEGIN("p21.dbg.sysdbg.cmd29");
        _ret = pSysDbg ? (uint32_t)pSysDbg(29, NULL, 0, NULL, 0, NULL) : P21_MISSING;
    PROBE_END();

    PROBE_BEGIN("p21.dbg.api.is_debugger_present");
        _ret = (uint32_t)(IsDebuggerPresent() ? 1u : 0u);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.api.check_remote_self");
        BOOL rem = TRUE;
        BOOL ok = CheckRemoteDebuggerPresent(GetCurrentProcess(), &rem);
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "rem=%d", rem ? 1 : 0);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.api.check_remote_null");
        _ret = CheckRemoteDebuggerPresent(GetCurrentProcess(), NULL) ? 1u : 0u;
    PROBE_END();

    PROBE_BEGIN("p21.dbg.api.check_remote_badh");
        BOOL rem = TRUE;
        _ret = CheckRemoteDebuggerPresent(g_bogus_h, &rem) ? 1u : 0u;
    PROBE_END();

    {
#ifdef _WIN64
        uintptr_t peb = read_teb_ptr(0x60u);
        const size_t ngf_off = 0xBCu;
#else
        uintptr_t peb = read_teb_ptr(0x30u);
        const size_t ngf_off = 0x68u;
#endif
        PROBE_BEGIN("p21.dbg.peb.being_debugged");
            unsigned char bd = peb ? *(const unsigned char *)(peb + 2u) : 0xFFu;
            _ret = (uint32_t)bd;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.peb.nt_global_flag");
            ULONG ngf = peb ? *(const ULONG *)(peb + ngf_off) : 0xFFFFFFFFu;
            _ret = ((ngf & 0x70u) == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "dbg_bits=0x%lx", (unsigned long)(ngf & 0x70u));
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    PROBE_BEGIN("p21.dbg.heap.validate_proc");
        _ret = HeapValidate(GetProcessHeap(), 0, NULL) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.heap.query_compat");
        ULONG compat = 0xDEADu; SIZE_T rl = 0;
        BOOL ok = HeapQueryInformation(GetProcessHeap(), HeapCompatibilityInformation, &compat, sizeof(compat), &rl);
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "valid=%d rl=%lu", compat <= 2u, (unsigned long)rl);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- 1D. NtQuerySystemInformation Security/CI Classes (9 probes) --- */
    PROBE_BEGIN("p21.dbg.qsi.code_integrity");
        struct { ULONG Length; ULONG CodeIntegrityOptions; } ci = { 8u, 0xDEADu };
        ULONG rl = 0xDEADu;
        _ret = pQSI ? (uint32_t)pQSI(103 /* SystemCodeIntegrityInformation */, &ci, sizeof(ci), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "opts=0x%lx rl=%lu", (unsigned long)ci.CodeIntegrityOptions, (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qsi.code_integrity_badlen");
        ULONG d4 = 8u, rl = 0xDEADu;
        _ret = pQSI ? (uint32_t)pQSI(103, &d4, sizeof(d4), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qsi.code_integrity_structlen0");
        struct { ULONG Length; ULONG CodeIntegrityOptions; } ci = { 0u, 0u };
        ULONG rl = 0xDEADu;
        _ret = pQSI ? (uint32_t)pQSI(103, &ci, sizeof(ci), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    {
        ULONG mod_need = 0;
        PROBE_BEGIN("p21.dbg.qsi.modules_small");
            unsigned char small[16]; memset(small, 0, sizeof(small));
            ULONG rl = 0;
            _ret = pQSI ? (uint32_t)pQSI(11 /* SystemModuleInformation */, small, sizeof(small), &rl) : P21_MISSING;
            mod_need = rl;
            snprintf(_extra, sizeof(_extra), "rl_gt16=%d", rl > 16u);
        PROBE_END();

        PROBE_BEGIN("p21.dbg.qsi.modules_full");
            ULONG sz = (mod_need > 16u && mod_need < 16u * 1024u * 1024u) ? (mod_need + 8192u) : 65536u;
            unsigned char *mbuf = (unsigned char *)calloc(1, sz);
            ULONG rl = 0, cnt = 0;
            if (pQSI && mbuf) {
                _ret = (uint32_t)pQSI(11, mbuf, sz, &rl);
                cnt = *(ULONG *)mbuf;
            } else {
                _ret = P21_MISSING;
            }
            free(mbuf);
            snprintf(_extra, sizeof(_extra), "gt0=%d", cnt > 0);
        PROBE_END();
    }

    PROBE_BEGIN("p21.dbg.qsi.boot_env");
        struct { GUID BootId; ULONG FirmwareType; ULONG Pad; ULONGLONG BootFlags; } be;
        memset(&be, 0, sizeof(be));
        ULONG rl = 0xDEADu;
        _ret = pQSI ? (uint32_t)pQSI(90 /* SystemBootEnvironmentInformation */, &be, sizeof(be), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "fw_ok=%d rl=%lu", (be.FirmwareType == 1u || be.FirmwareType == 2u), (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qsi.boot_env_small");
        ULONG d4 = 0, rl = 0xDEADu;
        _ret = pQSI ? (uint32_t)pQSI(90, &d4, sizeof(d4), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qsi.secure_boot");
        struct { BOOLEAN Enabled; BOOLEAN Capable; } sb = { 0xFFu, 0xFFu };
        ULONG rl = 0xDEADu;
        _ret = pQSI ? (uint32_t)pQSI(145 /* SystemSecureBootInformation */, &sb, sizeof(sb), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "valid=%d rl=%lu", (sb.Enabled <= 1u && sb.Capable <= 1u), (unsigned long)rl);
    PROBE_END();

    PROBE_BEGIN("p21.dbg.qsi.secure_boot_small");
        BOOLEAN b = 0; ULONG rl = 0xDEADu;
        _ret = pQSI ? (uint32_t)pQSI(145, &b, 1u, &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();
}

/* ================================================================== 2. p21.mem.* */

static void probe_pass21_all(void); /* forward decl for .text address check */

static int64_t p21_read_ksystem_time(const volatile unsigned char *p)
{
    for (int i = 0; i < 64; i++) {
        int32_t  h1 = *(const volatile int32_t *)(p + 4);
        uint32_t lo = *(const volatile uint32_t *)(p + 0);
        int32_t  h2 = *(const volatile int32_t *)(p + 8);
        if (h1 == h2) return ((int64_t)h1 << 32) | (int64_t)lo;
    }
    return 0;
}

static P21_NOINLINE void p21_mem_probes(void)
{
    fn_p21_NtQueryVirtualMemory      pQVM  = (fn_p21_NtQueryVirtualMemory)gpa("ntdll.dll", "NtQueryVirtualMemory");
    fn_p21_NtReadVirtualMemory       pRVM  = (fn_p21_NtReadVirtualMemory)gpa("ntdll.dll", "NtReadVirtualMemory");
    fn_p21_NtWriteVirtualMemory      pWVM  = (fn_p21_NtWriteVirtualMemory)gpa("ntdll.dll", "NtWriteVirtualMemory");
    fn_p21_NtCreateSection           pCSec = (fn_p21_NtCreateSection)gpa("ntdll.dll", "NtCreateSection");
    fn_p21_NtMapViewOfSection        pMView = (fn_p21_NtMapViewOfSection)gpa("ntdll.dll", "NtMapViewOfSection");
    fn_p21_NtUnmapViewOfSection      pUView = (fn_p21_NtUnmapViewOfSection)gpa("ntdll.dll", "NtUnmapViewOfSection");
    fn_p21_NtClose                   pClose = (fn_p21_NtClose)gpa("ntdll.dll", "NtClose");
    fn_p21_NtQuerySystemTime         pQST  = (fn_p21_NtQuerySystemTime)gpa("ntdll.dll", "NtQuerySystemTime");
    fn_p21_NtQueryPerformanceCounter pQPC  = (fn_p21_NtQueryPerformanceCounter)gpa("ntdll.dll", "NtQueryPerformanceCounter");
    typedef BOOL (WINAPI *fn_QueryUnbiasedInterruptTime)(PULONGLONG);
    fn_QueryUnbiasedInterruptTime pQUIT = (fn_QueryUnbiasedInterruptTime)gpa("kernel32.dll", "QueryUnbiasedInterruptTime");

    HMODULE hSelf  = GetModuleHandleW(NULL);
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
#ifdef _WIN64
    PVOID kern_addr = (PVOID)(uintptr_t)0x800000000000ULL;
#else
    PVOID kern_addr = (PVOID)(uintptr_t)0xFFFF0000u;
#endif

    /* Temp file for file-backed MapViewOfFile & non-PE SEC_IMAGE test */
    WCHAR map_path[MAX_PATH];
    swprintf(map_path, P21_N(map_path), L"%ls\\tt_p21_map_%lu.bin", g_tmp_dir, (unsigned long)GetCurrentProcessId());
    {
        HANDLE hf = CreateFileW(map_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            static unsigned char z4k[4096];
            memcpy(z4k, "P21MAPDATA", 10);
            DWORD w = 0; WriteFile(hf, z4k, sizeof(z4k), &w, NULL);
            CloseHandle(hf);
        }
    }

    /* --- 2A. NtQueryVirtualMemory MBI + MappedFilename (18 probes) --- */
    PROBE_BEGIN("p21.mem.qvm.exe_hdr_mbi");
        MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
        SIZE_T rl = 0;
        _ret = pQVM ? (uint32_t)pQVM(GetCurrentProcess(), hSelf, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "ty=0x%lx st=0x%lx pr=0x%lx ap=0x%lx ab=%d",
                 (unsigned long)mbi.Type, (unsigned long)mbi.State,
                 (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect,
                 mbi.AllocationBase == (PVOID)hSelf);
    PROBE_END();

    PROBE_BEGIN("p21.mem.qvm.exe_text_mbi");
        MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
        SIZE_T rl = 0;
        _ret = pQVM ? (uint32_t)pQVM(GetCurrentProcess(), (PVOID)(uintptr_t)probe_pass21_all, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "ty=0x%lx pr=0x%lx ap=0x%lx ab=%d",
                 (unsigned long)mbi.Type, (unsigned long)mbi.Protect,
                 (unsigned long)mbi.AllocationProtect, mbi.AllocationBase == (PVOID)hSelf);
    PROBE_END();

    PROBE_BEGIN("p21.mem.qvm.exe_name");
        static unsigned char buf[2048]; memset(buf, 0, sizeof(buf));
        SIZE_T rl = 0;
        _ret = pQVM ? (uint32_t)pQVM(GetCurrentProcess(), hSelf, 2 /* MemoryMappedFilenameInformation */, buf, sizeof(buf), &rl) : P21_MISSING;
        const TT_UNICODE_STRING *us = (const TT_UNICODE_STRING *)buf;
        size_t nc = (us->Buffer && us->Length) ? (size_t)(us->Length / sizeof(WCHAR)) : 0;
        snprintf(_extra, sizeof(_extra), "dev=%d exe=%d",
                 nc ? p21_wstr_iprefix(us->Buffer, nc, L"\\Device\\") : 0,
                 nc ? p21_wstr_isuffix(us->Buffer, nc, L".exe") : 0);
    PROBE_END();

    PROBE_BEGIN("p21.mem.qvm.ntdll_mbi");
        MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
        SIZE_T rl = 0;
        _ret = (pQVM && hNtdll) ? (uint32_t)pQVM(GetCurrentProcess(), hNtdll, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "ty=0x%lx pr=0x%lx ap=0x%lx ab=%d",
                 (unsigned long)mbi.Type, (unsigned long)mbi.Protect,
                 (unsigned long)mbi.AllocationProtect, mbi.AllocationBase == (PVOID)hNtdll);
    PROBE_END();

    PROBE_BEGIN("p21.mem.qvm.ntdll_name");
        static unsigned char buf[2048]; memset(buf, 0, sizeof(buf));
        SIZE_T rl = 0;
        _ret = (pQVM && hNtdll) ? (uint32_t)pQVM(GetCurrentProcess(), hNtdll, 2, buf, sizeof(buf), &rl) : P21_MISSING;
        const TT_UNICODE_STRING *us = (const TT_UNICODE_STRING *)buf;
        size_t nc = (us->Buffer && us->Length) ? (size_t)(us->Length / sizeof(WCHAR)) : 0;
        snprintf(_extra, sizeof(_extra), "ntdll=%d", nc ? p21_wstr_isuffix(us->Buffer, nc, L"ntdll.dll") : 0);
    PROBE_END();

    {
        PVOID priv = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        PROBE_BEGIN("p21.mem.qvm.priv_mbi");
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T rl = 0;
            _ret = (pQVM && priv) ? (uint32_t)pQVM(GetCurrentProcess(), priv, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "ty=0x%lx st=0x%lx pr=0x%lx ap=0x%lx",
                     (unsigned long)mbi.Type, (unsigned long)mbi.State,
                     (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
        PROBE_END();

        PROBE_BEGIN("p21.mem.qvm.priv_name");
            static unsigned char buf[512]; SIZE_T rl = 0;
            _ret = (pQVM && priv) ? (uint32_t)pQVM(GetCurrentProcess(), priv, 2, buf, sizeof(buf), &rl) : P21_MISSING;
        PROBE_END();

        PROBE_BEGIN("p21.mem.qvm.priv_reprot_allocprot");
            DWORD oldp = 0;
            BOOL vp = priv ? VirtualProtect(priv, 4096, PAGE_READONLY, &oldp) : FALSE;
            SetLastError(GLE_SENTINEL);
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T rl = 0;
            _ret = (pQVM && priv && vp) ? (uint32_t)pQVM(GetCurrentProcess(), priv, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "old=0x%lx pr=0x%lx ap=0x%lx",
                     (unsigned long)oldp, (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
        PROBE_END();

        if (priv) VirtualFree(priv, 0, MEM_RELEASE);
    }

    {
        HANDLE hf = CreateFileW(map_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE hm = (hf != INVALID_HANDLE_VALUE) ? CreateFileMappingW(hf, NULL, PAGE_READONLY, 0, 0, NULL) : NULL;
        PVOID  mv = hm ? MapViewOfFile(hm, FILE_MAP_READ, 0, 0, 0) : NULL;

        PROBE_BEGIN("p21.mem.qvm.filemap_mbi");
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T rl = 0;
            _ret = (pQVM && mv) ? (uint32_t)pQVM(GetCurrentProcess(), mv, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "ty=0x%lx st=0x%lx pr=0x%lx ap=0x%lx",
                     (unsigned long)mbi.Type, (unsigned long)mbi.State,
                     (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
        PROBE_END();

        PROBE_BEGIN("p21.mem.qvm.filemap_name");
            static unsigned char buf[2048]; memset(buf, 0, sizeof(buf));
            SIZE_T rl = 0;
            _ret = (pQVM && mv) ? (uint32_t)pQVM(GetCurrentProcess(), mv, 2, buf, sizeof(buf), &rl) : P21_MISSING;
            const TT_UNICODE_STRING *us = (const TT_UNICODE_STRING *)buf;
            size_t nc = (us->Buffer && us->Length) ? (size_t)(us->Length / sizeof(WCHAR)) : 0;
            snprintf(_extra, sizeof(_extra), "dev=%d tag=%d",
                     nc ? p21_wstr_iprefix(us->Buffer, nc, L"\\Device\\") : 0,
                     nc ? p21_wstr_icontains(us->Buffer, nc, L"tt_p21_map_") : 0);
        PROBE_END();

        PROBE_BEGIN("p21.mem.qvm.filemap_name_small");
            unsigned char small[16]; SIZE_T rl = 0;
            _ret = (pQVM && mv) ? (uint32_t)pQVM(GetCurrentProcess(), mv, 2, small, sizeof(small), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "rl_gt16=%d", rl > 16u);
        PROBE_END();

        if (mv) UnmapViewOfFile(mv);
        if (hm) CloseHandle(hm);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    {
        HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        PVOID  mv = hm ? MapViewOfFile(hm, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) : NULL;

        PROBE_BEGIN("p21.mem.qvm.pfmap_mbi");
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T rl = 0;
            _ret = (pQVM && mv) ? (uint32_t)pQVM(GetCurrentProcess(), mv, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "ty=0x%lx st=0x%lx pr=0x%lx",
                     (unsigned long)mbi.Type, (unsigned long)mbi.State, (unsigned long)mbi.Protect);
        PROBE_END();

        PROBE_BEGIN("p21.mem.qvm.pfmap_name");
            static unsigned char buf[512]; SIZE_T rl = 0;
            _ret = (pQVM && mv) ? (uint32_t)pQVM(GetCurrentProcess(), mv, 2, buf, sizeof(buf), &rl) : P21_MISSING;
        PROBE_END();

        if (mv) UnmapViewOfFile(mv);
        if (hm) CloseHandle(hm);
    }

    PROBE_BEGIN("p21.mem.qvm.free_null");
        MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
        SIZE_T rl = 0;
        _ret = pQVM ? (uint32_t)pQVM(GetCurrentProcess(), NULL, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "ty=0x%lx st=0x%lx pr=0x%lx",
                 (unsigned long)mbi.Type, (unsigned long)mbi.State, (unsigned long)mbi.Protect);
    PROBE_END();

    PROBE_BEGIN("p21.mem.qvm.kernel_addr");
        MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
        SIZE_T rl = 0;
        _ret = pQVM ? (uint32_t)pQVM(GetCurrentProcess(), kern_addr, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
    PROBE_END();

    PROBE_BEGIN("p21.mem.qvm.name_null_addr");
        static unsigned char buf[256]; SIZE_T rl = 0;
        _ret = pQVM ? (uint32_t)pQVM(GetCurrentProcess(), NULL, 2, buf, sizeof(buf), &rl) : P21_MISSING;
    PROBE_END();

    PROBE_BEGIN("p21.mem.qvm.name_kernel_addr");
        static unsigned char buf[256]; SIZE_T rl = 0;
        _ret = pQVM ? (uint32_t)pQVM(GetCurrentProcess(), kern_addr, 2, buf, sizeof(buf), &rl) : P21_MISSING;
    PROBE_END();

    PROBE_BEGIN("p21.mem.qvm.bad_mbi_size");
        ULONG d4 = 0; SIZE_T rl = 0;
        _ret = pQVM ? (uint32_t)pQVM(GetCurrentProcess(), hSelf, 0, &d4, sizeof(d4), &rl) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "rl=%lu", (unsigned long)rl);
    PROBE_END();

    /* --- 2B. SEC_IMAGE Section + VirtualProtect AllocationProtect + Remap (12 probes) --- */
    {
        WCHAR ntdll_path[MAX_PATH]; ntdll_path[0] = 0;
        if (hNtdll) GetModuleFileNameW(hNtdll, ntdll_path, MAX_PATH);
        HANDLE hf = ntdll_path[0]
            ? CreateFileW(ntdll_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL)
            : INVALID_HANDLE_VALUE;
        HANDLE hSec = NULL;
        PVOID  base1 = NULL;
        SIZE_T view_sz = 0;

        PROBE_BEGIN("p21.mem.secimg.create");
            _ret = (pCSec && hf != INVALID_HANDLE_VALUE)
                ? (uint32_t)pCSec(&hSec, SECTION_MAP_READ | SECTION_MAP_EXECUTE | SECTION_QUERY,
                                  NULL, NULL, PAGE_READONLY, 0x01000000u /* SEC_IMAGE */, hf)
                : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "h=%d", hSec != NULL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.map1");
            NTSTATUS st = (pMView && hSec)
                ? pMView(hSec, GetCurrentProcess(), &base1, 0, 0, NULL, &view_sz, 2 /* ViewUnmap */, 0, PAGE_READONLY)
                : (NTSTATUS)P21_MISSING;
            /* Normalize STATUS_IMAGE_NOT_AT_BASE (0x40000003) vs STATUS_SUCCESS (0): both succeed */
            _ret = (st == 0 || (uint32_t)st == 0x40000003u) ? 1u : (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "nz=%d sz_gt0=%d", base1 != NULL, view_sz > 0);
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.mbi_hdr");
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T rl = 0;
            _ret = (pQVM && base1) ? (uint32_t)pQVM(GetCurrentProcess(), base1, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "ty=0x%lx pr=0x%lx ap=0x%lx",
                     (unsigned long)mbi.Type, (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.mbi_code");
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T rl = 0;
            PVOID code_p = base1 ? (PVOID)((BYTE *)base1 + 0x1000u) : NULL;
            _ret = (pQVM && code_p) ? (uint32_t)pQVM(GetCurrentProcess(), code_p, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "ty=0x%lx pr=0x%lx ap=0x%lx",
                     (unsigned long)mbi.Type, (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.vprot_preserves_alloc");
            PVOID code_p = base1 ? (PVOID)((BYTE *)base1 + 0x1000u) : NULL;
            DWORD oldp = 0;
            BOOL vp = code_p ? VirtualProtect(code_p, 4096, PAGE_EXECUTE_READWRITE, &oldp) : FALSE;
            SetLastError(GLE_SENTINEL);
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T rl = 0;
            _ret = (pQVM && code_p && vp) ? (uint32_t)pQVM(GetCurrentProcess(), code_p, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "old=0x%lx pr=0x%lx ap=0x%lx",
                     (unsigned long)oldp, (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.vprot_restore");
            PVOID code_p = base1 ? (PVOID)((BYTE *)base1 + 0x1000u) : NULL;
            DWORD oldp = 0;
            BOOL vp = code_p ? VirtualProtect(code_p, 4096, PAGE_EXECUTE_READ, &oldp) : FALSE;
            SetLastError(GLE_SENTINEL);
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            SIZE_T rl = 0;
            _ret = (pQVM && code_p && vp) ? (uint32_t)pQVM(GetCurrentProcess(), code_p, 0, &mbi, sizeof(mbi), &rl) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "old=0x%lx pr=0x%lx ap=0x%lx",
                     (unsigned long)oldp, (unsigned long)mbi.Protect, (unsigned long)mbi.AllocationProtect);
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.name");
            static unsigned char buf[2048]; memset(buf, 0, sizeof(buf));
            SIZE_T rl = 0;
            _ret = (pQVM && base1) ? (uint32_t)pQVM(GetCurrentProcess(), base1, 2, buf, sizeof(buf), &rl) : P21_MISSING;
            const TT_UNICODE_STRING *us = (const TT_UNICODE_STRING *)buf;
            size_t nc = (us->Buffer && us->Length) ? (size_t)(us->Length / sizeof(WCHAR)) : 0;
            snprintf(_extra, sizeof(_extra), "ntdll=%d", nc ? p21_wstr_isuffix(us->Buffer, nc, L"ntdll.dll") : 0);
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.unmap1");
            _ret = (pUView && base1) ? (uint32_t)pUView(GetCurrentProcess(), base1) : P21_MISSING;
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.unmap_again");
            _ret = (pUView && base1) ? (uint32_t)pUView(GetCurrentProcess(), base1) : P21_MISSING;
        PROBE_END();

        PROBE_BEGIN("p21.mem.secimg.remap");
            PVOID base2 = NULL; SIZE_T sz2 = 0;
            NTSTATUS st = (pMView && hSec)
                ? pMView(hSec, GetCurrentProcess(), &base2, 0, 0, NULL, &sz2, 2, 0, PAGE_READONLY)
                : (NTSTATUS)P21_MISSING;
            int mz = (base2 && ((const unsigned char *)base2)[0] == 'M' && ((const unsigned char *)base2)[1] == 'Z');
            MEMORY_BASIC_INFORMATION mbi; memset(&mbi, 0, sizeof(mbi));
            if (pQVM && base2) pQVM(GetCurrentProcess(), base2, 0, &mbi, sizeof(mbi), NULL);
            if (pUView && base2) pUView(GetCurrentProcess(), base2);
            _ret = (st == 0 || (uint32_t)st == 0x40000003u) ? 1u : (uint32_t)st;
            snprintf(_extra, sizeof(_extra), "mz=%d ty=0x%lx", mz, (unsigned long)mbi.Type);
        PROBE_END();

        {
            HANDLE hnp = CreateFileW(map_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            HANDLE hs2 = NULL;
            PROBE_BEGIN("p21.mem.secimg.nonpe_file");
                _ret = (pCSec && hnp != INVALID_HANDLE_VALUE)
                    ? (uint32_t)pCSec(&hs2, SECTION_MAP_READ, NULL, NULL, PAGE_READONLY, 0x01000000u, hnp)
                    : P21_MISSING;
            PROBE_END();
            if (hs2 && pClose) pClose(hs2);
            if (hnp != INVALID_HANDLE_VALUE) CloseHandle(hnp);
        }

        PROBE_BEGIN("p21.mem.secimg.close");
            _ret = (pClose && hSec) ? (uint32_t)pClose(hSec) : P21_MISSING;
            hSec = NULL;
        PROBE_END();

        if (hSec && pClose) pClose(hSec);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    /* --- 2C. NtReadVirtualMemory / NtWriteVirtualMemory (12 probes) --- */
    {
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pages) {
            memset(pages, 0xA5, 4096);
            DWORD oldp = 0;
            VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        }

        PROBE_BEGIN("p21.mem.rvm.ok");
            BYTE out[16]; memset(out, 0, sizeof(out)); SIZE_T nr = 999;
            _ret = (pRVM && pages) ? (uint32_t)pRVM(GetCurrentProcess(), pages, out, sizeof(out), &nr) : P21_MISSING;
            int eq = 1; for (size_t i = 0; i < sizeof(out); i++) if (out[i] != 0xA5) eq = 0;
            snprintf(_extra, sizeof(_extra), "nr=%lu eq=%d", (unsigned long)nr, eq);
        PROBE_END();

        PROBE_BEGIN("p21.mem.rvm.noaccess");
            BYTE out[16]; SIZE_T nr = 999;
            _ret = (pRVM && pages) ? (uint32_t)pRVM(GetCurrentProcess(), pages + 4096, out, sizeof(out), &nr) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
        PROBE_END();

        PROBE_BEGIN("p21.mem.rvm.partial_cross");
            BYTE out[32]; memset(out, 0, sizeof(out)); SIZE_T nr = 999;
            _ret = (pRVM && pages) ? (uint32_t)pRVM(GetCurrentProcess(), pages + 4096 - 16, out, sizeof(out), &nr) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nr=%lu b0=0x%x", (unsigned long)nr, (unsigned)out[0]);
        PROBE_END();

        PROBE_BEGIN("p21.mem.rvm.invalid_addr");
            BYTE out[16]; SIZE_T nr = 999;
            _ret = pRVM ? (uint32_t)pRVM(GetCurrentProcess(), (PVOID)(uintptr_t)0x1000u, out, sizeof(out), &nr) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
        PROBE_END();

        PROBE_BEGIN("p21.mem.rvm.kernel_addr");
            BYTE out[16]; SIZE_T nr = 999;
            _ret = pRVM ? (uint32_t)pRVM(GetCurrentProcess(), kern_addr, out, sizeof(out), &nr) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
        PROBE_END();

        PROBE_BEGIN("p21.mem.rvm.zero_size");
            BYTE out[16]; SIZE_T nr = 999;
            _ret = (pRVM && pages) ? (uint32_t)pRVM(GetCurrentProcess(), pages, out, 0, &nr) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nr=%lu", (unsigned long)nr);
        PROBE_END();

        PROBE_BEGIN("p21.mem.rvm.bad_handle");
            BYTE out[16]; SIZE_T nr = 999;
            _ret = (pRVM && pages) ? (uint32_t)pRVM(g_bogus_h, pages, out, sizeof(out), &nr) : P21_MISSING;
        PROBE_END();

        PROBE_BEGIN("p21.mem.wvm.ok");
            BYTE in[16]; memset(in, 0x5A, sizeof(in)); SIZE_T nw = 999;
            _ret = (pWVM && pages) ? (uint32_t)pWVM(GetCurrentProcess(), pages, in, sizeof(in), &nw) : P21_MISSING;
            int eq = (pages && pages[0] == 0x5A && pages[15] == 0x5A);
            snprintf(_extra, sizeof(_extra), "nw=%lu eq=%d", (unsigned long)nw, eq);
        PROBE_END();

        PROBE_BEGIN("p21.mem.wvm.noaccess");
            BYTE in[16]; memset(in, 0x33, sizeof(in)); SIZE_T nw = 999;
            _ret = (pWVM && pages) ? (uint32_t)pWVM(GetCurrentProcess(), pages + 4096, in, sizeof(in), &nw) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nw=%lu", (unsigned long)nw);
        PROBE_END();

        PROBE_BEGIN("p21.mem.wvm.partial_cross");
            BYTE in[32]; memset(in, 0x77, sizeof(in)); SIZE_T nw = 999;
            _ret = (pWVM && pages) ? (uint32_t)pWVM(GetCurrentProcess(), pages + 4096 - 16, in, sizeof(in), &nw) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nw=%lu", (unsigned long)nw);
        PROBE_END();

        {
            DWORD oldp = 0;
            if (pages) VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp);
        }
        PROBE_BEGIN("p21.mem.wvm.readonly");
            BYTE in[16]; memset(in, 0x44, sizeof(in)); SIZE_T nw = 999;
            _ret = (pWVM && pages) ? (uint32_t)pWVM(GetCurrentProcess(), pages + 4096, in, sizeof(in), &nw) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nw=%lu", (unsigned long)nw);
        PROBE_END();

        PROBE_BEGIN("p21.mem.wvm.zero_size");
            BYTE in[16]; memset(in, 0, sizeof(in)); SIZE_T nw = 999;
            _ret = (pWVM && pages) ? (uint32_t)pWVM(GetCurrentProcess(), pages, in, 0, &nw) : P21_MISSING;
            snprintf(_extra, sizeof(_extra), "nw=%lu", (unsigned long)nw);
        PROBE_END();

        if (pages) VirtualFree(pages, 0, MEM_RELEASE);
    }

    DeleteFileW(map_path);

    /* --- 2D. Clock Cross-Consistency & Timers (13 probes) --- */
    {
        const volatile unsigned char *kusd = (const volatile unsigned char *)(uintptr_t)0x7FFE0000u;

        PROBE_BEGIN("p21.mem.clk.qpf_kusd_eq");
            LARGE_INTEGER qpf; qpf.QuadPart = 0;
            BOOL ok = QueryPerformanceFrequency(&qpf);
            int64_t kfreq = *(const volatile int64_t *)(kusd + 0x300u);
            _ret = (ok && qpf.QuadPart > 0 && qpf.QuadPart == kfreq) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.qpc_mono");
            LARGE_INTEGER f, t1, t2; f.QuadPart = t1.QuadPart = t2.QuadPart = 0;
            QueryPerformanceFrequency(&f);
            QueryPerformanceCounter(&t1);
            Sleep(15);
            QueryPerformanceCounter(&t2);
            int64_t dt_ms = (f.QuadPart > 0 && t2.QuadPart > t1.QuadPart)
                ? ((t2.QuadPart - t1.QuadPart) * 1000) / f.QuadPart : -1;
            _ret = (t1.QuadPart > 0 && t2.QuadPart > t1.QuadPart && dt_ms >= 5 && dt_ms < 2000) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.gtc64_mono");
            ULONGLONG t1 = GetTickCount64();
            Sleep(20);
            ULONGLONG t2 = GetTickCount64();
            _ret = (t2 > t1 && (t2 - t1) < 2000u) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.gtc64_kusd_match");
            uint32_t mult = *(const volatile uint32_t *)(kusd + 0x004u);
            uint64_t tcq  = (uint64_t)p21_read_ksystem_time(kusd + 0x320u);
            ULONGLONG api = GetTickCount64();
            /* KUSD TickCountQuad * TickCountMultiplier >> 24 */
            uint64_t hi = (tcq >> 32) * (uint64_t)mult;
            uint64_t lo = (tcq & 0xFFFFFFFFULL) * (uint64_t)mult;
            uint64_t kms = (hi << 8) + (lo >> 24);
            uint64_t diff = (api >= kms) ? (api - kms) : (kms - api);
            _ret = (mult != 0 && diff <= 500u) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.gtc32_low_match");
            ULONGLONG t64 = GetTickCount64();
            DWORD t32 = GetTickCount();
            DWORD diff = t32 - (DWORD)t64;
            _ret = (diff <= 500u || diff >= (0xFFFFFFFFu - 500u)) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.ntqst_kusd_match");
            LARGE_INTEGER st; st.QuadPart = 0;
            NTSTATUS rc = pQST ? pQST(&st) : (NTSTATUS)P21_MISSING;
            int64_t kst = p21_read_ksystem_time(kusd + 0x014u);
            int64_t diff = (st.QuadPart >= kst) ? (st.QuadPart - kst) : (kst - st.QuadPart);
            _ret = (rc == 0 && st.QuadPart > 0 && kst > 0 && diff < 50000000LL) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "rc=0x%lx", (unsigned long)(uint32_t)rc);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.ntqst_mono");
            LARGE_INTEGER t1, t2; t1.QuadPart = t2.QuadPart = 0;
            NTSTATUS r1 = pQST ? pQST(&t1) : (NTSTATUS)P21_MISSING;
            Sleep(1);
            NTSTATUS r2 = pQST ? pQST(&t2) : (NTSTATUS)P21_MISSING;
            _ret = (r1 == 0 && r2 == 0 && t1.QuadPart > 0 && t2.QuadPart >= t1.QuadPart) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.filetime_kusd_match");
            FILETIME ft; GetSystemTimeAsFileTime(&ft);
            int64_t f64 = ((int64_t)ft.dwHighDateTime << 32) | (int64_t)ft.dwLowDateTime;
            int64_t kst = p21_read_ksystem_time(kusd + 0x014u);
            int64_t diff = (f64 >= kst) ? (f64 - kst) : (kst - f64);
            _ret = (f64 > 0 && kst > 0 && diff < 50000000LL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.unbiased_it_mono");
            ULONGLONG u1 = 0, u2 = 0;
            BOOL ok1 = pQUIT ? pQUIT(&u1) : FALSE;
            Sleep(15);
            BOOL ok2 = pQUIT ? pQUIT(&u2) : FALSE;
            _ret = (ok1 && ok2 && u1 > 0 && u2 > u1) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.kusd_it_mono");
            int64_t i1 = p21_read_ksystem_time(kusd + 0x008u);
            Sleep(15);
            int64_t i2 = p21_read_ksystem_time(kusd + 0x008u);
            _ret = (i1 > 0 && i2 > i1) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.rdtsc_mono");
            unsigned long long r1 = (unsigned long long)__rdtsc();
            Sleep(1);
            unsigned long long r2 = (unsigned long long)__rdtsc();
            _ret = (r1 != 0 && r2 > r1) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.nt_query_perf");
            LARGE_INTEGER c, f, qpf; c.QuadPart = f.QuadPart = qpf.QuadPart = 0;
            QueryPerformanceFrequency(&qpf);
            NTSTATUS rc = pQPC ? pQPC(&c, &f) : (NTSTATUS)P21_MISSING;
            _ret = (rc == 0 && c.QuadPart > 0 && f.QuadPart == qpf.QuadPart) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "rc=0x%lx", (unsigned long)(uint32_t)rc);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.mem.clk.qpc_vs_gtc64");
            LARGE_INTEGER f, q1, q2; f.QuadPart = q1.QuadPart = q2.QuadPart = 0;
            QueryPerformanceFrequency(&f);
            ULONGLONG g1 = GetTickCount64();
            QueryPerformanceCounter(&q1);
            Sleep(30);
            QueryPerformanceCounter(&q2);
            ULONGLONG g2 = GetTickCount64();
            int64_t qms = f.QuadPart > 0 ? ((q2.QuadPart - q1.QuadPart) * 1000) / f.QuadPart : -1;
            int64_t gms = (int64_t)(g2 - g1);
            int64_t diff = (qms >= gms) ? (qms - gms) : (gms - qms);
            _ret = (qms >= 10 && gms >= 10 && diff <= 250) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }
}

/* ================================================================== 3. p21.peb.* */

static int p21_pe_hdr_info(PVOID base, ULONG *out_soi, ULONG *out_ts)
{
    if (!base) return 0;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const BYTE *nt = (const BYTE *)base + dos->e_lfanew;
    if (*(const DWORD *)nt != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_FILE_HEADER *fh = (const IMAGE_FILE_HEADER *)(nt + 4);
    const WORD magic = *(const WORD *)(nt + 4 + sizeof(IMAGE_FILE_HEADER));
    if (out_ts) *out_ts = fh->TimeDateStamp;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const IMAGE_OPTIONAL_HEADER64 *oh = (const IMAGE_OPTIONAL_HEADER64 *)(nt + 4 + sizeof(IMAGE_FILE_HEADER));
        if (out_soi) *out_soi = oh->SizeOfImage;
        return 1;
    }
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        const IMAGE_OPTIONAL_HEADER32 *oh = (const IMAGE_OPTIONAL_HEADER32 *)(nt + 4 + sizeof(IMAGE_FILE_HEADER));
        if (out_soi) *out_soi = oh->SizeOfImage;
        return 1;
    }
    return 0;
}

static int p21_walk_ldr(LIST_ENTRY *head, size_t link_off, PVOID *first_base, PVOID *second_base,
                        PVOID find_base, P21_LDR_ENTRY **found_entry, int *links_ok)
{
    int cnt = 0;
    int ok = 1;
    if (!head || !head->Flink) { if (links_ok) *links_ok = 0; return 0; }
    LIST_ENTRY *cur = head->Flink;
    while (cur && cur != head && cnt < 512) {
        if (!cur->Flink || !cur->Blink || cur->Flink->Blink != cur || cur->Blink->Flink != cur) {
            ok = 0;
            break;
        }
        P21_LDR_ENTRY *e = (P21_LDR_ENTRY *)((BYTE *)cur - link_off);
        if (cnt == 0 && first_base)  *first_base  = e->DllBase;
        if (cnt == 1 && second_base) *second_base = e->DllBase;
        if (find_base && e->DllBase == find_base && found_entry) *found_entry = e;
        cnt++;
        cur = cur->Flink;
    }
    if (cur != head) ok = 0;
    if (links_ok) *links_ok = ok;
    return cnt;
}

/* TID-filtered VEH for RWX hardware-exception stubs (advances IP to stub's `ret`) */
static volatile int       g_p21_exc_active   = 0;
static volatile DWORD     g_p21_exc_tid      = 0;
static volatile DWORD     g_p21_exc_code     = 0;
static volatile uintptr_t g_p21_exc_addr     = 0;
static volatile uintptr_t g_p21_exc_ret_addr = 0;
static volatile DWORD     g_p21_exc_eflags   = 0;

static LONG CALLBACK p21_exc_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_p21_exc_active || GetCurrentThreadId() != g_p21_exc_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c == EXCEPTION_BREAKPOINT ||
        c == EXCEPTION_SINGLE_STEP ||
        c == EXCEPTION_ILLEGAL_INSTRUCTION ||
        c == EXCEPTION_PRIV_INSTRUCTION) {
        g_p21_exc_active = 0;
        g_p21_exc_code   = c;
        g_p21_exc_addr   = (uintptr_t)ep->ExceptionRecord->ExceptionAddress;
        g_p21_exc_eflags = ep->ContextRecord->EFlags;
        ep->ContextRecord->EFlags &= ~0x100u; /* ensure TF cleared before returning */
#ifdef _WIN64
        ep->ContextRecord->Rip = (DWORD64)g_p21_exc_ret_addr;
#else
        ep->ContextRecord->Eip = (DWORD)g_p21_exc_ret_addr;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef void (*fn_p21_stub)(void);

static P21_NOINLINE void p21_run_stub(BYTE *rwx, const BYTE *code, size_t len, size_t ret_off)
{
    memcpy(rwx, code, len);
    FlushInstructionCache(GetCurrentProcess(), rwx, len);
    g_p21_exc_code     = 0;
    g_p21_exc_addr     = 0;
    g_p21_exc_eflags   = 0xFFFFFFFFu;
    g_p21_exc_ret_addr = (uintptr_t)(rwx + ret_off);
    g_p21_exc_active   = 1;
    ((fn_p21_stub)(uintptr_t)rwx)();
    g_p21_exc_active   = 0;
}

static P21_NOINLINE USHORT p21_capture_bt_helper(fn_p21_RtlCaptureStackBackTrace pBT,
                                                 ULONG skip, ULONG maxf, PVOID *frames, PULONG hash)
{
    return pBT(skip, maxf, frames, hash);
}

static DWORD WINAPI p21_dr_worker(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    if (ev) WaitForSingleObject(ev, 2000);
    return 0;
}

static volatile int g_p21_data_anchor = 0x21;

static P21_NOINLINE void p21_peb_probes(void)
{
    fn_p21_LdrGetDllHandle          pLdrDll  = (fn_p21_LdrGetDllHandle)gpa("ntdll.dll", "LdrGetDllHandle");
    fn_p21_LdrGetProcedureAddress   pLdrProc = (fn_p21_LdrGetProcedureAddress)gpa("ntdll.dll", "LdrGetProcedureAddress");
    fn_p21_NtGetContextThread       pNtGCT   = (fn_p21_NtGetContextThread)gpa("ntdll.dll", "NtGetContextThread");
    fn_p21_RtlCaptureStackBackTrace pBT      = (fn_p21_RtlCaptureStackBackTrace)gpa("ntdll.dll", "RtlCaptureStackBackTrace");
    fn_p21_NtQueryInfoProc          pQIP     = (fn_p21_NtQueryInfoProc)gpa("ntdll.dll", "NtQueryInformationProcess");

    HMODULE hSelf  = GetModuleHandleW(NULL);
    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    HMODULE hK32   = GetModuleHandleW(L"kernel32.dll");

    /* --- 3A. PEB_LDR_DATA 3-List Integrity (13 probes) --- */
    {
#ifdef _WIN64
        uintptr_t peb = read_teb_ptr(0x60u);
        BYTE *ldr = peb ? *(BYTE **)(peb + 0x18u) : NULL;
        LIST_ENTRY *l_load = ldr ? (LIST_ENTRY *)(ldr + 0x10u) : NULL;
        LIST_ENTRY *l_mem  = ldr ? (LIST_ENTRY *)(ldr + 0x20u) : NULL;
        LIST_ENTRY *l_init = ldr ? (LIST_ENTRY *)(ldr + 0x30u) : NULL;
#else
        uintptr_t peb = read_teb_ptr(0x30u);
        BYTE *ldr = peb ? *(BYTE **)(peb + 0x0Cu) : NULL;
        LIST_ENTRY *l_load = ldr ? (LIST_ENTRY *)(ldr + 0x0Cu) : NULL;
        LIST_ENTRY *l_mem  = ldr ? (LIST_ENTRY *)(ldr + 0x14u) : NULL;
        LIST_ENTRY *l_init = ldr ? (LIST_ENTRY *)(ldr + 0x1Cu) : NULL;
#endif
        PVOID load1 = NULL, load2 = NULL, mem1 = NULL, mem2 = NULL, init1 = NULL;
        P21_LDR_ENTRY *e_exe = NULL, *e_nt = NULL, *e_k32 = NULL, *e_init_exe = NULL;
        int ok_load = 0, ok_mem = 0, ok_init = 0;

        int n_load = p21_walk_ldr(l_load, offsetof(P21_LDR_ENTRY, InLoadOrderLinks),
                                  &load1, &load2, hSelf, &e_exe, &ok_load);
        int n_mem  = p21_walk_ldr(l_mem,  offsetof(P21_LDR_ENTRY, InMemoryOrderLinks),
                                  &mem1,  &mem2,  hNtdll, &e_nt, &ok_mem);
        int n_init = p21_walk_ldr(l_init, offsetof(P21_LDR_ENTRY, InInitializationOrderLinks),
                                  &init1, NULL,   hSelf, &e_init_exe, &ok_init);
        p21_walk_ldr(l_load, offsetof(P21_LDR_ENTRY, InLoadOrderLinks), NULL, NULL, hK32, &e_k32, NULL);

        PROBE_BEGIN("p21.peb.ldr.initialized");
            _ret = (ldr && ldr[4] != 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.count_load_eq_mem");
            _ret = (n_load >= 3 && n_load == n_mem) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.count_init_lt_load");
            _ret = (n_load >= 3 && n_init == n_load - 1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "diff=%d", n_load - n_init);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.load_1st_exe");
            _ret = (load1 == (PVOID)hSelf) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.mem_1st_exe");
            _ret = (mem1 == (PVOID)hSelf) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.load_2nd_ntdll");
            _ret = (load2 == (PVOID)hNtdll) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.mem_2nd_ntdll");
            _ret = (mem2 == (PVOID)hNtdll) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.init_1st_ntdll");
            _ret = (init1 == (PVOID)hNtdll) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.init_excludes_exe");
            _ret = (e_init_exe == NULL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.exe_pe_match");
            ULONG soi = 0, ts = 0;
            int ph = p21_pe_hdr_info(hSelf, &soi, &ts);
            _ret = (ph && e_exe && e_exe->SizeOfImage == soi && e_exe->TimeDateStamp == ts) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "soi=%d ts=%d",
                     (ph && e_exe && e_exe->SizeOfImage == soi), (ph && e_exe && e_exe->TimeDateStamp == ts));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.ntdll_pe_match");
            ULONG soi = 0, ts = 0;
            int ph = p21_pe_hdr_info(hNtdll, &soi, &ts);
            _ret = (ph && e_nt && e_nt->SizeOfImage == soi && e_nt->TimeDateStamp == ts) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "soi=%d ts=%d",
                     (ph && e_nt && e_nt->SizeOfImage == soi), (ph && e_nt && e_nt->TimeDateStamp == ts));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.k32_pe_match");
            ULONG soi = 0, ts = 0;
            int ph = p21_pe_hdr_info(hK32, &soi, &ts);
            _ret = (ph && e_k32 && e_k32->SizeOfImage == soi && e_k32->TimeDateStamp == ts) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "soi=%d ts=%d",
                     (ph && e_k32 && e_k32->SizeOfImage == soi), (ph && e_k32 && e_k32->TimeDateStamp == ts));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.ldr.doubly_linked");
            _ret = (ok_load && ok_mem && ok_init) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- 3B. ntdll x64 Syscall Stubs, Ldr Resolution & GetModuleHandleExW (16 probes) --- */
    {
        static const char *const stubs[] = {
            "NtClose", "NtQueryInformationProcess", "NtOpenProcess",
            "NtAllocateVirtualMemory", "NtProtectVirtualMemory"
        };
        for (size_t i = 0; i < P21_N(stubs); i++) {
            char id[80];
            snprintf(id, sizeof(id), "p21.peb.stub.%s", stubs[i]);
#ifdef _WIN64
            PROBE_BEGIN(id);
                const BYTE *b = (const BYTE *)gpa("ntdll.dll", stubs[i]);
                int prol = 0, ssn_hi0 = 0, sys_off = -1;
                if (b) {
                    prol = (b[0] == 0x4Cu && b[1] == 0x8Bu && b[2] == 0xD1u && b[3] == 0xB8u);
                    ssn_hi0 = (b[6] == 0x00u && b[7] == 0x00u);
                    for (int o = 8; o <= 22; o++) {
                        if (b[o] == 0x0Fu && b[o + 1] == 0x05u && b[o + 2] == 0xC3u) {
                            sys_off = o;
                            break;
                        }
                    }
                }
                _ret = (prol && ssn_hi0 && sys_off >= 8) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "prol=%d off=%d", prol, sys_off);
                SetLastError(GLE_SENTINEL);
            PROBE_END();
#else
            p21_skip(id, "x64_only");
#endif
        }
    }

    PROBE_BEGIN("p21.peb.ldr.get_dll_upper");
        TT_UNICODE_STRING us; p21_init_ustr(&us, L"NTDLL.DLL");
        PVOID h = NULL;
        _ret = pLdrDll ? (uint32_t)pLdrDll(NULL, NULL, &us, &h) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "eq=%d", h == (PVOID)hNtdll);
    PROBE_END();

    PROBE_BEGIN("p21.peb.ldr.get_dll_mixed");
        TT_UNICODE_STRING us; p21_init_ustr(&us, L"KeRnEl32.dLl");
        PVOID h = NULL;
        _ret = pLdrDll ? (uint32_t)pLdrDll(NULL, NULL, &us, &h) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "eq=%d", h == (PVOID)hK32);
    PROBE_END();

    PROBE_BEGIN("p21.peb.ldr.get_dll_missing");
        TT_UNICODE_STRING us; p21_init_ustr(&us, L"__no_such_dll_p21__.dll");
        PVOID h = (PVOID)(uintptr_t)1;
        _ret = pLdrDll ? (uint32_t)pLdrDll(NULL, NULL, &us, &h) : P21_MISSING;
    PROBE_END();

    PROBE_BEGIN("p21.peb.ldr.get_proc_ok");
        P21_ANSI_STRING as = { 7, 8, "NtClose" };
        PVOID fn = NULL;
        _ret = (pLdrProc && hNtdll) ? (uint32_t)pLdrProc(hNtdll, &as, 0, &fn) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "eq=%d", fn == gpa("ntdll.dll", "NtClose"));
    PROBE_END();

    PROBE_BEGIN("p21.peb.ldr.get_proc_case");
        P21_ANSI_STRING as = { 7, 8, "ntclose" };
        PVOID fn = NULL;
        _ret = (pLdrProc && hNtdll) ? (uint32_t)pLdrProc(hNtdll, &as, 0, &fn) : P21_MISSING;
    PROBE_END();

    PROBE_BEGIN("p21.peb.ldr.get_proc_forwarder");
        P21_ANSI_STRING as = { 9, 10, "HeapAlloc" };
        PVOID fn = NULL;
        _ret = (pLdrProc && hK32) ? (uint32_t)pLdrProc(hK32, &as, 0, &fn) : P21_MISSING;
        snprintf(_extra, sizeof(_extra), "eq_rtl=%d", fn == gpa("ntdll.dll", "RtlAllocateHeap"));
    PROBE_END();

    PROBE_BEGIN("p21.peb.ldr.get_proc_bad_ord");
        PVOID fn = NULL;
        _ret = (pLdrProc && hNtdll) ? (uint32_t)pLdrProc(hNtdll, NULL, 65000u, &fn) : P21_MISSING;
    PROBE_END();

    PROBE_BEGIN("p21.peb.gmhex.code_addr");
        HMODULE hm = NULL;
        BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                     (LPCWSTR)(uintptr_t)probe_pass21_all, &hm);
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "eq=%d", hm == hSelf);
    PROBE_END();

    PROBE_BEGIN("p21.peb.gmhex.data_addr");
        HMODULE hm = NULL;
        BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                     (LPCWSTR)(uintptr_t)&g_p21_data_anchor, &hm);
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "eq=%d", hm == hSelf);
    PROBE_END();

    PROBE_BEGIN("p21.peb.gmhex.ntdll_fn");
        HMODULE hm = NULL;
        BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                     (LPCWSTR)(uintptr_t)gpa("ntdll.dll", "NtClose"), &hm);
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "eq=%d", hm == hNtdll);
    PROBE_END();

    PROBE_BEGIN("p21.peb.gmhex.unmapped");
        HMODULE hm = (HMODULE)(uintptr_t)1;
        BOOL ok = GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                     (LPCWSTR)(uintptr_t)0x1000u, &hm);
        _ret = ok ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "h0=%d", hm == NULL);
    PROBE_END();

    /* --- 3C. Fresh Worker Debug Registers & TID-Filtered VEH HW Exceptions (14 probes) --- */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE ht = CreateThread(NULL, 0, p21_dr_worker, ev, CREATE_SUSPENDED, NULL);

        PROBE_BEGIN("p21.peb.dr.worker_dr0_3_zero");
            CONTEXT ctx; memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            BOOL ok = ht ? GetThreadContext(ht, &ctx) : FALSE;
            int z = (ctx.Dr0 == 0 && ctx.Dr1 == 0 && ctx.Dr2 == 0 && ctx.Dr3 == 0);
            _ret = (ok && z) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ok=%d z=%d", ok ? 1 : 0, z);
        PROBE_END();

        PROBE_BEGIN("p21.peb.dr.worker_dr6_7_zero");
            CONTEXT ctx; memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            BOOL ok = ht ? GetThreadContext(ht, &ctx) : FALSE;
            int z = (ctx.Dr6 == 0 && ctx.Dr7 == 0);
            _ret = (ok && z) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ok=%d z=%d", ok ? 1 : 0, z);
        PROBE_END();

        PROBE_BEGIN("p21.peb.dr.worker_nt_getctx");
            CONTEXT ctx; memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            _ret = (pNtGCT && ht) ? (uint32_t)pNtGCT(ht, &ctx) : P21_MISSING;
            int z = (ctx.Dr0 == 0 && ctx.Dr1 == 0 && ctx.Dr2 == 0 && ctx.Dr3 == 0 && ctx.Dr6 == 0 && ctx.Dr7 == 0);
            snprintf(_extra, sizeof(_extra), "all0=%d", z);
        PROBE_END();

        if (ev) SetEvent(ev);
        if (ht) { ResumeThread(ht); WaitForSingleObject(ht, 2000); CloseHandle(ht); }
        if (ev) CloseHandle(ev);
    }

    {
        BYTE *rwx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        g_p21_exc_tid = GetCurrentThreadId();
        PVOID vh = rwx ? AddVectoredExceptionHandler(1, p21_exc_veh) : NULL;

        static const BYTE s_int3[]  = { 0xCCu, 0xC3u };
        static const BYTE s_icebp[] = { 0xF1u, 0xC3u };
        static const BYTE s_ud2[]   = { 0x0Fu, 0x0Bu, 0xC3u };
        static const BYTE s_cli[]   = { 0xFAu, 0xC3u };
#ifdef _WIN64
        /* pushfq; or qword ptr [rsp], 0x100; popfq; nop; ret */
        static const BYTE s_tf[]    = { 0x9Cu, 0x48u, 0x81u, 0x0Cu, 0x24u, 0x00u, 0x01u, 0x00u, 0x00u, 0x9Du, 0x90u, 0xC3u };
        const size_t tf_ret_off = 11u;
#else
        /* pushfd; or dword ptr [esp], 0x100; popfd; nop; ret */
        static const BYTE s_tf[]    = { 0x9Cu, 0x81u, 0x0Cu, 0x24u, 0x00u, 0x01u, 0x00u, 0x00u, 0x9Du, 0x90u, 0xC3u };
        const size_t tf_ret_off = 10u;
#endif

        DWORD int3_c = 0, ice_c = 0, ud2_c = 0, cli_c = 0, tf_c = 0, tf_ef = 0xFFFFFFFFu;
        intptr_t int3_o = -1, ice_o = -1, ud2_o = -1, cli_o = -1, tf_o = -1;

        if (rwx && vh) {
#ifdef _MSC_VER
            __try {
#endif
            p21_run_stub(rwx, s_int3, sizeof(s_int3), 1);
            int3_c = g_p21_exc_code; int3_o = g_p21_exc_addr ? (intptr_t)(g_p21_exc_addr - (uintptr_t)rwx) : -1;

            p21_run_stub(rwx, s_icebp, sizeof(s_icebp), 1);
            ice_c = g_p21_exc_code; ice_o = g_p21_exc_addr ? (intptr_t)(g_p21_exc_addr - (uintptr_t)rwx) : -1;

            p21_run_stub(rwx, s_ud2, sizeof(s_ud2), 2);
            ud2_c = g_p21_exc_code; ud2_o = g_p21_exc_addr ? (intptr_t)(g_p21_exc_addr - (uintptr_t)rwx) : -1;

            p21_run_stub(rwx, s_cli, sizeof(s_cli), 1);
            cli_c = g_p21_exc_code; cli_o = g_p21_exc_addr ? (intptr_t)(g_p21_exc_addr - (uintptr_t)rwx) : -1;

            p21_run_stub(rwx, s_tf, sizeof(s_tf), tf_ret_off);
            tf_c = g_p21_exc_code; tf_o = g_p21_exc_addr ? (intptr_t)(g_p21_exc_addr - (uintptr_t)rwx) : -1; tf_ef = g_p21_exc_eflags;
#ifdef _MSC_VER
            } __except(EXCEPTION_EXECUTE_HANDLER) {
                g_p21_exc_active = 0;
            }
#endif
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
        if (rwx) VirtualFree(rwx, 0, MEM_RELEASE);

        PROBE_BEGIN("p21.peb.veh.int3_code");  _ret = int3_c; SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.int3_addr");  _ret = (int3_o == 0) ? 1u : 0u; snprintf(_extra, sizeof(_extra), "off=%ld", (long)int3_o); SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.icebp_code"); _ret = ice_c;  SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.icebp_addr"); _ret = (ice_o == 1) ? 1u : 0u; snprintf(_extra, sizeof(_extra), "off=%ld", (long)ice_o); SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.ud2_code");   _ret = ud2_c;  SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.ud2_addr");   _ret = (ud2_o == 0) ? 1u : 0u; snprintf(_extra, sizeof(_extra), "off=%ld", (long)ud2_o); SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.cli_code");   _ret = cli_c;  SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.cli_addr");   _ret = (cli_o == 0) ? 1u : 0u; snprintf(_extra, sizeof(_extra), "off=%ld", (long)cli_o); SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.tf_step_code"); _ret = tf_c; SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.tf_step_addr"); _ret = (tf_o == (intptr_t)tf_ret_off) ? 1u : 0u; snprintf(_extra, sizeof(_extra), "eq=%d", tf_o == (intptr_t)tf_ret_off); SetLastError(GLE_SENTINEL); PROBE_END();
        PROBE_BEGIN("p21.peb.veh.tf_cleared");   _ret = ((tf_ef & 0x100u) == 0) ? 1u : 0u; SetLastError(GLE_SENTINEL); PROBE_END();
    }

    /* --- 3D. RtlCaptureStackBackTrace & TEB Invariants (12 probes) --- */
    PROBE_BEGIN("p21.peb.bt.skip0");
        PVOID f[16]; memset(f, 0, sizeof(f)); ULONG h = 0;
        USHORT n = pBT ? p21_capture_bt_helper(pBT, 0, 16, f, &h) : 0;
        _ret = (n > 0 && f[0] != NULL && h != 0) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "gt0=%d hnz=%d", n > 0, h != 0);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.peb.bt.skip1");
        PVOID f[16]; memset(f, 0, sizeof(f));
        USHORT n = pBT ? p21_capture_bt_helper(pBT, 1, 16, f, NULL) : 0;
        _ret = (n > 0 && f[0] != NULL) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.peb.bt.skip_shift");
        PVOID f0[16], f1[16]; memset(f0, 0, sizeof(f0)); memset(f1, 0, sizeof(f1));
        USHORT n0 = pBT ? p21_capture_bt_helper(pBT, 0, 16, f0, NULL) : 0;
        USHORT n1 = pBT ? p21_capture_bt_helper(pBT, 1, 16, f1, NULL) : 0;
        _ret = (n0 >= 2 && n1 >= 1 && f1[0] != NULL && n0 >= n1) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.peb.bt.zero_count");
        PVOID f[4]; ULONG h = 0x55AAu;
        _ret = pBT ? (uint32_t)pBT(0, 0, f, &h) : P21_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.peb.bt.huge_skip");
        PVOID f[4];
        _ret = pBT ? (uint32_t)pBT(1000, 4, f, NULL) : P21_MISSING;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.peb.bt.frame_in_exe");
        PVOID f[8]; memset(f, 0, sizeof(f));
        USHORT n = pBT ? p21_capture_bt_helper(pBT, 0, 8, f, NULL) : 0;
        HMODULE hm = NULL;
        BOOL ok = (n > 0 && f[0]) ? GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)f[0], &hm) : FALSE;
        _ret = (ok && hm == hSelf) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    {
#ifdef _WIN64
        uintptr_t sb   = read_teb_ptr(0x08u);
        uintptr_t sl   = read_teb_ptr(0x10u);
        uintptr_t teb  = read_teb_ptr(0x30u);
        uintptr_t pid  = read_teb_ptr(0x40u);
        uintptr_t tid  = read_teb_ptr(0x48u);
        uintptr_t peb  = read_teb_ptr(0x60u);
        uintptr_t self = teb ? *(uintptr_t *)(teb + 0x30u) : 0;
#else
        uintptr_t sb   = read_teb_ptr(0x04u);
        uintptr_t sl   = read_teb_ptr(0x08u);
        uintptr_t teb  = read_teb_ptr(0x18u);
        uintptr_t pid  = read_teb_ptr(0x20u);
        uintptr_t tid  = read_teb_ptr(0x24u);
        uintptr_t peb  = read_teb_ptr(0x30u);
        uintptr_t self = teb ? *(uintptr_t *)(teb + 0x18u) : 0;
#endif
        PROBE_BEGIN("p21.peb.teb.self_ptr");
            _ret = (teb != 0 && self == teb) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.teb.cid_pid");
            _ret = (pid == (uintptr_t)GetCurrentProcessId()) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.teb.cid_tid");
            _ret = (tid == (uintptr_t)GetCurrentThreadId()) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.teb.stack_bounds");
            volatile uintptr_t local_var = 0;
            uintptr_t sp = (uintptr_t)&local_var;
            _ret = (sb > sl && sp >= sl && sp < sb) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.teb.peb_ptr");
            P21_PROCESS_BASIC_INFORMATION pbi; memset(&pbi, 0, sizeof(pbi));
            NTSTATUS rc = pQIP ? pQIP(GetCurrentProcess(), 0, &pbi, sizeof(pbi), NULL) : (NTSTATUS)P21_MISSING;
            _ret = (rc == 0 && peb != 0 && pbi.PebBaseAddress == (PVOID)peb) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.peb.teb.worker_cid");
            P21_WORKER_CTX wctx; memset(&wctx, 0, sizeof(wctx));
            wctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            wctx.stop_ev  = CreateEventW(NULL, TRUE, FALSE, NULL);
            HANDLE ht = CreateThread(NULL, 0, p21_worker_proc, &wctx, 0, NULL);
            if (ht && wctx.ready_ev) WaitForSingleObject(wctx.ready_ev, 2000);
            if (wctx.stop_ev) SetEvent(wctx.stop_ev);
            if (ht) { WaitForSingleObject(ht, 2000); CloseHandle(ht); }
            if (wctx.ready_ev) CloseHandle(wctx.ready_ev);
            if (wctx.stop_ev)  CloseHandle(wctx.stop_ev);
            int ok = (wctx.teb != 0 && wctx.teb != teb &&
                      wctx.cid_pid == (uintptr_t)GetCurrentProcessId() &&
                      wctx.cid_tid == (uintptr_t)wctx.tid && wctx.tid != 0);
            _ret = ok ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }
}

/* ================================================================== 4. p21.ac.* */

typedef struct {
    HWND target;
    int  found;
} P21_WND_ENUM;

static BOOL CALLBACK p21_enum_wnd_cb(HWND hw, LPARAM lp)
{
    P21_WND_ENUM *e = (P21_WND_ENUM *)(uintptr_t)lp;
    if (hw == e->target) {
        e->found = 1;
        return FALSE;
    }
    return TRUE;
}

static int p21_write_min_pe(const WCHAR *path, int add_corrupt_sig)
{
    unsigned char buf[1024 + 64];
    memset(buf, 0, sizeof(buf));
    /* DOS header */
    buf[0] = 'M'; buf[1] = 'Z';
    *(DWORD *)(buf + 0x3Cu) = 0x40u;
    /* NT signature + COFF header at 0x40 */
    BYTE *nt = buf + 0x40u;
    nt[0] = 'P'; nt[1] = 'E'; nt[2] = 0; nt[3] = 0;
    IMAGE_FILE_HEADER *fh = (IMAGE_FILE_HEADER *)(nt + 4);
    fh->Machine              = 0x014Cu; /* IMAGE_FILE_MACHINE_I386 */
    fh->NumberOfSections     = 1;
    fh->SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER32);
    fh->Characteristics      = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE;
    IMAGE_OPTIONAL_HEADER32 *oh = (IMAGE_OPTIONAL_HEADER32 *)(nt + 4 + sizeof(IMAGE_FILE_HEADER));
    oh->Magic                   = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    oh->MajorLinkerVersion      = 14;
    oh->SizeOfCode              = 0x200u;
    oh->AddressOfEntryPoint     = 0x1000u;
    oh->BaseOfCode              = 0x1000u;
    oh->ImageBase               = 0x00400000u;
    oh->SectionAlignment        = 0x1000u;
    oh->FileAlignment           = 0x200u;
    oh->MajorOperatingSystemVersion = 6;
    oh->MajorSubsystemVersion   = 6;
    oh->SizeOfImage             = 0x2000u;
    oh->SizeOfHeaders           = 0x200u;
    oh->Subsystem               = IMAGE_SUBSYSTEM_WINDOWS_CUI;
    oh->NumberOfRvaAndSizes     = 16;
    if (add_corrupt_sig) {
        oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 1024u;
        oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size           = 64u;
    }
    IMAGE_SECTION_HEADER *sh = (IMAGE_SECTION_HEADER *)((BYTE *)oh + sizeof(IMAGE_OPTIONAL_HEADER32));
    memcpy(sh->Name, ".text", 5);
    sh->Misc.VirtualSize = 0x200u;
    sh->VirtualAddress   = 0x1000u;
    sh->SizeOfRawData    = 0x200u;
    sh->PointerToRawData = 0x200u;
    sh->Characteristics  = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    /* Tiny code body (ret) */
    buf[0x200u] = 0xC3u;
    DWORD total = 1024u;
    if (add_corrupt_sig) {
        BYTE *cert = buf + 1024u;
        *(DWORD *)(cert + 0) = 64u;    /* dwLength */
        *(WORD  *)(cert + 4) = 0x0200u;/* WIN_CERT_REVISION_2_0 */
        *(WORD  *)(cert + 6) = 0x0002u;/* WIN_CERT_TYPE_PKCS_SIGNED_DATA */
        cert[8] = 0x30u; cert[9] = 0x36u;
        for (int i = 10; i < 64; i++) cert[i] = (BYTE)(0xA0u + (i & 0x1Fu));
        total = 1024u + 64u;
    }
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = WriteFile(hf, buf, total, &w, NULL);
    CloseHandle(hf);
    return (ok && w == total) ? 1 : 0;
}

static P21_NOINLINE void p21_ac_probes(void)
{
    fn_p21_NtOpenDirectoryObject  pOpenDir  = (fn_p21_NtOpenDirectoryObject)gpa("ntdll.dll", "NtOpenDirectoryObject");
    fn_p21_NtQueryDirectoryObject pQueryDir = (fn_p21_NtQueryDirectoryObject)gpa("ntdll.dll", "NtQueryDirectoryObject");
    fn_p21_NtOpenFile             pOpenFile = (fn_p21_NtOpenFile)gpa("ntdll.dll", "NtOpenFile");
    fn_p21_NtClose                pClose    = (fn_p21_NtClose)gpa("ntdll.dll", "NtClose");

    /* --- 4A. NT Object Namespace (11 probes) --- */
    {
        static const struct { const char *tag; const WCHAR *path; } dirs[] = {
            { "root",      L"\\" },
            { "device",    L"\\Device" },
            { "bno",       L"\\BaseNamedObjects" },
            { "knowndlls", L"\\KnownDlls" },
            { "driver",    L"\\Driver" },
        };
        static unsigned char qbuf[4096];
        for (size_t i = 0; i < P21_N(dirs); i++) {
            HANDLE hDir = NULL;
            NTSTATUS open_st = (NTSTATUS)P21_MISSING;
            char id_o[64], id_q[64];
            snprintf(id_o, sizeof(id_o), "p21.ac.ns.open_%s", dirs[i].tag);
            snprintf(id_q, sizeof(id_q), "p21.ac.ns.query_%s", dirs[i].tag);

            PROBE_BEGIN(id_o);
                TT_UNICODE_STRING us; p21_init_ustr(&us, dirs[i].path);
                TT_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, &us, 0x40u /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
                open_st = pOpenDir ? pOpenDir(&hDir, 0x0001u /* DIRECTORY_QUERY */, &oa) : (NTSTATUS)P21_MISSING;
                _ret = (uint32_t)open_st;
            PROBE_END();

            PROBE_BEGIN(id_q);
                if (pQueryDir && hDir) {
                    memset(qbuf, 0, sizeof(qbuf));
                    ULONG ctx = 0, rl = 0;
                    NTSTATUS qst = pQueryDir(hDir, qbuf, sizeof(qbuf), FALSE, TRUE, &ctx, &rl);
                    const P21_OBJECT_DIRECTORY_INFORMATION *di = (const P21_OBJECT_DIRECTORY_INFORMATION *)qbuf;
                    int ge1 = (di->Name.Length > 0 && di->Name.Buffer != NULL);
                    _ret = (qst == 0 || (uint32_t)qst == 0x00000105u /* STATUS_MORE_ENTRIES */) ? 1u : (uint32_t)qst;
                    snprintf(_extra, sizeof(_extra), "ge1=%d", ge1);
                } else {
                    _ret = (uint32_t)open_st;
                    snprintf(_extra, sizeof(_extra), "ge1=0");
                }
            PROBE_END();

            if (hDir && pClose) pClose(hDir);
        }

        PROBE_BEGIN("p21.ac.ns.open_missing");
            HANDLE hDir = NULL;
            TT_UNICODE_STRING us; p21_init_ustr(&us, L"\\__NoSuchObjDir_P21__");
            TT_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, &us, 0x40u, NULL, NULL };
            _ret = pOpenDir ? (uint32_t)pOpenDir(&hDir, 0x0001u, &oa) : P21_MISSING;
            if (hDir && pClose) pClose(hDir);
        PROBE_END();
    }

    /* --- 4B. Classic Debugger / Cheat-Driver Device Opens (14 probes) --- */
    {
        static const struct { const char *tag; const WCHAR *cf_p; const WCHAR *nt_p; } devs[] = {
            { "SICE",               L"\\\\.\\SICE",               L"\\??\\SICE" },
            { "NTICE",              L"\\\\.\\NTICE",              L"\\??\\NTICE" },
            { "SIWVID",             L"\\\\.\\SIWVID",             L"\\??\\SIWVID" },
            { "TRW",                L"\\\\.\\TRW",                L"\\??\\TRW" },
            { "KProcessHacker2",    L"\\\\.\\KProcessHacker2",    L"\\??\\KProcessHacker2" },
            { "ProcmonDebugLogger", L"\\\\.\\ProcmonDebugLogger", L"\\??\\ProcmonDebugLogger" },
            { "DBKProcList60",      L"\\\\.\\DBKProcList60",      L"\\??\\DBKProcList60" },
        };
        for (size_t i = 0; i < P21_N(devs); i++) {
            char id_cf[80], id_nt[80];
            snprintf(id_cf, sizeof(id_cf), "p21.ac.dev.cf.%s", devs[i].tag);
            snprintf(id_nt, sizeof(id_nt), "p21.ac.dev.nt.%s", devs[i].tag);

            PROBE_BEGIN(id_cf);
                HANDLE h = CreateFileW(devs[i].cf_p, GENERIC_READ | GENERIC_WRITE,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                _ret = (h != INVALID_HANDLE_VALUE) ? 1u : 0u;
                if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            PROBE_END();

            PROBE_BEGIN(id_nt);
                HANDLE h = NULL;
                TT_IO_STATUS_BLOCK iosb; memset(&iosb, 0, sizeof(iosb));
                TT_UNICODE_STRING us; p21_init_ustr(&us, devs[i].nt_p);
                TT_OBJECT_ATTRIBUTES oa = { sizeof(oa), NULL, &us, 0x40u, NULL, NULL };
                _ret = pOpenFile ? (uint32_t)pOpenFile(&h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb,
                                                       FILE_SHARE_READ | FILE_SHARE_WRITE, 0) : P21_MISSING;
                if (h && pClose) pClose(h);
            PROBE_END();
        }
    }

    /* --- 4C. Service Control Manager (6 probes) --- */
    {
        typedef HANDLE (WINAPI *fn_OpenSCManagerW)(LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *fn_EnumServicesStatusExW)(HANDLE, DWORD, DWORD, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD, LPDWORD, LPCWSTR);
        typedef HANDLE (WINAPI *fn_OpenServiceW)(HANDLE, LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *fn_CloseServiceHandle)(HANDLE);

        fn_OpenSCManagerW        pOpenSCM = (fn_OpenSCManagerW)gpa("advapi32.dll", "OpenSCManagerW");
        fn_EnumServicesStatusExW pEnumSvc = (fn_EnumServicesStatusExW)gpa("advapi32.dll", "EnumServicesStatusExW");
        fn_OpenServiceW          pOpenSvc = (fn_OpenServiceW)gpa("advapi32.dll", "OpenServiceW");
        fn_CloseServiceHandle    pClsSCM  = (fn_CloseServiceHandle)gpa("advapi32.dll", "CloseServiceHandle");

        HANDLE hScm = NULL;
        PROBE_BEGIN("p21.ac.scm.open_enum");
            hScm = pOpenSCM ? pOpenSCM(NULL, NULL, 0x0004u /* SC_MANAGER_ENUMERATE_SERVICE */) : NULL;
            _ret = hScm ? 1u : 0u;
            if (hScm) SetLastError(GLE_SENTINEL);
        PROBE_END();

        DWORD drv_need = 0, w32_need = 0;
        PROBE_BEGIN("p21.ac.scm.enum_driver_small");
            BYTE small[16]; DWORD need = 0, cnt = 0, res = 0;
            BOOL ok = (pEnumSvc && hScm)
                ? pEnumSvc(hScm, 0, 0x0Bu /* SERVICE_DRIVER */, 3 /* SERVICE_STATE_ALL */,
                           small, sizeof(small), &need, &cnt, &res, NULL)
                : FALSE;
            drv_need = need;
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "need_gt16=%d", need > 16u);
        PROBE_END();

        PROBE_BEGIN("p21.ac.scm.enum_driver_full");
            DWORD sz = (drv_need > 16u && drv_need < 8u * 1024u * 1024u) ? (drv_need + 4096u) : 65536u;
            BYTE *buf = (BYTE *)calloc(1, sz);
            DWORD need = 0, cnt = 0, res = 0;
            BOOL ok = (pEnumSvc && hScm && buf)
                ? pEnumSvc(hScm, 0, 0x0Bu, 3, buf, sz, &need, &cnt, &res, NULL)
                : FALSE;
            free(buf);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cnt_gt0=%d", cnt > 0);
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.scm.enum_win32_small");
            BYTE small[16]; DWORD need = 0, cnt = 0, res = 0;
            BOOL ok = (pEnumSvc && hScm)
                ? pEnumSvc(hScm, 0, 0x30u /* SERVICE_WIN32 */, 3,
                           small, sizeof(small), &need, &cnt, &res, NULL)
                : FALSE;
            w32_need = need;
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "need_gt16=%d", need > 16u);
        PROBE_END();

        PROBE_BEGIN("p21.ac.scm.enum_win32_full");
            DWORD sz = (w32_need > 16u && w32_need < 8u * 1024u * 1024u) ? (w32_need + 4096u) : 131072u;
            BYTE *buf = (BYTE *)calloc(1, sz);
            DWORD need = 0, cnt = 0, res = 0;
            BOOL ok = (pEnumSvc && hScm && buf)
                ? pEnumSvc(hScm, 0, 0x30u, 3, buf, sz, &need, &cnt, &res, NULL)
                : FALSE;
            free(buf);
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "cnt_gt0=%d", cnt > 0);
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.scm.open_nonexistent");
            HANDLE hs = (pOpenSvc && hScm) ? pOpenSvc(hScm, L"__TitaniaNoSuchSvc_P21__", 0x0004u /* SERVICE_QUERY_STATUS */) : NULL;
            _ret = hs ? 1u : 0u;
            if (hs && pClsSCM) pClsSCM(hs);
        PROBE_END();

        if (hScm && pClsSCM) pClsSCM(hScm);
    }

    /* --- 4D. Window Enumeration & Anti-Debug Class Lookup (8 probes) --- */
    PROBE_BEGIN("p21.ac.wnd.find_ollydbg");
        _ret = FindWindowW(L"OLLYDBG", NULL) ? 1u : 0u;
    PROBE_END();

    PROBE_BEGIN("p21.ac.wnd.find_windbg");
        _ret = FindWindowW(L"WinDbgFrameClass", NULL) ? 1u : 0u;
    PROBE_END();

    PROBE_BEGIN("p21.ac.wnd.find_x64dbg");
        _ret = FindWindowW(L"x64dbg", NULL) ? 1u : 0u;
    PROBE_END();

    {
        static const WCHAR cls_name[] = L"TitaniaP21TestWnd";
        WNDCLASSW wc; memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc   = DefWindowProcW;
        wc.hInstance     = GetModuleHandleW(NULL);
        wc.lpszClassName = cls_name;
        ATOM a = RegisterClassW(&wc);
        HWND hw = NULL;

        PROBE_BEGIN("p21.ac.wnd.create_own");
            hw = a ? CreateWindowExW(0, cls_name, L"P21WindowTitle", WS_OVERLAPPEDWINDOW,
                                     0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL) : NULL;
            _ret = hw ? 1u : 0u;
            if (hw) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.wnd.get_class");
            WCHAR cb[64]; cb[0] = 0;
            int n = hw ? GetClassNameW(hw, cb, 64) : 0;
            _ret = (n > 0 && wcscmp(cb, cls_name) == 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.wnd.get_text");
            WCHAR tb[64]; tb[0] = 0;
            int n = hw ? GetWindowTextW(hw, tb, 64) : 0;
            _ret = (n > 0 && wcscmp(tb, L"P21WindowTitle") == 0) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.wnd.get_tid_pid");
            DWORD pid = 0;
            DWORD tid = hw ? GetWindowThreadProcessId(hw, &pid) : 0;
            _ret = (tid == GetCurrentThreadId() && pid == GetCurrentProcessId()) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.wnd.enum_finds_own");
            P21_WND_ENUM ew = { hw, 0 };
            if (hw) EnumWindows(p21_enum_wnd_cb, (LPARAM)(uintptr_t)&ew);
            _ret = ew.found ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        if (hw) DestroyWindow(hw);
        if (a) UnregisterClassW(cls_name, wc.hInstance);
    }

    /* --- 4E. Authenticode / WinVerifyTrust / CryptQueryObject (8 probes) --- */
    {
        typedef LONG (WINAPI *fn_WinVerifyTrust)(HWND, GUID *, LPVOID);
        typedef BOOL (WINAPI *fn_CryptQueryObject)(DWORD, const void *, DWORD, DWORD, DWORD,
                                                   DWORD *, DWORD *, DWORD *, void *, void *, const void **);
        fn_WinVerifyTrust   pWVT = (fn_WinVerifyTrust)gpa("wintrust.dll", "WinVerifyTrust");
        fn_CryptQueryObject pCQO = (fn_CryptQueryObject)gpa("crypt32.dll", "CryptQueryObject");

        static const GUID g_action_v2 = { 0x00AAC56Bu, 0xCD44u, 0x11D0u, { 0x8Cu, 0xC2u, 0x00u, 0xC0u, 0x4Fu, 0xC2u, 0x95u, 0xEEu } };
        WCHAR ntdll_p[MAX_PATH], k32_p[MAX_PATH], unsig_p[MAX_PATH], badsig_p[MAX_PATH], miss_p[MAX_PATH];
        ntdll_p[0] = k32_p[0] = 0;
        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        HMODULE hK3 = GetModuleHandleW(L"kernel32.dll");
        if (hNt) GetModuleFileNameW(hNt, ntdll_p, MAX_PATH);
        if (hK3) GetModuleFileNameW(hK3, k32_p, MAX_PATH);
        swprintf(unsig_p,  P21_N(unsig_p),  L"%ls\\tt_p21_unsigned_%lu.exe", g_tmp_dir, (unsigned long)GetCurrentProcessId());
        swprintf(badsig_p, P21_N(badsig_p), L"%ls\\tt_p21_badsig_%lu.exe",   g_tmp_dir, (unsigned long)GetCurrentProcessId());
        swprintf(miss_p,   P21_N(miss_p),   L"%ls\\tt_p21_nosuch_%lu.exe",   g_tmp_dir, (unsigned long)GetCurrentProcessId());
        p21_write_min_pe(unsig_p, 0);
        p21_write_min_pe(badsig_p, 1);

        static const char *const wvt_ids[5] = {
            "p21.ac.auth.wvt_ntdll",
            "p21.ac.auth.wvt_kernel32",
            "p21.ac.auth.wvt_unsigned_pe",
            "p21.ac.auth.wvt_corrupt_sig",
            "p21.ac.auth.wvt_missing_file",
        };
        const WCHAR *wvt_paths[5] = { ntdll_p, k32_p, unsig_p, badsig_p, miss_p };

        for (size_t i = 0; i < 5; i++) {
            PROBE_BEGIN(wvt_ids[i]);
                if (pWVT && wvt_paths[i][0]) {
                    GUID act = g_action_v2;
                    P21_WINTRUST_FILE_INFO fi; memset(&fi, 0, sizeof(fi));
                    fi.cbStruct      = sizeof(fi);
                    fi.pcwszFilePath = wvt_paths[i];
                    P21_WINTRUST_DATA wd; memset(&wd, 0, sizeof(wd));
                    wd.cbStruct            = sizeof(wd);
                    wd.dwUIChoice          = 2u; /* WTD_UI_NONE */
                    wd.fdwRevocationChecks = 0u; /* WTD_REVOKE_NONE */
                    wd.dwUnionChoice       = 1u; /* WTD_CHOICE_FILE */
                    wd.u.pFile             = &fi;
                    wd.dwStateAction       = 0u; /* WTD_STATEACTION_IGNORE */
                    wd.dwProvFlags         = 0x00001000u; /* WTD_CACHE_ONLY_URL_RETRIEVAL */
                    _ret = (uint32_t)pWVT((HWND)(uintptr_t)INVALID_HANDLE_VALUE, &act, &wd);
                } else {
                    _ret = P21_MISSING;
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();
        }

        PROBE_BEGIN("p21.ac.auth.cqo_ntdll");
            DWORD enc = 0, ctype = 0, ftype = 0;
            BOOL ok = (pCQO && ntdll_p[0])
                ? pCQO(1u /* CERT_QUERY_OBJECT_FILE */, ntdll_p, 0x3FFEu, 0xEu, 0, &enc, &ctype, &ftype, NULL, NULL, NULL)
                : FALSE;
            _ret = ok ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ct=%lu ft=%lu", (unsigned long)ctype, (unsigned long)ftype);
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.auth.cqo_unsigned_pe");
            DWORD enc = 0, ctype = 0, ftype = 0;
            BOOL ok = pCQO
                ? pCQO(1u, unsig_p, 0x3FFEu, 0xEu, 0, &enc, &ctype, &ftype, NULL, NULL, NULL)
                : FALSE;
            _ret = ok ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p21.ac.auth.cqo_corrupt_sig");
            DWORD enc = 0, ctype = 0, ftype = 0;
            BOOL ok = pCQO
                ? pCQO(1u, badsig_p, 0x3FFEu, 0xEu, 0, &enc, &ctype, &ftype, NULL, NULL, NULL)
                : FALSE;
            _ret = ok ? 1u : 0u;
        PROBE_END();

        DeleteFileW(unsig_p);
        DeleteFileW(badsig_p);
    }

    /* --- 4F. Hardware / System Fingerprint Registry & Firmware (10 probes) --- */
    PROBE_BEGIN("p21.ac.fp.reg_bios");
        HKEY hk = NULL;
        LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", 0, KEY_READ, &hk);
        int any_val = 0;
        if (st == ERROR_SUCCESS && hk) {
            WCHAR v[128]; DWORD sz = sizeof(v), ty = 0;
            if (RegQueryValueExW(hk, L"BIOSVendor", NULL, &ty, (LPBYTE)v, &sz) == ERROR_SUCCESS ||
                (sz = sizeof(v), RegQueryValueExW(hk, L"SystemManufacturer", NULL, &ty, (LPBYTE)v, &sz) == ERROR_SUCCESS))
                any_val = 1;
            RegCloseKey(hk);
        }
        _ret = (uint32_t)st;
        snprintf(_extra, sizeof(_extra), "val=%d", any_val);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.ac.fp.reg_cpu0");
        HKEY hk = NULL;
        LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &hk);
        int has_name = 0, has_vend = 0, has_mhz = 0;
        if (st == ERROR_SUCCESS && hk) {
            WCHAR v[128]; DWORD sz = sizeof(v), ty = 0, mhz = 0;
            if (RegQueryValueExW(hk, L"ProcessorNameString", NULL, &ty, (LPBYTE)v, &sz) == ERROR_SUCCESS && ty == REG_SZ && sz > 2)
                has_name = 1;
            sz = sizeof(v);
            if (RegQueryValueExW(hk, L"VendorIdentifier", NULL, &ty, (LPBYTE)v, &sz) == ERROR_SUCCESS && ty == REG_SZ && sz > 2)
                has_vend = 1;
            sz = sizeof(mhz);
            if (RegQueryValueExW(hk, L"~MHz", NULL, &ty, (LPBYTE)&mhz, &sz) == ERROR_SUCCESS && ty == REG_DWORD && mhz > 0)
                has_mhz = 1;
            RegCloseKey(hk);
        }
        _ret = (uint32_t)st;
        snprintf(_extra, sizeof(_extra), "name=%d vend=%d mhz=%d", has_name, has_vend, has_mhz);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.ac.fp.reg_currentver_build");
        HKEY hk = NULL;
        LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hk);
        int ok_num = 0; DWORD ty = 0;
        if (st == ERROR_SUCCESS && hk) {
            WCHAR b[64]; DWORD sz = sizeof(b);
            if (RegQueryValueExW(hk, L"CurrentBuild", NULL, &ty, (LPBYTE)b, &sz) == ERROR_SUCCESS && ty == REG_SZ && b[0] >= L'0' && b[0] <= L'9')
                ok_num = 1;
            RegCloseKey(hk);
        }
        _ret = (uint32_t)st;
        snprintf(_extra, sizeof(_extra), "num=%d ty=%lu", ok_num, (unsigned long)ty);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.ac.fp.reg_currentver_sysroot");
        HKEY hk = NULL;
        LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hk);
        int match = 0;
        if (st == ERROR_SUCCESS && hk) {
            WCHAR sr[MAX_PATH], wd[MAX_PATH]; DWORD sz = sizeof(sr), ty = 0;
            UINT wl = GetWindowsDirectoryW(wd, MAX_PATH);
            if (RegQueryValueExW(hk, L"SystemRoot", NULL, &ty, (LPBYTE)sr, &sz) == ERROR_SUCCESS && ty == REG_SZ && wl > 0) {
                sr[MAX_PATH - 1] = 0;
                match = p21_wstr_ieq_n(sr, wcslen(sr), wd);
            }
            RegCloseKey(hk);
        }
        _ret = (uint32_t)st;
        snprintf(_extra, sizeof(_extra), "match=%d", match);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.ac.fp.reg_knowndlls");
        HKEY hk = NULL;
        LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs", 0, KEY_READ, &hk);
        int has_k32 = 0;
        if (st == ERROR_SUCCESS && hk) {
            WCHAR v[64]; DWORD sz = sizeof(v), ty = 0;
            if (RegQueryValueExW(hk, L"kernel32", NULL, &ty, (LPBYTE)v, &sz) == ERROR_SUCCESS && ty == REG_SZ)
                has_k32 = 1;
            RegCloseKey(hk);
        }
        _ret = (uint32_t)st;
        snprintf(_extra, sizeof(_extra), "k32=%d", has_k32);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p21.ac.fp.reg_missing");
        HKEY hk = NULL;
        _ret = (uint32_t)RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\__NoSuchKey_P21__", 0, KEY_READ, &hk);
        if (hk) RegCloseKey(hk);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    {
        typedef UINT (WINAPI *fn_GetSystemFirmwareTable)(DWORD, DWORD, PVOID, DWORD);
        fn_GetSystemFirmwareTable pGSFT = (fn_GetSystemFirmwareTable)gpa("kernel32.dll", "GetSystemFirmwareTable");
        const DWORD sig_rsmb = 0x52534D42u; /* 'RSMB' */
        UINT smbios_sz = 0;

        PROBE_BEGIN("p21.ac.fp.smbios_size");
            smbios_sz = pGSFT ? pGSFT(sig_rsmb, 0, NULL, 0) : 0;
            _ret = (smbios_sz > 8u) ? 1u : 0u;
            if (smbios_sz > 0) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.fp.smbios_read");
            int ok = 0, hdr_ok = 0;
            if (pGSFT && smbios_sz > 8u && smbios_sz < 4u * 1024u * 1024u) {
                BYTE *buf = (BYTE *)calloc(1, smbios_sz);
                if (buf) {
                    UINT got = pGSFT(sig_rsmb, 0, buf, smbios_sz);
                    ok = (got == smbios_sz);
                    DWORD tbl_len = *(const DWORD *)(buf + 4);
                    hdr_ok = (tbl_len > 0 && tbl_len <= smbios_sz - 8u);
                    free(buf);
                }
            }
            _ret = (ok && hdr_ok) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "ok=%d hdr=%d", ok, hdr_ok);
            if (ok) SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p21.ac.fp.smbios_small_buf");
            BYTE small[4];
            UINT r = pGSFT ? pGSFT(sig_rsmb, 0, small, sizeof(small)) : 0;
            _ret = (r > 4u) ? 1u : 0u;
        PROBE_END();

        PROBE_BEGIN("p21.ac.fp.fw_bad_provider");
            UINT r = pGSFT ? pGSFT(0x12345678u, 0, NULL, 0) : P21_MISSING;
            _ret = r;
        PROBE_END();
    }
}

static void probe_pass21_all(void)
{
    p21_dbg_probes();
    p21_mem_probes();
    p21_peb_probes();
    p21_ac_probes();
}
