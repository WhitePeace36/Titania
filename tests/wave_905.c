/*
 * tests/wave_905.c: Wave 905 Win11 10.0.26100 ntdll conformance & Matrix parity regressions (x64 & x86).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;
typedef struct { union { NTSTATUS_ Status; PVOID Pointer; }; ULONG_PTR Information; } IOSB_;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CID_;

static void init_ustr(USTR_ *u, const WCHAR *s)
{
    SIZE_T n = s ? wcslen(s) : 0;
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(OA_ *oa, HANDLE root, USTR_ *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->RootDirectory = root;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

typedef NTSTATUS_ (WINAPI *fn_NtQueryInformationThread)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_NtSetInformationThread)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_NtSetInformationProcess)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS_ (WINAPI *fn_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_NtOpenThread)(PHANDLE, ACCESS_MASK, OA_ *, CID_ *);
typedef NTSTATUS_ (WINAPI *fn_NtGetNextThread)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtGetNextProcess)(HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtCreateDirectoryObject)(PHANDLE, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtOpenDirectoryObject)(PHANDLE, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtCreateSection)(PHANDLE, ACCESS_MASK, OA_ *, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS_ (WINAPI *fn_NtProtectVirtualMemory)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_NtQueryDirectoryFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_ *, PVOID, ULONG, ULONG, BOOLEAN, USTR_ *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *fn_NtOpenKey)(PHANDLE, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *fn_NtRenameKey)(HANDLE, USTR_ *);
typedef NTSTATUS_ (WINAPI *fn_NtClose)(HANDLE);
typedef NTSTATUS_ (WINAPI *fn_RtlCreateAtomTable)(ULONG, PVOID *);
typedef NTSTATUS_ (WINAPI *fn_RtlDestroyAtomTable)(PVOID);
typedef NTSTATUS_ (WINAPI *fn_RtlAddAtomToAtomTable)(PVOID, PCWSTR, USHORT *);
typedef NTSTATUS_ (WINAPI *fn_RtlQueryAtomInAtomTable)(PVOID, USHORT, PULONG, PULONG, PWSTR, PULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlUnicodeToUTF8N)(PCHAR, ULONG, PULONG, PCWSTR, ULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlSetThreadErrorMode)(ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlCompressBuffer)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
typedef NTSTATUS_ (WINAPI *fn_RtlDecompressBuffer)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlDecompressFragment)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, ULONG, PULONG, PVOID);
typedef NTSTATUS_ (WINAPI *fn_RtlGetCompressionWorkSpaceSize)(USHORT, PULONG, PULONG);
typedef NTSTATUS_ (WINAPI *fn_RtlWow64GetCpuAreaInfo)(PVOID, ULONG, PVOID);
typedef PVOID     (WINAPI *fn_DelayLoadFailureHook)(LPCSTR, LPCSTR);
typedef PVOID     (WINAPI *fn_LdrResolveDelayLoadedAPI)(PVOID, PVOID, PVOID, PVOID, PVOID, ULONG);
typedef VOID      (WINAPI *fn_RtlCaptureContext)(PCONTEXT);
typedef VOID      (WINAPI *fn_RtlRestoreContext)(PCONTEXT, PEXCEPTION_RECORD);

#ifdef _WIN64
typedef union {
    struct { ULONG next; ULONG id; };
    ULONGLONG data;
} CP_ENTRY_;
typedef union {
    struct { ULONG counter; ULONG first; };
    ULONGLONG data;
} CP_LIST_;
typedef BOOLEAN (WINAPI *fn_RtlWow64PushCP)(CP_LIST_ *, CP_ENTRY_ *, PVOID *);
typedef BOOLEAN (WINAPI *fn_RtlWow64FlushCP)(CP_LIST_ *);
typedef CP_ENTRY_ *(WINAPI *fn_RtlWow64PopAllCP)(CP_LIST_ *, ULONG *);
#endif

static void test_carryover_and_matrix(HMODULE ntdll, HMODULE k32)
{
    fn_NtQueryInformationThread pQIT = (fn_NtQueryInformationThread)GetProcAddress(ntdll, "NtQueryInformationThread");
    CHK(pQIT != NULL, "NtQueryInformationThread missing");
    if (pQIT) {
        HANDLE hLim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId());
        HANDLE hFull = OpenThread(THREAD_QUERY_INFORMATION, FALSE, GetCurrentThreadId());
        CHK(hLim != NULL && hFull != NULL, "OpenThread failed");
        PVOID start = NULL;
        ULONG rlen = 0;
        NTSTATUS_ st = pQIT(hLim, 9 /* ThreadQuerySetWin32StartAddress */, &start, sizeof start, &rlen);
        CHK(st == (NTSTATUS_)0xC0000022, "QIT(9) limited: got 0x%08lx want 0xC0000022", (unsigned long)st);
        st = pQIT(hFull, 9, &start, sizeof start, &rlen);
        CHK(st == 0, "QIT(9) full: got 0x%08lx want 0", (unsigned long)st);
        CloseHandle(hLim);
        CloseHandle(hFull);
    }

    void *bad_dl = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHK(bad_dl != NULL && (ULONG_PTR)bad_dl > 0xFFFF, "VirtualAlloc PAGE_NOACCESS");
    if (bad_dl) {
        fn_DelayLoadFailureHook pK32Hook = (fn_DelayLoadFailureHook)GetProcAddress(k32, "DelayLoadFailureHook");
        if (pK32Hook) {
            CHK(pK32Hook((LPCSTR)bad_dl, "foo") == NULL, "k32 DelayLoadFailureHook unmapped dll");
            CHK(pK32Hook("foo.dll", (LPCSTR)bad_dl) == NULL, "k32 DelayLoadFailureHook unmapped fn");
        }
        HMODULE shlwapi = LoadLibraryA("shlwapi.dll");
        if (shlwapi) {
            fn_DelayLoadFailureHook pShHook = (fn_DelayLoadFailureHook)GetProcAddress(shlwapi, "DelayLoadFailureHook");
            if (pShHook) {
                CHK(pShHook((LPCSTR)bad_dl, "foo") == NULL, "shlwapi DelayLoadFailureHook unmapped");
            }
            FreeLibrary(shlwapi);
        }
        fn_LdrResolveDelayLoadedAPI pResolve = (fn_LdrResolveDelayLoadedAPI)GetProcAddress(ntdll, "LdrResolveDelayLoadedAPI");
        if (pResolve) {
            CHK(pResolve((PVOID)(ULONG_PTR)0xdead, bad_dl, NULL, NULL, bad_dl, 0) == NULL,
                "LdrResolveDelayLoadedAPI unmapped");
            CHK(pResolve(GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, 1) == NULL,
                "LdrResolveDelayLoadedAPI bad flags");
        }
        VirtualFree(bad_dl, 0, MEM_RELEASE);
    }
}

static void test_atom_reg_utf8(HMODULE ntdll)
{
    fn_RtlCreateAtomTable pCreate = (fn_RtlCreateAtomTable)GetProcAddress(ntdll, "RtlCreateAtomTable");
    fn_RtlDestroyAtomTable pDestroy = (fn_RtlDestroyAtomTable)GetProcAddress(ntdll, "RtlDestroyAtomTable");
    fn_RtlAddAtomToAtomTable pAdd = (fn_RtlAddAtomToAtomTable)GetProcAddress(ntdll, "RtlAddAtomToAtomTable");
    fn_RtlQueryAtomInAtomTable pQuery = (fn_RtlQueryAtomInAtomTable)GetProcAddress(ntdll, "RtlQueryAtomInAtomTable");
    PVOID tbl = NULL;
    CHK(pCreate && pCreate(37, &tbl) == 0 && tbl, "RtlCreateAtomTable");
    if (tbl) {
        USHORT atom = 0;
        CHK(pAdd(tbl, L"wave905_atom", &atom) == 0 && atom, "RtlAddAtomToAtomTable");
        ULONG ref = 0xDEAD, pin = 0xDEAD;
        NTSTATUS_ st = pQuery(tbl, atom, &ref, &pin, NULL, NULL);
        CHK(st == (NTSTATUS_)0xC0000005 && ref == 0xDEAD && pin == 0xDEAD,
            "RtlQueryAtomInAtomTable NULL NameLength: st=0x%08lx ref=%lu pin=%lu",
            (unsigned long)st, ref, pin);
        pDestroy(tbl);
    }

    fn_NtOpenKey pOpenKey = (fn_NtOpenKey)GetProcAddress(ntdll, "NtOpenKey");
    fn_NtRenameKey pRenameKey = (fn_NtRenameKey)GetProcAddress(ntdll, "NtRenameKey");
    fn_NtClose pClose = (fn_NtClose)GetProcAddress(ntdll, "NtClose");
    if (pOpenKey && pRenameKey && pClose) {
        USTR_ kn, empty;
        OA_ oa;
        HANDLE hk = NULL;
        init_ustr(&kn, L"\\Registry\\Machine\\Software");
        init_oa(&oa, NULL, &kn, 0x40);
        if (pOpenKey(&hk, KEY_READ, &oa) == 0 && hk) {
            init_ustr(&empty, L"");
            NTSTATUS_ st = pRenameKey(hk, &empty);
            CHK(st == (NTSTATUS_)0xC000000D, "NtRenameKey empty on RO key: got 0x%08lx want 0xC000000D", (unsigned long)st);
            pClose(hk);
        }
    }

    fn_RtlUnicodeToUTF8N pU2U8 = (fn_RtlUnicodeToUTF8N)GetProcAddress(ntdll, "RtlUnicodeToUTF8N");
    if (pU2U8) {
        char out[16];
        memset(out, 0x5A, sizeof out);
        ULONG written = 0xDEADBEEFu;
        NTSTATUS_ st = pU2U8(out, sizeof out, &written, L"AB", 3);
        CHK(st == (NTSTATUS_)0xC00000F3, "RtlUnicodeToUTF8N odd bytes: got 0x%08lx want 0xC00000F3", (unsigned long)st);
        CHK(written == 0xDEADBEEFu && out[0] == 0x5A, "RtlUnicodeToUTF8N odd bytes mutated output");
    }
}

static void test_dir_and_info(HMODULE ntdll)
{
    fn_NtQueryDirectoryFile pQDF = (fn_NtQueryDirectoryFile)GetProcAddress(ntdll, "NtQueryDirectoryFile");
    if (pQDF) {
        WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(dir, MAX_PATH, L"%swave905_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(dir, NULL);
        swprintf(fpath, MAX_PATH, L"%s\\..a", dir);
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        HANDLE hd = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHK(hd != INVALID_HANDLE_VALUE, "open temp dir");
        if (hd != INVALID_HANDLE_VALUE) {
            BYTE buf[512];
            IOSB_ io;
            USTR_ mask;

            /* Class 29 (FileObjectIdInformation) needs >= 72, class 32 (FileQuotaInformation) >= 56 */
            io.Status = (NTSTATUS_)0x12345678;
            NTSTATUS_ st = pQDF(hd, NULL, NULL, NULL, &io, buf, 71, 29, TRUE, NULL, TRUE);
            CHK(st == (NTSTATUS_)0xC0000004, "QDF cls=29 len=71: got 0x%08lx", (unsigned long)st);
            st = pQDF(hd, NULL, NULL, NULL, &io, buf, 55, 32, TRUE, NULL, TRUE);
            CHK(st == (NTSTATUS_)0xC0000004, "QDF cls=32 len=55: got 0x%08lx", (unsigned long)st);

            /* ".<" must NOT match "..a" (it may match "." / "..") */
            init_ustr(&mask, L".<");
            int saw_dota = 0;
            BOOLEAN restart = TRUE;
            for (int iter = 0; iter < 16; iter++) {
                st = pQDF(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 1 /* FileDirectoryInformation */, TRUE, restart ? &mask : NULL, restart);
                restart = FALSE;
                if (st != 0) break;
                ULONG nlen = *(ULONG *)(buf + 60);
                WCHAR *fname = (WCHAR *)(buf + 64);
                if (nlen == 6 && memcmp(fname, L"..a", 6) == 0) saw_dota = 1;
            }
            CHK(!saw_dota, "QDF '.<' must not match '..a'");

            CloseHandle(hd);
        }
        /* Reopen fresh handle to test initial STATUS_NO_SUCH_FILE leaves io.Status untouched + empty mask restart */
        hd = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (hd != INVALID_HANDLE_VALUE) {
            BYTE buf[512];
            IOSB_ io;
            USTR_ mask;
            init_ustr(&mask, L"no_such_905*");
            io.Status = (NTSTATUS_)0x12345678;
            NTSTATUS_ st = pQDF(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 1, TRUE, &mask, TRUE);
            CHK(st == (NTSTATUS_)0xC000000F, "QDF missing mask: got 0x%08lx want 0xC000000F", (unsigned long)st);
            CHK(io.Status == (NTSTATUS_)0x12345678, "QDF NO_SUCH_FILE touched io.Status: 0x%08lx", (unsigned long)io.Status);

            /* Restart with empty mask keeps previous mask and returns STATUS_NO_MORE_FILES */
            init_ustr(&mask, L"");
            st = pQDF(hd, NULL, NULL, NULL, &io, buf, sizeof buf, 1, TRUE, &mask, TRUE);
            CHK(st == (NTSTATUS_)0x80000006, "QDF restart empty mask: got 0x%08lx want 0x80000006", (unsigned long)st);
            CloseHandle(hd);
        }
        DeleteFileW(fpath);
        RemoveDirectoryW(dir);
    }

    fn_NtQueryInformationProcess pQIP = (fn_NtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");
    fn_NtSetInformationProcess pSIP = (fn_NtSetInformationProcess)GetProcAddress(ntdll, "NtSetInformationProcess");
    fn_NtQuerySystemInformation pQSI = (fn_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    fn_NtSetInformationThread pSIT = (fn_NtSetInformationThread)GetProcAddress(ntdll, "NtSetInformationThread");
    fn_RtlSetThreadErrorMode pSTEM = (fn_RtlSetThreadErrorMode)GetProcAddress(ntdll, "RtlSetThreadErrorMode");

    if (pQIP) {
        BYTE ql[64];
        ULONG ql_sz = sizeof(void *) == 8 ? 48 : 32;
        ULONG rlen = 0;
        NTSTATUS_ st = pQIP((HANDLE)(ULONG_PTR)0xdead, 1 /* ProcessQuotaLimits */, NULL, 0, NULL);
        CHK(st == (NTSTATUS_)0xC0000004, "QIP(1) len before handle precedence: got 0x%08lx", (unsigned long)st);
        st = pQIP(GetCurrentProcess(), 1, ql, ql_sz, &rlen);
        CHK(st == 0 && rlen == ql_sz, "QIP(1) ProcessQuotaLimits: st=0x%08lx rlen=%lu", (unsigned long)st, rlen);
    }
    if (pSIP) {
        struct { SIZE_T ReserveSize, ZeroBits; PVOID StackBase; } sa = { 0x40000, 0, NULL };
        NTSTATUS_ st = pSIP(GetCurrentProcess(), 41 /* ProcessThreadStackAllocation */, &sa, sizeof sa);
        CHK(st == 0 && sa.StackBase != NULL, "SIP(41) ProcessThreadStackAllocation: st=0x%08lx base=%p",
            (unsigned long)st, sa.StackBase);
        if (sa.StackBase) VirtualFree(sa.StackBase, 0, MEM_RELEASE);
    }
    if (pQSI) {
        ULONG align = 0, rlen = 0;
        NTSTATUS_ st = pQSI(58 /* SystemRecommendedSharedDataAlignment */, &align, sizeof align, &rlen);
        CHK(st == 0 && align == 64 && rlen == 4, "QSI(58): st=0x%08lx align=%lu rlen=%lu", (unsigned long)st, align, rlen);

        BYTE numa[16];
        memset(numa, 0xCC, sizeof numa);
        rlen = 0;
        st = pQSI(55 /* SystemNumaProcessorMap */, numa, 2, &rlen);
#ifdef _WIN64
        CHK(st == (NTSTATUS_)0xC0000004 && rlen == 4, "QSI(55) short: st=0x%08lx rlen=%lu", (unsigned long)st, rlen);
#else
        CHK(st == (NTSTATUS_)0xC0000004 && rlen == 0, "QSI(55) short: st=0x%08lx rlen=%lu", (unsigned long)st, rlen);
#endif
        st = pQSI(55, numa, sizeof numa, &rlen);
        CHK(st == 0 && numa[4] == 0xCC, "QSI(55) Reserved preserved: st=0x%08lx numa[4]=0x%02x", (unsigned long)st, numa[4]);
    }
    if (pSIT) {
        LONG bad_lo = 0, bad_hi = 32, priv = 16;
        CHK(pSIT(GetCurrentThread(), 2 /* ThreadPriority */, &bad_lo, sizeof bad_lo) == (NTSTATUS_)0xC000000D, "SIT(2) prio=0");
        CHK(pSIT(GetCurrentThread(), 2, &bad_hi, sizeof bad_hi) == (NTSTATUS_)0xC000000D, "SIT(2) prio=32");
        CHK(pSIT(GetCurrentThread(), 2, &priv, sizeof priv) == (NTSTATUS_)0xC0000061, "SIT(2) prio=16 priv");
    }
    if (pSTEM) {
        ULONG prev = 0;
        CHK(pSTEM(0x10, &prev) == 0, "RtlSetThreadErrorMode");
        BYTE *teb = (BYTE *)NtCurrentTeb();
        ULONG teb_mode = *(ULONG *)(teb + (sizeof(void *) == 8 ? 0x16B0 : 0x0F28));
        CHK(teb_mode == 0x10, "TEB HardErrorMode: got 0x%lx want 0x10", teb_mode);
        pSTEM(prev, NULL);
    }
}

static void test_lznt1_and_wow64(HMODULE ntdll)
{
    fn_RtlGetCompressionWorkSpaceSize pWS = (fn_RtlGetCompressionWorkSpaceSize)GetProcAddress(ntdll, "RtlGetCompressionWorkSpaceSize");
    fn_RtlCompressBuffer pComp = (fn_RtlCompressBuffer)GetProcAddress(ntdll, "RtlCompressBuffer");
    fn_RtlDecompressBuffer pDecomp = (fn_RtlDecompressBuffer)GetProcAddress(ntdll, "RtlDecompressBuffer");
    fn_RtlDecompressFragment pFrag = (fn_RtlDecompressFragment)GetProcAddress(ntdll, "RtlDecompressFragment");
    if (pWS && pComp && pDecomp && pFrag) {
        ULONG ws_c = 0, ws_f = 0;
        CHK(pWS(2 /* COMPRESSION_FORMAT_LZNT1 */, &ws_c, &ws_f) == 0, "RtlGetCompressionWorkSpaceSize");
        void *ws = malloc(ws_c > ws_f ? ws_c : ws_f);
        BYTE *in = (BYTE *)malloc(8192);
        BYTE *comp = (BYTE *)malloc(16384);
        BYTE *out = (BYTE *)malloc(8192);
        for (int i = 0; i < 4096; i++) in[i] = (BYTE)('A' + (i % 7));
        for (int i = 4096; i < 8192; i++) in[i] = (BYTE)('a' + (i % 5));
        ULONG csz = 0, dsz = 0;
        CHK(pComp(2, in, 8192, comp, 16384, 4096, &csz, ws) == 0 && csz > 0, "RtlCompressBuffer 8K");
        /* Fragment at offset 4096 skipping first compressed chunk */
        NTSTATUS_ st = pFrag(2, out, 64, comp, csz, 4096, &dsz, ws);
        CHK(st == 0 && dsz == 64 && memcmp(out, in + 4096, 64) == 0,
            "RtlDecompressFragment offset=4096: st=0x%08lx dsz=%lu", (unsigned long)st, dsz);
        /* Small output buffer decompress: Win11 returns STATUS_BAD_COMPRESSION_BUFFER */
        st = pDecomp(2, out, 32, comp, csz, &dsz);
        CHK(st == (NTSTATUS_)0xC0000242, "RtlDecompressBuffer small: st=0x%08lx", (unsigned long)st);
        free(ws); free(in); free(comp); free(out);
    }

    fn_RtlWow64GetCpuAreaInfo pCpu = (fn_RtlWow64GetCpuAreaInfo)GetProcAddress(ntdll, "RtlWow64GetCpuAreaInfo");
    if (pCpu) {
        struct { USHORT Flags, Machine; } cpu = { 0, 0x01C4 /* ARMNT */ };
        BYTE info[64];
        CHK(pCpu(&cpu, 0, info) == 0, "RtlWow64GetCpuAreaInfo ARMNT");
        cpu.Machine = 0xAA64 /* ARM64 */;
        CHK(pCpu(&cpu, 0, info) == 0, "RtlWow64GetCpuAreaInfo ARM64");
        cpu.Machine = 0;
        CHK(pCpu(&cpu, 0, info) == (NTSTATUS_)0xC000000D, "RtlWow64GetCpuAreaInfo machine=0");
    }

#ifdef _WIN64
    fn_RtlWow64PushCP pPush = (fn_RtlWow64PushCP)GetProcAddress(ntdll, "RtlWow64PushCrossProcessWorkOntoWorkList");
    fn_RtlWow64FlushCP pFlush = (fn_RtlWow64FlushCP)GetProcAddress(ntdll, "RtlWow64RequestCrossProcessHeavyFlush");
    fn_RtlWow64PopAllCP pPop = (fn_RtlWow64PopAllCP)GetProcAddress(ntdll, "RtlWow64PopAllCrossProcessWorkFromWorkList");
    if (pPush && pFlush && pPop) {
        struct { CP_LIST_ list; CP_ENTRY_ e[2]; } blk;
        memset(&blk, 0, sizeof blk);
        ULONG flush = 1;
        CHK(pPop(&blk.list, &flush) == NULL && flush == 0 && blk.list.counter == 0, "PopAll empty leaves counter=0");
        PVOID unk = (PVOID)(ULONG_PTR)1;
        CHK(pPush(&blk.list, &blk.e[0], &unk) == TRUE && unk == NULL, "Push entry");
        CHK(pFlush(&blk.list) == TRUE, "RequestCrossProcessHeavyFlush");
        CP_ENTRY_ *got = pPop(&blk.list, &flush);
        CHK(got == &blk.e[0] && flush == 1, "PopAll flush=%lu", flush);
    }
#endif
}

static void test_om_and_vm(HMODULE ntdll)
{
    fn_NtCreateDirectoryObject pCDO = (fn_NtCreateDirectoryObject)GetProcAddress(ntdll, "NtCreateDirectoryObject");
    fn_NtOpenDirectoryObject pODO = (fn_NtOpenDirectoryObject)GetProcAddress(ntdll, "NtOpenDirectoryObject");
    fn_NtCreateSection pCSec = (fn_NtCreateSection)GetProcAddress(ntdll, "NtCreateSection");
    fn_NtOpenThread pOT = (fn_NtOpenThread)GetProcAddress(ntdll, "NtOpenThread");
    fn_NtGetNextThread pGNT = (fn_NtGetNextThread)GetProcAddress(ntdll, "NtGetNextThread");
    fn_NtGetNextProcess pGNP = (fn_NtGetNextProcess)GetProcAddress(ntdll, "NtGetNextProcess");
    fn_NtQueryObject pQO = (fn_NtQueryObject)GetProcAddress(ntdll, "NtQueryObject");
    fn_NtProtectVirtualMemory pPVM = (fn_NtProtectVirtualMemory)GetProcAddress(ntdll, "NtProtectVirtualMemory");
    fn_NtClose pClose = (fn_NtClose)GetProcAddress(ntdll, "NtClose");

    if (pCDO && pODO && pClose) {
        OA_ oa;
        HANDLE d1 = NULL, d2 = NULL;
        init_oa(&oa, NULL, NULL, 0);
        CHK(pCDO(&d1, 0x000F000F, &oa) == 0 && d1, "NtCreateDirectoryObject anon");
        if (d1) {
            USTR_ empty;
            init_ustr(&empty, L"");
            init_oa(&oa, d1, &empty, 0);
            CHK(pODO(&d2, 1, &oa) == 0 && d2, "NtOpenDirectoryObject anon reopen");
            if (d2) pClose(d2);
            pClose(d1);
        }
    }
    if (pCSec) {
        WCHAR buf[8] = L"abc";
        USTR_ us;
        OA_ oa;
        HANDLE sh = NULL;
        LARGE_INTEGER max = { { 4096, 0 } };
        us.Length = 3; us.MaximumLength = 4; us.Buffer = (PWSTR)((BYTE *)buf + 1);
        init_oa(&oa, NULL, &us, 0);
        CHK(pCSec(&sh, SECTION_ALL_ACCESS, &oa, &max, PAGE_READWRITE, SEC_COMMIT, NULL) == (NTSTATUS_)0x80000002,
            "NtCreateSection misaligned Buffer -> STATUS_DATATYPE_MISALIGNMENT");
        us.Length = 2; us.MaximumLength = 0; us.Buffer = (PWSTR)(ULONG_PTR)0xdeadbee0u;
        CHK(pCSec(&sh, SECTION_ALL_ACCESS, &oa, &max, PAGE_READWRITE, SEC_COMMIT, NULL) == (NTSTATUS_)0xC0000005,
            "NtCreateSection unmapped Buffer -> STATUS_ACCESS_VIOLATION");
    }
    if (pOT) {
        HANDLE h = (HANDLE)(ULONG_PTR)0xdeadbeef;
        OA_ oa;
        CID_ cid = { NULL, (HANDLE)(ULONG_PTR)0x7FFFFFFEu };
        init_oa(&oa, NULL, NULL, 0);
        /* recorded on 10.0.26100: sweep111 q1440.openid.NtOpenThread.*: x64 keeps the handle, x86 zeroes it */
#ifdef _WIN64
        const HANDLE left = h;
#else
        const HANDLE left = NULL;
#endif
        CHK(pOT(&h, THREAD_QUERY_INFORMATION, &oa, &cid) == (NTSTATUS_)0xC000000B && h == left, "NtOpenThread, wrong id: STATUS_INVALID_CID, *out");
        h = (HANDLE)(ULONG_PTR)0xdeadbeef;
        cid.UniqueThread = (HANDLE)(ULONG_PTR)GetCurrentThreadId();
        CHK(pOT(&h, THREAD_QUERY_INFORMATION, NULL, &cid) == (NTSTATUS_)0xC0000005 && h == left, "NtOpenThread without attributes: STATUS_ACCESS_VIOLATION, *out");
        h = (HANDLE)(ULONG_PTR)0xdeadbeef;
        oa.Length = 0;
#ifdef _WIN64
        CHK(pOT(&h, THREAD_QUERY_INFORMATION, &oa, &cid) == 0 && h && h != left, "NtOpenThread, Length 0: ignored on x64");
        if (h && h != left && pClose) pClose(h);
#else
        CHK(pOT(&h, THREAD_QUERY_INFORMATION, &oa, &cid) == (NTSTATUS_)0xC000000D && h == (HANDLE)(ULONG_PTR)0xdeadbeef, "NtOpenThread, Length 0: STATUS_INVALID_PARAMETER, *out kept on x86");
        CHK(GetProcAddress(ntdll, "NtOpenProcess") != NULL, "NtOpenProcess resolved");
        cid.UniqueProcess = (HANDLE)(ULONG_PTR)GetCurrentProcessId(); cid.UniqueThread = NULL;
        CHK(((fn_NtOpenThread)GetProcAddress(ntdll, "NtOpenProcess"))(&h, PROCESS_QUERY_INFORMATION, &oa, &cid) == (NTSTATUS_)0xC000000D && h == (HANDLE)(ULONG_PTR)0xdeadbeef,
            "NtOpenProcess, Length 0: STATUS_INVALID_PARAMETER, *out kept on x86");
#endif
    }
    if (pGNT && pGNP && pClose) {
        HANDLE h = (HANDLE)(ULONG_PTR)0xdeadbeef;
        CHK(pGNT((HANDLE)(ULONG_PTR)0xdead, NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 0, &h) == (NTSTATUS_)0xC0000008 && h == NULL,
            "NtGetNextThread zeroes *out on fail");
        h = (HANDLE)(ULONG_PTR)0xdeadbeef;
        CHK(pGNT(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 1, &h) == (NTSTATUS_)0xC000000D && h == NULL,
            "NtGetNextThread flags=1 rejected (Win11 26100)");
        CHK(pGNT(GetCurrentProcess(), NULL, THREAD_QUERY_LIMITED_INFORMATION, 0, 2, &h) == (NTSTATUS_)0xC000000D && h == NULL,
            "NtGetNextThread flags=2");

        h = (HANDLE)(ULONG_PTR)0xdeadbeef;
        CHK(pGNP(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 1, &h) == 0 && h != NULL,
            "NtGetNextProcess reversed flags=1");
        if (h) pClose(h);
        CHK(pGNP(NULL, PROCESS_QUERY_LIMITED_INFORMATION, 0, 2, &h) == (NTSTATUS_)0xC000000D && h == NULL,
            "NtGetNextProcess flags=2");
    }
    if (pQO) {
        ULONG need = 0;
        pQO(NULL, 3 /* ObjectTypesInformation */, &need, sizeof need, &need);
        if (need > 64) {
            BYTE *b = (BYTE *)malloc(need + 64);
            ULONG rlen = 0;
            if (pQO(NULL, 3, b, need + 64, &rlen) == 0) {
                ULONG cnt = *(ULONG *)b;
                size_t align = sizeof(void *);
                BYTE *cur = b + ((sizeof(ULONG) + align - 1) & ~(align - 1));
                int saw_job = 0, saw_iocr = 0, saw_uapcr = 0;
                typedef struct {
                    USTR_ TypeName;
                    ULONG TotalNumberOfObjects, TotalNumberOfHandles;
                    ULONG TotalPagedPoolUsage, TotalNonPagedPoolUsage;
                    ULONG TotalNamePoolUsage, TotalHandleTableUsage;
                    ULONG HighWaterNumberOfObjects, HighWaterNumberOfHandles;
                    ULONG HighWaterPagedPoolUsage, HighWaterNonPagedPoolUsage;
                    ULONG HighWaterNamePoolUsage, HighWaterHandleTableUsage;
                    ULONG InvalidAttributes;
                    GENERIC_MAPPING GenericMapping;
                    ULONG ValidAccessMask;
                } OTI_HEAD_;
                for (ULONG i = 0; i < cnt && cur < b + rlen; i++) {
                    OTI_HEAD_ *t = (OTI_HEAD_ *)cur;
                    if (t->TypeName.Buffer) {
                        if (wcscmp(t->TypeName.Buffer, L"Job") == 0) {
                            saw_job = 1;
                            CHK(t->GenericMapping.GenericExecute == 0x00120000u && t->ValidAccessMask == 0x001F003Fu,
                                "Job mapping: gx=0x%lx valid=0x%lx", t->GenericMapping.GenericExecute, t->ValidAccessMask);
                        } else if (wcscmp(t->TypeName.Buffer, L"IoCompletionReserve") == 0) saw_iocr = 1;
                        else if (wcscmp(t->TypeName.Buffer, L"UserApcReserve") == 0) saw_uapcr = 1;
                    }
                    uintptr_t nxt = (uintptr_t)t->TypeName.Buffer + t->TypeName.MaximumLength;
                    cur = (BYTE *)((nxt + align - 1) & ~(align - 1));
                }
                CHK(saw_job && saw_iocr && saw_uapcr, "ObjectTypes missing Job/Reserve: %d %d %d", saw_job, saw_iocr, saw_uapcr);
            }
            free(b);
        }
    }
    if (pPVM) {
        void *mem = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_READWRITE);
        CHK(mem != NULL, "VirtualAlloc reserve");
        if (mem) {
            void *a = mem;
            SIZE_T sz = 4096;
            ULONG old = 0;
            NTSTATUS_ st = pPVM(GetCurrentProcess(), &a, &sz, PAGE_READONLY, &old);
            CHK(st == (NTSTATUS_)0xC000002D && old == PAGE_NOACCESS,
                "NtProtectVirtualMemory reserved: st=0x%08lx old=0x%lx", (unsigned long)st, old);
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }
}

#ifdef _WIN64
static void test_x64_seh_longjmp_and_gs(HMODULE ntdll)
{
    fn_RtlCaptureContext pCap = (fn_RtlCaptureContext)GetProcAddress(ntdll, "RtlCaptureContext");
    fn_RtlRestoreContext pRes = (fn_RtlRestoreContext)GetProcAddress(ntdll, "RtlRestoreContext");
    if (pCap && pRes) {
        CONTEXT ctx;
        _JUMP_BUFFER jb;
        EXCEPTION_RECORD rec;
        volatile LONG pass = 0;
        InterlockedIncrement(&pass);
        pCap(&ctx);
        InterlockedIncrement(&pass);
        setjmp((_JBTYPE *)&jb);
        InterlockedIncrement(&pass);
        if (pass == 3) {
            memset(&rec, 0, sizeof rec);
            rec.ExceptionCode = 0x80000026u /* STATUS_LONGJUMP */;
            rec.NumberParameters = 1;
            rec.ExceptionInformation[0] = (ULONG_PTR)&jb;
            jb.MxCsr = 0x1F80;
            pRes(&ctx, &rec);
            CHK(0, "RtlRestoreContext STATUS_LONGJUMP returned");
        } else {
            CHK(pass == 4, "STATUS_LONGJUMP pass=%ld want 4", pass);
            CHK(ctx.Rip == jb.Rip && ctx.Rsp == jb.Rsp, "STATUS_LONGJUMP ctx updated");
        }
    }

    /* push %gs; pop %gs; mov %gs:0x30, %rax; ret — must recover GS_BASE cleanly without crashing */
    BYTE *code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHK(code != NULL, "VirtualAlloc code");
    if (code) {
        static const BYTE stub[] = {
            0x66, 0x0f, 0xa8,                   /* push %gs */
            0x66, 0x0f, 0xa9,                   /* pop  %gs */
            0x65, 0x48, 0x8b, 0x04, 0x25,       /* movq %gs:0x30, %rax */
            0x30, 0x00, 0x00, 0x00,
            0xc3                                /* ret */
        };
        memcpy(code, stub, sizeof stub);
        void *(*fn)(void) = (void *(*)(void))code;
        void *teb = fn();
        CHK(teb == (void *)NtCurrentTeb(), "GS_BASE recovery: got %p want %p", teb, (void *)NtCurrentTeb());
        VirtualFree(code, 0, MEM_RELEASE);
    }
}
#endif

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    test_carryover_and_matrix(ntdll, k32);
    test_atom_reg_utf8(ntdll);
    test_dir_and_info(ntdll);
    test_lznt1_and_wow64(ntdll);
    test_om_and_vm(ntdll);
#ifdef _WIN64
    test_x64_seh_longjmp_and_gs(ntdll);
#endif
    if (g_fails) {
        printf("WAVE_905 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_905 OK\n");
    return 0;
}
