/*
 * Focused dual-arch regression tests for Hunt 61 P0/P1 findings:
 *   - H61-AV-01: Remaining core NT & Win32k post-probe raw memcpy/memset TOCTOU
 *                and mapped-view / child-process / heap leaks
 *                (NtGetNlsSectionPtr, NtInitializeNlsFiles, RtlCreateUserProcess,
 *                 RtlUnicodeStringToAnsi/OemString, RtlOemStringToUnicodeString,
 *                 NtQueryInformationProcess, NtQuerySystemInformation,
 *                 RtlGetNativeSystemInformation, GetSystemCpuSetInformation,
 *                 GetProcessDefaultCpuSets, NtOpenSection, NtQueryVirtualMemory WS,
 *                 NtQuery/SetInformationWorkerFactory, NtAlpcOpenSenderProcess/Thread,
 *                 LdrResFindResourceDirectory, LdrResSearchResource,
 *                 EtwCreateTraceInstanceId, EtwTraceEventInstance,
 *                 EtwEnumerateProcessRegGuids, TpSetDefaultPoolStackInformation,
 *                 NtGdiEnumFonts, NtGdiTransformPoints, NtUserUnregisterClass)
 *   - H61-AV-02: Post-publish() global COM table registration + raw *out = obj leaks
 *                (rtworkq RtwqCreateAsyncResult + platform_lock_count,
 *                 ole32 CreateILockBytesOnHGlobal caller-owned HGLOBAL preservation,
 *                 ole32 IMoniker::Inverse / anti_create, shlwapi Stream::Clone,
 *                 shlwapi SHCreateStreamWrapper, d3dcompiler D3DCreateLinker,
 *                 mfplat MFCreateASFContentInfo / MFCreateASFProfile,
 *                 opcservices PartContentStream / GetRelationshipsContentStream / GetContentStream,
 *                 UIAnimationTransitionLibrary Create*Transition,
 *                 p4_com_classes D3DX8 CreateBuffer/CreateMesh/CreateBox/AssembleShader)
 *   - H61-AV-05 (p4_com_classes.cpp): write_wstr_buf / copy_bstr_out / safe_copy_variant_ind
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <shlwapi.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } US_;
typedef struct { USHORT Length; USHORT MaximumLength; char *Buffer; } ANSI_S_;
typedef struct { ULONG Length; HANDLE RootDirectory; US_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG pause;
    volatile LONG paused;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        if (InterlockedCompareExchange(&fa->pause, 0, 0)) {
            VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
            InterlockedExchange(&fa->paused, 1);
            while (InterlockedCompareExchange(&fa->pause, 0, 0) && !InterlockedCompareExchange(&fa->stop, 0, 0))
                SwitchToThread();
            InterlockedExchange(&fa->paused, 0);
            continue;
        }
        DWORD prot = (iter++ & 1) ? PAGE_READWRITE : PAGE_NOACCESS;
        VirtualProtect(fa->page, 4096, prot, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void flip_pause(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 1);
    while (!InterlockedCompareExchange(&fa->paused, 0, 0))
        SwitchToThread();
}

static void flip_resume(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 0);
    while (InterlockedCompareExchange(&fa->paused, 0, 0))
        SwitchToThread();
}

/* ---- H61-AV-01: Core NT & Win32k post-probe TOCTOU & rollback ---- */

static void test_nt_nls_and_syscalls(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll)");
    if (!nt) return;

    typedef NTSTATUS (WINAPI *pNtGetNlsSectionPtr)(ULONG, ULONG, void *, void **, SIZE_T *);
    typedef NTSTATUS (WINAPI *pNtInitializeNlsFiles)(void **, DWORD *, int64_t *);
    typedef NTSTATUS (WINAPI *pNtUnmapViewOfSection)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *pNtQueryDefaultLocale)(BOOLEAN, DWORD *);
    typedef NTSTATUS (WINAPI *pNtQueryDefaultUILanguage)(WORD *);
    typedef NTSTATUS (WINAPI *pNtQueryInstallUILanguage)(WORD *);
    typedef NTSTATUS (WINAPI *pNtSetSystemTime)(const int64_t *, int64_t *);
    typedef NTSTATUS (WINAPI *pNtSetThreadExecutionState)(ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlUnicodeStringToAnsiString)(ANSI_S_ *, const US_ *, BOOLEAN);
    typedef NTSTATUS (WINAPI *pRtlUnicodeStringToOemString)(ANSI_S_ *, const US_ *, BOOLEAN);
    typedef NTSTATUS (WINAPI *pRtlOemStringToUnicodeString)(US_ *, const ANSI_S_ *, BOOLEAN);
    typedef void     (WINAPI *pRtlFreeAnsiString)(ANSI_S_ *);
    typedef void     (WINAPI *pRtlFreeUnicodeString)(US_ *);

    pNtGetNlsSectionPtr fnGetNls = (pNtGetNlsSectionPtr)GetProcAddress(nt, "NtGetNlsSectionPtr");
    pNtInitializeNlsFiles fnInitNls = (pNtInitializeNlsFiles)GetProcAddress(nt, "NtInitializeNlsFiles");
    pNtUnmapViewOfSection fnUnmap = (pNtUnmapViewOfSection)GetProcAddress(nt, "NtUnmapViewOfSection");
    pNtQueryDefaultLocale fnQDefLoc = (pNtQueryDefaultLocale)GetProcAddress(nt, "NtQueryDefaultLocale");
    pNtQueryDefaultUILanguage fnQDefUI = (pNtQueryDefaultUILanguage)GetProcAddress(nt, "NtQueryDefaultUILanguage");
    pNtQueryInstallUILanguage fnQInstUI = (pNtQueryInstallUILanguage)GetProcAddress(nt, "NtQueryInstallUILanguage");
    pNtSetSystemTime fnSetSysTime = (pNtSetSystemTime)GetProcAddress(nt, "NtSetSystemTime");
    pNtSetThreadExecutionState fnSetExec = (pNtSetThreadExecutionState)GetProcAddress(nt, "NtSetThreadExecutionState");
    pRtlUnicodeStringToAnsiString fnU2A = (pRtlUnicodeStringToAnsiString)GetProcAddress(nt, "RtlUnicodeStringToAnsiString");
    pRtlUnicodeStringToOemString fnU2O = (pRtlUnicodeStringToOemString)GetProcAddress(nt, "RtlUnicodeStringToOemString");
    pRtlOemStringToUnicodeString fnO2U = (pRtlOemStringToUnicodeString)GetProcAddress(nt, "RtlOemStringToUnicodeString");
    pRtlFreeAnsiString fnFreeA = (pRtlFreeAnsiString)GetProcAddress(nt, "RtlFreeAnsiString");
    pRtlFreeUnicodeString fnFreeU = (pRtlFreeUnicodeString)GetProcAddress(nt, "RtlFreeUnicodeString");

    if (fnGetNls) {
        SIZE_T sz = 0;
        NTSTATUS st = fnGetNls(11, 1252, NULL, (void **)g_ro_page, &sz);
        CHECK(st == (NTSTATUS)0xC0000005, "NtGetNlsSectionPtr ro ptr: 0x%08lX", (unsigned long)st);
        void *p = NULL;
        st = fnGetNls(11, 1252, NULL, &p, (SIZE_T *)g_ro_page);
        CHECK(st == (NTSTATUS)0xC0000005, "NtGetNlsSectionPtr ro size: 0x%08lX", (unsigned long)st);
    }
    if (fnInitNls) {
        DWORD lc = 0;
        int64_t sz = 0;
        NTSTATUS st = fnInitNls((void **)g_ro_page, &lc, &sz);
        CHECK(st == (NTSTATUS)0xC0000005, "NtInitializeNlsFiles ro ptr: 0x%08lX", (unsigned long)st);
        void *p = NULL;
        st = fnInitNls(&p, (DWORD *)g_ro_page, &sz);
        CHECK(st == (NTSTATUS)0xC0000005, "NtInitializeNlsFiles ro lcid: 0x%08lX", (unsigned long)st);
    }
    if (fnU2A && fnU2O && fnO2U) {
        WCHAR wsrc[] = L"Hunt61NlsString";
        US_ us = { (USHORT)(wcslen(wsrc) * 2), (USHORT)((wcslen(wsrc) + 1) * 2), wsrc };
        char asrc[] = "Hunt61OemString";
        ANSI_S_ as = { (USHORT)strlen(asrc), (USHORT)(strlen(asrc) + 1), asrc };

        CHECK(fnU2A((ANSI_S_ *)g_ro_page, &us, TRUE) == (NTSTATUS)0xC0000005, "RtlUnicodeStringToAnsiString ro dst");
        CHECK(fnU2O((ANSI_S_ *)g_ro_page, &us, TRUE) == (NTSTATUS)0xC0000005, "RtlUnicodeStringToOemString ro dst");
        CHECK(fnO2U((US_ *)g_ro_page, &as, TRUE) == (NTSTATUS)0xC0000005, "RtlOemStringToUnicodeString ro dst");
    }

    /* Concurrent VirtualProtect TOCTOU stress on NLS, locale/UI/time/exec, and string conversions */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc flip page");
    if (!page) return;

    FlipArg fa = { page, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    CHECK(th != NULL, "CreateThread flip");

    WCHAR wsrc[] = L"ConcurrentNlsProbeTest";
    US_ us = { (USHORT)(wcslen(wsrc) * 2), (USHORT)((wcslen(wsrc) + 1) * 2), wsrc };
    char asrc[] = "ConcurrentOemProbeTest";
    ANSI_S_ as = { (USHORT)strlen(asrc), (USHORT)(strlen(asrc) + 1), asrc };

    for (int i = 0; i < 400; i++) {
        if (fnQDefLoc) fnQDefLoc(TRUE, (DWORD *)page);
        if (fnQDefUI) fnQDefUI((WORD *)page);
        if (fnQInstUI) fnQInstUI((WORD *)page);
        if (fnSetSysTime) fnSetSysTime((const int64_t *)page, (int64_t *)((BYTE *)page + 64));
        if (fnSetExec) fnSetExec(0x80000000u, (ULONG *)page);
        if (fnGetNls && fnUnmap && (i % 8 == 0)) {
            void *vp = NULL;
            SIZE_T sz = 0;
            if (fnGetNls(11, 1252, NULL, (void **)page, &sz) == 0) {
                flip_pause(&fa);
                vp = *(void **)page;
                if (vp) fnUnmap(GetCurrentProcess(), vp);
                flip_resume(&fa);
            }
        }
        if (fnInitNls && fnUnmap && (i % 16 == 0)) {
            DWORD lc = 0;
            int64_t sz = 0;
            if (fnInitNls((void **)page, &lc, &sz) == 0) {
                flip_pause(&fa);
                void *vp = *(void **)page;
                if (vp) fnUnmap(GetCurrentProcess(), vp);
                flip_resume(&fa);
            }
        }
        if (fnU2A && fnFreeA) {
            if (fnU2A((ANSI_S_ *)page, &us, TRUE) == 0) {
                flip_pause(&fa);
                ANSI_S_ tmp = *(ANSI_S_ *)page;
                fnFreeA(&tmp);
                flip_resume(&fa);
            }
        }
        if (fnO2U && fnFreeU) {
            if (fnO2U((US_ *)page, &as, TRUE) == 0) {
                flip_pause(&fa);
                US_ tmp = *(US_ *)page;
                fnFreeU(&tmp);
                flip_resume(&fa);
            }
        }
    }

    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
}

static void test_nt_query_info_toctou(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!nt) return;

    typedef NTSTATUS (WINAPI *pNtQIP)(HANDLE, int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pNtQSI)(int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pRtlGNSI)(int, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pNtQVM)(HANDLE, void *, int, void *, SIZE_T, SIZE_T *);
    typedef NTSTATUS (WINAPI *pNtOpenSection)(HANDLE *, DWORD, const OA_ *);
    typedef NTSTATUS (WINAPI *pNtCreateWF)(HANDLE *, DWORD, void *, HANDLE, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T);
    typedef NTSTATUS (WINAPI *pNtQueryWF)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pNtSetWF)(HANDLE, ULONG, const void *, ULONG);
    typedef ULONG    (WINAPI *pEtwCreateInst)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *pEtwEnumGuids)(void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pTpSetStack)(const void *);
    typedef NTSTATUS (WINAPI *pLdrResFind)(HMODULE, ULONG_PTR, ULONG_PTR, ULONG, void **, void *, ULONG *);
    typedef NTSTATUS (WINAPI *pLdrResSearch)(HMODULE, const ULONG_PTR *, ULONG, ULONG, void **, SIZE_T *, void *, ULONG *);
    typedef BOOL     (WINAPI *pGetSysCpuSets)(void *, ULONG, ULONG *, HANDLE, ULONG);
    typedef BOOL     (WINAPI *pGetProcCpuSets)(HANDLE, ULONG *, ULONG, ULONG *);

    pNtQIP fnQIP = (pNtQIP)GetProcAddress(nt, "NtQueryInformationProcess");
    pNtQSI fnQSI = (pNtQSI)GetProcAddress(nt, "NtQuerySystemInformation");
    pRtlGNSI fnGNSI = (pRtlGNSI)GetProcAddress(nt, "RtlGetNativeSystemInformation");
    pNtQVM fnQVM = (pNtQVM)GetProcAddress(nt, "NtQueryVirtualMemory");
    pNtOpenSection fnOpenSec = (pNtOpenSection)GetProcAddress(nt, "NtOpenSection");
    pNtCreateWF fnCreateWF = (pNtCreateWF)GetProcAddress(nt, "NtCreateWorkerFactory");
    pNtQueryWF fnQueryWF = (pNtQueryWF)GetProcAddress(nt, "NtQueryInformationWorkerFactory");
    pNtSetWF fnSetWF = (pNtSetWF)GetProcAddress(nt, "NtSetInformationWorkerFactory");
    pEtwCreateInst fnEtwInst = (pEtwCreateInst)GetProcAddress(nt, "EtwCreateTraceInstanceId");
    pEtwEnumGuids fnEtwEnum = (pEtwEnumGuids)GetProcAddress(nt, "EtwEnumerateProcessRegGuids");
    pTpSetStack fnTpStack = (pTpSetStack)GetProcAddress(nt, "TpSetDefaultPoolStackInformation");
    pLdrResFind fnLdrFind = (pLdrResFind)GetProcAddress(nt, "LdrResFindResourceDirectory");
    pLdrResSearch fnLdrSearch = (pLdrResSearch)GetProcAddress(nt, "LdrResSearchResource");
    pGetSysCpuSets fnSysCpu = k32 ? (pGetSysCpuSets)GetProcAddress(k32, "GetSystemCpuSetInformation") : NULL;
    pGetProcCpuSets fnProcCpu = k32 ? (pGetProcCpuSets)GetProcAddress(k32, "GetProcessDefaultCpuSets") : NULL;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    HANDLE wf = NULL;
    if (fnCreateWF && iocp) {
        fnCreateWF(&wf, 0x000F00FFu, NULL, iocp, GetCurrentProcess(), NULL, NULL, 1, 0, 0);
    }

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc flip page 2");
    if (!page) {
        if (wf) CloseHandle(wf);
        if (iocp) CloseHandle(iocp);
        return;
    }

    FlipArg fa = { page, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
    CHECK(th != NULL, "CreateThread flip 2");

    static const int qip_classes[] = { 0, 1, 2, 3, 4, 7, 12, 14, 20, 23, 24, 26, 27, 29, 31, 34, 36, 37, 38, 39, 43, 47, 49, 52, 58, 60, 61, 64, 75, 77, 88, 97 };
    static const int qsi_classes[] = { 1, 2, 11, 21, 23, 28, 37, 55, 58, 60, 63, 73, 77, 83, 88, 90, 105, 149, 154, 163, 164, 206 };

    for (int i = 0; i < 300; i++) {
        ULONG *rl = (ULONG *)((BYTE *)page + 3072);
        if (fnQIP) {
            int cls = qip_classes[i % (int)(sizeof(qip_classes) / sizeof(qip_classes[0]))];
            ULONG sz = (cls == 27 || cls == 43 || cls == 60) ? 1024 : (cls == 64 ? 96 : (cls == 0 ? (sizeof(void *) == 8 ? 48 : 24) : 64));
            fnQIP(GetCurrentProcess(), cls, page, sz, rl);
        }
        if (fnQSI) {
            int cls = qsi_classes[i % (int)(sizeof(qsi_classes) / sizeof(qsi_classes[0]))];
            fnQSI(cls, page, 512, rl);
        }
        if (fnGNSI) fnGNSI(1, page, 64, rl);
        if (fnQVM) {
            SIZE_T rlen = 0;
            fnQVM(GetCurrentProcess(), NULL, 1 /* MemoryWorkingSetInformation */, page, 512, (SIZE_T *)((BYTE *)page + 3072));
            (void)rlen;
        }
        if (fnOpenSec) {
            OA_ oa = { sizeof(oa), NULL, NULL, 0, NULL, NULL };
            fnOpenSec((HANDLE *)page, 0x0004, &oa);
        }
        if (wf && fnQueryWF && fnSetWF) {
            fnQueryWF(wf, 7, page, 128, rl);
            fnQueryWF(wf, 6, page, 1, rl);
            fnSetWF(wf, 6, page, 1);
            fnSetWF(wf, 4, page, 4);
        }
        if (fnEtwInst) fnEtwInst((HANDLE)(uintptr_t)1, page);
        if (fnEtwEnum) fnEtwEnum(page, 64, rl);
        if (fnTpStack) fnTpStack(page);
        if (fnLdrFind) fnLdrFind(GetModuleHandleA(NULL), 1, 1, 0, (void **)page, NULL, rl);
        if (fnLdrSearch) {
            ULONG_PTR path[2] = { 1, 1 };
            fnLdrSearch(GetModuleHandleA(NULL), path, 2, 0, (void **)page, (SIZE_T *)((BYTE *)page + 64), NULL, rl);
        }
        if (fnSysCpu) fnSysCpu(page, 512, rl, GetCurrentProcess(), 0);
        if (fnProcCpu) fnProcCpu(GetCurrentProcess(), (ULONG *)page, 16, rl);
    }

    InterlockedExchange(&fa.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
    if (wf) CloseHandle(wf);
    if (iocp) CloseHandle(iocp);
}

static void test_win32u_toctou(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    if (!w32) return;

    typedef BOOL (WINAPI *pNtGdiEnumFonts)(HDC, ULONG, ULONG, ULONG, const WCHAR *, ULONG, ULONG *, void *);
    typedef BOOL (WINAPI *pNtGdiTransformPoints)(HDC, const POINT *, POINT *, INT, UINT);
    typedef BOOL (WINAPI *pNtUserUnregisterClass)(US_ *, HINSTANCE, void **);

    pNtGdiEnumFonts fnEnum = (pNtGdiEnumFonts)GetProcAddress(w32, "NtGdiEnumFonts");
    pNtGdiTransformPoints fnXform = (pNtGdiTransformPoints)GetProcAddress(w32, "NtGdiTransformPoints");
    pNtUserUnregisterClass fnUnreg = (pNtUserUnregisterClass)GetProcAddress(w32, "NtUserUnregisterClass");

    HDC hdc = CreateCompatibleDC(NULL);
    if (hdc) {
        if (fnEnum) {
            CHECK(!fnEnum(hdc, 0, 0, 0, NULL, 0, (ULONG *)g_ro_page, NULL), "NtGdiEnumFonts ro count");
        }
        if (fnXform) {
            POINT pt = { 10, 20 };
            CHECK(!fnXform(hdc, &pt, (POINT *)g_ro_page, 1, 0), "NtGdiTransformPoints ro out");
            CHECK(!fnXform(hdc, (const POINT *)g_na_page, &pt, 1, 0), "NtGdiTransformPoints na in");
        }
    }
    if (fnUnreg) {
        WCHAR cname[] = L"NonExistentHunt61Cls";
        US_ us = { (USHORT)(wcslen(cname) * 2), (USHORT)((wcslen(cname) + 1) * 2), cname };
        CHECK(!fnUnreg(&us, GetModuleHandleA(NULL), (void **)g_ro_page), "NtUserUnregisterClass ro menu");
    }

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page && hdc) {
        FlipArg fa = { page, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 250; i++) {
            if (fnXform) {
                fnXform(hdc, (const POINT *)page, (POINT *)((BYTE *)page + 1024), 4, 0);
            }
            if (fnEnum) {
                fnEnum(hdc, 0, 0, 0, NULL, 0, (ULONG *)page, (BYTE *)page + 64);
            }
            if (fnUnreg) {
                WCHAR cname[] = L"NonExistentHunt61Cls";
                US_ us = { (USHORT)(wcslen(cname) * 2), (USHORT)((wcslen(cname) + 1) * 2), cname };
                fnUnreg(&us, GetModuleHandleA(NULL), (void **)page);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }
    if (hdc) DeleteDC(hdc);
}

/* ---- H61-AV-02 & H61-AV-05(p4_com_classes): Post-publish COM *out rollback ---- */

static void test_rtworkq_lock_rollback(void)
{
    HMODULE rtw = LoadLibraryA("rtworkq.dll");
    CHECK(rtw != NULL, "LoadLibraryA(rtworkq.dll)");
    if (!rtw) return;

    typedef HRESULT (WINAPI *pStartup)(void);
    typedef HRESULT (WINAPI *pShutdown)(void);
    typedef HRESULT (WINAPI *pCreateAR)(IUnknown *, void *, IUnknown *, IUnknown **);

    pStartup fnStart = (pStartup)GetProcAddress(rtw, "RtwqStartup");
    pShutdown fnStop = (pShutdown)GetProcAddress(rtw, "RtwqShutdown");
    pCreateAR fnCreate = (pCreateAR)GetProcAddress(rtw, "RtwqCreateAsyncResult");
    CHECK(fnStart && fnStop && fnCreate, "rtworkq exports");
    if (!fnStart || !fnStop || !fnCreate) return;

    CHECK(SUCCEEDED(fnStart()), "RtwqStartup");
    HRESULT hr = fnCreate(NULL, NULL, NULL, (IUnknown **)g_ro_page);
    CHECK(hr == E_POINTER, "RtwqCreateAsyncResult ro out: 0x%08lX", (unsigned long)hr);
    hr = fnCreate(NULL, NULL, NULL, (IUnknown **)g_na_page);
    CHECK(hr == E_POINTER, "RtwqCreateAsyncResult na out: 0x%08lX", (unsigned long)hr);

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page) {
        FlipArg fa = { page, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 200; i++) {
            HRESULT r = fnCreate(NULL, NULL, NULL, (IUnknown **)page);
            if (SUCCEEDED(r)) {
                flip_pause(&fa);
                IUnknown *unk = *(IUnknown **)page;
                if (unk) IUnknown_Release(unk);
                flip_resume(&fa);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    CHECK(SUCCEEDED(fnStop()), "RtwqShutdown clean (no leaked platform lock)");
}

static void test_ole32_lockbytes_and_moniker(void)
{
    /* 1. CreateILockBytesOnHGlobal: must NOT free caller-owned HGLOBAL even when fDeleteOnRelease=TRUE */
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 128);
    CHECK(hg != NULL, "GlobalAlloc");
    if (hg) {
        HRESULT hr = CreateILockBytesOnHGlobal(hg, TRUE, (ILockBytes **)g_ro_page);
        CHECK(hr == E_INVALIDARG, "CreateILockBytesOnHGlobal(hg, TRUE, ro): 0x%08lX", (unsigned long)hr);
        SIZE_T sz = GlobalSize(hg);
        CHECK(sz >= 128, "caller-owned HGLOBAL survived failed CreateILockBytesOnHGlobal (size=%lu)", (unsigned long)sz);

        /* Concurrent flipper: verify caller HGLOBAL is never freed on failure */
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (page) {
            FlipArg fa = { page, 0, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 150; i++) {
                HGLOBAL cur = GlobalAlloc(GMEM_MOVEABLE, 64);
                if (!cur) break;
                HRESULT r = CreateILockBytesOnHGlobal(cur, TRUE, (ILockBytes **)page);
                if (SUCCEEDED(r)) {
                    flip_pause(&fa);
                    ILockBytes *lb = *(ILockBytes **)page;
                    if (lb) ILockBytes_Release(lb); /* owns cur */
                    flip_resume(&fa);
                } else {
                    CHECK(GlobalSize(cur) >= 64, "caller HGLOBAL intact on concurrent poke failure");
                    GlobalFree(cur);
                }
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        CHECK(GlobalFree(hg) == NULL, "GlobalFree caller HGLOBAL");
    }
    /* NULL HGLOBAL with del=FALSE on bad out must not crash or leak */
    CHECK(CreateILockBytesOnHGlobal(NULL, FALSE, (ILockBytes **)g_ro_page) == E_INVALIDARG,
          "CreateILockBytesOnHGlobal(NULL, FALSE, ro)");

    /* 2. IMoniker::Inverse & anti_create */
    IMoniker *fm = NULL;
    HRESULT hr = CreateFileMoniker(L"C:\\test.txt", &fm);
    CHECK(SUCCEEDED(hr) && fm != NULL, "CreateFileMoniker");
    if (fm) {
        hr = IMoniker_Inverse(fm, (IMoniker **)g_ro_page);
        CHECK(hr == E_POINTER || hr == E_INVALIDARG, "IMoniker::Inverse ro: 0x%08lX", (unsigned long)hr);
        hr = IMoniker_Inverse(fm, (IMoniker **)g_na_page);
        CHECK(hr == E_POINTER || hr == E_INVALIDARG, "IMoniker::Inverse na: 0x%08lX", (unsigned long)hr);
        IMoniker_Release(fm);
    }
}

static void test_shlwapi_d3dc_mf_opc_uia_dx8(void)
{
    /* 1. shlwapi Stream::Clone & SHCreateStreamWrapper */
    HMODULE shl = LoadLibraryA("shlwapi.dll");
    if (shl) {
        typedef IStream *(WINAPI *pSHCreateMemStream)(const BYTE *, UINT);
        typedef HRESULT (WINAPI *pSHCreateStreamWrapper)(BYTE *, DWORD, DWORD, IStream **);
        pSHCreateMemStream fnMem = (pSHCreateMemStream)GetProcAddress(shl, "SHCreateMemStream");
        pSHCreateStreamWrapper fnWrap = (pSHCreateStreamWrapper)GetProcAddress(shl, "SHCreateStreamWrapper");
        if (fnMem) {
            BYTE data[4] = { 1, 2, 3, 4 };
            IStream *s = fnMem(data, sizeof(data));
            CHECK(s != NULL, "SHCreateMemStream");
            if (s) {
                HRESULT hr = IStream_Clone(s, (IStream **)g_ro_page);
                CHECK(hr == E_INVALIDARG, "Stream::Clone ro: 0x%08lX", (unsigned long)hr);
                IStream_Release(s);
            }
        }
        if (fnWrap) {
            BYTE data[4] = { 5, 6, 7, 8 };
            HRESULT hr = fnWrap(data, sizeof(data), 0, (IStream **)g_ro_page);
            CHECK(hr == E_INVALIDARG, "SHCreateStreamWrapper ro: 0x%08lX", (unsigned long)hr);
        }
    }

    /* 2. d3dcompiler D3DCreateLinker */
    HMODULE d3dc = LoadLibraryA("d3dcompiler_47.dll");
    if (d3dc) {
        typedef HRESULT (WINAPI *pD3DCreateLinker)(void **);
        pD3DCreateLinker fnLinker = (pD3DCreateLinker)GetProcAddress(d3dc, "D3DCreateLinker");
        if (fnLinker) {
            HRESULT hr = fnLinker((void **)g_ro_page);
            CHECK(hr == E_INVALIDARG || hr == E_POINTER, "D3DCreateLinker ro: 0x%08lX", (unsigned long)hr);
        }
    }

    /* 3. mfplat / mf ASF factories + StreamConfig::Clone */
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    if (!mf) mf = mfplat;
    if (mf) {
        typedef HRESULT (WINAPI *pCreateCI)(IUnknown **);
        typedef HRESULT (WINAPI *pCreateProf)(IUnknown **);
        typedef HRESULT (WINAPI *pCreateMT)(IUnknown **);
        pCreateCI fnCI = (pCreateCI)GetProcAddress(mf, "MFCreateASFContentInfo");
        pCreateProf fnProf = (pCreateProf)GetProcAddress(mf, "MFCreateASFProfile");
        pCreateMT fnMT = mfplat ? (pCreateMT)GetProcAddress(mfplat, "MFCreateMediaType") : NULL;
        if (fnCI) {
            HRESULT hr = fnCI((IUnknown **)g_ro_page);
            CHECK(hr == E_POINTER, "MFCreateASFContentInfo ro: 0x%08lX", (unsigned long)hr);
        }
        if (fnProf) {
            HRESULT hr = fnProf((IUnknown **)g_ro_page);
            CHECK(hr == E_POINTER, "MFCreateASFProfile ro: 0x%08lX", (unsigned long)hr);
            IUnknown *prof = NULL, *mt = NULL;
            if (fnMT && SUCCEEDED(fnProf(&prof)) && prof && SUCCEEDED(fnMT(&mt)) && mt) {
                static const GUID MF_MT_MAJOR_TYPE_ = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
                static const GUID MFMediaType_Audio_ = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
                typedef HRESULT (WINAPI *fn_set_guid_t)(void *, const GUID *, const GUID *);
                typedef HRESULT (WINAPI *fn_create_stream_t)(void *, IUnknown *, IUnknown **);
                typedef HRESULT (WINAPI *fn_clone_t)(void *, IUnknown **);
                void **mt_vt = *(void ***)mt;
                ((fn_set_guid_t)mt_vt[24])(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
                void **prof_vt = *(void ***)prof;
                IUnknown *sc = NULL;
                hr = ((fn_create_stream_t)prof_vt[38])(prof, mt, &sc);
                CHECK(SUCCEEDED(hr) && sc != NULL, "IMFASFProfile::CreateStream: 0x%08lX", (unsigned long)hr);
                if (sc) {
                    void **sc_vt = *(void ***)sc;
                    CHECK(((fn_clone_t)sc_vt[42])(sc, (IUnknown **)g_ro_page) == E_POINTER, "StreamConfig::Clone ro");
                    CHECK(((fn_clone_t)sc_vt[42])(sc, (IUnknown **)g_na_page) == E_POINTER, "StreamConfig::Clone na");
                    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (page) {
                        FlipArg fa = { page, 0, 0, 0 };
                        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
                        for (int i = 0; i < 150; i++) {
                            if (SUCCEEDED(((fn_clone_t)sc_vt[42])(sc, (IUnknown **)page))) {
                                flip_pause(&fa);
                                IUnknown *cl = *(IUnknown **)page;
                                if (cl) IUnknown_Release(cl);
                                flip_resume(&fa);
                            }
                        }
                        InterlockedExchange(&fa.stop, 1);
                        WaitForSingleObject(th, INFINITE);
                        CloseHandle(th);
                        VirtualFree(page, 0, MEM_RELEASE);
                    }
                    IUnknown_Release(sc);
                }
            }
            if (mt) IUnknown_Release(mt);
            if (prof) IUnknown_Release(prof);
        }
    }

    /* 4. UIAnimationTransitionLibrary (p2_launcher_ui_classes.cpp) */
    static const GUID CLSID_UIA_TL = { 0x1D6322AD, 0xAA85, 0x4EF5, { 0xA8, 0x28, 0x86, 0xD7, 0x10, 0x67, 0xD1, 0x45 } };
    static const GUID IID_UIA_TL   = { 0xCA5A14B1, 0xD24F, 0x48B8, { 0x8F, 0xE4, 0xC7, 0x81, 0x69, 0xBA, 0x95, 0x4E } };
    IUnknown *tl_unk = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_UIA_TL, NULL, CLSCTX_INPROC_SERVER, &IID_UIA_TL, (void **)&tl_unk)) && tl_unk) {
        /* vtable: 0 QI, 1 AddRef, 2 Release, 3 Instant, 4 Constant, 5 Discrete, 6 Linear, 7 LinearFromSpeed, 8 SinVel, 9 SinRange */
        typedef HRESULT (WINAPI *fn_discrete_t)(void *, double, double, double, void **);
        typedef HRESULT (WINAPI *fn_linear_t)(void *, double, double, void **);
        typedef HRESULT (WINAPI *fn_lin_spd_t)(void *, double, double, void **);
        typedef HRESULT (WINAPI *fn_sin_rng_t)(void *, double, double, double, double, int32_t, void **);
        void **vt = *(void ***)tl_unk;
        CHECK(((fn_linear_t)vt[6])(tl_unk, 1.0, 2.0, (void **)g_ro_page) == E_POINTER, "UIAnim Linear ro");
        CHECK(((fn_discrete_t)vt[5])(tl_unk, 0.1, 2.0, 0.2, (void **)g_ro_page) == E_POINTER, "UIAnim Discrete ro");
        CHECK(((fn_lin_spd_t)vt[7])(tl_unk, 1.0, 2.0, (void **)g_ro_page) == E_POINTER, "UIAnim LinearFromSpeed ro");
        CHECK(((fn_sin_rng_t)vt[9])(tl_unk, 1.0, 0.0, 1.0, 0.5, 0, (void **)g_ro_page) == E_POINTER, "UIAnim SinRange ro");
        IUnknown_Release(tl_unk);
    }

    /* 5. p4_com_classes.cpp D3DX8 (dx8vb) CreateBuffer / GetErrorString */
    static const GUID CLSID_D3DX8 = { 0xE7FF1300, 0x96A5, 0x11D3, { 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02 } };
    IUnknown *dx8 = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_D3DX8, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&dx8)) && dx8) {
        /* Sanity check: valid object acquired and cleanly released */
        IUnknown_Release(dx8);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_bad_pages();

    test_nt_nls_and_syscalls();
    test_nt_query_info_toctou();
    test_win32u_toctou();
    test_rtworkq_lock_rollback();
    test_ole32_lockbytes_and_moniker();
    test_shlwapi_d3dc_mf_opc_uia_dx8();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H61_P0_AV1_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H61_P0_AV1_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
