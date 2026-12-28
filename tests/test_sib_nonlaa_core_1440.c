/*
 * Regression tests for non-LAA i386 host-stack clamping siblings + bonus fixes in 8 core src files:
 *   SIB-BA-09  (src/user32_display.cpp): GetMonitorInfoA -> unclamped inner helper
 *   SIB-BA-10  (src/dxva2.cpp):          valid_monitor -> GuestScratch for GetMonitorInfoW
 *   SIB-BA-13  (src/dcomp.cpp):          k32_vprot -> tt_virtual_protect (DXGI composition vtable hook)
 *   SIB-BA-14  (src/rpcproxy.cpp):       VtblWriteGuard -> tt_virtual_query / tt_virtual_protect
 *   LT-C2-02   (src/rpcproxy.cpp):       rpc_probe_slot & pIIDLookupRtn -> tt_code_callable (reject NX)
 *   SIB-BA-15+ (src/kernel32_ext.cpp):   K32QueryWorkingSetEx, PssCaptureSnapshot (VA_SPACE + THREAD_CTX),
 *                                        Heap32First/Next, K32EnumDeviceDrivers, PssWalkMarkerCreate NX check
 *   SIB-BA-21  (src/dwrite.cpp):         CreateFontFaceFromHdc -> GuestScratch for GetFontRealizationInfo
 *   SIB-BA-22  (src/user32.cpp):         init_ntuser_pfn_body -> GuestScratch for RtlRetrieve/InitializeNtUserPfn
 *   SIB-BA-23  (src/ntdll_crt.cpp):      ntdll!toupper (>= 0x80) -> GuestScratch for RtlAnsiChar/Upcase
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        DWORD e_ = GetLastError(); \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)e_); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. SIB-BA-09: GetMonitorInfoA */

static void test_user32_display_monitor_info_a(void)
{
    POINT pt = { 0, 0 };
    SetLastError(0);
    HMONITOR bad_f = MonitorFromPoint(pt, 3 /* invalid flags */);
    CHECK(bad_f == NULL && GetLastError() == 1004 /* ERROR_INVALID_FLAGS */,
          "MonitorFromPoint invalid flags hm=%p gle=%lu", bad_f, (unsigned long)GetLastError());

    HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hm != NULL, "MonitorFromPoint returned NULL");
    if (!hm) return;
    CHECK(MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST) == hm, "MonitorFromPoint nearest mismatch");

    MONITORINFOEXA exa;
    memset(&exa, 0, sizeof(exa));
    exa.cbSize = sizeof(exa);
    SetLastError(0);
    BOOL ok = GetMonitorInfoA(hm, (LPMONITORINFO)&exa);
    CHECK(ok != FALSE, "GetMonitorInfoA(MONITORINFOEXA) failed");
    if (ok) {
        CHECK(exa.rcMonitor.right > exa.rcMonitor.left && exa.rcMonitor.bottom > exa.rcMonitor.top,
              "GetMonitorInfoA empty rect (%ld,%ld)-(%ld,%ld)",
              exa.rcMonitor.left, exa.rcMonitor.top, exa.rcMonitor.right, exa.rcMonitor.bottom);
        CHECK((exa.dwFlags & MONITORINFOF_PRIMARY) != 0, "GetMonitorInfoA primary flag missing: %lu", exa.dwFlags);
        CHECK(exa.szDevice[0] != '\0', "GetMonitorInfoA szDevice empty");
    }

    MONITORINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.cbSize = sizeof(mi);
    SetLastError(0);
    ok = GetMonitorInfoA(hm, &mi);
    CHECK(ok != FALSE, "GetMonitorInfoA(MONITORINFO) failed");

    mi.cbSize = 12;
    SetLastError(0);
    ok = GetMonitorInfoA(hm, &mi);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "GetMonitorInfoA bad cbSize");

    SetLastError(0);
    ok = GetMonitorInfoA(hm, NULL);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetMonitorInfoA NULL mi");

    SetLastError(0);
    ok = GetMonitorInfoA((HMONITOR)(uintptr_t)0xDEAD, &mi);
    CHECK(!ok && GetLastError() == 1461 /* ERROR_INVALID_MONITOR_HANDLE */, "GetMonitorInfoA bad handle");
}

/* ================================================================== 2. SIB-BA-22: NtUserPfn init */

static void test_user32_ntuser_pfn(void)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TtSibNonLaaPfnCls1440";
    ATOM a = RegisterClassExW(&wc);
    CHECK(a != 0, "RegisterClassExW failed");
    if (a) UnregisterClassW(wc.lpszClassName, wc.hInstance);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *pRet)(const void **, const void **, const void **);
    pRet fnRet = nt ? (pRet)(void *)GetProcAddress(nt, "RtlRetrieveNtUserPfn") : NULL;
    CHECK(fnRet != NULL, "RtlRetrieveNtUserPfn not found");
    if (!fnRet) return;

    const void *pA = NULL, *pW = NULL, *pWkr = NULL;
    LONG st = fnRet(&pA, &pW, &pWkr);
    CHECK(st == 0, "RtlRetrieveNtUserPfn status=0x%lx", (unsigned long)st);
    CHECK(pA != NULL && pW != NULL && pWkr != NULL, "RtlRetrieveNtUserPfn returned NULL table(s)");
    if (pA && pW) {
        uint64_t a0 = 0, w0 = 0;
        memcpy(&a0, pA, sizeof(a0));
        memcpy(&w0, pW, sizeof(w0));
        CHECK(a0 != 0 && w0 != 0, "NtUserPfn A/W slot 0 not populated (a0=%llu w0=%llu)",
              (unsigned long long)a0, (unsigned long long)w0);
    }
}

/* ================================================================== 3. SIB-BA-10: dxva2 physical monitors */

typedef struct {
    HANDLE hPhysicalMonitor;
    WCHAR  szPhysicalMonitorDescription[128];
} PHYSICAL_MONITOR_T;

static void test_dxva2_physical_monitors(void)
{
    HMODULE dxva2 = LoadLibraryA("dxva2.dll");
    CHECK(dxva2 != NULL, "LoadLibraryA(dxva2.dll) failed");
    if (!dxva2) return;

    typedef BOOL (WINAPI *pGetNum)(HMONITOR, DWORD *);
    typedef BOOL (WINAPI *pGetPhys)(HMONITOR, DWORD, PHYSICAL_MONITOR_T *);
    typedef BOOL (WINAPI *pDestroy)(DWORD, PHYSICAL_MONITOR_T *);
    pGetNum  get_num  = (pGetNum)(void *)GetProcAddress(dxva2, "GetNumberOfPhysicalMonitorsFromHMONITOR");
    pGetPhys get_phys = (pGetPhys)(void *)GetProcAddress(dxva2, "GetPhysicalMonitorsFromHMONITOR");
    pDestroy destroy  = (pDestroy)(void *)GetProcAddress(dxva2, "DestroyPhysicalMonitors");
    CHECK(get_num && get_phys && destroy, "dxva2 exports missing");
    if (!get_num || !get_phys || !destroy) return;

    POINT pt = { 0, 0 };
    HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hm != NULL, "MonitorFromPoint failed");
    if (!hm) return;

    DWORD cnt = 0;
    SetLastError(0);
    BOOL ok = get_num(hm, &cnt);
    CHECK(ok && cnt == 1, "GetNumberOfPhysicalMonitorsFromHMONITOR ok=%d cnt=%lu", ok, (unsigned long)cnt);

    PHYSICAL_MONITOR_T pm;
    memset(&pm, 0, sizeof(pm));
    SetLastError(0);
    ok = get_phys(hm, 1, &pm);
    CHECK(ok && pm.hPhysicalMonitor != NULL && pm.szPhysicalMonitorDescription[0] != 0,
          "GetPhysicalMonitorsFromHMONITOR ok=%d h=%p", ok, pm.hPhysicalMonitor);
    if (ok) CHECK(destroy(1, &pm) != FALSE, "DestroyPhysicalMonitors failed");

    SetLastError(0);
    ok = get_num((HMONITOR)(uintptr_t)0xDEAD, &cnt);
    CHECK(!ok && GetLastError() == ERROR_INVALID_MONITOR_HANDLE, "dxva2 bad HMONITOR");
}

/* ================================================================== 4. SIB-BA-23: ntdll!toupper */

static void test_ntdll_toupper(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef int (__cdecl *pToupper)(int);
    pToupper fn = nt ? (pToupper)(void *)GetProcAddress(nt, "toupper") : NULL;
    CHECK(fn != NULL, "ntdll!toupper not found");
    if (!fn) return;

    CHECK(fn('a') == 'A', "toupper('a')=%d", fn('a'));
    CHECK(fn('Z') == 'Z', "toupper('Z')=%d", fn('Z'));
    if (GetACP() == 1252) {
        CHECK(fn(0xE9) == 0xC9, "toupper(0xE9)=0x%X expected 0xC9", fn(0xE9));
        CHECK(fn(0xFC) == 0xDC, "toupper(0xFC)=0x%X expected 0xDC", fn(0xFC));
        CHECK(fn(0xF6) == 0xD6, "toupper(0xF6)=0x%X expected 0xD6", fn(0xF6));
        CHECK(fn(0xE0) == 0xC0, "toupper(0xE0)=0x%X expected 0xC0", fn(0xE0));
    }
}

/* ================================================================== 5. SIB-BA-15 + kernel32_ext */

typedef struct {
    void     *VirtualAddress;
    ULONG_PTR Flags;
} WS_EX_INFO_T;

typedef struct {
    void *Context;
    void *(WINAPI *AllocRoutine)(void *, DWORD);
    void  (WINAPI *FreeRoutine)(void *, void *);
} PSS_ALLOC_T;

typedef struct {
    void   *BaseAddress;
    void   *AllocationBase;
    DWORD   AllocationProtect;
    SIZE_T  RegionSize;
    DWORD   State;
    DWORD   Protect;
    DWORD   Type;
    DWORD   TimeDateStamp;
    DWORD   SizeOfImage;
    void   *ImageBase;
    DWORD   CheckSum;
    WORD    MappedFileNameLength;
    const WCHAR *MappedFileName;
} PSS_VA_ENTRY_T;

typedef struct {
    DWORD     ExitStatus;
    void     *TebBaseAddress;
    DWORD     ProcessId;
    DWORD     ThreadId;
    ULONG_PTR AffinityMask;
    int       Priority;
    int       BasePriority;
    void     *LastSyscallFirstArgument;
    WORD      LastSyscallNumber;
    FILETIME  CreateTime;
    FILETIME  ExitTime;
    FILETIME  KernelTime;
    FILETIME  UserTime;
    void     *Win32StartAddress;
    FILETIME  CaptureTime;
    DWORD     Flags;
    WORD      SuspendCount;
    WORD      SizeOfContextRecord;
    CONTEXT  *ContextRecord;
} PSS_THREAD_ENTRY_T;

static DWORD WINAPI sleeper_thread(void *arg)
{
    HANDLE *ev = (HANDLE *)arg;
    SetEvent(ev[0]);
    WaitForSingleObject(ev[1], 10000);
    return 0;
}

static void test_kernel32_ext(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandleA(kernel32)");
    if (!k32) return;

    /* 5a. SIB-BA-15: K32QueryWorkingSetEx */
    typedef BOOL (WINAPI *pQwsEx)(HANDLE, void *, DWORD);
    pQwsEx fnQwsEx = (pQwsEx)(void *)GetProcAddress(k32, "K32QueryWorkingSetEx");
    CHECK(fnQwsEx != NULL, "K32QueryWorkingSetEx missing");
    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc failed");
    if (fnQwsEx && pg) {
        *(volatile DWORD *)pg = 0x12345678u;
        WS_EX_INFO_T ws;
        memset(&ws, 0, sizeof(ws));
        ws.VirtualAddress = pg;
        BOOL ok = fnQwsEx(GetCurrentProcess(), &ws, sizeof(ws));
        CHECK(ok != FALSE, "K32QueryWorkingSetEx failed");
        CHECK((ws.Flags & 1u) != 0, "K32QueryWorkingSetEx page not Valid (flags=0x%lx)", (unsigned long)ws.Flags);
        DWORD prot = (DWORD)((ws.Flags >> 4) & 0x7FFu);
        CHECK(prot == PAGE_READWRITE, "K32QueryWorkingSetEx prot=0x%lx expected PAGE_READWRITE", (unsigned long)prot);
    }

    /* 5b. Bonus: PssCaptureSnapshot (VA_SPACE + THREADS + THREAD_CONTEXT) + LT-C2-04 NX allocator */
    typedef DWORD (WINAPI *pPssCap)(HANDLE, DWORD, DWORD, HANDLE *);
    typedef DWORD (WINAPI *pPssFree)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *pPssMkCreate)(const PSS_ALLOC_T *, HANDLE *);
    typedef DWORD (WINAPI *pPssMkFree)(HANDLE);
    typedef DWORD (WINAPI *pPssWalk)(HANDLE, DWORD, HANDLE, void *, DWORD);
    pPssCap      fnCap    = (pPssCap)(void *)GetProcAddress(k32, "PssCaptureSnapshot");
    pPssFree     fnFree   = (pPssFree)(void *)GetProcAddress(k32, "PssFreeSnapshot");
    pPssMkCreate fnMkNew  = (pPssMkCreate)(void *)GetProcAddress(k32, "PssWalkMarkerCreate");
    pPssMkFree   fnMkFree = (pPssMkFree)(void *)GetProcAddress(k32, "PssWalkMarkerFree");
    pPssWalk     fnWalk   = (pPssWalk)(void *)GetProcAddress(k32, "PssWalkSnapshot");
    CHECK(fnCap && fnFree && fnMkNew && fnMkFree && fnWalk, "Pss* exports missing");
    if (fnCap && fnFree && fnMkNew && fnMkFree && fnWalk && pg) {
        /* LT-C2-04: NX PAGE_READWRITE allocator callbacks must be rejected with ERROR_INVALID_PARAMETER */
        PSS_ALLOC_T bad_alloc;
        bad_alloc.Context = NULL;
        bad_alloc.AllocRoutine = (void *(WINAPI *)(void *, DWORD))pg;
        bad_alloc.FreeRoutine  = (void (WINAPI *)(void *, void *))pg;
        HANDLE bad_mk = (HANDLE)(uintptr_t)0x1234;
        DWORD r = fnMkNew(&bad_alloc, &bad_mk);
        CHECK(r == ERROR_INVALID_PARAMETER, "PssWalkMarkerCreate NX callbacks returned %lu", (unsigned long)r);

        /* Spawn worker thread to test non-self GetThreadContext + VA_SPACE capture */
        HANDLE evs[2] = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
        DWORD wtid = 0;
        HANDLE wt = CreateThread(NULL, 0, sleeper_thread, evs, 0, &wtid);
        CHECK(wt != NULL, "CreateThread failed");
        if (wt) {
            WaitForSingleObject(evs[0], 5000);
            SuspendThread(wt);
        }

        HANDLE snap = NULL;
        /* PSS_CAPTURE_VA_SPACE(0x800) | PSS_CAPTURE_THREADS(0x80) | PSS_CAPTURE_THREAD_CONTEXT(0x100) */
        r = fnCap(GetCurrentProcess(), 0x800u | 0x80u | 0x100u, CONTEXT_FULL, &snap);
        if (wt) ResumeThread(wt);
        CHECK(r == ERROR_SUCCESS && snap != NULL, "PssCaptureSnapshot r=%lu", (unsigned long)r);
        if (r == ERROR_SUCCESS && snap) {
            HANDLE mk = NULL;
            CHECK(fnMkNew(NULL, &mk) == ERROR_SUCCESS && mk != NULL, "PssWalkMarkerCreate failed");
            if (mk) {
                int va_count = 0, found_pg = 0;
                PSS_VA_ENTRY_T ve;
                while (fnWalk(snap, 1 /* PSS_WALK_VA_SPACE */, mk, &ve, sizeof(ve)) == ERROR_SUCCESS) {
                    va_count++;
                    if (ve.BaseAddress == pg) found_pg = 1;
                }
                CHECK(va_count > 0 && found_pg, "PSS_WALK_VA_SPACE va_count=%d found_pg=%d", va_count, found_pg);
                fnMkFree(mk);
            }
            HANDLE mk2 = NULL;
            CHECK(fnMkNew(NULL, &mk2) == ERROR_SUCCESS && mk2 != NULL, "PssWalkMarkerCreate(2) failed");
            if (mk2) {
                int found_worker = 0, worker_has_ctx = 0;
                PSS_THREAD_ENTRY_T te;
                while (fnWalk(snap, 3 /* PSS_WALK_THREADS */, mk2, &te, sizeof(te)) == ERROR_SUCCESS) {
                    if (te.ThreadId == wtid) {
                        found_worker = 1;
                        if (te.ContextRecord != NULL && te.SizeOfContextRecord >= sizeof(CONTEXT))
                            worker_has_ctx = 1;
                    }
                }
                CHECK(found_worker && worker_has_ctx, "PSS_WALK_THREADS worker=%d ctx=%d", found_worker, worker_has_ctx);
                fnMkFree(mk2);
            }
            fnFree(GetCurrentProcess(), snap);
        }
        SetEvent(evs[1]);
        if (wt) { WaitForSingleObject(wt, 5000); CloseHandle(wt); }
        CloseHandle(evs[0]);
        CloseHandle(evs[1]);
    }
    if (pg) VirtualFree(pg, 0, MEM_RELEASE);

    /* 5c. Bonus: Heap32First / Heap32Next */
    HANDLE ph = GetProcessHeap();
    void *blk = HeapAlloc(ph, 0, 64);
    HEAPENTRY32 he;
    memset(&he, 0, sizeof(he));
    he.dwSize = sizeof(he);
    BOOL hok = Heap32First(&he, GetCurrentProcessId(), (ULONG_PTR)ph);
    CHECK(hok != FALSE, "Heap32First failed on process heap");
    if (blk) HeapFree(ph, 0, blk);

    /* 5d. Bonus: K32EnumDeviceDrivers */
    typedef BOOL (WINAPI *pEnumDrv)(void **, DWORD, DWORD *);
    pEnumDrv fnDrv = (pEnumDrv)(void *)GetProcAddress(k32, "K32EnumDeviceDrivers");
    CHECK(fnDrv != NULL, "K32EnumDeviceDrivers missing");
    if (fnDrv) {
        void *bases[32];
        DWORD needed = 0;
        BOOL dok = fnDrv(bases, sizeof(bases), &needed);
        CHECK(dok != FALSE && needed > 0, "K32EnumDeviceDrivers ok=%d needed=%lu", dok, (unsigned long)needed);
    }
}

/* ================================================================== 6. SIB-BA-14 + LT-C2-02: rpcproxy */

typedef struct {
    const GUID *piid;
    const void *pServerInfo;
    ULONG       DispatchTableCount;
    const void *pDispatchTable;
} RPC_STUB_HDR_T;

typedef struct {
    RPC_STUB_HDR_T header;
    void          *vtbl[10];
} RPC_STUB_VTBL_T;

typedef struct {
    void *const        *pProxyVtblList;
    RPC_STUB_VTBL_T *const *pStubVtblList;
    const char *const  *pNamesArray;
    const GUID        **pDelegatedIIDs;
    int (WINAPI        *pIIDLookupRtn)(const GUID *, int *);
    USHORT              TableSize;
    USHORT              TableVersion;
    const GUID        **pAsyncIIDLookup;
    LONG_PTR            Filler2, Filler3, Filler4;
} RPC_PFI_T;

typedef struct {
    const void       *lpVtbl;
    LONG              RefCount;
    const RPC_PFI_T **pProxyFileList;
    LONG              Filler1;
} RPC_PSFAC_T;

static const GUID kTestIid1 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
static const GUID kTestIid2 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02 } };
static const GUID kIidPSFactory = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5, 0x69, 0x08, 0x00, 0x2B, 0x2D, 0xBF, 0x7A } };

static void test_rpcproxy(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!rpc) return;

    typedef HRESULT (WINAPI *pNdrDllGco)(const GUID *, const GUID *, void **, const RPC_PFI_T **, const GUID *, RPC_PSFAC_T *);
    pNdrDllGco fnGco = (pNdrDllGco)(void *)GetProcAddress(rpc, "NdrDllGetClassObject");
    CHECK(fnGco != NULL, "NdrDllGetClassObject missing");
    if (!fnGco) return;

    /* 6a. SIB-BA-14: Read-only proxy vtable patched in-place by VtblWriteGuard */
    void **ro_page = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page failed");
    if (!ro_page) return;

    /* TableVersion 1 CInterfaceProxyVtbl: [0]=piid, [1..3]=IUnknown slots (NULL -> triggers patching) */
    ro_page[0] = (void *)&kTestIid1;
    ro_page[1] = NULL;
    ro_page[2] = NULL;
    ro_page[3] = NULL;
    DWORD oldp = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp) != FALSE, "VirtualProtect PAGE_READONLY failed");

    RPC_STUB_VTBL_T stub_vtbl;
    memset(&stub_vtbl, 0, sizeof(stub_vtbl));
    stub_vtbl.header.piid = &kTestIid1;
    stub_vtbl.header.DispatchTableCount = 3;

    void *proxy_list[1] = { ro_page };
    RPC_STUB_VTBL_T *stub_list[1] = { &stub_vtbl };
    const char *names[1] = { "ITestSibRpc" };
    RPC_PFI_T pfi;
    memset(&pfi, 0, sizeof(pfi));
    pfi.pProxyVtblList = proxy_list;
    pfi.pStubVtblList  = stub_list;
    pfi.pNamesArray    = names;
    pfi.TableSize      = 1;
    pfi.TableVersion   = 1;
    const RPC_PFI_T *pfi_list[2] = { &pfi, NULL };
    RPC_PSFAC_T psfac;
    memset(&psfac, 0, sizeof(psfac));

    void *fac_obj = NULL;
    HRESULT hr = fnGco(&kTestIid1, &kIidPSFactory, &fac_obj, pfi_list, &kTestIid1, &psfac);
    CHECK(hr == S_OK && fac_obj != NULL, "NdrDllGetClassObject on RO vtable hr=0x%lx", (unsigned long)hr);
    CHECK(ro_page[1] != NULL && ro_page[2] != NULL && ro_page[3] != NULL,
          "RO proxy vtable slots not patched (%p %p %p)", ro_page[1], ro_page[2], ro_page[3]);
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    CHECK(VirtualQuery(ro_page, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.Protect == PAGE_READONLY,
          "VtblWriteGuard did not restore PAGE_READONLY (prot=0x%lx)", (unsigned long)mbi.Protect);

    /* 6b. LT-C2-02: NX pIIDLookupRtn must be skipped by tt_code_callable (no DEP crash!) */
    void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc nx_page failed");
    if (fac_obj && nx_page) {
        *(BYTE *)nx_page = 0xC3; /* RET on NX data page */
        pfi.pIIDLookupRtn = (int (WINAPI *)(const GUID *, int *))nx_page;
        typedef HRESULT (WINAPI *pCreateProxy)(void *, void *, const GUID *, void **, void **);
        typedef ULONG   (WINAPI *pRelease)(void *);
        void **fvt = *(void ***)fac_obj;
        void *pb = NULL, *pv = NULL;
        HRESULT hr2 = ((pCreateProxy)fvt[3])(fac_obj, NULL, &kTestIid2, &pb, &pv);
        CHECK(FAILED(hr2), "CreateProxy with NX pIIDLookupRtn unexpectedly succeeded (0x%lx)", (unsigned long)hr2);
        ((pRelease)fvt[2])(fac_obj);
    }
    if (nx_page) VirtualFree(nx_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ================================================================== 7. SIB-BA-21: dwrite GdiInterop */

static const GUID kIidDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

typedef struct {
    DWORD size, flags, cache_num, instance_id, file_count;
    WORD  face_index, simulations;
} FRI_T;

static void test_dwrite_gdi_realization(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    HMODULE dw  = LoadLibraryA("dwrite.dll");
    CHECK(gdi && dw, "gdi32/dwrite load failed");
    if (!gdi || !dw) return;

    typedef BOOL    (WINAPI *pGetFri)(HDC, void *);
    typedef HRESULT (WINAPI *pDwCreate)(int, const GUID *, void **);
    pGetFri   fnFri = (pGetFri)(void *)GetProcAddress(gdi, "GetFontRealizationInfo");
    pDwCreate fnDw  = (pDwCreate)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(fnFri && fnDw, "GetFontRealizationInfo/DWriteCreateFactory missing");
    if (!fnFri || !fnDw) return;

    /* Grab real SFNT bytes from a system font, patch its family name so DWrite system collection won't match it */
    HDC dc = CreateCompatibleDC(NULL);
    HFONT sysf = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HGDIOBJ oldf = SelectObject(dc, sysf);
    DWORD fsz = GetFontData(dc, 0, 0, NULL, 0);
    CHECK(fsz != 0 && fsz != GDI_ERROR, "GetFontData size failed (%lu)", (unsigned long)fsz);
    if (fsz == 0 || fsz == GDI_ERROR) { SelectObject(dc, oldf); DeleteObject(sysf); DeleteDC(dc); return; }

    BYTE *fbuf = (BYTE *)malloc(fsz);
    CHECK(fbuf != NULL && GetFontData(dc, 0, 0, fbuf, fsz) == fsz, "GetFontData read failed");
    /* First create one extra realization so our mem font gets instance_id >= 2 (distinct from GdiMemLoader's next_id=1) */
    FRI_T fri_sys;
    memset(&fri_sys, 0, sizeof(fri_sys));
    fri_sys.size = sizeof(fri_sys);
    CHECK(fnFri(dc, &fri_sys) != FALSE, "GetFontRealizationInfo(sys) failed");

    /* Rename the font inside a minimal custom SFNT? Even simpler: patch ASCII family name in 'name' table
     * OR just install mem font with a unique non-system font name via AddFontMemResourceEx after patching name!
     * Actually: find UTF-16BE "Arial" or whatever font name is in 'name' table, or build a fresh mem font copy
     * by replacing every printable ASCII letter in the 'name' table with 'Q' (keeps valid SFNT, forces mem path!). */
    if (fbuf && fsz > 12) {
        WORD ntables = (WORD)((fbuf[4] << 8) | fbuf[5]);
        for (WORD i = 0; i < ntables && 12u + (DWORD)(i + 1) * 16u <= fsz; i++) {
            BYTE *ent = fbuf + 12 + i * 16;
            if (memcmp(ent, "name", 4) == 0) {
                DWORD off = ((DWORD)ent[8] << 24) | ((DWORD)ent[9] << 16) | ((DWORD)ent[10] << 8) | ent[11];
                DWORD len = ((DWORD)ent[12] << 24) | ((DWORD)ent[13] << 16) | ((DWORD)ent[14] << 8) | ent[15];
                if (off + 6 <= fsz && off + len <= fsz) {
                    WORD cnt = (WORD)((fbuf[off + 2] << 8) | fbuf[off + 3]);
                    WORD soff = (WORD)((fbuf[off + 4] << 8) | fbuf[off + 5]);
                    for (WORD j = 0; j < cnt && off + 6u + (DWORD)(j + 1) * 12u <= fsz; j++) {
                        BYTE *rec = fbuf + off + 6 + j * 12;
                        WORD pid = (WORD)((rec[0] << 8) | rec[1]);
                        WORD nid = (WORD)((rec[6] << 8) | rec[7]);
                        WORD slen = (WORD)((rec[8] << 8) | rec[9]);
                        WORD srel = (WORD)((rec[10] << 8) | rec[11]);
                        if ((nid == 1 || nid == 4 || nid == 6 || nid == 16) && off + soff + srel + slen <= fsz) {
                            BYTE *sp = fbuf + off + soff + srel;
                            if (pid == 3 && slen >= 12) {
                                /* UTF-16BE: "ZzNonLaa" (8 chars = 16 bytes) or overwrite prefix with "ZzX" */
                                const char *rep = "ZzNonLaaFont";
                                for (WORD k = 0; k + 1 < slen; k += 2) {
                                    sp[k] = 0;
                                    sp[k + 1] = (BYTE)rep[(k / 2) % 12];
                                }
                            } else if (pid == 1 && slen >= 6) {
                                const char *rep = "ZzNonLaaFont";
                                for (WORD k = 0; k < slen; k++) sp[k] = (BYTE)rep[k % 12];
                            }
                        }
                    }
                }
                break;
            }
        }
    }

    DWORD num_added = 0;
    HANDLE hmem = fbuf ? AddFontMemResourceEx(fbuf, fsz, NULL, &num_added) : NULL;
    CHECK(hmem != NULL && num_added >= 1, "AddFontMemResourceEx failed (n=%lu)", (unsigned long)num_added);
    if (hmem) {
        /* Discover the exact face name we wrote (from GetTextFaceW after matching or known prefix) */
        /* Note: we overwrote every nameId 1 with repeating "ZzNonLaaFont" matching original length; enumerate it! */
        WCHAR mem_face[64] = { 0 };
        /* Try a quick EnumFontFamiliesExW to grab the exact added ZzNonLaa* name */
        /* Even simpler: we know the exact string if we read it back from fbuf! Let's check first nameId==1 pid==3 */
        if (fbuf && fsz > 12) {
            WORD ntables = (WORD)((fbuf[4] << 8) | fbuf[5]);
            for (WORD i = 0; i < ntables && 12u + (DWORD)(i + 1) * 16u <= fsz; i++) {
                BYTE *ent = fbuf + 12 + i * 16;
                if (memcmp(ent, "name", 4) == 0) {
                    DWORD off = ((DWORD)ent[8] << 24) | ((DWORD)ent[9] << 16) | ((DWORD)ent[10] << 8) | ent[11];
                    WORD cnt = (WORD)((fbuf[off + 2] << 8) | fbuf[off + 3]);
                    WORD soff = (WORD)((fbuf[off + 4] << 8) | fbuf[off + 5]);
                    for (WORD j = 0; j < cnt; j++) {
                        BYTE *rec = fbuf + off + 6 + j * 12;
                        WORD pid = (WORD)((rec[0] << 8) | rec[1]);
                        WORD nid = (WORD)((rec[6] << 8) | rec[7]);
                        WORD slen = (WORD)((rec[8] << 8) | rec[9]);
                        WORD srel = (WORD)((rec[10] << 8) | rec[11]);
                        if (pid == 3 && nid == 1 && slen >= 2) {
                            BYTE *sp = fbuf + off + soff + srel;
                            WORD nch = slen / 2;
                            if (nch > 63) nch = 63;
                            for (WORD k = 0; k < nch; k++) mem_face[k] = (WCHAR)((sp[2 * k] << 8) | sp[2 * k + 1]);
                            mem_face[nch] = 0;
                            break;
                        }
                    }
                    break;
                }
            }
        }
        CHECK(mem_face[0] != 0, "Could not extract patched mem font family name");
        HFONT mf = CreateFontW(-16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, mem_face);
        SelectObject(dc, mf);
        FRI_T fri_mem;
        memset(&fri_mem, 0, sizeof(fri_mem));
        fri_mem.size = sizeof(fri_mem);
        CHECK(fnFri(dc, &fri_mem) != FALSE && fri_mem.instance_id > 1,
              "GetFontRealizationInfo(mem) failed or id<=1 (id=%lu)", (unsigned long)fri_mem.instance_id);

        void *fac = NULL;
        HRESULT hr = fnDw(0 /* DWRITE_FACTORY_TYPE_SHARED */, &kIidDWriteFactory, &fac);
        CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fac) {
            void **fvt = *(void ***)fac;
            void *gi = NULL;
            /* IDWriteFactory::GetGdiInterop is vtable slot 17 */
            hr = ((HRESULT (WINAPI *)(void *, void **))fvt[17])(fac, &gi);
            CHECK(SUCCEEDED(hr) && gi != NULL, "GetGdiInterop hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && gi) {
                void **gvt = *(void ***)gi;
                void *face = NULL;
                /* IDWriteGdiInterop::CreateFontFaceFromHdc is vtable slot 6 */
                hr = ((HRESULT (WINAPI *)(void *, HDC, void **))gvt[6])(gi, dc, &face);
                CHECK(SUCCEEDED(hr) && face != NULL, "CreateFontFaceFromHdc(mem) hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && face) {
                    void **ffvt = *(void ***)face;
                    UINT32 nf = 1;
                    void *ffile = NULL;
                    /* IDWriteFontFace::GetFiles is vtable slot 4 */
                    hr = ((HRESULT (WINAPI *)(void *, UINT32 *, void **))ffvt[4])(face, &nf, &ffile);
                    CHECK(SUCCEEDED(hr) && nf == 1 && ffile != NULL, "FontFace::GetFiles hr=0x%lx nf=%u", (unsigned long)hr, nf);
                    if (SUCCEEDED(hr) && ffile) {
                        void **flv = *(void ***)ffile;
                        const void *key = NULL;
                        UINT32 ksz = 0;
                        /* IDWriteFontFile::GetReferenceKey is vtable slot 3 */
                        hr = ((HRESULT (WINAPI *)(void *, const void **, UINT32 *))flv[3])(ffile, &key, &ksz);
                        CHECK(SUCCEEDED(hr) && key != NULL && ksz == sizeof(uint32_t),
                              "GetReferenceKey hr=0x%lx ksz=%u", (unsigned long)hr, ksz);
                        if (SUCCEEDED(hr) && key && ksz == sizeof(uint32_t)) {
                            uint32_t got_id = 0;
                            memcpy(&got_id, key, sizeof(got_id));
                            CHECK(got_id == fri_mem.instance_id,
                                  "DWrite mem font key=%u != GDI instance_id=%lu (GetFontRealizationInfo clamped!)",
                                  got_id, (unsigned long)fri_mem.instance_id);
                        }
                        ((ULONG (WINAPI *)(void *))flv[2])(ffile);
                    }
                    ((ULONG (WINAPI *)(void *))ffvt[2])(face);
                }
                ((ULONG (WINAPI *)(void *))gvt[2])(gi);
            }
            ((ULONG (WINAPI *)(void *))fvt[2])(fac);
        }
        SelectObject(dc, oldf);
        DeleteObject(mf);
        RemoveFontMemResourceEx(hmem);
    } else {
        SelectObject(dc, oldf);
    }
    free(fbuf);
    DeleteObject(sysf);
    DeleteDC(dc);
}

/* ================================================================== 8. SIB-BA-13: dcomp k32_vprot */

static const GUID kIidDXGIFactory2 = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
static const GUID kIidDCompDevice  = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

static void test_dcomp_factory_hook(void)
{
    HMODULE dxgi = LoadLibraryA("dxgi.dll");
    void *fac = NULL;
    void *before_fn = NULL;
    if (dxgi) {
        typedef HRESULT (WINAPI *pCreateFac1)(const GUID *, void **);
        pCreateFac1 fnFac = (pCreateFac1)(void *)GetProcAddress(dxgi, "CreateDXGIFactory1");
        if (fnFac && SUCCEEDED(fnFac(&kIidDXGIFactory2, &fac)) && fac) {
            before_fn = (*(void ***)fac)[24]; /* FAC_CreateSwapChainForComposition */
        }
    }

    HMODULE dcomp = LoadLibraryA("dcomp.dll");
    CHECK(dcomp != NULL, "LoadLibraryA(dcomp.dll) failed");
    if (dcomp) {
        typedef HRESULT (WINAPI *pDcCreate)(void *, const GUID *, void **);
        pDcCreate fnDc = (pDcCreate)(void *)GetProcAddress(dcomp, "DCompositionCreateDevice");
        CHECK(fnDc != NULL, "DCompositionCreateDevice missing");
        if (fnDc) {
            void *dev = NULL;
            HRESULT hr = fnDc(NULL, &kIidDCompDevice, &dev);
            CHECK(SUCCEEDED(hr) && dev != NULL, "DCompositionCreateDevice(NULL) hr=0x%lx", (unsigned long)hr);
            if (dev) ((ULONG (WINAPI *)(void *))(*(void ***)dev)[2])(dev);
        }
    }

    if (fac && before_fn) {
        void *after_fn = (*(void ***)fac)[24];
        CHECK(after_fn != before_fn,
              "dcomp factory_hook failed to patch IDXGIFactory2::CreateSwapChainForComposition (before=%p after=%p)",
              before_fn, after_fn);
        ((ULONG (WINAPI *)(void *))(*(void ***)fac)[2])(fac);
    }
}

int main(void)
{
    test_user32_display_monitor_info_a();
    test_user32_ntuser_pfn();
    test_dxva2_physical_monitors();
    test_ntdll_toupper();
    test_kernel32_ext();
    test_rpcproxy();
    test_dwrite_gdi_realization();
    test_dcomp_factory_hook();

    if (g_fails == 0) {
        printf("TEST_SIB_NONLAA_CORE_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_NONLAA_CORE_1440 FAILED (%d)\n", g_fails);
    return 1;
}
