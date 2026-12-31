/*
 * Regression test for Hunt 62 P0 H62-AV-01 & H62-AV-02:
 *  - H62-AV-02: Unwind-safe tt::GuestScratch in IsWow64Process/IsWow64Process2;
 *               zero-probe guest outputs & post-allocation rollback across
 *               kernel32/kernel32_ext (SetThreadStackGuarantee, GetProcessGroupAffinity,
 *               InitializeProcThreadAttributeList, Toolhelp32, SetThreadErrorMode,
 *               GetPhysicallyInstalledSystemMemory, IsNativeVhdBoot),
 *               shell_ext (StringFromCLSID), oleaut32 (VarBstrCat, SysAddRefString),
 *               oleaut32_ext (DispTypeInfo), shlwapi (StrRetToBufW/A, UrlCombineW/A),
 *               mfsource (MFBeginCreateFile, MFEndCreateFile).
 *  - H62-AV-01: Post-registration global-table/handle/COM pokes, -fno-exceptions
 *               guarded inserts, and single-winner rollbacks across rtworkq, avrt,
 *               cfgmgr32, combase, d3dim, sfc_os, sechost, ninput, regapi, rtutils,
 *               pdh, shobj (AddSIDToBoundaryDescriptor), netapi32, winrt_net,
 *               kernelbase_appmodel, dcomp_effects.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

static BYTE *g_na = NULL;
static BYTE *g_ro = NULL;
static BYTE *g_edge = NULL;

static jmp_buf g_jmp;
static volatile LONG g_expect_av = 0;
static volatile DWORD g_last_exc = 0;
static volatile ULONG_PTR g_last_fault_rw = 0;
static volatile ULONG_PTR g_last_fault_addr = 0;

static LONG CALLBACK veh_catch(EXCEPTION_POINTERS *ep)
{
    if (g_expect_av &&
        (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_GUARD_PAGE)) {
        g_last_exc = ep->ExceptionRecord->ExceptionCode;
        g_last_fault_rw = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
        g_last_fault_addr = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
        g_expect_av = 0;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(did_fault_var, stmt) do { \
    g_last_exc = 0; \
    g_last_fault_rw = 0; \
    g_last_fault_addr = 0; \
    if (setjmp(g_jmp) == 0) { \
        g_expect_av = 1; \
        stmt; \
        g_expect_av = 0; \
        (did_fault_var) = 0; \
    } else { \
        (did_fault_var) = 1; \
    } \
} while (0)

typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flipper_thread(LPVOID param)
{
    FlipCtx *ctx = (FlipCtx *)param;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h62_av02_kernel32(void)
{
    int faulted = 0;
    BOOL wow = FALSE;
    CHECK(IsWow64Process(GetCurrentProcess(), &wow), "IsWow64Process valid");
    EXPECT_AV(faulted, (void)IsWow64Process(GetCurrentProcess(), NULL));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process(NULL) raises AV");
    EXPECT_AV(faulted, (void)IsWow64Process(GetCurrentProcess(), (BOOL *)g_ro));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process(RO) raises AV");
    EXPECT_AV(faulted, (void)IsWow64Process(GetCurrentProcess(), (BOOL *)g_na));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process(NOACCESS) raises AV");
    EXPECT_AV(faulted, (void)IsWow64Process(NULL, (BOOL *)g_ro));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process(NULL, RO) raises AV");
    EXPECT_AV(faulted, (void)IsWow64Process(GetCurrentProcess(), (BOOL *)(g_edge + 4094)));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION && g_last_fault_addr == (ULONG_PTR)(g_edge + 4096),
          "IsWow64Process(cross-page) reports faulting 2nd page");

    typedef BOOL (WINAPI *pfn_IsWow64Process2)(HANDLE, USHORT *, USHORT *);
    pfn_IsWow64Process2 pWow2 = (pfn_IsWow64Process2)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsWow64Process2");
    if (pWow2) {
        USHORT pm = 0xFFFF, nm = 0;
        CHECK(pWow2(GetCurrentProcess(), &pm, &nm) && nm == 0x8664, "IsWow64Process2 valid");
        EXPECT_AV(faulted, (void)pWow2(GetCurrentProcess(), (USHORT *)g_ro, &nm));
        CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process2(RO proc) raises AV");
        EXPECT_AV(faulted, (void)pWow2(GetCurrentProcess(), &pm, (USHORT *)g_ro));
        CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process2(RO native) raises AV");
        EXPECT_AV(faulted, (void)pWow2(NULL, (USHORT *)g_ro, NULL));
        CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "IsWow64Process2(NULL, RO) raises AV");
        EXPECT_AV(faulted, (void)pWow2(GetCurrentProcess(), (USHORT *)(g_edge + 4095), NULL));
        CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION && g_last_fault_addr == (ULONG_PTR)(g_edge + 4096),
              "IsWow64Process2(cross-page) reports faulting 2nd page");
    }

    /* SetThreadStackGuarantee: unmapped read AV, RO write AV, cross-page AV, stale #GP check, and valid query */
    ULONG sg = 0;
    CHECK(SetThreadStackGuarantee(&sg), "SetThreadStackGuarantee(0) valid");
    EXPECT_AV(faulted, (void)SetThreadStackGuarantee((ULONG *)g_na));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "SetThreadStackGuarantee(NOACCESS) raises AV");
    EXPECT_AV(faulted, (void)SetThreadStackGuarantee((ULONG *)g_ro));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION && g_last_fault_rw == 1,
          "SetThreadStackGuarantee(RO) raises write AV");
    EXPECT_AV(faulted, (void)SetThreadStackGuarantee((ULONG *)(g_edge + 4094)));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION && g_last_fault_addr == (ULONG_PTR)(g_edge + 4096),
          "SetThreadStackGuarantee(cross-page) reports faulting 2nd page");
#ifdef _WIN64
    /* Trigger a non-canonical #GP in host peek path (sets tt_peek_fault_vm = -1) before NULL checks */
    (void)IsBadReadPtr((const void *)(uintptr_t)0x0001000000000000ULL, 1);
    EXPECT_AV(faulted, (void)*(volatile BYTE *)(uintptr_t)0x0001000000000000ULL);
    EXPECT_AV(faulted, (void)SetThreadStackGuarantee(NULL));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION && g_last_fault_addr == 0,
          "SetThreadStackGuarantee(NULL) after #GP reports addr 0");
    if (pWow2) {
        (void)IsBadReadPtr((const void *)(uintptr_t)0x0001000000000000ULL, 1);
        EXPECT_AV(faulted, (void)pWow2(GetCurrentProcess(), NULL, NULL));
        CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION && g_last_fault_rw == 1 && g_last_fault_addr == 0,
              "IsWow64Process2(NULL) after #GP reports write addr 0");
    }
#endif

    /* GetProcessGroupAffinity */
    typedef BOOL (WINAPI *pfn_GetProcGroupAff)(HANDLE, PUSHORT, PUSHORT);
    pfn_GetProcGroupAff pGpga = (pfn_GetProcGroupAff)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcessGroupAffinity");
    if (pGpga) {
        USHORT cnt = 4, grps[4] = {0};
        CHECK(pGpga(GetCurrentProcess(), &cnt, grps) && cnt >= 1, "GetProcessGroupAffinity valid");
        SetLastError(0);
        CHECK(!pGpga(GetCurrentProcess(), (PUSHORT)g_na, grps) && GetLastError() == ERROR_NOACCESS,
              "GetProcessGroupAffinity(NOACCESS count) -> ERROR_NOACCESS");
        SetLastError(0);
        CHECK(!pGpga(GetCurrentProcess(), (PUSHORT)g_ro, grps) && GetLastError() == ERROR_NOACCESS,
              "GetProcessGroupAffinity(RO count) -> ERROR_NOACCESS");
        cnt = 4;
        SetLastError(0);
        CHECK(!pGpga(GetCurrentProcess(), &cnt, (PUSHORT)g_ro) && GetLastError() == ERROR_NOACCESS,
              "GetProcessGroupAffinity(RO groups) -> ERROR_NOACCESS");
    }

    /* InitializeProcThreadAttributeList */
    SIZE_T attr_sz = 0;
    CHECK(!InitializeProcThreadAttributeList(NULL, 1, 0, &attr_sz) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && attr_sz > 0,
          "InitializeProcThreadAttributeList size query");
    SetLastError(0);
    CHECK(!InitializeProcThreadAttributeList(NULL, 1, 0, (PSIZE_T)g_na) && GetLastError() == ERROR_NOACCESS,
          "InitializeProcThreadAttributeList(NOACCESS size) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!InitializeProcThreadAttributeList(NULL, 1, 0, (PSIZE_T)g_ro) && GetLastError() == ERROR_NOACCESS,
          "InitializeProcThreadAttributeList(RO size) -> ERROR_NOACCESS");
    SetLastError(0);
    CHECK(!InitializeProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)g_ro, 1, 0, &attr_sz) && GetLastError() == ERROR_NOACCESS,
          "InitializeProcThreadAttributeList(RO list) -> ERROR_NOACCESS");
    void *attr_buf = malloc(attr_sz);
    CHECK(attr_buf != NULL && InitializeProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)attr_buf, 1, 0, &attr_sz),
          "InitializeProcThreadAttributeList valid");
    if (attr_buf) { DeleteProcThreadAttributeList((LPPROC_THREAD_ATTRIBUTE_LIST)attr_buf); free(attr_buf); }

    /* SetThreadErrorMode / GetPhysicallyInstalledSystemMemory / IsNativeVhdBoot */
    DWORD orig_mode = GetThreadErrorMode();
    DWORD want_mode = orig_mode ^ SEM_FAILCRITICALERRORS;
    SetLastError(0);
    CHECK(!SetThreadErrorMode(want_mode, (DWORD *)g_ro) && GetLastError() == ERROR_NOACCESS,
          "SetThreadErrorMode(RO old) -> ERROR_NOACCESS");
    CHECK(GetThreadErrorMode() == orig_mode, "SetThreadErrorMode(RO old) did not mutate mode");
    DWORD prev_mode = 0;
    CHECK(SetThreadErrorMode(orig_mode, &prev_mode) && prev_mode == orig_mode, "SetThreadErrorMode valid");

    typedef BOOL (WINAPI *pfn_GetPhysMem)(PULONGLONG);
    pfn_GetPhysMem pPhys = (pfn_GetPhysMem)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetPhysicallyInstalledSystemMemory");
    if (pPhys) {
        ULONGLONG kb = 0;
        CHECK(pPhys(&kb) && kb > 0, "GetPhysicallyInstalledSystemMemory valid");
        SetLastError(0);
        CHECK(!pPhys((PULONGLONG)g_ro) && GetLastError() == ERROR_NOACCESS, "GetPhysicallyInstalledSystemMemory(RO)");
        SetLastError(0);
        CHECK(!pPhys((PULONGLONG)g_na) && GetLastError() == ERROR_NOACCESS, "GetPhysicallyInstalledSystemMemory(NOACCESS)");
    }

    typedef BOOL (WINAPI *pfn_IsVhd)(PBOOL);
    pfn_IsVhd pVhd = (pfn_IsVhd)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsNativeVhdBoot");
    if (pVhd) {
        BOOL vhd = TRUE;
        CHECK(pVhd(&vhd) && !vhd, "IsNativeVhdBoot valid");
        SetLastError(0);
        CHECK(!pVhd((PBOOL)g_ro) && GetLastError() == ERROR_NOACCESS, "IsNativeVhdBoot(RO)");
        SetLastError(0);
        CHECK(!pVhd((PBOOL)g_na) && GetLastError() == ERROR_NOACCESS, "IsNativeVhdBoot(NOACCESS)");
    }
}

static void test_h62_av02_toolhelp(void)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPMODULE | TH32CS_SNAPTHREAD | TH32CS_SNAPHEAPLIST, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    if (snap == INVALID_HANDLE_VALUE) return;

    /* Put a valid dwSize on a RO page to verify write-probe fails cleanly with ERROR_NOACCESS */
    void *ro_pe = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_pe != NULL, "VirtualAlloc ro_pe");
    if (ro_pe) {
        DWORD oldp = 0;
        ((PROCESSENTRY32W *)ro_pe)->dwSize = sizeof(PROCESSENTRY32W);
        VirtualProtect(ro_pe, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!Process32FirstW(snap, (PROCESSENTRY32W *)ro_pe) && GetLastError() == ERROR_NOACCESS, "Process32FirstW(RO)");
        SetLastError(0);
        CHECK(!Process32FirstW(snap, (PROCESSENTRY32W *)g_na) && GetLastError() == ERROR_NOACCESS, "Process32FirstW(NOACCESS)");

        VirtualProtect(ro_pe, 4096, PAGE_READWRITE, &oldp);
        ((PROCESSENTRY32 *)ro_pe)->dwSize = sizeof(PROCESSENTRY32);
        VirtualProtect(ro_pe, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!Process32First(snap, (PROCESSENTRY32 *)ro_pe) && GetLastError() == ERROR_NOACCESS, "Process32First(RO)");

        VirtualProtect(ro_pe, 4096, PAGE_READWRITE, &oldp);
        ((MODULEENTRY32W *)ro_pe)->dwSize = sizeof(MODULEENTRY32W);
        VirtualProtect(ro_pe, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!Module32FirstW(snap, (MODULEENTRY32W *)ro_pe) && GetLastError() == ERROR_NOACCESS, "Module32FirstW(RO)");

        VirtualProtect(ro_pe, 4096, PAGE_READWRITE, &oldp);
        ((MODULEENTRY32 *)ro_pe)->dwSize = sizeof(MODULEENTRY32);
        VirtualProtect(ro_pe, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!Module32First(snap, (MODULEENTRY32 *)ro_pe) && GetLastError() == ERROR_NOACCESS, "Module32First(RO)");

        VirtualProtect(ro_pe, 4096, PAGE_READWRITE, &oldp);
        ((THREADENTRY32 *)ro_pe)->dwSize = sizeof(THREADENTRY32);
        VirtualProtect(ro_pe, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!Thread32First(snap, (THREADENTRY32 *)ro_pe) && GetLastError() == ERROR_NOACCESS, "Thread32First(RO)");

        VirtualProtect(ro_pe, 4096, PAGE_READWRITE, &oldp);
        ((HEAPLIST32 *)ro_pe)->dwSize = sizeof(HEAPLIST32);
        VirtualProtect(ro_pe, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!Heap32ListFirst(snap, (HEAPLIST32 *)ro_pe) && GetLastError() == ERROR_NOACCESS, "Heap32ListFirst(RO)");

        VirtualProtect(ro_pe, 4096, PAGE_READWRITE, &oldp);
        ((HEAPENTRY32 *)ro_pe)->dwSize = sizeof(HEAPENTRY32);
        VirtualProtect(ro_pe, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!Heap32First((HEAPENTRY32 *)ro_pe, GetCurrentProcessId(), (ULONG_PTR)GetProcessHeap()) && GetLastError() == ERROR_NOACCESS,
              "Heap32First(RO)");
        SetLastError(0);
        CHECK(!Heap32Next((HEAPENTRY32 *)g_na) && GetLastError() == ERROR_NOACCESS, "Heap32Next(NOACCESS)");

        VirtualFree(ro_pe, 0, MEM_RELEASE);
    }

    PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
    CHECK(Process32FirstW(snap, &pe), "Process32FirstW valid");
    MODULEENTRY32W me; me.dwSize = sizeof(me);
    CHECK(Module32FirstW(snap, &me), "Module32FirstW valid");
    THREADENTRY32 te; te.dwSize = sizeof(te);
    CHECK(Thread32First(snap, &te), "Thread32First valid");
    HEAPLIST32 hl; hl.dwSize = sizeof(hl);
    CHECK(Heap32ListFirst(snap, &hl), "Heap32ListFirst valid");
    HEAPENTRY32 he; he.dwSize = sizeof(he);
    CHECK(Heap32First(&he, GetCurrentProcessId(), (ULONG_PTR)GetProcessHeap()), "Heap32First valid");
    CloseHandle(snap);
}

static void test_h62_av02_ole_shell_shlwapi(void)
{
    /* StringFromCLSID */
    static const GUID kTestGuid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 } };
    LPOLESTR s = NULL;
    CHECK(StringFromCLSID(&kTestGuid, (LPOLESTR *)g_ro) == E_POINTER, "StringFromCLSID(RO out)");
    CHECK(StringFromCLSID((const GUID *)g_na, &s) == E_POINTER, "StringFromCLSID(NOACCESS guid)");
    CHECK(StringFromCLSID(&kTestGuid, &s) == S_OK && s != NULL, "StringFromCLSID valid");
    if (s) CoTaskMemFree(s);

    /* VarBstrCat + SysAddRefString/SysReleaseString */
    BSTR a = SysAllocString(L"hello ");
    BSTR b = SysAllocString(L"world");
    BSTR out = NULL;
    CHECK(VarBstrCat(a, b, (BSTR *)g_ro) == E_POINTER, "VarBstrCat(RO out)");
    CHECK(VarBstrCat((BSTR)(g_na + 16), b, &out) == E_POINTER, "VarBstrCat(NOACCESS a)");
    CHECK(VarBstrCat(a, (BSTR)(g_na + 16), &out) == E_POINTER, "VarBstrCat(NOACCESS b)");
    CHECK(VarBstrCat(a, b, &out) == S_OK && out != NULL && wcscmp(out, L"hello world") == 0, "VarBstrCat valid");
    if (out) SysFreeString(out);

    typedef HRESULT (WINAPI *pfn_SysAddRefString)(BSTR);
    typedef void (WINAPI *pfn_SysReleaseString)(BSTR);
    HMODULE hOa = LoadLibraryA("oleaut32.dll");
    if (hOa) {
        pfn_SysAddRefString pAdd = (pfn_SysAddRefString)(void *)GetProcAddress(hOa, "SysAddRefString");
        pfn_SysReleaseString pRel = (pfn_SysReleaseString)(void *)GetProcAddress(hOa, "SysReleaseString");
        if (pAdd && pRel) {
            CHECK(pAdd(a) == S_OK, "SysAddRefString valid");
            pRel(a);
        }
    }
    SysFreeString(a);
    SysFreeString(b);

    /* DispTypeInfo (CreateDispTypeInfo) */
    static WCHAR mname[] = L"DoWork";
    static METHODDATA md = { mname, NULL, 1, 0, CC_STDCALL, 0, DISPATCH_METHOD, VT_I4 };
    static INTERFACEDATA idata = { &md, 1 };
    ITypeInfo *ti = NULL;
    HRESULT hr = CreateDispTypeInfo(&idata, LOCALE_NEUTRAL, &ti);
    CHECK(hr == S_OK && ti != NULL, "CreateDispTypeInfo");
    if (ti) {
        CHECK(ti->lpVtbl->GetTypeAttr(ti, (TYPEATTR **)g_ro) == E_POINTER, "DispTypeInfo::GetTypeAttr(RO)");
        CHECK(ti->lpVtbl->GetTypeComp(ti, (ITypeComp **)g_ro) == E_POINTER, "DispTypeInfo::GetTypeComp(RO)");
        CHECK(ti->lpVtbl->GetFuncDesc(ti, 0, (FUNCDESC **)g_ro) == E_POINTER, "DispTypeInfo::GetFuncDesc(RO)");
        CHECK(ti->lpVtbl->GetVarDesc(ti, 0, (VARDESC **)g_ro) == E_POINTER, "DispTypeInfo::GetVarDesc(RO)");
        UINT pc = 0;
        BSTR names[2] = {0};
        CHECK(ti->lpVtbl->GetNames(ti, 1, (BSTR *)g_ro, 1, &pc) == E_POINTER, "DispTypeInfo::GetNames(RO names)");
        CHECK(ti->lpVtbl->GetNames(ti, 1, names, 1, (UINT *)g_ro) == E_POINTER, "DispTypeInfo::GetNames(RO pc)");
        CHECK(ti->lpVtbl->GetDocumentation(ti, 1, (BSTR *)g_ro, NULL, NULL, NULL) == E_POINTER, "DispTypeInfo::GetDocumentation(RO)");
        CHECK(ti->lpVtbl->GetRefTypeInfo(ti, 0, (ITypeInfo **)g_ro) == E_POINTER, "DispTypeInfo::GetRefTypeInfo(RO)");
        CHECK(ti->lpVtbl->GetImplTypeFlags(ti, 0, (INT *)g_ro) == E_POINTER, "DispTypeInfo::GetImplTypeFlags(RO)");

        TYPEATTR *ta = NULL;
        CHECK(ti->lpVtbl->GetTypeAttr(ti, &ta) == S_OK && ta != NULL, "DispTypeInfo::GetTypeAttr valid");
        if (ta) ti->lpVtbl->ReleaseTypeAttr(ti, ta);
        ITypeInfo *iti = NULL;
        CHECK(ti->lpVtbl->GetRefTypeInfo(ti, 0, &iti) == S_OK && iti != NULL, "DispTypeInfo::GetRefTypeInfo valid");
        if (iti) {
            CHECK(iti->lpVtbl->GetFuncDesc(iti, 0, (FUNCDESC **)g_ro) == E_POINTER, "DispTypeInfo iface::GetFuncDesc(RO)");
            FUNCDESC *fd = NULL;
            CHECK(iti->lpVtbl->GetFuncDesc(iti, 0, &fd) == S_OK && fd != NULL, "DispTypeInfo::GetFuncDesc valid");
            if (fd) iti->lpVtbl->ReleaseFuncDesc(iti, fd);
            iti->lpVtbl->Release(iti);
        }
        CHECK(ti->lpVtbl->GetNames(ti, 1, names, 1, &pc) == S_OK && pc == 1 && names[0] != NULL, "DispTypeInfo::GetNames valid");
        if (names[0]) SysFreeString(names[0]);
        ti->lpVtbl->Release(ti);
    }

    /* StrRetToBufW/A */
    STRRET sr;
    memset(&sr, 0, sizeof(sr));
    sr.uType = STRRET_CSTR;
    strcpy(sr.cStr, "hello");
    CHECK(StrRetToBufW(&sr, NULL, (WCHAR *)g_ro, 16) == E_POINTER, "StrRetToBufW(RO)");
    CHECK(StrRetToBufA(&sr, NULL, (char *)g_ro, 16) == E_POINTER, "StrRetToBufA(RO)");
    WCHAR wbuf[16] = {0};
    char abuf[16] = {0};
    CHECK(StrRetToBufW(&sr, NULL, wbuf, 16) == S_OK && wcscmp(wbuf, L"hello") == 0, "StrRetToBufW valid");
    CHECK(StrRetToBufA(&sr, NULL, abuf, 16) == S_OK && strcmp(abuf, "hello") == 0, "StrRetToBufA valid");

    /* UrlCombineW/A */
    DWORD len = 64;
    char uout[64] = {0};
    WCHAR wuout[64] = {0};
    CHECK(UrlCombineA("http://example.com/a/", "b", (char *)g_ro, &len, 0) == E_POINTER, "UrlCombineA(RO out)");
    CHECK(UrlCombineA((const char *)g_na, "b", uout, &len, 0) == E_POINTER, "UrlCombineA(NOACCESS base)");
    CHECK(UrlCombineA("http://example.com/a/", (const char *)g_na, uout, &len, 0) == E_POINTER, "UrlCombineA(NOACCESS rel)");
    CHECK(UrlCombineA("http://example.com/a/", "b", uout, (DWORD *)g_na, 0) == E_POINTER, "UrlCombineA(NOACCESS len)");
    len = 64;
    CHECK(UrlCombineA("http://example.com/a/", "b", uout, &len, 0) == S_OK && strcmp(uout, "http://example.com/a/b") == 0,
          "UrlCombineA valid");
    len = 64;
    CHECK(UrlCombineW(L"http://example.com/a/", L"b", (WCHAR *)g_ro, &len, 0) == E_POINTER, "UrlCombineW(RO out)");
    len = 64;
    CHECK(UrlCombineW(L"http://example.com/a/", L"b", wuout, &len, 0) == S_OK && wcscmp(wuout, L"http://example.com/a/b") == 0,
          "UrlCombineW valid");
}

static void WINAPI dummy_periodic_cb(IUnknown *ctx) { (void)ctx; }

static void test_h62_av01_rtworkq(void)
{
    HMODULE m = LoadLibraryA("rtworkq.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *pfn_Startup)(void);
    typedef HRESULT (WINAPI *pfn_Shutdown)(void);
    typedef HRESULT (WINAPI *pfn_AddPeriodic)(void (WINAPI *)(IUnknown *), IUnknown *, DWORD *);
    typedef HRESULT (WINAPI *pfn_RemPeriodic)(DWORD);
    pfn_Startup pStart = (pfn_Startup)(void *)GetProcAddress(m, "RtwqStartup");
    pfn_Shutdown pStop = (pfn_Shutdown)(void *)GetProcAddress(m, "RtwqShutdown");
    pfn_AddPeriodic pAdd = (pfn_AddPeriodic)(void *)GetProcAddress(m, "RtwqAddPeriodicCallback");
    pfn_RemPeriodic pRem = (pfn_RemPeriodic)(void *)GetProcAddress(m, "RtwqRemovePeriodicCallback");
    if (!pStart || !pStop || !pAdd || !pRem) return;
    if (pStart() != S_OK) return;

    int faulted = 0;
    EXPECT_AV(faulted, (void)pAdd(dummy_periodic_cb, NULL, (DWORD *)g_ro));
    CHECK(faulted && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "RtwqAddPeriodicCallback(RO key) raises guest AV");

    DWORD key = 0;
    CHECK(pAdd(dummy_periodic_cb, NULL, &key) == S_OK && key != 0, "RtwqAddPeriodicCallback valid");
    if (key) CHECK(pRem(key) == S_OK, "RtwqRemovePeriodicCallback");
    pStop();
}

static void test_h62_av01_subsystems(FlipCtx *fc)
{
    /* 1. avrt.dll */
    HMODULE hAvrt = LoadLibraryA("avrt.dll");
    if (hAvrt) {
        typedef HANDLE (WINAPI *pfn_SetMmW)(LPCWSTR, LPDWORD);
        typedef BOOL (WINAPI *pfn_RevMm)(HANDLE);
        typedef BOOL (WINAPI *pfn_CreateTog)(HANDLE *, PLARGE_INTEGER, GUID *, PLARGE_INTEGER, LPCWSTR);
        typedef BOOL (WINAPI *pfn_DelTog)(HANDLE);
        pfn_SetMmW pSet = (pfn_SetMmW)(void *)GetProcAddress(hAvrt, "AvSetMmThreadCharacteristicsW");
        pfn_RevMm pRev = (pfn_RevMm)(void *)GetProcAddress(hAvrt, "AvRevertMmThreadCharacteristics");
        pfn_CreateTog pCTog = (pfn_CreateTog)(void *)GetProcAddress(hAvrt, "AvRtCreateThreadOrderingGroupExW");
        pfn_DelTog pDTog = (pfn_DelTog)(void *)GetProcAddress(hAvrt, "AvRtDeleteThreadOrderingGroup");
        if (pSet && pRev) {
            int f = 0;
            EXPECT_AV(f, (void)pSet(L"Audio", (LPDWORD)g_ro));
            CHECK(f && g_last_exc == EXCEPTION_ACCESS_VIOLATION, "AvSetMmThreadCharacteristicsW(RO) raises AV");
            DWORD *slot = (DWORD *)fc->page;
            for (int i = 0; i < 40; i++) {
                DWORD oldp = 0;
                VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                HANDLE h = NULL;
                EXPECT_AV(f, { *slot = 0; h = pSet(L"Audio", slot); });
                if (!f && h) pRev(h);
            }
        }
        if (pCTog && pDTog) {
            LARGE_INTEGER per; per.QuadPart = 100000;
            GUID g; memset(&g, 0, sizeof(g));
            CHECK(!pCTog((HANDLE *)g_ro, &per, &g, NULL, NULL), "AvRtCreateThreadOrderingGroupExW(RO ctx)");
            HANDLE *hslot = (HANDLE *)fc->page;
            for (int i = 0; i < 30; i++) {
                memset(&g, 0, sizeof(g));
                HANDLE h = NULL;
                if (pCTog(hslot, &per, &g, NULL, NULL)) {
                    DWORD oldp = 0;
                    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                    h = *hslot;
                    if (h) pDTog(h);
                }
            }
        }
    }

    /* 2. cfgmgr32.dll: CM_Create_Range_List */
    HMODULE hCfg = LoadLibraryA("cfgmgr32.dll");
    if (hCfg) {
        typedef DWORD (WINAPI *pfn_CreateRL)(ULONG_PTR *, ULONG);
        typedef DWORD (WINAPI *pfn_FreeRL)(ULONG_PTR, ULONG);
        pfn_CreateRL pCrl = (pfn_CreateRL)(void *)GetProcAddress(hCfg, "CM_Create_Range_List");
        pfn_FreeRL pFrl = (pfn_FreeRL)(void *)GetProcAddress(hCfg, "CM_Free_Range_List");
        if (pCrl && pFrl) {
            CHECK(pCrl((ULONG_PTR *)g_ro, 0) != 0, "CM_Create_Range_List(RO)");
            ULONG_PTR *slot = (ULONG_PTR *)fc->page;
            for (int i = 0; i < 40; i++) {
                if (pCrl(slot, 0) == 0) {
                    DWORD oldp = 0;
                    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                    pFrl(*slot, 0);
                }
            }
        }
    }

    /* 3. combase.dll: CoVrfGetThreadState / CoVrfReleaseThreadState */
    HMODULE hCb = LoadLibraryA("combase.dll");
    if (hCb) {
        typedef HRESULT (WINAPI *pfn_VrfGet)(void **);
        typedef HRESULT (WINAPI *pfn_VrfRel)(void *);
        pfn_VrfGet pGet = (pfn_VrfGet)(void *)GetProcAddress(hCb, "CoVrfGetThreadState");
        pfn_VrfRel pRel = (pfn_VrfRel)(void *)GetProcAddress(hCb, "CoVrfReleaseThreadState");
        if (pGet && pRel) {
            CHECK(pGet((void **)g_ro) != S_OK, "CoVrfGetThreadState(RO)");
            void **slot = (void **)fc->page;
            for (int i = 0; i < 40; i++) {
                if (pGet(slot) == S_OK) {
                    DWORD oldp = 0;
                    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                    pRel(*slot);
                }
            }
        }
    }

    /* 4. d3dim.dll: D3DMalloc / D3DRealloc / D3DFree */
    HMODULE hD3d = LoadLibraryA("d3dim.dll");
    if (hD3d) {
        typedef HRESULT (WINAPI *pfn_D3DMalloc)(void **, size_t);
        typedef HRESULT (WINAPI *pfn_D3DRealloc)(void **, size_t);
        typedef void (WINAPI *pfn_D3DFree)(void *);
        pfn_D3DMalloc pMal = (pfn_D3DMalloc)(void *)GetProcAddress(hD3d, "D3DMalloc");
        pfn_D3DRealloc pReal = (pfn_D3DRealloc)(void *)GetProcAddress(hD3d, "D3DRealloc");
        pfn_D3DFree pFree = (pfn_D3DFree)(void *)GetProcAddress(hD3d, "D3DFree");
        if (pMal && pReal && pFree) {
            CHECK(pMal((void **)g_ro, 32) != S_OK, "D3DMalloc(RO)");
            void **ro_slot = (void **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ro_slot) {
                CHECK(pMal(ro_slot, 32) == S_OK && *ro_slot != NULL, "D3DMalloc valid");
                void *orig = *ro_slot;
                DWORD oldp = 0;
                VirtualProtect(ro_slot, 4096, PAGE_READONLY, &oldp);
                CHECK(pReal(ro_slot, 128) != S_OK, "D3DRealloc(RO slot) fails without freeing old block");
                VirtualProtect(ro_slot, 4096, PAGE_READWRITE, &oldp);
                CHECK(*ro_slot == orig, "D3DRealloc(RO) kept original pointer");
                pFree(orig);
                VirtualFree(ro_slot, 0, MEM_RELEASE);
            }
            void **slot = (void **)fc->page;
            for (int i = 0; i < 40; i++) {
                if (pMal(slot, 64) == S_OK) {
                    DWORD oldp = 0;
                    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                    if (*slot) pFree(*slot);
                }
            }
        }
    }

    /* 5. sfc_os.dll / sechost.dll (eat_grouped_sat) */
    HMODULE hSfc = LoadLibraryA("sfc_os.dll");
    if (hSfc) {
        typedef BOOL (WINAPI *pfn_Beg)(DWORD, const BYTE *, DWORD, HANDLE *);
        typedef BOOL (WINAPI *pfn_Cls)(HANDLE);
        pfn_Beg pBeg = (pfn_Beg)(void *)GetProcAddress(hSfc, "BeginFileMapEnumeration");
        pfn_Cls pCls = (pfn_Cls)(void *)GetProcAddress(hSfc, "CloseFileMapEnumeration");
        if (pBeg && pCls) {
            CHECK(!pBeg(0, NULL, 0, (HANDLE *)g_ro), "BeginFileMapEnumeration(RO)");
            HANDLE *slot = (HANDLE *)fc->page;
            for (int i = 0; i < 40; i++) {
                if (pBeg(0, NULL, 0, slot)) {
                    DWORD oldp = 0;
                    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                    pCls(*slot);
                }
            }
        }
    }
    HMODULE hSec = LoadLibraryA("sechost.dll");
    if (hSec) {
        typedef DWORD (WINAPI *pfn_CreateIso)(const WCHAR *, const WCHAR *, const WCHAR *, void **);
        typedef DWORD (WINAPI *pfn_DelIso)(const WCHAR *, void *, DWORD);
        pfn_CreateIso pCi = (pfn_CreateIso)(void *)GetProcAddress(hSec, "CreateIsolationContainer");
        pfn_DelIso pDi = (pfn_DelIso)(void *)GetProcAddress(hSec, "DeleteIsolationContainer");
        if (pCi && pDi) {
            CHECK(pCi(L"h62_iso_ro", L"d", L"desc", (void **)g_ro) != 0, "CreateIsolationContainer(RO)");
            void *sid = NULL;
            CHECK(pCi(L"h62_iso_ok", L"d", L"desc", &sid) == 0 && sid != NULL, "CreateIsolationContainer valid");
            if (sid) LocalFree(sid);
            pDi(L"h62_iso_ok", NULL, 0);
        }
    }

    /* 6. ninput.dll: CreateInteractionContext */
    HMODULE hNin = LoadLibraryA("ninput.dll");
    if (hNin) {
        typedef HRESULT (WINAPI *pfn_CreateIC)(HANDLE *);
        typedef HRESULT (WINAPI *pfn_DestroyIC)(HANDLE);
        pfn_CreateIC pC = (pfn_CreateIC)(void *)GetProcAddress(hNin, "CreateInteractionContext");
        pfn_DestroyIC pD = (pfn_DestroyIC)(void *)GetProcAddress(hNin, "DestroyInteractionContext");
        if (pC && pD) {
            CHECK(pC((HANDLE *)g_ro) == E_POINTER, "CreateInteractionContext(RO)");
            HANDLE *slot = (HANDLE *)fc->page;
            for (int i = 0; i < 40; i++) {
                if (pC(slot) == S_OK) {
                    DWORD oldp = 0;
                    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                    pD(*slot);
                }
            }
        }
    }

    /* 7. regapi.dll: RegQueryUtilityCommandList */
    HMODULE hReg = LoadLibraryA("regapi.dll");
    if (hReg) {
        typedef DWORD (WINAPI *pfn_Q)(DWORD *, WCHAR ***);
        typedef DWORD (WINAPI *pfn_F)(WCHAR **);
        pfn_Q pQ = (pfn_Q)(void *)GetProcAddress(hReg, "RegQueryUtilityCommandList");
        pfn_F pF = (pfn_F)(void *)GetProcAddress(hReg, "RegFreeUtilityCommandList");
        if (pQ && pF) {
            DWORD cnt = 0;
            WCHAR **lst = NULL;
            CHECK(pQ(&cnt, (WCHAR ***)g_ro) != 0, "RegQueryUtilityCommandList(RO list)");
            CHECK(pQ((DWORD *)g_ro, &lst) != 0, "RegQueryUtilityCommandList(RO cnt)");
            CHECK(pQ(&cnt, &lst) == 0 && cnt == 1 && lst != NULL, "RegQueryUtilityCommandList valid");
            if (lst) pF(lst);
        }
    }

    /* 8. rtutils.dll: MprSetupProtocolEnum */
    HMODULE hRt = LoadLibraryA("rtutils.dll");
    if (hRt) {
        typedef DWORD (WINAPI *pfn_Enum)(DWORD, BYTE **, DWORD *);
        typedef DWORD (WINAPI *pfn_Free)(LPVOID);
        pfn_Enum pE = (pfn_Enum)(void *)GetProcAddress(hRt, "MprSetupProtocolEnum");
        pfn_Free pF = (pfn_Free)(void *)GetProcAddress(hRt, "MprSetupProtocolFree");
        if (pE && pF) {
            BYTE *buf = NULL; DWORD cnt = 0;
            CHECK(pE(0x21u, (BYTE **)g_ro, &cnt) != 0, "MprSetupProtocolEnum(RO buf)");
            CHECK(pE(0x21u, &buf, (DWORD *)g_ro) != 0, "MprSetupProtocolEnum(RO cnt)");
            CHECK(pE(0x21u, &buf, &cnt) == 0 && buf != NULL && cnt == 2, "MprSetupProtocolEnum valid");
            if (buf) pF(buf);
        }
    }

    /* 9. pdh.dll: PdhOpenQueryW / PdhAddCounterW */
    HMODULE hPdh = LoadLibraryA("pdh.dll");
    if (hPdh) {
        typedef LONG (WINAPI *pfn_OpenQ)(LPCWSTR, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *pfn_AddC)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
        typedef LONG (WINAPI *pfn_CloseQ)(HANDLE);
        pfn_OpenQ pO = (pfn_OpenQ)(void *)GetProcAddress(hPdh, "PdhOpenQueryW");
        pfn_AddC pA = (pfn_AddC)(void *)GetProcAddress(hPdh, "PdhAddCounterW");
        pfn_CloseQ pC = (pfn_CloseQ)(void *)GetProcAddress(hPdh, "PdhCloseQuery");
        if (pO && pA && pC) {
            HANDLE q = NULL;
            if (pO(NULL, 0, &q) == 0 && q) {
                CHECK(pA(q, L"\\Processor(_Total)\\% Processor Time", 0, (HANDLE *)g_ro) != 0, "PdhAddCounterW(RO)");
                HANDLE *slot = (HANDLE *)fc->page;
                for (int i = 0; i < 30; i++) {
                    (void)pA(q, L"\\Processor(_Total)\\% Processor Time", 0, slot);
                }
                pC(q);
            }
        }
    }

    /* 10. shobj / kernel32: AddSIDToBoundaryDescriptor */
    typedef HANDLE (WINAPI *pfn_CreateBD)(LPCWSTR, ULONG);
    typedef BOOL (WINAPI *pfn_AddSidBD)(HANDLE *, PSID);
    typedef void (WINAPI *pfn_DelBD)(HANDLE);
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    pfn_CreateBD pCbd = (pfn_CreateBD)(void *)GetProcAddress(hK32, "CreateBoundaryDescriptorW");
    pfn_AddSidBD pAbd = (pfn_AddSidBD)(void *)GetProcAddress(hK32, "AddSIDToBoundaryDescriptor");
    pfn_DelBD pDbd = (pfn_DelBD)(void *)GetProcAddress(hK32, "DeleteBoundaryDescriptor");
    if (pCbd && pAbd && pDbd) {
        HANDLE *bd_slot = (HANDLE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        PSID sid = NULL;
        if (bd_slot && AllocateAndInitializeSid(&ntAuth, 1, SECURITY_BUILTIN_DOMAIN_RID, 0, 0, 0, 0, 0, 0, 0, &sid)) {
            *bd_slot = pCbd(L"h62_bd_test", 0);
            CHECK(*bd_slot != NULL, "CreateBoundaryDescriptorW");
            if (*bd_slot) {
                HANDLE orig = *bd_slot;
                DWORD oldp = 0;
                VirtualProtect(bd_slot, 4096, PAGE_READONLY, &oldp);
                CHECK(!pAbd(bd_slot, sid), "AddSIDToBoundaryDescriptor(RO slot) fails cleanly");
                VirtualProtect(bd_slot, 4096, PAGE_READWRITE, &oldp);
                CHECK(*bd_slot == orig, "AddSIDToBoundaryDescriptor(RO) preserves original descriptor");
                CHECK(pAbd(bd_slot, sid), "AddSIDToBoundaryDescriptor valid after RO fail");
                pDbd(*bd_slot);
            }
            FreeSid(sid);
        }
        if (bd_slot) VirtualFree(bd_slot, 0, MEM_RELEASE);
    }

    /* 11. windows.networking.connectivity.dll: TeredoExtAcquireTeredoConsumerHandle */
    HMODULE hWnc = LoadLibraryA("windows.networking.connectivity.dll");
    if (hWnc) {
        typedef HRESULT (WINAPI *pfn_Acq)(DWORD, HANDLE *);
        typedef HRESULT (WINAPI *pfn_Rel)(HANDLE);
        pfn_Acq pA = (pfn_Acq)(void *)GetProcAddress(hWnc, "TeredoExtAcquireTeredoConsumerHandle");
        pfn_Rel pR = (pfn_Rel)(void *)GetProcAddress(hWnc, "TeredoExtReleaseTeredoConsumerHandle");
        if (pA && pR) {
            CHECK(pA(0, (HANDLE *)g_ro) == E_POINTER, "TeredoExtAcquireTeredoConsumerHandle(RO)");
            HANDLE *slot = (HANDLE *)fc->page;
            for (int i = 0; i < 40; i++) {
                if (pA(0, slot) == S_OK) {
                    DWORD oldp = 0;
                    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                    pR(*slot);
                }
            }
        }
    }

    /* 12. netapi32.dll: NetScheduleJobAdd / NetScheduleJobDel */
    HMODULE hNet = LoadLibraryA("netapi32.dll");
    if (hNet) {
        typedef struct { DWORD JobTime; DWORD DaysOfMonth; UCHAR DaysOfWeek; UCHAR Flags; LPWSTR Command; } AT_INFO_T;
        typedef DWORD (WINAPI *pfn_Add)(LPCWSTR, LPBYTE, LPDWORD);
        typedef DWORD (WINAPI *pfn_Del)(LPCWSTR, DWORD, DWORD);
        pfn_Add pA = (pfn_Add)(void *)GetProcAddress(hNet, "NetScheduleJobAdd");
        pfn_Del pD = (pfn_Del)(void *)GetProcAddress(hNet, "NetScheduleJobDel");
        if (pA && pD) {
            AT_INFO_T ai = { 3600000u, 0, 0, 0, (LPWSTR)L"cmd.exe" };
            CHECK(pA(NULL, (LPBYTE)&ai, (LPDWORD)g_ro) != 0, "NetScheduleJobAdd(RO jobid)");
            DWORD *slot = (DWORD *)fc->page;
            for (int i = 0; i < 30; i++) {
                if (pA(NULL, (LPBYTE)&ai, slot) == 0) {
                    DWORD oldp = 0;
                    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
                    pD(NULL, *slot, *slot);
                }
            }
        }
    }

    /* 13. mfplat.dll: MFBeginCreateFile / MFEndCreateFile */
    HMODULE hMf = LoadLibraryA("mfplat.dll");
    if (hMf) {
        typedef HRESULT (WINAPI *pfn_Startup)(ULONG, DWORD);
        typedef HRESULT (WINAPI *pfn_Shutdown)(void);
        typedef HRESULT (WINAPI *pfn_BeginCF)(DWORD, DWORD, DWORD, LPCWSTR, void *, IUnknown *, IUnknown **);
        typedef HRESULT (WINAPI *pfn_EndCF)(void *, void **);
        pfn_Startup pS = (pfn_Startup)(void *)GetProcAddress(hMf, "MFStartup");
        pfn_Shutdown pE = (pfn_Shutdown)(void *)GetProcAddress(hMf, "MFShutdown");
        pfn_BeginCF pB = (pfn_BeginCF)(void *)GetProcAddress(hMf, "MFBeginCreateFile");
        pfn_EndCF pEnd = (pfn_EndCF)(void *)GetProcAddress(hMf, "MFEndCreateFile");
        if (pS && pE && pB && pEnd && pS(0x00020070u, 0) == S_OK) {
            CHECK(pB(1, 1, 0, L"C:\\nonexistent.bin", NULL, NULL, (IUnknown **)g_ro) == E_POINTER,
                  "MFBeginCreateFile(RO cancel)");
            CHECK(pEnd((void *)0x1234, (void **)g_ro) == E_POINTER, "MFEndCreateFile(RO out)");
            pE();
        }
    }
}

int main(void)
{
    g_na = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_edge = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_na != NULL && g_ro != NULL && g_edge != NULL, "VirtualAlloc probe pages");
    if (!g_na || !g_ro || !g_edge) return 1;
    DWORD oldp = 0;
    VirtualProtect(g_ro, 4096, PAGE_READONLY, &oldp);
    VirtualProtect(g_edge + 4096, 4096, PAGE_NOACCESS, &oldp);

    PVOID veh = AddVectoredExceptionHandler(1, veh_catch);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h62_av02_kernel32();
    test_h62_av02_toolhelp();
    test_h62_av02_ole_shell_shlwapi();
    test_h62_av01_rtworkq();

    FlipCtx fc;
    fc.page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    fc.stop = 0;
    CHECK(fc.page != NULL, "VirtualAlloc flip page");
    if (fc.page) {
        HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
        CHECK(th != NULL, "CreateThread flipper");
        test_h62_av01_subsystems(&fc);
        InterlockedExchange(&fc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualFree(fc.page, 0, MEM_RELEASE);
    }

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    VirtualFree(g_edge, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_na, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H62_P0_AV1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H62_P0_AV1_1440 OK\n");
    return 0;
}
