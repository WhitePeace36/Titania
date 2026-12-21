/*
 * Wave 1414 dual-arch regression test: Win11 10.0.26100 Wine conformance burn-down
 * across ntdll, psapi, sxs, and dbghelp.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } UNICODE_STRING_;

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. SxS: CreateAssemblyNameObject, XML entities, display name, manifest path
 * ========================================================================= */
typedef struct IAssemblyName_ IAssemblyName_;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IAssemblyName_ *, const void *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IAssemblyName_ *);
    ULONG   (STDMETHODCALLTYPE *Release)(IAssemblyName_ *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(IAssemblyName_ *, DWORD, void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(IAssemblyName_ *, DWORD, void *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Finalize)(IAssemblyName_ *);
    HRESULT (STDMETHODCALLTYPE *GetDisplayName)(IAssemblyName_ *, WCHAR *, DWORD *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Reserved)(IAssemblyName_ *, const void *, void *, void *, LONGLONG, LONGLONG, void *, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *GetName)(IAssemblyName_ *, DWORD *, WCHAR *);
    HRESULT (STDMETHODCALLTYPE *GetVersion)(IAssemblyName_ *, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *IsEqual)(IAssemblyName_ *, IAssemblyName_ *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Clone)(IAssemblyName_ *, IAssemblyName_ **);
} IAssemblyNameVtbl_;
struct IAssemblyName_ { const IAssemblyNameVtbl_ *lpVtbl; };

typedef struct {
    const WCHAR *ns;
    SIZE_T ns_len;
    const WCHAR *name;
    SIZE_T name_len;
    const WCHAR *val;
    SIZE_T val_len;
} SXS_ATTR_;

typedef struct {
    DWORD flags;
    DWORD type;
    DWORD attr_count;
    DWORD pad;
    SXS_ATTR_ *attrs;
} SXS_IDENT_;

static void test_sxs(void)
{
    HMODULE hsxs = LoadLibraryA("sxs.dll");
    CHECK(hsxs != NULL, "LoadLibrary(sxs.dll)");
    if (!hsxs) return;

    typedef HRESULT (WINAPI *CreateAsm_t)(IAssemblyName_ **, LPCWSTR, DWORD, void *);
    CreateAsm_t pCreate = (CreateAsm_t)(void *)GetProcAddress(hsxs, "CreateAssemblyNameObject");
    CHECK(pCreate != NULL, "GetProcAddress(CreateAssemblyNameObject)");
    if (!pCreate) return;

    IAssemblyName_ *asm_name = NULL;
    /* Reject non-CANOF_PARSE_DISPLAY_NAME flags (0, 2, 3) */
    CHECK(pCreate(&asm_name, L"wine", 0, NULL) == E_INVALIDARG && !asm_name, "CANOF=0 -> E_INVALIDARG");
    CHECK(pCreate(&asm_name, L"wine", 2, NULL) == E_INVALIDARG && !asm_name, "CANOF=2 -> E_INVALIDARG");
    CHECK(pCreate(&asm_name, L"wine", 3, NULL) == E_INVALIDARG && !asm_name, "CANOF=3 -> E_INVALIDARG");

    /* XML entity decode/encode + &#0; truncation + 1-char unknown skipped + 2-char unknown rejected */
    CHECK(pCreate(&asm_name, L"wine,type=\"&**;\"", 1, NULL) == E_INVALIDARG, "2-char unknown entity rejected");
    HRESULT hr = pCreate(&asm_name, L" wine ,version=\"1.2.3.4\",type=\"a&amp;b&*;c&#x41;&#0;tail\",language=\"en-US\",processorArchitecture=\"x86\",publicKeyToken=\"AbCdEf0123456789\"", 1, NULL);
    CHECK(hr == S_OK && asm_name != NULL, "parse display name hr=0x%lx", (unsigned long)hr);
    if (asm_name) {
        WCHAR buf[512];
        DWORD len = sizeof(buf) / sizeof(buf[0]);
        hr = asm_name->lpVtbl->GetDisplayName(asm_name, buf, &len, 0);
        CHECK(hr == S_OK, "GetDisplayName hr=0x%lx", (unsigned long)hr);
        const WCHAR *exp = L"&#x20;wine&#x20;,language=\"en-US\",processorArchitecture=\"x86\",publicKeyToken=\"AbCdEf0123456789\",type=\"a&amp;bcA\",version=\"1.2.3.4\"";
        CHECK(!wcscmp(buf, exp), "GetDisplayName got '%ls'", buf);
        asm_name->lpVtbl->Release(asm_name);
    }

    /* Manifest path generation: neutral, *, empty attrs, case-preserving publicKeyToken */
    typedef BOOL (WINAPI *GenPath_t)(const WCHAR *, WCHAR *, DWORD *, void *);
    GenPath_t pGen = (GenPath_t)(void *)GetProcAddress(hsxs, "SxspGenerateManifestPathOnAssemblyIdentity");
    if (pGen) {
        WCHAR path[256] = {0};
        DWORD sz = 256;
        BOOL ok = pGen(L"Foo.Bar,publicKeyToken=\"AbCdEf0123456789\",version=\"1.0.0.0\",language=\"neutral\",processorArchitecture=\"\"", path, &sz, NULL);
        CHECK(ok && wcsstr(path, L"AbCdEf0123456789") != NULL && wcsstr(path, L"_neutral_") != NULL,
              "SxspGenerateManifestPath neutral/case got '%ls'", path);
        CHECK(path[0] != L'_', "empty processorArchitecture omits leading underscore: '%ls'", path);

        memset(path, 0, sizeof(path));
        sz = 256;
        ok = pGen(L"Foo.Bar,publicKeyToken=\"AbCdEf0123456789\",version=\"1.0.0.0\",language=\"*\",processorArchitecture=\"x86\"", path, &sz, NULL);
        CHECK(ok && wcsstr(path, L"x86_") == path && wcsstr(path, L"__") != NULL,
              "SxspGenerateManifestPath language='*' -> '__' got '%ls'", path);
    }
    FreeLibrary(hsxs);
}

/* =========================================================================
 * 2. PSAPI + SystemPerformanceInformation
 * ========================================================================= */
typedef struct {
    DWORD cb;
    SIZE_T CommitTotal, CommitLimit, CommitPeak;
    SIZE_T PhysicalTotal, PhysicalAvailable, SystemCache;
    SIZE_T KernelTotal, KernelPaged, KernelNonpaged;
    SIZE_T PageSize;
    DWORD HandleCount, ProcessCount, ThreadCount;
} PERF_INFO_;

typedef struct {
    void *VirtualAddress;
    ULONG_PTR Attributes;
} WS_EX_BLOCK_;

typedef struct {
    void *FaultingPc;
    void *FaultingVa;
} WS_WATCH_INFO_;

typedef struct {
    WS_WATCH_INFO_ BasicInfo;
    ULONG_PTR FaultingThreadId;
    ULONG_PTR Flags;
} WS_WATCH_INFO_EX_;

static void test_psapi_sysinfo(void)
{
    HMODULE hps = LoadLibraryA("psapi.dll");
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hps != NULL && hnt != NULL, "load psapi/ntdll");
    if (!hps || !hnt) return;

    /* EnumProcesses(NULL, 0, &cb) */
    typedef BOOL (WINAPI *EnumProc_t)(DWORD *, DWORD, DWORD *);
    EnumProc_t pEnumProc = (EnumProc_t)(void *)GetProcAddress(hps, "EnumProcesses");
    CHECK(pEnumProc != NULL, "EnumProcesses");
    if (pEnumProc) {
        DWORD needed = 0xDEADBEEFu;
        CHECK(pEnumProc(NULL, 0, &needed) && needed == 0, "EnumProcesses(NULL, 0) needed=%lu", (unsigned long)needed);
    }

    /* SystemPerformanceInformation.PagedPoolUsage == GetPerformanceInfo.KernelPaged */
    typedef BOOL (WINAPI *GetPerf_t)(PERF_INFO_ *, DWORD);
    typedef NTSTATUS (WINAPI *NtQSI_t)(ULONG, void *, ULONG, ULONG *);
    GetPerf_t pGetPerf = (GetPerf_t)(void *)GetProcAddress(hps, "GetPerformanceInfo");
    NtQSI_t pNtQSI = (NtQSI_t)(void *)GetProcAddress(hnt, "NtQuerySystemInformation");
    if (pGetPerf && pNtQSI) {
        PERF_INFO_ pi;
        memset(&pi, 0, sizeof(pi));
        pi.cb = sizeof(pi);
        BYTE spi[512];
        memset(spi, 0, sizeof(spi));
        ULONG retl = 0;
        CHECK(pGetPerf(&pi, sizeof(pi)), "GetPerformanceInfo");
        CHECK(pNtQSI(2 /* SystemPerformanceInformation */, spi, 312, &retl) == 0, "NtQSI(Perf)");
        DWORD spi_paged = 0;
        memcpy(&spi_paged, spi + 32 + 20 * 4, 4);
        CHECK(spi_paged > 0 && (SIZE_T)spi_paged == pi.KernelPaged,
              "PagedPoolUsage=%lu KernelPaged=%zu", (unsigned long)spi_paged, (size_t)pi.KernelPaged);
    }

    /* GetMappedFileNameA/W(buf=NULL, size>0) -> ERROR_INVALID_PARAMETER */
    typedef DWORD (WINAPI *GetMFW_t)(HANDLE, void *, WCHAR *, DWORD);
    typedef DWORD (WINAPI *GetMFA_t)(HANDLE, void *, char *, DWORD);
    GetMFW_t pMFW = (GetMFW_t)(void *)GetProcAddress(hps, "GetMappedFileNameW");
    GetMFA_t pMFA = (GetMFA_t)(void *)GetProcAddress(hps, "GetMappedFileNameA");
    HMODULE exe = GetModuleHandleA(NULL);
    if (pMFW) {
        SetLastError(0);
        CHECK(pMFW(GetCurrentProcess(), exe, NULL, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetMappedFileNameW(NULL, 64) gle=%lu", (unsigned long)GetLastError());
    }
    if (pMFA) {
        SetLastError(0);
        CHECK(pMFA(GetCurrentProcess(), exe, NULL, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetMappedFileNameA(NULL, 64) gle=%lu", (unsigned long)GetLastError());
    }

    /* QueryWorkingSetEx: PAGE_NOACCESS on committed exe image page preserves Shared=1 */
    typedef BOOL (WINAPI *QWSE_t)(HANDLE, void *, DWORD);
    QWSE_t pQWSE = (QWSE_t)(void *)GetProcAddress(hps, "QueryWorkingSetEx");
    if (pQWSE) {
        void *pg = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        /* Use a mapped file section so it's shared (non-private) */
        HANDLE fm = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, NULL);
        void *view = fm ? MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, 0x1000) : NULL;
        if (view) {
            *(volatile DWORD *)view = 0x12345678u;
            DWORD oldp = 0;
            CHECK(VirtualProtect(view, 0x1000, PAGE_NOACCESS, &oldp), "VirtualProtect(NOACCESS)");
            WS_EX_BLOCK_ blk = { view, 0 };
            CHECK(pQWSE(GetCurrentProcess(), &blk, sizeof(blk)), "QueryWorkingSetEx");
            CHECK((blk.Attributes & 1u) == 0 && ((blk.Attributes >> 15) & 1u) == 1u,
                  "QueryWorkingSetEx PAGE_NOACCESS shared attrs=0x%Ix", (size_t)blk.Attributes);
            VirtualProtect(view, 0x1000, oldp, &oldp);
            UnmapViewOfFile(view);
        }
        if (fm) CloseHandle(fm);
        if (pg) VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* InitializeProcessForWsWatch + VirtualLock + GetWsChanges */
    typedef BOOL (WINAPI *InitWs_t)(HANDLE);
    typedef BOOL (WINAPI *GetWs_t)(HANDLE, WS_WATCH_INFO_ *, DWORD);
    InitWs_t pInitWs = (InitWs_t)(void *)GetProcAddress(hps, "InitializeProcessForWsWatch");
    GetWs_t pGetWs = (GetWs_t)(void *)GetProcAddress(hps, "GetWsChanges");
    if (pInitWs && pGetWs) {
        CHECK(pInitWs(GetCurrentProcess()), "InitializeProcessForWsWatch");
        void *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc for WsWatch");
        if (p) {
            *(volatile BYTE *)p = 0x5A;
            VirtualLock(p, 0x1000);
            WS_WATCH_INFO_ changes[32];
            memset(changes, 0xCC, sizeof(changes));
            CHECK(pGetWs(GetCurrentProcess(), changes, sizeof(changes)), "GetWsChanges after VirtualLock");
            int found = 0, term = 0;
            for (int i = 0; i < 32; i++) {
                if (!changes[i].FaultingPc && !changes[i].FaultingVa) { term = 1; break; }
                if (changes[i].FaultingVa == p) found = 1;
            }
            CHECK(found && term, "WsWatch recorded VA=%p found=%d term=%d", p, found, term);
            SetLastError(0);
            CHECK(!pGetWs(GetCurrentProcess(), changes, sizeof(changes)) && GetLastError() == ERROR_NO_MORE_ITEMS,
                  "second GetWsChanges drained gle=%lu", (unsigned long)GetLastError());
            VirtualUnlock(p, 0x1000);
            VirtualFree(p, 0, MEM_RELEASE);
        }
    }
    FreeLibrary(hps);
}

/* =========================================================================
 * 3. DbgHelp: remote process enumeration + invalid handle status
 * ========================================================================= */
static int g_dbg_mod_count = 0;
static BOOL CALLBACK dbg_enum_cb_w(PCWSTR name, DWORD64 base, ULONG size, void *ctx)
{
    (void)size; (void)ctx;
    if (name && name[0] && base) g_dbg_mod_count++;
    return TRUE;
}
static BOOL CALLBACK dbg_sym_enum_cb_w(PCWSTR name, DWORD64 base, void *ctx)
{
    (void)ctx;
    if (name && name[0] && base) g_dbg_mod_count++;
    return TRUE;
}

static void test_dbghelp_remote(const char *self_exe)
{
    HMODULE hdbg = LoadLibraryA("dbghelp.dll");
    CHECK(hdbg != NULL, "LoadLibrary(dbghelp.dll)");
    if (!hdbg) return;

    typedef BOOL (WINAPI *EnumModW64_t)(HANDLE, BOOL (CALLBACK *)(PCWSTR, DWORD64, ULONG, void *), void *);
    typedef BOOL (WINAPI *SymInitW_t)(HANDLE, PCWSTR, BOOL);
    typedef BOOL (WINAPI *SymClean_t)(HANDLE);
    typedef BOOL (WINAPI *SymRef_t)(HANDLE);
    typedef BOOL (WINAPI *SymEnumW64_t)(HANDLE, BOOL (CALLBACK *)(PCWSTR, DWORD64, void *), void *);
    EnumModW64_t pEnumModW = (EnumModW64_t)(void *)GetProcAddress(hdbg, "EnumerateLoadedModulesW64");
    SymInitW_t pSymInitW = (SymInitW_t)(void *)GetProcAddress(hdbg, "SymInitializeW");
    SymClean_t pSymClean = (SymClean_t)(void *)GetProcAddress(hdbg, "SymCleanup");
    SymRef_t pSymRef = (SymRef_t)(void *)GetProcAddress(hdbg, "SymRefreshModuleList");
    SymEnumW64_t pSymEnumW = (SymEnumW64_t)(void *)GetProcAddress(hdbg, "SymEnumerateModulesW64");

    /* Invalid handle returns STATUS_INVALID_CID (0xC000000B) even with NULL cb */
    if (pEnumModW) {
        SetLastError(0);
        CHECK(!pEnumModW((HANDLE)(ULONG_PTR)0xDEADBEEFu, NULL, NULL) && GetLastError() == 0xC000000Bu,
              "EnumerateLoadedModulesW64(bad, NULL) gle=0x%lx", (unsigned long)GetLastError());
    }

    char ev_name[96];
    snprintf(ev_name, sizeof(ev_name), "Local\\TitaniaW1414DbgChild_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    char ready_name[96];
    snprintf(ready_name, sizeof(ready_name), "Local\\TitaniaW1414DbgReady_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ready_name);

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child %s %s", self_exe, ready_name, ev_name);
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn dbghelp child gle=%lu", (unsigned long)GetLastError());
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0, "dbghelp child ready");
        /* Review #3/#5: remote process handle must NOT drain self's WsWatch ring, and GetWsChangesEx drains with tid */
        {
            HMODULE hps = LoadLibraryA("psapi.dll");
            typedef BOOL (WINAPI *GetWs_t)(HANDLE, WS_WATCH_INFO_ *, DWORD);
            typedef BOOL (WINAPI *GetWsEx_t)(HANDLE, WS_WATCH_INFO_EX_ *, DWORD *);
            GetWs_t pGetWs = hps ? (GetWs_t)(void *)GetProcAddress(hps, "GetWsChanges") : NULL;
            GetWsEx_t pGetWsEx = hps ? (GetWsEx_t)(void *)GetProcAddress(hps, "GetWsChangesEx") : NULL;
            void *p = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pGetWs && pGetWsEx && p) {
                *(volatile BYTE *)p = 0x11;
                *((volatile BYTE *)p + 0x1000) = 0x22;
                VirtualLock(p, 0x2000);
                WS_WATCH_INFO_ rem[8];
                SetLastError(0);
                CHECK(!pGetWs(pi.hProcess, rem, sizeof(rem)) && GetLastError() == ERROR_NO_MORE_ITEMS,
                      "remote GetWsChanges must not drain self ring gle=%lu", (unsigned long)GetLastError());
                WS_WATCH_INFO_EX_ ex[16];
                DWORD ex_cb = sizeof(ex);
                SetLastError(0);
                CHECK(!pGetWsEx(pi.hProcess, ex, &ex_cb) && GetLastError() == ERROR_NO_MORE_ITEMS,
                      "remote GetWsChangesEx must not drain self ring gle=%lu", (unsigned long)GetLastError());
                ex_cb = sizeof(ex);
                memset(ex, 0xCC, sizeof(ex));
                CHECK(pGetWsEx(GetCurrentProcess(), ex, &ex_cb), "self GetWsChangesEx intact after remote call");
                int hit0 = 0, hit1 = 0;
                DWORD my_tid = GetCurrentThreadId();
                for (int i = 0; i < 16 && (ex[i].BasicInfo.FaultingPc || ex[i].BasicInfo.FaultingVa); i++) {
                    if (ex[i].BasicInfo.FaultingVa == p && ex[i].FaultingThreadId == my_tid) hit0 = 1;
                    if (ex[i].BasicInfo.FaultingVa == (BYTE *)p + 0x1000 && ex[i].FaultingThreadId == my_tid) hit1 = 1;
                }
                CHECK(hit0 && hit1, "GetWsChangesEx recorded both pages with tid=%lu (%d,%d)", (unsigned long)my_tid, hit0, hit1);
                VirtualUnlock(p, 0x2000);
                VirtualFree(p, 0, MEM_RELEASE);
            }
            if (hps) FreeLibrary(hps);
        }
        if (pEnumModW) {
            g_dbg_mod_count = 0;
            CHECK(pEnumModW(pi.hProcess, dbg_enum_cb_w, NULL) && g_dbg_mod_count >= 2,
                  "remote EnumerateLoadedModulesW64 count=%d", g_dbg_mod_count);
        }
        if (pSymInitW && pSymEnumW && pSymRef && pSymClean) {
            CHECK(pSymInitW(pi.hProcess, NULL, TRUE), "remote SymInitializeW(invade=TRUE)");
            g_dbg_mod_count = 0;
            CHECK(pSymEnumW(pi.hProcess, dbg_sym_enum_cb_w, NULL) && g_dbg_mod_count >= 2,
                  "remote SymEnumerateModulesW64 count=%d", g_dbg_mod_count);
            CHECK(pSymRef(pi.hProcess), "remote SymRefreshModuleList");
            CHECK(pSymClean(pi.hProcess), "remote SymCleanup");
        }
        SetEvent(ev);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (ev) CloseHandle(ev);
    if (ev_ready) CloseHandle(ev_ready);
    FreeLibrary(hdbg);
}

/* =========================================================================
 * 4. NTDLL + SEH + Loader + DebugAPI + WoW64 fixes
 * ========================================================================= */
static int g_ldr_wintrust = 0, g_ldr_crypt32 = 0;
typedef struct {
    ULONG Flags;
    const UNICODE_STRING_ *FullDllName;
    const UNICODE_STRING_ *BaseDllName;
    void *DllBase;
    ULONG SizeOfImage;
} LDR_NOTIF_DATA_;

static void CALLBACK ldr_notif_cb(ULONG reason, const LDR_NOTIF_DATA_ *data, void *ctx)
{
    (void)ctx;
    if (reason == 1 && data && data->BaseDllName && data->BaseDllName->Buffer) {
        if (!_wcsicmp(data->BaseDllName->Buffer, L"wintrust.dll")) g_ldr_wintrust = 1;
        if (!_wcsicmp(data->BaseDllName->Buffer, L"crypt32.dll")) g_ldr_crypt32 = 1;
    }
}

static volatile LONG g_veh_exit_hits = 0;
static LONG CALLBACK veh_exit_cb(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0141401u) {
        InterlockedIncrement(&g_veh_exit_hits);
        ExitThread(0);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI veh_raise_thr(void *arg)
{
    (void)arg;
    RaiseException(0xE0141401u, 0, 0, NULL);
    return 1;
}

/* Review #1: concurrent double-remove of a live VEH while handler is blocked must not UAF */
static HANDLE g_veh_entered_ev = NULL, g_veh_release_ev = NULL;
static volatile LONG g_veh_dbl_hits = 0;
static LONG CALLBACK veh_dbl_remove_cb(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0141402u) {
        InterlockedIncrement(&g_veh_dbl_hits);
        SetEvent(g_veh_entered_ev);
        WaitForSingleObject(g_veh_release_ev, 5000);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static DWORD WINAPI veh_dbl_remove_thr(void *vh)
{
    if (WaitForSingleObject(g_veh_entered_ev, 5000) == WAIT_OBJECT_0) {
        RemoveVectoredExceptionHandler(vh);
        RemoveVectoredExceptionHandler(vh);
        SetEvent(g_veh_release_ev);
    }
    return 0;
}

#ifdef __x86_64__
static volatile int g_guard_hits = 0;
static LONG CALLBACK guard_veh_cb(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        g_guard_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#else
static volatile int g_gs0_hits = 0;
static LONG CALLBACK gs0_veh_cb(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_ACCESS_VIOLATION && ep->ContextRecord->Eip) {
        g_gs0_hits++;
        ep->ContextRecord->Eip += 2; /* skip 2-byte faulting mov */
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static void test_ntdll_and_seh(const char *self_exe)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "ntdll handle");
    if (!hnt) return;

    /* 4a. RtlFirstFreeAce with AceCount=1, AceSize=0 */
    typedef BOOLEAN (WINAPI *FirstFreeAce_t)(void *, void **);
    FirstFreeAce_t pFFA = (FirstFreeAce_t)(void *)GetProcAddress(hnt, "RtlFirstFreeAce");
    if (pFFA) {
        BYTE acl[32];
        memset(acl, 0, sizeof(acl));
        acl[0] = 2; /* ACL_REVISION */
        *(WORD *)(acl + 2) = sizeof(acl);
        *(WORD *)(acl + 4) = 1; /* AceCount = 1, AceSize at acl+10 is 0 */
        void *ace = NULL;
        CHECK(pFFA(acl, &ace) && ace == acl + 8, "RtlFirstFreeAce AceSize=0 ace=%p", ace);
    }

    /* 4b. LdrRegisterDllNotification loading wintrust.dll notifies crypt32.dll too */
    typedef NTSTATUS (WINAPI *RegNotif_t)(ULONG, void *, void *, void **);
    typedef NTSTATUS (WINAPI *UnregNotif_t)(void *);
    RegNotif_t pReg = (RegNotif_t)(void *)GetProcAddress(hnt, "LdrRegisterDllNotification");
    UnregNotif_t pUnreg = (UnregNotif_t)(void *)GetProcAddress(hnt, "LdrUnregisterDllNotification");
    if (pReg && pUnreg) {
        void *cookie = NULL;
        CHECK(pReg(0, (void *)ldr_notif_cb, NULL, &cookie) == 0 && cookie, "LdrRegisterDllNotification");
        HMODULE hwt = LoadLibraryA("wintrust.dll");
        CHECK(hwt != NULL, "LoadLibrary(wintrust.dll)");
        CHECK(g_ldr_wintrust && g_ldr_crypt32, "wintrust=%d crypt32=%d notified", g_ldr_wintrust, g_ldr_crypt32);
        if (cookie) pUnreg(cookie);
        if (hwt) FreeLibrary(hwt);
    }

    /* 4c. RtlGetUnloadEventTraceEx returns non-NULL *trace_ptr even before any native unload */
    typedef void (WINAPI *GetUetEx_t)(ULONG **, ULONG **, void **);
    GetUetEx_t pUetEx = (GetUetEx_t)(void *)GetProcAddress(hnt, "RtlGetUnloadEventTraceEx");
    if (pUetEx) {
        ULONG *es = NULL, *ec = NULL;
        void **tr = NULL;
        pUetEx(&es, &ec, (void **)&tr);
        CHECK(es && *es > 0 && ec && *ec == 64 && tr && *tr != NULL,
              "RtlGetUnloadEventTraceEx non-NULL *tr=%p", tr ? *tr : NULL);
    }

    /* 4d. RtlWow64GetSharedInfoProcess: 40-byte WOW64INFO */
    typedef struct {
        ULONG NativeSystemPageSize, CpuFlags, Wow64ExecuteFlags, unknown;
        ULONG64 SectionHandle, CrossProcessWorkList;
        USHORT NativeMachineType, EmulatedMachineType;
        ULONG pad;
    } WOW64INFO_;
    typedef NTSTATUS (WINAPI *GetShared_t)(HANDLE, BOOLEAN *, WOW64INFO_ *);
    GetShared_t pShared = (GetShared_t)(void *)GetProcAddress(hnt, "RtlWow64GetSharedInfoProcess");
    if (pShared) {
        BOOLEAN is_wow = 0xCC;
        WOW64INFO_ wi;
        memset(&wi, 0xCC, sizeof(wi));
        NTSTATUS st = pShared(GetCurrentProcess(), &is_wow, &wi);
        CHECK(st == 0, "RtlWow64GetSharedInfoProcess st=0x%lx", (unsigned long)st);
#ifdef __x86_64__
        CHECK(is_wow == 0, "x64 is_wow=%u", (unsigned)is_wow);
#else
        CHECK(is_wow == 1 && wi.NativeSystemPageSize == 4096 && wi.CpuFlags == 1 &&
              wi.NativeMachineType == 0x8664 && wi.EmulatedMachineType == 0x014C,
              "i386 WOW64INFO is_wow=%u flags=%lu nat=0x%x emu=0x%x",
              (unsigned)is_wow, (unsigned long)wi.CpuFlags, wi.NativeMachineType, wi.EmulatedMachineType);
#endif
    }

    /* 4e. TpSimpleTryPost invalid Version=9999 -> STATUS_INVALID_PARAMETER */
    typedef NTSTATUS (WINAPI *TpPost_t)(void *, void *, void *);
    TpPost_t pTpPost = (TpPost_t)(void *)GetProcAddress(hnt, "TpSimpleTryPost");
    if (pTpPost) {
        DWORD env[20];
        memset(env, 0, sizeof(env));
        env[0] = 9999; /* invalid Version */
        NTSTATUS st = pTpPost((void *)ldr_notif_cb, NULL, env);
        CHECK(st == (NTSTATUS)0xC000000Du, "TpSimpleTryPost invalid Version st=0x%lx", (unsigned long)st);
    }

    /* 4f. VEH refcount parity across ExitThread inside VEH */
    {
        g_veh_exit_hits = 0;
        void *vh = AddVectoredExceptionHandler(1, veh_exit_cb);
        CHECK(vh != NULL, "AddVectoredExceptionHandler");
        for (int i = 0; i < 2; i++) {
            HANDLE th = CreateThread(NULL, 0, veh_raise_thr, NULL, 0, NULL);
            CHECK(th != NULL && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "veh_raise_thr %d", i);
            if (th) CloseHandle(th);
            CHECK(RemoveVectoredExceptionHandler(vh) != 0, "RemoveVEH after ExitThread #%d", i);
        }
        CHECK(g_veh_exit_hits == 2, "VEH stayed active across ExitThread+Remove hits=%ld", (long)g_veh_exit_hits);
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "final RemoveVEH");
        CHECK(RemoveVectoredExceptionHandler(vh) == 0, "extra RemoveVEH returns 0");
    }

    /* 4f2. Review #1: concurrent double-remove while VEH is live must not UAF on return */
    {
        g_veh_dbl_hits = 0;
        g_veh_entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_veh_release_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        void *vh = AddVectoredExceptionHandler(1, veh_dbl_remove_cb);
        HANDLE rm_th = CreateThread(NULL, 0, veh_dbl_remove_thr, vh, 0, NULL);
        RaiseException(0xE0141402u, 0, 0, NULL);
        if (rm_th) { WaitForSingleObject(rm_th, 5000); CloseHandle(rm_th); }
        CHECK(g_veh_dbl_hits == 1, "VEH double-remove during live handler survived cleanly (%ld)", (long)g_veh_dbl_hits);
        CloseHandle(g_veh_entered_ev);
        CloseHandle(g_veh_release_ev);
    }

    /* 4g. ContinueDebugEvent accepts DBG_EXCEPTION_HANDLED (0x00010001) */
    {
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "\"%s\" --dbgchild", self_exe);
        STARTUPINFOA si = { sizeof(si) };
        PROCESS_INFORMATION pi = {0};
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess(DEBUG_PROCESS) gle=%lu", (unsigned long)GetLastError());
        if (ok) {
            DEBUG_EVENT de;
            int got_exit = 0, cont_ok = 1;
            for (int iter = 0; iter < 128; iter++) {
                if (!WaitForDebugEvent(&de, 5000)) break;
                if (!ContinueDebugEvent(de.dwProcessId, de.dwThreadId, 0x00010001u /* DBG_EXCEPTION_HANDLED */))
                    cont_ok = 0;
                if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) { got_exit = 1; break; }
            }
            CHECK(got_exit && cont_ok, "ContinueDebugEvent(DBG_EXCEPTION_HANDLED) exit=%d ok=%d", got_exit, cont_ok);
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

#ifdef __x86_64__
    /* 4h. x64: syswow64\version.dll exists as PE32 */
    {
        HANDLE hf = CreateFileA("C:\\windows\\syswow64\\version.dll", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "syswow64\\version.dll exists");
        if (hf != INVALID_HANDLE_VALUE) {
            BYTE hdr[512];
            DWORD rd = 0;
            CHECK(ReadFile(hf, hdr, sizeof(hdr), &rd, NULL) && rd >= 0x100 && hdr[0] == 'M' && hdr[1] == 'Z', "version.dll MZ");
            DWORD lfa = *(DWORD *)(hdr + 0x3C);
            CHECK(lfa + 24 < rd && *(WORD *)(hdr + lfa + 4) == 0x014C, "version.dll is PE32");
            CloseHandle(hf);
        }
    }

    /* 4i. x64: RtlVirtualUnwind must NOT treat 0xFF 0x20 (jmp [rax], no REX.W) as epilogue tail-jump */
    {
        typedef void *(WINAPI *RtlVU_t)(DWORD, DWORD64, DWORD64, void *, CONTEXT *, void **, DWORD64 *, void *);
        RtlVU_t pVU = (RtlVU_t)(void *)GetProcAddress(hnt, "RtlVirtualUnwind");
        BYTE *code = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (pVU && code) {
            /* Stub: sub rsp, 0x28; ff 20 (jmp [rax]); add rsp, 0x28; ret */
            code[0] = 0x48; code[1] = 0x83; code[2] = 0xEC; code[3] = 0x28;
            code[4] = 0xFF; code[5] = 0x20;
            code[6] = 0x48; code[7] = 0x83; code[8] = 0xC4; code[9] = 0x28;
            code[10] = 0xC3;
            /* UNWIND_INFO at code+0x100: Version=1, PrologSize=4, CountOfCodes=1 (UWOP_ALLOC_SMALL 0x28) */
            BYTE *ui = code + 0x100;
            ui[0] = 1; ui[1] = 4; ui[2] = 1; ui[3] = 0;
            ui[4] = 4; ui[5] = 0x42; /* op=2 (ALLOC_SMALL), info=4 -> (4+1)*8 = 0x28 */
            struct { DWORD Begin, End, Unwind; } rf = { 0, 11, 0x100 };
            ULONG64 fake_stk[16];
            memset(fake_stk, 0, sizeof(fake_stk));
            fake_stk[5] = 0x1122334455667788ull; /* return addr at rsp+0x28 */
            CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.Rip = (DWORD64)(uintptr_t)(code + 4); /* at ff 20 */
            ctx.Rsp = (DWORD64)(uintptr_t)&fake_stk[0];
            void *hd = NULL;
            DWORD64 est = 0;
            pVU(0, (DWORD64)(uintptr_t)code, ctx.Rip, &rf, &ctx, &hd, &est, NULL);
            /* Not in epilog => unwinds sub rsp, 0x28 and pops return address at fake_stk[5] */
            CHECK(ctx.Rip == 0x1122334455667788ull, "RtlVirtualUnwind ff 20 not epilog Rip=0x%llx", (unsigned long long)ctx.Rip);
            VirtualFree(code, 0, MEM_RELEASE);
        }
    }

    /* 4j. x64: Stack PAGE_GUARD above lowered StackLimit grows cleanly when page below is MEM_RESERVE */
    {
        void *vh = AddVectoredExceptionHandler(1, guard_veh_cb);
        BYTE *teb = (BYTE *)NtCurrentTeb();
        BYTE *limit = *(BYTE **)(teb + 0x10);
        BYTE *dealloc = *(BYTE **)(teb + 0x1478);
        if (limit && dealloc && limit >= dealloc + 0x4000) {
            BYTE *target = limit - 0x1000;
            DWORD oldp = 0;
            if (VirtualAlloc(target, 0x1000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD)) {
                /* Lower StackLimit artificially below target while target-0x1000 is still MEM_RESERVE */
                *(BYTE **)(teb + 0x10) = target;
                g_guard_hits = 0;
                volatile BYTE v = *target;
                (void)v;
                CHECK(g_guard_hits == 0, "stack guard grew silently instead of firing VEH (%d)", g_guard_hits);
            }
            (void)oldp;
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
    }

    /* 4j2. Review #4: guard fault at DeallocationStack with MEM_RESERVE immediately below must NOT grow/corrupt StackLimit */
    {
        void *vh = AddVectoredExceptionHandler(1, guard_veh_cb);
        BYTE *teb = (BYTE *)NtCurrentTeb();
        BYTE *orig_limit = *(BYTE **)(teb + 0x10);
        BYTE *dealloc = *(BYTE **)(teb + 0x1478);
        if (orig_limit && dealloc && dealloc > (BYTE *)0x20000) {
            void *below = VirtualAlloc(dealloc - 0x10000, 0x10000, MEM_RESERVE, PAGE_NOACCESS);
            if (below && VirtualAlloc(dealloc, 0x1000, MEM_COMMIT, PAGE_READWRITE | PAGE_GUARD)) {
                *(BYTE **)(teb + 0x10) = dealloc;
                g_guard_hits = 0;
                volatile BYTE v = *dealloc;
                (void)v;
                BYTE *after_limit = *(BYTE **)(teb + 0x10);
                CHECK(g_guard_hits == 1 && after_limit == dealloc,
                      "DeallocationStack guard raised VEH (%d) and kept StackLimit=%p (expected %p)",
                      g_guard_hits, after_limit, dealloc);
                *(BYTE **)(teb + 0x10) = orig_limit;
            }
            if (below) VirtualFree(below, 0, MEM_RELEASE);
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
    }
#else
    /* 4k. i386: RtlFormatMessage %1!#llx! is 32-bit (1 slot) */
    {
        typedef NTSTATUS (WINAPI *RtlFmt_t)(const WCHAR *, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, va_list *, WCHAR *, ULONG, ULONG *);
        RtlFmt_t pFmt = (RtlFmt_t)(void *)GetProcAddress(hnt, "RtlFormatMessage");
        if (pFmt) {
            ULONG_PTR args[2] = { 0x12345678u, 0xAABBCCDDu };
            WCHAR out[64] = {0};
            ULONG ret = 0;
            NTSTATUS st = pFmt(L"%1!#llx! %2!#x!", 0, FALSE, FALSE, TRUE, (va_list *)args, out, sizeof(out), &ret);
            CHECK(st == 0 && !wcscmp(out, L"0x12345678 0xaabbccdd"), "i386 RtlFormatMessage llx got '%ls' st=0x%lx", out, (unsigned long)st);
        }
    }

    /* 4l. i386: TEB64 / PEB64 / WOW64INFO + TlsSlots[8] FS redirection sync */
    {
        BYTE *teb32 = (BYTE *)NtCurrentTeb();
        BYTE *teb64 = (BYTE *)(uintptr_t)*(DWORD *)(teb32 + 0xF70);
        int32_t off32 = *(int32_t *)(teb32 + 0xFDC);
        CHECK(teb64 != NULL && teb64 + 0x2000 == teb32 && off32 == -0x2000,
              "TEB64=%p TEB32=%p off32=%d", teb64, teb32, (int)off32);
        if (teb64) {
            CHECK(*(int32_t *)(teb64 + 0x180C) == 0x2000, "TEB64.WowTebOffset");
            typedef NTSTATUS (WINAPI *FsRedirEx_t)(ULONG, ULONG *);
            FsRedirEx_t pRedir = (FsRedirEx_t)(void *)GetProcAddress(hnt, "RtlWow64EnableFsRedirectionEx");
            if (pRedir) {
                ULONG oldv = 0, cur = 0;
                uint64_t *tls8 = (uint64_t *)(teb64 + 0x1480 + 8 * 8);
                CHECK(pRedir(0x12345678u, &oldv) == 0 && *tls8 == 0x12345678ull,
                      "TEB64.TlsSlots[8] synced: 0x%llx", (unsigned long long)*tls8);
                pRedir(oldv, &cur);
                CHECK(*tls8 == (uint64_t)oldv, "TEB64.TlsSlots[8] restored");
                /* Review #2: guest write to TEB32+0xF70 must NOT crash Wow64Disable/RevertWow64FsRedirection */
                DWORD saved_gdi = *(DWORD *)(teb32 + 0xF70);
                *(DWORD *)(teb32 + 0xF70) = 0xDEADBEEFu;
                void *oldp = NULL;
                CHECK(Wow64DisableWow64FsRedirection(&oldp) && *tls8 == 1ull,
                      "Wow64DisableWow64FsRedirection immune to guest TEB32.GdiBatchCount");
                CHECK(Wow64RevertWow64FsRedirection(oldp) && *tls8 == (uint64_t)(uintptr_t)oldp,
                      "Wow64RevertWow64FsRedirection immune to guest TEB32.GdiBatchCount");
                *(DWORD *)(teb32 + 0xF70) = saved_gdi;
            }
        }
    }

    /* 4m. i386: NtWow64WriteVirtualMemory64 + NtWow64ReadVirtualMemory64 */
    {
        typedef NTSTATUS (WINAPI *R64_t)(HANDLE, ULONG64, void *, ULONG64, ULONG64 *);
        typedef NTSTATUS (WINAPI *W64_t)(HANDLE, ULONG64, const void *, ULONG64, ULONG64 *);
        R64_t pR64 = (R64_t)(void *)GetProcAddress(hnt, "NtWow64ReadVirtualMemory64");
        W64_t pW64 = (W64_t)(void *)GetProcAddress(hnt, "NtWow64WriteVirtualMemory64");
        CHECK(pR64 != NULL && pW64 != NULL, "NtWow64Read/WriteVirtualMemory64 exported");
        if (pR64 && pW64) {
            char buf[16] = "hello wow64";
            char out[16] = {0};
            ULONG64 n = 0;
            CHECK(pW64(GetCurrentProcess(), (ULONG64)(uintptr_t)buf, " bye ", 5, &n) == 0 && n == 5,
                  "NtWow64WriteVirtualMemory64");
            CHECK(pR64(GetCurrentProcess(), (ULONG64)(uintptr_t)buf, out, 12, &n) == 0 && n == 12 &&
                  !strcmp(out, " bye  wow64"), "NtWow64ReadVirtualMemory64 got '%s'", out);
        }
    }

    /* 4n. i386: %gs=0 fault recovery into VEH */
    {
        void *vh = AddVectoredExceptionHandler(1, gs0_veh_cb);
        BYTE *code = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (vh && code) {
            /* push gs; xor eax,eax; mov gs,ax; mov eax,[eax] (2 bytes: 8b 00); pop gs; ret */
            static const BYTE stub[] = { 0x0F, 0xA8, 0x31, 0xC0, 0x8E, 0xE8, 0x8B, 0x00, 0x0F, 0xA9, 0xC3 };
            memcpy(code, stub, sizeof(stub));
            g_gs0_hits = 0;
            ((void (*)(void))code)();
            CHECK(g_gs0_hits == 1, "i386 %%gs=0 fault recovered hits=%d", g_gs0_hits);
            VirtualFree(code, 0, MEM_RELEASE);
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
    }
#endif
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--child")) {
        HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[2]);
        HANDLE ev_done = OpenEventA(SYNCHRONIZE, FALSE, argv[3]);
        if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }
        if (ev_done) { WaitForSingleObject(ev_done, 15000); CloseHandle(ev_done); }
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "--dbgchild")) {
        return 0;
    }

    char self[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, self, MAX_PATH);

    test_sxs();
    test_psapi_sysinfo();
    test_dbghelp_remote(self);
    test_ntdll_and_seh(self);

    if (g_fails) {
        printf("WAVE_1414_CONF_NT_PSAPI FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1414_CONF_NT_PSAPI OK\n");
    return 0;
}
