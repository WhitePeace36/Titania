/*
 * Focused dual-arch regression test for Bug Hunt 85 H85-PRF-02 + H85-PRF-04:
 *   - process.cpp (pure-SysV locks: log, thread list, OpenThread, CreateThread)
 *   - ntdll_vm.cpp & process_thread.cpp (VM mapping, affinity, thread list)
 *   - dmusic.cpp (DirectMusic8, DownloadInstrument 0-spill fast path, concurrent EnumPort)
 *   - oleaut32_ext.cpp (VarFormatNumber/Percent/Currency 0-spill + CreateTypeLib2 SysvScopedLock)
 *   - dplay.cpp (DirectPlayCreate/dp1_Release 0-spill + DirectPlay8Address concurrent ops)
 *   - dbghelp.cpp (SymInitialize/SymSetOptions 0-spill + SymSetSearchPathW/GetSearchPathW)
 *   - wmi.cpp (IWbemLocator/IWbemClassObject ObjLock SysvScopedLock + Lock(1) 0-spill fast path)
 *   - ole32_ext.cpp (CreateDataAdviseHolder + OleCreateDefaultHandler/EnumDAdvise 0-spill)
 *   - mfplat.cpp & mf_ext.cpp (MFStartup/MFCreateAttributes/MFCreateMemoryBuffer concurrent)
 *   - propsys.cpp (PSCreateMemoryPropertyStore + PSGetPropertyKeyFromName/GetNameFromPropertyKey)
 *   - kernel32_p3_ext.cpp (QueryDosDeviceW)
 * Verifies behavioral parity & concurrency on x64 & i386 and XMM6-15 preservation on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <mfapi.h>
#include <mfidl.h>
#include <propsys.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* Dynamic ole32/oleaut32 entry points so no extra link libs are required */
typedef HRESULT (WINAPI *pfn_CoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
typedef void    (WINAPI *pfn_CoTaskMemFree)(LPVOID);
typedef HRESULT (WINAPI *pfn_CreateDataAdviseHolder)(IDataAdviseHolder **);
typedef HRESULT (WINAPI *pfn_OleCreateDefaultHandler)(REFCLSID, LPUNKNOWN, REFIID, LPVOID *);
typedef BSTR    (WINAPI *pfn_SysAllocString)(const OLECHAR *);
typedef void    (WINAPI *pfn_SysFreeString)(BSTR);
typedef HRESULT (WINAPI *pfn_VarFormatNumber)(LPVARIANT, int, int, int, int, ULONG, BSTR *);
typedef HRESULT (WINAPI *pfn_VarFormatPercent)(LPVARIANT, int, int, int, int, ULONG, BSTR *);
typedef HRESULT (WINAPI *pfn_VarFormatCurrency)(LPVARIANT, int, int, int, int, ULONG, BSTR *);
typedef HRESULT (WINAPI *pfn_VarFormatDateTime)(LPVARIANT, int, ULONG, BSTR *);
typedef HRESULT (WINAPI *pfn_CreateTypeLib2)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);

static pfn_CoInitializeEx          g_CoInitializeEx;
static pfn_CoUninitialize          g_CoUninitialize;
static pfn_CoCreateInstance        g_CoCreateInstance;
static pfn_CoTaskMemFree           g_CoTaskMemFree;
static pfn_CreateDataAdviseHolder  g_CreateDataAdviseHolder;
static pfn_OleCreateDefaultHandler g_OleCreateDefaultHandler;
static pfn_SysAllocString          g_SysAllocString;
static pfn_SysFreeString           g_SysFreeString;
static pfn_VarFormatNumber         g_VarFormatNumber;
static pfn_VarFormatPercent        g_VarFormatPercent;
static pfn_VarFormatCurrency       g_VarFormatCurrency;
static pfn_VarFormatDateTime       g_VarFormatDateTime;
static pfn_CreateTypeLib2          g_CreateTypeLib2;

/* ------------------------------------------------------------------ 1. process / ntdll_vm / process_thread */
static DWORD WINAPI proc_vm_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    DWORD my_tid = GetCurrentThreadId();
    for (int i = 0; i < 16; i++) {
        XMM_GUARD_BEGIN();
        HANDLE ht = OpenThread(THREAD_QUERY_INFORMATION | SYNCHRONIZE, FALSE, my_tid);
        DWORD ec = 0;
        BOOL got_ec = ht ? GetExitCodeThread(ht, &ec) : FALSE;
        if (ht) CloseHandle(ht);

        HANDLE fm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        void *view = fm ? MapViewOfFile(fm, FILE_MAP_ALL_ACCESS, 0, 0, 4096) : NULL;
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T q = view ? VirtualQuery(view, &mbi, sizeof(mbi)) : 0;
        if (view) {
            ((volatile DWORD *)view)[0] = (DWORD)(id * 100 + i);
            UnmapViewOfFile(view);
        }
        if (fm) CloseHandle(fm);
        XMM_GUARD_END("process+ntdll_vm");

        CHECK(ht != NULL && got_ec && ec == STILL_ACTIVE, "OpenThread/GetExitCodeThread worker=%d i=%d", id, i);
        CHECK(fm != NULL && view != NULL && q == sizeof(mbi), "MapViewOfFile/VirtualQuery worker=%d i=%d", id, i);
    }
    return 0x100u + (DWORD)id;
}

static void test_process_vm(void)
{
    HANDLE th[4] = {0};
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, proc_vm_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (!th[i]) continue;
        WaitForSingleObject(th[i], 10000);
        DWORD ec = 0;
        CHECK(GetExitCodeThread(th[i], &ec) && ec == 0x100u + (DWORD)i, "worker %d ec=%lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
    XMM_GUARD_BEGIN();
    DWORD_PTR pm = 0, sm = 0;
    BOOL ok_aff = GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm);
    DWORD_PTR prev = (ok_aff && pm) ? SetThreadAffinityMask(GetCurrentThread(), pm) : 0;
    OutputDebugStringA("test_h85_p3_perf5_1440: log smoke\n");
    WCHAR dev[256] = {0};
    DWORD dlen = QueryDosDeviceW(L"C:", dev, 256);
    XMM_GUARD_END("affinity+log+QueryDosDeviceW");
    CHECK(ok_aff && prev != 0, "SetThreadAffinityMask ok=%d prev=%#lx", ok_aff, (unsigned long)prev);
    CHECK(dlen > 0 || GetLastError() == ERROR_FILE_NOT_FOUND, "QueryDosDeviceW dlen=%lu", (unsigned long)dlen);
}

/* ------------------------------------------------------------------ 2. dmusic */
static const GUID kCLSID_DirectMusic = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95,0xb2,0x00,0x20,0xaf,0xdc,0x74,0x21 } };
static const GUID kIID_IDirectMusic8 = { 0x2d3629f7, 0x813d, 0x4939, { 0x85,0x08,0xf0,0x5c,0x6b,0x75,0xfd,0x97 } };

typedef struct {
    DWORD dwSize, dwFlags;
    GUID  guidPort;
    DWORD dwClass, dwType, dwMemorySize, dwMaxChannelGroups, dwMaxVoices, dwMaxAudioChannels, dwEffectFlags;
    WCHAR wszDescription[128];
} DMUS_PORTCAPS_T;

typedef struct {
    DWORD dwSize, dwValidParams, dwVoices, dwChannelGroups, dwAudioChannels, dwSampleRate, dwEffectFlags;
    BOOL  fShare;
    DWORD dwFeatures;
} DMUS_PORTPARAMS8_T;

typedef struct DM8Vtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *EnumPort)(void *, DWORD, DMUS_PORTCAPS_T *);
    HRESULT (WINAPI *CreateMusicBuffer)(void *, void *, void **, void *);
    HRESULT (WINAPI *CreatePort)(void *, const GUID *, DMUS_PORTPARAMS8_T *, void **, void *);
    HRESULT (WINAPI *EnumMasterClock)(void *, DWORD, void *);
    HRESULT (WINAPI *GetMasterClock)(void *, GUID *, void **);
    HRESULT (WINAPI *SetMasterClock)(void *, const GUID *);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *GetDefaultPort)(void *, GUID *);
    HRESULT (WINAPI *SetDirectSound)(void *, void *, HWND);
} DM8Vtbl;
typedef struct { const DM8Vtbl *lpVtbl; } DM8Obj;

typedef struct DMPortVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *PlayBuffer)(void *, void *);
    HRESULT (WINAPI *SetReadNotificationHandle)(void *, HANDLE);
    HRESULT (WINAPI *Read)(void *, void *);
    HRESULT (WINAPI *DownloadInstrument)(void *, void *, void **, void *, DWORD);
} DMPortVtbl;
typedef struct { const DMPortVtbl *lpVtbl; } DMPortObj;

static DWORD WINAPI dmusic_worker(LPVOID arg)
{
    (void)arg;
    g_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 8; i++) {
        DM8Obj *dm = NULL;
        XMM_GUARD_BEGIN();
        HRESULT hr = g_CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, (void **)&dm);
        GUID def_port = {0};
        HRESULT hr_def = (hr == S_OK && dm) ? dm->lpVtbl->GetDefaultPort(dm, &def_port) : E_FAIL;
        DMUS_PORTCAPS_T caps;
        memset(&caps, 0, sizeof(caps));
        caps.dwSize = sizeof(caps);
        HRESULT hr_enum = (hr == S_OK && dm) ? dm->lpVtbl->EnumPort(dm, 0, &caps) : E_FAIL;
        DMPortObj *port = NULL;
        DMUS_PORTPARAMS8_T pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwSize = sizeof(pp);
        if (hr == S_OK && dm) dm->lpVtbl->SetDirectSound(dm, NULL, NULL);
        HRESULT hr_cp = (hr_def == S_OK && dm) ? dm->lpVtbl->CreatePort(dm, &def_port, &pp, (void **)&port, NULL) : E_FAIL;
        HRESULT hr_dl = (hr_cp == S_OK && port) ? port->lpVtbl->DownloadInstrument(port, NULL, NULL, NULL, 0) : S_OK;
        if (port) port->lpVtbl->Release(port);
        if (dm) dm->lpVtbl->Release(dm);
        XMM_GUARD_END("dmusic");
        CHECK(hr == S_OK && hr_def == S_OK && hr_enum == S_OK, "dmusic hr=%#lx def=%#lx enum=%#lx", (unsigned long)hr, (unsigned long)hr_def, (unsigned long)hr_enum);
        CHECK(hr_cp == S_OK && hr_dl == E_POINTER, "dmusic CreatePort=%#lx DownloadInstrument(NULL)=%#lx", (unsigned long)hr_cp, (unsigned long)hr_dl);
    }
    g_CoUninitialize();
    return 0;
}

/* ------------------------------------------------------------------ 3. oleaut32_ext */
static DWORD WINAPI oleaut_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 16; i++) {
        VARIANT v;
        memset(&v, 0, sizeof(v));
        v.vt = VT_R8;
        v.dblVal = 1234.5 + (double)(id + i);
        BSTR b_num = NULL, b_pct = NULL, b_cur = NULL;
        XMM_GUARD_BEGIN();
        HRESULT h1 = g_VarFormatNumber(&v, 2, -1, 0, -1, 0, &b_num);
        HRESULT h2 = g_VarFormatPercent(&v, 1, -1, 0, -1, 0, &b_pct);
        HRESULT h3 = g_VarFormatCurrency(&v, 2, -1, 0, -1, 0, &b_cur);
        XMM_GUARD_END("oleaut32_ext VarFormat*");
        CHECK(h1 == S_OK && b_num && b_num[0], "VarFormatNumber h=%#lx", (unsigned long)h1);
        CHECK(h2 == S_OK && b_pct && b_pct[0], "VarFormatPercent h=%#lx", (unsigned long)h2);
        CHECK(h3 == S_OK && b_cur && b_cur[0], "VarFormatCurrency h=%#lx", (unsigned long)h3);
        if (b_num) g_SysFreeString(b_num);
        if (b_pct) g_SysFreeString(b_pct);
        if (b_cur) g_SysFreeString(b_cur);
    }
    return 0;
}

static void test_oleaut_typelib(void)
{
    if (!g_CreateTypeLib2) return;
    ICreateTypeLib2 *ctl = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hr = g_CreateTypeLib2(SYS_WIN32, L"test_h85_p3_perf5_mem.tlb", &ctl);
    HRESULT hr_name = (hr == S_OK && ctl) ? ICreateTypeLib2_SetName(ctl, L"Perf5Lib") : E_FAIL;
    HRESULT hr_doc  = (hr == S_OK && ctl) ? ICreateTypeLib2_SetDocString(ctl, L"Perf5Doc") : E_FAIL;
    if (ctl) ICreateTypeLib2_Release(ctl);
    XMM_GUARD_END("oleaut32_ext CreateTypeLib2");
    CHECK(hr == S_OK && hr_name == S_OK && hr_doc == S_OK, "CreateTypeLib2 hr=%#lx name=%#lx doc=%#lx",
          (unsigned long)hr, (unsigned long)hr_name, (unsigned long)hr_doc);
}

/* ------------------------------------------------------------------ 4. dplay */
static const GUID kCLSID_DP8Addr = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kIID_DP8Addr   = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID kCLSID_DP8TCPIP = { 0xebfe7ba0, 0x628d, 0x11d2, { 0xae,0x0f,0x00,0x60,0x97,0xb0,0x14,0x11 } };

typedef struct DP8AddrVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BuildFromURLW)(void *, const WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(void *, const char *);
    HRESULT (WINAPI *Duplicate)(void *, void **);
    HRESULT (WINAPI *SetEqual)(void *, void *);
    HRESULT (WINAPI *IsEqual)(void *, void *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *GetURLW)(void *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetURLA)(void *, char *, DWORD *);
    HRESULT (WINAPI *GetSP)(void *, GUID *);
    HRESULT (WINAPI *GetUserData)(void *, void *, DWORD *);
    HRESULT (WINAPI *SetSP)(void *, const GUID *);
    HRESULT (WINAPI *SetUserData)(void *, const void *, DWORD);
    HRESULT (WINAPI *GetNumComponents)(void *, DWORD *);
} DP8AddrVtbl;
typedef struct { const DP8AddrVtbl *lpVtbl; } DP8AddrObj;

typedef HRESULT (WINAPI *pfn_DirectPlayCreate)(const GUID *, void **, void *);

static DWORD WINAPI dplay_worker(LPVOID arg)
{
    (void)arg;
    g_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE hdp = LoadLibraryA("dplayx.dll");
    pfn_DirectPlayCreate pDPC = hdp ? (pfn_DirectPlayCreate)GetProcAddress(hdp, "DirectPlayCreate") : NULL;
    for (int i = 0; i < 8; i++) {
        DP8AddrObj *addr = NULL, *dup = NULL;
        XMM_GUARD_BEGIN();
        HRESULT hr = g_CoCreateInstance(&kCLSID_DP8Addr, NULL, CLSCTX_INPROC_SERVER, &kIID_DP8Addr, (void **)&addr);
        HRESULT hr_sp = (hr == S_OK && addr) ? addr->lpVtbl->SetSP(addr, &kCLSID_DP8TCPIP) : E_FAIL;
        DWORD ncomp = 0;
        HRESULT hr_nc = (hr == S_OK && addr) ? addr->lpVtbl->GetNumComponents(addr, &ncomp) : E_FAIL;
        HRESULT hr_dp = (hr == S_OK && addr) ? addr->lpVtbl->Duplicate(addr, (void **)&dup) : E_FAIL;
        if (dup) dup->lpVtbl->Release(dup);
        if (addr) addr->lpVtbl->Release(addr);
        if (pDPC) {
            IUnknown *dp1 = NULL;
            HRESULT hdp1 = pDPC(NULL, (void **)&dp1, NULL);
            if (SUCCEEDED(hdp1) && dp1) IUnknown_Release(dp1);
        }
        XMM_GUARD_END("dplay");
        CHECK(hr == S_OK && hr_sp == S_OK && hr_nc == S_OK && ncomp >= 1 && hr_dp == S_OK,
              "dplay addr hr=%#lx sp=%#lx nc=%#lx n=%lu dup=%#lx", (unsigned long)hr, (unsigned long)hr_sp, (unsigned long)hr_nc, (unsigned long)ncomp, (unsigned long)hr_dp);
    }
    if (hdp) FreeLibrary(hdp);
    g_CoUninitialize();
    return 0;
}

/* ------------------------------------------------------------------ 5. dbghelp */
typedef BOOL  (WINAPI *pfn_SymInitialize)(HANDLE, PCSTR, BOOL);
typedef BOOL  (WINAPI *pfn_SymCleanup)(HANDLE);
typedef DWORD (WINAPI *pfn_SymSetOptions)(DWORD);
typedef DWORD (WINAPI *pfn_SymGetOptions)(void);
typedef BOOL  (WINAPI *pfn_SymSetSearchPathW)(HANDLE, PCWSTR);
typedef BOOL  (WINAPI *pfn_SymGetSearchPathW)(HANDLE, PWSTR, DWORD);

static void test_dbghelp(void)
{
    HMODULE h = LoadLibraryA("dbghelp.dll");
    CHECK(h != NULL, "LoadLibrary(dbghelp.dll)");
    if (!h) return;
    pfn_SymInitialize     pInit = (pfn_SymInitialize)GetProcAddress(h, "SymInitialize");
    pfn_SymCleanup        pClean = (pfn_SymCleanup)GetProcAddress(h, "SymCleanup");
    pfn_SymSetOptions     pSetOpt = (pfn_SymSetOptions)GetProcAddress(h, "SymSetOptions");
    pfn_SymGetOptions     pGetOpt = (pfn_SymGetOptions)GetProcAddress(h, "SymGetOptions");
    pfn_SymSetSearchPathW pSetSP = (pfn_SymSetSearchPathW)GetProcAddress(h, "SymSetSearchPathW");
    pfn_SymGetSearchPathW pGetSP = (pfn_SymGetSearchPathW)GetProcAddress(h, "SymGetSearchPathW");
    CHECK(pInit && pClean && pSetOpt && pGetOpt && pSetSP && pGetSP, "dbghelp exports");
    if (pInit && pClean && pSetOpt && pGetOpt && pSetSP && pGetSP) {
        HANDLE hp = (HANDLE)(uintptr_t)0x1440u;
        WCHAR buf[256] = {0};
        XMM_GUARD_BEGIN();
        BOOL ok_init = pInit(hp, NULL, FALSE);
        DWORD old_opt = pSetOpt(0x00000010u /* SYMOPT_LOAD_LINES */);
        DWORD cur_opt = pGetOpt();
        BOOL ok_set = pSetSP(hp, L"C:\\Symbols;C:\\Alt");
        BOOL ok_get = pGetSP(hp, buf, 256);
        pSetOpt(old_opt);
        BOOL ok_cln = pClean(hp);
        XMM_GUARD_END("dbghelp");
        CHECK(ok_init && ok_set && ok_get && ok_cln && cur_opt == 0x10u,
              "dbghelp init=%d set=%d get=%d cln=%d opt=%#lx", ok_init, ok_set, ok_get, ok_cln, (unsigned long)cur_opt);
        CHECK(wcsstr(buf, L"Symbols") != NULL, "dbghelp search path");
    }
    FreeLibrary(h);
}

/* ------------------------------------------------------------------ 6. wmi */
static DWORD WINAPI wmi_worker(LPVOID arg)
{
    (void)arg;
    g_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    IWbemClassObject *cls = NULL;
    BSTR ns = g_SysAllocString(L"ROOT\\CIMV2");
    BSTR nm = g_SysAllocString(L"Win32_OperatingSystem");
    XMM_GUARD_BEGIN();
    HRESULT hr = g_CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    HRESULT hr_conn = (hr == S_OK && loc) ? IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc) : E_FAIL;
    HRESULT hr_obj = (hr_conn == S_OK && svc) ? IWbemServices_GetObject(svc, nm, 0, NULL, &cls, NULL) : E_FAIL;
    HRESULT hr_get = E_FAIL;
    VARIANT v;
    memset(&v, 0, sizeof(v));
    if (hr_obj == S_OK && cls) {
        /* Exercises ClassObject::ObjLock (SysvScopedLock) across Read/Get */
        hr_get = IWbemClassObject_Get(cls, L"__CLASS", 0, &v, NULL, NULL);
        if (v.vt == VT_BSTR && v.bstrVal) g_SysFreeString(v.bstrVal);
        /* Exercises IWbemObjectAccess::Lock(1) 0-spill invalid-flag fast path + Lock(0)/Unlock(0) */
        IWbemObjectAccess *acc = NULL;
        if (SUCCEEDED(IWbemClassObject_QueryInterface(cls, &IID_IWbemObjectAccess, (void **)&acc)) && acc) {
            HRESULT hr_bad = IWbemObjectAccess_Lock(acc, 1);
            HRESULT hr_lk  = IWbemObjectAccess_Lock(acc, 0);
            HRESULT hr_ul  = IWbemObjectAccess_Unlock(acc, 0);
            CHECK(hr_bad == WBEM_E_INVALID_PARAMETER && hr_lk == S_OK && hr_ul == S_OK,
                  "WMI Lock(1)=%#lx Lock(0)=%#lx Unlock(0)=%#lx", (unsigned long)hr_bad, (unsigned long)hr_lk, (unsigned long)hr_ul);
            IWbemObjectAccess_Release(acc);
        }
    }
    if (cls) IWbemClassObject_Release(cls);
    if (svc) IWbemServices_Release(svc);
    if (loc) IWbemLocator_Release(loc);
    XMM_GUARD_END("wmi");
    CHECK(hr == S_OK && hr_conn == S_OK && hr_obj == S_OK && hr_get == S_OK,
          "wmi hr=%#lx conn=%#lx obj=%#lx get=%#lx", (unsigned long)hr, (unsigned long)hr_conn, (unsigned long)hr_obj, (unsigned long)hr_get);
    if (ns) g_SysFreeString(ns);
    if (nm) g_SysFreeString(nm);
    g_CoUninitialize();
    return 0;
}

/* ------------------------------------------------------------------ 7. ole32_ext */
static void test_ole32_ext(void)
{
    IDataAdviseHolder *dah = NULL;
    IUnknown *defh = NULL;
    XMM_GUARD_BEGIN();
    HRESULT hr_dah = g_CreateDataAdviseHolder(&dah);
    IEnumSTATDATA *en = NULL;
    HRESULT hr_en = (hr_dah == S_OK && dah) ? IDataAdviseHolder_EnumAdvise(dah, &en) : E_FAIL;
    if (en) IEnumSTATDATA_Release(en);
    if (dah) IDataAdviseHolder_Release(dah);

    static const GUID kDummyClsid = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 } };
    HRESULT hr_def = g_OleCreateDefaultHandler(&kDummyClsid, NULL, &IID_IDataObject, (void **)&defh);
    HRESULT hr_ed = E_FAIL;
    if (hr_def == S_OK && defh) {
        IEnumSTATDATA *den = NULL;
        hr_ed = IDataObject_EnumDAdvise((IDataObject *)defh, &den);
        if (den) IEnumSTATDATA_Release(den);
        IUnknown_Release(defh);
    }
    XMM_GUARD_END("ole32_ext");
    CHECK(hr_dah == S_OK && hr_en == S_OK, "CreateDataAdviseHolder=%#lx EnumAdvise=%#lx", (unsigned long)hr_dah, (unsigned long)hr_en);
    CHECK(hr_def == S_OK && (hr_ed == S_OK || hr_ed == OLE_E_ADVISENOTSUPPORTED), "OleCreateDefaultHandler=%#lx EnumDAdvise=%#lx",
          (unsigned long)hr_def, (unsigned long)hr_ed);
}

/* ------------------------------------------------------------------ 8. mfplat */
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *pfn_MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);

static pfn_MFCreateAttributes   g_MFCreateAttributes;
static pfn_MFCreateMemoryBuffer g_MFCreateMemoryBuffer;

static DWORD WINAPI mfplat_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    static const GUID kAttrKey = { 0xaabbccdd, 0x1122, 0x3344, { 0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc } };
    for (int i = 0; i < 16; i++) {
        IMFAttributes *attr = NULL;
        IMFMediaBuffer *buf = NULL;
        UINT32 val = 0, cnt = 0;
        BYTE *ptr = NULL;
        DWORD maxl = 0, curl = 0;
        XMM_GUARD_BEGIN();
        HRESULT h1 = g_MFCreateAttributes(&attr, 4);
        HRESULT h2 = (h1 == S_OK && attr) ? IMFAttributes_SetUINT32(attr, &kAttrKey, (UINT32)(id * 100 + i)) : E_FAIL;
        HRESULT h3 = (h2 == S_OK && attr) ? IMFAttributes_GetUINT32(attr, &kAttrKey, &val) : E_FAIL;
        HRESULT h4 = (h3 == S_OK && attr) ? IMFAttributes_GetCount(attr, &cnt) : E_FAIL;
        HRESULT hb = g_MFCreateMemoryBuffer(256, &buf);
        HRESULT hl = (hb == S_OK && buf) ? IMFMediaBuffer_Lock(buf, &ptr, &maxl, &curl) : E_FAIL;
        if (hl == S_OK && ptr) {
            ptr[0] = (BYTE)i;
            IMFMediaBuffer_SetCurrentLength(buf, 64);
            IMFMediaBuffer_Unlock(buf);
        }
        if (buf) IMFMediaBuffer_Release(buf);
        if (attr) IMFAttributes_Release(attr);
        XMM_GUARD_END("mfplat");
        CHECK(h1 == S_OK && h2 == S_OK && h3 == S_OK && h4 == S_OK && val == (UINT32)(id * 100 + i) && cnt == 1,
              "mfplat attr h=%#lx/%#lx/%#lx/%#lx val=%u cnt=%u", (unsigned long)h1, (unsigned long)h2, (unsigned long)h3, (unsigned long)h4, val, cnt);
        CHECK(hb == S_OK && hl == S_OK && maxl == 256, "mfplat buf hb=%#lx hl=%#lx maxl=%lu", (unsigned long)hb, (unsigned long)hl, (unsigned long)maxl);
    }
    return 0;
}

/* ------------------------------------------------------------------ 9. propsys */
typedef HRESULT (WINAPI *pfn_PSCreateMemoryPropertyStore)(REFIID, void **);
typedef HRESULT (WINAPI *pfn_PSGetPropertyKeyFromName)(PCWSTR, PROPERTYKEY *);
typedef HRESULT (WINAPI *pfn_PSGetNameFromPropertyKey)(REFPROPERTYKEY, PWSTR *);

static pfn_PSCreateMemoryPropertyStore g_PSCreateMemoryPropertyStore;
static pfn_PSGetPropertyKeyFromName    g_PSGetPropertyKeyFromName;
static pfn_PSGetNameFromPropertyKey    g_PSGetNameFromPropertyKey;

static DWORD WINAPI propsys_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 16; i++) {
        IPropertyStore *ps = NULL;
        PROPERTYKEY pk;
        memset(&pk, 0, sizeof(pk));
        PWSTR name = NULL;
        DWORD cnt = 0;
        XMM_GUARD_BEGIN();
        HRESULT hk = g_PSGetPropertyKeyFromName(L"System.Title", &pk);
        HRESULT hn = (hk == S_OK) ? g_PSGetNameFromPropertyKey(&pk, &name) : E_FAIL;
        HRESULT hs = g_PSCreateMemoryPropertyStore(&IID_IPropertyStore, (void **)&ps);
        PROPVARIANT pv_in, pv_out;
        memset(&pv_in, 0, sizeof(pv_in));
        memset(&pv_out, 0, sizeof(pv_out));
        pv_in.vt = VT_UI4;
        pv_in.ulVal = (ULONG)(id * 100 + i);
        HRESULT hset = (hs == S_OK && ps) ? IPropertyStore_SetValue(ps, &pk, &pv_in) : E_FAIL;
        HRESULT hget = (hset == S_OK && ps) ? IPropertyStore_GetValue(ps, &pk, &pv_out) : E_FAIL;
        HRESULT hcnt = (hget == S_OK && ps) ? IPropertyStore_GetCount(ps, &cnt) : E_FAIL;
        if (ps) IPropertyStore_Release(ps);
        if (name) g_CoTaskMemFree(name);
        XMM_GUARD_END("propsys");
        CHECK(hk == S_OK && hn == S_OK && hs == S_OK && hset == S_OK && hget == S_OK && hcnt == S_OK &&
              pv_out.vt == VT_UI4 && pv_out.ulVal == (ULONG)(id * 100 + i) && cnt == 1,
              "propsys hk=%#lx hn=%#lx hs=%#lx set=%#lx get=%#lx cnt=%lu",
              (unsigned long)hk, (unsigned long)hn, (unsigned long)hs, (unsigned long)hset, (unsigned long)hget, (unsigned long)cnt);
    }
    return 0;
}

static void run_4threads(LPTHREAD_START_ROUTINE fn, const char *name)
{
    HANDLE th[4] = {0};
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, fn, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %s[%d]", name, i);
    }
    for (int i = 0; i < 4; i++) {
        if (!th[i]) continue;
        DWORD w = WaitForSingleObject(th[i], 15000);
        CHECK(w == WAIT_OBJECT_0, "Wait %s[%d] w=%lu", name, i, (unsigned long)w);
        CloseHandle(th[i]);
    }
}

int main(void)
{
    HMODULE hole32 = LoadLibraryA("ole32.dll");
    HMODULE holeaut = LoadLibraryA("oleaut32.dll");
    CHECK(hole32 && holeaut, "LoadLibrary ole32/oleaut32");
    if (!hole32 || !holeaut) return 1;

    g_CoInitializeEx          = (pfn_CoInitializeEx)GetProcAddress(hole32, "CoInitializeEx");
    g_CoUninitialize          = (pfn_CoUninitialize)GetProcAddress(hole32, "CoUninitialize");
    g_CoCreateInstance        = (pfn_CoCreateInstance)GetProcAddress(hole32, "CoCreateInstance");
    g_CoTaskMemFree           = (pfn_CoTaskMemFree)GetProcAddress(hole32, "CoTaskMemFree");
    g_CreateDataAdviseHolder  = (pfn_CreateDataAdviseHolder)GetProcAddress(hole32, "CreateDataAdviseHolder");
    g_OleCreateDefaultHandler = (pfn_OleCreateDefaultHandler)GetProcAddress(hole32, "OleCreateDefaultHandler");
    g_SysAllocString          = (pfn_SysAllocString)GetProcAddress(holeaut, "SysAllocString");
    g_SysFreeString           = (pfn_SysFreeString)GetProcAddress(holeaut, "SysFreeString");
    g_VarFormatNumber         = (pfn_VarFormatNumber)GetProcAddress(holeaut, "VarFormatNumber");
    g_VarFormatPercent        = (pfn_VarFormatPercent)GetProcAddress(holeaut, "VarFormatPercent");
    g_VarFormatCurrency       = (pfn_VarFormatCurrency)GetProcAddress(holeaut, "VarFormatCurrency");
    g_VarFormatDateTime       = (pfn_VarFormatDateTime)GetProcAddress(holeaut, "VarFormatDateTime");
    g_CreateTypeLib2          = (pfn_CreateTypeLib2)GetProcAddress(holeaut, "CreateTypeLib2");

    HRESULT hr = g_CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_process_vm();
    run_4threads(dmusic_worker, "dmusic");
    run_4threads(oleaut_worker, "oleaut32_ext");
    test_oleaut_typelib();
    run_4threads(dplay_worker, "dplay");
    test_dbghelp();
    run_4threads(wmi_worker, "wmi");
    test_ole32_ext();

    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat.dll)");
    if (hmf) {
        pfn_MFStartup  pStart = (pfn_MFStartup)GetProcAddress(hmf, "MFStartup");
        pfn_MFShutdown pShut  = (pfn_MFShutdown)GetProcAddress(hmf, "MFShutdown");
        g_MFCreateAttributes   = (pfn_MFCreateAttributes)GetProcAddress(hmf, "MFCreateAttributes");
        g_MFCreateMemoryBuffer = (pfn_MFCreateMemoryBuffer)GetProcAddress(hmf, "MFCreateMemoryBuffer");
        if (pStart && pShut && g_MFCreateAttributes && g_MFCreateMemoryBuffer) {
            CHECK(pStart(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK, "MFStartup");
            run_4threads(mfplat_worker, "mfplat");
            CHECK(pShut() == S_OK, "MFShutdown");
        }
        FreeLibrary(hmf);
    }

    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibrary(propsys.dll)");
    if (hps) {
        g_PSCreateMemoryPropertyStore = (pfn_PSCreateMemoryPropertyStore)GetProcAddress(hps, "PSCreateMemoryPropertyStore");
        g_PSGetPropertyKeyFromName    = (pfn_PSGetPropertyKeyFromName)GetProcAddress(hps, "PSGetPropertyKeyFromName");
        g_PSGetNameFromPropertyKey    = (pfn_PSGetNameFromPropertyKey)GetProcAddress(hps, "PSGetNameFromPropertyKey");
        if (g_PSCreateMemoryPropertyStore && g_PSGetPropertyKeyFromName && g_PSGetNameFromPropertyKey) {
            run_4threads(propsys_worker, "propsys");
        }
        FreeLibrary(hps);
    }

    if (SUCCEEDED(hr)) g_CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_PERF5_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_PERF5_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
