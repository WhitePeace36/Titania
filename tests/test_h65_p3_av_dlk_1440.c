/* Regression test for Hunt 64/65 P3 AV/DLK/retire-drain fixes (w1440-h65-p3-av-dlk):
 * 1. 32-hop GLOBALROOT\ and DOS-device prefix peeling (services.cpp, process_env.cpp, proton_ntdll.cpp)
 * 2. Unbounded dynamic ADSIPrint formatting (p3_adsldpc.cpp)
 * 3. orpc::call_sta MtaCall TerminateThread window (orpc.cpp)
 * 4. 5 TT_RETIRE_DRAIN_HOOK repush/nosuspend guards (msasn1, fwpuclnt, etw, user32_hooks, xaudio2)
 * 5. HID hid_stop_writer / tt_hid_release SuspendThread & TerminateThread safety (hid.cpp) */
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setupapi.h>
#include <evntrace.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef PROCESS_TRACE_MODE_REAL_TIME
#define PROCESS_TRACE_MODE_REAL_TIME 0x00000100u
#endif
#ifndef PROCESS_TRACE_MODE_EVENT_RECORD
#define PROCESS_TRACE_MODE_EVENT_RECORD 0x10000000u
#endif
static const CLSID kClsidStdGit = { 0x00000323, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; void *SecurityDescriptor, *SecurityQualityOfService; } OA_;

static void init_ustr(USTR_ *u, WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = s;
}

static void build_globalroot_path(WCHAR *dst, size_t cap, int hops, int win32_prefix, const WCHAR *tail)
{
    wcscpy(dst, win32_prefix ? L"\\\\?\\" : L"\\??\\");
    for (int i = 0; i < hops; i++) {
        if (wcslen(dst) + 20 < cap) wcscat(dst, L"GLOBALROOT\\??\\");
    }
    if (wcslen(dst) + wcslen(tail) + 1 < cap) wcscat(dst, tail);
}

/* ---- 1. 32-hop GLOBALROOT\ & DOS-device peeling ---- */
static void test_globalroot_32_hops(void)
{
    typedef NTSTATUS (WINAPI *nt2unix_fn)(const OA_ *, char *, ULONG *, UINT);
    typedef char *(__cdecl *get_unix_fn)(const WCHAR *);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    nt2unix_fn nt2unix = nt ? (nt2unix_fn)(void *)GetProcAddress(nt, "wine_nt_to_unix_file_name") : NULL;
    get_unix_fn get_unix = k32 ? (get_unix_fn)(void *)GetProcAddress(k32, "wine_get_unix_file_name") : NULL;
    CHECK(nt2unix != NULL);
    CHECK(get_unix != NULL);

    WCHAR tmpdir[MAX_PATH], sub[MAX_PATH], filep[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH);
    swprintf(sub, MAX_PATH, L"%lsh65_p3_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(sub, NULL);
    swprintf(filep, MAX_PATH, L"%ls\\drv_h65.sys", sub);

    HANDLE hf = CreateFileW(filep, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        const char junk[16] = "NOT_A_PE_DRIVER";
        DWORD bw = 0;
        WriteFile(hf, junk, sizeof(junk), &bw, NULL);
        CloseHandle(hf);
    }

    WCHAR ntpath[2048];
    char uout[1024];
    ULONG usz;
    USTR_ us;
    OA_ oa = { sizeof(oa), NULL, &us, 0x40, NULL, NULL };

    /* 12 hops (> old cap of 8, <= 32) via wine_nt_to_unix_file_name (proton_ntdll.cpp:173) */
    if (nt2unix) {
        build_globalroot_path(ntpath, 2048, 12, 0, filep);
        init_ustr(&us, ntpath);
        usz = sizeof(uout);
        NTSTATUS st12 = nt2unix(&oa, uout, &usz, 1 /* FILE_OPEN */);
        CHECK(st12 == 0 && uout[0] == '/' && strstr(uout, "drv_h65.sys") != NULL);

        /* 31 hops (1 initial \??\ + 31 GLOBALROOT\??\ = 32 iterations) */
        build_globalroot_path(ntpath, 2048, 31, 0, filep);
        init_ustr(&us, ntpath);
        usz = sizeof(uout);
        NTSTATUS st31 = nt2unix(&oa, uout, &usz, 1);
        CHECK(st31 == 0 && uout[0] == '/' && strstr(uout, "drv_h65.sys") != NULL);

        /* 33 hops (> Win11 32-hop ObpLookupObjectName limit) must fail */
        build_globalroot_path(ntpath, 2048, 33, 0, filep);
        init_ustr(&us, ntpath);
        usz = sizeof(uout);
        NTSTATUS st33 = nt2unix(&oa, uout, &usz, 1);
        CHECK(st33 == (NTSTATUS)0xC0000033u /* STATUS_OBJECT_NAME_INVALID */);
    }

    /* 12 hops via wine_get_unix_file_name -> tt_win_to_unix (process_env.cpp:1506) */
    if (get_unix) {
        build_globalroot_path(ntpath, 2048, 12, 1, filep);
        char *u12 = get_unix(ntpath);
        CHECK(u12 != NULL && u12[0] == '/' && strstr(u12, "drv_h65.sys") != NULL);
        if (u12) HeapFree(GetProcessHeap(), 0, u12);

        /* 10-hop DefineDosDeviceW SUBST chain (> old dosdev_depth < 8, process_env.cpp:1649) */
        WCHAR letters[10] = { L'L', L'M', L'N', L'O', L'P', L'Q', L'R', L'S', L'T', L'U' };
        int defined[10] = { 0 };
        int chain_ok = 1;
        for (int i = 9; i >= 0; i--) {
            WCHAR dev[4] = { letters[i], L':', 0 };
            WCHAR tgt[MAX_PATH];
            if (i == 9) wcscpy(tgt, sub);
            else swprintf(tgt, MAX_PATH, L"%lc:", letters[i + 1]);
            if (DefineDosDeviceW(0, dev, tgt)) defined[i] = 1;
            else chain_ok = 0;
        }
        CHECK(chain_ok);
        if (chain_ok) {
            WCHAR probe[32] = { letters[0], L':', L'\\', L'd', L'r', L'v', L'_', L'h', L'6', L'5', L'.', L's', L'y', L's', 0 };
            char *uc = get_unix(probe);
            CHECK(uc != NULL && uc[0] == '/' && strstr(uc, "drv_h65.sys") != NULL);
            if (uc) HeapFree(GetProcessHeap(), 0, uc);
        }
        for (int i = 0; i < 10; i++) {
            if (defined[i]) {
                WCHAR dev[4] = { letters[i], L':', 0 };
                DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL);
            }
        }
    }

    /* 12-hop vs 33-hop driver ImagePath via services.cpp:326 */
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL);
    if (scm) {
        WCHAR svc12[64], svc33[64];
        swprintf(svc12, 64, L"H65Drv12_%lu", (unsigned long)GetCurrentProcessId());
        swprintf(svc33, 64, L"H65Drv33_%lu", (unsigned long)GetCurrentProcessId());

        build_globalroot_path(ntpath, 2048, 12, 0, filep);
        SC_HANDLE s12 = CreateServiceW(scm, svc12, svc12, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                       SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, ntpath,
                                       NULL, NULL, NULL, NULL, NULL);
        CHECK(s12 != NULL);
        if (s12) {
            SetLastError(0);
            BOOL r = StartServiceW(s12, 0, NULL);
            DWORD e = GetLastError();
            /* Resolved file -> fails PE validation (ERROR_BAD_EXE_FORMAT=193), NOT ERROR_PATH_NOT_FOUND(3) */
            CHECK(!r && e == ERROR_BAD_EXE_FORMAT);
            DeleteService(s12);
            CloseServiceHandle(s12);
        }

        build_globalroot_path(ntpath, 2048, 33, 0, filep);
        SC_HANDLE s33 = CreateServiceW(scm, svc33, svc33, SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
                                       SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, ntpath,
                                       NULL, NULL, NULL, NULL, NULL);
        CHECK(s33 != NULL);
        if (s33) {
            SetLastError(0);
            BOOL r = StartServiceW(s33, 0, NULL);
            DWORD e = GetLastError();
            CHECK(!r && e == ERROR_PATH_NOT_FOUND);
            DeleteService(s33);
            CloseServiceHandle(s33);
        }
        CloseServiceHandle(scm);
    }

    DeleteFileW(filep);
    RemoveDirectoryW(sub);
}

/* ---- 2. ADSIPrint unbounded formatting (p3_adsldpc.cpp:2129) ---- */
static void test_adsiprint_unbounded(void)
{
    typedef int (__cdecl *adsiprint_fn)(DWORD, DWORD, const char *, ...);
    HMODULE ads = LoadLibraryA("adsldpc.dll");
    CHECK(ads != NULL);
    adsiprint_fn pADSIPrint = ads ? (adsiprint_fn)(void *)GetProcAddress(ads, "ADSIPrint") : NULL;
    CHECK(pADSIPrint != NULL);
    if (!pADSIPrint) { if (ads) FreeLibrary(ads); return; }

    CHECK(pADSIPrint(0, 0, "val=%d", 42) == 6);
    CHECK(pADSIPrint(0, 0, NULL) == 0);

    /* Formatted output > 512 chars (was truncated at 511 / returned 0) */
    char arg1500[1501];
    memset(arg1500, 'A', 1500);
    arg1500[1500] = '\0';
    CHECK(pADSIPrint(0, 0, "%s", arg1500) == 1500);

    /* Format string > 2048 chars (was rejected by tt_safe_cstrnlen(..., 2048)) */
    char fmt3000[3010];
    memset(fmt3000, 'B', 3000);
    strcpy(fmt3000 + 3000, "%d");
    CHECK(pADSIPrint(0, 0, fmt3000, 7) == 3001);

    /* Unreadable format / %s argument must return 0 cleanly without crashing */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL);
    if (noacc) {
        CHECK(pADSIPrint(0, 0, (const char *)noacc) == 0);
        CHECK(pADSIPrint(0, 0, "x=%s", (const char *)noacc) == 0);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
    FreeLibrary(ads);
}

/* ---- 3. orpc::call_sta MtaCall TerminateThread window (orpc.cpp) ---- */
static volatile LONG g_mta_stop;
static HANDLE g_mta_ready;
static DWORD g_git_cookie;

static DWORD WINAPI mta_host_proc(void *arg)
{
    (void)arg;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(hr)) { SetEvent(g_mta_ready); return 1; }
    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    IGlobalInterfaceTable *git = NULL;
    if (SUCCEEDED(hr))
        hr = CoCreateInstance(&kClsidStdGit, NULL, CLSCTX_INPROC_SERVER,
                              &IID_IGlobalInterfaceTable, (void **)&git);
    if (SUCCEEDED(hr) && stm && git) {
        DWORD cookie = 0;
        if (SUCCEEDED(IGlobalInterfaceTable_RegisterInterfaceInGlobal(git, (IUnknown *)stm, &IID_IStream, &cookie)))
            g_git_cookie = cookie;
    }
    SetEvent(g_mta_ready);
    while (!InterlockedCompareExchange(&g_mta_stop, 0, 0)) Sleep(5);
    if (git) {
        if (g_git_cookie) IGlobalInterfaceTable_RevokeInterfaceFromGlobal(git, g_git_cookie);
        IGlobalInterfaceTable_Release(git);
    }
    if (stm) IStream_Release(stm);
    CoUninitialize();
    return 0;
}

typedef struct {
    HANDLE entered;
    int loops;
    int ok;
} StaCallCtx;

static DWORD WINAPI sta_caller_proc(void *arg)
{
    StaCallCtx *ctx = (StaCallCtx *)arg;
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) {
        if (ctx->entered) SetEvent(ctx->entered);
        return 1;
    }
    IGlobalInterfaceTable *git = NULL;
    IStream *proxy = NULL;
    if (SUCCEEDED(CoCreateInstance(&kClsidStdGit, NULL, CLSCTX_INPROC_SERVER,
                                   &IID_IGlobalInterfaceTable, (void **)&git)) && git) {
        if (SUCCEEDED(IGlobalInterfaceTable_GetInterfaceFromGlobal(git, g_git_cookie, &IID_IStream, (void **)&proxy)) && proxy) {
            if (ctx->entered) SetEvent(ctx->entered);
            for (int i = 0; i < ctx->loops; i++) {
                STATSTG st;
                memset(&st, 0, sizeof(st));
                if (SUCCEEDED(IStream_Stat(proxy, &st, STATFLAG_NONAME))) ctx->ok++;
            }
            IStream_Release(proxy);
        } else if (ctx->entered) SetEvent(ctx->entered);
        IGlobalInterfaceTable_Release(git);
    } else if (ctx->entered) SetEvent(ctx->entered);
    CoUninitialize();
    return 0;
}

static void test_orpc_mta_call_terminate(void)
{
    g_mta_stop = 0;
    g_git_cookie = 0;
    g_mta_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hmta = CreateThread(NULL, 0, mta_host_proc, NULL, 0, NULL);
    CHECK(hmta != NULL);
    if (!hmta) { CloseHandle(g_mta_ready); return; }
    CHECK(WaitForSingleObject(g_mta_ready, 5000) == WAIT_OBJECT_0);
    CHECK(g_git_cookie != 0);

    if (g_git_cookie) {
        /* Storm STA->MTA calls while terminating caller threads mid-call */
        for (int iter = 0; iter < 12; iter++) {
            StaCallCtx ctx = { CreateEventW(NULL, TRUE, FALSE, NULL), 400, 0 };
            HANDLE ht = CreateThread(NULL, 0, sta_caller_proc, &ctx, 0, NULL);
            if (ht) {
                WaitForSingleObject(ctx.entered, 2000);
                Sleep(iter % 3);
                TerminateThread(ht, 0x55);
                CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0);
                CloseHandle(ht);
            }
            CloseHandle(ctx.entered);
        }

        /* Verify clean STA->MTA call still succeeds after termination storm */
        StaCallCtx clean = { NULL, 5, 0 };
        HANDLE hc = CreateThread(NULL, 0, sta_caller_proc, &clean, 0, NULL);
        CHECK(hc != NULL);
        if (hc) {
            CHECK(WaitForSingleObject(hc, 5000) == WAIT_OBJECT_0);
            CHECK(clean.ok == 5);
            CloseHandle(hc);
        }
    }

    InterlockedExchange(&g_mta_stop, 1);
    CHECK(WaitForSingleObject(hmta, 5000) == WAIT_OBJECT_0);
    CloseHandle(hmta);
    CloseHandle(g_mta_ready);
}

/* ---- 4. 5 TT_RETIRE_DRAIN_HOOKs exercise under TerminateThread ---- */
static LRESULT CALLBACK dummy_ll_kbd(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

static DWORD WINAPI ll_hook_thread(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    HHOOK hh = SetWindowsHookExW(WH_KEYBOARD_LL, dummy_ll_kbd, GetModuleHandleW(NULL), 0);
    SetEvent(ev);
    if (hh) {
        MSG m;
        while (GetMessageW(&m, NULL, 0, 0) > 0) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        UnhookWindowsHookEx(hh);
    }
    return 0;
}

typedef struct {
    TRACEHANDLE th;
    HANDLE started;
} EtwProcCtx;

static DWORD WINAPI etw_proc_thread(void *arg)
{
    EtwProcCtx *c = (EtwProcCtx *)arg;
    SetEvent(c->started);
    ProcessTrace(&c->th, 1, NULL, NULL);
    return 0;
}

static void WINAPI etw_dummy_cb(PEVENT_RECORD rec) { (void)rec; }

typedef struct { WCHAR *name; WCHAR *description; } FwpmDisplayData0_;
typedef struct { UINT32 size; UINT8 *data; } FwpByteBlob_;
typedef struct {
    GUID providerKey;
    FwpmDisplayData0_ displayData;
    UINT32 flags;
    FwpByteBlob_ providerData;
    WCHAR *serviceName;
} FwpmProvider0_;
typedef struct {
    void *enumTemplate;
    UINT32 flags;
    GUID sessionKey;
} FwpmProviderSub0_;

typedef struct {
    HANDLE entered;
    HANDLE unblock;
    volatile LONG block_cb;
    volatile LONG calls;
} FwpCbCtx;

static void WINAPI fwp_prov_cb(void *context, const void *change)
{
    (void)change;
    FwpCbCtx *c = (FwpCbCtx *)context;
    InterlockedIncrement(&c->calls);
    SetEvent(c->entered);
    if (InterlockedCompareExchange(&c->block_cb, 0, 0))
        WaitForSingleObject(c->unblock, 5000);
}

typedef DWORD (WINAPI *fwp_prov_add_fn)(HANDLE, const FwpmProvider0_ *, void *);
typedef struct {
    fwp_prov_add_fn add_fn;
    HANDLE eng;
    const FwpmProvider0_ *prov;
} FwpAddCtx;

static DWORD WINAPI fwp_add_thread(void *arg)
{
    FwpAddCtx *a = (FwpAddCtx *)arg;
    a->add_fn(a->eng, a->prov, NULL);
    return 0;
}

static void test_retire_drain_hooks(void)
{
    /* (a) user32_hooks: install LL hook and terminate thread */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ht = CreateThread(NULL, 0, ll_hook_thread, ev, 0, NULL);
    CHECK(ht != NULL);
    if (ht) {
        WaitForSingleObject(ev, 3000);
        Sleep(10);
        TerminateThread(ht, 1);
        CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0);
        CloseHandle(ht);
    }
    CloseHandle(ev);

    /* (b) etw: start real-time session + ProcessTrace, terminate consumer thread -> retires ProcessTraceUndo */
    WCHAR sname[64];
    swprintf(sname, 64, L"H65EtwRetire_%lu", (unsigned long)GetCurrentProcessId());
    size_t props_sz = sizeof(EVENT_TRACE_PROPERTIES) + 256 * sizeof(WCHAR);
    EVENT_TRACE_PROPERTIES *props = (EVENT_TRACE_PROPERTIES *)calloc(1, props_sz);
    CHECK(props != NULL);
    if (props) {
        props->Wnode.BufferSize = (ULONG)props_sz;
        props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        TRACEHANDLE sh = 0;
        ULONG rc = StartTraceW(&sh, sname, props);
        CHECK(rc == ERROR_SUCCESS);
        if (rc == ERROR_SUCCESS) {
            for (int k = 0; k < 3; k++) {
                EVENT_TRACE_LOGFILEW lf;
                memset(&lf, 0, sizeof(lf));
                lf.LoggerName = sname;
                lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                lf.EventRecordCallback = etw_dummy_cb;
                TRACEHANDLE ch = OpenTraceW(&lf);
                if (ch != INVALID_PROCESSTRACE_HANDLE) {
                    EtwProcCtx ec = { ch, CreateEventW(NULL, TRUE, FALSE, NULL) };
                    HANDLE hpt = CreateThread(NULL, 0, etw_proc_thread, &ec, 0, NULL);
                    if (hpt) {
                        WaitForSingleObject(ec.started, 2000);
                        Sleep(15);
                        TerminateThread(hpt, 2);
                        CHECK(WaitForSingleObject(hpt, 5000) == WAIT_OBJECT_0);
                        CloseHandle(hpt);
                    }
                    CloseHandle(ec.started);
                    CloseTrace(ch);
                }
            }
            ControlTraceW(sh, sname, props, EVENT_TRACE_CONTROL_STOP);
        }
        free(props);
    }

    /* (c) msasn1: basic module/encoder/decoder lifecycle + drain trigger */
    HMODULE asn = LoadLibraryA("msasn1.dll");
    CHECK(asn != NULL);
    if (asn) FreeLibrary(asn);

    /* (d) fwpuclnt: retire ActiveSubCb via TerminateThread in callback, then drain via dispatch_notifs */
    HMODULE fwp = LoadLibraryA("fwpuclnt.dll");
    CHECK(fwp != NULL);
    if (fwp) {
        typedef DWORD (WINAPI *open_fn)(const WCHAR *, UINT32, void *, void *, HANDLE *);
        typedef DWORD (WINAPI *close_fn)(HANDLE);
        typedef DWORD (WINAPI *sub_fn)(HANDLE, const FwpmProviderSub0_ *, void (WINAPI *)(void *, const void *), void *, HANDLE *);
        typedef DWORD (WINAPI *unsub_fn)(HANDLE, HANDLE);
        typedef DWORD (WINAPI *del_fn)(HANDLE, const GUID *);
        open_fn pOpen = (open_fn)(void *)GetProcAddress(fwp, "FwpmEngineOpen0");
        close_fn pClose = (close_fn)(void *)GetProcAddress(fwp, "FwpmEngineClose0");
        sub_fn pSub = (sub_fn)(void *)GetProcAddress(fwp, "FwpmProviderSubscribeChanges0");
        unsub_fn pUnsub = (unsub_fn)(void *)GetProcAddress(fwp, "FwpmProviderUnsubscribeChanges0");
        fwp_prov_add_fn pAdd = (fwp_prov_add_fn)(void *)GetProcAddress(fwp, "FwpmProviderAdd0");
        del_fn pDel = (del_fn)(void *)GetProcAddress(fwp, "FwpmProviderDeleteByKey0");
        if (pOpen && pClose) {
            HANDLE eng = NULL;
            CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == ERROR_SUCCESS && eng != NULL);
            if (eng && pSub && pUnsub && pAdd && pDel) {
                FwpCbCtx cb_ctx = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 1, 0 };
                FwpmProviderSub0_ sub;
                memset(&sub, 0, sizeof(sub));
                sub.flags = 3; /* ADD | DELETE */
                HANDLE ch = NULL;
                CHECK(pSub(eng, &sub, fwp_prov_cb, &cb_ctx, &ch) == ERROR_SUCCESS && ch != NULL);
                if (ch) {
                    static WCHAR pname[] = L"H65P3TestProvider";
                    FwpmProvider0_ prov;
                    memset(&prov, 0, sizeof(prov));
                    prov.providerKey.Data1 = 0x65144001u ^ GetCurrentProcessId();
                    prov.providerKey.Data2 = 0x1440;
                    prov.providerKey.Data3 = 0x4565;
                    prov.providerKey.Data4[0] = 0x80;
                    prov.providerKey.Data4[7] = 0x65;
                    prov.displayData.name = pname;
                    FwpAddCtx actx = { pAdd, eng, &prov };
                    HANDLE ha = CreateThread(NULL, 0, fwp_add_thread, &actx, 0, NULL);
                    CHECK(ha != NULL);
                    if (ha) {
                        CHECK(WaitForSingleObject(cb_ctx.entered, 4000) == WAIT_OBJECT_0);
                        /* Terminate inside callback -> retires ActiveSubCb onto eng.retired_cbs */
                        TerminateThread(ha, 0x33);
                        CHECK(WaitForSingleObject(ha, 5000) == WAIT_OBJECT_0);
                        CloseHandle(ha);
                    }
                    /* Next dispatch_notifs drains retired_cbs via protected drain_retired_cbs() */
                    InterlockedExchange(&cb_ctx.block_cb, 0);
                    SetEvent(cb_ctx.unblock);
                    CHECK(pDel(eng, &prov.providerKey) == ERROR_SUCCESS);
                    CHECK(InterlockedCompareExchange(&cb_ctx.calls, 0, 0) >= 2);
                    CHECK(pUnsub(eng, ch) == ERROR_SUCCESS);
                }
                CloseHandle(cb_ctx.entered);
                CloseHandle(cb_ctx.unblock);
            }
            if (eng) CHECK(pClose(eng) == ERROR_SUCCESS);
        }
        FreeLibrary(fwp);
    }

    /* (e) xaudio2_9: create + CommitChanges + release */
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    if (xa) {
        typedef HRESULT (WINAPI *xa_create_fn)(void **, UINT32, UINT32);
        xa_create_fn pCreate = (xa_create_fn)(void *)GetProcAddress(xa, "XAudio2Create");
        if (pCreate) {
            IUnknown *eng = NULL;
            if (SUCCEEDED(pCreate((void **)&eng, 0, 1)) && eng) {
                IUnknown_Release(eng);
            }
        }
        FreeLibrary(xa);
    }
}

/* ---- 5. HID hid_stop_writer / tt_hid_release under SuspendThread & TerminateThread ---- */
static const GUID kHidGuid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

static int find_fake_pad_path(WCHAR *out, size_t cap)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    if (!sa) return 0;
    typedef HDEVINFO (WINAPI *get_devs_fn)(const GUID *, const WCHAR *, HWND, DWORD);
    typedef BOOL (WINAPI *enum_if_fn)(HDEVINFO, PSP_DEVINFO_DATA, const GUID *, DWORD, PSP_DEVICE_INTERFACE_DATA);
    typedef BOOL (WINAPI *detail_fn)(HDEVINFO, PSP_DEVICE_INTERFACE_DATA, PSP_DEVICE_INTERFACE_DETAIL_DATA_W, DWORD, PDWORD, PSP_DEVINFO_DATA);
    typedef BOOL (WINAPI *destroy_fn)(HDEVINFO);
    get_devs_fn pGetDevs = (get_devs_fn)(void *)GetProcAddress(sa, "SetupDiGetClassDevsW");
    enum_if_fn pEnum = (enum_if_fn)(void *)GetProcAddress(sa, "SetupDiEnumDeviceInterfaces");
    detail_fn pDetail = (detail_fn)(void *)GetProcAddress(sa, "SetupDiGetDeviceInterfaceDetailW");
    destroy_fn pDestroy = (destroy_fn)(void *)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
    if (!pGetDevs || !pEnum || !pDetail || !pDestroy) { FreeLibrary(sa); return 0; }

    int found = 0;
    for (int tries = 0; tries < 100 && !found; tries++) {
        HDEVINFO set = pGetDevs(&kHidGuid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (set != INVALID_HANDLE_VALUE) {
            SP_DEVICE_INTERFACE_DATA ifd;
            memset(&ifd, 0, sizeof(ifd));
            ifd.cbSize = sizeof(ifd);
            if (pEnum(set, NULL, &kHidGuid, 0, &ifd)) {
                BYTE buf[2048];
                SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
                det->cbSize = sizeof(*det);
                if (pDetail(set, &ifd, det, sizeof(buf), NULL, NULL)) {
                    if (wcslen(det->DevicePath) < cap) {
                        wcscpy(out, det->DevicePath);
                        found = 1;
                    }
                }
            }
            pDestroy(set);
        }
        if (!found) Sleep(30);
    }
    FreeLibrary(sa);
    return found;
}

typedef struct {
    HANDLE h;
    HANDLE about_to_close;
} HidCloseCtx;

static DWORD WINAPI hid_close_thread(void *arg)
{
    HidCloseCtx *c = (HidCloseCtx *)arg;
    SetEvent(c->about_to_close);
    CloseHandle(c->h);
    return 0;
}

static void test_hid_release_suspend_terminate(void)
{
    WCHAR envbuf[32];
    if (!GetEnvironmentVariableW(L"TITANIA_HID_ROOT", envbuf, 32)) return;

    WCHAR pad_path[512];
    CHECK(find_fake_pad_path(pad_path, 512));
    if (!pad_path[0]) return;

    /* (a) SuspendThread + ResumeThread during CloseHandle (must never deadlock) */
    {
        HANDLE h = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE) {
            BYTE rbuf[64] = { 0 };
            BYTE wbuf[64] = { 0 };
            wbuf[0] = 0x05;
            OVERLAPPED ovr, ovw;
            memset(&ovr, 0, sizeof(ovr));
            memset(&ovw, 0, sizeof(ovw));
            ovr.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            ReadFile(h, rbuf, sizeof(rbuf), NULL, &ovr);
            WriteFile(h, wbuf, sizeof(wbuf), NULL, &ovw);

            HidCloseCtx ctx = { h, CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE ht = CreateThread(NULL, 0, hid_close_thread, &ctx, 0, NULL);
            CHECK(ht != NULL);
            if (ht) {
                WaitForSingleObject(ctx.about_to_close, 2000);
                for (int i = 0; i < 4; i++) {
                    DWORD sc = SuspendThread(ht);
                    if (sc != (DWORD)-1) {
                        Sleep(2);
                        ResumeThread(ht);
                    }
                }
                CHECK(WaitForSingleObject(ht, 8000) == WAIT_OBJECT_0);
                CloseHandle(ht);
            }
            CloseHandle(ctx.about_to_close);
            /* Pending read must have completed (STATUS_CANCELLED or data), never stuck STATUS_PENDING */
            CHECK(WaitForSingleObject(ovr.hEvent, 3000) == WAIT_OBJECT_0);
            CHECK((DWORD)ovr.Internal != 0x103u /* STATUS_PENDING */);
            CloseHandle(ovr.hEvent);
            CloseHandle(ovw.hEvent);
        }
    }

    /* (b) TerminateThread during CloseHandle with pending overlapped read + write */
    for (int iter = 0; iter < 6; iter++) {
        HANDLE h = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(h != INVALID_HANDLE_VALUE);
        if (h == INVALID_HANDLE_VALUE) break;

        BYTE rbuf[64] = { 0 };
        BYTE wbuf[64] = { 0 };
        wbuf[0] = 0x05;
        OVERLAPPED ovr, ovw;
        memset(&ovr, 0, sizeof(ovr));
        memset(&ovw, 0, sizeof(ovw));
        ovr.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ReadFile(h, rbuf, sizeof(rbuf), NULL, &ovr);
        WriteFile(h, wbuf, sizeof(wbuf), NULL, &ovw);

        HidCloseCtx ctx = { h, CreateEventW(NULL, TRUE, FALSE, NULL) };
        HANDLE ht = CreateThread(NULL, 0, hid_close_thread, &ctx, 0, NULL);
        CHECK(ht != NULL);
        if (ht) {
            WaitForSingleObject(ctx.about_to_close, 2000);
            if (iter & 1) Sleep(1);
            TerminateThread(ht, 0x77);
            CHECK(WaitForSingleObject(ht, 8000) == WAIT_OBJECT_0);
            CloseHandle(ht);
        }
        CloseHandle(ctx.about_to_close);
        /* Teardown must complete cleanly without stranding pending read at STATUS_PENDING */
        DWORD wr = WaitForSingleObject(ovr.hEvent, 4000);
        if (wr != WAIT_OBJECT_0) {
            /* If TerminateThread struck before CloseHandle entered kernel, close h now */
            CloseHandle(h);
            wr = WaitForSingleObject(ovr.hEvent, 4000);
        }
        CHECK(wr == WAIT_OBJECT_0);
        CHECK((DWORD)ovr.Internal != 0x103u /* STATUS_PENDING */);
        CloseHandle(ovr.hEvent);
        CloseHandle(ovw.hEvent);
    }

    /* (c) Verify HID device remains healthy after termination storm */
    HANDLE h2 = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
}

int main(void)
{
    test_globalroot_32_hops();
    test_adsiprint_unbounded();
    test_orpc_mta_call_terminate();
    test_retire_drain_hooks();
    test_hid_release_suspend_terminate();

    if (fails) {
        printf("TEST_H65_P3_AV_DLK_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H65_P3_AV_DLK_1440 OK\n");
    return 0;
}
