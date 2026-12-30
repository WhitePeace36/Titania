#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* 1. com_runtime + ole32_storage: CoInitializeEx, CoFreeUnusedLibrariesEx, 24 concurrent IStorage publish/rehash/unpublish */
static void test_com_and_storage(void)
{
    typedef HRESULT (WINAPI *pCoInitEx)(void *, DWORD);
    typedef void    (WINAPI *pCoUninit)(void);
    typedef void    (WINAPI *pCoFreeUnusedEx)(DWORD, DWORD);
    typedef HRESULT (WINAPI *pCreateLB)(HGLOBAL, BOOL, ILockBytes **);
    typedef HRESULT (WINAPI *pStgCreateLB)(ILockBytes *, DWORD, DWORD, IStorage **);

    HMODULE ole32 = LoadLibraryW(L"ole32.dll");
    CHECK(ole32 != NULL, "LoadLibrary(ole32.dll)");
    if (!ole32) return;

    pCoInitEx       co_init   = (pCoInitEx)GetProcAddress(ole32, "CoInitializeEx");
    pCoUninit       co_uninit = (pCoUninit)GetProcAddress(ole32, "CoUninitialize");
    pCoFreeUnusedEx co_free   = (pCoFreeUnusedEx)GetProcAddress(ole32, "CoFreeUnusedLibrariesEx");
    pCreateLB       mk_lb     = (pCreateLB)GetProcAddress(ole32, "CreateILockBytesOnHGlobal");
    pStgCreateLB    mk_stg    = (pStgCreateLB)GetProcAddress(ole32, "StgCreateDocfileOnILockBytes");
    CHECK(co_init && co_uninit && co_free && mk_lb && mk_stg, "ole32 exports missing");
    if (!co_init || !co_uninit || !co_free || !mk_lb || !mk_stg) return;

    HRESULT hr = co_init(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    co_free(0, 0);

    IStorage *stgs[24];
    memset(stgs, 0, sizeof(stgs));
    for (int i = 0; i < 24; i++) {
        ILockBytes *lb = NULL;
        hr = mk_lb(NULL, TRUE, &lb);
        CHECK(hr == S_OK && lb != NULL, "CreateILockBytesOnHGlobal[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (!lb) continue;
        hr = mk_stg(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stgs[i]);
        ILockBytes_Release(lb);
        CHECK(hr == S_OK && stgs[i] != NULL, "StgCreateDocfileOnILockBytes[%d] hr=0x%08lx", i, (unsigned long)hr);
    }
    if (stgs[23]) {
        IStream *stm = NULL;
        ULONG wr = 0, rd = 0;
        const char msg[] = "h50-storage-ok";
        char buf[32];
        memset(buf, 0, sizeof(buf));
        hr = IStorage_CreateStream(stgs[23], L"Data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "IStorage::CreateStream hr=0x%08lx", (unsigned long)hr);
        if (stm) {
            CHECK(IStream_Write(stm, msg, (ULONG)sizeof(msg), &wr) == S_OK && wr == sizeof(msg), "IStream::Write");
            LARGE_INTEGER zero;
            zero.QuadPart = 0;
            CHECK(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL) == S_OK, "IStream::Seek");
            CHECK(IStream_Read(stm, buf, (ULONG)sizeof(msg), &rd) == S_OK && rd == sizeof(msg) &&
                  memcmp(buf, msg, sizeof(msg)) == 0, "IStream::Read verify");
            IStream_Release(stm);
        }
    }
    for (int i = 0; i < 24; i++) {
        if (stgs[i]) IStorage_Release(stgs[i]);
    }
    co_free(0, 0);
    co_uninit();
}

/* 2. oleaut32_ext: CreateTypeLib2 -> CreateTypeInfo -> 24 live TYPEATTRs (live_typeattrs insert/rehash/erase) */
static void test_oleaut32_typeattr_set(void)
{
    typedef HRESULT (WINAPI *pCreateTypeLib2)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);
    HMODULE oa = LoadLibraryW(L"oleaut32.dll");
    CHECK(oa != NULL, "LoadLibrary(oleaut32.dll)");
    if (!oa) return;
    pCreateTypeLib2 create_tl2 = (pCreateTypeLib2)GetProcAddress(oa, "CreateTypeLib2");
    CHECK(create_tl2 != NULL, "CreateTypeLib2 missing");
    if (!create_tl2) return;

    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%sh50_uni8_d_%lu.tlb", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    ICreateTypeLib2 *ctl = NULL;
    SYSKIND sk = sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32;
    HRESULT hr = create_tl2(sk, path, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IH50HashD", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (cti) {
        ITypeInfo *ti = NULL;
        hr = ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&ti);
        CHECK(hr == S_OK && ti != NULL, "QI ITypeInfo hr=0x%08lx", (unsigned long)hr);
        if (ti) {
            TYPEATTR *tas[24];
            memset(tas, 0, sizeof(tas));
            for (int i = 0; i < 24; i++) {
                hr = ITypeInfo_GetTypeAttr(ti, &tas[i]);
                CHECK(hr == S_OK && tas[i] != NULL && tas[i]->typekind == TKIND_INTERFACE,
                      "GetTypeAttr[%d] hr=0x%08lx", i, (unsigned long)hr);
            }
            for (int i = 0; i < 24; i++) {
                if (tas[i]) ITypeInfo_ReleaseTypeAttr(ti, tas[i]);
            }
            ITypeInfo_Release(ti);
        }
        ICreateTypeInfo_Release(cti);
    }
    ICreateTypeLib2_Release(ctl);
    DeleteFileW(path);
}

/* 3. pipe: 24 concurrent pending overlapped reads (g_pend_rd_objs insert/rehash/erase) */
static void test_pipe_pending_reads(void)
{
    HANDLE srvs[24], clis[24], evs[24];
    OVERLAPPED ovs[24];
    char rbufs[24][16];
    memset(srvs, 0, sizeof(srvs));
    memset(clis, 0, sizeof(clis));
    memset(evs, 0, sizeof(evs));
    memset(ovs, 0, sizeof(ovs));
    memset(rbufs, 0, sizeof(rbufs));

    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < 24; i++) {
        WCHAR pname[96];
        swprintf(pname, 96, L"\\\\.\\pipe\\h50_uni8_d_%lu_%d", (unsigned long)pid, i);
        srvs[i] = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                   PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                   1, 256, 256, 0, NULL);
        CHECK(srvs[i] != INVALID_HANDLE_VALUE, "CreateNamedPipeW[%d] gle=%lu", i, (unsigned long)GetLastError());
        if (srvs[i] == INVALID_HANDLE_VALUE) { srvs[i] = NULL; continue; }

        clis[i] = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(clis[i] != INVALID_HANDLE_VALUE, "CreateFileW pipe[%d] gle=%lu", i, (unsigned long)GetLastError());
        if (clis[i] == INVALID_HANDLE_VALUE) { clis[i] = NULL; continue; }

        evs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        ovs[i].hEvent = evs[i];
        DWORD got = 0;
        BOOL ok = ReadFile(srvs[i], rbufs[i], 8, &got, &ovs[i]);
        CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "ReadFile pending[%d] ok=%d gle=%lu",
              i, (int)ok, (unsigned long)GetLastError());
    }
    for (int i = 0; i < 24; i++) {
        if (!clis[i] || !srvs[i]) continue;
        char msg[8];
        snprintf(msg, sizeof(msg), "P%02d-OK!", i);
        DWORD wr = 0, got = 0;
        CHECK(WriteFile(clis[i], msg, 7, &wr, NULL) && wr == 7, "WriteFile pipe[%d]", i);
        CHECK(WaitForSingleObject(evs[i], 5000) == WAIT_OBJECT_0, "Wait pipe[%d]", i);
        CHECK(GetOverlappedResult(srvs[i], &ovs[i], &got, FALSE) && got == 7 && memcmp(rbufs[i], msg, 7) == 0,
              "GetOverlappedResult[%d] got=%lu", i, (unsigned long)got);
    }
    for (int i = 0; i < 24; i++) {
        if (evs[i]) CloseHandle(evs[i]);
        if (clis[i]) CloseHandle(clis[i]);
        if (srvs[i]) CloseHandle(srvs[i]);
    }
}

/* 4. profile: 24 distinct INI files (ini_cache + ini_unmapped insert/rehash/flush) */
static void test_profile_ini_maps(void)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    DWORD pid = GetCurrentProcessId();
    WCHAR paths[24][MAX_PATH];

    for (int i = 0; i < 24; i++) {
        swprintf(paths[i], MAX_PATH, L"%sh50_uni8_d_%lu_%02d.ini", tmp, (unsigned long)pid, i);
        DeleteFileW(paths[i]);
        WCHAR val[32];
        swprintf(val, 32, L"val_%02d", i);
        CHECK(WritePrivateProfileStringW(L"Sec", L"Key", val, paths[i]), "WritePrivateProfileStringW[%d]", i);
    }
    for (int i = 0; i < 24; i++) {
        WCHAR got[32], exp[32];
        swprintf(exp, 32, L"val_%02d", i);
        DWORD n = GetPrivateProfileStringW(L"Sec", L"Key", L"", got, 32, paths[i]);
        CHECK(n == (DWORD)wcslen(exp) && wcscmp(got, exp) == 0, "GetPrivateProfileStringW[%d] got=%ls", i, got);
        WritePrivateProfileStringW(NULL, NULL, NULL, paths[i]);
        DeleteFileW(paths[i]);
    }
}

/* 5. ntdll_syscalls_ext + ntdll_sec_syscalls + ntdll_trace_ext + process_thread */
typedef struct {
    union { struct { USHORT DataLength; USHORT TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type; USHORT DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG MessageId;
    union { SIZE_T ClientViewSize; ULONG CallbackId; };
} H50_PORT_MESSAGE;

typedef struct {
    H50_PORT_MESSAGE hdr;
    char body[64];
} H50_PORT_BUF;

typedef struct {
    HANDLE port;
    HANDLE ready_ev;
    HANDLE done_ev;
    int count;
    int accepted;
} lpc_multi_arg;

static DWORD WINAPI lpc_multi_server(void *p)
{
    lpc_multi_arg *a = (lpc_multi_arg *)p;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef NTSTATUS (WINAPI *pListen)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *pAccept)(HANDLE *, ULONG_PTR, void *, BOOLEAN, void *, void *);
    typedef NTSTATUS (WINAPI *pComplete)(HANDLE);
    pListen   fn_listen   = (pListen)GetProcAddress(nt, "NtListenPort");
    pAccept   fn_accept   = (pAccept)GetProcAddress(nt, "NtAcceptConnectPort");
    pComplete fn_complete = (pComplete)GetProcAddress(nt, "NtCompleteConnectPort");
    HANDLE comms[24];
    memset(comms, 0, sizeof(comms));
    SetEvent(a->ready_ev);
    for (int i = 0; i < a->count; i++) {
        H50_PORT_BUF req;
        memset(&req, 0, sizeof(req));
        if (fn_listen(a->port, &req.hdr) != 0) break;
        if (fn_accept(&comms[i], (ULONG_PTR)(0x100 + i), &req.hdr, TRUE, NULL, NULL) != 0 || !comms[i]) break;
        if (fn_complete(comms[i]) != 0) break;
        a->accepted++;
    }
    WaitForSingleObject(a->done_ev, 5000);
    for (int i = 0; i < a->count; i++) {
        if (comms[i]) CloseHandle(comms[i]);
    }
    return 0;
}

static void test_ntdll_and_thread_maps(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!nt) return;

    /* 5a. ntdll_syscalls_ext: 20 concurrent LPC connections (g_port_sec + msg_toks insert/rehash/erase) */
    typedef NTSTATUS (WINAPI *pCreatePort)(HANDLE *, OBJECT_ATTRIBUTES *, ULONG, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *pConnectPort)(HANDLE *, UNICODE_STRING *, SECURITY_QUALITY_OF_SERVICE *, void *, void *, ULONG *, void *, ULONG *);
    pCreatePort  fn_cp  = (pCreatePort)GetProcAddress(nt, "NtCreatePort");
    pConnectPort fn_con = (pConnectPort)GetProcAddress(nt, "NtConnectPort");
    CHECK(fn_cp && fn_con, "NtCreatePort/NtConnectPort missing");
    if (fn_cp && fn_con) {
        WCHAR pname_buf[80];
        swprintf(pname_buf, 80, L"\\RPC Control\\H50Uni8D_%lu", (unsigned long)GetCurrentProcessId());
        UNICODE_STRING pname = { (USHORT)(wcslen(pname_buf) * 2), (USHORT)(wcslen(pname_buf) * 2 + 2), pname_buf };
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &pname, OBJ_CASE_INSENSITIVE, NULL, NULL);
        HANDLE srv = NULL;
        CHECK(fn_cp(&srv, &oa, 64, 128, NULL) == 0 && srv != NULL, "NtCreatePort");
        if (srv) {
            lpc_multi_arg arg = { srv, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 20, 0 };
            HANDLE th = CreateThread(NULL, 0, lpc_multi_server, &arg, 0, NULL);
            WaitForSingleObject(arg.ready_ev, 5000);
            HANDLE clis[20];
            memset(clis, 0, sizeof(clis));
            SECURITY_QUALITY_OF_SERVICE qos = { sizeof(qos), SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, TRUE };
            for (int i = 0; i < 20; i++) {
                ULONG max_msg = 0;
                NTSTATUS st = fn_con(&clis[i], &pname, &qos, NULL, NULL, &max_msg, NULL, NULL);
                CHECK(st == 0 && clis[i] != NULL, "NtConnectPort[%d] st=0x%08lx", i, (unsigned long)st);
            }
            SetEvent(arg.done_ev);
            WaitForSingleObject(th, 5000);
            CHECK(arg.accepted == 20, "LPC accepted=%d want 20", arg.accepted);
            for (int i = 0; i < 20; i++) {
                if (clis[i]) CloseHandle(clis[i]);
            }
            CloseHandle(th);
            CloseHandle(arg.ready_ev);
            CloseHandle(arg.done_ev);
            CloseHandle(srv);
        }
    }

    /* 5b. ntdll_sec_syscalls: 24 boundary descriptors (g_bd_map insert/rehash/erase) */
    typedef void *(WINAPI *pCreateBD)(const UNICODE_STRING *, ULONG);
    typedef void  (WINAPI *pDeleteBD)(void *);
    pCreateBD fn_cbd = (pCreateBD)GetProcAddress(nt, "RtlCreateBoundaryDescriptor");
    pDeleteBD fn_dbd = (pDeleteBD)GetProcAddress(nt, "RtlDeleteBoundaryDescriptor");
    CHECK(fn_cbd && fn_dbd, "Rtl*BoundaryDescriptor missing");
    if (fn_cbd && fn_dbd) {
        void *bds[24];
        memset(bds, 0, sizeof(bds));
        for (int i = 0; i < 24; i++) {
            WCHAR n[32];
            swprintf(n, 32, L"H50BD_%02d", i);
            UNICODE_STRING us = { (USHORT)(wcslen(n) * 2), (USHORT)(wcslen(n) * 2 + 2), n };
            bds[i] = fn_cbd(&us, 0);
            CHECK(bds[i] != NULL, "RtlCreateBoundaryDescriptor[%d]", i);
        }
        for (int i = 0; i < 24; i++) {
            if (bds[i]) fn_dbd(bds[i]);
        }
    }

    /* 5c. ntdll_trace_ext: 24 EtwNotificationRegister/Unregister (g_etw_notifs insert/rehash/erase) */
    typedef NTSTATUS (WINAPI *pEtwNotifReg)(const GUID *, ULONG, void *, void *, ULONG64 *);
    typedef NTSTATUS (WINAPI *pEtwNotifUnreg)(ULONG64, void **);
    pEtwNotifReg   fn_ereg = (pEtwNotifReg)GetProcAddress(nt, "EtwNotificationRegister");
    pEtwNotifUnreg fn_eunr = (pEtwNotifUnreg)GetProcAddress(nt, "EtwNotificationUnregister");
    CHECK(fn_ereg && fn_eunr, "EtwNotification* missing");
    if (fn_ereg && fn_eunr) {
        ULONG64 hs[24];
        memset(hs, 0, sizeof(hs));
        GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        for (int i = 0; i < 24; i++) {
            NTSTATUS st = fn_ereg(&g, 1, (void *)(uintptr_t)(0x1000 + i), (void *)(uintptr_t)(0x2000 + i), &hs[i]);
            CHECK(st == 0 && hs[i] != 0, "EtwNotificationRegister[%d] st=0x%08lx", i, (unsigned long)st);
        }
        for (int i = 0; i < 24; i++) {
            void *ctx = NULL;
            NTSTATUS st = fn_eunr(hs[i], &ctx);
            CHECK(st == 0 && ctx == (void *)(uintptr_t)(0x2000 + i), "EtwNotificationUnregister[%d] st=0x%08lx", i, (unsigned long)st);
        }
    }

    /* 5d. process_thread: thread_boost_map insert/lookup */
    BOOL dis = FALSE;
    CHECK(SetThreadPriorityBoost(GetCurrentThread(), TRUE), "SetThreadPriorityBoost(TRUE)");
    CHECK(GetThreadPriorityBoost(GetCurrentThread(), &dis) && dis == TRUE, "GetThreadPriorityBoost == TRUE");
    CHECK(SetThreadPriorityBoost(GetCurrentThread(), FALSE), "SetThreadPriorityBoost(FALSE)");
    CHECK(GetThreadPriorityBoost(GetCurrentThread(), &dis) && dis == FALSE, "GetThreadPriorityBoost == FALSE");
}

/* 6. rpc_rt: 24 concurrent RPC bindings (s.bindings insert/rehash/lookup/erase) */
static void test_rpc_rt_bindings(void)
{
    typedef RPC_STATUS (RPC_ENTRY *pComposeA)(RPC_CSTR, RPC_CSTR, RPC_CSTR, RPC_CSTR, RPC_CSTR, RPC_CSTR *);
    typedef RPC_STATUS (RPC_ENTRY *pFromStrA)(RPC_CSTR, RPC_BINDING_HANDLE *);
    typedef RPC_STATUS (RPC_ENTRY *pToStrA)(RPC_BINDING_HANDLE, RPC_CSTR *);
    typedef RPC_STATUS (RPC_ENTRY *pBindFree)(RPC_BINDING_HANDLE *);
    typedef RPC_STATUS (RPC_ENTRY *pStrFreeA)(RPC_CSTR *);

    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4.dll)");
    if (!rpc) return;

    pComposeA compose = (pComposeA)GetProcAddress(rpc, "RpcStringBindingComposeA");
    pFromStrA from_s  = (pFromStrA)GetProcAddress(rpc, "RpcBindingFromStringBindingA");
    pToStrA   to_s    = (pToStrA)GetProcAddress(rpc, "RpcBindingToStringBindingA");
    pBindFree bfree   = (pBindFree)GetProcAddress(rpc, "RpcBindingFree");
    pStrFreeA sfree   = (pStrFreeA)GetProcAddress(rpc, "RpcStringFreeA");
    CHECK(compose && from_s && to_s && bfree && sfree, "rpcrt4 exports missing");
    if (!compose || !from_s || !to_s || !bfree || !sfree) return;

    RPC_BINDING_HANDLE bh[24];
    memset(bh, 0, sizeof(bh));
    for (int i = 0; i < 24; i++) {
        char ep[32];
        snprintf(ep, sizeof(ep), "h50_ep_%02d", i);
        RPC_CSTR s = NULL;
        CHECK(compose(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &s) == RPC_S_OK && s != NULL,
              "RpcStringBindingComposeA[%d]", i);
        if (s) {
            CHECK(from_s(s, &bh[i]) == RPC_S_OK && bh[i] != NULL, "RpcBindingFromStringBindingA[%d]", i);
            sfree(&s);
        }
    }
    for (int i = 0; i < 24; i++) {
        if (!bh[i]) continue;
        RPC_CSTR back = NULL;
        char exp[32];
        snprintf(exp, sizeof(exp), "h50_ep_%02d", i);
        CHECK(to_s(bh[i], &back) == RPC_S_OK && back != NULL && strstr((const char *)back, exp) != NULL,
              "RpcBindingToStringBindingA[%d]", i);
        if (back) sfree(&back);
        CHECK(bfree(&bh[i]) == RPC_S_OK && bh[i] == NULL, "RpcBindingFree[%d]", i);
    }
}

/* 7. perflib: 20 countersets (sets_by_guid) + 24 instances (3-map combined hash_insert_probe_bytes + rehash + delete) */
typedef struct {
    GUID CounterSetGuid;
    GUID ProviderGuid;
    ULONG NumCounters;
    ULONG InstanceType;
} H50_PERF_CS_INFO;

typedef struct {
    ULONG CounterId;
    ULONG Type;
    ULONGLONG Attrib;
    ULONG Size;
    ULONG DetailLevel;
    LONG Scale;
    ULONG Offset;
} H50_PERF_C_INFO;

typedef struct {
    GUID CounterSetGuid;
    ULONG dwSize;
    ULONG InstanceId;
    ULONG InstanceNameOffset;
    ULONG InstanceNameSize;
} H50_PERF_INST;

static void test_perflib_maps(void)
{
    typedef ULONG (WINAPI *pStart)(LPGUID, void *, HANDLE *);
    typedef ULONG (WINAPI *pStop)(HANDLE);
    typedef ULONG (WINAPI *pSetInfo)(HANDLE, void *, ULONG);
    typedef H50_PERF_INST *(WINAPI *pCreateInst)(HANDLE, LPCGUID, LPCWSTR, ULONG);
    typedef H50_PERF_INST *(WINAPI *pQueryInst)(HANDLE, LPCGUID, LPCWSTR, ULONG);
    typedef ULONG (WINAPI *pDeleteInst)(HANDLE, H50_PERF_INST *);

    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    CHECK(adv != NULL, "LoadLibrary(advapi32.dll)");
    if (!adv) return;

    pStart      fn_start = (pStart)GetProcAddress(adv, "PerfStartProvider");
    pStop       fn_stop  = (pStop)GetProcAddress(adv, "PerfStopProvider");
    pSetInfo    fn_set   = (pSetInfo)GetProcAddress(adv, "PerfSetCounterSetInfo");
    pCreateInst fn_ci    = (pCreateInst)GetProcAddress(adv, "PerfCreateInstance");
    pQueryInst  fn_qi    = (pQueryInst)GetProcAddress(adv, "PerfQueryInstance");
    pDeleteInst fn_di    = (pDeleteInst)GetProcAddress(adv, "PerfDeleteInstance");
    CHECK(fn_start && fn_stop && fn_set && fn_ci && fn_qi && fn_di, "perflib exports missing");
    if (!fn_start || !fn_stop || !fn_set || !fn_ci || !fn_qi || !fn_di) return;

    GUID prov = { 0x50501440, 0x1111, 0x2222, { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 } };
    HANDLE h = NULL;
    CHECK(fn_start(&prov, NULL, &h) == 0 && h != NULL, "PerfStartProvider");
    if (!h) return;

    struct { H50_PERF_CS_INFO cs; H50_PERF_C_INFO c; } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.cs.ProviderGuid = prov;
    tmpl.cs.NumCounters = 1;
    tmpl.cs.InstanceType = 2; /* PERF_COUNTERSET_MULTI_INSTANCES */
    tmpl.c.CounterId = 1;
    tmpl.c.Type = 0x00010000; /* PERF_COUNTER_RAWCOUNT */
    tmpl.c.DetailLevel = 100;

    GUID cs0 = { 0x60601440, 0x3333, 0x4444, { 1, 2, 3, 4, 5, 6, 7, 0 } };
    for (int i = 0; i < 20; i++) {
        GUID g = cs0;
        g.Data4[7] = (BYTE)i;
        tmpl.cs.CounterSetGuid = g;
        CHECK(fn_set(h, &tmpl, (ULONG)sizeof(tmpl)) == 0, "PerfSetCounterSetInfo[%d]", i);
    }

    H50_PERF_INST *insts[24];
    memset(insts, 0, sizeof(insts));
    for (int i = 0; i < 24; i++) {
        WCHAR nm[32];
        swprintf(nm, 32, L"inst_%02d", i);
        insts[i] = fn_ci(h, &cs0, nm, (ULONG)(i + 1));
        CHECK(insts[i] != NULL, "PerfCreateInstance[%d] gle=%lu", i, (unsigned long)GetLastError());
    }
    for (int i = 0; i < 24; i++) {
        WCHAR nm[32];
        swprintf(nm, 32, L"inst_%02d", i);
        H50_PERF_INST *q = fn_qi(h, &cs0, nm, (ULONG)(i + 1));
        CHECK(q == insts[i] && q != NULL, "PerfQueryInstance[%d]", i);
        if (insts[i]) CHECK(fn_di(h, insts[i]) == 0, "PerfDeleteInstance[%d]", i);
    }
    CHECK(fn_stop(h) == 0, "PerfStopProvider");
}

/* 8. fusion: 24 concurrent IAssemblyName objects (g_live_asm_names insert/rehash/erase) */
static void test_fusion_asm_names(void)
{
    typedef HRESULT (WINAPI *pCreateAsmName)(IUnknown **, LPCWSTR, DWORD, void *);
    HMODULE fus = LoadLibraryW(L"fusion.dll");
    CHECK(fus != NULL, "LoadLibrary(fusion.dll)");
    if (!fus) return;
    pCreateAsmName fn_can = (pCreateAsmName)GetProcAddress(fus, "CreateAssemblyNameObject");
    CHECK(fn_can != NULL, "CreateAssemblyNameObject missing");
    if (!fn_can) return;

    IUnknown *objs[24];
    memset(objs, 0, sizeof(objs));
    for (int i = 0; i < 24; i++) {
        WCHAR nm[64];
        swprintf(nm, 64, L"H50Asm_%02d, Version=1.0.0.%d", i, i);
        HRESULT hr = fn_can(&objs[i], nm, 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
        CHECK(hr == S_OK && objs[i] != NULL, "CreateAssemblyNameObject[%d] hr=0x%08lx", i, (unsigned long)hr);
    }
    for (int i = 0; i < 24; i++) {
        if (objs[i]) IUnknown_Release(objs[i]);
    }
}

int main(void)
{
    test_com_and_storage();
    test_oleaut32_typeattr_set();
    test_pipe_pending_reads();
    test_profile_ini_maps();
    test_ntdll_and_thread_maps();
    test_rpc_rt_bindings();
    test_perflib_maps();
    test_fusion_asm_names();

    if (failures == 0) {
        printf("TEST_H50_P1_UNI8_HASH_D_1440 OK\n");
        return 0;
    }
    printf("TEST_H50_P1_UNI8_HASH_D_1440 FAILED (%d)\n", failures);
    return 1;
}
