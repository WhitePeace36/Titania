/*
 * test_h29_ndr_crs1_1440.c — Bug Hunt 29 NDR / NetProfM / CRS-1 / EINTR regression test.
 * Pins:
 *  - H29-NSRS-02 #1: Mes*HandleCreate (all 5) reject read-only / unmapped phandle & encoded_size -> RPC_S_INVALID_ARG
 *  - H29-NSRS-02 #5: INetworkCostManager::GetCost & GetDataPlanStatus reject NULL / RO / unmapped / straddling -> E_POINTER
 *  - H29-NSRS-04: concurrent RpcEpRegisterA, CoRegisterClassObject(CLSCTX_LOCAL_SERVER), and CM_Add_Driver_PackageW atomic writes
 *  - H29-NSRS-07: WSAEventSelect initial FD_READ peek + TCP MSG_OOB interleaved recv parity
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <rpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. NDR Pickling Mes*HandleCreate bad/RO pointer probes ---- */
typedef LONG (WINAPI *fn_MesEncInc)(void *, void *, void *, void **);
typedef LONG (WINAPI *fn_MesDecInc)(void *, void *, void **);
typedef LONG (WINAPI *fn_MesEncFix)(char *, ULONG, ULONG *, void **);
typedef LONG (WINAPI *fn_MesEncDyn)(char **, ULONG *, void **);
typedef LONG (WINAPI *fn_MesDecBuf)(char *, ULONG, void **);
typedef LONG (WINAPI *fn_MesFree)(void *);

static void WINAPI dummy_es_alloc(void *s, char **p, unsigned int *n) { (void)s; (void)p; (void)n; }
static void WINAPI dummy_es_write(void *s, char *p, unsigned int n) { (void)s; (void)p; (void)n; }
static void WINAPI dummy_es_read(void *s, char **p, unsigned int *n) { (void)s; (void)p; (void)n; }

static void test_mes_probes(void *ro_page, void *na_page)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary(rpcrt4)");
    if (!rpc) return;
    fn_MesEncInc pEncInc = (fn_MesEncInc)(void *)GetProcAddress(rpc, "MesEncodeIncrementalHandleCreate");
    fn_MesDecInc pDecInc = (fn_MesDecInc)(void *)GetProcAddress(rpc, "MesDecodeIncrementalHandleCreate");
    fn_MesEncFix pEncFix = (fn_MesEncFix)(void *)GetProcAddress(rpc, "MesEncodeFixedBufferHandleCreate");
    fn_MesEncDyn pEncDyn = (fn_MesEncDyn)(void *)GetProcAddress(rpc, "MesEncodeDynBufferHandleCreate");
    fn_MesDecBuf pDecBuf = (fn_MesDecBuf)(void *)GetProcAddress(rpc, "MesDecodeBufferHandleCreate");
    fn_MesFree   pFree   = (fn_MesFree)(void *)GetProcAddress(rpc, "MesHandleFree");
    CHECK(pEncInc && pDecInc && pEncFix && pEncDyn && pDecBuf && pFree, "Mes* exports resolved");
    if (!pEncInc || !pDecInc || !pEncFix || !pEncDyn || !pDecBuf || !pFree) return;

    char aligned_buf[64] __attribute__((aligned(8)));
    memset(aligned_buf, 0, sizeof aligned_buf);
    char *dyn_buf = NULL;
    ULONG enc_sz = 99;
    void *h = NULL;

    void *bad_ptrs[2] = { ro_page, na_page };
    for (int i = 0; i < 2; i++) {
        void **bad_ph = (void **)bad_ptrs[i];
        ULONG *bad_sz = (ULONG *)bad_ptrs[i];
        CHECK(pEncInc(NULL, (void *)dummy_es_alloc, (void *)dummy_es_write, bad_ph) == RPC_S_INVALID_ARG, "EncInc bad ph[%d]", i);
        CHECK(pDecInc(NULL, (void *)dummy_es_read, bad_ph) == RPC_S_INVALID_ARG, "DecInc bad ph[%d]", i);
        CHECK(pEncFix(aligned_buf, sizeof aligned_buf, &enc_sz, bad_ph) == RPC_S_INVALID_ARG, "EncFix bad ph[%d]", i);
        CHECK(pEncFix(aligned_buf, sizeof aligned_buf, bad_sz, &h) == RPC_S_INVALID_ARG, "EncFix bad sz[%d]", i);
        CHECK(pEncDyn(&dyn_buf, &enc_sz, bad_ph) == RPC_S_INVALID_ARG, "EncDyn bad ph[%d]", i);
        CHECK(pEncDyn(&dyn_buf, bad_sz, &h) == RPC_S_INVALID_ARG, "EncDyn bad sz[%d]", i);
        CHECK(pDecBuf(aligned_buf, sizeof aligned_buf, bad_ph) == RPC_S_INVALID_ARG, "DecBuf bad ph[%d]", i);
    }

    /* Positive sanity: valid creation & free for all 5 handles */
    h = NULL;
    CHECK(pEncInc(NULL, (void *)dummy_es_alloc, (void *)dummy_es_write, &h) == RPC_S_OK && h, "EncInc ok");
    if (h) CHECK(pFree(h) == RPC_S_OK, "EncInc free");
    h = NULL;
    CHECK(pDecInc(NULL, (void *)dummy_es_read, &h) == RPC_S_OK && h, "DecInc ok");
    if (h) CHECK(pFree(h) == RPC_S_OK, "DecInc free");
    h = NULL; enc_sz = 123;
    CHECK(pEncFix(aligned_buf, sizeof aligned_buf, &enc_sz, &h) == RPC_S_OK && h && enc_sz == 0, "EncFix ok");
    if (h) CHECK(pFree(h) == RPC_S_OK, "EncFix free");
    h = NULL; enc_sz = 456;
    CHECK(pEncDyn(&dyn_buf, &enc_sz, &h) == RPC_S_OK && h && enc_sz == 0, "EncDyn ok");
    if (h) CHECK(pFree(h) == RPC_S_OK, "EncDyn free");
    h = NULL;
    CHECK(pDecBuf(aligned_buf, sizeof aligned_buf, &h) == RPC_S_OK && h, "DecBuf ok");
    if (h) CHECK(pFree(h) == RPC_S_OK, "DecBuf free");
}

/* ---- 2. NetProfM INetworkCostManager bad/RO/straddling pointer probes ---- */
static const GUID CLSID_NetworkListManager_ = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID IID_INetworkCostManager_  = { 0xdcb00008, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };

typedef struct CostMgr_ CostMgr_;
typedef struct CostMgrVtbl_ {
    HRESULT (WINAPI *QueryInterface)(CostMgr_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CostMgr_ *);
    ULONG   (WINAPI *Release)(CostMgr_ *);
    HRESULT (WINAPI *GetCost)(CostMgr_ *, DWORD *, void *);
    HRESULT (WINAPI *GetDataPlanStatus)(CostMgr_ *, void *, void *);
    HRESULT (WINAPI *SetDestinationAddresses)(CostMgr_ *, UINT, void *, VARIANT_BOOL);
} CostMgrVtbl_;
struct CostMgr_ { const CostMgrVtbl_ *lpVtbl; };

static void test_costmgr_probes(void *ro_page, void *na_page, unsigned char *straddle_rw_na)
{
    CostMgr_ *cm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetworkListManager_, NULL, CLSCTX_ALL, &IID_INetworkCostManager_, (void **)&cm);
    CHECK(hr == S_OK && cm != NULL, "CoCreateInstance(INetworkCostManager) hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !cm) return;

    CHECK(cm->lpVtbl->GetCost(cm, NULL, NULL) == E_POINTER, "GetCost(NULL)");
    CHECK(cm->lpVtbl->GetCost(cm, (DWORD *)ro_page, NULL) == E_POINTER, "GetCost(RO)");
    CHECK(cm->lpVtbl->GetCost(cm, (DWORD *)na_page, NULL) == E_POINTER, "GetCost(NA)");
    CHECK(cm->lpVtbl->GetCost(cm, (DWORD *)(straddle_rw_na + 4096 - 2), NULL) == E_POINTER, "GetCost(straddle)");

    CHECK(cm->lpVtbl->GetDataPlanStatus(cm, NULL, NULL) == E_POINTER, "GetDataPlanStatus(NULL)");
    CHECK(cm->lpVtbl->GetDataPlanStatus(cm, ro_page, NULL) == E_POINTER, "GetDataPlanStatus(RO)");
    CHECK(cm->lpVtbl->GetDataPlanStatus(cm, na_page, NULL) == E_POINTER, "GetDataPlanStatus(NA)");
    CHECK(cm->lpVtbl->GetDataPlanStatus(cm, straddle_rw_na + 4096 - 16, NULL) == E_POINTER, "GetDataPlanStatus(straddle)");

    DWORD cost = 0;
    CHECK(cm->lpVtbl->GetCost(cm, &cost, NULL) == S_OK && cost == 1, "GetCost valid cost=%lu", (unsigned long)cost);
    unsigned char st[56];
    memset(st, 0x55, sizeof st);
    CHECK(cm->lpVtbl->GetDataPlanStatus(cm, st, NULL) == S_OK, "GetDataPlanStatus valid");
    DWORD d16 = 0, d28 = 0, d48 = 0;
    memcpy(&d16, st + 16, 4); memcpy(&d28, st + 28, 4); memcpy(&d48, st + 48, 4);
    CHECK(d16 == 0xFFFFFFFFu && d28 == 0xFFFFFFFFu && d48 == 0xFFFFFFFFu, "GetDataPlanStatus fields");

    cm->lpVtbl->Release(cm);
}

/* ---- 3a. Concurrent RpcEpRegisterA atomic writes ---- */
static RPC_SERVER_INTERFACE g_ep_if = {
    sizeof(RPC_SERVER_INTERFACE),
    { { 0x6a9d2901, 0x1440, 0x4b99, { 0x88, 0x29, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 } }, { 1, 0 } },
    { { 0x8a885d04, 0x1ceb, 0x11c9, { 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60 } }, { 2, 0 } },
    NULL, 0, NULL, NULL, NULL, 0
};
static RPC_BINDING_VECTOR *g_ep_vec = NULL;
static volatile LONG g_ep_err = 0;

static DWORD WINAPI ep_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 40; i++) {
        RPC_STATUS st = RpcEpRegisterA(&g_ep_if, g_ep_vec, NULL, (RPC_CSTR)"h29-ep");
        if (st != RPC_S_OK) InterlockedCompareExchange(&g_ep_err, (LONG)st, 0);
    }
    return 0;
}

static void test_concurrent_ep_register(void)
{
    char ep[64];
    snprintf(ep, sizeof ep, "h29-ndr-ep-%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == RPC_S_OK, "RpcServerUseProtseqEpA");
    CHECK(RpcServerInqBindings(&g_ep_vec) == RPC_S_OK && g_ep_vec && g_ep_vec->Count >= 1, "RpcServerInqBindings");
    if (!g_ep_vec) return;

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, ep_worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_ep_err == 0, "concurrent RpcEpRegisterA err=%ld", (long)g_ep_err);
    CHECK(RpcEpUnregister(&g_ep_if, g_ep_vec, NULL) == RPC_S_OK, "RpcEpUnregister");
    RpcBindingVectorFree(&g_ep_vec);
}

/* ---- 3b. Concurrent CoRegisterClassObject(CLSCTX_LOCAL_SERVER) atomic writes ---- */
static const GUID CLSID_H29Test = { 0x6a9d2902, 0x1440, 0x4b99, { 0x88, 0x29, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02 } };
typedef struct DummyCF { const IClassFactoryVtbl *lpVtbl; } DummyCF;
static HRESULT WINAPI dcf_qi(IClassFactory *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dcf_ref(IClassFactory *s) { (void)s; return 1; }
static HRESULT WINAPI dcf_create(IClassFactory *s, IUnknown *u, REFIID r, void **o) { (void)s; (void)u; (void)r; *o = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI dcf_lock(IClassFactory *s, BOOL f) { (void)s; (void)f; return S_OK; }
static const IClassFactoryVtbl g_dcf_vtbl = { dcf_qi, dcf_ref, dcf_ref, dcf_create, dcf_lock };
static DummyCF g_dcf = { &g_dcf_vtbl };
static volatile LONG g_co_err = 0;

static DWORD WINAPI co_worker(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 25; i++) {
        DWORD cookie = 0;
        HRESULT hr = CoRegisterClassObject(&CLSID_H29Test, (IUnknown *)&g_dcf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie);
        if (hr != S_OK) { InterlockedCompareExchange(&g_co_err, (LONG)hr, 0); continue; }
        hr = CoRevokeClassObject(cookie);
        if (hr != S_OK) InterlockedCompareExchange(&g_co_err, (LONG)hr, 0);
    }
    CoUninitialize();
    return 0;
}

static void test_concurrent_co_register(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, co_worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_co_err == 0, "concurrent CoRegisterClassObject hr=0x%lx", (unsigned long)g_co_err);
}

/* ---- 3c. Concurrent CM_Add_Driver_PackageW atomic chunked copy ---- */
typedef DWORD (WINAPI *fn_CM_Add_Driver_PackageW)(const WCHAR *, const WCHAR *, const WCHAR *, ULONG,
                                                  void *, void *, void *, void *, void *, void *);
static fn_CM_Add_Driver_PackageW g_cm_add = NULL;
static WCHAR g_inf_path[MAX_PATH], g_dst_dir[MAX_PATH];
static volatile LONG g_cm_err = 0;

static DWORD WINAPI cm_worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 8; i++) {
        DWORD cr = g_cm_add(g_inf_path, g_dst_dir, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL);
        if (cr != 0) InterlockedCompareExchange(&g_cm_err, (LONG)cr, 0);
    }
    return 0;
}

static void test_concurrent_cm_add_pkg(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    g_cm_add = cm ? (fn_CM_Add_Driver_PackageW)(void *)GetProcAddress(cm, "CM_Add_Driver_PackageW") : NULL;
    CHECK(g_cm_add != NULL, "CM_Add_Driver_PackageW resolved");
    if (!g_cm_add) return;

    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(g_dst_dir, L"%sh29_cm_dst_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(g_inf_path, L"%sh29_cm_%lu.inf", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_dst_dir, NULL);

    const char payload[] = "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=System\r\n";
    HANDLE f = CreateFileW(g_inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create temp inf");
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD nw = 0;
    WriteFile(f, payload, (DWORD)(sizeof(payload) - 1), &nw, NULL);
    CloseHandle(f);

    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, cm_worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(g_cm_err == 0, "concurrent CM_Add_Driver_PackageW cr=%ld", (long)g_cm_err);

    /* Verify staged INF exists, matches byte-for-byte, and no .tt-tmp.* files were left behind */
    WCHAR pat[MAX_PATH];
    wsprintfW(pat, L"%s\\*", g_dst_dir);
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(pat, &fd);
    int found_pkg = 0, stray_tmp = 0;
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (fd.cFileName[0] == L'.') continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                WCHAR sub[MAX_PATH], staged[MAX_PATH];
                wsprintfW(sub, L"%s\\%s\\*", g_dst_dir, fd.cFileName);
                WIN32_FIND_DATAW sfd;
                HANDLE sh = FindFirstFileW(sub, &sfd);
                if (sh != INVALID_HANDLE_VALUE) {
                    do {
                        if (sfd.cFileName[0] == L'.') continue;
                        if (wcsstr(sfd.cFileName, L".tt-tmp.")) stray_tmp++;
                        else {
                            wsprintfW(staged, L"%s\\%s\\%s", g_dst_dir, fd.cFileName, sfd.cFileName);
                            HANDLE rf = CreateFileW(staged, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                            if (rf != INVALID_HANDLE_VALUE) {
                                char got[128] = {0};
                                DWORD nr = 0;
                                ReadFile(rf, got, sizeof(got) - 1, &nr, NULL);
                                CloseHandle(rf);
                                if (nr == sizeof(payload) - 1 && memcmp(got, payload, nr) == 0) found_pkg++;
                            }
                            DeleteFileW(staged);
                        }
                    } while (FindNextFileW(sh, &sfd));
                    FindClose(sh);
                }
                WCHAR pdir[MAX_PATH];
                wsprintfW(pdir, L"%s\\%s", g_dst_dir, fd.cFileName);
                RemoveDirectoryW(pdir);
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    CHECK(found_pkg == 1 && stray_tmp == 0, "staged INF found=%d stray_tmp=%d", found_pkg, stray_tmp);
    DeleteFileW(g_inf_path);
    RemoveDirectoryW(g_dst_dir);
}

/* ---- 4. WSAEventSelect initial FD_READ + OOB recv parity ---- */
static void test_ws2_eventselect_oob(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(lst != INVALID_SOCKET, "listen socket");
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(lst, (struct sockaddr *)&sa, sizeof sa) == 0, "bind");
    int sal = sizeof sa;
    CHECK(getsockname(lst, (struct sockaddr *)&sa, &sal) == 0, "getsockname");
    CHECK(listen(lst, 4) == 0, "listen");

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "connect");
    SOCKET srv = accept(lst, NULL, NULL);
    CHECK(srv != INVALID_SOCKET, "accept");
    int one = 1;
    setsockopt(srv, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);

    /* Send data BEFORE WSAEventSelect so initial MSG_PEEK path fires FD_READ */
    CHECK(send(srv, "X", 1, 0) == 1, "send pre-select byte");
    Sleep(20);
    WSAEVENT ev = WSACreateEvent();
    CHECK(ev != WSA_INVALID_EVENT, "WSACreateEvent");
    CHECK(WSAEventSelect(cli, ev, FD_READ | FD_OOB | FD_CLOSE) == 0, "WSAEventSelect");
    CHECK(WSAWaitForMultipleEvents(1, &ev, FALSE, 2000, FALSE) == WSA_WAIT_EVENT_0, "WSAWaitForMultipleEvents FD_READ");
    WSANETWORKEVENTS ne = {0};
    CHECK(WSAEnumNetworkEvents(cli, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ), "FD_READ set (0x%lx)", (unsigned long)ne.lNetworkEvents);
    char b = 0;
    CHECK(recv(cli, &b, 1, 0) == 1 && b == 'X', "recv initial byte got '%c'", b);

    /* OOB byte interleaved with normal stream */
    CHECK(send(srv, "AB", 2, 0) == 2, "send AB");
    CHECK(send(srv, "!", 1, MSG_OOB) == 1, "send OOB");
    CHECK(send(srv, "CD", 2, 0) == 2, "send CD");
    Sleep(30);

    char oob = 0;
    int ro = -1;
    for (int t = 0; t < 20; t++) {
        ro = recv(cli, &oob, 1, MSG_OOB);
        if (ro == 1) break;
        Sleep(10);
    }
    CHECK(ro == 1 && oob == '!', "recv MSG_OOB got ro=%d ch='%c'", ro, oob);

    char norm[8] = {0};
    int got = 0;
    for (int t = 0; t < 30 && got < 4; t++) {
        int r = recv(cli, norm + got, 4 - got, 0);
        if (r > 0) got += r;
        else Sleep(10);
    }
    CHECK(got == 4 && memcmp(norm, "ABCD", 4) == 0, "normal stream after OOB got=%d '%s'", got, norm);

    WSACloseEvent(ev);
    closesocket(cli);
    closesocket(srv);
    closesocket(lst);
    WSACleanup();
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    unsigned char *straddle = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    CHECK(ro_page && na_page && straddle && VirtualProtect(straddle + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualAlloc guard pages");

    if (ro_page && na_page && straddle) {
        test_mes_probes(ro_page, na_page);
        test_costmgr_probes(ro_page, na_page, straddle);
    }
    test_concurrent_ep_register();
    test_concurrent_co_register();
    test_concurrent_cm_add_pkg();
    test_ws2_eventselect_oob();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (na_page) VirtualFree(na_page, 0, MEM_RELEASE);
    if (straddle) VirtualFree(straddle, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H29_NDR_CRS1_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H29_NDR_CRS1_1440 OK\n");
    return 0;
}
