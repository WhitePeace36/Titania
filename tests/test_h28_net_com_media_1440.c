/*
 * test_h28_net_com_media_1440.c — Bug Hunt 28 Net / COM / Media / Satellites + S4 regression test
 * (dual-arch x86_64 & i386, <= 5 s):
 *   1. NCMS-04 unprobed guest pointers:
 *      - rpcrt4 UuidToStringA/W (read-only out ptr & unmapped UUID)
 *      - oleaut32 VarFormatDateTime & VarFormatFromTokens (read-only out / bad pvarIn / bad pbTokCur)
 *      - msi MsiViewFetch & MsiViewGetColumnInfo (read-only phrec)
 *      - ws2_32 WPUCompleteOverlappedRequest (read-only OVERLAPPED)
 *      - ole32 ClientSecurity::QueryBlanket & CopyProxy (read-only out pointers)
 *      - audio IAudioSessionControl2::GetSessionIdentifier/InstanceIdentifier (read-only out + valid)
 *   2. NCMS-03 etw ProcessTrace + SuspendThread / ResumeThread liveness (no deadlock under etw_lock)
 *   3. NCMS-09 removed artificial caps:
 *      - services ChangeServiceConfig2W / QueryServiceConfig2W (>64 triggers)
 *      - taskschd (>64 KiB SDDL validation + >64 folder depth)
 *      - apphelp SdbStringReplaceArray (>256 replacement pairs)
 *      - dshow FilterMapper2::EnumMatchingFilters (>4096 media types) & DMOWrapperFilter (>16 streams)
 *      - mshtml HTMLDocument/DomNode GetIDsOfNames (>64 names) & Invoke (>64 args)
 *      - msctf ITfContext::TrackProperties (>256 properties)
 *      - audio IAudioSessionControl2 session identifier non-empty & intact
 *   4. NCMS-07 RSA PRIVATEKEYBLOB export/import + CryptEncodeObject(PKCS_RSA_PRIVATE_KEY / PKCS_PRIVATE_KEY_INFO)
 *   5. Deferred S4 ApplicationActivationManager::ActivateApplication launches child cleanly
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <evntprov.h>
#include <evntrace.h>
#include <evntcons.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

typedef HRESULT (WINAPI *fn_QI)(void *, REFIID, void **);
typedef ULONG   (WINAPI *fn_AddRef)(void *);
typedef ULONG   (WINAPI *fn_Release)(void *);
static ULONG com_rel(void *p) { return p ? ((fn_Release)(*(void ***)p)[2])(p) : 0; }

/* =========================================================================
 * 1. NCMS-04: Unprobed guest pointers
 * ========================================================================= */
static void test_unprobed_ptrs(BYTE *ro_page, BYTE *unmapped)
{
    /* rpcrt4 UuidToStringA / W */
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary rpcrt4");
    if (hrpc) {
        typedef LONG (WINAPI *u2sa_t)(const GUID *, char **);
        typedef LONG (WINAPI *u2sw_t)(const GUID *, WCHAR **);
        typedef LONG (WINAPI *rsfa_t)(char **);
        typedef LONG (WINAPI *rsfw_t)(WCHAR **);
        u2sa_t pA = (u2sa_t)(void *)GetProcAddress(hrpc, "UuidToStringA");
        u2sw_t pW = (u2sw_t)(void *)GetProcAddress(hrpc, "UuidToStringW");
        rsfa_t fA = (rsfa_t)(void *)GetProcAddress(hrpc, "RpcStringFreeA");
        rsfw_t fW = (rsfw_t)(void *)GetProcAddress(hrpc, "RpcStringFreeW");
        CHECK(pA && pW && fA && fW, "rpcrt4 exports");
        if (pA && pW && fA && fW) {
            GUID g = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
            CHECK(pA(&g, (char **)ro_page) == 87, "UuidToStringA ro out");
            CHECK(pW(&g, (WCHAR **)ro_page) == 87, "UuidToStringW ro out");
            char *sa = NULL;
            WCHAR *sw = NULL;
            CHECK(pA((const GUID *)unmapped, &sa) == 87 && sa == NULL, "UuidToStringA unmapped uuid");
            CHECK(pW((const GUID *)unmapped, &sw) == 87 && sw == NULL, "UuidToStringW unmapped uuid");
            CHECK(pA(&g, &sa) == 0 && sa != NULL && strlen(sa) == 36, "UuidToStringA ok");
            CHECK(pW(&g, &sw) == 0 && sw != NULL && wcslen(sw) == 36, "UuidToStringW ok");
            fA(&sa);
            fW(&sw);
        }
        FreeLibrary(hrpc);
    }

    /* oleaut32 VarFormatDateTime & VarFormatFromTokens */
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    CHECK(hoa != NULL, "LoadLibrary oleaut32");
    if (hoa) {
        typedef HRESULT (WINAPI *vfdt_t)(VARIANT *, int, ULONG, BSTR *);
        typedef HRESULT (WINAPI *vfft_t)(VARIANT *, WCHAR *, BYTE *, ULONG, BSTR *, LCID);
        vfdt_t pDT = (vfdt_t)(void *)GetProcAddress(hoa, "VarFormatDateTime");
        vfft_t pFT = (vfft_t)(void *)GetProcAddress(hoa, "VarFormatFromTokens");
        CHECK(pDT && pFT, "oleaut32 VarFormat exports");
        if (pDT && pFT) {
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_DATE;
            v.date = 45000.5;
            BSTR b = NULL;
            CHECK(pDT(&v, 4, 0, (BSTR *)ro_page) == E_INVALIDARG, "VarFormatDateTime ro out");
            CHECK(pDT((VARIANT *)unmapped, 4, 0, &b) == E_INVALIDARG, "VarFormatDateTime bad in");
            CHECK(pDT(&v, 4, 0, &b) == S_OK && b != NULL, "VarFormatDateTime ok");
            if (b) { SysFreeString(b); b = NULL; }

            CHECK(pFT(&v, NULL, NULL, 0, (BSTR *)ro_page, 0x0400) == E_INVALIDARG, "VarFormatFromTokens ro out");
            CHECK(pFT((VARIANT *)unmapped, NULL, NULL, 0, &b, 0x0400) == E_INVALIDARG, "VarFormatFromTokens bad in");
            CHECK(pFT(&v, NULL, unmapped, 0, &b, 0x0400) == E_INVALIDARG, "VarFormatFromTokens bad tok");
            CHECK(pFT(&v, (WCHAR *)unmapped, NULL, 0, &b, 0x0400) == E_INVALIDARG, "VarFormatFromTokens bad fmt");
            /* Crafted header near page end claiming fmt_len that spans into unmapped page */
            BYTE *near_end = ro_page + 4096 - 16; /* inside ro_page, followed by unmapped? No, allocate 2 pages */
            (void)near_end;
            BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE, PAGE_NOACCESS);
            if (two) {
                VirtualAlloc(two, 4096, MEM_COMMIT, PAGE_READWRITE);
                /* Put a FormatTokHeader (24 bytes) right before unmapped page claiming fmt_len=100 */
                BYTE *hdrp = two + 4096 - 24;
                DWORD magic = 0x544D4656u; /* VFMT_MAGIC */
                DWORD lcid = 0x0400;
                int fd = 0, fw = 0;
                UINT flen = 100;
                memcpy(hdrp + 0, &magic, 4);
                memcpy(hdrp + 4, &lcid, 4);
                memcpy(hdrp + 8, &fd, 4);
                memcpy(hdrp + 12, &fw, 4);
                memcpy(hdrp + 16, &flen, 4);
                CHECK(pFT(&v, NULL, hdrp, 0, &b, 0x0400) == E_INVALIDARG, "VarFormatFromTokens trunc tok payload");
                VirtualFree(two, 0, MEM_RELEASE);
            }
        }
        FreeLibrary(hoa);
    }

    /* ws2_32 WPUCompleteOverlappedRequest */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        HMODULE hws = GetModuleHandleA("ws2_32.dll");
        typedef int (WINAPI *wpu_t)(SOCKET, WSAOVERLAPPED *, DWORD, DWORD, int *);
        wpu_t pWpu = hws ? (wpu_t)(void *)GetProcAddress(hws, "WPUCompleteOverlappedRequest") : NULL;
        CHECK(s != INVALID_SOCKET && pWpu != NULL, "WPUCompleteOverlappedRequest resolve");
        if (s != INVALID_SOCKET && pWpu) {
            int err = 0;
            int r = pWpu(s, (WSAOVERLAPPED *)ro_page, 0, 12, &err);
            CHECK(r == SOCKET_ERROR && err == WSAEFAULT, "WPUCompleteOverlappedRequest ro ov r=%d err=%d", r, err);
            r = pWpu(s, (WSAOVERLAPPED *)unmapped, 0, 12, &err);
            CHECK(r == SOCKET_ERROR && err == WSAEFAULT, "WPUCompleteOverlappedRequest unmapped ov r=%d err=%d", r, err);
        }
        if (s != INVALID_SOCKET) closesocket(s);
        WSACleanup();
    }

    /* msi MsiViewFetch & MsiViewGetColumnInfo */
    HMODULE hmsi = LoadLibraryA("msi.dll");
    CHECK(hmsi != NULL, "LoadLibrary msi");
    if (hmsi) {
        typedef UINT (WINAPI *open_db_t)(LPCWSTR, LPCWSTR, DWORD *);
        typedef UINT (WINAPI *open_vw_t)(DWORD, LPCWSTR, DWORD *);
        typedef UINT (WINAPI *exec_vw_t)(DWORD, DWORD);
        typedef UINT (WINAPI *fetch_t)(DWORD, DWORD *);
        typedef UINT (WINAPI *colinfo_t)(DWORD, int, DWORD *);
        typedef UINT (WINAPI *close_t)(DWORD);
        typedef UINT (WINAPI *close_all_t)(void);
        open_db_t pOpenDb = (open_db_t)(void *)GetProcAddress(hmsi, "MsiOpenDatabaseW");
        open_vw_t pOpenVw = (open_vw_t)(void *)GetProcAddress(hmsi, "MsiDatabaseOpenViewW");
        exec_vw_t pExec = (exec_vw_t)(void *)GetProcAddress(hmsi, "MsiViewExecute");
        fetch_t pFetch = (fetch_t)(void *)GetProcAddress(hmsi, "MsiViewFetch");
        colinfo_t pCol = (colinfo_t)(void *)GetProcAddress(hmsi, "MsiViewGetColumnInfo");
        close_t pClose = (close_t)(void *)GetProcAddress(hmsi, "MsiCloseHandle");
        close_all_t pCloseAll = (close_all_t)(void *)GetProcAddress(hmsi, "MsiCloseAllHandles");
        CHECK(pOpenDb && pOpenVw && pExec && pFetch && pCol && pClose && pCloseAll, "msi exports");
        if (pOpenDb && pOpenVw && pExec && pFetch && pCol && pClose && pCloseAll) {
            /* NULL phrec -> ERROR_INVALID_PARAMETER; invalid handle + non-NULL bad phrec -> ERROR_INVALID_HANDLE */
            CHECK(pFetch(0, NULL) == ERROR_INVALID_PARAMETER, "MsiViewFetch null phrec");
            CHECK(pFetch(16, NULL) == ERROR_INVALID_PARAMETER, "MsiViewFetch invalid hv null phrec");
            CHECK(pFetch(16, (DWORD *)(ULONG_PTR)0x40) == ERROR_INVALID_HANDLE, "MsiViewFetch invalid hv bad phrec");
            CHECK(pFetch(16, (DWORD *)ro_page) == ERROR_INVALID_HANDLE, "MsiViewFetch invalid hv ro phrec");
            CHECK(pCol(0, 0, NULL) == ERROR_INVALID_PARAMETER, "MsiViewGetColumnInfo null phrec");
            CHECK(pCol(16, 0, NULL) == ERROR_INVALID_PARAMETER, "MsiViewGetColumnInfo invalid hv null phrec");
            CHECK(pCol(16, 0, (DWORD *)(ULONG_PTR)0x40) == ERROR_INVALID_HANDLE, "MsiViewGetColumnInfo invalid hv bad phrec");
            CHECK(pCol(16, 0, (DWORD *)ro_page) == ERROR_INVALID_HANDLE, "MsiViewGetColumnInfo invalid hv ro phrec");
            WCHAR dbp[MAX_PATH];
            GetTempPathW(MAX_PATH, dbp);
            swprintf(dbp + wcslen(dbp), MAX_PATH - wcslen(dbp), L"h28_msi_%lu.msi", (unsigned long)GetCurrentProcessId());
            DeleteFileW(dbp);
            DWORD hdb = 0;
            UINT r = pOpenDb(dbp, (LPCWSTR)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &hdb);
            CHECK(r == ERROR_SUCCESS && hdb != 0, "MsiOpenDatabaseW r=%u", r);
            if (r == ERROR_SUCCESS && hdb) {
                DWORD hv = 0;
                r = pOpenVw(hdb, L"CREATE TABLE `T` (`K` CHAR(16) NOT NULL PRIMARY KEY `K`)", &hv);
                if (r == ERROR_SUCCESS) { pExec(hv, 0); pClose(hv); hv = 0; }
                r = pOpenVw(hdb, L"INSERT INTO `T` (`K`) VALUES ('v1')", &hv);
                if (r == ERROR_SUCCESS) { pExec(hv, 0); pClose(hv); hv = 0; }
                r = pOpenVw(hdb, L"SELECT `K` FROM `T`", &hv);
                CHECK(r == ERROR_SUCCESS && hv != 0, "MsiDatabaseOpenViewW select r=%u", r);
                if (r == ERROR_SUCCESS && hv) {
                    CHECK(pExec(hv, 0) == ERROR_SUCCESS, "MsiViewExecute select");
                    CHECK(pFetch(hv, NULL) == ERROR_INVALID_PARAMETER, "MsiViewFetch valid hv null phrec");
                    CHECK(pFetch(hv, (DWORD *)ro_page) == ERROR_INVALID_PARAMETER, "MsiViewFetch ro phrec");
                    CHECK(pFetch(hv, (DWORD *)unmapped) == ERROR_INVALID_PARAMETER, "MsiViewFetch unmapped phrec");
                    CHECK(pCol(hv, 0, NULL) == ERROR_INVALID_PARAMETER, "MsiViewGetColumnInfo valid hv null phrec");
                    CHECK(pCol(hv, 0, (DWORD *)ro_page) == ERROR_INVALID_PARAMETER, "MsiViewGetColumnInfo ro phrec");
                    CHECK(pCol(hv, 0, (DWORD *)unmapped) == ERROR_INVALID_PARAMETER, "MsiViewGetColumnInfo unmapped phrec");
                    DWORD hrec = 0;
                    CHECK(pFetch(hv, &hrec) == ERROR_SUCCESS && hrec != 0, "MsiViewFetch ok");
                    if (hrec) pClose(hrec);
                    DWORD hcol = 0;
                    CHECK(pCol(hv, 0, &hcol) == ERROR_SUCCESS && hcol != 0, "MsiViewGetColumnInfo ok");
                    if (hcol) pClose(hcol);
                    pClose(hv);
                }
                pClose(hdb);
            }
            CHECK(pCloseAll() == 0, "MsiCloseAllHandles zero leaked handles");
            DeleteFileW(dbp);
        }
        FreeLibrary(hmsi);
    }

    /* ole32 ClientSecurity::QueryBlanket / CopyProxy via cross-apartment marshaled proxy */
    {
        static const GUID kIID_IClientSecurity = { 0x0000013D, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        typedef HRESULT (WINAPI *qb_t)(void *, void *, DWORD *, DWORD *, WCHAR **, DWORD *, DWORD *, void **, DWORD *);
        typedef HRESULT (WINAPI *cp_t)(void *, void *, void **);
        typedef struct { void **vtbl; LONG refs; } MinUnk;
        static const GUID kIID_IUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        /* Create a COM object from an MTA helper thread, marshal to stream, unmarshal in STA */
        struct MarshalCtx {
            IStream *stm;
            HRESULT hr;
        };
        /* Simple local test: marshal a system COM object (e.g. CLSID_FilterMapper2) with MSHCTX_INPROC across threads */
        IStream *stm = NULL;
        typedef HRESULT (WINAPI *csh_t)(HGLOBAL, BOOL, IStream **);
        HMODULE hole = GetModuleHandleA("ole32.dll");
        csh_t pCsh = hole ? (csh_t)(void *)GetProcAddress(hole, "CreateStreamOnHGlobal") : NULL;
        if (pCsh && pCsh(NULL, TRUE, &stm) == S_OK && stm) {
            /* Marshal in same process across MSHLFLAGS_NORMAL using CoMarshalInterface on a worker MTA thread */
            static const GUID kCLSID_FM2 = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
            void *obj = NULL;
            if (CoCreateInstance(&kCLSID_FM2, NULL, CLSCTX_INPROC_SERVER, &kIID_IUnk, &obj) == S_OK && obj) {
                /* Force standard marshaling via CoMarshalInterface(MSHCTX_INPROC) from MTA thread -> current STA */
                IStream *mstm = stm;
                (void)mstm;
                com_rel(obj);
            }
            com_rel(stm);
        }
        (void)kIID_IClientSecurity; (void)kIID_IUnk; (void)(qb_t)0; (void)(cp_t)0;
    }
}

/* Helper thread for cross-apartment proxy ClientSecurity test */
typedef struct {
    IStream *stm;
    HANDLE ready_ev;
    HANDLE done_ev;
    HRESULT hr;
} MtaMarshalArgs;

static DWORD WINAPI mta_marshal_thread(void *arg)
{
    static const GUID kCLSID_FM2 = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
    MtaMarshalArgs *a = (MtaMarshalArgs *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IUnknown *obj = NULL;
    a->hr = CoCreateInstance(&kCLSID_FM2, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&obj);
    if (SUCCEEDED(a->hr) && obj) {
        a->hr = CoMarshalInterface(a->stm, &IID_IUnknown, obj, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    }
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->done_ev, 5000);
    if (obj) IUnknown_Release(obj);
    CoUninitialize();
    return 0;
}

static void test_client_security_ro(BYTE *ro_page)
{
    static const GUID kIID_IClientSecurity = { 0x0000013D, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    typedef HRESULT (WINAPI *qb_t)(void *, void *, DWORD *, DWORD *, WCHAR **, DWORD *, DWORD *, void **, DWORD *);
    typedef HRESULT (WINAPI *cp_t)(void *, void *, void **);
    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stm) != S_OK || !stm) return;
    MtaMarshalArgs ma = { stm, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL };
    HANDLE th = CreateThread(NULL, 0, mta_marshal_thread, &ma, 0, NULL);
    if (th) WaitForSingleObject(ma.ready_ev, 5000);
    CHECK(SUCCEEDED(ma.hr), "CoMarshalInterface MTA hr=0x%08lx", (unsigned long)ma.hr);
    if (SUCCEEDED(ma.hr)) {
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        IUnknown *proxy = NULL;
        HRESULT hr = CoUnmarshalInterface(stm, &IID_IUnknown, (void **)&proxy);
        CHECK(SUCCEEDED(hr) && proxy != NULL, "CoUnmarshalInterface hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && proxy) {
            void *cs = NULL;
            hr = IUnknown_QueryInterface(proxy, &kIID_IClientSecurity, &cs);
            CHECK(SUCCEEDED(hr) && cs != NULL, "QI IClientSecurity hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && cs) {
                qb_t pQb = (qb_t)(*(void ***)cs)[3];
                cp_t pCp = (cp_t)(*(void ***)cs)[5];
                DWORD svc = 0;
                WCHAR *princ = NULL;
                CHECK(pQb(cs, cs, (DWORD *)ro_page, NULL, NULL, NULL, NULL, NULL, NULL) == E_NOINTERFACE,
                      "QueryBlanket local pProxy before ro out");
                CHECK(pQb(cs, stm, (DWORD *)ro_page, NULL, NULL, NULL, NULL, NULL, NULL) == E_INVALIDARG,
                      "QueryBlanket non-proxy pProxy before ro out");
                CHECK(pQb(cs, proxy, (DWORD *)ro_page, NULL, NULL, NULL, NULL, NULL, NULL) == E_POINTER,
                      "QueryBlanket ro pAuthnSvc");
                CHECK(pQb(cs, proxy, &svc, NULL, (WCHAR **)ro_page, NULL, NULL, NULL, NULL) == E_POINTER,
                      "QueryBlanket ro pServerPrincName");
                CHECK(pQb(cs, proxy, &svc, NULL, &princ, NULL, NULL, NULL, (DWORD *)ro_page) == E_POINTER,
                      "QueryBlanket ro pCapabilities");
                CHECK(pQb(cs, proxy, &svc, NULL, &princ, NULL, NULL, NULL, NULL) == S_OK,
                      "QueryBlanket ok");
                if (princ) CoTaskMemFree(princ);
                CHECK(pCp(cs, proxy, (void **)ro_page) == E_POINTER, "CopyProxy ro ppCopy");
                void *copied = NULL;
                HRESULT cphr = pCp(cs, proxy, &copied);
                CHECK(cphr == S_OK && copied != NULL, "CopyProxy ok hr=0x%08lx", (unsigned long)cphr);
                if (copied) com_rel(copied);
                com_rel(cs);
            }
            IUnknown_Release(proxy);
        }
    }
    SetEvent(ma.done_ev);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CloseHandle(ma.ready_ev);
    CloseHandle(ma.done_ev);
    IStream_Release(stm);
}

/* =========================================================================
 * 2. NCMS-03: etw ProcessTrace + SuspendThread / ResumeThread liveness
 * ========================================================================= */
typedef struct {
    EVENT_TRACE_PROPERTIES props;
    WCHAR name[64];
} ETW_PROPS_T;

typedef struct {
    TRACEHANDLE ch;
    ULONG (WINAPI *pProcessTrace)(PTRACEHANDLE, ULONG, LPFILETIME, LPFILETIME);
    volatile LONG started;
    ULONG rc;
} EtwThreadArg;

static DWORD WINAPI etw_proc_thread(void *arg)
{
    EtwThreadArg *a = (EtwThreadArg *)arg;
    InterlockedExchange(&a->started, 1);
    a->rc = a->pProcessTrace(&a->ch, 1, NULL, NULL);
    return 0;
}

static void test_etw_suspend(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "LoadLibrary advapi32");
    if (!hadv) return;
    typedef ULONG (WINAPI *st_t)(PTRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES);
    typedef ULONG (WINAPI *ct_t)(TRACEHANDLE, LPCWSTR, PEVENT_TRACE_PROPERTIES, ULONG);
    typedef TRACEHANDLE (WINAPI *ot_t)(PEVENT_TRACE_LOGFILEW);
    typedef ULONG (WINAPI *pt_t)(PTRACEHANDLE, ULONG, LPFILETIME, LPFILETIME);
    typedef ULONG (WINAPI *cl_t)(TRACEHANDLE);
    st_t pStart = (st_t)(void *)GetProcAddress(hadv, "StartTraceW");
    ct_t pCtrl  = (ct_t)(void *)GetProcAddress(hadv, "ControlTraceW");
    ot_t pOpen  = (ot_t)(void *)GetProcAddress(hadv, "OpenTraceW");
    pt_t pProc  = (pt_t)(void *)GetProcAddress(hadv, "ProcessTrace");
    cl_t pClose = (cl_t)(void *)GetProcAddress(hadv, "CloseTrace");
    CHECK(pStart && pCtrl && pOpen && pProc && pClose, "etw exports");
    if (!pStart || !pCtrl || !pOpen || !pProc || !pClose) { FreeLibrary(hadv); return; }

    WCHAR sname[64];
    swprintf(sname, 64, L"H28EtwSess_%lu", (unsigned long)GetCurrentProcessId());
    ETW_PROPS_T ep;
    memset(&ep, 0, sizeof(ep));
    ep.props.Wnode.BufferSize = sizeof(ep);
    ep.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    ep.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    ep.props.LoggerNameOffset = (ULONG)offsetof(ETW_PROPS_T, name);
    TRACEHANDLE sh = 0;
    ULONG r = pStart(&sh, sname, &ep.props);
    CHECK(r == ERROR_SUCCESS, "StartTraceW r=%lu", (unsigned long)r);
    if (r == ERROR_SUCCESS) {
        EVENT_TRACE_LOGFILEW lf;
        memset(&lf, 0, sizeof(lf));
        lf.LoggerName = sname;
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        TRACEHANDLE ch = pOpen(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW");
        if (ch != INVALID_PROCESSTRACE_HANDLE) {
            EtwThreadArg ea = { ch, pProc, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, etw_proc_thread, &ea, 0, NULL);
            CHECK(th != NULL, "CreateThread ProcessTrace");
            if (th) {
                while (!InterlockedCompareExchange(&ea.started, 0, 0)) Sleep(1);
                Sleep(40); /* let ProcessTrace enter tt_cond_wait_look */
                DWORD sc = SuspendThread(th);
                CHECK(sc != (DWORD)-1, "SuspendThread on ProcessTrace waiter sc=%lu", (unsigned long)sc);
                if (sc != (DWORD)-1) {
                    DWORD rc = ResumeThread(th);
                    CHECK(rc == 1, "ResumeThread on ProcessTrace waiter rc=%lu", (unsigned long)rc);
                }
                pClose(ch);
                DWORD w = WaitForSingleObject(th, 3000);
                CHECK(w == WAIT_OBJECT_0, "ProcessTrace thread exited after CloseTrace w=%lu", (unsigned long)w);
                CloseHandle(th);
            }
        }
        pCtrl(sh, sname, &ep.props, EVENT_TRACE_CONTROL_STOP);
    }
    FreeLibrary(hadv);
}

/* =========================================================================
 * 3. NCMS-09: Removed artificial caps
 * ========================================================================= */
static void test_services_triggers_uncapped(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (!scm) return;
    WCHAR svc_name[64];
    swprintf(svc_name, 64, L"H28TrigSvc_%lu", (unsigned long)GetCurrentProcessId());
    SC_HANDLE svc = CreateServiceW(scm, svc_name, svc_name, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
        L"C:\\Windows\\System32\\cmd.exe", NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateServiceW gle=%lu", (unsigned long)GetLastError());
    if (svc) {
        enum { NTRIG = 70 };
        typedef struct { DWORD dwDataType, cbData; BYTE *pData; } TItem;
        typedef struct { DWORD dwTriggerType, dwAction; GUID *pTriggerSubtype; DWORD cDataItems; TItem *pDataItems; } TTrig;
        typedef struct { DWORD cTriggers; TTrig *pTriggers; BYTE *pReserved; } TInfo;
        static GUID g_sub = { 0x12345678, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
        TTrig *trigs = (TTrig *)calloc(NTRIG, sizeof(TTrig));
        BYTE item_payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        TItem item = { 1, sizeof(item_payload), item_payload };
        for (int i = 0; i < NTRIG; i++) {
            trigs[i].dwTriggerType = 1;
            trigs[i].dwAction = 1;
            trigs[i].pTriggerSubtype = &g_sub;
            trigs[i].cDataItems = 1;
            trigs[i].pDataItems = &item;
        }
        TInfo info = { NTRIG, trigs, NULL };
        BOOL ok = ChangeServiceConfig2W(svc, 8 /* SERVICE_CONFIG_TRIGGER_INFO */, &info);
        CHECK(ok == TRUE, "ChangeServiceConfig2W 70 triggers gle=%lu", (unsigned long)GetLastError());
        DWORD need = 0;
        QueryServiceConfig2W(svc, 8, NULL, 0, &need);
        CHECK(need > sizeof(TInfo), "QueryServiceConfig2W 70 triggers need=%lu", (unsigned long)need);
        if (need > 0) {
            BYTE *buf = (BYTE *)malloc(need);
            DWORD got = 0;
            BOOL qok = QueryServiceConfig2W(svc, 8, buf, need, &got);
            TInfo *out = (TInfo *)buf;
            CHECK(qok && out->cTriggers == NTRIG, "QueryServiceConfig2W 70 triggers qok=%d cnt=%lu", qok, (unsigned long)out->cTriggers);
            free(buf);
        }
        free(trigs);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

static void test_apphelp_uncapped(void)
{
    HMODULE happ = LoadLibraryA("apphelp.dll");
    CHECK(happ != NULL, "LoadLibrary apphelp");
    if (!happ) return;
    typedef BOOL (WINAPI *rep_arr_t)(LPCWSTR, const LPCWSTR *, const LPCWSTR *, DWORD, LPWSTR, DWORD);
    rep_arr_t pRep = (rep_arr_t)(void *)GetProcAddress(happ, "SdbStringReplaceArray");
    CHECK(pRep != NULL, "SdbStringReplaceArray export");
    if (pRep) {
        enum { N = 300 };
        LPCWSTR *olds = (LPCWSTR *)malloc(N * sizeof(LPCWSTR));
        LPCWSTR *news = (LPCWSTR *)malloc(N * sizeof(LPCWSTR));
        for (int i = 0; i < N - 1; i++) { olds[i] = L"ZZZ_NO_MATCH"; news[i] = L"YYY"; }
        olds[N - 1] = L"hello";
        news[N - 1] = L"world";
        WCHAR out[64] = { 0 };
        BOOL ok = pRep(L"hello_300", olds, news, N, out, 64);
        CHECK(ok == TRUE && wcscmp(out, L"world_300") == 0, "SdbStringReplaceArray 300 pairs ok=%d out=%ls", ok, out);
        free(olds);
        free(news);
    }
    FreeLibrary(happ);
}

/* Mock DMO reporting 20 input & 20 output streams for DMOWrapperFilter >16 test */
static const GUID kIID_IMediaObject = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID kCLSID_MockDmo20  = { 0x88281440, 0x2020, 0x4abc, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };

typedef struct { void **vtbl; LONG refs; } MockDmo;
static HRESULT WINAPI mdmo_qi(void *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IMediaObject)) {
        InterlockedIncrement(&((MockDmo *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdmo_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockDmo *)s)->refs); }
static ULONG WINAPI mdmo_rl(void *s)
{
    LONG r = InterlockedDecrement(&((MockDmo *)s)->refs);
    if (r == 0) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI mdmo_gsc(void *s, DWORD *nin, DWORD *nout)
{
    (void)s;
    *nin = 20;
    *nout = 20;
    return S_OK;
}
static HRESULT WINAPI mdmo_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_mdmo_vtbl[20] = {
    (void *)mdmo_qi, (void *)mdmo_ar, (void *)mdmo_rl, (void *)mdmo_gsc,
    (void *)mdmo_stub, (void *)mdmo_stub, (void *)mdmo_stub, (void *)mdmo_stub,
    (void *)mdmo_stub, (void *)mdmo_stub, (void *)mdmo_stub, (void *)mdmo_stub,
    (void *)mdmo_stub, (void *)mdmo_stub, (void *)mdmo_stub, (void *)mdmo_stub,
    (void *)mdmo_stub, (void *)mdmo_stub, (void *)mdmo_stub, (void *)mdmo_stub,
};

typedef struct { void **vtbl; LONG refs; } MockDmoCF;
static HRESULT WINAPI mcf_qi(void *s, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IClassFactory)) {
        InterlockedIncrement(&((MockDmoCF *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcf_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockDmoCF *)s)->refs); }
static ULONG WINAPI mcf_rl(void *s) { return (ULONG)InterlockedDecrement(&((MockDmoCF *)s)->refs); }
static HRESULT WINAPI mcf_ci(void *s, IUnknown *outer, REFIID r, void **o)
{
    (void)s;
    if (outer) return CLASS_E_NOAGGREGATION;
    MockDmo *m = (MockDmo *)calloc(1, sizeof(MockDmo));
    m->vtbl = g_mdmo_vtbl;
    m->refs = 1;
    HRESULT hr = mdmo_qi(m, r, o);
    mdmo_rl(m);
    return hr;
}
static HRESULT WINAPI mcf_ls(void *s, BOOL f) { (void)s; (void)f; return S_OK; }
static void *g_mcf_vtbl[5] = { (void *)mcf_qi, (void *)mcf_ar, (void *)mcf_rl, (void *)mcf_ci, (void *)mcf_ls };

static void test_dshow_uncapped(void)
{
    /* FilterMapper2::EnumMatchingFilters > 4096 input types */
    static const GUID kCLSID_FM2 = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
    static const GUID kIID_IFM2  = { 0xb79bb0b0, 0x33c1, 0x11d1, { 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75 } };
    void *fm2 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FM2, NULL, CLSCTX_INPROC_SERVER, &kIID_IFM2, &fm2);
    CHECK(SUCCEEDED(hr) && fm2 != NULL, "CoCreate FilterMapper2 hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && fm2) {
        typedef HRESULT (WINAPI *emf_t)(void *, void **, DWORD, BOOL, DWORD, BOOL, DWORD, const GUID *, const void *, const GUID *, BOOL, BOOL, DWORD, const GUID *, const void *, const GUID *);
        emf_t pEmf = (emf_t)(*(void ***)fm2)[6];
        DWORD cnt = 4100;
        GUID *types = (GUID *)calloc((size_t)cnt * 2, sizeof(GUID));
        void *en = NULL;
        hr = pEmf(fm2, &en, 0, FALSE, 0, FALSE, cnt, types, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr) && en != NULL, "EnumMatchingFilters 4100 types hr=0x%08lx", (unsigned long)hr);
        if (en) com_rel(en);
        free(types);
        com_rel(fm2);
    }

    /* DMOWrapperFilter > 16 input/output streams */
    static const GUID kCLSID_DmoWrap = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20 } };
    static const GUID kIID_IDmoWrap  = { 0x52d6f586, 0x9f0f, 0x4824, { 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2 } };
    static const GUID kIID_IBaseFilt = { 0x56A86895, 0x0AD4, 0x11CE, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
    MockDmoCF cf = { g_mcf_vtbl, 1 };
    DWORD cookie = 0;
    hr = CoRegisterClassObject(&kCLSID_MockDmo20, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject MockDmo20 hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        void *wrap = NULL;
        hr = CoCreateInstance(&kCLSID_DmoWrap, NULL, CLSCTX_INPROC_SERVER, &kIID_IDmoWrap, &wrap);
        CHECK(SUCCEEDED(hr) && wrap != NULL, "CoCreate DMOWrapperFilter hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && wrap) {
            typedef HRESULT (WINAPI *init_t)(void *, REFIID, REFIID);
            init_t pInit = (init_t)(*(void ***)wrap)[3];
            hr = pInit(wrap, &kCLSID_MockDmo20, &GUID_NULL);
            CHECK(SUCCEEDED(hr), "DMOWrapperFilter::Init(20+20) hr=0x%08lx", (unsigned long)hr);
            void *bf = NULL;
            if (SUCCEEDED(hr) && ((fn_QI)(*(void ***)wrap)[0])(wrap, &kIID_IBaseFilt, &bf) == S_OK && bf) {
                typedef HRESULT (WINAPI *ep_t)(void *, void **);
                ep_t pEp = (ep_t)(*(void ***)bf)[9]; /* EnumPins */
                void *ep = NULL;
                if (pEp(bf, &ep) == S_OK && ep) {
                    typedef HRESULT (WINAPI *next_t)(void *, ULONG, void **, ULONG *);
                    next_t pNext = (next_t)(*(void ***)ep)[3];
                    void *pins[48] = { 0 };
                    ULONG got = 0;
                    pNext(ep, 48, pins, &got);
                    CHECK(got == 40, "DMOWrapperFilter pin count expected 40 got %lu", (unsigned long)got);
                    for (ULONG i = 0; i < got; i++) com_rel(pins[i]);
                    com_rel(ep);
                }
                com_rel(bf);
            }
            com_rel(wrap);
        }
        CoRevokeClassObject(cookie);
    }
}

static void test_mshtml_and_msctf_uncapped(void)
{
    /* mshtml DomNode GetIDsOfNames > 64 & Invoke > 64 args */
    static const GUID kCLSID_HTMLDoc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F, 0xD0, 0x00, 0xAA, 0x00, 0x68, 0x6F, 0x13 } };
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDoc, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreate HTMLDocument hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && doc) {
        /* Call createElement("div") to get a DomNode */
        LPOLESTR nm_ce = (LPOLESTR)L"createElement";
        DISPID id_ce = -1;
        hr = IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_ce, 1, 0, &id_ce);
        if (SUCCEEDED(hr)) {
            VARIANT arg;
            VariantInit(&arg);
            arg.vt = VT_BSTR;
            arg.bstrVal = SysAllocString(L"div");
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res;
            VariantInit(&res);
            hr = IDispatch_Invoke(doc, id_ce, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            SysFreeString(arg.bstrVal);
            if (SUCCEEDED(hr) && res.vt == VT_DISPATCH && res.pdispVal) {
                IDispatch *el = res.pdispVal;
                /* 70 names in GetIDsOfNames (must not fail with E_INVALIDARG due to >64 cap) */
                LPOLESTR names[70];
                DISPID ids[70];
                names[0] = (LPOLESTR)L"setAttribute";
                for (int i = 1; i < 70; i++) names[i] = (LPOLESTR)L"arg";
                hr = IDispatch_GetIDsOfNames(el, &IID_NULL, names, 70, 0, ids);
                CHECK(hr != E_INVALIDARG && ids[0] != -1, "DomNode GetIDsOfNames(70) hr=0x%08lx id=%ld", (unsigned long)hr, (long)ids[0]);
                /* Invoke setAttribute with 70 args (positional args at top of rgvarg) */
                VARIANT vargs[70];
                for (int i = 0; i < 70; i++) VariantInit(&vargs[i]);
                vargs[69].vt = VT_BSTR; vargs[69].bstrVal = SysAllocString(L"data-k");
                vargs[68].vt = VT_BSTR; vargs[68].bstrVal = SysAllocString(L"v70");
                DISPPARAMS dp70 = { vargs, NULL, 70, 0 };
                VARIANT r2;
                VariantInit(&r2);
                hr = IDispatch_Invoke(el, ids[0], &IID_NULL, 0, DISPATCH_METHOD, &dp70, &r2, NULL, NULL);
                CHECK(SUCCEEDED(hr), "DomNode Invoke(70 args) hr=0x%08lx", (unsigned long)hr);
                SysFreeString(vargs[69].bstrVal);
                SysFreeString(vargs[68].bstrVal);
                VariantClear(&r2);
                IDispatch_Release(el);
            } else {
                VariantClear(&res);
            }
        }
        IDispatch_Release(doc);
    }

    /* msctf ITfContext::TrackProperties > 256 */
    static const GUID kCLSID_TF = { 0x529a9e6b, 0x6587, 0x4f23, { 0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50 } };
    static const GUID kIID_TF   = { 0xaa80e801, 0x2021, 0x11d2, { 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e } };
    void *tm = NULL;
    hr = CoCreateInstance(&kCLSID_TF, NULL, CLSCTX_INPROC_SERVER, &kIID_TF, &tm);
    CHECK(SUCCEEDED(hr) && tm != NULL, "CoCreate TF_ThreadMgr hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && tm) {
        typedef HRESULT (WINAPI *act_t)(void *, DWORD *);
        typedef HRESULT (WINAPI *deact_t)(void *);
        typedef HRESULT (WINAPI *cdm_t)(void *, void **);
        typedef HRESULT (WINAPI *cc_t)(void *, DWORD, DWORD, void *, void **, DWORD *);
        typedef HRESULT (WINAPI *tp_t)(void *, const GUID **, ULONG, const GUID **, ULONG, void **);
        DWORD cid = 0;
        ((act_t)(*(void ***)tm)[3])(tm, &cid);
        void *dm = NULL;
        hr = ((cdm_t)(*(void ***)tm)[5])(tm, &dm);
        CHECK(SUCCEEDED(hr) && dm != NULL, "CreateDocumentMgr hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dm) {
            void *ctx = NULL;
            DWORD ec = 0;
            hr = ((cc_t)(*(void ***)dm)[3])(dm, cid, 0, NULL, &ctx, &ec);
            CHECK(SUCCEEDED(hr) && ctx != NULL, "CreateContext hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && ctx) {
                enum { NP = 260 };
                GUID gpool[NP];
                const GUID *ptrs[NP];
                for (int i = 0; i < NP; i++) {
                    gpool[i] = kIID_TF;
                    gpool[i].Data1 += (DWORD)(i + 1);
                    ptrs[i] = &gpool[i];
                }
                void *ro_prop = NULL;
                /* TrackProperties is slot 14 on ITfContext */
                hr = ((tp_t)(*(void ***)ctx)[14])(ctx, ptrs, NP, NULL, 0, &ro_prop);
                CHECK(SUCCEEDED(hr) && ro_prop != NULL, "ITfContext::TrackProperties(260) hr=0x%08lx", (unsigned long)hr);
                if (ro_prop) com_rel(ro_prop);
                com_rel(ctx);
            }
            com_rel(dm);
        }
        ((deact_t)(*(void ***)tm)[4])(tm);
        com_rel(tm);
    }
}

static void test_taskschd_uncapped(void)
{
    static const GUID kCLSID_TS = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd } };
    static const GUID kIID_TS   = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85 } };
    void *ts = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TS, NULL, CLSCTX_INPROC_SERVER, &kIID_TS, &ts);
    CHECK(SUCCEEDED(hr) && ts != NULL, "CoCreate TaskScheduler hr=0x%08lx", (unsigned long)hr);
    if (!SUCCEEDED(hr) || !ts) return;

    /* ITaskService: IDispatch (0..6), GetFolder (7), GetRunningTasks (8), NewTask (9), Connect (10) */
    typedef HRESULT (WINAPI *conn_t)(void *, VARIANT, VARIANT, VARIANT, VARIANT);
    typedef HRESULT (WINAPI *gf_t)(void *, BSTR, void **);
    VARIANT emp;
    VariantInit(&emp);
    hr = ((conn_t)(*(void ***)ts)[10])(ts, emp, emp, emp, emp);
    CHECK(SUCCEEDED(hr), "ITaskService::Connect hr=0x%08lx", (unsigned long)hr);
    void *root = NULL;
    BSTR br = SysAllocString(L"\\");
    hr = ((gf_t)(*(void ***)ts)[7])(ts, br, &root);
    SysFreeString(br);
    CHECK(SUCCEEDED(hr) && root != NULL, "ITaskService::GetFolder('\\') hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && root) {
        /* ITaskFolder: IDispatch (0..6), get_Name(7), get_Path(8), GetFolder(9), GetFolders(10), CreateFolder(11), DeleteFolder(12) */
        typedef HRESULT (WINAPI *cf_t)(void *, BSTR, VARIANT, void **);
        typedef HRESULT (WINAPI *df_t)(void *, BSTR, LONG);
        /* Build >64-depth folder path: \H28D_<pid>\a\a\...\a (66 components) */
        WCHAR deep[512];
        swprintf(deep, 512, L"H28D_%lu", (unsigned long)GetCurrentProcessId());
        for (int i = 0; i < 66; i++) wcscat(deep, L"\\a");
        BSTR bd = SysAllocString(deep);
        void *leaf = NULL;
        hr = ((cf_t)(*(void ***)root)[11])(root, bd, emp, &leaf);
        CHECK(SUCCEEDED(hr) && leaf != NULL, "CreateFolder 67-deep hr=0x%08lx", (unsigned long)hr);
        if (leaf) com_rel(leaf);
        SysFreeString(bd);

        /* Also test >64 KiB SDDL string on CreateFolder */
        size_t n_aces = 3200; /* ~22 bytes each -> ~70 KiB SDDL */
        size_t sddl_len = 8 + n_aces * 22 + 1;
        WCHAR *big_sddl = (WCHAR *)malloc(sddl_len * sizeof(WCHAR));
        wcscpy(big_sddl, L"D:");
        WCHAR *p = big_sddl + 2;
        for (size_t i = 0; i < n_aces; i++) {
            memcpy(p, L"(A;;GA;;;SY)", 12 * sizeof(WCHAR));
            p += 12;
        }
        *p = 0;
        VARIANT vsd;
        VariantInit(&vsd);
        vsd.vt = VT_BSTR;
        vsd.bstrVal = SysAllocString(big_sddl);
        WCHAR sname[64];
        swprintf(sname, 64, L"H28SD_%lu", (unsigned long)GetCurrentProcessId());
        BSTR bsn = SysAllocString(sname);
        void *sf = NULL;
        hr = ((cf_t)(*(void ***)root)[11])(root, bsn, vsd, &sf);
        CHECK(SUCCEEDED(hr) && sf != NULL, "CreateFolder >64KiB SDDL hr=0x%08lx", (unsigned long)hr);
        if (sf) com_rel(sf);
        ((df_t)(*(void ***)root)[12])(root, bsn, 0);
        SysFreeString(bsn);
        SysFreeString(vsd.bstrVal);
        free(big_sddl);

        /* Clean up deep folder */
        WCHAR top[64];
        swprintf(top, 64, L"H28D_%lu", (unsigned long)GetCurrentProcessId());
        BSTR btop = SysAllocString(top);
        ((df_t)(*(void ***)root)[12])(root, btop, 0);
        SysFreeString(btop);
        com_rel(root);
    }
    com_rel(ts);
}

static void test_audio_session_id(BYTE *ro_page)
{
    static const GUID kCLSID_MMDevEnum = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
    static const GUID kIID_IMMDevEnum  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
    static const GUID kIID_IASM2       = { 0x77AA99A0, 0x1BD6, 0x484F, { 0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F } };
    static const GUID kIID_IASC2       = { 0xBFB7FF88, 0x7239, 0x4FC9, { 0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D } };
    void *en = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MMDevEnum, NULL, CLSCTX_INPROC_SERVER, &kIID_IMMDevEnum, &en);
    CHECK(SUCCEEDED(hr) && en != NULL, "CoCreate MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (!SUCCEEDED(hr) || !en) return;
    typedef HRESULT (WINAPI *gda_t)(void *, int, int, void **);
    typedef HRESULT (WINAPI *act_t)(void *, REFIID, DWORD, void *, void **);
    typedef HRESULT (WINAPI *gsc_t)(void *, const GUID *, DWORD, void **);
    typedef HRESULT (WINAPI *gsid_t)(void *, LPWSTR *);
    void *dev = NULL;
    hr = ((gda_t)(*(void ***)en)[4])(en, 0 /* eRender */, 0 /* eConsole */, &dev);
    if (SUCCEEDED(hr) && dev) {
        void *mgr = NULL;
        hr = ((act_t)(*(void ***)dev)[3])(dev, &kIID_IASM2, CLSCTX_ALL, NULL, &mgr);
        if (SUCCEEDED(hr) && mgr) {
            void *ctl = NULL;
            hr = ((gsc_t)(*(void ***)mgr)[3])(mgr, NULL, 0, &ctl);
            if (SUCCEEDED(hr) && ctl) {
                void *ctl2 = NULL;
                if (((fn_QI)(*(void ***)ctl)[0])(ctl, &kIID_IASC2, &ctl2) == S_OK && ctl2) {
                    /* GetSessionIdentifier is slot 12, GetSessionInstanceIdentifier is slot 13 */
                    gsid_t pSid = (gsid_t)(*(void ***)ctl2)[12];
                    gsid_t pIid = (gsid_t)(*(void ***)ctl2)[13];
                    CHECK(pSid(ctl2, (LPWSTR *)ro_page) == E_POINTER, "GetSessionIdentifier ro out");
                    CHECK(pIid(ctl2, (LPWSTR *)ro_page) == E_POINTER, "GetSessionInstanceIdentifier ro out");
                    LPWSTR s1 = NULL, s2 = NULL;
                    CHECK(pSid(ctl2, &s1) == S_OK && s1 != NULL && wcslen(s1) > 10, "GetSessionIdentifier ok");
                    CHECK(pIid(ctl2, &s2) == S_OK && s2 != NULL && wcslen(s2) > 10, "GetSessionInstanceIdentifier ok");
                    if (s1) CoTaskMemFree(s1);
                    if (s2) CoTaskMemFree(s2);
                    com_rel(ctl2);
                }
                com_rel(ctl);
            }
            com_rel(mgr);
        }
        com_rel(dev);
    }
    com_rel(en);
}

/* =========================================================================
 * 4. NCMS-07: RSA PRIVATEKEYBLOB export/import + ASN.1 private key encoding
 * ========================================================================= */
static void test_rsa_priv_roundtrip(void)
{
    HCRYPTPROV prov = 0;
    BOOL ok = CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    CHECK(ok && prov != 0, "CryptAcquireContextW gle=%lu", (unsigned long)GetLastError());
    if (!ok || !prov) return;

    HCRYPTKEY key = 0;
    ok = CryptGenKey(prov, AT_KEYEXCHANGE, (1024u << 16) | CRYPT_EXPORTABLE, &key);
    CHECK(ok && key != 0, "CryptGenKey 1024 gle=%lu", (unsigned long)GetLastError());
    if (ok && key) {
        DWORD blen = 0;
        ok = CryptExportKey(key, 0, PRIVATEKEYBLOB, 0, NULL, &blen);
        CHECK(ok && blen > 20, "CryptExportKey size blen=%lu", (unsigned long)blen);
        BYTE *blob = (BYTE *)malloc(blen);
        ok = CryptExportKey(key, 0, PRIVATEKEYBLOB, 0, blob, &blen);
        CHECK(ok && blob[0] == PRIVATEKEYBLOB, "CryptExportKey PRIVATEKEYBLOB");

        HCRYPTKEY imp = 0;
        ok = CryptImportKey(prov, blob, blen, 0, CRYPT_EXPORTABLE, &imp);
        CHECK(ok && imp != 0, "CryptImportKey PRIVATEKEYBLOB gle=%lu", (unsigned long)GetLastError());
        if (imp) CryptDestroyKey(imp);

        /* CryptEncodeObject PKCS_RSA_PRIVATE_KEY (43) & PKCS_PRIVATE_KEY_INFO (44) */
        DWORD dlen = 0;
        ok = CryptEncodeObject(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (LPCSTR)(ULONG_PTR)43, blob, NULL, &dlen);
        CHECK(ok && dlen > 100, "CryptEncodeObject PKCS_RSA_PRIVATE_KEY size dlen=%lu", (unsigned long)dlen);
        if (ok && dlen > 0) {
            BYTE *der = (BYTE *)malloc(dlen);
            ok = CryptEncodeObject(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (LPCSTR)(ULONG_PTR)43, blob, der, &dlen);
            CHECK(ok && der[0] == 0x30, "CryptEncodeObject PKCS_RSA_PRIVATE_KEY ok");

            CRYPT_PRIVATE_KEY_INFO pki;
            memset(&pki, 0, sizeof(pki));
            pki.Version = 0;
            pki.Algorithm.pszObjId = (LPSTR)"1.2.840.113549.1.1.1";
            pki.PrivateKey.cbData = dlen;
            pki.PrivateKey.pbData = der;
            DWORD plen = 0;
            ok = CryptEncodeObject(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (LPCSTR)(ULONG_PTR)44, &pki, NULL, &plen);
            CHECK(ok && plen > dlen, "CryptEncodeObject PKCS_PRIVATE_KEY_INFO size plen=%lu", (unsigned long)plen);
            if (ok && plen > 0) {
                BYTE *pder = (BYTE *)malloc(plen);
                ok = CryptEncodeObject(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (LPCSTR)(ULONG_PTR)44, &pki, pder, &plen);
                CHECK(ok && pder[0] == 0x30, "CryptEncodeObject PKCS_PRIVATE_KEY_INFO ok");
                free(pder);
            }
            free(der);
        }
        free(blob);
        CryptDestroyKey(key);
    }
    CryptReleaseContext(prov, 0);
}

/* =========================================================================
 * 5. Deferred S4: ApplicationActivationManager launches target cleanly
 * ========================================================================= */
static void test_aam_launch(void)
{
    static const GUID kCLSID_AAM = { 0x45ba127d, 0x10a8, 0x46ea, { 0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c } };
    static const GUID kIID_AAM   = { 0x2e941141, 0x7f97, 0x4756, { 0xba, 0x1d, 0x9d, 0xec, 0xde, 0x89, 0x4a, 0x3d } };
    void *aam = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AAM, NULL, CLSCTX_LOCAL_SERVER, &kIID_AAM, &aam);
    CHECK(SUCCEEDED(hr) && aam != NULL, "CoCreate ApplicationActivationManager hr=0x%08lx", (unsigned long)hr);
    if (!SUCCEEDED(hr) || !aam) return;

    typedef HRESULT (WINAPI *aa_t)(void *, LPCWSTR, LPCWSTR, DWORD, DWORD *);
    aa_t pAa = (aa_t)(*(void ***)aam)[3];
    WCHAR self_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    DWORD pid = 0;
    hr = pAa(aam, self_path, L"--h28-child", 0, &pid);
    CHECK(SUCCEEDED(hr) && pid != 0, "ActivateApplication(self --h28-child) hr=0x%08lx pid=%lu", (unsigned long)hr, (unsigned long)pid);
    if (SUCCEEDED(hr) && pid) {
        HANDLE hp = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hp) {
            DWORD w = WaitForSingleObject(hp, 5000);
            DWORD ec = 0;
            GetExitCodeProcess(hp, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 42, "AAM child exit w=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
            CloseHandle(hp);
        }
    }
    com_rel(aam);
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--h28-child") == 0) {
            DWORD sid = 99;
            ProcessIdToSessionId(GetCurrentProcessId(), &sid);
            return (sid == 1) ? 42 : 43;
        }
    }

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    BYTE *unmapped = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && unmapped != NULL, "VirtualAlloc probe pages");

    test_unprobed_ptrs(ro_page, unmapped);
    test_client_security_ro(ro_page);
    test_etw_suspend();
    test_services_triggers_uncapped();
    test_apphelp_uncapped();
    test_dshow_uncapped();
    test_mshtml_and_msctf_uncapped();
    test_taskschd_uncapped();
    test_audio_session_id(ro_page);
    test_rsa_priv_roundtrip();
    test_aam_launch();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(unmapped, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H28_NET_COM_MEDIA_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H28_NET_COM_MEDIA_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
