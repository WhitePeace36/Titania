/*
 * Focused dual-arch regression test for Bug Hunt 33 P1/P2/P3 fixes across:
 *   1. iphlpapi.cpp:
 *      - H33-AV-07: post-commit tt_poke + rollback on OpenCompartment, NotifyCompartmentChange,
 *        RegisterInterfaceTimestampConfigChange, GetFlVirtualInterfaceTable,
 *        InternalGetIPPhysicalInterfaceForDestination (RO/NOACCESS out-ptrs + valid lifecycle).
 *      - H33-CONT-15: concurrent GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL) exercising
 *        off-lock find_owners() snapshot refresh & lookup.
 *   2. wintrust_cat.cpp:
 *      - H33-AV-06 / H33-AV-07: CryptCATAdminAcquireContext / AcquireContext2 RO/NOACCESS
 *        out-ptr rollback + valid lifecycle, CryptCATAllocSortedMemberInfo bad pointer guard.
 *   3. advapi32_lsa_efs_safer.cpp:
 *      - H33-UNIFY-09: LSA account lifecycle exercising lsa_acct_ref copy/move/reset safety.
 *   4. mfplay.cpp:
 *      - H33-SC-09 (#2) + H33-CONT-16: MediaItem with 1100 streams (> old 1024 cap) accepts
 *        SetStreamSink(1050, ...), rejects 1100, rejects 0xFFFFFFFF OOM cleanly, and runs
 *        MediaItem live-set rwlock unwrap cleanly.
 *   5. d3drm.cpp:
 *      - H33-SC-09 (#10): 1200-deep scene graph (> old 1024 cap) preserves full world_matrix
 *        (LookAt direction) & grab_root_scene (GetSceneBackground / GetScene), rejects cycles,
 *        and SetVertices / SetNormals / AddTriangles handle overflow / invalid pointers cleanly.
 *   6. shfileinfo.cpp:
 *      - H33-SC-10 (#1, verified fixed on HEAD): >600-WCHAR env expansion in SHGetFileInfoW.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <d3drm.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <mfplay.h>
#include <shellapi.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page;
static void *g_noaccess_page;

/* ================================================================ 1. iphlpapi */
static void WINAPI dummy_comp_cb(void *a, void *b, DWORD c) { (void)a; (void)b; (void)c; }
static void WINAPI dummy_ts_cb(void *a) { (void)a; }

typedef DWORD (WINAPI *fn_get_ext_tcp_t)(void *, DWORD *, BOOL, ULONG, int, ULONG);
static fn_get_ext_tcp_t g_pGetExtTcp;
static volatile LONG g_tcp_worker_ok;
static USHORT g_listen_port;

static DWORD WINAPI tcp_owner_worker(void *arg)
{
    (void)arg;
    DWORD self = GetCurrentProcessId();
    int saw_self = 0;
    for (int iter = 0; iter < 6; iter++) {
        DWORD sz = 0;
        DWORD rc = g_pGetExtTcp(NULL, &sz, TRUE, AF_INET, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
        if (rc != ERROR_INSUFFICIENT_BUFFER || sz == 0) continue;
        BYTE *buf = (BYTE *)malloc(sz + 4096);
        if (!buf) continue;
        DWORD cap = sz + 4096;
        rc = g_pGetExtTcp(buf, &cap, TRUE, AF_INET, 5, 0);
        if (rc == NO_ERROR && cap >= sizeof(DWORD)) {
            DWORD count = *(DWORD *)buf;
            /* MIB_TCPROW_OWNER_PID: 6 DWORDs (24 bytes): state, laddr, lport, raddr, rport, pid */
            for (DWORD i = 0; i < count && 4 + (i + 1) * 24 <= cap; i++) {
                DWORD *row = (DWORD *)(buf + 4 + i * 24);
                USHORT lp = ntohs((USHORT)row[2]);
                if (lp == g_listen_port && row[5] == self) saw_self = 1;
            }
        }
        free(buf);
    }
    if (saw_self) InterlockedIncrement(&g_tcp_worker_ok);
    return 0;
}

static void test_iphlpapi(void)
{
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "LoadLibrary(iphlpapi.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *fn_open_comp)(const GUID *, HANDLE *);
    typedef DWORD (WINAPI *fn_close_comp)(HANDLE);
    typedef DWORD (WINAPI *fn_notify_comp)(void (WINAPI *)(void *, void *, DWORD), void *, BOOL, HANDLE *);
    typedef DWORD (WINAPI *fn_cancel_mib)(HANDLE);
    typedef DWORD (WINAPI *fn_reg_ts)(void (WINAPI *)(void *), void *, HANDLE *);
    typedef void  (WINAPI *fn_unreg_ts)(HANDLE);
    typedef DWORD (WINAPI *fn_get_fl_tbl)(USHORT, void **);
    typedef void  (WINAPI *fn_free_mib)(void *);
    typedef DWORD (WINAPI *fn_get_phys)(const void *, DWORD *, void **, void *, void *, void *, void *);
    typedef void  (WINAPI *fn_close_phys)(void *);

    fn_open_comp   pOpenComp  = (fn_open_comp)(void *)GetProcAddress(h, "OpenCompartment");
    fn_close_comp  pCloseComp = (fn_close_comp)(void *)GetProcAddress(h, "CloseCompartment");
    fn_notify_comp pNotComp   = (fn_notify_comp)(void *)GetProcAddress(h, "NotifyCompartmentChange");
    fn_cancel_mib  pCancelMib = (fn_cancel_mib)(void *)GetProcAddress(h, "CancelMibChangeNotify2");
    fn_reg_ts      pRegTs     = (fn_reg_ts)(void *)GetProcAddress(h, "RegisterInterfaceTimestampConfigChange");
    fn_unreg_ts    pUnregTs   = (fn_unreg_ts)(void *)GetProcAddress(h, "UnregisterInterfaceTimestampConfigChange");
    fn_get_fl_tbl  pGetFlTbl  = (fn_get_fl_tbl)(void *)GetProcAddress(h, "GetFlVirtualInterfaceTable");
    fn_free_mib    pFreeMib   = (fn_free_mib)(void *)GetProcAddress(h, "FreeMibTable");
    fn_get_phys    pGetPhys   = (fn_get_phys)(void *)GetProcAddress(h, "InternalGetIPPhysicalInterfaceForDestination");
    fn_close_phys  pClosePhys = (fn_close_phys)(void *)GetProcAddress(h, "CloseGetIPPhysicalInterfaceForDestination");
    g_pGetExtTcp = (fn_get_ext_tcp_t)(void *)GetProcAddress(h, "GetExtendedTcpTable");

    CHECK(pOpenComp && pCloseComp && pNotComp && pCancelMib && pRegTs && pUnregTs &&
          pGetFlTbl && pFreeMib && pGetPhys && pClosePhys && g_pGetExtTcp,
          "iphlpapi exports present");

    GUID g = { 0x11111111u, 0x2222u, 0x3333u, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
    if (pOpenComp && pCloseComp) {
        CHECK(pOpenComp(&g, (HANDLE *)g_ro_page) == ERROR_INVALID_PARAMETER, "OpenCompartment RO out");
        CHECK(pOpenComp(&g, (HANDLE *)g_noaccess_page) == ERROR_INVALID_PARAMETER, "OpenCompartment NOACCESS out");
        HANDLE ch = NULL;
        CHECK(pOpenComp(&g, &ch) == NO_ERROR && ch != NULL, "OpenCompartment valid");
        if (ch) {
            CHECK(pCloseComp(ch) == NO_ERROR, "CloseCompartment valid");
            CHECK(pCloseComp(ch) == ERROR_INVALID_HANDLE, "CloseCompartment double-close");
        }
    }
    if (pNotComp && pCancelMib) {
        CHECK(pNotComp(dummy_comp_cb, NULL, FALSE, (HANDLE *)g_ro_page) == ERROR_INVALID_PARAMETER, "NotifyCompartmentChange RO out");
        HANDLE nh = NULL;
        CHECK(pNotComp(dummy_comp_cb, NULL, FALSE, &nh) == NO_ERROR && nh != NULL, "NotifyCompartmentChange valid");
        if (nh) CHECK(pCancelMib(nh) == NO_ERROR, "CancelMibChangeNotify2 compartment");
    }
    if (pRegTs && pUnregTs) {
        CHECK(pRegTs(dummy_ts_cb, NULL, (HANDLE *)g_ro_page) == ERROR_INVALID_PARAMETER, "RegisterInterfaceTimestampConfigChange RO out");
        HANDLE th = NULL;
        CHECK(pRegTs(dummy_ts_cb, NULL, &th) == NO_ERROR && th != NULL, "RegisterInterfaceTimestampConfigChange valid");
        if (th) pUnregTs(th);
    }
    if (pGetFlTbl && pFreeMib) {
        CHECK(pGetFlTbl(AF_INET, (void **)g_ro_page) == ERROR_INVALID_PARAMETER, "GetFlVirtualInterfaceTable RO out");
        void *tbl = NULL;
        CHECK(pGetFlTbl(AF_INET, &tbl) == NO_ERROR && tbl != NULL, "GetFlVirtualInterfaceTable valid");
        if (tbl) pFreeMib(tbl);
    }
    if (pGetPhys && pClosePhys) {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof dst);
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(0x7F000001u);
        DWORD idx = 0;
        CHECK(pGetPhys(&dst, &idx, (void **)g_ro_page, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER,
              "InternalGetIPPhysicalInterfaceForDestination RO out");
        void *ph = NULL;
        DWORD rc = pGetPhys(&dst, &idx, &ph, NULL, NULL, NULL, NULL);
        CHECK(rc == NO_ERROR && ph != NULL, "InternalGetIPPhysicalInterfaceForDestination valid rc=%lu", (unsigned long)rc);
        if (ph) pClosePhys(ph);
    }

    /* H33-CONT-15: concurrent GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL) */
    HMODULE hws = LoadLibraryA("ws2_32.dll");
    if (hws && g_pGetExtTcp) {
        typedef int (WINAPI *fn_wsa_start)(WORD, WSADATA *);
        typedef int (WINAPI *fn_wsa_clean)(void);
        typedef SOCKET (WINAPI *fn_socket)(int, int, int);
        typedef int (WINAPI *fn_bind)(SOCKET, const struct sockaddr *, int);
        typedef int (WINAPI *fn_listen)(SOCKET, int);
        typedef int (WINAPI *fn_getsockname)(SOCKET, struct sockaddr *, int *);
        typedef int (WINAPI *fn_closesocket)(SOCKET);
        fn_wsa_start pStart = (fn_wsa_start)(void *)GetProcAddress(hws, "WSAStartup");
        fn_wsa_clean pClean = (fn_wsa_clean)(void *)GetProcAddress(hws, "WSACleanup");
        fn_socket pSock = (fn_socket)(void *)GetProcAddress(hws, "socket");
        fn_bind pBind = (fn_bind)(void *)GetProcAddress(hws, "bind");
        fn_listen pListen = (fn_listen)(void *)GetProcAddress(hws, "listen");
        fn_getsockname pGsn = (fn_getsockname)(void *)GetProcAddress(hws, "getsockname");
        fn_closesocket pClose = (fn_closesocket)(void *)GetProcAddress(hws, "closesocket");
        WSADATA wd;
        if (pStart && pStart(MAKEWORD(2, 2), &wd) == 0 && pSock && pBind && pListen && pGsn && pClose) {
            SOCKET s = pSock(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s != INVALID_SOCKET) {
                struct sockaddr_in sa;
                memset(&sa, 0, sizeof sa);
                sa.sin_family = AF_INET;
                sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                sa.sin_port = 0;
                int salen = sizeof sa;
                if (pBind(s, (struct sockaddr *)&sa, sizeof sa) == 0 &&
                    pListen(s, 4) == 0 &&
                    pGsn(s, (struct sockaddr *)&sa, &salen) == 0) {
                    g_listen_port = ntohs(sa.sin_port);
                    g_tcp_worker_ok = 0;
                    HANDLE ths[4];
                    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, tcp_owner_worker, NULL, 0, NULL);
                    WaitForMultipleObjects(4, ths, TRUE, 15000);
                    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
                    CHECK(g_tcp_worker_ok == 4, "concurrent GetExtendedTcpTable owners ok=%ld/4", (long)g_tcp_worker_ok);
                }
                pClose(s);
            }
            if (pClean) pClean();
        }
        FreeLibrary(hws);
    }
    FreeLibrary(h);
}

/* ================================================================ 2. wintrust_cat */
static void test_wintrust_cat(void)
{
    HMODULE h = LoadLibraryA("wintrust.dll");
    CHECK(h != NULL, "LoadLibrary(wintrust.dll)");
    if (!h) return;

    typedef BOOL (WINAPI *fn_acq)(void **, const GUID *, DWORD);
    typedef BOOL (WINAPI *fn_acq2)(void **, const GUID *, LPCWSTR, const void *, DWORD);
    typedef BOOL (WINAPI *fn_rel)(void *, DWORD);
    typedef HANDLE (WINAPI *fn_cat_open)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD);
    typedef BOOL (WINAPI *fn_cat_close)(HANDLE);
    typedef void *(WINAPI *fn_alloc_sorted)(HANDLE, LPWSTR);
    typedef void (WINAPI *fn_free_sorted)(HANDLE, void *);
    typedef BOOL (WINAPI *fn_is_cat)(HANDLE, LPWSTR);

    fn_acq  pAcq  = (fn_acq)(void *)GetProcAddress(h, "CryptCATAdminAcquireContext");
    fn_acq2 pAcq2 = (fn_acq2)(void *)GetProcAddress(h, "CryptCATAdminAcquireContext2");
    fn_rel  pRel  = (fn_rel)(void *)GetProcAddress(h, "CryptCATAdminReleaseContext");
    fn_cat_open pOpen = (fn_cat_open)(void *)GetProcAddress(h, "CryptCATOpen");
    fn_cat_close pClose = (fn_cat_close)(void *)GetProcAddress(h, "CryptCATClose");
    fn_alloc_sorted pAllocSorted = (fn_alloc_sorted)(void *)GetProcAddress(h, "CryptCATAllocSortedMemberInfo");
    fn_free_sorted pFreeSorted = (fn_free_sorted)(void *)GetProcAddress(h, "CryptCATFreeSortedMemberInfo");
    fn_is_cat pIsCat = (fn_is_cat)(void *)GetProcAddress(h, "IsCatalogFile");

    CHECK(pAcq && pAcq2 && pRel && pOpen && pClose && pAllocSorted && pFreeSorted && pIsCat,
          "wintrust catalog exports present");

    if (pAcq && pAcq2 && pRel) {
        SetLastError(0);
        CHECK(!pAcq((void **)g_ro_page, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptCATAdminAcquireContext RO out");
        SetLastError(0);
        CHECK(!pAcq((void **)g_noaccess_page, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptCATAdminAcquireContext NOACCESS out");
        SetLastError(0);
        CHECK(!pAcq2((void **)g_ro_page, NULL, L"SHA256", NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CryptCATAdminAcquireContext2 RO out");

        void *ctx1 = NULL, *ctx2 = NULL;
        CHECK(pAcq(&ctx1, NULL, 0) && ctx1 != NULL, "CryptCATAdminAcquireContext valid");
        CHECK(pAcq2(&ctx2, NULL, L"SHA256", NULL, 0) && ctx2 != NULL, "CryptCATAdminAcquireContext2 SHA256 valid");
        if (ctx1) CHECK(pRel(ctx1, 0), "CryptCATAdminReleaseContext 1");
        if (ctx2) CHECK(pRel(ctx2, 0), "CryptCATAdminReleaseContext 2");
    }

    if (pOpen && pClose && pAllocSorted && pIsCat) {
        WCHAR tdir[MAX_PATH], catpath[MAX_PATH];
        GetTempPathW(MAX_PATH, tdir);
        wsprintfW(catpath, L"%sh33_wt_%lu.cat", tdir, (unsigned long)GetCurrentProcessId());
        HANDLE hc = pOpen(catpath, 0x00000001 /* CRYPTCAT_OPEN_CREATENEW */, 0, 0x200, 0);
        CHECK(hc != NULL && hc != INVALID_HANDLE_VALUE, "CryptCATOpen CREATENEW");
        if (hc && hc != INVALID_HANDLE_VALUE) {
            SetLastError(0);
            CHECK(pAllocSorted(hc, (LPWSTR)g_noaccess_page) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
                  "CryptCATAllocSortedMemberInfo NOACCESS tag");
            CHECK(pClose(hc), "CryptCATClose");
        }
        /* Malformed / garbage file must not crash IsCatalogFile */
        HANDLE hf = CreateFileW(catpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const BYTE junk[16] = { 0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A };
            DWORD wr = 0;
            WriteFile(hf, junk, sizeof junk, &wr, NULL);
            CloseHandle(hf);
            CHECK(!pIsCat(INVALID_HANDLE_VALUE, catpath), "IsCatalogFile rejects malformed DER");
        }
        DeleteFileW(catpath);
    }
    FreeLibrary(h);
}

/* ================================================================ 3. advapi32_lsa_efs_safer */
typedef struct { WORD Length; WORD MaximumLength; PWSTR Buffer; } H33_LSA_US;
typedef struct { ULONG Length; PVOID Root; PVOID Name; ULONG Attrs; PVOID Sd; PVOID Qos; } H33_LSA_OA;

static void test_lsa_acct_ref(void)
{
    HMODULE h = LoadLibraryA("advapi32.dll");
    CHECK(h != NULL, "LoadLibrary(advapi32.dll)");
    if (!h) return;

    typedef LONG (WINAPI *fn_open_pol)(const H33_LSA_US *, H33_LSA_OA *, DWORD, HANDLE *);
    typedef LONG (WINAPI *fn_create_acct)(HANDLE, PSID, DWORD, HANDLE *);
    typedef LONG (WINAPI *fn_open_acct)(HANDLE, PSID, DWORD, HANDLE *);
    typedef LONG (WINAPI *fn_delete)(HANDLE);
    typedef LONG (WINAPI *fn_close)(HANDLE);

    fn_open_pol   pOpenPol  = (fn_open_pol)(void *)GetProcAddress(h, "LsaOpenPolicy");
    fn_create_acct pCrAcct  = (fn_create_acct)(void *)GetProcAddress(h, "LsaCreateAccount");
    fn_open_acct  pOpAcct   = (fn_open_acct)(void *)GetProcAddress(h, "LsaOpenAccount");
    fn_delete     pDelete   = (fn_delete)(void *)GetProcAddress(h, "LsaDelete");
    fn_close      pClose    = (fn_close)(void *)GetProcAddress(h, "LsaClose");

    CHECK(pOpenPol && pCrAcct && pOpAcct && pDelete && pClose, "LSA account exports present");
    if (!pOpenPol || !pCrAcct || !pOpAcct || !pDelete || !pClose) { FreeLibrary(h); return; }

    H33_LSA_OA oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;
    HANDLE pol = NULL;
    LONG st = pOpenPol(NULL, &oa, 0x000F0FFFu /* POLICY_ALL_ACCESS */, &pol);
    CHECK(st == 0 && pol != NULL, "LsaOpenPolicy st=%#lx", (unsigned long)st);
    if (st == 0 && pol) {
        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID sid = NULL;
        if (AllocateAndInitializeSid(&nt_auth, 2, 0x1440u, GetCurrentProcessId(), 0, 0, 0, 0, 0, 0, &sid)) {
            HANDLE a1 = NULL, a2 = NULL;
            st = pCrAcct(pol, sid, 0x000F000Fu /* ACCOUNT_ALL_ACCESS */, &a1);
            CHECK(st == 0 && a1 != NULL, "LsaCreateAccount st=%#lx", (unsigned long)st);
            if (st == 0 && a1) {
                st = pOpAcct(pol, sid, 0x000F000Fu, &a2);
                CHECK(st == 0 && a2 != NULL, "LsaOpenAccount st=%#lx", (unsigned long)st);
                if (a2) {
                    /* Delete via a1 while a2 still holds a ref; exercises lsa_acct_ref reset & refcount drop */
                    CHECK(pDelete(a1) == 0, "LsaDelete account");
                    CHECK(pClose(a2) == 0, "LsaClose second handle");
                } else {
                    pDelete(a1);
                }
            }
            FreeSid(sid);
        }
        CHECK(pClose(pol) == 0, "LsaClose policy");
    }
    FreeLibrary(h);
}

/* ================================================================ 4. mfplay (>1024 sinks + OOM + rwlock) */
typedef struct FakePD {
    IMFPresentationDescriptor iface;
    LONG refs;
    DWORD stream_count;
} FakePD;

static HRESULT WINAPI fpd_qi(IMFPresentationDescriptor *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes) ||
        IsEqualIID(riid, &IID_IMFPresentationDescriptor)) {
        IMFPresentationDescriptor_AddRef(s);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fpd_addref(IMFPresentationDescriptor *s) { return (ULONG)InterlockedIncrement(&((FakePD *)s)->refs); }
static ULONG WINAPI fpd_release(IMFPresentationDescriptor *s) { return (ULONG)InterlockedDecrement(&((FakePD *)s)->refs); }
static HRESULT WINAPI fpd_stub0(IMFPresentationDescriptor *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fpd_stub1(IMFPresentationDescriptor *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI fpd_stub2(IMFPresentationDescriptor *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fpd_stub3(IMFPresentationDescriptor *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fpd_get_uint64(IMFPresentationDescriptor *s, REFGUID k, UINT64 *v)
{
    (void)s; (void)k;
    if (v) *v = 0;
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI fpd_get_count(IMFPresentationDescriptor *s, DWORD *cnt)
{
    if (!cnt) return E_POINTER;
    *cnt = ((FakePD *)s)->stream_count;
    return S_OK;
}
static HRESULT WINAPI fpd_get_by_idx(IMFPresentationDescriptor *s, DWORD idx, BOOL *sel, IMFStreamDescriptor **pp)
{
    (void)s; (void)idx;
    if (sel) *sel = FALSE;
    if (pp) *pp = NULL;
    return MF_E_INVALIDINDEX;
}
static HRESULT WINAPI fpd_sel(IMFPresentationDescriptor *s, DWORD idx) { (void)s; (void)idx; return S_OK; }

static IMFPresentationDescriptorVtbl g_fpd_vtbl = {
    .QueryInterface = fpd_qi,
    .AddRef = fpd_addref,
    .Release = fpd_release,
    .GetItem = (void *)fpd_stub2,
    .GetItemType = (void *)fpd_stub2,
    .CompareItem = (void *)fpd_stub3,
    .Compare = (void *)fpd_stub3,
    .GetUINT32 = (void *)fpd_stub2,
    .GetUINT64 = fpd_get_uint64,
    .GetDouble = (void *)fpd_stub2,
    .GetGUID = (void *)fpd_stub2,
    .GetStringLength = (void *)fpd_stub2,
    .GetString = (void *)fpd_stub3,
    .GetAllocatedString = (void *)fpd_stub3,
    .GetBlobSize = (void *)fpd_stub2,
    .GetBlob = (void *)fpd_stub3,
    .GetAllocatedBlob = (void *)fpd_stub3,
    .GetUnknown = (void *)fpd_stub3,
    .SetItem = (void *)fpd_stub2,
    .DeleteItem = (void *)fpd_stub1,
    .DeleteAllItems = (void *)fpd_stub0,
    .SetUINT32 = (void *)fpd_stub2,
    .SetUINT64 = (void *)fpd_stub2,
    .SetDouble = (void *)fpd_stub2,
    .SetGUID = (void *)fpd_stub2,
    .SetString = (void *)fpd_stub2,
    .SetBlob = (void *)fpd_stub3,
    .SetUnknown = (void *)fpd_stub2,
    .LockStore = (void *)fpd_stub0,
    .UnlockStore = (void *)fpd_stub0,
    .GetCount = (void *)fpd_stub1,
    .GetItemByIndex = (void *)fpd_stub3,
    .CopyAllItems = (void *)fpd_stub1,
    .GetStreamDescriptorCount = fpd_get_count,
    .GetStreamDescriptorByIndex = fpd_get_by_idx,
    .SelectStream = fpd_sel,
    .DeselectStream = fpd_sel,
    .Clone = (void *)fpd_stub1
};

typedef struct FakeSrc {
    IMFMediaSource iface;
    LONG refs;
    FakePD *pd;
} FakeSrc;

static HRESULT WINAPI fsrc_qi(IMFMediaSource *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaEventGenerator) ||
        IsEqualIID(riid, &IID_IMFMediaSource)) {
        IMFMediaSource_AddRef(s);
        *ppv = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fsrc_addref(IMFMediaSource *s) { return (ULONG)InterlockedIncrement(&((FakeSrc *)s)->refs); }
static ULONG WINAPI fsrc_release(IMFMediaSource *s) { return (ULONG)InterlockedDecrement(&((FakeSrc *)s)->refs); }
static HRESULT WINAPI fsrc_ev_stub(IMFMediaSource *s, void *a, void *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI fsrc_ev_stub4(IMFMediaSource *s, DWORD a, REFGUID b, HRESULT c, const PROPVARIANT *d) { (void)s; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI fsrc_get_chars(IMFMediaSource *s, DWORD *ch) { (void)s; if (ch) *ch = 0; return S_OK; }
static HRESULT WINAPI fsrc_create_pd(IMFMediaSource *s, IMFPresentationDescriptor **pp)
{
    FakeSrc *fs = (FakeSrc *)s;
    IMFPresentationDescriptor_AddRef(&fs->pd->iface);
    *pp = &fs->pd->iface;
    return S_OK;
}
static HRESULT WINAPI fsrc_start(IMFMediaSource *s, IMFPresentationDescriptor *p, const GUID *g, const PROPVARIANT *v) { (void)s; (void)p; (void)g; (void)v; return S_OK; }
static HRESULT WINAPI fsrc_ok0(IMFMediaSource *s) { (void)s; return S_OK; }

static IMFMediaSourceVtbl g_fsrc_vtbl = {
    fsrc_qi, fsrc_addref, fsrc_release,
    (void *)fsrc_ev_stub, (void *)fsrc_ev_stub, (void *)fsrc_ev_stub, fsrc_ev_stub4,
    fsrc_get_chars, fsrc_create_pd, fsrc_start, fsrc_ok0, fsrc_ok0, fsrc_ok0
};

typedef struct DummyUnk {
    IUnknown iface;
    LONG refs;
} DummyUnk;
static HRESULT WINAPI dunk_qi(IUnknown *s, REFIID r, void **o) { if (!o) return E_POINTER; *o = NULL; if (IsEqualIID(r, &IID_IUnknown)) { IUnknown_AddRef(s); *o = s; return S_OK; } return E_NOINTERFACE; }
static ULONG WINAPI dunk_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyUnk *)s)->refs); }
static ULONG WINAPI dunk_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyUnk *)s)->refs); }
static IUnknownVtbl g_dunk_vtbl = { dunk_qi, dunk_addref, dunk_release };

static void test_mfplay(void)
{
    HMODULE h = LoadLibraryA("mfplay.dll");
    CHECK(h != NULL, "LoadLibrary(mfplay.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_mfp_create)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
    fn_mfp_create pCreate = (fn_mfp_create)(void *)GetProcAddress(h, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "MFPCreateMediaPlayer present");
    if (!pCreate) { FreeLibrary(h); return; }

    IMFPMediaPlayer *player = NULL;
    HRESULT hr = pCreate(NULL, FALSE, 0, NULL, NULL, &player);
    CHECK(hr == S_OK && player != NULL, "MFPCreateMediaPlayer hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && player) {
        static FakePD pd = { { &g_fpd_vtbl }, 1, 1100u };
        static FakeSrc src = { { &g_fsrc_vtbl }, 1, &pd };
        static DummyUnk sink = { { &g_dunk_vtbl }, 1 };

        IMFPMediaItem *item = NULL;
        hr = IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&src.iface, TRUE, 0x1440u, &item);
        CHECK(hr == S_OK && item != NULL, "CreateMediaItemFromObject(1100 streams) hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && item) {
            /* H33-SC-09 #2: stream index 1050 (> old 1024 cap) must succeed! */
            hr = IMFPMediaItem_SetStreamSink(item, 1050u, &sink.iface);
            CHECK(hr == S_OK, "SetStreamSink(1050) must succeed (no 1024 cap), got hr=%#lx", (unsigned long)hr);
            CHECK(sink.refs == 2, "SetStreamSink(1050) retained sink ref=%ld", (long)sink.refs);
            /* Out-of-bounds index 1100 must fail */
            hr = IMFPMediaItem_SetStreamSink(item, 1100u, &sink.iface);
            CHECK(hr == E_INVALIDARG, "SetStreamSink(1100) must fail E_INVALIDARG, got hr=%#lx", (unsigned long)hr);
            /* Clear sink ref */
            CHECK(IMFPMediaItem_SetStreamSink(item, 1050u, NULL) == S_OK, "SetStreamSink(1050, NULL)");
            CHECK(sink.refs == 1, "SetStreamSink(1050, NULL) released sink ref=%ld", (long)sink.refs);
            /* Exercise MediaItem::unwrap (H33-CONT-16 rwlock read path) */
            CHECK(IMFPMediaPlayer_SetMediaItem(player, item) == S_OK, "SetMediaItem unwrap");
            CHECK(IMFPMediaPlayer_ClearMediaItem(player) == S_OK, "ClearMediaItem");
            IMFPMediaItem_Release(item);
        }

        /* Sparse huge stream count 0x1000000u must not allocate dense gigabytes and must allow high stream index */
        static FakePD pd_huge = { { &g_fpd_vtbl }, 1, 0x1000000u };
        static FakeSrc src_huge = { { &g_fsrc_vtbl }, 1, &pd_huge };
        IMFPMediaItem *huge_item = NULL;
        hr = IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&src_huge.iface, TRUE, 0, &huge_item);
        CHECK(hr == S_OK && huge_item != NULL, "CreateMediaItemFromObject(0x1000000 sparse) hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && huge_item) {
            CHECK(IMFPMediaItem_SetStreamSink(huge_item, 1000000u, &sink.iface) == S_OK, "SetStreamSink(1000000) sparse");
            CHECK(IMFPMediaItem_SetStreamSink(huge_item, 1000000u, NULL) == S_OK, "SetStreamSink(1000000, NULL) sparse");
            IMFPMediaItem_Release(huge_item);
        }

        IMFPMediaPlayer_Shutdown(player);
        IMFPMediaPlayer_Release(player);
    }
    FreeLibrary(h);
}

/* ================================================================ 5. d3drm (>1024 frame depth & mesh caps) */
static const GUID kIID_IDirect3DRM3 = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };

static void test_d3drm(void)
{
    HMODULE h = LoadLibraryA("d3drm.dll");
    CHECK(h != NULL, "LoadLibrary(d3drm.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_d3drm_create)(IDirect3DRM **);
    fn_d3drm_create pCreate = (fn_d3drm_create)(void *)GetProcAddress(h, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate present");
    if (!pCreate) { FreeLibrary(h); return; }

    IDirect3DRM *drm1 = NULL;
    IDirect3DRM3 *drm3 = NULL;
    HRESULT hr = pCreate(&drm1);
    CHECK(hr == D3DRM_OK && drm1 != NULL, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (drm1) {
        hr = IDirect3DRM_QueryInterface(drm1, &kIID_IDirect3DRM3, (void **)&drm3);
        IDirect3DRM_Release(drm1);
    }
    CHECK(hr == D3DRM_OK && drm3 != NULL, "QI IDirect3DRM3 hr=%#lx", (unsigned long)hr);
    if (!drm3) { FreeLibrary(h); return; }

    /* Build 1200-deep scene graph (> old 1024 cap) */
    enum { kDepth = 1200 };
    IDirect3DRMFrame3 *root = NULL;
    CHECK(IDirect3DRM3_CreateFrame(drm3, NULL, &root) == D3DRM_OK && root != NULL, "CreateFrame root");
    if (root) {
        CHECK(IDirect3DRMFrame3_SetSceneBackground(root, 0xFF123456u) == D3DRM_OK, "SetSceneBackground root");
        IDirect3DRMFrame3 **chain = (IDirect3DRMFrame3 **)calloc(kDepth, sizeof(IDirect3DRMFrame3 *));
        CHECK(chain != NULL, "alloc chain");
        IDirect3DRMFrame3 *parent = root;
        int built = 1;
        for (int i = 0; chain && i < kDepth; i++) {
            if (IDirect3DRM3_CreateFrame(drm3, parent, &chain[i]) != D3DRM_OK || !chain[i]) { built = 0; break; }
            IDirect3DRMFrame3_AddTranslation(chain[i], D3DRMCOMBINE_REPLACE, 1.0f, 0.0f, 0.0f);
            parent = chain[i];
        }
        CHECK(built, "created 1200-deep frame chain");
        if (built) {
            IDirect3DRMFrame3 *leaf = chain[kDepth - 1];

            /* GetScene must reach root past depth 1024 and carry root's background */
            IDirect3DRMFrame3 *got_scene = NULL;
            CHECK(IDirect3DRMFrame3_GetScene(leaf, &got_scene) == D3DRM_OK && got_scene == root, "GetScene at depth 1200");
            if (got_scene) {
                D3DCOLOR bg = IDirect3DRMFrame3_GetSceneBackground(got_scene);
                CHECK(bg == 0xFF123456u, "GetSceneBackground on root via GetScene got %#lx (want 0xFF123456)", (unsigned long)bg);
                IDirect3DRMFrame3_Release(got_scene);
            }

            /* world_matrix() via LookAt: leaf is at x=1200, target is at x=1100 -> dir.x == -1 (if truncated at 1024 -> +1!) */
            IDirect3DRMFrame3 *target = NULL;
            CHECK(IDirect3DRM3_CreateFrame(drm3, root, &target) == D3DRM_OK && target != NULL, "CreateFrame target");
            if (target) {
                IDirect3DRMFrame3_AddTranslation(target, D3DRMCOMBINE_REPLACE, 1100.0f, 0.0f, 0.0f);
                CHECK(IDirect3DRMFrame3_LookAt(leaf, target, NULL, 0) == D3DRM_OK, "LookAt at depth 1200");
                D3DVECTOR dir = { 0, 0, 0 }, up = { 0, 0, 0 };
                CHECK(IDirect3DRMFrame3_GetOrientation(leaf, NULL, &dir, &up) == D3DRM_OK, "GetOrientation after LookAt");
                CHECK(dir.x < -0.99f && fabsf(dir.y) < 0.01f && fabsf(dir.z) < 0.01f,
                      "LookAt at depth 1200 dir=(%.3f,%.3f,%.3f) (want ~(-1,0,0))", dir.x, dir.y, dir.z);
                IDirect3DRMFrame3_Release(target);
            }

            /* Cycle prevention: adding root as child of leaf must fail cleanly */
            CHECK(IDirect3DRMFrame3_AddChild(leaf, root) == D3DRMERR_BADVALUE, "AddChild cycle rejected");
        }
        /* Detach and release cleanly from leaf to root */
        if (chain) {
            for (int i = kDepth - 1; i >= 0; i--) {
                if (!chain[i]) continue;
                IDirect3DRMFrame3 *par = (i > 0) ? chain[i - 1] : root;
                if (par) IDirect3DRMFrame3_DeleteChild(par, chain[i]);
                IDirect3DRMFrame3_Release(chain[i]);
            }
            free(chain);
        }
        IDirect3DRMFrame3_Release(root);
    }

    /* MeshBuilder3 overflow / huge count / AddFaces RO out-ptr checks (no artificial 0x1000000u cap, safe OOM) */
    IDirect3DRMMeshBuilder3 *mb = NULL;
    CHECK(IDirect3DRM3_CreateMeshBuilder(drm3, &mb) == D3DRM_OK && mb != NULL, "CreateMeshBuilder");
    if (mb) {
        D3DVECTOR v = { 1.0f, 2.0f, 3.0f };
        CHECK(IDirect3DRMMeshBuilder3_SetVertices(mb, 0x80000000u, 0x80000001u, &v) == E_OUTOFMEMORY,
              "SetVertices DWORD overflow E_OUTOFMEMORY");
        CHECK(IDirect3DRMMeshBuilder3_SetNormals(mb, 0x80000000u, 0x80000001u, &v) == E_OUTOFMEMORY,
              "SetNormals DWORD overflow E_OUTOFMEMORY");
        CHECK(IDirect3DRMMeshBuilder3_SetVertices(mb, 0x7FFFFFFFu, 0x7FFFFFFFu, &v) == E_INVALIDARG,
              "SetVertices unreadable large array E_INVALIDARG");
        CHECK(IDirect3DRMMeshBuilder3_AddTriangles(mb, 0, 0, 0x200000u, NULL) == E_INVALIDARG,
              "AddTriangles(>0x100000, NULL) E_INVALIDARG");
        CHECK(IDirect3DRMMeshBuilder3_ReserveSpace(mb, 0x7FFFFFFFu, 0, 0) == E_OUTOFMEMORY,
              "ReserveSpace(0x7FFFFFFF,0,0) E_OUTOFMEMORY");
        CHECK(IDirect3DRMMeshBuilder3_ReserveSpace(mb, 0x40000000u, 0x40000000u, 0x40000000u) == E_OUTOFMEMORY,
              "ReserveSpace(0x40000000*3) E_OUTOFMEMORY");
        CHECK(IDirect3DRMMeshBuilder3_ReserveSpace(mb, 128, 128, 64) == D3DRM_OK,
              "ReserveSpace(128,128,64) D3DRM_OK");
        D3DVECTOR tri[3] = { { 0, 0, 0 }, { 1, 0, 0 }, { 0, 1, 0 } };
        DWORD fdata[5] = { 3, 0, 1, 2, 0 };
        CHECK(IDirect3DRMMeshBuilder3_AddFaces(mb, 3, tri, 0, NULL, fdata, (IDirect3DRMFaceArray **)g_ro_page) == E_INVALIDARG,
              "AddFaces RO arr out-ptr");
        IDirect3DRMFaceArray *farr = NULL;
        CHECK(IDirect3DRMMeshBuilder3_AddFaces(mb, 3, tri, 0, NULL, fdata, &farr) == D3DRM_OK && farr != NULL,
              "AddFaces valid");
        if (farr) IDirect3DRMFaceArray_Release(farr);
        IDirect3DRMMeshBuilder3_Release(mb);
    }

    IDirect3DRM3_Release(drm3);
    FreeLibrary(h);
}

/* ================================================================ 6. shfileinfo (>600-WCHAR env expansion) */
static void test_shfileinfo_long_env(void)
{
    WCHAR val[640];
    for (int i = 0; i < 620; i++) val[i] = L'a';
    val[620] = 0;
    CHECK(SetEnvironmentVariableW(L"H33_LONG_SHFI_ENV", val), "SetEnvironmentVariableW(620 WCHARs)");

    /* Register temp extension with FriendlyTypeName using %H33_LONG_SHFI_ENV% */
    HKEY hk = NULL;
    const WCHAR *ext_key = L".h33longshfi1440";
    const WCHAR *prog_key = L"H33LongShfiProg1440";
    if (RegCreateKeyExW(HKEY_CLASSES_ROOT, ext_key, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)prog_key, (DWORD)((wcslen(prog_key) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
    if (RegCreateKeyExW(HKEY_CLASSES_ROOT, prog_key, 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR *exp_val = L"%H33_LONG_SHFI_ENV%\\tail";
        RegSetValueExW(hk, NULL, 0, REG_EXPAND_SZ, (const BYTE *)exp_val, (DWORD)((wcslen(exp_val) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    SHFILEINFOW sfi;
    memset(&sfi, 0, sizeof sfi);
    DWORD_PTR r = SHGetFileInfoW(L"dummy.h33longshfi1440", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
                                 SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME);
    CHECK(r != 0, "SHGetFileInfoW long env TYPENAME");
    /* Verify expansion did not silently drop to raw "%H33_LONG_SHFI_ENV%" */
    CHECK(sfi.szTypeName[0] == L'a' && sfi.szTypeName[1] == L'a' && sfi.szTypeName[2] == L'a',
          "SHGetFileInfoW expanded >600-WCHAR env var (got first=%#x '%c')",
          (unsigned)sfi.szTypeName[0], (sfi.szTypeName[0] >= 32 && sfi.szTypeName[0] < 127) ? (char)sfi.szTypeName[0] : '?');

    RegDeleteKeyW(HKEY_CLASSES_ROOT, ext_key);
    RegDeleteKeyW(HKEY_CLASSES_ROOT, prog_key);
    SetEnvironmentVariableW(L"H33_LONG_SHFI_ENV", NULL);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_noaccess_page != NULL, "VirtualAlloc probe pages");

    test_iphlpapi();
    test_wintrust_cat();
    test_lsa_acct_ref();
    test_mfplay();
    test_d3drm();
    test_shfileinfo_long_env();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noaccess_page) VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H33_P2_IPH_WT_MF_D3D_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H33_P2_IPH_WT_MF_D3D_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
