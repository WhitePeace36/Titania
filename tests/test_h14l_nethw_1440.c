/*
 * Hunt-14 P5C Net/HW/Sys regression test (w1440-h14l-nethw):
 *   H14L-1  iphlpapi CreateSortedAddressPairs 32-bit mul overflow + unprobed buffers
 *   H14L-15 iphlpapi Notify*Change / NotifyCompartmentChange / RegisterInterfaceTimestampConfigChange tt_code_callable + AppCall
 *   H14L-17 cfgmgr32_ext SwDeviceCreate / DevCreateObjectQuery tt_code_callable + AppCall
 *   H14L-19 nsi NsiDeregisterChangeNotificationEx / NsiObjectSecurity / NsiSetParameterEx / NsiSetAllParametersEx snapshots
 *   H14L-20 netapi32 NetWkstaTransportAdd / NetGroupAdd off-lock scalar copy
 *   H14L-21 wlanapi bounded_wcslen / Wlan*Profile* / WlanExtractPsdIEDataList wrap+probes / WlanReasonCodeToString / WlanSetAutoConfigParameter
 *   H14L-30 netapi32_ext ACP vs UTF-8 in NetpAllocStrFromWStr / NetpAllocWStrFromStr / NetpStringToNetBiosName
 *   H14L-32 netapi32 vs srvcli unified NetServerAlias* & NetShareDelEx level 1
 *   H14L-43 netprofm EnumConnections safe guest COM AddRef/Release without ctor/raw-vtable crash
 *   H14L-47 wpcap pcap_dump is_live_dumper UAF guard
 *   H14L-48 iphlpapi GetFlVirtualInterfaceTable tracked by FreeMibTable
 *   H14L-51 wlanapi WlanRegisterNotification + wnf RtlSubscribeWnfStateChangeNotification tt_code_callable
 *   H14L-53 dirwatch FindFirstChangeNotificationW/A, rasapi32 dial/validate/autodial, iphlpapi notify/estats probes
 *   H14L-56 dirwatch APC trampoline frees args before callback (SEH unwind safe)
 *   H14L-61 netapi32 NetServerGetInfo comment + NetServerEnum domain/comment
 *   H14L-62 wnf RtlUnsubscribeWnfNotificationWaitForCompletion rejects duplicate dead unsubscribe
 */
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *alloc_nx_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) memset(p, 0xC3, 4096); /* ret opcode on NX page */
    return p;
}

static void *alloc_noaccess_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
}

/* ---- H14L-1, H14L-15, H14L-48, H14L-53 (iphlpapi) ---- */
typedef struct { SOCKADDR_IN6 *src; SOCKADDR_IN6 *dst; } TT_IN6_PAIR;
typedef DWORD (WINAPI *fn_CreateSortedAddressPairs)(const void *, ULONG, const SOCKADDR_IN6 *, ULONG, ULONG, TT_IN6_PAIR **, ULONG *);
typedef void  (WINAPI *fn_FreeMibTable)(void *);
typedef DWORD (WINAPI *fn_GetFlVirtualInterfaceTable)(USHORT, void **);
typedef DWORD (WINAPI *fn_NotifyIpInterfaceChange)(USHORT, void *, void *, BOOLEAN, HANDLE *);
typedef DWORD (WINAPI *fn_CancelMibChangeNotify2)(HANDLE);
typedef DWORD (WINAPI *fn_NotifyCompartmentChange)(void *, void *, BOOL, HANDLE *);
typedef DWORD (WINAPI *fn_RegisterInterfaceTimestampConfigChange)(void *, void *, HANDLE *);
typedef DWORD (WINAPI *fn_NotifyAddrChange)(HANDLE *, OVERLAPPED *);
typedef DWORD (WINAPI *fn_GetPerTcpConnectionEStats)(const void *, int, void *, ULONG, ULONG, void *, ULONG, ULONG, void *, ULONG, ULONG);

static jmp_buf g_iph_jb;
static volatile int g_iph_cb_hits = 0;
static void WINAPI iph_unwind_cb(void *ctx, void *row, DWORD ntype)
{
    (void)ctx; (void)row; (void)ntype;
    g_iph_cb_hits++;
    longjmp(g_iph_jb, 1);
}

static void test_iphlpapi(void *nx_page, void *bad_page)
{
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "LoadLibrary iphlpapi");
    if (!h) return;

    fn_CreateSortedAddressPairs pCreatePairs = (fn_CreateSortedAddressPairs)(void *)GetProcAddress(h, "CreateSortedAddressPairs");
    fn_FreeMibTable pFreeMib = (fn_FreeMibTable)(void *)GetProcAddress(h, "FreeMibTable");
    fn_GetFlVirtualInterfaceTable pFlVif = (fn_GetFlVirtualInterfaceTable)(void *)GetProcAddress(h, "GetFlVirtualInterfaceTable");
    fn_NotifyIpInterfaceChange pNotifIf = (fn_NotifyIpInterfaceChange)(void *)GetProcAddress(h, "NotifyIpInterfaceChange");
    fn_CancelMibChangeNotify2 pCancelMib = (fn_CancelMibChangeNotify2)(void *)GetProcAddress(h, "CancelMibChangeNotify2");
    fn_NotifyCompartmentChange pNotifComp = (fn_NotifyCompartmentChange)(void *)GetProcAddress(h, "NotifyCompartmentChange");
    fn_RegisterInterfaceTimestampConfigChange pRegTs = (fn_RegisterInterfaceTimestampConfigChange)(void *)GetProcAddress(h, "RegisterInterfaceTimestampConfigChange");
    fn_NotifyAddrChange pNotifyAddr = (fn_NotifyAddrChange)(void *)GetProcAddress(h, "NotifyAddrChange");
    fn_GetPerTcpConnectionEStats pEStats4 = (fn_GetPerTcpConnectionEStats)(void *)GetProcAddress(h, "GetPerTcpConnectionEStats");
    fn_GetPerTcpConnectionEStats pEStats6 = (fn_GetPerTcpConnectionEStats)(void *)GetProcAddress(h, "GetPerTcp6ConnectionEStats");

    CHECK(pCreatePairs && pFreeMib && pFlVif && pNotifIf && pCancelMib && pNotifComp && pRegTs && pNotifyAddr && pEStats4 && pEStats6,
          "iphlpapi exports present");

    /* H14L-1: unprobed buffers & 32-bit ndst multiplication overflow */
    if (pCreatePairs && pFreeMib) {
        TT_IN6_PAIR *pairs = NULL;
        ULONG count = 0;
        SOCKADDR_IN6 dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin6_family = AF_INET6;
        dst.sin6_addr.u.Byte[15] = 1; /* ::1 */

        DWORD r = pCreatePairs(NULL, 0, (const SOCKADDR_IN6 *)bad_page, 1, 0, &pairs, &count);
        CHECK(r == ERROR_INVALID_PARAMETER, "CreateSortedAddressPairs bad dsts -> %lu", (unsigned long)r);

        r = pCreatePairs(NULL, 0, &dst, 1, 0, (TT_IN6_PAIR **)bad_page, &count);
        CHECK(r == ERROR_INVALID_PARAMETER, "CreateSortedAddressPairs bad pairs -> %lu", (unsigned long)r);

        r = pCreatePairs(NULL, 0, &dst, 1, 0, &pairs, (ULONG *)bad_page);
        CHECK(r == ERROR_INVALID_PARAMETER, "CreateSortedAddressPairs bad count -> %lu", (unsigned long)r);

        /* 0x04000001 * 64 wraps to 64 on i386 */
        r = pCreatePairs(NULL, 0, &dst, 0x04000001u, 0, &pairs, &count);
        CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOT_ENOUGH_MEMORY,
              "CreateSortedAddressPairs overflow ndst -> %lu", (unsigned long)r);

        r = pCreatePairs(NULL, 0, &dst, 1, 0, &pairs, &count);
        CHECK(r == NO_ERROR && pairs != NULL && count == 1, "CreateSortedAddressPairs valid -> %lu", (unsigned long)r);
        if (pairs) pFreeMib(pairs);
    }

    /* H14L-15: NX callback rejection & AppCall unwind on initial notification */
    if (pNotifIf && pCancelMib) {
        HANDLE nh = NULL;
        DWORD r = pNotifIf(AF_UNSPEC, nx_page, NULL, TRUE, &nh);
        CHECK(r == ERROR_INVALID_PARAMETER, "NotifyIpInterfaceChange NX cb -> %lu", (unsigned long)r);

        g_iph_cb_hits = 0;
        nh = NULL;
        if (setjmp(g_iph_jb) == 0) {
            pNotifIf(AF_UNSPEC, (void *)iph_unwind_cb, NULL, TRUE, &nh);
            CHECK(0, "NotifyIpInterfaceChange initial cb did not run");
        }
        CHECK(g_iph_cb_hits == 1 && nh != NULL, "NotifyIpInterfaceChange initial unwind hits=%d nh=%p", g_iph_cb_hits, nh);
        if (nh) {
            DWORD cr = pCancelMib(nh);
            CHECK(cr == NO_ERROR, "CancelMibChangeNotify2 after unwind -> %lu", (unsigned long)cr);
        }
    }
    if (pNotifComp) {
        HANDLE nh = NULL;
        DWORD r = pNotifComp(nx_page, NULL, FALSE, &nh);
        CHECK(r == ERROR_INVALID_PARAMETER, "NotifyCompartmentChange NX cb -> %lu", (unsigned long)r);
    }
    if (pRegTs) {
        HANDLE nh = NULL;
        DWORD r = pRegTs(nx_page, NULL, &nh);
        CHECK(r == ERROR_INVALID_PARAMETER, "RegisterInterfaceTimestampConfigChange NX cb -> %lu", (unsigned long)r);
    }

    /* H14L-48: GetFlVirtualInterfaceTable tracked by FreeMibTable (must actually free, not leak) */
    if (pFlVif && pFreeMib) {
        void *first = NULL;
        int reused = 0;
        for (int i = 0; i < 64; i++) {
            void *tbl = NULL;
            DWORD r = pFlVif(AF_INET, &tbl);
            CHECK(r == NO_ERROR && tbl != NULL, "GetFlVirtualInterfaceTable[%d] -> %lu tbl=%p", i, (unsigned long)r, tbl);
            if (!tbl) break;
            if (i == 0) first = tbl;
            else if (tbl == first) reused = 1;
            pFreeMib(tbl);
        }
        CHECK(reused, "GetFlVirtualInterfaceTable + FreeMibTable did not free/reuse memory (leaked)");
    }

    /* H14L-53: NotifyAddrChange & GetPerTcp[6]ConnectionEStats pointer probes */
    if (pNotifyAddr) {
        HANDLE hnd = NULL;
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        DWORD r = pNotifyAddr(&hnd, (OVERLAPPED *)bad_page);
        CHECK(r == ERROR_INVALID_PARAMETER, "NotifyAddrChange bad ov -> %lu", (unsigned long)r);
        r = pNotifyAddr((HANDLE *)bad_page, &ov);
        CHECK(r == ERROR_INVALID_PARAMETER, "NotifyAddrChange bad handle ptr -> %lu", (unsigned long)r);
    }
    if (pEStats4 && pEStats6) {
        BYTE dummy[64];
        memset(dummy, 0, sizeof(dummy));
        DWORD r = pEStats4(bad_page, 0, dummy, 0, sizeof(dummy), NULL, 0, 0, NULL, 0, 0);
        CHECK(r == ERROR_INVALID_PARAMETER, "GetPerTcpConnectionEStats bad row -> %lu", (unsigned long)r);
        r = pEStats6(bad_page, 0, dummy, 0, sizeof(dummy), NULL, 0, 0, NULL, 0, 0);
        CHECK(r == ERROR_INVALID_PARAMETER, "GetPerTcp6ConnectionEStats bad row -> %lu", (unsigned long)r);
        r = pEStats4(dummy, 0, bad_page, 0, 16, NULL, 0, 0, NULL, 0, 0);
        CHECK(r == ERROR_INVALID_PARAMETER, "GetPerTcpConnectionEStats bad rw -> %lu", (unsigned long)r);
    }
}

/* ---- H14L-17 (cfgmgr32_ext: SwDeviceCreate & DevCreateObjectQuery) ---- */
typedef HRESULT (WINAPI *fn_DevCreateObjectQuery)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, void *, void *, HANDLE *);
typedef HRESULT (WINAPI *fn_SwDeviceCreate)(const WCHAR *, const WCHAR *, const void *, ULONG, const void *, void *, void *, HANDLE *);
typedef void    (WINAPI *fn_SwDeviceClose)(HANDLE);

static jmp_buf g_sw_jb;
static volatile HANDLE g_sw_cb_h = NULL;
static void WINAPI sw_unwind_cb(HANDLE h, HRESULT hr, void *ctx, const WCHAR *id)
{
    (void)hr; (void)ctx; (void)id;
    g_sw_cb_h = h;
    longjmp(g_sw_jb, 1);
}

static void test_cfgmgr32(void *nx_page)
{
    HMODULE h = LoadLibraryA("cfgmgr32.dll");
    CHECK(h != NULL, "LoadLibrary cfgmgr32");
    if (!h) return;

    fn_DevCreateObjectQuery pDq = (fn_DevCreateObjectQuery)(void *)GetProcAddress(h, "DevCreateObjectQuery");
    fn_SwDeviceCreate pSwCreate = (fn_SwDeviceCreate)(void *)GetProcAddress(h, "SwDeviceCreate");
    fn_SwDeviceClose pSwClose = (fn_SwDeviceClose)(void *)GetProcAddress(h, "SwDeviceClose");
    CHECK(pDq && pSwCreate && pSwClose, "cfgmgr32 exports present");

    if (pDq) {
        HANDLE q = NULL;
        HRESULT hr = pDq(3, 0, 0, NULL, 0, NULL, nx_page, NULL, &q);
        CHECK(hr == E_INVALIDARG && q == NULL, "DevCreateObjectQuery NX cb -> 0x%08lx", (unsigned long)hr);
    }
    if (pSwCreate && pSwClose) {
        HANDLE sh = NULL;
        ULONG cinfo[4] = { 16, 0, 0, 0 };
        HRESULT hr = pSwCreate(L"TT_ENUM", L"HTREE\\ROOT\\0", cinfo, 0, NULL, nx_page, NULL, &sh);
        CHECK(hr == E_INVALIDARG && sh == NULL, "SwDeviceCreate NX cb -> 0x%08lx", (unsigned long)hr);

        g_sw_cb_h = NULL;
        sh = NULL;
        if (setjmp(g_sw_jb) == 0) {
            pSwCreate(L"TT_ENUM", L"HTREE\\ROOT\\0", cinfo, 0, NULL, (void *)sw_unwind_cb, NULL, &sh);
            CHECK(0, "SwDeviceCreate cb did not run");
        }
        CHECK(g_sw_cb_h != NULL && sh == g_sw_cb_h, "SwDeviceCreate unwind handle=%p", g_sw_cb_h);
        if (sh) pSwClose(sh);
    }
}

/* ---- H14L-19 (nsi.cpp) ---- */
typedef struct {
    void *unknown1;
    void *unknown2;
    const void *module;
    ULONG_PTR table;
    void *sec_desc;
    DWORD sec_desc_len;
} TT_NSI_OBJ_SEC;
typedef DWORD (WINAPI *fn_NsiObjectSecurity)(TT_NSI_OBJ_SEC *);
typedef DWORD (WINAPI *fn_NsiDeregisterChangeNotificationEx)(void *);

static void test_nsi(void *bad_page)
{
    HMODULE h = LoadLibraryA("nsi.dll");
    CHECK(h != NULL, "LoadLibrary nsi");
    if (!h) return;
    fn_NsiObjectSecurity pObjSec = (fn_NsiObjectSecurity)(void *)GetProcAddress(h, "NsiObjectSecurity");
    fn_NsiDeregisterChangeNotificationEx pDereg = (fn_NsiDeregisterChangeNotificationEx)(void *)GetProcAddress(h, "NsiDeregisterChangeNotificationEx");
    CHECK(pObjSec && pDereg, "nsi exports present");
    if (pObjSec) {
        DWORD r = pObjSec((TT_NSI_OBJ_SEC *)bad_page);
        CHECK(r == ERROR_INVALID_PARAMETER, "NsiObjectSecurity bad params -> %lu", (unsigned long)r);
    }
    if (pDereg) {
        DWORD r = pDereg(bad_page);
        CHECK(r == ERROR_INVALID_PARAMETER, "NsiDeregisterChangeNotificationEx bad params -> %lu", (unsigned long)r);
    }
}

/* ---- H14L-20, H14L-30, H14L-32, H14L-61 (netapi32 & netapi32_ext) ---- */
typedef struct { LPWSTR alias; LPWSTR target; DWORD def; ULONG reserved; } TT_SRV_ALIAS_0;
typedef struct { DWORD qos; DWORD vcs; LPWSTR name; LPWSTR addr; DWORD wan_ish; } TT_WKTI0;
typedef struct { LPWSTR name; LPWSTR comment; DWORD group_id; DWORD attrs; } TT_GRP2;
typedef struct { DWORD plat; LPWSTR name; DWORD maj; DWORD min; DWORD type; LPWSTR comment; } TT_SVI101;
typedef struct { LPWSTR comment; } TT_SVI1005;
typedef struct { LPWSTR netname; DWORD type; LPWSTR remark; } TT_SHI1;

typedef DWORD  (WINAPI *fn_NetApiBufferFree)(LPVOID);
typedef LPSTR  (WINAPI *fn_NetpAllocStrFromWStr)(LPCWSTR);
typedef LPWSTR (WINAPI *fn_NetpAllocWStrFromStr)(LPCSTR);
typedef DWORD  (WINAPI *fn_NetpStringToNetBiosName)(LPSTR, LPCWSTR, DWORD, DWORD);
typedef DWORD  (WINAPI *fn_NetServerAliasAdd)(LPCWSTR, DWORD, LPBYTE);
typedef DWORD  (WINAPI *fn_NetServerAliasDel)(LPCWSTR, DWORD, LPBYTE);
typedef DWORD  (WINAPI *fn_NetServerAliasEnum)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
typedef DWORD  (WINAPI *fn_NetShareDelEx)(LPCWSTR, DWORD, LPBYTE);
typedef DWORD  (WINAPI *fn_NetWkstaTransportAdd)(LPCWSTR, DWORD, LPBYTE, LPDWORD);
typedef DWORD  (WINAPI *fn_NetWkstaTransportDel)(LPCWSTR, LPCWSTR, DWORD);
typedef DWORD  (WINAPI *fn_NetGroupAdd)(LPCWSTR, DWORD, LPBYTE, LPDWORD);
typedef DWORD  (WINAPI *fn_NetGroupDel)(LPCWSTR, LPCWSTR);
typedef DWORD  (WINAPI *fn_NetServerSetInfo)(LPCWSTR, DWORD, LPBYTE, LPDWORD);
typedef DWORD  (WINAPI *fn_NetServerGetInfo)(LPCWSTR, DWORD, LPBYTE *);
typedef DWORD  (WINAPI *fn_NetServerEnum)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, DWORD, LPCWSTR, LPDWORD);

static void test_netapi(void *bad_page)
{
    HMODULE hNet = LoadLibraryA("netapi32.dll");
    HMODULE hSrv = LoadLibraryA("srvcli.dll");
    CHECK(hNet && hSrv, "LoadLibrary netapi32 & srvcli");
    if (!hNet || !hSrv) return;

    fn_NetApiBufferFree pFree = (fn_NetApiBufferFree)(void *)GetProcAddress(hNet, "NetApiBufferFree");
    fn_NetpAllocStrFromWStr pW2A = (fn_NetpAllocStrFromWStr)(void *)GetProcAddress(hNet, "NetpAllocStrFromWStr");
    fn_NetpAllocWStrFromStr pA2W = (fn_NetpAllocWStrFromStr)(void *)GetProcAddress(hNet, "NetpAllocWStrFromStr");
    fn_NetpStringToNetBiosName pNb = (fn_NetpStringToNetBiosName)(void *)GetProcAddress(hNet, "NetpStringToNetBiosName");

    /* H14L-30: ACP vs UTF-8 (default CP1252: U+00E9 <-> 0xE9 single byte) */
    if (pFree && pW2A && pA2W && pNb) {
        static const WCHAR w_cafe[] = { 'c', 'a', 'f', 0x00E9, 0 };
        static const char  a_cafe[] = { 'c', 'a', 'f', (char)0xE9, 0 };
        LPSTR a = pW2A(w_cafe);
        CHECK(a != NULL && strlen(a) == 4 && (unsigned char)a[3] == 0xE9,
              "NetpAllocStrFromWStr ACP len=%lu b3=0x%02x",
              a ? (unsigned long)strlen(a) : 0UL, a ? (unsigned char)a[3] : 0u);
        if (a) pFree(a);

        LPWSTR w = pA2W(a_cafe);
        CHECK(w != NULL && wcslen(w) == 4 && w[3] == 0x00E9,
              "NetpAllocWStrFromStr ACP len=%lu w3=0x%04x",
              w ? (unsigned long)wcslen(w) : 0UL, w ? (unsigned)w[3] : 0u);
        if (w) pFree(w);

        char nb[16];
        memset(nb, 0, sizeof(nb));
        DWORD r = pNb(nb, w_cafe, 0, 0x20);
        CHECK(r == 0 && nb[0] == 'C' && nb[1] == 'A' && nb[2] == 'F' && (unsigned char)nb[3] == 0xE9 && nb[4] == ' ' && nb[15] == 0x20,
              "NetpStringToNetBiosName ACP r=%lu b3=0x%02x b4=0x%02x",
              (unsigned long)r, (unsigned char)nb[3], (unsigned char)nb[4]);
    }

    /* H14L-32: unified NetServerAlias* & NetShareDelEx between netapi32 and srvcli */
    fn_NetServerAliasAdd  pNetAdd  = (fn_NetServerAliasAdd)(void *)GetProcAddress(hNet, "NetServerAliasAdd");
    fn_NetServerAliasDel  pNetDel  = (fn_NetServerAliasDel)(void *)GetProcAddress(hNet, "NetServerAliasDel");
    fn_NetServerAliasEnum pSrvEnum = (fn_NetServerAliasEnum)(void *)GetProcAddress(hSrv, "NetServerAliasEnum");
    fn_NetServerAliasDel  pSrvDel  = (fn_NetServerAliasDel)(void *)GetProcAddress(hSrv, "NetServerAliasDel");
    fn_NetShareDelEx      pNetShDel = (fn_NetShareDelEx)(void *)GetProcAddress(hNet, "NetShareDelEx");
    CHECK(pNetAdd && pNetDel && pSrvEnum && pSrvDel && pNetShDel, "NetServerAlias/NetShareDelEx exports");
    if (pNetAdd && pNetDel && pSrvEnum && pSrvDel && pFree) {
        TT_SRV_ALIAS_0 a = { (LPWSTR)L"Alias1440", NULL, 0, 0 };
        DWORD r = pNetAdd(NULL, 0, (LPBYTE)&a);
        CHECK(r == 0, "netapi32!NetServerAliasAdd -> %lu", (unsigned long)r);

        LPBYTE buf = NULL;
        DWORD er = 0, tot = 0;
        r = pSrvEnum(NULL, 0, &buf, (DWORD)-1, &er, &tot, NULL);
        int found = 0;
        if (r == 0 && buf) {
            TT_SRV_ALIAS_0 *arr = (TT_SRV_ALIAS_0 *)buf;
            for (DWORD i = 0; i < er; i++) {
                if (arr[i].alias && _wcsicmp(arr[i].alias, L"Alias1440") == 0) found = 1;
            }
            pFree(buf);
        }
        CHECK(found, "srvcli!NetServerAliasEnum sees alias added via netapi32 (er=%lu)", (unsigned long)er);

        TT_SRV_ALIAS_0 alow = { (LPWSTR)L"alias1440", NULL, 0, 0 };
        r = pSrvDel(NULL, 0, (LPBYTE)&alow);
        CHECK(r == 0, "srvcli!NetServerAliasDel case-insensitive -> %lu", (unsigned long)r);

        r = pNetDel(NULL, 0, (LPBYTE)&alow);
        CHECK(r == 2310u, "netapi32!NetServerAliasDel missing -> %lu (want 2310)", (unsigned long)r);
    }
    if (pNetShDel) {
        TT_SHI1 shi = { (LPWSTR)L"NoSuchShare1440", 0, NULL };
        DWORD r = pNetShDel(NULL, 1, (LPBYTE)&shi);
        CHECK(r == 2310u, "netapi32!NetShareDelEx(level=1) -> %lu (want 2310, not 124)", (unsigned long)r);
    }

    /* H14L-20: NetWkstaTransportAdd & NetGroupAdd */
    fn_NetWkstaTransportAdd pWktAdd = (fn_NetWkstaTransportAdd)(void *)GetProcAddress(hNet, "NetWkstaTransportAdd");
    fn_NetWkstaTransportDel pWktDel = (fn_NetWkstaTransportDel)(void *)GetProcAddress(hNet, "NetWkstaTransportDel");
    fn_NetGroupAdd pGrpAdd = (fn_NetGroupAdd)(void *)GetProcAddress(hNet, "NetGroupAdd");
    fn_NetGroupDel pGrpDel = (fn_NetGroupDel)(void *)GetProcAddress(hNet, "NetGroupDel");
    if (pWktAdd && pWktDel) {
        DWORD pe = 0;
        TT_WKTI0 ti = { 10, 2, (LPWSTR)L"\\Device\\TT1440", (LPWSTR)L"001122334455", 1 };
        CHECK(pWktAdd(NULL, 0, (LPBYTE)bad_page, &pe) == ERROR_NOACCESS, "NetWkstaTransportAdd bad buf");
        CHECK(pWktAdd(NULL, 0, (LPBYTE)&ti, &pe) == 0, "NetWkstaTransportAdd valid");
        CHECK(pWktDel(NULL, L"\\Device\\TT1440", 0) == 0, "NetWkstaTransportDel cleanup");
    }
    if (pGrpAdd && pGrpDel) {
        DWORD pe = 0;
        TT_GRP2 g = { (LPWSTR)L"Grp1440", (LPWSTR)L"cmt", 0, 7 };
        CHECK(pGrpAdd(NULL, 2, (LPBYTE)bad_page, &pe) == ERROR_NOACCESS, "NetGroupAdd bad buf");
        CHECK(pGrpAdd(NULL, 2, (LPBYTE)&g, &pe) == 0, "NetGroupAdd valid");
        CHECK(pGrpDel(NULL, L"Grp1440") == 0, "NetGroupDel cleanup");
    }

    /* H14L-61: NetServerGetInfo & NetServerEnum honor server_comment */
    fn_NetServerSetInfo pSrvSet = (fn_NetServerSetInfo)(void *)GetProcAddress(hNet, "NetServerSetInfo");
    fn_NetServerGetInfo pSrvGet = (fn_NetServerGetInfo)(void *)GetProcAddress(hNet, "NetServerGetInfo");
    fn_NetServerEnum    pEnum   = (fn_NetServerEnum)(void *)GetProcAddress(hNet, "NetServerEnum");
    if (pSrvSet && pSrvGet && pEnum && pFree) {
        DWORD pe = 0;
        TT_SVI1005 cmt = { (LPWSTR)L"Comment1440" };
        CHECK(pSrvSet(NULL, 1005, (LPBYTE)&cmt, &pe) == 0, "NetServerSetInfo(1005)");
        LPBYTE b = NULL;
        DWORD r = pSrvGet(NULL, 101, &b);
        CHECK(r == 0 && b != NULL && ((TT_SVI101 *)b)->comment && wcscmp(((TT_SVI101 *)b)->comment, L"Comment1440") == 0,
              "NetServerGetInfo(101) comment round-trip");
        if (b) pFree(b);

        b = NULL;
        DWORD er = 0, tot = 0;
        r = pEnum(NULL, 101, &b, (DWORD)-1, &er, &tot, 0xFFFFFFFFu, NULL, NULL);
        CHECK(r == 0 && b != NULL && er == 1 && ((TT_SVI101 *)b)->comment &&
              wcscmp(((TT_SVI101 *)b)->comment, L"Comment1440") == 0,
              "NetServerEnum(101) comment round-trip");
        if (b) pFree(b);

        TT_SVI1005 clr = { (LPWSTR)L"" };
        pSrvSet(NULL, 1005, (LPBYTE)&clr, &pe);
    }
}

/* ---- H14L-43 (netprofm EnumConnections safe guest COM AddRef/Release) ---- */
static const GUID TT_CLSID_NLM = { 0xdcb00c01, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };
static const GUID TT_IID_NLM_EVENTS = { 0xdcb00001, 0x570f, 0x4a9b, { 0x8d, 0x69, 0x19, 0x9f, 0xdb, 0xa5, 0x72, 0x3b } };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IEnumConnections *reenter_ec;
    int reenter_mode; /* 0 = none, 1 = Skip(2), 2 = Release() */
} DummySink;

static HRESULT WINAPI sink_qi(IUnknown *self, REFIID riid, void **out)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &TT_IID_NLM_EVENTS)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sink_addref(IUnknown *self)
{
    DummySink *ds = (DummySink *)self;
    ULONG r = (ULONG)InterlockedIncrement(&ds->refs);
    if (ds->reenter_ec && ds->reenter_mode) {
        IEnumConnections *ec = ds->reenter_ec;
        int mode = ds->reenter_mode;
        ds->reenter_ec = NULL;
        ds->reenter_mode = 0;
        if (mode == 1) IEnumConnections_Skip(ec, 2);
        else if (mode == 2) IEnumConnections_Release(ec);
    }
    return r;
}
static ULONG WINAPI sink_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((DummySink *)self)->refs); }

static void test_netprofm(void *nx_page)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx");
    IConnectionPointContainer *cpc = NULL;
    hr = CoCreateInstance(&TT_CLSID_NLM, NULL, CLSCTX_ALL, &IID_IConnectionPointContainer, (void **)&cpc);
    CHECK(SUCCEEDED(hr) && cpc != NULL, "CoCreateInstance NLM CPC hr=0x%08lx", (unsigned long)hr);
    if (!cpc) { CoUninitialize(); return; }

    IConnectionPoint *cp = NULL;
    hr = IConnectionPointContainer_FindConnectionPoint(cpc, &TT_IID_NLM_EVENTS, &cp);
    CHECK(SUCCEEDED(hr) && cp != NULL, "FindConnectionPoint hr=0x%08lx", (unsigned long)hr);
    if (cp) {
        IUnknownVtbl vt = { sink_qi, sink_addref, sink_release };
        DummySink sink = { &vt, 1, NULL, 0 };
        DWORD cookie = 0;
        hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, &cookie);
        CHECK(SUCCEEDED(hr) && cookie != 0, "Advise hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            /* Normal EnumConnections + Next + Clone + Release */
            IEnumConnections *ec = NULL, *ec2 = NULL;
            hr = IConnectionPoint_EnumConnections(cp, &ec);
            CHECK(SUCCEEDED(hr) && ec != NULL, "EnumConnections normal hr=0x%08lx", (unsigned long)hr);
            if (ec) {
                CONNECTDATA cd[2];
                ULONG got = 0;
                CHECK(IEnumConnections_Clone(ec, &ec2) == S_OK && ec2 != NULL, "EnumConnections Clone");
                CHECK(IEnumConnections_Next(ec, 2, cd, &got) == S_FALSE && got == 1 && cd[0].pUnk == (IUnknown *)&sink && cd[0].dwCookie == cookie,
                      "EnumConnections Next got=%lu", (unsigned long)got);
                if (got == 1 && cd[0].pUnk) IUnknown_Release(cd[0].pUnk);
                if (ec2) IEnumConnections_Release(ec2);
                IEnumConnections_Release(ec);
            }

            /* Re-entrant Skip(2) with 2 sinks during Next(2) must not OOB or underflow cursor */
            DummySink sink2 = { &vt, 1, NULL, 0 };
            DWORD cookie2 = 0;
            HRESULT hr2 = IConnectionPoint_Advise(cp, (IUnknown *)&sink2, &cookie2);
            CHECK(SUCCEEDED(hr2) && cookie2 != 0, "Advise sink2 hr=0x%08lx", (unsigned long)hr2);
            if (SUCCEEDED(hr2)) {
                ec = NULL;
                hr = IConnectionPoint_EnumConnections(cp, &ec);
                CHECK(SUCCEEDED(hr) && ec != NULL, "EnumConnections reenter-skip");
                if (ec) {
                    CONNECTDATA cd[2];
                    ULONG got = 0;
                    sink.reenter_ec = ec;
                    sink.reenter_mode = 1;
                    HRESULT nhr = IEnumConnections_Next(ec, 2, cd, &got);
                    CHECK(nhr == S_OK && got == 2, "EnumConnections Next reenter-skip hr=0x%08lx got=%lu",
                          (unsigned long)nhr, (unsigned long)got);
                    for (ULONG j = 0; j < got; j++) if (cd[j].pUnk) IUnknown_Release(cd[j].pUnk);
                    ULONG got_after = 99;
                    HRESULT nhr2 = IEnumConnections_Next(ec, 1, cd, &got_after);
                    CHECK(nhr2 == S_FALSE && got_after == 0, "EnumConnections Next after reenter-skip hr=0x%08lx got=%lu",
                          (unsigned long)nhr2, (unsigned long)got_after);
                    IEnumConnections_Release(ec);
                }

                /* Re-entrant Release() dropping last ref during Next() must not UAF */
                ec = NULL;
                hr = IConnectionPoint_EnumConnections(cp, &ec);
                CHECK(SUCCEEDED(hr) && ec != NULL, "EnumConnections reenter-release");
                if (ec) {
                    CONNECTDATA cd[1];
                    ULONG got = 0;
                    sink.reenter_ec = ec;
                    sink.reenter_mode = 2;
                    HRESULT nhr = IEnumConnections_Next(ec, 1, cd, &got);
                    CHECK(nhr == S_OK && got == 1, "EnumConnections Next reenter-release hr=0x%08lx got=%lu",
                          (unsigned long)nhr, (unsigned long)got);
                    if (got == 1 && cd[0].pUnk) IUnknown_Release(cd[0].pUnk);
                    /* ec was already released inside sink_addref */
                }
                CHECK(IConnectionPoint_Unadvise(cp, cookie2) == S_OK, "Unadvise sink2");
            }

            /* Now point sink's AddRef to NX page: EnumConnections + Next must NOT crash on NX AddRef */
            vt.AddRef = (ULONG (WINAPI *)(IUnknown *))nx_page;
            ec = NULL;
            hr = IConnectionPoint_EnumConnections(cp, &ec);
            if (SUCCEEDED(hr) && ec) {
                CONNECTDATA cd2[1];
                ULONG got2 = 0;
                HRESULT nhr = IEnumConnections_Next(ec, 1, cd2, &got2);
                CHECK(FAILED(nhr), "EnumConnections Next on NX AddRef -> 0x%08lx (want failure)", (unsigned long)nhr);
                IEnumConnections_Release(ec);
            }
            vt.AddRef = sink_addref;

            CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK, "Unadvise");
        }
        IConnectionPoint_Release(cp);
    }
    IConnectionPointContainer_Release(cpc);
    CoUninitialize();
}

/* ---- H14L-21 & H14L-51 (wlanapi) ---- */
typedef DWORD (WINAPI *fn_WlanOpenHandle)(DWORD, void *, DWORD *, HANDLE *);
typedef DWORD (WINAPI *fn_WlanCloseHandle)(HANDLE, void *);
typedef DWORD (WINAPI *fn_WlanRegisterNotification)(HANDLE, DWORD, BOOL, void *, void *, void *, DWORD *);
typedef DWORD (WINAPI *fn_WlanSetAutoConfigParameter)(HANDLE, DWORD, DWORD, const void *, void *);
typedef DWORD (WINAPI *fn_WlanSetProfile)(HANDLE, const GUID *, DWORD, const WCHAR *, const WCHAR *, BOOL, void *, DWORD *);
typedef DWORD (WINAPI *fn_WlanGetProfile)(HANDLE, const GUID *, const WCHAR *, void *, WCHAR **, DWORD *, DWORD *);
typedef DWORD (WINAPI *fn_WlanDeleteProfile)(HANDLE, const GUID *, const WCHAR *, void *);
typedef DWORD (WINAPI *fn_WlanSetSecuritySettings)(HANDLE, DWORD, const WCHAR *);
typedef DWORD (WINAPI *fn_WlanReasonCodeToString)(DWORD, DWORD, WCHAR *, void *);
typedef DWORD (WINAPI *fn_WlanExtractPsdIEDataList)(HANDLE, DWORD, const BYTE *, const WCHAR *, void *, void **);
typedef DWORD (WINAPI *fn_WlanSetPsdIEDataList)(HANDLE, const WCHAR *, const void *, void *);

static void test_wlanapi(void *nx_page, void *bad_page)
{
    HMODULE h = LoadLibraryA("wlanapi.dll");
    CHECK(h != NULL, "LoadLibrary wlanapi");
    if (!h) return;

    fn_WlanOpenHandle pOpen = (fn_WlanOpenHandle)(void *)GetProcAddress(h, "WlanOpenHandle");
    fn_WlanCloseHandle pClose = (fn_WlanCloseHandle)(void *)GetProcAddress(h, "WlanCloseHandle");
    fn_WlanRegisterNotification pReg = (fn_WlanRegisterNotification)(void *)GetProcAddress(h, "WlanRegisterNotification");
    fn_WlanSetAutoConfigParameter pSetAc = (fn_WlanSetAutoConfigParameter)(void *)GetProcAddress(h, "WlanSetAutoConfigParameter");
    fn_WlanSetProfile pSetProf = (fn_WlanSetProfile)(void *)GetProcAddress(h, "WlanSetProfile");
    fn_WlanGetProfile pGetProf = (fn_WlanGetProfile)(void *)GetProcAddress(h, "WlanGetProfile");
    fn_WlanDeleteProfile pDelProf = (fn_WlanDeleteProfile)(void *)GetProcAddress(h, "WlanDeleteProfile");
    fn_WlanSetSecuritySettings pSetSec = (fn_WlanSetSecuritySettings)(void *)GetProcAddress(h, "WlanSetSecuritySettings");
    fn_WlanReasonCodeToString pReason = (fn_WlanReasonCodeToString)(void *)GetProcAddress(h, "WlanReasonCodeToString");
    fn_WlanExtractPsdIEDataList pPsd = (fn_WlanExtractPsdIEDataList)(void *)GetProcAddress(h, "WlanExtractPsdIEDataList");
    fn_WlanSetPsdIEDataList pSetPsd = (fn_WlanSetPsdIEDataList)(void *)GetProcAddress(h, "WlanSetPsdIEDataList");

    DWORD neg = 0;
    HANDLE cli = NULL;
    CHECK(pOpen && pOpen(2, NULL, &neg, &cli) == ERROR_SUCCESS && cli != NULL, "WlanOpenHandle");
    if (!cli) return;

    /* H14L-51: NX callback rejected */
    if (pReg) {
        DWORD r = pReg(cli, 0xFFFFu, FALSE, nx_page, NULL, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanRegisterNotification NX cb -> %lu", (unsigned long)r);
    }

    /* H14L-21: unprobed string/data pointers and i386 pos+2 wrap */
    GUID g;
    memset(&g, 0x5A, sizeof(g));
    DWORD reason = 0;
    WCHAR *xml_out = NULL;
    if (pSetProf) {
        DWORD r = pSetProf(cli, &g, 0, (const WCHAR *)bad_page, NULL, TRUE, NULL, &reason);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanSetProfile bad xml -> %lu", (unsigned long)r);
    }
    if (pGetProf) {
        DWORD r = pGetProf(cli, &g, (const WCHAR *)bad_page, NULL, &xml_out, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanGetProfile bad name -> %lu", (unsigned long)r);
    }
    if (pDelProf) {
        DWORD r = pDelProf(cli, &g, (const WCHAR *)bad_page, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanDeleteProfile bad name -> %lu", (unsigned long)r);
    }
    if (pSetSec) {
        DWORD r = pSetSec(cli, 0, (const WCHAR *)bad_page);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanSetSecuritySettings bad sddl -> %lu", (unsigned long)r);
    }
    if (pSetAc) {
        DWORD r = pSetAc(cli, 1, sizeof(DWORD), bad_page, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanSetAutoConfigParameter bad pData -> %lu", (unsigned long)r);
    }
    if (pReason) {
        DWORD r = pReason(0, 64, (WCHAR *)bad_page, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanReasonCodeToString bad buf -> %lu", (unsigned long)r);
    }
    if (pPsd) {
        void *out = NULL;
        BYTE ie[8] = { 0 };
        DWORD r = pPsd(cli, 0xFFFFFFFFu, ie, L"fmt", NULL, &out);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanExtractPsdIEDataList 0xFFFFFFFF -> %lu", (unsigned long)r);
        r = pPsd(cli, sizeof(ie), (const BYTE *)bad_page, L"fmt", NULL, &out);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanExtractPsdIEDataList bad data -> %lu", (unsigned long)r);
        r = pPsd(cli, sizeof(ie), ie, (const WCHAR *)bad_page, NULL, &out);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanExtractPsdIEDataList bad fmt -> %lu", (unsigned long)r);
    }

    if (pSetPsd) {
        DWORD r = pSetPsd(cli, (const WCHAR *)bad_page, NULL, NULL);
        CHECK(r == ERROR_INVALID_PARAMETER, "WlanSetPsdIEDataList bad fmt -> %lu", (unsigned long)r);
    }

    pClose(cli, NULL);
}

/* ---- H14L-47 (wpcap pcap_dump is_live_dumper guard) ---- */
typedef struct { LONG tv_sec; LONG tv_usec; uint32_t caplen; uint32_t len; } TT_PCAP_HDR;
typedef void *(__cdecl *fn_pcap_open_dead)(int, int);
typedef void  (__cdecl *fn_pcap_close)(void *);
typedef void *(__cdecl *fn_pcap_dump_open)(void *, const char *);
typedef void  (__cdecl *fn_pcap_dump)(uint8_t *, const TT_PCAP_HDR *, const uint8_t *);
typedef void  (__cdecl *fn_pcap_dump_close)(void *);

static void test_wpcap(void *bad_page)
{
    HMODULE h = LoadLibraryA("wpcap.dll");
    CHECK(h != NULL, "LoadLibrary wpcap");
    if (!h) return;

    fn_pcap_open_dead pDead = (fn_pcap_open_dead)(void *)GetProcAddress(h, "pcap_open_dead");
    fn_pcap_close pClose = (fn_pcap_close)(void *)GetProcAddress(h, "pcap_close");
    fn_pcap_dump_open pDumpOpen = (fn_pcap_dump_open)(void *)GetProcAddress(h, "pcap_dump_open");
    fn_pcap_dump pDump = (fn_pcap_dump)(void *)GetProcAddress(h, "pcap_dump");
    fn_pcap_dump_close pDumpClose = (fn_pcap_dump_close)(void *)GetProcAddress(h, "pcap_dump_close");
    CHECK(pDead && pClose && pDumpOpen && pDump && pDumpClose, "wpcap exports");
    if (!pDead || !pClose || !pDumpOpen || !pDump || !pDumpClose) return;

    TT_PCAP_HDR hdr = { 1, 2, 4, 4 };
    uint8_t pkt[4] = { 1, 2, 3, 4 };

    /* Bogus/unmapped dumper pointer must NOT crash */
    pDump((uint8_t *)bad_page, &hdr, pkt);

    /* Closed dumper pointer must NOT UAF */
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    snprintf(path, sizeof(path), "%sh14l_wpcap_%lu.pcap", tmpdir, (unsigned long)GetCurrentProcessId());
    void *ph = pDead(1, 65535);
    CHECK(ph != NULL, "pcap_open_dead");
    if (ph) {
        void *d = pDumpOpen(ph, path);
        CHECK(d != NULL, "pcap_dump_open");
        if (d) {
            pDump((uint8_t *)d, &hdr, pkt);
            pDumpClose(d);
            /* UAF call after close: must be safely ignored */
            pDump((uint8_t *)d, &hdr, pkt);
        }
        pClose(ph);
        DeleteFileA(path);
    }
}

/* ---- H14L-53 (rasapi32 probes) ---- */
typedef DWORD (WINAPI *fn_RasDialW)(void *, const WCHAR *, void *, DWORD, void *, HANDLE *);
typedef DWORD (WINAPI *fn_RasValidateEntryNameW)(const WCHAR *, const WCHAR *);
typedef DWORD (WINAPI *fn_RasGetAutodialAddressW)(const WCHAR *, DWORD *, void *, DWORD *, DWORD *);
typedef DWORD (WINAPI *fn_RasSetAutodialAddressW)(const WCHAR *, DWORD, void *, DWORD, DWORD);
typedef DWORD (WINAPI *fn_RasEnumAutodialAddressesW)(WCHAR **, DWORD *, DWORD *);

static void test_rasapi32(void *bad_page)
{
    HMODULE h = LoadLibraryA("rasapi32.dll");
    CHECK(h != NULL, "LoadLibrary rasapi32");
    if (!h) return;

    fn_RasDialW pDial = (fn_RasDialW)(void *)GetProcAddress(h, "RasDialW");
    fn_RasValidateEntryNameW pVal = (fn_RasValidateEntryNameW)(void *)GetProcAddress(h, "RasValidateEntryNameW");
    fn_RasGetAutodialAddressW pGetAd = (fn_RasGetAutodialAddressW)(void *)GetProcAddress(h, "RasGetAutodialAddressW");
    fn_RasSetAutodialAddressW pSetAd = (fn_RasSetAutodialAddressW)(void *)GetProcAddress(h, "RasSetAutodialAddressW");
    fn_RasEnumAutodialAddressesW pEnumAd = (fn_RasEnumAutodialAddressesW)(void *)GetProcAddress(h, "RasEnumAutodialAddressesW");
    CHECK(pDial && pVal && pGetAd && pSetAd && pEnumAd, "rasapi32 exports");

    HANDLE ch = NULL;
    DWORD cb = 0, cnt = 0;
    if (pDial) {
        CHECK(pDial(NULL, NULL, bad_page, 0, NULL, &ch) == ERROR_INVALID_PARAMETER, "RasDialW bad params");
        CHECK(pDial(NULL, NULL, bad_page, 0, NULL, (HANDLE *)bad_page) == ERROR_INVALID_PARAMETER, "RasDialW bad out");
    }
    if (pVal) {
        DWORD r = pVal((const WCHAR *)bad_page, L"TestEntry");
        CHECK(r != 0, "RasValidateEntryNameW bad book -> %lu", (unsigned long)r);
        r = pVal(NULL, (const WCHAR *)bad_page);
        CHECK(r != 0, "RasValidateEntryNameW bad entry -> %lu", (unsigned long)r);
    }
    if (pGetAd) {
        CHECK(pGetAd(L"example.com", NULL, bad_page, &cb, &cnt) == ERROR_INVALID_PARAMETER, "RasGetAutodialAddressW bad e");
        CHECK(pGetAd((const WCHAR *)bad_page, NULL, NULL, &cb, &cnt) == ERROR_INVALID_PARAMETER, "RasGetAutodialAddressW bad addr");
    }
    if (pSetAd) {
        CHECK(pSetAd(L"example.com", 0, bad_page, 0xFFFFFFFFu, 1000u) == ERROR_INVALID_PARAMETER, "RasSetAutodialAddressW bad e array");
        CHECK(pSetAd((const WCHAR *)bad_page, 0, NULL, 0, 0) == ERROR_INVALID_PARAMETER, "RasSetAutodialAddressW bad addr");
    }
    if (pEnumAd) {
        CHECK(pEnumAd(NULL, (DWORD *)bad_page, &cnt) == ERROR_INVALID_PARAMETER, "RasEnumAutodialAddressesW bad cb");
        CHECK(pEnumAd(NULL, &cb, (DWORD *)bad_page) == ERROR_INVALID_PARAMETER, "RasEnumAutodialAddressesW bad n");
    }
}

/* ---- H14L-53 & H14L-56 (dirwatch FindFirstChangeNotification probes + APC unwind) ---- */
static jmp_buf g_dw_jb;
static volatile int g_dw_apc_hits = 0;
static void CALLBACK dw_unwind_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)err; (void)bytes; (void)ov;
    g_dw_apc_hits++;
    longjmp(g_dw_jb, 1);
}

static void test_dirwatch(void *bad_page)
{
    /* H14L-53: unreadable path must return INVALID_HANDLE_VALUE, not crash */
    HANDLE h = FindFirstChangeNotificationW((const WCHAR *)bad_page, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CHECK(h == INVALID_HANDLE_VALUE, "FindFirstChangeNotificationW bad path");
    h = FindFirstChangeNotificationA((const char *)bad_page, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);
    CHECK(h == INVALID_HANDLE_VALUE, "FindFirstChangeNotificationA bad path");

    /* H14L-56: APC unwind out of ReadDirectoryChangesW completion routine */
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%sh14l_dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    HANDLE hd = CreateFileW(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "CreateFileW dir for ReadDirectoryChangesW");
    if (hd != INVALID_HANDLE_VALUE) {
        BYTE buf[1024];
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        BOOL ok = ReadDirectoryChangesW(hd, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME,
                                        NULL, &ov, dw_unwind_apc);
        CHECK(ok, "ReadDirectoryChangesW armed");
        wsprintfW(fpath, L"%s\\ping.txt", dir);
        HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

        g_dw_apc_hits = 0;
        if (setjmp(g_dw_jb) == 0) {
            SleepEx(1000, TRUE);
        }
        CHECK(g_dw_apc_hits == 1, "ReadDirectoryChangesW APC unwind hits=%d", g_dw_apc_hits);
        CloseHandle(hd);
        DeleteFileW(fpath);
    }
    RemoveDirectoryW(dir);
}

/* ---- H14L-51 & H14L-62 (wnf) ---- */
typedef LONG (WINAPI *fn_RtlSubscribeWnfStateChangeNotification)(void **, uint64_t, ULONG, void *, void *, const void *, ULONG, ULONG);
typedef LONG (WINAPI *fn_RtlUnsubscribeWnfNotificationWaitForCompletion)(void *);

static LONG WINAPI wnf_dummy_cb(uint64_t state, uint32_t stamp, const void *type, void *ctx, const void *buf, ULONG sz)
{
    (void)state; (void)stamp; (void)type; (void)ctx; (void)buf; (void)sz;
    return 0;
}

static void test_wnf(void *nx_page)
{
    HMODULE h = GetModuleHandleA("ntdll.dll");
    fn_RtlSubscribeWnfStateChangeNotification pSub =
        (fn_RtlSubscribeWnfStateChangeNotification)(void *)GetProcAddress(h, "RtlSubscribeWnfStateChangeNotification");
    fn_RtlUnsubscribeWnfNotificationWaitForCompletion pUnsub =
        (fn_RtlUnsubscribeWnfNotificationWaitForCompletion)(void *)GetProcAddress(h, "RtlUnsubscribeWnfNotificationWaitForCompletion");
    CHECK(pSub && pUnsub, "wnf exports present");
    if (!pSub || !pUnsub) return;

    const uint64_t WNF_SHEL_FG = 0x0D83063EA3BC7875ULL;
    void *sub = NULL;

    /* H14L-51: NX callback rejected */
    LONG st = pSub(&sub, WNF_SHEL_FG, 0, nx_page, NULL, NULL, 0, 0);
    CHECK((DWORD)st == 0xC000000Du, "RtlSubscribeWnfStateChangeNotification NX cb -> 0x%08lx", (unsigned long)st);

    /* H14L-62: duplicate unsubscribe on WNF_SHEL_FOREGROUND must fail with STATUS_INVALID_PARAMETER */
    sub = NULL;
    st = pSub(&sub, WNF_SHEL_FG, 0, (void *)wnf_dummy_cb, NULL, NULL, 0, 0);
    CHECK(st == 0 && sub != NULL, "RtlSubscribeWnfStateChangeNotification valid -> 0x%08lx", (unsigned long)st);
    if (st == 0 && sub) {
        LONG u1 = pUnsub(sub);
        LONG u2 = pUnsub(sub);
        CHECK(u1 == 0, "first RtlUnsubscribeWnfNotificationWaitForCompletion -> 0x%08lx", (unsigned long)u1);
        CHECK((DWORD)u2 == 0xC000000Du, "duplicate RtlUnsubscribeWnfNotificationWaitForCompletion -> 0x%08lx (want 0xC000000D)",
              (unsigned long)u2);
    }
}

int main(void)
{
    void *nx_page = alloc_nx_page();
    void *bad_page = alloc_noaccess_page();
    CHECK(nx_page && bad_page, "alloc guard pages");
    if (!nx_page || !bad_page) return 1;

    test_iphlpapi(nx_page, bad_page);
    test_cfgmgr32(nx_page);
    test_nsi(bad_page);
    test_netapi(bad_page);
    test_netprofm(nx_page);
    test_wlanapi(nx_page, bad_page);
    test_wpcap(bad_page);
    test_rasapi32(bad_page);
    test_dirwatch(bad_page);
    test_wnf(nx_page);

    VirtualFree(nx_page, 0, MEM_RELEASE);
    VirtualFree(bad_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H14L_NETHW_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H14L_NETHW_1440 OK\n");
    return 0;
}
