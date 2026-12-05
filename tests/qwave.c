/* qwave: qWAVE flows mark a socket's packets with the traffic type's DSCP value (src/qwave.cpp).
 * Checks the handle and flow rules and their error codes, and the IP traffic class the socket gets
 * (IP_TOS / IPV6_TCLASS read back through getsockopt) and gets back when it leaves its flow. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <netfw.h>
#include <fwpmu.h>
#include <qos2.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define FAILS_WITH(call, err) do { SetLastError(0xdeadbeef); BOOL r_ = (call); DWORD e_ = GetLastError(); \
    if (r_ || e_ != (DWORD)(err)) { printf("FAIL line %d: %s: %d, error %lu (want %lu)\n", __LINE__, #call, r_, e_, (DWORD)(err)); fails++; } } while (0)

static int tos(SOCKET s, int v6)
{
    int v = -1, l = sizeof v;
    if (getsockopt(s, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_TCLASS : IP_TOS, (char *)&v, &l)) return -1;
    return v;
}

/* ---- Minimal NATUPnP C COM definitions (mingw-w64 lacks natupnp.h) ---- */
DEFINE_GUID(CLSID_UPnPNAT_, 0xae1e00aa, 0x3fd5, 0x403c, 0x8a, 0x27, 0x2b, 0xbd, 0xc3, 0x0c, 0xd0, 0xe1);
DEFINE_GUID(IID_IUPnPNAT_,  0xb171c812, 0xcc76, 0x485a, 0x94, 0xd8, 0xb6, 0xb3, 0xa2, 0x79, 0x4e, 0x99);
DEFINE_GUID(IID_INATEventManager_, 0x624bd588, 0x9060, 0x4109, 0xb0, 0xb0, 0x1a, 0xdb, 0xbc, 0xac, 0x32, 0xdf);
DEFINE_GUID(IID_IProvideClassInfo_, 0xb196b283, 0xbab4, 0x101a, 0xb6, 0x9c, 0x00, 0xaa, 0x00, 0x34, 0x1d, 0x07);

typedef struct INATEventManager_ I_NATEventManager;
typedef struct INATEventManagerVtbl_ {
    HRESULT (WINAPI *QueryInterface)(I_NATEventManager *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(I_NATEventManager *);
    ULONG   (WINAPI *Release)(I_NATEventManager *);
    HRESULT (WINAPI *GetTypeInfoCount)(I_NATEventManager *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(I_NATEventManager *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(I_NATEventManager *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(I_NATEventManager *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_ExternalIPAddressCallback)(I_NATEventManager *, IUnknown *);
    HRESULT (WINAPI *put_NumberOfEntriesCallback)(I_NATEventManager *, IUnknown *);
} INATEventManagerVtbl_;
struct INATEventManager_ { const INATEventManagerVtbl_ *lpVtbl; };

typedef struct IUPnPNAT_ I_UPnPNAT;
typedef struct IUPnPNATVtbl_ {
    HRESULT (WINAPI *QueryInterface)(I_UPnPNAT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(I_UPnPNAT *);
    ULONG   (WINAPI *Release)(I_UPnPNAT *);
    HRESULT (WINAPI *GetTypeInfoCount)(I_UPnPNAT *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(I_UPnPNAT *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(I_UPnPNAT *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(I_UPnPNAT *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_StaticPortMappingCollection)(I_UPnPNAT *, void **);
    HRESULT (WINAPI *get_DynamicPortMappingCollection)(I_UPnPNAT *, void **);
    HRESULT (WINAPI *get_NATEventManager)(I_UPnPNAT *, I_NATEventManager **);
} IUPnPNATVtbl_;
struct IUPnPNAT_ { const IUPnPNATVtbl_ *lpVtbl; };

static void test_hnetcfg(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));

    /* DLL exports & DllGetClassObject */
    HMODULE mod = LoadLibraryA("hnetcfg.dll");
    CHECK(mod != NULL);
    if (mod) {
        typedef HRESULT (WINAPI *dgco_t)(REFCLSID, REFIID, void **);
        typedef HRESULT (WINAPI *void_hr_t)(void);
        dgco_t dgco = (dgco_t)GetProcAddress(mod, "DllGetClassObject");
        void_hr_t dcu = (void_hr_t)GetProcAddress(mod, "DllCanUnloadNow");
        void_hr_t drs = (void_hr_t)GetProcAddress(mod, "DllRegisterServer");
        void_hr_t dus = (void_hr_t)GetProcAddress(mod, "DllUnregisterServer");
        CHECK(dgco && dcu && drs && dus);
        if (dcu) CHECK(dcu() == S_FALSE);
        if (drs) CHECK(drs() == S_OK);
        if (dus) CHECK(dus() == S_OK);
        if (dgco) {
            IClassFactory *cf = NULL;
            CHECK(dgco(&CLSID_NetFwPolicy2, &IID_IClassFactory, NULL) == E_POINTER);
            CHECK(dgco(NULL, &IID_IClassFactory, (void **)&cf) == E_INVALIDARG);
            CHECK(dgco(&IID_IUnknown, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE && !cf);
            CHECK(dgco(&CLSID_NetFwPolicy2, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
            if (cf) {
                INetFwPolicy2 *p2 = NULL;
                CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_INetFwPolicy2, (void **)&p2) == S_OK && p2 != NULL);
                if (p2) INetFwPolicy2_Release(p2);
                IClassFactory_Release(cf);
            }
        }
        FreeLibrary(mod);
    }

    /* ProgID resolution for all 8 classes */
    {
        CLSID c;
        CHECK(CLSIDFromProgID(L"HNetCfg.FwMgr", &c) == S_OK && IsEqualCLSID(&c, &CLSID_NetFwMgr));
        CHECK(CLSIDFromProgID(L"HNetCfg.FwPolicy2", &c) == S_OK && IsEqualCLSID(&c, &CLSID_NetFwPolicy2));
        CHECK(CLSIDFromProgID(L"HNetCfg.FWRule", &c) == S_OK && IsEqualCLSID(&c, &CLSID_NetFwRule));
        CHECK(CLSIDFromProgID(L"HNetCfg.FwAuthorizedApplication", &c) == S_OK && IsEqualCLSID(&c, &CLSID_NetFwAuthorizedApplication));
        CHECK(CLSIDFromProgID(L"HNetCfg.FwOpenPort", &c) == S_OK && IsEqualCLSID(&c, &CLSID_NetFwOpenPort));
        CHECK(CLSIDFromProgID(L"HNetCfg.FwProduct", &c) == S_OK && IsEqualCLSID(&c, &CLSID_NetFwProduct));
        CHECK(CLSIDFromProgID(L"HNetCfg.FwProducts", &c) == S_OK && IsEqualCLSID(&c, &CLSID_NetFwProducts));
        CHECK(CLSIDFromProgID(L"HNetCfg.NATUPnP", &c) == S_OK && IsEqualCLSID(&c, &CLSID_UPnPNAT_));
    }

    /* 1. NetFwPolicy2 + INetFwRules + INetFwRule/2/3 + ServiceRestriction */
    INetFwPolicy2 *p2 = NULL;
    CHECK(CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&p2) == S_OK && p2);
    if (p2) {
        INetFwRules *rules = NULL, *rules2 = NULL;
        CHECK(INetFwPolicy2_QueryInterface(p2, &IID_INetFwRules, (void **)&rules) == E_NOINTERFACE);
        CHECK(INetFwPolicy2_get_Rules(p2, NULL) == E_POINTER);
        CHECK(INetFwPolicy2_get_Rules(p2, &rules) == S_OK && rules);
        CHECK(INetFwPolicy2_get_Rules(p2, &rules2) == S_OK && rules2 == rules);

        /* ServiceRestriction returns distinct rules object */
        INetFwServiceRestriction *sr = NULL;
        CHECK(INetFwPolicy2_get_ServiceRestriction(p2, &sr) == S_OK && sr);
        if (sr) {
            INetFwRules *rules3 = NULL;
            CHECK(INetFwServiceRestriction_get_Rules(sr, &rules3) == S_OK && rules3 && rules3 != rules);
            if (rules3) INetFwRules_Release(rules3);
            BSTR sn = SysAllocString(L"TestSvc"), ap = SysAllocString(L"C:\\test.exe");
            VARIANT_BOOL restr = VARIANT_TRUE;
            CHECK(INetFwServiceRestriction_ServiceRestricted(sr, sn, ap, &restr) == S_OK && restr == VARIANT_FALSE);
            CHECK(INetFwServiceRestriction_RestrictService(sr, sn, ap, VARIANT_TRUE, VARIANT_FALSE) == S_OK);
            CHECK(INetFwServiceRestriction_ServiceRestricted(sr, sn, ap, &restr) == S_OK && restr == VARIANT_TRUE);
            SysFreeString(sn); SysFreeString(ap);
            INetFwServiceRestriction_Release(sr);
        }

        LONG ptypes = 0;
        CHECK(INetFwPolicy2_get_CurrentProfileTypes(p2, NULL) == E_POINTER);
        CHECK(INetFwPolicy2_get_CurrentProfileTypes(p2, &ptypes) == S_OK && ptypes == NET_FW_PROFILE2_PRIVATE);

        VARIANT_BOOL en = VARIANT_FALSE;
        CHECK(INetFwPolicy2_get_FirewallEnabled(p2, NET_FW_PROFILE2_ALL, &en) == E_INVALIDARG);
        CHECK(INetFwPolicy2_get_FirewallEnabled(p2, NET_FW_PROFILE2_PRIVATE, &en) == S_OK);
        CHECK(INetFwPolicy2_put_FirewallEnabled(p2, NET_FW_PROFILE2_PRIVATE, VARIANT_FALSE) == S_OK);
        CHECK(INetFwPolicy2_get_FirewallEnabled(p2, NET_FW_PROFILE2_PRIVATE, &en) == S_OK && en == VARIANT_FALSE);
        CHECK(INetFwPolicy2_put_FirewallEnabled(p2, NET_FW_PROFILE2_ALL, VARIANT_TRUE) == S_OK);
        CHECK(INetFwPolicy2_get_FirewallEnabled(p2, NET_FW_PROFILE2_PUBLIC, &en) == S_OK && en == VARIANT_TRUE);

        NET_FW_MODIFY_STATE ms = NET_FW_MODIFY_STATE_GP_OVERRIDE;
        CHECK(INetFwPolicy2_put_BlockAllInboundTraffic(p2, NET_FW_PROFILE2_PRIVATE, VARIANT_TRUE) == S_OK);
        CHECK(INetFwPolicy2_get_LocalPolicyModifyState(p2, &ms) == S_OK && ms == NET_FW_MODIFY_STATE_INBOUND_BLOCKED);
        CHECK(INetFwPolicy2_put_BlockAllInboundTraffic(p2, NET_FW_PROFILE2_PRIVATE, VARIANT_FALSE) == S_OK);
        CHECK(INetFwPolicy2_get_LocalPolicyModifyState(p2, &ms) == S_OK && ms == NET_FW_MODIFY_STATE_OK);

        NET_FW_ACTION act = NET_FW_ACTION_MAX;
        CHECK(INetFwPolicy2_get_DefaultInboundAction(p2, NET_FW_PROFILE2_PRIVATE, &act) == S_OK && act == NET_FW_ACTION_BLOCK);
        CHECK(INetFwPolicy2_get_DefaultOutboundAction(p2, NET_FW_PROFILE2_PRIVATE, &act) == S_OK && act == NET_FW_ACTION_ALLOW);
        CHECK(INetFwPolicy2_put_DefaultInboundAction(p2, NET_FW_PROFILE2_PRIVATE, (NET_FW_ACTION)99) == E_INVALIDARG);

        /* By-value VARIANT ABI check on x64 and i386 */
        VARIANT v_in, v_out;
        VariantInit(&v_in); VariantInit(&v_out);
        v_in.vt = VT_I4; v_in.lVal = 42;
        CHECK(INetFwPolicy2_put_ExcludedInterfaces(p2, NET_FW_PROFILE2_PRIVATE, v_in) == S_OK);
        CHECK(INetFwPolicy2_get_ExcludedInterfaces(p2, NET_FW_PROFILE2_PRIVATE, &v_out) == S_OK && v_out.vt == VT_I4 && v_out.lVal == 42);
        VariantClear(&v_out);
        VariantInit(&v_in);
        CHECK(INetFwPolicy2_put_ExcludedInterfaces(p2, NET_FW_PROFILE2_PRIVATE, v_in) == S_OK);

        /* Rule creation, INetFwRule/2/3 properties, Add/Item/Enum/Grouping/Remove */
        INetFwRule *rule = NULL;
        CHECK(CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&rule) == S_OK && rule);
        if (rule && rules) {
            LONG proto = 0, profs = 0, edge_opt = -1, sflags = -1;
            NET_FW_RULE_DIRECTION dir = NET_FW_RULE_DIR_MAX;
            CHECK(INetFwRule_get_Protocol(rule, &proto) == S_OK && proto == 256 /* NET_FW_IP_PROTOCOL_ANY */);
            CHECK(INetFwRule_get_Direction(rule, &dir) == S_OK && dir == NET_FW_RULE_DIR_IN);
            CHECK(INetFwRule_get_Action(rule, &act) == S_OK && act == NET_FW_ACTION_ALLOW);
            CHECK(INetFwRule_get_Profiles(rule, &profs) == S_OK && profs == NET_FW_PROFILE2_ALL);
            CHECK(INetFwRule_put_Direction(rule, (NET_FW_RULE_DIRECTION)99) == E_INVALIDARG);
            CHECK(INetFwRule_put_Action(rule, (NET_FW_ACTION)99) == E_INVALIDARG);
            CHECK(INetFwRule_put_Protocol(rule, 999) == E_INVALIDARG);

            /* Unnamed rule fails Add */
            CHECK(INetFwRules_Add(rules, NULL) == E_POINTER);
            CHECK(INetFwRules_Add(rules, rule) == E_INVALIDARG);

            BSTR b_name = SysAllocString(L"TitaniaTestRule");
            BSTR b_desc = SysAllocString(L"Allow game traffic");
            BSTR b_port = SysAllocString(L"27015-27020");
            BSTR b_grp  = SysAllocString(L"TitaniaGroup");
            CHECK(INetFwRule_put_Name(rule, b_name) == S_OK);
            CHECK(INetFwRule_put_Description(rule, b_desc) == S_OK);
            CHECK(INetFwRule_put_Protocol(rule, NET_FW_IP_PROTOCOL_TCP) == S_OK);
            CHECK(INetFwRule_put_LocalPorts(rule, b_port) == S_OK);
            CHECK(INetFwRule_put_Grouping(rule, b_grp) == S_OK);
            CHECK(INetFwRule_put_Enabled(rule, VARIANT_TRUE) == S_OK);
            VARIANT r_if, r_if_out;
            VariantInit(&r_if); VariantInit(&r_if_out);
            r_if.vt = VT_I4; r_if.lVal = 7;
            CHECK(INetFwRule_put_Interfaces(rule, r_if) == S_OK);
            CHECK(INetFwRule_get_Interfaces(rule, &r_if_out) == S_OK && r_if_out.vt == VT_I4 && r_if_out.lVal == 7);
            VariantClear(&r_if_out);

            /* INetFwRule2 & INetFwRule3 */
            INetFwRule2 *r2i = NULL;
            INetFwRule3 *r3i = NULL;
            CHECK(INetFwRule_QueryInterface(rule, &IID_INetFwRule2, (void **)&r2i) == S_OK && r2i);
            CHECK(INetFwRule_QueryInterface(rule, &IID_INetFwRule3, (void **)&r3i) == S_OK && r3i);
            if (r2i) {
                CHECK(INetFwRule2_put_EdgeTraversalOptions(r2i, 99) == E_INVALIDARG);
                CHECK(INetFwRule2_put_EdgeTraversalOptions(r2i, 1) == S_OK);
                CHECK(INetFwRule2_get_EdgeTraversalOptions(r2i, &edge_opt) == S_OK && edge_opt == 1);
                INetFwRule2_Release(r2i);
            }
            if (r3i) {
                BSTR pkg = SysAllocString(L"S-1-15-2-1");
                CHECK(INetFwRule3_put_LocalAppPackageId(r3i, pkg) == S_OK);
                CHECK(INetFwRule3_put_SecureFlags(r3i, 3) == S_OK);
                SysFreeString(pkg);
                INetFwRule3_Release(r3i);
            }

            /* Clean any leftover from prior runs then Add */
            INetFwRules_Remove(rules, b_name);
            LONG cnt0 = -1, cnt1 = -1;
            CHECK(INetFwRules_get_Count(rules, &cnt0) == S_OK);
            CHECK(INetFwRules_Add(rules, rule) == S_OK);
            CHECK(INetFwRules_get_Count(rules, &cnt1) == S_OK && cnt1 == cnt0 + 1);

            /* Case-insensitive Item lookup + live mutation + prefix registry persistence */
            {
                HKEY rk = NULL;
                int reg_found = 0;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                                  L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules",
                                  0, KEY_READ, &rk) == ERROR_SUCCESS) {
                    WCHAR vn[128], vd[1024];
                    for (DWORD idx = 0;; idx++) {
                        DWORD vnl = 128, vdl = sizeof vd, vt = 0;
                        if (RegEnumValueW(rk, idx, vn, &vnl, NULL, &vt, (BYTE *)vd, &vdl) != ERROR_SUCCESS) break;
                        if (vt == REG_SZ && wcsstr(vd, L"Name=TitaniaTestRule|")) reg_found++;
                    }
                    RegCloseKey(rk);
                }
                CHECK(reg_found == 1);
            }
            BSTR b_upper = SysAllocString(L"TITANIATESTRULE");
            INetFwRule *got = NULL;
            CHECK(INetFwRules_Item(rules, b_upper, &got) == S_OK && got);
            if (got) {
                BSTR out_s = NULL;
                CHECK(INetFwRule_get_LocalPorts(got, &out_s) == S_OK && out_s && !wcscmp(out_s, L"27015-27020"));
                SysFreeString(out_s);
                CHECK(INetFwRule_put_Name(got, NULL) == E_INVALIDARG);
                CHECK(INetFwRule_get_Protocol(got, &proto) == S_OK && proto == NET_FW_IP_PROTOCOL_TCP);
                CHECK(INetFwRule_get_EdgeTraversal(got, &en) == S_OK && en == VARIANT_TRUE);
                INetFwRule3 *got3 = NULL;
                CHECK(INetFwRule_QueryInterface(got, &IID_INetFwRule3, (void **)&got3) == S_OK && got3);
                if (got3) {
                    CHECK(INetFwRule3_get_SecureFlags(got3, &sflags) == S_OK && sflags == 3);
                    INetFwRule3_Release(got3);
                }
                BSTR b_desc2 = SysAllocString(L"Updated desc");
                CHECK(INetFwRule_put_Description(got, b_desc2) == S_OK);
                SysFreeString(b_desc2);
                INetFwRule_Release(got);
            }
            CHECK(INetFwRules_Item(rules, b_name, &got) == S_OK && got);
            if (got) {
                BSTR out_s = NULL;
                CHECK(INetFwRule_get_Description(got, &out_s) == S_OK && out_s && !wcscmp(out_s, L"Updated desc"));
                SysFreeString(out_s);
                INetFwRule_Release(got);
            }

            /* Rule group enable/disable */
            CHECK(INetFwPolicy2_get_IsRuleGroupCurrentlyEnabled(p2, b_grp, &en) == S_OK && en == VARIANT_TRUE);
            CHECK(INetFwPolicy2_EnableRuleGroup(p2, NET_FW_PROFILE2_ALL, b_grp, VARIANT_FALSE) == S_OK);
            CHECK(INetFwPolicy2_get_IsRuleGroupCurrentlyEnabled(p2, b_grp, &en) == S_OK && en == VARIANT_FALSE);
            BSTR b_nogrp = SysAllocString(L"NoSuchGroup_346");
            CHECK(INetFwPolicy2_EnableRuleGroup(p2, NET_FW_PROFILE2_ALL, b_nogrp, VARIANT_TRUE) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
            SysFreeString(b_nogrp);

            /* IEnumVARIANT enumeration */
            CHECK(INetFwRules_get__NewEnum(rules, NULL) == E_POINTER);
            IUnknown *eunk = NULL;
            CHECK(INetFwRules_get__NewEnum(rules, &eunk) == S_OK && eunk);
            if (eunk) {
                IEnumVARIANT *ev = NULL;
                CHECK(IUnknown_QueryInterface(eunk, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev);
                IUnknown_Release(eunk);
                if (ev) {
                    int found_ours = 0;
                    VARIANT item;
                    ULONG fetched = 0;
                    VariantInit(&item);
                    while (IEnumVARIANT_Next(ev, 1, &item, &fetched) == S_OK && fetched == 1) {
                        CHECK(item.vt == VT_DISPATCH && item.pdispVal != NULL);
                        INetFwRule *er = NULL;
                        if (item.pdispVal && IDispatch_QueryInterface(item.pdispVal, &IID_INetFwRule, (void **)&er) == S_OK && er) {
                            BSTR nm = NULL;
                            if (INetFwRule_get_Name(er, &nm) == S_OK && nm && !wcscmp(nm, L"TitaniaTestRule")) found_ours++;
                            SysFreeString(nm);
                            INetFwRule_Release(er);
                        }
                        VariantClear(&item);
                    }
                    CHECK(found_ours == 1);
                    IEnumVARIANT *ev2 = NULL;
                    CHECK(IEnumVARIANT_Reset(ev) == S_OK);
                    CHECK(IEnumVARIANT_Clone(ev, &ev2) == S_OK && ev2);
                    if (ev2) IEnumVARIANT_Release(ev2);
                    IEnumVARIANT_Release(ev);
                }
            }

            /* Remove & verify gone */
            CHECK(INetFwRules_Remove(rules, NULL) == E_INVALIDARG);
            CHECK(INetFwRules_Remove(rules, b_name) == S_OK);
            CHECK(INetFwRules_Item(rules, b_name, &got) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !got);
            CHECK(INetFwRules_Remove(rules, b_name) == S_OK); /* idempotent */

            SysFreeString(b_name); SysFreeString(b_desc); SysFreeString(b_port);
            SysFreeString(b_grp); SysFreeString(b_upper);
            INetFwRule_Release(rule);
        }
        if (rules) INetFwRules_Release(rules);
        if (rules2) INetFwRules_Release(rules2);
        INetFwPolicy2_Release(p2);
    }

    /* 2. NetFwMgr -> Policy -> Profile -> AuthorizedApplications, OpenPorts, Services, IcmpSettings, RemoteAdmin */
    INetFwMgr *mgr = NULL;
    CHECK(CoCreateInstance(&CLSID_NetFwMgr, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwMgr, (void **)&mgr) == S_OK && mgr);
    if (mgr) {
        INetFwPolicy *pol = NULL;
        INetFwPolicy2 *no2 = NULL;
        CHECK(INetFwMgr_QueryInterface(mgr, &IID_INetFwPolicy, (void **)&pol) == E_NOINTERFACE);
        CHECK(INetFwMgr_QueryInterface(mgr, &IID_INetFwPolicy2, (void **)&no2) == E_NOINTERFACE);

        NET_FW_PROFILE_TYPE pt = NET_FW_PROFILE_TYPE_MAX;
        CHECK(INetFwMgr_get_CurrentProfileType(mgr, &pt) == S_OK && pt == NET_FW_PROFILE_STANDARD);
        CHECK(INetFwMgr_get_LocalPolicy(mgr, &pol) == S_OK && pol);
        if (pol) {
            INetFwProfile *prof = NULL, *dom = NULL;
            CHECK(INetFwPolicy_GetProfileByType(pol, (NET_FW_PROFILE_TYPE)99, &dom) == E_INVALIDARG);
            CHECK(INetFwPolicy_GetProfileByType(pol, NET_FW_PROFILE_DOMAIN, &dom) == S_OK && dom);
            if (dom) {
                NET_FW_PROFILE_TYPE dpt = NET_FW_PROFILE_TYPE_MAX;
                CHECK(INetFwProfile_get_Type(dom, &dpt) == S_OK && dpt == NET_FW_PROFILE_DOMAIN);
                INetFwProfile_Release(dom);
            }
            CHECK(INetFwPolicy_get_CurrentProfile(pol, &prof) == S_OK && prof);
            if (prof) {
                /* AuthorizedApplications + NetFwAuthorizedApplication */
                INetFwAuthorizedApplications *apps = NULL;
                INetFwAuthorizedApplication *app = NULL;
                CHECK(INetFwProfile_get_AuthorizedApplications(prof, &apps) == S_OK && apps);
                CHECK(CoCreateInstance(&CLSID_NetFwAuthorizedApplication, NULL, CLSCTX_INPROC_SERVER,
                                       &IID_INetFwAuthorizedApplication, (void **)&app) == S_OK && app);
                if (apps && app) {
                    BSTR bs = (BSTR)(uintptr_t)0xdead;
                    CHECK(INetFwAuthorizedApplication_get_ProcessImageFileName(app, NULL) == E_POINTER);
                    CHECK(INetFwAuthorizedApplication_get_ProcessImageFileName(app, &bs) == S_OK && bs == NULL);
                    CHECK(INetFwAuthorizedApplication_put_ProcessImageFileName(app, NULL) == E_INVALIDARG);
                    BSTR empty = SysAllocString(L"");
                    CHECK(INetFwAuthorizedApplication_put_ProcessImageFileName(app, empty) == E_INVALIDARG);
                    SysFreeString(empty);

                    WCHAR exe[MAX_PATH];
                    CHECK(GetModuleFileNameW(NULL, exe, MAX_PATH) > 0);
                    BSTR b_exe = SysAllocString(exe);
                    BSTR b_aname = SysAllocString(L"QwaveTestApp");
                    CHECK(INetFwAuthorizedApplication_put_ProcessImageFileName(app, b_exe) == S_OK);
                    CHECK(INetFwAuthorizedApplication_put_Name(app, b_aname) == S_OK);
                    CHECK(INetFwAuthorizedApplication_put_Enabled(app, VARIANT_TRUE) == S_OK);
                    CHECK(INetFwAuthorizedApplications_Add(apps, app) == S_OK);
                    LONG ac = 0;
                    CHECK(INetFwAuthorizedApplications_get_Count(apps, &ac) == S_OK && ac == 1);
                    INetFwAuthorizedApplication *got_app = NULL;
                    CHECK(INetFwAuthorizedApplications_Item(apps, b_exe, &got_app) == S_OK && got_app);
                    if (got_app) {
                        BSTR gn = NULL;
                        CHECK(INetFwAuthorizedApplication_get_Name(got_app, &gn) == S_OK && gn && !wcscmp(gn, L"QwaveTestApp"));
                        SysFreeString(gn);
                        INetFwAuthorizedApplication_Release(got_app);
                    }
                    VARIANT v_allow, v_restr;
                    VariantInit(&v_allow); VariantInit(&v_restr);
                    CHECK(INetFwMgr_IsPortAllowed(mgr, b_exe, NET_FW_IP_VERSION_ANY, 27099, NULL,
                                                  NET_FW_IP_PROTOCOL_TCP, &v_allow, &v_restr) == S_OK);
                    CHECK(v_allow.vt == VT_BOOL && v_allow.boolVal == VARIANT_TRUE);
                    CHECK(INetFwAuthorizedApplications_Remove(apps, b_exe) == S_OK);
                    CHECK(INetFwAuthorizedApplications_Item(apps, b_exe, &got_app) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
                    SysFreeString(b_exe); SysFreeString(b_aname);
                }
                if (app) INetFwAuthorizedApplication_Release(app);
                if (apps) INetFwAuthorizedApplications_Release(apps);

                /* GloballyOpenPorts + NetFwOpenPort */
                INetFwOpenPorts *ports = NULL;
                INetFwOpenPort *port = NULL;
                CHECK(INetFwProfile_get_GloballyOpenPorts(prof, &ports) == S_OK && ports);
                CHECK(CoCreateInstance(&CLSID_NetFwOpenPort, NULL, CLSCTX_INPROC_SERVER,
                                       &IID_INetFwOpenPort, (void **)&port) == S_OK && port);
                if (ports && port) {
                    CHECK(INetFwOpenPort_put_Port(port, 0) == E_INVALIDARG);
                    CHECK(INetFwOpenPort_put_Port(port, 70000) == E_INVALIDARG);
                    CHECK(INetFwOpenPort_put_Protocol(port, (NET_FW_IP_PROTOCOL)99) == E_INVALIDARG);
                    CHECK(INetFwOpenPort_put_Scope(port, NET_FW_SCOPE_CUSTOM) == E_INVALIDARG);
                    BSTR pn = SysAllocString(L"GameUDP");
                    CHECK(INetFwOpenPort_put_Name(port, pn) == S_OK);
                    CHECK(INetFwOpenPort_put_Port(port, 27016) == S_OK);
                    CHECK(INetFwOpenPort_put_Protocol(port, NET_FW_IP_PROTOCOL_UDP) == S_OK);
                    CHECK(INetFwOpenPort_put_Enabled(port, VARIANT_TRUE) == S_OK);
                    CHECK(INetFwOpenPorts_Add(ports, port) == S_OK);
                    LONG pc = 0;
                    CHECK(INetFwOpenPorts_get_Count(ports, &pc) == S_OK && pc == 1);
                    INetFwOpenPort *gp = NULL;
                    CHECK(INetFwOpenPorts_Item(ports, 27016, NET_FW_IP_PROTOCOL_UDP, &gp) == S_OK && gp);
                    if (gp) {
                        LONG pnum = 0;
                        CHECK(INetFwOpenPort_get_Port(gp, &pnum) == S_OK && pnum == 27016);
                        INetFwOpenPort_Release(gp);
                    }
                    VARIANT v_allow, v_restr;
                    VariantInit(&v_allow); VariantInit(&v_restr);
                    CHECK(INetFwMgr_IsPortAllowed(mgr, NULL, NET_FW_IP_VERSION_ANY, 27016, NULL,
                                                  NET_FW_IP_PROTOCOL_UDP, &v_allow, &v_restr) == S_OK);
                    CHECK(v_allow.vt == VT_BOOL && v_allow.boolVal == VARIANT_TRUE);
                    CHECK(INetFwOpenPorts_Remove(ports, 27016, NET_FW_IP_PROTOCOL_UDP) == S_OK);
                    CHECK(INetFwOpenPorts_Item(ports, 27016, NET_FW_IP_PROTOCOL_UDP, &gp) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
                    SysFreeString(pn);
                }
                if (port) INetFwOpenPort_Release(port);
                if (ports) INetFwOpenPorts_Release(ports);

                /* Services & IcmpSettings & RemoteAdminSettings */
                INetFwServices *svcs = NULL;
                CHECK(INetFwProfile_get_Services(prof, &svcs) == S_OK && svcs);
                if (svcs) {
                    LONG sc = 0;
                    CHECK(INetFwServices_get_Count(svcs, &sc) == S_OK && sc == 3);
                    INetFwService *svc = NULL;
                    CHECK(INetFwServices_Item(svcs, NET_FW_SERVICE_REMOTE_DESKTOP, &svc) == S_OK && svc);
                    if (svc) {
                        BSTR sn = NULL;
                        CHECK(INetFwService_get_Name(svc, &sn) == S_OK && sn && sn[0]);
                        SysFreeString(sn);
                        INetFwService_Release(svc);
                    }
                    INetFwServices_Release(svcs);
                }
                INetFwIcmpSettings *icmp = NULL;
                CHECK(INetFwProfile_get_IcmpSettings(prof, &icmp) == S_OK && icmp);
                if (icmp) {
                    VARIANT v_allow, v_restr;
                    VariantInit(&v_allow); VariantInit(&v_restr);
                    CHECK(INetFwIcmpSettings_put_AllowInboundEchoRequest(icmp, VARIANT_FALSE) == S_OK);
                    CHECK(INetFwMgr_IsIcmpTypeAllowed(mgr, NET_FW_IP_VERSION_V4, NULL, 8, &v_allow, &v_restr) == S_OK);
                    CHECK(v_allow.vt == VT_BOOL && v_allow.boolVal == VARIANT_FALSE);
                    CHECK(INetFwIcmpSettings_put_AllowInboundEchoRequest(icmp, VARIANT_TRUE) == S_OK);
                    CHECK(INetFwMgr_IsIcmpTypeAllowed(mgr, NET_FW_IP_VERSION_V4, NULL, 8, &v_allow, &v_restr) == S_OK);
                    CHECK(v_allow.vt == VT_BOOL && v_allow.boolVal == VARIANT_TRUE);
                    INetFwIcmpSettings_Release(icmp);
                }
                INetFwRemoteAdminSettings *ra = NULL;
                CHECK(INetFwProfile_get_RemoteAdminSettings(prof, &ra) == S_OK && ra);
                if (ra) {
                    VARIANT_BOOL eb = VARIANT_TRUE;
                    CHECK(INetFwRemoteAdminSettings_get_Enabled(ra, &eb) == S_OK && eb == VARIANT_FALSE);
                    INetFwRemoteAdminSettings_Release(ra);
                }
                INetFwProfile_Release(prof);
            }
            INetFwPolicy_Release(pol);
        }
        INetFwMgr_Release(mgr);
    }

    /* 3. NetFwProduct & NetFwProducts (Register + auto-unregister on Release) */
    INetFwProducts *prods = NULL;
    INetFwProduct *prod = NULL;
    CHECK(CoCreateInstance(&CLSID_NetFwProducts, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwProducts, (void **)&prods) == S_OK && prods);
    CHECK(CoCreateInstance(&CLSID_NetFwProduct, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwProduct, (void **)&prod) == S_OK && prod);
    if (prods && prod) {
        IUnknown *reg = NULL;
        CHECK(INetFwProducts_Register(prods, prod, &reg) == E_INVALIDARG && !reg);
        BSTR dname = SysAllocString(L"TitaniaTestFirewall");
        CHECK(INetFwProduct_put_DisplayName(prod, dname) == S_OK);
        VARIANT cats; VariantInit(&cats); cats.vt = VT_I4; cats.lVal = 1;
        CHECK(INetFwProduct_put_RuleCategories(prod, cats) == S_OK);
        CHECK(INetFwProducts_Register(prods, prod, &reg) == S_OK && reg != NULL);
        LONG pc = 0;
        CHECK(INetFwProducts_get_Count(prods, &pc) == S_OK && pc == 1);
        INetFwProduct *p_got = NULL;
        CHECK(INetFwProducts_Item(prods, 99, &p_got) == E_INVALIDARG);
        CHECK(INetFwProducts_Item(prods, 0, &p_got) == S_OK && p_got != NULL);
        if (p_got) {
            BSTR gn = NULL, gexe = NULL;
            CHECK(INetFwProduct_get_DisplayName(p_got, &gn) == S_OK && gn && !wcscmp(gn, L"TitaniaTestFirewall"));
            CHECK(INetFwProduct_get_PathToSignedProductExe(p_got, &gexe) == S_OK && gexe && gexe[0]);
            SysFreeString(gn); SysFreeString(gexe);
            INetFwProduct_Release(p_got);
        }
        IUnknown *penum = NULL;
        CHECK(INetFwProducts_get__NewEnum(prods, &penum) == S_OK && penum);
        if (penum) IUnknown_Release(penum);
        if (reg) IUnknown_Release(reg);
        CHECK(INetFwProducts_get_Count(prods, &pc) == S_OK && pc == 0);
        SysFreeString(dname);
    }
    if (prod) INetFwProduct_Release(prod);
    if (prods) INetFwProducts_Release(prods);

    /* 4. UPnPNAT */
    I_UPnPNAT *nat = NULL;
    CHECK(CoCreateInstance(&CLSID_UPnPNAT_, NULL, CLSCTX_INPROC_SERVER, &IID_IUPnPNAT_, (void **)&nat) == S_OK && nat);
    if (nat) {
        void *tmp = (void *)(uintptr_t)0xdead;
        CHECK(nat->lpVtbl->QueryInterface(nat, &IID_IProvideClassInfo_, &tmp) == E_NOINTERFACE);
        CHECK(nat->lpVtbl->get_StaticPortMappingCollection(nat, NULL) == E_POINTER);
        tmp = (void *)(uintptr_t)0xdead;
        CHECK(nat->lpVtbl->get_StaticPortMappingCollection(nat, &tmp) == S_OK && tmp == NULL);
        tmp = (void *)(uintptr_t)0xdead;
        CHECK(nat->lpVtbl->get_DynamicPortMappingCollection(nat, &tmp) == S_OK && tmp == NULL);
        I_NATEventManager *em = NULL;
        CHECK(nat->lpVtbl->get_NATEventManager(nat, &em) == S_OK && em != NULL);
        if (em) {
            CHECK(em->lpVtbl->put_ExternalIPAddressCallback(em, NULL) == S_OK);
            CHECK(em->lpVtbl->put_NumberOfEntriesCallback(em, NULL) == S_OK);
            em->lpVtbl->Release(em);
        }
        nat->lpVtbl->Release(nat);
    }

    CoUninitialize();
}

static void test_fwpuclnt(void)
{
    HMODULE mod = LoadLibraryA("fwpuclnt.dll");
    CHECK(mod != NULL);
    if (!mod) return;

#define LOAD_FWP(fn) __typeof__(fn) *p_##fn = (__typeof__(fn) *)GetProcAddress(mod, #fn); CHECK(p_##fn != NULL)
    LOAD_FWP(FwpmEngineOpen0);
    LOAD_FWP(FwpmEngineClose0);
    LOAD_FWP(FwpmFreeMemory0);
    LOAD_FWP(FwpmTransactionBegin0);
    LOAD_FWP(FwpmTransactionCommit0);
    LOAD_FWP(FwpmTransactionAbort0);
    LOAD_FWP(FwpmSubLayerAdd0);
    LOAD_FWP(FwpmSubLayerDeleteByKey0);
    LOAD_FWP(FwpmSubLayerGetByKey0);
    LOAD_FWP(FwpmSubLayerCreateEnumHandle0);
    LOAD_FWP(FwpmSubLayerEnum0);
    LOAD_FWP(FwpmSubLayerDestroyEnumHandle0);
    LOAD_FWP(FwpmFilterAdd0);
    LOAD_FWP(FwpmFilterDeleteById0);
    LOAD_FWP(FwpmFilterDeleteByKey0);
    LOAD_FWP(FwpmFilterGetById0);
    LOAD_FWP(FwpmFilterGetByKey0);
    LOAD_FWP(FwpmFilterCreateEnumHandle0);
    LOAD_FWP(FwpmFilterEnum0);
    LOAD_FWP(FwpmFilterDestroyEnumHandle0);
    LOAD_FWP(FwpmProviderAdd0);
    LOAD_FWP(FwpmProviderDeleteByKey0);
    LOAD_FWP(FwpmProviderGetByKey0);
    LOAD_FWP(FwpmProviderCreateEnumHandle0);
    LOAD_FWP(FwpmProviderEnum0);
    LOAD_FWP(FwpmProviderDestroyEnumHandle0);
    LOAD_FWP(FwpmLayerGetByKey0);
    LOAD_FWP(FwpmLayerGetById0);
    LOAD_FWP(FwpmLayerCreateEnumHandle0);
    LOAD_FWP(FwpmLayerEnum0);
    LOAD_FWP(FwpmLayerDestroyEnumHandle0);
    LOAD_FWP(FwpmCalloutAdd0);
    LOAD_FWP(FwpmCalloutDeleteById0);
    LOAD_FWP(FwpmCalloutDeleteByKey0);
    LOAD_FWP(FwpmCalloutGetById0);
    LOAD_FWP(FwpmCalloutGetByKey0);
    LOAD_FWP(FwpmCalloutCreateEnumHandle0);
    LOAD_FWP(FwpmCalloutEnum0);
    LOAD_FWP(FwpmCalloutDestroyEnumHandle0);
    LOAD_FWP(FwpmSessionCreateEnumHandle0);
    LOAD_FWP(FwpmSessionEnum0);
    LOAD_FWP(FwpmSessionDestroyEnumHandle0);
    LOAD_FWP(FwpmGetAppIdFromFileName0);
#undef LOAD_FWP

    if (!p_FwpmEngineOpen0 || !p_FwpmEngineClose0 || !p_FwpmFreeMemory0) { FreeLibrary(mod); return; }

    /* FwpmFreeMemory0 safe on NULL / *p == NULL */
    p_FwpmFreeMemory0(NULL);
    void *nullp = NULL;
    p_FwpmFreeMemory0(&nullp);

    /* Engine open/close error paths */
    HANDLE eng = NULL;
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, NULL) == (DWORD)FWP_E_NULL_POINTER);
    CHECK(p_FwpmEngineOpen0(NULL, 12345, NULL, NULL, &eng) == (DWORD)FWP_E_INVALID_PARAMETER && !eng);
    CHECK(p_FwpmEngineOpen0(L"nonexistent-remote-host-346", RPC_C_AUTHN_WINNT, NULL, NULL, &eng) == RPC_S_SERVER_UNAVAILABLE);
    FWPM_SESSION0 bad_sess = { 0 };
    bad_sess.flags = 0x80000000u;
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &bad_sess, &eng) == (DWORD)FWP_E_INVALID_FLAGS);
    CHECK(p_FwpmEngineClose0(NULL) == (DWORD)FWP_E_INVALID_PARAMETER);
    CHECK(p_FwpmEngineClose0((HANDLE)(ULONG_PTR)0x1234) == (DWORD)FWP_E_INVALID_PARAMETER);

    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &eng) == ERROR_SUCCESS && eng != NULL);

    /* Built-in Layers */
    static const GUID kLayerConnectV4 = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
    static const GUID kSubLayerUniv   = { 0xeebecc03, 0xced4, 0x4380, { 0x81, 0x9a, 0x27, 0x34, 0x39, 0x7b, 0x2b, 0x74 } };
    FWPM_LAYER0 *layer = NULL;
    CHECK(p_FwpmLayerGetByKey0(eng, &kLayerConnectV4, &layer) == ERROR_SUCCESS && layer != NULL);
    if (layer) {
        CHECK(layer->layerId == 48 && layer->displayData.name && layer->displayData.name[0]);
        p_FwpmFreeMemory0((void **)&layer);
        CHECK(layer == NULL);
    }
    CHECK(p_FwpmLayerGetById0(eng, 48, &layer) == ERROR_SUCCESS && layer && IsEqualGUID(&layer->layerKey, &kLayerConnectV4));
    p_FwpmFreeMemory0((void **)&layer);
    CHECK(p_FwpmLayerGetById0(eng, 9999, &layer) == (DWORD)FWP_E_LAYER_NOT_FOUND);

    HANDLE lenum = NULL;
    CHECK(p_FwpmLayerCreateEnumHandle0(eng, NULL, &lenum) == ERROR_SUCCESS && lenum);
    if (lenum) {
        UINT32 total_layers = 0, got = 0;
        FWPM_LAYER0 **batch = NULL;
        while (p_FwpmLayerEnum0(eng, lenum, 3, &batch, &got) == ERROR_SUCCESS && got > 0) {
            total_layers += got;
            p_FwpmFreeMemory0((void **)&batch);
            CHECK(batch == NULL);
        }
        CHECK(total_layers >= 10);
        CHECK(p_FwpmLayerDestroyEnumHandle0(eng, lenum) == ERROR_SUCCESS);
        CHECK(p_FwpmLayerDestroyEnumHandle0(eng, lenum) == (DWORD)FWP_E_INVALID_ENUMERATOR);
    }

    /* Providers */
    static const GUID kProvKey = { 0x11112222, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc } };
    FWPM_PROVIDER0 prov = { 0 };
    prov.providerKey = kProvKey;
    CHECK(p_FwpmProviderAdd0(eng, &prov, NULL) == (DWORD)FWP_E_NULL_DISPLAY_NAME);
    prov.displayData.name = (wchar_t *)L"TitaniaTestProvider";
    prov.displayData.description = (wchar_t *)L"Provider desc";
    prov.serviceName = (wchar_t *)L"TitaniaSvc";
    BYTE pdata[4] = { 0xde, 0xad, 0xbe, 0xef };
    prov.providerData.size = sizeof pdata;
    prov.providerData.data = pdata;
    CHECK(p_FwpmProviderAdd0(eng, &prov, NULL) == ERROR_SUCCESS);
    CHECK(p_FwpmProviderAdd0(eng, &prov, NULL) == (DWORD)FWP_E_ALREADY_EXISTS);
    FWPM_PROVIDER0 *p_out = NULL;
    CHECK(p_FwpmProviderGetByKey0(eng, &kProvKey, &p_out) == ERROR_SUCCESS && p_out != NULL);
    if (p_out) {
        CHECK(!wcscmp(p_out->displayData.name, L"TitaniaTestProvider"));
        CHECK(!wcscmp(p_out->serviceName, L"TitaniaSvc"));
        CHECK(p_out->providerData.size == 4 && memcmp(p_out->providerData.data, pdata, 4) == 0);
        p_FwpmFreeMemory0((void **)&p_out);
        CHECK(p_out == NULL);
    }

    /* Providers enum */
    {
        HANDLE penum = NULL;
        CHECK(p_FwpmProviderCreateEnumHandle0(eng, NULL, &penum) == ERROR_SUCCESS && penum);
        if (penum) {
            FWPM_PROVIDER0 **pb = NULL; UINT32 got = 0;
            CHECK(p_FwpmProviderEnum0(eng, penum, 8, &pb, &got) == ERROR_SUCCESS && got == 1 && pb);
            if (pb && got == 1) CHECK(IsEqualGUID(&pb[0]->providerKey, &kProvKey));
            p_FwpmFreeMemory0((void **)&pb);
            CHECK(p_FwpmProviderDestroyEnumHandle0(eng, penum) == ERROR_SUCCESS);
        }
    }

    /* SubLayers */
    static const GUID kSubKey = { 0x22223333, 0x4444, 0x5555, { 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd } };
    static const GUID kBadKey = { 0x99999999, 0x8888, 0x7777, { 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xaa } };
    FWPM_SUBLAYER0 *sl_out = NULL;
    CHECK(p_FwpmSubLayerGetByKey0(eng, &kSubLayerUniv, &sl_out) == ERROR_SUCCESS && sl_out);
    p_FwpmFreeMemory0((void **)&sl_out);
    CHECK(p_FwpmSubLayerDeleteByKey0(eng, &kSubLayerUniv) == (DWORD)FWP_E_BUILTIN_OBJECT);
    CHECK(p_FwpmSubLayerGetByKey0(eng, &kBadKey, &sl_out) == (DWORD)FWP_E_SUBLAYER_NOT_FOUND);

    FWPM_SUBLAYER0 sl = { 0 };
    sl.subLayerKey = kSubKey;
    sl.displayData.name = (wchar_t *)L"TitaniaSubLayer";
    sl.providerKey = (GUID *)&kProvKey;
    sl.weight = 0x1234;
    CHECK(p_FwpmSubLayerAdd0(eng, &sl, NULL) == ERROR_SUCCESS);
    CHECK(p_FwpmSubLayerAdd0(eng, &sl, NULL) == (DWORD)FWP_E_ALREADY_EXISTS);
    CHECK(p_FwpmProviderDeleteByKey0(eng, &kProvKey) == (DWORD)FWP_E_IN_USE);
    CHECK(p_FwpmSubLayerGetByKey0(eng, &kSubKey, &sl_out) == ERROR_SUCCESS && sl_out);
    if (sl_out) {
        CHECK(sl_out->weight == 0x1234 && sl_out->providerKey && IsEqualGUID(sl_out->providerKey, &kProvKey));
        p_FwpmFreeMemory0((void **)&sl_out);
    }

    HANDLE slenum = NULL;
    FWPM_SUBLAYER_ENUM_TEMPLATE0 sltmpl = { (GUID *)&kProvKey };
    CHECK(p_FwpmSubLayerCreateEnumHandle0(eng, &sltmpl, &slenum) == ERROR_SUCCESS && slenum);
    if (slenum) {
        FWPM_SUBLAYER0 **slb = NULL; UINT32 got = 0;
        CHECK(p_FwpmSubLayerEnum0(eng, slenum, 10, &slb, &got) == ERROR_SUCCESS && got == 1 && slb);
        if (slb && got == 1) CHECK(IsEqualGUID(&slb[0]->subLayerKey, &kSubKey));
        p_FwpmFreeMemory0((void **)&slb);
        CHECK(p_FwpmSubLayerDestroyEnumHandle0(eng, slenum) == ERROR_SUCCESS);
    }

    /* Callouts */
    static const GUID kCalloutKey = { 0x33334444, 0x5555, 0x6666, { 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee } };
    FWPM_CALLOUT0 co = { 0 };
    co.calloutKey = kCalloutKey;
    co.displayData.name = (wchar_t *)L"TitaniaCallout";
    co.applicableLayer = kLayerConnectV4;
    UINT32 co_id = 0;
    CHECK(p_FwpmCalloutAdd0(eng, &co, NULL, &co_id) == ERROR_SUCCESS && co_id != 0);
    FWPM_CALLOUT0 *co_out = NULL;
    CHECK(p_FwpmCalloutGetById0(eng, co_id, &co_out) == ERROR_SUCCESS && co_out && IsEqualGUID(&co_out->calloutKey, &kCalloutKey));
    p_FwpmFreeMemory0((void **)&co_out);
    CHECK(p_FwpmCalloutGetByKey0(eng, &kCalloutKey, &co_out) == ERROR_SUCCESS && co_out && co_out->calloutId == co_id);
    p_FwpmFreeMemory0((void **)&co_out);
    {
        HANDLE cenum = NULL;
        CHECK(p_FwpmCalloutCreateEnumHandle0(eng, NULL, &cenum) == ERROR_SUCCESS && cenum);
        if (cenum) {
            FWPM_CALLOUT0 **cb = NULL; UINT32 got = 0;
            CHECK(p_FwpmCalloutEnum0(eng, cenum, 8, &cb, &got) == ERROR_SUCCESS && got == 1 && cb);
            p_FwpmFreeMemory0((void **)&cb);
            CHECK(p_FwpmCalloutDestroyEnumHandle0(eng, cenum) == ERROR_SUCCESS);
        }
    }
    CHECK(p_FwpmCalloutDeleteByKey0(eng, &kCalloutKey) == ERROR_SUCCESS);
    CHECK(p_FwpmCalloutDeleteById0(eng, co_id) == (DWORD)FWP_E_CALLOUT_NOT_FOUND);
    CHECK(p_FwpmCalloutGetById0(eng, co_id, &co_out) == (DWORD)FWP_E_CALLOUT_NOT_FOUND);

    /* FwpmGetAppIdFromFileName0 */
    FWP_BYTE_BLOB *appid = NULL;
    CHECK(p_FwpmGetAppIdFromFileName0(NULL, &appid) == (DWORD)FWP_E_NULL_POINTER);
    CHECK(p_FwpmGetAppIdFromFileName0(L"C:\\test.exe", NULL) == (DWORD)FWP_E_NULL_POINTER);
    DWORD nf_err = p_FwpmGetAppIdFromFileName0(L"C:\\no_such_dir_346\\no_such_app.exe", &appid);
    CHECK(nf_err == ERROR_FILE_NOT_FOUND || nf_err == ERROR_PATH_NOT_FOUND);

    WCHAR self_exe[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self_exe, MAX_PATH) > 0);
    CHECK(p_FwpmGetAppIdFromFileName0(self_exe, &appid) == ERROR_SUCCESS && appid != NULL);
    if (appid) {
        CHECK(appid->size >= 16 && (appid->size % 2) == 0 && appid->data != NULL);
        const WCHAR *nt = (const WCHAR *)appid->data;
        CHECK(wcsncmp(nt, L"\\device\\", 8) == 0);
        CHECK(nt[appid->size / 2 - 1] == 0);
    }

    /* Filters + Conditions + Enum + Wrong-Kind Enum Check */
    static const GUID kFilterKey = { 0x44445555, 0x6666, 0x7777, { 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff } };
    static const GUID kFieldApp  = { 0xd78e1e87, 0x8644, 0x4ea5, { 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71 } };
    static const GUID kFieldPort = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xdd, 0x67, 0x4b } };
    FWPM_FILTER_CONDITION0 conds[2] = { { 0 } };
    conds[0].fieldKey = kFieldApp;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conds[0].conditionValue.byteBlob = appid;
    conds[1].fieldKey = kFieldPort;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT16;
    conds[1].conditionValue.uint16 = 443;

    FWPM_FILTER0 filt = { 0 };
    filt.filterKey = kFilterKey;
    filt.displayData.name = (wchar_t *)L"TitaniaAllowFilter";
    filt.providerKey = (GUID *)&kProvKey;
    filt.layerKey = kLayerConnectV4;
    filt.subLayerKey = kSubKey;
    filt.weight.type = FWP_UINT8;
    filt.weight.uint8 = 10;
    filt.numFilterConditions = appid ? 2 : 0;
    filt.filterCondition = appid ? conds : NULL;
    filt.action.type = FWP_ACTION_PERMIT;

    UINT64 fid = 0;
    CHECK(p_FwpmFilterAdd0(eng, NULL, NULL, &fid) == (DWORD)FWP_E_NULL_POINTER);
    filt.action.type = 0x123456;
    CHECK(p_FwpmFilterAdd0(eng, &filt, NULL, &fid) == (DWORD)FWP_E_INVALID_ACTION_TYPE);
    filt.action.type = FWP_ACTION_PERMIT;
    filt.subLayerKey = kBadKey;
    CHECK(p_FwpmFilterAdd0(eng, &filt, NULL, &fid) == (DWORD)FWP_E_SUBLAYER_NOT_FOUND);
    filt.subLayerKey = kSubKey;

    CHECK(p_FwpmFilterAdd0(eng, &filt, NULL, &fid) == ERROR_SUCCESS && fid != 0);
    {
        UINT64 saved = fid;
        CHECK(p_FwpmFilterAdd0(eng, &filt, NULL, &fid) == (DWORD)FWP_E_ALREADY_EXISTS && fid == saved);
    }

    FWPM_FILTER0 *f_out = NULL;
    CHECK(p_FwpmFilterGetById0(eng, fid, &f_out) == ERROR_SUCCESS && f_out != NULL);
    if (f_out) {
        CHECK(f_out->filterId == fid && IsEqualGUID(&f_out->filterKey, &kFilterKey));
        CHECK(!wcscmp(f_out->displayData.name, L"TitaniaAllowFilter"));
        CHECK(f_out->effectiveWeight.type == FWP_UINT64 && f_out->effectiveWeight.uint64 != NULL);
        if (appid) {
            CHECK(f_out->numFilterConditions == 2 && f_out->filterCondition != NULL);
            CHECK(f_out->filterCondition[0].conditionValue.type == FWP_BYTE_BLOB_TYPE);
            CHECK(f_out->filterCondition[0].conditionValue.byteBlob->size == appid->size);
            CHECK(memcmp(f_out->filterCondition[0].conditionValue.byteBlob->data, appid->data, appid->size) == 0);
            CHECK(f_out->filterCondition[1].conditionValue.type == FWP_UINT16 && f_out->filterCondition[1].conditionValue.uint16 == 443);
        }
        p_FwpmFreeMemory0((void **)&f_out);
        CHECK(f_out == NULL);
    }
    CHECK(p_FwpmFilterGetByKey0(eng, &kFilterKey, &f_out) == ERROR_SUCCESS && f_out && f_out->filterId == fid);
    p_FwpmFreeMemory0((void **)&f_out);

    HANDLE fenum = NULL;
    FWPM_FILTER_ENUM_TEMPLATE0 ftmpl = { 0 };
    ftmpl.layerKey = kLayerConnectV4;
    ftmpl.flags = FWP_FILTER_ENUM_FLAG_SORTED;
    CHECK(p_FwpmFilterCreateEnumHandle0(eng, &ftmpl, &fenum) == ERROR_SUCCESS && fenum);
    if (fenum) {
        /* Wrong enumerator kind must fail */
        FWPM_SUBLAYER0 **wrong_b = NULL; UINT32 got = 0;
        CHECK(p_FwpmSubLayerEnum0(eng, fenum, 1, &wrong_b, &got) == (DWORD)FWP_E_INVALID_ENUMERATOR);
        FWPM_FILTER0 **fb = NULL;
        CHECK(p_FwpmFilterEnum0(eng, fenum, 10, &fb, &got) == ERROR_SUCCESS && got == 1 && fb);
        if (fb && got == 1) CHECK(fb[0]->filterId == fid);
        p_FwpmFreeMemory0((void **)&fb);
        CHECK(p_FwpmFilterEnum0(eng, fenum, 10, &fb, &got) == ERROR_SUCCESS && got == 0 && fb == NULL);
        CHECK(p_FwpmFilterDestroyEnumHandle0(eng, fenum) == ERROR_SUCCESS);
    }

    p_FwpmFreeMemory0((void **)&appid);
    CHECK(appid == NULL);

    /* Transactions: Commit & Abort rollback */
    CHECK(p_FwpmTransactionCommit0(eng) == (DWORD)FWP_E_NO_TXN_IN_PROGRESS);
    CHECK(p_FwpmTransactionBegin0(eng, 1 /* FWPM_TXN_READ_ONLY */) == ERROR_SUCCESS);
    FWPM_FILTER0 tfilt = { 0 };
    tfilt.displayData.name = (wchar_t *)L"TxnFilter";
    tfilt.layerKey = kLayerConnectV4;
    tfilt.action.type = FWP_ACTION_BLOCK;
    UINT64 tfid = 0;
    CHECK(p_FwpmFilterAdd0(eng, &tfilt, NULL, &tfid) == (DWORD)FWP_E_INCOMPATIBLE_TXN);
    CHECK(p_FwpmTransactionCommit0(eng) == ERROR_SUCCESS);

    CHECK(p_FwpmTransactionBegin0(eng, 0) == ERROR_SUCCESS);
    CHECK(p_FwpmTransactionBegin0(eng, 0) == (DWORD)FWP_E_TXN_IN_PROGRESS);
    CHECK(p_FwpmFilterAdd0(eng, &tfilt, NULL, &tfid) == ERROR_SUCCESS && tfid != 0);
    CHECK(p_FwpmFilterGetById0(eng, tfid, &f_out) == ERROR_SUCCESS && f_out);
    p_FwpmFreeMemory0((void **)&f_out);
    CHECK(p_FwpmTransactionAbort0(eng) == ERROR_SUCCESS);
    CHECK(p_FwpmFilterGetById0(eng, tfid, &f_out) == (DWORD)FWP_E_FILTER_NOT_FOUND);

    /* Dynamic session auto-cleanup + Session enumeration */
    FWPM_SESSION0 dsess = { 0 };
    dsess.flags = 1 /* FWPM_SESSION_FLAG_DYNAMIC */;
    dsess.displayData.name = (wchar_t *)L"TitaniaDynSession";
    HANDLE deng = NULL;
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &dsess, &deng) == ERROR_SUCCESS && deng);
    if (deng) {
        HANDLE senum = NULL;
        CHECK(p_FwpmSessionCreateEnumHandle0(eng, NULL, &senum) == ERROR_SUCCESS && senum);
        if (senum) {
            FWPM_SESSION0 **sb = NULL; UINT32 got = 0;
            CHECK(p_FwpmSessionEnum0(eng, senum, 16, &sb, &got) == ERROR_SUCCESS && got >= 2 && sb);
            p_FwpmFreeMemory0((void **)&sb);
            CHECK(p_FwpmSessionDestroyEnumHandle0(eng, senum) == ERROR_SUCCESS);
        }
        /* Persistent object in dynamic session -> FWP_E_LIFETIME_MISMATCH */
        FWPM_FILTER0 pf = { 0 };
        pf.displayData.name = (wchar_t *)L"BadPersistent";
        pf.flags = 1 /* FWPM_FILTER_FLAG_PERSISTENT */;
        pf.layerKey = kLayerConnectV4;
        pf.action.type = FWP_ACTION_PERMIT;
        UINT64 dfid = 0;
        CHECK(p_FwpmFilterAdd0(deng, &pf, NULL, &dfid) == (DWORD)FWP_E_LIFETIME_MISMATCH);

        pf.flags = 0;
        pf.displayData.name = (wchar_t *)L"DynamicFilter";
        CHECK(p_FwpmFilterAdd0(deng, &pf, NULL, &dfid) == ERROR_SUCCESS && dfid != 0);
        CHECK(p_FwpmFilterGetById0(eng, dfid, &f_out) == ERROR_SUCCESS && f_out);
        p_FwpmFreeMemory0((void **)&f_out);

        /* Cross-session write transaction isolation */
        CHECK(p_FwpmTransactionBegin0(eng, 0) == ERROR_SUCCESS);
        FWPM_FILTER0 otherf = { 0 };
        otherf.displayData.name = (wchar_t *)L"BlockedByTxn";
        otherf.layerKey = kLayerConnectV4;
        otherf.action.type = FWP_ACTION_PERMIT;
        UINT64 dummy_id = 0;
        CHECK(p_FwpmFilterAdd0(deng, &otherf, NULL, &dummy_id) == (DWORD)FWP_E_TXN_IN_PROGRESS);
        CHECK(p_FwpmTransactionAbort0(eng) == ERROR_SUCCESS);

        CHECK(p_FwpmEngineClose0(deng) == ERROR_SUCCESS);
        CHECK(p_FwpmFilterGetById0(eng, dfid, &f_out) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    }

    /* Clean up filter -> sublayer -> provider -> engine */
    CHECK(p_FwpmFilterDeleteByKey0(eng, &kFilterKey) == ERROR_SUCCESS);
    CHECK(p_FwpmFilterGetById0(eng, fid, &f_out) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    CHECK(p_FwpmFilterDeleteById0(eng, fid) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    CHECK(p_FwpmSubLayerDeleteByKey0(eng, &kSubKey) == ERROR_SUCCESS);
    CHECK(p_FwpmProviderDeleteByKey0(eng, &kProvKey) == ERROR_SUCCESS);
    CHECK(p_FwpmEngineClose0(eng) == ERROR_SUCCESS);
    CHECK(p_FwpmEngineClose0(eng) == (DWORD)FWP_E_INVALID_PARAMETER);

    FreeLibrary(mod);
}

int main(void)
{
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    QOS_VERSION ver = { 1, 0 }, bad = { 2, 0 };
    HANDLE q = NULL, q2 = NULL;

    /* QOSCreateHandle */
    FAILS_WITH(QOSCreateHandle(NULL, &q), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSCreateHandle(&ver, NULL), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSCreateHandle(&bad, &q), ERROR_INVALID_PARAMETER);
    CHECK(q == NULL);   /* untouched on failure */
    CHECK(QOSCreateHandle(&ver, &q) && q);
    CHECK(QOSCreateHandle(&ver, &q2) && q2 && q2 != q);

    SOCKET u = socket(AF_INET, SOCK_DGRAM, 0), u2 = socket(AF_INET, SOCK_DGRAM, 0), u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(u != INVALID_SOCKET && u2 != INVALID_SOCKET);
    struct sockaddr_in to = { AF_INET, htons(9), { { { 127, 0, 0, 1 } } } };
    QOS_FLOWID id = 0, id2 = 0;

    /* QOSAddSocketToFlow: wrong uses */
    FAILS_WITH(QOSAddSocketToFlow((HANDLE)(ULONG_PTR)0x1234, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSAddSocketToFlow(NULL, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSAddSocketToFlow((HANDLE)(ULONG_PTR)0x1234, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, NULL), ERROR_INVALID_HANDLE);   /* the handle first */
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, NULL), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, (QOS_TRAFFIC_TYPE)6, 0, &id), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, (QOS_TRAFFIC_TYPE)-1, 0, &id), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 1, &id), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSAddSocketToFlow(q, (SOCKET)0x7ff0, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id), WSAENOTSOCK);
    id = 77;
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id), ERROR_NOT_FOUND);   /* no such flow */
    CHECK(id == 77);
    CHECK(tos(u, 0) == 0);   /* nothing changed by the failures */

    /* a new flow: Voice = DSCP 56 */
    id = 0;
    CHECK(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, QOS_NON_ADAPTIVE_FLOW, &id) && id != 0);
    CHECK(tos(u, 0) == 56 << 2);
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id2), ERROR_ALREADY_EXISTS);   /* already in a flow */
    /* a second socket into the same flow; the flow's traffic type is fixed */
    id2 = id;
    FAILS_WITH(QOSAddSocketToFlow(q, u2, NULL, QOSTrafficTypeBackground, 0, &id2), ERROR_INVALID_PARAMETER);
    CHECK(QOSAddSocketToFlow(q, u2, NULL, QOSTrafficTypeVoice, 0, &id2) && id2 == id);
    CHECK(tos(u2, 0) == 56 << 2);
    /* flows belong to their handle */
    FAILS_WITH(QOSRemoveSocketFromFlow(q2, u, id, 0), ERROR_NOT_FOUND);

    /* QOSRemoveSocketFromFlow: wrong uses, then one socket (the old class comes back), then the whole flow */
    FAILS_WITH(QOSRemoveSocketFromFlow((HANDLE)(ULONG_PTR)0x1234, u, id, 0), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, u, id, 1), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, 0, 0, 0), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, u, id + 100, 0), ERROR_NOT_FOUND);
    CHECK(QOSRemoveSocketFromFlow(q, u, id, 0));
    CHECK(tos(u, 0) == 0);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, u, id, 0), ERROR_NOT_FOUND);   /* twice */
    CHECK(QOSRemoveSocketFromFlow(q, 0, id, 0));
    CHECK(tos(u2, 0) == 0);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, 0, id, 0), ERROR_NOT_FOUND);

    /* a value the program set itself comes back; Background = DSCP 8; IPv6 uses the traffic class */
    int mine = 0x20;
    CHECK(!setsockopt(u, IPPROTO_IP, IP_TOS, (char *)&mine, sizeof mine) && tos(u, 0) == 0x20);
    id = 0;
    CHECK(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeBackground, 0, &id) && tos(u, 0) == 8 << 2);
    CHECK(QOSRemoveSocketFromFlow(q, u, 0, 0) && tos(u, 0) == 0x20);   /* FlowId 0: the socket's flow */
    if (u6 != INVALID_SOCKET) {
        id = 0;
        CHECK(QOSAddSocketToFlow(q, u6, NULL, QOSTrafficTypeAudioVideo, 0, &id) && tos(u6, 1) == 40 << 2);
    }

    /* QOSCloseHandle ends the handle's flows and the handle */
    CHECK(QOSCloseHandle(q));
    if (u6 != INVALID_SOCKET) CHECK(tos(u6, 1) == 0);
    FAILS_WITH(QOSCloseHandle(q), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSCloseHandle(NULL), ERROR_INVALID_HANDLE);
    id = 0;
    FAILS_WITH(QOSAddSocketToFlow(q, u, NULL, QOSTrafficTypeVoice, 0, &id), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, u, 0, 0), ERROR_INVALID_HANDLE);
    CHECK(QOSCloseHandle(q2));
    /* a closed handle never names a later one (review 117 L9: the handle was the heap pointer, and a new handle
     * allocated at the freed address answered to the closed one) */
    for (int i = 0; i < 8; i++) {
        HANDLE n = NULL;
        CHECK(QOSCreateHandle(&ver, &n) && n && n != q && n != q2);
        FAILS_WITH(QOSCloseHandle(q), ERROR_INVALID_HANDLE);
        CHECK(QOSCloseHandle(n));
    }

    /* a flow's member is the socket, not its SOCKET value (review 117 L8): after closesocket a new socket with the
     * same value is not in the flow (bug: ERROR_ALREADY_EXISTS; the flow's end set the stale TOS on it) */
    {
        HANDLE h = NULL;
        CHECK(QOSCreateHandle(&ver, &h));
        SOCKET a = socket(AF_INET, SOCK_DGRAM, 0);
        id = 0;
        CHECK(QOSAddSocketToFlow(h, a, NULL, QOSTrafficTypeVoice, 0, &id) && tos(a, 0) == 56 << 2);
        QOS_FLOWID first = id;
        closesocket(a);
        FAILS_WITH(QOSRemoveSocketFromFlow(h, a, first, 0), ERROR_NOT_FOUND);   /* closing it ended its membership */
        SOCKET b = INVALID_SOCKET, extra[64]; int ne = 0;
        for (; ne < 64; ne++) {   /* the value comes back (Titania reuses it at once; Windows may take longer) */
            SOCKET t = socket(AF_INET, SOCK_DGRAM, 0);
            if (t == a) { b = t; break; }
            extra[ne] = t;
        }
        if (b != INVALID_SOCKET) {
            CHECK(tos(b, 0) == 0);
            FAILS_WITH(QOSRemoveSocketFromFlow(h, b, first, 0), ERROR_NOT_FOUND);   /* not the member */
            id = 0;
            CHECK(QOSAddSocketToFlow(h, b, NULL, QOSTrafficTypeBackground, 0, &id) && id != first && tos(b, 0) == 8 << 2);
            CHECK(QOSRemoveSocketFromFlow(h, 0, first, 0));   /* the old flow's end leaves b alone */
            CHECK(tos(b, 0) == 8 << 2);
            closesocket(b);
        }
        for (int i = 0; i < ne; i++) closesocket(extra[i]);
        CHECK(QOSCloseHandle(h));
    }
    /* QOSSetFlow (traffic type, DSCP value), QOSEnumerateFlows, the unsupported rest (review 117 L11: not exported,
     * a program that imports them did not load) */
    {
        HANDLE h = NULL;
        CHECK(QOSCreateHandle(&ver, &h));
        SOCKET a = socket(AF_INET, SOCK_DGRAM, 0);
        id = 0;
        CHECK(QOSAddSocketToFlow(h, a, NULL, QOSTrafficTypeBestEffort, 0, &id) && tos(a, 0) == 0);
        DWORD v = QOSTrafficTypeVoice;
        CHECK(QOSSetFlow(h, id, QOSSetTrafficType, sizeof v, &v, 0, NULL) && tos(a, 0) == 56 << 2);
        v = 46;
        CHECK(QOSSetFlow(h, id, QOSSetOutgoingDSCPValue, sizeof v, &v, 0, NULL) && tos(a, 0) == 46 << 2);
        v = 64;
        FAILS_WITH(QOSSetFlow(h, id, QOSSetOutgoingDSCPValue, sizeof v, &v, 0, NULL), ERROR_INVALID_PARAMETER);
        FAILS_WITH(QOSSetFlow(h, id, QOSSetOutgoingDSCPValue, 2, &v, 0, NULL), ERROR_INVALID_PARAMETER);
        FAILS_WITH(QOSSetFlow(h, id + 50, QOSSetOutgoingDSCPValue, sizeof v, &v, 0, NULL), ERROR_NOT_FOUND);
        FAILS_WITH(QOSSetFlow((HANDLE)(ULONG_PTR)0x1234, id, QOSSetOutgoingDSCPValue, sizeof v, &v, 0, NULL), ERROR_INVALID_HANDLE);
        QOS_FLOWRATE_OUTGOING rate = { 0 };
        FAILS_WITH(QOSSetFlow(h, id, QOSSetOutgoingRate, sizeof rate, &rate, 0, NULL), ERROR_NOT_SUPPORTED);
        ULONG sz = 0;
        FAILS_WITH(QOSEnumerateFlows(h, &sz, NULL), ERROR_INSUFFICIENT_BUFFER);
        CHECK(sz == sizeof(QOS_FLOWID));
        QOS_FLOWID ids[4] = { 0 };
        sz = sizeof ids;
        CHECK(QOSEnumerateFlows(h, &sz, ids) && sz == sizeof(QOS_FLOWID) && ids[0] == id);
        ULONG qs = sizeof v;
        FAILS_WITH(QOSQueryFlow(h, id, QOSQueryOutgoingRate, &qs, &v, 0, NULL), ERROR_NOT_SUPPORTED);
        FAILS_WITH(QOSNotifyFlow(h, id, QOSNotifyAvailable, &qs, &v, 0, NULL), ERROR_NOT_SUPPORTED);
        struct sockaddr_in to2 = { AF_INET, htons(9), { { { 127, 0, 0, 1 } } } };
        FAILS_WITH(QOSStartTrackingClient(h, (SOCKADDR *)&to2, 0), ERROR_NOT_SUPPORTED);
        FAILS_WITH(QOSStopTrackingClient(h, (SOCKADDR *)&to2, 0), ERROR_NOT_SUPPORTED);
        OVERLAPPED ov = { 0 };
        FAILS_WITH(QOSCancel(h, &ov), ERROR_NOT_FOUND);
        FAILS_WITH(QOSCancel((HANDLE)(ULONG_PTR)0x1234, &ov), ERROR_INVALID_HANDLE);
        CHECK(QOSCloseHandle(h) && tos(a, 0) == 0);
        closesocket(a);
    }
    /* a dual-stack IPv6 socket marks its IPv4-mapped packets too: IP_TOS as well as IPV6_TCLASS (review 117 L12) */
    {
        SOCKET d = socket(AF_INET6, SOCK_DGRAM, 0);
        if (d != INVALID_SOCKET) {
            int off = 0;
            setsockopt(d, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&off, sizeof off);
            HANDLE h = NULL;
            CHECK(QOSCreateHandle(&ver, &h));
            id = 0;
            CHECK(QOSAddSocketToFlow(h, d, NULL, QOSTrafficTypeVoice, 0, &id) && tos(d, 1) == 56 << 2);
            CHECK(tos(d, 0) == 56 << 2);
            CHECK(QOSCloseHandle(h) && tos(d, 1) == 0 && tos(d, 0) == 0);
            closesocket(d);
        }
    }

    closesocket(u); closesocket(u2); if (u6 != INVALID_SOCKET) closesocket(u6);
    WSACleanup();

    test_hnetcfg();
    test_fwpuclnt();

    if (!fails) printf("QWAVE OK\n");
    return fails;
}
