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
#include <stdlib.h>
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

static void hnetcfg_seed_registry(void);
static void test_hnetcfg(void)
{
    hnetcfg_seed_registry();   /* before hnetcfg first loads its policy */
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
            /* Win11 26100 (sweep101 fuzz.s101_shell_net_com.005/.020): NetFwPolicy2 & NetFwMgr are hosted in
             * FirewallAPI.dll, so hnetcfg!DllGetClassObject returns CLASS_E_CLASSNOTAVAILABLE while
             * CLSID_NetFwRule / CLSID_UPnPNAT succeed. */
            CHECK(dgco(&CLSID_NetFwPolicy2, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE && !cf);
            CHECK(dgco(&CLSID_NetFwMgr, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE && !cf);
            CHECK(dgco(&CLSID_NetFwRule, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
            if (cf) {
                INetFwRule *r = NULL;
                CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_INetFwRule, (void **)&r) == S_OK && r != NULL);
                if (r) INetFwRule_Release(r);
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
            CHECK(INetFwServiceRestriction_RestrictService(sr, sn, ap, VARIANT_TRUE, VARIANT_FALSE) == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));   /* (docs/UNSUPPORTED.md) */
            CHECK(INetFwServiceRestriction_ServiceRestricted(sr, sn, ap, &restr) == S_OK && restr == VARIANT_FALSE);
            CHECK(INetFwServiceRestriction_RestrictService(sr, sn, ap, VARIANT_FALSE, VARIANT_FALSE) == S_OK);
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
        CHECK(INetFwPolicy2_put_BlockAllInboundTraffic(p2, NET_FW_PROFILE2_PRIVATE, VARIANT_TRUE) == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));   /* (docs/UNSUPPORTED.md) */
        CHECK(INetFwPolicy2_get_LocalPolicyModifyState(p2, &ms) == S_OK && ms == NET_FW_MODIFY_STATE_OK);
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
                        LONG er = RegEnumValueW(rk, idx, vn, &vnl, NULL, &vt, (BYTE *)vd, &vdl);
                        if (er == ERROR_MORE_DATA) continue;   /* a long name / large value (hnetcfg_seed_registry) */
                        if (er != ERROR_SUCCESS) break;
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
    CHECK(p_FwpmEngineClose0(NULL) == ERROR_SUCCESS);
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

    /* Providers enum (built-in providers + added kProvKey) */
    {
        HANDLE penum = NULL;
        CHECK(p_FwpmProviderCreateEnumHandle0(eng, NULL, &penum) == ERROR_SUCCESS && penum);
        if (penum) {
            FWPM_PROVIDER0 **pb = NULL; UINT32 got = 0;
            CHECK(p_FwpmProviderEnum0(eng, penum, 8, &pb, &got) == ERROR_SUCCESS && got >= 2 && pb);
            int found_ours = 0;
            for (UINT32 pi = 0; pb && pi < got; pi++) {
                if (IsEqualGUID(&pb[pi]->providerKey, &kProvKey)) found_ours = 1;
            }
            CHECK(found_ours);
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
    tfilt.action.type = FWP_ACTION_PERMIT;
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

/* ---- Review 346 regression coverage (hnetcfg / fwpuclnt) ---- */
#define FW_RULES_KEY L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"
static WCHAR g_long_rule_value[320];

static void set_rule_value(const WCHAR *name, const WCHAR *data, DWORD bytes)
{
    HKEY k = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, FW_RULES_KEY, 0, NULL, 0, KEY_WRITE, NULL, &k, NULL) != ERROR_SUCCESS) { CHECK(0); return; }
    CHECK(RegSetValueExW(k, name, 0, REG_SZ, (const BYTE *)data, bytes) == ERROR_SUCCESS);
    RegCloseKey(k);
}

/* the registry value of one rule, or "" */
static void get_rule_value(const WCHAR *name, WCHAR *out, DWORD out_chars)
{
    out[0] = 0;
    HKEY k = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, FW_RULES_KEY, 0, KEY_READ, &k) != ERROR_SUCCESS) return;
    DWORD type = 0, sz = out_chars * sizeof(WCHAR);
    if (RegQueryValueExW(k, name, NULL, &type, (BYTE *)out, &sz) != ERROR_SUCCESS || type != REG_SZ) out[0] = 0;
    else out[out_chars - 1] = 0;
    RegCloseKey(k);
}

/* registry value whose data names the rule (hnetcfg's own values have GUID names) */
static int find_rule_value_by_name(const WCHAR *rule_name, WCHAR *data, DWORD data_chars)
{
    WCHAR needle[160];
    wcscpy(needle, L"|Name=");
    wcsncat(needle, rule_name, 140);
    wcscat(needle, L"|");
    HKEY k = NULL;
    int found = 0;
    data[0] = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, FW_RULES_KEY, 0, KEY_READ, &k) != ERROR_SUCCESS) return 0;
    for (DWORD idx = 0; !found; idx++) {
        WCHAR vn[400];
        DWORD vnl = 400, vdl = data_chars * sizeof(WCHAR), vt = 0;
        LONG r = RegEnumValueW(k, idx, vn, &vnl, NULL, &vt, (BYTE *)data, &vdl);
        if (r == ERROR_MORE_DATA) continue;
        if (r != ERROR_SUCCESS) break;
        data[data_chars - 1] = 0;
        if (vt == REG_SZ && wcsstr(data, needle)) found = 1;
    }
    if (!found) data[0] = 0;
    RegCloseKey(k);
    return found;
}

/* Written before hnetcfg first loads its policy (start of test_hnetcfg): one value too large to load, one with
 * a name longer than 256 characters, one in netsh / Windows grammar. All of them except the first must load
 * (review 346 M2, M3). */
static void hnetcfg_seed_registry(void)
{
    size_t huge_chars = 600 * 1024;   /* 1.2 MB of REG_SZ: above hnetcfg's 1 MiB load limit */
    WCHAR *huge = (WCHAR *)malloc(huge_chars * sizeof(WCHAR));
    if (huge) {
        for (size_t i = 0; i < huge_chars - 1; i++) huge[i] = L'x';
        huge[huge_chars - 1] = 0;
        set_rule_value(L"!346a_huge", huge, (DWORD)(huge_chars * sizeof(WCHAR)));
        free(huge);
    }
    wcscpy(g_long_rule_value, L"!346b_");
    for (int i = 6; i < 300; i++) g_long_rule_value[i] = L'n';
    g_long_rule_value[300] = 0;
    static const WCHAR long_rule[] = L"v2.30|Action=Block|Active=FALSE|Dir=Out|Name=Titania346LongName|";
    set_rule_value(g_long_rule_value, long_rule, sizeof long_rule);
    static const WCHAR netsh_rule[] =
        L"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Public|LPort=80|LPort=443|"
        L"LA4=10.0.0.1|LA6=fe80::1|IFType=Lan|IFType=Wireless|Name=Titania346Netsh|Desc=netsh rule|Edge=TRUE|";
    set_rule_value(L"!346c_netsh", netsh_rule, sizeof netsh_rule);
    /* block rules as an earlier Titania stored them: one in force, one switched off that is in a group with an allow rule */
    static const WCHAR stored[] = L"v2.30|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=34603|Name=Titania1440Stored|";
    static const WCHAR grouped[] = L"v2.30|Action=Block|Active=FALSE|Dir=In|Protocol=6|LPort=34604|Name=Titania1440Grouped|EmbedCtxt=Titania1440Group|";
    static const WCHAR beside[] = L"v2.30|Action=Allow|Active=FALSE|Dir=In|Protocol=6|LPort=34605|Name=Titania1440Beside|EmbedCtxt=Titania1440Group|";
    set_rule_value(L"!1440a", stored, sizeof stored);
    set_rule_value(L"!1440b", grouped, sizeof grouped);
    set_rule_value(L"!1440c", beside, sizeof beside);
}

/* A program's own INetFwRule (review 346 L3: its values are checked like FwRule's setters check them) */
typedef struct { INetFwRule iface; const WCHAR *name; LONG protocol, profiles; NET_FW_RULE_DIRECTION dir; NET_FW_ACTION action; } CustomRule;
static HRESULT WINAPI cr_qi(INetFwRule *This, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDispatch) || IsEqualGUID(iid, &IID_INetFwRule)) { *out = This; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cr_addref(INetFwRule *This) { (void)This; return 2; }
static ULONG WINAPI cr_release(INetFwRule *This) { (void)This; return 1; }
static HRESULT WINAPI cr_gtic(INetFwRule *This, UINT *n) { (void)This; *n = 0; return S_OK; }
static HRESULT WINAPI cr_gti(INetFwRule *This, UINT i, LCID l, ITypeInfo **t) { (void)This; (void)i; (void)l; *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cr_gidn(INetFwRule *This, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)This; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI cr_inv(INetFwRule *This, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a)
{ (void)This; (void)d; (void)r; (void)l; (void)f; (void)p; (void)v; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI cr_get_name(INetFwRule *This, BSTR *b) { *b = SysAllocString(((CustomRule *)This)->name); return S_OK; }
static HRESULT WINAPI cr_get_bstr(INetFwRule *This, BSTR *b) { (void)This; *b = NULL; return E_NOTIMPL; }
static HRESULT WINAPI cr_put_bstr(INetFwRule *This, BSTR b) { (void)This; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI cr_get_proto(INetFwRule *This, LONG *v) { *v = ((CustomRule *)This)->protocol; return S_OK; }
static HRESULT WINAPI cr_get_profiles(INetFwRule *This, LONG *v) { *v = ((CustomRule *)This)->profiles; return S_OK; }
static HRESULT WINAPI cr_put_long(INetFwRule *This, LONG v) { (void)This; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI cr_get_dir(INetFwRule *This, NET_FW_RULE_DIRECTION *v) { *v = ((CustomRule *)This)->dir; return S_OK; }
static HRESULT WINAPI cr_put_dir(INetFwRule *This, NET_FW_RULE_DIRECTION v) { (void)This; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI cr_get_if(INetFwRule *This, VARIANT *v) { (void)This; VariantInit(v); return E_NOTIMPL; }
static HRESULT WINAPI cr_put_if(INetFwRule *This, VARIANT v) { (void)This; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI cr_get_bool(INetFwRule *This, VARIANT_BOOL *v) { (void)This; *v = VARIANT_TRUE; return S_OK; }
static HRESULT WINAPI cr_put_bool(INetFwRule *This, VARIANT_BOOL v) { (void)This; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI cr_get_action(INetFwRule *This, NET_FW_ACTION *v) { *v = ((CustomRule *)This)->action; return S_OK; }
static HRESULT WINAPI cr_put_action(INetFwRule *This, NET_FW_ACTION v) { (void)This; (void)v; return E_NOTIMPL; }
static INetFwRuleVtbl custom_rule_vtbl = {
    cr_qi, cr_addref, cr_release, cr_gtic, cr_gti, cr_gidn, cr_inv,
    cr_get_name, cr_put_bstr, cr_get_bstr, cr_put_bstr, cr_get_bstr, cr_put_bstr, cr_get_bstr, cr_put_bstr,
    cr_get_proto, cr_put_long, cr_get_bstr, cr_put_bstr, cr_get_bstr, cr_put_bstr, cr_get_bstr, cr_put_bstr,
    cr_get_bstr, cr_put_bstr, cr_get_bstr, cr_put_bstr, cr_get_dir, cr_put_dir, cr_get_if, cr_put_if,
    cr_get_bstr, cr_put_bstr, cr_get_bool, cr_put_bool, cr_get_bstr, cr_put_bstr, cr_get_profiles, cr_put_long,
    cr_get_bool, cr_put_bool, cr_get_action, cr_put_action,
};

/* A NAT callback whose AddRef/Release re-enter the event manager (review 346 M1: deadlocked under its lock) */
typedef struct { IUnknown iface; LONG ref; I_NATEventManager *em; int armed, inside, reentered; } ReentrantCb;
static HRESULT WINAPI rcb_qi(IUnknown *This, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown)) { *out = This; This->lpVtbl->AddRef(This); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static void rcb_reenter(ReentrantCb *c)
{
    if (!c->armed || c->inside) return;
    c->inside = 1;
    c->em->lpVtbl->put_NumberOfEntriesCallback(c->em, NULL);
    c->reentered++;
    c->inside = 0;
}
static ULONG WINAPI rcb_addref(IUnknown *This) { ReentrantCb *c = (ReentrantCb *)This; ULONG r = (ULONG)InterlockedIncrement(&c->ref); rcb_reenter(c); return r; }
static ULONG WINAPI rcb_release(IUnknown *This) { ReentrantCb *c = (ReentrantCb *)This; ULONG r = (ULONG)InterlockedDecrement(&c->ref); rcb_reenter(c); return r; }
static IUnknownVtbl rcb_vtbl = { rcb_qi, rcb_addref, rcb_release };

static SAFEARRAY *bstr_variant_array(const WCHAR *a, const WCHAR *b)
{
    SAFEARRAY *sa = SafeArrayCreateVector(VT_VARIANT, 0, 2);
    if (!sa) return NULL;
    VARIANT *el = NULL;
    if (SUCCEEDED(SafeArrayAccessData(sa, (void **)&el))) {
        el[0].vt = VT_BSTR; el[0].bstrVal = SysAllocString(a);
        el[1].vt = VT_BSTR; el[1].bstrVal = SysAllocString(b);
        SafeArrayUnaccessData(sa);
    }
    return sa;
}

static int variant_is_bstr_pair(const VARIANT *v, const WCHAR *a, const WCHAR *b)
{
    if (v->vt != (VT_ARRAY | VT_VARIANT) || !v->parray) return 0;
    VARIANT *el = NULL;
    int ok = 0;
    if (v->parray->rgsabound[0].cElements == 2 && SUCCEEDED(SafeArrayAccessData(v->parray, (void **)&el))) {
        ok = el[0].vt == VT_BSTR && el[1].vt == VT_BSTR && !wcscmp(el[0].bstrVal, a) && !wcscmp(el[1].bstrVal, b);
        SafeArrayUnaccessData(v->parray);
    }
    return ok;
}

/* Nothing blocks traffic (docs/UNSUPPORTED.md), so whatever would is refused and changes nothing; allow rules keep working, and
 * the block rules that an earlier version stored can be read, renamed, switched off and removed */
static void hnetcfg_blocks_nothing(INetFwPolicy2 *p2, INetFwRules *rules, INetFwMgr *mgr)
{
    const HRESULT refused = HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), missing = HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    BSTR name = SysAllocString(L"Titania1440Rule"), text = SysAllocString(L"a description"), group = SysAllocString(L"Titania1440Group");
    BSTR stored = SysAllocString(L"Titania1440Grouped"), beside = SysAllocString(L"Titania1440Beside");
    INetFwRule *r = NULL, *live = NULL;
    NET_FW_ACTION act = NET_FW_ACTION_MAX;
    VARIANT_BOOL on = VARIANT_TRUE;
    LONG before = 0, after = 0;

    /* a rule object of the program's own may say block, the list does not take it, whether it is switched on or not */
    CHECK(CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&r) == S_OK && r);
    CHECK(INetFwRule_put_Name(r, name) == S_OK && INetFwRule_put_Action(r, NET_FW_ACTION_BLOCK) == S_OK && INetFwRule_get_Action(r, &act) == S_OK && act == NET_FW_ACTION_BLOCK);
    INetFwRules_get_Count(rules, &before);
    for (int i = 0; i < 2; i++) {
        CHECK(INetFwRule_put_Enabled(r, i ? VARIANT_TRUE : VARIANT_FALSE) == S_OK);
        CHECK(INetFwRules_Add(rules, r) == refused);
        CHECK(INetFwRules_Item(rules, name, &live) == missing && !live);
    }
    INetFwRules_get_Count(rules, &after);
    CHECK(after == before);
    /* as an allow rule it is taken, and then it cannot be turned into a block rule or be replaced by one */
    CHECK(INetFwRule_put_Action(r, NET_FW_ACTION_ALLOW) == S_OK && INetFwRules_Add(rules, r) == S_OK);
    CHECK(INetFwRules_Item(rules, name, &live) == S_OK && live);
    if (live) {
        CHECK(INetFwRule_put_Action(live, NET_FW_ACTION_BLOCK) == refused && INetFwRule_get_Action(live, &act) == S_OK && act == NET_FW_ACTION_ALLOW);
        CHECK(INetFwRule_put_Action(live, NET_FW_ACTION_ALLOW) == S_OK && INetFwRule_put_Enabled(live, VARIANT_FALSE) == S_OK && INetFwRule_put_Enabled(live, VARIANT_TRUE) == S_OK);
        CHECK(INetFwRule_put_Action(r, NET_FW_ACTION_BLOCK) == S_OK && INetFwRules_Add(rules, r) == refused);
        CHECK(INetFwRule_get_Action(live, &act) == S_OK && act == NET_FW_ACTION_ALLOW && INetFwRule_get_Enabled(live, &on) == S_OK && on == VARIANT_TRUE);
        INetFwRule_Release(live); live = NULL;
    }
    CHECK(INetFwRules_Remove(rules, name) == S_OK && INetFwRules_Item(rules, name, &live) == missing);
    INetFwRule_Release(r);

    /* the services' own rules */
    INetFwServiceRestriction *sr = NULL;
    INetFwRules *own = NULL;
    CHECK(INetFwPolicy2_get_ServiceRestriction(p2, &sr) == S_OK && sr && INetFwServiceRestriction_get_Rules(sr, &own) == S_OK && own);
    CHECK(CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&r) == S_OK && r);
    CHECK(INetFwRule_put_Name(r, name) == S_OK && INetFwRule_put_Action(r, NET_FW_ACTION_BLOCK) == S_OK && INetFwRules_Add(own, r) == refused);
    CHECK(INetFwRule_put_Action(r, NET_FW_ACTION_ALLOW) == S_OK && INetFwRules_Add(own, r) == S_OK && INetFwRules_Remove(own, name) == S_OK);
    INetFwRule_Release(r);
    INetFwRules_Release(own);
    INetFwServiceRestriction_Release(sr);

    /* a stored block rule that is switched off stays off, by itself and with its group; the rest of it can change */
    CHECK(INetFwRules_Item(rules, stored, &live) == S_OK && live);
    if (live) {
        CHECK(INetFwRule_put_Enabled(live, VARIANT_TRUE) == refused && INetFwRule_get_Enabled(live, &on) == S_OK && on == VARIANT_FALSE);
        CHECK(INetFwPolicy2_EnableRuleGroup(p2, NET_FW_PROFILE2_ALL, group, VARIANT_TRUE) == refused);
        CHECK(INetFwRules_Item(rules, beside, &r) == S_OK && INetFwRule_get_Enabled(r, &on) == S_OK && on == VARIANT_FALSE);   /* none of the group changed */
        CHECK(INetFwPolicy2_EnableRuleGroup(p2, NET_FW_PROFILE2_ALL, group, VARIANT_FALSE) == S_OK);
        CHECK(INetFwRule_put_Description(live, text) == S_OK && INetFwRule_put_Action(live, NET_FW_ACTION_BLOCK) == S_OK);
        CHECK(INetFwRules_Remove(rules, stored) == S_OK);
        CHECK(INetFwPolicy2_EnableRuleGroup(p2, NET_FW_PROFILE2_ALL, group, VARIANT_TRUE) == S_OK && INetFwRule_get_Enabled(r, &on) == S_OK && on == VARIANT_TRUE);
        INetFwRule_Release(r);
        INetFwRule_Release(live); live = NULL;
    }
    CHECK(INetFwRules_Remove(rules, beside) == S_OK);

    /* the profiles: what is in force can be set again, nothing can start to block; and the whole call is refused */
    static const NET_FW_PROFILE_TYPE2 one[] = { NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC };
    CHECK(INetFwPolicy2_RestoreLocalFirewallDefaults(p2) == S_OK);
    CHECK(INetFwPolicy2_put_DefaultInboundAction(p2, NET_FW_PROFILE2_ALL, NET_FW_ACTION_BLOCK) == S_OK);
    CHECK(INetFwPolicy2_put_DefaultInboundAction(p2, NET_FW_PROFILE2_PUBLIC, NET_FW_ACTION_ALLOW) == S_OK);
    CHECK(INetFwPolicy2_put_DefaultInboundAction(p2, NET_FW_PROFILE2_ALL, NET_FW_ACTION_BLOCK) == refused);
    CHECK(INetFwPolicy2_get_DefaultInboundAction(p2, NET_FW_PROFILE2_PUBLIC, &act) == S_OK && act == NET_FW_ACTION_ALLOW);
    CHECK(INetFwPolicy2_put_DefaultInboundAction(p2, NET_FW_PROFILE2_ALL, NET_FW_ACTION_ALLOW) == S_OK);
    CHECK(INetFwPolicy2_put_DefaultOutboundAction(p2, NET_FW_PROFILE2_ALL, NET_FW_ACTION_ALLOW) == S_OK);
    CHECK(INetFwPolicy2_put_BlockAllInboundTraffic(p2, NET_FW_PROFILE2_ALL, VARIANT_FALSE) == S_OK);
    for (int i = 0; i < 3; i++) {
        CHECK(INetFwPolicy2_put_DefaultOutboundAction(p2, one[i], NET_FW_ACTION_BLOCK) == refused);
        CHECK(INetFwPolicy2_get_DefaultOutboundAction(p2, one[i], &act) == S_OK && act == NET_FW_ACTION_ALLOW);
        CHECK(INetFwPolicy2_put_BlockAllInboundTraffic(p2, one[i], VARIANT_TRUE) == refused);
        CHECK(INetFwPolicy2_get_BlockAllInboundTraffic(p2, one[i], &on) == S_OK && on == VARIANT_FALSE);
    }
    CHECK(INetFwPolicy2_put_DefaultOutboundAction(p2, 0, NET_FW_ACTION_BLOCK) == E_INVALIDARG);   /* a wrong argument comes first */
    CHECK(INetFwPolicy2_put_BlockAllInboundTraffic(p2, 0, VARIANT_TRUE) == E_INVALIDARG);
    CHECK(INetFwPolicy2_RestoreLocalFirewallDefaults(p2) == S_OK);
    CHECK(INetFwPolicy2_get_DefaultInboundAction(p2, NET_FW_PROFILE2_PUBLIC, &act) == S_OK && act == NET_FW_ACTION_BLOCK);

    /* the oldest interface */
    INetFwPolicy *policy = NULL;
    INetFwProfile *profile = NULL;
    CHECK(INetFwMgr_get_LocalPolicy(mgr, &policy) == S_OK && INetFwPolicy_get_CurrentProfile(policy, &profile) == S_OK && profile);
    if (profile) {
        CHECK(INetFwProfile_put_ExceptionsNotAllowed(profile, VARIANT_TRUE) == refused);
        CHECK(INetFwProfile_get_ExceptionsNotAllowed(profile, &on) == S_OK && on == VARIANT_FALSE);
        CHECK(INetFwProfile_put_ExceptionsNotAllowed(profile, VARIANT_FALSE) == S_OK);
        INetFwOpenPorts *open = NULL;
        INetFwOpenPort *port = NULL;
        CHECK(CoCreateInstance(&CLSID_NetFwOpenPort, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwOpenPort, (void **)&port) == S_OK && port);
        CHECK(INetFwOpenPort_put_Name(port, name) == S_OK && INetFwOpenPort_put_Port(port, 34606) == S_OK && INetFwOpenPort_put_Protocol(port, NET_FW_IP_PROTOCOL_TCP) == S_OK);
        CHECK(INetFwProfile_get_GloballyOpenPorts(profile, &open) == S_OK && INetFwOpenPorts_Add(open, port) == S_OK && INetFwOpenPorts_Remove(open, 34606, NET_FW_IP_PROTOCOL_TCP) == S_OK);
        INetFwOpenPort_Release(port);
        INetFwOpenPorts_Release(open);
        INetFwProfile_Release(profile);
    }
    if (policy) INetFwPolicy_Release(policy);
    SysFreeString(name); SysFreeString(text); SysFreeString(group); SysFreeString(stored); SysFreeString(beside);
}

static void test_hnetcfg_review346(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));
    INetFwPolicy2 *p2 = NULL;
    INetFwRules *rules = NULL;
    CHECK(CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&p2) == S_OK && p2);
    if (p2) CHECK(INetFwPolicy2_get_Rules(p2, &rules) == S_OK && rules);
    WCHAR data[2048];

    if (p2 && rules) {
        /* M3: the oversized value was skipped, the long-named one after it still loaded */
        BSTR n_long = SysAllocString(L"Titania346LongName"), n_netsh = SysAllocString(L"Titania346Netsh");
        INetFwRule *r = NULL;
        CHECK(INetFwRules_Item(rules, n_long, &r) == S_OK && r);
        if (r) {
            NET_FW_ACTION act = NET_FW_ACTION_MAX; NET_FW_RULE_DIRECTION dir = NET_FW_RULE_DIR_MAX;
            CHECK(INetFwRule_get_Action(r, &act) == S_OK && act == NET_FW_ACTION_BLOCK);
            CHECK(INetFwRule_get_Direction(r, &dir) == S_OK && dir == NET_FW_RULE_DIR_OUT);
            INetFwRule_Release(r); r = NULL;
        }
        /* M2: netsh / Windows grammar: Profile= tokens, repeated LPort/LA4/LA6/IFType, Edge */
        CHECK(INetFwRules_Item(rules, n_netsh, &r) == S_OK && r);
        if (r) {
            LONG v = 0; BSTR s = NULL; VARIANT_BOOL vb = VARIANT_FALSE;
            CHECK(INetFwRule_get_Profiles(r, &v) == S_OK && v == (NET_FW_PROFILE2_DOMAIN | NET_FW_PROFILE2_PUBLIC));
            CHECK(INetFwRule_get_Protocol(r, &v) == S_OK && v == 6);
            CHECK(INetFwRule_get_LocalPorts(r, &s) == S_OK && s && !wcscmp(s, L"80,443")); SysFreeString(s); s = NULL;
            CHECK(INetFwRule_get_LocalAddresses(r, &s) == S_OK && s && !wcscmp(s, L"10.0.0.1,fe80::1")); SysFreeString(s); s = NULL;
            CHECK(INetFwRule_get_RemoteAddresses(r, &s) == S_OK && s && !wcscmp(s, L"*")); SysFreeString(s); s = NULL;
            CHECK(INetFwRule_get_InterfaceTypes(r, &s) == S_OK && s && !wcscmp(s, L"Lan,Wireless")); SysFreeString(s); s = NULL;
            CHECK(INetFwRule_get_EdgeTraversal(r, &vb) == S_OK && vb == VARIANT_TRUE);
            /* written back in the same grammar (also by a bound rule's single-field change) */
            BSTR d = SysAllocString(L"changed346");
            CHECK(INetFwRule_put_Description(r, d) == S_OK);
            SysFreeString(d);
            get_rule_value(L"!346c_netsh", data, 2048);
            CHECK(wcsstr(data, L"|Protocol=6|Profile=Domain|Profile=Public|LPort=80|LPort=443|LA4=10.0.0.1|LA6=fe80::1|") != NULL);
            CHECK(wcsstr(data, L"|IFType=Lan|IFType=Wireless|") != NULL);
            CHECK(wcsstr(data, L"|Name=Titania346Netsh|Desc=changed346|") != NULL && wcsstr(data, L"|Edge=TRUE|") != NULL);
            CHECK(!wcsstr(data, L"Profiles=") && !wcsstr(data, L"IfType=") && !wcsstr(data, L"RA4="));
            INetFwRule_Release(r);
        }
        CHECK(INetFwRules_Remove(rules, n_long) == S_OK);
        CHECK(INetFwRules_Remove(rules, n_netsh) == S_OK);
        get_rule_value(L"!346c_netsh", data, 2048);
        CHECK(data[0] == 0);   /* removal deletes the value */
        get_rule_value(g_long_rule_value, data, 2048);
        CHECK(data[0] == 0);
        SysFreeString(n_long); SysFreeString(n_netsh);
        HKEY k = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, FW_RULES_KEY, 0, KEY_WRITE, &k) == ERROR_SUCCESS) {
            RegDeleteValueW(k, L"!346a_huge");
            RegCloseKey(k);
        }

        /* M2: a rule hnetcfg creates for some profiles / IPv6 addresses / several ports */
        INetFwRule *nr = NULL;
        BSTR rn = SysAllocString(L"Titania346Fmt"), lp = SysAllocString(L"1000, 1002-1004"), ra = SysAllocString(L"192.168.1.0/24,2001:db8::1");
        CHECK(CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&nr) == S_OK && nr);
        if (nr) {
            CHECK(INetFwRule_put_Name(nr, rn) == S_OK);
            CHECK(INetFwRule_put_Protocol(nr, NET_FW_IP_PROTOCOL_UDP) == S_OK);
            CHECK(INetFwRule_put_LocalPorts(nr, lp) == S_OK);
            CHECK(INetFwRule_put_RemoteAddresses(nr, ra) == S_OK);
            CHECK(INetFwRule_put_Profiles(nr, NET_FW_PROFILE2_PRIVATE) == S_OK);
            CHECK(INetFwRules_Add(rules, nr) == S_OK);
            CHECK(find_rule_value_by_name(L"Titania346Fmt", data, 2048));
            CHECK(wcsstr(data, L"|Protocol=17|Profile=Private|LPort=1000|LPort=1002-1004|RA4=192.168.1.0/24|RA6=2001:db8::1|") != NULL);
            CHECK(!wcsstr(data, L"Profile=Domain") && !wcsstr(data, L"Profile=Public") && !wcsstr(data, L"LA4="));
            CHECK(INetFwRules_Remove(rules, rn) == S_OK);
            INetFwRule_Release(nr);
        }
        SysFreeString(rn); SysFreeString(lp); SysFreeString(ra);

        /* H6/H7: two bound objects of one rule; a group change and sibling changes are all kept (live, and in the
         * registry), no stale snapshot written back */
        BSTR gn = SysAllocString(L"TitaniaReview346"), grp = SysAllocString(L"TitaniaReview346Group");
        CHECK(CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&nr) == S_OK && nr);
        if (nr) {
            CHECK(INetFwRule_put_Name(nr, gn) == S_OK);
            CHECK(INetFwRule_put_Grouping(nr, grp) == S_OK);
            CHECK(INetFwRule_put_Enabled(nr, VARIANT_TRUE) == S_OK);
            CHECK(INetFwRules_Add(rules, nr) == S_OK);
            INetFwRule_Release(nr);
        }
        INetFwRule *b1 = NULL, *b2 = NULL;
        CHECK(INetFwRules_Item(rules, gn, &b1) == S_OK && b1);
        CHECK(INetFwRules_Item(rules, gn, &b2) == S_OK && b2);
        if (b1 && b2) {
            VARIANT_BOOL en = VARIANT_TRUE; BSTR s = NULL;
            CHECK(INetFwPolicy2_EnableRuleGroup(p2, NET_FW_PROFILE2_ALL, grp, VARIANT_FALSE) == S_OK);
            BSTR d = SysAllocString(L"desc346"), lpx = SysAllocString(L"4242"), rpx = SysAllocString(L"4343");
            CHECK(INetFwRule_put_Description(b1, d) == S_OK);
            CHECK(INetFwRule_put_LocalPorts(b2, lpx) == S_OK);
            CHECK(INetFwRule_put_RemotePorts(b1, rpx) == S_OK);
            CHECK(INetFwRule_get_Enabled(b2, &en) == S_OK && en == VARIANT_FALSE);
            CHECK(INetFwRule_get_Enabled(b1, &en) == S_OK && en == VARIANT_FALSE);
            CHECK(INetFwRule_get_Description(b2, &s) == S_OK && s && !wcscmp(s, L"desc346")); SysFreeString(s); s = NULL;
            CHECK(INetFwRule_get_LocalPorts(b1, &s) == S_OK && s && !wcscmp(s, L"4242")); SysFreeString(s); s = NULL;
            CHECK(find_rule_value_by_name(L"TitaniaReview346", data, 2048));
            CHECK(wcsstr(data, L"|Active=FALSE|") && wcsstr(data, L"|LPort=4242|") && wcsstr(data, L"|RPort=4343|") && wcsstr(data, L"|Desc=desc346|"));
            /* removed: the objects keep working on their own copy, nothing is written back */
            CHECK(INetFwRules_Remove(rules, gn) == S_OK);
            CHECK(INetFwRule_put_Enabled(b1, VARIANT_TRUE) == S_OK);
            CHECK(INetFwRule_get_Enabled(b1, &en) == S_OK && en == VARIANT_TRUE);
            CHECK(!find_rule_value_by_name(L"TitaniaReview346", data, 2048));
            SysFreeString(d); SysFreeString(lpx); SysFreeString(rpx);
        }
        if (b1) INetFwRule_Release(b1);
        if (b2) INetFwRule_Release(b2);

        /* H5: VARIANT properties: VT_BYREF is dereferenced and deep-copied (no pointer into the caller's storage
         * is kept), interface pointers are refused */
        CHECK(CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&nr) == S_OK && nr);
        if (nr) {
            VARIANT inner, ref, out;
            VariantInit(&inner); VariantInit(&ref); VariantInit(&out);
            inner.vt = VT_ARRAY | VT_VARIANT;
            inner.parray = bstr_variant_array(L"eth0", L"wlan0");
            ref.vt = VT_BYREF | VT_VARIANT;
            ref.pvarVal = &inner;
            CHECK(INetFwRule_put_Interfaces(nr, ref) == S_OK);
            VariantClear(&inner);   /* the caller's storage is gone */
            CHECK(INetFwRule_get_Interfaces(nr, &out) == S_OK && variant_is_bstr_pair(&out, L"eth0", L"wlan0"));
            VariantClear(&out);
            LONG five = 5;
            VariantInit(&ref);
            ref.vt = VT_BYREF | VT_I4;
            ref.plVal = &five;
            CHECK(INetFwRule_put_Interfaces(nr, ref) == S_OK);
            five = 6;
            CHECK(INetFwRule_get_Interfaces(nr, &out) == S_OK && out.vt == VT_I4 && out.lVal == 5);
            VariantClear(&out);
            /* an object, also one inside an array, is refused and the stored value kept */
            VARIANT obj; VariantInit(&obj);
            obj.vt = VT_UNKNOWN; obj.punkVal = (IUnknown *)nr;
            CHECK(INetFwRule_put_Interfaces(nr, obj) == E_INVALIDARG);
            VARIANT arr; VariantInit(&arr);
            arr.vt = VT_ARRAY | VT_VARIANT;
            arr.parray = SafeArrayCreateVector(VT_VARIANT, 0, 1);
            if (arr.parray) {
                VARIANT *el = NULL;
                if (SUCCEEDED(SafeArrayAccessData(arr.parray, (void **)&el))) {
                    el[0].vt = VT_DISPATCH; el[0].pdispVal = (IDispatch *)nr; INetFwRule_AddRef(nr);
                    SafeArrayUnaccessData(arr.parray);
                }
                CHECK(INetFwRule_put_Interfaces(nr, arr) == E_INVALIDARG);
                VariantClear(&arr);
            }
            CHECK(INetFwRule_get_Interfaces(nr, &out) == S_OK && out.vt == VT_I4 && out.lVal == 5);
            VariantClear(&out);
            VariantInit(&obj);   /* VT_EMPTY clears */
            CHECK(INetFwRule_put_Interfaces(nr, obj) == S_OK);
            CHECK(INetFwRule_get_Interfaces(nr, &out) == S_OK && out.vt == VT_EMPTY);

            /* ExcludedInterfaces and RuleCategories take the same values */
            VariantInit(&inner);
            inner.vt = VT_ARRAY | VT_VARIANT;
            inner.parray = bstr_variant_array(L"lo", L"tun0");
            VariantInit(&ref);
            ref.vt = VT_BYREF | VT_VARIANT;
            ref.pvarVal = &inner;
            CHECK(INetFwPolicy2_put_ExcludedInterfaces(p2, NET_FW_PROFILE2_DOMAIN, ref) == S_OK);
            VariantClear(&inner);
            CHECK(INetFwPolicy2_get_ExcludedInterfaces(p2, NET_FW_PROFILE2_DOMAIN, &out) == S_OK && variant_is_bstr_pair(&out, L"lo", L"tun0"));
            VariantClear(&out);
            obj.vt = VT_UNKNOWN; obj.punkVal = (IUnknown *)nr;
            CHECK(INetFwPolicy2_put_ExcludedInterfaces(p2, NET_FW_PROFILE2_DOMAIN, obj) == E_INVALIDARG);
            VariantInit(&obj);
            CHECK(INetFwPolicy2_put_ExcludedInterfaces(p2, NET_FW_PROFILE2_DOMAIN, obj) == S_OK);

            INetFwProduct *prod = NULL;
            INetFwProducts *prods = NULL;
            CHECK(CoCreateInstance(&CLSID_NetFwProduct, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwProduct, (void **)&prod) == S_OK && prod);
            CHECK(CoCreateInstance(&CLSID_NetFwProducts, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwProducts, (void **)&prods) == S_OK && prods);
            if (prod && prods) {
                obj.vt = VT_DISPATCH; obj.pdispVal = (IDispatch *)nr;
                CHECK(INetFwProduct_put_RuleCategories(prod, obj) == E_INVALIDARG);
                VARIANT cats; VariantInit(&cats);
                cats.vt = VT_ARRAY | VT_VARIANT;
                cats.parray = SafeArrayCreateVector(VT_VARIANT, 0, 2);
                if (cats.parray) {
                    VARIANT *el = NULL;
                    if (SUCCEEDED(SafeArrayAccessData(cats.parray, (void **)&el))) {
                        el[0].vt = VT_I4; el[0].lVal = 2;
                        el[1].vt = VT_I4; el[1].lVal = 3;
                        SafeArrayUnaccessData(cats.parray);
                    }
                }
                CHECK(INetFwProduct_put_RuleCategories(prod, cats) == S_OK);
                VariantClear(&cats);
                BSTR dn = SysAllocString(L"Titania346Product");
                CHECK(INetFwProduct_put_DisplayName(prod, dn) == S_OK);
                SysFreeString(dn);
                IUnknown *reg = NULL;
                LONG pc0 = -1, pc = -1;
                CHECK(INetFwProducts_get_Count(prods, &pc0) == S_OK);
                CHECK(INetFwProducts_Register(prods, prod, &reg) == S_OK && reg);
                CHECK(INetFwProducts_get_Count(prods, &pc) == S_OK && pc == pc0 + 1);
                INetFwProduct *got = NULL;
                CHECK(INetFwProducts_Item(prods, pc - 1, &got) == S_OK && got);
                if (got) {
                    VARIANT gc; VariantInit(&gc);
                    CHECK(INetFwProduct_get_RuleCategories(got, &gc) == S_OK && gc.vt == (VT_ARRAY | VT_VARIANT) && gc.parray);
                    if (gc.parray) {
                        VARIANT *el = NULL;
                        if (SUCCEEDED(SafeArrayAccessData(gc.parray, (void **)&el))) {
                            CHECK(el[0].vt == VT_I4 && el[0].lVal == 2 && el[1].vt == VT_I4 && el[1].lVal == 3);
                            SafeArrayUnaccessData(gc.parray);
                        }
                    }
                    VariantClear(&gc);
                    INetFwProduct_Release(got);
                }
                if (reg) IUnknown_Release(reg);   /* unregisters: the entry and its stored categories go */
                CHECK(INetFwProducts_get_Count(prods, &pc) == S_OK && pc == pc0);
            }
            if (prod) INetFwProduct_Release(prod);
            if (prods) INetFwProducts_Release(prods);
            INetFwRule_Release(nr);
        }

        /* L3: a program's own INetFwRule with out-of-range values is refused like the setters refuse them */
        {
            CustomRule cr = { { &custom_rule_vtbl }, L"Titania346Custom", 6, NET_FW_PROFILE2_PRIVATE, NET_FW_RULE_DIR_IN, NET_FW_ACTION_ALLOW };
            BSTR cn = SysAllocString(L"Titania346Custom");
            cr.protocol = 999;
            CHECK(INetFwRules_Add(rules, &cr.iface) == E_INVALIDARG);
            cr.protocol = 6; cr.profiles = 0;
            CHECK(INetFwRules_Add(rules, &cr.iface) == E_INVALIDARG);
            cr.profiles = 0x10;
            CHECK(INetFwRules_Add(rules, &cr.iface) == E_INVALIDARG);
            cr.profiles = NET_FW_PROFILE2_PRIVATE; cr.dir = (NET_FW_RULE_DIRECTION)7;
            CHECK(INetFwRules_Add(rules, &cr.iface) == E_INVALIDARG);
            cr.dir = NET_FW_RULE_DIR_IN; cr.action = (NET_FW_ACTION)5;
            CHECK(INetFwRules_Add(rules, &cr.iface) == E_INVALIDARG);
            INetFwRule *got = NULL;
            CHECK(INetFwRules_Item(rules, cn, &got) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && !got);
            cr.action = NET_FW_ACTION_ALLOW;
            CHECK(INetFwRules_Add(rules, &cr.iface) == S_OK);
            CHECK(INetFwRules_Item(rules, cn, &got) == S_OK && got);
            if (got) {
                LONG v = 0;
                CHECK(INetFwRule_get_Profiles(got, &v) == S_OK && v == NET_FW_PROFILE2_PRIVATE);
                INetFwRule_Release(got);
            }
            CHECK(INetFwRules_Remove(rules, cn) == S_OK);
            SysFreeString(cn);
        }

        /* L1: an explicit block rule (one stored earlier, nobody can add one) wins over allow rules; with no rule the default inbound action decides */
        INetFwMgr *mgr = NULL;
        CHECK(CoCreateInstance(&CLSID_NetFwMgr, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwMgr, (void **)&mgr) == S_OK && mgr);
        if (mgr) {
            BSTR an = SysAllocString(L"Titania346Allow"), bn = SysAllocString(L"Titania346Block"), port = SysAllocString(L"34601"), stored = SysAllocString(L"Titania1440Stored");
            BSTR ports = SysAllocString(L"34601,34603");
            INetFwRule *ar = NULL, *br = NULL;
            CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&ar);
            CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&br);
            CHECK(ar && br);
            if (ar && br) {
                INetFwRule_put_Name(ar, an); INetFwRule_put_Protocol(ar, NET_FW_IP_PROTOCOL_TCP);
                INetFwRule_put_LocalPorts(ar, ports); INetFwRule_put_Enabled(ar, VARIANT_TRUE);
                INetFwRule_put_Action(ar, NET_FW_ACTION_ALLOW);
                INetFwRule_put_Name(br, bn); INetFwRule_put_Protocol(br, NET_FW_IP_PROTOCOL_TCP);
                INetFwRule_put_LocalPorts(br, port); INetFwRule_put_Enabled(br, VARIANT_TRUE);
                INetFwRule_put_Action(br, NET_FW_ACTION_BLOCK);
                VARIANT va, vr;
                VariantInit(&va); VariantInit(&vr);
                CHECK(INetFwRules_Add(rules, ar) == S_OK);
                CHECK(INetFwMgr_IsPortAllowed(mgr, NULL, NET_FW_IP_VERSION_ANY, 34601, NULL, NET_FW_IP_PROTOCOL_TCP, &va, &vr) == S_OK);
                CHECK(va.vt == VT_BOOL && va.boolVal == VARIANT_TRUE);
                CHECK(INetFwRules_Add(rules, br) == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));   /* (docs/UNSUPPORTED.md) */
                CHECK(INetFwMgr_IsPortAllowed(mgr, NULL, NET_FW_IP_VERSION_ANY, 34601, NULL, NET_FW_IP_PROTOCOL_TCP, &va, &vr) == S_OK);
                CHECK(va.vt == VT_BOOL && va.boolVal == VARIANT_TRUE);
                CHECK(INetFwMgr_IsPortAllowed(mgr, NULL, NET_FW_IP_VERSION_ANY, 34603, NULL, NET_FW_IP_PROTOCOL_TCP, &va, &vr) == S_OK);
                CHECK(va.vt == VT_BOOL && va.boolVal == VARIANT_FALSE);
                CHECK(INetFwRules_Remove(rules, stored) == S_OK);
                CHECK(INetFwMgr_IsPortAllowed(mgr, NULL, NET_FW_IP_VERSION_ANY, 34603, NULL, NET_FW_IP_PROTOCOL_TCP, &va, &vr) == S_OK);
                CHECK(va.vt == VT_BOOL && va.boolVal == VARIANT_TRUE);
                CHECK(INetFwRules_Remove(rules, an) == S_OK);
                CHECK(INetFwRules_Remove(rules, bn) == S_OK);
                CHECK(INetFwMgr_IsPortAllowed(mgr, NULL, NET_FW_IP_VERSION_ANY, 34602, NULL, NET_FW_IP_PROTOCOL_TCP, &va, &vr) == S_OK);
                CHECK(va.vt == VT_BOOL && va.boolVal == VARIANT_FALSE);
                CHECK(INetFwPolicy2_put_DefaultInboundAction(p2, NET_FW_PROFILE2_PRIVATE, NET_FW_ACTION_ALLOW) == S_OK);
                CHECK(INetFwMgr_IsPortAllowed(mgr, NULL, NET_FW_IP_VERSION_ANY, 34602, NULL, NET_FW_IP_PROTOCOL_TCP, &va, &vr) == S_OK);
                CHECK(va.vt == VT_BOOL && va.boolVal == VARIANT_TRUE);
                CHECK(INetFwPolicy2_put_DefaultInboundAction(p2, NET_FW_PROFILE2_PRIVATE, NET_FW_ACTION_BLOCK) == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));   /* (docs/UNSUPPORTED.md) */
            }
            if (ar) INetFwRule_Release(ar);
            if (br) INetFwRule_Release(br);
            SysFreeString(an); SysFreeString(bn); SysFreeString(port); SysFreeString(stored); SysFreeString(ports);
            hnetcfg_blocks_nothing(p2, rules, mgr);
            INetFwMgr_Release(mgr);
        }
    }
    if (rules) INetFwRules_Release(rules);
    if (p2) INetFwPolicy2_Release(p2);

    /* M1: callbacks are AddRef'd / Released outside the manager's lock (a re-entering callback used to hang) */
    I_UPnPNAT *nat = NULL;
    CHECK(CoCreateInstance(&CLSID_UPnPNAT_, NULL, CLSCTX_INPROC_SERVER, &IID_IUPnPNAT_, (void **)&nat) == S_OK && nat);
    if (nat) {
        I_NATEventManager *em = NULL;
        CHECK(nat->lpVtbl->get_NATEventManager(nat, &em) == S_OK && em);
        if (em) {
            ReentrantCb cb = { { &rcb_vtbl }, 1, em, 1, 0, 0 };
            CHECK(em->lpVtbl->put_ExternalIPAddressCallback(em, &cb.iface) == S_OK);
            CHECK(cb.ref == 2 && cb.reentered >= 1);
            CHECK(em->lpVtbl->put_ExternalIPAddressCallback(em, NULL) == S_OK);
            CHECK(cb.ref == 1);
            cb.armed = 0;
            CHECK(em->lpVtbl->put_NumberOfEntriesCallback(em, &cb.iface) == S_OK && cb.ref == 2);
            em->lpVtbl->Release(em);   /* the manager's destruction releases what it holds */
            CHECK(cb.ref == 1);
        }
        nat->lpVtbl->Release(nat);
    }
    CoUninitialize();
}

static void test_fwpuclnt_review346(void)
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
    LOAD_FWP(FwpmProviderAdd0);
    LOAD_FWP(FwpmProviderGetByKey0);
    LOAD_FWP(FwpmSubLayerAdd0);
    LOAD_FWP(FwpmSubLayerDeleteByKey0);
    LOAD_FWP(FwpmCalloutAdd0);
    LOAD_FWP(FwpmFilterAdd0);
    LOAD_FWP(FwpmFilterDeleteByKey0);
    LOAD_FWP(FwpmFilterGetByKey0);
    LOAD_FWP(FwpmFilterCreateEnumHandle0);
    LOAD_FWP(FwpmFilterEnum0);
    LOAD_FWP(FwpmFilterDestroyEnumHandle0);
    LOAD_FWP(FwpmGetAppIdFromFileName0);
#undef LOAD_FWP
    if (!p_FwpmEngineOpen0 || !p_FwpmFilterAdd0 || !p_FwpmFilterGetByKey0) { FreeLibrary(mod); return; }

    static const GUID kLayer = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
    static const GUID kUniv  = { 0xeebecc03, 0xced4, 0x4380, { 0x81, 0x9a, 0x27, 0x34, 0x39, 0x7b, 0x2b, 0x74 } };
    static const GUID kFA  = { 0x34600001, 0, 0, { 0x34, 0x6, 0, 0, 0, 0, 0, 1 } };
    static const GUID kFA2 = { 0x34600002, 0, 0, { 0x34, 0x6, 0, 0, 0, 0, 0, 2 } };
    static const GUID kFD  = { 0x34600003, 0, 0, { 0x34, 0x6, 0, 0, 0, 0, 0, 3 } };
    static const GUID kPD  = { 0x34600004, 0, 0, { 0x34, 0x6, 0, 0, 0, 0, 0, 4 } };
    static const GUID kSD  = { 0x34600005, 0, 0, { 0x34, 0x6, 0, 0, 0, 0, 0, 5 } };
    static const GUID kFX  = { 0x34600006, 0, 0, { 0x34, 0x6, 0, 0, 0, 0, 0, 6 } };
    static const GUID kSX  = { 0x34600007, 0, 0, { 0x34, 0x6, 0, 0, 0, 0, 0, 7 } };
    static const GUID kField = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xdd, 0x67, 0x4b } };
    FWPM_FILTER0 *fo = NULL;
    UINT64 id = 0;

    HANDLE a = NULL, b = NULL, d = NULL;
    FWPM_SESSION0 dyn = { 0 };
    dyn.flags = 1 /* FWPM_SESSION_FLAG_DYNAMIC */;
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &a) == ERROR_SUCCESS && a);
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &b) == ERROR_SUCCESS && b);
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &dyn, &d) == ERROR_SUCCESS && d);

    FWPM_FILTER0 f = { 0 };
    f.layerKey = kLayer;
    f.action.type = FWP_ACTION_PERMIT;

    /* H2/H3: a write transaction works on its own copy: other sessions do not see it uncommitted; closing a
     * dynamic session meanwhile removes its objects for good (Abort no longer restores a stale snapshot) */
    f.filterKey = kFD; f.displayData.name = (wchar_t *)L"Dyn346";
    CHECK(p_FwpmFilterAdd0(d, &f, NULL, &id) == ERROR_SUCCESS);
    CHECK(p_FwpmTransactionBegin0(a, 0) == ERROR_SUCCESS);
    f.filterKey = kFA; f.displayData.name = (wchar_t *)L"Txn346";
    CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
    CHECK(p_FwpmFilterGetByKey0(a, &kFA, &fo) == ERROR_SUCCESS && fo); p_FwpmFreeMemory0((void **)&fo);
    CHECK(p_FwpmFilterGetByKey0(b, &kFA, &fo) == (DWORD)FWP_E_FILTER_NOT_FOUND && !fo);
    {
        HANDLE en = NULL;
        CHECK(p_FwpmFilterCreateEnumHandle0(b, NULL, &en) == ERROR_SUCCESS && en);
        if (en) {
            FWPM_FILTER0 **fb = NULL; UINT32 got = 0; int seen = 0;
            CHECK(p_FwpmFilterEnum0(b, en, 1000, &fb, &got) == ERROR_SUCCESS);
            for (UINT32 i = 0; i < got; i++) if (IsEqualGUID(&fb[i]->filterKey, &kFA)) seen = 1;
            CHECK(!seen);
            p_FwpmFreeMemory0((void **)&fb);
            p_FwpmFilterDestroyEnumHandle0(b, en);
        }
    }
    CHECK(p_FwpmEngineClose0(d) == ERROR_SUCCESS); d = NULL;
    CHECK(p_FwpmFilterGetByKey0(a, &kFD, &fo) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    CHECK(p_FwpmFilterGetByKey0(b, &kFD, &fo) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    CHECK(p_FwpmTransactionAbort0(a) == ERROR_SUCCESS);
    CHECK(p_FwpmFilterGetByKey0(b, &kFD, &fo) == (DWORD)FWP_E_FILTER_NOT_FOUND);   /* not resurrected */
    CHECK(p_FwpmFilterGetByKey0(b, &kFA, &fo) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    /* the same with Commit: committed objects become visible to every session, the closed session's stay gone */
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &dyn, &d) == ERROR_SUCCESS && d);
    f.filterKey = kFD; f.displayData.name = (wchar_t *)L"Dyn346";
    CHECK(p_FwpmFilterAdd0(d, &f, NULL, &id) == ERROR_SUCCESS);
    CHECK(p_FwpmTransactionBegin0(a, 0) == ERROR_SUCCESS);
    f.filterKey = kFA2; f.displayData.name = (wchar_t *)L"Txn346b";
    CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
    CHECK(p_FwpmEngineClose0(d) == ERROR_SUCCESS); d = NULL;
    CHECK(p_FwpmTransactionCommit0(a) == ERROR_SUCCESS);
    CHECK(p_FwpmFilterGetByKey0(b, &kFA2, &fo) == ERROR_SUCCESS && fo); p_FwpmFreeMemory0((void **)&fo);
    CHECK(p_FwpmFilterGetByKey0(b, &kFD, &fo) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    CHECK(p_FwpmFilterDeleteByKey0(b, &kFA2) == ERROR_SUCCESS);
    /* closing a session with an open write transaction drops it */
    HANDLE c = NULL;
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &c) == ERROR_SUCCESS && c);
    CHECK(p_FwpmTransactionBegin0(c, 0) == ERROR_SUCCESS);
    f.filterKey = kFA; f.displayData.name = (wchar_t *)L"Txn346c";
    CHECK(p_FwpmFilterAdd0(c, &f, NULL, &id) == ERROR_SUCCESS);
    CHECK(p_FwpmEngineClose0(c) == ERROR_SUCCESS);
    CHECK(p_FwpmFilterGetByKey0(b, &kFA, &fo) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    CHECK(p_FwpmTransactionBegin0(b, 0) == ERROR_SUCCESS);   /* and lets other writers in */
    CHECK(p_FwpmTransactionAbort0(b) == ERROR_SUCCESS);

    /* M4: nothing outside a dynamic session may reference its provider / sublayer / callout */
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &dyn, &d) == ERROR_SUCCESS && d);
    {
        FWPM_PROVIDER0 pv = { 0 };
        pv.providerKey = kPD; pv.displayData.name = (wchar_t *)L"DynProv346";
        CHECK(p_FwpmProviderAdd0(d, &pv, NULL) == ERROR_SUCCESS);
        FWPM_SUBLAYER0 sl = { 0 };
        sl.subLayerKey = kSD; sl.displayData.name = (wchar_t *)L"DynSub346"; sl.providerKey = (GUID *)&kPD;
        CHECK(p_FwpmSubLayerAdd0(d, &sl, NULL) == ERROR_SUCCESS);   /* same session: fine */
        sl.subLayerKey = kSX;
        CHECK(p_FwpmSubLayerAdd0(a, &sl, NULL) == (DWORD)FWP_E_LIFETIME_MISMATCH);
        FWPM_CALLOUT0 co = { 0 };
        co.displayData.name = (wchar_t *)L"Co346"; co.applicableLayer = kLayer; co.providerKey = (GUID *)&kPD;
        UINT32 cid = 0;
        CHECK(p_FwpmCalloutAdd0(a, &co, NULL, &cid) == (DWORD)FWP_E_LIFETIME_MISMATCH);
        FWPM_FILTER0 xf = { 0 };
        xf.filterKey = kFX; xf.displayData.name = (wchar_t *)L"Cross346"; xf.layerKey = kLayer; xf.action.type = FWP_ACTION_PERMIT;
        xf.providerKey = (GUID *)&kPD;
        CHECK(p_FwpmFilterAdd0(a, &xf, NULL, &id) == (DWORD)FWP_E_LIFETIME_MISMATCH);
        xf.providerKey = NULL; xf.subLayerKey = kSD;
        CHECK(p_FwpmFilterAdd0(a, &xf, NULL, &id) == (DWORD)FWP_E_LIFETIME_MISMATCH);
        HANDLE d2 = NULL;   /* another dynamic session is another lifetime too */
        CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &dyn, &d2) == ERROR_SUCCESS && d2);
        CHECK(p_FwpmFilterAdd0(d2, &xf, NULL, &id) == (DWORD)FWP_E_LIFETIME_MISMATCH);
        p_FwpmEngineClose0(d2);
        CHECK(p_FwpmFilterAdd0(d, &xf, NULL, &id) == ERROR_SUCCESS);
        CHECK(p_FwpmEngineClose0(d) == ERROR_SUCCESS); d = NULL;
        FWPM_PROVIDER0 *po = NULL;
        CHECK(p_FwpmProviderGetByKey0(a, &kPD, &po) == (DWORD)FWP_E_PROVIDER_NOT_FOUND);
        CHECK(p_FwpmFilterGetByKey0(a, &kFX, &fo) == (DWORD)FWP_E_FILTER_NOT_FOUND);
    }

    /* H4: string ranges keep both ends; the ends must have one non-empty type */
    {
        FWP_RANGE0 rg;
        memset(&rg, 0, sizeof rg);
        rg.valueLow.type = FWP_UNICODE_STRING_TYPE; rg.valueLow.unicodeString = (wchar_t *)L"alpha346";
        rg.valueHigh.type = FWP_UNICODE_STRING_TYPE; rg.valueHigh.unicodeString = (wchar_t *)L"omega346";
        FWPM_FILTER_CONDITION0 cd = { 0 };
        cd.fieldKey = kField; cd.matchType = FWP_MATCH_RANGE;
        cd.conditionValue.type = FWP_RANGE_TYPE; cd.conditionValue.rangeValue = &rg;
        f.filterKey = kFX; f.displayData.name = (wchar_t *)L"Range346";
        f.numFilterConditions = 1; f.filterCondition = &cd;
        CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
        CHECK(p_FwpmFilterGetByKey0(a, &kFX, &fo) == ERROR_SUCCESS && fo);
        if (fo) {
            const FWP_RANGE0 *r = fo->numFilterConditions == 1 ? fo->filterCondition[0].conditionValue.rangeValue : NULL;
            CHECK(r && r->valueLow.type == FWP_UNICODE_STRING_TYPE && r->valueLow.unicodeString && !wcscmp(r->valueLow.unicodeString, L"alpha346"));
            CHECK(r && r->valueHigh.type == FWP_UNICODE_STRING_TYPE && r->valueHigh.unicodeString && !wcscmp(r->valueHigh.unicodeString, L"omega346"));
            p_FwpmFreeMemory0((void **)&fo);
        }
        CHECK(p_FwpmFilterDeleteByKey0(a, &kFX) == ERROR_SUCCESS);
        rg.valueLow.type = FWP_UINT16; rg.valueLow.uint16 = 1;
        rg.valueHigh.type = FWP_UINT32; rg.valueHigh.uint32 = 2;
        CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == (DWORD)FWP_E_INVALID_PARAMETER);
        rg.valueLow.type = FWP_EMPTY; rg.valueHigh.type = FWP_EMPTY;
        CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == (DWORD)FWP_E_INVALID_PARAMETER);
        rg.valueLow.type = FWP_UINT16; rg.valueLow.uint16 = 10;
        rg.valueHigh.type = FWP_UINT16; rg.valueHigh.uint16 = 20;
        CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
        CHECK(p_FwpmFilterDeleteByKey0(a, &kFX) == ERROR_SUCCESS);

        /* L6: an IPv6 prefix is at most 128 bits */
        FWP_V6_ADDR_AND_MASK v6;
        memset(&v6, 0, sizeof v6);
        v6.prefixLength = 129;
        cd.matchType = FWP_MATCH_EQUAL;
        cd.conditionValue.type = FWP_V6_ADDR_MASK; cd.conditionValue.v6AddrMask = &v6;
        CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == (DWORD)FWP_E_INVALID_PARAMETER);
        v6.prefixLength = 128;
        CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
        CHECK(p_FwpmFilterDeleteByKey0(a, &kFX) == ERROR_SUCCESS);

        /* H1/H20-S5-35: filters with >16 MiB combined providerData + condition values succeed (no artificial cap) */
        FWP_BYTE_BLOB big = { 9u * 1024 * 1024, NULL };
        big.data = (UINT8 *)calloc(1, big.size);
        if (big.data) {
            FWPM_FILTER_CONDITION0 two[2];
            memset(two, 0, sizeof two);
            for (int i = 0; i < 2; i++) {
                two[i].fieldKey = kField; two[i].matchType = FWP_MATCH_EQUAL;
                two[i].conditionValue.type = FWP_BYTE_BLOB_TYPE; two[i].conditionValue.byteBlob = &big;
            }
            f.numFilterConditions = 2; f.filterCondition = two;
            CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
            CHECK(p_FwpmFilterDeleteByKey0(a, &kFX) == ERROR_SUCCESS);
            f.numFilterConditions = 1;
            f.providerData.size = 8u * 1024 * 1024; f.providerData.data = big.data;
            CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
            CHECK(p_FwpmFilterDeleteByKey0(a, &kFX) == ERROR_SUCCESS);
            f.providerData.size = 0; f.providerData.data = NULL;
            CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
            CHECK(p_FwpmFilterGetByKey0(a, &kFX, &fo) == ERROR_SUCCESS && fo);
            if (fo) {
                CHECK(fo->numFilterConditions == 1 && fo->filterCondition[0].conditionValue.byteBlob &&
                      fo->filterCondition[0].conditionValue.byteBlob->size == big.size);
                p_FwpmFreeMemory0((void **)&fo);
            }
            CHECK(p_FwpmFilterDeleteByKey0(a, &kFX) == ERROR_SUCCESS);
            free(big.data);
        }
        f.numFilterConditions = 0; f.filterCondition = NULL;
    }

    /* L6: the built-in sublayer is FWP_E_BUILTIN_OBJECT even while filters use it */
    f.filterKey = kFX; f.displayData.name = (wchar_t *)L"Univ346";
    memset(&f.subLayerKey, 0, sizeof f.subLayerKey);
    CHECK(p_FwpmFilterAdd0(a, &f, NULL, &id) == ERROR_SUCCESS);
    CHECK(p_FwpmSubLayerDeleteByKey0(a, &kUniv) == (DWORD)FWP_E_BUILTIN_OBJECT);
    CHECK(p_FwpmFilterDeleteByKey0(a, &kFX) == ERROR_SUCCESS);

    /* L4: an enum template's conditions must be there when it has some */
    {
        FWPM_FILTER_ENUM_TEMPLATE0 t = { 0 };
        t.numFilterConditions = 1;
        HANDLE en = (HANDLE)(ULONG_PTR)0x1;
        CHECK(p_FwpmFilterCreateEnumHandle0(a, &t, &en) == (DWORD)FWP_E_NULL_POINTER && en == NULL);
    }

    /* L5: a directory is no application; \\?\UNC\server\share is \\server\share (\device\mup\...) */
    {
        FWP_BYTE_BLOB *app = NULL;
        WCHAR dir[MAX_PATH];
        GetWindowsDirectoryW(dir, MAX_PATH);
        CHECK(p_FwpmGetAppIdFromFileName0(dir, &app) == ERROR_ACCESS_DENIED && app == NULL);
        FWP_BYTE_BLOB *u1 = NULL, *u2 = NULL;
        DWORD e1 = p_FwpmGetAppIdFromFileName0(L"\\\\localhost\\C$\\windows\\notepad.exe", &u1);
        DWORD e2 = p_FwpmGetAppIdFromFileName0(L"\\\\?\\UNC\\localhost\\C$\\windows\\notepad.exe", &u2);
        CHECK(e1 == e2);
        if (!e1 && !e2 && u1 && u2) {
            CHECK(u1->size == u2->size && !memcmp(u1->data, u2->data, u1->size));
            CHECK(!wcsncmp((const WCHAR *)u2->data, L"\\device\\mup\\localhost\\c$\\", 25));
        }
        p_FwpmFreeMemory0((void **)&u1);
        p_FwpmFreeMemory0((void **)&u2);
    }

    CHECK(p_FwpmEngineClose0(a) == ERROR_SUCCESS);
    CHECK(p_FwpmEngineClose0(b) == ERROR_SUCCESS);
    FreeLibrary(mod);
}

/* CLR-17: a deliberate difference from Windows, which answers 0 and blocks. Titania does not block, so it refuses the filter
 * once all of Windows' own checks have passed, and keeps nothing of it. */
static void test_fwpuclnt_block_1440(void)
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
    LOAD_FWP(FwpmFilterAdd0);
    LOAD_FWP(FwpmFilterGetByKey0);
    LOAD_FWP(FwpmFilterDeleteByKey0);
    LOAD_FWP(FwpmFilterCreateEnumHandle0);
    LOAD_FWP(FwpmFilterEnum0);
    LOAD_FWP(FwpmFilterDestroyEnumHandle0);
    LOAD_FWP(FwpmCalloutAdd0);
    LOAD_FWP(FwpmCalloutDeleteByKey0);
#undef LOAD_FWP
    static const GUID kLayer = { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };
    static const GUID kBlock = { 0x14400001, 0, 0, { 0x14, 0x40, 0, 0, 0, 0, 0, 1 } }, kPermit = { 0x14400002, 0, 0, { 0x14, 0x40, 0, 0, 0, 0, 0, 2 } };
    static const GUID kNone = { 0x14400003, 0, 0, { 0x14, 0x40, 0, 0, 0, 0, 0, 3 } };
    HANDLE e = NULL, en = NULL;
    FWPM_FILTER0 f = { 0 }, *out = NULL, **list = NULL;
    UINT64 id = 0x1234;
    UINT32 before = 0, n = 0;
#define FILTERS(count) do { count = 0; CHECK(p_FwpmFilterCreateEnumHandle0(e, NULL, &en) == ERROR_SUCCESS && \
        p_FwpmFilterEnum0(e, en, 1000, &list, &count) == ERROR_SUCCESS); p_FwpmFreeMemory0((void **)&list); \
        CHECK(p_FwpmFilterDestroyEnumHandle0(e, en) == ERROR_SUCCESS); } while (0)
#define REFUSED() do { id = 0x1234; CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == ERROR_NOT_SUPPORTED && id == 0x1234); \
        CHECK(p_FwpmFilterGetByKey0(e, &kBlock, &out) == (DWORD)FWP_E_FILTER_NOT_FOUND && !out); } while (0)
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e) == ERROR_SUCCESS && e);
    FILTERS(before);
    f.filterKey = kBlock;
    f.displayData.name = (wchar_t *)L"Block1440";
    f.layerKey = kLayer;
    f.action.type = FWP_ACTION_BLOCK;
    REFUSED();
    f.flags = 1 /* FWPM_FILTER_FLAG_PERSISTENT */;
    REFUSED();
    f.flags = 2 /* FWPM_FILTER_FLAG_BOOTTIME */;
    REFUSED();
    f.flags = 0;
    CHECK(p_FwpmFilterAdd0(e, &f, NULL, NULL) == ERROR_NOT_SUPPORTED);

    /* Windows' own answers come first */
    CHECK(p_FwpmFilterAdd0(NULL, &f, NULL, &id) != ERROR_NOT_SUPPORTED);
    f.displayData.name = NULL;
    CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == (DWORD)FWP_E_NULL_DISPLAY_NAME);
    f.displayData.name = (wchar_t *)L"Block1440";
    f.weight.type = FWP_UINT8; f.weight.uint8 = 16;
    CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == (DWORD)FWP_E_INVALID_WEIGHT);
    f.weight.uint8 = 15;
    REFUSED();
    f.subLayerKey = kNone;
    CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == (DWORD)FWP_E_SUBLAYER_NOT_FOUND);
    memset(&f.subLayerKey, 0, sizeof f.subLayerKey);
    CHECK(p_FwpmTransactionBegin0(e, 1 /* FWPM_TXN_READ_ONLY */) == ERROR_SUCCESS);
    CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == (DWORD)FWP_E_INCOMPATIBLE_TXN);
    CHECK(p_FwpmTransactionAbort0(e) == ERROR_SUCCESS);

    /* the kill switch of a VPN program: permit what the tunnel needs, block the rest; the refusal lets it undo everything */
    for (int commit = 0; commit < 2; commit++) {
        CHECK(p_FwpmTransactionBegin0(e, 0) == ERROR_SUCCESS);
        f.filterKey = kPermit;
        f.action.type = FWP_ACTION_PERMIT;
        CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == ERROR_SUCCESS && id != 0x1234);
        f.action.type = FWP_ACTION_BLOCK;
        CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == (DWORD)FWP_E_ALREADY_EXISTS);
        f.filterKey = kBlock;
        REFUSED();
        CHECK((commit ? p_FwpmTransactionCommit0(e) : p_FwpmTransactionAbort0(e)) == ERROR_SUCCESS);
        CHECK(p_FwpmFilterGetByKey0(e, &kPermit, &out) == (commit ? ERROR_SUCCESS : (DWORD)FWP_E_FILTER_NOT_FOUND));
        p_FwpmFreeMemory0((void **)&out);
        CHECK(p_FwpmFilterGetByKey0(e, &kBlock, &out) == (DWORD)FWP_E_FILTER_NOT_FOUND);
        FILTERS(n);
        CHECK(n == before + commit);
    }
    CHECK(p_FwpmFilterDeleteByKey0(e, &kPermit) == ERROR_SUCCESS);

    /* a callout that no driver registered blocks on Windows, unless it only inspects; one that was never added is no callout
     * (recorded: q1440.action.*), and that is said first */
    FWPM_CALLOUT0 co = { .calloutKey = kNone, .displayData.name = (wchar_t *)L"Callout1440", .applicableLayer = kLayer };
    static const UINT32 callout_actions[] = { 0x5003 /* CALLOUT_TERMINATING */, 0x4005 /* CALLOUT_UNKNOWN */, 0x6004 /* CALLOUT_INSPECTION */ };
    f.action.calloutKey = kNone;
    for (int added = 0; added < 2; added++) {
        if (added) CHECK(p_FwpmCalloutAdd0(e, &co, NULL, NULL) == ERROR_SUCCESS);
        for (int i = 0; i < 3; i++) {
            f.action.type = callout_actions[i];
            id = 0x1234;
            if (added && i < 2) REFUSED();
            else if (added) CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == ERROR_SUCCESS && id != 0x1234);
            else CHECK(p_FwpmFilterAdd0(e, &f, NULL, &id) == (DWORD)FWP_E_CALLOUT_NOT_FOUND && id == 0x1234);
            FILTERS(n);
            CHECK(n == before + (added && i == 2));
        }
    }
    CHECK(p_FwpmFilterDeleteByKey0(e, &kBlock) == ERROR_SUCCESS);
    CHECK(p_FwpmCalloutDeleteByKey0(e, &kNone) == ERROR_SUCCESS);
    CHECK(p_FwpmEngineClose0(e) == ERROR_SUCCESS);
#undef FILTERS
#undef REFUSED
    FreeLibrary(mod);
}

/* CLR-17: the same for IPsec. Titania does not encrypt, so nothing that asks for a tunnel, an association or its keys may
 * answer 0 as it does on Windows (docs/UNSUPPORTED.md); lists stay empty. */
static void test_fwpuclnt_ipsec_1440(void)
{
    HMODULE mod = LoadLibraryA("fwpuclnt.dll");
    CHECK(mod != NULL);
    if (!mod) return;
#define LOAD_FWP(fn) __typeof__(fn) *p_##fn = (__typeof__(fn) *)GetProcAddress(mod, #fn); CHECK(p_##fn != NULL)
#define LOAD(fn, ...) DWORD (WINAPI *p_##fn)(__VA_ARGS__) = (void *)GetProcAddress(mod, #fn); CHECK(p_##fn != NULL)
    LOAD_FWP(FwpmEngineOpen0);
    LOAD_FWP(FwpmEngineClose0);
    LOAD_FWP(FwpmFreeMemory0);
    LOAD_FWP(FwpmTransactionBegin0);
    LOAD_FWP(FwpmTransactionCommit0);
    LOAD_FWP(FwpmTransactionAbort0);
    LOAD_FWP(FwpmProviderContextGetByKey0);
    LOAD_FWP(FwpmFilterCreateEnumHandle0);
    LOAD_FWP(FwpmFilterEnum0);
    LOAD_FWP(FwpmFilterDestroyEnumHandle0);
    LOAD_FWP(IPsecSaContextCreate0);
    LOAD_FWP(IPsecSaContextCreate1);
    LOAD_FWP(IPsecSaContextAddInbound0);
    LOAD_FWP(IPsecSaContextAddInbound1);
    LOAD_FWP(IPsecSaContextAddOutbound0);
    LOAD_FWP(IPsecSaContextAddOutbound1);
    LOAD_FWP(IPsecSaContextSetSpi0);
    LOAD_FWP(IPsecSaContextCreateEnumHandle0);
    LOAD_FWP(IPsecSaContextEnum1);
    LOAD_FWP(IPsecSaContextDestroyEnumHandle0);
    LOAD_FWP(IPsecGetStatistics0);
    LOAD_FWP(IPsecGetStatistics1);
    LOAD(FwpmIPsecTunnelAdd0, HANDLE, UINT32, const void *, const void *, UINT32, const void *, void *);
    LOAD(FwpmIPsecTunnelAdd1, HANDLE, UINT32, const void *, const void *, UINT32, const void *, const GUID *, void *);
    LOAD(FwpmIPsecTunnelAdd2, HANDLE, UINT32, const void *, const void *, UINT32, const void *, const GUID *, void *);
    LOAD(FwpmIPsecTunnelAdd3, HANDLE, UINT32, const void *, const void *, UINT32, const void *, const GUID *, void *);
    LOAD(FwpmIPsecTunnelAddConditions0, HANDLE, UINT64, UINT32, const void *);
    LOAD(FwpmIPsecS2STunnelAddConditions0, HANDLE, UINT64, UINT32, const void *, UINT32, const void *);
    LOAD(FwpmIPsecS2STunnelAddInterfaceToCompartment0, HANDLE, UINT32, UINT64 *);
    LOAD(IPsecSaContextUpdate0, HANDLE, UINT64, const void *);
    LOAD(IPsecKeyManagerAddAndRegister0, HANDLE, const void *, const void *, HANDLE *);
    LOAD(IPsecKeyManagersGet0, HANDLE, void ***, UINT32 *);
    LOAD(IPsecKeyModuleAdd0, HANDLE, const void *, void *);
    LOAD(IPsecKeyModuleUpdateAcquire0, HANDLE, UINT64, const void *, UINT32);
    LOAD(IPsecKeyModuleCompleteAcquire0, HANDLE, UINT64, const void *);
    LOAD(IkeextSaUpdateAdditionalAddressesByTunnelId0, HANDLE, UINT64, UINT32, const void *, void *);
    LOAD(IkeextSaUpdatePreferredAddressesByTunnelId0, HANDLE, UINT64, UINT32, const void *, void *);
#undef LOAD
#undef LOAD_FWP
    static const GUID kTunnel = { 0x14400004, 0, 0, { 0x14, 0x40, 0, 0, 0, 0, 0, 4 } }, kMain = { 0x14400005, 0, 0, { 0x14, 0x40, 0, 0, 0, 0, 0, 5 } };
    static const GUID kRemotePort = { 0xc35a604d, 0xd22b, 0x4e1a, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b } };
    HANDLE e = NULL, en = NULL, key = (HANDLE)0x55;
    FWPM_FILTER0 **filters = NULL;
    FWPM_PROVIDER_CONTEXT0 *stored = NULL;
    UINT32 before = 0, after = 0, n = 77;
    UINT64 id = 0x1234, fid = 0x5678;
#define FILTERS(count) do { CHECK(p_FwpmFilterCreateEnumHandle0(e, NULL, &en) == ERROR_SUCCESS && \
        p_FwpmFilterEnum0(e, en, 1000, &filters, &count) == ERROR_SUCCESS); p_FwpmFreeMemory0((void **)&filters); \
        CHECK(p_FwpmFilterDestroyEnumHandle0(e, en) == ERROR_SUCCESS); } while (0)
#define NOTHING() do { CHECK(p_FwpmProviderContextGetByKey0(e, &kTunnel, &stored) == (DWORD)FWP_E_PROVIDER_CONTEXT_NOT_FOUND && !stored); \
        CHECK(p_FwpmProviderContextGetByKey0(e, &kMain, &stored) == (DWORD)FWP_E_PROVIDER_CONTEXT_NOT_FOUND && !stored); \
        FILTERS(after); CHECK(after == before); } while (0)
    CHECK(p_FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e) == ERROR_SUCCESS && e);
    FILTERS(before);

    /* tunnels */
    IPSEC_TUNNEL_POLICY0 p0 = { .tunnelEndpoints = { .ipVersion = FWP_IP_VERSION_V4, .localV4Address = 0x0A000001, .remoteV4Address = 0x0A000002 }, .saIdleTimeout = { 300, 60 } };
    IPSEC_TUNNEL_POLICY1 p1 = { .tunnelEndpoints = { .ipVersion = FWP_IP_VERSION_V4, .localV4Address = 0x0A000001, .remoteV4Address = 0x0A000002 }, .saIdleTimeout = { 300, 60 } };
    IKEEXT_POLICY0 mp = { .softExpirationTime = 3600 };
    FWPM_PROVIDER_CONTEXT0 t0 = { .providerContextKey = kTunnel, .displayData.name = (wchar_t *)L"Tunnel1440", .type = FWPM_IPSEC_IKE_QM_TUNNEL_CONTEXT };
    FWPM_PROVIDER_CONTEXT0 mm = { .providerContextKey = kMain, .displayData.name = (wchar_t *)L"Main1440", .type = FWPM_IPSEC_IKE_MM_CONTEXT };
    FWPM_PROVIDER_CONTEXT1 t1 = { .providerContextKey = kTunnel, .displayData.name = (wchar_t *)L"Tunnel1440", .type = FWPM_IPSEC_IKEV2_QM_TUNNEL_CONTEXT };
    FWPM_FILTER_CONDITION0 port = { .fieldKey = kRemotePort, .matchType = FWP_MATCH_EQUAL, .conditionValue = { .type = FWP_UINT16, .uint16 = 443 } };
    t0.ikeQmTunnelPolicy = &p0;
    mm.ikeMmPolicy = &mp;
    t1.ikeV2QmTunnelPolicy = &p1;
    CHECK(p_FwpmIPsecTunnelAdd0(e, 0, NULL, &t0, 0, NULL, NULL) == ERROR_NOT_SUPPORTED);
    NOTHING();
    CHECK(p_FwpmIPsecTunnelAdd0(e, 1 /* FWPM_TUNNEL_FLAG_POINT_TO_POINT */, &mm, &t0, 1, &port, NULL) == ERROR_NOT_SUPPORTED);
    NOTHING();
    CHECK(p_FwpmIPsecTunnelAdd1(e, 0, NULL, &t1, 1, &port, NULL, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(p_FwpmIPsecTunnelAdd2(e, 0, NULL, &t1, 1, &port, NULL, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(p_FwpmIPsecTunnelAdd3(e, 0, NULL, &t1, 1, &port, NULL, NULL) == ERROR_NOT_SUPPORTED);
    NOTHING();
    CHECK(p_FwpmTransactionBegin0(e, 0) == ERROR_SUCCESS);
    CHECK(p_FwpmIPsecTunnelAdd0(e, 0, &mm, &t0, 0, NULL, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(p_FwpmTransactionCommit0(e) == ERROR_SUCCESS);
    NOTHING();
    CHECK(p_FwpmIPsecTunnelAddConditions0(e, 1, 1, &port) == ERROR_NOT_SUPPORTED);
    CHECK(p_FwpmIPsecS2STunnelAddConditions0(e, 1, 1, &port, 0, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(p_FwpmIPsecS2STunnelAddInterfaceToCompartment0(e, 1, &id) == ERROR_NOT_SUPPORTED && id == 0x1234);

    /* Windows' own answers come first */
    CHECK(p_FwpmIPsecTunnelAdd0(e, 0, NULL, NULL, 0, NULL, NULL) == (DWORD)FWP_E_NULL_POINTER);
    CHECK(p_FwpmIPsecTunnelAdd1(e, 0, NULL, NULL, 0, NULL, NULL, NULL) == (DWORD)FWP_E_NULL_POINTER);
    CHECK(p_FwpmIPsecTunnelAdd1(e, 0, NULL, &t1, 1, NULL, NULL, NULL) == (DWORD)FWP_E_NULL_POINTER);
    CHECK(p_FwpmIPsecTunnelAdd0(e, 0, NULL, &mm, 0, NULL, NULL) == (DWORD)FWP_E_PROVIDER_CONTEXT_MISMATCH);
    CHECK(p_FwpmTransactionBegin0(e, 1 /* FWPM_TXN_READ_ONLY */) == ERROR_SUCCESS);
    CHECK(p_FwpmIPsecTunnelAdd0(e, 0, NULL, &t0, 0, NULL, NULL) == (DWORD)FWP_E_INCOMPATIBLE_TXN);
    CHECK(p_FwpmIPsecTunnelAdd1(e, 0, NULL, &t1, 0, NULL, NULL, NULL) == (DWORD)FWP_E_INCOMPATIBLE_TXN);
    CHECK(p_FwpmTransactionAbort0(e) == ERROR_SUCCESS);

    /* associations: none is made, so every id is unknown */
    IPSEC_TRAFFIC0 tr0 = { .ipVersion = FWP_IP_VERSION_V4, .localV4Address = 0x0A000001, .remoteV4Address = 0x0A000002 };
    IPSEC_TRAFFIC1 tr1 = { .ipVersion = FWP_IP_VERSION_V4, .localV4Address = 0x0A000001, .remoteV4Address = 0x0A000002 };
    IPSEC_VIRTUAL_IF_TUNNEL_INFO0 vif = { 11, 12 };
    IPSEC_SA_BUNDLE0 b0 = { .ipVersion = FWP_IP_VERSION_V4 };
    IPSEC_SA_BUNDLE1 b1 = { .ipVersion = FWP_IP_VERSION_V4 };
    IPSEC_GETSPI1 spi = { .ipVersion = FWP_IP_VERSION_V4 };
    IPSEC_SA_CONTEXT1 values = { .saContextId = 1 };
    CHECK(p_IPsecSaContextCreate0(e, &tr0, &fid, &id) == ERROR_NOT_SUPPORTED && id == 0x1234 && fid == 0x5678);
    CHECK(p_IPsecSaContextCreate1(e, &tr1, NULL, &fid, &id) == ERROR_NOT_SUPPORTED && id == 0x1234 && fid == 0x5678);
    CHECK(p_IPsecSaContextCreate1(e, &tr1, &vif, NULL, &id) == ERROR_NOT_SUPPORTED && id == 0x1234 && vif.virtualIfTunnelId == 11 && vif.trafficSelectorId == 12);
    for (id = 0; id < 3; id++) {
        CHECK(p_IPsecSaContextAddInbound0(e, id, &b0) == (DWORD)FWP_E_NOT_FOUND);
        CHECK(p_IPsecSaContextAddInbound1(e, id, &b1) == (DWORD)FWP_E_NOT_FOUND);
        CHECK(p_IPsecSaContextAddOutbound0(e, id, &b0) == (DWORD)FWP_E_NOT_FOUND);
        CHECK(p_IPsecSaContextAddOutbound1(e, id, &b1) == (DWORD)FWP_E_NOT_FOUND);
        CHECK(p_IPsecSaContextSetSpi0(e, id, &spi, 0x1000) == (DWORD)FWP_E_NOT_FOUND);
    }
    CHECK(p_IPsecSaContextUpdate0(e, 1 /* IPSEC_SA_DETAILS_UPDATE_TRAFFIC */, &values) == (DWORD)FWP_E_NOT_FOUND);
    IPSEC_SA_CONTEXT1 **contexts = (IPSEC_SA_CONTEXT1 **)&n;
    CHECK(p_IPsecSaContextCreateEnumHandle0(e, NULL, &en) == ERROR_SUCCESS);
    CHECK(p_IPsecSaContextEnum1(e, en, 10, &contexts, &n) == ERROR_SUCCESS && !contexts && !n);
    CHECK(p_IPsecSaContextDestroyEnumHandle0(e, en) == ERROR_SUCCESS);
    IPSEC_STATISTICS0 s0, zero0 = { 0 };
    IPSEC_STATISTICS1 s1, zero1;
    memset(&s0, 0x55, sizeof s0);
    memset(&s1, 0x55, sizeof s1);
    memset(&zero1, 0, sizeof zero1);
    CHECK(p_IPsecGetStatistics0(e, &s0) == ERROR_SUCCESS && !memcmp(&s0, &zero0, sizeof s0));
    CHECK(p_IPsecGetStatistics1(e, &s1) == ERROR_SUCCESS && !memcmp(&s1, &zero1, sizeof s1));

    /* keys and who hands them out */
    struct { GUID key; FWPM_DISPLAY_DATA0 name; UINT32 flags, timeout; } manager = { kMain, { (wchar_t *)L"Keys1440", NULL }, 1, 0 };
    void *callbacks[8] = { 0 }, **managers = (void **)&n;
    CHECK(p_IPsecKeyManagerAddAndRegister0(e, &manager, callbacks, &key) == ERROR_NOT_SUPPORTED && key == (HANDLE)0x55);
    n = 77;
    CHECK(p_IPsecKeyManagersGet0(e, &managers, &n) == ERROR_SUCCESS && !managers && !n);
    CHECK(p_IPsecKeyModuleAdd0(e, &manager, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(p_IPsecKeyModuleUpdateAcquire0(e, 1, NULL, 0) == ERROR_NOT_SUPPORTED);
    CHECK(p_IPsecKeyModuleCompleteAcquire0(e, 1, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(p_IkeextSaUpdateAdditionalAddressesByTunnelId0(e, 1, 0, NULL, NULL) == ERROR_NOT_SUPPORTED);
    CHECK(p_IkeextSaUpdatePreferredAddressesByTunnelId0(e, 1, 0, NULL, NULL) == ERROR_NOT_SUPPORTED);
    NOTHING();
    CHECK(p_FwpmEngineClose0(e) == ERROR_SUCCESS);
#undef NOTHING
#undef FILTERS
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
        CHECK(QOSSetFlow(h, id, QOSSetOutgoingRate, sizeof rate, &rate, 0, NULL));
        ULONG sz = 0;
        FAILS_WITH(QOSEnumerateFlows(h, &sz, NULL), ERROR_INSUFFICIENT_BUFFER);
        CHECK(sz == sizeof(QOS_FLOWID));
        QOS_FLOWID ids[4] = { 0 };
        sz = sizeof ids;
        CHECK(QOSEnumerateFlows(h, &sz, ids) && sz == sizeof(QOS_FLOWID) && ids[0] == id);
        ULONG qs = sizeof v;
        FAILS_WITH(QOSQueryFlow(h, id, QOSQueryOutgoingRate, &qs, &v, 0, NULL), ERROR_INSUFFICIENT_BUFFER);
        CHECK(qs == sizeof(QOS_FLOWRATE_OUTGOING));
        QOS_FLOWRATE_OUTGOING qrate = { 0 };
        CHECK(QOSQueryFlow(h, id, QOSQueryOutgoingRate, &qs, &qrate, 0, NULL));
        FAILS_WITH(QOSNotifyFlow(h, id, QOSNotifyAvailable, &qs, &v, 0, NULL), ERROR_INVALID_PARAMETER);
        struct sockaddr_in to_lo = { AF_INET, htons(9), { { { 127, 0, 0, 1 } } } };
        FAILS_WITH(QOSStartTrackingClient(h, (SOCKADDR *)&to_lo, 0), ERROR_NOT_SUPPORTED);
        FAILS_WITH(QOSStopTrackingClient(h, (SOCKADDR *)&to_lo, 0), ERROR_NOT_SUPPORTED);
        struct sockaddr_in to2 = { AF_INET, htons(9), { { { 192, 0, 2, 1 } } } };
        CHECK(QOSStartTrackingClient(h, (SOCKADDR *)&to2, 0));
        CHECK(QOSStopTrackingClient(h, (SOCKADDR *)&to2, 0));
        FAILS_WITH(QOSStopTrackingClient(h, (SOCKADDR *)&to2, 0), ERROR_NOT_FOUND);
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
    test_hnetcfg_review346();
    test_fwpuclnt_review346();
    test_fwpuclnt_block_1440();
    test_fwpuclnt_ipsec_1440();

    if (!fails) printf("QWAVE OK\n");
    return fails;
}
