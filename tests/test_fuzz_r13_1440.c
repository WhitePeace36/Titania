/*
 * test_fuzz_r13_1440.c: Regression & contract test for Pass-2 Wave R13 Win11 26100 parity:
 *   #68 wmiutils.dll: IWbemPath identifier/syntax validation, GetKeyList/SetKey(2) without class,
 *                     IWbemStatusCodeText lcid/flags validation + full path & keylist round-trips.
 *   #69 wbemdisp.dll: ISWbemObjectPath put_Path/put_RelPath/put_DisplayName parsing, getters,
 *                     keys/flags/SetAsClass/SetAsSingleton, and WBEM_E_FAILED on invalid paths.
 *   #70 gamingtcui.dll: CheckGamingPrivilegeSilently(ForUser) non-empty scope/policy -> E_INVALIDARG
 *                       leaving hasPrivilege untouched, NULL output -> E_POINTER, valid -> S_OK/FALSE.
 *   #71 windows.gaming.ui.gamebar.dll: IGameBarStatics add_VisibilityChanged & add_IsInputRedirectedChanged
 *                       QI for IEventHandler<IInspectable*> -> E_NOINTERFACE on IUnknown-only handler,
 *                       full register/remove lifecycle on valid handler.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wbemcli.h>
#include <wmiutils.h>
#include <wbemdisp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID kCLSID_WbemDefPath   = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa } };
static const GUID kIID_IWbemPath       = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc } };
static const GUID kCLSID_WbemStatus    = { 0xeb87e1bd, 0x3233, 0x11d2, { 0xae, 0xc9, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const GUID kIID_IWbemStatus     = { 0xeb87e1bc, 0x3233, 0x11d2, { 0xae, 0xc9, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const GUID kCLSID_SWbemLocator  = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kIID_ISWbemLocator   = { 0x76a6415b, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kCLSID_SWbemObjPath  = { 0x5791bc26, 0xce9c, 0x11d1, { 0x97, 0xbf, 0x00, 0x00, 0xf8, 0x1e, 0x84, 0x9c } };
static const GUID kIID_ISWbemObjPath   = { 0x5791bc27, 0xce9c, 0x11d1, { 0x97, 0xbf, 0x00, 0x00, 0xf8, 0x1e, 0x84, 0x9c } };
static const GUID kIID_IGameBarStatics = { 0x1DB9A292, 0xCC78, 0x4173, { 0xBE, 0x45, 0xB6, 0x1E, 0x67, 0x28, 0x3E, 0xA7 } };
static const GUID kIID_IEventHandler_IInspectable = { 0xC50898F6, 0xC536, 0x5F47, { 0x85, 0x83, 0x8B, 0x2C, 0x24, 0x38, 0xA1, 0x3B } };

/* ---- #68: wmiutils (IWbemPath + IWbemPathKeyList + IWbemStatusCodeText) ---- */
static void test_wmiutils(void)
{
    IWbemPath *wp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_WbemDefPath, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemPath, (void **)&wp);
    CHECK(hr == S_OK && wp != NULL, "CoCreate CLSID_WbemDefPath hr=0x%08lx", (unsigned long)hr);
    if (wp) {
        /* GetKeyList fails with WBEM_E_INVALID_PARAMETER when no class is set */
        IWbemPathKeyList *kl = (IWbemPathKeyList *)(uintptr_t)1;
        hr = IWbemPath_GetKeyList(wp, &kl);
        CHECK(hr == WBEM_E_INVALID_PARAMETER && kl == NULL,
              "fresh IWbemPath::GetKeyList hr=0x%08lx kl=%p", (unsigned long)hr, (void *)kl);

        /* Namespace-only path still has no class -> GetKeyList fails */
        hr = IWbemPath_SetText(wp, WBEMPATH_CREATE_ACCEPT_ALL, L"\\\\.\\root\\c");
        CHECK(hr == S_OK, "SetText namespace-only hr=0x%08lx", (unsigned long)hr);
        ULONG nsc = 0;
        CHECK(IWbemPath_GetNamespaceCount(wp, &nsc) == S_OK && nsc == 2, "ns count=%lu", (unsigned long)nsc);
        kl = (IWbemPathKeyList *)(uintptr_t)1;
        hr = IWbemPath_GetKeyList(wp, &kl);
        CHECK(hr == WBEM_E_INVALID_PARAMETER && kl == NULL,
              "ns-only IWbemPath::GetKeyList hr=0x%08lx", (unsigned long)hr);

        /* Setting class enables GetKeyList + SetKey2 round-trip */
        CHECK(IWbemPath_SetClassName(wp, L"Cls_1") == S_OK, "SetClassName");
        CHECK(IWbemPath_GetKeyList(wp, &kl) == S_OK && kl != NULL, "GetKeyList after SetClassName");
        if (kl) {
            VARIANT kv; VariantInit(&kv); V_VT(&kv) = VT_I4; V_I4(&kv) = 42;
            CHECK(IWbemPathKeyList_SetKey2(kl, L"K", 0, CIM_SINT32, &kv) == S_OK, "SetKey2 after SetClassName");
            WCHAR rel[128]; ULONG rlen = 128;
            CHECK(IWbemPath_GetText(wp, WBEMPATH_GET_RELATIVE_ONLY, &rlen, rel) == S_OK &&
                  wcscmp(rel, L"Cls_1.K=42") == 0, "GetText rel='%ls'", rel);

            /* Deleting class part causes subsequent SetKey/SetKey2 on existing keylist to fail */
            CHECK(IWbemPath_DeleteClassPart(wp, 0) == S_OK, "DeleteClassPart");
            DWORD dv = 9;
            CHECK(IWbemPathKeyList_SetKey(kl, L"K", 0, CIM_UINT32, &dv) == WBEM_E_INVALID_PARAMETER,
                  "SetKey after DeleteClassPart");
            CHECK(IWbemPathKeyList_SetKey2(kl, L"K", 0, CIM_SINT32, &kv) == WBEM_E_INVALID_PARAMETER,
                  "SetKey2 after DeleteClassPart");
            IWbemPathKeyList_Release(kl);
        }

        /* Invalid identifiers & syntax must be rejected with WBEM_E_INVALID_PARAMETER */
        static const WCHAR *const kBadPaths[] = {
            L"\\\\.\\root\\cimv2:W32_Process.\x01" L"andle=\"4\",Priority=8",
            L"\\L.\\root\\cimv2:W",
            L"\\\\.\\root\\cimv2:Wi\x00FF" L"3\x00FF\x7F" L"Process.Handle=\"4\"",
            L"\\\\.\\root\\cimv2:Win32\x01" L"_Process.Handle=\"4\"",
            L"\\\\.\\root\\cimv2:Win32_Process.Priori\x7F" L"y=8",
            L"\\\\.\\root\\\\cimv2:Win32_Process",
            L"\\\\.\\root\\cimv2:",
            L"\\\\",
            L"\\\\\\root\\cimv2",
        };
        for (size_t i = 0; i < sizeof(kBadPaths) / sizeof(kBadPaths[0]); i++) {
            hr = IWbemPath_SetText(wp, WBEMPATH_CREATE_ACCEPT_ALL, kBadPaths[i]);
            CHECK(hr == WBEM_E_INVALID_PARAMETER, "bad path[%zu] hr=0x%08lx", i, (unsigned long)hr);
        }

        /* Sibling: SetScopeFromText rejects control chars in scope class name */
        CHECK(IWbemPath_SetScopeFromText(wp, 0, (LPWSTR)L"Bad\x01" L"Scope") == WBEM_E_INVALID_PARAMETER,
              "SetScopeFromText invalid ident");

        /* Valid Unicode (>= 0x80) namespace segment & full round-trip */
        hr = IWbemPath_SetText(wp, WBEMPATH_CREATE_ACCEPT_ALL,
                               L"\\\\.\\root\\c\x00E9mv2:Win32_Process.Handle=\"4\",Priority=8");
        CHECK(hr == S_OK, "valid unicode ns SetText hr=0x%08lx", (unsigned long)hr);
        nsc = 0;
        CHECK(IWbemPath_GetNamespaceCount(wp, &nsc) == S_OK && nsc == 2, "unicode ns count=%lu", (unsigned long)nsc);
        WCHAR buf[256]; ULONG blen = 256;
        CHECK(IWbemPath_GetClassName(wp, &blen, buf) == S_OK && wcscmp(buf, L"Win32_Process") == 0,
              "unicode ns GetClassName='%ls'", buf);
        blen = 256;
        CHECK(IWbemPath_GetText(wp, WBEMPATH_GET_RELATIVE_ONLY, &blen, buf) == S_OK &&
              wcscmp(buf, L"Win32_Process.Handle=\"4\",Priority=8") == 0,
              "unicode ns GetText rel='%ls'", buf);
        kl = NULL;
        CHECK(IWbemPath_GetKeyList(wp, &kl) == S_OK && kl != NULL, "unicode ns GetKeyList");
        if (kl) {
            ULONG kc = 0;
            CHECK(IWbemPathKeyList_GetCount(kl, &kc) == S_OK && kc == 2, "unicode ns key count=%lu", (unsigned long)kc);
            IWbemPathKeyList_Release(kl);
        }
        IWbemPath_Release(wp);
    }

    /* IWbemStatusCodeText lcid/flags validation + valid round-trip */
    IWbemStatusCodeText *sct = NULL;
    hr = CoCreateInstance(&kCLSID_WbemStatus, NULL, CLSCTX_INPROC_SERVER, &kIID_IWbemStatus, (void **)&sct);
    CHECK(hr == S_OK && sct != NULL, "CoCreate CLSID_WbemStatusCode hr=0x%08lx", (unsigned long)hr);
    if (sct) {
        BSTR et = NULL, ft = NULL;
        CHECK(IWbemStatusCodeText_GetErrorCodeText(sct, WBEM_E_NOT_FOUND, 0x0409, 0, &et) == WBEM_E_INVALID_PARAMETER && et == NULL,
              "GetErrorCodeText non-zero lcid");
        CHECK(IWbemStatusCodeText_GetFacilityCodeText(sct, WBEM_E_NOT_FOUND, 0x0409, 0, &ft) == WBEM_E_INVALID_PARAMETER && ft == NULL,
              "GetFacilityCodeText non-zero lcid");
        CHECK(IWbemStatusCodeText_GetErrorCodeText(sct, WBEM_E_NOT_FOUND, 0, 2, &et) == WBEM_E_INVALID_PARAMETER && et == NULL,
              "GetErrorCodeText invalid flags");
        CHECK(IWbemStatusCodeText_GetFacilityCodeText(sct, WBEM_E_NOT_FOUND, 0, 1, &ft) == WBEM_E_INVALID_PARAMETER && ft == NULL,
              "GetFacilityCodeText non-zero flags");

        /* Valid calls (lcid == 0) */
        CHECK(IWbemStatusCodeText_GetErrorCodeText(sct, WBEM_E_NOT_FOUND, 0, 0, &et) == S_OK && et && SysStringLen(et) > 0,
              "GetErrorCodeText lcid=0 flags=0");
        SysFreeString(et); et = NULL;
        CHECK(IWbemStatusCodeText_GetErrorCodeText(sct, WBEM_E_NOT_FOUND, 0, 1, &et) == S_OK && et && SysStringLen(et) > 0,
              "GetErrorCodeText lcid=0 flags=1");
        SysFreeString(et); et = NULL;
        CHECK(IWbemStatusCodeText_GetFacilityCodeText(sct, WBEM_E_NOT_FOUND, 0, 0, &ft) == S_OK && ft && wcscmp(ft, L"WMI") == 0,
              "GetFacilityCodeText lcid=0 flags=0");
        SysFreeString(ft);
        IWbemStatusCodeText_Release(sct);
    }
}

/* ---- #69: wbemdisp (ISWbemObjectPath) ---- */
static void test_wbemdisp_path(void)
{
    ISWbemObjectPath *op = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SWbemObjPath, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemObjPath, (void **)&op);
    CHECK(hr == S_OK && op != NULL, "CoCreate SWbemObjectPath hr=0x%08lx", (unsigned long)hr);
    if (!op) return;

    /* Full absolute instance path round-trip */
    BSTR p = SysAllocString(L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"4\",Priority=8");
    CHECK(ISWbemObjectPath_put_Path(op, p) == S_OK, "put_Path full");
    SysFreeString(p);

    BSTR srv = NULL, ns = NULL, pns = NULL, cls = NULL, rel = NULL, full = NULL, disp = NULL;
    VARIANT_BOOL is_cls = VARIANT_TRUE, is_sgl = VARIANT_TRUE;
    CHECK(ISWbemObjectPath_get_Server(op, &srv) == S_OK && srv && wcscmp(srv, L".") == 0, "get_Server='%ls'", srv ? srv : L"(null)");
    CHECK(ISWbemObjectPath_get_Namespace(op, &ns) == S_OK && ns && wcscmp(ns, L"root\\cimv2") == 0, "get_Namespace='%ls'", ns ? ns : L"(null)");
    CHECK(ISWbemObjectPath_get_ParentNamespace(op, &pns) == S_OK && pns && wcscmp(pns, L"root") == 0, "get_ParentNamespace='%ls'", pns ? pns : L"(null)");
    CHECK(ISWbemObjectPath_get_Class(op, &cls) == S_OK && cls && wcscmp(cls, L"Win32_Process") == 0, "get_Class='%ls'", cls ? cls : L"(null)");
    CHECK(ISWbemObjectPath_get_RelPath(op, &rel) == S_OK && rel && wcscmp(rel, L"Win32_Process.Handle=\"4\",Priority=8") == 0, "get_RelPath='%ls'", rel ? rel : L"(null)");
    CHECK(ISWbemObjectPath_get_Path(op, &full) == S_OK && full && wcscmp(full, L"\\\\.\\root\\cimv2:Win32_Process.Handle=\"4\",Priority=8") == 0, "get_Path='%ls'", full ? full : L"(null)");
    CHECK(ISWbemObjectPath_get_DisplayName(op, &disp) == S_OK && disp && wcsncmp(disp, L"winmgmts:", 9) == 0, "get_DisplayName");
    CHECK(ISWbemObjectPath_get_IsClass(op, &is_cls) == S_OK && is_cls == VARIANT_FALSE, "get_IsClass");
    CHECK(ISWbemObjectPath_get_IsSingleton(op, &is_sgl) == S_OK && is_sgl == VARIANT_FALSE, "get_IsSingleton");
    SysFreeString(srv); SysFreeString(ns); SysFreeString(pns); SysFreeString(cls);
    SysFreeString(rel); SysFreeString(full); SysFreeString(disp);

    /* Keys collection populated from parsed path */
    ISWbemNamedValueSet *keys = NULL;
    CHECK(ISWbemObjectPath_get_Keys(op, &keys) == S_OK && keys != NULL, "get_Keys");
    if (keys) {
        LONG cnt = -1;
        CHECK(ISWbemNamedValueSet_get_Count(keys, &cnt) == S_OK && cnt == 2, "get_Keys count=%ld", (long)cnt);
        ISWbemNamedValueSet_Release(keys);
    }

    /* Invalid mutated path -> WBEM_E_FAILED and preserves previous valid state */
    static const WCHAR *const kBadSwbem[] = {
        L"\\\\.\\root\\cimv2:W32_Process.\x01" L"andle=\"4\",Priority=8",
        L"\\L.\\root\\cimv2:W",
        L"\\\\.\\root\\cimv2:Win32_Process.H",
        L"\\\\.\\root\\cimv2:Win32_Process.Handle-\"4\"",
    };
    for (size_t i = 0; i < sizeof(kBadSwbem) / sizeof(kBadSwbem[0]); i++) {
        BSTR bp = SysAllocString(kBadSwbem[i]);
        hr = ISWbemObjectPath_put_Path(op, bp);
        SysFreeString(bp);
        CHECK(hr == WBEM_E_FAILED, "bad put_Path[%zu] hr=0x%08lx", i, (unsigned long)hr);
    }
    cls = NULL;
    CHECK(ISWbemObjectPath_get_Class(op, &cls) == S_OK && cls && wcscmp(cls, L"Win32_Process") == 0,
          "failed put_Path preserved class");
    SysFreeString(cls);

    /* Class path, singleton, relative, namespace-only, and SetAsClass/SetAsSingleton */
    p = SysAllocString(L"\\\\.\\root\\default:StdRegProv");
    CHECK(ISWbemObjectPath_put_Path(op, p) == S_OK, "put_Path class"); SysFreeString(p);
    cls = NULL;
    CHECK(ISWbemObjectPath_get_Class(op, &cls) == S_OK && cls && wcscmp(cls, L"StdRegProv") == 0, "class StdRegProv");
    SysFreeString(cls);
    CHECK(ISWbemObjectPath_get_IsClass(op, &is_cls) == S_OK && is_cls == VARIANT_TRUE, "StdRegProv IsClass");

    p = SysAllocString(L"root\\cimv2:Win32_BIOS=@");
    CHECK(ISWbemObjectPath_put_Path(op, p) == S_OK, "put_Path singleton"); SysFreeString(p);
    cls = NULL;
    CHECK(ISWbemObjectPath_get_Class(op, &cls) == S_OK && cls && wcscmp(cls, L"Win32_BIOS") == 0, "singleton class");
    SysFreeString(cls);
    CHECK(ISWbemObjectPath_get_IsSingleton(op, &is_sgl) == S_OK && is_sgl == VARIANT_TRUE, "BIOS IsSingleton");

    p = SysAllocString(L"\\\\.\\root\\c");
    CHECK(ISWbemObjectPath_put_Path(op, p) == S_OK, "put_Path ns-only"); SysFreeString(p);
    cls = NULL; ns = NULL;
    CHECK(ISWbemObjectPath_get_Class(op, &cls) == S_OK && cls && wcscmp(cls, L"") == 0, "ns-only empty class");
    CHECK(ISWbemObjectPath_get_Namespace(op, &ns) == S_OK && ns && wcscmp(ns, L"root\\c") == 0, "ns-only ns");
    SysFreeString(cls); SysFreeString(ns);

    /* put_RelPath rejects absolute/namespace path, accepts relative path */
    p = SysAllocString(L"\\\\.\\root\\cimv2:Win32_Share");
    CHECK(ISWbemObjectPath_put_RelPath(op, p) == WBEM_E_FAILED, "put_RelPath rejects abs path"); SysFreeString(p);
    p = SysAllocString(L"Win32_Share.Name=\"C$\"");
    CHECK(ISWbemObjectPath_put_RelPath(op, p) == S_OK, "put_RelPath valid"); SysFreeString(p);
    cls = NULL;
    CHECK(ISWbemObjectPath_get_Class(op, &cls) == S_OK && cls && wcscmp(cls, L"Win32_Share") == 0, "put_RelPath class");
    SysFreeString(cls);

    /* put_DisplayName with winmgmts: prefix */
    p = SysAllocString(L"winmgmts:{impersonationLevel=impersonate}!\\\\.\\root\\cimv2:Win32_Service.Name=\"Spooler\"");
    CHECK(ISWbemObjectPath_put_DisplayName(op, p) == S_OK, "put_DisplayName"); SysFreeString(p);
    cls = NULL;
    CHECK(ISWbemObjectPath_get_Class(op, &cls) == S_OK && cls && wcscmp(cls, L"Win32_Service") == 0, "put_DisplayName class");
    SysFreeString(cls);

    /* NULL and unwritable (PAGE_NOACCESS/PAGE_READONLY) out-pointers -> E_POINTER without wedging lock_ */
    CHECK(ISWbemObjectPath_get_Class(op, NULL) == E_POINTER, "get_Class NULL");
    CHECK(ISWbemObjectPath_get_Namespace(op, NULL) == E_POINTER, "get_Namespace NULL");
    CHECK(ISWbemObjectPath_get_Keys(op, NULL) == E_POINTER, "get_Keys NULL");
    CHECK(ISWbemObjectPath_get_IsClass(op, NULL) == E_POINTER, "get_IsClass NULL");
    CHECK(ISWbemObjectPath_get_IsSingleton(op, NULL) == E_POINTER, "get_IsSingleton NULL");
    {
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
        if (ro) {
            CHECK(ISWbemObjectPath_get_IsClass(op, (VARIANT_BOOL *)ro) == E_POINTER, "get_IsClass PAGE_READONLY");
            CHECK(ISWbemObjectPath_get_IsSingleton(op, (VARIANT_BOOL *)ro) == E_POINTER, "get_IsSingleton PAGE_READONLY");
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_NOACCESS, &oldp);
            CHECK(ISWbemObjectPath_get_IsClass(op, (VARIANT_BOOL *)ro) == E_POINTER, "get_IsClass PAGE_NOACCESS");
            CHECK(ISWbemObjectPath_get_IsSingleton(op, (VARIANT_BOOL *)ro) == E_POINTER, "get_IsSingleton PAGE_NOACCESS");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        /* Verify lock_ remains unlocked and valid reads still succeed */
        VARIANT_BOOL ic = VARIANT_TRUE, is = VARIANT_TRUE;
        CHECK(ISWbemObjectPath_get_IsClass(op, &ic) == S_OK && ic == VARIANT_FALSE, "get_IsClass after bad ptr");
        CHECK(ISWbemObjectPath_get_IsSingleton(op, &is) == S_OK && is == VARIANT_FALSE, "get_IsSingleton after bad ptr");
    }

    ISWbemObjectPath_Release(op);

    /* ISWbemObject::get_Path_ populates keys_ from __RELPATH and preserves keys across put_Class */
    ISWbemLocator *loc = NULL;
    hr = CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreate SWbemLocator hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        BSTR bns = SysAllocString(L"root\\cimv2");
        ISWbemServices *svc = NULL;
        hr = ISWbemLocator_ConnectServer(loc, NULL, bns, NULL, NULL, NULL, NULL, 0, NULL, &svc);
        SysFreeString(bns);
        CHECK(hr == S_OK && svc != NULL, "SWbemLocator::ConnectServer hr=0x%08lx", (unsigned long)hr);
        if (svc) {
            BSTR bobj = SysAllocString(L"Win32_LogicalDisk.DeviceID=\"C:\"");
            ISWbemObject *obj = NULL;
            hr = ISWbemServices_Get(svc, bobj, 0, NULL, &obj);
            SysFreeString(bobj);
            CHECK(hr == S_OK && obj != NULL, "SWbemServices::Get Win32_LogicalDisk hr=0x%08lx", (unsigned long)hr);
            if (obj) {
                ISWbemObjectPath *objp = NULL;
                hr = ISWbemObject_get_Path_(obj, &objp);
                CHECK(hr == S_OK && objp != NULL, "SWbemObject::get_Path_ hr=0x%08lx", (unsigned long)hr);
                if (objp) {
                    ISWbemNamedValueSet *okeys = NULL;
                    CHECK(ISWbemObjectPath_get_Keys(objp, &okeys) == S_OK && okeys != NULL, "get_Path_ get_Keys");
                    if (okeys) {
                        LONG kcnt = -1;
                        CHECK(ISWbemNamedValueSet_get_Count(okeys, &kcnt) == S_OK && kcnt == 1,
                              "get_Path_ get_Keys count=%ld", (long)kcnt);
                        BSTR kname = SysAllocString(L"DeviceID");
                        ISWbemNamedValue *kv = NULL;
                        CHECK(ISWbemNamedValueSet_Item(okeys, kname, 0, &kv) == S_OK && kv != NULL, "get_Path_ key DeviceID");
                        SysFreeString(kname);
                        if (kv) {
                            VARIANT vv; VariantInit(&vv);
                            CHECK(ISWbemNamedValue_get_Value(kv, &vv) == S_OK && V_VT(&vv) == VT_BSTR &&
                                  V_BSTR(&vv) && wcscmp(V_BSTR(&vv), L"C:") == 0,
                                  "get_Path_ key DeviceID value");
                            VariantClear(&vv);
                            ISWbemNamedValue_Release(kv);
                        }
                        ISWbemNamedValueSet_Release(okeys);
                    }
                    BSTR newcls = SysAllocString(L"RenamedDisk");
                    CHECK(ISWbemObjectPath_put_Class(objp, newcls) == S_OK, "get_Path_ put_Class");
                    SysFreeString(newcls);
                    BSTR nrel = NULL;
                    VARIANT_BOOL nic = VARIANT_TRUE;
                    CHECK(ISWbemObjectPath_get_RelPath(objp, &nrel) == S_OK && nrel &&
                          wcscmp(nrel, L"RenamedDisk.DeviceID=\"C:\"") == 0,
                          "get_Path_ put_Class preserved keys rel='%ls'", nrel ? nrel : L"(null)");
                    CHECK(ISWbemObjectPath_get_IsClass(objp, &nic) == S_OK && nic == VARIANT_FALSE,
                          "get_Path_ put_Class kept IsClass=FALSE");
                    SysFreeString(nrel);
                    ISWbemObjectPath_Release(objp);
                }
                ISWbemObject_Release(obj);
            }
            ISWbemServices_Release(svc);
        }
        ISWbemLocator_Release(loc);
    }
}

/* ---- #70: gamingtcui (CheckGamingPrivilegeSilently / ForUser) ---- */
static void test_gamingtcui(void)
{
    HMODULE gt = LoadLibraryA("gamingtcui.dll");
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(gt != NULL && cb != NULL, "LoadLibrary gamingtcui/combase");
    if (!gt || !cb) { if (gt) FreeLibrary(gt); if (cb) FreeLibrary(cb); return; }

    typedef HRESULT (WINAPI *PFN_CheckSil)(UINT32, void *, void *, BOOL *);
    typedef HRESULT (WINAPI *PFN_CheckSilUser)(void *, UINT32, void *, void *, BOOL *);
    typedef HRESULT (WINAPI *PFN_ProcUI)(BOOL);
    typedef HRESULT (WINAPI *PFN_CancelUI)(void);
    typedef HRESULT (WINAPI *PFN_Wcs)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *PFN_Wds)(void *);

    PFN_CheckSil pSil = (PFN_CheckSil)GetProcAddress(gt, "CheckGamingPrivilegeSilently");
    PFN_CheckSilUser pSilU = (PFN_CheckSilUser)GetProcAddress(gt, "CheckGamingPrivilegeSilentlyForUser");
    PFN_ProcUI pProc = (PFN_ProcUI)GetProcAddress(gt, "ProcessPendingGameUI");
    PFN_CancelUI pCancel = (PFN_CancelUI)GetProcAddress(gt, "TryCancelPendingGameUI");
    PFN_Wcs pWcs = (PFN_Wcs)GetProcAddress(cb, "WindowsCreateString");
    PFN_Wds pWds = (PFN_Wds)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(pSil && pSilU && pProc && pCancel && pWcs && pWds, "gamingtcui/combase exports");
    if (pSil && pSilU && pProc && pCancel && pWcs && pWds) {
        void *hScope = NULL, *hPolicy = NULL, *hEmpty = NULL;
        CHECK(pWcs(L"Multiplayer", 11, &hScope) == S_OK && hScope != NULL, "Wcs scope");
        CHECK(pWcs(L"Default", 7, &hPolicy) == S_OK && hPolicy != NULL, "Wcs policy");
        CHECK(pWcs(L"", 0, &hEmpty) == S_OK, "Wcs empty");

        /* NULL/empty scope or policy -> E_INVALIDARG leaving hasPrivilege untouched */
        BOOL priv = TRUE;
        CHECK(pSil(254, NULL, NULL, &priv) == E_INVALIDARG && priv == TRUE,
              "CheckGamingPrivilegeSilently(NULL, NULL, &priv)");
        CHECK(pSil(254, hScope, NULL, &priv) == E_INVALIDARG && priv == TRUE,
              "CheckGamingPrivilegeSilently(scope, NULL, &priv)");
        CHECK(pSil(254, NULL, hPolicy, &priv) == E_INVALIDARG && priv == TRUE,
              "CheckGamingPrivilegeSilently(NULL, policy, &priv)");
        CHECK(pSil(254, hEmpty, hPolicy, &priv) == E_INVALIDARG && priv == TRUE,
              "CheckGamingPrivilegeSilently(empty, policy, &priv)");
        CHECK(pSil(254, NULL, NULL, NULL) == E_INVALIDARG,
              "CheckGamingPrivilegeSilently(NULL, NULL, NULL) -> E_INVALIDARG");
        CHECK(pSilU(NULL, 254, NULL, NULL, &priv) == E_INVALIDARG && priv == TRUE,
              "CheckGamingPrivilegeSilentlyForUser(NULL, NULL, &priv)");

        /* Valid non-empty scope/policy with NULL out -> E_POINTER; valid out -> S_OK + FALSE */
        CHECK(pSil(254, hScope, hPolicy, NULL) == E_POINTER,
              "CheckGamingPrivilegeSilently(scope, policy, NULL) -> E_POINTER");
        priv = TRUE;
        CHECK(pSil(254, hScope, hPolicy, &priv) == S_OK && priv == FALSE,
              "CheckGamingPrivilegeSilently(scope, policy, &priv) -> S_OK/FALSE");
        priv = TRUE;
        CHECK(pSilU(NULL, 254, hScope, hPolicy, &priv) == S_OK && priv == FALSE,
              "CheckGamingPrivilegeSilentlyForUser(scope, policy, &priv) -> S_OK/FALSE");

        CHECK(pProc(FALSE) == S_OK && pCancel() == S_OK, "ProcessPendingGameUI/TryCancelPendingGameUI");
        pWds(hScope); pWds(hPolicy); pWds(hEmpty);
    }
    FreeLibrary(cb);
    FreeLibrary(gt);
}

/* ---- #71: winrt_gamebar (IGameBarStatics handler QI + lifecycle) ---- */
typedef struct { LONG64 value; } R13EventToken;
typedef struct R13GameBar R13GameBar;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(R13GameBar *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(R13GameBar *);
    ULONG   (WINAPI *Release)(R13GameBar *);
    HRESULT (WINAPI *GetIids)(R13GameBar *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(R13GameBar *, void **);
    HRESULT (WINAPI *GetTrustLevel)(R13GameBar *, int *);
    HRESULT (WINAPI *add_VisibilityChanged)(R13GameBar *, IUnknown *, R13EventToken *);
    HRESULT (WINAPI *remove_VisibilityChanged)(R13GameBar *, R13EventToken);
    HRESULT (WINAPI *add_IsInputRedirectedChanged)(R13GameBar *, IUnknown *, R13EventToken *);
    HRESULT (WINAPI *remove_IsInputRedirectedChanged)(R13GameBar *, R13EventToken);
    HRESULT (WINAPI *get_Visible)(R13GameBar *, uint8_t *);
    HRESULT (WINAPI *get_IsInputRedirected)(R13GameBar *, uint8_t *);
} R13GameBarVtbl;
struct R13GameBar { const R13GameBarVtbl *lpVtbl; };

typedef struct { IUnknown unk; LONG refs; } R13UnkOnly;
static HRESULT WINAPI uo_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&((R13UnkOnly *)s)->refs); *o = s; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI uo_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((R13UnkOnly *)s)->refs); }
static ULONG WINAPI uo_rl(IUnknown *s) { return (ULONG)InterlockedDecrement(&((R13UnkOnly *)s)->refs); }
static IUnknownVtbl g_uo_vtbl = { uo_qi, uo_ar, uo_rl };

typedef struct R13EventHandler R13EventHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(R13EventHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(R13EventHandler *);
    ULONG   (WINAPI *Release)(R13EventHandler *);
    HRESULT (WINAPI *Invoke)(R13EventHandler *, IUnknown *, IUnknown *);
} R13EventHandlerVtbl;
struct R13EventHandler { const R13EventHandlerVtbl *lpVtbl; LONG refs; int qi_calls; };
static HRESULT WINAPI eh_qi(R13EventHandler *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    s->qi_calls++;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IEventHandler_IInspectable)) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI eh_ar(R13EventHandler *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI eh_rl(R13EventHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI eh_inv(R13EventHandler *s, IUnknown *a, IUnknown *b) { (void)s; (void)a; (void)b; return S_OK; }
static const R13EventHandlerVtbl g_eh_vtbl = { eh_qi, eh_ar, eh_rl, eh_inv };

static void test_winrt_gamebar(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase");
    if (!cb) return;
    HRESULT (WINAPI *pRoInit)(int) = (void *)GetProcAddress(cb, "RoInitialize");
    void    (WINAPI *pRoUninit)(void) = (void *)GetProcAddress(cb, "RoUninitialize");
    HRESULT (WINAPI *pRoGetAF)(void *, REFIID, void **) = (void *)GetProcAddress(cb, "RoGetActivationFactory");
    HRESULT (WINAPI *pWcs)(LPCWSTR, UINT32, void **) = (void *)GetProcAddress(cb, "WindowsCreateString");
    HRESULT (WINAPI *pWds)(void *) = (void *)GetProcAddress(cb, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoGetAF && pWcs && pWds, "combase WinRT exports");
    if (pRoInit && pRoUninit && pRoGetAF && pWcs && pWds) {
        HRESULT rhr = pRoInit(1);
        void *hcls = NULL;
        CHECK(pWcs(L"Windows.Gaming.UI.GameBar", 25, &hcls) == S_OK && hcls, "Wcs GameBar");
        R13GameBar *gb = NULL;
        HRESULT hr = pRoGetAF(hcls, &kIID_IGameBarStatics, (void **)&gb);
        CHECK(hr == S_OK && gb != NULL, "RoGetActivationFactory(GameBar) hr=0x%08lx", (unsigned long)hr);
        if (gb) {
            uint8_t vis = 9, red = 9;
            CHECK(gb->lpVtbl->get_Visible(gb, &vis) == S_OK && vis == 0, "get_Visible");
            CHECK(gb->lpVtbl->get_IsInputRedirected(gb, &red) == S_OK && red == 0, "get_IsInputRedirected");
            CHECK(gb->lpVtbl->get_Visible(gb, NULL) == E_POINTER, "get_Visible NULL");
            CHECK(gb->lpVtbl->get_IsInputRedirected(gb, NULL) == E_POINTER, "get_IsInputRedirected NULL");

            /* IUnknown-only handler -> E_NOINTERFACE on BOTH events */
            R13UnkOnly uo = { { &g_uo_vtbl }, 1 };
            R13EventToken t1 = { 99 }, t2 = { 99 };
            CHECK(gb->lpVtbl->add_VisibilityChanged(gb, &uo.unk, &t1) == E_NOINTERFACE && t1.value == 0 && uo.refs == 1,
                  "add_VisibilityChanged IUnknown-only -> E_NOINTERFACE");
            CHECK(gb->lpVtbl->add_IsInputRedirectedChanged(gb, &uo.unk, &t2) == E_NOINTERFACE && t2.value == 0 && uo.refs == 1,
                  "add_IsInputRedirectedChanged IUnknown-only -> E_NOINTERFACE");

            /* NULL handler / NULL token */
            CHECK(gb->lpVtbl->add_VisibilityChanged(gb, NULL, &t1) == E_INVALIDARG, "add_Vis NULL handler");
            CHECK(gb->lpVtbl->add_VisibilityChanged(gb, &uo.unk, NULL) == E_POINTER, "add_Vis NULL token");

            /* Valid IEventHandler<IInspectable*> register + remove lifecycle */
            R13EventHandler eh = { &g_eh_vtbl, 1, 0 };
            CHECK(gb->lpVtbl->add_VisibilityChanged(gb, (IUnknown *)&eh, &t1) == S_OK && t1.value != 0 && eh.refs == 2,
                  "add_Vis valid handler");
            CHECK(gb->lpVtbl->add_IsInputRedirectedChanged(gb, (IUnknown *)&eh, &t2) == S_OK && t2.value != 0 && t2.value != t1.value && eh.refs == 3,
                  "add_InputRedir valid handler");
            CHECK(eh.qi_calls == 2, "handler QI called twice (%d)", eh.qi_calls);
            CHECK(gb->lpVtbl->remove_VisibilityChanged(gb, t1) == S_OK && eh.refs == 2, "remove_Vis");
            CHECK(gb->lpVtbl->remove_VisibilityChanged(gb, t1) == S_OK && eh.refs == 2, "remove_Vis idempotent");
            CHECK(gb->lpVtbl->remove_IsInputRedirectedChanged(gb, t2) == S_OK && eh.refs == 1, "remove_InputRedir");
            gb->lpVtbl->Release(gb);
        }
        pWds(hcls);
        if (SUCCEEDED(rhr)) pRoUninit();
    }
    FreeLibrary(cb);
}

int main(void)
{
    HRESULT ihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(ihr), "CoInitializeEx hr=0x%08lx", (unsigned long)ihr);

    test_wmiutils();
    test_wbemdisp_path();
    test_gamingtcui();
    test_winrt_gamebar();

    if (SUCCEEDED(ihr)) CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_FUZZ_R13_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    puts("TEST_FUZZ_R13_1440 OK");
    return 0;
}
