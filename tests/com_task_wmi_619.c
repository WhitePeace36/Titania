/*
 * Wave 619 regression test: TaskSchd / WMI / SxS / COM / Script-Ext / WinTrust
 * Wine conformance crash fixes across all 12 modules.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <olectl.h>
#include <ocidl.h>
#include <oleauto.h>
#include <dispex.h>
#include <softpub.h>
#include <wintrust.h>
#include <wbemcli.h>
#include <wbemdisp.h>
#include <wmiutils.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

#define DEF_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    static const GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }

/* ---- GUIDs ---- */
DEF_GUID(CLSID_TaskScheduler_t,       0x0f87369f, 0xa4e5, 0x4cfc, 0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd);
DEF_GUID(IID_ITaskService_t,          0x2faba4c7, 0x4da9, 0x4013, 0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85);
DEF_GUID(CLSID_SWbemLocator_t,        0x76a64158, 0xcb41, 0x11d1, 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(CLSID_SWbemNamedValueSet_t,  0x9aed384e, 0xce8b, 0x11d1, 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6);
DEF_GUID(CLSID_WbemDefPath_t,         0xcf4cc405, 0xe2c5, 0x4ddd, 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa);
DEF_GUID(CLSID_InProcFreeMarshaler_t, 0x0000033a, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_FtmStdMarshal_t,       0x00000359, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_LDAPNamespace_t,       0x228d9a82, 0xc302, 0x11cf, 0x9a, 0xa4, 0x00, 0xaa, 0x00, 0x4a, 0x56, 0x91);
DEF_GUID(CLSID_LDAP_t,                0x228d9a81, 0xc302, 0x11cf, 0x9a, 0xa4, 0x00, 0xaa, 0x00, 0x4a, 0x56, 0x91);
DEF_GUID(IID_IADs_t,                  0xfd8256d0, 0xfd15, 0x11ce, 0xab, 0xc4, 0x02, 0x60, 0x8c, 0x9e, 0x75, 0x53);
DEF_GUID(IID_IADsOpenDSObject_t,      0xddf2891e, 0x0f9c, 0x11d0, 0x8a, 0xd4, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03);
DEF_GUID(CLSID_NewMoniker_t,          0xecabafc6, 0x7f19, 0x11d2, 0x97, 0x8e, 0x00, 0x00, 0xf8, 0x75, 0x7e, 0x2a);
DEF_GUID(CLSID_Package_t,             0xf20da720, 0xc02f, 0x11ce, 0x92, 0x7b, 0x08, 0x00, 0x09, 0x5a, 0xe3, 0x40);
DEF_GUID(CLSID_Package_Alt_t,         0x0003000c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(CLSID_WshShell_t,            0x72c24dd5, 0xd70a, 0x438b, 0x8a, 0x42, 0x98, 0x42, 0x4b, 0x88, 0xaf, 0xb8);
DEF_GUID(CLSID_WshNetwork_t,          0x093ff999, 0x1ea0, 0x4079, 0x95, 0x25, 0x96, 0x14, 0xc3, 0x50, 0x4b, 0x74);
DEF_GUID(IID_IWshShell3_t,            0x41904400, 0xbe18, 0x11d3, 0xa2, 0x8b, 0x00, 0x10, 0x4b, 0xd3, 0x50, 0x90);
DEF_GUID(IID_IWshCollection_t,        0xf935dc27, 0x1cf0, 0x11d0, 0xad, 0xb9, 0x00, 0xc0, 0x4f, 0xd5, 0x8a, 0x0b);
DEF_GUID(IID_IWshEnvironment_t,       0xf935dc29, 0x1cf0, 0x11d0, 0xad, 0xb9, 0x00, 0xc0, 0x4f, 0xd5, 0x8a, 0x0b);
DEF_GUID(IID_IWshShortcut_t,          0xf935dc23, 0x1cf0, 0x11d0, 0xad, 0xb9, 0x00, 0xc0, 0x4f, 0xd5, 0x8a, 0x0b);
DEF_GUID(IID_IWshNetwork2_t,          0x24be5a31, 0xedfe, 0x11d2, 0xb9, 0x33, 0x00, 0x10, 0x4b, 0x36, 0x5c, 0x9f);
DEF_GUID(CLSID_ScriptControl_t,       0x0e59f1d5, 0x1fbe, 0x11d0, 0x8f, 0xf2, 0x00, 0xa0, 0xd1, 0x00, 0x38, 0xbc);
DEF_GUID(IID_IScriptControl_t,        0x0e59f1d3, 0x1fbe, 0x11d0, 0x8f, 0xf2, 0x00, 0xa0, 0xd1, 0x00, 0x38, 0xbc);
DEF_GUID(DIID_DScriptControlSource_t, 0x8b167d60, 0x8605, 0x11d0, 0xab, 0xcb, 0x00, 0xa0, 0xc9, 0x0f, 0xff, 0xc0);
DEF_GUID(CLSID_ITSProtocol_t,         0x9d148291, 0xb9c8, 0x11d0, 0xa4, 0xcc, 0x00, 0x00, 0xf8, 0x01, 0x49, 0xf6);
DEF_GUID(IID_IInternetProtocol_t,     0x79eac9e4, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);
DEF_GUID(CLSID_WscTest619_t,          0x61906190, 0x1234, 0x4567, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67);
DEF_GUID(IID_OuterTest619_t,          0x6190ffff, 0x4321, 0x4321, 0xab, 0xcd, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06);

/* ---- Minimal C vtables for TaskScheduler / ADSI / WSH / ScriptControl ---- */
typedef struct ITaskFolder_c ITaskFolder_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITaskFolder_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITaskFolder_c *);
    ULONG   (WINAPI *Release)(ITaskFolder_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITaskFolder_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITaskFolder_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ITaskFolder_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITaskFolder_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(ITaskFolder_c *, BSTR *);
    HRESULT (WINAPI *get_Path)(ITaskFolder_c *, BSTR *);
    HRESULT (WINAPI *GetFolder)(ITaskFolder_c *, BSTR, ITaskFolder_c **);
    HRESULT (WINAPI *GetFolders)(ITaskFolder_c *, LONG, void **);
    HRESULT (WINAPI *CreateFolder)(ITaskFolder_c *, BSTR, VARIANT, ITaskFolder_c **);
    HRESULT (WINAPI *DeleteFolder)(ITaskFolder_c *, BSTR, LONG);
} ITaskFolder_Vtbl_c;
struct ITaskFolder_c { const ITaskFolder_Vtbl_c *lpVtbl; };

typedef struct ITaskService_c ITaskService_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITaskService_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITaskService_c *);
    ULONG   (WINAPI *Release)(ITaskService_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITaskService_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITaskService_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ITaskService_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITaskService_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetFolder)(ITaskService_c *, BSTR, ITaskFolder_c **);
    HRESULT (WINAPI *GetRunningTasks)(ITaskService_c *, LONG, void **);
    HRESULT (WINAPI *NewTask)(ITaskService_c *, DWORD, void **);
    HRESULT (WINAPI *Connect)(ITaskService_c *, VARIANT, VARIANT, VARIANT, VARIANT);
} ITaskService_Vtbl_c;
struct ITaskService_c { const ITaskService_Vtbl_c *lpVtbl; };

typedef struct IADs_c IADs_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADs_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADs_c *);
    ULONG   (WINAPI *Release)(IADs_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADs_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADs_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADs_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADs_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Name)(IADs_c *, BSTR *);
    HRESULT (WINAPI *get_Class)(IADs_c *, BSTR *);
    HRESULT (WINAPI *get_GUID)(IADs_c *, BSTR *);
    HRESULT (WINAPI *get_ADsPath)(IADs_c *, BSTR *);
    HRESULT (WINAPI *get_Parent)(IADs_c *, BSTR *);
    HRESULT (WINAPI *get_Schema)(IADs_c *, BSTR *);
    HRESULT (WINAPI *GetInfo)(IADs_c *);
    HRESULT (WINAPI *SetInfo)(IADs_c *);
    HRESULT (WINAPI *Get)(IADs_c *, BSTR, VARIANT *);
} IADs_Vtbl_c;
struct IADs_c { const IADs_Vtbl_c *lpVtbl; };

typedef struct IADsOpenDSObject_c IADsOpenDSObject_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADsOpenDSObject_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsOpenDSObject_c *);
    ULONG   (WINAPI *Release)(IADsOpenDSObject_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADsOpenDSObject_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADsOpenDSObject_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADsOpenDSObject_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADsOpenDSObject_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *OpenDSObject)(IADsOpenDSObject_c *, BSTR, BSTR, BSTR, LONG, IDispatch **);
} IADsOpenDSObject_Vtbl_c;
struct IADsOpenDSObject_c { const IADsOpenDSObject_Vtbl_c *lpVtbl; };

typedef struct IWshEnv_c IWshEnv_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshEnv_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshEnv_c *);
    ULONG   (WINAPI *Release)(IWshEnv_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshEnv_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshEnv_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshEnv_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshEnv_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Item)(IWshEnv_c *, BSTR, BSTR *);
} IWshEnv_Vtbl_c;
struct IWshEnv_c { const IWshEnv_Vtbl_c *lpVtbl; };

typedef struct IWshShell3_c IWshShell3_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshShell3_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshShell3_c *);
    ULONG   (WINAPI *Release)(IWshShell3_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshShell3_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshShell3_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshShell3_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshShell3_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_SpecialFolders)(IWshShell3_c *, IDispatch **);
    HRESULT (WINAPI *get_Environment)(IWshShell3_c *, VARIANT *, IWshEnv_c **);
    HRESULT (WINAPI *Run)(IWshShell3_c *, BSTR, VARIANT *, VARIANT *, int *);
    HRESULT (WINAPI *Popup)(IWshShell3_c *, BSTR, VARIANT *, VARIANT *, VARIANT *, int *);
    HRESULT (WINAPI *CreateShortcut)(IWshShell3_c *, BSTR, IDispatch **);
} IWshShell3_Vtbl_c;
struct IWshShell3_c { const IWshShell3_Vtbl_c *lpVtbl; };

typedef struct IScriptModColl_c IScriptModColl_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptModColl_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptModColl_c *);
    ULONG   (WINAPI *Release)(IScriptModColl_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptModColl_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptModColl_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptModColl_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptModColl_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get__NewEnum)(IScriptModColl_c *, IUnknown **);
    HRESULT (WINAPI *get_Item)(IScriptModColl_c *, VARIANT, IDispatch **);
    HRESULT (WINAPI *get_Count)(IScriptModColl_c *, LONG *);
    HRESULT (WINAPI *Add)(IScriptModColl_c *, BSTR, VARIANT *, IDispatch **);
} IScriptModColl_Vtbl_c;
struct IScriptModColl_c { const IScriptModColl_Vtbl_c *lpVtbl; };

typedef struct IScriptCtrl_c IScriptCtrl_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IScriptCtrl_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IScriptCtrl_c *);
    ULONG   (WINAPI *Release)(IScriptCtrl_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IScriptCtrl_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IScriptCtrl_c *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IScriptCtrl_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IScriptCtrl_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Language)(IScriptCtrl_c *, BSTR *);
    HRESULT (WINAPI *put_Language)(IScriptCtrl_c *, BSTR);
    HRESULT (WINAPI *get_State)(IScriptCtrl_c *, LONG *);
    HRESULT (WINAPI *put_State)(IScriptCtrl_c *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(IScriptCtrl_c *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(IScriptCtrl_c *, LONG *);
    HRESULT (WINAPI *get_Timeout)(IScriptCtrl_c *, LONG *);
    HRESULT (WINAPI *put_Timeout)(IScriptCtrl_c *, LONG);
    HRESULT (WINAPI *get_AllowUI)(IScriptCtrl_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(IScriptCtrl_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_UseSafeSubset)(IScriptCtrl_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_UseSafeSubset)(IScriptCtrl_c *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Modules)(IScriptCtrl_c *, IScriptModColl_c **);
    HRESULT (WINAPI *get_Error)(IScriptCtrl_c *, IDispatch **);
    HRESULT (WINAPI *get_CodeObject)(IScriptCtrl_c *, IDispatch **);
    HRESULT (WINAPI *get_Procedures)(IScriptCtrl_c *, IDispatch **);
} IScriptCtrl_Vtbl_c;
struct IScriptCtrl_c { const IScriptCtrl_Vtbl_c *lpVtbl; };

/* ---- 1. taskschd ---- */
static void test_taskschd(void)
{
    ITaskService_c *svc = NULL;
    CHECK(CoCreateInstance(&CLSID_TaskScheduler_t, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService_t, (void **)&svc) == S_OK && svc,
          "taskschd: CoCreateInstance");
    if (!svc) return;
    VARIANT vn; VariantInit(&vn); vn.vt = VT_NULL;
    CHECK(svc->lpVtbl->Connect(svc, vn, vn, vn, vn) == S_OK, "taskschd: Connect");

    ITaskFolder_c *root = NULL, *sub = NULL, *sub2 = NULL;
    BSTR b_root = SysAllocString(L"\\");
    BSTR b_tree = SysAllocString(L"\\Wave619\\Sub1\\Sub2");
    BSTR b_rel  = SysAllocString(L"Wave619\\Sub1\\Sub2");
    BSTR b_w    = SysAllocString(L"Wave619");
    BSTR b_s12  = SysAllocString(L"\\Sub1\\Sub2");
    BSTR b_s12r = SysAllocString(L"Sub1\\Sub2");
    BSTR b_emp  = SysAllocString(L"");
    BSTR b_p1   = SysAllocString(L"\\Wave619\\Sub1");
    BSTR b_p0   = SysAllocString(L"\\Wave619");

    CHECK(svc->lpVtbl->GetFolder(svc, b_root, &root) == S_OK && root, "taskschd: GetFolder root");
    if (root) {
        root->lpVtbl->DeleteFolder(root, b_tree, 0);
        root->lpVtbl->DeleteFolder(root, b_p1, 0);
        root->lpVtbl->DeleteFolder(root, b_p0, 0);
        CHECK(root->lpVtbl->CreateFolder(root, b_tree, vn, &sub) == S_OK && sub, "taskschd: CreateFolder");
        if (sub) { sub->lpVtbl->Release(sub); sub = NULL; }

        CHECK(svc->lpVtbl->GetFolder(svc, b_rel, &sub) == S_OK && sub, "taskschd: unrooted GetFolder");
        if (sub) {
            BSTR p = NULL;
            CHECK(sub->lpVtbl->get_Path(sub, &p) == S_OK && p && wcscmp(p, L"Wave619\\Sub1\\Sub2") == 0,
                  "taskschd: unrooted get_Path=%ls", p ? p : L"(null)");
            SysFreeString(p);
            sub->lpVtbl->Release(sub); sub = NULL;
        }

        CHECK(svc->lpVtbl->GetFolder(svc, b_w, &sub) == S_OK && sub, "taskschd: unrooted Wave619");
        if (sub) {
            CHECK(sub->lpVtbl->GetFolder(sub, b_root, &sub2) == HRESULT_FROM_WIN32(ERROR_INVALID_NAME) && !sub2,
                  "taskschd: subfolder GetFolder(\\) -> ERROR_INVALID_NAME");
            CHECK(sub->lpVtbl->GetFolder(sub, NULL, &sub2) == E_INVALIDARG && !sub2,
                  "taskschd: subfolder GetFolder(NULL) -> E_INVALIDARG");
            CHECK(sub->lpVtbl->GetFolder(sub, b_emp, NULL) == E_POINTER,
                  "taskschd: subfolder GetFolder(out=NULL) -> E_POINTER");
            CHECK(sub->lpVtbl->GetFolder(sub, b_emp, &sub2) == S_OK && sub2,
                  "taskschd: subfolder GetFolder(\"\") -> self");
            if (sub2) {
                BSTR p = NULL;
                CHECK(sub2->lpVtbl->get_Path(sub2, &p) == S_OK && p && wcscmp(p, L"Wave619") == 0,
                      "taskschd: self get_Path=%ls", p ? p : L"(null)");
                SysFreeString(p);
                sub2->lpVtbl->Release(sub2); sub2 = NULL;
            }
            CHECK(sub->lpVtbl->GetFolder(sub, b_s12, &sub2) == S_OK && sub2,
                  "taskschd: subfolder GetFolder(\\Sub1\\Sub2)");
            if (sub2) {
                BSTR p = NULL;
                CHECK(sub2->lpVtbl->get_Path(sub2, &p) == S_OK && p && wcscmp(p, L"Wave619\\Sub1\\Sub2") == 0,
                      "taskschd: leading-slash relative get_Path=%ls", p ? p : L"(null)");
                SysFreeString(p);
                sub2->lpVtbl->Release(sub2); sub2 = NULL;
            }
            CHECK(sub->lpVtbl->GetFolder(sub, b_s12r, &sub2) == S_OK && sub2,
                  "taskschd: subfolder GetFolder(Sub1\\Sub2)");
            if (sub2) { sub2->lpVtbl->Release(sub2); sub2 = NULL; }
            sub->lpVtbl->Release(sub); sub = NULL;
        }
        CHECK(root->lpVtbl->DeleteFolder(root, b_tree, 0) == S_OK, "taskschd: cleanup Sub2");
        CHECK(root->lpVtbl->DeleteFolder(root, b_p1, 0) == S_OK, "taskschd: cleanup Sub1");
        CHECK(root->lpVtbl->DeleteFolder(root, b_p0, 0) == S_OK, "taskschd: cleanup Wave619");
        root->lpVtbl->Release(root);
    }
    SysFreeString(b_root); SysFreeString(b_tree); SysFreeString(b_rel); SysFreeString(b_w);
    SysFreeString(b_s12); SysFreeString(b_s12r); SysFreeString(b_emp); SysFreeString(b_p1); SysFreeString(b_p0);
    svc->lpVtbl->Release(svc);
}

/* ---- 2. wbemdisp ---- */
static void test_wbemdisp(void)
{
    ISWbemNamedValueSet *nvs = NULL;
    CHECK(CoCreateInstance(&CLSID_SWbemNamedValueSet_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemNamedValueSet, (void **)&nvs) == S_OK && nvs,
          "wbemdisp: SWbemNamedValueSet");
    if (nvs) {
        BSTR k = SysAllocString(L"k619");
        VARIANT v; VariantInit(&v); v.vt = VT_I4; v.lVal = 7;
        CHECK(ISWbemNamedValueSet_Add(nvs, k, &v, 0, NULL) == (HRESULT)WBEM_E_INVALID_PARAMETER,
              "wbemdisp: NamedValueSet::Add(NULL out) -> WBEM_E_INVALID_PARAMETER");
        SysFreeString(k);
        ISWbemNamedValueSet_Release(nvs);
    }

    ISWbemLocator *loc = NULL;
    CHECK(CoCreateInstance(&CLSID_SWbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISWbemLocator, (void **)&loc) == S_OK && loc,
          "wbemdisp: SWbemLocator");
    if (!loc) return;
    BSTR ns = SysAllocString(L"root\\CIMV2");
    ISWbemServices *svc = NULL;
    CHECK(ISWbemLocator_ConnectServer(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc) == S_OK && svc,
          "wbemdisp: ConnectServer");
    SysFreeString(ns);
    if (svc) {
        BSTR q = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
        BSTR lang = SysAllocString(L"WQL");
        ISWbemObjectSet *oset = NULL;
        CHECK(ISWbemServices_ExecQuery(svc, q, lang, 0, NULL, &oset) == S_OK && oset, "wbemdisp: ExecQuery");
        SysFreeString(q); SysFreeString(lang);
        if (oset) {
            IUnknown *eu = NULL;
            IEnumVARIANT *ev = NULL;
            CHECK(ISWbemObjectSet_get__NewEnum(oset, &eu) == S_OK && eu, "wbemdisp: ObjectSet _NewEnum");
            if (eu) {
                CHECK(IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev, "wbemdisp: QI IEnumVARIANT");
                IUnknown_Release(eu);
            }
            if (ev) {
                CHECK(IEnumVARIANT_Next(ev, 1, NULL, NULL) == S_FALSE, "wbemdisp: Next(NULL) -> S_FALSE");
                VARIANT vars[4];
                for (int i = 0; i < 4; i++) { VariantInit(&vars[i]); vars[i].vt = VT_ERROR; }
                ULONG got = 0;
                HRESULT hr = IEnumVARIANT_Next(ev, 4, vars, &got);
                CHECK(hr == S_FALSE && got >= 1 && got < 4, "wbemdisp: Next batch hr=%#lx got=%lu", hr, got);
                CHECK(vars[3].vt == VT_EMPTY, "wbemdisp: unused slot cleared to VT_EMPTY (got %u)", vars[3].vt);
                if (got >= 1 && vars[0].vt == VT_DISPATCH && vars[0].pdispVal) {
                    ISWbemObject *obj = NULL;
                    CHECK(IDispatch_QueryInterface(vars[0].pdispVal, &IID_ISWbemObject, (void **)&obj) == S_OK && obj, "wbemdisp: QI ISWbemObject");
                    if (obj) {
                        ISWbemMethodSet *mset = NULL;
                        CHECK(ISWbemObject_get_Methods_(obj, NULL) == E_POINTER, "wbemdisp: get_Methods_(NULL) -> E_POINTER");
                        CHECK(ISWbemObject_get_Methods_(obj, &mset) == S_OK && mset, "wbemdisp: get_Methods_");
                        if (mset) {
                            LONG cnt = -1;
                            CHECK(ISWbemMethodSet_get_Count(mset, &cnt) == S_OK && cnt >= 0, "wbemdisp: MethodSet::get_Count");
                            IUnknown *meu = NULL;
                            CHECK(ISWbemMethodSet_get__NewEnum(mset, &meu) == S_OK && meu, "wbemdisp: MethodSet::_NewEnum");
                            if (meu) {
                                IEnumVARIANT *mev = NULL;
                                CHECK(IUnknown_QueryInterface(meu, &IID_IEnumVARIANT, (void **)&mev) == S_OK && mev, "wbemdisp: MethodSet enum");
                                if (mev) {
                                    VARIANT mv; VariantInit(&mv); mv.vt = VT_ERROR;
                                    ULONG mgot = 99;
                                    HRESULT mhr = IEnumVARIANT_Next(mev, 1, &mv, &mgot);
                                    CHECK(mhr == S_OK || mhr == S_FALSE, "wbemdisp: MethodSet Next hr=%#lx", mhr);
                                    if (mhr == S_FALSE) CHECK(mv.vt == VT_EMPTY && mgot == 0, "wbemdisp: MethodSet empty slot");
                                    VariantClear(&mv);
                                    /* M3: celt*sizeof(VARIANT) overflow & unwritable fetched probe */
                                    CHECK(IEnumVARIANT_Next(mev, 0x40000001u, &mv, &mgot) == E_POINTER, "wbemdisp: Next celt overflow -> E_POINTER");
                                    CHECK(IEnumVARIANT_Next(mev, 1, &mv, (ULONG *)(uintptr_t)0x10) == E_POINTER, "wbemdisp: Next bad fetched -> E_POINTER");
                                    IEnumVARIANT_Release(mev);
                                }
                                IUnknown_Release(meu);
                            }
                            ISWbemMethod *m = NULL;
                            BSTR badm = SysAllocString(L"NoSuchMethod619");
                            /* On a WMI instance (WBEM_GENUS_INSTANCE), IWbemClassObject::GetMethod returns WBEM_E_ILLEGAL_OPERATION. */
                            CHECK(ISWbemMethodSet_Item(mset, badm, 0, &m) == (HRESULT)WBEM_E_ILLEGAL_OPERATION && !m, "wbemdisp: MethodSet::Item on instance -> WBEM_E_ILLEGAL_OPERATION");
                            CHECK(ISWbemMethodSet_Item(mset, badm, 1, &m) == (HRESULT)WBEM_E_INVALID_PARAMETER, "wbemdisp: MethodSet::Item bad flags");
                            SysFreeString(badm);
                            ISWbemMethodSet_Release(mset);
                        }
                        ISWbemObject_Release(obj);
                    }
                }
                for (ULONG i = 0; i < got; i++) VariantClear(&vars[i]);
                IEnumVARIANT_Release(ev);
            }
            ISWbemObjectSet_Release(oset);
        }
        ISWbemServices_Release(svc);
    }
    ISWbemLocator_Release(loc);
}

/* ---- 3. wmiutils ---- */
static const GUID IID_IWbemPath_t = {
    0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc }
};

static void test_wmiutils(void)
{
    IWbemPath *path = NULL;
    CHECK(CoCreateInstance(&CLSID_WbemDefPath_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath_t, (void **)&path) == S_OK && path,
          "wmiutils: CoCreateInstance");
    if (!path) return;
    IMarshal *m = NULL;
    CHECK(IWbemPath_QueryInterface(path, &IID_IMarshal, (void **)&m) == S_OK && m, "wmiutils: QI IMarshal");
    if (m) {
        CLSID clsid;
        CHECK(IMarshal_GetUnmarshalClass(m, &IID_IWbemPath_t, NULL, MSHCTX_INPROC, NULL, 0, NULL) == E_POINTER,
              "wmiutils: GetUnmarshalClass(NULL) -> E_POINTER");
        CHECK(IMarshal_GetUnmarshalClass(m, &IID_IWbemPath_t, NULL, MSHCTX_INPROC, NULL, 0, &clsid) == S_OK &&
              IsEqualGUID(&clsid, &CLSID_InProcFreeMarshaler_t), "wmiutils: FTM inproc CLSID");
        CHECK(IMarshal_GetUnmarshalClass(m, &IID_IWbemPath_t, NULL, MSHCTX_LOCAL, NULL, 0, &clsid) == S_OK &&
              IsEqualGUID(&clsid, &CLSID_FtmStdMarshal_t), "wmiutils: FTM local CLSID (Windows 11: {00000359-...})");
        IMarshal_Release(m);
    }
    IMultiQI *mqi = NULL;
    CHECK(IWbemPath_QueryInterface(path, &IID_IMultiQI, (void **)&mqi) == E_NOINTERFACE && !mqi, "wmiutils: QI IMultiQI -> E_NOINTERFACE");
    /* H5: unmapped REFIID & unwritable out probe */
    CHECK(IWbemPath_QueryInterface(path, (REFIID)(uintptr_t)0x10, (void **)&mqi) == E_INVALIDARG && !mqi, "wmiutils: QI bad REFIID -> E_INVALIDARG");
    CHECK(IWbemPath_QueryInterface(path, &IID_IUnknown, (void **)(uintptr_t)0x10) == E_POINTER, "wmiutils: QI bad out -> E_POINTER");
    IWbemPath_Release(path);
}

/* ---- 4. sxs ---- */
static void test_sxs(void)
{
    HMODULE hm = LoadLibraryA("sxs.dll");
    CHECK(hm != NULL, "sxs: LoadLibrary");
    if (!hm) return;
    typedef BOOL (WINAPI *lookup_t)(DWORD, const GUID *, HANDLE, void *, SIZE_T, SIZE_T *);
    lookup_t fn = (lookup_t)(void *)GetProcAddress(hm, "SxsLookupClrGuid");
    CHECK(fn != NULL, "sxs: GetProcAddress(SxsLookupClrGuid)");
    if (fn) {
        SIZE_T req = 0;
        SetLastError(0);
        CHECK(!fn(0x20000, NULL, NULL, NULL, 0, &req) && GetLastError() == ERROR_INVALID_PARAMETER, "sxs: NULL clsid");
        SetLastError(0);
        CHECK(!fn(0x20000, &CLSID_WscTest619_t, NULL, NULL, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "sxs: NULL req");
        SetLastError(0);
        CHECK(!fn(0x20000, &CLSID_WscTest619_t, NULL, NULL, 0, &req) && GetLastError() == ERROR_NOT_FOUND, "sxs: missing CLR class");
        SetLastError(0);
        CHECK(!fn(0x10000, &CLSID_WscTest619_t, NULL, NULL, 0, &req) && GetLastError() == ERROR_NOT_FOUND, "sxs: missing CLR surrogate");

        /* H1: SxsLookupClrGuid must return encoded assembly identity, not manifest file path */
        WCHAR dir[MAX_PATH], mpath[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        lstrcpyW(mpath, dir);
        lstrcatW(mpath, L"sxs619.manifest");
        static const char man_xml[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
            "  <assemblyIdentity name=\"TestAsm619\" version=\"1.0.0.0\" type=\"win32\"/>\n"
            "  <clrClass clsid=\"{61906190-1234-4567-89ab-cdef01234567}\" name=\"TestClass619\" runtimeVersion=\"v4.0.30319\"/>\n"
            "</assembly>\n";
        HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, man_xml, (DWORD)(sizeof(man_xml) - 1), &wr, NULL);
            CloseHandle(hf);
            ACTCTXW act; memset(&act, 0, sizeof(act));
            act.cbSize = sizeof(act);
            act.lpSource = mpath;
            HANDLE hctx = CreateActCtxW(&act);
            if (hctx != INVALID_HANDLE_VALUE) {
                ULONG_PTR cookie = 0;
                if (ActivateActCtx(hctx, &cookie)) {
                    BYTE buf[1024]; memset(buf, 0, sizeof(buf));
                    req = 0;
                    BOOL ok = fn(0x20000, &CLSID_WscTest619_t, NULL, buf, sizeof(buf), &req);
                    if (ok) {
                        struct { DWORD cbSize, dwFlags; LPCWSTR pcwszRuntimeVersion, pcwszTypeName, pcwszAssemblyIdentity; } *gi = (void *)buf;
                        CHECK(gi->pcwszAssemblyIdentity && wcsstr(gi->pcwszAssemblyIdentity, L"TestAsm619") &&
                              !wcsstr(gi->pcwszAssemblyIdentity, L".manifest"),
                              "sxs: H1 AssemblyIdentity must not be manifest path");
                    }
                    DeactivateActCtx(0, cookie);
                }
                ReleaseActCtx(hctx);
            }
            DeleteFileW(mpath);
        }
    }
    FreeLibrary(hm);
}

/* ---- 5. adsldp ---- */
static void test_adsldp(void)
{
    IADs_c *ads = NULL;
    CHECK(CoCreateInstance(&CLSID_LDAPNamespace_t, NULL, CLSCTX_INPROC_SERVER, &IID_IADs_t, (void **)&ads) == S_OK && ads,
          "adsldp: CLSID_LDAPNamespace QI IADs");
    if (ads) {
        BSTR s = NULL;
        CHECK(ads->lpVtbl->get_Name(ads, &s) == S_OK && s && wcscmp(s, L"LDAP:") == 0, "adsldp: IADs::get_Name");
        SysFreeString(s); s = NULL;
        CHECK(ads->lpVtbl->get_Class(ads, &s) == S_OK && s && wcscmp(s, L"Namespace") == 0, "adsldp: IADs::get_Class");
        SysFreeString(s); s = NULL;
        VARIANT v; VariantInit(&v);
        BSTR prop = SysAllocString(L"noSuchProp");
        CHECK(ads->lpVtbl->Get(ads, prop, &v) == (HRESULT)0x8000500D, "adsldp: IADs::Get -> E_ADS_PROPERTY_NOT_FOUND");
        SysFreeString(prop);
        /* H5: unmapped REFIID probe */
        IUnknown *bad = NULL;
        CHECK(ads->lpVtbl->QueryInterface(ads, (REFIID)(uintptr_t)0x10, (void **)&bad) == E_INVALIDARG && !bad,
              "adsldp: QI bad REFIID -> E_INVALIDARG");
        ads->lpVtbl->Release(ads);
    }

    IADsOpenDSObject_c *opener = NULL;
    CHECK(CoCreateInstance(&CLSID_LDAPNamespace_t, NULL, CLSCTX_INPROC_SERVER, &IID_IADsOpenDSObject_t, (void **)&opener) == S_OK && opener,
          "adsldp: QI IADsOpenDSObject");
    if (opener) {
        IDispatch *d = NULL;
        BSTR p_ns = SysAllocString(L"LDAP:");
        BSTR p_bad1 = SysAllocString(L"LDAP://");
        BSTR p_bad2 = SysAllocString(L"LDAP://host/rootDSE/invalid");
        BSTR p_rem = SysAllocString(L"LDAP://ldap.example.invalid/rootDSE");
        CHECK(opener->lpVtbl->OpenDSObject(opener, p_ns, NULL, NULL, 0, NULL) == E_POINTER, "adsldp: OpenDSObject NULL out");
        CHECK(opener->lpVtbl->OpenDSObject(opener, p_ns, NULL, NULL, 0, &d) == S_OK && d, "adsldp: OpenDSObject(LDAP:)");
        if (d) { IDispatch_Release(d); d = NULL; }
        CHECK(opener->lpVtbl->OpenDSObject(opener, p_bad1, NULL, NULL, 0, &d) == (HRESULT)0x80005000 && !d, "adsldp: LDAP:// bad pathname");
        CHECK(opener->lpVtbl->OpenDSObject(opener, p_bad2, NULL, NULL, 0, &d) == (HRESULT)0x80005000 && !d, "adsldp: rootDSE/invalid bad pathname");
        CHECK(opener->lpVtbl->OpenDSObject(opener, p_rem, NULL, NULL, 0, &d) == HRESULT_FROM_WIN32(ERROR_DS_SERVER_DOWN) && !d,
              "adsldp: remote host -> ERROR_DS_SERVER_DOWN");
        SysFreeString(p_ns); SysFreeString(p_bad1); SysFreeString(p_bad2); SysFreeString(p_rem);
        opener->lpVtbl->Release(opener);
    }

    IParseDisplayName *pdn = NULL;
    CHECK(CoCreateInstance(&CLSID_LDAP_t, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn) == S_OK && pdn,
          "adsldp: CLSID_LDAP QI IParseDisplayName");
    if (pdn) {
        IMoniker *mk = NULL; ULONG eaten = 0;
        CHECK(IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)L"invalid", &eaten, &mk) == MK_E_SYNTAX && !mk, "adsldp: ParseDisplayName invalid");
        CHECK(IParseDisplayName_ParseDisplayName(pdn, NULL, (LPOLESTR)L"LDAP:", &eaten, &mk) == S_OK && mk && eaten == 5, "adsldp: ParseDisplayName LDAP:");
        if (mk) IMoniker_Release(mk);
        IParseDisplayName_Release(pdn);
    }
}

/* ---- 6. comsvcs ---- */
static void test_comsvcs(void)
{
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc, "comsvcs: CreateBindCtx");
    if (!bc) return;

    IMoniker *mk = NULL;
    ULONG eaten = 0;
    CHECK(MkParseDisplayName(bc, L"new:20d04fe0-3aea-1069-a2d8-08002b30309d", &eaten, &mk) == S_OK && mk && eaten == 40,
          "comsvcs: MkParseDisplayName bare GUID (eaten=%lu)", eaten);
    if (mk) {
        IROTData *rot = NULL;
        CHECK(IMoniker_QueryInterface(mk, &IID_IROTData, (void **)&rot) == S_OK && rot, "comsvcs: QI IROTData");
        if (rot) IROTData_Release(rot);
        IParseDisplayName *pdn = NULL;
        CHECK(IMoniker_QueryInterface(mk, &IID_IParseDisplayName, (void **)&pdn) == E_NOINTERFACE && !pdn,
              "comsvcs: parsed NewMoniker QI IParseDisplayName -> E_NOINTERFACE");
        DWORD hash = 0;
        CHECK(IMoniker_Hash(mk, &hash) == S_OK && hash == 0x20d04fe0u, "comsvcs: Hash=%#lx", hash);
        IUnknown *stg = NULL;
        CHECK(IMoniker_BindToStorage(mk, bc, NULL, &IID_IUnknown, (void **)&stg) == MK_E_NOSTORAGE && !stg, "comsvcs: BindToStorage -> MK_E_NOSTORAGE");
        /* H5: unmapped REFIID probes on NewMoniker */
        CHECK(IMoniker_QueryInterface(mk, (REFIID)(uintptr_t)0x10, (void **)&stg) == E_INVALIDARG && !stg, "comsvcs: NewMoniker QI bad REFIID");
        CHECK(IMoniker_BindToObject(mk, bc, NULL, (REFIID)(uintptr_t)0x10, (void **)&stg) == E_INVALIDARG && !stg, "comsvcs: NewMoniker BindToObject bad REFIID");
        /* L1: GetDisplayName on CLSID-parsed NewMoniker returns new:{GUID} */
        LPOLESTR disp_nm = NULL;
        CHECK(IMoniker_GetDisplayName(mk, bc, NULL, &disp_nm) == S_OK && disp_nm &&
              _wcsicmp(disp_nm, L"new:{20d04fe0-3aea-1069-a2d8-08002b30309d}") == 0,
              "comsvcs: L1 GetDisplayName for CLSID moniker");
        if (disp_nm) CoTaskMemFree(disp_nm);
        IMoniker *inv = NULL;
        CHECK(IMoniker_Inverse(mk, &inv) == S_OK && inv, "comsvcs: Inverse");
        if (inv) {
            DWORD mksys = MKSYS_NONE;
            CHECK(IMoniker_IsSystemMoniker(inv, &mksys) == S_OK && mksys == MKSYS_ANTIMONIKER, "comsvcs: Inverse is AntiMoniker");
            IMoniker_Release(inv);
        }
        ULARGE_INTEGER sz = { 0 };
        CHECK(IMoniker_GetSizeMax(mk, &sz) == S_OK && sz.QuadPart == sizeof(GUID) + 2 * sizeof(DWORD), "comsvcs: GetSizeMax");
        IStream *stm = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
            CHECK(IMoniker_Save(mk, stm, FALSE) == S_OK, "comsvcs: Save");
            HGLOBAL hg = NULL;
            if (GetHGlobalFromStream(stm, &hg) == S_OK && hg) {
                DWORD *p = (DWORD *)GlobalLock(hg);
                CHECK(p && p[0] == 0x20d04fe0u && p[4] == 0 && p[5] == 0, "comsvcs: Save binary layout");
                if (p) GlobalUnlock(hg);
            }
            IStream_Release(stm);
        }
        IMoniker_Release(mk);
    }

    IUnknown *cls_pdn = NULL, *cls_cf = NULL, *cls_pdn2 = NULL;
    CHECK(CoGetClassObject(&CLSID_NewMoniker_t, CLSCTX_INPROC_SERVER, NULL, &IID_IParseDisplayName, (void **)&cls_pdn) == S_OK && cls_pdn,
          "comsvcs: CoGetClassObject(IParseDisplayName)");
    if (cls_pdn) IUnknown_Release(cls_pdn);
    CHECK(CoGetClassObject(&CLSID_NewMoniker_t, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cls_cf) == S_OK && cls_cf,
          "comsvcs: CoGetClassObject(IClassFactory)");
    if (cls_cf) {
        CHECK(IUnknown_QueryInterface(cls_cf, &IID_IParseDisplayName, (void **)&cls_pdn2) == S_OK && cls_pdn2,
              "comsvcs: ClassFactory QI IParseDisplayName");
        if (cls_pdn2) IUnknown_Release(cls_pdn2);
        /* H5: unmapped REFIID probes on NewMonikerClassObj */
        IUnknown *bad = NULL;
        CHECK(IUnknown_QueryInterface(cls_cf, (REFIID)(uintptr_t)0x10, (void **)&bad) == E_INVALIDARG && !bad,
              "comsvcs: NewMonikerClass QI bad REFIID");
        CHECK(IClassFactory_CreateInstance((IClassFactory *)cls_cf, NULL, (REFIID)(uintptr_t)0x10, (void **)&bad) == E_INVALIDARG && !bad,
              "comsvcs: NewMonikerClass CreateInstance bad REFIID");
        IUnknown_Release(cls_cf);
    }
    IBindCtx_Release(bc);
}

/* ---- 7. packager ---- */
static ULONG g_pkg_pos = 0;
static const BYTE g_pkg_blob[] = {
    0x40, 0x00, 0x00, 0x00,
    0x02, 0x00,
    'l','b','l',0,
    'o','r','i','g','.','t','x','t',0,
    0x00, 0x00, 0x03, 0x00,
    0x0d, 0x00, 0x00, 0x00,
    'C',':','\\','p','k','g','6','1','9','.','t','x','t',
    0x05, 0x00, 0x00, 0x00,
    'h','e','l','l','o',
    0x0e, 0x00, 0x00, 0x00,
    'C',0,':',0,'\\',0,'p',0,'k',0,'g',0,'6',0,'1',0,'9',0,'.',0,'t',0,'x',0,'t',0,0,0,
};
static HRESULT WINAPI pkg_stm_qi(IStream *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pkg_stm_ar(IStream *t) { (void)t; return 2; }
static ULONG WINAPI pkg_stm_rl(IStream *t) { (void)t; return 1; }
static HRESULT WINAPI pkg_stm_rd(IStream *t, void *pv, ULONG cb, ULONG *got) {
    (void)t;
    ULONG n = (g_pkg_pos < sizeof(g_pkg_blob)) ? (ULONG)(sizeof(g_pkg_blob) - g_pkg_pos) : 0;
    if (n > cb) n = cb;
    if (n) memcpy(pv, g_pkg_blob + g_pkg_pos, n);
    g_pkg_pos += n;
    if (got) *got = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI pkg_stm_wr(IStream *t, const void *pv, ULONG cb, ULONG *wr) { (void)t; (void)pv; (void)cb; (void)wr; return E_NOTIMPL; }
static const IStreamVtbl g_pkg_stm_vtbl = { pkg_stm_qi, pkg_stm_ar, pkg_stm_rl, pkg_stm_rd, pkg_stm_wr, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
static IStream g_pkg_stm = { (IStreamVtbl *)&g_pkg_stm_vtbl };

static HRESULT WINAPI pkg_stg_qi(IStorage *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI pkg_stg_ar(IStorage *t) { (void)t; return 2; }
static ULONG WINAPI pkg_stg_rl(IStorage *t) { (void)t; return 1; }
static HRESULT WINAPI pkg_stg_cs(IStorage *t, LPCOLESTR n, DWORD m, DWORD r1, DWORD r2, IStream **s) { (void)t; (void)n; (void)m; (void)r1; (void)r2; *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pkg_stg_os(IStorage *t, LPCOLESTR n, void *r1, DWORD m, DWORD r2, IStream **s) {
    (void)t; (void)r1; (void)m; (void)r2;
    if (wcscmp(n, L"\1Ole10Native") != 0) return STG_E_FILENOTFOUND;
    g_pkg_pos = 0;
    *s = &g_pkg_stm;
    return S_OK;
}
static const IStorageVtbl g_pkg_stg_vtbl = { pkg_stg_qi, pkg_stg_ar, pkg_stg_rl, pkg_stg_cs, pkg_stg_os, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
static IStorage g_pkg_stg = { (IStorageVtbl *)&g_pkg_stg_vtbl };

static void test_packager(void)
{
    IOleObject *obj = NULL;
    CHECK(CoCreateInstance(&CLSID_Package_t, NULL, CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER, &IID_IOleObject, (void **)&obj) == S_OK && obj,
          "packager: CLSID_Package");
    if (obj) { IOleObject_Release(obj); obj = NULL; }
    CHECK(CoCreateInstance(&CLSID_Package_Alt_t, NULL, CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER, &IID_IOleObject, (void **)&obj) == S_OK && obj,
          "packager: CLSID_Package_Alt");
    if (!obj) return;
    DWORD st = 0;
    CHECK(IOleObject_GetMiscStatus(obj, DVASPECT_CONTENT, NULL) == E_INVALIDARG, "packager: GetMiscStatus(NULL) -> E_INVALIDARG");
    CHECK(IOleObject_GetMiscStatus(obj, DVASPECT_CONTENT, &st) == S_OK && st == OLEMISC_ONLYICONIC, "packager: GetMiscStatus=%#lx", st);
    IPersistStorage *ps = NULL;
    CHECK(IOleObject_QueryInterface(obj, &IID_IPersistStorage, (void **)&ps) == S_OK && ps, "packager: QI IPersistStorage");
    if (ps) {
        CHECK(IPersistStorage_Load(ps, &g_pkg_stg) == S_OK, "packager: IPersistStorage::Load");
        WCHAR tmp[MAX_PATH] = { 0 };
        DWORD n = GetTempPathW(MAX_PATH, tmp);
        lstrcpyW(tmp + n, L"pkg619.txt");
        HANDLE hf = CreateFileW(tmp, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "packager: extracted temp file exists");
        if (hf != INVALID_HANDLE_VALUE) {
            char buf[16] = { 0 }; DWORD rd = 0;
            CHECK(ReadFile(hf, buf, sizeof(buf), &rd, NULL) && rd == 5 && memcmp(buf, "hello", 5) == 0, "packager: payload contents");
            CloseHandle(hf);
        }
        CHECK(IOleObject_Close(obj, OLECLOSE_NOSAVE) == S_OK, "packager: Close");
        hf = CreateFileW(tmp, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "packager: Close keeps temp file");
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        IPersistStorage_Release(ps);
        IOleObject_Release(obj);
        hf = CreateFileW(tmp, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf == INVALID_HANDLE_VALUE, "packager: Release deletes temp file");
        if (hf != INVALID_HANDLE_VALUE) { CloseHandle(hf); DeleteFileW(tmp); }
    } else {
        IOleObject_Release(obj);
    }
}

/* ---- 8. scrobj ---- */
static void test_scrobj(void)
{
    HMODULE hm = LoadLibraryA("scrobj.dll");
    CHECK(hm != NULL, "scrobj: LoadLibrary");
    if (!hm) return;
    typedef HRESULT (WINAPI *inst_t)(BOOL, LPCWSTR);
    inst_t pDllInstall = (inst_t)(void *)GetProcAddress(hm, "DllInstall");
    CHECK(pDllInstall != NULL, "scrobj: DllInstall");
    if (!pDllInstall) { FreeLibrary(hm); return; }

    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    lstrcpyW(path, dir);
    lstrcatW(path, L"test619.wsc");
    static const char wsc_xml[] =
        "<?xml version=\"1.0\"?>\n"
        "<component>\n"
        "  <registration description=\"Test619 obj\" progid=\"Test619\" version=\"1.0\" classid=\"{61906190-1234-4567-89ab-cdef01234567}\"/>\n"
        "  <public>\n"
        "    <method name=\"DoWork\"/>\n"
        "    <property name=\"Val\"><get/><put/></property>\n"
        "  </public>\n"
        "</component>\n";
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "scrobj: create wsc");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wsc_xml, (DWORD)(sizeof(wsc_xml) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    CHECK(pDllInstall(TRUE, path) == S_OK, "scrobj: DllInstall(TRUE)");
    IClassFactory *cf = NULL;
    CHECK(CoGetClassObject(&CLSID_WscTest619_t, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf) == S_OK && cf,
          "scrobj: CoGetClassObject registered WSC");
    if (cf) {
        IUnknown *unk = NULL;
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&unk) == S_OK && unk, "scrobj: CreateInstance");
        if (unk) {
            IDispatchEx *dex = NULL;
            CHECK(IUnknown_QueryInterface(unk, &IID_IDispatchEx, (void **)&dex) == S_OK && dex, "scrobj: QI IDispatchEx");
            if (dex) {
                DISPID id = -1, id2 = -1;
                BSTR b_ok = SysAllocString(L"DoWork");
                BSTR b_lc = SysAllocString(L"dowork");
                BSTR b_pr = SysAllocString(L"Val");
                CHECK(IDispatchEx_GetDispID(dex, b_ok, fdexNameCaseSensitive, &id) == S_OK && id > 0, "scrobj: GetDispID case-sensitive");
                CHECK(IDispatchEx_GetDispID(dex, b_lc, fdexNameCaseSensitive, &id2) == DISP_E_UNKNOWNNAME, "scrobj: GetDispID mismatch");
                CHECK(IDispatchEx_GetDispID(dex, b_lc, fdexNameCaseInsensitive, &id2) == S_OK && id2 == id, "scrobj: GetDispID case-insensitive");
                DISPPARAMS dp = { 0 }; VARIANT res; VariantInit(&res); EXCEPINFO ei = { 0 };
                CHECK(IDispatchEx_InvokeEx(dex, id, 0, DISPATCH_PROPERTYGET, &dp, &res, &ei, NULL) == DISP_E_MEMBERNOTFOUND,
                      "scrobj: method PROPERTYGET -> DISP_E_MEMBERNOTFOUND");
                CHECK(IDispatchEx_InvokeEx(dex, 0xdead, 0, DISPATCH_METHOD, &dp, &res, &ei, NULL) == DISP_E_MEMBERNOTFOUND,
                      "scrobj: bad dispid -> DISP_E_MEMBERNOTFOUND");
                DISPID pid = -1;
                CHECK(IDispatchEx_GetDispID(dex, b_pr, 0, &pid) == S_OK && pid > 0, "scrobj: GetDispID property");
                VARIANT pv; VariantInit(&pv); pv.vt = VT_I4; pv.lVal = 42;
                dp.cArgs = 1; dp.rgvarg = &pv;
                CHECK(IDispatchEx_InvokeEx(dex, pid, 0, DISPATCH_PROPERTYPUT, &dp, &res, &ei, NULL) == S_OK, "scrobj: prop PUT");
                dp.cArgs = 0; dp.rgvarg = NULL;
                CHECK(IDispatchEx_InvokeEx(dex, pid, 0, DISPATCH_PROPERTYGET, &dp, &res, &ei, NULL) == S_OK &&
                      res.vt == VT_I4 && res.lVal == 42, "scrobj: prop GET");
                /* H2: GetIDsOfNames overflow & n>1, InvokeEx unprobed pdp/rgvarg */
                LPOLESTR nm2[2] = { b_ok, b_lc };
                DISPID ids2[2] = { 0, 0 };
                CHECK(IDispatchEx_GetIDsOfNames(dex, &IID_NULL, nm2, 0x40000001u, 0, ids2) == E_POINTER,
                      "scrobj: H2 GetIDsOfNames n overflow -> E_POINTER");
                CHECK(IDispatchEx_GetIDsOfNames(dex, &IID_NULL, nm2, 2, 0, ids2) == DISP_E_UNKNOWNNAME &&
                      ids2[0] == id && ids2[1] == DISPID_UNKNOWN,
                      "scrobj: H2 GetIDsOfNames n>1 -> DISP_E_UNKNOWNNAME");
                CHECK(IDispatchEx_InvokeEx(dex, pid, 0, DISPATCH_PROPERTYPUT, (DISPPARAMS *)(uintptr_t)0x10, &res, &ei, NULL) == DISP_E_BADPARAMCOUNT,
                      "scrobj: H2 InvokeEx bad pdp");
                dp.cArgs = 1; dp.rgvarg = (VARIANT *)(uintptr_t)0x10;
                CHECK(IDispatchEx_InvokeEx(dex, pid, 0, DISPATCH_PROPERTYPUT, &dp, &res, &ei, NULL) == E_POINTER,
                      "scrobj: H2 InvokeEx bad rgvarg");
                SysFreeString(b_ok); SysFreeString(b_lc); SysFreeString(b_pr);
                IDispatchEx_Release(dex);
            }
            IUnknown_Release(unk);
        }
        IClassFactory_Release(cf);
    }
    CHECK(pDllInstall(FALSE, path) == S_OK, "scrobj: DllInstall(FALSE)");
    HKEY hk = NULL;
    CHECK(RegOpenKeyA(HKEY_CLASSES_ROOT, "CLSID\\{61906190-1234-4567-89ab-cdef01234567}", &hk) == ERROR_FILE_NOT_FOUND,
          "scrobj: uninstalled CLSID key deleted");
    if (hk) RegCloseKey(hk);
    DeleteFileW(path);

    /* H4: malicious .wsc with reserved progid="CLSID" or bogus classid must fail and never wipe HKCR\CLSID */
    WCHAR bad_path[MAX_PATH];
    lstrcpyW(bad_path, dir);
    lstrcatW(bad_path, L"bad619.wsc");
    static const char bad_wsc[] =
        "<component><registration progid=\"CLSID\" classid=\"{61906190-1234-4567-89ab-cdef01234567}\"/></component>";
    hf = CreateFileW(bad_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0; WriteFile(hf, bad_wsc, (DWORD)(sizeof(bad_wsc) - 1), &wr, NULL); CloseHandle(hf);
    }
    CHECK(FAILED(pDllInstall(TRUE, bad_path)), "scrobj: H4 reject reserved progid CLSID on install");
    CHECK(FAILED(pDllInstall(FALSE, bad_path)), "scrobj: H4 reject reserved progid CLSID on uninstall");
    hk = NULL;
    CHECK(RegOpenKeyA(HKEY_CLASSES_ROOT, "CLSID", &hk) == ERROR_SUCCESS && hk, "scrobj: H4 HKCR\\CLSID intact");
    if (hk) RegCloseKey(hk);
    DeleteFileW(bad_path);

    /* M5: comment skipping, quoted '>' & attribute hijack, and file:/// %20 URL decoding */
    WCHAR sp_path[MAX_PATH], sp_url[MAX_PATH + 32];
    lstrcpyW(sp_path, dir);
    lstrcatW(sp_path, L"test 619.wsc");
    static const char m5_wsc[] =
        "<!-- <registration classid=\"{00000000-0000-0000-0000-000000000000}\"/> -->\n"
        "<component>\n"
        "  <registrationFoo classid=\"{11111111-1111-1111-1111-111111111111}\"/>\n"
        "  <registration description=\"a > b classid='{22222222-2222-2222-2222-222222222222}'\" "
        "progid=\"Test619M5\" classid=\"{61906190-1234-4567-89ab-cdef01234567}\"/>\n"
        "  <public><method name=\"M5Ok\"/></public>\n"
        "</component>\n";
    hf = CreateFileW(sp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0; WriteFile(hf, m5_wsc, (DWORD)(sizeof(m5_wsc) - 1), &wr, NULL); CloseHandle(hf);
    }
    lstrcpyW(sp_url, L"file:///");
    lstrcatW(sp_url, dir);
    lstrcatW(sp_url, L"test%20619.wsc");
    CHECK(pDllInstall(TRUE, sp_url) == S_OK, "scrobj: M5 file:/// %%20 & comment/quote XML");
    CHECK(pDllInstall(FALSE, sp_url) == S_OK, "scrobj: M5 uninstall");
    DeleteFileW(sp_path);

    FreeLibrary(hm);
}

/* ---- 9. wshom.ocx ---- */
static void check_pci_and_ti(IDispatch *disp, const GUID *expect, const char *label)
{
    IProvideClassInfo *pci = NULL;
    CHECK(IDispatch_QueryInterface(disp, &IID_IProvideClassInfo, (void **)&pci) == S_OK && pci, "%s: QI IProvideClassInfo", label);
    if (pci) {
        ITypeInfo *ti = NULL;
        CHECK(IProvideClassInfo_GetClassInfo(pci, &ti) == S_OK && ti, "%s: GetClassInfo", label);
        if (ti) {
            TYPEATTR *ta = NULL;
            CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta && IsEqualGUID(&ta->guid, expect), "%s: ClassInfo GUID", label);
            if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
            ITypeInfo_Release(ti);
        }
        IProvideClassInfo_Release(pci);
    }
    ITypeInfo *ti = NULL;
    CHECK(IDispatch_GetTypeInfo(disp, 1, 0, &ti) == DISP_E_BADINDEX && !ti, "%s: GetTypeInfo(1) -> DISP_E_BADINDEX", label);
    CHECK(IDispatch_GetTypeInfo(disp, 0, 0, &ti) == S_OK && ti, "%s: GetTypeInfo(0)", label);
    if (ti) {
        TYPEATTR *ta = NULL;
        CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta && IsEqualGUID(&ta->guid, expect) && ta->typekind == TKIND_DISPATCH,
              "%s: TypeInfo GUID & TKIND_DISPATCH", label);
        if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
        ITypeInfo_Release(ti);
    }
}

static void test_wshom(void)
{
    IWshShell3_c *sh = NULL;
    CHECK(CoCreateInstance(&CLSID_WshShell_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWshShell3_t, (void **)&sh) == S_OK && sh, "wshom: WshShell");
    if (sh) {
        check_pci_and_ti((IDispatch *)sh, &IID_IWshShell3_t, "WshShell");
        IDispatch *coll = NULL;
        CHECK(sh->lpVtbl->get_SpecialFolders(sh, &coll) == S_OK && coll, "wshom: SpecialFolders");
        if (coll) { check_pci_and_ti(coll, &IID_IWshCollection_t, "WshCollection"); IDispatch_Release(coll); }
        BSTR lnk = SysAllocString(L"t619.lnk");
        IDispatch *sc = NULL;
        CHECK(sh->lpVtbl->CreateShortcut(sh, lnk, &sc) == S_OK && sc, "wshom: CreateShortcut");
        SysFreeString(lnk);
        if (sc) { check_pci_and_ti(sc, &IID_IWshShortcut_t, "WshShortcut"); IDispatch_Release(sc); }
        VARIANT v; VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"PROCESS");
        IWshEnv_c *env = NULL;
        CHECK(sh->lpVtbl->get_Environment(sh, &v, &env) == S_OK && env, "wshom: Environment");
        VariantClear(&v);
        if (env) {
            check_pci_and_ti((IDispatch *)env, &IID_IWshEnvironment_t, "WshEnvironment");
            CHECK(env->lpVtbl->get_Item(env, NULL, NULL) == E_POINTER, "wshom: env get_Item(NULL, NULL) -> E_POINTER");
            BSTR val = (BSTR)1;
            CHECK(env->lpVtbl->get_Item(env, NULL, &val) == S_OK && val && val[0] == 0, "wshom: env get_Item(NULL) -> empty BSTR");
            SysFreeString(val);
            env->lpVtbl->Release(env);
        }
        sh->lpVtbl->Release(sh);
    }
    IDispatch *nw = NULL;
    CHECK(CoCreateInstance(&CLSID_WshNetwork_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&nw) == S_OK && nw, "wshom: WshNetwork");
    if (nw) { check_pci_and_ti(nw, &IID_IWshNetwork2_t, "WshNetwork"); IDispatch_Release(nw); }
}

/* ---- 10. msscript.ocx ---- */
typedef struct { IUnknown iface; LONG refs; } SiteRef_c;
static HRESULT WINAPI siteref_qi(IUnknown *t, REFIID r, void **p) { (void)t; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI siteref_ar(IUnknown *t) { return (ULONG)InterlockedIncrement(&((SiteRef_c *)t)->refs); }
static ULONG WINAPI siteref_rl(IUnknown *t) { return (ULONG)InterlockedDecrement(&((SiteRef_c *)t)->refs); }
static const IUnknownVtbl g_siteref_vtbl = { siteref_qi, siteref_ar, siteref_rl };

static void test_msscript(void)
{
    IScriptCtrl_c *sc = NULL;
#ifdef _WIN64
    /* Win11 26100 (sweep101 msscript / d1_dll:7): msscript.ocx is 32-bit WOW64-only */
    CHECK(CoCreateInstance(&CLSID_ScriptControl_t, NULL, CLSCTX_INPROC_SERVER, &IID_IScriptControl_t, (void **)&sc) == REGDB_E_CLASSNOTREG && !sc,
          "msscript: ScriptControl absent on x64");
    return;
#else
    CHECK(CoCreateInstance(&CLSID_ScriptControl_t, NULL, CLSCTX_INPROC_SERVER, &IID_IScriptControl_t, (void **)&sc) == S_OK && sc,
          "msscript: ScriptControl");
#endif
    if (!sc) return;

    SiteRef_c site = { { (IUnknownVtbl *)&g_siteref_vtbl }, 1 };
    IOleObject *oo = NULL;
    CHECK(sc->lpVtbl->QueryInterface(sc, &IID_IOleObject, (void **)&oo) == S_OK && oo, "msscript: QI IOleObject");
    if (oo) {
        DWORD st = 0;
        CHECK(IOleObject_GetMiscStatus(oo, DVASPECT_CONTENT, &st) == S_OK && st != 0, "msscript: GetMiscStatus");
        SIZEL ext = { 0, 0 };
        CHECK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, &ext) == S_OK && ext.cx > 0 && ext.cy > 0, "msscript: GetExtent content");
        CHECK(IOleObject_GetExtent(oo, DVASPECT_THUMBNAIL, &ext) == DV_E_DVASPECT, "msscript: GetExtent thumbnail -> DV_E_DVASPECT");
        /* H3: SetClientSite / GetClientSite refcount roundtrip via GuestRef */
        IOleClientSite *got_site = NULL;
        CHECK(IOleObject_SetClientSite(oo, (IOleClientSite *)&site.iface) == S_OK && site.refs == 2, "msscript: H3 SetClientSite");
        CHECK(IOleObject_GetClientSite(oo, &got_site) == S_OK && got_site == (IOleClientSite *)&site.iface && site.refs == 3, "msscript: H3 GetClientSite");
        if (got_site) IUnknown_Release((IUnknown *)got_site);
        CHECK(IOleObject_SetClientSite(oo, NULL) == S_OK && site.refs == 1, "msscript: H3 clear ClientSite");
        IOleObject_Release(oo);
    }
    IPersistStreamInit *psi = NULL;
    CHECK(sc->lpVtbl->QueryInterface(sc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi, "msscript: QI IPersistStreamInit");
    if (psi) IPersistStreamInit_Release(psi);

    IOleControl *oc = NULL;
    CHECK(sc->lpVtbl->QueryInterface(sc, &IID_IOleControl, (void **)&oc) == S_OK && oc, "msscript: QI IOleControl");
    if (oc) {
        CONTROLINFO ci;
        memset(&ci, 0xab, sizeof(ci));
        ci.cb = sizeof(ci);
        CHECK(IOleControl_GetControlInfo(oc, &ci) == S_OK && ci.hAccel == NULL && ci.cAccel == 0 && ci.dwFlags == 0xabababab,
              "msscript: GetControlInfo preserves dwFlags");
        IOleControl_Release(oc);
    }

    IConnectionPointContainer *cpc = NULL;
    CHECK(sc->lpVtbl->QueryInterface(sc, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "msscript: QI CPC");
    if (cpc) {
        IConnectionPoint *cp = NULL;
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IPropertyNotifySink, &cp) == S_OK && cp, "msscript: FindCP PropertyNotifySink");
        if (cp) {
            IID g;
            CHECK(IConnectionPoint_GetConnectionInterface(cp, &g) == S_OK && IsEqualGUID(&g, &IID_IPropertyNotifySink), "msscript: CP iid");
            IConnectionPoint_Release(cp); cp = NULL;
        }
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &DIID_DScriptControlSource_t, &cp) == S_OK && cp, "msscript: FindCP ScriptControlSource");
        if (cp) { IConnectionPoint_Release(cp); cp = NULL; }
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_OuterTest619_t, &cp) == CONNECT_E_NOCONNECTION && !cp, "msscript: FindCP unknown");
        /* H5: unmapped REFIID probe */
        CHECK(IConnectionPointContainer_FindConnectionPoint(cpc, (REFIID)(uintptr_t)0x10, &cp) == E_INVALIDARG && !cp, "msscript: H5 FindCP bad REFIID");
        IConnectionPointContainer_Release(cpc);
    }

    IQuickActivate *qa = NULL;
    CHECK(sc->lpVtbl->QueryInterface(sc, &IID_IQuickActivate, (void **)&qa) == S_OK && qa, "msscript: QI IQuickActivate");
    if (qa) {
        /* M6: no S_OK with uninit QACONTROL. NULL for one or both: E_UNEXPECTED (Windows 11 26100, run 17 script.ScriptControl) */
        QACONTAINER qct = { sizeof qct };
        QACONTROL qcl = { sizeof qcl };
        CHECK(IQuickActivate_QuickActivate(qa, NULL, NULL) == E_UNEXPECTED, "msscript: M6 QuickActivate(NULL, NULL)");
        CHECK(IQuickActivate_QuickActivate(qa, &qct, NULL) == E_UNEXPECTED, "msscript: M6 QuickActivate(container, NULL)");
        CHECK(IQuickActivate_QuickActivate(qa, NULL, &qcl) == E_UNEXPECTED, "msscript: M6 QuickActivate(NULL, control)");
        CHECK(IQuickActivate_QuickActivate(qa, &qct, &qcl) == S_OK, "msscript: M6 QuickActivate(empty structures)");
        IQuickActivate_Release(qa);
    }

    IViewObjectEx *vo = NULL;
    CHECK(sc->lpVtbl->QueryInterface(sc, &IID_IViewObjectEx, (void **)&vo) == S_OK && vo, "msscript: QI IViewObjectEx");
    if (vo) {
        DWORD vs = 0;
        CHECK(IViewObjectEx_GetViewStatus(vo, &vs) == S_OK && vs == VIEWSTATUS_OPAQUE, "msscript: GetViewStatus");
        CHECK(IViewObjectEx_SetAdvise(vo, DVASPECT_CONTENT, 0, NULL) == S_OK, "msscript: SetAdvise content");
        CHECK(IViewObjectEx_SetAdvise(vo, DVASPECT_ICON, 0, NULL) == DV_E_DVASPECT, "msscript: SetAdvise icon -> DV_E_DVASPECT");
        /* H3: GetAdvise pointer probe & ref roundtrip */
        CHECK(IViewObjectEx_GetAdvise(vo, NULL, NULL, (IAdviseSink **)(uintptr_t)0x10) == E_POINTER, "msscript: H3 GetAdvise bad out");
        IViewObjectEx_Release(vo);
    }

    IPointerInactive *pi = NULL;
    CHECK(sc->lpVtbl->QueryInterface(sc, &IID_IPointerInactive, (void **)&pi) == S_OK && pi, "msscript: QI IPointerInactive");
    if (pi) {
        DWORD pol = 99;
        CHECK(IPointerInactive_GetActivationPolicy(pi, &pol) == S_OK && pol == 0, "msscript: GetActivationPolicy");
        IPointerInactive_Release(pi);
    }

    BSTR lang = (BSTR)1;
    CHECK(sc->lpVtbl->get_Language(sc, &lang) == S_OK && lang == NULL, "msscript: initial Language is NULL");
    IScriptModColl_c *mods = NULL;
    CHECK(sc->lpVtbl->get_Modules(sc, &mods) == E_FAIL && !mods, "msscript: get_Modules before Language -> E_FAIL");
    lang = SysAllocString(L"VBScript");
    CHECK(sc->lpVtbl->put_Language(sc, lang) == S_OK, "msscript: put_Language");
    SysFreeString(lang);
    CHECK(sc->lpVtbl->get_Modules(sc, &mods) == S_OK && mods, "msscript: get_Modules after Language");
    if (mods) {
        LONG cnt = 0;
        CHECK(mods->lpVtbl->get_Count(mods, &cnt) == S_OK && cnt == 1, "msscript: default Global module count=%ld", cnt);
        VARIANT ve; VariantInit(&ve);
        BSTR mn = SysAllocString(L"Mod619");
        IDispatch *m = NULL;
        CHECK(mods->lpVtbl->Add(mods, mn, &ve, NULL) == E_POINTER, "msscript: Modules::Add(NULL out) -> E_POINTER");
        CHECK(mods->lpVtbl->Add(mods, mn, &ve, &m) == E_INVALIDARG, "msscript: Modules::Add(VT_EMPTY) -> E_INVALIDARG");
        ve.vt = VT_DISPATCH; ve.pdispVal = NULL;
        CHECK(mods->lpVtbl->Add(mods, mn, &ve, &m) == S_OK && m, "msscript: Modules::Add valid");
        if (m) { IDispatch_Release(m); m = NULL; }
        CHECK(mods->lpVtbl->Add(mods, mn, &ve, &m) == E_INVALIDARG && !m, "msscript: Modules::Add duplicate -> E_INVALIDARG");
        SysFreeString(mn);
        mods->lpVtbl->Release(mods);
    }
    sc->lpVtbl->Release(sc);
}

/* ---- 11. itss aggregation ---- */
static int g_outer_qi_hits = 0;
static HRESULT WINAPI outer_qi(IUnknown *t, REFIID r, void **p) {
    (void)t;
    if (IsEqualGUID(r, &IID_OuterTest619_t)) { g_outer_qi_hits++; *p = (void *)(uintptr_t)0xdeadbeef; return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI outer_ar(IUnknown *t) { (void)t; return 2; }
static ULONG WINAPI outer_rl(IUnknown *t) { (void)t; return 1; }
static const IUnknownVtbl g_outer_vtbl = { outer_qi, outer_ar, outer_rl };

static void test_itss(void)
{
    IUnknown outer = { (IUnknownVtbl *)&g_outer_vtbl };
    IClassFactory *cf = NULL;
    CHECK(CoGetClassObject(&CLSID_ITSProtocol_t, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf) == S_OK && cf,
          "itss: CoGetClassObject");
    if (!cf) return;
    IUnknown *unk = NULL, *proto = NULL, *deleg = NULL;
    CHECK(IClassFactory_CreateInstance(cf, &outer, &IID_IUnknown, (void **)&unk) == S_OK && unk, "itss: aggregated CreateInstance(IUnknown)");
    if (unk) {
        CHECK(IUnknown_QueryInterface(unk, &IID_IInternetProtocol_t, (void **)&proto) == S_OK && proto, "itss: inner QI IInternetProtocol");
        if (proto) {
            g_outer_qi_hits = 0;
            CHECK(IUnknown_QueryInterface(proto, &IID_OuterTest619_t, (void **)&deleg) == S_OK &&
                  deleg == (IUnknown *)(uintptr_t)0xdeadbeef && g_outer_qi_hits == 1, "itss: outer QI delegation");
            IUnknown_Release(proto);
        }
        IUnknown_Release(unk);
    }
    unk = (IUnknown *)(uintptr_t)0x1234;
    CHECK(IClassFactory_CreateInstance(cf, &outer, &IID_IInternetProtocol_t, (void **)&unk) == CLASS_E_NOAGGREGATION && !unk,
          "itss: aggregated non-IUnknown -> CLASS_E_NOAGGREGATION");
    /* M4: unprobed outer pointer */
    CHECK(IClassFactory_CreateInstance(cf, (IUnknown *)(uintptr_t)0x10, &IID_IUnknown, (void **)&unk) == E_INVALIDARG && !unk,
          "itss: M4 bad outer -> E_INVALIDARG");
    IClassFactory_Release(cf);
}

/* ---- 12. wintrust ---- */
static void test_wintrust(void)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtd;
    WINTRUST_FILE_INFO fi;
    WINTRUST_SIGNATURE_SETTINGS ss;
    WCHAR empty_path[MAX_PATH], dir[MAX_PATH];

    GetTempPathW(MAX_PATH, dir);
    lstrcpyW(empty_path, dir);
    lstrcatW(empty_path, L"empty619.bin");
    HANDLE hf = CreateFileW(empty_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    memset(&wtd, 0, sizeof(wtd));
    memset(&fi, 0, sizeof(fi));
    memset(&ss, 0, sizeof(ss));
    ss.cbStruct = sizeof(ss);
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = empty_path;
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fi;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.pSignatureSettings = &ss;

    SetLastError(0xdeadbeef);
    LONG r = WinVerifyTrustEx(INVALID_HANDLE_VALUE, &action, &wtd);
    CHECK(r == TRUST_E_SUBJECT_FORM_UNKNOWN && (LONG)GetLastError() == TRUST_E_SUBJECT_FORM_UNKNOWN,
          "wintrust: empty file r=%#lx gle=%#lx", r, GetLastError());
    CRYPT_PROVIDER_DATA *pd = WTHelperProvDataFromStateData(wtd.hWVTStateData);
    CHECK(pd != NULL && pd == (CRYPT_PROVIDER_DATA *)wtd.hWVTStateData, "wintrust: hWVTStateData == pd");
    if (pd) {
        CHECK(pd->hWndParent == INVALID_HANDLE_VALUE, "wintrust: hWndParent=INVALID_HANDLE_VALUE");
        void *const *tail = (void *const *)((const BYTE *)pd + sizeof(CRYPT_PROVIDER_DATA));
        CHECK(pd->cbStruct == sizeof(CRYPT_PROVIDER_DATA) + 2 * sizeof(void *) && tail[1] == &ss,
              "wintrust: Win8+ cbStruct & pSigSettings preserved");
    }
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    SetLastError(0xdeadbeef);
    CHECK(WinVerifyTrust(INVALID_HANDLE_VALUE, &action, &wtd) == 0 && GetLastError() == 0xdeadbeef && wtd.hWVTStateData == NULL,
          "wintrust: CLOSE preserves LastError and clears hWVTStateData");
    DeleteFileW(empty_path);

    /* Missing file with NULL hwnd */
    fi.pcwszFilePath = L"C:\\no_such_file_wave_619.exe";
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.hWVTStateData = NULL;
    SetLastError(0xdeadbeef);
    r = WinVerifyTrustEx(NULL, &action, &wtd);
    CHECK(r == (LONG)CRYPT_E_FILE_ERROR && (LONG)GetLastError() == (LONG)CRYPT_E_FILE_ERROR,
          "wintrust: missing file r=%#lx gle=%#lx", r, GetLastError());
    pd = WTHelperProvDataFromStateData(wtd.hWVTStateData);
    CHECK(pd != NULL && pd->hWndParent == NULL, "wintrust: missing file still yields prov_data with hWndParent=NULL");
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    CHECK(WinVerifyTrust(NULL, &action, &wtd) == 0 && wtd.hWVTStateData == NULL, "wintrust: CLOSE missing file");

    /* M1: unprobed action pointer must not crash on WTD_STATEACTION_VERIFY error path */
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.hWVTStateData = NULL;
    r = WinVerifyTrustEx(NULL, (GUID *)(uintptr_t)0x10, &wtd);
    CHECK(r == (LONG)TRUST_E_PROVIDER_UNKNOWN, "wintrust: M1 bad action ptr does not crash r=%#lx", r);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    CHECK(WinVerifyTrust(NULL, &action, &wtd) == 0 && wtd.hWVTStateData == NULL, "wintrust: M1 CLOSE after bad action");
}

int main(void)
{
    CoInitialize(NULL);
    test_taskschd();
    test_wbemdisp();
    test_wmiutils();
    test_sxs();
    test_adsldp();
    test_comsvcs();
    test_packager();
    test_scrobj();
    test_wshom();
    test_msscript();
    test_itss();
    test_wintrust();
    CoUninitialize();
    if (g_failures) {
        fprintf(stderr, "COM_TASK_WMI_619 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("COM_TASK_WMI_619 OK\n");
    return 0;
}
