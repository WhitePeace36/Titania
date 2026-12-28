#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <propsys.h>
#include <shellapi.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* Explicit GUID definitions so test links cleanly across MinGW versions */
static const GUID kCLSID_InMemoryPropertyStore = { 0x9a02e012, 0x6303, 0x4e1e, { 0xb9, 0xa1, 0x63, 0x0f, 0x80, 0x25, 0x92, 0xc5 } };
static const GUID kCLSID_PropertySystem        = { 0xb8967f85, 0x58ae, 0x4f46, { 0x9f, 0xb2, 0x5d, 0x79, 0x04, 0x79, 0x8f, 0x4b } };
static const GUID kCLSID_ProgressDialog        = { 0xf8383852, 0xfcd3, 0x11d1, { 0xa6, 0xb9, 0x00, 0x60, 0x97, 0xdf, 0x5b, 0xd4 } };
static const GUID kCLSID_FileOperation         = { 0x3ad05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09 } };
static const GUID kCLSID_AppActivationManager  = { 0x45ba127d, 0x10a8, 0x46ea, { 0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c } };
static const GUID kCLSID_QueryCancelAutoPlay   = { 0x331f1768, 0x05a9, 0x4ddd, { 0xb8, 0x6e, 0xda, 0xe3, 0x4d, 0xdc, 0x99, 0x8a } };
static const GUID kCLSID_TxtPreviewHandler     = { 0x1531d583, 0x8375, 0x4d3f, { 0xb5, 0xfb, 0xd2, 0x3b, 0xbd, 0x16, 0x9f, 0x22 } };
static const GUID kCLSID_ExplorerBrowser       = { 0x71f96385, 0xddd6, 0x48d3, { 0xa0, 0xc1, 0xae, 0x06, 0xe8, 0xb0, 0x55, 0xfb } };
static const GUID kCLSID_ShellBrowserWindow    = { 0xc08afd90, 0xf2a1, 0x11d1, { 0x84, 0x55, 0x00, 0xa0, 0xc9, 0x1f, 0x38, 0x80 } };
static const GUID kCLSID_NamespaceTreeControl  = { 0xae054212, 0x3535, 0x4430, { 0x83, 0xed, 0xd5, 0x01, 0xaa, 0x66, 0x80, 0xe6 } };
static const GUID kCLSID_EnumerableObjColl     = { 0x2d3468c1, 0x36a7, 0x43b6, { 0xac, 0x24, 0xd3, 0xf0, 0x2f, 0xd9, 0x60, 0x7a } };
static const GUID kCLSID_SearchAssistantOC     = { 0xb45ff030, 0x4447, 0x11d2, { 0x85, 0xde, 0x00, 0xc0, 0x4f, 0xa3, 0x5c, 0x89 } };
static const GUID kCLSID_InternetShortcut      = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8 } };
static const GUID kCLSID_URLSearchHook         = { 0xcfbfae00, 0x17a6, 0x11d0, { 0x99, 0xcb, 0x00, 0xc0, 0x4f, 0xd6, 0x44, 0x97 } };
static const GUID kCLSID_ShellLink             = { 0x00021401, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCLSID_FileOpenDialog        = { 0xdc1c5a9c, 0xe88a, 0x4dde, { 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7 } };

static const GUID kIID_IPersistSerializedPropStorage2 = { 0x77effa68, 0x4f98, 0x4366, { 0xba, 0x72, 0x57, 0x3b, 0x3d, 0x88, 0x05, 0x71 } };
static const GUID kIID_IPropertyStoreCapabilities     = { 0xc8e2d566, 0x186e, 0x4d49, { 0xbf, 0x41, 0x69, 0x09, 0xea, 0xd5, 0x6a, 0xcc } };
static const GUID kIID_IInitializeWithFile            = { 0xb7d14566, 0x0509, 0x4cce, { 0xa7, 0x1f, 0x0a, 0x55, 0x42, 0x33, 0xbd, 0x9b } };
static const GUID kIID_IInitializeWithStream          = { 0xb824b49d, 0x22ac, 0x4161, { 0xac, 0x8a, 0x99, 0x16, 0xe8, 0xfa, 0x3f, 0x7f } };
static const GUID kIID_IPropertyStoreFactory          = { 0xbc110b6d, 0x57e8, 0x4148, { 0xa9, 0xc6, 0x91, 0x01, 0x5a, 0xb2, 0xf3, 0xa5 } };
static const GUID kIID_IDelayedPropertyStoreFactory   = { 0x40d4577f, 0xe237, 0x4bdb, { 0xbd, 0x69, 0x58, 0xf0, 0x89, 0x43, 0x1b, 0x6a } };
static const GUID kIID_IPropertyEnumType              = { 0x11e1fbf9, 0x2d56, 0x4a6b, { 0x8d, 0xb3, 0x7c, 0xd1, 0x93, 0xa4, 0x71, 0xf2 } };
static const GUID kIID_IPropertyEnumType2             = { 0x9b6e051c, 0x5ddd, 0x4321, { 0x90, 0x70, 0xfe, 0x2a, 0xcb, 0x55, 0xe7, 0x94 } };
static const GUID kIID_IPropertyEnumTypeList          = { 0xa99400f4, 0x3d84, 0x4557, { 0x94, 0xba, 0x12, 0x42, 0xfb, 0x2c, 0xc9, 0xa6 } };
static const GUID kIID_IPropertyDescriptionSearchInfo = { 0x078f91bd, 0x29a2, 0x440f, { 0x92, 0x4e, 0x46, 0xa2, 0x91, 0x52, 0x45, 0x20 } };
static const GUID kIID_IPropertyDescriptionAliasInfo  = { 0xf67104fc, 0x2af9, 0x46fd, { 0xb3, 0x2d, 0x24, 0x3c, 0x14, 0x04, 0xf3, 0xd1 } };
static const GUID kIID_IPropertyDescriptionRelated    = { 0x507393f4, 0x2a3d, 0x4a60, { 0xb5, 0x9e, 0xd9, 0xc7, 0x57, 0x16, 0xc2, 0xdd } };
static const GUID kIID_IPropertySystemChangeNotify    = { 0xfa955fd9, 0x38be, 0x4879, { 0xa6, 0xce, 0x82, 0x4c, 0xf5, 0x2d, 0x60, 0x9f } };
static const GUID kIID_ICreateObject                  = { 0x75121952, 0xe0d0, 0x43e5, { 0x93, 0x80, 0x1d, 0x80, 0x48, 0x3a, 0xcf, 0x72 } };
static const GUID kIID_IOperationsProgressDialog      = { 0x0c9fb851, 0xe5c9, 0x43eb, { 0xa3, 0x70, 0xf0, 0x67, 0x7b, 0x13, 0x87, 0x4c } };
static const GUID kIID_IApplicationActivationManager  = { 0x2e941141, 0x7f97, 0x4756, { 0xba, 0x1d, 0x9d, 0xec, 0xde, 0x89, 0x4a, 0x3d } };
static const GUID kIID_IQueryCancelAutoPlay           = { 0xddefe873, 0x6997, 0x4e68, { 0xbe, 0x26, 0x39, 0xb6, 0x33, 0xad, 0xbe, 0x12 } };
static const GUID kIID_INewWindowManager              = { 0xd2bc4c84, 0x3f72, 0x4a52, { 0xa6, 0x04, 0x7b, 0xcb, 0xf3, 0x98, 0x2c, 0xbb } };
static const GUID kIID_IEnumObjects                   = { 0x2c1c7e2e, 0x2d0e, 0x4059, { 0x83, 0x1e, 0x1e, 0x6f, 0x82, 0x33, 0x5c, 0x2e } };
static const GUID kIID_IDockingWindow                 = { 0x012dd920, 0x7b26, 0x11d0, { 0x8c, 0xa9, 0x00, 0xa0, 0xc9, 0x2d, 0xbf, 0xe8 } };
static const GUID kIID_IDockingWindowFrame            = { 0x47d2657a, 0x7b27, 0x11d0, { 0x8c, 0xa9, 0x00, 0xa0, 0xc9, 0x2d, 0xbf, 0xe8 } };
static const GUID kIID_IPreviewHandler                = { 0x8895b1c6, 0xb41f, 0x4c1c, { 0xa5, 0x62, 0x0d, 0x56, 0x42, 0x50, 0x83, 0x6f } };
static const GUID kIID_IPreviewHandlerVisuals         = { 0x196bf9a5, 0xb346, 0x4ef0, { 0xaa, 0x1e, 0x5d, 0xcd, 0xb7, 0x67, 0x68, 0xb1 } };
static const GUID kIID_IPreviewHandlerFrame           = { 0xfec87aaf, 0x35f9, 0x447a, { 0xad, 0xb7, 0x20, 0x23, 0x44, 0x91, 0x40, 0x1a } };
static const GUID kIID_ISearchContext                 = { 0x09f656a2, 0x41af, 0x480c, { 0x88, 0xf7, 0x16, 0xcc, 0x0d, 0x16, 0x46, 0x15 } };
static const GUID kIID_IURLSearchHook                 = { 0xac60f6a0, 0x0fd9, 0x11d0, { 0x99, 0xcb, 0x00, 0xc0, 0x4f, 0xd6, 0x44, 0x97 } };
static const GUID kIID_IURLSearchHook2                = { 0x5ee44da4, 0x6d32, 0x46e3, { 0x86, 0xbc, 0x07, 0x54, 0x0d, 0xed, 0xd0, 0xe0 } };
static const GUID kIID_INewShortcutHookA              = { 0x000214e1, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_INewShortcutHookW              = { 0x000214f7, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IExtractIconA                  = { 0x000214eb, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IShellIcon                     = { 0x000214e5, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IEnumExtraSearch               = { 0x0e700be1, 0x9db6, 0x11d1, { 0xa1, 0xce, 0x00, 0xc0, 0x4f, 0xd7, 0x5d, 0x13 } };
static const GUID kIID_IItemNameLimits                = { 0x1df0d7f1, 0xb267, 0x4d28, { 0x8b, 0x10, 0x12, 0xe2, 0x32, 0x02, 0xa5, 0xc4 } };
static const GUID kIID_IShellView3                    = { 0xec39fa88, 0xf8af, 0x41c5, { 0x84, 0x21, 0x38, 0xbe, 0xd2, 0x8f, 0x46, 0x73 } };
static const GUID kIID_IShellChangeNotify             = { 0xd82be2b1, 0x5764, 0x11d0, { 0xa9, 0x6e, 0x00, 0xc0, 0x4f, 0xd7, 0x05, 0xa2 } };
static const GUID kIID_IAssocHandlerInvoker           = { 0x92218cab, 0xecaa, 0x4335, { 0x81, 0x33, 0x80, 0x7f, 0xd2, 0x34, 0xc2, 0xee } };
static const GUID kIID_IResolveShellLink              = { 0x5cd52983, 0x9449, 0x11d2, { 0x96, 0x3a, 0x00, 0xc0, 0x4f, 0x79, 0xad, 0xf0 } };
static const GUID kIID_IContextMenuCB                 = { 0x3409e930, 0x5a39, 0x11d1, { 0x83, 0xfa, 0x00, 0xa0, 0xc9, 0x0d, 0xc8, 0x49 } };
static const GUID kIID_IFileDialogEvents              = { 0x973510db, 0x7d7f, 0x452b, { 0x89, 0x75, 0x74, 0xa8, 0x58, 0x28, 0xd3, 0x54 } };
static const GUID kIID_IFileDialogControlEvents       = { 0x36116642, 0xd713, 0x4b97, { 0x9b, 0x83, 0x74, 0x84, 0xa9, 0xd0, 0x04, 0x33 } };
static const GUID kIID_IShellItemFilter               = { 0x2659b475, 0xeeb8, 0x48b7, { 0x8f, 0x07, 0xb3, 0x78, 0x81, 0x0f, 0x48, 0xcf } };
static const GUID kIID_ITransferAdviseSink            = { 0xd594d0d8, 0x8da7, 0x457b, { 0xb3, 0xb4, 0xce, 0x5d, 0xba, 0xac, 0x0b, 0x88 } };
static const GUID kIID_ITransferSource                = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e, 0x29, 0xd0, 0x9f, 0x93, 0x53, 0xe1, 0x08 } };
static const GUID kIID_INameSpaceTreeControlDropHdlr  = { 0xf9c665d6, 0xc2f2, 0x4c19, { 0xbf, 0x33, 0x83, 0x22, 0xd7, 0x35, 0x2f, 0x51 } };
static const GUID kBHID_Transfer                      = { 0x5d080304, 0xfe2c, 0x48fc, { 0x84, 0xce, 0xcf, 0x62, 0x0b, 0x0f, 0x3c, 0x53 } };

/* ---- Custom C COM interfaces not always present in older MinGW headers ---- */

typedef struct IPropSysChangeNotifyC IPropSysChangeNotifyC;
typedef struct IPropSysChangeNotifyCVtbl {
    HRESULT (WINAPI *QueryInterface)(IPropSysChangeNotifyC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IPropSysChangeNotifyC *);
    ULONG (WINAPI *Release)(IPropSysChangeNotifyC *);
    HRESULT (WINAPI *SchemaRefreshed)(IPropSysChangeNotifyC *);
} IPropSysChangeNotifyCVtbl;
struct IPropSysChangeNotifyC { const IPropSysChangeNotifyCVtbl *lpVtbl; };

typedef struct ISearchContextC ISearchContextC;
typedef struct ISearchContextCVtbl {
    HRESULT (WINAPI *QueryInterface)(ISearchContextC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ISearchContextC *);
    ULONG (WINAPI *Release)(ISearchContextC *);
    HRESULT (WINAPI *GetSearchUrl)(ISearchContextC *, BSTR *);
    HRESULT (WINAPI *GetSearchText)(ISearchContextC *, BSTR *);
    HRESULT (WINAPI *GetSearchStyle)(ISearchContextC *, DWORD *);
} ISearchContextCVtbl;
struct ISearchContextC { const ISearchContextCVtbl *lpVtbl; };

typedef struct IURLSearchHook2C IURLSearchHook2C;
typedef struct IURLSearchHook2CVtbl {
    HRESULT (WINAPI *QueryInterface)(IURLSearchHook2C *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IURLSearchHook2C *);
    ULONG (WINAPI *Release)(IURLSearchHook2C *);
    HRESULT (WINAPI *Translate)(IURLSearchHook2C *, LPWSTR, DWORD);
    HRESULT (WINAPI *TranslateWithSearchContext)(IURLSearchHook2C *, LPWSTR, DWORD, ISearchContextC *);
} IURLSearchHook2CVtbl;
struct IURLSearchHook2C { const IURLSearchHook2CVtbl *lpVtbl; };

typedef struct INewShortcutHookWC INewShortcutHookWC;
typedef struct INewShortcutHookWCVtbl {
    HRESULT (WINAPI *QueryInterface)(INewShortcutHookWC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(INewShortcutHookWC *);
    ULONG (WINAPI *Release)(INewShortcutHookWC *);
    HRESULT (WINAPI *SetReferent)(INewShortcutHookWC *, LPCWSTR, HWND);
    HRESULT (WINAPI *GetReferent)(INewShortcutHookWC *, LPWSTR, int);
    HRESULT (WINAPI *SetFolder)(INewShortcutHookWC *, LPCWSTR);
    HRESULT (WINAPI *GetFolder)(INewShortcutHookWC *, LPWSTR, int);
    HRESULT (WINAPI *GetName)(INewShortcutHookWC *, LPWSTR, int);
    HRESULT (WINAPI *GetExtension)(INewShortcutHookWC *, LPWSTR, int);
} INewShortcutHookWCVtbl;
struct INewShortcutHookWC { const INewShortcutHookWCVtbl *lpVtbl; };

typedef struct INewShortcutHookAC INewShortcutHookAC;
typedef struct INewShortcutHookACVtbl {
    HRESULT (WINAPI *QueryInterface)(INewShortcutHookAC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(INewShortcutHookAC *);
    ULONG (WINAPI *Release)(INewShortcutHookAC *);
    HRESULT (WINAPI *SetReferent)(INewShortcutHookAC *, LPCSTR, HWND);
    HRESULT (WINAPI *GetReferent)(INewShortcutHookAC *, LPSTR, int);
    HRESULT (WINAPI *SetFolder)(INewShortcutHookAC *, LPCSTR);
    HRESULT (WINAPI *GetFolder)(INewShortcutHookAC *, LPSTR, int);
    HRESULT (WINAPI *GetName)(INewShortcutHookAC *, LPSTR, int);
    HRESULT (WINAPI *GetExtension)(INewShortcutHookAC *, LPSTR, int);
} INewShortcutHookACVtbl;
struct INewShortcutHookAC { const INewShortcutHookACVtbl *lpVtbl; };

typedef struct IShellChangeNotifyC IShellChangeNotifyC;
typedef struct IShellChangeNotifyCVtbl {
    HRESULT (WINAPI *QueryInterface)(IShellChangeNotifyC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IShellChangeNotifyC *);
    ULONG (WINAPI *Release)(IShellChangeNotifyC *);
    HRESULT (WINAPI *OnChange)(IShellChangeNotifyC *, LONG, LPCITEMIDLIST, LPCITEMIDLIST);
} IShellChangeNotifyCVtbl;
struct IShellChangeNotifyC { const IShellChangeNotifyCVtbl *lpVtbl; };

typedef struct IResolveShellLinkC IResolveShellLinkC;
typedef struct IResolveShellLinkCVtbl {
    HRESULT (WINAPI *QueryInterface)(IResolveShellLinkC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IResolveShellLinkC *);
    ULONG (WINAPI *Release)(IResolveShellLinkC *);
    HRESULT (WINAPI *ResolveShellLink)(IResolveShellLinkC *, IUnknown *, HWND, DWORD);
} IResolveShellLinkCVtbl;
struct IResolveShellLinkC { const IResolveShellLinkCVtbl *lpVtbl; };

typedef struct IExtractIconAC IExtractIconAC;
typedef struct IExtractIconACVtbl {
    HRESULT (WINAPI *QueryInterface)(IExtractIconAC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IExtractIconAC *);
    ULONG (WINAPI *Release)(IExtractIconAC *);
    HRESULT (WINAPI *GetIconLocation)(IExtractIconAC *, UINT, LPSTR, UINT, INT *, UINT *);
    HRESULT (WINAPI *Extract)(IExtractIconAC *, LPCSTR, UINT, HICON *, HICON *, UINT);
} IExtractIconACVtbl;
struct IExtractIconAC { const IExtractIconACVtbl *lpVtbl; };

typedef struct IDockingWindowFrameC IDockingWindowFrameC;
typedef struct IDockingWindowFrameCVtbl {
    HRESULT (WINAPI *QueryInterface)(IDockingWindowFrameC *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDockingWindowFrameC *);
    ULONG (WINAPI *Release)(IDockingWindowFrameC *);
    HRESULT (WINAPI *GetWindow)(IDockingWindowFrameC *, HWND *);
    HRESULT (WINAPI *ContextSensitiveHelp)(IDockingWindowFrameC *, BOOL);
    HRESULT (WINAPI *AddToolbar)(IDockingWindowFrameC *, IUnknown *, LPCWSTR, DWORD);
    HRESULT (WINAPI *RemoveToolbar)(IDockingWindowFrameC *, IUnknown *, DWORD);
    HRESULT (WINAPI *FindToolbar)(IDockingWindowFrameC *, LPCWSTR, REFIID, void **);
} IDockingWindowFrameCVtbl;
struct IDockingWindowFrameC { const IDockingWindowFrameCVtbl *lpVtbl; };

/* ---- 1. Property System tests (14 interfaces) ---- */

static void test_propsys_14(void)
{
    IPropertyStore *ps = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_InMemoryPropertyStore, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyStore, (void **)&ps);
    CHECK(hr == S_OK && ps, "CoCreateInstance InMemoryPropertyStore hr=0x%lx", (unsigned long)hr);
    if (!ps) return;

    PROPERTYKEY pk_title = { { 0xF29F85E0, 0x4FF9, 0x1068, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } }, 2 };
    PROPERTYKEY pk_rating = { { 0x64440492, 0x4C8B, 0x11D1, { 0x8B, 0x70, 0x08, 0x00, 0x36, 0xB1, 0x1A, 0x03 } }, 9 };
    PROPVARIANT pv;
    PropVariantInit(&pv);
    pv.vt = VT_LPWSTR;
    pv.pwszVal = (LPWSTR)L"TitaniaShell100";
    CHECK(IPropertyStore_SetValue(ps, &pk_title, &pv) == S_OK, "SetValue title");
    pv.vt = VT_UI4;
    pv.ulVal = 75;
    CHECK(IPropertyStore_SetValue(ps, &pk_rating, &pv) == S_OK, "SetValue rating");

    /* IPersistSerializedPropStorage2 */
    IPersistSerializedPropStorage2 *ser2 = NULL;
    hr = IPropertyStore_QueryInterface(ps, &kIID_IPersistSerializedPropStorage2, (void **)&ser2);
    CHECK(hr == S_OK && ser2, "QI IPersistSerializedPropStorage2 hr=0x%lx", (unsigned long)hr);
    if (ser2) {
        DWORD sz = 0, written = 0;
        CHECK(IPersistSerializedPropStorage2_GetPropertyStorageSize(ser2, NULL) == E_POINTER, "GetSize NULL");
        CHECK(IPersistSerializedPropStorage2_GetPropertyStorageSize(ser2, &sz) == S_OK && sz > 0, "GetSize sz=%lu", (unsigned long)sz);
        BYTE tiny[4];
        CHECK(IPersistSerializedPropStorage2_GetPropertyStorageBuffer(ser2, (SERIALIZEDPROPSTORAGE *)tiny, 4, &written) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER),
              "GetBuffer tiny");
        BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz);
        CHECK(IPersistSerializedPropStorage2_GetPropertyStorageBuffer(ser2, (SERIALIZEDPROPSTORAGE *)buf, sz, &written) == S_OK && written == sz,
              "GetBuffer full written=%lu sz=%lu", (unsigned long)written, (unsigned long)sz);

        /* Round-trip into a fresh store */
        IPropertyStore *ps2 = NULL;
        CHECK(CoCreateInstance(&kCLSID_InMemoryPropertyStore, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyStore, (void **)&ps2) == S_OK && ps2, "ps2");
        if (ps2) {
            IPersistSerializedPropStorage2 *ser2_b = NULL;
            CHECK(IPropertyStore_QueryInterface(ps2, &kIID_IPersistSerializedPropStorage2, (void **)&ser2_b) == S_OK && ser2_b, "ps2 ser2");
            if (ser2_b) {
                CHECK(IPersistSerializedPropStorage2_SetPropertyStorage(ser2_b, (const SERIALIZEDPROPSTORAGE *)buf, written) == S_OK, "SetPropertyStorage round-trip");
                PROPVARIANT outv;
                PropVariantInit(&outv);
                CHECK(IPropertyStore_GetValue(ps2, &pk_title, &outv) == S_OK && outv.vt == VT_LPWSTR && wcscmp(outv.pwszVal, L"TitaniaShell100") == 0,
                      "round-trip title");
                PropVariantClear(&outv);
                CHECK(IPropertyStore_GetValue(ps2, &pk_rating, &outv) == S_OK && outv.vt == VT_UI4 && outv.ulVal == 75,
                      "round-trip rating");
                PropVariantClear(&outv);

                /* Malformed 1SPS cb_name wrap (i386 size_t wrap guard) must be rejected cleanly */
                {
                    BYTE bad[64];
                    memset(bad, 0, sizeof(bad));
                    DWORD blk_sz = 44, magic = 0x53505331u, rec_sz = 16, cb_name = 0xFFFFFFFAu;
                    GUID fmt_named = { 0xD5CDD505, 0x2E9C, 0x101B, { 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE } };
                    memcpy(bad + 0, &blk_sz, 4);
                    memcpy(bad + 4, &magic, 4);
                    memcpy(bad + 8, &fmt_named, 16);
                    memcpy(bad + 24, &rec_sz, 4);
                    memcpy(bad + 28, &cb_name, 4);
                    CHECK(IPersistSerializedPropStorage2_SetPropertyStorage(ser2_b, (const SERIALIZEDPROPSTORAGE *)bad, 48) == HRESULT_FROM_WIN32(ERROR_INVALID_DATA),
                          "1SPS malformed cb_name wrap rejected");
                }

                /* Named property 1SPS round-trip (exercises odd-offset p + voff + 9 safe memcpy) */
                INamedPropertyStore *nps = NULL;
                if (IPropertyStore_QueryInterface(ps2, &IID_INamedPropertyStore, (void **)&nps) == S_OK && nps) {
                    PROPVARIANT nv;
                    PropVariantInit(&nv);
                    nv.vt = VT_UI4;
                    nv.ulVal = 42;
                    CHECK(INamedPropertyStore_SetNamedValue(nps, L"CustomKey", &nv) == S_OK, "SetNamedValue");
                    DWORD nsz = 0, nwr = 0;
                    CHECK(IPersistSerializedPropStorage2_GetPropertyStorageSize(ser2_b, &nsz) == S_OK && nsz > 0, "named 1SPS size");
                    BYTE *nbuf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, nsz);
                    if (nbuf) {
                        CHECK(IPersistSerializedPropStorage2_GetPropertyStorageBuffer(ser2_b, (SERIALIZEDPROPSTORAGE *)nbuf, nsz, &nwr) == S_OK && nwr == nsz, "named 1SPS buf");
                        CHECK(IPersistSerializedPropStorage2_SetPropertyStorage(ser2_b, (const SERIALIZEDPROPSTORAGE *)nbuf, nwr) == S_OK, "named 1SPS reload");
                        PROPVARIANT nout;
                        PropVariantInit(&nout);
                        CHECK(INamedPropertyStore_GetNamedValue(nps, L"CustomKey", &nout) == S_OK && nout.vt == VT_UI4 && nout.ulVal == 42, "named 1SPS round-trip");
                        PropVariantClear(&nout);
                        HeapFree(GetProcessHeap(), 0, nbuf);
                    }
                    INamedPropertyStore_Release(nps);
                }

                IPersistSerializedPropStorage2_Release(ser2_b);
            }
            IPropertyStore_Release(ps2);
        }
        HeapFree(GetProcessHeap(), 0, buf);
        IPersistSerializedPropStorage2_Release(ser2);
    }

    /* IPropertyStoreCapabilities */
    IPropertyStoreCapabilities *caps = NULL;
    hr = IPropertyStore_QueryInterface(ps, &kIID_IPropertyStoreCapabilities, (void **)&caps);
    CHECK(hr == S_OK && caps, "QI IPropertyStoreCapabilities hr=0x%lx", (unsigned long)hr);
    if (caps) {
        CHECK(IPropertyStoreCapabilities_IsPropertyWritable(caps, NULL) == E_POINTER, "IsPropertyWritable NULL");
        CHECK(IPropertyStoreCapabilities_IsPropertyWritable(caps, &pk_title) == S_OK, "IsPropertyWritable rw");
        IPropertyStoreCapabilities_Release(caps);
    }

    /* IInitializeWithFile */
    IInitializeWithFile *iwf = NULL;
    hr = IPropertyStore_QueryInterface(ps, &kIID_IInitializeWithFile, (void **)&iwf);
    CHECK(hr == S_OK && iwf, "QI IInitializeWithFile hr=0x%lx", (unsigned long)hr);
    if (iwf) {
        CHECK(IInitializeWithFile_Initialize(iwf, NULL, STGM_READ) == E_INVALIDARG, "InitFile NULL");
        CHECK(IInitializeWithFile_Initialize(iwf, L"C:\\test.txt", STGM_READ) == S_OK, "InitFile valid");
        CHECK(IInitializeWithFile_Initialize(iwf, L"C:\\test2.txt", STGM_READ) == HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED), "InitFile double");
        IInitializeWithFile_Release(iwf);
    }
    /* After STGM_READ init, capabilities reports read-only */
    if (IPropertyStore_QueryInterface(ps, &kIID_IPropertyStoreCapabilities, (void **)&caps) == S_OK && caps) {
        CHECK(IPropertyStoreCapabilities_IsPropertyWritable(caps, &pk_title) == S_FALSE, "IsPropertyWritable ro");
        IPropertyStoreCapabilities_Release(caps);
    }

    /* IInitializeWithStream on fresh store */
    IPropertyStore *ps_stm = NULL;
    if (CoCreateInstance(&kCLSID_InMemoryPropertyStore, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyStore, (void **)&ps_stm) == S_OK && ps_stm) {
        IInitializeWithStream *iws = NULL;
        CHECK(IPropertyStore_QueryInterface(ps_stm, &kIID_IInitializeWithStream, (void **)&iws) == S_OK && iws, "QI IInitializeWithStream");
        if (iws) {
            IStream *stm = NULL;
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
            CHECK(IInitializeWithStream_Initialize(iws, NULL, STGM_READWRITE) == E_INVALIDARG, "InitStream NULL");
            CHECK(IInitializeWithStream_Initialize(iws, stm, STGM_READWRITE) == S_OK, "InitStream valid");
            CHECK(IInitializeWithStream_Initialize(iws, stm, STGM_READWRITE) == HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED), "InitStream double");
            IStream_Release(stm);
            IInitializeWithStream_Release(iws);
        }
        IPropertyStore_Release(ps_stm);
    }

    /* IPropertyStoreFactory + IDelayedPropertyStoreFactory */
    IPropertyStoreFactory *psf_base = NULL;
    CHECK(IPropertyStore_QueryInterface(ps, &kIID_IPropertyStoreFactory, (void **)&psf_base) == S_OK && psf_base, "QI IPropertyStoreFactory");
    if (psf_base) IPropertyStoreFactory_Release(psf_base);
    IDelayedPropertyStoreFactory *dpsf = NULL;
    hr = IPropertyStore_QueryInterface(ps, &kIID_IDelayedPropertyStoreFactory, (void **)&dpsf);
    CHECK(hr == S_OK && dpsf, "QI IDelayedPropertyStoreFactory hr=0x%lx", (unsigned long)hr);
    if (dpsf) {
        IPropertyStore *fstore = NULL;
        CHECK(IDelayedPropertyStoreFactory_GetPropertyStore(dpsf, GPS_DEFAULT, NULL, &IID_IPropertyStore, (void **)&fstore) == S_OK && fstore, "GetPropertyStore");
        if (fstore) {
            DWORD cnt = 0;
            CHECK(IPropertyStore_GetCount(fstore, &cnt) == S_OK && cnt == 2, "GetPropertyStore copied count=%lu", (unsigned long)cnt);
            IPropertyStore_Release(fstore);
        }
        fstore = NULL;
        CHECK(IDelayedPropertyStoreFactory_GetPropertyStoreForKeys(dpsf, &pk_title, 0x10000000u, GPS_DEFAULT, &IID_IPropertyStore, (void **)&fstore) == E_INVALIDARG && !fstore,
              "GetPropertyStoreForKeys cKeys overflow");
        CHECK(IDelayedPropertyStoreFactory_GetPropertyStoreForKeys(dpsf, &pk_title, 1, GPS_DEFAULT, &IID_IPropertyStore, (void **)&fstore) == S_OK && fstore, "GetPropertyStoreForKeys");
        if (fstore) {
            DWORD cnt = 0;
            CHECK(IPropertyStore_GetCount(fstore, &cnt) == S_OK && cnt == 1, "GetPropertyStoreForKeys filtered count=%lu", (unsigned long)cnt);
            IPropertyStore_Release(fstore);
        }
        fstore = NULL;
        CHECK(IDelayedPropertyStoreFactory_GetDelayedPropertyStore(dpsf, GPS_DEFAULT, 0, &IID_IPropertyStore, (void **)&fstore) == S_OK && fstore, "GetDelayedPropertyStore");
        if (fstore) IPropertyStore_Release(fstore);
        IDelayedPropertyStoreFactory_Release(dpsf);
    }
    IPropertyStore_Release(ps);

    /* PropertySystem: IPropertySystemChangeNotify, ICreateObject, PropertyDescription* & EnumType* */
    IPropertySystem *sys = NULL;
    hr = CoCreateInstance(&kCLSID_PropertySystem, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertySystem, (void **)&sys);
    CHECK(hr == S_OK && sys, "CoCreateInstance PropertySystem hr=0x%lx", (unsigned long)hr);
    if (!sys) return;

    IPropSysChangeNotifyC *notify = NULL;
    CHECK(IPropertySystem_QueryInterface(sys, &kIID_IPropertySystemChangeNotify, (void **)&notify) == S_OK && notify, "QI IPropertySystemChangeNotify");
    if (notify) {
        CHECK(notify->lpVtbl->SchemaRefreshed(notify) == S_OK, "SchemaRefreshed");
        notify->lpVtbl->Release(notify);
    }

    ICreateObject *co = NULL;
    CHECK(IPropertySystem_QueryInterface(sys, &kIID_ICreateObject, (void **)&co) == S_OK && co, "QI ICreateObject");
    if (co) {
        IPropertyStore *created = NULL;
        CHECK(ICreateObject_CreateObject(co, &kCLSID_InMemoryPropertyStore, NULL, &IID_IPropertyStore, (void **)&created) == S_OK && created, "ICreateObject::CreateObject");
        if (created) IPropertyStore_Release(created);
        ICreateObject_Release(co);
    }

    /* System.Rating -> IPropertyEnumTypeList + IPropertyEnumType + IPropertyEnumType2 */
    IPropertyDescription *pd_rating = NULL;
    hr = IPropertySystem_GetPropertyDescriptionByName(sys, L"System.Rating", &IID_IPropertyDescription, (void **)&pd_rating);
    CHECK(hr == S_OK && pd_rating, "GetPropertyDescriptionByName System.Rating hr=0x%lx", (unsigned long)hr);
    if (pd_rating) {
        IPropertyEnumTypeList *elist = NULL;
        hr = IPropertyDescription_GetEnumTypeList(pd_rating, &kIID_IPropertyEnumTypeList, (void **)&elist);
        CHECK(hr == S_OK && elist, "GetEnumTypeList hr=0x%lx", (unsigned long)hr);
        if (elist) {
            UINT cnt = 0;
            CHECK(IPropertyEnumTypeList_GetCount(elist, &cnt) == S_OK && cnt == 6, "EnumTypeList count=%u", cnt);
            IPropertyEnumType *et1 = NULL;
            CHECK(IPropertyEnumTypeList_GetAt(elist, 0, &kIID_IPropertyEnumType, (void **)&et1) == S_OK && et1, "EnumTypeList GetAt(0) IPropertyEnumType");
            if (et1) IPropertyEnumType_Release(et1);
            IPropertyEnumType2 *et2 = NULL;
            CHECK(IPropertyEnumTypeList_GetAt(elist, 1, &kIID_IPropertyEnumType2, (void **)&et2) == S_OK && et2, "EnumTypeList GetAt(1)");
            if (et2) {
                PROPENUMTYPE pet = PET_ENDRANGE;
                PROPVARIANT ev;
                LPWSTR txt = NULL, img = NULL;
                PropVariantInit(&ev);
                CHECK(IPropertyEnumType2_GetEnumType(et2, &pet) == S_OK && pet == PET_DISCRETEVALUE, "GetEnumType");
                CHECK(IPropertyEnumType2_GetValue(et2, &ev) == S_OK && ev.vt == VT_UI4 && ev.ulVal == 1, "GetValue");
                PropVariantClear(&ev);
                CHECK(IPropertyEnumType2_GetDisplayText(et2, &txt) == S_OK && txt && wcscmp(txt, L"1 Star") == 0, "GetDisplayText");
                if (txt) CoTaskMemFree(txt);
                CHECK(IPropertyEnumType2_GetImageReference(et2, &img) == S_OK && img && img[0], "GetImageReference");
                if (img) CoTaskMemFree(img);
                IPropertyEnumType2_Release(et2);
            }
            PROPVARIANT cmp;
            PropVariantInit(&cmp);
            cmp.vt = VT_UI4;
            cmp.ulVal = 50;
            UINT idx = 99;
            CHECK(IPropertyEnumTypeList_FindMatchingIndex(elist, &cmp, &idx) == S_OK && idx == 3, "FindMatchingIndex idx=%u", idx);
            IPropertyEnumTypeList_Release(elist);
        }
        IPropertyDescription_Release(pd_rating);
    }

    /* System.FileName -> SearchInfo, AliasInfo, RelatedPropertyInfo */
    IPropertyDescription *pd_fn = NULL;
    hr = IPropertySystem_GetPropertyDescriptionByName(sys, L"System.FileName", &IID_IPropertyDescription, (void **)&pd_fn);
    CHECK(hr == S_OK && pd_fn, "GetPropertyDescriptionByName System.FileName");
    if (pd_fn) {
        IPropertyDescriptionSearchInfo *si = NULL;
        CHECK(IPropertyDescription_QueryInterface(pd_fn, &kIID_IPropertyDescriptionSearchInfo, (void **)&si) == S_OK && si, "QI SearchInfo");
        if (si) {
            PROPDESC_SEARCHINFO_FLAGS sflags = 0;
            PROPDESC_COLUMNINDEX_TYPE cit = 0;
            LPWSTR proj = NULL;
            UINT maxsz = 0;
            CHECK(IPropertyDescriptionSearchInfo_GetSearchInfoFlags(si, &sflags) == S_OK && (sflags & PDSIF_ISCOLUMN), "GetSearchInfoFlags");
            CHECK(IPropertyDescriptionSearchInfo_GetColumnIndexType(si, &cit) == S_OK && cit == PDCIT_ONDISK, "GetColumnIndexType");
            CHECK(IPropertyDescriptionSearchInfo_GetProjectionString(si, &proj) == S_OK && proj && wcscmp(proj, L"System.FileName") == 0, "GetProjectionString");
            if (proj) CoTaskMemFree(proj);
            CHECK(IPropertyDescriptionSearchInfo_GetMaxSize(si, &maxsz) == S_OK && maxsz > 0, "GetMaxSize");
            IPropertyDescriptionSearchInfo_Release(si);
        }

        IPropertyDescriptionAliasInfo *ai = NULL;
        CHECK(IPropertyDescription_QueryInterface(pd_fn, &kIID_IPropertyDescriptionAliasInfo, (void **)&ai) == S_OK && ai, "QI AliasInfo");
        if (ai) {
            IPropertyDescription *sort_pd = NULL;
            CHECK(IPropertyDescriptionAliasInfo_GetSortByAlias(ai, &IID_IPropertyDescription, (void **)&sort_pd) == S_OK && sort_pd, "GetSortByAlias");
            if (sort_pd) IPropertyDescription_Release(sort_pd);
            IPropertyDescriptionList *add_list = NULL;
            CHECK(IPropertyDescriptionAliasInfo_GetAdditionalSortByAliases(ai, &IID_IPropertyDescriptionList, (void **)&add_list) == S_OK && add_list, "GetAdditionalSortByAliases");
            if (add_list) IPropertyDescriptionList_Release(add_list);
            IPropertyDescriptionAliasInfo_Release(ai);
        }

        IPropertyDescriptionRelatedPropertyInfo *ri = NULL;
        CHECK(IPropertyDescription_QueryInterface(pd_fn, &kIID_IPropertyDescriptionRelated, (void **)&ri) == S_OK && ri, "QI RelatedPropertyInfo");
        if (ri) {
            IPropertyDescription *rel_pd = NULL;
            CHECK(IPropertyDescriptionRelatedPropertyInfo_GetRelatedProperty(ri, L"System.RelatedProperty.Text", &IID_IPropertyDescription, (void **)&rel_pd) == S_OK && rel_pd,
                  "GetRelatedProperty Text");
            if (rel_pd) IPropertyDescription_Release(rel_pd);
            CHECK(IPropertyDescriptionRelatedPropertyInfo_GetRelatedProperty(ri, L"System.RelatedProperty.NoSuch", &IID_IPropertyDescription, (void **)&rel_pd) == TYPE_E_ELEMENTNOTFOUND,
                  "GetRelatedProperty unknown");
            IPropertyDescriptionRelatedPropertyInfo_Release(ri);
        }
        IPropertyDescription_Release(pd_fn);
    }

    IPropertySystem_Release(sys);
}

/* ---- 2. Progress, Activation, AutoPlay ---- */

static void test_progress_activation_autoplay(void)
{
    IOperationsProgressDialog *opd = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ProgressDialog, NULL, CLSCTX_INPROC_SERVER, &kIID_IOperationsProgressDialog, (void **)&opd);
    CHECK(hr == S_OK && opd, "CLSID_ProgressDialog -> IOperationsProgressDialog hr=0x%lx", (unsigned long)hr);
    if (opd) {
        PDOPSTATUS st = 0;
        ULONGLONG el = 0, rem = 0;
        CHECK(IOperationsProgressDialog_StartProgressDialog(opd, NULL, 0) == S_OK, "StartProgressDialog");
        CHECK(IOperationsProgressDialog_SetOperation(opd, SPACTION_COPYING) == S_OK, "SetOperation");
        CHECK(IOperationsProgressDialog_SetMode(opd, PDM_RUN) == S_OK, "SetMode");
        CHECK(IOperationsProgressDialog_UpdateProgress(opd, 50, 100, 500, 1000, 1, 2) == S_OK, "UpdateProgress");
        CHECK(IOperationsProgressDialog_UpdateLocations(opd, NULL, NULL, NULL) == S_OK, "UpdateLocations");
        CHECK(IOperationsProgressDialog_GetOperationStatus(opd, &st) == S_OK && st == PDOPS_RUNNING, "status running=%d", (int)st);
        CHECK(IOperationsProgressDialog_PauseTimer(opd) == S_OK, "PauseTimer");
        CHECK(IOperationsProgressDialog_GetOperationStatus(opd, &st) == S_OK && st == PDOPS_PAUSED, "status paused=%d", (int)st);
        CHECK(IOperationsProgressDialog_ResumeTimer(opd) == S_OK, "ResumeTimer");
        CHECK(IOperationsProgressDialog_ResetTimer(opd) == S_OK, "ResetTimer");
        CHECK(IOperationsProgressDialog_GetMilliseconds(opd, &el, &rem) == S_OK, "GetMilliseconds");
        CHECK(IOperationsProgressDialog_StopProgressDialog(opd) == S_OK, "StopProgressDialog");
        CHECK(IOperationsProgressDialog_GetOperationStatus(opd, &st) == S_OK && st == PDOPS_STOPPED, "status stopped=%d", (int)st);

        IFileOperation *fop = NULL;
        if (CoCreateInstance(&kCLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOperation, (void **)&fop) == S_OK && fop) {
            CHECK(IFileOperation_SetProgressDialog(fop, opd) == S_OK, "IFileOperation::SetProgressDialog");
            IFileOperation_Release(fop);
        }
        IOperationsProgressDialog_Release(opd);
    }

    IApplicationActivationManager *aam = NULL;
    hr = CoCreateInstance(&kCLSID_AppActivationManager, NULL, CLSCTX_INPROC_SERVER, &kIID_IApplicationActivationManager, (void **)&aam);
    CHECK(hr == S_OK && aam, "CLSID_ApplicationActivationManager hr=0x%lx", (unsigned long)hr);
    if (aam) {
        DWORD pid = 123;
        CHECK(IApplicationActivationManager_ActivateApplication(aam, NULL, NULL, AO_NONE, &pid) == E_INVALIDARG, "ActivateApp NULL");
        CHECK(IApplicationActivationManager_ActivateApplication(aam, L"C:\\no_such_app_1189.exe", NULL, AO_NONE, NULL) == E_POINTER, "ActivateApp NULL pid");
        CHECK(IApplicationActivationManager_ActivateApplication(aam, L"C:\\no_such_app_1189.exe", NULL, AO_NONE, &pid) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && pid == 0,
              "ActivateApp nonexistent");
        CHECK(IApplicationActivationManager_ActivateForFile(aam, L"app", NULL, L"open", &pid) == E_INVALIDARG, "ActivateForFile NULL array");
        CHECK(IApplicationActivationManager_ActivateForProtocol(aam, L"app", NULL, &pid) == E_INVALIDARG, "ActivateForProtocol NULL array");
        CHECK(CoAllowSetForegroundWindow((IUnknown *)aam, NULL) == E_NOINTERFACE, "CoAllowSetForegroundWindow(aam)");   /* in this process: no proxy (Windows 11, sweep166 ApplicationActivationManager) */
        IApplicationActivationManager_Release(aam);
    }

    IQueryCancelAutoPlay *qcap = NULL;
    hr = CoCreateInstance(&kCLSID_QueryCancelAutoPlay, NULL, CLSCTX_INPROC_SERVER, &kIID_IQueryCancelAutoPlay, (void **)&qcap);
    CHECK(hr == S_OK && qcap, "CLSID_QueryCancelAutoPlay hr=0x%lx", (unsigned long)hr);
    if (qcap) {
        CHECK(IQueryCancelAutoPlay_AllowAutoPlay(qcap, NULL, 0, NULL, 0) == E_INVALIDARG, "AllowAutoPlay NULL");
        CHECK(IQueryCancelAutoPlay_AllowAutoPlay(qcap, L"D:\\", 0, L"MEDIA", 0x1234) == S_OK, "AllowAutoPlay valid");
        IQueryCancelAutoPlay_Release(qcap);
    }
}

/* ---- 3. Shell Folder, Icons, Views, Links, Menus, AssocHandlerInvoker ---- */

static int g_cm_cb_calls = 0;
typedef struct TestCmCB {
    IContextMenuCB iface;
    LONG refs;
} TestCmCB;
static HRESULT WINAPI test_cmcb_qi(IContextMenuCB *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IContextMenuCB)) {
        *ppv = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI test_cmcb_addref(IContextMenuCB *self) { return (ULONG)InterlockedIncrement(&((TestCmCB *)self)->refs); }
static ULONG WINAPI test_cmcb_release(IContextMenuCB *self) { return (ULONG)InterlockedDecrement(&((TestCmCB *)self)->refs); }
static HRESULT WINAPI test_cmcb_callback(IContextMenuCB *self, IShellFolder *psf, HWND hwnd, IDataObject *pdtobj, UINT uMsg, WPARAM wp, LPARAM lp)
{
    (void)self; (void)psf; (void)hwnd; (void)pdtobj; (void)uMsg; (void)wp; (void)lp;
    g_cm_cb_calls++;
    return S_FALSE;
}
static IContextMenuCBVtbl g_cmcb_vtbl = { test_cmcb_qi, test_cmcb_addref, test_cmcb_release, test_cmcb_callback };

static void test_shell_folder_ui_link(void)
{
    /* IExtractIconA */
    IExtractIconAC *eia = NULL;
    HRESULT hr = SHCreateFileExtractIconW(L"shell32.dll", 0, &kIID_IExtractIconA, (void **)&eia);
    CHECK(hr == S_OK && eia, "SHCreateFileExtractIconW -> IExtractIconA hr=0x%lx", (unsigned long)hr);
    if (eia) {
        char buf[MAX_PATH] = { 0 };
        int idx = -1;
        UINT flags = 99;
        CHECK(eia->lpVtbl->GetIconLocation(eia, 0, buf, MAX_PATH, &idx, &flags) == S_OK && strstr(buf, "shell32") != NULL,
              "IExtractIconA::GetIconLocation buf=%s", buf);
        CHECK(eia->lpVtbl->Extract(eia, NULL, 0, NULL, NULL, 0) == E_INVALIDARG, "IExtractIconA::Extract NULL");
        eia->lpVtbl->Release(eia);
    }

    /* IShellIcon, IItemNameLimits, IEnumExtraSearch, IShellView3, IShellChangeNotify */
    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk, "SHGetDesktopFolder");
    if (desk) {
        IShellIcon *sicon = NULL;
        CHECK(IShellFolder_QueryInterface(desk, &kIID_IShellIcon, (void **)&sicon) == S_OK && sicon, "QI IShellIcon");
        if (sicon) {
            LPITEMIDLIST pidl = NULL;
            int icon_idx = -1;
            if (SHGetSpecialFolderLocation(NULL, CSIDL_WINDOWS, &pidl) == S_OK && pidl) {
                CHECK(IShellIcon_GetIconOf(sicon, pidl, 0, &icon_idx) == S_OK && icon_idx >= 0, "GetIconOf idx=%d", icon_idx);
                CoTaskMemFree(pidl);
            }
            CHECK(IShellIcon_GetIconOf(sicon, NULL, 0, &icon_idx) == E_INVALIDARG, "GetIconOf NULL");
            IShellIcon_Release(sicon);
        }

        IItemNameLimits *inl = NULL;
        CHECK(IShellFolder_QueryInterface(desk, &kIID_IItemNameLimits, (void **)&inl) == S_OK && inl, "QI IItemNameLimits");
        if (inl) {
            LPWSTR valid = (LPWSTR)1, inv = NULL;
            int maxl = 0;
            CHECK(IItemNameLimits_GetValidCharacters(inl, &valid, &inv) == S_OK && valid == NULL && inv && wcschr(inv, L'*') != NULL,
                  "GetValidCharacters");
            if (inv) CoTaskMemFree(inv);
            CHECK(IItemNameLimits_GetMaxLength(inl, L"test.txt", &maxl) == S_OK && maxl > 0, "GetMaxLength maxl=%d", maxl);
            IItemNameLimits_Release(inl);
        }

        IShellFolder2 *desk2 = NULL;
        if (IShellFolder_QueryInterface(desk, &IID_IShellFolder2, (void **)&desk2) == S_OK && desk2) {
            IEnumExtraSearch *ees = NULL;
            CHECK(IShellFolder2_EnumSearches(desk2, &ees) == S_OK && ees, "EnumSearches");
            if (ees) {
                EXTRASEARCH es;
                ULONG fetched = 99;
                CHECK(IEnumExtraSearch_Next(ees, 1, &es, &fetched) == S_FALSE && fetched == 0, "IEnumExtraSearch::Next");
                CHECK(IEnumExtraSearch_Skip(ees, 1) == S_FALSE, "IEnumExtraSearch::Skip");
                CHECK(IEnumExtraSearch_Reset(ees) == S_OK, "IEnumExtraSearch::Reset");
                IEnumExtraSearch *clone = NULL;
                IEnumExtraSearch *qi_ees = NULL;
                CHECK(IEnumExtraSearch_QueryInterface(ees, &kIID_IEnumExtraSearch, (void **)&qi_ees) == S_OK && qi_ees, "QI IEnumExtraSearch");
                if (qi_ees) IEnumExtraSearch_Release(qi_ees);
                CHECK(IEnumExtraSearch_Clone(ees, &clone) == S_OK && clone, "IEnumExtraSearch::Clone");
                if (clone) IEnumExtraSearch_Release(clone);
                IEnumExtraSearch_Release(ees);
            }
            IShellFolder2_Release(desk2);
        }

        SFV_CREATE sfvc = { sizeof(sfvc), desk, NULL, NULL };
        IShellView *sv = NULL;
        if (SHCreateShellFolderView(&sfvc, &sv) == S_OK && sv) {
            IShellView3 *sv3 = NULL;
            CHECK(IShellView_QueryInterface(sv, &kIID_IShellView3, (void **)&sv3) == S_OK && sv3, "QI IShellView3");
            if (sv3) {
                HWND hw = NULL;
                CHECK(IShellView3_CreateViewWindow3(sv3, NULL, NULL, 0, 0, 0, FVM_DETAILS, NULL, NULL, &hw) == E_INVALIDARG, "CreateViewWindow3 NULL rect");
                IShellView3_Release(sv3);
            }
            IShellChangeNotifyC *scn = NULL;
            CHECK(IShellView_QueryInterface(sv, &kIID_IShellChangeNotify, (void **)&scn) == S_OK && scn, "QI IShellChangeNotify");
            if (scn) {
                CHECK(scn->lpVtbl->OnChange(scn, SHCNE_UPDATEDIR, NULL, NULL) == S_OK, "IShellChangeNotify::OnChange");
                scn->lpVtbl->Release(scn);
            }
            IShellView_Release(sv);
        }

        /* IContextMenuCB */
        TestCmCB cmcb = { { &g_cmcb_vtbl }, 1 };
        DEFCONTEXTMENU dcm = { 0 };
        dcm.psf = desk;
        dcm.pcmcb = &cmcb.iface;
        IContextMenu *cm = NULL;
        if (SHCreateDefaultContextMenu(&dcm, &IID_IContextMenu, (void **)&cm) == S_OK && cm) {
            IContextMenuCB *got_cb = NULL;
            CHECK(IContextMenu_QueryInterface(cm, &kIID_IContextMenuCB, (void **)&got_cb) == S_OK && got_cb != NULL && got_cb != &cmcb.iface,
                  "QI IContextMenuCB returns ContextMenu tear-off");
            if (got_cb) {
                /* Verify COM identity: QI(IUnknown) matches ContextMenu and QI(IContextMenu) succeeds */
                IUnknown *unk_cm = NULL, *unk_cb = NULL;
                IContextMenu *cm_back = NULL;
                CHECK(IContextMenu_QueryInterface(cm, &IID_IUnknown, (void **)&unk_cm) == S_OK && unk_cm, "cm QI IUnknown");
                CHECK(got_cb->lpVtbl->QueryInterface(got_cb, &IID_IUnknown, (void **)&unk_cb) == S_OK && unk_cb == unk_cm,
                      "IContextMenuCB tear-off preserves COM identity");
                CHECK(got_cb->lpVtbl->QueryInterface(got_cb, &IID_IContextMenu, (void **)&cm_back) == S_OK && cm_back,
                      "IContextMenuCB tear-off QI IContextMenu");
                int before = g_cm_cb_calls;
                CHECK(got_cb->lpVtbl->CallBack(got_cb, desk, NULL, NULL, 0, 0, 0) == S_FALSE && g_cm_cb_calls == before + 1,
                      "IContextMenuCB tear-off forwards CallBack");
                if (cm_back) IContextMenu_Release(cm_back);
                if (unk_cb) IUnknown_Release(unk_cb);
                if (unk_cm) IUnknown_Release(unk_cm);
                got_cb->lpVtbl->Release(got_cb);
            }
            HMENU hm = CreatePopupMenu();
            if (hm) {
                IContextMenu_QueryContextMenu(cm, hm, 0, 1, 100, CMF_NORMAL);
                CHECK(g_cm_cb_calls > 0, "IContextMenuCB::CallBack invoked (%d)", g_cm_cb_calls);
                DestroyMenu(hm);
            }
            IContextMenu_Release(cm);
        }

        IShellFolder_Release(desk);
    }

    /* IAssocHandlerInvoker */
    IEnumAssocHandlers *eah = NULL;
    if (SHAssocEnumHandlers(L".txt", ASSOC_FILTER_NONE, &eah) == S_OK && eah) {
        IAssocHandler *ah = NULL;
        ULONG got = 0;
        if (IEnumAssocHandlers_Next(eah, 1, &ah, &got) == S_OK && ah) {
            IAssocHandlerInvoker *inv = NULL;
            CHECK(IAssocHandler_CreateInvoker(ah, NULL, &inv) == S_OK && inv, "CreateInvoker");
            if (inv) {
                IAssocHandlerInvoker *qi_inv = NULL;
                CHECK(IAssocHandlerInvoker_QueryInterface(inv, &kIID_IAssocHandlerInvoker, (void **)&qi_inv) == S_OK && qi_inv, "QI IAssocHandlerInvoker");
                if (qi_inv) IAssocHandlerInvoker_Release(qi_inv);
                CHECK(IAssocHandlerInvoker_SupportsSelection(inv) == S_OK, "SupportsSelection");
                CHECK(IAssocHandlerInvoker_Invoke(inv) == S_OK, "Invoke");
                IAssocHandlerInvoker_Release(inv);
            }
            IAssocHandler_Release(ah);
        }
        IEnumAssocHandlers_Release(eah);
    }

    /* IResolveShellLink */
    IShellLinkW *sl = NULL;
    if (CoCreateInstance(&kCLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl) == S_OK && sl) {
        IResolveShellLinkC *rsl = NULL;
        CHECK(IShellLinkW_QueryInterface(sl, &kIID_IResolveShellLink, (void **)&rsl) == S_OK && rsl, "QI IResolveShellLink");
        if (rsl) {
            CHECK(rsl->lpVtbl->ResolveShellLink(rsl, NULL, NULL, SLR_NO_UI) == S_OK, "ResolveShellLink(NULL)");
            CHECK(rsl->lpVtbl->ResolveShellLink(rsl, (IUnknown *)sl, NULL, SLR_NO_UI) == S_OK, "ResolveShellLink(sl)");
            rsl->lpVtbl->Release(rsl);
        }
        IShellLinkW_Release(sl);
    }
}

/* ---- 4. Dialog events/filter, TransferAdviseSink, NSTC DropHandler ---- */

static int g_ts_state_calls = 0;
static DWORD g_ts_last_state = 99;
typedef struct TestTransferSink {
    ITransferAdviseSink iface;
    LONG refs;
} TestTransferSink;
static HRESULT WINAPI ts_qi(ITransferAdviseSink *s, REFIID r, void **p) {
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ITransferAdviseSink)) { *p = s; s->lpVtbl->AddRef(s); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_add(ITransferAdviseSink *s) { return (ULONG)InterlockedIncrement(&((TestTransferSink *)s)->refs); }
static ULONG WINAPI ts_rel(ITransferAdviseSink *s) { return (ULONG)InterlockedDecrement(&((TestTransferSink *)s)->refs); }
static HRESULT WINAPI ts_prog(ITransferAdviseSink *s, ULONGLONG a, ULONGLONG b, int c, int d, int e, int f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return S_OK; }
static HRESULT WINAPI ts_state(ITransferAdviseSink *s, TRANSFER_ADVISE_STATE st) { (void)s; g_ts_state_calls++; g_ts_last_state = st; return S_OK; }
static HRESULT WINAPI ts_ov(ITransferAdviseSink *s, IShellItem *a, IShellItem *b, LPCWSTR c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI ts_enc(ITransferAdviseSink *s, IShellItem *a) { (void)s;(void)a; return S_OK; }
static HRESULT WINAPI ts_ff(ITransferAdviseSink *s, IShellItem *a, LPCWSTR b, HRESULT c, LPWSTR d, ULONG e) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e; return S_OK; }
static HRESULT WINAPI ts_sf(ITransferAdviseSink *s, IShellItem *a, LPCWSTR b, HRESULT c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static HRESULT WINAPI ts_pf(ITransferAdviseSink *s, IShellItem *a, const PROPERTYKEY *b, HRESULT c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }
static ITransferAdviseSinkVtbl g_ts_vtbl = { ts_qi, ts_add, ts_rel, ts_prog, ts_state, ts_ov, ts_enc, ts_ff, ts_sf, ts_pf };

static int g_dh_enter = 0, g_dh_drop = 0, g_dh_leave = 0;
typedef struct TestNstcDropHandler {
    INameSpaceTreeControlDropHandler iface;
    LONG refs;
} TestNstcDropHandler;
static HRESULT WINAPI dh_qi(INameSpaceTreeControlDropHandler *s, REFIID r, void **p) {
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_INameSpaceTreeControlDropHdlr)) { *p = s; s->lpVtbl->AddRef(s); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dh_add(INameSpaceTreeControlDropHandler *s) { return (ULONG)InterlockedIncrement(&((TestNstcDropHandler *)s)->refs); }
static ULONG WINAPI dh_rel(INameSpaceTreeControlDropHandler *s) { return (ULONG)InterlockedDecrement(&((TestNstcDropHandler *)s)->refs); }
static HRESULT WINAPI dh_enter(INameSpaceTreeControlDropHandler *s, IShellItem *a, IShellItemArray *b, BOOL c, DWORD d, DWORD *eff) { (void)s;(void)a;(void)b;(void)c;(void)d; g_dh_enter++; *eff = DROPEFFECT_COPY; return S_OK; }
static HRESULT WINAPI dh_over(INameSpaceTreeControlDropHandler *s, IShellItem *a, IShellItemArray *b, DWORD c, DWORD *eff) { (void)s;(void)a;(void)b;(void)c; *eff = DROPEFFECT_MOVE; return S_OK; }
static HRESULT WINAPI dh_dpos(INameSpaceTreeControlDropHandler *s, IShellItem *a, IShellItemArray *b, int c, int d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI dh_drop(INameSpaceTreeControlDropHandler *s, IShellItem *a, IShellItemArray *b, int c, DWORD d, DWORD *eff) { (void)s;(void)a;(void)b;(void)c;(void)d; g_dh_drop++; *eff = DROPEFFECT_COPY; return S_OK; }
static HRESULT WINAPI dh_droppos(INameSpaceTreeControlDropHandler *s, IShellItem *a, IShellItemArray *b, int c, int d) { (void)s;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI dh_leave(INameSpaceTreeControlDropHandler *s, IShellItem *a) { (void)s;(void)a; g_dh_leave++; return S_OK; }
static INameSpaceTreeControlDropHandlerVtbl g_dh_vtbl = { dh_qi, dh_add, dh_rel, dh_enter, dh_over, dh_dpos, dh_drop, dh_droppos, dh_leave };

typedef struct TestDlgEvents {
    IFileDialogEvents ev;
    IFileDialogControlEvents cev;
    IShellItemFilter filt;
    LONG refs;
    int qi_ctrl_seen;
    int chk_calls;
    BOOL last_chk;
    int filt_inc_calls;
    BOOL drive_headless;
    IFileOpenDialog *owner_dlg;
} TestDlgEvents;
static HRESULT WINAPI dev_qi(IFileDialogEvents *s, REFIID r, void **p) {
    TestDlgEvents *t = (TestDlgEvents *)s;
    if (!p) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IFileDialogEvents)) { *p = &t->ev; InterlockedIncrement(&t->refs); return S_OK; }
    if (IsEqualIID(r, &kIID_IFileDialogControlEvents)) { t->qi_ctrl_seen++; *p = &t->cev; InterlockedIncrement(&t->refs); return S_OK; }
    if (IsEqualIID(r, &kIID_IShellItemFilter)) { *p = &t->filt; InterlockedIncrement(&t->refs); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dev_add(IFileDialogEvents *s) { return (ULONG)InterlockedIncrement(&((TestDlgEvents *)s)->refs); }
static ULONG WINAPI dev_rel(IFileDialogEvents *s) { return (ULONG)InterlockedDecrement(&((TestDlgEvents *)s)->refs); }
static HRESULT WINAPI dev_ok(IFileDialogEvents *s, IFileDialog *d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI dev_fchg(IFileDialogEvents *s, IFileDialog *d, IShellItem *i) { (void)s;(void)d;(void)i; return S_OK; }
static HRESULT WINAPI dev_fc(IFileDialogEvents *s, IFileDialog *d) {
    TestDlgEvents *t = (TestDlgEvents *)s;
    if (t->drive_headless && d) {
        t->drive_headless = FALSE;
        IOleWindow *ow = NULL;
        if (IFileDialog_QueryInterface(d, &IID_IOleWindow, (void **)&ow) == S_OK && ow) {
            HWND hw = NULL;
            if (IOleWindow_GetWindow(ow, &hw) == S_OK && hw) {
                PostMessageW(hw, WM_COMMAND, 100, 0);
                PostMessageW(hw, WM_COMMAND, IDOK, 0);
            }
            IOleWindow_Release(ow);
        }
    }
    return S_OK;
}
static HRESULT WINAPI dev_sc(IFileDialogEvents *s, IFileDialog *d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI dev_sv(IFileDialogEvents *s, IFileDialog *d, IShellItem *i, FDE_SHAREVIOLATION_RESPONSE *r) { (void)s;(void)d;(void)i;*r=FDESVR_DEFAULT; return S_OK; }
static HRESULT WINAPI dev_tc(IFileDialogEvents *s, IFileDialog *d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI dev_ov(IFileDialogEvents *s, IFileDialog *d, IShellItem *i, FDE_OVERWRITE_RESPONSE *r) { (void)s;(void)d;(void)i;*r=FDEOR_DEFAULT; return S_OK; }
static IFileDialogEventsVtbl g_dev_vtbl = { dev_qi, dev_add, dev_rel, dev_ok, dev_fchg, dev_fc, dev_sc, dev_sv, dev_tc, dev_ov };

static TestDlgEvents *from_cev(IFileDialogControlEvents *c) { return (TestDlgEvents *)((char *)c - offsetof(TestDlgEvents, cev)); }
static HRESULT WINAPI cev_qi(IFileDialogControlEvents *s, REFIID r, void **p) { return dev_qi(&from_cev(s)->ev, r, p); }
static ULONG WINAPI cev_add(IFileDialogControlEvents *s) { return dev_add(&from_cev(s)->ev); }
static ULONG WINAPI cev_rel(IFileDialogControlEvents *s) { return dev_rel(&from_cev(s)->ev); }
static HRESULT WINAPI cev_sel(IFileDialogControlEvents *s, IFileDialogCustomize *c, DWORD a, DWORD b) { (void)s;(void)c;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI cev_btn(IFileDialogControlEvents *s, IFileDialogCustomize *c, DWORD a) { (void)s;(void)c;(void)a; return S_OK; }
static HRESULT WINAPI cev_chk(IFileDialogControlEvents *s, IFileDialogCustomize *c, DWORD a, BOOL b) {
    (void)c; (void)a;
    TestDlgEvents *t = from_cev(s);
    t->chk_calls++;
    t->last_chk = b;
    return S_OK;
}
static HRESULT WINAPI cev_act(IFileDialogControlEvents *s, IFileDialogCustomize *c, DWORD a) { (void)s;(void)c;(void)a; return S_OK; }
static IFileDialogControlEventsVtbl g_cev_vtbl = { cev_qi, cev_add, cev_rel, cev_sel, cev_btn, cev_chk, cev_act };

static TestDlgEvents *from_flt(IShellItemFilter *f) { return (TestDlgEvents *)((char *)f - offsetof(TestDlgEvents, filt)); }
static HRESULT WINAPI flt_qi(IShellItemFilter *s, REFIID r, void **p) { return dev_qi(&from_flt(s)->ev, r, p); }
static ULONG WINAPI flt_add(IShellItemFilter *s) { return dev_add(&from_flt(s)->ev); }
static ULONG WINAPI flt_rel(IShellItemFilter *s) { return dev_rel(&from_flt(s)->ev); }
static HRESULT WINAPI flt_inc(IShellItemFilter *s, IShellItem *i) {
    (void)i;
    TestDlgEvents *t = from_flt(s);
    t->filt_inc_calls++;
    /* Re-entrantly clear filter during IncludeItem to verify pin prevents UAF */
    if (t->owner_dlg) IFileOpenDialog_SetFilter(t->owner_dlg, NULL);
    return S_OK;
}
static HRESULT WINAPI flt_flg(IShellItemFilter *s, IShellItem *i, SHCONTF *f) { (void)s;(void)i; *f = SHCONTF_FOLDERS | SHCONTF_NONFOLDERS; return S_OK; }
static IShellItemFilterVtbl g_flt_vtbl = { flt_qi, flt_add, flt_rel, flt_inc, flt_flg };

static void test_sinks_and_filters(void)
{
    /* FileOpenDialog: IFileDialogEvents + multi-listener IFileDialogControlEvents + re-entrant IShellItemFilter */
    IFileOpenDialog *fod = NULL;
    if (CoCreateInstance(&kCLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&fod) == S_OK && fod) {
        TestDlgEvents te1 = { { &g_dev_vtbl }, { &g_cev_vtbl }, { &g_flt_vtbl }, 1, 0, 0, FALSE, 0, TRUE, fod };
        TestDlgEvents te2 = { { &g_dev_vtbl }, { &g_cev_vtbl }, { &g_flt_vtbl }, 1, 0, 0, FALSE, 0, FALSE, NULL };
        DWORD c1 = 0, c2 = 0;
        CHECK(IFileOpenDialog_Advise(fod, &te1.ev, &c1) == S_OK && c1 != 0, "FileDialog Advise 1");
        CHECK(IFileOpenDialog_Advise(fod, &te2.ev, &c2) == S_OK && c2 != 0 && c2 != c1, "FileDialog Advise 2");
        CHECK(te1.qi_ctrl_seen == 0 && te2.qi_ctrl_seen == 0, "FileDialog Advise asks for no IFileDialogControlEvents (26100)");
        IFileDialogCustomize *cust = NULL;
        if (IFileOpenDialog_QueryInterface(fod, &IID_IFileDialogCustomize, (void **)&cust) == S_OK && cust) {
            CHECK(IFileDialogCustomize_AddCheckButton(cust, 100, L"Opt", FALSE) == S_OK, "AddCheckButton");
        }
        CHECK(IFileOpenDialog_SetFileName(fod, L"C:\\Windows\\win.ini") == S_OK, "SetFileName");
        CHECK(IFileOpenDialog_SetFilter(fod, &te1.filt) == S_OK, "FileDialog SetFilter");
        CHECK(IFileOpenDialog_Show(fod, NULL) == S_OK, "FileDialog Show headless");
        /* Checkbox must toggle ONCE (FALSE->TRUE) and deliver identical TRUE to BOTH listeners */
        CHECK(te1.chk_calls == 1 && te1.last_chk == TRUE, "Listener 1 chk_calls=%d last_chk=%d", te1.chk_calls, te1.last_chk);
        CHECK(te2.chk_calls == 1 && te2.last_chk == TRUE, "Listener 2 chk_calls=%d last_chk=%d", te2.chk_calls, te2.last_chk);
        if (cust) {
            BOOL final_chk = FALSE;
            CHECK(IFileDialogCustomize_GetCheckButtonState(cust, 100, &final_chk) == S_OK && final_chk == TRUE,
                  "CheckButton toggled once (final=%d)", final_chk);
            IFileDialogCustomize_Release(cust);
        }
        CHECK(te1.filt_inc_calls == 1, "IncludeItem invoked with re-entrant SetFilter(NULL) (%d)", te1.filt_inc_calls);
        CHECK(IFileOpenDialog_SetFilter(fod, NULL) == S_OK, "FileDialog SetFilter(NULL)");
        CHECK(IFileOpenDialog_Unadvise(fod, c1) == S_OK, "FileDialog Unadvise 1");
        CHECK(IFileOpenDialog_Unadvise(fod, c2) == S_OK, "FileDialog Unadvise 2");
        CHECK(te1.refs == 1 && te2.refs == 1, "FileDialog sink refs balanced (%ld, %ld)", te1.refs, te2.refs);
        IFileOpenDialog_Release(fod);
    }

    /* ITransferAdviseSink */
    IShellItem *win_item = NULL;
    if (SHCreateItemFromParsingName(L"C:\\Windows", NULL, &IID_IShellItem, (void **)&win_item) == S_OK && win_item) {
        ITransferSource *ts = NULL;
        if (IShellItem_BindToHandler(win_item, NULL, &kBHID_Transfer, &kIID_ITransferSource, (void **)&ts) == S_OK && ts) {
            TestTransferSink sink = { { &g_ts_vtbl }, 1 };
            DWORD cookie = 0;
            CHECK(ITransferSource_Advise(ts, &sink.iface, &cookie) == S_OK && cookie != 0, "ITransferSource::Advise");
            CHECK(ITransferSource_EnterFolder(ts, win_item) == S_OK && g_ts_state_calls == 1 && g_ts_last_state == 1, "EnterFolder -> TS_PERFORMING");
            CHECK(ITransferSource_LeaveFolder(ts, win_item) == S_OK && g_ts_state_calls == 2 && g_ts_last_state == 0, "LeaveFolder -> TS_NONE");
            CHECK(ITransferSource_Unadvise(ts, cookie) == S_OK, "ITransferSource::Unadvise");
            CHECK(sink.refs == 1, "ITransferAdviseSink refs balanced (%ld)", sink.refs);
            ITransferSource_Release(ts);
        }
        IShellItem_Release(win_item);
    }

    /* INameSpaceTreeControlDropHandler */
    INameSpaceTreeControl *nstc = NULL;
    if (CoCreateInstance(&kCLSID_NamespaceTreeControl, NULL, CLSCTX_INPROC_SERVER, &IID_INameSpaceTreeControl, (void **)&nstc) == S_OK && nstc) {
        TestNstcDropHandler dh = { { &g_dh_vtbl }, 1 };
        DWORD cookie = 0;
        CHECK(INameSpaceTreeControl_TreeAdvise(nstc, (IUnknown *)&dh.iface, &cookie) == S_OK && cookie != 0, "NSTC TreeAdvise drop handler");
        IDropTarget *dt = NULL;
        CHECK(INameSpaceTreeControl_QueryInterface(nstc, &IID_IDropTarget, (void **)&dt) == S_OK && dt, "NSTC QI IDropTarget");
        if (dt) {
            POINTL pt = { 0, 0 };
            DWORD eff = 0;
            CHECK(IDropTarget_DragEnter(dt, NULL, 0, pt, &eff) == S_OK && eff == DROPEFFECT_COPY && g_dh_enter == 1, "NSTC DragEnter");
            CHECK(IDropTarget_DragOver(dt, 0, pt, &eff) == S_OK && eff == DROPEFFECT_MOVE, "NSTC DragOver");
            CHECK(IDropTarget_Drop(dt, NULL, 0, pt, &eff) == S_OK && eff == DROPEFFECT_COPY && g_dh_drop == 1, "NSTC Drop");
            CHECK(IDropTarget_DragLeave(dt) == S_OK && g_dh_leave == 1, "NSTC DragLeave");
            IDropTarget_Release(dt);
        }
        CHECK(INameSpaceTreeControl_TreeUnadvise(nstc, cookie) == S_OK, "NSTC TreeUnadvise");
        CHECK(dh.refs == 1, "NSTC drop handler refs balanced (%ld)", dh.refs);
        INameSpaceTreeControl_Release(nstc);
    }
}

/* ---- 5. EnumObjects, Docking, PreviewHandler, NewWindowManager, SearchContext, URLSearchHook, NewShortcutHook ---- */

static void test_misc_shell_com(void)
{
    /* IEnumObjects on EnumerableObjectCollection */
    IObjectCollection *col = NULL;
    if (CoCreateInstance(&kCLSID_EnumerableObjColl, NULL, CLSCTX_INPROC_SERVER, &IID_IObjectCollection, (void **)&col) == S_OK && col) {
        IPropertyStore *a = NULL, *b = NULL;
        CoCreateInstance(&kCLSID_InMemoryPropertyStore, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyStore, (void **)&a);
        CoCreateInstance(&kCLSID_InMemoryPropertyStore, NULL, CLSCTX_INPROC_SERVER, &IID_IPropertyStore, (void **)&b);
        IObjectCollection_AddObject(col, (IUnknown *)a);
        IObjectCollection_AddObject(col, (IUnknown *)b);
        IEnumObjects *eo = NULL;
        CHECK(IObjectCollection_QueryInterface(col, &kIID_IEnumObjects, (void **)&eo) == S_OK && eo, "QI IEnumObjects");
        if (eo) {
            IPropertyStore *got = NULL;
            ULONG fetched = 0;
            CHECK(IEnumObjects_Next(eo, 1, &IID_IPropertyStore, (void **)&got, &fetched) == S_OK && fetched == 1 && got, "IEnumObjects::Next");
            if (got) IPropertyStore_Release(got);
            CHECK(IEnumObjects_Skip(eo, 1) == S_OK, "IEnumObjects::Skip");
            CHECK(IEnumObjects_Reset(eo) == S_OK, "IEnumObjects::Reset");
            IEnumObjects *cl = NULL;
            CHECK(IEnumObjects_Clone(eo, &cl) == S_OK && cl, "IEnumObjects::Clone");
            if (cl) IEnumObjects_Release(cl);
            IEnumObjects_Release(eo);
        }
        if (a) IPropertyStore_Release(a);
        if (b) IPropertyStore_Release(b);
        IObjectCollection_Release(col);
    }

    /* IDockingWindow, IDockingWindowFrame, IPreviewHandlerFrame, INewWindowManager on ExplorerBrowser & ShellBrowserWindow */
    IExplorerBrowser *eb = NULL;
    if (CoCreateInstance(&kCLSID_ExplorerBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IExplorerBrowser, (void **)&eb) == S_OK && eb) {
        IDockingWindow *dw = NULL;
        CHECK(IExplorerBrowser_QueryInterface(eb, &kIID_IDockingWindow, (void **)&dw) == S_OK && dw, "QI IDockingWindow");
        if (dw) {
            RECT rc = { 0, 0, 100, 100 };
            CHECK(IDockingWindow_ShowDW(dw, TRUE) == S_OK, "ShowDW");
            CHECK(IDockingWindow_ResizeBorderDW(dw, &rc, NULL, FALSE) == S_OK, "ResizeBorderDW");
            CHECK(IDockingWindow_CloseDW(dw, 0) == S_OK, "CloseDW");
            IDockingWindow_Release(dw);
        }

        IDockingWindowFrameC *dwf = NULL;
        CHECK(IExplorerBrowser_QueryInterface(eb, &kIID_IDockingWindowFrame, (void **)&dwf) == S_OK && dwf, "QI IDockingWindowFrame");
        if (dwf) {
            IUnknown *found = NULL;
            CHECK(dwf->lpVtbl->AddToolbar(dwf, (IUnknown *)eb, L"MainBar", 0) == S_OK, "AddToolbar");
            CHECK(dwf->lpVtbl->FindToolbar(dwf, L"MainBar", &IID_IUnknown, (void **)&found) == S_OK && found, "FindToolbar");
            if (found) IUnknown_Release(found);
            CHECK(dwf->lpVtbl->RemoveToolbar(dwf, (IUnknown *)eb, 0) == S_OK, "RemoveToolbar");
            dwf->lpVtbl->Release(dwf);
        }

        IPreviewHandlerFrame *phf = NULL;
        CHECK(IExplorerBrowser_QueryInterface(eb, &kIID_IPreviewHandlerFrame, (void **)&phf) == S_OK && phf, "QI IPreviewHandlerFrame");
        if (phf) {
            PREVIEWHANDLERFRAMEINFO info = { (HACCEL)1, 5 };
            MSG m = { 0 };
            CHECK(IPreviewHandlerFrame_GetWindowContext(phf, &info) == S_OK && info.cAccelEntries == 0, "GetWindowContext");
            CHECK(IPreviewHandlerFrame_TranslateAccelerator(phf, &m) == S_FALSE, "Frame TranslateAccelerator");
            IPreviewHandlerFrame_Release(phf);
        }

        IServiceProvider *sp = NULL;
        if (IExplorerBrowser_QueryInterface(eb, &IID_IServiceProvider, (void **)&sp) == S_OK && sp) {
            INewWindowManager *nwm = NULL;
            CHECK(IServiceProvider_QueryService(sp, &kIID_INewWindowManager, &kIID_INewWindowManager, (void **)&nwm) == S_OK && nwm, "QueryService INewWindowManager");
            if (nwm) {
                CHECK(INewWindowManager_EvaluateNewWindow(nwm, L"https://example.com", L"_blank", L"https://src.example", L"", FALSE, 0, 0) == S_OK, "EvaluateNewWindow");
                CHECK(INewWindowManager_EvaluateNewWindow(nwm, NULL, NULL, NULL, NULL, FALSE, 0, 0) == E_INVALIDARG, "EvaluateNewWindow NULL");
                INewWindowManager_Release(nwm);
            }
            IServiceProvider_Release(sp);
        }

        /* IPreviewHandler + IPreviewHandlerVisuals on CLSID_TxtPreviewHandler */
        IPreviewHandler *ph = NULL;
        CHECK(CoCreateInstance(&kCLSID_TxtPreviewHandler, NULL, CLSCTX_INPROC_SERVER, &kIID_IPreviewHandler, (void **)&ph) == S_OK && ph, "CLSID_TxtPreviewHandler");
        if (ph) {
            IPreviewHandlerVisuals *vis = NULL;
            CHECK(IPreviewHandler_QueryInterface(ph, &kIID_IPreviewHandlerVisuals, (void **)&vis) == S_OK && vis, "QI IPreviewHandlerVisuals");
            if (vis) {
                LOGFONTW lf;
                memset(&lf, 0, sizeof(lf));
                CHECK(IPreviewHandlerVisuals_SetBackgroundColor(vis, RGB(255, 255, 255)) == S_OK, "SetBackgroundColor");
                CHECK(IPreviewHandlerVisuals_SetTextColor(vis, RGB(0, 0, 0)) == S_OK, "SetTextColor");
                CHECK(IPreviewHandlerVisuals_SetFont(vis, &lf) == S_OK, "SetFont");
                IPreviewHandlerVisuals_Release(vis);
            }
            IInitializeWithFile *iwf = NULL;
            if (IPreviewHandler_QueryInterface(ph, &kIID_IInitializeWithFile, (void **)&iwf) == S_OK && iwf) {
                CHECK(IInitializeWithFile_Initialize(iwf, L"C:\\readme.txt", STGM_READ) == S_OK, "Preview InitFile");
                IInitializeWithFile_Release(iwf);
            }
            IObjectWithSite *ows = NULL;
            if (IPreviewHandler_QueryInterface(ph, &IID_IObjectWithSite, (void **)&ows) == S_OK && ows) {
                CHECK(IObjectWithSite_SetSite(ows, (IUnknown *)eb) == S_OK, "Preview SetSite");
                IObjectWithSite_Release(ows);
            }
            RECT rc = { 0, 0, 200, 200 };
            MSG m = { 0 };
            HWND fh = NULL;
            CHECK(IPreviewHandler_SetWindow(ph, (HWND)(uintptr_t)0x1234, &rc) == S_OK, "Preview SetWindow");
            CHECK(IPreviewHandler_SetRect(ph, &rc) == S_OK, "Preview SetRect");
            CHECK(IPreviewHandler_DoPreview(ph) == S_OK, "Preview DoPreview");
            CHECK(IPreviewHandler_TranslateAccelerator(ph, &m) == S_FALSE, "Preview TranslateAccelerator");
            CHECK(IPreviewHandler_QueryFocus(ph, &fh) == S_OK, "Preview QueryFocus");
            CHECK(IPreviewHandler_Unload(ph) == S_OK, "Preview Unload");
            IPreviewHandler_Release(ph);
        }

        IExplorerBrowser_Release(eb);
    }

    /* ShellBrowserWindow -> INewWindowManager */
    IUnknown *sbw = NULL;
    CHECK(CoCreateInstance(&kCLSID_ShellBrowserWindow, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&sbw) == REGDB_E_CLASSNOTREG && !sbw,
          "ShellBrowserWindow in this process");   /* sweep183 q1440.front.ShellBrowserWindow.INPROC_SERVER */
    if (CoCreateInstance(&kCLSID_ShellBrowserWindow, NULL, CLSCTX_ALL, &IID_IUnknown, (void **)&sbw) == S_OK && sbw) {
        INewWindowManager *nwm = NULL;
        CHECK(IUnknown_QueryInterface(sbw, &kIID_INewWindowManager, (void **)&nwm) == S_OK && nwm, "ShellBrowserWindow QI INewWindowManager");
        if (nwm) INewWindowManager_Release(nwm);
        IUnknown_Release(sbw);
    }

    /* INewShortcutHookW & INewShortcutHookA on CLSID_InternetShortcut */
    INewShortcutHookWC *nshw = NULL;
    if (CoCreateInstance(&kCLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &kIID_INewShortcutHookW, (void **)&nshw) == S_OK && nshw) {
        WCHAR wbuf[256] = { 0 };
        CHECK(nshw->lpVtbl->SetReferent(nshw, L"https://titania.example/test", NULL) == S_OK, "NSHW SetReferent");
        CHECK(nshw->lpVtbl->GetReferent(nshw, wbuf, 256) == S_OK && wcscmp(wbuf, L"https://titania.example/test") == 0, "NSHW GetReferent");
        CHECK(nshw->lpVtbl->SetFolder(nshw, L"C:\\Users\\Public") == S_OK, "NSHW SetFolder");
        CHECK(nshw->lpVtbl->GetFolder(nshw, wbuf, 256) == S_OK && wcscmp(wbuf, L"C:\\Users\\Public") == 0, "NSHW GetFolder");
        CHECK(nshw->lpVtbl->GetName(nshw, wbuf, 256) == S_OK && wbuf[0] != 0, "NSHW GetName");
        CHECK(nshw->lpVtbl->GetExtension(nshw, wbuf, 256) == S_OK && wcscmp(wbuf, L".url") == 0, "NSHW GetExtension");

        INewShortcutHookAC *nsha = NULL;
        CHECK(nshw->lpVtbl->QueryInterface(nshw, &kIID_INewShortcutHookA, (void **)&nsha) == S_OK && nsha, "QI INewShortcutHookA");
        if (nsha) {
            char abuf[256] = { 0 };
            CHECK(nsha->lpVtbl->GetReferent(nsha, abuf, 256) == S_OK && strcmp(abuf, "https://titania.example/test") == 0, "NSHA GetReferent");
            CHECK(nsha->lpVtbl->GetFolder(nsha, abuf, 256) == S_OK && strcmp(abuf, "C:\\Users\\Public") == 0, "NSHA GetFolder");
            CHECK(nsha->lpVtbl->GetExtension(nsha, abuf, 256) == S_OK && strcmp(abuf, ".url") == 0, "NSHA GetExtension");
            nsha->lpVtbl->Release(nsha);
        }
        nshw->lpVtbl->Release(nshw);
    }

    /* ISearchContext on SearchAssistantOC + IURLSearchHook/2 on CLSID_URLSearchHook */
    IUnknown *sa = NULL;
    if (CoCreateInstance(&kCLSID_SearchAssistantOC, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&sa) == S_OK && sa) {
        ISearchContextC *sc = NULL;
        CHECK(IUnknown_QueryInterface(sa, &kIID_ISearchContext, (void **)&sc) == S_OK && sc, "SearchAssistantOC QI ISearchContext");
        if (sc) {
            BSTR u = NULL, t = NULL;
            DWORD st = 99;
            CHECK(sc->lpVtbl->GetSearchUrl(sc, &u) == S_OK && u != NULL, "GetSearchUrl");
            CHECK(sc->lpVtbl->GetSearchText(sc, &t) == S_OK && t != NULL, "GetSearchText");
            CHECK(sc->lpVtbl->GetSearchStyle(sc, &st) == S_OK, "GetSearchStyle");
            if (u) SysFreeString(u);
            if (t) SysFreeString(t);

            IURLSearchHook2C *ush = NULL;
            CHECK(CoCreateInstance(&kCLSID_URLSearchHook, NULL, CLSCTX_INPROC_SERVER, &kIID_IURLSearchHook2, (void **)&ush) == S_OK && ush, "CLSID_URLSearchHook");
            if (ush) {
                IUnknown *ush1 = NULL;
                CHECK(ush->lpVtbl->QueryInterface(ush, &kIID_IURLSearchHook, (void **)&ush1) == S_OK && ush1, "QI IURLSearchHook");
                if (ush1) IUnknown_Release(ush1);
                WCHAR urlbuf[256];
                wcscpy(urlbuf, L"example.org");
                CHECK(ush->lpVtbl->Translate(ush, urlbuf, 0x80000001u) == E_INVALIDARG, "IURLSearchHook::Translate cch overflow");
                CHECK(ush->lpVtbl->TranslateWithSearchContext(ush, urlbuf, 0x80000001u, sc) == E_INVALIDARG, "IURLSearchHook2 cch overflow");
                CHECK(ush->lpVtbl->Translate(ush, urlbuf, 256) == S_OK && wcscmp(urlbuf, L"http://example.org") == 0, "IURLSearchHook::Translate");
                wcscpy(urlbuf, L"titania.test");
                CHECK(ush->lpVtbl->TranslateWithSearchContext(ush, urlbuf, 256, sc) == S_OK && wcscmp(urlbuf, L"http://titania.test") == 0,
                      "IURLSearchHook2::TranslateWithSearchContext");
                ush->lpVtbl->Release(ush);
            }
            sc->lpVtbl->Release(sc);
        }
        IUnknown_Release(sa);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_propsys_14();
    test_progress_activation_autoplay();
    test_shell_folder_ui_link();
    test_sinks_and_filters();
    test_misc_shell_com();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_1189_SHELL_COM_100 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1189_SHELL_COM_100 OK\n");
    return 0;
}
