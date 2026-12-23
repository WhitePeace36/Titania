/*
 * Topic 484 regression tests:
 *  - All 52 COM CLSIDs from docs/missing/p2-1-launcher-ui.md (CoCreateInstance + QI NULL/unknown/identity)
 *  - All 6 WinRT runtime classes from twinapi.appcore (RoGetActivationFactory + statics/activation)
 *  - All 6 new isolated builtin DLLs (uianimation, directmanipulation, msimtf, browseui,
 *    explorerframe, thumbcache) DllGetClassObject / DllCanUnloadNow / DllRegisterServer / DllGetVersion
 *  - Deep functional tests for IUIAnimationManager, IDirectManipulationManager, IActiveIMMApp,
 *    IAccPropServices, IUIAutomationRegistrar, IProgressDialog, IObjectCollection, IKnownFolderManager,
 *    IFileOperation (real filesystem copy/move/rename/delete/new), IThumbnailCache/ISharedBitmap,
 *    IApplicationAssociationRegistration, and invalid pointer handling.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <shlobj.h>
#include <shlguid.h>
#include <shldisp.h>
#include <objectarray.h>
#include <uianimation.h>
#include <directmanipulation.h>
#include <dimm.h>
#include <oleacc.h>
#include <uiautomationcore.h>
#include <thumbcache.h>
#include <exdisp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const GUID kBogusIID = { 0xdeadbeef, 0x1234, 0x5678, { 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };

static const GUID kClsid_UIAnimationManager           = { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
static const GUID kClsid_UIAnimationTimer             = { 0xbfcd4a0c, 0x06b6, 0x4384, { 0xb7, 0x68, 0x0d, 0xaa, 0x79, 0x2c, 0x38, 0x0e } };
static const GUID kClsid_UIAnimationTransitionFactory = { 0x8a9b1cdd, 0xfcd7, 0x419c, { 0x8b, 0x44, 0x42, 0xfd, 0x17, 0xdb, 0x18, 0x87 } };
static const GUID kClsid_UIAnimationTransitionLibrary = { 0x1d6322ad, 0xaa85, 0x4ef5, { 0xa8, 0x28, 0x86, 0xd7, 0x10, 0x67, 0xd1, 0x45 } };
static const GUID kClsid_DCompManipulationCompositor  = { 0x79dea627, 0xa08a, 0x43ac, { 0x8e, 0xf5, 0x69, 0x00, 0xb9, 0x29, 0x91, 0x26 } };
static const GUID kClsid_DirectManipulationManager    = { 0x54e211b6, 0x3650, 0x4f75, { 0x83, 0x34, 0xfa, 0x35, 0x95, 0x98, 0xe1, 0xc5 } };
static const GUID kClsid_DirectManipulationSharedMgr  = { 0x99793286, 0x77cc, 0x4b57, { 0x96, 0xdb, 0x3b, 0x35, 0x4f, 0x6f, 0x9f, 0xb5 } };
static const GUID kClsid_CActiveIMM                   = { 0x4955dd33, 0xb159, 0x11d0, { 0x8f, 0xcf, 0x00, 0xaa, 0x00, 0x6b, 0xcc, 0x59 } };
static const GUID kClsid_CActiveIMMAppEx              = { 0xc1ee01f2, 0xb3b6, 0x4a6a, { 0x9d, 0xdd, 0xe9, 0x88, 0xc0, 0x88, 0xec, 0x82 } };
static const GUID kClsid_CActiveIMMAppEx_Trident      = { 0x50d5107a, 0xd278, 0x4871, { 0x89, 0x89, 0xf4, 0xce, 0xaa, 0xf5, 0x9c, 0xfc } };
static const GUID kClsid_CAccPropServices             = { 0xb5f8350b, 0x0548, 0x48b1, { 0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7 } };
static const GUID kClsid_CUIAutomationRegistrar       = { 0x6e29fabf, 0x9977, 0x42d1, { 0x8d, 0x0e, 0xca, 0x7e, 0x61, 0xad, 0x87, 0xe6 } };
static const GUID kClsid_ACLMulti                     = { 0x00bb2765, 0x6a77, 0x11d0, { 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62 } };
static const GUID kClsid_ACListISF                    = { 0x03c036f1, 0xa186, 0x11d0, { 0x82, 0x4a, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83 } };
static const GUID kClsid_CompCatCacheDaemon           = { 0x8c7461ef, 0x2b13, 0x11d2, { 0xbe, 0x35, 0x30, 0x78, 0x30, 0x2c, 0x20, 0x30 } };
static const GUID kClsid_ProgressDialog               = { 0xf8383852, 0xfcd3, 0x11d1, { 0xa6, 0xb9, 0x00, 0x60, 0x97, 0xdf, 0x5b, 0xd4 } };
static const GUID kClsid_NamespaceTreeControl         = { 0xae054212, 0x3535, 0x4430, { 0x83, 0xed, 0xd5, 0x01, 0xaa, 0x66, 0x80, 0xe6 } };
static const GUID kClsid_CScriptErrorList             = { 0xefd01300, 0x160f, 0x11d2, { 0xbb, 0x2e, 0x00, 0x80, 0x5f, 0xf7, 0xef, 0xca } };
static const GUID kClsid_SearchAssistantOC            = { 0xb45ff030, 0x4447, 0x11d2, { 0x85, 0xde, 0x00, 0xc0, 0x4f, 0xa3, 0x5c, 0x89 } };
static const GUID kClsid_ShellBrowserWindow           = { 0xc08afd90, 0xf2a1, 0x11d1, { 0x84, 0x55, 0x00, 0xa0, 0xc9, 0x1f, 0x38, 0x80 } };
static const GUID kClsid_ShellNameSpace               = { 0x55136805, 0xb2de, 0x11d1, { 0xb9, 0xf2, 0x00, 0xa0, 0xc9, 0x8b, 0xc5, 0x47 } };
static const GUID kClsid_ShellSearchAssistantOC       = { 0x2e71fd0f, 0xaab1, 0x42c0, { 0x91, 0x46, 0x6d, 0x2c, 0x4e, 0xdc, 0xf0, 0x7d } };
static const GUID kClsid_ShellShellNameSpace          = { 0x2f2f1f96, 0x2bc1, 0x4b1c, { 0xbe, 0x28, 0xea, 0x37, 0x74, 0xf4, 0x67, 0x6a } };
static const GUID kClsid_ShellUIHelper                = { 0x64ab4bb7, 0x111e, 0x11d1, { 0x8f, 0x79, 0x00, 0xc0, 0x4f, 0xc2, 0xfb, 0xe1 } };
static const GUID kClsid_ActiveDesktop                = { 0x75048700, 0xef1f, 0x11d0, { 0x98, 0x88, 0x00, 0x60, 0x97, 0xde, 0xac, 0xf9 } };
static const GUID kClsid_AppAssocReg                  = { 0x591209c7, 0x767b, 0x42b2, { 0x9f, 0xba, 0x44, 0xee, 0x46, 0x15, 0xf2, 0xc7 } };
static const GUID kClsid_ApplicationDestinations      = { 0x86c14003, 0x4d6b, 0x4ef3, { 0xa7, 0xb4, 0x05, 0x06, 0x66, 0x3b, 0x2e, 0x68 } };
static const GUID kClsid_ApplicationDocumentLists     = { 0x86bec222, 0x30f2, 0x47e0, { 0x9f, 0x25, 0x60, 0xd1, 0x1c, 0xd7, 0x5c, 0x28 } };
static const GUID kClsid_AutoComplete                 = { 0x00bb2763, 0x6a77, 0x11d0, { 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62 } };
static const GUID kClsid_ControlPanel                 = { 0x21ec2020, 0x3aea, 0x1069, { 0xa2, 0xdd, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } };
static const GUID kClsid_DestinationList              = { 0x77f10cf0, 0x3db5, 0x4966, { 0xb5, 0x20, 0xb7, 0xc5, 0x4f, 0xd3, 0x5e, 0xd6 } };
static const GUID kClsid_EnumerableObjectCollection   = { 0x2d3468c1, 0x36a7, 0x43b6, { 0xac, 0x24, 0xd3, 0xf0, 0x2f, 0xd9, 0x60, 0x7a } };
static const GUID kClsid_ExplorerBrowser              = { 0x71f96385, 0xddd6, 0x48d3, { 0xa0, 0xc1, 0xae, 0x06, 0xe8, 0xb0, 0x55, 0xfb } };
static const GUID kClsid_FileOperation                = { 0x3ad05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09 } };
static const GUID kClsid_FolderShortcut               = { 0x0afaced1, 0xe828, 0x11d1, { 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d } };
static const GUID kClsid_KnownFolderManager           = { 0x4df0c730, 0xdf9d, 0x4ae3, { 0x91, 0x53, 0xaa, 0x6b, 0x82, 0xe9, 0x79, 0x5a } };
static const GUID kClsid_MruLongList                  = { 0x53bd6b4e, 0x3780, 0x4693, { 0xaf, 0xc3, 0x71, 0x61, 0xc2, 0xf3, 0xee, 0x9c } };
static const GUID kClsid_MyDocuments                  = { 0x450d8fba, 0xad25, 0x11d0, { 0x98, 0xa8, 0x08, 0x00, 0x36, 0x1b, 0x11, 0x03 } };
static const GUID kClsid_NetworkPlaces                = { 0x208d2c60, 0x3aea, 0x1069, { 0xa2, 0xd7, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } };
static const GUID kClsid_NewMenu                      = { 0xd969a300, 0xe7ff, 0x11d0, { 0xa9, 0x3b, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19 } };
static const GUID kClsid_Printers                     = { 0x2227a280, 0x3aea, 0x1069, { 0xa2, 0xde, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d } };
static const GUID kClsid_RecycleBin                   = { 0x645ff040, 0x5081, 0x101b, { 0x9f, 0x08, 0x00, 0xaa, 0x00, 0x2f, 0x95, 0x4e } };
static const GUID kClsid_Shell                        = { 0x13709620, 0xc279, 0x11ce, { 0xa4, 0x9e, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kClsid_ShellDispatchInproc          = { 0x0a89a860, 0xd7b1, 0x11ce, { 0x83, 0x50, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kClsid_ShellFolderView              = { 0x62112aa1, 0xebe4, 0x11cf, { 0xa5, 0xfb, 0x00, 0x20, 0xaf, 0xe7, 0x29, 0x2d } };
static const GUID kClsid_ShellFolderViewOC            = { 0x9ba05971, 0xf6a8, 0x11cf, { 0xa4, 0x42, 0x00, 0xa0, 0xc9, 0x0a, 0x8f, 0x39 } };
static const GUID kClsid_ShellImageDataFactory        = { 0x66e4e4fb, 0xf385, 0x4dd0, { 0x8d, 0x74, 0xa2, 0xef, 0xd1, 0xbc, 0x61, 0x78 } };
static const GUID kClsid_ShellItem                    = { 0x9ac9fbe1, 0xe0a2, 0x4ad6, { 0xb4, 0xee, 0xe2, 0x12, 0x01, 0x3e, 0xa9, 0x17 } };
static const GUID kClsid_UnixDosFolder                = { 0x9d20aae8, 0x0625, 0x44b0, { 0x9c, 0xa7, 0x71, 0x88, 0x9c, 0x22, 0x54, 0xd9 } };
static const GUID kClsid_UnixFolder                   = { 0xcc702eb2, 0x7dc5, 0x11d9, { 0xc6, 0x87, 0x00, 0x04, 0x23, 0x8a, 0x01, 0xcd } };
static const GUID kClsid_LocalThumbnailCache          = { 0x50ef4544, 0xac9f, 0x4a8e, { 0xb2, 0x1b, 0x8a, 0x26, 0x18, 0x0d, 0xb1, 0x3f } };
static const GUID kClsid_SharedBitmap                 = { 0x4db26476, 0x6787, 0x4046, { 0xb8, 0x36, 0xe8, 0x41, 0x2a, 0x9e, 0x8a, 0x27 } };

static void test_all_52_com_clsids(void)
{
    static const struct { const char *name; const GUID *clsid; const GUID *iface; } kClasses[52] = {
        { "UIAnimationManager",                 &kClsid_UIAnimationManager,           &IID_IUIAnimationManager },
        { "UIAnimationTimer",                   &kClsid_UIAnimationTimer,             &IID_IUIAnimationTimer },
        { "UIAnimationTransitionFactory",       &kClsid_UIAnimationTransitionFactory, &IID_IUIAnimationTransitionFactory },
        { "UIAnimationTransitionLibrary",       &kClsid_UIAnimationTransitionLibrary, &IID_IUIAnimationTransitionLibrary },
        { "DCompManipulationCompositor",        &kClsid_DCompManipulationCompositor,  &IID_IDirectManipulationCompositor },
        { "DirectManipulationManager",          &kClsid_DirectManipulationManager,    &IID_IDirectManipulationManager },
        { "DirectManipulationSharedManager",    &kClsid_DirectManipulationSharedMgr,  &IID_IDirectManipulationManager2 },
        { "CActiveIMM",                         &kClsid_CActiveIMM,                   &IID_IActiveIMMApp },
        { "CActiveIMMAppEx",                    &kClsid_CActiveIMMAppEx,              &IID_IActiveIMMApp },
        { "CActiveIMMAppEx_Trident",            &kClsid_CActiveIMMAppEx_Trident,      &IID_IActiveIMMMessagePumpOwner },
        { "CAccPropServices",                   &kClsid_CAccPropServices,             &IID_IAccPropServices },
        { "CUIAutomationRegistrar",             &kClsid_CUIAutomationRegistrar,       &IID_IUIAutomationRegistrar },
        { "ACLMulti",                           &kClsid_ACLMulti,                     &IID_IACList },
        { "ACListISF",                          &kClsid_ACListISF,                    &IID_IACList2 },
        { "CompCatCacheDaemon",                 &kClsid_CompCatCacheDaemon,           &IID_IUnknown },
        { "ProgressDialog",                     &kClsid_ProgressDialog,               &IID_IProgressDialog },
        { "NamespaceTreeControl",               &kClsid_NamespaceTreeControl,         &IID_INameSpaceTreeControl2 },
        { "CScriptErrorList",                   &kClsid_CScriptErrorList,             &IID_IScriptErrorList },
        { "SearchAssistantOC",                  &kClsid_SearchAssistantOC,            &IID_ISearchAssistantOC },
        { "ShellBrowserWindow",                 &kClsid_ShellBrowserWindow,           &IID_IWebBrowser2 },
        { "ShellNameSpace",                     &kClsid_ShellNameSpace,               &IID_IShellNameSpace },
        { "ShellSearchAssistantOC",             &kClsid_ShellSearchAssistantOC,       &IID_ISearchAssistantOC },
        { "ShellShellNameSpace",                &kClsid_ShellShellNameSpace,          &IID_IShellNameSpace },
        { "ShellUIHelper",                      &kClsid_ShellUIHelper,                &IID_IShellUIHelper },
        { "ActiveDesktop",                      &kClsid_ActiveDesktop,                &IID_IActiveDesktop },
        { "ApplicationAssociationRegistration", &kClsid_AppAssocReg,                  &IID_IApplicationAssociationRegistration },
        { "ApplicationDestinations",            &kClsid_ApplicationDestinations,      &IID_IApplicationDestinations },
        { "ApplicationDocumentLists",           &kClsid_ApplicationDocumentLists,     &IID_IApplicationDocumentLists },
        { "AutoComplete",                       &kClsid_AutoComplete,                 &IID_IAutoComplete2 },
        { "ControlPanel",                       &kClsid_ControlPanel,                 &IID_IShellFolder },
        { "DestinationList",                    &kClsid_DestinationList,              &IID_ICustomDestinationList },
        { "EnumerableObjectCollection",         &kClsid_EnumerableObjectCollection,   &IID_IObjectCollection },
        { "ExplorerBrowser",                    &kClsid_ExplorerBrowser,              &IID_IExplorerBrowser },
        { "FileOperation",                      &kClsid_FileOperation,                &IID_IFileOperation },
        { "FolderShortcut",                     &kClsid_FolderShortcut,               &IID_IShellFolder },
        { "KnownFolderManager",                 &kClsid_KnownFolderManager,           &IID_IKnownFolderManager },
        { "MruLongList",                        &kClsid_MruLongList,                  &IID_IPersist },
        { "MyDocuments",                        &kClsid_MyDocuments,                  &IID_IShellFolder },
        { "NetworkPlaces",                      &kClsid_NetworkPlaces,                &IID_IShellFolder },
        { "NewMenu",                            &kClsid_NewMenu,                      &IID_IPersist },
        { "Printers",                           &kClsid_Printers,                     &IID_IShellFolder },
        { "RecycleBin",                         &kClsid_RecycleBin,                   &IID_IShellFolder },
        { "Shell",                              &kClsid_Shell,                        &IID_IShellDispatch },
        { "ShellDispatchInproc",                &kClsid_ShellDispatchInproc,          &IID_IShellDispatch },
        { "ShellFolderView",                    &kClsid_ShellFolderView,              &IID_IShellFolderViewDual },
        { "ShellFolderViewOC",                  &kClsid_ShellFolderViewOC,            &IID_IShellFolderViewDual },
        { "ShellImageDataFactory",              &kClsid_ShellImageDataFactory,        &IID_IPersist },
        { "ShellItem",                          &kClsid_ShellItem,                    &IID_IShellItem },
        { "UnixDosFolder",                      &kClsid_UnixDosFolder,                &IID_IShellFolder },
        { "UnixFolder",                         &kClsid_UnixFolder,                   &IID_IShellFolder },
        { "LocalThumbnailCache",                &kClsid_LocalThumbnailCache,          &IID_IThumbnailCache },
        { "SharedBitmap",                       &kClsid_SharedBitmap,                 &IID_ISharedBitmap },
    };

    for (size_t i = 0; i < 52; i++) {
        IUnknown *unk = NULL;
        DWORD ctx = CLSCTX_INPROC_SERVER;
        if (kClasses[i].clsid == &kClsid_ShellBrowserWindow) {   /* not in this process: sweep183 q1440.front.ShellBrowserWindow.INPROC_SERVER */
            CHECK(CoCreateInstance(kClasses[i].clsid, NULL, ctx, kClasses[i].iface, (void **)&unk) == REGDB_E_CLASSNOTREG && !unk, "ShellBrowserWindow in this process");
            ctx = CLSCTX_ALL;
        }
        HRESULT hr = CoCreateInstance(kClasses[i].clsid, NULL, ctx, kClasses[i].iface, (void **)&unk);
        CHECK(hr == S_OK && unk != NULL, "CoCreateInstance(%s) failed hr=0x%08lx", kClasses[i].name, (unsigned long)hr);
        if (!unk) continue;

        /* QI NULL ppv -> E_POINTER */
        hr = IUnknown_QueryInterface(unk, &IID_IUnknown, NULL);
        CHECK(hr == E_POINTER, "%s QI(NULL) expected E_POINTER got 0x%08lx", kClasses[i].name, (unsigned long)hr);

        /* QI unknown IID -> E_NOINTERFACE and sets *ppv = NULL */
        void *bogus = (void *)(uintptr_t)0x1234;
        hr = IUnknown_QueryInterface(unk, &kBogusIID, &bogus);
        CHECK(hr == E_NOINTERFACE && bogus == NULL, "%s QI(bogus) hr=0x%08lx bogus=%p", kClasses[i].name, (unsigned long)hr, bogus);

        /* Canonical IUnknown identity */
        IUnknown *u1 = NULL, *u2 = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IUnknown, (void **)&u1) == S_OK, "%s QI(IUnknown)#1", kClasses[i].name);
        CHECK(IUnknown_QueryInterface(u1, &IID_IUnknown, (void **)&u2) == S_OK, "%s QI(IUnknown)#2", kClasses[i].name);
        CHECK(u1 == u2, "%s canonical IUnknown mismatch", kClasses[i].name);
        if (u2) IUnknown_Release(u2);
        if (u1) IUnknown_Release(u1);
        IUnknown_Release(unk);
    }
}

static void test_new_dll_exports(void)
{
    typedef HRESULT (WINAPI *pfn_dgco)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_dcu)(void);
    typedef HRESULT (WINAPI *pfn_dgv)(void *);
    static const struct { const char *dll; const GUID *clsid; int has_ver; } kDlls[] = {
        { "uianimation.dll",        &kClsid_UIAnimationManager,        0 },
        { "directmanipulation.dll", &kClsid_DirectManipulationManager, 0 },
        { "msimtf.dll",             &kClsid_CActiveIMM,                0 },
        { "browseui.dll",           &kClsid_ProgressDialog,            1 },
        { "explorerframe.dll",      &kClsid_NamespaceTreeControl,      1 },
        { "thumbcache.dll",         &kClsid_LocalThumbnailCache,       0 },
    };
    for (size_t i = 0; i < sizeof(kDlls) / sizeof(kDlls[0]); i++) {
        HMODULE h = LoadLibraryA(kDlls[i].dll);
        CHECK(h != NULL, "LoadLibraryA(%s) failed (%lu)", kDlls[i].dll, GetLastError());
        if (!h) continue;
        pfn_dgco dgco = (pfn_dgco)GetProcAddress(h, "DllGetClassObject");
        pfn_dcu dcu = (pfn_dcu)GetProcAddress(h, "DllCanUnloadNow");
        CHECK(dgco != NULL && dcu != NULL, "%s missing DllGetClassObject/DllCanUnloadNow", kDlls[i].dll);
        if (dcu) CHECK(dcu() == S_FALSE, "%s DllCanUnloadNow", kDlls[i].dll);
        if (dgco) {
            IClassFactory *cf = NULL;
            HRESULT hr = dgco(kDlls[i].clsid, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "%s DllGetClassObject own CLSID hr=0x%08lx", kDlls[i].dll, (unsigned long)hr);
            if (cf) IClassFactory_Release(cf);

            /* Foreign CLSID rejected */
            cf = (IClassFactory *)(uintptr_t)0x1234;
            hr = dgco(&kBogusIID, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && cf == NULL, "%s foreign CLSID hr=0x%08lx", kDlls[i].dll, (unsigned long)hr);

            /* NULL ppv -> E_POINTER */
            CHECK(dgco(kDlls[i].clsid, &IID_IClassFactory, NULL) == E_POINTER, "%s dgco NULL ppv", kDlls[i].dll);
        }
        if (kDlls[i].has_ver) {
            pfn_dgv dgv = (pfn_dgv)GetProcAddress(h, "DllGetVersion");
            CHECK(dgv != NULL, "%s missing DllGetVersion", kDlls[i].dll);
            if (dgv) {
                DWORD dvi[5] = { 20, 0, 0, 0, 0 };
                CHECK(dgv(dvi) == S_OK && dvi[1] == 10, "%s DllGetVersion", kDlls[i].dll);
                CHECK(dgv(NULL) == E_INVALIDARG, "%s DllGetVersion(NULL)", kDlls[i].dll);
            }
        }
    }

    /* Existing DLL direct DllGetClassObject checks (M1) */
    {
        HMODULE h_uia = LoadLibraryA("uiautomationcore.dll");
        CHECK(h_uia != NULL, "LoadLibrary(uiautomationcore.dll)");
        if (h_uia) {
            pfn_dgco dgco = (pfn_dgco)GetProcAddress(h_uia, "DllGetClassObject");
            CHECK(dgco != NULL, "uiautomationcore DllGetClassObject");
            if (dgco) {
                IClassFactory *cf = NULL;
                HRESULT hr = dgco(&kClsid_CUIAutomationRegistrar, &IID_IClassFactory, (void **)&cf);
                CHECK(hr == S_OK && cf != NULL, "uiautomationcore DllGetClassObject(Registrar) hr=0x%08lx", (unsigned long)hr);
                if (cf) IClassFactory_Release(cf);
            }
        }
        HMODULE h_oleacc = LoadLibraryA("oleacc.dll");
        CHECK(h_oleacc != NULL, "LoadLibrary(oleacc.dll)");
        if (h_oleacc) {
            pfn_dgco dgco = (pfn_dgco)GetProcAddress(h_oleacc, "DllGetClassObject");
            CHECK(dgco != NULL, "oleacc DllGetClassObject");
            if (dgco) {
                IClassFactory *cf = NULL;
                HRESULT hr = dgco(&kClsid_CAccPropServices, &IID_IClassFactory, (void **)&cf);
                CHECK(hr == S_OK && cf != NULL, "oleacc DllGetClassObject(CAccPropServices) hr=0x%08lx", (unsigned long)hr);
                if (cf) IClassFactory_Release(cf);
                cf = (IClassFactory *)(uintptr_t)0x1234;
                hr = dgco(&kBogusIID, &IID_IClassFactory, (void **)&cf);
                CHECK(hr == CLASS_E_CLASSNOTAVAILABLE && cf == NULL, "oleacc foreign CLSID");
            }
        }
        /* msimtf MsimtfIsGuidMapEnable returns BOOL (L1) */
        HMODULE h_msimtf = LoadLibraryA("msimtf.dll");
        if (h_msimtf) {
            typedef BOOL (WINAPI *pfn_gme)(HIMC, BOOL *);
            pfn_gme gme = (pfn_gme)GetProcAddress(h_msimtf, "MsimtfIsGuidMapEnable");
            CHECK(gme != NULL, "msimtf MsimtfIsGuidMapEnable export");
            if (gme) {
                BOOL en = TRUE;
                CHECK(gme(NULL, &en) == TRUE && en == FALSE, "MsimtfIsGuidMapEnable(valid)==TRUE");
                CHECK(gme(NULL, NULL) == FALSE, "MsimtfIsGuidMapEnable(NULL)==FALSE");
            }
        }
    }
}

static void test_uianimation(void)
{
    IUIAnimationManager *mgr = NULL;
    IUIAnimationManager2 *mgr2 = NULL;
    IUIAnimationTransitionLibrary *lib = NULL;
    IUIAnimationTimer *timer = NULL;

    CHECK(CoCreateInstance(&kClsid_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAnimationManager, (void **)&mgr) == S_OK, "UIAnimationManager");
    CHECK(IUIAnimationManager_QueryInterface(mgr, &IID_IUIAnimationManager2, (void **)&mgr2) == S_OK, "QI IUIAnimationManager2");
    /* Canonical identity across tear-off */
    IUnknown *u1 = NULL, *u2 = NULL;
    CHECK(IUIAnimationManager_QueryInterface(mgr, &IID_IUnknown, (void **)&u1) == S_OK, "mgr QI IUnknown");
    CHECK(IUIAnimationManager2_QueryInterface(mgr2, &IID_IUnknown, (void **)&u2) == S_OK, "mgr2 QI IUnknown");
    CHECK(u1 == u2, "UIAnimationManager tear-off canonical identity");
    IUnknown_Release(u1);
    IUnknown_Release(u2);

    CHECK(CoCreateInstance(&kClsid_UIAnimationTransitionLibrary, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAnimationTransitionLibrary, (void **)&lib) == S_OK, "UIAnimationTransitionLibrary");
    CHECK(CoCreateInstance(&kClsid_UIAnimationTimer, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAnimationTimer, (void **)&timer) == S_OK, "UIAnimationTimer");

    IUIAnimationVariable *var = NULL;
    CHECK(IUIAnimationManager_CreateAnimationVariable(mgr, 10.0, &var) == S_OK && var != NULL, "CreateAnimationVariable");
    CHECK(IUIAnimationManager_CreateAnimationVariable(mgr, 10.0, NULL) == E_POINTER, "CreateAnimationVariable(NULL)");
    CHECK(IUIAnimationVariable_SetLowerBound(var, 0.0) == S_OK, "SetLowerBound");
    CHECK(IUIAnimationVariable_SetUpperBound(var, 100.0) == S_OK, "SetUpperBound");
    CHECK(IUIAnimationVariable_SetTag(var, (IUnknown *)mgr, 42) == S_OK, "var SetTag");

    IUIAnimationVariable *tagged = NULL;
    CHECK(IUIAnimationManager_GetVariableFromTag(mgr, (IUnknown *)mgr, 42, &tagged) == S_OK && tagged == var, "GetVariableFromTag");
    if (tagged) IUIAnimationVariable_Release(tagged);

    IUIAnimationTransition *trans = NULL;
    CHECK(IUIAnimationTransitionLibrary_CreateLinearTransition(lib, 2.0, 50.0, &trans) == S_OK && trans != NULL, "CreateLinearTransition");
    double dur = 0.0;
    CHECK(IUIAnimationTransition_GetDuration(trans, &dur) == S_OK && fabs(dur - 2.0) < 1e-6, "GetDuration=%.3f", dur);

    IUIAnimationStoryboard *sb = NULL;
    CHECK(IUIAnimationManager_CreateStoryboard(mgr, &sb) == S_OK && sb != NULL, "CreateStoryboard");
    CHECK(IUIAnimationStoryboard_AddTransition(sb, var, trans) == S_OK, "AddTransition");

    UI_ANIMATION_SCHEDULING_RESULT sres = 0;
    CHECK(IUIAnimationStoryboard_Schedule(sb, 1.0, &sres) == S_OK && sres == UI_ANIMATION_SCHEDULING_SUCCEEDED, "Schedule");

    UI_ANIMATION_MANAGER_STATUS st = 0;
    CHECK(IUIAnimationManager_GetStatus(mgr, &st) == S_OK && st == UI_ANIMATION_MANAGER_BUSY, "Manager BUSY");

    UI_ANIMATION_UPDATE_RESULT ures = 0;
    CHECK(IUIAnimationManager_Update(mgr, 2.0, &ures) == S_OK && ures == UI_ANIMATION_UPDATE_VARIABLES_CHANGED, "Update(2.0)");
    double val = 0.0, fval = 0.0, pval = 0.0;
    INT32 ival = 0;
    CHECK(IUIAnimationVariable_GetValue(var, &val) == S_OK && fabs(val - 30.0) < 1e-6, "midpoint val=%.3f", val);
    CHECK(IUIAnimationVariable_GetFinalValue(var, &fval) == S_OK && fabs(fval - 50.0) < 1e-6, "final val=%.3f", fval);
    CHECK(IUIAnimationVariable_GetPreviousValue(var, &pval) == S_OK && fabs(pval - 10.0) < 1e-6, "prev val=%.3f", pval);
    CHECK(IUIAnimationVariable_GetIntegerValue(var, &ival) == S_OK && ival == 30, "int val=%d", (int)ival);

    CHECK(IUIAnimationManager_Update(mgr, 3.5, &ures) == S_OK, "Update(3.5)");
    CHECK(IUIAnimationVariable_GetValue(var, &val) == S_OK && fabs(val - 50.0) < 1e-6, "completed val=%.3f", val);
    CHECK(IUIAnimationManager_GetStatus(mgr, &st) == S_OK && st == UI_ANIMATION_MANAGER_IDLE, "Manager IDLE");

    /* Timer */
    CHECK(IUIAnimationTimer_IsEnabled(timer) == S_FALSE, "timer initially disabled");
    CHECK(IUIAnimationTimer_Enable(timer) == S_OK && IUIAnimationTimer_IsEnabled(timer) == S_OK, "timer enabled");
    double tsec = -1.0;
    CHECK(IUIAnimationTimer_GetTime(timer, &tsec) == S_OK && tsec >= 0.0, "timer GetTime=%.6f", tsec);
    CHECK(IUIAnimationTimer_GetTime(timer, NULL) == E_POINTER, "timer GetTime(NULL)");

    /* C1 / M2 / L5 regressions: IUIAnimationManager2 / Variable2 / Storyboard2 / Transition2 */
    {
        double init_vec[3] = { 1.0, 2.0, 3.0 };
        IUIAnimationVariable2 *v2 = NULL;
        CHECK(IUIAnimationManager2_CreateAnimationVectorVariable(mgr2, init_vec, 3, &v2) == S_OK && v2 != NULL, "CreateAnimationVectorVariable(3)");
        CHECK(IUIAnimationManager2_CreateAnimationVectorVariable(mgr2, init_vec, 0, &v2) == E_INVALIDARG, "CreateAnimationVectorVariable(0)");
        CHECK(IUIAnimationManager2_CreateAnimationVectorVariable(mgr2, (double *)(uintptr_t)0x1, 3, &v2) == E_INVALIDARG, "CreateAnimationVectorVariable(bad ptr)");
        if (v2) {
            UINT dim = 0;
            CHECK(IUIAnimationVariable2_GetDimension(v2, &dim) == S_OK && dim == 3, "Var2 GetDimension=%u", dim);
            double out_vec[3] = { 0, 0, 0 };
            CHECK(IUIAnimationVariable2_GetVectorValue(v2, out_vec, 3) == S_OK &&
                  fabs(out_vec[0] - 1.0) < 1e-6 && fabs(out_vec[1] - 2.0) < 1e-6 && fabs(out_vec[2] - 3.0) < 1e-6,
                  "Var2 GetVectorValue");
            double lo[3] = { 0.0, 2.5, 0.0 }, hi[3] = { 10.0, 10.0, 2.5 };
            CHECK(IUIAnimationVariable2_SetLowerBoundVector(v2, lo, 3) == S_OK, "Var2 SetLowerBoundVector");
            CHECK(IUIAnimationVariable2_SetUpperBoundVector(v2, hi, 3) == S_OK, "Var2 SetUpperBoundVector");
            CHECK(IUIAnimationVariable2_GetVectorValue(v2, out_vec, 3) == S_OK &&
                  fabs(out_vec[1] - 2.5) < 1e-6 && fabs(out_vec[2] - 2.5) < 1e-6, "Var2 vector bounds clamp");

            /* Canonical IUnknown identity between v1 and v2 tear-offs */
            IUIAnimationVariable *v1 = NULL;
            IUnknown *vu1 = NULL, *vu2 = NULL;
            CHECK(IUIAnimationVariable2_QueryInterface(v2, &IID_IUIAnimationVariable, (void **)&v1) == S_OK && v1, "Var2 QI Var1");
            IUIAnimationVariable2_QueryInterface(v2, &IID_IUnknown, (void **)&vu2);
            IUIAnimationVariable_QueryInterface(v1, &IID_IUnknown, (void **)&vu1);
            CHECK(vu1 == vu2, "Var1/Var2 canonical IUnknown identity");
            if (vu1) IUnknown_Release(vu1);
            if (vu2) IUnknown_Release(vu2);
            if (v1) IUIAnimationVariable_Release(v1);
            IUIAnimationVariable2_Release(v2);
        }

        IUIAnimationVariable2 *sv2 = NULL;
        IUIAnimationStoryboard2 *sb2 = NULL;
        IUIAnimationTransition2 *tr2 = NULL;
        CHECK(IUIAnimationManager2_CreateAnimationVariable(mgr2, 0.0, &sv2) == S_OK && sv2 != NULL, "Mgr2 CreateAnimationVariable");
        CHECK(IUIAnimationManager2_CreateStoryboard(mgr2, &sb2) == S_OK && sb2 != NULL, "Mgr2 CreateStoryboard");
        CHECK(IUIAnimationTransition_QueryInterface(trans, &IID_IUIAnimationTransition2, (void **)&tr2) == S_OK && tr2 != NULL, "Trans QI Trans2");
        if (sv2 && sb2 && tr2) {
            UI_ANIMATION_KEYFRAME kf1 = NULL;
            CHECK(IUIAnimationStoryboard2_AddKeyframeAtOffset(sb2, UI_ANIMATION_KEYFRAME_STORYBOARD_START, 1.0, &kf1) == S_OK && kf1 != NULL, "Sb2 AddKeyframeAtOffset");
            CHECK(IUIAnimationStoryboard2_AddTransitionAtKeyframe(sb2, sv2, tr2, kf1) == S_OK, "Sb2 AddTransitionAtKeyframe");
            CHECK(IUIAnimationStoryboard2_SetSkipDuration(sb2, 0.25) == S_OK, "Sb2 SetSkipDuration");
            CHECK(IUIAnimationStoryboard2_RepeatBetweenKeyframes(sb2, UI_ANIMATION_KEYFRAME_STORYBOARD_START, kf1, 1.0, 0, NULL, 0, FALSE) == S_OK, "Sb2 RepeatBetweenKeyframes");
            UI_ANIMATION_SCHEDULING_RESULT sr2 = 0;
            CHECK(IUIAnimationStoryboard2_Schedule(sb2, 10.0, &sr2) == S_OK && sr2 == UI_ANIMATION_SCHEDULING_SUCCEEDED, "Sb2 Schedule");
            /* L5: at t=10.0 transition starts at offset +1.0, so value must still be 0.0 */
            double sv_val = -1.0;
            CHECK(IUIAnimationVariable2_GetValue(sv2, &sv_val) == S_OK && fabs(sv_val - 0.0) < 1e-6, "L5 delayed transition stays at start_val=%.3f", sv_val);
            /* At t=12.0 (1.0s into 2.0s transition 0->50), midpoint should be 25.0 */
            CHECK(IUIAnimationManager2_Update(mgr2, 12.0, NULL) == S_OK, "Mgr2 Update(12.0)");
            CHECK(IUIAnimationVariable2_GetValue(sv2, &sv_val) == S_OK && fabs(sv_val - 25.0) < 1e-6, "Sb2 delayed midpoint=%.3f", sv_val);
        }
        if (tr2) IUIAnimationTransition2_Release(tr2);
        if (sb2) IUIAnimationStoryboard2_Release(sb2);
        if (sv2) IUIAnimationVariable2_Release(sv2);

        /* M2: NaN / Infinity rejection in transition library */
        IUIAnimationTransition *bad_t = NULL;
        double d_nan = NAN, d_inf = INFINITY;
        CHECK(IUIAnimationTransitionLibrary_CreateAccelerateDecelerateTransition(lib, 1.0, 10.0, d_nan, 0.2, &bad_t) == E_INVALIDARG && bad_t == NULL, "M2 AccelDecel(NaN)");
        CHECK(IUIAnimationTransitionLibrary_CreateSinusoidalTransitionFromRange(lib, 1.0, 0.0, d_inf, 1.0, 0, &bad_t) == E_INVALIDARG && bad_t == NULL, "M2 SinRange(Inf)");
        CHECK(IUIAnimationTransitionLibrary_CreateCubicTransition(lib, 1.0, 10.0, d_inf, &bad_t) == E_INVALIDARG && bad_t == NULL, "M2 Cubic(Inf)");
        CHECK(IUIAnimationTransitionLibrary_CreateParabolicTransitionFromAcceleration(lib, 10.0, d_nan, 1.0, &bad_t) == E_INVALIDARG && bad_t == NULL, "M2 Parabolic(NaN)");
    }

    IUIAnimationStoryboard_Release(sb);
    IUIAnimationTransition_Release(trans);
    IUIAnimationVariable_Release(var);
    IUIAnimationManager_Shutdown(mgr);
    IUIAnimationTimer_Release(timer);
    IUIAnimationTransitionLibrary_Release(lib);
    IUIAnimationManager2_Release(mgr2);
    IUIAnimationManager_Release(mgr);
}

typedef struct TtProgressDialogVtbl {
    HRESULT (WINAPI *QueryInterface)(void *This, REFIID riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
    HRESULT (WINAPI *StartProgressDialog)(void *This, HWND hwndParent, IUnknown *punkEnableModless, DWORD dwFlags, LPCVOID pvReserved);
    HRESULT (WINAPI *StopProgressDialog)(void *This);
    HRESULT (WINAPI *SetTitle)(void *This, LPCWSTR pwzTitle);
    HRESULT (WINAPI *SetAnimation)(void *This, HINSTANCE hInstAnimation, UINT idAnimation);
    BOOL    (WINAPI *HasUserCancelled)(void *This);
    HRESULT (WINAPI *SetProgress)(void *This, DWORD dwCompleted, DWORD dwTotal);
    HRESULT (WINAPI *SetProgress64)(void *This, ULONGLONG ullCompleted, ULONGLONG ullTotal);
    HRESULT (WINAPI *SetLine)(void *This, DWORD dwLineNum, LPCWSTR pwzString, BOOL fCompactPath, LPCVOID pvReserved);
    HRESULT (WINAPI *SetCancelMsg)(void *This, LPCWSTR pwzCancelMsg, LPCVOID pvReserved);
    HRESULT (WINAPI *Timer)(void *This, DWORD dwTimerAction, LPCVOID pvReserved);
} TtProgressDialogVtbl;
typedef struct TtProgressDialog { const TtProgressDialogVtbl *lpVtbl; } TtProgressDialog;

static void test_progress_dialog(void)
{
    TtProgressDialog *pd = NULL;
    CHECK(CoCreateInstance(&kClsid_ProgressDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IProgressDialog, (void **)&pd) == S_OK && pd, "ProgressDialog");
    CHECK(pd->lpVtbl->StartProgressDialog(pd, NULL, NULL, PROGDLG_NORMAL, NULL) == S_OK, "StartProgressDialog");
    CHECK(pd->lpVtbl->SetTitle(pd, L"Installing Updates") == S_OK, "SetTitle");
    CHECK(pd->lpVtbl->SetLine(pd, 1, L"Copying files...", FALSE, NULL) == S_OK, "SetLine(1)");
    CHECK(pd->lpVtbl->SetLine(pd, 4, L"Bad line", FALSE, NULL) == E_INVALIDARG, "SetLine(4) invalid");
    CHECK(pd->lpVtbl->SetProgress(pd, 50, 100) == S_OK, "SetProgress");
    CHECK(pd->lpVtbl->SetProgress64(pd, 5000000000ULL, 10000000000ULL) == S_OK, "SetProgress64");
    CHECK(pd->lpVtbl->SetCancelMsg(pd, L"Cancelling...", NULL) == S_OK, "SetCancelMsg");
    CHECK(pd->lpVtbl->Timer(pd, PDTIMER_RESET, NULL) == S_OK, "Timer(RESET)");
    CHECK(pd->lpVtbl->HasUserCancelled(pd) == FALSE, "HasUserCancelled==FALSE");
    CHECK(pd->lpVtbl->StopProgressDialog(pd) == S_OK, "StopProgressDialog");

    /* IOleWindow tear-off identity */
    IOleWindow *ow = NULL;
    IUnknown *u1 = NULL, *u2 = NULL;
    CHECK(pd->lpVtbl->QueryInterface(pd, &IID_IOleWindow, (void **)&ow) == S_OK && ow, "PD QI IOleWindow");
    CHECK(pd->lpVtbl->QueryInterface(pd, &IID_IUnknown, (void **)&u1) == S_OK, "PD QI IUnknown");
    CHECK(IOleWindow_QueryInterface(ow, &IID_IUnknown, (void **)&u2) == S_OK, "OW QI IUnknown");
    CHECK(u1 == u2, "ProgressDialog tear-off canonical identity");
    IUnknown_Release(u1);
    IUnknown_Release(u2);
    IOleWindow_Release(ow);
    pd->lpVtbl->Release(pd);
}

static void test_object_collection(void)
{
    IObjectCollection *col = NULL;
    IObjectCollection *col2 = NULL;
    CHECK(CoCreateInstance(&kClsid_EnumerableObjectCollection, NULL, CLSCTX_INPROC_SERVER, &IID_IObjectCollection, (void **)&col) == S_OK && col, "ObjectCollection#1");
    CHECK(CoCreateInstance(&kClsid_EnumerableObjectCollection, NULL, CLSCTX_INPROC_SERVER, &IID_IObjectCollection, (void **)&col2) == S_OK && col2, "ObjectCollection#2");

    TtProgressDialog *item1 = NULL, *item2 = NULL;
    CHECK(CoCreateInstance(&kClsid_ProgressDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IProgressDialog, (void **)&item1) == S_OK, "item1");
    CHECK(CoCreateInstance(&kClsid_ProgressDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IProgressDialog, (void **)&item2) == S_OK, "item2");

    CHECK(IObjectCollection_AddObject(col, (IUnknown *)item1) == S_OK, "AddObject#1");
    CHECK(IObjectCollection_AddObject(col, (IUnknown *)item2) == S_OK, "AddObject#2");
    CHECK(IObjectCollection_AddObject(col, NULL) == E_INVALIDARG, "AddObject(NULL)");

    UINT cnt = 0;
    CHECK(IObjectCollection_GetCount(col, &cnt) == S_OK && cnt == 2, "GetCount==%u", cnt);
    CHECK(IObjectCollection_GetCount(col, NULL) == E_POINTER, "GetCount(NULL)");

    TtProgressDialog *got = NULL;
    CHECK(IObjectCollection_GetAt(col, 0, &IID_IProgressDialog, (void **)&got) == S_OK && got == item1, "GetAt(0)");
    if (got) got->lpVtbl->Release(got);
    CHECK(IObjectCollection_GetAt(col, 5, &IID_IProgressDialog, (void **)&got) == E_INVALIDARG, "GetAt(OOB)");

    /* AddFromArray */
    CHECK(IObjectCollection_AddFromArray(col2, (IObjectArray *)col) == S_OK, "AddFromArray");
    CHECK(IObjectCollection_GetCount(col2, &cnt) == S_OK && cnt == 2, "col2 GetCount==%u", cnt);

    /* IEnumUnknown tear-off */
    IEnumUnknown *eu = NULL;
    CHECK(IObjectCollection_QueryInterface(col, &IID_IEnumUnknown, (void **)&eu) == S_OK && eu, "QI IEnumUnknown");
    IUnknown *u1 = NULL, *u2 = NULL;
    IObjectCollection_QueryInterface(col, &IID_IUnknown, (void **)&u1);
    IEnumUnknown_QueryInterface(eu, &IID_IUnknown, (void **)&u2);
    CHECK(u1 == u2, "ObjectCollection IEnumUnknown identity");
    IUnknown_Release(u1);
    IUnknown_Release(u2);

    IUnknown *batch[2] = { NULL, NULL };
    ULONG fetched = 0;
    CHECK(IEnumUnknown_Next(eu, 2, batch, &fetched) == S_OK && fetched == 2, "IEnumUnknown Next fetched=%lu", (unsigned long)fetched);
    if (batch[0]) IUnknown_Release(batch[0]);
    if (batch[1]) IUnknown_Release(batch[1]);
    IEnumUnknown_Release(eu);

    CHECK(IObjectCollection_RemoveObjectAt(col, 0) == S_OK, "RemoveObjectAt(0)");
    CHECK(IObjectCollection_GetCount(col, &cnt) == S_OK && cnt == 1, "GetCount after remove==%u", cnt);
    CHECK(IObjectCollection_Clear(col) == S_OK, "Clear");
    CHECK(IObjectCollection_GetCount(col, &cnt) == S_OK && cnt == 0, "GetCount after clear==%u", cnt);

    item1->lpVtbl->Release(item1);
    item2->lpVtbl->Release(item2);
    IObjectCollection_Release(col2);
    IObjectCollection_Release(col);
}

static void test_known_folder_manager(void)
{
    IKnownFolderManager *kfm = NULL;
    CHECK(CoCreateInstance(&kClsid_KnownFolderManager, NULL, CLSCTX_INPROC_SERVER, &IID_IKnownFolderManager, (void **)&kfm) == S_OK && kfm, "KnownFolderManager");

    GUID *ids = NULL;
    UINT count = 0;
    CHECK(IKnownFolderManager_GetFolderIds(kfm, &ids, &count) == S_OK && ids != NULL && count >= 30, "GetFolderIds count=%u", count);
    if (ids) CoTaskMemFree(ids);

    GUID fid = { 0 };
    CHECK(IKnownFolderManager_FolderIdFromCsidl(kfm, CSIDL_PERSONAL, &fid) == S_OK, "FolderIdFromCsidl(PERSONAL)");
    int csidl = -1;
    CHECK(IKnownFolderManager_FolderIdToCsidl(kfm, &fid, &csidl) == S_OK && csidl == CSIDL_PERSONAL, "FolderIdToCsidl=%d", csidl);

    IKnownFolder *kf = NULL;
    CHECK(IKnownFolderManager_GetFolder(kfm, &fid, &kf) == S_OK && kf != NULL, "GetFolder(Documents)");
    if (kf) {
        LPWSTR path = NULL;
        CHECK(IKnownFolder_GetPath(kf, 0, &path) == S_OK && path != NULL && path[0] != 0, "IKnownFolder::GetPath");
        if (path) {
            IKnownFolder *found = NULL;
            CHECK(IKnownFolderManager_FindFolderFromPath(kfm, path, FFFP_EXACTMATCH, &found) == S_OK && found != NULL, "FindFolderFromPath");
            if (found) IKnownFolder_Release(found);
            CoTaskMemFree(path);
        }
        KNOWNFOLDER_DEFINITION def;
        memset(&def, 0, sizeof(def));
        CHECK(IKnownFolder_GetFolderDefinition(kf, &def) == S_OK && def.pszName != NULL, "GetFolderDefinition");
        if (def.pszName) CoTaskMemFree(def.pszName);
        if (def.pszDescription) CoTaskMemFree(def.pszDescription);
        IKnownFolder_Release(kf);
    }

    IKnownFolder *by_name = NULL;
    CHECK(IKnownFolderManager_GetFolderByName(kfm, L"desktop", &by_name) == S_OK && by_name != NULL, "GetFolderByName(desktop)");
    if (by_name) IKnownFolder_Release(by_name);

    /* Custom RegisterFolder / UnregisterFolder */
    static const GUID kCustomKf = { 0x48440001, 0x1111, 0x4222, { 0x80, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 } };
    KNOWNFOLDER_DEFINITION cdef;
    memset(&cdef, 0, sizeof(cdef));
    cdef.category = KF_CATEGORY_PERUSER;
    cdef.pszName = (LPWSTR)L"TitaniaCustomFolder484";
    cdef.pszRelativePath = (LPWSTR)L"C:\\users\\Public\\Custom484";
    CHECK(IKnownFolderManager_RegisterFolder(kfm, &kCustomKf, &cdef) == S_OK, "RegisterFolder");
    IKnownFolder *ckf = NULL;
    CHECK(IKnownFolderManager_GetFolderByName(kfm, L"TitaniaCustomFolder484", &ckf) == S_OK && ckf != NULL, "GetFolderByName(custom)");
    if (ckf) IKnownFolder_Release(ckf);
    /* L3: FindFolderFromPath finds custom_ folders AND normalizes forward slashes */
    IKnownFolder *ckf_path = NULL;
    CHECK(IKnownFolderManager_FindFolderFromPath(kfm, L"C:/users/Public/Custom484/", FFFP_EXACTMATCH, &ckf_path) == S_OK && ckf_path != NULL, "L3 FindFolderFromPath(custom + forward slashes)");
    if (ckf_path) IKnownFolder_Release(ckf_path);
    CHECK(IKnownFolderManager_UnregisterFolder(kfm, &kCustomKf) == S_OK, "UnregisterFolder");

    CHECK(IKnownFolderManager_GetFolderIds(kfm, NULL, &count) == E_POINTER, "GetFolderIds(NULL)");
    IKnownFolderManager_Release(kfm);
}

static void test_file_operation(void)
{
    WCHAR tmp[MAX_PATH] = { 0 };
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW");
    WCHAR root[MAX_PATH], sub[MAX_PATH], f1[MAX_PATH], fcopy[MAX_PATH], frename[MAX_PATH], fmoved[MAX_PATH];
    swprintf(root, MAX_PATH, L"%stt_fo484_%lu", tmp, (unsigned long)GetCurrentProcessId());
    swprintf(sub, MAX_PATH, L"%s\\sub", root);
    swprintf(f1, MAX_PATH, L"%s\\orig.txt", root);
    swprintf(fcopy, MAX_PATH, L"%s\\copied.txt", sub);
    swprintf(frename, MAX_PATH, L"%s\\renamed.txt", root);
    swprintf(fmoved, MAX_PATH, L"%s\\moved.txt", sub);
    CreateDirectoryW(root, NULL);
    CreateDirectoryW(sub, NULL);

    IFileOperation *fo = NULL;
    CHECK(CoCreateInstance(&kClsid_FileOperation, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOperation, (void **)&fo) == S_OK && fo, "FileOperation");

    IShellItem *siRoot = NULL, *siSub = NULL;
    CHECK(SHCreateItemFromParsingName(root, NULL, &IID_IShellItem, (void **)&siRoot) == S_OK && siRoot, "SI root");
    CHECK(SHCreateItemFromParsingName(sub, NULL, &IID_IShellItem, (void **)&siSub) == S_OK && siSub, "SI sub");

    /* 1. NewItem -> orig.txt */
    CHECK(IFileOperation_NewItem(fo, siRoot, FILE_ATTRIBUTE_NORMAL, L"orig.txt", NULL, NULL) == S_OK, "NewItem");
    CHECK(IFileOperation_PerformOperations(fo) == S_OK, "PerformOperations(NewItem)");
    CHECK(GetFileAttributesW(f1) != INVALID_FILE_ATTRIBUTES, "orig.txt exists");

    /* 2. CopyItem -> sub\copied.txt */
    IShellItem *siF1 = NULL;
    CHECK(SHCreateItemFromParsingName(f1, NULL, &IID_IShellItem, (void **)&siF1) == S_OK && siF1, "SI orig.txt");
    CHECK(IFileOperation_CopyItem(fo, siF1, siSub, L"copied.txt", NULL) == S_OK, "CopyItem");
    CHECK(IFileOperation_PerformOperations(fo) == S_OK, "PerformOperations(CopyItem)");
    CHECK(GetFileAttributesW(fcopy) != INVALID_FILE_ATTRIBUTES, "sub\\copied.txt exists");

    /* 3. RenameItem -> renamed.txt */
    CHECK(IFileOperation_RenameItem(fo, siF1, L"renamed.txt", NULL) == S_OK, "RenameItem");
    CHECK(IFileOperation_PerformOperations(fo) == S_OK, "PerformOperations(RenameItem)");
    CHECK(GetFileAttributesW(frename) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(f1) == INVALID_FILE_ATTRIBUTES, "renamed.txt exists");
    IShellItem_Release(siF1);

    /* 4. MoveItem -> sub\moved.txt */
    IShellItem *siRen = NULL;
    CHECK(SHCreateItemFromParsingName(frename, NULL, &IID_IShellItem, (void **)&siRen) == S_OK && siRen, "SI renamed.txt");
    CHECK(IFileOperation_MoveItem(fo, siRen, siSub, L"moved.txt", NULL) == S_OK, "MoveItem");
    CHECK(IFileOperation_PerformOperations(fo) == S_OK, "PerformOperations(MoveItem)");
    CHECK(GetFileAttributesW(fmoved) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(frename) == INVALID_FILE_ATTRIBUTES, "sub\\moved.txt exists");
    IShellItem_Release(siRen);

    /* 5. DeleteItem -> remove sub\copied.txt & sub\moved.txt */
    IShellItem *siC = NULL, *siM = NULL;
    CHECK(SHCreateItemFromParsingName(fcopy, NULL, &IID_IShellItem, (void **)&siC) == S_OK, "SI fcopy");
    CHECK(SHCreateItemFromParsingName(fmoved, NULL, &IID_IShellItem, (void **)&siM) == S_OK, "SI fmoved");
    CHECK(IFileOperation_DeleteItem(fo, siC, NULL) == S_OK, "DeleteItem(fcopy)");
    CHECK(IFileOperation_DeleteItem(fo, siM, NULL) == S_OK, "DeleteItem(fmoved)");
    CHECK(IFileOperation_PerformOperations(fo) == S_OK, "PerformOperations(Delete)");
    CHECK(GetFileAttributesW(fcopy) == INVALID_FILE_ATTRIBUTES && GetFileAttributesW(fmoved) == INVALID_FILE_ATTRIBUTES, "files deleted");
    IShellItem_Release(siC);
    IShellItem_Release(siM);

    BOOL aborted = TRUE;
    CHECK(IFileOperation_GetAnyOperationsAborted(fo, &aborted) == S_OK && aborted == FALSE, "GetAnyOperationsAborted");
    CHECK(IFileOperation_GetAnyOperationsAborted(fo, NULL) == E_POINTER, "GetAnyOperationsAborted(NULL)");

    /* H3: reject illegal leaf names (':', '*', etc.) and report failure + aborted=TRUE on failed op */
    CHECK(IFileOperation_RenameItem(fo, siRoot, L"bad:name.txt", NULL) == E_INVALIDARG, "H3 RenameItem rejects ':'");
    CHECK(IFileOperation_NewItem(fo, siRoot, FILE_ATTRIBUTE_NORMAL, L"bad*name.txt", NULL, NULL) == E_INVALIDARG, "H3 NewItem rejects '*'");
    {
        WCHAR missing[MAX_PATH];
        swprintf(missing, MAX_PATH, L"%s\\does_not_exist_484.txt", root);
        IShellItem *siMiss = NULL;
        if (SHCreateItemFromParsingName(missing, NULL, &IID_IShellItem, (void **)&siMiss) == S_OK && siMiss) {
            CHECK(IFileOperation_DeleteItem(fo, siMiss, NULL) == S_OK, "H3 queue DeleteItem(missing)");
            HRESULT hr_del = IFileOperation_PerformOperations(fo);
            CHECK(FAILED(hr_del), "H3 PerformOperations(missing) failed hr=0x%08lx", (unsigned long)hr_del);
            aborted = FALSE;
            CHECK(IFileOperation_GetAnyOperationsAborted(fo, &aborted) == S_OK && aborted == TRUE, "H3 aborted==TRUE after failure");
            IShellItem_Release(siMiss);
        }
    }

    IShellItem_Release(siSub);
    IShellItem_Release(siRoot);
    IFileOperation_Release(fo);
    RemoveDirectoryW(sub);
    RemoveDirectoryW(root);
}

static void test_accprop_and_uia_registrar(void)
{
    IAccPropServices *aps = NULL;
    CHECK(CoCreateInstance(&kClsid_CAccPropServices, NULL, CLSCTX_INPROC_SERVER, &IID_IAccPropServices, (void **)&aps) == S_OK && aps, "CAccPropServices");
    BYTE *id_str = NULL;
    DWORD id_len = 0;
    HWND fake_hwnd = (HWND)(uintptr_t)0x123456;
    CHECK(IAccPropServices_ComposeHwndIdentityString(aps, fake_hwnd, 0xFFFFFFFCu, 0, &id_str, &id_len) == S_OK && id_str && id_len > 0, "ComposeHwndIdentityString");
    HWND out_h = NULL;
    DWORD out_obj = 0, out_child = 99;
    CHECK(IAccPropServices_DecomposeHwndIdentityString(aps, id_str, id_len, &out_h, &out_obj, &out_child) == S_OK &&
          out_h == fake_hwnd && out_obj == 0xFFFFFFFCu && out_child == 0, "DecomposeHwndIdentityString");
    if (id_str) CoTaskMemFree(id_str);

    static const GUID kPropName = { 0xc3a6921b, 0x4a99, 0x44f1, { 0xbc, 0xa6, 0x61, 0x18, 0x70, 0x52, 0xc4, 0x31 } };
    CHECK(IAccPropServices_SetHwndPropStr(aps, fake_hwnd, 0xFFFFFFFCu, 0, kPropName, L"MyAccessibleName") == S_OK, "SetHwndPropStr");
    CHECK(IAccPropServices_ClearHwndProps(aps, fake_hwnd, 0xFFFFFFFCu, 0, &kPropName, 1) == S_OK, "ClearHwndProps");
    CHECK(IAccPropServices_ComposeHwndIdentityString(aps, fake_hwnd, 0, 0, NULL, &id_len) == E_POINTER, "ComposeHwndIdentityString(NULL)");
    IAccPropServices_Release(aps);

    IUIAutomationRegistrar *reg = NULL;
    CHECK(CoCreateInstance(&kClsid_CUIAutomationRegistrar, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomationRegistrar, (void **)&reg) == S_OK && reg, "CUIAutomationRegistrar");
    struct UIAutomationPropertyInfo pinfo;
    memset(&pinfo, 0, sizeof(pinfo));
    pinfo.guid = kPropName;
    pinfo.pProgrammaticName = L"CustomProp484";
    pinfo.type = UIAutomationType_String;
    PROPERTYID pid1 = 0, pid2 = 0;
    CHECK(IUIAutomationRegistrar_RegisterProperty(reg, &pinfo, &pid1) == S_OK && pid1 >= 50000, "RegisterProperty#1 pid=%d", pid1);
    CHECK(IUIAutomationRegistrar_RegisterProperty(reg, &pinfo, &pid2) == S_OK && pid2 == pid1, "RegisterProperty idempotent");
    CHECK(IUIAutomationRegistrar_RegisterProperty(reg, NULL, &pid1) == E_INVALIDARG, "RegisterProperty(NULL)");
    IUIAutomationRegistrar_Release(reg);
}

static void test_dmanip_activeimm_thumbcache_assoc(void)
{
    /* DirectManipulation */
    IDirectManipulationManager2 *dm = NULL;
    CHECK(CoCreateInstance(&kClsid_DirectManipulationManager, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectManipulationManager2, (void **)&dm) == S_OK && dm, "DManipMgr2");
    IDirectManipulationViewport *vp = NULL;
    CHECK(IDirectManipulationManager2_CreateViewport(dm, NULL, NULL, &IID_IDirectManipulationViewport, (void **)&vp) == S_OK && vp, "CreateViewport");
    RECT r = { 10, 20, 310, 220 }, r2 = { 0 };
    CHECK(IDirectManipulationViewport_SetViewportRect(vp, &r) == S_OK, "SetViewportRect");
    CHECK(IDirectManipulationViewport_GetViewportRect(vp, &r2) == S_OK && r2.right == 310 && r2.bottom == 220, "GetViewportRect");
    /* C2: DirectManipulationContent::GetViewport works while alive and cleanly fails after viewport release */
    IDirectManipulationContent *pc = NULL;
    CHECK(IDirectManipulationViewport_GetPrimaryContent(vp, &IID_IDirectManipulationContent, (void **)&pc) == S_OK && pc != NULL, "GetPrimaryContent");
    if (pc) {
        IDirectManipulationViewport *vp2 = NULL;
        CHECK(IDirectManipulationContent_GetViewport(pc, &IID_IDirectManipulationViewport, (void **)&vp2) == S_OK && vp2 == vp, "Content::GetViewport alive");
        if (vp2) IDirectManipulationViewport_Release(vp2);
    }
    IDirectManipulationViewport_Release(vp);
    if (pc) {
        IDirectManipulationViewport *vp_dead = (IDirectManipulationViewport *)(uintptr_t)0x1234;
        CHECK(IDirectManipulationContent_GetViewport(pc, &IID_IDirectManipulationViewport, (void **)&vp_dead) == E_FAIL && vp_dead == NULL, "C2 Content::GetViewport after release -> E_FAIL");
        IDirectManipulationContent_Release(pc);
    }
    IDirectManipulationManager2_Release(dm);

    /* ActiveIMM */
    IActiveIMMApp *imm = NULL;
    IActiveIMMMessagePumpOwner *pump = NULL;
    CHECK(CoCreateInstance(&kClsid_CActiveIMM, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveIMMApp, (void **)&imm) == S_OK && imm, "CActiveIMM");
    CHECK(IActiveIMMApp_QueryInterface(imm, &IID_IActiveIMMMessagePumpOwner, (void **)&pump) == S_OK && pump, "QI MessagePumpOwner");
    /* M3: unwritable non-NULL out pointers return E_POINTER */
    CHECK(IActiveIMMApp_GetCandidateListCountW(imm, NULL, (DWORD *)(uintptr_t)0x1, NULL) == E_POINTER, "M3 ActiveIMM bad out ptr -> E_POINTER");
    CHECK(IActiveIMMApp_GetConversionStatus(imm, NULL, (DWORD *)(uintptr_t)0x1, NULL) == E_POINTER, "M3 GetConversionStatus bad ptr -> E_POINTER");
    HIMC himc = NULL;
    CHECK(IActiveIMMApp_CreateContext(imm, &himc) == S_OK && himc != NULL, "CreateContext");
    CHECK(IActiveIMMApp_SetOpenStatus(imm, himc, TRUE) == S_OK && IActiveIMMApp_GetOpenStatus(imm, himc) == S_OK, "OpenStatus");
    CHECK(IActiveIMMApp_DestroyContext(imm, himc) == S_OK, "DestroyContext");
    DWORD pcookie = 0;
    CHECK(IActiveIMMMessagePumpOwner_Start(pump) == S_OK && IActiveIMMMessagePumpOwner_Pause(pump, &pcookie) == S_OK && pcookie > 0, "Pump Start/Pause");
    IActiveIMMMessagePumpOwner_Release(pump);
    IActiveIMMApp_Release(imm);

    /* ThumbCache / SharedBitmap */
    ISharedBitmap *sb = NULL;
    CHECK(CoCreateInstance(&kClsid_SharedBitmap, NULL, CLSCTX_INPROC_SERVER, &IID_ISharedBitmap, (void **)&sb) == S_OK && sb, "SharedBitmap");
    {
        HBITMAP empty_h = (HBITMAP)(uintptr_t)0x1234;
        CHECK(ISharedBitmap_GetSharedBitmap(sb, &empty_h) == E_FAIL && empty_h == NULL, "H2 SharedBitmap empty -> E_FAIL");
    }
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 16;
    bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    void *bits = NULL;
    HBITMAP hbm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(hbm != NULL, "CreateDIBSection");
    if (hbm) {
        CHECK(ISharedBitmap_InitializeBitmap(sb, hbm, WTSAT_ARGB) == S_OK, "InitializeBitmap");
        SIZE sz = { 0, 0 };
        CHECK(ISharedBitmap_GetSize(sb, &sz) == S_OK && sz.cx == 16 && sz.cy == 16, "SharedBitmap GetSize=%ldx%ld", (long)sz.cx, (long)sz.cy);
        HBITMAP detached = NULL;
        CHECK(ISharedBitmap_Detach(sb, &detached) == S_OK && detached == hbm, "Detach");
        if (detached) DeleteObject(detached);
    }
    ISharedBitmap_Release(sb);

    /* ApplicationAssociationRegistration */
    IApplicationAssociationRegistration *aar = NULL;
    CHECK(CoCreateInstance(&kClsid_AppAssocReg, NULL, CLSCTX_INPROC_SERVER, &IID_IApplicationAssociationRegistration, (void **)&aar) == S_OK && aar, "AppAssocReg");
    CHECK(IApplicationAssociationRegistration_SetAppAsDefault(aar, L"TitaniaApp484", L".tt484", AT_FILEEXTENSION) == S_OK, "SetAppAsDefault");
    LPWSTR cur = NULL;
    CHECK(IApplicationAssociationRegistration_QueryCurrentDefault(aar, L".tt484", AT_FILEEXTENSION, AL_EFFECTIVE, &cur) == S_OK && cur && wcscmp(cur, L"TitaniaApp484") == 0, "QueryCurrentDefault");
    if (cur) CoTaskMemFree(cur);
    BOOL is_def = FALSE;
    CHECK(IApplicationAssociationRegistration_QueryAppIsDefault(aar, L".tt484", AT_FILEEXTENSION, AL_EFFECTIVE, L"TitaniaApp484", &is_def) == S_OK && is_def == TRUE, "QueryAppIsDefault");
    CHECK(IApplicationAssociationRegistration_ClearUserAssociations(aar) == S_OK, "ClearUserAssociations");
    IApplicationAssociationRegistration_Release(aar);
}

/* ---- WinRT runtime class tests (all 6 twinapi.appcore classes) ---- */

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pfn_RoInit)(int);
typedef void    (WINAPI *pfn_RoUninit)(void);
typedef HRESULT (WINAPI *pfn_WinCreateStr)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WinDelStr)(HSTRING_);
typedef LPCWSTR (WINAPI *pfn_WinGetBuf)(HSTRING_, UINT32 *);
typedef HRESULT (WINAPI *pfn_RoGetAF)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_RoActInst)(HSTRING_, void **);

typedef struct IInspectableVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
} IInspectableVtbl_;
typedef struct IInspectable_ { IInspectableVtbl_ *lpVtbl; } IInspectable_;

typedef struct IAnalyticsVersionInfoVtbl_ {
    IInspectableVtbl_ base;
    HRESULT (WINAPI *get_DeviceFamily)(void *, HSTRING_ *);
    HRESULT (WINAPI *get_DeviceFamilyVersion)(void *, HSTRING_ *);
} IAnalyticsVersionInfoVtbl_;
typedef struct IAnalyticsVersionInfo_ { IAnalyticsVersionInfoVtbl_ *lpVtbl; } IAnalyticsVersionInfo_;

typedef struct IAnalyticsInfoStaticsVtbl_ {
    IInspectableVtbl_ base;
    HRESULT (WINAPI *get_VersionInfo)(void *, IAnalyticsVersionInfo_ **);
    HRESULT (WINAPI *get_DeviceForm)(void *, HSTRING_ *);
} IAnalyticsInfoStaticsVtbl_;
typedef struct IAnalyticsInfoStatics_ { IAnalyticsInfoStaticsVtbl_ *lpVtbl; } IAnalyticsInfoStatics_;

typedef struct IEasVtbl_ {
    IInspectableVtbl_ base;
    HRESULT (WINAPI *get_Id)(void *, GUID *);
    HRESULT (WINAPI *get_OperatingSystem)(void *, HSTRING_ *);
    HRESULT (WINAPI *get_FriendlyName)(void *, HSTRING_ *);
    HRESULT (WINAPI *get_SystemManufacturer)(void *, HSTRING_ *);
    HRESULT (WINAPI *get_SystemProductName)(void *, HSTRING_ *);
    HRESULT (WINAPI *get_SystemSku)(void *, HSTRING_ *);
} IEasVtbl_;
typedef struct IEas_ { IEasVtbl_ *lpVtbl; } IEas_;

static void test_winrt_6_classes(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;
    pfn_WinCreateStr fn_cs = (pfn_WinCreateStr)GetProcAddress(combase, "WindowsCreateString");
    pfn_WinDelStr    fn_ds = (pfn_WinDelStr)GetProcAddress(combase, "WindowsDeleteString");
    pfn_WinGetBuf    fn_gb = (pfn_WinGetBuf)GetProcAddress(combase, "WindowsGetStringRawBuffer");
    pfn_RoGetAF      fn_af = (pfn_RoGetAF)GetProcAddress(combase, "RoGetActivationFactory");
    pfn_RoActInst    fn_ai = (pfn_RoActInst)GetProcAddress(combase, "RoActivateInstance");
    CHECK(fn_cs && fn_ds && fn_gb && fn_af && fn_ai, "WinRT combase exports present");
    if (!fn_cs || !fn_ds || !fn_gb || !fn_af || !fn_ai) return;

    static const GUID kIID_IActivationFactory         = { 0x00000035, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static const GUID kIID_IAdvertisingManagerStatics = { 0xadd3468c, 0xa273, 0x48cb, { 0xb3, 0x46, 0x35, 0x44, 0x52, 0x2d, 0x55, 0x81 } };
    static const GUID kIID_IAnalyticsInfoStatics      = { 0x1d5ee066, 0x188d, 0x5ba9, { 0x43, 0x87, 0xac, 0xae, 0xb0, 0xe7, 0xe3, 0x05 } };
    static const GUID kIID_IApplicationViewStatics2   = { 0xaf338ae5, 0xcf64, 0x423c, { 0x85, 0xe5, 0xf3, 0xe7, 0x24, 0x48, 0xfb, 0x23 } };
    static const GUID kIID_ICoreApplication           = { 0x0aacf7a4, 0x5e1d, 0x49df, { 0x80, 0x34, 0xfb, 0x6a, 0x68, 0xbc, 0x5e, 0xd1 } };
    static const GUID kIID_IDataTransferManagerStat2  = { 0xc54ec2ec, 0x9f97, 0x4d63, { 0x98, 0x68, 0x39, 0x5e, 0x27, 0x1a, 0xd8, 0xf5 } };
    static const GUID kIID_IEasClientDeviceInfo       = { 0x54dfd981, 0x1968, 0x4ca3, { 0xb9, 0x58, 0xe5, 0x95, 0xd1, 0x65, 0x05, 0xeb } };

    static const struct { const WCHAR *cls; const GUID *statics_iid; } kWinRT[6] = {
        { L"Windows.System.UserProfile.AdvertisingManager",                          &kIID_IAdvertisingManagerStatics },
        { L"Windows.System.Profile.AnalyticsInfo",                                   &kIID_IAnalyticsInfoStatics },
        { L"Windows.UI.ViewManagement.ApplicationView",                              &kIID_IApplicationViewStatics2 },
        { L"Windows.ApplicationModel.Core.CoreApplication",                          &kIID_ICoreApplication },
        { L"Windows.ApplicationModel.DataTransfer.DataTransferManager",              &kIID_IDataTransferManagerStat2 },
        { L"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation", &kIID_IActivationFactory },
    };

    for (size_t i = 0; i < 6; i++) {
        HSTRING_ hs = NULL;
        CHECK(fn_cs(kWinRT[i].cls, (UINT32)wcslen(kWinRT[i].cls), &hs) == S_OK, "WindowsCreateString#%u", (unsigned)i);
        IInspectable_ *af = NULL, *st = NULL;
        HRESULT hr = fn_af(hs, &kIID_IActivationFactory, (void **)&af);
        CHECK(hr == S_OK && af != NULL, "RoGetActivationFactory(%ls) hr=0x%08lx", kWinRT[i].cls, (unsigned long)hr);
        if (af) {
            CHECK(af->lpVtbl->QueryInterface(af, &IID_IUnknown, NULL) == E_POINTER, "WinRT#%u QI(NULL)", (unsigned)i);
            hr = af->lpVtbl->QueryInterface(af, kWinRT[i].statics_iid, (void **)&st);
            CHECK(hr == S_OK && st != NULL, "WinRT#%u statics QI hr=0x%08lx", (unsigned)i, (unsigned long)hr);
            if (st) {
                /* Canonical IUnknown identity between factory & statics tear-off */
                void *u1 = NULL, *u2 = NULL;
                af->lpVtbl->QueryInterface(af, &IID_IUnknown, &u1);
                st->lpVtbl->QueryInterface(st, &IID_IUnknown, &u2);
                CHECK(u1 == u2, "WinRT#%u canonical IUnknown identity", (unsigned)i);
                if (u1) ((IInspectable_ *)u1)->lpVtbl->Release(u1);
                if (u2) ((IInspectable_ *)u2)->lpVtbl->Release(u2);
                st->lpVtbl->Release(st);
            }
            /* Win11 26100 (sweep102 ro_fac6:4,8,9 / winrt_ui:2): activation factories fail GetRuntimeClassName with E_ILLEGAL_METHOD_CALL. */
            HSTRING_ rcn = (HSTRING_)(uintptr_t)0x1;
            CHECK(af->lpVtbl->GetRuntimeClassName(af, &rcn) == (HRESULT)0x8000000E && rcn == NULL,
                  "WinRT#%u factory GetRuntimeClassName expected E_ILLEGAL_METHOD_CALL", (unsigned)i);
            af->lpVtbl->Release(af);
        }
        fn_ds(hs);
    }

    /* Deep check: AnalyticsInfo -> VersionInfo */
    {
        const WCHAR *nm = L"Windows.System.Profile.AnalyticsInfo";
        HSTRING_ hs = NULL;
        fn_cs(nm, (UINT32)wcslen(nm), &hs);
        IAnalyticsInfoStatics_ *ai = NULL;
        CHECK(fn_af(hs, &kIID_IAnalyticsInfoStatics, (void **)&ai) == S_OK && ai, "AnalyticsInfoStatics");
        if (ai) {
            IAnalyticsVersionInfo_ *vi = NULL;
            CHECK(ai->lpVtbl->get_VersionInfo(ai, &vi) == S_OK && vi, "get_VersionInfo");
            if (vi) {
                HSTRING_ fam = NULL, ver = NULL;
                CHECK(vi->lpVtbl->get_DeviceFamily(vi, &fam) == S_OK && fam, "get_DeviceFamily");
                CHECK(vi->lpVtbl->get_DeviceFamilyVersion(vi, &ver) == S_OK && ver, "get_DeviceFamilyVersion");
                if (fam) {
                    UINT32 l = 0;
                    CHECK(wcscmp(fn_gb(fam, &l), L"Windows.Desktop") == 0, "DeviceFamily==Windows.Desktop");
                    fn_ds(fam);
                }
                if (ver) fn_ds(ver);
                vi->lpVtbl->base.Release(vi);
            }
            HSTRING_ form = NULL;
            CHECK(ai->lpVtbl->get_DeviceForm(ai, &form) == S_OK && form, "get_DeviceForm");
            if (form) {
                UINT32 l = 0;
                CHECK(wcscmp(fn_gb(form, &l), L"Desktop") == 0, "DeviceForm==Desktop");
                fn_ds(form);
            }
            ai->lpVtbl->base.Release(ai);
        }
        fn_ds(hs);
    }

    /* Deep check: EasClientDeviceInformation -> RoActivateInstance */
    {
        const WCHAR *nm = L"Windows.Security.ExchangeActiveSyncProvisioning.EasClientDeviceInformation";
        HSTRING_ hs = NULL;
        fn_cs(nm, (UINT32)wcslen(nm), &hs);
        IInspectable_ *inst = NULL;
        CHECK(fn_ai(hs, (void **)&inst) == S_OK && inst, "RoActivateInstance(EasClientDeviceInformation)");
        if (inst) {
            IEas_ *eas = NULL;
            CHECK(inst->lpVtbl->QueryInterface(inst, &kIID_IEasClientDeviceInfo, (void **)&eas) == S_OK && eas, "QI IEasClientDeviceInformation");
            if (eas) {
                GUID dev_id = { 0 };
                HSTRING_ os = NULL;
                CHECK(eas->lpVtbl->get_Id(eas, &dev_id) == S_OK && dev_id.Data1 != 0, "Eas get_Id");
                CHECK(eas->lpVtbl->get_OperatingSystem(eas, &os) == S_OK && os, "Eas get_OperatingSystem");
                if (os) {
                    UINT32 l = 0;
                    CHECK(wcscmp(fn_gb(os, &l), L"WINDOWS") == 0, "Eas OS==WINDOWS");
                    fn_ds(os);
                }
                eas->lpVtbl->base.Release(eas);
            }
            inst->lpVtbl->Release(inst);
        }
        fn_ds(hs);
    }

    /* M1: direct twinapi.appcore!DllGetActivationFactory for all 6 WinRT runtime classes */
    {
        HMODULE h_ta = LoadLibraryA("twinapi.appcore.dll");
        CHECK(h_ta != NULL, "LoadLibrary(twinapi.appcore.dll)");
        if (h_ta) {
            typedef HRESULT (WINAPI *pfn_dgaf)(HSTRING_, void **);
            pfn_dgaf dgaf = (pfn_dgaf)GetProcAddress(h_ta, "DllGetActivationFactory");
            CHECK(dgaf != NULL, "twinapi.appcore DllGetActivationFactory");
            if (dgaf) {
                for (size_t i = 0; i < 6; i++) {
                    HSTRING_ hs = NULL;
                    fn_cs(kWinRT[i].cls, (UINT32)wcslen(kWinRT[i].cls), &hs);
                    IInspectable_ *af = NULL;
                    HRESULT hr = dgaf(hs, (void **)&af);
                    CHECK(hr == S_OK && af != NULL, "M1 twinapi.appcore DllGetActivationFactory#%u hr=0x%08lx", (unsigned)i, (unsigned long)hr);
                    if (af) af->lpVtbl->Release(af);
                    fn_ds(hs);
                }
                CHECK(dgaf(NULL, NULL) == E_POINTER, "M1 twinapi.appcore DllGetActivationFactory(NULL,NULL)");
            }
        }
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_all_52_com_clsids();
    test_new_dll_exports();
    test_uianimation();
    test_progress_dialog();
    test_object_collection();
    test_known_folder_manager();
    test_file_operation();
    test_accprop_and_uia_registrar();
    test_dmanip_activeimm_thumbcache_assoc();
    test_winrt_6_classes();

    CoUninitialize();

    if (g_fails == 0) {
        printf("P2_1_LAUNCHER_UI_CLASSES_484 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "P2_1_LAUNCHER_UI_CLASSES_484 FAILED (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
