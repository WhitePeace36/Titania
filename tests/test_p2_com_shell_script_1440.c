/*
 * Phase 2 Wave 1F (1440): Deep COM Launcher UI / Shell / Script / RichEdit / OLE / UrlMon
 * E_NOTIMPL burn-down regression tests.
 *
 * Covers newly implemented COM methods across all 8 files:
 *  1. src/p2_launcher_ui_classes.cpp (ActiveDesktop CRUD, ExplorerBrowser ViewStateStream/EnumCP,
 *     ShellDispatch Folder NewFolder/CopyHere/MoveHere/ParentFolder/GetFolder/Verbs::_NewEnum/
 *     ShellLinkObject::get_Target/ShellFolderViewDual3/ShellItem::BindToHandler/P2OleObjectTearOff/
 *     CoreApplication::get_Properties)
 *  2. src/p2_web_script_classes.cpp (WshNetwork Map/Remove/Enum drives & printers + IDispatch::Invoke,
 *     FSO Drive/Folder/File Invoke, ScriptControl Invoke/EnumCP/QuickActivate/ViewObjectEx/GetSizeMax,
 *     SAXAttributes addAttributeFromIndex/setAttributes, ITStorage, MsitMoniker Save/Load/Parse/Inverse)
 *  3. src/explorer.cpp (ShellWindows RegisterPending/_NewEnum, DesktopDispatch IWebBrowser2 props/nav,
 *     IShellBrowser/IShellView/IShellFolderViewDual3/IShellDispatch2 GetSystemInformation/Windows)
 *  4. src/comdlg.cpp (FileSaveDialog ApplyProperties + preserved Win11 RemoveAllControlItems E_NOTIMPL)
 *  5. src/shell_ext.cpp (AccessibleObjectFromWindowTimeout, AssocElemCreateForKey, SHCreateCategoryEnum,
 *     SHELL32_CPL_CategoryIdArrayFromVariant, SHELL32_SHGetThreadUndoManager, SHELL32_EnumCommonTasks)
 *  6. src/richedit.cpp (TOM SetIndex/GetIndex, MoveWhile/MoveStartWhile/MoveEndWhile/MoveUntil/
 *     MoveStartUntil/MoveEndUntil, Save/Open round-trip, GetPreferredFont, GetDataHere, ImportDataObject)
 *  7. src/ole32_ext.cpp (DataCache::GetDataHere, DefaultHandler::GetClipboardData)
 *  8. src/urlmon.cpp (IInternetSession SetSessionOption/GetSessionOption, HlinkGoBack/HlinkGoForward)
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <richedit.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <urlmon.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== Custom COM Vtables */

/* --- 1. IActiveDesktop --- */
static const GUID CLSID_ActiveDesktop_t = { 0x75048700, 0xef1f, 0x11d0, { 0x98,0x88,0x00,0x60,0x97,0xde,0xac,0xf9 } };
static const GUID IID_IActiveDesktop_t  = { 0xf490eb00, 0x1240, 0x11d1, { 0x98,0x88,0x00,0x60,0x97,0xde,0xac,0xf9 } };

typedef struct IActiveDesktop_t IActiveDesktop_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IActiveDesktop_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IActiveDesktop_t *);
    ULONG   (WINAPI *Release)(IActiveDesktop_t *);
    HRESULT (WINAPI *ApplyChanges)(IActiveDesktop_t *, DWORD);
    HRESULT (WINAPI *GetWallpaper)(IActiveDesktop_t *, WCHAR *, UINT, DWORD);
    HRESULT (WINAPI *SetWallpaper)(IActiveDesktop_t *, const WCHAR *, DWORD);
    HRESULT (WINAPI *GetWallpaperOptions)(IActiveDesktop_t *, void *, DWORD);
    HRESULT (WINAPI *SetWallpaperOptions)(IActiveDesktop_t *, const void *, DWORD);
    HRESULT (WINAPI *GetPattern)(IActiveDesktop_t *, WCHAR *, UINT, DWORD);
    HRESULT (WINAPI *SetPattern)(IActiveDesktop_t *, const WCHAR *, DWORD);
    HRESULT (WINAPI *GetDesktopItemOptions)(IActiveDesktop_t *, void *, DWORD);
    HRESULT (WINAPI *SetDesktopItemOptions)(IActiveDesktop_t *, const void *, DWORD);
    HRESULT (WINAPI *AddDesktopItem)(IActiveDesktop_t *, const void *, DWORD);
    HRESULT (WINAPI *AddDesktopItemWithUI)(IActiveDesktop_t *, HWND, void *, DWORD);
    HRESULT (WINAPI *ModifyDesktopItem)(IActiveDesktop_t *, const void *, DWORD);
    HRESULT (WINAPI *RemoveDesktopItem)(IActiveDesktop_t *, const void *, DWORD);
    HRESULT (WINAPI *GetDesktopItemCount)(IActiveDesktop_t *, int *, DWORD);
    HRESULT (WINAPI *GetDesktopItem)(IActiveDesktop_t *, int, void *, DWORD);
    HRESULT (WINAPI *GetDesktopItemByID)(IActiveDesktop_t *, ULONG_PTR, void *, DWORD);
    HRESULT (WINAPI *GenerateDesktopItemHtml)(IActiveDesktop_t *, const WCHAR *, void *, DWORD);
    HRESULT (WINAPI *AddUrl)(IActiveDesktop_t *, HWND, const WCHAR *, void *, DWORD);
    HRESULT (WINAPI *GetDesktopItemBySource)(IActiveDesktop_t *, const WCHAR *, void *, DWORD);
} IActiveDesktopVtbl_t;
struct IActiveDesktop_t { IActiveDesktopVtbl_t *lpVtbl; };

typedef struct {
    DWORD dwSize;
    DWORD dwID;
    int iComponentType;
    BOOL fChecked;
    BOOL fDirty;
    BOOL fNoScroll;
    struct {
        DWORD dwSize; int iLeft, iTop; DWORD dwWidth, dwHeight;
        int izIndex; BOOL fCanResize, fCanResizeX, fCanResizeY;
        int iPrefLeft, iPrefTop;
    } cpPos;
    WCHAR wszFriendlyName[260];
    WCHAR wszSource[2084];
} AD_COMPONENT_t;

/* --- 2. IWshNetwork2 / IWshCollection --- */
static const GUID CLSID_WshNetwork_t    = { 0x093ff999, 0x1ea0, 0x4079, { 0x95,0x25,0x96,0x14,0xc3,0x50,0x4b,0x74 } };
static const GUID IID_IWshNetwork2_t    = { 0x24be5a31, 0xedfe, 0x11d2, { 0xb9,0x33,0x00,0x10,0x4b,0x36,0x5c,0x9f } };

typedef struct IWshCollection_t IWshCollection_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshCollection_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshCollection_t *);
    ULONG   (WINAPI *Release)(IWshCollection_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshCollection_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshCollection_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshCollection_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshCollection_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Item)(IWshCollection_t *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Count)(IWshCollection_t *, LONG *);
    HRESULT (WINAPI *get_length)(IWshCollection_t *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IWshCollection_t *, IUnknown **);
} IWshCollectionVtbl_t;
struct IWshCollection_t { IWshCollectionVtbl_t *lpVtbl; };

typedef struct IWshNetwork2_t IWshNetwork2_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWshNetwork2_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWshNetwork2_t *);
    ULONG   (WINAPI *Release)(IWshNetwork2_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IWshNetwork2_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IWshNetwork2_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IWshNetwork2_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IWshNetwork2_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_UserDomain)(IWshNetwork2_t *, BSTR *);
    HRESULT (WINAPI *get_UserName)(IWshNetwork2_t *, BSTR *);
    HRESULT (WINAPI *get_UserProfile)(IWshNetwork2_t *, BSTR *);
    HRESULT (WINAPI *get_ComputerName)(IWshNetwork2_t *, BSTR *);
    HRESULT (WINAPI *get_Organization)(IWshNetwork2_t *, BSTR *);
    HRESULT (WINAPI *get_Site)(IWshNetwork2_t *, BSTR *);
    HRESULT (WINAPI *MapNetworkDrive)(IWshNetwork2_t *, BSTR, BSTR, VARIANT *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *RemoveNetworkDrive)(IWshNetwork2_t *, BSTR, VARIANT *, VARIANT *);
    HRESULT (WINAPI *EnumNetworkDrives)(IWshNetwork2_t *, IWshCollection_t **);
    HRESULT (WINAPI *AddPrinterConnection)(IWshNetwork2_t *, BSTR, BSTR, VARIANT *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *RemovePrinterConnection)(IWshNetwork2_t *, BSTR, VARIANT *, VARIANT *);
    HRESULT (WINAPI *EnumPrinterConnections)(IWshNetwork2_t *, IWshCollection_t **);
    HRESULT (WINAPI *SetDefaultPrinter)(IWshNetwork2_t *, BSTR);
    HRESULT (WINAPI *AddWindowsPrinterConnection)(IWshNetwork2_t *, BSTR, BSTR, BSTR);
} IWshNetwork2Vtbl_t;
struct IWshNetwork2_t { IWshNetwork2Vtbl_t *lpVtbl; };

/* --- 3. IMXAttributes / ISAXAttributes --- */
static const GUID CLSID_SAXAttributes60_t = { 0x88d96a0e, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID IID_IMXAttributes_t     = { 0xf10d27cc, 0x3ec0, 0x415c, { 0x8e,0xd8,0x77,0xab,0x1c,0x5e,0x72,0x62 } };
static const GUID IID_ISAXAttributes_t    = { 0xf078abe1, 0x45d2, 0x4832, { 0x91,0xea,0x44,0x66,0xce,0x2f,0x25,0xc9 } };

typedef struct IMXAttributes_t IMXAttributes_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMXAttributes_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMXAttributes_t *);
    ULONG   (WINAPI *Release)(IMXAttributes_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IMXAttributes_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IMXAttributes_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IMXAttributes_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IMXAttributes_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *addAttribute)(IMXAttributes_t *, BSTR, BSTR, BSTR, BSTR, BSTR);
    HRESULT (WINAPI *addAttributeFromIndex)(IMXAttributes_t *, VARIANT, int);
    HRESULT (WINAPI *clear)(IMXAttributes_t *);
    HRESULT (WINAPI *removeAttribute)(IMXAttributes_t *, int);
    HRESULT (WINAPI *setAttribute)(IMXAttributes_t *, int, BSTR, BSTR, BSTR, BSTR, BSTR);
    HRESULT (WINAPI *setAttributes)(IMXAttributes_t *, VARIANT);
} IMXAttributesVtbl_t;
struct IMXAttributes_t { IMXAttributesVtbl_t *lpVtbl; };

typedef struct ISAXAttributes_t ISAXAttributes_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISAXAttributes_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISAXAttributes_t *);
    ULONG   (WINAPI *Release)(ISAXAttributes_t *);
    HRESULT (WINAPI *getLength)(ISAXAttributes_t *, int *);
    HRESULT (WINAPI *getURI)(ISAXAttributes_t *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getLocalName)(ISAXAttributes_t *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getQName)(ISAXAttributes_t *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getName)(ISAXAttributes_t *, int, const WCHAR **, int *, const WCHAR **, int *, const WCHAR **, int *);
    HRESULT (WINAPI *getIndexFromName)(ISAXAttributes_t *, const WCHAR *, int, const WCHAR *, int, int *);
    HRESULT (WINAPI *getIndexFromQName)(ISAXAttributes_t *, const WCHAR *, int, int *);
    HRESULT (WINAPI *getType)(ISAXAttributes_t *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getTypeFromName)(ISAXAttributes_t *, const WCHAR *, int, const WCHAR *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getTypeFromQName)(ISAXAttributes_t *, const WCHAR *, int, const WCHAR **, int *);
    HRESULT (WINAPI *getValue)(ISAXAttributes_t *, int, const WCHAR **, int *);
} ISAXAttributesVtbl_t;
struct ISAXAttributes_t { ISAXAttributesVtbl_t *lpVtbl; };

/* --- 4. IITStorage / MSITStore --- */
static const GUID CLSID_ITStorage_t = { 0x5d02926a, 0x212e, 0x11d0, { 0x9d,0xf9,0x00,0xa0,0xc9,0x22,0xe6,0xec } };
static const GUID IID_IITStorage_t  = { 0x88cc31de, 0x27ab, 0x11d0, { 0x9d,0xf9,0x00,0xa0,0xc9,0x22,0xe6,0xec } };
static const GUID CLSID_MSITStore_t = { 0x9d148290, 0xb9c8, 0x11d0, { 0xa4,0xcc,0x00,0x00,0xf8,0x01,0x49,0xf6 } };

typedef struct IITStorage_t IITStorage_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IITStorage_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IITStorage_t *);
    ULONG   (WINAPI *Release)(IITStorage_t *);
    HRESULT (WINAPI *StgCreateDocfile)(IITStorage_t *, const WCHAR *, DWORD, DWORD, IStorage **);
    HRESULT (WINAPI *StgCreateDocfileOnILockBytes)(IITStorage_t *, ILockBytes *, DWORD, DWORD, IStorage **);
    HRESULT (WINAPI *StgIsStorageFile)(IITStorage_t *, const WCHAR *);
    HRESULT (WINAPI *StgIsStorageILockBytes)(IITStorage_t *, ILockBytes *);
    HRESULT (WINAPI *StgOpenStorage)(IITStorage_t *, const WCHAR *, IStorage *, DWORD, SNB, DWORD, IStorage **);
    HRESULT (WINAPI *StgOpenStorageOnILockBytes)(IITStorage_t *, ILockBytes *, IStorage *, DWORD, SNB, DWORD, IStorage **);
    HRESULT (WINAPI *StgSetTimes)(IITStorage_t *, const WCHAR *, const FILETIME *, const FILETIME *, const FILETIME *);
    HRESULT (WINAPI *SetControlData)(IITStorage_t *, void *);
    HRESULT (WINAPI *DefaultControlData)(IITStorage_t *, void **);
    HRESULT (WINAPI *Compact)(IITStorage_t *, const WCHAR *, DWORD);
} IITStorageVtbl_t;
struct IITStorage_t { IITStorageVtbl_t *lpVtbl; };

/* --- 5. ITextDocument / ITextDocument2Old / ITextRange / IRichEditOle --- */
static const GUID IID_ITextDocument_t     = { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80,0x98,0x00,0xaa,0x00,0x47,0xbe,0x5d } };
static const GUID IID_ITextDocument2Old_t = { 0x01c25500, 0x4268, 0x11d1, { 0x88,0x3a,0x3c,0x8b,0x00,0xc1,0x00,0x00 } };
static const GUID IID_IRichEditOle_t      = { 0x00020d00, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct ITextRange_t ITextRange_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITextRange_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITextRange_t *);
    ULONG   (WINAPI *Release)(ITextRange_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITextRange_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITextRange_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ITextRange_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITextRange_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetText)(ITextRange_t *, BSTR *);
    HRESULT (WINAPI *SetText)(ITextRange_t *, BSTR);
    HRESULT (WINAPI *GetChar)(ITextRange_t *, LONG *);
    HRESULT (WINAPI *SetChar)(ITextRange_t *, LONG);
    HRESULT (WINAPI *GetDuplicate)(ITextRange_t *, ITextRange_t **);
    HRESULT (WINAPI *GetFormattedText)(ITextRange_t *, ITextRange_t **);
    HRESULT (WINAPI *SetFormattedText)(ITextRange_t *, ITextRange_t *);
    HRESULT (WINAPI *GetStart)(ITextRange_t *, LONG *);
    HRESULT (WINAPI *SetStart)(ITextRange_t *, LONG);
    HRESULT (WINAPI *GetEnd)(ITextRange_t *, LONG *);
    HRESULT (WINAPI *SetEnd)(ITextRange_t *, LONG);
    HRESULT (WINAPI *GetFont)(ITextRange_t *, void **);
    HRESULT (WINAPI *SetFont)(ITextRange_t *, void *);
    HRESULT (WINAPI *GetPara)(ITextRange_t *, void **);
    HRESULT (WINAPI *SetPara)(ITextRange_t *, void *);
    HRESULT (WINAPI *GetStoryLength)(ITextRange_t *, LONG *);
    HRESULT (WINAPI *GetStoryType)(ITextRange_t *, LONG *);
    HRESULT (WINAPI *Collapse)(ITextRange_t *, LONG);
    HRESULT (WINAPI *Expand)(ITextRange_t *, LONG, LONG *);
    HRESULT (WINAPI *GetIndex)(ITextRange_t *, LONG, LONG *);
    HRESULT (WINAPI *SetIndex)(ITextRange_t *, LONG, LONG, LONG);
    HRESULT (WINAPI *SetRange)(ITextRange_t *, LONG, LONG);
    HRESULT (WINAPI *InRange)(ITextRange_t *, ITextRange_t *, LONG *);
    HRESULT (WINAPI *InStory)(ITextRange_t *, ITextRange_t *, LONG *);
    HRESULT (WINAPI *IsEqual)(ITextRange_t *, ITextRange_t *, LONG *);
    HRESULT (WINAPI *Select)(ITextRange_t *);
    HRESULT (WINAPI *StartOf)(ITextRange_t *, LONG, LONG, LONG *);
    HRESULT (WINAPI *EndOf)(ITextRange_t *, LONG, LONG, LONG *);
    HRESULT (WINAPI *Move)(ITextRange_t *, LONG, LONG, LONG *);
    HRESULT (WINAPI *MoveStart)(ITextRange_t *, LONG, LONG, LONG *);
    HRESULT (WINAPI *MoveEnd)(ITextRange_t *, LONG, LONG, LONG *);
    HRESULT (WINAPI *MoveWhile)(ITextRange_t *, VARIANT *, LONG, LONG *);
    HRESULT (WINAPI *MoveStartWhile)(ITextRange_t *, VARIANT *, LONG, LONG *);
    HRESULT (WINAPI *MoveEndWhile)(ITextRange_t *, VARIANT *, LONG, LONG *);
    HRESULT (WINAPI *MoveUntil)(ITextRange_t *, VARIANT *, LONG, LONG *);
    HRESULT (WINAPI *MoveStartUntil)(ITextRange_t *, VARIANT *, LONG, LONG *);
    HRESULT (WINAPI *MoveEndUntil)(ITextRange_t *, VARIANT *, LONG, LONG *);
} ITextRangeVtbl_t;
struct ITextRange_t { ITextRangeVtbl_t *lpVtbl; };

typedef struct ITextDocument2Old_t ITextDocument2Old_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITextDocument2Old_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITextDocument2Old_t *);
    ULONG   (WINAPI *Release)(ITextDocument2Old_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITextDocument2Old_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITextDocument2Old_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ITextDocument2Old_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITextDocument2Old_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetName)(ITextDocument2Old_t *, BSTR *);
    HRESULT (WINAPI *GetSelection)(ITextDocument2Old_t *, void **);
    HRESULT (WINAPI *GetStoryCount)(ITextDocument2Old_t *, LONG *);
    HRESULT (WINAPI *GetStoryRanges)(ITextDocument2Old_t *, void **);
    HRESULT (WINAPI *GetSaved)(ITextDocument2Old_t *, LONG *);
    HRESULT (WINAPI *SetSaved)(ITextDocument2Old_t *, LONG);
    HRESULT (WINAPI *GetDefaultTabStop)(ITextDocument2Old_t *, float *);
    HRESULT (WINAPI *SetDefaultTabStop)(ITextDocument2Old_t *, float);
    HRESULT (WINAPI *New)(ITextDocument2Old_t *);
    HRESULT (WINAPI *Open)(ITextDocument2Old_t *, VARIANT *, LONG, LONG);
    HRESULT (WINAPI *Save)(ITextDocument2Old_t *, VARIANT *, LONG, LONG);
    HRESULT (WINAPI *Freeze)(ITextDocument2Old_t *, LONG *);
    HRESULT (WINAPI *Unfreeze)(ITextDocument2Old_t *, LONG *);
    HRESULT (WINAPI *BeginEditCollection)(ITextDocument2Old_t *);
    HRESULT (WINAPI *EndEditCollection)(ITextDocument2Old_t *);
    HRESULT (WINAPI *Undo)(ITextDocument2Old_t *, LONG, LONG *);
    HRESULT (WINAPI *Redo)(ITextDocument2Old_t *, LONG, LONG *);
    HRESULT (WINAPI *Range)(ITextDocument2Old_t *, LONG, LONG, ITextRange_t **);
    HRESULT (WINAPI *RangeFromPoint)(ITextDocument2Old_t *, LONG, LONG, ITextRange_t **);
    HRESULT (WINAPI *AttachMsgFilter)(ITextDocument2Old_t *, IUnknown *);
    HRESULT (WINAPI *SetEffectColor)(ITextDocument2Old_t *, LONG, COLORREF);
    HRESULT (WINAPI *GetEffectColor)(ITextDocument2Old_t *, LONG, COLORREF *);
    HRESULT (WINAPI *GetCaretType)(ITextDocument2Old_t *, LONG *);
    HRESULT (WINAPI *SetCaretType)(ITextDocument2Old_t *, LONG);
    HRESULT (WINAPI *GetImmContext)(ITextDocument2Old_t *, LONG *);
    HRESULT (WINAPI *ReleaseImmContext)(ITextDocument2Old_t *, LONG);
    HRESULT (WINAPI *GetPreferredFont)(ITextDocument2Old_t *, LONG, LONG, LONG, LONG, LONG, BSTR *, LONG *, LONG *);
} ITextDocument2OldVtbl_t;
struct ITextDocument2Old_t { ITextDocument2OldVtbl_t *lpVtbl; };

typedef struct IRichEditOle_t IRichEditOle_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRichEditOle_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRichEditOle_t *);
    ULONG   (WINAPI *Release)(IRichEditOle_t *);
    HRESULT (WINAPI *GetClientSite)(IRichEditOle_t *, void **);
    LONG    (WINAPI *GetObjectCount)(IRichEditOle_t *);
    LONG    (WINAPI *GetLinkCount)(IRichEditOle_t *);
    HRESULT (WINAPI *GetObject)(IRichEditOle_t *, LONG, void *, DWORD);
    HRESULT (WINAPI *InsertObject)(IRichEditOle_t *, void *);
    HRESULT (WINAPI *ConvertObject)(IRichEditOle_t *, LONG, REFCLSID, LPCSTR);
    HRESULT (WINAPI *ActivateAs)(IRichEditOle_t *, REFCLSID, REFCLSID);
    HRESULT (WINAPI *SetHostNames)(IRichEditOle_t *, LPCSTR, LPCSTR);
    HRESULT (WINAPI *SetLinkAvailable)(IRichEditOle_t *, LONG, BOOL);
    HRESULT (WINAPI *SetDvaspect)(IRichEditOle_t *, LONG, DWORD);
    HRESULT (WINAPI *HandsOffStorage)(IRichEditOle_t *, LONG);
    HRESULT (WINAPI *SaveCompleted)(IRichEditOle_t *, LONG, void *);
    HRESULT (WINAPI *InPlaceDeactivate)(IRichEditOle_t *);
    HRESULT (WINAPI *ContextSensitiveHelp)(IRichEditOle_t *, BOOL);
    HRESULT (WINAPI *GetClipboardData)(IRichEditOle_t *, CHARRANGE *, DWORD, IDataObject **);
    HRESULT (WINAPI *ImportDataObject)(IRichEditOle_t *, IDataObject *, CLIPFORMAT, HGLOBAL);
} IRichEditOleVtbl_t;
struct IRichEditOle_t { IRichEditOleVtbl_t *lpVtbl; };

/* --- 6. Mock IHlinkFrame for HlinkGoBack/HlinkGoForward --- */
static const GUID IID_IHlinkFrame_t = { 0x79eac9c5, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };

typedef struct MockHlinkFrame MockHlinkFrame;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockHlinkFrame *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockHlinkFrame *);
    ULONG   (WINAPI *Release)(MockHlinkFrame *);
    HRESULT (WINAPI *SetBrowseContext)(MockHlinkFrame *, void *);
    HRESULT (WINAPI *GetBrowseContext)(MockHlinkFrame *, void **);
    HRESULT (WINAPI *Navigate)(MockHlinkFrame *, DWORD, IBindCtx *, IBindStatusCallback *, void *);
} MockHlinkFrameVtbl;
struct MockHlinkFrame { MockHlinkFrameVtbl *lpVtbl; LONG refs; DWORD last_hlnf; int calls; };

static HRESULT WINAPI mhf_qi(MockHlinkFrame *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IHlinkFrame_t)) {
        s->refs++; *ppv = s; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mhf_ar(MockHlinkFrame *s) { return (ULONG)++s->refs; }
static ULONG WINAPI mhf_rel(MockHlinkFrame *s) { return (ULONG)--s->refs; }
static HRESULT WINAPI mhf_sbc(MockHlinkFrame *s, void *p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI mhf_gbc(MockHlinkFrame *s, void **p) { (void)s; if (p) *p = NULL; return S_OK; }
static HRESULT WINAPI mhf_nav(MockHlinkFrame *s, DWORD hlnf, IBindCtx *bc, IBindStatusCallback *bsc, void *hl)
{
    (void)bc; (void)bsc; (void)hl;
    s->last_hlnf = hlnf;
    s->calls++;
    return S_OK;
}
static MockHlinkFrameVtbl g_mhf_vtbl = { mhf_qi, mhf_ar, mhf_rel, mhf_sbc, mhf_gbc, mhf_nav };

/* ================================================================== Test Sections */

/* Hostile IDispatch returning bogus FolderItem* from QI (review finding #5) */
typedef struct {
    IDispatchVtbl *lpVtbl;
    LONG refs;
} HostileDisp;
static HRESULT WINAPI hd_qi(IDispatch *s, REFIID riid, void **ppv) {
    static const GUID kIID_FolderItem = { 0xfac32c80, 0xcbe4, 0x11ce, { 0x83,0x50,0x44,0x45,0x53,0x54,0x00,0x00 } };
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&((HostileDisp *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    if (IsEqualGUID(riid, &kIID_FolderItem)) {
        *ppv = (void *)(uintptr_t)0x1234;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hd_addref(IDispatch *s) { return (ULONG)InterlockedIncrement(&((HostileDisp *)s)->refs); }
static ULONG WINAPI hd_release(IDispatch *s) { return (ULONG)InterlockedDecrement(&((HostileDisp *)s)->refs); }
static HRESULT WINAPI hd_gtic(IDispatch *s, UINT *n) { (void)s; *n = 0; return S_OK; }
static HRESULT WINAPI hd_gti(IDispatch *s, UINT i, LCID l, ITypeInfo **p) { (void)s; (void)i; (void)l; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hd_gidon(IDispatch *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI hd_inv(IDispatch *s, DISPID d, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) { (void)s; (void)d; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)a; return E_NOTIMPL; }
static IDispatchVtbl g_hd_vtbl = { hd_qi, hd_addref, hd_release, hd_gtic, hd_gti, hd_gidon, hd_inv };

typedef HRESULT (WINAPI *undo_fn_t)(void **, BOOL);
static DWORD WINAPI undo_worker_proc(LPVOID arg) {
    undo_fn_t undo = (undo_fn_t)arg;
    IUnknown *um = NULL;
    HRESULT hr = undo((void **)&um, TRUE);
    if (hr == S_OK && um) IUnknown_Release(um);
    return (hr == S_OK) ? 0 : 1;
}

static void test_launcher_ui(void)
{
    /* 1a. ActiveDesktop CRUD */
    IActiveDesktop_t *ad = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ActiveDesktop_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveDesktop_t, (void **)&ad);
    CHECK(hr == S_OK && ad, "ActiveDesktop CoCreate hr=0x%lx", (unsigned long)hr);
    if (ad) {
        int cnt = -1;
        CHECK(ad->lpVtbl->GetDesktopItemCount(ad, &cnt, 0) == S_OK && cnt == 0, "AD initial count=%d", cnt);
        AD_COMPONENT_t comp;
        memset(&comp, 0, sizeof comp);
        comp.dwSize = sizeof comp;
        wcscpy(comp.wszFriendlyName, L"Widget1");
        wcscpy(comp.wszSource, L"https://example.test/w1");
        hr = ad->lpVtbl->AddDesktopItem(ad, &comp, 0);
        CHECK(hr == S_OK, "AD AddDesktopItem hr=0x%lx", (unsigned long)hr);
        CHECK(ad->lpVtbl->GetDesktopItemCount(ad, &cnt, 0) == S_OK && cnt == 1, "AD count=%d", cnt);

        AD_COMPONENT_t out;
        memset(&out, 0, sizeof out);
        out.dwSize = sizeof out;
        hr = ad->lpVtbl->GetDesktopItem(ad, 0, &out, 0);
        CHECK(hr == S_OK && wcscmp(out.wszSource, L"https://example.test/w1") == 0 && out.dwID > 0, "AD GetDesktopItem");

        AD_COMPONENT_t byid;
        memset(&byid, 0, sizeof byid);
        byid.dwSize = sizeof byid;
        hr = ad->lpVtbl->GetDesktopItemByID(ad, out.dwID, &byid, 0);
        CHECK(hr == S_OK && wcscmp(byid.wszFriendlyName, L"Widget1") == 0, "AD GetDesktopItemByID");

        wcscpy(out.wszFriendlyName, L"Widget1-Mod");
        CHECK(ad->lpVtbl->ModifyDesktopItem(ad, &out, 0) == S_OK, "AD ModifyDesktopItem");
        memset(&byid, 0, sizeof byid); byid.dwSize = sizeof byid;
        CHECK(ad->lpVtbl->GetDesktopItemBySource(ad, L"https://example.test/w1", &byid, 0) == S_OK &&
              wcscmp(byid.wszFriendlyName, L"Widget1-Mod") == 0, "AD GetDesktopItemBySource after modify");

        CHECK(ad->lpVtbl->AddUrl(ad, NULL, L"https://example.test/w2", NULL, 0) == S_OK, "AD AddUrl");
        CHECK(ad->lpVtbl->GetDesktopItemCount(ad, &cnt, 0) == S_OK && cnt == 2, "AD count after AddUrl=%d", cnt);
        CHECK(ad->lpVtbl->GenerateDesktopItemHtml(ad, L"C:\\test.html", &out, 0) == S_OK, "AD GenerateHtml");
        CHECK(ad->lpVtbl->RemoveDesktopItem(ad, &out, 0) == S_OK, "AD RemoveDesktopItem");
        CHECK(ad->lpVtbl->GetDesktopItemCount(ad, &cnt, 0) == S_OK && cnt == 1, "AD count after remove=%d", cnt);
        CHECK(ad->lpVtbl->AddDesktopItem(ad, NULL, 0) == E_INVALIDARG, "AD NULL arg");
        ad->lpVtbl->Release(ad);
    }

    /* 1b. ExplorerBrowser IShellBrowser::GetViewStateStream + TranslateAcceleratorSB + CPC::EnumConnectionPoints */
    IExplorerBrowser *eb = NULL;
    hr = CoCreateInstance(&CLSID_ExplorerBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IExplorerBrowser, (void **)&eb);
    CHECK(hr == S_OK && eb, "ExplorerBrowser CoCreate hr=0x%lx", (unsigned long)hr);
    if (eb) {
        IShellBrowser *sb = NULL;
        hr = IExplorerBrowser_QueryInterface(eb, &IID_IShellBrowser, (void **)&sb);
        CHECK(hr == S_OK && sb, "EB QI IShellBrowser hr=0x%lx", (unsigned long)hr);
        if (sb) {
            IStream *stm = NULL;
            hr = IShellBrowser_GetViewStateStream(sb, STGM_READWRITE, &stm);
            CHECK(hr == S_OK && stm, "EB GetViewStateStream hr=0x%lx", (unsigned long)hr);
            if (stm) IStream_Release(stm);
            hr = IShellBrowser_TranslateAcceleratorSB(sb, NULL, 0);
            CHECK(hr == S_FALSE, "EB TranslateAcceleratorSB hr=0x%lx", (unsigned long)hr);
            IShellBrowser_Release(sb);
        }
        IConnectionPointContainer *cpc = NULL;
        hr = IExplorerBrowser_QueryInterface(eb, &IID_IConnectionPointContainer, (void **)&cpc);
        if (hr == S_OK && cpc) {
            IEnumConnectionPoints *ecp = NULL;
            hr = IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp);
            CHECK(hr == S_OK && ecp, "EB EnumConnectionPoints hr=0x%lx", (unsigned long)hr);
            if (ecp) {
                IConnectionPoint *cp = NULL; ULONG got = 99;
                CHECK(IEnumConnectionPoints_Next(ecp, 1, &cp, &got) == S_FALSE && got == 0, "EB EnumCP Next");
                IEnumConnectionPoints_Release(ecp);
            }
            IConnectionPointContainer_Release(cpc);
        }
        IExplorerBrowser_Release(eb);
    }

    /* 1c. IShellDispatch Folder::NewFolder / CopyHere / MoveHere / get_ParentFolder / get_GetFolder / Verbs::_NewEnum */
    IShellDispatch *sd = NULL;
    hr = CoCreateInstance(&CLSID_Shell, NULL, CLSCTX_INPROC_SERVER, &IID_IShellDispatch, (void **)&sd);
    CHECK(hr == S_OK && sd, "CLSID_Shell hr=0x%lx", (unsigned long)hr);
    if (sd) {
        WCHAR tmp[MAX_PATH], base_dir[MAX_PATH], src_file[MAX_PATH], sub_dir[MAX_PATH], copied[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(base_dir, MAX_PATH, L"%stt_p2_1440_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(base_dir, NULL);

        VARIANT vdir, vopt;
        VariantInit(&vdir); VariantInit(&vopt);
        vdir.vt = VT_BSTR; vdir.bstrVal = SysAllocString(base_dir);
        Folder *fld = NULL;
        hr = IShellDispatch_NameSpace(sd, vdir, &fld);
        VariantClear(&vdir);
        CHECK(hr == S_OK && fld, "Shell::NameSpace hr=0x%lx", (unsigned long)hr);
        if (fld) {
            Folder *par = NULL;
            hr = Folder_get_ParentFolder(fld, &par);
            CHECK(hr == S_OK && par, "Folder::get_ParentFolder hr=0x%lx", (unsigned long)hr);
            if (par) Folder_Release(par);

            BSTR bn = SysAllocString(L"sub1");
            hr = Folder_NewFolder(fld, bn, vopt);
            SysFreeString(bn);
            CHECK(hr == S_OK, "Folder::NewFolder hr=0x%lx", (unsigned long)hr);
            swprintf(sub_dir, MAX_PATH, L"%s\\sub1", base_dir);
            CHECK((GetFileAttributesW(sub_dir) & FILE_ATTRIBUTE_DIRECTORY) != 0, "NewFolder exists on disk");

            swprintf(src_file, MAX_PATH, L"%s\\src_1440.txt", tmp);
            HANDLE hf = CreateFileW(src_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "hi", 2, &w, NULL); CloseHandle(hf); }

            VARIANT vsrc; VariantInit(&vsrc); vsrc.vt = VT_BSTR; vsrc.bstrVal = SysAllocString(src_file);
            hr = Folder_CopyHere(fld, vsrc, vopt);
            CHECK(hr == S_OK, "Folder::CopyHere hr=0x%lx", (unsigned long)hr);
            swprintf(copied, MAX_PATH, L"%s\\src_1440.txt", base_dir);
            CHECK(GetFileAttributesW(copied) != INVALID_FILE_ATTRIBUTES, "CopyHere file exists");
            DeleteFileW(copied);
            hr = Folder_MoveHere(fld, vsrc, vopt);
            CHECK(hr == S_OK, "Folder::MoveHere hr=0x%lx", (unsigned long)hr);
            CHECK(GetFileAttributesW(copied) != INVALID_FILE_ATTRIBUTES &&
                  GetFileAttributesW(src_file) == INVALID_FILE_ATTRIBUTES, "MoveHere moved file");
            VariantClear(&vsrc);

            /* Review findings #5 & #10: path traversal rejection & hostile FolderItem QI safety */
            BSTR bbad1 = SysAllocString(L"..\\escape"), bbad2 = SysAllocString(L"a/b");
            CHECK(Folder_NewFolder(fld, bbad1, vopt) == E_INVALIDARG, "Folder::NewFolder rejects ..\\");
            CHECK(Folder_NewFolder(fld, bbad2, vopt) == E_INVALIDARG, "Folder::NewFolder rejects slash");
            SysFreeString(bbad1); SysFreeString(bbad2);
            VARIANT vtrav; VariantInit(&vtrav); vtrav.vt = VT_BSTR; vtrav.bstrVal = SysAllocString(L"C:\\foo\\..");
            CHECK(Folder_CopyHere(fld, vtrav, vopt) == E_INVALIDARG, "Folder::CopyHere rejects ..");
            VariantClear(&vtrav);
            HostileDisp hd = { &g_hd_vtbl, 1 };
            VARIANT vhd; VariantInit(&vhd); vhd.vt = VT_DISPATCH; vhd.pdispVal = (IDispatch *)&hd;
            CHECK(Folder_CopyHere(fld, vhd, vopt) == E_INVALIDARG && hd.refs == 1, "Folder::CopyHere hostile QI safe");

            BSTR bsub = SysAllocString(L"sub1");
            FolderItem *fi = NULL;
            hr = Folder_ParseName(fld, bsub, &fi);
            SysFreeString(bsub);
            CHECK(hr == S_OK && fi, "Folder::ParseName sub1 hr=0x%lx", (unsigned long)hr);
            if (fi) {
                IDispatch *gf = NULL;
                hr = FolderItem_get_GetFolder(fi, &gf);
                CHECK(hr == S_OK && gf, "FolderItem::get_GetFolder hr=0x%lx", (unsigned long)hr);
                if (gf) IDispatch_Release(gf);

                FolderItemVerbs *verbs = NULL;
                hr = FolderItem_Verbs(fi, &verbs);
                CHECK(hr == S_OK && verbs, "FolderItem::Verbs hr=0x%lx", (unsigned long)hr);
                if (verbs) {
                    IUnknown *eu = NULL;
                    hr = FolderItemVerbs__NewEnum(verbs, &eu);
                    CHECK(hr == S_OK && eu, "Verbs::_NewEnum hr=0x%lx", (unsigned long)hr);
                    if (eu) {
                        IEnumVARIANT *ev = NULL;
                        hr = IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev);
                        CHECK(hr == S_OK && ev, "Verbs Enum QI");
                        if (ev) {
                            VARIANT vverb; ULONG got = 0; VariantInit(&vverb);
                            hr = IEnumVARIANT_Next(ev, 1, &vverb, &got);
                            CHECK(hr == S_OK && got == 1 && vverb.vt == VT_DISPATCH && vverb.pdispVal, "Verbs Enum Next");
                            VariantClear(&vverb);
                            IEnumVARIANT_Release(ev);
                        }
                        IUnknown_Release(eu);
                    }
                    FolderItemVerbs_Release(verbs);
                }
                FolderItem_Release(fi);
            }
            Folder_Release(fld);
            DeleteFileW(copied);
            RemoveDirectoryW(sub_dir);
            RemoveDirectoryW(base_dir);
        }
        IShellDispatch_Release(sd);
    }

    /* 1d. ShellFolderViewOC IOleObject SetExtent/GetExtent + IShellFolderViewDual3 */
    static const GUID CLSID_SFVOC = { 0x9ba05971, 0xf6a8, 0x11cf, { 0xa4,0x42,0x00,0xa0,0xc9,0x0a,0x8f,0x39 } };
    IOleObject *oo = NULL;
    hr = CoCreateInstance(&CLSID_SFVOC, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&oo);
    CHECK(hr == S_OK && oo, "ShellFolderViewOC IOleObject hr=0x%lx", (unsigned long)hr);
    if (oo) {
        SIZEL s_in = { 2400, 1800 }, s_out = { 0, 0 };
        CHECK(IOleObject_SetExtent(oo, DVASPECT_CONTENT, &s_in) == S_OK, "P2Ole SetExtent");
        CHECK(IOleObject_GetExtent(oo, DVASPECT_CONTENT, &s_out) == S_OK && s_out.cx == 2400 && s_out.cy == 1800,
              "P2Ole GetExtent %ldx%ld", (long)s_out.cx, (long)s_out.cy);
        IShellFolderViewDual3 *fv3 = NULL;
        if (IOleObject_QueryInterface(oo, &IID_IShellFolderViewDual3, (void **)&fv3) == S_OK && fv3) {
            BSTR gb = SysAllocString(L"prop:System.ItemNameDisplay");
            BSTR sc = SysAllocString(L"prop:+System.ItemNameDisplay");
            BSTR fl = SysAllocString(L"*.txt");
            BSTR out_gb = NULL, out_sc = NULL;
            CHECK(IShellFolderViewDual3_put_GroupBy(fv3, gb) == S_OK, "SFV3 put_GroupBy");
            CHECK(IShellFolderViewDual3_get_GroupBy(fv3, &out_gb) == S_OK && out_gb && wcscmp(out_gb, gb) == 0, "SFV3 get_GroupBy");
            CHECK(IShellFolderViewDual3_put_SortColumns(fv3, sc) == S_OK, "SFV3 put_SortColumns");
            CHECK(IShellFolderViewDual3_get_SortColumns(fv3, &out_sc) == S_OK && out_sc && wcscmp(out_sc, sc) == 0, "SFV3 get_SortColumns");
            CHECK(IShellFolderViewDual3_FilterView(fv3, fl) == S_OK, "SFV3 FilterView");
            CHECK(IShellFolderViewDual3_SelectItemRelative(fv3, 1) == S_OK, "SFV3 SelectItemRelative");
            if (out_gb) SysFreeString(out_gb);
            if (out_sc) SysFreeString(out_sc);
            SysFreeString(gb); SysFreeString(sc); SysFreeString(fl);
            IShellFolderViewDual3_Release(fv3);
        }
        IOleObject_Release(oo);
    }

    /* 1e. CLSID_ShellItem BindToHandler(BHID_PropertyStore) */
    IShellItem *si = NULL;
    hr = CoCreateInstance(&CLSID_ShellItem, NULL, CLSCTX_INPROC_SERVER, &IID_IShellItem, (void **)&si);
    CHECK(hr == S_OK && si, "CLSID_ShellItem hr=0x%lx", (unsigned long)hr);
    if (si) {
        static const GUID BHID_PropStore_t = { 0x0384e1a4, 0x1523, 0x439c, { 0xa4,0xc8,0xab,0x91,0x10,0x52,0xf5,0x86 } };
        static const GUID IID_IPropStore_t = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d,0x02,0xcd,0xba,0x1d,0xbd,0xcf,0x99 } };
        IUnknown *ps = NULL;
        hr = IShellItem_BindToHandler(si, NULL, &BHID_PropStore_t, &IID_IPropStore_t, (void **)&ps);
        CHECK(hr == S_OK && ps, "ShellItem::BindToHandler(PropertyStore) hr=0x%lx", (unsigned long)hr);
        if (ps) IUnknown_Release(ps);
        IShellItem_Release(si);
    }
}

static void test_web_script(void)
{
    /* 2a. WshNetwork drives & printers + IDispatch::Invoke */
    IWshNetwork2_t *wn = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WshNetwork_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWshNetwork2_t, (void **)&wn);
    CHECK(hr == S_OK && wn, "WshNetwork CoCreate hr=0x%lx", (unsigned long)hr);
    if (wn) {
        BSTR drv = SysAllocString(L"X:");
        BSTR unc = SysAllocString(L"\\\\server\\share");
        CHECK(wn->lpVtbl->MapNetworkDrive(wn, drv, unc, NULL, NULL, NULL) == S_OK, "WshNet MapNetworkDrive");
        CHECK(FAILED(wn->lpVtbl->MapNetworkDrive(wn, drv, unc, NULL, NULL, NULL)), "WshNet duplicate MapNetworkDrive fails");
        IWshCollection_t *col = NULL;
        CHECK(wn->lpVtbl->EnumNetworkDrives(wn, &col) == S_OK && col, "WshNet EnumNetworkDrives");
        if (col) {
            LONG cnt = -1;
            CHECK(col->lpVtbl->Count(col, &cnt) == S_OK && cnt == 2, "WshNet drives count=%ld", (long)cnt);
            VARIANT idx, val; VariantInit(&idx); VariantInit(&val);
            idx.vt = VT_I4; idx.lVal = 0;
            CHECK(col->lpVtbl->Item(col, &idx, &val) == S_OK && val.vt == VT_BSTR && wcscmp(val.bstrVal, L"X:") == 0, "WshNet drive[0]");
            VariantClear(&val);
            idx.lVal = 1;
            CHECK(col->lpVtbl->Item(col, &idx, &val) == S_OK && val.vt == VT_BSTR && wcscmp(val.bstrVal, L"\\\\server\\share") == 0, "WshNet drive[1]");
            VariantClear(&val);
            col->lpVtbl->Release(col);
        }
        CHECK(wn->lpVtbl->RemoveNetworkDrive(wn, drv, NULL, NULL) == S_OK, "WshNet RemoveNetworkDrive");
        CHECK(FAILED(wn->lpVtbl->RemoveNetworkDrive(wn, drv, NULL, NULL)), "WshNet second Remove fails");

        BSTR port = SysAllocString(L"LPT1");
        BSTR prn  = SysAllocString(L"\\\\srv\\printer1");
        CHECK(wn->lpVtbl->AddPrinterConnection(wn, port, prn, NULL, NULL, NULL) == S_OK, "WshNet AddPrinterConnection");
        CHECK(wn->lpVtbl->SetDefaultPrinter(wn, prn) == S_OK, "WshNet SetDefaultPrinter");
        col = NULL;
        CHECK(wn->lpVtbl->EnumPrinterConnections(wn, &col) == S_OK && col, "WshNet EnumPrinterConnections");
        if (col) {
            LONG cnt = -1;
            CHECK(col->lpVtbl->Count(col, &cnt) == S_OK && cnt == 2, "WshNet printers count=%ld", (long)cnt);
            col->lpVtbl->Release(col);
        }
        CHECK(wn->lpVtbl->RemovePrinterConnection(wn, port, NULL, NULL) == S_OK, "WshNet RemovePrinterConnection");
        SysFreeString(drv); SysFreeString(unc); SysFreeString(port); SysFreeString(prn);

        /* IDispatch::Invoke for ComputerName */
        LPOLESTR nm = (LPOLESTR)L"ComputerName";
        DISPID did = -1;
        CHECK(wn->lpVtbl->GetIDsOfNames(wn, &IID_NULL, &nm, 1, 0, &did) == S_OK && did != -1, "WshNet GetIDsOfNames");
        DISPPARAMS dp = { NULL, NULL, 0, 0 };
        VARIANT res; VariantInit(&res);
        hr = wn->lpVtbl->Invoke(wn, did, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK && res.vt == VT_BSTR && res.bstrVal && res.bstrVal[0], "WshNet Invoke ComputerName hr=0x%lx", (unsigned long)hr);
        VariantClear(&res);
        wn->lpVtbl->Release(wn);
    }

    /* 2b. ScriptControl Invoke + EnumConnectionPoints + GetSizeMax + QuickActivate + ViewObjectEx (32-bit only on Win11) */
    static const GUID CLSID_ScriptControl_t = { 0x0e59f1d5, 0x1fbe, 0x11d0, { 0x8f,0xf2,0x00,0xa0,0xd1,0x00,0x38,0xbc } };
    IDispatch *sc = NULL;
    hr = CoCreateInstance(&CLSID_ScriptControl_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&sc);
#ifdef _WIN64
    CHECK(hr == REGDB_E_CLASSNOTREG && !sc, "ScriptControl x64 REGDB_E_CLASSNOTREG hr=0x%lx", (unsigned long)hr);
#else
    CHECK(hr == S_OK && sc, "ScriptControl CoCreate hr=0x%lx", (unsigned long)hr);
#endif
    if (sc) {
        LPOLESTR nm_lang = (LPOLESTR)L"Language", nm_eval = (LPOLESTR)L"Eval";
        DISPID did_lang = -1, did_eval = -1;
        CHECK(IDispatch_GetIDsOfNames(sc, &IID_NULL, &nm_lang, 1, 0, &did_lang) == S_OK, "SC GetID Language");
        CHECK(IDispatch_GetIDsOfNames(sc, &IID_NULL, &nm_eval, 1, 0, &did_eval) == S_OK, "SC GetID Eval");
        VARIANT arg; VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"JScript");
        DISPID put_id = DISPID_PROPERTYPUT;
        DISPPARAMS dp_put = { &arg, &put_id, 1, 1 };
        hr = IDispatch_Invoke(sc, did_lang, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dp_put, NULL, NULL, NULL);
        VariantClear(&arg);
        CHECK(hr == S_OK, "SC Invoke put_Language hr=0x%lx", (unsigned long)hr);

        VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"2 + 40");
        DISPPARAMS dp_ev = { &arg, NULL, 1, 0 };
        VARIANT ev_res; VariantInit(&ev_res);
        hr = IDispatch_Invoke(sc, did_eval, &IID_NULL, 0, DISPATCH_METHOD, &dp_ev, &ev_res, NULL, NULL);
        VariantClear(&arg);
        CHECK(hr == S_OK && (ev_res.vt == VT_I4 ? ev_res.lVal == 42 : (ev_res.vt == VT_R8 && ev_res.dblVal == 42.0)),
              "SC Invoke Eval(2+40) hr=0x%lx vt=%u", (unsigned long)hr, (unsigned)ev_res.vt);
        VariantClear(&ev_res);

        /* Review findings #2 & #3: hostile huge cArgs in Invoke + QuickActivate struct probe */
        VARIANT dummy_v; VariantInit(&dummy_v);
        DISPPARAMS dp_huge = { &dummy_v, NULL, 100000, 0 };
        CHECK(IDispatch_Invoke(sc, did_eval, &IID_NULL, 0, DISPATCH_METHOD, &dp_huge, NULL, NULL, NULL) == DISP_E_BADPARAMCOUNT,
              "SC Invoke huge cArgs rejected");
        IQuickActivate *qa = NULL;
        if (IDispatch_QueryInterface(sc, &IID_IQuickActivate, (void **)&qa) == S_OK && qa) {
            QACONTAINER qac; memset(&qac, 0, sizeof qac); qac.cbSize = sizeof qac;
            QACONTROL qactl; memset(&qactl, 0, sizeof qactl); qactl.cbSize = sizeof qactl;
            hr = IQuickActivate_QuickActivate(qa, &qac, &qactl);
            CHECK(hr == S_OK && qactl.dwMiscStatus == 0x20591u && qactl.dwViewStatus == 1u,
                  "SC QuickActivate hr=0x%lx misc=0x%lx", (unsigned long)hr, (unsigned long)qactl.dwMiscStatus);
            IQuickActivate_Release(qa);
        }

        IPersistStreamInit *psi = NULL;
        if (IDispatch_QueryInterface(sc, &IID_IPersistStreamInit, (void **)&psi) == S_OK && psi) {
            ULARGE_INTEGER sz = { .QuadPart = 99 };
            CHECK(IPersistStreamInit_GetSizeMax(psi, &sz) == S_OK && sz.QuadPart == 0, "SC GetSizeMax");
            IPersistStreamInit_Release(psi);
        }
        IConnectionPointContainer *cpc = NULL;
        if (IDispatch_QueryInterface(sc, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc) {
            IEnumConnectionPoints *ecp = NULL;
            CHECK(IConnectionPointContainer_EnumConnectionPoints(cpc, &ecp) == S_OK && ecp, "SC EnumCP");
            if (ecp) {
                IConnectionPoint *cps[2] = { NULL, NULL }; ULONG got = 0;
                CHECK(IEnumConnectionPoints_Next(ecp, 2, cps, &got) == S_OK && got == 2 && cps[0] && cps[1], "SC EnumCP Next got=%lu", (unsigned long)got);
                for (ULONG i = 0; i < got; i++) IConnectionPoint_Release(cps[i]);
                IEnumConnectionPoints_Release(ecp);
            }
            IConnectionPointContainer_Release(cpc);
        }
        IViewObjectEx *vo = NULL;
        if (IDispatch_QueryInterface(sc, &IID_IViewObjectEx, (void **)&vo) == S_OK && vo) {
            RECTL rc = { 0, 0, 0, 0 }, bounds = { 10, 10, 100, 100 };
            CHECK(IViewObjectEx_GetRect(vo, DVASPECT_CONTENT, &rc) == S_OK && rc.right > 0 && rc.bottom > 0, "SC VO::GetRect");
            DWORD hit = 0; POINT pt_in = { 20, 20 }, pt_out = { 500, 500 };
            CHECK(IViewObjectEx_QueryHitPoint(vo, DVASPECT_CONTENT, (const RECT *)&bounds, pt_in, 0, &hit) == S_OK && hit == HITRESULT_HIT, "SC QueryHitPoint in");
            CHECK(IViewObjectEx_QueryHitPoint(vo, DVASPECT_CONTENT, (const RECT *)&bounds, pt_out, 0, &hit) == S_OK && hit == 0, "SC QueryHitPoint out");
            IViewObjectEx_Release(vo);
        }
        IDispatch_Release(sc);
    }

    /* 2c. SAXAttributes addAttributeFromIndex & setAttributes */
    IMXAttributes_t *a1 = NULL, *a2 = NULL;
    hr = CoCreateInstance(&CLSID_SAXAttributes60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMXAttributes_t, (void **)&a1);
    CHECK(hr == S_OK && a1, "SAXAttributes a1 hr=0x%lx", (unsigned long)hr);
    hr = CoCreateInstance(&CLSID_SAXAttributes60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMXAttributes_t, (void **)&a2);
    CHECK(hr == S_OK && a2, "SAXAttributes a2 hr=0x%lx", (unsigned long)hr);
    if (a1 && a2) {
        BSTR empty = SysAllocString(L""), ln = SysAllocString(L"id"), ty = SysAllocString(L"CDATA"), v1 = SysAllocString(L"abc"), v2 = SysAllocString(L"xyz");
        CHECK(a1->lpVtbl->addAttribute(a1, empty, ln, ln, ty, v1) == S_OK, "SAX addAttribute 0");
        CHECK(a1->lpVtbl->addAttribute(a1, empty, ln, ln, ty, v2) == S_OK, "SAX addAttribute 1");
        VARIANT va; VariantInit(&va); va.vt = VT_UNKNOWN; va.punkVal = (IUnknown *)a1;
        CHECK(a2->lpVtbl->addAttributeFromIndex(a2, va, 1) == S_OK, "SAX addAttributeFromIndex");
        ISAXAttributes_t *sa2 = NULL;
        CHECK(a2->lpVtbl->QueryInterface(a2, &IID_ISAXAttributes_t, (void **)&sa2) == S_OK && sa2, "SAX QI ISAXAttributes");
        if (sa2) {
            int len = -1; const WCHAR *vp = NULL; int vl = 0;
            CHECK(sa2->lpVtbl->getLength(sa2, &len) == S_OK && len == 1, "SAX len after addFromIndex=%d", len);
            CHECK(sa2->lpVtbl->getValue(sa2, 0, &vp, &vl) == S_OK && vl == 3 && wcsncmp(vp, L"xyz", 3) == 0, "SAX val0");
            CHECK(a2->lpVtbl->setAttributes(a2, va) == S_OK, "SAX setAttributes");
            CHECK(sa2->lpVtbl->getLength(sa2, &len) == S_OK && len == 2, "SAX len after setAttributes=%d", len);
            sa2->lpVtbl->Release(sa2);
        }
        SysFreeString(empty); SysFreeString(ln); SysFreeString(ty); SysFreeString(v1); SysFreeString(v2);
    }
    if (a1) a1->lpVtbl->Release(a1);
    if (a2) a2->lpVtbl->Release(a2);

    /* 2d. ITStorage + MsitMoniker Save/Load/GetSizeMax/Enum/Inverse/ParseDisplayName */
    IITStorage_t *its = NULL;
    hr = CoCreateInstance(&CLSID_ITStorage_t, NULL, CLSCTX_INPROC_SERVER, &IID_IITStorage_t, (void **)&its);
    CHECK(hr == S_OK && its, "ITStorage CoCreate hr=0x%lx", (unsigned long)hr);
    if (its) {
        DWORD *cd = NULL;
        CHECK(its->lpVtbl->DefaultControlData(its, (void **)&cd) == S_OK && cd && cd[0] == 6, "ITStorage DefaultControlData");
        if (cd) {
            CHECK(its->lpVtbl->SetControlData(its, cd) == S_OK, "ITStorage SetControlData");
            CoTaskMemFree(cd);
        }
        its->lpVtbl->Release(its);
    }
    IParseDisplayName *pdn = NULL;
    hr = CoCreateInstance(&CLSID_MSITStore_t, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&pdn);
    CHECK(hr == S_OK && pdn, "MSITStore CoCreate hr=0x%lx", (unsigned long)hr);
    if (pdn) {
        IBindCtx *bc = NULL; CreateBindCtx(0, &bc);
        /* Review findings #1 & #13: real file mtime parity (x64 padding fix) & Load clears stale path */
        WCHAR tmpdir[MAX_PATH], chm_file[MAX_PATH], chm_url[MAX_PATH + 64];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(chm_file, MAX_PATH, L"%stt_msit_1440_%lu.chm", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hchm = CreateFileW(chm_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        FILETIME ft_exp = { 0, 0 };
        if (hchm != INVALID_HANDLE_VALUE) {
            DWORD w = 0; WriteFile(hchm, "ITSF", 4, &w, NULL);
            GetFileTime(hchm, NULL, NULL, &ft_exp);
            CloseHandle(hchm);
        }
        swprintf(chm_url, MAX_PATH + 64, L"@MSITStore:%s::/a/index.html", chm_file);
        IMoniker *mk = NULL; ULONG eaten = 0;
        hr = IParseDisplayName_ParseDisplayName(pdn, bc, chm_url, &eaten, &mk);
        CHECK(hr == S_OK && mk, "MSITStore ParseDisplayName hr=0x%lx", (unsigned long)hr);
        if (mk) {
            FILETIME ft_got = { 0, 0 };
            hr = IMoniker_GetTimeOfLastChange(mk, bc, NULL, &ft_got);
            CHECK(hr == S_OK && ft_got.dwLowDateTime == ft_exp.dwLowDateTime && ft_got.dwHighDateTime == ft_exp.dwHighDateTime,
                  "MsitMoniker GetTimeOfLastChange mtime parity hr=0x%lx", (unsigned long)hr);
            ULARGE_INTEGER sz = { 0 };
            CHECK(IMoniker_GetSizeMax(mk, &sz) == S_OK && sz.QuadPart > 0, "MsitMoniker GetSizeMax");
            IStream *stm = NULL; CreateStreamOnHGlobal(NULL, TRUE, &stm);
            if (stm) {
                CHECK(IMoniker_Save(mk, stm, FALSE) == S_OK, "MsitMoniker Save");
                LARGE_INTEGER z = { 0 }; IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                CHECK(IMoniker_Load(mk, stm) == S_OK, "MsitMoniker Load");
                IStream_Release(stm);
            }
            IEnumMoniker *em = (IEnumMoniker *)0x1;
            CHECK(IMoniker_Enum(mk, TRUE, &em) == S_OK && em == NULL, "MsitMoniker Enum atomic");
            IMoniker *inv = NULL;
            CHECK(IMoniker_Inverse(mk, &inv) == S_OK && inv, "MsitMoniker Inverse");
            if (inv) IMoniker_Release(inv);
            IMoniker *pref = NULL;
            CHECK(IMoniker_CommonPrefixWith(mk, mk, &pref) == MK_S_US && pref == mk, "MsitMoniker CommonPrefixWith self");
            if (pref) IMoniker_Release(pref);
            IMoniker *rel = NULL; ULONG reaten = 0;
            hr = IMoniker_ParseDisplayName(mk, bc, NULL, (LPOLESTR)L"page2.html", &reaten, &rel);
            CHECK(hr == S_OK && rel && reaten == 10, "MsitMoniker ParseDisplayName hr=0x%lx", (unsigned long)hr);
            if (rel) {
                LPOLESTR dn = NULL;
                CHECK(IMoniker_GetDisplayName(rel, bc, NULL, &dn) == S_OK && dn && wcsstr(dn, L"/a/page2.html"), "MsitMoniker rel dn");
                if (dn) CoTaskMemFree(dn);
                IMoniker_Release(rel);
            }
            /* Load malformed display name without '::' must clear stale chm_path_ */
            IStream *bad_stm = NULL; CreateStreamOnHGlobal(NULL, TRUE, &bad_stm);
            if (bad_stm) {
                static const WCHAR kBad[] = L"not_a_chm";
                ULONG chars = 9, wr = 0;
                IStream_Write(bad_stm, &chars, sizeof chars, &wr);
                IStream_Write(bad_stm, kBad, chars * 2, &wr);
                LARGE_INTEGER z = { 0 }; IStream_Seek(bad_stm, z, STREAM_SEEK_SET, NULL);
                CHECK(IMoniker_Load(mk, bad_stm) == S_OK, "MsitMoniker Load malformed");
                FILETIME ft2 = { 0, 0 };
                CHECK(IMoniker_GetTimeOfLastChange(mk, bc, NULL, &ft2) == MK_E_UNAVAILABLE, "MsitMoniker stale chm_path cleared");
                IStream_Release(bad_stm);
            }
            IMoniker_Release(mk);
        }
        DeleteFileW(chm_file);
        if (bc) IBindCtx_Release(bc);
        IParseDisplayName_Release(pdn);
    }
}

static void test_explorer_and_comdlg(void)
{
    /* 3. ShellWindows -> DesktopDispatch + ShellDispatch::GetSystemInformation + RegisterPending/_NewEnum */
    static const GUID CLSID_ShellWindows_t = { 0x9ba05972, 0xf6a8, 0x11cf, { 0xa4,0x42,0x00,0xa0,0xc9,0x0a,0x8f,0x39 } };
    static const GUID IID_IShellWindows_t  = { 0x85cb6900, 0x4d95, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0xf4,0xee,0x85 } };
    IShellWindows *sw = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ShellWindows_t, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &IID_IShellWindows_t, (void **)&sw);
    CHECK(hr == S_OK && sw, "ShellWindows CoCreate hr=0x%lx", (unsigned long)hr);
    if (sw) {
        VARIANT vloc, vempty; VariantInit(&vloc); VariantInit(&vempty);
        LONG cookie = 0;
        hr = IShellWindows_RegisterPending(sw, GetCurrentThreadId(), &vloc, &vempty, 0, &cookie);
        CHECK(hr == S_OK && cookie > 0, "SW RegisterPending hr=0x%lx cookie=%ld", (unsigned long)hr, (long)cookie);
        IUnknown *en = NULL;
        hr = IShellWindows__NewEnum(sw, &en);
        CHECK(hr == S_OK && en, "SW _NewEnum hr=0x%lx", (unsigned long)hr);
        if (en) {
            IEnumVARIANT *ev = NULL;
            if (IUnknown_QueryInterface(en, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev) {
                VARIANT item; VariantInit(&item); ULONG got = 0;
                hr = IEnumVARIANT_Next(ev, 1, &item, &got);
                CHECK(hr == S_OK || hr == S_FALSE, "SW EnumVARIANT Next hr=0x%lx", (unsigned long)hr);
                VariantClear(&item);
                CHECK(IEnumVARIANT_Reset(ev) == S_OK, "SW EnumVARIANT Reset");
                IEnumVARIANT *cl = NULL;
                CHECK(IEnumVARIANT_Clone(ev, &cl) == S_OK && cl, "SW EnumVARIANT Clone");
                if (cl) IEnumVARIANT_Release(cl);
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(en);
        }
        if (cookie > 0) CHECK(IShellWindows_Revoke(sw, cookie) == S_OK, "SW Revoke");

        /* FindWindowSW(CSIDL_DESKTOP, SWC_DESKTOP=8, SWFO_NEEDDISPATCH=1) through ORPC */
        vloc.vt = VT_I4; vloc.lVal = 0;
        LONG hwnd = 0; IDispatch *desk = NULL;
        hr = IShellWindows_FindWindowSW(sw, &vloc, &vempty, 8, &hwnd, 1, &desk);
        CHECK(hr == S_OK && desk, "SW FindWindowSW desktop hr=0x%lx", (unsigned long)hr);
        if (desk) {
            IServiceProvider *sp = NULL;
            if (IDispatch_QueryInterface(desk, &IID_IServiceProvider, (void **)&sp) == S_OK && sp) {
                static const GUID SID_TopLevel = { 0x4c96be40, 0x915c, 0x11cf, { 0x99,0xd3,0x00,0xaa,0x00,0x4a,0xe8,0x37 } };
                IShellBrowser *sb = NULL;
                hr = IServiceProvider_QueryService(sp, &SID_TopLevel, &IID_IShellBrowser, (void **)&sb);
                CHECK(hr == S_OK && sb, "Exp QS IShellBrowser hr=0x%lx", (unsigned long)hr);
                if (sb) {
                    IShellView *sv = NULL;
                    hr = IShellBrowser_QueryActiveShellView(sb, &sv);
                    CHECK(hr == S_OK && sv, "Exp QueryActiveShellView hr=0x%lx", (unsigned long)hr);
                    if (sv) {
                        IShellFolderViewDual3 *fv = NULL;
                        hr = IShellView_GetItemObject(sv, SVGIO_BACKGROUND, &IID_IShellFolderViewDual3, (void **)&fv);
                        CHECK(hr == S_OK && fv, "Exp SV GetItemObject hr=0x%lx", (unsigned long)hr);
                        if (fv) {
                            IDispatch *app = NULL;
                            hr = IShellFolderViewDual3_get_Application(fv, &app);
                            CHECK(hr == S_OK && app, "Exp FV get_Application hr=0x%lx", (unsigned long)hr);
                            if (app) IDispatch_Release(app);
                            IShellFolderViewDual3_Release(fv);
                        }
                        IShellView_Release(sv);
                    }
                    IShellBrowser_Release(sb);
                }
                IServiceProvider_Release(sp);
            }
            IDispatch_Release(desk);
        }
        IShellWindows_Release(sw);
    }

    /* 4. FileSaveDialog ApplyProperties + preserved Win11 RemoveAllControlItems E_NOTIMPL */
    IFileSaveDialog *fsd = NULL;
    hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&fsd);
    CHECK(hr == S_OK && fsd, "FileSaveDialog CoCreate hr=0x%lx", (unsigned long)hr);
    if (fsd) {
        CHECK(IFileSaveDialog_ApplyProperties(fsd, NULL, NULL, NULL, NULL) == E_INVALIDARG, "FSD ApplyProperties NULL");
        CHECK(IFileSaveDialog_ApplyProperties(fsd, (IShellItem *)fsd, (IPropertyStore *)fsd, NULL, NULL) == S_OK, "FSD ApplyProperties valid");
        IFileDialogCustomize *fdc = NULL;
        if (IFileSaveDialog_QueryInterface(fsd, &IID_IFileDialogCustomize, (void **)&fdc) == S_OK && fdc) {
            CHECK(IFileDialogCustomize_AddComboBox(fdc, 10) == S_OK, "FDC AddComboBox");
            CHECK(IFileDialogCustomize_RemoveAllControlItems(fdc, 10) == E_NOTIMPL, "FDC RemoveAllControlItems preserved Win11 E_NOTIMPL");
            IFileDialogCustomize_Release(fdc);
        }
        IFileSaveDialog_Release(fsd);
    }
}

static void test_shell_ext(void)
{
    HMODULE h_oa = LoadLibraryA("oleacc.dll");
    CHECK(h_oa != NULL, "LoadLibrary oleacc");
    if (h_oa) {
        typedef HRESULT (WINAPI *aofwt_t)(HWND, DWORD, REFIID, void **, DWORD, DWORD);
        aofwt_t fn = (aofwt_t)GetProcAddress(h_oa, "AccessibleObjectFromWindowTimeout");
        CHECK(fn != NULL, "AccessibleObjectFromWindowTimeout exported");
        if (fn) {
            HWND hw = CreateWindowA("STATIC", "t", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            IUnknown *acc = NULL;
            static const GUID IID_IAcc = { 0x618736e0, 0x3c3d, 0x11cf, { 0x81,0x0c,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
            HRESULT hr = fn(hw, OBJID_CLIENT, &IID_IAcc, (void **)&acc, 100, 0);
            CHECK(hr == S_OK && acc, "AccessibleObjectFromWindowTimeout hr=0x%lx", (unsigned long)hr);
            if (acc) IUnknown_Release(acc);
            if (hw) DestroyWindow(hw);
        }
        FreeLibrary(h_oa);
    }

    HMODULE h_s32 = LoadLibraryA("shell32.dll");
    CHECK(h_s32 != NULL, "LoadLibrary shell32");
    if (h_s32) {
        typedef HRESULT (WINAPI *aecfk_t)(const GUID *, const WCHAR *, REFIID, void **);
        aecfk_t aecfk = (aecfk_t)GetProcAddress(h_s32, "AssocElemCreateForKey");
        if (aecfk) {
            static const GUID IID_IQA = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe,0xe6,0x00,0x00,0xf8,0x05,0xca,0x57 } };
            IUnknown *qa = NULL;
            HRESULT hr = aecfk(&IID_IUnknown, L".txt", &IID_IQA, (void **)&qa);
            CHECK(hr == S_OK && qa, "AssocElemCreateForKey hr=0x%lx", (unsigned long)hr);
            if (qa) IUnknown_Release(qa);
        }
        typedef HRESULT (WINAPI *cat_t)(const VARIANT *, int *, UINT, UINT *);
        cat_t cat = (cat_t)GetProcAddress(h_s32, "SHELL32_CPL_CategoryIdArrayFromVariant");
        if (cat) {
            VARIANT v; VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"1, 5, 9");
            int arr[4] = { 0 }; UINT cnt = 0;
            HRESULT hr = cat(&v, arr, 4, &cnt);
            CHECK(hr == S_OK && cnt == 3 && arr[0] == 1 && arr[1] == 5 && arr[2] == 9, "CPL_CategoryIdArrayFromVariant cnt=%u", cnt);
            /* Review finding #6: 32-bit cMax*sizeof(int) overflow & huge-digit clamping */
            int small_buf[1] = { 0 };
            CHECK(cat(&v, small_buf, 0x40000001u, &cnt) == E_INVALIDARG, "CPL_CategoryIdArrayFromVariant overflow rejected");
            VariantClear(&v);
            v.vt = VT_BSTR; v.bstrVal = SysAllocString(L"999999999999999999999, -999999999999999999999");
            CHECK(cat(&v, arr, 4, &cnt) == S_OK && cnt == 2 && arr[0] == INT_MAX && arr[1] == INT_MIN,
                  "CPL_CategoryIdArrayFromVariant clamped (%d, %d)", arr[0], arr[1]);
            VariantClear(&v);
        }
        typedef HRESULT (WINAPI *undo_t)(void **, BOOL);
        undo_t undo = (undo_t)GetProcAddress(h_s32, "SHELL32_SHGetThreadUndoManager");
        if (undo) {
            IUnknown *um = NULL;
            HRESULT hr = undo((void **)&um, TRUE);
            CHECK(hr == S_OK && um, "SHGetThreadUndoManager hr=0x%lx", (unsigned long)hr);
            if (um) IUnknown_Release(um);
            /* Review finding #9: thread-exit pthread_key destructor cleans up worker thread undo manager */
            HANDLE hth = CreateThread(NULL, 0, undo_worker_proc, (LPVOID)undo, 0, NULL);
            CHECK(hth != NULL, "SHGetThreadUndoManager worker thread");
            if (hth) {
                WaitForSingleObject(hth, 5000);
                DWORD ec = 99; GetExitCodeThread(hth, &ec);
                CHECK(ec == 0, "SHGetThreadUndoManager worker ec=%lu", (unsigned long)ec);
                CloseHandle(hth);
            }
        }
        typedef HRESULT (WINAPI *enum_t)(IUnknown *, void **);
        enum_t ect = (enum_t)GetProcAddress(h_s32, "SHELL32_EnumCommonTasks");
        if (ect) {
            IUnknown *e = NULL;
            HRESULT hr = ect(NULL, (void **)&e);
            CHECK(hr == S_OK && e, "SHELL32_EnumCommonTasks hr=0x%lx", (unsigned long)hr);
            if (e) IUnknown_Release(e);
        }
        FreeLibrary(h_s32);
    }
}

static void test_richedit_tom_ole(void)
{
    HMODULE h_re = LoadLibraryA("msftedit.dll");
    if (!h_re) h_re = LoadLibraryA("riched20.dll");
    CHECK(h_re != NULL, "LoadLibrary msftedit/riched20");
    HWND hw = CreateWindowW(L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 200, 100, GetDesktopWindow(), NULL, NULL, NULL);
    if (!hw) hw = CreateWindowW(L"RichEdit20W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 200, 100, GetDesktopWindow(), NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindow RichEdit");
    if (!hw) { if (h_re) FreeLibrary(h_re); return; }

    SetWindowTextW(hw, L"alpha 123 beta\rgamma 456");
    IRichEditOle_t *reole = NULL;
    SendMessageW(hw, EM_GETOLEINTERFACE, 0, (LPARAM)&reole);
    CHECK(reole != NULL, "EM_GETOLEINTERFACE");
    if (reole) {
        ITextDocument2Old_t *doc = NULL;
        HRESULT hr = reole->lpVtbl->QueryInterface(reole, &IID_ITextDocument2Old_t, (void **)&doc);
        CHECK(hr == S_OK && doc, "QI ITextDocument2Old hr=0x%lx", (unsigned long)hr);
        if (doc) {
            /* GetPreferredFont */
            BSTR face = NULL; LONG pf = 0, nsz = 0;
            hr = doc->lpVtbl->GetPreferredFont(doc, 0, 0, 0, 0, 12, &face, &pf, &nsz);
            CHECK(hr == S_OK && face && face[0] && nsz == 12, "TOM GetPreferredFont hr=0x%lx nsz=%ld", (unsigned long)hr, (long)nsz);
            if (face) SysFreeString(face);

            /* Range SetIndex / GetIndex & MoveWhile / MoveUntil */
            ITextRange_t *rng = NULL;
            hr = doc->lpVtbl->Range(doc, 0, 0, &rng);
            CHECK(hr == S_OK && rng, "TOM Range hr=0x%lx", (unsigned long)hr);
            if (rng) {
                /* SetIndex(tomWord=2, 2, 0) -> "123" at [6,9) */
                LONG st = -1, en = -1, idx = 0;
                CHECK(rng->lpVtbl->SetIndex(rng, 2, 2, 0) == S_OK, "TOM SetIndex word 2");
                rng->lpVtbl->GetStart(rng, &st); rng->lpVtbl->GetEnd(rng, &en);
                CHECK(st == 6 && en == 9, "TOM word 2 bounds [%ld,%ld)", (long)st, (long)en);
                CHECK(rng->lpVtbl->GetIndex(rng, 2, &idx) == S_OK && idx == 2, "TOM GetIndex word=%ld", (long)idx);

                /* SetIndex(tomParagraph=4, -1, 0) -> second paragraph starting at 15 */
                CHECK(rng->lpVtbl->SetIndex(rng, 4, -1, 0) == S_OK, "TOM SetIndex para -1");
                rng->lpVtbl->GetStart(rng, &st);
                CHECK(st == 15, "TOM para -1 start=%ld", (long)st);

                /* MoveWhile(C1_ALPHA=0x100) from 0 -> moves 5 ("alpha") */
                rng->lpVtbl->SetRange(rng, 0, 0);
                VARIANT cs; VariantInit(&cs); cs.vt = VT_I4; cs.lVal = C1_ALPHA;
                LONG delta = 0;
                hr = rng->lpVtbl->MoveWhile(rng, &cs, 100, &delta);
                rng->lpVtbl->GetStart(rng, &st);
                CHECK(hr == S_OK && delta == 5 && st == 5, "TOM MoveWhile ALPHA hr=0x%lx delta=%ld st=%ld", (unsigned long)hr, (long)delta, (long)st);

                /* MoveUntil("0123456789") from 5 -> stops at 6 ('1') */
                VariantInit(&cs); cs.vt = VT_BSTR; cs.bstrVal = SysAllocString(L"0123456789");
                hr = rng->lpVtbl->MoveUntil(rng, &cs, 100, &delta);
                rng->lpVtbl->GetStart(rng, &st);
                CHECK(hr == S_OK && delta == 1 && st == 6, "TOM MoveUntil digits hr=0x%lx delta=%ld st=%ld", (unsigned long)hr, (long)delta, (long)st);

                /* MoveEndWhile("0123456789") -> [6, 9) */
                hr = rng->lpVtbl->MoveEndWhile(rng, &cs, 100, &delta);
                rng->lpVtbl->GetEnd(rng, &en);
                CHECK(hr == S_OK && delta == 3 && en == 9, "TOM MoveEndWhile digits hr=0x%lx delta=%ld en=%ld", (unsigned long)hr, (long)delta, (long)en);
                VariantClear(&cs);
                rng->lpVtbl->Release(rng);
            }

            /* Save + Open round-trip */
            WCHAR tmp[MAX_PATH], path[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp);
            swprintf(path, MAX_PATH, L"%stt_tom_1440_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
            VARIANT vpath; VariantInit(&vpath); vpath.vt = VT_BSTR; vpath.bstrVal = SysAllocString(path);
            hr = doc->lpVtbl->Save(doc, &vpath, 0x20 /* tomCreateAlways */, 65001);
            CHECK(hr == S_OK, "TOM Save hr=0x%lx", (unsigned long)hr);
            doc->lpVtbl->New(doc);
            hr = doc->lpVtbl->Open(doc, &vpath, 0x30 /* tomOpenExisting */, 65001);
            CHECK(hr == S_OK, "TOM Open after Save hr=0x%lx", (unsigned long)hr);
            WCHAR got_txt[64] = { 0 };
            GetWindowTextW(hw, got_txt, 64);
            CHECK(wcsstr(got_txt, L"alpha 123 beta") != NULL, "TOM Save/Open round-trip text");
            VariantClear(&vpath);
            DeleteFileW(path);
            doc->lpVtbl->Release(doc);
        }

        /* ReDataObject::GetDataHere + ole_ImportDataObject */
        IDataObject *dobj = NULL;
        CHARRANGE cr = { 0, 5 };
        hr = reole->lpVtbl->GetClipboardData(reole, &cr, 0, &dobj);
        CHECK(hr == S_OK && dobj, "RE GetClipboardData hr=0x%lx", (unsigned long)hr);
        if (dobj) {
            FORMATETC fe = { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
            STGMEDIUM sm; memset(&sm, 0, sizeof sm);
            sm.tymed = TYMED_HGLOBAL;
            sm.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 4);
            hr = IDataObject_GetDataHere(dobj, &fe, &sm);
            CHECK(hr == S_OK, "ReDataObject GetDataHere hr=0x%lx", (unsigned long)hr);
            WCHAR *p = (WCHAR *)GlobalLock(sm.hGlobal);
            CHECK(p && wcscmp(p, L"alpha") == 0, "ReDataObject GetDataHere text");
            if (p) GlobalUnlock(sm.hGlobal);
            GlobalFree(sm.hGlobal);

            /* Review finding #4: read-only STGMEDIUM must fail cleanly without host SIGSEGV */
            STGMEDIUM *ro_sm = (STGMEDIUM *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ro_sm) {
                ro_sm->tymed = TYMED_HGLOBAL;
                ro_sm->hGlobal = GlobalAlloc(GMEM_MOVEABLE, 2);
                DWORD oldp = 0;
                VirtualProtect(ro_sm, 4096, PAGE_READONLY, &oldp);
                CHECK(IDataObject_GetDataHere(dobj, &fe, ro_sm) == E_INVALIDARG, "ReDataObject GetDataHere readonly STGMEDIUM");
                VirtualProtect(ro_sm, 4096, PAGE_READWRITE, &oldp);
                GlobalFree(ro_sm->hGlobal);
                VirtualFree(ro_sm, 0, MEM_RELEASE);
            }

            /* Import into a fresh RichEdit */
            HWND hw2 = CreateWindowW(L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 200, 100, GetDesktopWindow(), NULL, NULL, NULL);
            if (!hw2) hw2 = CreateWindowW(L"RichEdit20W", L"", WS_CHILD | ES_MULTILINE, 0, 0, 200, 100, GetDesktopWindow(), NULL, NULL, NULL);
            if (hw2) {
                IRichEditOle_t *reole2 = NULL;
                SendMessageW(hw2, EM_GETOLEINTERFACE, 0, (LPARAM)&reole2);
                if (reole2) {
                    /* Review finding #11: unsupported explicit cf must return DV_E_FORMATETC */
                    CHECK(reole2->lpVtbl->ImportDataObject(reole2, dobj, CF_BITMAP, NULL) == DV_E_FORMATETC,
                          "RE ImportDataObject unsupported cf");
                    hr = reole2->lpVtbl->ImportDataObject(reole2, dobj, CF_UNICODETEXT, NULL);
                    CHECK(hr == S_OK, "RE ImportDataObject hr=0x%lx", (unsigned long)hr);
                    WCHAR b2[64] = { 0 };
                    GetWindowTextW(hw2, b2, 64);
                    CHECK(wcscmp(b2, L"alpha") == 0, "RE ImportDataObject imported text");
                    reole2->lpVtbl->Release(reole2);
                }
                DestroyWindow(hw2);
            }
            IDataObject_Release(dobj);
        }
        reole->lpVtbl->Release(reole);
    }
    DestroyWindow(hw);
    if (h_re) FreeLibrary(h_re);
}

static void test_ole32_and_urlmon(void)
{
    /* 7. ole32 DataCache::GetDataHere */
    IOleCache *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_NULL, &IID_IOleCache, (void **)&cache);
    CHECK(hr == S_OK && cache, "CreateDataCache hr=0x%lx", (unsigned long)hr);
    if (cache) {
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        DWORD conn = 0;
        hr = IOleCache_Cache(cache, &fe, 0, &conn);
        CHECK(hr == CACHE_S_FORMATETC_NOTSUPPORTED, "OleCache::Cache CF_TEXT hr=0x%lx", (unsigned long)hr);
        STGMEDIUM sm_in; memset(&sm_in, 0, sizeof sm_in);
        sm_in.tymed = TYMED_HGLOBAL;
        sm_in.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 16);
        char *pin = (char *)GlobalLock(sm_in.hGlobal);
        strcpy(pin, "olecache_ok");
        GlobalUnlock(sm_in.hGlobal);
        CHECK(IOleCache_SetData(cache, &fe, &sm_in, TRUE) == S_OK, "OleCache::SetData");

        IDataObject *dobj = NULL;
        if (IOleCache_QueryInterface(cache, &IID_IDataObject, (void **)&dobj) == S_OK && dobj) {
            STGMEDIUM sm_out; memset(&sm_out, 0, sizeof sm_out);
            sm_out.tymed = TYMED_HGLOBAL;
            sm_out.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 4);
            hr = IDataObject_GetDataHere(dobj, &fe, &sm_out);
            CHECK(hr == S_OK, "OleCache::GetDataHere hr=0x%lx", (unsigned long)hr);
            char *pout = (char *)GlobalLock(sm_out.hGlobal);
            CHECK(pout && strcmp(pout, "olecache_ok") == 0, "OleCache::GetDataHere payload");
            if (pout) GlobalUnlock(sm_out.hGlobal);
            GlobalFree(sm_out.hGlobal);
            /* Review finding #4: read-only STGMEDIUM in DataCache::GetDataHere */
            STGMEDIUM *ro_sm = (STGMEDIUM *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ro_sm) {
                ro_sm->tymed = TYMED_HGLOBAL;
                ro_sm->hGlobal = GlobalAlloc(GMEM_MOVEABLE, 2);
                DWORD oldp = 0;
                VirtualProtect(ro_sm, 4096, PAGE_READONLY, &oldp);
                CHECK(IDataObject_GetDataHere(dobj, &fe, ro_sm) == E_INVALIDARG, "OleCache::GetDataHere readonly STGMEDIUM");
                VirtualProtect(ro_sm, 4096, PAGE_READWRITE, &oldp);
                GlobalFree(ro_sm->hGlobal);
                VirtualFree(ro_sm, 0, MEM_RELEASE);
            }
            IDataObject_Release(dobj);
        }
        IOleCache_Release(cache);
    }

    /* 7b. ole32 DefaultHandler::GetClipboardData (CLSCTX_LOCAL_SERVER class) */
    static const GUID CLSID_ShellWindows_dh = { 0x9ba05972, 0xf6a8, 0x11cf, { 0xa4,0x42,0x00,0xa0,0xc9,0x0a,0x8f,0x39 } };
    IOleObject *dh = NULL;
    hr = OleCreateDefaultHandler(&CLSID_ShellWindows_dh, NULL, &IID_IOleObject, (void **)&dh);
    CHECK(hr == S_OK && dh, "OleCreateDefaultHandler hr=0x%lx", (unsigned long)hr);
    if (dh) {
        IDataObject *cb_do = NULL;
        CHECK(IOleObject_GetClipboardData(dh, 0, NULL) == E_POINTER, "DefaultHandler GetClipboardData NULL");
        CHECK(IOleObject_GetClipboardData(dh, 0, &cb_do) == OLE_E_NOTRUNNING && cb_do == NULL, "DefaultHandler GetClipboardData stopped");
        IRunnableObject *ro = NULL;
        if (IOleObject_QueryInterface(dh, &IID_IRunnableObject, (void **)&ro) == S_OK && ro) {
            hr = IRunnableObject_Run(ro, NULL);
            CHECK(hr == S_OK, "DefaultHandler Run hr=0x%lx", (unsigned long)hr);
            if (hr == S_OK) {
                hr = IOleObject_GetClipboardData(dh, 0, &cb_do);
                CHECK(hr == S_OK && cb_do != NULL, "DefaultHandler GetClipboardData running hr=0x%lx", (unsigned long)hr);
                if (cb_do) IDataObject_Release(cb_do);
            }
            IRunnableObject_Release(ro);
        }
        IOleObject_Release(dh);
    }

    /* 8a & 8b. urlmon IInternetSession SetSessionOption/GetSessionOption + HlinkGoBack/HlinkGoForward */
    HMODULE h_um = LoadLibraryA("urlmon.dll");
    CHECK(h_um != NULL, "LoadLibrary urlmon");
    if (h_um) {
        typedef HRESULT (WINAPI *cigs_fn)(DWORD, IInternetSession **, DWORD);
        cigs_fn p_cigs = (cigs_fn)GetProcAddress(h_um, "CoInternetGetSession");
        IInternetSession *sess = NULL;
        hr = p_cigs ? p_cigs(0, &sess, 0) : E_FAIL;
        CHECK(hr == S_OK && sess, "CoInternetGetSession hr=0x%lx", (unsigned long)hr);
        if (sess) {
            DWORD opt_val = 0x12345678u, out_val = 0, out_len = sizeof out_val;
            CHECK(IInternetSession_SetSessionOption(sess, 0x9999, &opt_val, sizeof opt_val, 0) == S_OK, "Session SetSessionOption");
            CHECK(IInternetSession_GetSessionOption(sess, 0x9999, &out_val, &out_len, 0) == S_OK &&
                  out_val == 0x12345678u && out_len == sizeof out_val, "Session GetSessionOption val=0x%lx", (unsigned long)out_val);
            out_len = 2;
            CHECK(IInternetSession_GetSessionOption(sess, 0x9999, &out_val, &out_len, 0) == E_OUTOFMEMORY && out_len == 4, "Session GetSessionOption small buf");
            CHECK(IInternetSession_SetSessionOption(sess, 0x9999, &opt_val, sizeof opt_val, 1) == E_INVALIDARG, "Session SetSessionOption bad reserved");
            IInternetSession_Release(sess);
        }

        typedef HRESULT (WINAPI *hl_fn)(IUnknown *);
        hl_fn go_back = (hl_fn)GetProcAddress(h_um, "HlinkGoBack");
        hl_fn go_fwd  = (hl_fn)GetProcAddress(h_um, "HlinkGoForward");
        CHECK(go_back && go_fwd, "HlinkGoBack/Forward exported");
        if (go_back && go_fwd) {
            CHECK(go_back(NULL) == E_INVALIDARG && go_fwd(NULL) == E_INVALIDARG, "HlinkGoBack/Fwd NULL");
            MockHlinkFrame mhf = { &g_mhf_vtbl, 1, 0, 0 };
            CHECK(go_back((IUnknown *)&mhf) == S_OK && mhf.last_hlnf == 0x10u && mhf.calls == 1, "HlinkGoBack hlnf=0x%lx", (unsigned long)mhf.last_hlnf);
            CHECK(go_fwd((IUnknown *)&mhf) == S_OK && mhf.last_hlnf == 0x20u && mhf.calls == 2, "HlinkGoForward hlnf=0x%lx", (unsigned long)mhf.last_hlnf);
            CHECK(mhf.refs == 1, "MockHlinkFrame refcount balanced=%ld", (long)mhf.refs);
        }
        FreeLibrary(h_um);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_launcher_ui();
    test_web_script();
    test_explorer_and_comdlg();
    test_shell_ext();
    test_richedit_tom_ole();
    test_ole32_and_urlmon();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_P2_COM_SHELL_SCRIPT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_COM_SHELL_SCRIPT_1440 OK\n");
    return 0;
}
