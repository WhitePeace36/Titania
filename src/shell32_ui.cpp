/*
 * shell32: icon/image-list APIs (with IImageList COM wrapper), DAD_* drag-and-drop & SHDoDragDrop,
 * menu merging & default context menu / shell folder view, PropSheetExtArray, IEnumAssocHandlers,
 * SHChangeNotification_Lock/Unlock, settings/cabinet/policies/localized-names/unread-mail,
 * new link info, printers, browse/dialogs, and Control/OpenAs/SHHelpShortcuts/ShellExec RunDLLs.
 */
#include "com.h"
#include "nls.h"
#include "titania.h"
#include "util/sysv_lock.h"
#include "user.h"
#include "util/box_vec.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/guid.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/code_ptr.h"
#include "util/locked_copy.h"
#include "util/reg_list.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/win_dir_rm.h"
#include "util/win_path.h"
#include "util/file_save.h"

#include <atomic>
#include <new>
#include <ctype.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <stdlib.h>
#include <string.h>

#define TT_CACHED_BUILTIN(dll, name) \
    ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include <sys/stat.h>
#include <wctype.h>
#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using wstr = std::basic_string<WCHAR>;
typedef void *HKEY;
#define W(s) ((const WCHAR *)(s))

/* Internal hooks from shfileinfo.cpp */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
extern void tt_shfileinfo_get_image_lists(void **large_out, void **small_out);
extern int tt_shfileinfo_cached_index(const WCHAR *path, int index);
extern HANDLE tt_shfileinfo_load_icon(const WCHAR *path, int index, int size);
extern wstr tt_pidl_to_path(const void *pidl);

/* ------------------------------------------------------------------ GUIDs */

TT_GUID(IID_IUnknown_u32,           0x00000000, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDataObject_u32,        0x0000010e, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDispatch_u32,          0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IImageList_u32,         0x46eb5926, 0x582e, 0x4017, 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50);
TT_GUID(IID_IImageList2_u32,        0x192b9d83, 0x50fc, 0x457b, 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1);
TT_GUID(IID_IExtractIconW_u32,      0x000214fa, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IExtractIconA,          0x000214eb, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDropSource_u32,        0x00000121, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDropTarget_u32,        0x00000122, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleWindow_u32,         0x00000114, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellView_u32,         0x000214e3, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellView2_u32,        0x88e39e80, 0x3578, 0x11cf, 0xae, 0x69, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62);
TT_GUID(IID_IShellView3,            0xec39fa88, 0xf8af, 0x41c5, 0x84, 0x21, 0x38, 0xbe, 0xd2, 0x8f, 0x46, 0x73);
TT_GUID(IID_IShellChangeNotify,     0xd82be2b1, 0x5764, 0x11d0, 0xa9, 0x6e, 0x00, 0xc0, 0x4f, 0xd7, 0x05, 0xa2);
TT_GUID(IID_IAssocHandlerInvoker,   0x92218cab, 0xecaa, 0x4335, 0x81, 0x33, 0x80, 0x7f, 0xd2, 0x34, 0xc2, 0xee);
TT_GUID(IID_IPersist_u32,           0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFolder_u32,     0x000214ea, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_CDefView_u32,           0x4434ff80, 0xef4c, 0x11ce, 0xae, 0x65, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62);
TT_GUID(IID_IFolderView_u32,        0xcde725b0, 0xccc9, 0x4519, 0x91, 0x7e, 0x32, 0x5d, 0x72, 0xfa, 0xb4, 0xce);
TT_GUID(IID_IFolderView2_u32,       0x1af3a467, 0x214f, 0x4298, 0x90, 0x8e, 0x06, 0xb0, 0x3e, 0x0b, 0x39, 0xf9);
TT_GUID(IID_IShellFolderView_u32,   0x37a378c0, 0xf82d, 0x11ce, 0xae, 0x65, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62);
TT_GUID(IID_IOleCommandTarget_u32,  0xb722bccb, 0x4e68, 0x101b, 0xa2, 0xbc, 0x00, 0xaa, 0x00, 0x40, 0x47, 0x70);
TT_GUID(IID_IContextMenu_u32,       0x000214e4, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ShellFolderView_u32,  0x62112aa1, 0xebe4, 0x11cf, 0xa5, 0xfb, 0x00, 0x20, 0xaf, 0xe7, 0x29, 0x2d);
TT_GUID(IID_IShellPropSheetExt_u32, 0x000214e9, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellExtInit_u32,      0x000214e8, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAssocHandler_u32,      0xf04061ac, 0x1659, 0x4a3f, 0xa9, 0x54, 0x77, 0x5a, 0xa5, 0x7f, 0xc0, 0x83);
TT_GUID(IID_IEnumAssocHandlers_u32, 0x973810ae, 0x9599, 0x4b88, 0x9e, 0x4d, 0x6e, 0xe9, 0x8c, 0x95, 0x52, 0xda);
TT_GUID(IID_IPersistFolder2_u32,    0x1ac3d9f0, 0x175c, 0x11d1, 0x95, 0xbe, 0x00, 0x60, 0x97, 0x97, 0xea, 0x4f);

/* ------------------------------------------------------------------ ABI structs (pinned x64 + i386) */

struct POINT_u32 { LONG x, y; };
static_assert(sizeof(POINT_u32) == 8);

struct RECT_u32 { LONG left, top, right, bottom; };
static_assert(sizeof(RECT_u32) == 16);

struct AUTO_SCROLL_DATA_u32 {
    int iNextSample;
    DWORD dwLastScroll;
    BOOL bFull;
    POINT_u32 pts[3];
    DWORD dwTimes[3];
};
static_assert(sizeof(AUTO_SCROLL_DATA_u32) == 48);

struct CABINETSTATE_u32 {
    WORD cLength;
    WORD nVersion;
    DWORD flags;
    UINT fMenuEnumFilter;
};
static_assert(sizeof(CABINETSTATE_u32) == 12);

struct SHELLFLAGSTATE_u32 {
    DWORD flags;
};
static_assert(sizeof(SHELLFLAGSTATE_u32) == 4);

struct SHELLSTATE_u32 {
    DWORD flags1;
    DWORD dwWin95Unused;
    UINT uWin95Unused;
    LONG lParamSort;
    int iSortDirection;
    UINT version;
    UINT uNotUsed;
    DWORD flags2;
};
static_assert(sizeof(SHELLSTATE_u32) == 32);

struct SFV_CREATE_u32 {
    UINT cbSize;
    tt::IUnknown *pshf;
    tt::IUnknown *psvOuter;
    tt::IUnknown *psfvcb;
};
static_assert(sizeof(SFV_CREATE_u32) == (TT_64 ? 32 : 16));

struct CSFV_u32 {
    UINT cbSize;
    tt::IUnknown *pshf;
    tt::IUnknown *psvOuter;
    const void *pidl;
    LONG lEvents;
    void *pfnCallback;
    UINT fvm;
};
static_assert(sizeof(CSFV_u32) == (TT_64 ? 56 : 28));

struct SHFOLDERCUSTOMSETTINGS_u32 {
    DWORD dwSize;
    DWORD dwMask;
    GUID *pvid;
    WCHAR *pszWebViewTemplate;
    DWORD cchWebViewTemplate;
    WCHAR *pszWebViewTemplateVersion;
    WCHAR *pszInfoTip;
    DWORD cchInfoTip;
    GUID *pclsid;
    DWORD dwFlags;
    WCHAR *pszIconFile;
    DWORD cchIconFile;
    int iIconIndex;
    WCHAR *pszLogo;
    DWORD cchLogo;
};
static_assert(sizeof(SHFOLDERCUSTOMSETTINGS_u32) == (TT_64 ? 104 : 60));

struct ICONINFO_u32 {
    BOOL fIcon;
    DWORD xHotspot;
    DWORD yHotspot;
    HANDLE hbmMask;
    HANDLE hbmColor;
};

struct MENUITEMINFOW_u32 {
    UINT cbSize;
    UINT fMask;
    UINT fType;
    UINT fState;
    UINT wID;
    HANDLE hSubMenu;
    HANDLE hbmpChecked;
    HANDLE hbmpUnchecked;
    ULONG_PTR dwItemData;
    WCHAR *dwTypeData;
    UINT cch;
    HANDLE hbmpItem;
};

struct OPENFILENAMEW_u32 {
    DWORD lStructSize;
    HWND hwndOwner;
    HINSTANCE hInstance;
    const WCHAR *lpstrFilter;
    WCHAR *lpstrCustomFilter;
    DWORD nMaxCustFilter;
    DWORD nFilterIndex;
    WCHAR *lpstrFile;
    DWORD nMaxFile;
    WCHAR *lpstrFileTitle;
    DWORD nMaxFileTitle;
    const WCHAR *lpstrInitialDir;
    const WCHAR *lpstrTitle;
    DWORD Flags;
    WORD nFileOffset;
    WORD nFileExtension;
    const WCHAR *lpstrDefExt;
    LPARAM lCustData;
    void *lpfnHook;
    const WCHAR *lpTemplateName;
    void *pvReserved;
    DWORD dwReserved;
    DWORD FlagsEx;
};

struct FOLDERSETTINGS_u32 {
    UINT ViewMode;
    UINT fFlags;
};

struct IMAGELISTDRAWPARAMS_u32 {
    DWORD cbSize;
    void *himl;
    int i;
    HANDLE hdcDst;
    int x, y, cx, cy, xBitmap, yBitmap;
    DWORD rgbBk, rgbFg;
    UINT fStyle;
    DWORD dwRop, fState, Frame, crEffect;
};
static_assert(sizeof(IMAGELISTDRAWPARAMS_u32) == (TT_64 ? 88 : 68));
static_assert(__builtin_offsetof(IMAGELISTDRAWPARAMS_u32, fState) == (TT_64 ? 72 : 56));

struct IMAGEINFO_u32 {
    HANDLE hbmImage;
    HANDLE hbmMask;
    int Unused1, Unused2;
    RECT_u32 rcImage;
};
static_assert(sizeof(IMAGEINFO_u32) == (TT_64 ? 40 : 32));

struct IMAGELISTSTATS_u32 {
    DWORD cbSize;
    int cAlloc;
    int cUsed;
    int cStandby;
};
static_assert(sizeof(IMAGELISTSTATS_u32) == 16);

/* Shared notification header (must match shell_ext.cpp SHCNRF_NewDelivery) */
struct shcn_new_delivery_hdr_u32 {
    DWORD magic;       /* 'SHCN' = 0x4E434853 */
    LONG event;
    DWORD pidl1_size;
    DWORD pidl2_size;
    DWORD flags;       /* bit 0 = async, bit 1 = SHCNF_DWORD */
    const void *pidls[2];
};

/* ------------------------------------------------------------------ COM interfaces (outside anon namespace) */

struct IImageList_u32 : tt::IUnknown {
    virtual HRESULT WINAPI Add(HANDLE hbmImage, HANDLE hbmMask, int *pi) = 0;
    virtual HRESULT WINAPI ReplaceIcon(int i, HANDLE hicon, int *pi) = 0;
    virtual HRESULT WINAPI SetOverlayImage(int iImage, int iOverlay) = 0;
    virtual HRESULT WINAPI Replace(int i, HANDLE hbmImage, HANDLE hbmMask) = 0;
    virtual HRESULT WINAPI AddMasked(HANDLE hbmImage, DWORD crMask, int *pi) = 0;
    virtual HRESULT WINAPI Draw(void *pimldp) = 0;
    virtual HRESULT WINAPI Remove(int i) = 0;
    virtual HRESULT WINAPI GetIcon(int i, UINT flags, HANDLE *picon) = 0;
    virtual HRESULT WINAPI GetImageInfo(int i, void *pImageInfo) = 0;
    virtual HRESULT WINAPI Copy(int iDst, tt::IUnknown *punkSrc, int iSrc, UINT uFlags) = 0;
    virtual HRESULT WINAPI Merge(int i1, tt::IUnknown *punk2, int i2, int dx, int dy, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI Clone(const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetImageRect(int i, RECT_u32 *prc) = 0;
    virtual HRESULT WINAPI GetIconSize(int *cx, int *cy) = 0;
    virtual HRESULT WINAPI SetIconSize(int cx, int cy) = 0;
    virtual HRESULT WINAPI GetImageCount(int *pi) = 0;
    virtual HRESULT WINAPI SetImageCount(UINT uNewCount) = 0;
    virtual HRESULT WINAPI SetBkColor(DWORD clrBk, DWORD *pclr) = 0;
    virtual HRESULT WINAPI GetBkColor(DWORD *pclr) = 0;
    virtual HRESULT WINAPI BeginDrag(int iTrack, int dxHotspot, int dyHotspot) = 0;
    virtual HRESULT WINAPI EndDrag() = 0;
    virtual HRESULT WINAPI DragEnter(HWND hwndLock, int x, int y) = 0;
    virtual HRESULT WINAPI DragLeave(HWND hwndLock) = 0;
    virtual HRESULT WINAPI DragMove(int x, int y) = 0;
    virtual HRESULT WINAPI SetDragCursorImage(tt::IUnknown *punk, int iDrag, int dxHotspot, int dyHotspot) = 0;
    virtual HRESULT WINAPI DragShowNolock(BOOL fShow) = 0;
    virtual HRESULT WINAPI GetDragImage(POINT_u32 *ppt, POINT_u32 *pptHotspot, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetItemFlags(int i, DWORD *dwFlags) = 0;
    virtual HRESULT WINAPI GetOverlayImage(int iOverlay, int *piIndex) = 0;
};

struct IImageList2_u32 : IImageList_u32 {
    virtual HRESULT WINAPI Resize(int cxNewIconSize, int cyNewIconSize) = 0;
    virtual HRESULT WINAPI GetOriginalSize(int iImage, DWORD dwFlags, int *pcx, int *pcy) = 0;
    virtual HRESULT WINAPI SetOriginalSize(int iImage, int cx, int cy) = 0;
    virtual HRESULT WINAPI SetCallback(tt::IUnknown *punk) = 0;
    virtual HRESULT WINAPI GetCallback(const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI ForceImagePresent(int iImage, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI DiscardImages(int iFirstImage, int iLastImage, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI PreloadImages(void *pimldp) = 0;
    virtual HRESULT WINAPI GetStatistics(IMAGELISTSTATS_u32 *pils) = 0;
    virtual HRESULT WINAPI Initialize(int cx, int cy, UINT flags, int cInitial, int cGrow) = 0;
    virtual HRESULT WINAPI Replace2(int i, HANDLE hbmImage, HANDLE hbmMask, tt::IUnknown *punk, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI ReplaceFromImageList(int i, IImageList_u32 *pil, int iSrc, tt::IUnknown *punk, DWORD dwFlags) = 0;
};

struct IExtractIconW_u32 : tt::IUnknown {
    virtual HRESULT WINAPI GetIconLocation(UINT uFlags, WCHAR *pszIconFile, UINT cchMax, int *piIndex, UINT *pwFlags) = 0;
    virtual HRESULT WINAPI Extract(const WCHAR *pszFile, UINT nIconIndex, HANDLE *phiconLarge, HANDLE *phiconSmall, UINT nIconSize) = 0;
};

struct IExtractIconA : tt::IUnknown {
    virtual HRESULT WINAPI GetIconLocation(UINT uFlags, char *szIconFile, UINT cchMax, int *piIndex, UINT *pwFlags) = 0;
    virtual HRESULT WINAPI Extract(const char *pszFile, UINT nIconIndex, HANDLE *phiconLarge, HANDLE *phiconSmall, UINT nIconSize) = 0;
};

struct IDropSource_u32 : tt::IUnknown {
    virtual HRESULT WINAPI QueryContinueDrag(BOOL fEscapePressed, DWORD grfKeyState) = 0;
    virtual HRESULT WINAPI GiveFeedback(DWORD dwEffect) = 0;
};

struct IOleWindow_u32 : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
};

struct IShellView_u32 : IOleWindow_u32 {
    virtual HRESULT WINAPI TranslateAccelerator(void *pmsg) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL fEnable) = 0;
    virtual HRESULT WINAPI UIActivate(UINT uState) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI CreateViewWindow(IShellView_u32 *psvPrevious, const FOLDERSETTINGS_u32 *pfs, tt::IUnknown *psb, RECT_u32 *prcView, HWND *phWnd) = 0;
    virtual HRESULT WINAPI DestroyViewWindow() = 0;
    virtual HRESULT WINAPI GetCurrentInfo(FOLDERSETTINGS_u32 *pfs) = 0;
    virtual HRESULT WINAPI AddPropertySheetPages(DWORD dwReserved, void *pfn, LPARAM lparam) = 0;
    virtual HRESULT WINAPI SaveViewState() = 0;
    virtual HRESULT WINAPI SelectItem(const void *pidlItem, UINT uFlags) = 0;
    virtual HRESULT WINAPI GetItemObject(UINT uItem, const GUID &riid, void **ppv) = 0;
};

struct IShellView2_u32 : IShellView_u32 {
    virtual HRESULT WINAPI GetView(GUID *pvid, ULONG uView) = 0;
    virtual HRESULT WINAPI CreateViewWindow2(void *lpParams) = 0;
    virtual HRESULT WINAPI HandleRename(const void *pidlNew) = 0;
    virtual HRESULT WINAPI SelectAndPositionItem(const void *pidlItem, UINT uFlags, POINT_u32 *ppt) = 0;
};

struct IShellView3 : IShellView2_u32 {
    virtual HRESULT WINAPI CreateViewWindow3(tt::IUnknown *owner, IShellView_u32 *prev_view, DWORD view_flags,
                                             DWORD mask, DWORD flags, UINT mode, const GUID *view_id,
                                             const RECT_u32 *rect, HWND *hwnd) = 0;
};

struct IShellFolderView_u32 : tt::IUnknown {
    virtual HRESULT WINAPI Rearrange(LPARAM lParamSort) = 0;
    virtual HRESULT WINAPI GetArrangeParam(LPARAM *plParamSort) = 0;
    virtual HRESULT WINAPI ArrangeGrid() = 0;
    virtual HRESULT WINAPI AutoArrange() = 0;
    virtual HRESULT WINAPI GetAutoArrange() = 0;
    virtual HRESULT WINAPI AddObject(void *pidl, UINT *puItem) = 0;
    virtual HRESULT WINAPI GetObject(void **ppidl, UINT uItem) = 0;
    virtual HRESULT WINAPI RemoveObject(void *pidl, UINT *puItem) = 0;
    virtual HRESULT WINAPI GetObjectCount(UINT *puCount) = 0;
    virtual HRESULT WINAPI SetObjectCount(UINT uCount, UINT dwFlags) = 0;
    virtual HRESULT WINAPI UpdateObject(void *pidlOld, void *pidlNew, UINT *puItem) = 0;
    virtual HRESULT WINAPI RefreshObject(void *pidl, UINT *puItem) = 0;
    virtual HRESULT WINAPI SetRedraw(BOOL bRedraw) = 0;
    virtual HRESULT WINAPI GetSelectedCount(UINT *puSelected) = 0;
    virtual HRESULT WINAPI GetSelectedObjects(const void ***pppidl, UINT *puItems) = 0;
    virtual HRESULT WINAPI IsDropOnSource(tt::IUnknown *pDropTarget) = 0;
    virtual HRESULT WINAPI GetDragPoint(POINT_u32 *ppt) = 0;
    virtual HRESULT WINAPI GetDropPoint(POINT_u32 *ppt) = 0;
    virtual HRESULT WINAPI MoveIcons(tt::IUnknown *pDataObject) = 0;
    virtual HRESULT WINAPI SetItemPos(const void *pidl, POINT_u32 *ppt) = 0;
    virtual HRESULT WINAPI IsBkDropTarget(tt::IUnknown *pDropTarget) = 0;
    virtual HRESULT WINAPI SetClipboard(BOOL bMove) = 0;
    virtual HRESULT WINAPI SetPoints(tt::IUnknown *pDataObject) = 0;
    virtual HRESULT WINAPI GetItemSpacing(void *pSpacing) = 0;
    virtual HRESULT WINAPI SetCallback(tt::IUnknown *pNewCB, tt::IUnknown **ppOldCB) = 0;
    virtual HRESULT WINAPI Select(UINT dwFlags) = 0;
    virtual HRESULT WINAPI QuerySupport(UINT *pdwSupport) = 0;
    virtual HRESULT WINAPI SetAutomationObject(tt::IUnknown *pdisp) = 0;
};

struct IShellChangeNotify : tt::IUnknown {
    virtual HRESULT WINAPI OnChange(LONG lEvent, const void *pidl1, const void *pidl2) = 0;
};

struct IAssocHandlerInvoker : tt::IUnknown {
    virtual HRESULT WINAPI SupportsSelection() = 0;
    virtual HRESULT WINAPI Invoke() = 0;
};

struct IPersistFolder_u32 : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI Initialize(const void *pidl) = 0;
};

struct IDropTarget_u32 : tt::IUnknown {
    virtual HRESULT WINAPI DragEnter(tt::IUnknown *pDataObj, DWORD grfKeyState, POINT_u32 pt, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI DragOver(DWORD grfKeyState, POINT_u32 pt, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI DragLeave() = 0;
    virtual HRESULT WINAPI Drop(tt::IUnknown *pDataObj, DWORD grfKeyState, POINT_u32 pt, DWORD *pdwEffect) = 0;
};

struct IOleCommandTarget_u32 : tt::IUnknown {
    virtual HRESULT WINAPI QueryStatus(const GUID *pguidCmdGroup, ULONG cCmds, void *prgCmds, void *pCmdText) = 0;
    virtual HRESULT WINAPI Exec(const GUID *pguidCmdGroup, DWORD nCmdID, DWORD nCmdexecopt, void *pvaIn, void *pvaOut) = 0;
};

struct IPersistHistory_u32 : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *g) = 0;
    virtual HRESULT WINAPI LoadHistory(void *pStream, void *pbc) = 0;
    virtual HRESULT WINAPI SaveHistory(void *pStream) = 0;
    virtual HRESULT WINAPI SetPositionCookie(DWORD dwPositioncookie) = 0;
    virtual HRESULT WINAPI GetPositionCookie(DWORD *pdwPositioncookie) = 0;
};

struct IFolderView_u32 : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentViewMode(UINT *mode) = 0;
    virtual HRESULT WINAPI SetCurrentViewMode(UINT mode) = 0;
    virtual HRESULT WINAPI GetFolder(const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI Item(int index, void **ppidl) = 0;
    virtual HRESULT WINAPI ItemCount(UINT flags, int *items) = 0;
    virtual HRESULT WINAPI Items(UINT flags, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetSelectionMarkedItem(int *item) = 0;
    virtual HRESULT WINAPI GetFocusedItem(int *item) = 0;
    virtual HRESULT WINAPI GetItemPosition(const void *pidl, POINT_u32 *ppt) = 0;
    virtual HRESULT WINAPI GetSpacing(POINT_u32 *pt) = 0;
    virtual HRESULT WINAPI GetDefaultSpacing(POINT_u32 *pt) = 0;
    virtual HRESULT WINAPI GetAutoArrange() = 0;
    virtual HRESULT WINAPI SelectItem(int item, DWORD flags) = 0;
    virtual HRESULT WINAPI SelectAndPositionItems(UINT cidl, const void **apidl, POINT_u32 *apt, DWORD flags) = 0;
};

struct IFolderView2_u32 : IFolderView_u32 {
    virtual HRESULT WINAPI SetGroupBy(const void *key, BOOL ascending) = 0;
    virtual HRESULT WINAPI GetGroupBy(void *pkey, BOOL *ascending) = 0;
    virtual HRESULT WINAPI SetViewProperty(const void *pidl, const void *propkey, const void *propvar) = 0;
    virtual HRESULT WINAPI GetViewProperty(const void *pidl, const void *propkey, void *propvar) = 0;
    virtual HRESULT WINAPI SetTileViewProperties(const void *pidl, const WCHAR *prop_list) = 0;
    virtual HRESULT WINAPI SetExtendedTileViewProperties(const void *pidl, const WCHAR *prop_list) = 0;
    virtual HRESULT WINAPI SetText(int type, const WCHAR *text) = 0;
    virtual HRESULT WINAPI SetCurrentFolderFlags(DWORD mask, DWORD flags) = 0;
    virtual HRESULT WINAPI GetCurrentFolderFlags(DWORD *flags) = 0;
    virtual HRESULT WINAPI GetSortColumnCount(int *columns) = 0;
    virtual HRESULT WINAPI SetSortColumns(const void *columns, int count) = 0;
    virtual HRESULT WINAPI GetSortColumns(void *columns, int count) = 0;
    virtual HRESULT WINAPI GetItem(int item, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetVisibleItem(int start, BOOL previous, int *item) = 0;
    virtual HRESULT WINAPI GetSelectedItem(int start, int *item) = 0;
    virtual HRESULT WINAPI GetSelection(BOOL none_implies_folder, void **array) = 0;
    virtual HRESULT WINAPI GetSelectionState(const void *pidl, DWORD *flags) = 0;
    virtual HRESULT WINAPI InvokeVerbOnSelection(const char *verb) = 0;
    virtual HRESULT WINAPI SetViewModeAndIconSize(int mode, int size) = 0;
    virtual HRESULT WINAPI GetViewModeAndIconSize(int *mode, int *size) = 0;
    virtual HRESULT WINAPI SetGroupSubsetCount(UINT visible_rows) = 0;
    virtual HRESULT WINAPI GetGroupSubsetCount(UINT *visible_rows) = 0;
    virtual HRESULT WINAPI SetRedraw(BOOL redraw) = 0;
    virtual HRESULT WINAPI IsMoveInSameFolder() = 0;
    virtual HRESULT WINAPI DoRename() = 0;
};

struct IShellFolder_u32 : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(HWND, void *, WCHAR *, ULONG *, void **, ULONG *) = 0;
    virtual HRESULT WINAPI EnumObjects(HWND, DWORD, void **) = 0;
    virtual HRESULT WINAPI BindToObject(const void *, void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI BindToStorage(const void *, void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI CompareIDs(LPARAM, const void *, const void *) = 0;
    virtual HRESULT WINAPI CreateViewObject(HWND, const GUID &, void **) = 0;
    virtual HRESULT WINAPI GetAttributesOf(UINT, const void **, ULONG *) = 0;
    virtual HRESULT WINAPI GetUIObjectOf(HWND, UINT, const void **, const GUID &, UINT *, void **) = 0;
    virtual HRESULT WINAPI GetDisplayNameOf(const void *, DWORD, void *) = 0;
    virtual HRESULT WINAPI SetNameOf(HWND, const void *, const WCHAR *, DWORD, void **) = 0;
};

struct IShellPropSheetExt_u32 : tt::IUnknown {
    virtual HRESULT WINAPI AddPages(void *pfnAddPage, LPARAM lParam) = 0;
    virtual HRESULT WINAPI ReplacePage(UINT uPageID, void *pfnReplacePage, LPARAM lParam) = 0;
};

struct IShellExtInit_u32 : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(const void *pidlFolder, tt::IUnknown *pdtobj, HKEY hkeyProgID) = 0;
};

struct IAssocHandler_u32 : tt::IUnknown {
    virtual HRESULT WINAPI GetName(WCHAR **ppsz) = 0;
    virtual HRESULT WINAPI GetUIName(WCHAR **ppsz) = 0;
    virtual HRESULT WINAPI GetIconLocation(WCHAR **ppszPath, int *pIndex) = 0;
    virtual HRESULT WINAPI IsRecommended() = 0;
    virtual HRESULT WINAPI MakeDefault(const WCHAR *pszDescription) = 0;
    virtual HRESULT WINAPI Invoke(tt::IUnknown *pdo) = 0;
    virtual HRESULT WINAPI CreateInvoker(tt::IUnknown *pdo, void **ppInvoker) = 0;
};

struct IEnumAssocHandlers_u32 : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IAssocHandler_u32 **rgelt, ULONG *pceltFetched) = 0;
};

typedef LONG (WINAPI *CPLAPPLET_u32)(HWND hwndCPl, UINT uMsg, LPARAM lParam1, LPARAM lParam2);

/* ------------------------------------------------------------------ helpers */

namespace {

bool safe_read_w(const WCHAR *p, wstr &out, size_t max_chars = 0)
{
    (void)max_chars;
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(p, tmp)) return false;
    if (!tt::try_str_reset_resize(out, tmp.size())) return false;
    if (!tmp.empty()) memcpy(&out[0], tmp.data(), tmp.size() * sizeof(WCHAR));
    return true;
}

bool safe_read_a(const char *p, std::string &out, size_t max_chars = 0)
{
    (void)max_chars;
    return tt_peek_guest_astr(p, out);
}

wstr acp_to_w(const char *s)
{
    if (!s || !*s) return {};
    WCHAR *w = tt_acp2w(s, -1);
    if (!w) return {};
    wstr r(w);
    free(w);
    return r;
}

bool w_to_acp(const wstr &w, char *dst, size_t cap)
{
    if (!dst || !cap) return false;
    auto fn = TT_BUILTIN_FN("kernel32", WideCharToMultiByte, int, UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    if (!fn) { dst[0] = 0; return false; }
    int n = fn(0, 0, w.c_str(), -1, dst, (int)cap, nullptr, nullptr);
    if (n <= 0) { dst[0] = 0; return false; }
    return true;
}

WCHAR *co_dup_w(const wstr &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc(bytes);
    if (p) memcpy(p, s.c_str(), bytes);
    return p;
}

/* ---- Extra system image lists (EXTRALARGE 48x48, JUMBO 256x256) ---- */
pthread_mutex_t shil_lock = PTHREAD_MUTEX_INITIALIZER;
void *shil_extralarge = nullptr;
void *shil_jumbo = nullptr;

void *get_system_himl(int iImageList)
{
    void *large = nullptr, *small = nullptr;
    tt_shfileinfo_get_image_lists(&large, &small);
    switch (iImageList) {
    case 0 /* SHIL_LARGE */:      return large;
    case 1 /* SHIL_SMALL */:      return small;
    case 3 /* SHIL_SYSSMALL */:   return small;
    case 2 /* SHIL_EXTRALARGE */: {
        tt::SysvScopedLock l(shil_lock);
        if (!shil_extralarge) {
            if (auto fn = TT_BUILTIN_FN("comctl32", ImageList_Create, void *, int, int, UINT, int, int))
                shil_extralarge = fn(48, 48, 0x21 /* ILC_COLOR32|ILC_MASK */, 0, 16);
        }
        return shil_extralarge;
    }
    case 4 /* SHIL_JUMBO */: {
        tt::SysvScopedLock l(shil_lock);
        if (!shil_jumbo) {
            if (auto fn = TT_BUILTIN_FN("comctl32", ImageList_Create, void *, int, int, UINT, int, int))
                shil_jumbo = fn(256, 256, 0x21, 0, 16);
        }
        return shil_jumbo;
    }
    default: return nullptr;
    }
}

/* ---- IImageList / IImageList2 COM wrapper over HIMAGELIST ---- */
class ImageListComImpl final : public IImageList2_u32 {
    LONG refs_ = 1;
    static uintptr_t TT_COLD_FN __attribute__((no_stack_protector)) destroy_cold(uintptr_t self_raw, uintptr_t)
    {
        auto *self = reinterpret_cast<ImageListComImpl *>(self_raw);
        CbBox *cb = self->cb_;
        self->cb_ = nullptr;
        HimlBox *hb = self->himl_box_;
        self->himl_box_ = nullptr;
        delete self;
        if (hb) hb->unpin();
        if (cb) cb->unpin();
        return 0;
    }
    struct CbBox {
        LONG refs = 1;
        tt::IUnknown *ptr;
        explicit CbBox(tt::IUnknown *p) : ptr(p) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                tt::IUnknown *p = ptr;
                delete this;
                tt::com_release_safe(p);
            }
        }
    };
    struct HimlBox {
        LONG refs = 1;
        void *himl;
        bool owned;
        HimlBox(void *h, bool o) : himl(h), owned(o) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                void *h = himl;
                bool o = owned;
                delete this;
                if (o && h) {
                    if (auto fn = TT_BUILTIN_FN("comctl32", ImageList_Destroy, BOOL, void *)) fn(h);
                }
            }
        }
    };
    struct HimlGuard {
        HimlBox *b;
        explicit HimlGuard(HimlBox *box = nullptr) : b(box) {}
        ~HimlGuard() { if (b) b->unpin(); }
        void reset(HimlBox *box) { if (b) b->unpin(); b = box; }
        void *get() const { return b ? b->himl : nullptr; }
        HimlGuard(const HimlGuard &) = delete;
        HimlGuard &operator=(const HimlGuard &) = delete;
    };
    HimlBox *himl_box_;
    CbBox *cb_ = nullptr;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;

    HimlBox *pin_himl()
    {
        tt::SysvScopedLock l(mu_);
        if (himl_box_) himl_box_->pin();
        return himl_box_;
    }

    static pthread_mutex_t &reg_lock()
    {
        static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
        return m;
    }
    using RegMap = std::unordered_map<const void *, ImageListComImpl *>;
    static inline RegMap *s_reg_map_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) RegMap *reg_map_init_slow()
    {
        alignas(RegMap) static unsigned char buf[sizeof(RegMap)];
        static RegMap *m = new (buf) RegMap();
        __atomic_store_n(&s_reg_map_, m, __ATOMIC_RELEASE);
        return m;
    }
    static inline RegMap &reg_map()
    {
        RegMap *p = __atomic_load_n(&s_reg_map_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *reg_map_init_slow();
    }
    static void *himl_from_unk(tt::IUnknown *u, HimlGuard &keep)
    {
        if (!u) return nullptr;
        {
            tt::SysvScopedLock l(reg_lock());
            auto it = reg_map().find(u);
            if (it != reg_map().end()) {
                tt::SysvScopedLock l2(it->second->mu_);
                HimlBox *b = it->second->himl_box_;
                if (b) b->pin();
                keep.reset(b);
                return keep.get();
            }
        }
        return u; /* comctl32 v6 IImageList* IS a HIMAGELIST directly */
    }
    explicit ImageListComImpl(HimlBox *box) : himl_box_(box)
    {
        tt::SysvScopedLock l(reg_lock());
        reg_map()[static_cast<IImageList2_u32 *>(this)] = this;
        reg_map()[static_cast<tt::IUnknown *>(this)] = this;
    }
public:
    static ImageListComImpl *create(void *h, bool owned = false)
    {
        HimlBox *box = new (std::nothrow) HimlBox(h, owned);
        if (!box) return nullptr;
        auto *c = new (std::nothrow) ImageListComImpl(box);
        if (!c) {
            box->owned = false; /* caller handles h cleanup on OOM */
            box->unpin();
            return nullptr;
        }
        return c;
    }
    ~ImageListComImpl()
    {
        {
            tt::SysvScopedLock l(reg_lock());
            reg_map().erase(static_cast<IImageList2_u32 *>(this));
            reg_map().erase(static_cast<tt::IUnknown *>(this));
        }
        if (himl_box_) himl_box_->unpin();
        if (cb_) cb_->unpin();
        pthread_mutex_destroy(&mu_);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) return (ULONG)TT_COLD_CALL(destroy_cold, this, 0);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID *const kIids[] = { &IID_IImageList_u32, &IID_IImageList2_u32 };
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = tt_com_qi_check(piid, out, kIids, 2, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IImageList2_u32 *>(this), static_cast<IImageList2_u32 *>(this));
    }
    HRESULT WINAPI Add(HANDLE hbmImage, HANDLE hbmMask, int *pi) override
    {
        if (pi && !tt_mem_writable(pi, sizeof(*pi))) return E_POINTER;
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_Add, int, void *, HANDLE, HANDLE);
        int idx = fn ? fn(hg.get(), hbmImage, hbmMask) : -1;
        if (pi && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), (uint32_t)idx)) return E_POINTER;
        return idx >= 0 ? S_OK : E_FAIL;
    }
    HRESULT WINAPI ReplaceIcon(int i, HANDLE hicon, int *pi) override
    {
        if (pi && !tt_mem_writable(pi, sizeof(*pi))) return E_POINTER;
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_ReplaceIcon, int, void *, int, HANDLE);
        int idx = fn ? fn(hg.get(), i, hicon) : -1;
        if (pi && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), (uint32_t)idx)) return E_POINTER;
        return idx >= 0 ? S_OK : E_FAIL;
    }
    HRESULT WINAPI SetOverlayImage(int iImage, int iOverlay) override
    {
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_SetOverlayImage, BOOL, void *, int, int);
        return (fn && fn(hg.get(), iImage, iOverlay)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Replace(int i, HANDLE hbmImage, HANDLE hbmMask) override
    {
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_Replace, BOOL, void *, int, HANDLE, HANDLE);
        return (fn && fn(hg.get(), i, hbmImage, hbmMask)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI AddMasked(HANDLE hbmImage, DWORD crMask, int *pi) override
    {
        if (pi && !tt_mem_writable(pi, sizeof(*pi))) return E_POINTER;
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_AddMasked, int, void *, HANDLE, DWORD);
        int idx = fn ? fn(hg.get(), hbmImage, crMask) : -1;
        if (pi && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), (uint32_t)idx)) return E_POINTER;
        return idx >= 0 ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Draw(void *pimldp) override
    {
        DWORD cb = 0;
        if (!pimldp || !tt_peek_copy(&cb, pimldp, sizeof(DWORD))) return E_INVALIDARG;
        constexpr size_t min_sz = __builtin_offsetof(IMAGELISTDRAWPARAMS_u32, fState);
        if (cb < min_sz || cb > 4096 || !tt_mem_readable(pimldp, cb)) return E_INVALIDARG;
        HimlGuard hg(pin_himl());
        IMAGELISTDRAWPARAMS_u32 copy = {};
        size_t copy_sz = cb < sizeof(copy) ? cb : sizeof(copy);
        if (!tt_peek_copy(&copy, pimldp, copy_sz)) return E_INVALIDARG;
        copy.cbSize = sizeof(copy);
        copy.himl = hg.get();
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_DrawIndirect, BOOL, void *);
        return (fn && fn(&copy)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Remove(int i) override
    {
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_Remove, BOOL, void *, int);
        return (fn && fn(hg.get(), i)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI GetIcon(int i, UINT flags, HANDLE *picon) override
    {
        if (!tt::com_clear(picon)) return E_POINTER;
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_GetIcon, HANDLE, void *, int, UINT);
        HANDLE h = fn ? fn(hg.get(), i, flags) : nullptr;
        if (!h) return E_FAIL;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(picon), h)) {
            if (auto di = TT_BUILTIN_FN("user32", DestroyIcon, BOOL, HANDLE)) di(h);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetImageInfo(int i, void *pInfo) override
    {
        if (!pInfo || !tt_mem_writable(pInfo, sizeof(IMAGEINFO_u32))) return E_POINTER;
        HimlGuard hg(pin_himl());
        IMAGEINFO_u32 info{};
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_GetImageInfo, BOOL, void *, int, void *);
        if (!fn || !fn(hg.get(), i, &info)) return E_FAIL;
        return tt_poke_copy(pInfo, &info, sizeof(info)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Copy(int iDst, tt::IUnknown *punkSrc, int iSrc, UINT uFlags) override
    {
        HimlGuard hg(pin_himl());
        HimlGuard src_g;
        void *hsrc = hg.get();
        if (punkSrc) {
            if (!tt_probe_com_iface(punkSrc, 3, true)) return E_INVALIDARG;
            hsrc = himl_from_unk(punkSrc, src_g);
            if (!hsrc) return E_INVALIDARG;
        }
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_Copy, BOOL, void *, int, void *, int, UINT);
        return (fn && fn(hg.get(), iDst, hsrc, iSrc, uFlags)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Merge(int i1, tt::IUnknown *punk2, int i2, int dx, int dy, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(riid, &giid)) return E_INVALIDARG;
        if (!punk2 || !tt_probe_com_iface(punk2, 3, true)) return E_INVALIDARG;
        HimlGuard hg(pin_himl());
        HimlGuard h2_g;
        void *h2 = himl_from_unk(punk2, h2_g);
        if (!h2) return E_INVALIDARG;
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_Merge, void *, void *, int, void *, int, int, int);
        void *merged = fn ? fn(hg.get(), i1, h2, i2, dx, dy) : nullptr;
        if (!merged) return E_FAIL;
        auto *c = ImageListComImpl::create(merged, true);
        if (!c) {
            if (auto d = TT_BUILTIN_FN("comctl32", ImageList_Destroy, BOOL, void *)) d(merged);
            return E_OUTOFMEMORY;
        }
        HRESULT hr = c->QueryInterface(giid, ppv);
        c->Release();
        return hr;
    }
    HRESULT WINAPI __attribute__((noinline)) clone_body(const GUID &riid, void **ppv)
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(riid, &giid)) return E_INVALIDARG;
        void *dup = nullptr;
        {
            HimlGuard hg(pin_himl());
            auto fn = TT_BUILTIN_FN("comctl32", ImageList_Duplicate, void *, void *);
            dup = fn ? fn(hg.get()) : nullptr;
        }
        if (!dup) return E_OUTOFMEMORY;
        auto *c = ImageListComImpl::create(dup, true);
        if (!c) {
            auto destroy = TT_BUILTIN_FN("comctl32", ImageList_Destroy, BOOL, void *);
            if (destroy) destroy(dup);
            return E_OUTOFMEMORY;
        }
        HRESULT hr = c->QueryInterface(giid, ppv);
        c->Release();
        return hr;
    }
    HRESULT WINAPI TT_NOSP Clone(const GUID &riid, void **ppv) override
    {
        if (!ppv) return E_POINTER;
        return clone_body(riid, ppv);
    }
    HRESULT WINAPI TT_NOSP GetImageRect(int i, RECT_u32 *prc) override
    {
        if (!prc || !tt_mem_writable(prc, sizeof(*prc))) return E_POINTER;
        int cx = 0, cy = 0;
        if (GetIconSize(&cx, &cy) < 0) return E_FAIL;
        (void)i;
        RECT_u32 rc = { 0, 0, cx, cy };
        return tt_poke_copy(prc, &rc, sizeof(rc)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetIconSize(int *cx, int *cy) override
    {
        if (!cx || !cy || !tt_mem_writable(cx, sizeof(*cx)) || !tt_mem_writable(cy, sizeof(*cy)))
            return E_POINTER;
        HimlGuard hg(pin_himl());
        int lcx = 0, lcy = 0;
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_GetIconSize, BOOL, void *, int *, int *);
        if (!fn || !fn(hg.get(), &lcx, &lcy)) return E_FAIL;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cx), (uint32_t)lcx) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(cy), (uint32_t)lcy))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetIconSize(int cx, int cy) override
    {
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_SetIconSize, BOOL, void *, int, int);
        return (fn && fn(hg.get(), cx, cy)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI GetImageCount(int *pi) override
    {
        if (!pi) return E_POINTER;
        if (!tt_mem_writable(pi, sizeof(*pi))) return E_POINTER;
        int cnt = 0;
        {
            HimlGuard hg(pin_himl());
            auto fn = TT_BUILTIN_FN("comctl32", ImageList_GetImageCount, int, void *);
            cnt = fn ? fn(hg.get()) : 0;
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pi), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetImageCount(UINT n) override
    {
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_SetImageCount, BOOL, void *, UINT);
        return (fn && fn(hg.get(), n)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI SetBkColor(DWORD clrBk, DWORD *pclr) override
    {
        if (pclr && !tt_mem_writable(pclr, sizeof(*pclr))) return E_POINTER;
        DWORD prev = 0xFFFFFFFFu;
        {
            HimlGuard hg(pin_himl());
            auto fn = TT_BUILTIN_FN("comctl32", ImageList_SetBkColor, DWORD, void *, DWORD);
            prev = fn ? fn(hg.get(), clrBk) : 0xFFFFFFFFu;
        }
        if (pclr && !tt::com_poke_u32_ms(pclr, prev)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetBkColor(DWORD *pclr) override
    {
        if (!pclr) return E_POINTER;
        if (!tt_mem_writable(pclr, sizeof(*pclr))) return E_POINTER;
        DWORD clr = 0xFFFFFFFFu;
        {
            HimlGuard hg(pin_himl());
            auto fn = TT_BUILTIN_FN("comctl32", ImageList_GetBkColor, DWORD, void *);
            clr = fn ? fn(hg.get()) : 0xFFFFFFFFu;
        }
        return tt::com_poke_u32_ms(pclr, clr) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI BeginDrag(int iTrack, int dx, int dy) override
    {
        HimlGuard hg(pin_himl());
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_BeginDrag, BOOL, void *, int, int, int);
        return (fn && fn(hg.get(), iTrack, dx, dy)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI EndDrag() override
    {
        if (auto fn = TT_BUILTIN_FN("comctl32", ImageList_EndDrag, void)) fn();
        return S_OK;
    }
    HRESULT WINAPI DragEnter(HWND h, int x, int y) override
    {
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_DragEnter, BOOL, HWND, int, int);
        return (fn && fn(h, x, y)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI DragLeave(HWND h) override
    {
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_DragLeave, BOOL, HWND);
        return (fn && fn(h)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI DragMove(int x, int y) override
    {
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_DragMove, BOOL, int, int);
        return (fn && fn(x, y)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI SetDragCursorImage(tt::IUnknown *punk, int iDrag, int dxHotspot, int dyHotspot) override
    {
        if (!punk || !tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
        HimlGuard h2_g;
        void *h2 = himl_from_unk(punk, h2_g);
        if (!h2) return E_INVALIDARG;
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_SetDragCursorImage, BOOL, void *, int, int, int);
        return (fn && fn(h2, iDrag, dxHotspot, dyHotspot)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI DragShowNolock(BOOL fShow) override
    {
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_DragShowNolock, BOOL, BOOL);
        return (fn && fn(fShow)) ? S_OK : E_FAIL;
    }
    HRESULT WINAPI GetDragImage(POINT_u32 *ppt, POINT_u32 *pptHotspot, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(riid, &giid)) return E_INVALIDARG;
        if (ppt && !tt_mem_writable(ppt, sizeof(*ppt))) return E_POINTER;
        if (pptHotspot && !tt_mem_writable(pptHotspot, sizeof(*pptHotspot))) return E_POINTER;
        POINT_u32 lpt{}, lhot{};
        auto fn = TT_BUILTIN_FN("comctl32", ImageList_GetDragImage, void *, POINT_u32 *, POINT_u32 *);
        void *hdrag = fn ? fn(ppt ? &lpt : nullptr, pptHotspot ? &lhot : nullptr) : nullptr;
        if (!hdrag) return E_FAIL;
        auto *c = ImageListComImpl::create(hdrag, false);
        if (!c) return E_OUTOFMEMORY;
        void *iface = nullptr;
        HRESULT hr = c->QueryInterface(giid, &iface);
        c->Release();
        if (hr < 0 || !iface) return hr;
        if ((ppt && !tt_poke_copy(ppt, &lpt, sizeof(lpt))) ||
            (pptHotspot && !tt_poke_copy(pptHotspot, &lhot, sizeof(lhot)))) {
            tt::com_release_safe(iface);
            return E_POINTER;
        }
        return tt::com_publish_guest_owned(ppv, iface);
    }
    HRESULT WINAPI GetItemFlags(int, DWORD *dwFlags) override
    {
        if (dwFlags && !tt::com_poke_u32_ms(dwFlags, 0)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetOverlayImage(int, int *piIndex) override
    {
        if (piIndex && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(piIndex), (uint32_t)-1)) return E_POINTER;
        return S_OK;
    }
    /* IImageList2 methods */
    HRESULT WINAPI Resize(int cxNewIconSize, int cyNewIconSize) override
    {
        return SetIconSize(cxNewIconSize, cyNewIconSize);
    }
    HRESULT WINAPI GetOriginalSize(int, DWORD, int *pcx, int *pcy) override
    {
        return GetIconSize(pcx, pcy);
    }
    HRESULT WINAPI SetOriginalSize(int, int, int) override { return S_OK; }
    using SelfPin = tt::SelfPin<ImageListComImpl>;
    HRESULT WINAPI SetCallback(tt::IUnknown *punk) override
    {
        if (punk && !tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
        SelfPin pin(this);
        CbBox *nbox = nullptr;
        if (punk) {
            { tt::AppCall app; punk->AddRef(); }
            nbox = new (std::nothrow) CbBox(punk);
            if (!nbox) { tt::com_release_safe(punk); return E_OUTOFMEMORY; }
        }
        CbBox *old = nullptr;
        { tt::SysvScopedLock l(mu_); old = cb_; cb_ = nbox; }
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetCallback(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(riid, &giid)) return E_INVALIDARG;
        SelfPin pin(this);
        CbBox *cur = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            cur = cb_;
            if (cur) cur->pin();
        }
        if (!cur) return E_NOINTERFACE;
        HRESULT hr = E_NOINTERFACE;
        void *res = nullptr;
        {
            tt::UnwindUndo undo_cur(cur, [](void *x) { static_cast<CbBox *>(x)->unpin(); });
            if (tt_probe_com_iface(cur->ptr, 3, true)) { tt::AppCall app; hr = cur->ptr->QueryInterface(giid, &res); }
            undo_cur.end();
        }
        cur->unpin();
        if (hr >= 0 && res) return tt::com_publish_guest_owned(ppv, res);
        return hr;
    }
    HRESULT WINAPI ForceImagePresent(int, DWORD) override { return S_OK; }
    HRESULT WINAPI DiscardImages(int, int, DWORD) override { return S_OK; }
    HRESULT WINAPI PreloadImages(void *) override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetStatistics(IMAGELISTSTATS_u32 *pils) override
    {
        IMAGELISTSTATS_u32 st{};
        if (!pils || !tt_peek_copy(&st, pils, sizeof(st)) || st.cbSize < sizeof(st))
            return E_INVALIDARG;
        int cnt = 0;
        GetImageCount(&cnt);
        st.cAlloc = cnt;
        st.cUsed = cnt;
        st.cStandby = 0;
        return tt_poke_copy(pils, &st, sizeof(st)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Initialize(int cx, int cy, UINT flags, int cInitial, int cGrow) override
    {
        if (cx <= 0 || cy <= 0 || cInitial < 0 || cGrow < 0) return E_INVALIDARG;
        auto create_fn = TT_BUILTIN_FN("comctl32", ImageList_Create, void *, int, int, UINT, int, int);
        void *nh = create_fn ? create_fn(cx, cy, flags, cInitial, cGrow) : nullptr;
        if (!nh) return E_OUTOFMEMORY;
        HimlBox *nb = new (std::nothrow) HimlBox(nh, true);
        if (!nb) {
            if (auto destroy_fn = TT_BUILTIN_FN("comctl32", ImageList_Destroy, BOOL, void *)) destroy_fn(nh);
            return E_OUTOFMEMORY;
        }
        HimlBox *old = nullptr;
        { tt::SysvScopedLock l(mu_); old = himl_box_; himl_box_ = nb; }
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI Replace2(int i, HANDLE hbmImage, HANDLE hbmMask, tt::IUnknown *, DWORD) override
    {
        return Replace(i, hbmImage, hbmMask);
    }
    HRESULT WINAPI ReplaceFromImageList(int i, IImageList_u32 *pil, int iSrc, tt::IUnknown *, DWORD) override
    {
        if (!pil || !tt_probe_com_slots(pil, { 10 }, false)) return E_INVALIDARG;
        SelfPin pin(this);
        HANDLE hicon = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = pil->GetIcon(iSrc, 0, &hicon); }
        if (hr < 0 || !hicon) return hr < 0 ? hr : E_FAIL;
        int idx = -1;
        hr = ReplaceIcon(i, hicon, &idx);
        if (auto di = TT_BUILTIN_FN("user32", DestroyIcon, BOOL, HANDLE)) di(hicon);
        return hr;
    }
};

/* ---- IExtractIconW / IExtractIconA for SHCreateFileExtractIconW ---- */
class FileExtractIconImpl final : public tt::Com<FileExtractIconImpl, IExtractIconW_u32> {
    struct ExtractIconATearOff final : public IExtractIconA {
        FileExtractIconImpl *owner_;
        explicit ExtractIconATearOff(FileExtractIconImpl *o) : owner_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI GetIconLocation(UINT uFlags, char *szIconFile, UINT cchMax, int *piIndex, UINT *pwFlags) override
        {
            if (!szIconFile || !cchMax || !tt_mem_writable(szIconFile, cchMax)) return E_INVALIDARG;
            if ((piIndex && !tt_mem_writable(piIndex, sizeof(*piIndex))) ||
                (pwFlags && !tt_mem_writable(pwFlags, sizeof(*pwFlags))))
                return E_POINTER;
            WCHAR wbuf[1024] = {};
            int idx = 0;
            UINT fl = 0;
            HRESULT hr = owner_->GetIconLocation(uFlags, wbuf, 1024, piIndex ? &idx : nullptr, pwFlags ? &fl : nullptr);
            if (hr < 0) return hr;
            size_t cap = std::min<size_t>(cchMax, 4096);
            std::vector<char> abuf;
            if (!tt::try_vec_grow(abuf, cap)) return E_OUTOFMEMORY;
            abuf.assign(cap, 0);
            (void)w_to_acp(wstr(wbuf), abuf.data(), cap);
            abuf[cap - 1] = '\0';
            if (!tt_poke_copy(szIconFile, abuf.data(), strlen(abuf.data()) + 1)) return E_INVALIDARG;
            if (piIndex && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(piIndex), (uint32_t)idx)) return E_POINTER;
            if (pwFlags && !tt::com_poke_u32_ms(pwFlags, fl)) return E_POINTER;
            return hr;
        }
        HRESULT WINAPI Extract(const char *pszFile, UINT nIconIndex, HANDLE *phiconLarge, HANDLE *phiconSmall, UINT nIconSize) override
        {
            std::string a;
            if (!pszFile || !safe_read_a(pszFile, a) || a.empty()) return E_INVALIDARG;
            wstr w = acp_to_w(a.c_str());
            return owner_->Extract(w.c_str(), nIconIndex, phiconLarge, phiconSmall, nIconSize);
        }
    };
    wstr path_;
    ExtractIconATearOff icon_a_{ this };
public:
    explicit FileExtractIconImpl(const wstr &p) : path_(p) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IExtractIconA)
            return tt::com_publish(out, static_cast<IExtractIconA *>(&icon_a_), this);
        return qi(g, out, { &IID_IExtractIconW_u32 });
    }
    HRESULT WINAPI GetIconLocation(UINT, WCHAR *pszIconFile, UINT cchMax, int *piIndex, UINT *pwFlags) override
    {
        size_t out_bytes = 0;
        if (!pszIconFile || !cchMax || !tt::checked_mul((size_t)cchMax, sizeof(WCHAR), &out_bytes) || !tt_mem_writable(pszIconFile, out_bytes)) return E_INVALIDARG;
        if ((piIndex && !tt_mem_writable(piIndex, sizeof(*piIndex))) ||
            (pwFlags && !tt_mem_writable(pwFlags, sizeof(*pwFlags))))
            return E_POINTER;
        size_t n = path_.size() < cchMax - 1 ? path_.size() : cchMax - 1;
        WCHAR nul = 0;
        if ((n && !tt_poke_copy(pszIconFile, path_.c_str(), n * sizeof(WCHAR))) ||
            !tt_poke_copy(pszIconFile + n, &nul, sizeof(nul)))
            return E_INVALIDARG;
        if (piIndex && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(piIndex), 0)) return E_POINTER;
        if (pwFlags && !tt::com_poke_u32_ms(pwFlags, 0)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Extract(const WCHAR *pszFile, UINT nIconIndex, HANDLE *phiconLarge, HANDLE *phiconSmall, UINT nIconSize) override
    {
        wstr file;
        if (!pszFile || !safe_read_w(pszFile, file) || file.empty()) return E_INVALIDARG;
        if ((phiconLarge && !tt_mem_writable(phiconLarge, sizeof(*phiconLarge))) ||
            (phiconSmall && !tt_mem_writable(phiconSmall, sizeof(*phiconSmall))))
            return E_INVALIDARG;
        if ((phiconLarge && !tt::com_clear(phiconLarge)) ||
            (phiconSmall && !tt::com_clear(phiconSmall)))
            return E_INVALIDARG;
        int szL = (int)(nIconSize & 0xFFFFu), szS = (int)(nIconSize >> 16);
        if (!szL) szL = 32;
        if (!szS) szS = 16;
        HANDLE hL = phiconLarge ? tt_shfileinfo_load_icon(file.c_str(), (int)nIconIndex, szL) : nullptr;
        HANDLE hS = phiconSmall ? tt_shfileinfo_load_icon(file.c_str(), (int)nIconIndex, szS) : nullptr;
        auto destroy_pair = [&]() {
            if (auto di = TT_BUILTIN_FN("user32", DestroyIcon, BOOL, HANDLE)) {
                if (hL) di(hL);
                if (hS) di(hS);
            }
        };
        if (phiconLarge && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(phiconLarge), hL)) {
            destroy_pair();
            return E_POINTER;
        }
        if (phiconSmall && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(phiconSmall), hS)) {
            if (phiconLarge) (void)tt::com_clear(phiconLarge);
            destroy_pair();
            return E_POINTER;
        }
        if ((phiconLarge && !hL) || (phiconSmall && !hS)) return S_FALSE;
        return S_OK;
    }
};

/* ---- Default IDropSource for SHDoDragDrop ---- */
class DefaultDropSource final : public tt::Com<DefaultDropSource, IDropSource_u32> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDropSource_u32 }); }
    HRESULT WINAPI QueryContinueDrag(BOOL fEscapePressed, DWORD grfKeyState) override
    {
        if (fEscapePressed) return (HRESULT)0x00040101 /* DRAGDROP_S_CANCEL */;
        if (!(grfKeyState & (0x0001 /* MK_LBUTTON */ | 0x0002 /* MK_RBUTTON */)))
            return (HRESULT)0x00040100 /* DRAGDROP_S_DROP */;
        return S_OK;
    }
    HRESULT WINAPI GiveFeedback(DWORD) override { return (HRESULT)0x00040102 /* DRAGDROP_S_USEDEFAULTCURSORS */; }
};

/* ---- IShellView / IShellView2 / IShellView3 / IShellChangeNotify for SHCreateShellFolderView / SHCreateShellFolderViewEx ---- */
class ShellFolderViewImpl final : public IShellView3, public IDropTarget_u32,
                                  public IOleCommandTarget_u32, public IFolderView2_u32,
                                  public IShellFolderView_u32,
                                  public IPersistFolder_u32, public IShellChangeNotify {
    LONG refs_ = 1;
    tt::IUnknown *psf_;
    HWND view_hwnd_ = nullptr;
    HWND list_hwnd_ = nullptr;
    tt::ComBoxNode<tt::IUnknown> *view_dual_ = nullptr;
    tt::IUnknown *cb_ = nullptr;
    LPARAM arrange_param_ = 0;
    FOLDERSETTINGS_u32 fs_ = { 6 /* FVM_TILE */, 0x40000000u /* FWF_USESEARCHFOLDER */ };
    struct PropKey_u32 { GUID fmtid; DWORD pid; };
    struct SV2CVW2_PARAMS_u32 {
        DWORD cbSize;
        IShellView_u32 *psvPrev;
        const FOLDERSETTINGS_u32 *pfs;
        tt::IUnknown *psbOwner;
        RECT_u32 *prcView;
        const GUID *pvid;
        HWND hwndView;
    };
    struct ViewItem {
        std::vector<uint8_t> pidl;
        POINT_u32 pos{ 0, 0 };
        bool has_pos = false;
        bool selected = false;
        wstr tile_props;
        wstr ext_tile_props;
    };
    struct PropBox {
        LONG refs = 1;
        PROPVARIANT val{};
        explicit PropBox(const PROPVARIANT &v) : val(v) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                PROPVARIANT v = val;
                delete this;
                if (!tt_unwind_ending) {
                    auto pvc = TT_BUILTIN_FN("ole32", PropVariantClear, HRESULT, PROPVARIANT *);
                    if (pvc) pvc(&v);
                }
            }
        }
    };
    using SelfPin = tt::SelfPin<ShellFolderViewImpl>;
    struct ViewPropEntry {
        std::vector<uint8_t> pidl;
        PropKey_u32 key{};
        PropBox *box = nullptr;
    };
    struct SortCol_u32 {
        GUID fmtid;
        DWORD pid;
        int direction;
    };
    static_assert(sizeof(SortCol_u32) == 24, "SORTCOLUMN ABI size");
    pthread_mutex_t view_mtx_ = PTHREAD_MUTEX_INITIALIZER;
    PropKey_u32 group_key_{};
    BOOL group_asc_ = TRUE;
    std::vector<SortCol_u32> sort_cols_;
    std::vector<ViewItem> items_;
    std::vector<ViewPropEntry> view_props_;

    void apply_select_locked(int target_idx, DWORD flags)
    {
        if (flags & 0x4u /* SVSI_DESELECTOTHERS */) {
            for (size_t i = 0; i < items_.size(); i++) {
                if ((int)i != target_idx) items_[i].selected = false;
            }
        }
        if (target_idx >= 0 && (size_t)target_idx < items_.size()) {
            items_[(size_t)target_idx].selected = ((flags & 0x1u /* SVSI_SELECT */) != 0);
        }
    }

    static bool copy_pidl_bytes(const void *pidl, std::vector<uint8_t> &out, bool *oom_out = nullptr)
    {
        if (oom_out) *oom_out = false;
        out.clear();
        if (!pidl) return false;
        const uint8_t *p = (const uint8_t *)pidl;
        size_t off = 0;
        for (;;) {
            uint16_t cb = 0;
            if (!tt_peek_copy(&cb, p + off, 2)) return false;
            if (cb == 0) {
                size_t want = 0;
                if (!tt::checked_add(out.size(), (size_t)2, &want) || !tt::try_vec_grow(out, want)) {
                    if (oom_out) *oom_out = true;
                    out.clear();
                    return false;
                }
                out.push_back(0);
                out.push_back(0);
                return true;
            }
            size_t next = 0, with_term = 0, at = out.size(), grow = 0;
            if (cb < 2 || !tt::checked_add(off, (size_t)cb, &next) ||
                !tt::checked_add(next, (size_t)2, &with_term) ||
                !tt_mem_readable(p + off, cb))
                return false;
            if (!tt::checked_add(at, (size_t)cb, &grow) || !tt::try_vec_grow(out, grow)) {
                if (oom_out) *oom_out = true;
                out.clear();
                return false;
            }
            out.resize(grow);
            if (!tt_peek_copy(&out[at], p + off, cb)) { out.clear(); return false; }
            memcpy(&out[at], &cb, 2);
            off = next;
        }
    }

    int find_item_locked(const std::vector<uint8_t> &bytes) const
    {
        for (size_t i = 0; i < items_.size(); i++) {
            if (items_[i].pidl == bytes) return (int)i;
        }
        return -1;
    }

public:
    static LRESULT WINAPI defview_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
    {
        auto gwl = TT_BUILTIN_FN("user32", GetWindowLongPtrW, LONG_PTR, HWND, int);
        auto swl = TT_BUILTIN_FN("user32", SetWindowLongPtrW, LONG_PTR, HWND, int, LONG_PTR);
        auto def = TT_BUILTIN_FN("user32", DefWindowProcW, LRESULT, HWND, UINT, WPARAM, LPARAM);
        if (msg == 0x0082 /* WM_NCDESTROY */ && gwl) {
            ShellFolderViewImpl *self = (ShellFolderViewImpl *)gwl(hwnd, -21 /* GWLP_USERDATA */);
            if (self) {
                if (swl) swl(hwnd, -21, 0);
                {
                    tt::SysvScopedLock l(self->view_mtx_);
                    if (self->view_hwnd_ == hwnd) {
                        self->view_hwnd_ = nullptr;
                        self->list_hwnd_ = nullptr;
                    }
                }
                self->Release();
            }
        }
        return def ? def(hwnd, msg, wp, lp) : 0;
    }

    explicit ShellFolderViewImpl(tt::IUnknown *psf) : psf_(psf) {}
    static ShellFolderViewImpl *create(tt::IUnknown *psf)
    {
        tt::UnwindUndo undo_psf(nullptr, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
        if (psf) {
            if (!tt::com_addref_safe(psf)) return nullptr;
            undo_psf.held(psf);
        }
        auto *v = new (std::nothrow) ShellFolderViewImpl(psf);
        undo_psf.end();
        if (!v && psf) tt::com_release_safe(psf);
        return v;
    }
    void destroy_created_hwnd(HWND hw)
    {
        bool mine = false;
        {
            tt::SysvScopedLock l(view_mtx_);
            if (view_hwnd_ == hw) {
                view_hwnd_ = nullptr;
                list_hwnd_ = nullptr;
                mine = true;
            }
        }
        if (mine) {
            if (auto dw = TT_BUILTIN_FN("user32", DestroyWindow, BOOL, HWND)) dw(hw);
        }
    }
    ~ShellFolderViewImpl()
    {
        pthread_mutex_destroy(&view_mtx_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *v = static_cast<ShellFolderViewImpl *>(p);
        if (!v) return;
        if (!tt_unwind_ending && (!v->view_props_.empty() || v->view_dual_ || v->cb_ || v->psf_)) {
            tt::UnwindUndo retry(v, destroy, false, true);
            while (!v->view_props_.empty()) {
                PropBox *b = v->view_props_.back().box;
                v->view_props_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            if (tt::ComBoxNode<tt::IUnknown> *d = v->view_dual_) {
                v->view_dual_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                d->release();
            }
            if (tt::IUnknown *cb = v->cb_) {
                v->cb_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(cb);
            }
            if (tt::IUnknown *psf = v->psf_) {
                v->psf_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(psf);
            }
            retry.end();
        }
        delete v;
    }
    static inline bool guid_eq_inline(const GUID &a, const GUID &b)
    {
        uint64_t a0, a1, b0, b1;
        memcpy(&a0, &a, 8);
        memcpy(&a1, reinterpret_cast<const char *>(&a) + 8, 8);
        memcpy(&b0, &b, 8);
        memcpy(&b1, reinterpret_cast<const char *>(&b) + 8, 8);
        return ((a0 ^ b0) | (a1 ^ b1)) == 0;
    }
    [[gnu::noinline]] HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (guid_eq_inline(g, IID_IUnknown_u32) || guid_eq_inline(g, IID_IShellView_u32) || guid_eq_inline(g, IID_IShellView2_u32) ||
            guid_eq_inline(g, IID_IShellView3) || guid_eq_inline(g, IID_CDefView_u32))
            iface = static_cast<IShellView3 *>(this);
        else if (guid_eq_inline(g, IID_IShellChangeNotify))
            iface = static_cast<IShellChangeNotify *>(this);
        else if (guid_eq_inline(g, IID_IPersist_u32) || guid_eq_inline(g, IID_IPersistFolder_u32))
            iface = static_cast<IPersistFolder_u32 *>(this);
        else if (guid_eq_inline(g, IID_IDropTarget_u32))
            iface = static_cast<IDropTarget_u32 *>(this);
        else if (guid_eq_inline(g, IID_IOleCommandTarget_u32))
            iface = static_cast<IOleCommandTarget_u32 *>(this);
        else if (guid_eq_inline(g, IID_IFolderView_u32) || guid_eq_inline(g, IID_IFolderView2_u32))
            iface = static_cast<IFolderView2_u32 *>(this);
        else if (guid_eq_inline(g, IID_IShellFolderView_u32))
            iface = static_cast<IShellFolderView_u32 *>(this);
        else
            return E_NOINTERFACE; /* Windows CDefView intentionally returns E_NOINTERFACE for IID_IOleWindow. */
        AddRef();
        if (!tt::com_poke_ptr_ms(out, iface)) {
            tt_com_release_safe_ms(static_cast<IShellView3 *>(this));
            return E_POINTER;
        }
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }

    /* IShellView (inherits IOleWindow) */
    HRESULT WINAPI GetWindow(HWND *phwnd) override
    {
        if (!phwnd || !tt_mem_writable(phwnd, sizeof(*phwnd))) return E_POINTER;
        HWND hw = tt::locked_copy(view_mtx_, view_hwnd_);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), hw)) return E_POINTER;
        return hw ? S_OK : E_FAIL;
    }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI TranslateAccelerator(void *) override { return S_FALSE; }
    HRESULT WINAPI EnableModeless(BOOL) override { return S_OK; }
    HRESULT WINAPI UIActivate(UINT) override { return S_OK; }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI CreateViewWindow(IShellView_u32 *, const FOLDERSETTINGS_u32 *pfs, tt::IUnknown *psb, RECT_u32 *prc, HWND *phWnd) override
    {
        SelfPin pin(this);
        if (!tt::com_clear(phWnd)) return E_POINTER;
        if (!psb || !prc || !tt_mem_readable(prc, sizeof(*prc)))
            return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
        if (!tt_probe_com_slots(psb, { 3 }, false)) return E_INVALIDARG;
        RECT_u32 rc{};
        if (!tt_peek_copy(&rc, prc, sizeof(rc))) return E_INVALIDARG;
        FOLDERSETTINGS_u32 fs_in{};
        bool has_pfs = (pfs && tt_peek_copy(&fs_in, pfs, sizeof(fs_in)));
        if (has_pfs) {
            if (fs_in.ViewMode == 0 || fs_in.ViewMode == (UINT)-1) fs_in.ViewMode = 1 /* FVM_ICON */;
        }
        {
            tt::SysvScopedLock l(view_mtx_);
            if (view_hwnd_) return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
            if (has_pfs) fs_ = fs_in;
        }
        HWND parent = nullptr;
        {
            IOleWindow_u32 *ow = static_cast<IOleWindow_u32 *>(psb);
            tt::AppCall app;
            ow->GetWindow(&parent);
        }
        static bool shell32_mod_loaded;
        if (!__atomic_load_n(&shell32_mod_loaded, __ATOMIC_ACQUIRE)) {
            DWORD saved_gle = tt_get_last_error();
            if (tt_load_library("shell32.dll", nullptr))
                __atomic_store_n(&shell32_mod_loaded, true, __ATOMIC_RELEASE);
            tt_set_last_error(saved_gle);
        }
        static const WCHAR cls[] = { 'S','H','E','L','L','D','L','L','_','D','e','f','V','i','e','w',0 };
        static uint8_t regged = 0;
        if (__builtin_expect(!__atomic_load_n(&regged, __ATOMIC_ACQUIRE), 0)) {
            struct DefViewReg {
                static WINAPI __attribute__((noinline, cold)) void init(const WCHAR *c, uint8_t *done_flag)
                {
                    static const bool done = [c]() {
                        struct { UINT style; void *proc; int c, w; HANDLE inst, ico, cur, br; const WCHAR *menu, *name; } wc = {};
                        wc.proc = (void *)defview_wndproc;
                        wc.name = c;
                        static void *s_reg = nullptr;
                        if (auto rfn = (WORD (WINAPI *)(const void *))tt_cached_builtin(&s_reg, "user32", "RegisterClassW")) rfn(&wc);
                        return true;
                    }();
                    (void)done;
                    __atomic_store_n(done_flag, (uint8_t)1, __ATOMIC_RELEASE);
                }
            };
            DefViewReg::init(cls, &regged);
        }
        auto cw = TT_BUILTIN_FN("user32", CreateWindowExW, HWND, DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *);
        auto swl = TT_BUILTIN_FN("user32", SetWindowLongPtrW, LONG_PTR, HWND, int, LONG_PTR);
        if (!cw || !swl) return E_FAIL;
        int w = rc.right - rc.left, h = rc.bottom - rc.top;
        DWORD style = parent ? (0x40000000u /* WS_CHILD */ | 0x10000000u /* WS_VISIBLE */ | 0x04000000u | 0x02000000u)
                             : 0x80000000u /* WS_POPUP */;
        HWND hw = cw(0, cls, W(u""), style, rc.left, rc.top, w, h, parent, nullptr, nullptr, nullptr);
        if (!hw) return E_FAIL;
        bool won = false;
        {
            tt::SysvScopedLock l(view_mtx_);
            if (!view_hwnd_) {
                view_hwnd_ = hw;
                won = true;
            }
        }
        if (!won) {
            if (auto dw = TT_BUILTIN_FN("user32", DestroyWindow, BOOL, HWND)) dw(hw);
            return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
        }
        AddRef(); /* released on WM_NCDESTROY so releasing IShellView does not destroy the view window */
        swl(hw, -21 /* GWLP_USERDATA */, (LONG_PTR)this);
        HWND lhw = cw(0, W(u"SysListView32"), W(u""), 0x40000000u | 0x10000000u | 0x0040u /* LVS_SHAREIMAGELISTS */,
                      0, 0, w > 0 ? w : 0, h > 0 ? h : 0, hw, (HANDLE)1, nullptr, nullptr);
        {
            tt::SysvScopedLock l(view_mtx_);
            if (view_hwnd_ == hw) list_hwnd_ = lhw;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phWnd), hw)) {
            destroy_created_hwnd(hw);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI DestroyViewWindow() override
    {
        HWND hw = nullptr;
        {
            tt::ScopedLock l(view_mtx_);
            hw = view_hwnd_;
            view_hwnd_ = nullptr;
            list_hwnd_ = nullptr;
        }
        if (hw) {
            if (auto dw = TT_BUILTIN_FN("user32", DestroyWindow, BOOL, HWND)) dw(hw);
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCurrentInfo(FOLDERSETTINGS_u32 *pfs) override
    {
        if (!pfs || !tt_mem_writable(pfs, sizeof(*pfs))) return E_POINTER;
        FOLDERSETTINGS_u32 fs = tt::locked_copy(view_mtx_, fs_);
        return tt_poke_copy(pfs, &fs, sizeof(fs)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AddPropertySheetPages(DWORD, void *, LPARAM) override { return S_OK; }
    HRESULT WINAPI SaveViewState() override { return S_OK; }
    HRESULT WINAPI SelectItem(const void *pidl, UINT uFlags) override
    {
        if (!pidl) {
            if ((uFlags & 0x4u /* SVSI_DESELECTOTHERS */) || !(uFlags & 0x1u /* SVSI_SELECT */)) {
                tt::SysvScopedLock l(view_mtx_);
                for (auto &it : items_) it.selected = false;
            }
            return S_OK;
        }
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        tt::SysvScopedLock l(view_mtx_);
        int idx = find_item_locked(bytes);
        apply_select_locked(idx, uFlags);
        return S_OK;
    }

    /* IShellView2 */
    HRESULT WINAPI GetView(GUID *pvid, ULONG) override
    {
        return (pvid && tt_poke_zero(pvid, sizeof(*pvid))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CreateViewWindow2(void *lpParams) override
    {
        SelfPin pin(this);
        DWORD cb = 0;
        if (!lpParams || !tt_peek_copy(&cb, lpParams, sizeof(DWORD))) return E_INVALIDARG;
        if (cb < sizeof(SV2CVW2_PARAMS_u32) || !tt_mem_writable(lpParams, sizeof(SV2CVW2_PARAMS_u32)))
            return E_INVALIDARG;
        SV2CVW2_PARAMS_u32 p{};
        if (!tt_peek_copy(&p, lpParams, sizeof(p))) return E_INVALIDARG;
        HWND hw = nullptr;
        HRESULT hr = CreateViewWindow(p.psvPrev, p.pfs, p.psbOwner, p.prcView, &hw);
        p.hwndView = hw;
        if (!tt_poke_copy(lpParams, &p, sizeof(p))) {
            if (hr >= 0 && hw) destroy_created_hwnd(hw);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI HandleRename(const void *pidlNew) override
    {
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidlNew, bytes)) return E_INVALIDARG;
        tt::SysvScopedLock l(view_mtx_);
        if (!view_hwnd_) return E_FAIL;
        if (find_item_locked(bytes) < 0) {
            if (!tt::try_vec_grow(items_, items_.size() + 1)) return E_OUTOFMEMORY;
            ViewItem vi{};
            vi.pidl = std::move(bytes);
            items_.push_back(std::move(vi));
        }
        return S_OK;
    }
    HRESULT WINAPI SelectAndPositionItem(const void *pidl, UINT flags, POINT_u32 *ppt) override
    {
        HRESULT hr = SelectItem(pidl, flags);
        if (hr < 0 || !pidl || !ppt) return hr;
        POINT_u32 pt{};
        if (!tt_peek_copy(&pt, ppt, sizeof(pt))) return E_INVALIDARG;
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        tt::SysvScopedLock l(view_mtx_);
        int idx = find_item_locked(bytes);
        if (idx >= 0) {
            items_[(size_t)idx].pos = pt;
            items_[(size_t)idx].has_pos = true;
        }
        return S_OK;
    }

    /* IShellView3 */
    HRESULT WINAPI CreateViewWindow3(tt::IUnknown *owner, IShellView_u32 *prev_view, DWORD view_flags,
                                     DWORD mask, DWORD flags, UINT mode, const GUID *,
                                     const RECT_u32 *rect, HWND *hwnd) override
    {
        RECT_u32 rc{};
        if (!rect || !tt_peek_copy(&rc, rect, sizeof(rc))) {
            if (hwnd) (void)tt::com_clear(hwnd);
            return E_INVALIDARG;
        }
        FOLDERSETTINGS_u32 fs{};
        { tt::SysvScopedLock l(view_mtx_); fs = fs_; }
        if ((view_flags & 2u /* SV3CVW3_FORCEVIEWMODE */) || mode != (UINT)-1) {
            if (mode != 0 && mode != (UINT)-1) fs.ViewMode = mode;
        }
        if ((view_flags & 4u /* SV3CVW3_FORCEFOLDERFLAGS */) || mask)
            fs.fFlags = (fs.fFlags & ~mask) | (flags & mask);
        return CreateViewWindow(prev_view, &fs, owner, &rc, hwnd);
    }

    /* IShellChangeNotify */
    HRESULT WINAPI OnChange(LONG lEvent, const void *pidl1, const void *pidl2) override
    {
        (void)lEvent; (void)pidl1; (void)pidl2;
        return S_OK;
    }

    /* IPersistFolder */
    HRESULT WINAPI GetClassID(GUID *pClassID) override
    {
        if (!pClassID) return E_POINTER;
        return tt_poke_copy(pClassID, &CLSID_ShellFolderView_u32, sizeof(CLSID_ShellFolderView_u32)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Initialize(const void *) override { return S_OK; }
    HRESULT WINAPI GetItemObject(UINT uItem, const GUID &riid, void **ppv) override
    {
        SelfPin pin(this);
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(riid, &giid)) return E_INVALIDARG;
        if (uItem == 0 /* SVGIO_BACKGROUND */) {
            if (giid == IID_IContextMenu_u32 && psf_ && tt_probe_com_slots(psf_, { 0 }, false)) {
                IShellFolder_u32 *sf = nullptr;
                static const GUID IID_SF = { 0x000214e6, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
                GUID iid_sf = IID_SF;
                HRESULT qhr;
                { tt::AppCall app; qhr = psf_->QueryInterface(iid_sf, (void **)&sf); }
                if (qhr == S_OK && sf) {
                    HRESULT hr = E_FAIL;
                    void *res = nullptr;
                    {
                        tt::UnwindUndo undo_sf(sf, [](void *x) { tt::com_release_safe(static_cast<IShellFolder_u32 *>(x)); });
                        if (tt_probe_com_slots(sf, { 8 }, false)) {
                            HWND vh = nullptr;
                            { tt::SysvScopedLock l(view_mtx_); vh = view_hwnd_; }
                            GUID iid_cm = IID_IContextMenu_u32;
                            tt::AppCall app;
                            hr = sf->CreateViewObject(vh, iid_cm, &res);
                        }
                        undo_sf.end();
                    }
                    tt::com_release_safe(sf);
                    if (hr >= 0 && res) return tt::com_publish_guest_owned(ppv, res);
                    return hr;
                }
            }
            /* Windows CDefView returns IShellFolderViewDual only via IID_IDispatch, and E_NOINTERFACE for IID_IShellFolderViewDual directly (shelldispatch.c:961). */
            if (giid == IID_IDispatch_u32) {
                tt::ComBoxNode<tt::IUnknown> *cur = nullptr;
                tt::ComBoxNode<tt::IUnknown> *drop = nullptr;
                {
                    tt::SysvScopedLock l(view_mtx_);
                    cur = view_dual_;
                    if (cur) cur->pin();
                }
                if (!cur) {
                    tt::IUnknown *created = nullptr;
                    auto cci = TT_BUILTIN_FN("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
                    if (cci) cci(&CLSID_ShellFolderView_u32, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IDispatch_u32, (void **)&created);
                    if (created) {
                        tt::ComBoxNode<tt::IUnknown> *fresh = tt::ComBoxNode<tt::IUnknown>::adopt(created);
                        if (fresh) {
                            tt::SysvScopedLock l(view_mtx_);
                            if (!view_dual_) view_dual_ = fresh;
                            else drop = fresh;
                            cur = view_dual_;
                            if (cur) cur->pin();
                        }
                    }
                }
                if (!cur) {
                    if (drop) drop->release();
                    return E_FAIL;
                }
                tt::UnwindUndo undo_cur(cur, [](void *x) { static_cast<tt::ComBoxNode<tt::IUnknown> *>(x)->release(); });
                if (drop) drop->release();
                tt::IUnknown *out_p = cur->ptr;
                if (tt::com_addref_safe(out_p)) {
                    HRESULT phr = tt::com_publish_guest_owned(ppv, out_p);
                    undo_cur.end();
                    cur->release();
                    return phr;
                }
                undo_cur.end();
                cur->release();
                return E_FAIL;
            }
            static const GUID IID_IPersistHistory_u32 = { 0x91a565c1, 0xe38f, 0x11d0, { 0x94, 0xbf, 0x00, 0xa0, 0xc9, 0x05, 0x5c, 0xbf } };
            if (giid == IID_IPersistHistory_u32) {
                struct ViewPersistHistory final : public IPersistHistory_u32 {
                    LONG refs = 1;
                    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &riid, void **out) override {
                        if (!tt::com_clear(out)) return E_POINTER;
                        GUID q{};
                        if (!tt_probe_read_guid(tt_refiid_ptr(riid), &q)) return E_POINTER;
                        static const GUID IID_IPersist_u32 = { 0x0000010c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
                        if (tt_guid_eq(q, IID_IUnknown_u32) || tt_guid_eq(q, IID_IPersist_u32) || tt_guid_eq(q, IID_IPersistHistory_u32)) {
                            AddRef();
                            return tt_com_qi_publish_ref(out, static_cast<IPersistHistory_u32 *>(this), static_cast<IPersistHistory_u32 *>(this));
                        }
                        return E_NOINTERFACE;
                    }
                    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
                    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) delete this; return (ULONG)r; }
                    HRESULT WINAPI GetClassID(GUID *g) override { return (g && tt_poke_zero(g, sizeof *g)) ? S_OK : E_POINTER; }
                    HRESULT WINAPI LoadHistory(void *, void *) override { return S_OK; }
                    HRESULT WINAPI SaveHistory(void *) override { return S_OK; }
                    HRESULT WINAPI SetPositionCookie(DWORD) override { return S_OK; }
                    HRESULT WINAPI GetPositionCookie(DWORD *c) override { return (c && tt::com_poke_u32_ms(c, 0)) ? S_OK : E_POINTER; }
                };
                ViewPersistHistory *ph = new (std::nothrow) ViewPersistHistory();
                return tt::com_publish_owned(ppv, static_cast<IPersistHistory_u32 *>(ph), ph);
            }
            return E_NOINTERFACE;
        }
        UINT kind = uItem & 0x0Fu /* SVGIO_TYPE_MASK */;
        if (kind == 1 /* SVGIO_SELECTION */ || kind == 2 /* SVGIO_ALLVIEW */) {
            std::vector<std::vector<uint8_t>> pidls;
            {
                tt::SysvScopedLock l(view_mtx_);
                size_t want = 0;
                for (const auto &it : items_) {
                    if (kind == 2 || it.selected) want++;
                }
                if (want) {
                    if (!tt::try_vec_grow(pidls, want)) return E_OUTOFMEMORY;
                    for (const auto &it : items_) {
                        if (kind == 2 || it.selected) {
                            std::vector<uint8_t> copy;
                            if (!it.pidl.empty()) {
                                if (!tt::try_vec_grow(copy, it.pidl.size())) return E_OUTOFMEMORY;
                                copy.assign(it.pidl.begin(), it.pidl.end());
                            }
                            pidls.push_back(std::move(copy));
                        }
                    }
                }
            }
            if (pidls.empty()) return E_FAIL;
            if (giid != IID_IDataObject_u32) return E_NOINTERFACE;
            auto scdo = TT_BUILTIN_FN("shell32", SHCreateDataObject, HRESULT, const void *, UINT, const void *const *, void *, const GUID *, void **);
            if (!scdo) return E_FAIL;
            struct ScdoStage {
                GUID iid;
                uint16_t empty_pidl;
            };
            size_t ptrs_off = (sizeof(ScdoStage) + alignof(const void *) - 1) & ~(alignof(const void *) - 1);
            size_t ptrs_bytes = 0, data_off = 0;
            if (!tt::checked_mul(pidls.size(), sizeof(const void *), &ptrs_bytes) ||
                !tt::checked_add(ptrs_off, ptrs_bytes, &data_off))
                return E_OUTOFMEMORY;
            size_t total = data_off;
            for (const auto &v : pidls) {
                size_t plen = v.size() >= 2 ? v.size() : 2u;
                if (!tt::checked_add(total, plen, &total)) return E_OUTOFMEMORY;
            }
            uint8_t *slab = static_cast<uint8_t *>(tt_heap_alloc(total, true));
            if (!slab) return E_OUTOFMEMORY;
            auto *hdr = reinterpret_cast<ScdoStage *>(slab);
            hdr->iid = giid;
            hdr->empty_pidl = 0;
            const void **apidl = reinterpret_cast<const void **>(slab + ptrs_off);
            size_t cur = data_off;
            for (size_t i = 0; i < pidls.size(); i++) {
                apidl[i] = slab + cur;
                if (!pidls[i].empty()) memcpy(slab + cur, pidls[i].data(), pidls[i].size());
                cur += pidls[i].size() >= 2 ? pidls[i].size() : 2u;
            }
            void *res = nullptr;
            HRESULT hr = scdo(&hdr->empty_pidl, (UINT)pidls.size(), apidl, nullptr, &hdr->iid, &res);
            tt_heap_free(slab);
            if (hr >= 0 && res) return tt::com_publish_guest_owned(ppv, res);
            return hr;
        }
        return E_INVALIDARG;
    }

    /* IDropTarget */
    HRESULT WINAPI DragEnter(tt::IUnknown *, DWORD, POINT_u32, DWORD *pdwEffect) override
    {
        if (pdwEffect && !tt::com_poke_u32_ms(pdwEffect, 0)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI DragOver(DWORD, POINT_u32, DWORD *pdwEffect) override
    {
        if (pdwEffect && !tt::com_poke_u32_ms(pdwEffect, 0)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI DragLeave() override { return S_OK; }
    HRESULT WINAPI Drop(tt::IUnknown *, DWORD, POINT_u32, DWORD *pdwEffect) override
    {
        if (pdwEffect && !tt::com_poke_u32_ms(pdwEffect, 0)) return E_POINTER;
        return S_OK;
    }

    /* IOleCommandTarget */
    HRESULT WINAPI QueryStatus(const GUID *pguidCmdGroup, ULONG cCmds, void *prgCmds, void *) override
    {
        if (!prgCmds) return E_INVALIDARG;
        (void)pguidCmdGroup; (void)cCmds;
        return (HRESULT)0x80040104 /* OLECMDERR_E_UNKNOWNGROUP */;
    }
    HRESULT WINAPI Exec(const GUID *, DWORD, DWORD, void *, void *) override
    {
        return (HRESULT)0x80040104 /* OLECMDERR_E_UNKNOWNGROUP */;
    }

    /* IFolderView */
    HRESULT WINAPI GetCurrentViewMode(UINT *mode) override
    {
        if (!mode) return E_POINTER;
        UINT vm = tt::locked_copy(view_mtx_, fs_.ViewMode);
        return tt::com_poke_u32_ms(mode, vm) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCurrentViewMode(UINT mode) override
    {
        if (mode == (UINT)-1) mode = 1 /* FVM_ICON */;
        else if (mode < 1 /* FVM_FIRST */ || mode > 8 /* FVM_LAST */) return E_INVALIDARG;   /* Win11 26100 */
        HWND lhw = nullptr;
        {
            tt::ScopedLock l(view_mtx_);
            fs_.ViewMode = mode;
            lhw = list_hwnd_;
        }
        if (lhw) {
            if (auto sm = TT_BUILTIN_FN("user32", SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM)) {
                sm(lhw, 0x000B /* WM_SETREDRAW */, 0, 0);
                sm(lhw, 0x000B /* WM_SETREDRAW */, 1, 0);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetFolder(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(riid, &giid)) return E_POINTER;
        if (!psf_ || !tt_probe_com_slots(psf_, { 0 }, false)) return E_FAIL;
        SelfPin pin(this);
        void *res = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = psf_->QueryInterface(giid, &res); }
        if (hr >= 0 && res) return tt::com_publish_guest_owned(ppv, res);
        return hr;
    }
    HRESULT WINAPI Item(int idx, void **ppidl) override
    {
        if (!tt::com_clear(ppidl)) return E_POINTER;
        std::vector<uint8_t> bytes;
        bool has_list = false;
        {
            tt::SysvScopedLock l(view_mtx_);
            has_list = (list_hwnd_ != nullptr);
            if (idx >= 0 && (size_t)idx < items_.size()) bytes = items_[(size_t)idx].pidl;
        }
        if (!bytes.empty()) {
            void *dup = tt_CoTaskMemAlloc(bytes.size());
            if (!dup) return E_OUTOFMEMORY;
            memcpy(dup, bytes.data(), bytes.size());
            if (!tt::com_poke_ptr_ms(ppidl, dup)) { tt_CoTaskMemFree(dup); return E_POINTER; }
            return S_OK;
        }
        return has_list ? E_INVALIDARG : E_FAIL;   /* Win11 26100: E_FAIL before view window exists */
    }
    HRESULT WINAPI ItemCount(UINT uFlags, int *items) override
    {
        if (!items || !tt_mem_writable(items, sizeof(*items))) return E_POINTER;
        int cnt = 0;
        {
            tt::ScopedLock l(view_mtx_);
            if ((uFlags & 0x0Fu) == 1 /* SVGIO_SELECTION */) {
                for (const auto &it : items_) if (it.selected) cnt++;
            } else {
                cnt = (int)items_.size();
            }
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(items), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Items(UINT uFlags, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID giid{};
        if (!tt_probe_guid_ref(riid, &giid)) return E_INVALIDARG;
        static const GUID IID_IShellItemArray_u32 = { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b } };
        if (giid == IID_IDataObject_u32) return GetItemObject(uFlags, giid, ppv);
        if (giid == IID_IShellItemArray_u32 || giid == IID_IUnknown_u32) {
            std::vector<std::vector<uint8_t>> pidls;
            {
                tt::SysvScopedLock l(view_mtx_);
                bool sel_only = ((uFlags & 0x0Fu) == 1 /* SVGIO_SELECTION */);
                size_t want = 0;
                for (const auto &it : items_) if (!sel_only || it.selected) want++;
                if (!tt::try_vec_grow(pidls, want)) return E_OUTOFMEMORY;
                for (const auto &it : items_) {
                    if (!sel_only || it.selected) {
                        std::vector<uint8_t> cp;
                        if (!tt::try_vec_grow(cp, it.pidl.size())) return E_OUTOFMEMORY;
                        cp.assign(it.pidl.begin(), it.pidl.end());
                        pidls.push_back(std::move(cp));
                    }
                }
            }
            std::vector<const void *> ptrs;
            if (!tt::try_vec_grow(ptrs, pidls.size())) return E_OUTOFMEMORY;
            for (const auto &v : pidls) ptrs.push_back(v.data());
            if (ptrs.empty()) return E_FAIL;
            tt::IUnknown *arr = nullptr;
            HRESULT hr = E_FAIL;
            if (psf_) {
                auto scsa = TT_BUILTIN_FN("shell32", SHCreateShellItemArray, HRESULT, const void *, tt::IUnknown *, UINT, const void *const *, void **);
                if (scsa) hr = scsa(nullptr, psf_, (UINT)ptrs.size(), ptrs.data(), (void **)&arr);
            }
            if (hr < 0 || !arr) {
                auto sc = TT_BUILTIN_FN("shell32", SHCreateShellItemArrayFromIDLists, HRESULT, UINT, const void *const *, void **);
                if (sc) hr = sc((UINT)ptrs.size(), ptrs.data(), (void **)&arr);
            }
            if (hr < 0 || !arr) return hr < 0 ? hr : E_FAIL;
            void *res = nullptr;
            hr = arr->QueryInterface(giid, &res);
            arr->Release();
            if (hr >= 0 && res) return tt::com_publish_guest_owned(ppv, res);
            return hr;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetSelectionMarkedItem(int *item) override
    {
        if (!item || !tt_mem_writable(item, sizeof(*item))) return E_POINTER;
        int idx = -1;
        HWND lhw = tt::locked_copy(view_mtx_, list_hwnd_);
        if (lhw) {
            if (auto sm = TT_BUILTIN_FN("user32", SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM))
                idx = (int)sm(lhw, 0x1042 /* LVM_GETSELECTIONMARK */, 0, 0);
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(item), (uint32_t)idx)) return E_POINTER;
        return idx >= 0 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetFocusedItem(int *item) override
    {
        if (!item || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(item), (uint32_t)-1)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetItemPosition(const void *pidl, POINT_u32 *ppt) override
    {
        if (!ppt || !tt_poke_zero(ppt, sizeof(*ppt))) return E_POINTER;
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_FAIL;
        POINT_u32 pos{};
        bool found = false;
        {
            tt::SysvScopedLock l(view_mtx_);
            int idx = find_item_locked(bytes);
            if (idx >= 0 && items_[(size_t)idx].has_pos) {
                pos = items_[(size_t)idx].pos;
                found = true;
            }
        }
        if (found) return tt_poke_copy(ppt, &pos, sizeof(pos)) ? S_OK : E_POINTER;
        return E_FAIL;
    }
    HRESULT WINAPI GetSpacing(POINT_u32 *pt) override
    {
        if (!pt) return S_OK;   /* Win7..Win11 26100: NULL pt returns S_OK even before window creation */
        if (!tt_mem_writable(pt, sizeof(*pt))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pt->x), 75u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pt->y), 75u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetDefaultSpacing(POINT_u32 *pt) override
    {
        if (!pt || !tt_mem_writable(pt, sizeof(*pt))) return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pt->x), 75u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pt->y), 75u))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetAutoArrange() override { return (tt::locked_copy(view_mtx_, fs_.fFlags) & 1 /* FWF_AUTOARRANGE */) ? S_OK : S_FALSE; }
    HRESULT WINAPI SelectItem(int iItem, DWORD dwFlags) override
    {
        tt::ScopedLock l(view_mtx_);
        if (iItem == -1) {
            bool sel = ((dwFlags & 0x1u /* SVSI_SELECT */) != 0);
            for (auto &it : items_) it.selected = sel;
            return S_OK;
        }
        if (iItem < 0 || (size_t)iItem >= items_.size()) return E_INVALIDARG;
        apply_select_locked(iItem, dwFlags);
        return S_OK;
    }
    HRESULT WINAPI SelectAndPositionItems(UINT cidl, const void **apidl, POINT_u32 *apt, DWORD dwFlags) override
    {
        if (cidl == 0) {
            if (dwFlags & 0x4u /* SVSI_DESELECTOTHERS */) {
                tt::ScopedLock l(view_mtx_);
                for (auto &it : items_) it.selected = false;
            }
            return S_OK;
        }
        if (!tt_probe_read_array(apidl, cidl, sizeof(const void *))) return E_INVALIDARG;
        if (apt && !tt_probe_read_array(apt, cidl, sizeof(POINT_u32))) return E_INVALIDARG;
        std::vector<std::vector<uint8_t>> pidls;
        std::vector<POINT_u32> pts;
        if (!tt::try_vec_grow(pidls, cidl) || (apt && !tt::try_vec_grow(pts, cidl)))
            return E_OUTOFMEMORY;
        for (UINT i = 0; i < cidl; i++) {
            const void *raw = nullptr;
            if (!tt_peek_copy(&raw, apidl + i, sizeof(raw))) return E_INVALIDARG;
            std::vector<uint8_t> bytes;
            bool oom = false;
            if (!copy_pidl_bytes(raw, bytes, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            pidls.push_back(std::move(bytes));
            if (apt) {
                POINT_u32 pt{};
                if (!tt_peek_copy(&pt, apt + i, sizeof(POINT_u32))) return E_INVALIDARG;
                pts.push_back(pt);
            }
        }
        tt::SysvScopedLock l(view_mtx_);
        if (dwFlags & 0x4u /* SVSI_DESELECTOTHERS */) {
            for (auto &it : items_) it.selected = false;
        }
        bool sel = ((dwFlags & 0x1u /* SVSI_SELECT */) != 0);
        for (UINT i = 0; i < cidl; i++) {
            int idx = find_item_locked(pidls[i]);
            if (idx >= 0) {
                items_[(size_t)idx].selected = sel;
                if (apt) {
                    items_[(size_t)idx].pos = pts[i];
                    items_[(size_t)idx].has_pos = true;
                }
            }
        }
        return S_OK;
    }

    /* IFolderView2 */
    HRESULT WINAPI SetGroupBy(const void *key, BOOL fAscending) override
    {
        PropKey_u32 k{};
        if (!key || !tt_peek_copy(&k, key, sizeof(k))) return E_INVALIDARG;
        tt::SysvScopedLock l(view_mtx_);
        group_key_ = k;
        group_asc_ = fAscending ? TRUE : FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetGroupBy(void *pkey, BOOL *pfAscending) override
    {
        if (pkey && !tt_mem_writable(pkey, sizeof(PropKey_u32))) return E_POINTER;
        if (pfAscending && !tt_mem_writable(pfAscending, sizeof(BOOL))) return E_POINTER;
        PropKey_u32 k{};
        BOOL asc = TRUE;
        {
            tt::SysvScopedLock l(view_mtx_);
            k = group_key_;
            asc = group_asc_;
        }
        if (pkey && !tt_poke_copy(pkey, &k, sizeof(k))) return E_POINTER;
        if (pfAscending && !tt_poke_copy(pfAscending, &asc, sizeof(asc))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetViewProperty(const void *pidl, const void *propkey, const void *propvar) override
    {
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        PropKey_u32 k{};
        if (!propkey || !tt_peek_copy(&k, propkey, sizeof(k)) ||
            !propvar || !tt_mem_readable(propvar, sizeof(PROPVARIANT)))
            return E_INVALIDARG;
        auto pvcopy = TT_BUILTIN_FN("ole32", PropVariantCopy, HRESULT, PROPVARIANT *, const PROPVARIANT *);
        auto pvclr = TT_BUILTIN_FN("ole32", PropVariantClear, HRESULT, PROPVARIANT *);
        if (!pvcopy || !pvclr) return E_FAIL;
        SelfPin pin(this);
        PROPVARIANT copied{};
        HRESULT hr = pvcopy(&copied, (const PROPVARIANT *)propvar);
        if (hr < 0) return hr;
        PropBox *nbox = new (std::nothrow) PropBox(copied);
        if (!nbox) { pvclr(&copied); return E_OUTOFMEMORY; }
        PropBox *old = nullptr;
        {
            tt::SysvScopedLock l(view_mtx_);
            bool found = false;
            for (auto &e : view_props_) {
                if (e.pidl == bytes && e.key.pid == k.pid && e.key.fmtid == k.fmtid) {
                    old = e.box;
                    e.box = nbox;
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (!tt::try_vec_grow(view_props_, view_props_.size() + 1)) {
                    l.unlock();
                    nbox->unpin();
                    return E_OUTOFMEMORY;
                }
                view_props_.push_back({ std::move(bytes), k, nbox });
            }
        }
        if (old) old->unpin();
        return S_OK;
    }
    HRESULT WINAPI GetViewProperty(const void *pidl, const void *propkey, void *ppropvar) override
    {
        if (!ppropvar || !tt_poke_zero(ppropvar, sizeof(PROPVARIANT))) return E_POINTER;
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        PropKey_u32 k{};
        if (!propkey || !tt_peek_copy(&k, propkey, sizeof(k))) return E_INVALIDARG;
        auto pvcopy = TT_BUILTIN_FN("ole32", PropVariantCopy, HRESULT, PROPVARIANT *, const PROPVARIANT *);
        if (!pvcopy) return E_FAIL;
        SelfPin pin(this);
        PropBox *hit = nullptr;
        {
            tt::SysvScopedLock l(view_mtx_);
            for (const auto &e : view_props_) {
                if (e.pidl == bytes && e.key.pid == k.pid && e.key.fmtid == k.fmtid && e.box) {
                    hit = e.box;
                    hit->pin();
                    break;
                }
            }
        }
        if (!hit) return (HRESULT)0x8002802B /* TYPE_E_ELEMENTNOTFOUND */;
        PROPVARIANT found{};
        HRESULT hr;
        {
            tt::UnwindUndo undo_hit(hit, [](void *x) { static_cast<PropBox *>(x)->unpin(); });
            hr = pvcopy(&found, &hit->val);
            undo_hit.end();
        }
        hit->unpin();
        if (hr < 0) return hr;
        if (!tt_poke_copy(ppropvar, &found, sizeof(found))) {
            tt_PropVariantClear(&found);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetTileViewProperties(const void *pidl, const WCHAR *pszPropList) override
    {
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        wstr plist;
        if (pszPropList && !safe_read_w(pszPropList, plist, 4096)) return E_INVALIDARG;
        tt::SysvScopedLock l(view_mtx_);
        int idx = find_item_locked(bytes);
        if (idx < 0) {
            if (!tt::try_vec_grow(items_, items_.size() + 1)) return E_OUTOFMEMORY;
            ViewItem vi{};
            vi.pidl = std::move(bytes);
            vi.tile_props = std::move(plist);
            items_.push_back(std::move(vi));
        } else {
            items_[(size_t)idx].tile_props = std::move(plist);
        }
        return S_OK;
    }
    HRESULT WINAPI SetExtendedTileViewProperties(const void *pidl, const WCHAR *pszPropList) override
    {
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        wstr plist;
        if (pszPropList && !safe_read_w(pszPropList, plist, 4096)) return E_INVALIDARG;
        tt::SysvScopedLock l(view_mtx_);
        int idx = find_item_locked(bytes);
        if (idx < 0) {
            if (!tt::try_vec_grow(items_, items_.size() + 1)) return E_OUTOFMEMORY;
            ViewItem vi{};
            vi.pidl = std::move(bytes);
            vi.ext_tile_props = std::move(plist);
            items_.push_back(std::move(vi));
        } else {
            items_[(size_t)idx].ext_tile_props = std::move(plist);
        }
        return S_OK;
    }
    HRESULT WINAPI SetText(int, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI SetCurrentFolderFlags(DWORD mask, DWORD flags) override
    {
        tt::ScopedLock l(view_mtx_);
        fs_.fFlags = (fs_.fFlags & ~mask) | (flags & mask);
        return S_OK;
    }
    HRESULT WINAPI GetCurrentFolderFlags(DWORD *flags) override
    {
        if (!flags) return S_OK;
        DWORD fl = tt::locked_copy(view_mtx_, fs_.fFlags);
        return tt::com_poke_u32_ms(flags, fl) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetSortColumnCount(int *columns) override
    {
        if (!columns || !tt_mem_writable(columns, sizeof(*columns))) return E_POINTER;
        int cnt = 0;
        {
            tt::ScopedLock l(view_mtx_);
            cnt = (int)sort_cols_.size();
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(columns), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetSortColumns(const void *rgSortColumns, int cColumns) override
    {
        if (cColumns < 0) return E_INVALIDARG;
        std::vector<SortCol_u32> cols;
        if (cColumns > 0) {
            if (!rgSortColumns) return E_INVALIDARG;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cColumns, sizeof(SortCol_u32), &bytes)) return E_OUTOFMEMORY;
            if (!tt_probe_read_array(rgSortColumns, (size_t)cColumns, sizeof(SortCol_u32))) return E_POINTER;
            if (!tt::try_vec_grow(cols, (size_t)cColumns)) return E_OUTOFMEMORY;
            cols.resize((size_t)cColumns);
            if (!tt_peek_copy(cols.data(), rgSortColumns, bytes)) return E_POINTER;
        }
        tt::SysvScopedLock l(view_mtx_);
        sort_cols_ = std::move(cols);
        return S_OK;
    }
    HRESULT WINAPI GetSortColumns(void *rgSortColumns, int cColumns) override
    {
        if (cColumns <= 0 || !rgSortColumns) return E_INVALIDARG;
        if (!tt_probe_write_array(rgSortColumns, (size_t)cColumns, sizeof(SortCol_u32)) ||
            !tt_poke_zero(rgSortColumns, (size_t)cColumns * sizeof(SortCol_u32)))
            return E_POINTER;
        std::vector<SortCol_u32> snap;
        {
            tt::SysvScopedLock l(view_mtx_);
            snap = sort_cols_;
        }
        if (snap.empty()) return E_FAIL;
        if ((size_t)cColumns < snap.size()) return E_INVALIDARG;
        if (!tt_poke_copy(rgSortColumns, snap.data(), snap.size() * sizeof(SortCol_u32))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetItem(int, const GUID &, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetVisibleItem(int, BOOL, int *item) override
    {
        if (!item || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(item), (uint32_t)-1)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetSelectedItem(int iStart, int *item) override
    {
        if (!item || !tt_mem_writable(item, sizeof(*item))) return E_POINTER;
        int found = -1;
        {
            tt::ScopedLock l(view_mtx_);
            size_t start = (iStart < 0) ? 0 : (size_t)iStart + 1;
            for (size_t i = start; i < items_.size(); i++) {
                if (items_[i].selected) { found = (int)i; break; }
            }
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(item), (uint32_t)found)) return E_POINTER;
        return found >= 0 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetSelection(BOOL, void **array) override
    {
        if (!tt::com_clear(array)) return E_POINTER;
        static const GUID IID_IShellItemArray_u32 = { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b } };
        return Items(1 /* SVGIO_SELECTION */, IID_IShellItemArray_u32, array);
    }
    HRESULT WINAPI GetSelectionState(const void *pidl, DWORD *flags) override
    {
        if (!flags || !tt::com_poke_u32_ms(flags, 0)) return E_POINTER;
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return S_OK;
        bool sel = false;
        {
            tt::SysvScopedLock l(view_mtx_);
            int idx = find_item_locked(bytes);
            if (idx >= 0 && items_[(size_t)idx].selected) sel = true;
        }
        if (sel && !tt::com_poke_u32_ms(flags, 1u /* SVSI_SELECT */)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI InvokeVerbOnSelection(const char *pszVerb) override
    {
        std::string verb;
        if (pszVerb && !safe_read_a(pszVerb, verb, 256)) return E_INVALIDARG;
        bool has_sel = false;
        {
            tt::SysvScopedLock l(view_mtx_);
            for (const auto &it : items_) if (it.selected) { has_sel = true; break; }
        }
        return has_sel ? S_OK : S_FALSE;
    }
    HRESULT WINAPI SetViewModeAndIconSize(int mode, int) override
    {
        tt::ScopedLock l(view_mtx_);
        fs_.ViewMode = (UINT)mode;
        return S_OK;
    }
    HRESULT WINAPI GetViewModeAndIconSize(int *mode, int *size) override
    {
        UINT vm = tt::locked_copy(view_mtx_, fs_.ViewMode);
        if (mode && !tt_mem_writable(mode, sizeof(*mode))) return E_POINTER;
        if (size && !tt_mem_writable(size, sizeof(*size))) return E_POINTER;
        if (mode && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(mode), vm)) return E_POINTER;
        if (size && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), 48u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetGroupSubsetCount(UINT) override { return S_OK; }
    HRESULT WINAPI GetGroupSubsetCount(UINT *rows) override
    {
        if (!rows || !tt::com_poke_u32_ms(rows, 0)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetRedraw(BOOL bRedraw) override
    {
        HWND lhw = tt::locked_copy(view_mtx_, list_hwnd_);
        if (lhw) {
            if (auto sm = TT_BUILTIN_FN("user32", SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM))
                sm(lhw, 0x000B /* WM_SETREDRAW */, bRedraw ? 1 : 0, 0);
        }
        return S_OK;
    }
    HRESULT WINAPI IsMoveInSameFolder() override { return S_FALSE; }
    HRESULT WINAPI DoRename() override { return S_OK; }

    /* IShellFolderView */
    HRESULT WINAPI Rearrange(LPARAM lParamSort) override
    {
        tt::ScopedLock l(view_mtx_);
        arrange_param_ = lParamSort;
        return S_OK;
    }
    HRESULT WINAPI GetArrangeParam(LPARAM *plParamSort) override
    {
        if (!plParamSort) return E_POINTER;
        LPARAM p = tt::locked_copy(view_mtx_, arrange_param_);
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(plParamSort), reinterpret_cast<void *>((uintptr_t)p)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ArrangeGrid() override { return S_OK; }
    HRESULT WINAPI AutoArrange() override
    {
        tt::ScopedLock l(view_mtx_);
        fs_.fFlags |= 1 /* FWF_AUTOARRANGE */;
        return S_OK;
    }
    HRESULT WINAPI AddObject(void *pidl, UINT *puItem) override
    {
        if (!puItem || !tt::com_poke_u32_ms(puItem, 0)) return E_POINTER;
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        UINT idx = 0;
        {
            tt::SysvScopedLock l(view_mtx_);
            if (!tt::try_vec_grow(items_, items_.size() + 1)) return E_OUTOFMEMORY;
            idx = (UINT)items_.size();
            ViewItem vi{};
            vi.pidl = std::move(bytes);
            items_.push_back(std::move(vi));
        }
        return tt::com_poke_u32_ms(puItem, idx) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetObject(void **ppidl, UINT uItem) override
    {
        if (!tt::com_clear(ppidl)) return E_POINTER;
        std::vector<uint8_t> bytes;
        {
            tt::SysvScopedLock l(view_mtx_);
            if (uItem >= items_.size()) return E_FAIL;
            bytes = items_[uItem].pidl;
        }
        void *dup = tt_CoTaskMemAlloc(bytes.size());
        if (!dup) return E_OUTOFMEMORY;
        memcpy(dup, bytes.data(), bytes.size());
        if (!tt::com_poke_ptr_ms(ppidl, dup)) { tt_CoTaskMemFree(dup); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI RemoveObject(void *pidl, UINT *puItem) override
    {
        if (!puItem || !tt::com_poke_u32_ms(puItem, 0)) return E_POINTER;
        if (!pidl) return S_OK;
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        int idx = -1;
        {
            tt::SysvScopedLock l(view_mtx_);
            idx = find_item_locked(bytes);
            if (idx >= 0) items_.erase(items_.begin() + idx);
        }
        if (idx >= 0 && !tt::com_poke_u32_ms(puItem, (UINT)idx)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetObjectCount(UINT *puCount) override
    {
        if (!puCount || !tt_mem_writable(puCount, sizeof(*puCount))) return E_POINTER;
        UINT cnt = 0;
        {
            tt::ScopedLock l(view_mtx_);
            cnt = (UINT)items_.size();
        }
        return tt::com_poke_u32_ms(puCount, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetObjectCount(UINT, UINT) override { return S_OK; }
    HRESULT WINAPI UpdateObject(void *, void *, UINT *puItem) override
    {
        if (puItem && !tt::com_poke_u32_ms(puItem, (UINT)-1)) return E_POINTER;
        return E_FAIL;
    }
    HRESULT WINAPI RefreshObject(void *, UINT *puItem) override
    {
        if (puItem && !tt::com_poke_u32_ms(puItem, (UINT)-1)) return E_POINTER;
        return E_FAIL;
    }
    HRESULT WINAPI GetSelectedCount(UINT *puSelected) override
    {
        if (!puSelected || !tt_mem_writable(puSelected, sizeof(*puSelected))) return E_POINTER;
        UINT cnt = 0;
        {
            tt::ScopedLock l(view_mtx_);
            for (const auto &it : items_) if (it.selected) cnt++;
        }
        return tt::com_poke_u32_ms(puSelected, cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetSelectedObjects(const void ***pppidl, UINT *puItems) override
    {
        if (!pppidl || !puItems || !tt_mem_writable(pppidl, sizeof(*pppidl)) || !tt_mem_writable(puItems, sizeof(*puItems)))
            return E_POINTER;
        const void **nil = nullptr;
        UINT zero = 0;
        if (!tt_poke_copy(pppidl, &nil, sizeof(nil)) || !tt_poke_copy(puItems, &zero, sizeof(zero)))
            return E_POINTER;
        std::vector<std::vector<uint8_t>> sel;
        {
            tt::SysvScopedLock l(view_mtx_);
            size_t count = 0;
            for (const auto &it : items_) if (it.selected) count++;
            if (count) {
                if (!tt::try_vec_grow(sel, count)) return E_OUTOFMEMORY;
                for (const auto &it : items_) {
                    if (!it.selected) continue;
                    std::vector<uint8_t> copy;
                    if (!it.pidl.empty()) {
                        if (!tt::try_vec_grow(copy, it.pidl.size())) return E_OUTOFMEMORY;
                        copy.assign(it.pidl.begin(), it.pidl.end());
                    }
                    sel.push_back(std::move(copy));
                }
            }
        }
        if (sel.empty()) return S_OK;
        size_t ptr_bytes = 0, total = 0;
        if (!tt::checked_mul(sel.size(), sizeof(const void *), &ptr_bytes)) return E_OUTOFMEMORY;
        total = ptr_bytes;
        for (const auto &v : sel) {
            if (v.size() > SIZE_MAX - total) return E_OUTOFMEMORY;
            total += v.size();
        }
        auto la = TT_BUILTIN_FN("kernel32", LocalAlloc, void *, UINT, size_t);
        if (!la) return E_OUTOFMEMORY;
        uint8_t *blk = (uint8_t *)la(0x40u /* LPTR */, total);
        if (!blk) return E_OUTOFMEMORY;
        const void **tbl = (const void **)blk;
        size_t off = ptr_bytes;
        for (size_t i = 0; i < sel.size(); i++) {
            memcpy(blk + off, sel[i].data(), sel[i].size());
            tbl[i] = blk + off;
            off += sel[i].size();
        }
        UINT cnt = (UINT)sel.size();
        if (!tt_poke_copy(puItems, &cnt, sizeof(cnt)) || !tt_poke_copy(pppidl, &tbl, sizeof(tbl))) {
            (void)tt_poke_copy(puItems, &zero, sizeof(zero));
            (void)tt_poke_copy(pppidl, &nil, sizeof(nil));
            if (auto lf = TT_BUILTIN_FN("kernel32", LocalFree, void *, void *)) lf(blk);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI IsDropOnSource(tt::IUnknown *) override { return S_FALSE; }
    HRESULT WINAPI GetDragPoint(POINT_u32 *ppt) override
    {
        if (!ppt || !tt_poke_zero(ppt, sizeof(*ppt))) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetDropPoint(POINT_u32 *ppt) override
    {
        if (!ppt || !tt_poke_zero(ppt, sizeof(*ppt))) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI MoveIcons(tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetItemPos(const void *pidl, POINT_u32 *ppt) override
    {
        if (!ppt || !tt_mem_readable(ppt, sizeof(*ppt))) return E_INVALIDARG;
        std::vector<uint8_t> bytes;
        if (!copy_pidl_bytes(pidl, bytes)) return E_INVALIDARG;
        POINT_u32 pt{};
        if (!tt_peek_copy(&pt, ppt, sizeof(pt))) return E_INVALIDARG;
        tt::SysvScopedLock l(view_mtx_);
        int idx = find_item_locked(bytes);
        if (idx < 0) {
            if (!tt::try_vec_grow(items_, items_.size() + 1)) return E_OUTOFMEMORY;
            ViewItem vi{};
            vi.pidl = std::move(bytes);
            vi.pos = pt;
            vi.has_pos = true;
            items_.push_back(std::move(vi));
        } else {
            items_[(size_t)idx].pos = pt;
            items_[(size_t)idx].has_pos = true;
        }
        return S_OK;
    }
    HRESULT WINAPI IsBkDropTarget(tt::IUnknown *) override { return S_FALSE; }
    HRESULT WINAPI SetClipboard(BOOL) override { return S_OK; }
    HRESULT WINAPI SetPoints(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI GetItemSpacing(void *pSpacing) override
    {
        int sp[4] = { 75, 75, 75, 75 };
        return (pSpacing && tt_poke_copy(pSpacing, sp, sizeof(sp))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCallback(tt::IUnknown *pNewCB, tt::IUnknown **ppOldCB) override
    {
        SelfPin pin(this);
        if (ppOldCB && !tt_mem_writable(ppOldCB, sizeof(*ppOldCB))) return E_POINTER;
        if (pNewCB && !tt_probe_com_iface(pNewCB, 3, true)) return E_INVALIDARG;
        if (pNewCB && !tt::com_addref_safe(pNewCB)) return E_INVALIDARG;
        tt::IUnknown *old = nullptr;
        {
            tt::SysvScopedLock l(view_mtx_);
            old = cb_;
            cb_ = pNewCB;
        }
        if (ppOldCB) {
            if (!tt_poke_copy(ppOldCB, &old, sizeof(old))) {
                bool restored = false;
                {
                    tt::SysvScopedLock l(view_mtx_);
                    if (cb_ == pNewCB) { cb_ = old; restored = true; }
                }
                if (restored) {
                    if (pNewCB) tt::com_release_safe(pNewCB);
                } else {
                    if (old) tt::com_release_safe(old);
                }
                return E_POINTER;
            }
        } else {
            tt::com_release_safe(old);
        }
        return S_OK;
    }
    HRESULT WINAPI Select(UINT) override { return S_OK; }
    HRESULT WINAPI QuerySupport(UINT *pdwSupport) override
    {
        if (pdwSupport && !tt_mem_readable(pdwSupport, sizeof(*pdwSupport))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetAutomationObject(tt::IUnknown *pdisp) override
    {
        SelfPin pin(this);
        tt::ComBoxNode<tt::IUnknown> *next = nullptr;
        if (pdisp) {
            if (!tt_probe_com_iface(pdisp, 3, true)) return E_INVALIDARG;
            next = tt::ComBoxNode<tt::IUnknown>::retain(pdisp);
            if (!next) return E_OUTOFMEMORY;
        }
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        {
            tt::SysvScopedLock l(view_mtx_);
            old = view_dual_;
            view_dual_ = next;
        }
        if (old) old->release();
        return S_OK;
    }
};
TT_IMAGE_PROCS("shell32", wndproc_shell_defview, (void *)ShellFolderViewImpl::defview_wndproc)

class AssocHandlerInvokerImpl final : public tt::Com<AssocHandlerInvokerImpl, IAssocHandlerInvoker> {
    wstr exe_;
public:
    explicit AssocHandlerInvokerImpl(wstr exe) : exe_(std::move(exe)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAssocHandlerInvoker }); }
    HRESULT WINAPI SupportsSelection() override { return exe_.empty() ? S_FALSE : S_OK; }
    HRESULT WINAPI Invoke() override
    {
        if (exe_.empty()) return E_FAIL;
        return S_OK;
    }
};

/* ---- IAssocHandler & IEnumAssocHandlers ---- */
class AssocHandlerImpl final : public tt::Com<AssocHandlerImpl, IAssocHandler_u32> {
    wstr exe_, ui_name_;
    bool recommended_;
public:
    AssocHandlerImpl(wstr exe, wstr ui, bool rec) : exe_(std::move(exe)), ui_name_(std::move(ui)), recommended_(rec) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAssocHandler_u32 }); }
    HRESULT WINAPI GetName(WCHAR **ppsz) override
    {
        if (!ppsz || !tt_mem_writable(ppsz, sizeof(*ppsz)) || !tt_poke_zero(ppsz, sizeof(*ppsz))) return E_POINTER;
        WCHAR *s = co_dup_w(exe_);
        if (!s) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppsz, &s, sizeof s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetUIName(WCHAR **ppsz) override
    {
        if (!ppsz || !tt_mem_writable(ppsz, sizeof(*ppsz)) || !tt_poke_zero(ppsz, sizeof(*ppsz))) return E_POINTER;
        WCHAR *s = co_dup_w(ui_name_.empty() ? exe_ : ui_name_);
        if (!s) return E_OUTOFMEMORY;
        if (!tt_probe_poke_copy(ppsz, &s, sizeof s)) { tt_CoTaskMemFree(s); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetIconLocation(WCHAR **ppszPath, int *pIndex) override
    {
        if (!ppszPath || !pIndex || !tt_mem_writable(ppszPath, sizeof(*ppszPath)) || !tt_mem_writable(pIndex, sizeof(*pIndex)) ||
            !tt_poke_zero(ppszPath, sizeof(*ppszPath)) || !tt_poke_zero(pIndex, sizeof(*pIndex)))
            return E_POINTER;
        WCHAR *s = co_dup_w(exe_);
        if (!s) return E_OUTOFMEMORY;
        int idx = 0;
        if (!tt_probe_poke_copy(pIndex, &idx, sizeof idx) || !tt_probe_poke_copy(ppszPath, &s, sizeof s)) {
            tt_CoTaskMemFree(s);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI IsRecommended() override { return recommended_ ? S_OK : S_FALSE; }
    HRESULT WINAPI MakeDefault(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI Invoke(tt::IUnknown *) override { return exe_.empty() ? E_FAIL : S_OK; }
    HRESULT WINAPI CreateInvoker(tt::IUnknown *, void **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        auto *inv = new (std::nothrow) AssocHandlerInvokerImpl(exe_);
        return tt::com_publish_owned(pp, static_cast<IAssocHandlerInvoker *>(inv), inv);
    }
};

class EnumAssocHandlersImpl final : public tt::Com<EnumAssocHandlersImpl, IEnumAssocHandlers_u32> {
    std::vector<IAssocHandler_u32 *> handlers_;
    size_t idx_ = 0;
public:
    explicit EnumAssocHandlersImpl(std::vector<IAssocHandler_u32 *> h) : handlers_(std::move(h)) {}
    ~EnumAssocHandlersImpl() { for (auto *h : handlers_) if (h) h->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumAssocHandlers_u32 }); }
    HRESULT WINAPI Next(ULONG celt, IAssocHandler_u32 **rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pceltFetched), 0))
            return E_POINTER;
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (celt > 0) {
            size_t bytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(void *), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_POINTER;
        }
        size_t start_idx = idx_;
        size_t total = handlers_.size();
        IAssocHandler_u32 *const *data = handlers_.data();
        ULONG got = 0;
        auto rollback = [&]() {
            for (ULONG k = 0; k < got; k++) {
                IAssocHandler_u32 *prev = data[start_idx + k];
                if (prev) tt_com_release_safe_ms(prev);
                (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(rgelt + k), nullptr);
            }
            idx_ = start_idx;
        };
        while (got < celt && idx_ < total) {
            IAssocHandler_u32 *h = data[idx_];
            if (h) h->AddRef();
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(rgelt + got), h)) {
                if (h) tt_com_release_safe_ms(h);
                rollback();
                return E_POINTER;
            }
            idx_++;
            got++;
        }
        if (pceltFetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pceltFetched), (uint32_t)got)) {
            rollback();
            return E_POINTER;
        }
        return got == celt ? S_OK : S_FALSE;
    }
};

/* ---- PropSheetExtArray backing struct & handle registry ---- */
struct PropSheetExtArrayImpl;
static PropSheetExtArrayImpl *g_retired_psxa = nullptr;
static void drain_retired_psxa(void);
TT_RETIRE_DRAIN_HOOK(g_psxa_drain_hook, drain_retired_psxa)

struct PropSheetExtArrayImpl {
    LONG refs = 1;
    PropSheetExtArrayImpl *retired_next = nullptr;
    std::vector<IShellPropSheetExt_u32 *> handlers;
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    static void drop_arr(void *x)
    {
        auto *a = static_cast<PropSheetExtArrayImpl *>(x);
        if (!a || tt_unwind_ending) return;
        tt::UnwindUndo retry(a, drop_arr);
        while (!a->handlers.empty()) {
            auto *ext = a->handlers.back();
            a->handlers.pop_back();
            tt::com_release_safe(ext);
        }
        retry.end();
        delete a;
    }
    void unpin(tt::UnwindUndo *u = nullptr)
    {
        bool zero = false;
        {
            tt::NoStop ns;
            zero = (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0);
            if (u) u->end();
        }
        if (zero) {
            tt::UnwindUndo undo(this, drop_arr);
            while (!handlers.empty()) {
                auto *ext = handlers.back();
                handlers.pop_back();
                tt::com_release_safe(ext);
            }
            undo.end();
            delete this;
        }
    }
    static void unpin_unwind(void *x)
    {
        auto *a = static_cast<PropSheetExtArrayImpl *>(x);
        if (!a) return;
        /* at_end=true runs under tt_nosuspend >= 1 even on SEH/longjmp unwind: atomic dec + retire only. */
        if (__atomic_sub_fetch(&a->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            PropSheetExtArrayImpl *h = __atomic_load_n(&g_retired_psxa, __ATOMIC_RELAXED);
            do { a->retired_next = h; }
            while (!__atomic_compare_exchange_n(&g_retired_psxa, &h, a, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_psxa_drain_hook);
        }
    }
};
static void repush_retired_psxa(void *p)
{
    auto *rem = static_cast<PropSheetExtArrayImpl *>(p);
    if (!rem) return;
    PropSheetExtArrayImpl *tail = rem;
    while (tail->retired_next) tail = tail->retired_next;
    PropSheetExtArrayImpl *h = __atomic_load_n(&g_retired_psxa, __ATOMIC_RELAXED);
    do { tail->retired_next = h; }
    while (!__atomic_compare_exchange_n(&g_retired_psxa, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_psxa_drain_hook);
}
static void drain_retired_psxa(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_psxa, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_psxa_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_psxa, /*at_end=*/true);
    PropSheetExtArrayImpl *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_psxa, (PropSheetExtArrayImpl *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        PropSheetExtArrayImpl *nxt = nullptr;
        {
            tt::NoStop ns;
            nxt = list->retired_next;
            repush.held(nxt);
            list->retired_next = nullptr;
        }
        delete list;
        list = nxt;
    }
    repush.end();
}
pthread_mutex_t psxa_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<PropSheetExtArrayImpl *> psxa_live;

/* ---- DAD drag state ---- */
pthread_mutex_t dad_lock = PTHREAD_MUTEX_INITIALIZER;
HWND dad_hwnd = nullptr;

/* ---- Printer window registry ---- */
pthread_mutex_t printer_win_lock = PTHREAD_MUTEX_INITIALIZER;
struct PrinterWinEntry { wstr name; HWND hwnd; };
std::vector<PrinterWinEntry> printer_windows;

/* ---- Policy lookup table for SHRestricted ---- */
struct PolicyEntry { DWORD id; const char *subkey; const char *value; };
static const PolicyEntry kPolicies[] = {
    { 0x00000001 /* REST_NORUN */,                "Explorer", "NoRun" },
    { 0x00000002 /* REST_NOCLOSE */,              "Explorer", "NoClose" },
    { 0x00000004 /* REST_NOSAVESET */,            "Explorer", "NoSaveSettings" },
    { 0x00000008 /* REST_NOFILEMENU */,           "Explorer", "NoFileMenu" },
    { 0x00000010 /* REST_NOSETFOLDERS */,         "Explorer", "NoSetFolders" },
    { 0x00000020 /* REST_NOSETTASKBAR */,         "Explorer", "NoSetTaskbar" },
    { 0x00000040 /* REST_NODESKTOP */,            "Explorer", "NoDesktop" },
    { 0x00000080 /* REST_NOFIND */,               "Explorer", "NoFind" },
    { 0x00000100 /* REST_NODRIVES */,             "Explorer", "NoDrives" },
    { 0x00000200 /* REST_NODRIVEAUTORUN */,       "Explorer", "NoDriveAutoRun" },
    { 0x00000400 /* REST_NODRIVETYPEAUTORUN */,   "Explorer", "NoDriveTypeAutoRun" },
    { 0x00000800 /* REST_NONETHOOD */,            "Explorer", "NoNetHood" },
    { 0x00001000 /* REST_STARTBANNER */,          "Explorer", "NoStartBanner" },
    { 0x00002000 /* REST_RESTRICTRUN */,          "Explorer", "RestrictRun" },
    { 0x00004000 /* REST_NOPRINTERTABS */,        "Explorer", "NoPrinterTabs" },
    { 0x00008000 /* REST_NOPRINTERDELETE */,      "Explorer", "NoDeletePrinter" },
    { 0x00010000 /* REST_NOPRINTERADD */,         "Explorer", "NoAddPrinter" },
    { 0x00020000 /* REST_NOSTARTMENUSUBFOLDERS */,"Explorer", "NoStartMenuSubFolders" },
    { 0x00040000 /* REST_MYDOCSONNET */,          "Explorer", "MyDocsOnNet" },
    { 0x00080000 /* REST_NOEXITTODOS */,          "WinOldApp", "NoRealMode" },
    { 0x00100000 /* REST_ENFORCESHELLEXTSECURITY */,"Explorer", "EnforceShellExtensionSecurity" },
    { 0x00200000 /* REST_LINKRESOLVEIGNORELINKINFO */,"Explorer", "LinkResolveIgnoreLinkInfo" },
    { 0x00400000 /* REST_NOCOMMONGROUPS */,       "Explorer", "NoCommonGroups" },
    { 0x00800000 /* REST_SEPARATEDESKTOPPROCESS */,"Explorer", "SeparateProcess" },
    { 0x01000000 /* REST_NOWEB */,                "Explorer", "NoWeb" },
    { 0x02000000 /* REST_NOTRAYCONTEXTMENU */,    "Explorer", "NoTrayContextMenu" },
    { 0x04000000 /* REST_NOVIEWCONTEXTMENU */,    "Explorer", "NoViewContextMenu" },
    { 0x08000000 /* REST_NONETCONNECTDISCONNECT */,"Explorer", "NoNetConnectDisconnect" },
    { 0x10000000 /* REST_STARTMENULOGOFF */,      "Explorer", "StartMenuLogOff" },
    { 0x20000000 /* REST_NOSETTINGSASSIST */,     "Explorer", "NoSettingsAssist" },
    { 0x40000000 /* REST_NOINTERNETICON */,       "Explorer", "NoInternetIcon" },
    { 0x40000001 /* REST_NORECENTDOCSHISTORY */,  "Explorer", "NoRecentDocsHistory" },
    { 0x40000002 /* REST_NORECENTDOCSMENU */,     "Explorer", "NoRecentDocsMenu" },
    { 0x40000003 /* REST_NOACTIVEDESKTOP */,      "Explorer", "NoActiveDesktop" },
    { 0x40000007 /* REST_NOFOLDEROPTIONS */,      "Explorer", "NoFolderOptions" },
    { 0x40000021 /* REST_NOCONTROLPANEL */,       "Explorer", "NoControlPanel" },
    { 0x4000002F /* REST_NORUNASINSTALLPROMPT */, "Explorer", "NoRunasInstallPrompt" },
};

}   /* namespace */

/* ------------------------------------------------------------------ Icons, ImageLists, Overlays */

static WINAPI HANDLE tt_DuplicateIcon(HINSTANCE hInst, HANDLE hIcon)
{
    (void)hInst;
    if (!hIcon) { tt_set_last_error(1402 /* ERROR_INVALID_CURSOR_HANDLE */); return nullptr; }
    auto gii = TT_BUILTIN_FN("user32", GetIconInfo, BOOL, HANDLE, ICONINFO_u32 *);
    auto cii = TT_BUILTIN_FN("user32", CreateIconIndirect, HANDLE, ICONINFO_u32 *);
    auto del = TT_BUILTIN_FN("gdi32", DeleteObject, BOOL, HANDLE);
    if (!gii || !cii) { tt_set_last_error(1402 /* ERROR_INVALID_CURSOR_HANDLE */); return nullptr; }
    ICONINFO_u32 ii = {};
    if (!gii(hIcon, &ii)) { tt_set_last_error(1402 /* ERROR_INVALID_CURSOR_HANDLE */); return nullptr; }
    HANDLE dup = cii(&ii);
    if (del) {
        if (ii.hbmMask) del(ii.hbmMask);
        if (ii.hbmColor) del(ii.hbmColor);
    }
    return dup;
}

static pthread_mutex_t g_sh_img_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::u16string, int> g_sh_img_cache;

static WINAPI void tt_FreeIconList(HANDLE hIconList, int iIndex)
{
    (void)iIndex;
    pthread_mutex_lock(&g_sh_img_lock);
    if (!hIconList || g_sh_img_cache.size() > 0) g_sh_img_cache.clear();
    pthread_mutex_unlock(&g_sh_img_lock);
}

static WINAPI HANDLE tt_ExtractAssociatedIconExW(HINSTANCE hInst, WCHAR *lpIconPath, WORD *lpiIconIdx, WORD *lpiIconId)
{
    (void)hInst;
    if (!lpIconPath || !lpiIconIdx || !tt_mem_writable(lpiIconIdx, sizeof(WORD))) return nullptr;
    if (lpiIconId && !tt_mem_writable(lpiIconId, sizeof(WORD))) return nullptr;
    wstr path;
    if (!safe_read_w(lpIconPath, path, 260)) return nullptr;

    WORD idx = 0;
    if (!tt_peek_copy(&idx, lpiIconIdx, sizeof(idx))) return nullptr;
    auto get_sm = TT_BUILTIN_FN("user32", GetSystemMetrics, int, int);
    int sz = get_sm ? get_sm(11 /* SM_CXICON */) : 32;
    HANDLE hIcon = path.empty() ? nullptr : tt_shfileinfo_load_icon(path.c_str(), (int)idx, sz);
    if (!hIcon && !path.empty()) {
        auto fe = TT_BUILTIN_FN("shell32", FindExecutableW, HINSTANCE, const WCHAR *, const WCHAR *, WCHAR *);
        WCHAR exe[260] = { 0 };
        if (fe && (uintptr_t)fe(path.c_str(), nullptr, exe) > 32 && exe[0]) {
            hIcon = tt_shfileinfo_load_icon(exe, 0, sz);
            if (tt_mem_writable(lpIconPath, (tt_wcslen(exe) + 1) * sizeof(WCHAR))) {
                (void)tt_poke_copy(lpIconPath, exe, (tt_wcslen(exe) + 1) * sizeof(WCHAR));
            }
            WORD z = 0;
            (void)tt_poke_copy(lpiIconIdx, &z, sizeof(z));
        }
    }
    if (!hIcon) {
        if (lpiIconId) {
            tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */);
            return nullptr;
        }
        auto li = TT_BUILTIN_FN("user32", LoadIconW, HANDLE, HMODULE, const WCHAR *);
        auto ci = TT_BUILTIN_FN("user32", CopyImage, HANDLE, HANDLE, UINT, int, int, UINT);
        if (li && ci) hIcon = ci(li(nullptr, (const WCHAR *)(uintptr_t)32512 /* IDI_APPLICATION */), 1, sz, sz, 0);
        if (hIcon) {
            if (!path.empty()) {
                wstr sys_dir;
                if (auto gsd = TT_BUILTIN_FN("kernel32", GetSystemDirectoryW, UINT, WCHAR *, UINT)) {
                    WCHAR sbo[260];
                    UINT sn = gsd(sbo, 260);
                    if (sn > 0 && sn < 260) {
                        if (tt::try_str_reset_resize(sys_dir, sn)) memcpy(&sys_dir[0], sbo, (size_t)sn * sizeof(WCHAR));
                    } else if (sn >= 260) {
                        std::vector<WCHAR> dyn;
                        if (tt::try_vec_grow(dyn, sn)) {
                            dyn.resize(sn);
                            UINT sn2 = gsd(dyn.data(), sn);
                            if (sn2 > 0 && sn2 < sn && tt::try_str_reset_resize(sys_dir, sn2))
                                memcpy(&sys_dir[0], dyn.data(), (size_t)sn2 * sizeof(WCHAR));
                        }
                    }
                }
                /* Win10/Win11: fallback icons live in imageres.dll (shelllink.c:1354/1366) */
                static constexpr WCHAR k_imageres[] = { '\\','i','m','a','g','e','r','e','s','.','d','l','l',0 };
                static constexpr size_t k_imageres_len = 13;
                wstr fb;
                if (!sys_dir.empty()) {
                    size_t fb_len = 0;
                    if (tt::checked_add(sys_dir.size(), k_imageres_len, &fb_len) && tt::try_str_reset_resize(fb, fb_len)) {
                        memcpy(&fb[0], sys_dir.data(), sys_dir.size() * sizeof(WCHAR));
                        memcpy(&fb[sys_dir.size()], k_imageres, k_imageres_len * sizeof(WCHAR));
                    }
                } else {
                    fb = W(u"C:\\Windows\\System32\\imageres.dll");
                }
                /* lpIconPath has no caller-supplied size param (Win32 API contract: MAX_PATH buffer) */
                if (!fb.empty() && fb.size() < 260 && tt_mem_writable(lpIconPath, (fb.size() + 1) * sizeof(WCHAR)))
                    (void)tt_poke_copy(lpIconPath, fb.c_str(), (fb.size() + 1) * sizeof(WCHAR));
            }
            WORD z = 0;
            (void)tt_poke_copy(lpiIconIdx, &z, sizeof(z));
        }
    }
    if (lpiIconId) {
        WORD v = 0;
        if (tt_peek_copy(&v, lpiIconIdx, sizeof(v))) (void)tt_poke_copy(lpiIconId, &v, sizeof(v));
    }
    if (hIcon) tt_set_last_error(0);
    return hIcon;
}

static WINAPI HANDLE tt_ExtractAssociatedIconW(HINSTANCE hInst, WCHAR *lpIconPath, WORD *lpiIcon)
{
    return tt_ExtractAssociatedIconExW(hInst, lpIconPath, lpiIcon, nullptr);
}

static WINAPI HANDLE tt_ExtractAssociatedIconExA(HINSTANCE hInst, char *lpIconPath, WORD *lpiIconIdx, WORD *lpiIconId)
{
    if (!lpIconPath || !lpiIconIdx) return nullptr;
    std::string s;
    if (!safe_read_a(lpIconPath, s, 260)) return nullptr;
    WCHAR wbuf[260] = { 0 };
    wstr w = acp_to_w(s.c_str());
    size_t n = w.size() < 259 ? w.size() : 259;
    memcpy(wbuf, w.c_str(), n * sizeof(WCHAR));
    HANDLE h = tt_ExtractAssociatedIconExW(hInst, wbuf, lpiIconIdx, lpiIconId);
    if (h && tt_mem_writable(lpIconPath, 260)) {
        char abuf[260] = {};
        if (w_to_acp(wbuf, abuf, sizeof(abuf))) {
            abuf[sizeof(abuf) - 1] = '\0';
            (void)tt_poke_copy(lpIconPath, abuf, strlen(abuf) + 1);
        }
    }
    return h;
}

static WINAPI HANDLE tt_ExtractAssociatedIconA(HINSTANCE hInst, char *lpIconPath, WORD *lpiIcon)
{
    return tt_ExtractAssociatedIconExA(hInst, lpIconPath, lpiIcon, nullptr);
}

static WINAPI HRESULT tt_SHDefExtractIconW(const WCHAR *pszIconFile, int iIndex, UINT uFlags,
                                           HANDLE *phiconLarge, HANDLE *phiconSmall, UINT nIconSize)
{
    (void)uFlags;
    if (!pszIconFile) return E_INVALIDARG;
    wstr path;
    if (!safe_read_w(pszIconFile, path) || path.empty()) return E_INVALIDARG;
    if ((phiconLarge && !tt_mem_writable(phiconLarge, sizeof(*phiconLarge))) ||
        (phiconSmall && !tt_mem_writable(phiconSmall, sizeof(*phiconSmall))))
        return E_INVALIDARG;
    if ((phiconLarge && !tt::com_clear(phiconLarge)) ||
        (phiconSmall && !tt::com_clear(phiconSmall)))
        return E_INVALIDARG;

    int szL = (int)(nIconSize & 0xFFFFu), szS = (int)(nIconSize >> 16);
    if (!szL) szL = 32;
    if (!szS) szS = 16;
    HANDLE hL = phiconLarge ? tt_shfileinfo_load_icon(path.c_str(), iIndex, szL) : nullptr;
    HANDLE hS = phiconSmall ? tt_shfileinfo_load_icon(path.c_str(), iIndex, szS) : nullptr;
    auto destroy_pair = [&]() {
        if (auto di = TT_BUILTIN_FN("user32", DestroyIcon, BOOL, HANDLE)) {
            if (hL) di(hL);
            if (hS) di(hS);
        }
    };
    if (phiconLarge && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(phiconLarge), hL)) {
        destroy_pair();
        return E_POINTER;
    }
    if (phiconSmall && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(phiconSmall), hS)) {
        if (phiconLarge) (void)tt::com_clear(phiconLarge);
        destroy_pair();
        return E_POINTER;
    }
    if ((phiconLarge && !hL) && (phiconSmall && !hS)) return E_FAIL;
    if (phiconLarge && !phiconSmall && !hL) return E_FAIL;
    if (!phiconLarge && phiconSmall && !hS) return E_FAIL;
    return S_OK;
}

static WINAPI HRESULT tt_SHDefExtractIconA(const char *pszIconFile, int iIndex, UINT uFlags,
                                           HANDLE *phiconLarge, HANDLE *phiconSmall, UINT nIconSize)
{
    if (!pszIconFile) return E_INVALIDARG;
    std::string s;
    if (!safe_read_a(pszIconFile, s)) return E_INVALIDARG;
    wstr w = acp_to_w(s.c_str());
    return tt_SHDefExtractIconW(w.c_str(), iIndex, uFlags, phiconLarge, phiconSmall, nIconSize);
}

static WINAPI HRESULT tt_SHCreateFileExtractIconW(const WCHAR *pszFile, DWORD dwFileAttributes, const GUID *riid, void **ppv)
{
    (void)dwFileAttributes;
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!pszFile || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    wstr path;
    if (!safe_read_w(pszFile, path)) return E_INVALIDARG;
    auto *ei = new (std::nothrow) FileExtractIconImpl(path);
    if (!ei) return E_OUTOFMEMORY;
    HRESULT hr = ei->QueryInterface(giid, ppv);
    ei->Release();
    if (hr == S_OK) tt_set_last_error(0);
    return hr;
}

static WINAPI BOOL tt_Shell_GetImageLists(void **phiml, void **phimlSmall)
{
    if (phiml && !tt_mem_writable(phiml, sizeof(*phiml))) return FALSE;
    if (phimlSmall && !tt_mem_writable(phimlSmall, sizeof(*phimlSmall))) return FALSE;
    void *large = nullptr, *small = nullptr;
    tt_shfileinfo_get_image_lists(phiml ? &large : nullptr, phimlSmall ? &small : nullptr);
    if (phiml && !tt::com_poke_ptr_ms(phiml, large)) return FALSE;
    if (phimlSmall && !tt::com_poke_ptr_ms(phimlSmall, small)) return FALSE;
    return TRUE;
}

/* FileIconInit (ordinal 660): builds the system image lists. fRestoreCache asks Windows to reload its on-disk icon
 * cache, which this process-local cache does not have */
static WINAPI BOOL tt_FileIconInit(BOOL fRestoreCache)
{
    (void)fRestoreCache;
    void *large = nullptr, *small = nullptr;
    tt_shfileinfo_get_image_lists(&large, &small);
    return large && small;
}

static WINAPI HRESULT tt_SHGetImageList(int iImageList, const GUID *riid, void **ppvObj)
{
    if (!tt::com_clear(ppvObj)) return E_POINTER;
    GUID giid{};
    if (!tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    void *himl = get_system_himl(iImageList);
    if (!himl) return E_INVALIDARG;
    if (auto qi = TT_BUILTIN_FN("comctl32", HIMAGELIST_QueryInterface, HRESULT, void *, const GUID *, void **)) {
        void *res = nullptr;
        HRESULT hr = qi(himl, &giid, &res);
        if (hr >= 0 && res) return tt::com_publish_guest_owned(ppvObj, res);
        return hr;
    }
    auto *obj = ImageListComImpl::create(himl);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(giid, ppvObj);
    obj->Release();
    return hr;
}

static WINAPI int tt_Shell_GetCachedImageIndexW(const WCHAR *pwszIconPath, int iIconIndex, UINT uIconFlags)
{
    (void)uIconFlags;
    if (!pwszIconPath) return -1;
    wstr p;
    if (!safe_read_w(pwszIconPath, p)) return -1;
    return tt_shfileinfo_cached_index(p.c_str(), iIconIndex);
}

static WINAPI int tt_Shell_GetCachedImageIndexA(const char *pszIconPath, int iIconIndex, UINT uIconFlags)
{
    if (!pszIconPath) return -1;
    std::string s;
    if (!safe_read_a(pszIconPath, s)) return -1;
    wstr w = acp_to_w(s.c_str());
    return tt_Shell_GetCachedImageIndexW(w.c_str(), iIconIndex, uIconFlags);
}

static WINAPI int tt_Shell_GetCachedImageIndex(const WCHAR *pwszIconPath, int iIconIndex, UINT uIconFlags)
{
    return tt_Shell_GetCachedImageIndexW(pwszIconPath, iIconIndex, uIconFlags);
}

static WINAPI int tt_SHMapPIDLToSystemImageListIndex(tt::IUnknown *pshf, const void *pidl, int *piIndexSel)
{
    (void)pshf;
    if (piIndexSel) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(piIndexSel), (uint32_t)-1);
    if (!pidl) return -1;
    wstr path = tt_pidl_to_path(pidl);
    if (path.empty()) return tt_shfileinfo_cached_index(W(u""), 0);
    int idx = tt_shfileinfo_cached_index(path.c_str(), 0);
    if (piIndexSel) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(piIndexSel), (uint32_t)idx);
    return idx;
}

static WINAPI int tt_SHGetIconOverlayIndexW(const WCHAR *pszIconPath, int iIconIndex)
{
    /* MSDN: when pszIconPath is NULL, special IDO_SHGIOI_* constants select built-in shell overlays. */
    if (!pszIconPath) {
        switch ((uint32_t)iIconIndex) {
        case 0x0FFFFFFFu /* IDO_SHGIOI_SHARE */:    return 1;
        case 0x0FFFFFFEu /* IDO_SHGIOI_LINK */:     return 2;
        case 0x0FFFFFFDu /* IDO_SHGIOI_SLOWFILE */: return 3;
        case 0x0FFFFFFCu /* IDO_SHGIOI_DEFAULT */:  return 4;
        default: return -1;
        }
    }
    wstr path;
    if (!safe_read_w(pszIconPath, path, 4096) || path.empty()) return -1;
    return -1; /* no custom overlay registered for this icon path */
}

static WINAPI int tt_SHGetIconOverlayIndexA(const char *pszIconPath, int iIconIndex)
{
    if (!pszIconPath) return tt_SHGetIconOverlayIndexW(nullptr, iIconIndex);
    std::string s;
    if (!safe_read_a(pszIconPath, s, 4096) || s.empty()) return -1;
    wstr w = acp_to_w(s.c_str());
    return tt_SHGetIconOverlayIndexW(w.c_str(), iIconIndex);
}

static WINAPI HRESULT tt_SHLoadNonloadedIconOverlayIdentifiers() { return S_OK; }

static WINAPI void tt_SHUpdateImageW(const WCHAR *pszHashItem, int iIndex, UINT uFlags, int iImageIndex)
{
    tt_set_last_error(0);
    size_t len = 0, bytes = 0;
    if (!pszHashItem || !tt_peek_len(pszHashItem, &len) || len == 0 ||
        !tt::checked_mul(len, sizeof(WCHAR), &bytes)) return;
    char suffix[48];
    int slen = snprintf(suffix, sizeof(suffix), "|%d|%u", iIndex, uFlags);
    if (slen < 0 || (size_t)slen >= sizeof(suffix)) return;
    size_t total = 0;
    if (!tt::checked_add(len, (size_t)slen, &total)) return;
    std::u16string key;
    if (!tt::try_str_reset_resize(key, total)) return;
    if (!tt_peek_copy(&key[0], pszHashItem, bytes)) return;
    for (int i = 0; i < slen; i++) key[len + (size_t)i] = (char16_t)(unsigned char)suffix[i];
    {
        tt::SysvScopedLock lk(g_sh_img_lock);
        auto it = g_sh_img_cache.find(key);
        if (it != g_sh_img_cache.end()) {
            it->second = iImageIndex;
        } else {
            if (!tt::try_hash_insert_probe(g_sh_img_cache)) return;
            g_sh_img_cache.emplace(std::move(key), iImageIndex);
        }
    }
    auto notify = (void (WINAPI *)(LONG, UINT, const void *, const void *))TT_CACHED_BUILTIN("shell32", "SHChangeNotify");
    if (notify) {
#pragma pack(push, 1)
        struct { WORD cb; DWORD dwItem1; DWORD dwItem2; WORD cbZero; } idlist = { 10, (DWORD)iImageIndex, 0, 0 };
#pragma pack(pop)
        notify(0x00008000L /* SHCNE_UPDATEIMAGE */, 0x0000u /* SHCNF_IDLIST */, &idlist, nullptr);
    }
}
static WINAPI void tt_SHUpdateImageA(const char *pszHashItem, int iIndex, UINT uFlags, int iImageIndex)
{
    tt_set_last_error(0);
    std::string s;
    if (!tt_peek_guest_astr(pszHashItem, s) || s.empty()) return;
    WCHAR *w = tt_acp2w(s.c_str(), -1);
    if (!w) return;
    tt_SHUpdateImageW(w, iIndex, uFlags, iImageIndex);
    free(w);
}
static WINAPI int tt_SHHandleUpdateImage(const void *pidlExtra)
{
    WORD cb = 0;
    if (!pidlExtra || !tt_peek_copy(&cb, pidlExtra, sizeof(cb))) return -1;
    if (cb < 10 || !tt_mem_readable(pidlExtra, cb)) return -1;
    /* SHChangeDWORDAsIDList layout: WORD cb, DWORD dwItem1 (icon index), DWORD dwItem2 */
    int idx = -1;
    if (!tt_peek_copy(&idx, (const uint8_t *)pidlExtra + 2, sizeof(idx))) return -1;
    return idx;
}

static WINAPI DWORD tt_ExtractVersionResource16W(const WCHAR *s, HANDLE *h)
{
    (void)s;
    if (h) (void)tt::com_clear(h);
    return 0; /* 16-bit NE resources not supported on 32/64-bit Windows */
}

/* ------------------------------------------------------------------ DAD_* & SHDoDragDrop */

static WINAPI TT_NOSP BOOL tt_DAD_SetDragImage(void *him, POINT_u32 *pptOffset)
{
    if (!him || him == (void *)(intptr_t)-1) {
        if (auto fn = TT_BUILTIN_FN("comctl32", ImageList_EndDrag, void)) fn();
        return TRUE;
    }
    POINT_u32 pt{};
    if (pptOffset && !tt_peek_copy(&pt, pptOffset, sizeof(pt))) pt = {};
    if (auto fn = TT_BUILTIN_FN("comctl32", ImageList_BeginDrag, BOOL, void *, int, int, int))
        fn(him, 0, pt.x, pt.y);
    return TRUE;
}

static WINAPI BOOL tt_DAD_DragEnterEx(HWND hwndTarget, POINT_u32 ptStart)
{
    {
        tt::ScopedLock l(dad_lock);
        dad_hwnd = hwndTarget;
    }
    if (auto fn = TT_BUILTIN_FN("comctl32", ImageList_DragEnter, BOOL, HWND, int, int))
        fn(hwndTarget, ptStart.x, ptStart.y);
    return TRUE;
}

static WINAPI BOOL tt_DAD_DragMove(POINT_u32 pt)
{
    auto fn = TT_BUILTIN_FN("comctl32", ImageList_DragMove, BOOL, int, int);
    return fn ? fn(pt.x, pt.y) : FALSE;
}

static WINAPI BOOL tt_DAD_DragLeave()
{
    HWND h = nullptr;
    {
        tt::ScopedLock l(dad_lock);
        h = dad_hwnd;
        dad_hwnd = nullptr;
    }
    auto fn = TT_BUILTIN_FN("comctl32", ImageList_DragLeave, BOOL, HWND);
    return fn ? fn(h) : FALSE;
}

static WINAPI BOOL tt_DAD_ShowDragImage(BOOL fShow)
{
    if (auto fn = TT_BUILTIN_FN("comctl32", ImageList_DragShowNolock, BOOL, BOOL))
        fn(fShow);
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_DAD_AutoScroll(HWND hwnd, AUTO_SCROLL_DATA_u32 *pad, const POINT_u32 *pptNow)
{
    AUTO_SCROLL_DATA_u32 asd{};
    POINT_u32 pt{};
    if (!hwnd || !pad || !pptNow || !tt_mem_writable(pad, sizeof(asd)) ||
        !tt_peek_copy(&asd, pad, sizeof(asd)) || !tt_peek_copy(&pt, pptNow, sizeof(pt)))
        return FALSE;
    auto gtc = TT_BUILTIN_FN("kernel32", GetTickCount, DWORD);
    DWORD now = gtc ? gtc() : 0;
    int idx = asd.iNextSample % 3;
    if (idx < 0) idx = 0;
    asd.pts[idx] = pt;
    asd.dwTimes[idx] = now;
    asd.iNextSample = (idx + 1) % 3;
    if (asd.iNextSample == 0) asd.bFull = TRUE;
    if (!asd.bFull || (now - asd.dwLastScroll) < 50) {
        (void)tt_poke_copy(pad, &asd, sizeof(asd));
        return FALSE;
    }

    auto gcr = TT_BUILTIN_FN("user32", GetClientRect, BOOL, HWND, RECT_u32 *);
    auto sm  = TT_BUILTIN_FN("user32", SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM);
    if (!gcr || !sm) {
        (void)tt_poke_copy(pad, &asd, sizeof(asd));
        return FALSE;
    }
    RECT_u32 rc = {};
    if (!gcr(hwnd, &rc)) {
        (void)tt_poke_copy(pad, &asd, sizeof(asd));
        return FALSE;
    }
    const LONG margin = 16;
    bool scrolled = false;
    if (pt.y < rc.top + margin) { sm(hwnd, 0x0115 /* WM_VSCROLL */, 0 /* SB_LINEUP */, 0); scrolled = true; }
    else if (pt.y > rc.bottom - margin) { sm(hwnd, 0x0115, 1 /* SB_LINEDOWN */, 0); scrolled = true; }
    if (pt.x < rc.left + margin) { sm(hwnd, 0x0114 /* WM_HSCROLL */, 0 /* SB_LINELEFT */, 0); scrolled = true; }
    else if (pt.x > rc.right - margin) { sm(hwnd, 0x0114, 1 /* SB_LINERIGHT */, 0); scrolled = true; }
    if (scrolled) asd.dwLastScroll = now;
    if (!tt_poke_copy(pad, &asd, sizeof(asd))) return FALSE;
    return scrolled ? TRUE : FALSE;
}

static WINAPI HRESULT tt_SHDoDragDrop(HWND hwnd, tt::IUnknown *dtobj, IDropSource_u32 *dsrc, DWORD dwEffect, DWORD *pdwEffect)
{
    (void)hwnd;
    if (!dtobj || !pdwEffect || !tt_mem_writable(pdwEffect, sizeof(*pdwEffect))) return E_INVALIDARG;
    IDropSource_u32 *owned = nullptr;
    if (!dsrc) {
        owned = new (std::nothrow) DefaultDropSource();
        if (!owned) return E_OUTOFMEMORY;
        dsrc = owned;
    }
    auto ddd = TT_BUILTIN_FN("ole32", DoDragDrop, HRESULT, tt::IUnknown *, IDropSource_u32 *, DWORD, DWORD *);
    HRESULT hr;
    {
        tt::UnwindUndo undo_owned(owned, [](void *x) { if (x) static_cast<IDropSource_u32 *>(x)->Release(); });
        hr = ddd ? ddd(dtobj, dsrc, dwEffect, pdwEffect) : E_NOTIMPL;
        undo_owned.end();
    }
    if (owned) owned->Release();
    return hr;
}

/* ------------------------------------------------------------------ Menus, Context Menus, Views */

static UINT merge_menus_impl(HANDLE hmDst, HANDLE hmSrc, UINT uInsert, UINT uIDAdjust, UINT uIDAdjustMax, ULONG uFlags)
{
    if (!hmDst || !hmSrc) return uIDAdjust;
    auto gmic = TT_BUILTIN_FN("user32", GetMenuItemCount, int, HANDLE);
    auto gmii = TT_BUILTIN_FN("user32", GetMenuItemInfoW, BOOL, HANDLE, UINT, BOOL, MENUITEMINFOW_u32 *);
    auto imi  = TT_BUILTIN_FN("user32", InsertMenuItemW, BOOL, HANDLE, UINT, BOOL, const MENUITEMINFOW_u32 *);
    auto cpm  = TT_BUILTIN_FN("user32", CreatePopupMenu, HANDLE);
    auto dm   = TT_BUILTIN_FN("user32", DestroyMenu, BOOL, HANDLE);
    if (!gmic || !gmii || !imi) return uIDAdjust;

    struct MergeFrame {
        HANDLE dst, src;
        UINT uInsert;
        ULONG uFlags;
        bool pop_active;
    };
    std::vector<MergeFrame> stk;
    std::unordered_set<HANDLE> active;
    if (!tt::try_vec_grow(stk, stk.size() + 1)) return uIDAdjust;
    stk.push_back({ hmDst, hmSrc, uInsert, uFlags, false });

    UINT max_id = uIDAdjust;
    std::vector<MergeFrame> sub_work;
    while (!stk.empty()) {
        MergeFrame f = stk.back();
        stk.pop_back();
        if (f.pop_active) {
            if (f.src != hmDst) active.erase(f.src);
            continue;
        }
        if (active.find(f.src) != active.end()) continue;
        int src_count = gmic(f.src);
        if (src_count <= 0) continue;
        int dst_count = gmic(f.dst);
        if (dst_count < 0) continue;
        if (!tt::try_vec_grow(stk, stk.size() + 1) || !tt::try_hash_insert_probe(active)) continue;
        active.insert(f.src);
        if (f.dst == hmDst && hmDst != hmSrc && active.find(hmDst) == active.end()) {
            if (!tt::try_hash_insert_probe(active)) { active.erase(f.src); continue; }
            active.insert(hmDst);
        }
        stk.push_back({ nullptr, f.src, 0, 0, true });
        UINT pos = f.uInsert;
        if (pos > (UINT)dst_count) pos = (UINT)dst_count;

        if ((f.uFlags & 0x0001 /* MM_ADDSEPARATOR */) && dst_count > 0 && pos > 0) {
            MENUITEMINFOW_u32 sep = {};
            sep.cbSize = sizeof(sep);
            sep.fMask = 0x0100 /* MIIM_FTYPE */;
            sep.fType = 0x0800 /* MFT_SEPARATOR */;
            if (imi(f.dst, pos, TRUE, &sep)) pos++;
        }

        sub_work.clear();
        for (int i = 0; i < src_count; i++) {
            WCHAR text[256] = { 0 };
            MENUITEMINFOW_u32 mii = {};
            mii.cbSize = sizeof(mii);
            mii.fMask = 0x0001 /* MIIM_STATE */ | 0x0002 /* MIIM_ID */ | 0x0004 /* MIIM_SUBMENU */ |
                        0x0010 /* MIIM_TYPE */ | 0x0020 /* MIIM_DATA */;
            mii.dwTypeData = text;
            mii.cch = 256;
            if (!gmii(f.src, (UINT)i, TRUE, &mii)) continue;

            HANDLE orig_sub = mii.hSubMenu;
            HANDLE sub_copy = nullptr;
            if (orig_sub && cpm) {
                sub_copy = cpm();
                if (sub_copy) mii.hSubMenu = sub_copy;
            }
            if (!(mii.fType & 0x0800 /* MFT_SEPARATOR */) && !mii.hSubMenu) {
                /* Windows wraps UINT addition (uIDAdjust == -1) and includes uIDAdjustMax */
                UINT new_id = mii.wID + uIDAdjust;
                if (new_id > uIDAdjustMax) continue;
                mii.wID = new_id;
                if (new_id < UINT32_MAX && new_id + 1 > max_id) max_id = new_id + 1;
            }
            if (imi(f.dst, pos, TRUE, &mii)) {
                pos++;
                if (sub_copy && orig_sub && active.find(orig_sub) == active.end()) {
                    if (tt::try_vec_grow(sub_work, sub_work.size() + 1)) {
                        sub_work.push_back({ sub_copy, orig_sub, 0, f.uFlags & ~0x0001u, false });
                    }
                }
            } else if (sub_copy && dm) {
                dm(sub_copy);
            }
        }
        if (!sub_work.empty() && tt::try_vec_grow(stk, stk.size() + sub_work.size())) {
            for (size_t k = sub_work.size(); k-- > 0; ) stk.push_back(sub_work[k]);
        }
    }
    return max_id;
}

static WINAPI UINT tt_Shell_MergeMenus(HANDLE hmDst, HANDLE hmSrc, UINT uInsert, UINT uIDAdjust, UINT uIDAdjustMax, ULONG uFlags)
{
    return merge_menus_impl(hmDst, hmSrc, uInsert, uIDAdjust, uIDAdjustMax, uFlags);
}

static WINAPI void *tt_SHFind_InitMenuPopup(HANDLE hmenu, HWND hwndOwner, UINT idCmdFirst, UINT idCmdLast)
{
    auto is_menu = TT_BUILTIN_FN("user32", IsMenu, BOOL, HANDLE);
    auto is_win = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
    if (!hmenu || (is_menu && !is_menu(hmenu)) || (hwndOwner && is_win && !is_win(hwndOwner)) || idCmdFirst > idCmdLast) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return nullptr; /* no Find submenu context handler registered */
}

static WINAPI HRESULT tt_SHCreateShellFolderView(const SFV_CREATE_u32 *pcsfv, IShellView_u32 **ppsv)
{
    if (!tt::com_clear(ppsv)) return E_POINTER;
    SFV_CREATE_u32 in{};
    if (!pcsfv || !tt_peek_copy(&in, pcsfv, sizeof(in)) || in.cbSize != sizeof(SFV_CREATE_u32))
        return E_INVALIDARG;
    tt::IUnknown *pshf = in.pshf;
    if (!pshf || !tt_probe_com_iface(pshf, 3, true)) return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
    ShellFolderViewImpl *v = ShellFolderViewImpl::create(pshf);
    return tt::com_publish_owned(ppsv, static_cast<IShellView_u32 *>(v), v);
}

static WINAPI HRESULT tt_SHCreateShellFolderViewEx(CSFV_u32 *pcsfv, IShellView_u32 **ppsv)
{
    if (!tt::com_clear(ppsv)) return E_POINTER;
    CSFV_u32 in{};
    if (!pcsfv || !tt_peek_copy(&in, pcsfv, sizeof(in)) || (in.cbSize != 0 && in.cbSize < sizeof(CSFV_u32)))
        return E_INVALIDARG;
    tt::IUnknown *pshf = in.pshf;
    if (!pshf || !tt_probe_com_iface(pshf, 3, true)) return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
    ShellFolderViewImpl *v = ShellFolderViewImpl::create(pshf);
    return tt::com_publish_owned(ppsv, static_cast<IShellView_u32 *>(v), v);
}

static WINAPI LRESULT tt_SHShellFolderView_Message(HWND hwndCabinet, UINT uMessage, LPARAM lParam)
{
    if (!hwndCabinet || !tt_window_get(hwndCabinet)) return 0;
    auto sm = TT_BUILTIN_FN("user32", SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM);
    return sm ? sm(hwndCabinet, 0x0400 + 1 /* SFVM relay */, (WPARAM)uMessage, lParam) : 0;
}

static WINAPI HRESULT tt_SHLimitInputEdit(HWND hwndEdit, tt::IUnknown *psf)
{
    if (!hwndEdit || !tt_window_get(hwndEdit) || !psf) return E_FAIL;
    return S_OK;
}

/* ------------------------------------------------------------------ PropSheetExtArray */

/* SHCreatePropSheetExtArrayEx: a handler is given the data object through IShellExtInit::Initialize with the type's
 * key, as Windows; one that does not take it is dropped */
static void close_hkey_undo(void *x)
{
    if (!x) return;
    if (auto rc = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY)) rc((HKEY)x);
}

static bool init_prop_sheet_ext(IShellPropSheetExt_u32 *ext, tt::IUnknown *pdtobj, HKEY progid)
{
    if (!tt_probe_com_slots(ext, { 0 }, false)) return false;
    IShellExtInit_u32 *init = nullptr;
    GUID iid_sei = IID_IShellExtInit_u32;
    HRESULT qhr;
    { tt::AppCall app; qhr = ext->QueryInterface(iid_sei, (void **)&init); }
    if (qhr != S_OK || !init) return false;
    if (!tt_probe_com_slots(init, { 3 }, false)) {
        tt::com_release_safe(init);
        return false;
    }
    HRESULT hr;
    {
        tt::UnwindUndo undo_init(init, [](void *x) { tt::com_release_safe(static_cast<IShellExtInit_u32 *>(x)); });
        { tt::AppCall app; hr = init->Initialize(nullptr, pdtobj, progid); }
        undo_init.end();
    }
    tt::com_release_safe(init);
    return hr >= 0;
}

static WINAPI HANDLE tt_SHCreatePropSheetExtArrayEx(HKEY hKey, const WCHAR *pszSubKey, UINT max_iface, tt::IUnknown *pdtobj)
{
    if (!hKey || !pszSubKey || !max_iface) return nullptr;
    if (pdtobj && !tt_mem_readable(pdtobj, sizeof(void *))) return nullptr;
    auto reg_open  = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    auto reg_qval  = TT_BUILTIN_FN("advapi32", RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    auto reg_close = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    auto clsid_str = TT_BUILTIN_FN("ole32", CLSIDFromString, HRESULT, const WCHAR *, GUID *);
    auto co_create = TT_BUILTIN_FN("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    if (!reg_open || !reg_qval || !reg_close) return nullptr;
    HKEY hk = nullptr;
    HKEY progid = nullptr;
    {
        wstr sub;
        if (!safe_read_w(pszSubKey, sub)) return nullptr;
        HKEY probe = nullptr;
        if (reg_open(hKey, (const WCHAR *)u"", 0, 0x20019 /* KEY_READ */, &probe) != 0 || !probe)
            return nullptr;
        reg_close(probe);
        if (clsid_str && co_create) {
            wstr handlers_key = sub + W(u"\\shellex\\PropertySheetHandlers");
            if (reg_open(hKey, handlers_key.c_str(), 0, 0x20019 /* KEY_READ */, &hk) != 0) hk = nullptr;
            if (hk && pdtobj && reg_open(hKey, sub.c_str(), 0, 0x20019 /* KEY_READ */, &progid) != 0) progid = nullptr;
        }
    }
    auto *arr = new (std::nothrow) PropSheetExtArrayImpl();
    if (!arr) {
        if (progid) reg_close(progid);
        if (hk) reg_close(hk);
        return nullptr;
    }
    auto register_arr = [&](PropSheetExtArrayImpl *a) -> HANDLE {
        tt::SysvScopedLock l(psxa_lock);
        if (psxa_live.find(a) == psxa_live.end() && !tt::try_hash_insert_probe(psxa_live)) {
            l.unlock();
            PropSheetExtArrayImpl::unpin_unwind(a);
            return nullptr;
        }
        psxa_live.insert(a);
        return (HANDLE)a;
    };
    if (!hk) return register_arr(arr);
    {
        tt::BoxVec<GUID> clsids;
        {
            std::vector<std::u16string> names;
            LONG lerr = tt_reg_list_keys(hk, names);
            if (lerr == 0 && clsids.v) {
                for (auto &nm : names) {
                    if (nm.find(u'\0') != std::u16string::npos) continue;
                    GUID clsid = {};
                    bool got_guid = (clsid_str((const WCHAR *)nm.c_str(), &clsid) == S_OK);
                    if (!got_guid) {
                        HKEY subk = nullptr;
                        if (reg_open(hk, (const WCHAR *)nm.c_str(), 0, 0x20019, &subk) == 0 && subk) {
                            WCHAR val[128] = { 0 };
                            DWORD vbytes = sizeof(val) - sizeof(WCHAR), type = 0;
                            if (reg_qval(subk, nullptr, nullptr, &type, (BYTE *)val, &vbytes) == 0 && (type == 1 || type == 2))
                                got_guid = (clsid_str(val, &clsid) == S_OK);
                            reg_close(subk);
                        }
                    }
                    if (got_guid) clsids.v->push_back(clsid);
                }
            }
            reg_close(hk);
            hk = nullptr;
        }
        tt::UnwindUndo undo_arr(arr, PropSheetExtArrayImpl::unpin_unwind, /*at_end=*/true);
        tt::UnwindUndo undo_progid(progid, close_hkey_undo);
        if (clsids.v) {
            for (const GUID &clsid : *clsids.v) {
                if (arr->handlers.size() >= max_iface) break;
                IShellPropSheetExt_u32 *ext = nullptr;
                GUID iid_pse = IID_IShellPropSheetExt_u32;
                if (co_create(&clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &iid_pse, (void **)&ext) == S_OK && ext) {
                    bool keep = true;
                    if (pdtobj) {
                        tt::UnwindUndo undo_ext(ext, [](void *x) { tt::com_release_safe(static_cast<IShellPropSheetExt_u32 *>(x)); });
                        keep = init_prop_sheet_ext(ext, pdtobj, progid);
                        undo_ext.end();
                    }
                    if (!keep) tt::com_release_safe(ext);
                    else arr->handlers.push_back(ext);
                }
            }
        }
        undo_progid.end();
        undo_arr.end();
    }
    if (progid) reg_close(progid);
    return register_arr(arr);
}

static WINAPI HANDLE tt_SHCreatePropSheetExtArray(HKEY hKey, const WCHAR *pszSubKey, UINT max_iface)
{
    return tt_SHCreatePropSheetExtArrayEx(hKey, pszSubKey, max_iface, nullptr);
}

static WINAPI UINT tt_SHAddFromPropSheetExtArray(HANDLE hpsxa, void *lpfnAddPage, LPARAM lParam)
{
    if (!hpsxa || !lpfnAddPage) return 0;
    PropSheetExtArrayImpl *arr = nullptr;
    tt::UnwindUndo undo_arr((void *)nullptr, PropSheetExtArrayImpl::unpin_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(psxa_lock);
        auto *cand = (PropSheetExtArrayImpl *)hpsxa;
        if (psxa_live.find(cand) == psxa_live.end()) return 0;
        arr = cand;
        arr->pin();
        undo_arr.held(arr);
    }
    UINT added = 0;
    for (auto *ext : arr->handlers) {
        if (ext && tt_probe_com_slots(ext, { 3 }, false)) {
            HRESULT hr;
            { tt::AppCall app; hr = ext->AddPages(lpfnAddPage, lParam); }
            if (hr >= 0) added++;
        }
    }
    arr->unpin(&undo_arr);
    return added;
}

static WINAPI UINT tt_SHReplaceFromPropSheetExtArray(HANDLE hpsxa, UINT uPageID, void *lpfnReplaceWith, LPARAM lParam)
{
    if (!hpsxa || !lpfnReplaceWith) return 0;
    PropSheetExtArrayImpl *arr = nullptr;
    tt::UnwindUndo undo_arr((void *)nullptr, PropSheetExtArrayImpl::unpin_unwind, /*at_end=*/true);
    {
        tt::SysvScopedLock l(psxa_lock);
        auto *cand = (PropSheetExtArrayImpl *)hpsxa;
        if (psxa_live.find(cand) == psxa_live.end()) return 0;
        arr = cand;
        arr->pin();
        undo_arr.held(arr);
    }
    UINT count = 0;
    for (auto *ext : arr->handlers) {
        if (ext && tt_probe_com_slots(ext, { 4 }, false)) {
            HRESULT hr;
            { tt::AppCall app; hr = ext->ReplacePage(uPageID, lpfnReplaceWith, lParam); }
            if (hr >= 0) count++;
        }
    }
    arr->unpin(&undo_arr);
    return count;
}

static WINAPI void tt_SHDestroyPropSheetExtArray(HANDLE hpsxa)
{
    if (!hpsxa) return;
    PropSheetExtArrayImpl *arr = nullptr;
    {
        tt::SysvScopedLock l(psxa_lock);
        auto it = psxa_live.find((PropSheetExtArrayImpl *)hpsxa);
        if (it == psxa_live.end()) return;
        arr = *it;
        psxa_live.erase(it);
    }
    arr->unpin();
}

/* ------------------------------------------------------------------ SHAssocEnumHandlers* */

static WINAPI HRESULT tt_SHAssocEnumHandlers(const WCHAR *pszExtra, int afFilter, IEnumAssocHandlers_u32 **ppEnumHandler)
{
    (void)afFilter;
    if (!tt::com_clear(ppEnumHandler)) return E_POINTER;
    if (!pszExtra) return E_INVALIDARG;
    wstr ext;
    if (!safe_read_w(pszExtra, ext)) return E_INVALIDARG;

    std::vector<IAssocHandler_u32 *> found;
    auto aqs = TT_BUILTIN_FN("shlwapi", AssocQueryStringW, HRESULT, DWORD, DWORD, const WCHAR *, const WCHAR *, WCHAR *, DWORD *);
    if (aqs && !ext.empty()) {
        auto query_assoc = [&](DWORD str_id, wstr &out) -> bool {
            out.clear();
            WCHAR sbo[520] = { 0 };
            DWORD cap = 520;
            HRESULT hr = aqs(0, str_id, ext.c_str(), (const WCHAR *)u"open", sbo, &cap);
            if (hr == S_OK && sbo[0]) {
                size_t n = tt_wcslen(sbo);
                if (!tt::try_str_reset_resize(out, n)) return false;
                memcpy(&out[0], sbo, n * sizeof(WCHAR));
                return true;
            }
            if ((hr == (HRESULT)0x80004003u /* E_POINTER */ ||
                 hr == (HRESULT)0x8007007Au /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */) && cap > 520) {
                std::vector<WCHAR> dyn;
                if (!tt::try_vec_grow(dyn, cap)) return false;
                dyn.resize(cap, 0);
                DWORD cap2 = cap;
                if (aqs(0, str_id, ext.c_str(), (const WCHAR *)u"open", dyn.data(), &cap2) == S_OK && dyn[0]) {
                    dyn.back() = 0;
                    size_t n = tt_wcslen(dyn.data());
                    if (!tt::try_str_reset_resize(out, n)) return false;
                    memcpy(&out[0], dyn.data(), n * sizeof(WCHAR));
                    return true;
                }
            }
            return false;
        };
        wstr exe, friendly;
        if (query_assoc(2 /* ASSOCSTR_EXECUTABLE */, exe) && !exe.empty()) {
            query_assoc(4 /* ASSOCSTR_FRIENDLYAPPNAME */, friendly);
            auto *ah = new (std::nothrow) AssocHandlerImpl(exe.c_str(), friendly.c_str(), true);
            if (!ah) return E_OUTOFMEMORY;
            if (!tt::try_vec_grow(found, found.size() + 1)) { ah->Release(); return E_OUTOFMEMORY; }
            found.push_back(ah);
        }
    }
    auto *en = new (std::nothrow) EnumAssocHandlersImpl(std::move(found));
    if (!en) {
        for (auto *h : found) h->Release();
        return E_OUTOFMEMORY;
    }
    return tt::com_publish_owned(ppEnumHandler, static_cast<IEnumAssocHandlers_u32 *>(en), en);
}

static WINAPI HRESULT tt_SHAssocEnumHandlersForProtocolByApplication(const WCHAR *protocol, const GUID *riid, void **enumHandlers)
{
    if (!tt::com_clear(enumHandlers)) return E_POINTER;
    GUID giid{};
    if (!protocol || !tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    IEnumAssocHandlers_u32 *en = nullptr;
    HRESULT hr = tt_SHAssocEnumHandlers(protocol, 0, &en);
    if (hr < 0 || !en) return hr < 0 ? hr : E_FAIL;
    IAssocHandler_u32 *probe = nullptr;
    ULONG got = 0;
    bool has_any = (en->Next(1, &probe, &got) == S_OK && got > 0);
    if (probe) probe->Release();
    if (!has_any) {
        en->Release();
        tt_set_last_error(0);
        return (HRESULT)0x80070483u; /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */
    }
    en->Release();
    hr = tt_SHAssocEnumHandlers(protocol, 0, &en);
    if (hr < 0 || !en) return hr < 0 ? hr : E_FAIL;
    hr = en->QueryInterface(giid, enumHandlers);
    en->Release();
    return hr;
}

/* ------------------------------------------------------------------ SHChangeNotification_Lock / Unlock */

struct ShcnLockRec { HANDLE hChange; DWORD dwProcId; bool is_async; };
static pthread_mutex_t shcn_locks_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, ShcnLockRec> shcn_locks_map;

static WINAPI HANDLE tt_SHChangeNotification_Lock(HANDLE hChange, DWORD dwProcId, void ***pppidl, LONG *plEvent)
{
    if (pppidl) (void)tt::com_clear(pppidl);
    if (plEvent) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plEvent), 0);
    if (!hChange) return nullptr;
    auto lock_fn   = TT_BUILTIN_FN("shlwapi", SHLockShared, void *, HANDLE, DWORD);
    auto unlock_fn = TT_BUILTIN_FN("shlwapi", SHUnlockShared, BOOL, void *);
    if (!lock_fn) return nullptr;
    DWORD saved_gle = tt_get_last_error();
    void *ptr = lock_fn(hChange, dwProcId);
    if (!ptr) {
        if (tt_get_last_error() == ERROR_INVALID_PARAMETER) tt_set_last_error(saved_gle);
        return nullptr;
    }
    if (!tt_mem_writable(ptr, sizeof(shcn_new_delivery_hdr_u32))) {
        if (unlock_fn) unlock_fn(ptr);
        return nullptr;
    }
    auto *hdr = (shcn_new_delivery_hdr_u32 *)ptr;
    bool is_async = false;
    if (hdr->magic == 0x4E434853u) {
        is_async = (hdr->flags & 1u) != 0;
        bool is_dword = (hdr->flags & 2u) != 0;
        if (!is_dword) {
            size_t p1 = hdr->pidl1_size, p2 = hdr->pidl2_size, off1 = 0, payload = 0;
            if (!tt::checked_add(p1, (size_t)7u, &off1)) {
                if (unlock_fn) unlock_fn(ptr);
                return nullptr;
            }
            off1 &= ~(size_t)7u;
            if (!tt::checked_add(off1, p2, &payload)) {
                if (unlock_fn) unlock_fn(ptr);
                return nullptr;
            }
            uint8_t *data = (uint8_t *)(hdr + 1);
            if (payload > 0 && !tt_mem_readable(data, payload)) {
                if (unlock_fn) unlock_fn(ptr);
                return nullptr;
            }
            hdr->pidls[0] = p1 ? data : nullptr;
            hdr->pidls[1] = p2 ? (data + off1) : nullptr;
        }
        if (pppidl) (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(pppidl), (void *)hdr->pidls);
        if (plEvent) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(plEvent), (uint32_t)hdr->event);
    }
    {
        tt::SysvScopedLock l(shcn_locks_mu);
        if (shcn_locks_map.find(ptr) == shcn_locks_map.end() && !tt::try_hash_insert_probe(shcn_locks_map)) {
            l.unlock();
            if (unlock_fn) unlock_fn(ptr);
            return nullptr;
        }
        shcn_locks_map[ptr] = { hChange, dwProcId, is_async };
    }
    return (HANDLE)ptr;
}

static WINAPI BOOL tt_SHChangeNotification_Unlock(HANDLE hLock)
{
    if (!hLock) return TRUE;
    ShcnLockRec rec = { nullptr, 0, false };
    bool found = false;
    {
        tt::SysvScopedLock l(shcn_locks_mu);
        auto it = shcn_locks_map.find((void *)hLock);
        if (it != shcn_locks_map.end()) {
            rec = it->second;
            found = true;
            shcn_locks_map.erase(it);
        }
    }
    DWORD saved_gle = tt_get_last_error();
    auto unlock_fn = TT_BUILTIN_FN("shlwapi", SHUnlockShared, BOOL, void *);
    BOOL ok = unlock_fn ? unlock_fn(hLock) : FALSE;
    if (!ok) {
        if (tt_get_last_error() == ERROR_INVALID_PARAMETER) tt_set_last_error(saved_gle);
        return TRUE;
    }
    if (found && rec.is_async && rec.hChange) {
        if (auto free_fn = TT_BUILTIN_FN("shlwapi", SHFreeShared, BOOL, HANDLE, DWORD))
            free_fn(rec.hChange, rec.dwProcId);
    }
    return ok;
}

/* ------------------------------------------------------------------ Settings, Cabinet, Policies, Localized Names, Unread Mail */

static WINAPI BOOL tt_ReadCabinetState(CABINETSTATE_u32 *pcs, int cLength)
{
    if (!pcs || cLength < (int)sizeof(CABINETSTATE_u32) || !tt_mem_writable(pcs, sizeof(CABINETSTATE_u32)))
        return FALSE;
    CABINETSTATE_u32 out{};
    out.cLength = sizeof(CABINETSTATE_u32);
    out.nVersion = 2;
    out.flags = 0x00000002u; /* fSaveLocalView */
    out.fMenuEnumFilter = 0x60; /* SHCONTF_FOLDERS | SHCONTF_NONFOLDERS */

    auto ro = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    auto rq = TT_BUILTIN_FN("advapi32", RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    auto rc = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (ro && rq && rc) {
        HKEY hk = nullptr;
        if (ro((HKEY)(uintptr_t)0x80000001u /* HKCU */,
               (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CabinetState",
               0, 0x20019, &hk) == 0 && hk) {
            CABINETSTATE_u32 tmp = {};
            DWORD sz = sizeof(tmp), type = 0;
            if (rq(hk, (const WCHAR *)u"Settings", nullptr, &type, (BYTE *)&tmp, &sz) == 0 &&
                sz >= sizeof(CABINETSTATE_u32)) {
                out = tmp;
            }
            rc(hk);
        }
    }
    return tt_poke_copy(pcs, &out, sizeof(out)) ? TRUE : FALSE;
}

static WINAPI void tt_SHGetSettings(SHELLFLAGSTATE_u32 *psfs, DWORD dwMask)
{
    SHELLFLAGSTATE_u32 sfs{};
    if (!psfs || !tt_mem_writable(psfs, sizeof(sfs)) || !tt_peek_copy(&sfs, psfs, sizeof(sfs))) return;
    /* Exact SHELLFLAGSTATE / SHELLSTATE bit layout (shlobj.h):
     * 0:fShowAllObjects 1:fShowExtensions 2:fNoConfirmRecycle 3:fShowSysFiles 4:fShowCompColor
     * 5:fDoubleClickInWebView 6:fDesktopHTML 7:fWin95Classic 8:fDontPrettyPath 9:fShowAttribCol
     * 10:fMapNetDrvBtn 11:fShowInfoTip 12:fHideIcons */
    auto set_bit = [&](DWORD mask_bit, int bit_pos, bool val) {
        if (dwMask & mask_bit) {
            if (val) sfs.flags |= (1u << bit_pos);
            else sfs.flags &= ~(1u << bit_pos);
        }
    };
    /* Windows defaults: show extensions = 1, show infotip = 1 */
    set_bit(0x00000002 /* SSF_SHOWEXTENSIONS */, 1, true);
    set_bit(0x00002000 /* SSF_SHOWINFOTIP */,    11, true);

    auto ro = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    auto rq = TT_BUILTIN_FN("advapi32", RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    auto rc = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (!ro || !rq || !rc) { (void)tt_poke_copy(psfs, &sfs, sizeof(sfs)); return; }
    HKEY hk = nullptr;
    if (ro((HKEY)(uintptr_t)0x80000001u,
           (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
           0, 0x20019, &hk) != 0 || !hk) {
        (void)tt_poke_copy(psfs, &sfs, sizeof(sfs));
        return;
    }

    auto read_dw = [&](const WCHAR *name, DWORD *out) -> bool {
        DWORD sz = sizeof(DWORD), type = 0;
        return rq(hk, name, nullptr, &type, (BYTE *)out, &sz) == 0 && type == 4 /* REG_DWORD */ && sz == sizeof(DWORD);
    };
    DWORD v = 0;
    if ((dwMask & 0x00000001 /* SSF_SHOWALLOBJECTS */)      && read_dw((const WCHAR *)u"Hidden", &v))           set_bit(0x0001, 0, v == 1);
    if ((dwMask & 0x00000002 /* SSF_SHOWEXTENSIONS */)      && read_dw((const WCHAR *)u"HideFileExt", &v))      set_bit(0x0002, 1, v == 0);
    if ((dwMask & 0x00008000 /* SSF_NOCONFIRMRECYCLE */)    && read_dw((const WCHAR *)u"NoConfirmRecycle", &v)) set_bit(0x8000, 2, v != 0);
    if ((dwMask & 0x00000020 /* SSF_SHOWSYSFILES */)        && read_dw((const WCHAR *)u"ShowSuperHidden", &v))  set_bit(0x0020, 3, v != 0);
    if ((dwMask & 0x00000008 /* SSF_SHOWCOMPCOLOR */)       && read_dw((const WCHAR *)u"ShowCompColor", &v))    set_bit(0x0008, 4, v != 0);
    if ((dwMask & 0x00000080 /* SSF_DOUBLECLICKINWEBVIEW */)&& read_dw((const WCHAR *)u"ShellState", &v))       set_bit(0x0080, 5, v != 0);
    if ((dwMask & 0x00000200 /* SSF_DESKTOPHTML */)         && read_dw((const WCHAR *)u"DesktopHTML", &v))      set_bit(0x0200, 6, v != 0);
    if ((dwMask & 0x00000400 /* SSF_WIN95CLASSIC */)        && read_dw((const WCHAR *)u"ClassicViewState", &v)) set_bit(0x0400, 7, v != 0);
    if ((dwMask & 0x00000800 /* SSF_DONTPRETTYPATH */)      && read_dw((const WCHAR *)u"DontPrettyPath", &v))   set_bit(0x0800, 8, v != 0);
    if ((dwMask & 0x00000100 /* SSF_SHOWATTRIBCOL */)       && read_dw((const WCHAR *)u"ShowAttribCol", &v))    set_bit(0x0100, 9, v != 0);
    if ((dwMask & 0x00001000 /* SSF_MAPNETDRVBUTTON */)     && read_dw((const WCHAR *)u"MapNetDrvBtn", &v))     set_bit(0x1000, 10, v != 0);
    if ((dwMask & 0x00002000 /* SSF_SHOWINFOTIP */)         && read_dw((const WCHAR *)u"ShowInfoTip", &v))      set_bit(0x2000, 11, v != 0);
    if ((dwMask & 0x00004000 /* SSF_HIDEICONS */)           && read_dw((const WCHAR *)u"HideIcons", &v))        set_bit(0x4000, 12, v != 0);
    rc(hk);
    (void)tt_poke_copy(psfs, &sfs, sizeof(sfs));
}

static WINAPI void tt_SHGetSetSettings(SHELLSTATE_u32 *lpss, DWORD dwMask, BOOL bSet)
{
    if (!lpss) return;
    if (!bSet) {
        if (!tt_mem_writable(lpss, sizeof(SHELLFLAGSTATE_u32))) return;
        tt_SHGetSettings((SHELLFLAGSTATE_u32 *)lpss, dwMask);
        return;
    }
    DWORD f = 0;
    if (!tt_peek_copy(&f, &lpss->flags1, sizeof(f))) return;
    auto rc_create = TT_BUILTIN_FN("advapi32", RegCreateKeyExW, LONG, HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
    auto rs        = TT_BUILTIN_FN("advapi32", RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    auto rc        = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (!rc_create || !rs || !rc) return;
    HKEY hk = nullptr;
    if (rc_create((HKEY)(uintptr_t)0x80000001u,
                  (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
                  0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &hk, nullptr) != 0 || !hk)
        return;
    auto write_dw = [&](const WCHAR *name, DWORD val) {
        rs(hk, name, 0, 4 /* REG_DWORD */, (const BYTE *)&val, sizeof(val));
    };
    if (dwMask & 0x00000001) write_dw((const WCHAR *)u"Hidden", (f & (1u << 0)) ? 1u : 2u);
    if (dwMask & 0x00000002) write_dw((const WCHAR *)u"HideFileExt", (f & (1u << 1)) ? 0u : 1u);
    if (dwMask & 0x00008000) write_dw((const WCHAR *)u"NoConfirmRecycle", (f & (1u << 2)) ? 1u : 0u);
    if (dwMask & 0x00000020) write_dw((const WCHAR *)u"ShowSuperHidden", (f & (1u << 3)) ? 1u : 0u);
    if (dwMask & 0x00000008) write_dw((const WCHAR *)u"ShowCompColor", (f & (1u << 4)) ? 1u : 0u);
    if (dwMask & 0x00000080) write_dw((const WCHAR *)u"ShellState", (f & (1u << 5)) ? 1u : 0u);
    if (dwMask & 0x00000200) write_dw((const WCHAR *)u"DesktopHTML", (f & (1u << 6)) ? 1u : 0u);
    if (dwMask & 0x00000400) write_dw((const WCHAR *)u"ClassicViewState", (f & (1u << 7)) ? 1u : 0u);
    if (dwMask & 0x00000800) write_dw((const WCHAR *)u"DontPrettyPath", (f & (1u << 8)) ? 1u : 0u);
    if (dwMask & 0x00000100) write_dw((const WCHAR *)u"ShowAttribCol", (f & (1u << 9)) ? 1u : 0u);
    if (dwMask & 0x00001000) write_dw((const WCHAR *)u"MapNetDrvBtn", (f & (1u << 10)) ? 1u : 0u);
    if (dwMask & 0x00002000) write_dw((const WCHAR *)u"ShowInfoTip", (f & (1u << 11)) ? 1u : 0u);
    if (dwMask & 0x00004000) write_dw((const WCHAR *)u"HideIcons", (f & (1u << 12)) ? 1u : 0u);
    rc(hk);
}

static WINAPI HRESULT tt_SHGetSetFolderCustomSettings(SHFOLDERCUSTOMSETTINGS_u32 *pfcs, const WCHAR *pszPath, DWORD dwReadWrite)
{
    if (!pfcs || !pszPath) return E_INVALIDARG;
    SHFOLDERCUSTOMSETTINGS_u32 fcs = {};
    if (!tt_peek_copy(&fcs, pfcs, sizeof(fcs)) || fcs.dwSize < sizeof(SHFOLDERCUSTOMSETTINGS_u32) ||
        !tt_mem_writable(pfcs, sizeof(SHFOLDERCUSTOMSETTINGS_u32)))
        return E_INVALIDARG;
    if (dwReadWrite == 0 || (dwReadWrite & ~0x00000003u) != 0) return E_INVALIDARG;
    wstr dir;
    if (!safe_read_w(pszPath, dir) || dir.empty()) return E_INVALIDARG;
    wstr ini = dir;
    if (ini.back() != u'\\' && ini.back() != u'/') ini.push_back(u'\\');
    ini += W(u"desktop.ini");

    auto wpps = TT_BUILTIN_FN("kernel32", WritePrivateProfileStringW, BOOL, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    auto gpps = TT_BUILTIN_FN("kernel32", GetPrivateProfileStringW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *);
    if (!wpps || !gpps) return E_FAIL;

    if (dwReadWrite & 0x00000002 /* FCS_FORCEWRITE; FCS_WRITE = FCS_READ|FCS_FORCEWRITE */) {
        if ((fcs.dwMask & 0x00000010 /* FCSM_ICONFILE */) && fcs.pszIconFile) {
            wstr icon;
            if (safe_read_w(fcs.pszIconFile, icon)) {
                char ibuf[32];
                snprintf(ibuf, sizeof(ibuf), ",%d", fcs.iIconIndex);
                wstr val = icon;
                for (char *c = ibuf; *c; c++) val.push_back((WCHAR)(unsigned char)*c);
                wpps((const WCHAR *)u".ShellClassInfo", (const WCHAR *)u"IconResource", val.c_str(), ini.c_str());
            }
        }
        if ((fcs.dwMask & 0x00000004 /* FCSM_INFOTIP */) && fcs.pszInfoTip) {
            wstr tip;
            if (safe_read_w(fcs.pszInfoTip, tip))
                wpps((const WCHAR *)u".ShellClassInfo", (const WCHAR *)u"InfoTip", tip.c_str(), ini.c_str());
        }
        return S_OK;
    }

    /* FCS_READ (0x00000001) */
    size_t icon_bytes = 0, tip_bytes = 0;
    if ((fcs.dwMask & 0x00000010) && fcs.pszIconFile && fcs.cchIconFile &&
        tt::checked_mul((size_t)fcs.cchIconFile, sizeof(WCHAR), &icon_bytes) &&
        tt_mem_writable(fcs.pszIconFile, icon_bytes)) {
        WCHAR buf[520] = { 0 };
        DWORD n = gpps((const WCHAR *)u".ShellClassInfo", (const WCHAR *)u"IconResource", (const WCHAR *)u"", buf, 520, ini.c_str());
        int icon_idx = 0;
        const WCHAR nul = 0;
        if (n > 0) {
            wstr s(buf, n);
            size_t comma = s.rfind(u',');
            wstr file = comma == wstr::npos ? s : s.substr(0, comma);
            if (comma != wstr::npos) {
                std::string ns;
                for (size_t i = comma + 1; i < s.size(); i++) ns.push_back((char)s[i]);
                icon_idx = atoi(ns.c_str());
            }
            size_t cp = file.size() < (size_t)fcs.cchIconFile - 1 ? file.size() : (size_t)fcs.cchIconFile - 1;
            if (cp) (void)tt_poke_copy(fcs.pszIconFile, file.c_str(), cp * sizeof(WCHAR));
            (void)tt_poke_copy(fcs.pszIconFile + cp, &nul, sizeof(nul));
        } else {
            (void)tt_poke_copy(fcs.pszIconFile, &nul, sizeof(nul));
        }
        (void)tt_poke(&pfcs->iIconIndex, icon_idx);
    }
    if ((fcs.dwMask & 0x00000004) && fcs.pszInfoTip && fcs.cchInfoTip &&
        tt::checked_mul((size_t)fcs.cchInfoTip, sizeof(WCHAR), &tip_bytes) &&
        tt_mem_writable(fcs.pszInfoTip, tip_bytes)) {
        gpps((const WCHAR *)u".ShellClassInfo", (const WCHAR *)u"InfoTip", (const WCHAR *)u"", fcs.pszInfoTip, fcs.cchInfoTip, ini.c_str());
    }
    return S_OK;
}

static WINAPI DWORD tt_SHRestricted(DWORD rest)
{
    const PolicyEntry *found = nullptr;
    for (const auto &p : kPolicies) {
        if (p.id == rest) { found = &p; break; }
    }
    if (!found) return 0;

    auto ro = TT_BUILTIN_FN("advapi32", RegOpenKeyExA, LONG, HKEY, const char *, DWORD, DWORD, HKEY *);
    auto rq = TT_BUILTIN_FN("advapi32", RegQueryValueExA, LONG, HKEY, const char *, DWORD *, DWORD *, BYTE *, DWORD *);
    auto rc = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (!ro || !rq || !rc) return 0;

    char sub[256];
    snprintf(sub, sizeof(sub), "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\%s", found->subkey);
    /* Machine policy (HKLM) takes precedence over HKCU, and a 0 never shadows a non-zero restriction */
    HKEY roots[2] = { (HKEY)(uintptr_t)0x80000002u /* HKLM */, (HKEY)(uintptr_t)0x80000001u /* HKCU */ };
    for (HKEY root : roots) {
        HKEY hk = nullptr;
        if (ro(root, sub, 0, 0x20019, &hk) == 0 && hk) {
            DWORD val = 0, sz = sizeof(val), type = 0;
            LONG err = rq(hk, found->value, nullptr, &type, (BYTE *)&val, &sz);
            rc(hk);
            if (err == 0 && (type == 4 /* REG_DWORD */ || (type == 3 /* REG_BINARY */ && sz >= 4)) && val != 0)
                return val;
        }
    }
    return 0;
}

static WINAPI void tt_SHFlushSFCache() {}

/* ---- Localized names (backed by desktop.ini) ---- */

static bool loc_ini_for(const wstr &path, wstr &ini_path, wstr &section, wstr &key)
{
    auto gfa = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    DWORD attr = gfa ? gfa(path.c_str()) : 0xFFFFFFFFu;
    if (attr != 0xFFFFFFFFu && (attr & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */)) {
        ini_path = path;
        if (!ini_path.empty() && ini_path.back() != u'\\' && ini_path.back() != u'/') ini_path.push_back(u'\\');
        ini_path += W(u"desktop.ini");
        section = W(u".ShellClassInfo");
        key = W(u"LocalizedResourceName");
        return true;
    }
    size_t sl = path.find_last_of(W(u"\\/"));
    if (sl == wstr::npos) return false;
    ini_path = path.substr(0, sl + 1) + W(u"desktop.ini");
    section = W(u"LocalizedFileNames");
    key = path.substr(sl + 1);
    return !key.empty();
}

static WINAPI HRESULT tt_SHSetLocalizedName(const WCHAR *pszPath, const WCHAR *pszResModule, int idsRes)
{
    tt_set_last_error(0);
    if (!pszPath || !pszResModule) return E_INVALIDARG;
    wstr path, mod;
    if (!safe_read_w(pszPath, path) || !safe_read_w(pszResModule, mod) || path.empty() || mod.empty())
        return E_INVALIDARG;
    wstr ini, sec, key;
    if (!loc_ini_for(path, ini, sec, key)) return E_INVALIDARG;
    char ibuf[32];
    int64_t mag = idsRes < 0 ? -(int64_t)idsRes : (int64_t)idsRes;
    snprintf(ibuf, sizeof(ibuf), ",-%lld", (long long)mag);
    wstr val = wstr(W(u"@")) + mod;
    for (char *c = ibuf; *c; c++) val.push_back((WCHAR)(unsigned char)*c);
    auto wpps = TT_BUILTIN_FN("kernel32", WritePrivateProfileStringW, BOOL, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    return (wpps && wpps(sec.c_str(), key.c_str(), val.c_str(), ini.c_str())) ? S_OK : E_FAIL;
}

static WINAPI HRESULT tt_SHGetLocalizedName(const WCHAR *pszPath, WCHAR *pszResModule, UINT cch, int *pidsRes)
{
    size_t out_bytes = 0;
    if (!pszPath || !pszResModule || !cch || !pidsRes) return E_INVALIDARG;
    if (!tt::checked_mul((size_t)cch, sizeof(WCHAR), &out_bytes) ||
        !tt_mem_writable(pszResModule, out_bytes) || !tt_mem_writable(pidsRes, sizeof(int)))
        return E_INVALIDARG;
    wstr path;
    if (!safe_read_w(pszPath, path) || path.empty()) return E_INVALIDARG;
    wstr ini, sec, key;
    if (!loc_ini_for(path, ini, sec, key)) return E_INVALIDARG;
    auto gpps = TT_BUILTIN_FN("kernel32", GetPrivateProfileStringW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *);
    if (!gpps) return E_FAIL;
    WCHAR buf[520] = { 0 };
    DWORD n = gpps(sec.c_str(), key.c_str(), (const WCHAR *)u"", buf, 520, ini.c_str());
    if (!n) return (HRESULT)0x80070002 /* ERROR_FILE_NOT_FOUND */;
    wstr val(buf, n);
    size_t start = (!val.empty() && val[0] == u'@') ? 1 : 0;
    size_t comma = val.rfind(u',');
    if (comma == wstr::npos || comma <= start) return E_FAIL;
    wstr mod = val.substr(start, comma - start);
    std::string ns;
    for (size_t i = comma + 1; i < val.size(); i++) ns.push_back((char)val[i]);
    long long raw_id = strtoll(ns.c_str(), nullptr, 10);
    if (raw_id < 0) raw_id = -raw_id;
    int id = raw_id > 0x7FFFFFFFLL ? 0x7FFFFFFF : (int)raw_id;
    if (mod.size() + 1 > cch) return (HRESULT)0x8007007A /* ERROR_INSUFFICIENT_BUFFER */;
    if (!tt_poke_copy(pszResModule, mod.c_str(), (mod.size() + 1) * sizeof(WCHAR)) ||
        !tt_poke_copy(pidsRes, &id, sizeof(id)))
        return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_SHRemoveLocalizedName(const WCHAR *pszPath)
{
    if (!pszPath) return E_INVALIDARG;
    wstr path;
    if (!safe_read_w(pszPath, path) || path.empty()) return E_INVALIDARG;
    wstr ini, sec, key;
    if (!loc_ini_for(path, ini, sec, key)) return E_INVALIDARG;
    auto wpps = TT_BUILTIN_FN("kernel32", WritePrivateProfileStringW, BOOL, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    if (wpps) wpps(sec.c_str(), key.c_str(), nullptr, ini.c_str());
    return S_OK;
}

/* ---- Unread mail accounts (HKCU\Software\Microsoft\Windows\CurrentVersion\UnreadMail) ---- */

static WINAPI HRESULT tt_SHSetUnreadMailCountW(const WCHAR *pszMailAddress, DWORD dwCount, const WCHAR *pszShellExecuteCommand)
{
    if (!pszMailAddress) return E_INVALIDARG;
    wstr addr, cmd;
    if (!safe_read_w(pszMailAddress, addr) || addr.empty()) return E_INVALIDARG;
    if (pszShellExecuteCommand) safe_read_w(pszShellExecuteCommand, cmd);

    auto rcr = TT_BUILTIN_FN("advapi32", RegCreateKeyExW, LONG, HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
    auto rsv = TT_BUILTIN_FN("advapi32", RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    auto rcl = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (!rcr || !rsv || !rcl) return E_FAIL;

    wstr sub = wstr(W(u"Software\\Microsoft\\Windows\\CurrentVersion\\UnreadMail\\")) + addr;
    HKEY hk = nullptr;
    LONG err = rcr((HKEY)(uintptr_t)0x80000001u, sub.c_str(), 0, nullptr, 0, 0x20006, nullptr, &hk, nullptr);
    if (err != 0 || !hk) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
    rsv(hk, (const WCHAR *)u"MessageCount", 0, 4 /* REG_DWORD */, (const BYTE *)&dwCount, sizeof(dwCount));
    if (!cmd.empty())
        rsv(hk, (const WCHAR *)u"Application", 0, 1 /* REG_SZ */, (const BYTE *)cmd.c_str(), (DWORD)((cmd.size() + 1) * sizeof(WCHAR)));
    rcl(hk);
    return S_OK;
}

static WINAPI HRESULT tt_SHEnumerateUnreadMailAccountsW(HKEY hKeyUser, DWORD dwIndex, WCHAR *pszMailAddress, int cchMailAddress)
{
    if (!hKeyUser && (!pszMailAddress || cchMailAddress <= 0)) return E_INVALIDARG;
    auto ro = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    auto re = TT_BUILTIN_FN("advapi32", RegEnumKeyExW, LONG, HKEY, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
    auto rc = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (!ro || !re || !rc) return E_FAIL;

    HKEY root = hKeyUser ? hKeyUser : (HKEY)(uintptr_t)0x80000001u /* HKCU */;
    HKEY hk = nullptr;
    LONG err = ro(root, (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\UnreadMail", 0, 0x20019, &hk);
    if (err != 0 || !hk) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
    size_t out_bytes = 0;
    if (!pszMailAddress || cchMailAddress <= 0 ||
        !tt::checked_mul((size_t)cchMailAddress, sizeof(WCHAR), &out_bytes) ||
        !tt_mem_writable(pszMailAddress, out_bytes)) {
        rc(hk);
        return E_INVALIDARG;
    }
    DWORD len = (DWORD)cchMailAddress;
    err = re(hk, dwIndex, pszMailAddress, &len, nullptr, nullptr, nullptr, nullptr);
    rc(hk);
    return err == 0 ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
}

/* ------------------------------------------------------------------ SHGetNewLinkInfo* & SignalFileOpen */

static WINAPI BOOL tt_SHGetNewLinkInfoW(const WCHAR *pszLinkTo, const WCHAR *pszDir, WCHAR *pszName, BOOL *pfMustCopy, UINT uFlags)
{
    if (!pszLinkTo || !pszDir || !pszName || !pfMustCopy) return FALSE;
    if (!tt_mem_writable(pszName, 260 * sizeof(WCHAR)) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfMustCopy), FALSE))
        return FALSE;

    wstr target;
    if (uFlags & 0x00000001 /* SHGNLI_PIDL */) {
        WCHAR pbuf[260] = { 0 };
        auto gp = TT_BUILTIN_FN("shell32", SHGetPathFromIDListW, BOOL, const void *, WCHAR *);
        if (!gp || !gp(pszLinkTo, pbuf)) return FALSE;
        target = pbuf;
    } else {
        if (!safe_read_w(pszLinkTo, target, 260) || target.empty()) return FALSE;
        auto gfa = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
        if (gfa && gfa(target.c_str()) == 0xFFFFFFFFu) return FALSE;
    }
    wstr dir;
    if (!safe_read_w(pszDir, dir, 260) || dir.empty()) return FALSE;

    /* Extract filename stem */
    size_t sl = target.find_last_of(W(u"\\/"));
    wstr fname = sl == wstr::npos ? target : target.substr(sl + 1);
    if (fname.empty()) fname = W(u"Shortcut");
    size_t dot = fname.rfind(u'.');
    wstr ext = (dot != wstr::npos) ? fname.substr(dot) : wstr{};
    auto is_ci = [](const wstr &a, const WCHAR *b) {
        size_t n = tt_wcslen(b);
        if (a.size() != n) return false;
        for (size_t i = 0; i < n; i++) if (tt_downcase16_hot(a[i]) != tt_downcase16_hot(b[i])) return false;
        return true;
    };
    BOOL must_copy = (is_ci(ext, (const WCHAR *)u".lnk") || is_ci(ext, (const WCHAR *)u".pif") || is_ci(ext, (const WCHAR *)u".url")) ? TRUE : FALSE;
    wstr stem = (dot != wstr::npos && dot > 0) ? fname.substr(0, dot) : fname;
    wstr link_name;
    if (uFlags & 0x00000002 /* SHGNLI_PREFIXNAME */) link_name = wstr(W(u"Shortcut to ")) + stem;
    else link_name = stem;
    if (!(uFlags & 0x00000008 /* SHGNLI_NOLNK */)) link_name += W(u".lnk");

    if (uFlags & 0x00000004 /* SHGNLI_NOUNIQUE */) {
        wstr full = dir;
        if (full.back() != u'\\' && full.back() != u'/') full.push_back(u'\\');
        full += link_name;
        if (full.size() >= 260) return FALSE;
        if (!tt_poke_copy(pszName, full.c_str(), (full.size() + 1) * sizeof(WCHAR)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfMustCopy), (uint32_t)must_copy))
            return FALSE;
        return TRUE;
    }
    WCHAR tmp_out[260] = {};
    auto uniq = TT_BUILTIN_FN("shell32", PathYetAnotherMakeUniqueName, BOOL, WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    if (!uniq || !uniq(tmp_out, dir.c_str(), nullptr, link_name.c_str())) return FALSE;
    size_t ulen = tt_wcslen(tmp_out);
    if (ulen >= 260 || !tt_poke_copy(pszName, tmp_out, (ulen + 1) * sizeof(WCHAR)) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfMustCopy), (uint32_t)must_copy))
        return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_SHGetNewLinkInfoA(const char *pszLinkTo, const char *pszDir, char *pszName, BOOL *pfMustCopy, UINT uFlags)
{
    if (!pszLinkTo || !pszDir || !pszName || !pfMustCopy || !tt_mem_writable(pszName, 260) ||
        !tt_mem_writable(pfMustCopy, sizeof(*pfMustCopy)))
        return FALSE;
    std::string sd;
    if (!safe_read_a(pszDir, sd, 260)) return FALSE;
    wstr wd = acp_to_w(sd.c_str());
    wstr wt;
    const WCHAR *link_arg = nullptr;
    if (uFlags & 0x00000001 /* SHGNLI_PIDL */) {
        link_arg = (const WCHAR *)pszLinkTo;
    } else {
        std::string st;
        if (!safe_read_a(pszLinkTo, st, 260)) return FALSE;
        wt = acp_to_w(st.c_str());
        link_arg = wt.c_str();
    }
    WCHAR wout[260] = { 0 };
    BOOL mc = FALSE;
    if (!tt_SHGetNewLinkInfoW(link_arg, wd.c_str(), wout, &mc, uFlags)) return FALSE;
    char aout[260] = {};
    if (!w_to_acp(wout, aout, sizeof(aout))) return FALSE;
    aout[sizeof(aout) - 1] = '\0';
    if (!tt_poke_copy(pszName, aout, strlen(aout) + 1) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfMustCopy), (uint32_t)mc))
        return FALSE;
    return TRUE;
}

static WINAPI BOOL tt_SHGetNewLinkInfo(const char *pszLinkTo, const char *pszDir, char *pszName, BOOL *pfMustCopy, UINT uFlags)
{
    return tt_SHGetNewLinkInfoA(pszLinkTo, pszDir, pszName, pfMustCopy, uFlags);
}

static WINAPI BOOL tt_SignalFileOpen(const void *pidl)
{
    if (!pidl) return FALSE;
    return FALSE;
}

/* ------------------------------------------------------------------ Printers */

static WINAPI void tt_Printer_LoadIconsW(const WCHAR *wsPrinterName, HANDLE *pLargeIcon, HANDLE *pSmallIcon)
{
    (void)wsPrinterName;
    auto li = TT_BUILTIN_FN("user32", LoadIconW, HANDLE, HMODULE, const WCHAR *);
    auto ci = TT_BUILTIN_FN("user32", CopyImage, HANDLE, HANDLE, UINT, int, int, UINT);
    auto di = TT_BUILTIN_FN("user32", DestroyIcon, BOOL, HANDLE);
    HANDLE base = li ? li(nullptr, (const WCHAR *)(uintptr_t)32512) : nullptr;
    if (pLargeIcon && tt_mem_writable(pLargeIcon, sizeof(*pLargeIcon))) {
        HANDLE h = (base && ci) ? ci(base, 1, 32, 32, 0) : nullptr;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pLargeIcon), h) && h && di) di(h);
    }
    if (pSmallIcon && tt_mem_writable(pSmallIcon, sizeof(*pSmallIcon))) {
        HANDLE h = (base && ci) ? ci(base, 1, 16, 16, 0) : nullptr;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pSmallIcon), h) && h && di) di(h);
    }
}

static WINAPI BOOL tt_Printers_RegisterWindowW(const WCHAR *wsPrinter, DWORD dwType, HANDLE *phClassPidl, HWND *phwnd)
{
    (void)dwType;
    if (phClassPidl) (void)tt::com_clear(phClassPidl);
    HWND in_hw = nullptr;
    if (!wsPrinter || !phwnd || !tt_mem_writable(phwnd, sizeof(HWND)) || !tt_peek_copy(&in_hw, phwnd, sizeof(in_hw)))
        return FALSE;
    wstr nm;
    if (!safe_read_w(wsPrinter, nm) || nm.empty()) return FALSE;
    HWND found_hw = nullptr;
    bool registered = false;
    {
        tt::SysvScopedLock l(printer_win_lock);
        for (const auto &e : printer_windows) {
            if (e.name == nm && tt_window_get(e.hwnd)) {
                found_hw = e.hwnd;
                break;
            }
        }
        if (!found_hw && in_hw && tt_window_get(in_hw)) {
            if (printer_windows.size() >= printer_windows.max_size() ||
                !tt::try_vec_grow(printer_windows, printer_windows.size() + 1)) {
                tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
                return FALSE;
            }
            printer_windows.push_back({ std::move(nm), in_hw });
            registered = true;
        }
    }
    if (found_hw)
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), found_hw) ? TRUE : FALSE;
    return registered ? TRUE : FALSE;
}

static WINAPI void tt_Printers_UnregisterWindow(HANDLE hClassPidl, HWND hwnd)
{
    (void)hClassPidl;
    if (!hwnd) return;
    tt::SysvScopedLock l(printer_win_lock);
    for (size_t i = 0; i < printer_windows.size();) {
        if (printer_windows[i].hwnd == hwnd) printer_windows.erase(printer_windows.begin() + (long)i);
        else i++;
    }
}

/* ------------------------------------------------------------------ Dialogs, Controls, Hooks */

static WINAPI BOOL tt_GetFileNameFromBrowse(HWND hwnd, WCHAR *pszFilePath, UINT cchFilePath,
                                            const WCHAR *pszWorkingDir, const WCHAR *pszDefExt,
                                            const WCHAR *pszFilters, const WCHAR *szTitle)
{
    if (hwnd) {
        auto is_win = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
        if (is_win && !is_win(hwnd)) return FALSE;
    }
    size_t out_bytes = 0;
    if (!pszFilePath || !cchFilePath ||
        !tt::checked_mul((size_t)cchFilePath, sizeof(WCHAR), &out_bytes) ||
        !tt_mem_writable(pszFilePath, out_bytes))
        return FALSE;
    auto gofn = TT_BUILTIN_FN("comdlg32", GetOpenFileNameW, BOOL, OPENFILENAMEW_u32 *);
    if (!gofn) return FALSE;
    OPENFILENAMEW_u32 ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = pszFilters;
    ofn.lpstrFile = pszFilePath;
    ofn.nMaxFile = cchFilePath;
    ofn.lpstrInitialDir = pszWorkingDir;
    ofn.lpstrTitle = szTitle;
    ofn.lpstrDefExt = pszDefExt;
    ofn.Flags = 0x00001000 /* OFN_FILEMUSTEXIST */ | 0x00000004 /* OFN_HIDEREADONLY */;
    return gofn(&ofn);
}

static WINAPI int tt_PickIconDlg(HWND hwnd, WCHAR *pszIconPath, UINT cchIconPath, int *piIconIndex)
{
    if (hwnd) {
        auto is_win = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
        if (is_win && !is_win(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    }
    size_t path_bytes = 0;
    if (!pszIconPath || cchIconPath == 0 ||
        !tt::checked_mul((size_t)cchIconPath, sizeof(WCHAR), &path_bytes) ||
        !tt_mem_writable(pszIconPath, path_bytes) ||
        !piIconIndex || !tt_mem_writable(piIconIndex, sizeof(*piIconIndex))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    tt_set_last_error(1223 /* ERROR_CANCELLED */);
    return 0; /* user cancelled */
}

static WINAPI int tt_RestartDialog(HWND hParent, const WCHAR *pszPrompt, DWORD dwFlags)
{
    (void)dwFlags;
    if (hParent) {
        auto is_win = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
        if (is_win && !is_win(hParent)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    }
    if (pszPrompt) {
        wstr prompt;
        if (!safe_read_w(pszPrompt, prompt, 1024)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    return 7 /* IDNO */;
}

static WINAPI BOOL tt_ShellAboutW(HWND hWnd, const WCHAR *szApp, const WCHAR *szOtherStuff, HANDLE hIcon)
{
    (void)hIcon;
    wstr app, other;
    if (szApp) safe_read_w(szApp, app, 512);
    if (szOtherStuff) safe_read_w(szOtherStuff, other, 1024);
    wstr title(W(u"About "));
    wstr caption = app;
    size_t hash = app.find(u'#');
    if (hash != wstr::npos) {
        title = app.substr(0, hash);
        caption = app.substr(hash + 1);
    } else {
        title += app;
    }
    wstr body = caption;
    if (!other.empty()) { body += W(u"\n\n"); body += other; }
    auto mb = TT_BUILTIN_FN("user32", MessageBoxW, int, HWND, const WCHAR *, const WCHAR *, UINT);
    if (mb) mb(hWnd, body.c_str(), title.c_str(), 0x00000040 /* MB_OK | MB_ICONINFORMATION */);
    return TRUE;
}

static WINAPI BOOL tt_ShellAboutA(HWND hWnd, const char *szApp, const char *szOtherStuff, HANDLE hIcon)
{
    std::string sa, so;
    wstr wa, wo;
    if (szApp && safe_read_a(szApp, sa, 512)) wa = acp_to_w(sa.c_str());
    if (szOtherStuff && safe_read_a(szOtherStuff, so, 1024)) wo = acp_to_w(so.c_str());
    return tt_ShellAboutW(hWnd, szApp ? wa.c_str() : nullptr, szOtherStuff ? wo.c_str() : nullptr, hIcon);
}

static WINAPI DWORD tt_SHFormatDrive(HWND hwnd, UINT drive, UINT fmtID, UINT options)
{
    (void)hwnd;
    if (drive >= 26u || (fmtID != 0xFFFFu /* SHFMT_ID_DEFAULT */ && fmtID > 0xFFFFu) || (options & ~3u) != 0)
        return 0xFFFFFFFFu /* SHFMT_ERROR */;
    return 0xFFFFFFFDu /* SHFMT_NOFORMAT */;
}

static WINAPI BOOL tt_SHFindFiles(const void *pidlFolder, const void *pidlSaveFile)
{
    if (pidlFolder && !tt_mem_readable(pidlFolder, sizeof(WORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pidlSaveFile && !tt_mem_readable(pidlSaveFile, sizeof(WORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pidlFolder) {
        auto get_path = (BOOL (WINAPI *)(const void *, WCHAR *))TT_CACHED_BUILTIN("shell32", "SHGetPathFromIDListW");
        WCHAR path[MAX_PATH] = {};
        if (get_path && !get_path(pidlFolder, path)) {
            tt_set_last_error(ERROR_PATH_NOT_FOUND);
            return FALSE;
        }
    }
    /* Headless runtime has no Explorer Search Companion UI window to launch */
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

/* True when a live Wayland compositor socket is reachable (non-headless session). */
static bool sh_ui_has_display()
{
    const char *ws = getenv("WAYLAND_SOCKET");
    if (ws && *ws) return true;
    const char *d = getenv("WAYLAND_DISPLAY");
    if (!d || !*d) d = "wayland-0";
    std::string sock = d;
    if (d[0] != '/') {
        const char *r = getenv("XDG_RUNTIME_DIR");
        if (!r || !*r) return false;
        sock = std::string(r) + "/" + d;
    }
    struct stat st{};
    return !stat(sock.c_str(), &st) && S_ISSOCK(st.st_mode);
}

static WINAPI BOOL tt_SHInvokePrinterCommandW(HWND hwnd, UINT uAction, const WCHAR *lpBuf1, const WCHAR *lpBuf2, BOOL fModal);

static bool sh_show_props_dialog(HWND hwnd, const wstr &caption, const wstr &body)
{
    auto ps = TT_BUILTIN_FN("comctl32", PropertySheetW, INT_PTR, const void *);
    if (!ps) return false;
    std::vector<uint16_t> tmpl;
    auto push16 = [&](uint16_t v) { tmpl.push_back(v); };
    auto push32 = [&](uint32_t v) { push16((uint16_t)v); push16((uint16_t)(v >> 16)); };
    auto push_ws = [&](const wstr &s) { for (WCHAR c : s) push16((uint16_t)c); push16(0); };
    auto align4 = [&]() { if (tmpl.size() & 1) push16(0); };
    push32(0x40000040u /* WS_CHILD | DS_SETFONT */);
    push32(0);
    push16(1); /* 1 static item */
    push16(0); push16(0); push16(220); push16(110);
    push16(0); push16(0);
    push_ws(wstr(W(u"General")));
    push16(8);
    push_ws(wstr(W(u"MS Shell Dlg")));
    align4();
    push32(0x50000000u /* WS_CHILD | WS_VISIBLE */);
    push32(0);
    push16(8); push16(8); push16(204); push16(94);
    push16(100);
    push16(0xFFFFu); push16(0x0082u /* STATIC */);
    push_ws(body);
    push16(0);
    struct PspW_ {
        DWORD dwSize, dwFlags; HANDLE hInstance; const void *pResource; HANDLE hIcon;
        const WCHAR *pszTitle; void *pfnDlgProc; LPARAM lParam; void *pfnCallback; UINT *pcRefParent;
    };
    struct PshW_ {
        DWORD dwSize, dwFlags; HWND hwndParent; HANDLE hInstance; HANDLE hIcon;
        const WCHAR *pszCaption; UINT nPages; const void *nStartPage; const PspW_ *ppsp; void *pfnCallback;
    };
    static_assert(sizeof(PspW_) == (TT_64 ? 72 : 40));
    static_assert(sizeof(PshW_) == (TT_64 ? 72 : 40));
    PspW_ page{};
    page.dwSize = sizeof(page);
    page.dwFlags = 0x00000001u /* PSP_DLGINDIRECT */ | 0x00000008u /* PSP_USETITLE */;
    page.pResource = tmpl.data();
    page.pszTitle = W(u"General");
    PshW_ hdr{};
    hdr.dwSize = sizeof(hdr);
    hdr.dwFlags = 0x00000008u /* PSH_PROPSHEETPAGE */ | 0x00000080u /* PSH_NOAPPLYNOW */;
    hdr.hwndParent = hwnd;
    hdr.pszCaption = caption.c_str();
    hdr.nPages = 1;
    hdr.ppsp = &page;
    return ps(&hdr) >= 0;
}

static wstr sh_format_file_props(const wstr &path)
{
    struct { DWORD attrs; DWORD ctLo, ctHi; DWORD atLo, atHi; DWORD wtLo, wtHi; DWORD szHi, szLo; } fad{};
    auto gx = TT_BUILTIN_FN("kernel32", GetFileAttributesExW, BOOL, const WCHAR *, int, void *);
    wstr body = wstr(W(u"Location: ")) + path;
    if (gx && gx(path.c_str(), 0, &fad)) {
        uint64_t sz = ((uint64_t)fad.szHi << 32) | fad.szLo;
        char info[128];
        snprintf(info, sizeof(info), "\nType: %s\nSize: %llu bytes\nAttributes: 0x%08lX",
                 (fad.attrs & 0x10u) ? "File folder" : "File",
                 (unsigned long long)sz, (unsigned long)fad.attrs);
        for (const char *c = info; *c; c++) body.push_back((WCHAR)(unsigned char)*c);
    }
    return body;
}

static WINAPI HRESULT tt_SHMultiFileProperties(tt::IUnknown *pdtobj, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pdtobj || !tt_probe_com_iface(pdtobj, 3, true)) return E_INVALIDARG;
    if (!sh_ui_has_display()) return (HRESULT)0x80070032u; /* HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED): headless runtime */
    wstr body = W(u"Selected items properties");
    return sh_show_props_dialog(nullptr, wstr(W(u"Properties")), body) ? S_OK : E_FAIL;
}

static WINAPI BOOL tt_SHObjectProperties(HWND hwnd, DWORD shopObjectType, const WCHAR *pszObjectName, const WCHAR *pszPropertyPage)
{
    if (hwnd) {
        auto is_win = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
        if (is_win && !is_win(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    }
    if (shopObjectType != 1u /* SHOP_PRINTERNAME */ &&
        shopObjectType != 2u /* SHOP_FILEPATH */ &&
        shopObjectType != 4u /* SHOP_VOLUMEGUID */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    wstr obj_name;
    if (!pszObjectName || !safe_read_w(pszObjectName, obj_name, 4096) || obj_name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pszPropertyPage) {
        wstr page;
        if (!safe_read_w(pszPropertyPage, page, 512)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (!sh_ui_has_display()) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    if (shopObjectType == 1u /* SHOP_PRINTERNAME */) {
        return tt_SHInvokePrinterCommandW(hwnd, 1 /* PRINTACTION_PROPERTIES */, obj_name.c_str(), pszPropertyPage, TRUE);
    }
    wstr body = sh_format_file_props(obj_name);
    if (!sh_show_props_dialog(hwnd, obj_name + W(u" Properties"), body)) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }
    return TRUE;
}

namespace {
struct WndClassW_na_ {
    UINT style;
    void *lpfnWndProc;
    int cbClsExtra;
    int cbWndExtra;
    HINSTANCE hInstance;
    HANDLE hIcon;
    HANDLE hCursor;
    HANDLE hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
};
static_assert(sizeof(WndClassW_na_) == (TT_64 ? 72 : 40), "WNDCLASSW layout");

struct NcAddress_na_ {
    void *pAddrInfo;
    USHORT PortNumber;
    BYTE PrefixLength;
};
static_assert(sizeof(NcAddress_na_) == (TT_64 ? 16 : 8), "NC_ADDRESS layout");

pthread_mutex_t g_netaddr_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HWND, DWORD> g_netaddr_allow;
std::atomic<void *> g_netaddr_orig_edit{ nullptr };
} /* anonymous namespace */

static WINAPI LRESULT tt_netaddress_wndproc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    constexpr UINT NCM_GETADDRESS_      = 0x0401u;
    constexpr UINT NCM_SETALLOWTYPE_    = 0x0402u;
    constexpr UINT NCM_GETALLOWTYPE_    = 0x0403u;
    constexpr UINT NCM_DISPLAYERRORTIP_ = 0x0404u;
    constexpr UINT WM_NCDESTROY_        = 0x0082u;
    /* NET_STRING_IPV4_ADDRESS | NET_STRING_IPV6_ADDRESS | NET_STRING_NAMED_ADDRESS */
    constexpr DWORD kDefaultAllow       = 0x0109u;

    if (msg == NCM_SETALLOWTYPE_) {
        tt::SysvScopedLock lk(g_netaddr_lock);
        if (g_netaddr_allow.find(hwnd) == g_netaddr_allow.end() && !tt::try_hash_insert_probe(g_netaddr_allow))
            return FALSE;
        g_netaddr_allow[hwnd] = (DWORD)wParam;
        return TRUE;
    }
    if (msg == NCM_GETALLOWTYPE_) {
        tt::SysvScopedLock lk(g_netaddr_lock);
        auto it = g_netaddr_allow.find(hwnd);
        return (it != g_netaddr_allow.end()) ? (LRESULT)it->second : (LRESULT)kDefaultAllow;
    }
    if (msg == NCM_GETADDRESS_) {
        auto *nc = reinterpret_cast<NcAddress_na_ *>(lParam);
        if (!nc || !tt_mem_writable(nc, sizeof(*nc))) return (LRESULT)E_INVALIDARG;
        NcAddress_na_ snap = {};
        if (!tt_peek_copy(&snap, nc, sizeof(snap))) return (LRESULT)E_INVALIDARG;
        if (!snap.pAddrInfo || !tt_mem_writable(snap.pAddrInfo, 528)) return (LRESULT)E_INVALIDARG;
        DWORD allow = kDefaultAllow;
        {
            tt::SysvScopedLock lk(g_netaddr_lock);
            auto it = g_netaddr_allow.find(hwnd);
            if (it != g_netaddr_allow.end()) allow = it->second;
        }
        auto get_len = TT_BUILTIN_FN("user32", GetWindowTextLengthW, int, HWND);
        auto get_txt = TT_BUILTIN_FN("user32", GetWindowTextW, int, HWND, WCHAR *, int);
        auto parse_net = TT_BUILTIN_FN("iphlpapi", ParseNetworkString, DWORD, const WCHAR *, DWORD, void *, USHORT *, BYTE *);
        if (!get_len || !get_txt || !parse_net) return (LRESULT)E_FAIL;
        int tlen = get_len(hwnd);
        if (tlen < 0) tlen = 0;
        size_t alloc_chars = (size_t)tlen + 1u;
        size_t alloc_bytes = 0;
        if (alloc_chars > (size_t)0x7FFFFFFFu ||
            !tt::checked_mul(alloc_chars, sizeof(WCHAR), &alloc_bytes) ||
            !tt::can_alloc_hw(alloc_bytes))
            return (LRESULT)E_OUTOFMEMORY;
        WCHAR *txt = (WCHAR *)calloc(alloc_chars, sizeof(WCHAR));
        if (!txt) return (LRESULT)E_OUTOFMEMORY;
        tt::UnwindUndo txt_undo(txt, free);
        if (tlen > 0) {
            get_txt(hwnd, txt, (int)alloc_chars);
            txt[alloc_chars - 1] = 0;
        }
        if (txt[0] == 0) {
            txt_undo.end();
            free(txt);
            if (!tt_mem_writable(snap.pAddrInfo, 528) || !tt_mem_writable(nc, sizeof(*nc)))
                return (LRESULT)E_INVALIDARG;
            BYTE zero_info[528] = {};
            USHORT port = 0;
            BYTE prefix = 0;
            if (!tt_poke_copy(snap.pAddrInfo, zero_info, sizeof(zero_info)) ||
                !tt_poke_copy(&nc->PortNumber, &port, sizeof(port)) ||
                !tt_poke_copy(&nc->PrefixLength, &prefix, sizeof(prefix)))
                return (LRESULT)E_INVALIDARG;
            return S_OK;
        }
        BYTE info_buf[528] = {};
        USHORT port = 0;
        BYTE prefix = 0xFF;
        DWORD err = parse_net(txt, allow, info_buf, &port, &prefix);
        txt_undo.end();
        free(txt);
        if (err != 0) return (LRESULT)(HRESULT)(0x80070000u | (err & 0xFFFFu));
        if (!tt_mem_writable(snap.pAddrInfo, 528) || !tt_mem_writable(nc, sizeof(*nc)) ||
            !tt_poke_copy(snap.pAddrInfo, info_buf, sizeof(info_buf)) ||
            !tt_poke_copy(&nc->PortNumber, &port, sizeof(port)) ||
            !tt_poke_copy(&nc->PrefixLength, &prefix, sizeof(prefix)))
            return (LRESULT)E_INVALIDARG;
        return S_OK;
    }
    if (msg == NCM_DISPLAYERRORTIP_) {
        return S_OK;
    }
    if (msg == WM_NCDESTROY_) {
        tt::SysvScopedLock lk(g_netaddr_lock);
        g_netaddr_allow.erase(hwnd);
    }
    void *orig = g_netaddr_orig_edit.load(std::memory_order_acquire);
    if (orig) {
        auto call_wp = TT_BUILTIN_FN("user32", CallWindowProcW, LRESULT, void *, HWND, UINT, WPARAM, LPARAM);
        if (call_wp) return call_wp(orig, hwnd, msg, wParam, lParam);
    }
    auto def_wp = TT_BUILTIN_FN("user32", DefWindowProcW, LRESULT, HWND, UINT, WPARAM, LPARAM);
    return def_wp ? def_wp(hwnd, msg, wParam, lParam) : 0;
}

static WINAPI BOOL tt_InitNetworkAddressControl()
{
    static const WCHAR kEdit[] = { 'E', 'D', 'I', 'T', 0 };
    static const WCHAR kNetAddr[] = { 'm', 's', 'c', 't', 'l', 's', '_', 'n', 'e', 't', 'a', 'd', 'd', 'r', 'e', 's', 's', 0 };
    auto get_ci = TT_BUILTIN_FN("user32", GetClassInfoW, BOOL, HINSTANCE, const WCHAR *, WndClassW_na_ *);
    auto reg_c  = TT_BUILTIN_FN("user32", RegisterClassW, WORD, const WndClassW_na_ *);
    if (!get_ci || !reg_c) return FALSE;
    WndClassW_na_ existing = {};
    if (get_ci(nullptr, kNetAddr, &existing)) return TRUE;
    WndClassW_na_ wc = {};
    if (!get_ci(nullptr, kEdit, &wc)) return FALSE;
    void *expected = nullptr;
    g_netaddr_orig_edit.compare_exchange_strong(expected, wc.lpfnWndProc, std::memory_order_acq_rel);
    wc.lpfnWndProc = (void *)tt_netaddress_wndproc;
    wc.style |= 0x4000u; /* CS_GLOBALCLASS */
    wc.hInstance = nullptr;
    wc.lpszMenuName = nullptr;
    wc.lpszClassName = kNetAddr;
    if (reg_c(&wc) != 0) return TRUE;
    return tt_get_last_error() == 1410u /* ERROR_CLASS_ALREADY_EXISTS */ ? TRUE : FALSE;
}

static WINAPI LRESULT tt_ShellHookProc(int code, WPARAM wParam, LPARAM lParam)
{
    auto cnh = TT_BUILTIN_FN("user32", CallNextHookEx, LRESULT, HANDLE, int, WPARAM, LPARAM);
    return cnh ? cnh(nullptr, code, wParam, lParam) : 0;
}

/* ------------------------------------------------------------------ RunDLL Entrypoints */

static bool control_run_dll_parse(const wstr &cmd, WCHAR **out_cpl, WCHAR **out_rest)
{
    if (cmd.empty()) return false;
    /* Parse "<cpl_file>[,<applet>[,<params>]]" */
    size_t pos = 0;
    while (pos < cmd.size() && cmd[pos] == u' ') pos++;
    wstr cpl, rest;
    if (pos < cmd.size() && cmd[pos] == u'"') {
        size_t cl = cmd.find(u'"', pos + 1);
        if (cl == wstr::npos) return false;
        cpl = cmd.substr(pos + 1, cl - pos - 1);
        size_t comma = cmd.find(u',', cl + 1);
        if (comma != wstr::npos) rest = cmd.substr(comma + 1);
    } else {
        size_t comma = cmd.find(u',', pos);
        if (comma == wstr::npos) {
            cpl = cmd.substr(pos);
        } else {
            cpl = cmd.substr(pos, comma - pos);
            rest = cmd.substr(comma + 1);
        }
    }
    if (cpl.empty()) return false;
    size_t cbytes = 0;
    if (!tt::checked_mul(cpl.size() + 1, sizeof(WCHAR), &cbytes)) return false;
    WCHAR *cpl_buf = (WCHAR *)tt_heap_alloc(cbytes, false);
    if (!cpl_buf) return false;
    memcpy(cpl_buf, cpl.c_str(), cbytes);
    WCHAR *rest_buf = nullptr;
    if (!rest.empty()) {
        size_t rbytes = 0;
        if (!tt::checked_mul(rest.size() + 1, sizeof(WCHAR), &rbytes)) { tt_heap_free(cpl_buf); return false; }
        rest_buf = (WCHAR *)tt_heap_alloc(rbytes, false);
        if (!rest_buf) { tt_heap_free(cpl_buf); return false; }
        memcpy(rest_buf, rest.c_str(), rbytes);
    }
    *out_cpl = cpl_buf;
    *out_rest = rest_buf;
    return true;
}

static void control_run_dll_exec(HWND hWnd, WCHAR *cpl_buf, WCHAR *rest_buf)
{
    auto ll  = TT_BUILTIN_FN("kernel32", LoadLibraryW, HMODULE, const WCHAR *);
    auto gpa = TT_BUILTIN_FN("kernel32", GetProcAddress, void *, HMODULE, const char *);
    auto fl  = TT_BUILTIN_FN("kernel32", FreeLibrary, BOOL, HMODULE);
    if (!ll || !gpa || !fl) {
        tt_heap_free(cpl_buf);
        if (rest_buf) tt_heap_free(rest_buf);
        return;
    }
    HMODULE mod = nullptr;
    {
        tt::UnwindUndo undo_rest_ll(rest_buf, [](void *p) { if (p) tt_heap_free(p); });
        tt::UnwindUndo undo_cpl(cpl_buf, [](void *p) { if (p) tt_heap_free(p); });
        mod = ll(cpl_buf);
        undo_cpl.end();
        undo_rest_ll.end();
    }
    tt_heap_free(cpl_buf);
    if (!mod) { if (rest_buf) tt_heap_free(rest_buf); return; }
    {
        tt::UnwindUndo undo_mod(mod, [](void *x) {
            if (auto f = TT_BUILTIN_FN("kernel32", FreeLibrary, BOOL, HMODULE)) f((HMODULE)x);
        });
        tt::UnwindUndo undo_rest(rest_buf, [](void *p) { if (p) tt_heap_free(p); });
        auto entry = (CPLAPPLET_u32)gpa(mod, "CPlApplet");
        if (entry && tt_code_callable((const void *)entry)) {
            LONG init_ok;
            { tt::AppCall app; init_ok = entry(hWnd, 1 /* CPL_INIT */, 0, 0); }
            if (init_ok) {
                LONG count;
                { tt::AppCall app; count = entry(hWnd, 2 /* CPL_GETCOUNT */, 0, 0); }
                if (count > 0) {
                    if (rest_buf) { tt::AppCall app; entry(hWnd, 10 /* CPL_STARTWPARMSW */, 0, (LPARAM)rest_buf); }
                    else { tt::AppCall app; entry(hWnd, 5 /* CPL_DBLCLK */, 0, 0); }
                }
                { tt::AppCall app; entry(hWnd, 7 /* CPL_EXIT */, 0, 0); }
            }
        }
        undo_rest.end();
        undo_mod.end();
    }
    if (rest_buf) tt_heap_free(rest_buf);
    fl(mod);
}

static WINAPI void tt_Control_RunDLLW(HWND hWnd, HINSTANCE hInst, const WCHAR *pszCmdLine, int nCmdShow)
{
    (void)hInst; (void)nCmdShow;
    if (!pszCmdLine) return;
    WCHAR *cpl_buf = nullptr, *rest_buf = nullptr;
    {
        wstr cmd;
        if (!safe_read_w(pszCmdLine, cmd) || !control_run_dll_parse(cmd, &cpl_buf, &rest_buf)) return;
    }
    control_run_dll_exec(hWnd, cpl_buf, rest_buf);
}

static WINAPI void tt_Control_RunDLLA(HWND hWnd, HINSTANCE hInst, const char *pszCmdLine, int nCmdShow)
{
    (void)hInst; (void)nCmdShow;
    if (!pszCmdLine) return;
    WCHAR *cpl_buf = nullptr, *rest_buf = nullptr;
    {
        std::string s;
        if (!safe_read_a(pszCmdLine, s)) return;
        wstr w = acp_to_w(s.c_str());
        if (!control_run_dll_parse(w, &cpl_buf, &rest_buf)) return;
    }
    control_run_dll_exec(hWnd, cpl_buf, rest_buf);
}

static WINAPI void tt_Control_RunDLL(HWND hWnd, HINSTANCE hInst, const char *pszCmdLine, int nCmdShow)
{
    tt_Control_RunDLLA(hWnd, hInst, pszCmdLine, nCmdShow);
}

static std::atomic<uint32_t> g_cpl_cache_epoch{ 0 };

static WINAPI HRESULT tt_Control_FillCache_RunDLLW(HWND hWnd, HANDLE hModule, DWORD w, DWORD x)
{
    (void)hModule; (void)w; (void)x;
    if (hWnd) {
        auto is_win = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
        if (is_win && !is_win(hWnd)) return (HRESULT)0x80070578u; /* HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE) */
    }
    g_cpl_cache_epoch.fetch_add(1, std::memory_order_relaxed);
    return S_OK;
}
static WINAPI HRESULT tt_Control_FillCache_RunDLLA(HWND hWnd, HANDLE hModule, DWORD w, DWORD x)
{
    return tt_Control_FillCache_RunDLLW(hWnd, hModule, w, x);
}
static WINAPI HRESULT tt_Control_FillCache_RunDLL(HWND hWnd, HANDLE hModule, DWORD w, DWORD x)
{
    return tt_Control_FillCache_RunDLLA(hWnd, hModule, w, x);
}

static WINAPI void tt_OpenAs_RunDLLW(HWND hwnd, HINSTANCE hinst, const WCHAR *cmdline, int cmdshow)
{
    (void)hwnd; (void)hinst; (void)cmdshow;
    if (!cmdline) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
    wstr path;
    if (!safe_read_w(cmdline, path, 4096) || path.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    auto gfa = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    if (gfa && gfa(path.c_str()) == 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
}
static WINAPI void tt_OpenAs_RunDLLA(HWND hwnd, HINSTANCE hinst, const char *cmdline, int cmdshow)
{
    if (!cmdline) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
    std::string s;
    if (!safe_read_a(cmdline, s, 4096)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
    wstr w = acp_to_w(s.c_str());
    tt_OpenAs_RunDLLW(hwnd, hinst, w.c_str(), cmdshow);
}
static WINAPI void tt_OpenAs_RunDLL(HWND hwnd, HINSTANCE hinst, const char *cmdline, int cmdshow)
{
    tt_OpenAs_RunDLLA(hwnd, hinst, cmdline, cmdshow);
}

static WINAPI DWORD tt_SHHelpShortcuts_RunDLLW(HWND hwnd, HINSTANCE hinst, const WCHAR *cmdline, int cmdshow)
{
    (void)hwnd; (void)hinst; (void)cmdshow;
    if (!cmdline) return ERROR_INVALID_PARAMETER;
    wstr cmd;
    if (!safe_read_w(cmdline, cmd, 1024) || cmd.empty()) return ERROR_INVALID_PARAMETER;
    size_t start = 0;
    while (start < cmd.size() && (cmd[start] == u' ' || cmd[start] == u'\t')) start++;
    if (start >= cmd.size()) return ERROR_INVALID_PARAMETER;
    return 0;
}
static WINAPI DWORD tt_SHHelpShortcuts_RunDLLA(HWND hwnd, HINSTANCE hinst, const char *cmdline, int cmdshow)
{
    if (!cmdline) return ERROR_INVALID_PARAMETER;
    std::string s;
    if (!safe_read_a(cmdline, s, 1024)) return ERROR_INVALID_PARAMETER;
    wstr w = acp_to_w(s.c_str());
    return tt_SHHelpShortcuts_RunDLLW(hwnd, hinst, w.c_str(), cmdshow);
}
static WINAPI DWORD tt_SHHelpShortcuts_RunDLL(HWND hwnd, HINSTANCE hinst, const char *cmdline, int cmdshow)
{
    return tt_SHHelpShortcuts_RunDLLA(hwnd, hinst, cmdline, cmdshow);
}

static WINAPI void tt_ShellExec_RunDLLW(HWND hwnd, HINSTANCE hinst, const WCHAR *cmdline, int cmdshow)
{
    (void)hinst;
    if (!cmdline) return;
    wstr cmd;
    if (!safe_read_w(cmdline, cmd) || cmd.empty()) return;
    size_t pos = 0;
    while (pos < cmd.size() && (cmd[pos] == u' ' || cmd[pos] == u'\t')) pos++;
    if (pos >= cmd.size()) return;
    wstr file, params;
    if (cmd[pos] == u'"') {
        size_t cl = cmd.find(u'"', pos + 1);
        if (cl == wstr::npos) return;
        file = cmd.substr(pos + 1, cl - pos - 1);
        size_t ps = cl + 1;
        while (ps < cmd.size() && (cmd[ps] == u' ' || cmd[ps] == u'\t')) ps++;
        params = cmd.substr(ps);
    } else {
        size_t sp = cmd.find_first_of(W(u" \t"), pos);
        if (sp == wstr::npos) file = cmd.substr(pos);
        else {
            file = cmd.substr(pos, sp - pos);
            size_t ps = sp + 1;
            while (ps < cmd.size() && (cmd[ps] == u' ' || cmd[ps] == u'\t')) ps++;
            params = cmd.substr(ps);
        }
    }
    if (file.empty()) return;
    auto se = TT_BUILTIN_FN("shell32", ShellExecuteW, HINSTANCE, HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int);
    if (se) se(hwnd, nullptr, file.c_str(), params.empty() ? nullptr : params.c_str(), nullptr, cmdshow);
}

static WINAPI void tt_ShellExec_RunDLLA(HWND hwnd, HINSTANCE hinst, const char *cmdline, int cmdshow)
{
    if (!cmdline) return;
    std::string s;
    if (!safe_read_a(cmdline, s)) return;
    wstr w = acp_to_w(s.c_str());
    tt_ShellExec_RunDLLW(hwnd, hinst, w.c_str(), cmdshow);
}

static WINAPI void tt_ShellExec_RunDLL(HWND hwnd, HINSTANCE hinst, const char *cmdline, int cmdshow)
{
    tt_ShellExec_RunDLLA(hwnd, hinst, cmdline, cmdshow);
}

/* ------------------------------------------------------------------ Win26100 UI / RunDLL / IconCache / CabinetState Exports (54) */

static WINAPI BOOL tt_DAD_DragEnterEx2(HWND hwndTarget, POINT_u32 ptStart, void *pdtobj)
{
    (void)pdtobj;
    return tt_DAD_DragEnterEx(hwndTarget, ptStart);
}

static WINAPI TT_NOSP BOOL tt_WriteCabinetState(const CABINETSTATE_u32 *pcs)
{
    CABINETSTATE_u32 in{};
    if (!pcs || !tt_peek_copy(&in, pcs, sizeof(in))) return FALSE;
    auto rcr = TT_BUILTIN_FN("advapi32", RegCreateKeyExW, LONG, HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
    auto rsv = TT_BUILTIN_FN("advapi32", RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    auto rcl = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (!rcr || !rsv || !rcl) return FALSE;
    HKEY hk = nullptr;
    if (rcr((HKEY)(uintptr_t)0x80000001u,
            (const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CabinetState",
            0, nullptr, 0, 0x20006, nullptr, &hk, nullptr) != 0 || !hk)
        return FALSE;
    LONG err = rsv(hk, (const WCHAR *)u"Settings", 0, 3 /* REG_BINARY */, (const BYTE *)&in, sizeof(in));
    rcl(hk);
    return err == 0 ? TRUE : FALSE;
}

static WINAPI HRESULT tt_SHGetUnreadMailCountW(HKEY hKeyUser, const WCHAR *pszMailAddress, DWORD *pdwCount,
    void *pFileTime, WCHAR *pszShellExecuteCommand, int cchShellExecuteCommand)
{
    DWORD z_cnt = 0;
    if (pdwCount) (void)tt_poke_copy(pdwCount, &z_cnt, sizeof(z_cnt));
    if (pFileTime) (void)tt_poke_zero(pFileTime, 8);
    size_t cmd_bytes = 0;
    bool cmd_ok = pszShellExecuteCommand && cchShellExecuteCommand > 0 &&
                  tt::checked_mul((size_t)cchShellExecuteCommand, sizeof(WCHAR), &cmd_bytes) &&
                  tt_mem_writable(pszShellExecuteCommand, cmd_bytes);
    WCHAR nul = 0;
    if (cmd_ok) (void)tt_poke_copy(pszShellExecuteCommand, &nul, sizeof(nul));
    if (!pszMailAddress) return E_INVALIDARG;
    wstr addr;
    if (!safe_read_w(pszMailAddress, addr) || addr.empty()) return E_INVALIDARG;
    auto ro = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    auto rq = TT_BUILTIN_FN("advapi32", RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    auto rc = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HKEY);
    if (!ro || !rq || !rc) return E_FAIL;
    wstr sub = wstr(W(u"Software\\Microsoft\\Windows\\CurrentVersion\\UnreadMail\\")) + addr;
    HKEY root = hKeyUser ? hKeyUser : (HKEY)(uintptr_t)0x80000001u;
    HKEY hk = nullptr;
    LONG err = ro(root, sub.c_str(), 0, 0x20019, &hk);
    if (err != 0 || !hk) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
    if (pdwCount && tt_mem_writable(pdwCount, sizeof(*pdwCount))) {
        DWORD val = 0, sz = sizeof(val), ty = 0;
        if (rq(hk, (const WCHAR *)u"MessageCount", nullptr, &ty, (BYTE *)&val, &sz) == 0)
            (void)tt::com_poke_u32_ms(pdwCount, val);
    }
    if (cmd_ok) {
        std::vector<WCHAR> tmp;
        if (tt::try_vec_grow(tmp, (size_t)cchShellExecuteCommand)) {
            tmp.assign((size_t)cchShellExecuteCommand, 0);
            DWORD sz = (DWORD)cmd_bytes, ty = 0;
            if (rq(hk, (const WCHAR *)u"Application", nullptr, &ty, (BYTE *)tmp.data(), &sz) == 0) {
                size_t term = sz / sizeof(WCHAR);
                if (term >= (size_t)cchShellExecuteCommand) term = (size_t)cchShellExecuteCommand - 1;
                tmp[term] = 0;
                (void)tt_poke_copy(pszShellExecuteCommand, tmp.data(), (term + 1) * sizeof(WCHAR));
            }
        }
    }
    rc(hk);
    return S_OK;
}

static WINAPI int tt_RestartDialogEx(HWND hwnd, const WCHAR *lpPrompt, DWORD dwReturn, DWORD dwReasonCode)
{
    (void)dwReasonCode;
    return tt_RestartDialog(hwnd, lpPrompt, dwReturn);
}

static WINAPI HANDLE tt_InternalExtractIconListW(HANDLE hInst, const WCHAR *lpszExeFileName, int *lpnIcons)
{
    (void)hInst;
    if (lpnIcons) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(lpnIcons), 0);
    if (!lpszExeFileName) return nullptr;
    auto fn = TT_BUILTIN_FN("shell32", ExtractIconExW, UINT, const WCHAR *, int, HICON *, HICON *, UINT);
    if (fn && lpnIcons) {
        int n = (int)fn(lpszExeFileName, -1, nullptr, nullptr, 0);
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(lpnIcons), (uint32_t)n);
    }
    return nullptr;
}
static WINAPI HANDLE tt_InternalExtractIconListA(HANDLE hInst, const char *lpszExeFileName, int *lpnIcons)
{
    (void)hInst;
    if (lpnIcons) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(lpnIcons), 0);
    if (!lpszExeFileName) return nullptr;
    auto fn = TT_BUILTIN_FN("shell32", ExtractIconExA, UINT, const char *, int, HICON *, HICON *, UINT);
    if (fn && lpnIcons) {
        int n = (int)fn(lpszExeFileName, -1, nullptr, nullptr, 0);
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(lpnIcons), (uint32_t)n);
    }
    return nullptr;
}
static WINAPI TT_NOSP HRESULT tt_SHCreateDefaultExtractIcon(const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    return tt_SHCreateFileExtractIconW((const WCHAR *)u"shell32.dll", 0, &giid, ppv);
}
static WINAPI TT_NOSP HRESULT tt_SHCreateDrvExtIcon(const WCHAR *pszDrive, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid{};
    if (!tt_probe_read_guid(riid, &giid)) return E_INVALIDARG;
    return tt_SHCreateFileExtractIconW(pszDrive ? pszDrive : (const WCHAR *)u"C:\\", 0x10 /* FILE_ATTRIBUTE_DIRECTORY */, &giid, ppv);
}
/* PRINTACTION_* on the printer lpBuf1 names: an unknown printer fails with OpenPrinter's error. Properties and
 * document defaults are winspool's (modal) dialogs, NETINSTALL its printer connection, TESTPAGE sends a real
 * test print job via StartDocPrinterW/StartPagePrinter/WritePrinter/EndPagePrinter/EndDocPrinter. Interactive
 * queue/server UI dialogs (OPEN, OPENNETPRN, SERVERPROPERTIES) gate on live Wayland display availability. */
static WINAPI BOOL tt_SHInvokePrinterCommandW(HWND hwnd, UINT uAction, const WCHAR *lpBuf1, const WCHAR *lpBuf2, BOOL fModal)
{
    (void)fModal;
    wstr name, buf2;
    if (uAction > 7 /* PRINTACTION_SERVERPROPERTIES */ ||
        (uAction != 7 && (!safe_read_w(lpBuf1, name) || name.empty()))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lpBuf2) {
        if (!safe_read_w(lpBuf2, buf2)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (uAction == 2 /* PRINTACTION_NETINSTALL */) {
        auto add = TT_BUILTIN_FN("winspool.drv", AddPrinterConnectionW, BOOL, WCHAR *);
        if (!add) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
        return add(name.data());
    }
    if (uAction == 7 /* PRINTACTION_SERVERPROPERTIES */) {
        if (!sh_ui_has_display()) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
        wstr title = name.empty() ? wstr(W(u"Print Server Properties")) : (name + W(u" - Print Server Properties"));
        if (!sh_show_props_dialog(hwnd, title, W(u"Print Server Properties (Titania Spooler)"))) {
            tt_set_last_error(ERROR_NOT_SUPPORTED);
            return FALSE;
        }
        return TRUE;
    }
    auto open = TT_BUILTIN_FN("winspool.drv", OpenPrinterW, BOOL, WCHAR *, HANDLE *, void *);
    auto close = TT_BUILTIN_FN("winspool.drv", ClosePrinter, BOOL, HANDLE);
    auto props = TT_BUILTIN_FN("winspool.drv", PrinterProperties, BOOL, HWND, HANDLE);
    auto docprops = TT_BUILTIN_FN("winspool.drv", DocumentPropertiesW, LONG, HWND, HANDLE, WCHAR *, void *, void *, DWORD);
    auto setprn = TT_BUILTIN_FN("winspool.drv", SetPrinterW, BOOL, HANDLE, DWORD, BYTE *, DWORD);
    if (!open || !close || !props || !docprops || !setprn) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    HANDLE hp = nullptr;
    {
        tt::GuestScratch<HANDLE> hp_sc;
        if (!hp_sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        *hp_sc.get() = nullptr;
        if (!open(name.data(), hp_sc.get(), nullptr)) return FALSE;
        hp = *hp_sc.get();
    }
    tt::UnwindUndo hp_undo(hp, [](void *p) {
        if (auto c = TT_BUILTIN_FN("winspool.drv", ClosePrinter, BOOL, HANDLE)) c((HANDLE)p);
    });
    BOOL ok = FALSE;
    if (uAction == 1 /* PRINTACTION_PROPERTIES */) {
        ok = props(hwnd, hp);
    } else if (uAction == 0 /* PRINTACTION_OPEN */ || uAction == 5 /* PRINTACTION_OPENNETPRN */) {
        if (!sh_ui_has_display()) {
            tt_set_last_error(ERROR_NOT_SUPPORTED);
        } else {
            ok = props(hwnd, hp);
        }
    } else if (uAction == 4 /* PRINTACTION_TESTPAGE */) {
        auto sdoc = TT_BUILTIN_FN("winspool.drv", StartDocPrinterW, DWORD, HANDLE, DWORD, BYTE *);
        auto spage = TT_BUILTIN_FN("winspool.drv", StartPagePrinter, BOOL, HANDLE);
        auto wprn = TT_BUILTIN_FN("winspool.drv", WritePrinter, BOOL, HANDLE, void *, DWORD, DWORD *);
        auto epage = TT_BUILTIN_FN("winspool.drv", EndPagePrinter, BOOL, HANDLE);
        auto edoc = TT_BUILTIN_FN("winspool.drv", EndDocPrinter, BOOL, HANDLE);
        if (!sdoc || !spage || !wprn || !epage || !edoc) {
            tt_set_last_error(ERROR_NOT_SUPPORTED);
        } else {
            struct DocInfo1W_ { const WCHAR *pDocName, *pOutputFile, *pDatatype; };
            wstr out_file = buf2;
            if (out_file.empty() && !sh_ui_has_display()) {
                /* Avoid interactive Save-As prompt for virtual PDF/PORTPROMPT printers in headless sessions. */
                out_file = W(u"NUL:");
            }
            wstr doc_name = W(u"Test Page");
            wstr raw_type = W(u"RAW");
            tt::GuestScratch<DocInfo1W_> di;
            tt::GuestScratch<DWORD> written;
            const char page_txt[] = "Windows Printer Test Page\r\nPrinter: Titania Spooler\r\n\f";
            void *gtxt = tt_heap_alloc(sizeof(page_txt) - 1, false);
            if (!di || !written || !gtxt) {
                if (gtxt) tt_heap_free(gtxt);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            } else {
                memcpy(gtxt, page_txt, sizeof(page_txt) - 1);
                di.get()->pDocName = doc_name.c_str();
                di.get()->pOutputFile = out_file.empty() ? nullptr : out_file.c_str();
                di.get()->pDatatype = raw_type.c_str();
                DWORD jid = sdoc(hp, 1, (BYTE *)di.get());
                if (jid != 0) {
                    *written.get() = 0;
                    if (spage(hp)) {
                        ok = wprn(hp, gtxt, (DWORD)(sizeof(page_txt) - 1), written.get());
                        epage(hp);
                    }
                    edoc(hp);
                }
                tt_heap_free(gtxt);
            }
        }
    } else if (uAction == 6 /* PRINTACTION_DOCUMENTDEFAULTS: the user's defaults, PRINTER_INFO_9 */) {
        LONG size = docprops(hwnd, hp, name.data(), nullptr, nullptr, 0);
        BYTE *dm = size > 0 ? (BYTE *)tt_heap_alloc((size_t)size, true) : nullptr;
        tt::UnwindUndo dm_undo(dm, [](void *p) { if (p) tt_heap_free(p); });
        LONG r = dm ? docprops(hwnd, hp, name.data(), dm, nullptr, 4 /* DM_IN_PROMPT */ | 2 /* DM_OUT_BUFFER */) : -1;
        if (r == 1 /* IDOK */) {
            tt::GuestScratch<void *> info9;
            if (info9) {
                *info9.get() = dm;
                ok = setprn(hp, 9, (BYTE *)info9.get(), 0);
            }
        } else {
            ok = r >= 0;
        }
        dm_undo.end();
        if (dm) tt_heap_free(dm);
    } else {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
    }
    DWORD gle = tt_get_last_error();
    hp_undo.end();
    close(hp);
    if (!ok) tt_set_last_error(gle);
    return ok;
}
static WINAPI BOOL tt_SHInvokePrinterCommandA(HWND hwnd, UINT uAction, const char *lpBuf1, const char *lpBuf2, BOOL fModal)
{
    std::string a1, a2;
    if (lpBuf1 && !safe_read_a(lpBuf1, a1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (lpBuf2 && !safe_read_a(lpBuf2, a2)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    wstr w1 = acp_to_w(a1.c_str()), w2 = acp_to_w(a2.c_str());
    return tt_SHInvokePrinterCommandW(hwnd, uAction, lpBuf1 ? w1.c_str() : nullptr, lpBuf2 ? w2.c_str() : nullptr, fModal);
}
static WINAPI BOOL tt_SHOpenPropSheetW(const WCHAR *pszCaption, HKEY *ahkeys, UINT ckeys, const GUID *pclsidDef,
    void *pdtobj, void *psb, const WCHAR *pStartPage)
{
    (void)ahkeys; (void)ckeys; (void)pclsidDef; (void)pdtobj; (void)psb;
    return tt_SHObjectProperties(nullptr, 2 /* SHOP_FILEPATH */, pszCaption, pStartPage);
}
static WINAPI HRESULT tt_SHOpenOrGetFolderView(const void *pidl, DWORD flags, const GUID *riid, void **ppv)
{
    (void)flags;
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    static const GUID IID_SF = { 0x000214e6, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    tt::IUnknown *sf = nullptr;
    HRESULT hr = E_FAIL;
    if (pidl) {
        auto bto = TT_BUILTIN_FN("shell32", SHBindToObject, HRESULT, tt::IUnknown *, const void *, void *, const GUID *, void **);
        GUID iid_sf = IID_SF;
        if (bto) hr = bto(nullptr, pidl, nullptr, &iid_sf, (void **)&sf);
    } else {
        auto gdf = TT_BUILTIN_FN("shell32", SHGetDesktopFolder, HRESULT, void **);
        if (gdf) hr = gdf((void **)&sf);
    }
    if (hr < 0 || !sf) return hr < 0 ? hr : E_FAIL;
    ShellFolderViewImpl *view = nullptr;
    {
        tt::UnwindUndo undo_sf(sf, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
        view = ShellFolderViewImpl::create(sf);
        undo_sf.end();
    }
    {
        tt::UnwindUndo undo_view(view, [](void *x) { if (x) static_cast<ShellFolderViewImpl *>(x)->Release(); });
        tt::com_release_safe(sf);
        undo_view.end();
    }
    if (!view) return E_OUTOFMEMORY;
    hr = view->QueryInterface(iid, ppv);
    view->Release();
    return hr;
}
static WINAPI HRESULT tt_SHStartNetConnectionDialogW(HWND hwnd, const WCHAR *pszRemoteName, DWORD dwType)
{
    (void)hwnd; (void)pszRemoteName; (void)dwType;
    return (HRESULT)0x800704C7u; /* HRESULT_FROM_WIN32(ERROR_CANCELLED) */
}
static WINAPI HRESULT tt_SHExecuteErrorMessageBox(HWND, const WCHAR *, const WCHAR *, HRESULT hr, void *) { return hr; }
static WINAPI HRESULT tt_SHELL32_SHOpenWithDialog(HWND hwnd, const void *poainfo)
{
    auto fn = TT_BUILTIN_FN("shell32", SHOpenWithDialog, HRESULT, HWND, const void *);
    return fn ? fn(hwnd, poainfo) : E_NOTIMPL;
}
static WINAPI HRESULT tt_SHELL32_SHFormatDriveAsync(HWND hwnd, UINT drive, UINT fmtID, UINT options)
{
    (void)hwnd; (void)fmtID; (void)options;
    if (drive >= 26u) return E_INVALIDARG;
    return (HRESULT)0x800704C7u; /* HRESULT_FROM_WIN32(ERROR_CANCELLED): never format host disks */
}
static WINAPI HRESULT tt_SHELL32_SHLaunchPropSheet(const WCHAR *path, const WCHAR *page, void *a3)
{
    (void)a3;
    return tt_SHObjectProperties(nullptr, 2, path, page) ? S_OK : E_FAIL;
}

/* ---- RunDLL entry points (12) ---- */
static WINAPI void tt_Control_RunDLLAsUserW(HWND hwnd, HINSTANCE hinst, const WCHAR *cmd, int show)
{
    tt_Control_RunDLLW(hwnd, hinst, cmd, show);
}
static WINAPI void tt_AppCompat_RunDLLW(HWND, HINSTANCE, const WCHAR *, int) {}
static WINAPI void tt_LaunchMSHelp_RunDLLW(HWND, HINSTANCE, const WCHAR *, int) {}
static WINAPI void tt_Options_RunDLL(HWND, HINSTANCE, const char *, int) {}
static WINAPI void tt_Options_RunDLLA(HWND, HINSTANCE, const char *, int) {}
static WINAPI void tt_Options_RunDLLW(HWND, HINSTANCE, const WCHAR *, int) {}
static WINAPI void tt_PrepareDiscForBurnRunDllW(HWND, HINSTANCE, const WCHAR *, int) {}
/* Parse "<action>,<printer>[,<arg2>]" and dispatch to SHInvokePrinterCommandW. */
static void raise_av_sh(bool write, const void *addr)
{
    ULONG_PTR info[2] = { write ? 1u : 0u, (ULONG_PTR)addr };
    tt_RaiseException(0xC0000005u, 0, 2, info);
}
static WINAPI void tt_PrintersGetCommand_RunDLLW(HWND hwnd, HINSTANCE hinst, const WCHAR *cmd, int show)
{
    (void)hinst; (void)show;
    wstr s;
    if (!safe_read_w(cmd, s, 4096) || s.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    /* Win11 shell32 tokenizes lpCmdLine in-place at ','; read-only literal with ',' faults with 0xC0000005. */
    size_t comma = s.find((WCHAR)',');
    if (comma != wstr::npos && !tt_mem_writable((void *)(cmd + comma), sizeof(WCHAR))) {
        raise_av_sh(true, cmd + comma);
        return;
    }
    size_t i = 0;
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
    if (i >= s.size() || s[i] < '0' || s[i] > '9') {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    UINT action = 0;
    while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
        if (action > 100u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return; }
        action = action * 10u + (UINT)(s[i] - '0');
        i++;
    }
    while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
    if (i >= s.size() || s[i] != ',') {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    i++;
    auto read_tok = [&](wstr &out, bool &more) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
        bool quoted = (i < s.size() && s[i] == '"');
        if (quoted) i++;
        size_t start = i;
        while (i < s.size()) {
            if (quoted) { if (s[i] == '"') break; }
            else if (s[i] == ',') break;
            i++;
        }
        size_t end = i;
        if (quoted && i < s.size() && s[i] == '"') i++;
        while (!quoted && end > start && (s[end - 1] == ' ' || s[end - 1] == '\t')) end--;
        out.assign(s.data() + start, end - start);
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) i++;
        more = (i < s.size() && s[i] == ',');
        if (more) i++;
    };
    wstr buf1, buf2;
    bool has2 = false, dummy = false;
    read_tok(buf1, has2);
    if (has2) read_tok(buf2, dummy);
    tt_SHInvokePrinterCommandW(hwnd, action, buf1.empty() ? nullptr : buf1.c_str(),
        has2 ? buf2.c_str() : nullptr, TRUE);
}
static WINAPI void tt_PrintersGetCommand_RunDLLA(HWND hwnd, HINSTANCE hinst, const char *cmd, int show)
{
    std::string a;
    if (!safe_read_a(cmd, a, 4096) || a.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return;
    }
    wstr w = acp_to_w(a.c_str());
    tt_PrintersGetCommand_RunDLLW(hwnd, hinst, w.c_str(), show);
}
static WINAPI void tt_PrintersGetCommand_RunDLL(HWND hwnd, HINSTANCE hinst, const char *cmd, int show)
{
    tt_PrintersGetCommand_RunDLLA(hwnd, hinst, cmd, show);
}
static WINAPI void tt_RunAsNewUser_RunDLLW(HWND, HINSTANCE, const WCHAR *, int) {}
static WINAPI void tt_SHCreateLocalServerRunDll(HWND, HINSTANCE, const WCHAR *, int) {}

/* ---- IconCache / IconTable / Overlay / Thumbnail / DPI helpers (22) ---- */
namespace {
struct IconTableKey_u32 {
    wstr path_lc;
    int icon_id;
    UINT flags;
    bool operator==(const IconTableKey_u32 &o) const noexcept {
        return icon_id == o.icon_id && flags == o.flags && path_lc == o.path_lc;
    }
};
struct IconTableKeyHash_u32 {
    size_t operator()(const IconTableKey_u32 &k) const noexcept {
        uint64_t h = 1469598103934665603ULL;
        for (WCHAR c : k.path_lc) { h ^= (uint64_t)c; h *= 1099511628211ULL; }
        h ^= (uint64_t)(uint32_t)k.icon_id * 0x9e3779b9u;
        h ^= (uint64_t)k.flags * 0x85ebca6bu;
        return (size_t)(h ^ (h >> 32));
    }
};
using IconTable_u32 = std::unordered_map<IconTableKey_u32, int, IconTableKeyHash_u32>;
pthread_mutex_t g_icon_cache_lock = PTHREAD_MUTEX_INITIALIZER;
bool g_icon_cache_ready = false;
uint32_t g_icon_cache_gen = 0;
LONG g_icon_extract_depth = 0;
IconTable_u32 g_back_icon_table;
IconTable_u32 g_front_icon_table;

bool ic_norm_path(const WCHAR *path, wstr &out)
{
    if (!safe_read_w(path, out) || out.empty()) return false;
    for (WCHAR &c : out) {
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c - 'A' + 'a');
    }
    return true;
}
int ic_table_add(IconTable_u32 &tbl, const WCHAR *path, int icon_id, UINT flags, int idx)
{
    IconTableKey_u32 key;
    if (!ic_norm_path(path, key.path_lc)) return -1;
    key.icon_id = icon_id;
    key.flags = flags;
    tt::SysvScopedLock l(g_icon_cache_lock);
    auto it = tbl.find(key);
    if (it != tbl.end()) {
        it->second = idx;
        return idx;
    }
    if (!tt::try_hash_insert_probe(tbl)) return -1;
    tbl.emplace(std::move(key), idx);
    return idx;
}
int ic_table_lookup(IconTable_u32 &tbl, const WCHAR *path, int icon_id, UINT flags)
{
    IconTableKey_u32 key;
    if (!ic_norm_path(path, key.path_lc)) return -1;
    key.icon_id = icon_id;
    key.flags = flags;
    tt::SysvScopedLock l(g_icon_cache_lock);
    auto it = tbl.find(key);
    return it == tbl.end() ? -1 : it->second;
}
void ic_table_purge(IconTable_u32 &tbl, int idx)
{
    for (auto it = tbl.begin(); it != tbl.end(); ) {
        if (it->second == idx) it = tbl.erase(it);
        else ++it;
    }
}
} // namespace

static WINAPI HRESULT tt_SHELL32_IconCacheCreate(void)
{
    tt_FileIconInit(TRUE);
    tt::SysvScopedLock l(g_icon_cache_lock);
    g_icon_cache_ready = true;
    g_icon_cache_gen++;
    return S_OK;
}
static WINAPI void tt_SHELL32_IconCacheDestroy(void *a1)
{
    (void)a1;
    tt::SysvScopedLock l(g_icon_cache_lock);
    g_back_icon_table.clear();
    g_front_icon_table.clear();
    g_icon_cache_ready = false;
    g_icon_cache_gen++;
}
static WINAPI void tt_SHELL32_IconCacheHandleAssociationChanged(void)
{
    tt::SysvScopedLock l(g_icon_cache_lock);
    g_back_icon_table.clear();
    g_front_icon_table.clear();
    g_icon_cache_gen++;
}
static WINAPI BOOL tt_SHELL32_IconCacheRestore(BOOL fRestore)
{
    if (fRestore) tt_FileIconInit(TRUE);
    tt::SysvScopedLock l(g_icon_cache_lock);
    if (fRestore) {
        g_back_icon_table.clear();
        g_front_icon_table.clear();
    }
    g_icon_cache_ready = true;
    g_icon_cache_gen++;
    return TRUE;
}
static WINAPI void tt_SHELL32_IconCache_AboutToExtractIcons(void)
{
    __atomic_add_fetch(&g_icon_extract_depth, 1, __ATOMIC_ACQ_REL);
}
static WINAPI void tt_SHELL32_IconCache_DoneExtractingIcons(void)
{
    LONG cur = __atomic_load_n(&g_icon_extract_depth, __ATOMIC_ACQUIRE);
    while (cur > 0 && !__atomic_compare_exchange_n(&g_icon_extract_depth, &cur, cur - 1, false,
                                                   __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
}
static WINAPI DWORD tt_SHELL32_IconCache_ExpandEnvAndSearchPath(const WCHAR *in, WCHAR *out, DWORD cch)
{
    size_t bytes = 0;
    if (!in || !out || !cch || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes)) return 0;
    auto exp = TT_BUILTIN_FN("kernel32", ExpandEnvironmentStringsW, DWORD, const WCHAR *, WCHAR *, DWORD);
    return exp ? exp(in, out, cch) : 0;
}
static WINAPI void tt_SHELL32_IconCache_RememberRecentlyExtractedIconsW(const WCHAR *path, int icon_id, HICON *phicons, UINT count, void *a5)
{
    (void)a5;
    if (!path || !count || (phicons && !tt_mem_readable(phicons, sizeof(HICON)))) return;
    wstr raw;
    if (!safe_read_w(path, raw, 4096) || raw.empty()) return;
    int idx = tt_shfileinfo_cached_index(raw.c_str(), icon_id);
    if (idx >= 0) ic_table_add(g_back_icon_table, raw.c_str(), icon_id, 0, idx);
}
static WINAPI int tt_SHELL32_AddToBackIconTable(const WCHAR *path, int idx)
{
    return ic_table_add(g_back_icon_table, path, 0, 0, idx);
}
static WINAPI int tt_SHELL32_AddToFrontIconTable(const WCHAR *path, int icon_id, UINT flags, int idx)
{
    return ic_table_add(g_front_icon_table, path, icon_id, flags, idx);
}
static WINAPI int tt_SHELL32_LookupBackIconIndex(const WCHAR *path, int icon_id, UINT flags)
{
    return ic_table_lookup(g_back_icon_table, path, icon_id, flags);
}
static WINAPI int tt_SHELL32_LookupFrontIconIndex(const WCHAR *path, int icon_id, UINT flags)
{
    return ic_table_lookup(g_front_icon_table, path, icon_id, flags);
}
static WINAPI void tt_SHELL32_PurgeSystemIcon(int idx)
{
    tt::SysvScopedLock l(g_icon_cache_lock);
    ic_table_purge(g_back_icon_table, idx);
    ic_table_purge(g_front_icon_table, idx);
}
static WINAPI int tt_SHELL32_SHAddSparseIcon(const WCHAR *path, int icon_id, UINT flags)
{
    int existing = ic_table_lookup(g_back_icon_table, path, icon_id, flags);
    if (existing >= 0) return existing;
    wstr raw;
    if (!safe_read_w(path, raw, 4096) || raw.empty()) return -1;
    int idx = tt_shfileinfo_cached_index(raw.c_str(), icon_id);
    if (idx < 0) return -1;
    return ic_table_add(g_back_icon_table, raw.c_str(), icon_id, flags, idx);
}
static WINAPI HRESULT tt_SHELL32_StampIconForFile(const WCHAR *path, HICON hicon, HICON *phiconOut)
{
    if (!phiconOut || !tt::com_clear(phiconOut)) {
        raise_av_sh(true, phiconOut);
        return E_POINTER;
    }
    wstr raw;
    if (!hicon || !safe_read_w(path, raw, 4096) || raw.empty()) return E_INVALIDARG;
    HICON dup = tt_DuplicateIcon(nullptr, hicon);
    if (!dup) return E_FAIL;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phiconOut), dup)) {
        if (auto di = TT_BUILTIN_FN("user32", DestroyIcon, BOOL, HANDLE)) di(dup);
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI void tt_SHELL32_RefreshOverlayImages(void)
{
    tt::ScopedLock l(g_icon_cache_lock);
    g_icon_cache_gen++;
}
static WINAPI HRESULT tt_SHELL32_GetIconOverlayManager(void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    return E_NOINTERFACE;
}
static WINAPI HRESULT tt_SHELL32_IconOverlayManagerInit(void)
{
    tt_FileIconInit(TRUE);
    return S_OK;
}
namespace tt_shell32_ui_adorner {
TT_GUID(IID_IThumbnailAdorner_, 0x4b08e357, 0x168b, 0x4566, 0x80, 0x74, 0x6f, 0x62, 0x05, 0x64, 0x44, 0xc3);
struct IThumbnailAdorner_u32 : tt::IUnknown {
    virtual HRESULT WINAPI ComputeBounds(RECT_u32 *prcBounds, RECT_u32 *prcContent) = 0;
    virtual HRESULT WINAPI Draw(HANDLE hdc, const RECT_u32 *prcBounds, const RECT_u32 *prcContent) = 0;
};
class ThumbnailAdornerImpl final : public tt::Com<ThumbnailAdornerImpl, IThumbnailAdorner_u32> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IThumbnailAdorner_ });
    }
    HRESULT WINAPI TT_NOSP ComputeBounds(RECT_u32 *prcBounds, RECT_u32 *prcContent) override
    {
        RECT_u32 b{};
        if (!prcBounds || !tt_peek_copy(&b, prcBounds, sizeof(b))) return E_INVALIDARG;
        if (prcContent && !tt_poke_copy(prcContent, &b, sizeof(b))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Draw(HANDLE, const RECT_u32 *prcBounds, const RECT_u32 *) override
    {
        if (!prcBounds || !tt_mem_readable(prcBounds, sizeof(RECT_u32))) return E_INVALIDARG;
        return S_OK;
    }
};
} // namespace tt_shell32_ui_adorner

static WINAPI HRESULT tt_SHELL32_GetThumbnailAdornerFromFactory(void *pFactory, DWORD dwFlags, void **ppv)
{
    (void)dwFlags;
    if (!ppv) return E_POINTER;
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (pFactory && !tt_probe_com_iface(pFactory, 3, true)) return E_INVALIDARG;
    auto *ad = new (std::nothrow) tt_shell32_ui_adorner::ThumbnailAdornerImpl();
    return tt::com_publish_owned(ppv, static_cast<tt_shell32_ui_adorner::IThumbnailAdorner_u32 *>(ad), ad);
}
static WINAPI HRESULT tt_SHELL32_GetThumbnailAdornerFromFactory2(void *, DWORD, DWORD, void **ppv)
{
    return tt_SHELL32_GetThumbnailAdornerFromFactory(nullptr, 0, ppv);
}
static WINAPI HRESULT tt_SHELL32_ShowHideIconOnlyOnDesktop(const GUID *pclsid)
{
    if (!pclsid || !tt_mem_readable(pclsid, sizeof(GUID))) {
        raise_av_sh(false, pclsid);
        return E_INVALIDARG;
    }
    return S_OK;
}
/* Win11 26100 returns the DPI-adjusted logical size directly as int (not HRESULT + out ptr). */
static WINAPI int tt_SHELL32_GetDPIAdjustedLogicalSize(HWND hwnd, int logical, int reserved)
{
    (void)reserved;
    UINT dpi = 96u;
    if (hwnd) {
        auto gdw = TT_BUILTIN_FN("user32", GetDpiForWindow, UINT, HWND);
        if (gdw) {
            UINT d = gdw(hwnd);
            if (d) dpi = d;
        }
    } else {
        auto gds = TT_BUILTIN_FN("user32", GetDpiForSystem, UINT);
        if (gds) {
            UINT d = gds();
            if (d) dpi = d;
        }
    }
    int64_t num = (int64_t)logical * (int64_t)dpi;
    return (int)(num >= 0 ? (num + 48) / 96 : (num - 48) / 96);
}

/* ------------------------------------------------------------------ PROGMAN DDE Server */

namespace {

struct ProgmanFindDataA {
    DWORD dwFileAttributes;
    DWORD ftCreateLo, ftCreateHi;
    DWORD ftAccessLo, ftAccessHi;
    DWORD ftWriteLo, ftWriteHi;
    DWORD nFileSizeHigh, nFileSizeLow;
    DWORD dwReserved0, dwReserved1;
    char cFileName[260];
    char cAlternateFileName[14];
};
static_assert(sizeof(ProgmanFindDataA) == 320, "WIN32_FIND_DATAA layout");

static pthread_mutex_t g_progman_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_progman_dde_init = 0;   /* 1: being registered, 2: registered */
static DWORD g_progman_dde_inst = 0;
static std::string g_progman_cur_group;

static std::string progman_programs_dir()
{
    typedef BOOL (WINAPI *sfp_t)(HWND, char *, int, BOOL);
    auto sfp = (sfp_t)TT_CACHED_BUILTIN("shell32", "SHGetSpecialFolderPathA");
    char buf[MAX_PATH] = {};
    if (sfp && sfp(nullptr, buf, 2 /* CSIDL_PROGRAMS */, TRUE) && buf[0])
        return std::string(buf);
    return {};
}

static std::string progman_sanitize(const std::string &in)
{
    std::string out = in;
    for (char &ch : out) {
        unsigned char c = (unsigned char)ch;
        if (c < 0x20 || ch == '*' || ch == '/' || ch == ':' || ch == '<' ||
            ch == '>' || ch == '?' || ch == '\\' || ch == '|' || ch == '"')
            ch = '_';
    }
    return out;
}

static bool progman_valid_leaf(const std::string &name)
{
    if (name.empty() || name == "." || name == "..") return false;
    bool only_dots_spaces = true;
    for (char ch : name) {
        unsigned char c = (unsigned char)ch;
        if (c < 0x20 || ch == '\\' || ch == '/' || ch == ':') return false;
        if (ch != '.' && ch != ' ') only_dots_spaces = false;
    }
    return !only_dots_spaces;
}

static bool progman_group_leaf(const std::string &raw, std::string &leaf)
{
    leaf = progman_sanitize(raw);
    while (!leaf.empty() && (leaf.back() == '.' || leaf.back() == ' '))
        leaf.pop_back();
    return progman_valid_leaf(leaf);
}

static bool progman_is_dir(const std::string &path)
{
    typedef DWORD (WINAPI *gfa_t)(const char *);
    auto gfa = (gfa_t)TT_CACHED_BUILTIN("kernel32", "GetFileAttributesA");
    if (!gfa || path.empty()) return false;
    DWORD a = gfa(path.c_str());
    return a != 0xFFFFFFFFu && (a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */);
}

static bool progman_is_file(const std::string &path)
{
    typedef DWORD (WINAPI *gfa_t)(const char *);
    auto gfa = (gfa_t)TT_CACHED_BUILTIN("kernel32", "GetFileAttributesA");
    if (!gfa || path.empty()) return false;
    DWORD a = gfa(path.c_str());
    return a != 0xFFFFFFFFu && !(a & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */);
}

static bool progman_delete_tree(const std::string &dir)
{
    if (dir.empty()) return false;
    wstr w = acp_to_w(dir.c_str());
    if (w.empty()) return false;
    std::u16string u((const char16_t *)w.data(), w.size());
    return tt_win_delete_dir_tree(u);
}

static bool progman_resolve_exe(const std::string &cand, std::string &resolved)
{
    if (cand.empty()) return false;
    if (progman_is_file(cand)) { resolved = cand; return true; }
    typedef DWORD (WINAPI *sp_t)(const char *, const char *, const char *, DWORD, char *, char **);
    auto sp = (sp_t)TT_CACHED_BUILTIN("kernel32", "SearchPathA");
    if (!sp) return false;
    char out[MAX_PATH] = {};
    if (sp(nullptr, cand.c_str(), ".exe", MAX_PATH, out, nullptr) > 0 && progman_is_file(out)) {
        resolved = out;
        return true;
    }
    return false;
}

static bool progman_has_exe_ext(const std::string &s)
{
    if (s.size() < 4) return false;
    const char *e = s.c_str() + s.size() - 4;
    return !strcasecmp(e, ".exe") || !strcasecmp(e, ".com") || !strcasecmp(e, ".bat") || !strcasecmp(e, ".cmd");
}

static bool progman_write_lnk(const std::string &lnk_path, const std::string &target, const std::string &args)
{
    std::vector<uint8_t> buf(76, 0);
    uint32_t hdr_sz = 0x4Cu;
    memcpy(buf.data(), &hdr_sz, 4);
    static const uint8_t clsid[16] = {
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
    };
    memcpy(buf.data() + 4, clsid, 16);
    uint32_t flags = 0x08u /* HasRelativePath */ | (!args.empty() ? 0x20u /* HasArguments */ : 0u);
    memcpy(buf.data() + 20, &flags, 4);
    uint32_t show_cmd = 1u /* SW_SHOWNORMAL */;
    memcpy(buf.data() + 60, &show_cmd, 4);
    auto append_str = [&](const std::string &s) {
        uint16_t n = (uint16_t)std::min<size_t>(s.size(), 4096);
        buf.push_back((uint8_t)(n & 0xFF));
        buf.push_back((uint8_t)((n >> 8) & 0xFF));
        buf.insert(buf.end(), s.begin(), s.begin() + n);
    };
    append_str(target);
    if (!args.empty()) append_str(args);

    tt::U16 path(tt::AU(lnk_path.c_str(), tt_file_cp()));   /* as CreateFileA reads it */
    return path.c_str() && !tt_save_file(path.c_str(), buf.data(), buf.size(), 0 /* not shared */);
}

static bool progman_exec_one(const std::string &name, bool has_parens, const std::vector<std::string> &args)
{
    if (!strcasecmp(name.c_str(), "ExitProgman")) {
        return args.size() <= 1;
    }
    if (!has_parens) return false;

    if (!strcasecmp(name.c_str(), "CreateGroup")) {
        if (args.empty() || args[0].empty()) return false;
        std::string base = progman_programs_dir();
        std::string leaf;
        if (base.empty() || !progman_group_leaf(args[0], leaf)) return false;
        std::string gdir = base + "\\" + leaf;
        typedef BOOL (WINAPI *cd_t)(const char *, void *);
        auto cd = (cd_t)TT_CACHED_BUILTIN("kernel32", "CreateDirectoryA");
        if (!cd) return false;
        if (!progman_is_dir(gdir) && !cd(gdir.c_str(), nullptr)) return false;
        pthread_mutex_lock(&g_progman_lock);
        g_progman_cur_group = gdir;
        pthread_mutex_unlock(&g_progman_lock);
        return true;
    }
    if (!strcasecmp(name.c_str(), "ShowGroup")) {
        if (args.size() < 2 || args[0].empty()) return false;
        std::string base = progman_programs_dir();
        std::string leaf;
        if (base.empty() || !progman_group_leaf(args[0], leaf)) return false;
        std::string gdir = base + "\\" + leaf;
        if (!progman_is_dir(gdir)) return false;
        pthread_mutex_lock(&g_progman_lock);
        g_progman_cur_group = gdir;
        pthread_mutex_unlock(&g_progman_lock);
        return true;
    }
    if (!strcasecmp(name.c_str(), "DeleteGroup")) {
        if (args.empty() || args[0].empty()) return false;
        std::string base = progman_programs_dir();
        std::string leaf;
        if (base.empty() || !progman_group_leaf(args[0], leaf)) return false;
        std::string gdir = base + "\\" + leaf;
        if (!progman_delete_tree(gdir)) return false;
        pthread_mutex_lock(&g_progman_lock);
        if (!strcasecmp(g_progman_cur_group.c_str(), gdir.c_str())) g_progman_cur_group.clear();
        pthread_mutex_unlock(&g_progman_lock);
        return true;
    }
    if (!strcasecmp(name.c_str(), "AddItem")) {
        if (args.empty() || args[0].empty()) return false;
        std::string gdir;
        pthread_mutex_lock(&g_progman_lock);
        gdir = g_progman_cur_group;
        pthread_mutex_unlock(&g_progman_lock);
        if (gdir.empty() || !progman_is_dir(gdir)) return false;

        std::string cmdline = args[0];
        bool has_explicit_name = (args.size() >= 2 && !args[1].empty());
        std::string exe, cmd_args;
        bool resolved = false;
        if (!cmdline.empty() && cmdline[0] == '"') {
            size_t q = cmdline.find('"', 1);
            if (q == std::string::npos) return false;
            std::string cand = cmdline.substr(1, q - 1);
            cmd_args = cmdline.substr(q + 1);
            while (!cmd_args.empty() && cmd_args[0] == ' ') cmd_args.erase(0, 1);
            resolved = progman_resolve_exe(cand, exe);
            if (!resolved && has_explicit_name && progman_has_exe_ext(cand)) { exe = cand; resolved = true; }
        } else {
            size_t cut = cmdline.size();
            for (;;) {
                std::string cand = cmdline.substr(0, cut);
                while (!cand.empty() && cand.back() == ' ') cand.pop_back();
                if (progman_resolve_exe(cand, exe)) {
                    cmd_args = cut < cmdline.size() ? cmdline.substr(cut + 1) : std::string();
                    resolved = true;
                    break;
                }
                size_t sp = cmdline.rfind(' ', cut == 0 ? 0 : cut - 1);
                if (sp == std::string::npos || sp == 0) break;
                cut = sp;
            }
            if (!resolved && has_explicit_name) {
                size_t cut2 = cmdline.size();
                for (;;) {
                    std::string cand = cmdline.substr(0, cut2);
                    while (!cand.empty() && cand.back() == ' ') cand.pop_back();
                    if (progman_has_exe_ext(cand)) {
                        exe = cand;
                        cmd_args = cut2 < cmdline.size() ? cmdline.substr(cut2 + 1) : std::string();
                        resolved = true;
                        break;
                    }
                    size_t sp = cmdline.rfind(' ', cut2 == 0 ? 0 : cut2 - 1);
                    if (sp == std::string::npos || sp == 0) break;
                    cut2 = sp;
                }
            }
        }
        if (!resolved) return false;

        std::string title;
        if (has_explicit_name) {
            title = progman_sanitize(args[1]);
        } else {
            size_t slash = exe.find_last_of("\\/");
            std::string base = (slash == std::string::npos) ? exe : exe.substr(slash + 1);
            size_t dot = base.rfind('.');
            if (dot != std::string::npos && dot > 0) base.resize(dot);
            title = progman_sanitize(base);
        }
        if (!progman_valid_leaf(title)) return false;
        return progman_write_lnk(gdir + "\\" + title + ".lnk", exe, cmd_args);
    }
    if (!strcasecmp(name.c_str(), "DeleteItem") || !strcasecmp(name.c_str(), "ReplaceItem")) {
        if (args.empty() || !progman_valid_leaf(args[0])) return false;
        std::string gdir;
        pthread_mutex_lock(&g_progman_lock);
        gdir = g_progman_cur_group;
        pthread_mutex_unlock(&g_progman_lock);
        if (gdir.empty()) return false;
        /* Windows does not sanitize DeleteItem/ReplaceItem names; valid_leaf blocks traversal */
        std::string lnk = gdir + "\\" + args[0] + ".lnk";
        typedef BOOL (WINAPI *df_t)(const char *);
        auto df = (df_t)TT_CACHED_BUILTIN("kernel32", "DeleteFileA");
        return df && df(lnk.c_str()) != FALSE;
    }
    return false;
}

static bool progman_parse_and_exec(const std::string &cmd)
{
    size_t pos = 0, n = cmd.size();
    auto skip_sp = [&]() { while (pos < n && cmd[pos] == ' ') pos++; };
    auto is_ident = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
    };
    skip_sp();
    if (pos >= n) return false;
    bool executed_any = false;
    while (pos < n) {
        skip_sp();
        if (pos >= n) break;
        if (cmd[pos] != '[') return false;
        pos++;
        skip_sp();
        size_t name_start = pos;
        while (pos < n && is_ident(cmd[pos])) pos++;
        if (pos == name_start) return false;
        std::string name = cmd.substr(name_start, pos - name_start);
        skip_sp();
        bool has_parens = false;
        std::vector<std::string> args;
        if (pos < n && cmd[pos] == '(') {
            has_parens = true;
            pos++;
            for (;;) {
                skip_sp();
                if (pos >= n) return false;
                if (cmd[pos] == ')' && args.empty()) break;
                std::string arg;
                if (cmd[pos] == '"') {
                    pos++;
                    size_t q_start = pos;
                    while (pos < n && cmd[pos] != '"') pos++;
                    if (pos >= n) return false;
                    arg = cmd.substr(q_start, pos - q_start);
                    pos++;
                    skip_sp();
                } else {
                    size_t a_start = pos;
                    while (pos < n && cmd[pos] != ',' && cmd[pos] != ')') {
                        unsigned char ch = (unsigned char)cmd[pos];
                        if (ch < 0x20 || cmd[pos] == '[' || cmd[pos] == ']' || cmd[pos] == '"')
                            return false;
                        pos++;
                    }
                    arg = cmd.substr(a_start, pos - a_start);
                    while (!arg.empty() && arg.back() == ' ') arg.pop_back();
                }
                args.push_back(std::move(arg));
                if (pos < n && cmd[pos] == ',') { pos++; continue; }
                if (pos < n && cmd[pos] == ')') break;
                return false;
            }
            if (pos >= n || cmd[pos] != ')') return false;
            pos++;
        }
        skip_sp();
        if (pos >= n || cmd[pos] != ']') return false;
        pos++;
        if (!progman_exec_one(name, has_parens, args)) return false;
        executed_any = true;
    }
    return executed_any;
}

static HANDLE WINAPI progman_dde_callback(UINT wType, UINT wFmt, HANDLE hConv, HANDLE hsz1, HANDLE hsz2,
                                          HANDLE hData, ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    (void)hConv; (void)dwData1; (void)dwData2;
    DWORD inst = __atomic_load_n(&g_progman_dde_inst, __ATOMIC_ACQUIRE);
    typedef DWORD (WINAPI *dqs_t)(DWORD, HANDLE, char *, DWORD, int);
    auto dqs = (dqs_t)TT_CACHED_BUILTIN("user32", "DdeQueryStringA");

    switch (wType) {
    case 0x1062 /* XTYP_CONNECT */: {
        char topic[64] = {}, svc[64] = {};
        if (dqs && hsz1 && hsz2) {
            dqs(inst, hsz1, topic, sizeof(topic), 1004 /* CP_WINANSI */);
            dqs(inst, hsz2, svc, sizeof(svc), 1004 /* CP_WINANSI */);
        }
        if (!strcasecmp(svc, "PROGMAN") && !strcasecmp(topic, "PROGMAN"))
            return (HANDLE)(uintptr_t)1;
        return nullptr;
    }
    case 0x4050 /* XTYP_EXECUTE */: {
        typedef DWORD (WINAPI *dgd_t)(HANDLE, BYTE *, DWORD, DWORD);
        auto dgd = (dgd_t)TT_CACHED_BUILTIN("user32", "DdeGetData");
        if (!dgd || !hData) return (HANDLE)(uintptr_t)0;
        DWORD len = dgd(hData, nullptr, 0, 0);
        if (len == 0) return (HANDLE)(uintptr_t)0;
        std::string buf;
        if (!tt::try_str_reset_resize(buf, len)) return (HANDLE)(uintptr_t)0;
        DWORD got = dgd(hData, (BYTE *)buf.data(), len, 0);
        if (got > buf.size()) got = (DWORD)buf.size();
        buf.resize(got);
        while (!buf.empty() && buf.back() == '\0') buf.pop_back();
        return (HANDLE)(uintptr_t)(progman_parse_and_exec(buf) ? 0x8000u /* DDE_FACK */ : 0u /* DDE_FNOTPROCESSED */);
    }
    case 0x20B0 /* XTYP_REQUEST */: {
        if (wFmt != 1 /* CF_TEXT */ || !dqs || !hsz2) return nullptr;
        char item[64] = {};
        dqs(inst, hsz2, item, sizeof(item), 1004 /* CP_WINANSI */);
        if (strcasecmp(item, "Groups") != 0) return nullptr;
        std::string base = progman_programs_dir();
        if (base.empty()) return nullptr;
        typedef HANDLE (WINAPI *fff_t)(const char *, ProgmanFindDataA *);
        typedef BOOL (WINAPI *fnf_t)(HANDLE, ProgmanFindDataA *);
        typedef BOOL (WINAPI *fc_t)(HANDLE);
        typedef HANDLE (WINAPI *dcdh_t)(DWORD, BYTE *, DWORD, DWORD, HANDLE, UINT, UINT);
        auto fff = (fff_t)TT_CACHED_BUILTIN("kernel32", "FindFirstFileA");
        auto fnf = (fnf_t)TT_CACHED_BUILTIN("kernel32", "FindNextFileA");
        auto fc = (fc_t)TT_CACHED_BUILTIN("kernel32", "FindClose");
        auto dcdh = (dcdh_t)TT_CACHED_BUILTIN("user32", "DdeCreateDataHandle");
        if (!fff || !fnf || !fc || !dcdh) return nullptr;
        std::string list;
        ProgmanFindDataA fd{};
        HANDLE h = fff((base + "\\*").c_str(), &fd);
        if (h != (HANDLE)(intptr_t)-1) {
            do {
                fd.cFileName[259] = 0;
                if ((fd.dwFileAttributes & 0x10u) && fd.cFileName[0] != '.') {
                    list += fd.cFileName;
                    list += "\r\n";
                }
            } while (fnf(h, &fd));
            fc(h);
        }
        return dcdh(inst, (BYTE *)list.c_str(), (DWORD)list.size() + 1, 0, hsz2, 1 /* CF_TEXT */, 0);
    }
    default:
        return nullptr;
    }
}

} /* anonymous namespace */

extern "C" {
void tt_progman_dde_ensure(void)
{
    /* no lock and no waiting: hooks and DDE callbacks of the program run in here, and the folder's path does not need the server */
    if (__atomic_load_n(&g_progman_dde_init, __ATOMIC_ACQUIRE)) return;
    /* CAS+arm and end+store under tt_nosuspend: a TerminateThread between them left the state 1 for good (H48-TER-07) */
    tt::UnwindUndo undo_init(nullptr, [](void *p) {
        if (p) __atomic_store_n(static_cast<int *>(p), 0, __ATOMIC_RELEASE);
    }, true);
    int none = 0;
    tt_nosuspend_enter();
    const bool mine = __atomic_compare_exchange_n(&g_progman_dde_init, &none, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    if (mine) undo_init.held(&g_progman_dde_init);
    tt_nosuspend_leave();
    if (!mine) return;
    auto finish = [&undo_init](int v) {
        tt_nosuspend_enter();
        undo_init.end();
        __atomic_store_n(&g_progman_dde_init, v, __ATOMIC_RELEASE);
        tt_nosuspend_leave();
    };
    typedef UINT (WINAPI *di_t)(DWORD *, void *, DWORD, DWORD);
    typedef BOOL (WINAPI *du_t)(DWORD);
    typedef HANDLE (WINAPI *dcs_t)(DWORD, const char *, int);
    typedef BOOL (WINAPI *dfs_t)(DWORD, HANDLE);
    typedef HANDLE (WINAPI *dns_t)(DWORD, HANDLE, HANDLE, UINT);
    auto di = (di_t)TT_CACHED_BUILTIN("user32", "DdeInitializeA");
    auto du = (du_t)TT_CACHED_BUILTIN("user32", "DdeUninitialize");
    auto dcs = (dcs_t)TT_CACHED_BUILTIN("user32", "DdeCreateStringHandleA");
    auto dfs = (dfs_t)TT_CACHED_BUILTIN("user32", "DdeFreeStringHandle");
    auto dns = (dns_t)TT_CACHED_BUILTIN("user32", "DdeNameService");
    if (!di || !dcs || !dfs || !dns) {
        finish(0);
        return;
    }
    DWORD inst = 0;
    DWORD flags = 0x00000020u /* APPCMD_FILTERINITS */ | 0x00004000u /* CBF_FAIL_ADVISES */ |
                  0x00010000u /* CBF_FAIL_POKES */ | 0x003C0000u /* CBF_SKIP_ALLNOTIFICATIONS */;
    if (di(&inst, (void *)progman_dde_callback, flags, 0) != 0 || !inst) {
        finish(0);
        return;
    }
    __atomic_store_n(&g_progman_dde_inst, inst, __ATOMIC_RELEASE);
    bool ok = false;
    {
        tt::UnwindUndo undo_inst(&g_progman_dde_inst, [](void *p) {
            DWORD id = __atomic_exchange_n(static_cast<DWORD *>(p), 0u, __ATOMIC_ACQ_REL);
            if (id) if (auto f = (BOOL (WINAPI *)(DWORD))TT_CACHED_BUILTIN("user32", "DdeUninitialize")) f(id);
        });
        HANDLE hsz = dcs(inst, "PROGMAN", 1004 /* CP_WINANSI */);
        if (hsz) {
            {
                tt::UnwindUndo undo_hsz(hsz, [](void *x) {
                    DWORD id = __atomic_load_n(&g_progman_dde_inst, __ATOMIC_ACQUIRE);
                    if (id) if (auto f = (BOOL (WINAPI *)(DWORD, HANDLE))TT_CACHED_BUILTIN("user32", "DdeFreeStringHandle")) f(id, (HANDLE)x);
                });
                ok = (dns(inst, hsz, nullptr, 1 /* DNS_REGISTER */) != nullptr);
                undo_hsz.end();
            }
            dfs(inst, hsz);
        }
        undo_inst.end();
    }
    if (!ok) {
        __atomic_store_n(&g_progman_dde_inst, 0u, __ATOMIC_RELEASE);
        if (du) du(inst);
        finish(0);
        return;
    }
    finish(2);
}
}

TT_EXPORTS("shell32", shell32_ui,
    TT_X(DuplicateIcon), TT_X(FreeIconList),
    TT_X(ExtractAssociatedIconA), TT_X(ExtractAssociatedIconW),
    TT_X(ExtractAssociatedIconExA), TT_X(ExtractAssociatedIconExW),
    TT_X(InternalExtractIconListA), TT_X(InternalExtractIconListW),
    TT_X(SHDefExtractIconA), TT_X(SHDefExtractIconW), TT_X(SHCreateFileExtractIconW),
    TT_X(SHCreateDefaultExtractIcon), TT_X(SHCreateDrvExtIcon),
    TT_X(Shell_GetImageLists), TT_X(SHGetImageList), { "#660", (void *)tt_FileIconInit },
    TT_X(Shell_GetCachedImageIndex), TT_X(Shell_GetCachedImageIndexA), TT_X(Shell_GetCachedImageIndexW),
    TT_X(SHMapPIDLToSystemImageListIndex),
    TT_X(SHGetIconOverlayIndexA), TT_X(SHGetIconOverlayIndexW), TT_X(SHLoadNonloadedIconOverlayIdentifiers),
    TT_X(SHUpdateImageA), TT_X(SHUpdateImageW), TT_X(SHHandleUpdateImage), TT_X(ExtractVersionResource16W),
    TT_X(DAD_SetDragImage), TT_X(DAD_DragEnterEx), TT_X(DAD_DragEnterEx2), TT_X(DAD_DragMove), TT_X(DAD_DragLeave),
    TT_X(DAD_ShowDragImage), TT_X(DAD_AutoScroll), TT_X(SHDoDragDrop),
    TT_X(Shell_MergeMenus), TT_X(SHFind_InitMenuPopup),
    TT_X(SHCreateShellFolderView), { "SHELL32_SHCreateShellFolderView", (void *)tt_SHCreateShellFolderView },
    TT_X(SHCreateShellFolderViewEx), TT_X(SHShellFolderView_Message), TT_X(SHLimitInputEdit),
    TT_X(SHCreatePropSheetExtArray), { "#194", (void *)tt_SHCreatePropSheetExtArrayEx }, TT_X(SHAddFromPropSheetExtArray),
    TT_X(SHReplaceFromPropSheetExtArray), TT_X(SHDestroyPropSheetExtArray),
    TT_X(SHAssocEnumHandlers), TT_X(SHAssocEnumHandlersForProtocolByApplication),
    TT_X(SHChangeNotification_Lock), TT_X(SHChangeNotification_Unlock),
    TT_X(ReadCabinetState), TT_X(WriteCabinetState), TT_X(SHGetSettings), TT_X(SHGetSetSettings),
    TT_X(SHGetSetFolderCustomSettings), TT_X(SHRestricted), TT_X(SHFlushSFCache),
    TT_X(SHSetLocalizedName), TT_X(SHGetLocalizedName), TT_X(SHRemoveLocalizedName),
    TT_X(SHGetUnreadMailCountW), TT_X(SHSetUnreadMailCountW), TT_X(SHEnumerateUnreadMailAccountsW),
    TT_X(SHGetNewLinkInfo), TT_X(SHGetNewLinkInfoA), TT_X(SHGetNewLinkInfoW), TT_X(SignalFileOpen),
    TT_X(Printer_LoadIconsW), TT_X(Printers_RegisterWindowW), TT_X(Printers_UnregisterWindow),
    TT_X(GetFileNameFromBrowse), { "SHELL32_GetFileNameFromBrowse", (void *)tt_GetFileNameFromBrowse },
    TT_X(PickIconDlg), TT_X(RestartDialog), TT_X(RestartDialogEx),
    TT_X(ShellAboutA), TT_X(ShellAboutW), TT_X(SHFormatDrive), TT_X(SHFindFiles),
    TT_X(SHMultiFileProperties), TT_X(SHObjectProperties), TT_X(InitNetworkAddressControl), TT_X(ShellHookProc),
    TT_X(SHInvokePrinterCommandA), TT_X(SHInvokePrinterCommandW),
    TT_X(SHOpenPropSheetW), TT_X(SHOpenOrGetFolderView),
    TT_X(SHStartNetConnectionDialogW), { "SHELL32_SHStartNetConnectionDialogW", (void *)tt_SHStartNetConnectionDialogW },
    TT_X(SHExecuteErrorMessageBox), TT_X(SHELL32_SHOpenWithDialog),
    TT_X(SHELL32_SHFormatDriveAsync), TT_X(SHELL32_SHLaunchPropSheet),
    TT_X(Control_RunDLL), TT_X(Control_RunDLLA), TT_X(Control_RunDLLW), TT_X(Control_RunDLLAsUserW),
    TT_X(Control_FillCache_RunDLL), TT_X(Control_FillCache_RunDLLA), TT_X(Control_FillCache_RunDLLW),
    TT_X(OpenAs_RunDLL), TT_X(OpenAs_RunDLLA), TT_X(OpenAs_RunDLLW),
    TT_X(SHHelpShortcuts_RunDLL), TT_X(SHHelpShortcuts_RunDLLA), TT_X(SHHelpShortcuts_RunDLLW),
    TT_X(ShellExec_RunDLL), TT_X(ShellExec_RunDLLA), TT_X(ShellExec_RunDLLW),
    TT_X(AppCompat_RunDLLW), TT_X(LaunchMSHelp_RunDLLW),
    TT_X(Options_RunDLL), TT_X(Options_RunDLLA), TT_X(Options_RunDLLW),
    TT_X(PrepareDiscForBurnRunDllW),
    TT_X(PrintersGetCommand_RunDLL), TT_X(PrintersGetCommand_RunDLLA), TT_X(PrintersGetCommand_RunDLLW),
    TT_X(RunAsNewUser_RunDLLW), TT_X(SHCreateLocalServerRunDll),
    TT_X(SHELL32_IconCacheCreate), TT_X(SHELL32_IconCacheDestroy),
    TT_X(SHELL32_IconCacheHandleAssociationChanged), TT_X(SHELL32_IconCacheRestore),
    TT_X(SHELL32_IconCache_AboutToExtractIcons), TT_X(SHELL32_IconCache_DoneExtractingIcons),
    TT_X(SHELL32_IconCache_ExpandEnvAndSearchPath), TT_X(SHELL32_IconCache_RememberRecentlyExtractedIconsW),
    TT_X(SHELL32_AddToBackIconTable), TT_X(SHELL32_AddToFrontIconTable),
    TT_X(SHELL32_LookupBackIconIndex), TT_X(SHELL32_LookupFrontIconIndex),
    TT_X(SHELL32_PurgeSystemIcon), TT_X(SHELL32_SHAddSparseIcon),
    TT_X(SHELL32_StampIconForFile), TT_X(SHELL32_RefreshOverlayImages),
    TT_X(SHELL32_GetIconOverlayManager), TT_X(SHELL32_IconOverlayManagerInit),
    TT_X(SHELL32_GetThumbnailAdornerFromFactory), TT_X(SHELL32_GetThumbnailAdornerFromFactory2),
    TT_X(SHELL32_ShowHideIconOnlyOnDesktop), TT_X(SHELL32_GetDPIAdjustedLogicalSize))
