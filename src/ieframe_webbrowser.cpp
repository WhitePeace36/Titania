/*
 * ieframe_webbrowser.cpp: WebBrowser ActiveX control (CLSID_WebBrowser,
 * CLSID_WebBrowser_V1), InternetExplorer (CLSID_InternetExplorer), and
 * InternetExplorerManager (CLSID_InternetExplorerManager).
 *
 * Implements the OLE Active-Document / In-Place ActiveX host lifecycle,
 * DWebBrowserEvents2 / IPropertyNotifySink connection points, travel log
 * (GoBack / GoForward), IOleCommandTarget / QueryStatusWB / ExecWB,
 * IViewObject2 advise, IProvideClassInfo2, IServiceProvider, DocHost site
 * (IDocHostUIHandler2, IDocHostShowUI, IOleControlSite, IShellBrowser,
 * IBrowserService, IDocObjectService), IHlinkFrame / ITargetFrame /
 * ITargetFrame2, IShellUIHelper, and embedded HTML Document / Window /
 * Location bridge for Win11 10.0.26100 parity.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "orpc.h"
#include "istream.h"
#include "mshtml_text.h"
#include "ui.h"
#include "user.h"
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/locked_copy.h"
#include "util/disp_table.h"
#include "util/oleaut_decl.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <cstring>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

/* Shared net-session counter in p2_web_ext.cpp (ieframe!SetQueryNetSessionCount). */
LONG tt_ieframe_net_session_count(DWORD session_op);
HRESULT tt_mshtml_write_text(void *sa, std::u16string &out);   /* src/p2_web_mshtml_classes.cpp */

#ifndef SUCCEEDED
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#endif
#ifndef FAILED
#define FAILED(hr) ((HRESULT)(hr) < 0)
#endif

namespace tt_ieframe_com {

/* ---- Dual-arch Win32 / OLE structs ---- */

struct VAR_ie {
    USHORT vt, r1, r2, r3;
    union {
        int8_t i1;
        int16_t i2;
        int32_t i4;
        uint32_t ui4;
        int64_t i8;
        WCHAR *bstr;
        void *p;
        int16_t *pbool;
        VAR_ie *pvar;
        struct { void *a, *b; } rec;
    };
};
static_assert(sizeof(VAR_ie) == (TT_64 ? 24 : 16));

struct DISPPARAMS_ie {
    VAR_ie *rgvarg;
    LONG *rgdispidNamedArgs;
    UINT cArgs;
    UINT cNamedArgs;
};
static_assert(sizeof(DISPPARAMS_ie) == (TT_64 ? 24 : 16));

struct OLECMD_ie {
    ULONG cmdID;
    DWORD cmdf;
};
static_assert(sizeof(OLECMD_ie) == 8);

struct OLEVERB_ie {
    LONG lVerb;
    WCHAR *lpszVerbName;
    DWORD fuFlags;
    DWORD grfAttribs;
};
static_assert(sizeof(OLEVERB_ie) == (TT_64 ? 24 : 16));

struct OIFI_ie {
    UINT cb;
    BOOL fMDIApp;
    HWND hwndFrame;
    HANDLE haccel;
    UINT cAccelEntries;
};
static_assert(sizeof(OIFI_ie) == (TT_64 ? 32 : 20));

struct DOCHOSTUIINFO_ie {
    ULONG cbSize;
    DWORD dwFlags;
    DWORD dwDoubleClick;
    WCHAR *pchHostCss;
    WCHAR *pchHostNS;
};
static_assert(sizeof(DOCHOSTUIINFO_ie) == (TT_64 ? 32 : 20));

struct RECT_ie { LONG left, top, right, bottom; };
struct POINT_ie { LONG x, y; };
struct SIZE_ie { LONG cx, cy; };
struct MSG_ie {
    HWND hwnd;
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT_ie pt;
};
static_assert(sizeof(MSG_ie) == (TT_64 ? 48 : 28));

struct TYPEATTR_ie {
    GUID guid;
    DWORD lcid;
    DWORD dwReserved;
    LONG memidConstructor;
    LONG memidDestructor;
    WCHAR *lpstrSchema;
    ULONG cbSizeInstance;
    int typekind;
    WORD cFuncs;
    WORD cVars;
    WORD cImplTypes;
    WORD cbSizeVft;
    WORD cbAlignment;
    WORD wTypeFlags;
    WORD wMajorVerNum;
    WORD wMinorVerNum;
    void *tdesc_ptr;
    USHORT tdesc_vt;
    ULONG_PTR idl_dwReserved;
    USHORT idl_wIDLFlags;
};

/* ---- COM interfaces (external linkage to avoid GCC IPA devirtualization) ---- */

struct IDispatch_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT iTInfo, DWORD lcid, void **ppTInfo) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID &riid, WCHAR **rgszNames, UINT cNames, DWORD lcid, LONG *rgDispId) = 0;
    virtual HRESULT WINAPI Invoke(LONG dispIdMember, const GUID &riid, DWORD lcid, WORD wFlags,
                                  DISPPARAMS_ie *pDispParams, VAR_ie *pVarResult, void *pExcepInfo, UINT *puArgErr) = 0;
};

struct IServiceProvider_ie : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};

struct IOleCommandTarget_ie : tt::IUnknown {
    virtual HRESULT WINAPI QueryStatus(const GUID *pguidCmdGroup, ULONG cCmds, OLECMD_ie *prgCmds, void *pCmdText) = 0;
    virtual HRESULT WINAPI Exec(const GUID *pguidCmdGroup, DWORD nCmdID, DWORD nCmdexecopt, VAR_ie *pvaIn, VAR_ie *pvaOut) = 0;
};

struct IOleContainer_ie : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(void *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppmkOut) = 0;
    virtual HRESULT WINAPI EnumObjects(DWORD grfFlags, void **ppenum) = 0;
    virtual HRESULT WINAPI LockContainer(BOOL fLock) = 0;
};

struct IOleClientSite_ie : tt::IUnknown {
    virtual HRESULT WINAPI SaveObject() = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI GetContainer(IOleContainer_ie **ppContainer) = 0;
    virtual HRESULT WINAPI ShowObject() = 0;
    virtual HRESULT WINAPI OnShowWindow(BOOL fShow) = 0;
    virtual HRESULT WINAPI RequestNewObjectLayout() = 0;
};

struct IOleWindow_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
};

struct IOleInPlaceActiveObject_ie : IOleWindow_ie {
    virtual HRESULT WINAPI TranslateAccelerator(MSG_ie *lpmsg) = 0;
    virtual HRESULT WINAPI OnFrameWindowActivate(BOOL fActivate) = 0;
    virtual HRESULT WINAPI OnDocWindowActivate(BOOL fActivate) = 0;
    virtual HRESULT WINAPI ResizeBorder(const RECT_ie *prcBorder, void *pUIWindow, BOOL fFrameWindow) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL fEnable) = 0;
};

struct IOleInPlaceUIWindow_ie : IOleWindow_ie {
    virtual HRESULT WINAPI GetBorder(RECT_ie *lprectBorder) = 0;
    virtual HRESULT WINAPI RequestBorderSpace(const RECT_ie *pborderwidths) = 0;
    virtual HRESULT WINAPI SetBorderSpace(const RECT_ie *pborderwidths) = 0;
    virtual HRESULT WINAPI SetActiveObject(IOleInPlaceActiveObject_ie *pActiveObject, LPCWSTR pszObjName) = 0;
};

struct IOleInPlaceFrame_ie : IOleInPlaceUIWindow_ie {
    virtual HRESULT WINAPI InsertMenus(HMENU hmenuShared, void *lpMenuWidths) = 0;
    virtual HRESULT WINAPI SetMenu(HMENU hmenuShared, HANDLE holemenu, HWND hwndActiveObject) = 0;
    virtual HRESULT WINAPI RemoveMenus(HMENU hmenuShared) = 0;
    virtual HRESULT WINAPI SetStatusText(LPCWSTR pszStatusText) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL fEnable) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG_ie *lpmsg, WORD wID) = 0;
};

struct IOleInPlaceSite_ie : IOleWindow_ie {
    virtual HRESULT WINAPI CanInPlaceActivate() = 0;
    virtual HRESULT WINAPI OnInPlaceActivate() = 0;
    virtual HRESULT WINAPI OnUIActivate() = 0;
    virtual HRESULT WINAPI GetWindowContext(IOleInPlaceFrame_ie **ppFrame, IOleInPlaceUIWindow_ie **ppDoc,
                                            RECT_ie *lprcPosRect, RECT_ie *lprcClipRect, OIFI_ie *lpFrameInfo) = 0;
    virtual HRESULT WINAPI Scroll(SIZE_ie scrollExtant) = 0;
    virtual HRESULT WINAPI OnUIDeactivate(BOOL fUndoable) = 0;
    virtual HRESULT WINAPI OnInPlaceDeactivate() = 0;
    virtual HRESULT WINAPI DiscardUndoState() = 0;
    virtual HRESULT WINAPI DeactivateAndUndo() = 0;
    virtual HRESULT WINAPI OnPosRectChange(const RECT_ie *lprcPosRect) = 0;
};

struct IOleInPlaceSiteEx_ie : IOleInPlaceSite_ie {
    virtual HRESULT WINAPI OnInPlaceActivateEx(BOOL *pfNoRedraw, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI OnInPlaceDeactivateEx(BOOL fNoRedraw) = 0;
    virtual HRESULT WINAPI RequestUIActivate() = 0;
};

struct IOleInPlaceObject_ie : IOleWindow_ie {
    virtual HRESULT WINAPI InPlaceDeactivate() = 0;
    virtual HRESULT WINAPI UIDeactivate() = 0;
    virtual HRESULT WINAPI SetObjectRects(const RECT_ie *lprcPosRect, const RECT_ie *lprcClipRect) = 0;
    virtual HRESULT WINAPI ReactivateAndUndo() = 0;
};

struct IOleControlSite_ie : tt::IUnknown {
    virtual HRESULT WINAPI OnControlInfoChanged() = 0;
    virtual HRESULT WINAPI LockInPlaceActive(BOOL fLock) = 0;
    virtual HRESULT WINAPI GetExtendedControl(IDispatch_ie **ppDisp) = 0;
    virtual HRESULT WINAPI TransformCoords(void *pPtlHimetric, void *pPtfContainer, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG_ie *pMsg, DWORD grfModifiers) = 0;
    virtual HRESULT WINAPI OnFocus(BOOL fGotFocus) = 0;
    virtual HRESULT WINAPI ShowPropertyFrame() = 0;
};

struct IOleControl_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetControlInfo(void *pCI) = 0;
    virtual HRESULT WINAPI OnMnemonic(MSG_ie *pMsg) = 0;
    virtual HRESULT WINAPI OnAmbientPropertyChange(LONG dispID) = 0;
    virtual HRESULT WINAPI FreezeEvents(BOOL bFreeze) = 0;
};

struct IAdviseSink_ie : tt::IUnknown {
    virtual void WINAPI OnDataChange(void *pFormatetc, void *pStgmed) = 0;
    virtual void WINAPI OnViewChange(DWORD dwAspect, LONG lindex) = 0;
    virtual void WINAPI OnRename(void *pmk) = 0;
    virtual void WINAPI OnSave() = 0;
    virtual void WINAPI OnClose() = 0;
};

struct IEnumOLEVERB_ie : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, OLEVERB_ie *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumOLEVERB_ie **ppenum) = 0;
};

struct IOleObject_ie : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(IOleClientSite_ie *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(IOleClientSite_ie **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(LPCWSTR szContainerApp, LPCWSTR szContainerObj) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, void *pmk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI InitFromData(void *pDataObject, BOOL fCreation, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD dwReserved, void **ppDataObject) = 0;
    virtual HRESULT WINAPI DoVerb(LONG iVerb, MSG_ie *lpmsg, IOleClientSite_ie *pActiveSite, LONG lindex,
                                  HWND hwndParent, const RECT_ie *lprcPosRect) = 0;
    virtual HRESULT WINAPI EnumVerbs(IEnumOLEVERB_ie **ppEnumOleVerb) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD dwFormOfType, WCHAR **pszUserType) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD dwDrawAspect, const SIZE_ie *psizel) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, SIZE_ie *psizel) = 0;
    virtual HRESULT WINAPI Advise(IAdviseSink_ie *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD dwAspect, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *pLogpal) = 0;
};

struct IViewObject2_ie : tt::IUnknown {
    virtual HRESULT WINAPI Draw(DWORD dwDrawAspect, LONG lindex, void *pvAspect, void *ptd,
                                HDC hdcTargetDev, HDC hdcDraw, const RECT_ie *lprcBounds,
                                const RECT_ie *lprcWBounds, void *pfnContinue, ULONG_PTR dwContinue) = 0;
    virtual HRESULT WINAPI GetColorSet(DWORD dwDrawAspect, LONG lindex, void *pvAspect, void *ptd,
                                       HDC hicTargetDev, void **ppColorSet) = 0;
    virtual HRESULT WINAPI Freeze(DWORD dwDrawAspect, LONG lindex, void *pvAspect, DWORD *pdwFreeze) = 0;
    virtual HRESULT WINAPI Unfreeze(DWORD dwFreeze) = 0;
    virtual HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, IAdviseSink_ie *pAdvSink) = 0;
    virtual HRESULT WINAPI GetAdvise(DWORD *pAspects, DWORD *pAdvf, IAdviseSink_ie **ppAdvSink) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, LONG lindex, void *ptd, SIZE_ie *lpsizel) = 0;
};

struct ITypeInfo_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeAttr(TYPEATTR_ie **ppTypeAttr) = 0;
    virtual HRESULT WINAPI GetTypeComp(void **ppTComp) = 0;
    virtual HRESULT WINAPI GetFuncDesc(UINT index, void **ppFuncDesc) = 0;
    virtual HRESULT WINAPI GetVarDesc(UINT index, void **ppVarDesc) = 0;
    virtual HRESULT WINAPI GetNames(LONG memid, WCHAR **rgBstrNames, UINT cMaxNames, UINT *pcNames) = 0;
    virtual HRESULT WINAPI GetRefTypeOfImplType(UINT index, DWORD *pRefType) = 0;
    virtual HRESULT WINAPI GetImplTypeFlags(UINT index, int *pImplTypeFlags) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(WCHAR **rgszNames, UINT cNames, LONG *pMemId) = 0;
    virtual HRESULT WINAPI Invoke(void *pvInstance, LONG memid, WORD wFlags, DISPPARAMS_ie *pDispParams,
                                  VAR_ie *pVarResult, void *pExcepInfo, UINT *puArgErr) = 0;
    virtual HRESULT WINAPI GetDocumentation(LONG memid, WCHAR **pBstrName, WCHAR **pBstrDocString,
                                            DWORD *pdwHelpContext, WCHAR **pBstrHelpFile) = 0;
    virtual HRESULT WINAPI GetDllEntry(LONG memid, int invKind, WCHAR **pBstrDllName, WCHAR **pBstrName, WORD *pwOrdinal) = 0;
    virtual HRESULT WINAPI GetRefTypeInfo(DWORD hRefType, ITypeInfo_ie **ppTInfo) = 0;
    virtual HRESULT WINAPI AddressOfMember(LONG memid, int invKind, void **ppv) = 0;
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObj) = 0;
    virtual HRESULT WINAPI GetMops(LONG memid, WCHAR **pBstrMops) = 0;
    virtual HRESULT WINAPI GetContainingTypeLib(void **ppTLib, UINT *pIndex) = 0;
    virtual void WINAPI ReleaseTypeAttr(TYPEATTR_ie *pTypeAttr) = 0;
    virtual void WINAPI ReleaseFuncDesc(void *pFuncDesc) = 0;
    virtual void WINAPI ReleaseVarDesc(void *pVarDesc) = 0;
};

struct IProvideClassInfo2_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetClassInfo(ITypeInfo_ie **ppTI) = 0;
    virtual HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) = 0;
};

struct IConnectionPoint_ie;
struct IConnectionPointContainer_ie : tt::IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_ie **ppCP) = 0;
};

struct IConnectionPoint_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *pIID) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer_ie **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(void **ppEnum) = 0;
};

struct IPersistStorage_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI InitNew(void *pStg) = 0;
    virtual HRESULT WINAPI Load(void *pStg) = 0;
    virtual HRESULT WINAPI Save(void *pStgSave, BOOL fSameAsLoad) = 0;
    virtual HRESULT WINAPI SaveCompleted(void *pStgNew) = 0;
    virtual HRESULT WINAPI HandsOffStorage() = 0;
};

struct IStorage_ie : tt::IUnknown {
    virtual HRESULT WINAPI CreateStream(LPCWSTR pwcsName, DWORD grfMode, DWORD r1, DWORD r2, void **ppstm) = 0;
    virtual HRESULT WINAPI OpenStream(LPCWSTR pwcsName, void *r1, DWORD grfMode, DWORD r2, void **ppstm) = 0;
};

struct IPersistStreamInit_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pCbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
};

struct IDataObject_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetData(void *, void *) = 0;
    virtual HRESULT WINAPI GetDataHere(void *, void *) = 0;
    virtual HRESULT WINAPI QueryGetData(void *) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(void *, void *) = 0;
    virtual HRESULT WINAPI SetData(void *, void *, BOOL) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD, void **) = 0;
    virtual HRESULT WINAPI DAdvise(void *, DWORD, IAdviseSink_ie *, DWORD *) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD) = 0;
    virtual HRESULT WINAPI EnumDAdvise(void **) = 0;
};

struct IDocHostUIHandler_ie : tt::IUnknown {
    virtual HRESULT WINAPI ShowContextMenu(DWORD dwID, POINT_ie *ppt, tt::IUnknown *pcmdtReserved, IDispatch_ie *pdispReserved) = 0;
    virtual HRESULT WINAPI GetHostInfo(DOCHOSTUIINFO_ie *pInfo) = 0;
    virtual HRESULT WINAPI ShowUI(DWORD dwID, IOleInPlaceActiveObject_ie *pActiveObject, IOleCommandTarget_ie *pCommandTarget,
                                  IOleInPlaceFrame_ie *pFrame, IOleInPlaceUIWindow_ie *pDoc) = 0;
    virtual HRESULT WINAPI HideUI() = 0;
    virtual HRESULT WINAPI UpdateUI() = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL fEnable) = 0;
    virtual HRESULT WINAPI OnDocWindowActivate(BOOL fActivate) = 0;
    virtual HRESULT WINAPI OnFrameWindowActivate(BOOL fActivate) = 0;
    virtual HRESULT WINAPI ResizeBorder(const RECT_ie *prcBorder, IOleInPlaceUIWindow_ie *pUIWindow, BOOL fFrameWindow) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG_ie *lpMsg, const GUID *pguidCmdGroup, DWORD nCmdID) = 0;
    virtual HRESULT WINAPI GetOptionKeyPath(WCHAR **pchKey, DWORD dw) = 0;
    virtual HRESULT WINAPI GetDropTarget(void *pDropTarget, void **ppDropTarget) = 0;
    virtual HRESULT WINAPI GetExternal(IDispatch_ie **ppDispatch) = 0;
    virtual HRESULT WINAPI TranslateUrl(DWORD dwTranslate, WCHAR *pchURLIn, WCHAR **ppchURLOut) = 0;
    virtual HRESULT WINAPI FilterDataObject(IDataObject_ie *pDO, IDataObject_ie **ppDORet) = 0;
};

struct IDocHostUIHandler2_ie : IDocHostUIHandler_ie {
    virtual HRESULT WINAPI GetOverrideKeyPath(WCHAR **pchKey, DWORD dw) = 0;
};

struct IDocHostShowUI_ie : tt::IUnknown {
    virtual HRESULT WINAPI ShowMessage(HWND hwnd, WCHAR *lpstrText, WCHAR *lpstrCaption, DWORD dwType,
                                       WCHAR *lpstrHelpFile, DWORD dwHelpContext, LRESULT *plResult) = 0;
    virtual HRESULT WINAPI ShowHelp(HWND hwnd, WCHAR *pszHelpFile, UINT uCommand, DWORD dwData,
                                    POINT_ie ptMouse, IDispatch_ie *pDispatchObjectHit) = 0;
};

struct IOleDocumentView_ie : tt::IUnknown {
    virtual HRESULT WINAPI SetInPlaceSite(IOleInPlaceSite_ie *pIPSite) = 0;
    virtual HRESULT WINAPI GetInPlaceSite(IOleInPlaceSite_ie **ppIPSite) = 0;
    virtual HRESULT WINAPI GetDocument(tt::IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI SetRect(RECT_ie *prcView) = 0;
    virtual HRESULT WINAPI GetRect(RECT_ie *prcView) = 0;
    virtual HRESULT WINAPI SetRectComplex(RECT_ie *prcView, RECT_ie *prcHScroll, RECT_ie *prcVScroll, RECT_ie *prcSizeBox) = 0;
    virtual HRESULT WINAPI Show(BOOL fShow) = 0;
    virtual HRESULT WINAPI UIActivate(BOOL fUIActivate) = 0;
    virtual HRESULT WINAPI Open() = 0;
    virtual HRESULT WINAPI CloseView(DWORD dwReserved) = 0;
    virtual HRESULT WINAPI SaveViewState(void *pstm) = 0;
    virtual HRESULT WINAPI ApplyViewState(void *pstm) = 0;
    virtual HRESULT WINAPI Clone(IOleInPlaceSite_ie *pIPSiteNew, IOleDocumentView_ie **ppViewNew) = 0;
};

/* Exact Win11 vtable layouts for IHlinkFrame, ITargetFrame, ITargetFrame2,
 * IShellBrowser, IBrowserService, IDocObjectService, and IShellUIHelper. */

struct IHlinkFrame_ie : tt::IUnknown {
    virtual HRESULT WINAPI SetBrowseContext(void *pihlbc) = 0;
    virtual HRESULT WINAPI GetBrowseContext(void **ppihlbc) = 0;
    virtual HRESULT WINAPI Navigate(DWORD grfHLNF, void *pbc, void *pibsc, void *pihlNavigate) = 0;
    virtual HRESULT WINAPI OnNavigate(DWORD grfHLNF, void *pimkTarget, LPCWSTR pwzLocation, LPCWSTR pwzFriendlyName, DWORD dwreserved) = 0;
    virtual HRESULT WINAPI UpdateHlink(ULONG uHLID, void *pimkTarget, LPCWSTR pwzLocation, LPCWSTR pwzFriendlyName) = 0;
};

struct ITargetFrame_ie : tt::IUnknown {
    virtual HRESULT WINAPI SetFrameName(LPCWSTR pszFrameName) = 0;
    virtual HRESULT WINAPI GetFrameName(LPWSTR *ppszFrameName) = 0;
    virtual HRESULT WINAPI GetParentFrame(tt::IUnknown **ppunkParent) = 0;
    virtual HRESULT WINAPI FindFrame(LPCWSTR pszTargetName, tt::IUnknown *ppunkContextFrame, DWORD dwFlags, tt::IUnknown **ppunkTargetFrame) = 0;
    virtual HRESULT WINAPI SetFrameSrc(LPCWSTR pszFrameSrc) = 0;
    virtual HRESULT WINAPI GetFrameSrc(LPWSTR *ppszFrameSrc) = 0;
    virtual HRESULT WINAPI GetFramesContainer(IOleContainer_ie **ppContainer) = 0;
    virtual HRESULT WINAPI SetFrameOptions(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetFrameOptions(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI SetFrameMargins(DWORD dwWidth, DWORD dwHeight) = 0;
    virtual HRESULT WINAPI GetFrameMargins(DWORD *pdwWidth, DWORD *pdwHeight) = 0;
    virtual HRESULT WINAPI RemoteNavigate(ULONG cLength, ULONG *pulData) = 0;
    virtual HRESULT WINAPI OnChildFrameActivate(tt::IUnknown *pUnkChildFrame) = 0;
    virtual HRESULT WINAPI OnChildFrameDeactivate(tt::IUnknown *pUnkChildFrame) = 0;
};

struct ITargetFrame2_ie : tt::IUnknown {
    virtual HRESULT WINAPI SetFrameName(LPCWSTR pszFrameName) = 0;
    virtual HRESULT WINAPI GetFrameName(LPWSTR *ppszFrameName) = 0;
    virtual HRESULT WINAPI GetParentFrame(tt::IUnknown **ppunkParent) = 0;
    virtual HRESULT WINAPI SetFrameSrc(LPCWSTR pszFrameSrc) = 0;
    virtual HRESULT WINAPI GetFrameSrc(LPWSTR *ppszFrameSrc) = 0;
    virtual HRESULT WINAPI GetFramesContainer(IOleContainer_ie **ppContainer) = 0;
    virtual HRESULT WINAPI SetFrameOptions(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetFrameOptions(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI SetFrameMargins(DWORD dwWidth, DWORD dwHeight) = 0;
    virtual HRESULT WINAPI GetFrameMargins(DWORD *pdwWidth, DWORD *pdwHeight) = 0;
    virtual HRESULT WINAPI FindFrame(LPCWSTR pszTargetName, DWORD dwFlags, tt::IUnknown **ppunkTargetFrame) = 0;
    virtual HRESULT WINAPI GetTargetAlias(LPCWSTR pszTargetName, LPWSTR *ppszTargetAlias) = 0;
};

struct IShellBrowser_ie : IOleWindow_ie {
    virtual HRESULT WINAPI InsertMenusSB(HMENU hmenuShared, void *lpMenuWidths) = 0;
    virtual HRESULT WINAPI SetMenuSB(HMENU hmenuShared, HANDLE holemenuReserved, HWND hwndActiveObject) = 0;
    virtual HRESULT WINAPI RemoveMenusSB(HMENU hmenuShared) = 0;
    virtual HRESULT WINAPI SetStatusTextSB(LPCWSTR pszStatusText) = 0;
    virtual HRESULT WINAPI EnableModelessSB(BOOL fEnable) = 0;
    virtual HRESULT WINAPI TranslateAcceleratorSB(MSG_ie *pmsg, WORD wID) = 0;
    virtual HRESULT WINAPI BrowseObject(const void *pidl, UINT wFlags) = 0;
    virtual HRESULT WINAPI GetViewStateStream(DWORD grfMode, void **ppStrm) = 0;
    virtual HRESULT WINAPI GetControlWindow(UINT id, HWND *phwnd) = 0;
    virtual HRESULT WINAPI SendControlMsg(UINT id, UINT uMsg, WPARAM wParam, LPARAM lParam, LRESULT *pret) = 0;
    virtual HRESULT WINAPI QueryActiveShellView(void **ppshv) = 0;
    virtual HRESULT WINAPI OnViewWindowActive(void *pshv) = 0;
    virtual HRESULT WINAPI SetToolbarItems(void *lpButtons, UINT nButtons, UINT uFlags) = 0;
};

struct IBrowserService_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetParentSite(IOleInPlaceSite_ie **ppipsite) = 0;
    virtual HRESULT WINAPI SetTitle(void *psv, LPCWSTR pszName) = 0;
    virtual HRESULT WINAPI GetTitle(void *psv, LPWSTR pszName, DWORD cchName) = 0;
    virtual HRESULT WINAPI GetOleObject(IOleObject_ie **ppobjv) = 0;
    virtual HRESULT WINAPI GetTravelLog(void **pptl) = 0;
    virtual HRESULT WINAPI ShowControlWindow(UINT id, BOOL fShow) = 0;
    virtual HRESULT WINAPI IsControlWindowShown(UINT id, BOOL *pfShown) = 0;
    virtual HRESULT WINAPI IEGetDisplayName(const void *pidl, LPWSTR pwszName, UINT uFlags) = 0;
    virtual HRESULT WINAPI IEParseDisplayName(UINT uiCP, LPCWSTR pwszPath, void **ppidlOut) = 0;
    virtual HRESULT WINAPI DisplayParseError(HRESULT hres, LPCWSTR pwszPath) = 0;
    virtual HRESULT WINAPI NavigateToPidl(const void *pidl, DWORD grfHLNF) = 0;
    virtual HRESULT WINAPI SetNavigateState(DWORD bnstate) = 0;
    virtual HRESULT WINAPI GetNavigateState(DWORD *pbnstate) = 0;
    virtual HRESULT WINAPI NotifyRedirect(void *psv, const void *pidl, BOOL *pfDidBrowse) = 0;
    virtual HRESULT WINAPI UpdateWindowList() = 0;
    virtual HRESULT WINAPI UpdateBackForwardState() = 0;
    virtual HRESULT WINAPI SetFlags(DWORD dwFlags, DWORD dwFlagMask) = 0;
    virtual HRESULT WINAPI GetFlags(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI CanNavigateNow() = 0;
    virtual HRESULT WINAPI GetPidl(void **ppidl) = 0;
    virtual HRESULT WINAPI SetReferrer(const void *pidl) = 0;
    virtual DWORD WINAPI GetBrowserIndex() = 0;
    virtual HRESULT WINAPI GetBrowserByIndex(DWORD dwID, tt::IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI GetHistoryObject(IOleObject_ie **ppole, void **pstm, void **ppbc) = 0;
    virtual HRESULT WINAPI SetHistoryObject(IOleObject_ie *pole, BOOL fIsLocalAnchor) = 0;
    virtual HRESULT WINAPI CacheOLEServer(IOleObject_ie *pole) = 0;
    virtual HRESULT WINAPI GetSetCodePage(VAR_ie *pvarIn, VAR_ie *pvarOut) = 0;
    virtual HRESULT WINAPI OnHttpEquiv(void *psv, BOOL fDone, VAR_ie *pvarargIn, VAR_ie *pvarargOut) = 0;
    virtual HRESULT WINAPI GetPalette(void *hpal) = 0;
    virtual HRESULT WINAPI RegisterWindow(BOOL fForceRegister, int swc) = 0;
};

struct IDocObjectService_ie : tt::IUnknown {
    virtual HRESULT WINAPI FireBeforeNavigate2(IDispatch_ie *pDispatch, LPCWSTR lpszUrl, DWORD dwFlags,
                                               LPCWSTR lpszFrameName, BYTE *pPostData, DWORD cbPostData,
                                               LPCWSTR lpszHeaders, BOOL fPlayNavSound, BOOL *pfCancel) = 0;
    virtual HRESULT WINAPI FireNavigateComplete2(void *pHTMLWindow2, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI FireDownloadBegin() = 0;
    virtual HRESULT WINAPI FireDownloadComplete() = 0;
    virtual HRESULT WINAPI FireDocumentComplete(void *pHTMLWindow, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI UpdateDesktopComponent(void *pHTMLWindow) = 0;
    virtual HRESULT WINAPI GetPendingUrl(WCHAR **pbstrPendingUrl) = 0;
    virtual HRESULT WINAPI ActiveElementChanged(void *pHTMLElement) = 0;
    virtual HRESULT WINAPI GetUrlSearchComponent(WCHAR **pbstrSearch) = 0;
    virtual HRESULT WINAPI IsErrorUrl(LPCWSTR lpszUrl, BOOL *pfIsError) = 0;
};

struct IShellUIHelper_ie : IDispatch_ie {
    virtual HRESULT WINAPI ResetFirstBootMode() = 0;
    virtual HRESULT WINAPI ResetSafeMode() = 0;
    virtual HRESULT WINAPI RefreshOfflineDesktop() = 0;
    virtual HRESULT WINAPI AddFavorite(WCHAR *URL, VAR_ie *Title) = 0;
    virtual HRESULT WINAPI AddChannel(WCHAR *URL) = 0;
    virtual HRESULT WINAPI AddDesktopComponent(WCHAR *URL, WCHAR *Type, VAR_ie *Left, VAR_ie *Top, VAR_ie *Width, VAR_ie *Height) = 0;
    virtual HRESULT WINAPI IsSubscribed(WCHAR *URL, int16_t *pBool) = 0;
    virtual HRESULT WINAPI NavigateAndFind(WCHAR *URL, WCHAR *strQuery, VAR_ie *varTargetFrame) = 0;
    virtual HRESULT WINAPI ImportExportFavorites(int16_t fImport, WCHAR *strImpExpPath) = 0;
    virtual HRESULT WINAPI AutoCompleteSaveForm(VAR_ie *Form) = 0;
    virtual HRESULT WINAPI AutoScan(WCHAR *strSearch, WCHAR *strFailureUrl, VAR_ie *pvarTargetFrame) = 0;
    virtual HRESULT WINAPI AutoCompleteAttach(VAR_ie *Reserved) = 0;
    virtual HRESULT WINAPI ShowBrowserUI(WCHAR *bstrName, VAR_ie *pvarIn, VAR_ie *pvarOut) = 0;
};

struct IWebBrowser2_ie : IDispatch_ie {
    /* IWebBrowser [7..31] */
    virtual HRESULT WINAPI GoBack() = 0;
    virtual HRESULT WINAPI GoForward() = 0;
    virtual HRESULT WINAPI GoHome() = 0;
    virtual HRESULT WINAPI GoSearch() = 0;
    virtual HRESULT WINAPI Navigate(WCHAR *URL, VAR_ie *Flags, VAR_ie *TargetFrameName, VAR_ie *PostData, VAR_ie *Headers) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI Refresh2(VAR_ie *Level) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI get_Application(IDispatch_ie **ppDisp) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch_ie **ppDisp) = 0;
    virtual HRESULT WINAPI get_Container(IDispatch_ie **ppDisp) = 0;
    virtual HRESULT WINAPI get_Document(IDispatch_ie **ppDisp) = 0;
    virtual HRESULT WINAPI get_TopLevelContainer(int16_t *pBool) = 0;
    virtual HRESULT WINAPI get_Type(WCHAR **Type) = 0;
    virtual HRESULT WINAPI get_Left(LONG *pl) = 0;
    virtual HRESULT WINAPI put_Left(LONG Left) = 0;
    virtual HRESULT WINAPI get_Top(LONG *pl) = 0;
    virtual HRESULT WINAPI put_Top(LONG Top) = 0;
    virtual HRESULT WINAPI get_Width(LONG *pl) = 0;
    virtual HRESULT WINAPI put_Width(LONG Width) = 0;
    virtual HRESULT WINAPI get_Height(LONG *pl) = 0;
    virtual HRESULT WINAPI put_Height(LONG Height) = 0;
    virtual HRESULT WINAPI get_LocationName(WCHAR **LocationName) = 0;
    virtual HRESULT WINAPI get_LocationURL(WCHAR **LocationURL) = 0;
    virtual HRESULT WINAPI get_Busy(int16_t *pBool) = 0;
    /* IWebBrowserApp [32..51] */
    virtual HRESULT WINAPI Quit() = 0;
    virtual HRESULT WINAPI ClientToWindow(int *pcx, int *pcy) = 0;
    virtual HRESULT WINAPI PutProperty(WCHAR *Property, VAR_ie vtValue) = 0;
    virtual HRESULT WINAPI GetProperty(WCHAR *Property, VAR_ie *pvtValue) = 0;
    virtual HRESULT WINAPI get_Name(WCHAR **Name) = 0;
    virtual HRESULT WINAPI get_HWND(INT_PTR *pHWND) = 0;
    virtual HRESULT WINAPI get_FullName(WCHAR **FullName) = 0;
    virtual HRESULT WINAPI get_Path(WCHAR **Path) = 0;
    virtual HRESULT WINAPI get_Visible(int16_t *pBool) = 0;
    virtual HRESULT WINAPI put_Visible(int16_t Value) = 0;
    virtual HRESULT WINAPI get_StatusBar(int16_t *pBool) = 0;
    virtual HRESULT WINAPI put_StatusBar(int16_t Value) = 0;
    virtual HRESULT WINAPI get_StatusText(WCHAR **StatusText) = 0;
    virtual HRESULT WINAPI put_StatusText(WCHAR *StatusText) = 0;
    virtual HRESULT WINAPI get_ToolBar(int *Value) = 0;
    virtual HRESULT WINAPI put_ToolBar(int Value) = 0;
    virtual HRESULT WINAPI get_MenuBar(int16_t *Value) = 0;
    virtual HRESULT WINAPI put_MenuBar(int16_t Value) = 0;
    virtual HRESULT WINAPI get_FullScreen(int16_t *pbFullScreen) = 0;
    virtual HRESULT WINAPI put_FullScreen(int16_t bFullScreen) = 0;
    /* IWebBrowser2 [52..70] */
    virtual HRESULT WINAPI Navigate2(VAR_ie *URL, VAR_ie *Flags, VAR_ie *TargetFrameName, VAR_ie *PostData, VAR_ie *Headers) = 0;
    virtual HRESULT WINAPI QueryStatusWB(int cmdID, int *pcmdf) = 0;
    virtual HRESULT WINAPI ExecWB(int cmdID, int cmdexecopt, VAR_ie *pvaIn, VAR_ie *pvaOut) = 0;
    virtual HRESULT WINAPI ShowBrowserBar(VAR_ie *pvaClsid, VAR_ie *pvarShow, VAR_ie *pvarSize) = 0;
    virtual HRESULT WINAPI get_ReadyState(int *plReadyState) = 0;
    virtual HRESULT WINAPI get_Offline(int16_t *pbOffline) = 0;
    virtual HRESULT WINAPI put_Offline(int16_t bOffline) = 0;
    virtual HRESULT WINAPI get_Silent(int16_t *pbSilent) = 0;
    virtual HRESULT WINAPI put_Silent(int16_t bSilent) = 0;
    virtual HRESULT WINAPI get_RegisterAsBrowser(int16_t *pbRegister) = 0;
    virtual HRESULT WINAPI put_RegisterAsBrowser(int16_t bRegister) = 0;
    virtual HRESULT WINAPI get_RegisterAsDropTarget(int16_t *pbRegister) = 0;
    virtual HRESULT WINAPI put_RegisterAsDropTarget(int16_t bRegister) = 0;
    virtual HRESULT WINAPI get_TheaterMode(int16_t *pbRegister) = 0;
    virtual HRESULT WINAPI put_TheaterMode(int16_t bRegister) = 0;
    virtual HRESULT WINAPI get_AddressBar(int16_t *Value) = 0;
    virtual HRESULT WINAPI put_AddressBar(int16_t Value) = 0;
    virtual HRESULT WINAPI get_Resizable(int16_t *Value) = 0;
    virtual HRESULT WINAPI put_Resizable(int16_t Value) = 0;
};

struct IHTMLLocation_ie : IDispatch_ie {
    virtual HRESULT WINAPI put_href(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_href(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_protocol(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_protocol(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_host(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_host(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_hostname(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_hostname(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_port(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_port(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_pathname(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_pathname(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_search(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_search(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_hash(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_hash(WCHAR **p) = 0;
    virtual HRESULT WINAPI reload(int16_t flag) = 0;
    virtual HRESULT WINAPI replace(WCHAR *bstr) = 0;
    virtual HRESULT WINAPI assign(WCHAR *bstr) = 0;
    virtual HRESULT WINAPI toString(WCHAR **String) = 0;
};

struct IHTMLWindow2_ie : IDispatch_ie {
    virtual HRESULT WINAPI item(VAR_ie *pvarIndex, VAR_ie *pvarResult) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    virtual HRESULT WINAPI get_frames(void **p) = 0;
    virtual HRESULT WINAPI put_defaultStatus(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_defaultStatus(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_status(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_status(WCHAR **p) = 0;
    virtual HRESULT WINAPI setTimeout(WCHAR *expression, LONG msec, VAR_ie *language, LONG *timerID) = 0;
    virtual HRESULT WINAPI clearTimeout(LONG timerID) = 0;
    virtual HRESULT WINAPI alert(WCHAR *message) = 0;
    virtual HRESULT WINAPI confirm(WCHAR *message, int16_t *confirmed) = 0;
    virtual HRESULT WINAPI prompt(WCHAR *message, WCHAR *defstr, VAR_ie *textdata) = 0;
    virtual HRESULT WINAPI get_Image(void **p) = 0;
    virtual HRESULT WINAPI get_location(IHTMLLocation_ie **p) = 0;
    virtual HRESULT WINAPI get_history(void **p) = 0;
    virtual HRESULT WINAPI close() = 0;
    virtual HRESULT WINAPI put_opener(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_opener(VAR_ie *p) = 0;
    virtual HRESULT WINAPI get_navigator(void **p) = 0;
    virtual HRESULT WINAPI put_name(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_name(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_parent(IHTMLWindow2_ie **p) = 0;
    virtual HRESULT WINAPI open(WCHAR *url, WCHAR *name, WCHAR *features, int16_t replace, IHTMLWindow2_ie **pomWindowResult) = 0;
    virtual HRESULT WINAPI get_self(IHTMLWindow2_ie **p) = 0;
    virtual HRESULT WINAPI get_top(IHTMLWindow2_ie **p) = 0;
    virtual HRESULT WINAPI get_window(IHTMLWindow2_ie **p) = 0;
    virtual HRESULT WINAPI navigate(WCHAR *url) = 0;
    virtual HRESULT WINAPI put_onfocus(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onfocus(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onblur(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onblur(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onload(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onload(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onbeforeunload(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onbeforeunload(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onunload(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onunload(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onhelp(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onhelp(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onerror(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onerror(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onresize(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onresize(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onscroll(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onscroll(VAR_ie *p) = 0;
    virtual HRESULT WINAPI get_document(void **p) = 0;
    virtual HRESULT WINAPI get_event(void **p) = 0;
    virtual HRESULT WINAPI get__newEnum(tt::IUnknown **p) = 0;
    virtual HRESULT WINAPI showModalDialog(WCHAR *dialog, VAR_ie *varArgIn, VAR_ie *varOptions, VAR_ie *varArgOut) = 0;
    virtual HRESULT WINAPI showHelp(WCHAR *helpURL, VAR_ie helpArg, WCHAR *features) = 0;
    virtual HRESULT WINAPI get_screen(void **p) = 0;
    virtual HRESULT WINAPI get_Option(void **p) = 0;
    virtual HRESULT WINAPI focus() = 0;
    virtual HRESULT WINAPI get_closed(int16_t *p) = 0;
    virtual HRESULT WINAPI blur() = 0;
    virtual HRESULT WINAPI scroll(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI get_clientInformation(void **p) = 0;
    virtual HRESULT WINAPI setInterval(WCHAR *expression, LONG msec, VAR_ie *language, LONG *timerID) = 0;
    virtual HRESULT WINAPI clearInterval(LONG timerID) = 0;
    virtual HRESULT WINAPI put_offscreenBuffering(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_offscreenBuffering(VAR_ie *p) = 0;
    virtual HRESULT WINAPI execScript(WCHAR *code, WCHAR *language, VAR_ie *pvarRet) = 0;
    virtual HRESULT WINAPI toString(WCHAR **String) = 0;
    virtual HRESULT WINAPI scrollBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI scrollTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI moveTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI moveBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI resizeTo(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI resizeBy(LONG x, LONG y) = 0;
    virtual HRESULT WINAPI get_external(IDispatch_ie **p) = 0;
};

struct IHTMLDocument2_ie : IDispatch_ie {
    virtual HRESULT WINAPI get_Script(IDispatch_ie **p) = 0;
    virtual HRESULT WINAPI get_all(void **p) = 0;
    virtual HRESULT WINAPI get_body(void **p) = 0;
    virtual HRESULT WINAPI get_activeElement(void **p) = 0;
    virtual HRESULT WINAPI get_images(void **p) = 0;
    virtual HRESULT WINAPI get_applets(void **p) = 0;
    virtual HRESULT WINAPI get_links(void **p) = 0;
    virtual HRESULT WINAPI get_forms(void **p) = 0;
    virtual HRESULT WINAPI get_anchors(void **p) = 0;
    virtual HRESULT WINAPI put_title(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_title(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_scripts(void **p) = 0;
    virtual HRESULT WINAPI put_designMode(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_designMode(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_selection(void **p) = 0;
    virtual HRESULT WINAPI get_readyState(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_frames(void **p) = 0;
    virtual HRESULT WINAPI get_embeds(void **p) = 0;
    virtual HRESULT WINAPI get_plugins(void **p) = 0;
    virtual HRESULT WINAPI put_alinkColor(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_alinkColor(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_bgColor(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_bgColor(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_fgColor(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_fgColor(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_linkColor(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_linkColor(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_vlinkColor(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_vlinkColor(VAR_ie *p) = 0;
    virtual HRESULT WINAPI get_referrer(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_location(IHTMLLocation_ie **p) = 0;
    virtual HRESULT WINAPI get_lastModified(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_URL(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_URL(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_domain(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_domain(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_cookie(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_cookie(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_expando(int16_t v) = 0;
    virtual HRESULT WINAPI get_expando(int16_t *p) = 0;
    virtual HRESULT WINAPI put_charset(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_charset(WCHAR **p) = 0;
    virtual HRESULT WINAPI put_defaultCharset(WCHAR *v) = 0;
    virtual HRESULT WINAPI get_defaultCharset(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_mimeType(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_fileSize(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_fileCreatedDate(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_fileModifiedDate(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_fileUpdatedDate(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_security(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_protocol(WCHAR **p) = 0;
    virtual HRESULT WINAPI get_nameProp(WCHAR **p) = 0;
    virtual HRESULT WINAPI write(void *psarray) = 0;
    virtual HRESULT WINAPI writeln(void *psarray) = 0;
    virtual HRESULT WINAPI open(WCHAR *url, VAR_ie name, VAR_ie features, VAR_ie replace, IDispatch_ie **pomWindowResult) = 0;
    virtual HRESULT WINAPI close() = 0;
    virtual HRESULT WINAPI clear() = 0;
    virtual HRESULT WINAPI queryCommandSupported(WCHAR *cmdID, int16_t *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandEnabled(WCHAR *cmdID, int16_t *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandState(WCHAR *cmdID, int16_t *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandIndeterm(WCHAR *cmdID, int16_t *pfRet) = 0;
    virtual HRESULT WINAPI queryCommandText(WCHAR *cmdID, WCHAR **pcmdText) = 0;
    virtual HRESULT WINAPI queryCommandValue(WCHAR *cmdID, VAR_ie *pcmdValue) = 0;
    virtual HRESULT WINAPI execCommand(WCHAR *cmdID, int16_t showUI, VAR_ie value, int16_t *pfRet) = 0;
    virtual HRESULT WINAPI execCommandShowHelp(WCHAR *cmdID, int16_t *pfRet) = 0;
    virtual HRESULT WINAPI createElement(WCHAR *eTag, void **newElem) = 0;
    virtual HRESULT WINAPI put_onhelp(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onhelp(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onclick(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onclick(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_ondblclick(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_ondblclick(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onkeyup(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onkeyup(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onkeydown(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onkeydown(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onkeypress(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onkeypress(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onmouseup(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onmouseup(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onmousedown(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onmousedown(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onmousemove(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onmousemove(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onmouseout(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onmouseout(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onmouseover(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onmouseover(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onreadystatechange(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onreadystatechange(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onafterupdate(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onafterupdate(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onrowexit(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onrowexit(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onrowenter(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onrowenter(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_ondragstart(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_ondragstart(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onselectstart(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onselectstart(VAR_ie *p) = 0;
    virtual HRESULT WINAPI elementFromPoint(LONG x, LONG y, void **elementHit) = 0;
    virtual HRESULT WINAPI get_parentWindow(IHTMLWindow2_ie **p) = 0;
    virtual HRESULT WINAPI get_styleSheets(void **p) = 0;
    virtual HRESULT WINAPI put_onbeforeupdate(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onbeforeupdate(VAR_ie *p) = 0;
    virtual HRESULT WINAPI put_onerrorupdate(VAR_ie v) = 0;
    virtual HRESULT WINAPI get_onerrorupdate(VAR_ie *p) = 0;
    virtual HRESULT WINAPI toString(WCHAR **String) = 0;
    virtual HRESULT WINAPI createStyleSheet(WCHAR *bstrHref, LONG lIndex, void **ppnewStyleSheet) = 0;
};

struct IInternetExplorerManager_ie : tt::IUnknown {
    virtual HRESULT WINAPI CreateObject(DWORD config, LPCWSTR url, const GUID &riid, void **ppv) = 0;
};

} /* namespace tt_ieframe_com */

template <> inline constexpr bool tt::disp_variant<tt_ieframe_com::VAR_ie> = true;

namespace {

using namespace tt_ieframe_com;

/* ---- GUIDs ---- */
TT_GUID(GUID_NULL_ie,                   0x00000000,0x0000,0x0000,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00);
TT_GUID(CLSID_WebBrowser_ie,            0x8856f961,0x340a,0x11d0,0xa9,0x6b,0x00,0xc0,0x4f,0xd7,0x05,0xa2);
TT_GUID(CLSID_WebBrowser_V1_ie,         0xeab22ac3,0x30c1,0x11cf,0xa7,0xeb,0x00,0x00,0xc0,0x5b,0xae,0x0b);
TT_GUID(CLSID_InternetExplorer_ie,      0x0002df01,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(CLSID_InternetExplorerMgr_ie,   0xdf4fcc34,0x067a,0x4e0a,0x83,0x52,0x4a,0x1a,0x50,0x95,0x34,0x6e);
TT_GUID(IID_IInternetExplorerMgr_ie,    0xacc84351,0x04ff,0x44f9,0xb2,0x3f,0x65,0x5e,0xd1,0x68,0xc6,0xd5);
TT_GUID(IID_IDispatch_ie,               0x00020400,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IWebBrowser_ie,             0xeab22ac1,0x30c1,0x11cf,0xa7,0xeb,0x00,0x00,0xc0,0x5b,0xae,0x0b);
TT_GUID(IID_IWebBrowserApp_ie,          0x0002df05,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IWebBrowser2_ie,            0xd30c1661,0xcdaf,0x11d0,0x8a,0x3e,0x00,0xc0,0x4f,0xc9,0xe2,0x6e);
TT_GUID(DIID_DWebBrowserEvents_ie,      0xeab22ac2,0x30c1,0x11cf,0xa7,0xeb,0x00,0x00,0xc0,0x5b,0xae,0x0b);
TT_GUID(DIID_DWebBrowserEvents2_ie,     0x34a715a0,0x6587,0x11d0,0x92,0x4a,0x00,0x20,0xaf,0xc7,0xac,0x4d);
TT_GUID(IID_IPropertyNotifySink_ie,     0x9bfbbc02,0xeff1,0x101a,0x84,0xed,0x00,0xaa,0x00,0x34,0x1d,0x07);
TT_GUID(IID_IConnectionPointCont_ie,    0xb196b284,0xbab4,0x101a,0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07);
TT_GUID(IID_IConnectionPoint_ie,        0xb196b286,0xbab4,0x101a,0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07);
TT_GUID(IID_IOleObject_ie,              0x00000112,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IOleClientSite_ie,          0x00000118,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IOleWindow_ie,              0x00000114,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IOleInPlaceObject_ie,       0x00000113,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IOleInPlaceActiveObj_ie,    0x00000117,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IOleInPlaceSite_ie,         0x00000119,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IOleInPlaceSiteEx_ie,       0x9c2cad80,0x3424,0x11cf,0xb6,0x70,0x00,0xaa,0x00,0x4c,0xd6,0xd8);
TT_GUID(IID_IOleControl_ie,             0xb196b288,0xbab4,0x101a,0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07);
TT_GUID(IID_IOleControlSite_ie,         0xb196b289,0xbab4,0x101a,0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07);
TT_GUID(IID_IViewObject_ie,             0x0000010d,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IViewObject2_ie,            0x00000127,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IProvideClassInfo_ie,       0xb196b283,0xbab4,0x101a,0xb6,0x9c,0x00,0xaa,0x00,0x34,0x1d,0x07);
TT_GUID(IID_IProvideClassInfo2_ie,      0xa6bc3ac0,0xdbaa,0x11ce,0x9d,0xe3,0x00,0xaa,0x00,0x4b,0xb8,0x51);
TT_GUID(IID_ITypeInfo_ie,               0x00020401,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IEnumOLEVERB_ie,            0x00000104,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IPersist_ie,                0x0000010c,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IPersistStorage_ie,         0x0000010a,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IPersistStreamInit_ie,      0x7fd52380,0x4e07,0x101b,0xae,0x2d,0x08,0x00,0x2b,0x2e,0xc7,0x13);
TT_GUID(IID_IDataObject_ie,             0x0000010e,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IOleCommandTarget_ie,       0xb722bccb,0x4e68,0x101b,0xa2,0xbc,0x00,0xaa,0x00,0x40,0x47,0x70);
TT_GUID(IID_IServiceProvider_ie,        0x6d5140c1,0x7436,0x11ce,0x80,0x34,0x00,0xaa,0x00,0x60,0x09,0xfa);
TT_GUID(IID_IDocHostUIHandler_ie,       0xbd3f23c0,0xd43e,0x11cf,0x89,0x3b,0x00,0xaa,0x00,0xbd,0xce,0x1a);
TT_GUID(IID_IDocHostUIHandler2_ie,      0x3050f6d0,0x98b5,0x11cf,0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
TT_GUID(IID_IDocHostShowUI_ie,          0xc4d244b0,0xd43e,0x11cf,0x89,0x3b,0x00,0xaa,0x00,0xbd,0xce,0x1a);
TT_GUID(IID_IOleDocumentView_ie,        0xb722bcc6,0x4e68,0x101b,0xa2,0xbc,0x00,0xaa,0x00,0x40,0x47,0x70);
TT_GUID(IID_IHTMLDocument_ie,           0x626fc520,0xa41e,0x11cf,0xa7,0x31,0x00,0xa0,0xc9,0x08,0x26,0x37);
TT_GUID(IID_IHTMLDocument2_ie,          0x332c4425,0x26cb,0x11d0,0xb4,0x83,0x00,0xc0,0x4f,0xd9,0x01,0x19);
TT_GUID(IID_IHTMLWindow2_ie,            0x332c4427,0x26cb,0x11d0,0xb4,0x83,0x00,0xc0,0x4f,0xd9,0x01,0x19);
TT_GUID(IID_IHTMLLocation_ie,           0x163bb1e0,0x6e00,0x11cf,0x83,0x7a,0x48,0xdc,0x04,0xc1,0x00,0x00);
TT_GUID(IID_IHlinkFrame_ie,             0x79eac9c5,0xbaf9,0x11ce,0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b);
TT_GUID(IID_ITargetFrame_ie,            0xd5f78c80,0x5252,0x11cf,0x90,0xfa,0x00,0xaa,0x00,0x42,0x10,0x6e);
TT_GUID(IID_ITargetFrame2_ie,           0x86d52e11,0x94a8,0x11d0,0x82,0xaf,0x00,0xc0,0x4f,0xd5,0xae,0x38);
TT_GUID(IID_IShellBrowser_ie,           0x000214e2,0x0000,0x0000,0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46);
TT_GUID(IID_IBrowserService_ie,         0x02ba3b52,0x0547,0x11d1,0xb8,0x33,0x00,0xc0,0x4f,0xc9,0xb3,0x1f);
TT_GUID(IID_IDocObjectService_ie,       0x3050f801,0x98b5,0x11cf,0xbb,0x82,0x00,0xaa,0x00,0xbd,0xce,0x0b);
TT_GUID(IID_IShellUIHelper_ie,          0x729fe2f8,0x1ea8,0x11d1,0x8f,0x85,0x00,0xc0,0x4f,0xc2,0xfb,0xe1);
TT_GUID(CGID_MSHTML_ie,                 0xde4ba900,0x59ca,0x11cf,0x95,0x92,0x44,0x45,0x53,0x54,0x00,0x00);
TT_GUID(CGID_DocHostCmdHandler_ie,      0xf38bc242,0xb950,0x11d1,0x89,0x18,0x00,0xc0,0x4f,0xc2,0xc8,0x36);

/* ---- Constants ---- */
constexpr HRESULT E_UNEXPECTED_ie              = (HRESULT)0x8000FFFF;
constexpr HRESULT OLE_E_NOCONNECTION_ie        = (HRESULT)0x80040004;
constexpr HRESULT CONNECT_E_NOCONNECTION_ie    = (HRESULT)0x80040200;
constexpr HRESULT CONNECT_E_CANNOTCONNECT_ie   = (HRESULT)0x80040202;
constexpr HRESULT OLECMDERR_E_NOTSUPPORTED_ie  = (HRESULT)0x80040100;
constexpr HRESULT OLECMDERR_E_CANCELED_ie      = (HRESULT)0x80040104;
constexpr int16_t VARIANT_TRUE_ie  = -1;
constexpr int16_t VARIANT_FALSE_ie = 0;

constexpr LONG OLEIVERB_PRIMARY_ie          = 0;
constexpr LONG OLEIVERB_SHOW_ie             = -1;
constexpr LONG OLEIVERB_HIDE_ie             = -3;
constexpr LONG OLEIVERB_UIACTIVATE_ie       = -4;
constexpr LONG OLEIVERB_INPLACEACTIVATE_ie  = -5;

constexpr int READYSTATE_UNINITIALIZED_ie = 0;
constexpr int READYSTATE_LOADING_ie       = 1;
constexpr int READYSTATE_COMPLETE_ie      = 4;

constexpr LONG DISPID_STATUSTEXTCHANGE_ie       = 102;
constexpr LONG DISPID_DOWNLOADCOMPLETE_ie       = 104;
constexpr LONG DISPID_COMMANDSTATECHANGE_ie     = 105;
constexpr LONG DISPID_DOWNLOADBEGIN_ie          = 106;
constexpr LONG DISPID_PROGRESSCHANGE_ie         = 108;
constexpr LONG DISPID_PROPERTYCHANGE_ie         = 112;
constexpr LONG DISPID_TITLECHANGE_ie            = 113;
constexpr LONG DISPID_BEFORENAVIGATE2_ie        = 250;
constexpr LONG DISPID_NAVIGATECOMPLETE2_ie      = 252;
constexpr LONG DISPID_ONQUIT_ie                 = 253;
constexpr LONG DISPID_ONVISIBLE_ie              = 254;
constexpr LONG DISPID_ONTOOLBAR_ie              = 255;
constexpr LONG DISPID_ONMENUBAR_ie              = 256;
constexpr LONG DISPID_ONSTATUSBAR_ie            = 257;
constexpr LONG DISPID_ONFULLSCREEN_ie           = 258;
constexpr LONG DISPID_DOCUMENTCOMPLETE_ie       = 259;
constexpr LONG DISPID_ONTHEATERMODE_ie          = 260;
constexpr LONG DISPID_ONADDRESSBAR_ie           = 261;
constexpr LONG DISPID_WINDOWSETRESIZABLE_ie     = 262;
constexpr LONG DISPID_WINDOWCLOSING_ie          = 263;
constexpr LONG DISPID_SETSECURELOCKICON_ie      = 269;
constexpr LONG DISPID_FILEDOWNLOAD_ie           = 270;
constexpr LONG DISPID_NAVIGATEERROR_ie          = 271;

constexpr LONG DISPID_AMBIENT_USERMODE_ie            = -709;
constexpr LONG DISPID_AMBIENT_SILENT_ie              = -5502;
constexpr LONG DISPID_AMBIENT_PALETTE_ie             = -726;
constexpr LONG DISPID_AMBIENT_DLCONTROL_ie           = -5512;
constexpr LONG DISPID_AMBIENT_USERAGENT_ie           = -5513;
constexpr LONG DISPID_AMBIENT_OFFLINEIFNOTCONN_ie    = -5501;

constexpr DWORD CSC_UPDATECOMMANDS_ie   = 0xFFFFFFFFu;
constexpr DWORD CSC_NAVIGATEFORWARD_ie  = 1;
constexpr DWORD CSC_NAVIGATEBACK_ie     = 2;

constexpr DWORD OLECMDID_SPELL_ie          = 9;
constexpr DWORD OLECMDID_UPDATECOMMANDS_ie = 21;
constexpr DWORD OLECMDID_REFRESH_ie        = 22;
constexpr DWORD OLECMDID_STOP_ie           = 23;
constexpr DWORD OLECMDID_SETPROGRESSMAX_ie = 25;
constexpr DWORD OLECMDID_SETPROGRESSPOS_ie = 26;
constexpr DWORD OLECMDID_SETPROGRESSTEXT_ie= 27;
constexpr DWORD OLECMDID_SETDOWNLOADSTATE_ie = 29;
constexpr DWORD OLECMDF_SUPPORTED_ie       = 1;
constexpr DWORD OLECMDF_ENABLED_ie         = 2;
constexpr DWORD OLECMDEXECOPT_DONTPROMPT_ie = 2;

constexpr UINT WM_NCDESTROY_ie         = 0x0082u;
constexpr UINT WM_WB_NAVIGATE_COMPLETE = 0x8001u; /* WM_APP + 1 */
constexpr UINT WM_WB_UPDATE_COMMANDS   = 0x8002u; /* WM_APP + 2 */
constexpr UINT WM_WB_FETCH_DONE        = 0x8003u; /* WM_APP + 3 */

constexpr DWORD NAV_FL_EXPECT_BEFORE_NAV = 0x01;
constexpr DWORD NAV_FL_FROM_PUT_HREF     = 0x02;
constexpr DWORD NAV_FL_FROM_GOBACK       = 0x04;
constexpr DWORD NAV_FL_FROM_GOFORWARD    = 0x08;
constexpr DWORD NAV_FL_REFRESH           = 0x10;
constexpr DWORD NAV_FL_HTTP              = 0x20;
constexpr DWORD NAV_FL_FILE              = 0x40;

/* ---- Builtin API & off-lock guest COM ref helpers ---- */
template <class Fn> Fn ie_fn(void **slot, const char *dll, const char *name)
{
    return (Fn)tt_cached_builtin(slot, dll, name);
}

template <class T> static void safe_addref(T *p)
{
    if (p && tt_probe_com_iface(p, 3, true)) {
        tt::AppCall app;
        p->AddRef();
    }
}
template <class T> static void safe_release(T *p)
{
    if (p && tt_probe_com_iface(p, 3, true)) {
        tt::AppCall app;
        p->Release();
    }
}

/* Host-refcounted handle around a single guest COM ref backed by tt::ComBoxNode<T>:
 * copying under a mutex bumps only the atomic counter (ZERO guest COM calls under locks).
 * detach() lets callers transfer ownership into tt::CallRefs so SEH unwinds never leak. */
template <class T>
class SharedGuest {
    tt::ComBoxNode<T> *n_ = nullptr;
public:
    SharedGuest() = default;
    SharedGuest(std::nullptr_t) noexcept {}
    explicit SharedGuest(tt::ComBoxNode<T> *n) noexcept : n_(n) {}
    SharedGuest(const SharedGuest &o) : n_(o.n_) { if (n_) n_->pin(); }
    SharedGuest(SharedGuest &&o) noexcept : n_(o.n_) { o.n_ = nullptr; }
    SharedGuest &operator=(const SharedGuest &o)
    {
        if (n_ != o.n_) {
            tt::ComBoxNode<T> *old = n_;
            n_ = o.n_;
            if (n_) n_->pin();
            if (old) old->release();
        }
        return *this;
    }
    SharedGuest &operator=(SharedGuest &&o) noexcept
    {
        if (this != &o) {
            tt::ComBoxNode<T> *old = n_;
            n_ = o.n_;
            o.n_ = nullptr;
            if (old) old->release();
        }
        return *this;
    }
    ~SharedGuest() { reset(); }
    void reset()
    {
        tt::ComBoxNode<T> *old = n_;
        n_ = nullptr;
        if (old) old->release();
    }
    tt::ComBoxNode<T> *detach() noexcept
    {
        tt::ComBoxNode<T> *r = n_;
        n_ = nullptr;
        return r;
    }
    explicit operator bool() const { return n_ != nullptr; }
    T *get() const { return n_ ? n_->ptr : nullptr; }
    T *operator->() const { return n_ ? n_->ptr : nullptr; }
};

template <class T>
static SharedGuest<T> make_shared_guest(T *raw, bool addref)
{
    if (!raw) return {};
    return SharedGuest<T>(addref ? tt::ComBoxNode<T>::retain(raw) : tt::ComBoxNode<T>::adopt(raw));
}

template <class T>
static T *take_guest(tt::CallRefs &refs, SharedGuest<T> &g)
{
    tt::ComBoxNode<T> *n = g.detach();
    if (!n) return nullptr;
    refs.hold(n, [](void *p) { static_cast<tt::ComBoxNode<T> *>(p)->release(); });
    return n->ptr;
}

template <class T>
static T *snap_guest(tt::CallRefs &refs, pthread_mutex_t &mu, SharedGuest<T> &member)
{
    SharedGuest<T> g;
    { tt::SysvScopedLock lk(mu); g = member; }
    return take_guest(refs, g);
}

template <class T>
static void drop_guest_box(void *p)
{
    static_cast<tt::ComBoxNode<T> *>(p)->release();
}

static void release_unk_safe(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
static void free_bstr_ie(void *p) { tt_SysFreeString(static_cast<WCHAR *>(p)); }

static WCHAR *alloc_bstr(const std::u16string &s) { return tt_alloc_bstr(s); }
static inline HRESULT publish_bstr(WCHAR **out, WCHAR *b, HRESULT ok_hr = S_OK)
{
    if (!b) return E_OUTOFMEMORY;
    if (!tt_poke_copy(out, &b, sizeof(b))) { free_bstr_ie(b); return E_POINTER; }
    return ok_hr;
}
template <class T> static inline HRESULT publish_com_ie(T **out, T *obj)
{
    if (!obj) return E_OUTOFMEMORY;
    if (!tt_poke_copy(out, &obj, sizeof(obj))) { obj->Release(); return E_POINTER; }
    return S_OK;
}

static bool read_guest_wstr(const WCHAR *s, std::u16string &out, size_t max_chars = 32768)
{
    return tt_read_guest_wstr(s, out, max_chars, true);
}

static bool starts_with_ci(const std::u16string &s, const char *prefix)
{
    for (size_t i = 0; prefix[i]; i++) {
        if (i >= s.size()) return false;
        char16_t c = s[i];
        if (c >= 'A' && c <= 'Z') c = (char16_t)(c + ('a' - 'A'));
        char p = prefix[i];
        if (p >= 'A' && p <= 'Z') p = (char)(p + ('a' - 'A'));
        if (c != (char16_t)(unsigned char)p) return false;
    }
    return true;
}

static std::u16string extract_html_title(const std::string &html)
{
    std::string lo = tt_ascii_lower_str(html);
    size_t a = lo.find("<title");
    if (a == std::string::npos) return {};
    size_t gt = lo.find('>', a);
    if (gt == std::string::npos) return {};
    size_t b = lo.find("</title", gt + 1);
    if (b == std::string::npos || b <= gt + 1) return {};
    std::string raw = html.substr(gt + 1, b - (gt + 1));
    size_t s = raw.find_first_not_of(" \t\r\n");
    if (s == std::string::npos) return {};
    size_t e = raw.find_last_not_of(" \t\r\n");
    return tt_utf8_to_u16(raw.substr(s, e - s + 1));
}

/* a page's bytes from read(buffer, size, &got), up to the size that is shown */
template <class Read> static std::string read_page_bytes(Read read)
{
    std::string body;
    char buf[2048];
    while (body.size() < tt_mshtml::kMaxHtml) {
        DWORD got = 0;
        if (!read(buf, (DWORD)sizeof buf, &got) || !got) break;
        body.append(buf, std::min((size_t)got, sizeof buf));
    }
    return body;
}

/* pictures, programs and archives have control characters near their start */
static bool looks_like_text(const std::u16string &page)
{
    return page.find_first_of(std::u16string_view(u"\0\1\2\3\4\5\6\7\b", 9)) == std::u16string::npos;
}

/* a file's page (C:\x, or /C:/x from file:///C:/x) */
static std::u16string read_page_file(const std::u16string &url)
{
    auto named = [&](const char *ext) { size_t n = strlen(ext); return url.size() > n && starts_with_ci(url.substr(url.size() - n), ext); };
    HANDLE f = tt_open_local_url_file(u"file://" + url);
    if (!f || f == (HANDLE)(LONG_PTR)-1) return {};
    UI("kernel32", ReadFile, BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *));
    UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
    std::u16string page = tt_mshtml::tt_mshtml_decode_html(read_page_bytes([&](char *b, DWORD n, DWORD *got) { return ReadFile_(f, b, n, got, nullptr); }));
    CloseHandle_(f);
    if (named(".txt")) page.insert(0, u"<plaintext>");
    else if (!named(".htm") && !named(".html") && !looks_like_text(page)) page.clear();
    return page;
}

struct NavFetchJob {
    HWND hwnd = nullptr;
    uint32_t seq = 0;
    DWORD flags = 0;
    bool first = false;
    bool ie_mode = false;
    bool need_http = false;
    std::u16string url;
    bool ok = false;
    DWORD status = 0;
    std::u16string title;
    std::u16string page;
    LONG done = 0;
    LONG cancelled = 0;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    HANDLE hInet = nullptr;
    HANDLE hUrl = nullptr;
    ~NavFetchJob() { pthread_mutex_destroy(&mu); }
};

static void cancel_fetch_job(const std::shared_ptr<NavFetchJob> &job)
{
    if (!job) return;
    __atomic_store_n(&job->cancelled, 1, __ATOMIC_RELEASE);
    HANDLE u = nullptr, i = nullptr;
    {
        tt::SysvScopedLock lk(job->mu);
        u = job->hUrl; job->hUrl = nullptr;
        i = job->hInet; job->hInet = nullptr;
    }
    typedef BOOL (WINAPI *iclose_fn)(HANDLE);
    static void *ic_s;
    auto iclose = ie_fn<iclose_fn>(&ic_s, "wininet", "InternetCloseHandle");
    if (iclose) {
        if (u) iclose(u);
        if (i) iclose(i);
    }
}

static bool fetch_http_url_job(const std::shared_ptr<NavFetchJob> &job)
{
    job->title.clear();
    job->page.clear();
    job->status = 0;
    typedef HANDLE (WINAPI *iopen_fn)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *iopenurl_fn)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *hqinfo_fn)(HANDLE, DWORD, void *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *iread_fn)(HANDLE, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *iclose_fn)(HANDLE);
    static void *io_s, *iou_s, *hq_s, *ir_s, *ic_s;
    auto iopen = ie_fn<iopen_fn>(&io_s, "wininet", "InternetOpenW");
    auto iopenurl = ie_fn<iopenurl_fn>(&iou_s, "wininet", "InternetOpenUrlW");
    auto hqinfo = ie_fn<hqinfo_fn>(&hq_s, "wininet", "HttpQueryInfoW");
    auto iread = ie_fn<iread_fn>(&ir_s, "wininet", "InternetReadFile");
    auto iclose = ie_fn<iclose_fn>(&ic_s, "wininet", "InternetCloseHandle");
    if (!iopen || !iopenurl || !iread || !iclose) return false;
    if (__atomic_load_n(&job->cancelled, __ATOMIC_ACQUIRE)) return false;

    static const WCHAR kAgent[] = { 'M','o','z','i','l','l','a','/','5','.','0',0 };
    HANDLE hInet = iopen(kAgent, 1 /* INTERNET_OPEN_TYPE_DIRECT */, nullptr, nullptr, 0);
    if (!hInet) return false;
    {
        tt::SysvScopedLock lk(job->mu);
        if (__atomic_load_n(&job->cancelled, __ATOMIC_ACQUIRE)) {
            lk.unlock();
            iclose(hInet);
            return false;
        }
        job->hInet = hInet;
    }
    HANDLE hUrl = iopenurl(hInet, (LPCWSTR)job->url.c_str(), nullptr, 0,
                           0x80000000u /* INTERNET_FLAG_RELOAD */ | 0x04000000u /* INTERNET_FLAG_NO_CACHE_WRITE */, 0);
    if (!hUrl) {
        HANDLE i = nullptr;
        { tt::SysvScopedLock lk(job->mu); i = job->hInet; job->hInet = nullptr; }
        if (i) iclose(i);
        return false;
    }
    {
        tt::SysvScopedLock lk(job->mu);
        if (__atomic_load_n(&job->cancelled, __ATOMIC_ACQUIRE)) {
            lk.unlock();
            iclose(hUrl);
            return false;
        }
        job->hUrl = hUrl;
    }
    DWORD code = 200;
    if (hqinfo) {
        DWORD sz = sizeof(code);
        hqinfo(hUrl, 0x20000000u | 19 /* HTTP_QUERY_STATUS_CODE */, &code, &sz, nullptr);
    }
    job->status = code;
    WCHAR type[128] = {};
    DWORD type_size = sizeof type - sizeof *type;
    if (!hqinfo || !hqinfo(hUrl, 1 /* HTTP_QUERY_CONTENT_TYPE */, type, &type_size, nullptr)) type[0] = 0;
    const std::string kind = tt_ascii_lower_str(tt_u16_to_utf8((const char16_t *)type));
    const bool text = kind.empty() || !kind.compare(0, 5, "text/") || kind.find("html") != std::string::npos;
    std::string body;
    if (code < 400 && text && !__atomic_load_n(&job->cancelled, __ATOMIC_ACQUIRE)) {
        body = read_page_bytes([&](char *b, DWORD n, DWORD *got) {
            if (__atomic_load_n(&job->cancelled, __ATOMIC_ACQUIRE)) { *got = 0; return false; }
            return iread(hUrl, b, n, got) != FALSE;
        });
    }
    HANDLE cu = nullptr, ci = nullptr;
    {
        tt::SysvScopedLock lk(job->mu);
        cu = job->hUrl; job->hUrl = nullptr;
        ci = job->hInet; job->hInet = nullptr;
    }
    if (cu) iclose(cu);
    if (ci) iclose(ci);
    if (__atomic_load_n(&job->cancelled, __ATOMIC_ACQUIRE) || code >= 400) return false;
    job->page = tt_mshtml::tt_mshtml_decode_html(body, kind);
    if (kind.empty() && !looks_like_text(job->page)) job->page.clear();
    job->title = extract_html_title(tt_u16_to_utf8(job->page));
    if (!kind.compare(0, 10, "text/plain")) job->page.insert(0, u"<plaintext>");
    return true;
}

static bool is_javascript_void(const std::u16string &url)
{
    if (!starts_with_ci(url, "javascript:")) return false;
    size_t p = 11;
    while (p < url.size() && (url[p] == u' ' || url[p] == u'\t')) p++;
    if (!starts_with_ci(url.substr(p), "void")) return false;
    size_t after = p + 4;
    return after >= url.size() || url[after] == u'(' || url[after] == u' ' || url[after] == u'\t';
}

/* ---- IDispatch tables for IWebBrowser2, IShellUIHelper, IHTMLLocation, IHTMLWindow2, IHTMLDocument2 ---- */

static HRESULT disp_finish_void_iface(void *p, VARIANT *res)
{
    if (!p) { res->vt = VT_DISPATCH; res->pdispVal = nullptr; return S_OK; }
    auto *u = static_cast<tt::IUnknown *>(p);
    tt::CallRefs refs;
    refs.hold(u, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
    void *dp = nullptr;
    HRESULT qhr = tt::com_qi_guest(u, tt::kDispIidDispatch, &dp);
    if (qhr >= 0 && dp) {
        auto *d = static_cast<IDispatch *>(dp);
        refs.hold(d, [](void *x) { tt::com_release_safe(static_cast<IDispatch *>(x)); });
        refs.undo(u);
        refs.give(d);
        res->vt = VT_DISPATCH;
        res->pdispVal = d;
    } else {
        refs.give(u);
        res->vt = VT_UNKNOWN;
        res->punkVal = u;
    }
    return S_OK;
}

template <auto M, class I>
HRESULT disp_get_void_iface(void *self, VARIANT *const *, VARIANT *res, DISPID, size_t *)
{
    void *p = nullptr;
    HRESULT hr = (static_cast<I *>(self)->*M)(&p);
    if (hr < 0) return hr;
    return disp_finish_void_iface(p, res);
}
HRESULT disp_ie_notimpl(void *, VARIANT *const *, VARIANT *, DISPID, size_t *) { return E_NOTIMPL; }

/* names, numbers and argument names of IWebBrowser2 (exdisp.h, exdispid.h); without ClientToWindow: two changed integers */
static constexpr tt::DispMember kWebBrowser[] = {
    TT_DISP_METHOD(IWebBrowser2_ie, GoBack, "", 100), TT_DISP_METHOD(IWebBrowser2_ie, GoForward, "", 101),
    TT_DISP_METHOD(IWebBrowser2_ie, GoHome, "", 102), TT_DISP_METHOD(IWebBrowser2_ie, GoSearch, "", 103),
    tt::disp_method_out<&IWebBrowser2_ie::Navigate>("Navigate URL Flags? TargetFrameName? PostData? Headers?", 104),
    TT_DISP_METHOD(IWebBrowser2_ie, Refresh, "", -550), tt::disp_method_out<&IWebBrowser2_ie::Refresh2>("Refresh2 Level?", 105),
    TT_DISP_METHOD(IWebBrowser2_ie, Stop, "", 106), TT_DISP_GET(IWebBrowser2_ie, Application, 200),
    TT_DISP_GET(IWebBrowser2_ie, Parent, 201), TT_DISP_GET(IWebBrowser2_ie, Container, 202), TT_DISP_GET(IWebBrowser2_ie, Document, 203),
    TT_DISP_GET(IWebBrowser2_ie, TopLevelContainer, 204), TT_DISP_GET(IWebBrowser2_ie, Type, 205), TT_DISP_PROP(IWebBrowser2_ie, Left, 206),
    TT_DISP_PROP(IWebBrowser2_ie, Top, 207), TT_DISP_PROP(IWebBrowser2_ie, Width, 208), TT_DISP_PROP(IWebBrowser2_ie, Height, 209),
    TT_DISP_GET(IWebBrowser2_ie, LocationName, 210), TT_DISP_GET(IWebBrowser2_ie, LocationURL, 211), TT_DISP_GET(IWebBrowser2_ie, Busy, 212),
    TT_DISP_METHOD(IWebBrowser2_ie, Quit, "", 300),
    TT_DISP_METHOD(IWebBrowser2_ie, PutProperty, " Property vtValue", 302),
    TT_DISP_METHOD(IWebBrowser2_ie, GetProperty, " Property", 303), TT_DISP_GET(IWebBrowser2_ie, Name, 0),
    TT_DISP_GET(IWebBrowser2_ie, HWND, -515), TT_DISP_GET(IWebBrowser2_ie, FullName, 400),
    TT_DISP_GET(IWebBrowser2_ie, Path, 401), TT_DISP_PROP(IWebBrowser2_ie, Visible, 402),
    TT_DISP_PROP(IWebBrowser2_ie, StatusBar, 403), TT_DISP_PROP(IWebBrowser2_ie, StatusText, 404),
    TT_DISP_PROP(IWebBrowser2_ie, ToolBar, 405), TT_DISP_PROP(IWebBrowser2_ie, MenuBar, 406),
    TT_DISP_PROP(IWebBrowser2_ie, FullScreen, 407),
    tt::disp_method_out<&IWebBrowser2_ie::Navigate2>("Navigate2 URL Flags? TargetFrameName? PostData? Headers?", 500),
    TT_DISP_METHOD(IWebBrowser2_ie, QueryStatusWB, " cmdID", 501),
    tt::disp_method_out<&IWebBrowser2_ie::ExecWB>("ExecWB cmdID cmdexecopt pvaIn? pvaOut?", 502),
    tt::disp_method_out<&IWebBrowser2_ie::ShowBrowserBar>("ShowBrowserBar pvaClsid pvarShow? pvarSize?", 503),
    TT_DISP_GET(IWebBrowser2_ie, ReadyState, -525), TT_DISP_PROP(IWebBrowser2_ie, Offline, 550),
    TT_DISP_PROP(IWebBrowser2_ie, Silent, 551), TT_DISP_PROP(IWebBrowser2_ie, RegisterAsBrowser, 552),
    TT_DISP_PROP(IWebBrowser2_ie, RegisterAsDropTarget, 553), TT_DISP_PROP(IWebBrowser2_ie, TheaterMode, 554),
    TT_DISP_PROP(IWebBrowser2_ie, AddressBar, 555), TT_DISP_PROP(IWebBrowser2_ie, Resizable, 556),
};
static constexpr tt::DispTable kWebBrowserTable = { kWebBrowser, std::size(kWebBrowser) };

/* IShellUIHelper (exdisp.h, exdispid.h) */
static constexpr tt::DispMember kShellUIHelper[] = {
    TT_DISP_METHOD(IShellUIHelper_ie, ResetFirstBootMode, "", 1),
    TT_DISP_METHOD(IShellUIHelper_ie, ResetSafeMode, "", 2),
    TT_DISP_METHOD(IShellUIHelper_ie, RefreshOfflineDesktop, "", 3),
    tt::disp_method_out<&IShellUIHelper_ie::AddFavorite>("AddFavorite URL Title?", 4),
    TT_DISP_METHOD(IShellUIHelper_ie, AddChannel, " URL", 5),
    tt::disp_method_out<&IShellUIHelper_ie::AddDesktopComponent>("AddDesktopComponent URL Type Left? Top? Width? Height?", 6),
    TT_DISP_METHOD(IShellUIHelper_ie, IsSubscribed, " URL", 7),
    tt::disp_method_out<&IShellUIHelper_ie::NavigateAndFind>("NavigateAndFind URL strQuery varTargetFrame", 8),
    TT_DISP_METHOD(IShellUIHelper_ie, ImportExportFavorites, " fImport strImpExpPath", 9),
    tt::disp_method_out<&IShellUIHelper_ie::AutoCompleteSaveForm>("AutoCompleteSaveForm Form?", 10),
    tt::disp_method_out<&IShellUIHelper_ie::AutoScan>("AutoScan strSearch strFailureUrl pvarTargetFrame?", 11),
    tt::disp_method_out<&IShellUIHelper_ie::AutoCompleteAttach>("AutoCompleteAttach Reserved?", 12),
    TT_DISP_METHOD(IShellUIHelper_ie, ShowBrowserUI, " bstrName pvarIn", 13),
};
static constexpr tt::DispTable kShellUIHelperTable = { kShellUIHelper, std::size(kShellUIHelper) };

/* IHTMLLocation (mshtmdid.h) */
static constexpr tt::DispMember kHtmlLocation[] = {
    TT_DISP_PROP(IHTMLLocation_ie, href, 0),
    TT_DISP_PROP(IHTMLLocation_ie, protocol, 1),
    TT_DISP_PROP(IHTMLLocation_ie, host, 2),
    TT_DISP_PROP(IHTMLLocation_ie, hostname, 3),
    TT_DISP_PROP(IHTMLLocation_ie, port, 4),
    TT_DISP_PROP(IHTMLLocation_ie, pathname, 5),
    TT_DISP_PROP(IHTMLLocation_ie, search, 6),
    TT_DISP_PROP(IHTMLLocation_ie, hash, 7),
    TT_DISP_METHOD(IHTMLLocation_ie, reload, " flag=0", 8),
    TT_DISP_METHOD(IHTMLLocation_ie, replace, " bstr", 9),
    TT_DISP_METHOD(IHTMLLocation_ie, assign, " bstr", 10),
    TT_DISP_METHOD(IHTMLLocation_ie, toString, "", 11),
};
static constexpr tt::DispTable kHtmlLocationTable = { kHtmlLocation, std::size(kHtmlLocation) };

/* IHTMLWindow2 (mshtmdid.h) */
static constexpr tt::DispMember kHtmlWindow[] = {
    TT_DISP_METHOD(IHTMLWindow2_ie, item, " pvarIndex", 0),
    TT_DISP_GET(IHTMLWindow2_ie, length, 1001),
    tt::disp_custom("frames", 1100, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_frames, IHTMLWindow2_ie>),
    TT_DISP_PROP(IHTMLWindow2_ie, defaultStatus, 1101),
    TT_DISP_PROP(IHTMLWindow2_ie, status, 1102),
    TT_DISP_METHOD(IHTMLWindow2_ie, setTimeout, " expression msec language?", 1172),
    TT_DISP_METHOD(IHTMLWindow2_ie, clearTimeout, " timerID", 1104),
    TT_DISP_METHOD(IHTMLWindow2_ie, alert, " message=", 1105),
    TT_DISP_METHOD(IHTMLWindow2_ie, confirm, " message=", 1110),
    TT_DISP_METHOD(IHTMLWindow2_ie, prompt, " message= defstr=", 1111),
    tt::disp_custom("Image", 1125, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_Image, IHTMLWindow2_ie>),
    TT_DISP_GET(IHTMLWindow2_ie, location, 14),
    tt::disp_custom("history", 2, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_history, IHTMLWindow2_ie>),
    TT_DISP_METHOD(IHTMLWindow2_ie, close, "", 3),
    TT_DISP_PROP(IHTMLWindow2_ie, opener, 4),
    tt::disp_custom("navigator", 5, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_navigator, IHTMLWindow2_ie>),
    TT_DISP_PROP(IHTMLWindow2_ie, name, 11),
    TT_DISP_GET(IHTMLWindow2_ie, parent, 12),
    TT_DISP_METHOD(IHTMLWindow2_ie, open, " url= name= features= replace=0", 13),
    TT_DISP_GET(IHTMLWindow2_ie, self, 20),
    TT_DISP_GET(IHTMLWindow2_ie, top, 21),
    TT_DISP_GET(IHTMLWindow2_ie, window, 22),
    TT_DISP_METHOD(IHTMLWindow2_ie, navigate, " url", 25),
    TT_DISP_PROP(IHTMLWindow2_ie, onfocus, (LONG)0x8001177Eu),
    TT_DISP_PROP(IHTMLWindow2_ie, onblur, (LONG)0x8001177Fu),
    TT_DISP_PROP(IHTMLWindow2_ie, onload, (LONG)0x80011790u),
    TT_DISP_PROP(IHTMLWindow2_ie, onbeforeunload, (LONG)0x80011797u),
    TT_DISP_PROP(IHTMLWindow2_ie, onunload, (LONG)0x80011791u),
    TT_DISP_PROP(IHTMLWindow2_ie, onhelp, (LONG)0x8001177Du),
    TT_DISP_PROP(IHTMLWindow2_ie, onerror, (LONG)0x8001178Du),
    TT_DISP_PROP(IHTMLWindow2_ie, onresize, (LONG)0x80011794u),
    TT_DISP_PROP(IHTMLWindow2_ie, onscroll, (LONG)0x8001178Fu),
    tt::disp_custom("document", 1151, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_document, IHTMLWindow2_ie>),
    tt::disp_custom("event", 1152, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_event, IHTMLWindow2_ie>),
    TT_DISP_GET(IHTMLWindow2_ie, _newEnum, 1153),
    TT_DISP_METHOD(IHTMLWindow2_ie, showModalDialog, " dialog varArgIn? varOptions?", 1154),
    TT_DISP_METHOD(IHTMLWindow2_ie, showHelp, " helpURL helpArg? features=", 1155),
    tt::disp_custom("screen", 1156, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_screen, IHTMLWindow2_ie>),
    tt::disp_custom("Option", 1157, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_Option, IHTMLWindow2_ie>),
    TT_DISP_METHOD(IHTMLWindow2_ie, focus, "", 1158),
    TT_DISP_GET(IHTMLWindow2_ie, closed, 23),
    TT_DISP_METHOD(IHTMLWindow2_ie, blur, "", 1159),
    TT_DISP_METHOD(IHTMLWindow2_ie, scroll, " x y", 1160),
    tt::disp_custom("clientInformation", 1161, tt::DISP_GET, &disp_get_void_iface<&IHTMLWindow2_ie::get_clientInformation, IHTMLWindow2_ie>),
    TT_DISP_METHOD(IHTMLWindow2_ie, setInterval, " expression msec language?", 1173),
    TT_DISP_METHOD(IHTMLWindow2_ie, clearInterval, " timerID", 1163),
    TT_DISP_PROP(IHTMLWindow2_ie, offscreenBuffering, 1164),
    TT_DISP_METHOD(IHTMLWindow2_ie, execScript, " code language=", 1165),
    TT_DISP_METHOD(IHTMLWindow2_ie, toString, "", 1166),
    TT_DISP_METHOD(IHTMLWindow2_ie, scrollBy, " x y", 1167),
    TT_DISP_METHOD(IHTMLWindow2_ie, scrollTo, " x y", 1168),
    TT_DISP_METHOD(IHTMLWindow2_ie, moveTo, " x y", 6),
    TT_DISP_METHOD(IHTMLWindow2_ie, moveBy, " x y", 7),
    TT_DISP_METHOD(IHTMLWindow2_ie, resizeTo, " x y", 9),
    TT_DISP_METHOD(IHTMLWindow2_ie, resizeBy, " x y", 8),
    TT_DISP_GET(IHTMLWindow2_ie, external, 1169),
};
static constexpr tt::DispTable kHtmlWindowTable = { kHtmlWindow, std::size(kHtmlWindow) };

/* IHTMLDocument2 (mshtmdid.h); write/writeln accept varargs and are handled directly in WebDocTearoff::Invoke */
static constexpr tt::DispMember kHtmlDocument[] = {
    TT_DISP_GET(IHTMLDocument2_ie, Script, 1001),
    tt::disp_custom("all", 1003, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_all, IHTMLDocument2_ie>),
    tt::disp_custom("body", 1004, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_body, IHTMLDocument2_ie>),
    tt::disp_custom("activeElement", 1005, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_activeElement, IHTMLDocument2_ie>),
    tt::disp_custom("images", 1011, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_images, IHTMLDocument2_ie>),
    tt::disp_custom("applets", 1008, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_applets, IHTMLDocument2_ie>),
    tt::disp_custom("links", 1009, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_links, IHTMLDocument2_ie>),
    tt::disp_custom("forms", 1010, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_forms, IHTMLDocument2_ie>),
    tt::disp_custom("anchors", 1007, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_anchors, IHTMLDocument2_ie>),
    TT_DISP_PROP(IHTMLDocument2_ie, title, 1012),
    tt::disp_custom("scripts", 1013, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_scripts, IHTMLDocument2_ie>),
    TT_DISP_PROP(IHTMLDocument2_ie, designMode, 1014),
    tt::disp_custom("selection", 1017, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_selection, IHTMLDocument2_ie>),
    TT_DISP_GET(IHTMLDocument2_ie, readyState, 1018),
    tt::disp_custom("frames", 1019, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_frames, IHTMLDocument2_ie>),
    tt::disp_custom("embeds", 1015, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_embeds, IHTMLDocument2_ie>),
    tt::disp_custom("plugins", 1021, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_plugins, IHTMLDocument2_ie>),
    TT_DISP_PROP(IHTMLDocument2_ie, alinkColor, 1022),
    TT_DISP_PROP(IHTMLDocument2_ie, bgColor, -501),
    TT_DISP_PROP(IHTMLDocument2_ie, fgColor, (LONG)0x8001138Au),
    TT_DISP_PROP(IHTMLDocument2_ie, linkColor, 1024),
    TT_DISP_PROP(IHTMLDocument2_ie, vlinkColor, 1023),
    TT_DISP_GET(IHTMLDocument2_ie, referrer, 1027),
    TT_DISP_GET(IHTMLDocument2_ie, location, 1026),
    TT_DISP_GET(IHTMLDocument2_ie, lastModified, 1028),
    TT_DISP_PROP(IHTMLDocument2_ie, URL, 1025),
    TT_DISP_PROP(IHTMLDocument2_ie, domain, 1029),
    TT_DISP_PROP(IHTMLDocument2_ie, cookie, 1030),
    TT_DISP_PROP(IHTMLDocument2_ie, expando, 1031),
    TT_DISP_PROP(IHTMLDocument2_ie, charset, 1032),
    TT_DISP_PROP(IHTMLDocument2_ie, defaultCharset, 1033),
    TT_DISP_GET(IHTMLDocument2_ie, mimeType, 1041),
    TT_DISP_GET(IHTMLDocument2_ie, fileSize, 1042),
    TT_DISP_GET(IHTMLDocument2_ie, fileCreatedDate, 1043),
    TT_DISP_GET(IHTMLDocument2_ie, fileModifiedDate, 1044),
    TT_DISP_GET(IHTMLDocument2_ie, fileUpdatedDate, 1045),
    TT_DISP_GET(IHTMLDocument2_ie, security, 1046),
    TT_DISP_GET(IHTMLDocument2_ie, protocol, 1047),
    TT_DISP_GET(IHTMLDocument2_ie, nameProp, 1048),
    tt::disp_custom("write psarray?", 1054, tt::DISP_METHOD, &disp_ie_notimpl),
    tt::disp_custom("writeln psarray?", 1055, tt::DISP_METHOD, &disp_ie_notimpl),
    TT_DISP_METHOD(IHTMLDocument2_ie, open, " url= name? features? replace?", 1056),
    TT_DISP_METHOD(IHTMLDocument2_ie, close, "", 1057),
    TT_DISP_METHOD(IHTMLDocument2_ie, clear, "", 1058),
    TT_DISP_METHOD(IHTMLDocument2_ie, queryCommandSupported, " cmdID", 1059),
    TT_DISP_METHOD(IHTMLDocument2_ie, queryCommandEnabled, " cmdID", 1060),
    TT_DISP_METHOD(IHTMLDocument2_ie, queryCommandState, " cmdID", 1061),
    TT_DISP_METHOD(IHTMLDocument2_ie, queryCommandIndeterm, " cmdID", 1062),
    TT_DISP_METHOD(IHTMLDocument2_ie, queryCommandText, " cmdID", 1063),
    TT_DISP_METHOD(IHTMLDocument2_ie, queryCommandValue, " cmdID", 1064),
    TT_DISP_METHOD(IHTMLDocument2_ie, execCommand, " cmdID showUI=0 value?", 1065),
    TT_DISP_METHOD(IHTMLDocument2_ie, execCommandShowHelp, " cmdID", 1066),
    tt::disp_custom("createElement eTag", 1067, tt::DISP_METHOD, &disp_ie_notimpl),
    TT_DISP_PROP(IHTMLDocument2_ie, onhelp, (LONG)0x8001177Du),
    TT_DISP_PROP(IHTMLDocument2_ie, onclick, (LONG)0x80011778u),
    TT_DISP_PROP(IHTMLDocument2_ie, ondblclick, (LONG)0x80011779u),
    TT_DISP_PROP(IHTMLDocument2_ie, onkeyup, (LONG)0x80011776u),
    TT_DISP_PROP(IHTMLDocument2_ie, onkeydown, (LONG)0x80011775u),
    TT_DISP_PROP(IHTMLDocument2_ie, onkeypress, (LONG)0x80011777u),
    TT_DISP_PROP(IHTMLDocument2_ie, onmouseup, (LONG)0x80011773u),
    TT_DISP_PROP(IHTMLDocument2_ie, onmousedown, (LONG)0x80011772u),
    TT_DISP_PROP(IHTMLDocument2_ie, onmousemove, (LONG)0x80011774u),
    TT_DISP_PROP(IHTMLDocument2_ie, onmouseout, (LONG)0x80011771u),
    TT_DISP_PROP(IHTMLDocument2_ie, onmouseover, (LONG)0x80011770u),
    TT_DISP_PROP(IHTMLDocument2_ie, onreadystatechange, (LONG)0x80011789u),
    TT_DISP_PROP(IHTMLDocument2_ie, onafterupdate, (LONG)0x80011786u),
    TT_DISP_PROP(IHTMLDocument2_ie, onrowexit, (LONG)0x80011782u),
    TT_DISP_PROP(IHTMLDocument2_ie, onrowenter, (LONG)0x80011783u),
    TT_DISP_PROP(IHTMLDocument2_ie, ondragstart, (LONG)0x80011793u),
    TT_DISP_PROP(IHTMLDocument2_ie, onselectstart, (LONG)0x80011795u),
    tt::disp_custom("elementFromPoint x y", 1068, tt::DISP_METHOD, &disp_ie_notimpl),
    TT_DISP_GET(IHTMLDocument2_ie, parentWindow, 1034),
    tt::disp_custom("styleSheets", 1069, tt::DISP_GET, &disp_get_void_iface<&IHTMLDocument2_ie::get_styleSheets, IHTMLDocument2_ie>),
    TT_DISP_PROP(IHTMLDocument2_ie, onbeforeupdate, (LONG)0x80011785u),
    TT_DISP_PROP(IHTMLDocument2_ie, onerrorupdate, (LONG)0x80011796u),
    TT_DISP_METHOD(IHTMLDocument2_ie, toString, "", 1070),
    tt::disp_custom("createStyleSheet bstrHref= lIndex=-1", 1071, tt::DISP_METHOD, &disp_ie_notimpl),
};
static constexpr tt::DispTable kHtmlDocumentTable = { kHtmlDocument, std::size(kHtmlDocument) };

/* ---- Lightweight ITypeInfo for IProvideClassInfo2::GetClassInfo ---- */

class ClassTypeInfo final : public tt::Com<ClassTypeInfo, ITypeInfo_ie> {
    GUID clsid_;
    pthread_mutex_t attr_mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_set<TYPEATTR_ie *> live_attrs_;
public:
    explicit ClassTypeInfo(const GUID &clsid) : clsid_(clsid) {}
    ~ClassTypeInfo()
    {
        for (TYPEATTR_ie *ta : live_attrs_) delete ta;
        live_attrs_.clear();
        pthread_mutex_destroy(&attr_mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_ITypeInfo_ie });
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR_ie **ppTypeAttr) override
    {
        if (!tt_probe_out_ptr((void **)ppTypeAttr)) return E_POINTER;
        auto *ta = new (std::nothrow) TYPEATTR_ie{};
        if (!ta) return E_OUTOFMEMORY;
        ta->guid = clsid_;
        ta->typekind = 5 /* TKIND_COCLASS */;
        ta->cbAlignment = (WORD)sizeof(void *);
        {
            tt::SysvScopedLock lk(attr_mu_);
            if (!tt::try_hash_insert_probe(live_attrs_)) {
                lk.unlock();
                delete ta;
                return E_OUTOFMEMORY;
            }
            live_attrs_.insert(ta);
        }
        if (!tt_probe_poke_copy(ppTypeAttr, &ta, sizeof ta)) {
            bool owned = false;
            {
                tt::SysvScopedLock lk(attr_mu_);
                owned = live_attrs_.erase(ta) != 0;
            }
            if (owned) delete ta;
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetFuncDesc(UINT, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetVarDesc(UINT, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetNames(LONG, WCHAR **, UINT, UINT *pc) override { if (pc && tt_mem_writable(pc, sizeof(*pc))) *pc = 0; return E_NOTIMPL; }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return E_NOTIMPL; }
    HRESULT WINAPI GetImplTypeFlags(UINT, int *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT n, LONG *ids) override
    {
        return tt::disp_get_ids(kWebBrowserTable, names, n, ids);
    }
    HRESULT WINAPI Invoke(void *inst, LONG id, WORD flags, DISPPARAMS_ie *dp, VAR_ie *res, void *ei, UINT *ae) override
    {
        if (!inst || !tt_probe_com_iface(inst, 3, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        IWebBrowser2_ie *wb = nullptr;
        tt::StackGuid g_wb(IID_IWebBrowser2_ie);
        if (!g_wb) return E_OUTOFMEMORY;
        HRESULT hr;
        { tt::AppCall app; hr = static_cast<tt::IUnknown *>(inst)->QueryInterface(g_wb, (void **)&wb); }
        if (FAILED(hr) || !wb) return FAILED(hr) ? hr : E_NOINTERFACE;
        refs.hold(wb, release_unk_safe);
        if (!tt_probe_com_iface(wb, 71, true)) return E_INVALIDARG;
        return tt::disp_invoke(kWebBrowserTable, wb, id, 0, flags,
                               reinterpret_cast<DISPPARAMS *>(dp), reinterpret_cast<VARIANT *>(res),
                               static_cast<EXCEPINFO *>(ei), ae);
    }
    HRESULT WINAPI GetDocumentation(LONG, WCHAR **, WCHAR **, DWORD *, WCHAR **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDllEntry(LONG, int, WCHAR **, WCHAR **, WORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetRefTypeInfo(DWORD, ITypeInfo_ie **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI AddressOfMember(LONG, int, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetMops(LONG, WCHAR **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetContainingTypeLib(void **pp, UINT *pi) override
    {
        if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr;
        if (pi && tt_mem_writable(pi, sizeof(*pi))) *pi = 0;
        return E_NOTIMPL;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR_ie *pTypeAttr) override
    {
        if (!pTypeAttr) return;
        bool owned = false;
        {
            tt::SysvScopedLock lk(attr_mu_);
            auto it = live_attrs_.find(pTypeAttr);
            if (it != live_attrs_.end()) {
                live_attrs_.erase(it);
                owned = true;
            }
        }
        if (owned) delete pTypeAttr;
    }
    void WINAPI ReleaseFuncDesc(void *) override {}
    void WINAPI ReleaseVarDesc(void *) override {}
};

/* ---- IEnumOLEVERB matching Win11 WebBrowser behavior ---- */

class WebBrowserEnumVerbs final : public tt::Com<WebBrowserEnumVerbs, IEnumOLEVERB_ie> {
    size_t idx_ = 0;
    static constexpr LONG kVerbs[6] = {
        OLEIVERB_PRIMARY_ie, OLEIVERB_INPLACEACTIVATE_ie, OLEIVERB_UIACTIVATE_ie,
        OLEIVERB_SHOW_ie, OLEIVERB_HIDE_ie, 1
    };
public:
    explicit WebBrowserEnumVerbs(size_t pos = 0) : idx_(pos) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_IEnumOLEVERB_ie });
    }
    HRESULT WINAPI Next(ULONG celt, OLEVERB_ie *rgelt, ULONG *pceltFetched) override
    {
        if (celt == 0) {
            if (pceltFetched && tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) *pceltFetched = 0;
            return S_OK;
        }
        if (!rgelt || !tt_mem_writable(rgelt, sizeof(OLEVERB_ie))) return E_POINTER;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(*pceltFetched))) return E_POINTER;
        if (idx_ >= 6) {
            if (pceltFetched) *pceltFetched = 0;
            return S_FALSE;
        }
        OLEVERB_ie v{};
        v.lVerb = kVerbs[idx_];
        if (!tt_poke_copy(rgelt, &v, sizeof(v))) return E_POINTER;
        if (pceltFetched) {
            ULONG f = (idx_ < 5) ? 0u : 1u;
            if (!tt_poke_copy(pceltFetched, &f, sizeof(f))) return E_POINTER;
        }
        idx_++;
        return S_OK;
    }
    HRESULT WINAPI Skip(ULONG) override { return S_OK; }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumOLEVERB_ie **ppenum) override
    {
        if (!tt_probe_out_ptr((void **)ppenum)) return E_POINTER;
        return publish_com_ie(ppenum, static_cast<IEnumOLEVERB_ie *>(new (std::nothrow) WebBrowserEnumVerbs(idx_)));
    }
};

/* ---- Full IShellUIHelper implementation ---- */

class ShellUIHelperObj final : public tt::Com<ShellUIHelperObj, IShellUIHelper_ie> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_IDispatch_ie, &IID_IShellUIHelper_ie });
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override { if (!pct || !tt_mem_writable(pct, sizeof(*pct))) return E_POINTER; *pct = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, DWORD, LONG *ids) override
    {
        return tt::disp_get_ids(kShellUIHelperTable, names, n, ids);
    }
    HRESULT WINAPI Invoke(LONG id, const GUID &, DWORD lcid, WORD flags, DISPPARAMS_ie *dp, VAR_ie *res, void *ei, UINT *ae) override
    {
        return tt::disp_invoke(kShellUIHelperTable, static_cast<IShellUIHelper_ie *>(this), id, lcid, flags,
                               reinterpret_cast<DISPPARAMS *>(dp), reinterpret_cast<VARIANT *>(res),
                               static_cast<EXCEPINFO *>(ei), ae);
    }
    HRESULT WINAPI ResetFirstBootMode() override { return E_NOTIMPL; }
    HRESULT WINAPI ResetSafeMode() override { return E_NOTIMPL; }
    HRESULT WINAPI RefreshOfflineDesktop() override { return E_NOTIMPL; }
    HRESULT WINAPI AddFavorite(WCHAR *, VAR_ie *) override { return E_NOTIMPL; }
    HRESULT WINAPI AddChannel(WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI AddDesktopComponent(WCHAR *, WCHAR *, VAR_ie *, VAR_ie *, VAR_ie *, VAR_ie *) override { return E_NOTIMPL; }
    HRESULT WINAPI IsSubscribed(WCHAR *, int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI NavigateAndFind(WCHAR *, WCHAR *, VAR_ie *) override { return E_NOTIMPL; }
    HRESULT WINAPI ImportExportFavorites(int16_t, WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI AutoCompleteSaveForm(VAR_ie *) override { return E_NOTIMPL; }
    HRESULT WINAPI AutoScan(WCHAR *, WCHAR *, VAR_ie *) override { return E_NOTIMPL; }
    HRESULT WINAPI AutoCompleteAttach(VAR_ie *) override { return E_NOTIMPL; }
    HRESULT WINAPI ShowBrowserUI(WCHAR *, VAR_ie *, VAR_ie *out) override { if (out) (void)tt_poke_zero(out, sizeof(*out)); return E_NOTIMPL; }
};

/* ---- Window-handle -> WebBrowserImpl* dispatch map ---- */

class WebBrowserImpl;
pthread_mutex_t g_wb_hwnd_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HWND, WebBrowserImpl *> g_wb_hwnd_map;
pthread_once_t g_wb_classes_once = PTHREAD_ONCE_INIT;

static bool wb_register_hwnd(HWND hwnd, WebBrowserImpl *wb)
{
    if (!hwnd) return false;
    tt::SysvScopedLock lk(g_wb_hwnd_mu);
    if (g_wb_hwnd_map.find(hwnd) == g_wb_hwnd_map.end() && !tt::try_hash_insert_probe(g_wb_hwnd_map))
        return false;
    g_wb_hwnd_map[hwnd] = wb;
    return true;
}
static void wb_unregister_hwnd(HWND hwnd)
{
    if (!hwnd) return;
    tt::SysvScopedLock lk(g_wb_hwnd_mu);
    g_wb_hwnd_map.erase(hwnd);
}

static LRESULT WINAPI wb_wndproc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
TT_IMAGE_PROCS("user32", wndproc_wb_u32, (void *)wb_wndproc)
TT_IMAGE_PROCS("ieframe", wndproc_wb, (void *)wb_wndproc)

static void register_wb_window_classes_once()
{
    tt_load_library("ieframe.dll", nullptr);
    typedef WORD (WINAPI *regclassw_fn)(const void *);
    static void *rc_s;
    auto reg = ie_fn<regclassw_fn>(&rc_s, "user32", "RegisterClassExW");
    if (!reg) return;
    struct WNDCLASSEXW_ie {
        UINT cbSize, style;
        LRESULT (WINAPI *lpfnWndProc)(HWND, UINT, WPARAM, LPARAM);
        int cbClsExtra, cbWndExtra;
        HINSTANCE hInstance;
        HANDLE hIcon, hCursor, hbrBackground;
        LPCWSTR lpszMenuName, lpszClassName;
        HANDLE hIconSm;
    };
    static const WCHAR kShellEmb[] = { 'S','h','e','l','l',' ','E','m','b','e','d','d','i','n','g',0 };
    static const WCHAR kIEFrame[]  = { 'I','E','F','r','a','m','e',0 };
    WNDCLASSEXW_ie wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wb_wndproc;
    wc.hbrBackground = (HANDLE)(ULONG_PTR)6 /* COLOR_WINDOW + 1 */;   /* else newly exposed parts stay black */
    wc.lpszClassName = kShellEmb;
    reg(&wc);
    wc.lpszClassName = kIEFrame;
    reg(&wc);
}

static HWND create_wb_window(bool is_ie, HWND parent, const RECT_ie *rc)
{
    pthread_once(&g_wb_classes_once, register_wb_window_classes_once);
    typedef HWND (WINAPI *cwex_fn)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    static void *cw_s;
    auto cw = ie_fn<cwex_fn>(&cw_s, "user32", "CreateWindowExW");
    if (!cw) return nullptr;
    static const WCHAR kShellEmb[] = { 'S','h','e','l','l',' ','E','m','b','e','d','d','i','n','g',0 };
    static const WCHAR kIEFrame[]  = { 'I','E','F','r','a','m','e',0 };
    static const WCHAR kEmpty[]    = { 0 };
    int x = rc ? rc->left : 0;
    int y = rc ? rc->top : 0;
    int w = rc ? (rc->right - rc->left) : (is_ie ? 800 : 100);
    int h = rc ? (rc->bottom - rc->top) : (is_ie ? 600 : 100);
    if (w <= 0) w = 100;
    if (h <= 0) h = 100;
    DWORD style = is_ie ? 0x00CF0000u : (parent ? 0x46000000u : 0x80000000u);
    return cw(0, is_ie ? kIEFrame : kShellEmb, kEmpty, style, x, y, w, h, is_ie ? nullptr : parent, nullptr, nullptr, nullptr);
}

static void destroy_wb_window(HWND hwnd)
{
    if (!hwnd) return;
    wb_unregister_hwnd(hwnd);
    typedef BOOL (WINAPI *dw_fn)(HWND);
    static void *dw_s;
    auto dw = ie_fn<dw_fn>(&dw_s, "user32", "DestroyWindow");
    if (dw) dw(hwnd);
}

static void post_wb_msg(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (!hwnd) return;
    typedef BOOL (WINAPI *pm_fn)(HWND, UINT, WPARAM, LPARAM);
    static void *pm_s;
    auto pm = ie_fn<pm_fn>(&pm_s, "user32", "PostMessageW");
    if (pm) pm(hwnd, msg, wp, lp);
}

static SIZE_ie default_wb_extent_himetric()
{
    typedef HDC (WINAPI *getdc_fn)(HWND);
    typedef int (WINAPI *getdcaps_fn)(HDC, int);
    typedef int (WINAPI *reldc_fn)(HWND, HDC);
    typedef int (WINAPI *muldiv_fn)(int, int, int);
    static void *gdc_s, *gcap_s, *rdc_s, *md_s;
    auto gdc = ie_fn<getdc_fn>(&gdc_s, "user32", "GetDC");
    auto gcap = ie_fn<getdcaps_fn>(&gcap_s, "gdi32", "GetDeviceCaps");
    auto rdc = ie_fn<reldc_fn>(&rdc_s, "user32", "ReleaseDC");
    auto md = ie_fn<muldiv_fn>(&md_s, "kernel32", "MulDiv");
    int dpi_x = 96, dpi_y = 96;
    if (gdc && gcap && rdc) {
        HDC hdc = gdc(nullptr);
        if (hdc) {
            int dx = gcap(hdc, 88 /* LOGPIXELSX */);
            int dy = gcap(hdc, 90 /* LOGPIXELSY */);
            if (dx > 0) dpi_x = dx;
            if (dy > 0) dpi_y = dy;
            rdc(nullptr, hdc);
        }
    }
    SIZE_ie s{};
    if (md) { s.cx = md(50, 2540, dpi_x); s.cy = md(20, 2540, dpi_y); }
    else { s.cx = (50 * 2540 + dpi_x / 2) / dpi_x; s.cy = (20 * 2540 + dpi_y / 2) / dpi_y; }
    return s;
}

/* ================================================================== WebBrowserImpl */

class WebBrowserImpl final : public IWebBrowser2_ie {
    /* Non-delegating inner IUnknown with CAS try_inner_addref() against 0->1 resurrection. */
    struct InnerUnk final : tt::IUnknown {
        WebBrowserImpl *self_;
        explicit InnerUnk(WebBrowserImpl *s) : self_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
            if (g == IID_IUnknown) {
                self_->inner_addref();
                *out = static_cast<tt::IUnknown *>(this);
                return S_OK;
            }
            return self_->inner_qi(g, out);
        }
        ULONG WINAPI AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI Release() override { return self_->inner_release(); }
    };

    LONG inner_refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };

    GUID clsid_;
    int version_; /* 1 = V1, 2 = WebBrowser, 3 = InternetExplorer */
    bool is_ie_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;

    /* Host / OLE state (SharedGuest<T>: safe to copy under mu_, release strictly off-lock) */
    SharedGuest<IOleClientSite_ie> site_;
    SharedGuest<IOleClientSite_ie> saved_site_; /* Only populated by Close() for DoVerb(HIDE) restore */
    SharedGuest<IOleContainer_ie> container_;
    SharedGuest<IOleCommandTarget_ie> container_olecmd_;
    SharedGuest<IOleInPlaceSite_ie> inplace_site_;
    SharedGuest<IOleInPlaceSiteEx_ie> inplace_site_ex_;
    SharedGuest<IOleInPlaceFrame_ie> frame_;
    SharedGuest<IOleInPlaceUIWindow_ie> ui_window_;
    SharedGuest<IOleControlSite_ie> control_site_;
    SharedGuest<IDocHostUIHandler_ie> host_ui_;
    SharedGuest<IDocHostUIHandler2_ie> host_ui2_;
    SharedGuest<IServiceProvider_ie> host_sp_;
    SharedGuest<IDispatch_ie> host_ambient_;

    HWND hwnd_ = nullptr;
    SIZE_ie extent_{};
    RECT_ie pos_rect_{ 0, 0, 100, 100 };
    bool inplace_active_ = false;
    bool ui_active_ = false;
    bool doc_ui_active_ = false;
    bool has_net_session_ = false;

    /* Advise holders */
    DWORD next_adv_cookie_ = 1;
    std::vector<std::pair<DWORD, SharedGuest<IAdviseSink_ie>>> ole_advises_;
    DWORD view_aspects_ = 0;
    DWORD view_advf_ = 0;
    SharedGuest<IAdviseSink_ie> view_sink_;

    /* Connection points */
    DWORD next_cp_cookie_ = 1;
    std::vector<std::pair<DWORD, SharedGuest<IDispatch_ie>>> event_sinks_;
    std::vector<std::pair<DWORD, SharedGuest<tt::IUnknown>>> prop_sinks_;

    /* Browser properties */
    bool visible_ = true;
    bool menu_bar_ = true;
    bool address_bar_ = true;
    bool status_bar_ = true;
    int tool_bar_ = 1;
    bool full_screen_ = false;
    bool theater_mode_ = false;
    bool offline_ = false;
    bool silent_ = false;
    bool reg_as_browser_ = false;
    bool reg_as_drop_target_ = true;
    LONG left_ = 0, top_ = 0, width_ = 800, height_ = 600;
    std::u16string status_text_;
    std::u16string frame_name_;
    DWORD frame_options_ = 0;
    DWORD frame_margin_w_ = 0, frame_margin_h_ = 0;
    std::unordered_map<std::string, std::u16string> props_;

    /* Navigation / document state */
    int ready_state_ = READYSTATE_UNINITIALIZED_ie;
    bool busy_ = false;
    bool has_doc_ = false;
    bool doc_loaded_ = false;
    bool ever_sited_ = false;
    bool persist_dirty_ = false;
    std::shared_ptr<NavFetchJob> active_fetch_;
    bool is_first_load_ = true;
    bool ever_went_back_ = false;
    uint32_t nav_seq_ = 0;
    bool nav_pending_ = false;
    DWORD pending_flags_ = 0;
    std::u16string pending_url_;
    std::u16string current_url_;
    std::u16string effective_href_;
    std::u16string location_name_;
    std::vector<std::u16string> history_;
    int history_pos_ = -1;

    /* The page, shown as text (mshtml_text.h). Written by any thread, parsed when it is next drawn. */
    std::u16string page_html_;
    std::string page_raw_;
    bool has_page_raw_ = false;
    std::shared_ptr<const tt_mshtml::HtmlText> page_text_;   /* null: page_html_ is not parsed yet */
    uint32_t page_gen_ = 0;
    uint32_t page_seq_ = 0;    /* nav_seq_ when the program last wrote it */
    bool page_open_ = false;   /* document.write appends until close() */
    bool page_top_ = false;    /* a new page: scroll to its top */
    tt_mshtml::HtmlLayout layout_;                           /* these two: the window's thread only */
    std::shared_ptr<const tt_mshtml::HtmlText> layout_of_;
    /* Lazily hosted real CLSID_HTMLDocument for full DOM/window/location delegation */
    pthread_mutex_t mshtml_mu_ = PTHREAD_MUTEX_INITIALIZER;
    SharedGuest<IHTMLDocument2_ie> mshtml_doc_;
    SharedGuest<IHTMLWindow2_ie> mshtml_win_;
    SharedGuest<IHTMLLocation_ie> mshtml_loc_;
    uint32_t mshtml_synced_gen_ = UINT32_MAX;
    std::u16string mshtml_synced_url_;
    bool mshtml_url_dirty_ = true;

    [[gnu::noinline]] IHTMLDocument2_ie *WINAPI ensure_mshtml_doc(IHTMLWindow2_ie **out_win = nullptr, IHTMLLocation_ie **out_loc = nullptr)
    {
        if (out_win) *out_win = nullptr;
        if (out_loc) *out_loc = nullptr;
        std::u16string html, url;
        uint32_t gen = 0;
        {
            tt::SysvScopedLock lk(mu_);
            html = page_html_;
            gen = page_gen_;
            url = effective_href_.empty() ? current_url_ : effective_href_;
        }
        SharedGuest<IHTMLDocument2_ie> dref;
        SharedGuest<IHTMLWindow2_ie> wref;
        SharedGuest<IHTMLLocation_ie> lref;
        bool need_url = false, need_html = false;
        {
            tt::SysvScopedLock mlk(mshtml_mu_);
            dref = mshtml_doc_;
            wref = mshtml_win_;
            lref = mshtml_loc_;
            if (dref) {
                need_url = mshtml_url_dirty_ || (mshtml_synced_url_ != url);
                need_html = (mshtml_synced_gen_ != gen);
            }
        }
        if (!dref) {
            static constexpr GUID kClsidHtmlDoc = { 0x25336920,0x03f9,0x11cf,{0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13} };
            auto pCoCreate = TT_BUILTIN_FN("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
            if (!pCoCreate) return nullptr;
            IHTMLDocument2_ie *raw_d = nullptr;
            if (FAILED(pCoCreate(&kClsidHtmlDoc, nullptr, 1u /* CLSCTX_INPROC_SERVER */, &IID_IHTMLDocument2_ie, reinterpret_cast<void **>(&raw_d))) || !raw_d)
                return nullptr;
            IHTMLWindow2_ie *raw_w = nullptr;
            IHTMLLocation_ie *raw_l = nullptr;
            raw_d->get_parentWindow(&raw_w);
            raw_d->get_location(&raw_l);
            SharedGuest<IHTMLDocument2_ie> nd(tt::ComBoxNode<IHTMLDocument2_ie>::adopt(raw_d));
            SharedGuest<IHTMLWindow2_ie> nw(raw_w ? tt::ComBoxNode<IHTMLWindow2_ie>::adopt(raw_w) : nullptr);
            SharedGuest<IHTMLLocation_ie> nl(raw_l ? tt::ComBoxNode<IHTMLLocation_ie>::adopt(raw_l) : nullptr);
            if (!nd) return nullptr;
            SharedGuest<IHTMLDocument2_ie> drop_d;
            SharedGuest<IHTMLWindow2_ie> drop_w;
            SharedGuest<IHTMLLocation_ie> drop_l;
            {
                tt::SysvScopedLock mlk(mshtml_mu_);
                if (!mshtml_doc_) {
                    mshtml_doc_ = nd;
                    mshtml_win_ = nw;
                    mshtml_loc_ = nl;
                    mshtml_synced_gen_ = UINT32_MAX;
                    mshtml_synced_url_.clear();
                    mshtml_url_dirty_ = true;
                } else {
                    drop_d = std::move(nd);
                    drop_w = std::move(nw);
                    drop_l = std::move(nl);
                }
                dref = mshtml_doc_;
                wref = mshtml_win_;
                lref = mshtml_loc_;
                need_url = mshtml_url_dirty_ || (mshtml_synced_url_ != url);
                need_html = (mshtml_synced_gen_ != gen);
            }
        }
        IHTMLDocument2_ie *d = dref.get();
        if (!d) return nullptr;
        if (need_url) {
            WCHAR *bu = alloc_bstr(url);
            if (bu) {
                d->put_URL(bu);
                tt_SysFreeString(bu);
                tt::SysvScopedLock mlk(mshtml_mu_);
                if (mshtml_doc_.get() == d) { mshtml_synced_url_ = url; mshtml_url_dirty_ = false; }
            }
        }
        if (need_html) {
            bool html_ok = true;
            VAR_ie ev{};
            IDispatch_ie *tmpw = nullptr;
            if (!html.empty()) {
                WCHAR *bh = alloc_bstr(html);
                if (bh) {
                    VARIANT v;
                    tt_VariantInit(&v);
                    v.vt = VT_BSTR;
                    v.bstrVal = bh;
                    SAFEARRAY sa{};
                    sa.cDims = 1;
                    sa.fFeatures = FADF_VARIANT;
                    sa.cbElements = sizeof(VARIANT);
                    sa.pvData = &v;
                    sa.rgsabound[0].cElements = 1;
                    d->open(nullptr, ev, ev, ev, &tmpw);
                    if (tmpw) tmpw->Release();
                    d->write(&sa);
                    d->close();
                    tt_SysFreeString(bh);
                } else {
                    html_ok = false;
                }
            } else {
                d->open(nullptr, ev, ev, ev, &tmpw);
                if (tmpw) tmpw->Release();
                d->close();
            }
            if (html_ok) {
                tt::SysvScopedLock mlk(mshtml_mu_);
                if (mshtml_doc_.get() == d) mshtml_synced_gen_ = gen;
            }
        }
        d->AddRef();
        if (out_win && wref.get()) { wref.get()->AddRef(); *out_win = wref.get(); }
        if (out_loc && lref.get()) { lref.get()->AddRef(); *out_loc = lref.get(); }
        return d;
    }

    HWND ensure_hwnd_off_lock(HWND parent)
    {
        {
            tt::SysvScopedLock lk(mu_);
            if (hwnd_) return hwnd_;
        }
        HWND created = create_wb_window(is_ie_, parent, nullptr);
        if (!created) return nullptr;
        HWND adopted = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (!hwnd_) {
                hwnd_ = created;
                adopted = created;
            } else {
                adopted = hwnd_;
            }
        }
        if (adopted == created) {
            if (!wb_register_hwnd(created, this)) {
                {
                    tt::SysvScopedLock lk(mu_);
                    if (hwnd_ == created) hwnd_ = nullptr;
                }
                destroy_wb_window(created);
                return nullptr;
            }
        } else {
            destroy_wb_window(created);
        }
        return adopted;
    }

    /* ---- The page and its view ---- */

    void repaint()
    {
        HWND h;
        { tt::SysvScopedLock lk(mu_); h = hwnd_; }
        if (h) tt_ui::invalidate(h);
    }
    void set_page_locked(std::u16string html)
    {
        page_html_ = std::move(html);
        page_raw_.clear();
        has_page_raw_ = false;
        page_text_.reset();
        page_gen_++;
        page_open_ = false;
        page_top_ = true;
    }
    /* document.open, write and close: the first write after a close starts a new page */
    void clear_page(bool open)
    {
        {
            tt::SysvScopedLock lk(mu_);
            set_page_locked({});
            page_open_ = open;
            page_seq_ = nav_seq_;
        }
        repaint();
    }
    HRESULT write_page(void *sa, bool newline)
    {
        std::u16string part;
        HRESULT hr = tt_mshtml_write_text(sa, part);
        if (FAILED(hr)) return hr;
        if (newline) part += u"\r\n";
        {
            tt::SysvScopedLock lk(mu_);
            if (!page_open_) {
                size_t add = std::min(part.size(), tt_mshtml::kMaxHtml);
                std::u16string next;
                if (add && !tt::try_str_reserve(next, add)) return E_OUTOFMEMORY;
                if (add) next.assign(part, 0, add);
                set_page_locked(std::move(next));
            } else {
                size_t avail = tt_mshtml::kMaxHtml - std::min(page_html_.size(), tt_mshtml::kMaxHtml);
                size_t add = std::min(part.size(), avail);
                if (add && !tt::try_str_reserve(page_html_, page_html_.size() + add)) return E_OUTOFMEMORY;
                if (add) page_html_.append(part, 0, add);
            }
            page_open_ = true;
            page_seq_ = nav_seq_;
            page_text_.reset();
            page_gen_++;
        }
        repaint();
        return S_OK;
    }
    /* A persist Load. Containers also store the control's own properties this way: only markup is a page there. */
    HRESULT load_page(const std::string &bytes, bool is_document)
    {
        std::u16string html = tt_mshtml::tt_mshtml_decode_html(bytes);
        size_t s = html.find_first_not_of(u" \t\r\n");
        if (!is_document && (s == std::u16string::npos || html[s] != u'<')) return S_OK;
        std::string raw_copy;
        if (is_document && !bytes.empty()) {
            if (!tt::try_str_reserve(raw_copy, bytes.size())) return E_OUTOFMEMORY;
            raw_copy = bytes;
        }
        {
            tt::SysvScopedLock lk(mu_);
            set_page_locked(std::move(html));
            if (is_document && !raw_copy.empty()) {
                page_raw_ = std::move(raw_copy);
                has_page_raw_ = true;
            }
            page_seq_ = nav_seq_;
        }
        repaint();
        return S_OK;
    }
    static constexpr uint32_t kCtrlStateMagic = 0x57425031u; /* "WBP1" */
    static void read_stream_up_to(IStream_ *st, tt::TryBuf &out, size_t limit)
    {
        char chunk[4096];
        while (out.size() < limit) {
            size_t want = std::min<size_t>(sizeof(chunk), limit - out.size());
            size_t got = 0;
            HRESULT hr = tt_istream_read_exact(st, chunk, want, &got, S_FALSE);
            if (got && !out.append(chunk, got)) break;
            if (hr < 0 || hr == S_FALSE || !got) break;
        }
    }
    static std::string read_stream_exact_or_all(IStream_ *st, size_t *out_hdr_total)
    {
        if (out_hdr_total) *out_hdr_total = 0;
        tt::Box<tt::TryBuf> body_b;
        if (!body_b) return {};
        read_stream_up_to(st, *body_b, 32u);
        bool done = false;
        if (body_b->size() >= 32u) {
            uint32_t hdr[8];
            memcpy(hdr, body_b->data(), sizeof hdr);
            if (hdr[0] == 0x0000004Cu && hdr[4] == kCtrlStateMagic) {
                const size_t total = hdr[3] ? 214u : 156u;
                if (out_hdr_total) *out_hdr_total = total;
                read_stream_up_to(st, *body_b, total);
                done = true;
            }
        }
        if (!done && body_b->size() >= 4u) {
            uint32_t magic0 = 0;
            memcpy(&magic0, body_b->data(), sizeof magic0);
            if (magic0 == 0x0000004Cu) done = true;
        }
        if (!done) read_stream_up_to(st, *body_b, tt_mshtml::kMaxHtml);
        std::string res;
        if (!body_b->empty() && tt::try_str_reserve(res, body_b->size()))
            res.assign(body_b->data(), body_b->size());
        return res;
    }
    bool apply_control_state(const std::string &bytes)
    {
        if (bytes.size() < 32u) return false;
        uint32_t hdr[8];
        memcpy(hdr, bytes.data(), sizeof hdr);
        if (hdr[0] != 0x0000004Cu || hdr[4] != kCtrlStateMagic) return false;
        const size_t expected = hdr[3] ? 214u : 156u;
        if (bytes.size() != expected) return false;
        const uint32_t flags = hdr[5];
        const int32_t toolbar = (int32_t)hdr[6];
        const uint32_t url_chars = hdr[7];
        const size_t max_url_chars = (bytes.size() - 32u) / 2u;
        std::u16string url;
        if (flags & (1u << 10)) {
            if (url_chars > max_url_chars) return false;
            if (url_chars > 0) {
                url.resize(url_chars);
                memcpy(&url[0], bytes.data() + 32u, (size_t)url_chars * 2u);
            }
        }
        {
            tt::SysvScopedLock lk(mu_);
            extent_.cx = (LONG)hdr[1];
            extent_.cy = (LONG)hdr[2];
            if (hdr[3]) ever_sited_ = true;
            silent_             = (flags & (1u << 0)) != 0;
            offline_            = (flags & (1u << 1)) != 0;
            reg_as_browser_     = (flags & (1u << 2)) != 0;
            reg_as_drop_target_ = (flags & (1u << 3)) != 0;
            menu_bar_           = (flags & (1u << 4)) != 0;
            address_bar_        = (flags & (1u << 5)) != 0;
            status_bar_         = (flags & (1u << 6)) != 0;
            theater_mode_       = (flags & (1u << 7)) != 0;
            full_screen_        = (flags & (1u << 8)) != 0;
            visible_            = (flags & (1u << 9)) != 0;
            tool_bar_           = toolbar ? 1 : 0;
            if ((flags & (1u << 10)) && !url.empty()) {
                current_url_ = std::move(url);
                effective_href_ = current_url_;
            }
            persist_dirty_ = false;
        }
        return true;
    }
    HRESULT load_control_stream(void *stream)
    {
        if (!stream) return S_OK;
        if (!tt_probe_com_iface(stream, 4, true)) return E_INVALIDARG;
        tt::SelfPin<InnerUnk> pin(&inner_);
        size_t expected = 0;
        const std::string bytes = read_stream_exact_or_all(static_cast<IStream_ *>(stream), &expected);
        if (expected) {
            return apply_control_state(bytes) ? S_OK : (HRESULT)0x8003001Eu /* STG_E_READFAULT */;
        }
        if (bytes.size() >= 4u) {
            uint32_t magic0 = 0;
            memcpy(&magic0, bytes.data(), sizeof magic0);
            if (magic0 == 0x0000004Cu) {
                tt::SysvScopedLock lk(mu_);
                persist_dirty_ = false;
                return S_OK;
            }
        }
        return load_page(bytes, false);
    }
    HRESULT load_control_storage(void *stg)
    {
        if (!stg || !tt_probe_com_iface(stg, 5, true)) return E_INVALIDARG;
        tt::SelfPin<InnerUnk> pin(&inner_);
        static const WCHAR kContents[] = { 'C','o','n','t','e','n','t','s',0 };
        struct StgOpenStage { WCHAR name[9]; void *stm; };
        auto *os = static_cast<StgOpenStage *>(tt_heap_alloc(sizeof(StgOpenStage), true));
        if (!os) return E_OUTOFMEMORY;
        memcpy(os->name, kContents, sizeof kContents);
        tt::CallRefs refs;
        refs.hold(os, tt_heap_free);
        HRESULT hr;
        {
            tt::AppCall app;
            hr = static_cast<IStorage_ie *>(stg)->OpenStream(
                os->name, nullptr, 0x10u /* STGM_READ|STGM_SHARE_EXCLUSIVE */, 0, &os->stm);
        }
        void *stm = os->stm;
        if (SUCCEEDED(hr) && stm) refs.hold(stm, release_unk_safe);
        refs.undo(os);
        if (FAILED(hr) || !stm) {
            /* OleLoad passes an empty storage for controls saved on Windows without our Contents stream. */
            if (hr == (HRESULT)0x80030002u /* STG_E_FILENOTFOUND */) return S_OK;
            return FAILED(hr) ? hr : S_OK;
        }
        return load_control_stream(stm);
    }
    HRESULT load_page_stream(void *stream, bool is_document)
    {
        if (!is_document) return load_control_stream(stream);
        if (!stream) return E_INVALIDARG;
        if (!tt_probe_com_iface(stream, 4, true)) return E_INVALIDARG;
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::Box<tt::TryBuf> body_b;
        if (!body_b) return E_OUTOFMEMORY;
        read_stream_up_to(static_cast<IStream_ *>(stream), *body_b, tt_mshtml::kMaxHtml);
        std::string body;
        if (!body_b->empty()) {
            if (!tt::try_str_reserve(body, body_b->size())) return E_OUTOFMEMORY;
            body.assign(body_b->data(), body_b->size());
        }
        return load_page(body, true);
    }

    std::string saved_page()
    {
        std::u16string html;
        {
            tt::SysvScopedLock lk(mu_);
            if (has_page_raw_) return page_raw_;
            html = page_html_;
        }
        if (html.empty()) {
            /* Win11 26100 (run3 q1440.browser.save_after_load.2): 181-byte HTML 4.0 skeleton */
            return "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0 Transitional//EN\">\r\n"
                   "<HTML><HEAD>\r\n"
                   "<META content=\"text/html; charset=windows-1252\" http-equiv=Content-Type></HEAD>\r\n"
                   "<BODY></BODY></HTML>\r\n";
        }
        return tt_mshtml::tt_mshtml_encode_html(html);
    }
    std::string serialize_control_state()
    {
        bool hosted = false;
        SIZE_ie ext{};
        std::u16string url;
        uint32_t flags = 0;
        int32_t toolbar = 1;
        {
            tt::SysvScopedLock lk(mu_);
            hosted = ever_sited_ || !current_url_.empty();
            ext = extent_;
            url = current_url_;
            if (silent_)             flags |= (1u << 0);
            if (offline_)            flags |= (1u << 1);
            if (reg_as_browser_)     flags |= (1u << 2);
            if (reg_as_drop_target_) flags |= (1u << 3);
            if (menu_bar_)           flags |= (1u << 4);
            if (address_bar_)        flags |= (1u << 5);
            if (status_bar_)         flags |= (1u << 6);
            if (theater_mode_)       flags |= (1u << 7);
            if (full_screen_)        flags |= (1u << 8);
            if (visible_)            flags |= (1u << 9);
            toolbar = tool_bar_ ? 1 : 0;
        }
        /* Win11 26100 (run3 q1440.browser.persist_fresh / persist_hosted): 156 bytes fresh, 214 bytes hosted */
        const size_t total = hosted ? 214u : 156u;
        const size_t copy_ch = (hosted && !url.empty()) ? std::min<size_t>(url.size(), (total - 32u) / 2u) : 0u;
        if (copy_ch > 0) flags |= (1u << 10);
        std::string blob(total, '\0');
        uint32_t hdr[8] = {
            0x0000004Cu, (uint32_t)ext.cx, (uint32_t)ext.cy, hosted ? 1u : 0u,
            kCtrlStateMagic, flags, (uint32_t)toolbar, (uint32_t)copy_ch
        };
        memcpy(&blob[0], hdr, sizeof hdr);
        if (copy_ch > 0) memcpy(&blob[32], url.data(), copy_ch * 2u);
        return blob;
    }
    HRESULT save_control_stream(void *stream, BOOL clear_dirty)
    {
        if (!stream || !tt_probe_com_iface(stream, 5, true)) return E_INVALIDARG;
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::Box<std::string> bytes;
        if (!bytes) return E_OUTOFMEMORY;
        *bytes = serialize_control_state();
        HRESULT hr = tt_istream_write_exact(stream, bytes->data(), bytes->size(), nullptr, E_FAIL);
        if (SUCCEEDED(hr) && clear_dirty) { tt::SysvScopedLock lk(mu_); persist_dirty_ = false; }
        return hr;
    }
    HRESULT save_control_storage(void *stg)
    {
        if (!stg || !tt_probe_com_iface(stg, 4, true)) return E_INVALIDARG;
        tt::SelfPin<InnerUnk> pin(&inner_);
        static const WCHAR kContents[] = { 'C','o','n','t','e','n','t','s',0 };
        struct StgCreateStage { WCHAR name[9]; void *stm; };
        auto *cs = static_cast<StgCreateStage *>(tt_heap_alloc(sizeof(StgCreateStage), true));
        if (!cs) return E_OUTOFMEMORY;
        memcpy(cs->name, kContents, sizeof kContents);
        tt::CallRefs refs;
        refs.hold(cs, tt_heap_free);
        HRESULT hr;
        {
            tt::AppCall app;
            hr = static_cast<IStorage_ie *>(stg)->CreateStream(
                cs->name, 0x1011u /* STGM_CREATE|STGM_WRITE|STGM_SHARE_EXCLUSIVE */, 0, 0, &cs->stm);
        }
        void *stm = cs->stm;
        if (SUCCEEDED(hr) && stm) refs.hold(stm, release_unk_safe);
        refs.undo(cs);
        if (FAILED(hr) || !stm) return FAILED(hr) ? hr : E_FAIL;
        return save_control_stream(stm, TRUE);
    }
    HRESULT save_page(void *stream)
    {
        if (!stream || !tt_probe_com_iface(stream, 5, true)) return E_INVALIDARG;
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::Box<std::string> bytes;
        if (!bytes) return E_OUTOFMEMORY;
        *bytes = saved_page();
        return tt_istream_write_exact(stream, bytes->data(), bytes->size(), nullptr, E_FAIL);
    }

    std::shared_ptr<const tt_mshtml::HtmlText> page_text()
    {
        std::u16string html;
        uint32_t gen;
        {
            tt::SysvScopedLock lk(mu_);
            if (page_text_) return page_text_;
            html = page_html_;
            gen = page_gen_;
        }
        auto *raw_t = new (std::nothrow) tt_mshtml::HtmlText(tt_mshtml::tt_mshtml_html_to_text(html));
        if (!raw_t) return {};
        std::shared_ptr<const tt_mshtml::HtmlText> t(raw_t);
        tt::SysvScopedLock lk(mu_);
        if (gen == page_gen_) page_text_ = t;
        return t;
    }

    static int scroll_info(HWND h, tt_ui::SCROLLINFO_ &si)   /* returns the position */
    {
        UI("user32", GetScrollInfo, BOOL (WINAPI *)(HWND, int, tt_ui::SCROLLINFO_ *));
        si = {};
        si.cbSize = sizeof si;
        si.fMask = 0x17;   /* SIF_ALL */
        return GetScrollInfo_(h, 1 /* SB_VERT */, &si) ? si.nPos : 0;
    }
    static int set_scroll_info(HWND h, UINT mask, int height, int page, int pos)
    {
        UI("user32", SetScrollInfo, int (WINAPI *)(HWND, int, const tt_ui::SCROLLINFO_ *, BOOL));
        tt_ui::SCROLLINFO_ si = { sizeof si, mask, 0, std::max(height - 1, 0), (UINT)std::max(page, 0), pos, 0 };
        return SetScrollInfo_(h, 1 /* SB_VERT */, &si, TRUE);
    }

    /* lays the page out for the window's size and sets the scroll bar; returns the client area */
    RECT sync_view(HWND h)
    {
        auto t = page_text();
        if (!t) {
            RECT rc{};
            tt_ui::client_rect(h, &rc);
            return rc;
        }
        bool top;
        { tt::SysvScopedLock lk(mu_); top = page_top_; page_top_ = false; }
        RECT rc;
        tt_ui::SCROLLINFO_ si;
        for (int pass = 0; pass < 2; pass++) {   /* again when the scroll bar came or went: the lines are shorter or longer then */
            tt_ui::client_rect(h, &rc);
            if (layout_of_ != t || layout_.width != rc.right) {
                tt_ui::window_dc wdc(h, false);
                layout_ = tt_mshtml::tt_mshtml_layout_text(wdc.dc, *t, rc.right);
                layout_of_ = t;
            }
            scroll_info(h, si);
            if (top || si.nMax != layout_.height - 1 || (int)si.nPage != rc.bottom)
                set_scroll_info(h, 3 /* SIF_RANGE | SIF_PAGE */ | (top ? 4u /* SIF_POS */ : 0u), layout_.height, rc.bottom, 0);
        }
        return rc;
    }
    void paint_view(HWND h)
    {
        const RECT rc = sync_view(h);
        tt_ui::SCROLLINFO_ si;
        const int pos = scroll_info(h, si);
        tt_ui::painter p(h);
        if (p.dc && layout_of_) tt_mshtml::tt_mshtml_draw_text(p.dc, rc, *layout_of_, layout_, pos);   /* not t: a subclass may have painted within these calls */
    }

    bool on_scroll_message(HWND h, UINT msg, WPARAM wp)
    {
        sync_view(h);   /* the size or the page may have changed since the last paint */
        tt_ui::SCROLLINFO_ si;
        const int old = scroll_info(h, si), page = (int)si.nPage, line = layout_.line_height, end = si.nMax + 1;
        if (end <= page) return false;   /* all of it is visible */
        enum { UP, DOWN, PAGE_UP, PAGE_DOWN, TRACK = 5, TOP, BOTTOM };   /* the SB_ codes */
        int code = -1, to = old;
        if (msg == 0x0115 /* WM_VSCROLL */) code = UI_LOWORD(wp);
        else if (msg == 0x020A /* WM_MOUSEWHEEL */) to -= tt_ui::muldiv((SHORT)UI_HIWORD(wp), 3 * line, 120);
        else switch (wp) {
            case 0x26: code = UP; break;
            case 0x28: code = DOWN; break;
            case 0x21: code = PAGE_UP; break;
            case 0x20: code = tt_ui::key_down(0x10 /* VK_SHIFT */) ? PAGE_UP : PAGE_DOWN; break;
            case 0x22: code = PAGE_DOWN; break;
            case 0x24: code = TOP; break;
            case 0x23: code = BOTTOM; break;
            default: return false;
        }
        switch (code) {
        case UP: to -= line; break;
        case DOWN: to += line; break;
        case PAGE_UP: to -= std::max(page - line, line); break;
        case PAGE_DOWN: to += std::max(page - line, line); break;
        case TRACK: to = si.nTrackPos; break;
        case TOP: to = 0; break;
        case BOTTOM: to = end; break;
        }
        to = std::clamp(to, 0, end - page);
        if (to != old) { set_scroll_info(h, 4 /* SIF_POS */, 0, 0, to); tt_ui::invalidate(h); }
        return true;
    }

    /* ---- Embedded Document / Window / Location / DocHost tearoffs ---- */

    struct DocHostTearoff final : IOleClientSite_ie {
        WebBrowserImpl *o;
        struct CmdTarget final : IOleCommandTarget_ie {
            WebBrowserImpl *o;
            explicit CmdTarget(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI QueryStatus(const GUID *pg, ULONG c, OLECMD_ie *cmds, void *txt) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *ct = snap_guest(refs, o->mu_, o->container_olecmd_);
                if (ct && tt_probe_com_iface(ct, 4, true)) {
                    tt::AppCall app;
                    return ct->QueryStatus(pg, c, cmds, txt);
                }
                return OLECMDERR_E_NOTSUPPORTED_ie;
            }
            HRESULT WINAPI Exec(const GUID *pg, DWORD id, DWORD opt, VAR_ie *in, VAR_ie *out) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *ct = snap_guest(refs, o->mu_, o->container_olecmd_);
                if (ct && tt_probe_com_iface(ct, 5, true)) {
                    tt::AppCall app;
                    return ct->Exec(pg, id, opt, in, out);
                }
                return OLECMDERR_E_NOTSUPPORTED_ie;
            }
        } cmd_;

        struct UIHandler final : IDocHostUIHandler2_ie {
            WebBrowserImpl *o;
            explicit UIHandler(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI ShowContextMenu(DWORD a, POINT_ie *b, tt::IUnknown *c, IDispatch_ie *d) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 4, true)) { tt::AppCall app; return h->ShowContextMenu(a, b, c, d); }
                return S_FALSE;
            }
            HRESULT WINAPI GetHostInfo(DOCHOSTUIINFO_ie *pInfo) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 5, true)) { tt::AppCall app; return h->GetHostInfo(pInfo); }
                return S_OK;
            }
            HRESULT WINAPI ShowUI(DWORD a, IOleInPlaceActiveObject_ie *b, IOleCommandTarget_ie *c, IOleInPlaceFrame_ie *d, IOleInPlaceUIWindow_ie *e) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 6, true)) { tt::AppCall app; return h->ShowUI(a, b, c, d, e); }
                return S_FALSE;
            }
            HRESULT WINAPI HideUI() override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 7, true)) { tt::AppCall app; return h->HideUI(); }
                return S_OK;
            }
            HRESULT WINAPI UpdateUI() override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 8, true)) { tt::AppCall app; return h->UpdateUI(); }
                return S_OK;
            }
            HRESULT WINAPI EnableModeless(BOOL f) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 9, true)) { tt::AppCall app; return h->EnableModeless(f); }
                return S_OK;
            }
            HRESULT WINAPI OnDocWindowActivate(BOOL f) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 10, true)) { tt::AppCall app; return h->OnDocWindowActivate(f); }
                return S_OK;
            }
            HRESULT WINAPI OnFrameWindowActivate(BOOL f) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 11, true)) { tt::AppCall app; return h->OnFrameWindowActivate(f); }
                return S_OK;
            }
            HRESULT WINAPI ResizeBorder(const RECT_ie *a, IOleInPlaceUIWindow_ie *b, BOOL c) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 12, true)) { tt::AppCall app; return h->ResizeBorder(a, b, c); }
                return S_OK;
            }
            HRESULT WINAPI TranslateAccelerator(MSG_ie *lpMsg, const GUID *pguidCmdGroup, DWORD nCmdID) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 13, true)) {
                    tt::AppCall app;
                    return h->TranslateAccelerator(lpMsg, pguidCmdGroup, nCmdID);
                }
                return S_FALSE;
            }
            HRESULT WINAPI GetOptionKeyPath(WCHAR **pchKey, DWORD dw) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 14, true)) { tt::AppCall app; return h->GetOptionKeyPath(pchKey, dw); }
                if (pchKey && tt_mem_writable(pchKey, sizeof(*pchKey))) *pchKey = nullptr;
                return S_FALSE;
            }
            HRESULT WINAPI GetDropTarget(void *a, void **b) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 15, true)) { tt::AppCall app; return h->GetDropTarget(a, b); }
                if (b && tt_mem_writable(b, sizeof(*b))) *b = nullptr;
                return E_NOTIMPL;
            }
            HRESULT WINAPI GetExternal(IDispatch_ie **ppDispatch) override
            {
                if (!tt_probe_out_ptr((void **)ppDispatch)) return E_POINTER;
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 16, true)) {
                    tt::AppCall app;
                    return h->GetExternal(ppDispatch);
                }
                auto *sh = new (std::nothrow) ShellUIHelperObj();
                if (!sh) return E_OUTOFMEMORY;
                *ppDispatch = sh;
                return S_OK;
            }
            HRESULT WINAPI TranslateUrl(DWORD a, WCHAR *b, WCHAR **c) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 17, true)) { tt::AppCall app; return h->TranslateUrl(a, b, c); }
                if (c && tt_mem_writable(c, sizeof(*c))) *c = nullptr;
                return S_FALSE;
            }
            HRESULT WINAPI FilterDataObject(IDataObject_ie *a, IDataObject_ie **b) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h = snap_guest(refs, o->mu_, o->host_ui_);
                if (h && tt_probe_com_iface(h, 18, true)) { tt::AppCall app; return h->FilterDataObject(a, b); }
                if (b && tt_mem_writable(b, sizeof(*b))) *b = nullptr;
                return S_FALSE;
            }
            HRESULT WINAPI GetOverrideKeyPath(WCHAR **pchKey, DWORD dw) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *h2 = snap_guest(refs, o->mu_, o->host_ui2_);
                if (h2 && tt_probe_com_iface(h2, 19, true)) { tt::AppCall app; return h2->GetOverrideKeyPath(pchKey, dw); }
                if (pchKey && tt_mem_writable(pchKey, sizeof(*pchKey))) *pchKey = nullptr;
                return S_FALSE;
            }
        } ui_;

        struct ShowUI final : IDocHostShowUI_ie {
            WebBrowserImpl *o;
            explicit ShowUI(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI ShowMessage(HWND, WCHAR *, WCHAR *, DWORD, WCHAR *, DWORD, LRESULT *r) override
            {
                if (r && tt_mem_writable(r, sizeof(*r))) *r = 0;
                return S_FALSE;
            }
            HRESULT WINAPI ShowHelp(HWND, WCHAR *, UINT, DWORD, POINT_ie, IDispatch_ie *) override { return S_FALSE; }
        } showui_;

        struct CtrlSite final : IOleControlSite_ie {
            WebBrowserImpl *o;
            explicit CtrlSite(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI OnControlInfoChanged() override { return E_NOTIMPL; }
            HRESULT WINAPI LockInPlaceActive(BOOL) override { return E_NOTIMPL; }
            HRESULT WINAPI GetExtendedControl(IDispatch_ie **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI TransformCoords(void *, void *, DWORD) override { return E_NOTIMPL; }
            HRESULT WINAPI TranslateAccelerator(MSG_ie *pMsg, DWORD grfModifiers) override
            {
                MSG_ie msg{};
                if (!pMsg || !tt_peek_copy(&msg, pMsg, sizeof(msg))) return E_INVALIDARG;
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *cs = snap_guest(refs, o->mu_, o->control_site_);
                HRESULT hr = S_FALSE;
                if (cs && tt_probe_com_iface(cs, 8, true)) {
                    tt::AppCall app;
                    hr = cs->TranslateAccelerator(pMsg, grfModifiers);
                }
                if (hr == S_OK) return S_OK;
                if (msg.message == 0x0100 /* WM_KEYDOWN */ && (msg.wParam == 0x09 /* VK_TAB */ || msg.wParam == 0x75 /* VK_F6 */))
                    return S_OK;
                return S_FALSE;
            }
            HRESULT WINAPI OnFocus(BOOL fGotFocus) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *cs = snap_guest(refs, o->mu_, o->control_site_);
                if (cs && tt_probe_com_iface(cs, 9, true)) { tt::AppCall app; return cs->OnFocus(fGotFocus); }
                return S_OK;
            }
            HRESULT WINAPI ShowPropertyFrame() override { return E_NOTIMPL; }
        } ctrlsite_;

        struct ShellBrowser final : IShellBrowser_ie {
            WebBrowserImpl *o;
            explicit ShellBrowser(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI GetWindow(HWND *phwnd) override { return o->inplace_obj_.GetWindow(phwnd); }
            HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
            HRESULT WINAPI InsertMenusSB(HMENU, void *) override { return E_NOTIMPL; }
            HRESULT WINAPI SetMenuSB(HMENU, HANDLE, HWND) override { return E_NOTIMPL; }
            HRESULT WINAPI RemoveMenusSB(HMENU) override { return E_NOTIMPL; }
            HRESULT WINAPI SetStatusTextSB(LPCWSTR text) override { return o->put_StatusText(const_cast<WCHAR *>(text)); }
            HRESULT WINAPI EnableModelessSB(BOOL) override { return S_OK; }
            HRESULT WINAPI TranslateAcceleratorSB(MSG_ie *, WORD) override { return S_FALSE; }
            HRESULT WINAPI BrowseObject(const void *, UINT) override { return E_NOTIMPL; }
            HRESULT WINAPI GetViewStateStream(DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI GetControlWindow(UINT, HWND *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI SendControlMsg(UINT, UINT, WPARAM, LPARAM, LRESULT *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return E_NOTIMPL; }
            HRESULT WINAPI QueryActiveShellView(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI OnViewWindowActive(void *) override { return S_OK; }
            HRESULT WINAPI SetToolbarItems(void *, UINT, UINT) override { return E_NOTIMPL; }
        } sb_;

        struct BrowserSvc final : IBrowserService_ie {
            WebBrowserImpl *o;
            explicit BrowserSvc(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI GetParentSite(IOleInPlaceSite_ie **pp) override { return o->doc_.view_.GetInPlaceSite(pp); }
            HRESULT WINAPI SetTitle(void *, LPCWSTR name) override
            {
                std::u16string s;
                if (!read_guest_wstr(name, s)) return E_INVALIDARG;
                tt::SysvScopedLock lk(o->mu_);
                o->location_name_ = std::move(s);
                return S_OK;
            }
            HRESULT WINAPI GetTitle(void *, LPWSTR buf, DWORD cch) override
            {
                if (!buf || !cch || !tt_probe_write_array(buf, cch, sizeof(WCHAR))) return E_INVALIDARG;
                std::u16string s;
                { tt::SysvScopedLock lk(o->mu_); s = o->location_name_; }
                size_t n = std::min(s.size(), (size_t)(cch - 1));
                WCHAR nul = 0;
                if ((n && !tt_poke_copy(buf, s.data(), n * sizeof(WCHAR))) ||
                    !tt_poke_copy(buf + n, &nul, sizeof(nul)))
                    return E_INVALIDARG;
                return S_OK;
            }
            HRESULT WINAPI GetOleObject(IOleObject_ie **pp) override
            {
                if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
                o->AddRef();
                *pp = &o->ole_obj_;
                return S_OK;
            }
            HRESULT WINAPI GetTravelLog(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI ShowControlWindow(UINT, BOOL) override { return E_NOTIMPL; }
            HRESULT WINAPI IsControlWindowShown(UINT, BOOL *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = FALSE; return E_NOTIMPL; }
            HRESULT WINAPI IEGetDisplayName(const void *, LPWSTR, UINT) override { return E_NOTIMPL; }
            HRESULT WINAPI IEParseDisplayName(UINT, LPCWSTR, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI DisplayParseError(HRESULT, LPCWSTR) override { return E_NOTIMPL; }
            HRESULT WINAPI NavigateToPidl(const void *, DWORD) override { return E_NOTIMPL; }
            HRESULT WINAPI SetNavigateState(DWORD) override { return S_OK; }
            HRESULT WINAPI GetNavigateState(DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
            HRESULT WINAPI NotifyRedirect(void *, const void *, BOOL *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = FALSE; return E_NOTIMPL; }
            HRESULT WINAPI UpdateWindowList() override { return S_OK; }
            HRESULT WINAPI UpdateBackForwardState() override { return S_OK; }
            HRESULT WINAPI SetFlags(DWORD, DWORD) override { return S_OK; }
            HRESULT WINAPI GetFlags(DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
            HRESULT WINAPI CanNavigateNow() override { return S_OK; }
            HRESULT WINAPI GetPidl(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI SetReferrer(const void *) override { return E_NOTIMPL; }
            DWORD WINAPI GetBrowserIndex() override { return 0; }
            HRESULT WINAPI GetBrowserByIndex(DWORD, tt::IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI GetHistoryObject(IOleObject_ie **a, void **b, void **c) override
            {
                if (a && tt_mem_writable(a, sizeof(*a))) *a = nullptr;
                if (b && tt_mem_writable(b, sizeof(*b))) *b = nullptr;
                if (c && tt_mem_writable(c, sizeof(*c))) *c = nullptr;
                return E_NOTIMPL;
            }
            HRESULT WINAPI SetHistoryObject(IOleObject_ie *, BOOL) override { return E_NOTIMPL; }
            HRESULT WINAPI CacheOLEServer(IOleObject_ie *) override { return E_NOTIMPL; }
            HRESULT WINAPI GetSetCodePage(VAR_ie *, VAR_ie *) override { return E_NOTIMPL; }
            HRESULT WINAPI OnHttpEquiv(void *, BOOL, VAR_ie *, VAR_ie *) override { return S_OK; }
            HRESULT WINAPI GetPalette(void *p) override { if (p) (void)tt_poke_zero(p, sizeof(void *)); return E_NOTIMPL; }
            HRESULT WINAPI RegisterWindow(BOOL, int) override { return E_NOTIMPL; }
        } bs_;

        struct DocObjSvc final : IDocObjectService_ie {
            WebBrowserImpl *o;
            explicit DocObjSvc(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI FireBeforeNavigate2(IDispatch_ie *, LPCWSTR url, DWORD flags, LPCWSTR, BYTE *, DWORD, LPCWSTR headers, BOOL, BOOL *pfCancel) override
            {
                std::u16string u, h;
                if (!read_guest_wstr(url, u) || !read_guest_wstr(headers, h)) return E_INVALIDARG;
                bool cancel = false;
                o->fire_before_navigate2(u, (LONG)flags, h, cancel);
                if (pfCancel && tt_mem_writable(pfCancel, sizeof(*pfCancel))) *pfCancel = cancel ? TRUE : FALSE;
                return S_OK;
            }
            HRESULT WINAPI FireNavigateComplete2(void *, DWORD) override { return S_OK; }
            HRESULT WINAPI FireDownloadBegin() override { o->fire_event(DISPID_DOWNLOADBEGIN_ie, nullptr, 0); return S_OK; }
            HRESULT WINAPI FireDownloadComplete() override { o->fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0); return S_OK; }
            HRESULT WINAPI FireDocumentComplete(void *, DWORD) override { return S_OK; }
            HRESULT WINAPI UpdateDesktopComponent(void *) override { return E_NOTIMPL; }
            HRESULT WINAPI GetPendingUrl(WCHAR **pp) override
            {
                if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
                std::u16string u;
                { tt::SysvScopedLock lk(o->mu_); u = o->pending_url_; }
                if (u.empty()) return S_FALSE;
                return publish_bstr(pp, alloc_bstr(u));
            }
            HRESULT WINAPI ActiveElementChanged(void *) override { return S_OK; }
            HRESULT WINAPI GetUrlSearchComponent(WCHAR **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI IsErrorUrl(LPCWSTR url, BOOL *pf) override
            {
                if (!pf || !tt_mem_writable(pf, sizeof(*pf))) return E_POINTER;
                std::u16string u;
                if (!read_guest_wstr(url, u)) { *pf = FALSE; return E_INVALIDARG; }
                *pf = starts_with_ci(u, "res://") ? TRUE : FALSE;
                return S_OK;
            }
        } dos_;

        struct ServProv final : IServiceProvider_ie {
            WebBrowserImpl *o;
            explicit ServProv(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppv) override
            {
                if (!tt_probe_out_ptr(ppv)) return E_POINTER;
                GUID s{}, r{};
                if (!tt_probe_guid_ref(guidService, &s) || !tt_probe_guid_ref(riid, &r)) return E_INVALIDARG;
                if (s == IID_IHlinkFrame_ie || s == IID_IWebBrowserApp_ie || s == IID_ITargetFrame_ie)
                    return o->QueryInterface(r, ppv);
                if (s == IID_IShellBrowser_ie) {
                    if (r == IID_IShellBrowser_ie || r == IID_IBrowserService_ie || r == IID_IDocObjectService_ie)
                        return o->dochost_.QueryInterface(r, ppv);
                }
                return E_NOINTERFACE;
            }
        } sp_;

        explicit DocHostTearoff(WebBrowserImpl *w) : o(w), cmd_(w), ui_(w), showui_(w), ctrlsite_(w), sb_(w), bs_(w), dos_(w), sp_(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
            if (g == IID_IUnknown || g == IID_IOleClientSite_ie) {
                *out = static_cast<IOleClientSite_ie *>(this);
            } else if (g == IID_IOleCommandTarget_ie) {
                *out = static_cast<IOleCommandTarget_ie *>(&cmd_);
            } else if (g == IID_IDocHostUIHandler_ie || g == IID_IDocHostUIHandler2_ie) {
                *out = static_cast<IDocHostUIHandler2_ie *>(&ui_);
            } else if (g == IID_IDocHostShowUI_ie) {
                *out = static_cast<IDocHostShowUI_ie *>(&showui_);
            } else if (g == IID_IOleControlSite_ie) {
                *out = static_cast<IOleControlSite_ie *>(&ctrlsite_);
            } else if (g == IID_IShellBrowser_ie) {
                *out = static_cast<IShellBrowser_ie *>(&sb_);
            } else if (g == IID_IBrowserService_ie) {
                *out = static_cast<IBrowserService_ie *>(&bs_);
            } else if (g == IID_IDocObjectService_ie) {
                *out = static_cast<IDocObjectService_ie *>(&dos_);
            } else if (g == IID_IServiceProvider_ie) {
                *out = static_cast<IServiceProvider_ie *>(&sp_);
            } else {
                return E_NOINTERFACE;
            }
            o->AddRef();
            return S_OK;
        }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI SaveObject() override { return E_NOTIMPL; }
        HRESULT WINAPI GetMoniker(DWORD, DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetContainer(IOleContainer_ie **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOINTERFACE; }
        HRESULT WINAPI ShowObject() override { return S_OK; }
        HRESULT WINAPI OnShowWindow(BOOL) override { return S_OK; }
        HRESULT WINAPI RequestNewObjectLayout() override { return E_NOTIMPL; }
    } dochost_;

    struct WebLocationTearoff final : IHTMLLocation_ie {
        WebBrowserImpl *o;
        explicit WebLocationTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
            if (g == IID_IUnknown || g == IID_IDispatch_ie || g == IID_IHTMLLocation_ie) {
                o->AddRef();
                *out = static_cast<IHTMLLocation_ie *>(this);
                return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER; *n = 0; return S_OK; }
        HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, DWORD, LONG *ids) override
        {
            return tt::disp_get_ids(kHtmlLocationTable, names, n, ids);
        }
        HRESULT WINAPI Invoke(LONG id, const GUID &, DWORD lcid, WORD flags, DISPPARAMS_ie *dp, VAR_ie *res, void *ei, UINT *ae) override
        {
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            return tt::disp_invoke(kHtmlLocationTable, static_cast<IHTMLLocation_ie *>(this), id, lcid, flags,
                                   reinterpret_cast<DISPPARAMS *>(dp), reinterpret_cast<VARIANT *>(res),
                                   static_cast<EXCEPINFO *>(ei), ae);
        }
        HRESULT WINAPI put_href(WCHAR *v) override
        {
            tt::Box<std::u16string> url;
            if (!url) return E_OUTOFMEMORY;
            if (!v || !read_guest_wstr(v, *url)) return E_INVALIDARG;
            return o->navigate_from_put_href(*url);
        }
        HRESULT WINAPI get_href(WCHAR **p) override
        {
            if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
            std::u16string h;
            { tt::SysvScopedLock lk(o->mu_); h = o->effective_href_.empty() ? o->current_url_ : o->effective_href_; }
            return publish_bstr(p, alloc_bstr(h));
        }
        [[gnu::noinline]] HRESULT WINAPI fwd_loc_put(HRESULT (WINAPI IHTMLLocation_ie::*method)(WCHAR *), WCHAR *v)
        {
            tt::CallRefs refs;
            IHTMLLocation_ie *ml = nullptr;
            IHTMLDocument2_ie *md = o->ensure_mshtml_doc(nullptr, &ml);
            if (md) refs.hold(md, release_unk_safe);
            if (ml) refs.hold(ml, release_unk_safe);
            if (!md || !ml) return E_FAIL;
            HRESULT hr = (ml->*method)(v);
            { tt::SysvScopedLock mlk(o->mshtml_mu_); o->mshtml_url_dirty_ = true; }
            WCHAR *nh = nullptr;
            if (SUCCEEDED(hr) && SUCCEEDED(ml->get_href(&nh)) && nh) {
                refs.hold(nh, free_bstr_ie);
                tt::Box<std::u16string> s;
                if (!s) return E_OUTOFMEMORY;
                if (read_guest_wstr(nh, *s) && !s->empty()) o->navigate_from_put_href(*s);
            }
            return hr;
        }
        template <typename Fn>
        [[gnu::always_inline]] HRESULT fwd_loc_get(WCHAR **p, Fn &&fn)
        {
            if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
            IHTMLLocation_ie *ml = nullptr;
            IHTMLDocument2_ie *md = o->ensure_mshtml_doc(nullptr, &ml);
            if (!md || !ml) { if (md) md->Release(); if (ml) ml->Release(); return E_FAIL; }
            HRESULT hr = fn(ml);
            ml->Release(); md->Release();
            return hr;
        }
        HRESULT WINAPI put_protocol(WCHAR *v) override { return fwd_loc_put(&IHTMLLocation_ie::put_protocol, v); }
        HRESULT WINAPI get_protocol(WCHAR **p) override { return fwd_loc_get(p, [&](IHTMLLocation_ie *l) { return l->get_protocol(p); }); }
        HRESULT WINAPI put_host(WCHAR *v) override { return fwd_loc_put(&IHTMLLocation_ie::put_host, v); }
        HRESULT WINAPI get_host(WCHAR **p) override { return fwd_loc_get(p, [&](IHTMLLocation_ie *l) { return l->get_host(p); }); }
        HRESULT WINAPI put_hostname(WCHAR *v) override { return fwd_loc_put(&IHTMLLocation_ie::put_hostname, v); }
        HRESULT WINAPI get_hostname(WCHAR **p) override { return fwd_loc_get(p, [&](IHTMLLocation_ie *l) { return l->get_hostname(p); }); }
        HRESULT WINAPI put_port(WCHAR *v) override { return fwd_loc_put(&IHTMLLocation_ie::put_port, v); }
        HRESULT WINAPI get_port(WCHAR **p) override { return fwd_loc_get(p, [&](IHTMLLocation_ie *l) { return l->get_port(p); }); }
        HRESULT WINAPI put_pathname(WCHAR *v) override { return fwd_loc_put(&IHTMLLocation_ie::put_pathname, v); }
        HRESULT WINAPI get_pathname(WCHAR **p) override { return fwd_loc_get(p, [&](IHTMLLocation_ie *l) { return l->get_pathname(p); }); }
        HRESULT WINAPI put_search(WCHAR *v) override { return fwd_loc_put(&IHTMLLocation_ie::put_search, v); }
        HRESULT WINAPI get_search(WCHAR **p) override { return fwd_loc_get(p, [&](IHTMLLocation_ie *l) { return l->get_search(p); }); }
        HRESULT WINAPI put_hash(WCHAR *v) override { return fwd_loc_put(&IHTMLLocation_ie::put_hash, v); }
        HRESULT WINAPI get_hash(WCHAR **p) override { return fwd_loc_get(p, [&](IHTMLLocation_ie *l) { return l->get_hash(p); }); }
        HRESULT WINAPI reload(int16_t) override { return o->Refresh(); }
        HRESULT WINAPI replace(WCHAR *b) override { return put_href(b); }
        HRESULT WINAPI assign(WCHAR *b) override { return put_href(b); }
        HRESULT WINAPI toString(WCHAR **p) override { return get_href(p); }
    } location_;

    struct WebWindowTearoff final : IHTMLWindow2_ie {
        WebBrowserImpl *o;
        explicit WebWindowTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
            if (g == IID_IUnknown || g == IID_IDispatch_ie || g == IID_IHTMLWindow2_ie) {
                o->AddRef();
                *out = static_cast<IHTMLWindow2_ie *>(this);
                return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER; *n = 0; return S_OK; }
        HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, DWORD, LONG *ids) override
        {
            return tt::disp_get_ids(kHtmlWindowTable, names, n, ids);
        }
        HRESULT WINAPI Invoke(LONG id, const GUID &, DWORD lcid, WORD flags, DISPPARAMS_ie *dp, VAR_ie *res, void *ei, UINT *ae) override
        {
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            return tt::disp_invoke(kHtmlWindowTable, static_cast<IHTMLWindow2_ie *>(this), id, lcid, flags,
                                   reinterpret_cast<DISPPARAMS *>(dp), reinterpret_cast<VARIANT *>(res),
                                   static_cast<EXCEPINFO *>(ei), ae);
        }
        template <typename Fn>
        [[gnu::always_inline]] HRESULT fwd_win(Fn &&fn)
        {
            IHTMLWindow2_ie *mw = nullptr;
            IHTMLDocument2_ie *md = o->ensure_mshtml_doc(&mw, nullptr);
            if (!md || !mw) { if (md) md->Release(); if (mw) mw->Release(); return E_FAIL; }
            HRESULT hr = fn(mw);
            mw->Release(); md->Release();
            return hr;
        }
        HRESULT WINAPI item(VAR_ie *idx, VAR_ie *res) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->item(idx, res); }); }
        HRESULT WINAPI get_length(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_frames(void **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_frames(p); }); }
        HRESULT WINAPI put_defaultStatus(WCHAR *v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_defaultStatus(v); }); }
        HRESULT WINAPI get_defaultStatus(WCHAR **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_defaultStatus(p); }); }
        HRESULT WINAPI put_status(WCHAR *v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_status(v); }); }
        HRESULT WINAPI get_status(WCHAR **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_status(p); }); }
        HRESULT WINAPI setTimeout(WCHAR *e, LONG ms, VAR_ie *l, LONG *id) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->setTimeout(e, ms, l, id); }); }
        HRESULT WINAPI clearTimeout(LONG id) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->clearTimeout(id); }); }
        HRESULT WINAPI alert(WCHAR *) override { return S_OK; }
        HRESULT WINAPI confirm(WCHAR *, int16_t *c) override { if (c && tt_mem_writable(c, sizeof(*c))) *c = 0; return S_OK; }
        HRESULT WINAPI prompt(WCHAR *m, WCHAR *d, VAR_ie *t) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->prompt(m, d, t); }); }
        HRESULT WINAPI get_Image(void **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_Image(p); }); }
        HRESULT WINAPI get_location(IHTMLLocation_ie **p) override
        {
            if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
            o->AddRef();
            *p = &o->location_;
            return S_OK;
        }
        HRESULT WINAPI get_history(void **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_history(p); }); }
        HRESULT WINAPI close() override { o->fire_window_closing(); return S_OK; }
        HRESULT WINAPI put_opener(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_opener(v); }); }
        HRESULT WINAPI get_opener(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_opener(p); }); }
        HRESULT WINAPI get_navigator(void **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_navigator(p); }); }
        HRESULT WINAPI put_name(WCHAR *v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_name(v); }); }
        HRESULT WINAPI get_name(WCHAR **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_name(p); }); }
        HRESULT WINAPI get_parent(IHTMLWindow2_ie **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; o->AddRef(); *p = this; return S_OK; }
        HRESULT WINAPI open(WCHAR *u, WCHAR *n, WCHAR *f, int16_t r, IHTMLWindow2_ie **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->open(u, n, f, r, p); }); }
        HRESULT WINAPI get_self(IHTMLWindow2_ie **p) override { return get_parent(p); }
        HRESULT WINAPI get_top(IHTMLWindow2_ie **p) override { return get_parent(p); }
        HRESULT WINAPI get_window(IHTMLWindow2_ie **p) override { return get_parent(p); }
        HRESULT WINAPI navigate(WCHAR *url) override { return o->location_.put_href(url); }
        HRESULT WINAPI put_onfocus(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onfocus(v); }); }
        HRESULT WINAPI get_onfocus(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onfocus(p); }); }
        HRESULT WINAPI put_onblur(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onblur(v); }); }
        HRESULT WINAPI get_onblur(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onblur(p); }); }
        HRESULT WINAPI put_onload(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onload(v); }); }
        HRESULT WINAPI get_onload(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onload(p); }); }
        HRESULT WINAPI put_onbeforeunload(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onbeforeunload(v); }); }
        HRESULT WINAPI get_onbeforeunload(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onbeforeunload(p); }); }
        HRESULT WINAPI put_onunload(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onunload(v); }); }
        HRESULT WINAPI get_onunload(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onunload(p); }); }
        HRESULT WINAPI put_onhelp(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onhelp(v); }); }
        HRESULT WINAPI get_onhelp(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onhelp(p); }); }
        HRESULT WINAPI put_onerror(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onerror(v); }); }
        HRESULT WINAPI get_onerror(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onerror(p); }); }
        HRESULT WINAPI put_onresize(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onresize(v); }); }
        HRESULT WINAPI get_onresize(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onresize(p); }); }
        HRESULT WINAPI put_onscroll(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_onscroll(v); }); }
        HRESULT WINAPI get_onscroll(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_onscroll(p); }); }
        HRESULT WINAPI get_document(void **p) override
        {
            if (!tt_probe_out_ptr(p)) return E_POINTER;
            o->AddRef();
            *p = static_cast<IHTMLDocument2_ie *>(&o->doc_);
            return S_OK;
        }
        HRESULT WINAPI get_event(void **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_event(p); }); }
        HRESULT WINAPI get__newEnum(tt::IUnknown **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get__newEnum(p); }); }
        HRESULT WINAPI showModalDialog(WCHAR *d, VAR_ie *a, VAR_ie *op, VAR_ie *out) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->showModalDialog(d, a, op, out); }); }
        HRESULT WINAPI showHelp(WCHAR *u, VAR_ie a, WCHAR *f) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->showHelp(u, a, f); }); }
        HRESULT WINAPI get_screen(void **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_screen(p); }); }
        HRESULT WINAPI get_Option(void **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_Option(p); }); }
        HRESULT WINAPI focus() override { return S_OK; }
        HRESULT WINAPI get_closed(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_FALSE_ie; return S_OK; }
        HRESULT WINAPI blur() override { return S_OK; }
        HRESULT WINAPI scroll(LONG, LONG) override { return S_OK; }
        HRESULT WINAPI get_clientInformation(void **p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_clientInformation(p); }); }
        HRESULT WINAPI setInterval(WCHAR *e, LONG ms, VAR_ie *l, LONG *id) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->setInterval(e, ms, l, id); }); }
        HRESULT WINAPI clearInterval(LONG id) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->clearInterval(id); }); }
        HRESULT WINAPI put_offscreenBuffering(VAR_ie v) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->put_offscreenBuffering(v); }); }
        HRESULT WINAPI get_offscreenBuffering(VAR_ie *p) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->get_offscreenBuffering(p); }); }
        HRESULT WINAPI execScript(WCHAR *c, WCHAR *l, VAR_ie *r) override { return fwd_win([&](IHTMLWindow2_ie *w) { return w->execScript(c, l, r); }); }
        HRESULT WINAPI toString(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return publish_bstr(p, alloc_bstr(u"[object Window]")); }
        HRESULT WINAPI scrollBy(LONG, LONG) override { return S_OK; }
        HRESULT WINAPI scrollTo(LONG, LONG) override { return S_OK; }
        HRESULT WINAPI moveTo(LONG, LONG) override { return S_OK; }
        HRESULT WINAPI moveBy(LONG, LONG) override { return S_OK; }
        HRESULT WINAPI resizeTo(LONG, LONG) override { return S_OK; }
        HRESULT WINAPI resizeBy(LONG, LONG) override { return S_OK; }
        HRESULT WINAPI get_external(IDispatch_ie **p) override { return o->dochost_.ui_.GetExternal(p); }
    } window_;

    struct WebDocTearoff final : IHTMLDocument2_ie {
        WebBrowserImpl *o;
        struct DocOleObj final : IOleObject_ie {
            WebBrowserImpl *o;
            explicit DocOleObj(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->doc_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI SetClientSite(IOleClientSite_ie *) override { return S_OK; }
            HRESULT WINAPI GetClientSite(IOleClientSite_ie **pp) override
            {
                if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
                o->AddRef();
                *pp = &o->dochost_;
                return S_OK;
            }
            HRESULT WINAPI SetHostNames(LPCWSTR, LPCWSTR) override { return S_OK; }
            HRESULT WINAPI Close(DWORD) override { return S_OK; }
            HRESULT WINAPI SetMoniker(DWORD, void *) override { return E_NOTIMPL; }
            HRESULT WINAPI GetMoniker(DWORD, DWORD, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI InitFromData(void *, BOOL, DWORD) override { return E_NOTIMPL; }
            HRESULT WINAPI GetClipboardData(DWORD, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI DoVerb(LONG, MSG_ie *, IOleClientSite_ie *, LONG, HWND, const RECT_ie *) override { return S_OK; }
            HRESULT WINAPI EnumVerbs(IEnumOLEVERB_ie **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI Update() override { return S_OK; }
            HRESULT WINAPI IsUpToDate() override { return S_OK; }
            HRESULT WINAPI GetUserClassID(GUID *g) override
            {
                if (!g || !tt_mem_writable(g, sizeof(*g))) return E_POINTER;
                static constexpr GUID kHtmlDoc = { 0x25336920,0x03f9,0x11cf,{0x8f,0xd0,0x00,0xaa,0x00,0x68,0x6f,0x13} };
                *g = kHtmlDoc;
                return S_OK;
            }
            HRESULT WINAPI GetUserType(DWORD, WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI SetExtent(DWORD, const SIZE_ie *) override { return S_OK; }
            HRESULT WINAPI GetExtent(DWORD, SIZE_ie *s) override { if (!s || !tt_mem_writable(s, sizeof(*s))) return E_POINTER; *s = SIZE_ie{ 0, 0 }; return S_OK; }
            HRESULT WINAPI Advise(IAdviseSink_ie *, DWORD *c) override { if (c && tt_mem_writable(c, sizeof(*c))) *c = 0; return E_NOTIMPL; }
            HRESULT WINAPI Unadvise(DWORD) override { return E_NOTIMPL; }
            HRESULT WINAPI EnumAdvise(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
            HRESULT WINAPI GetMiscStatus(DWORD, DWORD *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
            HRESULT WINAPI SetColorScheme(void *) override { return E_NOTIMPL; }
        } ole_;

        struct DocView final : IOleDocumentView_ie {
            WebBrowserImpl *o;
            explicit DocView(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->doc_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI SetInPlaceSite(IOleInPlaceSite_ie *) override { return S_OK; }
            HRESULT WINAPI GetInPlaceSite(IOleInPlaceSite_ie **pp) override
            {
                if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                auto *ips = snap_guest(refs, o->mu_, o->inplace_site_);
                if (!ips) return S_FALSE;
                if (!tt::com_addref_safe(ips)) return E_FAIL;
                if (!tt_poke_copy(pp, &ips, sizeof(ips))) { tt::com_release_safe(ips); return E_POINTER; }
                return S_OK;
            }
            HRESULT WINAPI GetDocument(tt::IUnknown **pp) override
            {
                if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
                o->AddRef();
                *pp = static_cast<IHTMLDocument2_ie *>(&o->doc_);
                return S_OK;
            }
            HRESULT WINAPI SetRect(RECT_ie *r) override
            {
                RECT_ie rc{};
                if (!r || !tt_peek_copy(&rc, r, sizeof(rc))) return E_INVALIDARG;
                { tt::SysvScopedLock lk(o->mu_); o->pos_rect_ = rc; }
                return S_OK;
            }
            HRESULT WINAPI GetRect(RECT_ie *r) override
            {
                if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
                RECT_ie rc = tt::locked_copy(o->mu_, o->pos_rect_);
                return tt_poke_copy(r, &rc, sizeof(rc)) ? S_OK : E_POINTER;
            }
            HRESULT WINAPI SetRectComplex(RECT_ie *, RECT_ie *, RECT_ie *, RECT_ie *) override { return E_NOTIMPL; }
            HRESULT WINAPI Show(BOOL) override { return S_OK; }
            HRESULT WINAPI UIActivate(BOOL fUIActivate) override
            {
                tt::SelfPin<InnerUnk> pin(&o->inner_);
                tt::CallRefs refs;
                SharedGuest<IOleInPlaceSiteEx_ie> ipex;
                SharedGuest<IDocHostUIHandler_ie> hui;
                SharedGuest<IOleControlSite_ie> cs;
                SharedGuest<IOleInPlaceFrame_ie> fr;
                SharedGuest<IOleInPlaceUIWindow_ie> uiw;
                {
                    tt::SysvScopedLock lk(o->mu_);
                    o->doc_ui_active_ = (fUIActivate != FALSE);
                    ipex = o->inplace_site_ex_;
                    hui = o->host_ui_;
                    cs = o->control_site_;
                    fr = o->frame_;
                    uiw = o->ui_window_;
                }
                auto *ipex_p = take_guest(refs, ipex);
                auto *hui_p = take_guest(refs, hui);
                auto *cs_p = take_guest(refs, cs);
                auto *fr_p = take_guest(refs, fr);
                auto *uiw_p = take_guest(refs, uiw);
                if (fUIActivate) {
                    if (ipex_p && tt_probe_com_iface(ipex_p, 18, true)) { tt::AppCall app; ipex_p->RequestUIActivate(); }
                    if (hui_p && tt_probe_com_iface(hui_p, 6, true)) {
                        tt::AppCall app;
                        hui_p->ShowUI(0, &o->inplace_active_obj_, &o->dochost_.cmd_, fr_p, uiw_p);
                    }
                    if (hui_p && tt_probe_com_iface(hui_p, 7, true)) { tt::AppCall app; hui_p->HideUI(); }
                    if (cs_p && tt_probe_com_iface(cs_p, 9, true)) { tt::AppCall app; cs_p->OnFocus(FALSE); }
                }
                return S_OK;
            }
            HRESULT WINAPI Open() override { return S_OK; }
            HRESULT WINAPI CloseView(DWORD) override { return S_OK; }
            HRESULT WINAPI SaveViewState(void *) override { return E_NOTIMPL; }
            HRESULT WINAPI ApplyViewState(void *) override { return E_NOTIMPL; }
            HRESULT WINAPI Clone(IOleInPlaceSite_ie *, IOleDocumentView_ie **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        } view_;

        explicit WebDocTearoff(WebBrowserImpl *w) : o(w), ole_(w), view_(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
            if (g == IID_IUnknown || g == IID_IDispatch_ie || g == IID_IHTMLDocument_ie || g == IID_IHTMLDocument2_ie) {
                *out = static_cast<IHTMLDocument2_ie *>(this);
            } else if (g == IID_IOleObject_ie) {
                *out = static_cast<IOleObject_ie *>(&ole_);
            } else if (g == IID_IOleDocumentView_ie) {
                *out = static_cast<IOleDocumentView_ie *>(&view_);
            } else if (g == IID_IPersistStreamInit_ie) {
                *out = static_cast<IPersistStreamInit_ie *>(&o->persist_doc_);
            } else if (g == IID_IViewObject_ie || g == IID_IViewObject2_ie) {
                *out = static_cast<IViewObject2_ie *>(&o->view_doc_);
            } else {
                return E_NOINTERFACE;
            }
            o->AddRef();
            return S_OK;
        }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER; *n = 0; return S_OK; }
        HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, DWORD, LONG *ids) override
        {
            return tt::disp_get_ids(kHtmlDocumentTable, names, n, ids);
        }
        HRESULT WINAPI Invoke(LONG id, const GUID &, DWORD lcid, WORD flags, DISPPARAMS_ie *dp, VAR_ie *res, void *ei, UINT *ae) override
        {
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            if ((id == 1054 || id == 1055) && (flags & tt::DISP_METHOD)) {
                auto *ex = static_cast<EXCEPINFO *>(ei);
                if ((res && !tt_probe_write_obj(res)) || (ex && !tt_probe_write_obj(ex)) || (ae && !tt_probe_write_obj(ae))) return E_POINTER;
                if (ex && !tt_poke_zero(ex, sizeof(*ex))) return E_POINTER;
                DISPPARAMS p{};
                if (!dp || !tt_peek_copy(&p, dp, sizeof(p))) return E_INVALIDARG;
                if (p.cNamedArgs > p.cArgs ||
                    !tt_probe_read_array(p.rgvarg, p.cArgs, sizeof *p.rgvarg) ||
                    !tt_probe_read_array(p.rgdispidNamedArgs, p.cNamedArgs, sizeof *p.rgdispidNamedArgs))
                    return E_INVALIDARG;
                std::vector<VARIANT> rev;
                if (p.cArgs) {
                    if (!tt::try_vec_grow(rev, p.cArgs)) return E_OUTOFMEMORY;
                    rev.resize(p.cArgs);
                }
                for (UINT i = 0; i < p.cArgs; i++) {
                    if (!tt_peek_copy(&rev[i], p.rgvarg + (p.cArgs - 1u - i), sizeof(VARIANT))) return E_INVALIDARG;
                }
                HRESULT hr;
                SAFEARRAY *passed_sa = nullptr;
                if (p.cArgs == 1) {
                    VARIANT v0 = rev[0];
                    if (v0.vt == (VT_BYREF | VT_VARIANT)) {
                        if (!tt_probe_read_obj(v0.pvarVal)) return E_POINTER;
                        v0 = *v0.pvarVal;
                    }
                    if (v0.vt == (VT_ARRAY | VT_VARIANT) || v0.vt == (VT_ARRAY | VT_BSTR)) {
                        passed_sa = v0.parray;
                    } else if (v0.vt == (VT_BYREF | VT_ARRAY | VT_VARIANT) || v0.vt == (VT_BYREF | VT_ARRAY | VT_BSTR)) {
                        auto *pp = static_cast<SAFEARRAY *const *>(v0.byref);
                        if (!tt_probe_read_obj(pp)) return E_POINTER;
                        passed_sa = *pp;
                    }
                }
                if (passed_sa) {
                    hr = o->write_page(passed_sa, id == 1055);
                } else {
                    SAFEARRAY sa{};
                    sa.cDims = 1;
                    sa.fFeatures = FADF_VARIANT;
                    sa.cbElements = sizeof(VARIANT);
                    sa.pvData = rev.data();
                    sa.rgsabound[0].cElements = p.cArgs;
                    hr = o->write_page(&sa, id == 1055);
                }
                if (hr < 0) {
                    if (ex) ex->scode = hr;
                    return tt::DISP_E_EXCEPTION_;
                }
                if (res) tt_VariantInit(reinterpret_cast<VARIANT *>(res));
                return S_OK;
            }
            return tt::disp_invoke(kHtmlDocumentTable, static_cast<IHTMLDocument2_ie *>(this), id, lcid, flags,
                                   reinterpret_cast<DISPPARAMS *>(dp), reinterpret_cast<VARIANT *>(res),
                                   static_cast<EXCEPINFO *>(ei), ae);
        }
        template <typename Fn>
        [[gnu::always_inline]] HRESULT fwd_doc(Fn &&fn)
        {
            IHTMLDocument2_ie *md = o->ensure_mshtml_doc();
            if (!md) return E_FAIL;
            HRESULT hr = fn(md);
            md->Release();
            return hr;
        }
        HRESULT WINAPI get_Script(IDispatch_ie **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; o->AddRef(); *p = &o->window_; return S_OK; }
        HRESULT WINAPI get_all(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_all(p); }); }
        HRESULT WINAPI get_body(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_body(p); }); }
        HRESULT WINAPI get_activeElement(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_activeElement(p); }); }
        HRESULT WINAPI get_images(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_images(p); }); }
        HRESULT WINAPI get_applets(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_applets(p); }); }
        HRESULT WINAPI get_links(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_links(p); }); }
        HRESULT WINAPI get_forms(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_forms(p); }); }
        HRESULT WINAPI get_anchors(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_anchors(p); }); }
        HRESULT WINAPI put_title(WCHAR *v) override
        {
            std::u16string s;
            if (!read_guest_wstr(v, s)) return E_INVALIDARG;
            { tt::SysvScopedLock lk(o->mu_); o->location_name_ = s; }
            fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_title(v); });
            return S_OK;
        }
        HRESULT WINAPI get_title(WCHAR **p) override { return o->get_LocationName(p); }
        HRESULT WINAPI get_scripts(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_scripts(p); }); }
        HRESULT WINAPI put_designMode(WCHAR *v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_designMode(v); }); }
        HRESULT WINAPI get_designMode(WCHAR **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_designMode(p); }); }
        HRESULT WINAPI get_selection(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_selection(p); }); }
        HRESULT WINAPI get_readyState(WCHAR **p) override
        {
            if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
            int rs = 0;
            { tt::SysvScopedLock lk(o->mu_); rs = o->ready_state_; }
            return publish_bstr(p, alloc_bstr(rs == READYSTATE_COMPLETE_ie ? u"complete" : u"loading"));
        }
        HRESULT WINAPI get_frames(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_frames(p); }); }
        HRESULT WINAPI get_embeds(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_embeds(p); }); }
        HRESULT WINAPI get_plugins(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_plugins(p); }); }
        HRESULT WINAPI put_alinkColor(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_alinkColor(v); }); }
        HRESULT WINAPI get_alinkColor(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_alinkColor(p); }); }
        HRESULT WINAPI put_bgColor(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_bgColor(v); }); }
        HRESULT WINAPI get_bgColor(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_bgColor(p); }); }
        HRESULT WINAPI put_fgColor(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_fgColor(v); }); }
        HRESULT WINAPI get_fgColor(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_fgColor(p); }); }
        HRESULT WINAPI put_linkColor(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_linkColor(v); }); }
        HRESULT WINAPI get_linkColor(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_linkColor(p); }); }
        HRESULT WINAPI put_vlinkColor(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_vlinkColor(v); }); }
        HRESULT WINAPI get_vlinkColor(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_vlinkColor(p); }); }
        HRESULT WINAPI get_referrer(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return publish_bstr(p, alloc_bstr(u"")); }
        HRESULT WINAPI get_location(IHTMLLocation_ie **p) override { return o->window_.get_location(p); }
        HRESULT WINAPI get_lastModified(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return publish_bstr(p, alloc_bstr(u"")); }
        HRESULT WINAPI put_URL(WCHAR *v) override { return o->location_.put_href(v); }
        HRESULT WINAPI get_URL(WCHAR **p) override { return o->location_.get_href(p); }
        HRESULT WINAPI put_domain(WCHAR *v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_domain(v); }); }
        HRESULT WINAPI get_domain(WCHAR **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_domain(p); }); }
        HRESULT WINAPI put_cookie(WCHAR *v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_cookie(v); }); }
        HRESULT WINAPI get_cookie(WCHAR **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_cookie(p); }); }
        HRESULT WINAPI put_expando(int16_t) override { return S_OK; }
        HRESULT WINAPI get_expando(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_TRUE_ie; return S_OK; }
        HRESULT WINAPI put_charset(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_charset(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return publish_bstr(p, alloc_bstr(u"utf-8")); }
        HRESULT WINAPI put_defaultCharset(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_defaultCharset(WCHAR **p) override { return get_charset(p); }
        HRESULT WINAPI get_mimeType(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return publish_bstr(p, alloc_bstr(u"HTML Document")); }
        HRESULT WINAPI get_fileSize(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return publish_bstr(p, alloc_bstr(u"0")); }
        HRESULT WINAPI get_fileCreatedDate(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return publish_bstr(p, alloc_bstr(u"")); }
        HRESULT WINAPI get_fileModifiedDate(WCHAR **p) override { return get_fileCreatedDate(p); }
        HRESULT WINAPI get_fileUpdatedDate(WCHAR **p) override { return get_fileCreatedDate(p); }
        HRESULT WINAPI get_security(WCHAR **p) override { return get_fileCreatedDate(p); }
        HRESULT WINAPI get_protocol(WCHAR **p) override { return get_fileCreatedDate(p); }
        HRESULT WINAPI get_nameProp(WCHAR **p) override { return get_title(p); }
        HRESULT WINAPI write(void *sa) override { return o->write_page(sa, false); }
        HRESULT WINAPI writeln(void *sa) override { return o->write_page(sa, true); }
        HRESULT WINAPI open(WCHAR *, VAR_ie, VAR_ie, VAR_ie, IDispatch_ie **p) override
        {
            if (p && !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
            o->clear_page(true);
            if (p) { o->AddRef(); *p = &o->window_; }
            return S_OK;
        }
        HRESULT WINAPI close() override { tt::ScopedLock lk(o->mu_); o->page_open_ = false; return S_OK; }
        HRESULT WINAPI clear() override { return S_OK; }
        HRESULT WINAPI queryCommandSupported(WCHAR *c, int16_t *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->queryCommandSupported(c, p); }); }
        HRESULT WINAPI queryCommandEnabled(WCHAR *c, int16_t *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->queryCommandEnabled(c, p); }); }
        HRESULT WINAPI queryCommandState(WCHAR *c, int16_t *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->queryCommandState(c, p); }); }
        HRESULT WINAPI queryCommandIndeterm(WCHAR *c, int16_t *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->queryCommandIndeterm(c, p); }); }
        HRESULT WINAPI queryCommandText(WCHAR *c, WCHAR **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->queryCommandText(c, p); }); }
        HRESULT WINAPI queryCommandValue(WCHAR *c, VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->queryCommandValue(c, p); }); }
        HRESULT WINAPI execCommand(WCHAR *c, int16_t ui, VAR_ie v, int16_t *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->execCommand(c, ui, v, p); }); }
        HRESULT WINAPI execCommandShowHelp(WCHAR *c, int16_t *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->execCommandShowHelp(c, p); }); }
        HRESULT WINAPI createElement(WCHAR *t, void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->createElement(t, p); }); }
        HRESULT WINAPI put_onhelp(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onhelp(v); }); }
        HRESULT WINAPI get_onhelp(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onhelp(p); }); }
        HRESULT WINAPI put_onclick(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onclick(v); }); }
        HRESULT WINAPI get_onclick(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onclick(p); }); }
        HRESULT WINAPI put_ondblclick(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_ondblclick(v); }); }
        HRESULT WINAPI get_ondblclick(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_ondblclick(p); }); }
        HRESULT WINAPI put_onkeyup(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onkeyup(v); }); }
        HRESULT WINAPI get_onkeyup(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onkeyup(p); }); }
        HRESULT WINAPI put_onkeydown(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onkeydown(v); }); }
        HRESULT WINAPI get_onkeydown(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onkeydown(p); }); }
        HRESULT WINAPI put_onkeypress(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onkeypress(v); }); }
        HRESULT WINAPI get_onkeypress(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onkeypress(p); }); }
        HRESULT WINAPI put_onmouseup(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onmouseup(v); }); }
        HRESULT WINAPI get_onmouseup(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onmouseup(p); }); }
        HRESULT WINAPI put_onmousedown(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onmousedown(v); }); }
        HRESULT WINAPI get_onmousedown(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onmousedown(p); }); }
        HRESULT WINAPI put_onmousemove(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onmousemove(v); }); }
        HRESULT WINAPI get_onmousemove(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onmousemove(p); }); }
        HRESULT WINAPI put_onmouseout(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onmouseout(v); }); }
        HRESULT WINAPI get_onmouseout(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onmouseout(p); }); }
        HRESULT WINAPI put_onmouseover(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onmouseover(v); }); }
        HRESULT WINAPI get_onmouseover(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onmouseover(p); }); }
        HRESULT WINAPI put_onreadystatechange(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onreadystatechange(v); }); }
        HRESULT WINAPI get_onreadystatechange(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onreadystatechange(p); }); }
        HRESULT WINAPI put_onafterupdate(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onafterupdate(v); }); }
        HRESULT WINAPI get_onafterupdate(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onafterupdate(p); }); }
        HRESULT WINAPI put_onrowexit(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onrowexit(v); }); }
        HRESULT WINAPI get_onrowexit(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onrowexit(p); }); }
        HRESULT WINAPI put_onrowenter(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onrowenter(v); }); }
        HRESULT WINAPI get_onrowenter(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onrowenter(p); }); }
        HRESULT WINAPI put_ondragstart(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_ondragstart(v); }); }
        HRESULT WINAPI get_ondragstart(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_ondragstart(p); }); }
        HRESULT WINAPI put_onselectstart(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onselectstart(v); }); }
        HRESULT WINAPI get_onselectstart(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onselectstart(p); }); }
        HRESULT WINAPI elementFromPoint(LONG x, LONG y, void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->elementFromPoint(x, y, p); }); }
        HRESULT WINAPI get_parentWindow(IHTMLWindow2_ie **p) override
        {
            if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
            o->AddRef();
            *p = &o->window_;
            return S_OK;
        }
        HRESULT WINAPI get_styleSheets(void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_styleSheets(p); }); }
        HRESULT WINAPI put_onbeforeupdate(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onbeforeupdate(v); }); }
        HRESULT WINAPI get_onbeforeupdate(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onbeforeupdate(p); }); }
        HRESULT WINAPI put_onerrorupdate(VAR_ie v) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->put_onerrorupdate(v); }); }
        HRESULT WINAPI get_onerrorupdate(VAR_ie *p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->get_onerrorupdate(p); }); }
        HRESULT WINAPI toString(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; return publish_bstr(p, alloc_bstr(u"[object HTMLDocument]")); }
        HRESULT WINAPI createStyleSheet(WCHAR *href, LONG idx, void **p) override { return fwd_doc([&](IHTMLDocument2_ie *d) { return d->createStyleSheet(href, idx, p); }); }
    } doc_;

    /* ---- Proper IHlinkFrame / ITargetFrame / ITargetFrame2 tearoffs ---- */

    struct HlinkFrameTearoff final : IHlinkFrame_ie {
        WebBrowserImpl *o;
        explicit HlinkFrameTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI SetBrowseContext(void *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetBrowseContext(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI Navigate(DWORD, void *, void *, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI OnNavigate(DWORD, void *, LPCWSTR, LPCWSTR, DWORD) override { return S_OK; }
        HRESULT WINAPI UpdateHlink(ULONG, void *, LPCWSTR, LPCWSTR) override { return E_NOTIMPL; }
    } hlink_frame_;

    struct TargetFrameTearoff final : ITargetFrame_ie {
        WebBrowserImpl *o;
        explicit TargetFrameTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI SetFrameName(LPCWSTR name) override
        {
            std::u16string s;
            if (!read_guest_wstr(name, s)) return E_INVALIDARG;
            tt::SysvScopedLock lk(o->mu_);
            o->frame_name_ = std::move(s);
            return S_OK;
        }
        HRESULT WINAPI GetFrameName(LPWSTR *pp) override
        {
            if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
            std::u16string s;
            { tt::SysvScopedLock lk(o->mu_); s = o->frame_name_; }
            if (s.empty()) return S_FALSE;
            LPWSTR dup = tt_co_wcsdup_alloc((const WCHAR *)s.c_str());
            if (!dup) return E_OUTOFMEMORY;
            if (!tt_poke_copy(pp, &dup, sizeof(dup))) { tt_CoTaskMemFree(dup); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI GetParentFrame(tt::IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return S_FALSE; }
        HRESULT WINAPI FindFrame(LPCWSTR, tt::IUnknown *, DWORD, tt::IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI SetFrameSrc(LPCWSTR) override { return E_NOTIMPL; }
        HRESULT WINAPI GetFrameSrc(LPWSTR *pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetFramesContainer(IOleContainer_ie **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI SetFrameOptions(DWORD f) override { tt::ScopedLock lk(o->mu_); o->frame_options_ = f; return S_OK; }
        HRESULT WINAPI GetFrameOptions(DWORD *pf) override { if (!pf || !tt_mem_writable(pf, sizeof(*pf))) return E_POINTER; *pf = tt::locked_copy(o->mu_, o->frame_options_); return S_OK; }
        HRESULT WINAPI SetFrameMargins(DWORD w, DWORD h) override { tt::ScopedLock lk(o->mu_); o->frame_margin_w_ = w; o->frame_margin_h_ = h; return S_OK; }
        HRESULT WINAPI GetFrameMargins(DWORD *pw, DWORD *ph) override
        {
            if (pw && !tt_mem_writable(pw, sizeof(*pw))) return E_POINTER;
            if (ph && !tt_mem_writable(ph, sizeof(*ph))) return E_POINTER;
            DWORD w = 0, h = 0;
            { tt::ScopedLock lk(o->mu_); w = o->frame_margin_w_; h = o->frame_margin_h_; }
            if (pw) *pw = w;
            if (ph) *ph = h;
            return S_OK;
        }
        HRESULT WINAPI RemoteNavigate(ULONG, ULONG *) override { return E_NOTIMPL; }
        HRESULT WINAPI OnChildFrameActivate(tt::IUnknown *) override { return S_OK; }
        HRESULT WINAPI OnChildFrameDeactivate(tt::IUnknown *) override { return S_OK; }
    } target_frame_;

    struct TargetFrame2Tearoff final : ITargetFrame2_ie {
        WebBrowserImpl *o;
        explicit TargetFrame2Tearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI SetFrameName(LPCWSTR name) override { return o->target_frame_.SetFrameName(name); }
        HRESULT WINAPI GetFrameName(LPWSTR *pp) override { return o->target_frame_.GetFrameName(pp); }
        HRESULT WINAPI GetParentFrame(tt::IUnknown **pp) override { return o->target_frame_.GetParentFrame(pp); }
        HRESULT WINAPI SetFrameSrc(LPCWSTR s) override { return o->target_frame_.SetFrameSrc(s); }
        HRESULT WINAPI GetFrameSrc(LPWSTR *pp) override { return o->target_frame_.GetFrameSrc(pp); }
        HRESULT WINAPI GetFramesContainer(IOleContainer_ie **pp) override { return o->target_frame_.GetFramesContainer(pp); }
        HRESULT WINAPI SetFrameOptions(DWORD f) override { return o->target_frame_.SetFrameOptions(f); }
        HRESULT WINAPI GetFrameOptions(DWORD *pf) override { return o->target_frame_.GetFrameOptions(pf); }
        HRESULT WINAPI SetFrameMargins(DWORD w, DWORD h) override { return o->target_frame_.SetFrameMargins(w, h); }
        HRESULT WINAPI GetFrameMargins(DWORD *pw, DWORD *ph) override { return o->target_frame_.GetFrameMargins(pw, ph); }
        HRESULT WINAPI FindFrame(LPCWSTR, DWORD, tt::IUnknown **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI GetTargetAlias(LPCWSTR, LPWSTR *pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    } target_frame2_;

    /* ---- WebBrowser OLE / Control / ConnectionPoint / Persist tearoffs ---- */

    struct OleObjTearoff final : IOleObject_ie {
        WebBrowserImpl *o;
        explicit OleObjTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI SetClientSite(IOleClientSite_ie *pClientSite) override { return o->set_client_site(pClientSite, false, false); }
        HRESULT WINAPI GetClientSite(IOleClientSite_ie **ppClientSite) override
        {
            if (!tt_probe_out_ptr((void **)ppClientSite)) return E_POINTER;
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            tt::CallRefs refs;
            auto *s = snap_guest(refs, o->mu_, o->site_);
            if (s) {
                if (!tt::com_addref_safe(s)) return E_FAIL;
                if (!tt_poke_copy(ppClientSite, &s, sizeof(s))) { tt::com_release_safe(s); return E_POINTER; }
            }
            return S_OK;
        }
        HRESULT WINAPI SetHostNames(LPCWSTR, LPCWSTR) override { return S_OK; }
        HRESULT WINAPI Close(DWORD dwSaveOption) override { return o->ole_close(dwSaveOption); }
        HRESULT WINAPI SetMoniker(DWORD, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetMoniker(DWORD, DWORD, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI InitFromData(void *, BOOL, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI GetClipboardData(DWORD, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI DoVerb(LONG iVerb, MSG_ie *lpmsg, IOleClientSite_ie *pActiveSite, LONG lindex,
                              HWND hwndParent, const RECT_ie *lprcPosRect) override
        {
            return o->ole_do_verb(iVerb, lpmsg, pActiveSite, lindex, hwndParent, lprcPosRect);
        }
        HRESULT WINAPI EnumVerbs(IEnumOLEVERB_ie **pp) override
        {
            if (!tt_probe_out_ptr((void **)pp)) return E_POINTER;
            return publish_com_ie(pp, static_cast<IEnumOLEVERB_ie *>(new (std::nothrow) WebBrowserEnumVerbs()));
        }
        HRESULT WINAPI Update() override { return S_OK; }
        HRESULT WINAPI IsUpToDate() override { return S_OK; }
        HRESULT WINAPI GetUserClassID(GUID *pClsid) override
        {
            if (!pClsid || !tt_mem_writable(pClsid, sizeof(*pClsid))) return E_POINTER;
            *pClsid = o->clsid_;
            return S_OK;
        }
        HRESULT WINAPI GetUserType(DWORD, WCHAR **psz) override
        {
            if (!tt_probe_out_ptr((void **)psz)) return E_POINTER;
            static const WCHAR kType[] = { 'M','i','c','r','o','s','o','f','t',' ','W','e','b',' ','B','r','o','w','s','e','r',0 };
            WCHAR *dup = tt_co_wcsdup_alloc(kType);
            if (!dup) return E_OUTOFMEMORY;
            if (!tt_poke_copy(psz, &dup, sizeof(dup))) { tt_CoTaskMemFree(dup); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI SetExtent(DWORD, const SIZE_ie *psizel) override
        {
            SIZE_ie sz{};
            if (!psizel || !tt_peek_copy(&sz, psizel, sizeof(sz))) return E_POINTER;
            tt::SysvScopedLock lk(o->mu_);
            o->extent_ = sz;
            o->persist_dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD, SIZE_ie *psizel) override
        {
            if (!psizel || !tt_mem_writable(psizel, sizeof(SIZE_ie))) return E_POINTER;
            SIZE_ie sz{};
            { tt::SysvScopedLock lk(o->mu_); sz = o->extent_; }
            return tt_poke_copy(psizel, &sz, sizeof(sz)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI Advise(IAdviseSink_ie *pAdvSink, DWORD *pdwConnection) override
        {
            if (pdwConnection && !tt_mem_writable(pdwConnection, sizeof(*pdwConnection))) return E_POINTER;
            if (pdwConnection) *pdwConnection = 0;
            if (!pAdvSink || !pdwConnection || !tt_probe_com_iface(pAdvSink, 3, true)) return E_INVALIDARG;
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            SharedGuest<IAdviseSink_ie> ref = make_shared_guest(pAdvSink, true);
            if (!ref) return E_OUTOFMEMORY;
            DWORD cookie = 0;
            {
                tt::SysvScopedLock lk(o->mu_);
                cookie = o->next_adv_cookie_++;
            }
            if (!tt_poke_copy(pdwConnection, &cookie, sizeof(cookie))) return E_POINTER;
            {
                tt::SysvScopedLock lk(o->mu_);
                if (!tt::try_vec_grow(o->ole_advises_, o->ole_advises_.size() + 1)) {
                    lk.unlock();
                    DWORD z = 0;
                    (void)tt_poke_copy(pdwConnection, &z, sizeof(z));
                    return E_OUTOFMEMORY;
                }
                o->ole_advises_.emplace_back(cookie, std::move(ref));
            }
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwConnection) override
        {
            SharedGuest<IAdviseSink_ie> drop;
            {
                tt::ScopedLock lk(o->mu_);
                for (auto it = o->ole_advises_.begin(); it != o->ole_advises_.end(); ++it) {
                    if (it->first == dwConnection) {
                        drop = std::move(it->second);
                        o->ole_advises_.erase(it);
                        return S_OK;
                    }
                }
            }
            return OLE_E_NOCONNECTION_ie;
        }
        HRESULT WINAPI EnumAdvise(void **pp) override
        {
            if (!tt_probe_out_ptr(pp)) return E_POINTER;
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetMiscStatus(DWORD, DWORD *pdw) override
        {
            if (!pdw || !tt_mem_writable(pdw, sizeof(*pdw))) return E_POINTER;
            *pdw = 0x20191u;
            return S_OK;
        }
        HRESULT WINAPI SetColorScheme(void *) override { return E_NOTIMPL; }
    } ole_obj_;

    struct InPlaceObjTearoff final : IOleInPlaceObject_ie {
        WebBrowserImpl *o;
        explicit InPlaceObjTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override
        {
            if (!phwnd || !tt_mem_writable(phwnd, sizeof(*phwnd))) return E_POINTER;
            *phwnd = tt::locked_copy(o->mu_, o->hwnd_);
            return S_OK;
        }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
        HRESULT WINAPI InPlaceDeactivate() override { return o->deactivate_inplace(); }
        HRESULT WINAPI UIDeactivate() override { return o->deactivate_ui(); }
        HRESULT WINAPI SetObjectRects(const RECT_ie *lprcPosRect, const RECT_ie *) override
        {
            RECT_ie r{};
            if (!lprcPosRect || !tt_peek_copy(&r, lprcPosRect, sizeof(r))) return E_POINTER;
            HWND h = nullptr;
            { tt::SysvScopedLock lk(o->mu_); o->pos_rect_ = r; h = o->hwnd_; }
            if (h) {
                typedef BOOL (WINAPI *swp_fn)(HWND, HWND, int, int, int, int, UINT);
                static void *swp_s;
                auto swp = ie_fn<swp_fn>(&swp_s, "user32", "SetWindowPos");
                if (swp) swp(h, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top, 0x0014u);
            }
            return S_OK;
        }
        HRESULT WINAPI ReactivateAndUndo() override { return E_NOTIMPL; }
    } inplace_obj_;

    struct InPlaceActiveTearoff final : IOleInPlaceActiveObject_ie {
        WebBrowserImpl *o;
        explicit InPlaceActiveTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override { return o->inplace_obj_.GetWindow(phwnd); }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
        HRESULT WINAPI TranslateAccelerator(MSG_ie *lpmsg) override
        {
            MSG_ie msg{};
            if (!lpmsg || !tt_peek_copy(&msg, lpmsg, sizeof(msg))) return E_INVALIDARG;
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            tt::CallRefs refs;
            bool active = false;
            SharedGuest<IDocHostUIHandler_ie> hui;
            SharedGuest<IOleControlSite_ie> cs;
            {
                tt::SysvScopedLock lk(o->mu_);
                active = o->doc_ui_active_;
                hui = o->host_ui_;
                cs = o->control_site_;
            }
            auto *hui_p = take_guest(refs, hui);
            auto *cs_p = take_guest(refs, cs);
            if (!active) return S_FALSE;
            if (hui_p && tt_probe_com_iface(hui_p, 13, true)) {
                GUID *gcgid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
                if (!gcgid) return E_OUTOFMEMORY;
                *gcgid = CGID_MSHTML_ie;
                refs.hold(gcgid, tt_heap_free);
                HRESULT hr;
                { tt::AppCall app; hr = hui_p->TranslateAccelerator(lpmsg, gcgid, 0); }
                refs.undo(gcgid);
                if (hr == S_OK) return S_OK;
            }
            if (msg.message == 0x0100 /* WM_KEYDOWN */ && msg.wParam == 0x74 /* VK_F5 */)
                return S_OK;
            if (cs_p && tt_probe_com_iface(cs_p, 8, true)) {
                HRESULT hr;
                { tt::AppCall app; hr = cs_p->TranslateAccelerator(lpmsg, 0); }
                if (hr == S_OK) return S_OK;
            }
            return S_FALSE;
        }
        HRESULT WINAPI OnFrameWindowActivate(BOOL) override { return S_OK; }
        HRESULT WINAPI OnDocWindowActivate(BOOL) override { return S_OK; }
        HRESULT WINAPI ResizeBorder(const RECT_ie *, void *, BOOL) override { return S_OK; }
        HRESULT WINAPI EnableModeless(BOOL) override { return S_OK; }
    } inplace_active_obj_;

    struct OleControlTearoff final : IOleControl_ie {
        WebBrowserImpl *o;
        explicit OleControlTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetControlInfo(void *) override { return E_NOTIMPL; }
        HRESULT WINAPI OnMnemonic(MSG_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI OnAmbientPropertyChange(LONG dispID) override { return o->on_ambient_property_change(dispID); }
        HRESULT WINAPI FreezeEvents(BOOL) override { return S_OK; }
    } ole_ctrl_;

    struct ViewObjTearoff final : IViewObject2_ie {
        WebBrowserImpl *o;
        const bool is_document;   /* the document's, else the control's: the same picture */
        explicit ViewObjTearoff(WebBrowserImpl *w, bool doc) : o(w), is_document(doc) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return is_document ? o->doc_.QueryInterface(iid, out) : o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI Draw(DWORD aspect, LONG, void *, void *, HDC, HDC dc, const RECT_ie *bounds, const RECT_ie *, void *, ULONG_PTR) override
        {
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            HWND h = nullptr;
            bool sited = false;
            { tt::SysvScopedLock lk(o->mu_); h = o->hwnd_; sited = o->ever_sited_; }
            if (!is_document) {
                /* Win11 26100 (run3 q1440.browser.draw.control_fresh / control_blank) */
                if (!sited) return (HRESULT)0x80040007u; /* OLE_E_BLANK */
                if (aspect != 1 /* DVASPECT_CONTENT */ && aspect != 8 /* DVASPECT_DOCPRINT */) return S_OK;
                if (!dc || !bounds) return S_OK;
                auto pt = o->page_text();
                if (!pt) return E_OUTOFMEMORY;
                tt_ui::SCROLLINFO_ si;
                return tt_mshtml::tt_mshtml_draw_view(1, dc, bounds, *pt, h ? scroll_info(h, si) : 0);
            }
            /* Win11 26100 (run3 q1440.browser.draw.document.*) */
            if (!dc) return (HRESULT)0x80070006u; /* E_HANDLE */
            if (aspect == 4 /* DVASPECT_ICON */) return E_FAIL;
            if (aspect != 1 /* DVASPECT_CONTENT */ && aspect != 8 /* DVASPECT_DOCPRINT */)
                return (HRESULT)0x8004006Bu; /* DV_E_DVASPECT */
            RECT_ie fallback{ 0, 0, 1, 1 };
            const RECT_ie *use_rc = bounds;
            if (!use_rc) {
                if (h) {
                    RECT cr{};
                    tt_ui::client_rect(h, &cr);
                    if (cr.right > cr.left && cr.bottom > cr.top) {
                        fallback = { cr.left, cr.top, cr.right, cr.bottom };
                    }
                }
                use_rc = &fallback;
            }
            auto pt = o->page_text();
            if (!pt) return E_OUTOFMEMORY;
            tt_ui::SCROLLINFO_ si;
            return tt_mshtml::tt_mshtml_draw_view(1, dc, use_rc, *pt, h ? scroll_info(h, si) : 0);
        }
        HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HDC, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return E_NOTIMPL; }
        HRESULT WINAPI Unfreeze(DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, IAdviseSink_ie *pAdvSink) override
        {
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            SharedGuest<IAdviseSink_ie> next;
            if (pAdvSink) {
                if (!tt_probe_com_iface(pAdvSink, 3, true)) return E_INVALIDARG;
                next = make_shared_guest(pAdvSink, true);
            }
            SharedGuest<IAdviseSink_ie> old;
            {
                tt::SysvScopedLock lk(o->mu_);
                o->view_aspects_ = aspects;
                o->view_advf_ = advf;
                old = std::move(o->view_sink_);
                o->view_sink_ = std::move(next);
            }
            return S_OK;
        }
        HRESULT WINAPI GetAdvise(DWORD *pAspects, DWORD *pAdvf, IAdviseSink_ie **ppAdvSink) override
        {
            if (pAspects && !tt_mem_writable(pAspects, sizeof(*pAspects))) return E_POINTER;
            if (pAdvf && !tt_mem_writable(pAdvf, sizeof(*pAdvf))) return E_POINTER;
            if (ppAdvSink && !tt_probe_out_ptr((void **)ppAdvSink)) return E_POINTER;
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            tt::CallRefs refs;
            DWORD a = 0, f = 0;
            SharedGuest<IAdviseSink_ie> s;
            {
                tt::SysvScopedLock lk(o->mu_);
                a = o->view_aspects_;
                f = o->view_advf_;
                s = o->view_sink_;
            }
            auto *sp = take_guest(refs, s);
            if (pAspects && !tt_poke_copy(pAspects, &a, sizeof(a))) return E_POINTER;
            if (pAdvf && !tt_poke_copy(pAdvf, &f, sizeof(f))) return E_POINTER;
            if (ppAdvSink) {
                if (sp && !tt::com_addref_safe(sp)) return E_FAIL;
                if (!tt_poke_copy(ppAdvSink, &sp, sizeof(sp))) {
                    if (sp) tt::com_release_safe(sp);
                    return E_POINTER;
                }
            }
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD dwDrawAspect, LONG, void *, SIZE_ie *lpsizel) override
        {
            return o->ole_obj_.GetExtent(dwDrawAspect, lpsizel);
        }
    } view_obj_, view_doc_;

    struct ClassInfoTearoff final : IProvideClassInfo2_ie {
        WebBrowserImpl *o;
        explicit ClassInfoTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetClassInfo(ITypeInfo_ie **ppTI) override
        {
            if (!tt_probe_out_ptr((void **)ppTI)) return E_POINTER;
            return publish_com_ie(ppTI, static_cast<ITypeInfo_ie *>(new (std::nothrow) ClassTypeInfo(o->clsid_)));
        }
        HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) override
        {
            if (!pGUID || !tt_mem_writable(pGUID, sizeof(GUID))) return E_POINTER;
            if (dwGuidKind == 1 /* GUIDKIND_DEFAULT_SOURCE_DISP_IID */) {
                *pGUID = (o->version_ == 1) ? DIID_DWebBrowserEvents_ie : DIID_DWebBrowserEvents2_ie;
                return S_OK;
            }
            *pGUID = GUID_NULL_ie;
            return E_FAIL;
        }
    } class_info_;

    struct ConnPoint final : IConnectionPoint_ie {
        WebBrowserImpl *o;
        GUID iid_;
        ConnPoint(WebBrowserImpl *w, const GUID &id) : o(w), iid_(id) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt_probe_out_ptr(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
            if (g == IID_IUnknown || g == IID_IConnectionPoint_ie) {
                o->AddRef();
                *out = static_cast<IConnectionPoint_ie *>(this);
                return S_OK;
            }
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetConnectionInterface(GUID *pIID) override
        {
            if (!pIID || !tt_mem_writable(pIID, sizeof(GUID))) return E_POINTER;
            *pIID = iid_;
            return S_OK;
        }
        HRESULT WINAPI GetConnectionPointContainer(IConnectionPointContainer_ie **ppCPC) override
        {
            if (!tt_probe_out_ptr((void **)ppCPC)) return E_POINTER;
            o->AddRef();
            *ppCPC = &o->cpc_;
            return S_OK;
        }
        HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) override
        {
            if (!pdwCookie || !tt_mem_writable(pdwCookie, sizeof(*pdwCookie))) return E_POINTER;
            *pdwCookie = 0;
            if (!pUnkSink || !tt_probe_com_iface(pUnkSink, 3, true)) return E_POINTER;
            tt::SelfPin<InnerUnk> pin(&o->inner_);
            if (iid_ == IID_IPropertyNotifySink_ie) {
                void *qi_out = nullptr;
                tt::StackGuid g_pns(IID_IPropertyNotifySink_ie);
                if (!g_pns) return E_OUTOFMEMORY;
                HRESULT hr;
                { tt::AppCall app; hr = pUnkSink->QueryInterface(g_pns, &qi_out); }
                if (FAILED(hr) || !qi_out) return CONNECT_E_CANNOTCONNECT_ie;
                SharedGuest<tt::IUnknown> ref = make_shared_guest(static_cast<tt::IUnknown *>(qi_out), false);
                if (!ref) return E_OUTOFMEMORY;
                DWORD c = 0;
                { tt::SysvScopedLock lk(o->mu_); c = o->next_cp_cookie_++; }
                if (!tt_poke_copy(pdwCookie, &c, sizeof(c))) return E_POINTER;
                {
                    tt::SysvScopedLock lk(o->mu_);
                    if (!tt::try_vec_grow(o->prop_sinks_, o->prop_sinks_.size() + 1)) {
                        lk.unlock();
                        DWORD z = 0;
                        (void)tt_poke_copy(pdwCookie, &z, sizeof(z));
                        return E_OUTOFMEMORY;
                    }
                    o->prop_sinks_.emplace_back(c, std::move(ref));
                }
                return S_OK;
            }
            void *qi_out = nullptr;
            tt::StackGuid g_iid(iid_);
            if (!g_iid) return E_OUTOFMEMORY;
            HRESULT hr;
            { tt::AppCall app; hr = pUnkSink->QueryInterface(g_iid, &qi_out); }
            if (FAILED(hr) || !qi_out) {
                tt::StackGuid g_disp(IID_IDispatch_ie);
                if (!g_disp) return E_OUTOFMEMORY;
                tt::AppCall app;
                hr = pUnkSink->QueryInterface(g_disp, &qi_out);
            }
            if (FAILED(hr) || !qi_out) return CONNECT_E_CANNOTCONNECT_ie;
            SharedGuest<IDispatch_ie> ref = make_shared_guest(static_cast<IDispatch_ie *>(qi_out), false);
            if (!ref) return E_OUTOFMEMORY;
            DWORD c = 0;
            { tt::SysvScopedLock lk(o->mu_); c = o->next_cp_cookie_++; }
            if (!tt_poke_copy(pdwCookie, &c, sizeof(c))) return E_POINTER;
            {
                tt::SysvScopedLock lk(o->mu_);
                if (!tt::try_vec_grow(o->event_sinks_, o->event_sinks_.size() + 1)) {
                    lk.unlock();
                    DWORD z = 0;
                    (void)tt_poke_copy(pdwCookie, &z, sizeof(z));
                    return E_OUTOFMEMORY;
                }
                o->event_sinks_.emplace_back(c, std::move(ref));
            }
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwCookie) override
        {
            if (iid_ == IID_IPropertyNotifySink_ie) {
                SharedGuest<tt::IUnknown> drop;
                {
                    tt::ScopedLock lk(o->mu_);
                    for (auto it = o->prop_sinks_.begin(); it != o->prop_sinks_.end(); ++it) {
                        if (it->first == dwCookie) {
                            drop = std::move(it->second);
                            o->prop_sinks_.erase(it);
                            return S_OK;
                        }
                    }
                }
                return CONNECT_E_NOCONNECTION_ie;
            }
            SharedGuest<IDispatch_ie> drop;
            {
                tt::ScopedLock lk(o->mu_);
                for (auto it = o->event_sinks_.begin(); it != o->event_sinks_.end(); ++it) {
                    if (it->first == dwCookie) {
                        drop = std::move(it->second);
                        o->event_sinks_.erase(it);
                        return S_OK;
                    }
                }
            }
            return CONNECT_E_NOCONNECTION_ie;
        }
        HRESULT WINAPI EnumConnections(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    } cp_events2_, cp_events_, cp_prop_;

    struct CPContainerTearoff final : IConnectionPointContainer_ie {
        WebBrowserImpl *o;
        explicit CPContainerTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI EnumConnectionPoints(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_ie **ppCP) override
        {
            if (!tt_probe_out_ptr((void **)ppCP)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(riid, &g)) return E_INVALIDARG;
            if (g == DIID_DWebBrowserEvents2_ie) { o->AddRef(); *ppCP = &o->cp_events2_; return S_OK; }
            if (g == DIID_DWebBrowserEvents_ie)  { o->AddRef(); *ppCP = &o->cp_events_;  return S_OK; }
            if (g == IID_IPropertyNotifySink_ie) { o->AddRef(); *ppCP = &o->cp_prop_;    return S_OK; }
            return CONNECT_E_NOCONNECTION_ie;
        }
    } cpc_;

    struct PersistStorageTearoff final : IPersistStorage_ie {
        WebBrowserImpl *o;
        explicit PersistStorageTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetClassID(GUID *g) override { if (!g || !tt_mem_writable(g, sizeof(*g))) return E_POINTER; *g = o->clsid_; return S_OK; }
        HRESULT WINAPI IsDirty() override { tt::ScopedLock lk(o->mu_); return o->persist_dirty_ ? S_OK : S_FALSE; }
        HRESULT WINAPI InitNew(void *) override { tt::ScopedLock lk(o->mu_); o->persist_dirty_ = false; return S_OK; }
        HRESULT WINAPI Load(void *stg) override { return o->load_control_storage(stg); }
        HRESULT WINAPI Save(void *stg, BOOL) override { return o->save_control_storage(stg); }
        HRESULT WINAPI SaveCompleted(void *) override { return S_OK; }
        HRESULT WINAPI HandsOffStorage() override { return S_OK; }
    } persist_stg_;

    struct PersistStreamInitTearoff final : IPersistStreamInit_ie {
        WebBrowserImpl *o;
        const bool is_document;   /* the document's: a program loads its page there; else the control's */
        explicit PersistStreamInitTearoff(WebBrowserImpl *w, bool doc) : o(w), is_document(doc) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return is_document ? o->doc_.QueryInterface(iid, out) : o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetClassID(GUID *g) override
        {
            if (is_document) return o->doc_.ole_.GetUserClassID(g);
            if (!g || !tt_mem_writable(g, sizeof(*g))) return E_POINTER;
            *g = o->clsid_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            if (is_document) return S_FALSE;
            tt::ScopedLock lk(o->mu_);
            return o->persist_dirty_ ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(void *stream) override { return o->load_page_stream(stream, is_document); }
        HRESULT WINAPI Save(void *stream, BOOL fClearDirty) override
        {
            return is_document ? o->save_page(stream) : o->save_control_stream(stream, fClearDirty);
        }
        HRESULT WINAPI GetSizeMax(uint64_t *cb) override
        {
            if (!cb || !tt_mem_writable(cb, sizeof(*cb))) return E_POINTER;
            const uint64_t n = is_document ? o->saved_page().size() : 8224u;
            return tt_poke_copy(cb, &n, sizeof n) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI InitNew() override
        {
            if (is_document) o->clear_page(false);
            else { tt::SysvScopedLock lk(o->mu_); o->persist_dirty_ = false; }
            return S_OK;
        }
    } persist_stm_, persist_doc_;

    struct DataObjTearoff final : IDataObject_ie {
        WebBrowserImpl *o;
        explicit DataObjTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetData(void *, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetDataHere(void *, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI QueryGetData(void *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetCanonicalFormatEtc(void *, void *) override { return E_NOTIMPL; }
        HRESULT WINAPI SetData(void *, void *, BOOL) override { return E_NOTIMPL; }
        HRESULT WINAPI EnumFormatEtc(DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI DAdvise(void *, DWORD, IAdviseSink_ie *, DWORD *c) override { if (c && tt_mem_writable(c, sizeof(*c))) *c = 0; return E_NOTIMPL; }
        HRESULT WINAPI DUnadvise(DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI EnumDAdvise(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    } data_obj_;

    struct OleCmdTargetTearoff final : IOleCommandTarget_ie {
        WebBrowserImpl *o;
        explicit OleCmdTargetTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI QueryStatus(const GUID *, ULONG cCmds, OLECMD_ie *prgCmds, void *) override
        {
            if (cCmds == 0) return S_OK;
            if (!tt_probe_write_array(prgCmds, cCmds, sizeof(OLECMD_ie))) return E_POINTER;
            bool loaded = false;
            { tt::SysvScopedLock lk(o->mu_); loaded = o->doc_loaded_; }
            if (!loaded) return OLECMDERR_E_CANCELED_ie; /* 0x80040104 */
            for (ULONG i = 0; i < cCmds; i++) {
                OLECMD_ie c{};
                if (!tt_peek_copy(&c, prgCmds + i, sizeof(c))) return E_POINTER;
                if (c.cmdID == OLECMDID_SPELL_ie) c.cmdf = OLECMDF_SUPPORTED_ie;
                else if (c.cmdID == OLECMDID_REFRESH_ie) c.cmdf = OLECMDF_SUPPORTED_ie | OLECMDF_ENABLED_ie;
                else if (c.cmdID == OLECMDID_STOP_ie) c.cmdf = OLECMDF_ENABLED_ie;
                else c.cmdf = 0;
                if (!tt_poke_copy(prgCmds + i, &c, sizeof(c))) return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI Exec(const GUID *, DWORD nCmdID, DWORD, VAR_ie *, VAR_ie *) override
        {
            if (nCmdID == OLECMDID_STOP_ie) return o->Stop();
            if (nCmdID == OLECMDID_REFRESH_ie) return o->Refresh();
            return OLECMDERR_E_NOTSUPPORTED_ie;
        }
    } ole_cmd_;

    struct ServProvTearoff final : IServiceProvider_ie {
        WebBrowserImpl *o;
        explicit ServProvTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppv) override
        {
            if (!tt_probe_out_ptr(ppv)) return E_POINTER;
            GUID s{}, r{};
            if (!tt_probe_guid_ref(guidService, &s) || !tt_probe_guid_ref(riid, &r)) return E_INVALIDARG;
            if (s == IID_IHTMLWindow2_ie) return o->window_.QueryInterface(r, ppv);
            if (s == IID_IWebBrowserApp_ie || s == IID_IHlinkFrame_ie || s == IID_ITargetFrame_ie)
                return o->QueryInterface(r, ppv);
            return E_FAIL;
        }
    } sp_;

    /* ---- Event dispatch helpers (ALWAYS off-lock, always SelfPin'd) ---- */

    std::vector<SharedGuest<IDispatch_ie>> snapshot_sinks()
    {
        tt::SysvScopedLock lk(mu_);
        std::vector<SharedGuest<IDispatch_ie>> out;
        if (!tt::try_vec_grow(out, event_sinks_.size())) return out;
        for (const auto &kv : event_sinks_) out.push_back(kv.second);
        return out;
    }

    void fire_event(LONG dispid, VAR_ie *args, UINT cArgs)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        auto sinks = snapshot_sinks();
        if (sinks.empty()) return;
        tt::CallRefs refs;
        IDispatch_ie *stack_arr[8];
        IDispatch_ie **arr = stack_arr;
        size_t n = sinks.size();
        if (n > 8) {
            arr = static_cast<IDispatch_ie **>(malloc(n * sizeof(IDispatch_ie *)));
            if (!arr) return;
            refs.hold(arr, free);
        }
        for (size_t i = 0; i < n; i++) arr[i] = take_guest(refs, sinks[i]);
        DISPPARAMS_ie dp{};
        dp.rgvarg = cArgs ? args : nullptr;
        dp.cArgs = cArgs;
        tt::StackGuid g_null(GUID_NULL_ie);
        if (!g_null) return;
        for (size_t i = 0; i < n; i++) {
            IDispatch_ie *s = arr[i];
            if (s && tt_probe_com_iface(s, 7, true)) {
                tt::AppCall app;
                s->Invoke(dispid, g_null, 0, 1 /* DISPATCH_METHOD */, &dp, nullptr, nullptr, nullptr);
            }
        }
    }

    void fire_bool_event(LONG dispid, int16_t v)
    {
        VAR_ie a{};
        a.vt = VT_BOOL;
        a.i2 = v;
        fire_event(dispid, &a, 1);
    }

    void fire_bstr_event(LONG dispid, const std::u16string &s)
    {
        tt::CallRefs refs;
        WCHAR *b = alloc_bstr(s);
        if (b) refs.hold(b, free_bstr_ie);
        VAR_ie a{};
        a.vt = VT_BSTR;
        a.bstr = b;
        fire_event(dispid, &a, 1);
    }

    void fire_command_state(DWORD cmd, bool enabled)
    {
        VAR_ie a[2]{};
        a[0].vt = VT_BOOL; a[0].i2 = enabled ? VARIANT_TRUE_ie : VARIANT_FALSE_ie;
        a[1].vt = VT_I4;   a[1].i4 = (int32_t)cmd;
        fire_event(DISPID_COMMANDSTATECHANGE_ie, a, 2);
    }

    void fire_progress(LONG progress, LONG max_progress)
    {
        VAR_ie a[2]{};
        a[0].vt = VT_I4; a[0].i4 = max_progress;
        a[1].vt = VT_I4; a[1].i4 = progress;
        fire_event(DISPID_PROGRESSCHANGE_ie, a, 2);
    }

    void fire_before_navigate2(const std::u16string &url, LONG flags, const std::u16string &headers, bool &cancelled)
    {
        cancelled = false;
        tt::CallRefs refs;
        WCHAR *burl = alloc_bstr(url);
        if (burl) refs.hold(burl, free_bstr_ie);
        WCHAR *bhdr = headers.empty() ? nullptr : alloc_bstr(headers);
        if (bhdr) refs.hold(bhdr, free_bstr_ie);
        VAR_ie vUrl{}, vFlags{}, vFrame{}, vPostEmpty{}, vPostRef{}, vHeaders{};
        vUrl.vt = VT_BSTR; vUrl.bstr = burl;
        vFlags.vt = VT_I4; vFlags.i4 = flags;
        vFrame.vt = VT_BSTR; vFrame.bstr = nullptr;
        vPostEmpty.vt = VT_EMPTY;
        vPostRef.vt = VT_VARIANT | VT_BYREF; vPostRef.pvar = &vPostEmpty;
        vHeaders.vt = VT_BSTR; vHeaders.bstr = bhdr;
        int16_t cancel = VARIANT_FALSE_ie;

        VAR_ie a[7]{};
        a[0].vt = VT_BOOL | VT_BYREF;    a[0].pbool = &cancel;
        a[1].vt = VT_VARIANT | VT_BYREF; a[1].pvar = &vHeaders;
        a[2].vt = VT_VARIANT | VT_BYREF; a[2].pvar = &vPostRef;
        a[3].vt = VT_VARIANT | VT_BYREF; a[3].pvar = &vFrame;
        a[4].vt = VT_VARIANT | VT_BYREF; a[4].pvar = &vFlags;
        a[5].vt = VT_VARIANT | VT_BYREF; a[5].pvar = &vUrl;
        a[6].vt = VT_DISPATCH;           a[6].p = static_cast<IDispatch_ie *>(this);
        fire_event(DISPID_BEFORENAVIGATE2_ie, a, 7);
        cancelled = (cancel != VARIANT_FALSE_ie);
    }

    void fire_nav_url_event(LONG dispid, const std::u16string &url)
    {
        tt::CallRefs refs;
        WCHAR *burl = alloc_bstr(url);
        if (burl) refs.hold(burl, free_bstr_ie);
        VAR_ie vUrl{};
        vUrl.vt = VT_BSTR; vUrl.bstr = burl;
        VAR_ie a[2]{};
        a[0].vt = VT_VARIANT | VT_BYREF; a[0].pvar = &vUrl;
        a[1].vt = VT_DISPATCH;           a[1].p = static_cast<IDispatch_ie *>(this);
        fire_event(dispid, a, 2);
    }

    void fire_navigate_error(const std::u16string &url, LONG status_code)
    {
        tt::CallRefs refs;
        WCHAR *burl = alloc_bstr(url);
        if (burl) refs.hold(burl, free_bstr_ie);
        VAR_ie vUrl{}, vFrame{}, vStatus{};
        vUrl.vt = VT_BSTR; vUrl.bstr = burl;
        vFrame.vt = VT_BSTR; vFrame.bstr = nullptr;
        vStatus.vt = VT_I4; vStatus.i4 = status_code;
        int16_t cancel = VARIANT_FALSE_ie;
        VAR_ie a[5]{};
        a[0].vt = VT_BOOL | VT_BYREF;    a[0].pbool = &cancel;
        a[1].vt = VT_VARIANT | VT_BYREF; a[1].pvar = &vStatus;
        a[2].vt = VT_VARIANT | VT_BYREF; a[2].pvar = &vFrame;
        a[3].vt = VT_VARIANT | VT_BYREF; a[3].pvar = &vUrl;
        a[4].vt = VT_DISPATCH;           a[4].p = static_cast<IDispatch_ie *>(this);
        fire_event(DISPID_NAVIGATEERROR_ie, a, 5);
    }

    void fire_window_closing()
    {
        int16_t cancel = VARIANT_FALSE_ie;
        VAR_ie a[2]{};
        a[0].vt = VT_BOOL | VT_BYREF; a[0].pbool = &cancel;
        a[1].vt = VT_BOOL;            a[1].i2 = VARIANT_FALSE_ie;
        fire_event(DISPID_WINDOWCLOSING_ie, a, 2);
    }

    bool query_ambient(IDispatch_ie *disp, LONG dispid, bool pass_arg_err, bool *bool_out = nullptr)
    {
        if (!disp || !tt_probe_com_iface(disp, 7, true)) return false;
        DISPPARAMS_ie dp{};
        VAR_ie res{};
        UINT arg_err = 0;
        tt::StackGuid g_null(GUID_NULL_ie);
        if (!g_null) return false;
        HRESULT hr;
        {
            tt::AppCall app;
            hr = disp->Invoke(dispid, g_null, 0, 2 /* DISPATCH_PROPERTYGET */, &dp, &res,
                              nullptr, pass_arg_err ? &arg_err : nullptr);
        }
        bool got_bool = SUCCEEDED(hr) && res.vt == VT_BOOL;
        if (bool_out && got_bool) *bool_out = (res.i2 != 0);
        tt_VariantClear(reinterpret_cast<VARIANT *>(&res));
        return bool_out ? got_bool : SUCCEEDED(hr);
    }

    HRESULT on_ambient_property_change(LONG dispID)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        SharedGuest<IDispatch_ie> amb;
        { tt::SysvScopedLock lk(mu_); amb = host_ambient_; }
        IDispatch_ie *amb_p = take_guest(refs, amb);
        if (!amb_p) {
            if (dispID == DISPID_AMBIENT_SILENT_ie) { tt::SysvScopedLock lk(mu_); silent_ = false; }
            else if (dispID == DISPID_AMBIENT_OFFLINEIFNOTCONN_ie) { tt::SysvScopedLock lk(mu_); offline_ = false; }
            return S_OK;
        }
        if (dispID == DISPID_AMBIENT_SILENT_ie) {
            bool b = false;
            if (query_ambient(amb_p, DISPID_AMBIENT_SILENT_ie, false, &b)) {
                tt::SysvScopedLock lk(mu_);
                silent_ = b;
            }
        } else if (dispID == DISPID_AMBIENT_OFFLINEIFNOTCONN_ie) {
            bool b = false;
            if (query_ambient(amb_p, DISPID_AMBIENT_OFFLINEIFNOTCONN_ie, false, &b)) {
                tt::SysvScopedLock lk(mu_);
                offline_ = b;
            }
        }
        return S_OK;
    }

    void exec_container_i4(IOleCommandTarget_ie *ct, DWORD cmd, DWORD opt, int32_t val)
    {
        if (!ct || !tt_probe_com_iface(ct, 5, true)) return;
        VAR_ie v{};
        v.vt = VT_I4;
        v.i4 = val;
        tt::AppCall app;
        ct->Exec(nullptr, cmd, opt, &v, nullptr);
    }

    void call_get_host_info(IDocHostUIHandler_ie *hui)
    {
        if (!hui || !tt_probe_com_iface(hui, 5, true)) return;
        DOCHOSTUIINFO_ie info{};
        info.cbSize = sizeof(info);
        HRESULT hr;
        { tt::AppCall app; hr = hui->GetHostInfo(&info); }
        if (SUCCEEDED(hr)) {
            if (info.pchHostCss) tt_CoTaskMemFree(info.pchHostCss);
            if (info.pchHostNS) tt_CoTaskMemFree(info.pchHostNS);
        }
    }

    /* ---- SetClientSite / Close / DoVerb ---- */

    HRESULT set_client_site(IOleClientSite_ie *pClientSite, bool is_restore, bool keep_saved_on_null)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        if (pClientSite && !tt_probe_com_iface(pClientSite, 3, true)) return E_INVALIDARG;

        if (!pClientSite) {
            tt::CallRefs refs;
            bool stop_initial = false;
            SharedGuest<IOleCommandTarget_ie> ct;
            std::shared_ptr<NavFetchJob> old_fetch;
            HWND old_hwnd = nullptr;
            {
                tt::SysvScopedLock lk(mu_);
                stop_initial = has_doc_ && !doc_loaded_;
                nav_pending_ = false;
                nav_seq_++;
                old_fetch = std::move(active_fetch_);
                ct = container_olecmd_;
                old_hwnd = hwnd_;
                hwnd_ = nullptr;
                inplace_active_ = false;
                ui_active_ = false;
                doc_ui_active_ = false;
            }
            auto *ct_p = take_guest(refs, ct);
            cancel_fetch_job(old_fetch);
            if (stop_initial) {
                if (ct_p) {
                    exec_container_i4(ct_p, OLECMDID_SETDOWNLOADSTATE_ie, 0, 0);
                    fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0);
                }
                fire_command_state(CSC_NAVIGATEBACK_ie, false);
                fire_command_state(CSC_NAVIGATEFORWARD_ie, false);
                fire_command_state(CSC_UPDATECOMMANDS_ie, false);
            }
            if (old_hwnd) destroy_wb_window(old_hwnd);

            /* Move all old refs out under mu_, then let SharedGuest destructors release off-lock. */
            SharedGuest<IOleClientSite_ie> d1, d1s;
            SharedGuest<IOleContainer_ie> d2;
            SharedGuest<IOleCommandTarget_ie> d3;
            SharedGuest<IOleInPlaceSite_ie> d4;
            SharedGuest<IOleInPlaceSiteEx_ie> d5;
            SharedGuest<IOleInPlaceFrame_ie> d6;
            SharedGuest<IOleInPlaceUIWindow_ie> d7;
            SharedGuest<IOleControlSite_ie> d8;
            SharedGuest<IDocHostUIHandler_ie> d9;
            SharedGuest<IDocHostUIHandler2_ie> d10;
            SharedGuest<IServiceProvider_ie> d11;
            SharedGuest<IDispatch_ie> d12;
            bool dec_net = false;
            {
                tt::SysvScopedLock lk(mu_);
                d1 = std::move(site_);
                if (!keep_saved_on_null) d1s = std::move(saved_site_);
                d2 = std::move(container_);
                d3 = std::move(container_olecmd_);
                d4 = std::move(inplace_site_);
                d5 = std::move(inplace_site_ex_);
                d6 = std::move(frame_);
                d7 = std::move(ui_window_);
                d8 = std::move(control_site_);
                d9 = std::move(host_ui_);
                d10 = std::move(host_ui2_);
                d11 = std::move(host_sp_);
                d12 = std::move(host_ambient_);
                if (has_net_session_) { has_net_session_ = false; dec_net = true; }
            }
            if (dec_net) tt_ieframe_net_session_count(2);
            (void)take_guest(refs, d1); (void)take_guest(refs, d1s); (void)take_guest(refs, d2);
            (void)take_guest(refs, d3); (void)take_guest(refs, d4); (void)take_guest(refs, d5);
            (void)take_guest(refs, d6); (void)take_guest(refs, d7); (void)take_guest(refs, d8);
            (void)take_guest(refs, d9); (void)take_guest(refs, d10); (void)take_guest(refs, d11);
            (void)take_guest(refs, d12);
            return S_OK;
        }

        /* Attaching or replacing a non-null client site (all guest COM calls off-lock, unwind-safe). */
        bool had_site = false;
        { tt::SysvScopedLock lk(mu_); had_site = (bool)site_; }

        tt::CallRefs refs;
        auto hold_raw = [&](auto *raw, bool addref) {
            using T = std::remove_pointer_t<decltype(raw)>;
            if (!raw) return static_cast<tt::ComBoxNode<T> *>(nullptr);
            auto *n = addref ? tt::ComBoxNode<T>::retain(raw) : tt::ComBoxNode<T>::adopt(raw);
            if (n) refs.hold(n, drop_guest_box<T>);
            return n;
        };

        auto *n_site = hold_raw(pClientSite, true);
        tt::ComBoxNode<IOleContainer_ie> *n_cont = nullptr;
        tt::ComBoxNode<IOleCommandTarget_ie> *n_ct = nullptr;
        if (!had_site || is_restore) {
            if (tt_probe_com_iface(pClientSite, 6, true)) {
                IOleContainer_ie *raw_c = nullptr;
                HRESULT chr;
                { tt::AppCall app; chr = pClientSite->GetContainer(&raw_c); }
                if (SUCCEEDED(chr) && raw_c) {
                    n_cont = hold_raw(raw_c, false);
                    if (tt_probe_com_iface(raw_c, 3, true)) {
                        void *ct_raw = nullptr;
                        tt::StackGuid g_ct(IID_IOleCommandTarget_ie);
                        HRESULT qhr = E_OUTOFMEMORY;
                        if (g_ct) { tt::AppCall app; qhr = raw_c->QueryInterface(g_ct, &ct_raw); }
                        if (SUCCEEDED(qhr) && ct_raw)
                            n_ct = hold_raw(static_cast<IOleCommandTarget_ie *>(ct_raw), false);
                    }
                }
            }
        }

        auto qi_site = [&](const GUID &iid) -> void * {
            tt::StackGuid g_iid(iid);
            if (!g_iid) return nullptr;
            void *p = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = pClientSite->QueryInterface(g_iid, &p); }
            return SUCCEEDED(qhr) ? p : nullptr;
        };

        auto *n_ips  = hold_raw(static_cast<IOleInPlaceSite_ie *>(qi_site(IID_IOleInPlaceSite_ie)), false);
        auto *n_ipex = hold_raw(static_cast<IOleInPlaceSiteEx_ie *>(qi_site(IID_IOleInPlaceSiteEx_ie)), false);
        auto *n_amb  = hold_raw(static_cast<IDispatch_ie *>(qi_site(IID_IDispatch_ie)), false);
        auto *n_cs   = hold_raw(static_cast<IOleControlSite_ie *>(qi_site(IID_IOleControlSite_ie)), false);
        auto *n_hui  = hold_raw(static_cast<IDocHostUIHandler_ie *>(qi_site(IID_IDocHostUIHandler_ie)), false);
        auto *n_hui2 = hold_raw(static_cast<IDocHostUIHandler2_ie *>(qi_site(IID_IDocHostUIHandler2_ie)), false);
        auto *n_sp   = hold_raw(static_cast<IServiceProvider_ie *>(qi_site(IID_IServiceProvider_ie)), false);

        HWND parent_hwnd = nullptr;
        if (n_ips && tt_probe_com_iface(n_ips->ptr, 4, true)) {
            tt::AppCall app;
            n_ips->ptr->GetWindow(&parent_hwnd);
        }

        bool off = false, sil = false;
        if (n_amb) {
            bool b = false;
            if (query_ambient(n_amb->ptr, DISPID_AMBIENT_OFFLINEIFNOTCONN_ie, false, &b)) off = b;
            if (query_ambient(n_amb->ptr, DISPID_AMBIENT_SILENT_ie, false, &b)) sil = b;
        }

        ensure_hwnd_off_lock(parent_hwnd);

        /* Swap state under lock; transfer ownership out of refs and move old refs into refs so off-lock drops are unwind-safe. */
        auto adopt_node = [&](auto *node) {
            using NodeT = std::remove_pointer_t<decltype(node)>;
            using ElemT = std::remove_pointer_t<decltype(node->ptr)>;
            if (node) refs.give(node);
            return SharedGuest<ElemT>(static_cast<NodeT *>(node));
        };
        SharedGuest<IOleClientSite_ie> o1, o1s;
        SharedGuest<IOleContainer_ie> o2;
        SharedGuest<IOleCommandTarget_ie> o3;
        SharedGuest<IOleInPlaceSite_ie> o4;
        SharedGuest<IOleInPlaceSiteEx_ie> o5;
        SharedGuest<IOleControlSite_ie> o8;
        SharedGuest<IDocHostUIHandler_ie> o9;
        SharedGuest<IDocHostUIHandler2_ie> o10;
        SharedGuest<IServiceProvider_ie> o11;
        SharedGuest<IDispatch_ie> o12;
        bool inc_net = false;
        {
            tt::SysvScopedLock lk(mu_);
            o1 = std::move(site_); site_ = adopt_node(n_site);
            o1s = std::move(saved_site_); /* Never hold an extra strong ref in saved_site_ while attached */
            if (!had_site || is_restore) {
                o2 = std::move(container_); container_ = adopt_node(n_cont);
                o3 = std::move(container_olecmd_); container_olecmd_ = adopt_node(n_ct);
            }
            o4 = std::move(inplace_site_); inplace_site_ = adopt_node(n_ips);
            o5 = std::move(inplace_site_ex_); inplace_site_ex_ = adopt_node(n_ipex);
            o8 = std::move(control_site_); control_site_ = adopt_node(n_cs);
            o9 = std::move(host_ui_); host_ui_ = adopt_node(n_hui);
            o10 = std::move(host_ui2_); host_ui2_ = adopt_node(n_hui2);
            o11 = std::move(host_sp_); host_sp_ = adopt_node(n_sp);
            o12 = std::move(host_ambient_); host_ambient_ = adopt_node(n_amb);
            offline_ = off;
            silent_ = sil;
            ever_sited_ = true;
            persist_dirty_ = true;
            if (!has_net_session_) { has_net_session_ = true; inc_net = true; }
        }
        (void)take_guest(refs, o1); (void)take_guest(refs, o1s); (void)take_guest(refs, o2);
        (void)take_guest(refs, o3); (void)take_guest(refs, o4); (void)take_guest(refs, o5);
        (void)take_guest(refs, o8); (void)take_guest(refs, o9); (void)take_guest(refs, o10);
        (void)take_guest(refs, o11); (void)take_guest(refs, o12);
        if (inc_net) tt_ieframe_net_session_count(1);
        return S_OK;
    }

    HRESULT deactivate_ui()
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        SharedGuest<IOleInPlaceFrame_ie> fr;
        SharedGuest<IOleInPlaceUIWindow_ie> uiw;
        SharedGuest<IOleInPlaceSite_ie> ips;
        SharedGuest<IOleControlSite_ie> cs;
        {
            tt::SysvScopedLock lk(mu_);
            if (!ui_active_) return S_OK;
            ui_active_ = false;
            doc_ui_active_ = false;
            fr = frame_;
            uiw = ui_window_;
            ips = inplace_site_;
            cs = control_site_;
        }
        auto *fr_p = take_guest(refs, fr);
        auto *uiw_p = take_guest(refs, uiw);
        auto *ips_p = take_guest(refs, ips);
        auto *cs_p = take_guest(refs, cs);
        if (fr_p && tt_probe_com_iface(fr_p, 9, true)) { tt::AppCall app; fr_p->SetActiveObject(nullptr, nullptr); }
        if (uiw_p && tt_probe_com_iface(uiw_p, 9, true)) { tt::AppCall app; uiw_p->SetActiveObject(nullptr, nullptr); }
        if (ips_p && tt_probe_com_iface(ips_p, 11, true)) { tt::AppCall app; ips_p->OnUIDeactivate(FALSE); }
        if (cs_p && tt_probe_com_iface(cs_p, 9, true)) { tt::AppCall app; cs_p->OnFocus(FALSE); }
        return S_OK;
    }

    HRESULT deactivate_inplace()
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        deactivate_ui();
        tt::CallRefs refs;
        SharedGuest<IOleInPlaceSite_ie> ips;
        SharedGuest<IOleInPlaceFrame_ie> drop_fr;
        SharedGuest<IOleInPlaceUIWindow_ie> drop_uiw;
        {
            tt::SysvScopedLock lk(mu_);
            if (!inplace_active_) return S_OK;
            inplace_active_ = false;
            ips = inplace_site_;
            drop_fr = std::move(frame_);
            drop_uiw = std::move(ui_window_);
        }
        auto *ips_p = take_guest(refs, ips);
        (void)take_guest(refs, drop_fr);
        (void)take_guest(refs, drop_uiw);
        if (ips_p && tt_probe_com_iface(ips_p, 12, true)) { tt::AppCall app; ips_p->OnInPlaceDeactivate(); }
        return S_OK;
    }

    HRESULT activate_inplace()
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        SharedGuest<IOleClientSite_ie> cs;
        SharedGuest<IOleInPlaceSite_ie> ips;
        HWND h = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (inplace_active_) return S_OK;
            cs = site_;
            ips = inplace_site_;
            h = hwnd_;
        }
        auto *cs_p = take_guest(refs, cs);
        auto *ips_p = take_guest(refs, ips);
        if (!cs_p || !ips_p) return S_OK;

        HRESULT hr = S_OK;
        if (tt_probe_com_iface(ips_p, 6, true)) { tt::AppCall app; hr = ips_p->CanInPlaceActivate(); }
        if (hr != S_OK) return E_FAIL;

        HWND parent = nullptr;
        if (tt_probe_com_iface(ips_p, 4, true)) { tt::AppCall app; ips_p->GetWindow(&parent); }
        if (tt_probe_com_iface(ips_p, 7, true)) { tt::AppCall app; ips_p->OnInPlaceActivate(); }

        IOleInPlaceFrame_ie *raw_fr = nullptr;
        IOleInPlaceUIWindow_ie *raw_uiw = nullptr;
        RECT_ie pos{}, clip{};
        OIFI_ie fi{};
        fi.cb = sizeof(fi);
        if (tt_probe_com_iface(ips_p, 9, true)) {
            tt::AppCall app;
            ips_p->GetWindowContext(&raw_fr, &raw_uiw, &pos, &clip, &fi);
        }
        auto *n_fr = raw_fr ? tt::ComBoxNode<IOleInPlaceFrame_ie>::adopt(raw_fr) : nullptr;
        if (n_fr) refs.hold(n_fr, drop_guest_box<IOleInPlaceFrame_ie>);
        auto *n_uiw = raw_uiw ? tt::ComBoxNode<IOleInPlaceUIWindow_ie>::adopt(raw_uiw) : nullptr;
        if (n_uiw) refs.hold(n_uiw, drop_guest_box<IOleInPlaceUIWindow_ie>);

        if (tt_probe_com_iface(cs_p, 7, true)) { tt::AppCall app; cs_p->ShowObject(); }
        if (tt_probe_com_iface(cs_p, 6, true)) {
            IOleContainer_ie *tmpc = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = cs_p->GetContainer(&tmpc); }
            if (SUCCEEDED(chr) && tmpc) safe_release(tmpc);
        }
        if (n_fr && tt_probe_com_iface(n_fr->ptr, 4, true)) {
            HWND fhw = nullptr;
            tt::AppCall app;
            n_fr->ptr->GetWindow(&fhw);
        }
        if (h) {
            typedef BOOL (WINAPI *swp_fn)(HWND, HWND, int, int, int, int, UINT);
            static void *swp_s;
            auto swp = ie_fn<swp_fn>(&swp_s, "user32", "SetWindowPos");
            if (swp) swp(h, nullptr, pos.left, pos.top, pos.right - pos.left, pos.bottom - pos.top, 0x0054u);
        }
        SharedGuest<IOleInPlaceFrame_ie> old_fr;
        SharedGuest<IOleInPlaceUIWindow_ie> old_uiw;
        {
            tt::SysvScopedLock lk(mu_);
            if (n_fr) refs.give(n_fr);
            if (n_uiw) refs.give(n_uiw);
            old_fr = std::move(frame_); frame_ = SharedGuest<IOleInPlaceFrame_ie>(n_fr);
            old_uiw = std::move(ui_window_); ui_window_ = SharedGuest<IOleInPlaceUIWindow_ie>(n_uiw);
            pos_rect_ = pos;
            inplace_active_ = true;
        }
        (void)take_guest(refs, old_fr);
        (void)take_guest(refs, old_uiw);
        return S_OK;
    }

    HRESULT activate_ui()
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        HRESULT hr = activate_inplace();
        if (FAILED(hr)) return hr;
        tt::CallRefs refs;
        SharedGuest<IOleInPlaceSite_ie> ips;
        SharedGuest<IOleInPlaceFrame_ie> fr;
        SharedGuest<IOleInPlaceUIWindow_ie> uiw;
        SharedGuest<IOleControlSite_ie> ctrl;
        HWND h = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (ui_active_) return S_OK;
            ui_active_ = true;
            ips = inplace_site_;
            fr = frame_;
            uiw = ui_window_;
            ctrl = control_site_;
            h = hwnd_;
        }
        auto *ips_p = take_guest(refs, ips);
        auto *fr_p = take_guest(refs, fr);
        auto *uiw_p = take_guest(refs, uiw);
        auto *ctrl_p = take_guest(refs, ctrl);
        static const WCHAR kItem[] = { 'i','t','e','m',0 };
        WCHAR *gitem = nullptr;
        if (fr_p || uiw_p) {
            gitem = static_cast<WCHAR *>(tt_heap_alloc(sizeof kItem, false));
            if (!gitem) { tt::SysvScopedLock lk(mu_); ui_active_ = false; return E_OUTOFMEMORY; }
            memcpy(gitem, kItem, sizeof kItem);
            refs.hold(gitem, tt_heap_free);
        }
        if (ips_p && tt_probe_com_iface(ips_p, 8, true)) { tt::AppCall app; ips_p->OnUIActivate(); }
        if (fr_p && tt_probe_com_iface(fr_p, 9, true)) { tt::AppCall app; fr_p->SetActiveObject(&inplace_active_obj_, gitem); }
        if (uiw_p && tt_probe_com_iface(uiw_p, 9, true)) { tt::AppCall app; uiw_p->SetActiveObject(&inplace_active_obj_, gitem); }
        if (fr_p && tt_probe_com_iface(fr_p, 11, true)) { tt::AppCall app; fr_p->SetMenu(nullptr, nullptr, h); }
        if (ctrl_p && tt_probe_com_iface(ctrl_p, 9, true)) { tt::AppCall app; ctrl_p->OnFocus(TRUE); }
        return S_OK;
    }

    HRESULT ole_do_verb(LONG iVerb, MSG_ie *, IOleClientSite_ie *, LONG, HWND, const RECT_ie *)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        if (iVerb == OLEIVERB_HIDE_ie) {
            tt::CallRefs refs;
            SharedGuest<IOleClientSite_ie> restore;
            {
                tt::SysvScopedLock lk(mu_);
                if (!site_ && saved_site_) restore = std::move(saved_site_);
            }
            auto *rp = take_guest(refs, restore);
            if (rp) set_client_site(rp, true, false);
            deactivate_inplace();
            HWND h = nullptr;
            { tt::SysvScopedLock lk(mu_); h = hwnd_; }
            if (h) {
                typedef BOOL (WINAPI *sw_fn)(HWND, int);
                static void *sw_s;
                auto sw = ie_fn<sw_fn>(&sw_s, "user32", "ShowWindow");
                if (sw) sw(h, 0 /* SW_HIDE */);
            }
            return S_OK;
        }
        if (iVerb == OLEIVERB_INPLACEACTIVATE_ie) return activate_inplace();
        if (iVerb == OLEIVERB_SHOW_ie || iVerb == OLEIVERB_UIACTIVATE_ie || iVerb == OLEIVERB_PRIMARY_ie)
            return activate_ui();
        return S_OK;
    }

    HRESULT ole_close(DWORD)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        deactivate_inplace();
        tt::CallRefs refs;
        bool stop_initial = false;
        SharedGuest<IOleCommandTarget_ie> ct;
        std::shared_ptr<NavFetchJob> old_fetch;
        {
            tt::SysvScopedLock lk(mu_);
            stop_initial = has_doc_ && !doc_loaded_;
            nav_pending_ = false;
            nav_seq_++;
            old_fetch = std::move(active_fetch_);
            ct = container_olecmd_;
        }
        auto *ct_p = take_guest(refs, ct);
        cancel_fetch_job(old_fetch);
        if (stop_initial) {
            fire_command_state(CSC_NAVIGATEBACK_ie, false);
            fire_command_state(CSC_NAVIGATEFORWARD_ie, false);
            fire_command_state(CSC_UPDATECOMMANDS_ie, false);
            if (ct_p) fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0);
        }

        /* Now clear has_doc_ and move site_ -> saved_site_ (zero extra refs) for DoVerb(HIDE). */
        SharedGuest<IOleClientSite_ie> old_saved;
        {
            tt::SysvScopedLock lk(mu_);
            has_doc_ = false;
            if (site_) {
                old_saved = std::move(saved_site_);
                saved_site_ = std::move(site_);
            }
        }
        (void)take_guest(refs, old_saved);

        /* Detach remaining site interfaces while keeping saved_site_ for DoVerb(HIDE). */
        set_client_site(nullptr, false, true);

        std::vector<SharedGuest<IAdviseSink_ie>> advs;
        {
            tt::SysvScopedLock lk(mu_);
            if (tt::try_vec_grow(advs, ole_advises_.size()))
                for (const auto &kv : ole_advises_) advs.push_back(kv.second);
        }
        if (!advs.empty()) {
            IAdviseSink_ie *stack_a[8];
            IAdviseSink_ie **arr = stack_a;
            size_t n = advs.size();
            if (n > 8) {
                arr = static_cast<IAdviseSink_ie **>(malloc(n * sizeof(IAdviseSink_ie *)));
                if (arr) refs.hold(arr, free);
                else n = 0;
            }
            for (size_t i = 0; i < n; i++) arr[i] = take_guest(refs, advs[i]);
            for (size_t i = 0; i < n; i++) {
                IAdviseSink_ie *a = arr[i];
                if (a && tt_probe_com_iface(a, 8, true)) {
                    tt::AppCall app;
                    a->OnClose();
                }
            }
        }
        return S_OK;
    }

    /* ---- Navigation engine ---- */

    static std::u16string normalize_nav_url(const std::u16string &raw, bool &is_file, bool &is_http)
    {
        is_file = starts_with_ci(raw, "file://");
        is_http = starts_with_ci(raw, "http://") || starts_with_ci(raw, "https://");
        if (is_file) return raw.substr(7);
        return raw;
    }

    struct GoUndo {
        WebBrowserImpl *wb;
        uint32_t seq;
        int prev_pos;
        bool restore_ever_back;
        bool prev_ever_back;
        GoUndo *next_retired = nullptr;
    };
    static inline GoUndo *g_wb_go_retired_ = nullptr;
    static void wb_drain_retired_go(void)
    {
        if (__builtin_expect(!__atomic_load_n(&g_wb_go_retired_, __ATOMIC_ACQUIRE), 1)) return;
        if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
            tt_retire_drain_mark(&g_wb_go_drain_hook_);
            return;
        }
        tt::UnwindUndo repush(nullptr, [](void *p) {
            auto *rem = static_cast<GoUndo *>(p);
            if (!rem) return;
            GoUndo *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            GoUndo *h = __atomic_load_n(&g_wb_go_retired_, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&g_wb_go_retired_, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&g_wb_go_drain_hook_);
        }, /*at_end=*/true);
        GoUndo *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&g_wb_go_retired_, (GoUndo *)nullptr, __ATOMIC_ACQ_REL);
            repush.held(list);
        }
        while (list) {
            GoUndo *cur = list;
            {
                tt::NoStop ns;
                list = cur->next_retired;
                cur->next_retired = nullptr;
                repush.held(list);
            }
            delete cur;
        }
        repush.end();
    }
    static inline tt_retire_drain_hook g_wb_go_drain_hook_ = { wb_drain_retired_go, nullptr, 0u, 0u };
    static void wb_retire_go_undo(GoUndo *u)
    {
        GoUndo *h = __atomic_load_n(&g_wb_go_retired_, __ATOMIC_RELAXED);
        do { u->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_wb_go_retired_, &h, u, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_wb_go_drain_hook_);
    }
    static void wb_go_undo_cb(void *p)
    {
        auto *u = static_cast<GoUndo *>(p);
        if (!u) return;
        {
            tt::PlainLock lk(u->wb->mu_);
            if (u->wb->nav_seq_ == u->seq) {
                u->wb->nav_pending_ = false;
                u->wb->history_pos_ = u->prev_pos;
                if (u->restore_ever_back) u->wb->ever_went_back_ = u->prev_ever_back;
            }
        }
        wb_retire_go_undo(u);
    }

    HRESULT start_navigate(const std::u16string &raw_url)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::Box<std::u16string> url_box;
        if (!url_box) return E_OUTOFMEMORY;
        std::u16string &url = *url_box;
        bool is_file = false, is_http = false;
        url = normalize_nav_url(raw_url, is_file, is_http);

        /* Ensure a hidden message window exists off-lock (even for headless WebBrowser). */
        HWND h = ensure_hwnd_off_lock(nullptr);

        tt::CallRefs refs;
        bool first = false;
        uint32_t seq = 0;
        SharedGuest<IDispatch_ie> amb;
        SharedGuest<IOleCommandTarget_ie> ct;
        SharedGuest<IOleInPlaceFrame_ie> fr;
        SharedGuest<IDocHostUIHandler_ie> hui;
        SharedGuest<IDocHostUIHandler2_ie> hui2;
        tt::UnwindUndo nav_undo((void *)nullptr, [](void *p) {
            auto *self = static_cast<WebBrowserImpl *>(p);
            if (!self) return;
            tt::PlainLock lk(self->mu_);
            self->busy_ = false;
            self->nav_pending_ = false;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(mu_);
            has_doc_ = true;
            first = is_first_load_;
            ready_state_ = READYSTATE_LOADING_ie;
            busy_ = false;
            nav_pending_ = true;
            seq = ++nav_seq_;
            pending_url_ = url;
            pending_flags_ = (is_http ? NAV_FL_HTTP : 0) | (is_file ? NAV_FL_FILE : 0) |
                             (first ? 0 : NAV_FL_EXPECT_BEFORE_NAV);
            amb = host_ambient_;
            ct = container_olecmd_;
            fr = frame_;
            hui = host_ui_;
            hui2 = host_ui2_;
            nav_undo.held(static_cast<void *>(this));
        }
        auto *amb_p = take_guest(refs, amb);
        auto *ct_p = take_guest(refs, ct);
        auto *fr_p = take_guest(refs, fr);
        auto *hui_p = take_guest(refs, hui);
        auto *hui2_p = take_guest(refs, hui2);

        if (is_ie_) {
            bool cancel = false;
            fire_before_navigate2(url, 0, {}, cancel);
            if (cancel) { tt::SysvScopedLock lk(mu_); nav_pending_ = false; nav_undo.end(); return S_OK; }
            nav_undo.end();
            post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
            return S_OK;
        }

        if (first) {
            query_ambient(amb_p, DISPID_AMBIENT_USERMODE_ie, true, nullptr);
            fire_bstr_event(DISPID_PROPERTYCHANGE_ie, u"");
            bool cancel = false;
            fire_before_navigate2(url, 0, {}, cancel);
            if (cancel) {
                tt::SysvScopedLock lk(mu_);
                nav_pending_ = false;
                nav_undo.end();
                return S_OK;
            }
            { tt::SysvScopedLock lk(mu_); busy_ = true; }
            fire_event(DISPID_DOWNLOADBEGIN_ie, nullptr, 0);
            if (ct_p) exec_container_i4(ct_p, OLECMDID_SETDOWNLOADSTATE_ie, 0, 1);
            tt::UnwindUndo modeless_undo(nullptr, [](void *p) {
                auto *f = static_cast<IOleInPlaceFrame_ie *>(p);
                if (f && tt_probe_com_iface(f, 14, true)) { tt::AppCall app; f->EnableModeless(TRUE); }
            });
            if (fr_p && tt_probe_com_iface(fr_p, 14, true)) {
                { tt::AppCall app; fr_p->EnableModeless(FALSE); }
                modeless_undo.held(fr_p);
            }
            fire_bstr_event(DISPID_STATUSTEXTCHANGE_ie, u"");
            if (fr_p && tt_probe_com_iface(fr_p, 13, true)) {
                if (WCHAR *gempty = static_cast<WCHAR *>(tt_heap_alloc(sizeof(WCHAR), true))) {
                    refs.hold(gempty, tt_heap_free);
                    { tt::AppCall app; fr_p->SetStatusText(gempty); }
                    refs.undo(gempty);
                }
            }
            call_get_host_info(hui_p);
            query_ambient(amb_p, DISPID_AMBIENT_DLCONTROL_ie, true, nullptr);
            query_ambient(amb_p, DISPID_AMBIENT_USERAGENT_ie, true, nullptr);
            query_ambient(amb_p, DISPID_AMBIENT_PALETTE_ie, true, nullptr);
            if (hui_p && tt_probe_com_iface(hui_p, 14, true)) {
                WCHAR *key = nullptr;
                HRESULT khr;
                { tt::AppCall app; khr = hui_p->GetOptionKeyPath(&key, 0); }
                if (SUCCEEDED(khr) && key) tt_CoTaskMemFree(key);
            }
            if (hui2_p && tt_probe_com_iface(hui2_p, 19, true)) {
                WCHAR *key = nullptr;
                HRESULT khr;
                { tt::AppCall app; khr = hui2_p->GetOverrideKeyPath(&key, 0); }
                if (SUCCEEDED(khr) && key) tt_CoTaskMemFree(key);
            }
            if (ct_p) {
                if (tt_probe_com_iface(ct_p, 4, true)) {
                    OLECMD_ie cmd{ OLECMDID_SETPROGRESSTEXT_ie, 0 };
                    tt::AppCall app;
                    ct_p->QueryStatus(nullptr, 1, &cmd, nullptr);
                }
                exec_container_i4(ct_p, OLECMDID_SETPROGRESSMAX_ie, OLECMDEXECOPT_DONTPROMPT_ie, 100);
                exec_container_i4(ct_p, OLECMDID_SETPROGRESSPOS_ie, OLECMDEXECOPT_DONTPROMPT_ie, 0);
            }
            {
                VAR_ie lock_v{};
                lock_v.vt = VT_I4;
                lock_v.i4 = 0;
                fire_event(DISPID_SETSECURELOCKICON_ie, &lock_v, 1);
            }
            {
                int16_t cancel_dl = VARIANT_FALSE_ie;
                VAR_ie a[2]{};
                a[0].vt = VT_BOOL | VT_BYREF; a[0].pbool = &cancel_dl;
                a[1].vt = VT_BOOL;            a[1].i2 = VARIANT_FALSE_ie;
                fire_event(DISPID_FILEDOWNLOAD_ie, a, 2);
            }
            fire_command_state(CSC_NAVIGATEBACK_ie, false);
            fire_command_state(CSC_NAVIGATEFORWARD_ie, false);
            { tt::SysvScopedLock lk(mu_); busy_ = false; }
            if (ct_p) exec_container_i4(ct_p, OLECMDID_SETDOWNLOADSTATE_ie, 0, 0);
            modeless_undo.end();
            if (fr_p && tt_probe_com_iface(fr_p, 14, true)) { tt::AppCall app; fr_p->EnableModeless(TRUE); }
            if (!ct_p) fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0);
            if (is_file) fire_progress(0, 100);
        }

        nav_undo.end();
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }

    HRESULT navigate_from_put_href(const std::u16string &raw_url)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        struct PutHrefStrings { std::u16string url, prev_url, hdr; };
        tt::Box<PutHrefStrings> st;
        if (!st) return E_OUTOFMEMORY;
        std::u16string &url = st->url;
        std::u16string &prev_url = st->prev_url;
        std::u16string &hdr = st->hdr;
        bool is_file = false, is_http = false;
        url = normalize_nav_url(raw_url, is_file, is_http);
        HWND h = ensure_hwnd_off_lock(nullptr);
        tt::CallRefs refs;
        SharedGuest<IDocHostUIHandler_ie> hui;
        uint32_t seq = 0;
        tt::UnwindUndo nav_undo((void *)nullptr, [](void *p) {
            auto *self = static_cast<WebBrowserImpl *>(p);
            if (!self) return;
            tt::PlainLock lk(self->mu_);
            self->nav_pending_ = false;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(mu_);
            prev_url = current_url_;
            hui = host_ui_;
            is_first_load_ = false;
            nav_pending_ = true;
            seq = ++nav_seq_;
            pending_url_ = url;
            pending_flags_ = NAV_FL_FROM_PUT_HREF | (is_http ? NAV_FL_HTTP : 0);
            nav_undo.held(static_cast<void *>(this));
        }
        auto *hui_p = take_guest(refs, hui);
        if (hui_p && tt_probe_com_iface(hui_p, 17, true)) {
            size_t ubytes = (url.size() + 1) * sizeof(WCHAR);
            if (WCHAR *gurl = static_cast<WCHAR *>(tt_heap_alloc(ubytes, false))) {
                memcpy(gurl, url.c_str(), ubytes);
                refs.hold(gurl, tt_heap_free);
                WCHAR *out_u = nullptr;
                HRESULT thr;
                { tt::AppCall app; thr = hui_p->TranslateUrl(0, gurl, &out_u); }
                refs.undo(gurl);
                if (thr == S_OK && out_u) {
                    std::u16string t;
                    if (read_guest_wstr(out_u, t) && !t.empty()) {
                        url = t;
                        tt::SysvScopedLock lk(mu_);
                        pending_url_ = url;
                    }
                    tt_CoTaskMemFree(out_u);
                }
            }
        }
        if (starts_with_ci(prev_url, "http://") || starts_with_ci(prev_url, "https://"))
            hdr = u"Referer: " + prev_url + u"\r\n";
        bool cancel = false;
        fire_before_navigate2(url, 0x40, hdr, cancel);
        fire_bstr_event(DISPID_PROPERTYCHANGE_ie, u"");
        if (cancel) {
            tt::SysvScopedLock lk(mu_);
            nav_pending_ = false;
            nav_undo.end();
            return S_OK;
        }
        nav_undo.end();
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }

    static DWORD WINAPI nav_fetch_thread(void *arg)
    {
        std::shared_ptr<NavFetchJob> job;
        {
            auto *holder = static_cast<std::shared_ptr<NavFetchJob> *>(arg);
            job = std::move(*holder);
            delete holder;
        }
        if (!job) return 0;
        if (job->need_http) {
            job->ok = fetch_http_url_job(job);
        } else {
            job->page = read_page_file(job->url);
            job->ok = true;
        }
        __atomic_store_n(&job->done, 1, __ATOMIC_RELEASE);
        if (!__atomic_load_n(&job->cancelled, __ATOMIC_ACQUIRE) && job->hwnd) {
            post_wb_msg(job->hwnd, WM_WB_FETCH_DONE, (WPARAM)job->seq, 0);
        }
        return 0;
    }

    /* a finished navigation's page; one without content (about:blank) keeps what the program has written since it began */
    void show_navigated(uint32_t seq, DWORD flags, const std::u16string &url, std::u16string page, bool fetched)
    {
        if (starts_with_ci(url, "javascript:") || starts_with_ci(url, "vbscript:") || starts_with_ci(url, "mailto:")) return;   /* these open no page */
        const size_t drive = !url.empty() && url[0] == u'/';
        if (!fetched && url.size() > drive + 1 && url[drive + 1] == u':') page = read_page_file(url);
        else if (!(flags & NAV_FL_HTTP) && (flags & NAV_FL_REFRESH)) return;
        {
            tt::SysvScopedLock lk(mu_);
            if (page.empty() && !(flags & NAV_FL_HTTP) && page_seq_ == seq) return;
            set_page_locked(std::move(page));
        }
        repaint();
    }

    void finish_navigation_on_ui(uint32_t seq, DWORD flags, bool first, bool ie_mode,
                                 const std::u16string &url, bool fetch_ok,
                                 const std::u16string &title, std::u16string page, bool fetched)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        SharedGuest<IOleCommandTarget_ie> ct;
        SharedGuest<IOleInPlaceFrame_ie> fr;
        SharedGuest<IDocHostUIHandler_ie> hui;
        HWND h = nullptr;
        bool back_en = false, fwd_en = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (seq != nav_seq_) return;
            ct = container_olecmd_;
            fr = frame_;
            hui = host_ui_;
            h = hwnd_;
        }
        auto *ct_p = take_guest(refs, ct);
        auto *fr_p = take_guest(refs, fr);
        auto *hui_p = take_guest(refs, hui);

        tt::UnwindUndo busy_undo(static_cast<void *>(this), [](void *p) {
            auto *self = static_cast<WebBrowserImpl *>(p);
            if (!self) return;
            tt::PlainLock lk(self->mu_);
            self->busy_ = false;
            self->ready_state_ = READYSTATE_COMPLETE_ie;
        }, /*at_end=*/true);

        if (ie_mode) {
            bool errored = (flags & NAV_FL_HTTP) && !fetch_ok;
            {
                tt::Box<std::u16string> eff_box;
                if (!eff_box) { busy_undo.end(); return; }
                *eff_box = errored ? (u"res://ieframe.dll/dnserrordiagoff.htm#" + url) : url;
                std::u16string cur_u, loc_u;
                const std::u16string &loc_src = title.empty() ? url : title;
                bool ok_c = tt::try_str_reserve(cur_u, url.size()) && tt::try_str_reserve(loc_u, loc_src.size());
                if (ok_c) { cur_u = url; loc_u = loc_src; }
                show_navigated(seq, flags, url, std::move(page), fetched);
                tt::SysvScopedLock lk(mu_);
                if (seq != nav_seq_) { busy_undo.end(); return; }
                if (ok_c) { current_url_ = std::move(cur_u); location_name_ = std::move(loc_u); }
                effective_href_ = std::move(*eff_box);
                doc_loaded_ = true;
                is_first_load_ = false;
            }
            if (errored) fire_navigate_error(url, (LONG)0x800C0005u);
            { tt::SysvScopedLock lk(mu_); ready_state_ = READYSTATE_LOADING_ie; busy_ = true; }
            fire_nav_url_event(DISPID_NAVIGATECOMPLETE2_ie, url);
            { tt::SysvScopedLock lk(mu_); ready_state_ = READYSTATE_COMPLETE_ie; busy_ = false; busy_undo.end(); }
            fire_nav_url_event(DISPID_DOCUMENTCOMPLETE_ie, url);
            return;
        }

        std::u16string hist_u, cur_u, eff_u, loc_u;
        const std::u16string &loc_src = title.empty() ? url : title;
        bool ok_hist = tt::try_str_reserve(hist_u, url.size());
        if (ok_hist) hist_u = url;
        bool ok_strs = tt::try_str_reserve(cur_u, url.size()) &&
                       tt::try_str_reserve(eff_u, url.size()) &&
                       tt::try_str_reserve(loc_u, loc_src.size());
        if (ok_strs) { cur_u = url; eff_u = url; loc_u = loc_src; }

        show_navigated(seq, flags, url, std::move(page), fetched);

        {
            tt::SysvScopedLock lk(mu_);
            if (seq != nav_seq_) { busy_undo.end(); return; }
            if (!(flags & (NAV_FL_REFRESH | NAV_FL_FROM_GOBACK | NAV_FL_FROM_GOFORWARD))) {
                if (history_.empty() || history_[history_pos_] != url) {
                    if (history_pos_ + 1 < (int)history_.size())
                        history_.resize((size_t)(history_pos_ + 1));
                    if (ok_hist && tt::try_vec_grow(history_, history_.size() + 1)) {
                        history_.push_back(std::move(hist_u));
                        history_pos_ = (int)history_.size() - 1;
                    }
                }
            }
            back_en = (history_pos_ > 0) &&
                      (starts_with_ci(history_[(size_t)(history_pos_ - 1)], "http://") ||
                       starts_with_ci(history_[(size_t)(history_pos_ - 1)], "https://"));
            fwd_en = (history_pos_ >= 0 && history_pos_ + 1 < (int)history_.size());
            if (ok_strs) {
                current_url_ = std::move(cur_u);
                effective_href_ = std::move(eff_u);
                location_name_ = std::move(loc_u);
            }
            doc_loaded_ = true;
            is_first_load_ = false;
            busy_ = true;
            ready_state_ = (flags & (NAV_FL_FROM_PUT_HREF | NAV_FL_FROM_GOBACK | NAV_FL_FROM_GOFORWARD))
                           ? READYSTATE_COMPLETE_ie : READYSTATE_LOADING_ie;
        }

        if (ct_p) {
            exec_container_i4(ct_p, OLECMDID_SETPROGRESSMAX_ie, OLECMDEXECOPT_DONTPROMPT_ie, 100);
            exec_container_i4(ct_p, OLECMDID_SETPROGRESSPOS_ie, OLECMDEXECOPT_DONTPROMPT_ie, 0);
            exec_container_i4(ct_p, OLECMDID_SETDOWNLOADSTATE_ie, OLECMDEXECOPT_DONTPROMPT_ie, 1);
        } else {
            fire_event(DISPID_DOWNLOADBEGIN_ie, nullptr, 0);
        }
        {
            VAR_ie lv{};
            lv.vt = VT_I4;
            lv.i4 = 0;
            fire_event(DISPID_SETSECURELOCKICON_ie, &lv, 1);
        }
        tt::UnwindUndo modeless_undo(nullptr, [](void *p) {
            auto *f = static_cast<IOleInPlaceFrame_ie *>(p);
            if (f && tt_probe_com_iface(f, 14, true)) { tt::AppCall app; f->EnableModeless(TRUE); }
        });
        if (first && fr_p && tt_probe_com_iface(fr_p, 14, true)) {
            { tt::AppCall app; fr_p->EnableModeless(FALSE); }
            modeless_undo.held(fr_p);
        }

        if (!(flags & NAV_FL_REFRESH)) {
            fire_command_state(CSC_NAVIGATEBACK_ie, back_en);
            fire_command_state(CSC_NAVIGATEFORWARD_ie, fwd_en);
        }
        fire_bstr_event(DISPID_STATUSTEXTCHANGE_ie, u"");
        if (fr_p && tt_probe_com_iface(fr_p, 13, true)) {
            if (WCHAR *gempty = static_cast<WCHAR *>(tt_heap_alloc(sizeof(WCHAR), true))) {
                refs.hold(gempty, tt_heap_free);
                { tt::AppCall app; fr_p->SetStatusText(gempty); }
                refs.undo(gempty);
            }
        }
        modeless_undo.end();
        if (first && fr_p && tt_probe_com_iface(fr_p, 14, true)) { tt::AppCall app; fr_p->EnableModeless(TRUE); }
        if (!first) call_get_host_info(hui_p);
        fire_bstr_event(DISPID_TITLECHANGE_ie, title.empty() ? url : title);
        if (!(flags & NAV_FL_REFRESH)) fire_nav_url_event(DISPID_NAVIGATECOMPLETE2_ie, url);
        if (first && hui_p && tt_probe_com_iface(hui_p, 15, true)) {
            void *dt = nullptr;
            HRESULT dhr;
            { tt::AppCall app; dhr = hui_p->GetDropTarget(nullptr, &dt); }
            if (SUCCEEDED(dhr) && dt) safe_release(static_cast<tt::IUnknown *>(dt));
        }
        fire_progress(100, 100);
        if (ct_p) {
            exec_container_i4(ct_p, OLECMDID_SETDOWNLOADSTATE_ie, OLECMDEXECOPT_DONTPROMPT_ie, 0);
        } else {
            { tt::SysvScopedLock lk(mu_); busy_ = false; }
            fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0);
        }
        { tt::SysvScopedLock lk(mu_); ready_state_ = READYSTATE_COMPLETE_ie; busy_ = false; busy_undo.end(); }
        if (!(flags & NAV_FL_REFRESH)) fire_nav_url_event(DISPID_DOCUMENTCOMPLETE_ie, url);
        if (hui_p && tt_probe_com_iface(hui_p, 8, true)) { tt::AppCall app; hui_p->UpdateUI(); }
        if (ct_p) post_wb_msg(h, WM_WB_UPDATE_COMMANDS, (WPARAM)seq, 0);
    }

    void complete_navigation_async(uint32_t seq)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        tt::Box<std::u16string> url_box;
        if (!url_box) return;
        std::u16string &url = *url_box;
        DWORD flags = 0;
        bool first = false;
        bool ie_mode = false;
        SharedGuest<IDocHostUIHandler_ie> hui;
        HWND h = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (!nav_pending_ || seq != nav_seq_) return;
            nav_pending_ = false;
            url = pending_url_;
            flags = pending_flags_;
            first = is_first_load_;
            ie_mode = is_ie_;
            hui = host_ui_;
            h = hwnd_;
        }
        auto *hui_p = take_guest(refs, hui);

        if (!ie_mode && (flags & NAV_FL_EXPECT_BEFORE_NAV)) {
            fire_bstr_event(DISPID_PROPERTYCHANGE_ie, u"");
            if (hui_p && tt_probe_com_iface(hui_p, 17, true)) {
                size_t ubytes = (url.size() + 1) * sizeof(WCHAR);
                if (WCHAR *gurl = static_cast<WCHAR *>(tt_heap_alloc(ubytes, false))) {
                    memcpy(gurl, url.c_str(), ubytes);
                    refs.hold(gurl, tt_heap_free);
                    WCHAR *out_u = nullptr;
                    HRESULT thr;
                    { tt::AppCall app; thr = hui_p->TranslateUrl(0, gurl, &out_u); }
                    refs.undo(gurl);
                    if (SUCCEEDED(thr) && out_u) tt_CoTaskMemFree(out_u);
                }
            }
            bool cancel = false;
            fire_before_navigate2(url, 0x40, {}, cancel);
            if (cancel) return;
        }

        /* Cancel any prior in-flight fetch unconditionally (even for non-fetch targets like about:blank). */
        {
            std::shared_ptr<NavFetchJob> prev;
            {
                tt::SysvScopedLock lk(mu_);
                if (seq != nav_seq_) return;
                prev = std::move(active_fetch_);
            }
            cancel_fetch_job(prev);
        }

        /* Win11 26100 (run3 q1440.browser.navigate.javascript_void): stays at about:blank with ReadyState=1 */
        if (is_javascript_void(url)) {
            tt::SysvScopedLock lk(mu_);
            if (seq == nav_seq_) {
                ready_state_ = READYSTATE_LOADING_ie;
                busy_ = false;
            }
            return;
        }

        const bool is_script = starts_with_ci(url, "javascript:") || starts_with_ci(url, "vbscript:") || starts_with_ci(url, "mailto:");
        const size_t drive = !url.empty() && url[0] == u'/';
        const bool need_http = (flags & NAV_FL_HTTP) != 0;
        const bool need_file = !need_http && !is_script && url.size() > drive + 1 && url[drive + 1] == u':';

        const std::u16string kEmpty;
        if ((need_http || need_file) && h) {
            tt::Box<std::shared_ptr<NavFetchJob>> job_box;
            auto *raw_job = job_box ? new (std::nothrow) NavFetchJob() : nullptr;
            if (!raw_job) {
                finish_navigation_on_ui(seq, flags, first, ie_mode, url, false, kEmpty, {}, true);
                return;
            }
            std::shared_ptr<NavFetchJob> &job = *job_box;
            job.reset(raw_job);
            job->hwnd = h;
            job->seq = seq;
            job->flags = flags;
            job->first = first;
            job->ie_mode = ie_mode;
            job->need_http = need_http;
            job->url = url;
            {
                std::shared_ptr<NavFetchJob> prev;
                {
                    tt::SysvScopedLock lk(mu_);
                    if (seq != nav_seq_) return;
                    prev = std::move(active_fetch_);
                    active_fetch_ = job;
                    busy_ = true;
                    ready_state_ = READYSTATE_LOADING_ie;
                }
                cancel_fetch_job(prev);
            }
            auto *arg = new (std::nothrow) std::shared_ptr<NavFetchJob>(job);
            DWORD err = 0;
            HANDLE th = arg ? tt_thread_create_internal(0, nav_fetch_thread, arg, 0, nullptr, &err) : nullptr;
            if (th) {
                if (tt_object *tobj = tt_handle_get(th, TT_OBJ_THREAD)) {
                    tt_handle_close_if(th, tobj);
                    tt_object_release(tobj);
                }
                return;
            }
            delete arg;
            {
                tt::SysvScopedLock lk(mu_);
                if (active_fetch_ == job) active_fetch_.reset();
            }
            /* Fallback if thread creation fails */
            bool ok = need_http ? fetch_http_url_job(job) : ((job->page = read_page_file(url)), true);
            finish_navigation_on_ui(seq, flags, first, ie_mode, url, ok, job->title, std::move(job->page), true);
            return;
        }

        finish_navigation_on_ui(seq, flags, first, ie_mode, url, true, kEmpty, {}, false);
    }

    void finish_fetch_async(uint32_t seq)
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::Box<std::shared_ptr<NavFetchJob>> job_box;
        if (!job_box) return;
        std::shared_ptr<NavFetchJob> &job = *job_box;
        {
            tt::SysvScopedLock lk(mu_);
            if (seq != nav_seq_ || !active_fetch_ || active_fetch_->seq != seq) return;
            if (!__atomic_load_n(&active_fetch_->done, __ATOMIC_ACQUIRE)) return;
            job = std::move(active_fetch_);
        }
        finish_navigation_on_ui(job->seq, job->flags, job->first, job->ie_mode, job->url,
                                job->ok, job->title, std::move(job->page), true);
    }

    void handle_update_commands_async()
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        auto *ct = snap_guest(refs, mu_, container_olecmd_);
        if (ct && tt_probe_com_iface(ct, 5, true)) {
            tt::AppCall app;
            ct->Exec(nullptr, OLECMDID_UPDATECOMMANDS_ie, OLECMDEXECOPT_DONTPROMPT_ie, nullptr, nullptr);
        }
    }

public:
    WebBrowserImpl(const GUID &clsid, int version)
        : clsid_(clsid), version_(version), is_ie_(version == 3),
          extent_(default_wb_extent_himetric()),
          visible_(version != 3),
          dochost_(this), location_(this), window_(this), doc_(this),
          hlink_frame_(this), target_frame_(this), target_frame2_(this),
          ole_obj_(this), inplace_obj_(this), inplace_active_obj_(this),
          ole_ctrl_(this), view_obj_(this, false), view_doc_(this, true), class_info_(this),
          cp_events2_(this, DIID_DWebBrowserEvents2_ie),
          cp_events_(this, DIID_DWebBrowserEvents_ie),
          cp_prop_(this, IID_IPropertyNotifySink_ie),
          cpc_(this), persist_stg_(this), persist_stm_(this, false), persist_doc_(this, true),
          data_obj_(this), ole_cmd_(this), sp_(this)
    {
        if (is_ie_) {
            has_doc_ = true;
            ensure_hwnd_off_lock(nullptr);
        }
    }

    ~WebBrowserImpl()
    {
        pthread_mutex_destroy(&mshtml_mu_);
        pthread_mutex_destroy(&mu_);
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WebBrowserImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy, false, true);
        HWND h = nullptr;
        bool dec_net = false;
        std::shared_ptr<NavFetchJob> old_fetch;
        {
            tt::SysvScopedLock lk(self->mu_);
            h = self->hwnd_;
            self->hwnd_ = nullptr;
            old_fetch = std::move(self->active_fetch_);
            if (self->has_net_session_) { self->has_net_session_ = false; dec_net = true; }
        }
        if (dec_net) tt_ieframe_net_session_count(2);
        cancel_fetch_job(old_fetch);
        old_fetch.reset();
        if (h) destroy_wb_window(h);
        auto drop_vec = [](auto &vec) {
            while (!vec.empty()) {
                auto *n = vec.back().second.detach();
                vec.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
        };
        auto drop_sg = [](auto &sg) {
            if (auto *n = sg.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
        };
        drop_vec(self->ole_advises_);
        drop_vec(self->event_sinks_);
        drop_vec(self->prop_sinks_);
        drop_sg(self->view_sink_);
        drop_sg(self->site_);
        drop_sg(self->saved_site_);
        drop_sg(self->container_);
        drop_sg(self->container_olecmd_);
        drop_sg(self->inplace_site_);
        drop_sg(self->inplace_site_ex_);
        drop_sg(self->frame_);
        drop_sg(self->ui_window_);
        drop_sg(self->control_site_);
        drop_sg(self->host_ui_);
        drop_sg(self->host_ui2_);
        drop_sg(self->host_sp_);
        drop_sg(self->host_ambient_);
        drop_sg(self->mshtml_loc_);
        drop_sg(self->mshtml_win_);
        drop_sg(self->mshtml_doc_);
        retry.end();
        delete self;
    }

    /* Aggregatable IUnknown helpers with CAS try_inner_addref() */
    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *inner_unknown() { return &inner_; }
    ULONG inner_addref() { return (ULONG)__atomic_add_fetch(&inner_refs_, 1, __ATOMIC_ACQ_REL); }
    bool try_inner_addref()
    {
        LONG cur = __atomic_load_n(&inner_refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&inner_refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG inner_release()
    {
        LONG r = __atomic_sub_fetch(&inner_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    [[gnu::noinline]] HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (tt::IUnknown *o = outer_) {
            if (!tt::com_outer_slot_ok(o, 0)) {
                if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
                return E_FAIL;
            }
            tt::AppCall app;
            return o->QueryInterface(iid, out);
        }
        return inner_qi(iid, out);
    }
    ULONG WINAPI AddRef() override
    {
        if (tt::IUnknown *o = outer_) {
            if (!tt::com_outer_slot_ok(o, 1)) return 0;
            tt::AppCall app;
            return o->AddRef();
        }
        return inner_addref();
    }
    ULONG WINAPI Release() override
    {
        if (tt::IUnknown *o = outer_) {
            if (!tt::com_outer_slot_ok(o, 2)) return 0;
            tt::AppCall app;
            return o->Release();
        }
        return inner_release();
    }

    /* false: for DefWindowProc too */
    bool on_wnd_message(HWND h, UINT msg, WPARAM wp, LRESULT *res)
    {
        switch (msg) {
        case WM_WB_NAVIGATE_COMPLETE: complete_navigation_async((uint32_t)wp); return true;
        case WM_WB_FETCH_DONE: finish_fetch_async((uint32_t)wp); return true;
        case WM_WB_UPDATE_COMMANDS: handle_update_commands_async(); return true;
        case 0x000F /* WM_PAINT */: paint_view(h); return true;
        case 0x0005 /* WM_SIZE */: tt_ui::invalidate(h); return false;
        case 0x0087 /* WM_GETDLGCODE */: *res = 0x0081; return true;   /* DLGC_WANTARROWS | DLGC_WANTCHARS */
        case 0x0201 /* WM_LBUTTONDOWN */: tt_ui::set_focus(h); return false;   /* for the keys and the wheel */
        default: return on_scroll_message(h, msg, wp);
        }
    }

    void on_hwnd_destroyed(HWND hwnd)
    {
        std::shared_ptr<NavFetchJob> old_fetch;
        {
            tt::SysvScopedLock lk(mu_);
            if (hwnd_ == hwnd) hwnd_ = nullptr;
            old_fetch = std::move(active_fetch_);
        }
        cancel_fetch_job(old_fetch);
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;

        void *iface = nullptr;
        if ((!outer_ && g == IID_IUnknown) || g == IID_IDispatch_ie ||
            g == IID_IWebBrowser_ie || g == IID_IWebBrowserApp_ie || g == IID_IWebBrowser2_ie ||
            (is_ie_ && g == orpc::IID_TitaniaInprocProxy)) {   /* iexplore.exe on Windows */
            iface = static_cast<IWebBrowser2_ie *>(this);
        } else if (g == IID_IHlinkFrame_ie) {
            iface = static_cast<IHlinkFrame_ie *>(&hlink_frame_);
        } else if (g == IID_ITargetFrame_ie) {
            iface = static_cast<ITargetFrame_ie *>(&target_frame_);
        } else if (g == IID_ITargetFrame2_ie) {
            iface = static_cast<ITargetFrame2_ie *>(&target_frame2_);
        } else if (g == IID_IOleObject_ie) {
            iface = static_cast<IOleObject_ie *>(&ole_obj_);
        } else if (g == IID_IOleWindow_ie || g == IID_IOleInPlaceObject_ie) {
            iface = static_cast<IOleInPlaceObject_ie *>(&inplace_obj_);
        } else if (g == IID_IOleInPlaceActiveObj_ie) {
            iface = static_cast<IOleInPlaceActiveObject_ie *>(&inplace_active_obj_);
        } else if (g == IID_IOleControl_ie) {
            iface = static_cast<IOleControl_ie *>(&ole_ctrl_);
        } else if (g == IID_IViewObject_ie || g == IID_IViewObject2_ie) {
            iface = static_cast<IViewObject2_ie *>(&view_obj_);
        } else if (g == IID_IProvideClassInfo_ie || g == IID_IProvideClassInfo2_ie) {
            iface = static_cast<IProvideClassInfo2_ie *>(&class_info_);
        } else if (g == IID_IConnectionPointCont_ie) {
            iface = static_cast<IConnectionPointContainer_ie *>(&cpc_);
        } else if (g == IID_IPersist_ie || g == IID_IPersistStorage_ie) {
            iface = static_cast<IPersistStorage_ie *>(&persist_stg_);
        } else if (g == IID_IPersistStreamInit_ie) {
            iface = static_cast<IPersistStreamInit_ie *>(&persist_stm_);
        } else if (g == IID_IDataObject_ie) {
            iface = static_cast<IDataObject_ie *>(&data_obj_);
        } else if (g == IID_IOleCommandTarget_ie) {
            iface = static_cast<IOleCommandTarget_ie *>(&ole_cmd_);
        } else if (g == IID_IServiceProvider_ie) {
            iface = static_cast<IServiceProvider_ie *>(&sp_);
        } else {
            return E_NOINTERFACE;
        }
        if (outer_ && !tt::com_outer_slot_ok(outer_, 1)) return E_FAIL;
        AddRef();
        *out = iface;
        return S_OK;
    }

    /* ---- IDispatch ---- */
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override { if (!pct || !tt_mem_writable(pct, sizeof(*pct))) return E_POINTER; *pct = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, DWORD, LONG *ids) override { return tt::disp_get_ids(kWebBrowserTable, names, n, ids); }
    HRESULT WINAPI Invoke(LONG id, const GUID &, DWORD lcid, WORD flags, DISPPARAMS_ie *dp, VAR_ie *res, void *ei, UINT *ae) override
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        return tt::disp_invoke(kWebBrowserTable, static_cast<IWebBrowser2_ie *>(this), id, lcid, flags, reinterpret_cast<DISPPARAMS *>(dp),
                               reinterpret_cast<VARIANT *>(res), static_cast<EXCEPINFO *>(ei), ae);
    }

    /* ---- IWebBrowser ---- */
    HRESULT WINAPI GoBack() override
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        wb_drain_retired_go();
        tt::Box<std::u16string> target_box;
        if (!target_box) return E_OUTOFMEMORY;
        std::u16string &target = *target_box;
        bool back_en = false, fwd_en = false;
        int prev_pos = -1;
        bool prev_ever_back = false;
        HWND h = ensure_hwnd_off_lock(nullptr);
        auto *gu = new (std::nothrow) GoUndo{ this, 0, -1, true, false, nullptr };
        if (!gu) return E_OUTOFMEMORY;
        tt_retire_drain_register(&g_wb_go_drain_hook_);
        tt::UnwindUndo go_undo((void *)nullptr, wb_go_undo_cb, /*at_end=*/true);
        uint32_t seq = 0;
        bool ok = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (history_pos_ > 0) {
                prev_pos = history_pos_;
                prev_ever_back = ever_went_back_;
                history_pos_--;
                target = history_[(size_t)history_pos_];
                back_en = (history_pos_ > 0) &&
                          (starts_with_ci(history_[(size_t)(history_pos_ - 1)], "http://") ||
                           starts_with_ci(history_[(size_t)(history_pos_ - 1)], "https://"));
                fwd_en = ever_went_back_;
                ever_went_back_ = true;
                nav_pending_ = true;
                seq = ++nav_seq_;
                pending_url_ = target;
                pending_flags_ = NAV_FL_FROM_GOBACK |
                                 ((starts_with_ci(target, "http://") || starts_with_ci(target, "https://")) ? NAV_FL_HTTP : 0);
                gu->seq = seq;
                gu->prev_pos = prev_pos;
                gu->prev_ever_back = prev_ever_back;
                go_undo.held(gu);
                ok = true;
            }
        }
        if (!ok) { delete gu; return E_FAIL; }
        bool cancel = false;
        fire_before_navigate2(target, 0x40, {}, cancel);
        if (cancel) {
            {
                tt::SysvScopedLock lk(mu_);
                if (nav_seq_ == seq) {
                    nav_pending_ = false;
                    history_pos_ = prev_pos;
                    ever_went_back_ = prev_ever_back;
                }
                go_undo.end();
            }
            delete gu;
            return S_OK;
        }
        fire_command_state(CSC_NAVIGATEBACK_ie, back_en);
        fire_command_state(CSC_NAVIGATEFORWARD_ie, fwd_en);
        fire_bstr_event(DISPID_PROPERTYCHANGE_ie, u"");
        {
            tt::NoStop ns;
            go_undo.end();
        }
        delete gu;
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }
    HRESULT WINAPI GoForward() override
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        wb_drain_retired_go();
        tt::Box<std::u16string> target_box;
        if (!target_box) return E_OUTOFMEMORY;
        std::u16string &target = *target_box;
        bool back_en = false, fwd_en = false;
        int prev_pos = -1;
        HWND h = ensure_hwnd_off_lock(nullptr);
        auto *gu = new (std::nothrow) GoUndo{ this, 0, -1, false, false, nullptr };
        if (!gu) return E_OUTOFMEMORY;
        tt_retire_drain_register(&g_wb_go_drain_hook_);
        tt::UnwindUndo go_undo((void *)nullptr, wb_go_undo_cb, /*at_end=*/true);
        uint32_t seq = 0;
        bool ok = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (history_pos_ >= 0 && history_pos_ + 1 < (int)history_.size()) {
                prev_pos = history_pos_;
                history_pos_++;
                target = history_[(size_t)history_pos_];
                back_en = (history_pos_ > 0) &&
                          (starts_with_ci(history_[(size_t)(history_pos_ - 1)], "http://") ||
                           starts_with_ci(history_[(size_t)(history_pos_ - 1)], "https://"));
                fwd_en = (history_pos_ + 1 < (int)history_.size());
                nav_pending_ = true;
                seq = ++nav_seq_;
                pending_url_ = target;
                pending_flags_ = NAV_FL_FROM_GOFORWARD |
                                 ((starts_with_ci(target, "http://") || starts_with_ci(target, "https://")) ? NAV_FL_HTTP : 0);
                gu->seq = seq;
                gu->prev_pos = prev_pos;
                go_undo.held(gu);
                ok = true;
            }
        }
        if (!ok) { delete gu; return E_FAIL; }
        bool cancel = false;
        fire_before_navigate2(target, 0x40, {}, cancel);
        if (cancel) {
            {
                tt::SysvScopedLock lk(mu_);
                if (nav_seq_ == seq) {
                    nav_pending_ = false;
                    history_pos_ = prev_pos;
                }
                go_undo.end();
            }
            delete gu;
            return S_OK;
        }
        fire_command_state(CSC_NAVIGATEBACK_ie, back_en);
        fire_command_state(CSC_NAVIGATEFORWARD_ie, fwd_en);
        {
            tt::NoStop ns;
            go_undo.end();
        }
        delete gu;
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }
    HRESULT WINAPI GoHome() override { return start_navigate(u"about:blank"); }
    HRESULT WINAPI GoSearch() override { return start_navigate(u"about:blank"); }
    HRESULT WINAPI Navigate(WCHAR *URL, VAR_ie *, VAR_ie *, VAR_ie *, VAR_ie *) override
    {
        if (!URL) return S_FALSE;
        tt::Box<std::u16string> u;
        if (!u) return E_OUTOFMEMORY;
        if (!read_guest_wstr(URL, *u)) return E_INVALIDARG;
        if (u->empty()) return S_FALSE;
        return start_navigate(*u);
    }
    HRESULT WINAPI Refresh() override
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        SharedGuest<IOleCommandTarget_ie> ct;
        HWND h = ensure_hwnd_off_lock(nullptr);
        uint32_t seq = 0;
        tt::UnwindUndo nav_undo((void *)nullptr, [](void *p) {
            auto *self = static_cast<WebBrowserImpl *>(p);
            if (!self) return;
            tt::PlainLock lk(self->mu_);
            self->nav_pending_ = false;
        }, /*at_end=*/true);
        {
            tt::SysvScopedLock lk(mu_);
            ct = container_olecmd_;
            nav_pending_ = true;
            seq = ++nav_seq_;
            pending_url_ = current_url_;
            pending_flags_ = NAV_FL_REFRESH |
                             ((starts_with_ci(current_url_, "http://") || starts_with_ci(current_url_, "https://")) ? NAV_FL_HTTP : 0);
            nav_undo.held(static_cast<void *>(this));
        }
        auto *ct_p = take_guest(refs, ct);
        if (ct_p && tt_probe_com_iface(ct_p, 5, true)) {
            tt::StackGuid g_cgid(CGID_DocHostCmdHandler_ie);
            if (g_cgid) {
                tt::AppCall app;
                ct_p->Exec(g_cgid.ptr(), 2300, 0, nullptr, nullptr);
            }
        }
        nav_undo.end();
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }
    HRESULT WINAPI Refresh2(VAR_ie *) override { return Refresh(); }
    HRESULT WINAPI Stop() override
    {
        std::shared_ptr<NavFetchJob> old_fetch;
        {
            tt::SysvScopedLock lk(mu_);
            if (!is_ie_ && !site_ && !has_doc_ && !nav_pending_ && !active_fetch_) return E_UNEXPECTED_ie;
            nav_pending_ = false;
            nav_seq_++;
            busy_ = false;
            old_fetch = std::move(active_fetch_);
        }
        cancel_fetch_job(old_fetch);
        return S_OK;
    }
    HRESULT WINAPI get_Application(IDispatch_ie **ppDisp) override
    {
        if (!tt_probe_out_ptr((void **)ppDisp)) return E_POINTER;
        AddRef();
        *ppDisp = static_cast<IDispatch_ie *>(this);
        return S_OK;
    }
    HRESULT WINAPI get_Parent(IDispatch_ie **ppDisp) override { return get_Application(ppDisp); }
    HRESULT WINAPI get_Container(IDispatch_ie **ppDisp) override
    {
        if (!tt_probe_out_ptr((void **)ppDisp)) return E_POINTER;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI get_Document(IDispatch_ie **ppDisp) override
    {
        if (!tt_probe_out_ptr((void **)ppDisp)) return E_POINTER;
        {
            tt::ScopedLock lk(mu_);
            if (!has_doc_) return S_FALSE;
        }
        AddRef();
        *ppDisp = static_cast<IHTMLDocument2_ie *>(&doc_);
        return S_OK;
    }
    HRESULT WINAPI get_TopLevelContainer(int16_t *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = is_ie_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie;
        return S_OK;
    }
    HRESULT WINAPI get_Type(WCHAR **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        return publish_bstr(p, alloc_bstr(u"HTML Document"));
    }
    HRESULT WINAPI get_Left(LONG *pl) override { if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER; *pl = tt::locked_copy(mu_, left_); return S_OK; }
    HRESULT WINAPI put_Left(LONG v) override { tt::ScopedLock lk(mu_); left_ = v; return S_OK; }
    HRESULT WINAPI get_Top(LONG *pl) override { if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER; *pl = tt::locked_copy(mu_, top_); return S_OK; }
    HRESULT WINAPI put_Top(LONG v) override { tt::ScopedLock lk(mu_); top_ = v; return S_OK; }
    HRESULT WINAPI get_Width(LONG *pl) override { if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER; *pl = tt::locked_copy(mu_, width_); return S_OK; }
    HRESULT WINAPI put_Width(LONG v) override { tt::ScopedLock lk(mu_); width_ = v; return S_OK; }
    HRESULT WINAPI get_Height(LONG *pl) override { if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER; *pl = tt::locked_copy(mu_, height_); return S_OK; }
    HRESULT WINAPI put_Height(LONG v) override { tt::ScopedLock lk(mu_); height_ = v; return S_OK; }
    HRESULT WINAPI get_LocationName(WCHAR **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock lk(mu_); s = location_name_; }
        return publish_bstr(p, alloc_bstr(s), s.empty() ? S_FALSE : S_OK);
    }
    HRESULT WINAPI get_LocationURL(WCHAR **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        std::u16string s;
        { tt::SysvScopedLock lk(mu_); s = current_url_; }
        return publish_bstr(p, alloc_bstr(s), s.empty() ? S_FALSE : S_OK);
    }
    HRESULT WINAPI get_Busy(int16_t *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        bool ok = false, busy = false;
        {
            tt::ScopedLock lk(mu_);
            ok = (is_ie_ || site_ || has_doc_);
            busy = busy_;
        }
        if (!ok) return E_FAIL;
        *p = busy ? VARIANT_TRUE_ie : VARIANT_FALSE_ie;
        return S_OK;
    }

    /* ---- IWebBrowserApp ---- */
    HRESULT WINAPI Quit() override
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        if (!is_ie_) return E_FAIL;
        fire_event(DISPID_ONQUIT_ie, nullptr, 0);
        HWND h = nullptr;
        { tt::SysvScopedLock lk(mu_); h = hwnd_; hwnd_ = nullptr; }
        if (h) destroy_wb_window(h);
        return S_OK;
    }
    HRESULT WINAPI ClientToWindow(int *, int *) override { return E_NOTIMPL; }
    HRESULT WINAPI PutProperty(WCHAR *prop, VAR_ie val) override
    {
        std::u16string k;
        if (!prop || !read_guest_wstr(prop, k)) return E_INVALIDARG;
        std::u16string v;
        if (val.vt == VT_BSTR && val.bstr) {
            bool oom = false;
            if (!tt_peek_guest_wstr(val.bstr, v, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        }
        std::string ku8;
        if (!tt_u16_to_utf8(k, ku8)) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = props_.find(ku8);
            if (it != props_.end()) {
                it->second = std::move(v);
            } else {
                if (!tt::try_hash_insert_probe(props_)) return E_OUTOFMEMORY;
                props_.emplace(std::move(ku8), std::move(v));
            }
        }
        fire_bstr_event(DISPID_PROPERTYCHANGE_ie, k);
        return S_OK;
    }
    HRESULT WINAPI GetProperty(WCHAR *prop, VAR_ie *out) override
    {
        if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        std::u16string k;
        if (!prop || !read_guest_wstr(prop, k)) return E_INVALIDARG;
        std::string ku8;
        if (!tt_u16_to_utf8(k, ku8)) return E_OUTOFMEMORY;
        std::u16string found_val;
        bool found = false;
        {
            tt::SysvScopedLock lk(mu_);
            auto it = props_.find(ku8);
            if (it != props_.end()) {
                if (!tt::try_str_reserve(found_val, it->second.size())) return E_OUTOFMEMORY;
                found = true;
                found_val = it->second;
            }
        }
        if (found) {
            WCHAR *b = alloc_bstr(found_val);
            if (!b) return E_OUTOFMEMORY;
            VAR_ie v{};
            v.vt = VT_BSTR;
            v.bstr = b;
            if (!tt_poke_copy(out, &v, sizeof(v))) { free_bstr_ie(b); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI get_Name(WCHAR **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        return publish_bstr(p, alloc_bstr(is_ie_ ? u"Internet Explorer" : u"Microsoft Web Browser Control"));
    }
    HRESULT WINAPI get_HWND(INT_PTR *pHWND) override
    {
        if (!pHWND || !tt_mem_writable(pHWND, sizeof(*pHWND))) return E_POINTER;
        if (!is_ie_) { *pHWND = 0; return E_FAIL; }
        HWND h = tt::locked_copy(mu_, hwnd_);
        *pHWND = (INT_PTR)h;
        return h ? S_OK : E_FAIL;
    }
    HRESULT WINAPI get_FullName(WCHAR **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        return publish_bstr(p, alloc_bstr(u"C:\\Program Files\\Internet Explorer\\iexplore.exe"));
    }
    HRESULT WINAPI get_Path(WCHAR **p) override
    {
        if (!tt_probe_out_ptr((void **)p)) return E_POINTER;
        return publish_bstr(p, alloc_bstr(u"C:\\Program Files\\Internet Explorer\\"));
    }
    HRESULT WINAPI get_Visible(int16_t *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = tt::locked_copy(mu_, visible_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie;
        return S_OK;
    }
    HRESULT WINAPI put_Visible(int16_t v) override
    {
        HWND h = nullptr;
        { tt::SysvScopedLock lk(mu_); visible_ = (v != 0); h = is_ie_ ? hwnd_ : nullptr; }
        if (h) {
            typedef BOOL (WINAPI *sw_fn)(HWND, int);
            static void *sw_s;
            auto sw = ie_fn<sw_fn>(&sw_s, "user32", "ShowWindow");
            if (sw) sw(h, v ? 5 : 0);
        }
        fire_bool_event(DISPID_ONVISIBLE_ie, v);
        return S_OK;
    }
    HRESULT WINAPI get_StatusBar(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, status_bar_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_StatusBar(int16_t v) override { { tt::SysvScopedLock lk(mu_); status_bar_ = (v != 0); persist_dirty_ = true; } fire_bool_event(DISPID_ONSTATUSBAR_ie, v); return S_OK; }
    HRESULT WINAPI get_StatusText(WCHAR **p) override { if (!tt_probe_out_ptr((void **)p)) return E_POINTER; std::u16string s; { tt::SysvScopedLock lk(mu_); s = status_text_; } return publish_bstr(p, alloc_bstr(s)); }
    HRESULT WINAPI put_StatusText(WCHAR *s) override
    {
        tt::Box<std::u16string> u;
        if (!u) return E_OUTOFMEMORY;
        if (!read_guest_wstr(s, *u)) return E_INVALIDARG;
        { tt::SysvScopedLock lk(mu_); status_text_ = *u; }
        fire_bstr_event(DISPID_STATUSTEXTCHANGE_ie, *u);
        return S_OK;
    }
    HRESULT WINAPI get_ToolBar(int *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, tool_bar_); return S_OK; }
    HRESULT WINAPI put_ToolBar(int v) override { { tt::SysvScopedLock lk(mu_); tool_bar_ = v ? 1 : 0; persist_dirty_ = true; } fire_bool_event(DISPID_ONTOOLBAR_ie, v ? VARIANT_TRUE_ie : VARIANT_FALSE_ie); return S_OK; }
    HRESULT WINAPI get_MenuBar(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, menu_bar_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_MenuBar(int16_t v) override { { tt::SysvScopedLock lk(mu_); menu_bar_ = (v != 0); persist_dirty_ = true; } fire_bool_event(DISPID_ONMENUBAR_ie, v); return S_OK; }
    HRESULT WINAPI get_FullScreen(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, full_screen_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_FullScreen(int16_t v) override { { tt::SysvScopedLock lk(mu_); full_screen_ = (v != 0); persist_dirty_ = true; } fire_bool_event(DISPID_ONFULLSCREEN_ie, v); return S_OK; }

    /* ---- IWebBrowser2 ---- */
    HRESULT WINAPI Navigate2(VAR_ie *URL, VAR_ie *, VAR_ie *, VAR_ie *, VAR_ie *) override
    {
        VAR_ie v{};
        if (!URL || !tt_peek_copy(&v, URL, sizeof(v))) return E_INVALIDARG;
        if (v.vt == (VT_VARIANT | VT_BYREF)) {
            VAR_ie inner{};
            if (!v.pvar || !tt_peek_copy(&inner, v.pvar, sizeof(inner))) return E_INVALIDARG;
            v = inner;
        }
        if (v.vt == (VT_BSTR | VT_BYREF)) {
            WCHAR *bs = nullptr;
            if (!v.p || !tt_peek_copy(&bs, v.p, sizeof(bs))) return E_INVALIDARG;
            v.vt = VT_BSTR;
            v.bstr = bs;
        }
        if (v.vt != VT_BSTR || !v.bstr) return E_INVALIDARG;
        tt::Box<std::u16string> u;
        if (!u) return E_OUTOFMEMORY;
        if (!read_guest_wstr(v.bstr, *u)) return E_INVALIDARG;
        return start_navigate(*u);
    }
    HRESULT WINAPI QueryStatusWB(int cmdID, int *pcmdf) override
    {
        if (!pcmdf || !tt_mem_writable(pcmdf, sizeof(*pcmdf))) return E_POINTER;
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        bool has_d = false;
        SharedGuest<IOleCommandTarget_ie> ct;
        { tt::SysvScopedLock lk(mu_); has_d = has_doc_; ct = container_olecmd_; }
        auto *ct_p = take_guest(refs, ct);
        if (!has_d) return E_UNEXPECTED_ie;
        if (ct_p && tt_probe_com_iface(ct_p, 4, true)) {
            OLECMD_ie cmd{ (ULONG)cmdID, 0 };
            HRESULT hr;
            { tt::AppCall app; hr = ct_p->QueryStatus(nullptr, 1, &cmd, nullptr); }
            if (SUCCEEDED(hr)) {
                int out_cmdf = (int)cmd.cmdf;
                if (!tt_poke_copy(pcmdf, &out_cmdf, sizeof(out_cmdf))) return E_POINTER;
            }
            return hr;
        }
        int out_cmdf = ((DWORD)cmdID == OLECMDID_STOP_ie || (DWORD)cmdID == OLECMDID_REFRESH_ie) ? (int)OLECMDF_ENABLED_ie : 0;
        return tt_poke_copy(pcmdf, &out_cmdf, sizeof(out_cmdf)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI ExecWB(int cmdID, int cmdexecopt, VAR_ie *pvaIn, VAR_ie *pvaOut) override
    {
        tt::SelfPin<InnerUnk> pin(&inner_);
        tt::CallRefs refs;
        bool has_d = false;
        SharedGuest<IOleCommandTarget_ie> ct;
        { tt::SysvScopedLock lk(mu_); has_d = has_doc_; ct = container_olecmd_; }
        auto *ct_p = take_guest(refs, ct);
        if (!has_d) return E_UNEXPECTED_ie;
        if (ct_p && tt_probe_com_iface(ct_p, 5, true)) {
            tt::AppCall app;
            return ct_p->Exec(nullptr, (DWORD)cmdID, (DWORD)cmdexecopt, pvaIn, pvaOut);
        }
        if ((DWORD)cmdID == OLECMDID_STOP_ie) return Stop();
        if ((DWORD)cmdID == OLECMDID_REFRESH_ie) return Refresh();
        return OLECMDERR_E_NOTSUPPORTED_ie;
    }
    HRESULT WINAPI ShowBrowserBar(VAR_ie *, VAR_ie *, VAR_ie *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_ReadyState(int *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, ready_state_); return S_OK; }
    HRESULT WINAPI get_Offline(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, offline_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_Offline(int16_t v) override { tt::ScopedLock lk(mu_); offline_ = (v != 0); persist_dirty_ = true; return S_OK; }
    HRESULT WINAPI get_Silent(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, silent_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_Silent(int16_t v) override { tt::ScopedLock lk(mu_); silent_ = (v != 0); persist_dirty_ = true; return S_OK; }
    HRESULT WINAPI get_RegisterAsBrowser(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, reg_as_browser_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_RegisterAsBrowser(int16_t v) override { tt::ScopedLock lk(mu_); reg_as_browser_ = (v != 0); persist_dirty_ = true; return S_OK; }
    HRESULT WINAPI get_RegisterAsDropTarget(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_INVALIDARG; *p = tt::locked_copy(mu_, reg_as_drop_target_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_RegisterAsDropTarget(int16_t v) override { tt::ScopedLock lk(mu_); reg_as_drop_target_ = (v != 0); persist_dirty_ = true; return S_OK; }
    HRESULT WINAPI get_TheaterMode(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, theater_mode_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_TheaterMode(int16_t v) override { { tt::SysvScopedLock lk(mu_); theater_mode_ = (v != 0); persist_dirty_ = true; } fire_bool_event(DISPID_ONTHEATERMODE_ie, v); return S_OK; }
    HRESULT WINAPI get_AddressBar(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = tt::locked_copy(mu_, address_bar_) ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_AddressBar(int16_t v) override { { tt::SysvScopedLock lk(mu_); address_bar_ = (v != 0); persist_dirty_ = true; } fire_bool_event(DISPID_ONADDRESSBAR_ie, v); return S_OK; }
    HRESULT WINAPI get_Resizable(int16_t *) override { return E_NOTIMPL; }
    HRESULT WINAPI put_Resizable(int16_t v) override { fire_bool_event(DISPID_WINDOWSETRESIZABLE_ie, v); return S_OK; }
};

static LRESULT WINAPI wb_wndproc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_NCDESTROY_ie) {
        WebBrowserImpl *wb = nullptr;
        {
            tt::SysvScopedLock lk(g_wb_hwnd_mu);
            auto it = g_wb_hwnd_map.find(hwnd);
            if (it != g_wb_hwnd_map.end()) {
                if (it->second->try_inner_addref()) wb = it->second;
                g_wb_hwnd_map.erase(it);
            }
        }
        if (wb) {
            tt::UnwindUndo rel_undo(static_cast<void *>(wb), [](void *p) {
                static_cast<WebBrowserImpl *>(p)->inner_release();
            });
            wb->on_hwnd_destroyed(hwnd);
            rel_undo.end();
            wb->inner_release();
        }
    } else if (msg == WM_WB_NAVIGATE_COMPLETE || msg == WM_WB_FETCH_DONE || msg == WM_WB_UPDATE_COMMANDS || msg == 0x000F /* WM_PAINT */ || msg == 0x0005 /* WM_SIZE */ ||
               msg == 0x0087 /* WM_GETDLGCODE */ || msg == 0x0201 /* WM_LBUTTONDOWN */ || msg == 0x0115 /* WM_VSCROLL */ ||
               msg == 0x020A /* WM_MOUSEWHEEL */ || msg == 0x0100 /* WM_KEYDOWN */) {
        WebBrowserImpl *wb = nullptr;
        {
            tt::SysvScopedLock lk(g_wb_hwnd_mu);
            auto it = g_wb_hwnd_map.find(hwnd);
            if (it != g_wb_hwnd_map.end() && it->second->try_inner_addref())
                wb = it->second;
        }
        if (wb) {
            LRESULT res = 0;
            tt::UnwindUndo rel_undo(static_cast<void *>(wb), [](void *p) {
                static_cast<WebBrowserImpl *>(p)->inner_release();
            });
            bool done = wb->on_wnd_message(hwnd, msg, wParam, &res);
            rel_undo.end();
            wb->inner_release();
            if (done) return res;
        }
    }
    typedef LRESULT (WINAPI *dwp_fn)(HWND, UINT, WPARAM, LPARAM);
    static void *dwp_s;
    auto dwp = ie_fn<dwp_fn>(&dwp_s, "user32", "DefWindowProcW");
    return dwp ? dwp(hwnd, msg, wParam, lParam) : 0;
}

/* ---- InternetExplorerManager ---- */

class InternetExplorerManagerObj final : public tt::Com<InternetExplorerManagerObj, IInternetExplorerManager_ie> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_IInternetExplorerMgr_ie });
    }
    HRESULT WINAPI CreateObject(DWORD, LPCWSTR url, const GUID &riid, void **ppv) override
    {
        if (!tt_probe_out_ptr(ppv)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_INVALIDARG;
        auto *ie = new (std::nothrow) WebBrowserImpl(CLSID_InternetExplorer_ie, 3);
        if (!ie) return E_OUTOFMEMORY;
        if (url) {
            std::u16string u;
            if (read_guest_wstr(url, u) && !u.empty()) ie->Navigate((WCHAR *)u.c_str(), nullptr, nullptr, nullptr, nullptr);
        }
        HRESULT hr = ie->QueryInterface(g, ppv);
        ie->Release();
        return hr;
    }
};

/* ---- Factories ---- */

HRESULT create_webbrowser_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    auto *obj = new (std::nothrow) WebBrowserImpl(CLSID_WebBrowser_ie, 2);
    return tt::finish_agg(obj, outer, iid, out);
}

HRESULT create_webbrowser_v1_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    auto *obj = new (std::nothrow) WebBrowserImpl(CLSID_WebBrowser_V1_ie, 1);
    return tt::finish_agg(obj, outer, iid, out);
}

HRESULT create_internet_explorer(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    auto *obj = new (std::nothrow) WebBrowserImpl(CLSID_InternetExplorer_ie, 3);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

HRESULT create_internet_explorer_mgr(const GUID &iid, void **out)
{
    if (!tt_probe_out_ptr(out)) return E_POINTER;
    auto *obj = new (std::nothrow) InternetExplorerManagerObj();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

} /* anonymous namespace */

TT_COM_CLASS_AGG(ieframe_WebBrowser, CLSID_WebBrowser_ie, create_webbrowser_agg)
TT_COM_CLASS_AGG(ieframe_WebBrowserV1, CLSID_WebBrowser_V1_ie, create_webbrowser_v1_agg)
TT_COM_CLASS(ieframe_InternetExplorer, CLSID_InternetExplorer_ie, create_internet_explorer)
TT_COM_CLASS(ieframe_InternetExplorerManager, CLSID_InternetExplorerMgr_ie, create_internet_explorer_mgr)

void tt_com_register_progid(const char *progid, const GUID *clsid);
__attribute__((constructor)) static void ieframe_register_progids()
{
    tt_com_register_progid("Shell.Explorer", &CLSID_WebBrowser_ie);
    tt_com_register_progid("Shell.Explorer.2", &CLSID_WebBrowser_ie);
    tt_com_register_progid("Shell.Explorer.1", &CLSID_WebBrowser_V1_ie);
    tt_com_register_progid("InternetExplorer.Application", &CLSID_InternetExplorer_ie);
    tt_com_register_progid("InternetExplorer.Application.1", &CLSID_InternetExplorer_ie);
}

/* Extended ieframe!DllGetClassObject entry for CLSID_InternetShortcut + WebBrowser/IE classes. */
HRESULT tt_ieframe_dll_get_class_object_ext(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_INVALIDARG;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    static constexpr GUID kInternetShortcut = { 0xfbf23b40, 0xe3f0, 0x101b, { 0x84,0x88,0x00,0xaa,0x00,0x3e,0x56,0xf8 } };
    if (*rclsid == kInternetShortcut || *rclsid == CLSID_WebBrowser_ie ||
        *rclsid == CLSID_WebBrowser_V1_ie || *rclsid == CLSID_InternetExplorer_ie ||
        *rclsid == CLSID_InternetExplorerMgr_ie) {
        WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
        HRESULT hr = tt_com_builtin_class_object(*rclsid, *riid, ppv);
        return (hr == REGDB_E_CLASSNOTREG) ? (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */ : hr;
    }
    return (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
}
