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
 * IBrowserService, IDocObjectService), and embedded HTML Document / Window /
 * Location bridge for Win11 10.0.26100 parity.
 */
#include "titania.h"
#include "com.h"
#include "user.h"
#include "util/ascii.h"
#include "util/com_alloc.h"
#include "util/oleaut_decl.h"
#include "util/str_conv.h"
#include <algorithm>
#include <cstring>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <vector>

/* Shared net-session counter in p2_web_ext.cpp (ieframe!SetQueryNetSessionCount). */
LONG tt_ieframe_net_session_count(DWORD session_op);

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
    /* TYPEDESC tdescAlias + IDLDESC idldescType */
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

struct IPersistStreamInit_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pCbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
};

struct IPersistMemory_ie : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pMem, ULONG cbSize) = 0;
    virtual HRESULT WINAPI Save(void *pMem, BOOL fClearDirty, ULONG cbSize) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONG *pCbSize) = 0;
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
    /* IHTMLFramesCollection2 [7..8] */
    virtual HRESULT WINAPI item(VAR_ie *pvarIndex, VAR_ie *pvarResult) = 0;
    virtual HRESULT WINAPI get_length(LONG *p) = 0;
    /* IHTMLWindow2 [9..74] */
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
    /* [7] IHTMLDocument */
    virtual HRESULT WINAPI get_Script(IDispatch_ie **p) = 0;
    /* [8..115] IHTMLDocument2 */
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
TT_GUID(IID_IPersistMemory_ie,          0xbd1ae5e0,0xa6ae,0x11ce,0xbd,0x37,0x50,0x42,0x00,0xc1,0x00,0x00);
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
constexpr HRESULT CONNECT_E_ADVISELIMIT_ie     = (HRESULT)0x80040201;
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
constexpr DWORD OLECMDID_SETPROGRESSMAX_ie = 25;
constexpr DWORD OLECMDID_SETPROGRESSPOS_ie = 26;
constexpr DWORD OLECMDID_SETPROGRESSTEXT_ie= 27;
constexpr DWORD OLECMDID_SETTITLE_ie       = 28;
constexpr DWORD OLECMDID_SETDOWNLOADSTATE_ie = 29;
constexpr DWORD OLECMDID_STOPDOWNLOAD_ie   = 30;
constexpr DWORD OLECMDID_REFRESH_ie        = 22;
constexpr DWORD OLECMDID_STOP_ie           = 23;
constexpr DWORD OLECMDID_UPDATECOMMANDS_ie = 21;
constexpr DWORD OLECMDF_SUPPORTED_ie       = 1;
constexpr DWORD OLECMDF_ENABLED_ie         = 2;
constexpr DWORD OLECMDEXECOPT_DONTPROMPT_ie = 2;

constexpr UINT WM_WB_NAVIGATE_COMPLETE = 0x8001u; /* WM_APP + 1 */
constexpr UINT WM_WB_UPDATE_COMMANDS   = 0x8002u; /* WM_APP + 2 */

constexpr DWORD NAV_FL_EXPECT_BEFORE_NAV = 0x01;
constexpr DWORD NAV_FL_FROM_PUT_HREF     = 0x02;
constexpr DWORD NAV_FL_FROM_GOBACK       = 0x04;
constexpr DWORD NAV_FL_FROM_GOFORWARD    = 0x08;
constexpr DWORD NAV_FL_REFRESH           = 0x10;
constexpr DWORD NAV_FL_HTTP              = 0x20;
constexpr DWORD NAV_FL_FILE              = 0x40;

/* ---- Builtin API helpers ---- */
template <class Fn> Fn ie_fn(void **slot, const char *dll, const char *name)
{
    return (Fn)tt_cached_builtin(slot, dll, name);
}

static bool probe_com_slot(const void *obj, size_t slot)
{
    if (!obj || !tt_mem_readable(obj, sizeof(void *))) return false;
    const void *vtbl = nullptr;
    memcpy(&vtbl, obj, sizeof(void *));
    if (!vtbl || !tt_mem_readable(vtbl, (slot + 1) * sizeof(void *))) return false;
    const void *fn = nullptr;
    memcpy(&fn, static_cast<const uint8_t *>(vtbl) + slot * sizeof(void *), sizeof(void *));
    return fn && tt_mem_readable(fn, 1);
}

template <class T> static void safe_addref(T *p)
{
    if (p && probe_com_slot(p, 1)) {
        tt::AppCall app;
        p->AddRef();
    }
}
template <class T> static void safe_release(T *p)
{
    if (p && probe_com_slot(p, 2)) {
        tt::AppCall app;
        p->Release();
    }
}

template <class T>
struct GuestRef {
    T *p = nullptr;
    GuestRef() = default;
    explicit GuestRef(T *raw, bool addref = false) : p(raw)
    {
        if (p && addref) safe_addref(p);
    }
    GuestRef(const GuestRef &o) : p(o.p) { if (p) safe_addref(p); }
    GuestRef(GuestRef &&o) noexcept : p(o.p) { o.p = nullptr; }
    GuestRef &operator=(const GuestRef &o)
    {
        if (this != &o) {
            T *next = o.p;
            if (next) safe_addref(next);
            T *old = p;
            p = next;
            if (old) safe_release(old);
        }
        return *this;
    }
    GuestRef &operator=(GuestRef &&o) noexcept
    {
        if (this != &o) {
            T *old = p;
            p = o.p;
            o.p = nullptr;
            if (old) safe_release(old);
        }
        return *this;
    }
    ~GuestRef() { reset(); }
    void reset(T *next = nullptr, bool addref = false)
    {
        if (next && addref) safe_addref(next);
        T *old = p;
        p = next;
        if (old) safe_release(old);
    }
    T *detach() { T *r = p; p = nullptr; return r; }
    explicit operator bool() const { return p != nullptr; }
};

static WCHAR *alloc_bstr(const std::u16string &s)
{
    return tt_SysAllocStringLen((const WCHAR *)s.c_str(), (UINT)s.size());
}

static bool read_guest_wstr(const WCHAR *s, std::u16string &out, size_t max_chars = 32768)
{
    out.clear();
    if (!s) return true;
    size_t len = 0;
    if (!tt_safe_wcsnlen(s, max_chars, &len)) return false;
    out.assign((const char16_t *)s, len);
    return true;
}

static bool starts_with_ci(const std::u16string &s, const char *prefix)
{
    size_t i = 0;
    for (; prefix[i]; i++) {
        if (i >= s.size()) return false;
        char16_t c = s[i];
        if (c >= 'A' && c <= 'Z') c = (char16_t)(c + ('a' - 'A'));
        char p = prefix[i];
        if (p >= 'A' && p <= 'Z') p = (char)(p + ('a' - 'A'));
        if (c != (char16_t)(unsigned char)p) return false;
    }
    return true;
}

/* Extract <title>...</title> from an HTML buffer (ASCII/UTF-8 best-effort). */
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

/* Attempt real HTTP(S) fetch via wininet. Returns true on HTTP 2xx/3xx, false on connect/DNS/HTTP error. */
static bool fetch_http_url(const std::u16string &url, std::u16string &title_out, DWORD &status_out)
{
    title_out.clear();
    status_out = 0;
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

    static const WCHAR kAgent[] = { 'M','o','z','i','l','l','a','/','5','.','0',0 };
    HANDLE hInet = iopen(kAgent, 1 /* INTERNET_OPEN_TYPE_DIRECT */, nullptr, nullptr, 0);
    if (!hInet) return false;
    HANDLE hUrl = iopenurl(hInet, (LPCWSTR)url.c_str(), nullptr, 0,
                           0x80000000u /* INTERNET_FLAG_RELOAD */ | 0x04000000u /* INTERNET_FLAG_NO_CACHE_WRITE */, 0);
    if (!hUrl) {
        iclose(hInet);
        return false;
    }
    DWORD code = 200;
    if (hqinfo) {
        DWORD sz = sizeof(code);
        hqinfo(hUrl, 0x20000000u /* HTTP_QUERY_FLAG_NUMBER */ | 19 /* HTTP_QUERY_STATUS_CODE */, &code, &sz, nullptr);
    }
    status_out = code;
    std::string body;
    char buf[4096];
    while (body.size() < 65536) {
        DWORD got = 0;
        if (!iread(hUrl, buf, sizeof(buf), &got) || got == 0) break;
        body.append(buf, got);
    }
    iclose(hUrl);
    iclose(hInet);
    if (code >= 400) return false;
    title_out = extract_html_title(body);
    return true;
}

/* ---- Lightweight ITypeInfo for IProvideClassInfo2::GetClassInfo ---- */

class ClassTypeInfo final : public tt::Com<ClassTypeInfo, ITypeInfo_ie> {
    GUID clsid_;
public:
    explicit ClassTypeInfo(const GUID &clsid) : clsid_(clsid) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        return qi(*p, out, { &IID_ITypeInfo_ie });
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR_ie **ppTypeAttr) override
    {
        if (!ppTypeAttr || !tt_mem_writable(ppTypeAttr, sizeof(*ppTypeAttr))) return E_POINTER;
        *ppTypeAttr = nullptr;
        auto *ta = new (std::nothrow) TYPEATTR_ie{};
        if (!ta) return E_OUTOFMEMORY;
        ta->guid = clsid_;
        ta->typekind = 5 /* TKIND_COCLASS */;
        ta->cbAlignment = (WORD)sizeof(void *);
        *ppTypeAttr = ta;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetFuncDesc(UINT, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetVarDesc(UINT, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetNames(LONG, WCHAR **, UINT, UINT *pc) override { if (pc && tt_mem_writable(pc, sizeof(*pc))) *pc = 0; return E_NOTIMPL; }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return E_NOTIMPL; }
    HRESULT WINAPI GetImplTypeFlags(UINT, int *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT, LONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(void *, LONG, WORD, DISPPARAMS_ie *, VAR_ie *, void *, UINT *) override { return E_NOTIMPL; }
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
    void WINAPI ReleaseTypeAttr(TYPEATTR_ie *pTypeAttr) override { delete pTypeAttr; }
    void WINAPI ReleaseFuncDesc(void *) override {}
    void WINAPI ReleaseVarDesc(void *) override {}
};

/* ---- IEnumOLEVERB matching Win11 WebBrowser behavior ---- */

class WebBrowserEnumVerbs final : public tt::Com<WebBrowserEnumVerbs, IEnumOLEVERB_ie> {
    size_t idx_ = 0;
    static constexpr LONG kVerbs[6] = {
        OLEIVERB_PRIMARY_ie,
        OLEIVERB_INPLACEACTIVATE_ie,
        OLEIVERB_UIACTIVATE_ie,
        OLEIVERB_SHOW_ie,
        OLEIVERB_HIDE_ie,
        1
    };
public:
    explicit WebBrowserEnumVerbs(size_t pos = 0) : idx_(pos) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        return qi(*p, out, { &IID_IEnumOLEVERB_ie });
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
        memcpy(rgelt, &v, sizeof(v));
        /* Win11 quirk: first 5 standard verbs set *pceltFetched = 0 while returning 1 element; 6th sets 1. */
        if (pceltFetched) *pceltFetched = (idx_ < 5) ? 0u : 1u;
        idx_++;
        return S_OK;
    }
    HRESULT WINAPI Skip(ULONG) override
    {
        /* Win11 WebBrowser verb enumerator treats Skip as a no-op returning S_OK. */
        return S_OK;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumOLEVERB_ie **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = new (std::nothrow) WebBrowserEnumVerbs(idx_);
        return *ppenum ? S_OK : E_OUTOFMEMORY;
    }
};

/* ---- Lightweight IShellUIHelper returned by DocHost::GetExternal when container lacks IDocHostUIHandler ---- */

class ShellUIHelperObj final : public tt::Com<ShellUIHelperObj, IDispatch_ie> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        return qi(*p, out, { &IID_IDispatch_ie, &IID_IShellUIHelper_ie });
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override { if (!pct || !tt_mem_writable(pct, sizeof(*pct))) return E_POINTER; *pct = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, DWORD, LONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, DISPPARAMS_ie *, VAR_ie *, void *, UINT *) override { return E_NOTIMPL; }
};

/* ---- Window-handle -> WebBrowserImpl* dispatch map (thread-safe, lifetime-checked) ---- */

class WebBrowserImpl;
pthread_mutex_t g_wb_hwnd_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HWND, WebBrowserImpl *> g_wb_hwnd_map;
bool g_wb_classes_registered = false;

static void wb_register_hwnd(HWND hwnd, WebBrowserImpl *wb)
{
    if (!hwnd) return;
    tt::ScopedLock lk(g_wb_hwnd_mu);
    g_wb_hwnd_map[hwnd] = wb;
}
static void wb_unregister_hwnd(HWND hwnd)
{
    if (!hwnd) return;
    tt::ScopedLock lk(g_wb_hwnd_mu);
    g_wb_hwnd_map.erase(hwnd);
}

static LRESULT WINAPI wb_wndproc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

static void ensure_wb_window_classes()
{
    typedef WORD (WINAPI *regclassw_fn)(const void *);
    static void *rc_s;
    tt::ScopedLock lk(g_wb_hwnd_mu);
    if (g_wb_classes_registered) return;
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
    wc.lpszClassName = kShellEmb;
    reg(&wc);
    wc.lpszClassName = kIEFrame;
    reg(&wc);
    g_wb_classes_registered = true;
}

static HWND create_wb_window(bool is_ie, HWND parent, const RECT_ie *rc)
{
    ensure_wb_window_classes();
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
    DWORD style = is_ie ? 0x00CF0000u /* WS_OVERLAPPEDWINDOW */ : (parent ? 0x46000000u /* WS_CHILD|WS_CLIPCHILDREN|WS_CLIPSIBLINGS */ : 0x80000000u /* WS_POPUP */);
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
    if (md) {
        s.cx = md(50, 2540, dpi_x);
        s.cy = md(20, 2540, dpi_y);
    } else {
        s.cx = (50 * 2540 + dpi_x / 2) / dpi_x;
        s.cy = (20 * 2540 + dpi_y / 2) / dpi_y;
    }
    return s;
}

/* ================================================================== WebBrowserImpl */

class WebBrowserImpl final : public tt::AggCom<WebBrowserImpl, IWebBrowser2_ie> {
    GUID clsid_;
    int version_; /* 1 = V1, 2 = WebBrowser, 3 = InternetExplorer */
    bool is_ie_;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;

    /* Host / OLE state */
    GuestRef<IOleClientSite_ie> site_;
    GuestRef<IOleClientSite_ie> saved_site_;
    GuestRef<IOleContainer_ie> container_;
    GuestRef<IOleCommandTarget_ie> container_olecmd_;
    GuestRef<IOleInPlaceSite_ie> inplace_site_;
    GuestRef<IOleInPlaceSiteEx_ie> inplace_site_ex_;
    GuestRef<IOleInPlaceFrame_ie> frame_;
    GuestRef<IOleInPlaceUIWindow_ie> ui_window_;
    GuestRef<IOleControlSite_ie> control_site_;
    GuestRef<IDocHostUIHandler_ie> host_ui_;
    GuestRef<IDocHostUIHandler2_ie> host_ui2_;
    GuestRef<IServiceProvider_ie> host_sp_;
    GuestRef<IDispatch_ie> host_ambient_;

    HWND hwnd_ = nullptr;
    SIZE_ie extent_{};
    RECT_ie pos_rect_{ 0, 0, 100, 100 };
    bool inplace_active_ = false;
    bool ui_active_ = false;
    bool doc_ui_active_ = false;
    bool has_net_session_ = false;

    /* Advise holders */
    DWORD next_adv_cookie_ = 1;
    std::vector<std::pair<DWORD, GuestRef<IAdviseSink_ie>>> ole_advises_;
    DWORD view_aspects_ = 0;
    DWORD view_advf_ = 0;
    GuestRef<IAdviseSink_ie> view_sink_;

    /* Connection points */
    DWORD next_cp_cookie_ = 1;
    std::vector<std::pair<DWORD, GuestRef<IDispatch_ie>>> event_sinks_;
    std::vector<std::pair<DWORD, GuestRef<tt::IUnknown>>> prop_sinks_;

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
    std::unordered_map<std::string, std::u16string> props_;

    /* Navigation / document state */
    int ready_state_ = READYSTATE_UNINITIALIZED_ie;
    bool busy_ = false;
    bool has_doc_ = false;
    bool doc_loaded_ = false;
    bool is_first_load_ = true;
    bool ever_went_back_ = false;
    uint32_t nav_seq_ = 0;
    bool nav_pending_ = false;
    DWORD pending_flags_ = 0;
    std::u16string pending_url_;
    std::u16string current_url_;      /* display/reported LocationURL */
    std::u16string effective_href_;   /* window.location.href (may be res://... on error) */
    std::u16string location_name_;
    std::vector<std::u16string> history_;
    int history_pos_ = -1;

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
                GuestRef<IOleCommandTarget_ie> ct;
                { tt::ScopedLock lk(o->mu_); ct = o->container_olecmd_; }
                if (ct && probe_com_slot(ct.p, 3)) {
                    tt::AppCall app;
                    return ct.p->QueryStatus(pg, c, cmds, txt);
                }
                return OLECMDERR_E_NOTSUPPORTED_ie;
            }
            HRESULT WINAPI Exec(const GUID *pg, DWORD id, DWORD opt, VAR_ie *in, VAR_ie *out) override
            {
                GuestRef<IOleCommandTarget_ie> ct;
                { tt::ScopedLock lk(o->mu_); ct = o->container_olecmd_; }
                if (ct && probe_com_slot(ct.p, 4)) {
                    tt::AppCall app;
                    return ct.p->Exec(pg, id, opt, in, out);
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
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 3)) { tt::AppCall app; return h.p->ShowContextMenu(a, b, c, d); }
                return S_FALSE;
            }
            HRESULT WINAPI GetHostInfo(DOCHOSTUIINFO_ie *pInfo) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 4)) { tt::AppCall app; return h.p->GetHostInfo(pInfo); }
                return S_OK;
            }
            HRESULT WINAPI ShowUI(DWORD a, IOleInPlaceActiveObject_ie *b, IOleCommandTarget_ie *c, IOleInPlaceFrame_ie *d, IOleInPlaceUIWindow_ie *e) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 5)) { tt::AppCall app; return h.p->ShowUI(a, b, c, d, e); }
                return S_FALSE;
            }
            HRESULT WINAPI HideUI() override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 6)) { tt::AppCall app; return h.p->HideUI(); }
                return S_OK;
            }
            HRESULT WINAPI UpdateUI() override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 7)) { tt::AppCall app; return h.p->UpdateUI(); }
                return S_OK;
            }
            HRESULT WINAPI EnableModeless(BOOL f) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 8)) { tt::AppCall app; return h.p->EnableModeless(f); }
                return S_OK;
            }
            HRESULT WINAPI OnDocWindowActivate(BOOL f) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 9)) { tt::AppCall app; return h.p->OnDocWindowActivate(f); }
                return S_OK;
            }
            HRESULT WINAPI OnFrameWindowActivate(BOOL f) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 10)) { tt::AppCall app; return h.p->OnFrameWindowActivate(f); }
                return S_OK;
            }
            HRESULT WINAPI ResizeBorder(const RECT_ie *a, IOleInPlaceUIWindow_ie *b, BOOL c) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 11)) { tt::AppCall app; return h.p->ResizeBorder(a, b, c); }
                return S_OK;
            }
            HRESULT WINAPI TranslateAccelerator(MSG_ie *lpMsg, const GUID *pguidCmdGroup, DWORD nCmdID) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 12)) {
                    tt::AppCall app;
                    return h.p->TranslateAccelerator(lpMsg, pguidCmdGroup, nCmdID);
                }
                return S_FALSE;
            }
            HRESULT WINAPI GetOptionKeyPath(WCHAR **pchKey, DWORD dw) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 13)) { tt::AppCall app; return h.p->GetOptionKeyPath(pchKey, dw); }
                if (pchKey && tt_mem_writable(pchKey, sizeof(*pchKey))) *pchKey = nullptr;
                return S_FALSE;
            }
            HRESULT WINAPI GetDropTarget(void *a, void **b) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 14)) { tt::AppCall app; return h.p->GetDropTarget(a, b); }
                if (b && tt_mem_writable(b, sizeof(*b))) *b = nullptr;
                return E_NOTIMPL;
            }
            HRESULT WINAPI GetExternal(IDispatch_ie **ppDispatch) override
            {
                if (!ppDispatch || !tt_mem_writable(ppDispatch, sizeof(*ppDispatch))) return E_POINTER;
                *ppDispatch = nullptr;
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 15)) {
                    tt::AppCall app;
                    return h.p->GetExternal(ppDispatch);
                }
                auto *sh = new (std::nothrow) ShellUIHelperObj();
                if (!sh) return E_OUTOFMEMORY;
                *ppDispatch = sh;
                return S_OK;
            }
            HRESULT WINAPI TranslateUrl(DWORD a, WCHAR *b, WCHAR **c) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 16)) { tt::AppCall app; return h.p->TranslateUrl(a, b, c); }
                if (c && tt_mem_writable(c, sizeof(*c))) *c = nullptr;
                return S_FALSE;
            }
            HRESULT WINAPI FilterDataObject(IDataObject_ie *a, IDataObject_ie **b) override
            {
                GuestRef<IDocHostUIHandler_ie> h;
                { tt::ScopedLock lk(o->mu_); h = o->host_ui_; }
                if (h && probe_com_slot(h.p, 17)) { tt::AppCall app; return h.p->FilterDataObject(a, b); }
                if (b && tt_mem_writable(b, sizeof(*b))) *b = nullptr;
                return S_FALSE;
            }
            HRESULT WINAPI GetOverrideKeyPath(WCHAR **pchKey, DWORD dw) override
            {
                GuestRef<IDocHostUIHandler2_ie> h2;
                { tt::ScopedLock lk(o->mu_); h2 = o->host_ui2_; }
                if (h2 && probe_com_slot(h2.p, 18)) { tt::AppCall app; return h2.p->GetOverrideKeyPath(pchKey, dw); }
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
                if (!pMsg || !tt_mem_readable(pMsg, sizeof(MSG_ie))) return E_INVALIDARG;
                MSG_ie msg{};
                memcpy(&msg, pMsg, sizeof(msg));
                GuestRef<IOleControlSite_ie> cs;
                { tt::ScopedLock lk(o->mu_); cs = o->control_site_; }
                HRESULT hr = S_FALSE;
                if (cs && probe_com_slot(cs.p, 7)) {
                    tt::AppCall app;
                    hr = cs.p->TranslateAccelerator(pMsg, grfModifiers);
                }
                if (hr == S_OK) return S_OK;
                if (msg.message == 0x0100 /* WM_KEYDOWN */ && (msg.wParam == 0x09 /* VK_TAB */ || msg.wParam == 0x75 /* VK_F6 */))
                    return S_OK;
                return S_FALSE;
            }
            HRESULT WINAPI OnFocus(BOOL fGotFocus) override
            {
                GuestRef<IOleControlSite_ie> cs;
                { tt::ScopedLock lk(o->mu_); cs = o->control_site_; }
                if (cs && probe_com_slot(cs.p, 8)) { tt::AppCall app; return cs.p->OnFocus(fGotFocus); }
                return S_OK;
            }
            HRESULT WINAPI ShowPropertyFrame() override { return E_NOTIMPL; }
        } ctrlsite_;

        struct ServProv final : IServiceProvider_ie {
            WebBrowserImpl *o;
            explicit ServProv(WebBrowserImpl *w) : o(w) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->dochost_.QueryInterface(iid, out); }
            ULONG WINAPI AddRef() override { return o->AddRef(); }
            ULONG WINAPI Release() override { return o->Release(); }
            HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppv) override
            {
                if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
                *ppv = nullptr;
                const GUID *ps = tt_refiid_ptr(guidService);
                const GUID *pi = tt_refiid_ptr(riid);
                if (!ps || !pi || !tt_mem_readable(ps, sizeof(GUID)) || !tt_mem_readable(pi, sizeof(GUID)))
                    return E_INVALIDARG;
                GUID s{}, r{};
                memcpy(&s, ps, sizeof(GUID));
                memcpy(&r, pi, sizeof(GUID));
                if (s == IID_IHlinkFrame_ie || s == IID_IWebBrowserApp_ie || s == IID_ITargetFrame_ie)
                    return o->QueryInterface(r, ppv);
                if (s == IID_IShellBrowser_ie) {
                    if (r == IID_IShellBrowser_ie || r == IID_IBrowserService_ie || r == IID_IDocObjectService_ie)
                        return o->dochost_.QueryInterface(r, ppv);
                }
                return E_NOINTERFACE;
            }
        } sp_;

        explicit DocHostTearoff(WebBrowserImpl *w) : o(w), cmd_(w), ui_(w), showui_(w), ctrlsite_(w), sp_(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *p = tt_refiid_ptr(iid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            GUID g{};
            memcpy(&g, p, sizeof(GUID));
            if (g == IID_IUnknown || g == IID_IOleClientSite_ie ||
                g == IID_IShellBrowser_ie || g == IID_IBrowserService_ie || g == IID_IDocObjectService_ie) {
                *out = static_cast<IOleClientSite_ie *>(this);
            } else if (g == IID_IOleCommandTarget_ie) {
                *out = static_cast<IOleCommandTarget_ie *>(&cmd_);
            } else if (g == IID_IDocHostUIHandler_ie || g == IID_IDocHostUIHandler2_ie) {
                *out = static_cast<IDocHostUIHandler2_ie *>(&ui_);
            } else if (g == IID_IDocHostShowUI_ie) {
                *out = static_cast<IDocHostShowUI_ie *>(&showui_);
            } else if (g == IID_IOleControlSite_ie) {
                *out = static_cast<IOleControlSite_ie *>(&ctrlsite_);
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
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *p = tt_refiid_ptr(iid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            GUID g{};
            memcpy(&g, p, sizeof(GUID));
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
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, DWORD, LONG *) override { return E_NOTIMPL; }
        HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, DISPPARAMS_ie *, VAR_ie *, void *, UINT *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_href(WCHAR *v) override
        {
            std::u16string url;
            if (!v || !read_guest_wstr(v, url)) return E_INVALIDARG;
            return o->navigate_from_put_href(url);
        }
        HRESULT WINAPI get_href(WCHAR **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
            *p = nullptr;
            std::u16string h;
            { tt::ScopedLock lk(o->mu_); h = o->effective_href_.empty() ? o->current_url_ : o->effective_href_; }
            *p = alloc_bstr(h);
            return *p ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI put_protocol(WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_protocol(WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_host(WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_host(WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_hostname(WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_hostname(WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_port(WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_port(WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_pathname(WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_pathname(WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_search(WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_search(WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_hash(WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_hash(WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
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
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *p = tt_refiid_ptr(iid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            GUID g{};
            memcpy(&g, p, sizeof(GUID));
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
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, DWORD, LONG *) override { return E_NOTIMPL; }
        HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, DISPPARAMS_ie *, VAR_ie *, void *, UINT *) override { return E_NOTIMPL; }
        HRESULT WINAPI item(VAR_ie *, VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_length(LONG *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = 0; return S_OK; }
        HRESULT WINAPI get_frames(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_defaultStatus(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_defaultStatus(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u""); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI put_status(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_status(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u""); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI setTimeout(WCHAR *, LONG, VAR_ie *, LONG *id) override { if (id && tt_mem_writable(id, sizeof(*id))) *id = 0; return E_NOTIMPL; }
        HRESULT WINAPI clearTimeout(LONG) override { return S_OK; }
        HRESULT WINAPI alert(WCHAR *) override { return S_OK; }
        HRESULT WINAPI confirm(WCHAR *, int16_t *c) override { if (c && tt_mem_writable(c, sizeof(*c))) *c = 0; return S_OK; }
        HRESULT WINAPI prompt(WCHAR *, WCHAR *, VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_Image(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_location(IHTMLLocation_ie **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
            o->AddRef();
            *p = &o->location_;
            return S_OK;
        }
        HRESULT WINAPI get_history(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI close() override
        {
            o->fire_window_closing();
            return S_OK;
        }
        HRESULT WINAPI put_opener(VAR_ie) override { return E_NOTIMPL; }
        HRESULT WINAPI get_opener(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_navigator(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_name(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_name(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u""); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_parent(IHTMLWindow2_ie **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; o->AddRef(); *p = this; return S_OK; }
        HRESULT WINAPI open(WCHAR *, WCHAR *, WCHAR *, int16_t, IHTMLWindow2_ie **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_self(IHTMLWindow2_ie **p) override { return get_parent(p); }
        HRESULT WINAPI get_top(IHTMLWindow2_ie **p) override { return get_parent(p); }
        HRESULT WINAPI get_window(IHTMLWindow2_ie **p) override { return get_parent(p); }
        HRESULT WINAPI navigate(WCHAR *url) override { return o->location_.put_href(url); }
        HRESULT WINAPI put_onfocus(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onfocus(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onblur(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onblur(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onload(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onload(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onbeforeunload(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onbeforeunload(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onunload(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onunload(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onhelp(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onhelp(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onerror(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onerror(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onresize(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onresize(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onscroll(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onscroll(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_document(void **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
            o->AddRef();
            *p = static_cast<IHTMLDocument2_ie *>(&o->doc_);
            return S_OK;
        }
        HRESULT WINAPI get_event(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get__newEnum(tt::IUnknown **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI showModalDialog(WCHAR *, VAR_ie *, VAR_ie *, VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI showHelp(WCHAR *, VAR_ie, WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_screen(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_Option(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI focus() override { return S_OK; }
        HRESULT WINAPI get_closed(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_FALSE_ie; return S_OK; }
        HRESULT WINAPI blur() override { return S_OK; }
        HRESULT WINAPI scroll(LONG, LONG) override { return S_OK; }
        HRESULT WINAPI get_clientInformation(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI setInterval(WCHAR *, LONG, VAR_ie *, LONG *id) override { if (id && tt_mem_writable(id, sizeof(*id))) *id = 0; return E_NOTIMPL; }
        HRESULT WINAPI clearInterval(LONG) override { return S_OK; }
        HRESULT WINAPI put_offscreenBuffering(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_offscreenBuffering(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI execScript(WCHAR *, WCHAR *, VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI toString(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u"[object Window]"); return *p ? S_OK : E_OUTOFMEMORY; }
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
                if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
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
                if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
                GuestRef<IOleInPlaceSite_ie> ips;
                { tt::ScopedLock lk(o->mu_); ips = o->inplace_site_; }
                *pp = ips.detach();
                return *pp ? S_OK : S_FALSE;
            }
            HRESULT WINAPI GetDocument(tt::IUnknown **pp) override
            {
                if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
                o->AddRef();
                *pp = static_cast<IHTMLDocument2_ie *>(&o->doc_);
                return S_OK;
            }
            HRESULT WINAPI SetRect(RECT_ie *) override { return S_OK; }
            HRESULT WINAPI GetRect(RECT_ie *r) override
            {
                if (!r || !tt_mem_writable(r, sizeof(*r))) return E_POINTER;
                tt::ScopedLock lk(o->mu_);
                *r = o->pos_rect_;
                return S_OK;
            }
            HRESULT WINAPI SetRectComplex(RECT_ie *, RECT_ie *, RECT_ie *, RECT_ie *) override { return E_NOTIMPL; }
            HRESULT WINAPI Show(BOOL) override { return S_OK; }
            HRESULT WINAPI UIActivate(BOOL fUIActivate) override
            {
                GuestRef<IOleInPlaceSiteEx_ie> ipex;
                GuestRef<IDocHostUIHandler_ie> hui;
                GuestRef<IOleControlSite_ie> cs;
                GuestRef<IOleInPlaceFrame_ie> fr;
                GuestRef<IOleInPlaceUIWindow_ie> uiw;
                {
                    tt::ScopedLock lk(o->mu_);
                    o->doc_ui_active_ = (fUIActivate != FALSE);
                    ipex = o->inplace_site_ex_;
                    hui = o->host_ui_;
                    cs = o->control_site_;
                    fr = o->frame_;
                    uiw = o->ui_window_;
                }
                if (fUIActivate) {
                    if (ipex && probe_com_slot(ipex.p, 17)) { tt::AppCall app; ipex.p->RequestUIActivate(); }
                    if (hui && probe_com_slot(hui.p, 5)) {
                        tt::AppCall app;
                        hui.p->ShowUI(0, &o->inplace_active_obj_, &o->dochost_.cmd_, fr.p, uiw.p);
                    }
                    if (hui && probe_com_slot(hui.p, 6)) { tt::AppCall app; hui.p->HideUI(); }
                    if (cs && probe_com_slot(cs.p, 8)) { tt::AppCall app; cs.p->OnFocus(FALSE); }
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
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *p = tt_refiid_ptr(iid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            GUID g{};
            memcpy(&g, p, sizeof(GUID));
            if (g == IID_IUnknown || g == IID_IDispatch_ie || g == IID_IHTMLDocument_ie || g == IID_IHTMLDocument2_ie) {
                *out = static_cast<IHTMLDocument2_ie *>(this);
            } else if (g == IID_IOleObject_ie) {
                *out = static_cast<IOleObject_ie *>(&ole_);
            } else if (g == IID_IOleDocumentView_ie) {
                *out = static_cast<IOleDocumentView_ie *>(&view_);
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
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, DWORD, LONG *) override { return E_NOTIMPL; }
        HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, DISPPARAMS_ie *, VAR_ie *, void *, UINT *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_Script(IDispatch_ie **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; o->AddRef(); *p = &o->window_; return S_OK; }
        HRESULT WINAPI get_all(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_body(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_activeElement(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_images(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_applets(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_links(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_forms(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_anchors(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_title(WCHAR *v) override
        {
            std::u16string s;
            if (!read_guest_wstr(v, s)) return E_INVALIDARG;
            tt::ScopedLock lk(o->mu_);
            o->location_name_ = std::move(s);
            return S_OK;
        }
        HRESULT WINAPI get_title(WCHAR **p) override { return o->get_LocationName(p); }
        HRESULT WINAPI get_scripts(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_designMode(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_designMode(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u"Off"); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_selection(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_readyState(WCHAR **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
            int rs = 0;
            { tt::ScopedLock lk(o->mu_); rs = o->ready_state_; }
            *p = alloc_bstr(rs == READYSTATE_COMPLETE_ie ? u"complete" : u"loading");
            return *p ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI get_frames(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_embeds(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_plugins(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_alinkColor(VAR_ie) override { return E_NOTIMPL; }
        HRESULT WINAPI get_alinkColor(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_bgColor(VAR_ie) override { return E_NOTIMPL; }
        HRESULT WINAPI get_bgColor(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_fgColor(VAR_ie) override { return E_NOTIMPL; }
        HRESULT WINAPI get_fgColor(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_linkColor(VAR_ie) override { return E_NOTIMPL; }
        HRESULT WINAPI get_linkColor(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_vlinkColor(VAR_ie) override { return E_NOTIMPL; }
        HRESULT WINAPI get_vlinkColor(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_referrer(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u""); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_location(IHTMLLocation_ie **p) override { return o->window_.get_location(p); }
        HRESULT WINAPI get_lastModified(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u""); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI put_URL(WCHAR *v) override { return o->location_.put_href(v); }
        HRESULT WINAPI get_URL(WCHAR **p) override { return o->location_.get_href(p); }
        HRESULT WINAPI put_domain(WCHAR *) override { return E_NOTIMPL; }
        HRESULT WINAPI get_domain(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u""); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI put_cookie(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_cookie(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u""); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI put_expando(int16_t) override { return S_OK; }
        HRESULT WINAPI get_expando(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = VARIANT_TRUE_ie; return S_OK; }
        HRESULT WINAPI put_charset(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_charset(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u"utf-8"); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI put_defaultCharset(WCHAR *) override { return S_OK; }
        HRESULT WINAPI get_defaultCharset(WCHAR **p) override { return get_charset(p); }
        HRESULT WINAPI get_mimeType(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u"HTML Document"); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_fileSize(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u"0"); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_fileCreatedDate(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u""); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI get_fileModifiedDate(WCHAR **p) override { return get_fileCreatedDate(p); }
        HRESULT WINAPI get_fileUpdatedDate(WCHAR **p) override { return get_fileCreatedDate(p); }
        HRESULT WINAPI get_security(WCHAR **p) override { return get_fileCreatedDate(p); }
        HRESULT WINAPI get_protocol(WCHAR **p) override { return get_fileCreatedDate(p); }
        HRESULT WINAPI get_nameProp(WCHAR **p) override { return get_title(p); }
        HRESULT WINAPI write(void *) override { return S_OK; }
        HRESULT WINAPI writeln(void *) override { return S_OK; }
        HRESULT WINAPI open(WCHAR *, VAR_ie, VAR_ie, VAR_ie, IDispatch_ie **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI close() override { return S_OK; }
        HRESULT WINAPI clear() override { return S_OK; }
        HRESULT WINAPI queryCommandSupported(WCHAR *, int16_t *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return S_OK; }
        HRESULT WINAPI queryCommandEnabled(WCHAR *, int16_t *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return S_OK; }
        HRESULT WINAPI queryCommandState(WCHAR *, int16_t *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return S_OK; }
        HRESULT WINAPI queryCommandIndeterm(WCHAR *, int16_t *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return S_OK; }
        HRESULT WINAPI queryCommandText(WCHAR *, WCHAR **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI queryCommandValue(WCHAR *, VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI execCommand(WCHAR *, int16_t, VAR_ie, int16_t *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return S_OK; }
        HRESULT WINAPI execCommandShowHelp(WCHAR *, int16_t *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return S_OK; }
        HRESULT WINAPI createElement(WCHAR *, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_onhelp(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onhelp(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onclick(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onclick(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_ondblclick(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_ondblclick(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onkeyup(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onkeyup(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onkeydown(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onkeydown(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onkeypress(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onkeypress(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onmouseup(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onmouseup(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onmousedown(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onmousedown(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onmousemove(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onmousemove(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onmouseout(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onmouseout(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onmouseover(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onmouseover(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onreadystatechange(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onreadystatechange(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onafterupdate(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onafterupdate(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onrowexit(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onrowexit(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onrowenter(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onrowenter(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_ondragstart(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_ondragstart(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onselectstart(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onselectstart(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI elementFromPoint(LONG, LONG, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI get_parentWindow(IHTMLWindow2_ie **p) override
        {
            if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
            o->AddRef();
            *p = &o->window_;
            return S_OK;
        }
        HRESULT WINAPI get_styleSheets(void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI put_onbeforeupdate(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onbeforeupdate(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI put_onerrorupdate(VAR_ie) override { return S_OK; }
        HRESULT WINAPI get_onerrorupdate(VAR_ie *) override { return E_NOTIMPL; }
        HRESULT WINAPI toString(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; *p = alloc_bstr(u"[object HTMLDocument]"); return *p ? S_OK : E_OUTOFMEMORY; }
        HRESULT WINAPI createStyleSheet(WCHAR *, LONG, void **p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = nullptr; return E_NOTIMPL; }
    } doc_;

    /* ---- WebBrowser OLE / Control / ConnectionPoint / Persist tearoffs ---- */

    struct OleObjTearoff final : IOleObject_ie {
        WebBrowserImpl *o;
        explicit OleObjTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI SetClientSite(IOleClientSite_ie *pClientSite) override { return o->set_client_site(pClientSite, false); }
        HRESULT WINAPI GetClientSite(IOleClientSite_ie **ppClientSite) override
        {
            if (!ppClientSite || !tt_mem_writable(ppClientSite, sizeof(*ppClientSite))) return E_POINTER;
            GuestRef<IOleClientSite_ie> s;
            { tt::ScopedLock lk(o->mu_); s = o->site_; }
            *ppClientSite = s.detach();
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
            if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
            *pp = new (std::nothrow) WebBrowserEnumVerbs();
            return *pp ? S_OK : E_OUTOFMEMORY;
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
            if (!psz || !tt_mem_writable(psz, sizeof(*psz))) return E_POINTER;
            static const WCHAR kType[] = { 'M','i','c','r','o','s','o','f','t',' ','W','e','b',' ','B','r','o','w','s','e','r',0 };
            *psz = tt_co_wcsdup_alloc(kType);
            return *psz ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI SetExtent(DWORD, const SIZE_ie *psizel) override
        {
            if (!psizel || !tt_mem_readable(psizel, sizeof(SIZE_ie))) return E_POINTER;
            SIZE_ie sz{};
            memcpy(&sz, psizel, sizeof(sz));
            tt::ScopedLock lk(o->mu_);
            o->extent_ = sz;
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD, SIZE_ie *psizel) override
        {
            if (!psizel || !tt_mem_writable(psizel, sizeof(SIZE_ie))) return E_POINTER;
            SIZE_ie sz{};
            { tt::ScopedLock lk(o->mu_); sz = o->extent_; }
            memcpy(psizel, &sz, sizeof(sz));
            return S_OK;
        }
        HRESULT WINAPI Advise(IAdviseSink_ie *pAdvSink, DWORD *pdwConnection) override
        {
            if (pdwConnection && !tt_mem_writable(pdwConnection, sizeof(*pdwConnection))) return E_POINTER;
            if (pdwConnection) *pdwConnection = 0;
            if (!pAdvSink || !pdwConnection || !probe_com_slot(pAdvSink, 1)) return E_INVALIDARG;
            GuestRef<IAdviseSink_ie> ref(pAdvSink, true);
            tt::ScopedLock lk(o->mu_);
            DWORD cookie = o->next_adv_cookie_++;
            o->ole_advises_.emplace_back(cookie, std::move(ref));
            *pdwConnection = cookie;
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwConnection) override
        {
            GuestRef<IAdviseSink_ie> drop;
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
            if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_POINTER;
            *pp = nullptr;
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
            tt::ScopedLock lk(o->mu_);
            *phwnd = o->hwnd_;
            return S_OK;
        }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
        HRESULT WINAPI InPlaceDeactivate() override { return o->deactivate_inplace(); }
        HRESULT WINAPI UIDeactivate() override { return o->deactivate_ui(); }
        HRESULT WINAPI SetObjectRects(const RECT_ie *lprcPosRect, const RECT_ie *) override
        {
            if (!lprcPosRect || !tt_mem_readable(lprcPosRect, sizeof(RECT_ie))) return E_POINTER;
            RECT_ie r{};
            memcpy(&r, lprcPosRect, sizeof(r));
            HWND h = nullptr;
            { tt::ScopedLock lk(o->mu_); o->pos_rect_ = r; h = o->hwnd_; }
            if (h) {
                typedef BOOL (WINAPI *swp_fn)(HWND, HWND, int, int, int, int, UINT);
                static void *swp_s;
                auto swp = ie_fn<swp_fn>(&swp_s, "user32", "SetWindowPos");
                if (swp) swp(h, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top, 0x0014u /* SWP_NOZORDER|SWP_NOACTIVATE */);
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
            if (!lpmsg || !tt_mem_readable(lpmsg, sizeof(MSG_ie))) return E_INVALIDARG;
            MSG_ie msg{};
            memcpy(&msg, lpmsg, sizeof(msg));
            bool active = false;
            GuestRef<IDocHostUIHandler_ie> hui;
            GuestRef<IOleControlSite_ie> cs;
            {
                tt::ScopedLock lk(o->mu_);
                active = o->doc_ui_active_;
                hui = o->host_ui_;
                cs = o->control_site_;
            }
            if (!active) return S_FALSE;
            if (hui && probe_com_slot(hui.p, 12)) {
                HRESULT hr;
                { tt::AppCall app; hr = hui.p->TranslateAccelerator(lpmsg, &CGID_MSHTML_ie, 0); }
                if (hr == S_OK) return S_OK;
            }
            if (msg.message == 0x0100 /* WM_KEYDOWN */ && msg.wParam == 0x74 /* VK_F5 */)
                return S_OK;
            if (cs && probe_com_slot(cs.p, 7)) {
                HRESULT hr;
                { tt::AppCall app; hr = cs.p->TranslateAccelerator(lpmsg, 0); }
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
        explicit ViewObjTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI Draw(DWORD, LONG, void *, void *, HDC, HDC, const RECT_ie *, const RECT_ie *, void *, ULONG_PTR) override { return S_OK; }
        HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HDC, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
        HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *p) override { if (p && tt_mem_writable(p, sizeof(*p))) *p = 0; return E_NOTIMPL; }
        HRESULT WINAPI Unfreeze(DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, IAdviseSink_ie *pAdvSink) override
        {
            GuestRef<IAdviseSink_ie> next;
            if (pAdvSink) {
                if (!probe_com_slot(pAdvSink, 1)) return E_INVALIDARG;
                next.reset(pAdvSink, true);
            }
            GuestRef<IAdviseSink_ie> old;
            {
                tt::ScopedLock lk(o->mu_);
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
            if (ppAdvSink && !tt_mem_writable(ppAdvSink, sizeof(*ppAdvSink))) return E_POINTER;
            DWORD a = 0, f = 0;
            GuestRef<IAdviseSink_ie> s;
            {
                tt::ScopedLock lk(o->mu_);
                a = o->view_aspects_;
                f = o->view_advf_;
                s = o->view_sink_;
            }
            if (pAspects) *pAspects = a;
            if (pAdvf) *pAdvf = f;
            if (ppAdvSink) *ppAdvSink = s.detach();
            return S_OK;
        }
        HRESULT WINAPI GetExtent(DWORD dwDrawAspect, LONG, void *, SIZE_ie *lpsizel) override
        {
            return o->ole_obj_.GetExtent(dwDrawAspect, lpsizel);
        }
    } view_obj_;

    struct ClassInfoTearoff final : IProvideClassInfo2_ie {
        WebBrowserImpl *o;
        explicit ClassInfoTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetClassInfo(ITypeInfo_ie **ppTI) override
        {
            if (!ppTI || !tt_mem_writable(ppTI, sizeof(*ppTI))) return E_POINTER;
            *ppTI = new (std::nothrow) ClassTypeInfo(o->clsid_);
            return *ppTI ? S_OK : E_OUTOFMEMORY;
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
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *p = tt_refiid_ptr(iid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            if (*p == IID_IUnknown || *p == IID_IConnectionPoint_ie) {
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
            if (!ppCPC || !tt_mem_writable(ppCPC, sizeof(*ppCPC))) return E_POINTER;
            o->AddRef();
            *ppCPC = &o->cpc_;
            return S_OK;
        }
        HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) override
        {
            if (!pdwCookie || !tt_mem_writable(pdwCookie, sizeof(*pdwCookie))) return E_POINTER;
            *pdwCookie = 0;
            if (!pUnkSink || !probe_com_slot(pUnkSink, 0)) return E_POINTER;
            if (iid_ == IID_IPropertyNotifySink_ie) {
                void *qi_out = nullptr;
                HRESULT hr;
                { tt::AppCall app; hr = pUnkSink->QueryInterface(IID_IPropertyNotifySink_ie, &qi_out); }
                if (FAILED(hr) || !qi_out) return CONNECT_E_CANNOTCONNECT_ie;
                GuestRef<tt::IUnknown> ref(static_cast<tt::IUnknown *>(qi_out), false);
                tt::ScopedLock lk(o->mu_);
                DWORD c = o->next_cp_cookie_++;
                o->prop_sinks_.emplace_back(c, std::move(ref));
                *pdwCookie = c;
                return S_OK;
            }
            void *qi_out = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = pUnkSink->QueryInterface(iid_, &qi_out); }
            if (FAILED(hr) || !qi_out) {
                tt::AppCall app;
                hr = pUnkSink->QueryInterface(IID_IDispatch_ie, &qi_out);
            }
            if (FAILED(hr) || !qi_out) return CONNECT_E_CANNOTCONNECT_ie;
            GuestRef<IDispatch_ie> ref(static_cast<IDispatch_ie *>(qi_out), false);
            tt::ScopedLock lk(o->mu_);
            DWORD c = o->next_cp_cookie_++;
            o->event_sinks_.emplace_back(c, std::move(ref));
            *pdwCookie = c;
            return S_OK;
        }
        HRESULT WINAPI Unadvise(DWORD dwCookie) override
        {
            if (iid_ == IID_IPropertyNotifySink_ie) {
                GuestRef<tt::IUnknown> drop;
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
            GuestRef<IDispatch_ie> drop;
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
            if (!ppCP || !tt_mem_writable(ppCP, sizeof(*ppCP))) return E_POINTER;
            *ppCP = nullptr;
            const GUID *p = tt_refiid_ptr(riid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            GUID g{};
            memcpy(&g, p, sizeof(GUID));
            if (g == DIID_DWebBrowserEvents2_ie) {
                o->AddRef();
                *ppCP = &o->cp_events2_;
                return S_OK;
            }
            if (g == DIID_DWebBrowserEvents_ie) {
                o->AddRef();
                *ppCP = &o->cp_events_;
                return S_OK;
            }
            if (g == IID_IPropertyNotifySink_ie) {
                o->AddRef();
                *ppCP = &o->cp_prop_;
                return S_OK;
            }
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
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI InitNew(void *) override { return S_OK; }
        HRESULT WINAPI Load(void *) override { return S_OK; }
        HRESULT WINAPI Save(void *, BOOL) override { return S_OK; }
        HRESULT WINAPI SaveCompleted(void *) override { return S_OK; }
        HRESULT WINAPI HandsOffStorage() override { return S_OK; }
    } persist_stg_;

    struct PersistStreamInitTearoff final : IPersistStreamInit_ie {
        WebBrowserImpl *o;
        explicit PersistStreamInitTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetClassID(GUID *g) override { if (!g || !tt_mem_writable(g, sizeof(*g))) return E_POINTER; *g = o->clsid_; return S_OK; }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(void *) override { return S_OK; }
        HRESULT WINAPI Save(void *, BOOL) override { return S_OK; }
        HRESULT WINAPI GetSizeMax(uint64_t *cb) override { if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return S_OK; }
        HRESULT WINAPI InitNew() override { return S_OK; }
    } persist_stm_;

    struct PersistMemoryTearoff final : IPersistMemory_ie {
        WebBrowserImpl *o;
        explicit PersistMemoryTearoff(WebBrowserImpl *w) : o(w) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI GetClassID(GUID *g) override { if (!g || !tt_mem_writable(g, sizeof(*g))) return E_POINTER; *g = o->clsid_; return S_OK; }
        HRESULT WINAPI IsDirty() override { return S_FALSE; }
        HRESULT WINAPI Load(void *, ULONG) override { return S_OK; }
        HRESULT WINAPI Save(void *, BOOL, ULONG) override { return S_OK; }
        HRESULT WINAPI GetSizeMax(ULONG *cb) override { if (cb && tt_mem_writable(cb, sizeof(*cb))) *cb = 0; return S_OK; }
        HRESULT WINAPI InitNew() override { return S_OK; }
    } persist_mem_;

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
        HRESULT WINAPI QueryStatus(const GUID *pguidCmdGroup, ULONG cCmds, OLECMD_ie *prgCmds, void *) override
        {
            (void)pguidCmdGroup;
            size_t bytes = 0;
            if (cCmds == 0) return S_OK;
            if (!prgCmds || !tt::checked_mul((size_t)cCmds, sizeof(OLECMD_ie), &bytes) || !tt_mem_writable(prgCmds, bytes))
                return E_POINTER;
            bool loaded = false;
            { tt::ScopedLock lk(o->mu_); loaded = o->doc_loaded_; }
            if (!loaded) return OLECMDERR_E_CANCELED_ie; /* 0x80040104 */
            for (ULONG i = 0; i < cCmds; i++) {
                OLECMD_ie c{};
                memcpy(&c, prgCmds + i, sizeof(c));
                if (c.cmdID == OLECMDID_SPELL_ie) c.cmdf = OLECMDF_SUPPORTED_ie;
                else if (c.cmdID == OLECMDID_REFRESH_ie) c.cmdf = OLECMDF_SUPPORTED_ie | OLECMDF_ENABLED_ie;
                else if (c.cmdID == OLECMDID_STOP_ie) c.cmdf = OLECMDF_ENABLED_ie;
                else c.cmdf = 0;
                memcpy(prgCmds + i, &c, sizeof(c));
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
            if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
            *ppv = nullptr;
            const GUID *ps = tt_refiid_ptr(guidService);
            const GUID *pi = tt_refiid_ptr(riid);
            if (!ps || !pi || !tt_mem_readable(ps, sizeof(GUID)) || !tt_mem_readable(pi, sizeof(GUID)))
                return E_INVALIDARG;
            GUID s{}, r{};
            memcpy(&s, ps, sizeof(GUID));
            memcpy(&r, pi, sizeof(GUID));
            if (s == IID_IHTMLWindow2_ie) { /* SID_SHTMLWindow */
                return o->window_.QueryInterface(r, ppv);
            }
            if (s == IID_IWebBrowserApp_ie || s == IID_IHlinkFrame_ie || s == IID_ITargetFrame_ie) {
                return o->QueryInterface(r, ppv);
            }
            return E_FAIL;
        }
    } sp_;

    struct SelfPin {
        WebBrowserImpl *w;
        explicit SelfPin(WebBrowserImpl *p) : w(p) { w->inner_addref(); }
        ~SelfPin() { w->inner_release(); }
    };

    /* ---- Event dispatch helpers (ALWAYS called off-lock!) ---- */

    std::vector<GuestRef<IDispatch_ie>> snapshot_sinks()
    {
        tt::ScopedLock lk(mu_);
        std::vector<GuestRef<IDispatch_ie>> out;
        out.reserve(event_sinks_.size());
        for (const auto &kv : event_sinks_) out.push_back(kv.second);
        return out;
    }

    void fire_event(LONG dispid, VAR_ie *args, UINT cArgs)
    {
        auto sinks = snapshot_sinks();
        if (sinks.empty()) return;
        DISPPARAMS_ie dp{};
        dp.rgvarg = cArgs ? args : nullptr;
        dp.cArgs = cArgs;
        for (auto &s : sinks) {
            if (s && probe_com_slot(s.p, 6)) {
                tt::AppCall app;
                s.p->Invoke(dispid, GUID_NULL_ie, 0, 1 /* DISPATCH_METHOD */, &dp, nullptr, nullptr, nullptr);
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
        WCHAR *b = alloc_bstr(s);
        VAR_ie a{};
        a.vt = VT_BSTR;
        a.bstr = b;
        fire_event(dispid, &a, 1);
        tt_SysFreeString(b);
    }

    void fire_command_state(DWORD cmd, bool enabled)
    {
        VAR_ie a[2]{};
        a[0].vt = VT_BOOL;
        a[0].i2 = enabled ? VARIANT_TRUE_ie : VARIANT_FALSE_ie;
        a[1].vt = VT_I4;
        a[1].i4 = (int32_t)cmd;
        fire_event(DISPID_COMMANDSTATECHANGE_ie, a, 2);
    }

    void fire_progress(LONG progress, LONG max_progress)
    {
        VAR_ie a[2]{};
        a[0].vt = VT_I4;
        a[0].i4 = max_progress;
        a[1].vt = VT_I4;
        a[1].i4 = progress;
        fire_event(DISPID_PROGRESSCHANGE_ie, a, 2);
    }

    void fire_before_navigate2(const std::u16string &url, LONG flags, const std::u16string &headers, bool &cancelled)
    {
        cancelled = false;
        WCHAR *burl = alloc_bstr(url);
        WCHAR *bhdr = headers.empty() ? nullptr : alloc_bstr(headers);
        VAR_ie vUrl{}, vFlags{}, vFrame{}, vPostEmpty{}, vPostRef{}, vHeaders{};
        vUrl.vt = VT_BSTR; vUrl.bstr = burl;
        vFlags.vt = VT_I4; vFlags.i4 = flags;
        vFrame.vt = VT_BSTR; vFrame.bstr = nullptr;
        vPostEmpty.vt = VT_EMPTY;
        vPostRef.vt = VT_VARIANT | VT_BYREF; vPostRef.pvar = &vPostEmpty;
        vHeaders.vt = VT_BSTR; vHeaders.bstr = bhdr;
        int16_t cancel = VARIANT_FALSE_ie;

        VAR_ie a[7]{};
        a[0].vt = VT_BOOL | VT_BYREF; a[0].pbool = &cancel;
        a[1].vt = VT_VARIANT | VT_BYREF; a[1].pvar = &vHeaders;
        a[2].vt = VT_VARIANT | VT_BYREF; a[2].pvar = &vPostRef;
        a[3].vt = VT_VARIANT | VT_BYREF; a[3].pvar = &vFrame;
        a[4].vt = VT_VARIANT | VT_BYREF; a[4].pvar = &vFlags;
        a[5].vt = VT_VARIANT | VT_BYREF; a[5].pvar = &vUrl;
        a[6].vt = VT_DISPATCH; a[6].p = static_cast<IDispatch_ie *>(this);
        fire_event(DISPID_BEFORENAVIGATE2_ie, a, 7);
        cancelled = (cancel != VARIANT_FALSE_ie);
        tt_SysFreeString(burl);
        if (bhdr) tt_SysFreeString(bhdr);
    }

    void fire_nav_url_event(LONG dispid, const std::u16string &url)
    {
        WCHAR *burl = alloc_bstr(url);
        VAR_ie vUrl{};
        vUrl.vt = VT_BSTR; vUrl.bstr = burl;
        VAR_ie a[2]{};
        a[0].vt = VT_VARIANT | VT_BYREF; a[0].pvar = &vUrl;
        a[1].vt = VT_DISPATCH; a[1].p = static_cast<IDispatch_ie *>(this);
        fire_event(dispid, a, 2);
        tt_SysFreeString(burl);
    }

    void fire_navigate_error(const std::u16string &url, LONG status_code)
    {
        WCHAR *burl = alloc_bstr(url);
        VAR_ie vUrl{}, vFrame{}, vStatus{};
        vUrl.vt = VT_BSTR; vUrl.bstr = burl;
        vFrame.vt = VT_BSTR; vFrame.bstr = nullptr;
        vStatus.vt = VT_I4; vStatus.i4 = status_code;
        int16_t cancel = VARIANT_FALSE_ie;
        VAR_ie a[5]{};
        a[0].vt = VT_BOOL | VT_BYREF; a[0].pbool = &cancel;
        a[1].vt = VT_VARIANT | VT_BYREF; a[1].pvar = &vStatus;
        a[2].vt = VT_VARIANT | VT_BYREF; a[2].pvar = &vFrame;
        a[3].vt = VT_VARIANT | VT_BYREF; a[3].pvar = &vUrl;
        a[4].vt = VT_DISPATCH; a[4].p = static_cast<IDispatch_ie *>(this);
        fire_event(DISPID_NAVIGATEERROR_ie, a, 5);
        tt_SysFreeString(burl);
    }

    void fire_window_closing()
    {
        int16_t cancel = VARIANT_FALSE_ie;
        VAR_ie a[2]{};
        a[0].vt = VT_BOOL | VT_BYREF; a[0].pbool = &cancel;
        a[1].vt = VT_BOOL; a[1].i2 = VARIANT_FALSE_ie;
        fire_event(DISPID_WINDOWCLOSING_ie, a, 2);
    }

    /* ---- Ambient property query helper (off-lock) ---- */

    bool query_ambient(const GuestRef<IDispatch_ie> &disp, LONG dispid, bool pass_arg_err, VAR_ie *res_out)
    {
        if (!disp || !probe_com_slot(disp.p, 6)) return false;
        DISPPARAMS_ie dp{};
        VAR_ie res{};
        UINT arg_err = 0;
        HRESULT hr;
        {
            tt::AppCall app;
            hr = disp.p->Invoke(dispid, GUID_NULL_ie, 0, 2 /* DISPATCH_PROPERTYGET */, &dp, &res,
                                nullptr, pass_arg_err ? &arg_err : nullptr);
        }
        if (res_out) *res_out = res;
        return SUCCEEDED(hr);
    }

    HRESULT on_ambient_property_change(LONG dispID)
    {
        GuestRef<IDispatch_ie> amb;
        { tt::ScopedLock lk(mu_); amb = host_ambient_; }
        if (!amb) {
            if (dispID == DISPID_AMBIENT_SILENT_ie) { tt::ScopedLock lk(mu_); silent_ = false; }
            else if (dispID == DISPID_AMBIENT_OFFLINEIFNOTCONN_ie) { tt::ScopedLock lk(mu_); offline_ = false; }
            return S_OK;
        }
        auto upd_silent = [&]() {
            VAR_ie r{};
            if (query_ambient(amb, DISPID_AMBIENT_SILENT_ie, false, &r) && r.vt == VT_BOOL) {
                tt::ScopedLock lk(mu_);
                silent_ = (r.i2 != 0);
            }
        };
        auto upd_offline = [&]() {
            VAR_ie r{};
            if (query_ambient(amb, DISPID_AMBIENT_OFFLINEIFNOTCONN_ie, false, &r) && r.vt == VT_BOOL) {
                tt::ScopedLock lk(mu_);
                offline_ = (r.i2 != 0);
            }
        };
        if (dispID == DISPID_AMBIENT_SILENT_ie) {
            upd_silent();
        } else if (dispID == DISPID_AMBIENT_OFFLINEIFNOTCONN_ie) {
            upd_offline();
        }
        return S_OK;
    }

    /* ---- Container IOleCommandTarget exec helpers (off-lock) ---- */

    void exec_container_i4(const GuestRef<IOleCommandTarget_ie> &ct, DWORD cmd, DWORD opt, int32_t val)
    {
        if (!ct || !probe_com_slot(ct.p, 4)) return;
        VAR_ie v{};
        v.vt = VT_I4;
        v.i4 = val;
        tt::AppCall app;
        ct.p->Exec(nullptr, cmd, opt, &v, nullptr);
    }

    /* ---- SetClientSite / Close / DoVerb ---- */

    HRESULT set_client_site(IOleClientSite_ie *pClientSite, bool is_restore)
    {
        SelfPin pin(this);
        if (pClientSite && !probe_com_slot(pClientSite, 0)) return E_INVALIDARG;

        if (!pClientSite) {
            bool stop_initial = false;
            GuestRef<IOleCommandTarget_ie> ct;
            HWND old_hwnd = nullptr;
            {
                tt::ScopedLock lk(mu_);
                stop_initial = has_doc_ && !doc_loaded_;
                nav_pending_ = false;
                nav_seq_++;
                ct = container_olecmd_;
                old_hwnd = hwnd_;
                hwnd_ = nullptr;
                inplace_active_ = false;
                ui_active_ = false;
                doc_ui_active_ = false;
            }
            if (stop_initial) {
                if (ct) {
                    exec_container_i4(ct, OLECMDID_SETDOWNLOADSTATE_ie, 0, 0);
                    fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0);
                }
                fire_command_state(CSC_NAVIGATEBACK_ie, false);
                fire_command_state(CSC_NAVIGATEFORWARD_ie, false);
                fire_command_state(CSC_UPDATECOMMANDS_ie, false);
            }
            if (old_hwnd) destroy_wb_window(old_hwnd);

            /* Release old site & container interfaces off-lock. */
            GuestRef<IOleClientSite_ie> d1;
            GuestRef<IOleContainer_ie> d2;
            GuestRef<IOleCommandTarget_ie> d3;
            GuestRef<IOleInPlaceSite_ie> d4;
            GuestRef<IOleInPlaceSiteEx_ie> d5;
            GuestRef<IOleInPlaceFrame_ie> d6;
            GuestRef<IOleInPlaceUIWindow_ie> d7;
            GuestRef<IOleControlSite_ie> d8;
            GuestRef<IDocHostUIHandler_ie> d9;
            GuestRef<IDocHostUIHandler2_ie> d10;
            GuestRef<IServiceProvider_ie> d11;
            GuestRef<IDispatch_ie> d12;
            bool dec_net = false;
            {
                tt::ScopedLock lk(mu_);
                d1 = std::move(site_);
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
            return S_OK;
        }

        /* Attaching or replacing a non-null client site. */
        bool had_site = false;
        HWND existing_hwnd = nullptr;
        {
            tt::ScopedLock lk(mu_);
            had_site = (bool)site_;
            existing_hwnd = hwnd_;
        }
        GuestRef<IOleClientSite_ie> new_site(pClientSite, true);
        GuestRef<IOleContainer_ie> new_cont;
        GuestRef<IOleCommandTarget_ie> new_ct;
        if (!had_site || is_restore) {
            if (probe_com_slot(pClientSite, 5)) {
                IOleContainer_ie *raw_c = nullptr;
                HRESULT chr;
                { tt::AppCall app; chr = pClientSite->GetContainer(&raw_c); }
                if (SUCCEEDED(chr) && raw_c) {
                    new_cont.reset(raw_c, false);
                    if (probe_com_slot(raw_c, 0)) {
                        void *ct_raw = nullptr;
                        HRESULT qhr;
                        { tt::AppCall app; qhr = raw_c->QueryInterface(IID_IOleCommandTarget_ie, &ct_raw); }
                        if (SUCCEEDED(qhr) && ct_raw)
                            new_ct.reset(static_cast<IOleCommandTarget_ie *>(ct_raw), false);
                    }
                }
            }
        }

        auto qi_site = [&](const GUID &iid) -> void * {
            void *p = nullptr;
            HRESULT qhr;
            { tt::AppCall app; qhr = pClientSite->QueryInterface(iid, &p); }
            return SUCCEEDED(qhr) ? p : nullptr;
        };

        GuestRef<IOleInPlaceSite_ie> new_ips(static_cast<IOleInPlaceSite_ie *>(qi_site(IID_IOleInPlaceSite_ie)), false);
        GuestRef<IOleInPlaceSiteEx_ie> new_ipex(static_cast<IOleInPlaceSiteEx_ie *>(qi_site(IID_IOleInPlaceSiteEx_ie)), false);
        GuestRef<IDispatch_ie> new_amb(static_cast<IDispatch_ie *>(qi_site(IID_IDispatch_ie)), false);
        GuestRef<IOleControlSite_ie> new_cs(static_cast<IOleControlSite_ie *>(qi_site(IID_IOleControlSite_ie)), false);
        GuestRef<IDocHostUIHandler_ie> new_hui(static_cast<IDocHostUIHandler_ie *>(qi_site(IID_IDocHostUIHandler_ie)), false);
        GuestRef<IDocHostUIHandler2_ie> new_hui2(static_cast<IDocHostUIHandler2_ie *>(qi_site(IID_IDocHostUIHandler2_ie)), false);
        GuestRef<IServiceProvider_ie> new_sp(static_cast<IServiceProvider_ie *>(qi_site(IID_IServiceProvider_ie)), false);

        HWND parent_hwnd = nullptr;
        if (new_ips && probe_com_slot(new_ips.p, 3)) {
            tt::AppCall app;
            new_ips.p->GetWindow(&parent_hwnd);
        }

        /* Query initial ambient properties (OFFLINEIFNOTCONNECTED, SILENT). */
        bool off = false, sil = false;
        VAR_ie vr{};
        if (query_ambient(new_amb, DISPID_AMBIENT_OFFLINEIFNOTCONN_ie, false, &vr) && vr.vt == VT_BOOL)
            off = (vr.i2 != 0);
        vr = VAR_ie{};
        if (query_ambient(new_amb, DISPID_AMBIENT_SILENT_ie, false, &vr) && vr.vt == VT_BOOL)
            sil = (vr.i2 != 0);

        HWND created_hwnd = existing_hwnd;
        if (!created_hwnd) {
            created_hwnd = create_wb_window(false, parent_hwnd, nullptr);
            if (created_hwnd) wb_register_hwnd(created_hwnd, this);
        }

        /* Swap state under lock; drop old refs off-lock. */
        GuestRef<IOleClientSite_ie> o1;
        GuestRef<IOleContainer_ie> o2;
        GuestRef<IOleCommandTarget_ie> o3;
        GuestRef<IOleInPlaceSite_ie> o4;
        GuestRef<IOleInPlaceSiteEx_ie> o5;
        GuestRef<IOleControlSite_ie> o8;
        GuestRef<IDocHostUIHandler_ie> o9;
        GuestRef<IDocHostUIHandler2_ie> o10;
        GuestRef<IServiceProvider_ie> o11;
        GuestRef<IDispatch_ie> o12;
        bool inc_net = false;
        {
            tt::ScopedLock lk(mu_);
            o1 = std::move(site_); site_ = std::move(new_site);
            saved_site_ = site_;
            if (!had_site || is_restore) {
                o2 = std::move(container_); container_ = std::move(new_cont);
                o3 = std::move(container_olecmd_); container_olecmd_ = std::move(new_ct);
            }
            o4 = std::move(inplace_site_); inplace_site_ = std::move(new_ips);
            o5 = std::move(inplace_site_ex_); inplace_site_ex_ = std::move(new_ipex);
            o8 = std::move(control_site_); control_site_ = std::move(new_cs);
            o9 = std::move(host_ui_); host_ui_ = std::move(new_hui);
            o10 = std::move(host_ui2_); host_ui2_ = std::move(new_hui2);
            o11 = std::move(host_sp_); host_sp_ = std::move(new_sp);
            o12 = std::move(host_ambient_); host_ambient_ = std::move(new_amb);
            offline_ = off;
            silent_ = sil;
            hwnd_ = created_hwnd;
            if (!has_net_session_) { has_net_session_ = true; inc_net = true; }
        }
        if (inc_net) tt_ieframe_net_session_count(1);
        return S_OK;
    }

    HRESULT deactivate_ui()
    {
        GuestRef<IOleInPlaceFrame_ie> fr;
        GuestRef<IOleInPlaceUIWindow_ie> uiw;
        GuestRef<IOleInPlaceSite_ie> ips;
        GuestRef<IOleControlSite_ie> cs;
        {
            tt::ScopedLock lk(mu_);
            if (!ui_active_) return S_OK;
            ui_active_ = false;
            doc_ui_active_ = false;
            fr = frame_;
            uiw = ui_window_;
            ips = inplace_site_;
            cs = control_site_;
        }
        if (fr && probe_com_slot(fr.p, 8)) { tt::AppCall app; fr.p->SetActiveObject(nullptr, nullptr); }
        if (uiw && probe_com_slot(uiw.p, 8)) { tt::AppCall app; uiw.p->SetActiveObject(nullptr, nullptr); }
        if (ips && probe_com_slot(ips.p, 10)) { tt::AppCall app; ips.p->OnUIDeactivate(FALSE); }
        if (cs && probe_com_slot(cs.p, 8)) { tt::AppCall app; cs.p->OnFocus(FALSE); }
        return S_OK;
    }

    HRESULT deactivate_inplace()
    {
        deactivate_ui();
        GuestRef<IOleInPlaceSite_ie> ips;
        GuestRef<IOleInPlaceFrame_ie> drop_fr;
        GuestRef<IOleInPlaceUIWindow_ie> drop_uiw;
        {
            tt::ScopedLock lk(mu_);
            if (!inplace_active_) return S_OK;
            inplace_active_ = false;
            ips = inplace_site_;
            drop_fr = std::move(frame_);
            drop_uiw = std::move(ui_window_);
        }
        if (ips && probe_com_slot(ips.p, 11)) { tt::AppCall app; ips.p->OnInPlaceDeactivate(); }
        return S_OK;
    }

    HRESULT activate_inplace()
    {
        GuestRef<IOleClientSite_ie> cs;
        GuestRef<IOleInPlaceSite_ie> ips;
        HWND h = nullptr;
        {
            tt::ScopedLock lk(mu_);
            if (inplace_active_) return S_OK;
            cs = site_;
            ips = inplace_site_;
            h = hwnd_;
        }
        if (!cs || !ips) return S_OK;

        HRESULT hr = S_OK;
        if (probe_com_slot(ips.p, 5)) { tt::AppCall app; hr = ips.p->CanInPlaceActivate(); }
        if (hr != S_OK) return E_FAIL;

        HWND parent = nullptr;
        if (probe_com_slot(ips.p, 3)) { tt::AppCall app; ips.p->GetWindow(&parent); }
        if (probe_com_slot(ips.p, 6)) { tt::AppCall app; ips.p->OnInPlaceActivate(); }

        IOleInPlaceFrame_ie *raw_fr = nullptr;
        IOleInPlaceUIWindow_ie *raw_uiw = nullptr;
        RECT_ie pos{}, clip{};
        OIFI_ie fi{};
        fi.cb = sizeof(fi);
        if (probe_com_slot(ips.p, 8)) {
            tt::AppCall app;
            ips.p->GetWindowContext(&raw_fr, &raw_uiw, &pos, &clip, &fi);
        }
        GuestRef<IOleInPlaceFrame_ie> fr(raw_fr, false);
        GuestRef<IOleInPlaceUIWindow_ie> uiw(raw_uiw, false);

        if (probe_com_slot(cs.p, 6)) { tt::AppCall app; cs.p->ShowObject(); }
        if (probe_com_slot(cs.p, 5)) {
            IOleContainer_ie *tmpc = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = cs.p->GetContainer(&tmpc); }
            if (SUCCEEDED(chr) && tmpc) safe_release(tmpc);
        }
        if (fr && probe_com_slot(fr.p, 3)) {
            HWND fhw = nullptr;
            tt::AppCall app;
            fr.p->GetWindow(&fhw);
        }
        if (h) {
            typedef BOOL (WINAPI *swp_fn)(HWND, HWND, int, int, int, int, UINT);
            static void *swp_s;
            auto swp = ie_fn<swp_fn>(&swp_s, "user32", "SetWindowPos");
            if (swp) swp(h, nullptr, pos.left, pos.top, pos.right - pos.left, pos.bottom - pos.top, 0x0054u /* SWP_SHOWWINDOW|SWP_NOZORDER|SWP_NOACTIVATE */);
        }
        GuestRef<IOleInPlaceFrame_ie> old_fr;
        GuestRef<IOleInPlaceUIWindow_ie> old_uiw;
        {
            tt::ScopedLock lk(mu_);
            old_fr = std::move(frame_); frame_ = std::move(fr);
            old_uiw = std::move(ui_window_); ui_window_ = std::move(uiw);
            pos_rect_ = pos;
            inplace_active_ = true;
        }
        return S_OK;
    }

    HRESULT activate_ui()
    {
        HRESULT hr = activate_inplace();
        if (FAILED(hr)) return hr;
        GuestRef<IOleInPlaceSite_ie> ips;
        GuestRef<IOleInPlaceFrame_ie> fr;
        GuestRef<IOleInPlaceUIWindow_ie> uiw;
        GuestRef<IOleControlSite_ie> ctrl;
        HWND h = nullptr;
        {
            tt::ScopedLock lk(mu_);
            if (ui_active_) return S_OK;
            ui_active_ = true;
            ips = inplace_site_;
            fr = frame_;
            uiw = ui_window_;
            ctrl = control_site_;
            h = hwnd_;
        }
        static const WCHAR kItem[] = { 'i','t','e','m',0 };
        if (ips && probe_com_slot(ips.p, 7)) { tt::AppCall app; ips.p->OnUIActivate(); }
        if (fr && probe_com_slot(fr.p, 8)) { tt::AppCall app; fr.p->SetActiveObject(&inplace_active_obj_, kItem); }
        if (uiw && probe_com_slot(uiw.p, 8)) { tt::AppCall app; uiw.p->SetActiveObject(&inplace_active_obj_, kItem); }
        if (fr && probe_com_slot(fr.p, 10)) { tt::AppCall app; fr.p->SetMenu(nullptr, nullptr, h); }
        if (ctrl && probe_com_slot(ctrl.p, 8)) { tt::AppCall app; ctrl.p->OnFocus(TRUE); }
        return S_OK;
    }

    HRESULT ole_do_verb(LONG iVerb, MSG_ie *, IOleClientSite_ie *, LONG, HWND, const RECT_ie *)
    {
        if (iVerb == OLEIVERB_HIDE_ie) {
            GuestRef<IOleClientSite_ie> restore;
            {
                tt::ScopedLock lk(mu_);
                if (!site_ && saved_site_) restore = saved_site_;
            }
            if (restore) set_client_site(restore.p, true);
            deactivate_inplace();
            HWND h = nullptr;
            { tt::ScopedLock lk(mu_); h = hwnd_; }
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
        SelfPin pin(this);
        deactivate_inplace();
        bool stop_initial = false;
        GuestRef<IOleCommandTarget_ie> ct;
        {
            tt::ScopedLock lk(mu_);
            stop_initial = has_doc_ && !doc_loaded_;
            has_doc_ = false;
            nav_pending_ = false;
            nav_seq_++;
            ct = container_olecmd_;
        }
        if (stop_initial) {
            fire_command_state(CSC_NAVIGATEBACK_ie, false);
            fire_command_state(CSC_NAVIGATEFORWARD_ie, false);
            fire_command_state(CSC_UPDATECOMMANDS_ie, false);
            if (ct) fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0);
        }

        /* Detach client site (keeping saved_site_ so DoVerb(HIDE) can re-attach it). */
        set_client_site(nullptr, false);

        /* Notify all IOleObject::Advise sinks with OnClose. */
        std::vector<GuestRef<IAdviseSink_ie>> advs;
        {
            tt::ScopedLock lk(mu_);
            for (const auto &kv : ole_advises_) advs.push_back(kv.second);
        }
        for (auto &a : advs) {
            if (a && probe_com_slot(a.p, 7)) {
                tt::AppCall app;
                a.p->OnClose();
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

    HRESULT start_navigate(const std::u16string &raw_url)
    {
        SelfPin pin(this);
        bool is_file = false, is_http = false;
        std::u16string url = normalize_nav_url(raw_url, is_file, is_http);

        bool first = false;
        HWND h = nullptr;
        uint32_t seq = 0;
        GuestRef<IDispatch_ie> amb;
        GuestRef<IOleCommandTarget_ie> ct;
        GuestRef<IOleInPlaceFrame_ie> fr;
        GuestRef<IDocHostUIHandler_ie> hui;
        GuestRef<IDocHostUIHandler2_ie> hui2;
        {
            tt::ScopedLock lk(mu_);
            has_doc_ = true;
            first = is_first_load_;
            ready_state_ = READYSTATE_LOADING_ie;
            busy_ = false;
            nav_pending_ = true;
            seq = ++nav_seq_;
            pending_url_ = url;
            pending_flags_ = (is_http ? NAV_FL_HTTP : 0) | (is_file ? NAV_FL_FILE : 0) |
                             (first ? 0 : NAV_FL_EXPECT_BEFORE_NAV);
            if (!hwnd_ && is_ie_) {
                hwnd_ = create_wb_window(true, nullptr, nullptr);
                if (hwnd_) wb_register_hwnd(hwnd_, this);
            }
            h = hwnd_;
            amb = host_ambient_;
            ct = container_olecmd_;
            fr = frame_;
            hui = host_ui_;
            hui2 = host_ui2_;
        }

        if (is_ie_) {
            bool cancel = false;
            fire_before_navigate2(url, 0, {}, cancel);
            if (cancel) return S_OK;
            post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
            return S_OK;
        }

        if (first) {
            query_ambient(amb, DISPID_AMBIENT_USERMODE_ie, true, nullptr);
            fire_bstr_event(DISPID_PROPERTYCHANGE_ie, u"");
            bool cancel = false;
            fire_before_navigate2(url, 0, {}, cancel);
            if (cancel) {
                tt::ScopedLock lk(mu_);
                nav_pending_ = false;
                return S_OK;
            }
            { tt::ScopedLock lk(mu_); busy_ = true; }
            fire_event(DISPID_DOWNLOADBEGIN_ie, nullptr, 0);
            if (ct) exec_container_i4(ct, OLECMDID_SETDOWNLOADSTATE_ie, 0, 1);
            if (fr && probe_com_slot(fr.p, 13)) { tt::AppCall app; fr.p->EnableModeless(FALSE); }
            fire_bstr_event(DISPID_STATUSTEXTCHANGE_ie, u"");
            if (fr && probe_com_slot(fr.p, 12)) {
                static const WCHAR kEmpty[] = { 0 };
                tt::AppCall app;
                fr.p->SetStatusText(kEmpty);
            }
            if (hui && probe_com_slot(hui.p, 4)) {
                DOCHOSTUIINFO_ie info{};
                info.cbSize = sizeof(info);
                tt::AppCall app;
                hui.p->GetHostInfo(&info);
            }
            query_ambient(amb, DISPID_AMBIENT_DLCONTROL_ie, true, nullptr);
            query_ambient(amb, DISPID_AMBIENT_USERAGENT_ie, true, nullptr);
            query_ambient(amb, DISPID_AMBIENT_PALETTE_ie, true, nullptr);
            if (hui && probe_com_slot(hui.p, 13)) {
                WCHAR *key = nullptr;
                tt::AppCall app;
                hui.p->GetOptionKeyPath(&key, 0);
                if (key) tt_CoTaskMemFree(key);
            }
            if (hui2 && probe_com_slot(hui2.p, 18)) {
                WCHAR *key = nullptr;
                tt::AppCall app;
                hui2.p->GetOverrideKeyPath(&key, 0);
                if (key) tt_CoTaskMemFree(key);
            }
            if (ct) {
                if (probe_com_slot(ct.p, 3)) {
                    OLECMD_ie cmd{ OLECMDID_SETPROGRESSTEXT_ie, 0 };
                    tt::AppCall app;
                    ct.p->QueryStatus(nullptr, 1, &cmd, nullptr);
                }
                exec_container_i4(ct, OLECMDID_SETPROGRESSMAX_ie, OLECMDEXECOPT_DONTPROMPT_ie, 100);
                exec_container_i4(ct, OLECMDID_SETPROGRESSPOS_ie, OLECMDEXECOPT_DONTPROMPT_ie, 0);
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
                a[1].vt = VT_BOOL; a[1].i2 = VARIANT_FALSE_ie;
                fire_event(DISPID_FILEDOWNLOAD_ie, a, 2);
            }
            fire_command_state(CSC_NAVIGATEBACK_ie, false);
            fire_command_state(CSC_NAVIGATEFORWARD_ie, false);
            { tt::ScopedLock lk(mu_); busy_ = false; }
            if (ct) exec_container_i4(ct, OLECMDID_SETDOWNLOADSTATE_ie, 0, 0);
            if (fr && probe_com_slot(fr.p, 13)) { tt::AppCall app; fr.p->EnableModeless(TRUE); }
            if (!ct) fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0);
            if (is_file) fire_progress(0, 100);
        }

        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }

    HRESULT navigate_from_put_href(const std::u16string &raw_url)
    {
        SelfPin pin(this);
        bool is_file = false, is_http = false;
        std::u16string url = normalize_nav_url(raw_url, is_file, is_http);
        std::u16string prev_url;
        GuestRef<IDocHostUIHandler_ie> hui;
        HWND h = nullptr;
        uint32_t seq = 0;
        {
            tt::ScopedLock lk(mu_);
            prev_url = current_url_;
            hui = host_ui_;
            h = hwnd_;
            is_first_load_ = false;
            nav_pending_ = true;
            seq = ++nav_seq_;
            pending_url_ = url;
            pending_flags_ = NAV_FL_FROM_PUT_HREF | (is_http ? NAV_FL_HTTP : 0);
        }
        if (hui && probe_com_slot(hui.p, 16)) {
            WCHAR *out_u = nullptr;
            HRESULT thr;
            { tt::AppCall app; thr = hui.p->TranslateUrl(0, (WCHAR *)url.c_str(), &out_u); }
            if (thr == S_OK && out_u) {
                std::u16string t;
                if (read_guest_wstr(out_u, t) && !t.empty()) {
                    url = t;
                    tt::ScopedLock lk(mu_);
                    pending_url_ = url;
                }
                tt_CoTaskMemFree(out_u);
            }
        }
        std::u16string hdr;
        if (starts_with_ci(prev_url, "http://") || starts_with_ci(prev_url, "https://"))
            hdr = u"Referer: " + prev_url + u"\r\n";
        bool cancel = false;
        fire_before_navigate2(url, 0x40, hdr, cancel);
        fire_bstr_event(DISPID_PROPERTYCHANGE_ie, u"");
        if (cancel) {
            tt::ScopedLock lk(mu_);
            nav_pending_ = false;
            return S_OK;
        }
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }

    void complete_navigation_async(uint32_t seq)
    {
        std::u16string url;
        DWORD flags = 0;
        bool first = false;
        bool ie_mode = false;
        GuestRef<IOleCommandTarget_ie> ct;
        GuestRef<IOleInPlaceFrame_ie> fr;
        GuestRef<IDocHostUIHandler_ie> hui;
        HWND h = nullptr;
        bool back_en = false, fwd_en = false;
        {
            tt::ScopedLock lk(mu_);
            if (!nav_pending_ || seq != nav_seq_) return;
            nav_pending_ = false;
            url = pending_url_;
            flags = pending_flags_;
            first = is_first_load_;
            ie_mode = is_ie_;
            ct = container_olecmd_;
            fr = frame_;
            hui = host_ui_;
            h = hwnd_;
        }

        if (ie_mode) {
            std::u16string title;
            std::u16string eff_href = url;
            bool errored = false;
            if (flags & NAV_FL_HTTP) {
                DWORD code = 0;
                if (!fetch_http_url(url, title, code)) {
                    errored = true;
                    eff_href = u"res://ieframe.dll/dnserrordiagoff.htm#" + url;
                }
            }
            {
                tt::ScopedLock lk(mu_);
                current_url_ = url;
                effective_href_ = eff_href;
                location_name_ = title.empty() ? url : title;
                doc_loaded_ = true;
                is_first_load_ = false;
            }
            if (errored) fire_navigate_error(url, (LONG)0x800C0005u /* INET_E_RESOURCE_NOT_FOUND */);
            { tt::ScopedLock lk(mu_); ready_state_ = READYSTATE_LOADING_ie; busy_ = true; }
            fire_nav_url_event(DISPID_NAVIGATECOMPLETE2_ie, url);
            { tt::ScopedLock lk(mu_); ready_state_ = READYSTATE_COMPLETE_ie; busy_ = false; }
            fire_nav_url_event(DISPID_DOCUMENTCOMPLETE_ie, url);
            return;
        }

        /* WebBrowser async download sequence (matches Win11 IE / MSHTML). */
        if (flags & NAV_FL_EXPECT_BEFORE_NAV) {
            fire_bstr_event(DISPID_PROPERTYCHANGE_ie, u"");
            if (hui && probe_com_slot(hui.p, 16)) {
                WCHAR *out_u = nullptr;
                tt::AppCall app;
                hui.p->TranslateUrl(0, (WCHAR *)url.c_str(), &out_u);
                if (out_u) tt_CoTaskMemFree(out_u);
            }
            bool cancel = false;
            fire_before_navigate2(url, 0x40, {}, cancel);
            if (cancel) return;
        }

        /* Fetch title for HTTP if reachable (falls back to URL on offline sandbox). */
        std::u16string title;
        if (flags & NAV_FL_HTTP) {
            DWORD code = 0;
            fetch_http_url(url, title, code);
        }

        /* Update travel log for non-refresh navigations. */
        {
            tt::ScopedLock lk(mu_);
            if (!(flags & (NAV_FL_REFRESH | NAV_FL_FROM_GOBACK | NAV_FL_FROM_GOFORWARD))) {
                if (history_.empty() || history_[history_pos_] != url) {
                    if (history_pos_ + 1 < (int)history_.size())
                        history_.resize((size_t)(history_pos_ + 1));
                    history_.push_back(url);
                    history_pos_ = (int)history_.size() - 1;
                }
            }
            /* Only count http->http transitions as back-enabled (about:blank is not back-navigable over initial entry). */
            back_en = (history_pos_ > 0) &&
                      (starts_with_ci(history_[(size_t)(history_pos_ - 1)], "http://") ||
                       starts_with_ci(history_[(size_t)(history_pos_ - 1)], "https://"));
            fwd_en = (history_pos_ >= 0 && history_pos_ + 1 < (int)history_.size());
            current_url_ = url;
            effective_href_ = url;
            location_name_ = title.empty() ? url : title;
            doc_loaded_ = true;
            is_first_load_ = false;
            busy_ = true;
            ready_state_ = (flags & (NAV_FL_FROM_PUT_HREF | NAV_FL_FROM_GOBACK | NAV_FL_FROM_GOFORWARD))
                           ? READYSTATE_COMPLETE_ie : READYSTATE_LOADING_ie;
        }

        if (ct) {
            exec_container_i4(ct, OLECMDID_SETPROGRESSMAX_ie, OLECMDEXECOPT_DONTPROMPT_ie, 100);
            exec_container_i4(ct, OLECMDID_SETPROGRESSPOS_ie, OLECMDEXECOPT_DONTPROMPT_ie, 0);
            exec_container_i4(ct, OLECMDID_SETDOWNLOADSTATE_ie, OLECMDEXECOPT_DONTPROMPT_ie, 1);
        } else {
            fire_event(DISPID_DOWNLOADBEGIN_ie, nullptr, 0);
        }
        {
            VAR_ie lv{};
            lv.vt = VT_I4;
            lv.i4 = 0;
            fire_event(DISPID_SETSECURELOCKICON_ie, &lv, 1);
        }
        if (first && fr && probe_com_slot(fr.p, 13)) { tt::AppCall app; fr.p->EnableModeless(FALSE); }

        if (!(flags & NAV_FL_REFRESH)) {
            fire_command_state(CSC_NAVIGATEBACK_ie, back_en);
            fire_command_state(CSC_NAVIGATEFORWARD_ie, fwd_en);
        }
        fire_bstr_event(DISPID_STATUSTEXTCHANGE_ie, u"");
        if (fr && probe_com_slot(fr.p, 12)) {
            static const WCHAR kEmpty[] = { 0 };
            tt::AppCall app;
            fr.p->SetStatusText(kEmpty);
        }
        if (first && fr && probe_com_slot(fr.p, 13)) { tt::AppCall app; fr.p->EnableModeless(TRUE); }
        if (!first && hui && probe_com_slot(hui.p, 4)) {
            DOCHOSTUIINFO_ie info{};
            info.cbSize = sizeof(info);
            tt::AppCall app;
            hui.p->GetHostInfo(&info);
        }
        fire_bstr_event(DISPID_TITLECHANGE_ie, title.empty() ? url : title);
        if (!(flags & NAV_FL_REFRESH)) {
            fire_nav_url_event(DISPID_NAVIGATECOMPLETE2_ie, url);
        }
        if (first && hui && probe_com_slot(hui.p, 14)) {
            void *dt = nullptr;
            tt::AppCall app;
            hui.p->GetDropTarget(nullptr, &dt);
            if (dt) safe_release(static_cast<tt::IUnknown *>(dt));
        }
        fire_progress(100, 100);
        if (ct) {
            exec_container_i4(ct, OLECMDID_SETDOWNLOADSTATE_ie, OLECMDEXECOPT_DONTPROMPT_ie, 0);
        } else {
            { tt::ScopedLock lk(mu_); busy_ = false; }
            fire_event(DISPID_DOWNLOADCOMPLETE_ie, nullptr, 0);
        }
        { tt::ScopedLock lk(mu_); ready_state_ = READYSTATE_COMPLETE_ie; busy_ = false; }
        if (!(flags & NAV_FL_REFRESH)) {
            fire_nav_url_event(DISPID_DOCUMENTCOMPLETE_ie, url);
        }
        if (hui && probe_com_slot(hui.p, 7)) { tt::AppCall app; hui.p->UpdateUI(); }
        if (ct) post_wb_msg(h, WM_WB_UPDATE_COMMANDS, (WPARAM)seq, 0);
    }

    void handle_update_commands_async()
    {
        GuestRef<IOleCommandTarget_ie> ct;
        { tt::ScopedLock lk(mu_); ct = container_olecmd_; }
        if (ct && probe_com_slot(ct.p, 4)) {
            tt::AppCall app;
            ct.p->Exec(nullptr, OLECMDID_UPDATECOMMANDS_ie, OLECMDEXECOPT_DONTPROMPT_ie, nullptr, nullptr);
        }
    }

public:
    WebBrowserImpl(const GUID &clsid, int version)
        : clsid_(clsid), version_(version), is_ie_(version == 3),
          extent_(default_wb_extent_himetric()),
          visible_(version != 3),
          dochost_(this), location_(this), window_(this), doc_(this),
          ole_obj_(this), inplace_obj_(this), inplace_active_obj_(this),
          ole_ctrl_(this), view_obj_(this), class_info_(this),
          cp_events2_(this, DIID_DWebBrowserEvents2_ie),
          cp_events_(this, DIID_DWebBrowserEvents_ie),
          cp_prop_(this, IID_IPropertyNotifySink_ie),
          cpc_(this), persist_stg_(this), persist_stm_(this), persist_mem_(this),
          data_obj_(this), ole_cmd_(this), sp_(this)
    {
        if (is_ie_) {
            has_doc_ = true;
            hwnd_ = create_wb_window(true, nullptr, nullptr);
            if (hwnd_) wb_register_hwnd(hwnd_, this);
        }
    }

    ~WebBrowserImpl()
    {
        HWND h = nullptr;
        bool dec_net = false;
        {
            tt::ScopedLock lk(mu_);
            h = hwnd_;
            hwnd_ = nullptr;
            if (has_net_session_) { has_net_session_ = false; dec_net = true; }
        }
        if (h) destroy_wb_window(h);
        if (dec_net) tt_ieframe_net_session_count(2);
        ole_advises_.clear();
        event_sinks_.clear();
        prop_sinks_.clear();
        view_sink_.reset();
        site_.reset();
        saved_site_.reset();
        container_.reset();
        container_olecmd_.reset();
        inplace_site_.reset();
        inplace_site_ex_.reset();
        frame_.reset();
        ui_window_.reset();
        control_site_.reset();
        host_ui_.reset();
        host_ui2_.reset();
        host_sp_.reset();
        host_ambient_.reset();
        pthread_mutex_destroy(&mu_);
    }

    void on_wnd_message(UINT msg, WPARAM wp)
    {
        if (msg == WM_WB_NAVIGATE_COMPLETE) complete_navigation_async((uint32_t)wp);
        else if (msg == WM_WB_UPDATE_COMMANDS) handle_update_commands_async();
    }

    HRESULT inner_qi(const GUID &iid, void **out)
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, p, sizeof(GUID));

        if ((!outer() && g == IID_IUnknown) || g == IID_IDispatch_ie ||
            g == IID_IWebBrowser_ie || g == IID_IWebBrowserApp_ie || g == IID_IWebBrowser2_ie ||
            g == IID_IHlinkFrame_ie || g == IID_ITargetFrame_ie || g == IID_ITargetFrame2_ie) {
            *out = static_cast<IWebBrowser2_ie *>(this);
        } else if (g == IID_IOleObject_ie) {
            *out = static_cast<IOleObject_ie *>(&ole_obj_);
        } else if (g == IID_IOleWindow_ie || g == IID_IOleInPlaceObject_ie) {
            *out = static_cast<IOleInPlaceObject_ie *>(&inplace_obj_);
        } else if (g == IID_IOleInPlaceActiveObj_ie) {
            *out = static_cast<IOleInPlaceActiveObject_ie *>(&inplace_active_obj_);
        } else if (g == IID_IOleControl_ie) {
            *out = static_cast<IOleControl_ie *>(&ole_ctrl_);
        } else if (g == IID_IViewObject_ie || g == IID_IViewObject2_ie) {
            *out = static_cast<IViewObject2_ie *>(&view_obj_);
        } else if (g == IID_IProvideClassInfo_ie || g == IID_IProvideClassInfo2_ie) {
            *out = static_cast<IProvideClassInfo2_ie *>(&class_info_);
        } else if (g == IID_IConnectionPointCont_ie) {
            *out = static_cast<IConnectionPointContainer_ie *>(&cpc_);
        } else if (g == IID_IPersist_ie || g == IID_IPersistStorage_ie) {
            *out = static_cast<IPersistStorage_ie *>(&persist_stg_);
        } else if (g == IID_IPersistStreamInit_ie) {
            *out = static_cast<IPersistStreamInit_ie *>(&persist_stm_);
        } else if (g == IID_IPersistMemory_ie) {
            *out = static_cast<IPersistMemory_ie *>(&persist_mem_);
        } else if (g == IID_IDataObject_ie) {
            *out = static_cast<IDataObject_ie *>(&data_obj_);
        } else if (g == IID_IOleCommandTarget_ie) {
            *out = static_cast<IOleCommandTarget_ie *>(&ole_cmd_);
        } else if (g == IID_IServiceProvider_ie) {
            *out = static_cast<IServiceProvider_ie *>(&sp_);
        } else {
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }

    /* ---- IDispatch ---- */
    HRESULT WINAPI GetTypeInfoCount(UINT *pct) override { if (!pct || !tt_mem_writable(pct, sizeof(*pct))) return E_POINTER; *pct = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, DWORD, LONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, DISPPARAMS_ie *, VAR_ie *, void *, UINT *) override { return E_NOTIMPL; }

    /* ---- IWebBrowser ---- */
    HRESULT WINAPI GoBack() override
    {
        SelfPin pin(this);
        std::u16string target;
        bool back_en = false, fwd_en = false;
        HWND h = nullptr;
        uint32_t seq = 0;
        {
            tt::ScopedLock lk(mu_);
            if (history_pos_ <= 0) return E_FAIL;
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
            h = hwnd_;
        }
        bool cancel = false;
        fire_before_navigate2(target, 0x40, {}, cancel);
        fire_command_state(CSC_NAVIGATEBACK_ie, back_en);
        fire_command_state(CSC_NAVIGATEFORWARD_ie, fwd_en);
        fire_bstr_event(DISPID_PROPERTYCHANGE_ie, u"");
        if (cancel) { tt::ScopedLock lk(mu_); nav_pending_ = false; return S_OK; }
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }
    HRESULT WINAPI GoForward() override
    {
        SelfPin pin(this);
        std::u16string target;
        bool back_en = false, fwd_en = false;
        HWND h = nullptr;
        uint32_t seq = 0;
        {
            tt::ScopedLock lk(mu_);
            if (history_pos_ < 0 || history_pos_ + 1 >= (int)history_.size()) return E_FAIL;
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
            h = hwnd_;
        }
        bool cancel = false;
        fire_before_navigate2(target, 0x40, {}, cancel);
        fire_command_state(CSC_NAVIGATEBACK_ie, back_en);
        fire_command_state(CSC_NAVIGATEFORWARD_ie, fwd_en);
        if (cancel) { tt::ScopedLock lk(mu_); nav_pending_ = false; return S_OK; }
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }
    HRESULT WINAPI GoHome() override { return start_navigate(u"about:blank"); }
    HRESULT WINAPI GoSearch() override { return start_navigate(u"about:blank"); }
    HRESULT WINAPI Navigate(WCHAR *URL, VAR_ie *, VAR_ie *, VAR_ie *, VAR_ie *) override
    {
        if (!URL) return S_FALSE;
        std::u16string u;
        if (!read_guest_wstr(URL, u)) return E_INVALIDARG;
        if (u.empty()) return S_FALSE;
        return start_navigate(u);
    }
    HRESULT WINAPI Refresh() override
    {
        GuestRef<IOleCommandTarget_ie> ct;
        HWND h = nullptr;
        uint32_t seq = 0;
        {
            tt::ScopedLock lk(mu_);
            ct = container_olecmd_;
            nav_pending_ = true;
            seq = ++nav_seq_;
            pending_url_ = current_url_;
            pending_flags_ = NAV_FL_REFRESH |
                             ((starts_with_ci(current_url_, "http://") || starts_with_ci(current_url_, "https://")) ? NAV_FL_HTTP : 0);
            h = hwnd_;
        }
        if (ct && probe_com_slot(ct.p, 4)) {
            tt::AppCall app;
            ct.p->Exec(&CGID_DocHostCmdHandler_ie, 2300, 0, nullptr, nullptr);
        }
        post_wb_msg(h, WM_WB_NAVIGATE_COMPLETE, (WPARAM)seq, 0);
        return S_OK;
    }
    HRESULT WINAPI Refresh2(VAR_ie *) override { return Refresh(); }
    HRESULT WINAPI Stop() override
    {
        tt::ScopedLock lk(mu_);
        nav_pending_ = false;
        nav_seq_++;
        busy_ = false;
        return S_OK;
    }
    HRESULT WINAPI get_Application(IDispatch_ie **ppDisp) override
    {
        if (!ppDisp || !tt_mem_writable(ppDisp, sizeof(*ppDisp))) return E_POINTER;
        AddRef();
        *ppDisp = static_cast<IDispatch_ie *>(this);
        return S_OK;
    }
    HRESULT WINAPI get_Parent(IDispatch_ie **ppDisp) override { return get_Application(ppDisp); }
    HRESULT WINAPI get_Container(IDispatch_ie **ppDisp) override
    {
        if (!ppDisp || !tt_mem_writable(ppDisp, sizeof(*ppDisp))) return E_POINTER;
        *ppDisp = nullptr;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI get_Document(IDispatch_ie **ppDisp) override
    {
        if (!ppDisp || !tt_mem_writable(ppDisp, sizeof(*ppDisp))) return E_POINTER;
        *ppDisp = nullptr;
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
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = alloc_bstr(u"HTML Document");
        return *p ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Left(LONG *pl) override { if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER; tt::ScopedLock lk(mu_); *pl = left_; return S_OK; }
    HRESULT WINAPI put_Left(LONG v) override { tt::ScopedLock lk(mu_); left_ = v; return S_OK; }
    HRESULT WINAPI get_Top(LONG *pl) override { if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER; tt::ScopedLock lk(mu_); *pl = top_; return S_OK; }
    HRESULT WINAPI put_Top(LONG v) override { tt::ScopedLock lk(mu_); top_ = v; return S_OK; }
    HRESULT WINAPI get_Width(LONG *pl) override { if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER; tt::ScopedLock lk(mu_); *pl = width_; return S_OK; }
    HRESULT WINAPI put_Width(LONG v) override { tt::ScopedLock lk(mu_); width_ = v; return S_OK; }
    HRESULT WINAPI get_Height(LONG *pl) override { if (!pl || !tt_mem_writable(pl, sizeof(*pl))) return E_POINTER; tt::ScopedLock lk(mu_); *pl = height_; return S_OK; }
    HRESULT WINAPI put_Height(LONG v) override { tt::ScopedLock lk(mu_); height_ = v; return S_OK; }
    HRESULT WINAPI get_LocationName(WCHAR **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        std::u16string s;
        { tt::ScopedLock lk(mu_); s = location_name_; }
        *p = alloc_bstr(s);
        if (!*p) return E_OUTOFMEMORY;
        return s.empty() ? S_FALSE : S_OK;
    }
    HRESULT WINAPI get_LocationURL(WCHAR **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        std::u16string s;
        { tt::ScopedLock lk(mu_); s = current_url_; }
        *p = alloc_bstr(s);
        if (!*p) return E_OUTOFMEMORY;
        return s.empty() ? S_FALSE : S_OK;
    }
    HRESULT WINAPI get_Busy(int16_t *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        tt::ScopedLock lk(mu_);
        if (!is_ie_ && !site_ && !has_doc_) return E_FAIL;
        *p = busy_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie;
        return S_OK;
    }

    /* ---- IWebBrowserApp ---- */
    HRESULT WINAPI Quit() override
    {
        if (!is_ie_) return E_FAIL;
        fire_event(DISPID_ONQUIT_ie, nullptr, 0);
        HWND h = nullptr;
        { tt::ScopedLock lk(mu_); h = hwnd_; hwnd_ = nullptr; }
        if (h) destroy_wb_window(h);
        return S_OK;
    }
    HRESULT WINAPI ClientToWindow(int *, int *) override { return E_NOTIMPL; }
    HRESULT WINAPI PutProperty(WCHAR *prop, VAR_ie val) override
    {
        std::u16string k;
        if (!prop || !read_guest_wstr(prop, k)) return E_INVALIDARG;
        std::u16string v;
        if (val.vt == VT_BSTR && val.bstr) read_guest_wstr(val.bstr, v);
        { tt::ScopedLock lk(mu_); props_[tt_u16_to_utf8(k)] = std::move(v); }
        fire_bstr_event(DISPID_PROPERTYCHANGE_ie, k);
        return S_OK;
    }
    HRESULT WINAPI GetProperty(WCHAR *prop, VAR_ie *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        memset(out, 0, sizeof(*out));
        std::u16string k;
        if (!prop || !read_guest_wstr(prop, k)) return E_INVALIDARG;
        tt::ScopedLock lk(mu_);
        auto it = props_.find(tt_u16_to_utf8(k));
        if (it != props_.end()) {
            out->vt = VT_BSTR;
            out->bstr = alloc_bstr(it->second);
        }
        return S_OK;
    }
    HRESULT WINAPI get_Name(WCHAR **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = alloc_bstr(is_ie_ ? u"Internet Explorer" : u"Microsoft Web Browser Control");
        return *p ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_HWND(INT_PTR *pHWND) override
    {
        if (!pHWND || !tt_mem_writable(pHWND, sizeof(*pHWND))) return E_POINTER;
        if (!is_ie_) { *pHWND = 0; return E_FAIL; }
        tt::ScopedLock lk(mu_);
        *pHWND = (INT_PTR)hwnd_;
        return hwnd_ ? S_OK : E_FAIL;
    }
    HRESULT WINAPI get_FullName(WCHAR **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = alloc_bstr(u"C:\\Program Files\\Internet Explorer\\iexplore.exe");
        return *p ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Path(WCHAR **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        *p = alloc_bstr(u"C:\\Program Files\\Internet Explorer\\");
        return *p ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI get_Visible(int16_t *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
        tt::ScopedLock lk(mu_);
        *p = visible_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie;
        return S_OK;
    }
    HRESULT WINAPI put_Visible(int16_t v) override
    {
        HWND h = nullptr;
        { tt::ScopedLock lk(mu_); visible_ = (v != 0); h = is_ie_ ? hwnd_ : nullptr; }
        if (h) {
            typedef BOOL (WINAPI *sw_fn)(HWND, int);
            static void *sw_s;
            auto sw = ie_fn<sw_fn>(&sw_s, "user32", "ShowWindow");
            if (sw) sw(h, v ? 5 /* SW_SHOW */ : 0 /* SW_HIDE */);
        }
        fire_bool_event(DISPID_ONVISIBLE_ie, v);
        return S_OK;
    }
    HRESULT WINAPI get_StatusBar(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = status_bar_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_StatusBar(int16_t v) override { { tt::ScopedLock lk(mu_); status_bar_ = (v != 0); } fire_bool_event(DISPID_ONSTATUSBAR_ie, v); return S_OK; }
    HRESULT WINAPI get_StatusText(WCHAR **p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; std::u16string s; { tt::ScopedLock lk(mu_); s = status_text_; } *p = alloc_bstr(s); return *p ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI put_StatusText(WCHAR *s) override { std::u16string u; if (!read_guest_wstr(s, u)) return E_INVALIDARG; { tt::ScopedLock lk(mu_); status_text_ = u; } fire_bstr_event(DISPID_STATUSTEXTCHANGE_ie, u); return S_OK; }
    HRESULT WINAPI get_ToolBar(int *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = tool_bar_; return S_OK; }
    HRESULT WINAPI put_ToolBar(int v) override { { tt::ScopedLock lk(mu_); tool_bar_ = v ? 1 : 0; } fire_bool_event(DISPID_ONTOOLBAR_ie, v ? VARIANT_TRUE_ie : VARIANT_FALSE_ie); return S_OK; }
    HRESULT WINAPI get_MenuBar(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = menu_bar_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_MenuBar(int16_t v) override { { tt::ScopedLock lk(mu_); menu_bar_ = (v != 0); } fire_bool_event(DISPID_ONMENUBAR_ie, v); return S_OK; }
    HRESULT WINAPI get_FullScreen(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = full_screen_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_FullScreen(int16_t v) override { { tt::ScopedLock lk(mu_); full_screen_ = (v != 0); } fire_bool_event(DISPID_ONFULLSCREEN_ie, v); return S_OK; }

    /* ---- IWebBrowser2 ---- */
    HRESULT WINAPI Navigate2(VAR_ie *URL, VAR_ie *, VAR_ie *, VAR_ie *, VAR_ie *) override
    {
        if (!URL || !tt_mem_readable(URL, sizeof(VAR_ie))) return E_INVALIDARG;
        VAR_ie v{};
        memcpy(&v, URL, sizeof(v));
        if (v.vt == (VT_VARIANT | VT_BYREF) && v.pvar && tt_mem_readable(v.pvar, sizeof(VAR_ie)))
            memcpy(&v, v.pvar, sizeof(v));
        if (v.vt != VT_BSTR || !v.bstr) return E_INVALIDARG;
        std::u16string u;
        if (!read_guest_wstr(v.bstr, u)) return E_INVALIDARG;
        return start_navigate(u);
    }
    HRESULT WINAPI QueryStatusWB(int cmdID, int *pcmdf) override
    {
        if (!pcmdf || !tt_mem_writable(pcmdf, sizeof(*pcmdf))) return E_POINTER;
        bool has_d = false;
        GuestRef<IOleCommandTarget_ie> ct;
        { tt::ScopedLock lk(mu_); has_d = has_doc_; ct = container_olecmd_; }
        if (!has_d) return E_UNEXPECTED_ie;
        if (ct && probe_com_slot(ct.p, 3)) {
            OLECMD_ie cmd{ (ULONG)cmdID, 0 };
            HRESULT hr;
            { tt::AppCall app; hr = ct.p->QueryStatus(nullptr, 1, &cmd, nullptr); }
            if (SUCCEEDED(hr)) *pcmdf = (int)cmd.cmdf;
            return hr;
        }
        *pcmdf = ((DWORD)cmdID == OLECMDID_STOP_ie || (DWORD)cmdID == OLECMDID_REFRESH_ie) ? (int)OLECMDF_ENABLED_ie : 0;
        return S_OK;
    }
    HRESULT WINAPI ExecWB(int cmdID, int cmdexecopt, VAR_ie *pvaIn, VAR_ie *pvaOut) override
    {
        bool has_d = false;
        GuestRef<IOleCommandTarget_ie> ct;
        { tt::ScopedLock lk(mu_); has_d = has_doc_; ct = container_olecmd_; }
        if (!has_d) return E_UNEXPECTED_ie;
        if (ct && probe_com_slot(ct.p, 4)) {
            tt::AppCall app;
            return ct.p->Exec(nullptr, (DWORD)cmdID, (DWORD)cmdexecopt, pvaIn, pvaOut);
        }
        if ((DWORD)cmdID == OLECMDID_STOP_ie) return Stop();
        if ((DWORD)cmdID == OLECMDID_REFRESH_ie) return Refresh();
        return OLECMDERR_E_NOTSUPPORTED_ie;
    }
    HRESULT WINAPI ShowBrowserBar(VAR_ie *, VAR_ie *, VAR_ie *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_ReadyState(int *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = ready_state_; return S_OK; }
    HRESULT WINAPI get_Offline(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = offline_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_Offline(int16_t v) override { tt::ScopedLock lk(mu_); offline_ = (v != 0); return S_OK; }
    HRESULT WINAPI get_Silent(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = silent_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_Silent(int16_t v) override { tt::ScopedLock lk(mu_); silent_ = (v != 0); return S_OK; }
    HRESULT WINAPI get_RegisterAsBrowser(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = reg_as_browser_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_RegisterAsBrowser(int16_t v) override { tt::ScopedLock lk(mu_); reg_as_browser_ = (v != 0); return S_OK; }
    HRESULT WINAPI get_RegisterAsDropTarget(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_INVALIDARG; tt::ScopedLock lk(mu_); *p = reg_as_drop_target_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_RegisterAsDropTarget(int16_t v) override { tt::ScopedLock lk(mu_); reg_as_drop_target_ = (v != 0); return S_OK; }
    HRESULT WINAPI get_TheaterMode(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = theater_mode_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_TheaterMode(int16_t v) override { { tt::ScopedLock lk(mu_); theater_mode_ = (v != 0); } fire_bool_event(DISPID_ONTHEATERMODE_ie, v); return S_OK; }
    HRESULT WINAPI get_AddressBar(int16_t *p) override { if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER; tt::ScopedLock lk(mu_); *p = address_bar_ ? VARIANT_TRUE_ie : VARIANT_FALSE_ie; return S_OK; }
    HRESULT WINAPI put_AddressBar(int16_t v) override { { tt::ScopedLock lk(mu_); address_bar_ = (v != 0); } fire_bool_event(DISPID_ONADDRESSBAR_ie, v); return S_OK; }
    HRESULT WINAPI get_Resizable(int16_t *) override { return E_NOTIMPL; }
    HRESULT WINAPI put_Resizable(int16_t v) override { fire_bool_event(DISPID_WINDOWSETRESIZABLE_ie, v); return S_OK; }
};

static LRESULT WINAPI wb_wndproc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_WB_NAVIGATE_COMPLETE || msg == WM_WB_UPDATE_COMMANDS) {
        WebBrowserImpl *wb = nullptr;
        {
            tt::ScopedLock lk(g_wb_hwnd_mu);
            auto it = g_wb_hwnd_map.find(hwnd);
            if (it != g_wb_hwnd_map.end()) {
                wb = it->second;
                wb->inner_addref();
            }
        }
        if (wb) {
            wb->on_wnd_message(msg, wParam);
            wb->inner_release();
            return 0;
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
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        return qi(*p, out, { &IID_IInternetExplorerMgr_ie });
    }
    HRESULT WINAPI CreateObject(DWORD, LPCWSTR url, const GUID &riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        auto *ie = new (std::nothrow) WebBrowserImpl(CLSID_InternetExplorer_ie, 3);
        if (!ie) return E_OUTOFMEMORY;
        if (url) {
            std::u16string u;
            if (read_guest_wstr(url, u) && !u.empty()) ie->Navigate((WCHAR *)u.c_str(), nullptr, nullptr, nullptr, nullptr);
        }
        HRESULT hr = ie->QueryInterface(riid, ppv);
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
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    auto *obj = new (std::nothrow) WebBrowserImpl(CLSID_InternetExplorer_ie, 3);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

HRESULT create_internet_explorer_mgr(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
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
        HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
        HRESULT hr = tt_com_builtin_class_object(*rclsid, *riid, ppv);
        return (hr == REGDB_E_CLASSNOTREG) ? (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */ : hr;
    }
    return (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
}
